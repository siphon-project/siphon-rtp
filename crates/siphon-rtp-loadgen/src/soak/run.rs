//! The soak's orchestration: boot the engine, prove every shape works, hold the concurrency while
//! sampling, pause at every drain interval to read `allocated` with nothing alive, drain, and judge.
//!
//! One Tokio runtime carries both the engine and the synthetic phones. The capacity harness splits
//! them to attribute CPU per thread; a soak measures memory and registries, which are
//! process-global, so there is nothing to attribute and one runtime is the honest shape.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
use siphon_rtp_datapath::Datapath;
use siphon_rtp_dtls::DtlsCertificate;
use siphon_rtp_engine::srtp_bridge::run_redirect_dispatcher_with_text;
use siphon_rtp_engine::{ClientId, Engine};
use tokio::sync::watch;

use super::call::{run_call, CallEnvironment, CallReport, CANARY_INDEX_BASE};
use super::process::{read_registries, sample_process, verify_allocator, Registries};
use super::shape::{Shape, ShapeMix};
use super::summaries::SummaryLog;
use super::summary::{PlanSummary, ShapeReport, SoakReport};
use super::tally::{Tallies, Totals};
use super::verdict::{evaluate, Evidence, Phase, Sample};
use super::{Jitter, SoakPlan};
use crate::runner::LoadgenError;

/// The control client the soak presents to the engine, and registers the event sink of.
const CONTROL_CLIENT: ClientId = ClientId(1);

/// Receives every periodic sample as it is taken, for progress output.
pub type Observer = Arc<dyn Fn(&Sample) + Send + Sync>;

/// Failure messages kept for the report. The first few say what broke; the thousandth says nothing new.
const FAILURE_EXAMPLES: usize = 25;

/// Calls the canary pass runs per shape, and how long each holds.
const CANARY_HOLD: Duration = Duration::from_secs(1);

/// How long the canary pass lets the engine drain before it reads the descriptor baseline.
const CANARY_SETTLE: Duration = Duration::from_secs(10);

/// Stack of an engine worker. An Opus-carrying call keeps kilobytes of codec state on the stack, which
/// a debug build inflates past the 2 MiB a worker gets in production; a release build runs at the
/// production size, so a release soak proves the engine's own path fits.
const WORKER_STACK_BYTES: usize = if cfg!(debug_assertions) {
    64 << 20
} else {
    2 << 20
};

/// State shared by every call slot.
struct Shared {
    environment: CallEnvironment,
    mix: ShapeMix,
    hold: Duration,
    seed: u64,
    next_call: AtomicU64,
    /// Calls between "admitted" and "recorded". Always read and written `SeqCst`: it pairs with
    /// [`Self::paused`] so a checkpoint never reads 0 while a slot is slipping a call in.
    live: AtomicU64,
    /// Set while a checkpoint is draining: no slot starts a call.
    paused: AtomicBool,
    tallies: Tallies,
    /// The pre-soak canary round, kept apart so "every shape exercised" means under churn, but folded
    /// into the totals the failure criteria judge: a canary frame that failed to decode is a failure.
    canary: Tallies,
    failures: Mutex<Vec<String>>,
    /// Why each checkpoint that could not drain failed.
    checkpoint_failures: Mutex<Vec<String>>,
}

/// One call in flight. Counted from before it starts until after its tally is recorded, and released
/// on drop, so a panicking call cannot leave `live` above 0 and wedge every later checkpoint.
struct LiveCall<'a>(&'a AtomicU64);

impl<'a> LiveCall<'a> {
    fn enter(live: &'a AtomicU64) -> Self {
        live.fetch_add(1, Ordering::SeqCst);
        Self(live)
    }
}

impl Drop for LiveCall<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Shared {
    /// Every call the soak has made, canary round included.
    fn all_totals(&self) -> Totals {
        let mut totals = self.tallies.totals();
        totals.add(&self.canary.totals());
        totals
    }

    fn note_failure(&self, shape: Shape, report: &CallReport) {
        let mut messages = Vec::new();
        messages.extend(
            report
                .setup_failure
                .iter()
                .map(|reason| format!("setup: {reason}")),
        );
        messages.extend(
            report
                .teardown_failure
                .iter()
                .map(|reason| format!("teardown: {reason}")),
        );
        messages.extend(
            report
                .silent_legs
                .iter()
                .map(|leg| format!("silent: {leg}")),
        );
        if report.counters.failed_frames > 0 {
            messages.push(format!("{} failed frames", report.counters.failed_frames));
        }
        if report.engine.refusals() > 0 {
            messages.push(format!(
                "the engine refused {} datagrams ({} undecodable, {} wrong payload type, {} dropped)",
                report.engine.refusals(),
                report.engine.decode_errors,
                report.engine.payload_refusals,
                report.engine.datagrams_dropped
            ));
        }
        if let Ok(mut examples) = self.failures.lock() {
            for message in messages {
                if examples.len() < FAILURE_EXAMPLES {
                    examples.push(format!("{shape}: {message}"));
                }
            }
        }
    }
}

/// Run the soak to completion and return its verdict.
///
/// Builds its own runtime, so it is called from synchronous code (the binary's `main`, a test).
pub fn run_soak(plan: &SoakPlan, observer: Option<Observer>) -> Result<SoakReport, LoadgenError> {
    plan.validate()?;
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder
        .enable_all()
        .thread_name("sr-soak")
        .thread_stack_size(WORKER_STACK_BYTES);
    if let Some(workers) = plan.workers {
        builder.worker_threads(workers.max(1));
    }
    let runtime = builder.build().map_err(|error| LoadgenError::Runtime {
        which: "soak",
        detail: error.to_string(),
    })?;
    // `block_on` polls the soak's own future on the calling thread, and an Opus-carrying call inside
    // it runs on that stack too, so the calling thread gets the same stack the workers do.
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("sr-soak-main".into())
            .stack_size(WORKER_STACK_BYTES)
            .spawn_scoped(scope, || runtime.block_on(soak(plan, observer)))
            .map_err(|error| LoadgenError::Runtime {
                which: "soak main",
                detail: error.to_string(),
            })?
            .join()
            .unwrap_or_else(|_| {
                Err(LoadgenError::Runtime {
                    which: "soak main",
                    detail: "the soak thread panicked".into(),
                })
            })
    })
}

/// Boot the engine with the redirect dispatcher every non-relay shape needs, and the collector that
/// files its end-of-call summaries.
fn boot_engine() -> (
    Arc<Engine<UdpLoopbackDatapath>>,
    Arc<SummaryLog>,
    [tokio::task::JoinHandle<()>; 2],
) {
    let engine = Arc::new(Engine::new(UdpLoopbackDatapath::new()));
    let dispatcher = tokio::spawn(run_redirect_dispatcher_with_text(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.text(),
        engine.udptl(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let summaries = Arc::new(SummaryLog::default());
    let mut events = engine.register_client(CONTROL_CLIENT);
    let log = Arc::clone(&summaries);
    let collector = tokio::spawn(async move {
        while let Ok(event) = events.recv_async().await {
            log.observe(&event);
        }
    });
    (engine, summaries, [dispatcher, collector])
}

/// Start every relay shard before the baseline is read. The datapath starts a shard (an OS thread
/// with its epoll descriptor) with the first endpoint that hashes to it and never stops one, so a
/// descriptor count taken before they all exist would read their one-off cost as a leak. Allocating
/// and freeing enough endpoints to reach each of them moves that cost behind the baseline.
async fn warm_relay_shards(engine: &Arc<Engine<UdpLoopbackDatapath>>) {
    const CHUNK: usize = 128;
    let datapath = engine.datapath();
    let mut remaining = datapath.relay_threads().saturating_mul(8);
    while remaining > 0 {
        let batch = remaining.min(CHUNK);
        let mut held = Vec::with_capacity(batch);
        for _ in 0..batch {
            match datapath.alloc_endpoint().await {
                Ok(endpoint) => held.push(endpoint.id),
                Err(_) => break,
            }
        }
        for endpoint in held {
            datapath.remove_endpoint(endpoint).await;
        }
        remaining -= batch;
    }
}

/// Wait until every registry is empty or `within` has passed. Returns whether they emptied.
async fn wait_drained(engine: &Arc<Engine<UdpLoopbackDatapath>>, within: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        if read_registries(engine).is_drained() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The calls of the canary pass: every shape once (the relay twice, covering both of its codecs),
/// then the mix's own schedule until there are as many as the soak will hold at once.
fn canary_calls(shared: &Shared, concurrency: usize) -> Vec<(Shape, u64)> {
    let mut shapes = Vec::new();
    for shape in shared.mix.shapes() {
        shapes.push(shape);
        if shape == Shape::Relay {
            shapes.push(shape);
        }
    }
    let mut call = 0u64;
    while shapes.len() < concurrency {
        match shared.mix.pick(call) {
            Some(shape) => shapes.push(shape),
            None => break,
        }
        call += 1;
    }
    shapes
        .into_iter()
        .enumerate()
        .map(|(offset, shape)| (shape, CANARY_INDEX_BASE + offset as u64))
        .collect()
}

/// One round of calls before the clock starts, at the soak's own concurrency: a shape that cannot run
/// fails here, in seconds, not as a wall of failed calls hours in. Running them *together* also pays
/// every concurrency-driven one-off cost (worker and relay threads, first-use tables, codec statics),
/// so the baseline taken afterwards is the engine at rest and the descriptor check compares like with
/// like.
async fn canary(
    shared: &Shared,
    engine: &Arc<Engine<UdpLoopbackDatapath>>,
    concurrency: usize,
) -> Result<(), LoadgenError> {
    let calls = canary_calls(shared, concurrency);
    let reports = futures_util::future::join_all(
        calls
            .iter()
            .map(|(shape, index)| run_call(&shared.environment, *shape, *index, CANARY_HOLD)),
    )
    .await;
    for ((shape, _), report) in calls.iter().zip(reports) {
        shared.canary.record(*shape, &report);
        if !report.is_clean() {
            let reason = report
                .setup_failure
                .or(report.teardown_failure)
                .or_else(|| report.silent_legs.first().cloned())
                .unwrap_or_else(|| {
                    format!(
                        "{} failed frames, {} engine refusals",
                        report.counters.failed_frames,
                        report.engine.refusals()
                    )
                });
            return Err(LoadgenError::Canary {
                shape: shape.name(),
                reason,
            });
        }
    }
    if !wait_drained(engine, CANARY_SETTLE).await {
        let stranded = read_registries(engine).non_empty();
        return Err(LoadgenError::Canary {
            shape: "all",
            reason: format!("registries did not drain after the canary pass: {stranded:?}"),
        });
    }
    Ok(())
}

/// Take one sample.
async fn take_sample(
    shared: &Shared,
    engine: &Arc<Engine<UdpLoopbackDatapath>>,
    started: Instant,
    phase: Phase,
) -> Result<Sample, LoadgenError> {
    Ok(Sample {
        elapsed_seconds: started.elapsed().as_secs_f64(),
        phase,
        process: sample_process().await?,
        registries: read_registries(engine),
        live_calls: shared.live.load(Ordering::Relaxed),
        totals: shared.all_totals(),
    })
}

/// Whether a slot may start its next call.
enum Admission {
    /// Go ahead.
    Open,
    /// A checkpoint just ended: go ahead, after spreading out again.
    Resumed,
    /// The soak is over.
    Stopped,
}

/// Wait while a checkpoint is draining. `shared.paused` is the authority; the watch only wakes waiters.
async fn admission(
    shared: &Shared,
    pause: &mut watch::Receiver<bool>,
    stop: &mut watch::Receiver<bool>,
) -> Admission {
    let mut waited = false;
    loop {
        if *stop.borrow() {
            return Admission::Stopped;
        }
        if !shared.paused.load(Ordering::SeqCst) {
            return if waited {
                Admission::Resumed
            } else {
                Admission::Open
            };
        }
        waited = true;
        tokio::select! {
            changed = pause.changed() => {
                if changed.is_err() {
                    return Admission::Stopped;
                }
            }
            _ = stop.changed() => {}
        }
    }
}

/// One concurrency slot: run calls back to back until told to stop, so the engine always carries
/// `calls` of them, except while a checkpoint is draining.
async fn run_slot(
    slot: usize,
    shared: Arc<Shared>,
    mut stop: watch::Receiver<bool>,
    mut pause: watch::Receiver<bool>,
) {
    let mut jitter = Jitter::new(
        shared
            .seed
            .wrapping_add((slot as u64).wrapping_mul(0x9E37_79B9)),
    );
    // Spread the first calls across one hold so the slots do not start, and later finish, in lockstep.
    let stagger = shared.hold.mul_f64(jitter.fraction());
    tokio::select! {
        () = tokio::time::sleep(stagger) => {}
        _ = stop.changed() => return,
    }
    loop {
        match admission(&shared, &mut pause, &mut stop).await {
            Admission::Stopped => return,
            Admission::Open => {}
            Admission::Resumed => {
                // Every slot wakes at the same instant; spread them again or the calls run in waves.
                let stagger = shared.hold.mul_f64(jitter.fraction());
                tokio::select! {
                    () = tokio::time::sleep(stagger) => {}
                    _ = stop.changed() => return,
                }
                continue;
            }
        }
        // Count the call first, then look at the flag again: a checkpoint sets the flag and then reads
        // the count, so one of the two always sees the other and no call starts under a drained read.
        let call = LiveCall::enter(&shared.live);
        if shared.paused.load(Ordering::SeqCst) {
            drop(call);
            continue;
        }
        let index = shared.next_call.fetch_add(1, Ordering::Relaxed);
        let Some(shape) = shared.mix.pick(index) else {
            return;
        };
        let hold = shared.hold.mul_f64(0.75 + 0.5 * jitter.fraction());
        let report = run_call(&shared.environment, shape, index, hold).await;
        shared.tallies.record(shape, &report);
        if !report.is_clean() {
            shared.note_failure(shape, &report);
        }
        drop(call);
    }
}

/// Sample at `interval` until told to stop, keeping every sample and handing each to the observer.
async fn run_sampler(
    shared: Arc<Shared>,
    engine: Arc<Engine<UdpLoopbackDatapath>>,
    started: Instant,
    interval: Duration,
    samples: Arc<Mutex<Vec<Sample>>>,
    observer: Option<Observer>,
    mut stop: watch::Receiver<bool>,
) -> Result<(), LoadgenError> {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            _ = stop.changed() => return Ok(()),
        }
        if *stop.borrow() {
            return Ok(());
        }
        let sample = take_sample(&shared, &engine, started, Phase::Churn).await?;
        if let Some(observer) = &observer {
            observer(&sample);
        }
        if let Ok(mut all) = samples.lock() {
            all.push(sample);
        }
    }
}

/// How a checkpoint ended.
enum Checkpoint {
    /// Nothing alive, every registry at 0, and the reading taken.
    Taken(Box<Sample>),
    /// It could not drain, and why.
    Failed(String),
}

/// The time bounds of a checkpoint: the same two the final drain uses.
#[derive(Clone, Copy)]
struct DrainTimeouts {
    /// How long the live calls get to finish.
    calls: Duration,
    /// How long the registries get to reach 0 once they have.
    registries: Duration,
}

/// Wait for the live calls to finish and every registry to read 0, then read `allocated`. Called with
/// admission already paused. A checkpoint that cannot get there is a failure naming what was left.
async fn take_checkpoint(
    shared: &Shared,
    engine: &Arc<Engine<UdpLoopbackDatapath>>,
    started: Instant,
    timeouts: DrainTimeouts,
) -> Result<Checkpoint, LoadgenError> {
    let at = started.elapsed().as_secs_f64();
    let deadline = tokio::time::Instant::now() + timeouts.calls;
    loop {
        let live = shared.live.load(Ordering::SeqCst);
        if live == 0 {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(Checkpoint::Failed(format!(
                "checkpoint at {at:.0}s: {live} calls still live after {:?}",
                timeouts.calls
            )));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !wait_drained(engine, timeouts.registries).await {
        let stranded = read_registries(engine).non_empty();
        return Ok(Checkpoint::Failed(format!(
            "checkpoint at {at:.0}s: registries did not drain within {:?}: {stranded:?}",
            timeouts.registries
        )));
    }
    // The engine reaps the tasks a delete only schedules; give it the same moment the final drain gets.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let sample = take_sample(shared, engine, started, Phase::Checkpoint).await?;
    // Nothing can have started (admission is paused), so this is a check, not a hope.
    if sample.live_calls != 0 || !sample.registries.is_drained() {
        return Ok(Checkpoint::Failed(format!(
            "checkpoint at {at:.0}s: {} live calls and registries {:?} at the reading",
            sample.live_calls,
            sample.registries.non_empty()
        )));
    }
    Ok(Checkpoint::Taken(Box::new(sample)))
}

/// Every `interval`: stop admitting calls, take a drained checkpoint, resume. The first checkpoint
/// that cannot drain is recorded as a failure and ends the checkpointing (what failed to drain will
/// not drain later, and waiting the timeout out again would only burn the rest of the run); churn
/// carries on to the end so the other criteria still have their evidence.
#[allow(clippy::too_many_arguments)]
async fn run_checkpoints(
    shared: Arc<Shared>,
    engine: Arc<Engine<UdpLoopbackDatapath>>,
    started: Instant,
    interval: Duration,
    timeouts: DrainTimeouts,
    samples: Arc<Mutex<Vec<Sample>>>,
    observer: Option<Observer>,
    pause: watch::Sender<bool>,
    stop: watch::Receiver<bool>,
) -> Result<(), LoadgenError> {
    let set_paused = |paused: bool| {
        shared.paused.store(paused, Ordering::SeqCst);
        pause.send_replace(paused);
    };
    checkpoint_schedule(interval, stop, set_paused, || async {
        match take_checkpoint(&shared, &engine, started, timeouts).await? {
            Checkpoint::Taken(sample) => {
                if let Some(observer) = &observer {
                    observer(&sample);
                }
                if let Ok(mut all) = samples.lock() {
                    all.push(*sample);
                }
                Ok(true)
            }
            Checkpoint::Failed(reason) => {
                if let Ok(mut failures) = shared.checkpoint_failures.lock() {
                    failures.push(reason);
                }
                Ok(false)
            }
        }
    })
    .await
}

/// The checkpoint cadence, apart from what a checkpoint does. Each wait is a full `interval` counted
/// from the moment calls resumed (or from the start), never from a fixed grid: a checkpoint that
/// runs long under load must not eat the churn window, or two drained readings would have no calls
/// between them and the flatness verdict would measure only idle. `take` returns whether to keep
/// checkpointing.
async fn checkpoint_schedule<Pause, Take, Pending>(
    interval: Duration,
    mut stop: watch::Receiver<bool>,
    set_paused: Pause,
    mut take: Take,
) -> Result<(), LoadgenError>
where
    Pause: Fn(bool),
    Take: FnMut() -> Pending,
    Pending: std::future::Future<Output = Result<bool, LoadgenError>>,
{
    loop {
        tokio::select! {
            () = tokio::time::sleep(interval) => {}
            _ = stop.changed() => return Ok(()),
        }
        if *stop.borrow() {
            return Ok(());
        }
        set_paused(true);
        let outcome = tokio::select! {
            outcome = take() => outcome,
            _ = stop.changed() => {
                set_paused(false);
                return Ok(());
            }
        };
        set_paused(false);
        if !outcome? {
            return Ok(());
        }
    }
}

fn summarise_plan(plan: &SoakPlan) -> PlanSummary {
    PlanSummary {
        calls: plan.calls,
        duration_seconds: plan.duration.as_secs_f64(),
        hold_seconds: plan.hold.as_secs_f64(),
        sample_interval_seconds: plan.sample_interval.as_secs_f64(),
        drain_interval_seconds: plan.drain_interval.as_secs_f64(),
        warmup_seconds: plan.warmup.as_secs_f64(),
        conference_seats: plan.conference_seats,
        shapes: plan.mix.shapes().into_iter().map(Shape::name).collect(),
        mix_cycle: plan.mix.cycle_len(),
        max_slope_bytes_per_minute: plan.thresholds.max_slope_bytes_per_minute,
        max_loss_ratio: plan.thresholds.max_loss_ratio,
        seed: plan.seed,
        amr_built: cfg!(feature = "amr"),
        warmup_warning: plan.warmup_warning(),
    }
}

async fn soak(plan: &SoakPlan, observer: Option<Observer>) -> Result<SoakReport, LoadgenError> {
    verify_allocator()?;
    let certificate = DtlsCertificate::generate()
        .map_err(|error| LoadgenError::Peer(format!("generate DTLS certificate: {error}")))?;
    let (engine, summaries, background) = boot_engine();
    let shared = Arc::new(Shared {
        environment: CallEnvironment {
            engine: Arc::clone(&engine),
            certificate,
            conference_seats: plan.conference_seats,
            fault: plan.fault,
            summaries,
        },
        mix: plan.mix.clone(),
        hold: plan.hold,
        seed: plan.seed,
        next_call: AtomicU64::new(0),
        live: AtomicU64::new(0),
        paused: AtomicBool::new(false),
        tallies: Tallies::default(),
        canary: Tallies::default(),
        failures: Mutex::new(Vec::with_capacity(FAILURE_EXAMPLES)),
        checkpoint_failures: Mutex::new(Vec::new()),
    });

    warm_relay_shards(&engine).await;
    canary(&shared, &engine, plan.calls).await?;
    // Let the canary's teardown settle before the baseline, so it reads the engine at rest.
    tokio::time::sleep(Duration::from_millis(500)).await;

    // The sample buffer is sized for every sample the plan will take before the baseline is read, so
    // pushing one inside the measured window never reallocates: a growing `Vec` of samples would
    // otherwise add its own steady climb to the very `allocated` series the slope is fitted to.
    let samples = Arc::new(Mutex::new(sample_buffer(plan)));
    let baseline = sample_process().await?;
    let started = Instant::now();
    let (stop_sender, stop_receiver) = watch::channel(false);
    let (pause_sender, pause_receiver) = watch::channel(false);

    let sampler = tokio::spawn(run_sampler(
        Arc::clone(&shared),
        Arc::clone(&engine),
        started,
        plan.sample_interval,
        Arc::clone(&samples),
        observer.clone(),
        stop_receiver.clone(),
    ));
    let checkpointer = tokio::spawn(run_checkpoints(
        Arc::clone(&shared),
        Arc::clone(&engine),
        started,
        plan.drain_interval,
        DrainTimeouts {
            calls: plan.drain_timeout,
            registries: plan.settle_timeout,
        },
        Arc::clone(&samples),
        observer.clone(),
        pause_sender,
        stop_receiver.clone(),
    ));
    let slots: Vec<_> = (0..plan.calls)
        .map(|slot| {
            tokio::spawn(run_slot(
                slot,
                Arc::clone(&shared),
                stop_receiver.clone(),
                pause_receiver.clone(),
            ))
        })
        .collect();

    tokio::time::sleep(plan.duration).await;
    let _ = stop_sender.send(true);

    // Drain: no new calls start, and the live ones run to the end of their hold.
    let drain = drain_slots(slots, plan.drain_timeout).await;
    let drain_completed = drain.completed;
    for message in &drain.panics {
        shared.tallies.record_panicked_slot();
        if let Ok(mut examples) = shared.failures.lock() {
            if examples.len() < FAILURE_EXAMPLES {
                examples.push(format!("a call slot panicked: {message}"));
            }
        }
    }
    match sampler.await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return Err(error),
        Err(error) => {
            return Err(LoadgenError::Runtime {
                which: "soak sampler",
                detail: error.to_string(),
            })
        }
    }

    match checkpointer.await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return Err(error),
        Err(error) => {
            return Err(LoadgenError::Runtime {
                which: "soak checkpointer",
                detail: error.to_string(),
            })
        }
    }

    // Registries are asserted only once every call has finished and the engine has had time to reap
    // the tasks a delete only schedules.
    wait_drained(&engine, plan.settle_timeout).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let drained = take_sample(&shared, &engine, started, Phase::Drained).await?;
    if let Some(observer) = &observer {
        observer(&drained);
    }
    for task in &background {
        task.abort();
    }

    let mut all_samples = samples
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();
    // The sampler and the checkpointer push as they fire; the report reads in time order.
    all_samples.sort_by(|left, right| left.elapsed_seconds.total_cmp(&right.elapsed_seconds));
    all_samples.push(drained);
    let checkpoint_failures = shared
        .checkpoint_failures
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();

    let shapes: Vec<(Shape, _)> = plan
        .mix
        .shapes()
        .into_iter()
        .map(|shape| (shape, shared.tallies.of(shape)))
        .collect();
    let totals = shared.all_totals();
    let registries_peak = all_samples
        .iter()
        .fold(Registries::default(), |peak, sample| {
            peak.peak_with(&sample.registries)
        });
    let evaluation = evaluate(
        &Evidence {
            samples: &all_samples,
            steady_from_seconds: plan.warmup.as_secs_f64(),
            checkpoint_failures: &checkpoint_failures,
            final_registries: drained.registries,
            baseline,
            after_drain: drained.process,
            totals,
            shapes: &shapes,
            drain_completed,
        },
        &plan.thresholds,
    );
    let failure_examples = shared
        .failures
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();

    Ok(SoakReport {
        verdict: if evaluation.passed() { "PASS" } else { "FAIL" },
        passed: evaluation.passed(),
        plan: summarise_plan(plan),
        elapsed_seconds: started.elapsed().as_secs_f64(),
        criteria: evaluation.criteria,
        allocated_fit: evaluation.allocated_fit,
        resident_fit: evaluation.resident_fit,
        steady_samples: evaluation.steady_samples,
        checkpoint_fit: evaluation.checkpoint_fit,
        checkpoint_samples: evaluation.checkpoint_samples,
        settled_checkpoint_fit: evaluation.settled_checkpoint_fit,
        allocated_slope_upper_bound: evaluation.allocated_slope_upper_bound,
        settled_checkpoint_samples: evaluation.settled_checkpoint_samples,
        checkpoint_failures,
        totals,
        canary: shared.canary.totals(),
        registries_peak,
        shapes: shapes
            .into_iter()
            .map(|(shape, totals)| ShapeReport { shape, totals })
            .collect(),
        baseline,
        after_drain: drained.process,
        registries_after_drain: drained.registries,
        failure_examples,
        samples: all_samples,
    })
}

/// How the slots ended.
struct Drain {
    /// Whether every slot finished inside the timeout.
    completed: bool,
    /// The message of each slot whose task panicked. A panic is a failed call, and the slot it took
    /// down is gone for the rest of the run.
    panics: Vec<String>,
}

/// The text a panic carried, when it was a string.
fn panic_message(error: tokio::task::JoinError) -> String {
    match error.try_into_panic() {
        Ok(payload) => payload
            .downcast_ref::<&str>()
            .map(|message| (*message).to_owned())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "a non-string panic".to_owned()),
        Err(error) => error.to_string(),
    }
}

/// Wait for every slot to finish its current call. A slot that did not finish within `timeout` is
/// aborted (a wedged call is itself the finding, and must not hang the run) and reported as an
/// incomplete drain; a slot that *panicked* is reported by message, never dropped on the floor.
async fn drain_slots(slots: Vec<tokio::task::JoinHandle<()>>, timeout: Duration) -> Drain {
    let aborts: Vec<_> = slots
        .iter()
        .map(tokio::task::JoinHandle::abort_handle)
        .collect();
    let all = futures_util::future::join_all(slots);
    if let Ok(results) = tokio::time::timeout(timeout, all).await {
        Drain {
            completed: true,
            panics: results
                .into_iter()
                .filter_map(Result::err)
                .filter(tokio::task::JoinError::is_panic)
                .map(panic_message)
                .collect(),
        }
    } else {
        for abort in aborts {
            abort.abort();
        }
        Drain {
            completed: false,
            panics: Vec::new(),
        }
    }
}

/// An empty sample buffer with room for everything the plan will push: every tick the sampler fires,
/// every checkpoint, the drained sample, and a tick of slack for the stop race.
fn sample_buffer(plan: &SoakPlan) -> Vec<Sample> {
    Vec::with_capacity(plan.scheduled_samples() + plan.scheduled_checkpoints() + 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_shared() -> Shared {
        let environment = CallEnvironment {
            engine: Arc::new(Engine::new(UdpLoopbackDatapath::new())),
            certificate: DtlsCertificate::generate().expect("certificate"),
            conference_seats: 3,
            fault: None,
            summaries: Arc::new(SummaryLog::default()),
        };
        Shared {
            environment,
            mix: ShapeMix::standard(),
            hold: Duration::from_secs(1),
            seed: 1,
            next_call: AtomicU64::new(0),
            live: AtomicU64::new(0),
            paused: AtomicBool::new(false),
            tallies: Tallies::default(),
            canary: Tallies::default(),
            failures: Mutex::new(Vec::new()),
            checkpoint_failures: Mutex::new(Vec::new()),
        }
    }

    #[test]
    fn failure_examples_are_capped_and_name_the_shape() {
        let shared = test_shared();
        let report = CallReport {
            setup_failure: Some("offer: refused".into()),
            ..CallReport::default()
        };
        for _ in 0..(FAILURE_EXAMPLES + 10) {
            shared.note_failure(Shape::SdesTranscrypt, &report);
        }
        let examples = shared.failures.lock().expect("lock");
        assert_eq!(examples.len(), FAILURE_EXAMPLES);
        assert_eq!(examples[0], "sdes-transcrypt: setup: offer: refused");
    }

    #[test]
    fn the_canary_covers_every_shape_and_fills_to_the_concurrency() {
        let shared = test_shared();
        let calls = canary_calls(&shared, 20);
        assert_eq!(calls.len(), 20);
        for shape in shared.mix.shapes() {
            assert!(calls.iter().any(|(called, _)| *called == shape), "{shape}");
        }
        let relays = calls
            .iter()
            .filter(|(shape, _)| *shape == Shape::Relay)
            .count();
        assert!(relays >= 2, "both relay codecs");
        let mut indices: Vec<u64> = calls.iter().map(|(_, index)| *index).collect();
        indices.dedup();
        assert_eq!(indices.len(), 20, "every canary call has its own id");
        assert!(calls.iter().all(|(_, index)| *index >= CANARY_INDEX_BASE));
    }

    #[test]
    fn a_small_concurrency_still_runs_every_shape() {
        let shared = test_shared();
        assert_eq!(
            canary_calls(&shared, 1).len(),
            shared.mix.shapes().len() + 1
        );
    }

    #[tokio::test]
    async fn a_drain_that_finishes_in_time_reports_completion() {
        let quick = tokio::spawn(async {});
        let drain = drain_slots(vec![quick], Duration::from_secs(5)).await;
        assert!(drain.completed);
        assert!(drain.panics.is_empty());
    }

    #[tokio::test]
    async fn a_wedged_slot_is_aborted_and_reported_not_waited_on_forever() {
        let wedged = tokio::spawn(async { std::future::pending::<()>().await });
        let started = Instant::now();
        let drain = drain_slots(vec![wedged], Duration::from_millis(100)).await;
        assert!(!drain.completed);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn a_panicked_slot_is_reported_with_its_message_even_though_the_drain_finished() {
        let fine = tokio::spawn(async {});
        let broken = tokio::spawn(async { panic!("the slot fell over") });
        let formatted = tokio::spawn(async {
            let reason = "formatted";
            panic!("{reason} panic")
        });
        let drain = drain_slots(vec![fine, broken, formatted], Duration::from_secs(5)).await;
        assert!(drain.completed, "every join returned");
        assert_eq!(
            drain.panics,
            vec![
                "the slot fell over".to_owned(),
                "formatted panic".to_owned()
            ]
        );
    }

    #[tokio::test]
    async fn an_aborted_slot_is_not_mistaken_for_a_panic() {
        let cancelled = tokio::spawn(std::future::pending::<()>());
        cancelled.abort();
        let drain = drain_slots(vec![cancelled], Duration::from_secs(5)).await;
        assert!(drain.completed);
        assert!(drain.panics.is_empty(), "{:?}", drain.panics);
    }

    #[tokio::test]
    async fn admission_is_open_until_a_checkpoint_pauses_it_and_reports_the_resume() {
        let shared = test_shared();
        let (stop_sender, mut stop) = watch::channel(false);
        let (pause_sender, mut pause) = watch::channel(false);
        assert!(matches!(
            admission(&shared, &mut pause, &mut stop).await,
            Admission::Open
        ));

        shared.paused.store(true, Ordering::SeqCst);
        pause_sender.send_replace(true);
        let waiting = tokio::time::timeout(
            Duration::from_millis(100),
            admission(&shared, &mut pause, &mut stop),
        )
        .await;
        assert!(waiting.is_err(), "a paused slot must wait");

        shared.paused.store(false, Ordering::SeqCst);
        pause_sender.send_replace(false);
        assert!(matches!(
            admission(&shared, &mut pause, &mut stop).await,
            Admission::Resumed | Admission::Open
        ));

        let _ = stop_sender.send(true);
        assert!(matches!(
            admission(&shared, &mut pause, &mut stop).await,
            Admission::Stopped
        ));
    }

    #[tokio::test]
    async fn a_paused_slot_is_released_by_the_resume_and_told_it_resumed() {
        let shared = Arc::new(test_shared());
        let (_stop_sender, stop) = watch::channel(false);
        let (pause_sender, pause) = watch::channel(false);
        shared.paused.store(true, Ordering::SeqCst);
        pause_sender.send_replace(true);
        let waiter = {
            let shared = Arc::clone(&shared);
            let (mut stop, mut pause) = (stop.clone(), pause.clone());
            tokio::spawn(async move { admission(&shared, &mut pause, &mut stop).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        shared.paused.store(false, Ordering::SeqCst);
        pause_sender.send_replace(false);
        let admitted = tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .expect("released")
            .expect("joined");
        assert!(matches!(admitted, Admission::Resumed));
    }

    #[test]
    fn a_call_in_flight_is_counted_until_it_is_dropped_even_when_it_panics() {
        let live = AtomicU64::new(0);
        {
            let _first = LiveCall::enter(&live);
            let _second = LiveCall::enter(&live);
            assert_eq!(live.load(Ordering::SeqCst), 2);
        }
        assert_eq!(live.load(Ordering::SeqCst), 0);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _call = LiveCall::enter(&live);
            panic!("the call fell over");
        }));
        assert!(unwound.is_err());
        assert_eq!(
            live.load(Ordering::SeqCst),
            0,
            "a panic must not strand the count"
        );
    }

    #[tokio::test]
    async fn a_checkpoint_that_cannot_drain_its_calls_fails_and_names_how_many() {
        let shared = test_shared();
        shared.live.store(3, Ordering::SeqCst);
        let engine = Arc::clone(&shared.environment.engine);
        let outcome = take_checkpoint(
            &shared,
            &engine,
            Instant::now(),
            DrainTimeouts {
                calls: Duration::from_millis(150),
                registries: Duration::from_millis(150),
            },
        )
        .await;
        match outcome {
            Ok(Checkpoint::Failed(reason)) => {
                assert!(reason.contains("3 calls still live"), "{reason}");
            }
            _ => panic!("a checkpoint with live calls must fail"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn calls_churn_for_a_full_interval_between_a_resume_and_the_next_pause() {
        let interval = Duration::from_secs(10);
        let (stop_sender, stop) = watch::channel(false);
        let events: Arc<Mutex<Vec<(bool, tokio::time::Instant)>>> = Arc::default();
        let recorder = Arc::clone(&events);
        let set_paused = move |paused: bool| {
            if let Ok(mut all) = recorder.lock() {
                all.push((paused, tokio::time::Instant::now()));
            }
        };
        let mut taken = 0_u32;
        let schedule = checkpoint_schedule(interval, stop, set_paused, || {
            taken += 1;
            let more = taken < 5;
            async move {
                // A checkpoint slower than the interval, as under load.
                tokio::time::sleep(Duration::from_secs(25)).await;
                Ok(more)
            }
        });
        schedule
            .await
            .expect("the schedule ends once take says stop");
        drop(stop_sender);
        let events = events.lock().expect("events").clone();
        let mut resumed_at = None;
        let mut gaps = 0;
        for (paused, at) in events {
            if paused {
                if let Some(resumed) = resumed_at {
                    assert!(
                        at - resumed >= interval,
                        "only {:?} of churn between a resume and the next pause",
                        at - resumed
                    );
                    gaps += 1;
                }
            } else {
                resumed_at = Some(at);
            }
        }
        assert_eq!(gaps, 4, "every checkpoint after the first was checked");
    }

    #[test]
    fn the_sample_buffer_holds_every_planned_sample_without_growing() {
        let plan = SoakPlan {
            duration: Duration::from_secs(60),
            sample_interval: Duration::from_secs(5),
            drain_interval: Duration::from_secs(10),
            warmup: Duration::from_secs(10),
            ..SoakPlan::default()
        };
        let mut samples = sample_buffer(&plan);
        let capacity = samples.capacity();
        let address = samples.as_ptr();
        assert!(
            capacity > plan.scheduled_samples(),
            "room for the drained sample too"
        );
        let template = Sample {
            elapsed_seconds: 0.0,
            phase: Phase::Churn,
            process: Default::default(),
            registries: Registries::default(),
            live_calls: 0,
            totals: Totals::default(),
        };
        for _ in 0..plan.scheduled_samples() + plan.scheduled_checkpoints() + 1 {
            samples.push(template);
        }
        assert_eq!(
            samples.capacity(),
            capacity,
            "no reallocation inside the window"
        );
        assert_eq!(samples.as_ptr(), address, "and the buffer never moved");
    }

    #[test]
    fn the_plan_summary_names_the_mix_and_the_bars() {
        let plan = SoakPlan::default();
        let summary = summarise_plan(&plan);
        assert_eq!(summary.calls, plan.calls);
        assert_eq!(summary.shapes.len(), plan.mix.shapes().len());
        assert_eq!(summary.max_slope_bytes_per_minute, 1024.0);
        assert_eq!(summary.amr_built, cfg!(feature = "amr"));
        assert_eq!(summary.warmup_warning, None);
        let short = SoakPlan {
            warmup: Duration::from_secs(60),
            ..SoakPlan::default()
        };
        assert!(summarise_plan(&short).warmup_warning.is_some());
    }
}
