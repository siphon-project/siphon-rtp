//! The soak's orchestration: boot the engine, prove every shape works, hold the concurrency while
//! sampling, drain, and judge.
//!
//! One Tokio runtime carries both the engine and the synthetic phones. The capacity harness splits
//! them to attribute CPU per thread; a soak measures memory and registries, which are
//! process-global, so there is nothing to attribute and one runtime is the honest shape.

use std::sync::atomic::{AtomicU64, Ordering};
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
    live: AtomicU64,
    tallies: Tallies,
    /// The pre-soak canary round, kept apart so "every shape exercised" means under churn, but folded
    /// into the totals the failure criteria judge: a canary frame that failed to decode is a failure.
    canary: Tallies,
    failures: Mutex<Vec<String>>,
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
    let events = engine.register_client(CONTROL_CLIENT);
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

/// One concurrency slot: run calls back to back until told to stop, so the engine always carries
/// `calls` of them.
async fn run_slot(slot: usize, shared: Arc<Shared>, mut stop: watch::Receiver<bool>) {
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
    while !*stop.borrow() {
        let index = shared.next_call.fetch_add(1, Ordering::Relaxed);
        let Some(shape) = shared.mix.pick(index) else {
            return;
        };
        let hold = shared.hold.mul_f64(0.75 + 0.5 * jitter.fraction());
        shared.live.fetch_add(1, Ordering::Relaxed);
        let report = run_call(&shared.environment, shape, index, hold).await;
        shared.live.fetch_sub(1, Ordering::Relaxed);
        shared.tallies.record(shape, &report);
        if !report.is_clean() {
            shared.note_failure(shape, &report);
        }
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

fn summarise_plan(plan: &SoakPlan) -> PlanSummary {
    PlanSummary {
        calls: plan.calls,
        duration_seconds: plan.duration.as_secs_f64(),
        hold_seconds: plan.hold.as_secs_f64(),
        sample_interval_seconds: plan.sample_interval.as_secs_f64(),
        warmup_seconds: plan.warmup.as_secs_f64(),
        conference_seats: plan.conference_seats,
        shapes: plan.mix.shapes().into_iter().map(Shape::name).collect(),
        mix_cycle: plan.mix.cycle_len(),
        max_slope_bytes_per_minute: plan.thresholds.max_slope_bytes_per_minute,
        max_loss_ratio: plan.thresholds.max_loss_ratio,
        seed: plan.seed,
        amr_built: cfg!(feature = "amr"),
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
        tallies: Tallies::default(),
        canary: Tallies::default(),
        failures: Mutex::new(Vec::with_capacity(FAILURE_EXAMPLES)),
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

    let sampler = tokio::spawn(run_sampler(
        Arc::clone(&shared),
        Arc::clone(&engine),
        started,
        plan.sample_interval,
        Arc::clone(&samples),
        observer.clone(),
        stop_receiver.clone(),
    ));
    let slots: Vec<_> = (0..plan.calls)
        .map(|slot| tokio::spawn(run_slot(slot, Arc::clone(&shared), stop_receiver.clone())))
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
    all_samples.push(drained);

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
/// the drained sample, and a tick of slack for the stop race.
fn sample_buffer(plan: &SoakPlan) -> Vec<Sample> {
    Vec::with_capacity(plan.scheduled_samples() + 2)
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
            tallies: Tallies::default(),
            canary: Tallies::default(),
            failures: Mutex::new(Vec::new()),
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

    #[test]
    fn the_sample_buffer_holds_every_planned_sample_without_growing() {
        let plan = SoakPlan {
            duration: Duration::from_secs(60),
            sample_interval: Duration::from_secs(5),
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
        for _ in 0..plan.scheduled_samples() + 1 {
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
    }
}
