//! `siphon-rtp-loadgen` — measure how many concurrent relay calls one node sustains.
//!
//! Run a single point:
//!
//! ```sh
//! siphon-rtp-loadgen --calls 500 --duration 30
//! ```
//!
//! Or sweep several, which is the usual thing, because one point cannot show where the cost curve
//! bends:
//!
//! ```sh
//! siphon-rtp-loadgen --sweep 100,250,500,1000,2000 --duration 30 --json results.json
//! ```
//!
//! The output to read is **engine microseconds per relayed packet**. See the crate docs for why
//! that, and not "N calls worked", is the number a sizing table is built from.
//!
//! Or run a leak soak, the release gate that asks whether the engine gives everything back:
//!
//! ```sh
//! siphon-rtp-loadgen --soak --calls 50 --soak-duration 4h --json soak.json
//! ```
//!
//! It exits non-zero unless every criterion passes. See the README for what it asserts.

use std::os::unix::process::CommandExt;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use siphon_rtp_loadgen::report::Summary;
use siphon_rtp_loadgen::runner::{self, RunPlan};
use siphon_rtp_loadgen::soak::{self, Shape, ShapeMix, SoakPlan, Thresholds};

/// The soak reads jemalloc's own counters, so the binary runs on jemalloc, as the engine does.
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The environment variable jemalloc reads its options from. `tikv-jemalloc-sys` builds jemalloc
/// with the `_rjem_` symbol prefix, which prefixes this too.
const MALLOC_CONF_VARIABLE: &str = "_RJEM_MALLOC_CONF";

#[derive(Parser, Debug)]
#[command(
    name = "siphon-rtp-loadgen",
    about = "Relay capacity harness for siphon-rtp (development tool)"
)]
struct Arguments {
    /// Concurrent calls: relay calls to establish in capacity mode (default 100, ignored when
    /// --sweep is given), or calls held through the churn in --soak mode (default 50).
    #[arg(long)]
    calls: Option<usize>,

    /// Comma-separated call counts to measure in sequence, e.g. 100,250,500,1000.
    #[arg(long, value_delimiter = ',')]
    sweep: Option<Vec<usize>>,

    /// Seconds of traffic to measure, per point.
    #[arg(long, default_value_t = 20)]
    duration: u64,

    /// Seconds of traffic to discard before measuring, per point.
    #[arg(long, default_value_t = 5)]
    warmup: u64,

    /// Packetisation interval in milliseconds.
    #[arg(long, default_value_t = 20)]
    ptime: u64,

    /// Engine runtime worker threads. Defaults to the host's parallelism, as the daemon does.
    #[arg(long)]
    engine_workers: Option<usize>,

    /// Generator runtime worker threads.
    #[arg(long)]
    generator_workers: Option<usize>,

    /// Streams one sender task drives. Larger batches keep the generator cheaper.
    #[arg(long, default_value_t = 64)]
    streams_per_sender: usize,

    /// Sockets one receive task drives. Each shard keeps one latency histogram, so this also sets
    /// the harness's own memory footprint.
    #[arg(long, default_value_t = 64)]
    sockets_per_receiver: usize,

    /// Also write the results as JSON to this path (the soak report, in --soak mode).
    #[arg(long)]
    json: Option<String>,

    /// Run the leak soak instead of the capacity measurement: churn calls of every shape for
    /// --soak-duration, drain, and judge. Exits non-zero unless every criterion passes.
    #[arg(long)]
    soak: bool,

    /// How long to churn calls (4h, 90m, 30s, or bare seconds).
    #[arg(long, default_value = "4h")]
    soak_duration: String,

    /// Mean hold time of one call, jittered by +/-25%.
    #[arg(long, default_value = "30s")]
    soak_hold: String,

    /// Time between samples of allocator, registries and counters.
    #[arg(long, default_value = "5m")]
    soak_sample_interval: String,

    /// Time between drained checkpoints: new calls pause, the live ones finish, every registry must
    /// read 0, and jemalloc allocated is read there. The flatness verdict is judged on those
    /// readings alone, so it needs at least four of them after the warm-up.
    #[arg(long, default_value = "10m")]
    soak_drain_interval: String,

    /// Time before the steady state begins; samples before it are excluded from the flatness fit.
    #[arg(long, default_value = "30m")]
    soak_warmup: String,

    /// Call mix as shape=weight pairs, e.g. relay=4,transcode-opus=2,conference=1. Shapes: relay,
    /// transcode-opus, transcode-amr-wb (needs --features amr), transcode-evs (needs --features evs), sdes-transcrypt, sdes-to-plain,
    /// conference, dtls-to-plain. Default: every available shape at its default weight.
    #[arg(long)]
    soak_mix: Option<String>,

    /// Seats in a conference room.
    #[arg(long, default_value_t = 4)]
    soak_conference_seats: usize,

    /// Largest steady-state growth of jemalloc allocated that still counts as flat, in bytes per
    /// minute: the one-sided 95% upper bound of the slope through the drained checkpoints must be
    /// at or under it.
    #[arg(long, default_value_t = 1024.0)]
    soak_max_slope: f64,

    /// Largest packet loss, as a percentage of expected packets, that still passes.
    #[arg(long, default_value_t = 1.0)]
    soak_max_loss_percent: f64,

    /// How long live calls get to finish after churn stops.
    #[arg(long, default_value = "2m")]
    soak_drain_timeout: String,

    /// Seed of the hold-time jitter, so a run can be repeated.
    #[arg(long, default_value_t = 0x5eed)]
    soak_seed: u64,

    /// Break the soak on purpose (corrupt-opus[=N], panic-call[=N]) to prove its criteria go red.
    /// A run with a fault armed is expected to FAIL; never use it for a release gate.
    #[arg(long, hide = true)]
    soak_inject_fault: Option<String>,
}

/// Build the soak plan from the command line.
fn soak_plan(arguments: &Arguments) -> Result<SoakPlan, runner::LoadgenError> {
    let defaults = SoakPlan::default();
    let mix = match &arguments.soak_mix {
        Some(text) => ShapeMix::parse(text)?,
        None => defaults.mix.clone(),
    };
    let fault =
        match &arguments.soak_inject_fault {
            Some(text) => Some(soak::peer::Fault::parse(text).ok_or_else(|| {
                runner::LoadgenError::InvalidPlan(format!("unknown fault {text:?}"))
            })?),
            None => None,
        };
    Ok(SoakPlan {
        fault,
        calls: arguments.calls.unwrap_or(defaults.calls),
        duration: soak::parse_duration(&arguments.soak_duration)?,
        hold: soak::parse_duration(&arguments.soak_hold)?,
        sample_interval: soak::parse_duration(&arguments.soak_sample_interval)?,
        drain_interval: soak::parse_duration(&arguments.soak_drain_interval)?,
        warmup: soak::parse_duration(&arguments.soak_warmup)?,
        mix,
        conference_seats: arguments.soak_conference_seats,
        thresholds: Thresholds {
            max_slope_bytes_per_minute: arguments.soak_max_slope,
            max_loss_ratio: arguments.soak_max_loss_percent / 100.0,
            ..Thresholds::default()
        },
        drain_timeout: soak::parse_duration(&arguments.soak_drain_timeout)?,
        seed: arguments.soak_seed,
        workers: arguments.engine_workers,
        ..defaults
    })
}

/// jemalloc's thread cache makes `stats.allocated` count a free parked in a worker's cache as live,
/// which is noise of the same order as the leak the soak hunts. It can only be switched off at
/// startup, so a soak that finds it on re-executes itself once with it off. Returns only if it did
/// not re-execute (already off, or the re-execution failed, which the soak then reports).
fn ensure_exact_allocator_counters() {
    let cache_on = tikv_jemalloc_ctl::opt::tcache::read().unwrap_or(false);
    if !cache_on || std::env::var_os(MALLOC_CONF_VARIABLE).is_some() {
        return;
    }
    let Ok(executable) = std::env::current_exe() else {
        return;
    };
    let error = std::process::Command::new(executable)
        .args(std::env::args_os().skip(1))
        .env(MALLOC_CONF_VARIABLE, "tcache:false")
        .exec();
    eprintln!("could not re-execute with the thread cache off: {error}");
}

/// A one-line progress report per sample, so a long run is legible in a tmux pane.
fn print_progress(sample: &soak::Sample) {
    let totals = &sample.totals;
    println!(
        "[{:>7.0}s] {}allocated {:>10} B  resident {:>10} B  fds {:>5}  live {:>4}  set up {:>7}  \
         torn down {:>7}  failed {:>3}  failed frames {:>3}  sent {:>10}  received {:>10}  \
         registries {}",
        sample.elapsed_seconds,
        if sample.phase == soak::verdict::Phase::Checkpoint {
            "CHECKPOINT "
        } else {
            ""
        },
        sample.process.allocated_bytes,
        sample.process.resident_bytes,
        sample.process.open_descriptors,
        sample.live_calls,
        totals.calls_set_up,
        totals.calls_torn_down,
        totals.failed_calls(),
        totals.failed_frames,
        totals.packets_sent,
        totals.packets_received,
        if sample.registries.is_drained() {
            "0".to_owned()
        } else {
            sample
                .registries
                .non_empty()
                .iter()
                .map(|(name, count)| format!("{name}={count}"))
                .collect::<Vec<_>>()
                .join(",")
        },
    );
}

/// Run the soak and report. Exit 1 on a FAIL verdict, 2 when the soak could not run at all.
fn run_soak(arguments: &Arguments) -> ExitCode {
    ensure_exact_allocator_counters();
    let plan = match soak_plan(arguments) {
        Ok(plan) => plan,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    println!(
        "soak: {} concurrent calls for {:?}, shapes {}, one sample per {:?}, a drained checkpoint per {:?}",
        plan.calls,
        plan.duration,
        plan.mix
            .shapes()
            .into_iter()
            .map(Shape::name)
            .collect::<Vec<_>>()
            .join(","),
        plan.sample_interval,
        plan.drain_interval
    );
    if let Some(warning) = plan.warmup_warning() {
        eprintln!("warning: {warning}");
    }
    let report = match soak::run_soak(&plan, Some(Arc::new(print_progress))) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("soak could not run: {error}");
            return ExitCode::from(2);
        }
    };
    println!();
    print!("{}", report.to_text());
    if let Some(path) = &arguments.json {
        match report.to_json() {
            Ok(text) => {
                if let Err(error) = std::fs::write(path, text) {
                    eprintln!("could not write {path}: {error}");
                    return ExitCode::from(2);
                }
                println!("wrote {path}");
            }
            Err(error) => {
                eprintln!("could not serialise the report: {error}");
                return ExitCode::from(2);
            }
        }
    }
    if report.passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    let arguments = Arguments::parse();
    if arguments.soak {
        return run_soak(&arguments);
    }
    let ptime = Duration::from_millis(arguments.ptime.max(1));

    let points = match &arguments.sweep {
        Some(points) if !points.is_empty() => points.clone(),
        _ => vec![arguments.calls.unwrap_or(100)],
    };

    // Warn before running rather than after failing: a descriptor shortfall shows up as confusing
    // bind errors deep into the largest point, which is the most expensive time to discover it.
    if let Some(largest) = points.iter().copied().max() {
        let budget = runner::FileDescriptorBudget::for_calls(largest);
        if budget.is_exceeded() {
            let limit = budget
                .soft_limit
                .map_or_else(|| "unknown".to_string(), |value| value.to_string());
            eprintln!(
                "warning: {} calls needs about {} file descriptors but the soft limit is {}.\n\
                 Raise it (ulimit -n, or --ulimit nofile= on a container) or the run will fail to \
                 bind.\n",
                largest, budget.required, limit
            );
        }
    }

    let mut summaries = Vec::with_capacity(points.len());

    for calls in points {
        let plan = RunPlan {
            calls,
            duration: Duration::from_secs(arguments.duration),
            ptime,
            warmup: Duration::from_secs(arguments.warmup),
            engine_workers: arguments.engine_workers,
            generator_workers: arguments.generator_workers,
            streams_per_sender: arguments.streams_per_sender,
            sockets_per_receiver: arguments.sockets_per_receiver,
        };

        println!("=== {calls} concurrent relay calls ===");
        match runner::run(&plan) {
            Ok(outcome) => {
                let summary = Summary::from_outcome(&outcome, ptime);
                print!("{}", summary.to_text());
                println!();
                summaries.push(summary);
            }
            Err(error) => {
                eprintln!("run at {calls} calls failed: {error}");
                return ExitCode::FAILURE;
            }
        }
    }

    if let Some(path) = arguments.json {
        match serde_json::to_string_pretty(&summaries) {
            Ok(text) => {
                if let Err(error) = std::fs::write(&path, text) {
                    eprintln!("could not write {path}: {error}");
                    return ExitCode::FAILURE;
                }
                println!("wrote {path}");
            }
            Err(error) => {
                eprintln!("could not serialise results: {error}");
                return ExitCode::FAILURE;
            }
        }
    }

    ExitCode::SUCCESS
}
