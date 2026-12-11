//! The soak harness run end to end for a few seconds, every available shape, asserting PASS.
//!
//! This proves the *harness* works: that every shape sets up, carries media both ways, tears down,
//! and that the criteria evaluate on real readings. It cannot prove the engine leak-free (that is
//! what the hours-long run is for), so the flatness bar is deliberately wide here: a twenty-second
//! window is still on the engine's table-filling ramp, and the bar's job in this test is to exercise
//! the fit, not to judge it. The bar's own correctness is pinned by the unit tests in
//! `soak::verdict`, which feed it synthetic leaks.

use std::sync::Mutex;
use std::time::Duration;

use siphon_rtp_loadgen::soak::peer::Fault;
use siphon_rtp_loadgen::soak::verdict::Phase;
use siphon_rtp_loadgen::soak::{run_soak, ShapeMix, SoakPlan, SoakReport, Thresholds};

/// The soaks read process-global counters (jemalloc, the descriptor table), so two running in one
/// process would see each other's calls. libtest runs tests concurrently; this serialises them.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn serialised() -> std::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A small fast plan over `mix`, wide on flatness (half a minute is still on the engine's ramp) and
/// otherwise at the real bars. A drained checkpoint every 3 s leaves seven after the warm-up.
fn quick_plan(mix: &str, fault: Option<Fault>) -> Result<SoakPlan, Box<dyn std::error::Error>> {
    Ok(SoakPlan {
        calls: 4,
        duration: Duration::from_secs(30),
        hold: Duration::from_millis(1500),
        sample_interval: Duration::from_secs(1),
        drain_interval: Duration::from_secs(3),
        warmup: Duration::from_secs(3),
        mix: ShapeMix::parse(mix)?,
        conference_seats: 3,
        thresholds: Thresholds {
            max_slope_bytes_per_minute: 64.0 * 1024.0 * 1024.0,
            max_loss_ratio: 0.05,
            ..Thresholds::default()
        },
        drain_timeout: Duration::from_secs(30),
        settle_timeout: Duration::from_secs(15),
        fault,
        ..SoakPlan::default()
    })
}

fn failed(report: &SoakReport) -> Vec<&'static str> {
    report
        .criteria
        .iter()
        .filter(|criterion| !criterion.passed)
        .map(|criterion| criterion.name)
        .collect()
}

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Thread cache off, as the soak binary arranges, so `stats.allocated` counts live bytes. See
/// `soak::process::verify_allocator`, which refuses to run without it.
#[allow(non_upper_case_globals)]
#[export_name = "_rjem_malloc_conf"]
pub static malloc_conf: &[u8; 13] = b"tcache:false\0";

#[test]
fn the_allocator_check_holds_when_memory_is_freed_while_it_probes() {
    // Another thread winding down while the check runs frees memory inside its window. Here the
    // free is forced into the window, three times the probe block, so a check that reads the
    // process-wide net counter sees it go down and refuses a working allocator.
    let held = std::hint::black_box(vec![1u8; 12 << 20]);
    let result = siphon_rtp_loadgen::soak::process::verify_allocator_while(move || {
        drop(std::hint::black_box(held));
    });
    assert!(
        result.is_ok(),
        "the check must judge this thread's own allocation, not the process net: {result:?}"
    );
}

#[test]
fn a_short_soak_of_every_shape_passes() -> Result<(), Box<dyn std::error::Error>> {
    let _one = serialised();
    let plan = SoakPlan {
        calls: 8,
        duration: Duration::from_secs(55),
        hold: Duration::from_secs(3),
        sample_interval: Duration::from_secs(1),
        // At least twice the hold, so calls churn between two checkpoints.
        drain_interval: Duration::from_secs(7),
        warmup: Duration::from_secs(5),
        // One of each, so the first cycle of the schedule reaches every shape.
        mix: ShapeMix::parse(
            "relay,transcode-opus,sdes-transcrypt,sdes-to-plain,conference,dtls-to-plain",
        )?,
        conference_seats: 3,
        thresholds: Thresholds {
            max_slope_bytes_per_minute: 64.0 * 1024.0 * 1024.0,
            max_loss_ratio: 0.05,
            ..Thresholds::default()
        },
        drain_timeout: Duration::from_secs(30),
        settle_timeout: Duration::from_secs(15),
        ..SoakPlan::default()
    };
    let report = run_soak(&plan, None)?;
    println!("{}", report.to_text());
    assert!(report.passed, "{}", report.to_text());
    assert_eq!(report.shapes.len(), 6);
    for entry in &report.shapes {
        assert!(entry.totals.calls_set_up > 0, "{} never ran", entry.shape);
        assert!(
            entry.totals.packets_received > 0,
            "{} carried no media",
            entry.shape
        );
    }
    assert!(report.registries_after_drain.is_drained());
    assert!(report.steady_samples >= 4);
    assert!(report.checkpoint_samples >= 4, "{}", report.to_text());
    Ok(())
}

/// The point of the drained checkpoints: each reading is taken with nothing alive and every registry
/// at 0, and churn really does resume after it.
#[test]
fn every_checkpoint_is_read_with_no_live_call_and_every_registry_at_zero(
) -> Result<(), Box<dyn std::error::Error>> {
    let _one = serialised();
    let report = run_soak(&quick_plan("relay,conference", None)?, None)?;
    println!("{}", report.to_text());
    assert!(report.passed, "{}", report.to_text());
    let checkpoints: Vec<_> = report
        .samples
        .iter()
        .filter(|sample| sample.phase == Phase::Checkpoint)
        .collect();
    assert!(checkpoints.len() >= 5, "{} checkpoints", checkpoints.len());
    for checkpoint in &checkpoints {
        assert_eq!(
            checkpoint.live_calls, 0,
            "a checkpoint at {:.1}s had calls alive",
            checkpoint.elapsed_seconds
        );
        assert!(
            checkpoint.registries.is_drained(),
            "a checkpoint at {:.1}s had {:?} left",
            checkpoint.elapsed_seconds,
            checkpoint.registries.non_empty()
        );
    }
    // Calls were genuinely live between them, and churn resumed after each checkpoint.
    assert!(
        report
            .samples
            .iter()
            .any(|sample| sample.phase == Phase::Churn && sample.live_calls > 0),
        "no reading under load saw a live call"
    );
    for pair in checkpoints.windows(2) {
        assert!(
            pair[1].totals.calls_set_up > pair[0].totals.calls_set_up,
            "no call started between the checkpoints at {:.1}s and {:.1}s",
            pair[0].elapsed_seconds,
            pair[1].elapsed_seconds
        );
    }
    assert!(report.checkpoint_failures.is_empty());
    assert_eq!(
        report.checkpoint_samples,
        checkpoints
            .iter()
            .filter(|sample| sample.elapsed_seconds >= report.plan.warmup_seconds)
            .count()
    );
    assert!(report.allocated_slope_upper_bound.is_some());
    // The verdict reads the later half, never fewer than the four the plan guarantees.
    assert!(
        report.settled_checkpoint_samples >= 4
            && report.settled_checkpoint_samples <= report.checkpoint_samples,
        "{} of {}",
        report.settled_checkpoint_samples,
        report.checkpoint_samples
    );
    Ok(())
}

#[test]
fn an_opus_transcode_with_no_fault_passes() -> Result<(), Box<dyn std::error::Error>> {
    let _one = serialised();
    let report = run_soak(&quick_plan("transcode-opus", None)?, None)?;
    assert!(report.passed, "{}", report.to_text());
    Ok(())
}

/// The engine decodes each phone's frame and re-encodes it with its own, gapless, sequence numbers, so
/// a frame it cannot decode leaves no gap for the far phone to see and no failed frame on any phone.
/// Only the engine's own counters, and what was sent against what arrived, can show it.
#[test]
fn frames_the_engine_cannot_decode_fail_the_soak_even_though_the_far_phone_sees_no_gap(
) -> Result<(), Box<dyn std::error::Error>> {
    let _one = serialised();
    let plan = quick_plan(
        "transcode-opus",
        Some(Fault::CorruptOpusFrames { every: 5 }),
    )?;
    let report = run_soak(&plan, None)?;
    println!("{}", report.to_text());
    assert!(
        !report.passed,
        "a fifth of the frames were undecodable:\n{}",
        report.to_text()
    );
    let failures = failed(&report);
    assert!(failures.contains(&"0 engine-side refusals"), "{failures:?}");
    assert!(failures.contains(&"delivery within limit"), "{failures:?}");
    Ok(())
}

#[test]
fn a_call_that_panics_is_a_failed_call_not_a_silently_lost_slot(
) -> Result<(), Box<dyn std::error::Error>> {
    let _one = serialised();
    let plan = quick_plan("relay", Some(Fault::PanicAtCall { call: 3 }))?;
    let report = run_soak(&plan, None)?;
    println!("{}", report.to_text());
    assert!(!report.passed, "{}", report.to_text());
    assert!(
        failed(&report).contains(&"0 failed calls"),
        "{:?}",
        failed(&report)
    );
    assert!(report.totals.panicked_slots >= 1);
    Ok(())
}
