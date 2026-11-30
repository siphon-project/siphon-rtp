//! The soak's pass/fail logic: what has to be true for the run to count as clean.
//!
//! Kept free of I/O and of the engine so every criterion is unit-testable against synthetic series,
//! including the ones that must FAIL: a leak that is not caught by a criterion is a criterion that
//! does not work, and the only way to know is to feed it a leak.
//!
//! The criteria fail closed. Too few samples to fit, no stream measured for loss, a shape that never
//! ran: each is a FAIL rather than a vacuous PASS, because a soak that checked nothing must not read
//! as a soak that found nothing.

use serde::Serialize;

use super::fit::LinearFit;
use super::process::{ProcessStats, Registries};
use super::shape::Shape;
use super::tally::Totals;

/// Bytes in a KiB, for the slope threshold's unit.
const KIB: f64 = 1024.0;

/// Which part of the run a sample was taken in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    /// While calls were being churned.
    Churn,
    /// After the drain, with no call alive.
    Drained,
}

/// One periodic reading of the process and the engine.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Sample {
    /// Seconds since the soak clock started.
    pub elapsed_seconds: f64,
    /// Whether calls were still being churned.
    pub phase: Phase,
    /// Allocator, descriptors and threads.
    pub process: ProcessStats,
    /// Every per-call registry.
    pub registries: Registries,
    /// Calls in flight at this instant.
    pub live_calls: u64,
    /// Counters accumulated so far.
    pub totals: Totals,
}

/// The configurable bars a run is judged against.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Thresholds {
    /// Largest steady-state growth of `allocated`, in bytes per minute, that still counts as flat.
    pub max_slope_bytes_per_minute: f64,
    /// Largest fraction of expected packets that may be lost.
    pub max_loss_ratio: f64,
    /// Descriptors beyond the pre-soak baseline that may remain open after the drain.
    pub descriptor_slack: u64,
    /// Fewest steady-state samples a flatness verdict may rest on.
    pub min_steady_samples: usize,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            max_slope_bytes_per_minute: KIB,
            max_loss_ratio: 0.01,
            descriptor_slack: 8,
            min_steady_samples: 4,
        }
    }
}

/// One line of the verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Criterion {
    /// What is being asserted.
    pub name: &'static str,
    /// Whether it held.
    pub passed: bool,
    /// What was observed.
    pub observed: String,
    /// What the bar was.
    pub requirement: String,
}

impl Criterion {
    fn new(
        name: &'static str,
        passed: bool,
        observed: impl Into<String>,
        requirement: impl Into<String>,
    ) -> Self {
        Self {
            name,
            passed,
            observed: observed.into(),
            requirement: requirement.into(),
        }
    }
}

/// Everything the criteria judge.
pub struct Evidence<'a> {
    /// Every periodic sample, churn phase and drained.
    pub samples: &'a [Sample],
    /// Samples before this many seconds are warm-up and excluded from the fit.
    pub steady_from_seconds: f64,
    /// The registries after the drain settled.
    pub final_registries: Registries,
    /// The process readings before the soak started (after the canary pass).
    pub baseline: ProcessStats,
    /// The process readings after the drain.
    pub after_drain: ProcessStats,
    /// Totals across every call the soak made, the canary round included.
    pub totals: Totals,
    /// Per-shape totals of the churn phase, for the shapes in the mix. The canary round is left out
    /// so that "every shape exercised" means the shape ran under churn, not only once before it.
    pub shapes: &'a [(Shape, Totals)],
    /// Whether the live calls finished inside the drain timeout.
    pub drain_completed: bool,
}

/// The criteria, plus the fit the flatness one rests on.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Evaluation {
    /// Every criterion, in report order.
    pub criteria: Vec<Criterion>,
    /// The least-squares line through the steady-state `allocated` samples, when one exists.
    pub allocated_fit: Option<LinearFit>,
    /// The same for `resident`, for information only.
    pub resident_fit: Option<LinearFit>,
    /// Steady-state samples the fits used.
    pub steady_samples: usize,
}

impl Evaluation {
    /// Whether every criterion passed.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.criteria.iter().all(|criterion| criterion.passed)
    }
}

/// Steady-state `(minutes, bytes)` points of a process reading.
fn steady_points(
    samples: &[Sample],
    steady_from_seconds: f64,
    reading: impl Fn(&ProcessStats) -> u64,
) -> Vec<(f64, f64)> {
    samples
        .iter()
        .filter(|sample| {
            sample.phase == Phase::Churn && sample.elapsed_seconds >= steady_from_seconds
        })
        .map(|sample| {
            (
                sample.elapsed_seconds / 60.0,
                reading(&sample.process) as f64,
            )
        })
        .collect()
}

/// Judge a run.
#[must_use]
pub fn evaluate(evidence: &Evidence<'_>, thresholds: &Thresholds) -> Evaluation {
    let allocated_points =
        steady_points(evidence.samples, evidence.steady_from_seconds, |process| {
            process.allocated_bytes
        });
    let resident_points =
        steady_points(evidence.samples, evidence.steady_from_seconds, |process| {
            process.resident_bytes
        });
    let allocated_fit = LinearFit::through(&allocated_points);
    let resident_fit = LinearFit::through(&resident_points);

    let criteria = vec![
        registries_drained(evidence),
        allocated_flat(allocated_fit.as_ref(), allocated_points.len(), thresholds),
        no_failed_calls(&evidence.totals),
        no_failed_frames(&evidence.totals),
        no_engine_refusals(&evidence.totals),
        delivery_within_limit(&evidence.totals, thresholds),
        loss_within_limit(&evidence.totals, thresholds),
        every_shape_exercised(evidence.shapes),
        descriptors_returned(evidence, thresholds),
        readings_readable(evidence),
    ];
    Evaluation {
        criteria,
        allocated_fit,
        resident_fit,
        steady_samples: allocated_points.len(),
    }
}

fn registries_drained(evidence: &Evidence<'_>) -> Criterion {
    let stranded = evidence.final_registries.non_empty();
    let drained = stranded.is_empty() && evidence.drain_completed;
    let observed = if !evidence.drain_completed {
        "live calls did not finish inside the drain timeout".to_owned()
    } else if stranded.is_empty() {
        "every registry at 0".to_owned()
    } else {
        stranded
            .iter()
            .map(|(name, count)| format!("{name}={count}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    Criterion::new(
        "registries drained to 0",
        drained,
        observed,
        "every per-call registry empty after the drain",
    )
}

fn allocated_flat(
    fit: Option<&LinearFit>,
    steady_samples: usize,
    thresholds: &Thresholds,
) -> Criterion {
    let requirement = format!(
        "steady-state slope of jemalloc allocated <= {:.0} B/min over >= {} samples",
        thresholds.max_slope_bytes_per_minute, thresholds.min_steady_samples
    );
    if steady_samples < thresholds.min_steady_samples {
        return Criterion::new(
            "allocated flat at steady state",
            false,
            format!("only {steady_samples} steady-state samples, too few to judge"),
            requirement,
        );
    }
    match fit {
        None => Criterion::new(
            "allocated flat at steady state",
            false,
            "no line could be fitted through the samples",
            requirement,
        ),
        Some(fit) => Criterion::new(
            "allocated flat at steady state",
            fit.slope <= thresholds.max_slope_bytes_per_minute,
            format!(
                "slope {:+.1} B/min (standard error {:.1}) over {} samples",
                fit.slope, fit.slope_standard_error, fit.points
            ),
            requirement,
        ),
    }
}

fn no_failed_calls(totals: &Totals) -> Criterion {
    Criterion::new(
        "0 failed calls",
        totals.failed_calls() == 0,
        format!(
            "{} failed setups, {} failed teardowns, {} silent calls out of {} set up",
            totals.failed_setups, totals.failed_teardowns, totals.silent_calls, totals.calls_set_up
        ),
        "no setup, teardown or media failure",
    )
}

fn no_failed_frames(totals: &Totals) -> Criterion {
    Criterion::new(
        "0 failed frames",
        totals.failed_frames == 0,
        format!(
            "{} frames failed to encode, seal, unseal, parse or decode out of {} received",
            totals.failed_frames, totals.packets_received
        ),
        "every received frame decodes",
    )
}

fn no_engine_refusals(totals: &Totals) -> Criterion {
    Criterion::new(
        "0 engine-side refusals",
        totals.engine_refusals == 0,
        format!(
            "{} datagrams the engine refused or failed to decode",
            totals.engine_refusals
        ),
        "the engine's own counters (decode failures, payload-type refusals, dropped datagrams) all 0",
    )
}

fn delivery_within_limit(totals: &Totals, thresholds: &Thresholds) -> Criterion {
    let requirement = format!(
        "at most {:.2}% of the frames one phone sent fail to reach the other",
        thresholds.max_loss_ratio * 100.0
    );
    match totals.delivery_loss_ratio() {
        None => Criterion::new(
            "delivery within limit",
            false,
            "no two-party frame was sent",
            requirement,
        ),
        Some(ratio) => Criterion::new(
            "delivery within limit",
            ratio <= thresholds.max_loss_ratio,
            format!(
                "{:.4}% undelivered ({} of {} sent reached the far phone)",
                ratio * 100.0,
                totals.delivery_received.min(totals.delivery_sent),
                totals.delivery_sent
            ),
            requirement,
        ),
    }
}

fn loss_within_limit(totals: &Totals, thresholds: &Thresholds) -> Criterion {
    let requirement = format!(
        "sequence-gap loss <= {:.2}% of expected packets",
        thresholds.max_loss_ratio * 100.0
    );
    match totals.loss_ratio() {
        None => Criterion::new(
            "packet loss within limit",
            false,
            "no received stream was measured",
            requirement,
        ),
        Some(ratio) => Criterion::new(
            "packet loss within limit",
            ratio <= thresholds.max_loss_ratio,
            format!(
                "{:.4}% ({} lost of {} expected)",
                ratio * 100.0,
                totals.packets_lost,
                totals.packets_expected
            ),
            requirement,
        ),
    }
}

fn every_shape_exercised(shapes: &[(Shape, Totals)]) -> Criterion {
    let idle: Vec<&str> = shapes
        .iter()
        .filter(|(_, totals)| totals.calls_set_up == 0)
        .map(|(shape, _)| shape.name())
        .collect();
    Criterion::new(
        "every shape exercised",
        idle.is_empty() && !shapes.is_empty(),
        if idle.is_empty() {
            format!("{} shapes ran", shapes.len())
        } else {
            format!("never completed a setup: {}", idle.join(", "))
        },
        "each shape in the mix set up at least one call",
    )
}

fn descriptors_returned(evidence: &Evidence<'_>, thresholds: &Thresholds) -> Criterion {
    let requirement = format!("at most baseline + {}", thresholds.descriptor_slack);
    if !evidence.baseline.descriptors_readable || !evidence.after_drain.descriptors_readable {
        return Criterion::new(
            "file descriptors returned",
            false,
            "the descriptor table could not be read, so nothing can be compared",
            requirement,
        );
    }
    let ceiling = evidence.baseline.open_descriptors + thresholds.descriptor_slack;
    Criterion::new(
        "file descriptors returned",
        evidence.after_drain.open_descriptors <= ceiling,
        format!(
            "{} open after the drain against a baseline of {}",
            evidence.after_drain.open_descriptors, evidence.baseline.open_descriptors
        ),
        requirement,
    )
}

fn readings_readable(evidence: &Evidence<'_>) -> Criterion {
    let unreadable = evidence
        .samples
        .iter()
        .map(|sample| &sample.process)
        .chain([&evidence.baseline, &evidence.after_drain])
        .filter(|process| !process.fully_readable())
        .count();
    Criterion::new(
        "process readings readable",
        unreadable == 0,
        if unreadable == 0 {
            "every descriptor and thread reading was taken".to_owned()
        } else {
            format!("{unreadable} readings of the descriptor table or thread count failed")
        },
        "no reading may fail: a failed read is a failed check, never a zero",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(minute: f64, allocated: u64) -> Sample {
        Sample {
            elapsed_seconds: minute * 60.0,
            phase: Phase::Churn,
            process: ProcessStats {
                allocated_bytes: allocated,
                resident_bytes: allocated * 2,
                open_descriptors: 100,
                descriptors_readable: true,
                threads: 20,
                threads_readable: true,
            },
            registries: Registries::default(),
            live_calls: 10,
            totals: Totals::default(),
        }
    }

    /// A healthy run: flat `allocated`, clean calls and frames, every registry drained.
    fn healthy_samples() -> Vec<Sample> {
        (0..12)
            .map(|minute| {
                let wobble = if minute % 2 == 0 { 40_000 } else { 0 };
                sample(f64::from(minute) * 5.0, 50_000_000 + wobble)
            })
            .collect()
    }

    fn healthy_totals() -> Totals {
        Totals {
            calls_set_up: 500,
            calls_torn_down: 500,
            packets_sent: 1_000_000,
            packets_received: 999_000,
            packets_expected: 999_500,
            packets_lost: 500,
            delivery_sent: 1_000_000,
            delivery_received: 999_000,
            ..Totals::default()
        }
    }

    fn process_with_descriptors(open: u64) -> ProcessStats {
        ProcessStats {
            open_descriptors: open,
            ..sample(0.0, 0).process
        }
    }

    fn evidence<'a>(
        samples: &'a [Sample],
        shapes: &'a [(Shape, Totals)],
        totals: Totals,
    ) -> Evidence<'a> {
        Evidence {
            samples,
            steady_from_seconds: 10.0 * 60.0,
            final_registries: Registries::default(),
            baseline: process_with_descriptors(40),
            after_drain: process_with_descriptors(41),
            totals,
            shapes,
            drain_completed: true,
        }
    }

    fn one_shape() -> Vec<(Shape, Totals)> {
        vec![(Shape::Relay, healthy_totals())]
    }

    fn failing(evaluation: &Evaluation) -> Vec<&'static str> {
        evaluation
            .criteria
            .iter()
            .filter(|criterion| !criterion.passed)
            .map(|criterion| criterion.name)
            .collect()
    }

    #[test]
    fn a_healthy_run_passes_every_criterion() {
        let samples = healthy_samples();
        let shapes = one_shape();
        let evaluation = evaluate(
            &evidence(&samples, &shapes, healthy_totals()),
            &Thresholds::default(),
        );
        assert!(evaluation.passed(), "failed: {:?}", failing(&evaluation));
        assert_eq!(evaluation.criteria.len(), 10);
    }

    #[test]
    fn a_steady_leak_fails_the_flatness_criterion() {
        // 4 KiB per minute, four times the bar, on top of the same noise as the healthy run.
        let samples: Vec<Sample> = (0..12)
            .map(|index| {
                let minute = f64::from(index) * 5.0;
                sample(minute, 50_000_000 + (minute * 4096.0) as u64)
            })
            .collect();
        let shapes = one_shape();
        let evaluation = evaluate(
            &evidence(&samples, &shapes, healthy_totals()),
            &Thresholds::default(),
        );
        assert_eq!(failing(&evaluation), vec!["allocated flat at steady state"]);
        let fit = evaluation.allocated_fit.expect("fit");
        assert!((fit.slope - 4096.0).abs() < 1.0, "slope {}", fit.slope);
    }

    #[test]
    fn a_leak_hidden_in_the_warmup_is_not_counted() {
        // Growth before the steady-state boundary is the engine filling its tables, not a leak.
        let samples: Vec<Sample> = (0..12)
            .map(|index| {
                let minute = f64::from(index) * 5.0;
                let allocated = if minute < 10.0 {
                    10_000_000 + (minute * 1_000_000.0) as u64
                } else {
                    50_000_000
                };
                sample(minute, allocated)
            })
            .collect();
        let shapes = one_shape();
        let evaluation = evaluate(
            &evidence(&samples, &shapes, healthy_totals()),
            &Thresholds::default(),
        );
        assert!(evaluation.passed(), "failed: {:?}", failing(&evaluation));
    }

    #[test]
    fn a_slope_exactly_at_the_limit_passes_and_just_over_fails() {
        let thresholds = Thresholds {
            max_slope_bytes_per_minute: 1000.0,
            ..Thresholds::default()
        };
        let build = |per_minute: f64| -> Vec<Sample> {
            (0..12)
                .map(|index| {
                    let minute = f64::from(index) * 5.0;
                    sample(minute, 50_000_000 + (minute * per_minute) as u64)
                })
                .collect()
        };
        let shapes = one_shape();
        let at = build(1000.0);
        let over = build(1100.0);
        assert!(evaluate(&evidence(&at, &shapes, healthy_totals()), &thresholds).passed());
        assert!(!evaluate(&evidence(&over, &shapes, healthy_totals()), &thresholds).passed());
    }

    #[test]
    fn too_few_steady_samples_fails_closed_instead_of_passing() {
        let samples = &healthy_samples()[..5];
        let shapes = one_shape();
        let evaluation = evaluate(
            &evidence(samples, &shapes, healthy_totals()),
            &Thresholds::default(),
        );
        assert_eq!(failing(&evaluation), vec!["allocated flat at steady state"]);
        assert!(evaluation.criteria[1].observed.contains("too few"));
    }

    #[test]
    fn drained_samples_are_not_part_of_the_fit() {
        // A drained sample sits far below the churn level; folding it in would fake a downward trend
        // that masks a leak. It must be excluded however it is tagged.
        let mut samples = healthy_samples();
        let mut drained = sample(60.0, 1_000_000);
        drained.phase = Phase::Drained;
        samples.push(drained);
        let shapes = one_shape();
        let evaluation = evaluate(
            &evidence(&samples, &shapes, healthy_totals()),
            &Thresholds::default(),
        );
        assert!(evaluation.passed(), "failed: {:?}", failing(&evaluation));
        assert_eq!(evaluation.steady_samples, 10);
    }

    #[test]
    fn a_stranded_registry_fails_and_is_named() {
        let samples = healthy_samples();
        let shapes = one_shape();
        let mut proof = evidence(&samples, &shapes, healthy_totals());
        proof.final_registries.srtp_flows = 2;
        proof.final_registries.media_calls = 1;
        let evaluation = evaluate(&proof, &Thresholds::default());
        assert_eq!(failing(&evaluation), vec!["registries drained to 0"]);
        let observed = &evaluation.criteria[0].observed;
        assert!(
            observed.contains("srtp_flows=2") && observed.contains("media_calls=1"),
            "{observed}"
        );
    }

    #[test]
    fn a_drain_that_timed_out_fails_even_if_the_registries_look_empty() {
        let samples = healthy_samples();
        let shapes = one_shape();
        let mut proof = evidence(&samples, &shapes, healthy_totals());
        proof.drain_completed = false;
        let evaluation = evaluate(&proof, &Thresholds::default());
        assert_eq!(failing(&evaluation), vec!["registries drained to 0"]);
    }

    #[test]
    fn any_failed_call_fails_the_soak() {
        let samples = healthy_samples();
        let shapes = one_shape();
        for broken in [
            Totals {
                failed_setups: 1,
                ..healthy_totals()
            },
            Totals {
                failed_teardowns: 1,
                ..healthy_totals()
            },
            Totals {
                silent_calls: 1,
                ..healthy_totals()
            },
        ] {
            let evaluation = evaluate(&evidence(&samples, &shapes, broken), &Thresholds::default());
            assert_eq!(failing(&evaluation), vec!["0 failed calls"]);
        }
    }

    #[test]
    fn a_single_failed_frame_fails_the_soak() {
        let samples = healthy_samples();
        let shapes = one_shape();
        let totals = Totals {
            failed_frames: 1,
            ..healthy_totals()
        };
        let evaluation = evaluate(&evidence(&samples, &shapes, totals), &Thresholds::default());
        assert_eq!(failing(&evaluation), vec!["0 failed frames"]);
    }

    #[test]
    fn loss_over_the_limit_fails_and_no_measured_stream_fails_closed() {
        let samples = healthy_samples();
        let shapes = one_shape();
        let lossy = Totals {
            packets_lost: 50_000,
            packets_expected: 999_500,
            ..healthy_totals()
        };
        let evaluation = evaluate(&evidence(&samples, &shapes, lossy), &Thresholds::default());
        assert_eq!(failing(&evaluation), vec!["packet loss within limit"]);

        let unmeasured = Totals {
            packets_expected: 0,
            packets_lost: 0,
            ..healthy_totals()
        };
        let evaluation = evaluate(
            &evidence(&samples, &shapes, unmeasured),
            &Thresholds::default(),
        );
        assert_eq!(failing(&evaluation), vec!["packet loss within limit"]);
    }

    #[test]
    fn a_shape_that_never_ran_fails_the_soak() {
        let samples = healthy_samples();
        let shapes = vec![
            (Shape::Relay, healthy_totals()),
            (Shape::Conference, Totals::default()),
        ];
        let evaluation = evaluate(
            &evidence(&samples, &shapes, healthy_totals()),
            &Thresholds::default(),
        );
        assert_eq!(failing(&evaluation), vec!["every shape exercised"]);
        assert!(evaluation
            .criteria
            .iter()
            .any(|criterion| criterion.name == "every shape exercised"
                && criterion.observed.contains("conference")));
    }

    #[test]
    fn an_empty_mix_does_not_pass_the_exercised_criterion() {
        let samples = healthy_samples();
        let evaluation = evaluate(
            &evidence(&samples, &[], healthy_totals()),
            &Thresholds::default(),
        );
        assert!(failing(&evaluation).contains(&"every shape exercised"));
    }

    #[test]
    fn leaked_descriptors_beyond_the_slack_fail() {
        let samples = healthy_samples();
        let shapes = one_shape();
        let mut proof = evidence(&samples, &shapes, healthy_totals());
        proof.after_drain = process_with_descriptors(40 + 8);
        assert!(
            evaluate(&proof, &Thresholds::default()).passed(),
            "at the slack"
        );
        proof.after_drain = process_with_descriptors(40 + 9);
        let evaluation = evaluate(&proof, &Thresholds::default());
        assert_eq!(failing(&evaluation), vec!["file descriptors returned"]);
    }

    #[test]
    fn frames_the_engine_dropped_before_numbering_its_egress_fail_even_with_clean_phones() {
        // The far phone sees a gapless stream and decodes everything it is sent, so the sequence-gap
        // loss and the failed-frame count both read zero. Only the engine's own refusals and the
        // end-to-end tally show the fifth of the frames that never arrived.
        let samples = healthy_samples();
        let shapes = one_shape();
        let totals = Totals {
            engine_refusals: 200_000,
            delivery_received: 800_000,
            packets_lost: 0,
            ..healthy_totals()
        };
        let evaluation = evaluate(&evidence(&samples, &shapes, totals), &Thresholds::default());
        let failing = failing(&evaluation);
        assert!(failing.contains(&"0 engine-side refusals"), "{failing:?}");
        assert!(failing.contains(&"delivery within limit"), "{failing:?}");
        assert!(!failing.contains(&"packet loss within limit"));
        assert!(!failing.contains(&"0 failed frames"));
    }

    #[test]
    fn delivery_fails_closed_when_nothing_two_party_was_sent() {
        let samples = healthy_samples();
        let shapes = one_shape();
        let totals = Totals {
            delivery_sent: 0,
            delivery_received: 0,
            ..healthy_totals()
        };
        let evaluation = evaluate(&evidence(&samples, &shapes, totals), &Thresholds::default());
        assert_eq!(failing(&evaluation), vec!["delivery within limit"]);
    }

    #[test]
    fn a_panicked_slot_fails_the_soak_as_a_failed_call() {
        let samples = healthy_samples();
        let shapes = one_shape();
        let totals = Totals {
            panicked_slots: 1,
            ..healthy_totals()
        };
        let evaluation = evaluate(&evidence(&samples, &shapes, totals), &Thresholds::default());
        assert_eq!(failing(&evaluation), vec!["0 failed calls"]);
    }

    #[test]
    fn an_unreadable_descriptor_table_fails_instead_of_reading_as_zero() {
        let samples = healthy_samples();
        let shapes = one_shape();
        let mut proof = evidence(&samples, &shapes, healthy_totals());
        proof.after_drain.descriptors_readable = false;
        proof.after_drain.open_descriptors = 0;
        let evaluation = evaluate(&proof, &Thresholds::default());
        let failing = failing(&evaluation);
        assert!(
            failing.contains(&"file descriptors returned"),
            "{failing:?}"
        );
        assert!(
            failing.contains(&"process readings readable"),
            "{failing:?}"
        );
    }

    #[test]
    fn one_unreadable_sample_anywhere_fails_the_readings_criterion() {
        let mut samples = healthy_samples();
        samples[3].process.threads_readable = false;
        let shapes = one_shape();
        let evaluation = evaluate(
            &evidence(&samples, &shapes, healthy_totals()),
            &Thresholds::default(),
        );
        assert_eq!(failing(&evaluation), vec!["process readings readable"]);
    }

    #[test]
    fn the_resident_fit_is_reported_but_never_gates() {
        let samples: Vec<Sample> = (0..12)
            .map(|index| {
                let minute = f64::from(index) * 5.0;
                let mut growing = sample(minute, 50_000_000);
                growing.process.resident_bytes = 80_000_000 + (minute * 1_000_000.0) as u64;
                growing
            })
            .collect();
        let shapes = one_shape();
        let evaluation = evaluate(
            &evidence(&samples, &shapes, healthy_totals()),
            &Thresholds::default(),
        );
        assert!(evaluation.passed(), "resident retention is not a leak");
        assert!(evaluation.resident_fit.expect("fit").slope > 100_000.0);
    }

    #[test]
    fn the_default_threshold_is_one_kib_per_minute() {
        assert_eq!(Thresholds::default().max_slope_bytes_per_minute, 1024.0);
    }
}
