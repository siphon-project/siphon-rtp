//! The soak's output: a JSON report for machines and a PASS/FAIL summary for the person reading the
//! tmux pane at the end of four hours.

use std::fmt::Write as _;

use serde::Serialize;

use super::fit::LinearFit;
use super::process::{ProcessStats, Registries};
use super::shape::Shape;
use super::tally::Totals;
use super::verdict::{Criterion, Sample};

/// What the soak was asked to do, as the report records it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PlanSummary {
    /// Concurrent calls held.
    pub calls: usize,
    /// Wall-clock length of the churn phase.
    pub duration_seconds: f64,
    /// Mean hold time of one call.
    pub hold_seconds: f64,
    /// Seconds between samples.
    pub sample_interval_seconds: f64,
    /// Seconds between drained checkpoints.
    pub drain_interval_seconds: f64,
    /// Seconds before the steady state begins.
    pub warmup_seconds: f64,
    /// Seats in a conference room.
    pub conference_seats: usize,
    /// The shapes in the mix.
    pub shapes: Vec<&'static str>,
    /// Calls in one cycle of the mix schedule.
    pub mix_cycle: usize,
    /// Flatness bar: bytes per minute.
    pub max_slope_bytes_per_minute: f64,
    /// Loss bar as a fraction.
    pub max_loss_ratio: f64,
    /// Seed of the hold-time jitter.
    pub seed: u64,
    /// Whether the AMR codecs were built in.
    pub amr_built: bool,
    /// Set when the warm-up is too short for the engine's tables to finish filling.
    pub warmup_warning: Option<String>,
}

/// One shape's totals.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ShapeReport {
    /// The shape.
    pub shape: Shape,
    /// What its calls did.
    pub totals: Totals,
}

/// Everything a soak produces.
#[derive(Debug, Clone, Serialize)]
pub struct SoakReport {
    /// `PASS` or `FAIL`.
    pub verdict: &'static str,
    /// Whether every criterion held.
    pub passed: bool,
    /// The plan that was run.
    pub plan: PlanSummary,
    /// Seconds from the start of churn to the end of the drain.
    pub elapsed_seconds: f64,
    /// Every criterion with its observation.
    pub criteria: Vec<Criterion>,
    /// The line through the steady-state `allocated` samples taken under load. Information only: it
    /// swings with whichever calls are up, and the verdict does not rest on it.
    pub allocated_fit: Option<LinearFit>,
    /// The same for `resident`, for information.
    pub resident_fit: Option<LinearFit>,
    /// Steady-state samples under load the two fits above used.
    pub steady_samples: usize,
    /// The line through every post-warm-up drained checkpoint.
    pub checkpoint_fit: Option<LinearFit>,
    /// Post-warm-up drained checkpoints.
    pub checkpoint_samples: usize,
    /// The line through the later half of those checkpoints, the second look for tables that filled
    /// up and stopped.
    pub settled_checkpoint_fit: Option<LinearFit>,
    /// The lower of the two lines' one-sided 95% upper bounds, in bytes per minute: what the flatness
    /// verdict is read from.
    pub allocated_slope_upper_bound: Option<f64>,
    /// Checkpoints in the later half.
    pub settled_checkpoint_samples: usize,
    /// Why each checkpoint that could not drain failed.
    pub checkpoint_failures: Vec<String>,
    /// Totals across every call the soak made, the canary round included.
    pub totals: Totals,
    /// The pre-soak canary round on its own (already counted in `totals`).
    pub canary: Totals,
    /// What each registry reached at its highest, over every sample. A registry that stays at 0 here
    /// was never exercised by any shape in this mix, so its drain check proves nothing.
    pub registries_peak: Registries,
    /// Per-shape totals of the churn phase.
    pub shapes: Vec<ShapeReport>,
    /// Process readings before the first call of the soak.
    pub baseline: ProcessStats,
    /// Process readings after the drain.
    pub after_drain: ProcessStats,
    /// Registries after the drain.
    pub registries_after_drain: Registries,
    /// The first few failure messages, so a FAIL is diagnosable without a rerun.
    pub failure_examples: Vec<String>,
    /// Every periodic sample.
    pub samples: Vec<Sample>,
}

/// Human-readable duration: `4h00m00s`, `12m05s`, `45s`.
fn clock(seconds: f64) -> String {
    let total = seconds.max(0.0).round() as u64;
    let (hours, minutes, secs) = (total / 3600, (total / 60) % 60, total % 60);
    match (hours, minutes) {
        (0, 0) => format!("{secs}s"),
        (0, _) => format!("{minutes}m{secs:02}s"),
        _ => format!("{hours}h{minutes:02}m{secs:02}s"),
    }
}

/// Bytes with a binary unit.
fn bytes(value: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut scaled = value as f64;
    let mut unit = 0;
    while scaled >= 1024.0 && unit + 1 < UNITS.len() {
        scaled /= 1024.0;
        unit += 1;
    }
    format!("{scaled:.1} {}", UNITS[unit])
}

impl SoakReport {
    /// The report as pretty JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// The summary a person reads: verdict first, then each criterion, then the numbers behind them.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut text = String::new();
        let _ = writeln!(text, "=== siphon-rtp soak: {} ===", self.verdict);
        let _ = writeln!(
            text,
            "ran {} of churn ({} elapsed with drain), {} concurrent calls, mean hold {}, shapes: {}",
            clock(self.plan.duration_seconds),
            clock(self.elapsed_seconds),
            self.plan.calls,
            clock(self.plan.hold_seconds),
            self.plan.shapes.join(", "),
        );
        if let Some(warning) = &self.plan.warmup_warning {
            let _ = writeln!(text, "warning: {warning}");
        }
        let _ = writeln!(text, "\ncriteria:");
        for criterion in &self.criteria {
            let _ = writeln!(
                text,
                "  {}  {}: {}\n        required: {}",
                if criterion.passed { "PASS" } else { "FAIL" },
                criterion.name,
                criterion.observed,
                criterion.requirement,
            );
        }

        let totals = &self.totals;
        let _ = writeln!(text, "\ncalls:");
        let _ = writeln!(
            text,
            "  set up {}  torn down {}  failed setups {}  failed teardowns {}  silent {}",
            totals.calls_set_up,
            totals.calls_torn_down,
            totals.failed_setups,
            totals.failed_teardowns,
            totals.silent_calls,
        );
        let _ = writeln!(
            text,
            "  packets sent {}  received {}  failed frames {}  lost {} of {} expected",
            totals.packets_sent,
            totals.packets_received,
            totals.failed_frames,
            totals.packets_lost,
            totals.packets_expected,
        );

        let _ = writeln!(
            text,
            "  engine refusals {}  panicked slots {}  delivered end to end {} of {} sent",
            totals.engine_refusals,
            totals.panicked_slots,
            totals.delivery_received.min(totals.delivery_sent),
            totals.delivery_sent,
        );
        let unexercised: Vec<&str> = self
            .registries_peak
            .entries()
            .into_iter()
            .filter(|(_, peak)| *peak == 0)
            .map(|(name, _)| name)
            .collect();
        let _ = writeln!(
            text,
            "  registries never above 0 (not exercised by this mix): {}",
            if unexercised.is_empty() {
                "none".to_owned()
            } else {
                unexercised.join(", ")
            },
        );

        let _ = writeln!(text, "\nper shape:");
        for entry in &self.shapes {
            let shape = &entry.totals;
            let _ = writeln!(
                text,
                "  {:<18} set up {:>7}  failed {:>4}  sent {:>10}  received {:>10}  failed frames {:>4}  loss {}",
                entry.shape.name(),
                shape.calls_set_up,
                shape.failed_calls(),
                shape.packets_sent,
                shape.packets_received,
                shape.failed_frames,
                shape
                    .loss_ratio()
                    .map_or_else(|| "n/a".to_owned(), |ratio| format!("{:.4}%", ratio * 100.0)),
            );
        }

        let _ = writeln!(text, "\nmemory (jemalloc):");
        if let Some(fit) = &self.checkpoint_fit {
            let _ = writeln!(
                text,
                "  allocated slope {:+.1} B/min (standard error {:.1}) over {} drained checkpoints",
                fit.slope, fit.slope_standard_error, self.checkpoint_samples
            );
        }
        if let Some(fit) = &self.settled_checkpoint_fit {
            let _ = writeln!(
                text,
                "  allocated slope {:+.1} B/min (standard error {:.1}) over the later {} of them",
                fit.slope, fit.slope_standard_error, self.settled_checkpoint_samples
            );
        }
        let _ = writeln!(
            text,
            "  allocated slope 95% upper bound {}, the lower of the two (the verdict)",
            self.allocated_slope_upper_bound
                .map_or_else(|| "n/a".to_owned(), |bound| format!("{bound:+.1} B/min"))
        );
        if let Some(fit) = &self.allocated_fit {
            let _ = writeln!(
                text,
                "  allocated slope under load {:+.1} B/min (standard error {:.1}) over {} steady \
                 samples (information only)",
                fit.slope, fit.slope_standard_error, self.steady_samples
            );
        }
        if let Some(fit) = &self.resident_fit {
            let _ = writeln!(
                text,
                "  resident slope  {:+.1} B/min (information only)",
                fit.slope
            );
        }
        let _ = writeln!(
            text,
            "  allocated {} before the soak, {} after the drain; descriptors {} -> {}; threads {} -> {}",
            bytes(self.baseline.allocated_bytes),
            bytes(self.after_drain.allocated_bytes),
            self.baseline.open_descriptors,
            self.after_drain.open_descriptors,
            self.baseline.threads,
            self.after_drain.threads,
        );

        if !self.failure_examples.is_empty() {
            let _ = writeln!(text, "\nfirst failures:");
            for example in &self.failure_examples {
                let _ = writeln!(text, "  {example}");
            }
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(passed: bool) -> SoakReport {
        SoakReport {
            verdict: if passed { "PASS" } else { "FAIL" },
            passed,
            plan: PlanSummary {
                calls: 50,
                duration_seconds: 14_400.0,
                hold_seconds: 30.0,
                sample_interval_seconds: 300.0,
                drain_interval_seconds: 600.0,
                warmup_seconds: 1800.0,
                conference_seats: 4,
                shapes: vec!["relay", "conference"],
                mix_cycle: 5,
                max_slope_bytes_per_minute: 1024.0,
                max_loss_ratio: 0.01,
                seed: 1,
                amr_built: false,
                warmup_warning: None,
            },
            elapsed_seconds: 14_460.0,
            criteria: vec![
                Criterion {
                    name: "0 failed calls",
                    passed,
                    observed: "none".into(),
                    requirement: "no failure".into(),
                },
                Criterion {
                    name: "0 failed frames",
                    passed: true,
                    observed: "0".into(),
                    requirement: "every frame decodes".into(),
                },
            ],
            allocated_fit: Some(LinearFit {
                slope: 12.5,
                intercept: 1.0,
                slope_standard_error: 3.0,
                points: 43,
            }),
            resident_fit: None,
            steady_samples: 43,
            checkpoint_fit: Some(LinearFit {
                slope: 900.0,
                intercept: 1.0,
                slope_standard_error: 150.0,
                points: 21,
            }),
            checkpoint_samples: 21,
            settled_checkpoint_fit: Some(LinearFit {
                slope: 4.5,
                intercept: 1.0,
                slope_standard_error: 2.0,
                points: 11,
            }),
            allocated_slope_upper_bound: Some(8.0),
            settled_checkpoint_samples: 11,
            checkpoint_failures: Vec::new(),
            totals: Totals {
                calls_set_up: 10,
                calls_torn_down: 10,
                packets_sent: 100,
                packets_received: 99,
                packets_expected: 100,
                packets_lost: 1,
                delivery_sent: 100,
                delivery_received: 99,
                ..Totals::default()
            },
            canary: Totals::default(),
            registries_peak: Registries {
                sessions: 8,
                ..Registries::default()
            },
            shapes: vec![ShapeReport {
                shape: Shape::Relay,
                totals: Totals {
                    calls_set_up: 10,
                    ..Totals::default()
                },
            }],
            baseline: ProcessStats {
                allocated_bytes: 20 << 20,
                resident_bytes: 0,
                open_descriptors: 30,
                descriptors_readable: true,
                threads: 12,
                threads_readable: true,
            },
            after_drain: ProcessStats {
                allocated_bytes: 21 << 20,
                resident_bytes: 0,
                open_descriptors: 31,
                descriptors_readable: true,
                threads: 12,
                threads_readable: true,
            },
            registries_after_drain: Registries::default(),
            failure_examples: if passed {
                Vec::new()
            } else {
                vec!["relay: offer: refused".into()]
            },
            samples: Vec::new(),
        }
    }

    #[test]
    fn durations_read_as_a_clock() {
        assert_eq!(clock(45.0), "45s");
        assert_eq!(clock(725.0), "12m05s");
        assert_eq!(clock(14_400.0), "4h00m00s");
        assert_eq!(clock(-3.0), "0s");
    }

    #[test]
    fn byte_counts_pick_a_binary_unit() {
        assert_eq!(bytes(512), "512.0 B");
        assert_eq!(bytes(20 << 20), "20.0 MiB");
        assert_eq!(bytes(3 << 30), "3.0 GiB");
    }

    #[test]
    fn a_passing_summary_leads_with_the_verdict_and_marks_each_criterion() {
        let text = report(true).to_text();
        assert!(text.starts_with("=== siphon-rtp soak: PASS ==="), "{text}");
        assert_eq!(text.matches("  PASS  ").count(), 2);
        assert!(!text.contains("  FAIL  "));
        assert!(!text.contains("first failures"));
    }

    #[test]
    fn a_failing_summary_marks_the_failed_criterion_and_lists_examples() {
        let text = report(false).to_text();
        assert!(text.starts_with("=== siphon-rtp soak: FAIL ==="), "{text}");
        assert!(text.contains("  FAIL  0 failed calls"));
        assert!(text.contains("first failures:\n  relay: offer: refused"));
    }

    #[test]
    fn a_warmup_warning_is_printed_under_the_header() {
        let mut with_warning = report(true);
        with_warning.plan.warmup_warning = Some("the 360s warm-up is short".into());
        let text = with_warning.to_text();
        assert!(
            text.contains("shapes: relay, conference\nwarning: the 360s warm-up is short\n"),
            "{text}"
        );
        assert!(!report(true).to_text().contains("warning:"));
    }

    #[test]
    fn the_summary_shows_the_slope_and_the_memory_endpoints() {
        let text = report(true).to_text();
        assert!(
            text.contains(
                "allocated slope +900.0 B/min (standard error 150.0) over 21 drained checkpoints"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "allocated slope +4.5 B/min (standard error 2.0) over the later 11 of them"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "allocated slope 95% upper bound +8.0 B/min, the lower of the two (the verdict)"
            ),
            "{text}"
        );
        assert!(
            text.contains("allocated slope under load +12.5 B/min (standard error 3.0) over 43 steady samples (information only)"),
            "{text}"
        );
        assert!(text.contains("20.0 MiB before the soak, 21.0 MiB after the drain"));
        assert!(text.contains("descriptors 30 -> 31"));
    }

    #[test]
    fn the_json_names_the_verdict_and_every_section() {
        let json = report(false).to_json().expect("json");
        let value: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert_eq!(value["verdict"], "FAIL");
        assert_eq!(value["passed"], false);
        for key in [
            "plan",
            "criteria",
            "allocated_fit",
            "checkpoint_fit",
            "checkpoint_samples",
            "settled_checkpoint_fit",
            "allocated_slope_upper_bound",
            "settled_checkpoint_samples",
            "checkpoint_failures",
            "totals",
            "canary",
            "registries_peak",
            "shapes",
            "baseline",
            "after_drain",
            "registries_after_drain",
            "samples",
        ] {
            assert!(value.get(key).is_some(), "{key} missing from the report");
        }
        assert_eq!(value["shapes"][0]["shape"], "relay");
    }
}
