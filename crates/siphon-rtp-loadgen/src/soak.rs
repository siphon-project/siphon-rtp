//! Soak mode: hours of call churn against the real engine, ending in a leak verdict.
//!
//! The capacity harness answers "how many calls does a node carry". This answers the question the
//! 0.31.0 release gate asks instead: **does the engine give everything back?** It holds `calls`
//! concurrent calls for hours, every call a full lifecycle (offer, answer, real media for a hold
//! time, delete), spread over the topologies a PBX core builds ([`shape::Shape`]). Every few minutes
//! it records jemalloc's live bytes, every per-call registry, the descriptor table and the call and
//! packet counters. Every `drain_interval` it also pauses new calls, lets the live ones finish, waits
//! for every registry to read 0 and records a drained checkpoint: that is the reading the flatness
//! verdict rests on, because `allocated` read under load swings with whichever calls happen to be up.
//! At the end it stops new calls, lets the live ones finish, and judges:
//!
//! - every registry is back to zero,
//! - jemalloc `allocated` is flat at steady state: a least-squares slope through readings taken at
//!   drained checkpoints, whose one-sided 95% upper bound is under a threshold,
//! - no call failed to set up, to tear down, or to carry media,
//! - no frame failed to decode, and loss is within a bar,
//! - every shape in the mix actually ran, and the descriptor table came back.
//!
//! # What it is not
//!
//! It drives the engine over the UDP-loopback datapath, in process, from synthetic phones on
//! loopback. It does **not** exercise XDP, a NIC, real network impairment, or real endpoints'
//! signalling quirks; and the control surface is the engine's in-process API, not the TCP front-ends.
//! A clean soak is evidence the engine's state machine does not leak under churn; it is not a claim
//! about production traffic.
//!
//! As with the capacity harness, wall-clock time is deliberate here: hold times, sampling and drain
//! are wall-clock questions, so none of this is driven off a logical clock.

pub mod call;
pub mod fit;
pub mod peer;
pub mod process;
pub mod run;
pub mod shape;
pub mod summaries;
pub mod summary;
pub mod tally;
pub mod verdict;

use std::time::Duration;

use crate::runner::{FileDescriptorBudget, LoadgenError};

pub use run::run_soak;
pub use shape::{Shape, ShapeMix};
pub use summary::SoakReport;
pub use verdict::{Sample, Thresholds};

/// The shortest warm-up after which the engine's per-call tables have mostly stopped growing. Its
/// hash maps never shrink and a shard grows each time its own occupancy reaches a new peak, so with
/// fresh keys on every call `allocated` climbs at first and levels off; on a 4 h run with 100 calls
/// the slope through the drained checkpoints was still over 1 KiB/min 45 min in. A shorter warm-up
/// is allowed (a quick run is still worth having) but its flatness verdict reads that fill.
pub const FILL_WARMUP: Duration = Duration::from_secs(30 * 60);

/// What to run.
#[derive(Debug, Clone)]
pub struct SoakPlan {
    /// Concurrent calls held for the whole run. A conference room is one call occupying several seats.
    pub calls: usize,
    /// How long calls are churned, before the drain.
    pub duration: Duration,
    /// Mean hold time of one call. Each call holds for this, jittered by +/-25% so teardowns do not
    /// synchronise into waves.
    pub hold: Duration,
    /// Time between samples.
    pub sample_interval: Duration,
    /// Time between drained checkpoints: new calls pause, the live ones finish, every registry must
    /// read 0, `allocated` is read, and churn resumes. The flatness verdict is judged on these
    /// readings only.
    pub drain_interval: Duration,
    /// Time before the steady state begins: the engine's tables fill, shards are first touched, and
    /// that bounded growth must not read as a leak.
    pub warmup: Duration,
    /// Which shapes, in what proportion.
    pub mix: ShapeMix,
    /// Seats in a conference room (at least 2).
    pub conference_seats: usize,
    /// The bars the run is judged against.
    pub thresholds: Thresholds,
    /// How long the live calls get to finish after churn stops.
    pub drain_timeout: Duration,
    /// How long the registries get to reach zero once every call has finished.
    pub settle_timeout: Duration,
    /// Seed of the hold-time jitter, so a run can be repeated.
    pub seed: u64,
    /// Engine runtime worker threads. `None` uses Tokio's default.
    pub workers: Option<usize>,
    /// A deliberate fault, to prove the criteria bite. `None` in any real run.
    pub fault: Option<peer::Fault>,
}

impl Default for SoakPlan {
    fn default() -> Self {
        Self {
            calls: 50,
            duration: Duration::from_secs(4 * 3600),
            hold: Duration::from_secs(30),
            sample_interval: Duration::from_secs(300),
            drain_interval: Duration::from_secs(600),
            warmup: Duration::from_secs(30 * 60),
            mix: ShapeMix::standard(),
            conference_seats: 4,
            thresholds: Thresholds::default(),
            drain_timeout: Duration::from_secs(120),
            settle_timeout: Duration::from_secs(30),
            seed: 0x5eed,
            workers: None,
            fault: None,
        }
    }
}

impl SoakPlan {
    /// Refuse a plan that cannot produce a verdict, before any call is made: a four-hour run that
    /// discovers at hour four it has too few samples to judge is the failure this exists to prevent.
    pub fn validate(&self) -> Result<(), LoadgenError> {
        self.validate_shape()?;
        let needed_descriptors = self.descriptors_needed();
        let budget = FileDescriptorBudget {
            soft_limit: FileDescriptorBudget::for_calls(0).soft_limit,
            required: needed_descriptors,
        };
        if budget.is_exceeded() {
            return Err(LoadgenError::InvalidPlan(format!(
                "{} concurrent calls need about {needed_descriptors} file descriptors but the soft \
                 limit is {}; raise it (ulimit -n)",
                self.calls,
                budget
                    .soft_limit
                    .map_or_else(|| "unknown".to_owned(), |limit| limit.to_string())
            )));
        }
        Ok(())
    }

    /// The checks that depend only on the plan, not on the host it runs on.
    pub fn validate_shape(&self) -> Result<(), LoadgenError> {
        let invalid = |reason: String| Err(LoadgenError::InvalidPlan(reason));
        if self.calls == 0 {
            return invalid("--calls must be at least 1".into());
        }
        if self.mix.is_empty() {
            return invalid("the call mix is empty".into());
        }
        if self.conference_seats < 2 {
            return invalid("a conference needs at least 2 seats".into());
        }
        if self.hold < Duration::from_millis(200) {
            return invalid("--soak-hold must be at least 200 ms".into());
        }
        if self.sample_interval.is_zero() {
            return invalid("--soak-sample-interval must be positive".into());
        }
        if self.warmup >= self.duration {
            return invalid(format!(
                "the warm-up ({:?}) must be shorter than the soak ({:?})",
                self.warmup, self.duration
            ));
        }
        // Count the ticks the sampler will really fire, not an interval's worth of arithmetic: a
        // plan can land every tick just off the warm-up boundary and look fine on paper.
        let steady = self.scheduled_steady_samples();
        if steady < self.thresholds.min_steady_samples {
            return invalid(format!(
                "the sampler fires {steady} times between the end of the {:?} warm-up and the end of \
                 the {:?} soak at one sample per {:?}, fewer than the {} a flatness verdict needs; \
                 lengthen the soak or shorten the warm-up or the interval",
                self.warmup,
                self.duration,
                self.sample_interval,
                self.thresholds.min_steady_samples
            ));
        }
        if self.thresholds.max_slope_bytes_per_minute < 0.0 || self.thresholds.max_loss_ratio < 0.0
        {
            return invalid("thresholds must not be negative".into());
        }
        self.validate_checkpoints()
    }

    /// A warning when the warm-up is shorter than [`FILL_WARMUP`], for the run's header and report.
    #[must_use]
    pub fn warmup_warning(&self) -> Option<String> {
        (self.warmup < FILL_WARMUP).then(|| {
            format!(
                "the {:?} warm-up is shorter than {:?}: the engine's per-call tables are still \
                 filling, so the allocated slope reads that fill and a FAIL on it is not evidence of \
                 a leak; use --soak-warmup 30m or longer for a release gate",
                self.warmup, FILL_WARMUP
            )
        })
    }

    /// The checks on the drained checkpoints the flatness verdict rests on.
    fn validate_checkpoints(&self) -> Result<(), LoadgenError> {
        let invalid = |reason: String| Err(LoadgenError::InvalidPlan(reason));
        if self.drain_interval.is_zero() {
            return invalid("--soak-drain-interval must be positive".into());
        }
        if self.drain_interval >= self.duration {
            return invalid(format!(
                "the drain interval ({:?}) must be shorter than the soak ({:?})",
                self.drain_interval, self.duration
            ));
        }
        // A checkpoint pauses new calls and waits out the longest hold; an interval no longer than
        // that leaves no churn between two checkpoints, and the run would measure only idle.
        if self.drain_interval < self.checkpoint_margin() {
            return invalid(format!(
                "the drain interval ({:?}) must be at least {:?} (twice the hold) so calls churn \
                 between two checkpoints",
                self.drain_interval,
                self.checkpoint_margin()
            ));
        }
        let steady = self.scheduled_steady_checkpoints();
        if steady < self.thresholds.min_checkpoints.max(3) {
            return invalid(format!(
                "only {steady} drained checkpoints fit between the end of the {:?} warm-up and the \
                 end of the {:?} soak at one per {:?}, fewer than the {} a flatness verdict needs; \
                 lengthen the soak, shorten the warm-up or the drain interval",
                self.warmup,
                self.duration,
                self.drain_interval,
                self.thresholds.min_checkpoints.max(3)
            ));
        }
        Ok(())
    }

    /// How long a checkpoint can take before its reading lands: the longest hold (the mean, jittered
    /// by up to +25%) plus the settle, bounded here as twice the hold. A checkpoint that starts
    /// closer than this to the end of the soak may be cut off by it.
    fn checkpoint_margin(&self) -> Duration {
        self.hold.saturating_mul(2)
    }

    /// The longest one churn window plus one checkpoint can take: the next checkpoint starts a full
    /// drain interval after the previous one resumed new calls, so checkpoints are spaced by at
    /// least this much in the worst case.
    fn checkpoint_period(&self) -> Duration {
        self.drain_interval.saturating_add(self.checkpoint_margin())
    }

    /// Checkpoints that can be certain to start while churn runs: each waits a full interval after
    /// the previous one resumed calls, and takes up to the margin itself, so the count is the soak
    /// over interval plus margin (a fast checkpoint may fit one more).
    #[must_use]
    pub fn scheduled_checkpoints(&self) -> usize {
        usize::try_from(self.duration.as_nanos() / self.checkpoint_period().as_nanos().max(1))
            .unwrap_or(usize::MAX)
    }

    /// Of those, the ones certain to complete before the stop (each one's reading lands by the end
    /// of its period) and to land after the warm-up: the readings the flatness fit can use.
    #[must_use]
    pub fn scheduled_steady_checkpoints(&self) -> usize {
        let interval = self.drain_interval.as_nanos();
        if interval == 0 {
            return 0;
        }
        // Checkpoint k reads by k * (interval + margin) at the latest.
        let completing = self.duration.as_nanos() / self.checkpoint_period().as_nanos();
        // Checkpoints k * interval (at the earliest) for k >= 1 that start before the warm-up ends.
        let warming = self.warmup.as_nanos().div_ceil(interval).saturating_sub(1);
        usize::try_from(completing.saturating_sub(warming)).unwrap_or(usize::MAX)
    }

    /// Samples the sampler fires while churn runs: one at the start and then one per interval, each
    /// tick strictly before the stop. A tick that lands exactly on the stop races it and is not
    /// counted, which is the conservative reading.
    #[must_use]
    pub fn scheduled_samples(&self) -> usize {
        ticks_before(self.duration, self.sample_interval)
    }

    /// Of those, the ones at or after the end of the warm-up: the samples the flatness fit can use.
    #[must_use]
    pub fn scheduled_steady_samples(&self) -> usize {
        self.scheduled_samples()
            .saturating_sub(ticks_before(self.warmup, self.sample_interval))
    }

    /// Descriptors the heaviest shape in the mix holds per call, times the calls held, with headroom.
    #[must_use]
    pub fn descriptors_needed(&self) -> u64 {
        // A two-party call: four engine endpoints plus two phones. A conference seat: its engine
        // endpoints (RTP + RTCP) plus its phone, for each seat and the newcomer that joins mid-call.
        let seats = self.conference_seats as u64 + 1;
        let per_call = if self.mix.shapes().contains(&Shape::Conference) {
            (4 * seats).max(6)
        } else {
            6
        };
        (self.calls as u64)
            .saturating_mul(per_call)
            .saturating_add(256)
    }
}

/// How many multiples `0, interval, 2 * interval, ...` fall strictly before `limit`.
fn ticks_before(limit: Duration, interval: Duration) -> usize {
    let interval = interval.as_nanos();
    if interval == 0 {
        return 0;
    }
    usize::try_from(limit.as_nanos().div_ceil(interval)).unwrap_or(usize::MAX)
}

/// Parse `4h`, `90m`, `30s`, `1500ms` or a bare number of seconds.
pub fn parse_duration(text: &str) -> Result<Duration, LoadgenError> {
    let text = text.trim();
    let bad = || {
        LoadgenError::InvalidPlan(format!(
            "cannot read {text:?} as a duration (try 4h, 30m, 90s)"
        ))
    };
    let (number, unit) =
        match text.find(|character: char| !(character.is_ascii_digit() || character == '.')) {
            Some(split) => text.split_at(split),
            None => (text, "s"),
        };
    let value: f64 = number.parse().map_err(|_| bad())?;
    let seconds = match unit.trim() {
        "ms" => value / 1000.0,
        "s" | "" => value,
        "m" => value * 60.0,
        "h" => value * 3600.0,
        _ => return Err(bad()),
    };
    if !seconds.is_finite() || seconds < 0.0 {
        return Err(bad());
    }
    Ok(Duration::from_secs_f64(seconds))
}

/// A small xorshift generator for the hold-time jitter: the soak needs repeatable spread, not
/// randomness, and a seeded generator keeps a failing run reproducible without a new dependency.
#[derive(Debug, Clone)]
pub struct Jitter(u64);

impl Jitter {
    /// A generator from `seed`; a zero seed is nudged, as xorshift sticks at zero.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    /// The next value uniformly in `[0, 1)`.
    pub fn fraction(&mut self) -> f64 {
        // xorshift64* (Vigna): full-period, passes the usual statistical batteries for this use.
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let mixed = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D);
        (mixed >> 11) as f64 / (1u64 << 53) as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn short_plan() -> SoakPlan {
        SoakPlan {
            calls: 4,
            duration: Duration::from_secs(60),
            hold: Duration::from_secs(2),
            sample_interval: Duration::from_secs(5),
            drain_interval: Duration::from_secs(8),
            warmup: Duration::from_secs(10),
            ..SoakPlan::default()
        }
    }

    #[test]
    fn the_default_plan_is_a_four_hour_soak_that_validates() {
        let plan = SoakPlan::default();
        assert_eq!(plan.duration, Duration::from_secs(14_400));
        plan.validate_shape().expect("the default plan is runnable");
    }

    #[test]
    fn a_plan_without_enough_steady_state_for_a_fit_is_refused_up_front() {
        let plan = SoakPlan {
            duration: Duration::from_secs(30),
            warmup: Duration::from_secs(20),
            ..short_plan()
        };
        let error = plan.validate_shape().expect_err("too short").to_string();
        assert!(error.contains("fewer than the 4"), "{error}");
    }

    #[test]
    fn a_warmup_that_swallows_the_whole_soak_is_refused() {
        let plan = SoakPlan {
            warmup: Duration::from_secs(60),
            ..short_plan()
        };
        assert!(plan.validate_shape().is_err());
    }

    #[test]
    fn degenerate_plans_are_refused() {
        for plan in [
            SoakPlan {
                calls: 0,
                ..short_plan()
            },
            SoakPlan {
                conference_seats: 1,
                ..short_plan()
            },
            SoakPlan {
                hold: Duration::from_millis(50),
                ..short_plan()
            },
            SoakPlan {
                sample_interval: Duration::ZERO,
                ..short_plan()
            },
            SoakPlan {
                mix: ShapeMix::weighted(&[]),
                ..short_plan()
            },
        ] {
            assert!(plan.validate_shape().is_err(), "{plan:?}");
        }
    }

    #[test]
    fn a_plan_that_just_fits_four_steady_samples_is_accepted() {
        // Ticks at 10, 15, 20, 25 s fall before the stop at 30 s. A 0.5 s hold keeps the checkpoint
        // period at 3 s, so enough checkpoints still fit after the warm-up.
        let plan = SoakPlan {
            duration: Duration::from_secs(30),
            hold: Duration::from_millis(500),
            drain_interval: Duration::from_secs(2),
            ..short_plan()
        };
        assert_eq!(plan.scheduled_steady_samples(), 4);
        plan.validate_shape().expect("four samples fit");
    }

    #[test]
    fn a_tick_that_lands_on_the_stop_does_not_count_toward_the_minimum() {
        // The tick at 25 s races the stop at 25 s, so only 10, 15 and 20 s are certain: three. The
        // old interval arithmetic accepted this plan.
        let plan = SoakPlan {
            duration: Duration::from_secs(25),
            ..short_plan()
        };
        assert_eq!(plan.scheduled_steady_samples(), 3);
        let error = plan
            .validate_shape()
            .expect_err("one sample short")
            .to_string();
        assert!(error.contains("fires 3 times"), "{error}");
    }

    #[test]
    fn samples_are_counted_from_the_start_and_split_at_the_warmup() {
        let plan = SoakPlan {
            duration: Duration::from_secs(60),
            warmup: Duration::from_secs(10),
            sample_interval: Duration::from_secs(5),
            ..short_plan()
        };
        // Ticks at 0, 5, ..., 55: twelve, of which 10..=55 are steady.
        assert_eq!(plan.scheduled_samples(), 12);
        assert_eq!(plan.scheduled_steady_samples(), 10);
    }

    #[test]
    fn a_warmup_off_the_tick_grid_rounds_up_to_the_next_tick() {
        // Warm-up ends at 12 s with ticks every 5 s: the first steady tick is 15 s.
        let plan = SoakPlan {
            duration: Duration::from_secs(40),
            warmup: Duration::from_secs(12),
            sample_interval: Duration::from_secs(5),
            ..short_plan()
        };
        // Ticks 15, 20, 25, 30, 35.
        assert_eq!(plan.scheduled_steady_samples(), 5);
    }

    #[test]
    fn an_interval_longer_than_the_steady_window_yields_no_samples() {
        let plan = SoakPlan {
            duration: Duration::from_secs(60),
            warmup: Duration::from_secs(58),
            sample_interval: Duration::from_secs(30),
            ..short_plan()
        };
        assert_eq!(plan.scheduled_steady_samples(), 0);
        assert!(plan.validate_shape().is_err());
    }

    #[test]
    fn the_default_four_hour_plan_schedules_about_forty_steady_samples() {
        let plan = SoakPlan::default();
        // Ticks every 5 min from 30 min to just before 4 h: 42.
        assert_eq!(plan.scheduled_steady_samples(), 42);
        assert_eq!(plan.scheduled_samples(), 48);
    }

    #[test]
    fn the_descriptor_estimate_grows_with_conference_seats_only_when_conferences_run() {
        let with = SoakPlan {
            calls: 10,
            conference_seats: 6,
            mix: ShapeMix::weighted(&[(Shape::Conference, 1)]),
            ..short_plan()
        };
        let without = SoakPlan {
            mix: ShapeMix::weighted(&[(Shape::Relay, 1)]),
            ..with.clone()
        };
        assert_eq!(with.descriptors_needed(), 10 * 28 + 256);
        assert_eq!(without.descriptors_needed(), 10 * 6 + 256);
    }

    #[test]
    fn the_default_drain_interval_is_ten_minutes_and_leaves_nineteen_steady_checkpoints() {
        let plan = SoakPlan::default();
        assert_eq!(plan.drain_interval, Duration::from_secs(600));
        // A checkpoint can take twice the 30 s hold, so the worst-case period is 11 minutes: 21
        // checkpoints in four hours, the first two of them inside the 30 minute warm-up.
        assert_eq!(plan.scheduled_steady_checkpoints(), 19);
        assert_eq!(plan.scheduled_checkpoints(), 21);
    }

    #[test]
    fn a_warmup_shorter_than_the_fill_warns_and_the_default_does_not() {
        assert_eq!(SoakPlan::default().warmup_warning(), None);
        let at_the_fill = SoakPlan {
            warmup: FILL_WARMUP,
            ..SoakPlan::default()
        };
        assert_eq!(at_the_fill.warmup_warning(), None);
        let short = SoakPlan {
            warmup: Duration::from_secs(6 * 60),
            ..SoakPlan::default()
        };
        let warning = short.warmup_warning().expect("a warning");
        assert!(warning.contains("360s warm-up"), "{warning}");
        assert!(warning.contains("--soak-warmup 30m"), "{warning}");
    }

    #[test]
    fn a_zero_drain_interval_is_refused() {
        let plan = SoakPlan {
            drain_interval: Duration::ZERO,
            ..short_plan()
        };
        let error = plan.validate_shape().expect_err("zero").to_string();
        assert!(
            error.contains("--soak-drain-interval must be positive"),
            "{error}"
        );
    }

    #[test]
    fn a_drain_interval_as_long_as_the_soak_is_refused() {
        for interval in [60, 90] {
            let plan = SoakPlan {
                drain_interval: Duration::from_secs(interval),
                ..short_plan()
            };
            let error = plan.validate_shape().expect_err("too long").to_string();
            assert!(error.contains("shorter than the soak"), "{error}");
        }
    }

    #[test]
    fn a_drain_interval_with_no_room_to_churn_between_checkpoints_is_refused() {
        // Hold 2 s: a checkpoint waits out up to 2.5 s, so 3 s leaves no real churn. Twice the hold
        // is the floor.
        let plan = SoakPlan {
            drain_interval: Duration::from_secs(3),
            ..short_plan()
        };
        let error = plan.validate_shape().expect_err("no churn").to_string();
        assert!(error.contains("twice the hold"), "{error}");
        let plan = SoakPlan {
            drain_interval: Duration::from_secs(4),
            ..short_plan()
        };
        plan.validate_shape().expect("exactly twice the hold");
    }

    #[test]
    fn a_plan_with_too_few_checkpoints_after_the_warmup_is_refused() {
        // Checkpoints at 8, 16, ... 56 s; the stop margin (4 s) leaves 56 -> 7 completing, and the
        // warm-up (10 s) drops the one at 8 s: six. Stretch the interval until fewer than four fit.
        let plan = SoakPlan {
            drain_interval: Duration::from_secs(20),
            ..short_plan()
        };
        // 20, 40 complete in 56 s; the warm-up drops none (20 >= 10): two.
        assert_eq!(plan.scheduled_steady_checkpoints(), 2);
        let error = plan.validate_shape().expect_err("two").to_string();
        assert!(error.contains("only 2 drained checkpoints"), "{error}");
        assert!(error.contains("fewer than the 4"), "{error}");
    }

    #[test]
    fn checkpoints_before_the_warmup_ends_and_one_racing_the_stop_are_not_counted() {
        let plan = SoakPlan {
            duration: Duration::from_secs(60),
            warmup: Duration::from_secs(24),
            drain_interval: Duration::from_secs(8),
            ..short_plan()
        };
        // Each checkpoint follows a full 8 s of churn and takes up to the 4 s margin: a 12 s period,
        // so five are certain to read by 60 s; the earliest two start inside the 24 s warm-up.
        assert_eq!(plan.scheduled_checkpoints(), 5);
        assert_eq!(plan.scheduled_steady_checkpoints(), 3);
        let racing = SoakPlan {
            duration: Duration::from_secs(58),
            ..plan
        };
        // The fifth period ends at 60 s, past the stop at 58 s.
        assert_eq!(racing.scheduled_steady_checkpoints(), 2);
    }

    #[test]
    fn durations_parse_with_units_and_default_to_seconds() {
        assert_eq!(
            parse_duration("4h").expect("4h"),
            Duration::from_secs(14_400)
        );
        assert_eq!(
            parse_duration("90m").expect("90m"),
            Duration::from_secs(5400)
        );
        assert_eq!(parse_duration("30s").expect("30s"), Duration::from_secs(30));
        assert_eq!(parse_duration("45").expect("45"), Duration::from_secs(45));
        assert_eq!(
            parse_duration("1500ms").expect("ms"),
            Duration::from_millis(1500)
        );
        assert_eq!(
            parse_duration("0.5s").expect("fraction"),
            Duration::from_millis(500)
        );
        assert_eq!(
            parse_duration(" 2m ").expect("padded"),
            Duration::from_secs(120)
        );
    }

    #[test]
    fn malformed_durations_are_refused() {
        for text in ["", "h", "4x", "-3s", "abc", "1.2.3s", "4 hours"] {
            assert!(parse_duration(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn the_jitter_is_in_range_and_repeatable() {
        let mut first = Jitter::new(42);
        let mut second = Jitter::new(42);
        for _ in 0..1000 {
            let value = first.fraction();
            assert!((0.0..1.0).contains(&value));
            assert_eq!(value, second.fraction());
        }
        assert_ne!(Jitter::new(1).fraction(), Jitter::new(2).fraction());
        assert!(
            (0.0..1.0).contains(&Jitter::new(0).fraction()),
            "a zero seed still works"
        );
    }

    #[test]
    fn the_jitter_spreads_across_the_range() {
        let mut jitter = Jitter::new(7);
        let values: Vec<f64> = (0..2000).map(|_| jitter.fraction()).collect();
        let mean = values.iter().sum::<f64>() / values.len() as f64;
        assert!((mean - 0.5).abs() < 0.05, "mean {mean}");
        assert!(values.iter().any(|value| *value < 0.1));
        assert!(values.iter().any(|value| *value > 0.9));
    }
}
