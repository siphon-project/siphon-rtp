//! Running totals of what the soak's calls did, kept per shape so a failure names the topology.
//!
//! Counters are `AtomicU64` bumped once per finished call: slots run concurrently and the sampler
//! reads them mid-run, and a call-granular update keeps contention nil next to the media it follows.

use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

use super::call::CallReport;
use super::shape::Shape;

/// A snapshot of one set of counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Totals {
    /// Calls the engine accepted through offer, answer and (for DTLS) the handshake.
    pub calls_set_up: u64,
    /// Calls the engine deleted cleanly.
    pub calls_torn_down: u64,
    /// Calls that failed to set up.
    pub failed_setups: u64,
    /// Calls whose teardown the engine refused.
    pub failed_teardowns: u64,
    /// Calls with a leg that sent frames and got (almost) none back.
    pub silent_calls: u64,
    /// Media packets the phones sent.
    pub packets_sent: u64,
    /// Media packets the phones received and decoded.
    pub packets_received: u64,
    /// Frames a phone could not encode, seal, unseal, parse or decode.
    pub failed_frames: u64,
    /// Packets lost by sequence gap in received streams (RFC 3550 §A.3).
    pub packets_lost: u64,
    /// Packets the received streams should have carried: the denominator of loss.
    pub packets_expected: u64,
    /// Datagrams the engine itself refused or failed to decode: frames it dropped before numbering
    /// its egress stream, which no phone can see as a gap.
    pub engine_refusals: u64,
    /// Frames the sending phones put on the wire in two-party calls.
    pub delivery_sent: u64,
    /// Of those, the frames that reached the far phone (per direction, never more than were sent).
    pub delivery_received: u64,
    /// Call slots whose task panicked: a panic is a failed call, and the slot is gone for good.
    pub panicked_slots: u64,
}

impl Totals {
    /// Calls that failed in any way the soak asserts on.
    #[must_use]
    pub fn failed_calls(&self) -> u64 {
        self.failed_setups + self.failed_teardowns + self.silent_calls + self.panicked_slots
    }

    /// Fraction of frames sent that never reached the far phone, or `None` when nothing was sent.
    #[must_use]
    pub fn delivery_loss_ratio(&self) -> Option<f64> {
        (self.delivery_sent > 0).then(|| {
            1.0 - self.delivery_received.min(self.delivery_sent) as f64 / self.delivery_sent as f64
        })
    }

    /// Fraction of expected packets that were lost, or `None` when no stream was measured.
    #[must_use]
    pub fn loss_ratio(&self) -> Option<f64> {
        (self.packets_expected > 0)
            .then_some(self.packets_lost as f64 / self.packets_expected as f64)
    }

    /// Add another snapshot into this one.
    pub fn add(&mut self, other: &Self) {
        self.calls_set_up += other.calls_set_up;
        self.calls_torn_down += other.calls_torn_down;
        self.failed_setups += other.failed_setups;
        self.failed_teardowns += other.failed_teardowns;
        self.silent_calls += other.silent_calls;
        self.packets_sent += other.packets_sent;
        self.packets_received += other.packets_received;
        self.failed_frames += other.failed_frames;
        self.packets_lost += other.packets_lost;
        self.packets_expected += other.packets_expected;
        self.engine_refusals += other.engine_refusals;
        self.delivery_sent += other.delivery_sent;
        self.delivery_received += other.delivery_received;
        self.panicked_slots += other.panicked_slots;
    }
}

/// The live counters of one shape.
#[derive(Default)]
struct ShapeTally {
    calls_set_up: AtomicU64,
    calls_torn_down: AtomicU64,
    failed_setups: AtomicU64,
    failed_teardowns: AtomicU64,
    silent_calls: AtomicU64,
    packets_sent: AtomicU64,
    packets_received: AtomicU64,
    failed_frames: AtomicU64,
    packets_lost: AtomicU64,
    packets_expected: AtomicU64,
    engine_refusals: AtomicU64,
    delivery_sent: AtomicU64,
    delivery_received: AtomicU64,
}

impl ShapeTally {
    fn record(&self, report: &CallReport) {
        let bump = |counter: &AtomicU64, by: u64| counter.fetch_add(by, Ordering::Relaxed);
        if report.setup_failure.is_some() {
            bump(&self.failed_setups, 1);
            return;
        }
        bump(&self.calls_set_up, 1);
        if report.teardown_failure.is_some() {
            bump(&self.failed_teardowns, 1);
        } else {
            bump(&self.calls_torn_down, 1);
        }
        if !report.silent_legs.is_empty() {
            bump(&self.silent_calls, 1);
        }
        bump(&self.packets_sent, report.counters.sent);
        bump(&self.packets_received, report.counters.received);
        bump(&self.failed_frames, report.counters.failed_frames);
        bump(&self.packets_lost, report.counters.lost);
        bump(&self.packets_expected, report.counters.expected);
        bump(&self.engine_refusals, report.engine.refusals());
        bump(&self.delivery_sent, report.delivery.sent);
        bump(&self.delivery_received, report.delivery.received);
    }

    fn snapshot(&self) -> Totals {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        Totals {
            calls_set_up: read(&self.calls_set_up),
            calls_torn_down: read(&self.calls_torn_down),
            failed_setups: read(&self.failed_setups),
            failed_teardowns: read(&self.failed_teardowns),
            silent_calls: read(&self.silent_calls),
            packets_sent: read(&self.packets_sent),
            packets_received: read(&self.packets_received),
            failed_frames: read(&self.failed_frames),
            packets_lost: read(&self.packets_lost),
            packets_expected: read(&self.packets_expected),
            engine_refusals: read(&self.engine_refusals),
            delivery_sent: read(&self.delivery_sent),
            delivery_received: read(&self.delivery_received),
            panicked_slots: 0,
        }
    }
}

/// Per-shape counters for the whole soak.
#[derive(Default)]
pub struct Tallies {
    shapes: [ShapeTally; Shape::ALL.len()],
    panicked_slots: AtomicU64,
}

impl Tallies {
    /// Fold one finished call in.
    pub fn record(&self, shape: Shape, report: &CallReport) {
        self.shapes[shape.index()].record(report);
    }

    /// Note a call slot whose task panicked.
    pub fn record_panicked_slot(&self) {
        self.panicked_slots.fetch_add(1, Ordering::Relaxed);
    }

    /// Totals across every shape, plus the slots that panicked (which belong to no shape).
    #[must_use]
    pub fn totals(&self) -> Totals {
        let mut total = Totals::default();
        for tally in &self.shapes {
            total.add(&tally.snapshot());
        }
        total.panicked_slots += self.panicked_slots.load(Ordering::Relaxed);
        total
    }

    /// Totals for one shape.
    #[must_use]
    pub fn of(&self, shape: Shape) -> Totals {
        self.shapes[shape.index()].snapshot()
    }
}

#[cfg(test)]
mod tests {
    use super::super::call::{EndToEnd, EngineCounters};
    use super::super::peer::PeerCounters;
    use super::*;

    fn clean(sent: u64, received: u64) -> CallReport {
        CallReport {
            counters: PeerCounters {
                sent,
                received,
                expected: received,
                ..PeerCounters::default()
            },
            ..CallReport::default()
        }
    }

    #[test]
    fn engine_refusals_and_end_to_end_delivery_are_tallied_per_call() {
        let tallies = Tallies::default();
        let mut report = clean(100, 100);
        report.engine = EngineCounters {
            decode_errors: 3,
            payload_refusals: 2,
            datagrams_dropped: 1,
        };
        report.delivery = EndToEnd {
            sent: 100,
            received: 90,
        };
        tallies.record(Shape::TranscodeOpus, &report);
        let totals = tallies.totals();
        assert_eq!(totals.engine_refusals, 6);
        assert_eq!((totals.delivery_sent, totals.delivery_received), (100, 90));
        assert!((totals.delivery_loss_ratio().expect("measured") - 0.1).abs() < 1e-12);
    }

    #[test]
    fn delivery_loss_is_absent_with_nothing_sent_and_never_negative() {
        assert_eq!(Totals::default().delivery_loss_ratio(), None);
        let over = Totals {
            delivery_sent: 10,
            delivery_received: 12,
            ..Totals::default()
        };
        assert_eq!(over.delivery_loss_ratio(), Some(0.0));
    }

    #[test]
    fn a_panicked_slot_is_a_failed_call_that_belongs_to_no_shape() {
        let tallies = Tallies::default();
        tallies.record_panicked_slot();
        tallies.record_panicked_slot();
        assert_eq!(tallies.totals().panicked_slots, 2);
        assert_eq!(tallies.totals().failed_calls(), 2);
        assert_eq!(tallies.of(Shape::Relay).panicked_slots, 0);
    }

    #[test]
    fn a_clean_call_counts_as_set_up_and_torn_down() {
        let tallies = Tallies::default();
        tallies.record(Shape::Relay, &clean(100, 98));
        let relay = tallies.of(Shape::Relay);
        assert_eq!(relay.calls_set_up, 1);
        assert_eq!(relay.calls_torn_down, 1);
        assert_eq!(relay.failed_calls(), 0);
        assert_eq!((relay.packets_sent, relay.packets_received), (100, 98));
        assert_eq!(tallies.of(Shape::Conference), Totals::default());
    }

    #[test]
    fn a_failed_setup_carries_no_media_and_is_one_failed_call() {
        let tallies = Tallies::default();
        let mut report = clean(50, 50);
        report.setup_failure = Some("refused".into());
        tallies.record(Shape::SdesToPlain, &report);
        let totals = tallies.totals();
        assert_eq!(totals.failed_setups, 1);
        assert_eq!(totals.calls_set_up, 0);
        assert_eq!(
            totals.packets_sent, 0,
            "a call that never started has no media"
        );
        assert_eq!(totals.failed_calls(), 1);
    }

    #[test]
    fn a_failed_teardown_and_a_silent_leg_each_fail_the_call() {
        let tallies = Tallies::default();
        let mut torn = clean(10, 10);
        torn.teardown_failure = Some("delete refused".into());
        tallies.record(Shape::Relay, &torn);
        let mut silent = clean(10, 0);
        silent.silent_legs.push("callee".into());
        tallies.record(Shape::Relay, &silent);
        let relay = tallies.of(Shape::Relay);
        assert_eq!(relay.calls_set_up, 2);
        assert_eq!(relay.calls_torn_down, 1);
        assert_eq!(relay.failed_teardowns, 1);
        assert_eq!(relay.silent_calls, 1);
        assert_eq!(relay.failed_calls(), 2);
    }

    #[test]
    fn totals_sum_every_shape() {
        let tallies = Tallies::default();
        tallies.record(Shape::Relay, &clean(10, 10));
        tallies.record(Shape::Conference, &clean(20, 20));
        tallies.record(Shape::DtlsToPlain, &clean(30, 30));
        assert_eq!(tallies.totals().packets_sent, 60);
        assert_eq!(tallies.totals().calls_set_up, 3);
    }

    #[test]
    fn loss_is_a_ratio_of_expected_and_absent_with_no_measured_stream() {
        let mut totals = Totals::default();
        assert_eq!(totals.loss_ratio(), None);
        totals.packets_expected = 200;
        totals.packets_lost = 3;
        assert_eq!(totals.loss_ratio(), Some(0.015));
    }

    #[test]
    fn tallies_are_safe_to_bump_from_many_threads() {
        let tallies = std::sync::Arc::new(Tallies::default());
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let tallies = std::sync::Arc::clone(&tallies);
                std::thread::spawn(move || {
                    for _ in 0..250 {
                        tallies.record(Shape::Relay, &clean(2, 2));
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().expect("join");
        }
        let relay = tallies.of(Shape::Relay);
        assert_eq!(relay.calls_set_up, 1000);
        assert_eq!(relay.packets_sent, 2000);
    }
}
