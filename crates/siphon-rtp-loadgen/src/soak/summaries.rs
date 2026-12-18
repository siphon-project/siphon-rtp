//! The engine's own end-of-call accounting, collected off its event stream.
//!
//! A phone sees only what the engine sends it, and the engine numbers its egress stream itself, so a
//! datagram the engine refuses or cannot decode leaves no gap for any phone to count. The engine
//! says so in its [`Event::CallSummary`]: each leg's `packets_dropped` is the datapath's count of
//! datagrams the engine refused on that leg (source gate, latch, SRTP authentication, and the rest of
//! what "counting and logging every refused datagram" covers). The soak registers as the control
//! client, drains the event stream in its own task, and files each summary under its call id for the
//! call's runner to collect (the draining task is spawned where the engine's receiver is created).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use siphon_rtp_proto::Event;

/// How often a waiter looks for a summary that has not arrived yet.
const POLL: Duration = Duration::from_millis(20);

/// Datagrams the engine dropped, per ended call.
#[derive(Default)]
pub struct SummaryLog {
    dropped: Mutex<HashMap<String, u64>>,
}

impl SummaryLog {
    /// File one event. Anything but a call summary is ignored.
    pub fn observe(&self, event: &Event) {
        let Event::CallSummary { call_id, legs, .. } = event else {
            return;
        };
        let dropped = legs.iter().map(|leg| leg.packets_dropped).sum();
        if let Ok(mut table) = self.dropped.lock() {
            table.insert(call_id.clone(), dropped);
        }
    }

    /// Take the summary of `call_id`, if it has arrived.
    pub fn take(&self, call_id: &str) -> Option<u64> {
        self.dropped.lock().ok()?.remove(call_id)
    }

    /// Wait up to `within` for the summary of `call_id`.
    pub async fn wait_for(&self, call_id: &str, within: Duration) -> Option<u64> {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            if let Some(dropped) = self.take(call_id) {
                return Some(dropped);
            }
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// Summaries still waiting to be collected. A leak probe for the harness itself.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.dropped.lock().map_or(0, |table| table.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use siphon_rtp_proto::LegSummary;

    fn leg(dropped: u64) -> LegSummary {
        LegSummary {
            tag: "tag".into(),
            codec: None,
            packets_in: 100,
            bytes_in: 0,
            packets_out: 100,
            bytes_out: 0,
            packets_dropped: dropped,
            packets_dropped_by_reason: Default::default(),
            ssrc: None,
            packets_lost: None,
            loss_percent: None,
            jitter_ms: None,
            rtt_ms: None,
            mos_average: None,
            mos_min: None,
            mos_max: None,
            mos_basis: None,
            text: None,
            video: None,
            local_address: None,
            remote_address: None,
            egress_ssrc: None,
            payload_type: None,
            media_started_at_unix_ms: None,
        }
    }

    fn summary(call_id: &str, legs: Vec<LegSummary>) -> Event {
        Event::CallSummary {
            call_id: call_id.into(),
            reason: "delete".into(),
            duration_ms: 1000,
            started_at_unix_ms: None,
            ended_at_unix_ms: None,
            legs,
        }
    }

    #[test]
    fn a_summary_files_the_drops_of_all_its_legs_under_the_call() {
        let log = SummaryLog::default();
        log.observe(&summary("call-a", vec![leg(2), leg(3)]));
        assert_eq!(log.pending(), 1);
        assert_eq!(log.take("call-a"), Some(5));
        assert_eq!(log.take("call-a"), None, "collected once");
        assert_eq!(log.pending(), 0);
    }

    #[test]
    fn other_events_and_unknown_calls_are_ignored() {
        let log = SummaryLog::default();
        log.observe(&Event::Unknown);
        assert_eq!(log.pending(), 0);
        assert_eq!(log.take("never"), None);
    }

    #[tokio::test]
    async fn a_waiter_collects_a_summary_that_arrives_late() {
        let log = std::sync::Arc::new(SummaryLog::default());
        let waiting = {
            let log = std::sync::Arc::clone(&log);
            tokio::spawn(async move { log.wait_for("late", Duration::from_secs(5)).await })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        log.observe(&summary("late", vec![leg(7)]));
        assert_eq!(waiting.await.expect("join"), Some(7));
    }

    #[tokio::test]
    async fn a_summary_that_never_arrives_times_out_as_none() {
        let log = SummaryLog::default();
        assert_eq!(
            log.wait_for("missing", Duration::from_millis(100)).await,
            None
        );
    }
}
