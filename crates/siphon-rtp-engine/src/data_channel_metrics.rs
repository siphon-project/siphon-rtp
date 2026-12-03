//! Counters of the WebRTC data channels, shared by every leg and exposed by [`crate::metrics`]:
//! channel closes by reason, and messages and bytes by direction.
//!
//! Plain relaxed atomics: a leg's driver bumps them from its own task, the scrape reads them. Nothing
//! here is per packet beyond one add per message.

use std::sync::atomic::{AtomicU64, Ordering};

use siphon_rtp_proto::DataChannelCloseReason;

/// Which way a message went, relative to the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageDirection {
    /// From the peer to the engine.
    In,
    /// From the engine to the peer.
    Out,
}

/// The close reasons in exposition order, with the label each carries.
pub(crate) const CLOSE_REASONS: [(DataChannelCloseReason, &str); 6] = [
    (DataChannelCloseReason::Peer, "peer"),
    (DataChannelCloseReason::Local, "local"),
    (DataChannelCloseReason::Overflow, "overflow"),
    (DataChannelCloseReason::Rate, "rate"),
    (DataChannelCloseReason::TooLarge, "too_large"),
    (DataChannelCloseReason::AssociationLost, "association_lost"),
];

/// What the data channels of every leg have done since the engine started.
#[derive(Debug, Default)]
pub struct DataChannelMetrics {
    closes: [AtomicU64; 6],
    messages: [AtomicU64; 2],
    bytes: [AtomicU64; 2],
}

fn close_index(reason: DataChannelCloseReason) -> usize {
    CLOSE_REASONS
        .iter()
        .position(|(candidate, _)| *candidate == reason)
        .unwrap_or(CLOSE_REASONS.len() - 1)
}

const fn direction_index(direction: MessageDirection) -> usize {
    match direction {
        MessageDirection::In => 0,
        MessageDirection::Out => 1,
    }
}

impl DataChannelMetrics {
    /// Count one channel closed, reported to the controller, for `reason`.
    pub fn record_close(&self, reason: DataChannelCloseReason) {
        self.closes[close_index(reason)].fetch_add(1, Ordering::Relaxed);
    }

    /// Count one message of `bytes` octets in `direction`.
    pub fn record_message(&self, direction: MessageDirection, bytes: usize) {
        let index = direction_index(direction);
        self.messages[index].fetch_add(1, Ordering::Relaxed);
        self.bytes[index].fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// Channels closed for `reason` so far.
    #[must_use]
    pub fn closes(&self, reason: DataChannelCloseReason) -> u64 {
        self.closes[close_index(reason)].load(Ordering::Relaxed)
    }

    /// Messages carried in `direction` so far.
    #[must_use]
    pub fn messages(&self, direction: MessageDirection) -> u64 {
        self.messages[direction_index(direction)].load(Ordering::Relaxed)
    }

    /// Message bytes carried in `direction` so far.
    #[must_use]
    pub fn bytes(&self, direction: MessageDirection) -> u64 {
        self.bytes[direction_index(direction)].load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_close_reason_has_its_own_counter() {
        let metrics = DataChannelMetrics::default();
        for (reason, _) in CLOSE_REASONS {
            assert_eq!(metrics.closes(reason), 0);
        }
        for (position, (reason, _)) in CLOSE_REASONS.iter().enumerate() {
            for _ in 0..=position {
                metrics.record_close(*reason);
            }
        }
        for (position, (reason, _)) in CLOSE_REASONS.iter().enumerate() {
            assert_eq!(metrics.closes(*reason), position as u64 + 1, "{reason:?}");
        }
    }

    #[test]
    fn messages_and_bytes_are_counted_per_direction() {
        let metrics = DataChannelMetrics::default();
        metrics.record_message(MessageDirection::In, 10);
        metrics.record_message(MessageDirection::In, 5);
        metrics.record_message(MessageDirection::Out, 7);
        assert_eq!(metrics.messages(MessageDirection::In), 2);
        assert_eq!(metrics.bytes(MessageDirection::In), 15);
        assert_eq!(metrics.messages(MessageDirection::Out), 1);
        assert_eq!(metrics.bytes(MessageDirection::Out), 7);
    }

    #[test]
    fn the_close_labels_are_the_wire_names_of_the_reasons() {
        for (reason, label) in CLOSE_REASONS {
            let wire = serde_json::to_string(&reason).expect("serializes");
            assert_eq!(wire, format!("\"{label}\""));
        }
    }

    #[test]
    fn counters_are_safe_to_bump_from_several_threads() {
        let metrics = std::sync::Arc::new(DataChannelMetrics::default());
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let metrics = metrics.clone();
                std::thread::spawn(move || {
                    for _ in 0..1000 {
                        metrics.record_message(MessageDirection::In, 2);
                        metrics.record_close(DataChannelCloseReason::Peer);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().expect("thread");
        }
        assert_eq!(metrics.messages(MessageDirection::In), 4000);
        assert_eq!(metrics.bytes(MessageDirection::In), 8000);
        assert_eq!(metrics.closes(DataChannelCloseReason::Peer), 4000);
    }
}
