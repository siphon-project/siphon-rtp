//! Puts one capture's records back in timestamp order before they are written.
//!
//! A capture is fed by several media actors (each party's ingress, the egress toward each, a
//! crypto bridge's copies), and each stamps its packet when it sees it and then queues it. Two
//! actors race to the one queue, so a packet stamped earlier can be queued after a later one: the
//! file would step back in time (measured on loopback: up to about 2 ms, routinely tens to hundreds
//! of microseconds). A reader that assumes a pcap goes forward in time, a merge by timestamp among
//! them, then misplaces it.
//!
//! The buffer holds records in a min-heap and lets one go when a record stamped
//! [`REORDER_WINDOW_MICROS`] later has arrived, or when the wall clock is that far past its stamp
//! (a spool capture's stamps are Unix-epoch microseconds): either way nothing still able to
//! overtake it is pending, and a call that goes quiet (on hold, one-way) still has its last packets
//! on disk, and a failing disk still noticed, within the window. What is left when the capture
//! ends is released in order. A record that arrives after something newer
//! than it was already released (later than the window) is still written, next, and counted.

use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;

use siphon_rtp_media::pcap::CapturedPacket;

/// How far behind the newest stamp a record may arrive and still be put in its place. Two orders of
/// magnitude over the largest inversion measured: it covers a media actor descheduled for a while,
/// and costs only the records of the last tenth of a second held in memory (about 20 per stream
/// at 50 packets a second, both directions).
pub const REORDER_WINDOW_MICROS: u64 = 100_000;

struct Held {
    timestamp_micros: u64,
    /// Arrival order, so records with the same stamp keep the order they were queued in.
    arrival: u64,
    record: CapturedPacket,
}

impl PartialEq for Held {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Held {}

impl PartialOrd for Held {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Held {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.timestamp_micros, self.arrival).cmp(&(other.timestamp_micros, other.arrival))
    }
}

/// See the module documentation.
#[derive(Default)]
pub struct ReorderBuffer {
    heap: BinaryHeap<Reverse<Held>>,
    arrivals: u64,
    newest_micros: u64,
    released_micros: Option<u64>,
    late: u64,
}

impl ReorderBuffer {
    /// Take a record in.
    pub fn push(&mut self, record: CapturedPacket) {
        let timestamp_micros = record.timestamp_micros;
        if self
            .released_micros
            .is_some_and(|released| timestamp_micros < released)
        {
            self.late += 1;
        }
        self.newest_micros = self.newest_micros.max(timestamp_micros);
        self.heap.push(Reverse(Held {
            timestamp_micros,
            arrival: self.arrivals,
            record,
        }));
        self.arrivals += 1;
    }

    /// The oldest record, if nothing still to come can be older than it: a record a window newer
    /// has arrived, or `now_micros` (wall clock, Unix-epoch microseconds) is a window past it.
    pub fn pop_ready(&mut self, now_micros: u64) -> Option<CapturedPacket> {
        let oldest = self.heap.peek()?.0.timestamp_micros;
        if oldest.saturating_add(REORDER_WINDOW_MICROS) > self.newest_micros.max(now_micros) {
            return None;
        }
        self.pop()
    }

    /// The oldest record whatever the window: the capture has ended and nothing more comes.
    pub fn pop(&mut self) -> Option<CapturedPacket> {
        let Reverse(held) = self.heap.pop()?;
        self.released_micros = Some(
            self.released_micros
                .map_or(held.timestamp_micros, |released| {
                    released.max(held.timestamp_micros)
                }),
        );
        Some(held.record)
    }

    /// Records that arrived after something newer had already been released (beyond the window),
    /// and so were written out of order.
    pub fn late(&self) -> u64 {
        self.late
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.heap.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(tag: u8, timestamp_micros: u64) -> CapturedPacket {
        CapturedPacket::new(
            "203.0.113.5:40000".parse().expect("addr"),
            "198.51.100.1:20000".parse().expect("addr"),
            bytes::Bytes::from(vec![0x80, 0x00, 0x00, tag]),
            timestamp_micros,
        )
    }

    fn tag(record: &CapturedPacket) -> u8 {
        record.payload[3]
    }

    fn drain(buffer: &mut ReorderBuffer) -> Vec<u8> {
        std::iter::from_fn(|| buffer.pop())
            .map(|record| tag(&record))
            .collect()
    }

    #[test]
    fn nothing_is_ready_until_a_record_a_full_window_newer_arrives() {
        let mut buffer = ReorderBuffer::default();
        buffer.push(record(0, 1_000));
        buffer.push(record(1, 1_000 + REORDER_WINDOW_MICROS - 1));
        assert!(
            buffer.pop_ready(0).is_none(),
            "one microsecond short of the window"
        );
        buffer.push(record(2, 1_000 + REORDER_WINDOW_MICROS));
        assert_eq!(buffer.pop_ready(0).map(|record| tag(&record)), Some(0));
        assert!(
            buffer.pop_ready(0).is_none(),
            "the next one is inside the window"
        );
        assert_eq!(buffer.len(), 2);
    }

    #[test]
    fn records_inside_the_window_come_out_in_timestamp_order() {
        let mut buffer = ReorderBuffer::default();
        for (tag, timestamp) in [(1, 2_000), (0, 0), (3, 21_900), (2, 20_000), (4, 40_000)] {
            buffer.push(record(tag, timestamp));
        }
        assert_eq!(drain(&mut buffer), vec![0, 1, 2, 3, 4]);
        assert_eq!(buffer.late(), 0);
    }

    #[test]
    fn equal_stamps_keep_their_arrival_order() {
        let mut buffer = ReorderBuffer::default();
        for tag in [7, 3, 9] {
            buffer.push(record(tag, 5_000));
        }
        assert_eq!(drain(&mut buffer), vec![7, 3, 9]);
    }

    #[test]
    fn a_record_later_than_the_window_is_still_written_and_counted() {
        let mut buffer = ReorderBuffer::default();
        buffer.push(record(0, 0));
        buffer.push(record(1, 2 * REORDER_WINDOW_MICROS));
        buffer.push(record(3, 4 * REORDER_WINDOW_MICROS));
        assert_eq!(buffer.pop_ready(0).map(|record| tag(&record)), Some(0));
        assert_eq!(buffer.pop_ready(0).map(|record| tag(&record)), Some(1));
        assert!(buffer.pop_ready(0).is_none());
        // older than what was already released: it cannot go in its place any more
        buffer.push(record(2, REORDER_WINDOW_MICROS));
        assert_eq!(buffer.late(), 1);
        assert_eq!(
            buffer.pop_ready(0).map(|record| tag(&record)),
            Some(2),
            "written next, never dropped"
        );
        assert_eq!(drain(&mut buffer), vec![3]);
    }

    #[test]
    fn a_record_older_than_the_newest_but_not_yet_overtaken_is_not_late() {
        let mut buffer = ReorderBuffer::default();
        buffer.push(record(0, 50_000));
        buffer.push(record(1, 10_000));
        assert_eq!(buffer.late(), 0, "nothing was released yet");
        assert_eq!(drain(&mut buffer), vec![1, 0]);
    }

    #[test]
    fn a_quiet_call_releases_its_last_record_once_the_clock_is_a_window_past_it() {
        let mut buffer = ReorderBuffer::default();
        let stamp = 1_700_000_000_000_000;
        buffer.push(record(0, stamp));
        buffer.push(record(1, stamp + 20_000));
        assert!(buffer
            .pop_ready(stamp + REORDER_WINDOW_MICROS - 1)
            .is_none());
        assert_eq!(
            buffer
                .pop_ready(stamp + REORDER_WINDOW_MICROS)
                .map(|record| tag(&record)),
            Some(0)
        );
        assert!(buffer.pop_ready(stamp + REORDER_WINDOW_MICROS).is_none());
        assert_eq!(
            buffer
                .pop_ready(stamp + 20_000 + REORDER_WINDOW_MICROS)
                .map(|record| tag(&record)),
            Some(1),
            "nothing newer ever came: the clock alone lets it go"
        );
    }

    #[test]
    fn a_clock_behind_the_stamps_holds_nothing_back_that_a_newer_record_releases() {
        let mut buffer = ReorderBuffer::default();
        buffer.push(record(0, 1_000));
        buffer.push(record(1, 1_000 + REORDER_WINDOW_MICROS));
        assert_eq!(buffer.pop_ready(0).map(|record| tag(&record)), Some(0));
    }

    #[test]
    fn an_empty_buffer_has_nothing_to_release() {
        let mut buffer = ReorderBuffer::default();
        assert!(buffer.pop_ready(u64::MAX).is_none());
        assert!(buffer.pop().is_none());
    }
}
