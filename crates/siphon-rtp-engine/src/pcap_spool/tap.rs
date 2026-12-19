//! The point where one accepted media datagram becomes a queued pcap record.
//!
//! A [`CaptureSink`] is one capture's shared state: the bounded queue to its writer, the payload
//! policy, the wall-clock anchor and the drop count. A [`CaptureTap`] is a sink plus the engine
//! endpoint a stream arrives on, which is the destination stamped in the synthetic headers. Both of
//! a call's directions, its text stream and its companion RTCP share one sink, so the file is one
//! timeline and one set of counters.
//!
//! The tap never waits: a full queue loses the packet and counts it (late media is worthless, and a
//! stalled disk must never back-pressure a call), and a closed sink costs one relaxed load.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use siphon_rtp_li::clock::WallClockAnchor;
use siphon_rtp_media::pcap::{classify, rtp_header_end, CapturedPacket, PacketClass};
use siphon_rtp_proto::{CapturePayload, CapturePayloadPolicy};

/// Engine-wide capture counters, read by `/metrics`.
#[derive(Debug, Default)]
pub struct PcapTotals {
    /// Records written to capture files.
    pub packets_written: AtomicU64,
    /// Records lost because a capture's queue was full.
    pub packets_dropped: AtomicU64,
    /// Capture files closed and renamed to their final name.
    pub files_finalized: AtomicU64,
}

/// One capture's shared state. See the module documentation.
pub struct CaptureSink {
    sender: flume::Sender<CapturedPacket>,
    policy: CapturePayloadPolicy,
    /// Anchors the datapath receive clock to the wall clock on the first packet, so the file's
    /// timestamps are real dates while the spacing between packets stays the receive clock's.
    anchor: OnceLock<WallClockAnchor>,
    closed: AtomicBool,
    dropped: AtomicU64,
    totals: Arc<PcapTotals>,
}

impl CaptureSink {
    /// A sink queuing to `sender` under `policy`.
    #[must_use]
    pub fn new(
        sender: flume::Sender<CapturedPacket>,
        policy: CapturePayloadPolicy,
        totals: Arc<PcapTotals>,
    ) -> Arc<Self> {
        Arc::new(Self {
            sender,
            policy,
            anchor: OnceLock::new(),
            closed: AtomicBool::new(false),
            dropped: AtomicU64::new(0),
            totals,
        })
    }

    /// Stop accepting packets: a tap still held by an actor becomes inert.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }

    /// Whether the sink stopped accepting packets.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    /// Packets lost to a full queue so far.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    fn offer(&self, packet: CapturedPacket) {
        match self.sender.try_send(packet) {
            Ok(()) => {}
            Err(flume::TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                self.totals.packets_dropped.fetch_add(1, Ordering::Relaxed);
            }
            Err(flume::TrySendError::Disconnected(_)) => self.close(),
        }
    }
}

impl std::fmt::Debug for CaptureSink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CaptureSink")
            .field("closed", &self.is_closed())
            .field("dropped", &self.dropped())
            .finish_non_exhaustive()
    }
}

fn now_micros() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX)
        })
}

/// A [`CaptureSink`] for one stream of one call.
#[derive(Clone, Debug)]
pub struct CaptureTap {
    // One pointer wide: the tap sits in every media direction, and those are copied around a lot.
    inner: Arc<TapInner>,
}

#[derive(Debug)]
struct TapInner {
    sink: Arc<CaptureSink>,
    /// The engine endpoint the stream arrives on: the destination of its synthetic headers.
    local: SocketAddr,
    /// Whether the stream is the RFC 4103 text stream, which carries no audio.
    text: bool,
}

impl CaptureTap {
    /// A tap for a voice stream arriving on `local`.
    #[must_use]
    pub fn audio(sink: Arc<CaptureSink>, local: SocketAddr) -> Self {
        Self {
            inner: Arc::new(TapInner {
                sink,
                local,
                text: false,
            }),
        }
    }

    /// A tap for the text stream arriving on `local`.
    #[must_use]
    pub fn text(sink: Arc<CaptureSink>, local: SocketAddr) -> Self {
        Self {
            inner: Arc::new(TapInner {
                sink,
                local,
                text: true,
            }),
        }
    }

    /// A tap into the same capture and stream kind for a different engine endpoint: the one a
    /// stream is sent from rather than arrives on.
    #[must_use]
    pub fn at(&self, local: SocketAddr) -> Self {
        Self {
            inner: Arc::new(TapInner {
                sink: self.inner.sink.clone(),
                local,
                text: self.inner.text,
            }),
        }
    }

    /// Whether the capture this tap feeds has ended.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.sink.is_closed()
    }

    /// Offer one accepted, decrypted datagram that reached the engine at `arrival_micros` on the
    /// datapath's receive clock. `telephone_event` is the stream's negotiated RFC 4733 payload type.
    pub fn offer(
        &self,
        source: SocketAddr,
        arrival_micros: u64,
        data: &[u8],
        telephone_event: Option<u8>,
    ) {
        if self.inner.sink.is_closed() {
            return;
        }
        let anchor = self
            .inner
            .sink
            .anchor
            .get_or_init(|| WallClockAnchor::anchored_now(arrival_micros));
        let (seconds, nanoseconds) = anchor.timestamp(arrival_micros);
        let wall_micros = u64::from(seconds) * 1_000_000 + u64::from(nanoseconds) / 1_000;
        self.queue(source, self.inner.local, wall_micros, data, telephone_event);
    }

    /// Offer one datagram the engine is sending onward, as it is sent: from this tap's local
    /// endpoint to `destination`, stamped with the wall clock now. `data` is the plaintext RTP or
    /// RTCP packet (before any SRTP protection). `telephone_event` is the payload type the
    /// receiver knows RFC 4733 events by.
    pub fn offer_sent(&self, destination: SocketAddr, data: &[u8], telephone_event: Option<u8>) {
        if self.inner.sink.is_closed() {
            return;
        }
        self.queue(
            self.inner.local,
            destination,
            now_micros(),
            data,
            telephone_event,
        );
    }

    /// [`Self::offer`] for a datagram that arrives with no receive-clock reading (a copy taken off a
    /// crypto bridge): stamped with the wall clock now.
    pub fn offer_now(&self, source: SocketAddr, data: &[u8], telephone_event: Option<u8>) {
        if self.inner.sink.is_closed() {
            return;
        }
        self.queue(
            source,
            self.inner.local,
            now_micros(),
            data,
            telephone_event,
        );
    }

    /// Offer one datagram with its whole address pair and the wall clock it was handled at: what a
    /// crypto bridge saw, which knows both ends of the hop itself.
    pub fn offer_between(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        wall_micros: u64,
        data: &[u8],
        telephone_event: Option<u8>,
    ) {
        if self.inner.sink.is_closed() {
            return;
        }
        self.queue(source, destination, wall_micros, data, telephone_event);
    }

    fn queue(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        wall_micros: u64,
        data: &[u8],
        telephone_event: Option<u8>,
    ) {
        let class = classify(data, telephone_event, self.inner.text);
        let mode = match class {
            // Control reports carry no payload content: kept whole whatever the policy says.
            PacketClass::Rtcp => CapturePayload::Full,
            PacketClass::Dtmf => self.inner.sink.policy.dtmf,
            PacketClass::Text => self.inner.sink.policy.text,
            PacketClass::Audio => self.inner.sink.policy.audio,
        };
        let kept = match mode {
            CapturePayload::Full => data.len(),
            CapturePayload::HeaderOnly => rtp_header_end(data),
        };
        self.inner.sink.offer(
            CapturedPacket::new(
                source,
                destination,
                Bytes::copy_from_slice(data),
                wall_micros,
            )
            .keeping(kept),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(text: &str) -> SocketAddr {
        text.parse().expect("address")
    }

    fn rtp(payload_type: u8) -> Vec<u8> {
        let mut packet = vec![
            0x80,
            payload_type,
            0,
            1,
            0,
            0,
            0,
            160,
            0xde,
            0xad,
            0xbe,
            0xef,
        ];
        packet.extend_from_slice(&[0x55; 160]);
        packet
    }

    fn sink(
        policy: CapturePayloadPolicy,
        depth: usize,
    ) -> (Arc<CaptureSink>, flume::Receiver<CapturedPacket>) {
        let (sender, receiver) = flume::bounded(depth);
        (CaptureSink::new(sender, policy, Arc::default()), receiver)
    }

    #[test]
    fn each_kind_is_kept_as_the_policy_says() {
        let (sink, receiver) = sink(CapturePayloadPolicy::default(), 16);
        let tap = CaptureTap::audio(sink, address("198.51.100.1:20000"));
        let source = address("203.0.113.5:40000");
        tap.offer(source, 1_000, &rtp(0), Some(101));
        tap.offer(source, 2_000, &rtp(101), Some(101));
        tap.offer(source, 3_000, &rtp(13), Some(101));
        let report = [
            0x80, 0xc8, 0, 6, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0,
        ];
        tap.offer(source, 4_000, &report, Some(101));
        let kept: Vec<usize> = receiver
            .try_iter()
            .map(|packet| packet.kept_len())
            .collect();
        // Default policy: audio and comfort noise header only, telephone events and RTCP whole.
        assert_eq!(kept, vec![12, 172, 12, report.len()]);
    }

    #[test]
    fn a_text_tap_keeps_the_text_stream_per_the_text_policy() {
        let policy = CapturePayloadPolicy {
            text: CapturePayload::HeaderOnly,
            ..CapturePayloadPolicy::default()
        };
        let (sink, receiver) = sink(policy, 4);
        let tap = CaptureTap::text(sink, address("198.51.100.1:20010"));
        tap.offer(address("203.0.113.5:40010"), 1, &rtp(98), None);
        assert_eq!(receiver.try_recv().expect("record").kept_len(), 12);
    }

    #[test]
    fn timestamps_are_wall_clock_anchored_on_the_first_packet() {
        let (sink, receiver) = sink(CapturePayloadPolicy::default(), 4);
        let tap = CaptureTap::audio(sink, address("198.51.100.1:20000"));
        let before = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_micros() as u64;
        // A receive clock far from real time, as a monotonic since-boot clock is.
        tap.offer(address("203.0.113.5:1"), 5_000_000, &rtp(0), None);
        tap.offer(address("203.0.113.5:1"), 5_020_000, &rtp(0), None);
        let first = receiver.try_recv().expect("first");
        let second = receiver.try_recv().expect("second");
        assert!(
            first.timestamp_micros >= before,
            "a real date, not since-boot"
        );
        assert_eq!(
            second.timestamp_micros - first.timestamp_micros,
            20_000,
            "receive-clock spacing"
        );
    }

    #[test]
    fn a_full_queue_loses_the_packet_and_counts_it() {
        let totals = Arc::new(PcapTotals::default());
        let (sender, receiver) = flume::bounded(1);
        let sink = CaptureSink::new(sender, CapturePayloadPolicy::default(), totals.clone());
        let tap = CaptureTap::audio(sink.clone(), address("198.51.100.1:20000"));
        for arrival in 0..4 {
            tap.offer(address("203.0.113.5:1"), arrival, &rtp(0), None);
        }
        assert_eq!(sink.dropped(), 3);
        assert_eq!(totals.packets_dropped.load(Ordering::Relaxed), 3);
        assert_eq!(receiver.len(), 1);
    }

    #[test]
    fn a_closed_sink_takes_nothing() {
        let (sink, receiver) = sink(CapturePayloadPolicy::default(), 4);
        let tap = CaptureTap::audio(sink.clone(), address("198.51.100.1:20000"));
        sink.close();
        tap.offer(address("203.0.113.5:1"), 1, &rtp(0), None);
        tap.offer_now(address("203.0.113.5:1"), &rtp(0), None);
        assert!(receiver.try_recv().is_err());
        assert_eq!(sink.dropped(), 0, "a closed sink is not a drop");
    }

    #[test]
    fn a_vanished_writer_closes_the_sink() {
        let (sink, receiver) = sink(CapturePayloadPolicy::default(), 4);
        let tap = CaptureTap::audio(sink.clone(), address("198.51.100.1:20000"));
        drop(receiver);
        tap.offer(address("203.0.113.5:1"), 1, &rtp(0), None);
        assert!(sink.is_closed());
    }
}
