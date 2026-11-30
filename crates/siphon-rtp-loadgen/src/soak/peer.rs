//! A synthetic phone: one UDP socket that sends real codec frames and decodes what comes back.
//!
//! The soak's whole claim is that every call shape *runs media*, so a peer does not replay a canned
//! byte pattern. It encodes a tone through the engine's own encoder for the leg's negotiated codec
//! (the codec crate's factory, never a reimplementation), wraps it in RTP (RFC 3550 §5.1), seals it
//! under the leg's SRTP keys when the leg is secure (RFC 3711), and on the way back unseals, checks
//! the RTP header, and decodes the payload with the matching decoder. A frame the peer could not
//! unseal, parse or decode is a **failed frame**; a gap in the received sequence numbers is **loss**
//! (RFC 3550 §A.3). Those are the two numbers the soak's pass/fail criteria are built from.

use std::net::{Ipv4Addr, SocketAddr};

use siphon_rtp_codec::factory::{decoder_for, encoder_for, CodecSpec};
use siphon_rtp_codec::{Decoder, Encoder};
use siphon_rtp_srtp::leg::{is_rtcp, PacketKind, SecureLeg};
use tokio::net::UdpSocket;

use crate::runner::LoadgenError;

/// Fixed RTP header length, no CSRCs, no extension (RFC 3550 §5.1).
const RTP_HEADER_LEN: usize = 12;
/// Datagram receive buffer. Matches the datapath's own `MAX_DATAGRAM`.
const RECEIVE_BUFFER_LEN: usize = 2048;
/// Largest decoded frame a peer will see: 120 ms of stereo at 48 kHz (Opus's ceiling).
const DECODE_BUFFER_SAMPLES: usize = 5760 * 2;
/// Largest encoded payload one frame produces.
const PAYLOAD_BUFFER_LEN: usize = 1500 - RTP_HEADER_LEN;
/// Peak amplitude of the synthesised tone, well clear of clipping in every codec.
const TONE_AMPLITUDE: f64 = 6000.0;

/// A deliberate fault, for proving the soak's criteria bite. A gate that has only ever been shown a
/// healthy engine has not been shown to fail, so the harness can break itself on purpose and the
/// tests (and `--soak-inject-fault` on a soak host) check that the verdict goes red.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Every `every`th Opus frame a phone sends is malformed (RFC 6716 §3.2.5: a code 3 packet whose
    /// frame count is zero). The engine cannot decode it and drops it *before* it advances its egress
    /// sequence, so the far phone sees a gapless stream: only the engine's own counters and the
    /// sent-against-received tally can tell.
    CorruptOpusFrames {
        /// One frame in this many is corrupted.
        every: u32,
    },
    /// The call with this number panics. A panicked slot must read as a failed call, not vanish.
    PanicAtCall {
        /// The call number (the soak's running index) that panics.
        call: u64,
    },
}

impl Fault {
    /// Parse a `--soak-inject-fault` value: `corrupt-opus[=N]` or `panic-call[=N]`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (name, value) = match text.split_once('=') {
            Some((name, value)) => (name, Some(value.parse::<u64>().ok()?)),
            None => (text, None),
        };
        match name {
            "corrupt-opus" => Some(Self::CorruptOpusFrames {
                every: u32::try_from(value.unwrap_or(10))
                    .ok()
                    .filter(|every| *every > 0)?,
            }),
            "panic-call" => Some(Self::PanicAtCall {
                call: value.unwrap_or(5),
            }),
            _ => None,
        }
    }
}

/// The payload of a malformed Opus packet: TOC 0x03 (code 3, an arbitrary number of frames) followed
/// by a frame-count byte of zero, which RFC 6716 §3.2.5 forbids.
const MALFORMED_OPUS: [u8; 2] = [0x03, 0x00];

/// A continuous sine, so a stateful codec (ACELP, SILK) sees the speech-like, phase-coherent input it
/// is built for rather than a discontinuity at every frame boundary.
struct Tone {
    phase: f64,
    step: f64,
}

impl Tone {
    fn new(frequency_hz: f64, sample_rate_hz: u32) -> Self {
        Self {
            phase: 0.0,
            step: std::f64::consts::TAU * frequency_hz / f64::from(sample_rate_hz.max(1)),
        }
    }

    fn fill(&mut self, frame: &mut [i16]) {
        for sample in frame {
            *sample = (self.phase.sin() * TONE_AMPLITUDE) as i16;
            self.phase += self.step;
            if self.phase >= std::f64::consts::TAU {
                self.phase -= std::f64::consts::TAU;
            }
        }
    }
}

/// Received-stream accounting by RFC 3550 §A.1: the extended highest sequence number against the
/// packets actually counted. Reordered and duplicate packets count as received without moving the
/// highest, so only a real gap reads as loss.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SequenceTracker {
    base: Option<u16>,
    highest: u16,
    cycles: u32,
    received: u64,
}

impl SequenceTracker {
    /// Account one arrival.
    pub fn observe(&mut self, sequence: u16) {
        self.received += 1;
        if self.base.is_none() {
            self.base = Some(sequence);
            self.highest = sequence;
            return;
        }
        // RFC 3550 §A.1: a forward step of less than half the sequence space is progress (and a wrap
        // when the number went down); anything else is a late or duplicate packet.
        let forward = sequence.wrapping_sub(self.highest);
        if forward != 0 && forward < 0x8000 {
            if sequence < self.highest {
                self.cycles += 1;
            }
            self.highest = sequence;
        }
    }

    /// Packets the sender should have delivered, from the first sequence seen to the highest.
    #[must_use]
    pub fn expected(&self) -> u64 {
        match self.base {
            None => 0,
            Some(base) => {
                (u64::from(self.cycles) << 16) + u64::from(self.highest) - u64::from(base) + 1
            }
        }
    }

    /// Packets counted.
    #[must_use]
    pub fn received(&self) -> u64 {
        self.received
    }

    /// Packets the gaps account for.
    #[must_use]
    pub fn lost(&self) -> u64 {
        self.expected().saturating_sub(self.received)
    }
}

/// What one peer saw over its life.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerCounters {
    /// Media packets handed to the socket.
    pub sent: u64,
    /// Media packets received, unsealed, parsed and decoded.
    pub received: u64,
    /// Frames that could not be encoded, sealed, unsealed, parsed or decoded.
    pub failed_frames: u64,
    /// Packets lost by sequence gap in the received stream (RFC 3550 §A.3).
    pub lost: u64,
    /// Packets the received stream should have carried (the denominator of loss).
    pub expected: u64,
    /// RTCP packets received. Counted and otherwise ignored: the soak drives media, not reports.
    pub rtcp: u64,
    /// Datagrams that were neither RTP nor RTCP (a DTLS record, a STUN check).
    pub foreign: u64,
}

impl PeerCounters {
    /// Fold another peer's counters into this one.
    pub fn add(&mut self, other: &Self) {
        self.sent += other.sent;
        self.received += other.received;
        self.failed_frames += other.failed_frames;
        self.lost += other.lost;
        self.expected += other.expected;
        self.rtcp += other.rtcp;
        self.foreign += other.foreign;
    }
}

/// The send half: encoder, RTP numbering, and the reusable buffers a frame is built in.
struct Sender {
    payload_type: u8,
    ssrc: u32,
    encoder: Box<dyn Encoder>,
    tone: Tone,
    pcm: Vec<i16>,
    payload: Vec<u8>,
    packet: Vec<u8>,
    sealed: Vec<u8>,
    sequence: u16,
    timestamp: u32,
    timestamp_step: u32,
    first: bool,
    opus: bool,
    fault: Option<Fault>,
    frames: u32,
}

impl Sender {
    fn new(spec: &CodecSpec, ssrc: u32) -> Result<Self, LoadgenError> {
        let encoder = encoder_for(spec).map_err(|error| LoadgenError::Peer(error.to_string()))?;
        let params = encoder.params();
        let frame_values = encoder.frame_samples();
        // RFC 3550 §5.1: an initial timestamp and sequence that are not predictable. The SSRC is
        // already unique per peer, so derive both from it.
        let timestamp_step =
            (u64::from(encoder.rtp_clock_rate_hz()) * u64::from(spec.ptime_ms) / 1000) as u32;
        Ok(Self {
            payload_type: spec.payload_type,
            ssrc,
            tone: Tone::new(300.0 + f64::from(ssrc % 700), params.sample_rate_hz),
            pcm: vec![0; frame_values],
            payload: vec![0; PAYLOAD_BUFFER_LEN],
            packet: Vec::with_capacity(RECEIVE_BUFFER_LEN),
            sealed: Vec::with_capacity(RECEIVE_BUFFER_LEN),
            sequence: (ssrc >> 8) as u16,
            timestamp: ssrc.wrapping_mul(2_654_435_761),
            timestamp_step,
            first: true,
            opus: spec.is_opus(),
            fault: None,
            frames: 0,
            encoder,
        })
    }

    /// Encode the next tone frame and build its RTP packet into `self.packet`. `false` on an encode
    /// failure, which the caller counts as a failed frame.
    fn build(&mut self) -> bool {
        self.tone.fill(&mut self.pcm);
        let Ok(mut length) = self.encoder.encode(&self.pcm, &mut self.payload) else {
            return false;
        };
        self.frames = self.frames.wrapping_add(1);
        if let (Some(Fault::CorruptOpusFrames { every }), true) = (self.fault, self.opus) {
            if self.frames.is_multiple_of(every) {
                self.payload[..MALFORMED_OPUS.len()].copy_from_slice(&MALFORMED_OPUS);
                length = MALFORMED_OPUS.len();
            }
        }
        self.packet.clear();
        // RFC 3550 §5.1: version 2, no padding, no extension, no CSRC; the marker opens a talkspurt
        // (RFC 3551 §4.1).
        self.packet.push(0x80);
        self.packet
            .push(self.payload_type | if self.first { 0x80 } else { 0 });
        self.packet.extend_from_slice(&self.sequence.to_be_bytes());
        self.packet.extend_from_slice(&self.timestamp.to_be_bytes());
        self.packet.extend_from_slice(&self.ssrc.to_be_bytes());
        self.packet.extend_from_slice(&self.payload[..length]);
        self.first = false;
        self.sequence = self.sequence.wrapping_add(1);
        self.timestamp = self.timestamp.wrapping_add(self.timestamp_step);
        true
    }
}

/// The receive half: decoder, expected payload type and the loss tracker.
struct Receiver {
    payload_type: u8,
    decoder: Box<dyn Decoder>,
    pcm: Vec<i16>,
    sequence: SequenceTracker,
}

impl Receiver {
    fn new(spec: &CodecSpec) -> Result<Self, LoadgenError> {
        Ok(Self {
            payload_type: spec.payload_type,
            decoder: decoder_for(spec).map_err(|error| LoadgenError::Peer(error.to_string()))?,
            pcm: vec![0; DECODE_BUFFER_SAMPLES],
            sequence: SequenceTracker::default(),
        })
    }

    /// Validate and decode one RTP packet (already unsealed). `false` is a failed frame.
    fn accept_rtp(&mut self, packet: &[u8]) -> bool {
        // RFC 3550 §5.1: version 2; skip the CSRC list and any header extension to find the payload.
        let Some(&first) = packet.first() else {
            return false;
        };
        if packet.len() < RTP_HEADER_LEN || first >> 6 != 2 {
            return false;
        }
        let mut offset = RTP_HEADER_LEN + 4 * usize::from(first & 0x0F);
        if first & 0x10 != 0 {
            let Some(extension) = packet.get(offset + 2..offset + 4) else {
                return false;
            };
            offset += 4 + 4 * usize::from(u16::from_be_bytes([extension[0], extension[1]]));
        }
        let Some(payload) = packet.get(offset..) else {
            return false;
        };
        // The payload type the leg negotiated, and nothing else: a comfort-noise or event packet on
        // a leg that never agreed to one is the engine misrouting a frame.
        if packet[1] & 0x7F != self.payload_type {
            return false;
        }
        let sequence = u16::from_be_bytes([packet[2], packet[3]]);
        if self.decoder.decode(payload, &mut self.pcm).is_err() {
            return false;
        }
        self.sequence.observe(sequence);
        true
    }
}

/// One synthetic phone.
pub struct Peer {
    socket: UdpSocket,
    address: SocketAddr,
    destination: SocketAddr,
    sender: Sender,
    receiver: Receiver,
    crypto: Option<SecureLeg>,
    buffer: Vec<u8>,
    opened: Vec<u8>,
    counters: PeerCounters,
}

impl Peer {
    /// Bind a phone on loopback that speaks `spec` and will send to `destination`.
    ///
    /// `destination` is where the engine listens for this leg; it is learned from the control reply
    /// after the phone's own address has been signalled, so it is set with [`Self::aim_at`].
    pub async fn bind(spec: &CodecSpec, ssrc: u32) -> Result<Self, LoadgenError> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|error| LoadgenError::Bind(error.to_string()))?;
        let address = socket
            .local_addr()
            .map_err(|error| LoadgenError::Bind(error.to_string()))?;
        Ok(Self {
            socket,
            address,
            destination: address,
            sender: Sender::new(spec, ssrc)?,
            receiver: Receiver::new(spec)?,
            crypto: None,
            buffer: vec![0; RECEIVE_BUFFER_LEN],
            opened: Vec::with_capacity(RECEIVE_BUFFER_LEN),
            counters: PeerCounters::default(),
        })
    }

    /// The address this phone signals in its SDP.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Arm a deliberate fault on what this phone sends.
    pub fn inject(&mut self, fault: Fault) {
        self.sender.fault = Some(fault);
    }

    /// The engine address the phone sends to.
    #[must_use]
    pub fn destination(&self) -> SocketAddr {
        self.destination
    }

    /// Point the phone at the engine address it sends to.
    pub fn aim_at(&mut self, engine: SocketAddr) {
        self.destination = engine;
    }

    /// Key the leg: from now on frames are sealed on send and unsealed on receive.
    pub fn secure_with(&mut self, leg: SecureLeg) {
        self.crypto = Some(leg);
    }

    /// The raw socket, for a handshake that has to speak before media does.
    #[must_use]
    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// Send the next frame. A frame that cannot be encoded, sealed or written is a failed frame.
    pub async fn send_frame(&mut self) {
        if !self.sender.build() {
            self.counters.failed_frames += 1;
            return;
        }
        let datagram: &[u8] = match self.crypto.as_mut() {
            None => &self.sender.packet,
            Some(leg) => {
                self.sender.sealed.clear();
                if leg
                    .protect(&self.sender.packet, &mut self.sender.sealed)
                    .is_err()
                {
                    self.counters.failed_frames += 1;
                    return;
                }
                &self.sender.sealed
            }
        };
        match self.socket.send_to(datagram, self.destination).await {
            Ok(_) => self.counters.sent += 1,
            Err(_) => self.counters.failed_frames += 1,
        }
    }

    /// Take everything waiting on the socket without blocking.
    pub fn drain(&mut self) {
        while let Ok((length, _source)) = self.socket.try_recv_from(&mut self.buffer) {
            self.accept(length);
        }
    }

    /// Classify, unseal, validate and decode one datagram out of `self.buffer`.
    fn accept(&mut self, length: usize) {
        let datagram = &self.buffer[..length];
        // RFC 7983 §7: 128..=191 is RTP/RTCP. Anything else on a media port is a DTLS record or a
        // STUN check, which a handshake or ICE may legitimately interleave.
        if !datagram
            .first()
            .is_some_and(|byte| (128..=191).contains(byte))
        {
            self.counters.foreign += 1;
            return;
        }
        let packet: &[u8] = match self.crypto.as_mut() {
            None => {
                if is_rtcp(datagram) {
                    self.counters.rtcp += 1;
                    return;
                }
                datagram
            }
            Some(leg) => {
                self.opened.clear();
                match leg.unprotect(datagram, &mut self.opened) {
                    Ok(PacketKind::Rtp) => &self.opened,
                    Ok(PacketKind::Rtcp) => {
                        self.counters.rtcp += 1;
                        return;
                    }
                    Err(_) => {
                        self.counters.failed_frames += 1;
                        return;
                    }
                }
            }
        };
        if self.receiver.accept_rtp(packet) {
            self.counters.received += 1;
        } else {
            self.counters.failed_frames += 1;
        }
    }

    /// The peer's counters, with loss read off the received sequence numbers.
    #[must_use]
    pub fn counters(&self) -> PeerCounters {
        PeerCounters {
            lost: self.receiver.sequence.lost(),
            expected: self.receiver.sequence.expected(),
            ..self.counters
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pcmu() -> CodecSpec {
        CodecSpec::new(0, "PCMU", 8000, 1, 20)
    }

    #[test]
    fn a_gapless_run_loses_nothing() {
        let mut tracker = SequenceTracker::default();
        for sequence in 100..200u16 {
            tracker.observe(sequence);
        }
        assert_eq!(tracker.expected(), 100);
        assert_eq!(tracker.received(), 100);
        assert_eq!(tracker.lost(), 0);
    }

    #[test]
    fn a_missing_packet_is_one_lost() {
        let mut tracker = SequenceTracker::default();
        for sequence in [1u16, 2, 4, 5] {
            tracker.observe(sequence);
        }
        assert_eq!(tracker.expected(), 5);
        assert_eq!(tracker.lost(), 1);
    }

    #[test]
    fn the_sequence_wrap_is_not_loss() {
        let mut tracker = SequenceTracker::default();
        for sequence in [65_534u16, 65_535, 0, 1, 2] {
            tracker.observe(sequence);
        }
        assert_eq!(tracker.expected(), 5, "one cycle was completed");
        assert_eq!(tracker.lost(), 0);
    }

    #[test]
    fn a_reordered_or_duplicated_packet_is_not_loss() {
        let mut tracker = SequenceTracker::default();
        for sequence in [10u16, 11, 13, 12, 13, 14] {
            tracker.observe(sequence);
        }
        // Six arrivals over a five-packet range: the duplicate makes the count exceed the range, and
        // the saturating subtraction keeps that from reading as negative loss.
        assert_eq!(tracker.expected(), 5);
        assert_eq!(tracker.lost(), 0);
    }

    #[test]
    fn an_empty_tracker_expects_nothing() {
        let tracker = SequenceTracker::default();
        assert_eq!(
            (tracker.expected(), tracker.received(), tracker.lost()),
            (0, 0, 0)
        );
    }

    #[test]
    fn the_tone_is_continuous_across_frames() {
        let mut tone = Tone::new(440.0, 8000);
        let mut first = [0i16; 160];
        let mut second = [0i16; 160];
        tone.fill(&mut first);
        tone.fill(&mut second);
        // One step apart, the boundary samples differ by no more than any two neighbours inside a
        // frame: a phase reset would show as a jump.
        let inside = (first[1] - first[0]).unsigned_abs().max(1);
        let across = (second[0] - first[159]).unsigned_abs();
        assert!(across <= inside * 3, "boundary step {across} vs {inside}");
        assert!(first.iter().any(|sample| sample.abs() > 1000), "audible");
    }

    #[tokio::test]
    async fn a_built_g711_frame_is_a_well_formed_rtp_packet() {
        let mut sender = Sender::new(&pcmu(), 0x1234_5678).expect("sender");
        assert!(sender.build());
        let packet = &sender.packet;
        assert_eq!(packet.len(), RTP_HEADER_LEN + 160, "20 ms of G.711");
        assert_eq!(packet[0], 0x80, "version 2, nothing else");
        assert_eq!(
            packet[1], 0x80,
            "marker on the first packet, payload type 0"
        );
        assert_eq!(&packet[8..12], &0x1234_5678u32.to_be_bytes());
        let first_sequence = u16::from_be_bytes([packet[2], packet[3]]);
        let first_timestamp = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
        assert!(sender.build());
        assert_eq!(sender.packet[1], 0x00, "marker only on the first");
        assert_eq!(
            u16::from_be_bytes([sender.packet[2], sender.packet[3]]),
            first_sequence.wrapping_add(1)
        );
        assert_eq!(
            u32::from_be_bytes([
                sender.packet[4],
                sender.packet[5],
                sender.packet[6],
                sender.packet[7]
            ]),
            first_timestamp.wrapping_add(160),
            "160 samples per 20 ms at 8 kHz"
        );
    }

    #[test]
    fn an_opus_frame_advances_the_timestamp_on_the_48_khz_clock() {
        let spec = CodecSpec::new(111, "opus", 48_000, 2, 20);
        let sender = Sender::new(&spec, 7).expect("opus sender");
        assert_eq!(sender.timestamp_step, 960, "RFC 7587 §4.1: a 48 kHz clock");
    }

    #[tokio::test]
    async fn two_plain_peers_exchange_decodable_frames() {
        let mut left = Peer::bind(&pcmu(), 1).await.expect("left");
        let mut right = Peer::bind(&pcmu(), 2).await.expect("right");
        left.aim_at(right.address());
        right.aim_at(left.address());
        for _ in 0..10 {
            left.send_frame().await;
            right.send_frame().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        left.drain();
        right.drain();
        for counters in [left.counters(), right.counters()] {
            assert_eq!(counters.sent, 10);
            assert_eq!(counters.received, 10);
            assert_eq!(counters.failed_frames, 0);
            assert_eq!(counters.lost, 0);
        }
    }

    #[tokio::test]
    async fn a_packet_with_the_wrong_payload_type_is_a_failed_frame_not_a_received_one() {
        let mut peer = Peer::bind(&pcmu(), 1).await.expect("peer");
        let mut impostor = Peer::bind(&CodecSpec::new(8, "PCMA", 8000, 1, 20), 2)
            .await
            .expect("impostor");
        impostor.aim_at(peer.address());
        impostor.send_frame().await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        peer.drain();
        let counters = peer.counters();
        assert_eq!(counters.received, 0);
        assert_eq!(counters.failed_frames, 1);
    }

    #[tokio::test]
    async fn garbage_that_is_not_rtp_is_foreign_and_not_a_failed_frame() {
        let mut peer = Peer::bind(&pcmu(), 1).await.expect("peer");
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind");
        // A DTLS handshake record starts with content type 22 (RFC 7983 §7).
        sender
            .send_to(&[22, 254, 253, 0, 0], peer.address())
            .await
            .expect("send");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        peer.drain();
        let counters = peer.counters();
        assert_eq!(counters.foreign, 1);
        assert_eq!(counters.failed_frames, 0);
    }

    #[tokio::test]
    async fn a_truncated_rtp_packet_is_a_failed_frame() {
        let mut peer = Peer::bind(&pcmu(), 1).await.expect("peer");
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind");
        sender
            .send_to(&[0x80, 0x00, 0x00], peer.address())
            .await
            .expect("send");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        peer.drain();
        assert_eq!(peer.counters().failed_frames, 1);
    }

    #[test]
    fn faults_parse_with_defaults_and_refuse_nonsense() {
        assert_eq!(
            Fault::parse("corrupt-opus"),
            Some(Fault::CorruptOpusFrames { every: 10 })
        );
        assert_eq!(
            Fault::parse("corrupt-opus=4"),
            Some(Fault::CorruptOpusFrames { every: 4 })
        );
        assert_eq!(
            Fault::parse("panic-call=9"),
            Some(Fault::PanicAtCall { call: 9 })
        );
        assert_eq!(
            Fault::parse("panic-call"),
            Some(Fault::PanicAtCall { call: 5 })
        );
        for bad in [
            "",
            "corrupt-opus=0",
            "corrupt-opus=x",
            "melt",
            "panic-call=-1",
        ] {
            assert_eq!(Fault::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn an_armed_opus_sender_corrupts_exactly_every_nth_frame() {
        let spec = CodecSpec::new(111, "opus", 48_000, 2, 20);
        let mut sender = Sender::new(&spec, 7).expect("opus sender");
        sender.fault = Some(Fault::CorruptOpusFrames { every: 3 });
        let mut corrupted = Vec::new();
        for frame in 1..=9u32 {
            assert!(sender.build());
            corrupted.push((frame, sender.packet[RTP_HEADER_LEN..] == MALFORMED_OPUS));
        }
        let bad: Vec<u32> = corrupted
            .iter()
            .filter(|(_, bad)| *bad)
            .map(|(frame, _)| *frame)
            .collect();
        assert_eq!(bad, vec![3, 6, 9]);
    }

    #[test]
    fn the_corruption_fault_leaves_a_g711_sender_alone() {
        let mut sender = Sender::new(&pcmu(), 7).expect("sender");
        sender.fault = Some(Fault::CorruptOpusFrames { every: 1 });
        assert!(sender.build());
        assert_eq!(sender.packet.len(), RTP_HEADER_LEN + 160, "untouched");
    }

    #[test]
    fn counters_fold_field_by_field() {
        let mut total = PeerCounters::default();
        total.add(&PeerCounters {
            sent: 1,
            received: 2,
            failed_frames: 3,
            lost: 4,
            expected: 5,
            rtcp: 6,
            foreign: 7,
        });
        total.add(&PeerCounters {
            sent: 10,
            received: 20,
            failed_frames: 30,
            lost: 40,
            expected: 50,
            rtcp: 60,
            foreign: 70,
        });
        assert_eq!(
            total,
            PeerCounters {
                sent: 11,
                received: 22,
                failed_frames: 33,
                lost: 44,
                expected: 55,
                rtcp: 66,
                foreign: 77,
            }
        );
    }
}
