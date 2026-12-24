//! The T.38 side of a fax terminal, for either T.30 role: UDPTL datagrams in and out, IFP packets
//! mapped to what T.30 hears, and what T.30 says paced onto the wire the way a modem would send it.
//!
//! Sans-I/O. [`T38Link::receive`] takes a datagram and reports what it carried; the `send_*` methods
//! schedule a signal; [`T38Link::poll_transmit`] writes each datagram into a caller-owned buffer when
//! it is due, and [`T38Link::next_deadline`] says when that is. Nothing allocates per datagram.
//!
//! The far end of a T.38 session is usually a gateway that turns our packets back into modem
//! signals at line rate. It is entitled to expect them at about that rate (T.38 Annex D,
//! `T38FaxMaxBuffer`: the sender limits its rate to the data rate), so V.21 frames go out one octet
//! per packet at 300 bit/s after a one-second preamble, as a modem would have demodulated them.

use std::collections::VecDeque;

use crate::error::FaxCodecError;
use crate::hdlc::{HdlcAssembler, HdlcEvent};
use crate::ifp::{DataField, DataRate, FieldType, IfpPacket, Indicator, MessageType, Syntax};
use crate::t30::receiver::Millis;
use crate::udptl::{Reception, UdptlPacket, UdptlReceiver, UdptlSender};

/// Flags before the first frame of every V.21 transmission: 1 s ± 15% (T.30 §5.3.1).
pub const PREAMBLE: Millis = 1_000;
/// V.21 channel 2 runs at 300 bit/s (T.30 §5.3, V.21): an octet takes 8/300 s. Slot times are
/// computed as `slots * 80 / 3` ms so the rounding never accumulates.
const V21_OCTET_NUMERATOR: Millis = 80;
const V21_OCTET_DENOMINATOR: Millis = 3;
/// How many times an indicator, and the packet that ends a V.21 signal, is sent. T.38 leaves loss
/// protection to UDPTL redundancy, but a lost indicator or signal end stalls the far gateway, and
/// they are tiny: spandsp's T.38 terminal sends each three times under one sequence number, and so
/// do we.
pub const SIGNAL_REPEATS: u8 = 3;

/// How the T.38 session was negotiated (T.38 Annex D SDP attributes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkConfig {
    /// `T38FaxVersion`: 0 and 1 use the 1998 ASN.1 syntax, 2 and later the 2002 one.
    pub version: u8,
    /// Earlier primaries repeated in each datagram (`T38FaxUdpEC: t38UDPRedundancy`); 0 for none.
    pub redundancy: usize,
    /// The peer's `T38FaxMaxDatagram`.
    pub max_datagram: usize,
}

/// What one received IFP packet meant to T.30.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkInput<'a> {
    /// The peer's modem is sending: a V.21 preamble, a training indicator, or HDLC data. T.30
    /// holds its response timers while it hears this (T.30 §5.4.3.1).
    Carrier,
    /// An HDLC frame with a good FCS, address octet first.
    Frame(&'a [u8]),
    /// Non-ECM image data: TCF or a page (`t4-non-ecm-data`).
    ImageData(&'a [u8]),
    /// Non-ECM image data ended: `t4-non-ecm-sig-end`, or the peer's signal stopped (`no-signal`).
    ImageEnd,
}

/// A datagram [`T38Link::poll_transmit`] wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sent {
    /// This datagram ended a V.21 transmission: the peer has all of it from now on, so T.30 timers
    /// that run from the end of our signal start here.
    pub signal_ended: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Item {
    Indicator(Indicator),
    HdlcOctet(u8),
    FrameEnd { signal_end: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Scheduled {
    at: Millis,
    item: Item,
}

/// The T.38 side of a terminal. See the module documentation.
#[derive(Debug)]
pub struct T38Link {
    syntax: Syntax,
    udptl_receiver: UdptlReceiver,
    udptl_sender: UdptlSender,
    assembler: HdlcAssembler,
    /// The sequence number the next delivered IFP packet should carry; a different one means
    /// packets were lost for good in between.
    expected: Option<u16>,
    /// Received IFP packets that did not decode, counted and treated as lost.
    malformed: u64,
    schedule: VecDeque<Scheduled>,
    /// When the last scheduled signal ends: a new one starts no earlier.
    busy_until: Millis,
    /// The datagram to send again, and how many more times.
    repeat: Vec<u8>,
    repeats_left: u8,
    /// When the original of that datagram went out: the copies are due then too.
    repeat_at: Millis,
    /// Scratch for one IFP packet.
    ifp: Vec<u8>,
}

/// Milliseconds `slots` V.21 octets take.
fn v21_slots(slots: Millis) -> Millis {
    slots * V21_OCTET_NUMERATOR / V21_OCTET_DENOMINATOR
}

impl T38Link {
    /// A link for a session negotiated as `config`.
    #[must_use]
    pub fn new(config: LinkConfig) -> Self {
        Self {
            syntax: Syntax::for_version(config.version),
            udptl_receiver: UdptlReceiver::new(),
            udptl_sender: UdptlSender::new(config.redundancy, config.max_datagram),
            assembler: HdlcAssembler::new(),
            expected: None,
            malformed: 0,
            schedule: VecDeque::with_capacity(64),
            busy_until: 0,
            repeat: Vec::with_capacity(64),
            repeats_left: 0,
            repeat_at: 0,
            ifp: Vec::with_capacity(64),
        }
    }

    /// Received IFP packets that did not decode.
    #[must_use]
    pub fn malformed(&self) -> u64 {
        self.malformed
    }

    /// Take one received datagram and report, in order, what each IFP packet it delivered meant.
    /// Packets lost for good (a sequence gap no redundancy covered, or one that did not decode)
    /// make the HDLC frame they interrupted bad, so it never reaches `input`.
    ///
    /// # Errors
    /// [`FaxCodecError`] when the datagram is not UDPTL; nothing is delivered.
    pub fn receive(
        &mut self,
        datagram: &[u8],
        mut input: impl FnMut(LinkInput<'_>),
    ) -> Result<Reception, FaxCodecError> {
        let packet = UdptlPacket::decode(datagram)?;
        let Self {
            syntax,
            udptl_receiver,
            assembler,
            expected,
            malformed,
            ..
        } = self;
        Ok(udptl_receiver.receive(&packet, |sequence, ifp| {
            if expected.is_some_and(|expected| expected != sequence) {
                assembler.lost();
            }
            *expected = Some(sequence.wrapping_add(1));
            match IfpPacket::decode(ifp, *syntax) {
                Ok(decoded) => deliver(assembler, &decoded, &mut input),
                Err(_) => {
                    *malformed += 1;
                    assembler.lost();
                }
            }
        }))
    }

    /// Send a CED indicator now (or when the current signal ends), and `no-signal` after `duration`.
    pub fn send_ced(&mut self, duration: Millis, now: Millis) {
        let start = now.max(self.busy_until);
        self.push(start, Item::Indicator(Indicator::Ced));
        self.push(start + duration, Item::Indicator(Indicator::NoSignal));
        self.busy_until = start + duration;
    }

    /// Send `no-signal` now (or when the current signal ends).
    pub fn send_no_signal(&mut self, now: Millis) {
        let start = now.max(self.busy_until);
        self.push(start, Item::Indicator(Indicator::NoSignal));
        self.busy_until = start;
    }

    /// Send HDLC frames at V.21 as one transmission: the preamble indicator, a second of flags,
    /// then each frame one octet per packet at 300 bit/s, its FCS indication after the two FCS
    /// octets' time and a flag before the next frame; the last frame's FCS indication ends the
    /// signal, and `no-signal` follows after a closing flag. Each frame is address, control, FCF
    /// and FIF, as T.38 Table 5 carries it.
    pub fn send_frames(&mut self, frames: &[Vec<u8>], now: Millis) {
        let start = now.max(self.busy_until);
        self.push(start, Item::Indicator(Indicator::V21Preamble));
        let first = start + PREAMBLE;
        let mut slot: Millis = 0;
        for (index, frame) in frames.iter().enumerate() {
            for &octet in frame {
                self.push(first + v21_slots(slot), Item::HdlcOctet(octet));
                slot += 1;
            }
            // The two FCS octets, then the frame's end is known.
            slot += 2;
            let signal_end = index + 1 == frames.len();
            self.push(first + v21_slots(slot), Item::FrameEnd { signal_end });
            // A flag between frames, or the closing flag.
            slot += 1;
        }
        let end = first + v21_slots(slot);
        self.push(end, Item::Indicator(Indicator::NoSignal));
        self.busy_until = end;
    }

    /// When [`Self::poll_transmit`] next has a datagram, if anything is scheduled.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Millis> {
        if self.repeats_left > 0 {
            return Some(self.repeat_at);
        }
        self.schedule.front().map(|scheduled| scheduled.at)
    }

    /// Whether nothing is waiting to be sent.
    #[must_use]
    pub fn idle(&self) -> bool {
        self.repeats_left == 0 && self.schedule.is_empty()
    }

    /// Append the next datagram due at `now` to `out`, if there is one.
    ///
    /// # Errors
    /// [`FaxCodecError`] when the packet cannot be encoded within the peer's `T38FaxMaxDatagram`;
    /// it is dropped and the rest of the schedule goes on.
    pub fn poll_transmit(
        &mut self,
        now: Millis,
        out: &mut Vec<u8>,
    ) -> Result<Option<Sent>, FaxCodecError> {
        if self.repeats_left > 0 {
            self.repeats_left -= 1;
            out.extend_from_slice(&self.repeat);
            return Ok(Some(Sent {
                signal_ended: false,
            }));
        }
        let Some(next) = self.schedule.front().copied() else {
            return Ok(None);
        };
        if next.at > now {
            return Ok(None);
        }
        self.schedule.pop_front();
        self.ifp.clear();
        let (signal_ended, repeats) = match next.item {
            Item::Indicator(indicator) => {
                IfpPacket::encode(
                    MessageType::Indicator(indicator),
                    &[],
                    self.syntax,
                    &mut self.ifp,
                )?;
                (false, SIGNAL_REPEATS)
            }
            Item::HdlcOctet(octet) => {
                IfpPacket::encode(
                    MessageType::Data(DataRate::V21),
                    &[DataField {
                        field_type: FieldType::HdlcData,
                        data: Some(&[octet]),
                    }],
                    self.syntax,
                    &mut self.ifp,
                )?;
                (false, 1)
            }
            Item::FrameEnd { signal_end } => {
                let field_type = if signal_end {
                    FieldType::HdlcFcsOkSignalEnd
                } else {
                    FieldType::HdlcFcsOk
                };
                IfpPacket::encode(
                    MessageType::Data(DataRate::V21),
                    &[DataField {
                        field_type,
                        data: None,
                    }],
                    self.syntax,
                    &mut self.ifp,
                )?;
                (signal_end, if signal_end { SIGNAL_REPEATS } else { 1 })
            }
        };
        let start = out.len();
        self.udptl_sender.encode(&self.ifp, out)?;
        if repeats > 1 {
            // The copies carry the same sequence number: the peer's UDPTL takes one (T.38 §9.1.2.1).
            self.repeat.clear();
            self.repeat.extend_from_slice(&out[start..]);
            self.repeats_left = repeats - 1;
            self.repeat_at = next.at;
        }
        Ok(Some(Sent { signal_ended }))
    }

    fn push(&mut self, at: Millis, item: Item) {
        self.schedule.push_back(Scheduled { at, item });
    }
}

/// Map one received IFP packet onto T.30 (T.38 §7.3, Table 5).
fn deliver(
    assembler: &mut HdlcAssembler,
    packet: &IfpPacket<'_>,
    input: &mut impl FnMut(LinkInput<'_>),
) {
    match packet.message {
        MessageType::Indicator(indicator) => match indicator {
            // A new signal: whatever HDLC frame was in progress is over without its FCS.
            Indicator::NoSignal => {
                assembler.reset();
                input(LinkInput::ImageEnd);
            }
            Indicator::V21Preamble
            | Indicator::V27Training2400
            | Indicator::V27Training4800
            | Indicator::V29Training7200
            | Indicator::V29Training9600
            | Indicator::V17ShortTraining7200
            | Indicator::V17LongTraining7200
            | Indicator::V17ShortTraining9600
            | Indicator::V17LongTraining9600
            | Indicator::V17ShortTraining12000
            | Indicator::V17LongTraining12000
            | Indicator::V17ShortTraining14400
            | Indicator::V17LongTraining14400 => {
                assembler.reset();
                input(LinkInput::Carrier);
            }
            // CNG and CED are tones for the far terminal; V.8 and V.34 are not supported here.
            _ => {}
        },
        MessageType::Data(_) => {
            for field in packet.fields() {
                match field.field_type {
                    FieldType::T4NonEcmData => {
                        if let Some(data) = field.data {
                            input(LinkInput::ImageData(data));
                        }
                    }
                    FieldType::T4NonEcmSignalEnd => {
                        if let Some(data) = field.data {
                            input(LinkInput::ImageData(data));
                        }
                        input(LinkInput::ImageEnd);
                    }
                    _ => {
                        input(LinkInput::Carrier);
                        if let Some(HdlcEvent::Frame { octets, .. }) = assembler.push(field) {
                            input(LinkInput::Frame(octets));
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: LinkConfig = LinkConfig {
        version: 2,
        redundancy: 0,
        max_datagram: 400,
    };

    /// Every datagram the link sends up to `until`, with its send time, decoded.
    fn drain(link: &mut T38Link, until: Millis) -> Vec<(Millis, u16, Vec<u8>, Sent)> {
        let mut out = Vec::new();
        let mut sent: Vec<(Millis, u16, Vec<u8>, Sent)> = Vec::new();
        while let Some(at) = link.next_deadline() {
            let now = at.max(sent.last().map_or(0, |(time, ..)| *time));
            if now > until {
                break;
            }
            out.clear();
            let what = link.poll_transmit(now, &mut out).unwrap().unwrap();
            let packet = UdptlPacket::decode(&out).unwrap();
            sent.push((now, packet.sequence, packet.primary.to_vec(), what));
        }
        sent
    }

    fn message(ifp: &[u8]) -> MessageType {
        IfpPacket::decode(ifp, Syntax::Syntax2002).unwrap().message
    }

    #[test]
    fn frames_go_out_after_a_second_of_preamble_one_octet_per_packet_at_300_bit_s() {
        let mut link = T38Link::new(CONFIG);
        link.send_frames(&[vec![0xFF, 0xC0, 0x02], vec![0xFF, 0xC8, 0x01]], 5_000);
        let sent = drain(&mut link, 60_000);
        // Preamble x3, 3 octets, FCS-OK, 3 octets, FCS-OK-sig-end x3, no-signal x3.
        assert_eq!(sent.len(), 3 + 3 + 1 + 3 + 3 + 3);
        assert!(sent[..3].iter().all(|(at, sequence, ifp, _)| *at == 5_000
            && *sequence == 0
            && message(ifp) == MessageType::Indicator(Indicator::V21Preamble)));
        let times: Vec<Millis> = sent[3..].iter().map(|(at, ..)| *at).collect();
        // Slots of 26.67 ms from 6000: octets 0, 1, 2; FCS after two more (5); a flag (6), then the
        // next frame at 6, 7, 8, FCS at 11, closing flag to 12.
        assert_eq!(
            times,
            [
                6_000, 6_026, 6_053, 6_133, 6_160, 6_186, 6_213, 6_293, 6_293, 6_293, 6_320, 6_320,
                6_320
            ]
        );
        let sequences: Vec<u16> = sent.iter().map(|(_, sequence, ..)| *sequence).collect();
        assert_eq!(
            sequences,
            [0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 8, 8, 9, 9, 9],
            "repeats share their sequence number"
        );
        assert!(sent[10].3.signal_ended, "the first copy of the signal end");
        assert!(sent.iter().filter(|(.., what)| what.signal_ended).count() == 1);
    }

    #[test]
    fn copies_are_due_when_their_original_was() {
        let mut link = T38Link::new(CONFIG);
        link.send_no_signal(700);
        let mut out = Vec::new();
        assert_eq!(link.next_deadline(), Some(700));
        link.poll_transmit(700, &mut out).unwrap().unwrap();
        assert_eq!(link.next_deadline(), Some(700), "not zero, not later");
        link.poll_transmit(700, &mut out).unwrap().unwrap();
        link.poll_transmit(700, &mut out).unwrap().unwrap();
        assert_eq!(link.next_deadline(), None);
    }

    #[test]
    fn v21_packets_stay_within_seven_octets_in_both_syntaxes() {
        // T.38 §7.5: the maximum V.21 packet size is 7 bytes.
        for version in [0, 2] {
            let mut link = T38Link::new(LinkConfig { version, ..CONFIG });
            link.send_frames(&[vec![0xFF; 30]], 0);
            for (_, _, ifp, _) in drain(&mut link, 60_000) {
                assert!(ifp.len() <= 7, "version {version}: {} octets", ifp.len());
            }
        }
    }

    #[test]
    fn frames_carry_through_hdlc_reassembly_unchanged() {
        let frames = vec![vec![0xFF, 0xC0, 0x02, 0x04, 0x4C], vec![0xFF, 0xC8, 0x21]];
        let mut link = T38Link::new(CONFIG);
        link.send_frames(&frames, 0);
        let mut assembler = HdlcAssembler::new();
        let mut received = Vec::new();
        for (_, _, ifp, _) in drain(&mut link, 60_000) {
            let packet = IfpPacket::decode(&ifp, Syntax::Syntax2002).unwrap();
            for field in packet.fields() {
                if let Some(HdlcEvent::Frame { octets, .. }) = assembler.push(field) {
                    received.push(octets.to_vec());
                }
            }
        }
        // The final FCS-OK-sig-end goes three times; the copies reassemble to nothing.
        assert_eq!(received, frames);
    }

    #[test]
    fn a_new_signal_waits_for_the_current_one() {
        let mut link = T38Link::new(CONFIG);
        link.send_ced(3_000, 200);
        link.send_frames(&[vec![0xFF, 0xC8, 0x01]], 1_000);
        let sent = drain(&mut link, 60_000);
        let indicators: Vec<(Millis, MessageType)> = sent
            .iter()
            .filter(|(.., ifp, _)| matches!(message(ifp), MessageType::Indicator(_)))
            .map(|(at, _, ifp, _)| (*at, message(ifp)))
            .step_by(3)
            .collect();
        assert_eq!(
            indicators,
            [
                (200, MessageType::Indicator(Indicator::Ced)),
                (3_200, MessageType::Indicator(Indicator::NoSignal)),
                (3_200, MessageType::Indicator(Indicator::V21Preamble)),
                (4_360, MessageType::Indicator(Indicator::NoSignal)),
            ]
        );
    }

    #[test]
    fn nothing_goes_out_before_it_is_due() {
        let mut link = T38Link::new(CONFIG);
        link.send_frames(&[vec![0xFF, 0xC8, 0x01]], 100);
        let mut out = Vec::new();
        assert_eq!(link.poll_transmit(99, &mut out).unwrap(), None);
        assert!(out.is_empty());
        assert_eq!(link.next_deadline(), Some(100));
        for _ in 0..3 {
            assert!(link.poll_transmit(100, &mut out).unwrap().is_some());
        }
        assert_eq!(link.poll_transmit(100, &mut out).unwrap(), None);
        assert_eq!(link.next_deadline(), Some(1_100));
        assert!(!link.idle());
    }

    /// A datagram carrying `ifp` as sequence `sequence`, without redundancy.
    fn datagram(sender: &mut UdptlSender, ifp: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        sender.encode(ifp, &mut out).unwrap();
        out
    }

    fn ifp(message: MessageType, fields: &[DataField<'_>]) -> Vec<u8> {
        let mut out = Vec::new();
        IfpPacket::encode(message, fields, Syntax::Syntax2002, &mut out).unwrap();
        out
    }

    fn hdlc(data: &[u8]) -> Vec<u8> {
        ifp(
            MessageType::Data(DataRate::V21),
            &[DataField {
                field_type: FieldType::HdlcData,
                data: Some(data),
            }],
        )
    }

    fn fcs_ok() -> Vec<u8> {
        ifp(
            MessageType::Data(DataRate::V21),
            &[DataField {
                field_type: FieldType::HdlcFcsOk,
                data: None,
            }],
        )
    }

    fn inputs(link: &mut T38Link, datagram: &[u8]) -> Vec<String> {
        let mut seen = Vec::new();
        link.receive(datagram, |input| seen.push(format!("{input:?}")))
            .unwrap();
        seen
    }

    /// The inputs other than [`LinkInput::Carrier`].
    fn frames(link: &mut T38Link, datagram: &[u8]) -> Vec<String> {
        let mut seen = inputs(link, datagram);
        seen.retain(|input| input != "Carrier");
        seen
    }

    #[test]
    fn received_packets_map_onto_t30() {
        let mut link = T38Link::new(CONFIG);
        let mut peer = UdptlSender::new(0, 400);
        let preamble = ifp(MessageType::Indicator(Indicator::V21Preamble), &[]);
        assert_eq!(
            inputs(&mut link, &datagram(&mut peer, &preamble)),
            ["Carrier"]
        );
        assert_eq!(
            inputs(&mut link, &datagram(&mut peer, &hdlc(&[0xFF, 0xC8]))),
            ["Carrier"]
        );
        assert_eq!(
            inputs(&mut link, &datagram(&mut peer, &hdlc(&[0xC1]))),
            ["Carrier"]
        );
        assert_eq!(
            inputs(&mut link, &datagram(&mut peer, &fcs_ok())),
            ["Carrier", "Frame([255, 200, 193])"]
        );
        let training = ifp(MessageType::Indicator(Indicator::V17LongTraining14400), &[]);
        assert_eq!(
            inputs(&mut link, &datagram(&mut peer, &training)),
            ["Carrier"]
        );
        let tcf = ifp(
            MessageType::Data(DataRate::V17At14400),
            &[
                DataField {
                    field_type: FieldType::T4NonEcmData,
                    data: Some(&[0, 0]),
                },
                DataField {
                    field_type: FieldType::T4NonEcmSignalEnd,
                    data: Some(&[0]),
                },
            ],
        );
        assert_eq!(
            inputs(&mut link, &datagram(&mut peer, &tcf)),
            ["ImageData([0, 0])", "ImageData([0])", "ImageEnd"]
        );
        let no_signal = ifp(MessageType::Indicator(Indicator::NoSignal), &[]);
        assert_eq!(
            inputs(&mut link, &datagram(&mut peer, &no_signal)),
            ["ImageEnd"]
        );
        let cng = ifp(MessageType::Indicator(Indicator::Cng), &[]);
        assert!(inputs(&mut link, &datagram(&mut peer, &cng)).is_empty());
    }

    #[test]
    fn a_packet_lost_for_good_makes_the_frame_it_cut_bad() {
        let mut link = T38Link::new(CONFIG);
        let mut peer = UdptlSender::new(0, 400);
        frames(&mut link, &datagram(&mut peer, &hdlc(&[0xFF, 0xC0, 0x60])));
        // Sequence 1 never arrives.
        datagram(&mut peer, &hdlc(&[0x00, 0x11]));
        assert!(frames(&mut link, &datagram(&mut peer, &hdlc(&[0x22]))).is_empty());
        assert!(
            frames(&mut link, &datagram(&mut peer, &fcs_ok())).is_empty(),
            "bad frame"
        );
        frames(
            &mut link,
            &datagram(&mut peer, &hdlc(&[0xFF, 0xC0, 0x60, 0x80])),
        );
        assert_eq!(
            frames(&mut link, &datagram(&mut peer, &fcs_ok())),
            ["Frame([255, 192, 96, 128])"]
        );
    }

    #[test]
    fn redundancy_recovers_a_lost_packet_and_the_frame_survives() {
        let mut link = T38Link::new(CONFIG);
        let mut peer = UdptlSender::new(2, 400);
        frames(&mut link, &datagram(&mut peer, &hdlc(&[0xFF, 0xC8])));
        // Lost, but repeated in the next datagram.
        datagram(&mut peer, &hdlc(&[0x21]));
        assert_eq!(
            frames(&mut link, &datagram(&mut peer, &fcs_ok())),
            ["Frame([255, 200, 33])"]
        );
    }

    #[test]
    fn a_packet_that_does_not_decode_counts_as_lost() {
        let mut link = T38Link::new(CONFIG);
        let mut peer = UdptlSender::new(0, 400);
        frames(&mut link, &datagram(&mut peer, &hdlc(&[0xFF, 0xC8])));
        assert!(frames(&mut link, &datagram(&mut peer, &[0xFF, 0xFF])).is_empty());
        assert_eq!(link.malformed(), 1);
        assert!(frames(&mut link, &datagram(&mut peer, &hdlc(&[0x21]))).is_empty());
        assert!(frames(&mut link, &datagram(&mut peer, &fcs_ok())).is_empty());
    }

    #[test]
    fn a_datagram_that_is_not_udptl_is_an_error() {
        let mut link = T38Link::new(CONFIG);
        assert!(link
            .receive(&[0x00], |_| panic!("nothing delivered"))
            .is_err());
    }

    #[test]
    fn a_packet_too_large_for_the_peer_is_an_error_and_the_schedule_goes_on() {
        // Room for nothing: the peer's T38FaxMaxDatagram is smaller than any datagram.
        let mut link = T38Link::new(LinkConfig {
            max_datagram: 4,
            ..CONFIG
        });
        link.send_no_signal(0);
        let mut out = Vec::new();
        assert!(link.poll_transmit(0, &mut out).is_err());
        assert!(out.is_empty());
        assert!(link.idle());
    }
}
