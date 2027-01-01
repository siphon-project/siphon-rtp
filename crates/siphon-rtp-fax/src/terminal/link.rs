//! The T.38 side of a fax terminal, for either T.30 role: UDPTL datagrams in and out, IFP packets
//! mapped to what T.30 hears, and what T.30 says paced onto the wire the way a modem would send it.
//!
//! Sans-I/O. [`T38Link::receive`] takes a datagram and reports what it carried; the `send_*` methods
//! schedule a signal; [`T38Link::poll_transmit`] writes each datagram into a caller-owned buffer when
//! it is due, and [`T38Link::next_deadline`] says when that is. Nothing allocates per datagram: the
//! schedule and the image buffer keep their capacity from one signal to the next.
//!
//! The far end of a T.38 session is usually a gateway that turns our packets back into modem
//! signals at line rate. It is entitled to expect them at about that rate (T.38 Annex D,
//! `T38FaxMaxBuffer`: the sender limits its rate to the data rate), so V.21 frames go out one octet
//! per packet at 300 bit/s after a one-second preamble, as a modem would have demodulated them, and
//! high-speed data (the training check, pages, ECM frames) goes out after the modem's training
//! indicator, the training's time later, 30 ms of it per packet.

use std::collections::VecDeque;

use crate::error::FaxCodecError;
use crate::hdlc::{HdlcAssembler, HdlcEvent};
use crate::ifp::{DataField, DataRate, FieldType, IfpPacket, Indicator, MessageType, Syntax};
use crate::t30::receiver::Millis;
use crate::t30::transmitter::TCF_DURATION;
use crate::t30::SignallingRate;
use crate::udptl::{Reception, UdptlPacket, UdptlReceiver, UdptlSender};

/// Flags before the first frame of every V.21 transmission: 1 s ± 15% (T.30 §5.3.1).
pub const PREAMBLE: Millis = 1_000;
/// The pause between two of our own signals in different modulation systems: 75 ± 20 ms after V.21
/// before a training (T.30 §5.3 note 3, DCS to TCF), after high-speed data before V.21 (note 4 and
/// §5.3.2.2, RTC or RCP to the post-message command), and after a tone. Also the least time after a
/// V.21 signal from the other terminal before our high-speed signal starts (§5.3.2.3).
pub const MODULATION_GAP: Millis = 75;
/// V.21 channel 2 runs at 300 bit/s (T.30 §5.3, V.21): an octet takes 8/300 s. Slot times are
/// computed as `slots * 80 / 3` ms so the rounding never accumulates.
const V21_OCTET_NUMERATOR: Millis = 80;
const V21_OCTET_DENOMINATOR: Millis = 3;
/// How many times an indicator, and the packet that ends a signal, is sent. T.38 leaves loss
/// protection to UDPTL redundancy, but a lost indicator or signal end stalls the far gateway, and
/// they are tiny: spandsp's T.38 terminal sends each three times under one sequence number, and so
/// do we.
pub const SIGNAL_REPEATS: u8 = 3;
/// High-speed data per packet, as line time: 30 ms is 54 octets at 14 400 bit/s, 9 at 2400, the
/// packet size spandsp's T.38 terminal sends.
const IMAGE_PACKET_MS: u64 = 30;
/// What a UDPTL datagram carrying one IFP data field adds to the field's octets, at most: sequence
/// number, primary length, IFP type, field count, field type and length, and the error-recovery
/// choice. Image data is cut so a packet fits the peer's `T38FaxMaxDatagram` without redundancy.
const IMAGE_PACKET_OVERHEAD: usize = 12;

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

/// One of our signals, as [`Sent`] reports its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    /// HDLC frames at V.21 ([`T38Link::send_frames`]).
    Frames,
    /// The training check ([`T38Link::send_training_check`]).
    TrainingCheck,
    /// A page without ECM ([`T38Link::send_page`]).
    Page,
    /// An ECM partial page ([`T38Link::send_block`]).
    Block,
}

/// A datagram [`T38Link::poll_transmit`] wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sent {
    /// This datagram ended one of our signals: the peer has all of it from now on, so T.30 timers
    /// that run from the end of our signal start here.
    pub signal_ended: Option<Signal>,
}

/// The modulation system of one of our signals, for the pause between two (T.30 §5.3 notes 3, 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Modulation {
    Tone,
    V21,
    HighSpeed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Item {
    Indicator(Indicator),
    HdlcOctet(u8),
    FrameEnd {
        signal_end: bool,
    },
    /// `image[start..start + length]` as `t4-non-ecm-data`, or as `t4-non-ecm-sig-end` when it is
    /// the last of the signal.
    NonEcm {
        rate: DataRate,
        start: usize,
        length: usize,
        last: bool,
    },
    /// `image[start..start + length]`, part of an HDLC frame at a high-speed rate.
    HdlcPart {
        rate: DataRate,
        start: usize,
        length: usize,
    },
    /// The end of an HDLC frame at a high-speed rate.
    HdlcEnd {
        rate: DataRate,
        signal_end: bool,
    },
    /// `no-signal` after a high-speed signal: its last octet has gone, so it has ended here.
    SignalOff(Signal),
}

impl Item {
    fn uses_image(self) -> bool {
        matches!(self, Self::NonEcm { .. } | Self::HdlcPart { .. })
    }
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
    /// The modulation of the last scheduled signal.
    modulation: Option<Modulation>,
    /// CNG is on: it lasts until the next signal, which stops it first.
    tone_on: bool,
    /// Signals scheduled whose end has not gone out yet.
    signals: usize,
    /// The octets of the high-speed signals scheduled, and how many scheduled items still point
    /// into them.
    image: Vec<u8>,
    image_items: usize,
    /// The most image data one packet carries within the peer's `T38FaxMaxDatagram`.
    image_packet_limit: usize,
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

/// Milliseconds `octets` take at `bit_rate`.
fn line_time(octets: usize, bit_rate: u32) -> Millis {
    octets as u64 * 8_000 / u64::from(bit_rate)
}

/// The modem carrying `rate`, as T.38 names it.
fn data_rate(rate: SignallingRate) -> DataRate {
    match rate {
        SignallingRate::V27terAt2400 => DataRate::V27At2400,
        SignallingRate::V27terAt4800 => DataRate::V27At4800,
        SignallingRate::V29At7200 => DataRate::V29At7200,
        SignallingRate::V29At9600 => DataRate::V29At9600,
        SignallingRate::V17At7200 => DataRate::V17At7200,
        SignallingRate::V17At9600 => DataRate::V17At9600,
        SignallingRate::V17At12000 => DataRate::V17At12000,
        SignallingRate::V17At14400 => DataRate::V17At14400,
    }
}

/// The training indicator for `rate` and how long the training takes before data follows. V.17
/// has a long train and a short resynchronization train (Table 3/V.17: 1393 and 142 ms), T.30 §5.3
/// note 5 says which to use; V.29 and V.27 ter have one each (Table 5/V.29: 253 ms; Table 3/V.27 ter
/// without talker echo protection, which the far gateway's modem adds if it wants it: 708 ms at
/// 4800 bit/s, 943 ms at 2400).
fn training(rate: SignallingRate, long: bool) -> (Indicator, Millis) {
    match (rate, long) {
        (SignallingRate::V27terAt2400, _) => (Indicator::V27Training2400, 943),
        (SignallingRate::V27terAt4800, _) => (Indicator::V27Training4800, 708),
        (SignallingRate::V29At7200, _) => (Indicator::V29Training7200, 253),
        (SignallingRate::V29At9600, _) => (Indicator::V29Training9600, 253),
        (SignallingRate::V17At7200, true) => (Indicator::V17LongTraining7200, 1_393),
        (SignallingRate::V17At7200, false) => (Indicator::V17ShortTraining7200, 142),
        (SignallingRate::V17At9600, true) => (Indicator::V17LongTraining9600, 1_393),
        (SignallingRate::V17At9600, false) => (Indicator::V17ShortTraining9600, 142),
        (SignallingRate::V17At12000, true) => (Indicator::V17LongTraining12000, 1_393),
        (SignallingRate::V17At12000, false) => (Indicator::V17ShortTraining12000, 142),
        (SignallingRate::V17At14400, true) => (Indicator::V17LongTraining14400, 1_393),
        (SignallingRate::V17At14400, false) => (Indicator::V17ShortTraining14400, 142),
    }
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
            modulation: None,
            tone_on: false,
            signals: 0,
            image: Vec::new(),
            image_items: 0,
            image_packet_limit: config
                .max_datagram
                .saturating_sub(IMAGE_PACKET_OVERHEAD)
                .max(1),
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
    // Inlined with `deliver`, `DataFields::next` and `HdlcAssembler::push` so the per-datagram path
    // does not depend on how the crate is split into codegen units: left to that, an unrelated
    // change outlined it and cost 18% more instructions per datagram (iai `terminal_receive`).
    #[inline]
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
        let start = self.begin(Modulation::Tone, now);
        self.push(start, Item::Indicator(Indicator::Ced));
        self.push(start + duration, Item::Indicator(Indicator::NoSignal));
        self.busy_until = start + duration;
    }

    /// Send a CNG indicator now (or when the current signal ends). The far gateway plays the tone's
    /// cadence (T.38 §7.3.1 note) until the next signal, which sends `no-signal` first, or
    /// [`Self::stop_tone`].
    pub fn send_cng(&mut self, now: Millis) {
        let start = self.begin(Modulation::Tone, now);
        self.push(start, Item::Indicator(Indicator::Cng));
        self.busy_until = start;
        self.tone_on = true;
    }

    /// Stop CNG, if it is on: `no-signal` now (or when the current signal ends).
    pub fn stop_tone(&mut self, now: Millis) {
        if std::mem::take(&mut self.tone_on) {
            let stop = now.max(self.busy_until);
            self.push(stop, Item::Indicator(Indicator::NoSignal));
            self.busy_until = stop;
        }
    }

    /// Send HDLC frames at V.21 as one transmission: the preamble indicator, a second of flags,
    /// then each frame one octet per packet at 300 bit/s, its FCS indication after the two FCS
    /// octets' time and a flag before the next frame; the last frame's FCS indication ends the
    /// signal, and `no-signal` follows after a closing flag. Each frame is address, control, FCF
    /// and FIF, as T.38 Table 5 carries it.
    pub fn send_frames(&mut self, frames: &[Vec<u8>], now: Millis) {
        let start = self.begin(Modulation::V21, now);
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
        self.finish(first + v21_slots(slot), None);
    }

    /// Send the training check (TCF) at `rate`: the long training indicator (T.30 §5.3 note 5),
    /// then 1.5 s of zeros as `t4-non-ecm-data` (T.30 §5.3.6.1.3 item 6), the last packet as
    /// `t4-non-ecm-sig-end`, then `no-signal`. This is method 2 of T.38 §8.2, transferred TCF,
    /// which UDP requires.
    pub fn send_training_check(&mut self, rate: SignallingRate, now: Millis) {
        let octets = usize::try_from(TCF_DURATION * u64::from(rate.bit_rate()) / 8_000)
            .unwrap_or(usize::MAX);
        let start = self.begin_image();
        self.image.resize(start + octets, 0);
        self.send_non_ecm(rate, true, start, octets, Signal::TrainingCheck, now);
    }

    /// Send a page without ECM at `rate`: the short training where V.17 has one (T.30 §5.3 note
    /// 5: the training check trained the receiver at this rate), then the page's T.4 data as it goes
    /// on the line, fill and RTC included (T.38 §7.4), the last packet as `t4-non-ecm-sig-end`,
    /// then `no-signal`.
    pub fn send_page(&mut self, rate: SignallingRate, data: &[u8], now: Millis) {
        let start = self.begin_image();
        self.image.extend_from_slice(data);
        self.send_non_ecm(rate, false, start, data.len(), Signal::Page, now);
    }

    /// Send an ECM partial page at `rate` as one signal: the training (long only after a CTC,
    /// T.30 §5.3 note 5), then each frame as `hdlc-data` at the rate, 30 ms of it per packet, its
    /// `hdlc-fcs-OK` after the two FCS octets' time and a flag before the next frame; the last
    /// frame's FCS indication is `hdlc-fcs-OK-sig-end`, and `no-signal` follows after a closing flag.
    /// Each frame is address, control, FCF and FIF.
    pub fn send_block<'a>(
        &mut self,
        rate: SignallingRate,
        long_training: bool,
        frames: impl Iterator<Item = &'a [u8]>,
        now: Millis,
    ) {
        let mut frames = frames.peekable();
        let base = self.begin_image();
        let start = self.begin(Modulation::HighSpeed, now);
        let (indicator, training) = training(rate, long_training);
        self.push(start, Item::Indicator(indicator));
        let first = start + training;
        let bit_rate = rate.bit_rate();
        let modem = data_rate(rate);
        let chunk = self.image_chunk(bit_rate);
        let mut offset = base;
        // Octets on the line since the training: frames, FCS and flags.
        let mut line: usize = 0;
        while let Some(frame) = frames.next() {
            self.image.extend_from_slice(frame);
            for part in (0..frame.len()).step_by(chunk) {
                let length = chunk.min(frame.len() - part);
                self.push(
                    first + line_time(line + part, bit_rate),
                    Item::HdlcPart {
                        rate: modem,
                        start: offset + part,
                        length,
                    },
                );
            }
            offset += frame.len();
            line += frame.len() + 2;
            let signal_end = frames.peek().is_none();
            self.push(
                first + line_time(line, bit_rate),
                Item::HdlcEnd {
                    rate: modem,
                    signal_end,
                },
            );
            line += 1;
        }
        self.finish(first + line_time(line, bit_rate), Some(Signal::Block));
    }

    /// Drop everything not yet sent, for a session the caller ends: a signal already on the line
    /// ends at once with `no-signal` (T.38 §7.3.1: the gateway receiving it ends its analogue
    /// signal), and the
    /// next signal may start now. Copies of the datagram sent last still go.
    pub fn abandon(&mut self, now: Millis) {
        let on_line = !self.schedule.is_empty() || self.tone_on;
        self.schedule.clear();
        self.image.clear();
        self.image_items = 0;
        self.signals = 0;
        self.tone_on = false;
        self.busy_until = now;
        if on_line {
            self.push(now, Item::Indicator(Indicator::NoSignal));
        }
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

    /// Signals scheduled whose end has not gone out yet.
    #[must_use]
    pub fn signals_queued(&self) -> usize {
        self.signals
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
            return Ok(Some(Sent { signal_ended: None }));
        }
        let Some(next) = self.schedule.front().copied() else {
            return Ok(None);
        };
        if next.at > now {
            return Ok(None);
        }
        self.schedule.pop_front();
        if next.item.uses_image() {
            self.image_items -= 1;
        }
        let (signal_ended, encoded) = self.encode(next.item);
        if signal_ended.is_some() {
            self.signals = self.signals.saturating_sub(1);
        }
        encoded?;
        let repeats = if matches!(
            next.item,
            Item::Indicator(_)
                | Item::SignalOff(_)
                | Item::FrameEnd { signal_end: true }
                | Item::HdlcEnd {
                    signal_end: true,
                    ..
                }
                | Item::NonEcm { last: true, .. }
        ) {
            SIGNAL_REPEATS
        } else {
            1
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

    /// Encode `item` as an IFP packet into `self.ifp`; which signal it ends, if any.
    fn encode(&mut self, item: Item) -> (Option<Signal>, Result<(), FaxCodecError>) {
        self.ifp.clear();
        let (message, field_type, data, ended) = match item {
            Item::Indicator(indicator) => {
                return (
                    None,
                    IfpPacket::encode(
                        MessageType::Indicator(indicator),
                        &[],
                        self.syntax,
                        &mut self.ifp,
                    ),
                );
            }
            Item::HdlcOctet(octet) => {
                let data = [octet];
                return (
                    None,
                    IfpPacket::encode(
                        MessageType::Data(DataRate::V21),
                        &[DataField {
                            field_type: FieldType::HdlcData,
                            data: Some(&data),
                        }],
                        self.syntax,
                        &mut self.ifp,
                    ),
                );
            }
            Item::FrameEnd { signal_end } => (
                DataRate::V21,
                fcs_ok(signal_end),
                None,
                signal_end.then_some(Signal::Frames),
            ),
            Item::SignalOff(signal) => {
                return (
                    Some(signal),
                    IfpPacket::encode(
                        MessageType::Indicator(Indicator::NoSignal),
                        &[],
                        self.syntax,
                        &mut self.ifp,
                    ),
                );
            }
            Item::NonEcm {
                rate,
                start,
                length,
                last,
            } => (
                rate,
                if last {
                    FieldType::T4NonEcmSignalEnd
                } else {
                    FieldType::T4NonEcmData
                },
                // An empty page has nothing to carry: the signal end alone.
                (length > 0).then(|| start..start + length),
                None,
            ),
            Item::HdlcPart {
                rate,
                start,
                length,
            } => (rate, FieldType::HdlcData, Some(start..start + length), None),
            Item::HdlcEnd { rate, signal_end } => (rate, fcs_ok(signal_end), None, None),
        };
        let result = IfpPacket::encode(
            MessageType::Data(message),
            &[DataField {
                field_type,
                data: data.map(|range| &self.image[range]),
            }],
            self.syntax,
            &mut self.ifp,
        );
        (ended, result)
    }

    /// Where the next high-speed signal's octets go in the image buffer: emptied first when no
    /// scheduled item points into it any more.
    fn begin_image(&mut self) -> usize {
        if self.image_items == 0 {
            self.image.clear();
        }
        self.image.len()
    }

    /// `image[start..start + length]` as non-ECM data after the training.
    fn send_non_ecm(
        &mut self,
        rate: SignallingRate,
        long_training: bool,
        start: usize,
        length: usize,
        signal: Signal,
        now: Millis,
    ) {
        let begin = self.begin(Modulation::HighSpeed, now);
        let (indicator, training) = training(rate, long_training);
        self.push(begin, Item::Indicator(indicator));
        let first = begin + training;
        let bit_rate = rate.bit_rate();
        let modem = data_rate(rate);
        let chunk = self.image_chunk(bit_rate);
        let mut sent = 0;
        loop {
            let part = chunk.min(length - sent);
            let last = sent + part == length;
            self.push(
                first + line_time(sent, bit_rate),
                Item::NonEcm {
                    rate: modem,
                    start: start + sent,
                    length: part,
                    last,
                },
            );
            sent += part;
            if last {
                break;
            }
        }
        self.finish(first + line_time(length, bit_rate), Some(signal));
    }

    /// Octets of high-speed data per packet at `bit_rate`.
    fn image_chunk(&self, bit_rate: u32) -> usize {
        let per_packet =
            usize::try_from(u64::from(bit_rate) * IMAGE_PACKET_MS / 8_000).unwrap_or(usize::MAX);
        per_packet.min(self.image_packet_limit).max(1)
    }

    /// When a new signal in `modulation` starts: after CNG is stopped, after the signal before it,
    /// and after the pause a change of modulation needs (T.30 §5.3 notes 3 and 4).
    fn begin(&mut self, modulation: Modulation, now: Millis) -> Millis {
        self.stop_tone(now);
        let gap = if self.modulation.is_some_and(|last| last != modulation) {
            MODULATION_GAP
        } else {
            0
        };
        self.modulation = Some(modulation);
        now.max(self.busy_until + gap)
    }

    /// The signal just scheduled ends at `end` with `no-signal`. A V.21 signal has ended with its
    /// last FCS indication already; a high-speed one ends here, as `signal`, since its last packet
    /// went out when its last octets started and they take a packet's time on the line.
    fn finish(&mut self, end: Millis, signal: Option<Signal>) {
        let item = signal.map_or(Item::Indicator(Indicator::NoSignal), Item::SignalOff);
        self.push(end, item);
        self.busy_until = end;
        self.signals += 1;
    }

    fn push(&mut self, at: Millis, item: Item) {
        if item.uses_image() {
            self.image_items += 1;
        }
        self.schedule.push_back(Scheduled { at, item });
    }
}

fn fcs_ok(signal_end: bool) -> FieldType {
    if signal_end {
        FieldType::HdlcFcsOkSignalEnd
    } else {
        FieldType::HdlcFcsOk
    }
}

/// Map one received IFP packet onto T.30 (T.38 §7.3, Table 5).
#[inline]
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
        assert_eq!(
            sent[10].3.signal_ended,
            Some(Signal::Frames),
            "the first copy of the signal end"
        );
        assert!(
            sent.iter()
                .filter(|(.., what)| what.signal_ended.is_some())
                .count()
                == 1
        );
    }

    #[test]
    fn copies_are_due_when_their_original_was() {
        let mut link = T38Link::new(CONFIG);
        link.send_cng(700);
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
    fn a_new_signal_waits_for_the_current_one_and_a_change_of_modulation() {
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
                // 75 ms after the tone before V.21 (T.30 §4.1.1, §5.3 note 3).
                (3_275, MessageType::Indicator(Indicator::V21Preamble)),
                (4_435, MessageType::Indicator(Indicator::NoSignal)),
            ]
        );
    }

    /// What one sent IFP packet carried, for the high-speed tests.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Carried {
        Indicator(Indicator),
        Field(DataRate, FieldType, Vec<u8>),
    }

    /// Every packet the link sends up to `until`, without the copies: time, content, what ended.
    fn carried(link: &mut T38Link, until: Millis) -> Vec<(Millis, Carried, Option<Signal>)> {
        let mut last = None;
        let mut result = Vec::new();
        for (at, sequence, ifp, sent) in drain(link, until) {
            if last == Some(sequence) {
                continue;
            }
            last = Some(sequence);
            let packet = IfpPacket::decode(&ifp, Syntax::Syntax2002).unwrap();
            let content = match packet.message {
                MessageType::Indicator(indicator) => Carried::Indicator(indicator),
                MessageType::Data(rate) => {
                    let mut fields = packet.fields();
                    let field = fields.next().unwrap();
                    assert!(fields.next().is_none(), "one field per packet");
                    Carried::Field(
                        rate,
                        field.field_type,
                        field.data.map_or_else(Vec::new, <[u8]>::to_vec),
                    )
                }
            };
            result.push((at, content, sent.signal_ended));
        }
        result
    }

    #[test]
    fn the_training_check_follows_dcs_after_the_gap_with_long_training_and_1_5_s_of_zeros() {
        let mut link = T38Link::new(CONFIG);
        link.send_frames(&[vec![0xFF, 0xC8, 0x41, 0x00, 0x46, 0x1F]], 0);
        link.send_training_check(SignallingRate::V17At14400, 0);
        assert_eq!(link.signals_queued(), 2);
        let sent = carried(&mut link, 60_000);
        let dcs_end = sent
            .iter()
            .position(|(.., ended)| *ended == Some(Signal::Frames))
            .unwrap();
        assert_eq!(link.signals_queued(), 0);
        let (v21_off, ..) = sent[dcs_end + 1];
        assert_eq!(sent[dcs_end + 1].1, Carried::Indicator(Indicator::NoSignal));
        // T.30 §5.3 note 3: 75 ms from the end of DCS to the training.
        assert_eq!(
            sent[dcs_end + 2],
            (
                v21_off + 75,
                Carried::Indicator(Indicator::V17LongTraining14400),
                None
            )
        );
        let data = &sent[dcs_end + 3..sent.len() - 1];
        // 1.5 s at 14 400 bit/s is 2700 octets: 50 packets of 54, 30 ms apart after the training.
        assert_eq!(data.len(), 50);
        for (index, (at, content, ended)) in data.iter().enumerate() {
            let field_type = if index == 49 {
                FieldType::T4NonEcmSignalEnd
            } else {
                FieldType::T4NonEcmData
            };
            assert_eq!(*at, v21_off + 75 + 1_393 + 30 * index as u64);
            assert_eq!(
                *content,
                Carried::Field(DataRate::V17At14400, field_type, vec![0; 54])
            );
            assert_eq!(*ended, None);
        }
        assert_eq!(
            sent.last().unwrap(),
            &(
                v21_off + 75 + 1_393 + 1_500,
                Carried::Indicator(Indicator::NoSignal),
                Some(Signal::TrainingCheck)
            )
        );
    }

    #[test]
    fn the_signal_end_and_the_indicators_go_three_times() {
        let mut link = T38Link::new(CONFIG);
        link.send_page(SignallingRate::V29At9600, &[1, 2, 3], 0);
        let kinds: Vec<u16> = drain(&mut link, 60_000)
            .iter()
            .map(|(_, sequence, ..)| *sequence)
            .collect();
        // Training x3, the one packet that is also the signal end x3, no-signal x3.
        assert_eq!(kinds, [0, 0, 0, 1, 1, 1, 2, 2, 2]);
    }

    #[test]
    fn a_page_goes_out_after_its_training_in_packets_sized_to_the_rate() {
        let mut link = T38Link::new(CONFIG);
        let page: Vec<u8> = (0..100).collect();
        link.send_page(SignallingRate::V29At9600, &page, 1_000);
        let sent = carried(&mut link, 60_000);
        let rate = DataRate::V29At9600;
        assert_eq!(
            sent,
            [
                (1_000, Carried::Indicator(Indicator::V29Training9600), None),
                // V.29 trains for 253 ms; 30 ms at 9600 bit/s is 36 octets.
                (
                    1_253,
                    Carried::Field(rate, FieldType::T4NonEcmData, page[..36].to_vec()),
                    None
                ),
                (
                    1_283,
                    Carried::Field(rate, FieldType::T4NonEcmData, page[36..72].to_vec()),
                    None
                ),
                (
                    1_313,
                    Carried::Field(rate, FieldType::T4NonEcmSignalEnd, page[72..].to_vec()),
                    None
                ),
                // 100 octets take 83 ms at 9600 bit/s: the page has ended when they have.
                (
                    1_336,
                    Carried::Indicator(Indicator::NoSignal),
                    Some(Signal::Page)
                ),
            ]
        );
    }

    #[test]
    fn a_v17_page_trains_short() {
        let mut link = T38Link::new(CONFIG);
        link.send_page(SignallingRate::V17At12000, &[0xAA; 10], 0);
        let sent = carried(&mut link, 60_000);
        assert_eq!(
            sent[0].1,
            Carried::Indicator(Indicator::V17ShortTraining12000)
        );
        assert_eq!(
            sent[1].0, 142,
            "Table 3/V.17: the resync train takes 142 ms"
        );
    }

    #[test]
    fn a_page_without_data_still_ends_its_signal() {
        let mut link = T38Link::new(CONFIG);
        link.send_page(SignallingRate::V29At7200, &[], 0);
        let sent = carried(&mut link, 60_000);
        assert_eq!(
            sent[1],
            (
                253,
                Carried::Field(
                    DataRate::V29At7200,
                    FieldType::T4NonEcmSignalEnd,
                    Vec::new()
                ),
                None
            )
        );
        assert_eq!(
            sent[2],
            (
                253,
                Carried::Indicator(Indicator::NoSignal),
                Some(Signal::Page)
            )
        );
        assert_eq!(link.signals_queued(), 0);
    }

    #[test]
    fn every_rate_trains_with_its_own_indicator_and_carries_its_own_data_rate() {
        let cases = [
            (
                SignallingRate::V27terAt2400,
                Indicator::V27Training2400,
                DataRate::V27At2400,
                943,
                9,
            ),
            (
                SignallingRate::V27terAt4800,
                Indicator::V27Training4800,
                DataRate::V27At4800,
                708,
                18,
            ),
            (
                SignallingRate::V29At7200,
                Indicator::V29Training7200,
                DataRate::V29At7200,
                253,
                27,
            ),
            (
                SignallingRate::V29At9600,
                Indicator::V29Training9600,
                DataRate::V29At9600,
                253,
                36,
            ),
            (
                SignallingRate::V17At7200,
                Indicator::V17LongTraining7200,
                DataRate::V17At7200,
                1_393,
                27,
            ),
            (
                SignallingRate::V17At9600,
                Indicator::V17LongTraining9600,
                DataRate::V17At9600,
                1_393,
                36,
            ),
            (
                SignallingRate::V17At12000,
                Indicator::V17LongTraining12000,
                DataRate::V17At12000,
                1_393,
                45,
            ),
            (
                SignallingRate::V17At14400,
                Indicator::V17LongTraining14400,
                DataRate::V17At14400,
                1_393,
                54,
            ),
        ];
        for (rate, indicator, data_rate, training, octets) in cases {
            let mut link = T38Link::new(CONFIG);
            link.send_training_check(rate, 0);
            let sent = carried(&mut link, 60_000);
            assert_eq!(
                sent[0],
                (0, Carried::Indicator(indicator), None),
                "{rate:?}"
            );
            assert_eq!(
                sent[1],
                (
                    training,
                    Carried::Field(data_rate, FieldType::T4NonEcmData, vec![0; octets]),
                    None
                ),
                "{rate:?}"
            );
            let zeros: usize = sent
                .iter()
                .filter_map(|(_, content, _)| match content {
                    Carried::Field(_, _, data) => Some(data.len()),
                    Carried::Indicator(_) => None,
                })
                .sum();
            assert_eq!(zeros as u32, rate.bit_rate() * 3 / 16, "{rate:?}: 1.5 s");
        }
    }

    #[test]
    fn an_ecm_partial_page_goes_out_as_hdlc_at_the_rate() {
        let mut link = T38Link::new(CONFIG);
        let mut fcd = vec![0xFF, 0xC0, 0x60, 0x00];
        fcd.extend((0..=255).map(|octet: u32| octet as u8));
        let rcp = [0xFF, 0xC0, 0x61];
        let frames: Vec<&[u8]> = vec![&fcd, &rcp, &rcp, &rcp];
        link.send_block(SignallingRate::V17At14400, false, frames.iter().copied(), 0);
        let sent = carried(&mut link, 60_000);
        let rate = DataRate::V17At14400;
        assert_eq!(
            sent[0],
            (
                0,
                Carried::Indicator(Indicator::V17ShortTraining14400),
                None
            )
        );
        // The FCD frame in 54-octet parts (54 x 4 + 44 = 260), 30 ms apart after the training.
        for (index, part) in fcd.chunks(54).enumerate() {
            assert_eq!(
                sent[1 + index],
                (
                    142 + 30 * index as u64,
                    Carried::Field(rate, FieldType::HdlcData, part.to_vec()),
                    None
                )
            );
        }
        // Its FCS-OK after the 260 octets and the two FCS octets: 262 octets take 145 ms.
        assert_eq!(
            sent[6],
            (
                142 + 145,
                Carried::Field(rate, FieldType::HdlcFcsOk, Vec::new()),
                None
            )
        );
        // A flag, then the first RCP at octet 263.
        assert_eq!(
            sent[7],
            (
                142 + 146,
                Carried::Field(rate, FieldType::HdlcData, rcp.to_vec()),
                None
            )
        );
        let last = &sent[sent.len() - 2];
        assert_eq!(
            last.1,
            Carried::Field(rate, FieldType::HdlcFcsOkSignalEnd, Vec::new())
        );
        assert_eq!(last.2, None);
        // 263 + 3 x 6 octets (RCP, FCS, flag) = 281 octets on the line: 156 ms, and the partial
        // page has ended.
        assert_eq!(
            sent.last().unwrap(),
            &(
                142 + 156,
                Carried::Indicator(Indicator::NoSignal),
                Some(Signal::Block)
            )
        );
        let mut assembler = HdlcAssembler::new();
        let mut received = Vec::new();
        for (_, _, ifp, _) in {
            let mut again = T38Link::new(CONFIG);
            again.send_block(SignallingRate::V17At14400, false, frames.iter().copied(), 0);
            drain(&mut again, 60_000)
        } {
            for field in IfpPacket::decode(&ifp, Syntax::Syntax2002)
                .unwrap()
                .fields()
            {
                if let Some(HdlcEvent::Frame { octets, .. }) = assembler.push(field) {
                    received.push(octets.to_vec());
                }
            }
        }
        let expected: Vec<Vec<u8>> = frames.iter().map(|frame| frame.to_vec()).collect();
        assert_eq!(received, expected);
    }

    #[test]
    fn the_first_partial_page_after_a_ctc_trains_long() {
        let mut link = T38Link::new(CONFIG);
        link.send_block(
            SignallingRate::V17At9600,
            true,
            [&[0xFF, 0xC0, 0x61][..]].into_iter(),
            0,
        );
        let sent = carried(&mut link, 60_000);
        assert_eq!(
            sent[0].1,
            Carried::Indicator(Indicator::V17LongTraining9600)
        );
        assert_eq!(sent[1].0, 1_393);
    }

    #[test]
    fn the_post_message_command_follows_high_speed_data_after_the_gap() {
        let mut link = T38Link::new(CONFIG);
        link.send_page(SignallingRate::V29At9600, &[0; 36], 0);
        link.send_frames(&[vec![0xFF, 0xC8, 0x2F]], 0);
        let sent = carried(&mut link, 60_000);
        let page_end = sent
            .iter()
            .position(|(.., ended)| *ended == Some(Signal::Page))
            .unwrap();
        let off = sent[page_end].0;
        assert_eq!(sent[page_end].1, Carried::Indicator(Indicator::NoSignal));
        // T.30 §5.3.2.2: RTC, then 75 ms, then the post-message command at V.21.
        assert_eq!(
            sent[page_end + 1],
            (off + 75, Carried::Indicator(Indicator::V21Preamble), None)
        );
    }

    #[test]
    fn cng_lasts_until_the_next_signal_which_stops_it_first() {
        let mut link = T38Link::new(CONFIG);
        link.send_cng(0);
        assert_eq!(link.signals_queued(), 0, "a tone has no end to report");
        let mut out = Vec::new();
        for _ in 0..3 {
            link.poll_transmit(0, &mut out).unwrap().unwrap();
        }
        assert!(link.idle());
        link.send_frames(&[vec![0xFF, 0xC8, 0x41]], 5_000);
        let sent = carried(&mut link, 60_000);
        assert_eq!(
            sent[0],
            (5_000, Carried::Indicator(Indicator::NoSignal), None)
        );
        assert_eq!(
            sent[1],
            (5_075, Carried::Indicator(Indicator::V21Preamble), None)
        );
    }

    #[test]
    fn stop_tone_ends_cng_once_and_nothing_else() {
        let mut link = T38Link::new(CONFIG);
        link.stop_tone(0);
        assert!(link.idle(), "no tone, nothing to stop");
        link.send_cng(100);
        link.stop_tone(2_000);
        link.stop_tone(3_000);
        let sent = carried(&mut link, 60_000);
        assert_eq!(
            sent,
            [
                (100, Carried::Indicator(Indicator::Cng), None),
                (2_000, Carried::Indicator(Indicator::NoSignal), None),
            ]
        );
    }

    #[test]
    fn image_packets_fit_a_small_t38_fax_max_datagram() {
        let mut link = T38Link::new(LinkConfig {
            max_datagram: 40,
            redundancy: 2,
            ..CONFIG
        });
        link.send_page(SignallingRate::V17At14400, &[0x55; 300], 0);
        let mut out = Vec::new();
        let mut data = 0;
        while let Some(at) = link.next_deadline() {
            out.clear();
            link.poll_transmit(at, &mut out).unwrap().unwrap();
            assert!(out.len() <= 40, "{} octets", out.len());
            let packet = UdptlPacket::decode(&out).unwrap();
            if let MessageType::Data(_) = IfpPacket::decode(packet.primary, Syntax::Syntax2002)
                .unwrap()
                .message
            {
                data += 1;
            }
        }
        // 28 octets per packet instead of 54: 11 packets, the last one sent three times.
        assert_eq!(data, 13);
    }

    #[test]
    fn data_already_scheduled_survives_the_next_signal_being_queued() {
        let mut link = T38Link::new(CONFIG);
        link.send_page(SignallingRate::V29At9600, &[1; 40], 0);
        link.send_page(SignallingRate::V29At9600, &[2; 40], 0);
        let data: Vec<Vec<u8>> = carried(&mut link, 60_000)
            .into_iter()
            .filter_map(|(_, content, _)| match content {
                Carried::Field(_, _, data) => Some(data),
                Carried::Indicator(_) => None,
            })
            .collect();
        assert_eq!(data, [vec![1; 36], vec![1; 4], vec![2; 36], vec![2; 4]]);
        // Both drained: the next signal starts the buffer again.
        link.send_page(SignallingRate::V29At9600, &[3; 4], 100_000);
        assert_eq!(link.image.len(), 4);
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
        link.send_cng(0);
        let mut out = Vec::new();
        assert!(link.poll_transmit(0, &mut out).is_err());
        assert!(out.is_empty());
        assert!(link.idle());
    }

    #[test]
    fn abandon_drops_what_has_not_gone_out_and_ends_the_signal_at_once() {
        let mut link = T38Link::new(CONFIG);
        link.send_page(SignallingRate::V29At9600, &[0x55; 1_000], 1_000);
        let before = carried(&mut link, 1_300);
        assert_eq!(
            before[0],
            (1_000, Carried::Indicator(Indicator::V29Training9600), None)
        );
        assert!(before.len() > 1, "some page data went out");
        link.abandon(1_300);
        assert_eq!(link.signals_queued(), 0);
        assert_eq!(
            carried(&mut link, 120_000),
            [(1_300, Carried::Indicator(Indicator::NoSignal), None)]
        );
        assert!(link.idle());
        // The next signal starts after the gap from now, not from where the page would have ended.
        link.send_frames(&[vec![0xFF, 0xC8, 0x5F]], 1_300);
        assert_eq!(
            carried(&mut link, 120_000)[0],
            (
                1_300 + MODULATION_GAP,
                Carried::Indicator(Indicator::V21Preamble),
                None
            )
        );
    }

    #[test]
    fn abandon_ends_cng() {
        let mut link = T38Link::new(CONFIG);
        link.send_cng(0);
        carried(&mut link, 100);
        link.abandon(500);
        assert_eq!(
            carried(&mut link, 120_000),
            [(500, Carried::Indicator(Indicator::NoSignal), None)]
        );
    }

    #[test]
    fn abandon_with_nothing_on_the_line_sends_nothing() {
        let mut link = T38Link::new(CONFIG);
        link.abandon(10);
        assert!(link.idle());
        assert_eq!(link.next_deadline(), None);
    }
}
