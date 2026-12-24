//! The called terminal's T.30 procedure, without error correction mode: answer, identify, accept the
//! transmitter's DCS and training, take each page and confirm it (T.30 §5, Figures 5-2b and 5-2c).
//!
//! Sans-I/O. The caller feeds in what arrives (frames, image data, the end of image data) with the
//! time on the session's logical clock, calls [`Receiver::tick`] at [`Receiver::next_deadline`], and
//! drains [`Receiver::poll`] for frames to send and events to report. Nothing here reads a clock,
//! sleeps or touches a socket, so the same core runs over T.38 and, later, over audio modems.
//!
//! Page quality is the caller's to judge: it decodes the page data this receiver hands back as
//! [`ImageData::Page`], and reports the verdict with [`Receiver::page_complete`]. The post-message
//! response (MCF, RTP or RTN) waits for that verdict if the command arrives first.

use std::collections::VecDeque;

use super::capabilities::{
    bits, Capabilities, CapabilitiesBuilder, ModemCapability, SignallingRate,
};
use super::frame::{Fcf, Frame};
use super::ident;
use super::T30Error;

/// Milliseconds on the session's logical clock.
pub type Millis = u64;

/// T1: how long the terminals keep trying to identify each other (T.30 §5.4.3.1, 35 ± 5 s).
pub const T1: Millis = 35_000;
/// T2: how long to wait for a command (T.30 §5.4.3.1, 6 ± 1 s).
pub const T2: Millis = 6_000;
/// T4: how long to wait for a response before repeating DIS (T.30 Figure 5-2, 3 s ± 15% for an
/// automatic unit).
pub const T4: Millis = 3_000;
/// Silence after answering before CED: at least 0.2 s (T.30 §4.1.1).
pub const ANSWER_SILENCE: Millis = 200;
/// CED, the called terminal's answer tone: 2.6 to 4.0 s (T.30 §4.1.1).
pub const CED_DURATION: Millis = 3_000;
/// Pause after CED before the first frames: 75 ± 20 ms (T.30 §4.1.1).
pub const CED_GAP: Millis = 75;
/// Zero bits of TCF that must arrive unbroken for the training to pass: one second's worth at the
/// DCS rate. T.30 sends TCF as 1.5 s ± 10% of zeros (§5.3.6.1.3) and leaves the verdict to the
/// receiver; a second of it leaves room for edge octets the sending side cut short.
const TCF_ZERO_RUN: Millis = 1_000;

/// What the caller says about a page it decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageQuality {
    /// Good copy: confirm it with MCF.
    Good,
    /// Usable, but the line should retrain before the next page: RTP (T.30 §5.3.6.1.7).
    Degraded,
    /// Not usable: RTN, the transmitter retrains and may send the page again.
    Bad,
}

/// Where image data the caller just passed in belongs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageData {
    /// The training check after a DCS. Consumed here.
    Training,
    /// Page data: the caller decodes and keeps it.
    Page,
    /// Nothing was expecting image data now: dropped.
    Ignored,
}

/// What the transmitter's DCS settled on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Negotiated {
    /// Modem and rate of the pages.
    pub rate: SignallingRate,
    /// R8 x 7.7 lines/mm (fine) rather than 3.85 lines/mm.
    pub fine: bool,
    /// MR (two-dimensional) coding rather than MH.
    pub two_dimensional: bool,
    /// DCS recording length bits 19 and 20, raw (`00` A4, `01` unlimited, `10` B4).
    pub recording_length: u8,
    /// The transmitter's TSI, if it sent one.
    pub remote_ident: Option<String>,
}

/// Why the session ended without receiving the document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailReason {
    /// No transmitter identified itself within T1.
    T1Expired,
    /// An expected command did not come within T2.
    Timeout,
    /// The transmitter sent DCN before the document was complete.
    RemoteDisconnect,
    /// The transmitter selected something this receiver did not offer.
    Incompatible(&'static str),
    /// A command this receiver cannot act on in this session (polling, ECM signals without ECM).
    Unexpected(Fcf),
}

/// What the caller is told about the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiverEvent {
    /// A DCS was accepted; training follows.
    Negotiated(Negotiated),
    /// The training check failed and FTT was sent.
    TrainingFailed(SignallingRate),
    /// Page data started arriving. Pages count from 1.
    PageStarted(u32),
    /// The post-message response for a page went out.
    PageResponse {
        /// The page it was for.
        page: u32,
        /// The caller's verdict, which picked the response.
        quality: PageQuality,
    },
    /// The document arrived: every page was confirmed and the transmitter disconnected.
    Completed {
        /// Pages confirmed with MCF or RTP.
        pages: u32,
    },
    /// The session ended without the whole document.
    Failed {
        /// Why.
        reason: FailReason,
        /// Pages confirmed before it ended.
        pages: u32,
    },
}

/// Something for the caller to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// Send the CED answer tone (T.30 §4.1.1) for this many milliseconds, then silence until the
    /// next frames.
    Ced(Millis),
    /// Send these HDLC frames at V.21, in order, without a turnaround between them. Each is
    /// address, control, FCF and FIF; the last one is marked final.
    SendFrames(Vec<Vec<u8>>),
    /// Report this.
    Event(ReceiverEvent),
}

/// How a receiver offers itself in its DIS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiverConfig {
    /// Our CSI number (T.30 Table 3 characters, at most 20). Empty sends no CSI.
    pub local_ident: String,
    /// Modems offered (DIS bits 11 to 14).
    pub modems: ModemCapability,
    /// Offer fine resolution (DIS bit 15).
    pub fine: bool,
    /// Offer MR coding (DIS bit 16).
    pub two_dimensional: bool,
    /// Set DIS bit 3, real-time Internet fax: the session runs over T.38.
    pub t38: bool,
    /// Answer with CED before the first DIS.
    pub send_ced: bool,
}

impl Default for ReceiverConfig {
    fn default() -> Self {
        Self {
            local_ident: String::new(),
            modems: ModemCapability::V27terV29AndV17,
            fine: true,
            two_dimensional: true,
            t38: true,
            send_ced: true,
        }
    }
}

/// The post-message commands of T.30 §5.3.6.1.6, without the procedure interrupt distinction: this
/// receiver has no operator, so a PRI-Q gets the answer its plain command would.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostMessage {
    Mps,
    Eom,
    Eop,
}

impl PostMessage {
    fn from_fcf(fcf: Fcf) -> Option<Self> {
        match fcf {
            Fcf::Mps | Fcf::PriMps => Some(Self::Mps),
            Fcf::Eom | Fcf::PriEom => Some(Self::Eom),
            Fcf::Eop | Fcf::PriEop => Some(Self::Eop),
            _ => None,
        }
    }
}

/// Longest run of zero bits in a byte stream sent most significant bit first, as T.38 carries it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ZeroRun {
    current: u64,
    longest: u64,
}

impl ZeroRun {
    fn push(&mut self, data: &[u8]) {
        for &octet in data {
            if octet == 0 {
                self.current += 8;
            } else {
                // The high bits went out first: they extend the run, the low ones start the next.
                self.current += u64::from(octet.leading_zeros());
                self.longest = self.longest.max(self.current);
                self.current = u64::from(octet.trailing_zeros());
            }
        }
        self.longest = self.longest.max(self.current);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    /// Silent until the deadline, then CED.
    Answered,
    /// Sending CED, then the gap, until the deadline; then DIS.
    Answering,
    /// Waiting for a DCS. With `repeat_dis` the DIS goes out again every T4 until T1 (phase B
    /// start); without it the transmitter owes us a DCS after FTT, RTP or RTN.
    AwaitDcs {
        repeat_dis: bool,
    },
    /// DCS accepted, training check expected.
    AwaitTraining(SignallingRate),
    ReceivingTraining(SignallingRate, ZeroRun),
    /// CFR or MCF sent, page data expected.
    AwaitPage,
    ReceivingPage,
    /// Page data ended; the post-message command and the caller's verdict are both needed.
    AwaitPostMessage {
        quality: Option<PageQuality>,
        command: Option<PostMessage>,
    },
    /// EOP confirmed, waiting for DCN.
    AwaitDisconnect,
    Done,
}

/// The called terminal's T.30 procedure. See the module documentation.
#[derive(Debug)]
pub struct Receiver {
    config: ReceiverConfig,
    /// CSI (if any) and DIS, ready to send.
    identification: Vec<Vec<u8>>,
    state: State,
    deadline: Option<Millis>,
    /// End of T1, from the first DIS until a DCS.
    t1_end: Option<Millis>,
    remote_ident: Option<String>,
    /// The frames sent last, for a CRP and for a repeated command.
    last_sent: Vec<Vec<u8>>,
    /// The post-message command answered last, to answer its repetition the same way.
    last_answered: Option<PostMessage>,
    /// The page being received or answered, from 1.
    page: u32,
    /// Pages confirmed with MCF or RTP.
    confirmed: u32,
    outputs: VecDeque<Output>,
}

fn frame_octets(final_frame: bool, fcf: Fcf, fif: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + fif.len());
    Frame {
        final_frame,
        fcf,
        x: false,
        fif,
    }
    .encode(&mut out);
    out
}

/// Whether a DIS offering `modems` allows the DCS rate `rate` (T.30 Table 2, bits 11 to 14).
fn offers(modems: ModemCapability, rate: SignallingRate) -> bool {
    use SignallingRate as Rate;
    let v27ter = matches!(rate, Rate::V27terAt2400 | Rate::V27terAt4800);
    let v29 = matches!(rate, Rate::V29At7200 | Rate::V29At9600);
    match modems {
        ModemCapability::V27terFallback => rate == Rate::V27terAt2400,
        ModemCapability::V27ter => v27ter,
        ModemCapability::V29 => v29,
        ModemCapability::V27terAndV29 => v27ter || v29,
        ModemCapability::V27terV29AndV17 => true,
        ModemCapability::Other(_) => false,
    }
}

impl Receiver {
    /// A receiver that has not answered yet.
    ///
    /// # Errors
    /// [`T30Error::IdentCharacter`] or [`T30Error::IdentTooLong`] for an unusable local ident.
    pub fn new(config: ReceiverConfig) -> Result<Self, T30Error> {
        let mut identification = Vec::with_capacity(2);
        if !config.local_ident.is_empty() {
            let mut csi = Vec::with_capacity(ident::IDENT_OCTETS);
            ident::encode(&config.local_ident, &mut csi)?;
            identification.push(frame_octets(false, Fcf::Csi, &csi));
        }
        let mut dis = CapabilitiesBuilder::new();
        dis.modem_capability(config.modems);
        // Bits below 128 are always in range, so these cannot fail.
        let _ = dis.set(bits::T38, config.t38);
        let _ = dis.set(bits::RECEIVER, true);
        let _ = dis.set(bits::FINE, config.fine);
        let _ = dis.set(bits::TWO_DIMENSIONAL, config.two_dimensional);
        // Width 215 mm only (bits 17-18 = 00), unlimited length (01), and a 0 ms minimum scan line
        // time (111): pages land in memory, not on a print head.
        let _ = dis.set_field(bits::RECORDING_LENGTH, 2, 0b01);
        let _ = dis.set_field(bits::MINIMUM_SCAN_LINE_TIME, 3, 0b111);
        let mut fif = Vec::new();
        dis.encode(&mut fif);
        identification.push(frame_octets(true, Fcf::Dis, &fif));
        Ok(Self {
            config,
            identification,
            state: State::Idle,
            deadline: None,
            t1_end: None,
            remote_ident: None,
            last_sent: Vec::new(),
            last_answered: None,
            page: 0,
            confirmed: 0,
            outputs: VecDeque::new(),
        })
    }

    /// The next output, if any.
    pub fn poll(&mut self) -> Option<Output> {
        self.outputs.pop_front()
    }

    /// When [`Self::tick`] must next be called, if a timer is running.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Millis> {
        self.deadline
    }

    /// Whether the session is over (completed or failed).
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// Answer the call: silence, CED, then CSI and DIS (T.30 §4.1.1, §5.2). Without CED the
    /// identification goes out at once.
    pub fn start(&mut self, now: Millis) {
        if self.state != State::Idle {
            return;
        }
        if self.config.send_ced {
            self.state = State::Answered;
            self.deadline = Some(now + ANSWER_SILENCE);
        } else {
            self.send_identification(now);
        }
    }

    /// The time is `now`: run any timer that has expired.
    pub fn tick(&mut self, now: Millis) {
        let Some(deadline) = self.deadline else {
            return;
        };
        if now < deadline {
            return;
        }
        self.deadline = None;
        match self.state {
            State::Answered => {
                self.outputs.push_back(Output::Ced(CED_DURATION));
                self.state = State::Answering;
                self.deadline = Some(now + CED_DURATION + CED_GAP);
            }
            State::Answering => self.send_identification(now),
            State::AwaitDcs { repeat_dis: true } => {
                if self.t1_end.is_some_and(|end| now >= end) {
                    self.fail(FailReason::T1Expired, true);
                } else {
                    self.send(self.identification.clone());
                    self.deadline = Some(now + T4);
                }
            }
            // EOP was confirmed; a transmitter that never sends DCN still delivered the document.
            State::AwaitDisconnect => self.complete(),
            State::Idle | State::Done => {}
            _ => self.fail(FailReason::Timeout, true),
        }
    }

    /// V.21 signal from the transmitter is arriving (a preamble, frame octets): a response is on its
    /// way, so the timers that would repeat or give up wait (T.30 §5.4.3.1: T2 is reset by flags).
    pub fn carrier(&mut self, now: Millis) {
        match self.state {
            State::AwaitDcs { repeat_dis: true } => self.deadline = Some(now + T4),
            State::AwaitDcs { repeat_dis: false }
            | State::AwaitPostMessage { .. }
            | State::AwaitDisconnect
            | State::AwaitPage
            | State::AwaitTraining(_) => self.deadline = Some(now + T2),
            _ => {}
        }
    }

    /// A frame with a good FCS arrived.
    pub fn frame(&mut self, frame: Frame<'_>, now: Millis) {
        if matches!(self.state, State::Idle | State::Done) {
            return;
        }
        match frame.fcf {
            Fcf::Dcn => {
                if self.state == State::AwaitDisconnect {
                    self.complete();
                } else {
                    self.fail(FailReason::RemoteDisconnect, false);
                }
            }
            Fcf::Crp => self.send(self.last_sent.clone()),
            Fcf::Tsi => {
                let mut number = String::new();
                if ident::decode(frame.fif, &mut number).is_ok() {
                    self.remote_ident = Some(number);
                }
            }
            Fcf::Dcs => self.dcs(frame.fif, now),
            Fcf::Dtc => self.fail(FailReason::Unexpected(Fcf::Dtc), true),
            Fcf::Pps | Fcf::Eor | Fcf::Rr | Fcf::Ctc | Fcf::Fcd | Fcf::Rcp => {
                self.fail(FailReason::Unexpected(frame.fcf), true);
            }
            fcf => {
                if let Some(command) = PostMessage::from_fcf(fcf) {
                    self.post_message(command, now);
                }
                // Anything else (NSS, SUB, SID, a DIS from a peer that also answered, ...) needs no
                // response from a receiver (T.30 §5.4.1: respond only to a valid command).
            }
        }
    }

    /// Image data arrived at the negotiated rate (non-ECM phase C data or TCF).
    pub fn image_data(&mut self, data: &[u8], now: Millis) -> ImageData {
        match &mut self.state {
            State::AwaitTraining(rate) => {
                let mut run = ZeroRun::default();
                run.push(data);
                self.state = State::ReceivingTraining(*rate, run);
                self.deadline = Some(now + T2);
                ImageData::Training
            }
            State::ReceivingTraining(_, run) => {
                run.push(data);
                self.deadline = Some(now + T2);
                ImageData::Training
            }
            State::AwaitPage => {
                self.page += 1;
                self.state = State::ReceivingPage;
                self.deadline = Some(now + T2);
                self.outputs
                    .push_back(Output::Event(ReceiverEvent::PageStarted(self.page)));
                ImageData::Page
            }
            State::ReceivingPage => {
                self.deadline = Some(now + T2);
                ImageData::Page
            }
            _ => ImageData::Ignored,
        }
    }

    /// The image data signal ended (T.38 `t4-non-ecm-sig-end`, or the carrier dropping).
    pub fn image_end(&mut self, now: Millis) {
        match self.state {
            State::ReceivingTraining(rate, run) => {
                let needed = u64::from(rate.bit_rate()) * TCF_ZERO_RUN / 1_000;
                if run.longest >= needed {
                    self.send(vec![frame_octets(true, Fcf::Cfr, &[])]);
                    self.state = State::AwaitPage;
                } else {
                    self.send(vec![frame_octets(true, Fcf::Ftt, &[])]);
                    self.outputs
                        .push_back(Output::Event(ReceiverEvent::TrainingFailed(rate)));
                    self.state = State::AwaitDcs { repeat_dis: false };
                }
                self.deadline = Some(now + T2);
            }
            State::ReceivingPage => {
                self.state = State::AwaitPostMessage {
                    quality: None,
                    command: None,
                };
                self.deadline = Some(now + T2);
            }
            _ => {}
        }
    }

    /// The caller's verdict on the page that just ended.
    pub fn page_complete(&mut self, quality: PageQuality, now: Millis) {
        if let State::AwaitPostMessage { command, .. } = self.state {
            match command {
                Some(command) => self.answer(command, quality, now),
                None => {
                    self.state = State::AwaitPostMessage {
                        quality: Some(quality),
                        command: None,
                    };
                }
            }
        }
    }

    fn send_identification(&mut self, now: Millis) {
        self.send(self.identification.clone());
        self.state = State::AwaitDcs { repeat_dis: true };
        self.deadline = Some(now + T4);
        self.t1_end.get_or_insert(now + T1);
    }

    fn dcs(&mut self, fif: &[u8], now: Millis) {
        // A DCS is the transmitter's answer to DIS, to FTT, or to RTP/RTN, and its repeat when our
        // CFR was lost. Mid-page or after the last page it is out of order.
        if !matches!(
            self.state,
            State::AwaitDcs { .. }
                | State::AwaitTraining(_)
                | State::ReceivingTraining(..)
                | State::AwaitPage
        ) {
            return;
        }
        match self.check_dcs(fif) {
            Ok(negotiated) => {
                self.t1_end = None;
                self.state = State::AwaitTraining(negotiated.rate);
                self.deadline = Some(now + T2);
                self.outputs
                    .push_back(Output::Event(ReceiverEvent::Negotiated(negotiated)));
            }
            Err(reason) => self.fail(FailReason::Incompatible(reason), true),
        }
    }

    fn check_dcs(&self, fif: &[u8]) -> Result<Negotiated, &'static str> {
        let dcs =
            Capabilities::parse(fif).map_err(|_| "DCS shorter than the basic capabilities")?;
        let rate = dcs
            .signalling_rate()
            .map_err(|_| "DCS rate is not a valid DCS rate")?;
        if !offers(self.config.modems, rate) {
            return Err("DCS rate was not offered");
        }
        let set = |bit| dcs.bit(bit).unwrap_or(false);
        if set(bits::ECM) {
            return Err("error correction mode was not offered");
        }
        if set(bits::T6) {
            return Err("T.6 coding was not offered");
        }
        let two_dimensional = set(bits::TWO_DIMENSIONAL);
        if two_dimensional && !self.config.two_dimensional {
            return Err("two-dimensional coding was not offered");
        }
        let fine = set(bits::FINE);
        if fine && !self.config.fine {
            return Err("fine resolution was not offered");
        }
        // Superfine, 300 x 300 and 400 x 400 (bits 41 to 43) were never offered.
        if (41..=43).any(set) {
            return Err("resolution was not offered");
        }
        if dcs.recording_width() != Some(0) {
            return Err("recording width other than 215 mm was not offered");
        }
        let recording_length = dcs.recording_length().unwrap_or(0b11);
        if recording_length == 0b11 {
            return Err("DCS recording length is invalid");
        }
        Ok(Negotiated {
            rate,
            fine,
            two_dimensional,
            recording_length,
            remote_ident: self.remote_ident.clone(),
        })
    }

    fn post_message(&mut self, command: PostMessage, now: Millis) {
        match self.state {
            State::AwaitPostMessage { quality, .. } => match quality {
                Some(quality) => self.answer(command, quality, now),
                None => {
                    self.state = State::AwaitPostMessage {
                        quality: None,
                        command: Some(command),
                    };
                }
            },
            // Our response was lost and the transmitter repeated its command (T.30 §5.4.2): answer
            // it again, without counting the page twice.
            State::AwaitPage | State::AwaitDisconnect | State::AwaitDcs { repeat_dis: false }
                if self.last_answered == Some(command) =>
            {
                self.send(self.last_sent.clone());
                self.deadline = Some(now + T2);
            }
            _ => {}
        }
    }

    fn answer(&mut self, command: PostMessage, quality: PageQuality, now: Millis) {
        let response = match quality {
            PageQuality::Good => Fcf::Mcf,
            PageQuality::Degraded => Fcf::Rtp,
            PageQuality::Bad => Fcf::Rtn,
        };
        self.send(vec![frame_octets(true, response, &[])]);
        self.last_answered = Some(command);
        if quality != PageQuality::Bad {
            self.confirmed += 1;
        }
        self.outputs
            .push_back(Output::Event(ReceiverEvent::PageResponse {
                page: self.page,
                quality,
            }));
        if quality == PageQuality::Bad {
            // The transmitter may send the same page again under the same number.
            self.page -= 1;
        }
        self.deadline = Some(now + T2);
        // Figure 5-2c: after MCF the transmitter carries on at the same rate; after RTP or RTN it
        // retrains with a new DCS; EOM returns to phase B, where the receiver sends DIS again.
        match (command, quality) {
            (PostMessage::Eop, PageQuality::Good | PageQuality::Degraded) => {
                self.state = State::AwaitDisconnect;
            }
            (PostMessage::Mps, PageQuality::Good) => self.state = State::AwaitPage,
            (PostMessage::Eom, _) => self.send_identification(now),
            _ => self.state = State::AwaitDcs { repeat_dis: false },
        }
    }

    fn send(&mut self, frames: Vec<Vec<u8>>) {
        self.last_sent.clone_from(&frames);
        self.outputs.push_back(Output::SendFrames(frames));
    }

    fn complete(&mut self) {
        self.state = State::Done;
        self.deadline = None;
        self.outputs
            .push_back(Output::Event(ReceiverEvent::Completed {
                pages: self.confirmed,
            }));
    }

    fn fail(&mut self, reason: FailReason, send_dcn: bool) {
        if send_dcn {
            self.send(vec![frame_octets(true, Fcf::Dcn, &[])]);
        }
        self.state = State::Done;
        self.deadline = None;
        self.outputs.push_back(Output::Event(ReceiverEvent::Failed {
            reason,
            pages: self.confirmed,
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The DCS FIF spandsp's sender sent in the non-ECM fixtures: V.17 14400, fine, MR, 215 mm,
    /// unlimited length, 0 ms.
    const FIXTURE_DCS: [u8; 3] = [0x00, 0x47, 0x1E];
    /// TCF for 1.5 s at 14 400 bit/s.
    const TCF_OCTETS: usize = 14_400 * 3 / 2 / 8;

    struct Harness {
        receiver: Receiver,
        now: Millis,
        sent: Vec<Vec<Vec<u8>>>,
        events: Vec<ReceiverEvent>,
        ced: Vec<Millis>,
    }

    impl Harness {
        fn new(config: ReceiverConfig) -> Self {
            Self {
                receiver: Receiver::new(config).unwrap(),
                now: 0,
                sent: Vec::new(),
                events: Vec::new(),
                ced: Vec::new(),
            }
        }

        /// A receiver that has answered without CED and sent its DIS.
        fn answered() -> Self {
            let mut harness = Self::new(ReceiverConfig {
                send_ced: false,
                ..ReceiverConfig::default()
            });
            harness.receiver.start(0);
            harness.drain();
            harness
        }

        fn drain(&mut self) {
            while let Some(output) = self.receiver.poll() {
                match output {
                    Output::Ced(duration) => self.ced.push(duration),
                    Output::SendFrames(frames) => self.sent.push(frames),
                    Output::Event(event) => self.events.push(event),
                }
            }
        }

        fn advance(&mut self, to: Millis) {
            while let Some(deadline) = self.receiver.next_deadline() {
                if deadline > to {
                    break;
                }
                self.now = deadline;
                self.receiver.tick(deadline);
                self.drain();
            }
            self.now = to;
        }

        fn frame(&mut self, fcf: Fcf, x: bool, fif: &[u8]) {
            self.receiver.frame(
                Frame {
                    final_frame: true,
                    fcf,
                    x,
                    fif,
                },
                self.now,
            );
            self.drain();
        }

        fn image(&mut self, data: &[u8]) -> ImageData {
            let use_ = self.receiver.image_data(data, self.now);
            self.drain();
            use_
        }

        fn image_end(&mut self) {
            self.receiver.image_end(self.now);
            self.drain();
        }

        fn quality(&mut self, quality: PageQuality) {
            self.receiver.page_complete(quality, self.now);
            self.drain();
        }

        /// The FCFs of the last burst sent.
        fn last_fcfs(&self) -> Vec<Fcf> {
            self.sent
                .last()
                .unwrap()
                .iter()
                .map(|octets| Frame::parse(octets).unwrap().fcf)
                .collect()
        }

        /// DCS and a good TCF, ending in CFR.
        fn train(&mut self) {
            self.frame(Fcf::Dcs, true, &FIXTURE_DCS);
            assert_eq!(self.image(&[0; TCF_OCTETS]), ImageData::Training);
            self.image_end();
            assert_eq!(self.last_fcfs(), [Fcf::Cfr]);
        }

        fn page(&mut self) {
            assert_eq!(self.image(&[0x12, 0x34]), ImageData::Page);
            assert_eq!(self.image(&[0x56]), ImageData::Page);
            self.image_end();
        }
    }

    #[test]
    fn answers_with_silence_ced_gap_then_csi_and_dis() {
        let mut harness = Harness::new(ReceiverConfig {
            local_ident: "0002".into(),
            ..ReceiverConfig::default()
        });
        harness.receiver.start(0);
        harness.drain();
        assert!(harness.ced.is_empty() && harness.sent.is_empty());
        harness.advance(199);
        assert!(harness.ced.is_empty());
        harness.advance(200);
        assert_eq!(harness.ced, [CED_DURATION]);
        harness.advance(200 + CED_DURATION + CED_GAP - 1);
        assert!(harness.sent.is_empty());
        harness.advance(200 + CED_DURATION + CED_GAP);
        assert_eq!(harness.last_fcfs(), [Fcf::Csi, Fcf::Dis]);

        let burst = harness.sent.last().unwrap();
        // The CSI is byte for byte the one spandsp sent for the same number.
        let csi = Frame::parse(&burst[0]).unwrap();
        assert!(!csi.final_frame);
        let mut number = String::new();
        ident::decode(csi.fif, &mut number).unwrap();
        assert_eq!(number, "0002");
        let dis = Frame::parse(&burst[1]).unwrap();
        assert!(dis.final_frame);
        let caps = Capabilities::parse(dis.fif).unwrap();
        assert_eq!(caps.t38(), Some(true));
        assert_eq!(caps.receiver(), Some(true));
        assert_eq!(
            caps.modem_capability(),
            Some(ModemCapability::V27terV29AndV17)
        );
        assert_eq!(caps.fine(), Some(true));
        assert_eq!(caps.two_dimensional(), Some(true));
        assert_eq!(caps.recording_width(), Some(0));
        assert_eq!(caps.recording_length(), Some(1));
        assert_eq!(caps.minimum_scan_line_time(), Some(7));
        assert_eq!(caps.ecm(), None, "no ECM offered: the DIS stops at bit 24");
    }

    #[test]
    fn receives_a_two_page_document() {
        let mut harness = Harness::answered();
        assert_eq!(harness.last_fcfs(), [Fcf::Dis], "no CSI without an ident");
        harness.frame(Fcf::Tsi, true, &{
            let mut tsi = Vec::new();
            ident::encode("0001", &mut tsi).unwrap();
            tsi
        });
        harness.train();
        assert_eq!(
            harness.events[0],
            ReceiverEvent::Negotiated(Negotiated {
                rate: SignallingRate::V17At14400,
                fine: true,
                two_dimensional: true,
                recording_length: 1,
                remote_ident: Some("0001".into()),
            })
        );

        harness.page();
        harness.frame(Fcf::Mps, true, &[]);
        assert_eq!(
            harness.last_fcfs(),
            [Fcf::Cfr],
            "no response before the verdict"
        );
        harness.quality(PageQuality::Good);
        assert_eq!(harness.last_fcfs(), [Fcf::Mcf]);

        harness.page();
        // The verdict may also come before the command.
        harness.quality(PageQuality::Good);
        harness.frame(Fcf::Eop, true, &[]);
        assert_eq!(harness.last_fcfs(), [Fcf::Mcf]);
        harness.frame(Fcf::Dcn, true, &[]);

        assert_eq!(
            harness.events[1..],
            [
                ReceiverEvent::PageStarted(1),
                ReceiverEvent::PageResponse {
                    page: 1,
                    quality: PageQuality::Good
                },
                ReceiverEvent::PageStarted(2),
                ReceiverEvent::PageResponse {
                    page: 2,
                    quality: PageQuality::Good
                },
                ReceiverEvent::Completed { pages: 2 },
            ]
        );
        assert!(harness.receiver.is_done());
        assert_eq!(harness.receiver.next_deadline(), None);
    }

    #[test]
    fn responses_go_out_with_x_clear_and_the_final_bit_set() {
        let mut harness = Harness::answered();
        harness.train();
        let cfr = harness.sent.last().unwrap()[0].clone();
        // T.30 §5.3.6.1: X is 0 from the terminal that received the response to its DIS.
        assert_eq!(cfr, [0xFF, 0xC8, 0x21]);
    }

    #[test]
    fn short_training_gets_ftt_and_the_transmitter_may_retrain() {
        let mut harness = Harness::answered();
        harness.frame(Fcf::Dcs, true, &FIXTURE_DCS);
        // 0.5 s of zeros at 14 400 bit/s.
        harness.image(&[0; 900]);
        harness.image_end();
        assert_eq!(harness.last_fcfs(), [Fcf::Ftt]);
        assert!(harness
            .events
            .contains(&ReceiverEvent::TrainingFailed(SignallingRate::V17At14400)));
        // No DIS repeat after FTT: the transmitter owes a new DCS.
        harness.advance(harness.now + T4 + 10);
        assert_eq!(harness.last_fcfs(), [Fcf::Ftt]);
        harness.train();
    }

    #[test]
    fn a_broken_zero_run_fails_training() {
        let mut harness = Harness::answered();
        harness.frame(Fcf::Dcs, true, &FIXTURE_DCS);
        let mut tcf = [0u8; TCF_OCTETS];
        // A one bit every 0.5 s: no second-long run of zeros anywhere.
        for index in (0..TCF_OCTETS).step_by(900) {
            tcf[index] = 0x10;
        }
        harness.image(&tcf);
        harness.image_end();
        assert_eq!(harness.last_fcfs(), [Fcf::Ftt]);
    }

    #[test]
    fn zero_run_counts_bits_across_octets_in_transmission_order() {
        let mut run = ZeroRun::default();
        // 0x01: seven zeros (sent first) then a one. 0x80: a one, then seven zeros.
        run.push(&[0x01, 0x00, 0x80, 0x00, 0x00]);
        assert_eq!(run.longest, 23);
        let mut run = ZeroRun::default();
        run.push(&[0xF0]);
        run.push(&[0x0F]);
        assert_eq!(
            run.longest, 8,
            "four trailing zeros, then four leading ones"
        );
        let mut run = ZeroRun::default();
        run.push(&[0x00; 3]);
        assert_eq!(run.longest, 24);
    }

    #[test]
    fn dis_repeats_every_t4_until_t1() {
        let mut harness = Harness::answered();
        harness.advance(T4 - 1);
        assert_eq!(harness.sent.len(), 1);
        harness.advance(T4);
        assert_eq!(harness.sent.len(), 2);
        assert_eq!(harness.last_fcfs(), [Fcf::Dis]);
        harness.advance(T1 + T4);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert_eq!(
            harness.events,
            [ReceiverEvent::Failed {
                reason: FailReason::T1Expired,
                pages: 0
            }]
        );
        // DIS at 0, 3, ..., 33 s; at 36 s T1 has run out.
        assert_eq!(harness.sent.len(), 13);
    }

    #[test]
    fn carrier_from_the_transmitter_holds_the_dis_repeat() {
        let mut harness = Harness::answered();
        harness.advance(2_500);
        harness.receiver.carrier(2_500);
        harness.advance(5_400);
        assert_eq!(harness.sent.len(), 1, "a response is on its way");
        harness.advance(5_500);
        assert_eq!(harness.sent.len(), 2);
    }

    #[test]
    fn a_repeated_post_message_command_gets_the_same_response_once_counted() {
        let mut harness = Harness::answered();
        harness.train();
        harness.page();
        harness.quality(PageQuality::Good);
        harness.frame(Fcf::Mps, true, &[]);
        harness.frame(Fcf::Mps, true, &[]);
        assert_eq!(harness.sent.len(), 4, "DIS, CFR, MCF, MCF again");
        assert_eq!(harness.last_fcfs(), [Fcf::Mcf]);
        let responses = harness
            .events
            .iter()
            .filter(|event| matches!(event, ReceiverEvent::PageResponse { .. }))
            .count();
        assert_eq!(responses, 1);
        harness.page();
        assert!(harness.events.contains(&ReceiverEvent::PageStarted(2)));
    }

    #[test]
    fn a_repeated_eop_after_mcf_is_answered_again() {
        let mut harness = Harness::answered();
        harness.train();
        harness.page();
        harness.quality(PageQuality::Good);
        harness.frame(Fcf::PriEop, true, &[]);
        harness.frame(Fcf::Eop, true, &[]);
        assert_eq!(harness.last_fcfs(), [Fcf::Mcf]);
        assert_eq!(harness.sent.len(), 4);
        harness.frame(Fcf::Dcn, true, &[]);
        assert_eq!(
            harness.events.last(),
            Some(&ReceiverEvent::Completed { pages: 1 })
        );
    }

    #[test]
    fn crp_repeats_the_last_frames() {
        let mut harness = Harness::answered();
        harness.train();
        harness.frame(Fcf::Crp, true, &[]);
        assert_eq!(harness.sent.len(), 3);
        assert_eq!(harness.sent[1], harness.sent[2]);
    }

    #[test]
    fn a_bad_page_gets_rtn_and_keeps_its_number() {
        let mut harness = Harness::answered();
        harness.train();
        harness.page();
        harness.frame(Fcf::Mps, true, &[]);
        harness.quality(PageQuality::Bad);
        assert_eq!(harness.last_fcfs(), [Fcf::Rtn]);
        // The transmitter retrains and sends page 1 again.
        harness.train();
        harness.page();
        harness.frame(Fcf::Eop, true, &[]);
        harness.quality(PageQuality::Degraded);
        assert_eq!(harness.last_fcfs(), [Fcf::Rtp]);
        harness.frame(Fcf::Dcn, true, &[]);
        let started: Vec<_> = harness
            .events
            .iter()
            .filter(|event| matches!(event, ReceiverEvent::PageStarted(_)))
            .collect();
        assert_eq!(
            started,
            [
                &ReceiverEvent::PageStarted(1),
                &ReceiverEvent::PageStarted(1)
            ]
        );
        assert_eq!(
            harness.events.last(),
            Some(&ReceiverEvent::Completed { pages: 1 })
        );
    }

    #[test]
    fn rtp_after_mps_waits_for_a_new_dcs() {
        let mut harness = Harness::answered();
        harness.train();
        harness.page();
        harness.frame(Fcf::Mps, true, &[]);
        harness.quality(PageQuality::Degraded);
        assert_eq!(harness.last_fcfs(), [Fcf::Rtp]);
        assert_eq!(harness.image(&[0x00]), ImageData::Ignored);
        harness.train();
        harness.page();
        assert!(harness.events.contains(&ReceiverEvent::PageStarted(2)));
    }

    #[test]
    fn eom_returns_to_phase_b_with_a_new_dis() {
        let mut harness = Harness::answered();
        harness.train();
        harness.page();
        harness.quality(PageQuality::Good);
        harness.frame(Fcf::Eom, true, &[]);
        assert_eq!(harness.sent[harness.sent.len() - 2].len(), 1);
        assert_eq!(harness.last_fcfs(), [Fcf::Dis]);
        harness.train();
        harness.page();
        harness.quality(PageQuality::Good);
        harness.frame(Fcf::Eop, true, &[]);
        harness.frame(Fcf::Dcn, true, &[]);
        assert_eq!(
            harness.events.last(),
            Some(&ReceiverEvent::Completed { pages: 2 })
        );
    }

    #[test]
    fn no_command_within_t2_after_a_page_disconnects() {
        let mut harness = Harness::answered();
        harness.train();
        harness.page();
        let ended = harness.now;
        harness.advance(ended + T2 - 1);
        assert!(!harness.receiver.is_done());
        harness.advance(ended + T2);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert_eq!(
            harness.events.last(),
            Some(&ReceiverEvent::Failed {
                reason: FailReason::Timeout,
                pages: 0
            })
        );
    }

    #[test]
    fn a_missing_dcn_after_the_last_mcf_still_completes() {
        let mut harness = Harness::answered();
        harness.train();
        harness.page();
        harness.quality(PageQuality::Good);
        harness.frame(Fcf::Eop, true, &[]);
        harness.advance(harness.now + T2);
        assert_eq!(
            harness.events.last(),
            Some(&ReceiverEvent::Completed { pages: 1 })
        );
        assert_eq!(harness.last_fcfs(), [Fcf::Mcf], "nothing more is sent");
    }

    #[test]
    fn dcn_before_the_end_fails_without_a_dcn_of_our_own() {
        let mut harness = Harness::answered();
        harness.train();
        harness.frame(Fcf::Dcn, true, &[]);
        assert_eq!(
            harness.events.last(),
            Some(&ReceiverEvent::Failed {
                reason: FailReason::RemoteDisconnect,
                pages: 0
            })
        );
        assert_eq!(harness.last_fcfs(), [Fcf::Cfr]);
        // Done: nothing reacts any more.
        harness.frame(Fcf::Dcs, true, &FIXTURE_DCS);
        assert_eq!(harness.events.len(), 2);
    }

    #[test]
    fn a_dcs_selecting_what_was_not_offered_disconnects() {
        // FIF octet 4 with bit 27 (ECM); octet 3's extend bit set so it is part of the field.
        let ecm = [0x00, 0x47, 0x1F, 0x20];
        for (config, fif, reason) in [
            (
                ReceiverConfig::default(),
                &ecm[..],
                "error correction mode was not offered",
            ),
            (
                ReceiverConfig {
                    modems: ModemCapability::V27terAndV29,
                    ..ReceiverConfig::default()
                },
                &FIXTURE_DCS[..],
                "DCS rate was not offered",
            ),
            (
                ReceiverConfig {
                    fine: false,
                    ..ReceiverConfig::default()
                },
                &FIXTURE_DCS[..],
                "fine resolution was not offered",
            ),
            (
                ReceiverConfig {
                    two_dimensional: false,
                    ..ReceiverConfig::default()
                },
                &FIXTURE_DCS[..],
                "two-dimensional coding was not offered",
            ),
            (
                ReceiverConfig::default(),
                &[0x00, 0x47, 0x5E][..],
                "recording width other than 215 mm was not offered",
            ),
            (
                ReceiverConfig::default(),
                &[0x00, 0x4B, 0x1E][..],
                "DCS rate is not a valid DCS rate",
            ),
        ] {
            let mut harness = Harness::new(ReceiverConfig {
                send_ced: false,
                ..config
            });
            harness.receiver.start(0);
            harness.drain();
            harness.frame(Fcf::Dcs, true, fif);
            assert_eq!(harness.last_fcfs(), [Fcf::Dcn], "{reason}");
            assert_eq!(
                harness.events,
                [ReceiverEvent::Failed {
                    reason: FailReason::Incompatible(reason),
                    pages: 0
                }]
            );
        }
    }

    #[test]
    fn ecm_signals_and_polling_are_refused() {
        for fcf in [Fcf::Pps, Fcf::Dtc] {
            let mut harness = Harness::answered();
            harness.frame(fcf, true, &[0; 4]);
            assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
            assert_eq!(
                harness.events,
                [ReceiverEvent::Failed {
                    reason: FailReason::Unexpected(fcf),
                    pages: 0
                }]
            );
        }
    }

    #[test]
    fn image_data_nobody_expects_is_ignored() {
        let mut harness = Harness::answered();
        assert_eq!(harness.image(&[0; 10]), ImageData::Ignored);
        harness.image_end();
        assert_eq!(harness.sent.len(), 1);
    }

    #[test]
    fn a_bad_local_ident_is_refused() {
        assert_eq!(
            Receiver::new(ReceiverConfig {
                local_ident: "fax".into(),
                ..ReceiverConfig::default()
            })
            .err(),
            Some(T30Error::IdentCharacter(b'f'))
        );
    }

    #[test]
    fn offered_rates_follow_table_2() {
        use SignallingRate as Rate;
        assert!(offers(ModemCapability::V27terFallback, Rate::V27terAt2400));
        assert!(!offers(ModemCapability::V27terFallback, Rate::V27terAt4800));
        assert!(offers(ModemCapability::V27ter, Rate::V27terAt4800));
        assert!(!offers(ModemCapability::V27ter, Rate::V29At9600));
        assert!(offers(ModemCapability::V29, Rate::V29At7200));
        assert!(!offers(ModemCapability::V29, Rate::V27terAt2400));
        assert!(offers(ModemCapability::V27terAndV29, Rate::V27terAt2400));
        assert!(!offers(ModemCapability::V27terAndV29, Rate::V17At9600));
        for rate in Rate::ALL {
            assert!(offers(ModemCapability::V27terV29AndV17, rate));
            assert!(!offers(ModemCapability::Other(0b1110), rate));
        }
    }
}
