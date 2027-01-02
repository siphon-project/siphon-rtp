//! The called terminal's T.30 procedure: answer, identify, accept the transmitter's DCS and training,
//! take each page and confirm it (T.30 §5, Figures 5-2b and 5-2c), with or without error correction
//! mode (T.30 Annex A).
//!
//! Sans-I/O. The caller feeds in what arrives (frames, image data, the end of image data) with the
//! time on the session's logical clock, calls [`Receiver::tick`] at [`Receiver::next_deadline`], and
//! drains [`Receiver::poll`] for frames to send and events to report. Nothing here reads a clock,
//! sleeps or touches a socket, so the same core runs over T.38 and, later, over audio modems.
//!
//! Without ECM, page quality is the caller's to judge: it decodes the page data this receiver hands
//! back as [`ImageData::Page`], and reports the verdict with [`Receiver::page_complete`]. The
//! post-message response (MCF, RTP or RTN) waits for that verdict if the command arrives first.
//!
//! With ECM the page arrives as FCD frames, which this receiver collects block by block, asking for
//! missing frames again with PPR until the block is whole. Each finished block is reported as
//! [`ReceiverEvent::BlockReceived`] and its data read with [`Receiver::block_data`]; the caller
//! does not judge quality, because a whole block is error-free by construction.

use std::collections::VecDeque;

use super::block::EcmBlock;
use super::capabilities::{
    bits, Capabilities, CapabilitiesBuilder, ModemCapability, SignallingRate,
};
use super::ecm::{self, FcdFrame, PartialPageSignal, PostMessage as BlockEnd, MAX_FCD_DATA};
use super::frame::{Fcf, Frame};
use super::ident;
use super::session::{
    capped_modems, dcs_scan_line_ms, frame_octets, offers, within_cap, LOWEST_BIT_RATE,
};
pub use super::session::{Coding, FailReason, Millis, Negotiated, T1, T2, T4};
use super::T30Error;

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
        /// Without ECM, the caller's verdict, which picked the response. With ECM, `Good` when every
        /// block of the page arrived whole and `Bad` when the transmitter gave up on one (EOR).
        quality: PageQuality,
    },
    /// An ECM block is final: its data is ready in [`Receiver::block_data`] until the next frame
    /// is fed in. Confirmed with MCF when whole, or with ERR when the transmitter gave up on it.
    BlockReceived {
        /// The page it belongs to, from 1.
        page: u32,
        /// The block counter within the page, from 0 (the PPS counter).
        block: u8,
        /// Frames in the block.
        frames: u16,
        /// Frames that never arrived and are left out of the data (only after EOR).
        missing: u16,
    },
    /// The transmitter will carry on correcting the block at this rate after four PPRs (CTC, T.30
    /// A.4.1); CTR went out.
    ContinueToCorrect(SignallingRate),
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
    /// Offer error correction mode (DIS bit 27, T.30 Annex A).
    pub ecm: bool,
    /// Offer T.6 (MMR) coding (DIS bit 31). Only offered together with ECM, which T.6 needs.
    pub t6: bool,
    /// Set DIS bit 3, real-time Internet fax: the session runs over T.38.
    pub t38: bool,
    /// Answer with CED before the first DIS.
    pub send_ced: bool,
    /// The fastest rate to receive at, in bit/s; `None` for every rate `modems` has. A cap that falls
    /// between two rates of one modem allows the slower.
    pub max_bit_rate: Option<u32>,
}

impl Default for ReceiverConfig {
    fn default() -> Self {
        Self {
            local_ident: String::new(),
            modems: ModemCapability::V27terV29AndV17,
            fine: true,
            two_dimensional: true,
            ecm: true,
            t6: true,
            t38: true,
            send_ced: true,
            max_bit_rate: None,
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
    /// CFR or MCF sent, page data expected; with ECM also after PPR or CTR, for the frames asked
    /// for again.
    AwaitPage,
    ReceivingPage,
    /// ECM: the block's frames ended (RCP); its PPS, EOR or CTC is expected.
    AwaitBlockCommand,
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
    /// When those frames were handed out, until [`Receiver::transmitted`] says they went.
    emitted_at: Option<Millis>,
    /// The caller's time at the latest call that can send frames (`carrier` and `image_data` never
    /// do, and stay off this per-packet store).
    clock: Millis,
    /// The post-message command answered last, to answer its repetition the same way.
    last_answered: Option<PostMessage>,
    /// The page being received or answered, from 1.
    page: u32,
    /// Pages confirmed with MCF or RTP.
    confirmed: u32,
    /// Present when ECM is offered.
    ecm: Option<EcmReceive>,
    /// What the latest accepted DCS selected.
    negotiated: Option<Negotiated>,
    outputs: VecDeque<Output>,
}

/// The receiver's error correction mode state (T.30 Annex A).
#[derive(Debug)]
struct EcmReceive {
    block: EcmBlock,
    /// The frame size of the session's DCS; `None` while the session runs without ECM.
    frame_size: Option<usize>,
    /// A block has frames (or its PPS) and is not final yet.
    block_open: bool,
    /// A page has started and not ended.
    page_open: bool,
    /// The open page has a block the transmitter gave up on.
    page_damaged: bool,
    /// The latest PPS of the open block, with the frame count of the first: the block's size.
    pps: Option<PartialPageSignal>,
    /// The block made final last: its page and block counters and the response it got (MCF or
    /// ERR), to answer its command again when that response was lost. Kept apart from the frames
    /// sent last, because after EOM a DIS follows the response. Forgotten at the next DCS, where the
    /// counters may start over.
    last_final: Option<LastFinal>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LastFinal {
    page: u8,
    block: u8,
    response: Fcf,
}

impl Receiver {
    /// A receiver that has not answered yet.
    ///
    /// # Errors
    /// [`T30Error::IdentCharacter`] or [`T30Error::IdentTooLong`] for an unusable local ident,
    /// [`T30Error::RateCap`] for a rate cap below 2400 bit/s.
    pub fn new(config: ReceiverConfig) -> Result<Self, T30Error> {
        if let Some(cap) = config.max_bit_rate.filter(|&cap| cap < LOWEST_BIT_RATE) {
            return Err(T30Error::RateCap(cap));
        }
        let mut identification = Vec::with_capacity(2);
        if !config.local_ident.is_empty() {
            let mut csi = Vec::with_capacity(ident::IDENT_OCTETS);
            ident::encode(&config.local_ident, &mut csi)?;
            identification.push(frame_octets(false, Fcf::Csi, &csi));
        }
        let mut dis = CapabilitiesBuilder::new();
        dis.modem_capability(capped_modems(config.modems, config.max_bit_rate));
        // Bits below 128 are always in range, so these cannot fail.
        let _ = dis.set(bits::T38, config.t38);
        let _ = dis.set(bits::RECEIVER, true);
        let _ = dis.set(bits::FINE, config.fine);
        let _ = dis.set(bits::TWO_DIMENSIONAL, config.two_dimensional);
        let _ = dis.set(bits::ECM, config.ecm);
        // T.30 Table 2: T.6 coding only with ECM.
        let _ = dis.set(bits::T6, config.t6 && config.ecm);
        // Width 215 mm only (bits 17-18 = 00), unlimited length (01), and a 0 ms minimum scan line
        // time (111): pages land in memory, not on a print head.
        let _ = dis.set_field(bits::RECORDING_LENGTH, 2, 0b01);
        let _ = dis.set_field(bits::MINIMUM_SCAN_LINE_TIME, 3, 0b111);
        let mut fif = Vec::new();
        dis.encode(&mut fif);
        identification.push(frame_octets(true, Fcf::Dis, &fif));
        // The block store is the receiver's one large allocation (64 KiB), made up front so no frame
        // ever allocates.
        let ecm = config.ecm.then(|| EcmReceive {
            block: EcmBlock::new(),
            frame_size: None,
            block_open: false,
            page_open: false,
            page_damaged: false,
            pps: None,
            last_final: None,
        });
        Ok(Self {
            config,
            identification,
            state: State::Idle,
            deadline: None,
            t1_end: None,
            remote_ident: None,
            last_sent: Vec::new(),
            emitted_at: None,
            clock: 0,
            last_answered: None,
            page: 0,
            confirmed: 0,
            ecm,
            negotiated: None,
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

    /// What the latest accepted DCS selected, once one has arrived.
    #[must_use]
    pub fn negotiated(&self) -> Option<&Negotiated> {
        self.negotiated.as_ref()
    }

    /// End the session now: DCN (T.30 §5.3.6.1.8 item 1, phase E) unless nothing was sent yet, then
    /// [`ReceiverEvent::Failed`] with [`FailReason::Stopped`]. Nothing after it is answered.
    pub fn stop(&mut self, now: Millis) {
        self.clock = now;
        match self.state {
            State::Done => {}
            State::Idle => self.fail(FailReason::Stopped, false),
            _ => self.fail(FailReason::Stopped, true),
        }
    }

    /// Answer the call: silence, CED, then CSI and DIS (T.30 §4.1.1, §5.2). Without CED the
    /// identification goes out at once.
    pub fn start(&mut self, now: Millis) {
        self.clock = now;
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
        self.clock = now;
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

    /// The frames of the last [`Output::SendFrames`] finished going out at `now`. A timer started
    /// when they were handed out runs from here instead: T.30 counts T2 and T4 from the end of our
    /// signal (§5.4.3.1, Figure 5-2), and a V.21 burst takes a second or two on the wire. Without
    /// this call the timers run from the hand-out, which suits a caller that sends at once.
    pub fn transmitted(&mut self, now: Millis) {
        let Some(emitted_at) = self.emitted_at.take() else {
            return;
        };
        if let Some(deadline) = &mut self.deadline {
            if *deadline > emitted_at {
                *deadline += now.saturating_sub(emitted_at);
            }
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
            | State::AwaitBlockCommand
            | State::AwaitTraining(_) => self.deadline = Some(now + T2),
            _ => {}
        }
    }

    /// A frame with a good FCS arrived.
    pub fn frame(&mut self, frame: Frame<'_>, now: Millis) {
        self.clock = now;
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
            Fcf::Pps | Fcf::Eor | Fcf::Rr | Fcf::Ctc | Fcf::Fcd | Fcf::Rcp if self.ecm_active() => {
                self.ecm_frame(frame, now);
            }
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
        if self.ecm_active() && matches!(self.state, State::AwaitPage | State::ReceivingPage) {
            // ECM pages come as FCD frames; non-ECM data now is not part of the page.
            return ImageData::Ignored;
        }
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
        self.clock = now;
        match self.state {
            State::ReceivingTraining(rate, run) => {
                let needed = u64::from(rate.bit_rate()) * TCF_ZERO_RUN / 1_000;
                // Above the cap the training is refused however good it is: FTT makes the
                // transmitter retrain slower (T.30 §5.3.6.1.4 item 2).
                if run.longest >= needed && within_cap(self.config.max_bit_rate, rate) {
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
            State::ReceivingPage if !self.ecm_active() => {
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
        self.clock = now;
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

    /// The data of the ECM block [`ReceiverEvent::BlockReceived`] reported last: its frames in
    /// order, without the ones that never arrived. Valid until the next frame is fed in; empty
    /// without ECM.
    #[must_use]
    pub fn block_data(&self) -> &[u8] {
        self.ecm.as_ref().map_or(&[], |ecm| ecm.block.assembled())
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
                if let Some(ecm) = &mut self.ecm {
                    ecm.frame_size = negotiated.ecm_frame_size.map(usize::from);
                    ecm.block_open = false;
                    ecm.page_open = false;
                    ecm.last_final = None;
                }
                self.state = State::AwaitTraining(negotiated.rate);
                self.deadline = Some(now + T2);
                self.negotiated = Some(negotiated.clone());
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
        let ecm = set(bits::ECM);
        if ecm && !self.config.ecm {
            return Err("error correction mode was not offered");
        }
        let coding = if set(bits::T6) {
            if !(self.config.t6 && self.config.ecm) {
                return Err("T.6 coding was not offered");
            }
            // T.30 Table 2: T.6 coding only with ECM.
            if !ecm {
                return Err("T.6 coding without error correction mode");
            }
            Coding::Mmr
        } else if set(bits::TWO_DIMENSIONAL) {
            if !self.config.two_dimensional {
                return Err("two-dimensional coding was not offered");
            }
            Coding::Mr
        } else {
            Coding::Mh
        };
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
        let minimum_scan_line_ms = dcs
            .minimum_scan_line_time()
            .and_then(dcs_scan_line_ms)
            .ok_or("DCS minimum scan line time is invalid")?;
        // T.30 A.3.2 and Table 2 bit 28: 256 octets, or 64 with the bit set.
        let ecm_frame_size = ecm.then(|| {
            if set(bits::FRAME_SIZE_64) {
                64
            } else {
                MAX_FCD_DATA as u16
            }
        });
        Ok(Negotiated {
            rate,
            fine,
            coding,
            ecm_frame_size,
            recording_length,
            minimum_scan_line_ms,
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

    /// Whether the session's DCS selected ECM.
    fn ecm_active(&self) -> bool {
        self.ecm
            .as_ref()
            .is_some_and(|ecm| ecm.frame_size.is_some())
    }

    /// An ECM frame in an ECM session (T.30 Annex A, T.4 Annex A). Malformed commands get no
    /// response (T.30 §5.4.1): the transmitter repeats them or gives up.
    fn ecm_frame(&mut self, frame: Frame<'_>, now: Millis) {
        match frame.fcf {
            Fcf::Fcd => {
                if !matches!(self.state, State::AwaitPage | State::ReceivingPage) {
                    return;
                }
                let Ok(fcd) = FcdFrame::parse(frame.fif) else {
                    return;
                };
                self.open_block();
                if let Some(ecm) = &mut self.ecm {
                    ecm.block.store(fcd);
                }
                self.state = State::ReceivingPage;
                self.deadline = Some(now + T2);
            }
            // Return to control: the block's frames are over (T.4 A.3.6.3), the command follows.
            Fcf::Rcp => {
                if self.state == State::ReceivingPage {
                    self.state = State::AwaitBlockCommand;
                    self.deadline = Some(now + T2);
                }
            }
            Fcf::Pps => {
                if let Ok(pps) = PartialPageSignal::parse(frame.fif) {
                    self.partial_page_signal(pps, now);
                }
            }
            Fcf::Eor => {
                if let Ok(end) = ecm::parse_end_of_retransmission(frame.fif) {
                    self.end_of_retransmission(end, now);
                }
            }
            Fcf::Ctc => {
                if let Ok(rate) = ecm::parse_continue_to_correct(frame.fif) {
                    self.continue_to_correct(rate, now);
                }
            }
            // A.5.4: the transmitter asks whether we are ready. This receiver is never busy, so the
            // answer is the response the last block got (MCF or ERR) again.
            Fcf::Rr => {
                self.repeat_block_response(|_| true, now);
            }
            _ => {}
        }
    }

    /// Frames for a block are coming: start the block, and the page, if they are not open yet.
    fn open_block(&mut self) {
        let Some(ecm) = &mut self.ecm else {
            return;
        };
        if ecm.block_open {
            return;
        }
        ecm.block.start(ecm.frame_size.unwrap_or(MAX_FCD_DATA));
        ecm.block_open = true;
        ecm.pps = None;
        if !ecm.page_open {
            ecm.page_open = true;
            ecm.page_damaged = false;
            self.page += 1;
            self.outputs
                .push_back(Output::Event(ReceiverEvent::PageStarted(self.page)));
        }
    }

    /// PPS: MCF when every frame of the block is held, otherwise PPR for the rest (T.30 A.4.4).
    fn partial_page_signal(&mut self, pps: PartialPageSignal, now: Millis) {
        let Some(ecm) = &self.ecm else {
            return;
        };
        // Our MCF was lost and the transmitter repeated its PPS (T.30 §5.4.2): answer it again,
        // without taking the block twice.
        if !ecm.block_open
            && self
                .repeat_block_response(|last| last.page == pps.page && last.block == pps.block, now)
        {
            return;
        }
        if !matches!(
            self.state,
            State::AwaitPage | State::ReceivingPage | State::AwaitBlockCommand
        ) {
            return;
        }
        // A block whose frames were all lost still opens here.
        self.open_block();
        let Some(ecm) = &mut self.ecm else {
            return;
        };
        // A PPS ends a partial page: the block, or the frames sent again after a PPR (A.2.3). Its
        // frame counter counts that partial page, so the block's size is the first PPS's count.
        let frames = ecm.pps.map_or(pps.frames, |first| first.frames);
        ecm.pps = Some(PartialPageSignal { frames, ..pps });
        if ecm.block.missing_count(frames) == 0 {
            self.finish_block(Fcf::Mcf, now);
        } else {
            let request = ecm.block.missing(frames);
            self.send(vec![frame_octets(true, Fcf::Ppr, request.octets())]);
            self.state = State::AwaitPage;
            self.deadline = Some(now + T2);
        }
    }

    /// EOR after the fourth PPR: the transmitter gives up on the missing frames. ERR, and the block
    /// goes to the caller without them (T.30 A.4.3, A.4.4).
    fn end_of_retransmission(&mut self, end: BlockEnd, now: Millis) {
        let Some(ecm) = &mut self.ecm else {
            return;
        };
        if !ecm.block_open {
            // Our ERR was lost and the EOR repeated.
            self.repeat_block_response(|last| last.response == Fcf::Err, now);
            return;
        }
        // The frame count comes from the block's PPS; an EOR before any PPS refers to nothing.
        let Some(pps) = &mut ecm.pps else {
            return;
        };
        pps.post_message = end;
        ecm.page_damaged = true;
        self.finish_block(Fcf::Err, now);
    }

    /// CTC after the fourth PPR: the transmitter keeps correcting, possibly at a lower rate. CTR,
    /// and the frames asked for come again (T.30 A.4.1, A.4.2).
    fn continue_to_correct(&mut self, rate: SignallingRate, now: Millis) {
        if !self.ecm.as_ref().is_some_and(|ecm| ecm.block_open) {
            return;
        }
        let repeated = self.last_sent_is(Fcf::Ctr);
        self.send(vec![frame_octets(true, Fcf::Ctr, &[])]);
        if !repeated {
            self.outputs
                .push_back(Output::Event(ReceiverEvent::ContinueToCorrect(rate)));
        }
        self.state = State::AwaitPage;
        self.deadline = Some(now + T2);
    }

    /// Make the open block final, confirm it with `response` (MCF or ERR), and go where the block's
    /// post-message command says (T.30 Figure A.1/A.2 FCF2; Figure 5-2c for MPS, EOP and EOM).
    fn finish_block(&mut self, response: Fcf, now: Millis) {
        let Some(ecm) = &mut self.ecm else {
            return;
        };
        let Some(pps) = ecm.pps else {
            return;
        };
        let missing = ecm.block.missing_count(pps.frames);
        ecm.block.assemble(pps.frames);
        ecm.block_open = false;
        ecm.last_final = Some(LastFinal {
            page: pps.page,
            block: pps.block,
            response,
        });
        let page_ends = pps.post_message != BlockEnd::PartialPage;
        let quality = if ecm.page_damaged {
            PageQuality::Bad
        } else {
            PageQuality::Good
        };
        if page_ends {
            ecm.page_open = false;
        }
        self.outputs
            .push_back(Output::Event(ReceiverEvent::BlockReceived {
                page: self.page,
                block: pps.block,
                frames: pps.frames,
                missing,
            }));
        self.send(vec![frame_octets(true, response, &[])]);
        self.deadline = Some(now + T2);
        if page_ends {
            // A page with a block given up on is not confirmed, but it is not sent again either:
            // after ERR the transmitter goes on (A.4.3).
            if quality == PageQuality::Good {
                self.confirmed += 1;
            }
            self.outputs
                .push_back(Output::Event(ReceiverEvent::PageResponse {
                    page: self.page,
                    quality,
                }));
        }
        match pps.post_message {
            BlockEnd::PartialPage | BlockEnd::Mps | BlockEnd::PriMps => {
                self.state = State::AwaitPage;
            }
            BlockEnd::Eop | BlockEnd::PriEop => self.state = State::AwaitDisconnect,
            BlockEnd::Eom | BlockEnd::PriEom => self.send_identification(now),
        }
    }

    /// Send the last block's response again if no block is open and `applies` to it. Returns
    /// whether it was sent.
    fn repeat_block_response(&mut self, applies: impl Fn(&LastFinal) -> bool, now: Millis) -> bool {
        let Some(last) = self
            .ecm
            .as_ref()
            .filter(|ecm| !ecm.block_open)
            .and_then(|ecm| ecm.last_final)
            .filter(|last| applies(last))
        else {
            return false;
        };
        self.send(vec![frame_octets(true, last.response, &[])]);
        self.deadline = Some(now + T2);
        true
    }

    fn last_sent_is(&self, fcf: Fcf) -> bool {
        self.last_sent
            .last()
            .and_then(|octets| Frame::parse(octets).ok())
            .is_some_and(|frame| frame.fcf == fcf)
    }

    fn send(&mut self, frames: Vec<Vec<u8>>) {
        self.emitted_at = Some(self.clock);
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
    /// The DCS FIF spandsp's sender sent in the v2-ecm fixture: V.17 14400, fine, ECM with 256-octet
    /// frames, T.6.
    const ECM_DCS: [u8; 4] = [0x00, 0x46, 0x1F, 0x22];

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

        /// An answered receiver given `dcs` (an ECM DCS) and a good TCF, ending in CFR.
        fn ecm_trained(dcs: &[u8]) -> Self {
            let mut harness = Self::answered();
            harness.frame(Fcf::Dcs, true, dcs);
            harness.image(&[0; TCF_OCTETS]);
            harness.image_end();
            assert_eq!(harness.last_fcfs(), [Fcf::Cfr]);
            harness
        }

        /// FCD frame `number`, each data octet the frame number, `length` octets.
        fn fcd(&mut self, number: u8, length: usize) {
            let mut fif = Vec::new();
            FcdFrame {
                number,
                data: &vec![number; length],
            }
            .encode(&mut fif)
            .unwrap();
            self.frame(Fcf::Fcd, false, &fif);
        }

        fn pps(&mut self, post_message: BlockEnd, page: u8, block: u8, frames: u16) {
            let mut fif = Vec::new();
            PartialPageSignal {
                post_message,
                page,
                block,
                frames,
            }
            .encode(&mut fif)
            .unwrap();
            self.frame(Fcf::Pps, true, &fif);
        }

        /// The FIF of the last frame sent.
        fn last_fif(&self) -> Vec<u8> {
            let octets = self.sent.last().unwrap().last().unwrap();
            Frame::parse(octets).unwrap().fif.to_vec()
        }

        fn count(&self, matches: impl Fn(&ReceiverEvent) -> bool) -> usize {
            self.events.iter().filter(|event| matches(event)).count()
        }
    }

    /// Frame `number`'s data as [`Harness::fcd`] sends it.
    fn frame_data(number: u8, length: usize) -> Vec<u8> {
        vec![number; length]
    }

    #[test]
    fn receives_an_ecm_page_in_two_blocks() {
        let mut harness = Harness::ecm_trained(&ECM_DCS);
        assert!(harness.events.iter().any(|event| matches!(
            event,
            ReceiverEvent::Negotiated(Negotiated {
                coding: Coding::Mmr,
                ecm_frame_size: Some(256),
                ..
            })
        )));
        for number in 0..=u8::MAX {
            harness.fcd(number, 256);
        }
        harness.frame(Fcf::Rcp, false, &[]);
        harness.pps(BlockEnd::PartialPage, 0, 0, 256);
        assert_eq!(harness.last_fcfs(), [Fcf::Mcf]);
        assert_eq!(
            harness.events.last(),
            Some(&ReceiverEvent::BlockReceived {
                page: 1,
                block: 0,
                frames: 256,
                missing: 0
            })
        );
        let data = harness.receiver.block_data();
        assert_eq!(data.len(), 65_536);
        assert_eq!(&data[256 * 7..256 * 8], &frame_data(7, 256)[..]);

        // The page's short block, its last frame short (T.4 A.3.4).
        harness.fcd(0, 256);
        harness.fcd(1, 256);
        harness.fcd(2, 10);
        harness.frame(Fcf::Rcp, false, &[]);
        harness.pps(BlockEnd::Eop, 0, 1, 3);
        assert_eq!(harness.last_fcfs(), [Fcf::Mcf]);
        assert_eq!(harness.receiver.block_data().len(), 522);
        harness.frame(Fcf::Dcn, true, &[]);

        assert_eq!(
            harness.events[1..],
            [
                ReceiverEvent::PageStarted(1),
                ReceiverEvent::BlockReceived {
                    page: 1,
                    block: 0,
                    frames: 256,
                    missing: 0
                },
                ReceiverEvent::BlockReceived {
                    page: 1,
                    block: 1,
                    frames: 3,
                    missing: 0
                },
                ReceiverEvent::PageResponse {
                    page: 1,
                    quality: PageQuality::Good
                },
                ReceiverEvent::Completed { pages: 1 },
            ]
        );
    }

    #[test]
    fn missing_frames_are_asked_for_with_ppr_until_the_block_is_whole() {
        let mut harness = Harness::ecm_trained(&ECM_DCS);
        harness.fcd(0, 256);
        harness.fcd(2, 256);
        harness.frame(Fcf::Rcp, false, &[]);
        harness.pps(BlockEnd::Mps, 0, 0, 4);
        assert_eq!(harness.last_fcfs(), [Fcf::Ppr]);
        // Frames 1 and 3 (0x40, 0x10), and 4 to 255, which do not exist (A.4.4 note 1).
        let mut expected = [0xFF; 32];
        expected[0] = 0x40 | 0x10 | 0x0F;
        assert_eq!(harness.last_fif(), expected);

        // The PPS after a retransmission counts the frames of that partial page, not of the block
        // (A.2.3; spandsp's sender in the v2-ecm-ppr fixture does the same).
        harness.fcd(1, 256);
        harness.frame(Fcf::Rcp, false, &[]);
        harness.pps(BlockEnd::Mps, 0, 0, 1);
        expected[0] = 0x10 | 0x0F;
        assert_eq!(
            harness.last_fif(),
            expected,
            "frame 1 arrived, frame 3 still missing"
        );

        harness.fcd(3, 256);
        harness.frame(Fcf::Rcp, false, &[]);
        harness.pps(BlockEnd::Mps, 0, 0, 1);
        assert_eq!(harness.last_fcfs(), [Fcf::Mcf]);
        assert_eq!(harness.receiver.block_data().len(), 1024, "the whole block");
        let data = harness.receiver.block_data();
        assert!((0..4)
            .all(|number| data[number * 256..(number + 1) * 256]
                == frame_data(number as u8, 256)[..]));
        assert_eq!(
            harness.count(|event| matches!(event, ReceiverEvent::PageStarted(_))),
            1
        );

        // MPS: the next page follows without a new DCS.
        harness.fcd(0, 100);
        harness.pps(BlockEnd::Eop, 1, 0, 1);
        assert_eq!(harness.last_fcfs(), [Fcf::Mcf]);
        harness.frame(Fcf::Dcn, true, &[]);
        assert!(harness.events.contains(&ReceiverEvent::PageStarted(2)));
        assert_eq!(
            harness.events.last(),
            Some(&ReceiverEvent::Completed { pages: 2 })
        );
    }

    #[test]
    fn a_block_whose_frames_all_got_lost_is_asked_for_whole() {
        let mut harness = Harness::ecm_trained(&ECM_DCS);
        harness.pps(BlockEnd::Eop, 0, 0, 2);
        assert_eq!(harness.last_fcfs(), [Fcf::Ppr]);
        assert_eq!(harness.last_fif(), [0xFF; 32]);
        assert!(harness.events.contains(&ReceiverEvent::PageStarted(1)));
        harness.fcd(0, 256);
        harness.fcd(1, 256);
        harness.pps(BlockEnd::Eop, 0, 0, 2);
        assert_eq!(harness.last_fcfs(), [Fcf::Mcf]);
        assert_eq!(
            harness.count(|event| matches!(event, ReceiverEvent::PageStarted(_))),
            1
        );
    }

    #[test]
    fn ctc_gets_ctr_and_the_correction_carries_on() {
        let mut harness = Harness::ecm_trained(&ECM_DCS);
        harness.fcd(0, 256);
        harness.pps(BlockEnd::Eop, 0, 0, 2);
        assert_eq!(harness.last_fcfs(), [Fcf::Ppr]);
        // Bits 1 to 16 of a DCS; bits 11 to 14 = 0101, V.17 12000.
        harness.frame(Fcf::Ctc, true, &[0x00, 0x14]);
        assert_eq!(harness.last_fcfs(), [Fcf::Ctr]);
        // Our CTR was lost: the same CTC again gets CTR again, reported once.
        harness.frame(Fcf::Ctc, true, &[0x00, 0x14]);
        assert_eq!(harness.last_fcfs(), [Fcf::Ctr]);
        assert_eq!(
            harness.count(
                |event| *event == ReceiverEvent::ContinueToCorrect(SignallingRate::V17At12000)
            ),
            1
        );
        harness.fcd(1, 256);
        harness.pps(BlockEnd::Eop, 0, 0, 1);
        assert_eq!(harness.last_fcfs(), [Fcf::Mcf]);
        assert_eq!(harness.receiver.block_data().len(), 512);
    }

    #[test]
    fn eor_gets_err_and_the_block_goes_on_without_its_missing_frames() {
        let mut harness = Harness::ecm_trained(&ECM_DCS);
        harness.fcd(0, 256);
        harness.fcd(2, 256);
        harness.pps(BlockEnd::Eop, 0, 0, 3);
        assert_eq!(harness.last_fcfs(), [Fcf::Ppr]);
        harness.frame(Fcf::Eor, true, &[BlockEnd::Eop.code()]);
        assert_eq!(harness.last_fcfs(), [Fcf::Err]);
        let data = harness.receiver.block_data();
        assert_eq!(data.len(), 512);
        assert_eq!(&data[256..], &frame_data(2, 256)[..]);
        // Our ERR was lost.
        harness.frame(Fcf::Eor, true, &[BlockEnd::Eop.code()]);
        assert_eq!(harness.last_fcfs(), [Fcf::Err]);
        harness.frame(Fcf::Dcn, true, &[]);
        assert_eq!(
            harness.events[2..],
            [
                ReceiverEvent::BlockReceived {
                    page: 1,
                    block: 0,
                    frames: 3,
                    missing: 1
                },
                ReceiverEvent::PageResponse {
                    page: 1,
                    quality: PageQuality::Bad
                },
                ReceiverEvent::Completed { pages: 0 },
            ]
        );
    }

    #[test]
    fn a_repeated_pps_after_mcf_is_answered_without_taking_the_block_twice() {
        let mut harness = Harness::ecm_trained(&ECM_DCS);
        harness.fcd(0, 256);
        harness.pps(BlockEnd::Mps, 0, 0, 1);
        harness.pps(BlockEnd::Mps, 0, 0, 1);
        assert_eq!(harness.last_fcfs(), [Fcf::Mcf]);
        assert_eq!(harness.sent.len(), 4, "DIS, CFR, MCF, MCF again");
        assert_eq!(
            harness.count(|event| matches!(event, ReceiverEvent::BlockReceived { .. })),
            1
        );
        // Receive ready? The last response again.
        harness.frame(Fcf::Rr, true, &[]);
        assert_eq!(harness.last_fcfs(), [Fcf::Mcf]);
        harness.fcd(0, 256);
        assert!(harness.events.contains(&ReceiverEvent::PageStarted(2)));
    }

    #[test]
    fn sixty_four_octet_frames_are_honoured() {
        // DCS bit 28: 64-octet frames.
        let mut harness = Harness::ecm_trained(&[0x00, 0x46, 0x1F, 0x32]);
        assert!(harness.events.iter().any(|event| matches!(
            event,
            ReceiverEvent::Negotiated(Negotiated {
                ecm_frame_size: Some(64),
                ..
            })
        )));
        harness.fcd(0, 64);
        // Longer than the frame size: not a frame of this block.
        harness.fcd(1, 256);
        harness.pps(BlockEnd::Eop, 0, 0, 2);
        assert_eq!(harness.last_fcfs(), [Fcf::Ppr]);
        harness.fcd(1, 64);
        harness.pps(BlockEnd::Eop, 0, 0, 1);
        assert_eq!(harness.last_fcfs(), [Fcf::Mcf]);
        assert_eq!(harness.receiver.block_data().len(), 128);
    }

    #[test]
    fn eom_in_ecm_returns_to_phase_b() {
        let mut harness = Harness::ecm_trained(&ECM_DCS);
        harness.fcd(0, 256);
        harness.pps(BlockEnd::PriEom, 0, 0, 1);
        assert_eq!(harness.sent[harness.sent.len() - 2].len(), 1, "MCF");
        assert_eq!(harness.last_fcfs(), [Fcf::Dis]);
        // The next DCS may drop ECM.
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
    fn a_repeated_pps_eom_is_answered_with_mcf_not_the_dis_that_followed() {
        let mut harness = Harness::ecm_trained(&ECM_DCS);
        harness.fcd(0, 256);
        harness.pps(BlockEnd::Eom, 0, 0, 1);
        assert_eq!(harness.last_fcfs(), [Fcf::Dis]);
        // Our MCF was lost: the transmitter repeats its PPS-EOM.
        harness.pps(BlockEnd::Eom, 0, 0, 1);
        assert_eq!(harness.last_fcfs(), [Fcf::Mcf]);
        harness.frame(Fcf::Rr, true, &[]);
        assert_eq!(harness.last_fcfs(), [Fcf::Mcf]);
        assert_eq!(
            harness.count(|event| matches!(event, ReceiverEvent::BlockReceived { .. })),
            1
        );
    }

    #[test]
    fn a_repeated_eor_eom_is_answered_with_err() {
        let mut harness = Harness::ecm_trained(&ECM_DCS);
        harness.fcd(0, 256);
        harness.pps(BlockEnd::Eom, 0, 0, 2);
        harness.frame(Fcf::Eor, true, &[BlockEnd::Eom.code()]);
        assert_eq!(harness.last_fcfs(), [Fcf::Dis]);
        harness.frame(Fcf::Eor, true, &[BlockEnd::Eom.code()]);
        assert_eq!(harness.last_fcfs(), [Fcf::Err]);
    }

    #[test]
    fn after_a_new_dcs_the_same_counters_are_a_new_block() {
        let mut harness = Harness::ecm_trained(&ECM_DCS);
        harness.fcd(0, 256);
        harness.pps(BlockEnd::Eom, 0, 0, 1);
        // Phase B again; the next document's counters start over, and its first block lost every
        // frame: that PPS asks for the block, it is not the old one repeated.
        harness.frame(Fcf::Dcs, true, &ECM_DCS);
        harness.image(&[0; TCF_OCTETS]);
        harness.image_end();
        harness.pps(BlockEnd::Eop, 0, 0, 1);
        assert_eq!(harness.last_fcfs(), [Fcf::Ppr]);
    }

    #[test]
    fn non_ecm_data_in_an_ecm_session_is_not_page_data() {
        let mut harness = Harness::ecm_trained(&ECM_DCS);
        assert_eq!(harness.image(&[0x12]), ImageData::Ignored);
        harness.image_end();
        assert_eq!(harness.sent.len(), 2);
        assert!(!harness
            .events
            .iter()
            .any(|event| matches!(event, ReceiverEvent::PageStarted(_))));
    }

    #[test]
    fn malformed_ecm_commands_get_no_response() {
        let mut harness = Harness::ecm_trained(&ECM_DCS);
        harness.fcd(0, 256);
        harness.frame(Fcf::Pps, true, &[0x00, 0x00]);
        harness.frame(Fcf::Pps, true, &[0x13, 0x00, 0x00, 0x00]);
        harness.frame(Fcf::Ctc, true, &[0x00]);
        harness.frame(Fcf::Eor, true, &[]);
        harness.frame(Fcf::Fcd, false, &[0x00]);
        assert_eq!(harness.sent.len(), 2, "DIS and CFR only");
        harness.pps(BlockEnd::Eop, 0, 0, 1);
        assert_eq!(harness.last_fcfs(), [Fcf::Mcf]);
    }

    #[test]
    fn no_command_within_t2_after_ecm_frames_disconnects() {
        let mut harness = Harness::ecm_trained(&ECM_DCS);
        harness.fcd(0, 256);
        harness.frame(Fcf::Rcp, false, &[]);
        let ended = harness.now;
        harness.receiver.carrier(ended);
        harness.advance(ended + T2);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert!(matches!(
            harness.events.last(),
            Some(ReceiverEvent::Failed {
                reason: FailReason::Timeout,
                ..
            })
        ));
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
        assert_eq!(caps.ecm(), Some(true));
        assert_eq!(caps.bit(bits::T6), Some(true));
        assert_eq!(caps.bit(bits::FRAME_SIZE_64), Some(false));
    }

    #[test]
    fn without_ecm_the_dis_offers_neither_ecm_nor_t6() {
        let receiver = Receiver::new(ReceiverConfig {
            ecm: false,
            ..ReceiverConfig::default()
        })
        .unwrap();
        let dis = Frame::parse(receiver.identification.last().unwrap()).unwrap();
        let caps = Capabilities::parse(dis.fif).unwrap();
        assert_eq!(caps.ecm(), None, "the DIS stops at bit 24");
        assert_eq!(caps.bit(bits::T6), None);
        assert!(receiver.ecm.is_none(), "no block store without ECM");
        assert!(receiver.block_data().is_empty());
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
                coding: Coding::Mr,
                ecm_frame_size: None,
                recording_length: 1,
                minimum_scan_line_ms: 0,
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
    fn t4_runs_from_the_end_of_our_dis_once_it_is_known() {
        let mut harness = Harness::answered();
        // The DIS took 1.6 s on the wire.
        harness.receiver.transmitted(1_600);
        harness.advance(T4 + 1_599);
        assert_eq!(harness.sent.len(), 1);
        harness.advance(T4 + 1_600);
        assert_eq!(
            harness.sent.len(),
            2,
            "DIS again, T4 after the first one ended"
        );
        // The repeat went out at 4.6 s and took 1.6 s too.
        let repeated = T4 + 1_600;
        harness.receiver.transmitted(repeated + 1_600);
        assert_eq!(
            harness.receiver.next_deadline(),
            Some(repeated + 1_600 + T4)
        );
        // A second report for the same frames changes nothing.
        harness.receiver.transmitted(repeated + 5_000);
        assert_eq!(
            harness.receiver.next_deadline(),
            Some(repeated + 1_600 + T4)
        );
    }

    #[test]
    fn t2_after_cfr_runs_from_the_end_of_the_cfr() {
        let mut harness = Harness::answered();
        harness.train();
        let handed_out = harness.now;
        harness.receiver.transmitted(handed_out + 1_200);
        assert_eq!(
            harness.receiver.next_deadline(),
            Some(handed_out + 1_200 + T2)
        );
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
                ReceiverConfig {
                    ecm: false,
                    ..ReceiverConfig::default()
                },
                &ecm[..],
                "error correction mode was not offered",
            ),
            (
                ReceiverConfig {
                    t6: false,
                    ..ReceiverConfig::default()
                },
                &ECM_DCS[..],
                "T.6 coding was not offered",
            ),
            (
                ReceiverConfig::default(),
                // Bit 31 without bit 27.
                &[0x00, 0x46, 0x1F, 0x02][..],
                "T.6 coding without error correction mode",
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
                ReceiverConfig::default(),
                // Bits 21 to 23 = 011: a DIS-only code, blank in Table 2's DCS column.
                &[0x00, 0x47, 0x16][..],
                "DCS minimum scan line time is invalid",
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

    /// A DCS FIF like the fixtures' (fine, MR, 215 mm, unlimited length, 0 ms) at `rate`.
    fn dcs_at(rate: SignallingRate) -> Vec<u8> {
        let mut dcs = CapabilitiesBuilder::new();
        dcs.signalling_rate(rate);
        let _ = dcs.set(bits::RECEIVER, true);
        let _ = dcs.set(bits::FINE, true);
        let _ = dcs.set(bits::TWO_DIMENSIONAL, true);
        let _ = dcs.set_field(bits::RECORDING_LENGTH, 2, 0b01);
        let _ = dcs.set_field(bits::MINIMUM_SCAN_LINE_TIME, 3, 0b111);
        let mut fif = Vec::new();
        dcs.encode(&mut fif);
        fif
    }

    /// A receiver capped at `max_bit_rate` that has answered and sent its DIS.
    fn capped(max_bit_rate: u32) -> Harness {
        let mut harness = Harness::new(ReceiverConfig {
            send_ced: false,
            max_bit_rate: Some(max_bit_rate),
            ..ReceiverConfig::default()
        });
        harness.receiver.start(0);
        harness.drain();
        harness
    }

    /// DCS at `rate` and a perfect training check at it; the response's FCF.
    fn train_at(harness: &mut Harness, rate: SignallingRate) -> Fcf {
        harness.frame(Fcf::Dcs, true, &dcs_at(rate));
        let octets = usize::try_from(rate.bit_rate() * 3 / 2 / 8).unwrap();
        assert_eq!(harness.image(&vec![0; octets]), ImageData::Training);
        harness.image_end();
        harness.last_fcfs()[0]
    }

    #[test]
    fn a_rate_cap_below_2400_is_refused() {
        let config = ReceiverConfig {
            max_bit_rate: Some(1_200),
            ..ReceiverConfig::default()
        };
        assert_eq!(Receiver::new(config).unwrap_err(), T30Error::RateCap(1_200));
    }

    #[test]
    fn the_dis_offers_the_smallest_modem_class_that_reaches_the_cap() {
        for (cap, modems) in [
            (14_400, ModemCapability::V27terV29AndV17),
            (12_000, ModemCapability::V27terV29AndV17),
            (9_600, ModemCapability::V27terAndV29),
            (7_200, ModemCapability::V27terAndV29),
            (4_800, ModemCapability::V27ter),
            (2_400, ModemCapability::V27terFallback),
        ] {
            let harness = capped(cap);
            let dis = harness
                .sent
                .last()
                .unwrap()
                .iter()
                .map(|octets| Frame::parse(octets).unwrap())
                .find(|frame| frame.fcf == Fcf::Dis)
                .map(|frame| frame.fif.to_vec())
                .unwrap();
            assert_eq!(
                Capabilities::parse(&dis).unwrap().modem_capability(),
                Some(modems),
                "cap {cap}"
            );
        }
    }

    #[test]
    fn a_perfect_training_above_the_cap_gets_ftt_and_one_within_it_cfr() {
        let mut harness = capped(12_000);
        assert_eq!(train_at(&mut harness, SignallingRate::V17At14400), Fcf::Ftt);
        assert!(harness
            .events
            .contains(&ReceiverEvent::TrainingFailed(SignallingRate::V17At14400)));
        assert_eq!(train_at(&mut harness, SignallingRate::V17At12000), Fcf::Cfr);
        assert_eq!(
            harness
                .receiver
                .negotiated()
                .map(|negotiated| negotiated.rate),
            Some(SignallingRate::V17At12000)
        );
    }

    #[test]
    fn without_a_cap_every_offered_rate_trains() {
        let mut harness = Harness::answered();
        assert_eq!(harness.receiver.negotiated(), None);
        assert_eq!(train_at(&mut harness, SignallingRate::V17At14400), Fcf::Cfr);
    }

    #[test]
    fn stop_sends_dcn_and_fails_the_session_as_stopped() {
        let mut harness = Harness::answered();
        harness.train();
        harness.receiver.stop(harness.now);
        harness.drain();
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert_eq!(
            harness.events.last(),
            Some(&ReceiverEvent::Failed {
                reason: FailReason::Stopped,
                pages: 0,
            })
        );
        assert!(harness.receiver.is_done());
        assert_eq!(harness.receiver.next_deadline(), None);
        let bursts = harness.sent.len();
        harness.receiver.stop(harness.now);
        harness.frame(Fcf::Dcs, true, &FIXTURE_DCS);
        assert_eq!(harness.sent.len(), bursts, "nothing answered after stop");
    }

    #[test]
    fn stop_before_answering_sends_nothing() {
        let mut harness = Harness::new(ReceiverConfig::default());
        harness.receiver.stop(0);
        harness.drain();
        assert!(harness.sent.is_empty());
        assert_eq!(
            harness.events,
            [ReceiverEvent::Failed {
                reason: FailReason::Stopped,
                pages: 0,
            }]
        );
    }
}
