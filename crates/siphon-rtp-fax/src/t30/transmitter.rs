//! The calling terminal's T.30 procedure when it sends: wait for the receiver's DIS, choose what to
//! send with in a DCS, train, send each page and act on the receiver's verdict, then disconnect
//! (T.30 §5, Figures 5-2a and 5-2c), with or without error correction mode (T.30 Annex A).
//!
//! Sans-I/O, like [`Receiver`](super::Receiver). The caller feeds in what arrives (frames, the start
//! of a signal) with the time on the session's logical clock, calls [`Transmitter::tick`] at
//! [`Transmitter::next_deadline`], and drains [`Transmitter::poll`]. The outputs are what to put on
//! the line, in order: the calling tone, HDLC frames, the training check, and the pages. The
//! response timer of a command (T4) runs from the end of the command, and DCS with its training
//! check outlasts T4 on the wire, so the timer starts only when the caller reports
//! [`Transmitter::transmitted`]: until then none runs.
//!
//! Without ECM a page is the caller's to send whole ([`TransmitterOutput::Page`], then
//! [`Transmitter::page_sent`]). With ECM the transmitter cuts each page into blocks of up to 256
//! FCD frames (T.30 A.3), because it has to send any frame of a block again when the receiver asks
//! for it with PPR: [`TransmitterOutput::LoadBlock`] asks for the page's data,
//! [`Transmitter::load_block`] takes a block's worth of it, and [`TransmitterOutput::Block`] says
//! to send [`Transmitter::block_frames`], then report [`Transmitter::block_sent`]. A PPR is
//! answered with the frames it asks for; the fourth PPR for a block with CTC while the
//! retransmissions still get frames through, with EOR once they do not (T.30 A.1.3, A.4.1); RNR
//! with RR until the receiver is ready or T5 runs out (A.5.4).
//!
//! The DCS takes the fastest rate both terminals have and falls back one rate per FTT (and per RTN
//! or CTC, since frames refused again and again say the line could not carry the rate).
//! Resolution and coding follow the document as far as the receiver allows: fine only when both
//! have it; MMR when both have it and ECM is on, MR when both have it, MH otherwise.
//! [`TransmitterEvent::Negotiated`] says what was chosen, which is what the pages must then be coded
//! as.

use std::collections::VecDeque;

use super::capabilities::{
    bits, Capabilities, CapabilitiesBuilder, ModemCapability, SignallingRate,
};
use super::ecm::{PartialPageRequest, PartialPageSignal, PostMessage, MAX_FCD_DATA};
use super::frame::{Fcf, Frame};
use super::ident;
use super::send_block::{rcp_frame, SendBlock};
use super::session::{
    dcs_scan_line_code, dcs_scan_line_ms, frame_octets_with_x, offers, within_cap, Coding,
    FailReason, Millis, Negotiated, LOWEST_BIT_RATE, T1, T4, T5,
};
use super::T30Error;

/// The training check (TCF): zeros at the DCS rate for 1.5 s ± 10% (T.30 §5.3.6.1.3).
pub const TCF_DURATION: Millis = 1_500;
/// How often a command goes out before the transmitter gives up on a response: the third try
/// (T.30 Figure 5-2, "3rd TRY: the command has been repeated three times without an appropriate
/// response"; A.5.4.4 for RR).
const TRIES: u8 = 3;
/// How often a page is sent before the transmitter gives up on it after RTN or PIN. T.30 leaves the
/// number to the transmitter ("CAPABLE RE-XMIT").
const PAGE_TRIES: u8 = 3;
/// The PPR for a block that calls for CTC or EOR instead of another retransmission (T.30 A.1.3:
/// "When PPR is received four times for the same block").
const PPRS_BEFORE_CTC_OR_EOR: u8 = 4;
/// RCP frames after a partial page's frames (T.4 A.3.8: "three consecutive RCP frames").
const RCP_FRAMES: usize = 3;

/// How a transmitter offers itself in its DCS, and the document it has to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransmitterConfig {
    /// Our TSI number (T.30 Table 3 characters, at most 20). Empty sends no TSI.
    pub local_ident: String,
    /// The modems this terminal may send with.
    pub modems: ModemCapability,
    /// Pages in the document, at least one.
    pub pages: u32,
    /// The document is at fine resolution (7.7 lines/mm). Sent fine when the receiver has it; the
    /// pages are reduced to standard otherwise.
    pub fine: bool,
    /// The pages may be coded MR (two-dimensional) when the receiver has it.
    pub two_dimensional: bool,
    /// Send with error correction mode (T.30 Annex A) when the receiver has it.
    pub ecm: bool,
    /// The pages may be coded MMR (T.6) when the receiver has it; only with ECM (Table 2 note 9).
    pub mmr: bool,
    /// Set DCS bit 3, real-time Internet fax: the session runs over T.38.
    pub t38: bool,
    /// Send the calling tone (CNG) until the DIS arrives (T.30 §4.1.2).
    pub send_cng: bool,
    /// The fastest rate to send at, in bit/s; `None` for every rate both terminals have.
    pub max_bit_rate: Option<u32>,
}

impl Default for TransmitterConfig {
    fn default() -> Self {
        Self {
            local_ident: String::new(),
            modems: ModemCapability::V27terV29AndV17,
            pages: 1,
            fine: true,
            two_dimensional: true,
            ecm: true,
            mmr: true,
            t38: true,
            send_cng: true,
            max_bit_rate: None,
        }
    }
}

/// What the caller is told about the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransmitterEvent {
    /// A DCS (or with ECM a CTC) went out that selects something new: the pages from here on are
    /// sent this way.
    Negotiated(Negotiated),
    /// The receiver answered the training check at this rate with FTT; a slower one follows.
    TrainingFailed(SignallingRate),
    /// The receiver's verdict on a page: MCF, RTP, RTN, PIP or PIN; with ECM, ERR for a page with a
    /// block the transmitter gave up on with EOR.
    PageResponse {
        /// The page, from 1.
        page: u32,
        /// The post-message response.
        response: Fcf,
    },
    /// Every page was sent and DCN went out. A page the receiver answered with ERR is sent but not
    /// confirmed, so `pages` can be fewer than the document's.
    Completed {
        /// Pages confirmed.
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

/// Something for the caller to do, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransmitterOutput {
    /// Send the calling tone (T.30 §4.1.2) until the next output.
    Cng,
    /// Send these HDLC frames at V.21, in order, without a turnaround between them. Each is
    /// address, control, FCF and FIF; the last one is marked final.
    SendFrames(Vec<Vec<u8>>),
    /// Send the training check: training, then [`TCF_DURATION`] of zeros at this rate.
    Training(SignallingRate),
    /// Without ECM: send this page's data at this rate, then report [`Transmitter::page_sent`].
    Page {
        /// The page, from 1.
        page: u32,
        /// The rate of the last DCS.
        rate: SignallingRate,
    },
    /// With ECM: call [`Transmitter::load_block`] with the rest of this page's data, from where
    /// this block starts. Block 0 starts at the start of the page, every later block where the
    /// octets the previous [`Transmitter::load_block`] took end.
    LoadBlock {
        /// The page, from 1.
        page: u32,
        /// The block within the page, from 0 (the PPS block counter).
        block: u8,
    },
    /// With ECM: send [`Transmitter::block_frames`] at this rate as one signal, then report
    /// [`Transmitter::block_sent`].
    Block {
        /// The page, from 1.
        page: u32,
        /// The block within the page, from 0.
        block: u8,
        /// The modem and rate.
        rate: SignallingRate,
        /// Train long: the first partial page after a CTC, which may have changed the rate.
        /// Otherwise the training the receiver has already had at this rate suffices.
        long_training: bool,
        /// FCD frames in this partial page: the whole block, or the frames a PPR asked for.
        frames: u16,
    },
    /// Report this.
    Event(TransmitterEvent),
}

/// The parts of the receiver's DIS a DCS has to agree with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Offer {
    modems: ModemCapability,
    fine: bool,
    two_dimensional: bool,
    ecm: bool,
    mmr: bool,
    /// The receiver prefers 64-octet ECM frames (DIS bit 7).
    small_frames: bool,
    recording_length: u8,
    minimum_scan_line: u8,
}

/// A transmitter frame: it received the DIS, so its X bit is set (T.30 §5.3.6.1).
fn frame_octets(final_frame: bool, fcf: Fcf, fif: &[u8]) -> Vec<u8> {
    frame_octets_with_x(final_frame, fcf, true, fif)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    /// Phase B: waiting for the receiver's DIS, until T1.
    AwaitDis,
    /// DCS and TCF sent; CFR or FTT expected within T4.
    AwaitTrainingResponse {
        tries: u8,
    },
    /// Without ECM: the page is the caller's to send.
    SendingPage,
    /// With ECM: the caller is to load the next block.
    LoadingBlock,
    /// With ECM: the partial page is the caller's to send.
    SendingBlock,
    /// A command sent (MPS or EOP; with ECM PPS, EOR, RR or CTC); its response expected within T4.
    AwaitPostResponse {
        command: Fcf,
        tries: u8,
    },
    Done,
}

/// The ECM side of sending: the block going out and where its correction stands.
#[derive(Debug)]
struct EcmSending {
    block: SendBlock,
    /// The RCP frame, built once.
    rcp: [u8; 3],
    /// Octets in each FCD frame's data field: 256, or 64 when the receiver prefers it.
    frame_size: usize,
    /// The block counter within the page, from 0.
    block_number: u8,
    /// The post-message command the block's PPS carries: NULL inside the page, MPS or EOP at its
    /// end.
    post_message: PostMessage,
    /// The frames of the partial page going out: `None` for the whole block, otherwise the ones the
    /// last PPR asked for.
    request: Option<PartialPageRequest>,
    /// PPRs for the block since it started or since the last CTC.
    pprs: u8,
    /// Frames outstanding when this run of PPRs started: the whole block, then what the fourth PPR
    /// that led to the last CTC asked for. A fourth PPR asking for fewer means the run made progress.
    outstanding: u16,
    /// The next partial page follows a CTC: train long.
    long_training: bool,
    /// The command RR asks about: the PPS or EOR the receiver answered with RNR.
    polled: Fcf,
    /// A block of this page was given up with EOR and answered with ERR.
    page_damaged: bool,
}

impl EcmSending {
    fn new() -> Self {
        Self {
            block: SendBlock::new(),
            rcp: rcp_frame(),
            frame_size: MAX_FCD_DATA,
            block_number: 0,
            post_message: PostMessage::PartialPage,
            request: None,
            pprs: 0,
            outstanding: 0,
            long_training: false,
            polled: Fcf::Pps,
            page_damaged: false,
        }
    }

    /// FCD frames in the partial page going out.
    fn partial_page_frames(&self) -> u16 {
        let frames = self.block.frames();
        self.request.map_or(frames, |request| {
            // At most 256 frames.
            request.requested_count(frames) as u16
        })
    }
}

/// The calling terminal's T.30 procedure for sending. See the module documentation.
#[derive(Debug)]
pub struct Transmitter {
    config: TransmitterConfig,
    /// The TSI frame, if there is an ident.
    tsi: Option<Vec<u8>>,
    state: State,
    deadline: Option<Millis>,
    /// T5, from the first RNR of a run until the receiver is ready (T.30 A.5.4.2).
    busy_deadline: Option<Millis>,
    remote_ident: Option<String>,
    offer: Option<Offer>,
    /// The rate of the next or last DCS.
    rate: Option<SignallingRate>,
    /// What the last DCS selected, to report only a change.
    negotiated: Option<Negotiated>,
    /// The page being sent or answered, from 1.
    page: u32,
    /// Times the current page went out.
    page_tries: u8,
    /// Pages the receiver confirmed (MCF, RTP, PIP).
    confirmed: u32,
    /// The response timer of the command handed out last, started by [`Transmitter::transmitted`].
    after_transmission: Option<Millis>,
    /// The ECM block storage, allocated with the transmitter when ECM is configured.
    ecm: Option<EcmSending>,
    /// The caller's time at the latest call that can send.
    clock: Millis,
    outputs: VecDeque<TransmitterOutput>,
}

impl Transmitter {
    /// A transmitter that has not started.
    ///
    /// # Errors
    /// [`T30Error::IdentCharacter`] or [`T30Error::IdentTooLong`] for an unusable local ident,
    /// [`T30Error::RateCap`] for a rate cap below 2400 bit/s.
    pub fn new(config: TransmitterConfig) -> Result<Self, T30Error> {
        if let Some(cap) = config.max_bit_rate.filter(|&cap| cap < LOWEST_BIT_RATE) {
            return Err(T30Error::RateCap(cap));
        }
        let tsi = if config.local_ident.is_empty() {
            None
        } else {
            let mut fif = Vec::with_capacity(ident::IDENT_OCTETS);
            ident::encode(&config.local_ident, &mut fif)?;
            Some(frame_octets(false, Fcf::Tsi, &fif))
        };
        let ecm = config.ecm.then(EcmSending::new);
        Ok(Self {
            config,
            tsi,
            state: State::Idle,
            deadline: None,
            busy_deadline: None,
            remote_ident: None,
            offer: None,
            rate: None,
            negotiated: None,
            page: 1,
            page_tries: 0,
            confirmed: 0,
            after_transmission: None,
            ecm,
            clock: 0,
            outputs: VecDeque::new(),
        })
    }

    /// The next output, if any.
    pub fn poll(&mut self) -> Option<TransmitterOutput> {
        self.outputs.pop_front()
    }

    /// When [`Self::tick`] must next be called, if a timer is running.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Millis> {
        match (self.deadline, self.busy_deadline) {
            (Some(response), Some(busy)) => Some(response.min(busy)),
            (response, busy) => response.or(busy),
        }
    }

    /// Whether the session is over (completed or failed).
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// What the latest DCS (or CTC) selected, once one has gone out.
    #[must_use]
    pub fn negotiated(&self) -> Option<&Negotiated> {
        self.negotiated.as_ref()
    }

    /// End the session now: DCN (T.30 §5.3.6.1.8 item 1, phase E) unless nothing was sent yet,
    /// then [`TransmitterEvent::Failed`] with [`FailReason::Stopped`]. Nothing after it is answered.
    pub fn stop(&mut self, now: Millis) {
        self.clock = now;
        match self.state {
            State::Done => {}
            State::Idle => self.fail(FailReason::Stopped, false),
            _ => self.fail(FailReason::Stopped, true),
        }
    }

    /// The call is up: send CNG and wait for the receiver's DIS, for T1 at most.
    pub fn start(&mut self, now: Millis) {
        self.clock = now;
        if self.state != State::Idle {
            return;
        }
        if self.config.pages == 0 {
            self.fail(FailReason::Incompatible("no pages to send"), false);
            return;
        }
        if self.config.send_cng {
            self.outputs.push_back(TransmitterOutput::Cng);
        }
        self.state = State::AwaitDis;
        self.deadline = Some(now + T1);
    }

    /// The time is `now`: run any timer that has expired.
    pub fn tick(&mut self, now: Millis) {
        self.clock = now;
        if self.busy_deadline.is_some_and(|busy| now >= busy) {
            // A.5.4.3: "If the timer T5 has expired, the transmitter sends a DCN command".
            self.fail(FailReason::Timeout, true);
            return;
        }
        let Some(deadline) = self.deadline else {
            return;
        };
        if now < deadline {
            return;
        }
        self.deadline = None;
        match self.state {
            State::AwaitDis => {
                // Nothing heard from a receiver: there is no session to end with DCN.
                self.fail(FailReason::T1Expired, false);
            }
            State::AwaitTrainingResponse { tries } => {
                if tries < TRIES {
                    self.send_dcs(tries + 1);
                } else {
                    self.fail(FailReason::Timeout, true);
                }
            }
            State::AwaitPostResponse { command, tries } => {
                if tries < TRIES {
                    self.send_post_message(command, tries + 1);
                } else {
                    self.fail(FailReason::Timeout, true);
                }
            }
            State::Idle
            | State::SendingPage
            | State::LoadingBlock
            | State::SendingBlock
            | State::Done => {}
        }
    }

    /// Everything handed out so far finished going out at `now`: the response timer of the last
    /// command starts (T4 runs from the end of the command, T.30 Figure 5-2). A caller must report
    /// this after each command, or no response timer runs.
    pub fn transmitted(&mut self, now: Millis) {
        if let Some(duration) = self.after_transmission.take() {
            self.deadline = Some(now + duration);
        }
    }

    /// A V.21 signal from the receiver is arriving: a response is on its way, so the command is
    /// not repeated while it lasts.
    pub fn carrier(&mut self, now: Millis) {
        if self.deadline.is_some()
            && matches!(
                self.state,
                State::AwaitTrainingResponse { .. } | State::AwaitPostResponse { .. }
            )
        {
            self.deadline = Some(now + T4);
        }
    }

    /// A frame with a good FCS arrived.
    pub fn frame(&mut self, frame: Frame<'_>, now: Millis) {
        self.clock = now;
        if matches!(self.state, State::Idle | State::Done) {
            return;
        }
        match frame.fcf {
            Fcf::Dcn => self.fail(FailReason::RemoteDisconnect, false),
            Fcf::Csi => {
                let mut number = String::new();
                if ident::decode(frame.fif, &mut number).is_ok() {
                    self.remote_ident = Some(number);
                }
            }
            Fcf::Dis => self.dis(frame.fif),
            Fcf::Cfr => {
                if matches!(self.state, State::AwaitTrainingResponse { .. }) {
                    if self.ecm_frame_size().is_some() {
                        self.start_ecm_page();
                    } else {
                        self.send_page();
                    }
                }
            }
            Fcf::Ftt => {
                if matches!(self.state, State::AwaitTrainingResponse { .. }) {
                    self.training_failed();
                }
            }
            Fcf::Crp => match self.state {
                // The receiver got the command garbled: repeat it in its entirety, not as a try.
                State::AwaitTrainingResponse { tries } => self.send_dcs(tries),
                State::AwaitPostResponse { command, tries } => {
                    self.send_post_message(command, tries);
                }
                _ => {}
            },
            Fcf::Mcf
            | Fcf::Rtp
            | Fcf::Rtn
            | Fcf::Pip
            | Fcf::Pin
            | Fcf::Ppr
            | Fcf::Rnr
            | Fcf::Err
            | Fcf::Ctr => self.post_message_response(frame, now),
            // A DTC or a DCS from a peer that also sends: not a response this transmitter can act
            // on (T.30 §5.4.1).
            Fcf::Dtc | Fcf::Dcs if self.state != State::AwaitDis => {
                self.fail(FailReason::Unexpected(frame.fcf), true);
            }
            // NSF and the like carry nothing a sender needs.
            _ => {}
        }
    }

    /// Without ECM: the caller finished sending the page [`TransmitterOutput::Page`] asked for.
    pub fn page_sent(&mut self, now: Millis) {
        self.clock = now;
        if self.state != State::SendingPage {
            return;
        }
        let command = if self.page >= self.config.pages {
            Fcf::Eop
        } else {
            Fcf::Mps
        };
        self.send_post_message(command, 1);
    }

    /// With ECM: the data of the block [`TransmitterOutput::LoadBlock`] asked for. `page_rest` is
    /// the rest of the page from where the block starts; the block takes up to 256 frames of it
    /// (T.30 A.3.3), and the page ends with this block when it takes all of it. Returns the octets
    /// taken: the next block starts there. A page with no data at all cannot be sent as FCD frames
    /// (T.4 A.3.6.2) and ends the session.
    pub fn load_block(&mut self, page_rest: &[u8], now: Millis) -> usize {
        self.clock = now;
        if self.state != State::LoadingBlock {
            return 0;
        }
        if page_rest.is_empty() {
            self.fail(FailReason::Incompatible("a page without data"), true);
            return 0;
        }
        let last_page = self.page >= self.config.pages;
        let Some(ecm) = &mut self.ecm else {
            return 0;
        };
        let taken = ecm.block.load(page_rest, ecm.frame_size);
        ecm.post_message = match (taken < page_rest.len(), last_page) {
            (true, _) => PostMessage::PartialPage,
            (false, true) => PostMessage::Eop,
            (false, false) => PostMessage::Mps,
        };
        ecm.request = None;
        ecm.pprs = 0;
        ecm.outstanding = ecm.block.frames();
        self.send_partial_page();
        taken
    }

    /// With ECM: the frames of the partial page [`TransmitterOutput::Block`] asked for, in order:
    /// the FCD frames (the whole block, or the ones the last PPR asked for), then three RCP
    /// (T.4 A.3.8). Each is address, control, FCF and FIF. Empty unless a partial page is the
    /// caller's to send.
    pub fn block_frames(&self) -> impl Iterator<Item = &[u8]> + '_ {
        let ecm = self
            .ecm
            .as_ref()
            .filter(|_| self.state == State::SendingBlock);
        let frames = ecm.map_or(0, |ecm| ecm.block.frames());
        let request = ecm.and_then(|ecm| ecm.request);
        let rcp: &[u8] = ecm.map_or(&[], |ecm| &ecm.rcp);
        (0..=u8::MAX)
            .take(usize::from(frames))
            .filter(move |&number| request.is_none_or(|request| request.requested(number)))
            .filter_map(move |number| ecm.map(|ecm| ecm.block.frame(number)))
            .chain(std::iter::repeat_n(
                rcp,
                if ecm.is_some() { RCP_FRAMES } else { 0 },
            ))
    }

    /// With ECM: the caller finished sending the partial page [`TransmitterOutput::Block`] asked
    /// for. Its PPS follows.
    pub fn block_sent(&mut self, now: Millis) {
        self.clock = now;
        if self.state != State::SendingBlock {
            return;
        }
        self.send_post_message(Fcf::Pps, 1);
    }

    fn dis(&mut self, fif: &[u8]) {
        // A DIS while waiting for the training response means our DCS was lost: the receiver is
        // still in phase B. In any later state it is out of order.
        let tries = match self.state {
            State::AwaitDis => 1,
            State::AwaitTrainingResponse { tries } if tries < TRIES => tries + 1,
            State::AwaitTrainingResponse { .. } => {
                self.fail(FailReason::Timeout, true);
                return;
            }
            _ => return,
        };
        let Ok(dis) = Capabilities::parse(fif) else {
            return;
        };
        if dis.receiver() != Some(true) {
            self.fail(
                FailReason::Incompatible("the other terminal cannot receive"),
                true,
            );
            return;
        }
        let Some(modems) = dis.modem_capability() else {
            return;
        };
        let offer = Offer {
            modems,
            fine: dis.fine().unwrap_or(false),
            two_dimensional: dis.two_dimensional().unwrap_or(false),
            ecm: dis.ecm().unwrap_or(false),
            mmr: dis.t6().unwrap_or(false),
            small_frames: dis.bit(bits::OCTETS_64_PREFERRED).unwrap_or(false),
            recording_length: dis.recording_length().unwrap_or(0),
            minimum_scan_line: dis.minimum_scan_line_time().unwrap_or(0),
        };
        if self.offer != Some(offer) || self.rate.is_none() {
            // A new offer: start again from the fastest rate both have.
            self.offer = Some(offer);
            self.rate = None;
            let fastest = self.rates().next();
            self.rate = fastest;
        }
        if self.rate.is_none() {
            self.fail(FailReason::Incompatible("no modem in common"), true);
            return;
        }
        self.send_dcs(tries);
    }

    /// Rates both terminals have, fastest first, from the current one on.
    fn rates(&self) -> impl Iterator<Item = SignallingRate> + '_ {
        let offer = self.offer;
        SignallingRate::ALL
            .into_iter()
            .skip_while(move |&rate| self.rate.is_some_and(|current| current != rate))
            .filter(move |&rate| {
                offer.is_some_and(|offer| offers(offer.modems, rate))
                    && offers(self.config.modems, rate)
                    && within_cap(self.config.max_bit_rate, rate)
            })
    }

    /// The next slower rate both terminals have, if any.
    fn slower_rate(&self) -> Option<SignallingRate> {
        self.rates().find(|&rate| Some(rate) != self.rate)
    }

    /// The ECM frame size of the session, `None` without ECM.
    fn ecm_frame_size(&self) -> Option<u16> {
        self.negotiated
            .as_ref()
            .and_then(|negotiated| negotiated.ecm_frame_size)
    }

    fn training_failed(&mut self) {
        let Some(rate) = self.rate else {
            return;
        };
        self.outputs
            .push_back(TransmitterOutput::Event(TransmitterEvent::TrainingFailed(
                rate,
            )));
        match self.slower_rate() {
            Some(slower) => {
                self.rate = Some(slower);
                self.send_dcs(1);
            }
            None => self.fail(FailReason::TrainingFailed, true),
        }
    }

    /// The DCS FIF for the current offer and rate, and what it selects.
    fn select(&self) -> Option<(Vec<u8>, Negotiated)> {
        let (Some(offer), Some(rate)) = (self.offer, self.rate) else {
            return None;
        };
        let fine = self.config.fine && offer.fine;
        let ecm = self.config.ecm && offer.ecm && self.ecm.is_some();
        let coding = if ecm && self.config.mmr && offer.mmr {
            Coding::Mmr
        } else if self.config.two_dimensional && offer.two_dimensional {
            Coding::Mr
        } else {
            Coding::Mh
        };
        // A.1.3: "The receiving terminal can express a preference for the frame size by using the
        // DIS/DTC command"; it must take both (A.3.3), so the preference is followed.
        let frame_size: Option<u16> = ecm.then_some(if offer.small_frames { 64 } else { 256 });
        // Unlimited when the receiver takes it, A4 otherwise: every receiver takes A4 (Table 2
        // bits 19 and 20).
        let recording_length = if offer.recording_length == 0b01 {
            0b01
        } else {
            0b00
        };
        let scan_line = dcs_scan_line_code(offer.minimum_scan_line, fine);
        let mut dcs = CapabilitiesBuilder::new();
        dcs.signalling_rate(rate);
        // Bits below 128 are always in range, so these cannot fail.
        let _ = dcs.set(bits::T38, self.config.t38);
        // Table 2 note 20: bit 10 in DCS commands the receiver into receive mode.
        let _ = dcs.set(bits::RECEIVER, true);
        let _ = dcs.set(bits::FINE, fine);
        let _ = dcs.set(bits::TWO_DIMENSIONAL, coding == Coding::Mr);
        // Width 215 mm (bits 17-18 = 00): the only width a page here has.
        let _ = dcs.set_field(bits::RECORDING_LENGTH, 2, recording_length);
        let _ = dcs.set_field(bits::MINIMUM_SCAN_LINE_TIME, 3, scan_line);
        let _ = dcs.set(bits::ECM, ecm);
        let _ = dcs.set(bits::FRAME_SIZE_64, frame_size == Some(64));
        let _ = dcs.set(bits::T6, coding == Coding::Mmr);
        let mut fif = Vec::new();
        dcs.encode(&mut fif);
        let negotiated = Negotiated {
            rate,
            fine,
            coding,
            ecm_frame_size: frame_size,
            recording_length,
            minimum_scan_line_ms: dcs_scan_line_ms(scan_line).unwrap_or(0),
            remote_ident: self.remote_ident.clone(),
        };
        Some((fif, negotiated))
    }

    /// Report `negotiated` if it differs from what was reported last.
    fn report_negotiated(&mut self, negotiated: Negotiated) {
        if self.negotiated.as_ref() != Some(&negotiated) {
            self.negotiated = Some(negotiated.clone());
            self.outputs
                .push_back(TransmitterOutput::Event(TransmitterEvent::Negotiated(
                    negotiated,
                )));
        }
    }

    /// TSI (if any) and DCS, then the training check.
    fn send_dcs(&mut self, tries: u8) {
        let (Some((fif, negotiated)), Some(rate)) = (self.select(), self.rate) else {
            return;
        };
        if let (Some(ecm), Some(frame_size)) = (&mut self.ecm, negotiated.ecm_frame_size) {
            ecm.frame_size = usize::from(frame_size);
        }
        let mut frames = Vec::with_capacity(2);
        frames.extend(self.tsi.clone());
        frames.push(frame_octets(true, Fcf::Dcs, &fif));
        self.emit(TransmitterOutput::SendFrames(frames));
        self.outputs.push_back(TransmitterOutput::Training(rate));
        self.report_negotiated(negotiated);
        self.state = State::AwaitTrainingResponse { tries };
        self.start_after_transmission(T4);
    }

    fn send_page(&mut self) {
        let Some(rate) = self.rate else {
            return;
        };
        self.page_tries += 1;
        self.outputs.push_back(TransmitterOutput::Page {
            page: self.page,
            rate,
        });
        self.state = State::SendingPage;
        self.deadline = None;
    }

    /// With ECM: the page starts (again) with its block 0.
    fn start_ecm_page(&mut self) {
        self.page_tries += 1;
        if let Some(ecm) = &mut self.ecm {
            ecm.block_number = 0;
            ecm.page_damaged = false;
        }
        self.request_block();
    }

    /// With ECM: ask the caller for the data of the next block.
    fn request_block(&mut self) {
        let Some(ecm) = &self.ecm else {
            return;
        };
        self.outputs.push_back(TransmitterOutput::LoadBlock {
            page: self.page,
            block: ecm.block_number,
        });
        self.state = State::LoadingBlock;
        self.deadline = None;
    }

    /// With ECM: hand the partial page (the block, or the frames a PPR asked for) to the caller.
    fn send_partial_page(&mut self) {
        let (Some(ecm), Some(rate)) = (&mut self.ecm, self.rate) else {
            return;
        };
        let output = TransmitterOutput::Block {
            page: self.page,
            block: ecm.block_number,
            rate,
            long_training: std::mem::take(&mut ecm.long_training),
            frames: ecm.partial_page_frames(),
        };
        self.outputs.push_back(output);
        self.state = State::SendingBlock;
        self.deadline = None;
    }

    /// Send `command` (try `tries`) and wait for its response.
    fn send_post_message(&mut self, command: Fcf, tries: u8) {
        let mut fif = Vec::new();
        if let Some(ecm) = &self.ecm {
            match command {
                Fcf::Pps => {
                    // A.2.3: a partial page is the block or the frames sent again, and the frame
                    // counter counts the partial page.
                    let pps = PartialPageSignal {
                        post_message: ecm.post_message,
                        // The page counter runs modulo 256 from 0 (Figure A.1).
                        page: (self.page.wrapping_sub(1) & 0xFF) as u8,
                        block: ecm.block_number,
                        frames: ecm.partial_page_frames(),
                    };
                    if pps.encode(&mut fif).is_err() {
                        self.fail(
                            FailReason::Incompatible("a partial page without frames"),
                            true,
                        );
                        return;
                    }
                }
                Fcf::Eor => fif.push(ecm.post_message.code()),
                // A.4.1: bits 1 to 16 of a DCS, of which the receiver reads the rate.
                Fcf::Ctc => {
                    if let Some((dcs, _)) = self.select() {
                        fif.extend(dcs.iter().take(2));
                    }
                }
                _ => {}
            }
        }
        self.emit(TransmitterOutput::SendFrames(vec![frame_octets(
            true, command, &fif,
        )]));
        self.state = State::AwaitPostResponse { command, tries };
        self.start_after_transmission(T4);
    }

    /// A post-message response (or with ECM, a response to PPS, EOR, RR or CTC) arrived.
    fn post_message_response(&mut self, frame: Frame<'_>, now: Millis) {
        let response = frame.fcf;
        match self.state {
            State::AwaitPostResponse {
                command: command @ (Fcf::Mps | Fcf::Eop),
                ..
            } if matches!(
                response,
                Fcf::Mcf | Fcf::Rtp | Fcf::Rtn | Fcf::Pip | Fcf::Pin
            ) =>
            {
                self.post_response(command, response, now);
            }
            State::AwaitPostResponse {
                command: command @ (Fcf::Pps | Fcf::Eor | Fcf::Rr | Fcf::Ctc),
                ..
            } => self.ecm_response(command, response, frame.fif, now),
            // Not a response to anything sent; ECM responses without ECM, or where nothing asked
            // for them, end the session (T.30 §5.4.1).
            State::AwaitDis => {}
            _ if matches!(response, Fcf::Ppr | Fcf::Rnr | Fcf::Err | Fcf::Ctr) => {
                self.fail(FailReason::Unexpected(response), true);
            }
            _ => {}
        }
    }

    fn post_response(&mut self, command: Fcf, response: Fcf, now: Millis) {
        self.outputs
            .push_back(TransmitterOutput::Event(TransmitterEvent::PageResponse {
                page: self.page,
                response,
            }));
        let last = command == Fcf::Eop;
        match response {
            Fcf::Mcf | Fcf::Rtp => {
                self.confirmed += 1;
                if last {
                    self.finish();
                    return;
                }
                self.next_page();
                if response == Fcf::Rtp {
                    // RTP: further pages follow after training again (T.30 §5.3.6.1.7 item 2).
                    self.send_dcs(1);
                } else {
                    self.send_page();
                }
            }
            Fcf::Rtn => {
                // The page was not received well: train again (slower, if there is a slower rate)
                // and send it again (§5.3.6.1.7 item 3).
                if self.page_tries >= PAGE_TRIES {
                    self.fail(FailReason::PageRejected(self.page), true);
                    return;
                }
                if let Some(slower) = self.slower_rate() {
                    self.rate = Some(slower);
                }
                self.send_dcs(1);
            }
            Fcf::Pip | Fcf::Pin => self.procedure_interrupt(response, last, now),
            _ => {}
        }
    }

    /// PIP or PIN to the command that ends a page. Further pages need an operator, and there is
    /// none: "failing operator intervention and if further documents are to follow, the facsimile
    /// procedure shall begin at the beginning of phase B" (§5.3.6.1.7 items 4 and 5; A.6.2 for ECM).
    fn procedure_interrupt(&mut self, response: Fcf, last: bool, now: Millis) {
        if response == Fcf::Pip {
            self.confirmed += 1;
            if last {
                self.finish();
                return;
            }
            self.next_page();
        } else if self.page_tries >= PAGE_TRIES {
            self.fail(FailReason::PageRejected(self.page), true);
            return;
        }
        self.state = State::AwaitDis;
        self.deadline = Some(now + T1);
    }

    /// With ECM: the receiver's response to PPS, EOR, RR (about a PPS or an EOR) or CTC.
    fn ecm_response(&mut self, command: Fcf, response: Fcf, fif: &[u8], now: Millis) {
        let Some(ecm) = &mut self.ecm else {
            return;
        };
        if response != Fcf::Rnr {
            // A.5.4.6: anything but RNR says the receiver is ready again.
            self.busy_deadline = None;
        }
        let asked = if command == Fcf::Rr {
            ecm.polled
        } else {
            command
        };
        let page_ends = ecm.post_message != PostMessage::PartialPage;
        match (asked, response) {
            (Fcf::Ctc, Fcf::Ctr) => {
                // A.4.2: the receiver takes the CTC; the frames the fourth PPR asked for follow, and
                // a new run of PPRs starts.
                ecm.pprs = 0;
                ecm.long_training = true;
                self.send_partial_page();
            }
            (Fcf::Pps | Fcf::Eor, Fcf::Rnr) => {
                // A.5.4.5: RR straight away, until the receiver is ready; T5 from the first RNR.
                ecm.polled = asked;
                self.busy_deadline.get_or_insert(now + T5);
                self.send_post_message(Fcf::Rr, 1);
            }
            (Fcf::Pps, Fcf::Ppr) => self.partial_page_request(fif),
            (Fcf::Pps, Fcf::Mcf) => self.block_done(false),
            (Fcf::Eor, Fcf::Err) => self.block_done(true),
            // A.6.1: no procedure interrupt at a partial page boundary.
            (Fcf::Pps | Fcf::Eor, Fcf::Pip | Fcf::Pin) if page_ends => {
                let last = ecm.post_message == PostMessage::Eop;
                self.outputs
                    .push_back(TransmitterOutput::Event(TransmitterEvent::PageResponse {
                        page: self.page,
                        response,
                    }));
                self.procedure_interrupt(response, last, now);
            }
            _ => self.fail(FailReason::Unexpected(response), true),
        }
    }

    /// With ECM: a PPR asks for frames of the block again (A.4.4). The first three are answered with
    /// the frames; the fourth with CTC if the frames sent again since the run started got through in
    /// part, and with EOR if none did, so a block that cannot be corrected ends (A.1.3, A.4.1).
    fn partial_page_request(&mut self, fif: &[u8]) {
        let Ok(request) = PartialPageRequest::parse(fif) else {
            // Malformed: as if it had not arrived, and T4 repeats the PPS.
            return;
        };
        let Some(ecm) = &mut self.ecm else {
            return;
        };
        let frames = ecm.block.frames();
        // At most 256 frames.
        let requested = request.requested_count(frames) as u16;
        if requested == 0 {
            // Bits past the block are set by rule (A.4.4 note 1); a PPR that asks for no frame of
            // the block asks for nothing that can be sent.
            self.fail(FailReason::Unexpected(Fcf::Ppr), true);
            return;
        }
        ecm.request = Some(request);
        ecm.pprs += 1;
        if ecm.pprs < PPRS_BEFORE_CTC_OR_EOR {
            self.send_partial_page();
            return;
        }
        if requested < ecm.outstanding {
            ecm.outstanding = requested;
            // Frames that keep failing say the line cannot carry the rate, as with RTN; A.1.3 leaves
            // falling back or not to the transmitter.
            if let Some(slower) = self.slower_rate() {
                self.rate = Some(slower);
            }
            if let Some((_, negotiated)) = self.select() {
                self.report_negotiated(negotiated);
            }
            self.send_post_message(Fcf::Ctc, 1);
        } else {
            self.send_post_message(Fcf::Eor, 1);
        }
    }

    /// With ECM: the block is final, confirmed by MCF or given up and answered with ERR. The next
    /// block, the next page, or the end (Figure A.2 FCF2; Figure 5-2c for MPS and EOP).
    fn block_done(&mut self, given_up: bool) {
        let Some(ecm) = &mut self.ecm else {
            return;
        };
        ecm.page_damaged |= given_up;
        let post_message = ecm.post_message;
        let damaged = ecm.page_damaged;
        if post_message == PostMessage::PartialPage {
            ecm.block_number = ecm.block_number.wrapping_add(1);
            self.request_block();
            return;
        }
        let response = if damaged { Fcf::Err } else { Fcf::Mcf };
        self.outputs
            .push_back(TransmitterOutput::Event(TransmitterEvent::PageResponse {
                page: self.page,
                response,
            }));
        // A page with a block given up is not confirmed, and not sent again either: after ERR the
        // transmitter goes on (A.4.3).
        if !damaged {
            self.confirmed += 1;
        }
        if post_message == PostMessage::Eop {
            self.finish();
            return;
        }
        // MCF to PPS-MPS: the next page in phase C, no training check (Figure 5-2c).
        self.next_page();
        self.start_ecm_page();
    }

    fn next_page(&mut self) {
        self.page += 1;
        self.page_tries = 0;
    }

    fn finish(&mut self) {
        self.send_frames_now(vec![frame_octets(true, Fcf::Dcn, &[])]);
        self.end();
        self.outputs
            .push_back(TransmitterOutput::Event(TransmitterEvent::Completed {
                pages: self.confirmed,
            }));
    }

    fn fail(&mut self, reason: FailReason, send_dcn: bool) {
        if send_dcn {
            self.send_frames_now(vec![frame_octets(true, Fcf::Dcn, &[])]);
        }
        self.end();
        self.outputs
            .push_back(TransmitterOutput::Event(TransmitterEvent::Failed {
                reason,
                pages: self.confirmed,
            }));
    }

    /// The session is over: nothing answers a DCN, and a session over runs no timer.
    fn end(&mut self) {
        self.state = State::Done;
        self.deadline = None;
        self.busy_deadline = None;
        self.after_transmission = None;
    }

    fn emit(&mut self, output: TransmitterOutput) {
        self.outputs.push_back(output);
    }

    fn send_frames_now(&mut self, frames: Vec<Vec<u8>>) {
        self.after_transmission = None;
        self.emit(TransmitterOutput::SendFrames(frames));
    }

    /// No timer until the command is out; then `duration`.
    fn start_after_transmission(&mut self, duration: Millis) {
        self.deadline = None;
        self.after_transmission = Some(duration);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The DIS FIF of the fixture sessions' receiver: V.27 ter, V.29 and V.17, fine, MR, 215 mm,
    /// unlimited length, 0 ms, no ECM.
    fn dis_fif(configure: impl FnOnce(&mut CapabilitiesBuilder)) -> Vec<u8> {
        let mut dis = CapabilitiesBuilder::new();
        dis.modem_capability(ModemCapability::V27terV29AndV17);
        let _ = dis.set(bits::RECEIVER, true);
        let _ = dis.set(bits::FINE, true);
        let _ = dis.set(bits::TWO_DIMENSIONAL, true);
        let _ = dis.set_field(bits::RECORDING_LENGTH, 2, 0b01);
        let _ = dis.set_field(bits::MINIMUM_SCAN_LINE_TIME, 3, 0b111);
        configure(&mut dis);
        let mut fif = Vec::new();
        dis.encode(&mut fif);
        fif
    }

    /// The DCS FIF spandsp's sender sent in the non-ECM fixtures: V.17 14400, fine, MR, 215 mm,
    /// unlimited length, 0 ms.
    const FIXTURE_DCS: [u8; 3] = [0x00, 0x47, 0x1E];

    struct Harness {
        transmitter: Transmitter,
        now: Millis,
        /// Everything put on the line, in order.
        line: Vec<TransmitterOutput>,
        events: Vec<TransmitterEvent>,
        /// Report each command as gone the moment it is handed out, as a caller with an instant
        /// line would.
        instant_line: bool,
        /// With ECM: each page's coded data, and where the next block starts in the current one.
        document: Vec<Vec<u8>>,
        offset: usize,
        /// With ECM: the frames of every partial page handed out, in order.
        partial_pages: Vec<Vec<Vec<u8>>>,
    }

    impl Harness {
        fn new(config: TransmitterConfig) -> Self {
            let mut harness = Self {
                transmitter: Transmitter::new(config).unwrap(),
                now: 0,
                line: Vec::new(),
                events: Vec::new(),
                instant_line: true,
                document: Vec::new(),
                offset: 0,
                partial_pages: Vec::new(),
            };
            harness.transmitter.start(0);
            harness.drain();
            harness
        }

        fn sending(pages: u32) -> Self {
            Self::new(TransmitterConfig {
                local_ident: "0001".into(),
                pages,
                t38: false,
                ..TransmitterConfig::default()
            })
        }

        fn drain(&mut self) {
            while let Some(output) = self.transmitter.poll() {
                match output {
                    TransmitterOutput::Event(event) => self.events.push(event),
                    TransmitterOutput::LoadBlock { page, block } => {
                        if block == 0 {
                            self.offset = 0;
                        }
                        let data = &self.document[page as usize - 1];
                        let taken = self.transmitter.load_block(&data[self.offset..], self.now);
                        self.offset += taken;
                        self.line.push(output);
                    }
                    TransmitterOutput::Block { .. } => {
                        self.partial_pages.push(
                            self.transmitter
                                .block_frames()
                                .map(<[u8]>::to_vec)
                                .collect(),
                        );
                        self.line.push(output);
                    }
                    other => self.line.push(other),
                }
            }
            if self.instant_line {
                self.transmitter.transmitted(self.now);
            }
        }

        fn frame(&mut self, fcf: Fcf, fif: &[u8]) {
            self.now += 100;
            self.transmitter.frame(
                Frame {
                    final_frame: true,
                    fcf,
                    x: false,
                    fif,
                },
                self.now,
            );
            self.drain();
        }

        fn dis(&mut self) {
            let fif = dis_fif(|_| {});
            self.frame(Fcf::Dis, &fif);
        }

        fn advance(&mut self, to: Millis) {
            while let Some(deadline) = self.transmitter.next_deadline().filter(|&at| at <= to) {
                self.now = deadline;
                self.transmitter.tick(deadline);
                self.drain();
            }
            self.now = to;
        }

        /// The page the transmitter asked for goes out.
        fn send_page(&mut self) {
            self.now += 10_000;
            self.transmitter.page_sent(self.now);
            self.drain();
        }

        /// FCFs of the frames in the last `SendFrames`.
        fn last_fcfs(&self) -> Vec<Fcf> {
            self.line
                .iter()
                .rev()
                .find_map(|output| match output {
                    TransmitterOutput::SendFrames(frames) => Some(
                        frames
                            .iter()
                            .map(|octets| Frame::parse(octets).unwrap().fcf)
                            .collect(),
                    ),
                    _ => None,
                })
                .unwrap_or_default()
        }

        /// The FIF of the last DCS sent.
        fn last_dcs(&self) -> Vec<u8> {
            self.line
                .iter()
                .rev()
                .find_map(|output| match output {
                    TransmitterOutput::SendFrames(frames) => frames.iter().find_map(|octets| {
                        let frame = Frame::parse(octets).unwrap();
                        (frame.fcf == Fcf::Dcs).then(|| frame.fif.to_vec())
                    }),
                    _ => None,
                })
                .unwrap()
        }

        fn last_output(&self) -> &TransmitterOutput {
            self.line.last().unwrap()
        }
    }

    #[test]
    fn sends_cng_then_answers_the_dis_with_tsi_dcs_and_training() {
        let mut harness = Harness::sending(1);
        assert_eq!(harness.line, [TransmitterOutput::Cng]);
        assert_eq!(harness.transmitter.next_deadline(), Some(T1));
        harness.dis();
        assert_eq!(harness.last_fcfs(), [Fcf::Tsi, Fcf::Dcs]);
        assert_eq!(
            harness.last_dcs(),
            FIXTURE_DCS,
            "spandsp's DCS for the same DIS"
        );
        let TransmitterOutput::SendFrames(frames) = &harness.line[1] else {
            panic!("frames");
        };
        assert!(
            frames.iter().all(|octets| Frame::parse(octets).unwrap().x),
            "X set: this terminal received the DIS (T.30 §5.3.6.1)"
        );
        assert_eq!(
            *harness.last_output(),
            TransmitterOutput::Training(SignallingRate::V17At14400)
        );
        assert_eq!(
            harness.events,
            [TransmitterEvent::Negotiated(Negotiated {
                rate: SignallingRate::V17At14400,
                fine: true,
                coding: Coding::Mr,
                ecm_frame_size: None,
                recording_length: 0b01,
                minimum_scan_line_ms: 0,
                remote_ident: None,
            })]
        );
        // The TSI carries our number as T.30 §5.3.6.2.6 codes it.
        let TransmitterOutput::SendFrames(frames) = &harness.line[1] else {
            panic!("frames");
        };
        let mut number = String::new();
        ident::decode(Frame::parse(&frames[0]).unwrap().fif, &mut number).unwrap();
        assert_eq!(number, "0001");
    }

    #[test]
    fn sends_a_two_page_document_with_mps_then_eop_then_dcn() {
        let mut harness = Harness::sending(2);
        let mut csi = Vec::new();
        ident::encode("0002", &mut csi).unwrap();
        harness.frame(Fcf::Csi, &csi);
        harness.dis();
        harness.frame(Fcf::Cfr, &[]);
        assert_eq!(
            *harness.last_output(),
            TransmitterOutput::Page {
                page: 1,
                rate: SignallingRate::V17At14400
            }
        );
        assert_eq!(
            harness.transmitter.next_deadline(),
            None,
            "the page is the caller's"
        );
        harness.send_page();
        assert_eq!(harness.last_fcfs(), [Fcf::Mps]);
        harness.frame(Fcf::Mcf, &[]);
        assert_eq!(
            *harness.last_output(),
            TransmitterOutput::Page {
                page: 2,
                rate: SignallingRate::V17At14400
            },
            "no training between pages after MCF"
        );
        harness.send_page();
        assert_eq!(harness.last_fcfs(), [Fcf::Eop]);
        harness.frame(Fcf::Mcf, &[]);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert!(harness.transmitter.is_done());
        assert_eq!(harness.transmitter.next_deadline(), None);
        assert!(matches!(
            &harness.events[0],
            TransmitterEvent::Negotiated(Negotiated { remote_ident: Some(csi), .. }) if csi == "0002"
        ));
        assert_eq!(
            harness.events[1..],
            [
                TransmitterEvent::PageResponse {
                    page: 1,
                    response: Fcf::Mcf
                },
                TransmitterEvent::PageResponse {
                    page: 2,
                    response: Fcf::Mcf
                },
                TransmitterEvent::Completed { pages: 2 },
            ]
        );
    }

    #[test]
    fn ftt_falls_back_one_rate_at_a_time_and_fails_after_the_slowest() {
        let mut harness = Harness::sending(1);
        harness.dis();
        let mut rates = vec![SignallingRate::V17At14400];
        for _ in 0..7 {
            harness.frame(Fcf::Ftt, &[]);
            let TransmitterOutput::Training(rate) = *harness.last_output() else {
                panic!("training again");
            };
            rates.push(rate);
        }
        assert_eq!(rates, SignallingRate::ALL);
        harness.frame(Fcf::Ftt, &[]);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert_eq!(
            harness.events.last(),
            Some(&TransmitterEvent::Failed {
                reason: FailReason::TrainingFailed,
                pages: 0
            })
        );
        assert_eq!(
            harness
                .events
                .iter()
                .filter(|event| matches!(event, TransmitterEvent::TrainingFailed(_)))
                .count(),
            8
        );
    }

    #[test]
    fn only_rates_both_terminals_have_are_tried() {
        let mut harness = Harness::new(TransmitterConfig {
            modems: ModemCapability::V27terAndV29,
            ..TransmitterConfig::default()
        });
        harness.dis();
        assert_eq!(
            *harness.last_output(),
            TransmitterOutput::Training(SignallingRate::V29At9600)
        );
        harness.frame(Fcf::Ftt, &[]);
        assert_eq!(
            *harness.last_output(),
            TransmitterOutput::Training(SignallingRate::V29At7200)
        );
    }

    #[test]
    fn a_dis_without_a_common_modem_or_receive_capability_disconnects() {
        let mut harness = Harness::new(TransmitterConfig {
            modems: ModemCapability::V27ter,
            ..TransmitterConfig::default()
        });
        let fif = dis_fif(|dis| {
            dis.modem_capability(ModemCapability::V29);
        });
        harness.frame(Fcf::Dis, &fif);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert_eq!(
            harness.events,
            [TransmitterEvent::Failed {
                reason: FailReason::Incompatible("no modem in common"),
                pages: 0
            }]
        );

        let mut harness = Harness::sending(1);
        let fif = dis_fif(|dis| {
            let _ = dis.set(bits::RECEIVER, false);
        });
        harness.frame(Fcf::Dis, &fif);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert!(matches!(
            harness.events[0],
            TransmitterEvent::Failed {
                reason: FailReason::Incompatible("the other terminal cannot receive"),
                ..
            }
        ));
    }

    #[test]
    fn without_fine_or_mr_at_the_receiver_the_dcs_selects_standard_mh() {
        let mut harness = Harness::sending(1);
        let fif = dis_fif(|dis| {
            let _ = dis.set(bits::FINE, false);
            let _ = dis.set(bits::TWO_DIMENSIONAL, false);
            // A4 only.
            let _ = dis.set_field(bits::RECORDING_LENGTH, 2, 0b00);
        });
        harness.frame(Fcf::Dis, &fif);
        let dcs = Capabilities::parse(&harness.last_dcs())
            .unwrap()
            .octets()
            .to_vec();
        let dcs = Capabilities::parse(&dcs).unwrap();
        assert_eq!(dcs.fine(), Some(false));
        assert_eq!(dcs.two_dimensional(), Some(false));
        assert_eq!(dcs.recording_length(), Some(0b00));
        assert!(matches!(
            harness.events[0],
            TransmitterEvent::Negotiated(Negotiated {
                fine: false,
                coding: Coding::Mh,
                ..
            })
        ));
    }

    #[test]
    fn a_standard_document_stays_standard_and_mh_stays_mh() {
        let mut harness = Harness::new(TransmitterConfig {
            fine: false,
            two_dimensional: false,
            ..TransmitterConfig::default()
        });
        harness.dis();
        let dcs = harness.last_dcs();
        let dcs = Capabilities::parse(&dcs).unwrap();
        assert_eq!(dcs.fine(), Some(false));
        assert_eq!(dcs.two_dimensional(), Some(false));
    }

    #[test]
    fn the_dcs_resolves_a_half_at_fine_scan_line_time_by_resolution() {
        for (fine, code, ms) in [(true, 0b100, 5), (false, 0b010, 10)] {
            let mut harness = Harness::new(TransmitterConfig {
                fine,
                ..TransmitterConfig::default()
            });
            // 10 ms at 3.85 lines/mm, 5 ms at 7.7.
            let fif = dis_fif(|dis| {
                let _ = dis.set_field(bits::MINIMUM_SCAN_LINE_TIME, 3, 0b011);
            });
            harness.frame(Fcf::Dis, &fif);
            let dcs = harness.last_dcs();
            assert_eq!(
                Capabilities::parse(&dcs).unwrap().minimum_scan_line_time(),
                Some(code)
            );
            assert!(matches!(
                harness.events[0],
                TransmitterEvent::Negotiated(Negotiated { minimum_scan_line_ms, .. }) if minimum_scan_line_ms == ms
            ));
        }
    }

    #[test]
    fn dcs_bit_3_follows_the_t38_setting() {
        let mut harness = Harness::new(TransmitterConfig::default());
        harness.dis();
        assert_eq!(
            Capabilities::parse(&harness.last_dcs()).unwrap().t38(),
            Some(true)
        );
        assert_eq!(
            Capabilities::parse(&harness.last_dcs()).unwrap().receiver(),
            Some(true),
            "bit 10 puts the receiver in receive mode"
        );
    }

    #[test]
    fn an_unanswered_dcs_goes_out_three_times_then_dcn() {
        let mut harness = Harness::sending(1);
        harness.dis();
        let first = harness.now;
        harness.advance(first + T4 - 1);
        assert_eq!(harness.line.len(), 3, "CNG, DCS, TCF");
        harness.advance(first + T4);
        assert_eq!(harness.last_fcfs(), [Fcf::Tsi, Fcf::Dcs]);
        assert_eq!(harness.line.len(), 5);
        harness.advance(first + 2 * T4);
        assert_eq!(harness.line.len(), 7, "the third try");
        harness.advance(first + 3 * T4);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert_eq!(
            harness.events.last(),
            Some(&TransmitterEvent::Failed {
                reason: FailReason::Timeout,
                pages: 0
            })
        );
        assert_eq!(
            harness
                .events
                .iter()
                .filter(|event| matches!(event, TransmitterEvent::Negotiated(_)))
                .count(),
            1,
            "a repeated DCS selects nothing new"
        );
    }

    #[test]
    fn t4_runs_from_the_end_of_the_training_check() {
        let mut harness = Harness::sending(1);
        harness.instant_line = false;
        harness.dis();
        let handed_out = harness.now;
        assert_eq!(
            harness.transmitter.next_deadline(),
            None,
            "no timer while DCS and TCF go out"
        );
        harness.advance(handed_out + 4 * T4);
        assert_eq!(harness.line.len(), 3, "however long that takes");
        // DCS at V.21 and TCF took 3.2 s on the wire.
        harness.transmitter.transmitted(handed_out + 3_200);
        assert_eq!(
            harness.transmitter.next_deadline(),
            Some(handed_out + 3_200 + T4)
        );
    }

    #[test]
    fn a_response_arriving_holds_the_repeat() {
        let mut harness = Harness::sending(1);
        harness.dis();
        let first = harness.now;
        harness.transmitter.carrier(first + 2_900);
        harness.advance(first + T4);
        assert_eq!(
            harness.line.len(),
            3,
            "no repeat while the response arrives"
        );
    }

    #[test]
    fn an_unanswered_post_message_command_goes_out_three_times_then_dcn() {
        let mut harness = Harness::sending(1);
        harness.dis();
        harness.frame(Fcf::Cfr, &[]);
        harness.send_page();
        let first = harness.now;
        harness.advance(first + T4);
        assert_eq!(harness.last_fcfs(), [Fcf::Eop]);
        harness.advance(first + 2 * T4);
        assert_eq!(harness.last_fcfs(), [Fcf::Eop]);
        let eops = harness
            .line
            .iter()
            .filter(|output| matches!(output, TransmitterOutput::SendFrames(frames) if Frame::parse(&frames[0]).unwrap().fcf == Fcf::Eop))
            .count();
        assert_eq!(eops, 3);
        harness.advance(first + 3 * T4);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
    }

    #[test]
    fn crp_repeats_the_command_without_using_a_try() {
        let mut harness = Harness::sending(1);
        harness.dis();
        harness.frame(Fcf::Crp, &[]);
        assert_eq!(harness.last_fcfs(), [Fcf::Tsi, Fcf::Dcs]);
        assert!(matches!(
            *harness.last_output(),
            TransmitterOutput::Training(_)
        ));
        harness.frame(Fcf::Cfr, &[]);
        harness.send_page();
        harness.frame(Fcf::Crp, &[]);
        assert_eq!(harness.last_fcfs(), [Fcf::Eop]);
        harness.frame(Fcf::Mcf, &[]);
        assert_eq!(
            harness.events.last(),
            Some(&TransmitterEvent::Completed { pages: 1 })
        );
    }

    #[test]
    fn a_dis_after_the_dcs_means_the_dcs_was_lost() {
        let mut harness = Harness::sending(1);
        harness.dis();
        harness.dis();
        assert_eq!(harness.last_fcfs(), [Fcf::Tsi, Fcf::Dcs]);
        assert_eq!(harness.line.len(), 5);
        harness.dis();
        harness.dis();
        assert_eq!(
            harness.last_fcfs(),
            [Fcf::Dcn],
            "the fourth DIS: three DCS went unheard"
        );
    }

    #[test]
    fn rtp_confirms_the_page_and_trains_again_before_the_next() {
        let mut harness = Harness::sending(2);
        harness.dis();
        harness.frame(Fcf::Cfr, &[]);
        harness.send_page();
        harness.frame(Fcf::Rtp, &[]);
        assert_eq!(harness.last_fcfs(), [Fcf::Tsi, Fcf::Dcs]);
        assert_eq!(
            *harness.last_output(),
            TransmitterOutput::Training(SignallingRate::V17At14400),
            "same rate: the page was good"
        );
        harness.frame(Fcf::Cfr, &[]);
        assert_eq!(
            *harness.last_output(),
            TransmitterOutput::Page {
                page: 2,
                rate: SignallingRate::V17At14400
            }
        );
        harness.send_page();
        harness.frame(Fcf::Rtp, &[]);
        assert_eq!(
            harness.last_fcfs(),
            [Fcf::Dcn],
            "RTP after EOP ends the document"
        );
        assert_eq!(
            harness.events.last(),
            Some(&TransmitterEvent::Completed { pages: 2 })
        );
    }

    #[test]
    fn rtn_trains_slower_and_sends_the_page_again_until_it_gives_up() {
        let mut harness = Harness::sending(1);
        harness.dis();
        harness.frame(Fcf::Cfr, &[]);
        harness.send_page();
        harness.frame(Fcf::Rtn, &[]);
        assert_eq!(
            *harness.last_output(),
            TransmitterOutput::Training(SignallingRate::V17At12000)
        );
        harness.frame(Fcf::Cfr, &[]);
        assert_eq!(
            *harness.last_output(),
            TransmitterOutput::Page {
                page: 1,
                rate: SignallingRate::V17At12000
            },
            "the same page again"
        );
        harness.send_page();
        harness.frame(Fcf::Rtn, &[]);
        harness.frame(Fcf::Cfr, &[]);
        harness.send_page();
        harness.frame(Fcf::Rtn, &[]);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn], "three tries");
        assert_eq!(
            harness.events.last(),
            Some(&TransmitterEvent::Failed {
                reason: FailReason::PageRejected(1),
                pages: 0
            })
        );
    }

    #[test]
    fn pip_after_the_last_page_completes() {
        let mut harness = Harness::sending(1);
        harness.dis();
        harness.frame(Fcf::Cfr, &[]);
        harness.send_page();
        harness.frame(Fcf::Pip, &[]);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert_eq!(
            harness.events.last(),
            Some(&TransmitterEvent::Completed { pages: 1 })
        );
    }

    #[test]
    fn pip_and_pin_start_phase_b_again_for_the_rest() {
        let mut harness = Harness::sending(2);
        harness.dis();
        harness.frame(Fcf::Cfr, &[]);
        harness.send_page();
        harness.frame(Fcf::Pin, &[]);
        assert_eq!(
            harness.last_fcfs(),
            [Fcf::Mps],
            "nothing sent: phase B starts with their DIS"
        );
        assert_eq!(harness.transmitter.next_deadline(), Some(harness.now + T1));
        harness.dis();
        harness.frame(Fcf::Cfr, &[]);
        assert_eq!(
            *harness.last_output(),
            TransmitterOutput::Page {
                page: 1,
                rate: SignallingRate::V17At14400
            },
            "PIN: the page again"
        );
        harness.send_page();
        harness.frame(Fcf::Pip, &[]);
        harness.dis();
        harness.frame(Fcf::Cfr, &[]);
        assert_eq!(
            *harness.last_output(),
            TransmitterOutput::Page {
                page: 2,
                rate: SignallingRate::V17At14400
            },
            "PIP: the next page"
        );
    }

    #[test]
    fn no_dis_within_t1_fails_without_dcn() {
        let mut harness = Harness::sending(1);
        harness.advance(T1);
        assert_eq!(harness.line, [TransmitterOutput::Cng]);
        assert_eq!(
            harness.events,
            [TransmitterEvent::Failed {
                reason: FailReason::T1Expired,
                pages: 0
            }]
        );
        assert!(harness.transmitter.is_done());
    }

    #[test]
    fn dcn_from_the_receiver_ends_the_session() {
        let mut harness = Harness::sending(2);
        harness.dis();
        harness.frame(Fcf::Cfr, &[]);
        harness.send_page();
        harness.frame(Fcf::Mcf, &[]);
        harness.send_page();
        harness.frame(Fcf::Dcn, &[]);
        assert_eq!(
            harness.events.last(),
            Some(&TransmitterEvent::Failed {
                reason: FailReason::RemoteDisconnect,
                pages: 1
            })
        );
        assert!(harness.transmitter.is_done());
    }

    #[test]
    fn a_session_that_ended_starts_no_timer_when_its_last_command_goes_out() {
        let mut harness = Harness::sending(1);
        harness.instant_line = false;
        harness.dis();
        // The receiver hangs up while our DCS is still going out.
        harness.frame(Fcf::Dcn, &[]);
        harness.transmitter.transmitted(harness.now + 3_000);
        assert!(harness.transmitter.is_done());
        assert_eq!(harness.transmitter.next_deadline(), None);
    }

    #[test]
    fn ecm_responses_without_ecm_disconnect() {
        let mut harness = Harness::sending(1);
        harness.dis();
        harness.frame(Fcf::Cfr, &[]);
        harness.send_page();
        harness.frame(Fcf::Ppr, &[0; 32]);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert!(matches!(
            harness.events.last(),
            Some(TransmitterEvent::Failed {
                reason: FailReason::Unexpected(Fcf::Ppr),
                ..
            })
        ));
    }

    #[test]
    fn page_sent_out_of_turn_and_frames_after_the_end_are_ignored() {
        let mut harness = Harness::sending(1);
        harness.transmitter.page_sent(10);
        harness.drain();
        assert_eq!(harness.line, [TransmitterOutput::Cng]);
        harness.frame(Fcf::Mcf, &[]);
        harness.frame(Fcf::Cfr, &[]);
        assert_eq!(harness.line, [TransmitterOutput::Cng]);
        assert!(harness.events.is_empty());
    }

    #[test]
    fn without_cng_nothing_goes_out_until_the_dis() {
        let harness = Harness::new(TransmitterConfig {
            send_cng: false,
            ..TransmitterConfig::default()
        });
        assert!(harness.line.is_empty());
    }

    #[test]
    fn an_empty_document_or_a_bad_ident_is_refused() {
        let harness = Harness::new(TransmitterConfig {
            pages: 0,
            ..TransmitterConfig::default()
        });
        assert!(harness.transmitter.is_done());
        assert!(Transmitter::new(TransmitterConfig {
            local_ident: "abc".into(),
            ..TransmitterConfig::default()
        })
        .is_err());
    }

    /// The ECM fixture sessions' DIS: the non-ECM one with ECM and T.6.
    fn ecm_dis_fif(configure: impl FnOnce(&mut CapabilitiesBuilder)) -> Vec<u8> {
        dis_fif(|dis| {
            let _ = dis.set(bits::ECM, true);
            let _ = dis.set(bits::T6, true);
            configure(dis);
        })
    }

    /// The DCS spandsp's sender sent in the ECM fixtures: V.17 14400, fine, T.6, ECM with
    /// 256-octet frames, 215 mm, unlimited length, 0 ms.
    const FIXTURE_ECM_DCS: [u8; 4] = [0x00, 0x46, 0x1F, 0x22];

    const RCP: [u8; 3] = [0xFF, 0xC0, 0x61];

    impl Harness {
        /// An ECM session for pages of these lengths, trained and asked for its first block.
        fn ecm(page_lengths: &[usize]) -> Self {
            let mut harness = Self::new(TransmitterConfig {
                local_ident: "0001".into(),
                pages: page_lengths.len() as u32,
                t38: false,
                ..TransmitterConfig::default()
            });
            harness.document = page_lengths
                .iter()
                .enumerate()
                .map(|(page, &length)| (0..length).map(|octet| (octet + page) as u8).collect())
                .collect();
            let fif = ecm_dis_fif(|_| {});
            harness.frame(Fcf::Dis, &fif);
            harness.frame(Fcf::Cfr, &[]);
            harness
        }

        /// The partial page the transmitter asked for goes out.
        fn send_block(&mut self) {
            self.now += 1_000;
            self.transmitter.block_sent(self.now);
            self.drain();
        }

        /// The FIF of the last frame sent at V.21.
        fn last_fif(&self) -> Vec<u8> {
            self.line
                .iter()
                .rev()
                .find_map(|output| match output {
                    TransmitterOutput::SendFrames(frames) => {
                        Some(Frame::parse(frames.last().unwrap()).unwrap().fif.to_vec())
                    }
                    _ => None,
                })
                .unwrap()
        }

        /// Frame numbers of the FCD frames of the last partial page, and its RCP count.
        fn last_partial_page(&self) -> (Vec<u8>, usize) {
            let frames = self.partial_pages.last().unwrap();
            let numbers = frames
                .iter()
                .filter_map(|octets| {
                    let frame = Frame::parse(octets).unwrap();
                    (frame.fcf == Fcf::Fcd).then(|| {
                        super::super::ecm::FcdFrame::parse(frame.fif)
                            .unwrap()
                            .number
                    })
                })
                .collect();
            let rcps = frames.iter().filter(|octets| octets[..] == RCP).count();
            (numbers, rcps)
        }

        /// A PPR asking for `frames`.
        fn ppr(&mut self, frames: &[u8]) {
            let mut request = PartialPageRequest::none();
            for &frame in frames {
                request.set(frame, true);
            }
            self.frame(Fcf::Ppr, request.octets());
        }
    }

    #[test]
    fn with_ecm_on_both_sides_the_dcs_selects_ecm_and_mmr_as_spandsp_did() {
        let harness = Harness::ecm(&[10]);
        assert_eq!(harness.last_dcs(), FIXTURE_ECM_DCS);
        assert!(matches!(
            harness.events[0],
            TransmitterEvent::Negotiated(Negotiated {
                coding: Coding::Mmr,
                ecm_frame_size: Some(256),
                ..
            })
        ));
        assert_eq!(
            harness.line[3],
            TransmitterOutput::LoadBlock { page: 1, block: 0 },
            "CFR asks for the first block, not a page"
        );
    }

    #[test]
    fn ecm_coding_falls_back_to_mr_or_mh_and_follows_a_64_octet_preference() {
        let mut harness = Harness::new(TransmitterConfig {
            mmr: false,
            ..TransmitterConfig::default()
        });
        harness.frame(Fcf::Dis, &ecm_dis_fif(|_| {}));
        let dcs = harness.last_dcs();
        let dcs = Capabilities::parse(&dcs).unwrap();
        assert_eq!(
            (dcs.ecm(), dcs.t6(), dcs.two_dimensional()),
            (Some(true), Some(false), Some(true))
        );

        let mut harness = Harness::new(TransmitterConfig::default());
        let fif = ecm_dis_fif(|dis| {
            let _ = dis.set(bits::T6, false);
            let _ = dis.set(bits::TWO_DIMENSIONAL, false);
            let _ = dis.set(bits::OCTETS_64_PREFERRED, true);
        });
        harness.frame(Fcf::Dis, &fif);
        let dcs = harness.last_dcs();
        let dcs = Capabilities::parse(&dcs).unwrap();
        assert_eq!(dcs.frame_size_64(), Some(true));
        assert!(matches!(
            harness.events[0],
            TransmitterEvent::Negotiated(Negotiated {
                coding: Coding::Mh,
                ecm_frame_size: Some(64),
                ..
            })
        ));
    }

    #[test]
    fn without_ecm_configured_or_offered_mmr_is_never_selected() {
        let mut harness = Harness::new(TransmitterConfig {
            ecm: false,
            ..TransmitterConfig::default()
        });
        harness.frame(Fcf::Dis, &ecm_dis_fif(|_| {}));
        let dcs = harness.last_dcs();
        let dcs = Capabilities::parse(&dcs).unwrap();
        // Without ECM the DCS stops at the basic three octets: bits 27 and 31 are not there.
        assert_eq!(dcs.octets().len(), 3);
        assert_eq!((dcs.ecm(), dcs.t6()), (None, None));
        harness.frame(Fcf::Cfr, &[]);
        assert_eq!(
            *harness.last_output(),
            TransmitterOutput::Page {
                page: 1,
                rate: SignallingRate::V17At14400
            }
        );
    }

    #[test]
    fn a_page_longer_than_a_block_goes_out_as_pps_null_then_pps_eop() {
        let mut harness = Harness::ecm(&[256 * 256 + 100]);
        assert_eq!(
            *harness.last_output(),
            TransmitterOutput::Block {
                page: 1,
                block: 0,
                rate: SignallingRate::V17At14400,
                long_training: false,
                frames: 256
            }
        );
        let frames = harness.partial_pages[0].clone();
        assert_eq!(frames.len(), 256 + 3, "256 FCD frames, three RCP");
        assert_eq!(frames[1][..4], [0xFF, 0xC0, 0x60, 0x80]);
        assert_eq!(frames[255][4..], harness.document[0][255 * 256..256 * 256]);
        assert!(frames[256..].iter().all(|octets| octets[..] == RCP));
        assert_eq!(
            harness.transmitter.next_deadline(),
            None,
            "the block is the caller's"
        );
        harness.send_block();
        assert_eq!(harness.last_fcfs(), [Fcf::Pps]);
        // NULL, page 0, block 0, 256 frames (255 on the wire).
        assert_eq!(harness.last_fif(), [0x00, 0x00, 0x00, 0xFF]);
        harness.frame(Fcf::Mcf, &[]);
        assert_eq!(
            harness.line[harness.line.len() - 2],
            TransmitterOutput::LoadBlock { page: 1, block: 1 }
        );
        assert_eq!(harness.last_partial_page(), (vec![0], 3));
        assert_eq!(
            harness.partial_pages[1][0][4..],
            harness.document[0][256 * 256..],
            "the rest of the page"
        );
        harness.send_block();
        // EOP, page 0, block 1, 1 frame.
        assert_eq!(harness.last_fif(), [0xF4, 0x00, 0x80, 0x00]);
        harness.frame(Fcf::Mcf, &[]);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert_eq!(
            harness.events[1..],
            [
                TransmitterEvent::PageResponse {
                    page: 1,
                    response: Fcf::Mcf
                },
                TransmitterEvent::Completed { pages: 1 }
            ]
        );
        assert!(harness.transmitter.is_done());
    }

    #[test]
    fn a_page_of_exactly_one_block_ends_with_it() {
        let mut harness = Harness::ecm(&[256 * 256]);
        harness.send_block();
        assert_eq!(harness.last_fif(), [0xF4, 0x00, 0x00, 0xFF]);
    }

    #[test]
    fn after_mcf_to_pps_mps_the_next_page_follows_without_training() {
        let mut harness = Harness::ecm(&[300, 20]);
        harness.send_block();
        // MPS, page 0, block 0, 2 frames.
        assert_eq!(harness.last_fif(), [0xF2, 0x00, 0x00, 0x80]);
        let trainings = harness
            .line
            .iter()
            .filter(|output| matches!(output, TransmitterOutput::Training(_)))
            .count();
        harness.frame(Fcf::Mcf, &[]);
        assert_eq!(
            harness.line[harness.line.len() - 2],
            TransmitterOutput::LoadBlock { page: 2, block: 0 }
        );
        assert_eq!(
            harness
                .line
                .iter()
                .filter(|output| matches!(output, TransmitterOutput::Training(_)))
                .count(),
            trainings
        );
        assert_eq!(harness.partial_pages[1][0][4..], harness.document[1][..]);
        harness.send_block();
        // EOP, page 1, block 0, 1 frame.
        assert_eq!(harness.last_fif(), [0xF4, 0x80, 0x00, 0x00]);
        harness.frame(Fcf::Mcf, &[]);
        assert_eq!(
            harness.events.last(),
            Some(&TransmitterEvent::Completed { pages: 2 })
        );
    }

    #[test]
    fn a_ppr_gets_only_the_frames_it_asks_for_and_a_pps_counting_them() {
        let mut harness = Harness::ecm(&[10 * 256]);
        harness.send_block();
        harness.ppr(&[2, 5]);
        assert_eq!(
            *harness.last_output(),
            TransmitterOutput::Block {
                page: 1,
                block: 0,
                rate: SignallingRate::V17At14400,
                long_training: false,
                frames: 2
            }
        );
        assert_eq!(harness.last_partial_page(), (vec![2, 5], 3));
        assert_eq!(
            harness.partial_pages[1][1][4..],
            harness.document[0][5 * 256..6 * 256]
        );
        harness.send_block();
        // A.2.3: the partial page is the two frames sent again.
        assert_eq!(harness.last_fif(), [0xF4, 0x00, 0x00, 0x80]);
        harness.frame(Fcf::Mcf, &[]);
        assert_eq!(
            harness.events.last(),
            Some(&TransmitterEvent::Completed { pages: 1 })
        );
    }

    #[test]
    fn bits_past_a_short_block_are_not_sent_again() {
        let mut harness = Harness::ecm(&[3 * 256]);
        harness.send_block();
        let mut request = PartialPageRequest::for_block(3);
        request.set(1, true);
        harness.frame(Fcf::Ppr, request.octets());
        assert_eq!(harness.last_partial_page(), (vec![1], 3));
    }

    #[test]
    fn the_fourth_ppr_after_progress_sends_ctc_at_a_slower_rate_then_eor_without_progress() {
        let mut harness = Harness::ecm(&[10 * 256]);
        harness.send_block();
        for _ in 0..3 {
            harness.ppr(&[3]);
            assert_eq!(harness.last_partial_page(), (vec![3], 3));
            harness.send_block();
        }
        harness.ppr(&[3]);
        assert_eq!(harness.last_fcfs(), [Fcf::Ctc]);
        // Bits 1 to 16 of a DCS at V.17 12000 (bits 11 to 14 = 0101).
        let ctc = harness.last_fif();
        assert_eq!(ctc.len(), 2);
        assert_eq!(
            super::super::ecm::parse_continue_to_correct(&ctc),
            Ok(SignallingRate::V17At12000)
        );
        assert!(matches!(
            harness.events.last(),
            Some(TransmitterEvent::Negotiated(Negotiated {
                rate: SignallingRate::V17At12000,
                ..
            }))
        ));
        harness.frame(Fcf::Ctr, &[]);
        assert_eq!(
            *harness.last_output(),
            TransmitterOutput::Block {
                page: 1,
                block: 0,
                rate: SignallingRate::V17At12000,
                long_training: true,
                frames: 1
            },
            "the frames of the fourth PPR, after long training"
        );
        harness.send_block();
        // A new run of PPRs: three more retransmissions before the next decision, short training.
        for _ in 0..3 {
            harness.ppr(&[3]);
            assert!(matches!(
                *harness.last_output(),
                TransmitterOutput::Block {
                    long_training: false,
                    ..
                }
            ));
            harness.send_block();
        }
        harness.ppr(&[3]);
        // No frame got through since the CTC: give the block up.
        assert_eq!(harness.last_fcfs(), [Fcf::Eor]);
        assert_eq!(harness.last_fif(), [0xF4]);
        harness.frame(Fcf::Err, &[]);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert_eq!(
            harness.events[harness.events.len() - 2..],
            [
                TransmitterEvent::PageResponse {
                    page: 1,
                    response: Fcf::Err
                },
                TransmitterEvent::Completed { pages: 0 }
            ],
            "sent, not confirmed"
        );
    }

    #[test]
    fn the_fourth_ppr_after_no_progress_at_all_sends_eor() {
        // The whole block asked for again four times: nothing got through.
        let mut harness = Harness::ecm(&[2 * 256]);
        harness.send_block();
        for _ in 0..3 {
            harness.ppr(&[0, 1]);
            harness.send_block();
        }
        harness.ppr(&[0, 1]);
        assert_eq!(harness.last_fcfs(), [Fcf::Eor]);
    }

    #[test]
    fn eor_given_up_mid_page_goes_on_with_the_next_block() {
        let mut harness = Harness::ecm(&[256 * 256 + 10, 10]);
        harness.send_block();
        for _ in 0..4 {
            harness.ppr(&[0]);
            if harness.last_fcfs() != [Fcf::Ctc] {
                harness.send_block();
            }
        }
        harness.frame(Fcf::Ctr, &[]);
        harness.send_block();
        for _ in 0..4 {
            harness.ppr(&[0]);
            if harness.last_fcfs() != [Fcf::Eor] {
                harness.send_block();
            }
        }
        // EOR carries the block's NULL.
        assert_eq!(harness.last_fif(), [0x00]);
        harness.frame(Fcf::Err, &[]);
        assert_eq!(
            harness.line[harness.line.len() - 2],
            TransmitterOutput::LoadBlock { page: 1, block: 1 }
        );
        harness.send_block();
        harness.frame(Fcf::Mcf, &[]);
        harness.send_block();
        harness.frame(Fcf::Mcf, &[]);
        assert_eq!(
            harness
                .events
                .iter()
                .filter(|event| matches!(event, TransmitterEvent::PageResponse { .. }))
                .cloned()
                .collect::<Vec<_>>(),
            [
                TransmitterEvent::PageResponse {
                    page: 1,
                    response: Fcf::Err
                },
                TransmitterEvent::PageResponse {
                    page: 2,
                    response: Fcf::Mcf
                }
            ],
            "the damage stays with its page"
        );
        assert_eq!(
            harness.events.last(),
            Some(&TransmitterEvent::Completed { pages: 1 })
        );
    }

    #[test]
    fn rnr_is_answered_with_rr_until_the_receiver_is_ready() {
        let mut harness = Harness::ecm(&[10]);
        harness.send_block();
        harness.frame(Fcf::Rnr, &[]);
        assert_eq!(harness.last_fcfs(), [Fcf::Rr]);
        harness.frame(Fcf::Rnr, &[]);
        assert_eq!(harness.last_fcfs(), [Fcf::Rr]);
        // A.5.4.5: RR until MCF; the MCF answers the PPS.
        harness.frame(Fcf::Mcf, &[]);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert_eq!(
            harness.events.last(),
            Some(&TransmitterEvent::Completed { pages: 1 })
        );
    }

    #[test]
    fn a_ppr_answering_rr_after_a_pps_is_taken() {
        let mut harness = Harness::ecm(&[2 * 256]);
        harness.send_block();
        harness.frame(Fcf::Rnr, &[]);
        harness.ppr(&[1]);
        assert_eq!(harness.last_partial_page(), (vec![1], 3));
    }

    #[test]
    fn a_receiver_busy_past_t5_is_disconnected() {
        let mut harness = Harness::ecm(&[10]);
        harness.send_block();
        harness.frame(Fcf::Rnr, &[]);
        let first = harness.now;
        while harness.now + 1_000 < first + T5 {
            harness.frame(Fcf::Rnr, &[]);
            assert_eq!(harness.last_fcfs(), [Fcf::Rr]);
            harness.now += 1_000;
        }
        assert_eq!(harness.transmitter.next_deadline(), Some(first + T5));
        harness.advance(first + T5);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert_eq!(
            harness.events.last(),
            Some(&TransmitterEvent::Failed {
                reason: FailReason::Timeout,
                pages: 0
            })
        );
    }

    #[test]
    fn t5_stops_once_the_receiver_is_ready() {
        let mut harness = Harness::ecm(&[300, 10]);
        harness.send_block();
        harness.frame(Fcf::Rnr, &[]);
        harness.frame(Fcf::Mcf, &[]);
        // The caller takes its time with the next block: no timer runs while it is the caller's.
        harness.advance(harness.now + 2 * T5);
        assert!(!harness.transmitter.is_done());
        harness.send_block();
        let sent = harness.now;
        assert_eq!(
            harness.transmitter.next_deadline(),
            Some(sent + T4),
            "only the PPS's T4"
        );
    }

    #[test]
    fn an_unanswered_rr_goes_out_three_times_then_dcn() {
        let mut harness = Harness::ecm(&[10]);
        harness.send_block();
        harness.frame(Fcf::Rnr, &[]);
        let first = harness.now;
        harness.advance(first + 3 * T4);
        let rrs = harness
            .line
            .iter()
            .filter(|output| matches!(output, TransmitterOutput::SendFrames(frames) if Frame::parse(&frames[0]).unwrap().fcf == Fcf::Rr))
            .count();
        assert_eq!(rrs, 3);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
    }

    #[test]
    fn an_unanswered_pps_goes_out_three_times_and_crp_repeats_it() {
        let mut harness = Harness::ecm(&[10]);
        harness.send_block();
        let pps = harness.last_fif();
        harness.frame(Fcf::Crp, &[]);
        assert_eq!(harness.last_fcfs(), [Fcf::Pps]);
        assert_eq!(harness.last_fif(), pps);
        let first = harness.now;
        harness.advance(first + 2 * T4);
        assert_eq!(harness.last_fif(), pps);
        harness.advance(first + 3 * T4);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert_eq!(
            harness
                .line
                .iter()
                .filter(|output| matches!(output, TransmitterOutput::SendFrames(frames) if Frame::parse(&frames[0]).unwrap().fcf == Fcf::Pps))
                .count(),
            4,
            "the first, the CRP's, and two tries"
        );
    }

    #[test]
    fn an_unanswered_ctc_goes_out_three_times_and_only_ctr_answers_it() {
        let mut harness = Harness::ecm(&[10 * 256]);
        harness.send_block();
        for _ in 0..3 {
            harness.ppr(&[3]);
            harness.send_block();
        }
        harness.ppr(&[3]);
        let first = harness.now;
        harness.advance(first + T4);
        assert_eq!(harness.last_fcfs(), [Fcf::Ctc]);
        harness.frame(Fcf::Mcf, &[]);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert!(matches!(
            harness.events.last(),
            Some(TransmitterEvent::Failed {
                reason: FailReason::Unexpected(Fcf::Mcf),
                ..
            })
        ));
    }

    #[test]
    fn a_ppr_asking_for_nothing_ends_the_session_and_a_malformed_one_is_ignored() {
        let mut harness = Harness::ecm(&[10]);
        harness.send_block();
        harness.frame(Fcf::Ppr, &[0; 31]);
        assert_eq!(harness.last_fcfs(), [Fcf::Pps], "as if lost");
        harness.frame(Fcf::Ppr, PartialPageRequest::for_block(1).octets());
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert!(matches!(
            harness.events.last(),
            Some(TransmitterEvent::Failed {
                reason: FailReason::Unexpected(Fcf::Ppr),
                ..
            })
        ));
    }

    #[test]
    fn non_ecm_responses_or_an_interrupt_at_a_block_boundary_end_the_session() {
        for response in [Fcf::Rtn, Fcf::Rtp, Fcf::Err, Fcf::Ctr, Fcf::Pin] {
            let mut harness = Harness::ecm(&[256 * 256 + 1]);
            harness.send_block();
            harness.frame(response, &[]);
            assert_eq!(harness.last_fcfs(), [Fcf::Dcn], "{response:?}");
            assert!(
                matches!(
                    harness.events.last(),
                    Some(TransmitterEvent::Failed {
                        reason: FailReason::Unexpected(fcf),
                        ..
                    }) if *fcf == response
                ),
                "{response:?}"
            );
        }
    }

    #[test]
    fn pip_to_pps_mps_confirms_the_page_and_starts_phase_b_again() {
        let mut harness = Harness::ecm(&[10, 10]);
        harness.send_block();
        harness.frame(Fcf::Pip, &[]);
        assert_eq!(harness.transmitter.next_deadline(), Some(harness.now + T1));
        harness.frame(Fcf::Dis, &ecm_dis_fif(|_| {}));
        harness.frame(Fcf::Cfr, &[]);
        assert_eq!(
            harness.line[harness.line.len() - 2],
            TransmitterOutput::LoadBlock { page: 2, block: 0 }
        );
    }

    #[test]
    fn pin_to_pps_eop_sends_the_page_again_from_its_start() {
        let mut harness = Harness::ecm(&[300]);
        harness.send_block();
        harness.frame(Fcf::Pin, &[]);
        harness.frame(Fcf::Dis, &ecm_dis_fif(|_| {}));
        harness.frame(Fcf::Cfr, &[]);
        assert_eq!(
            harness.line[harness.line.len() - 2],
            TransmitterOutput::LoadBlock { page: 1, block: 0 }
        );
        assert_eq!(harness.partial_pages[1], harness.partial_pages[0]);
    }

    #[test]
    fn a_page_without_data_ends_the_session() {
        let harness = Harness::ecm(&[0]);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert!(matches!(
            harness.events.last(),
            Some(TransmitterEvent::Failed {
                reason: FailReason::Incompatible("a page without data"),
                ..
            })
        ));
    }

    #[test]
    fn blocks_out_of_turn_are_ignored() {
        let mut harness = Harness::ecm(&[10]);
        assert_eq!(
            harness.transmitter.load_block(&[1; 10], 0),
            0,
            "not asked for"
        );
        harness.send_block();
        assert_eq!(harness.transmitter.block_frames().count(), 0, "PPS sent");
        let line = harness.line.len();
        harness.transmitter.block_sent(harness.now);
        harness.transmitter.page_sent(harness.now);
        harness.drain();
        assert_eq!(harness.line.len(), line);
    }

    #[test]
    fn each_block_gets_its_own_four_pprs() {
        let mut harness = Harness::ecm(&[256 * 256 + 512, 10]);
        harness.send_block();
        for _ in 0..3 {
            harness.ppr(&[7]);
            harness.send_block();
        }
        harness.frame(Fcf::Mcf, &[]);
        harness.send_block();
        harness.ppr(&[1]);
        assert!(
            matches!(
                harness.last_output(),
                TransmitterOutput::Block {
                    block: 1,
                    frames: 1,
                    ..
                }
            ),
            "the first PPR of the next block gets its frame, not CTC or EOR"
        );
        assert_eq!(harness.last_partial_page(), (vec![1], 3));
    }

    #[test]
    fn pin_to_the_same_ecm_page_three_times_gives_it_up() {
        let mut harness = Harness::ecm(&[300]);
        for _ in 0..2 {
            harness.send_block();
            harness.frame(Fcf::Pin, &[]);
            harness.frame(Fcf::Dis, &ecm_dis_fif(|_| {}));
            harness.frame(Fcf::Cfr, &[]);
        }
        harness.send_block();
        harness.frame(Fcf::Pin, &[]);
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert_eq!(
            harness.events.last(),
            Some(&TransmitterEvent::Failed {
                reason: FailReason::PageRejected(1),
                pages: 0
            })
        );
    }

    #[test]
    fn a_rate_cap_below_2400_is_refused() {
        let config = TransmitterConfig {
            max_bit_rate: Some(2_399),
            ..TransmitterConfig::default()
        };
        assert_eq!(
            Transmitter::new(config).unwrap_err(),
            T30Error::RateCap(2_399)
        );
        let lowest = TransmitterConfig {
            max_bit_rate: Some(2_400),
            ..TransmitterConfig::default()
        };
        assert!(Transmitter::new(lowest).is_ok());
    }

    #[test]
    fn the_dcs_starts_at_the_fastest_rate_within_the_cap_and_falls_back_below_it() {
        let mut harness = Harness::new(TransmitterConfig {
            local_ident: "0001".into(),
            t38: false,
            max_bit_rate: Some(9_600),
            ..TransmitterConfig::default()
        });
        harness.dis();
        let rate = |fif: Vec<u8>| {
            Capabilities::parse(&fif)
                .unwrap()
                .signalling_rate()
                .unwrap()
        };
        assert_eq!(rate(harness.last_dcs()), SignallingRate::V17At9600);
        harness.frame(Fcf::Ftt, &[]);
        assert_eq!(rate(harness.last_dcs()), SignallingRate::V29At9600);
        harness.frame(Fcf::Ftt, &[]);
        assert_eq!(rate(harness.last_dcs()), SignallingRate::V17At7200);
    }

    #[test]
    fn a_cap_between_two_rates_sends_at_the_slower() {
        let mut harness = Harness::new(TransmitterConfig {
            t38: false,
            max_bit_rate: Some(13_000),
            ..TransmitterConfig::default()
        });
        harness.dis();
        let dcs = harness.last_dcs();
        assert_eq!(
            Capabilities::parse(&dcs)
                .unwrap()
                .signalling_rate()
                .unwrap(),
            SignallingRate::V17At12000
        );
        assert_eq!(
            harness
                .transmitter
                .negotiated()
                .map(|negotiated| negotiated.rate),
            Some(SignallingRate::V17At12000)
        );
    }

    #[test]
    fn nothing_is_negotiated_before_the_first_dcs() {
        let harness = Harness::sending(1);
        assert_eq!(harness.transmitter.negotiated(), None);
    }

    #[test]
    fn stop_sends_dcn_and_fails_the_session_as_stopped() {
        let mut harness = Harness::sending(2);
        harness.dis();
        harness.frame(Fcf::Cfr, &[]);
        harness.now += 10;
        harness.transmitter.stop(harness.now);
        harness.drain();
        assert_eq!(harness.last_fcfs(), [Fcf::Dcn]);
        assert_eq!(
            harness.events.last(),
            Some(&TransmitterEvent::Failed {
                reason: FailReason::Stopped,
                pages: 0,
            })
        );
        assert!(harness.transmitter.is_done());
        assert_eq!(harness.transmitter.next_deadline(), None);
        // Stopped once: a second stop and anything the receiver still sends change nothing.
        let sent = harness.line.len();
        harness.transmitter.stop(harness.now);
        harness.frame(Fcf::Mcf, &[]);
        assert_eq!(harness.line.len(), sent);
        assert_eq!(
            harness
                .events
                .iter()
                .filter(|event| matches!(event, TransmitterEvent::Failed { .. }))
                .count(),
            1
        );
    }

    #[test]
    fn stop_before_the_call_is_up_sends_nothing() {
        let mut transmitter = Transmitter::new(TransmitterConfig::default()).unwrap();
        transmitter.stop(0);
        assert_eq!(
            transmitter.poll(),
            Some(TransmitterOutput::Event(TransmitterEvent::Failed {
                reason: FailReason::Stopped,
                pages: 0,
            }))
        );
        assert_eq!(transmitter.poll(), None);
        assert!(transmitter.is_done());
    }
}
