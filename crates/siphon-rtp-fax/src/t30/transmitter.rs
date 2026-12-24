//! The calling terminal's T.30 procedure when it sends: wait for the receiver's DIS, choose what to
//! send with in a DCS, train, send each page and act on the receiver's verdict, then disconnect
//! (T.30 §5, Figures 5-2a and 5-2c), without error correction mode.
//!
//! Sans-I/O, like [`Receiver`](super::Receiver). The caller feeds in what arrives (frames, the start
//! of a signal) with the time on the session's logical clock, calls [`Transmitter::tick`] at
//! [`Transmitter::next_deadline`], and drains [`Transmitter::poll`]. The outputs are what to put on
//! the line, in order: the calling tone, HDLC frames, the training check, and a page, whose data the
//! caller sends itself before reporting [`Transmitter::page_sent`]. The response timer of a command
//! (T4) runs from the end of the command, and DCS with its training check outlasts T4 on the wire,
//! so the timer starts only when the caller reports [`Transmitter::transmitted`]: until then none
//! runs.
//!
//! The DCS takes the fastest rate both terminals have and falls back one rate per FTT (and per RTN,
//! since a refused page says the line could not carry the rate). Resolution and coding follow the
//! document as far as the receiver allows: fine only when both have it, MR only when both have it,
//! MH otherwise. [`TransmitterEvent::Negotiated`] says what was chosen, which is what the pages must
//! then be coded as.

use std::collections::VecDeque;

use super::capabilities::{
    bits, Capabilities, CapabilitiesBuilder, ModemCapability, SignallingRate,
};
use super::frame::{Fcf, Frame};
use super::ident;
use super::session::{
    dcs_scan_line_code, dcs_scan_line_ms, frame_octets_with_x, offers, Coding, FailReason, Millis,
    Negotiated, T1, T4,
};
use super::T30Error;

/// The training check (TCF): zeros at the DCS rate for 1.5 s ± 10% (T.30 §5.3.6.1.3).
pub const TCF_DURATION: Millis = 1_500;
/// How often a command goes out before the transmitter gives up on a response: the third try
/// (T.30 Figure 5-2, "3rd TRY: the command has been repeated three times without an appropriate
/// response").
const TRIES: u8 = 3;
/// How often a page is sent before the transmitter gives up on it after RTN or PIN. T.30 leaves the
/// number to the transmitter ("CAPABLE RE-XMIT").
const PAGE_TRIES: u8 = 3;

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
    /// Set DCS bit 3, real-time Internet fax: the session runs over T.38.
    pub t38: bool,
    /// Send the calling tone (CNG) until the DIS arrives (T.30 §4.1.2).
    pub send_cng: bool,
}

impl Default for TransmitterConfig {
    fn default() -> Self {
        Self {
            local_ident: String::new(),
            modems: ModemCapability::V27terV29AndV17,
            pages: 1,
            fine: true,
            two_dimensional: true,
            t38: true,
            send_cng: true,
        }
    }
}

/// What the caller is told about the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransmitterEvent {
    /// A DCS went out that selects something new: the pages from here on are sent this way.
    Negotiated(Negotiated),
    /// The receiver answered the training check at this rate with FTT; a slower one follows.
    TrainingFailed(SignallingRate),
    /// The receiver's verdict on a page: MCF, RTP, RTN, PIP or PIN.
    PageResponse {
        /// The page, from 1.
        page: u32,
        /// The post-message response.
        response: Fcf,
    },
    /// Every page was confirmed and DCN went out.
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
    /// Send this page's data at this rate, then report [`Transmitter::page_sent`].
    Page {
        /// The page, from 1.
        page: u32,
        /// The rate of the last DCS.
        rate: SignallingRate,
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
    /// The page is the caller's to send.
    SendingPage,
    /// MPS or EOP sent; the post-message response expected within T4.
    AwaitPostResponse {
        command: Fcf,
        tries: u8,
    },
    Done,
}

/// The calling terminal's T.30 procedure for sending. See the module documentation.
#[derive(Debug)]
pub struct Transmitter {
    config: TransmitterConfig,
    /// The TSI frame, if there is an ident.
    tsi: Option<Vec<u8>>,
    state: State,
    deadline: Option<Millis>,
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
    /// The caller's time at the latest call that can send.
    clock: Millis,
    outputs: VecDeque<TransmitterOutput>,
}

impl Transmitter {
    /// A transmitter that has not started.
    ///
    /// # Errors
    /// [`T30Error::IdentCharacter`] or [`T30Error::IdentTooLong`] for an unusable local ident.
    pub fn new(config: TransmitterConfig) -> Result<Self, T30Error> {
        let tsi = if config.local_ident.is_empty() {
            None
        } else {
            let mut fif = Vec::with_capacity(ident::IDENT_OCTETS);
            ident::encode(&config.local_ident, &mut fif)?;
            Some(frame_octets(false, Fcf::Tsi, &fif))
        };
        Ok(Self {
            config,
            tsi,
            state: State::Idle,
            deadline: None,
            remote_ident: None,
            offer: None,
            rate: None,
            negotiated: None,
            page: 1,
            page_tries: 0,
            confirmed: 0,
            after_transmission: None,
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
        self.deadline
    }

    /// Whether the session is over (completed or failed).
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.state == State::Done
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
            State::Idle | State::SendingPage | State::Done => {}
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
                    self.send_page();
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
            Fcf::Mcf | Fcf::Rtp | Fcf::Rtn | Fcf::Pip | Fcf::Pin => {
                if let State::AwaitPostResponse { command, .. } = self.state {
                    self.post_response(command, frame.fcf, now);
                }
            }
            // ECM responses without ECM, a DTC, a DCS from a peer that also sends: none is a
            // response this transmitter can act on (T.30 §5.4.1).
            Fcf::Ppr | Fcf::Rnr | Fcf::Err | Fcf::Ctr | Fcf::Dtc | Fcf::Dcs
                if self.state != State::AwaitDis =>
            {
                self.fail(FailReason::Unexpected(frame.fcf), true);
            }
            // NSF and the like carry nothing a sender needs.
            _ => {}
        }
    }

    /// The caller finished sending the page [`TransmitterOutput::Page`] asked for.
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
            })
    }

    /// The next slower rate both terminals have, if any.
    fn slower_rate(&self) -> Option<SignallingRate> {
        self.rates().find(|&rate| Some(rate) != self.rate)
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

    /// TSI (if any) and DCS, then the training check.
    fn send_dcs(&mut self, tries: u8) {
        let (Some(offer), Some(rate)) = (self.offer, self.rate) else {
            return;
        };
        let fine = self.config.fine && offer.fine;
        let coding = if self.config.two_dimensional && offer.two_dimensional {
            Coding::Mr
        } else {
            Coding::Mh
        };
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
        let mut fif = Vec::new();
        dcs.encode(&mut fif);
        let negotiated = Negotiated {
            rate,
            fine,
            coding,
            ecm_frame_size: None,
            recording_length,
            minimum_scan_line_ms: dcs_scan_line_ms(scan_line).unwrap_or(0),
            remote_ident: self.remote_ident.clone(),
        };
        let mut frames = Vec::with_capacity(2);
        frames.extend(self.tsi.clone());
        frames.push(frame_octets(true, Fcf::Dcs, &fif));
        self.emit(TransmitterOutput::SendFrames(frames));
        self.outputs.push_back(TransmitterOutput::Training(rate));
        if self.negotiated.as_ref() != Some(&negotiated) {
            self.negotiated = Some(negotiated.clone());
            self.outputs
                .push_back(TransmitterOutput::Event(TransmitterEvent::Negotiated(
                    negotiated,
                )));
        }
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

    fn send_post_message(&mut self, command: Fcf, tries: u8) {
        self.emit(TransmitterOutput::SendFrames(vec![frame_octets(
            true,
            command,
            &[],
        )]));
        self.state = State::AwaitPostResponse { command, tries };
        self.start_after_transmission(T4);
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
            Fcf::Pip | Fcf::Pin => {
                // Further pages need an operator, and there is none: "failing operator intervention
                // and if further documents are to follow, the facsimile procedure shall begin at the
                // beginning of phase B" (§5.3.6.1.7 items 4 and 5).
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
            _ => {}
        }
    }

    fn next_page(&mut self) {
        self.page += 1;
        self.page_tries = 0;
    }

    fn finish(&mut self) {
        self.send_frames_now(vec![frame_octets(true, Fcf::Dcn, &[])]);
        self.state = State::Done;
        self.deadline = None;
        // Nothing answers a DCN, and a session over runs no timer.
        self.after_transmission = None;
        self.outputs
            .push_back(TransmitterOutput::Event(TransmitterEvent::Completed {
                pages: self.confirmed,
            }));
    }

    fn fail(&mut self, reason: FailReason, send_dcn: bool) {
        if send_dcn {
            self.send_frames_now(vec![frame_octets(true, Fcf::Dcn, &[])]);
        }
        self.state = State::Done;
        self.deadline = None;
        // Nothing answers a DCN, and a session over runs no timer.
        self.after_transmission = None;
        self.outputs
            .push_back(TransmitterOutput::Event(TransmitterEvent::Failed {
                reason,
                pages: self.confirmed,
            }));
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
    }

    impl Harness {
        fn new(config: TransmitterConfig) -> Self {
            let mut harness = Self {
                transmitter: Transmitter::new(config).unwrap(),
                now: 0,
                line: Vec::new(),
                events: Vec::new(),
                instant_line: true,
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
}
