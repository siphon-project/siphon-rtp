//! The calling terminal over T.38 when it sends: a [`Transmitter`] behind a [`T38Link`].
//!
//! Sans-I/O, like both halves. Datagrams go in through [`SendingTerminal::receive`]; datagrams come
//! out of [`SendingTerminal::poll_transmit`] when they are due; [`SendingTerminal::next_deadline`]
//! says when to call again. Session events, and requests for page data, wait in
//! [`SendingTerminal::poll_event`].
//!
//! The pages are the caller's. How they must be coded is known only once the receiver's DIS has
//! been answered ([`TransmitterEvent::Negotiated`]: resolution and coding), so the terminal asks for
//! each page when the transmitter is about to send it ([`SendingEvent::PageWanted`]) and waits for
//! [`SendingTerminal::supply_page`]. The training check takes at least two seconds on the wire, so a
//! caller that starts coding at the negotiation has the first page ready before it is wanted.
//! The terminal keeps the page it was given until another is wanted: a page sent again after RTN,
//! and every ECM block of a page, comes from it. Nothing about the page data is checked here: it
//! goes out as given.

use std::collections::VecDeque;

use crate::error::FaxCodecError;
use crate::t30::receiver::Millis;
use crate::t30::session::Negotiated;
use crate::t30::{
    Frame, SignallingRate, T30Error, Transmitter, TransmitterConfig, TransmitterEvent,
    TransmitterOutput,
};
use crate::t4::EncoderConfig;
use crate::terminal::link::{LinkConfig, LinkInput, Signal, T38Link, MODULATION_GAP};
use crate::tiff::PAGE_WIDTH;
use crate::udptl::Reception;

/// How the terminal was set up: the negotiated T.38 session and what the transmitter sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendingConfig {
    /// The T.38 session.
    pub link: LinkConfig,
    /// The transmitter. Its `t38` flag should be set: DCS bit 3 tells the receiver it is talking to
    /// a T.38 terminal.
    pub transmitter: TransmitterConfig,
}

/// What the caller is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendingEvent {
    /// Hand over this page (from 1) with [`SendingTerminal::supply_page`], coded as the last
    /// [`TransmitterEvent::Negotiated`] says. The transmitter waits for it.
    PageWanted(u32),
    /// The T.30 session moved on.
    Session(TransmitterEvent),
}

/// What the transmitter asked for that needs a page's data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PageUse {
    /// Send the page without ECM.
    Page { rate: SignallingRate },
    /// Load an ECM block of it.
    Block { block: u8 },
}

/// The calling terminal over T.38. See the module documentation.
#[derive(Debug)]
pub struct SendingTerminal {
    link: T38Link,
    transmitter: Transmitter,
    events: VecDeque<SendingEvent>,
    /// The page the caller handed over, and which one it is.
    page: Vec<u8>,
    page_number: Option<u32>,
    /// Where the next ECM block of the page starts.
    offset: usize,
    /// The transmitter's request that waits for a page the caller has not handed over yet.
    waiting: Option<(u32, PageUse)>,
    /// How pages are coded since the last negotiation: a page coded otherwise is not sent. Keyed on
    /// the whole encoder configuration, not the coding alone: without ECM the minimum scan line
    /// time and the rate set each line's fill (T.4 §4.1.3), so a new DCS that changes either needs
    /// the page coded again.
    coding: Option<EncoderConfig>,
    /// The other terminal's last V.21 signal: our high-speed signal starts 75 ms after it at the
    /// earliest (T.30 §5.3.2.3).
    heard_at: Option<Millis>,
    /// Received HDLC frames with a good FCS that T.30 does not define (T.30 §5.4.1: ignored).
    invalid_frames: u64,
}

impl SendingTerminal {
    /// A terminal that has not called yet.
    ///
    /// # Errors
    /// [`T30Error`] when the transmitter configuration is invalid.
    pub fn new(config: SendingConfig) -> Result<Self, T30Error> {
        Ok(Self {
            link: T38Link::new(config.link),
            transmitter: Transmitter::new(config.transmitter)?,
            events: VecDeque::with_capacity(8),
            page: Vec::new(),
            page_number: None,
            offset: 0,
            waiting: None,
            coding: None,
            heard_at: None,
            invalid_frames: 0,
        })
    }

    /// The call is up: CNG, then wait for the receiver's DIS (T.30 §4.2, §5.2).
    pub fn start(&mut self, now: Millis) {
        self.transmitter.start(now);
        self.schedule(now);
    }

    /// End the session now: whatever has not gone out is dropped, a high-speed signal in progress
    /// ends with `no-signal`, and DCN follows (unless nothing was sent yet), then
    /// [`TransmitterEvent::Failed`] with [`FailReason::Stopped`](crate::t30::FailReason::Stopped).
    pub fn stop(&mut self, now: Millis) {
        if self.transmitter.is_done() {
            return;
        }
        self.link.abandon(now);
        self.transmitter.stop(now);
        self.schedule(now);
    }

    /// What the latest DCS (or CTC) selected, once one has gone out.
    #[must_use]
    pub fn negotiated(&self) -> Option<&Negotiated> {
        self.transmitter.negotiated()
    }

    /// Take one datagram from the peer. Events wait in [`Self::poll_event`].
    ///
    /// # Errors
    /// [`FaxCodecError`] when the datagram is not UDPTL; it is dropped and the session goes on.
    pub fn receive(&mut self, datagram: &[u8], now: Millis) -> Result<Reception, FaxCodecError> {
        self.tick(now);
        let Self {
            link,
            transmitter,
            heard_at,
            invalid_frames,
            ..
        } = self;
        let reception = link.receive(datagram, |input| match input {
            LinkInput::Carrier => {
                *heard_at = Some(now);
                transmitter.carrier(now);
            }
            LinkInput::Frame(octets) => {
                *heard_at = Some(now);
                match Frame::parse(octets) {
                    Ok(frame) => transmitter.frame(frame, now),
                    Err(_) => *invalid_frames += 1,
                }
            }
            // A receiver sends no image data; a peer that does is not one this terminal can use.
            LinkInput::ImageData(_) | LinkInput::ImageEnd => {}
        });
        self.schedule(now);
        reception
    }

    /// The page [`SendingEvent::PageWanted`] asked for: its T.4/T.6 data as coded for the last
    /// negotiation. Without ECM that is the data as it goes on the line (fill and RTC included);
    /// with ECM the coded page, which the transmitter cuts into blocks. Returns whether it was
    /// taken: a page that is not the one wanted is not, since the page being sent may still be
    /// needed (an ECM page block by block, a page sent again after RTN).
    pub fn supply_page(&mut self, page: u32, data: &[u8], now: Millis) -> bool {
        let Some((wanted, page_use)) = self.waiting.filter(|(wanted, _)| *wanted == page) else {
            return false;
        };
        self.waiting = None;
        self.page.clear();
        self.page.extend_from_slice(data);
        self.page_number = Some(wanted);
        self.offset = 0;
        self.use_page(page_use, now);
        self.schedule(now);
        true
    }

    /// The time is `now`: run the transmitter's timers that have expired.
    pub fn tick(&mut self, now: Millis) {
        while let Some(deadline) = self
            .transmitter
            .next_deadline()
            .filter(|&deadline| deadline <= now)
        {
            self.transmitter.tick(deadline);
            self.schedule(now);
        }
    }

    /// When to call [`Self::tick`] or [`Self::poll_transmit`] next, if anything is waiting.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Millis> {
        match (self.transmitter.next_deadline(), self.link.next_deadline()) {
            (Some(transmitter), Some(link)) => Some(transmitter.min(link)),
            (transmitter, link) => transmitter.or(link),
        }
    }

    /// Append the next datagram due at `now` to `out`. Returns whether one was written.
    ///
    /// # Errors
    /// [`FaxCodecError`] when a packet does not fit the peer's `T38FaxMaxDatagram`; it is dropped
    /// and the rest goes on.
    pub fn poll_transmit(&mut self, now: Millis, out: &mut Vec<u8>) -> Result<bool, FaxCodecError> {
        let Some(sent) = self.link.poll_transmit(now, out)? else {
            return Ok(false);
        };
        match sent.signal_ended {
            Some(Signal::Page) => self.transmitter.page_sent(now),
            Some(Signal::Block) => self.transmitter.block_sent(now),
            // T4 runs from the end of the command: DCS has ended only once its training check has
            // (T.30 Figure 5-2), so the timer waits until nothing more of ours is queued.
            Some(Signal::Frames | Signal::TrainingCheck) => {
                if self.link.signals_queued() == 0 {
                    self.transmitter.transmitted(now);
                }
            }
            None => return Ok(true),
        }
        self.schedule(now);
        Ok(true)
    }

    /// The next event.
    pub fn poll_event(&mut self) -> Option<SendingEvent> {
        self.events.pop_front()
    }

    /// Whether the session is over and everything has gone out.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.transmitter.is_done() && self.link.idle()
    }

    /// Received IFP packets that did not decode.
    #[must_use]
    pub fn malformed_packets(&self) -> u64 {
        self.link.malformed()
    }

    /// Received HDLC frames with a good FCS that T.30 does not define.
    #[must_use]
    pub fn invalid_frames(&self) -> u64 {
        self.invalid_frames
    }

    /// When a high-speed signal may start: now, but not within 75 ms of the other terminal's last
    /// V.21 signal (T.30 §5.3.2.3).
    fn high_speed_start(&self, now: Millis) -> Millis {
        self.heard_at
            .map_or(now, |heard| now.max(heard + MODULATION_GAP))
    }

    /// Move what the transmitter asked for into the link.
    fn schedule(&mut self, now: Millis) {
        while let Some(output) = self.transmitter.poll() {
            match output {
                TransmitterOutput::Cng => self.link.send_cng(now),
                TransmitterOutput::SendFrames(frames) => self.link.send_frames(&frames, now),
                TransmitterOutput::Training(rate) => {
                    let start = self.high_speed_start(now);
                    self.link.send_training_check(rate, start);
                }
                TransmitterOutput::Page { page, rate } => {
                    self.want(page, PageUse::Page { rate }, now)
                }
                TransmitterOutput::LoadBlock { page, block } => {
                    self.want(page, PageUse::Block { block }, now);
                }
                TransmitterOutput::Block {
                    rate,
                    long_training,
                    ..
                } => {
                    let start = self.high_speed_start(now);
                    self.link.send_block(
                        rate,
                        long_training,
                        self.transmitter.block_frames(),
                        start,
                    );
                }
                TransmitterOutput::Event(event) => self.session_event(event, now),
            }
        }
    }

    fn session_event(&mut self, event: TransmitterEvent, now: Millis) {
        match &event {
            TransmitterEvent::Negotiated(negotiated) => self.renegotiated(negotiated),
            // The session is over: a tone still on goes off (T1 ran out while calling).
            TransmitterEvent::Completed { .. } | TransmitterEvent::Failed { .. } => {
                self.waiting = None;
                self.link.stop_tone(now);
            }
            TransmitterEvent::TrainingFailed(_) | TransmitterEvent::PageResponse { .. } => {}
        }
        self.events.push_back(SendingEvent::Session(event));
    }

    /// A page coded for an earlier negotiation is no use after one that changed how it is coded.
    fn renegotiated(&mut self, negotiated: &Negotiated) {
        let coding = Some(EncoderConfig::for_negotiation(negotiated, PAGE_WIDTH));
        if self.coding != coding {
            self.coding = coding;
            self.page_number = None;
        }
    }

    /// The transmitter needs `page`: use it if the caller handed it over, ask for it otherwise.
    fn want(&mut self, page: u32, page_use: PageUse, now: Millis) {
        if self.page_number == Some(page) {
            self.use_page(page_use, now);
        } else {
            self.waiting = Some((page, page_use));
            self.events.push_back(SendingEvent::PageWanted(page));
        }
    }

    fn use_page(&mut self, page_use: PageUse, now: Millis) {
        match page_use {
            PageUse::Page { rate } => {
                let start = self.high_speed_start(now);
                self.link.send_page(rate, &self.page, start);
            }
            PageUse::Block { block } => {
                if block == 0 {
                    self.offset = 0;
                }
                let rest = self.page.get(self.offset..).unwrap_or_default();
                self.offset += self.transmitter.load_block(rest, now);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ifp::{DataRate, FieldType, IfpPacket, Indicator, MessageType, Syntax};
    use crate::t30::capabilities::{bits, CapabilitiesBuilder, ModemCapability};
    use crate::t30::session::{frame_octets_with_x, FailReason, T1, T4};
    use crate::t30::{Coding, FcdFrame, Fcf};
    use crate::udptl::UdptlPacket;
    use crate::{HdlcAssembler, HdlcEvent};

    const LINK: LinkConfig = LinkConfig {
        version: 2,
        redundancy: 0,
        max_datagram: 400,
    };

    /// What one of our packets carried.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Carried {
        Indicator(Indicator),
        Field(DataRate, FieldType, Vec<u8>),
    }

    /// The terminal under test, the receiver's T.38 side as a bare link, and a logical clock.
    struct Call {
        terminal: SendingTerminal,
        peer: T38Link,
        now: Millis,
        /// Our packets, one per sequence number, with their send time.
        sent: Vec<(Millis, Carried)>,
        events: Vec<SendingEvent>,
    }

    fn dis_fif(ecm: bool) -> Vec<u8> {
        dis_fif_with(ecm, ecm)
    }

    fn dis_fif_with(ecm: bool, t6: bool) -> Vec<u8> {
        dis_fif_scan(ecm, t6, 0b111)
    }

    /// A DIS with DIS bits 21 to 23, the minimum scan line time, as `scan` (T.30 Table 2: `111` is
    /// 0 ms, `001` 40 ms).
    fn dis_fif_scan(ecm: bool, t6: bool, scan: u8) -> Vec<u8> {
        let mut dis = CapabilitiesBuilder::new();
        dis.modem_capability(ModemCapability::V27terV29AndV17);
        let _ = dis.set(bits::RECEIVER, true);
        let _ = dis.set(bits::FINE, true);
        let _ = dis.set(bits::TWO_DIMENSIONAL, true);
        let _ = dis.set_field(bits::RECORDING_LENGTH, 2, 0b01);
        let _ = dis.set_field(bits::MINIMUM_SCAN_LINE_TIME, 3, scan);
        let _ = dis.set(bits::ECM, ecm);
        let _ = dis.set(bits::T6, t6);
        let mut fif = Vec::new();
        dis.encode(&mut fif);
        fif
    }

    impl Call {
        fn new(ecm: bool) -> Self {
            let terminal = SendingTerminal::new(SendingConfig {
                link: LINK,
                transmitter: TransmitterConfig {
                    local_ident: "0001".into(),
                    ecm,
                    ..TransmitterConfig::default()
                },
            })
            .unwrap();
            Self {
                terminal,
                peer: T38Link::new(LINK),
                now: 0,
                sent: Vec::new(),
                events: Vec::new(),
            }
        }

        /// Run both sides up to `until`.
        fn run(&mut self, until: Millis) {
            let mut out = Vec::new();
            let mut last = None;
            loop {
                let next = match (self.terminal.next_deadline(), self.peer.next_deadline()) {
                    (Some(ours), Some(theirs)) => ours.min(theirs),
                    (ours, theirs) => match ours.or(theirs) {
                        Some(next) => next,
                        None => break,
                    },
                };
                if next > until {
                    break;
                }
                self.now = next.max(self.now);
                out.clear();
                if self.peer.next_deadline().is_some_and(|at| at <= self.now)
                    && self
                        .peer
                        .poll_transmit(self.now, &mut out)
                        .unwrap()
                        .is_some()
                {
                    self.terminal.receive(&out, self.now).unwrap();
                } else {
                    self.terminal.tick(self.now);
                    if self.terminal.poll_transmit(self.now, &mut out).unwrap() {
                        let packet = UdptlPacket::decode(&out).unwrap();
                        if last != Some(packet.sequence) {
                            self.sent.push((self.now, carried(packet.primary)));
                        }
                        last = Some(packet.sequence);
                    }
                }
                while let Some(event) = self.terminal.poll_event() {
                    self.events.push(event);
                }
            }
            self.now = until.max(self.now);
        }

        /// The receiver sends these frames now.
        fn answer(&mut self, frames: &[(Fcf, &[u8])]) {
            let frames: Vec<Vec<u8>> = frames
                .iter()
                .enumerate()
                .map(|(index, (fcf, fif))| {
                    frame_octets_with_x(index + 1 == frames.len(), *fcf, false, fif)
                })
                .collect();
            self.peer.send_frames(&frames, self.now);
        }

        /// When we sent `indicator`.
        fn indicators(&self, indicator: Indicator) -> Vec<Millis> {
            self.sent
                .iter()
                .filter(|(_, content)| *content == Carried::Indicator(indicator))
                .map(|(at, _)| *at)
                .collect()
        }

        /// The HDLC frames we sent, V.21 and high-speed alike.
        fn frames(&self) -> Vec<Vec<u8>> {
            let mut assembler = HdlcAssembler::new();
            let mut frames = Vec::new();
            for (_, content) in &self.sent {
                if let Carried::Field(_, field_type, data) = content {
                    let field = crate::ifp::DataField {
                        field_type: *field_type,
                        data: (!data.is_empty()).then_some(data.as_slice()),
                    };
                    if let Some(HdlcEvent::Frame { octets, .. }) = assembler.push(field) {
                        frames.push(octets.to_vec());
                    }
                }
            }
            frames
        }

        fn fcfs(&self) -> Vec<Fcf> {
            self.frames()
                .iter()
                .map(|octets| Frame::parse(octets).unwrap().fcf)
                .collect()
        }

        fn non_ecm_data(&self) -> Vec<u8> {
            self.sent
                .iter()
                .filter_map(|(_, content)| match content {
                    Carried::Field(DataRate::V17At14400, FieldType::T4NonEcmData, data)
                    | Carried::Field(DataRate::V17At14400, FieldType::T4NonEcmSignalEnd, data) => {
                        Some(data.clone())
                    }
                    _ => None,
                })
                .flatten()
                .collect()
        }
    }

    fn carried(ifp: &[u8]) -> Carried {
        let packet = IfpPacket::decode(ifp, Syntax::Syntax2002).unwrap();
        match packet.message {
            MessageType::Indicator(indicator) => Carried::Indicator(indicator),
            MessageType::Data(rate) => {
                let field = packet.fields().next().unwrap();
                Carried::Field(
                    rate,
                    field.field_type,
                    field.data.map_or_else(Vec::new, <[u8]>::to_vec),
                )
            }
        }
    }

    /// Call, and answer with CSI and DIS at 3 s: the terminal is training when this returns.
    fn called(ecm: bool) -> Call {
        let mut call = Call::new(ecm);
        call.terminal.start(0);
        call.run(3_000);
        call.answer(&[(Fcf::Csi, &[0x20; 20]), (Fcf::Dis, &dis_fif(ecm))]);
        call
    }

    /// The end of the training check: its `no-signal`.
    fn training_check_end(call: &Call) -> Millis {
        let training = call.indicators(Indicator::V17LongTraining14400)[0];
        *call
            .indicators(Indicator::NoSignal)
            .iter()
            .find(|&&at| at > training)
            .unwrap()
    }

    #[test]
    fn it_calls_with_cng_and_answers_dis_with_dcs_and_a_training_check_after_the_gaps() {
        let mut call = called(false);
        call.run(20_000);
        assert_eq!(call.sent[0], (0, Carried::Indicator(Indicator::Cng)));
        // CNG stops when the DIS has arrived; DCS follows 75 ms later (T.30 §5.3 note 3).
        let no_signals = call.indicators(Indicator::NoSignal);
        let preamble = call.indicators(Indicator::V21Preamble)[0];
        assert_eq!(preamble, no_signals[0] + 75);
        assert_eq!(call.fcfs()[..2], [Fcf::Tsi, Fcf::Dcs]);
        // And the long training 75 ms after the DCS went quiet.
        let training = call.indicators(Indicator::V17LongTraining14400)[0];
        assert_eq!(training, no_signals[1] + 75);
        assert!(matches!(
            call.events[0],
            SendingEvent::Session(TransmitterEvent::Negotiated(_))
        ));
    }

    #[test]
    fn t4_runs_from_the_end_of_the_training_check_not_of_the_dcs() {
        let mut call = called(false);
        call.run(30_000);
        let end = training_check_end(&call);
        let preambles = call.indicators(Indicator::V21Preamble);
        // No CFR: DCS again T4 after the training check ended, not T4 after DCS ended.
        assert_eq!(preambles[1], end + T4);
    }

    #[test]
    fn a_page_is_asked_for_after_cfr_and_sent_75_ms_after_it() {
        let mut call = called(false);
        call.run(12_000);
        let end = training_check_end(&call);
        assert!(end < 12_000);
        call.answer(&[(Fcf::Cfr, &[])]);
        call.run(15_000);
        assert_eq!(call.events.last(), Some(&SendingEvent::PageWanted(1)));
        assert!(call.indicators(Indicator::V17ShortTraining14400).is_empty());
        assert!(
            !call.terminal.supply_page(2, &[0; 10], call.now),
            "not wanted"
        );
        let page: Vec<u8> = (0..=255)
            .cycle()
            .take(1_000)
            .map(|octet: u32| octet as u8)
            .collect();
        let supplied = call.now;
        assert!(call.terminal.supply_page(1, &page, supplied));
        assert!(!call.terminal.supply_page(1, &page, supplied), "once");
        call.run(20_000);
        // The CFR ended long before: the short training goes now (T.30 §5.3 note 5).
        assert_eq!(
            call.indicators(Indicator::V17ShortTraining14400),
            [supplied]
        );
        assert_eq!(
            call.non_ecm_data()[2_700..],
            page[..],
            "after the 2700 TCF zeros"
        );
        // EOP 75 ms after the page went quiet (T.30 §5.3.2.2).
        let page_off = *call
            .indicators(Indicator::NoSignal)
            .iter()
            .find(|&&at| at > supplied)
            .unwrap();
        let eop = call
            .indicators(Indicator::V21Preamble)
            .into_iter()
            .find(|&at| at > supplied);
        assert_eq!(eop, Some(page_off + 75));
        assert_eq!(call.fcfs().last(), Some(&Fcf::Eop));
        call.answer(&[(Fcf::Mcf, &[])]);
        call.run(30_000);
        assert_eq!(call.fcfs().last(), Some(&Fcf::Dcn));
        assert_eq!(
            call.events.last(),
            Some(&SendingEvent::Session(TransmitterEvent::Completed {
                pages: 1
            }))
        );
        assert!(call.terminal.is_done());
    }

    #[test]
    fn high_speed_waits_75_ms_after_the_receivers_v21_signal() {
        let mut call = called(false);
        call.run(12_000);
        call.answer(&[(Fcf::Cfr, &[])]);
        // Run to the moment the CFR's last packet arrived, and hand over the page right then.
        let mut cfr_end = None;
        while cfr_end.is_none() {
            let before = call.events.len();
            let next = call
                .terminal
                .next_deadline()
                .unwrap()
                .min(call.peer.next_deadline().unwrap());
            call.run(next);
            if call.events[before..].contains(&SendingEvent::PageWanted(1)) {
                cfr_end = Some(call.now);
            }
        }
        let cfr_end = cfr_end.unwrap();
        assert!(call.terminal.supply_page(1, &[0x11; 54], cfr_end));
        call.run(20_000);
        assert_eq!(
            call.indicators(Indicator::V17ShortTraining14400),
            [cfr_end + 75]
        );
    }

    #[test]
    fn an_ecm_page_goes_out_block_by_block_from_the_page_it_was_given() {
        let mut call = called(true);
        call.run(12_000);
        call.answer(&[(Fcf::Cfr, &[])]);
        call.run(15_000);
        assert_eq!(call.events.last(), Some(&SendingEvent::PageWanted(1)));
        // 300 octets: one 256-octet frame and one of 44, then three RCP.
        let page: Vec<u8> = (0..300).map(|octet: u32| octet as u8).collect();
        assert!(call.terminal.supply_page(1, &page, call.now));
        call.run(25_000);
        let frames = call.frames();
        let fcd: Vec<u8> = frames
            .iter()
            .filter_map(|octets| {
                let frame = Frame::parse(octets).unwrap();
                (frame.fcf == Fcf::Fcd).then(|| FcdFrame::parse(frame.fif).unwrap().data.to_vec())
            })
            .flatten()
            .collect();
        assert_eq!(fcd, page);
        let fcfs = call.fcfs();
        assert_eq!(fcfs.iter().filter(|&&fcf| fcf == Fcf::Rcp).count(), 3);
        assert_eq!(fcfs.last(), Some(&Fcf::Pps));
        assert!(call.sent.iter().any(|(_, content)| matches!(
            content,
            Carried::Field(DataRate::V17At14400, FieldType::HdlcData, _)
        )));
        call.answer(&[(Fcf::Mcf, &[])]);
        call.run(35_000);
        assert_eq!(call.fcfs().last(), Some(&Fcf::Dcn));
        assert_eq!(
            call.events.last(),
            Some(&SendingEvent::Session(TransmitterEvent::Completed {
                pages: 1
            }))
        );
        assert!(call.terminal.is_done());
    }

    /// An ECM call with one single-block page of 300 octets sent and answered with PIN, and the
    /// receiver's phase B again with `dis`: the transmitter has sent DCS and trained when this
    /// returns.
    fn pinned_and_called_again(dis: &[u8]) -> (Call, Vec<u8>) {
        let mut call = called(true);
        call.run(12_000);
        call.answer(&[(Fcf::Cfr, &[])]);
        call.run(15_000);
        let page: Vec<u8> = (0..300).map(|octet: u32| (octet * 3) as u8).collect();
        assert!(call.terminal.supply_page(1, &page, call.now));
        call.run(25_000);
        assert_eq!(call.fcfs().last(), Some(&Fcf::Pps));
        call.answer(&[(Fcf::Pin, &[])]);
        call.run(28_000);
        call.answer(&[(Fcf::Csi, &[0x20; 20]), (Fcf::Dis, dis)]);
        call.run(36_000);
        call.answer(&[(Fcf::Cfr, &[])]);
        call.run(39_000);
        (call, page)
    }

    fn fcd_data(call: &Call) -> Vec<u8> {
        call.frames()
            .iter()
            .filter_map(|octets| {
                let frame = Frame::parse(octets).unwrap();
                (frame.fcf == Fcf::Fcd).then(|| FcdFrame::parse(frame.fif).unwrap().data.to_vec())
            })
            .flatten()
            .collect()
    }

    #[test]
    fn an_ecm_page_sent_again_after_pin_starts_from_its_first_block() {
        let (mut call, page) = pinned_and_called_again(&dis_fif(true));
        let wanted = call
            .events
            .iter()
            .filter(|event| **event == SendingEvent::PageWanted(1))
            .count();
        assert_eq!(
            wanted, 1,
            "the page it holds goes again, not asked for again"
        );
        call.run(50_000);
        assert_eq!(
            fcd_data(&call),
            [page.clone(), page].concat(),
            "the whole page twice"
        );
        call.answer(&[(Fcf::Mcf, &[])]);
        call.run(60_000);
        assert_eq!(
            call.events.last(),
            Some(&SendingEvent::Session(TransmitterEvent::Completed {
                pages: 1
            }))
        );
    }

    /// Times PageWanted(1) was asked, after a non-ECM page answered PIN and a new DIS `dis`.
    fn non_ecm_page_wanted_after_pin(dis: &[u8]) -> usize {
        let mut call = called(false);
        call.run(12_000);
        call.answer(&[(Fcf::Cfr, &[])]);
        call.run(15_000);
        let page: Vec<u8> = (0..300).map(|octet: u32| (octet * 3) as u8).collect();
        assert!(call.terminal.supply_page(1, &page, call.now));
        call.run(25_000);
        assert_eq!(call.fcfs().last(), Some(&Fcf::Eop));
        call.answer(&[(Fcf::Pin, &[])]);
        call.run(28_000);
        call.answer(&[(Fcf::Csi, &[0x20; 20]), (Fcf::Dis, dis)]);
        call.run(36_000);
        call.answer(&[(Fcf::Cfr, &[])]);
        call.run(39_000);
        call.events
            .iter()
            .filter(|event| **event == SendingEvent::PageWanted(1))
            .count()
    }

    #[test]
    fn a_new_dis_that_changes_only_the_scan_line_time_asks_for_a_page_without_ecm_again() {
        // Same coding and resolution, but 40 ms lines now: the page held carries the fill of 0 ms
        // lines (T.4 §4.1.3), so it is coded again.
        assert_eq!(
            non_ecm_page_wanted_after_pin(&dis_fif_scan(false, false, 0b001)),
            2
        );
        // The same DIS again: the page held is still right, and goes again as it is.
        assert_eq!(non_ecm_page_wanted_after_pin(&dis_fif(false)), 1);
    }

    #[test]
    fn under_ecm_the_scan_line_time_does_not_change_the_page() {
        // ECM lines carry no fill (T.4 §A.3.6.2), so the page held goes again.
        let (call, _) = pinned_and_called_again(&dis_fif_scan(true, true, 0b001));
        let wanted = call
            .events
            .iter()
            .filter(|event| **event == SendingEvent::PageWanted(1))
            .count();
        assert_eq!(wanted, 1);
    }

    #[test]
    fn a_new_dis_that_changes_the_coding_asks_for_the_page_again() {
        // The receiver no longer has T.6: the page coded MMR is no use, MR is wanted now.
        let (call, _) = pinned_and_called_again(&dis_fif_with(true, false));
        let negotiated: Vec<Coding> = call
            .events
            .iter()
            .filter_map(|event| match event {
                SendingEvent::Session(TransmitterEvent::Negotiated(negotiated)) => {
                    Some(negotiated.coding)
                }
                _ => None,
            })
            .collect();
        assert_eq!(negotiated, [Coding::Mmr, Coding::Mr]);
        assert_eq!(call.events.last(), Some(&SendingEvent::PageWanted(1)));
        let wanted = call
            .events
            .iter()
            .filter(|event| **event == SendingEvent::PageWanted(1))
            .count();
        assert_eq!(wanted, 2);
    }

    #[test]
    fn no_dis_within_t1_stops_cng_and_fails() {
        let mut call = Call::new(false);
        call.terminal.start(0);
        call.run(60_000);
        assert_eq!(
            call.sent,
            [
                (0, Carried::Indicator(Indicator::Cng)),
                (T1, Carried::Indicator(Indicator::NoSignal)),
            ]
        );
        assert_eq!(
            call.events,
            [SendingEvent::Session(TransmitterEvent::Failed {
                reason: FailReason::T1Expired,
                pages: 0
            })]
        );
        assert!(call.terminal.is_done());
    }

    #[test]
    fn a_datagram_that_is_not_udptl_changes_nothing() {
        let mut call = Call::new(false);
        call.terminal.start(0);
        let deadline = call.terminal.next_deadline();
        assert!(call.terminal.receive(&[0x00], 10).is_err());
        assert_eq!(call.terminal.next_deadline(), deadline);
        assert!(call.terminal.poll_event().is_none());
        assert_eq!(call.terminal.malformed_packets(), 0);
        assert_eq!(call.terminal.invalid_frames(), 0);
    }

    #[test]
    fn stop_mid_page_ends_the_page_at_once_and_sends_dcn() {
        let mut call = called(false);
        call.run(12_000);
        call.answer(&[(Fcf::Cfr, &[])]);
        call.run(15_000);
        assert_eq!(call.events.last(), Some(&SendingEvent::PageWanted(1)));
        // 100 000 octets take 55 s at 14 400 bit/s.
        assert!(call.terminal.supply_page(1, &[0x55; 100_000], call.now));
        call.run(call.now + 2_000);
        let stopped = call.now;
        let page_sent = call.non_ecm_data().len();
        assert!(page_sent > 0 && page_sent < 100_000);
        call.terminal.stop(stopped);
        call.run(stopped + 10_000);
        assert_eq!(
            call.non_ecm_data().len(),
            page_sent,
            "the rest of the page is dropped"
        );
        assert!(call.indicators(Indicator::NoSignal).contains(&stopped));
        assert_eq!(call.fcfs().last(), Some(&Fcf::Dcn));
        assert_eq!(
            call.events.last(),
            Some(&SendingEvent::Session(TransmitterEvent::Failed {
                reason: FailReason::Stopped,
                pages: 0,
            }))
        );
        assert!(call.terminal.is_done());
        let sent = call.sent.len();
        call.terminal.stop(call.now);
        call.run(call.now + 10_000);
        assert_eq!(call.sent.len(), sent, "a second stop sends nothing");
    }

    #[test]
    fn the_negotiation_is_readable_once_the_dcs_went_out() {
        let mut call = called(false);
        assert_eq!(call.terminal.negotiated(), None);
        call.run(12_000);
        assert_eq!(
            call.terminal.negotiated().map(|negotiated| negotiated.rate),
            Some(crate::t30::SignallingRate::V17At14400)
        );
    }
}
