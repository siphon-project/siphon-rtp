//! The called terminal over T.38: a [`Receiver`] behind a [`T38Link`].
//!
//! Sans-I/O, like both halves. Datagrams go in through [`ReceivingTerminal::receive`], which hands
//! page data to a callback as it becomes final; datagrams come out of
//! [`ReceivingTerminal::poll_transmit`] when they are due; [`ReceivingTerminal::next_deadline`] says
//! when to call again. Session events wait in [`ReceivingTerminal::poll_event`].

use std::collections::VecDeque;

use crate::error::FaxCodecError;
use crate::t30::receiver::Millis;
use crate::t30::{
    Frame, ImageData, Negotiated, Output, PageQuality, Receiver, ReceiverConfig, ReceiverEvent,
    T30Error,
};
use crate::terminal::link::{LinkConfig, LinkInput, T38Link};
use crate::udptl::Reception;

/// How the terminal was set up: the negotiated T.38 session and what the receiver offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivingConfig {
    /// The T.38 session.
    pub link: LinkConfig,
    /// The receiver. Its `t38` flag should be set: DIS bit 3 tells the transmitter it is talking
    /// to a T.38 terminal.
    pub receiver: ReceiverConfig,
}

/// Page data, as it becomes final.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageData<'a> {
    /// The next octets of the current page, in order: non-ECM data as it arrives, or a whole ECM
    /// block once it is confirmed (its missing frames left out after EOR).
    Data(&'a [u8]),
    /// A non-ECM page ended. Its copy quality is the caller's call (the T.4 decoder's), given back
    /// with [`ReceivingTerminal::page_complete`]; the response to the transmitter waits for it.
    PageEnded,
}

/// The called terminal over T.38. See the module documentation.
#[derive(Debug)]
pub struct ReceivingTerminal {
    link: T38Link,
    receiver: Receiver,
    /// What the receiver asked for while the link was busy receiving.
    pending: VecDeque<Output>,
    events: VecDeque<ReceiverEvent>,
    /// Non-ECM page data is arriving.
    in_page: bool,
    /// Received frames T.30 does not define (bad address, control or FCF), ignored as T.30
    /// §5.4.1 says.
    invalid_frames: u64,
}

impl ReceivingTerminal {
    /// A terminal that has not answered yet.
    ///
    /// # Errors
    /// [`T30Error`] when the receiver configuration is invalid.
    pub fn new(config: ReceivingConfig) -> Result<Self, T30Error> {
        Ok(Self {
            link: T38Link::new(config.link),
            receiver: Receiver::new(config.receiver)?,
            pending: VecDeque::with_capacity(4),
            events: VecDeque::with_capacity(8),
            in_page: false,
            invalid_frames: 0,
        })
    }

    /// Answer: CED, then the identification (T.30 §4.1.1).
    pub fn start(&mut self, now: Millis) {
        self.receiver.start(now);
        self.schedule(now);
    }

    /// Take one datagram from the peer. Page data goes to `page` before this returns; events wait
    /// in [`Self::poll_event`].
    ///
    /// # Errors
    /// [`FaxCodecError`] when the datagram is not UDPTL; it is dropped and the session goes on.
    pub fn receive(
        &mut self,
        datagram: &[u8],
        now: Millis,
        mut page: impl FnMut(PageData<'_>),
    ) -> Result<Reception, FaxCodecError> {
        self.tick(now);
        let Self {
            link,
            receiver,
            pending,
            events,
            in_page,
            invalid_frames,
        } = self;
        let reception = link.receive(datagram, |input| {
            match input {
                LinkInput::Carrier => receiver.carrier(now),
                LinkInput::Frame(octets) => match Frame::parse(octets) {
                    Ok(frame) => receiver.frame(frame, now),
                    Err(_) => *invalid_frames += 1,
                },
                LinkInput::ImageData(data) => {
                    if receiver.image_data(data, now) == ImageData::Page {
                        *in_page = true;
                        page(PageData::Data(data));
                    }
                }
                LinkInput::ImageEnd => {
                    receiver.image_end(now);
                    if std::mem::take(in_page) {
                        page(PageData::PageEnded);
                    }
                }
            }
            // An ECM block's data is valid until the next frame goes in: hand it over now.
            while let Some(output) = receiver.poll() {
                match output {
                    Output::Event(event) => {
                        if matches!(event, ReceiverEvent::BlockReceived { .. }) {
                            page(PageData::Data(receiver.block_data()));
                        }
                        events.push_back(event);
                    }
                    other => pending.push_back(other),
                }
            }
        });
        self.flush(now);
        reception
    }

    /// The copy quality of the non-ECM page [`PageData::PageEnded`] reported.
    pub fn page_complete(&mut self, quality: PageQuality, now: Millis) {
        self.receiver.page_complete(quality, now);
        self.schedule(now);
    }

    /// End the session now: whatever has not gone out is dropped and DCN follows (unless nothing
    /// was sent yet), then [`ReceiverEvent::Failed`] with
    /// [`FailReason::Stopped`](crate::t30::FailReason::Stopped).
    pub fn stop(&mut self, now: Millis) {
        if self.receiver.is_done() {
            return;
        }
        self.link.abandon(now);
        self.receiver.stop(now);
        self.schedule(now);
    }

    /// What the latest accepted DCS selected, once one has arrived.
    #[must_use]
    pub fn negotiated(&self) -> Option<&Negotiated> {
        self.receiver.negotiated()
    }

    /// The time is `now`: run the receiver's timers that have expired.
    pub fn tick(&mut self, now: Millis) {
        while let Some(deadline) = self
            .receiver
            .next_deadline()
            .filter(|&deadline| deadline <= now)
        {
            self.receiver.tick(deadline);
            self.schedule(now);
        }
    }

    /// When to call [`Self::tick`] or [`Self::poll_transmit`] next, if anything is waiting.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Millis> {
        match (self.receiver.next_deadline(), self.link.next_deadline()) {
            (Some(receiver), Some(link)) => Some(receiver.min(link)),
            (receiver, link) => receiver.or(link),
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
        if sent.signal_ended.is_some() {
            // T2 and T4 run from the end of our signal, not from when it was queued.
            self.receiver.transmitted(now);
        }
        Ok(true)
    }

    /// The next session event.
    pub fn poll_event(&mut self) -> Option<ReceiverEvent> {
        self.events.pop_front()
    }

    /// Whether the session is over and everything has gone out.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.receiver.is_done() && self.link.idle()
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

    /// Move what the receiver asked for into the link.
    fn schedule(&mut self, now: Millis) {
        while let Some(output) = self.receiver.poll() {
            match output {
                Output::Event(event) => self.events.push_back(event),
                other => self.pending.push_back(other),
            }
        }
        self.flush(now);
    }

    fn flush(&mut self, now: Millis) {
        while let Some(output) = self.pending.pop_front() {
            match output {
                Output::Ced(duration) => self.link.send_ced(duration, now),
                Output::SendFrames(frames) => self.link.send_frames(&frames, now),
                Output::Event(event) => self.events.push_back(event),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ifp::{FieldType, IfpPacket, Indicator, MessageType, Syntax};
    use crate::udptl::UdptlPacket;

    fn terminal() -> ReceivingTerminal {
        ReceivingTerminal::new(ReceivingConfig {
            link: LinkConfig {
                version: 2,
                redundancy: 0,
                max_datagram: 400,
            },
            receiver: ReceiverConfig {
                local_ident: "0002".into(),
                ..ReceiverConfig::default()
            },
        })
        .unwrap()
    }

    /// Run the terminal alone up to `until`: every datagram it sends, with its time and IFP.
    fn run(terminal: &mut ReceivingTerminal, until: Millis) -> Vec<(Millis, Vec<u8>)> {
        let mut sent = Vec::new();
        let mut out = Vec::new();
        let mut now = 0;
        while let Some(deadline) = terminal.next_deadline() {
            now = deadline.max(now);
            if now > until {
                break;
            }
            terminal.tick(now);
            out.clear();
            if terminal.poll_transmit(now, &mut out).unwrap() {
                sent.push((now, UdptlPacket::decode(&out).unwrap().primary.to_vec()));
            }
        }
        sent
    }

    fn indicator(ifp: &[u8]) -> Option<Indicator> {
        match IfpPacket::decode(ifp, Syntax::Syntax2002).unwrap().message {
            MessageType::Indicator(indicator) => Some(indicator),
            MessageType::Data(_) => None,
        }
    }

    #[test]
    fn it_answers_with_ced_then_csi_and_dis_at_v21() {
        let mut terminal = terminal();
        terminal.start(0);
        let sent = run(&mut terminal, 6_000);
        let indicators: Vec<(Millis, Indicator)> = sent
            .iter()
            .filter_map(|(at, ifp)| indicator(ifp).map(|indicator| (*at, indicator)))
            .collect();
        // CED x3 after the answer silence, no-signal after the 3 s tone, then the V.21 preamble
        // 75 ms after the tone (T.30 §4.1.1).
        assert_eq!(indicators[..3], [(200, Indicator::Ced); 3]);
        assert_eq!(indicators[3..6], [(3_200, Indicator::NoSignal); 3]);
        assert_eq!(indicators[6..9], [(3_275, Indicator::V21Preamble); 3]);
        // The first HDLC octet a second later.
        let first_octet = sent
            .iter()
            .find(|(_, ifp)| indicator(ifp).is_none())
            .unwrap();
        assert_eq!(first_octet.0, 4_275);
    }

    #[test]
    fn dis_repeats_t4_after_it_ended_not_after_it_was_queued() {
        let mut terminal = terminal();
        terminal.start(0);
        let sent = run(&mut terminal, 20_000);
        let signal_ends: Vec<Millis> = sent
            .iter()
            .filter(|(_, ifp)| {
                IfpPacket::decode(ifp, Syntax::Syntax2002)
                    .unwrap()
                    .fields()
                    .any(|field| field.field_type == FieldType::HdlcFcsOkSignalEnd)
            })
            .map(|(at, _)| *at)
            .collect();
        let preambles: Vec<Millis> = sent
            .iter()
            .filter(|(_, ifp)| indicator(ifp) == Some(Indicator::V21Preamble))
            .map(|(at, _)| *at)
            .collect();
        // Each burst's preamble and signal end go out three times.
        let signal_end = signal_ends[0];
        assert!(
            signal_end > 4_275 + 800,
            "CSI and DIS take most of a second at 300 bit/s"
        );
        assert_eq!(
            preambles[3],
            signal_end + 3_000,
            "T4 runs from the end of the DIS"
        );
    }

    #[test]
    fn a_datagram_that_is_not_udptl_changes_nothing() {
        let mut terminal = terminal();
        terminal.start(0);
        let deadline = terminal.next_deadline();
        assert!(terminal
            .receive(&[0x00], 10, |_| panic!("no page data"))
            .is_err());
        assert_eq!(terminal.next_deadline(), deadline);
        assert!(terminal.poll_event().is_none());
    }

    #[test]
    fn silence_from_the_far_end_fails_the_session_after_t1() {
        let mut terminal = terminal();
        terminal.start(0);
        run(&mut terminal, 60_000);
        let mut events = Vec::new();
        while let Some(event) = terminal.poll_event() {
            events.push(event);
        }
        assert!(matches!(
            events.last(),
            Some(ReceiverEvent::Failed { pages: 0, .. })
        ));
        assert!(terminal.is_done());
    }

    #[test]
    fn stop_sends_dcn_and_ends_the_session() {
        let mut terminal = terminal();
        terminal.start(0);
        // Mid-DIS: the CSI and DIS are still going out at 300 bit/s.
        run(&mut terminal, 4_500);
        terminal.stop(4_500);
        let sent = run(&mut terminal, 60_000);
        assert_eq!(indicator(&sent[0].1), Some(Indicator::NoSignal));
        assert_eq!(sent[0].0, 4_500);
        let mut assembler = crate::HdlcAssembler::new();
        let mut fcfs = Vec::new();
        for (_, ifp) in &sent {
            let packet = IfpPacket::decode(ifp, Syntax::Syntax2002).unwrap();
            for field in packet.fields() {
                if let Some(crate::HdlcEvent::Frame { octets, .. }) = assembler.push(field) {
                    fcfs.push(Frame::parse(octets).unwrap().fcf);
                }
            }
        }
        assert_eq!(fcfs, [crate::t30::Fcf::Dcn]);
        assert!(terminal.is_done());
        let mut events = Vec::new();
        while let Some(event) = terminal.poll_event() {
            events.push(event);
        }
        assert_eq!(
            events.last(),
            Some(&ReceiverEvent::Failed {
                reason: crate::t30::FailReason::Stopped,
                pages: 0,
            })
        );
    }
}
