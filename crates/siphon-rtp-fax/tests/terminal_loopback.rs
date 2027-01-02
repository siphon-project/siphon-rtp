//! The sending and the receiving terminal of this crate against each other over UDPTL, on one
//! logical clock, with a network delay and chosen datagrams lost on the way: the document must
//! arrive as sent. Both sides are ours, so this is a round trip and not the oracle (the spandsp
//! fixture replays are); it checks that the two terminals agree on the wire, paced as they pace it,
//! which no fixture covers end to end.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::VecDeque;

use siphon_rtp_fax::t30::receiver::Millis;
use siphon_rtp_fax::t30::{FailReason, TransmitterEvent};
use siphon_rtp_fax::t30::{Fcf, PageQuality, ReceiverConfig, ReceiverEvent, TransmitterConfig};
use siphon_rtp_fax::terminal::{
    LinkConfig, PageData, ReceivingConfig, ReceivingTerminal, SendingConfig, SendingEvent,
    SendingTerminal,
};
use siphon_rtp_fax::{HdlcAssembler, HdlcEvent, IfpPacket, Syntax, UdptlPacket};

/// One-way network delay.
const DELAY: Millis = 40;

struct Network {
    /// Datagrams of the sender's to lose, by their index among all it sent (copies included).
    lose: fn(usize) -> bool,
    redundancy: usize,
    ecm: bool,
}

#[derive(Default)]
struct Outcome {
    /// Page data in the order the receiving terminal handed it over.
    received: Vec<u8>,
    /// Non-ECM pages that ended.
    pages_ended: usize,
    sender_events: Vec<SendingEvent>,
    receiver_events: Vec<ReceiverEvent>,
    /// The FCFs the receiver sent.
    responses: Vec<Fcf>,
    sender_done: bool,
    receiver_done: bool,
}

fn document() -> Vec<Vec<u8>> {
    // Two pages of different length, neither a whole number of frames or packets.
    vec![
        (0..70_001)
            .map(|index: u32| (index * 7 + 3) as u8)
            .collect(),
        (0..9_999)
            .map(|index: u32| (index * 13 + 1) as u8)
            .collect(),
    ]
}

fn run(network: &Network) -> Outcome {
    let link = LinkConfig {
        version: 2,
        redundancy: network.redundancy,
        max_datagram: 400,
    };
    let mut sender = SendingTerminal::new(SendingConfig {
        link,
        transmitter: TransmitterConfig {
            local_ident: "0001".into(),
            pages: 2,
            ecm: network.ecm,
            ..TransmitterConfig::default()
        },
    })
    .unwrap();
    let mut receiver = ReceivingTerminal::new(ReceivingConfig {
        link,
        receiver: ReceiverConfig {
            local_ident: "0002".into(),
            ecm: network.ecm,
            ..ReceiverConfig::default()
        },
    })
    .unwrap();
    let pages = document();
    let mut outcome = Outcome::default();
    let mut to_receiver: VecDeque<(Millis, Vec<u8>)> = VecDeque::new();
    let mut to_sender: VecDeque<(Millis, Vec<u8>)> = VecDeque::new();
    let mut sent_by_sender = 0;
    let mut assembler = HdlcAssembler::new();
    let mut out = Vec::new();
    let mut now: Millis = 0;
    sender.start(0);
    receiver.start(0);
    while now < 600_000 {
        let next = [
            sender.next_deadline(),
            receiver.next_deadline(),
            to_receiver.front().map(|(at, _)| *at),
            to_sender.front().map(|(at, _)| *at),
        ]
        .into_iter()
        .flatten()
        .min();
        let Some(next) = next else { break };
        now = now.max(next);
        if let Some((_, datagram)) = to_receiver.front().filter(|(at, _)| *at <= now).cloned() {
            to_receiver.pop_front();
            let mut ended = false;
            receiver
                .receive(&datagram, now, |data| match data {
                    PageData::Data(octets) => outcome.received.extend_from_slice(octets),
                    PageData::PageEnded => ended = true,
                })
                .unwrap();
            if ended {
                outcome.pages_ended += 1;
                receiver.page_complete(PageQuality::Good, now);
            }
        } else if let Some((_, datagram)) = to_sender.front().filter(|(at, _)| *at <= now).cloned()
        {
            to_sender.pop_front();
            sender.receive(&datagram, now).unwrap();
        } else {
            sender.tick(now);
            receiver.tick(now);
            out.clear();
            if sender.poll_transmit(now, &mut out).unwrap() {
                if !(network.lose)(sent_by_sender) {
                    to_receiver.push_back((now + DELAY, out.clone()));
                }
                sent_by_sender += 1;
            }
            out.clear();
            if receiver.poll_transmit(now, &mut out).unwrap() {
                let primary = UdptlPacket::decode(&out).unwrap().primary.to_vec();
                for field in IfpPacket::decode(&primary, Syntax::Syntax2002)
                    .unwrap()
                    .fields()
                {
                    if let Some(HdlcEvent::Frame { octets, .. }) = assembler.push(field) {
                        if let Ok(frame) = siphon_rtp_fax::t30::Frame::parse(octets) {
                            outcome.responses.push(frame.fcf);
                        }
                    }
                }
                to_sender.push_back((now + DELAY, out.clone()));
            }
        }
        while let Some(event) = sender.poll_event() {
            if let SendingEvent::PageWanted(page) = event {
                assert!(sender.supply_page(page, &pages[page as usize - 1], now));
            }
            outcome.sender_events.push(event);
        }
        while let Some(event) = receiver.poll_event() {
            outcome.receiver_events.push(event);
        }
        if sender.is_done() && receiver.is_done() {
            break;
        }
    }
    outcome.sender_done = sender.is_done();
    outcome.receiver_done = receiver.is_done();
    outcome
}

fn check_delivered(outcome: &Outcome) {
    assert_eq!(
        outcome.sender_events.last(),
        Some(&SendingEvent::Session(TransmitterEvent::Completed {
            pages: 2
        }))
    );
    assert_eq!(
        outcome.receiver_events.last(),
        Some(&ReceiverEvent::Completed { pages: 2 })
    );
    assert!(outcome.sender_done && outcome.receiver_done);
    assert_eq!(
        outcome.received,
        document().concat(),
        "the document arrived as sent"
    );
}

#[test]
fn a_document_goes_through_without_ecm() {
    let outcome = run(&Network {
        lose: |_| false,
        redundancy: 0,
        ecm: false,
    });
    check_delivered(&outcome);
    assert_eq!(outcome.pages_ended, 2);
}

#[test]
fn a_document_goes_through_with_ecm() {
    let outcome = run(&Network {
        lose: |_| false,
        redundancy: 0,
        ecm: true,
    });
    check_delivered(&outcome);
    assert!(!outcome.responses.contains(&Fcf::Ppr));
}

#[test]
fn redundancy_covers_lost_datagrams_without_a_ppr() {
    let outcome = run(&Network {
        lose: |index| index % 7 == 3,
        redundancy: 2,
        ecm: true,
    });
    check_delivered(&outcome);
    assert!(!outcome.responses.contains(&Fcf::Ppr));
}

#[test]
fn datagrams_lost_for_good_are_sent_again_after_a_ppr() {
    // Lose two datagrams in the middle of the first block, no redundancy.
    let outcome = run(&Network {
        lose: |index| index == 400 || index == 900,
        redundancy: 0,
        ecm: true,
    });
    check_delivered(&outcome);
    assert!(outcome.responses.contains(&Fcf::Ppr));
}

#[test]
fn a_sender_nobody_answers_fails_after_t1() {
    let mut sender = SendingTerminal::new(SendingConfig {
        link: LinkConfig {
            version: 2,
            redundancy: 0,
            max_datagram: 400,
        },
        transmitter: TransmitterConfig::default(),
    })
    .unwrap();
    sender.start(0);
    let mut out = Vec::new();
    while let Some(at) = sender.next_deadline() {
        sender.tick(at);
        out.clear();
        sender.poll_transmit(at, &mut out).unwrap();
    }
    let mut events = Vec::new();
    while let Some(event) = sender.poll_event() {
        events.push(event);
    }
    assert_eq!(
        events,
        [SendingEvent::Session(TransmitterEvent::Failed {
            reason: FailReason::T1Expired,
            pages: 0
        })]
    );
    assert!(sender.is_done());
}
