//! The receiver against spandsp's T.38 sender: the sender's half of each non-ECM fixture session is
//! replayed into [`Receiver`] at the times it was logged, and the receiver must answer as spandsp's
//! own receiver did in that session (CSI and DIS, CFR, MCF per page) and end with the document.
//!
//! The replay is open loop: the sender's packets do not depend on our answers. That holds for these
//! sessions because each of our answers is the one the sender got from spandsp, which is what this
//! test checks, frame by frame.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;

use siphon_rtp_fax::t30::{
    Fcf, Frame, ImageData, Output, PageQuality, Receiver, ReceiverConfig, ReceiverEvent,
};
use siphon_rtp_fax::{
    FieldType, HdlcAssembler, HdlcEvent, IfpPacket, Indicator, MessageType, Syntax,
};

struct Packet {
    millis: u64,
    side: char,
    ifp: Vec<u8>,
}

fn read_log(case: &str) -> Vec<Packet> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/t38")
        .join(case)
        .join("ifp.log");
    let mut packets: Vec<Packet> = Vec::new();
    let mut last: Option<(char, u16)> = None;
    for line in fs::read_to_string(path).unwrap().lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let side = fields[1].chars().next().unwrap();
        let sequence: u16 = fields[2].parse().unwrap();
        // Repeats share their packet's sequence number; UDPTL delivers one copy.
        if last == Some((side, sequence)) {
            continue;
        }
        last = Some((side, sequence));
        let hex = fields[3];
        packets.push(Packet {
            // 8 kHz sample clock to milliseconds.
            millis: fields[0].parse::<u64>().unwrap() / 8,
            side,
            ifp: (0..hex.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
                .collect(),
        });
    }
    packets
}

#[derive(Default)]
struct Outcome {
    bursts: Vec<Vec<Vec<u8>>>,
    events: Vec<ReceiverEvent>,
    page_octets: Vec<usize>,
}

fn drain(receiver: &mut Receiver, outcome: &mut Outcome) {
    while let Some(output) = receiver.poll() {
        match output {
            Output::SendFrames(frames) => outcome.bursts.push(frames),
            Output::Event(event) => outcome.events.push(event),
            Output::Ced(_) => {}
        }
    }
}

fn advance(receiver: &mut Receiver, outcome: &mut Outcome, now: u64) {
    while let Some(deadline) = receiver.next_deadline().filter(|&deadline| deadline <= now) {
        receiver.tick(deadline);
        drain(receiver, outcome);
    }
}

fn replay(case: &str, syntax: Syntax) -> (Outcome, Vec<Packet>) {
    let packets = read_log(case);
    let mut receiver = Receiver::new(ReceiverConfig {
        local_ident: "0002".into(),
        ..ReceiverConfig::default()
    })
    .unwrap();
    let mut outcome = Outcome::default();
    let mut assembler = HdlcAssembler::new();
    let mut in_page = false;
    receiver.start(0);
    drain(&mut receiver, &mut outcome);

    for packet in packets.iter().filter(|packet| packet.side == 'A') {
        let now = packet.millis;
        advance(&mut receiver, &mut outcome, now);
        let decoded = IfpPacket::decode(&packet.ifp, syntax).unwrap();
        let mut image_end = false;
        match decoded.message {
            MessageType::Indicator(Indicator::V21Preamble) => receiver.carrier(now),
            MessageType::Indicator(Indicator::NoSignal) => image_end = true,
            MessageType::Indicator(_) => {}
            MessageType::Data(_) => {
                for field in decoded.fields() {
                    match field.field_type {
                        FieldType::T4NonEcmData | FieldType::T4NonEcmSignalEnd => {
                            if let Some(data) = field.data {
                                if receiver.image_data(data, now) == ImageData::Page {
                                    if !in_page {
                                        in_page = true;
                                        outcome.page_octets.push(0);
                                    }
                                    *outcome.page_octets.last_mut().unwrap() += data.len();
                                }
                            }
                            image_end |= field.field_type == FieldType::T4NonEcmSignalEnd;
                        }
                        _ => {
                            receiver.carrier(now);
                            if let Some(HdlcEvent::Frame { octets, .. }) = assembler.push(field) {
                                receiver.frame(Frame::parse(octets).unwrap(), now);
                            }
                        }
                    }
                    drain(&mut receiver, &mut outcome);
                }
            }
        }
        if image_end {
            receiver.image_end(now);
            if in_page {
                // The page's copy quality is the T.4 decoder's call; these pages are clean.
                receiver.page_complete(PageQuality::Good, now);
                in_page = false;
            }
        }
        drain(&mut receiver, &mut outcome);
    }
    (outcome, packets)
}

/// The frames spandsp's receiver (side B) sent, grouped into bursts the way it sent them.
fn spandsp_bursts(packets: &[Packet], syntax: Syntax) -> Vec<Vec<Vec<u8>>> {
    let mut assembler = HdlcAssembler::new();
    let mut bursts = Vec::new();
    let mut burst = Vec::new();
    for packet in packets.iter().filter(|packet| packet.side == 'B') {
        let decoded = IfpPacket::decode(&packet.ifp, syntax).unwrap();
        for field in decoded.fields() {
            if let Some(HdlcEvent::Frame { octets, signal_end }) = assembler.push(field) {
                burst.push(octets.to_vec());
                if signal_end {
                    bursts.push(std::mem::take(&mut burst));
                }
            }
        }
    }
    bursts
}

fn fcfs(bursts: &[Vec<Vec<u8>>]) -> Vec<Vec<Fcf>> {
    bursts
        .iter()
        .map(|burst| {
            burst
                .iter()
                .map(|octets| Frame::parse(octets).unwrap().fcf)
                .collect()
        })
        .collect()
}

fn check(case: &str, syntax: Syntax) {
    let (outcome, packets) = replay(case, syntax);
    let ours = outcome.bursts;
    let theirs = spandsp_bursts(&packets, syntax);
    assert_eq!(
        fcfs(&ours),
        fcfs(&theirs),
        "{case}: our responses vs spandsp's receiver"
    );
    assert_eq!(
        fcfs(&ours),
        [
            vec![Fcf::Csi, Fcf::Dis],
            vec![Fcf::Cfr],
            vec![Fcf::Mcf],
            vec![Fcf::Mcf]
        ]
    );
    // Same ident, same CSI octets; and every response is octet-identical (X clear, final set).
    assert_eq!(ours[0][0], theirs[0][0], "{case}: CSI");
    assert_eq!(ours[1..], theirs[1..], "{case}: CFR and MCFs");

    assert_eq!(
        outcome.events.last(),
        Some(&ReceiverEvent::Completed { pages: 2 }),
        "{case}"
    );
    // Every octet of page data the sender sent reached the caller, page by page.
    let sent: usize = packets
        .iter()
        .filter(|packet| packet.side == 'A')
        .filter_map(|packet| {
            let decoded = IfpPacket::decode(&packet.ifp, syntax).ok()?;
            Some(
                decoded
                    .fields()
                    .filter(|field| {
                        matches!(
                            field.field_type,
                            FieldType::T4NonEcmData | FieldType::T4NonEcmSignalEnd
                        )
                    })
                    .map(|field| field.data.map_or(0, <[u8]>::len))
                    .sum::<usize>(),
            )
        })
        .sum();
    let training = 14_400 * 3 / 2 / 8;
    let pages: usize = outcome.page_octets.iter().sum();
    assert_eq!(outcome.page_octets.len(), 2, "{case}");
    assert!(outcome.page_octets.iter().all(|&octets| octets > 10_000));
    assert!(
        sent - pages >= training * 9 / 10 && sent - pages <= training * 11 / 10,
        "{case}: everything but the 1.5 s TCF is page data ({sent} sent, {pages} in pages)"
    );
}

#[test]
fn answers_spandsp_like_spandsp_in_the_v0_session() {
    check("v0-no-ecm", Syntax::Syntax1998);
}

#[test]
fn answers_spandsp_like_spandsp_in_the_v2_session() {
    check("v2-no-ecm", Syntax::Syntax2002);
}
