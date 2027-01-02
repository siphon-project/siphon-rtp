//! The receiver against spandsp's T.38 sender: the sender's half of each fixture session is replayed
//! into [`Receiver`] at the times it was logged, and the receiver must answer as spandsp's own
//! receiver did in that session (CSI and DIS, CFR, then MCF, PPR or CTR, octet for octet) and end
//! with the document.
//!
//! The replay is open loop: the sender's packets do not depend on our answers. That holds for these
//! sessions because each of our answers is the one the sender got from spandsp, which is what this
//! test checks, frame by frame. In the loss sessions the packets the log marks as lost on the way
//! (side `a`) are not delivered here either: the HDLC assembler hears of the gap, as it would from
//! UDPTL, and the receiver has to ask for the frames again exactly as spandsp did.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;

use siphon_rtp_fax::t30::{
    Coding, FcdFrame, Fcf, Frame, ImageData, Negotiated, Output, PageQuality, Receiver,
    ReceiverConfig, ReceiverEvent,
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
    /// Non-ECM page data, per page.
    page_octets: Vec<usize>,
    /// ECM: the data of every block, in the order the blocks were made final.
    document: Vec<u8>,
}

fn drain(receiver: &mut Receiver, outcome: &mut Outcome) {
    while let Some(output) = receiver.poll() {
        match output {
            Output::SendFrames(frames) => outcome.bursts.push(frames),
            Output::Event(event) => {
                if matches!(event, ReceiverEvent::BlockReceived { .. }) {
                    // Valid until the next frame goes in, which is after this drain.
                    outcome.document.extend_from_slice(receiver.block_data());
                }
                outcome.events.push(event);
            }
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

    for packet in packets
        .iter()
        .filter(|packet| packet.side.eq_ignore_ascii_case(&'A'))
    {
        let now = packet.millis;
        advance(&mut receiver, &mut outcome, now);
        if packet.side == 'a' {
            // Lost on the way: UDPTL would report the sequence gap.
            assembler.lost();
            continue;
        }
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

/// Our responses against spandsp's receiver's: the same FCFs burst for burst, the same CSI, and
/// every burst after the identification octet for octet (X clear, final bit set, the same PPR maps).
fn check_responses(case: &str, ours: &[Vec<Vec<u8>>], theirs: &[Vec<Vec<u8>>]) {
    assert_eq!(
        fcfs(ours),
        fcfs(theirs),
        "{case}: our responses vs spandsp's receiver"
    );
    assert_eq!(ours[0][0], theirs[0][0], "{case}: CSI");
    assert_eq!(ours[1..], theirs[1..], "{case}: every response after DIS");
}

fn check(case: &str, syntax: Syntax) {
    let (outcome, packets) = replay(case, syntax);
    let ours = outcome.bursts;
    let theirs = spandsp_bursts(&packets, syntax);
    check_responses(case, &ours, &theirs);
    assert_eq!(
        fcfs(&ours),
        [
            vec![Fcf::Csi, Fcf::Dis],
            vec![Fcf::Cfr],
            vec![Fcf::Mcf],
            vec![Fcf::Mcf]
        ]
    );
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

/// The T.4 data of every FCD frame the sender sent, in order: the document of a session in which
/// no frame was sent twice.
fn sent_fcd_data(packets: &[Packet], syntax: Syntax) -> Vec<u8> {
    let mut assembler = HdlcAssembler::new();
    let mut document = Vec::new();
    for packet in packets.iter().filter(|packet| packet.side == 'A') {
        let decoded = IfpPacket::decode(&packet.ifp, syntax).unwrap();
        for field in decoded.fields() {
            if let Some(HdlcEvent::Frame { octets, .. }) = assembler.push(field) {
                let frame = Frame::parse(octets).unwrap();
                if frame.fcf == Fcf::Fcd {
                    document.extend_from_slice(FcdFrame::parse(frame.fif).unwrap().data);
                }
            }
        }
    }
    document
}

/// An ECM session: the responses match spandsp's receiver, every block arrives whole, and the
/// document is the one the sender sent. Returns the document.
fn check_ecm(case: &str, syntax: Syntax, coding: Coding) -> Vec<u8> {
    let (outcome, packets) = replay(case, syntax);
    let theirs = spandsp_bursts(&packets, syntax);
    check_responses(case, &outcome.bursts, &theirs);
    assert!(
        outcome.events.iter().any(|event| matches!(
            event,
            ReceiverEvent::Negotiated(Negotiated {
                coding: negotiated,
                ecm_frame_size: Some(256),
                ..
            }) if *negotiated == coding
        )),
        "{case}: {:?}",
        outcome.events.first()
    );
    let blocks: Vec<_> = outcome
        .events
        .iter()
        .filter_map(|event| match event {
            ReceiverEvent::BlockReceived {
                page,
                block,
                frames,
                missing,
            } => Some((*page, *block, *frames, *missing)),
            _ => None,
        })
        .collect();
    // Two pages of two blocks each (T.30 A.3.3: 256 frames at most per block), all whole.
    assert_eq!(blocks.len(), 4, "{case}: {blocks:?}");
    assert!(blocks.iter().all(|&(.., missing)| missing == 0), "{case}");
    assert_eq!(
        blocks
            .iter()
            .map(|&(page, block, ..)| (page, block))
            .collect::<Vec<_>>(),
        [(1, 0), (1, 1), (2, 0), (2, 1)],
        "{case}"
    );
    assert_eq!(
        outcome.events.last(),
        Some(&ReceiverEvent::Completed { pages: 2 }),
        "{case}"
    );
    outcome.document
}

#[test]
fn receives_spandsp_ecm_sessions_like_spandsp() {
    for (case, syntax, coding) in [
        ("v0-ecm", Syntax::Syntax1998, Coding::Mmr),
        ("v2-ecm", Syntax::Syntax2002, Coding::Mmr),
        ("v2-ecm-mh", Syntax::Syntax2002, Coding::Mh),
    ] {
        let document = check_ecm(case, syntax, coding);
        assert_eq!(
            document,
            sent_fcd_data(&read_log(case), syntax),
            "{case}: the document is the FCD data the sender sent"
        );
    }
}

#[test]
fn asks_for_lost_frames_again_like_spandsp() {
    // Frames 0, 5 and 255 of the first block lost once: one PPR, as spandsp sent it.
    let clean = check_ecm("v2-ecm", Syntax::Syntax2002, Coding::Mmr);
    let document = check_ecm("v2-ecm-ppr", Syntax::Syntax2002, Coding::Mmr);
    assert_eq!(
        document, clean,
        "the corrected document is the clean session's"
    );
}

#[test]
fn answers_ctc_after_four_pprs_like_spandsp() {
    // Frame 3 lost five times: four PPRs, CTC and CTR, a fifth PPR, then MCF.
    let (outcome, packets) = replay("v2-ecm-ctc", Syntax::Syntax2002);
    let pprs = outcome
        .bursts
        .iter()
        .flatten()
        .filter(|octets| octets[2] == 0x3D)
        .count();
    assert_eq!(pprs, 5);
    assert!(outcome
        .events
        .iter()
        .any(|event| matches!(event, ReceiverEvent::ContinueToCorrect(_))));
    drop(packets);
    let clean = check_ecm("v2-ecm", Syntax::Syntax2002, Coding::Mmr);
    let document = check_ecm("v2-ecm-ctc", Syntax::Syntax2002, Coding::Mmr);
    assert_eq!(
        document, clean,
        "the corrected document is the clean session's"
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
