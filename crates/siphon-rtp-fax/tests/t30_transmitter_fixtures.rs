//! The transmitter against spandsp's T.38 receiver: the receiver's half of each fixture session is
//! replayed into [`Transmitter`] at the times it was logged, and the transmitter must send what
//! spandsp's own sender sent in that session: TSI and DCS, the post-message commands and DCN, and
//! with ECM every partial page (FCD frames and RCP) and PPS, octet for octet; train at the same
//! rates; and end with the document confirmed.
//!
//! The replay is open loop: the receiver's packets do not depend on what we send. That holds
//! because every command we send is the one spandsp's receiver got from spandsp's sender, which is
//! what this test checks. Where our side's signal ends (DCS with its training check, a page, a
//! partial page, a command) the sender's log says when, and the transmitter is told so, as the T.38
//! terminal will tell it from its own wire. With ECM the pages' data is what spandsp's sender cut
//! into FCD frames, so our blocks can be compared with its blocks.
//!
//! One difference is ours by choice: at the fourth PPR for a block spandsp sends CTC at the same
//! rate, we fall back one rate (T.30 A.1.3 leaves it to the transmitter). The CTC session checks
//! that difference and everything else as it is.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use common::{bursts, fcfs, read_log, Packet};
use siphon_rtp_fax::t30::ecm::parse_continue_to_correct;
use siphon_rtp_fax::t30::{
    FcdFrame, Fcf, Frame, PartialPageSignal, SignallingRate, Transmitter, TransmitterConfig,
    TransmitterEvent, TransmitterOutput,
};
use siphon_rtp_fax::{
    FieldType, HdlcAssembler, HdlcEvent, IfpPacket, Indicator, MessageType, Syntax,
};

#[derive(Default)]
struct Outcome {
    bursts: Vec<Vec<Vec<u8>>>,
    /// The training before each high-speed signal handed out, as the T.38 indicator for it: long
    /// before the training check and after a CTC, short before pages and other partial pages,
    /// which V.17 allows once a long one has succeeded at the rate.
    trainings: Vec<Indicator>,
    /// Without ECM, the pages asked for; with ECM, the blocks.
    pages: Vec<u32>,
    blocks: Vec<(u32, u8)>,
    events: Vec<TransmitterEvent>,
}

/// The pages to send, and where the next block starts.
struct Document {
    pages: Vec<Vec<u8>>,
    offset: usize,
}

fn indicator(rate: SignallingRate, long: bool) -> Indicator {
    match (rate, long) {
        (SignallingRate::V17At14400, true) => Indicator::V17LongTraining14400,
        (SignallingRate::V17At14400, false) => Indicator::V17ShortTraining14400,
        (SignallingRate::V17At12000, true) => Indicator::V17LongTraining12000,
        (SignallingRate::V17At12000, false) => Indicator::V17ShortTraining12000,
        other => panic!("no fixture trains at {other:?}"),
    }
}

fn drain(transmitter: &mut Transmitter, outcome: &mut Outcome, document: &mut Document, now: u64) {
    while let Some(output) = transmitter.poll() {
        match output {
            TransmitterOutput::SendFrames(frames) => outcome.bursts.push(frames),
            TransmitterOutput::Training(rate) => outcome.trainings.push(indicator(rate, true)),
            TransmitterOutput::Page { page, rate } => {
                outcome.trainings.push(indicator(rate, false));
                outcome.pages.push(page);
            }
            TransmitterOutput::LoadBlock { page, block } => {
                outcome.blocks.push((page, block));
                if block == 0 {
                    document.offset = 0;
                }
                let data = &document.pages[page as usize - 1];
                document.offset += transmitter.load_block(&data[document.offset..], now);
            }
            TransmitterOutput::Block {
                rate,
                long_training,
                frames,
                ..
            } => {
                outcome.trainings.push(indicator(rate, long_training));
                let burst: Vec<Vec<u8>> = transmitter.block_frames().map(<[u8]>::to_vec).collect();
                assert_eq!(burst.len(), usize::from(frames) + 3, "FCD frames and RCP");
                outcome.bursts.push(burst);
            }
            TransmitterOutput::Event(event) => outcome.events.push(event),
            TransmitterOutput::Cng => {}
        }
    }
}

/// The sender's packets: those that arrived (`A`) and those lost on the way (`a`), which it sent
/// all the same.
fn sent_by_sender(packet: &Packet) -> bool {
    matches!(packet.side, 'A' | 'a')
}

/// Each page's coded data as spandsp's sender cut it into FCD frames: every frame of every block
/// once (a frame sent again is the same frame), in block and frame order. A partial page's frames
/// belong to the PPS that follows them.
fn sender_pages(packets: &[Packet], syntax: Syntax) -> Vec<Vec<u8>> {
    let mut assembler = HdlcAssembler::new();
    let mut pending: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut frames: BTreeMap<(u8, u8, u8), Vec<u8>> = BTreeMap::new();
    for packet in packets.iter().filter(|packet| sent_by_sender(packet)) {
        let decoded = IfpPacket::decode(&packet.ifp, syntax).unwrap();
        for field in decoded.fields() {
            let Some(HdlcEvent::Frame { octets, .. }) = assembler.push(field) else {
                continue;
            };
            let frame = Frame::parse(octets).unwrap();
            match frame.fcf {
                Fcf::Fcd => {
                    let fcd = FcdFrame::parse(frame.fif).unwrap();
                    pending.push((fcd.number, fcd.data.to_vec()));
                }
                Fcf::Pps => {
                    let pps = PartialPageSignal::parse(frame.fif).unwrap();
                    for (number, data) in pending.drain(..) {
                        frames.entry((pps.page, pps.block, number)).or_insert(data);
                    }
                }
                _ => {}
            }
        }
    }
    let mut pages: Vec<Vec<u8>> = Vec::new();
    for ((page, _, _), data) in frames {
        if pages.len() <= usize::from(page) {
            pages.resize(usize::from(page) + 1, Vec::new());
        }
        pages[usize::from(page)].extend_from_slice(&data);
    }
    pages
}

fn replay(case: &str, syntax: Syntax) -> (Outcome, Vec<Packet>) {
    let packets = read_log(case);
    let mut document = Document {
        pages: sender_pages(&packets, syntax),
        offset: 0,
    };
    let mut transmitter = Transmitter::new(TransmitterConfig {
        local_ident: "0001".into(),
        pages: 2,
        // spandsp's sender leaves DCS bit 3 clear.
        t38: false,
        ..TransmitterConfig::default()
    })
    .unwrap();
    let mut outcome = Outcome::default();
    let mut assembler = HdlcAssembler::new();
    let mut sender_assembler = HdlcAssembler::new();
    transmitter.start(0);
    drain(&mut transmitter, &mut outcome, &mut document, 0);
    // A page counts as sent when the sender's page data ended; the TCF's end only ends training.
    let mut tcf_pending = false;

    for packet in &packets {
        let now = packet.millis;
        while let Some(deadline) = transmitter.next_deadline().filter(|&at| at <= now) {
            transmitter.tick(deadline);
            drain(&mut transmitter, &mut outcome, &mut document, deadline);
        }
        if sent_by_sender(packet) {
            let decoded = IfpPacket::decode(&packet.ifp, syntax).unwrap();
            for field in decoded.fields() {
                if field.field_type == FieldType::T4NonEcmSignalEnd {
                    if tcf_pending {
                        tcf_pending = false;
                        transmitter.transmitted(now);
                    } else {
                        transmitter.page_sent(now);
                    }
                    continue;
                }
                // Where the sender's HDLC signal ended: after a partial page (its RCP) the PPS
                // follows; after a DCS the training check, before T4 starts; after any other
                // command its response timer starts.
                let Some(HdlcEvent::Frame {
                    octets,
                    signal_end: true,
                }) = sender_assembler.push(field)
                else {
                    continue;
                };
                match Frame::parse(octets).unwrap().fcf {
                    Fcf::Rcp => transmitter.block_sent(now),
                    Fcf::Dcs => tcf_pending = true,
                    _ => transmitter.transmitted(now),
                }
            }
            drain(&mut transmitter, &mut outcome, &mut document, now);
            continue;
        }
        let decoded = IfpPacket::decode(&packet.ifp, syntax).unwrap();
        match decoded.message {
            MessageType::Indicator(Indicator::V21Preamble) => transmitter.carrier(now),
            MessageType::Indicator(_) => {}
            MessageType::Data(_) => {
                for field in decoded.fields() {
                    transmitter.carrier(now);
                    if let Some(HdlcEvent::Frame { octets, .. }) = assembler.push(field) {
                        transmitter.frame(Frame::parse(octets).unwrap(), now);
                        drain(&mut transmitter, &mut outcome, &mut document, now);
                    }
                }
            }
        }
    }
    (outcome, packets)
}

/// The frames spandsp's sender sent, grouped into bursts the way it sent them.
fn spandsp_sender_bursts(packets: &[Packet], syntax: Syntax) -> Vec<Vec<Vec<u8>>> {
    bursts(
        packets
            .iter()
            .filter(|packet| sent_by_sender(packet))
            .map(|packet| packet.ifp.as_slice()),
        syntax,
    )
}

/// The training indicators spandsp's sender sent, in order.
fn spandsp_trainings(packets: &[Packet], syntax: Syntax) -> Vec<Indicator> {
    packets
        .iter()
        .filter(|packet| sent_by_sender(packet))
        .filter_map(
            |packet| match IfpPacket::decode(&packet.ifp, syntax).ok()?.message {
                MessageType::Indicator(indicator)
                    if !matches!(
                        indicator,
                        Indicator::NoSignal | Indicator::Cng | Indicator::V21Preamble
                    ) =>
                {
                    Some(indicator)
                }
                _ => None,
            },
        )
        .collect()
}

fn check_non_ecm(case: &str, syntax: Syntax) {
    let (outcome, packets) = replay(case, syntax);
    assert_eq!(
        fcfs(&outcome.bursts),
        [
            vec![Fcf::Tsi, Fcf::Dcs],
            vec![Fcf::Mps],
            vec![Fcf::Eop],
            vec![Fcf::Dcn]
        ],
        "{case}"
    );
    assert_eq!(
        outcome.bursts,
        spandsp_sender_bursts(&packets, syntax),
        "{case}: our commands vs spandsp's sender"
    );
    // V.17 long training at 14 400 bit/s before the TCF, then short training before each page.
    assert_eq!(
        spandsp_trainings(&packets, syntax),
        [
            Indicator::V17LongTraining14400,
            Indicator::V17ShortTraining14400,
            Indicator::V17ShortTraining14400
        ],
        "{case}"
    );
    assert_eq!(
        outcome.trainings,
        spandsp_trainings(&packets, syntax),
        "{case}"
    );
    assert_eq!(outcome.pages, [1, 2], "{case}");
    assert_eq!(
        outcome.events.last(),
        Some(&TransmitterEvent::Completed { pages: 2 }),
        "{case}"
    );
}

/// An ECM session: every burst as spandsp's sender sent it, the same trainings, two pages of two
/// blocks each, both confirmed.
fn check_ecm(case: &str, syntax: Syntax) -> Outcome {
    let (outcome, packets) = replay(case, syntax);
    let theirs = spandsp_sender_bursts(&packets, syntax);
    assert_eq!(fcfs(&outcome.bursts), fcfs(&theirs), "{case}");
    assert_eq!(outcome.bursts, theirs, "{case}: ours vs spandsp's sender");
    assert_eq!(
        outcome.trainings,
        spandsp_trainings(&packets, syntax),
        "{case}"
    );
    assert_eq!(outcome.blocks, [(1, 0), (1, 1), (2, 0), (2, 1)], "{case}");
    assert!(outcome.pages.is_empty(), "{case}: no page without ECM");
    assert_eq!(
        outcome.events.last(),
        Some(&TransmitterEvent::Completed { pages: 2 }),
        "{case}"
    );
    outcome
}

#[test]
fn sends_to_spandsp_like_spandsp_in_the_v0_session() {
    check_non_ecm("v0-no-ecm", Syntax::Syntax1998);
}

#[test]
fn sends_to_spandsp_like_spandsp_in_the_v2_session() {
    check_non_ecm("v2-no-ecm", Syntax::Syntax2002);
}

#[test]
fn sends_ecm_blocks_like_spandsp_in_the_v0_session() {
    check_ecm("v0-ecm", Syntax::Syntax1998);
}

#[test]
fn sends_ecm_blocks_like_spandsp_in_the_v2_session() {
    let outcome = check_ecm("v2-ecm", Syntax::Syntax2002);
    assert!(matches!(
        outcome.events[0],
        TransmitterEvent::Negotiated(siphon_rtp_fax::t30::Negotiated {
            coding: siphon_rtp_fax::t30::Coding::Mmr,
            ecm_frame_size: Some(256),
            ..
        })
    ));
}

#[test]
fn sends_mh_ecm_blocks_like_spandsp_to_a_receiver_without_t6_or_mr() {
    let outcome = check_ecm("v2-ecm-mh", Syntax::Syntax2002);
    assert!(matches!(
        outcome.events[0],
        TransmitterEvent::Negotiated(siphon_rtp_fax::t30::Negotiated {
            coding: siphon_rtp_fax::t30::Coding::Mh,
            ..
        })
    ));
}

#[test]
fn sends_the_frames_a_ppr_asks_for_like_spandsp() {
    let outcome = check_ecm("v2-ecm-ppr", Syntax::Syntax2002);
    // Frames 0, 5 and 255 of the first block went missing and were sent again, alone.
    let partial_pages: Vec<Vec<u8>> = outcome
        .bursts
        .iter()
        .map(|burst| {
            burst
                .iter()
                .filter_map(|octets| {
                    let frame = Frame::parse(octets).unwrap();
                    (frame.fcf == Fcf::Fcd).then(|| FcdFrame::parse(frame.fif).unwrap().number)
                })
                .collect::<Vec<u8>>()
        })
        .filter(|numbers| !numbers.is_empty())
        .collect();
    assert_eq!(partial_pages[0].len(), 256);
    assert_eq!(partial_pages[1], [0, 5, 255]);
}

#[test]
fn continues_to_correct_like_spandsp_but_one_rate_slower() {
    let case = "v2-ecm-ctc";
    let syntax = Syntax::Syntax2002;
    let (outcome, packets) = replay(case, syntax);
    let mut theirs = spandsp_sender_bursts(&packets, syntax);
    let mut ours = outcome.bursts.clone();
    assert_eq!(fcfs(&ours), fcfs(&theirs), "{case}");
    let is_ctc = |burst: &Vec<Vec<u8>>| Frame::parse(&burst[0]).unwrap().fcf == Fcf::Ctc;
    let at = ours.iter().position(is_ctc).unwrap();
    assert_eq!(theirs.iter().position(is_ctc), Some(at));
    let rate = |burst: &Vec<Vec<u8>>| {
        parse_continue_to_correct(Frame::parse(&burst[0]).unwrap().fif).unwrap()
    };
    assert_eq!(rate(&theirs[at]), SignallingRate::V17At14400);
    assert_eq!(rate(&ours[at]), SignallingRate::V17At12000);
    theirs.remove(at);
    ours.remove(at);
    assert_eq!(ours, theirs, "{case}: everything else as spandsp sent it");
    // Theirs: long training after the CTC at the same rate. Ours: long training at the new rate,
    // and short training at it from then on.
    let their_trainings = spandsp_trainings(&packets, syntax);
    let long_after_ctc = their_trainings
        .iter()
        .skip(1)
        .position(|&indicator| indicator == Indicator::V17LongTraining14400)
        .unwrap()
        + 1;
    let expected: Vec<Indicator> = their_trainings
        .iter()
        .enumerate()
        .map(|(index, &indicator)| match index {
            index if index < long_after_ctc => indicator,
            index if index == long_after_ctc => Indicator::V17LongTraining12000,
            _ => Indicator::V17ShortTraining12000,
        })
        .collect();
    assert_eq!(outcome.trainings, expected, "{case}");
    assert_eq!(outcome.blocks, [(1, 0), (1, 1), (2, 0), (2, 1)], "{case}");
    assert_eq!(
        outcome.events.last(),
        Some(&TransmitterEvent::Completed { pages: 2 }),
        "{case}"
    );
}
