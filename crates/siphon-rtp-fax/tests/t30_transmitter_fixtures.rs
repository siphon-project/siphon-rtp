//! The transmitter against spandsp's T.38 receiver: the receiver's half of each non-ECM fixture
//! session is replayed into [`Transmitter`] at the times it was logged, and the transmitter must
//! send what spandsp's own sender sent in that session (TSI and DCS, MPS, EOP and DCN, octet for
//! octet), train at the same rate, ask for both pages, and end with the document confirmed.
//!
//! The replay is open loop: the receiver's packets do not depend on what we send. That holds
//! because every command we send is the one spandsp's receiver got from spandsp's sender, which is
//! what this test checks. Where our side's signal ends (DCS with its training check, a page, a
//! post-message command) the sender's log says when, and the transmitter is told so, as the T.38
//! terminal will tell it from its own wire.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{bursts, fcfs, read_log, Packet};
use siphon_rtp_fax::t30::{
    Fcf, Frame, SignallingRate, Transmitter, TransmitterConfig, TransmitterEvent, TransmitterOutput,
};
use siphon_rtp_fax::{
    FieldType, HdlcAssembler, HdlcEvent, IfpPacket, Indicator, MessageType, Syntax,
};

#[derive(Default)]
struct Outcome {
    bursts: Vec<Vec<Vec<u8>>>,
    trainings: Vec<SignallingRate>,
    pages: Vec<u32>,
    events: Vec<TransmitterEvent>,
}

fn drain(transmitter: &mut Transmitter, outcome: &mut Outcome) {
    while let Some(output) = transmitter.poll() {
        match output {
            TransmitterOutput::SendFrames(frames) => outcome.bursts.push(frames),
            TransmitterOutput::Training(rate) => outcome.trainings.push(rate),
            TransmitterOutput::Page { page, .. } => outcome.pages.push(page),
            TransmitterOutput::Event(event) => outcome.events.push(event),
            TransmitterOutput::Cng => {}
        }
    }
}

/// Whether a packet of the sender's ends one of its signals, and which: a V.21 burst
/// (`hdlc-fcs-OK-sig-end`) or image data (`t4-non-ecm-sig-end`).
fn sender_signal_end(packet: &Packet, syntax: Syntax) -> Option<FieldType> {
    let decoded = IfpPacket::decode(&packet.ifp, syntax).ok()?;
    decoded.fields().find_map(|field| {
        matches!(
            field.field_type,
            FieldType::HdlcFcsOkSignalEnd | FieldType::T4NonEcmSignalEnd
        )
        .then_some(field.field_type)
    })
}

fn replay(case: &str, syntax: Syntax) -> (Outcome, Vec<Packet>) {
    let packets = read_log(case);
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
    transmitter.start(0);
    drain(&mut transmitter, &mut outcome);
    // A page counts as sent when the sender's page data ended; the TCF's end only ends training.
    let mut tcf_pending = false;

    for packet in &packets {
        let now = packet.millis;
        while let Some(deadline) = transmitter.next_deadline().filter(|&at| at <= now) {
            transmitter.tick(deadline);
            drain(&mut transmitter, &mut outcome);
        }
        if packet.side == 'A' {
            match sender_signal_end(packet, syntax) {
                Some(FieldType::T4NonEcmSignalEnd) if tcf_pending => {
                    tcf_pending = false;
                    transmitter.transmitted(now);
                }
                Some(FieldType::T4NonEcmSignalEnd) => {
                    transmitter.page_sent(now);
                    drain(&mut transmitter, &mut outcome);
                }
                Some(_) => {
                    // A burst ended; after a DCS the training check follows before T4 starts.
                    let last = outcome.bursts.last().and_then(|burst| burst.last());
                    if last.is_some_and(|octets| Frame::parse(octets).unwrap().fcf == Fcf::Dcs) {
                        tcf_pending = true;
                    } else {
                        transmitter.transmitted(now);
                    }
                }
                None => {}
            }
            continue;
        }
        if packet.side != 'B' {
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
                        drain(&mut transmitter, &mut outcome);
                    }
                }
            }
        }
    }
    (outcome, packets)
}

/// The frames spandsp's sender (side A) sent, grouped into bursts the way it sent them.
fn spandsp_sender_bursts(packets: &[Packet], syntax: Syntax) -> Vec<Vec<Vec<u8>>> {
    bursts(
        packets
            .iter()
            .filter(|packet| packet.side == 'A')
            .map(|packet| packet.ifp.as_slice()),
        syntax,
    )
}

fn check(case: &str, syntax: Syntax) {
    let (outcome, packets) = replay(case, syntax);
    let theirs = spandsp_sender_bursts(&packets, syntax);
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
        outcome.bursts, theirs,
        "{case}: our commands vs spandsp's sender"
    );
    // We train where spandsp's sender did: V.17 long training at 14 400 bit/s before the TCF, then
    // short training before each page, which V.17 allows once a long one has succeeded. Which one a
    // `Training` and a `Page` take is the sending terminal's to pick; the rate is ours.
    let their_trainings: Vec<Indicator> = packets
        .iter()
        .filter(|packet| packet.side == 'A')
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
        .collect();
    assert_eq!(
        their_trainings,
        [
            Indicator::V17LongTraining14400,
            Indicator::V17ShortTraining14400,
            Indicator::V17ShortTraining14400
        ],
        "{case}"
    );
    assert_eq!(outcome.trainings, [SignallingRate::V17At14400], "{case}");
    assert_eq!(outcome.pages, [1, 2], "{case}");
    assert_eq!(
        outcome.events.last(),
        Some(&TransmitterEvent::Completed { pages: 2 }),
        "{case}"
    );
}

#[test]
fn sends_to_spandsp_like_spandsp_in_the_v0_session() {
    check("v0-no-ecm", Syntax::Syntax1998);
}

#[test]
fn sends_to_spandsp_like_spandsp_in_the_v2_session() {
    check("v2-no-ecm", Syntax::Syntax2002);
}
