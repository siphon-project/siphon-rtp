//! The sending terminal against spandsp's T.38 receiver, over UDPTL: the receiver's half of each
//! fixture session is encoded into datagrams and fed to [`SendingTerminal`], and what the terminal
//! puts on the wire must be what spandsp's own sender did: the same HDLC frames burst for burst
//! (TSI, DCS, every partial page, the post-message commands, DCN), the same trainings, the same
//! image data in packets of the same size at the same modem rates, the signals about as long as
//! spandsp's; and the session must end with both pages confirmed. The training check is the one
//! exception to "the same image data": spandsp sends zeros for about 1.62 s, we send 1.5 s, and
//! T.30 allows either (1.5 s ± 10%).
//!
//! The replay is closed loop. Each of the receiver's packets answers one of the sender's signals,
//! so it goes in as long after the end of our matching signal as it came after the end of spandsp's
//! sender's: a terminal whose signals run a little longer or shorter than spandsp's still hears
//! every answer after its own signal, as it would from a live receiver. A signal's end is the
//! `no-signal` that follows its last data packet, on both sides.
//!
//! The pages are what spandsp's sender sent: without ECM the non-ECM data after each short training,
//! with ECM the data of every FCD frame once. The CTC session differs by choice, as the transmitter
//! fixtures say: we fall back one rate at the fourth PPR, spandsp does not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{
    bursts, fcfs, read_log, sender_pages, sent_by_sender, spandsp_sender_bursts, spandsp_trainings,
    Packet,
};
use siphon_rtp_fax::t30::receiver::Millis;
use siphon_rtp_fax::t30::{Fcf, Frame, TransmitterConfig, TransmitterEvent};
use siphon_rtp_fax::terminal::{LinkConfig, SendingConfig, SendingEvent, SendingTerminal};
use siphon_rtp_fax::{
    DataRate, FieldType, IfpPacket, Indicator, MessageType, Syntax, UdptlPacket, UdptlSender,
};

struct Session {
    /// Every IFP packet the terminal sent, one per sequence number, with its send time.
    sent: Vec<(Millis, Vec<u8>)>,
    events: Vec<SendingEvent>,
    pages_wanted: Vec<u32>,
    done: bool,
}

/// When each signal ended: the `no-signal` right after a data packet.
fn signal_ends<'a>(
    stream: impl Iterator<Item = (Millis, &'a [u8])>,
    syntax: Syntax,
) -> Vec<Millis> {
    let mut ends = Vec::new();
    let mut after_data = false;
    for (at, ifp) in stream {
        match IfpPacket::decode(ifp, syntax).unwrap().message {
            MessageType::Indicator(Indicator::NoSignal) if after_data => ends.push(at),
            MessageType::Indicator(_) => {}
            MessageType::Data(_) => {
                after_data = true;
                continue;
            }
        }
        after_data = false;
    }
    ends
}

/// Each page's data as spandsp's sender sent it: without ECM the non-ECM data after each short
/// training (the TCF trains long), with ECM the FCD frames' data.
fn pages(packets: &[Packet], syntax: Syntax, ecm: bool) -> Vec<Vec<u8>> {
    if ecm {
        return sender_pages(packets, syntax);
    }
    let mut pages = Vec::new();
    let mut page: Option<Vec<u8>> = None;
    for packet in packets.iter().filter(|packet| sent_by_sender(packet)) {
        let decoded = IfpPacket::decode(&packet.ifp, syntax).unwrap();
        match decoded.message {
            MessageType::Indicator(Indicator::V17ShortTraining14400) => page = Some(Vec::new()),
            MessageType::Indicator(Indicator::NoSignal) => pages.extend(page.take()),
            MessageType::Indicator(_) => {}
            MessageType::Data(_) => {
                if let Some(page) = &mut page {
                    for field in decoded.fields() {
                        page.extend_from_slice(field.data.unwrap_or_default());
                    }
                }
            }
        }
    }
    pages
}

fn replay(case: &str, version: u8, ecm: bool) -> (Session, Vec<Packet>) {
    let syntax = Syntax::for_version(version);
    let packets = read_log(case);
    let document = pages(&packets, syntax, ecm);
    assert_eq!(document.len(), 2, "{case}: the fixture sends two pages");
    let mut terminal = SendingTerminal::new(SendingConfig {
        link: LinkConfig {
            version,
            redundancy: 0,
            max_datagram: 400,
        },
        transmitter: TransmitterConfig {
            local_ident: "0001".into(),
            pages: 2,
            // spandsp's sender leaves DCS bit 3 clear: so do we, to compare the DCS octet for octet.
            t38: false,
            ecm,
            ..TransmitterConfig::default()
        },
    })
    .unwrap();
    let theirs = signal_ends(
        packets
            .iter()
            .filter(|packet| sent_by_sender(packet))
            .map(|packet| (packet.millis, packet.ifp.as_slice())),
        syntax,
    );
    // The receiver's packets, each with the number of the sender's signals that ended before it.
    let mut ended = 0;
    let mut after_data = false;
    let mut answers = Vec::new();
    for packet in &packets {
        if !sent_by_sender(packet) {
            answers.push((ended, packet));
            continue;
        }
        match IfpPacket::decode(&packet.ifp, syntax).unwrap().message {
            MessageType::Indicator(Indicator::NoSignal) if after_data => ended += 1,
            MessageType::Indicator(_) => {}
            MessageType::Data(_) => {
                after_data = true;
                continue;
            }
        }
        after_data = false;
    }
    assert_eq!(ended, theirs.len());

    let mut peer = UdptlSender::new(0, 400);
    let mut session = Session {
        sent: Vec::new(),
        events: Vec::new(),
        pages_wanted: Vec::new(),
        done: false,
    };
    let mut ours: Vec<Millis> = Vec::new();
    let mut last_sequence = None;
    let mut after_data = false;
    let mut now: Millis = 0;
    let mut out = Vec::new();
    let mut next_answer = 0;
    terminal.start(0);
    loop {
        // When the next answer is due: as long after our matching signal as it came after theirs.
        let answer_at = answers
            .get(next_answer)
            .and_then(|(ended, packet)| match *ended {
                0 => Some(packet.millis),
                ended => ours
                    .get(ended - 1)
                    .map(|&our_end| our_end + (packet.millis - theirs[ended - 1])),
            });
        let next = match (terminal.next_deadline(), answer_at) {
            (Some(deadline), Some(answer)) => deadline.min(answer),
            (deadline, answer) => match deadline.or(answer) {
                Some(next) => next,
                None => break,
            },
        };
        now = now.max(next);
        if answer_at.is_some_and(|at| at <= now) {
            let (_, packet) = answers[next_answer];
            next_answer += 1;
            out.clear();
            peer.encode(&packet.ifp, &mut out).unwrap();
            for _ in 0..packet.copies {
                terminal.receive(&out, now).unwrap();
            }
        } else {
            terminal.tick(now);
            out.clear();
            if terminal.poll_transmit(now, &mut out).unwrap() {
                let packet = UdptlPacket::decode(&out).unwrap();
                if last_sequence != Some(packet.sequence) {
                    last_sequence = Some(packet.sequence);
                    match IfpPacket::decode(packet.primary, syntax).unwrap().message {
                        MessageType::Indicator(Indicator::NoSignal) if after_data => {
                            ours.push(now);
                            after_data = false;
                        }
                        MessageType::Indicator(_) => after_data = false,
                        MessageType::Data(_) => after_data = true,
                    }
                    session.sent.push((now, packet.primary.to_vec()));
                }
            }
        }
        while let Some(event) = terminal.poll_event() {
            if let SendingEvent::PageWanted(page) = event {
                session.pages_wanted.push(page);
                assert!(terminal.supply_page(page, &document[page as usize - 1], now));
            }
            session.events.push(event);
        }
    }
    assert_eq!(next_answer, answers.len(), "{case}: every answer went in");
    session.done = terminal.is_done();
    (session, packets)
}

/// Whether `ifp` is a long training indicator: the training check's, or a partial page's after CTC.
fn long_training(ifp: &[u8], syntax: Syntax) -> Option<bool> {
    match IfpPacket::decode(ifp, syntax).unwrap().message {
        MessageType::Indicator(Indicator::NoSignal) => Some(false),
        MessageType::Indicator(
            Indicator::V17LongTraining7200
            | Indicator::V17LongTraining9600
            | Indicator::V17LongTraining12000
            | Indicator::V17LongTraining14400,
        ) => Some(true),
        _ => None,
    }
}

/// Whether `ifp` carries non-ECM data.
fn carries_non_ecm(ifp: &[u8], syntax: Syntax) -> bool {
    IfpPacket::decode(ifp, syntax)
        .unwrap()
        .fields()
        .any(|field| {
            matches!(
                field.field_type,
                FieldType::T4NonEcmData | FieldType::T4NonEcmSignalEnd
            )
        })
}

/// A stream without the training checks' data: non-ECM data after a long training.
fn without_training_checks<'a>(
    stream: impl Iterator<Item = &'a [u8]>,
    syntax: Syntax,
) -> impl Iterator<Item = &'a [u8]> {
    let mut long = false;
    stream.filter(move |ifp| {
        if let Some(training) = long_training(ifp, syntax) {
            long = training;
        }
        !(long && carries_non_ecm(ifp, syntax))
    })
}

/// The data of each training check in a stream.
fn training_checks<'a>(stream: impl Iterator<Item = &'a [u8]>, syntax: Syntax) -> Vec<Vec<u8>> {
    let mut checks = Vec::new();
    let mut check: Option<Vec<u8>> = None;
    for ifp in stream {
        match long_training(ifp, syntax) {
            Some(true) => check = Some(Vec::new()),
            Some(false) => checks.extend(check.take().filter(|data| !data.is_empty())),
            None => {
                if let Some(check) = &mut check {
                    if carries_non_ecm(ifp, syntax) {
                        check.extend(non_ecm_data(std::iter::once(ifp), syntax));
                    }
                }
            }
        }
    }
    checks
}

/// The training indicators in a stream, in order.
fn trainings<'a>(stream: impl Iterator<Item = &'a [u8]>, syntax: Syntax) -> Vec<Indicator> {
    stream
        .filter_map(
            |ifp| match IfpPacket::decode(ifp, syntax).unwrap().message {
                MessageType::Indicator(
                    Indicator::NoSignal | Indicator::Cng | Indicator::V21Preamble,
                ) => None,
                MessageType::Indicator(indicator) => Some(indicator),
                MessageType::Data(_) => None,
            },
        )
        .collect()
}

/// Every high-speed data packet: its modem, and how many octets each field carried.
fn image_packets<'a>(
    stream: impl Iterator<Item = &'a [u8]>,
    syntax: Syntax,
) -> Vec<(DataRate, usize)> {
    stream
        .filter_map(|ifp| {
            let decoded = IfpPacket::decode(ifp, syntax).unwrap();
            match decoded.message {
                MessageType::Data(DataRate::V21) | MessageType::Indicator(_) => None,
                MessageType::Data(rate) => {
                    let octets: usize = decoded
                        .fields()
                        .map(|field| field.data.map_or(0, <[u8]>::len))
                        .sum();
                    Some((rate, octets))
                }
            }
        })
        .collect()
}

/// The non-ECM data in a stream (the training checks and the pages), in order.
fn non_ecm_data<'a>(stream: impl Iterator<Item = &'a [u8]>, syntax: Syntax) -> Vec<u8> {
    let mut data = Vec::new();
    for ifp in stream {
        for field in IfpPacket::decode(ifp, syntax).unwrap().fields() {
            if matches!(
                field.field_type,
                FieldType::T4NonEcmData | FieldType::T4NonEcmSignalEnd
            ) {
                data.extend_from_slice(field.data.unwrap_or_default());
            }
        }
    }
    data
}

/// How long each of a stream's signals lasted, from its first indicator to its end.
fn signal_lengths<'a>(
    stream: impl Iterator<Item = (Millis, &'a [u8])> + Clone,
    syntax: Syntax,
) -> Vec<Millis> {
    let ends = signal_ends(stream.clone(), syntax);
    let mut starts = Vec::new();
    let mut quiet = true;
    for (at, ifp) in stream {
        match IfpPacket::decode(ifp, syntax).unwrap().message {
            MessageType::Indicator(Indicator::NoSignal | Indicator::Cng) => quiet = true,
            MessageType::Indicator(_) | MessageType::Data(_) => {
                if std::mem::take(&mut quiet) {
                    starts.push(at);
                }
            }
        }
    }
    starts
        .iter()
        .zip(&ends)
        .map(|(start, end)| end - start)
        .collect()
}

fn check(case: &str, version: u8, ecm: bool) -> (Session, Vec<Packet>) {
    let syntax = Syntax::for_version(version);
    let (session, packets) = replay(case, version, ecm);
    let ours = || session.sent.iter().map(|(_, ifp)| ifp.as_slice());
    let theirs = || {
        packets
            .iter()
            .filter(|packet| sent_by_sender(packet))
            .map(|packet| packet.ifp.as_slice())
    };
    assert_eq!(
        session.events.last(),
        Some(&SendingEvent::Session(TransmitterEvent::Completed {
            pages: 2
        })),
        "{case}"
    );
    assert!(session.done, "{case}: the terminal is done");
    if case != "v2-ecm-ctc" {
        assert_eq!(
            bursts(ours(), syntax),
            spandsp_sender_bursts(&packets, syntax),
            "{case}: our frames vs spandsp's sender"
        );
        assert_eq!(
            trainings(ours(), syntax),
            spandsp_trainings(&packets, syntax),
            "{case}"
        );
        assert_eq!(
            image_packets(without_training_checks(ours(), syntax), syntax),
            image_packets(without_training_checks(theirs(), syntax), syntax),
            "{case}: image packets of the same size at the same rate"
        );
    }
    assert_eq!(
        non_ecm_data(without_training_checks(ours(), syntax), syntax),
        non_ecm_data(without_training_checks(theirs(), syntax), syntax),
        "{case}: the pages"
    );
    // The training checks: zeros for 1.5 s ± 10% (T.30 §5.3.6.1.3 item 6). Ours are 1.5 s exactly,
    // spandsp's a little longer.
    for (whose, checks) in [
        ("ours", training_checks(ours(), syntax)),
        ("spandsp's", training_checks(theirs(), syntax)),
    ] {
        assert_eq!(checks.len(), 1, "{case}: {whose}");
        assert!(checks[0].iter().all(|&octet| octet == 0), "{case}: {whose}");
        let millis = checks[0].len() as u64 * 8_000 / 14_400;
        assert!(
            (1_350..=1_650).contains(&millis),
            "{case}: {whose} {millis} ms"
        );
        if whose == "ours" {
            assert_eq!(millis, 1_500, "{case}");
        }
    }
    let our_lengths = signal_lengths(
        session.sent.iter().map(|(at, ifp)| (*at, ifp.as_slice())),
        syntax,
    );
    let their_lengths = signal_lengths(
        packets
            .iter()
            .filter(|packet| sent_by_sender(packet))
            .map(|packet| (packet.millis, packet.ifp.as_slice())),
        syntax,
    );
    assert_eq!(our_lengths.len(), their_lengths.len(), "{case}");
    if case != "v2-ecm-ctc" {
        // The last signal is DCN, after which spandsp holds the line 1.2 s before `no-signal`.
        let compared = our_lengths.len() - 1;
        for (index, (ours, theirs)) in our_lengths
            .iter()
            .zip(&their_lengths)
            .take(compared)
            .enumerate()
        {
            // Ours run at the line rate, so never behind spandsp's. Spandsp's run longer: it sends
            // 200 ms of flags before the first ECM frame, and its 20 ms tick gives each FCS
            // indication a slot of its own, which costs about 3% on a whole block and more on the
            // few frames of a retransmission.
            assert!(
                *ours <= theirs + 150 && ours + 500 + theirs / 25 >= *theirs,
                "{case}: signal {index} lasted {ours} ms, spandsp's {theirs} ms"
            );
        }
    }
    (session, packets)
}

#[test]
fn sends_without_ecm_to_spandsp_over_udptl_like_spandsp() {
    for (case, version) in [("v0-no-ecm", 0), ("v2-no-ecm", 2)] {
        let (session, _) = check(case, version, false);
        assert_eq!(session.pages_wanted, [1, 2], "{case}");
    }
}

#[test]
fn sends_ecm_blocks_to_spandsp_over_udptl_like_spandsp() {
    for (case, version) in [
        ("v0-ecm", 0),
        ("v2-ecm", 2),
        ("v2-ecm-mh", 2),
        ("v2-ecm-ppr", 2),
    ] {
        let (session, _) = check(case, version, true);
        assert_eq!(
            session.pages_wanted,
            [1, 2],
            "{case}: each page asked for once"
        );
    }
}

#[test]
fn continues_to_correct_one_rate_slower_than_spandsp() {
    let (session, packets) = check("v2-ecm-ctc", 2, true);
    let syntax = Syntax::Syntax2002;
    let ours = bursts(session.sent.iter().map(|(_, ifp)| ifp.as_slice()), syntax);
    let theirs = spandsp_sender_bursts(&packets, syntax);
    assert_eq!(fcfs(&ours), fcfs(&theirs));
    // The bursts differ only in the CTC's rate: everything else octet for octet.
    for (our_burst, their_burst) in ours.iter().zip(&theirs) {
        for (our_frame, their_frame) in our_burst.iter().zip(their_burst) {
            if Frame::parse(our_frame).unwrap().fcf != Fcf::Ctc {
                assert_eq!(our_frame, their_frame);
            }
        }
    }
    // After the CTC, the partial page trains long at 12 000 bit/s and goes at that rate.
    let our_trainings = trainings(session.sent.iter().map(|(_, ifp)| ifp.as_slice()), syntax);
    assert!(our_trainings.contains(&Indicator::V17LongTraining12000));
    assert!(
        image_packets(session.sent.iter().map(|(_, ifp)| ifp.as_slice()), syntax)
            .iter()
            .any(|&(rate, _)| rate == DataRate::V17At12000)
    );
}
