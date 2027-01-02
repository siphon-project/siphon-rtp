//! The receiving terminal against spandsp's T.38 sender, over UDPTL: the sender's half of each
//! fixture session is encoded into datagrams (every logged copy sent) and fed to
//! [`ReceivingTerminal`] at the logged times, and the datagrams the terminal sends back must carry
//! spandsp's own receiver's answers, octet for octet, at about the times spandsp sent them.
//!
//! In the loss sessions the packets the log marks as lost on the way never arrive, without UDPTL
//! redundancy, so the gap is real: the terminal has to ask for the frames again as spandsp did.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{bursts, check_responses, fcfs, read_log, sent_fcd_data, spandsp_bursts, Packet};
use siphon_rtp_fax::t30::receiver::Millis;
use siphon_rtp_fax::t30::{Fcf, PageQuality, ReceiverConfig, ReceiverEvent};
use siphon_rtp_fax::terminal::{LinkConfig, PageData, ReceivingConfig, ReceivingTerminal};
use siphon_rtp_fax::{IfpPacket, Indicator, MessageType, Syntax, UdptlPacket, UdptlSender};

#[derive(Default)]
struct Session {
    /// Every IFP packet the terminal sent, with its send time (repeats once).
    sent: Vec<(Millis, Vec<u8>)>,
    events: Vec<ReceiverEvent>,
    /// Page data in the order it reached the caller.
    document: Vec<u8>,
    /// Non-ECM page data, per page.
    page_octets: Vec<usize>,
    done: bool,
}

struct Replay {
    case: &'static str,
    version: u8,
    /// The sender's UDPTL redundancy depth.
    redundancy: usize,
    /// Datagrams of the sender's to drop, by index among its datagrams.
    drop: fn(usize) -> bool,
}

impl Replay {
    fn new(case: &'static str, version: u8, redundancy: usize) -> Self {
        Self {
            case,
            version,
            redundancy,
            drop: |_| false,
        }
    }

    fn syntax(&self) -> Syntax {
        Syntax::for_version(self.version)
    }
}

/// Send everything the terminal has due up to `until`.
fn run(terminal: &mut ReceivingTerminal, session: &mut Session, until: Millis) {
    let mut out = Vec::new();
    let mut last: Option<u16> = None;
    while let Some(deadline) = terminal
        .next_deadline()
        .filter(|&deadline| deadline <= until)
    {
        terminal.tick(deadline);
        out.clear();
        if terminal.poll_transmit(deadline, &mut out).unwrap() {
            let packet = UdptlPacket::decode(&out).unwrap();
            if last != Some(packet.sequence) {
                session.sent.push((deadline, packet.primary.to_vec()));
            }
            last = Some(packet.sequence);
        }
        while let Some(event) = terminal.poll_event() {
            session.events.push(event);
        }
    }
}

fn replay(replay: &Replay) -> (Session, Vec<Packet>) {
    let packets = read_log(replay.case);
    let mut terminal = ReceivingTerminal::new(ReceivingConfig {
        link: LinkConfig {
            version: replay.version,
            redundancy: 0,
            max_datagram: 400,
        },
        receiver: ReceiverConfig {
            local_ident: "0002".into(),
            ..ReceiverConfig::default()
        },
    })
    .unwrap();
    let mut peer = UdptlSender::new(replay.redundancy, 400);
    let mut session = Session::default();
    terminal.start(0);
    let mut datagram = Vec::new();
    for (index, packet) in packets
        .iter()
        .filter(|packet| packet.side.eq_ignore_ascii_case(&'A'))
        .enumerate()
    {
        run(&mut terminal, &mut session, packet.millis);
        datagram.clear();
        peer.encode(&packet.ifp, &mut datagram).unwrap();
        if packet.side == 'a' || (replay.drop)(index) {
            continue;
        }
        let mut page_ended = false;
        for _ in 0..packet.copies {
            terminal
                .receive(&datagram, packet.millis, |data| match data {
                    PageData::Data(octets) => {
                        session.document.extend_from_slice(octets);
                        if let Some(page) = session.page_octets.last_mut() {
                            *page += octets.len();
                        }
                    }
                    PageData::PageEnded => page_ended = true,
                })
                .unwrap();
        }
        if page_ended {
            // The page's copy quality is the T.4 decoder's call; these pages are clean.
            terminal.page_complete(PageQuality::Good, packet.millis);
        }
        while let Some(event) = terminal.poll_event() {
            if let ReceiverEvent::PageStarted(_) = event {
                session.page_octets.push(0);
            }
            session.events.push(event);
        }
    }
    let end = packets.last().unwrap().millis + 10_000;
    run(&mut terminal, &mut session, end);
    session.done = terminal.is_done();
    (session, packets)
}

/// When each burst started (its preamble) and when its signal ended (its FCS-OK-sig-end).
fn burst_times(
    sent: impl Iterator<Item = (Millis, Vec<u8>)>,
    syntax: Syntax,
) -> Vec<(Millis, Millis)> {
    let mut times = Vec::new();
    let mut start = None;
    for (at, ifp) in sent {
        let decoded = IfpPacket::decode(&ifp, syntax).unwrap();
        match decoded.message {
            MessageType::Indicator(Indicator::V21Preamble) => start = Some(at),
            MessageType::Indicator(_) => {}
            MessageType::Data(_) => {
                if decoded
                    .fields()
                    .any(|field| field.field_type == siphon_rtp_fax::FieldType::HdlcFcsOkSignalEnd)
                {
                    times.push((start.take().unwrap(), at));
                }
            }
        }
    }
    times
}

/// Our datagrams carry spandsp's receiver's answers, each burst starting close to when spandsp's
/// did and lasting about as long.
///
/// We answer as soon as the command's signal has ended; spandsp waits about 100 ms. T.30 asks for
/// a 75 ± 20 ms pause only where one station changes modulation within its own transmission (DCS
/// to TCF, RTC to MPS), not before a response, so both are right. Our bursts also run two slots
/// longer per frame: we count the FCS octets the far modem has to send before FCS-OK means
/// anything, where spandsp reports FCS-OK right after the last data octet. Our DIS offers other
/// capabilities than spandsp's, so the first burst's length is not compared.
fn check_wire(replay: &Replay, session: &Session, packets: &[Packet]) {
    let syntax = replay.syntax();
    let ours = bursts(session.sent.iter().map(|(_, ifp)| ifp.as_slice()), syntax);
    let theirs = spandsp_bursts(packets, syntax);
    check_responses(replay.case, &ours, &theirs);
    let our_times = burst_times(session.sent.iter().cloned(), syntax);
    let their_times = burst_times(
        packets
            .iter()
            .filter(|packet| packet.side == 'B')
            .map(|packet| (packet.millis, packet.ifp.clone())),
        syntax,
    );
    assert_eq!(our_times.len(), their_times.len(), "{}", replay.case);
    for (index, (ours, theirs)) in our_times.iter().zip(&their_times).enumerate() {
        let start = ours.0.abs_diff(theirs.0);
        let length = (ours.1 - ours.0).abs_diff(theirs.1 - theirs.0);
        assert!(
            start <= 150 && (index == 0 || length <= 60),
            "{}: burst {index} {:?} ours vs {:?} spandsp's",
            replay.case,
            ours,
            theirs
        );
    }
}

fn check_completed(replay: &Replay, session: &Session) {
    assert_eq!(
        session.events.last(),
        Some(&ReceiverEvent::Completed { pages: 2 }),
        "{}",
        replay.case
    );
    assert!(session.done, "{}: the terminal is done", replay.case);
}

#[test]
fn receives_spandsp_non_ecm_sessions_over_udptl_like_spandsp() {
    for case in [
        Replay::new("v0-no-ecm", 0, 2),
        Replay::new("v2-no-ecm", 2, 2),
    ] {
        let (session, packets) = replay(&case);
        check_wire(&case, &session, &packets);
        check_completed(&case, &session);
        assert_eq!(session.page_octets.len(), 2, "{}", case.case);
        assert!(session.page_octets.iter().all(|&octets| octets > 10_000));
    }
}

#[test]
fn receives_spandsp_ecm_sessions_over_udptl_like_spandsp() {
    for case in [
        Replay::new("v0-ecm", 0, 2),
        Replay::new("v2-ecm", 2, 2),
        Replay::new("v2-ecm-mh", 2, 2),
    ] {
        let (session, packets) = replay(&case);
        check_wire(&case, &session, &packets);
        check_completed(&case, &session);
        assert_eq!(
            session.document,
            sent_fcd_data(&packets, case.syntax()),
            "{}: the document is the FCD data the sender sent",
            case.case
        );
    }
}

#[test]
fn asks_for_frames_udptl_lost_for_good_like_spandsp() {
    let (clean, _) = replay(&Replay::new("v2-ecm", 2, 2));
    for case in [
        Replay::new("v2-ecm-ppr", 2, 0),
        Replay::new("v2-ecm-ctc", 2, 0),
    ] {
        let (session, packets) = replay(&case);
        check_wire(&case, &session, &packets);
        check_completed(&case, &session);
        assert_eq!(
            session.document, clean.document,
            "{}: the corrected document is the clean session's",
            case.case
        );
    }
}

#[test]
fn udptl_redundancy_recovers_lost_datagrams_without_a_ppr() {
    // Every seventh datagram of the sender's lost; redundancy 2 carries each in the next two.
    let case = Replay {
        drop: |index| index % 7 == 3,
        ..Replay::new("v2-ecm", 2, 2)
    };
    let (session, packets) = replay(&case);
    check_wire(&case, &session, &packets);
    check_completed(&case, &session);
    let ours = bursts(
        session.sent.iter().map(|(_, ifp)| ifp.as_slice()),
        case.syntax(),
    );
    assert!(!fcfs(&ours).iter().flatten().any(|&fcf| fcf == Fcf::Ppr));
    assert_eq!(session.document, sent_fcd_data(&packets, case.syntax()));
}

#[test]
fn a_datagram_lost_mid_frame_makes_that_frame_bad_and_it_is_asked_for_again() {
    // Sequence 96 is the middle of frame 0 of the first block (94 carries its header, 99 the
    // block's end): lost without redundancy, the frame arrives short and must not be kept.
    const MIDDLE_OF_FRAME_0: usize = 96;
    let case = Replay {
        drop: |index| index == MIDDLE_OF_FRAME_0,
        ..Replay::new("v2-ecm", 2, 0)
    };
    let (session, packets) = replay(&case);
    let lost = &packets
        .iter()
        .filter(|packet| packet.side == 'A')
        .nth(MIDDLE_OF_FRAME_0)
        .unwrap()
        .ifp;
    assert!(
        !lost.windows(3).any(|window| window == [0xFF, 0xC0, 0x60]),
        "the lost datagram carries no frame header"
    );
    let ours = bursts(
        session.sent.iter().map(|(_, ifp)| ifp.as_slice()),
        case.syntax(),
    );
    let ppr = ours
        .iter()
        .flatten()
        .find(|octets| octets[2] == 0x3D)
        .expect("a PPR for the first block");
    // The map flags frame 0 alone (T.30 A.4.1, first frame in the first bit as sent).
    assert_eq!(ppr[3], 0x80, "{ppr:02x?}");
    assert!(ppr[4..].iter().all(|&octet| octet == 0), "{ppr:02x?}");
}
