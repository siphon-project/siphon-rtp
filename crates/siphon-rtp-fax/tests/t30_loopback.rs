//! The transmitter and the receiver of this crate against each other, with ECM, frame by frame on
//! one logical clock, losing chosen FCD frames on the way: the document must arrive as sent, through
//! PPR, CTC and EOR. Both sides are ours, so this is a round trip and not the oracle (the spandsp
//! fixture replays are); it checks that the two procedures agree on the corrections, which no
//! fixture covers in full.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{HashMap, VecDeque};

use siphon_rtp_fax::t30::{
    FcdFrame, Fcf, Frame, Output, PageQuality, Receiver, ReceiverConfig, ReceiverEvent,
    SignallingRate, Transmitter, TransmitterConfig, TransmitterEvent, TransmitterOutput,
};

#[derive(Default)]
struct Session {
    /// The page data the receiver assembled from its blocks.
    received: Vec<Vec<u8>>,
    transmitter_events: Vec<TransmitterEvent>,
    receiver_events: Vec<ReceiverEvent>,
}

/// Feed one frame to the receiver and collect what it answers: frames for the transmitter, events,
/// and the data of a block the moment it is final (it is valid until the next frame).
fn to_receiver(
    receiver: &mut Receiver,
    octets: &[u8],
    now: u64,
    answers: &mut VecDeque<Vec<Vec<u8>>>,
    session: &mut Session,
) {
    receiver.frame(Frame::parse(octets).unwrap(), now);
    drain_receiver(receiver, answers, session);
}

fn drain_receiver(
    receiver: &mut Receiver,
    answers: &mut VecDeque<Vec<Vec<u8>>>,
    session: &mut Session,
) {
    while let Some(output) = receiver.poll() {
        match output {
            Output::SendFrames(frames) => answers.push_back(frames),
            Output::Event(event) => {
                if let ReceiverEvent::BlockReceived { page, .. } = event {
                    let page = page as usize;
                    if session.received.len() < page {
                        session.received.resize(page, Vec::new());
                    }
                    session.received[page - 1].extend_from_slice(receiver.block_data());
                }
                session.receiver_events.push(event);
            }
            Output::Ced(_) => {}
        }
    }
}

/// Run a session sending `pages`; `lose(page, block, frame, sent_before)` says whether a sending of
/// an FCD frame gets lost.
fn run(pages: &[Vec<u8>], mut lose: impl FnMut(u32, u8, u8, u32) -> bool) -> Session {
    let mut transmitter = Transmitter::new(TransmitterConfig {
        local_ident: "0001".into(),
        pages: pages.len() as u32,
        ..TransmitterConfig::default()
    })
    .unwrap();
    let mut receiver = Receiver::new(ReceiverConfig {
        local_ident: "0002".into(),
        send_ced: false,
        ..ReceiverConfig::default()
    })
    .unwrap();
    let mut session = Session::default();
    let mut answers: VecDeque<Vec<Vec<u8>>> = VecDeque::new();
    let mut sendings: HashMap<(u32, u8, u8), u32> = HashMap::new();
    let mut offset = 0;
    let mut now = 0;
    receiver.start(now);
    transmitter.start(now);
    drain_receiver(&mut receiver, &mut answers, &mut session);

    for _ in 0..100_000 {
        if transmitter.is_done() && receiver.is_done() {
            break;
        }
        let mut progressed = false;
        while let Some(output) = transmitter.poll() {
            progressed = true;
            now += 10;
            match output {
                TransmitterOutput::SendFrames(frames) => {
                    for octets in &frames {
                        to_receiver(&mut receiver, octets, now, &mut answers, &mut session);
                    }
                    transmitter.transmitted(now);
                }
                TransmitterOutput::Training(rate) => {
                    // 1.5 s of zeros at the rate (T.30 §5.3.6.1.3).
                    let zeros = vec![0u8; (rate.bit_rate() as usize) * 3 / 16];
                    receiver.image_data(&zeros, now);
                    now += 1_500;
                    receiver.image_end(now);
                    drain_receiver(&mut receiver, &mut answers, &mut session);
                    transmitter.transmitted(now);
                }
                TransmitterOutput::LoadBlock { page, block } => {
                    if block == 0 {
                        offset = 0;
                    }
                    offset += transmitter.load_block(&pages[page as usize - 1][offset..], now);
                }
                TransmitterOutput::Block { page, block, .. } => {
                    let frames: Vec<Vec<u8>> =
                        transmitter.block_frames().map(<[u8]>::to_vec).collect();
                    for octets in &frames {
                        now += 5;
                        let frame = Frame::parse(octets).unwrap();
                        if frame.fcf == Fcf::Fcd {
                            let number = FcdFrame::parse(frame.fif).unwrap().number;
                            let sent = sendings.entry((page, block, number)).or_insert(0);
                            let lost = lose(page, block, number, *sent);
                            *sent += 1;
                            if lost {
                                continue;
                            }
                        }
                        to_receiver(&mut receiver, octets, now, &mut answers, &mut session);
                    }
                    transmitter.block_sent(now);
                }
                TransmitterOutput::Page { .. } => panic!("a page without ECM"),
                TransmitterOutput::Event(event) => session.transmitter_events.push(event),
                TransmitterOutput::Cng => {}
            }
        }
        while let Some(frames) = answers.pop_front() {
            progressed = true;
            now += 10;
            for octets in &frames {
                transmitter.carrier(now);
                transmitter.frame(Frame::parse(octets).unwrap(), now);
            }
            receiver.transmitted(now);
            drain_receiver(&mut receiver, &mut answers, &mut session);
        }
        if !progressed {
            let next = [transmitter.next_deadline(), receiver.next_deadline()]
                .into_iter()
                .flatten()
                .min()
                .expect("a stalled session runs a timer");
            now = now.max(next);
            transmitter.tick(now);
            receiver.tick(now);
            drain_receiver(&mut receiver, &mut answers, &mut session);
        }
    }
    assert!(
        transmitter.is_done() && receiver.is_done(),
        "the session ended"
    );
    session
}

/// Two pages: one of two blocks (the second short), one of a single short block.
fn document() -> Vec<Vec<u8>> {
    vec![
        (0..70_000u32).map(|octet| (octet * 7 + 1) as u8).collect(),
        (0..1_000u32).map(|octet| (octet * 13 + 5) as u8).collect(),
    ]
}

fn page_responses(session: &Session) -> Vec<(u32, Fcf)> {
    session
        .transmitter_events
        .iter()
        .filter_map(|event| match event {
            TransmitterEvent::PageResponse { page, response } => Some((*page, *response)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_clean_ecm_session_delivers_the_document() {
    let pages = document();
    let session = run(&pages, |_, _, _, _| false);
    assert_eq!(session.received, pages);
    assert_eq!(
        session.transmitter_events.last(),
        Some(&TransmitterEvent::Completed { pages: 2 })
    );
    assert_eq!(
        session.receiver_events.last(),
        Some(&ReceiverEvent::Completed { pages: 2 })
    );
}

#[test]
fn frames_lost_once_or_twice_are_corrected_with_ppr() {
    let pages = document();
    let session = run(&pages, |page, block, frame, sent| {
        matches!(
            (page, block, frame),
            (1, 0, 0 | 100 | 255) | (1, 1, 3) | (2, 0, 1)
        ) && sent < 2
    });
    assert_eq!(session.received, pages);
    assert_eq!(page_responses(&session), [(1, Fcf::Mcf), (2, Fcf::Mcf)]);
    assert_eq!(
        session.receiver_events.last(),
        Some(&ReceiverEvent::Completed { pages: 2 })
    );
}

#[test]
fn a_frame_lost_five_times_is_corrected_after_ctc_at_a_slower_rate() {
    let pages = document();
    let session = run(&pages, |page, block, frame, sent| {
        (page, block, frame) == (1, 0, 3) && sent < 5
    });
    assert_eq!(session.received, pages);
    assert!(session
        .receiver_events
        .contains(&ReceiverEvent::ContinueToCorrect(
            SignallingRate::V17At12000
        )));
    assert_eq!(
        session.transmitter_events.last(),
        Some(&TransmitterEvent::Completed { pages: 2 })
    );
}

#[test]
fn a_frame_that_never_arrives_is_given_up_with_eor_and_the_document_goes_on() {
    let pages = document();
    let session = run(&pages, |page, block, frame, _| {
        (page, block, frame) == (1, 0, 3)
    });
    let mut expected = pages[0].clone();
    // Frame 3 of the first block is left out of the page.
    expected.drain(3 * 256..4 * 256);
    assert_eq!(session.received[0], expected);
    assert_eq!(session.received[1], pages[1]);
    assert_eq!(page_responses(&session), [(1, Fcf::Err), (2, Fcf::Mcf)]);
    assert!(session
        .receiver_events
        .contains(&ReceiverEvent::PageResponse {
            page: 1,
            quality: PageQuality::Bad
        }));
    assert_eq!(
        session.transmitter_events.last(),
        Some(&TransmitterEvent::Completed { pages: 1 })
    );
}
