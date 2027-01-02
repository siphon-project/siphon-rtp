//! `fax_send` on an engine-answered or engine-originated single-leg call, over the UDP-loopback
//! datapath.
//!
//! The far end is a live T.38 fax receiver (the fax crate's receiving terminal, run in real time on
//! its own UDP socket, its pages decoded as they arrive): the engine's sending terminal is checked
//! against it end to end: the switch from audio keeps the call, the events arrive in order, and
//! the rows the receiver decodes are the rows in the file. Whether the terminals interoperate with
//! another implementation is the fax crate's own test, against spandsp's sessions.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use siphon_rtp_codec::g711::ulaw_to_linear;
use siphon_rtp_fax::t30::{Coding, PageQuality, ReceiverConfig, ReceiverEvent};
use siphon_rtp_fax::t4::PageDecoder;
use siphon_rtp_fax::terminal::{LinkConfig, PageData, ReceivingConfig, ReceivingTerminal};
use siphon_rtp_proto::{
    CmdResult, Command, Event, FaxCompression, FaxDirection, FaxFailReason, FaxPageResult,
    FaxTransport, ProfileFlags,
};
use tokio::net::UdpSocket;
use tokio::time::{timeout, Instant};

#[path = "common/fax.rs"]
mod fax;

use fax::*;

impl Rig {
    async fn arm_send(&self, path: &Path) -> String {
        match self.send(fax_send(path)).await {
            CmdResult::Ok {
                fax_id: Some(fax_id),
                ..
            } => fax_id,
            other => panic!("fax_send refused: {other:?}"),
        }
    }

    /// The source document written into the rig's directory.
    fn document(&self, name: &str) -> std::path::PathBuf {
        let path = self.directory.join(name);
        std::fs::write(&path, source_document(&source_rows())).unwrap();
        path
    }
}

/// One 20 ms PCMU frame the engine sent on the audio leg: its RTP timestamp (RFC 3550 §5.1, the
/// 8 kHz sample clock) and whether it carries CNG's tone.
struct AudioFrame {
    timestamp: u32,
    tone: bool,
}

/// The power of `frequency` in `samples` at 8 kHz (the Goertzel recurrence).
fn goertzel_power(samples: &[f64], frequency: f64) -> f64 {
    let coefficient = 2.0 * (2.0 * std::f64::consts::PI * frequency / 8000.0).cos();
    let (mut previous, mut before) = (0.0, 0.0);
    for &sample in samples {
        let current = sample + coefficient * previous - before;
        before = previous;
        previous = current;
    }
    previous * previous + before * before - coefficient * previous * before
}

/// A PCMU frame out of an RTP packet, or `None` for anything else (RTCP, comfort noise).
fn audio_frame(packet: &[u8]) -> Option<AudioFrame> {
    if packet.len() < 12 || packet[0] >> 6 != 2 || packet[1] & 0x7f != 0 {
        return None;
    }
    let mut offset = 12 + usize::from(packet[0] & 0x0f) * 4;
    if packet[0] & 0x10 != 0 {
        let words = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        offset += 4 + usize::from(words) * 4;
    }
    let samples: Vec<f64> = packet[offset..]
        .iter()
        .map(|&octet| f64::from(ulaw_to_linear(octet)))
        .collect();
    let energy: f64 = samples.iter().map(|sample| sample * sample).sum();
    // A whole frame of one sinusoid puts all its energy in its own bin: 1100 Hz is bin 22 of a
    // 160-sample frame, so nearly all of a CNG frame's energy is there (T.30 §4.2: 1100 Hz ± 38 Hz).
    let loud = energy / samples.len() as f64 > 100.0 * 100.0;
    let share = goertzel_power(&samples, 1100.0) / (energy * samples.len() as f64 / 2.0);
    Some(AudioFrame {
        timestamp: u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]),
        tone: loud && share > 0.8,
    })
}

/// Every PCMU frame that reaches `socket` in the next `for_ms`.
async fn audio_frames(socket: &UdpSocket, for_ms: u64) -> Vec<AudioFrame> {
    let deadline = Instant::now() + Duration::from_millis(for_ms);
    let mut frames = Vec::new();
    let mut buffer = vec![0u8; 2048];
    while let Ok(arrived) = tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await {
        let (length, _) = arrived.unwrap();
        frames.extend(audio_frame(&buffer[..length]));
    }
    frames
}

/// The tone bursts in `frames`, as (first sample, one past the last) on the RTP clock, relative to
/// the first frame.
fn tone_bursts(frames: &[AudioFrame]) -> Vec<(u32, u32)> {
    let Some(first) = frames.first() else {
        return Vec::new();
    };
    let mut tones: Vec<u32> = frames
        .iter()
        .filter(|frame| frame.tone)
        .map(|frame| frame.timestamp.wrapping_sub(first.timestamp))
        .collect();
    tones.sort_unstable();
    let mut bursts: Vec<(u32, u32)> = Vec::new();
    for start in tones {
        match bursts.last_mut() {
            Some((_, end)) if *end == start => *end = start + 160,
            _ => bursts.push((start, start + 160)),
        }
    }
    bursts
}

/// The call's events that are waiting now, after a moment for the last to arrive.
async fn waiting_events(rig: &mut Rig) -> Vec<Event> {
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut events = Vec::new();
    while let Ok(event) = rig.events.try_recv() {
        events.push(event);
    }
    events
}

fn assert_no_play_finished(events: &[Event]) {
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::PlayFinished { .. })),
        "CNG is the engine's own: no play_finished for it, got {events:?}"
    );
}

fn fax_send(path: &Path) -> Command {
    Command::FaxSend {
        call_id: CALL.into(),
        from_tag: FROM_TAG.into(),
        path: path.display().to_string(),
        local_station_id: Some("0001".into()),
        ecm: None,
        max_rate_bps: None,
        sip_call_id: Some(SIP_CALL_ID.into()),
    }
}

/// What the receiving fax machine got: each page's decoded rows, and whether it finished whole.
struct Received {
    pages: Vec<Vec<Vec<u8>>>,
    completed: bool,
}

/// Decode a page's data as the receiver got it.
fn rows_of(coding: Coding, data: &[u8]) -> Vec<Vec<u8>> {
    let mut decoder = PageDecoder::new(coding, WIDTH).unwrap();
    let mut rows = Vec::new();
    decoder
        .push(data, &mut |row| rows.push(row.to_vec()))
        .unwrap();
    decoder.finish(&mut |row| rows.push(row.to_vec())).unwrap();
    rows
}

/// Run the receiving fax machine on `socket` against `engine` until it is done.
async fn receive_fax(socket: &UdpSocket, engine: SocketAddr, ecm: bool) -> Received {
    let mut terminal = ReceivingTerminal::new(ReceivingConfig {
        link: LinkConfig {
            version: 2,
            redundancy: 2,
            max_datagram: 400,
        },
        receiver: ReceiverConfig {
            local_ident: "0002".into(),
            ecm,
            ..ReceiverConfig::default()
        },
    })
    .unwrap();
    let mut received = Received {
        pages: Vec::new(),
        completed: false,
    };
    let mut coding = Coding::Mh;
    let mut page = Vec::new();
    let mut out = Vec::new();
    let mut buffer = vec![0u8; 2048];
    let start = Instant::now();
    let now = || u64::try_from(start.elapsed().as_millis()).unwrap();
    terminal.start(now());
    while !terminal.is_done() {
        loop {
            out.clear();
            if !terminal.poll_transmit(now(), &mut out).unwrap() {
                break;
            }
            socket.send_to(&out, engine).await.unwrap();
        }
        take_events(&mut terminal, &mut received, &mut coding, &mut page, ecm);
        let wait = terminal
            .next_deadline()
            .map_or(Duration::from_millis(100), |at| {
                Duration::from_millis(at.saturating_sub(now()))
            });
        tokio::select! {
            arrived = socket.recv_from(&mut buffer) => {
                let (length, _) = arrived.unwrap();
                let mut ended = false;
                terminal
                    .receive(&buffer[..length], now(), |data| match data {
                        PageData::Data(bytes) => page.extend_from_slice(bytes),
                        PageData::PageEnded => ended = true,
                    })
                    .unwrap();
                if ended {
                    received.pages.push(rows_of(coding, &page));
                    page.clear();
                    terminal.page_complete(PageQuality::Good, now());
                }
            }
            () = tokio::time::sleep(wait) => terminal.tick(now()),
        }
        assert!(
            start.elapsed() < Duration::from_secs(90),
            "the session ran too long"
        );
    }
    // The DCN that ends the session also ends the loop: its events are still waiting.
    take_events(&mut terminal, &mut received, &mut coding, &mut page, ecm);
    received
}

fn take_events(
    terminal: &mut ReceivingTerminal,
    received: &mut Received,
    coding: &mut Coding,
    page: &mut Vec<u8>,
    ecm: bool,
) {
    while let Some(event) = terminal.poll_event() {
        match event {
            ReceiverEvent::Negotiated(negotiated) => *coding = negotiated.coding,
            // With ECM the page's data is whole once the receiver has answered it.
            ReceiverEvent::PageResponse { .. } if ecm => {
                received.pages.push(rows_of(*coding, page));
                page.clear();
            }
            ReceiverEvent::Completed { .. } => received.completed = true,
            _ => {}
        }
    }
}

async fn send_over_t38(ecm: bool) {
    let mut rig = Rig::new(if ecm { "send-ecm" } else { "send-no-ecm" }).await;
    let _audio = rig.answered_call().await;
    let path = rig.document("out.tif");
    let fax_id = rig.arm_send(&path).await;
    // The far gateway hears the call is fax and re-offers T.38.
    let far = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let switched = rig.answer_local(t38_sdp(far.local_addr().unwrap())).await;
    let (engine_image, _) = image_answer(&switched);
    match rig.next_fax_event().await {
        Event::FaxTransportChanged {
            fax_id: id,
            transport,
            ..
        } => {
            assert_eq!(id, fax_id);
            assert_eq!(transport, FaxTransport::T38);
        }
        other => panic!("expected the switch, got {other:?}"),
    }
    let received = receive_fax(&far, engine_image, ecm).await;
    assert!(received.completed);
    assert_eq!(received.pages, [source_rows()]);
    match rig.next_fax_event().await {
        Event::FaxPage {
            page,
            direction,
            sip_call_id,
            ..
        } => {
            assert_eq!(direction, FaxDirection::Send);
            assert_eq!(sip_call_id.as_deref(), Some(SIP_CALL_ID));
            assert_eq!(page.page, 1);
            assert_eq!(page.lines, LINES);
            assert_eq!(page.result, FaxPageResult::Confirmed);
            let expected = if ecm {
                FaxCompression::Mmr
            } else {
                FaxCompression::Mr
            };
            assert_eq!(page.compression, expected);
        }
        other => panic!("expected the page, got {other:?}"),
    }
    match rig.next_fax_event().await {
        Event::FaxCompleted {
            fax_id: id,
            direction,
            path: sent,
            pages,
            remote_station_id,
            ecm: ran_ecm,
            ..
        } => {
            assert_eq!(id, fax_id);
            assert_eq!(direction, FaxDirection::Send);
            assert_eq!(sent, path.display().to_string());
            assert_eq!(pages.len(), 1);
            assert_eq!(remote_station_id.as_deref(), Some("0002"));
            assert_eq!(ran_ecm, ecm);
        }
        other => panic!("expected completion, got {other:?}"),
    }
    // The source is the controller's: sending leaves it where it was.
    assert!(path.exists());
    match rig
        .send(Command::Query {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            to_tag: None,
        })
        .await
    {
        CmdResult::Ok { fax, .. } => assert_eq!(fax, None),
        other => panic!("query: {other:?}"),
    }
    let deleted = rig
        .send(Command::Delete {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            to_tag: None,
        })
        .await;
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
    assert!(rig.engine.udptl().terminals().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fax_goes_out_with_ecm_after_a_switch_to_t38() {
    send_over_t38(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fax_goes_out_without_ecm_after_a_switch_to_t38() {
    send_over_t38(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_that_cannot_be_sent_is_refused_at_the_verb() {
    let rig = Rig::new("send-refusals").await;
    let _audio = rig.answered_call().await;
    let refusal = |result: CmdResult| match result {
        CmdResult::Error { reason } => reason,
        other => panic!("refused, got {other:?}"),
    };
    let reason = refusal(rig.send(fax_send(Path::new("relative.tif"))).await);
    assert!(reason.starts_with("fax_send: fax-bad-path:"), "{reason}");
    let missing = rig.directory.join("missing.tif");
    let reason = refusal(rig.send(fax_send(&missing)).await);
    assert!(reason.starts_with("fax_send: fax-bad-path:"), "{reason}");
    // Not a regular file: a directory, and a device that never ends.
    let reason = refusal(rig.send(fax_send(&rig.directory)).await);
    assert!(reason.starts_with("fax_send: fax-bad-path:"), "{reason}");
    let reason = refusal(rig.send(fax_send(Path::new("/dev/zero"))).await);
    assert!(reason.starts_with("fax_send: fax-bad-path:"), "{reason}");
    // One byte over the 16 MiB the engine reads (sparse, so it costs no disk).
    let huge = rig.directory.join("huge.tif");
    std::fs::File::create(&huge)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    let reason = refusal(rig.send(fax_send(&huge)).await);
    assert!(reason.starts_with("fax_send: fax-bad-tiff:"), "{reason}");
    assert!(reason.contains("over the"), "{reason}");
    let not_tiff = rig.directory.join("not.tif");
    std::fs::write(&not_tiff, b"%PDF-1.7 not a fax").unwrap();
    let reason = refusal(rig.send(fax_send(&not_tiff)).await);
    assert!(reason.starts_with("fax_send: fax-bad-tiff:"), "{reason}");
    let path = rig.document("out.tif");
    let mut bad_station = fax_send(&path);
    if let Command::FaxSend {
        local_station_id, ..
    } = &mut bad_station
    {
        *local_station_id = Some("not digits".into());
    }
    let reason = refusal(rig.send(bad_station).await);
    assert!(
        reason.starts_with("fax_send: fax-bad-station-id:"),
        "{reason}"
    );
    let _ = rig.arm_send(&path).await;
    let reason = refusal(rig.send(fax_send(&path)).await);
    assert!(
        reason.starts_with("fax_send: fax-already-armed:"),
        "{reason}"
    );
    // One fax at a time, whichever way it goes.
    let reason = refusal(
        rig.send(Command::FaxReceive {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            path: rig.directory.join("in.tif").display().to_string(),
            local_station_id: None,
            ecm: None,
            max_rate_bps: None,
            sip_call_id: None,
        })
        .await,
    );
    assert!(
        reason.starts_with("fax_receive: fax-already-armed:"),
        "{reason}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_before_the_switch_fails_the_send_and_leaves_the_file_alone() {
    let mut rig = Rig::new("send-stop").await;
    let _audio = rig.answered_call().await;
    let path = rig.document("out.tif");
    let fax_id = rig.arm_send(&path).await;
    let stopped = rig
        .send(Command::FaxStop {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            fax_id: fax_id.clone(),
        })
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    match rig.next_fax_event().await {
        Event::FaxFailed {
            fax_id: id,
            direction,
            reason,
            pages_transferred,
            partial_path,
            ..
        } => {
            assert_eq!(id, fax_id);
            assert_eq!(direction, FaxDirection::Send);
            assert_eq!(reason, FaxFailReason::Stopped);
            assert_eq!(pages_transferred, 0);
            assert_eq!(partial_path, None);
        }
        other => panic!("expected the failure, got {other:?}"),
    }
    assert!(path.exists());
    // Armed again, then the call ends.
    let fax_id = rig.arm_send(&path).await;
    let deleted = rig
        .send(Command::Delete {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            to_tag: None,
        })
        .await;
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
    match rig.next_fax_event().await {
        Event::FaxFailed {
            fax_id: id, reason, ..
        } => {
            assert_eq!(id, fax_id);
            assert_eq!(reason, FaxFailReason::CallEnded);
        }
        other => panic!("expected the failure, got {other:?}"),
    }
    assert!(path.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_mid_send_stops_the_terminal_and_reports_call_ended() {
    let mut rig = Rig::new("send-delete-mid").await;
    let _audio = rig.answered_call().await;
    let path = rig.document("out.tif");
    let fax_id = rig.arm_send(&path).await;
    let far = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let switched = rig.answer_local(t38_sdp(far.local_addr().unwrap())).await;
    let _ = image_answer(&switched);
    // The engine calls first (CNG, T.30 §5.2): once it is heard, the session is running.
    let mut buffer = vec![0u8; 2048];
    timeout(Duration::from_secs(10), far.recv_from(&mut buffer))
        .await
        .expect("the engine's first datagram")
        .unwrap();
    match rig
        .send(Command::Query {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            to_tag: None,
        })
        .await
    {
        CmdResult::Ok {
            fax: Some(status), ..
        } => {
            assert_eq!(status.direction, FaxDirection::Send);
            assert_eq!(status.transport, Some(FaxTransport::T38));
        }
        other => panic!("query: {other:?}"),
    }
    let deleted = rig
        .send(Command::Delete {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            to_tag: None,
        })
        .await;
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
    loop {
        match rig.next_fax_event().await {
            Event::FaxTransportChanged { .. } => {}
            Event::FaxFailed {
                fax_id: id,
                reason,
                direction,
                ..
            } => {
                assert_eq!(id, fax_id);
                assert_eq!(reason, FaxFailReason::CallEnded);
                assert_eq!(direction, FaxDirection::Send);
                break;
            }
            other => panic!("expected the failure, got {other:?}"),
        }
    }
    assert!(rig.engine.udptl().terminals().is_empty());
    assert!(path.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_engine_originated_call_sends_once_answered() {
    let mut rig = Rig::new("send-offer-local").await;
    let offered = rig
        .send(Command::OfferLocal {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            profile: ProfileFlags::default(),
        })
        .await;
    assert!(
        matches!(offered, CmdResult::Ok { sdp: Some(_), .. }),
        "{offered:?}"
    );
    let path = rig.document("out.tif");
    // Not before the callee has answered.
    let early = rig.send(fax_send(&path)).await;
    assert!(
        matches!(&early, CmdResult::Error { reason } if reason.starts_with("fax_send: fax-not-answered:")),
        "{early:?}"
    );
    let callee = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let answered = rig
        .send(Command::Answer {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            to_tag: "callee".into(),
            sdp: audio_sdp(callee.local_addr().unwrap()).replace("a=rtcp-mux\r\n", ""),
            profile: ProfileFlags::default(),
            association: None,
        })
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    let fax_id = rig.arm_send(&path).await;
    // The engine called, so it is the one that sends CNG, toward the callee.
    assert!(
        audio_frames(&callee, 1000)
            .await
            .iter()
            .any(|frame| frame.tone),
        "CNG toward the callee"
    );
    // The callee's gateway re-offers T.38, delivered as `answer_local`.
    let far = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let switched = rig.answer_local(t38_sdp(far.local_addr().unwrap())).await;
    let (engine_image, _) = image_answer(&switched);
    let received = receive_fax(&far, engine_image, true).await;
    assert!(received.completed);
    assert_eq!(received.pages, [source_rows()]);
    loop {
        match rig.next_fax_event().await {
            Event::FaxTransportChanged { .. } | Event::FaxPage { .. } => {}
            Event::FaxCompleted {
                fax_id: id,
                direction,
                ..
            } => {
                assert_eq!(id, fax_id);
                assert_eq!(direction, FaxDirection::Send);
                break;
            }
            other => panic!("expected completion, got {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_armed_send_calls_with_cng_until_the_switch() {
    let mut rig = Rig::new("send-cng").await;
    let audio = rig.answered_call().await;
    let path = rig.document("out.tif");
    let _fax_id = rig.arm_send(&path).await;
    // T.30 §4.2: 1100 Hz, on 0.5 s, off 3 s, timing ± 15 %. Measured on the RTP clock (8 samples a
    // millisecond), so the test does not depend on when the packets happen to arrive.
    let frames = audio_frames(&audio, 4400).await;
    let bursts = tone_bursts(&frames);
    assert!(bursts.len() >= 2, "two CNG bursts in 4.4 s: {bursts:?}");
    let (first_start, first_end) = bursts[0];
    assert!(
        (425 * 8..=575 * 8).contains(&(first_end - first_start)),
        "on 0.5 s: {bursts:?}"
    );
    assert!(
        (2550 * 8..=3450 * 8).contains(&(bursts[1].0 - first_end)),
        "off 3 s: {bursts:?}"
    );
    // The gateway hears CNG and re-offers T.38: the audio stops, and no prompt is reported ended.
    let far = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let switched = rig.answer_local(t38_sdp(far.local_addr().unwrap())).await;
    let _ = image_answer(&switched);
    let events = waiting_events(&mut rig).await;
    assert!(
        events
            .iter()
            .any(|event| matches!(event, Event::FaxTransportChanged { .. })),
        "{events:?}"
    );
    assert_no_play_finished(&events);
    let _ = audio_frames(&audio, 200).await;
    assert!(
        audio_frames(&audio, 1000).await.is_empty(),
        "nothing more on the audio leg once the call is on T.38"
    );
    let deleted = rig
        .send(Command::Delete {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            to_tag: None,
        })
        .await;
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
    assert_no_play_finished(&waiting_events(&mut rig).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_before_the_switch_ends_the_cng() {
    let mut rig = Rig::new("send-cng-stop").await;
    let audio = rig.answered_call().await;
    let path = rig.document("out.tif");
    let fax_id = rig.arm_send(&path).await;
    assert!(
        audio_frames(&audio, 300)
            .await
            .iter()
            .any(|frame| frame.tone),
        "CNG starts with the arm"
    );
    let stopped = rig
        .send(Command::FaxStop {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            fax_id,
        })
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let events = waiting_events(&mut rig).await;
    assert!(
        events
            .iter()
            .any(|event| matches!(event, Event::FaxFailed { .. })),
        "{events:?}"
    );
    assert_no_play_finished(&events);
    let _ = audio_frames(&audio, 200).await;
    // Longer than a whole cadence: a CNG still running would sound again within 3.5 s.
    let after = audio_frames(&audio, 3800).await;
    assert!(
        !after.iter().any(|frame| frame.tone),
        "no CNG once the fax is stopped"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_playback_verbs_cannot_reach_the_cng() {
    let mut rig = Rig::new("send-cng-verbs").await;
    let audio = rig.answered_call().await;
    let path = rig.document("out.tif");
    let _fax_id = rig.arm_send(&path).await;
    for command in [
        Command::StopMedia {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            play_id: None,
        },
        Command::StopMedia {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            play_id: Some(u64::MAX),
        },
        Command::SetPlayGain {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            play_id: u64::MAX,
            gain_decibels: -60,
            to_tag: None,
        },
    ] {
        let refused = rig.send(command).await;
        assert!(
            matches!(&refused, CmdResult::Error { reason } if reason.contains(": fax-active:")),
            "{refused:?}"
        );
    }
    // Still calling: the next burst comes within a cadence.
    let _ = audio_frames(&audio, 700).await;
    assert!(
        audio_frames(&audio, 3600)
            .await
            .iter()
            .any(|frame| frame.tone),
        "CNG keeps going"
    );
    assert_no_play_finished(&waiting_events(&mut rig).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_engine_originated_call_offers_t38_itself_and_calls_on_until_it_is_answered() {
    let rig = Rig::new("send-offer-t38").await;
    let offered = rig
        .send(Command::OfferLocal {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            profile: ProfileFlags::default(),
        })
        .await;
    let CmdResult::Ok {
        sdp: Some(audio_offer),
        ..
    } = offered
    else {
        panic!("{offered:?}");
    };
    let callee = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let answered = rig
        .send(Command::Answer {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            to_tag: "callee".into(),
            sdp: audio_sdp(callee.local_addr().unwrap()).replace("a=rtcp-mux\r\n", ""),
            profile: ProfileFlags::default(),
            association: None,
        })
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    let path = rig.document("out.tif");
    let _fax_id = rig.arm_send(&path).await;
    let t38 = rig
        .send(Command::FaxT38Offer {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
        })
        .await;
    let CmdResult::Ok { sdp: Some(t38), .. } = t38 else {
        panic!("{t38:?}");
    };
    // Every stream of the engine's own audio offer stays in place at port 0.
    let audio_line = audio_offer
        .lines()
        .find(|line| line.starts_with("m=audio "))
        .unwrap();
    let removed = format!("m=audio 0 {}", audio_line.splitn(3, ' ').nth(2).unwrap());
    assert!(t38.lines().any(|line| line == removed), "{t38}");
    // Nothing changes until the answer: the engine still calls with CNG.
    assert!(
        audio_frames(&callee, 1000)
            .await
            .iter()
            .any(|frame| frame.tone),
        "CNG goes on while the offer is out"
    );
    let cancelled = rig
        .send(Command::FaxT38Cancel {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
        })
        .await;
    let CmdResult::Ok {
        sdp: Some(cancelled),
        ..
    } = cancelled
    else {
        panic!("{cancelled:?}");
    };
    // The engine's audio again, on its own port, narrowed to the codec the call runs on and its
    // telephone-event (RFC 3264 §8: a later offer may narrow the formats of the last).
    let head: Vec<&str> = audio_line.split(' ').take(3).collect();
    let narrowed = format!("{} 0 101", head.join(" "));
    assert!(
        cancelled.lines().any(|line| line == narrowed),
        "{cancelled}"
    );
}
