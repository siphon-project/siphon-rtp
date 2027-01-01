//! `fax_detection` on a call the engine terminates, over the UDP-loopback datapath: the far end
//! sends spandsp's CNG or CED (the fax tone detector's committed vectors, coded PCMU) and the
//! controller hears `fax_detected`, once per tone, also while a prompt plays toward the caller and
//! the call is being recorded; and the verbs that cannot honour the flag refuse it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use siphon_rtp_codec::g711::linear_to_ulaw;
use siphon_rtp_proto::{CmdResult, Command, Event, FaxSignal, PlayMediaSource, ProfileFlags};
use tokio::net::UdpSocket;
use tokio::time::Instant;

#[path = "common/fax.rs"]
mod fax;

use fax::*;

/// spandsp's tone `name` (see `tools/fax-fixtures/run_tones.sh`), 8 kHz linear PCM.
fn spandsp_tone(name: &str) -> Vec<i16> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../siphon-rtp-dsp/tests/vectors/fax-tones")
        .join(format!("{name}.pcm"));
    let bytes = std::fs::read(&path).expect("the committed tone vector");
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| i16::from_le_bytes(pair))
        .collect()
}

/// Send `samples` to `engine` as 20 ms PCMU packets (RFC 3551 §4.5.14, payload type 0), paced so
/// the pipeline's mailbox never fills.
async fn send_pcmu(socket: &UdpSocket, engine: SocketAddr, samples: &[i16]) {
    let ssrc: u32 = 0x1234_5678;
    for (index, frame) in samples.chunks(160).enumerate() {
        let sequence = index as u16;
        let timestamp = (index as u32) * 160;
        let mut packet = vec![0x80, 0x00];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&timestamp.to_be_bytes());
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend(frame.iter().map(|&sample| linear_to_ulaw(sample)));
        socket.send_to(&packet, engine).await.unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// The engine's audio address in an answer or offer it wrote.
fn engine_audio(result: &CmdResult) -> SocketAddr {
    let CmdResult::Ok { sdp: Some(sdp), .. } = result else {
        panic!("expected SDP, got {result:?}");
    };
    siphon_rtp_engine::sdp::parse(sdp).unwrap().remote_rtp
}

fn detecting() -> ProfileFlags {
    ProfileFlags {
        fax_detection: true,
        sip_call_id: Some(SIP_CALL_ID.into()),
        ..ProfileFlags::default()
    }
}

/// Answer a call from a socket of its own with `profile`: the socket and the engine's address.
async fn answer(rig: &Rig, profile: ProfileFlags) -> (UdpSocket, SocketAddr) {
    let caller = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let answered = rig
        .answer_local_with(audio_sdp(caller.local_addr().unwrap()), profile)
        .await;
    let engine = engine_audio(&answered);
    (caller, engine)
}

/// Every `fax_detected` that arrives within `for_ms`.
async fn fax_detections(rig: &mut Rig, for_ms: u64) -> Vec<Event> {
    let deadline = Instant::now() + Duration::from_millis(for_ms);
    let mut detected = Vec::new();
    while let Ok(Ok(event)) = tokio::time::timeout_at(deadline, rig.events.recv_async()).await {
        if matches!(event, Event::FaxDetected { .. }) {
            detected.push(event);
        }
    }
    detected
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_calling_fax_machine_is_detected_once_by_its_cng() {
    let mut rig = Rig::new("detect-cng").await;
    let (caller, engine) = answer(&rig, detecting()).await;
    // Two cadences of CNG: the second burst is not reported again.
    send_pcmu(&caller, engine, &spandsp_tone("cng")).await;
    let detected = fax_detections(&mut rig, 1500).await;
    match detected.as_slice() {
        [Event::FaxDetected {
            call_id,
            from_tag,
            sip_call_id,
            signal,
            frequency_hz,
            offset_ms,
            ..
        }] => {
            assert_eq!(call_id, CALL);
            assert_eq!(from_tag, FROM_TAG);
            assert_eq!(sip_call_id.as_deref(), Some(SIP_CALL_ID));
            assert_eq!(*signal, FaxSignal::Cng);
            assert!((frequency_hz - 1100.0).abs() < 10.0, "{frequency_hz}");
            // spandsp's file: 200 ms of silence, then CNG.
            assert!(offset_ms.abs_diff(200) <= 50, "{offset_ms}");
        }
        other => panic!("expected one CNG, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answering_fax_machine_is_detected_by_its_ced_on_an_engine_originated_call() {
    let mut rig = Rig::new("detect-ced").await;
    let offered = rig
        .send(Command::OfferLocal {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            profile: ProfileFlags::default(),
        })
        .await;
    let engine = engine_audio(&offered);
    let callee = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // The flag on the answer's profile arms the call the answer completes.
    let answered = rig
        .send(Command::Answer {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            to_tag: "callee".into(),
            sdp: audio_sdp(callee.local_addr().unwrap()).replace("a=rtcp-mux\r\n", ""),
            profile: ProfileFlags {
                fax_detection: true,
                ..ProfileFlags::default()
            },
            association: None,
        })
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    send_pcmu(&callee, engine, &spandsp_tone("ced")).await;
    let detected = fax_detections(&mut rig, 1500).await;
    assert!(
        matches!(
            detected.as_slice(),
            [Event::FaxDetected {
                signal: FaxSignal::Ced,
                ..
            }]
        ),
        "{detected:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cng_is_detected_while_a_prompt_plays_and_the_call_is_recorded() {
    let mut rig = Rig::new("detect-busy").await;
    let (caller, engine) = answer(&rig, detecting()).await;
    let played = rig
        .send(Command::PlayMedia {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            source: PlayMediaSource::Tone {
                tone: "425/1000*inf".into(),
            },
            repeat_times: None,
            start_pos_ms: None,
            duration_ms: None,
            overlay: false,
            gain_decibels: None,
            to_tag: None,
        })
        .await;
    assert!(matches!(played, CmdResult::Ok { .. }), "{played:?}");
    let recorded = rig
        .send(Command::StartRecording {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            recording_dir: Some(rig.directory.display().to_string()),
            format: None,
            direction: None,
            channels: None,
            max_duration_ms: None,
            silence_ms: None,
            path: None,
            bitrate_bps: None,
            additional_sources: Vec::new(),
        })
        .await;
    assert!(matches!(recorded, CmdResult::Ok { .. }), "{recorded:?}");
    send_pcmu(&caller, engine, &spandsp_tone("cng")[..8000 * 2]).await;
    let detected = fax_detections(&mut rig, 1500).await;
    assert!(
        matches!(
            detected.as_slice(),
            [Event::FaxDetected {
                signal: FaxSignal::Cng,
                ..
            }]
        ),
        "{detected:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_without_the_flag_reports_no_fax_tone() {
    let mut rig = Rig::new("detect-off").await;
    let (caller, engine) = answer(&rig, ProfileFlags::default()).await;
    send_pcmu(&caller, engine, &spandsp_tone("cng")[..8000 * 2]).await;
    assert!(fax_detections(&mut rig, 1000).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_verbs_that_cannot_listen_refuse_the_flag() {
    let rig = Rig::new("detect-refused").await;
    let offer = rig
        .send(Command::Offer {
            call_id: "relayed".into(),
            from_tag: FROM_TAG.into(),
            sdp: audio_sdp("127.0.0.1:40000".parse().unwrap()),
            profile: detecting(),
            association: None,
        })
        .await;
    assert!(
        matches!(&offer, CmdResult::Error { reason } if reason.starts_with("offer: fax-detection-needs-a-local-call:")),
        "{offer:?}"
    );
    let takeover = rig
        .answer_local_with(
            audio_sdp("127.0.0.1:40002".parse().unwrap()),
            ProfileFlags {
                ws_uri: Some("ws://127.0.0.1:9/bot".into()),
                ..detecting()
            },
        )
        .await;
    assert!(
        matches!(&takeover, CmdResult::Error { reason } if reason.starts_with("answer_local: fax-detection-needs-the-engine-pipeline:")),
        "{takeover:?}"
    );
    let local_takeover = rig
        .send(Command::OfferLocal {
            call_id: "local-takeover".into(),
            from_tag: FROM_TAG.into(),
            profile: ProfileFlags {
                ws_uri: Some("ws://127.0.0.1:9/bot".into()),
                ..detecting()
            },
        })
        .await;
    assert!(
        matches!(&local_takeover, CmdResult::Error { reason } if reason.starts_with("offer_local: fax-detection-needs-the-engine-pipeline:")),
        "{local_takeover:?}"
    );
}
