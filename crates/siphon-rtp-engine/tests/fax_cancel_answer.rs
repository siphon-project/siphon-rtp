//! The peer's answer to the audio offer `fax_t38_cancel` hands back, over the UDP-loopback datapath.
//!
//! The engine's T.38 offer keeps the audio in place at port 0 (RFC 3264 §8.2), so a gateway that
//! answers it without an image stream has taken the audio off, and the controller re-offers it with
//! the `sdp` of `fax_t38_cancel`. The peer may bring the re-enabled stream back on another port and
//! under another SSRC (RFC 3264 §8.3.1), and its answer comes back as `answer`: the engine sends to
//! the answered address from then on, and accepts the new stream there.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use siphon_rtp_codec::g711::{linear_to_ulaw, ulaw_to_linear};
use siphon_rtp_proto::{CmdResult, Command, Event, FaxSignal, ProfileFlags};
use tokio::net::UdpSocket;
use tokio::time::Instant;

#[path = "common/fax.rs"]
mod fax;

use fax::*;

/// spandsp's tone `name` (the fax tone detector's committed vectors), 8 kHz linear PCM.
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

/// Send `samples` to `engine` as 20 ms PCMU packets (RFC 3551 §4.5.14) under `ssrc`, paced so the
/// pipeline's mailbox never fills.
async fn send_pcmu(socket: &UdpSocket, engine: SocketAddr, ssrc: u32, samples: &[i16]) {
    for (index, frame) in samples.chunks(160).enumerate() {
        let mut packet = vec![0x80, 0x00];
        packet.extend_from_slice(&(index as u16).to_be_bytes());
        packet.extend_from_slice(&((index as u32) * 160).to_be_bytes());
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend(frame.iter().map(|&sample| linear_to_ulaw(sample)));
        socket.send_to(&packet, engine).await.unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// Whether a PCMU frame carrying CNG's 1100 Hz (T.30 §4.2) reaches `socket` within `for_ms`.
async fn hears_cng(socket: &UdpSocket, for_ms: u64) -> bool {
    let deadline = Instant::now() + Duration::from_millis(for_ms);
    let mut buffer = vec![0u8; 2048];
    while let Ok(arrived) = tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await {
        let (length, _) = arrived.unwrap();
        let packet = &buffer[..length];
        if packet.len() < 12 + 160 || packet[0] >> 6 != 2 || packet[1] & 0x7f != 0 {
            continue;
        }
        let samples: Vec<f64> = packet[12..]
            .iter()
            .map(|&octet| f64::from(ulaw_to_linear(octet)))
            .collect();
        let energy: f64 = samples.iter().map(|sample| sample * sample).sum();
        let coefficient = 2.0 * (2.0 * std::f64::consts::PI * 1100.0 / 8000.0).cos();
        let (mut previous, mut before) = (0.0, 0.0);
        for &sample in &samples {
            let current = sample + coefficient * previous - before;
            before = previous;
            previous = current;
        }
        let power = previous * previous + before * before - coefficient * previous * before;
        if energy / samples.len() as f64 > 100.0 * 100.0
            && power / (energy * samples.len() as f64 / 2.0) > 0.8
        {
            return true;
        }
    }
    false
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

fn description(result: &CmdResult) -> String {
    match result {
        CmdResult::Ok { sdp: Some(sdp), .. } => sdp.clone(),
        other => panic!("expected a description, got {other:?}"),
    }
}

fn engine_audio(result: &CmdResult) -> SocketAddr {
    siphon_rtp_engine::sdp::parse(&description(result))
        .unwrap()
        .remote_rtp
}

fn refused_with(result: &CmdResult, prefix: &str) {
    assert!(
        matches!(result, CmdResult::Error { reason } if reason.starts_with(prefix)),
        "expected {prefix}, got {result:?}"
    );
}

/// A gateway's answer to the engine's T.38 offer that refuses T.38: the audio at port 0 as offered,
/// the image stream at port 0.
fn t38_refused() -> String {
    "v=0\r\no=gw 9 9 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
     m=audio 0 RTP/AVP 0\r\nm=image 0 udptl t38\r\n"
        .to_string()
}

fn answer(sdp: String) -> Command {
    Command::Answer {
        call_id: CALL.into(),
        from_tag: FROM_TAG.into(),
        to_tag: "gateway".into(),
        sdp,
        profile: ProfileFlags::default(),
        association: None,
    }
}

fn t38_offer() -> Command {
    Command::FaxT38Offer {
        call_id: CALL.into(),
        from_tag: FROM_TAG.into(),
    }
}

fn t38_cancel() -> Command {
    Command::FaxT38Cancel {
        call_id: CALL.into(),
        from_tag: FROM_TAG.into(),
    }
}

fn fax_send(path: &std::path::Path) -> Command {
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

/// An answered call armed to send (so the engine calls with CNG toward the peer) and listening for
/// fax tones: the caller's socket and the engine's audio address.
async fn armed_sender(rig: &Rig) -> (UdpSocket, SocketAddr) {
    let caller = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let answered = rig
        .answer_local_with(
            audio_sdp(caller.local_addr().unwrap()),
            ProfileFlags {
                fax_detection: true,
                sip_call_id: Some(SIP_CALL_ID.into()),
                ..ProfileFlags::default()
            },
        )
        .await;
    let engine = engine_audio(&answered);
    let path = rig.directory.join("out.tif");
    std::fs::write(&path, source_document(&source_rows())).unwrap();
    let armed = rig.send(fax_send(&path)).await;
    assert!(
        matches!(
            armed,
            CmdResult::Ok {
                fax_id: Some(_),
                ..
            }
        ),
        "{armed:?}"
    );
    (caller, engine)
}

/// The engine offers T.38, the gateway refuses it in a 2xx (so the audio is off), and the engine
/// hands the audio back as an offer.
async fn refused_and_cancelled(rig: &Rig) -> String {
    let _ = description(&rig.send(t38_offer()).await);
    refused_with(
        &rig.send(Command::FaxT38Answer {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            sdp: t38_refused(),
            profile: ProfileFlags::default(),
        })
        .await,
        "fax_t38_answer: fax-t38-no-image:",
    );
    description(&rig.send(t38_cancel()).await)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_audio_brought_back_on_another_port_and_ssrc_is_followed() {
    let mut rig = Rig::new("cancel-answer-move").await;
    let (old, engine) = armed_sender(&rig).await;
    // The caller's first stream latches the reply (RFC 3550 §8) and the engine calls with CNG.
    send_pcmu(&old, engine, 0x1111_1111, &[0; 160 * 10]).await;
    assert!(hears_cng(&old, 4000).await, "CNG to the signalled port");
    let _ = refused_and_cancelled(&rig).await;
    // The gateway brings the audio back on a new port, under a new SSRC.
    let new = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let applied = rig.send(answer(audio_sdp(new.local_addr().unwrap()))).await;
    assert!(
        matches!(applied, CmdResult::Ok { sdp: None, .. }),
        "{applied:?}"
    );
    assert!(hears_cng(&new, 4000).await, "CNG follows the answer");
    // The new stream is heard: its CED reaches the fax tone detector.
    send_pcmu(&new, engine, 0x2222_2222, &spandsp_tone("ced")).await;
    let detected = fax_detections(&mut rig, 1500).await;
    assert!(
        detected.iter().any(|event| matches!(
            event,
            Event::FaxDetected {
                signal: FaxSignal::Ced,
                ..
            }
        )),
        "{detected:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_audio_brought_back_on_the_same_port_goes_on() {
    let rig = Rig::new("cancel-answer-same").await;
    let (caller, engine) = armed_sender(&rig).await;
    send_pcmu(&caller, engine, 0x1111_1111, &[0; 160 * 10]).await;
    let _ = refused_and_cancelled(&rig).await;
    let applied = rig
        .send(answer(audio_sdp(caller.local_addr().unwrap())))
        .await;
    assert!(
        matches!(applied, CmdResult::Ok { sdp: None, .. }),
        "{applied:?}"
    );
    assert!(hears_cng(&caller, 4000).await, "CNG goes on");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_the_audio_cannot_take_is_refused_and_changes_nothing() {
    let rig = Rig::new("cancel-answer-refused").await;
    let (caller, _engine) = armed_sender(&rig).await;
    // With no audio offer out, a single-leg call still takes no answer.
    refused_with(
        &rig.send(answer(audio_sdp(caller.local_addr().unwrap())))
            .await,
        "call was answered locally",
    );
    let _ = refused_and_cancelled(&rig).await;
    let new = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = new.local_addr().unwrap();
    // The audio kept off.
    refused_with(
        &rig.send(answer(
            audio_sdp(address).replace(&format!("m=audio {}", address.port()), "m=audio 0"),
        ))
        .await,
        "answer: fax-audio-refused:",
    );
    // Another codec than the one the offer restated.
    refused_with(
        &rig.send(answer(
            audio_sdp(address)
                .replace("RTP/AVP 0", "RTP/AVP 8")
                .replace("a=rtpmap:0 PCMU/8000", "a=rtpmap:8 PCMA/8000"),
        ))
        .await,
        "answer: fax-audio-codec:",
    );
    // ICE the offer never asked for (RFC 8445 §9.1.1.1).
    refused_with(
        &rig.send(answer(audio_sdp(address).replace(
            "a=sendrecv\r\n",
            "a=sendrecv\r\na=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\n",
        )))
        .await,
        "answer: fax-audio-ice:",
    );
    // Nothing changed: CNG still goes to the caller, and the offer is still out for a good answer.
    assert!(hears_cng(&caller, 4000).await, "CNG to the caller still");
    let applied = rig.send(answer(audio_sdp(address))).await;
    assert!(matches!(applied, CmdResult::Ok { .. }), "{applied:?}");
    // Applied once: a second answer has no offer to answer.
    refused_with(
        &rig.send(answer(audio_sdp(address))).await,
        "call was answered locally",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_t38_offer_voids_the_audio_offer() {
    let rig = Rig::new("cancel-answer-void").await;
    let (caller, _engine) = armed_sender(&rig).await;
    let _ = refused_and_cancelled(&rig).await;
    let _ = description(&rig.send(t38_offer()).await);
    refused_with(
        &rig.send(answer(audio_sdp(caller.local_addr().unwrap())))
            .await,
        "call was answered locally",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_engine_originated_call_restates_only_its_running_codec_and_takes_the_answer() {
    let rig = Rig::new("cancel-answer-offer-local").await;
    let offered = description(
        &rig.send(Command::OfferLocal {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            profile: ProfileFlags::default(),
        })
        .await,
    );
    let offered_formats = offered
        .lines()
        .find(|line| line.starts_with("m=audio "))
        .unwrap()
        .split(' ')
        .count();
    assert!(offered_formats > 4, "the engine offers several: {offered}");
    let callee = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let answered = rig
        .send(Command::Answer {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            to_tag: "callee".into(),
            // The engine's offer keeps RTCP on a port of its own (RFC 5761 §5.1.1).
            sdp: audio_sdp(callee.local_addr().unwrap()).replace("a=rtcp-mux\r\n", ""),
            profile: ProfileFlags::default(),
            association: None,
        })
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    let path = rig.directory.join("out.tif");
    std::fs::write(&path, source_document(&source_rows())).unwrap();
    let armed = rig.send(fax_send(&path)).await;
    assert!(matches!(armed, CmdResult::Ok { .. }), "{armed:?}");
    let cancelled = refused_and_cancelled(&rig).await;
    // RFC 3264 §8: the later offer narrows to the codec the call runs on, PCMU as answered.
    let audio_line = cancelled
        .lines()
        .find(|line| line.starts_with("m=audio "))
        .unwrap();
    let formats: Vec<&str> = audio_line.split(' ').skip(3).collect();
    // The offer's own telephone-event (RFC 4733) stays with it.
    assert_eq!(formats, ["0", "101"], "{cancelled}");
    assert!(cancelled.contains("a=rtpmap:101 telephone-event/8000"));
    assert!(
        !cancelled.contains("a=rtpmap:8 "),
        "no format the offer dropped keeps its rtpmap: {cancelled}"
    );
    let new = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let applied = rig
        .send(answer(
            audio_sdp(new.local_addr().unwrap()).replace("a=rtcp-mux\r\n", ""),
        ))
        .await;
    assert!(
        matches!(applied, CmdResult::Ok { sdp: None, .. }),
        "{applied:?}"
    );
    assert!(hears_cng(&new, 4000).await, "CNG follows the answer");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_before_the_engines_own_offer_is_answered_is_refused_and_the_answer_completes_it()
{
    let rig = Rig::new("cancel-answer-pending").await;
    let _ = description(
        &rig.send(Command::OfferLocal {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            profile: ProfileFlags::default(),
        })
        .await,
    );
    refused_with(
        &rig.send(t38_cancel()).await,
        "fax_t38_cancel: fax-not-answered:",
    );
    let callee = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let completed = rig
        .send(answer(
            audio_sdp(callee.local_addr().unwrap()).replace("a=rtcp-mux\r\n", ""),
        ))
        .await;
    // The engine's own offer comes back unchanged: the answer completed the call.
    assert!(
        matches!(completed, CmdResult::Ok { sdp: Some(_), .. }),
        "{completed:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_received_from_moves_the_audio_though_the_signalled_address_is_the_same() {
    let rig = Rig::new("cancel-answer-hint").await;
    let (old, engine) = armed_sender(&rig).await;
    send_pcmu(&old, engine, 0x1111_1111, &[0; 160 * 10]).await;
    let _ = refused_and_cancelled(&rig).await;
    // The peer's private address is unchanged in its SDP, but it now reaches the engine from
    // another public address, which the controller passes as `received-from`.
    let signalled = old.local_addr().unwrap();
    let public = UdpSocket::bind(SocketAddr::new(
        "127.0.0.2".parse().unwrap(),
        signalled.port(),
    ))
    .await
    .unwrap();
    let applied = rig
        .send(Command::Answer {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            to_tag: "gateway".into(),
            sdp: audio_sdp(signalled),
            profile: ProfileFlags {
                received_from: Some("127.0.0.2".parse().unwrap()),
                ..ProfileFlags::default()
            },
            association: None,
        })
        .await;
    assert!(
        matches!(applied, CmdResult::Ok { sdp: None, .. }),
        "{applied:?}"
    );
    assert!(
        hears_cng(&public, 4000).await,
        "CNG goes to the new public address"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn comfort_noise_the_call_negotiated_stays_in_the_offer() {
    let rig = Rig::new("cancel-answer-cn").await;
    let caller = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let answered = rig
        .answer_local(audio_sdp(caller.local_addr().unwrap()).replace(
            "RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
            "RTP/AVP 0 13\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:13 CN/8000\r\n",
        ))
        .await;
    assert!(
        description(&answered).contains("a=rtpmap:13 CN/8000"),
        "the engine took comfort noise: {answered:?}"
    );
    let path = rig.directory.join("out.tif");
    std::fs::write(&path, source_document(&source_rows())).unwrap();
    assert!(matches!(
        rig.send(fax_send(&path)).await,
        CmdResult::Ok { .. }
    ));
    let cancelled = refused_and_cancelled(&rig).await;
    let audio_line = cancelled
        .lines()
        .find(|line| line.starts_with("m=audio "))
        .unwrap();
    // RFC 3264 §8.3.2: the pipeline may go on sending CN while idle, so it stays offered.
    assert!(audio_line.ends_with(" 0 13"), "{cancelled}");
    assert!(cancelled.contains("a=rtpmap:13 CN/8000"), "{cancelled}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_in_another_family_or_mapping_another_codec_is_refused() {
    let rig = Rig::new("cancel-answer-family").await;
    let (caller, _engine) = armed_sender(&rig).await;
    let _ = refused_and_cancelled(&rig).await;
    refused_with(
        &rig.send(answer(
            audio_sdp("[::1]:40000".parse().unwrap()).replace("IN IP4 ::1", "IN IP6 ::1"),
        ))
        .await,
        "answer: fax-audio-transport:",
    );
    refused_with(
        &rig.send(answer(
            audio_sdp(caller.local_addr().unwrap())
                .replace("a=rtpmap:0 PCMU/8000", "a=rtpmap:0 PCMA/8000"),
        ))
        .await,
        "answer: fax-audio-codec:",
    );
    // Neither took the offer: a good answer still does.
    let applied = rig
        .send(answer(audio_sdp(caller.local_addr().unwrap())))
        .await;
    assert!(matches!(applied, CmdResult::Ok { .. }), "{applied:?}");
}

/// A 30-octet AES_CM_128 master key and salt (RFC 4568 §6.2), as the caller's SDES line under `tag`.
fn caller_crypto(tag: u32) -> String {
    format!(
        "a=crypto:{tag} AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz\r\n"
    )
}

/// A second key for the caller, as a re-keying peer would send.
fn caller_new_crypto(tag: u32) -> String {
    format!(
        "a=crypto:{tag} AES_CM_128_HMAC_SHA1_80 inline:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNk\r\n"
    )
}

fn sdes_sdp(address: SocketAddr, crypto: &str) -> String {
    audio_sdp(address)
        .replace("RTP/AVP 0", "RTP/SAVP 0")
        .replace("a=sendrecv\r\n", &format!("a=sendrecv\r\n{crypto}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sdes_leg_keeps_its_offered_line_and_takes_a_new_key_of_the_callers() {
    let rig = Rig::new("cancel-answer-sdes").await;
    let caller = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = caller.local_addr().unwrap();
    let answered = rig.answer_local(sdes_sdp(address, &caller_crypto(1))).await;
    assert!(
        description(&answered).contains("a=crypto:1 "),
        "{answered:?}"
    );
    let path = rig.directory.join("out.tif");
    std::fs::write(&path, source_document(&source_rows())).unwrap();
    let armed = rig.send(fax_send(&path)).await;
    assert!(matches!(armed, CmdResult::Ok { .. }), "{armed:?}");
    let cancelled = refused_and_cancelled(&rig).await;
    assert!(
        cancelled.contains("RTP/SAVP") && cancelled.contains("a=crypto:1 "),
        "the offer restates the engine's key: {cancelled}"
    );
    // Plain RTP, or another line than the offered one, answers no offer of the engine's.
    refused_with(
        &rig.send(answer(audio_sdp(address))).await,
        "answer: fax-audio-transport:",
    );
    refused_with(
        &rig.send(answer(sdes_sdp(address, &caller_crypto(2)))).await,
        "answer: fax-audio-transport:",
    );
    // A new key of the caller's under the offered line is taken on the leg.
    let applied = rig
        .send(answer(sdes_sdp(address, &caller_new_crypto(1))))
        .await;
    assert!(
        matches!(applied, CmdResult::Ok { sdp: None, .. }),
        "{applied:?}"
    );
}
