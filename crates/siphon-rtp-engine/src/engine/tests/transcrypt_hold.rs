#![cfg(test)]

//! A DTLS-SRTP party bridged to an SDES-SRTP one, held in the decoding actor, split onto a bot and
//! seated in a conference room, end to end on real loopback sockets with the redirect dispatcher live.
//!
//! The two shapes are `PipelineKind::DtlsOffererTranscrypt` (a browser calling a desk phone) and
//! `PipelineKind::DtlsTranscrypt` (a desk phone calling a browser), each in the bridge and, for
//! the split, from the start in its transcode twin. Every phone holds its **own** SRTP context: the
//! browser's comes out of a real DTLS handshake against the engine, the desk phone's is built from
//! the two SDES keys it knows, so neither shares a code path with the engine. A hand-over that
//! restarted a master key, a rollover counter, a replay window or an SRTCP index, or that rebuilt
//! either party's context, fails to decrypt on the receiving phone, and a hand-over that changed the
//! SSRC or broke the sequence continuity shows in what the phone receives (RFC 3711 §3.3.1,
//! RFC 3550 §5.1).

use super::secure_hold::*;
use super::ws_split::*;
use super::*;
use siphon_rtp_dtls::DtlsCertificate;
use siphon_rtp_proto::{ConferenceDtmf, ConferenceRole, PlayMediaSource};

const BROWSER_ADDRESS: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const DESK_ADDRESS: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);

fn fingerprint_hex(fingerprint: &siphon_rtp_dtls::Fingerprint) -> String {
    fingerprint
        .bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// A browser's offer: DTLS-SRTP, multiplexed RTCP, `actpass`.
fn browser_offer(addr: SocketAddr, fingerprint: &siphon_rtp_dtls::Fingerprint) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} UDP/TLS/RTP/SAVPF 0\r\na=rtpmap:0 PCMU/8000\r\n\
         a=rtcp-mux\r\na=setup:actpass\r\na=fingerprint:{hash} {hex}\r\n",
        ip = addr.ip(),
        port = addr.port(),
        hash = fingerprint.hash_function,
        hex = fingerprint_hex(fingerprint),
    )
}

/// A browser's answer to the engine's DTLS offer: `active`, so the engine is the DTLS server.
fn browser_answer(addr: SocketAddr, fingerprint: &siphon_rtp_dtls::Fingerprint) -> String {
    browser_offer(addr, fingerprint).replace("actpass", "active")
}

/// A desk phone's SDES SDP (offer or answer), with its RTCP on `rtcp` when it does not multiplex.
fn desk_sdp(addr: SocketAddr, rtcp: Option<SocketAddr>, key: &CryptoAttribute) -> String {
    let rtcp_line = match rtcp {
        None => "a=rtcp-mux\r\n".to_string(),
        Some(rtcp) => format!("a=rtcp:{}\r\n", rtcp.port()),
    };
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/SAVP 0\r\na=rtpmap:0 PCMU/8000\r\n{rtcp_line}a={crypto}\r\n",
        ip = addr.ip(),
        port = addr.port(),
        crypto = key.to_attribute_value(),
    )
}

fn savp_profile() -> ProfileFlags {
    ProfileFlags {
        transport_protocol: Some("RTP/SAVP".into()),
        ..Default::default()
    }
}

fn savpf_profile() -> ProfileFlags {
    ProfileFlags {
        transport_protocol: Some("UDP/TLS/RTP/SAVPF".into()),
        ..Default::default()
    }
}

/// What a rig is built as.
#[derive(Clone, Copy, Default)]
pub(super) struct Shape {
    /// The call needs the decoded audio from the start (`record_call`), so it resolves to the
    /// transcode twin of its bridge kind.
    pub(super) twin: bool,
    /// The desk phone keeps RTCP on a port of its own (no `a=rtcp-mux`).
    pub(super) desk_rtcp: bool,
}

/// A rig and the desk phone's separate RTCP port, when it has one.
pub(super) struct Built {
    pub(super) rig: Rig,
    /// The desk phone's RTCP socket and the engine's RTCP address it talks to.
    desk_rtcp: Option<(UdpSocket, SocketAddr)>,
}

async fn desk_rtcp_socket(shape: Shape) -> Option<(UdpSocket, SocketAddr)> {
    if !shape.desk_rtcp {
        return None;
    }
    Some(phone_at(DESK_ADDRESS).await)
}

/// A DTLS-SRTP browser calling an SDES-SRTP desk phone (`PipelineKind::DtlsOffererTranscrypt`).
pub(super) async fn dtls_offerer_transcrypt(call_id: &'static str, shape: Shape) -> Built {
    let engine = engine_with_dispatcher();
    let browser = Arc::new(
        UdpSocket::bind((BROWSER_ADDRESS, 0))
            .await
            .expect("bind browser"),
    );
    let addr_a = browser.local_addr().expect("addr a");
    let (desk, addr_b) = phone_at(DESK_ADDRESS).await;
    let desk_rtcp = desk_rtcp_socket(shape).await;
    let caller = DtlsCertificate::generate().expect("caller cert");
    let desk_key = sdes_key();
    let offered_to_desk = offer_from_a(
        &engine,
        call_id,
        browser_offer(addr_a, &caller.fingerprint()),
        savp_profile(),
    )
    .await;
    let answered_to_browser = answer_from_b(
        &engine,
        call_id,
        desk_sdp(
            addr_b,
            desk_rtcp.as_ref().map(|(_, address)| *address),
            &desk_key,
        ),
        ProfileFlags {
            record_call: shape.twin,
            ..Default::default()
        },
    )
    .await;
    let engine_key_toward_desk = *offered_to_desk
        .crypto
        .first()
        .expect("the engine's key toward the desk phone");
    let engine_near = answered_to_browser.remote_rtp;
    let engine_fingerprint = answered_to_browser
        .fingerprint
        .clone()
        .expect("the engine's fingerprint");
    let browser_leg = peer_dtls_handshake_server(
        browser.clone(),
        addr_a,
        engine_near,
        &caller,
        &engine_fingerprint,
    )
    .await;
    let engine_far_rtcp = engine
        .calls
        .get(call_id)
        .and_then(|call| call.far)
        .and_then(|far| far.rtcp)
        .map_or(offered_to_desk.remote_rtcp, |endpoint| endpoint.local_addr);
    let mut desk_phone = Phone::new(
        Arc::new(desk),
        offered_to_desk.remote_rtp,
        Some(SecureLeg::new(&desk_key.key, &engine_key_toward_desk.key)),
        0x0B0B_0B0B,
    );
    desk_phone.sdes_suite = true;
    let mut browser_phone = Phone::new(browser, engine_near, Some(browser_leg), 0x0A0A_0A0A);
    browser_phone.sdes_suite = false;
    let (original, held) = if shape.twin {
        (
            PipelineKind::DtlsOffererTranscryptMedia,
            PipelineKind::DtlsOffererTranscryptMedia,
        )
    } else {
        (
            PipelineKind::DtlsOffererTranscrypt,
            PipelineKind::DtlsOffererTranscryptMedia,
        )
    };
    let reoffer = Reoffer {
        sdp: browser_offer(addr_a, &caller.fingerprint()),
        profile: savp_profile(),
        answer: desk_sdp(
            addr_b,
            desk_rtcp.as_ref().map(|(_, address)| *address),
            &desk_key,
        ),
        far_addr: addr_b,
        answer_profile: ProfileFlags::default(),
    };
    Built {
        rig: Rig {
            engine,
            call_id,
            a: browser_phone,
            b: desk_phone,
            original,
            held,
            reoffer: Some(reoffer),
        },
        desk_rtcp: desk_rtcp.map(|(socket, _)| (socket, engine_far_rtcp)),
    }
}

/// An SDES-SRTP desk phone calling a DTLS-SRTP browser (`PipelineKind::DtlsTranscrypt`).
pub(super) async fn dtls_transcrypt(call_id: &'static str, shape: Shape) -> Built {
    let engine = engine_with_dispatcher();
    let (desk, addr_a) = phone_at(DESK_ADDRESS).await;
    let desk_rtcp = desk_rtcp_socket(shape).await;
    let browser = Arc::new(
        UdpSocket::bind((BROWSER_ADDRESS, 0))
            .await
            .expect("bind browser"),
    );
    let addr_b = browser.local_addr().expect("addr b");
    let callee = DtlsCertificate::generate().expect("callee cert");
    let desk_key = sdes_key();
    let desk_offer = desk_sdp(
        addr_a,
        desk_rtcp.as_ref().map(|(_, address)| *address),
        &desk_key,
    );
    let offered_to_browser =
        offer_from_a(&engine, call_id, desk_offer.clone(), savpf_profile()).await;
    let answered_to_desk = answer_from_b(
        &engine,
        call_id,
        browser_answer(addr_b, &callee.fingerprint()),
        ProfileFlags {
            record_call: shape.twin,
            ..Default::default()
        },
    )
    .await;
    let engine_key_toward_desk = *answered_to_desk
        .crypto
        .first()
        .expect("the engine's key toward the desk phone");
    let engine_far = offered_to_browser.remote_rtp;
    let engine_fingerprint = offered_to_browser
        .fingerprint
        .clone()
        .expect("the engine's fingerprint");
    let browser_leg = peer_dtls_handshake(
        browser.clone(),
        addr_b,
        engine_far,
        &callee,
        &engine_fingerprint,
    )
    .await;
    let engine_near_rtcp = engine
        .calls
        .get(call_id)
        .map(|call| call.near)
        .and_then(|near| near.rtcp)
        .map_or(answered_to_desk.remote_rtcp, |endpoint| endpoint.local_addr);
    let mut desk_phone = Phone::new(
        Arc::new(desk),
        answered_to_desk.remote_rtp,
        Some(SecureLeg::new(&desk_key.key, &engine_key_toward_desk.key)),
        0x0A0A_0A0A,
    );
    desk_phone.sdes_suite = true;
    let browser_phone = Phone::new(browser, engine_far, Some(browser_leg), 0x0B0B_0B0B);
    let (original, held) = if shape.twin {
        (
            PipelineKind::DtlsTranscryptMedia,
            PipelineKind::DtlsTranscryptMedia,
        )
    } else {
        (
            PipelineKind::DtlsTranscrypt,
            PipelineKind::DtlsTranscryptMedia,
        )
    };
    let reoffer = Reoffer {
        sdp: desk_offer,
        profile: savpf_profile(),
        answer: browser_answer(addr_b, &callee.fingerprint()),
        far_addr: addr_b,
        answer_profile: ProfileFlags::default(),
    };
    Built {
        rig: Rig {
            engine,
            call_id,
            a: desk_phone,
            b: browser_phone,
            original,
            held,
            reoffer: Some(reoffer),
        },
        desk_rtcp: desk_rtcp.map(|(socket, _)| (socket, engine_near_rtcp)),
    }
}

async fn offerer_rig(call_id: &'static str) -> Rig {
    dtls_offerer_transcrypt(call_id, Shape::default()).await.rig
}

async fn callee_rig(call_id: &'static str) -> Rig {
    dtls_transcrypt(call_id, Shape::default()).await.rig
}

// ---- the hold cycle ---------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_caller_toward_an_sdes_callee_is_held_and_released_on_one_stream_under_its_own_keys()
{
    assert_hold_cycle(offerer_rig("hold-dtls-sdes").await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_caller_toward_a_dtls_callee_is_held_and_released_on_one_stream_under_its_own_keys()
{
    assert_hold_cycle(callee_rig("hold-sdes-dtls").await).await;
}

/// The actor takes the SDES party's leg and the DTLS party's key as they are: the same objects the
/// bridge's flows held, never rebuilt (RFC 3711 §3.3.1), and gives the SDES one back to the bridge.
async fn assert_legs_move_whole(rig: Rig, sdes_is_far: bool) {
    let mut rig = rig;
    rig.warm_up().await;
    let bridge_leg = {
        let call = rig.engine.calls.get(rig.call_id).expect("call");
        let secure = if sdes_is_far {
            call.near
        } else {
            *call.far_leg()
        };
        rig.engine
            .dtls_bridge()
            .plain_leg(secure.rtp.id)
            .expect("the bridge keys the SDES party with its own leg")
    };
    rig.hold().await.expect("held");
    let (near, far) = rig.engine.media.secure_legs(rig.call_id);
    let held_leg = if sdes_is_far { far } else { near }.expect("the actor holds the SDES leg");
    assert!(
        Arc::ptr_eq(&bridge_leg, &held_leg),
        "the actor takes the bridge's SDES leg itself"
    );
    rig.run(4, LOUD, None).await;
    rig.release().await;
    let back = {
        let call = rig.engine.calls.get(rig.call_id).expect("call");
        let secure = if sdes_is_far {
            call.near
        } else {
            *call.far_leg()
        };
        rig.engine
            .dtls_bridge()
            .plain_leg(secure.rtp.id)
            .expect("the bridge has its SDES party's leg back")
    };
    assert!(
        Arc::ptr_eq(&bridge_leg, &back),
        "and the bridge gets the same leg back, so its send window and replay window carry on"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_caller_toward_an_sdes_callee_hands_the_sdes_leg_over_whole_and_back() {
    assert_legs_move_whole(offerer_rig("legs-dtls-sdes").await, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_caller_toward_a_dtls_callee_hands_the_sdes_leg_over_whole_and_back() {
    assert_legs_move_whole(callee_rig("legs-sdes-dtls").await, false).await;
}

// ---- the split --------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_caller_toward_an_sdes_callee_is_split_and_restored_under_its_own_keys() {
    assert_split_cycle(offerer_rig("split-dtls-sdes").await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_caller_toward_a_dtls_callee_is_split_and_restored_under_its_own_keys() {
    assert_split_cycle(callee_rig("split-sdes-dtls").await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_transcode_twin_of_a_dtls_caller_toward_an_sdes_callee_is_split_and_restored() {
    let shape = Shape {
        twin: true,
        ..Shape::default()
    };
    assert_split_cycle(
        dtls_offerer_transcrypt("split-twin-dtls-sdes", shape)
            .await
            .rig,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_transcode_twin_of_an_sdes_caller_toward_a_dtls_callee_is_split_and_restored() {
    let shape = Shape {
        twin: true,
        ..Shape::default()
    };
    assert_split_cycle(dtls_transcrypt("split-twin-sdes-dtls", shape).await.rig).await;
}

// ---- delete while held ------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_held_dtls_to_sdes_call_drains_the_actor_and_the_association() {
    assert_delete_while_held_drains(offerer_rig("delete-held-dtls-sdes").await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_held_sdes_to_dtls_call_drains_the_actor_and_the_association() {
    assert_delete_while_held_drains(callee_rig("delete-held-sdes-dtls").await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_split_dtls_to_sdes_call_drains_everything() {
    assert_delete_while_split_drains(offerer_rig("delete-split-dtls-sdes").await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_split_sdes_to_dtls_call_drains_everything() {
    assert_delete_while_split_drains(callee_rig("delete-split-sdes-dtls").await).await;
}

// ---- a re-offer while held --------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_while_a_dtls_to_sdes_call_is_held_keeps_the_hold_and_both_keyings() {
    assert_reoffer_while_held(offerer_rig("reoffer-held-dtls-sdes").await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_while_an_sdes_to_dtls_call_is_held_keeps_the_hold_and_both_keyings() {
    assert_reoffer_while_held(callee_rig("reoffer-held-sdes-dtls").await).await;
}

/// The SDES party's leg is the same object after the re-offer rebuilt the actor, whichever side of
/// the call it is on: two contexts under one key would number one SRTCP index twice (RFC 3711 §9.1).
async fn assert_reoffer_keeps_the_sdes_leg(built: Built, sdes_is_far: bool) {
    let mut rig = built.rig;
    rig.warm_up().await;
    rig.hold().await.expect("held");
    rig.run(4, LOUD, None).await;
    type Legs = (Option<Arc<Mutex<SecureLeg>>>, Option<Arc<Mutex<SecureLeg>>>);
    let pick = |legs: Legs| {
        if sdes_is_far {
            legs.1
        } else {
            legs.0
        }
    };
    let before = pick(rig.engine.media.secure_legs(rig.call_id)).expect("the SDES leg");
    rig.reoffer().await;
    let after = pick(rig.engine.media.secure_legs(rig.call_id)).expect("the SDES leg");
    assert!(
        Arc::ptr_eq(&before, &after),
        "the re-offer keeps the live SDES leg"
    );
    assert_eq!(rig.kind(), rig.held);
    let (heard_a, heard_b) = rig.run(8, LOUD, None).await;
    assert_eq!(heard_a.rejected + heard_b.rejected, 0);
    assert!(!heard_a.media.is_empty() && !heard_b.media.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_while_held_keeps_a_dtls_callers_sdes_callee_leg() {
    assert_reoffer_keeps_the_sdes_leg(
        dtls_offerer_transcrypt("reoffer-leg-dtls-sdes", Shape::default()).await,
        true,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_while_held_keeps_an_sdes_callers_leg_toward_a_dtls_callee() {
    assert_reoffer_keeps_the_sdes_leg(
        dtls_transcrypt("reoffer-leg-sdes-dtls", Shape::default()).await,
        false,
    )
    .await;
}

// ---- a prompt while held ----------------------------------------------------------------------------

/// A prompt played toward A while the call is held reaches A as one stream: the same SSRC and a
/// contiguous sequence before, during and after it, every datagram decrypting under A's own context.
async fn assert_prompt_plays_while_held(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let (mut at_a, mut at_b) = rig.run(6, LOUD, None).await;
    rig.hold().await.expect("held");
    let (held_a, held_b) = rig.run(4, LOUD, None).await;
    at_a.absorb(held_a);
    at_b.absorb(held_b);

    let played = rig
        .engine
        .handle(
            CLIENT,
            Command::PlayMedia {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                source: PlayMediaSource::Tone {
                    tone: "ringback_eu".into(),
                },
                repeat_times: None,
                start_pos_ms: None,
                duration_ms: Some(400),
                overlay: false,
                gain_decibels: None,
                to_tag: None,
            },
        )
        .await;
    assert!(
        matches!(played, CmdResult::Ok { .. }),
        "a prompt starts on a held call: {played:?}"
    );
    let (prompt_a, prompt_b) = rig.run(30, LOUD, None).await;
    assert!(
        prompt_a
            .media
            .iter()
            .any(|packet| packet.payload.iter().any(|byte| *byte != LOUD)),
        "A hears the prompt over B's constant voice"
    );
    at_a.absorb(prompt_a);
    at_b.absorb(prompt_b);
    let mut finished = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while let Ok(Ok(event)) = tokio::time::timeout_at(deadline, events.recv_async()).await {
        if matches!(event, Event::PlayFinished { .. }) {
            finished = true;
            break;
        }
    }
    assert!(finished, "the prompt reports it finished");

    rig.release().await;
    let (after_a, after_b) = rig.run(10, LOUD, None).await;
    at_a.absorb(after_a);
    at_b.absorb(after_b);
    assert_one_stream(&at_a, rig.b.ssrc, "A hears one stream through the prompt");
    assert_one_stream(&at_b, rig.a.ssrc, "B hears one stream");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prompt_plays_to_the_dtls_caller_of_a_held_dtls_to_sdes_call() {
    assert_prompt_plays_while_held(offerer_rig("prompt-dtls-sdes").await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prompt_plays_to_the_sdes_caller_of_a_held_sdes_to_dtls_call() {
    assert_prompt_plays_while_held(callee_rig("prompt-sdes-dtls").await).await;
}

// ---- the SDES party's own RTCP port -----------------------------------------------------------------

/// A desk phone that keeps RTCP on a port of its own, bridged to a multiplexing browser: the
/// reports of each reach the other before the hold, while it is held and after the release, under
/// each party's own SRTCP context.
async fn assert_desk_rtcp_port_keeps_flowing(built: Built, desk_is_b: bool) {
    let Built { mut rig, desk_rtcp } = built;
    let (desk_rtcp_socket, engine_rtcp) = desk_rtcp.expect("a desk phone with an RTCP port");
    rig.warm_up().await;
    let report = |ssrc: u32| {
        let mut report = vec![0x80, 200, 0x00, 0x06];
        report.extend_from_slice(&ssrc.to_be_bytes());
        report.extend_from_slice(&sender_info());
        report
    };
    let mut buffer = [0u8; 2048];
    for phase in 0..3u16 {
        match phase {
            1 => rig.hold().await.expect("held"),
            2 => rig.release().await,
            _ => {}
        }
        // Media first after the release: the first packet of each stream fixes how the flow numbers
        // it, and a report naming a stream whose numbering is not known yet is not relayed (RFC 3550
        // §7.2: a translator may drop RTCP it cannot translate).
        if phase == 2 {
            let (heard_a, heard_b) = rig.run(4, LOUD, None).await;
            assert_eq!(heard_a.rejected + heard_b.rejected, 0, "after the release");
        }
        let (browser, desk) = if desk_is_b {
            (&mut rig.a, &mut rig.b)
        } else {
            (&mut rig.b, &mut rig.a)
        };
        // The browser's report reaches the desk phone's RTCP port as SRTCP under the desk's key.
        let mut sealed = Vec::new();
        browser
            .leg
            .as_mut()
            .expect("browser leg")
            .protect(&report(browser.ssrc), &mut sealed)
            .expect("the browser seals a report");
        let mut reached_desk = false;
        for _ in 0..10 {
            browser
                .socket
                .send_to(&sealed, browser.engine)
                .await
                .expect("send");
            if let Ok(Ok((len, _))) = timeout(
                Duration::from_millis(150),
                desk_rtcp_socket.recv_from(&mut buffer),
            )
            .await
            {
                let mut clear = Vec::new();
                if desk
                    .leg
                    .as_mut()
                    .expect("desk leg")
                    .unprotect(&buffer[..len], &mut clear)
                    .is_ok()
                {
                    reached_desk = true;
                    break;
                }
            }
        }
        assert!(
            reached_desk,
            "phase {phase}: the browser's report reaches the desk RTCP port"
        );
        // The desk phone's report from its RTCP port reaches the browser under the DTLS keys.
        let mut sealed = Vec::new();
        desk.leg
            .as_mut()
            .expect("desk leg")
            .protect(&report(desk.ssrc), &mut sealed)
            .expect("the desk seals a report");
        let mut reached_browser = false;
        for _ in 0..10 {
            desk_rtcp_socket
                .send_to(&sealed, engine_rtcp)
                .await
                .expect("send");
            let heard = browser.listen(Duration::from_millis(150)).await;
            if !heard.rtcp.is_empty() && heard.rejected == 0 {
                reached_browser = true;
                break;
            }
        }
        assert!(
            reached_browser,
            "phase {phase}: the desk phone's report reaches the browser"
        );
        // Media still crosses between the reports.
        let (heard_a, heard_b) = rig.run(4, LOUD, None).await;
        assert_eq!(heard_a.rejected + heard_b.rejected, 0, "phase {phase}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_callees_own_rtcp_port_keeps_flowing_through_a_hold_of_a_dtls_to_sdes_call() {
    let built = dtls_offerer_transcrypt(
        "rtcp-held-dtls-sdes",
        Shape {
            desk_rtcp: true,
            ..Shape::default()
        },
    )
    .await;
    assert_desk_rtcp_port_keeps_flowing(built, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_callers_own_rtcp_port_keeps_flowing_through_a_hold_of_an_sdes_to_dtls_call() {
    let built = dtls_transcrypt(
        "rtcp-held-sdes-dtls",
        Shape {
            desk_rtcp: true,
            ..Shape::default()
        },
    )
    .await;
    assert_desk_rtcp_port_keeps_flowing(built, false).await;
}

// ---- a conference seat ------------------------------------------------------------------------------

/// A plain third party joined to `room`, and the engine address it talks to.
async fn join_plain_third_party(rig: &Rig, room: &str) -> (UdpSocket, SocketAddr) {
    let (socket, addr) = phone_at(Ipv4Addr::new(127, 0, 0, 4)).await;
    let joined = rig
        .engine
        .handle(
            CLIENT,
            Command::ConferenceJoin {
                conference_id: room.into(),
                from_tag: "joiner".into(),
                sdp: sdp_for(addr, true),
                role: ConferenceRole::Talker,
                profile: ProfileFlags::default(),
                dtmf: ConferenceDtmf::Events,
            },
        )
        .await;
    let engine_addr = sdp::parse(&ok_sdp_text(&joined))
        .expect("join answer")
        .remote_rtp;
    (socket, engine_addr)
}

fn audible(payload: &[u8]) -> bool {
    payload.iter().any(|byte| *byte != SILENT)
}

/// One line per refused datagram, marking those that did not come from the engine's own leg: a
/// datagram from anywhere else is somebody else's stream on a shared loopback port, not the room's.
fn describe_refused(
    refused: &[(u16, Rejection)],
    seated_at: std::time::Instant,
    engine: SocketAddr,
) -> String {
    refused
        .iter()
        .map(|(frame, rejection)| {
            format!(
                "frame {frame}, +{} ms, {}: {}",
                rejection
                    .arrived
                    .saturating_duration_since(seated_at)
                    .as_millis(),
                if rejection.source == engine {
                    "from the engine leg"
                } else {
                    "FROM ANOTHER SOURCE"
                },
                rejection.describe(),
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Seat `tag`'s party of the call in a room with a plain third party: the seated party and the
/// joiner hear each other mixed, the seated party decrypting the mix under its own context (the
/// association or the SDES key the call had), and the party left behind is released.
async fn assert_party_seated_and_mixed(mut rig: Rig, tag: &str, kind_before: PipelineKind) {
    rig.warm_up().await;
    rig.run(6, LOUD, None).await;
    assert_eq!(rig.kind(), kind_before);
    let seated = rig
        .engine
        .handle(
            CLIENT,
            Command::ConferenceSeat {
                call_id: rig.call_id.into(),
                from_tag: tag.into(),
                conference_id: "room-transcrypt".into(),
                role: ConferenceRole::Talker,
                dtmf: ConferenceDtmf::Events,
            },
        )
        .await;
    assert!(
        matches!(seated, CmdResult::Ok { .. }),
        "a leg of a transcrypted call is seated: {seated:?}"
    );
    assert_eq!(rig.kind(), PipelineKind::Seated);
    let seated_at = std::time::Instant::now();
    let (joiner, engine_joiner) = join_plain_third_party(&rig, "room-transcrypt").await;
    let seated_is_a = tag == "a";
    let mut heard_by_joiner = false;
    let mut heard_by_seated = false;
    let mut rejected = 0usize;
    let mut refused = Vec::new();
    let mut buffer = [0u8; 2048];
    for frame in 0..80u16 {
        let sequence = 3000 + frame;
        {
            let party = if seated_is_a { &mut rig.a } else { &mut rig.b };
            let packet = g711_rtp(0, sequence, party.ssrc, LOUD);
            let sealed = party.seal(&packet);
            party
                .socket
                .send_to(&sealed, party.engine)
                .await
                .expect("the seated party sends");
        }
        joiner
            .send_to(&g711_rtp(0, sequence, 0x0C0C_0C0C, LOUD), engine_joiner)
            .await
            .expect("the joiner sends");
        tokio::time::sleep(Duration::from_millis(20)).await;
        while let Ok(Ok((len, _))) =
            timeout(Duration::from_millis(1), joiner.recv_from(&mut buffer)).await
        {
            if len > 12 && (buffer[1] & 0x7f) < 64 && audible(&buffer[12..len]) {
                heard_by_joiner = true;
            }
        }
        let party = if seated_is_a { &mut rig.a } else { &mut rig.b };
        let heard = party.listen(Duration::from_millis(2)).await;
        rejected += heard.rejected;
        refused.extend(
            heard
                .rejections
                .iter()
                .map(|rejection| (frame, rejection.clone())),
        );
        if heard.media.iter().any(|packet| audible(&packet.payload)) {
            heard_by_seated = true;
        }
    }
    let party = if seated_is_a { &rig.a } else { &rig.b };
    assert_eq!(
        rejected,
        0,
        "the seated party decrypts every datagram of the room under its own context. The engine \
         leg is {} and the party sent ssrc {:#010x}; rejected datagrams, with the frame they \
         arrived in and how long after the seat:\n{}",
        party.engine,
        party.ssrc,
        describe_refused(&refused, seated_at, party.engine)
    );
    assert!(heard_by_joiner, "the joiner hears the seated party");
    assert!(heard_by_seated, "the seated party hears the joiner");
    // The party left behind was released with its keying: nothing of the call is still bridged.
    let call = rig.engine.calls.get(rig.call_id).expect("call");
    assert!(call.far.is_none(), "the call keeps the one seated leg");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_dtls_caller_of_a_dtls_to_sdes_call_is_seated_and_mixed() {
    assert_party_seated_and_mixed(
        offerer_rig("seat-dtls-of-dtls-sdes").await,
        "a",
        PipelineKind::DtlsOffererTranscrypt,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sdes_callee_of_a_dtls_to_sdes_call_is_seated_and_mixed() {
    assert_party_seated_and_mixed(
        offerer_rig("seat-sdes-of-dtls-sdes").await,
        "b",
        PipelineKind::DtlsOffererTranscrypt,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sdes_caller_of_an_sdes_to_dtls_call_is_seated_and_mixed() {
    assert_party_seated_and_mixed(
        callee_rig("seat-sdes-of-sdes-dtls").await,
        "a",
        PipelineKind::DtlsTranscrypt,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_dtls_callee_of_an_sdes_to_dtls_call_is_seated_and_mixed() {
    assert_party_seated_and_mixed(
        callee_rig("seat-dtls-of-sdes-dtls").await,
        "b",
        PipelineKind::DtlsTranscrypt,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leg_of_a_transcode_twin_is_seated_and_mixed() {
    let shape = Shape {
        twin: true,
        ..Shape::default()
    };
    assert_party_seated_and_mixed(
        dtls_offerer_transcrypt("seat-twin-dtls-sdes", shape)
            .await
            .rig,
        "b",
        PipelineKind::DtlsOffererTranscryptMedia,
    )
    .await;
    assert_party_seated_and_mixed(
        dtls_transcrypt("seat-twin-sdes-dtls", shape).await.rig,
        "b",
        PipelineKind::DtlsTranscryptMedia,
    )
    .await;
    assert_party_seated_and_mixed(
        dtls_offerer_transcrypt("seat-twin-dtls-sdes-a", shape)
            .await
            .rig,
        "a",
        PipelineKind::DtlsOffererTranscryptMedia,
    )
    .await;
    assert_party_seated_and_mixed(
        dtls_transcrypt("seat-twin-sdes-dtls-a", shape).await.rig,
        "a",
        PipelineKind::DtlsTranscryptMedia,
    )
    .await;
}

/// A call that is held cannot be seated while its split holds the actor (a seat takes a leg off a
/// room-less owner), and says so by the split's own token; it never half-seats.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_transcrypted_call_is_not_seated_while_a_split_holds_it() {
    let mut rig = offerer_rig("seat-while-split").await;
    rig.warm_up().await;
    let bot = bot().await;
    let attached = rig
        .engine
        .handle(CLIENT, attach_command(&rig, &bot, None))
        .await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    let seated = rig
        .engine
        .handle(
            CLIENT,
            Command::ConferenceSeat {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                conference_id: "room".into(),
                role: ConferenceRole::Talker,
                dtmf: ConferenceDtmf::Events,
            },
        )
        .await;
    match seated {
        CmdResult::Error { reason } => assert!(reason.contains("split"), "{reason}"),
        other => panic!("a split call must not be seated: {other:?}"),
    }
}

// ---- a DTLS re-handshake while held -------------------------------------------------------------------

/// The DTLS party comes back with another certificate while the call is held: a new association
/// (RFC 8842 §3.1) cannot be carried by an actor that has none, so the hold ends first and the call
/// is back on its bridge. The SDES party keeps its leg through it, so its replay window still refuses
/// what it had already sent, and the new association relays under it.
async fn assert_rehandshake_releases_the_hold(
    mut rig: Rig,
    dtls_is_a: bool,
    browser_addr: SocketAddr,
) {
    rig.warm_up().await;
    rig.run(4, LOUD, None).await;
    rig.hold().await.expect("held");
    rig.run(4, LOUD, None).await;
    let replayed = if dtls_is_a {
        rig.b.last_sent.clone()
    } else {
        rig.a.last_sent.clone()
    };

    let other = DtlsCertificate::generate().expect("second certificate");
    let (reoffer_sdp, reoffer_profile, answer_sdp) = {
        let reoffer = rig.reoffer.as_ref().expect("re-offer");
        if dtls_is_a {
            // The browser is A: it re-offers under its new certificate; the desk answer is unchanged.
            (
                browser_offer(browser_addr, &other.fingerprint()),
                reoffer.profile.clone(),
                reoffer.answer.clone(),
            )
        } else {
            // The browser is B: the desk phone re-offers unchanged and B answers under the new one.
            (
                reoffer.sdp.clone(),
                reoffer.profile.clone(),
                browser_answer(browser_addr, &other.fingerprint()),
            )
        }
    };
    let result = reoffer_from(&rig.engine, rig.call_id, "a", reoffer_sdp, reoffer_profile).await;
    assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
    answer_from_b(
        &rig.engine,
        rig.call_id,
        answer_sdp,
        ProfileFlags::default(),
    )
    .await;
    assert!(
        !rig.engine.is_secure_held(rig.call_id),
        "the hold ended before the new association"
    );
    assert_eq!(rig.kind(), rig.original, "back on its bridge");
    assert!(
        !rig.engine.media.is_media_call(rig.call_id),
        "no actor is left waiting for a key it will never get"
    );

    let engine_fingerprint = rig.engine.engine_fingerprint().expect("engine fingerprint");
    let browser = if dtls_is_a { &mut rig.a } else { &mut rig.b };
    let fresh = if dtls_is_a {
        drive_peer_dtls(
            browser.socket.clone(),
            browser.engine,
            &other,
            &engine_fingerprint,
            siphon_rtp_dtls::DtlsRole::Server,
        )
        .await
    } else {
        drive_peer_dtls(
            browser.socket.clone(),
            browser.engine,
            &other,
            &engine_fingerprint,
            siphon_rtp_dtls::DtlsRole::Client,
        )
        .await
    };
    browser.leg = Some(fresh);
    // The new association carries media both ways under the SDES leg that was kept.
    let mut heard_a = Heard::default();
    let mut heard_b = Heard::default();
    for _ in 0..60 {
        let (a, b) = rig.exchange(LOUD, 0).await;
        heard_a.absorb(a);
        heard_b.absorb(b);
        if !heard_a.media.is_empty() && !heard_b.media.is_empty() {
            break;
        }
    }
    assert!(
        !heard_a.media.is_empty() && !heard_b.media.is_empty(),
        "the new association relays both ways: {heard_a:?} {heard_b:?}"
    );
    assert_eq!(heard_a.rejected + heard_b.rejected, 0);
    // The SDES party's replay window survived the whole exchange: a datagram it had sent is refused.
    let desk = if dtls_is_a { &rig.b } else { &rig.a };
    desk.socket
        .send_to(&replayed, desk.engine)
        .await
        .expect("replay");
    let browser = if dtls_is_a { &mut rig.a } else { &mut rig.b };
    let replay = browser.listen(Duration::from_millis(150)).await;
    assert!(
        replay.media.is_empty(),
        "a datagram the desk phone had already sent is refused by its kept leg: {replay:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_callers_rehandshake_while_held_releases_the_hold_and_keeps_the_sdes_leg() {
    let built = dtls_offerer_transcrypt("rehandshake-dtls-sdes", Shape::default()).await;
    let addr = built.rig.a.socket.local_addr().expect("browser address");
    assert_rehandshake_releases_the_hold(built.rig, true, addr).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_callees_rehandshake_while_held_releases_the_hold_and_keeps_the_sdes_leg() {
    let built = dtls_transcrypt("rehandshake-sdes-dtls", Shape::default()).await;
    let addr = built.rig.b.socket.local_addr().expect("browser address");
    assert_rehandshake_releases_the_hold(built.rig, false, addr).await;
}

// ---- review round 1 ---------------------------------------------------------------------------------

/// Seating the SDES party while a bridge packet handler still holds a clone of its leg (a datagram in
/// flight when the flows are deregistered) must move the live context, not rebuild one from a
/// rollover snapshot: a datagram the leg had accepted is still a replay in the room (RFC 3711
/// §3.3.2), and the straggler is left with an inert leg.
async fn assert_seat_keeps_the_replay_window(rig: Rig, sdes_tag: &str) {
    let mut rig = rig;
    rig.warm_up().await;
    rig.run(8, LOUD, None).await;
    let dtls_endpoint = {
        let call = rig.engine.calls.get(rig.call_id).expect("call");
        if sdes_tag == "b" {
            call.near.rtp.id
        } else {
            call.far_leg().rtp.id
        }
    };
    // The straggler: a handler that cloned the leg before the flows went.
    let straggler = rig
        .engine
        .dtls_bridge()
        .plain_leg(dtls_endpoint)
        .expect("the bridge holds the SDES leg");
    let sdes = if sdes_tag == "b" {
        &mut rig.b
    } else {
        &mut rig.a
    };
    sdes.send_frame(LOUD, 0).await;
    let replayed = sdes.last_sent.clone();
    tokio::time::sleep(Duration::from_millis(60)).await;
    let seated = rig
        .engine
        .handle(
            CLIENT,
            Command::ConferenceSeat {
                call_id: rig.call_id.into(),
                from_tag: sdes_tag.into(),
                conference_id: "room-replay".into(),
                role: ConferenceRole::Talker,
                dtmf: ConferenceDtmf::Events,
            },
        )
        .await;
    assert!(matches!(seated, CmdResult::Ok { .. }), "{seated:?}");
    let (joiner, _engine_joiner) = join_plain_third_party(&rig, "room-replay").await;
    let sdes = if sdes_tag == "b" {
        &mut rig.b
    } else {
        &mut rig.a
    };
    // Nothing new is sent: only the datagram the leg had accepted before the seat, again.
    let mut buffer = [0u8; 2048];
    for _ in 0..6 {
        sdes.socket
            .send_to(&replayed, sdes.engine)
            .await
            .expect("replay");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut audible_packets = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
    while let Ok(Ok((len, _))) =
        tokio::time::timeout_at(deadline, joiner.recv_from(&mut buffer)).await
    {
        if len > 12 && (buffer[1] & 0x7f) < 64 && audible(&buffer[12..len]) {
            audible_packets += 1;
        }
    }
    assert_eq!(
        audible_packets, 0,
        "a replayed datagram is not heard in the room"
    );
    drop(straggler);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seating_the_sdes_callee_with_a_handler_in_flight_keeps_its_replay_window() {
    assert_seat_keeps_the_replay_window(offerer_rig("seat-replay-dtls-sdes").await, "b").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seating_the_sdes_caller_with_a_handler_in_flight_keeps_its_replay_window() {
    assert_seat_keeps_the_replay_window(callee_rig("seat-replay-sdes-dtls").await, "a").await;
}

/// A held relay whose DTLS peer comes back with a new certificate and whose answer would also need
/// the transcode twin: the hold would be released onto the bridge and the twin installed over it with
/// a fresh SDES context, so the answer is refused by name before anything changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rehandshake_that_also_needs_the_twin_is_refused_while_held_and_changes_nothing() {
    let built = dtls_offerer_transcrypt("rehandshake-twin", Shape::default()).await;
    let addr = built.rig.a.socket.local_addr().expect("browser address");
    let mut rig = built.rig;
    rig.warm_up().await;
    rig.run(4, LOUD, None).await;
    rig.hold().await.expect("held");
    let before = rig
        .engine
        .media
        .secure_legs(rig.call_id)
        .1
        .expect("the SDES leg");
    let other = DtlsCertificate::generate().expect("second certificate");
    let (profile, answer) = {
        let reoffer = rig.reoffer.as_ref().expect("re-offer");
        (reoffer.profile.clone(), reoffer.answer.clone())
    };
    let result = reoffer_from(
        &rig.engine,
        rig.call_id,
        "a",
        browser_offer(addr, &other.fingerprint()),
        profile,
    )
    .await;
    assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
    let answered = rig
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: answer,
                profile: ProfileFlags {
                    record_call: true,
                    ..Default::default()
                },
                association: None,
            },
        )
        .await;
    match answered {
        CmdResult::Error { reason } => assert!(
            reason.contains("secure-transcrypt-renegotiation-unsupported"),
            "{reason}"
        ),
        other => panic!("the answer must be refused by name: {other:?}"),
    }
    assert!(rig.engine.is_secure_held(rig.call_id), "still held");
    assert_eq!(rig.kind(), rig.held);
    let after = rig
        .engine
        .media
        .secure_legs(rig.call_id)
        .1
        .expect("the SDES leg");
    assert!(
        Arc::ptr_eq(&before, &after),
        "the SDES leg was not replaced"
    );
    let (heard_a, heard_b) = rig.run(6, LOUD, None).await;
    assert_eq!(heard_a.rejected + heard_b.rejected, 0);
    assert!(!heard_a.media.is_empty() && !heard_b.media.is_empty());
}

/// A prompt played toward the SDES party while held, then the DTLS peer re-handshakes and resumes
/// its own SSRC: the SDES peer receives one contiguous stream and no index is reused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rehandshake_after_a_prompt_continues_the_sdes_peers_stream() {
    let built = dtls_offerer_transcrypt("rehandshake-prompt", Shape::default()).await;
    let addr = built.rig.a.socket.local_addr().expect("browser address");
    let mut rig = built.rig;
    rig.warm_up().await;
    let (_, mut at_b) = rig.run(6, LOUD, None).await;
    rig.hold().await.expect("held");
    let played = rig
        .engine
        .handle(
            CLIENT,
            Command::PlayMedia {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                source: PlayMediaSource::Tone {
                    tone: "ringback_eu".into(),
                },
                repeat_times: None,
                start_pos_ms: None,
                duration_ms: Some(400),
                overlay: false,
                gain_decibels: None,
                to_tag: Some("b".into()),
            },
        )
        .await;
    assert!(matches!(played, CmdResult::Ok { .. }), "{played:?}");
    // The browser says nothing while the prompt plays: the actor numbers the desk phone's stream on its
    // own clock and runs ahead of what the browser will send when it comes back.
    let during = rig.b.listen(Duration::from_millis(700)).await;
    assert!(
        during.media.len() >= 15,
        "the prompt runs on the actor's clock: {}",
        during.media.len()
    );
    at_b.absorb(during);

    let other = DtlsCertificate::generate().expect("second certificate");
    let (profile, answer) = {
        let reoffer = rig.reoffer.as_ref().expect("re-offer");
        (reoffer.profile.clone(), reoffer.answer.clone())
    };
    let result = reoffer_from(
        &rig.engine,
        rig.call_id,
        "a",
        browser_offer(addr, &other.fingerprint()),
        profile,
    )
    .await;
    assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
    answer_from_b(&rig.engine, rig.call_id, answer, ProfileFlags::default()).await;
    assert_eq!(rig.kind(), rig.original, "back on its bridge");
    let engine_fingerprint = rig.engine.engine_fingerprint().expect("engine fingerprint");
    let fresh = drive_peer_dtls(
        rig.a.socket.clone(),
        rig.a.engine,
        &other,
        &engine_fingerprint,
        siphon_rtp_dtls::DtlsRole::Server,
    )
    .await;
    rig.a.leg = Some(fresh);
    let mut resumed = Heard::default();
    for _ in 0..8 {
        let (_, b) = rig.exchange(LOUD, 0).await;
        resumed.absorb(b);
    }
    // The browser's frames are carried on at once, numbered after what the actor sent (allowing the
    // few the engine drops while it installs the new key); none are lost to index reuse.
    assert!(
        resumed.media.len() >= 5,
        "the resumed stream reaches the desk phone: {}",
        resumed.media.len()
    );
    at_b.absorb(resumed);
    assert_eq!(
        at_b.rejected, 0,
        "every datagram decrypts at the desk phone"
    );
    assert!(at_b.media.len() > 30, "heard {}", at_b.media.len());
    for pair in at_b.media.windows(2) {
        assert_eq!(pair[1].ssrc, pair[0].ssrc, "one SSRC: {pair:?}");
        assert_eq!(
            pair[1].sequence,
            pair[0].sequence.wrapping_add(1),
            "contiguous sequence across the prompt and the re-handshake: {pair:?}"
        );
    }
}
