#![cfg(test)]

//! A held call whose re-offer resolves to a decoding DTLS twin and whose install then fails gets its
//! actor back from what the old one left: the association's retained leg, on the leg of the party
//! the twin keys by DTLS. A DTLS **caller** twin (`DtlsOffererMedia`) keys A, so its leg is A's; a
//! rebuild that looked on B's endpoint found nothing retained and left the call without an actor.

use super::secure_hold::*;
use super::*;
use siphon_rtp_dtls::DtlsCertificate;

/// A held `DtlsOfferer` call: A a DTLS-SRTP caller behind ICE, B plain, held in the decoding actor.
/// Returns the rig and A's re-offer, which keeps A's certificate and ICE credentials.
async fn held_dtls_offerer() -> (Rig, String) {
    let engine = engine_with_dispatcher();
    let socket_a = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("bind a"),
    );
    let addr_a = socket_a.local_addr().expect("addr a");
    let signalled: SocketAddr = "192.0.2.10:40000".parse().expect("signalled address");
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let caller = DtlsCertificate::generate().expect("caller cert");
    let call_id = "held-dtls-caller-rebuild";
    let offer_sdp = nated_ice_dtls_offerer_sdp(signalled, addr_a, &caller.fingerprint());
    let offered = offer_from_a(&engine, call_id, offer_sdp.clone(), plain_far_leg()).await;
    let answered = answer_from_b(&engine, call_id, sdp_for(addr_b, true), Default::default()).await;
    let engine_near = answered.remote_rtp;
    let engine_fingerprint = answered.fingerprint.clone().expect("engine fingerprint");
    let ufrag = answered.ice_ufrag.clone().expect("engine ufrag");
    let pwd = answered.ice_pwd.clone().expect("engine pwd");
    let check =
        nominating_binding_request(&[7u8; 12], &format!("{ufrag}:{A_UFRAG}"), pwd.as_bytes());
    socket_a.send_to(&check, engine_near).await.expect("check");
    let leg = peer_dtls_handshake_server(
        socket_a.clone(),
        addr_a,
        engine_near,
        &caller,
        &engine_fingerprint,
    )
    .await;
    let mut rig = Rig {
        engine,
        call_id,
        a: Phone::new(socket_a, engine_near, Some(leg), 0x0A0A_0A0A),
        b: Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B),
        original: PipelineKind::DtlsOfferer,
        held: PipelineKind::DtlsOffererMedia,
        reoffer: None,
    };
    rig.warm_up().await;
    rig.run(4, LOUD, None).await;
    rig.hold().await.expect("held");
    assert_eq!(rig.kind(), PipelineKind::DtlsOffererMedia);
    rig.run(4, LOUD, None).await;
    (rig, offer_sdp)
}

/// A's re-offer: its own transport and certificate, PCMU first and then a codec the engine has no
/// codec for, which the engine passes on to B.
fn reoffer_with_an_unbuildable_codec(offer: &str) -> String {
    let reoffer = offer.replace(
        "UDP/TLS/RTP/SAVPF 0\r\na=rtpmap:0 PCMU/8000\r\n",
        "UDP/TLS/RTP/SAVPF 0 96\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:96 X-NO-SUCH-CODEC/8000\r\n",
    );
    assert_ne!(reoffer, offer, "the re-offer adds the codec");
    reoffer.replacen("o=- 1 1 ", "o=- 1 2 ", 1)
}

/// B's answer to the re-offer: noise suppression makes the call need its decoded audio (the twin),
/// and B selects the codec from A's offer that the engine cannot build, so the twin's install fails
/// once the old actor has stopped, before it registers anything.
fn undecodable_answer(addr_b: SocketAddr) -> String {
    format!(
        "v=0\r\no=- 2 2 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 96\r\na=rtpmap:96 X-NO-SUCH-CODEC/8000\r\na=rtcp-mux\r\n",
        ip = addr_b.ip(),
        port = addr_b.port(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_dtls_caller_whose_twin_install_fails_gets_its_actor_back_from_the_callers_association(
) {
    let (mut rig, reoffer_sdp) = held_dtls_offerer().await;
    let addr_b = rig.b.socket.local_addr().expect("addr b");

    let result = reoffer_from(
        &rig.engine,
        rig.call_id,
        "a",
        reoffer_with_an_unbuildable_codec(&reoffer_sdp),
        plain_far_leg(),
    )
    .await;
    assert!(
        matches!(result, CmdResult::Ok { .. }),
        "re-offer: {result:?}"
    );
    let answer = rig
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: undecodable_answer(addr_b),
                profile: ProfileFlags {
                    noise_suppression: true,
                    ..Default::default()
                },
                association: None,
            },
        )
        .await;
    assert!(
        matches!(answer, CmdResult::Error { .. }),
        "the twin's install fails: {answer:?}"
    );
    let reason = match &answer {
        CmdResult::Error { reason } => reason.clone(),
        _ => String::new(),
    };
    assert!(
        reason.contains("cannot decode"),
        "refused by the twin's install, after the old actor stopped: {reason}"
    );
    assert!(rig.engine.is_secure_held(rig.call_id), "still held");
    assert!(
        rig.engine.media.is_media_call(rig.call_id),
        "the held call has its actor back after the failed install"
    );

    // The rebuilt actor carries both directions under the caller's own association.
    let mut at_a = Heard::default();
    let mut at_b = Heard::default();
    for _ in 0..40 {
        let (heard_a, heard_b) = rig.exchange(LOUD, 0).await;
        at_a.absorb(heard_a);
        at_b.absorb(heard_b);
        if !at_a.media.is_empty() && !at_b.media.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        !at_a.media.is_empty() && !at_b.media.is_empty(),
        "media crosses the rebuilt actor both ways (A {} packets, B {})",
        at_a.media.len(),
        at_b.media.len()
    );
    assert_eq!(
        at_a.rejected,
        0,
        "A decrypts everything under its own context: {}",
        at_a.describe_rejections()
    );
}
