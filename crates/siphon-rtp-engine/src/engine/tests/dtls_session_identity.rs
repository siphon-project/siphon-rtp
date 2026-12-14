//! The identity of a DTLS-SRTP association on the one-sided DTLS kinds (a plain caller toward a DTLS
//! callee, `PipelineKind::Dtls`; a DTLS caller toward a plain callee, `PipelineKind::DtlsOfferer`):
//! a changed `a=tls-id` is a new association (RFC 8842 §3.1), and an answer that picks no DTLS role
//! is refused (RFC 5763 §5).

use super::*;
use crate::srtp_bridge::run_redirect_dispatcher;
use siphon_rtp_dtls::DtlsCertificate;

fn dispatch(engine: &Engine<UdpLoopbackDatapath>) {
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
}

/// A's SRTP reaches B in the clear under `leg`, the caller's keyed side of the association.
async fn caller_media_reaches_the_callee(
    socket_a: &UdpSocket,
    engine_near: SocketAddr,
    phone_b: &UdpSocket,
    leg: &mut siphon_rtp_srtp::leg::SecureLeg,
    ssrc: u32,
) {
    let media = rtp(ssrc);
    let mut sealed = Vec::new();
    leg.protect(&media, &mut sealed).expect("caller protect");
    let mut buffer = [0u8; 2048];
    for _ in 0..25 {
        socket_a
            .send_to(&sealed, engine_near)
            .await
            .expect("a send");
        if let Ok(Ok((len, _))) =
            timeout(Duration::from_millis(150), phone_b.recv_from(&mut buffer)).await
        {
            assert_eq!(
                &buffer[..len],
                media.as_slice(),
                "A's SRTP reaches B decrypted"
            );
            return;
        }
    }
    panic!("A's media never reached B");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dtls_offerers_new_tls_id_on_the_same_certificate_runs_a_new_handshake() {
    // RFC 8842 §3.1 / §5.5: A re-offers on the same certificate and `a=setup` but a new `a=tls-id`,
    // which is a new association: A starts a new handshake, so the engine must handshake again and
    // key the bridge from it, not keep the old session (whose keys A has dropped).
    let engine = Engine::new(UdpLoopbackDatapath::new());
    dispatch(&engine);
    let socket_a = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("bind a"),
    );
    let addr_a = socket_a.local_addr().expect("addr a");
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let caller = DtlsCertificate::generate().expect("caller cert");
    let call_id = "dtls-offerer-tls-id";

    let offer = |tls_id: &str| {
        dtls_offer_with(
            addr_a,
            Some(&caller.fingerprint()),
            Some("actpass"),
            Some(tls_id),
        )
    };
    offer_from_a(
        &engine,
        call_id,
        offer("0123456789abcdefghij"),
        plain_far_leg(),
    )
    .await;
    let answered = answer_from_b(
        &engine,
        call_id,
        sdp_for(addr_b, true),
        ProfileFlags::default(),
    )
    .await;
    let engine_near = answered.remote_rtp;
    let engine_fingerprint = answered.fingerprint.clone().expect("engine fingerprint");
    let mut first = peer_dtls_handshake_server(
        socket_a.clone(),
        addr_a,
        engine_near,
        &caller,
        &engine_fingerprint,
    )
    .await;
    caller_media_reaches_the_callee(&socket_a, engine_near, &phone_b, &mut first, 0x0A0A_0A01)
        .await;

    ok_sdp_text(
        &reoffer_from(
            &engine,
            call_id,
            "a",
            offer("klmnopqrstuvwxyz0123"),
            plain_far_leg(),
        )
        .await,
    );
    let renewed = answer_from_b(
        &engine,
        call_id,
        sdp_for(addr_b, true),
        ProfileFlags::default(),
    )
    .await;
    assert_ne!(renewed.tls_id, answered.tls_id, "a new association");
    assert_eq!(renewed.setup, answered.setup, "on the same roles");
    let mut second = peer_dtls_handshake_server(
        socket_a.clone(),
        addr_a,
        renewed.remote_rtp,
        &caller,
        &engine_fingerprint,
    )
    .await;
    caller_media_reaches_the_callee(&socket_a, engine_near, &phone_b, &mut second, 0x0A0A_0A02)
        .await;
}

#[tokio::test]
async fn a_dtls_callee_answer_that_picks_no_role_is_refused_before_anything_is_installed() {
    // A plain caller toward a DTLS callee (`PipelineKind::Dtls`): the engine offers `actpass`, so B
    // MUST answer `active` or `passive` (RFC 5763 §5, RFC 8842 §5.3). `actpass` and `holdconn` are
    // refused by name with the call left unanswered and no association registered.
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_phone_a, addr_a) = phone().await;
    let (_phone_b, addr_b) = phone().await;
    let callee = DtlsCertificate::generate().expect("callee cert");
    let call_id = "dtls-callee-no-role";
    offer_from_a(
        &engine,
        call_id,
        sdp_for(addr_a, true),
        ProfileFlags {
            transport_protocol: Some("UDP/TLS/RTP/SAVPF".into()),
            ..Default::default()
        },
    )
    .await;
    let answer = |setup: &str| Command::Answer {
        call_id: call_id.into(),
        from_tag: "a".into(),
        to_tag: "b".into(),
        sdp: dtls_offer_with(addr_b, Some(&callee.fingerprint()), Some(setup), None),
        profile: ProfileFlags::default(),
        association: None,
    };
    for setup in ["actpass", "holdconn"] {
        match engine.handle(CLIENT, answer(setup)).await {
            CmdResult::Error { reason } => {
                assert!(
                    reason.contains("secure-answer-unkeyable"),
                    "{setup}: {reason}"
                );
                assert!(reason.contains("a=setup"), "{setup}: {reason}");
            }
            other => panic!("{setup}: expected a refusal, got {other:?}"),
        }
        assert_eq!(engine.dtls_bridge().session_count(), 0, "{setup}");
        assert!(
            engine.calls.get(call_id).expect("call").to_tag.is_none(),
            "{setup}: the call stays unanswered"
        );
    }
    assert!(matches!(
        engine.handle(CLIENT, answer("active")).await,
        CmdResult::Ok { .. }
    ));
    assert_eq!(
        engine.calls.get(call_id).expect("call").pipeline,
        PipelineKind::Dtls
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dtls_callee_answer_without_a_setup_makes_the_engine_the_client() {
    // RFC 4145 §4.1: "The default value of the setup attribute ... is 'passive' in the answer", so a
    // callee that answers the engine's `actpass` offer without `a=setup` is passive and the engine is
    // the DTLS client (RFC 5763 §5). Both waiting for a ClientHello would never key the call.
    let engine = Engine::new(UdpLoopbackDatapath::new());
    dispatch(&engine);
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let peer_b = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
            .await
            .expect("bind b"),
    );
    let addr_b = peer_b.local_addr().expect("addr b");
    let callee = DtlsCertificate::generate().expect("callee cert");
    let call_id = "dtls-callee-no-setup";
    let offered = offer_from_a(
        &engine,
        call_id,
        sdp_for(addr_a, true),
        ProfileFlags {
            transport_protocol: Some("UDP/TLS/RTP/SAVPF".into()),
            ..Default::default()
        },
    )
    .await;
    let engine_fingerprint = offered.fingerprint.clone().expect("engine fingerprint");
    answer_from_b(
        &engine,
        call_id,
        dtls_offer_with(addr_b, Some(&callee.fingerprint()), None, None),
        ProfileFlags::default(),
    )
    .await;
    let mut leg = drive_peer_dtls(
        peer_b.clone(),
        offered.remote_rtp,
        &callee,
        &engine_fingerprint,
        siphon_rtp_dtls::DtlsRole::Server,
        false,
    )
    .await;
    let media = rtp(0x0B0B_0B01);
    let mut sealed = Vec::new();
    leg.protect(&media, &mut sealed).expect("callee protect");
    let mut buffer = [0u8; 2048];
    for _ in 0..25 {
        peer_b
            .send_to(&sealed, offered.remote_rtp)
            .await
            .expect("b send");
        if let Ok(Ok((len, _))) =
            timeout(Duration::from_millis(150), phone_a.recv_from(&mut buffer)).await
        {
            assert_eq!(&buffer[..len], media.as_slice());
            return;
        }
    }
    panic!("B's media never reached A");
}
