//! The identity and keying of each association on a call with DTLS-SRTP on both legs across
//! renegotiation: a new `a=tls-id` (RFC 8842 §3.1), an answer that picks no role or takes the RFC 4145
//! §4.1 default, a handshake of a replaced association, and an install that fails.

use super::*;

/// `sdp` with an `a=tls-id` (RFC 8842 §4) in its audio section.
fn with_tls_id(sdp: &str, tls_id: &str) -> String {
    sdp.replace("a=mid:0\r\n", &format!("a=tls-id:{tls_id}\r\na=mid:0\r\n"))
}

/// RFC 8842 §3.1 / §5.5: a changed `a=tls-id` is a new DTLS association even when the certificate
/// and the roles stay the same. A re-offers under a new tls-id and starts a fresh handshake, so the
/// engine must run one too on A's leg (keying the actor or the bridge from it), and keep B's
/// association.
async fn tls_id_restart(twin: Twin) {
    let mut rig = rig(Shape::new("dtls-both-tls-id", twin)).await;
    rig.handshake_caller().await;
    rig.handshake_callee().await;
    rig.assert_opus_both_ways().await;
    for tls_id in ["0123456789abcdefghij", "klmnopqrstuvwxyz0123"] {
        let reoffer = reoffer_from(
            &rig.engine,
            rig.call_id(),
            "a",
            with_tls_id(
                &webrtc_sdp(
                    rig.caller.address,
                    &rig.caller.certificate,
                    "actpass",
                    None,
                    "sendrecv",
                ),
                tls_id,
            ),
            ProfileFlags::default(),
        )
        .await;
        ok_sdp_text(&reoffer);
        rig.answered_to_a = answer_from_b(
            &rig.engine,
            rig.call_id(),
            webrtc_sdp(
                rig.callee.address,
                &rig.callee.certificate,
                rig.shape.callee_setup,
                None,
                "sendrecv",
            ),
            rig.shape.answer_profile(),
        )
        .await;
        assert!(
            rig.answered_to_a.tls_id.is_some(),
            "a new association is answered with a tls-id"
        );
        assert_eq!(
            rig.answered_to_a.setup,
            Some(sdp::Setup::Active),
            "the engine stays the client"
        );
        // A's new association: a fresh handshake, new keys on A's side.
        rig.handshake_caller().await;
        assert_eq!(rig.engine.dtls_bridge().session_count(), 2);
        assert_eq!(rig.kind(), rig.expected());
        rig.assert_opus_both_ways().await;
    }
}

#[test]
fn a_new_tls_id_on_the_same_certificate_runs_a_new_handshake_on_that_leg() {
    on_big_stack(tls_id_restart(Twin::Bridge));
}

#[test]
fn a_new_tls_id_on_the_media_twin_runs_a_new_handshake_on_that_leg() {
    on_big_stack(tls_id_restart(Twin::Media));
}

/// An answer from B (to the engine's DTLS offer) with B's `a=setup` set to `setup`.
async fn callee_answers_with_setup(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    callee: &Party,
    setup: &str,
    profile: ProfileFlags,
) -> CmdResult {
    engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: call_id.into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: webrtc_sdp(callee.address, &callee.certificate, setup, None, "sendrecv"),
                profile,
                association: None,
            },
        )
        .await
}

/// RFC 5763 §5 / RFC 8842 §5.3: the answerer MUST pick `active` or `passive`. An `actpass` or
/// `holdconn` answer leaves no one to start the handshake, so the call would sit muted behind an
/// ok; it is refused by name, before any association is registered or any call state is written,
/// and a proper answer afterwards still completes the call, on the twin the profile asks for.
async fn no_role_refused(twin: Twin) {
    let shape = Shape::new("dtls-both-no-role", twin);
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let caller = Party::bind(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))).await;
    let callee = Party::bind(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3))).await;
    let call_id = "dtls-both-no-role";
    offer_from_a(
        &engine,
        call_id,
        webrtc_sdp(
            caller.address,
            &caller.certificate,
            "actpass",
            None,
            "sendrecv",
        ),
        ProfileFlags::default(),
    )
    .await;
    for setup in ["actpass", "holdconn"] {
        match callee_answers_with_setup(&engine, call_id, &callee, setup, shape.answer_profile())
            .await
        {
            CmdResult::Error { reason } => {
                assert!(
                    reason.contains("secure-answer-unkeyable"),
                    "{setup}: {reason}"
                );
                assert!(reason.contains("a=setup"), "{setup}: {reason}");
            }
            other => panic!("{setup}: expected a refusal, got {other:?}"),
        }
        assert_eq!(
            engine.dtls_bridge().session_count(),
            0,
            "{setup}: no association is registered"
        );
        let call = engine.calls.get(call_id).expect("the call stays");
        assert!(call.to_tag.is_none(), "{setup}: the call stays unanswered");
    }
    assert!(matches!(
        callee_answers_with_setup(&engine, call_id, &callee, "active", shape.answer_profile())
            .await,
        CmdResult::Ok { .. }
    ));
    let kind = engine.calls.get(call_id).expect("call").pipeline;
    assert_eq!(kind, twin.kind());
    assert_eq!(engine.dtls_bridge().session_count(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_callee_answer_that_picks_no_dtls_role_is_refused_before_the_bridge_is_installed() {
    no_role_refused(Twin::Bridge).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_callee_answer_that_picks_no_dtls_role_is_refused_before_anything_is_installed() {
    no_role_refused(Twin::Media).await;
}

/// A's answer to B's re-offer, relayed by the engine as its own re-offer toward A.
async fn caller_answers_reoffer(rig: &Rig, sdp: String) -> CmdResult {
    let profile = rig.shape.answer_profile();
    rig.engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: rig.call_id().into(),
                from_tag: "b".into(),
                to_tag: "a".into(),
                sdp,
                profile,
                association: None,
            },
        )
        .await
}

/// B re-offers, so the answer comes from A. A's DTLS-SRTP leg runs one association on its RTP
/// port (RFC 5764 §3): an answer that drops `a=rtcp-mux` leaves A's separate RTCP unkeyed, and one
/// that answers `actpass` / `holdconn` picks no role (RFC 5763 §5). Both are refused before the call
/// changes, and the associations and the media go on as they were.
async fn reversed_answer_refused(twin: Twin) {
    let mut rig = rig(Shape::new("dtls-both-reversed", twin)).await;
    rig.handshake_caller().await;
    rig.handshake_callee().await;
    rig.assert_opus_both_ways().await;
    let reoffer = reoffer_from(
        &rig.engine,
        rig.call_id(),
        "b",
        webrtc_sdp(
            rig.callee.address,
            &rig.callee.certificate,
            "actpass",
            None,
            "sendrecv",
        ),
        ProfileFlags::default(),
    )
    .await;
    ok_sdp_text(&reoffer);
    let caller_answer = |setup: &str| {
        webrtc_sdp(
            rig.caller.address,
            &rig.caller.certificate,
            setup,
            None,
            "sendrecv",
        )
    };
    let unmuxed = caller_answer("passive").replace("a=rtcp-mux\r\n", "");
    match caller_answers_reoffer(&rig, unmuxed).await {
        CmdResult::Error { reason } => {
            assert!(reason.contains("rtcp-mux"), "{reason}");
        }
        other => panic!("expected the unmuxed answer refused, got {other:?}"),
    }
    for setup in ["actpass", "holdconn"] {
        match caller_answers_reoffer(&rig, caller_answer(setup)).await {
            CmdResult::Error { reason } => {
                assert!(
                    reason.contains("secure-answer-unkeyable"),
                    "{setup}: {reason}"
                );
                assert!(reason.contains("a=setup"), "{setup}: {reason}");
            }
            other => panic!("{setup}: expected a refusal, got {other:?}"),
        }
    }
    assert!(
        rig.engine
            .calls
            .get(rig.call_id())
            .expect("call")
            .pending_far_reoffer
            .is_some(),
        "the refused answers leave B's re-offer outstanding"
    );
    assert_eq!(rig.engine.dtls_bridge().session_count(), 2);
    assert_eq!(rig.kind(), rig.expected());
    rig.assert_opus_both_ways().await;
}

#[test]
fn a_callers_answer_to_a_reoffer_must_multiplex_rtcp_and_pick_a_dtls_role() {
    on_big_stack(reversed_answer_refused(Twin::Media));
}

#[test]
fn a_callers_answer_to_a_reoffer_on_the_bridge_must_multiplex_rtcp_and_pick_a_dtls_role() {
    on_big_stack(reversed_answer_refused(Twin::Bridge));
}

/// The caller's DTLS-server handshake, run until the caller is keyed but with its last flight
/// (ChangeCipherSpec + Finished, RFC 6347 §4.2.4) held back, so the engine's side of the association
/// is still open. Returns the caller's keyed leg and the held records.
async fn caller_handshake_withholding_last_flight(rig: &Rig) -> (SecureLeg, Vec<Vec<u8>>) {
    use std::time::Instant;
    let engine_fingerprint = rig
        .answered_to_a
        .fingerprint
        .clone()
        .expect("the engine's fingerprint toward A");
    let expected = siphon_rtp_dtls::Fingerprint::new(
        engine_fingerprint.hash_function,
        engine_fingerprint.bytes,
    );
    let mut session = siphon_rtp_dtls::DtlsSession::new(
        &rig.caller.certificate,
        DtlsRole::Server,
        expected,
        Duration::from_millis(200),
    )
    .expect("caller session");
    session.start(Instant::now()).expect("caller start");
    let mut buffer = [0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let Ok(Ok((len, _))) = tokio::time::timeout(
            Duration::from_millis(200),
            rig.caller.socket.recv_from(&mut buffer),
        )
        .await
        else {
            session
                .handle_timeout(Instant::now())
                .expect("caller timer");
            continue;
        };
        if !(20..=63).contains(&buffer[0]) {
            continue;
        }
        session
            .handle_datagram(Instant::now(), &buffer[..len])
            .expect("caller takes the record");
        let mut flight = Vec::new();
        while let Some(record) = session.poll_transmit() {
            flight.push(record.to_vec());
        }
        if session.is_keyed() {
            let leg = session
                .keying()
                .map(|keying| keying.to_secure_leg())
                .expect("caller keys");
            return (leg, flight);
        }
        for record in flight {
            rig.caller
                .socket
                .send_to(&record, rig.engine_near())
                .await
                .expect("caller send");
        }
    }
    panic!("the caller never keyed");
}

#[test]
fn a_handshake_that_completes_after_its_association_was_replaced_never_keys_the_new_actor() {
    // A's first handshake is still open on the engine's side when A re-offers under a new
    // `a=tls-id` (a new association, RFC 8842 §3.1). Its last flight reaches the engine only once the
    // answer has registered the call's new actor. Those keys belong to the association A has left:
    // they must key nothing, so media A seals under them never crosses, and only A's new handshake
    // opens the call. The media twin, whose actor the stale keys could reach: the bridge keys a fresh
    // slot per association, which `a_retired_association_cannot_key_the_one_that_replaced_it`
    // (dtls_bridge/both.rs) covers.
    on_big_stack(async {
        let mut rig = rig(Shape::new("dtls-both-stale-handshake", Twin::Media)).await;
        rig.handshake_callee().await;
        let (stale_leg, held) = caller_handshake_withholding_last_flight(&rig).await;
        ok_sdp_text(
            &reoffer_from(
                &rig.engine,
                rig.call_id(),
                "a",
                with_tls_id(
                    &webrtc_sdp(
                        rig.caller.address,
                        &rig.caller.certificate,
                        "actpass",
                        None,
                        "sendrecv",
                    ),
                    "0123456789abcdefghij",
                ),
                ProfileFlags::default(),
            )
            .await,
        );
        // In the window between the new actor and the associations: the old handshake completes.
        let (near, _) = rig.endpoints();
        let socket = rig.caller.socket.clone();
        let toward = rig.engine_near();
        let bridge = rig.engine.dtls_bridge();
        *rig.engine.dtls_actor_registered.lock().expect("hook") = Some(Box::new(move || {
            for record in &held {
                let _ = socket.try_send_to(record, toward);
            }
            let deadline = std::time::Instant::now() + Duration::from_millis(500);
            while !bridge.has_key(near) && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
        }));
        rig.answered_to_a = answer_from_b(
            &rig.engine,
            rig.call_id(),
            webrtc_sdp(
                rig.callee.address,
                &rig.callee.certificate,
                rig.shape.callee_setup,
                None,
                "sendrecv",
            ),
            rig.shape.answer_profile(),
        )
        .await;
        assert!(rig
            .engine
            .dtls_actor_registered
            .lock()
            .expect("hook")
            .is_none());
        rig.caller.leg = Some(stale_leg);
        assert!(
            rig.callee_to_caller(50).await.is_none(),
            "nothing is sent to A under the replaced association's keys"
        );
        assert!(
            rig.caller_to_callee(20).await.is_none(),
            "and nothing A seals under them crosses"
        );
        // Only the new association opens the call.
        while tokio::time::timeout(
            Duration::from_millis(100),
            rig.caller.socket.recv_from(&mut [0u8; 2048]),
        )
        .await
        .is_ok()
        {}
        rig.handshake_caller().await;
        rig.assert_opus_both_ways().await;
    });
}

/// A re-offers under a new `a=tls-id` (a new association for A) while B keeps its own. The answer's
/// install fails at a redirect. B's association was kept, not started, by that install: it stays
/// registered with its flow, keys and session, so the retried answer re-attaches them and B, which
/// never handshakes again (RFC 8842 §5.5), is heard as before.
async fn failed_reanswer(twin: Twin) {
    let mut rig = rig(Shape::new("dtls-both-failed-reanswer", twin)).await;
    rig.handshake_caller().await;
    rig.handshake_callee().await;
    rig.assert_opus_both_ways().await;
    ok_sdp_text(
        &reoffer_from(
            &rig.engine,
            rig.call_id(),
            "a",
            with_tls_id(
                &webrtc_sdp(
                    rig.caller.address,
                    &rig.caller.certificate,
                    "actpass",
                    None,
                    "sendrecv",
                ),
                "0123456789abcdefghij",
            ),
            ProfileFlags::default(),
        )
        .await,
    );
    let callee_answer = webrtc_sdp(
        rig.callee.address,
        &rig.callee.certificate,
        rig.shape.callee_setup,
        None,
        "sendrecv",
    );
    let (near, far) = rig.endpoints();
    *rig.engine.redirect_fault.lock().expect("hook") = Some(near);
    let failed = rig
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: rig.call_id().into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: callee_answer.clone(),
                profile: rig.shape.answer_profile(),
                association: None,
            },
        )
        .await;
    assert!(matches!(failed, CmdResult::Error { .. }), "{failed:?}");
    assert!(
        rig.engine.dtls_bridge().owns(far) && rig.engine.dtls_bridge().has_key(far),
        "B's kept association survives the failed install, keys and all"
    );
    *rig.engine.redirect_fault.lock().expect("hook") = None;
    rig.answered_to_a = answer_from_b(
        &rig.engine,
        rig.call_id(),
        callee_answer,
        rig.shape.answer_profile(),
    )
    .await;
    // The failed install's own handshake toward A is gone with it: A drops what it sent and takes
    // the retry's (retransmitted) ClientHello.
    while tokio::time::timeout(
        Duration::from_millis(100),
        rig.caller.socket.recv_from(&mut [0u8; 2048]),
    )
    .await
    .is_ok()
    {}
    rig.handshake_caller().await;
    assert_eq!(rig.engine.dtls_bridge().session_count(), 2);
    assert_eq!(rig.kind(), rig.expected());
    rig.assert_opus_both_ways().await;
}

#[test]
fn a_failed_reanswer_leaves_the_kept_association_for_the_retry() {
    on_big_stack(failed_reanswer(Twin::Media));
}

#[test]
fn a_failed_reanswer_on_the_bridge_leaves_the_kept_association_for_the_retry() {
    on_big_stack(failed_reanswer(Twin::Bridge));
}

/// B answered `passive` at first, so the engine was B's DTLS client. B then re-offers under a new
/// certificate with no `a=setup`: an offer's default is `active` (RFC 4145 §4.1), so the engine
/// answers it as the server and B's new handshake completes.
async fn reoffer_without_a_setup(twin: Twin) {
    let mut rig = rig(Shape {
        callee_setup: "passive",
        ..Shape::new("dtls-both-reoffer-no-setup", twin)
    })
    .await;
    rig.handshake_caller().await;
    rig.handshake_callee().await;
    rig.assert_opus_both_ways().await;
    rig.callee.certificate = DtlsCertificate::generate().expect("callee's new certificate");
    let toward_a = reoffer_from(
        &rig.engine,
        rig.call_id(),
        "b",
        webrtc_sdp(
            rig.callee.address,
            &rig.callee.certificate,
            "none",
            None,
            "sendrecv",
        ),
        ProfileFlags::default(),
    )
    .await;
    ok_sdp_text(&toward_a);
    let toward_b = rig
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: rig.call_id().into(),
                from_tag: "b".into(),
                to_tag: "a".into(),
                sdp: webrtc_sdp(
                    rig.caller.address,
                    &rig.caller.certificate,
                    "passive",
                    None,
                    "sendrecv",
                ),
                profile: rig.shape.answer_profile(),
                association: None,
            },
        )
        .await;
    let toward_b = sdp::parse(&ok_sdp_text(&toward_b)).expect("the answer B receives");
    assert_eq!(
        toward_b.setup,
        Some(sdp::Setup::Passive),
        "the engine answers B's default `active` as `passive`"
    );
    let engine_fingerprint = toward_b.fingerprint.clone().expect("engine fingerprint");
    let leg = drive_peer_dtls(
        rig.callee.socket.clone(),
        rig.engine_far(),
        &rig.callee.certificate,
        &engine_fingerprint,
        DtlsRole::Client,
        true,
    )
    .await;
    rig.callee.leg = Some(leg);
    assert_eq!(rig.kind(), rig.expected());
    rig.assert_opus_both_ways().await;
}

#[test]
fn a_callee_reoffer_without_a_setup_makes_the_engine_passive_toward_it() {
    on_big_stack(reoffer_without_a_setup(Twin::Media));
}

#[test]
fn a_callee_reoffer_without_a_setup_makes_the_bridge_passive_toward_it() {
    on_big_stack(reoffer_without_a_setup(Twin::Bridge));
}
