//! Renegotiating an SDES-SRTP caller toward a DTLS-SRTP callee: the caller's key and tag as a re-offer
//! or its answer restates them (RFC 4568 §5.1.2), and the callee's RTCP multiplexing (RFC 5764 §3).

use super::*;

/// A re-offer from A, as `rig` made the call: the caller's `key` on the same address, B's answer to it
/// (unchanged DTLS keying), and what A is answered with.
async fn a_reoffers_with(rig: &Rig, key: &CryptoAttribute) -> sdp::MediaInfo {
    ok_sdp_text(
        &reoffer_from(
            &rig.engine,
            rig.call_id,
            "a",
            caller_sdp(rig.addr_a, None, &rig.shape, key),
            far_profile(&rig.shape),
        )
        .await,
    );
    answer_from_b(
        &rig.engine,
        rig.call_id,
        callee_sdp(
            rig.addr_b,
            &rig.shape,
            &rig.certificate_b.fingerprint(),
            "active",
        ),
        ProfileFlags::default(),
    )
    .await
}

/// B re-offers and A answers it with `key` (tags reversed, as the dialog runs); the engine's key as
/// it was offered to A.
async fn b_reoffers_and_a_answers_with(rig: &Rig, key: &CryptoAttribute) -> CryptoAttribute {
    let toward_a = sdp::parse(&ok_sdp_text(
        &reoffer_from(
            &rig.engine,
            rig.call_id,
            "b",
            callee_sdp(
                rig.addr_b,
                &rig.shape,
                &rig.certificate_b.fingerprint(),
                "active",
            ),
            ProfileFlags::default(),
        )
        .await,
    ))
    .expect("the re-offer A receives");
    let engines = *toward_a
        .crypto
        .first()
        .expect("the engine's key offered to A");
    let answer = rig
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: rig.call_id.into(),
                from_tag: "b".into(),
                to_tag: "a".into(),
                sdp: caller_sdp(rig.addr_a, None, &rig.shape, key),
                profile: ProfileFlags::default(),
                association: None,
            },
        )
        .await;
    ok_sdp_text(&answer);
    engines
}

/// A packet sent once under a key the caller replaced: the engine does not authenticate it, so the
/// browser sees silence.
async fn stale_key_is_dropped(rig: &Rig, mut stale: DeskPhone) {
    let sealed = stale.seal(&g711_rtp(0, 900, 0x0A0A_0A0A, 0x77));
    rig.desk
        .send_to(&sealed, rig.engine_near)
        .await
        .expect("a send");
    assert!(
        rig.browser_receive(Duration::from_millis(400))
            .await
            .is_none(),
        "a packet under the key the caller replaced is dropped"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reoffer_with_a_new_caller_key_rekeys_the_callers_leg() {
    // RFC 4568 §7.5: a re-offer that replaces the key re-keys the stream. The engine decrypts A under
    // the key A last offered, not the one it first stored.
    let mut rig = rig(Shape::same_codec("sdes-dtls-rekey-offer")).await;
    rig.handshake().await;
    let first = g711_rtp(0, 1, 0x0A0A_0A0A, 0x20);
    assert_eq!(rig.desk_to_browser(&first).await, first);
    let renewed = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
    let answered = a_reoffers_with(&rig, &renewed).await;
    let engines = *answered.crypto.first().expect("the engine's key toward A");
    assert_eq!(
        engines.key.master_key, rig.answered_to_a.crypto[0].key.master_key,
        "the engine's own key toward A is restated, not re-minted"
    );
    let stale = std::mem::replace(&mut rig.phone, DeskPhone::new(&renewed, &engines));
    let next = g711_rtp(0, 2, 0x0A0A_0A0A, 0x21);
    assert_eq!(
        rig.desk_to_browser(&next).await,
        next,
        "A's media under its new key reaches B"
    );
    assert!(
        rig.desk_rtcp_to_browser(&receiver_report(0x0A0A_0A0A), false)
            .await,
        "and so does its SRTCP"
    );
    stale_key_is_dropped(&rig, stale).await;
    let reply = g711_rtp(0, 3, 0x0B0B_0B0B, 0x41);
    assert_eq!(rig.browser_to_desk(&reply).await, reply);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reoffer_with_the_same_key_under_a_new_tag_is_answered_with_that_tag_and_keeps_its_rollover(
) {
    // RFC 4568 §5.1.2: the answer carries the tag of the line it accepted. The key is the same, so
    // the replay state and the rollover counter (RFC 3711 §3.3.1) continue.
    let mut rig = rig(Shape::same_codec("sdes-dtls-retag-offer")).await;
    rig.handshake().await;
    for sequence in 65_530..=65_535u16 {
        let packet = g711_rtp(0, sequence, 0x0A0A_0A0A, 0x20);
        assert_eq!(rig.desk_to_browser(&packet).await, packet);
    }
    let mut retagged = rig.caller_key;
    retagged.tag = 7;
    let answered = a_reoffers_with(&rig, &retagged).await;
    let engines = *answered.crypto.first().expect("the engine's key toward A");
    assert_eq!(engines.tag, 7, "the answer echoes the tag A now offers");
    assert_eq!(
        engines.key.master_key, rig.answered_to_a.crypto[0].key.master_key,
        "the engine's key is unchanged"
    );
    for sequence in 0..=5u16 {
        let packet = g711_rtp(0, sequence, 0x0A0A_0A0A, 0x21);
        assert_eq!(
            rig.desk_to_browser(&packet).await,
            packet,
            "sequence {sequence} past the wrap authenticates on the kept leg"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_caller_key_in_its_answer_to_the_browsers_re_offer_rekeys_the_callers_leg() {
    let mut rig = rig(Shape::same_codec("sdes-dtls-rekey-answer")).await;
    rig.handshake().await;
    let first = g711_rtp(0, 1, 0x0A0A_0A0A, 0x20);
    assert_eq!(rig.desk_to_browser(&first).await, first);
    let renewed = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
    let engines = b_reoffers_and_a_answers_with(&rig, &renewed).await;
    let stale = std::mem::replace(&mut rig.phone, DeskPhone::new(&renewed, &engines));
    let next = g711_rtp(0, 2, 0x0A0A_0A0A, 0x21);
    assert_eq!(
        rig.desk_to_browser(&next).await,
        next,
        "A's media under the key of its answer reaches B"
    );
    stale_key_is_dropped(&rig, stale).await;
    let reply = g711_rtp(0, 3, 0x0B0B_0B0B, 0x41);
    assert_eq!(rig.browser_to_desk(&reply).await, reply);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_caller_key_under_a_new_tag_in_its_answer_keeps_its_rollover() {
    let mut rig = rig(Shape::same_codec("sdes-dtls-retag-answer")).await;
    rig.handshake().await;
    for sequence in 65_530..=65_535u16 {
        let packet = g711_rtp(0, sequence, 0x0A0A_0A0A, 0x20);
        assert_eq!(rig.desk_to_browser(&packet).await, packet);
    }
    let mut retagged = rig.caller_key;
    retagged.tag = 9;
    b_reoffers_and_a_answers_with(&rig, &retagged).await;
    for sequence in 0..=5u16 {
        let packet = g711_rtp(0, sequence, 0x0A0A_0A0A, 0x21);
        assert_eq!(
            rig.desk_to_browser(&packet).await,
            packet,
            "sequence {sequence} past the wrap authenticates on the kept leg"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dtls_callee_that_answers_without_rtcp_mux_is_refused_by_name() {
    // RFC 5764 §3: one association on the RTP port; B was offered a=rtcp-mux and declined it.
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_phone, addr_a) = phone().await;
    let shape = Shape::same_codec("sdes-dtls-no-mux");
    let key = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
    let offered = offer_from_a(
        &engine,
        shape.call_id,
        caller_sdp(addr_a, None, &shape, &key),
        far_profile(&shape),
    )
    .await;
    assert!(offered.rtcp_mux);
    let certificate = DtlsCertificate::generate().expect("cert");
    let mut unmuxed = shape.clone();
    unmuxed.callee_muxes_rtcp = false;
    let answer = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: shape.call_id.into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: callee_sdp(addr_a, &unmuxed, &certificate.fingerprint(), "active"),
                profile: ProfileFlags::default(),
                association: None,
            },
        )
        .await;
    match answer {
        CmdResult::Error { reason } => {
            assert!(reason.contains("secure-answerer-unsupported"), "{reason}");
        }
        other => panic!("an unmultiplexed DTLS callee must be refused: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reoffer_from_the_caller_without_a_usable_key_is_refused_and_changes_nothing() {
    let mut rig = rig(Shape::same_codec("sdes-dtls-reoffer-keyless")).await;
    rig.handshake().await;
    let keyless = caller_sdp(rig.addr_a, None, &rig.shape, &rig.caller_key)
        .replace("RTP/SAVP", "RTP/AVP")
        .lines()
        .filter(|line| !line.starts_with("a=crypto"))
        .collect::<Vec<_>>()
        .join("\r\n")
        + "\r\n";
    match reoffer_from(
        &rig.engine,
        rig.call_id,
        "a",
        keyless,
        far_profile(&rig.shape),
    )
    .await
    {
        CmdResult::Error { reason } => assert!(reason.contains("a=crypto"), "{reason}"),
        other => panic!("a keyless re-offer on an SDES leg must be refused: {other:?}"),
    }
    let packet = g711_rtp(0, 5, 0x0A0A_0A0A, 0x20);
    assert_eq!(rig.desk_to_browser(&packet).await, packet);
}
