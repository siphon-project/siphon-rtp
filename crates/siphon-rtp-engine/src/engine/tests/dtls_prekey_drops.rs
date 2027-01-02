#![cfg(test)]

//! The media a DTLS-SRTP pipeline leg receives before its handshake keys it reaches the end-of-call
//! record as `unkeyed`, and the bridge's breakdown goes with the call.

use super::secure_hold::engine_with_dispatcher;
use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pre_key_media_on_a_dtls_pipeline_leg_reaches_the_call_summary_as_unkeyed() {
    let engine = engine_with_dispatcher();
    let mut events = engine.register_client(CLIENT);
    let caller = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind caller");
    let caller_addr = caller.local_addr().expect("caller addr");
    let caller_cert = siphon_rtp_dtls::DtlsCertificate::generate().expect("caller cert");
    let result = engine
        .handle(
            CLIENT,
            Command::AnswerLocal {
                call_id: "prekey".into(),
                from_tag: "tag-a".into(),
                sdp: dtls_offerer_sdp(caller_addr, &caller_cert.fingerprint(), "active"),
                profile: Default::default(),
            },
        )
        .await;
    let engine_addr = sdp::parse(&ok_sdp_text(&result))
        .expect("answer sdp")
        .remote_rtp;
    assert!(engine.media().is_media_call("prekey"), "a pipeline leg");
    let near = engine
        .calls
        .get("prekey")
        .map(|call| call.near.rtp.id)
        .expect("the call");
    assert_eq!(
        engine.dtls_bridge().drop_reasons(near),
        vec![],
        "nothing yet"
    );

    // No handshake: every RTP packet from the signalled caller arrives before the key.
    for sequence in 0..3u16 {
        caller
            .send_to(&ulaw_rtp_packet(sequence, 0x0A0A_0A0A, 0x20), engine_addr)
            .await
            .expect("send");
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while engine.dtls_bridge().drop_reasons(near) != vec![("unkeyed", 3)] {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the bridge counts the three pre-key packets: {:?}",
            engine.dtls_bridge().drop_reasons(near)
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert!(matches!(
        engine
            .handle(
                CLIENT,
                Command::Delete {
                    call_id: "prekey".into(),
                    from_tag: "tag-a".into(),
                    to_tag: None,
                },
            )
            .await,
        CmdResult::Ok { .. }
    ));
    let legs = std::iter::from_fn(|| events.try_recv().ok())
        .find_map(|event| match event {
            Event::CallSummary { call_id, legs, .. } if call_id == "prekey" => Some(legs),
            _ => None,
        })
        .expect("a call summary");
    let unkeyed: u64 = legs
        .iter()
        .filter_map(|leg| leg.packets_dropped_by_reason.get("unkeyed"))
        .sum();
    assert_eq!(
        unkeyed, 3,
        "the record says why the three were dropped: {legs:?}"
    );
    let dropped: u64 = legs.iter().map(|leg| leg.packets_dropped).sum();
    assert!(dropped >= 3, "and still counts them in the total: {legs:?}");
    assert_eq!(
        engine.dtls_bridge().drop_breakdown_count(),
        0,
        "the breakdown went with the call"
    );
}
