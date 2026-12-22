#![cfg(test)]

//! The edges of a takeover inside the media actor: a plain-RTP ICE relay (promoted into the actor and
//! demoted again), interception that must not change an outcome, a re-offer that really changes the
//! taken party's rate, a delete racing the attach, the refusals that need a call of a particular
//! shape, and a key press reaching the bot.

use super::secure_hold::*;
use super::ws_split::wait_for;
use super::ws_takeover_actor::*;
use super::x3_split::intercept;
use super::*;
use siphon_rtp_proto::WsBridgeEndReason;

// ---- a plain-RTP ICE relay ----------------------------------------------------------------------

/// A plain A behind ICE and a plain B: a relay that is promoted into the actor to be taken over and
/// that the detach has to demote again. With `intercepted` a lawful interception holds the relay in
/// the actor already (and is what `is_relay_held_for_x3` is about).
async fn ice_relay_rig(intercepted: bool) -> (Rig, Option<crate::x3::X3Delivery>) {
    let engine = engine_with_dispatcher();
    let socket_a = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("bind a"),
    );
    let addr_a = socket_a.local_addr().expect("addr a");
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let call_id = if intercepted {
        "takeover-ice-relay-x3"
    } else {
        "takeover-ice-relay"
    };
    let offered = offer_from_a(
        &engine,
        call_id,
        ice_offer_with_candidate(addr_a),
        Default::default(),
    )
    .await;
    let answered = answer_from_b(&engine, call_id, sdp_for(addr_b, true), Default::default()).await;
    let ufrag = answered.ice_ufrag.clone().expect("engine ufrag");
    let pwd = answered.ice_pwd.clone().expect("engine pwd");
    // A checks the engine from its real transport, which validates the ICE leg.
    let check =
        nominating_binding_request(&[7u8; 12], &format!("{ufrag}:{A_UFRAG}"), pwd.as_bytes());
    socket_a
        .send_to(&check, answered.remote_rtp)
        .await
        .expect("check");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut rig = Rig {
        engine,
        call_id,
        a: Phone::new(socket_a, answered.remote_rtp, None, 0x0A0A_0A0A),
        b: Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B),
        original: PipelineKind::Passthrough,
        held: PipelineKind::Media,
        reoffer: None,
    };
    let delivery = if intercepted {
        Some(intercept(&rig, 0x31, true).await)
    } else {
        None
    };
    // Whatever the interception made of the relay is what a detach has to give back.
    rig.original = rig.kind();
    (rig, delivery)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_ice_relay_is_promoted_into_the_actor_for_a_takeover_and_demoted_by_the_detach() {
    let (rig, _) = ice_relay_rig(false).await;
    assert!(rig.engine.takes_actor_path(rig.call_id));
    assert_eq!(rig.kind(), PipelineKind::Passthrough, "a relay before");
    assert_takeover_cycle_on(rig, false).await;
}

/// Interception follows the wires and never changes an observable outcome: the same call with a
/// warrant on it takes the same path, is accepted the same way and is handed back the same way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_ice_relay_under_interception_is_taken_over_exactly_as_without_it() {
    let (rig, _delivery) = ice_relay_rig(true).await;
    assert!(
        rig.engine.takes_actor_path(rig.call_id),
        "an ICE leg takes the actor path with or without a warrant"
    );
    assert_takeover_cycle_on(rig, false).await;
}

/// The interception-only exception still applies to a relay that is otherwise plain: it keeps the
/// registry path, where the interception is carried onto the bridge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_relay_held_only_by_an_interception_keeps_the_registry_path() {
    let mut rig = plain_rig().await;
    let _delivery = intercept(&rig, 0x32, true).await;
    rig.warm_up().await;
    assert!(!rig.engine.takes_actor_path(rig.call_id));
}

/// One G.722 packet (PT 9) whose payload is the marker bytes, from `phone`.
async fn send_marker(phone: &mut Phone) {
    let packet = g711_rtp(9, phone.next_sequence, phone.ssrc, 0x5A);
    phone.next_sequence = phone.next_sequence.wrapping_add(1);
    phone
        .socket
        .send_to(&packet, phone.engine)
        .await
        .expect("send");
}

// ---- a re-offer that changes the party's rate ---------------------------------------------------------

/// A transcoding call (PCMU offerer, PCMA answerer) taken over and then re-offered through the normal
/// path with the offerer on G.722 (16 kHz) and the answerer following: the bot's stream was built for
/// 8 kHz and cannot follow, so it ends as a transport error, not as the orderly `detached` that tells
/// a controller the direct path is back, while both parties stay isolated until the detach.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rate_changing_reoffer_ends_the_stream_as_a_transport_error_and_keeps_both_parties_isolated(
) {
    let engine = engine_with_dispatcher();
    let (phone_a, addr_a) = phone().await;
    let (phone_b, addr_b) = phone().await;
    let call_id = "takeover-rate-change";
    let offered = offer_from_a(
        &engine,
        call_id,
        sdp_single_codec(addr_a, 0, "PCMU"),
        Default::default(),
    )
    .await;
    let answered = answer_from_b(
        &engine,
        call_id,
        sdp_single_codec(addr_b, 8, "PCMA"),
        Default::default(),
    )
    .await;
    let mut events = engine.register_client(CLIENT);
    let bot = mono_bot().await;
    let attach = Command::AttachWsBridge {
        call_id: call_id.into(),
        from_tag: "a".into(),
        ws_uri: bot.uri.clone(),
        profile: None,
        metadata: None,
    };
    assert!(matches!(
        engine.handle(CLIENT, attach).await,
        CmdResult::Ok { .. }
    ));
    assert_eq!(bridge_events(&mut events), vec![Ok(())]);

    let reoffered = reoffer_from(
        &engine,
        call_id,
        "a",
        // The offerer now prefers G.722 and keeps PCMU in the list: a re-offer may not drop the codec
        // the call was negotiated with.
        format!(
            "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
             m=audio {port} RTP/AVP 9 0\r\na=rtpmap:9 G722/8000\r\na=rtpmap:0 PCMU/8000\r\n\
             a=rtcp-mux\r\n",
            ip = addr_a.ip(),
            port = addr_a.port()
        ),
        Default::default(),
    )
    .await;
    assert!(matches!(reoffered, CmdResult::Ok { .. }), "{reoffered:?}");
    answer_from_b(
        &engine,
        call_id,
        sdp_single_codec(addr_b, 9, "G722"),
        Default::default(),
    )
    .await;
    let mut seen = Vec::new();
    wait_for("the end of the stream", || {
        seen.extend(bridge_events(&mut events));
        !seen.is_empty()
    })
    .await;
    assert_eq!(
        seen,
        vec![Err(WsBridgeEndReason::TransportError)],
        "ended once, and not as the orderly end"
    );
    assert_eq!(engine.ws_actor_takeover_count(), 1, "kept until detached");
    assert!(engine.media.is_split_marked(call_id), "still isolated");

    // Isolated: what A says (a verbatim marker payload) is not what B hears.
    let socket_a = Arc::new(phone_a);
    let socket_b = Arc::new(phone_b);
    let marker = [0x5Au8; 160];
    let mut a = Phone::new(socket_a.clone(), answered.remote_rtp, None, 0x0A0A_0A0A);
    let mut heard_before = Heard::default();
    for _ in 0..20 {
        send_marker(&mut a).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut b = Phone::new(socket_b.clone(), offered.remote_rtp, None, 0x0B0B_0B0B);
    heard_before.absorb(b.listen(Duration::from_millis(50)).await);
    assert!(
        heard_before
            .media
            .iter()
            .all(|packet| packet.payload != marker),
        "A's audio does not reach B while the call is isolated"
    );

    // The detach restores the direct path: B now hears A's payload verbatim.
    let detached = engine
        .handle(
            CLIENT,
            Command::DetachWsBridge {
                call_id: call_id.into(),
                from_tag: "a".into(),
            },
        )
        .await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    assert_eq!(engine.ws_actor_takeover_count(), 0);
    assert!(
        bridge_events(&mut events).is_empty(),
        "the end was reported once"
    );
    let mut heard_after = Heard::default();
    for _ in 0..30 {
        send_marker(&mut a).await;
        heard_after.absorb(b.listen(Duration::from_millis(20)).await);
    }
    assert!(
        heard_after
            .media
            .iter()
            .any(|packet| packet.payload == marker),
        "after the detach B hears what A sends"
    );
}

// ---- a delete racing the attach ---------------------------------------------------------------------

/// Whatever the interleaving of an attach and a delete of the same call, nothing is left behind: no
/// registry entry, no mark, no actor, and the bot's connection is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_racing_the_attach_leaves_nothing_behind() {
    for round in 0..16u64 {
        let engine = Arc::new(engine_with_dispatcher());
        let (_phone_a, addr_a) = phone().await;
        let (_phone_b, addr_b) = phone().await;
        let call_id = format!("takeover-race-{round}");
        offer_from_a(
            &engine,
            &call_id,
            sdp_single_codec(addr_a, 0, "PCMU"),
            Default::default(),
        )
        .await;
        answer_from_b(
            &engine,
            &call_id,
            sdp_single_codec(addr_b, 8, "PCMA"),
            Default::default(),
        )
        .await;
        let bot = mono_bot().await;
        let attach = {
            let (engine, call_id, uri) = (engine.clone(), call_id.clone(), bot.uri.clone());
            tokio::spawn(async move {
                engine
                    .handle(
                        CLIENT,
                        Command::AttachWsBridge {
                            call_id,
                            from_tag: "a".into(),
                            ws_uri: uri,
                            profile: None,
                            metadata: None,
                        },
                    )
                    .await
            })
        };
        let delete = {
            let (engine, call_id) = (engine.clone(), call_id.clone());
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_micros(round * 400)).await;
                engine
                    .handle(
                        CLIENT,
                        Command::Delete {
                            call_id,
                            from_tag: "a".into(),
                            to_tag: None,
                        },
                    )
                    .await
            })
        };
        let (attached, deleted) = (
            attach.await.expect("attach task"),
            delete.await.expect("delete"),
        );
        assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
        let _ = attached;
        assert_eq!(
            engine.ws_actor_takeover_count(),
            0,
            "round {round}: no takeover entry outlives the call"
        );
        assert!(
            !engine.media.is_split_marked(&call_id),
            "round {round}: no mark outlives the call"
        );
        assert!(
            !engine.media.is_media_call(&call_id),
            "round {round}: no actor outlives the call"
        );
        if bot.seen.lock().expect("seen").start.is_some() {
            wait_for("the bot's connection to close", || {
                bot.ended.load(std::sync::atomic::Ordering::Acquire)
            })
            .await;
        }
    }
}

// ---- refusals that need a call of a particular shape ---------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn text_fax_undecodable_and_unsupported_rate_calls_are_refused_with_their_tokens() {
    let bot = mono_bot().await;

    // An RFC 4103 text stream.
    let rig = srtp_rig().await;
    {
        let mut call = rig.engine.calls.get_mut(rig.call_id).expect("call");
        let endpoint = call.near.rtp;
        call.near.text = Some(endpoint);
    }
    let reason = refusal(rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await);
    assert!(reason.contains("ws-takeover-text"), "{reason}");
    assert_untouched(&rig);

    // A T.38 stream.
    let rig = srtp_rig().await;
    {
        let mut call = rig.engine.calls.get_mut(rig.call_id).expect("call");
        let endpoint = call.near.rtp;
        call.near.image = Some(endpoint);
    }
    let reason = refusal(rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await);
    assert!(reason.contains("ws-takeover-fax-passthrough"), "{reason}");
    assert_untouched(&rig);

    // A call pinned to opaque relay.
    let rig = srtp_rig().await;
    rig.engine
        .calls
        .get_mut(rig.call_id)
        .expect("call")
        .fax_passthrough = true;
    let reason = refusal(rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await);
    assert!(reason.contains("ws-takeover-fax-passthrough"), "{reason}");
    assert_untouched(&rig);

    // No negotiated codec on the offerer's leg.
    let rig = srtp_rig().await;
    rig.engine
        .calls
        .get_mut(rig.call_id)
        .expect("call")
        .near_codec = None;
    let reason = refusal(rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await);
    assert!(reason.contains("ws-takeover-undecodable"), "{reason}");
    assert_untouched(&rig);

    // A wire rate the bridge cannot serve.
    let rig = srtp_rig().await;
    let reason = refusal(
        rig.engine
            .handle(
                CLIENT,
                Command::AttachWsBridge {
                    call_id: rig.call_id.into(),
                    from_tag: "a".into(),
                    ws_uri: bot.uri.clone(),
                    profile: Some(ProfileFlags {
                        ws_sample_rate: Some(12_345),
                        ..Default::default()
                    }),
                    metadata: None,
                },
            )
            .await,
    );
    assert!(reason.contains("ws-takeover-sample-rate"), "{reason}");
    assert!(reason.contains("12345 Hz"), "{reason}");
    assert_untouched(&rig);
    assert!(
        bot.seen.lock().expect("seen").start.is_none(),
        "none of these refusals dialled the bot"
    );
}

/// A call the engine answered itself and that has since gained a far party is not taken over by the
/// actor (its offerer is the engine's own leg), under its own token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_the_engine_answered_itself_is_refused_with_its_token() {
    let rig = srtp_rig().await;
    {
        let mut call = rig.engine.calls.get_mut(rig.call_id).expect("call");
        call.keep_local_answer("offer", "answer");
    }
    let bot = mono_bot().await;
    let reason = refusal(rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await);
    assert!(reason.contains("ws-takeover-answer-local"), "{reason}");
    assert_untouched(&rig);
}

/// A second attach on a takeover of the actor is a re-point, and the actor path has none: it is
/// refused, the takeover is untouched, and the way to another bot is a detach and an attach.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repoint_of_an_actor_takeover_is_refused_and_a_detach_then_attach_moves_the_call() {
    let mut rig = srtp_rig().await;
    rig.warm_up().await;
    let first = mono_bot().await;
    assert!(matches!(
        rig.engine
            .handle(CLIENT, attach_command(&rig, &first))
            .await,
        CmdResult::Ok { .. }
    ));
    let second = mono_bot().await;
    let reason = refusal(
        rig.engine
            .handle(CLIENT, attach_command(&rig, &second))
            .await,
    );
    assert!(reason.contains("ws-takeover-already-bridged"), "{reason}");
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1);
    assert!(matches!(
        rig.engine.handle(CLIENT, detach_command(&rig)).await,
        CmdResult::Ok { .. }
    ));
    assert!(matches!(
        rig.engine
            .handle(CLIENT, attach_command(&rig, &second))
            .await,
        CmdResult::Ok { .. }
    ));
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1);
}

// ---- a key press ---------------------------------------------------------------------------------------

/// RFC 4733: a digit the taken party presses reaches the bot as a `dtmf` control frame, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_press_of_the_taken_party_reaches_the_bot_as_a_dtmf_frame() {
    let engine = engine_with_dispatcher();
    let (phone_a, addr_a) = phone().await;
    let (_phone_b, addr_b) = phone().await;
    let call_id = "takeover-dtmf";
    offer_from_a(
        &engine,
        call_id,
        sdp_single_codec_nomux(addr_a, 0, "PCMU"),
        Default::default(),
    )
    .await;
    let answered = answer_from_b(
        &engine,
        call_id,
        sdp_single_codec_nomux(addr_b, 8, "PCMA"),
        Default::default(),
    )
    .await;
    let bot = mono_bot().await;
    assert!(matches!(
        engine
            .handle(
                CLIENT,
                Command::AttachWsBridge {
                    call_id: call_id.into(),
                    from_tag: "a".into(),
                    ws_uri: bot.uri.clone(),
                    profile: None,
                    metadata: None,
                },
            )
            .await,
        CmdResult::Ok { .. }
    ));
    // RFC 4733 §2.3: the start (marker), one update and three end packets of one event.
    let event = |sequence: u16, marker: bool, end: bool, duration: u16| {
        let mut packet = vec![0x80, if marker { 0x80 | 101 } else { 101 }];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&16_000u32.to_be_bytes());
        packet.extend_from_slice(&0x0A0A_0A0Au32.to_be_bytes());
        packet.push(1); // the digit 1
        packet.push(if end { 0x80 | 10 } else { 10 });
        packet.extend_from_slice(&duration.to_be_bytes());
        packet
    };
    let presses = [
        event(500, true, false, 160),
        event(501, false, false, 320),
        event(502, false, true, 480),
        event(503, false, true, 480),
        event(504, false, true, 480),
    ];
    for packet in &presses {
        phone_a
            .send_to(packet, answered.remote_rtp)
            .await
            .expect("press");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    wait_for("the dtmf frame", || {
        bot.seen
            .lock()
            .expect("seen")
            .controls
            .iter()
            .any(|frame| frame["type"] == "dtmf" && frame["data"]["digit"] == "1")
    })
    .await;
    let frames = bot
        .seen
        .lock()
        .expect("seen")
        .controls
        .iter()
        .filter(|frame| frame["type"] == "dtmf")
        .count();
    assert_eq!(frames, 1, "one press, one frame");
}

/// A controller on a mixed fleet gates taking over a secure or ICE call on the advertised feature:
/// an older engine refuses it. (`ws_takeover_party` is not advertised: it is not implemented.)
#[tokio::test]
async fn node_info_advertises_the_ws_takeover_actor_feature_and_not_the_party_one() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let CmdResult::NodeInfo { node } = engine.handle(CLIENT, Command::NodeInfo).await else {
        panic!("node_info answers a node");
    };
    assert!(
        node.features.iter().any(|name| name == "ws_takeover_actor"),
        "{:?}",
        node.features
    );
    assert!(
        !node.features.iter().any(|name| name == "ws_takeover_party"),
        "{:?}",
        node.features
    );
}

/// A source of a multi-source tee is a single-leg SIPREC stream, so a takeover of it is the anchor
/// path's refusal (`ws-takeover-anchor-busy`); `ws-takeover-secondary-source` is not reachable
/// through it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_of_a_multi_source_tee_is_refused_by_the_anchor_path() {
    let (engine, _events, streams) = super::multi_source_recording::siprec_streams(2).await;
    let (tee_uri, _frames, _downlink) = takeover_ws_server().await;
    let teed = engine
        .handle(
            CLIENT,
            Command::AttachWsTee {
                stream_id: None,
                call_id: streams[0].call_id.clone(),
                from_tag: super::multi_source_recording::SESSION_TAG.into(),
                ws_uri: tee_uri,
                direction: WsTeeDirection::Caller,
                channels: None,
                sample_rate: None,
                additional_sources: streams[1..].iter().map(|stream| stream.source()).collect(),
            },
        )
        .await;
    assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
    let bot = mono_bot().await;
    let reason = refusal(
        engine
            .handle(
                CLIENT,
                Command::AttachWsBridge {
                    call_id: streams[1].call_id.clone(),
                    from_tag: super::multi_source_recording::SESSION_TAG.into(),
                    ws_uri: bot.uri.clone(),
                    profile: None,
                    metadata: None,
                },
            )
            .await,
    );
    assert!(reason.contains("ws-takeover-anchor-busy"), "{reason}");
}

/// A two-leg call that is a secondary source of a multi-source tee is refused
/// `ws-takeover-secondary-source`, whether it is a plain relay or an interception holds it.
async fn assert_secondary_source_refused(intercepted: bool) {
    let rig = plain_rig().await;
    if intercepted {
        let _delivery = intercept(&rig, 0x5E, true).await;
    }
    let (phone_a, addr_a) = phone().await;
    let (phone_b, addr_b) = phone().await;
    let _ = offer_from_a(
        &rig.engine,
        "tee-primary",
        sdp_for(addr_a, true),
        Default::default(),
    )
    .await;
    let _ = answer_from_b(
        &rig.engine,
        "tee-primary",
        sdp_for(addr_b, true),
        Default::default(),
    )
    .await;
    let (tee_uri, _frames, _downlink) = takeover_ws_server().await;
    let teed = rig
        .engine
        .handle(
            CLIENT,
            Command::AttachWsTee {
                stream_id: None,
                call_id: "tee-primary".into(),
                from_tag: "a".into(),
                ws_uri: tee_uri,
                direction: WsTeeDirection::Caller,
                channels: None,
                sample_rate: None,
                additional_sources: vec![siphon_rtp_proto::RecordingSource {
                    call_id: rig.call_id.into(),
                    from_tag: "a".into(),
                }],
            },
        )
        .await;
    assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
    let bot = mono_bot().await;
    let reason = refusal(rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await);
    assert!(
        reason.contains("ws-takeover-secondary-source"),
        "intercepted={intercepted}: {reason}"
    );
    drop((phone_a, phone_b));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_two_leg_secondary_tee_source_is_refused_without_interception() {
    assert_secondary_source_refused(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_two_leg_secondary_tee_source_is_refused_under_interception() {
    assert_secondary_source_refused(true).await;
}
