//! Several WebSocket tees on one call, told apart by a caller-chosen `stream_id`.

use super::*;
use siphon_rtp_proto::WsTeeEndReason;

const CALL: &str = "tee-streams";

fn attach(stream_id: Option<&str>, uri: &str, direction: WsTeeDirection, channels: u8) -> Command {
    Command::AttachWsTee {
        stream_id: stream_id.map(str::to_string),
        call_id: CALL.into(),
        from_tag: "tag-a".into(),
        ws_uri: uri.to_string(),
        direction,
        channels: Some(channels),
        sample_rate: None,
        additional_sources: Vec::new(),
    }
}

fn detach(stream_id: Option<&str>) -> Command {
    Command::DetachWsTee {
        stream_id: stream_id.map(str::to_string),
        call_id: CALL.into(),
        from_tag: "tag-a".into(),
    }
}

fn assert_ok(result: &CmdResult) {
    assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
}

/// Both phones talk for a few packets, so every attached tee sees audio.
async fn talk(
    phone_a: &UdpSocket,
    near_addr: SocketAddr,
    phone_b: &UdpSocket,
    far_addr: SocketAddr,
    from: u16,
) {
    for sequence in from..from + 12 {
        phone_a
            .send_to(&g711_rtp(0, sequence, 0x0A0A_0A0A, 0xFF), near_addr)
            .await
            .expect("a send");
        phone_b
            .send_to(&g711_rtp(0, sequence, 0x0B0B_0B0B, 0xFF), far_addr)
            .await
            .expect("b send");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Every WsTee event seen within `wait`, as `(started?, stream_id, reason)`.
async fn tee_log(
    events: &mut ConnectionEvents,
    wait: Duration,
) -> Vec<(bool, String, Option<WsTeeEndReason>)> {
    let deadline = tokio::time::Instant::now() + wait;
    let mut log = Vec::new();
    while let Ok(Ok(event)) = tokio::time::timeout_at(deadline, events.recv_async()).await {
        match event {
            Event::WsTeeStarted { stream_id, .. } => log.push((true, stream_id, None)),
            Event::WsTeeEnded {
                stream_id, reason, ..
            } => log.push((false, stream_id, Some(reason))),
            _ => {}
        }
    }
    log
}

/// A WebSocket server that accepts any number of tee connections and discards what they send.
async fn accepting_tee_server() -> String {
    use futures_util::StreamExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tee ws");
    let addr = listener.local_addr().expect("tee ws addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                if let Ok(socket) = tokio_tungstenite::accept_async(stream).await {
                    let (_sink, mut source) = socket.split();
                    while let Some(Ok(_)) = source.next().await {}
                }
            });
        }
    });
    format!("ws://{addr}/tee")
}

async fn error_reason(engine: &Engine<UdpLoopbackDatapath>, command: Command) -> String {
    match engine.handle(CLIENT, command).await {
        CmdResult::Error { reason } => reason,
        other => panic!("expected an error, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_tees_with_distinct_ids_each_stream_the_call_in_their_own_shape() {
    let (engine, (phone_a, near_addr), (phone_b, far_addr)) = two_party_relay(CALL).await;
    let mut events = engine.register_client(CLIENT);
    let (uri_one, frames_one) = tee_server().await;
    let (uri_two, frames_two) = tee_server().await;
    assert_ok(
        &engine
            .handle(
                CLIENT,
                attach(Some("transcript"), &uri_one, WsTeeDirection::Caller, 1),
            )
            .await,
    );
    assert_ok(
        &engine
            .handle(
                CLIENT,
                attach(Some("listener"), &uri_two, WsTeeDirection::Both, 2),
            )
            .await,
    );
    assert_eq!(engine.ws_tee_count(), 2);

    let start_one = expect_tee_start(&frames_one).await;
    let start_two = expect_tee_start(&frames_two).await;
    assert_eq!(start_one.stream_id, "transcript");
    assert_eq!(start_one.media.channels, 1);
    assert_eq!(start_two.stream_id, "listener");
    assert_eq!(start_two.media.channels, 2);

    talk(&phone_a, near_addr, &phone_b, far_addr, 0).await;
    assert_eq!(next_tee_audio(&frames_one).await.len(), 320, "mono 20 ms");
    assert_eq!(next_tee_audio(&frames_two).await.len(), 640, "stereo 20 ms");

    let log = tee_log(&mut events, Duration::from_millis(300)).await;
    let mut started: Vec<&str> = log
        .iter()
        .filter(|entry| entry.0)
        .map(|entry| entry.1.as_str())
        .collect();
    started.sort_unstable();
    assert_eq!(started, ["listener", "transcript"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attaching_an_existing_id_replaces_only_that_tee() {
    let (engine, (phone_a, near_addr), (phone_b, far_addr)) = two_party_relay(CALL).await;
    let mut events = engine.register_client(CLIENT);
    let (uri_one, _frames_one) = tee_server().await;
    let (uri_two, frames_two) = tee_server().await;
    let (uri_three, frames_three) = tee_server().await;
    for (id, uri) in [("one", &uri_one), ("two", &uri_two)] {
        assert_ok(
            &engine
                .handle(CLIENT, attach(Some(id), uri, WsTeeDirection::Caller, 1))
                .await,
        );
    }
    expect_tee_start(&frames_two).await;
    assert_ok(
        &engine
            .handle(
                CLIENT,
                attach(Some("one"), &uri_three, WsTeeDirection::Caller, 1),
            )
            .await,
    );
    assert_eq!(engine.ws_tee_count(), 2, "a replacement is not a third tee");
    expect_tee_start(&frames_three).await;

    let log = tee_log(&mut events, Duration::from_millis(300)).await;
    let ended: Vec<_> = log.iter().filter(|entry| !entry.0).collect();
    assert_eq!(
        ended,
        [&(false, "one".to_string(), Some(WsTeeEndReason::Detached))],
        "only the replaced tee ended: {log:?}"
    );

    talk(&phone_a, near_addr, &phone_b, far_addr, 0).await;
    next_tee_audio(&frames_two).await;
    next_tee_audio(&frames_three).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn detaching_by_id_ends_only_that_tee_and_without_an_id_only_the_default_one() {
    let (engine, (_phone_a, _near), (_phone_b, _far)) = two_party_relay(CALL).await;
    let mut events = engine.register_client(CLIENT);
    let (uri_default, _fd) = tee_server().await;
    let (uri_one, _f1) = tee_server().await;
    let (uri_two, _f2) = tee_server().await;
    for (id, uri) in [
        (None, &uri_default),
        (Some("one"), &uri_one),
        (Some("two"), &uri_two),
    ] {
        assert_ok(
            &engine
                .handle(CLIENT, attach(id, uri, WsTeeDirection::Caller, 1))
                .await,
        );
    }
    assert_eq!(engine.ws_tee_count(), 3);
    let _ = tee_log(&mut events, Duration::from_millis(200)).await;

    assert_ok(&engine.handle(CLIENT, detach(Some("one"))).await);
    assert_eq!(engine.ws_tee_count(), 2);
    let log = tee_log(&mut events, Duration::from_millis(200)).await;
    assert_eq!(
        log,
        [(false, "one".to_string(), Some(WsTeeEndReason::Detached))]
    );
    assert!(
        engine.media().is_media_call(CALL),
        "other tees still hold the call in userspace"
    );

    assert_ok(&engine.handle(CLIENT, detach(None)).await);
    assert_eq!(engine.ws_tee_count(), 1);
    let log = tee_log(&mut events, Duration::from_millis(200)).await;
    assert_eq!(
        log,
        [(false, format!("tee-{CALL}"), Some(WsTeeEndReason::Detached))]
    );

    // An id the call does not have is the same idempotent success as a call with no tee.
    assert_ok(&engine.handle(CLIENT, detach(Some("never"))).await);
    assert_ok(&engine.handle(CLIENT, detach(None)).await);
    assert_eq!(engine.ws_tee_count(), 1, "the named tee is untouched");

    assert_ok(&engine.handle(CLIENT, detach(Some("two"))).await);
    assert_eq!(engine.ws_tee_count(), 0);
    assert!(
        !engine.media().is_media_call(CALL),
        "the last tee going demotes the relay to the kernel path"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_per_call_bound_refuses_a_new_id_but_never_a_replacement() {
    let (engine, _a, _b) = two_party_relay(CALL).await;
    let uri = accepting_tee_server().await;
    for index in 0..siphon_rtp_proto::MAX_WS_TEES_PER_CALL {
        let id = format!("s{index}");
        assert_ok(
            &engine
                .handle(CLIENT, attach(Some(&id), &uri, WsTeeDirection::Caller, 1))
                .await,
        );
    }
    assert_eq!(
        engine.ws_tee_count(),
        siphon_rtp_proto::MAX_WS_TEES_PER_CALL
    );
    let reason = error_reason(
        &engine,
        attach(Some("one-too-many"), &uri, WsTeeDirection::Caller, 1),
    )
    .await;
    assert!(reason.contains("ws-tee-limit"), "{reason}");
    let reason = error_reason(&engine, attach(None, &uri, WsTeeDirection::Caller, 1)).await;
    assert!(
        reason.contains("ws-tee-limit"),
        "the default tee is a slot too: {reason}"
    );
    assert_eq!(
        engine.ws_tee_count(),
        siphon_rtp_proto::MAX_WS_TEES_PER_CALL
    );

    // Replacing at the bound is allowed.
    assert_ok(
        &engine
            .handle(CLIENT, attach(Some("s0"), &uri, WsTeeDirection::Caller, 1))
            .await,
    );
    assert_eq!(
        engine.ws_tee_count(),
        siphon_rtp_proto::MAX_WS_TEES_PER_CALL
    );
    // Freeing a slot lets a new id in.
    assert_ok(&engine.handle(CLIENT, detach(Some("s1"))).await);
    assert_ok(
        &engine
            .handle(
                CLIENT,
                attach(Some("fresh"), &uri, WsTeeDirection::Caller, 1),
            )
            .await,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invalid_stream_id_is_refused_and_leaves_the_call_untouched() {
    let (engine, _a, _b) = two_party_relay(CALL).await;
    let (uri, _frames) = tee_server().await;
    for bad in ["", "has space", "slash/es", "caf\u{e9}", &"x".repeat(65)] {
        let reason =
            error_reason(&engine, attach(Some(bad), &uri, WsTeeDirection::Caller, 1)).await;
        assert!(reason.contains("ws-tee-stream-id"), "{bad:?}: {reason}");
    }
    assert_eq!(engine.ws_tee_count(), 0);
    assert!(
        !engine.media().is_media_call(CALL),
        "a refused id never promotes the relay"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_the_call_ends_every_tee_and_leaves_nothing_behind() {
    let (engine, _a, _b) = two_party_relay(CALL).await;
    let mut events = engine.register_client(CLIENT);
    let (uri_default, _fd) = tee_server().await;
    let (uri_one, _f1) = tee_server().await;
    let (uri_two, _f2) = tee_server().await;
    for (id, uri) in [
        (None, &uri_default),
        (Some("one"), &uri_one),
        (Some("two"), &uri_two),
    ] {
        assert_ok(
            &engine
                .handle(CLIENT, attach(id, uri, WsTeeDirection::Caller, 1))
                .await,
        );
    }
    assert_eq!(engine.ws_tee_count(), 3);
    assert_ok(
        &engine
            .handle(
                CLIENT,
                Command::Delete {
                    call_id: CALL.into(),
                    from_tag: "tag-a".into(),
                    to_tag: None,
                },
            )
            .await,
    );
    assert_eq!(engine.ws_tee_count(), 0);
    assert_eq!(engine.ws_tee_frames_sent(), 0);
    let log = tee_log(&mut events, Duration::from_millis(300)).await;
    let mut ended: Vec<String> = log
        .iter()
        .filter(|entry| !entry.0)
        .map(|entry| entry.1.clone())
        .collect();
    ended.sort_unstable();
    assert_eq!(
        ended,
        ["one".to_string(), format!("tee-{CALL}"), "two".to_string()]
    );
    assert!(!engine.media().is_media_call(CALL));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_named_multi_source_tee_reports_and_detaches_by_its_id() {
    use super::multi_source_recording::{siprec_streams, SESSION_TAG};
    let (engine, mut events, streams) = siprec_streams(2).await;
    let (uri, frames) = tee_server().await;
    let attached = engine
        .handle(
            CLIENT,
            Command::AttachWsTee {
                stream_id: Some("siprec".into()),
                call_id: streams[0].call_id.clone(),
                from_tag: SESSION_TAG.into(),
                ws_uri: uri,
                direction: WsTeeDirection::Caller,
                channels: Some(2),
                sample_rate: None,
                additional_sources: streams[1..].iter().map(|s| s.source()).collect(),
            },
        )
        .await;
    assert_ok(&attached);
    assert_eq!(expect_tee_start(&frames).await.stream_id, "siprec");
    let detach_command = |stream_id: Option<&str>| Command::DetachWsTee {
        stream_id: stream_id.map(str::to_string),
        call_id: streams[0].call_id.clone(),
        from_tag: SESSION_TAG.into(),
    };
    // The default slot has no tee, so detaching without an id leaves the named one alone.
    assert_ok(&engine.handle(CLIENT, detach_command(None)).await);
    assert_eq!(engine.ws_tee_count(), 1);
    assert_ok(&engine.handle(CLIENT, detach_command(Some("siprec"))).await);
    assert_eq!(engine.ws_tee_count(), 0);
    let log = tee_log(&mut events, Duration::from_millis(300)).await;
    assert_eq!(
        log,
        [
            (true, "siprec".to_string(), None),
            (false, "siprec".to_string(), Some(WsTeeEndReason::Detached))
        ]
    );
}

/// Wait until the engine reports `count` live tees, or fail after three seconds.
async fn wait_for_tee_count(engine: &Engine<UdpLoopbackDatapath>, count: usize) {
    for _ in 0..150 {
        if engine.ws_tee_count() == count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(engine.ws_tee_count(), count, "tee count never settled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tees_the_server_closed_free_their_slots_for_the_bound_and_the_gauge() {
    let (engine, _a, _b) = two_party_relay(CALL).await;
    let closing = closing_ws_server_repeating().await;
    for index in 0..siphon_rtp_proto::MAX_WS_TEES_PER_CALL {
        let id = format!("gone{index}");
        assert_ok(
            &engine
                .handle(
                    CLIENT,
                    attach(Some(&id), &closing, WsTeeDirection::Caller, 1),
                )
                .await,
        );
    }
    // Every server closed on its own: nothing is streaming, so nothing is counted.
    wait_for_tee_count(&engine, 0).await;
    let open = accepting_tee_server().await;
    // A fresh id is not refused with `ws-tee-limit` on a call with no tee streaming.
    assert_ok(
        &engine
            .handle(
                CLIENT,
                attach(Some("fresh"), &open, WsTeeDirection::Caller, 1),
            )
            .await,
    );
    assert_eq!(engine.ws_tee_count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sweep_removes_tees_the_server_closed_and_demotes_the_relay() {
    let (engine, _a, _b) = two_party_relay(CALL).await;
    let closing = closing_ws_server_repeating().await;
    for id in ["one", "two"] {
        assert_ok(
            &engine
                .handle(
                    CLIENT,
                    attach(Some(id), &closing, WsTeeDirection::Caller, 1),
                )
                .await,
        );
    }
    wait_for_tee_count(&engine, 0).await;
    assert!(
        engine.media().is_media_call(CALL),
        "the ended tees still hold the relay until something reaps them"
    );
    engine.reap_idle(1_000, 1_000, 1_000).await;
    assert!(
        !engine.media().is_media_call(CALL),
        "the sweep took the ended tees' taps off and released the hold"
    );
    assert!(
        engine.ws_tees.is_empty(),
        "no slot is left behind by an ended tee"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_default_streams_own_id_addresses_the_default_tee_both_ways() {
    let (engine, _a, _b) = two_party_relay(CALL).await;
    let mut events = engine.register_client(CLIENT);
    let open = accepting_tee_server().await;
    let default_id = format!("tee-{CALL}");
    assert_ok(
        &engine
            .handle(CLIENT, attach(None, &open, WsTeeDirection::Caller, 1))
            .await,
    );
    // Naming the default tee by the id its events carry is the default slot, not a second one.
    assert_ok(
        &engine
            .handle(
                CLIENT,
                attach(Some(&default_id), &open, WsTeeDirection::Caller, 1),
            )
            .await,
    );
    assert_eq!(engine.ws_tee_count(), 1, "the same slot, replaced");
    // ... and detaching by that id detaches the default tee.
    assert_ok(&engine.handle(CLIENT, detach(Some(&default_id))).await);
    assert_eq!(engine.ws_tee_count(), 0);
    let log = tee_log(&mut events, Duration::from_millis(300)).await;
    let ended: Vec<_> = log.iter().filter(|entry| !entry.0).collect();
    assert_eq!(ended.len(), 2, "the replaced one and the detached one");
    assert!(ended.iter().all(|entry| entry.1 == default_id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_attaches_cannot_exceed_the_bound_or_double_a_slot() {
    let (engine, _a, _b) = two_party_relay(CALL).await;
    let open = accepting_tee_server().await;
    let ids = ["a", "b", "c", "d", "e", "f"];
    let attaches = ids
        .iter()
        .map(|id| engine.handle(CLIENT, attach(Some(id), &open, WsTeeDirection::Caller, 1)));
    let results = futures_util::future::join_all(attaches).await;
    let accepted = results
        .iter()
        .filter(|result| matches!(result, CmdResult::Ok { .. }))
        .count();
    assert_eq!(
        accepted,
        siphon_rtp_proto::MAX_WS_TEES_PER_CALL,
        "{results:?}"
    );
    assert_eq!(
        engine.ws_tee_count(),
        siphon_rtp_proto::MAX_WS_TEES_PER_CALL
    );

    let (engine, _a, _b) = two_party_relay("tee-same-slot").await;
    let same = (0..3).map(|_| {
        engine.handle(
            CLIENT,
            Command::AttachWsTee {
                stream_id: Some("only".into()),
                call_id: "tee-same-slot".into(),
                from_tag: "tag-a".into(),
                ws_uri: open.clone(),
                direction: WsTeeDirection::Caller,
                channels: Some(1),
                sample_rate: None,
                additional_sources: Vec::new(),
            },
        )
    });
    futures_util::future::join_all(same).await;
    assert_eq!(engine.ws_tee_count(), 1, "one slot holds one tee");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn detach_refuses_a_bad_stream_id_like_attach_does() {
    let (engine, _a, _b) = two_party_relay(CALL).await;
    let reason = error_reason(&engine, detach(Some("has space"))).await;
    assert!(reason.contains("ws-tee-stream-id"), "{reason}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_multi_source_attach_by_a_stranger_is_unknown_call_before_any_id_check() {
    use super::multi_source_recording::{siprec_streams, SESSION_TAG};
    let (engine, _events, streams) = siprec_streams(2).await;
    let stranger = ClientId(2);
    let _stranger_events = engine.register_client(stranger);
    let reason = match engine
        .handle(
            stranger,
            Command::AttachWsTee {
                stream_id: Some("bad id".into()),
                call_id: streams[0].call_id.clone(),
                from_tag: SESSION_TAG.into(),
                ws_uri: "ws://127.0.0.1:9/tee".into(),
                direction: WsTeeDirection::Caller,
                channels: Some(2),
                sample_rate: None,
                additional_sources: streams[1..].iter().map(|s| s.source()).collect(),
            },
        )
        .await
    {
        CmdResult::Error { reason } => reason,
        other => panic!("expected an error, got {other:?}"),
    };
    assert!(reason.contains("unknown call"), "{reason}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_tees_follow_a_renegotiation_and_one_that_cannot_follow_ends_alone() {
    let (engine, (phone_a, near_addr), (phone_b, far_addr)) = two_party_relay(CALL).await;
    let addr_a = phone_a.local_addr().expect("a addr");
    let addr_b = phone_b.local_addr().expect("b addr");
    let mut events = engine.register_client(CLIENT);
    let (uri_both, frames_both) = tee_server().await;
    let (uri_caller, frames_caller) = tee_server().await;
    assert_ok(
        &engine
            .handle(
                CLIENT,
                attach(Some("both"), &uri_both, WsTeeDirection::Both, 2),
            )
            .await,
    );
    assert_ok(
        &engine
            .handle(
                CLIENT,
                attach(Some("caller"), &uri_caller, WsTeeDirection::Caller, 1),
            )
            .await,
    );
    expect_tee_start(&frames_both).await;
    expect_tee_start(&frames_caller).await;

    renegotiate(
        &engine,
        CALL,
        sdp_codecs_direction(addr_a, &[(0, "PCMU"), (8, "PCMA")], "sendrecv"),
        sdp_codecs_direction(addr_b, &[(8, "PCMA")], "sendrecv"),
    )
    .await;
    while frames_both.try_recv().is_ok() {}
    while frames_caller.try_recv().is_ok() {}
    for sequence in 0..12u16 {
        phone_a
            .send_to(&g711_party_packet(8, true, sequence), near_addr)
            .await
            .expect("a send");
        phone_b
            .send_to(&g711_party_packet(8, false, sequence), far_addr)
            .await
            .expect("b send");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(next_tee_audio(&frames_both).await.len(), 640);
    assert_eq!(next_tee_audio(&frames_caller).await.len(), 320);
    assert_eq!(engine.ws_tee_count(), 2, "both followed the answer");

    // The callee leg turns undecodable: the stereo tee cannot be re-tapped, the caller-only tee can.
    if let Some(mut call) = engine.calls.get_mut(CALL) {
        if let Some(far) = call.far_codec.as_mut() {
            far.encoding_name = "no-such-codec".into();
        }
    }
    engine.retap_ws_tee(CALL).await;
    assert_eq!(engine.ws_tee_count(), 1, "only the stereo tee ended");
    let log = tee_log(&mut events, Duration::from_millis(300)).await;
    let ended: Vec<_> = log.iter().filter(|entry| !entry.0).collect();
    assert_eq!(
        ended,
        [&(false, "both".to_string(), Some(WsTeeEndReason::CallEnded))]
    );
    assert!(
        engine.media().is_media_call(CALL),
        "the surviving tee still holds the call"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replacing_one_pipeline_tee_keeps_the_hold_the_other_needs() {
    let (engine, _a, _b) = two_party_relay(CALL).await;
    let open = accepting_tee_server().await;
    for id in ["one", "two"] {
        assert_ok(
            &engine
                .handle(CLIENT, attach(Some(id), &open, WsTeeDirection::Caller, 1))
                .await,
        );
    }
    assert_ok(
        &engine
            .handle(
                CLIENT,
                attach(Some("one"), &open, WsTeeDirection::Caller, 1),
            )
            .await,
    );
    assert_ok(&engine.handle(CLIENT, detach(Some("two"))).await);
    assert_eq!(engine.ws_tee_count(), 1);
    assert!(
        engine.media().is_media_call(CALL),
        "the replacement of `one` still holds the relay"
    );
    assert_ok(&engine.handle(CLIENT, detach(Some("one"))).await);
    assert!(!engine.media().is_media_call(CALL));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_tees_on_a_bridged_call_stream_and_detach_independently() {
    use crate::srtp_bridge::run_redirect_dispatcher;
    use siphon_rtp_srtp::SrtpContext;
    let engine = Engine::new(UdpLoopbackDatapath::new());
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let (_phone_a, addr_a) = phone().await;
    let (phone_b, addr_b) = phone().await;
    let offer = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: CALL.into(),
                from_tag: "tag-a".into(),
                sdp: sdp_for(addr_a, true),
                profile: ProfileFlags {
                    transport_protocol: Some("RTP/SAVP".into()),
                    ..Default::default()
                },
                association: None,
            },
        )
        .await;
    let far_addr = sdp::parse(&ok_sdp_text(&offer)).expect("offer").remote_rtp;
    let callee_key =
        CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("callee key");
    engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: CALL.into(),
                from_tag: "tag-a".into(),
                to_tag: "tag-b".into(),
                sdp: savp_answer_sdp(addr_b, &callee_key),
                profile: Default::default(),
                association: None,
            },
        )
        .await;
    let (uri_one, frames_one) = tee_server().await;
    let (uri_two, frames_two) = tee_server().await;
    for (id, uri) in [("one", &uri_one), ("two", &uri_two)] {
        assert_ok(
            &engine
                .handle(CLIENT, attach(Some(id), uri, WsTeeDirection::Callee, 1))
                .await,
        );
    }
    expect_tee_start(&frames_one).await;
    expect_tee_start(&frames_two).await;
    assert_eq!(engine.ws_tee_count(), 2);

    let mut seal = SrtpContext::from_key_material(&callee_key.key);
    for sequence in 0..8u16 {
        let mut sealed = Vec::new();
        seal.protect(&g711_rtp(0, sequence, 0x0B0B_0B0B, 0x20), &mut sealed)
            .expect("B encrypts");
        phone_b.send_to(&sealed, far_addr).await.expect("b send");
    }
    assert!(next_tee_audio(&frames_one).await.iter().any(|&b| b != 0));
    assert!(next_tee_audio(&frames_two).await.iter().any(|&b| b != 0));

    assert_ok(&engine.handle(CLIENT, detach(Some("one"))).await);
    assert_eq!(engine.ws_tee_count(), 1);
    for sequence in 8..16u16 {
        let mut sealed = Vec::new();
        seal.protect(&g711_rtp(0, sequence, 0x0B0B_0B0B, 0x20), &mut sealed)
            .expect("B encrypts");
        phone_b.send_to(&sealed, far_addr).await.expect("b send");
    }
    assert!(
        next_tee_audio(&frames_two).await.iter().any(|&b| b != 0),
        "the other tee keeps hearing the callee"
    );
    assert_ok(&engine.handle(CLIENT, detach(Some("two"))).await);
    assert_eq!(engine.ws_tee_count(), 0);
}

/// A SIP-style call id: `@` is outside the stream id character set.
const SIP_CALL: &str = "7f9a3c@192.0.2.20";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_announced_default_id_of_a_sip_call_id_attaches_and_detaches() {
    for call in [SIP_CALL, &format!("{}@192.0.2.20", "x".repeat(70))] {
        let (engine, _a, _b) = two_party_relay(call).await;
        let mut events = engine.register_client(CLIENT);
        let open = accepting_tee_server().await;
        let command = |stream_id: Option<&str>, detach: bool| {
            if detach {
                Command::DetachWsTee {
                    stream_id: stream_id.map(str::to_string),
                    call_id: call.into(),
                    from_tag: "tag-a".into(),
                }
            } else {
                Command::AttachWsTee {
                    stream_id: stream_id.map(str::to_string),
                    call_id: call.into(),
                    from_tag: "tag-a".into(),
                    ws_uri: open.clone(),
                    direction: WsTeeDirection::Caller,
                    channels: Some(1),
                    sample_rate: None,
                    additional_sources: Vec::new(),
                }
            }
        };
        assert_ok(&engine.handle(CLIENT, command(None, false)).await);
        let announced = match tee_log(&mut events, Duration::from_millis(300))
            .await
            .first()
        {
            Some((true, id, None)) => id.clone(),
            other => panic!("expected the start, got {other:?}"),
        };
        // The id the start announced reaches the default tee, on both verbs, even though it is
        // longer than a stream id may be or holds a character one may not.
        assert_ok(
            &engine
                .handle(CLIENT, command(Some(&announced), false))
                .await,
        );
        assert_eq!(engine.ws_tee_count(), 1, "the same slot, replaced");
        assert_ok(&engine.handle(CLIENT, command(Some(&announced), true)).await);
        assert_eq!(engine.ws_tee_count(), 0, "{announced}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sweep_skips_a_call_whose_attach_is_in_flight() {
    let (engine, _a, _b) = two_party_relay(CALL).await;
    let closing = closing_ws_server_repeating().await;
    assert_ok(
        &engine
            .handle(
                CLIENT,
                attach(Some("gone"), &closing, WsTeeDirection::Caller, 1),
            )
            .await,
    );
    wait_for_tee_count(&engine, 0).await;
    let tees_of_call = |engine: &Engine<UdpLoopbackDatapath>| {
        engine.ws_tees.get(CALL).map_or(0, |tees| tees.len())
    };
    assert_eq!(tees_of_call(&engine), 1, "ended, not yet reaped");

    // An attach in flight on the call holds its gate: the sweep leaves the call alone, so it can
    // not demote or strip a call a new tee is being put on.
    let gate = engine.hold_tee_attach_for_test(CALL).await;
    engine.reap_idle(1_000, 1_000, 1_000).await;
    assert_eq!(tees_of_call(&engine), 1, "the sweep skipped the busy call");
    drop(gate);
    engine.reap_idle(1_000, 1_000, 1_000).await;
    assert_eq!(tees_of_call(&engine), 0, "reaped once the attach is done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retap_that_finds_its_tee_reaped_removes_the_taps_it_just_added() {
    let (engine, _a, _b) = two_party_relay(CALL).await;
    let open = accepting_tee_server().await;
    assert_ok(
        &engine
            .handle(CLIENT, attach(None, &open, WsTeeDirection::Caller, 1))
            .await,
    );
    assert!(engine.media().is_media_call(CALL));
    // The reaper removed the tee from the registry while its re-tap was between taking the old
    // taps off and putting the new ones back: the taps the re-tap attached stay on the call.
    let tee = engine.take_tee(CALL, None).expect("the tee");
    let tap_tag = tee.tap_tag.clone();
    tee.transport.abort();
    engine
        .settle_retap(CALL, None, &tap_tag, vec![true], Vec::new())
        .await;
    assert!(
        !engine.media().is_media_call(CALL),
        "nothing owns the new forks or the hold, so both are released"
    );
}
