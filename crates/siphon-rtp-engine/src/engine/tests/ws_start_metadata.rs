//! The per-attach `metadata` of `attach_ws_bridge` reaches the bot's `start` frame, on every path
//! that stands a takeover bridge up, and belongs to one attach: a re-point carries the new attach's
//! value (or none), never the one it replaces.

use super::*;

fn attach(call_id: &str, ws_uri: &str, metadata: Option<serde_json::Value>) -> Command {
    Command::AttachWsBridge {
        call_id: call_id.into(),
        from_tag: "tag-a".into(),
        ws_uri: ws_uri.into(),
        profile: None,
        metadata,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_anchored_attach_sends_its_metadata_in_the_start_frame() {
    let (engine, _phone, _target) = anchored_call("meta-anchor").await;
    let (ws_uri, frames, _down) = takeover_ws_server().await;
    let metadata = serde_json::json!({"reason": "breakout", "attempt": 2});
    let attached = engine
        .handle(
            CLIENT,
            attach("meta-anchor", &ws_uri, Some(metadata.clone())),
        )
        .await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    let start = expect_bridge_start(&frames).await;
    assert_eq!(start.metadata, Some(metadata));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_takeover_sends_its_metadata_in_the_start_frame() {
    let (engine, _a, _b) = two_party_relay("meta-relay").await;
    let (ws_uri, frames, _down) = takeover_ws_server().await;
    let metadata = serde_json::json!({"reason": "consult-failed"});
    let attached = engine
        .handle(
            CLIENT,
            attach("meta-relay", &ws_uri, Some(metadata.clone())),
        )
        .await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    let start = expect_bridge_start(&frames).await;
    assert_eq!(start.metadata, Some(metadata));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attach_without_metadata_sends_none() {
    let (engine, _phone, _target) = anchored_call("meta-none").await;
    let (ws_uri, frames, _down) = takeover_ws_server().await;
    let attached = engine
        .handle(CLIENT, attach("meta-none", &ws_uri, None))
        .await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    assert_eq!(expect_bridge_start(&frames).await.metadata, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_re_point_sends_the_new_attachs_metadata_and_a_bare_one_sends_none() {
    let (engine, _phone, _target) = anchored_call("meta-repoint").await;
    let (first_uri, first_frames, _first_down) = takeover_ws_server().await;
    let first = serde_json::json!({"reason": "first"});
    let attached = engine
        .handle(
            CLIENT,
            attach("meta-repoint", &first_uri, Some(first.clone())),
        )
        .await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    assert_eq!(
        expect_bridge_start(&first_frames).await.metadata,
        Some(first)
    );

    // Re-point with new metadata: the new socket sees the new value.
    let (second_uri, second_frames, _second_down) = takeover_ws_server().await;
    let second = serde_json::json!({"reason": "second"});
    let repointed = engine
        .handle(
            CLIENT,
            attach("meta-repoint", &second_uri, Some(second.clone())),
        )
        .await;
    assert!(matches!(repointed, CmdResult::Ok { .. }), "{repointed:?}");
    assert_eq!(
        expect_bridge_start(&second_frames).await.metadata,
        Some(second)
    );

    // Re-point again with none: the old value is not carried over.
    let (third_uri, third_frames, _third_down) = takeover_ws_server().await;
    let bare = engine
        .handle(CLIENT, attach("meta-repoint", &third_uri, None))
        .await;
    assert!(matches!(bare, CmdResult::Ok { .. }), "{bare:?}");
    assert_eq!(expect_bridge_start(&third_frames).await.metadata, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_metadata_is_refused_by_name_before_anything_is_dialled() {
    let (engine, _phone, _target) = anchored_call("meta-bad").await;
    // Nothing listens here: a refusal that reached the dial would say so instead.
    let ws_uri = "ws://127.0.0.1:9/stream";
    for (metadata, token) in [
        (serde_json::json!([1, 2]), "ws-metadata-not-an-object"),
        (serde_json::json!("why"), "ws-metadata-not-an-object"),
        (serde_json::json!(7), "ws-metadata-not-an-object"),
        (
            serde_json::json!({"k": "x".repeat(5000)}),
            "ws-metadata-too-large",
        ),
    ] {
        match engine
            .handle(CLIENT, attach("meta-bad", ws_uri, Some(metadata)))
            .await
        {
            CmdResult::Error { reason } => {
                assert!(reason.contains(token), "want {token}, got: {reason}");
            }
            other => panic!("bad metadata must be refused, got {other:?}"),
        }
        assert!(!engine.ws().is_ws_call("meta-bad"), "nothing attached");
        assert!(engine.media().is_media_call("meta-bad"), "still anchored");
    }
}
