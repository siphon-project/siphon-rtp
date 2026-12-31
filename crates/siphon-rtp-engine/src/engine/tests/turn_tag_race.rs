#![cfg(test)]

//! A claim settles against the creation of the call the command acted on (`turn_tag`, RFC 8656
//! §21). The interleavings are driven by hand, deterministically: the command is dispatched, then
//! whatever else runs between a dispatch and its settle is run explicitly, then the settle.

use super::*;

fn engine() -> Engine<UdpLoopbackDatapath> {
    Engine::new(UdpLoopbackDatapath::new())
}

fn tagged(tag: &str) -> ProfileFlags {
    ProfileFlags {
        turn_tag: Some(tag.to_string()),
        ..Default::default()
    }
}

fn offer(call_id: &str, rtp: SocketAddr, profile: ProfileFlags) -> Command {
    Command::Offer {
        call_id: call_id.into(),
        from_tag: "a".into(),
        sdp: sdp_for(rtp, true),
        association: None,
        profile,
    }
}

fn delete(call_id: &str) -> Command {
    Command::Delete {
        call_id: call_id.into(),
        from_tag: "a".into(),
        to_tag: None,
    }
}

fn is_error(result: &CmdResult, token: &str) -> bool {
    matches!(result, CmdResult::Error { reason } if reason.contains(token))
}

#[tokio::test]
async fn a_delete_and_a_new_offer_between_dispatch_and_settle_leave_the_replacement_untagged() {
    let engine = engine();
    let registry = engine.own_media_endpoints();
    let (_a_phone, a_rtp) = phone().await;
    let (_b_phone, b_rtp) = phone().await;

    // Call A is made with the tag; its command has dispatched but not settled.
    let command = offer("call", a_rtp, tagged("tag-a"));
    let claim = engine
        .turn_tag_gate(&command)
        .expect("gate")
        .expect("claim");
    let (result, created) = engine.dispatch_noting_instance(CLIENT, None, command).await;
    assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
    let created = created.expect("the offer reports the creation it made");

    // Before it settles, A is deleted and a different call is made under the same call-id.
    assert!(matches!(
        engine.handle(CLIENT, delete("call")).await,
        CmdResult::Ok { .. }
    ));
    let replacement = engine
        .handle(CLIENT, offer("call", b_rtp, ProfileFlags::default()))
        .await;
    assert!(
        matches!(replacement, CmdResult::Ok { .. }),
        "{replacement:?}"
    );

    // A's settle must not tag B: nothing is bound, and the command is told.
    let settled = engine
        .settle_turn_tag("offer", Some("call"), Some(&claim), Some(created), result)
        .await;
    assert!(is_error(&settled, "call-replaced"), "{settled:?}");
    assert_eq!(registry.call_binding("tag-a"), None);
    assert_eq!(engine.media_endpoints.call_tag("call"), None);
    // B is alive and untouched.
    assert!(engine.calls.contains_key("call"));
}

#[tokio::test]
async fn a_verb_on_a_live_call_binds_the_creation_it_was_read_against() {
    let engine = engine();
    let registry = engine.own_media_endpoints();
    let (_a_phone, a_rtp) = phone().await;
    let (_far_phone, far_rtp) = phone().await;
    let (_b_phone, b_rtp) = phone().await;
    engine
        .handle(CLIENT, offer("call", a_rtp, ProfileFlags::default()))
        .await;

    // An answer carrying a tag: the creation it acts on is read before it runs.
    let answer = Command::Answer {
        call_id: "call".into(),
        from_tag: "a".into(),
        to_tag: "b".into(),
        sdp: sdp_for(far_rtp, true),
        association: None,
        profile: tagged("tag-a"),
    };
    let claim = engine.turn_tag_gate(&answer).expect("gate").expect("claim");
    let acted = engine.calls.get("call").map(|call| call.instance);
    let (result, _) = engine.dispatch_noting_instance(CLIENT, None, answer).await;
    assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");

    // The call is replaced before the settle.
    engine.handle(CLIENT, delete("call")).await;
    engine
        .handle(CLIENT, offer("call", b_rtp, ProfileFlags::default()))
        .await;
    let settled = engine
        .settle_turn_tag("answer", Some("call"), Some(&claim), acted, result)
        .await;
    assert!(is_error(&settled, "call-replaced"), "{settled:?}");
    assert_eq!(registry.call_binding("tag-a"), None);
}

#[tokio::test]
async fn an_undisturbed_settle_binds_the_call_it_made() {
    let engine = engine();
    let registry = engine.own_media_endpoints();
    let (_phone, rtp) = phone().await;
    let command = offer("call", rtp, tagged("tag-a"));
    let claim = engine
        .turn_tag_gate(&command)
        .expect("gate")
        .expect("claim");
    let (result, created) = engine.dispatch_noting_instance(CLIENT, None, command).await;
    let settled = engine
        .settle_turn_tag("offer", Some("call"), Some(&claim), created, result)
        .await;
    assert!(matches!(settled, CmdResult::Ok { .. }), "{settled:?}");
    assert!(registry.call_binding("tag-a").is_some());
}

#[tokio::test]
async fn a_re_read_never_rebinds_a_tag_to_a_replacement_of_the_call() {
    let engine = engine();
    let registry = engine.own_media_endpoints();
    let (_a_phone, a_rtp) = phone().await;
    let (_b_phone, b_rtp) = phone().await;
    engine
        .handle(CLIENT, offer("call", a_rtp, tagged("tag-a")))
        .await;
    let generation = registry.call_binding("tag-a").expect("bound");

    // A settle of an earlier command on the call runs after the call was replaced (its teardown has
    // already retired the tag): the replacement is not what that command acted on.
    engine.handle(CLIENT, delete("call")).await;
    engine
        .handle(CLIENT, offer("call", b_rtp, ProfileFlags::default()))
        .await;
    let ok = CmdResult::Ok {
        stream_id: None,
        fax_id: None,
        fax: None,
        sdp: None,
        duration_ms: None,
        play_id: None,
        recording_id: None,
        to_tag: None,
        stats: None,
        streams: Vec::new(),
        video_declined: None,
    };
    let settled = engine
        .settle_turn_tag("query", Some("call"), None, None, ok)
        .await;
    assert!(matches!(settled, CmdResult::Ok { .. }), "{settled:?}");
    assert_eq!(registry.call_binding("tag-a"), None);
    assert_ne!(registry.call_binding("tag-a"), Some(generation));
}
