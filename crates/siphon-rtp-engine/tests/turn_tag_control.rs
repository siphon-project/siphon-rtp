//! `turn_tag` on the control verbs (RFC 8656 §21, docs/security-and-nat.md §11): the engine gates the
//! tag before the verb runs, enters the call's endpoints in the TURN registry under it once the verb
//! has succeeded, follows the call's endpoints as they change, and releases the tag with the call.
//! What a TURN allocation then does with the binding is `turn_peer_modes.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::net::SocketAddr;
use std::sync::Arc;

use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
use siphon_rtp_engine::{sdp, ClientId, Engine};
use siphon_rtp_proto::{CmdResult, Command, ConferenceRole, ProfileFlags};
use siphon_rtp_turn::OwnMediaEndpoints;
use tokio::net::UdpSocket;

const CLIENT: ClientId = ClientId(1);
const OTHER_CLIENT: ClientId = ClientId(2);

fn engine() -> Arc<Engine<UdpLoopbackDatapath>> {
    Arc::new(Engine::new(UdpLoopbackDatapath::new()))
}

fn tagged(tag: &str) -> ProfileFlags {
    ProfileFlags {
        turn_tag: Some(tag.to_string()),
        ..Default::default()
    }
}

fn audio_sdp(address: SocketAddr) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
        ip = address.ip(),
        port = address.port()
    )
}

async fn phone() -> (UdpSocket, SocketAddr) {
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("bind");
    let address = socket.local_addr().expect("address");
    (socket, address)
}

fn engine_address(result: &CmdResult) -> SocketAddr {
    match result {
        CmdResult::Ok {
            sdp: Some(text), ..
        } => sdp::parse(text).expect("sdp").remote_rtp,
        other => panic!("expected Ok with sdp, got {other:?}"),
    }
}

fn reason(result: &CmdResult) -> &str {
    match result {
        CmdResult::Error { reason } => reason,
        other => panic!("expected an error, got {other:?}"),
    }
}

async fn offer(
    engine: &Engine<UdpLoopbackDatapath>,
    client: ClientId,
    call_id: &str,
    near: SocketAddr,
    profile: ProfileFlags,
) -> CmdResult {
    engine
        .handle(
            client,
            Command::Offer {
                call_id: call_id.into(),
                from_tag: "a".into(),
                sdp: audio_sdp(near),
                association: None,
                profile,
            },
        )
        .await
}

async fn answer(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    far: SocketAddr,
    profile: ProfileFlags,
) -> CmdResult {
    engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: call_id.into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: audio_sdp(far),
                association: None,
                profile,
            },
        )
        .await
}

async fn delete(engine: &Engine<UdpLoopbackDatapath>, call_id: &str) -> CmdResult {
    engine
        .handle(
            CLIENT,
            Command::Delete {
                call_id: call_id.into(),
                from_tag: "a".into(),
                to_tag: None,
            },
        )
        .await
}

fn is_call_endpoint(
    registry: &Arc<dyn OwnMediaEndpoints>,
    tag: &str,
    generation: u64,
    endpoint: SocketAddr,
) -> bool {
    registry.is_call_media_endpoint(tag, generation, endpoint)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_and_answer_with_a_tag_register_both_legs_and_delete_releases_the_tag() {
    let engine = engine();
    let registry = engine.own_media_endpoints();
    let (_near_phone, near) = phone().await;
    let (_far_phone, far) = phone().await;

    let offered = offer(&engine, CLIENT, "c1", near, tagged("call-1")).await;
    let far_leg = engine_address(&offered);
    let generation = registry
        .call_binding("call-1")
        .expect("tag held after the offer");
    assert!(is_call_endpoint(&registry, "call-1", generation, far_leg));

    // The same tag on the answer of the same call is fine, and now the near leg is in too.
    let answered = answer(&engine, "c1", far, tagged("call-1")).await;
    let near_leg = engine_address(&answered);
    assert_eq!(registry.call_binding("call-1"), Some(generation));
    assert!(is_call_endpoint(&registry, "call-1", generation, far_leg));
    assert!(is_call_endpoint(&registry, "call-1", generation, near_leg));
    assert!(registry.call_hosts_media_on("call-1", generation, near_leg.ip()));

    assert!(matches!(delete(&engine, "c1").await, CmdResult::Ok { .. }));
    assert_eq!(registry.call_binding("call-1"), None);
    assert!(!is_call_endpoint(&registry, "call-1", generation, near_leg));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_can_claim_the_tag_an_offer_without_one_left_free() {
    let engine = engine();
    let registry = engine.own_media_endpoints();
    let (_near_phone, near) = phone().await;
    let (_far_phone, far) = phone().await;
    offer(&engine, CLIENT, "c1", near, ProfileFlags::default()).await;
    assert_eq!(registry.call_binding("late"), None);
    let answered = answer(&engine, "c1", far, tagged("late")).await;
    let near_leg = engine_address(&answered);
    let generation = registry
        .call_binding("late")
        .expect("claimed at the answer");
    assert!(is_call_endpoint(&registry, "late", generation, near_leg));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_tag_is_refused_before_any_work_and_names_its_token() {
    let engine = engine();
    let registry = engine.own_media_endpoints();
    let (_phone, near) = phone().await;
    for bad in ["", "a:b", "has space", "caf\u{e9}", &"x".repeat(65)] {
        let result = offer(&engine, CLIENT, "c1", near, tagged(bad)).await;
        assert!(
            reason(&result).contains("turn-tag-invalid"),
            "{bad:?}: {result:?}"
        );
    }
    // Nothing was created: the call-id is unknown, and no tag is held.
    assert!(reason(&delete(&engine, "c1").await).contains("unknown call"));
    assert_eq!(registry.call_binding("a"), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_call_claiming_a_live_tag_is_refused_and_not_created() {
    let engine = engine();
    let registry = engine.own_media_endpoints();
    let (_near_phone, near) = phone().await;
    offer(&engine, CLIENT, "c1", near, tagged("shared")).await;
    let generation = registry.call_binding("shared").expect("held");

    let (_other_phone, other) = phone().await;
    let refused = offer(&engine, CLIENT, "c2", other, tagged("shared")).await;
    assert!(reason(&refused).contains("turn-tag-in-use"), "{refused:?}");
    assert!(reason(&delete(&engine, "c2").await).contains("unknown call"));
    assert_eq!(
        registry.call_binding("shared"),
        Some(generation),
        "still call 1's"
    );

    // Once call 1 is gone the tag stays taken for the retention window (RFC 8656 §21): a credential
    // minted for call 1 must never be handed to call 2 by reusing the name.
    delete(&engine, "c1").await;
    assert_eq!(registry.call_binding("shared"), None);
    let retired = offer(&engine, CLIENT, "c2", other, tagged("shared")).await;
    assert!(reason(&retired).contains("turn-tag-in-use"), "{retired:?}");
    assert!(reason(&delete(&engine, "c2").await).contains("unknown call"));
    engine.datapath().advance_clock(86_399);
    let still = offer(&engine, CLIENT, "c2", other, tagged("shared")).await;
    assert!(reason(&still).contains("turn-tag-in-use"), "{still:?}");

    // After the window the tag is forgotten, and a new claim is a new generation.
    engine.datapath().advance_clock(2);
    let taken = offer(&engine, CLIENT, "c2", other, tagged("shared")).await;
    assert!(matches!(taken, CmdResult::Ok { .. }), "{taken:?}");
    assert_ne!(registry.call_binding("shared"), Some(generation));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_retention_window_follows_the_configured_seconds_and_the_reaper_prunes_it() {
    let engine = Arc::new(Engine::new(UdpLoopbackDatapath::new()).with_turn_tag_retention_secs(30));
    let (_near_phone, near) = phone().await;
    offer(&engine, CLIENT, "c1", near, tagged("short")).await;
    delete(&engine, "c1").await;
    let (_other_phone, other) = phone().await;
    let refused = offer(&engine, CLIENT, "c2", other, tagged("short")).await;
    assert!(reason(&refused).contains("turn-tag-in-use"), "{refused:?}");
    engine.datapath().advance_clock(30);
    engine.prune_turn_tags();
    let taken = offer(&engine, CLIENT, "c2", other, tagged("short")).await;
    assert!(matches!(taken, CmdResult::Ok { .. }), "{taken:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replacement_of_the_same_call_id_may_take_its_tag_back() {
    let engine = engine();
    let registry = engine.own_media_endpoints();
    let (_near_phone, near) = phone().await;
    offer(&engine, CLIENT, "same", near, tagged("again")).await;
    let first = registry.call_binding("again").expect("held");
    let replaced = offer(&engine, CLIENT, "same", near, tagged("again")).await;
    assert!(matches!(replaced, CmdResult::Ok { .. }), "{replaced:?}");
    assert_ne!(registry.call_binding("again"), Some(first));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_keeps_its_one_tag_and_a_different_one_is_refused() {
    let engine = engine();
    let registry = engine.own_media_endpoints();
    let (_near_phone, near) = phone().await;
    let (_far_phone, far) = phone().await;
    offer(&engine, CLIENT, "c1", near, tagged("first")).await;
    let refused = answer(&engine, "c1", far, tagged("second")).await;
    assert!(
        reason(&refused).contains("turn-tag-mismatch"),
        "{refused:?}"
    );
    assert_eq!(registry.call_binding("second"), None);
    assert!(registry.call_binding("first").is_some());
    // An answer without a tag keeps the binding.
    assert!(matches!(
        answer(&engine, "c1", far, ProfileFlags::default()).await,
        CmdResult::Ok { .. }
    ));
    assert!(registry.call_binding("first").is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_verb_that_does_not_honour_the_tag_refuses_it() {
    let engine = engine();
    let registry = engine.own_media_endpoints();
    let (_phone, address) = phone().await;
    let join = Command::ConferenceJoin {
        conference_id: "room-1".into(),
        from_tag: "a".into(),
        sdp: audio_sdp(address),
        role: ConferenceRole::Talker,
        profile: tagged("seat-1"),
        dtmf: siphon_rtp_proto::ConferenceDtmf::Events,
    };
    let result = engine.handle(CLIENT, join).await;
    assert!(
        reason(&result).contains("turn-tag-unsupported"),
        "{result:?}"
    );
    assert_eq!(registry.call_binding("seat-1"), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_command_never_tags_a_call_it_did_not_create() {
    let engine = engine();
    let registry = engine.own_media_endpoints();
    let (_near_phone, near) = phone().await;
    offer(&engine, CLIENT, "c1", near, ProfileFlags::default()).await;
    // Another controller replays an offer onto the call-id with a tag: refused, and the tag is not
    // entered for the call it does not own.
    let (_other_phone, other) = phone().await;
    let refused = offer(&engine, OTHER_CLIENT, "c1", other, tagged("squat")).await;
    assert!(matches!(refused, CmdResult::Error { .. }), "{refused:?}");
    assert_eq!(registry.call_binding("squat"), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_that_replaces_a_call_takes_the_tag_again_as_a_new_generation() {
    let engine = engine();
    let registry = engine.own_media_endpoints();
    let (_near_phone, near) = phone().await;
    let first = engine_address(&offer(&engine, CLIENT, "c1", near, tagged("redo")).await);
    let generation = registry.call_binding("redo").expect("held");
    let second = engine_address(&offer(&engine, CLIENT, "c1", near, tagged("redo")).await);
    let regenerated = registry.call_binding("redo").expect("held again");
    assert_ne!(
        regenerated, generation,
        "an allocation of the first call must not carry over"
    );
    assert!(!is_call_endpoint(&registry, "redo", regenerated, first));
    assert!(is_call_endpoint(&registry, "redo", regenerated, second));

    // A replacement without a tag leaves the call untagged.
    offer(&engine, CLIENT, "c1", near, ProfileFlags::default()).await;
    assert_eq!(registry.call_binding("redo"), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_calls_endpoints_follow_a_far_leg_that_offer_far_adds_and_a_delete_drops() {
    let engine = engine();
    let registry = engine.own_media_endpoints();
    let (_caller, near) = phone().await;
    let local = engine
        .handle(
            CLIENT,
            Command::AnswerLocal {
                call_id: "grow".into(),
                from_tag: "a".into(),
                sdp: audio_sdp(near),
                profile: tagged("grow-tag"),
            },
        )
        .await;
    let caller_leg = engine_address(&local);
    let generation = registry
        .call_binding("grow-tag")
        .expect("held by answer_local");
    assert!(is_call_endpoint(
        &registry, "grow-tag", generation, caller_leg
    ));

    let offered = engine
        .handle(
            CLIENT,
            Command::OfferFar {
                call_id: "grow".into(),
                from_tag: "a".into(),
                profile: ProfileFlags::default(),
            },
        )
        .await;
    let callee_leg = engine_address(&offered);
    assert_eq!(registry.call_binding("grow-tag"), Some(generation));
    assert!(
        is_call_endpoint(&registry, "grow-tag", generation, callee_leg),
        "the far leg offer_far allocated joins the call's endpoints"
    );

    let dropped = engine
        .handle(
            CLIENT,
            Command::Delete {
                call_id: "grow".into(),
                from_tag: "a".into(),
                to_tag: Some("b".into()),
            },
        )
        .await;
    assert!(matches!(dropped, CmdResult::Ok { .. }), "{dropped:?}");
    assert!(
        !is_call_endpoint(&registry, "grow-tag", generation, callee_leg),
        "the far leg left with the delete"
    );
    assert!(is_call_endpoint(
        &registry, "grow-tag", generation, caller_leg
    ));
    delete(&engine, "grow").await;
    assert_eq!(registry.call_binding("grow-tag"), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_media_timeout_reaper_releases_the_tag_with_the_call() {
    let engine = engine();
    let registry = engine.own_media_endpoints();
    let (_phone, near) = phone().await;
    offer(&engine, CLIENT, "idle", near, tagged("idle-tag")).await;
    assert!(registry.call_binding("idle-tag").is_some());
    engine.datapath().advance_clock(40);
    assert_eq!(engine.reap_idle(30, 0, 30).await.len(), 1);
    assert_eq!(registry.call_binding("idle-tag"), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tagged_call_is_not_checkpointed_and_a_non_owner_learns_nothing() {
    let engine = engine();
    let (_near_phone, near) = phone().await;
    let (_far_phone, far) = phone().await;
    offer(&engine, CLIENT, "c1", near, tagged("ha-tag")).await;
    answer(&engine, "c1", far, ProfileFlags::default()).await;
    let checkpoint = |client| {
        engine.handle(
            client,
            Command::Checkpoint {
                call_id: "c1".into(),
                from_tag: "a".into(),
            },
        )
    };
    let owner = checkpoint(CLIENT).await;
    assert!(reason(&owner).contains("turn-tag-unsupported"), "{owner:?}");
    let stranger = checkpoint(OTHER_CLIENT).await;
    assert!(reason(&stranger).contains("unknown call"), "{stranger:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_tag_in_two_scopes_is_two_calls_and_the_second_is_refused() {
    let engine = engine();
    let (_first, near_first) = phone().await;
    let (_second, near_second) = phone().await;
    let offer_in = |scope: &'static str, near| {
        engine.handle_scoped(
            CLIENT,
            Some(scope),
            Command::Offer {
                call_id: "same-sip-call-id".into(),
                from_tag: "a".into(),
                sdp: audio_sdp(near),
                association: None,
                profile: tagged("scoped"),
            },
        )
    };
    assert!(matches!(
        offer_in("orig", near_first).await,
        CmdResult::Ok { .. }
    ));
    let refused = offer_in("term", near_second).await;
    assert!(reason(&refused).contains("turn-tag-in-use"), "{refused:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tagged_call_cannot_be_seated_in_a_conference_room() {
    let engine = engine();
    let registry = engine.own_media_endpoints();
    let (_phone, near) = phone().await;
    offer(&engine, CLIENT, "seat-me", near, tagged("seated")).await;
    let result = engine
        .handle(
            CLIENT,
            Command::ConferenceSeat {
                call_id: "seat-me".into(),
                from_tag: "a".into(),
                conference_id: "room-1".into(),
                role: ConferenceRole::Talker,
                dtmf: siphon_rtp_proto::ConferenceDtmf::Events,
            },
        )
        .await;
    assert!(
        reason(&result).contains("turn-tag-unsupported"),
        "{result:?}"
    );
    // Refused before anything moved: the call still holds its tag and endpoints.
    assert!(registry.call_binding("seated").is_some());
    assert!(matches!(
        delete(&engine, "seat-me").await,
        CmdResult::Ok { .. }
    ));
}
