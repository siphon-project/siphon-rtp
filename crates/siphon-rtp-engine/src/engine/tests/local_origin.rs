#![cfg(test)]

//! The `o=` line of a description the engine writes as the originator of a call (RFC 4566 §5.2,
//! RFC 3264 §8): `answer_local`, its re-answer, the answer to a re-offer, `offer_local` and a
//! conference seat. A relay is the opposite and keeps the far party's origin.
//!
//! The origin line is read field by field here, never through `sdp::parse`: the engine's own
//! reader agreeing with its own writer says nothing about either.

use super::answer_local_video::engine_with_dispatcher;
use super::*;

const OFFERER_ID: u64 = 2890;
const OFFERER_VERSION: u64 = 17;

/// The six fields of the `o=` line of `sdp`.
struct Origin {
    username: String,
    session_id: u64,
    session_version: u64,
    network: String,
    address_type: String,
    address: String,
}

fn origin_of(sdp: &str) -> Origin {
    let line = sdp
        .lines()
        .find_map(|line| line.strip_prefix("o="))
        .unwrap_or_else(|| panic!("no o= line in {sdp:?}"));
    let fields: Vec<&str> = line.split(' ').collect();
    assert_eq!(fields.len(), 6, "o= has six fields: {line:?}");
    Origin {
        username: fields[0].to_string(),
        session_id: fields[1].parse().expect("numeric sess-id"),
        session_version: fields[2].parse().expect("numeric sess-version"),
        network: fields[3].to_string(),
        address_type: fields[4].to_string(),
        address: fields[5].to_string(),
    }
}

/// The address of the session-level `c=` line.
fn connection_address(sdp: &str) -> String {
    sdp.lines()
        .find_map(|line| line.strip_prefix("c=IN IP4 "))
        .expect("a c= line")
        .to_string()
}

/// A caller's offer whose `o=` names the caller as its originator.
fn caller_offer(rtp: SocketAddr) -> String {
    caller_description(rtp, "a=rtcp-mux\r\n")
}

/// The same description as the caller's answer to an offer that did not multiplex RTCP.
fn caller_answer_without_mux(rtp: SocketAddr) -> String {
    caller_description(rtp, "")
}

fn caller_description(rtp: SocketAddr, rtcp_mux: &str) -> String {
    format!(
        "v=0\r\no=alice {OFFERER_ID} {OFFERER_VERSION} IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n{rtcp_mux}",
        ip = rtp.ip(),
        port = rtp.port(),
    )
}

async fn answer_local(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    sdp: String,
    profile: ProfileFlags,
) -> CmdResult {
    engine
        .handle(
            CLIENT,
            Command::AnswerLocal {
                call_id: call_id.into(),
                from_tag: "tag-a".into(),
                sdp,
                profile,
            },
        )
        .await
}

async fn reoffer(engine: &Engine<UdpLoopbackDatapath>, call_id: &str, sdp: String) -> CmdResult {
    engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: call_id.into(),
                from_tag: "tag-a".into(),
                sdp,
                profile: ProfileFlags::default(),
            },
        )
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_local_answer_carries_the_engines_own_origin_not_the_callers() {
    let engine = engine_with_dispatcher();
    let (_caller, addr) = phone().await;
    let answer = ok_sdp_text(
        &answer_local(
            &engine,
            "own-origin",
            caller_offer(addr),
            ProfileFlags::default(),
        )
        .await,
    );
    let origin = origin_of(&answer);
    assert_eq!(origin.username, "-", "not the caller's username");
    assert_ne!(
        origin.session_id, OFFERER_ID,
        "the engine mints its own sess-id"
    );
    assert!(
        (1..=i64::MAX as u64).contains(&origin.session_id),
        "a positive 63-bit sess-id (RFC 4566 §5.2)"
    );
    assert_eq!(
        origin.session_version, 1,
        "the first description of the session"
    );
    assert_eq!(
        (origin.network.as_str(), origin.address_type.as_str()),
        ("IN", "IP4")
    );
    assert_eq!(
        origin.address,
        connection_address(&answer),
        "the engine's advertised address, the one the media is sent to"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_calls_get_different_session_ids() {
    let engine = engine_with_dispatcher();
    let (_a, addr_a) = phone().await;
    let (_b, addr_b) = phone().await;
    let first = ok_sdp_text(
        &answer_local(
            &engine,
            "first",
            caller_offer(addr_a),
            ProfileFlags::default(),
        )
        .await,
    );
    let second = ok_sdp_text(
        &answer_local(
            &engine,
            "second",
            caller_offer(addr_b),
            ProfileFlags::default(),
        )
        .await,
    );
    assert_ne!(origin_of(&first).session_id, origin_of(&second).session_id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_re_answer_of_the_same_call_keeps_the_session_and_raises_the_version_by_one() {
    let engine = engine_with_dispatcher();
    let (_caller, addr) = phone().await;
    let first = origin_of(&ok_sdp_text(
        &answer_local(
            &engine,
            "re-answer",
            caller_offer(addr),
            ProfileFlags::default(),
        )
        .await,
    ));
    let second = origin_of(&ok_sdp_text(
        &answer_local(
            &engine,
            "re-answer",
            caller_offer(addr),
            ProfileFlags::default(),
        )
        .await,
    ));
    let third = origin_of(&ok_sdp_text(
        &answer_local(
            &engine,
            "re-answer",
            caller_offer(addr),
            ProfileFlags::default(),
        )
        .await,
    ));
    assert_eq!(second.session_id, first.session_id);
    assert_eq!(second.session_version, first.session_version + 1);
    assert_eq!(third.session_id, first.session_id);
    assert_eq!(third.session_version, first.session_version + 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_answer_to_a_re_offer_continues_the_session_of_the_local_answer() {
    let engine = engine_with_dispatcher();
    let (_caller, addr) = phone().await;
    let answered = origin_of(&ok_sdp_text(
        &answer_local(
            &engine,
            "re-offer",
            caller_offer(addr),
            ProfileFlags::default(),
        )
        .await,
    ));
    let first = origin_of(&ok_sdp_text(
        &reoffer(&engine, "re-offer", caller_offer(addr)).await,
    ));
    let second = origin_of(&ok_sdp_text(
        &reoffer(&engine, "re-offer", caller_offer(addr)).await,
    ));
    assert_eq!(first.username, "-");
    assert_eq!(first.session_id, answered.session_id);
    assert_eq!(first.session_version, answered.session_version + 1);
    assert_eq!(second.session_id, answered.session_id);
    assert_eq!(second.session_version, answered.session_version + 2);
    assert_eq!(
        first.address, answered.address,
        "the engine's own address throughout"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replace_origin_is_still_accepted_and_changes_nothing_about_the_engines_origin() {
    let engine = engine_with_dispatcher();
    let (_caller, addr) = phone().await;
    let profile = ProfileFlags {
        replace: vec!["origin".to_string()],
        ..Default::default()
    };
    let answer =
        ok_sdp_text(&answer_local(&engine, "replace-origin", caller_offer(addr), profile).await);
    let origin = origin_of(&answer);
    assert_eq!(origin.username, "-");
    assert_ne!(origin.session_id, OFFERER_ID);
    assert_eq!(origin.address, connection_address(&answer));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offer_local_call_keeps_one_session_across_its_re_offers() {
    let engine = engine_with_dispatcher();
    let offered = ok_sdp_text(
        &engine
            .handle(
                CLIENT,
                Command::OfferLocal {
                    call_id: "offered".into(),
                    from_tag: "tag-a".into(),
                    profile: ProfileFlags::default(),
                },
            )
            .await,
    );
    let offer_origin = origin_of(&offered);
    assert_eq!(offer_origin.username, "-");
    assert_eq!(offer_origin.session_version, 1);
    assert_eq!(offer_origin.address, connection_address(&offered));

    let (_caller, addr) = phone().await;
    let completed = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "offered".into(),
                from_tag: "tag-a".into(),
                to_tag: "tag-b".into(),
                sdp: caller_answer_without_mux(addr),
                profile: ProfileFlags::default(),
                association: None,
            },
        )
        .await;
    assert!(matches!(completed, CmdResult::Ok { .. }), "{completed:?}");

    let reoffered = origin_of(&ok_sdp_text(
        &reoffer(&engine, "offered", caller_answer_without_mux(addr)).await,
    ));
    assert_eq!(reoffered.session_id, offer_origin.session_id);
    assert_eq!(reoffered.session_version, offer_origin.session_version + 1);
    assert_eq!(reoffered.username, "-");

    // A later `answer_local` on the same call continues the same session too.
    let re_answered = origin_of(&ok_sdp_text(
        &answer_local(
            &engine,
            "offered",
            caller_answer_without_mux(addr),
            ProfileFlags::default(),
        )
        .await,
    ));
    assert_eq!(re_answered.session_id, offer_origin.session_id);
    assert_eq!(
        re_answered.session_version,
        offer_origin.session_version + 2
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_conference_seat_is_answered_with_the_rooms_own_origin() {
    let engine = engine_with_dispatcher();
    let (_caller, addr) = phone().await;
    let joined = engine
        .handle(
            CLIENT,
            Command::ConferenceJoin {
                conference_id: "room".into(),
                from_tag: "tag-a".into(),
                sdp: caller_offer(addr),
                role: siphon_rtp_proto::ConferenceRole::Talker,
                profile: ProfileFlags::default(),
                dtmf: siphon_rtp_proto::ConferenceDtmf::Events,
            },
        )
        .await;
    let origin = origin_of(&ok_sdp_text(&joined));
    assert_eq!(origin.username, "-");
    assert_ne!(origin.session_id, OFFERER_ID);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relayed_offer_keeps_the_offerers_origin() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_caller, addr) = phone().await;
    let relayed = ok_sdp_text(
        &engine
            .handle(
                CLIENT,
                Command::Offer {
                    call_id: "relay".into(),
                    from_tag: "tag-a".into(),
                    sdp: caller_offer(addr),
                    profile: ProfileFlags::default(),
                    association: None,
                },
            )
            .await,
    );
    let origin = origin_of(&relayed);
    assert_eq!(
        origin.username, "alice",
        "the far party's origin is the offerer's"
    );
    assert_eq!(origin.session_id, OFFERER_ID);
    assert_eq!(origin.session_version, OFFERER_VERSION);
}

/// A profile whose `ws_tee` dial is refused: nothing listens on port 1 of the loopback.
fn unreachable_tee() -> ProfileFlags {
    ProfileFlags {
        ws_tee: Some("ws://127.0.0.1:1/tee".to_string()),
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_re_answer_the_controller_never_receives_does_not_use_up_a_version() {
    let engine = engine_with_dispatcher();
    let (_caller, addr) = phone().await;
    let first = origin_of(&ok_sdp_text(
        &answer_local(
            &engine,
            "refused",
            caller_offer(addr),
            ProfileFlags::default(),
        )
        .await,
    ));
    // The tee dial fails after the call was re-answered, so the controller gets an error and no SDP.
    let refused = answer_local(&engine, "refused", caller_offer(addr), unreachable_tee()).await;
    assert!(matches!(refused, CmdResult::Error { .. }), "{refused:?}");
    let next = origin_of(&ok_sdp_text(
        &answer_local(
            &engine,
            "refused",
            caller_offer(addr),
            ProfileFlags::default(),
        )
        .await,
    ));
    assert_eq!(next.session_id, first.session_id);
    assert_eq!(
        next.session_version,
        first.session_version + 1,
        "one above the last description actually sent (RFC 3264 §8)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_re_offer_reply_does_not_use_up_a_version() {
    let engine = engine_with_dispatcher();
    let (_caller, addr) = phone().await;
    let first = origin_of(&ok_sdp_text(
        &answer_local(
            &engine,
            "refused-re-offer",
            caller_offer(addr),
            ProfileFlags::default(),
        )
        .await,
    ));
    let refused = engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: "refused-re-offer".into(),
                from_tag: "tag-a".into(),
                // Drops the negotiated PCMU, which a live call refuses.
                sdp: caller_offer(addr)
                    .replace("RTP/AVP 0", "RTP/AVP 8")
                    .replace("rtpmap:0 PCMU", "rtpmap:8 PCMA"),
                profile: ProfileFlags::default(),
            },
        )
        .await;
    assert!(matches!(refused, CmdResult::Error { .. }), "{refused:?}");
    let next = origin_of(&ok_sdp_text(
        &reoffer(&engine, "refused-re-offer", caller_offer(addr)).await,
    ));
    assert_eq!(next.session_version, first.session_version + 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn completing_offer_far_returns_the_latest_description_the_caller_holds() {
    use super::answer_local_video::{answer_far, far_answer, offer_far};
    let engine = engine_with_dispatcher();
    let (_caller, addr) = phone().await;
    let (_far, far_addr) = phone().await;
    let answered = origin_of(&ok_sdp_text(
        &answer_local(
            &engine,
            "far-cache",
            caller_offer(addr),
            ProfileFlags::default(),
        )
        .await,
    ));
    // Restating the offer with a changed direction makes the new description differ in content too.
    let held = caller_offer(addr).replace("a=sendrecv", "a=sendonly");
    let reoffered = ok_sdp_text(&reoffer(&engine, "far-cache", held).await);
    assert_eq!(
        origin_of(&reoffered).session_version,
        answered.session_version + 1
    );

    let far_offer = offer_far(&engine, "far-cache", ProfileFlags::default()).await;
    let to_tag = match &far_offer {
        CmdResult::Ok { .. } => "tag-far",
        other => panic!("offer_far: {other:?}"),
    };
    let completed = answer_far(&engine, "far-cache", to_tag, far_answer(far_addr, "")).await;
    let returned = ok_sdp_text(&completed);
    assert_eq!(
        returned, reoffered,
        "the caller holds the re-offer's answer, so that is the one completion returns"
    );
}
