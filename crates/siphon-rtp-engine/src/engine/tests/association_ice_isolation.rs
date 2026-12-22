#![cfg(test)]

//! Each party of a phone call on an association sees only its own leg's ICE credentials.
//!
//! The ICE password of the app's association is the MESSAGE-INTEGRITY key of every connectivity
//! check toward the engine on that transport (RFC 8445 §7.2.2, RFC 5389 §15.4). The far party of a
//! call the app places is a different party, so it is never presented the association's credentials,
//! under any `ice` directive of the offer's profile (docs/security-and-nat.md §4 layer 4).

use super::association::{connect, credentials_of, media_both_ways, plain_engine, PHONE};
use super::association_far::desk_offer;
use super::data_only::{check_for, near_endpoint, PEER_UFRAG};
use super::*;
use siphon_rtp_datapath::Datapath;

fn profile_with_ice(directive: Option<&str>) -> ProfileFlags {
    ProfileFlags {
        transport_protocol: Some("RTP/AVP".into()),
        ice: directive.map(str::to_string),
        ..Default::default()
    }
}

/// Every ICE line of an SDP, to name what a party was shown.
fn ice_lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| {
            line.starts_with("a=ice-") || line.starts_with("a=candidate:") || *line == "a=ice-lite"
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_far_party_of_the_apps_call_is_never_shown_the_associations_credentials() {
    for directive in [None, Some("force")] {
        let session = connect(plain_engine(), true).await;
        let (desk, desk_address) = phone().await;
        let offered = session
            .phone_offer_profiled(
                PHONE,
                session.offer("sendrecv"),
                profile_with_ice(directive),
            )
            .await;
        let far_offer = ok_sdp_text(&offered);
        let ufrag = session.answer.info.ice_ufrag.clone().expect("ufrag");
        let pwd = session.answer.info.ice_pwd.clone().expect("pwd");
        assert!(
            !far_offer.contains(&ufrag) && !far_offer.contains(&pwd),
            "{directive:?}: the association's credentials reached the far party: {far_offer}"
        );
        // Nothing is advertised that nothing would answer: no ICE toward the far party at all.
        assert!(
            ice_lines(&far_offer).is_empty(),
            "{directive:?}: {far_offer}"
        );
        let engine_far = sdp::parse(&far_offer).expect("far offer").remote_rtp;

        let answered = ok_sdp_text(&session.desk_answer(PHONE, desk_address).await);
        // The app's half is its own session still: the association's credentials, in both sections.
        assert_eq!(
            credentials_of(&answered, "m=audio"),
            (ufrag.clone(), pwd.clone()),
            "{directive:?}"
        );
        assert_eq!(
            credentials_of(&answered, "m=application"),
            credentials_of(&answered, "m=audio")
        );
        media_both_ways(&session, &desk, engine_far, 0xA11C).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_signed_with_the_associations_credentials_is_not_answered_on_the_far_leg() {
    let session = connect(plain_engine(), true).await;
    let (desk, desk_address) = phone().await;
    let far_offer = ok_sdp_text(
        &session
            .phone_offer_profiled(PHONE, session.offer("sendrecv"), profile_with_ice(None))
            .await,
    );
    let engine_far = sdp::parse(&far_offer).expect("far offer").remote_rtp;
    let validated_before = session
        .engine
        .datapath
        .ice_validated_source(near_endpoint(&session.engine));

    // Before the far party answers, the window in which the far endpoints answered early checks:
    // even a far party holding the credentials gets no answer from its own leg, and the app's
    // validated source stays where the app's own check put it.
    let check = check_for(&session.answer.info, PEER_UFRAG, 100, 7);
    desk.send_to(&check, engine_far).await.expect("check");
    // The engine's early-check tick is what answers before the answer (`drive_early_ice`).
    tokio::time::sleep(Duration::from_millis(100)).await;
    session.engine.drive_early_ice(0).await;
    let mut buffer = [0u8; 2048];
    let answered = timeout(Duration::from_millis(400), desk.recv_from(&mut buffer)).await;
    assert!(answered.is_err(), "the far leg answered an early check");
    session.desk_answer(PHONE, desk_address).await;
    desk.send_to(&check, engine_far).await.expect("check");
    let answered = timeout(Duration::from_millis(400), desk.recv_from(&mut buffer)).await;
    assert!(
        answered.is_err(),
        "the far leg answered a check after the answer"
    );
    assert_eq!(
        session
            .engine
            .datapath
            .ice_validated_source(near_endpoint(&session.engine)),
        validated_before,
        "the association's validated source moved"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_far_answer_that_carries_ice_is_not_run_and_the_audio_flows_both_ways() {
    let session = connect(plain_engine(), true).await;
    let (desk, desk_address) = phone().await;
    let far_offer = ok_sdp_text(
        &session
            .phone_offer_profiled(PHONE, session.offer("sendrecv"), profile_with_ice(None))
            .await,
    );
    let engine_far = sdp::parse(&far_offer).expect("far offer").remote_rtp;
    let desk_answer = format!(
        "{}a=ice-ufrag:dEsk\r\na=ice-pwd:deskpassworddeskpassword1\r\n\
         a=candidate:1 1 udp 2113937151 {} {} typ host generation 0\r\n",
        sdp_for(desk_address, true),
        desk_address.ip(),
        desk_address.port()
    );
    let answered = ok_sdp_text(&session.desk_answer_with(PHONE, desk_answer).await);
    let (ufrag, pwd) = credentials_of(&answered, "m=audio");
    assert_eq!(
        Some(ufrag.as_str()),
        session.answer.info.ice_ufrag.as_deref()
    );
    assert_eq!(Some(pwd.as_str()), session.answer.info.ice_pwd.as_deref());
    // Nothing is armed toward the desk: a check from it is not answered.
    let check = check_for(&session.answer.info, "dEsk", 100, 9);
    desk.send_to(&check, engine_far).await.expect("check");
    let mut buffer = [0u8; 2048];
    let reply = timeout(Duration::from_millis(400), desk.recv_from(&mut buffer)).await;
    assert!(reply.is_err(), "the far leg answered a check");
    media_both_ways(&session, &desk, engine_far, 0xA11C).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_rung_by_a_desk_is_never_shown_the_desks_credentials_and_the_desk_never_the_apps() {
    let session = connect(plain_engine(), true).await;
    let (_desk, desk_address) = phone().await;
    // The desk offers ICE of its own, and the controller leaves the directive at its default.
    let desk_sdp = format!(
        "{}a=ice-ufrag:dEsk\r\na=ice-pwd:deskpassworddeskpassword1\r\n",
        desk_offer(desk_address)
    );
    let offer = ok_sdp_text(&session.ring(PHONE, desk_sdp).await);
    let answer = session.answer_text(&offer, "sendrecv");
    let for_desk = ok_sdp_text(&session.app_answers(PHONE, answer).await);
    let ufrag = session.answer.info.ice_ufrag.clone().expect("ufrag");
    let pwd = session.answer.info.ice_pwd.clone().expect("pwd");
    // The app is offered its own session's credentials, in both sections, and nothing of the desk's.
    assert_eq!(
        credentials_of(&offer, "m=audio"),
        (ufrag.clone(), pwd.clone())
    );
    assert!(
        !offer.contains("dEsk") && !offer.contains("deskpassword"),
        "{offer}"
    );
    // The desk is never shown the association's.
    assert!(
        !for_desk.contains(&ufrag) && !for_desk.contains(&pwd),
        "the association's credentials reached the desk: {for_desk}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hold_and_an_ice_restart_of_the_app_never_present_credentials_to_the_far_party() {
    use super::association::session_offer;
    use super::data_only::{RESTARTED_PWD, RESTARTED_UFRAG};
    for directive in [None, Some("force")] {
        let session = connect(plain_engine(), true).await;
        let (desk, desk_address) = phone().await;
        let profile = || profile_with_ice(directive);
        let first = ok_sdp_text(
            &session
                .phone_offer_profiled(PHONE, session.offer("sendrecv"), profile())
                .await,
        );
        let engine_far = sdp::parse(&first).expect("far offer").remote_rtp;
        session.desk_answer(PHONE, desk_address).await;

        // The app holds: the re-offer toward the far party carries no ICE of the association's.
        let held = ok_sdp_text(
            &session
                .phone_offer_profiled(PHONE, session.offer("sendonly"), profile())
                .await,
        );
        assert!(ice_lines(&held).is_empty(), "{directive:?}: {held}");
        session.desk_answer(PHONE, desk_address).await;

        // The app restarts ICE (RFC 8445 §9): fresh credentials for its transport, none for the
        // far one.
        let restarted = session_offer(
            session.address,
            &session.fingerprint,
            Some((RESTARTED_UFRAG, RESTARTED_PWD)),
            "sendrecv",
        );
        let far_reoffer = ok_sdp_text(
            &session
                .phone_offer_profiled(PHONE, restarted, profile())
                .await,
        );
        assert!(
            ice_lines(&far_reoffer).is_empty(),
            "{directive:?}: {far_reoffer}"
        );
        assert!(
            !far_reoffer.contains(RESTARTED_UFRAG) && !far_reoffer.contains(RESTARTED_PWD),
            "{far_reoffer}"
        );
        let answered = ok_sdp_text(&session.desk_answer(PHONE, desk_address).await);
        let (_, fresh_pwd) = credentials_of(&answered, "m=audio");
        assert!(!far_reoffer.contains(&fresh_pwd), "{far_reoffer}");
        media_both_ways(&session, &desk, engine_far, 0xA11C).await;
    }
}
