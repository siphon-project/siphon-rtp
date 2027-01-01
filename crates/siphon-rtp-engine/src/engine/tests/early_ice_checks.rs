#![cfg(test)]

//! RFC 8445 §7.3: an agent must answer a connectivity check as soon as the peer can send one, which
//! is as soon as the peer holds the engine's offer, so a browser's checks arrive *before* its answer
//! reaches the controller. They are authenticated with the engine's own credentials (§7.3.1.1 /
//! RFC 8489 §14.5), which the offer minted, and a check from an address the SDP never carried is a
//! peer-reflexive candidate (§7.3.1.3). Media stays gated: nothing relays before the answer.

use super::full_ice_roles::{browser_agent, browser_ice_answer, run_ice};
use super::*;

const B_UFRAG: &str = "BBBBBB";
const B_PWD: &str = "bpasswordbpasswordbpas";

fn force() -> ProfileFlags {
    ProfileFlags {
        ice: Some("force".into()),
        ..Default::default()
    }
}

/// Offer to an ICE far party and return the SDP the engine presented to it.
async fn offer_ice(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    addr_a: SocketAddr,
) -> sdp::MediaInfo {
    let offer = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: call_id.into(),
                from_tag: "a".into(),
                sdp: sdp_for(addr_a, false),
                profile: force(),
                association: None,
            },
        )
        .await;
    sdp::parse(&ok_sdp_text(&offer)).expect("far offer")
}

async fn answer(engine: &Engine<UdpLoopbackDatapath>, call_id: &str, sdp: String) {
    let result = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: call_id.into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp,
                profile: force(),
                association: None,
            },
        )
        .await;
    assert!(matches!(result, CmdResult::Ok { .. }), "answer: {result:?}");
}

fn far_rtp(engine: &Engine<UdpLoopbackDatapath>, call_id: &str) -> EndpointId {
    engine
        .calls
        .get(call_id)
        .and_then(|call| call.far.as_ref().map(|far| far.rtp.id))
        .expect("call with a far leg")
}

/// A check the way a browser sends it: the engine's ufrag first, the peer's second, signed with the
/// engine's password, nominating.
fn check_to(far: &sdp::MediaInfo, transaction: u8, password: &str) -> Vec<u8> {
    nominating_binding_request(
        &[transaction; 12],
        &format!("{}:{B_UFRAG}", far.ice_ufrag.clone().expect("ufrag")),
        password.as_bytes(),
    )
}

/// The check of a browser that answers a full agent's offer: controlled (RFC 8445 §6.1.1), so it
/// nominates nothing.
fn controlled_check_to(far: &sdp::MediaInfo, transaction: u8, password: &str) -> Vec<u8> {
    siphon_rtp_stun::client::binding_request_ice(
        &[transaction; 12],
        &format!("{}:{B_UFRAG}", far.ice_ufrag.clone().expect("ufrag")),
        password.as_bytes(),
        0x7E00_00FF,
        siphon_rtp_stun::client::IceRole::Controlled(1),
        false,
    )
}

/// A browser's check, in the role it holds against this engine: controlled against the full agent,
/// controlling (nominating) against ICE-lite.
fn role_check_to(
    engine: &Engine<UdpLoopbackDatapath>,
    far: &sdp::MediaInfo,
    transaction: u8,
    password: &str,
) -> Vec<u8> {
    if engine.ice_agents.is_some() {
        controlled_check_to(far, transaction, password)
    } else {
        check_to(far, transaction, password)
    }
}

/// The Binding response the engine sent `socket`, if one arrives in time.
async fn response_to(socket: &UdpSocket) -> Option<siphon_rtp_stun::StunMessage> {
    let mut buffer = [0u8; 2048];
    let (len, _) = timeout(Duration::from_millis(300), socket.recv_from(&mut buffer))
        .await
        .ok()?
        .ok()?;
    siphon_rtp_stun::parse(&buffer[..len]).ok()
}

/// Let the datagram reach the datapath's receive task, then run the tick the daemon's driver would.
async fn settle_then_drive(engine: &Engine<UdpLoopbackDatapath>) {
    tokio::time::sleep(Duration::from_millis(60)).await;
    engine.drive_ice_agents(0).await;
}

async fn no_datagram(socket: &UdpSocket) -> bool {
    let mut buffer = [0u8; 2048];
    timeout(Duration::from_millis(250), socket.recv_from(&mut buffer))
        .await
        .is_err()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_before_the_answer_is_answered_and_its_source_carries_media_after_it() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (phone_a, addr_a) = phone().await;
    let (_phone_b, addr_b) = phone().await;
    // The browser's check comes from a mapping its SDP never carried: a peer-reflexive source.
    let (reflexive, reflexive_addr) = phone().await;
    let far = offer_ice(&engine, "early-lite", addr_a).await;
    let far_pwd = far.ice_pwd.clone().expect("pwd");

    reflexive
        .send_to(&check_to(&far, 1, &far_pwd), far.remote_rtp)
        .await
        .expect("check");
    settle_then_drive(&engine).await;
    let response = response_to(&reflexive)
        .await
        .expect("a check before the answer is answered");
    assert_eq!(response.message_type, siphon_rtp_stun::BINDING_SUCCESS);
    assert_eq!(response.xor_mapped_address(), Some(reflexive_addr));
    let far_endpoint = far_rtp(&engine, "early-lite");
    assert!(
        engine
            .datapath()
            .ice_validated_source(far_endpoint)
            .is_none(),
        "a nominating check before the answer latches nothing"
    );
    assert_eq!(
        engine
            .datapath()
            .stats(far_endpoint)
            .expect("stats")
            .packets_dropped,
        0,
        "an authenticated check is not a drop"
    );

    // Answering the check opens nothing: media before the answer is still not relayed.
    reflexive
        .send_to(&rtp(0x0E0E_0E0E), far.remote_rtp)
        .await
        .expect("early media");
    let mut buffer = [0u8; 2048];
    assert!(no_datagram(&phone_a).await, "no media before the answer");

    answer(&engine, "early-lite", browser_ice_answer(addr_b)).await;
    reflexive
        .send_to(&rtp(0x0E0E_0E0F), far.remote_rtp)
        .await
        .expect("media");
    let (len, _) = timeout(Duration::from_secs(1), phone_a.recv_from(&mut buffer))
        .await
        .expect("the validated peer-reflexive source carries media after the answer")
        .expect("recv");
    assert_eq!(&buffer[..len], rtp(0x0E0E_0E0F).as_slice());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_with_the_wrong_password_before_the_answer_is_not_answered_or_adopted() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (phone_a, addr_a) = phone().await;
    let (_phone_b, addr_b) = phone().await;
    let (stranger, _) = phone().await;
    let far = offer_ice(&engine, "early-forged", addr_a).await;

    stranger
        .send_to(
            &check_to(&far, 2, "not-the-engine-password-0"),
            far.remote_rtp,
        )
        .await
        .expect("forged check");
    assert!(
        no_datagram(&stranger).await,
        "a forged check is not answered"
    );

    answer(&engine, "early-forged", browser_ice_answer(addr_b)).await;
    stranger
        .send_to(&rtp(0x0BAD_0BAD), far.remote_rtp)
        .await
        .expect("media");
    assert!(
        no_datagram(&phone_a).await,
        "a forged check adopted nothing, so its source carries no media"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_agent_answers_an_early_check_and_selects_its_source_after_the_answer() {
    let engine = Engine::new(UdpLoopbackDatapath::new()).with_full_ice();
    let (phone_a, addr_a) = phone().await;
    let (_phone_b, addr_b) = phone().await;
    let (reflexive, reflexive_addr) = phone().await;
    let far = offer_ice(&engine, "early-full", addr_a).await;
    let far_pwd = far.ice_pwd.clone().expect("pwd");
    let far_endpoint = far_rtp(&engine, "early-full");

    reflexive
        .send_to(&controlled_check_to(&far, 3, &far_pwd), far.remote_rtp)
        .await
        .expect("check");
    // The driver task answers on its own tick in the daemon; the test is that tick.
    settle_then_drive(&engine).await;
    let response = response_to(&reflexive)
        .await
        .expect("a check before the answer is answered");
    assert_eq!(response.message_type, siphon_rtp_stun::BINDING_SUCCESS);
    assert_eq!(response.xor_mapped_address(), Some(reflexive_addr));
    assert!(
        engine
            .datapath()
            .ice_validated_source(far_endpoint)
            .is_none(),
        "no source is adopted before the agent has chosen a pair"
    );
    reflexive
        .send_to(&rtp(0x0E0E_0E0E), far.remote_rtp)
        .await
        .expect("early media");
    assert!(no_datagram(&phone_a).await, "no media before the answer");

    // The browser's answer names an address that is not where it checks from.
    answer(&engine, "early-full", browser_ice_answer(addr_b)).await;
    let agents = engine.ice_agents.clone().expect("agents");
    assert!(
        agents
            .remote_addresses(far_endpoint)
            .contains(&reflexive_addr),
        "the early source is in the checklist (RFC 8445 §7.3.1.3)"
    );
    let mut peer = browser_agent(&far, reflexive_addr, (B_UFRAG, B_PWD), false);
    assert!(
        run_ice(&engine, &mut peer, &reflexive, reflexive_addr, far_endpoint).await,
        "the agent selects the early source"
    );
    reflexive
        .send_to(&rtp(0x0E0E_0E0F), far.remote_rtp)
        .await
        .expect("media");
    let mut buffer = [0u8; 2048];
    let (len, _) = timeout(Duration::from_secs(1), phone_a.recv_from(&mut buffer))
        .await
        .expect("media flows from the selected source")
        .expect("recv");
    assert_eq!(&buffer[..len], rtp(0x0E0E_0E0F).as_slice());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_agent_drops_a_forged_early_check_and_adopts_nothing_from_it() {
    let engine = Engine::new(UdpLoopbackDatapath::new()).with_full_ice();
    let (_phone_a, addr_a) = phone().await;
    let (_phone_b, addr_b) = phone().await;
    let (stranger, stranger_addr) = phone().await;
    let far = offer_ice(&engine, "early-full-forged", addr_a).await;
    let far_endpoint = far_rtp(&engine, "early-full-forged");

    stranger
        .send_to(
            &check_to(&far, 4, "not-the-engine-password-0"),
            far.remote_rtp,
        )
        .await
        .expect("forged check");
    settle_then_drive(&engine).await;
    assert!(
        no_datagram(&stranger).await,
        "a forged check is not answered"
    );

    answer(&engine, "early-full-forged", browser_ice_answer(addr_b)).await;
    let agents = engine.ice_agents.clone().expect("agents");
    assert!(
        !agents
            .remote_addresses(far_endpoint)
            .contains(&stranger_addr),
        "an unauthenticated source never reaches the checklist"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deleting_an_unanswered_offer_leaves_no_early_ice_state() {
    for full in [false, true] {
        let engine = if full {
            Engine::new(UdpLoopbackDatapath::new()).with_full_ice()
        } else {
            Engine::new(UdpLoopbackDatapath::new())
        };
        let (_phone_a, addr_a) = phone().await;
        let (reflexive, _) = phone().await;
        let far = offer_ice(&engine, "early-delete", addr_a).await;
        let far_pwd = far.ice_pwd.clone().expect("pwd");
        reflexive
            .send_to(&role_check_to(&engine, &far, 5, &far_pwd), far.remote_rtp)
            .await
            .expect("check");
        settle_then_drive(&engine).await;
        assert!(engine.early_ice.early_len() > 0, "armed before the answer");
        engine
            .handle(
                CLIENT,
                Command::Delete {
                    call_id: "early-delete".into(),
                    from_tag: "a".into(),
                    to_tag: None,
                },
            )
            .await;
        assert!(engine.calls.is_empty(), "the call is gone");
        assert_eq!(
            engine.early_ice.early_len(),
            0,
            "the early responder drained"
        );
        if let Some(agents) = &engine.ice_agents {
            assert!(agents.is_empty());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_without_ice_clears_the_early_responder_and_keeps_the_source_gate() {
    for full in [false, true] {
        let engine = if full {
            Engine::new(UdpLoopbackDatapath::new()).with_full_ice()
        } else {
            Engine::new(UdpLoopbackDatapath::new())
        };
        let (phone_a, addr_a) = phone().await;
        let (phone_b, addr_b) = phone().await;
        let (stranger, _) = phone().await;
        let far = offer_ice(&engine, "early-plain", addr_a).await;
        let far_pwd = far.ice_pwd.clone().expect("pwd");
        phone_b
            .send_to(&role_check_to(&engine, &far, 6, &far_pwd), far.remote_rtp)
            .await
            .expect("check");
        settle_then_drive(&engine).await;
        assert!(
            response_to(&phone_b).await.is_some(),
            "answered early (full {full})"
        );

        // B answers without ICE.
        answer(&engine, "early-plain", sdp_for(addr_b, false)).await;
        assert_eq!(
            engine.early_ice.early_len(),
            0,
            "the early responder is cleared"
        );
        let mut buffer = [0u8; 2048];
        phone_b
            .send_to(&rtp(0x0B0B_0B0B), far.remote_rtp)
            .await
            .expect("media");
        let (len, _) = timeout(Duration::from_secs(1), phone_a.recv_from(&mut buffer))
            .await
            .expect("the signalled source carries media with no check")
            .expect("recv");
        assert_eq!(&buffer[..len], rtp(0x0B0B_0B0B).as_slice());
        // The signalled-source gate still holds against another source.
        stranger
            .send_to(&rtp(0x0BAD_0BAD), far.remote_rtp)
            .await
            .expect("stranger");
        assert!(
            no_datagram(&phone_a).await,
            "a stranger is still refused (full {full})"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_agent_refuses_an_early_check_that_claims_the_controlling_role() {
    let engine = Engine::new(UdpLoopbackDatapath::new()).with_full_ice();
    let (_phone_a, addr_a) = phone().await;
    let (_phone_b, addr_b) = phone().await;
    let (claimant, claimant_addr) = phone().await;
    let far = offer_ice(&engine, "early-conflict", addr_a).await;
    let far_pwd = far.ice_pwd.clone().expect("pwd");
    let far_endpoint = far_rtp(&engine, "early-conflict");

    // The engine offered, so it controls (RFC 8445 §6.1.1): a controlling peer is a role conflict.
    claimant
        .send_to(&check_to(&far, 7, &far_pwd), far.remote_rtp)
        .await
        .expect("check");
    settle_then_drive(&engine).await;
    let response = response_to(&claimant).await.expect("a refusal");
    assert_eq!(response.message_type, 0x0111, "Binding error response");

    answer(&engine, "early-conflict", browser_ice_answer(addr_b)).await;
    let agents = engine.ice_agents.clone().expect("agents");
    assert!(
        !agents
            .remote_addresses(far_endpoint)
            .contains(&claimant_addr),
        "a refused check is not held"
    );
}

/// A check signed for a session whose peer ufrag is `claimed`, from `socket`, with PRIORITY 0x7E0000FF.
async fn check_claiming(
    engine: &Engine<UdpLoopbackDatapath>,
    socket: &UdpSocket,
    far: &sdp::MediaInfo,
    claimed: &str,
    nominating: bool,
    transaction: u8,
) {
    check_with_priority(
        engine,
        socket,
        far,
        claimed,
        nominating,
        transaction,
        0x7E00_00FF,
    )
    .await;
}

async fn check_with_priority(
    engine: &Engine<UdpLoopbackDatapath>,
    socket: &UdpSocket,
    far: &sdp::MediaInfo,
    claimed: &str,
    nominating: bool,
    transaction: u8,
    priority: u32,
) {
    let datagram = siphon_rtp_stun::client::binding_request_ice(
        &[transaction; 12],
        &format!("{}:{claimed}", far.ice_ufrag.clone().expect("ufrag")),
        far.ice_pwd.clone().expect("pwd").as_bytes(),
        priority,
        // The peer's role follows the engine's (RFC 8445 §6.1.1): it controls against ICE-lite.
        if engine.ice_agents.is_some() {
            siphon_rtp_stun::client::IceRole::Controlled(1)
        } else {
            siphon_rtp_stun::client::IceRole::Controlling(1)
        },
        nominating,
    );
    socket
        .send_to(&datagram, far.remote_rtp)
        .await
        .expect("check");
}

fn engines() -> [Engine<UdpLoopbackDatapath>; 2] {
    [
        Engine::new(UdpLoopbackDatapath::new()),
        Engine::new(UdpLoopbackDatapath::new()).with_full_ice(),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_early_check_for_another_session_is_not_carried_into_the_answer() {
    for engine in engines() {
        let (phone_a, addr_a) = phone().await;
        let (_phone_b, addr_b) = phone().await;
        let (stale, stale_addr) = phone().await;
        let far = offer_ice(&engine, "early-stale", addr_a).await;
        let far_endpoint = far_rtp(&engine, "early-stale");
        // Authenticated, nominating, but for a peer ufrag the answer does not carry.
        check_claiming(&engine, &stale, &far, "OLDOLD", true, 8).await;
        settle_then_drive(&engine).await;
        assert!(
            response_to(&stale).await.is_some(),
            "answered like any check"
        );

        answer(&engine, "early-stale", browser_ice_answer(addr_b)).await;
        if let Some(agents) = &engine.ice_agents {
            assert!(
                !agents.remote_addresses(far_endpoint).contains(&stale_addr),
                "another session's source is not in the checklist"
            );
        }
        assert!(
            engine
                .datapath()
                .ice_validated_source(far_endpoint)
                .is_none(),
            "nothing was adopted from it"
        );
        stale
            .send_to(&rtp(0x0BAD_0BAD), far.remote_rtp)
            .await
            .expect("media");
        assert!(no_datagram(&phone_a).await, "its media is not relayed");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_early_nomination_does_not_outlive_an_answer_without_ice() {
    for engine in engines() {
        let (phone_a, addr_a) = phone().await;
        let (phone_b, addr_b) = phone().await;
        // Another address than the answer's, so the signalled-source gate (by IP) tells them apart.
        let early = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("bind early");
        let far = offer_ice(&engine, "early-nominated", addr_a).await;
        check_claiming(&engine, &early, &far, B_UFRAG, true, 9).await;
        settle_then_drive(&engine).await;
        assert!(response_to(&early).await.is_some());

        // B answers plain, from another port than the one that nominated.
        answer(&engine, "early-nominated", sdp_for(addr_b, false)).await;
        early
            .send_to(&rtp(0x0BAD_0BAD), far.remote_rtp)
            .await
            .expect("early port media");
        assert!(
            no_datagram(&phone_a).await,
            "the early port carries nothing"
        );
        phone_b
            .send_to(&rtp(0x0B0B_0B0B), far.remote_rtp)
            .await
            .expect("answered port media");
        let mut buffer = [0u8; 2048];
        let (len, _) = timeout(Duration::from_secs(1), phone_a.recv_from(&mut buffer))
            .await
            .expect("the answered address carries media")
            .expect("recv");
        assert_eq!(&buffer[..len], rtp(0x0B0B_0B0B).as_slice());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replays_of_one_early_check_do_not_push_another_source_out() {
    for engine in engines() {
        let (_phone_a, addr_a) = phone().await;
        let (first, first_addr) = phone().await;
        let (flooder, flooder_addr) = phone().await;
        let far = offer_ice(&engine, "early-flood", addr_a).await;
        let far_endpoint = far_rtp(&engine, "early-flood");
        check_claiming(&engine, &first, &far, B_UFRAG, false, 10).await;
        for round in 0..40u8 {
            check_claiming(&engine, &flooder, &far, B_UFRAG, false, round).await;
        }
        settle_then_drive(&engine).await;
        let held = engine.early_ice.take_early(far_endpoint).expect("armed");
        assert_eq!(held.checks.len(), 2, "one entry per source");
        assert!(held.checks.iter().any(|check| check.source == first_addr));
        assert!(held.checks.iter().any(|check| check.source == flooder_addr));
        assert!(
            held.nominations.transactions.is_empty() && !held.nominations.overflowed,
            "a check that nominates nothing is not kept for the replay memory"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_checks_do_not_keep_an_unanswered_call_out_of_the_setup_reap() {
    for engine in engines() {
        let (_phone_a, addr_a) = phone().await;
        let (peer, _) = phone().await;
        let far = offer_ice(&engine, "early-reap", addr_a).await;
        for round in 0..4u8 {
            check_claiming(&engine, &peer, &far, B_UFRAG, true, round).await;
            settle_then_drive(&engine).await;
            assert!(response_to(&peer).await.is_some(), "answered");
            engine.datapath().advance_clock(2);
        }
        assert_eq!(
            engine.reap_idle(1_000, 0, 5).await,
            vec!["early-reap".to_string()],
            "authenticated checks are not media: the setup timeout still fires"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_consent_check_after_an_early_nomination_keeps_the_nomination() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (phone_a, addr_a) = phone().await;
    let (_phone_b, addr_b) = phone().await;
    let (peer, _) = phone().await;
    let far = offer_ice(&engine, "early-consent", addr_a).await;
    check_claiming(&engine, &peer, &far, B_UFRAG, true, 11).await;
    // The same source and session keeps checking without nominating again, as a controlling
    // agent does on a nominated pair.
    check_claiming(&engine, &peer, &far, B_UFRAG, false, 12).await;
    settle_then_drive(&engine).await;
    assert!(response_to(&peer).await.is_some());

    answer(&engine, "early-consent", browser_ice_answer(addr_b)).await;
    peer.send_to(&rtp(0x0E0E_0E0E), far.remote_rtp)
        .await
        .expect("media");
    let mut buffer = [0u8; 2048];
    timeout(Duration::from_secs(1), phone_a.recv_from(&mut buffer))
        .await
        .expect("the nominated source still carries media")
        .expect("recv");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_adopted_early_nomination_is_not_moved_by_a_later_one_without_its_stream() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (phone_a, addr_a) = phone().await;
    let (_phone_b, addr_b) = phone().await;
    let (high, high_addr) = phone().await;
    let (low, _) = phone().await;
    let far = offer_ice(&engine, "early-priority", addr_a).await;
    let far_endpoint = far_rtp(&engine, "early-priority");
    check_with_priority(&engine, &high, &far, B_UFRAG, true, 13, 2_000).await;
    settle_then_drive(&engine).await;
    assert!(response_to(&high).await.is_some());

    answer(&engine, "early-priority", browser_ice_answer(addr_b)).await;
    assert_eq!(
        engine.datapath().ice_validated_source(far_endpoint),
        Some(high_addr)
    );
    // The path carries the browser's stream.
    high.send_to(&rtp(0x0E0E_0E0E), far.remote_rtp)
        .await
        .expect("media");
    let mut buffer = [0u8; 2048];
    timeout(Duration::from_secs(1), phone_a.recv_from(&mut buffer))
        .await
        .expect("the nominated source carries media")
        .expect("recv");
    // A nomination of another candidate arrives late, with a lower PRIORITY (§8.1.1). On this plain
    // leg it only proposes a move, which the browser's own stream would have to confirm.
    check_with_priority(&engine, &low, &far, B_UFRAG, true, 14, 1_000).await;
    assert!(response_to(&low).await.is_some(), "answered like any check");
    assert_eq!(
        engine.datapath().ice_validated_source(far_endpoint),
        Some(high_addr),
        "the nomination alone does not move the path"
    );
    low.send_to(&rtp(0x0BAD_0BAD), far.remote_rtp)
        .await
        .expect("media");
    assert!(
        no_datagram(&phone_a).await,
        "another stream from the nominated source carries nothing"
    );
    assert_eq!(
        engine.datapath().ice_validated_source(far_endpoint),
        Some(high_addr)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_early_nomination_under_rotated_credentials_is_not_adopted() {
    for engine in engines() {
        let (_phone_a, addr_a) = phone().await;
        let (_phone_b, addr_b) = phone().await;
        let (peer, peer_addr) = phone().await;
        let offer = engine
            .handle(
                CLIENT,
                Command::Offer {
                    call_id: "early-rotate".into(),
                    from_tag: "a".into(),
                    sdp: ice_offer_from(addr_a),
                    profile: Default::default(),
                    association: None,
                },
            )
            .await;
        let far = sdp::parse(&ok_sdp_text(&offer)).expect("far offer");
        let far_endpoint = far_rtp(&engine, "early-rotate");
        check_claiming(&engine, &peer, &far, B_UFRAG, true, 15).await;
        settle_then_drive(&engine).await;
        assert!(
            response_to(&peer).await.is_some(),
            "answered under the first pair"
        );

        // A re-offers with new ICE credentials before B has answered: the engine's rotate.
        let reoffered = ice_offer_from(addr_a).replace(A_UFRAG, "ZZZZZZ");
        let result = engine
            .handle(
                CLIENT,
                Command::Reoffer {
                    call_id: "early-rotate".into(),
                    from_tag: "a".into(),
                    sdp: reoffered,
                    profile: Default::default(),
                },
            )
            .await;
        let far_again = sdp::parse(&ok_sdp_text(&result)).expect("far re-offer");
        assert_ne!(
            far_again.ice_ufrag, far.ice_ufrag,
            "the credentials rotated"
        );

        answer(&engine, "early-rotate", browser_ice_answer(addr_b)).await;
        assert!(
            engine
                .datapath()
                .ice_validated_source(far_endpoint)
                .is_none(),
            "a nomination authenticated under the old password is not adopted"
        );
        if let Some(agents) = &engine.ice_agents {
            assert!(
                !agents.remote_addresses(far_endpoint).contains(&peer_addr),
                "nor is it replayed into the agent"
            );
        }
    }
}

/// What a Redirect leg's follower sees (`Datapath::watch_ice_validated`, the signal the ice-lite leg's
/// egress follows, RFC 8445 §12.1.1): a source nominated before the answer is published only once the
/// answer has installed the session, the single nomination path then orders it by PRIORITY (§8.1.1),
/// and a stranger's check never reaches it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_follower_sees_an_early_nomination_only_at_the_answer_and_a_later_one_only_with_media() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (phone_a, addr_a) = phone().await;
    let (_phone_b, addr_b) = phone().await;
    let (stranger, _) = phone().await;
    let (first, first_addr) = phone().await;
    let (lower, _) = phone().await;
    let (higher, higher_addr) = phone().await;
    let far = offer_ice(&engine, "early-follow", addr_a).await;
    let far_endpoint = far_rtp(&engine, "early-follow");
    let mut follower = engine
        .datapath()
        .watch_ice_validated(far_endpoint)
        .expect("the offer armed ICE on the far leg");

    // A stranger signs with a password it cannot know: unanswered, never published.
    let forged = siphon_rtp_stun::client::binding_request_ice(
        &[20; 12],
        &format!("{}:{B_UFRAG}", far.ice_ufrag.clone().expect("ufrag")),
        b"not-the-engine-password",
        9_000,
        siphon_rtp_stun::client::IceRole::Controlling(1),
        true,
    );
    stranger
        .send_to(&forged, far.remote_rtp)
        .await
        .expect("forged check");
    // The browser's own nominating check, before its answer reaches the controller.
    check_with_priority(&engine, &first, &far, B_UFRAG, true, 21, 2_000).await;
    settle_then_drive(&engine).await;
    assert!(
        response_to(&first).await.is_some(),
        "answered before the answer"
    );
    assert_eq!(
        *follower.borrow_and_update(),
        None,
        "nothing is published to a follower before the answer"
    );
    assert!(no_datagram(&phone_a).await, "and nothing is sent anywhere");

    answer(&engine, "early-follow", browser_ice_answer(addr_b)).await;
    // The answer installs the leg's own session, which ends the offer-time one: a leg's follower
    // subscribes after it, and replays what was nominated.
    let mut follower = engine
        .datapath()
        .watch_ice_validated(far_endpoint)
        .expect("the answer's session runs ICE");
    assert_eq!(
        *follower.borrow_and_update(),
        Some(first_addr),
        "the answer publishes the source whose check claimed it"
    );
    // The browser's media flows on the pair it nominated: the stream a later move must continue.
    let mut media = vec![0x80, 0, 0, 1, 0, 0, 0, 0, 0x0B, 0x0B, 0x0B, 0x0B];
    media.extend_from_slice(&[0u8; 20]);
    first.send_to(&media, far.remote_rtp).await.expect("media");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // A later nomination from a source the answer did not signal falls back to the ICE rule, so
    // one of lower PRIORITY than the selected nomination moves nothing and wakes nobody
    // (docs/security-and-nat.md §4 layer 4, "a later nomination").
    check_with_priority(&engine, &lower, &far, B_UFRAG, true, 22, 1_500).await;
    assert!(
        response_to(&lower).await.is_some(),
        "answered like any check"
    );
    assert_eq!(*follower.borrow_and_update(), Some(first_addr));
    // One from another candidate moves the follower once the browser's media comes from it.
    check_with_priority(&engine, &higher, &far, B_UFRAG, true, 23, 1_000).await;
    assert!(response_to(&higher).await.is_some());
    assert_eq!(
        *follower.borrow_and_update(),
        Some(first_addr),
        "a nomination alone moves nothing"
    );
    media[3] = 2;
    higher.send_to(&media, far.remote_rtp).await.expect("media");
    tokio::time::timeout(std::time::Duration::from_secs(2), follower.changed())
        .await
        .expect("the move is published")
        .expect("publisher alive");
    assert_eq!(*follower.borrow_and_update(), Some(higher_addr));
}

/// A check from `socket` to the far leg as a browser callee sends it before its answer, numbered
/// `number` within `kind` (its transaction ID), so a test can send hundreds of distinct ones.
fn early_check_numbered(
    engine: &Engine<UdpLoopbackDatapath>,
    far: &sdp::MediaInfo,
    nominating: bool,
    (kind, number): (u8, u16),
    priority: u32,
) -> Vec<u8> {
    let mut transaction = [kind; 12];
    transaction[10..].copy_from_slice(&number.to_be_bytes());
    siphon_rtp_stun::client::binding_request_ice(
        &transaction,
        &format!("{}:{B_UFRAG}", far.ice_ufrag.clone().expect("ufrag")),
        far.ice_pwd.clone().expect("pwd").as_bytes(),
        priority,
        if engine.ice_agents.is_some() {
            siphon_rtp_stun::client::IceRole::Controlled(1)
        } else {
            siphon_rtp_stun::client::IceRole::Controlling(1)
        },
        nominating,
    )
}

/// Send `count` distinct early checks of `kind` from `socket` to the far leg, running the engine's
/// tick every 64 (well inside its event queue) and after the last, so each is answered and held.
async fn early_checks(
    engine: &Engine<UdpLoopbackDatapath>,
    socket: &UdpSocket,
    far: &sdp::MediaInfo,
    nominating: bool,
    kind: u8,
    count: u16,
) {
    for number in 0..count {
        let check = early_check_numbered(engine, far, nominating, (kind, number), 1_000);
        socket.send_to(&check, far.remote_rtp).await.expect("check");
        if number % 64 == 63 {
            settle_then_drive(engine).await;
        }
    }
    settle_then_drive(engine).await;
}

/// A browser callee checks, and nominates, before its answer reaches the engine. Those checks the
/// engine answered itself are handed to the datapath's replay memory, so a replay of one is refused,
/// but the session stays open to its peer: a later nomination of another pair, before any media,
/// is followed on the ICE rule. `non_nominating` checks come first; they are never kept.
async fn early_nomination_then_answer(
    call_id: &str,
    non_nominating: u16,
    nominations: u16,
) -> (
    Engine<UdpLoopbackDatapath>,
    sdp::MediaInfo,
    EndpointId,
    UdpSocket,
    SocketAddr,
) {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_phone_a, addr_a) = phone().await;
    let (_phone_b, addr_b) = phone().await;
    let (first, first_addr) = phone().await;
    let far = offer_ice(&engine, call_id, addr_a).await;
    let far_endpoint = far_rtp(&engine, call_id);
    early_checks(&engine, &first, &far, false, 0x80, non_nominating).await;
    early_checks(&engine, &first, &far, true, 0x20, nominations).await;
    assert!(
        response_to(&first).await.is_some(),
        "the checks are answered"
    );
    answer(&engine, call_id, browser_ice_answer(addr_b)).await;
    assert_eq!(
        engine.datapath().ice_validated_source(far_endpoint),
        Some(first_addr),
        "the early nomination is adopted at the answer"
    );
    (engine, far, far_endpoint, first, first_addr)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_browser_that_nominated_before_its_answer_is_followed_to_a_later_pair() {
    let (engine, far, far_endpoint, _first, _) =
        early_nomination_then_answer("early-then-move", 20, 1).await;
    let (second, second_addr) = phone().await;
    check_with_priority(&engine, &second, &far, B_UFRAG, true, 0x40, 2_000).await;
    assert!(response_to(&second).await.is_some());
    assert_eq!(
        engine.datapath().ice_validated_source(far_endpoint),
        Some(second_addr),
        "a later nomination before any media is followed"
    );
    let totals = engine.datapath().ice_move_totals();
    assert_eq!((totals.refusals, totals.sessions_fail_closed), (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replay_of_a_check_answered_before_the_answer_moves_nothing() {
    let (engine, far, far_endpoint, _first, first_addr) =
        early_nomination_then_answer("early-replayed", 0, 1).await;
    // A stranger replays the browser's early nomination byte for byte, at its own priority.
    let (stranger, stranger_addr) = phone().await;
    let replay = early_check_numbered(&engine, &far, true, (0x20, 0), 1_000);
    stranger
        .send_to(&replay, far.remote_rtp)
        .await
        .expect("replay");
    let _ = response_to(&stranger).await;
    assert_eq!(
        engine.datapath().ice_validated_source(far_endpoint),
        Some(first_addr),
        "the replay moves nothing"
    );
    // Control: a fresh nomination from the same address, at the same priority, is followed.
    check_with_priority(&engine, &stranger, &far, B_UFRAG, true, 0x41, 1_000).await;
    assert!(response_to(&stranger).await.is_some());
    assert_eq!(
        engine.datapath().ice_validated_source(far_endpoint),
        Some(stranger_addr)
    );
    assert_eq!(engine.datapath().ice_move_totals().sessions_fail_closed, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn more_early_nominations_than_are_kept_start_the_session_fail_closed() {
    // 257 nominations before the answer: one could not be handed to the replay memory, so a replay
    // of it would look fresh, and the session refuses later nominations on the ICE rule. 256 (the
    // control) still leave it open.
    let (engine, far, far_endpoint, _first, first_addr) =
        early_nomination_then_answer("early-overflow", 0, 257).await;
    assert_eq!(engine.datapath().ice_move_totals().sessions_fail_closed, 1);
    let (second, _) = phone().await;
    check_with_priority(&engine, &second, &far, B_UFRAG, true, 0x40, 2_000).await;
    let _ = response_to(&second).await;
    assert_eq!(
        engine.datapath().ice_validated_source(far_endpoint),
        Some(first_addr)
    );
    assert_eq!(
        engine.datapath().ice_move_counters(far_endpoint).refusals,
        1
    );

    let (engine, far, far_endpoint, _first, _) =
        early_nomination_then_answer("early-at-cap", 0, 256).await;
    let (second, second_addr) = phone().await;
    check_with_priority(&engine, &second, &far, B_UFRAG, true, 0x40, 2_000).await;
    assert!(response_to(&second).await.is_some());
    assert_eq!(
        engine.datapath().ice_validated_source(far_endpoint),
        Some(second_addr)
    );
    assert_eq!(engine.datapath().ice_move_totals().sessions_fail_closed, 0);
}

/// Both legs offered with ICE on one credential set (a browser calling a browser): `early` distinct
/// nominating checks from the callee before its answer, then the caller's first nomination on the
/// near leg. Returns whether that nomination selected the near leg, and the sessions gone
/// fail-closed.
async fn callers_first_nomination_after_early_checks(call_id: &str, early: u16) -> (bool, u64) {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (caller, caller_addr) = phone().await;
    let (callee, callee_addr) = phone().await;
    let offer = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: call_id.into(),
                from_tag: "a".into(),
                sdp: ice_offer_from(caller_addr),
                profile: force(),
                association: None,
            },
        )
        .await;
    let far = sdp::parse(&ok_sdp_text(&offer)).expect("far offer");
    early_checks(&engine, &callee, &far, true, 0x20, early).await;
    assert!(
        response_to(&callee).await.is_some(),
        "the checks are answered"
    );
    let answered = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: call_id.into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: browser_ice_answer(callee_addr),
                profile: force(),
                association: None,
            },
        )
        .await;
    let near = sdp::parse(&ok_sdp_text(&answered)).expect("near answer");
    let near_endpoint = engine
        .calls
        .get(call_id)
        .map(|call| call.near.rtp.id)
        .expect("call");
    // The caller's first nomination of its only pair, signed with the engine's password: both legs
    // carry the same engine credentials.
    let check = nominating_binding_request(
        &[0x55; 12],
        &format!(
            "{}:{A_UFRAG}",
            near.ice_ufrag.clone().expect("engine ufrag")
        ),
        near.ice_pwd.clone().expect("engine pwd").as_bytes(),
    );
    caller
        .send_to(&check, near.remote_rtp)
        .await
        .expect("caller check");
    assert!(
        response_to(&caller).await.is_some(),
        "the caller's check is answered"
    );
    (
        engine.datapath().ice_validated_source(near_endpoint) == Some(caller_addr),
        engine.datapath().ice_move_totals().sessions_fail_closed,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_callee_that_nominated_many_times_before_answering_leaves_the_caller_its_path() {
    // A callee that gathers for seconds before it answers keeps nominating in its fast ping phase;
    // those checks are handed to the session's replay memory, and the caller's first nomination on
    // the other leg still selects it.
    for (call_id, early) in [
        ("b2b-3", 3),
        ("b2b-17", 17),
        ("b2b-200", 200),
        ("b2b-256", 256),
    ] {
        assert_eq!(
            callers_first_nomination_after_early_checks(call_id, early).await,
            (true, 0),
            "{early} early nominations"
        );
    }
    // Past the cap the shared session starts fail-closed (docs/security-and-nat.md §4 layer 4):
    // no check on the wire selects the caller's leg, which then has no path until an ICE restart.
    assert_eq!(
        callers_first_nomination_after_early_checks("b2b-257", 257).await,
        (false, 1)
    );
}
