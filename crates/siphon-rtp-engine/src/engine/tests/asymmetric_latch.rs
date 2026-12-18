//! The `asymmetric` profile flag (rtpengine NG: do not learn the peer's address from received media,
//! send to the SDP address): the leg installs no learning latch, so a stray from any port can never
//! take the reply direction, a re-offer moves the destination at once, and the setting survives a
//! re-offer that omits the flag (docs/security-and-nat.md §4 layer 3, "asymmetric"; RFC 4961 is the
//! symmetric RTP behaviour this turns off).

use super::*;
use siphon_rtp_datapath::{LatchPolicy, SourceFilter};

fn asymmetric() -> ProfileFlags {
    ProfileFlags {
        flags: vec!["asymmetric".into()],
        ..Default::default()
    }
}

/// A peer that sends from a port other than the one it signalled. A learning leg follows it; an
/// asymmetric one keeps replying to the signalled address.
async fn reply_destination_after_media_from_another_port(profile: ProfileFlags) -> bool {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let (phone_b_sender, _) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let offered = offer_from_a(
        &engine,
        "other-port",
        sdp_for(addr_a, false),
        profile.clone(),
    )
    .await;
    let answered = answer_from_b(&engine, "other-port", sdp_for(addr_b, false), profile).await;

    // B sends from a port it did not signal; A hears it either way (same address, same gate).
    phone_b_sender
        .send_to(&rtp(0x0B0B_0B0B), offered.remote_rtp)
        .await
        .expect("send from B's other port");
    let (data, _) = recv(&phone_a).await;
    assert_eq!(data, rtp(0x0B0B_0B0B));
    phone_a
        .send_to(&rtp(0x0A0A_0A0A), answered.remote_rtp)
        .await
        .expect("send from A");
    // Learned: the reply follows the sender's port, so the signalled socket hears nothing.
    let reached_signalled = timeout(Duration::from_millis(300), async {
        let mut scratch = [0u8; 2048];
        phone_b.recv_from(&mut scratch).await
    })
    .await
    .is_ok();
    reached_signalled
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_learning_leg_follows_the_port_media_came_from() {
    assert!(
        !reply_destination_after_media_from_another_port(ProfileFlags::default()).await,
        "the default leg replies to where media came from"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_asymmetric_leg_replies_to_the_signalled_address_only() {
    assert!(
        reply_destination_after_media_from_another_port(asymmetric()).await,
        "the asymmetric leg replies to the SDP address, not to the source it heard"
    );
}

/// The #654 sequence on an asymmetric leg: answer to p1, re-offer to p2 before any packet, p1 sends
/// strays, p2 sends with a new SSRC. Nothing learns, so nothing can be locked out or redirected:
/// p2's stream is relayed and A's reply goes to p2, whatever the strays did.
async fn early_move_with_strays(
    call_id: &str,
    first: ProfileFlags,
    reoffer: ProfileFlags,
    strays_after_new_stream: bool,
) {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_b_before, addr_b_before) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let offered = offer_from_a(&engine, call_id, sdp_for(addr_a, false), first.clone()).await;
    let answered = answer_from_b(
        &engine,
        call_id,
        sdp_for(addr_b_before, false),
        first.clone(),
    )
    .await;
    let moved = reoffer_from(&engine, call_id, "b", sdp_for(addr_b, false), reoffer).await;
    assert!(matches!(moved, CmdResult::Ok { .. }), "{moved:?}");
    let answer = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: call_id.into(),
                from_tag: "b".into(),
                to_tag: "a".into(),
                sdp: sdp_for(addr_a, false),
                profile: first,
                association: None,
            },
        )
        .await;
    assert!(matches!(answer, CmdResult::Ok { .. }), "{answer:?}");

    for _ in 0..5 {
        phone_b_before
            .send_to(&rtp(0x0B0B_0B0B), offered.remote_rtp)
            .await
            .expect("straggler from B's old port");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Stragglers from the signalled IP are relayed on any backend (the gate is IP-only and an
    // asymmetric leg has no latch to hang a bar on); they only must never steer the reply.
    // The new port starts its new stream: A hears it, and A's reply goes to the new port.
    phone_b
        .send_to(&rtp(0x0C0C_0C0C), offered.remote_rtp)
        .await
        .expect("send from B's new port");
    let mut heard_new = false;
    for _ in 0..8 {
        let (data, _) = recv(&phone_a).await;
        if data == rtp(0x0C0C_0C0C) {
            heard_new = true;
            break;
        }
    }
    assert!(heard_new, "A hears the new port's stream (not locked out)");
    if strays_after_new_stream {
        for _ in 0..3 {
            phone_b_before
                .send_to(&rtp(0x0B0B_0B0B), offered.remote_rtp)
                .await
                .expect("late straggler");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    phone_a
        .send_to(&rtp(0x0A0A_0A0A), answered.remote_rtp)
        .await
        .expect("send from A");
    let (data, _) = recv(&phone_b).await;
    assert_eq!(data, rtp(0x0A0A_0A0A), "A's reply reaches the new port");
    assert_silent(&phone_b_before, "nothing is ever sent to the old port").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_before_the_first_packet_on_an_asymmetric_leg_is_not_taken_by_strays() {
    early_move_with_strays("asym-early", asymmetric(), asymmetric(), false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strays_after_the_new_stream_started_do_not_move_an_asymmetric_destination() {
    early_move_with_strays("asym-late", asymmetric(), asymmetric(), true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reoffer_that_omits_the_flag_keeps_the_leg_asymmetric() {
    early_move_with_strays("asym-omitted", asymmetric(), ProfileFlags::default(), true).await;
}

/// After a re-offer without the flag, media from another port must still not steer the reply.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reoffer_without_the_flag_does_not_bring_learning_back() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let (phone_b_sender, _) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let offered = offer_from_a(&engine, "sticky", sdp_for(addr_a, false), asymmetric()).await;
    let answered = answer_from_b(&engine, "sticky", sdp_for(addr_b, false), asymmetric()).await;
    // A re-offer from A that repeats its address and omits the flag.
    let moved = reoffer_from(
        &engine,
        "sticky",
        "a",
        sdp_for(addr_a, false),
        ProfileFlags::default(),
    )
    .await;
    assert!(matches!(moved, CmdResult::Ok { .. }), "{moved:?}");
    // B's re-answer, also without the flag, re-wires the media path.
    let reanswered = answer_from_b(
        &engine,
        "sticky",
        sdp_for(addr_b, false),
        ProfileFlags::default(),
    )
    .await;
    assert_eq!(reanswered.remote_rtp, answered.remote_rtp);
    phone_b_sender
        .send_to(&rtp(0x0B0B_0B0B), offered.remote_rtp)
        .await
        .expect("send from B's other port");
    let (data, _) = recv(&phone_a).await;
    assert_eq!(data, rtp(0x0B0B_0B0B));
    phone_a
        .send_to(&rtp(0x0A0A_0A0A), answered.remote_rtp)
        .await
        .expect("send from A");
    let (data, _) = recv(&phone_b).await;
    assert_eq!(
        data,
        rtp(0x0A0A_0A0A),
        "still replying to the signalled port"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn symmetric_and_asymmetric_on_one_profile_are_refused() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let result = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: "conflict".into(),
                from_tag: "a".into(),
                sdp: sdp_for(addr_a, false),
                profile: ProfileFlags {
                    flags: vec!["symmetric".into(), "asymmetric".into()],
                    ..Default::default()
                },
                association: None,
            },
        )
        .await;
    match result {
        CmdResult::Error { reason } => {
            assert!(
                reason.contains("asymmetric-conflicts-with-symmetric"),
                "{reason}"
            );
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The flag is per leg: a `symmetric` answer to an asymmetric offer is the other party's own
/// posture, not a contradiction, while a `symmetric` re-offer of the asymmetric party is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_symmetric_answer_to_an_asymmetric_offer_is_allowed_and_the_offerers_symmetric_reoffer_is_not(
) {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (_phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    offer_from_a(
        &engine,
        "late-conflict",
        sdp_for(addr_a, false),
        asymmetric(),
    )
    .await;
    let symmetric = ProfileFlags {
        flags: vec!["symmetric".into()],
        ..Default::default()
    };
    answer_from_b(
        &engine,
        "late-conflict",
        sdp_for(addr_b, false),
        symmetric.clone(),
    )
    .await;
    assert_eq!(latch_off_of(&engine, "late-conflict"), (true, false));
    let refused = engine
        .handle(
            CLIENT,
            reoffer_command("late-conflict", "a", addr_a, symmetric),
        )
        .await;
    let CmdResult::Error { reason } = refused else {
        panic!("expected a refusal, got {refused:?}");
    };
    assert!(
        reason.contains("asymmetric-conflicts-with-symmetric"),
        "{reason}"
    );
}

/// The rule an `asymmetric` leg installs on the plain relay: the exact signalled-source gate and no
/// learning, whatever else the profile says. An ICE leg is the one exception, and it is already Off.
#[test]
fn the_ingress_rule_of_an_asymmetric_leg_never_learns() {
    use crate::engine::answer::ingress_rule;
    use siphon_rtp_datapath::{EndpointId, LatchPolicy, SourceFilter};
    let signalled: SocketAddr = "192.0.2.10:4000".parse().expect("addr");
    let destination: SocketAddr = "198.51.100.7:6000".parse().expect("addr");
    let rule = ingress_rule(
        EndpointId(1),
        Some(destination),
        Some(signalled),
        &ProfileFlags::default(),
        true,
        false,
    );
    assert_eq!(rule.latch, LatchPolicy::Off);
    assert_eq!(rule.accepted_source, SourceFilter::Exact(signalled.ip()));
    assert_eq!(rule.out_dst, Some(destination));

    // `subnet-source` still widens the gate, never the latch.
    let subnet = ProfileFlags {
        flags: vec!["asymmetric".into(), "subnet-source".into()],
        ..Default::default()
    };
    let rule = ingress_rule(
        EndpointId(1),
        Some(destination),
        Some(signalled),
        &subnet,
        true,
        false,
    );
    assert_eq!(rule.latch, LatchPolicy::Off);
    assert_eq!(
        rule.accepted_source,
        SourceFilter::Subnet(signalled.ip(), 24)
    );

    // No signalled source yet: nothing is admitted, nothing is guessed or learned.
    let rule = ingress_rule(
        EndpointId(1),
        Some(destination),
        None,
        &ProfileFlags::default(),
        true,
        false,
    );
    assert_eq!(rule.latch, LatchPolicy::Off);
    assert!(!rule
        .accepted_source
        .accepts("192.0.2.99".parse().expect("ip")));

    // The learning default is unchanged.
    let rule = ingress_rule(
        EndpointId(1),
        Some(destination),
        Some(signalled),
        &ProfileFlags::default(),
        false,
        false,
    );
    assert_eq!(rule.latch, LatchPolicy::SignalledOnly);

    // An ICE leg is Off with or without the flag: ICE decides the transport.
    let with_flag = ingress_rule(
        EndpointId(1),
        None,
        Some(signalled),
        &ProfileFlags::default(),
        true,
        true,
    );
    let without = ingress_rule(
        EndpointId(1),
        None,
        Some(signalled),
        &ProfileFlags::default(),
        false,
        true,
    );
    assert_eq!(with_flag, without);
    assert_eq!(with_flag.latch, LatchPolicy::Off);
}

/// Where does A's reply go after B's media arrived from a port B did not signal, on a call that
/// transcodes (the decoding media actor carries the leg, not the datapath's forward rule)?
async fn actor_reply_reaches_the_signalled_port(profile: ProfileFlags) -> bool {
    use crate::srtp_bridge::run_redirect_dispatcher;
    let engine = Engine::new(UdpLoopbackDatapath::new());
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let (phone_a, addr_a) = phone().await;
    let (phone_b, addr_b) = phone().await;
    let (phone_b_other, _) = phone().await;
    let mut offer_profile = profile.clone();
    offer_profile.flags.push("codec-transcode-PCMA".into());
    let offer = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: "asym-actor".into(),
                from_tag: "tag-a".into(),
                sdp: sdp_single_codec(addr_a, 0, "PCMU"),
                profile: offer_profile,
                association: None,
            },
        )
        .await;
    let far_addr = sdp::parse(&ok_sdp_text(&offer))
        .expect("offer reply")
        .remote_rtp;
    let answer = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "asym-actor".into(),
                from_tag: "tag-a".into(),
                to_tag: "tag-b".into(),
                sdp: sdp_single_codec(addr_b, 8, "PCMA"),
                profile,
                association: None,
            },
        )
        .await;
    let near_addr = sdp::parse(&ok_sdp_text(&answer))
        .expect("answer reply")
        .remote_rtp;
    // B's media arrives from a port other than the one it signalled; A hears it either way.
    phone_b_other
        .send_to(&g711_rtp(8, 200, 0x0B0B_0B0B, 0x55), far_addr)
        .await
        .expect("b other-port send");
    let (heard, _) = recv(&phone_a).await;
    assert!(!heard.is_empty());
    // A answers: where does it go?
    phone_a
        .send_to(&g711_rtp(0, 100, 0x0A0A_0A0A, 0xFF), near_addr)
        .await
        .expect("a send");
    let mut scratch = [0u8; 2048];
    timeout(Duration::from_millis(500), phone_b.recv_from(&mut scratch))
        .await
        .is_ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_decoding_actor_learns_where_media_came_from_by_default() {
    assert!(!actor_reply_reaches_the_signalled_port(ProfileFlags::default()).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_asymmetric_decoding_actor_replies_to_the_signalled_port_only() {
    assert!(actor_reply_reaches_the_signalled_port(asymmetric()).await);
}

/// The SDES bridge: B is secure and sends SRTP from a port it did not signal. A hears it decrypted;
/// A's reply is protected for B and goes to the signalled port, not to where B's SRTP came from.
async fn bridge_reply_reaches_the_signalled_port(flags: ProfileFlags) -> bool {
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
    let (phone_a, addr_a) = phone().await;
    let (phone_b, addr_b) = phone().await;
    let (phone_b_other, _) = phone().await;
    let mut offer_profile = flags.clone();
    offer_profile.transport_protocol = Some("RTP/SAVP".into());
    let offer = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: "asym-bridge".into(),
                from_tag: "tag-a".into(),
                sdp: sdp_for(addr_a, true),
                profile: offer_profile,
                association: None,
            },
        )
        .await;
    let offer_reply = sdp::parse(&ok_sdp_text(&offer)).expect("offer reply");
    let engine_far = offer_reply.remote_rtp;
    let b_key = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("gen");
    let answer = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "asym-bridge".into(),
                from_tag: "tag-a".into(),
                to_tag: "tag-b".into(),
                sdp: savp_answer_sdp(addr_b, &b_key),
                profile: flags,
                association: None,
            },
        )
        .await;
    let engine_near = sdp::parse(&ok_sdp_text(&answer))
        .expect("answer reply")
        .remote_rtp;
    let mut b_send = SrtpContext::from_key_material(&b_key.key);
    let mut protected = Vec::new();
    b_send
        .protect(&rtp_packet(7, 0x0B0B_0B0B), &mut protected)
        .expect("B protects");
    phone_b_other
        .send_to(&protected, engine_far)
        .await
        .expect("b other-port send");
    let (heard, _) = recv(&phone_a).await;
    assert_eq!(heard, rtp_packet(7, 0x0B0B_0B0B), "A hears B decrypted");
    phone_a
        .send_to(&rtp_packet(8, 0x0A0A_0A0A), engine_near)
        .await
        .expect("a send");
    let mut scratch = [0u8; 2048];
    timeout(Duration::from_millis(500), phone_b.recv_from(&mut scratch))
        .await
        .is_ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sdes_bridge_learns_where_media_came_from_by_default() {
    assert!(!bridge_reply_reaches_the_signalled_port(ProfileFlags::default()).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_asymmetric_sdes_bridge_replies_to_the_signalled_port_only() {
    assert!(bridge_reply_reaches_the_signalled_port(asymmetric()).await);
}

/// A checkpoint carries the asymmetric posture, and the standby installs the same: media from another
/// port does not steer the reply after a restore, and a re-offer without the flag does not either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_asymmetric_call_still_replies_to_the_signalled_address() {
    let (min, max) = free_port_window(40);
    let bind = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let engine_a = Engine::new(UdpLoopbackDatapath::with_port_range(bind, min, max));
    let (phone_a, addr_a) = phone().await;
    let (phone_b, addr_b) = phone().await;
    let (phone_b_other, _) = phone().await;
    let offer = engine_a
        .handle(
            CLIENT,
            Command::Offer {
                call_id: "asym-ha".into(),
                from_tag: "tag-a".into(),
                sdp: sdp_for(addr_a, true),
                profile: asymmetric(),
                association: None,
            },
        )
        .await;
    let engine_far = sdp::parse(&ok_sdp_text(&offer)).expect("offer").remote_rtp;
    let answer = engine_a
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "asym-ha".into(),
                from_tag: "tag-a".into(),
                to_tag: "tag-b".into(),
                sdp: sdp_for(addr_b, true),
                profile: asymmetric(),
                association: None,
            },
        )
        .await;
    let engine_near = sdp::parse(&ok_sdp_text(&answer))
        .expect("answer")
        .remote_rtp;
    let CmdResult::Checkpoint { snapshot } = engine_a
        .handle(
            CLIENT,
            Command::Checkpoint {
                call_id: "asym-ha".into(),
                from_tag: "tag-a".into(),
            },
        )
        .await
    else {
        panic!("expected a checkpoint result");
    };
    let parsed = crate::ha::CallSnapshot::from_json(&snapshot).expect("parse blob");
    assert!(
        parsed.asymmetric_near && parsed.asymmetric_far,
        "both legs' flags are carried"
    );
    assert!(
        parsed
            .flows
            .iter()
            .all(|flow| flow.latch == crate::ha::LatchSnapshot::Off),
        "every relay flow is checkpointed with its latch off: {:?}",
        parsed.flows
    );
    engine_a
        .handle(
            CLIENT,
            Command::Delete {
                call_id: "asym-ha".into(),
                from_tag: "tag-a".into(),
                to_tag: None,
            },
        )
        .await;
    drop(engine_a);

    wait_for_free_ports(min, max).await;
    let engine_b = Engine::new(UdpLoopbackDatapath::with_port_range(bind, min, max));
    assert!(
        matches!(
            engine_b.handle(CLIENT, Command::Restore { snapshot }).await,
            CmdResult::Ok { .. }
        ),
        "restore succeeds on the standby"
    );
    phone_b_other
        .send_to(&rtp(0x0B0B_0B0B), engine_far)
        .await
        .expect("b other-port send");
    let (heard, _) = recv(&phone_a).await;
    assert_eq!(heard, rtp(0x0B0B_0B0B));
    phone_a
        .send_to(&rtp(0x0A0A_0A0A), engine_near)
        .await
        .expect("a send");
    let (reply, _) = recv(&phone_b).await;
    assert_eq!(
        reply,
        rtp(0x0A0A_0A0A),
        "the reply goes to the signalled port"
    );

    // A re-offer without the flag, on the restored call: still no learning.
    let moved = reoffer_from(
        &engine_b,
        "asym-ha",
        "tag-a",
        sdp_for(addr_a, true),
        ProfileFlags::default(),
    )
    .await;
    assert!(matches!(moved, CmdResult::Ok { .. }), "{moved:?}");
    phone_b_other
        .send_to(&rtp(0x0B0B_0B0C), engine_far)
        .await
        .expect("b other-port send again");
    let (heard, _) = recv(&phone_a).await;
    assert_eq!(heard, rtp(0x0B0B_0B0C));
    phone_a
        .send_to(&rtp(0x0A0A_0A0B), engine_near)
        .await
        .expect("a send again");
    let (reply, _) = recv(&phone_b).await;
    assert_eq!(
        reply,
        rtp(0x0A0A_0A0B),
        "still the signalled port after the re-offer"
    );
}

/// A relay promoted onto the media actor (what a split bridge, a recording or a media op does)
/// rebuilds its legs from the installed rules: an asymmetric call stays unlearned through it, and a
/// default call still learns (the control). The split bridge owns no leg of its own, it taps this one.
async fn promoted_reply_reaches_the_signalled_port(profile: ProfileFlags) -> bool {
    use crate::srtp_bridge::run_redirect_dispatcher;
    let engine = Engine::new(UdpLoopbackDatapath::new());
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let (phone_b_sender, _) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let offered = offer_from_a(&engine, "promoted", sdp_for(addr_a, false), profile.clone()).await;
    let answered = answer_from_b(&engine, "promoted", sdp_for(addr_b, false), profile).await;
    engine
        .promote_passthrough("promoted")
        .await
        .expect("promote the relay onto the actor");
    phone_b_sender
        .send_to(&rtp(0x0B0B_0B0B), offered.remote_rtp)
        .await
        .expect("send from B's other port");
    let (heard, _) = recv(&phone_a).await;
    assert!(!heard.is_empty());
    phone_a
        .send_to(&rtp(0x0A0A_0A0A), answered.remote_rtp)
        .await
        .expect("send from A");
    let mut scratch = [0u8; 2048];
    timeout(Duration::from_millis(500), phone_b.recv_from(&mut scratch))
        .await
        .is_ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_promoted_relay_learns_where_media_came_from_by_default() {
    assert!(!promoted_reply_reaches_the_signalled_port(ProfileFlags::default()).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_promoted_asymmetric_relay_replies_to_the_signalled_port_only() {
    assert!(promoted_reply_reaches_the_signalled_port(asymmetric()).await);
}

/// What a held (split, DTLS-hold, release-rebuild) actor of an SDES call learns: every rebuild goes
/// through `held_media_call`, which is asked for a latch here as the hold sites ask for it.
async fn rebuilt_actor_learns(
    offer_flags: ProfileFlags,
    answer_flags: ProfileFlags,
) -> (bool, bool) {
    use crate::engine::promote::secure_hold::HeldDirections;
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_phone_a, addr_a) = phone().await;
    let (_phone_b, addr_b) = phone().await;
    let mut offer_profile = offer_flags;
    offer_profile.transport_protocol = Some("RTP/SAVP".into());
    let offer = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: "held".into(),
                from_tag: "tag-a".into(),
                sdp: sdp_for(addr_a, true),
                profile: offer_profile,
                association: None,
            },
        )
        .await;
    assert!(matches!(offer, CmdResult::Ok { .. }), "{offer:?}");
    let b_key = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("gen");
    let answer = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "held".into(),
                from_tag: "tag-a".into(),
                to_tag: "tag-b".into(),
                sdp: savp_answer_sdp(addr_b, &b_key),
                profile: answer_flags,
                association: None,
            },
        )
        .await;
    assert!(matches!(answer, CmdResult::Ok { .. }), "{answer:?}");
    let inputs = engine.hold_inputs("held").expect("hold inputs");
    let directions = HeldDirections {
        near_gate: SourceFilter::Exact(addr_a.ip()),
        far_gate: SourceFilter::Exact(addr_b.ip()),
        near_dst: addr_a,
        far_dst: addr_b,
    };
    engine
        .held_media_call("held", &inputs, &directions, true)
        .expect("rebuilt actor")
        .learns_sources()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rebuilt_actor_of_a_default_call_learns_on_both_legs() {
    assert_eq!(
        rebuilt_actor_learns(ProfileFlags::default(), ProfileFlags::default()).await,
        (true, true)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rebuilt_actor_keeps_the_per_leg_split() {
    assert_eq!(
        rebuilt_actor_learns(ProfileFlags::default(), asymmetric()).await,
        (true, false),
        "only the answerer's leg is asymmetric"
    );
    assert_eq!(
        rebuilt_actor_learns(asymmetric(), ProfileFlags::default()).await,
        (false, true),
        "only the offerer's leg is asymmetric"
    );
    assert_eq!(
        rebuilt_actor_learns(asymmetric(), asymmetric()).await,
        (false, false)
    );
}

// ---- who may set the call's policy, and when ---------------------------------------------------

const STRANGER: ClientId = ClientId(77);

fn reoffer_command(call_id: &str, tag: &str, addr: SocketAddr, profile: ProfileFlags) -> Command {
    Command::Reoffer {
        call_id: call_id.into(),
        from_tag: tag.into(),
        sdp: sdp_for(addr, false),
        profile,
    }
}

/// The call's legs that never learn, near then far.
fn latch_off_of(engine: &Engine<UdpLoopbackDatapath>, call_id: &str) -> (bool, bool) {
    let call = engine.calls.get(call_id).expect("the call");
    (call.latch_off.near, call.latch_off.far)
}

/// Another controller's command (refused by the call's ownership) must not change the call's policy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejected_command_from_another_controller_leaves_the_call_learning() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (_phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    offer_from_a(
        &engine,
        "owned",
        sdp_for(addr_a, false),
        ProfileFlags::default(),
    )
    .await;
    answer_from_b(
        &engine,
        "owned",
        sdp_for(addr_b, false),
        ProfileFlags::default(),
    )
    .await;
    for command in [
        reoffer_command("owned", "a", addr_a, asymmetric()),
        Command::Answer {
            call_id: "owned".into(),
            from_tag: "a".into(),
            to_tag: "b".into(),
            sdp: sdp_for(addr_b, false),
            profile: asymmetric(),
            association: None,
        },
    ] {
        let refused = engine.handle(STRANGER, command).await;
        assert!(matches!(refused, CmdResult::Error { .. }), "{refused:?}");
        assert_eq!(
            latch_off_of(&engine, "owned"),
            (false, false),
            "a stranger set the policy"
        );
    }
    // The owner's own symmetric negotiation still works.
    let symmetric = ProfileFlags {
        flags: vec!["symmetric".into()],
        ..Default::default()
    };
    let moved = engine
        .handle(CLIENT, reoffer_command("owned", "a", addr_a, symmetric))
        .await;
    assert!(matches!(moved, CmdResult::Ok { .. }), "{moved:?}");
}

/// A stranger cannot read the policy either: a `symmetric` command against an asymmetric call is
/// refused by ownership, not by the policy conflict.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stranger_learns_nothing_of_the_policy_from_a_refusal() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    offer_from_a(&engine, "private", sdp_for(addr_a, false), asymmetric()).await;
    let symmetric = ProfileFlags {
        flags: vec!["symmetric".into()],
        ..Default::default()
    };
    let refused = engine
        .handle(STRANGER, reoffer_command("private", "a", addr_a, symmetric))
        .await;
    let CmdResult::Error { reason } = refused else {
        panic!("expected a refusal");
    };
    assert!(!reason.contains("asymmetric"), "{reason}");
}

/// A call set up learning cannot be turned asymmetric by a later command: its legs are running.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_learning_call_cannot_become_asymmetric_mid_call() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (_phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    offer_from_a(
        &engine,
        "learning",
        sdp_for(addr_a, false),
        ProfileFlags::default(),
    )
    .await;
    answer_from_b(
        &engine,
        "learning",
        sdp_for(addr_b, false),
        ProfileFlags::default(),
    )
    .await;
    let refused = engine
        .handle(
            CLIENT,
            reoffer_command("learning", "a", addr_a, asymmetric()),
        )
        .await;
    let CmdResult::Error { reason } = refused else {
        panic!("expected a refusal, got {refused:?}");
    };
    assert!(reason.contains("asymmetric-after-setup"), "{reason}");
    assert_eq!(latch_off_of(&engine, "learning"), (false, false));
}

/// `asymmetric` with `symmetric` on a re-offer is refused on every verb that carries a profile, a
/// call that was learning before included (the audio re-offer path never validated the profile).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reoffer_carrying_both_flags_is_refused_on_a_learning_call() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (_phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    offer_from_a(
        &engine,
        "both",
        sdp_for(addr_a, false),
        ProfileFlags::default(),
    )
    .await;
    answer_from_b(
        &engine,
        "both",
        sdp_for(addr_b, false),
        ProfileFlags::default(),
    )
    .await;
    let both = ProfileFlags {
        flags: vec!["symmetric".into(), "asymmetric".into()],
        ..Default::default()
    };
    let refused = engine
        .handle(CLIENT, reoffer_command("both", "a", addr_a, both.clone()))
        .await;
    let CmdResult::Error { reason } = refused else {
        panic!("expected a refusal, got {refused:?}");
    };
    assert!(
        reason.contains("asymmetric-conflicts-with-symmetric"),
        "{reason}"
    );
    // Subscriptions carry a profile too (they install no learning leg, but the contradiction stands).
    let subscribe = engine
        .handle(
            CLIENT,
            Command::SubscribeRequest {
                call_id: "both".into(),
                from_tags: vec!["a".into()],
                sdp: None,
                profile: both,
            },
        )
        .await;
    let CmdResult::Error { reason } = subscribe else {
        panic!("expected a refusal, got {subscribe:?}");
    };
    assert!(
        reason.contains("asymmetric-conflicts-with-symmetric"),
        "{reason}"
    );
}

// ---- no peer address yet: nothing is admitted, not even from 0.0.0.0 ---------------------------

#[test]
fn an_asymmetric_rule_with_no_peer_address_admits_no_source_at_all() {
    let rule = super::super::answer::ingress_rule(
        EndpointId(1),
        None,
        None,
        &ProfileFlags::default(),
        true,
        false,
    );
    assert_eq!(rule.accepted_source, SourceFilter::Closed);
    assert_eq!(rule.latch, LatchPolicy::Off);
    for source in ["0.0.0.0", "192.0.2.1", "::"] {
        assert!(
            !rule.accepted_source.accepts(source.parse().expect("ip")),
            "{source}"
        );
    }
}

// ---- per leg: the flag of one party's profile sets that party's leg only --------------------------

/// Receive on whichever of `sockets` hears a datagram within a short window, by index.
async fn which_hears(sockets: [&UdpSocket; 2]) -> Vec<usize> {
    let mut heard = Vec::new();
    for (index, socket) in sockets.into_iter().enumerate() {
        let mut scratch = [0u8; 2048];
        if timeout(Duration::from_millis(250), socket.recv_from(&mut scratch))
            .await
            .is_ok()
        {
            heard.push(index);
        }
    }
    heard
}

/// A plain call whose parties each send from a port other than the one they signalled (a NATed
/// peer, or a peer that sends asymmetrically). Says whether each party's leg followed it: A's
/// first, then B's. A leg follows when it learns, and not when its own party's profile carried
/// `asymmetric`.
async fn legs_that_follow(offer_flags: ProfileFlags, answer_flags: ProfileFlags) -> (bool, bool) {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_a_other, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let (phone_b_other, _) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let offered = offer_from_a(&engine, "per-leg", sdp_for(addr_a, false), offer_flags).await;
    let answered = answer_from_b(&engine, "per-leg", sdp_for(addr_b, false), answer_flags).await;

    // A sends from the other port. B hears it, and B's reply goes where A's leg says.
    phone_a_other
        .send_to(&rtp(0x0A0A_0A0A), answered.remote_rtp)
        .await
        .expect("A's other-port send");
    let (data, _) = recv(&phone_b).await;
    assert_eq!(data, rtp(0x0A0A_0A0A));
    phone_b
        .send_to(&rtp(0x0B0B_0B0B), offered.remote_rtp)
        .await
        .expect("B's send");
    let a_followed = which_hears([&phone_a, &phone_a_other]).await == vec![1];

    // B's media then arrives from its other port (same stream); A's reply goes where B's leg says.
    phone_b_other
        .send_to(&rtp(0x0B0B_0B0B), offered.remote_rtp)
        .await
        .expect("B's other-port send");
    let _ = which_hears([&phone_a, &phone_a_other]).await;
    phone_a_other
        .send_to(&rtp(0x0A0A_0A0A), answered.remote_rtp)
        .await
        .expect("A's send");
    let b_followed = which_hears([&phone_b, &phone_b_other]).await == vec![1];
    (a_followed, b_followed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_default_legs_both_follow_the_port_their_media_came_from() {
    assert_eq!(
        legs_that_follow(ProfileFlags::default(), ProfileFlags::default()).await,
        (true, true)
    );
}

/// The cluster hop: only the answerer's leg is flagged, the offerer behind its NAT still learns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_asymmetric_answerer_leaves_the_offerers_leg_learning() {
    assert_eq!(
        legs_that_follow(ProfileFlags::default(), asymmetric()).await,
        (true, false)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_asymmetric_offerer_leaves_the_answerers_leg_learning() {
    assert_eq!(
        legs_that_follow(asymmetric(), ProfileFlags::default()).await,
        (false, true)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_asymmetric_legs_follow_nothing() {
    assert_eq!(
        legs_that_follow(asymmetric(), asymmetric()).await,
        (false, false)
    );
}

/// Sticky per leg, whichever party re-offers or re-answers: a later profile that omits the flag
/// keeps the leg off, and the other party's leg is not touched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leg_stays_asymmetric_across_its_partys_reoffers_and_the_other_leg_stays_learning() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (_phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    offer_from_a(
        &engine,
        "sticky-leg",
        sdp_for(addr_a, false),
        ProfileFlags::default(),
    )
    .await;
    answer_from_b(&engine, "sticky-leg", sdp_for(addr_b, false), asymmetric()).await;
    assert_eq!(latch_off_of(&engine, "sticky-leg"), (false, true));
    // B re-offers without the flag, A re-offers without it: B's leg stays off, A's stays learning.
    for tag in ["b", "a"] {
        let addr = if tag == "a" { addr_a } else { addr_b };
        let moved = reoffer_from(
            &engine,
            "sticky-leg",
            tag,
            sdp_for(addr, false),
            ProfileFlags::default(),
        )
        .await;
        assert!(matches!(moved, CmdResult::Ok { .. }), "{moved:?}");
        assert_eq!(latch_off_of(&engine, "sticky-leg"), (false, true));
    }
    // A `symmetric` profile of B's party is refused, of A's party it is not.
    let symmetric = ProfileFlags {
        flags: vec!["symmetric".into()],
        ..Default::default()
    };
    let refused = engine
        .handle(
            CLIENT,
            reoffer_command("sticky-leg", "b", addr_b, symmetric.clone()),
        )
        .await;
    let CmdResult::Error { reason } = refused else {
        panic!("expected a refusal, got {refused:?}");
    };
    assert!(
        reason.contains("asymmetric-conflicts-with-symmetric"),
        "{reason}"
    );
    let allowed = engine
        .handle(
            CLIENT,
            reoffer_command("sticky-leg", "a", addr_a, symmetric),
        )
        .await;
    assert!(matches!(allowed, CmdResult::Ok { .. }), "{allowed:?}");
    // A leg that learned cannot be turned off later, per leg: A's re-offer is refused with the flag.
    let refused = engine
        .handle(
            CLIENT,
            reoffer_command("sticky-leg", "a", addr_a, asymmetric()),
        )
        .await;
    let CmdResult::Error { reason } = refused else {
        panic!("expected a refusal, got {refused:?}");
    };
    assert!(reason.contains("asymmetric-after-setup"), "{reason}");
    assert_eq!(latch_off_of(&engine, "sticky-leg"), (false, true));
}

/// The answerer's first profile may carry the flag even though the call exists: that is the
/// creation of its leg.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_answerers_first_profile_sets_its_leg_off_on_an_existing_call() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (_phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    offer_from_a(
        &engine,
        "first-answer",
        sdp_for(addr_a, false),
        ProfileFlags::default(),
    )
    .await;
    assert_eq!(latch_off_of(&engine, "first-answer"), (false, false));
    answer_from_b(
        &engine,
        "first-answer",
        sdp_for(addr_b, false),
        asymmetric(),
    )
    .await;
    assert_eq!(latch_off_of(&engine, "first-answer"), (false, true));
}

/// Checkpoint and restore keep the per-leg split: only the answerer's leg is asymmetric, and the
/// restored call has it so, its flows carry each leg's own latch policy, and a later profile of the
/// answerer that omits the flag still does not bring learning back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_call_keeps_the_per_leg_split() {
    let (min, max) = free_port_window(40);
    let bind = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let engine_a = Engine::new(UdpLoopbackDatapath::with_port_range(bind, min, max));
    let (_phone_a, addr_a) = phone().await;
    let (_phone_b, addr_b) = phone().await;
    offer_from_a(
        &engine_a,
        "split-ha",
        sdp_for(addr_a, true),
        ProfileFlags::default(),
    )
    .await;
    answer_from_b(&engine_a, "split-ha", sdp_for(addr_b, true), asymmetric()).await;
    let CmdResult::Checkpoint { snapshot } = engine_a
        .handle(
            CLIENT,
            Command::Checkpoint {
                call_id: "split-ha".into(),
                from_tag: "a".into(),
            },
        )
        .await
    else {
        panic!("expected a checkpoint result");
    };
    let parsed = crate::ha::CallSnapshot::from_json(&snapshot).expect("parse blob");
    assert!(!parsed.asymmetric_near && parsed.asymmetric_far);
    let off = parsed
        .flows
        .iter()
        .filter(|flow| flow.latch == crate::ha::LatchSnapshot::Off)
        .count();
    assert!(
        off > 0 && off < parsed.flows.len(),
        "one leg's flows are off, the other's learn: {:?}",
        parsed.flows
    );
    engine_a
        .handle(
            CLIENT,
            Command::Delete {
                call_id: "split-ha".into(),
                from_tag: "a".into(),
                to_tag: None,
            },
        )
        .await;
    drop(engine_a);
    wait_for_free_ports(min, max).await;
    let engine_b = Engine::new(UdpLoopbackDatapath::with_port_range(bind, min, max));
    assert!(matches!(
        engine_b.handle(CLIENT, Command::Restore { snapshot }).await,
        CmdResult::Ok { .. }
    ));
    assert_eq!(latch_off_of(&engine_b, "split-ha"), (false, true));
    // The answerer's later re-offer without the flag gets it back; the offerer's re-offer is its own.
    let moved = reoffer_from(
        &engine_b,
        "split-ha",
        "b",
        sdp_for(addr_b, true),
        ProfileFlags::default(),
    )
    .await;
    assert!(matches!(moved, CmdResult::Ok { .. }), "{moved:?}");
    assert_eq!(latch_off_of(&engine_b, "split-ha"), (false, true));
}
