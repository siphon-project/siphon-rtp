//! A passthrough relay whose far party re-offers on a new port of the same address, after media has
//! already latched both directions. The latch learned from the old port, with the old stream's SSRC,
//! must not outlive the renegotiation: the new port's stream carries a new SSRC (a bridge behind the
//! far party now relays another stream), so a kept latch refuses all of it as a hijack and keeps
//! steering the reply to the old port (RFC 3264 §8; docs/security-and-nat.md §4 layer 3).

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_far_reoffer_on_a_new_port_with_a_new_ssrc_is_heard_after_media_latched() {
    port_move_after_latch(|_| ProfileFlags::default()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_with_received_from_on_every_command() {
    port_move_after_latch(|ip| ProfileFlags {
        received_from: Some(ip),
        ..Default::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_on_symmetric_legs() {
    port_move_after_latch(|_| ProfileFlags {
        flags: vec!["symmetric".into()],
        ..Default::default()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_when_the_new_port_sends_before_the_answer() {
    port_move_after_latch_sending_early(|_| ProfileFlags::default(), true).await;
}

async fn port_move_after_latch(profile: impl Fn(std::net::IpAddr) -> ProfileFlags) {
    port_move_after_latch_sending_early(profile, false).await;
}

async fn port_move_after_latch_sending_early(
    profile: impl Fn(std::net::IpAddr) -> ProfileFlags,
    early: bool,
) {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_b_before, addr_b_before) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;

    let offered = offer_from_a(
        &engine,
        "relatch",
        sdp_for(addr_a, false),
        profile(addr_a.ip()),
    )
    .await;
    let answered = answer_from_b(
        &engine,
        "relatch",
        sdp_for(addr_b_before, false),
        profile(addr_b_before.ip()),
    )
    .await;

    // Media flows both ways and latches each leg on its first source and SSRC.
    phone_b_before
        .send_to(&rtp(0x0B0B_0B0B), offered.remote_rtp)
        .await
        .expect("send from B's first port");
    let (data, _) = recv(&phone_a).await;
    assert_eq!(data, rtp(0x0B0B_0B0B), "A hears B before the re-offer");
    phone_a
        .send_to(&rtp(0x0A0A_0A0A), answered.remote_rtp)
        .await
        .expect("send from A");
    let (data, _) = recv(&phone_b_before).await;
    assert_eq!(data, rtp(0x0A0A_0A0A), "B hears A before the re-offer");

    // B re-offers from a new port on the same address; A answers unchanged.
    let reoffer = reoffer_from(
        &engine,
        "relatch",
        "b",
        sdp_for(addr_b, false),
        profile(addr_b.ip()),
    )
    .await;
    assert!(matches!(reoffer, CmdResult::Ok { .. }), "{reoffer:?}");
    if early {
        // The re-offerer starts its new stream before the other party has answered.
        for _ in 0..3 {
            phone_b
                .send_to(&rtp(0x0C0C_0C0C), offered.remote_rtp)
                .await
                .expect("send from B's new port before the answer");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut scratch = [0u8; 2048];
        while timeout(Duration::from_millis(50), phone_a.recv_from(&mut scratch))
            .await
            .is_ok()
        {}
    }
    let answer = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "relatch".into(),
                from_tag: "b".into(),
                to_tag: "a".into(),
                sdp: sdp_for(addr_a, false),
                profile: profile(addr_a.ip()),
                association: None,
            },
        )
        .await;
    assert!(matches!(answer, CmdResult::Ok { .. }), "{answer:?}");

    // Before B's new port has sent anything, A's audio already goes to it, not the old port.
    phone_a
        .send_to(&rtp(0x0A0A_0A0A), answered.remote_rtp)
        .await
        .expect("send from A after the re-offer");
    let (data, _) = recv(&phone_b).await;
    assert_eq!(
        data,
        rtp(0x0A0A_0A0A),
        "A's audio reaches B's newly signalled port"
    );
    assert_silent(&phone_b_before, "nothing is sent to B's old port").await;

    // B's new port carries a new stream, and A hears it.
    phone_b
        .send_to(&rtp(0x0C0C_0C0C), offered.remote_rtp)
        .await
        .expect("send from B's new port");
    let (data, _) = recv(&phone_a).await;
    assert_eq!(
        data,
        rtp(0x0C0C_0C0C),
        "A hears B's new stream from the new port"
    );
}

/// The far party's superseded port keeps sending its old stream for a while after the re-offer has
/// been answered (its own teardown waits on another exchange), and only then does the new port start
/// its new stream. A straggler from the old port must not take the latch back: the new port's stream
/// is heard, and the reply goes to the new port.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_straggler_from_the_superseded_port_cannot_take_the_latch_back() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_b_before, addr_b_before) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let offered = offer_from_a(
        &engine,
        "straggler",
        sdp_for(addr_a, false),
        ProfileFlags::default(),
    )
    .await;
    let answered = answer_from_b(
        &engine,
        "straggler",
        sdp_for(addr_b_before, false),
        ProfileFlags::default(),
    )
    .await;

    phone_b_before
        .send_to(&rtp(0x0B0B_0B0B), offered.remote_rtp)
        .await
        .expect("send from B's first port");
    let (data, _) = recv(&phone_a).await;
    assert_eq!(data, rtp(0x0B0B_0B0B), "A hears B before the re-offer");

    let reoffer = reoffer_from(
        &engine,
        "straggler",
        "b",
        sdp_for(addr_b, false),
        ProfileFlags::default(),
    )
    .await;
    assert!(matches!(reoffer, CmdResult::Ok { .. }), "{reoffer:?}");
    let answer = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "straggler".into(),
                from_tag: "b".into(),
                to_tag: "a".into(),
                sdp: sdp_for(addr_a, false),
                profile: ProfileFlags::default(),
                association: None,
            },
        )
        .await;
    assert!(matches!(answer, CmdResult::Ok { .. }), "{answer:?}");

    // The old port is still sending its old stream.
    for _ in 0..5 {
        phone_b_before
            .send_to(&rtp(0x0B0B_0B0B), offered.remote_rtp)
            .await
            .expect("straggler from B's old port");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut scratch = [0u8; 2048];
    while timeout(Duration::from_millis(50), phone_a.recv_from(&mut scratch))
        .await
        .is_ok()
    {}

    // Then the new port starts its new stream: A hears it, and A's reply goes to the new port.
    phone_b
        .send_to(&rtp(0x0C0C_0C0C), offered.remote_rtp)
        .await
        .expect("send from B's new port");
    let heard = timeout(Duration::from_millis(500), phone_a.recv_from(&mut scratch)).await;
    assert!(
        matches!(heard, Ok(Ok((len, _))) if scratch[..len] == rtp(0x0C0C_0C0C)[..]),
        "A hears the new port's stream: {heard:?}"
    );
    phone_a
        .send_to(&rtp(0x0A0A_0A0A), answered.remote_rtp)
        .await
        .expect("send from A");
    let replied = timeout(Duration::from_millis(500), phone_b.recv_from(&mut scratch)).await;
    assert!(
        matches!(replied, Ok(Ok((len, _))) if scratch[..len] == rtp(0x0A0A_0A0A)[..]),
        "A's reply reaches the new port: {replied:?}"
    );
    assert_silent(&phone_b_before, "nothing is sent to the old port").await;
}

/// The far party is re-offered onto a new port before either side has sent a packet, so nothing had
/// latched when the peer moved. Its old socket keeps sending for a short while, from the same address,
/// which passes the source gate: it must not take the empty latch, or the new port's stream (another
/// SSRC) is refused for the rest of the call and replies keep going to the dead port.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_before_the_first_packet_keeps_the_old_port_from_taking_the_latch() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_b_before, addr_b_before) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let offered = offer_from_a(
        &engine,
        "early-move",
        sdp_for(addr_a, false),
        ProfileFlags::default(),
    )
    .await;
    let answered = answer_from_b(
        &engine,
        "early-move",
        sdp_for(addr_b_before, false),
        ProfileFlags::default(),
    )
    .await;
    let reoffer = reoffer_from(
        &engine,
        "early-move",
        "b",
        sdp_for(addr_b, false),
        ProfileFlags::default(),
    )
    .await;
    assert!(matches!(reoffer, CmdResult::Ok { .. }), "{reoffer:?}");
    let answer = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "early-move".into(),
                from_tag: "b".into(),
                to_tag: "a".into(),
                sdp: sdp_for(addr_a, false),
                profile: ProfileFlags::default(),
                association: None,
            },
        )
        .await;
    assert!(matches!(answer, CmdResult::Ok { .. }), "{answer:?}");

    // The replaced port is still sending its old stream.
    for _ in 0..5 {
        phone_b_before
            .send_to(&rtp(0x0B0B_0B0B), offered.remote_rtp)
            .await
            .expect("straggler from B's old port");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_silent(&phone_a, "the old port's stream is never relayed").await;

    // The new port starts its new stream: A hears it, and A's reply goes to the new port.
    phone_b
        .send_to(&rtp(0x0C0C_0C0C), offered.remote_rtp)
        .await
        .expect("send from B's new port");
    let (data, _) = recv(&phone_a).await;
    assert_eq!(data, rtp(0x0C0C_0C0C), "A hears the new port's stream");
    phone_a
        .send_to(&rtp(0x0A0A_0A0A), answered.remote_rtp)
        .await
        .expect("send from A");
    let (data, _) = recv(&phone_b).await;
    assert_eq!(data, rtp(0x0A0A_0A0A), "A's reply reaches the new port");
    assert_silent(&phone_b_before, "nothing is sent to the old port").await;
}
