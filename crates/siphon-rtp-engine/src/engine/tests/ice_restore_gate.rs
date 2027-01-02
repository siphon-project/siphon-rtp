#![cfg(test)]

//! A call that ran ICE, checkpointed and restored on a standby.
//!
//! The checkpointed gate of an ICE leg is open (`SourceFilter::Any`): on the node that ran the call the
//! datapath's layer-4 ICE gate admits only the validated pair. The standby does not re-arm ICE on a
//! restored endpoint, so an open gate there would take a datagram from anyone (RTPbleed, docs/security-
//! and-nat.md §4 layer 2). The restored flows are gated on the address the peer signalled until ICE
//! runs again, so a stranger is dropped and the genuine party still flows. These tests are red on a
//! restore that installs the checkpointed gate as it was.

use super::secure_hold::{engine_with_dispatcher_of, sdes_key};
use super::*;

const UFRAG_A: &str = "AAAAAA";
const PWD_A: &str = "apasswordapasswordapas";

/// A plain caller running ICE (no NAT: the signalled address is where it sends from), its `offer`
/// profile and B's plain answer, on an engine of the port window `(min, max)`.
struct Ran {
    snapshot: String,
    engine_near: SocketAddr,
    /// The engine address the callee sends to.
    engine_far: SocketAddr,
    phone_a: UdpSocket,
    phone_b: UdpSocket,
    min: u16,
    max: u16,
}

async fn ran_ice_call(call_id: &'static str, secure_far: bool) -> Ran {
    ran_call(call_id, secure_far, false).await
}

/// [`ran_ice_call`], whose callee (when `symmetric_nat`) runs no ICE and signals a private address its
/// real packets never come from: the engine learns it by latching (`symmetric`).
async fn ran_call(call_id: &'static str, secure_far: bool, symmetric_nat: bool) -> Ran {
    let (min, max) = free_port_window(40);
    let bind = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let engine_a = Engine::new(UdpLoopbackDatapath::with_port_range(bind, min, max));
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let profile = ProfileFlags {
        transport_protocol: secure_far.then(|| "RTP/SAVP".to_owned()),
        flags: if symmetric_nat {
            vec!["symmetric".to_owned()]
        } else {
            Vec::new()
        },
        ..Default::default()
    };
    let offer_sdp =
        super::ice_lite_nat_media::natted(&sdp_for(addr_a, true), UFRAG_A, PWD_A, addr_a, addr_a);
    let offered = offer_from_a(&engine_a, call_id, offer_sdp, profile.clone()).await;
    let private: SocketAddr = "192.0.2.33:4000".parse().expect("private");
    let answer_sdp = if secure_far {
        savp_answer_sdp(addr_b, &sdes_key())
    } else if symmetric_nat {
        sdp_for(private, true)
    } else {
        sdp_for(addr_b, true)
    };
    let answered = answer_from_b(&engine_a, call_id, answer_sdp, profile.clone()).await;
    let engine_near = answered.remote_rtp;
    let username = format!("{}:{UFRAG_A}", answered.ice_ufrag.expect("engine ufrag"));
    super::ice_lite_nat_media::nominate(
        &phone_a,
        engine_near,
        &username,
        &answered.ice_pwd.expect("engine pwd"),
        0x7E00_00FF,
        7,
    )
    .await;
    // The check is answered and the pair validated before the checkpoint.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let CmdResult::Checkpoint { snapshot } = engine_a
        .handle(
            CLIENT,
            Command::Checkpoint {
                call_id: call_id.into(),
                from_tag: "a".into(),
            },
        )
        .await
    else {
        panic!("expected a checkpoint result");
    };
    engine_a
        .handle(
            CLIENT,
            Command::Delete {
                call_id: call_id.into(),
                from_tag: "a".into(),
                to_tag: None,
            },
        )
        .await;
    drop(engine_a);
    Ran {
        snapshot,
        engine_near,
        engine_far: offered.remote_rtp,
        phone_a,
        phone_b,
        min,
        max,
    }
}

/// Restore `ran` on a standby with the redirect dispatcher running, and assert a stranger's datagram
/// to the restored near port reaches nothing while the genuine party's does.
async fn assert_standby_gates_the_restored_call(ran: Ran, call_id: &'static str) {
    wait_for_free_ports(ran.min, ran.max).await;
    let bind = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let standby = engine_with_dispatcher_of(Engine::new(UdpLoopbackDatapath::with_port_range(
        bind, ran.min, ran.max,
    )));
    assert!(
        matches!(
            standby
                .handle(
                    CLIENT,
                    Command::Restore {
                        snapshot: ran.snapshot.clone()
                    }
                )
                .await,
            CmdResult::Ok { .. }
        ),
        "restore succeeds on the standby"
    );
    let stranger = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 4), 0))
        .await
        .expect("bind stranger");
    for sequence in 0..5u16 {
        stranger
            .send_to(
                &g711_rtp(0, 40_000 + sequence, 0x5555_5555, 0xA1),
                ran.engine_near,
            )
            .await
            .expect("stranger");
    }
    let mut buffer = [0u8; 2048];
    let heard = tokio::time::timeout(
        Duration::from_millis(300),
        ran.phone_b.recv_from(&mut buffer),
    )
    .await;
    assert!(
        heard.is_err(),
        "{call_id}: a datagram from a source that never signalled or validated reaches the callee on the standby"
    );
    for sequence in 0..5u16 {
        ran.phone_a
            .send_to(
                &g711_rtp(0, 1 + sequence, 0x0A0A_0A0A, 0xA1),
                ran.engine_near,
            )
            .await
            .expect("genuine");
    }
    let heard = tokio::time::timeout(
        Duration::from_millis(500),
        ran.phone_b.recv_from(&mut buffer),
    )
    .await;
    assert!(
        heard.is_ok(),
        "{call_id}: the genuine caller still flows on the standby"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_sdes_bridge_call_that_ran_ice_drops_a_stranger_and_carries_the_caller() {
    let ran = ran_ice_call("restore-ice-bridge", true).await;
    assert_standby_gates_the_restored_call(ran, "restore-ice-bridge").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_relay_call_that_ran_ice_drops_a_stranger_and_carries_the_caller() {
    let ran = ran_ice_call("restore-ice-relay", false).await;
    assert_standby_gates_the_restored_call(ran, "restore-ice-relay").await;
}

/// A mixed call: an ICE caller and a symmetric callee that runs no ICE and signalled a private address.
/// On the standby the callee is still latched from its real (NATed) address and heard from it, the
/// caller's path is still the signalled one, and a stranger toward the caller is still dropped: only an
/// ICE rule is narrowed at restore, never a `symmetric` leg's open gate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_symmetric_callee_of_an_ice_caller_is_still_latched_and_heard() {
    let ran = ran_call("restore-mixed", false, true).await;
    wait_for_free_ports(ran.min, ran.max).await;
    let bind = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let standby = engine_with_dispatcher_of(Engine::new(UdpLoopbackDatapath::with_port_range(
        bind, ran.min, ran.max,
    )));
    assert!(
        matches!(
            standby
                .handle(
                    CLIENT,
                    Command::Restore {
                        snapshot: ran.snapshot.clone()
                    }
                )
                .await,
            CmdResult::Ok { .. }
        ),
        "restore succeeds on the standby"
    );
    let mut buffer = [0u8; 2048];
    // The callee, from its real address (not the private one it signalled), is latched and heard.
    for sequence in 0..5u16 {
        ran.phone_b
            .send_to(
                &g711_rtp(0, 1 + sequence, 0x0B0B_0B0B, 0xB2),
                ran.engine_far,
            )
            .await
            .expect("callee");
    }
    let heard = tokio::time::timeout(
        Duration::from_millis(500),
        ran.phone_a.recv_from(&mut buffer),
    )
    .await;
    assert!(
        heard.is_ok(),
        "the symmetric callee is still heard from its NAT address on the standby"
    );
    // The latch adopted the callee's real source: it is what the engine now sends to, not the private
    // address it signalled.
    let far_endpoint = standby
        .calls
        .get("restore-mixed")
        .and_then(|call| call.far.map(|far| far.rtp.id))
        .expect("the restored call");
    assert_eq!(
        standby.datapath().latched_source(far_endpoint),
        Some(ran.phone_b.local_addr().expect("callee address")),
        "the callee is latched on its NAT address"
    );
    // Toward the caller: a stranger is dropped, the genuine caller reaches the latched callee.
    let stranger = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 4), 0))
        .await
        .expect("bind stranger");
    stranger
        .send_to(&g711_rtp(0, 40_000, 0x5555_5555, 0xA1), ran.engine_near)
        .await
        .expect("stranger");
    let dropped = tokio::time::timeout(
        Duration::from_millis(300),
        ran.phone_b.recv_from(&mut buffer),
    )
    .await;
    assert!(dropped.is_err(), "a stranger toward the caller is dropped");
    for sequence in 0..5u16 {
        ran.phone_a
            .send_to(
                &g711_rtp(0, 1 + sequence, 0x0A0A_0A0A, 0xA1),
                ran.engine_near,
            )
            .await
            .expect("caller");
    }
    let reached = tokio::time::timeout(
        Duration::from_millis(500),
        ran.phone_b.recv_from(&mut buffer),
    )
    .await;
    assert!(
        reached.is_ok(),
        "the caller reaches the latched callee at its real address"
    );
}
