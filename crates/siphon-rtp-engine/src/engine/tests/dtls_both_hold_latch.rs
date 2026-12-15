#![cfg(test)]

//! The reply latch of a bridge between two DTLS associations across a hold. Each leg not managed by
//! ICE latches its reply to the first authenticated source and SSRC (RFC 3550 §8, RFC 4961;
//! docs/security-and-nat.md §4 layer 3). The latch is the only thing that tells a party's own
//! stream from a second one that authenticates under the same association, so it must not reset
//! when the call moves into the actor and back: what the bridge learned goes into the actor, and
//! what the actor learned comes back to the bridge.
//!
//! The intruder sends from the party's own address on another port, under the party's own keys and
//! a new SSRC: it passes the address gate and authenticates, so only the latch can refuse it.

use super::dtls_both_hold::{dtls_both, DtlsBoth, Twin};
use super::secure_hold::*;
use super::*;

const INTRUDER_SSRC: u32 = 0x0D0D_0001;

/// A second transport on A's own address.
async fn intruder(both: &DtlsBoth) -> UdpSocket {
    UdpSocket::bind((both.addr_a.ip(), 0))
        .await
        .expect("bind intruder")
}

/// Send `count` frames from `socket` toward A's engine endpoint, sealed under A's own association
/// with [`INTRUDER_SSRC`].
async fn intrude(both: &mut DtlsBoth, socket: &UdpSocket, first: u16, count: u16) {
    for sequence in first..first + count {
        let packet = g711_rtp(0, sequence, INTRUDER_SSRC, LOUD);
        let sealed = both.rig.a.seal(&packet);
        socket
            .send_to(&sealed, both.rig.a.engine)
            .await
            .expect("intruder sends");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// B heard nothing under the intruder's SSRC, A and B still hear each other, and nothing was ever
/// sent to the intruder.
async fn assert_intruder_refused(both: &mut DtlsBoth, socket: &UdpSocket, heard_b: &Heard) {
    assert!(
        heard_b
            .media
            .iter()
            .all(|packet| packet.ssrc != INTRUDER_SSRC),
        "the intruder's stream does not reach B"
    );
    let (at_a, at_b) = both.rig.run(10, LOUD, None).await;
    assert!(!at_a.media.is_empty(), "A still hears B: {at_a:?}");
    assert!(!at_b.media.is_empty(), "B still hears A: {at_b:?}");
    assert_eq!(at_a.rejected + at_b.rejected, 0);
    let mut buffer = [0u8; 2048];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), socket.recv_from(&mut buffer))
            .await
            .is_err(),
        "the intruder is never replied to"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_bridge_keeps_refusing_a_second_source_the_bridge_had_latched_against() {
    // The bridge latched A before the hold. The first thing the actor hears from A's leg is a second
    // stream that authenticates: the latch the actor carries from the bridge refuses it, where a
    // fresh one would adopt it and send B's audio to it.
    let mut both = dtls_both("dtls-both-hold-latch-carry", Twin::Bridge).await;
    both.rig.warm_up().await;
    both.rig.run(4, LOUD, None).await;
    both.rig.hold().await.expect("held");
    let socket = intruder(&both).await;
    intrude(&mut both, &socket, 1, 5).await;
    let heard_b = both.rig.b.listen(Duration::from_millis(60)).await;
    assert_intruder_refused(&mut both, &socket, &heard_b).await;
    both.rig.release().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_released_bridge_keeps_refusing_a_second_source_the_actor_had_latched_against() {
    // Held before any media: the actor latches A, the bridge never did. The first thing the bridge
    // hears from A's leg after the release is a second stream that authenticates: the latch the
    // bridge takes back from the actor refuses it.
    let mut both = dtls_both("dtls-both-hold-latch-resume", Twin::Bridge).await;
    both.rig.hold().await.expect("held");
    both.rig.warm_up().await;
    both.rig.run(4, LOUD, None).await;
    both.rig.release().await;
    assert_eq!(both.rig.kind(), PipelineKind::DtlsBoth);
    let socket = intruder(&both).await;
    intrude(&mut both, &socket, 1, 5).await;
    let heard_b = both.rig.b.listen(Duration::from_millis(60)).await;
    assert_intruder_refused(&mut both, &socket, &heard_b).await;
}
