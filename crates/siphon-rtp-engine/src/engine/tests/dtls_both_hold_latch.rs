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

/// A re-offers from `moved`, another port on its own address, keeping its certificate and so its
/// association (RFC 8842 §5.5), and B answers. A's phone itself goes on sending from its old port.
async fn move_a(both: &mut DtlsBoth, moved: &UdpSocket) {
    both.addr_a = moved.local_addr().expect("moved address");
    let reoffered = reoffer_from(
        &both.rig.engine,
        both.rig.call_id,
        "a",
        both.caller_sdp(&both.caller, "sendrecv"),
        ProfileFlags::default(),
    )
    .await;
    assert!(matches!(reoffered, CmdResult::Ok { .. }), "{reoffered:?}");
    let answered = both
        .rig
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: both.rig.call_id.into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: both.callee_sdp(&both.callee, "sendrecv"),
                profile: both.answer_profile.clone(),
                association: None,
            },
        )
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
}

/// A, held in the actor, re-offers from another port on the same address, keeping its certificate
/// and so its association (RFC 8842 §5.5). The old socket keeps sending its old stream for a
/// moment; it still authenticates. The rebuilt actor's latch starts barred against exactly that
/// transport (docs/security-and-nat.md §4 layer 3, "superseded"): the one it had latched, or the
/// one A signalled when nothing had latched yet. So A's stream from the new port, under a new SSRC,
/// latches and is heard.
async fn a_moved_party_is_not_captured_by_a_straggler(call_id: &'static str, latched: bool) {
    let mut both = dtls_both(call_id, Twin::Bridge).await;
    if latched {
        both.rig.warm_up().await;
        both.rig.run(4, LOUD, None).await;
    }
    both.rig.hold().await.expect("held");
    if latched {
        both.rig.run(4, LOUD, None).await;
    }
    let old_socket = both.rig.a.socket.clone();
    let moved = Arc::new(intruder(&both).await);
    move_a(&mut both, &moved).await;
    assert!(both.rig.engine.is_secure_held(both.rig.call_id));
    // The straggler: A's old stream, from A's old port, under A's own keys.
    for _ in 0..3 {
        both.rig.a.send_frame(LOUD, 0).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let straggled = both.rig.b.listen(Duration::from_millis(60)).await;
    assert!(
        straggled.media.is_empty(),
        "the old port's stragglers are barred: {straggled:?}"
    );
    // A now sends from its new port, a new stream.
    both.rig.a.socket = moved;
    both.rig.a.ssrc = 0x0A0A_0A0B;
    let (at_a, at_b) = both.rig.run(10, LOUD, None).await;
    assert!(!at_b.media.is_empty(), "B hears A's new stream: {at_b:?}");
    assert!(
        !at_a.media.is_empty(),
        "A hears B at its new port: {at_a:?}"
    );
    assert_eq!(at_a.rejected + at_b.rejected, 0);
    let mut buffer = [0u8; 2048];
    while let Ok(Ok(_)) =
        tokio::time::timeout(Duration::from_millis(50), old_socket.recv_from(&mut buffer)).await
    {
    }
    assert!(
        tokio::time::timeout(
            Duration::from_millis(100),
            old_socket.recv_from(&mut buffer)
        )
        .await
        .is_err(),
        "nothing is sent to the old port any more"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_party_moved_by_a_reoffer_is_not_captured_by_a_straggler_from_its_latched_port() {
    a_moved_party_is_not_captured_by_a_straggler("dtls-both-hold-latch-moved", true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_party_held_before_any_media_and_moved_is_not_captured_by_its_signalled_port() {
    a_moved_party_is_not_captured_by_a_straggler("dtls-both-hold-latch-moved-early", false).await;
}

/// Seat A in `room`.
async fn seat_a(both: &DtlsBoth, room: &str) {
    let seated = both
        .rig
        .engine
        .handle(
            CLIENT,
            Command::ConferenceSeat {
                call_id: both.rig.call_id.into(),
                from_tag: "a".into(),
                conference_id: room.into(),
                role: siphon_rtp_proto::ConferenceRole::Talker,
                dtmf: siphon_rtp_proto::ConferenceDtmf::Events,
            },
        )
        .await;
    assert!(matches!(seated, CmdResult::Ok { .. }), "{seated:?}");
}

/// The bridge latched A before the seat (and, with `reseat`, the room did before A left it and was
/// seated again). The first thing the room hears on A's leg is a second stream that authenticates
/// under A's association: the latch the seat carries refuses it, so the room keeps hearing A and
/// keeps sending to A.
async fn a_seat_keeps_the_latch(call_id: &'static str, reseat: bool) {
    let mut both = dtls_both(call_id, Twin::Bridge).await;
    both.rig.warm_up().await;
    both.rig.run(4, LOUD, None).await;
    seat_a(&both, "room-latch").await;
    if reseat {
        for _ in 0..5 {
            both.rig.a.send_frame(LOUD, 0).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let left = both
            .rig
            .engine
            .handle(
                CLIENT,
                Command::ConferenceLeave {
                    conference_id: "room-latch".into(),
                    from_tag: "a".into(),
                },
            )
            .await;
        assert!(matches!(left, CmdResult::Ok { .. }), "{left:?}");
        seat_a(&both, "room-latch").await;
    }
    let (joiner, joiner_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 4)).await;
    let joined = both
        .rig
        .engine
        .handle(
            CLIENT,
            Command::ConferenceJoin {
                conference_id: "room-latch".into(),
                from_tag: "joiner".into(),
                sdp: sdp_for(joiner_addr, true),
                role: siphon_rtp_proto::ConferenceRole::Talker,
                profile: ProfileFlags::default(),
                dtmf: siphon_rtp_proto::ConferenceDtmf::Events,
            },
        )
        .await;
    let engine_joiner = sdp::parse(&ok_sdp_text(&joined))
        .expect("join answer")
        .remote_rtp;
    let mut joiner_phone = Phone::new(Arc::new(joiner), engine_joiner, None, 0x0C0C_0C0C);
    let socket = intruder(&both).await;
    intrude(&mut both, &socket, 1, 5).await;
    let (mut heard_a, mut heard_joiner) = (Heard::default(), Heard::default());
    for _ in 0..40 {
        both.rig.a.send_frame(LOUD, 0).await;
        joiner_phone.send_frame(LOUD, 0).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        heard_a.absorb(both.rig.a.listen(Duration::from_millis(1)).await);
        heard_joiner.absorb(joiner_phone.listen(Duration::from_millis(1)).await);
    }
    assert!(!heard_a.media.is_empty(), "the room keeps sending to A");
    assert_eq!(heard_a.rejected, 0, "{}", heard_a.describe_rejections());
    assert!(!heard_joiner.media.is_empty(), "the joiner hears the room");
    let mut buffer = [0u8; 2048];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), socket.recv_from(&mut buffer))
            .await
            .is_err(),
        "the room never replies to the intruder"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_seated_party_keeps_the_latch_its_call_had_learned() {
    a_seat_keeps_the_latch("dtls-both-seat-latch", false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_party_seated_again_after_leaving_keeps_the_latch_its_seat_had_learned() {
    a_seat_keeps_the_latch("dtls-both-reseat-latch", true).await;
}

/// The logical ticks after which a bar set now has run out (one tick is 20 ms on the loopback
/// datapath's microsecond clock).
fn bar_ticks() -> u64 {
    crate::reply_latch::SUPERSEDED_BAR_MICROS / 20_000
}

/// Send three frames from A's phone and return what B heard of them.
async fn a_sends_a_few(both: &mut DtlsBoth) -> Heard {
    for _ in 0..3 {
        both.rig.a.send_frame(LOUD, 0).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    both.rig.b.listen(Duration::from_millis(60)).await
}

/// A and B hear each other on A's phone as it is, with nothing rejected.
async fn assert_both_heard(both: &mut DtlsBoth, context: &str) {
    let (at_a, at_b) = both.rig.run(10, LOUD, None).await;
    assert!(!at_b.media.is_empty(), "B hears A {context}: {at_b:?}");
    assert!(!at_a.media.is_empty(), "A hears B {context}: {at_a:?}");
    assert_eq!(at_a.rejected + at_b.rejected, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_party_that_moved_but_stays_on_its_old_port_is_heard_once_the_bar_runs_out() {
    // Held before any media, A re-offers a new port and goes on sending only from the one it
    // signalled before. Inside the bar's window that is a straggler; after it, it is A, and a bar
    // that never lifted would leave A mute for the rest of the call (docs/security-and-nat.md §4
    // layer 3, "superseded").
    let mut both = dtls_both("dtls-both-hold-latch-stays", Twin::Bridge).await;
    both.rig.hold().await.expect("held");
    let moved = intruder(&both).await;
    move_a(&mut both, &moved).await;
    assert!(both.rig.engine.is_secure_held(both.rig.call_id));
    let barred = a_sends_a_few(&mut both).await;
    assert!(
        barred.media.is_empty(),
        "inside the window the old port is barred: {barred:?}"
    );
    both.rig.engine.datapath().advance_clock(bar_ticks());
    assert_both_heard(&mut both, "from the port A stayed on").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bar_carried_into_a_hold_keeps_the_deadline_its_move_set() {
    // The bridge latched A, then A re-offered a new port: the bridge bars the old one from that
    // moment. Carried into the actor by a hold, the bar runs out when it would have on the bridge;
    // a hold that restarted the window would keep A, still on its old port, mute for longer.
    let mut both = dtls_both("dtls-both-hold-latch-deadline", Twin::Bridge).await;
    both.rig.warm_up().await;
    both.rig.run(4, LOUD, None).await;
    let moved = intruder(&both).await;
    move_a(&mut both, &moved).await;
    assert!(!both.rig.engine.is_secure_held(both.rig.call_id));
    let early = bar_ticks() * 3 / 4;
    both.rig.engine.datapath().advance_clock(early);
    let barred = a_sends_a_few(&mut both).await;
    assert!(
        barred.media.is_empty(),
        "inside the window the bridge bars the old port: {barred:?}"
    );
    both.rig.hold().await.expect("held");
    both.rig
        .engine
        .datapath()
        .advance_clock(bar_ticks() - early + 1);
    assert_both_heard(&mut both, "once the bar set by the move ran out").await;
    both.rig.release().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bar_set_while_held_survives_a_release_before_any_new_media() {
    // Held before any RTP, A re-offers a new port keeping its keys: the actor bars the port A
    // signalled before. Released before A sends again, the bridge takes that bar over with its
    // deadline, so a straggler from the old port inside the window cannot take the empty latch
    // and lock A's new stream out (docs/security-and-nat.md §4 layer 3, "superseded").
    let mut both = dtls_both("dtls-both-hold-latch-bar-release", Twin::Bridge).await;
    both.rig.hold().await.expect("held");
    let moved = Arc::new(intruder(&both).await);
    move_a(&mut both, &moved).await;
    assert!(both.rig.engine.is_secure_held(both.rig.call_id));
    both.rig.release().await;
    assert_eq!(both.rig.kind(), PipelineKind::DtlsBoth);
    let straggled = a_sends_a_few(&mut both).await;
    assert!(
        straggled.media.is_empty(),
        "the old port is still barred on the bridge: {straggled:?}"
    );
    both.rig.a.socket = moved;
    both.rig.a.ssrc = 0x0A0A_0A0B;
    assert_both_heard(&mut both, "from A's new port").await;
}
