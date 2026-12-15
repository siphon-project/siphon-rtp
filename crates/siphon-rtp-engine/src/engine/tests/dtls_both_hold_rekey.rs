#![cfg(test)]

//! A party of a bridge between two DTLS associations that re-keys around a hold: it presents a new
//! `a=tls-id` on the same certificate (a new association, RFC 8842 §3.1), handshakes again and
//! restarts its stream at sequence 1, inside the reorder tolerance of its old numbering. The kept
//! peer must hear one stream: the same SSRC, a contiguous sequence (RFC 3550 §7.1), every datagram
//! decrypting under its own unchanged context (no rollover slip, RFC 3711 §3.3.1) and every frame
//! the re-keyed party sends on its new association delivered.
//!
//! The release rebuilds each guarded egress track at the actor's next position with no incoming
//! state, which is exactly what a re-keyed leg's track is reset to: these tests pin that the
//! rebuilt track carries a re-key made while held (the new association keys the actor, the release
//! then hands it back) and one made right after the release, inside 64 packets.

use super::dtls_both_hold::{dtls_both, DtlsBoth, Twin};
use super::secure_hold::*;
use super::*;
use siphon_rtp_dtls::DtlsRole;

/// Frames the re-keyed party sends on its new association, every one of which must be heard.
const AFTER_REKEY: usize = 20;

/// When the re-key happens relative to the hold.
#[derive(Clone, Copy, PartialEq, Eq)]
enum When {
    /// While the call is held: the re-key ends the hold, which goes back to the bridge first.
    WhileHeld,
    /// Right after the release, a few frames on the bridge in between.
    AfterRelease,
}

/// A frame each way through the call, `frames` times, each phone's arrivals added to its log.
async fn talk_both(both: &mut DtlsBoth, frames: usize, at: &mut (Heard, Heard)) {
    let (heard_a, heard_b) = both.rig.run(frames, LOUD, None).await;
    at.0.absorb(heard_a);
    at.1.absorb(heard_b);
}

/// `heard` is one stream of one SSRC, gap-free in sequence, all of it decrypted.
fn assert_continuous(heard: &Heard, who: &str) {
    assert_eq!(
        heard.rejected,
        0,
        "{who}: every datagram decrypts under the kept context; refused:\n{}",
        heard.describe_rejections()
    );
    let first = heard.media.first().expect("heard media");
    for pair in heard.media.windows(2) {
        assert_eq!(pair[1].ssrc, first.ssrc, "{who}: one SSRC throughout");
        assert_eq!(
            pair[1].sequence,
            pair[0].sequence.wrapping_add(1),
            "{who}: the sequence never jumps or repeats: {pair:?}"
        );
    }
}

async fn a_rekeyed_party_restarting_at_one_is_heard_as_one_stream(
    call_id: &'static str,
    rekeyed: &str,
    when: When,
) {
    let mut both = dtls_both(call_id, Twin::Bridge).await;
    // Both parties number from 1, so a restart at 1 lands inside 64 of the old numbering.
    both.rig.a.next_sequence = 1;
    both.rig.b.next_sequence = 1;
    both.rig.warm_up().await;
    let mut at = (Heard::default(), Heard::default());
    talk_both(&mut both, 4, &mut at).await;
    both.rig.hold().await.expect("held");
    talk_both(&mut both, 4, &mut at).await;
    if when == When::AfterRelease {
        both.rig.release().await;
        assert_eq!(both.rig.kind(), PipelineKind::DtlsBoth);
        talk_both(&mut both, 3, &mut at).await;
    }
    let old_last = if rekeyed == "a" {
        both.rig.a.next_sequence
    } else {
        both.rig.b.next_sequence
    };
    assert!(
        old_last < 64,
        "the restart at 1 falls inside the reorder tolerance ({old_last})"
    );

    // The re-keyed party presents a new `a=tls-id` on the same certificate and fingerprint.
    const TLS_ID: &str = "a=tls-id:rekeyedPartyTlsId0123456789\r\n";
    let mut offer = both.caller_sdp(&both.caller, "sendrecv");
    let mut answer = both.callee_sdp(&both.callee, "sendrecv");
    if rekeyed == "a" {
        offer.push_str(TLS_ID);
    } else {
        answer.push_str(TLS_ID);
    }
    let reoffered = reoffer_from(
        &both.rig.engine,
        call_id,
        "a",
        offer,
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
                call_id: call_id.into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: answer,
                profile: both.answer_profile.clone(),
                association: None,
            },
        )
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    // A new `a=tls-id` on the same certificate keeps the hold: the install retires the association
    // and the new handshake keys the actor (a new certificate instead ends the hold first).
    assert_eq!(
        both.rig.engine.is_secure_held(call_id),
        when == When::WhileHeld
    );

    // The re-keyed party handshakes again in the role it had (A the server, B the client) and
    // restarts its stream at 1 under the new keys, on the same SSRC.
    let fingerprint = both
        .rig
        .engine
        .engine_fingerprint()
        .expect("engine fingerprint");
    let (phone, certificate, role) = if rekeyed == "a" {
        (&mut both.rig.a, &both.caller, DtlsRole::Server)
    } else {
        (&mut both.rig.b, &both.callee, DtlsRole::Client)
    };
    let fresh = drive_peer_dtls(
        phone.socket.clone(),
        phone.engine,
        certificate,
        &fingerprint,
        role,
        false,
    )
    .await;
    phone.leg = Some(fresh);
    phone.next_sequence = 1;
    // The peer's side of the handshake can finish before the engine's (A, the DTLS server, sends
    // its last flight and is done): a datagram that beats the engine's own completion has no key to
    // open or seal it under (RFC 5764 §4.2). The stream is judged from the engine's keying on.
    let endpoint = {
        let call = both.rig.engine.calls.get(call_id).expect("call");
        if rekeyed == "a" {
            call.near.rtp.id
        } else {
            call.far.expect("answered").rtp.id
        }
    };
    let keyed = both
        .rig
        .engine
        .dtls_bridge()
        .wait_for_key(endpoint, Duration::from_secs(2))
        .await;
    assert!(
        matches!(keyed, crate::dtls_bridge::KeyWait::Keyed),
        "the new association keys the engine: {keyed:?}"
    );
    assert_eq!(both.rig.engine.dtls_bridge().session_count(), 2);

    let before = if rekeyed == "a" {
        at.1.media.len()
    } else {
        at.0.media.len()
    };
    let mut sent = AFTER_REKEY;
    if when == When::WhileHeld {
        talk_both(&mut both, 4, &mut at).await;
        sent += 4;
        both.rig.release().await;
    }
    assert_eq!(both.rig.kind(), PipelineKind::DtlsBoth);
    talk_both(&mut both, AFTER_REKEY, &mut at).await;
    let (kept, who) = if rekeyed == "a" {
        (&at.1, "B hears re-keyed A")
    } else {
        (&at.0, "A hears re-keyed B")
    };
    assert_eq!(
        kept.media.len() - before,
        sent,
        "{who}: every frame on the new association is delivered"
    );
    assert_continuous(kept, who);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_callee_rekeying_while_held_is_heard_by_the_kept_caller_as_one_stream() {
    a_rekeyed_party_restarting_at_one_is_heard_as_one_stream(
        "dtls-both-held-rekey-b",
        "b",
        When::WhileHeld,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_rekeying_while_held_is_heard_by_the_kept_callee_as_one_stream() {
    a_rekeyed_party_restarting_at_one_is_heard_as_one_stream(
        "dtls-both-held-rekey-a",
        "a",
        When::WhileHeld,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_callee_rekeying_right_after_the_release_is_heard_by_the_kept_caller_as_one_stream() {
    a_rekeyed_party_restarting_at_one_is_heard_as_one_stream(
        "dtls-both-released-rekey-b",
        "b",
        When::AfterRelease,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_rekeying_right_after_the_release_is_heard_by_the_kept_callee_as_one_stream() {
    a_rekeyed_party_restarting_at_one_is_heard_as_one_stream(
        "dtls-both-released-rekey-a",
        "a",
        When::AfterRelease,
    )
    .await;
}

/// Send five frames toward `phone`'s engine endpoint from another port of `phone`'s own address,
/// sealed under `phone`'s association with a new SSRC.
async fn intrude(phone: &mut Phone, ssrc: u32) -> UdpSocket {
    let ip = phone.socket.local_addr().expect("phone address").ip();
    let socket = UdpSocket::bind((ip, 0)).await.expect("bind intruder");
    for sequence in 1..6u16 {
        let sealed = phone.seal(&g711_rtp(0, sequence, ssrc, LOUD));
        socket
            .send_to(&sealed, phone.engine)
            .await
            .expect("intruder sends");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    socket
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_parties_rekeying_while_held_relay_latched_after_the_release() {
    // Both parties present a new `a=tls-id` while the actor holds the call: the answer retires both
    // associations before either replacement registers. Each leg still comes back from the release
    // latched, so a second stream from another port of either party's address is dropped on both
    // legs (docs/security-and-nat.md §4 layer 3).
    let call_id = "dtls-both-held-rekey-both";
    let mut both = dtls_both(call_id, Twin::Bridge).await;
    both.rig.warm_up().await;
    both.rig.run(4, LOUD, None).await;
    both.rig.hold().await.expect("held");
    let mut offer = both.caller_sdp(&both.caller, "sendrecv");
    offer.push_str("a=tls-id:rekeyedCallerTlsId0123456789\r\n");
    let mut answer = both.callee_sdp(&both.callee, "sendrecv");
    answer.push_str("a=tls-id:rekeyedCalleeTlsId0123456789\r\n");
    let reoffered = reoffer_from(
        &both.rig.engine,
        call_id,
        "a",
        offer,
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
                call_id: call_id.into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: answer,
                profile: both.answer_profile.clone(),
                association: None,
            },
        )
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    assert!(both.rig.engine.is_secure_held(call_id));
    let fingerprint = both
        .rig
        .engine
        .engine_fingerprint()
        .expect("engine fingerprint");
    let (near, far) = {
        let call = both.rig.engine.calls.get(call_id).expect("call");
        (call.near.rtp.id, call.far.expect("answered").rtp.id)
    };
    for (rekeyed, endpoint) in [("a", near), ("b", far)] {
        let (phone, certificate, role) = if rekeyed == "a" {
            (&mut both.rig.a, &both.caller, DtlsRole::Server)
        } else {
            (&mut both.rig.b, &both.callee, DtlsRole::Client)
        };
        let fresh = drive_peer_dtls(
            phone.socket.clone(),
            phone.engine,
            certificate,
            &fingerprint,
            role,
            false,
        )
        .await;
        phone.leg = Some(fresh);
        let keyed = both
            .rig
            .engine
            .dtls_bridge()
            .wait_for_key(endpoint, Duration::from_secs(2))
            .await;
        assert!(
            matches!(keyed, crate::dtls_bridge::KeyWait::Keyed),
            "{rekeyed}: the new association keys the engine: {keyed:?}"
        );
    }
    both.rig.release().await;
    assert_eq!(both.rig.kind(), PipelineKind::DtlsBoth);
    let (at_a, at_b) = both.rig.run(10, LOUD, None).await;
    assert!(!at_a.media.is_empty() && !at_b.media.is_empty());
    for endpoint in [near, far] {
        assert!(
            both.rig
                .engine
                .dtls_bridge()
                .latched_source(endpoint)
                .is_some(),
            "{endpoint:?}: the leg relays latched"
        );
    }
    let intruder_a = intrude(&mut both.rig.a, 0x0D0D_000A).await;
    let intruder_b = intrude(&mut both.rig.b, 0x0D0D_000B).await;
    let heard_b = both.rig.b.listen(Duration::from_millis(60)).await;
    let heard_a = both.rig.a.listen(Duration::from_millis(60)).await;
    assert!(
        heard_b
            .media
            .iter()
            .all(|packet| packet.ssrc != 0x0D0D_000A),
        "A's leg drops the second stream"
    );
    assert!(
        heard_a
            .media
            .iter()
            .all(|packet| packet.ssrc != 0x0D0D_000B),
        "B's leg drops the second stream"
    );
    // Media both ways after the intrusions: it still reaches the parties, and none of it, nor
    // anything else, goes to an intruder (a reply steered there is queued on its socket by now).
    let (after_a, after_b) = both.rig.run(10, LOUD, None).await;
    assert!(!after_a.media.is_empty(), "A still hears B: {after_a:?}");
    assert!(!after_b.media.is_empty(), "B still hears A: {after_b:?}");
    assert_eq!(after_a.rejected + after_b.rejected, 0);
    let mut buffer = [0u8; 2048];
    for (who, socket) in [("A's", &intruder_a), ("B's", &intruder_b)] {
        assert!(
            tokio::time::timeout(Duration::from_millis(100), socket.recv_from(&mut buffer))
                .await
                .is_err(),
            "{who} intruder is never replied to"
        );
    }
}
