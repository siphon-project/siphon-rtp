//! DTLS-SRTP on both legs between two browsers behind NATs, on an ice-lite engine: each signals an
//! address nothing answers on (its `c=` and srflx candidate) and sends its checks, DTLS records and
//! media from its host candidate (RFC 8445 §7.3.1.3). Each leg has to follow the source its
//! nominating check validated (§7.3.1.5, §12.1.1): on the media actor, and on the crypto bridge, whose
//! flows read each leg's ICE-published destination per packet.

use super::*;

/// What the caller's and the callee's SDP name: TEST-NET-1 (RFC 5737), never reachable.
pub(super) const CALLER_SIGNALLED: &str = "192.0.2.10:40000";
pub(super) const CALLEE_SIGNALLED: &str = "192.0.2.11:40002";

/// `party`'s WebRTC SDP as a NATed browser presents it: `c=` and the m-line port on `signalled`,
/// which is also its srflx candidate, and its host candidate on the address it really sends from.
pub(super) fn natted_webrtc_sdp(
    party: &Party,
    signalled: &str,
    setup: &str,
    ice: Option<Ice>,
) -> String {
    let signalled: SocketAddr = signalled.parse().expect("signalled address");
    let real = party.address;
    webrtc_sdp(signalled, &party.certificate, setup, ice, "sendrecv").replace(
        &format!(
            "a=candidate:1 1 udp 2122260223 {} {} typ host\r\n",
            signalled.ip(),
            signalled.port()
        ),
        &format!(
            "a=candidate:1 1 udp 2122260223 {r_ip} {r_port} typ host\r\n\
             a=candidate:2 1 udp 1686052607 {s_ip} {s_port} typ srflx raddr {r_ip} rport {r_port}\r\n",
            r_ip = real.ip(),
            r_port = real.port(),
            s_ip = signalled.ip(),
            s_port = signalled.port(),
        ),
    )
}

async fn natted_browsers(twin: Twin) {
    let mut rig = rig(Shape {
        ice: true,
        nat: true,
        ..Shape::new("dtls-both-nat", twin)
    })
    .await;
    assert_eq!(rig.kind(), twin.kind());
    assert!(
        rig.answered_to_a.ice_ufrag.is_some() && rig.offered_to_b.ice_ufrag.is_some(),
        "both legs run ICE"
    );
    rig.handshake_caller().await;
    rig.handshake_callee().await;
    rig.assert_opus_both_ways().await;

    // A source no check validated injects nothing on either leg (RTPbleed), sealed under the
    // caller's own keys or not.
    let (stranger, _) = phone_at(Ipv4Addr::new(127, 0, 0, 9)).await;
    let mut encoder = encoder_for(&opus()).expect("opus encoder");
    for _ in 0..10u16 {
        let (_, sealed) = rig.caller.next_sealed(&mut encoder, 0x0BAD_0BAD);
        stranger
            .send_to(&sealed, rig.engine_near())
            .await
            .expect("send");
        stranger
            .send_to(&sealed, rig.engine_far())
            .await
            .expect("send");
    }
    assert!(
        receive_media(&rig.callee.socket, Duration::from_millis(300))
            .await
            .is_none(),
        "the stranger's media is not relayed to the callee"
    );
    assert!(
        receive_media(&rig.caller.socket, Duration::from_millis(300))
            .await
            .is_none(),
        "nor to the caller"
    );
    rig.assert_opus_both_ways().await;
}

#[test]
fn opus_crosses_both_ways_between_two_natted_browsers() {
    on_big_stack(natted_browsers(Twin::Media));
}

#[test]
fn opus_crosses_the_bridge_both_ways_between_two_natted_browsers() {
    on_big_stack(natted_browsers(Twin::Bridge));
}

async fn natted_ice_restart_while_held(twin: Twin) {
    // Both browsers sit behind NATs, and the call is held in the actor (a split) when A restarts ICE
    // (RFC 8445 §9: new ufrag and pwd) from the same host candidate. The DTLS associations are not
    // tied to the ICE session (RFC 8842 §5.5), so both are kept, the hold stays, and the actor follows
    // the source A's new nominating check validates (§7.3.1.5, §12.1.1). The release hands the bridge
    // both legs back, still on the sources the checks validated.
    let mut rig = rig(Shape {
        ice: true,
        nat: true,
        ..Shape::new("dtls-both-nat-held-restart", twin)
    })
    .await;
    rig.handshake_caller().await;
    rig.handshake_callee().await;
    rig.assert_opus_both_ways().await;
    rig.engine
        .hold_in_userspace(
            rig.call_id(),
            PromotionReason::WsSplit,
            PromoteMode::Processing,
        )
        .await
        .expect("held");
    rig.assert_opus_both_ways().await;

    let restarted = Ice {
        ufrag: "DDDD",
        pwd: "dddddddddddddddddddddddd",
    };
    let reoffer = reoffer_from(
        &rig.engine,
        rig.call_id(),
        "a",
        natted_webrtc_sdp(&rig.caller, CALLER_SIGNALLED, "actpass", Some(restarted)),
        ProfileFlags {
            ice: Some("force".into()),
            ..Default::default()
        },
    )
    .await;
    let toward_b = sdp::parse(&ok_sdp_text(&reoffer)).expect("re-offer toward B");
    let answered = answer_from_b(
        &rig.engine,
        rig.call_id(),
        natted_webrtc_sdp(
            &rig.callee,
            CALLEE_SIGNALLED,
            rig.shape.callee_setup,
            Some(CALLEE_ICE),
        ),
        rig.shape.answer_profile(),
    )
    .await;
    if twin == Twin::Bridge {
        assert!(
            rig.engine.is_secure_held(rig.call_id()),
            "the restart keeps the hold"
        );
        assert_eq!(rig.kind(), PipelineKind::DtlsBothMedia);
    } else {
        assert_eq!(rig.kind(), rig.expected());
    }
    assert_eq!(rig.engine.dtls_bridge().session_count(), 2);
    nominate(
        &rig.caller.socket,
        answered.remote_rtp,
        &answered,
        restarted.ufrag,
        3,
    )
    .await;
    nominate(
        &rig.callee.socket,
        toward_b.remote_rtp,
        &toward_b,
        CALLEE_ICE.ufrag,
        4,
    )
    .await;
    rig.answered_to_a = answered;
    rig.offered_to_b = toward_b;
    rig.assert_opus_both_ways().await;

    rig.engine
        .release_userspace_hold(rig.call_id(), PromotionReason::WsSplit)
        .await;
    assert_eq!(rig.kind(), rig.expected());
    assert_eq!(rig.engine.dtls_bridge().session_count(), 2);
    rig.assert_opus_both_ways().await;
}

#[test]
fn a_natted_ice_restart_while_the_bridge_is_held_keeps_both_associations() {
    on_big_stack(natted_ice_restart_while_held(Twin::Bridge));
}

#[test]
fn a_natted_ice_restart_while_the_media_twin_is_split_keeps_both_associations() {
    on_big_stack(natted_ice_restart_while_held(Twin::Media));
}
