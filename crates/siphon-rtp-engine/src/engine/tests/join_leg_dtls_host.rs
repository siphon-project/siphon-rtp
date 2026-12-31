#![cfg(test)]

//! What a DTLS-SRTP host's own take-over needs, settled before the join commits: a host that is a
//! two-leg crypto bridge is moved into the decoding actor only after the lender has been surrendered,
//! so every reason that move can refuse for is checked while both calls still relay as they did
//! (`join_leg/plan.rs`). A join refused for one changes nothing.

use super::dtls_both_hold::{dtls_both_on, dtls_both_on_keyed, CallerIce, Twin};
use super::dtls_sdes_transcrypt::on_big_stack;
use super::ice_lite_local::lite_engine;
use super::join_leg::{dtls_browser, dtls_browser_offered};
use super::join_leg::{BROWSER_CALL, BROWSER_TAG};
use super::join_leg_dtls_both::phone_and_browser_talk;
use super::secure_hold::{engine_with_dispatcher, Phone, LOUD};
use super::*;
use crate::engine::join_leg::JoinRole;

const HOST_CALL: &str = "bridge-host";

/// `from`'s frames reach `to`, decrypted under `to`'s own context.
async fn crosses(from: &mut Phone, to: &mut Phone) -> bool {
    for _ in 0..40 {
        from.send_frame(LOUD, 0).await;
        let heard = to.listen(Duration::from_millis(40)).await;
        if heard
            .media
            .iter()
            .any(|packet| packet.payload.iter().any(|&byte| ((!byte >> 4) & 7) >= 4))
        {
            return true;
        }
    }
    false
}

/// A two-leg call bridged between two DTLS associations whose B browser has not connected yet: the
/// join of its A leg is refused `join-leg-dtls-pending` before the lender is surrendered (the move
/// into the actor the host needs would otherwise fail after it), both calls relay as they did, B's
/// handshake still completes afterwards, the two parties talk across the bridge, and the same join
/// then goes through.
#[test]
fn a_bridge_host_whose_released_leg_has_not_keyed_is_refused_by_name_and_keeps_relaying() {
    on_big_stack(async {
        let engine = lite_engine();
        engine.set_dtls_key_wait(Duration::from_millis(400));
        let (mut both, pending) =
            dtls_both_on_keyed(engine, HOST_CALL, Twin::Bridge, None, false).await;
        let (lender, mut lender_leg, lender_media, _, _) =
            dtls_browser(&both.rig.engine, BROWSER_CALL, BROWSER_TAG).await;
        let join = Command::JoinLeg {
            call_id: HOST_CALL.into(),
            from_tag: "a".into(),
            leg: siphon_rtp_proto::JoinedLeg {
                call_id: BROWSER_CALL.into(),
                from_tag: BROWSER_TAG.into(),
            },
        };
        let refused = both.rig.engine.handle(CLIENT, join.clone()).await;
        assert!(
            matches!(&refused, CmdResult::Error { reason } if reason.contains("join-leg-dtls-pending")),
            "{refused:?}"
        );
        {
            let host = both.rig.engine.calls.get(HOST_CALL).expect("host");
            assert_eq!(host.pipeline, PipelineKind::DtlsBoth, "still on its bridge");
            assert!(host.far.is_some(), "both legs are still the call's");
            let lent = both.rig.engine.calls.get(BROWSER_CALL).expect("lender");
            assert_eq!(
                lent.pipeline,
                PipelineKind::Media,
                "the lender is untouched"
            );
        }
        assert!(!both.rig.engine.media().is_media_call(HOST_CALL));
        assert!(both.rig.engine.joins.is_empty());
        // The browser connects late; the bridge carries audio both ways under the two associations.
        both.key_b(pending).await;
        assert!(
            crosses(&mut both.rig.a, &mut both.rig.b).await,
            "A reaches B across the bridge"
        );
        assert!(
            crosses(&mut both.rig.b, &mut both.rig.a).await,
            "B reaches A across the bridge"
        );
        // And the join the refusal held back goes through, the lender's association intact.
        let joined = both.rig.engine.handle(CLIENT, join).await;
        assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
        let (at_phone, at_browser, records) = phone_and_browser_talk(
            &mut both.rig.a,
            false,
            &lender,
            &mut lender_leg,
            lender_media,
            100,
        )
        .await;
        assert!(at_phone && at_browser, "({at_phone}, {at_browser})");
        assert_eq!(records, 0, "no handshake on the way");
    });
}

/// A two-leg call whose caller (a) runs ICE and whose callee (b) does not: a join that keeps b
/// releases the ICE caller, so what the collapsed call is left with must not wait for an ICE
/// selection nobody will make (RFC 8445 §12: only a leg that runs ICE waits for one). After the unjoin
/// the kept callee is sent the call's own stream (comfort noise while nobody speaks).
///
/// The call's source posture (`caller_source_posture`) is not restated by the collapse and need not
/// be: only a single-leg call the engine answered itself carries the ICE posture, and `offer_far`
/// refuses to grow such a call into a relay, so a two-leg host never has it to carry over.
#[test]
fn a_host_whose_released_caller_ran_ice_sends_its_kept_callee_media_after_the_unjoin() {
    on_big_stack(async {
        let mut both = dtls_both_on(
            engine_with_dispatcher(),
            "ice-caller-host",
            Twin::Bridge,
            Some(CallerIce {
                ufrag: "AAAA",
                pwd: "aaaaaaaaaaaaaaaaaaaaaaaa",
            }),
        )
        .await;
        let (lender, mut lender_leg, lender_media, _, _) =
            dtls_browser(&both.rig.engine, BROWSER_CALL, BROWSER_TAG).await;
        let command = |join: bool| {
            if join {
                Command::JoinLeg {
                    call_id: "ice-caller-host".into(),
                    from_tag: "b".into(),
                    leg: siphon_rtp_proto::JoinedLeg {
                        call_id: BROWSER_CALL.into(),
                        from_tag: BROWSER_TAG.into(),
                    },
                }
            } else {
                Command::UnjoinLeg {
                    call_id: "ice-caller-host".into(),
                    from_tag: "b".into(),
                }
            }
        };
        let joined = both.rig.engine.handle(CLIENT, command(true)).await;
        assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
        let (at_callee, at_browser, _) = phone_and_browser_talk(
            &mut both.rig.b,
            false,
            &lender,
            &mut lender_leg,
            lender_media,
            100,
        )
        .await;
        assert!(at_callee && at_browser, "({at_callee}, {at_browser})");
        // The relay's own stream toward the callee: what it sends while the browser talks.
        let mut encoder =
            siphon_rtp_codec::factory::encoder_for(&super::dtls_both::opus()).expect("encoder");
        for tick in 0..10u16 {
            let packet = super::join_leg::opus_frame(
                &mut encoder,
                500 + tick,
                super::join_leg::BROWSER_SSRC,
                true,
            );
            let mut sealed = Vec::new();
            lender_leg.protect(&packet, &mut sealed).expect("seal");
            lender
                .reflexive
                .send_to(&sealed, lender_media)
                .await
                .expect("browser sends");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let relayed = both.rig.b.listen(Duration::from_millis(300)).await;
        let relay_streams: std::collections::HashSet<u32> =
            relayed.media.iter().map(|packet| packet.ssrc).collect();
        assert!(
            !relay_streams.is_empty(),
            "the relay sends the callee its stream"
        );
        let unjoined = both.rig.engine.handle(CLIENT, command(false)).await;
        assert!(matches!(unjoined, CmdResult::Ok { .. }), "{unjoined:?}");
        // What the relay had in flight is read and dropped; what follows is the restored call's own
        // stream, which a relay's frames cannot be mistaken for by their SSRC.
        let _ = both.rig.b.listen(Duration::from_millis(300)).await;
        let heard = both.rig.b.listen(Duration::from_millis(1500)).await;
        assert!(
            heard
                .media
                .iter()
                .any(|packet| !relay_streams.contains(&packet.ssrc)),
            "the collapsed host sends its callee nothing of its own: its egress waits for an ICE \
             selection on a leg that runs no ICE (heard {} frames, all the relay's)",
            heard.media.len()
        );
    });
}

/// The refusals a host's own take-over has, asked directly while the call still relays (a join asks
/// them after its key wait, so the wait refuses first on an unkeyed leg and these are never what the
/// command answers; they are the guard for a key that goes away between the two).
#[test]
fn a_bridge_host_with_an_unkeyed_leg_is_refused_by_its_take_over_check_and_a_keyed_one_is_not() {
    on_big_stack(async {
        let engine = lite_engine();
        let (mut both, pending) =
            dtls_both_on_keyed(engine, HOST_CALL, Twin::Bridge, None, false).await;
        {
            let engine = &both.rig.engine;
            let host = engine
                .read_join_leg(CLIENT, HOST_CALL, "a", JoinRole::Host)
                .map_err(|result| format!("{result:?}"))
                .expect("the host reads");
            let (token, reason) = engine
                .host_takeover_refusal(&host)
                .expect("an unkeyed released leg refuses the take-over");
            assert_eq!(token, "dtls-pending", "{reason}");
            assert!(reason.contains("handshake"), "{reason}");
            let unknown = engine
                .dtls_both_join_refusal("no-such-call")
                .expect("a call that is not there");
            assert_eq!(unknown.0, "busy", "{}", unknown.1);
        }
        both.key_b(pending).await;
        let engine = &both.rig.engine;
        let host = engine
            .read_join_leg(CLIENT, HOST_CALL, "a", JoinRole::Host)
            .map_err(|result| format!("{result:?}"))
            .expect("the host reads");
        assert_eq!(
            engine.host_takeover_refusal(&host),
            None,
            "both associations keyed: nothing refuses"
        );
    });
}

/// A plain caller toward a DTLS callee that has not connected: the kept DTLS leg's own key is what
/// is missing, so its take-over check names the same token.
#[test]
fn a_dtls_kept_leg_that_has_not_keyed_is_refused_dtls_pending_by_its_take_over_check() {
    on_big_stack(async {
        let engine = lite_engine();
        let (phone_a, addr_a) = super::phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (phone_b, addr_b) = super::phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let certificate = siphon_rtp_dtls::DtlsCertificate::generate().expect("certificate");
        offer_from_a(
            &engine,
            HOST_CALL,
            sdp_for(addr_a, true),
            ProfileFlags {
                transport_protocol: Some("UDP/TLS/RTP/SAVPF".into()),
                ..Default::default()
            },
        )
        .await;
        answer_from_b(
            &engine,
            HOST_CALL,
            dtls_answer_sdp(addr_b, 0, "PCMU", &certificate, sdp::Setup::Active),
            ProfileFlags::default(),
        )
        .await;
        assert_eq!(
            engine.calls.get(HOST_CALL).expect("call").pipeline,
            PipelineKind::Dtls
        );
        let host = engine
            .read_join_leg(CLIENT, HOST_CALL, "b", JoinRole::Host)
            .map_err(|result| format!("{result:?}"))
            .expect("the host reads");
        let (token, reason) = engine
            .host_takeover_refusal(&host)
            .expect("an unkeyed kept leg refuses");
        assert_eq!(token, "dtls-pending", "{reason}");
        assert!(reason.contains("handshake"), "{reason}");
        drop((phone_a, phone_b));
    });
}

/// Every DTLS leg a join depends on shares ONE key wait (the single-leg bound, not one per leg): a
/// lender that keys at 60 % of it leaves a host's released leg the remaining 40 %, and a leg that
/// never keys refuses the join at the bound, not at twice it.
#[test]
fn a_join_waits_one_key_budget_for_all_its_legs() {
    on_big_stack(async {
        let bound = Duration::from_millis(1500);
        let engine = lite_engine();
        engine.set_dtls_key_wait(bound);
        // The host's B leg never connects; the lender connects at 60 % of the wait.
        let (both, _pending) =
            dtls_both_on_keyed(engine, HOST_CALL, Twin::Bridge, None, false).await;
        let pending_lender =
            dtls_browser_offered(&both.rig.engine, BROWSER_CALL, BROWSER_TAG).await;
        pending_lender.validate_ice().await;
        let join = Command::JoinLeg {
            call_id: HOST_CALL.into(),
            from_tag: "a".into(),
            leg: siphon_rtp_proto::JoinedLeg {
                call_id: BROWSER_CALL.into(),
                from_tag: BROWSER_TAG.into(),
            },
        };
        let started = std::time::Instant::now();
        let (refused, _lender) = tokio::join!(both.rig.engine.handle(CLIENT, join), async {
            tokio::time::sleep(bound * 6 / 10).await;
            pending_lender.key().await
        });
        let elapsed = started.elapsed();
        assert!(
            matches!(&refused, CmdResult::Error { reason } if reason.contains("join-leg-dtls-pending")),
            "{refused:?}"
        );
        // Per leg it would be 0.6 + 1.0 = 1.6 bounds.
        assert!(
            elapsed >= bound && elapsed < bound * 14 / 10,
            "refused after {elapsed:?}, one {bound:?} budget in all"
        );
    });
}
