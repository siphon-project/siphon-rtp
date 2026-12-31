#![cfg(test)]

//! `join_leg`'s refusals: each is a named token, answered before anything changes, and a refused or
//! failed join leaves both calls relaying as they did.

use super::dtls_sdes_transcrypt::on_big_stack;
use super::ice_lite_local::{bound_on, datagrams_within};
use super::join_leg::{
    join_command, rig, two_leg_rig, HostKeying, Rig, BROWSER_CALL, BROWSER_TAG, CALLEE_TAG,
    CALLER_CALL, CALLER_TAG,
};
use super::*;
use siphon_rtp_proto::JoinedLeg;

fn reason_of(result: CmdResult) -> String {
    match result {
        CmdResult::Error { reason } => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn join(host: &str, host_tag: &str, lender: &str, lender_tag: &str) -> Command {
    Command::JoinLeg {
        call_id: host.into(),
        from_tag: host_tag.into(),
        leg: JoinedLeg {
            call_id: lender.into(),
            from_tag: lender_tag.into(),
        },
    }
}

/// A third, plain single-leg call the engine answered itself. The socket is kept alive by the caller.
async fn plain_call(engine: &Engine<UdpLoopbackDatapath>, call_id: &str, octet: u8) -> UdpSocket {
    let (socket, address) = bound_on(octet).await;
    let result = engine
        .handle(
            CLIENT,
            Command::AnswerLocal {
                call_id: call_id.into(),
                from_tag: format!("{call_id}-tag"),
                sdp: sdp_for(address, true),
                profile: Default::default(),
            },
        )
        .await;
    assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
    socket
}

/// What a refusal must not have changed: both calls' pipelines, and no join recorded.
fn untouched(rig: &Rig, before: (PipelineKind, PipelineKind)) {
    assert_eq!(rig.kinds(), before, "a refused join changes no pipeline");
    assert!(
        rig.engine.joins.is_empty(),
        "a refused join records nothing"
    );
}

async fn refuses(rig: &Rig, command: Command, token: &str) {
    let before = rig.kinds();
    let reason = reason_of(rig.engine.handle(CLIENT, command).await);
    assert!(
        reason.starts_with(&format!("join_leg: join-leg-{token}:")),
        "{token}: {reason}"
    );
    untouched(rig, before);
}

#[test]
fn every_refusal_is_named_and_leaves_both_calls_as_they_were() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let _third = plain_call(&rig.engine, "third", 7).await;
        refuses(
            &rig,
            join(CALLER_CALL, CALLER_TAG, CALLER_CALL, CALLER_TAG),
            "same-call",
        )
        .await;
        refuses(
            &rig,
            join(BROWSER_CALL, BROWSER_TAG, CALLER_CALL, CALLER_TAG),
            // The browser may host now (both legs DTLS is a join); the plain caller cannot be lent.
            "lender-not-dtls",
        )
        .await;
        refuses(
            &rig,
            join(CALLER_CALL, CALLER_TAG, "third", "third-tag"),
            "lender-not-dtls",
        )
        .await;
        refuses(
            &rig,
            join(CALLER_CALL, "not-the-tag", BROWSER_CALL, BROWSER_TAG),
            "leg-unknown",
        )
        .await;
        refuses(
            &rig,
            join(CALLER_CALL, CALLER_TAG, BROWSER_CALL, "not-the-tag"),
            "leg-unknown",
        )
        .await;
        // A call that does not exist is the usual unknown-call answer, never a token that would tell
        // a probing client which calls exist.
        let reason = reason_of(
            rig.engine
                .handle(CLIENT, join(CALLER_CALL, CALLER_TAG, "no-such-call", "t"))
                .await,
        );
        assert!(
            reason.contains("no-such-call") && !reason.contains("join-leg-"),
            "{reason}"
        );
        // Echo mode would be dropped by the relay (a DTMF block and a decoded recording are carried): named, never silent.
        let echoing = rig
            .engine
            .handle(
                CLIENT,
                Command::Echo {
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLER_TAG.into(),
                    to_tag: None,
                    enabled: true,
                },
            )
            .await;
        assert!(matches!(echoing, CmdResult::Ok { .. }), "{echoing:?}");
        refuses(&rig, join_command(), "attachment").await;
        // Nothing above stopped a join that is allowed.
        rig.engine
            .handle(
                CLIENT,
                Command::Echo {
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLER_TAG.into(),
                    to_tag: None,
                    enabled: false,
                },
            )
            .await;
        rig.join_ok().await;
    });
}

/// A WebSocket bot already holds the call (a takeover or a join, #678): the relay would drop it.
#[test]
fn a_call_held_by_a_ws_join_or_takeover_is_refused_by_name() {
    on_big_stack(async {
        for reason in [
            PromotionReason::WsJoin,
            PromotionReason::WsTakeover,
            PromotionReason::WsSplit,
        ] {
            let rig = rig(HostKeying::Plain).await;
            rig.engine
                .calls
                .get_mut(CALLER_CALL)
                .expect("host")
                .promotion_reasons
                .insert(reason);
            refuses(&rig, join_command(), "ws-takeover").await;
            rig.engine
                .calls
                .get_mut(CALLER_CALL)
                .expect("host")
                .promotion_reasons
                .remove(&reason);
            let lender_held = rig.engine.calls.get_mut(BROWSER_CALL).map(|mut call| {
                call.promotion_reasons.insert(reason);
            });
            assert!(lender_held.is_some());
            refuses(&rig, join_command(), "ws-takeover").await;
        }
    });
}

/// The other way: a WebSocket bot attached to a joined or lent call is refused, never queued behind.
#[test]
fn a_ws_attach_or_takeover_on_a_joined_or_lent_call_is_refused() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        for call_id in [CALLER_CALL, BROWSER_CALL] {
            let reason = rig
                .engine
                .ws_takeover_refusal(call_id)
                .expect_err("a joined call takes no bot");
            assert!(
                reason.starts_with("ws-takeover-joined:"),
                "{call_id}: {reason}"
            );
        }
        // Through the front door, the dispatch chain answers first.
        for mode in [
            None,
            Some(siphon_rtp_proto::WsBridgeMode::Join),
            Some(siphon_rtp_proto::WsBridgeMode::Whisper),
        ] {
            for call_id in [CALLER_CALL, BROWSER_CALL] {
                let tag = if call_id == CALLER_CALL {
                    CALLER_TAG
                } else {
                    BROWSER_TAG
                };
                let mut attach = siphon_rtp_proto::WsBridgeAttach::new(
                    call_id.into(),
                    tag.into(),
                    "ws://127.0.0.1:9/never-dialled".into(),
                );
                attach.mode = mode;
                let attach = Command::AttachWsBridge(attach);
                let reason = reason_of(rig.engine.handle(CLIENT, attach).await);
                assert!(reason.contains("call-joined"), "{call_id}: {reason}");
            }
        }
    });
}

/// The lender must be a single leg: a relayed call's leg is not lent.
#[test]
fn a_two_leg_lender_is_refused_not_single_leg() {
    on_big_stack(async {
        let rig = two_leg_rig().await;
        let _third = plain_call(&rig.engine, "third", 7).await;
        refuses(
            &rig,
            join("third", "third-tag", CALLER_CALL, CALLER_TAG),
            "not-single-leg",
        )
        .await;
    });
}

/// An internal failure at the last step (the lent leg's flow cannot be retargeted) puts both calls
/// back on their own pipelines, reports it, and the same join then succeeds.
#[test]
fn an_injected_retarget_failure_puts_both_calls_back() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        let before = rig.kinds();
        rig.engine
            .join_retarget_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let reason = reason_of(rig.engine.handle(CLIENT, join_command()).await);
        assert!(
            reason.contains("internal") && reason.contains("injected"),
            "{reason}"
        );
        assert!(
            reason.contains("back on their own pipelines"),
            "the failure says both calls were restored: {reason}"
        );
        assert_ne!(rig.kinds().0, PipelineKind::Joined);
        assert_ne!(rig.kinds().1, PipelineKind::Lent);
        assert!(rig.engine.joins.is_empty());
        assert!(
            rig.events_of()
                .iter()
                .all(|event| !matches!(event, Event::JoinEnded { .. })),
            "a join that never was has no end"
        );
        // Restored with the association intact: the join goes through, and audio flows.
        rig.join_ok().await;
        assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
        let _ = before;
        rig.browser_sends(500, 30).await;
        assert!(rig.caller_hears_loud(Duration::from_millis(500)).await);
    });
}

/// A controller tests against `call-joined`: `answer_local` and the verbs that rebuild the media path
/// answer it on both calls, naming the peer (`reoffer` is answered in its restricted form, see
/// `join_leg_reoffer.rs`).
#[test]
fn verbs_that_would_rebuild_a_joined_calls_media_answer_call_joined() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        for (call_id, tag, peer) in [
            (CALLER_CALL, CALLER_TAG, BROWSER_CALL),
            (BROWSER_CALL, BROWSER_TAG, CALLER_CALL),
        ] {
            let (_socket, address) = bound_on(9).await;
            for command in [
                Command::AnswerLocal {
                    call_id: call_id.into(),
                    from_tag: tag.into(),
                    sdp: sdp_for(address, true),
                    profile: Default::default(),
                },
                Command::Echo {
                    call_id: call_id.into(),
                    from_tag: tag.into(),
                    to_tag: None,
                    enabled: true,
                },
            ] {
                let name = format!("{command:?}");
                let reason = reason_of(rig.engine.handle(CLIENT, command).await);
                assert!(
                    reason.contains("call-joined")
                        && reason.contains(&format!("joined with {peer}")),
                    "{call_id}: {name}: {reason}"
                );
            }
        }
        // Delete and query stay available.
        assert!(matches!(
            rig.engine
                .handle(
                    CLIENT,
                    Command::Query {
                        call_id: CALLER_CALL.into(),
                        from_tag: CALLER_TAG.into(),
                        to_tag: None,
                    }
                )
                .await,
            CmdResult::Ok { .. }
        ));
    });
}

/// Two joins over the same pair, crossed: exactly one wins, the other is told it is busy, and the
/// calls are joined once.
#[test]
fn crossed_joins_leave_exactly_one_join() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let (first, second) = tokio::join!(
            rig.engine.handle(CLIENT, join_command()),
            rig.engine.handle(
                CLIENT,
                join(BROWSER_CALL, BROWSER_TAG, CALLER_CALL, CALLER_TAG)
            ),
        );
        let results = [first, second];
        let ok = results
            .iter()
            .filter(|result| matches!(result, CmdResult::Ok { .. }))
            .count();
        assert_eq!(ok, 1, "{results:?}");
        let refused = results
            .into_iter()
            .find_map(|result| match result {
                CmdResult::Error { reason } => Some(reason),
                _ => None,
            })
            .expect("the other is refused");
        assert!(
            refused.contains("join-leg-busy") || refused.contains("join-leg-lender-not-dtls"),
            "{refused}"
        );
        assert_eq!(rig.engine.joins.len(), 1);
    });
}

/// A relayed two-leg host: the leg that stays keeps relaying until the join is in, the other leg is
/// released only then, and a refused join leaves caller to callee relaying.
#[test]
fn a_two_leg_host_is_released_only_after_the_join_commits() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        // Caller to callee relays before.
        rig.caller_sends(10, 5).await;
        let (callee, _) = rig.callee.as_ref().expect("callee");
        let mut buffer = [0u8; 2048];
        assert!(
            tokio::time::timeout(Duration::from_millis(500), callee.recv_from(&mut buffer))
                .await
                .is_ok(),
            "the call relays caller to callee"
        );
        // A refused join (the lender is in echo mode, which the relay would drop) changes nothing.
        let echoing = rig
            .engine
            .handle(
                CLIENT,
                Command::Echo {
                    call_id: BROWSER_CALL.into(),
                    from_tag: BROWSER_TAG.into(),
                    to_tag: None,
                    enabled: true,
                },
            )
            .await;
        assert!(matches!(echoing, CmdResult::Ok { .. }), "{echoing:?}");
        refuses(&rig, join_command(), "attachment").await;
        assert!(rig
            .engine
            .calls
            .get(CALLER_CALL)
            .expect("host")
            .far
            .is_some());
        let (callee, _) = rig.callee.as_ref().expect("callee");
        while tokio::time::timeout(Duration::from_millis(50), callee.recv_from(&mut buffer))
            .await
            .is_ok()
        {}
        rig.caller_sends(30, 5).await;
        let (callee, _) = rig.callee.as_ref().expect("callee");
        assert!(
            tokio::time::timeout(Duration::from_millis(500), callee.recv_from(&mut buffer))
                .await
                .is_ok(),
            "a refused join leaves caller to callee relaying"
        );
        rig.engine
            .handle(
                CLIENT,
                Command::Echo {
                    call_id: BROWSER_CALL.into(),
                    from_tag: BROWSER_TAG.into(),
                    to_tag: None,
                    enabled: false,
                },
            )
            .await;
        // The join: the caller's leg stays, the callee's is released.
        rig.join_ok().await;
        assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
        {
            let host = rig.engine.calls.get(CALLER_CALL).expect("host");
            assert!(
                host.far.is_none() && host.to_tag.is_none(),
                "the callee's leg is gone"
            );
            assert_eq!(host.from_tag, CALLER_TAG);
        }
        rig.browser_sends(100, 40).await;
        assert!(rig.caller_hears_loud(Duration::from_millis(500)).await);
        // What the callee sends no longer reaches the caller, or the browser.
        let (callee, toward_callee) = rig.callee.as_ref().expect("callee");
        for sequence in 0..10u16 {
            let packet = ulaw_rtp_packet(sequence, 0x0D0D_0D0D, ulaw_byte(9000));
            let _ = callee.send_to(&packet, *toward_callee).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let _ = datagrams_within(&rig.caller, Duration::from_millis(50)).await;
        assert!(!rig.caller_hears_loud(Duration::from_millis(200)).await);
        let _ = CALLEE_TAG;
    });
}
