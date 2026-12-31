#![cfg(test)]

//! The commit of `join_leg` and the end of a join under races and failures: a call that ends while
//! the join moves, a failed handover, the interception lock, interceptions on joined calls, and the
//! target of a warrant leaving in a join. Each race is held open at a named point
//! ([`JoinPoint`]) so the test acts exactly where the window is.

use super::dtls_sdes_transcrypt::on_big_stack;
use super::join_leg::{
    colliding_rig, rig, two_leg_rig, unjoin_command, watchdog, HostKeying, Rig, BROWSER_CALL,
    BROWSER_TAG, CALLEE_TAG, CALLER_CALL, CALLER_TAG,
};
use super::*;
use crate::engine::intercept::{X3Session, X3TapSource};
use crate::engine::join_leg::{ClaimRefused, JoinPoint};
use crate::x3::X3Delivery;
use siphon_rtp_li::PayloadDirection;
use siphon_rtp_proto::{JoinEndReason, JoinedLeg, X3EndReason, Xid};

const LONG: Duration = Duration::from_secs(30);

fn delete(call_id: &str, tag: &str) -> Command {
    Command::Delete {
        call_id: call_id.into(),
        from_tag: tag.into(),
        to_tag: None,
    }
}

fn reason_of(result: &CmdResult) -> String {
    match result {
        CmdResult::Error { reason } => reason.clone(),
        other => panic!("expected an error, got {other:?}"),
    }
}

/// Wait for `reached` (a join's arrival at `point`), or fail the test naming it.
async fn arrival_at(reached: &tokio::sync::Notify, point: JoinPoint, wait: Duration) {
    // A join refused before the point (or that never gets there) fails the test, it does not hang CI.
    let arrived = tokio::time::timeout(wait, reached.notified()).await.is_ok();
    assert!(
        arrived,
        "the join never reached {point:?} within {wait:?}: it was refused or ended before that point"
    );
}

/// Run `join` and, once it reaches `point`, `act`; the join goes on when `act` is done.
pub(super) async fn join_at<F>(rig: &Rig, point: JoinPoint, act: F) -> CmdResult
where
    F: std::future::Future<Output = ()>,
{
    join_at_within(rig, point, act, LONG).await
}

/// [`join_at`] with the time the driver waits for the join to arrive, and again for the join and
/// `act` to finish, given.
pub(super) async fn join_at_within<F>(
    rig: &Rig,
    point: JoinPoint,
    act: F,
    wait: Duration,
) -> CmdResult
where
    F: std::future::Future<Output = ()>,
{
    let (reached, resume) = rig.engine.join_pause.arm(point);
    let driver = async {
        arrival_at(&reached, point, wait).await;
        let acted = tokio::time::timeout(wait, act).await.is_ok();
        assert!(
            acted,
            "the action at {point:?} did not finish within {wait:?}"
        );
        resume.notify_one();
    };
    match tokio::time::timeout(wait * 2, async { tokio::join!(rig.join(), driver) }).await {
        Ok((result, ())) => result,
        Err(_) => panic!(
            "the join held at {point:?} did not answer within {:?}",
            wait * 2
        ),
    }
}

/// Like [`join_at`], for an `act` that cannot finish until the join does (a command that waits for
/// the interception lock): it gets a moment to start, then the join is let go.
async fn join_at_with_waiter(
    rig: &Rig,
    point: JoinPoint,
    waiter: impl std::future::Future<Output = CmdResult>,
) -> (CmdResult, CmdResult) {
    let (reached, resume) = rig.engine.join_pause.arm(point);
    let driver = async {
        arrival_at(&reached, point, LONG).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        resume.notify_one();
    };
    match tokio::time::timeout(LONG * 2, async { tokio::join!(rig.join(), waiter, driver) }).await {
        Ok((result, waited, ())) => (result, waited),
        Err(_) => panic!("the join held at {point:?} and its waiter did not answer"),
    }
}

fn x3_ends(rig: &mut Rig) -> Vec<(String, X3EndReason)> {
    rig.events_of()
        .into_iter()
        .filter_map(|event| match event {
            Event::X3Ended {
                call_id, reason, ..
            } => Some((call_id, reason)),
            _ => None,
        })
        .collect()
}

fn join_ends(rig: &mut Rig) -> Vec<(String, JoinEndReason)> {
    let mut ended: Vec<_> = rig
        .events_of()
        .into_iter()
        .filter_map(|event| match event {
            Event::JoinEnded {
                call_id, reason, ..
            } => Some((call_id, reason)),
            _ => None,
        })
        .collect();
    ended.sort_by(|a, b| a.0.cmp(&b.0));
    ended
}

fn kind_of(rig: &Rig, call_id: &str) -> PipelineKind {
    rig.engine.calls.get(call_id).expect("call").pipeline
}

fn on_own_pipeline(rig: &Rig, call_id: &str) {
    assert_eq!(kind_of(rig, call_id), PipelineKind::Media, "{call_id}");
    assert!(rig.engine.media().is_media_call(call_id), "{call_id}");
    assert!(rig.engine.joins.is_empty(), "the registry drains");
}

fn xid_of(byte: u8) -> Xid {
    Xid::from_bytes([byte; 16])
}

/// A session recorded on the call with no taps installed yet (the taps follow at a join, an answer or
/// an attach), its delivery buffer wide enough for a whole conversation.
fn inject_session_as(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    xid: Xid,
    delivery_address: &str,
) -> X3Delivery {
    session_with(engine, call_id, xid, delivery_address, true, Vec::new()).0
}

fn session_with(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    xid: Xid,
    delivery_address: &str,
    target_is_caller: bool,
    bridged_endpoints: Vec<siphon_rtp_datapath::EndpointId>,
) -> (X3Delivery, X3TapSource) {
    let (factory, delivery) = crate::x3::x3_channel(512);
    let counters = factory.counters().clone();
    let source = X3TapSource {
        factory: factory.clone(),
        target_is_caller,
    };
    engine
        .x3_sessions
        .entry(call_id.to_string())
        .or_default()
        .push(X3Session {
            xid,
            delivery: delivery_address.to_string(),
            correlation_id: 1,
            from_tag: "tag-a".to_string(),
            owner: CLIENT,
            bridged_endpoints,
            factory,
            target_is_caller,
            counters,
            transport: tokio::spawn(std::future::pending::<()>()),
            ended: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            joined_endpoint: None,
            handing_over: Default::default(),
        });
    (delivery, source)
}

/// A delivery attached as `start_x3` does it: the taps of the call's whole set, the new one included,
/// installed first, then the session recorded.
async fn attach(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    xid: Xid,
    target_is_caller: bool,
) -> X3Delivery {
    let _changing = engine.x3_sessions.lock.lock().await;
    // The set the install sees: what is recorded, and the new delivery's source.
    let (delivery, source) = session_with(
        engine,
        call_id,
        xid,
        "mdf.example.net:8090",
        target_is_caller,
        Vec::new(),
    );
    // Not recorded yet when the install runs, as in `start_x3`.
    let recorded = engine
        .x3_sessions
        .get_mut(call_id)
        .and_then(|mut sessions| sessions.pop());
    let mut sources = engine.x3_tap_sources(call_id);
    sources.push(source);
    let bridged = engine
        .install_x3_taps(call_id, &sources)
        .await
        .expect("the taps install on the call");
    if let Some(mut session) = recorded {
        session.bridged_endpoints = bridged;
        engine
            .x3_sessions
            .entry(call_id.to_string())
            .or_default()
            .push(session);
    }
    delivery
}

fn detach_xid(call_id: &str, xid: Xid) -> Command {
    Command::DetachX3 {
        call_id: call_id.into(),
        from_tag: "tag-a".into(),
        xid: Some(xid),
        delivery: None,
        correlation_id: None,
    }
}

/// Both parties talk for a while.
async fn both_talk(rig: &mut Rig, first: u16) {
    rig.browser_sends(first, 25).await;
    rig.caller_sends(first + 400, 25).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
}

fn directions(delivery: &X3Delivery) -> Vec<PayloadDirection> {
    delivery
        .packets
        .try_iter()
        .map(|packet| packet.direction)
        .collect()
}

fn delivers_both_ways(name: &str, seen: &[PayloadDirection]) {
    assert!(
        seen.contains(&PayloadDirection::FromTarget) && seen.contains(&PayloadDirection::ToTarget),
        "{name}: both directions are delivered, saw {seen:?}"
    );
}

// ----------------------------------------------------------------------------------------------
// P1-1: the call table's shards.

/// The host's id and the lender's share a shard of the call table. A guard on one call must never be
/// held while the other is looked up, or the join deadlocks the thread for good.
#[test]
fn calls_sharing_a_table_shard_join_without_a_deadlock() {
    on_big_stack(async {
        let _watchdog = watchdog(120);
        let rig = colliding_rig().await;
        assert_ne!(rig.caller_call, CALLER_CALL);
        rig.join_ok().await;
        assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
        let ended = rig
            .engine
            .handle(CLIENT, delete(BROWSER_CALL, BROWSER_TAG))
            .await;
        assert!(matches!(ended, CmdResult::Ok { .. }), "{ended:?}");
    });
}

// ----------------------------------------------------------------------------------------------
// P1-2: the interception lock is never taken twice by one task.

/// A delete that arrives in the commit window waits for the join, which then finds the call gone.
/// Neither hangs, and the other call is as it was.
#[test]
fn a_delete_in_the_commit_window_completes_and_leaves_the_host_as_it_was() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let (joined, deleted) = tokio::time::timeout(
            LONG,
            join_at_with_waiter(
                &rig,
                JoinPoint::AfterLock,
                rig.engine.handle(CLIENT, delete(BROWSER_CALL, BROWSER_TAG)),
            ),
        )
        .await
        .expect("neither command hangs");
        assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
        assert!(reason_of(&joined).contains(BROWSER_CALL), "{joined:?}");
        on_own_pipeline(&rig, CALLER_CALL);
    });
}

/// The lender's media owner does not answer the surrender on an intercepted call: the join answers
/// (no relock of the interception lock), the lender's warrant ends loudly and the host's carries on.
#[test]
fn a_surrender_failure_on_an_intercepted_lender_ends_its_warrant_and_answers() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        let _on_host = inject_session_as(&rig.engine, CALLER_CALL, xid_of(1), "mdf.example.net:1");
        let _on_lender =
            inject_session_as(&rig.engine, BROWSER_CALL, xid_of(2), "mdf.example.net:2");
        rig.engine.join_pause.fail_surrender_of(BROWSER_CALL);
        let joined = tokio::time::timeout(LONG, rig.join())
            .await
            .expect("the join answers");
        assert!(reason_of(&joined).contains("delete the call"), "{joined:?}");
        assert_eq!(
            x3_ends(&mut rig),
            vec![(BROWSER_CALL.to_string(), X3EndReason::TransportError)]
        );
        assert!(rig.engine.x3_sessions.contains_key(CALLER_CALL));
        assert!(!rig.engine.x3_sessions.contains_key(BROWSER_CALL));
        assert!(rig.engine.joins.is_empty());
    });
}

/// The host's owner does not answer after the lender's was taken: the lender goes back with its
/// warrant, the host's warrant ends loudly, and the join answers.
#[test]
fn a_surrender_failure_on_an_intercepted_host_restores_the_lender_and_ends_the_hosts_warrant() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        let _on_host = inject_session_as(&rig.engine, CALLER_CALL, xid_of(1), "mdf.example.net:1");
        let on_lender =
            inject_session_as(&rig.engine, BROWSER_CALL, xid_of(2), "mdf.example.net:2");
        rig.engine.join_pause.fail_surrender_of(CALLER_CALL);
        let joined = tokio::time::timeout(LONG, rig.join())
            .await
            .expect("the join answers");
        assert!(reason_of(&joined).contains("delete the call"), "{joined:?}");
        assert_eq!(
            x3_ends(&mut rig),
            vec![(CALLER_CALL.to_string(), X3EndReason::TransportError)]
        );
        on_own_pipeline(&rig, BROWSER_CALL);
        assert!(rig.engine.x3_sessions.contains_key(BROWSER_CALL));
        drop(on_lender);
    });
}

// ----------------------------------------------------------------------------------------------
// P1-3: a call that ends while the join moves.

/// The lender is gone (reaped, with nothing waiting on the interception lock) after the relay is
/// registered and before the join is recorded: the host goes back on its own pipeline, and the
/// answer names the lender.
#[test]
fn a_lender_gone_before_the_join_is_recorded_leaves_the_host_on_its_own_pipeline() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let joined = tokio::time::timeout(
            LONG,
            join_at(&rig, JoinPoint::BeforeRecord, async {
                rig.engine.calls.remove(BROWSER_CALL);
            }),
        )
        .await
        .expect("the join answers");
        assert!(reason_of(&joined).contains(BROWSER_CALL), "{joined:?}");
        on_own_pipeline(&rig, CALLER_CALL);
    });
}

/// The host is gone in the same window: the lender goes back with its association, and the answer
/// names the host.
#[test]
fn a_host_gone_before_the_join_is_recorded_leaves_the_lender_on_its_own_pipeline() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        let on_lender =
            inject_session_as(&rig.engine, BROWSER_CALL, xid_of(2), "mdf.example.net:2");
        let joined = tokio::time::timeout(
            LONG,
            join_at(&rig, JoinPoint::BeforeRecord, async {
                rig.engine.calls.remove(CALLER_CALL);
            }),
        )
        .await
        .expect("the join answers");
        assert!(reason_of(&joined).contains(CALLER_CALL), "{joined:?}");
        on_own_pipeline(&rig, BROWSER_CALL);
        // The association is intact: the browser's media reaches the restored call (its warrant
        // sees the decrypted packets, which only a keyed association yields).
        let _ = directions(&on_lender);
        rig.browser_sends(900, 10).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !directions(&on_lender).is_empty(),
            "the browser's audio arrives"
        );
    });
}

/// A real delete of the lender that lands in the window waits for the commit and finds the host back
/// on its own pipeline.
#[test]
fn a_delete_waiting_on_the_commit_leaves_the_host_relaying() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        let on_host = inject_session_as(&rig.engine, CALLER_CALL, xid_of(1), "mdf.example.net:1");
        let (joined, deleted) = tokio::time::timeout(
            LONG,
            join_at_with_waiter(
                &rig,
                JoinPoint::BeforeRecord,
                rig.engine.handle(CLIENT, delete(BROWSER_CALL, BROWSER_TAG)),
            ),
        )
        .await
        .expect("neither command hangs");
        assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
        assert!(reason_of(&joined).contains(BROWSER_CALL), "{joined:?}");
        on_own_pipeline(&rig, CALLER_CALL);
        let _ = directions(&on_host);
        rig.caller_sends(50, 10).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!directions(&on_host).is_empty(), "the host's media flows");
    });
}

/// A call that ends after the join is recorded (and its end saw nothing to wait for) is found by the
/// join itself, which ends the join as the end of that call would: the survivor goes back, is told
/// `peer_deleted`, and the answer names the call that is gone.
#[test]
fn a_call_gone_after_the_join_is_recorded_ends_the_join_with_that_call_as_ended() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        let joined = tokio::time::timeout(
            LONG,
            join_at(&rig, JoinPoint::AfterRecord, async {
                rig.engine.calls.remove(BROWSER_CALL);
            }),
        )
        .await
        .expect("the join answers");
        assert!(reason_of(&joined).contains(BROWSER_CALL), "{joined:?}");
        on_own_pipeline(&rig, CALLER_CALL);
        assert_eq!(
            join_ends(&mut rig),
            vec![(CALLER_CALL.to_string(), JoinEndReason::PeerDeleted)]
        );
    });
}

// ----------------------------------------------------------------------------------------------
// P1-4: interceptions attached to a call that is joined.

/// An interception attached while the calls are joined delivers both directions, on either call, with
/// each warrant's own target.
#[test]
fn an_interception_attached_on_either_joined_call_delivers_both_directions() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let on_host = attach(&rig.engine, CALLER_CALL, xid_of(1), true).await;
        let on_lender = attach(&rig.engine, BROWSER_CALL, xid_of(2), true).await;
        both_talk(&mut rig, 100).await;
        delivers_both_ways("host", &directions(&on_host));
        delivers_both_ways("lender", &directions(&on_lender));
    });
}

/// Detaching one of two deliveries keeps the other delivering, and detaching the last of a call
/// leaves the other call's alone; after the unjoin the warrant keeps delivering on the restored call.
#[test]
fn a_detach_on_a_joined_call_keeps_the_other_deliveries_and_the_unjoin_keeps_the_warrant() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let first = attach(&rig.engine, CALLER_CALL, xid_of(1), true).await;
        let second = attach(&rig.engine, CALLER_CALL, xid_of(2), true).await;
        let lender = attach(&rig.engine, BROWSER_CALL, xid_of(3), true).await;
        let detached = rig
            .engine
            .handle(CLIENT, detach_xid(CALLER_CALL, xid_of(1)))
            .await;
        assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
        let _ = directions(&first);
        both_talk(&mut rig, 200).await;
        assert!(directions(&first).is_empty(), "the detached one is silent");
        delivers_both_ways("the remaining host delivery", &directions(&second));
        delivers_both_ways("the lender's delivery", &directions(&lender));
        // The host's last delivery goes: the lender's is untouched.
        rig.engine
            .handle(CLIENT, detach_xid(CALLER_CALL, xid_of(2)))
            .await;
        let _ = directions(&lender);
        both_talk(&mut rig, 300).await;
        delivers_both_ways(
            "the lender's delivery after the host's detach",
            &directions(&lender),
        );
        // The unjoin: the warrant is carried onto the restored call and delivers there.
        rig.engine.handle(CLIENT, unjoin_command()).await;
        let _ = directions(&lender);
        rig.browser_sends(500, 25).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !directions(&lender).is_empty(),
            "the warrant delivers on the restored call"
        );
    });
}

/// A joined call, a lent call and a collapsed host all have somewhere to tap; a plain one-leg call
/// with no answer does not.
#[test]
fn a_joined_or_lent_call_is_never_refused_for_having_no_second_leg() {
    use crate::engine::intercept::x3_has_tap_site;
    for kind in [PipelineKind::Joined, PipelineKind::Lent] {
        assert!(
            x3_has_tap_site(kind, false, false, false, false, false),
            "{kind:?}"
        );
    }
    assert!(!x3_has_tap_site(
        PipelineKind::Passthrough,
        false,
        false,
        false,
        false,
        false
    ));
}

// ----------------------------------------------------------------------------------------------
// P1-5: verbs that land while a join works on a call.

/// While the join holds the calls, a verb that would rebuild a call's media is refused by name, on
/// either call; so is a second join, a conference seat and a bot's takeover.
#[test]
fn verbs_landing_in_the_commit_window_are_refused_call_joined() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let joined = join_at(&rig, JoinPoint::AfterLock, async {
            for (call_id, tag) in [(CALLER_CALL, CALLER_TAG), (BROWSER_CALL, BROWSER_TAG)] {
                let (_socket, address) = super::ice_lite_local::bound_on(9).await;
                for command in [
                    Command::Reoffer {
                        call_id: call_id.into(),
                        from_tag: tag.into(),
                        sdp: sdp_for(address, true),
                        profile: Default::default(),
                    },
                    Command::AnswerLocal {
                        call_id: call_id.into(),
                        from_tag: tag.into(),
                        sdp: sdp_for(address, true),
                        profile: Default::default(),
                    },
                    Command::BlockDtmf {
                        call_id: call_id.into(),
                        from_tag: tag.into(),
                        to_tag: None,
                    },
                    Command::ConferenceSeat {
                        conference_id: "room".into(),
                        call_id: call_id.into(),
                        from_tag: tag.into(),
                        role: siphon_rtp_proto::ConferenceRole::Talker,
                        dtmf: siphon_rtp_proto::ConferenceDtmf::Events,
                    },
                ] {
                    let name = format!("{command:?}");
                    let answered = rig.engine.handle(CLIENT, command).await;
                    assert!(
                        reason_of(&answered).contains("call-joined"),
                        "{call_id}: {name}: {answered:?}"
                    );
                }
            }
            // Query stays available, and a second join is busy.
            for (call_id, tag) in [(CALLER_CALL, CALLER_TAG), (BROWSER_CALL, BROWSER_TAG)] {
                let queried = rig
                    .engine
                    .handle(
                        CLIENT,
                        Command::Query {
                            call_id: call_id.into(),
                            from_tag: tag.into(),
                            to_tag: None,
                        },
                    )
                    .await;
                assert!(
                    matches!(queried, CmdResult::Ok { .. }),
                    "{call_id}: {queried:?}"
                );
            }
            let again = rig.join().await;
            assert!(reason_of(&again).contains("join-leg-busy"), "{again:?}");
        })
        .await;
        assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
        assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
    });
}

/// A call re-answered (a new instance under the same id) while the join waits makes the join fail
/// cleanly: the new call is never marked lent, nothing is moved.
#[test]
fn a_call_replaced_in_the_commit_window_fails_the_join_before_anything_moves() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let joined = join_at(&rig, JoinPoint::AfterLock, async {
            if let Some(mut call) = rig.engine.calls.get_mut(BROWSER_CALL) {
                call.instance += 1;
            }
        })
        .await;
        assert!(reason_of(&joined).contains("call-replaced"), "{joined:?}");
        on_own_pipeline(&rig, CALLER_CALL);
        assert_eq!(kind_of(&rig, BROWSER_CALL), PipelineKind::Media);
    });
}

/// A call replaced after the relay is registered: neither call is marked lent or joined, and nothing
/// is recorded.
#[test]
fn a_call_replaced_before_the_join_is_recorded_is_never_marked_lent() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let joined = join_at(&rig, JoinPoint::BeforeRecord, async {
            if let Some(mut call) = rig.engine.calls.get_mut(BROWSER_CALL) {
                call.instance += 1;
            }
        })
        .await;
        assert!(reason_of(&joined).contains(BROWSER_CALL), "{joined:?}");
        assert_ne!(kind_of(&rig, BROWSER_CALL), PipelineKind::Lent);
        assert_ne!(kind_of(&rig, CALLER_CALL), PipelineKind::Joined);
        assert!(rig.engine.joins.is_empty());
    });
}

// ----------------------------------------------------------------------------------------------
// P2: the end of a join.

/// A call deleted while its pipeline is built for the end of a join leaves no media actor behind.
#[test]
fn a_call_deleted_while_the_join_ends_leaves_no_orphan_actor() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::BeforeHold);
        let driver = async {
            reached.notified().await;
            rig.engine.calls.remove(CALLER_CALL);
            resume.notify_one();
        };
        let (unjoined, ()) = tokio::time::timeout(LONG, async {
            tokio::join!(rig.engine.handle(CLIENT, unjoin_command()), driver)
        })
        .await
        .expect("the unjoin answers");
        // A call deleted meanwhile is gone, not unrestorable: nothing is reported or to be deleted.
        assert!(matches!(unjoined, CmdResult::Ok { .. }), "{unjoined:?}");
        assert!(
            !rig.engine.media().is_media_call(CALLER_CALL),
            "no actor is left for a call that is gone"
        );
        assert_eq!(kind_of(&rig, BROWSER_CALL), PipelineKind::Media);
    });
}

/// A delete that races the end of a join waits for it, so the call's teardown comes after the pipeline
/// was put back and takes it down.
#[test]
fn a_delete_racing_an_unjoin_leaves_no_actor_for_the_deleted_call() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::BeforeRestore);
        let unjoin = rig.engine.handle(CLIENT, unjoin_command());
        let race = rig.engine.handle(CLIENT, delete(CALLER_CALL, CALLER_TAG));
        let driver = async {
            reached.notified().await;
            tokio::time::sleep(Duration::from_millis(150)).await;
            resume.notify_one();
        };
        let ((), ()) = tokio::time::timeout(LONG, async {
            let (_, _, ()) = tokio::join!(unjoin, race, driver);
        })
        .await
        .map(|()| ((), ()))
        .expect("neither command hangs");
        assert!(rig.engine.calls.get(CALLER_CALL).is_none());
        assert!(!rig.engine.media().is_media_call(CALLER_CALL));
        on_own_pipeline(&rig, BROWSER_CALL);
    });
}

/// An unjoin whose relay cannot hand the legs back says so and names the calls to delete; each call
/// is left on the kind that relays nothing, neither joined nor lent.
#[test]
fn an_unjoin_that_cannot_restore_says_so_and_leaves_a_coherent_state() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        rig.events_of();
        // The relay's actor is gone: there is nothing to take the legs back from.
        rig.engine.media().stop(CALLER_CALL).await;
        let unjoined = rig.engine.handle(CLIENT, unjoin_command()).await;
        let reason = reason_of(&unjoined);
        assert!(
            reason.contains(CALLER_CALL)
                && reason.contains(BROWSER_CALL)
                && reason.contains("delete"),
            "{reason}"
        );
        assert_eq!(
            rig.kinds(),
            (PipelineKind::Passthrough, PipelineKind::Passthrough)
        );
        assert!(rig.engine.joins.is_empty());
        assert_eq!(
            join_ends(&mut rig),
            vec![
                (BROWSER_CALL.to_string(), JoinEndReason::Error),
                (CALLER_CALL.to_string(), JoinEndReason::Error)
            ]
        );
    });
}

// ----------------------------------------------------------------------------------------------
// P2: a two-leg host.

/// The join fails after the host's endpoint was redirected: a kernel-relayed host takes its flows
/// back and relays caller to callee again.
#[test]
fn a_kernel_relayed_host_relays_again_after_a_failed_join() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        rig.engine
            .join_retarget_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let joined = rig.join().await;
        assert!(reason_of(&joined).contains("retarget"), "{joined:?}");
        assert!(
            !reason_of(&joined).contains("delete call caller"),
            "{joined:?}: the host is not asked to be deleted"
        );
        assert!(rig
            .engine
            .calls
            .get(CALLER_CALL)
            .expect("host")
            .far
            .is_some());
        {
            let (callee, _) = rig.callee.as_ref().expect("callee");
            let mut buffer = [0u8; 2048];
            while callee.try_recv_from(&mut buffer).is_ok() {}
        }
        rig.caller_sends(60, 5).await;
        let (callee, _) = rig.callee.as_ref().expect("callee");
        let mut buffer = [0u8; 2048];
        assert!(
            tokio::time::timeout(Duration::from_millis(500), callee.recv_from(&mut buffer))
                .await
                .is_ok(),
            "caller to callee relays again"
        );
    });
}

/// A two-leg host that cannot be restored (its media runs in an actor) loses its interceptions
/// loudly, and the answer names the call to delete.
#[test]
fn an_unrestorable_two_leg_host_ends_its_interceptions_loudly() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        rig.engine
            .hold_in_userspace(
                CALLER_CALL,
                PromotionReason::MediaOp,
                PromoteMode::Processing,
            )
            .await
            .expect("hold");
        let _on_host = inject_session_as(&rig.engine, CALLER_CALL, xid_of(1), "mdf.example.net:1");
        rig.engine
            .join_retarget_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let joined = rig.join().await;
        assert!(reason_of(&joined).contains("delete call"), "{joined:?}");
        assert_eq!(
            x3_ends(&mut rig),
            vec![(CALLER_CALL.to_string(), X3EndReason::TransportError)]
        );
        assert!(!rig.engine.x3_sessions.contains_key(CALLER_CALL));
    });
}

/// ICE belongs to a leg. A two-leg host whose released leg ran ICE (the call carries credentials)
/// while the kept leg is plain joins, and the kept call no longer carries ICE credentials.
#[test]
fn a_host_whose_released_leg_ran_ice_joins_on_its_plain_kept_leg() {
    on_big_stack(async {
        let rig = two_leg_rig().await;
        if let Some(mut call) = rig.engine.calls.get_mut(CALLER_CALL) {
            call.ice = Some(crate::ice::IceCredentials {
                ufrag: "ufrag".into(),
                pwd: "passwordpasswordpassword".into(),
            });
        }
        rig.join_ok().await;
        assert!(rig
            .engine
            .calls
            .get(CALLER_CALL)
            .expect("host")
            .ice
            .is_none());
    });
}

// ----------------------------------------------------------------------------------------------
// The target of a warrant leaves in the join.

/// A warrant whose target is the leg the join releases ends once with `target_left` and delivers
/// nothing after; a warrant on the kept leg delivers both directions through the join, its
/// directions unchanged relative to the kept leg.
#[test]
fn a_warrant_on_the_released_leg_ends_target_left_and_one_on_the_kept_leg_delivers() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let kept = inject_session_as(&rig.engine, CALLER_CALL, xid_of(1), "mdf.example.net:1");
        let released = inject_session_as(&rig.engine, CALLER_CALL, xid_of(2), "mdf.example.net:2");
        if let Some(mut sessions) = rig.engine.x3_sessions.get_mut(CALLER_CALL) {
            // The second warrant names the callee, whose leg the join releases.
            sessions[1].target_is_caller = false;
        }
        rig.events_of();
        rig.join_ok().await;
        assert_eq!(
            x3_ends(&mut rig),
            vec![(CALLER_CALL.to_string(), X3EndReason::TargetLeft)],
            "exactly one end, for the released target"
        );
        both_talk(&mut rig, 100).await;
        delivers_both_ways("the kept leg's warrant", &directions(&kept));
        assert!(
            directions(&released).is_empty(),
            "nothing is delivered for the departed target"
        );
        // The call itself is unaffected: the browser and the caller hear each other.
        rig.browser_sends(400, 30).await;
        assert!(rig.caller_hears_loud(Duration::from_millis(500)).await);
    });
}

/// A warrant on the kept leg of a callee-kept host: the kept leg is the callee's, and the warrant keeps
/// its meaning (the callee's audio is `from_target`).
#[test]
fn a_warrant_on_a_kept_callee_leg_keeps_its_directions_through_the_join() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let kept = inject_session_as(&rig.engine, CALLER_CALL, xid_of(1), "mdf.example.net:1");
        if let Some(mut sessions) = rig.engine.x3_sessions.get_mut(CALLER_CALL) {
            sessions[0].target_is_caller = false;
        }
        rig.events_of();
        let joined = rig
            .engine
            .handle(
                CLIENT,
                Command::JoinLeg {
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLEE_TAG.into(),
                    leg: JoinedLeg {
                        call_id: BROWSER_CALL.into(),
                        from_tag: BROWSER_TAG.into(),
                    },
                },
            )
            .await;
        assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
        assert!(x3_ends(&mut rig).is_empty(), "the kept leg's warrant stays");
        rig.browser_sends(100, 10).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        let from_browser = directions(&kept);
        assert!(
            !from_browser.is_empty()
                && from_browser
                    .iter()
                    .all(|d| *d == PayloadDirection::ToTarget),
            "the browser's audio goes to the callee target: {from_browser:?}"
        );
        let (callee, toward) = rig.callee.as_ref().expect("callee");
        for sequence in 0..10u16 {
            let _ = callee
                .send_to(
                    &ulaw_rtp_packet(sequence, 0x0D0D_0D0D, ulaw_byte(9000)),
                    *toward,
                )
                .await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let seen = directions(&kept);
        assert!(
            !seen.is_empty() && seen.iter().all(|d| *d == PayloadDirection::FromTarget),
            "the callee's own audio is from the target: {seen:?}"
        );
    });
}

/// A join that is refused before the commit ends nothing.
#[test]
fn a_refused_join_ends_no_warrant() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let _released = inject_session_as(&rig.engine, CALLER_CALL, xid_of(2), "mdf.example.net:2");
        if let Some(mut sessions) = rig.engine.x3_sessions.get_mut(CALLER_CALL) {
            sessions[0].target_is_caller = false;
        }
        // Refused on what the calls are, after the legs are read and the lender's key is waited for:
        // the host has no address to relay to.
        if let Some(mut call) = rig.engine.calls.get_mut(CALLER_CALL) {
            call.near.remote_rtp = None;
        }
        rig.events_of();
        let refused = rig.join().await;
        assert!(
            reason_of(&refused).contains("no-peer-address"),
            "{refused:?}"
        );
        assert!(x3_ends(&mut rig).is_empty());
        assert!(rig.engine.x3_sessions.contains_key(CALLER_CALL));
    });
}

/// A join that fails ends no warrant, the one on the released leg included: the controller is told
/// `target_left` only once the target really left, and the warrant keeps delivering on the host the
/// failed join gave back.
#[test]
fn a_failed_join_ends_no_warrant_and_the_warrant_still_delivers() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let _config = with_x3_config(&mut rig);
        attach_for_real(&rig, CALLER_CALL, xid_of(2), "callee").await;
        rig.events_of();
        rig.engine
            .join_retarget_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let joined = rig.join().await;
        assert!(reason_of(&joined).contains("injected"), "{joined:?}");
        assert!(x3_ends(&mut rig).is_empty(), "nothing ended");
        assert!(rig.engine.x3_sessions.contains_key(CALLER_CALL));
        assert!(rig
            .engine
            .calls
            .get(CALLER_CALL)
            .expect("host")
            .far
            .is_some());
        let before = delivered_of(&rig, CALLER_CALL);
        rig.caller_sends(60, 10).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            delivered_of(&rig, CALLER_CALL) > before,
            "the warrant delivers"
        );
    });
}

// ----------------------------------------------------------------------------------------------
// The real gating: `attach_x3` through `start_x3`, delivering to a Mediation Function that is not there
// (the delivery counters count what the taps hand to the transport).

/// The delivery PKI of a test engine, written out as the PEM files the engine config names.
pub(super) fn with_x3_config(rig: &mut Rig) -> tempfile::TempDir {
    siphon_rtp_turn::tls::install_crypto_provider();
    let ca_key = rcgen::KeyPair::generate().expect("ca key");
    let mut ca_params = rcgen::CertificateParams::new(Vec::new()).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca");
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let client_key = rcgen::KeyPair::generate().expect("client key");
    let client_cert = rcgen::CertificateParams::new(Vec::new())
        .expect("client params")
        .signed_by(&client_key, &issuer)
        .expect("client cert");
    let directory = tempfile::tempdir().expect("tempdir");
    let write = |name: &str, contents: String| {
        let path = directory.path().join(name);
        std::fs::write(&path, contents).expect("write");
        path
    };
    rig.engine.x3_config = Some(Arc::new(crate::x3::X3Config {
        client_cert: write("client.pem", client_cert.pem()),
        client_key: write("client.key", client_key.serialize_pem()),
        ca: write("ca.pem", ca_cert.pem()),
        network_function_id: "nf".to_string(),
        interception_point_id: "ip".to_string(),
        buffer_packets: 512,
        keepalive: Duration::from_secs(30),
    }));
    directory
}

fn attach_command(call_id: &str, xid: Xid, target: &str) -> Command {
    Command::AttachX3 {
        call_id: call_id.into(),
        from_tag: "tag-a".into(),
        delivery: "127.0.0.1:1".into(),
        xid,
        correlation_id: 7,
        target_leg: if target == "caller" {
            siphon_rtp_proto::X3TargetLeg::Caller
        } else {
            siphon_rtp_proto::X3TargetLeg::Callee
        },
    }
}

async fn attach_for_real(rig: &Rig, call_id: &str, xid: Xid, target: &str) {
    let attached = rig
        .engine
        .handle(CLIENT, attach_command(call_id, xid, target))
        .await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
}

fn delivered_of(rig: &Rig, call_id: &str) -> u64 {
    rig.engine
        .x3_sessions
        .get(call_id)
        .map(|sessions| sessions.iter().map(|s| s.factory.queued() as u64).sum())
        .unwrap_or(0)
}

/// An `attach_x3` on a joined call (the collapsed two-leg host, and the lender) is accepted and
/// delivers what each speaker sends.
#[test]
fn a_real_attach_on_a_joined_call_delivers_what_each_speaker_sends() {
    on_big_stack(async {
        for (two_leg, call_id) in [
            (true, CALLER_CALL),
            (false, CALLER_CALL),
            (true, BROWSER_CALL),
        ] {
            let mut rig = if two_leg {
                two_leg_rig().await
            } else {
                rig(HostKeying::Plain).await
            };
            let _config = with_x3_config(&mut rig);
            rig.join_ok().await;
            attach_for_real(&rig, call_id, xid_of(1), "caller").await;
            let start = delivered_of(&rig, call_id);
            rig.browser_sends(100, 10).await;
            tokio::time::sleep(Duration::from_millis(150)).await;
            let after_browser = delivered_of(&rig, call_id);
            assert!(
                after_browser > start,
                "{call_id} two_leg={two_leg}: the browser"
            );
            rig.caller_sends(300, 10).await;
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert!(
                delivered_of(&rig, call_id) > after_browser,
                "{call_id} two_leg={two_leg}: the caller"
            );
        }
    });
}

/// After the unjoin the collapsed host is a single-leg call: an attach on it delivers what its party
/// sends.
#[test]
fn an_attach_on_the_host_after_the_unjoin_delivers() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let _config = with_x3_config(&mut rig);
        rig.join_ok().await;
        rig.engine.handle(CLIENT, unjoin_command()).await;
        attach_for_real(&rig, CALLER_CALL, xid_of(1), "caller").await;
        let start = delivered_of(&rig, CALLER_CALL);
        rig.caller_sends(300, 10).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(delivered_of(&rig, CALLER_CALL) > start);
    });
}

/// A target naming the leg a two-leg host's join released is refused with a plain token; the kept
/// leg's name is accepted, for a kept caller and a kept callee alike.
#[test]
fn an_attach_naming_the_released_leg_is_refused_and_the_kept_leg_accepted() {
    on_big_stack(async {
        for (kept_tag, kept, released) in [
            (CALLER_TAG, "caller", "callee"),
            (CALLEE_TAG, "callee", "caller"),
        ] {
            let mut rig = two_leg_rig().await;
            let _config = with_x3_config(&mut rig);
            let joined = rig
                .engine
                .handle(
                    CLIENT,
                    Command::JoinLeg {
                        call_id: CALLER_CALL.into(),
                        from_tag: kept_tag.into(),
                        leg: JoinedLeg {
                            call_id: BROWSER_CALL.into(),
                            from_tag: BROWSER_TAG.into(),
                        },
                    },
                )
                .await;
            assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
            let refused = rig
                .engine
                .handle(CLIENT, attach_command(CALLER_CALL, xid_of(1), released))
                .await;
            assert!(
                reason_of(&refused).contains("x3-target-not-on-call"),
                "kept {kept}: {refused:?}"
            );
            assert!(!rig.engine.x3_sessions.contains_key(CALLER_CALL));
            attach_for_real(&rig, CALLER_CALL, xid_of(2), kept).await;
        }
    });
}

/// A kernel-relayed two-leg host intercepted for real (the interception holds it in userspace) is
/// restored by a failed join exactly as an unintercepted one is, and its warrant keeps its meaning.
#[test]
fn an_intercepted_kernel_host_is_restored_by_a_failed_join_and_keeps_its_warrant() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let _config = with_x3_config(&mut rig);
        attach_for_real(&rig, CALLER_CALL, xid_of(1), "callee").await;
        let flag_before: Vec<bool> = rig
            .engine
            .x3_sessions
            .get(CALLER_CALL)
            .map(|s| s.iter().map(|x| x.target_is_caller).collect())
            .unwrap_or_default();
        rig.engine
            .join_retarget_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let joined = rig
            .engine
            .handle(
                CLIENT,
                Command::JoinLeg {
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLEE_TAG.into(),
                    leg: JoinedLeg {
                        call_id: BROWSER_CALL.into(),
                        from_tag: BROWSER_TAG.into(),
                    },
                },
            )
            .await;
        let reason = reason_of(&joined);
        assert!(reason.contains("injected"), "the fault ran: {reason}");
        assert!(!reason.contains("delete call"), "{reason}");
        let flag_after: Vec<bool> = rig
            .engine
            .x3_sessions
            .get(CALLER_CALL)
            .map(|s| s.iter().map(|x| x.target_is_caller).collect())
            .unwrap_or_default();
        assert_eq!(flag_before, flag_after, "the warrant is as it was attached");
        let before = delivered_of(&rig, CALLER_CALL);
        // Anything the callee was sent earlier is not what is asked: read it off first.
        {
            let (callee, _) = rig.callee.as_ref().expect("callee");
            let mut buffer = [0u8; 2048];
            while callee.try_recv_from(&mut buffer).is_ok() {}
        }
        rig.caller_sends(60, 10).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(delivered_of(&rig, CALLER_CALL) > before);
        let (callee, _) = rig.callee.as_ref().expect("callee");
        let mut buffer = [0u8; 2048];
        assert!(
            tokio::time::timeout(Duration::from_millis(500), callee.recv_from(&mut buffer))
                .await
                .is_ok(),
            "caller to callee relays"
        );
    });
}

/// While a join is being ended (the pair is taken, the calls are put back) a verb that would rebuild
/// either call's media is refused `call-joined`, and a join over them is busy.
#[test]
fn a_verb_landing_while_a_join_is_put_back_is_refused_call_joined() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::BeforeRestore);
        let driver = async {
            reached.notified().await;
            let (_socket, address) = super::ice_lite_local::bound_on(9).await;
            for (call_id, tag) in [(CALLER_CALL, CALLER_TAG), (BROWSER_CALL, BROWSER_TAG)] {
                let answered = rig
                    .engine
                    .handle(
                        CLIENT,
                        Command::Reoffer {
                            call_id: call_id.into(),
                            from_tag: tag.into(),
                            sdp: sdp_for(address, true),
                            profile: Default::default(),
                        },
                    )
                    .await;
                assert!(reason_of(&answered).contains("call-joined"), "{answered:?}");
            }
            let again = rig.join().await;
            assert!(reason_of(&again).contains("join-leg-busy"), "{again:?}");
            resume.notify_one();
        };
        let (unjoined, ()) = tokio::time::timeout(LONG, async {
            tokio::join!(rig.engine.handle(CLIENT, unjoin_command()), driver)
        })
        .await
        .expect("the unjoin answers");
        assert!(matches!(unjoined, CmdResult::Ok { .. }), "{unjoined:?}");
    });
}

/// A failed join with a warrant on the released leg of an unintercepted-for-real host (injected
/// sessions only) must still end nothing: the warrant is ended at the record, never before.
#[test]
fn a_warrant_on_the_released_leg_is_ended_only_at_the_record() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let _released = inject_session_as(&rig.engine, CALLER_CALL, xid_of(2), "mdf.example.net:2");
        if let Some(mut sessions) = rig.engine.x3_sessions.get_mut(CALLER_CALL) {
            sessions[0].target_is_caller = false;
        }
        rig.events_of();
        let joined = join_at(&rig, JoinPoint::BeforeRecord, async {
            assert!(
                rig.engine.x3_sessions.contains_key(CALLER_CALL),
                "not ended yet"
            );
        })
        .await;
        assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
        assert_eq!(
            x3_ends(&mut rig),
            vec![(CALLER_CALL.to_string(), X3EndReason::TargetLeft)]
        );
    });
}

/// A verb that dials a bot holds the call from before its dial: a join over the call is busy and
/// changes nothing, and once the call is joined the same hold is refused `call-joined`.
#[test]
fn a_join_over_a_call_a_bot_verb_is_working_on_is_busy_and_a_joined_call_is_not_held() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let hold = rig.engine.join_verb_guard(BROWSER_CALL).expect("hold");
        let busy = rig.join().await;
        assert!(reason_of(&busy).contains("join-leg-busy"), "{busy:?}");
        assert_eq!(kind_of(&rig, BROWSER_CALL), PipelineKind::Media);
        assert!(rig.engine.media().is_media_call(BROWSER_CALL));
        drop(hold);
        assert!(rig.engine.joins.is_empty());
        rig.join_ok().await;
        let refused = rig.engine.join_verb_guard(BROWSER_CALL).err();
        assert!(
            refused.is_some_and(|reason| reason.starts_with("call-joined:")),
            "a joined call is not held by a bot verb"
        );
        assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
    });
}

/// An SDES host kept on the actor by an interception joins without hanging on the interception lock,
/// and the join keeps both directions flowing.
#[test]
fn an_intercepted_sdes_host_joins_without_relocking_the_interception_lock() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Sdes).await;
        let _config = with_x3_config(&mut rig);
        attach_for_real(&rig, CALLER_CALL, xid_of(1), "caller").await;
        tokio::time::timeout(LONG, rig.join_ok())
            .await
            .expect("the join does not hang");
        rig.browser_sends(100, 25).await;
        assert!(rig.caller_hears_loud(Duration::from_millis(500)).await);
    });
}

// ----------------------------------------------------------------------------------------------
// Verbs that name a second call, the choke point of every hold, and the end of a hold.

use siphon_rtp_proto::{
    RecordingChannels, RecordingDirection, RecordingFormat, RecordingInput, RecordingOwnerEgress,
    RecordingSource, WsTeeDirection,
};

const THIRD_CALL: &str = "third-call";
const THIRD_TAG: &str = "third-tag";

/// A call of its own, answered by the engine on PCMU, for a verb of the host or lender to name.
async fn third_call(rig: &Rig) -> UdpSocket {
    let (phone, address) = phone().await;
    let answered = rig
        .engine
        .handle(
            CLIENT,
            Command::AnswerLocal {
                call_id: THIRD_CALL.into(),
                from_tag: THIRD_TAG.into(),
                sdp: sdp_single_codec(address, 0, "PCMU"),
                profile: Default::default(),
            },
        )
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    phone
}

fn host_source() -> RecordingSource {
    RecordingSource {
        call_id: CALLER_CALL.into(),
        from_tag: CALLER_TAG.into(),
    }
}

fn start_recording_of(path: &std::path::Path, additional_sources: Vec<RecordingSource>) -> Command {
    Command::StartRecording {
        call_id: THIRD_CALL.into(),
        from_tag: THIRD_TAG.into(),
        recording_dir: None,
        format: Some(RecordingFormat::Wav),
        direction: Some(RecordingDirection::Ingress),
        channels: Some(if additional_sources.is_empty() {
            RecordingChannels::Mono
        } else {
            RecordingChannels::Stereo
        }),
        max_duration_ms: None,
        silence_ms: None,
        path: Some(path.to_string_lossy().into_owned()),
        bitrate_bps: None,
        additional_sources,
    }
}

fn tee_of(call_id: &str, tag: &str, ws_uri: &str, additional: Vec<RecordingSource>) -> Command {
    Command::AttachWsTee {
        stream_id: None,
        call_id: call_id.into(),
        from_tag: tag.into(),
        ws_uri: ws_uri.into(),
        direction: WsTeeDirection::Caller,
        channels: Some(if additional.is_empty() { 1 } else { 2 }),
        sample_rate: None,
        additional_sources: additional,
    }
}

fn add_source_command(recording_id: &str) -> Command {
    Command::AddRecordingSource {
        call_id: THIRD_CALL.into(),
        from_tag: THIRD_TAG.into(),
        recording_id: recording_id.into(),
        source: host_source(),
        ingress: RecordingInput::Left,
        egress: RecordingInput::None,
        owner_egress: RecordingOwnerEgress::Record,
        label: None,
    }
}

async fn running_recording(rig: &Rig, directory: &tempfile::TempDir) -> String {
    let started = rig
        .engine
        .handle(
            CLIENT,
            start_recording_of(&directory.path().join("third.wav"), Vec::new()),
        )
        .await;
    match started {
        CmdResult::Ok {
            recording_id: Some(id),
            ..
        } => id,
        other => panic!("the recording starts, got {other:?}"),
    }
}

/// The three verbs that take a second call's audio, each naming the host as that call.
async fn the_three_source_verbs(rig: &Rig, recording_id: &str) -> Vec<(&'static str, CmdResult)> {
    let directory = tempfile::tempdir().expect("tempdir");
    vec![
        (
            "add_recording_source",
            rig.engine
                .handle(CLIENT, add_source_command(recording_id))
                .await,
        ),
        (
            "start_recording",
            rig.engine
                .handle(
                    CLIENT,
                    start_recording_of(&directory.path().join("two.wav"), vec![host_source()]),
                )
                .await,
        ),
        (
            "attach_ws_tee",
            rig.engine
                .handle(
                    CLIENT,
                    tee_of(
                        THIRD_CALL,
                        THIRD_TAG,
                        "ws://127.0.0.1:1/unreachable",
                        vec![host_source()],
                    ),
                )
                .await,
        ),
    ]
}

/// A source that is already joined is refused by name by all three verbs, and nothing is tapped.
#[test]
fn a_source_naming_a_joined_call_is_refused_call_joined_by_all_three_verbs() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let _phone = third_call(&rig).await;
        let directory = tempfile::tempdir().expect("tempdir");
        let recording = running_recording(&rig, &directory).await;
        rig.join_ok().await;
        for (verb, result) in the_three_source_verbs(&rig, &recording).await {
            assert!(
                reason_of(&result).contains("call-joined:"),
                "{verb}: {result:?}"
            );
        }
        assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
    });
}

/// The same three verbs landing while a join holds the call (the commit window) are refused by name.
#[test]
fn a_source_naming_a_call_a_join_is_working_on_is_refused_call_joined() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let _phone = third_call(&rig).await;
        let directory = tempfile::tempdir().expect("tempdir");
        let recording = running_recording(&rig, &directory).await;
        let joined = join_at(&rig, JoinPoint::AfterLock, async {
            for (verb, result) in the_three_source_verbs(&rig, &recording).await {
                assert!(
                    reason_of(&result).contains("call-joined:"),
                    "{verb}: {result:?}"
                );
            }
        })
        .await;
        assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
    });
}

/// A WebSocket server that takes the connection and waits to be released before it answers the
/// handshake: the verb that dials it is held in its dial. Returns the URI, the signal that the
/// connection arrived, and the release.
async fn slow_ws_server() -> (String, Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
    use futures_util::StreamExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    let arrived = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let (signal, wait) = (arrived.clone(), release.clone());
    tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        signal.notify_one();
        wait.notified().await;
        if let Ok(socket) = tokio_tungstenite::accept_async(stream).await {
            let (_sink, mut source) = socket.split();
            while source.next().await.is_some() {}
        }
    });
    (format!("ws://{address}/tee"), arrived, release)
}

/// A real verb held in its dial keeps a join off the calls it names, the call it addresses and every
/// source it takes: the join answers busy, and goes through once the verb is done. Removing the
/// verb's guard lets the join in, which is what turns this red.
#[test]
fn a_join_over_a_call_a_tee_is_dialling_for_is_busy_until_the_tee_is_done() {
    on_big_stack(async {
        // (the tee's own call, its additional sources): a single-call tee on the host, and a
        // multi-source tee of another call that takes the host as a source.
        for (own_call, own_tag, additional) in [
            (CALLER_CALL, CALLER_TAG, Vec::new()),
            (THIRD_CALL, THIRD_TAG, vec![host_source()]),
        ] {
            let rig = rig(HostKeying::Plain).await;
            let _phone = third_call(&rig).await;
            let (uri, arrived, release) = slow_ws_server().await;
            let tee = rig
                .engine
                .handle(CLIENT, tee_of(own_call, own_tag, &uri, additional));
            let during = async {
                arrived.notified().await;
                let busy = rig.join().await;
                release.notify_one();
                busy
            };
            let (teed, busy) = tokio::time::timeout(LONG, async { tokio::join!(tee, during) })
                .await
                .expect("the tee and the join answer");
            assert!(matches!(teed, CmdResult::Ok { .. }), "{own_call}: {teed:?}");
            assert!(
                reason_of(&busy).contains("join-leg-busy"),
                "{own_call}: {busy:?}"
            );
            assert_eq!(rig.kinds().0, PipelineKind::Media, "{own_call}");
        }
    });
}

/// A verb whose future is dropped in its dial lets go of its calls: a join that follows is not busy.
#[test]
fn a_cancelled_tee_releases_its_hold_on_the_calls() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let (uri, arrived, _release) = slow_ws_server().await;
        let tee = rig
            .engine
            .handle(CLIENT, tee_of(CALLER_CALL, CALLER_TAG, &uri, Vec::new()));
        let dialling = async {
            arrived.notified().await;
        };
        let cancelled = tokio::select! {
            () = dialling => true,
            _ = tee => false,
        };
        assert!(cancelled, "the tee was still dialling when dropped");
        rig.join_ok().await;
    });
}

/// A join that is refused on what the calls are (no peer address to relay to) changes nothing: the
/// host stays a source of the recording it was added to, no `recording_source_removed` is sent, and
/// a warrant on either leg is not ended.
#[test]
fn a_refused_join_leaves_an_added_recording_source_and_ends_no_warrant() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        let _phone = third_call(&rig).await;
        let directory = tempfile::tempdir().expect("tempdir");
        let recording = running_recording(&rig, &directory).await;
        let added = rig
            .engine
            .handle(CLIENT, add_source_command(&recording))
            .await;
        assert!(matches!(added, CmdResult::Ok { .. }), "{added:?}");
        let _warrant = inject_session_as(&rig.engine, CALLER_CALL, xid_of(2), "mdf.example.net:2");
        if let Some(mut call) = rig.engine.calls.get_mut(CALLER_CALL) {
            call.near.remote_rtp = None;
        }
        rig.events_of();
        let refused = rig.join().await;
        assert!(
            reason_of(&refused).contains("no-peer-address"),
            "{refused:?}"
        );
        let removed = rig
            .events_of()
            .into_iter()
            .filter(|event| matches!(event, Event::RecordingSourceRemoved { .. }))
            .count();
        assert_eq!(removed, 0, "the source stays on the recording");
        assert!(rig
            .engine
            .recordings
            .get(&recording)
            .is_some_and(|recording| recording.added.len() == 1));
        assert!(rig.engine.x3_sessions.contains_key(CALLER_CALL));
        assert!(x3_ends(&mut rig).is_empty());
    });
}

/// The hold of every verb is refused on a call a join owns: a joined host or lender, and a call a
/// join holds the claim on. The relay is not touched and keeps carrying audio.
#[test]
fn a_hold_on_a_joined_or_claimed_call_is_refused_and_the_relay_goes_on() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        let during = join_at(&rig, JoinPoint::AfterLock, async {
            for call_id in [CALLER_CALL, BROWSER_CALL] {
                let refused = rig
                    .engine
                    .hold_in_userspace(call_id, PromotionReason::MediaOp, PromoteMode::Processing)
                    .await;
                assert!(
                    refused.is_err_and(|reason| reason.starts_with("call-joined:")),
                    "{call_id}: claimed"
                );
            }
        })
        .await;
        assert!(matches!(during, CmdResult::Ok { .. }), "{during:?}");
        for call_id in [CALLER_CALL, BROWSER_CALL] {
            let refused = rig
                .engine
                .hold_in_userspace(call_id, PromotionReason::Recording, PromoteMode::RelayOnly)
                .await;
            assert!(
                refused.is_err_and(|reason| reason.starts_with("call-joined:")),
                "{call_id}: joined"
            );
        }
        assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
        rig.browser_sends(100, 25).await;
        assert!(rig.caller_hears_loud(Duration::from_millis(500)).await);
    });
}

/// A release that ends while a join is being made (a recording finishing, a bot socket closing)
/// leaves the join's relay where it is: the host's two-leg flows are not reinstalled over it.
#[test]
fn a_release_in_the_commit_window_does_not_deregister_the_join_relay() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let joined = join_at(&rig, JoinPoint::BeforeRecord, async {
            rig.engine
                .release_userspace_hold(CALLER_CALL, PromotionReason::AudioRecording)
                .await;
            assert!(
                rig.engine.media().is_media_call(CALLER_CALL),
                "the relay is still registered"
            );
        })
        .await;
        assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
        rig.browser_sends(100, 25).await;
        assert!(rig.caller_hears_loud(Duration::from_millis(500)).await);
    });
}

/// A hold held open in its awaits keeps a join off the call (busy), and the join goes through after.
#[test]
fn a_join_over_a_call_with_a_hold_in_flight_is_busy() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::InHold);
        let hold = rig.engine.hold_in_userspace(
            CALLER_CALL,
            PromotionReason::MediaOp,
            PromoteMode::Processing,
        );
        let during = async {
            reached.notified().await;
            let busy = rig.join().await;
            resume.notify_one();
            busy
        };
        let (held, busy) = tokio::time::timeout(LONG, async { tokio::join!(hold, during) })
            .await
            .expect("the hold and the join answer");
        assert!(held.is_ok(), "{held:?}");
        assert!(reason_of(&busy).contains("join-leg-busy"), "{busy:?}");
        rig.join_ok().await;
    });
}

/// A call re-created under the host's id while the join is made (the host mismatch is found in
/// the record) leaves the lender unmarked: the lender is put back before the join unwinds.
#[test]
fn a_host_replaced_before_the_join_is_recorded_does_not_leave_the_lender_lent() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let joined = join_at(&rig, JoinPoint::BeforeRecord, async {
            if let Some(mut call) = rig.engine.calls.get_mut(CALLER_CALL) {
                call.instance += 1;
            }
        })
        .await;
        assert!(reason_of(&joined).contains(CALLER_CALL), "{joined:?}");
        assert_ne!(kind_of(&rig, BROWSER_CALL), PipelineKind::Lent);
        assert_ne!(kind_of(&rig, CALLER_CALL), PipelineKind::Joined);
        assert!(rig.engine.joins.is_empty());
        // The join's own relay is stopped, by identity, though the call it was made for is gone:
        // nothing is left registered under the id for the call that took its place.
        assert!(!rig.engine.media().is_media_call(CALLER_CALL));
    });
}

/// What a kept callee that came out of a join is, once the join is over: the leg that stayed is the
/// call's one leg, a warrant naming the released leg is refused and one naming the kept leg
/// delivers what that party sends, as from the target.
#[test]
fn a_kept_leg_after_the_unjoin_maps_target_leg_and_delivers() {
    on_big_stack(async {
        for (kept_tag, kept, released) in [
            (CALLEE_TAG, "callee", "caller"),
            (CALLER_TAG, "caller", "callee"),
        ] {
            let mut rig = two_leg_rig().await;
            let _config = with_x3_config(&mut rig);
            let joined = rig
                .engine
                .handle(
                    CLIENT,
                    Command::JoinLeg {
                        call_id: CALLER_CALL.into(),
                        from_tag: kept_tag.into(),
                        leg: JoinedLeg {
                            call_id: BROWSER_CALL.into(),
                            from_tag: BROWSER_TAG.into(),
                        },
                    },
                )
                .await;
            assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
            let unjoined = rig
                .engine
                .handle(
                    CLIENT,
                    Command::UnjoinLeg {
                        call_id: CALLER_CALL.into(),
                        from_tag: kept_tag.into(),
                    },
                )
                .await;
            assert!(matches!(unjoined, CmdResult::Ok { .. }), "{unjoined:?}");
            let refused = rig
                .engine
                .handle(CLIENT, attach_command(CALLER_CALL, xid_of(1), released))
                .await;
            assert!(
                reason_of(&refused).contains("x3-target-not-on-call"),
                "kept {kept}: {refused:?}"
            );
            attach_for_real(&rig, CALLER_CALL, xid_of(2), kept).await;
            // The surviving party is the call's one leg: the warrant reads "the target is that leg".
            let flags: Vec<bool> = rig
                .engine
                .x3_sessions
                .get(CALLER_CALL)
                .map(|sessions| sessions.iter().map(|s| s.target_is_caller).collect())
                .unwrap_or_default();
            assert_eq!(flags, vec![true], "kept {kept}");
            let before = delivered_of(&rig, CALLER_CALL);
            // The surviving party talks to the engine.
            if kept == "caller" {
                rig.caller_sends(300, 10).await;
            } else {
                let (callee, toward) = rig.callee.as_ref().expect("callee");
                for sequence in 0..10u16 {
                    let _ = callee
                        .send_to(
                            &ulaw_rtp_packet(sequence, 0x0D0D_0D0D, ulaw_byte(9000)),
                            *toward,
                        )
                        .await;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(
                delivered_of(&rig, CALLER_CALL) > before,
                "kept {kept}: the party's audio is delivered"
            );
        }
    });
}

// ----------------------------------------------------------------------------------------------
// A join settles the calls it leaves un-joined; claims have owners.

/// A kernel host (two legs, relayed in the kernel) that is a recording's added source is promoted to
/// userspace for it. A join that releases the source and then fails restores the host as a kernel
/// relay, never asks for it to be deleted, and it ends `Passthrough` and relaying.
#[test]
fn a_kernel_host_that_is_an_added_source_is_restored_by_a_failed_join() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let _phone = third_call(&rig).await;
        let directory = tempfile::tempdir().expect("tempdir");
        let recording = running_recording(&rig, &directory).await;
        let added = rig
            .engine
            .handle(CLIENT, add_source_command(&recording))
            .await;
        assert!(matches!(added, CmdResult::Ok { .. }), "{added:?}");
        assert!(rig.engine.media().is_media_call(CALLER_CALL), "promoted");
        rig.engine
            .join_retarget_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let joined = rig.join().await;
        let reason = reason_of(&joined);
        assert!(reason.contains("injected"), "{reason}");
        assert!(!reason.contains("delete call"), "{reason}");
        assert_eq!(kind_of(&rig, CALLER_CALL), PipelineKind::Passthrough);
        assert!(!rig.engine.media().is_media_call(CALLER_CALL));
        {
            let (callee, _) = rig.callee.as_ref().expect("callee");
            let mut buffer = [0u8; 2048];
            while callee.try_recv_from(&mut buffer).is_ok() {}
        }
        rig.caller_sends(60, 5).await;
        let (callee, _) = rig.callee.as_ref().expect("callee");
        let mut buffer = [0u8; 2048];
        assert!(
            tokio::time::timeout(Duration::from_millis(500), callee.recv_from(&mut buffer))
                .await
                .is_ok(),
            "caller to callee relays"
        );
    });
}

/// A call replaced after the release leaves the host settled, not on a userspace relay a recording
/// that is gone was the only reason for.
#[test]
fn a_refusal_after_the_release_leaves_the_host_settled() {
    on_big_stack(async {
        let rig = two_leg_rig().await;
        let _phone = third_call(&rig).await;
        let directory = tempfile::tempdir().expect("tempdir");
        let recording = running_recording(&rig, &directory).await;
        let added = rig
            .engine
            .handle(CLIENT, add_source_command(&recording))
            .await;
        assert!(matches!(added, CmdResult::Ok { .. }), "{added:?}");
        let joined = join_at(&rig, JoinPoint::AfterLock, async {
            if let Some(mut call) = rig.engine.calls.get_mut(BROWSER_CALL) {
                call.instance += 1;
            }
        })
        .await;
        assert!(reason_of(&joined).contains("call-replaced"), "{joined:?}");
        assert_eq!(kind_of(&rig, CALLER_CALL), PipelineKind::Passthrough);
        assert!(!rig.engine.media().is_media_call(CALLER_CALL));
    });
}

/// A warrant detached from a kernel host while a join waits for the lender's key (the interception
/// release lands on a claimed call) leaves the host on the kernel relay once the join is refused: an
/// interception never changes what the call does.
#[test]
fn an_interception_detached_during_the_wait_leaves_the_host_on_the_kernel_relay() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let _config = with_x3_config(&mut rig);
        attach_for_real(&rig, CALLER_CALL, xid_of(1), "callee").await;
        assert!(rig.engine.media().is_media_call(CALLER_CALL), "held for X3");
        let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::BeforeRelease);
        let driver = async {
            reached.notified().await;
            let detached = rig
                .engine
                .handle(CLIENT, detach_xid(CALLER_CALL, xid_of(1)))
                .await;
            assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
            if let Some(mut call) = rig.engine.calls.get_mut(BROWSER_CALL) {
                call.instance += 1;
            }
            resume.notify_one();
        };
        let (joined, ()) = tokio::join!(rig.join(), driver);
        assert!(reason_of(&joined).contains("call-replaced"), "{joined:?}");
        assert_eq!(kind_of(&rig, CALLER_CALL), PipelineKind::Passthrough);
        assert!(!rig.engine.media().is_media_call(CALLER_CALL));
    });
}

/// A join arriving while an interception's release is demoting a call waits for the interception
/// lock as it would with no interception: it is not answered busy.
#[test]
fn a_join_during_an_interception_release_waits_for_the_lock_and_is_not_busy() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let _config = with_x3_config(&mut rig);
        attach_for_real(&rig, CALLER_CALL, xid_of(1), "callee").await;
        let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::InDemote);
        let detach = rig
            .engine
            .handle(CLIENT, detach_xid(CALLER_CALL, xid_of(1)));
        let driver = async {
            reached.notified().await;
            let join = rig.join();
            let release = async {
                tokio::time::sleep(Duration::from_millis(150)).await;
                resume.notify_one();
            };
            let (joined, ()) = tokio::join!(join, release);
            joined
        };
        let (detached, joined) = tokio::time::timeout(LONG, async { tokio::join!(detach, driver) })
            .await
            .expect("both answer");
        assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
        assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
    });
}

/// A claim owns only the keys it took: a join's end that finds a key under another owner refuses
/// to end the join (it is not its to end) and frees nothing of the other's, and a claim over a call
/// that is joined fails without leaving a claim behind.
#[test]
fn a_claim_frees_only_what_it_took() {
    let joins = crate::engine::join_leg::Joins::default();
    let first = joins.claim("a", "b").expect("claim");
    assert_eq!(
        joins.claim("b", "c").err(),
        Some(ClaimRefused::Held),
        "b is held"
    );
    assert!(
        !joins.is_claimed("c"),
        "the failed claim freed what it took"
    );
    joins.record("a", "b");
    assert!(
        joins.take_pair("a", false).is_none(),
        "another owner holds the keys: the join is not ended from under it"
    );
    assert!(
        joins.is_claimed("a") && joins.is_claimed("b"),
        "the refused end freed nothing of the first claim"
    );
    assert!(joins.peer_of("a").is_some(), "the join stands");
    drop(first);
    let (_, _, taken) = joins.take_pair("a", false).expect("the keys are free now");
    assert!(joins.is_claimed("a"), "the end of the join claims the pair");
    drop(taken);
    assert!(joins.is_empty());
    // A join recorded and not claimed: a claim over it fails and leaves no claim behind.
    joins.record("x", "y");
    assert_eq!(joins.claim("x", "z").err(), Some(ClaimRefused::Joined));
    assert!(!joins.is_claimed("x") && !joins.is_claimed("z"));
}

/// A claim says why it was refused, and a refusal takes no verb guard: a join that lost to another
/// join's claim leaves `verbs` empty, so the winner's last look at the verbs never sees it.
#[test]
fn a_claim_refused_by_another_claim_takes_no_verb_guard() {
    let joins = crate::engine::join_leg::Joins::default();
    let _winner = joins.claim("a", "b").expect("claim");
    assert_eq!(
        joins.claim("b", "a").err(),
        Some(ClaimRefused::Held),
        "the crossed join lost to the claim"
    );
    assert!(!joins.verbs_held("a") && !joins.verbs_held("b"));
    let held = joins.verb_guard("c").expect("guard");
    assert_eq!(
        joins.claim("c", "d").err(),
        Some(ClaimRefused::Verb),
        "a verb holds c"
    );
    drop(held);
}

/// The single-call recording takes the hold before it opens its file: on a call a join has claimed
/// it is refused `call-joined` and no file is left behind.
#[test]
fn a_recording_on_a_claimed_call_is_refused_and_leaves_no_file() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().to_string_lossy().into_owned();
        let joined = join_at(&rig, JoinPoint::AfterLock, async {
            let refused = rig
                .engine
                .start_recording(CLIENT, CALLER_CALL, Some(path.clone()))
                .await;
            assert!(reason_of(&refused).contains("call-joined:"), "{refused:?}");
            let files = std::fs::read_dir(directory.path()).expect("dir").count();
            assert_eq!(files, 0, "no file is left behind");
        })
        .await;
        assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
    });
}

/// A command naming a claimed id that is not in the table is an unknown call, not a join.
#[test]
fn a_command_naming_an_absent_claimed_call_is_an_unknown_call() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let _claim = rig.engine.joins.claim("ghost-a", "ghost-b").expect("claim");
        let answered = rig
            .engine
            .handle(
                CLIENT,
                Command::Reoffer {
                    call_id: "ghost-a".into(),
                    from_tag: "tag".into(),
                    sdp: sdp_for(rig.caller_media, true),
                    profile: Default::default(),
                },
            )
            .await;
        let reason = reason_of(&answered);
        assert!(reason.contains("unknown call"), "{reason}");
        assert!(!reason.contains("call-joined"), "{reason}");
    });
}

/// An interception-held host whose last reason is gone is not a kernel relay to restore: the rule
/// needs a reason, since an empty set is vacuously "only X3".
#[test]
fn a_userspace_host_with_no_reason_is_not_restored_as_a_kernel_relay() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let _config = with_x3_config(&mut rig);
        attach_for_real(&rig, CALLER_CALL, xid_of(1), "callee").await;
        rig.engine
            .join_retarget_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let joined = join_at(&rig, JoinPoint::AfterLock, async {
            if let Some(mut call) = rig.engine.calls.get_mut(CALLER_CALL) {
                call.promotion_reasons.clear();
            }
        })
        .await;
        let reason = reason_of(&joined);
        assert!(reason.contains("injected"), "{reason}");
        assert!(reason.contains("delete call"), "{reason}");
    });
}

/// A multi-source tee dropped in its dial lets go of every call it named.
#[test]
fn a_cancelled_multi_source_tee_releases_its_holds_on_every_source() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let _phone = third_call(&rig).await;
        let (uri, arrived, _release) = slow_ws_server().await;
        let tee = rig.engine.handle(
            CLIENT,
            tee_of(THIRD_CALL, THIRD_TAG, &uri, vec![host_source()]),
        );
        let dialling = async {
            arrived.notified().await;
        };
        let cancelled = tokio::select! {
            () = dialling => true,
            _ = tee => false,
        };
        assert!(cancelled, "the tee was still dialling when dropped");
        rig.join_ok().await;
    });
}

// ----------------------------------------------------------------------------------------------
// Round 6: the carry an answer leaves pending, the settle, the demote re-check, the stopped calls.

/// An SDES host kept on the actor by an added recording source and a warrant joins without hanging
/// on the interception lock. This exercises the pre-lock demote and carry of the release loop. It
/// cannot go red today: no relock under the lock is reachable (every release under a claim is a
/// no-op until the loop settles it before the lock is taken), so it stands as a regression test for
/// that ordering.
#[test]
fn an_intercepted_sdes_host_that_is_an_added_source_joins_without_hanging() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Sdes).await;
        let _config = with_x3_config(&mut rig);
        let _phone = third_call(&rig).await;
        let directory = tempfile::tempdir().expect("tempdir");
        let recording = running_recording(&rig, &directory).await;
        let added = rig
            .engine
            .handle(CLIENT, add_source_command(&recording))
            .await;
        assert!(matches!(added, CmdResult::Ok { .. }), "{added:?}");
        attach_for_real(&rig, CALLER_CALL, xid_of(1), "caller").await;
        rig.events_of();
        tokio::time::timeout(LONG, rig.join_ok())
            .await
            .expect("the join does not hang");
        let removed = rig
            .events_of()
            .into_iter()
            .filter(|event| matches!(event, Event::RecordingSourceRemoved { .. }))
            .count();
        assert_eq!(removed, 1, "the source is released as the join goes ahead");
        rig.browser_sends(100, 25).await;
        assert!(rig.caller_hears_loud(Duration::from_millis(500)).await);
    });
}

/// A release on a joined host whose call still carries the flows it relayed with (they are stale
/// once it is joined) does not deregister the join's relay, and audio keeps flowing.
#[test]
fn a_release_on_a_joined_host_with_stale_flows_leaves_the_relay_carrying_audio() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let flows = rig
            .engine
            .calls
            .get(CALLER_CALL)
            .map(|call| call.relay_flows.clone())
            .expect("host");
        assert!(!flows.is_empty(), "a kernel host has relay flows");
        rig.join_ok().await;
        if let Some(mut call) = rig.engine.calls.get_mut(CALLER_CALL) {
            call.relay_flows = flows;
        }
        rig.engine
            .release_userspace_hold(CALLER_CALL, PromotionReason::AudioRecording)
            .await;
        assert!(rig.engine.media().is_media_call(CALLER_CALL));
        assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
        rig.browser_sends(100, 25).await;
        assert!(rig.caller_hears_loud(Duration::from_millis(500)).await);
    });
}

/// The single-call decoded recording takes the hold before it opens its file too.
#[test]
fn a_decoded_recording_on_a_claimed_call_is_refused_and_leaves_no_file() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("claimed.wav");
        let joined = join_at(&rig, JoinPoint::AfterLock, async {
            let refused = rig
                .engine
                .start_wav_recording(
                    CLIENT,
                    CALLER_CALL,
                    CALLER_TAG,
                    crate::engine::record::DecodedRecordingRequest {
                        format: crate::engine::record::DecodedFormat::Wav,
                        direction: RecordingDirection::Ingress,
                        channels: RecordingChannels::Mono,
                        limits: Default::default(),
                        path: Some(path.to_string_lossy().into_owned()),
                        recording_dir: None,
                    },
                )
                .await;
            assert!(reason_of(&refused).contains("call-joined:"), "{refused:?}");
            assert!(!path.exists(), "no file is left behind");
        })
        .await;
        assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
    });
}

/// An answer's carry followed by a refused join: the interception and a decoded recording the
/// answer carried are still fed, because the join (refused before it commits) leaves the call alone.
#[test]
fn what_an_answer_carried_survives_a_refused_join() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let _config = with_x3_config(&mut rig);
        attach_for_real(&rig, CALLER_CALL, xid_of(1), "callee").await;
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("host.wav");
        let started = rig
            .engine
            .start_wav_recording(
                CLIENT,
                CALLER_CALL,
                CALLER_TAG,
                crate::engine::record::DecodedRecordingRequest {
                    format: crate::engine::record::DecodedFormat::Wav,
                    direction: RecordingDirection::Ingress,
                    channels: RecordingChannels::Mono,
                    limits: Default::default(),
                    path: Some(path.to_string_lossy().into_owned()),
                    recording_dir: None,
                },
            )
            .await;
        assert!(matches!(started, CmdResult::Ok { .. }), "{started:?}");
        let (uri, frames) = super::tee_server().await;
        let teed = rig
            .engine
            .handle(CLIENT, tee_of(CALLER_CALL, CALLER_TAG, &uri, Vec::new()))
            .await;
        assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
        // The answer to a re-offer re-installs the plain relay's flows over the redirect the holds
        // took: the actor is stranded and nothing feeds it until the carry puts it back.
        let flows = rig
            .engine
            .calls
            .get(CALLER_CALL)
            .map(|call| call.relay_flows.clone())
            .expect("host");
        let pinned = rig.engine.pin_call_recordings(CALLER_CALL, true);
        for (endpoint, action) in &flows {
            rig.engine
                .datapath()
                .install_flow(*endpoint, *action)
                .expect("reinstall the forward flows");
        }
        if let Some(mut call) = rig.engine.calls.get_mut(CALLER_CALL) {
            call.pipeline = PipelineKind::Passthrough;
        }
        {
            // As the answer runs it: under the verb guard the dispatcher took.
            let _hold = rig.engine.join_verb_guard(CALLER_CALL).expect("guard");
            rig.engine.carry_holds_across_answer(CALLER_CALL).await;
            rig.engine.carry_x3_across_answer(CALLER_CALL).await;
            drop(pinned);
        }
        // The attachments carry now, so what refuses is a lender tag that is not the call's leg.
        let refused = rig
            .engine
            .handle(
                CLIENT,
                Command::JoinLeg {
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLER_TAG.into(),
                    leg: siphon_rtp_proto::JoinedLeg {
                        call_id: BROWSER_CALL.into(),
                        from_tag: "not-the-leg".into(),
                    },
                },
            )
            .await;
        assert!(
            reason_of(&refused).contains("join-leg-leg-unknown"),
            "{refused:?}"
        );
        let before = delivered_of(&rig, CALLER_CALL);
        while frames.try_recv().is_ok() {}
        rig.caller_sends(60, 10).await;
        let audio = super::next_tee_audio(&frames).await;
        assert!(!audio.is_empty(), "the tee still receives audio");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            delivered_of(&rig, CALLER_CALL) > before,
            "the warrant still delivers"
        );
        let stopped = rig
            .engine
            .handle(
                CLIENT,
                Command::StopRecording {
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLER_TAG.into(),
                    recording_id: None,
                },
            )
            .await;
        assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
        let mut recorded_ms = 0;
        for _ in 0..100 {
            for event in rig.events_of() {
                if let Event::RecordingFinished { duration_ms, .. } = event {
                    recorded_ms = duration_ms;
                }
            }
            if recorded_ms > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(recorded_ms > 0, "the recording kept receiving audio");
        assert!(rig.engine.joins.is_empty());
    });
}

/// A release that landed after the release loop (the claim held, so it left the pipeline alone) and
/// a join refused after that: it is the settle that puts the host back on the kernel relay.
#[test]
fn a_release_landing_in_the_commit_window_is_settled_when_the_join_is_refused() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let _config = with_x3_config(&mut rig);
        attach_for_real(&rig, CALLER_CALL, xid_of(1), "callee").await;
        let joined = join_at(&rig, JoinPoint::AfterLock, async {
            rig.engine
                .release_userspace_hold(CALLER_CALL, PromotionReason::X3)
                .await;
            if let Some(mut call) = rig.engine.calls.get_mut(BROWSER_CALL) {
                call.instance += 1;
            }
        })
        .await;
        assert!(reason_of(&joined).contains("call-replaced"), "{joined:?}");
        assert_eq!(kind_of(&rig, CALLER_CALL), PipelineKind::Passthrough);
        assert!(!rig.engine.media().is_media_call(CALLER_CALL));
    });
}

/// A verb that rebuilds a call's media holds the call from the dispatcher on: a join that arrives
/// while it runs is busy, and it is not interleaved.
#[test]
fn a_join_arriving_while_a_verb_runs_on_the_call_is_busy() {
    on_big_stack(async {
        for answer_local in [false, true] {
            let rig = rig(HostKeying::Plain).await;
            let (_socket, address) = super::ice_lite_local::bound_on(9).await;
            let command = if answer_local {
                Command::AnswerLocal {
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLER_TAG.into(),
                    sdp: sdp_for(address, true),
                    profile: Default::default(),
                }
            } else {
                Command::Reoffer {
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLER_TAG.into(),
                    sdp: sdp_for(address, true),
                    profile: Default::default(),
                }
            };
            let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::InVerb);
            let verb = rig.engine.handle(CLIENT, command);
            let driver = async {
                reached.notified().await;
                let busy = rig.join().await;
                assert!(
                    reason_of(&busy).contains("join-leg-busy"),
                    "answer_local={answer_local}: {busy:?}"
                );
                resume.notify_one();
            };
            let (answered, ()) = tokio::time::timeout(LONG, async { tokio::join!(verb, driver) })
                .await
                .expect("the verb answers");
            assert!(
                !matches!(&answered, CmdResult::Error { reason } if reason.contains("call-joined")),
                "answer_local={answer_local}: the verb was not refused by the join: {answered:?}"
            );
            assert!(
                rig.engine.joins.is_empty(),
                "the guard and the claims are let go"
            );
        }
    });
}

/// A verb that reaches a call a join holds (claimed, paused) is refused `call-joined` before it
/// changes anything: the call keeps its pipeline and its actor.
#[test]
fn a_verb_landing_on_a_claimed_call_changes_nothing() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let (_socket, address) = super::ice_lite_local::bound_on(9).await;
        let joined = join_at(&rig, JoinPoint::AfterLock, async {
            let before = (
                kind_of(&rig, CALLER_CALL),
                rig.engine.media().registration_of(CALLER_CALL),
            );
            for command in [
                Command::Reoffer {
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLER_TAG.into(),
                    sdp: sdp_for(address, true),
                    profile: Default::default(),
                },
                Command::AnswerLocal {
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLER_TAG.into(),
                    sdp: sdp_for(address, true),
                    profile: Default::default(),
                },
            ] {
                let answered = rig.engine.handle(CLIENT, command).await;
                assert!(reason_of(&answered).contains("call-joined"), "{answered:?}");
            }
            assert_eq!(
                before,
                (
                    kind_of(&rig, CALLER_CALL),
                    rig.engine.media().registration_of(CALLER_CALL)
                )
            );
        })
        .await;
        assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
    });
}

/// The interception's hold records its reason before it promotes (so a demote that looks meanwhile
/// leaves the actor alone), and takes it back when the promotion fails.
#[test]
fn the_x3_hold_records_its_reason_early_and_takes_it_back_on_failure() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let _config = with_x3_config(&mut rig);
        let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::InHold);
        let attach = rig
            .engine
            .handle(CLIENT, attach_command(CALLER_CALL, xid_of(1), "callee"));
        let driver = async {
            reached.notified().await;
            assert!(
                rig.engine
                    .calls
                    .get(CALLER_CALL)
                    .is_some_and(|call| call.promotion_reasons.contains(&PromotionReason::X3)),
                "the reason is there while the promotion runs"
            );
            resume.notify_one();
        };
        let (attached, ()) = tokio::time::timeout(LONG, async { tokio::join!(attach, driver) })
            .await
            .expect("the attach answers");
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");

        // A promotion that fails leaves no reason behind.
        let rig = two_leg_rig().await;
        if let Some(mut call) = rig.engine.calls.get_mut(CALLER_CALL) {
            call.relay_flows.clear();
            call.pipeline = PipelineKind::Passthrough;
        }
        let held = rig
            .engine
            .hold_in_userspace(CALLER_CALL, PromotionReason::X3, PromoteMode::RelayOnly)
            .await;
        assert!(held.is_err(), "{held:?}");
        assert!(
            rig.engine
                .calls
                .get(CALLER_CALL)
                .is_some_and(|call| call.promotion_reasons.is_empty()),
            "the early reason was taken back"
        );
    });
}

/// The end of a join that finds a call held by another owner does not leak the join: it retries
/// until the hold is gone, then ends the join.
#[test]
fn the_end_of_a_join_retries_while_a_stranger_holds_the_call() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        rig.engine.joins.hold_foreign(CALLER_CALL);
        let driver = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            rig.engine.joins.release_foreign(CALLER_CALL);
        };
        let (ended, ()) = tokio::time::timeout(LONG, async {
            tokio::join!(rig.engine.handle(CLIENT, unjoin_command()), driver)
        })
        .await
        .expect("the unjoin answers");
        assert!(matches!(ended, CmdResult::Ok { .. }), "{ended:?}");
        assert!(rig.engine.joins.is_empty(), "the join is gone");
        assert_ne!(kind_of(&rig, CALLER_CALL), PipelineKind::Joined);
    });
}

/// A transient claim (a join that took the keys and is about to answer busy on the verb) does not
/// stop the carry of the answer that holds the verb guard.
#[test]
fn a_transient_claim_does_not_skip_the_carry_of_an_answer() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let _config = with_x3_config(&mut rig);
        attach_for_real(&rig, CALLER_CALL, xid_of(1), "callee").await;
        let flows = rig
            .engine
            .calls
            .get(CALLER_CALL)
            .map(|call| call.relay_flows.clone())
            .expect("host");
        for (endpoint, action) in &flows {
            rig.engine
                .datapath()
                .install_flow(*endpoint, *action)
                .expect("reinstall the forward flows");
        }
        if let Some(mut call) = rig.engine.calls.get_mut(CALLER_CALL) {
            call.pipeline = PipelineKind::Passthrough;
        }
        {
            let _hold = rig.engine.join_verb_guard(CALLER_CALL).expect("guard");
            // A join's claim() took the key and has not yet seen the guard.
            rig.engine.joins.hold_foreign(CALLER_CALL);
            rig.engine.carry_holds_across_answer(CALLER_CALL).await;
            rig.engine.carry_x3_across_answer(CALLER_CALL).await;
            rig.engine.joins.release_foreign(CALLER_CALL);
        }
        let before = delivered_of(&rig, CALLER_CALL);
        rig.caller_sends(60, 10).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            delivered_of(&rig, CALLER_CALL) > before,
            "the warrant still delivers: the carry ran"
        );
    });
}

/// A join refused on a verb held the keys for a moment: a release that skipped its demote meanwhile
/// is redone by that refusal.
#[test]
fn a_join_refused_busy_settles_the_calls() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let _config = with_x3_config(&mut rig);
        attach_for_real(&rig, CALLER_CALL, xid_of(1), "callee").await;
        assert!(rig.engine.media().is_media_call(CALLER_CALL));
        let hold = rig.engine.join_verb_guard(CALLER_CALL).expect("guard");
        // The release landed while a transient claim held the key, so it left the media alone.
        rig.engine.joins.hold_foreign(CALLER_CALL);
        rig.engine
            .release_userspace_hold(CALLER_CALL, PromotionReason::X3)
            .await;
        rig.engine.joins.release_foreign(CALLER_CALL);
        assert!(rig.engine.media().is_media_call(CALLER_CALL), "skipped");
        // The join finds the verb guard and answers busy, then settles.
        let busy = rig.join().await;
        assert!(reason_of(&busy).contains("join-leg-busy"), "{busy:?}");
        drop(hold);
        assert_eq!(kind_of(&rig, CALLER_CALL), PipelineKind::Passthrough);
        assert!(!rig.engine.media().is_media_call(CALLER_CALL));
        assert!(rig.engine.joins.is_empty());
    });
}

/// `unjoin_leg` that finds a call held by a stranger answers busy (not "not joined") and the join
/// stands; once the stranger is gone it ends.
#[test]
fn unjoin_under_a_foreign_claim_is_busy_and_the_join_stands() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        rig.engine.joins.hold_foreign(CALLER_CALL);
        let busy = rig.engine.handle(CLIENT, unjoin_command()).await;
        assert!(reason_of(&busy).contains("join-leg-busy"), "{busy:?}");
        assert!(rig.engine.joins.peer_of(CALLER_CALL).is_some());
        rig.engine.joins.release_foreign(CALLER_CALL);
        let ended = rig.engine.handle(CLIENT, unjoin_command()).await;
        assert!(matches!(ended, CmdResult::Ok { .. }), "{ended:?}");
    });
}

/// The end of a call that is going away does not leak its join when a stranger holds the claim: the
/// join is ended regardless.
#[test]
fn deleting_a_joined_call_ends_the_join_under_a_foreign_claim() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        rig.engine.joins.hold_foreign(CALLER_CALL);
        let deleted = tokio::time::timeout(
            LONG,
            rig.engine.handle(CLIENT, delete(BROWSER_CALL, BROWSER_TAG)),
        )
        .await
        .expect("the delete answers");
        assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
        assert!(rig.engine.joins.peer_of(CALLER_CALL).is_none());
        assert!(rig.engine.joins.peer_of(BROWSER_CALL).is_none());
        rig.engine.joins.release_foreign(CALLER_CALL);
        assert!(rig.engine.joins.is_empty());
    });
}

/// The sweep leaves a call a join works on alone: its stored `Forward` rules are not written over
/// the join relay's `Redirect`.
#[test]
fn the_latch_sweep_skips_a_call_a_join_holds() {
    on_big_stack(async {
        let datapath = super::LatchLearningDatapath::new();
        let engine = Engine::new(datapath.clone());
        let (_phone_a, addr_a) = super::phone().await;
        let (_phone_b, addr_b) = super::phone().await;
        for command in [
            Command::Offer {
                call_id: "nat-call".into(),
                from_tag: "tag-a".into(),
                sdp: super::sdp_for(addr_a, true),
                profile: Default::default(),
                association: None,
            },
            Command::Answer {
                call_id: "nat-call".into(),
                from_tag: "tag-a".into(),
                to_tag: "tag-b".into(),
                sdp: super::sdp_for(addr_b, true),
                profile: Default::default(),
                association: None,
            },
        ] {
            engine.handle(CLIENT, command).await;
        }
        let far_rtp = engine.calls.get("nat-call").expect("call").far_leg().rtp.id;
        let learned: std::net::SocketAddr = "203.0.113.7:40004".parse().expect("addr");
        datapath.set_learned(far_rtp, learned);
        engine.joins.hold_foreign("nat-call");
        let _ = datapath.take_installs();
        engine.refresh_latched_destinations().await;
        assert!(
            datapath.take_installs().is_empty(),
            "a claimed call is not reprogrammed"
        );
        engine.joins.release_foreign("nat-call");
        engine.refresh_latched_destinations().await;
        assert_eq!(datapath.take_installs().len(), 1, "a free call still is");
    });
}

/// Two dispatcher guards on one call both proceed (the guard is counted); the guard of a verb on the
/// call goes when the verb does.
#[test]
fn two_guards_on_one_call_both_proceed_and_both_let_go() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let command = delete(CALLER_CALL, CALLER_TAG);
        let play = |call: &str, tag: &str| Command::StopMedia {
            call_id: call.into(),
            from_tag: tag.into(),
            play_id: None,
        };
        let first = rig
            .engine
            .join_dispatch_guard(CLIENT, &play(CALLER_CALL, CALLER_TAG))
            .expect("first");
        let second = rig
            .engine
            .join_dispatch_guard(CLIENT, &play(CALLER_CALL, CALLER_TAG))
            .expect("second");
        assert!(first.is_some() && second.is_some());
        assert!(!rig.engine.joins.is_empty());
        drop(first);
        assert!(!rig.engine.joins.is_empty(), "one is still held");
        drop(second);
        assert!(rig.engine.joins.is_empty());
        // Delete is answered by a joined call, so it takes no guard.
        let none = rig.engine.join_dispatch_guard(CLIENT, &command);
        assert!(none.is_ok_and(|hold| hold.is_none()));
    });
}

/// A caller that does not own the call is passed on unguarded and answered `unknown call`; it holds
/// no guard.
#[test]
fn a_caller_that_does_not_own_the_call_holds_no_guard() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let stranger = ClientId(99);
        let _events = rig.engine.register_client(stranger);
        let command = Command::StopMedia {
            call_id: CALLER_CALL.into(),
            from_tag: CALLER_TAG.into(),
            play_id: None,
        };
        let guard = rig.engine.join_dispatch_guard(stranger, &command);
        assert!(guard.is_ok_and(|hold| hold.is_none()));
        assert!(rig.engine.joins.is_empty(), "no guard is held");
        let answered = rig.engine.handle(stranger, command).await;
        assert!(
            reason_of(&answered).contains("unknown call"),
            "{answered:?}"
        );
        assert!(rig.engine.joins.is_empty());
    });
}

/// The dispatcher's guard refuses `call-joined` when a claim is there at the moment it is taken.
#[test]
fn the_dispatcher_guard_refuses_a_call_a_join_holds() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        rig.engine.joins.hold_foreign(CALLER_CALL);
        let command = Command::StopMedia {
            call_id: CALLER_CALL.into(),
            from_tag: CALLER_TAG.into(),
            play_id: None,
        };
        let refused = rig.engine.join_dispatch_guard(CLIENT, &command);
        assert!(
            refused.is_err_and(|reason| reason.starts_with("call-joined:")),
            "refused"
        );
        rig.engine.joins.release_foreign(CALLER_CALL);
        assert!(
            rig.engine.joins.is_empty(),
            "a refused guard leaves nothing"
        );
    });
}

/// A verb in flight keeps its call from a join's claim before any key is taken, so the verb
/// re-taking its guard (nested under the dispatcher's) is never refused by a transient claim.
#[test]
fn a_join_refused_on_a_verb_takes_no_key_and_a_nested_guard_succeeds() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let outer = rig.engine.join_verb_guard(CALLER_CALL).expect("outer");
        let before = rig.engine.joins.keys_taken();
        assert!(rig.engine.joins.claim(CALLER_CALL, BROWSER_CALL).is_err());
        assert_eq!(
            rig.engine.joins.keys_taken(),
            before,
            "no key was taken, not even for a moment"
        );
        let inner = rig.engine.join_verb_guard(CALLER_CALL);
        assert!(inner.is_ok(), "the nested re-take is not refused");
        drop(inner);
        drop(outer);
        assert!(rig.engine.joins.is_empty());
    });
}

/// A join that lost to another join's claim takes no verb guard and settles nothing: the winner's
/// last look at the verbs must not see the loser, or both joins answer busy.
#[test]
fn a_join_refused_by_another_join_takes_no_verb_guard() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let winner = rig
            .engine
            .joins
            .claim(CALLER_CALL, BROWSER_CALL)
            .expect("claim");
        let before = rig.engine.joins.guards_taken();
        let refused = rig
            .engine
            .handle(
                CLIENT,
                Command::JoinLeg {
                    call_id: BROWSER_CALL.into(),
                    from_tag: BROWSER_TAG.into(),
                    leg: JoinedLeg {
                        call_id: CALLER_CALL.into(),
                        from_tag: CALLER_TAG.into(),
                    },
                },
            )
            .await;
        assert!(reason_of(&refused).contains("join-leg-busy"), "{refused:?}");
        assert_eq!(
            rig.engine.joins.guards_taken(),
            before,
            "the loser took no verb guard, not even for a moment"
        );
        drop(winner);
        assert!(rig.engine.joins.is_empty());
    });
}

/// A hold records its reason before it promotes: a demote that runs while the promotion has landed
/// leaves the actor alone, as does the settle of a join refused busy.
#[test]
fn a_hold_is_recorded_before_it_promotes_so_a_demote_leaves_the_actor() {
    on_big_stack(async {
        let rig = two_leg_rig().await;
        let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::InHold);
        let hold = rig.engine.hold_in_userspace(
            CALLER_CALL,
            PromotionReason::Recording,
            PromoteMode::RelayOnly,
        );
        let driver = async {
            reached.notified().await;
            rig.engine.demote_if_idle(CALLER_CALL).await;
            assert!(
                rig.engine.media().is_media_call(CALLER_CALL),
                "the just-promoted actor survives the demote"
            );
            resume.notify_one();
        };
        let (held, ()) = tokio::time::timeout(LONG, async { tokio::join!(hold, driver) })
            .await
            .expect("the hold answers");
        assert!(held.is_ok(), "{held:?}");
        assert!(rig.engine.media().is_media_call(CALLER_CALL));
    });
}

/// A host the join reported stopped (its media owner did not hand the leg over) is not settled back
/// onto the kernel relay: its state matches the reply.
#[test]
fn a_call_the_join_reported_stopped_is_not_revived_by_the_settle() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let _config = with_x3_config(&mut rig);
        attach_for_real(&rig, CALLER_CALL, xid_of(1), "callee").await;
        rig.engine.join_pause.fail_surrender_of(CALLER_CALL);
        let joined = rig.join().await;
        assert!(reason_of(&joined).contains("delete"), "{joined:?}");
        assert!(
            rig.engine.media().is_media_call(CALLER_CALL),
            "the host is left as the reply says, not put back on the kernel relay"
        );
        assert!(rig.engine.joins.is_empty());
    });
}

/// An interception attached while a demote has decided to drop the relay is not undone: the demote
/// looks again under the call's guard, right before it deregisters.
#[test]
fn a_demote_does_not_drop_an_actor_an_interception_took_meanwhile() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let _config = with_x3_config(&mut rig);
        attach_for_real(&rig, CALLER_CALL, xid_of(1), "callee").await;
        if let Some(mut call) = rig.engine.calls.get_mut(CALLER_CALL) {
            call.promotion_reasons.clear();
        }
        let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::BeforeDeregister);
        let demote = rig.engine.demote_if_idle(CALLER_CALL);
        let driver = async {
            reached.notified().await;
            if let Some(mut call) = rig.engine.calls.get_mut(CALLER_CALL) {
                call.promotion_reasons.insert(PromotionReason::X3);
            }
            resume.notify_one();
        };
        tokio::time::timeout(LONG, async { tokio::join!(demote, driver) })
            .await
            .expect("the demote answers");
        assert!(
            rig.engine.media().is_media_call(CALLER_CALL),
            "the interception's actor stays"
        );
    });
}

/// A SIPREC subscription holds the call from before it is read: a join arriving while it allocates
/// is busy, and one that has the call refuses it.
#[test]
fn a_subscribe_and_a_join_never_both_proceed() {
    on_big_stack(async {
        let rig = two_leg_rig().await;
        let profile = ProfileFlags::default();
        let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::InHold);
        let subscribe = rig
            .engine
            .subscribe_request(CLIENT, CALLER_CALL, &[], None, &profile);
        let during = async {
            reached.notified().await;
            let busy = rig.join().await;
            resume.notify_one();
            busy
        };
        let (subscribed, busy) =
            tokio::time::timeout(LONG, async { tokio::join!(subscribe, during) })
                .await
                .expect("both answer");
        assert!(matches!(subscribed, CmdResult::Ok { .. }), "{subscribed:?}");
        assert!(reason_of(&busy).contains("join-leg-busy"), "{busy:?}");
        // And a join that has the call refuses the subscription.
        let rig = two_leg_rig().await;
        let joined = join_at(&rig, JoinPoint::AfterLock, async {
            let refused = rig
                .engine
                .subscribe_request(CLIENT, CALLER_CALL, &[], None, &Default::default())
                .await;
            assert!(reason_of(&refused).contains("call-joined:"), "{refused:?}");
            assert!(rig.engine.subscriptions.get(CALLER_CALL).is_none());
        })
        .await;
        assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
    });
}

/// Stopping a registration that is not the call's current one does nothing.
#[test]
fn stopping_another_registration_leaves_the_actor_registered() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let other = rig
            .engine
            .media()
            .registration_of(BROWSER_CALL)
            .expect("the browser call has an actor");
        rig.engine
            .media()
            .stop_registration(CALLER_CALL, other)
            .await;
        assert!(rig.engine.media().is_media_call(CALLER_CALL));
        let own = rig
            .engine
            .media()
            .registration_of(CALLER_CALL)
            .expect("own");
        rig.engine.media().stop_registration(CALLER_CALL, own).await;
        assert!(!rig.engine.media().is_media_call(CALLER_CALL));
    });
}
