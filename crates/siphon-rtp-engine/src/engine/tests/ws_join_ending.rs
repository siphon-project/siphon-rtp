#![cfg(test)]

//! How a join ends when the media actor does not answer, when a stale teardown names it, and when
//! more than one call is waiting to be restored.

use super::secure_hold::*;
use super::ws_join::{bridge_events, detach_command, join_command, Seen, TEST_BOUND};
use super::ws_split::wait_for;
use super::ws_takeover_actor::{mono_bot, refusal};
use super::*;
use siphon_rtp_proto::{WsBridgeEndReason, WsBridgeMode};

fn assert_ok(result: &CmdResult) {
    assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
}

fn holds_join(rig: &Rig) -> bool {
    rig.engine
        .calls
        .get(rig.call_id)
        .expect("call")
        .promotion_reasons
        .contains(&PromotionReason::WsJoin)
}

/// A media actor that never answers a detach: the first two attempts leave the bot on the call and
/// the join retryable, the third ends the join from the engine's side with one `transport_error`,
/// the hold released and the bot told why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wedged_actor_ends_the_join_after_three_unconfirmed_detaches() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        rig.warm_up().await;
        let bot = mono_bot().await;
        let attached = rig
            .engine
            .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
            .await;
        assert_ok(&attached);
        let _ = bridge_events(&mut events);
        let (mailbox, _unread) = rig
            .engine
            .media
            .wedge_mailbox(rig.call_id)
            .expect("an actor to wedge");

        for attempt in 1..=2 {
            let failed = rig.engine.handle(CLIENT, detach_command(&rig)).await;
            assert!(
                refusal(failed).contains("send detach_ws_bridge again"),
                "attempt {attempt}"
            );
            assert_eq!(rig.engine.ws_join_count(), 1, "attempt {attempt}");
            assert!(bridge_events(&mut events).is_empty(), "attempt {attempt}");
        }
        let started = std::time::Instant::now();
        let forced = rig.engine.handle(CLIENT, detach_command(&rig)).await;
        assert_ok(&forced);
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "the forced end does not ask the wedged actor again: {:?}",
            started.elapsed()
        );
        assert_eq!(rig.engine.ws_join_count(), 0, "the join is gone");
        assert_eq!(
            bridge_events(&mut events),
            vec![Seen::Ended {
                reason: WsBridgeEndReason::TransportError,
                mode: Some(WsBridgeMode::Join),
                whisper_to: None
            }],
            "exactly one end, as a transport error"
        );
        assert!(!holds_join(&rig), "the hold is released");
        wait_for("the bot's socket to end", || {
            bot.ended.load(std::sync::atomic::Ordering::Acquire)
        })
        .await;
        assert!(
            bot.seen.lock().expect("seen").controls.iter().any(
                |frame| frame["type"] == "stop" && frame["data"]["reason"] == "transport_error"
            ),
            "the bot is told why"
        );
        rig.engine.media.unwedge_mailbox(rig.call_id, mailbox);
    })
    .await
    .expect("within the bound");
}

/// A teardown that is dropped part way (its task cancelled) does not leave the entry `ending` with
/// nobody to finish it: the next detach is not made to wait for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_teardown_that_is_dropped_reopens_the_join_for_the_next_detach() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        let bot = mono_bot().await;
        let attached = rig
            .engine
            .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
            .await;
        assert_ok(&attached);
        let (mailbox, _unread) = rig
            .engine
            .media
            .wedge_mailbox(rig.call_id)
            .expect("an actor to wedge");
        // The detach waits on the actor's confirmation; the future is dropped before it comes.
        let dropped = tokio::time::timeout(
            Duration::from_millis(300),
            rig.engine.handle(CLIENT, detach_command(&rig)),
        )
        .await;
        assert!(dropped.is_err(), "the detach was still waiting");
        rig.engine.media.unwedge_mailbox(rig.call_id, mailbox);
        // Not waiting on a task that no longer exists: answered at once, and ok.
        let started = std::time::Instant::now();
        let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
        assert_ok(&detached);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the second detach did not wait out a dead teardown"
        );
        assert_eq!(rig.engine.ws_join_count(), 0);
    })
    .await
    .expect("within the bound");
}

/// A teardown of an earlier instance of a call id does not take the join of the call that replaced
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_teardown_leaves_the_join_of_the_call_that_replaced_it() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        let old_instance = rig.engine.calls.get(rig.call_id).expect("call").instance;
        let deleted = rig
            .engine
            .handle(
                CLIENT,
                Command::Delete {
                    call_id: rig.call_id.into(),
                    from_tag: "a".into(),
                    to_tag: None,
                },
            )
            .await;
        assert_ok(&deleted);
        // The same call id again, on new sockets.
        let (phone_a, addr_a) = phone().await;
        let (phone_b, addr_b) = phone().await;
        let offered = offer_from_a(
            &rig.engine,
            rig.call_id,
            sdp_for(addr_a, true),
            Default::default(),
        )
        .await;
        let answered = answer_from_b(
            &rig.engine,
            rig.call_id,
            sdp_for(addr_b, true),
            Default::default(),
        )
        .await;
        rig.a = Phone::new(Arc::new(phone_a), answered.remote_rtp, None, 0x0A0A_0A0A);
        rig.b = Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B);
        rig.warm_up().await;
        assert_ne!(
            rig.engine.calls.get(rig.call_id).expect("call").instance,
            old_instance
        );
        let bot = mono_bot().await;
        let attached = rig
            .engine
            .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
            .await;
        assert_ok(&attached);

        // The reap of the first call, arriving late.
        rig.engine
            .drop_ws_join_for_delete(rig.call_id, old_instance)
            .await;
        assert_eq!(rig.engine.ws_join_count(), 1, "the new call keeps its bot");
        assert!(!bot.ended.load(std::sync::atomic::Ordering::Acquire));
        assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
    })
    .await
    .expect("within the bound");
}

/// A call whose actor is wedged holds up its own restore, not another call's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wedged_call_does_not_hold_up_the_restore_of_another() {
    tokio::time::timeout(TEST_BOUND, async {
        let rig = plain_rig().await;
        let (phone_b, addr_b) = phone().await;
        let (phone_c, addr_c) = phone().await;
        let _keep = (phone_b, phone_c);
        let other = "second-call";
        offer_from_a(
            &rig.engine,
            other,
            sdp_for(addr_b, true),
            Default::default(),
        )
        .await;
        answer_from_b(
            &rig.engine,
            other,
            sdp_for(addr_c, true),
            Default::default(),
        )
        .await;
        let first_bot = mono_bot().await;
        let second_bot = mono_bot().await;
        assert_ok(
            &rig.engine
                .handle(
                    CLIENT,
                    join_command(&rig, &first_bot, WsBridgeMode::Join, None),
                )
                .await,
        );
        let second = Command::AttachWsBridge(
            siphon_rtp_proto::WsBridgeAttach::new(other.into(), "a".into(), second_bot.uri.clone())
                .with_mode(WsBridgeMode::Join)
                .with_profile(ProfileFlags {
                    ws_sample_rate: Some(super::ws_takeover_actor::BOT_RATE),
                    ..Default::default()
                }),
        );
        assert_ok(&rig.engine.handle(CLIENT, second).await);
        assert_eq!(rig.engine.ws_join_count(), 2);

        // The first call's actor stops answering; its bot hangs up first, then the second's.
        let (mailbox, _unread) = rig
            .engine
            .media
            .wedge_mailbox(rig.call_id)
            .expect("an actor to wedge");
        first_bot.close();
        wait_for("the first bot to end", || {
            first_bot.ended.load(std::sync::atomic::Ordering::Acquire)
        })
        .await;
        second_bot.close();
        wait_for("the second bot to end", || {
            second_bot.ended.load(std::sync::atomic::Ordering::Acquire)
        })
        .await;
        rig.engine.sweep_ended_joins().await;
        let driver = rig.engine.drive_ended_joins();
        tokio::pin!(driver);
        let second_restored = async {
            for _ in 0..60 {
                if !rig.engine.has_ws_join(other) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            false
        };
        // Well inside the 2 s the first call's detach waits for its actor (1.2 s here).
        let restored = tokio::select! {
            () = &mut driver => false,
            restored = second_restored => restored,
        };
        assert!(
            restored,
            "the second call was restored while the first waited"
        );
        assert!(
            rig.engine.has_ws_join(rig.call_id),
            "the first call's restore is still waiting on its actor"
        );
        rig.engine.media.unwedge_mailbox(rig.call_id, mailbox);
    })
    .await
    .expect("within the bound");
}

// ---- gaps: what a join leaves alone, and what an end that races something finds ------------------------

use super::ws_join::{assert_has_tone, assert_lacks_tone, steady};
use super::ws_join_followups::{join, take_x3, transcoding_rig, x3_pcm};
use super::ws_split::{talk, A_TONE, TO_A_TONE};
use siphon_rtp_proto::TakeoverParty;

/// A whisper to A with an interception on B: B's delivery has A's voice and no bot (B does not hear
/// it), while an interception on A, who hears it, carries the bot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_whisper_is_delivered_to_the_target_that_hears_it_and_not_to_the_other() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        let on_b = super::x3_split::intercept(&rig, 0x61, false).await;
        let on_a = super::x3_split::intercept(&rig, 0x62, true).await;
        rig.warm_up().await;
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        talk(&mut rig, &mut frame, 15, &mut log).await;
        let bot = mono_bot().await;
        let attached = rig
            .engine
            .handle(
                CLIENT,
                join_command(
                    &rig,
                    &bot,
                    WsBridgeMode::Whisper,
                    Some(TakeoverParty::Offerer),
                ),
            )
            .await;
        assert_ok(&attached);
        talk(&mut rig, &mut frame, 15, &mut log).await;
        let _ = (take_x3(&on_b), take_x3(&on_a));
        talk(&mut rig, &mut frame, 40, &mut log).await;
        let (b_to_target, _) = take_x3(&on_b);
        let (a_to_target, _) = take_x3(&on_a);
        assert!(b_to_target.len() >= 30 && a_to_target.len() >= 30);
        assert_has_tone(
            steady(&x3_pcm(&b_to_target)),
            8_000.0,
            A_TONE,
            "B's delivery carries the other party",
        );
        assert_lacks_tone(
            steady(&x3_pcm(&b_to_target)),
            8_000.0,
            TO_A_TONE,
            "B's delivery has no bot: B does not hear it",
        );
        assert_has_tone(
            steady(&x3_pcm(&a_to_target)),
            8_000.0,
            TO_A_TONE,
            "A's delivery carries the bot A hears",
        );
    })
    .await
    .expect("within the bound");
}

/// An interception on an SDES bridge keeps delivering through a join and after its release.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interception_on_an_sdes_bridge_survives_a_join_and_its_release() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = srtp_rig().await;
        let delivery = super::x3_split::intercept(&rig, 0x63, true).await;
        rig.warm_up().await;
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        talk(&mut rig, &mut frame, 15, &mut log).await;
        let _ = take_x3(&delivery);
        let bot = mono_bot().await;
        join(&rig, &bot).await;
        talk(&mut rig, &mut frame, 15, &mut log).await;
        let _ = take_x3(&delivery);
        talk(&mut rig, &mut frame, 30, &mut log).await;
        let (during, _) = take_x3(&delivery);
        assert!(
            during.len() >= 20,
            "delivering during the join: {}",
            during.len()
        );
        assert_has_tone(
            steady(&x3_pcm(&during)),
            8_000.0,
            TO_A_TONE,
            "the bot is on the delivery",
        );
        assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
        talk(&mut rig, &mut frame, 10, &mut log).await;
        let _ = take_x3(&delivery);
        talk(&mut rig, &mut frame, 30, &mut log).await;
        let (after_to, after_from) = take_x3(&delivery);
        assert!(
            after_to.len() >= 20 && after_from.len() >= 20,
            "delivering after the release: {} / {}",
            after_to.len(),
            after_from.len()
        );
        assert_eq!(rig.kind(), rig.original);
    })
    .await
    .expect("within the bound");
}

/// A decoded recording on the call runs through a join and after it leaves: the join's release
/// does not stop it or strip its sinks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recording_on_the_call_runs_on_through_a_join_and_its_release() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        let directory = tempfile::tempdir().expect("tempdir");
        rig.warm_up().await;
        let started = rig
            .engine
            .handle(
                CLIENT,
                Command::StartRecording {
                    call_id: rig.call_id.into(),
                    from_tag: "a".into(),
                    recording_dir: Some(directory.path().to_string_lossy().into_owned()),
                    format: Some(siphon_rtp_proto::RecordingFormat::Wav),
                    direction: Some(siphon_rtp_proto::RecordingDirection::Ingress),
                    channels: None,
                    max_duration_ms: None,
                    silence_ms: None,
                    path: None,
                    bitrate_bps: None,
                    additional_sources: Vec::new(),
                },
            )
            .await;
        let CmdResult::Ok {
            recording_id: Some(recording_id),
            ..
        } = started
        else {
            panic!("the recording starts, got {started:?}");
        };
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        talk(&mut rig, &mut frame, 20, &mut log).await;
        let bot = mono_bot().await;
        join(&rig, &bot).await;
        talk(&mut rig, &mut frame, 25, &mut log).await;
        assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
        talk(&mut rig, &mut frame, 40, &mut log).await;
        let early = events
            .try_iter()
            .any(|event| matches!(event, Event::RecordingFinished { .. }));
        assert!(!early, "the join's release did not end the recording");
        let stopped = rig
            .engine
            .handle(
                CLIENT,
                Command::StopRecording {
                    call_id: rig.call_id.into(),
                    from_tag: "a".into(),
                    recording_id: Some(recording_id.clone()),
                },
            )
            .await;
        assert_ok(&stopped);
        let mut duration = None;
        for _ in 0..100 {
            if let Some(Event::RecordingFinished {
                duration_ms,
                reason,
                ..
            }) = events
                .try_iter()
                .find(|event| matches!(event, Event::RecordingFinished { .. }))
            {
                assert_eq!(reason, siphon_rtp_proto::RecordingEndReason::Stopped);
                duration = Some(duration_ms);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let duration = duration.expect("the recording finished");
        // 85 frames of 20 ms went by after it started: the audio after the join is in it.
        assert!(
            duration >= 1_200,
            "the recording kept running: {duration} ms"
        );
    })
    .await
    .expect("within the bound");
}

/// A delete that lands while a detach waits on a wedged actor ends the join once, as the call's end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_during_a_detach_in_flight_announces_one_end() {
    tokio::time::timeout(TEST_BOUND, async {
        let rig = transcoding_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        let bot = mono_bot().await;
        join(&rig, &bot).await;
        let _ = bridge_events(&mut events);
        let (mailbox, _unread) = rig
            .engine
            .media
            .wedge_mailbox(rig.call_id)
            .expect("an actor to wedge");
        let detach = rig.engine.handle(CLIENT, detach_command(&rig));
        let delete = async {
            tokio::time::sleep(Duration::from_millis(400)).await;
            rig.engine
                .handle(
                    CLIENT,
                    Command::Delete {
                        call_id: rig.call_id.into(),
                        from_tag: "a".into(),
                        to_tag: None,
                    },
                )
                .await
        };
        let (detached, deleted) = tokio::join!(detach, delete);
        assert_ok(&deleted);
        // The join was taken by the delete while the detach waited: nothing left to detach.
        assert_ok(&detached);
        assert_eq!(rig.engine.ws_join_count(), 0);
        assert_eq!(
            bridge_events(&mut events),
            vec![Seen::Ended {
                reason: WsBridgeEndReason::CallEnded,
                mode: Some(WsBridgeMode::Join),
                whisper_to: None
            }],
            "one end, as the call's"
        );
        drop(mailbox);
    })
    .await
    .expect("within the bound");
}

/// A delete that lands after the hold is taken but before the join is live (the actor is slow to
/// confirm the attach) fails the attach, announces nothing, and leaves no join behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_between_the_hold_and_going_live_fails_the_attach_quietly() {
    tokio::time::timeout(TEST_BOUND, async {
        let rig = transcoding_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        let (_mailbox, _unread) = rig
            .engine
            .media
            .wedge_mailbox(rig.call_id)
            .expect("an actor to wedge");
        let bot = mono_bot().await;
        let attach = rig
            .engine
            .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None));
        let delete = async {
            tokio::time::sleep(Duration::from_millis(400)).await;
            rig.engine
                .handle(
                    CLIENT,
                    Command::Delete {
                        call_id: rig.call_id.into(),
                        from_tag: "a".into(),
                        to_tag: None,
                    },
                )
                .await
        };
        let (attached, deleted) = tokio::join!(attach, delete);
        assert_ok(&deleted);
        assert!(!refusal(attached).is_empty());
        assert_eq!(rig.engine.ws_join_count(), 0);
        assert!(bridge_events(&mut events).is_empty(), "nothing announced");
    })
    .await
    .expect("within the bound");
}

/// A detach the actor answers as stale (the join moved to a newer generation while the detach was in
/// flight) leaves the bot on the call and the join to be sent again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_detach_the_actor_calls_stale_leaves_the_join_to_be_sent_again() {
    tokio::time::timeout(TEST_BOUND, async {
        let rig = transcoding_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        let bot = mono_bot().await;
        join(&rig, &bot).await;
        let _ = bridge_events(&mut events);
        let epoch = rig.engine.join_epoch_of(rig.call_id).expect("join");
        let (mailbox, unread) = rig
            .engine
            .media
            .wedge_mailbox_unbounded(rig.call_id)
            .expect("an actor to wedge");
        let detach = rig.engine.handle(CLIENT, detach_command(&rig));
        // While the detach waits, the join moves on a generation, and the actor then reads the detach
        // that was issued under the old one.
        let late = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            epoch.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            for input in unread.try_iter() {
                let _ = mailbox.send_async(input).await;
            }
            rig.engine
                .media
                .unwedge_mailbox(rig.call_id, mailbox.clone());
        };
        let (failed, ()) = tokio::join!(detach, late);
        assert!(refusal(failed).contains("moved on"), "stale is reported");
        assert_eq!(rig.engine.ws_join_count(), 1, "the join is still there");
        assert!(bridge_events(&mut events).is_empty(), "and nothing ended");
        // Under the generation it holds now, the detach goes through.
        assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
        assert_eq!(rig.engine.ws_join_count(), 0);
    })
    .await
    .expect("within the bound");
}

// ---- the inbound message cap, on a path that existed before the join ----------------------------------------

/// Every bot stream caps what one inbound message may be (256 KiB): one just under it is taken, one over
/// it ends the stream as a transport error rather than being buffered. Checked on the takeover.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_takeover_bot_may_send_just_under_the_cap_and_not_over_it() {
    use futures_util::SinkExt;
    use siphon_rtp_media::bridge::MAX_INBOUND_MESSAGE_BYTES;
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        rig.warm_up().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let uri = format!("ws://{}/cap", listener.local_addr().expect("addr"));
        let (go_over, over_gate) = tokio::sync::oneshot::channel::<()>();
        let bot_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut socket = tokio_tungstenite::accept_async(stream)
                .await
                .expect("handshake");
            let just_under = vec![0u8; MAX_INBOUND_MESSAGE_BYTES - 2];
            let _ = socket
                .send(tokio_tungstenite::tungstenite::Message::binary(just_under))
                .await;
            let _ = over_gate.await;
            let _ = socket
                .send(tokio_tungstenite::tungstenite::Message::binary(vec![
                    0u8;
                    MAX_INBOUND_MESSAGE_BYTES
                        + 2
                ]))
                .await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let attached = rig
            .engine
            .handle(
                CLIENT,
                Command::AttachWsBridge(siphon_rtp_proto::WsBridgeAttach::new(
                    rig.call_id.into(),
                    "a".into(),
                    uri,
                )),
            )
            .await;
        assert_ok(&attached);
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        talk(&mut rig, &mut frame, 30, &mut log).await;
        let seen = super::ws_takeover_actor::bridge_events(&mut events);
        assert_eq!(
            seen,
            vec![Ok(())],
            "started, and still running past a message just under the cap"
        );

        let _ = go_over.send(());
        wait_for("the stream to end on the oversized message", || {
            events.try_iter().any(|event| {
                matches!(
                    event,
                    Event::WsBridgeEnded {
                        reason: WsBridgeEndReason::TransportError,
                        ..
                    }
                )
            })
        })
        .await;
        bot_task.abort();
    })
    .await
    .expect("within the bound");
}

/// A delete, a new call with the same id and a new join, all inside a detach's wait on a wedged
/// actor: the detach answers ok and leaves the new join its hold and its bot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_detach_that_outlived_its_call_leaves_the_new_calls_join_alone() {
    tokio::time::timeout(TEST_BOUND, async {
        let rig = plain_rig().await;
        let old_bot = mono_bot().await;
        join(&rig, &old_bot).await;
        let (mailbox, _unread) = rig
            .engine
            .media
            .wedge_mailbox(rig.call_id)
            .expect("an actor to wedge");
        let new_bot = mono_bot().await;
        let detach = rig.engine.handle(CLIENT, detach_command(&rig));
        let replace = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let deleted = rig
                .engine
                .handle(
                    CLIENT,
                    Command::Delete {
                        call_id: rig.call_id.into(),
                        from_tag: "a".into(),
                        to_tag: None,
                    },
                )
                .await;
            assert_ok(&deleted);
            let (_phone_a, addr_a) = phone().await;
            let (_phone_b, addr_b) = phone().await;
            offer_from_a(
                &rig.engine,
                rig.call_id,
                sdp_for(addr_a, true),
                Default::default(),
            )
            .await;
            answer_from_b(
                &rig.engine,
                rig.call_id,
                sdp_for(addr_b, true),
                Default::default(),
            )
            .await;
            join(&rig, &new_bot).await;
        };
        let (detached, ()) = tokio::join!(detach, replace);
        assert_ok(&detached);
        assert_eq!(rig.engine.ws_join_count(), 1, "the new join is still there");
        assert!(holds_join(&rig), "and still holds the call");
        assert!(!new_bot.ended.load(std::sync::atomic::Ordering::Acquire));
        drop(mailbox);
        assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
    })
    .await
    .expect("within the bound");
}
