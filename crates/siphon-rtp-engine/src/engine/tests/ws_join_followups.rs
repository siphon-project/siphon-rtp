#![cfg(test)]

//! The joined bot's edges: what a capture and an interception keep through a join, how a join ends
//! and what an attach right after finds, a bot that is told rather than cut off, a bot that sends
//! too much, and a party in discontinuous transmission on a crypto bridge.

use super::secure_hold::*;
use super::ws_join::{
    assert_has_tone, assert_lacks_tone, bridge_events, detach_command, join_command,
    restore_reported_joins, steady, Seen, TEST_BOUND,
};
use super::ws_split::{decode, power, talk, wait_for, A_TONE, B_TONE, TO_A_TONE};
use super::ws_takeover_actor::{mono_bot, refusal, BOT_RATE};
use super::ws_takeover_held::plain_rig_with_spool;
use super::*;
use siphon_rtp_proto::{WsBridgeEndReason, WsBridgeMode};

fn assert_ok(result: &CmdResult) {
    assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
}

/// A join attach aimed at `uri`, for a bot the test runs by hand.
fn join_command_to(rig: &Rig, uri: String) -> Command {
    Command::AttachWsBridge(
        siphon_rtp_proto::WsBridgeAttach::new(rig.call_id.into(), "a".into(), uri)
            .with_mode(WsBridgeMode::Join)
            .with_profile(ProfileFlags {
                ws_sample_rate: Some(BOT_RATE),
                ..Default::default()
            }),
    )
}

pub(super) async fn join(rig: &Rig, bot: &super::ws_takeover_actor::MonoBot) {
    let attached = rig
        .engine
        .handle(CLIENT, join_command(rig, bot, WsBridgeMode::Join, None))
        .await;
    assert_ok(&attached);
}

/// A transcoding call (PCMU offerer, PCMA answerer): on the decoding actor before and after a join.
pub(super) async fn transcoding_rig() -> Rig {
    let engine = engine_with_dispatcher();
    let (phone_a, addr_a) = phone().await;
    let (phone_b, addr_b) = phone().await;
    let offered = offer_from_a(
        &engine,
        "join-edge-transcode",
        sdp_single_codec(addr_a, 0, "PCMU"),
        Default::default(),
    )
    .await;
    let answered = answer_from_b(
        &engine,
        "join-edge-transcode",
        sdp_single_codec(addr_b, 8, "PCMA"),
        Default::default(),
    )
    .await;
    Rig {
        engine,
        call_id: "join-edge-transcode",
        a: Phone::new(Arc::new(phone_a), answered.remote_rtp, None, 0x0A0A_0A0A),
        b: Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B),
        original: PipelineKind::Media,
        held: PipelineKind::Media,
        reoffer: None,
    }
}

// ---- a pcap capture ---------------------------------------------------------------------------------------

/// The PCM a pcap file carried toward `port` (G.711 µ-law payloads, 20 ms packets).
fn captured_toward(records: &[super::pcap_capture::Record], port: u16) -> Vec<i16> {
    let mut decoder = siphon_rtp_codec::g711::G711::ulaw();
    let mut samples = Vec::new();
    for record in records
        .iter()
        .filter(|record| record.udp_destination_port() == port)
    {
        let payload = record.payload();
        if payload.len() < 172 || (payload[1] & 0x7f) != 0 {
            continue;
        }
        let mut frame = [0i16; 1024];
        let count = siphon_rtp_codec::Decoder::decode(&mut decoder, &payload[12..], &mut frame)
            .expect("decode");
        samples.extend_from_slice(&frame[..count]);
    }
    samples
}

/// A pcap capture of a plain relay keeps recording the wire through a join: the relay-only actor it
/// tapped is replaced by the decoding one, which starts without the capture, so the join carries it
/// across (as the takeover does) and the bot is on the recorded wire toward both parties.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pcap_capture_on_a_plain_relay_records_through_a_join_and_after_it() {
    use siphon_rtp_proto::{
        CaptureCoverage, CapturePayload, CapturePayloadPolicy, CaptureRequest, CaptureStart,
        CaptureStop,
    };
    tokio::time::timeout(TEST_BOUND, async {
        let spool = tempfile::tempdir().expect("spool");
        let mut rig = plain_rig_with_spool(spool.path()).await;
        let mut events = rig.engine.register_client(CLIENT);
        rig.warm_up().await;
        let started = rig
            .engine
            .handle(
                CLIENT,
                Command::StartCapture(CaptureStart {
                    call_id: rig.call_id.into(),
                    from_tag: "a".into(),
                    capture: CaptureRequest {
                        name: "joined".into(),
                        payload: CapturePayloadPolicy {
                            audio: CapturePayload::Full,
                            ..CapturePayloadPolicy::default()
                        },
                        coverage: CaptureCoverage::Call,
                    },
                }),
            )
            .await;
        assert_ok(&started);
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        talk(&mut rig, &mut frame, 25, &mut log).await;
        let bot = mono_bot().await;
        join(&rig, &bot).await;
        assert!(rig.engine.is_capturing(rig.call_id), "the capture runs on");
        talk(&mut rig, &mut frame, 40, &mut log).await;
        assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
        assert!(rig.engine.is_capturing(rig.call_id), "and after the detach");
        talk(&mut rig, &mut frame, 30, &mut log).await;
        let stopped = rig
            .engine
            .handle(
                CLIENT,
                Command::StopCapture(CaptureStop {
                    call_id: rig.call_id.into(),
                    from_tag: "a".into(),
                    coverage: CaptureCoverage::Call,
                }),
            )
            .await;
        assert_ok(&stopped);
        let report = super::pcap_capture::next_finalized(&mut events).await;
        let records = super::pcap_capture::read_pcap(std::path::Path::new(&report.path));
        let sent = frame * 160;
        for (phone, who) in [(&rig.a, "A"), (&rig.b, "B")] {
            let port = phone.socket.local_addr().expect("addr").port();
            let wire = captured_toward(&records, port);
            assert!(
                wire.len() * 10 >= sent * 8,
                "the capture holds the wire toward {who} through the join: {} of {sent} samples",
                wire.len()
            );
            assert!(
                power(&wire, 8_000.0, TO_A_TONE) > 1_000.0,
                "the bot is on the recorded wire toward {who}"
            );
        }
    })
    .await
    .expect("within the bound");
}

// ---- an interception ----------------------------------------------------------------------------------------

pub(super) fn x3_pcm(packets: &[crate::x3::X3Packet]) -> Vec<i16> {
    let mut decoder = siphon_rtp_codec::g711::G711::ulaw();
    let mut samples = Vec::new();
    let mut frame = [0i16; 1024];
    for packet in packets {
        let count =
            siphon_rtp_codec::Decoder::decode(&mut decoder, &packet.payload[12..], &mut frame)
                .expect("decode");
        samples.extend_from_slice(&frame[..count]);
    }
    samples
}

pub(super) fn take_x3(
    delivery: &crate::x3::X3Delivery,
) -> (Vec<crate::x3::X3Packet>, Vec<crate::x3::X3Packet>) {
    let (mut to_target, mut from_target) = (Vec::new(), Vec::new());
    for packet in delivery.packets.try_iter() {
        match packet.direction {
            siphon_rtp_li::PayloadDirection::ToTarget => to_target.push(packet),
            _ => from_target.push(packet),
        }
    }
    (to_target, from_target)
}

/// ETSI TS 103 221-2 §5.2: an interception delivers what is on the target's wires. During a join
/// that includes the bot toward the target; the delivery survives the detach, and a second warrant
/// put on mid-join changes nothing about the join.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interception_delivers_the_bot_during_a_join_and_survives_its_release() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        let delivery = super::x3_split::intercept(&rig, 0x51, true).await;
        rig.warm_up().await;
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        talk(&mut rig, &mut frame, 20, &mut log).await;
        let _ = take_x3(&delivery);
        let bot = mono_bot().await;
        join(&rig, &bot).await;
        talk(&mut rig, &mut frame, 15, &mut log).await;
        let _ = take_x3(&delivery);

        // A second warrant, put on while the join runs.
        let second = super::x3_split::intercept(&rig, 0x52, false).await;
        let (during_a, during_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
        let (to_target, from_target) = take_x3(&delivery);
        assert!(
            to_target.len() >= 30,
            "toward the target: {}",
            to_target.len()
        );
        assert!(
            from_target.len() >= 30,
            "from the target: {}",
            from_target.len()
        );
        assert_has_tone(
            steady(&x3_pcm(&to_target)),
            8_000.0,
            TO_A_TONE,
            "the interception delivers the bot toward the target",
        );
        assert_has_tone(
            steady(&x3_pcm(&to_target)),
            8_000.0,
            B_TONE,
            "and the other party",
        );
        assert_has_tone(
            steady(&x3_pcm(&from_target)),
            8_000.0,
            A_TONE,
            "the target's own voice",
        );
        let (_, second_from) = take_x3(&second);
        assert!(!second_from.is_empty(), "the second warrant delivers too");
        // The join is unchanged by either warrant.
        assert_has_tone(
            steady(&decode(&during_a)),
            8_000.0,
            TO_A_TONE,
            "A hears the bot",
        );
        assert_has_tone(
            steady(&decode(&during_b)),
            8_000.0,
            TO_A_TONE,
            "B hears the bot",
        );
        assert_eq!(rig.engine.ws_join_count(), 1);

        assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
        talk(&mut rig, &mut frame, 10, &mut log).await;
        let _ = take_x3(&delivery);
        talk(&mut rig, &mut frame, 25, &mut log).await;
        let (after_to, after_from) = take_x3(&delivery);
        assert!(
            after_to.len() >= 20 && after_from.len() >= 20,
            "the delivery runs on after the join's release: {} / {}",
            after_to.len(),
            after_from.len()
        );
        assert_lacks_tone(
            steady(&x3_pcm(&after_to)),
            8_000.0,
            TO_A_TONE,
            "and carries no bot any more",
        );
    })
    .await
    .expect("within the bound");
}

// ---- one teardown ------------------------------------------------------------------------------------------

/// A detach that arrives while the bot's own close is being restored answers only when the call is
/// back: it must not report `ok` for a call that is still held for the bot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_detach_racing_the_auto_restore_answers_only_after_the_teardown() {
    tokio::time::timeout(TEST_BOUND, async {
        for rig in [plain_rig().await, srtp_rig().await] {
            let mut rig = rig;
            let mut events = rig.engine.register_client(CLIENT);
            rig.warm_up().await;
            let bot = mono_bot().await;
            join(&rig, &bot).await;
            let _ = bridge_events(&mut events);
            let reports = rig.engine.join_ended_reports();
            bot.close();
            let report = tokio::time::timeout(Duration::from_secs(20), reports.recv_async())
                .await
                .expect("the transport reports its end")
                .expect("open");
            let engine = &rig.engine;
            // What the call looks like at the moment the detach answers.
            let (_, (detached, kind, held, ended)) =
                tokio::join!(engine.finish_ended_join(&report), async {
                    let detached = engine.handle(CLIENT, detach_command(&rig)).await;
                    let held = engine
                        .calls
                        .get(rig.call_id)
                        .expect("call")
                        .promotion_reasons
                        .contains(&PromotionReason::WsJoin);
                    (detached, rig.kind(), held, bridge_events(&mut events))
                });
            assert_ok(&detached);
            assert_eq!(kind, rig.original, "the call is back when detach answers");
            assert!(!held, "the hold is released when detach answers");
            assert_eq!(ended.len(), 1, "and the one ended event is out: {ended:?}");
        }
    })
    .await
    .expect("within the bound");
}

/// An attach right after the bot's close finds the call back as it was, and the new bot is live:
/// both parties hear it, and the events read started, ended, started.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attach_right_after_the_auto_restore_is_live() {
    tokio::time::timeout(TEST_BOUND, async {
        for rig in [plain_rig().await, srtp_rig().await] {
            let mut rig = rig;
            let mut events = rig.engine.register_client(CLIENT);
            rig.warm_up().await;
            let first = mono_bot().await;
            join(&rig, &first).await;
            let reports = rig.engine.join_ended_reports();
            first.close();
            let report = tokio::time::timeout(Duration::from_secs(20), reports.recv_async())
                .await
                .expect("the transport reports its end")
                .expect("open");
            let second = mono_bot().await;
            let engine = &rig.engine;
            let (_, attached) = tokio::join!(engine.finish_ended_join(&report), async {
                engine
                    .handle(
                        CLIENT,
                        join_command(&rig, &second, WsBridgeMode::Join, None),
                    )
                    .await
            });
            assert_ok(&attached);
            let mut frame = 0usize;
            let mut log = (Heard::default(), Heard::default());
            talk(&mut rig, &mut frame, 20, &mut log).await;
            second.take_uplink();
            let (at_a, at_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
            assert_has_tone(
                steady(&decode(&at_a)),
                8_000.0,
                TO_A_TONE,
                "A hears the new bot",
            );
            assert_has_tone(
                steady(&decode(&at_b)),
                8_000.0,
                TO_A_TONE,
                "B hears the new bot",
            );
            assert_has_tone(
                steady(&second.uplink()),
                BOT_RATE as f32,
                A_TONE,
                "the bot hears A",
            );
            let seen = bridge_events(&mut events);
            assert!(
                matches!(
                    seen.as_slice(),
                    [
                        Seen::Started { .. },
                        Seen::Ended {
                            reason: WsBridgeEndReason::ServerClosed,
                            ..
                        },
                        Seen::Started { .. }
                    ]
                ),
                "started, ended, started: {seen:?}"
            );
            assert_eq!(rig.engine.ws_join_count(), 1);
            assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
        }
    })
    .await
    .expect("within the bound");
}

/// Two attaches racing: one wins, the other is refused before it dials or touches the call, and the
/// winner stays live (its bed, its forks and its hold are not the loser's to lift).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_attaches_racing_leave_the_first_join_live() {
    tokio::time::timeout(TEST_BOUND, async {
        for rig in [plain_rig().await, srtp_rig().await] {
            let mut rig = rig;
            rig.warm_up().await;
            let (one, two) = (mono_bot().await, mono_bot().await);
            let engine = &rig.engine;
            let (first, second) = tokio::join!(
                engine.handle(CLIENT, join_command(&rig, &one, WsBridgeMode::Join, None)),
                engine.handle(CLIENT, join_command(&rig, &two, WsBridgeMode::Join, None)),
            );
            let (winner, loser, loser_bot) = match (&first, &second) {
                (CmdResult::Ok { .. }, CmdResult::Error { .. }) => (&one, &second, &two),
                (CmdResult::Error { .. }, CmdResult::Ok { .. }) => (&two, &first, &one),
                other => panic!("exactly one attach wins: {other:?}"),
            };
            let reason = refusal(loser.clone());
            assert!(reason.contains("ws-takeover-already-bridged"), "{reason}");
            assert!(
                loser_bot.seen.lock().expect("seen").start.is_none(),
                "the refused attach never dialled"
            );
            assert_eq!(rig.engine.ws_join_count(), 1);
            let mut frame = 0usize;
            let mut log = (Heard::default(), Heard::default());
            talk(&mut rig, &mut frame, 20, &mut log).await;
            winner.take_uplink();
            let (at_a, at_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
            assert_has_tone(
                steady(&decode(&at_a)),
                8_000.0,
                TO_A_TONE,
                "A hears the first bot",
            );
            assert_has_tone(
                steady(&decode(&at_b)),
                8_000.0,
                TO_A_TONE,
                "B hears the first bot",
            );
            assert_eq!(rig.kind(), rig.held);
            assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
        }
    })
    .await
    .expect("within the bound");
}

// ---- a delete while the attach dials ------------------------------------------------------------------------

/// A call deleted while the bot is still being dialled fails the attach and announces nothing: no
/// `started`, no `ended`, no registry entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_while_the_bot_is_dialled_fails_the_attach_and_announces_nothing() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        rig.warm_up().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let uri = format!("ws://{}/slow", listener.local_addr().expect("addr"));
        let command = join_command_to(&rig, uri);
        let engine = &rig.engine;
        let call_id = rig.call_id;
        let (attached, ()) = tokio::join!(engine.handle(CLIENT, command), async {
            // The TCP connection is up; the WebSocket handshake waits for the server.
            let (stream, _) = listener.accept().await.expect("accept");
            let deleted = engine
                .handle(
                    CLIENT,
                    Command::Delete {
                        call_id: call_id.into(),
                        from_tag: "a".into(),
                        to_tag: None,
                    },
                )
                .await;
            assert_ok(&deleted);
            let _ = tokio_tungstenite::accept_async(stream).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let reason = refusal(attached);
        assert!(reason.contains("call-superseded"), "{reason}");
        assert_eq!(rig.engine.ws_join_count(), 0);
        assert!(
            !bridge_events(&mut events)
                .iter()
                .any(|seen| matches!(seen, Seen::Started { .. } | Seen::Ended { .. })),
            "nothing is announced for a join that never went live"
        );
        assert!(!rig.engine.media.is_media_call(rig.call_id));
    })
    .await
    .expect("within the bound");
}

// ---- an actor that does not answer ----------------------------------------------------------------------------

/// An actor that does not confirm the attach leaves the call as it was and announces nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_actor_that_does_not_confirm_the_attach_is_unwound_fully() {
    tokio::time::timeout(TEST_BOUND, async {
        let rig = transcoding_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        let (mailbox, _unread) = rig
            .engine
            .media
            .wedge_mailbox(rig.call_id)
            .expect("an actor to wedge");
        let bot = mono_bot().await;
        let attached = rig
            .engine
            .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
            .await;
        let reason = refusal(attached);
        assert!(!reason.is_empty());
        rig.engine.media.unwedge_mailbox(rig.call_id, mailbox);
        assert_eq!(rig.engine.ws_join_count(), 0, "no registry entry");
        assert!(
            !rig.engine
                .calls
                .get(rig.call_id)
                .expect("call")
                .promotion_reasons
                .contains(&PromotionReason::WsJoin),
            "the hold is released"
        );
        assert!(bridge_events(&mut events).is_empty(), "nothing announced");
        // And the call takes a join afterwards.
        let again = mono_bot().await;
        join(&rig, &again).await;
        assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
    })
    .await
    .expect("within the bound");
}

/// A detach the actor does not confirm leaves the bot on the call and the join retryable; a foreign
/// generation is refused as stale and lifts nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_detach_the_actor_does_not_confirm_can_be_sent_again() {
    tokio::time::timeout(TEST_BOUND, async {
        let rig = transcoding_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        let bot = mono_bot().await;
        join(&rig, &bot).await;
        let _ = bridge_events(&mut events);

        // A control under a generation the join is not at lifts nothing.
        let stale = rig
            .engine
            .media
            .join_detach(rig.call_id, 12_345)
            .await
            .expect("the actor answers");
        assert_eq!(stale, crate::media_pipeline::DetachOutcome::Stale);
        assert_eq!(rig.engine.ws_join_count(), 1);

        let (mailbox, _unread) = rig
            .engine
            .media
            .wedge_mailbox(rig.call_id)
            .expect("an actor to wedge");
        let failed = rig.engine.handle(CLIENT, detach_command(&rig)).await;
        assert!(refusal(failed).contains("send detach_ws_bridge again"));
        assert_eq!(rig.engine.ws_join_count(), 1, "the join is still there");
        assert!(bridge_events(&mut events).is_empty(), "and nothing ended");
        rig.engine.media.unwedge_mailbox(rig.call_id, mailbox);

        assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
        assert_eq!(
            bridge_events(&mut events),
            vec![Seen::Ended {
                reason: WsBridgeEndReason::Detached,
                mode: Some(WsBridgeMode::Join),
                whisper_to: None
            }]
        );
        assert_eq!(rig.engine.ws_join_count(), 0);
    })
    .await
    .expect("within the bound");
}

// ---- the daemon's path ---------------------------------------------------------------------------------------

/// The 1 s sweep does not run a teardown on the sweeper: it hands the join to the daemon's task,
/// which restores the call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sweeper_hands_an_ended_join_to_the_daemon_task_which_restores_it() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        rig.warm_up().await;
        let bot = mono_bot().await;
        join(&rig, &bot).await;
        let _ = bridge_events(&mut events);
        // Drain what the transport itself reported, so only the sweep can name the join.
        let reports = rig.engine.join_ended_reports();
        bot.close();
        wait_for("the bot's socket to end", || {
            bot.ended.load(std::sync::atomic::Ordering::Acquire)
        })
        .await;
        wait_for("the transport to finish", || {
            reports.try_recv().is_ok() || rig.engine.ws_join_count() == 0
        })
        .await;
        rig.engine.sweep_ended_joins().await;
        assert_eq!(
            rig.engine.ws_join_count(),
            1,
            "the sweep itself restores nothing"
        );
        // The daemon's task, as the daemon runs it, restores it.
        let restored = {
            let driver = rig.engine.drive_ended_joins();
            tokio::pin!(driver);
            let watch = async {
                for _ in 0..500 {
                    if rig.engine.ws_join_count() == 0 {
                        return true;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                false
            };
            tokio::select! {
                () = &mut driver => false,
                restored = watch => restored,
            }
        };
        assert!(restored, "the daemon task restored the join");
        assert_eq!(rig.kind(), rig.original);
        let ended = bridge_events(&mut events);
        assert_eq!(ended.len(), 1, "{ended:?}");
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        talk(&mut rig, &mut frame, 25, &mut log).await;
    })
    .await
    .expect("within the bound");
}

// ---- a bot that is told ----------------------------------------------------------------------------------------

/// A detach tells the bot `stop` and closes the WebSocket with a Close frame, rather than cutting the
/// connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_detach_and_a_delete_tell_the_bot_stop_and_close_politely() {
    tokio::time::timeout(TEST_BOUND, async {
        for delete in [false, true] {
            let mut rig = plain_rig().await;
            rig.warm_up().await;
            let bot = mono_bot().await;
            join(&rig, &bot).await;
            let ended = if delete {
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
                "delete"
            } else {
                assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
                "detach"
            };
            wait_for("the bot's socket to end", || {
                bot.ended.load(std::sync::atomic::Ordering::Acquire)
            })
            .await;
            assert!(
                bot.closed_politely
                    .load(std::sync::atomic::Ordering::Acquire),
                "{ended}: a WebSocket Close frame"
            );
            assert!(
                bot.seen
                    .lock()
                    .expect("seen")
                    .controls
                    .iter()
                    .any(|frame| frame["type"] == "stop"
                        && frame["data"]["reason"]
                            == if delete { "call_ended" } else { "detached" }),
                "{ended}: a stop frame naming why it ended"
            );
        }
    })
    .await
    .expect("within the bound");
}

/// A bot that sends one enormous message does not make the engine buffer and decode it: the stream
/// ends as a transport error and the call is restored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_oversized_message_from_the_bot_ends_the_join_and_restores_the_call() {
    use futures_util::SinkExt;
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        rig.warm_up().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let uri = format!("ws://{}/big", listener.local_addr().expect("addr"));
        let bot_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut socket = tokio_tungstenite::accept_async(stream)
                .await
                .expect("handshake");
            let _ = socket
                .send(tokio_tungstenite::tungstenite::Message::binary(
                    vec![0u8; 4 * 1024 * 1024],
                ))
                .await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let attached = rig.engine.handle(CLIENT, join_command_to(&rig, uri)).await;
        assert_ok(&attached);
        let mut restored = false;
        for _ in 0..250 {
            restore_reported_joins(&rig.engine).await;
            if rig.engine.ws_join_count() == 0 {
                restored = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        bot_task.abort();
        assert!(restored, "the join ended on the oversized message");
        let seen = bridge_events(&mut events);
        assert!(
            matches!(
                seen.last(),
                Some(Seen::Ended {
                    reason: WsBridgeEndReason::TransportError,
                    ..
                })
            ),
            "{seen:?}"
        );
        assert_eq!(rig.kind(), rig.original);
    })
    .await
    .expect("within the bound");
}

// ---- comfort noise on a crypto bridge --------------------------------------------------------------------------

/// A party that offers PCMU with the static comfort-noise type 13 (RFC 3551 §6).
fn near_sdp_with_comfort_noise(rtp: SocketAddr) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0 13\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:13 CN/8000\r\n\
         a=rtcp-mux\r\n",
        ip = rtp.ip(),
        port = rtp.port()
    )
}

/// A party that answers PCMU over SRTP with a **dynamic** comfort-noise type (RFC 3389 §3), so the
/// two parties number theirs differently.
fn far_sdp_with_comfort_noise(rtp: SocketAddr, crypto: &CryptoAttribute) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/SAVP 0 96\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:96 CN/8000\r\n\
         a=rtcp-mux\r\na={crypto}\r\n",
        ip = rtp.ip(),
        port = rtp.port(),
        crypto = crypto.to_attribute_value()
    )
}

async fn send_comfort_noise_on(phone: &mut Phone, payload_type: u8) {
    let mut packet = vec![0x80, payload_type];
    packet.extend_from_slice(&phone.next_sequence.to_be_bytes());
    packet.extend_from_slice(
        &u32::from(phone.next_sequence)
            .wrapping_mul(160)
            .to_be_bytes(),
    );
    packet.extend_from_slice(&phone.ssrc.to_be_bytes());
    packet.push(0x28); // RFC 3389 §3: a noise level of -40 dBov
    phone.next_sequence = phone.next_sequence.wrapping_add(1);
    let sealed = phone.seal(&packet);
    phone
        .socket
        .send_to(&sealed, phone.engine)
        .await
        .expect("comfort noise");
}

/// An SDES call whose parties number comfort noise differently, both in DTX: the bot is still
/// audible to both. RFC 3264 §6.1 / §7: a party sends on the payload types of the SDP it **received**,
/// so A (who offered 13 and was answered 96) sends its comfort noise on 96, and B (who was offered 13
/// and answered 96) sends on 13. The hand-over to the decoding actor must match each party's pauses
/// against that type; the declared types (A 13, B 96) make a descriptor read as speech.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crypto_bridge_with_different_comfort_noise_types_keeps_the_bot_audible_in_dtx() {
    tokio::time::timeout(TEST_BOUND, async {
        let engine = engine_with_dispatcher();
        let (phone_a, addr_a) = phone().await;
        let (phone_b, addr_b) = phone().await;
        let offered = engine
            .handle(
                CLIENT,
                Command::Offer {
                    call_id: "join-cn-sdes".into(),
                    from_tag: "a".into(),
                    sdp: near_sdp_with_comfort_noise(addr_a),
                    profile: ProfileFlags {
                        transport_protocol: Some("RTP/SAVP".into()),
                        ..Default::default()
                    },
                    association: None,
                },
            )
            .await;
        let offered = sdp::parse(&ok_sdp_text(&offered)).expect("offer");
        let engine_key = *offered.crypto.first().expect("engine key toward B");
        let key_b = sdes_key();
        let answered = answer_from_b(
            &engine,
            "join-cn-sdes",
            far_sdp_with_comfort_noise(addr_b, &key_b),
            Default::default(),
        )
        .await;
        let mut b = Phone::new(
            Arc::new(phone_b),
            offered.remote_rtp,
            Some(SecureLeg::new(&key_b.key, &engine_key.key)),
            0x0B0B_0B0B,
        );
        b.sdes_suite = true;
        let a = Phone::new(Arc::new(phone_a), answered.remote_rtp, None, 0x0A0A_0A0A);
        assert_eq!(
            engine.calls.get("join-cn-sdes").expect("call").pipeline,
            PipelineKind::Srtp
        );
        let mut rig = Rig {
            engine,
            call_id: "join-cn-sdes",
            a,
            b,
            original: PipelineKind::Srtp,
            held: PipelineKind::SrtpMedia,
            reoffer: None,
        };
        let bot = mono_bot().await;
        join(&rig, &bot).await;
        assert_eq!(
            rig.kind(),
            PipelineKind::SrtpMedia,
            "held through the bridge"
        );
        let (mut heard_a, mut heard_b) = (Heard::default(), Heard::default());
        for round in 0..90usize {
            send_comfort_noise_on(&mut rig.a, 96).await;
            send_comfort_noise_on(&mut rig.b, 13).await;
            tokio::time::sleep(Duration::from_millis(12)).await;
            let at_a = rig.a.listen(Duration::from_millis(8)).await;
            let at_b = rig.b.listen(Duration::from_millis(8)).await;
            if round >= 30 {
                heard_a.absorb(at_a);
                heard_b.absorb(at_b);
            }
        }
        for (heard, who) in [(&heard_a, "A"), (&heard_b, "B")] {
            assert_has_tone(
                &decode(heard),
                8_000.0,
                TO_A_TONE,
                &format!("{who} hears the bot over the other party's DTX"),
            );
            assert!(
                heard.media.len() >= 35,
                "{who}: a continuous stream, not a trickle: {}",
                heard.media.len()
            );
            assert_eq!(heard.rejected, 0, "{who}: every datagram decrypts");
        }
    })
    .await
    .expect("within the bound");
}
