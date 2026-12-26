#![cfg(test)]

//! Follow-ups to the takeover of a held, crypto-bridged call: the release of a hold that an
//! interception or a capture kept, and the states a failed release leaves behind.

use super::secure_hold::*;
use super::ws_split::talk;
use super::ws_takeover_actor::{attach_command, detach_command, mono_bot};
use super::*;
use crate::engine::promote::secure_release::Released;
use siphon_rtp_proto::Xid;
use std::future::Future;

const TEST_BOUND: Duration = Duration::from_secs(20);

/// A call held on the decoding actor whose takeover is gone (its release failed once and the call
/// stayed held) and that carries a capture hold beside an interception: ending the interception
/// releases the last hold with the node-wide interception lock already taken, and must not take
/// it again.
async fn x3_detach_with_a_capture_hold_left(mut rig: Rig) {
    rig.warm_up().await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    let _delivery = super::x3_split::intercept(&rig, 0x41, true).await;
    assert!(rig.engine.is_secure_held(rig.call_id));
    {
        let mut call = rig.engine.calls.get_mut(rig.call_id).expect("call");
        call.promotion_reasons.remove(&PromotionReason::WsTakeover);
        call.promotion_reasons.insert(PromotionReason::Capture);
    }
    let detached = timeout(
        TEST_BOUND,
        rig.engine.handle(
            CLIENT,
            Command::DetachX3 {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                xid: Some(Xid::from_bytes([0x41; 16])),
                delivery: None,
                correlation_id: None,
            },
        ),
    )
    .await
    .expect("detach_x3 returned instead of waiting on its own lock");
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    assert!(!rig.engine.is_secure_held(rig.call_id));
    assert_eq!(rig.kind(), rig.original, "back on its bridge");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ending_the_last_interception_of_a_held_sdes_call_with_a_capture_hold_does_not_deadlock() {
    x3_detach_with_a_capture_hold_left(srtp_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ending_the_last_interception_of_a_held_dtls_call_with_a_capture_hold_does_not_deadlock() {
    x3_detach_with_a_capture_hold_left(dtls_rig().await).await;
}

/// A release already under way (it awaits the actor) is not entered a second time.
async fn a_second_release_is_a_no_op(rig: Rig) {
    let mut rig = rig;
    rig.warm_up().await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    let mark = |releasing: bool| {
        rig.engine
            .calls
            .get_mut(rig.call_id)
            .expect("call")
            .secure_hold
            .as_mut()
            .expect("held")
            .releasing = releasing;
    };
    mark(true);
    assert_eq!(
        rig.engine.release_secure_hold(rig.call_id).await,
        Ok(Released::InFlight)
    );
    assert!(
        rig.engine.is_secure_held(rig.call_id),
        "the second entry released nothing"
    );
    assert_eq!(rig.kind(), rig.held);
    mark(false);
    assert_eq!(
        rig.engine.release_secure_hold(rig.call_id).await,
        Ok(Released::Done)
    );
    assert!(!rig.engine.is_secure_held(rig.call_id));
    assert_eq!(rig.kind(), rig.original);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_release_of_a_held_sdes_call_is_a_no_op() {
    a_second_release_is_a_no_op(srtp_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_release_of_a_held_dtls_call_is_a_no_op() {
    a_second_release_is_a_no_op(dtls_rig().await).await;
}

/// The last hold ends while the downgrade waits for the actor's attachments: the call is demoted
/// meanwhile, and the downgrade then leaves it demoted instead of promoting a call that holds
/// nothing.
// A current-thread runtime: the media actor cannot answer before the test polls again.
#[tokio::test]
async fn a_downgrade_whose_last_hold_ended_meanwhile_does_not_re_promote_the_call() {
    let rig = plain_rig().await;
    rig.hold().await.expect("promoted to processing");
    {
        let mut call = rig.engine.calls.get_mut(rig.call_id).expect("call");
        call.promotion_reasons.remove(&PromotionReason::WsSplit);
        call.promotion_reasons.insert(PromotionReason::WsTee);
    }
    assert!(rig.engine.media.is_media_call(rig.call_id));
    let downgrade = rig
        .engine
        .downgrade_to_relay_if_only_relay_holds(rig.call_id);
    tokio::pin!(downgrade);
    // One poll: the actor has been asked for its attachments and the downgrade waits for them.
    std::future::poll_fn(|context| {
        assert!(downgrade.as_mut().poll(context).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    rig.engine
        .release_userspace_hold(rig.call_id, PromotionReason::WsTee)
        .await;
    assert!(
        !rig.engine.media.is_media_call(rig.call_id),
        "the last hold ended: the call is demoted"
    );
    downgrade.await;
    assert!(
        !rig.engine.media.is_media_call(rig.call_id),
        "nothing holds the call: it is not promoted again"
    );
}

/// A targeted stop of a playback whose fetch was already handed to the actor, which refused the
/// cancelled start and so has nothing to stop: the playback is stopped, which is what was asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stopping_a_playback_whose_fetch_was_handed_and_cancelled_answers_ok() {
    use crate::media_pipeline::FETCH_HANDED;
    let rig = plain_rig().await;
    rig.hold().await.expect("promoted");
    let _state = rig
        .engine
        .insert_pending_fetch_for_test(CLIENT, rig.call_id, 81, FETCH_HANDED);
    let stopped = rig
        .engine
        .handle(
            CLIENT,
            Command::StopMedia {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                play_id: Some(81),
            },
        )
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
}

/// A decoded recording being stood up that taps what the offerer sends and hears (the layout of a
/// recording of both directions), which the takeover of the answerer must give the bot.
struct PendingRecordingFixture {
    recording_id: &'static str,
    guard: Option<crate::engine::record::pending::PendingRecordingGuard>,
}

fn pending_recording(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
) -> PendingRecordingFixture {
    use crate::engine::record::TapSource;
    use siphon_rtp_media::bridge::protocol::{Encoding, Endianness, MediaFormat};
    use siphon_rtp_media::bridge::tee::{plan_ws_tee, TeeChannel};
    let plan = plan_ws_tee(
        MediaFormat {
            encoding: Encoding::L16,
            sample_rate: 8_000,
            channels: 2,
            bit_depth: 16,
            endianness: Endianness::Little,
            ptime: 20,
        },
        true,
        false,
    );
    let layout = vec![
        (TapSource::Ingress { source_a: true }, TeeChannel::Caller),
        (TapSource::Egress { toward_a: true }, TeeChannel::Callee),
    ];
    let guard =
        engine.register_pending_recording(call_id, "rec-pending", &layout, &plan.mixer, 8_000);
    PendingRecordingFixture {
        recording_id: "rec-pending",
        guard: Some(guard),
    }
}

/// A recording that is pending when the takeover snapshots the pending ones, and registered by the
/// time it scans the registered ones, is seen in the snapshot: read in the other order, it would be
/// in neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recording_moving_from_pending_to_registered_during_the_read_is_not_missed() {
    let mut rig = plain_rig().await;
    rig.warm_up().await;
    let mut fixture = pending_recording(&rig.engine, rig.call_id);
    let mut guard = fixture.guard.take();
    *rig.engine.takeover_hooks.heard_scan.lock().expect("hook") = Some(Box::new(move || {
        // The recording leaves the pending records (the real one registers in the same step).
        guard.take();
    }));
    let heard = rig
        .engine
        .takeover_heard_sinks(
            rig.call_id,
            siphon_rtp_proto::TakeoverParty::Answerer,
            8_000,
        )
        .expect("the sinks");
    assert!(
        heard.iter().any(|(tag, _)| tag == fixture.recording_id),
        "the recording that was pending at the snapshot is given the bot"
    );
}

/// A recording that was still being stood up when the takeover read it, and failed afterwards,
/// leaves no sink and no view tag on the takeover.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recording_that_fails_after_the_takeover_read_it_leaves_no_view_tag() {
    let mut rig = plain_rig().await;
    rig.warm_up().await;
    // A held call is taken on the actor, the path under test.
    let holding = super::ws_takeover_held::tee_server().await;
    let held = rig
        .engine
        .handle(
            CLIENT,
            super::ws_takeover_held::tee_command(&rig, &holding, Some("holding")),
        )
        .await;
    assert!(matches!(held, CmdResult::Ok { .. }), "{held:?}");
    let mut fixture = pending_recording(&rig.engine, rig.call_id);
    let (reached, proceed) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    *rig.engine.takeover_hooks.applied.lock().expect("hook") =
        Some((reached.clone(), proceed.clone()));
    let bot = mono_bot().await;
    let attach = super::ws_takeover_party::answerer(&rig, &bot);
    let engine = &rig.engine;
    let taking = Box::pin(engine.handle(CLIENT, attach));
    let failing = async {
        timeout(Duration::from_secs(20), reached.notified())
            .await
            .expect("the takeover applied its attach");
        assert!(
            engine
                .media
                .takeover_view_has_tag(rig.call_id, fixture.recording_id),
            "the takeover read the pending recording"
        );
        // The recording fails: its stand-up ends and nothing registers.
        fixture.guard.take();
        proceed.notify_one();
    };
    let (taken, ()) = tokio::join!(taking, failing);
    assert!(matches!(taken, CmdResult::Ok { .. }), "{taken:?}");
    assert!(
        !rig.engine
            .media
            .takeover_view_has_tag(rig.call_id, fixture.recording_id),
        "a recording that failed after the read leaves no view tag"
    );
}

/// A capture started while the call is taken goes back to the bridge with the call, and goes on
/// recording what the bridge relays: the call is not left on the decoding actor for it.
async fn a_capture_started_during_a_takeover_follows_the_call_back(mut rig: Rig) {
    use siphon_rtp_proto::{
        CaptureCoverage, CaptureEndReason, CapturePayload, CapturePayloadPolicy, CaptureRequest,
        CaptureStart, CaptureStop,
    };
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    let started = rig
        .engine
        .handle(
            CLIENT,
            Command::StartCapture(CaptureStart {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                capture: CaptureRequest {
                    name: "during".into(),
                    payload: CapturePayloadPolicy {
                        audio: CapturePayload::Full,
                        ..CapturePayloadPolicy::default()
                    },
                    coverage: CaptureCoverage::Call,
                },
            }),
        )
        .await;
    assert!(matches!(started, CmdResult::Ok { .. }), "{started:?}");
    talk(&mut rig, &mut frame, 10, &mut log).await;
    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    assert_eq!(rig.kind(), rig.original, "back on its bridge");
    assert!(!rig.engine.is_secure_held(rig.call_id));
    assert!(rig.engine.is_capturing(rig.call_id), "the capture runs on");
    talk(&mut rig, &mut frame, 60, &mut log).await;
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
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let report = super::pcap_capture::next_finalized(&mut events).await;
    assert_eq!(report.reason, CaptureEndReason::Stopped);
    let records = super::pcap_capture::read_pcap(std::path::Path::new(&report.path));
    for (who, socket) in [("A", &rig.a.socket), ("B", &rig.b.socket)] {
        let port = socket.local_addr().expect("address").port();
        let audio = records
            .iter()
            .filter(|record| record.udp_destination_port() == port && record.payload().len() >= 172)
            .count();
        assert!(
            audio >= 45,
            "{who}: the capture recorded what the bridge relayed after the detach, {audio} packets"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_capture_started_during_a_takeover_of_an_sdes_call_follows_it_back_to_its_bridge() {
    let spool = tempfile::tempdir().expect("spool");
    let engine = engine_with_dispatcher_of(super::ws_takeover_held::engine_with_full_audio_spool(
        spool.path(),
    ));
    let rig = srtp_rig_on(engine, &[]).await;
    timeout(
        Duration::from_secs(120),
        a_capture_started_during_a_takeover_follows_the_call_back(rig),
    )
    .await
    .expect("the test finished");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_capture_started_during_a_takeover_of_a_dtls_call_follows_it_back_to_its_bridge() {
    let spool = tempfile::tempdir().expect("spool");
    let engine = engine_with_dispatcher_of(super::ws_takeover_held::engine_with_full_audio_spool(
        spool.path(),
    ));
    let rig = dtls_rig_on(engine).await;
    timeout(
        Duration::from_secs(120),
        a_capture_started_during_a_takeover_follows_the_call_back(rig),
    )
    .await
    .expect("the test finished");
}

/// A recording that moves from pending to registered between the two reads of its state is seen by
/// the cleanup: the pending records are read first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recording_registering_between_the_two_reads_is_not_taken_for_gone() {
    let rig = plain_rig().await;
    let mut fixture = pending_recording(&rig.engine, rig.call_id);
    let guard = fixture.guard.take();
    let call_id = rig.call_id.to_string();
    let recording_id = fixture.recording_id;
    *rig.engine
        .takeover_hooks
        .between_recording_reads
        .lock()
        .expect("hook") = Some(Box::new(move |recordings| {
        // The recording registers and leaves the pending records, in this order.
        recordings.insert(
            recording_id.to_string(),
            crate::engine::record::AudioRecording {
                recording_id: recording_id.to_string(),
                call_id,
                owner: CLIENT,
                path: std::path::PathBuf::new(),
                ingress_legs: Vec::new(),
                egress_legs: Vec::new(),
                room: None,
                bridge_taps: Vec::new(),
                source_reason: Arc::new(std::sync::Mutex::new(
                    siphon_rtp_proto::RecordingEndReason::CallEnded,
                )),
                writer: tokio::spawn(async {}),
                taps: None,
                seat: None,
                parked: std::sync::Mutex::new(Vec::new()),
                multi: None,
                added: Vec::new(),
            },
        );
        drop(guard);
    }));
    assert!(
        rig.engine
            .recording_is_pending_or_registered(rig.call_id, fixture.recording_id),
        "a recording that registered while it was read is not gone"
    );
}

/// A capture operation never waits on the interception lock while it holds the capture lock (the
/// order is interception, then capture): with the interception lock taken elsewhere, a capture
/// stop that must carry an interception waits for it with the capture lock free.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_capture_stop_waiting_for_the_interception_lock_does_not_hold_the_capture_lock() {
    use siphon_rtp_proto::{
        CaptureCoverage, CapturePayload, CapturePayloadPolicy, CaptureRequest, CaptureStart,
        CaptureStop,
    };
    let spool = tempfile::tempdir().expect("spool");
    let engine = engine_with_dispatcher_of(super::ws_takeover_held::engine_with_full_audio_spool(
        spool.path(),
    ));
    let mut rig = srtp_rig_on(engine, &[]).await;
    rig.warm_up().await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    let started = rig
        .engine
        .handle(
            CLIENT,
            Command::StartCapture(CaptureStart {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                capture: CaptureRequest {
                    name: "order".into(),
                    payload: CapturePayloadPolicy {
                        audio: CapturePayload::Full,
                        ..CapturePayloadPolicy::default()
                    },
                    coverage: CaptureCoverage::Call,
                },
            }),
        )
        .await;
    assert!(matches!(started, CmdResult::Ok { .. }), "{started:?}");
    let _delivery = super::x3_split::intercept(&rig, 0x41, true).await;
    rig.engine
        .calls
        .get_mut(rig.call_id)
        .expect("call")
        .promotion_reasons
        .remove(&PromotionReason::WsTakeover);
    // Another task is in the middle of an interception change.
    let interception = rig.engine.x3_sessions.lock.lock().await;
    let stop = rig.engine.handle(
        CLIENT,
        Command::StopCapture(CaptureStop {
            call_id: rig.call_id.into(),
            from_tag: "a".into(),
            coverage: CaptureCoverage::Call,
        }),
    );
    tokio::pin!(stop);
    assert!(
        timeout(Duration::from_millis(500), &mut stop)
            .await
            .is_err(),
        "the stop carries the interception, which waits for the interception lock"
    );
    assert!(
        rig.engine.captures.change.try_lock().is_ok(),
        "the stop waits for the interception lock holding the capture lock: a lock-order inversion"
    );
    drop(interception);
    let stopped = timeout(TEST_BOUND, stop).await.expect("the stop finished");
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
}

/// The mark of a release is cleared when its future is dropped. This proves only the mark: a release
/// dropped after the actor surrendered leaves a call with no media, which no production path does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_release_clears_its_releasing_mark() {
    let mut rig = srtp_rig().await;
    rig.warm_up().await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    {
        let release = rig.engine.release_secure_hold(rig.call_id);
        tokio::pin!(release);
        std::future::poll_fn(|context| {
            assert!(
                release.as_mut().poll(context).is_pending(),
                "the release awaits the actor"
            );
            std::task::Poll::Ready(())
        })
        .await;
    }
    assert!(
        !rig.engine
            .calls
            .get(rig.call_id)
            .expect("call")
            .secure_hold
            .as_ref()
            .expect("held")
            .releasing,
        "dropping the future cleared the mark"
    );
}

/// A release that fails leaves the mark clear, so the retry is not taken for one under way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_release_clears_the_releasing_mark_so_a_retry_works() {
    let mut rig = dtls_rig().await;
    rig.warm_up().await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    let plain = rig
        .engine
        .calls
        .get_mut(rig.call_id)
        .expect("call")
        .secure_hold
        .as_mut()
        .expect("held")
        .plain
        .take();
    assert!(rig.engine.release_secure_hold(rig.call_id).await.is_err());
    {
        let mut call = rig.engine.calls.get_mut(rig.call_id).expect("call");
        let hold = call.secure_hold.as_mut().expect("still held");
        assert!(!hold.releasing, "the failed release cleared its mark");
        hold.plain = plain;
    }
    assert_eq!(
        rig.engine.release_secure_hold(rig.call_id).await,
        Ok(Released::Done)
    );
    assert!(!rig.engine.is_secure_held(rig.call_id));
}

/// A DTLS re-handshake while another release of the call is under way is refused, not installed
/// over the bridge that is being handed back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_rekey_while_a_release_is_in_flight_is_refused() {
    let mut rig = dtls_rig().await;
    rig.warm_up().await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    // Mid-takeover a rekey is the takeover's refusal: put the call in the held-for-a-hold state.
    rig.engine.ws_actor_takeovers.remove(rig.call_id);
    rig.engine.media.unmark_split(rig.call_id);
    let other = siphon_rtp_dtls::DtlsCertificate::generate().expect("certificate");
    let fingerprint = other.fingerprint();
    let presented = crate::sdp::Fingerprint {
        hash_function: fingerprint.hash_function.clone(),
        bytes: fingerprint.bytes.clone(),
    };
    let held_pipeline = rig.held;
    rig.engine
        .calls
        .get_mut(rig.call_id)
        .expect("call")
        .secure_hold
        .as_mut()
        .expect("held")
        .releasing = true;
    let answer = rig
        .engine
        .settle_held_pipeline(
            rig.call_id,
            held_pipeline,
            (Some(&presented), Some(&presented)),
        )
        .await;
    assert!(
        matches!(
            answer,
            crate::engine::promote::secure_release::HeldAnswer::ReleaseInFlight(_)
        ),
        "{answer:?}"
    );
    assert!(
        rig.engine.is_secure_held(rig.call_id),
        "nothing was released"
    );
}

/// A held DTLS call (a spool engine, so a capture can run) whose takeover is gone, with a real
/// capture and an interception on it, and a hold that cannot be released (its plain side is
/// unknown, so the release fails before it changes anything). Entering `demote_if_idle` is what the
/// end of the last takeover hold does.
async fn held_call_with_a_capture_and_an_interception() -> (Rig, tempfile::TempDir) {
    use siphon_rtp_proto::{
        CaptureCoverage, CapturePayload, CapturePayloadPolicy, CaptureRequest, CaptureStart,
    };
    let spool = tempfile::tempdir().expect("spool");
    let engine = engine_with_dispatcher_of(super::ws_takeover_held::engine_with_full_audio_spool(
        spool.path(),
    ));
    let mut rig = dtls_rig_on(engine).await;
    rig.warm_up().await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    let started = rig
        .engine
        .handle(
            CLIENT,
            Command::StartCapture(CaptureStart {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                capture: CaptureRequest {
                    name: "kept".into(),
                    payload: CapturePayloadPolicy {
                        audio: CapturePayload::Full,
                        ..CapturePayloadPolicy::default()
                    },
                    coverage: CaptureCoverage::Call,
                },
            }),
        )
        .await;
    assert!(matches!(started, CmdResult::Ok { .. }), "{started:?}");
    let _delivery = super::x3_split::intercept(&rig, 0x41, true).await;
    {
        let mut call = rig.engine.calls.get_mut(rig.call_id).expect("call");
        call.promotion_reasons.remove(&PromotionReason::WsTakeover);
        call.secure_hold.as_mut().expect("held").plain = None;
        assert!(call.promotion_reasons.contains(&PromotionReason::X3));
        assert!(call.promotion_reasons.contains(&PromotionReason::Capture));
    }
    (rig, spool)
}

fn reasons_of(rig: &Rig) -> std::collections::HashSet<PromotionReason> {
    rig.engine
        .calls
        .get(rig.call_id)
        .expect("call")
        .promotion_reasons
        .iter()
        .copied()
        .collect()
}

/// A release that fails leaves the call held and the interception and capture holds it was entered
/// for recorded, while both are still running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_that_fails_keeps_the_interception_and_capture_holds_that_still_run() {
    let (rig, _spool) = held_call_with_a_capture_and_an_interception().await;
    rig.engine.demote_if_idle(rig.call_id).await;
    assert!(rig.engine.is_secure_held(rig.call_id), "the release failed");
    let reasons = reasons_of(&rig);
    assert!(reasons.contains(&PromotionReason::X3), "{reasons:?}");
    assert!(reasons.contains(&PromotionReason::Capture), "{reasons:?}");
}

/// An interception that ended while the release ran is not put back as a hold: it would keep the
/// call on the actor with nothing left to serve.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_release_does_not_restore_the_hold_of_an_interception_that_ended() {
    let (rig, _spool) = held_call_with_a_capture_and_an_interception().await;
    rig.engine.x3_sessions.remove(rig.call_id);
    rig.engine.demote_if_idle(rig.call_id).await;
    assert!(rig.engine.is_secure_held(rig.call_id));
    let reasons = reasons_of(&rig);
    assert!(!reasons.contains(&PromotionReason::X3), "{reasons:?}");
    assert!(reasons.contains(&PromotionReason::Capture), "{reasons:?}");
}

/// Likewise for a capture that stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_release_does_not_restore_the_hold_of_a_capture_that_stopped() {
    let (rig, _spool) = held_call_with_a_capture_and_an_interception().await;
    rig.engine.forget_captures_for_test(rig.call_id);
    rig.engine.demote_if_idle(rig.call_id).await;
    let reasons = reasons_of(&rig);
    assert!(reasons.contains(&PromotionReason::X3), "{reasons:?}");
    assert!(!reasons.contains(&PromotionReason::Capture), "{reasons:?}");
}

/// While another release is under way the entry restores nothing: that release owns the outcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_that_finds_a_release_in_flight_does_not_restore_the_dropped_holds() {
    let (rig, _spool) = held_call_with_a_capture_and_an_interception().await;
    rig.engine
        .calls
        .get_mut(rig.call_id)
        .expect("call")
        .secure_hold
        .as_mut()
        .expect("held")
        .releasing = true;
    rig.engine.demote_if_idle(rig.call_id).await;
    assert!(rig.engine.is_secure_held(rig.call_id));
    let reasons = reasons_of(&rig);
    assert!(!reasons.contains(&PromotionReason::X3), "{reasons:?}");
    assert!(!reasons.contains(&PromotionReason::Capture), "{reasons:?}");
}

/// A DTLS re-handshake whose release fails and leaves the call held is refused, not answered as a
/// release that happened.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_rekey_whose_release_fails_is_refused_while_the_call_stays_held() {
    let mut rig = dtls_rig().await;
    rig.warm_up().await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    rig.engine.ws_actor_takeovers.remove(rig.call_id);
    rig.engine.media.unmark_split(rig.call_id);
    rig.engine
        .calls
        .get_mut(rig.call_id)
        .expect("call")
        .secure_hold
        .as_mut()
        .expect("held")
        .plain = None;
    let other = siphon_rtp_dtls::DtlsCertificate::generate().expect("certificate");
    let fingerprint = other.fingerprint();
    let presented = crate::sdp::Fingerprint {
        hash_function: fingerprint.hash_function.clone(),
        bytes: fingerprint.bytes.clone(),
    };
    let answer = rig
        .engine
        .settle_held_pipeline(rig.call_id, rig.held, (Some(&presented), Some(&presented)))
        .await;
    assert!(
        matches!(
            answer,
            crate::engine::promote::secure_release::HeldAnswer::ReleaseFailed(_)
        ),
        "{answer:?}"
    );
    assert!(rig.engine.is_secure_held(rig.call_id));
}

/// On the wire: an answer that arrives while a release of the held call is under way is refused
/// `secure-release-in-progress`, a re-handshake or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_during_a_release_is_refused_on_the_wire() {
    let mut rig = dtls_rig().await;
    rig.warm_up().await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    let (sdp, profile, answer, answer_profile) = {
        let reoffer = rig.reoffer.as_ref().expect("a re-offer");
        (
            reoffer.sdp.clone(),
            reoffer.profile.clone(),
            reoffer.answer.clone(),
            reoffer.answer_profile.clone(),
        )
    };
    let reoffered = reoffer_from(&rig.engine, rig.call_id, "a", sdp, profile).await;
    assert!(matches!(reoffered, CmdResult::Ok { .. }), "{reoffered:?}");
    rig.engine
        .calls
        .get_mut(rig.call_id)
        .expect("call")
        .secure_hold
        .as_mut()
        .expect("held")
        .releasing = true;
    let refused = rig
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: answer,
                profile: answer_profile,
                association: None,
            },
        )
        .await;
    match refused {
        CmdResult::Error { reason } => {
            assert!(reason.contains("secure-release-in-progress"), "{reason}");
        }
        other => panic!("an answer during a release is refused, got {other:?}"),
    }
}

/// A capture hold given up under the capture lock, and a capture begun on the call before the lock
/// is dropped (a pending one, after a failed re-install): the call stays held for the new capture.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_capture_begun_after_a_hold_was_given_up_in_the_same_change_keeps_the_call_held() {
    use siphon_rtp_proto::{CaptureCoverage, CapturePayload, CapturePayloadPolicy, CaptureRequest};
    let spool = tempfile::tempdir().expect("spool");
    let engine = engine_with_dispatcher_of(super::ws_takeover_held::engine_with_full_audio_spool(
        spool.path(),
    ));
    let (phone_a, addr_a) = phone().await;
    let (phone_b, addr_b) = phone().await;
    let _offered = offer_from_a(
        &engine,
        "capture-order",
        sdp_for(addr_a, true),
        Default::default(),
    )
    .await;
    let _answered = answer_from_b(
        &engine,
        "capture-order",
        sdp_for(addr_b, true),
        Default::default(),
    )
    .await;
    let request = CaptureRequest {
        name: "second".into(),
        payload: CapturePayloadPolicy {
            audio: CapturePayload::Full,
            ..CapturePayloadPolicy::default()
        },
        coverage: CaptureCoverage::Call,
    };
    engine
        .changing_captures(async {
            // A re-install failed: the old capture's holds are given up…
            engine.release_capture_holds("capture-order").await;
            // …and a pending capture then begins on the same call.
            engine
                .begin_capture(CLIENT, "capture-order", "a", request)
                .await
                .expect("the capture begins");
        })
        .await;
    assert!(engine.is_capturing("capture-order"));
    assert!(
        engine.media.is_media_call("capture-order"),
        "the new capture is still carried by a media actor"
    );
    assert!(engine
        .calls
        .get("capture-order")
        .expect("call")
        .promotion_reasons
        .contains(&PromotionReason::Capture));
    drop((phone_a, phone_b));
}

/// An interception that runs with no reason left on a held call (an earlier release failed after
/// dropping them) is carried onto the bridge when the call goes back to it by the branch that
/// releases a call holding nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_released_with_no_reasons_left_carries_the_running_interception_onto_its_bridge() {
    let mut rig = srtp_rig().await;
    rig.warm_up().await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    let _delivery = super::x3_split::intercept(&rig, 0x41, true).await;
    {
        let mut call = rig.engine.calls.get_mut(rig.call_id).expect("call");
        call.promotion_reasons.clear();
    }
    rig.engine.demote_if_idle(rig.call_id).await;
    assert!(
        !rig.engine.is_secure_held(rig.call_id),
        "back on its bridge"
    );
    let bridged = rig
        .engine
        .x3_sessions
        .get(rig.call_id)
        .expect("the interception runs")
        .iter()
        .map(|session| session.bridged_endpoints.len())
        .sum::<usize>();
    assert!(bridged > 0, "the interception's taps are on the bridge");
}

/// On the wire: a DTLS re-handshake whose hand-back fails is refused `secure-release-failed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_hand_back_during_a_rekey_answer_is_refused_on_the_wire() {
    let mut rig = dtls_rig().await;
    rig.warm_up().await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    rig.engine.ws_actor_takeovers.remove(rig.call_id);
    rig.engine.media.unmark_split(rig.call_id);
    rig.engine
        .calls
        .get_mut(rig.call_id)
        .expect("call")
        .secure_hold
        .as_mut()
        .expect("held")
        .plain = None;
    let (sdp, profile, answer_profile) = {
        let reoffer = rig.reoffer.as_ref().expect("a re-offer");
        (
            reoffer.sdp.clone(),
            reoffer.profile.clone(),
            reoffer.answer_profile.clone(),
        )
    };
    let reoffered = reoffer_from(&rig.engine, rig.call_id, "a", sdp, profile).await;
    assert!(matches!(reoffered, CmdResult::Ok { .. }), "{reoffered:?}");
    // B answers under another certificate: a new association.
    let other = siphon_rtp_dtls::DtlsCertificate::generate().expect("certificate");
    let rekeyed = dtls_answer_sdp(
        rig.b.socket.local_addr().expect("address"),
        0,
        "PCMU",
        &other,
        sdp::Setup::Active,
    );
    let refused = rig
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: rekeyed,
                profile: answer_profile,
                association: None,
            },
        )
        .await;
    match refused {
        CmdResult::Error { reason } => {
            assert!(reason.contains("secure-release-failed"), "{reason}");
        }
        other => panic!("a failed hand-back is refused, got {other:?}"),
    }
    assert!(rig.engine.is_secure_held(rig.call_id));
}
