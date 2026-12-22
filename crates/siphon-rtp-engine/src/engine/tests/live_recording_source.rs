//! A call added to another call's **running** recording (`add_recording_source`), and taken off it
//! again: a warm transfer's consult summed into the caller's recording, on the caller's timeline.
//!
//! Two engine-answered calls, each with a phone that sends G.711 µ-law. Levels tell them apart in
//! the file: stored byte `0x00` decodes to -32124 (the recorded caller) and `0xC0` to +1884 (the
//! consult).

use super::multi_source_recording::{LOUD_NEGATIVE, QUIET_POSITIVE};
use super::*;
use siphon_rtp_proto::{
    RecordingChannels, RecordingDirection, RecordingEndReason, RecordingFormat, RecordingInput,
    RecordingOwnerEgress, RecordingSource, RecordingSourceRemovedReason,
};

const CALLER_LEVEL: i16 = -32124;
const CONSULT_LEVEL: i16 = 1884;
/// What the engine sends a caller with nothing to play is comfort noise a few steps either side of
/// zero: a sample within this of a level is that level.
const NOISE: i16 = 16;

fn near(sample: i16, level: i16) -> bool {
    (sample - level).abs() <= NOISE
}

struct Party {
    call_id: String,
    phone: UdpSocket,
    engine_near: SocketAddr,
    ssrc: u32,
}

impl Party {
    async fn send(&self, sequence: u16, level: u8) {
        self.phone
            .send_to(&g711_rtp(0, sequence, self.ssrc, level), self.engine_near)
            .await
            .expect("send");
    }

    fn source(&self) -> RecordingSource {
        RecordingSource {
            call_id: self.call_id.clone(),
            from_tag: "tag-consult".into(),
        }
    }
}

/// An engine with the recorded caller (`caller`) and the consult (`consult`), both answered by the
/// engine on PCMU.
async fn two_calls() -> (Engine<UdpLoopbackDatapath>, ConnectionEvents, Party, Party) {
    use crate::srtp_bridge::run_redirect_dispatcher;
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let events = engine.register_client(CLIENT);
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let mut parties = Vec::new();
    for (index, (call_id, tag)) in [("caller", "tag-a"), ("consult", "tag-consult")]
        .into_iter()
        .enumerate()
    {
        let (phone, addr) = phone().await;
        let answered = engine
            .handle(
                CLIENT,
                Command::AnswerLocal {
                    call_id: call_id.into(),
                    from_tag: tag.into(),
                    sdp: sdp_single_codec(addr, 0, "PCMU"),
                    profile: Default::default(),
                },
            )
            .await;
        let engine_near = sdp::parse(&ok_sdp_text(&answered))
            .expect("answer sdp")
            .remote_rtp;
        parties.push(Party {
            call_id: call_id.to_string(),
            phone,
            engine_near,
            ssrc: 0x0D0D_0000 + index as u32,
        });
    }
    let consult = parties.pop().expect("consult");
    let caller = parties.pop().expect("caller");
    (engine, events, caller, consult)
}

fn start(
    path: &std::path::Path,
    direction: RecordingDirection,
    channels: RecordingChannels,
) -> Command {
    Command::StartRecording {
        call_id: "caller".into(),
        from_tag: "tag-a".into(),
        recording_dir: None,
        format: Some(RecordingFormat::Wav),
        direction: Some(direction),
        channels: Some(channels),
        max_duration_ms: None,
        silence_ms: None,
        path: Some(path.to_string_lossy().into_owned()),
        bitrate_bps: None,
        additional_sources: Vec::new(),
    }
}

fn add(
    recording_id: &str,
    consult: &Party,
    ingress: RecordingInput,
    owner_egress: RecordingOwnerEgress,
) -> Command {
    Command::AddRecordingSource {
        call_id: "caller".into(),
        from_tag: "tag-a".into(),
        recording_id: recording_id.into(),
        source: consult.source(),
        ingress,
        egress: RecordingInput::None,
        owner_egress,
        label: Some("consult-channel".into()),
    }
}

fn remove(recording_id: &str, consult: &Party) -> Command {
    Command::RemoveRecordingSource {
        call_id: "caller".into(),
        from_tag: "tag-a".into(),
        recording_id: recording_id.into(),
        source: consult.source(),
    }
}

fn stop(recording_id: &str) -> Command {
    Command::StopRecording {
        call_id: "caller".into(),
        from_tag: "tag-a".into(),
        recording_id: Some(recording_id.into()),
    }
}

fn recording_id(result: CmdResult) -> String {
    match result {
        CmdResult::Ok {
            recording_id: Some(id),
            ..
        } => id,
        other => panic!("the recording starts, got {other:?}"),
    }
}

fn assert_ok(result: &CmdResult) {
    assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
}

fn refusal(result: CmdResult) -> String {
    match result {
        CmdResult::Error { reason } => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The next event matching `pick`, within two seconds.
async fn next_event<T>(
    events: &mut ConnectionEvents,
    mut pick: impl FnMut(Event) -> Option<T>,
) -> Option<T> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while let Ok(Ok(event)) = tokio::time::timeout_at(deadline, events.recv_async()).await {
        if let Some(found) = pick(event) {
            return Some(found);
        }
    }
    None
}

async fn source_removed(
    events: &mut ConnectionEvents,
) -> (String, Option<String>, RecordingSourceRemovedReason) {
    next_event(events, |event| match event {
        Event::RecordingSourceRemoved {
            call_id,
            source,
            label,
            reason,
            ..
        } => {
            assert_eq!(call_id, "caller", "addressed to the recorded call");
            Some((source.call_id, label, reason))
        }
        Event::RecordingFinished { .. } => panic!("the recording ended with its source"),
        _ => None,
    })
    .await
    .expect("recording_source_removed arrives")
}

async fn finished(events: &mut ConnectionEvents) -> (String, u64, RecordingEndReason) {
    next_event(events, |event| match event {
        Event::RecordingFinished {
            path,
            duration_ms,
            reason,
            ..
        } => Some((path.expect("a file"), duration_ms, reason)),
        _ => None,
    })
    .await
    .expect("recording_finished arrives")
}

fn read_wav(path: &str) -> (Vec<i16>, u16) {
    let bytes = std::fs::read(path).expect("the file exists");
    let wav = siphon_rtp_media::player::WavSource::parse(&bytes).expect("a complete WAV");
    (wav.samples().to_vec(), wav.channels())
}

fn channel(samples: &[i16], index: usize) -> Vec<i16> {
    samples.iter().skip(index).step_by(2).copied().collect()
}

async fn speak(parties: &[(&Party, u8)], first: u16, frames: u16) {
    for sequence in first..first + frames {
        for (party, level) in parties {
            party.send(sequence, *level).await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_added_call_is_heard_on_its_channel_until_it_is_removed() {
    let (engine, mut events, caller, consult) = two_calls().await;
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("call.wav");
    let id = recording_id(
        engine
            .handle(
                CLIENT,
                start(&path, RecordingDirection::Both, RecordingChannels::Stereo),
            )
            .await,
    );
    speak(
        &[(&caller, LOUD_NEGATIVE), (&consult, QUIET_POSITIVE)],
        0,
        10,
    )
    .await;
    assert_ok(
        &engine
            .handle(
                CLIENT,
                add(
                    &id,
                    &consult,
                    RecordingInput::Right,
                    RecordingOwnerEgress::Record,
                ),
            )
            .await,
    );
    speak(
        &[(&caller, LOUD_NEGATIVE), (&consult, QUIET_POSITIVE)],
        10,
        25,
    )
    .await;
    assert_ok(&engine.handle(CLIENT, remove(&id, &consult)).await);
    let (source, label, reason) = source_removed(&mut events).await;
    assert_eq!(source, "consult");
    assert_eq!(label.as_deref(), Some("consult-channel"));
    assert_eq!(reason, RecordingSourceRemovedReason::Requested);
    speak(
        &[(&caller, LOUD_NEGATIVE), (&consult, QUIET_POSITIVE)],
        35,
        10,
    )
    .await;
    assert_ok(&engine.handle(CLIENT, stop(&id)).await);
    let (path, _, reason) = finished(&mut events).await;
    assert_eq!(reason, RecordingEndReason::Stopped);

    let (samples, channels) = read_wav(&path);
    assert_eq!(channels, 2);
    let left = channel(&samples, 0);
    let right = channel(&samples, 1);
    assert!(
        left.iter()
            .all(|&sample| sample == CALLER_LEVEL || sample == 0),
        "the caller's channel carries only the caller"
    );
    let consult_samples = right
        .iter()
        .filter(|&&sample| near(sample, CONSULT_LEVEL))
        .count();
    assert!(
        consult_samples >= 160 * 15,
        "the consult is on the right channel while it was added ({consult_samples} samples)"
    );
    // Not before the add and not after the remove: the first and last 160 ms of the right channel
    // are what the caller heard (nothing played, so silence).
    assert!(right[..160 * 8].iter().all(|&sample| near(sample, 0)));
    assert!(right[right.len() - 160 * 4..]
        .iter()
        .all(|&sample| near(sample, 0)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_source_hanging_up_takes_it_off_and_the_recording_goes_on() {
    let (engine, mut events, caller, consult) = two_calls().await;
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("call.wav");
    let id = recording_id(
        engine
            .handle(
                CLIENT,
                start(&path, RecordingDirection::Ingress, RecordingChannels::Mono),
            )
            .await,
    );
    assert_ok(
        &engine
            .handle(
                CLIENT,
                add(
                    &id,
                    &consult,
                    RecordingInput::Left,
                    RecordingOwnerEgress::Record,
                ),
            )
            .await,
    );
    speak(
        &[(&caller, LOUD_NEGATIVE), (&consult, QUIET_POSITIVE)],
        0,
        10,
    )
    .await;
    assert_ok(
        &engine
            .handle(
                CLIENT,
                Command::Delete {
                    call_id: "consult".into(),
                    from_tag: "tag-consult".into(),
                    to_tag: None,
                },
            )
            .await,
    );
    let (source, _, reason) = source_removed(&mut events).await;
    assert_eq!(source, "consult");
    assert_eq!(reason, RecordingSourceRemovedReason::SourceEnded);
    speak(&[(&caller, LOUD_NEGATIVE)], 10, 10).await;
    assert_ok(&engine.handle(CLIENT, stop(&id)).await);
    let (_, _, reason) = finished(&mut events).await;
    assert_eq!(
        reason,
        RecordingEndReason::Stopped,
        "the source ending never ends the recording"
    );
    assert_eq!(engine.recording_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_consult_carries_the_file_while_the_recorded_caller_is_quiet() {
    // On hold the caller sends nothing; the file still has to run for as long as the consult does.
    let (engine, mut events, caller, consult) = two_calls().await;
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("call.wav");
    let id = recording_id(
        engine
            .handle(
                CLIENT,
                start(&path, RecordingDirection::Ingress, RecordingChannels::Mono),
            )
            .await,
    );
    speak(&[(&caller, LOUD_NEGATIVE)], 0, 5).await;
    assert_ok(
        &engine
            .handle(
                CLIENT,
                add(
                    &id,
                    &consult,
                    RecordingInput::Left,
                    RecordingOwnerEgress::Record,
                ),
            )
            .await,
    );
    speak(&[(&consult, QUIET_POSITIVE)], 0, 50).await;
    assert_ok(&engine.handle(CLIENT, stop(&id)).await);
    let (path, _, _) = finished(&mut events).await;
    let (samples, _) = read_wav(&path);
    let consult_samples = samples
        .iter()
        .filter(|&&sample| sample == CONSULT_LEVEL)
        .count();
    assert!(
        consult_samples >= 160 * 40,
        "a second of consult with the caller silent is in the file ({consult_samples} samples)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mute_keeps_what_the_caller_is_played_out_of_the_file_while_the_consult_is_on() {
    let (engine, mut events, caller, consult) = two_calls().await;
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("call.wav");
    let id = recording_id(
        engine
            .handle(
                CLIENT,
                start(&path, RecordingDirection::Both, RecordingChannels::Stereo),
            )
            .await,
    );
    let played = engine
        .handle(
            CLIENT,
            Command::PlayMedia {
                call_id: "caller".into(),
                from_tag: "tag-a".into(),
                source: siphon_rtp_proto::PlayMediaSource::Tone {
                    tone: "425/3000".into(),
                },
                repeat_times: None,
                start_pos_ms: None,
                duration_ms: Some(3000),
                overlay: false,
                gain_decibels: None,
                to_tag: None,
            },
        )
        .await;
    assert_ok(&played);
    speak(&[(&caller, LOUD_NEGATIVE)], 0, 10).await;
    assert_ok(
        &engine
            .handle(
                CLIENT,
                add(
                    &id,
                    &consult,
                    RecordingInput::Right,
                    RecordingOwnerEgress::Mute,
                ),
            )
            .await,
    );
    speak(
        &[(&caller, LOUD_NEGATIVE), (&consult, QUIET_POSITIVE)],
        10,
        30,
    )
    .await;
    assert_ok(&engine.handle(CLIENT, remove(&id, &consult)).await);
    let _ = source_removed(&mut events).await;
    speak(&[(&caller, LOUD_NEGATIVE)], 40, 15).await;
    assert_ok(&engine.handle(CLIENT, stop(&id)).await);
    let (path, _, _) = finished(&mut events).await;
    let (samples, _) = read_wav(&path);
    let right = channel(&samples, 1);
    let consult_alone = right
        .iter()
        .filter(|&&sample| sample == CONSULT_LEVEL)
        .count();
    assert!(
        consult_alone >= 160 * 20,
        "the consult is recorded alone, not over the ringback ({consult_alone} samples)"
    );
    let tone_after = right[right.len() - 160 * 8..]
        .iter()
        .filter(|&&sample| sample.unsigned_abs() > 300)
        .count();
    assert!(
        tone_after > 0,
        "the ringback is back in the file once the consult is off"
    );
    let tone_before = right[..160 * 8]
        .iter()
        .filter(|&&sample| sample.unsigned_abs() > 300)
        .count();
    assert!(
        tone_before > 0,
        "the ringback is in the file before the consult"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_add_that_cannot_be_honoured_is_refused_with_the_recording_untouched() {
    let (engine, mut events, _caller, consult) = two_calls().await;
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("call.wav");
    let id = recording_id(
        engine
            .handle(
                CLIENT,
                start(&path, RecordingDirection::Ingress, RecordingChannels::Mono),
            )
            .await,
    );
    let mut nothing = add(
        &id,
        &consult,
        RecordingInput::None,
        RecordingOwnerEgress::Record,
    );
    if let Command::AddRecordingSource { egress, .. } = &mut nothing {
        *egress = RecordingInput::None;
    }
    assert!(refusal(engine.handle(CLIENT, nothing).await).contains("none"));
    assert!(refusal(
        engine
            .handle(
                CLIENT,
                add(
                    "rec-999",
                    &consult,
                    RecordingInput::Left,
                    RecordingOwnerEgress::Record
                )
            )
            .await
    )
    .contains("no decoded recording"));
    let mut own = add(
        &id,
        &consult,
        RecordingInput::Left,
        RecordingOwnerEgress::Record,
    );
    if let Command::AddRecordingSource { source, .. } = &mut own {
        source.call_id = "caller".into();
    }
    assert!(refusal(engine.handle(CLIENT, own).await).contains("own call"));
    let mut unknown = add(
        &id,
        &consult,
        RecordingInput::Left,
        RecordingOwnerEgress::Record,
    );
    if let Command::AddRecordingSource { source, .. } = &mut unknown {
        source.call_id = "nobody".into();
    }
    assert!(refusal(engine.handle(CLIENT, unknown).await).contains("unknown call"));
    // Nothing to mute: the recording carries only what the caller sent.
    assert!(refusal(
        engine
            .handle(
                CLIENT,
                add(
                    &id,
                    &consult,
                    RecordingInput::Left,
                    RecordingOwnerEgress::Mute
                )
            )
            .await
    )
    .contains("mute"));
    // Another controller can neither add to the recording nor add its own call to it.
    let other = ClientId(2);
    let _other_events = engine.register_client(other);
    assert!(refusal(
        engine
            .handle(
                other,
                add(
                    &id,
                    &consult,
                    RecordingInput::Left,
                    RecordingOwnerEgress::Record
                )
            )
            .await
    )
    .contains("unknown call"));

    assert_ok(
        &engine
            .handle(
                CLIENT,
                add(
                    &id,
                    &consult,
                    RecordingInput::Left,
                    RecordingOwnerEgress::Record,
                ),
            )
            .await,
    );
    assert!(refusal(
        engine
            .handle(
                CLIENT,
                add(
                    &id,
                    &consult,
                    RecordingInput::Left,
                    RecordingOwnerEgress::Record
                )
            )
            .await
    )
    .contains("already"));
    let mut stranger = remove(&id, &consult);
    if let Command::RemoveRecordingSource { source, .. } = &mut stranger {
        source.call_id = "nobody".into();
    }
    assert!(refusal(engine.handle(CLIENT, stranger).await).contains("not a source"));
    assert_ok(&engine.handle(CLIENT, stop(&id)).await);
    let (_, _, reason) = finished(&mut events).await;
    assert_eq!(reason, RecordingEndReason::Stopped);
    // The recording took its source down with it, silently: no removal event for it.
    assert!(next_event(&mut events, |event| matches!(
        event,
        Event::RecordingSourceRemoved { .. }
    )
    .then_some(()))
    .await
    .is_none());
    assert_eq!(engine.recording_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_taken_over_by_a_bot_comes_off_as_released() {
    let (engine, mut events, _caller, consult) = two_calls().await;
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("call.wav");
    let id = recording_id(
        engine
            .handle(
                CLIENT,
                start(&path, RecordingDirection::Ingress, RecordingChannels::Mono),
            )
            .await,
    );
    assert_ok(
        &engine
            .handle(
                CLIENT,
                add(
                    &id,
                    &consult,
                    RecordingInput::Left,
                    RecordingOwnerEgress::Record,
                ),
            )
            .await,
    );
    let (ws_uri, frames, _downlink) = takeover_ws_server().await;
    let attached = engine
        .handle(
            CLIENT,
            Command::AttachWsBridge {
                call_id: "consult".into(),
                from_tag: "tag-consult".into(),
                ws_uri,
                profile: None,
                metadata: None,
            },
        )
        .await;
    assert_ok(&attached);
    let _ = expect_bridge_start(&frames).await;
    let (source, _, reason) = source_removed(&mut events).await;
    assert_eq!(source, "consult");
    assert_eq!(reason, RecordingSourceRemovedReason::SourceReleased);
    assert_ok(&engine.handle(CLIENT, stop(&id)).await);
    let (_, _, reason) = finished(&mut events).await;
    assert_eq!(reason, RecordingEndReason::Stopped);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bot_bridged_consult_is_added_through_its_bridge() {
    // The case it exists for: the consult is a call a voice bot is already talking on.
    let (engine, mut events, caller, consult) = two_calls().await;
    let (ws_uri, frames, _downlink) = takeover_ws_server().await;
    let attached = engine
        .handle(
            CLIENT,
            Command::AttachWsBridge {
                call_id: "consult".into(),
                from_tag: "tag-consult".into(),
                ws_uri,
                profile: None,
                metadata: None,
            },
        )
        .await;
    assert_ok(&attached);
    let _ = expect_bridge_start(&frames).await;
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("call.wav");
    let id = recording_id(
        engine
            .handle(
                CLIENT,
                start(&path, RecordingDirection::Ingress, RecordingChannels::Mono),
            )
            .await,
    );
    assert_ok(
        &engine
            .handle(
                CLIENT,
                add(
                    &id,
                    &consult,
                    RecordingInput::Left,
                    RecordingOwnerEgress::Record,
                ),
            )
            .await,
    );
    speak(
        &[(&caller, LOUD_NEGATIVE), (&consult, QUIET_POSITIVE)],
        0,
        25,
    )
    .await;
    assert_ok(&engine.handle(CLIENT, stop(&id)).await);
    let (path, _, _) = finished(&mut events).await;
    let (samples, _) = read_wav(&path);
    // Summed: the caller's -32124 plus the consult's +1884.
    let summed = samples
        .iter()
        .filter(|&&sample| sample == CALLER_LEVEL + CONSULT_LEVEL)
        .count();
    assert!(
        summed >= 160 * 10,
        "the consult's bridge fed the recording ({summed} samples)"
    );
}

#[tokio::test]
async fn node_info_advertises_live_recording_sources() {
    let cluster = std::sync::Arc::new(crate::cluster::ClusterState::new(
        "rtp-test-live-sources".to_string(),
        100,
        vec!["203.0.113.12".to_string()],
    ));
    let engine = Engine::new(UdpLoopbackDatapath::new()).with_cluster(cluster);
    let CmdResult::NodeInfo { node } = engine.handle(CLIENT, Command::NodeInfo).await else {
        panic!("expected node_info result");
    };
    assert!(node
        .features
        .iter()
        .any(|name| name == "record_live_sources"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_that_renegotiates_stays_on_the_recording() {
    // The source is a two-party relay whose answer is repeated (RFC 3264 §8): that replaces its
    // media actor, and the sinks the recording had on it, without the source leaving.
    let (engine, mut events, _caller, _consult) = two_calls().await;
    let (phone_a, addr_a) = phone().await;
    let (_phone_b, addr_b) = phone().await;
    let offer = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: "relay".into(),
                from_tag: "tag-consult".into(),
                sdp: sdp_for(addr_a, true),
                profile: Default::default(),
                association: None,
            },
        )
        .await;
    assert_ok(&offer);
    let answer_command = || Command::Answer {
        call_id: "relay".into(),
        from_tag: "tag-consult".into(),
        to_tag: "tag-b".into(),
        sdp: sdp_single_codec(addr_b, 0, "PCMU"),
        profile: Default::default(),
        association: None,
    };
    let answer = engine.handle(CLIENT, answer_command()).await;
    let near = sdp::parse(&ok_sdp_text(&answer))
        .expect("answer")
        .remote_rtp;
    let relay = Party {
        call_id: "relay".into(),
        phone: phone_a,
        engine_near: near,
        ssrc: 0x0E0E_0000,
    };

    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("call.wav");
    let id = recording_id(
        engine
            .handle(
                CLIENT,
                start(&path, RecordingDirection::Ingress, RecordingChannels::Mono),
            )
            .await,
    );
    assert_ok(
        &engine
            .handle(
                CLIENT,
                add(
                    &id,
                    &relay,
                    RecordingInput::Left,
                    RecordingOwnerEgress::Record,
                ),
            )
            .await,
    );
    speak(&[(&relay, QUIET_POSITIVE)], 0, 20).await;
    assert_ok(&engine.handle(CLIENT, answer_command()).await);
    speak(&[(&relay, QUIET_POSITIVE)], 20, 40).await;
    assert_ok(&engine.handle(CLIENT, stop(&id)).await);
    let (path, _, _) = finished(&mut events).await;
    let (samples, _) = read_wav(&path);
    let relayed = samples
        .iter()
        .filter(|&&sample| sample == CONSULT_LEVEL)
        .count();
    assert!(
        relayed >= 160 * 50,
        "the source is heard after its renegotiation too ({relayed} samples)"
    );
}

fn added_on(engine: &Engine<UdpLoopbackDatapath>, recording_id: &str) -> usize {
    engine
        .recordings
        .get(recording_id)
        .map_or(0, |recording| recording.added.len())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recording_that_ends_on_its_own_lets_its_sources_go_without_reporting_them() {
    // `max_duration_ms` ends the file while the caller is still up and the consult still added.
    // `recording_finished` says everything: the source is released, never reported after it, and
    // the finished recording takes no new source.
    let (engine, mut events, caller, consult) = two_calls().await;
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("call.wav");
    let mut command = start(&path, RecordingDirection::Ingress, RecordingChannels::Mono);
    if let Command::StartRecording {
        max_duration_ms, ..
    } = &mut command
    {
        *max_duration_ms = Some(200);
    }
    let id = recording_id(engine.handle(CLIENT, command).await);
    assert_ok(
        &engine
            .handle(
                CLIENT,
                add(
                    &id,
                    &consult,
                    RecordingInput::Left,
                    RecordingOwnerEgress::Record,
                ),
            )
            .await,
    );
    speak(
        &[(&caller, LOUD_NEGATIVE), (&consult, QUIET_POSITIVE)],
        0,
        25,
    )
    .await;
    let (_, _, reason) = finished(&mut events).await;
    assert_eq!(reason, RecordingEndReason::MaxDuration);

    let again = refusal(
        engine
            .handle(
                CLIENT,
                add(
                    &id,
                    &consult,
                    RecordingInput::Right,
                    RecordingOwnerEgress::Record,
                ),
            )
            .await,
    );
    assert!(again.contains("has ended"), "{again}");
    let removed = refusal(engine.handle(CLIENT, remove(&id, &consult)).await);
    assert!(removed.contains("has ended"), "{removed}");
    assert_eq!(added_on(&engine, &id), 0, "the refused remove let it go");

    // The source hanging up afterwards reports nothing.
    assert_ok(
        &engine
            .handle(
                CLIENT,
                Command::Delete {
                    call_id: "consult".into(),
                    from_tag: "tag-consult".into(),
                    to_tag: None,
                },
            )
            .await,
    );
    let late = next_event(&mut events, |event| match event {
        Event::RecordingSourceRemoved { .. } => Some(event),
        _ => None,
    })
    .await;
    assert!(
        late.is_none(),
        "reported after recording_finished: {late:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_idle_sweep_releases_the_sources_of_a_recording_that_ended_on_its_own() {
    let (engine, mut events, caller, consult) = two_calls().await;
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("call.wav");
    let mut command = start(&path, RecordingDirection::Ingress, RecordingChannels::Mono);
    if let Command::StartRecording {
        max_duration_ms, ..
    } = &mut command
    {
        *max_duration_ms = Some(200);
    }
    let id = recording_id(engine.handle(CLIENT, command).await);
    assert_ok(
        &engine
            .handle(
                CLIENT,
                add(
                    &id,
                    &consult,
                    RecordingInput::Left,
                    RecordingOwnerEgress::Record,
                ),
            )
            .await,
    );
    speak(
        &[(&caller, LOUD_NEGATIVE), (&consult, QUIET_POSITIVE)],
        0,
        25,
    )
    .await;
    finished(&mut events).await;
    assert_eq!(added_on(&engine, &id), 1, "nothing has let it go yet");
    let reaped = engine.reap_idle(u64::MAX, 0, u64::MAX).await;
    assert!(
        reaped.is_empty(),
        "the sweep reaps no live call: {reaped:?}"
    );
    assert_eq!(added_on(&engine, &id), 0, "the sweep let the source go");
    let hold = engine
        .calls
        .get("consult")
        .map(|call| {
            call.promotion_reasons
                .contains(&PromotionReason::AudioRecording)
        })
        .expect("the consult is up");
    assert!(!hold, "the consult's recording hold is released");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_adds_of_one_source_at_once_put_it_on_once() {
    let (engine, _events, _caller, consult) = two_calls().await;
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("call.wav");
    let id = recording_id(
        engine
            .handle(
                CLIENT,
                start(&path, RecordingDirection::Ingress, RecordingChannels::Mono),
            )
            .await,
    );
    let first = engine.handle(
        CLIENT,
        add(
            &id,
            &consult,
            RecordingInput::Left,
            RecordingOwnerEgress::Record,
        ),
    );
    let second = engine.handle(
        CLIENT,
        add(
            &id,
            &consult,
            RecordingInput::Left,
            RecordingOwnerEgress::Record,
        ),
    );
    let (first, second) = tokio::join!(first, second);
    let accepted = [&first, &second]
        .iter()
        .filter(|result| matches!(result, CmdResult::Ok { .. }))
        .count();
    assert_eq!(accepted, 1, "{first:?} / {second:?}");
    assert_eq!(added_on(&engine, &id), 1);
    let overlays = engine
        .recordings
        .get(&id)
        .and_then(|recording| recording.taps.as_ref()?.mixer.upgrade())
        .map(|mixer| mixer.lock().expect("lock").overlays())
        .expect("the recording runs");
    assert_eq!(overlays, 1, "the source is summed once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_hanging_up_during_its_add_leaves_nothing_behind() {
    let (engine, mut events, _caller, consult) = two_calls().await;
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("call.wav");
    let id = recording_id(
        engine
            .handle(
                CLIENT,
                start(&path, RecordingDirection::Both, RecordingChannels::Stereo),
            )
            .await,
    );
    let added = engine.handle(
        CLIENT,
        add(
            &id,
            &consult,
            RecordingInput::Left,
            RecordingOwnerEgress::Mute,
        ),
    );
    let deleted = engine.handle(
        CLIENT,
        Command::Delete {
            call_id: "consult".into(),
            from_tag: "tag-consult".into(),
            to_tag: None,
        },
    );
    let (added, deleted) = tokio::join!(added, deleted);
    assert_ok(&deleted);
    // Whichever way the race went, the source is off the recording and nothing still mutes it.
    assert_eq!(added_on(&engine, &id), 0, "add answered {added:?}");
    // A sink is taken off the mixer by its `Drop`, and an add hands it to the source call's media
    // actor without waiting for the actor. `delete` retires that actor asynchronously
    // (`MediaRegistry::deregister`): the reply does not wait for the actor to exit, so an add that
    // won the race leaves its sink with the dying actor for a few milliseconds. Nothing the engine
    // promises depends on it (the actor has been told to stop and mixes nothing more, the reserved
    // source, the mute and the event are all settled synchronously), so wait for the documented
    // eventual state against a deadline rather than reading it on the instant of the reply.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let overlays_left = loop {
        let left = engine
            .recordings
            .get(&id)
            .and_then(|recording| recording.taps.as_ref()?.mixer.upgrade())
            .map(|mixer| mixer.lock().expect("lock").overlays())
            .expect("the recording runs");
        if left == 0 || tokio::time::Instant::now() >= deadline {
            break left;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    };
    assert_eq!(overlays_left, 0, "no overlay left behind");
    // An accepted add is reported off once; a refused one never.
    let reported = next_event(&mut events, |event| match event {
        Event::RecordingSourceRemoved { reason, .. } => Some(reason),
        _ => None,
    })
    .await;
    match added {
        CmdResult::Ok { .. } => {
            assert_eq!(reported, Some(RecordingSourceRemovedReason::SourceEnded));
        }
        _ => assert_eq!(reported, None, "a refused add is never reported off"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_renegotiated_where_it_cannot_be_tapped_comes_off_as_released() {
    let (engine, mut events, _caller, consult) = two_calls().await;
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("call.wav");
    let id = recording_id(
        engine
            .handle(
                CLIENT,
                start(&path, RecordingDirection::Ingress, RecordingChannels::Mono),
            )
            .await,
    );
    assert_ok(
        &engine
            .handle(
                CLIENT,
                add(
                    &id,
                    &consult,
                    RecordingInput::Left,
                    RecordingOwnerEgress::Record,
                ),
            )
            .await,
    );
    // Its media moved into a room, as a re-offer's answer would have put it.
    if let Some(mut call) = engine.calls.get_mut("consult") {
        call.pipeline = PipelineKind::Seated;
    }
    engine.retap_added_sources("consult").await;
    let (source, _, reason) = source_removed(&mut events).await;
    assert_eq!(source, "consult");
    assert_eq!(reason, RecordingSourceRemovedReason::SourceReleased);
    assert_eq!(added_on(&engine, &id), 0);
}
