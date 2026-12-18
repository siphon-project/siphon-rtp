#![cfg(test)]

//! A recording or a tee started on a crypto bridge rides the bridge's plaintext taps. A WS split
//! holds the call in the decoding actor, and the hold moves those taps off the bridge into the
//! actor. Everything that ends the recording or the tee while the call is split must then reach the
//! taps where they are now, and nothing that tears a call down may wait on a tap it cannot reach:
//! `delete` answers, the recording is finalised and reported, and every socket is released.

use super::dtls_both_hold::{dtls_both_rig, Twin};
use super::secure_hold::*;
use super::ws_split::{attach_command, bot, detach_command, talk, TO_A_TONE};
use super::*;
use siphon_rtp_proto::{RecordingChannels, RecordingDirection, RecordingEndReason, WsTeeDirection};

/// Long enough for every bounded wait in a teardown, short enough to fail rather than hang.
const VERB_DEADLINE: Duration = Duration::from_secs(8);

fn start_recording(rig: &Rig, directory: &std::path::Path) -> Command {
    Command::StartRecording {
        call_id: rig.call_id.into(),
        from_tag: "a".into(),
        recording_dir: Some(directory.to_string_lossy().into_owned()),
        format: Some(siphon_rtp_proto::RecordingFormat::OggOpus),
        direction: Some(RecordingDirection::Both),
        channels: Some(RecordingChannels::Stereo),
        max_duration_ms: None,
        silence_ms: None,
        path: None,
        bitrate_bps: None,
        additional_sources: Vec::new(),
    }
}

fn delete_command(rig: &Rig) -> Command {
    Command::Delete {
        call_id: rig.call_id.into(),
        from_tag: "a".into(),
        to_tag: None,
    }
}

/// Run `command` under [`VERB_DEADLINE`]; a verb that does not answer fails the test.
async fn answered(rig: &Rig, command: Command, what: &str) -> CmdResult {
    timeout(VERB_DEADLINE, rig.engine.handle(CLIENT, command))
        .await
        .unwrap_or_else(|_| panic!("{what} never answered"))
}

/// [`answered`], and promptly: under the bound a teardown gives a tap's decoder, so the answer
/// came from the tap reaching the actor that held it, not from the bound running out.
async fn answered_promptly(rig: &Rig, command: Command, what: &str) -> CmdResult {
    let started = std::time::Instant::now();
    let result = answered(rig, command, what).await;
    let took = started.elapsed();
    assert!(
        took < crate::engine::tee::bridge_tap::TAP_DECODER_CLOSE_TIMEOUT,
        "{what} took {took:?}: it waited out a bound instead of removing the tap"
    );
    result
}

/// The `recording_finished` for `recording_id`: its path, duration and reason.
async fn recording_finished(
    events: &mut ConnectionEvents,
    recording_id: &str,
) -> (Option<String>, u64, RecordingEndReason) {
    let deadline = tokio::time::Instant::now() + VERB_DEADLINE;
    loop {
        let event = tokio::time::timeout_at(deadline, events.recv_async())
            .await
            .unwrap_or_else(|_| panic!("no recording_finished for {recording_id}"))
            .expect("events open");
        if let Event::RecordingFinished {
            recording_id: finished,
            path,
            duration_ms,
            reason,
            ..
        } = event
        {
            if finished == recording_id {
                return (path, duration_ms, reason);
            }
        }
    }
}

/// A closed two-channel Ogg Opus stream holding at least `at_least_ms` (RFC 7845 §4, §5.1).
fn assert_finalised_stereo_ogg(path: &str, duration_ms: u64, at_least_ms: u64) {
    let bytes = std::fs::read(path).expect("the file exists when the event arrives");
    assert!(bytes.starts_with(b"OggS"), "an Ogg stream");
    let head = bytes
        .windows(8)
        .position(|window| window == b"OpusHead")
        .expect("an identification header");
    assert_eq!(bytes[head + 9], 2, "both parties, one channel each");
    let last = bytes
        .windows(4)
        .rposition(|window| window == b"OggS")
        .expect("a last page");
    assert_eq!(bytes[last + 5] & 0x04, 0x04, "the end-of-stream flag");
    let granule = u64::from_le_bytes(bytes[last + 6..last + 14].try_into().expect("8 bytes"));
    assert!(
        duration_ms >= at_least_ms,
        "the recording covers the call up to the end: {duration_ms} ms"
    );
    assert!(
        granule.abs_diff(duration_ms * 48) <= 48 * 120,
        "granule {granule} against {duration_ms} ms"
    );
}

/// The local RTP addresses of both legs, to show they are free again after the call.
fn leg_addresses(rig: &Rig) -> Vec<SocketAddr> {
    let call = rig.engine.calls.get(rig.call_id).expect("call");
    let mut addresses = vec![call.near.rtp.local_addr];
    addresses.extend(call.far.as_ref().map(|far| far.rtp.local_addr));
    addresses
}

/// Every socket the call held is closed: a fresh bind of each address succeeds.
async fn assert_sockets_released(addresses: &[SocketAddr]) {
    for address in addresses {
        UdpSocket::bind(address)
            .await
            .unwrap_or_else(|error| panic!("{address} is still held by the engine: {error}"));
    }
}

/// Start a recording on the bridge, then split the call, then talk: the recording's taps now live in
/// the actor. Returns the recording id and the bot (which must outlive the split).
async fn recorded_and_split(
    rig: &mut Rig,
    directory: &std::path::Path,
) -> (String, super::ws_split::Bot) {
    rig.warm_up().await;
    let started = answered(rig, start_recording(rig, directory), "start_recording").await;
    let CmdResult::Ok {
        recording_id: Some(recording_id),
        ..
    } = started
    else {
        panic!("the recording starts, got {started:?}");
    };
    let mut log = (Heard::default(), Heard::default());
    let mut frame = 0usize;
    talk(rig, &mut frame, 10, &mut log).await;
    let bot = bot().await;
    let attached = answered(rig, attach_command(rig, &bot, None), "attach_ws_split").await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    talk(rig, &mut frame, 15, &mut log).await;
    (recording_id, bot)
}

/// Delete a split call whose recording was started on the bridge: the delete answers, the
/// recording ends `call_ended` in a closed file holding both parties, and nothing of the call is
/// left: no actor, no association, no session, no socket. A packet the far party sends afterwards
/// reaches nothing, so the file does not grow.
async fn assert_delete_while_split_with_a_bridge_recording(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    let directory = tempfile::tempdir().expect("tempdir");
    let (recording_id, _bot) = recorded_and_split(&mut rig, directory.path()).await;
    let addresses = leg_addresses(&rig);

    let deleted = answered_promptly(&rig, delete_command(&rig), "delete").await;
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
    let (path, duration_ms, reason) = recording_finished(&mut events, &recording_id).await;
    assert_eq!(reason, RecordingEndReason::CallEnded);
    let path = path.expect("the event names the file");
    assert_finalised_stereo_ogg(&path, duration_ms, 300);

    assert!(rig.engine.calls.get(rig.call_id).is_none());
    assert!(
        !rig.engine.media.is_media_call(rig.call_id),
        "the actor is gone"
    );
    assert_eq!(rig.engine.ws_split_count(), 0);
    assert_eq!(
        rig.engine.dtls_bridge().session_count(),
        0,
        "no association left"
    );
    assert_eq!(rig.engine.session_count(), 0, "the session is released");
    assert_sockets_released(&addresses).await;

    // The far party keeps sending: nothing decodes it into the finished file.
    let size = std::fs::metadata(&path).expect("file").len();
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut 0, 5, &mut log).await;
    assert_eq!(std::fs::metadata(&path).expect("file").len(), size);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_split_dtls_offerer_call_ends_its_bridge_recording_and_frees_the_call() {
    assert_delete_while_split_with_a_bridge_recording(dtls_offerer_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_split_dtls_call_ends_its_bridge_recording_and_frees_the_call() {
    assert_delete_while_split_with_a_bridge_recording(dtls_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_split_sdes_call_ends_its_bridge_recording_and_frees_the_call() {
    assert_delete_while_split_with_a_bridge_recording(srtp_rig().await).await;
}

/// Stop a bridge-started recording while the call is split: the stop answers, the file is closed
/// and reported `stopped`, and the split keeps carrying the bot to the party. A detach afterwards
/// hands the bridge no tap of the stopped recording back.
async fn assert_stop_while_split(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    let directory = tempfile::tempdir().expect("tempdir");
    let (recording_id, _bot) = recorded_and_split(&mut rig, directory.path()).await;

    let stopped = answered_promptly(
        &rig,
        Command::StopRecording {
            call_id: rig.call_id.into(),
            from_tag: "a".into(),
            recording_id: Some(recording_id.clone()),
        },
        "stop_recording",
    )
    .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let (path, duration_ms, reason) = recording_finished(&mut events, &recording_id).await;
    assert_eq!(reason, RecordingEndReason::Stopped);
    let path = path.expect("the event names the file");
    assert_finalised_stereo_ogg(&path, duration_ms, 300);

    // The split carries on: A still hears the bot's channel toward A.
    let mut log = (Heard::default(), Heard::default());
    let (at_a, _) = talk(&mut rig, &mut 100, 15, &mut log).await;
    super::ws_split::assert_hears(
        &super::ws_split::decode(&at_a),
        8_000.0,
        TO_A_TONE,
        "A hears the bot after the recording stopped",
    );

    // Detach gives the bridge its taps back: none of the stopped recording's is among them, so the
    // file does not grow when the bridge relays again.
    let detached = answered(&rig, detach_command(&rig), "detach_ws_split").await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    let size = std::fs::metadata(&path).expect("file").len();
    talk(&mut rig, &mut 200, 10, &mut log).await;
    assert_eq!(std::fs::metadata(&path).expect("file").len(), size);
    let deleted = answered(&rig, delete_command(&rig), "delete").await;
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stopping_a_bridge_recording_on_a_split_dtls_call_finalises_it_and_keeps_the_split() {
    assert_stop_while_split(dtls_offerer_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stopping_a_bridge_recording_on_a_split_sdes_call_finalises_it_and_keeps_the_split() {
    assert_stop_while_split(srtp_rig().await).await;
}

/// A WS tee attached on the bridge, then a split, then a delete: the delete answers, the tee ends
/// once, and the call is gone.
async fn assert_tee_then_split_then_delete(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let tee_server = bot().await;
    let teed = answered(
        &rig,
        Command::AttachWsTee {
            stream_id: None,
            call_id: rig.call_id.into(),
            from_tag: "a".into(),
            ws_uri: tee_server.uri.clone(),
            direction: WsTeeDirection::Both,
            channels: None,
            sample_rate: None,
            additional_sources: Vec::new(),
        },
        "attach_ws_tee",
    )
    .await;
    assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
    let mut log = (Heard::default(), Heard::default());
    let mut frame = 0usize;
    talk(&mut rig, &mut frame, 10, &mut log).await;
    let split_bot = bot().await;
    let attached = answered(&rig, attach_command(&rig, &split_bot, None), "attach").await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    talk(&mut rig, &mut frame, 10, &mut log).await;
    let addresses = leg_addresses(&rig);

    let deleted = answered_promptly(&rig, delete_command(&rig), "delete").await;
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
    let ended = events
        .try_iter()
        .filter(|event| matches!(event, Event::WsTeeEnded { .. }))
        .count();
    assert_eq!(ended, 1, "the tee ends once");
    assert!(!rig.engine.media.is_media_call(rig.call_id));
    assert_eq!(rig.engine.session_count(), 0);
    assert_sockets_released(&addresses).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_split_dtls_call_with_a_bridge_tee_answers() {
    assert_tee_then_split_then_delete(dtls_offerer_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_split_sdes_call_with_a_bridge_tee_answers() {
    assert_tee_then_split_then_delete(srtp_rig().await).await;
}

/// Detach the split first, so the taps are back on the bridge, then delete: the recording still
/// ends `call_ended` and the call is freed.
async fn assert_detach_then_delete(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    let directory = tempfile::tempdir().expect("tempdir");
    let (recording_id, _bot) = recorded_and_split(&mut rig, directory.path()).await;
    let detached = answered(&rig, detach_command(&rig), "detach_ws_split").await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut 100, 5, &mut log).await;
    let addresses = leg_addresses(&rig);

    let deleted = answered(&rig, delete_command(&rig), "delete").await;
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
    let (path, duration_ms, reason) = recording_finished(&mut events, &recording_id).await;
    assert_eq!(reason, RecordingEndReason::CallEnded);
    assert_finalised_stereo_ogg(&path.expect("a file"), duration_ms, 300);
    assert!(!rig.engine.media.is_media_call(rig.call_id));
    assert_eq!(rig.engine.session_count(), 0);
    assert_sockets_released(&addresses).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn detaching_then_deleting_a_dtls_call_ends_its_bridge_recording() {
    assert_detach_then_delete(dtls_offerer_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn detaching_then_deleting_an_sdes_call_ends_its_bridge_recording() {
    assert_detach_then_delete(srtp_rig().await).await;
}

/// The bound behind the fix: the actor holding the taps stops reading its mailbox, so the removal
/// cannot reach it. The delete still answers, the recording still ends `call_ended` in a closed
/// file, and every socket is still released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_whose_actor_never_confirms_the_tap_removal_still_frees_the_call() {
    let mut rig = dtls_offerer_rig().await;
    let mut events = rig.engine.register_client(CLIENT);
    let directory = tempfile::tempdir().expect("tempdir");
    let (recording_id, _bot) = recorded_and_split(&mut rig, directory.path()).await;
    let addresses = leg_addresses(&rig);
    let _wedged = rig.engine.media.wedge_mailbox(rig.call_id).expect("actor");

    let deleted = timeout(
        Duration::from_secs(30),
        rig.engine.handle(CLIENT, delete_command(&rig)),
    )
    .await
    .expect("delete answers past every bound");
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
    let (path, duration_ms, reason) = recording_finished(&mut events, &recording_id).await;
    assert_eq!(reason, RecordingEndReason::CallEnded);
    assert_finalised_stereo_ogg(&path.expect("a file"), duration_ms, 300);
    assert!(!rig.engine.media.is_media_call(rig.call_id));
    assert_eq!(rig.engine.session_count(), 0);
    assert_sockets_released(&addresses).await;
}

/// A stop that runs while a release is handing the held call back to the bridge: the release has
/// registered the bridge's flows empty and is waiting for the actor's surrender, which already took
/// the actor out of the registry, so the stop finds the tap on neither. The surrender then hands the
/// actor's taps back. The interleaving is pinned by holding the surrender message itself, not by
/// timing: the release is parked on it, the stop runs to completion, then the message is delivered.
async fn assert_a_stop_during_a_release_is_not_undone(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    let directory = tempfile::tempdir().expect("tempdir");
    rig.warm_up().await;
    let started = answered(&rig, start_recording(&rig, directory.path()), "start").await;
    let CmdResult::Ok {
        recording_id: Some(recording_id),
        ..
    } = started
    else {
        panic!("the recording starts, got {started:?}");
    };
    rig.hold().await.expect("held");
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut 0, 5, &mut log).await;
    let endpoints = {
        let call = rig.engine.calls.get(rig.call_id).expect("call");
        [call.near.rtp.id, call.far.as_ref().expect("far").rtp.id]
    };
    let (actor_mailbox, held) = rig
        .engine
        .media
        .wedge_mailbox_unbounded(rig.call_id)
        .expect("the held call's actor");

    let release = rig.release();
    let stop_while_released = async {
        // The release is parked on the actor's surrender once its message is here.
        let surrender = held.recv_async().await.expect("the surrender message");
        assert!(matches!(
            surrender,
            crate::media_pipeline::MediaInput::Control(
                crate::media_pipeline::MediaControl::Surrender { .. }
            )
        ));
        // Prompt: well inside the surrender's own grace, and without waiting out a decoder bound.
        let stopped = answered_promptly(
            &rig,
            Command::StopRecording {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                recording_id: Some(recording_id.clone()),
            },
            "stop_recording",
        )
        .await;
        assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
        actor_mailbox
            .send_async(surrender)
            .await
            .expect("the actor takes its surrender");
    };
    timeout(VERB_DEADLINE, async {
        tokio::join!(release, stop_while_released)
    })
    .await
    .expect("the release and the stop both complete");

    assert!(!rig.engine.media.is_media_call(rig.call_id), "released");
    for endpoint in endpoints {
        assert!(
            !rig.engine
                .bridge
                .plain_tap_tags(endpoint)
                .contains(&recording_id),
            "the stopped recording's tap came back on {endpoint:?}"
        );
        assert!(
            !rig.engine
                .dtls_bridge()
                .plain_tap_tags(endpoint)
                .contains(&recording_id),
            "the stopped recording's tap came back on the DTLS bridge on {endpoint:?}"
        );
    }
    let (_, _, reason) = recording_finished(&mut events, &recording_id).await;
    assert_eq!(reason, RecordingEndReason::Stopped);
    talk(&mut rig, &mut 100, 5, &mut log).await;
    let again = events
        .try_iter()
        .filter(|event| matches!(event, Event::RecordingFinished { .. }))
        .count();
    assert_eq!(again, 0, "recording_finished arrives once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_while_an_sdes_hold_is_released_is_not_undone_by_the_release() {
    assert_a_stop_during_a_release_is_not_undone(srtp_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_while_a_dtls_hold_is_released_is_not_undone_by_the_release() {
    assert_a_stop_during_a_release_is_not_undone(dtls_offerer_rig().await).await;
}

// ---- a bridge between two DTLS associations -------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_split_dtls_both_call_ends_its_bridge_recording_and_frees_the_call() {
    assert_delete_while_split_with_a_bridge_recording(
        dtls_both_rig("dtls-both-split-record-delete", Twin::Bridge).await,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stopping_a_bridge_recording_on_a_split_dtls_both_call_finalises_it_and_keeps_the_split() {
    assert_stop_while_split(dtls_both_rig("dtls-both-split-record-stop", Twin::Bridge).await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_split_dtls_both_call_with_a_bridge_tee_answers() {
    assert_tee_then_split_then_delete(dtls_both_rig("dtls-both-split-tee", Twin::Bridge).await)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn detaching_then_deleting_a_dtls_both_call_ends_its_bridge_recording() {
    assert_detach_then_delete(dtls_both_rig("dtls-both-split-detach", Twin::Bridge).await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_while_a_dtls_both_hold_is_released_is_not_undone_by_the_release() {
    assert_a_stop_during_a_release_is_not_undone(
        dtls_both_rig("dtls-both-release-stop", Twin::Bridge).await,
    )
    .await;
}
