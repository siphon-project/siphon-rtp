#![cfg(test)]

//! A WebSocket takeover of a call something else holds in the media actor: the taps (WebSocket tees,
//! decoded recordings, SIPREC, pcap capture, a DTMF block, an interception) stay on the actor and
//! keep running through the attach and the detach. What each of them carries while the party is
//! taken is decided, and asserted here:
//!
//! * a tee carries each party's own ingress (the taken party's voice, the parked party's voice), so
//!   nothing about it changes: it is a fork of the decode, which the isolation leaves running;
//! * a recording's "what the taken party hears" channel carries the bot (what is played), the taken
//!   party's own voice stays its ingress;
//! * the wire (pcap, X3) is the wire: the bot toward the taken party, silence toward the parked one.

use super::secure_hold::*;
use super::ws_split::{
    assert_hears, decode, power, send_tone, talk, wait_for, A_TONE, B_TONE, TO_A_TONE,
};
use super::ws_takeover_actor::{
    assert_stream_continuity, attach_command, bridge_events, detach_command, mono_bot, MonoBot,
};
use super::*;
use futures_util::StreamExt;
use siphon_rtp_proto::{
    RecordingChannels, RecordingDirection, RecordingEndReason, RecordingFormat, WsTeeDirection,
};
use std::sync::Mutex as StdMutex;
use tokio_tungstenite::tungstenite::Message;

/// Samples per 20 ms of a tee frame at the 8 kHz the rigs run at, both channels interleaved.
const TEE_FRAME_SAMPLES: usize = 320;

// ---- a tee's server -------------------------------------------------------------------------------

/// A WebSocket server for one tee: every message it receives, with the instant it arrived.
pub(super) struct TeeServer {
    pub(super) uri: String,
    seen: Arc<StdMutex<Vec<(std::time::Instant, Message)>>>,
}

pub(super) async fn tee_server() -> TeeServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tee server");
    let uri = format!("ws://{}/tee", listener.local_addr().expect("addr"));
    let seen = Arc::new(StdMutex::new(Vec::new()));
    let task_seen = seen.clone();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let socket = tokio_tungstenite::accept_async(stream)
            .await
            .expect("handshake");
        let (_sink, mut source) = socket.split();
        while let Some(Ok(message)) = source.next().await {
            task_seen
                .lock()
                .expect("seen")
                .push((std::time::Instant::now(), message));
        }
    });
    TeeServer { uri, seen }
}

impl TeeServer {
    /// How many control frames of `kind` (`start`, `stop`) the server has seen.
    pub(super) fn controls(&self, kind: &str) -> usize {
        self.seen
            .lock()
            .expect("seen")
            .iter()
            .filter(|(_, message)| match message {
                Message::Text(text) => serde_json::from_str::<serde_json::Value>(text.as_str())
                    .is_ok_and(|value| value["type"] == kind),
                _ => false,
            })
            .count()
    }

    /// Whether the engine closed the stream with a WebSocket Close frame (RFC 6455 section 5.5.1).
    pub(super) fn closed(&self) -> bool {
        self.seen
            .lock()
            .expect("seen")
            .iter()
            .any(|(_, message)| matches!(message, Message::Close(_)))
    }

    /// The audio frames received so far: the arrival instant and the interleaved samples.
    pub(super) fn audio(&self) -> Vec<(std::time::Instant, Vec<i16>)> {
        self.seen
            .lock()
            .expect("seen")
            .iter()
            .filter_map(|(at, message)| match message {
                Message::Binary(bytes) => Some((
                    *at,
                    bytes
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|pair| i16::from_le_bytes(*pair))
                        .collect(),
                )),
                _ => None,
            })
            .collect()
    }

    /// One channel of the stereo stream from frame `from` on.
    pub(super) fn channel(&self, channel: usize, from: usize) -> Vec<i16> {
        self.audio()
            .into_iter()
            .skip(from)
            .flat_map(|(_, samples)| {
                samples
                    .into_iter()
                    .skip(channel)
                    .step_by(2)
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    pub(super) fn frame_count(&self) -> usize {
        self.audio().len()
    }

    /// The longest time between two audio frames.
    pub(super) fn longest_gap(&self) -> Duration {
        let audio = self.audio();
        audio
            .windows(2)
            .map(|pair| pair[1].0.duration_since(pair[0].0))
            .max()
            .unwrap_or_default()
    }
}

pub(super) fn tee_command(rig: &Rig, server: &TeeServer, stream_id: Option<&str>) -> Command {
    Command::AttachWsTee {
        stream_id: stream_id.map(str::to_string),
        call_id: rig.call_id.into(),
        from_tag: "a".into(),
        ws_uri: server.uri.clone(),
        direction: WsTeeDirection::Both,
        channels: Some(2),
        sample_rate: Some(8_000),
        additional_sources: Vec::new(),
    }
}

pub(super) fn detach_tee_command(rig: &Rig, stream_id: Option<&str>) -> Command {
    Command::DetachWsTee {
        stream_id: stream_id.map(str::to_string),
        call_id: rig.call_id.into(),
        from_tag: "a".into(),
    }
}

// ---- a recording --------------------------------------------------------------------------------------

pub(super) fn record_command(rig: &Rig, directory: &std::path::Path) -> Command {
    Command::StartRecording {
        call_id: rig.call_id.into(),
        from_tag: "a".into(),
        recording_dir: Some(directory.to_string_lossy().into_owned()),
        format: Some(RecordingFormat::Wav),
        direction: Some(RecordingDirection::Both),
        channels: Some(RecordingChannels::Stereo),
        max_duration_ms: None,
        silence_ms: None,
        path: None,
        bitrate_bps: None,
        additional_sources: Vec::new(),
    }
}

pub(super) fn stop_recording_command(rig: &Rig, recording_id: &str) -> Command {
    Command::StopRecording {
        call_id: rig.call_id.into(),
        from_tag: "a".into(),
        recording_id: Some(recording_id.to_string()),
    }
}

pub(super) fn recording_id(result: CmdResult) -> String {
    match result {
        CmdResult::Ok {
            recording_id: Some(id),
            ..
        } => id,
        other => panic!("the recording starts, got {other:?}"),
    }
}

pub(super) fn scratch_directory(name: &str) -> std::path::PathBuf {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let unique = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let directory = std::env::temp_dir().join(format!("{name}-{}-{unique}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("scratch directory");
    directory
}

/// Every `recording_finished` seen so far: id, path and reason.
pub(super) fn recordings_finished(
    events: &mut ConnectionEvents,
    seen: &mut Vec<(String, Option<String>, RecordingEndReason)>,
) {
    for event in events.try_iter() {
        if let Event::RecordingFinished {
            recording_id,
            path,
            reason,
            ..
        } = event
        {
            seen.push((recording_id, path, reason));
        }
    }
}

/// The finished recording `recording_id` names, waited for.
pub(super) async fn finished_path(
    events: &mut ConnectionEvents,
    seen: &mut Vec<(String, Option<String>, RecordingEndReason)>,
    recording_id: &str,
) -> (String, RecordingEndReason) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        recordings_finished(events, seen);
        if let Some((_, path, reason)) = seen.iter().find(|(id, _, _)| id == recording_id) {
            return (path.clone().expect("a path"), *reason);
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no recording_finished for {recording_id}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The two channels of a finished 8 kHz stereo PCM WAV (RIFF, `fmt `, `data`).
pub(super) fn read_stereo_wav(path: &str) -> [Vec<i16>; 2] {
    let bytes = std::fs::read(path).expect("the recording exists");
    assert_eq!(&bytes[..4], b"RIFF", "a WAV file");
    let mut at = 12usize;
    let mut channels = 0u16;
    while at + 8 <= bytes.len() {
        let id = &bytes[at..at + 4];
        let size = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().expect("4 bytes")) as usize;
        let body = at + 8;
        if id == b"fmt " {
            channels = u16::from_le_bytes(bytes[body + 2..body + 4].try_into().expect("2"));
        }
        if id == b"data" {
            assert_eq!(channels, 2, "stereo");
            let end = (body + size).min(bytes.len());
            let mut left = Vec::new();
            let mut right = Vec::new();
            for pair in bytes[body..end].as_chunks::<4>().0.iter() {
                left.push(i16::from_le_bytes([pair[0], pair[1]]));
                right.push(i16::from_le_bytes([pair[2], pair[3]]));
            }
            return [left, right];
        }
        at = body + size + (size & 1);
    }
    panic!("no data chunk in {path}");
}

/// What a channel carried over time: the tone each 20 ms chunk is dominated by (`None` for a chunk
/// that carries none), runs of the same tone collapsed. `quiet` counts the chunks with no tone.
pub(super) fn tone_runs(samples: &[i16]) -> (Vec<f32>, usize) {
    tone_runs_of(samples, &[A_TONE, B_TONE, TO_A_TONE])
}

/// [`tone_runs`] over the tones named.
pub(super) fn tone_runs_of(samples: &[i16], tones: &[f32]) -> (Vec<f32>, usize) {
    let mut runs: Vec<f32> = Vec::new();
    let mut quiet = 0usize;
    for chunk in samples.as_chunks::<160>().0.iter() {
        let loudest = tones
            .iter()
            .copied()
            .map(|tone| (tone, power(chunk, 8_000.0, tone)))
            .max_by(|left, right| left.1.total_cmp(&right.1))
            .filter(|(_, strength)| *strength > 100.0);
        match loudest {
            Some((tone, _)) => {
                if runs.last() != Some(&tone) {
                    runs.push(tone);
                }
            }
            None => quiet += 1,
        }
    }
    (runs, quiet)
}

/// The tone the parked party speaks while it is isolated, one no other voice in these tests uses.
pub(super) const PARKED_TONE: f32 = 1_800.0;

/// Every tone a test voice speaks, for a run list that must not hide a leak of the parked one.
pub(super) const ALL_TONES: [f32; 4] = [A_TONE, B_TONE, TO_A_TONE, PARKED_TONE];

/// [`talk`] with the answerer speaking `b_tone`.
async fn talk_with(
    rig: &mut Rig,
    frame: &mut usize,
    frames: usize,
    log: &mut (Heard, Heard),
    b_tone: f32,
) -> (Heard, Heard) {
    let (mut at_a, mut at_b) = (Heard::default(), Heard::default());
    for _ in 0..frames {
        send_tone(&mut rig.a, A_TONE, *frame).await;
        send_tone(&mut rig.b, b_tone, *frame).await;
        *frame += 1;
        tokio::time::sleep(Duration::from_millis(12)).await;
        at_a.absorb(rig.a.listen(Duration::from_millis(8)).await);
        at_b.absorb(rig.b.listen(Duration::from_millis(8)).await);
    }
    log.0.absorb(at_a.clone());
    log.1.absorb(at_b.clone());
    (at_a, at_b)
}

// ---- the promised cycle -----------------------------------------------------------------------------

/// What a PBX controller relies on: a plain relay carrying a WebSocket tee and a decoded recording is
/// taken over and detached, and neither tap notices. The tee is one stream (one `start`, no `stop`)
/// that never stops for more than a few ptimes and carries each party's own voice throughout; the
/// recording is one file that holds both parties before, the bot and the taken party during, and
/// both parties after, and is reported finished once, when it is stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_relay_with_a_tee_and_a_recording_is_taken_over_and_detached_without_either_noticing(
) {
    held_cycle(plain_rig().await).await;
}

/// The same cycle on every shape that has a hold of its own: what is carried, and how, differs
/// (a relay-only actor is rebuilt as a decoding one, a crypto bridge hands its legs over), the taps
/// must not.
async fn held_cycle(mut rig: Rig) {
    let plain_relay = rig.original == PipelineKind::Passthrough;
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let directory = scratch_directory(rig.call_id);
    let mut finished = Vec::new();

    let server = tee_server().await;
    let teed = rig
        .engine
        .handle(CLIENT, tee_command(&rig, &server, None))
        .await;
    assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
    let started = rig
        .engine
        .handle(CLIENT, record_command(&rig, &directory))
        .await;
    let recording = recording_id(started);
    if plain_relay {
        assert!(
            rig.engine.media.is_relay_call(rig.call_id),
            "a relay-only actor holds the plain relay for its taps"
        );
    }

    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    // ---- before: the parties hear each other ------------------------------------------------
    let (at_a, at_b) = talk(&mut rig, &mut frame, 30, &mut log).await;
    assert_hears(&decode(&at_b), 8_000.0, A_TONE, "B before the takeover");
    assert_hears(&decode(&at_a), 8_000.0, B_TONE, "A before the takeover");
    let tee_before = server.frame_count();
    assert!(tee_before >= 20, "the tee streams: {tee_before} frames");

    // ---- attach: held calls are taken over -------------------------------------------------------
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(
        matches!(attached, CmdResult::Ok { .. }),
        "attach: {attached:?}"
    );
    assert_eq!(bridge_events(&mut events), vec![Ok(())]);
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1);
    assert!(
        !rig.engine.media.is_relay_call(rig.call_id),
        "the takeover decodes the call: a relay-only actor is replaced"
    );
    talk(&mut rig, &mut frame, 15, &mut log).await;
    let (during_a, during_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
    assert_hears(&decode(&during_a), 8_000.0, TO_A_TONE, "A hears the bot");
    assert!(
        power(&decode(&during_b), 8_000.0, A_TONE) < 25.0,
        "B never hears A while A is taken over"
    );
    let tee_during = server.frame_count();

    // ---- detach: the parties hear each other again ----------------------------------------------
    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(
        matches!(detached, CmdResult::Ok { .. }),
        "detach: {detached:?}"
    );
    assert_eq!(rig.engine.ws_actor_takeover_count(), 0);
    talk(&mut rig, &mut frame, 15, &mut log).await;
    let (after_a, after_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
    assert_hears(&decode(&after_b), 8_000.0, A_TONE, "B after the detach");
    assert_hears(&decode(&after_a), 8_000.0, B_TONE, "A after the detach");
    assert!(
        tee_during > tee_before,
        "the tee kept streaming while taken"
    );

    // ---- the tee: one stream, no gap, each party's own voice throughout ------------------------
    assert_eq!(server.controls("start"), 1, "no second start");
    assert_eq!(server.controls("stop"), 0, "no stop while it runs");
    let sent = frame;
    let received = server.frame_count();
    // The test phones send a packet every ~28 ms, and the channel that carries the bot while the
    // party is taken runs on the engine's own 20 ms clock, so the tee has more frames than the
    // phones sent packets, and never fewer.
    assert!(
        received + 3 >= sent && received <= sent * 3 / 2,
        "every ptime of the call is on the tee: {received} frames for {sent} sent"
    );
    assert!(
        server.longest_gap() < Duration::from_millis(120),
        "the tee never stopped: longest gap {:?}",
        server.longest_gap()
    );
    let first = server.channel(0, 10);
    let second = server.channel(1, 10);
    assert!(first.len() >= 16_000 && second.len() >= 16_000);
    let (runs_first, _) = tone_runs(&first);
    let (runs_second, _) = tone_runs(&second);
    assert_eq!(
        runs_first,
        vec![A_TONE],
        "the taken party's own voice, always"
    );
    assert_eq!(
        runs_second,
        vec![B_TONE, TO_A_TONE, B_TONE],
        "what the taken party hears: the other party, the bot, the other party (never the parked \
         party while it is taken)"
    );
    assert_eq!(
        server.frame_count() * TEE_FRAME_SAMPLES / 2,
        first.len() + 10 * 160
    );

    // ---- the recording: one file, both parties / the bot and the taken party / both ----------------
    recordings_finished(&mut events, &mut finished);
    assert!(finished.is_empty(), "the recording ran on: {finished:?}");
    let stopped = rig
        .engine
        .handle(CLIENT, stop_recording_command(&rig, &recording))
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let (path, reason) = finished_path(&mut events, &mut finished, &recording).await;
    assert_eq!(reason, RecordingEndReason::Stopped);
    assert_eq!(finished.len(), 1, "one recording, finished once");
    let [taken, hears] = read_stereo_wav(&path);
    let (taken_runs, _) = tone_runs(&taken);
    let (hears_runs, hears_quiet) = tone_runs(&hears);
    assert_eq!(
        taken_runs,
        vec![A_TONE],
        "the taken party's own voice, throughout"
    );
    assert_eq!(
        hears_runs,
        vec![B_TONE, TO_A_TONE, B_TONE],
        "what the taken party heard: the other party, the bot, the other party"
    );
    // The taken party's channel is as dense as the phone sends (the test's phones send a packet
    // every ~28 ms), so only the channel the engine clocks is held to a gap: the bot's first audio
    // is a round trip after the attach, and nothing else may be missing from it.
    assert!(
        hears_quiet <= 5,
        "no gap beyond the hand-overs: {hears_quiet} quiet chunks"
    );
    let _ = std::fs::remove_dir_all(&directory);

    // ---- the streams the parties heard: a crypto bridge keeps its streams and its keys ----------
    let (heard_a, heard_b) = log;
    assert_eq!(
        heard_a.rejected + heard_b.rejected,
        0,
        "every datagram decrypts"
    );
    if rig.original.is_crypto_bridge() {
        assert_stream_continuity(&heard_b, rig.a.ssrc, "B hears A");
        assert_stream_continuity(&heard_a, rig.b.ssrc, "A hears B");
    }
    // The taps are what holds the call: stopping the tee and the recording is what releases it.
    let ended = rig
        .engine
        .handle(CLIENT, detach_tee_command(&rig, None))
        .await;
    assert!(matches!(ended, CmdResult::Ok { .. }), "{ended:?}");
    assert_eq!(rig.kind(), rig.original, "nothing holds the call any more");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_call_with_a_tee_and_a_recording_is_taken_over_and_detached_under_its_own_keys() {
    held_cycle(srtp_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_offerer_with_a_tee_and_a_recording_is_taken_over_and_detached_under_its_own_keys()
{
    held_cycle(srtp_offerer_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_call_with_a_tee_and_a_recording_is_taken_over_and_detached_on_its_association() {
    held_cycle(dtls_rig().await).await;
}

// ---- several tees, and one started or stopped while the party is taken ------------------------------

/// Frames the server has received since `from` (a count taken earlier).
pub(super) fn frames_since(server: &TeeServer, from: usize) -> usize {
    server.frame_count().saturating_sub(from)
}

async fn assert_tee_flows(
    rig: &mut Rig,
    frame: &mut usize,
    log: &mut (Heard, Heard),
    servers: &[&TeeServer],
    who: &str,
) {
    let before: Vec<usize> = servers.iter().map(|server| server.frame_count()).collect();
    talk(rig, frame, 12, log).await;
    for (server, before) in servers.iter().zip(before) {
        assert!(
            frames_since(server, before) >= 8,
            "{who}: a tee stopped streaming ({} frames in 12 ptimes)",
            frames_since(server, before)
        );
    }
}

async fn tees_through_a_takeover(mut rig: Rig) {
    rig.warm_up().await;
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    let first = tee_server().await;
    let second = tee_server().await;
    for (server, id) in [(&first, None), (&second, Some("second"))] {
        let teed = rig
            .engine
            .handle(CLIENT, tee_command(&rig, server, id))
            .await;
        assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
    }
    assert_eq!(rig.engine.ws_tee_count(), 2);
    assert_tee_flows(&mut rig, &mut frame, &mut log, &[&first, &second], "before").await;

    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    assert_tee_flows(&mut rig, &mut frame, &mut log, &[&first, &second], "taken").await;

    // One of the two stops while taken: the other and the takeover are untouched.
    let ended = rig
        .engine
        .handle(CLIENT, detach_tee_command(&rig, Some("second")))
        .await;
    assert!(matches!(ended, CmdResult::Ok { .. }), "{ended:?}");
    assert_eq!(rig.engine.ws_tee_count(), 1);
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1);
    talk(&mut rig, &mut frame, 4, &mut log).await;
    let second_frames = second.frame_count();
    // And one starts while taken, on the takeover's view of the call.
    let third = tee_server().await;
    let started = rig
        .engine
        .handle(CLIENT, tee_command(&rig, &third, Some("third")))
        .await;
    assert!(matches!(started, CmdResult::Ok { .. }), "{started:?}");
    assert_tee_flows(
        &mut rig,
        &mut frame,
        &mut log,
        &[&first, &third],
        "taken, again",
    )
    .await;
    assert_eq!(
        second.frame_count(),
        second_frames,
        "a detached tee is silent"
    );

    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    assert_tee_flows(&mut rig, &mut frame, &mut log, &[&first, &third], "after").await;

    for (server, who) in [(&first, "first"), (&third, "third")] {
        assert_eq!(server.controls("start"), 1, "{who}: one start");
        assert_eq!(server.controls("stop"), 0, "{who}: never stopped");
        let (a_runs, _) = tone_runs(&server.channel(0, 8));
        let (b_runs, _) = tone_runs(&server.channel(1, 8));
        assert_eq!(a_runs, vec![A_TONE], "{who}: the taken party's own voice");
        // The one that started while the party was taken has only ever had the takeover's view.
        let expected = if who == "third" {
            vec![TO_A_TONE, B_TONE]
        } else {
            vec![B_TONE, TO_A_TONE, B_TONE]
        };
        assert_eq!(
            b_runs, expected,
            "{who}: what the taken party hears (never the parked party while it is taken)"
        );
    }
    assert_eq!(second.controls("start"), 1);
    assert_eq!(rig.engine.ws_tee_count(), 2);
    assert_eq!(rig.engine.ws_actor_takeover_count(), 0);
    assert_eq!(log.0.rejected + log.1.rejected, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_tees_on_a_secure_call_follow_a_takeover_and_one_can_stop_and_another_start_while_it_lasts(
) {
    tees_through_a_takeover(srtp_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_tees_on_a_plain_relay_follow_a_takeover_and_one_can_stop_and_another_start_while_it_lasts(
) {
    tees_through_a_takeover(plain_rig().await).await;
}

// ---- a recording started while the party is taken ---------------------------------------------------

/// A recording that starts while the party is taken sees the takeover's view (the bot in what the
/// taken party hears) and keeps its file when the takeover ends (the other party again).
async fn recording_started_while_taken(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let directory = scratch_directory(rig.call_id);
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    talk(&mut rig, &mut frame, 15, &mut log).await;
    let recording = recording_id(
        rig.engine
            .handle(CLIENT, record_command(&rig, &directory))
            .await,
    );
    talk(&mut rig, &mut frame, 30, &mut log).await;
    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    talk(&mut rig, &mut frame, 40, &mut log).await;
    let stopped = rig
        .engine
        .handle(CLIENT, stop_recording_command(&rig, &recording))
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let mut finished = Vec::new();
    let (path, reason) = finished_path(&mut events, &mut finished, &recording).await;
    assert_eq!(reason, RecordingEndReason::Stopped);
    let [taken, hears] = read_stereo_wav(&path);
    assert_eq!(tone_runs(&taken).0, vec![A_TONE], "the taken party's voice");
    assert_eq!(
        tone_runs(&hears).0,
        vec![TO_A_TONE, B_TONE],
        "what the taken party heard: the bot while it lasted, then the other party"
    );
    assert_eq!(
        rig.kind(),
        rig.original,
        "nothing holds the call afterwards"
    );
    let _ = std::fs::remove_dir_all(&directory);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recording_started_while_an_sdes_call_is_taken_records_the_bot_then_the_other_party() {
    recording_started_while_taken(srtp_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recording_started_while_a_dtls_call_is_taken_records_the_bot_then_the_other_party() {
    recording_started_while_taken(dtls_rig().await).await;
}

// ---- SIPREC ------------------------------------------------------------------------------------------

/// What a recorder's socket received, in order, as raw datagrams.
pub(super) fn collect_datagrams(socket: UdpSocket) -> Arc<StdMutex<Vec<Vec<u8>>>> {
    let seen = Arc::new(StdMutex::new(Vec::new()));
    let task_seen = seen.clone();
    tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        while let Ok((length, _)) = socket.recv_from(&mut buffer).await {
            task_seen
                .lock()
                .expect("seen")
                .push(buffer[..length].to_vec());
        }
    });
    seen
}

/// The `(ssrc, sequence)` of the RTP packets among `datagrams`.
pub(super) fn streams_of(datagrams: &Arc<StdMutex<Vec<Vec<u8>>>>) -> Vec<(u32, u16)> {
    datagrams
        .lock()
        .expect("seen")
        .iter()
        .filter(|datagram| datagram.len() >= 12 && !(64..=95).contains(&(datagram[1] & 0x7f)))
        .map(|datagram| {
            (
                u32::from_be_bytes([datagram[8], datagram[9], datagram[10], datagram[11]]),
                u16::from_be_bytes([datagram[2], datagram[3]]),
            )
        })
        .collect()
}

/// RFC 7866 §6: a SIPREC session forks each party's own media, byte for byte, as it arrives. A call
/// it holds is taken over without the session noticing, and no party's stream ever carries what the
/// bot plays (the recorder is told what each party said, not what each party heard).
async fn siprec_through_a_takeover(mut rig: Rig) {
    rig.warm_up().await;
    let (srs_a, srs_a_addr) = phone().await;
    let (srs_b, srs_b_addr) = phone().await;
    let result = rig
        .engine
        .handle(
            CLIENT,
            Command::SubscribeRequest {
                call_id: rig.call_id.into(),
                from_tags: vec!["a".into(), "b".into()],
                sdp: None,
                profile: Default::default(),
            },
        )
        .await;
    let CmdResult::Ok {
        to_tag: Some(to_tag),
        ..
    } = result
    else {
        panic!("the subscription is offered, got {result:?}");
    };
    let answer = format!(
        concat!(
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n",
            "m=audio {a} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=recvonly\r\n",
            "m=audio {b} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=recvonly\r\n",
        ),
        a = srs_a_addr.port(),
        b = srs_b_addr.port(),
    );
    let answered = rig
        .engine
        .handle(
            CLIENT,
            Command::SubscribeAnswer {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                to_tag: to_tag.clone(),
                sdp: answer,
                profile: Default::default(),
            },
        )
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    let (first, second) = (collect_datagrams(srs_a), collect_datagrams(srs_b));

    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 25, &mut log).await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    talk(&mut rig, &mut frame, 40, &mut log).await;
    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    talk(&mut rig, &mut frame, 25, &mut log).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    for (seen, ssrc, who) in [(&first, rig.a.ssrc, "A"), (&second, rig.b.ssrc, "B")] {
        let streams = streams_of(seen);
        assert!(
            streams.len() + 3 >= frame,
            "{who}: every packet the party sent reached the recorder: {} of {frame}",
            streams.len()
        );
        for pair in streams.windows(2) {
            assert_eq!(pair[1].0, ssrc, "{who}: only the party's own stream");
            assert_eq!(
                pair[1].1,
                pair[0].1.wrapping_add(1),
                "{who}: the party's own numbering, no seam: {pair:?}"
            );
        }
    }
    let ended = rig
        .engine
        .handle(
            CLIENT,
            Command::Unsubscribe {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                to_tag,
            },
        )
        .await;
    assert!(matches!(ended, CmdResult::Ok { .. }), "{ended:?}");
    assert_eq!(
        rig.kind(),
        rig.original,
        "the subscription was what held it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_relay_forked_to_a_siprec_recorder_is_taken_over_without_the_session_noticing() {
    siprec_through_a_takeover(plain_rig().await).await;
}

// ---- lawful interception, with the other taps ----------------------------------------------------------

/// What the interception delivered, split by direction.
fn delivered(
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

fn x3_pcm(packets: &[crate::x3::X3Packet]) -> Vec<i16> {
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

/// ETSI TS 103 221-2 §5.2: the interception follows the wires. On a call a tee also holds, the
/// target's own voice is what its leg receives and what the target hears is what is on its wire:
/// the other party, then the bot, then the other party. Taking the call over changes neither the
/// tee nor the delivery.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_intercepted_call_a_tee_also_holds_is_delivered_what_is_on_the_wire_through_a_takeover()
{
    let mut rig = srtp_rig().await;
    rig.warm_up().await;
    let delivery = super::x3_split::intercept(&rig, 0x41, true).await;
    let server = tee_server().await;
    let teed = rig
        .engine
        .handle(CLIENT, tee_command(&rig, &server, None))
        .await;
    assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 25, &mut log).await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    talk(&mut rig, &mut frame, 40, &mut log).await;
    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    talk(&mut rig, &mut frame, 30, &mut log).await;

    let (to_target, from_target) = delivered(&delivery);
    assert_eq!(
        tone_runs(&x3_pcm(&from_target)).0,
        vec![A_TONE],
        "the target's voice"
    );
    assert_eq!(
        tone_runs(&x3_pcm(&to_target)).0,
        vec![B_TONE, TO_A_TONE, B_TONE],
        "what the target heard on its wire"
    );
    assert_eq!(server.controls("start"), 1);
    assert_eq!(server.controls("stop"), 0);
    assert_eq!(
        tone_runs(&server.channel(1, 8)).0,
        vec![B_TONE, TO_A_TONE, B_TONE],
        "the tee's callee channel is what the target heard, the bot included"
    );
    assert_eq!(log.0.rejected + log.1.rejected, 0);
}

// ---- a DTMF block -------------------------------------------------------------------------------------

/// Whether `socket` receives an RTP packet of `payload_type` within `window`.
async fn receives_payload_type(socket: &UdpSocket, payload_type: u8, window: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + window;
    let mut buffer = [0u8; 2048];
    while let Ok(Ok((length, _))) =
        tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await
    {
        if length >= 12 && (buffer[1] & 0x7f) == payload_type {
            return true;
        }
    }
    false
}

/// RFC 4733 §2.3: a digit's packets (start with the marker, an update, three ends) from `ssrc`.
fn key_press(first_sequence: u16, ssrc: u32, digit: u8) -> Vec<Vec<u8>> {
    let packet = |sequence: u16, marker: bool, end: bool, duration: u16| {
        let mut packet = vec![0x80, if marker { 0x80 | 101 } else { 101 }];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&16_000u32.to_be_bytes());
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.push(digit);
        packet.push(if end { 0x80 | 10 } else { 10 });
        packet.extend_from_slice(&duration.to_be_bytes());
        packet
    };
    vec![
        packet(first_sequence, true, false, 160),
        packet(first_sequence + 1, false, false, 320),
        packet(first_sequence + 2, false, true, 480),
        packet(first_sequence + 3, false, true, 480),
        packet(first_sequence + 4, false, true, 480),
    ]
}

/// A plain relay on which A's key presses are blocked toward B: the block is what holds the call.
/// Taken over, A's key press reaches the bot (once) and the controller, B hears nothing of it and
/// nothing of B's own reaches A; detached, the block is still on, and B's key presses reach A again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtmf_block_holds_the_call_and_the_taken_partys_key_press_reaches_the_bot_only() {
    let engine = engine_with_dispatcher();
    let mut events = engine.register_client(CLIENT);
    let (phone_a, addr_a) = phone().await;
    let (phone_b, addr_b) = phone().await;
    let call_id = "held-dtmf";
    let offered = offer_from_a(
        &engine,
        call_id,
        sdp_single_codec_nomux(addr_a, 0, "PCMU"),
        Default::default(),
    )
    .await;
    let answered = answer_from_b(
        &engine,
        call_id,
        sdp_single_codec_nomux(addr_b, 0, "PCMU"),
        Default::default(),
    )
    .await;
    assert_eq!(
        engine.calls.get(call_id).expect("call").pipeline,
        PipelineKind::Passthrough
    );
    let blocked = engine
        .handle(
            CLIENT,
            Command::BlockDtmf {
                call_id: call_id.into(),
                from_tag: "a".into(),
                to_tag: None,
            },
        )
        .await;
    assert!(matches!(blocked, CmdResult::Ok { .. }), "{blocked:?}");
    let press = |sequence: u16| key_press(sequence, 0x0A0A_0A0A, 1);
    let to_engine_a = answered.remote_rtp;
    let to_engine_b = offered.remote_rtp;

    let bot = mono_bot().await;
    let attached = engine
        .handle(
            CLIENT,
            Command::AttachWsBridge(siphon_rtp_proto::WsBridgeAttach::new(
                call_id.into(),
                "a".into(),
                bot.uri.clone(),
            )),
        )
        .await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    assert_eq!(engine.ws_actor_takeover_count(), 1);

    for packet in press(500) {
        phone_a.send_to(&packet, to_engine_a).await.expect("press");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    wait_for("the bot hears the key", || {
        bot.seen
            .lock()
            .expect("seen")
            .controls
            .iter()
            .any(|frame| frame["type"] == "dtmf" && frame["data"]["digit"] == "1")
    })
    .await;
    assert!(
        !receives_payload_type(&phone_b, 101, Duration::from_millis(200)).await,
        "the parked party never hears the key press"
    );
    let presses = bot
        .seen
        .lock()
        .expect("seen")
        .controls
        .iter()
        .filter(|frame| frame["type"] == "dtmf")
        .count();
    assert_eq!(presses, 1, "one press, one frame");
    let mut controller_saw = 0;
    for event in events.try_iter() {
        if matches!(event, Event::Dtmf { ref digit, .. } if digit == "1") {
            controller_saw += 1;
        }
    }
    assert_eq!(controller_saw, 1, "the controller is told of the digit too");
    // B presses a key while A is taken: it is isolated, so A hears nothing of it.
    for packet in key_press(900, 0x0B0B_0B0B, 2) {
        phone_b.send_to(&packet, to_engine_b).await.expect("press");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        !receives_payload_type(&phone_a, 101, Duration::from_millis(200)).await,
        "the taken party never hears the parked party's key press"
    );

    let detached = engine
        .handle(
            CLIENT,
            Command::DetachWsBridge {
                call_id: call_id.into(),
                from_tag: "a".into(),
            },
        )
        .await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    // The block is still A's: its key press does not reach B. B's reaches A.
    for packet in press(600) {
        phone_a.send_to(&packet, to_engine_a).await.expect("press");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        !receives_payload_type(&phone_b, 101, Duration::from_millis(200)).await,
        "the block carries on after the detach"
    );
    for packet in key_press(1_000, 0x0B0B_0B0B, 3) {
        phone_b.send_to(&packet, to_engine_b).await.expect("press");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        receives_payload_type(&phone_a, 101, Duration::from_millis(400)).await,
        "B's key press reaches A once the call is back"
    );
    let unblocked = engine
        .handle(
            CLIENT,
            Command::UnblockDtmf {
                call_id: call_id.into(),
                from_tag: "a".into(),
                to_tag: None,
            },
        )
        .await;
    assert!(matches!(unblocked, CmdResult::Ok { .. }), "{unblocked:?}");
    assert!(
        !engine.media().is_media_call(call_id),
        "nothing holds the relay any more: back on the fast path"
    );
}

// ---- a pcap capture --------------------------------------------------------------------------------

/// The runs of what a pcap file carried toward `port` (G.711 µ-law payloads): `a`, `b`, `x` for the
/// call's three tones, `.` for silence.
fn capture_runs(records: &[super::pcap_capture::Record], port: u16) -> String {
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
    let mut runs = String::new();
    for chunk in samples.as_chunks::<160>().0.iter() {
        let mark = [(A_TONE, 'a'), (B_TONE, 'b'), (TO_A_TONE, 'x')]
            .into_iter()
            .map(|(tone, mark)| (power(chunk, 8_000.0, tone), mark))
            .max_by(|left, right| left.0.total_cmp(&right.0))
            .filter(|(strength, _)| *strength > 100.0)
            .map_or('.', |(_, mark)| mark);
        if !runs.ends_with(mark) {
            runs.push(mark);
        }
    }
    runs
}

fn without_transitions(runs: &str) -> String {
    let mut kept = String::new();
    for mark in runs.chars().filter(|mark| *mark != '.') {
        if !kept.ends_with(mark) {
            kept.push(mark);
        }
    }
    kept
}

/// An engine whose spool keeps whole audio packets, which is what tells the bot's tone from silence.
pub(super) fn engine_with_full_audio_spool(spool: &std::path::Path) -> Engine<UdpLoopbackDatapath> {
    let mut config = crate::pcap_spool::SpoolConfig::new(spool);
    config.layout = "%Y-%m-%d/%H".into();
    config.audio_max = siphon_rtp_proto::CapturePayload::Full;
    Engine::new(UdpLoopbackDatapath::new())
        .with_cluster(Arc::new(crate::cluster::ClusterState::new(
            super::pcap_capture::NODE.into(),
            0,
            Vec::new(),
        )))
        .with_pcap_spool(config)
}

/// The capture is the wire: toward the taken party the other party, the bot, the other party;
/// toward the parked one the taken party, the silence its stream carries, the taken party. One
/// file, started before the takeover and finalised after it, on a call the capture held.
pub(super) async fn pcap_through_a_takeover(
    mut rig: Rig,
    attach: fn(&Rig, &MonoBot) -> Command,
    answerer_taken: bool,
    (expect_toward_a, expect_toward_b): (&str, &str),
) {
    use siphon_rtp_proto::{
        CaptureCoverage, CaptureEndReason, CapturePayload, CapturePayloadPolicy, CaptureRequest,
        CaptureStart, CaptureStop,
    };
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
                    name: "held".into(),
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
    assert!(rig.engine.is_capturing(rig.call_id));
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 25, &mut log).await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    assert!(rig.engine.is_capturing(rig.call_id), "the capture runs on");
    talk(&mut rig, &mut frame, 40, &mut log).await;
    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    assert!(rig.engine.is_capturing(rig.call_id), "and after it");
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
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let report = super::pcap_capture::next_finalized(&mut events).await;
    assert_eq!(report.reason, CaptureEndReason::Stopped);
    let records = super::pcap_capture::read_pcap(std::path::Path::new(&report.path));
    let a_port = rig.a.socket.local_addr().expect("a").port();
    let b_port = rig.b.socket.local_addr().expect("b").port();
    // A 20 ms chunk that straddles a change of voice reads as neither; only the voices matter to A.
    let (toward_a, toward_b) = (
        capture_runs(&records, a_port),
        capture_runs(&records, b_port),
    );
    // The direction the bot speaks into changes voice twice; the parked one carries one long silence.
    let (toward_a, toward_b) = if answerer_taken {
        (toward_a, without_transitions(&toward_b))
    } else {
        (without_transitions(&toward_a), toward_b)
    };
    assert_eq!(toward_a, expect_toward_a, "what A was sent");
    assert_eq!(toward_b, expect_toward_b, "what B was sent");
    assert_eq!(
        rig.engine.capture_file_count(rig.call_id),
        0,
        "one file, finished"
    );
}

/// A plain call on an engine that spools whole audio packets into `spool`.
pub(super) async fn plain_rig_with_spool(spool: &std::path::Path) -> Rig {
    let engine = engine_with_dispatcher_of(engine_with_full_audio_spool(spool));
    let (phone_a, addr_a) = phone().await;
    let (phone_b, addr_b) = phone().await;
    let offered = offer_from_a(
        &engine,
        "held-pcap-plain",
        sdp_for(addr_a, true),
        Default::default(),
    )
    .await;
    let answered = answer_from_b(
        &engine,
        "held-pcap-plain",
        sdp_for(addr_b, true),
        Default::default(),
    )
    .await;
    Rig {
        engine,
        call_id: "held-pcap-plain",
        a: Phone::new(Arc::new(phone_a), answered.remote_rtp, None, 0x0A0A_0A0A),
        b: Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B),
        original: PipelineKind::Passthrough,
        held: PipelineKind::Media,
        reoffer: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_relay_a_pcap_capture_holds_is_taken_over_and_the_capture_records_the_wire() {
    let spool = tempfile::tempdir().expect("spool");
    let rig = plain_rig_with_spool(spool.path()).await;
    pcap_through_a_takeover(rig, attach_command, false, ("bxb", "a.a")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_call_a_pcap_capture_taps_is_taken_over_and_the_capture_records_the_wire() {
    let spool = tempfile::tempdir().expect("spool");
    let engine = engine_with_dispatcher_of(engine_with_full_audio_spool(spool.path()));
    let rig = srtp_rig_on(engine, &[]).await;
    pcap_through_a_takeover(rig, attach_command, false, ("bxb", "a.a")).await;
}

// ---- a re-offer while a held call is taken -----------------------------------------------------------

/// A re-offer answered while the party is taken (same rate): the takeover, the tee and the recording
/// all carry on, the tee is still one stream, and the recording is still one file.
async fn reoffer_while_taken_with_taps(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let directory = scratch_directory(rig.call_id);
    let mut finished = Vec::new();
    let server = tee_server().await;
    let teed = rig
        .engine
        .handle(CLIENT, tee_command(&rig, &server, None))
        .await;
    assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
    let recording = recording_id(
        rig.engine
            .handle(CLIENT, record_command(&rig, &directory))
            .await,
    );
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 20, &mut log).await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    // From here the parked party speaks a tone nothing else uses: wherever it shows up, it leaked.
    talk_with(&mut rig, &mut frame, 20, &mut log, PARKED_TONE).await;

    rig.reoffer().await;
    assert_eq!(rig.kind(), rig.held, "the re-offer keeps the actor's kind");
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1);
    assert_eq!(rig.engine.ws_tee_count(), 1, "the tee follows the re-offer");
    assert_eq!(rig.engine.recording_count(), 1, "so does the recording");
    let before = server.frame_count();
    let (after_a, after_b) = talk_with(&mut rig, &mut frame, 40, &mut log, PARKED_TONE).await;
    assert_hears(&decode(&after_a), 8_000.0, TO_A_TONE, "A hears the bot");
    assert!(
        power(&decode(&after_b), 8_000.0, A_TONE) < 25.0,
        "B stays parked"
    );
    assert!(
        frames_since(&server, before) >= 30,
        "the tee streams across the re-offer"
    );

    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    let (back_a, back_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
    assert_hears(&decode(&back_b), 8_000.0, A_TONE, "B after the detach");
    assert_hears(&decode(&back_a), 8_000.0, B_TONE, "A after the detach");
    assert_eq!(
        server.controls("start"),
        1,
        "one stream across the re-offer"
    );
    assert_eq!(server.controls("stop"), 0);
    let stopped = rig
        .engine
        .handle(CLIENT, stop_recording_command(&rig, &recording))
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let (path, reason) = finished_path(&mut events, &mut finished, &recording).await;
    assert_eq!(reason, RecordingEndReason::Stopped);
    assert_eq!(finished.len(), 1, "one file");
    let [taken, hears] = read_stereo_wav(&path);
    assert_eq!(
        tone_runs(&taken).0,
        vec![A_TONE],
        "the taken party throughout"
    );
    // Across the re-offer too, what the taken party hears is the other party, the bot, the other
    // party: the replacement actor never carries the parked party to a channel that is the bot.
    assert_eq!(
        tone_runs_of(&hears, &ALL_TONES).0,
        vec![B_TONE, TO_A_TONE, B_TONE],
        "the recording's heard channel across the re-offer"
    );
    assert_eq!(
        tone_runs_of(&server.channel(1, 8), &ALL_TONES).0,
        vec![B_TONE, TO_A_TONE, B_TONE],
        "the tee's callee channel across the re-offer"
    );
    assert_eq!(
        tone_runs(&server.channel(0, 8)).0,
        vec![A_TONE],
        "and its caller channel is the taken party throughout"
    );
    let _ = std::fs::remove_dir_all(&directory);
    assert_eq!(log.0.rejected + log.1.rejected, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_while_a_held_sdes_call_is_taken_over_keeps_the_taps_and_the_takeover() {
    reoffer_while_taken_with_taps(srtp_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_while_a_held_dtls_call_is_taken_over_keeps_the_taps_and_the_takeover() {
    reoffer_while_taken_with_taps(dtls_rig().await).await;
}

// ---- delete while a held call is taken --------------------------------------------------------------

/// Deleting the call drains everything: the registry, the tee, the recorder (closed and reported
/// once), the actor.
async fn delete_while_taken_with_taps(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let directory = scratch_directory(rig.call_id);
    let mut finished = Vec::new();
    let server = tee_server().await;
    let teed = rig
        .engine
        .handle(CLIENT, tee_command(&rig, &server, None))
        .await;
    assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
    let recording = recording_id(
        rig.engine
            .handle(CLIENT, record_command(&rig, &directory))
            .await,
    );
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 20, &mut log).await;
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
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
    let (_, reason) = finished_path(&mut events, &mut finished, &recording).await;
    assert_ne!(
        reason,
        RecordingEndReason::Stopped,
        "ended by the call, not asked"
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(finished.len(), 1, "finished once");
    assert!(rig.engine.calls.get(rig.call_id).is_none());
    assert_eq!(
        rig.engine.ws_actor_takeover_count(),
        0,
        "the registry drains"
    );
    assert_eq!(rig.engine.ws_tee_count(), 0, "the tee ended");
    assert_eq!(rig.engine.recording_count(), 0, "the recorder is closed");
    assert!(!rig.engine.media.is_split_marked(rig.call_id));
    assert!(
        !rig.engine.media.is_media_call(rig.call_id),
        "the actor is gone"
    );
    let _ = std::fs::remove_dir_all(&directory);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_taken_over_plain_relay_with_taps_drains_everything() {
    delete_while_taken_with_taps(plain_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_taken_over_sdes_call_with_taps_drains_everything() {
    delete_while_taken_with_taps(srtp_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_taken_over_dtls_call_with_taps_drains_everything() {
    delete_while_taken_with_taps(dtls_rig().await).await;
}

// ---- the last tap goes while the party is taken -----------------------------------------------------

/// The takeover is what holds the call once the last tap is gone, and the detach releases it, once.
async fn last_tap_removed_while_taken(mut rig: Rig) {
    rig.warm_up().await;
    let server = tee_server().await;
    let teed = rig
        .engine
        .handle(CLIENT, tee_command(&rig, &server, None))
        .await;
    assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 15, &mut log).await;
    let ended = rig
        .engine
        .handle(CLIENT, detach_tee_command(&rig, None))
        .await;
    assert!(matches!(ended, CmdResult::Ok { .. }), "{ended:?}");
    assert_eq!(rig.engine.ws_tee_count(), 0);
    assert_ne!(
        rig.kind(),
        rig.original,
        "the takeover still holds the call"
    );
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1);
    let (during_a, during_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
    assert_hears(
        &decode(&during_a),
        8_000.0,
        TO_A_TONE,
        "A still hears the bot",
    );
    assert!(
        power(&decode(&during_b), 8_000.0, A_TONE) < 25.0,
        "B stays parked"
    );

    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    assert_eq!(rig.kind(), rig.original, "released with the detach");
    let (back_a, back_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
    assert_hears(&decode(&back_b), 8_000.0, A_TONE, "B after the detach");
    assert_hears(&decode(&back_a), 8_000.0, B_TONE, "A after the detach");
    assert_eq!(log.0.rejected + log.1.rejected, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_relay_whose_last_tap_goes_during_a_takeover_stays_taken_and_is_released_by_the_detach(
) {
    last_tap_removed_while_taken(plain_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_call_whose_last_tap_goes_during_a_takeover_stays_taken_and_is_released_by_the_detach(
) {
    last_tap_removed_while_taken(srtp_rig().await).await;
}

// ---- what is still refused --------------------------------------------------------------------------

/// Echo reflects each party to itself, which is not a view a takeover can give the taken party.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_in_echo_test_mode_is_still_refused_a_takeover_and_left_untouched() {
    let mut rig = plain_rig().await;
    rig.warm_up().await;
    let echoing = rig
        .engine
        .handle(
            CLIENT,
            Command::Echo {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                to_tag: None,
                enabled: true,
            },
        )
        .await;
    assert!(matches!(echoing, CmdResult::Ok { .. }), "{echoing:?}");
    let bot = mono_bot().await;
    match rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await {
        CmdResult::Error { reason } => {
            assert!(reason.contains("ws-takeover-echo"), "{reason}");
        }
        other => panic!("echo must be refused, got {other:?}"),
    }
    assert_eq!(rig.engine.ws_actor_takeover_count(), 0);
    assert!(!rig.engine.media.is_split_marked(rig.call_id));
}

// ---- a stranger is still dropped, whatever taps the call carries ------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_reaches_neither_the_bot_nor_a_tee_while_a_held_call_is_taken() {
    let mut rig = srtp_rig().await;
    rig.warm_up().await;
    let server = tee_server().await;
    let teed = rig
        .engine
        .handle(CLIENT, tee_command(&rig, &server, None))
        .await;
    assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 10, &mut log).await;
    let stranger = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 9), 0))
        .await
        .expect("bind stranger");
    let mut intruder = [0u8; 160];
    {
        use siphon_rtp_codec::Encoder;
        let pcm: Vec<i16> = (0..160)
            .map(|index| {
                ((index as f32 * 2_500.0 * std::f32::consts::TAU / 8_000.0).sin() * 8_000.0) as i16
            })
            .collect();
        siphon_rtp_codec::g711::G711::ulaw()
            .encode(&pcm, &mut intruder)
            .expect("encode");
    }
    bot.take_uplink();
    for round in 0..6u16 {
        let mut packet = g711_rtp(0, 50_000 + round, 0xBAD0_BAD0, 0);
        packet[12..].copy_from_slice(&intruder);
        let sealed = rig.a.seal(&packet);
        stranger
            .send_to(&sealed, rig.a.engine)
            .await
            .expect("stranger sends");
        talk(&mut rig, &mut frame, 2, &mut log).await;
    }
    assert!(
        power(&bot.uplink(), 16_000.0, 2_500.0) < 25.0,
        "a source nobody signalled never reaches the bot"
    );
    let heard: Vec<i16> = server.channel(0, 0);
    assert!(
        power(&heard, 8_000.0, 2_500.0) < 25.0,
        "nor the tee, which carries what the gate let through"
    );
}

// ---- a re-offer that changes the taken party's rate, with a tee on the call ---------------------------

fn channel_energy(samples: &[i16]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let sum: f64 = samples
        .iter()
        .map(|sample| f64::from(*sample).powi(2))
        .sum();
    (sum / samples.len() as f64).sqrt()
}

/// The other party's voice is on no tee channel while the party is taken, **including** after a
/// re-offer the takeover cannot follow (the stream ends, both parties stay isolated): the
/// replacement actor starts with the takeover's view, so the tee's callee channel is silence, not
/// the parked party, until the detach gives it the other party back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rate_changing_reoffer_never_puts_the_parked_party_on_a_tee_channel() {
    let engine = engine_with_dispatcher();
    let (phone_a, addr_a) = phone().await;
    let (phone_b, addr_b) = phone().await;
    let call_id = "takeover-rate-change-tee";
    let offered = offer_from_a(
        &engine,
        call_id,
        sdp_single_codec(addr_a, 0, "PCMU"),
        Default::default(),
    )
    .await;
    let answered = answer_from_b(
        &engine,
        call_id,
        sdp_single_codec(addr_b, 8, "PCMA"),
        Default::default(),
    )
    .await;
    let mut events = engine.register_client(CLIENT);
    let server = tee_server().await;
    let teed = engine
        .handle(
            CLIENT,
            Command::AttachWsTee {
                stream_id: None,
                call_id: call_id.into(),
                from_tag: "a".into(),
                ws_uri: server.uri.clone(),
                direction: WsTeeDirection::Both,
                channels: Some(2),
                sample_rate: Some(8_000),
                additional_sources: Vec::new(),
            },
        )
        .await;
    assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
    let bot = mono_bot().await;
    let attached = engine
        .handle(
            CLIENT,
            Command::AttachWsBridge(siphon_rtp_proto::WsBridgeAttach::new(
                call_id.into(),
                "a".into(),
                bot.uri.clone(),
            )),
        )
        .await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    assert_eq!(bridge_events(&mut events), vec![Ok(())]);

    let reoffered = reoffer_from(
        &engine,
        call_id,
        "a",
        format!(
            "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
             m=audio {port} RTP/AVP 9 0\r\na=rtpmap:9 G722/8000\r\na=rtpmap:0 PCMU/8000\r\n\
             a=rtcp-mux\r\n",
            ip = addr_a.ip(),
            port = addr_a.port()
        ),
        Default::default(),
    )
    .await;
    assert!(matches!(reoffered, CmdResult::Ok { .. }), "{reoffered:?}");
    answer_from_b(
        &engine,
        call_id,
        sdp_single_codec(addr_b, 9, "G722"),
        Default::default(),
    )
    .await;
    let mut seen = Vec::new();
    wait_for("the end of the stream", || {
        seen.extend(bridge_events(&mut events));
        !seen.is_empty()
    })
    .await;
    assert_eq!(seen, vec![Err(WsBridgeEndReason::TransportError)]);

    // The other party goes on sending (a verbatim G.722 payload that decodes to audio) while both
    // are isolated: none of it is on the tee's callee channel.
    let socket_b = Arc::new(phone_b);
    let mut b = Phone::new(socket_b, offered.remote_rtp, None, 0x0B0B_0B0B);
    let mut a = Phone::new(Arc::new(phone_a), answered.remote_rtp, None, 0x0A0A_0A0A);
    let isolated_from = server.frame_count();
    for _ in 0..40 {
        let packet = g711_rtp(9, a.next_sequence, a.ssrc, 0x3C);
        a.next_sequence = a.next_sequence.wrapping_add(1);
        a.socket.send_to(&packet, a.engine).await.expect("send");
        let packet = g711_rtp(9, b.next_sequence, b.ssrc, 0x5A);
        b.next_sequence = b.next_sequence.wrapping_add(1);
        b.socket.send_to(&packet, b.engine).await.expect("send");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let isolated_to = server.frame_count();
    assert!(isolated_to > isolated_from, "the tee kept streaming");
    let isolated = server.channel(1, isolated_from + 2);
    let isolated = &isolated[..isolated.len().min((isolated_to - isolated_from - 2) * 160)];
    let leaked = channel_energy(isolated);

    let detached = engine
        .handle(
            CLIENT,
            Command::DetachWsBridge {
                call_id: call_id.into(),
                from_tag: "a".into(),
            },
        )
        .await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    let back_from = server.frame_count();
    for _ in 0..40 {
        let packet = g711_rtp(9, a.next_sequence, a.ssrc, 0x3C);
        a.next_sequence = a.next_sequence.wrapping_add(1);
        a.socket.send_to(&packet, a.engine).await.expect("send");
        let packet = g711_rtp(9, b.next_sequence, b.ssrc, 0x5A);
        b.next_sequence = b.next_sequence.wrapping_add(1);
        b.socket.send_to(&packet, b.engine).await.expect("send");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let back = server.channel(1, back_from + 5);
    let restored = channel_energy(&back);
    assert!(
        restored > 50.0,
        "the other party is on the tee's callee channel again after the detach ({restored})"
    );
    assert!(
        leaked < restored / 20.0,
        "the parked party was on the tee's callee channel while isolated ({leaked} against {restored})"
    );
    assert_eq!(server.controls("start"), 1);
    assert_eq!(server.controls("stop"), 0);
}

// ---- a tap stopped while the party is taken --------------------------------------------------------

/// A bridged recording and a tee stopped during a takeover end cleanly: one file, finished once,
/// the bot's sinks gone with them, the takeover untouched, and the detach releases the call.
async fn taps_stopped_while_taken(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let directory = scratch_directory(rig.call_id);
    let mut finished = Vec::new();
    let server = tee_server().await;
    let teed = rig
        .engine
        .handle(CLIENT, tee_command(&rig, &server, None))
        .await;
    assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
    let recording = recording_id(
        rig.engine
            .handle(CLIENT, record_command(&rig, &directory))
            .await,
    );
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 20, &mut log).await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    talk(&mut rig, &mut frame, 25, &mut log).await;

    let stopped = rig
        .engine
        .handle(CLIENT, stop_recording_command(&rig, &recording))
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let (path, reason) = finished_path(&mut events, &mut finished, &recording).await;
    assert_eq!(reason, RecordingEndReason::Stopped);
    assert_eq!(rig.engine.recording_count(), 0, "the recorder is closed");
    let [taken, hears] = read_stereo_wav(&path);
    assert_eq!(tone_runs(&taken).0, vec![A_TONE]);
    assert_eq!(
        tone_runs(&hears).0,
        vec![B_TONE, TO_A_TONE],
        "the other party before the takeover, then the bot, and never the parked party"
    );
    let ended = rig
        .engine
        .handle(CLIENT, detach_tee_command(&rig, None))
        .await;
    assert!(matches!(ended, CmdResult::Ok { .. }), "{ended:?}");
    assert_eq!(rig.engine.ws_tee_count(), 0);
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1, "still taken");
    let (during_a, during_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
    assert_hears(
        &decode(&during_a),
        8_000.0,
        TO_A_TONE,
        "A still hears the bot",
    );
    assert!(
        power(&decode(&during_b), 8_000.0, A_TONE) < 25.0,
        "B stays parked"
    );

    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    assert_eq!(rig.kind(), rig.original, "released once, with the detach");
    let (back_a, back_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
    assert_hears(&decode(&back_b), 8_000.0, A_TONE, "B after the detach");
    assert_hears(&decode(&back_a), 8_000.0, B_TONE, "A after the detach");
    assert_eq!(finished.len(), 1, "one recording_finished");
    assert_eq!(log.0.rejected + log.1.rejected, 0);
    let _ = std::fs::remove_dir_all(&directory);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridged_recording_and_a_tee_stopped_while_an_sdes_call_is_taken_end_cleanly() {
    taps_stopped_while_taken(srtp_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recording_and_a_tee_stopped_while_a_plain_relay_is_taken_end_cleanly() {
    taps_stopped_while_taken(plain_rig().await).await;
}

// ---- a multi-source tee is refused by name -------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_source_of_a_multi_source_tee_is_refused_a_takeover_by_name() {
    let mut rig = plain_rig().await;
    rig.warm_up().await;
    let extra = rig.call_id;
    // A multi-source tee needs two calls: a second plain call is its other source.
    let engine = &rig.engine;
    let (phone_a, addr_a) = phone().await;
    let (phone_b, addr_b) = phone().await;
    offer_from_a(
        engine,
        "multi-second",
        sdp_for(addr_a, true),
        Default::default(),
    )
    .await;
    answer_from_b(
        engine,
        "multi-second",
        sdp_for(addr_b, true),
        Default::default(),
    )
    .await;
    let _keep = (phone_a, phone_b);
    let server = tee_server().await;
    let teed = engine
        .handle(
            CLIENT,
            Command::AttachWsTee {
                stream_id: None,
                call_id: extra.into(),
                from_tag: "a".into(),
                ws_uri: server.uri.clone(),
                direction: WsTeeDirection::Caller,
                channels: Some(2),
                sample_rate: Some(8_000),
                additional_sources: vec![siphon_rtp_proto::RecordingSource {
                    call_id: "multi-second".into(),
                    from_tag: "a".into(),
                }],
            },
        )
        .await;
    assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
    let bot = mono_bot().await;
    match rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await {
        CmdResult::Error { reason } => {
            assert!(reason.contains("ws-takeover-multi-source-tee"), "{reason}");
        }
        other => panic!("the first source of a multi-source tee is refused, got {other:?}"),
    }
    assert_eq!(rig.engine.ws_actor_takeover_count(), 0);
    assert!(!rig.engine.media.is_split_marked(rig.call_id));
    assert_eq!(rig.engine.ws_tee_count(), 1, "the tee is untouched");
}

// ---- what a takeover refuses by name, in both orders ---------------------------------------------------

/// A second plain two-party call, the other source of a multi-source tee or recording.
async fn second_plain_call(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
) -> (UdpSocket, UdpSocket) {
    let (phone_a, addr_a) = phone().await;
    let (phone_b, addr_b) = phone().await;
    offer_from_a(engine, call_id, sdp_for(addr_a, true), Default::default()).await;
    answer_from_b(engine, call_id, sdp_for(addr_b, true), Default::default()).await;
    (phone_a, phone_b)
}

fn multi_source_recording(rig: &Rig, directory: &std::path::Path, other: &str) -> Command {
    Command::StartRecording {
        call_id: rig.call_id.into(),
        from_tag: "a".into(),
        recording_dir: Some(directory.to_string_lossy().into_owned()),
        format: Some(RecordingFormat::Wav),
        direction: Some(RecordingDirection::Ingress),
        channels: Some(RecordingChannels::Stereo),
        max_duration_ms: None,
        silence_ms: None,
        path: None,
        bitrate_bps: None,
        additional_sources: vec![siphon_rtp_proto::RecordingSource {
            call_id: other.into(),
            from_tag: "a".into(),
        }],
    }
}

async fn refusal_of(rig: &Rig, call_id: &str) -> String {
    let bot = mono_bot().await;
    let command = Command::AttachWsBridge(siphon_rtp_proto::WsBridgeAttach::new(
        call_id.into(),
        "a".into(),
        bot.uri.clone(),
    ));
    match rig.engine.handle(CLIENT, command).await {
        CmdResult::Error { reason } => reason,
        other => panic!("a refusal was expected, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_source_of_a_multi_source_recording_is_refused_a_takeover_by_name() {
    let rig = plain_rig().await;
    let _phones = second_plain_call(&rig.engine, "multi-rec-second").await;
    let directory = scratch_directory("multi-rec");
    let started = rig
        .engine
        .handle(
            CLIENT,
            multi_source_recording(&rig, &directory, "multi-rec-second"),
        )
        .await;
    assert!(matches!(started, CmdResult::Ok { .. }), "{started:?}");
    for call_id in [rig.call_id, "multi-rec-second"] {
        let reason = refusal_of(&rig, call_id).await;
        assert!(
            reason.contains("ws-takeover-multi-source-recording"),
            "{call_id}: {reason}"
        );
        assert!(
            !rig.engine.media.is_split_marked(call_id),
            "{call_id} untouched"
        );
    }
    assert_eq!(rig.engine.ws_actor_takeover_count(), 0);
    let _ = std::fs::remove_dir_all(&directory);
}

/// The other order: a call a bot has taken is not a source a multi-source recording or tee takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_a_bot_took_over_is_not_a_source_of_a_multi_source_recording_or_tee() {
    let mut rig = plain_rig().await;
    rig.warm_up().await;
    let _phones = second_plain_call(&rig.engine, "taken-multi-second").await;
    // A tee holds the plain relay, so its takeover runs in the actor.
    let server = tee_server().await;
    let teed = rig
        .engine
        .handle(CLIENT, tee_command(&rig, &server, None))
        .await;
    assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");

    let directory = scratch_directory("taken-multi");
    let recorded = rig
        .engine
        .handle(
            CLIENT,
            multi_source_recording(&rig, &directory, "taken-multi-second"),
        )
        .await;
    match recorded {
        CmdResult::Error { reason } => assert!(reason.contains("taken over"), "{reason}"),
        other => panic!("a multi-source recording is refused, got {other:?}"),
    }
    let second_server = tee_server().await;
    let multi_tee = rig
        .engine
        .handle(
            CLIENT,
            Command::AttachWsTee {
                stream_id: Some("multi".into()),
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                ws_uri: second_server.uri.clone(),
                direction: WsTeeDirection::Caller,
                channels: Some(2),
                sample_rate: Some(8_000),
                additional_sources: vec![siphon_rtp_proto::RecordingSource {
                    call_id: "taken-multi-second".into(),
                    from_tag: "a".into(),
                }],
            },
        )
        .await;
    match multi_tee {
        CmdResult::Error { reason } => assert!(reason.contains("taken over"), "{reason}"),
        other => panic!("a multi-source tee is refused, got {other:?}"),
    }
    assert_eq!(rig.engine.ws_tee_count(), 1, "the first tee only");
    assert_eq!(rig.engine.recording_count(), 0);
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1, "still taken");
    let _ = std::fs::remove_dir_all(&directory);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prompt_playing_on_the_call_is_refused_a_takeover_until_it_is_stopped() {
    let mut rig = plain_rig().await;
    rig.warm_up().await;
    let played = rig
        .engine
        .handle(
            CLIENT,
            Command::PlayMedia {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                source: siphon_rtp_proto::PlayMediaSource::Tone {
                    tone: "440/300".into(),
                },
                repeat_times: None,
                start_pos_ms: None,
                duration_ms: Some(30_000),
                overlay: false,
                gain_decibels: None,
                to_tag: None,
            },
        )
        .await;
    assert!(matches!(played, CmdResult::Ok { .. }), "{played:?}");
    let reason = refusal_of(&rig, rig.call_id).await;
    assert!(reason.contains("ws-takeover-prompt-playing"), "{reason}");
    assert!(!rig.engine.media.is_split_marked(rig.call_id), "untouched");
    assert_eq!(rig.engine.ws_actor_takeover_count(), 0);

    let stopped = rig
        .engine
        .handle(
            CLIENT,
            Command::StopMedia {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                play_id: None,
            },
        )
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(
        matches!(attached, CmdResult::Ok { .. }),
        "after the prompt: {attached:?}"
    );
    // A prompt that finished long ago (the MediaOp hold stays) is no reason to refuse.
    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_whose_parties_number_a_format_differently_is_refused_a_takeover_by_name() {
    let mut rig = plain_rig().await;
    rig.warm_up().await;
    rig.engine
        .calls
        .get_mut(rig.call_id)
        .expect("call")
        .promotion_reasons
        .insert(PromotionReason::PayloadTypeMap);
    let reason = refusal_of(&rig, rig.call_id).await;
    assert!(reason.contains("ws-takeover-payload-type-map"), "{reason}");
    assert!(!rig.engine.media.is_split_marked(rig.call_id), "untouched");
    assert_eq!(rig.engine.ws_actor_takeover_count(), 0);
}

// ---- a tee that registers while a takeover is on its way ---------------------------------------------

/// [`tee_server`] whose WebSocket handshake waits for `release`: the tee's dial hangs until then.
async fn slow_tee_server(release: Arc<tokio::sync::Notify>) -> TeeServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tee server");
    let uri = format!("ws://{}/tee", listener.local_addr().expect("addr"));
    let seen = Arc::new(StdMutex::new(Vec::new()));
    let task_seen = seen.clone();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        release.notified().await;
        let socket = tokio_tungstenite::accept_async(stream)
            .await
            .expect("handshake");
        let (_sink, mut source) = socket.split();
        while let Some(Ok(message)) = source.next().await {
            task_seen
                .lock()
                .expect("seen")
                .push((std::time::Instant::now(), message));
        }
    });
    TeeServer { uri, seen }
}

/// Phones that talk until `stop`: A with its tone, B (the parked party) with [`PARKED_TONE`].
pub(super) async fn pump_phones(
    a: &mut Phone,
    b: &mut Phone,
    stop: &std::sync::atomic::AtomicBool,
    frame: &mut usize,
) {
    while !stop.load(std::sync::atomic::Ordering::Acquire) {
        send_tone(a, A_TONE, *frame).await;
        send_tone(b, PARKED_TONE, *frame).await;
        *frame += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = a.listen(Duration::from_millis(4)).await;
        let _ = b.listen(Duration::from_millis(4)).await;
    }
}

/// Where a tee starts relative to a takeover's marking and reading of the call's tees.
#[derive(Clone, Copy, Debug)]
enum TeeStarts {
    /// The tee is registered before the takeover begins.
    BeforeTheMark,
    /// The tee dials and registers after the takeover marked the call, before it read the tees.
    BetweenMarkAndRead,
    /// The tee's dial is still pending while the takeover marks, reads and finishes.
    AfterTheRead,
}

/// A tee that starts at `when` never carries the parked party's voice on its callee channel while
/// the party is taken, from its first frame: the bot is there, or nothing.
async fn tee_starting_around_a_takeover(mut rig: Rig, when: TeeStarts) {
    rig.warm_up().await;
    let mut frame = 0usize;
    let release = Arc::new(tokio::sync::Notify::new());
    let server = match when {
        TeeStarts::AfterTheRead => slow_tee_server(release.clone()).await,
        _ => tee_server().await,
    };
    // A call a tee already holds is taken over on the actor, the path under test (a plain relay with
    // nothing on it is taken over in the registry, with no actor and no tees to read).
    let holding = tee_server().await;
    let held = rig
        .engine
        .handle(CLIENT, tee_command(&rig, &holding, Some("holding")))
        .await;
    assert!(matches!(held, CmdResult::Ok { .. }), "{held:?}");
    let bot = mono_bot().await;
    let attach = attach_command(&rig, &bot);
    let tee = tee_command(&rig, &server, Some("second"));
    let stop = std::sync::atomic::AtomicBool::new(false);
    let reached = Arc::new(tokio::sync::Notify::new());
    let proceed = Arc::new(tokio::sync::Notify::new());
    if matches!(when, TeeStarts::BetweenMarkAndRead) {
        *rig.engine.takeover_hooks.marked.lock().expect("hook") =
            Some((reached.clone(), proceed.clone()));
    }
    let engine = &rig.engine;
    let (pumped, (teed, taken)) = {
        let (a, b) = (&mut rig.a, &mut rig.b);
        let pump = pump_phones(a, b, &stop, &mut frame);
        let scenario = Box::pin(async {
            let outcome = match when {
                TeeStarts::BeforeTheMark => {
                    let teed = Box::pin(engine.handle(CLIENT, tee.clone())).await;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let taken = Box::pin(engine.handle(CLIENT, attach.clone())).await;
                    (teed, taken)
                }
                TeeStarts::BetweenMarkAndRead => {
                    let takeover = Box::pin(engine.handle(CLIENT, attach.clone()));
                    let tee_while_paused = async {
                        tokio::time::timeout(Duration::from_secs(20), reached.notified())
                            .await
                            .expect("the takeover reached its mark");
                        let teed = Box::pin(engine.handle(CLIENT, tee.clone())).await;
                        // The takeover stays parked while the tee streams from the isolated
                        // call: its callee channel must not carry the parked party meanwhile.
                        tokio::time::sleep(Duration::from_millis(400)).await;
                        proceed.notify_one();
                        teed
                    };
                    let (taken, teed) = tokio::join!(takeover, tee_while_paused);
                    (teed, taken)
                }
                TeeStarts::AfterTheRead => {
                    let teeing = Box::pin(engine.handle(CLIENT, tee.clone()));
                    let taking = async {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        let taken = Box::pin(engine.handle(CLIENT, attach.clone())).await;
                        release.notify_one();
                        taken
                    };
                    let (teed, taken) = tokio::join!(teeing, taking);
                    (teed, taken)
                }
            };
            // Let the taken party listen to the bot with the tee on it for a while.
            tokio::time::sleep(Duration::from_millis(600)).await;
            stop.store(true, std::sync::atomic::Ordering::Release);
            outcome
        });
        let scenario = async {
            tokio::time::timeout(Duration::from_secs(60), scenario)
                .await
                .expect("the scenario finished")
        };
        let (_, outcome) = tokio::join!(pump, scenario);
        ((), outcome)
    };
    let () = pumped;
    assert!(matches!(teed, CmdResult::Ok { .. }), "{when:?}: {teed:?}");
    assert!(matches!(taken, CmdResult::Ok { .. }), "{when:?}: {taken:?}");
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1, "{when:?}");
    wait_for("the tee to stream", || server.frame_count() >= 4).await;
    // The takeover is still on: everything the tee carried so far was carried while the party was
    // taken (or before the takeover, for a tee that came first, where the parked party is heard).
    let heard = server.channel(1, 0);
    let (runs, _) = tone_runs_of(&heard, &ALL_TONES);
    if matches!(when, TeeStarts::BeforeTheMark) {
        assert_eq!(
            runs.last().copied(),
            Some(TO_A_TONE),
            "{when:?}: the bot ends up on the callee channel: {runs:?}"
        );
        assert!(
            !runs[runs.iter().position(|tone| *tone == TO_A_TONE).unwrap_or(0)..]
                .contains(&PARKED_TONE)
        );
    } else {
        assert!(
            !runs.contains(&PARKED_TONE),
            "{when:?}: the parked party reached the tee's callee channel: {runs:?}"
        );
        assert_eq!(
            runs,
            vec![TO_A_TONE],
            "{when:?}: the bot from the first frame"
        );
    }
    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    assert!(rig.engine.pending_tees.is_empty(), "{when:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tee_registered_before_a_takeover_stops_carrying_the_parked_party_when_it_begins() {
    Box::pin(tee_starting_around_a_takeover(
        plain_rig().await,
        TeeStarts::BeforeTheMark,
    ))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tee_registered_between_the_mark_and_the_read_of_a_takeover_never_carries_the_parked_party(
) {
    Box::pin(tee_starting_around_a_takeover(
        plain_rig().await,
        TeeStarts::BetweenMarkAndRead,
    ))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tee_registered_after_a_takeover_read_the_tees_never_carries_the_parked_party() {
    Box::pin(tee_starting_around_a_takeover(
        plain_rig().await,
        TeeStarts::AfterTheRead,
    ))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_tee_registered_between_the_mark_and_the_read_never_carries_the_parked_party() {
    Box::pin(tee_starting_around_a_takeover(
        srtp_rig().await,
        TeeStarts::BetweenMarkAndRead,
    ))
    .await;
}

/// A tee that cannot be given the takeover's view is refused, not left on the parked party: here
/// the call is marked for a takeover but has no actor to confirm the sink.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tee_whose_takeover_view_is_not_confirmed_is_refused_and_leaves_nothing_behind() {
    let mut rig = plain_rig().await;
    rig.warm_up().await;
    rig.engine.media.mark_split(rig.call_id);
    rig.engine.media.ensure_takeover_view(rig.call_id, true);
    let server = tee_server().await;
    match rig
        .engine
        .handle(CLIENT, tee_command(&rig, &server, None))
        .await
    {
        CmdResult::Error { reason } => {
            assert!(reason.contains("cannot be given its view"), "{reason}");
        }
        other => panic!("an unconfirmed view refuses the tee, got {other:?}"),
    }
    assert_eq!(rig.engine.ws_tee_count(), 0);
    assert!(rig.engine.pending_tees.is_empty(), "no pending record left");
    assert_eq!(server.controls("start"), 0, "the tee never started");
    rig.engine.media.unmark_split(rig.call_id);
}

/// An actor that has stopped reading never holds a takeover attach: the question whether a prompt
/// plays is bounded with its send, so the attach is refused (the call is not assumed silent) within
/// the bound, again and again, and the call's lane stays free.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_takeover_of_a_call_whose_actor_stopped_reading_is_refused_within_the_bound_every_time() {
    let mut rig = plain_rig().await;
    rig.warm_up().await;
    let holding = tee_server().await;
    let held = Box::pin(
        rig.engine
            .handle(CLIENT, tee_command(&rig, &holding, Some("holding"))),
    )
    .await;
    assert!(matches!(held, CmdResult::Ok { .. }), "{held:?}");
    let bot = mono_bot().await;
    let attach = attach_command(&rig, &bot);
    let (real, _unread) = rig
        .engine
        .media
        .wedge_mailbox(rig.call_id)
        .expect("an actor");
    for round in 0..2 {
        let refused = tokio::time::timeout(
            Duration::from_secs(10),
            Box::pin(rig.engine.handle(CLIENT, attach.clone())),
        )
        .await
        .unwrap_or_else(|_| panic!("round {round}: the attach hung on a stalled actor"));
        match refused {
            CmdResult::Error { reason } => {
                assert!(reason.contains("ws-takeover-prompt-playing"), "{reason}");
            }
            other => panic!("round {round}: a stalled actor refuses the attach, got {other:?}"),
        }
    }
    assert_eq!(rig.engine.ws_actor_takeover_count(), 0);
    rig.engine.media.unwedge_mailbox(rig.call_id, real);
}

/// A sink the actor confirms but does not adopt (the takeover it was issued under is not the one the
/// actor is isolated under) leaves the tee's fork on the other party's voice: the tee is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tee_whose_takeover_view_the_actor_does_not_adopt_is_refused() {
    let mut rig = plain_rig().await;
    rig.warm_up().await;
    let holding = tee_server().await;
    let held = Box::pin(
        rig.engine
            .handle(CLIENT, tee_command(&rig, &holding, Some("holding"))),
    )
    .await;
    assert!(matches!(held, CmdResult::Ok { .. }), "{held:?}");
    // The call is marked as a takeover, but its actor was never isolated under that mark.
    rig.engine.media.mark_split(rig.call_id);
    rig.engine.media.ensure_takeover_view(rig.call_id, true);
    let server = tee_server().await;
    match Box::pin(
        rig.engine
            .handle(CLIENT, tee_command(&rig, &server, Some("second"))),
    )
    .await
    {
        CmdResult::Error { reason } => {
            assert!(reason.contains("the takeover is not current"), "{reason}");
        }
        other => panic!("an unadopted view refuses the tee, got {other:?}"),
    }
    assert_eq!(rig.engine.ws_tee_count(), 1, "only the holding tee");
    assert!(rig.engine.pending_tees.is_empty());
    rig.engine.media.unmark_split(rig.call_id);
}

/// A call id that is not marked never gets a takeover view (nothing would clear it).
#[tokio::test]
async fn a_takeover_view_is_only_kept_for_a_marked_call() {
    let rig = plain_rig().await;
    rig.engine.media.ensure_takeover_view("never-marked", true);
    assert!(!rig.engine.media.has_takeover_view("never-marked"));
}
