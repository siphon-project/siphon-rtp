#![cfg(test)]

//! What a call has attached rides a join: a decoded recording and a DTMF block keep running on the
//! same file or actor state across the join, while the calls are joined and after they are unjoined,
//! on the host and on the lender alike, and each can be asked for and stopped while joined. (A pcap
//! recording is refused by name; tees, subscriptions and a two-party host's recording are in
//! `join_leg_taps`, a pcap capture in `join_leg_capture`.)

use super::dtls_sdes_transcrypt::on_big_stack;
use super::join_leg::{
    join_command, rig, two_leg_rig, two_leg_rig_with_events, two_leg_sdes_rig, unjoin_command,
    HostKeying, Rig, BROWSER_CALL, BROWSER_TAG, CALLEE_TAG, CALLER_CALL, CALLER_TAG,
};
use super::join_leg_commit::{join_at, with_x3_config};
use super::*;
use crate::engine::join_leg::JoinPoint;
use siphon_rtp_proto::{RecordingChannels, RecordingDirection, RecordingEndReason};

/// A decoded stereo recording of both directions on `call_id`, into `directory`.
pub(super) fn start_wav(
    call_id: &str,
    tag: &str,
    directory: &std::path::Path,
    format: RecordingFormat,
) -> Command {
    Command::StartRecording {
        call_id: call_id.into(),
        from_tag: tag.into(),
        recording_dir: None,
        format: Some(format),
        direction: Some(RecordingDirection::Both),
        channels: Some(RecordingChannels::Stereo),
        max_duration_ms: None,
        silence_ms: None,
        path: Some(
            directory
                .join(format!("{call_id}.{}", extension_of(format)))
                .to_string_lossy()
                .into_owned(),
        ),
        bitrate_bps: None,
        additional_sources: Vec::new(),
    }
}

fn extension_of(format: RecordingFormat) -> &'static str {
    match format {
        RecordingFormat::OggOpus => "opus",
        _ => "wav",
    }
}

pub(super) fn stop_recording(call_id: &str, tag: &str, recording_id: Option<&str>) -> Command {
    Command::StopRecording {
        call_id: call_id.into(),
        from_tag: tag.into(),
        recording_id: recording_id.map(str::to_string),
    }
}

pub(super) async fn started(rig: &Rig, command: Command) -> String {
    match rig.engine.handle(CLIENT, command).await {
        CmdResult::Ok {
            recording_id: Some(id),
            ..
        } => id,
        other => panic!("the recording starts, got {other:?}"),
    }
}

/// Every `recording_finished` the owner has been sent so far: call, recording, path, reason.
pub(super) fn finished(rig: &mut Rig) -> Vec<(String, String, Option<String>, RecordingEndReason)> {
    rig.events_of()
        .into_iter()
        .filter_map(|event| match event {
            Event::RecordingFinished {
                call_id,
                recording_id,
                path,
                reason,
                ..
            } => Some((call_id, recording_id, path, reason)),
            _ => None,
        })
        .collect()
}

/// A WAV file's channel count, sample rate and interleaved samples.
fn read_wav(path: &str) -> (u16, u32, Vec<i16>) {
    let bytes = std::fs::read(path).expect("read wav");
    assert_eq!(&bytes[0..4], b"RIFF");
    let channels = u16::from_le_bytes([bytes[22], bytes[23]]);
    let rate = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
    let mut offset = 12;
    while offset + 8 <= bytes.len() {
        let id = &bytes[offset..offset + 4];
        let length = u32::from_le_bytes([
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]) as usize;
        if id == b"data" {
            let data = &bytes[offset + 8..(offset + 8 + length).min(bytes.len())];
            let samples = data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| i16::from_le_bytes(*pair))
                .collect();
            return (channels, rate, samples);
        }
        offset += 8 + length;
    }
    panic!("no data chunk in {path}");
}

/// Per 20 ms window of an interleaved stereo file at `rate`: whether (left, right) holds loud audio.
fn loud_windows(samples: &[i16], rate: u32) -> Vec<(bool, bool)> {
    let window = (rate / 50) as usize;
    samples
        .chunks_exact(window * 2)
        .map(|window_samples| {
            let (mut left, mut right) = (0i64, 0i64);
            for pair in window_samples.as_chunks::<2>().0 {
                left += i64::from(pair[0]).abs();
                right += i64::from(pair[1]).abs();
            }
            let mean = |sum: i64| sum / i64::try_from(window).unwrap_or(1);
            (mean(left) > 1500, mean(right) > 1500)
        })
        .collect()
}

/// The recording's stereo file, after it was stopped: whether each 20 ms window of each channel is
/// loud, in order, read at the file's own rate.
pub(super) fn file_windows(path: &str) -> Vec<(bool, bool)> {
    let (channels, rate, samples) = read_wav(path);
    assert_eq!(channels, 2, "one stereo file");
    loud_windows(&samples, rate)
}

pub(super) async fn unjoin_ok(rig: &Rig) {
    let unjoined = rig.engine.handle(CLIENT, unjoin_command()).await;
    assert!(matches!(unjoined, CmdResult::Ok { .. }), "{unjoined:?}");
}

/// A recording that stopped: its call, the file and why, asserting it ended once.
pub(super) async fn stopped_file(rig: &mut Rig, call_id: &str, tag: &str, id: &str) -> String {
    let stopped = rig
        .engine
        .handle(CLIENT, stop_recording(call_id, tag, Some(id)))
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let ended = finished(rig);
    assert_eq!(ended.len(), 1, "one recording, ended once: {ended:?}");
    assert_eq!(ended[0].1, id);
    assert_eq!(ended[0].3, RecordingEndReason::Stopped);
    ended[0].2.clone().expect("the finished file")
}

// ---- the conversation every recording test replays ----

/// Frames of each phase of the conversation, 20 ms each.
pub(super) const BEFORE: u16 = 40;
pub(super) const SOLO: u16 = 25;
pub(super) const AFTER: u16 = 40;
/// What the file may differ from what was sent, in 20 ms windows.
pub(super) const TOLERANCE: usize = 3;

/// The recorded call's party speaks alone.
pub(super) async fn solo(rig: &mut Rig, own_is_host: bool, first: u16, count: u16) {
    if own_is_host {
        rig.caller_sends(first, count).await;
    } else {
        rig.browser_sends(first, count).await;
    }
}

/// One party's frames of the conversation: `own_is_host` is whose call is recorded. Before the join
/// and after the unjoin only the recorded call's party speaks; while joined the host speaks alone,
/// then the browser alone, then both, every tick carrying a frame from each party (silence when it
/// does not speak, as a live party sends), so the file is one window per frame
/// sent.
pub(super) async fn converse(rig: &mut Rig, own_is_host: bool) {
    solo(rig, own_is_host, 0, BEFORE).await;
    rig.join_ok().await;
    rig.events_of();
    rig.both_send((1000, 1000), SOLO, (true, false)).await;
    rig.both_send((2000, 2000), SOLO, (false, true)).await;
    rig.both_send((3000, 3000), SOLO, (true, true)).await;
    unjoin_ok(rig).await;
    solo(rig, own_is_host, 5000, AFTER).await;
}

/// The file as runs of windows: `L` the recorded party's own voice alone, `R` what it heard alone,
/// `B` both, `.` neither, each with its length.
pub(super) fn runs(windows: &[(bool, bool)]) -> Vec<(char, usize)> {
    let mut runs: Vec<(char, usize)> = Vec::new();
    for window in windows {
        let symbol = match window {
            (true, true) => 'B',
            (true, false) => 'L',
            (false, true) => 'R',
            (false, false) => '.',
        };
        match runs.last_mut() {
            Some((last, length)) if *last == symbol => *length += 1,
            _ => runs.push((symbol, 1)),
        }
    }
    runs
}

/// The voice runs of a file, silence dropped and runs of one voice either side of it merged: silence
/// between two runs of one voice is the join, not a break of it.
pub(super) fn voice_runs(windows: &[(bool, bool)]) -> Vec<(char, usize)> {
    let mut voice: Vec<(char, usize)> = Vec::new();
    for (symbol, length) in runs(windows)
        .into_iter()
        .filter(|(symbol, _)| *symbol != '.')
    {
        match voice.last_mut() {
            Some((last, total)) if *last == symbol => *total += length,
            _ => voice.push((symbol, length)),
        }
    }
    voice
}

/// The file's voice runs are `expected`, each as long as what was sent within [`TOLERANCE`] windows.
pub(super) fn assert_voice(windows: &[(bool, bool)], expected: &[(char, usize)], name: &str) {
    let voice = voice_runs(windows);
    assert!(
        voice.len() == expected.len()
            && voice.iter().zip(expected).all(|(found, wanted)| {
                found.0 == wanted.0 && found.1.abs_diff(wanted.1) <= TOLERANCE
            }),
        "{name}: the file is {voice:?}, expected {expected:?} (all runs: {:?})",
        runs(windows)
    );
}

/// What the recorded call's file holds, window for window with what was sent. The left channel is
/// the recorded party's own voice, the right what it heard (the other call's party while joined,
/// nothing before the join and after the unjoin). Silence between the runs is the time the join and
/// the unjoin take, which is paced by the wall clock and so not bounded here; every voice run is as long as what was sent, within
/// [`TOLERANCE`] windows, and no voice is on the other channel.
fn assert_conversation(windows: &[(bool, bool)], own_is_host: bool) {
    let (before, solo, after) = (usize::from(BEFORE), usize::from(SOLO), usize::from(AFTER));
    // The host speaks alone, the browser alone, then both, between the join and the unjoin.
    let expected: Vec<(char, usize)> = if own_is_host {
        vec![('L', before + solo), ('R', solo), ('B', solo), ('L', after)]
    } else {
        vec![
            ('L', before),
            ('R', solo),
            ('L', solo),
            ('B', solo),
            ('L', after),
        ]
    };
    assert_voice(windows, &expected, "the conversation");
}

/// A decoded recording of the host, started before the join, is one file across the join, while
/// joined and after the unjoin, window for window with what was sent.
#[test]
fn a_recording_of_the_host_is_one_file_across_the_join_and_the_unjoin() {
    on_big_stack(async {
        for keying in super::join_leg::PLAIN_AND_DTLS {
            let mut rig = rig(keying).await;
            let directory = tempfile::tempdir().expect("tempdir");
            let id = started(
                &rig,
                start_wav(
                    CALLER_CALL,
                    CALLER_TAG,
                    directory.path(),
                    RecordingFormat::Wav,
                ),
            )
            .await;
            converse(&mut rig, true).await;
            let path = stopped_file(&mut rig, CALLER_CALL, CALLER_TAG, &id).await;
            assert_conversation(&file_windows(&path), true);
        }
    });
}

/// The lender's own recording, the same way: the browser's voice on the left, the host it heard
/// while joined on the right.
#[test]
fn a_recording_of_the_lender_is_one_file_across_the_join_and_the_unjoin() {
    on_big_stack(async {
        for keying in super::join_leg::PLAIN_AND_DTLS {
            let mut rig = rig(keying).await;
            let directory = tempfile::tempdir().expect("tempdir");
            let id = started(
                &rig,
                start_wav(
                    BROWSER_CALL,
                    BROWSER_TAG,
                    directory.path(),
                    RecordingFormat::Wav,
                ),
            )
            .await;
            converse(&mut rig, false).await;
            let path = stopped_file(&mut rig, BROWSER_CALL, BROWSER_TAG, &id).await;
            assert_conversation(&file_windows(&path), false);
        }
    });
}

/// The packets of an Ogg stream (RFC 3533 section 6: page header, segment table, laced packets) as
/// their sizes, and the granule position of the last page.
fn ogg_packets(bytes: &[u8]) -> (Vec<usize>, u64) {
    let (mut sizes, mut granule, mut offset, mut open) = (Vec::new(), 0u64, 0usize, 0usize);
    while offset + 27 <= bytes.len() {
        assert_eq!(&bytes[offset..offset + 4], b"OggS", "a page at {offset}");
        granule = u64::from_le_bytes(bytes[offset + 6..offset + 14].try_into().expect("granule"));
        let segments = usize::from(bytes[offset + 26]);
        let table = &bytes[offset + 27..offset + 27 + segments];
        for lacing in table {
            open += usize::from(*lacing);
            if *lacing < 255 {
                sizes.push(open);
                open = 0;
            }
        }
        offset += 27
            + segments
            + table
                .iter()
                .map(|lacing| usize::from(*lacing))
                .sum::<usize>();
    }
    (sizes, granule)
}

/// An Ogg Opus recording is carried the same way: one file, finished once, one Opus frame per 20 ms
/// sent (the content of each channel is the WAV tests' to prove, the encoder is the same either way).
#[test]
fn an_ogg_opus_recording_is_one_file_across_the_join_and_the_unjoin() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        let directory = tempfile::tempdir().expect("tempdir");
        let id = started(
            &rig,
            start_wav(
                CALLER_CALL,
                CALLER_TAG,
                directory.path(),
                RecordingFormat::OggOpus,
            ),
        )
        .await;
        converse(&mut rig, true).await;
        let path = stopped_file(&mut rig, CALLER_CALL, CALLER_TAG, &id).await;
        assert!(path.ends_with(".opus"), "{path}");
        let bytes = std::fs::read(&path).expect("read opus");
        assert_eq!(&bytes[0..4], b"OggS", "an Ogg stream");
        let (sizes, granule) = ogg_packets(&bytes);
        // The identification and comment headers, then one packet per 20 ms.
        let frames = sizes.len() - 2;
        let sent = usize::from(BEFORE + 3 * SOLO + AFTER);
        // The join and the unjoin take at most 160 ms each, which the file keeps as silence.
        assert!(
            frames >= sent - TOLERANCE && frames <= sent + 16,
            "one frame per 20 ms sent: {frames} of {sent}"
        );
        // The last page's granule position counts the 48 kHz samples written (RFC 7845 section 4).
        let written = usize::try_from(granule).expect("granule") / 960;
        assert!(
            written.abs_diff(frames) <= 4,
            "the stream's length is its frames': {written} of {frames}"
        );
    });
}

/// A recording asked for while the calls are joined lands on the host's relay with each party in its
/// own channel, on either call, and stopping it while joined ends the file.
#[test]
fn a_recording_started_and_stopped_while_joined_records_each_party() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let directory = tempfile::tempdir().expect("tempdir");
        for (call_id, tag, first) in [
            (CALLER_CALL, CALLER_TAG, 0u16),
            (BROWSER_CALL, BROWSER_TAG, 400),
        ] {
            let id = started(
                &rig,
                start_wav(call_id, tag, directory.path(), RecordingFormat::Wav),
            )
            .await;
            rig.both_send((first, first), 50, (true, true)).await;
            rig.events_of();
            let path = stopped_file(&mut rig, call_id, tag, &id).await;
            // Each party on its own channel, window for window with what was sent.
            assert_voice(&file_windows(&path), &[('B', 50)], call_id);
            assert!(
                rig.engine.recordings.is_empty(),
                "{call_id}: nothing is left recording"
            );
        }
        // The calls are still joined and carry audio after both recordings stopped.
        assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
        rig.browser_sends(900, 25).await;
        assert!(rig.caller_hears_loud(Duration::from_millis(500)).await);
    });
}

/// A recording asked for on a joined call whose file takes a while to open (a named pipe nobody
/// reads yet) while the join is force-ended by the other call's delete: the recording is refused
/// once the file opens, and leaves no file and no recording.
#[test]
fn a_recording_started_as_its_join_is_force_ended_is_refused_and_leaves_no_file() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let directory = tempfile::tempdir().expect("tempdir");
        let command = start_wav(
            CALLER_CALL,
            CALLER_TAG,
            directory.path(),
            RecordingFormat::Wav,
        );
        let Command::StartRecording {
            path: Some(path), ..
        } = &command
        else {
            panic!("a start with a path");
        };
        let path = std::path::PathBuf::from(path);
        let made = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .expect("mkfifo");
        assert!(made.success());
        let driver = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            rig.engine
                .handle(
                    CLIENT,
                    Command::Delete {
                        call_id: BROWSER_CALL.into(),
                        from_tag: BROWSER_TAG.into(),
                        to_tag: None,
                    },
                )
                .await;
            // The writer's open finishes once somebody reads.
            let fifo = path.clone();
            let _ = tokio::task::spawn_blocking(move || std::fs::File::open(fifo)).await;
        };
        let (answer, ()) = tokio::join!(rig.engine.handle(CLIENT, command), driver);
        assert!(
            matches!(&answer, CmdResult::Error { reason } if reason.contains("join ended")),
            "{answer:?}"
        );
        assert!(!path.exists(), "no file is left");
        assert!(rig.engine.recordings.is_empty());
        assert!(rig.engine.joins.is_empty());
    });
}

/// A `stop_recording` and an `unjoin_leg` that arrive together, in either order: the recording ends
/// once, as stopped, with its file (a stop that meets the unjoin is refused `call-joined` and asked
/// again; an unjoin that meets the stop answers busy and is asked again), and no sink, route or hold
/// is left behind.
#[test]
fn a_stop_recording_racing_an_unjoin_ends_the_recording_once_and_leaves_nothing_behind() {
    on_big_stack(async {
        for stop_first in [true, false] {
            let mut rig = rig(HostKeying::Plain).await;
            rig.join_ok().await;
            let directory = tempfile::tempdir().expect("tempdir");
            let id = started(
                &rig,
                start_wav(
                    CALLER_CALL,
                    CALLER_TAG,
                    directory.path(),
                    RecordingFormat::Wav,
                ),
            )
            .await;
            rig.both_send((0, 0), 25, (true, true)).await;
            rig.events_of();
            let stop = rig
                .engine
                .handle(CLIENT, stop_recording(CALLER_CALL, CALLER_TAG, Some(&id)));
            let unjoin = rig.engine.handle(CLIENT, unjoin_command());
            let (stopped, unjoined) = if stop_first {
                tokio::join!(stop, unjoin)
            } else {
                let (unjoined, stopped) = tokio::join!(unjoin, stop);
                (stopped, unjoined)
            };
            let mut retry_stop = false;
            match stopped {
                CmdResult::Ok { .. } => {}
                // The unjoin took the pair first: the stop is refused, whole, and asked again.
                CmdResult::Error { reason } => {
                    assert!(reason.contains("call-joined"), "{reason}");
                    retry_stop = true;
                }
                other => panic!("{other:?}"),
            }
            match unjoined {
                CmdResult::Ok { .. } => {}
                CmdResult::Error { reason } => {
                    assert!(reason.contains("join-leg-busy"), "{reason}");
                    unjoin_ok(&rig).await;
                }
                other => panic!("{other:?}"),
            }
            if retry_stop {
                let stopped = rig
                    .engine
                    .handle(CLIENT, stop_recording(CALLER_CALL, CALLER_TAG, Some(&id)))
                    .await;
                assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
            }
            let ended = finished(&mut rig);
            assert_eq!(ended.len(), 1, "stop_first={stop_first}: {ended:?}");
            assert_eq!(ended[0].3, RecordingEndReason::Stopped);
            let path = ended[0].2.clone().expect("the finished file");
            assert!(!file_windows(&path).is_empty());
            assert!(rig.engine.recordings.is_empty());
            assert!(rig.engine.joins.is_empty());
            assert!(!rig.engine.media().is_routed_joined(CALLER_CALL));
            assert!(!rig
                .engine
                .calls
                .get(CALLER_CALL)
                .expect("host")
                .promotion_reasons
                .contains(&PromotionReason::AudioRecording));
            assert_eq!(rig.kinds(), (PipelineKind::Media, PipelineKind::Media));
        }
    });
}

/// A recording started while joined goes on after the unjoin, in the same file, on the restored call.
#[test]
fn a_recording_started_while_joined_goes_on_after_the_unjoin() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let directory = tempfile::tempdir().expect("tempdir");
        let id = started(
            &rig,
            start_wav(
                BROWSER_CALL,
                BROWSER_TAG,
                directory.path(),
                RecordingFormat::Wav,
            ),
        )
        .await;
        rig.both_send((100, 100), 40, (true, true)).await;
        unjoin_ok(&rig).await;
        rig.browser_sends(200, 40).await;
        let path = stopped_file(&mut rig, BROWSER_CALL, BROWSER_TAG, &id).await;
        assert_voice(
            &file_windows(&path),
            &[('B', 40), ('L', 40)],
            "started while joined",
        );
    });
}

/// A join refused for something it cannot carry leaves the recording writing the same file.
#[test]
fn a_refused_join_leaves_a_recording_writing_the_same_file() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        let directory = tempfile::tempdir().expect("tempdir");
        let id = started(
            &rig,
            start_wav(
                CALLER_CALL,
                CALLER_TAG,
                directory.path(),
                RecordingFormat::Wav,
            ),
        )
        .await;
        rig.caller_sends(0, 25).await;
        // Echo mode on the lender is not carried: the join is refused by name.
        let echo = rig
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
        assert!(matches!(echo, CmdResult::Ok { .. }), "{echo:?}");
        let refused = rig.engine.handle(CLIENT, join_command()).await;
        assert!(
            matches!(&refused, CmdResult::Error { reason } if reason.contains("join-leg-attachment")),
            "{refused:?}"
        );
        rig.caller_sends(100, 25).await;
        rig.events_of();
        let path = stopped_file(&mut rig, CALLER_CALL, CALLER_TAG, &id).await;
        let windows = file_windows(&path);
        assert_voice(&windows, &[('L', 50)], "before and after the refusal");
    });
}

/// A recording that taps a secure bridge sits on the bridge, which the join replaces: refused by
/// name with the recording untouched.
#[test]
fn a_recording_on_a_secure_bridge_is_refused_by_name_and_goes_on() {
    on_big_stack(async {
        let mut rig = two_leg_sdes_rig().await;
        let directory = tempfile::tempdir().expect("tempdir");
        let id = started(
            &rig,
            start_wav(
                CALLER_CALL,
                CALLER_TAG,
                directory.path(),
                RecordingFormat::Wav,
            ),
        )
        .await;
        let refused = rig.engine.handle(CLIENT, join_command()).await;
        assert!(
            matches!(&refused, CmdResult::Error { reason }
                if reason.contains("join-leg-attachment") && reason.contains("secure bridge")),
            "{refused:?}"
        );
        assert!(rig.engine.recordings.contains_key(&id));
        rig.events_of();
        let _ = stopped_file(&mut rig, CALLER_CALL, CALLER_TAG, &id).await;
    });
}

/// What is not carried stays what it was: a pcap recording is refused at the join, and refused
/// `call-joined` while joined, with nothing started.
#[test]
fn a_pcap_recording_is_still_refused_at_the_join_and_while_joined() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        let directory = tempfile::tempdir().expect("tempdir");
        let pcap = |call_id: &str, tag: &str| Command::StartRecording {
            call_id: call_id.into(),
            from_tag: tag.into(),
            recording_dir: Some(directory.path().to_string_lossy().into_owned()),
            format: Some(RecordingFormat::Pcap),
            direction: None,
            channels: None,
            max_duration_ms: None,
            silence_ms: None,
            path: None,
            bitrate_bps: None,
            additional_sources: Vec::new(),
        };
        let started = rig
            .engine
            .handle(CLIENT, pcap(CALLER_CALL, CALLER_TAG))
            .await;
        assert!(matches!(started, CmdResult::Ok { .. }), "{started:?}");
        let refused = rig.engine.handle(CLIENT, join_command()).await;
        assert!(
            matches!(&refused, CmdResult::Error { reason } if reason.contains("join-leg-attachment")),
            "{refused:?}"
        );
        rig.engine
            .handle(
                CLIENT,
                Command::StopRecording {
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLER_TAG.into(),
                    recording_id: None,
                },
            )
            .await;
        rig.join_ok().await;
        for (call_id, tag) in [(CALLER_CALL, CALLER_TAG), (BROWSER_CALL, BROWSER_TAG)] {
            let refused = rig.engine.handle(CLIENT, pcap(call_id, tag)).await;
            assert!(
                matches!(&refused, CmdResult::Error { reason } if reason.contains("call-joined")),
                "{call_id}: {refused:?}"
            );
        }
        assert_eq!(
            std::fs::read_dir(directory.path()).expect("dir").count(),
            1,
            "only the capture started before the join left a file"
        );
    });
}

/// Deleting the other call of a join leaves a recording writing the same file; deleting the recorded
/// call ends its recording once.
#[test]
fn a_recording_survives_the_other_call_ending_and_ends_with_its_own() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        let directory = tempfile::tempdir().expect("tempdir");
        let id = started(
            &rig,
            start_wav(
                CALLER_CALL,
                CALLER_TAG,
                directory.path(),
                RecordingFormat::Wav,
            ),
        )
        .await;
        rig.caller_sends(0, 25).await;
        rig.join_ok().await;
        let deleted = rig
            .engine
            .handle(
                CLIENT,
                Command::Delete {
                    call_id: BROWSER_CALL.into(),
                    from_tag: BROWSER_TAG.into(),
                    to_tag: None,
                },
            )
            .await;
        assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
        assert!(rig.engine.joins.is_empty());
        rig.caller_sends(100, 25).await;
        rig.events_of();
        let path = stopped_file(&mut rig, CALLER_CALL, CALLER_TAG, &id).await;
        let windows = file_windows(&path);
        assert_voice(
            &windows,
            &[('L', 50)],
            "before and after the lender was deleted",
        );
    });
}

/// The recorded call deleted while joined: the recording ends once, as the call's end, and the other
/// call goes back to its pipeline.
#[test]
fn deleting_a_recorded_joined_call_ends_its_recording_once() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        let directory = tempfile::tempdir().expect("tempdir");
        let id = started(
            &rig,
            start_wav(
                BROWSER_CALL,
                BROWSER_TAG,
                directory.path(),
                RecordingFormat::Wav,
            ),
        )
        .await;
        rig.browser_sends(0, 25).await;
        rig.join_ok().await;
        rig.browser_sends(100, 10).await;
        rig.events_of();
        rig.engine
            .handle(
                CLIENT,
                Command::Delete {
                    call_id: BROWSER_CALL.into(),
                    from_tag: BROWSER_TAG.into(),
                    to_tag: None,
                },
            )
            .await;
        let ended = finished(&mut rig);
        assert_eq!(ended.len(), 1, "{ended:?}");
        assert_eq!(ended[0].1, id);
        assert_eq!(ended[0].3, RecordingEndReason::CallEnded);
        assert!(rig.engine.recordings.is_empty());
        assert!(rig.engine.joins.is_empty());
    });
}

// ---- the DTMF block ----

/// The block each party has in the relay (or the restored actor), read off the actor itself: the
/// actor is surrendered, which ends it, so this is the last thing a test does with a pipeline.
async fn blocks_in_force(rig: &Rig, call_id: &str) -> [bool; 2] {
    rig.engine
        .media()
        .surrender(call_id)
        .await
        .expect("the call's media actor")
        .dtmf_blocked
}

fn block_dtmf(call_id: &str, tag: &str, blocked: bool) -> Command {
    if blocked {
        Command::BlockDtmf {
            call_id: call_id.into(),
            from_tag: tag.into(),
            to_tag: None,
        }
    } else {
        Command::UnblockDtmf {
            call_id: call_id.into(),
            from_tag: tag.into(),
            to_tag: None,
        }
    }
}

async fn dtmf(rig: &Rig, call_id: &str, tag: &str, blocked: bool) {
    let answered = rig
        .engine
        .handle(CLIENT, block_dtmf(call_id, tag, blocked))
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
}

/// A block of the host's telephone-events, and one of the lender's, stand in the relay from its first
/// packet: the host's is party A's, the lender's party B's.
#[test]
fn a_dtmf_block_on_either_call_stands_in_the_relay() {
    on_big_stack(async {
        for (call_id, tag, expected, keying) in [
            (CALLER_CALL, CALLER_TAG, [true, false], HostKeying::Plain),
            (BROWSER_CALL, BROWSER_TAG, [false, true], HostKeying::Plain),
            (CALLER_CALL, CALLER_TAG, [true, false], HostKeying::Dtls),
            (BROWSER_CALL, BROWSER_TAG, [false, true], HostKeying::Dtls),
        ] {
            let rig = rig(keying).await;
            dtmf(&rig, call_id, tag, true).await;
            rig.join_ok().await;
            assert_eq!(
                blocks_in_force(&rig, CALLER_CALL).await,
                expected,
                "{call_id} {keying:?}"
            );
        }
    });
}

/// A block set while joined reaches the relay, and an unblock while joined clears it.
#[test]
fn a_dtmf_block_is_set_and_cleared_while_joined() {
    on_big_stack(async {
        for keying in super::join_leg::PLAIN_AND_DTLS {
            let rig = rig(keying).await;
            rig.join_ok().await;
            dtmf(&rig, CALLER_CALL, CALLER_TAG, true).await;
            dtmf(&rig, BROWSER_CALL, BROWSER_TAG, true).await;
            assert!(rig
                .engine
                .calls
                .get(CALLER_CALL)
                .expect("host")
                .promotion_reasons
                .contains(&PromotionReason::DtmfBlock));
            dtmf(&rig, BROWSER_CALL, BROWSER_TAG, false).await;
            assert_eq!(
                blocks_in_force(&rig, CALLER_CALL).await,
                [true, false],
                "only the host's stays"
            );
        }
    });
}

/// The block goes back with each call at the unjoin, and a block cleared while joined stays cleared.
#[test]
fn a_dtmf_block_is_back_on_each_call_after_the_unjoin() {
    on_big_stack(async {
        for keying in super::join_leg::PLAIN_AND_DTLS {
            let rig = rig(keying).await;
            dtmf(&rig, BROWSER_CALL, BROWSER_TAG, true).await;
            dtmf(&rig, CALLER_CALL, CALLER_TAG, true).await;
            rig.join_ok().await;
            dtmf(&rig, CALLER_CALL, CALLER_TAG, false).await;
            unjoin_ok(&rig).await;
            assert_eq!(blocks_in_force(&rig, CALLER_CALL).await, [false, false]);
            assert_eq!(blocks_in_force(&rig, BROWSER_CALL).await, [true, false]);
            assert!(rig
                .engine
                .calls
                .get(BROWSER_CALL)
                .expect("lender")
                .promotion_reasons
                .contains(&PromotionReason::DtmfBlock));
        }
    });
}

/// A join refused for something else leaves the block in force on the call's own actor.
#[test]
fn a_refused_join_leaves_a_dtmf_block_in_force() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        dtmf(&rig, CALLER_CALL, CALLER_TAG, true).await;
        rig.engine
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
        let refused = rig.engine.handle(CLIENT, join_command()).await;
        assert!(matches!(&refused, CmdResult::Error { .. }), "{refused:?}");
        assert!(blocks_in_force(&rig, CALLER_CALL).await[0]);
    });
}

// ---- lawful interception ----

fn attach_with_correlation(call_id: &str, byte: u8, correlation_id: u64) -> Command {
    Command::AttachX3 {
        call_id: call_id.into(),
        from_tag: "tag-a".into(),
        delivery: "127.0.0.1:1".into(),
        xid: siphon_rtp_proto::Xid::from_bytes([byte; 16]),
        correlation_id,
        target_leg: siphon_rtp_proto::X3TargetLeg::Caller,
    }
}

/// What a call's delivery has been handed so far.
fn queued(rig: &Rig, call_id: &str) -> u64 {
    rig.engine
        .x3_sessions
        .get(call_id)
        .map(|sessions| sessions.iter().map(|s| s.factory.queued() as u64).sum())
        .unwrap_or(0)
}

/// Each session's Correlation ID and the id of its delivery task, which numbers the PDUs it sends.
fn sessions_of(rig: &Rig, call_id: &str) -> Vec<(u64, tokio::task::Id)> {
    rig.engine
        .x3_sessions
        .get(call_id)
        .map(|sessions| {
            sessions
                .iter()
                .map(|session| (session.correlation_id, session.transport.id()))
                .collect()
        })
        .unwrap_or_default()
}

async fn traffic(rig: &mut Rig, first: u16) {
    rig.caller_sends(first, 10).await;
    rig.browser_sends(first + 50, 10).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
}

/// Each call's delivery is one stream through the whole life of a join: the session, its Correlation
/// ID and its delivery task are the ones the call had before, and packets are handed to it before the
/// join, while joined and after the unjoin. The task numbers what it is handed, so one task that is
/// never replaced is one contiguous sequence.
#[test]
fn an_interception_is_one_delivery_through_the_join_and_the_unjoin() {
    on_big_stack(async {
        for keying in super::join_leg::PLAIN_AND_DTLS {
            let mut rig = rig(keying).await;
            let _config = with_x3_config(&mut rig);
            for (call_id, byte, correlation) in [(CALLER_CALL, 1, 11), (BROWSER_CALL, 2, 22)] {
                let attached = rig
                    .engine
                    .handle(CLIENT, attach_with_correlation(call_id, byte, correlation))
                    .await;
                assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
            }
            let before = (
                sessions_of(&rig, CALLER_CALL),
                sessions_of(&rig, BROWSER_CALL),
            );
            assert_eq!(before.0.len() + before.1.len(), 2);
            traffic(&mut rig, 0).await;
            let mut seen = (queued(&rig, CALLER_CALL), queued(&rig, BROWSER_CALL));
            assert!(seen.0 > 0 && seen.1 > 0, "before the join: {seen:?}");

            rig.join_ok().await;
            traffic(&mut rig, 100).await;
            let now = (queued(&rig, CALLER_CALL), queued(&rig, BROWSER_CALL));
            assert!(now.0 > seen.0 && now.1 > seen.1, "joined: {seen:?} {now:?}");
            seen = now;
            assert_eq!(
                (
                    sessions_of(&rig, CALLER_CALL),
                    sessions_of(&rig, BROWSER_CALL)
                ),
                before,
                "the same sessions, correlations and delivery tasks while joined"
            );

            unjoin_ok(&rig).await;
            traffic(&mut rig, 200).await;
            let now = (queued(&rig, CALLER_CALL), queued(&rig, BROWSER_CALL));
            assert!(
                now.0 > seen.0 && now.1 > seen.1,
                "unjoined: {seen:?} {now:?}"
            );
            assert_eq!(
                (
                    sessions_of(&rig, CALLER_CALL),
                    sessions_of(&rig, BROWSER_CALL)
                ),
                before,
                "the same sessions, correlations and delivery tasks after the unjoin"
            );
            let _ = rig.events_of();
        }
    });
}

/// An interception is never the reason a join is refused, and a join refused for another reason
/// leaves its delivery running on the same session.
#[test]
fn a_refused_join_leaves_an_interception_delivering_on_the_same_session() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        let _config = with_x3_config(&mut rig);
        let attached = rig
            .engine
            .handle(CLIENT, attach_with_correlation(CALLER_CALL, 1, 11))
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        let before = sessions_of(&rig, CALLER_CALL);
        rig.engine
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
        let refused = rig.engine.handle(CLIENT, join_command()).await;
        assert!(
            matches!(&refused, CmdResult::Error { reason }
                if reason.contains("join-leg-attachment") && !reason.contains("intercept")),
            "{refused:?}"
        );
        let seen = queued(&rig, CALLER_CALL);
        rig.caller_sends(0, 10).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(queued(&rig, CALLER_CALL) > seen, "still delivering");
        assert_eq!(sessions_of(&rig, CALLER_CALL), before);
        let _ = rig.events_of();
    });
}

/// An interception asked for while joined, on either call, goes on delivering after the unjoin.
#[test]
fn an_interception_attached_while_joined_goes_on_after_the_unjoin() {
    on_big_stack(async {
        for keying in super::join_leg::PLAIN_AND_DTLS {
            let mut rig = rig(keying).await;
            let _config = with_x3_config(&mut rig);
            rig.join_ok().await;
            for (call_id, byte) in [(CALLER_CALL, 1), (BROWSER_CALL, 2)] {
                let attached = rig
                    .engine
                    .handle(
                        CLIENT,
                        attach_with_correlation(call_id, byte, 30 + u64::from(byte)),
                    )
                    .await;
                assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
            }
            let before = (
                sessions_of(&rig, CALLER_CALL),
                sessions_of(&rig, BROWSER_CALL),
            );
            traffic(&mut rig, 0).await;
            let seen = (queued(&rig, CALLER_CALL), queued(&rig, BROWSER_CALL));
            assert!(seen.0 > 0 && seen.1 > 0, "while joined: {seen:?}");
            unjoin_ok(&rig).await;
            traffic(&mut rig, 100).await;
            let now = (queued(&rig, CALLER_CALL), queued(&rig, BROWSER_CALL));
            assert!(
                now.0 > seen.0 && now.1 > seen.1,
                "after the unjoin: {seen:?} {now:?}"
            );
            assert_eq!(
                (
                    sessions_of(&rig, CALLER_CALL),
                    sessions_of(&rig, BROWSER_CALL)
                ),
                before
            );
            let _ = rig.events_of();
        }
    });
}

/// A join that fails after the commit point puts both calls back with what they carried: the
/// recording goes on in its file and the block stays in force, on each call.
#[test]
fn a_join_that_fails_midway_leaves_the_recordings_and_the_blocks_as_they_were() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        let directory = tempfile::tempdir().expect("tempdir");
        let host = started(
            &rig,
            start_wav(
                CALLER_CALL,
                CALLER_TAG,
                directory.path(),
                RecordingFormat::Wav,
            ),
        )
        .await;
        let lender = started(
            &rig,
            start_wav(
                BROWSER_CALL,
                BROWSER_TAG,
                directory.path(),
                RecordingFormat::Wav,
            ),
        )
        .await;
        dtmf(&rig, CALLER_CALL, CALLER_TAG, true).await;
        dtmf(&rig, BROWSER_CALL, BROWSER_TAG, true).await;
        rig.caller_sends(0, 25).await;
        rig.browser_sends(50, 25).await;
        rig.engine
            .join_retarget_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let failed = rig.engine.handle(CLIENT, join_command()).await;
        assert!(matches!(&failed, CmdResult::Error { .. }), "{failed:?}");
        assert!(rig.engine.joins.is_empty());
        for call_id in [CALLER_CALL, BROWSER_CALL] {
            assert!(
                !rig.engine.media().is_routed_joined(call_id),
                "{call_id} is not routed to a relay that is gone"
            );
        }
        rig.caller_sends(100, 25).await;
        rig.browser_sends(150, 25).await;
        rig.events_of();
        for (call_id, tag, id) in [
            (CALLER_CALL, CALLER_TAG, &host),
            (BROWSER_CALL, BROWSER_TAG, &lender),
        ] {
            let stopped = rig
                .engine
                .handle(CLIENT, stop_recording(call_id, tag, Some(id)))
                .await;
            assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
        }
        let ended = finished(&mut rig);
        assert_eq!(ended.len(), 2, "{ended:?}");
        for (call_id, _, path, reason) in &ended {
            assert_eq!(*reason, RecordingEndReason::Stopped, "{call_id}");
            let windows = file_windows(path.as_deref().expect("file"));
            assert_voice(&windows, &[('L', 50)], call_id);
        }
        assert!(blocks_in_force(&rig, CALLER_CALL).await[0]);
        assert!(blocks_in_force(&rig, BROWSER_CALL).await[0]);
    });
}

/// A two-party host with a DTMF block on each of its legs (and, when `intercepted`, a warrant) whose
/// join fails after the commit point goes back to relaying caller to callee, with the blocks in
/// force, however it fails: an internal fault, or the lender deleted while the join is made. An
/// interception is never what decides the outcome.
#[test]
fn a_two_party_host_with_dtmf_blocks_is_restored_by_a_failed_join() {
    on_big_stack(async {
        for (intercepted, lender_deleted) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let mut rig = two_leg_rig().await;
            let _config = with_x3_config(&mut rig);
            let name = format!("intercepted={intercepted} lender_deleted={lender_deleted}");
            dtmf(&rig, CALLER_CALL, CALLER_TAG, true).await;
            let callee = rig
                .engine
                .handle(
                    CLIENT,
                    Command::BlockDtmf {
                        call_id: CALLER_CALL.into(),
                        from_tag: CALLER_TAG.into(),
                        to_tag: Some(CALLEE_TAG.into()),
                    },
                )
                .await;
            assert!(matches!(callee, CmdResult::Ok { .. }), "{name}: {callee:?}");
            if intercepted {
                let attached = rig
                    .engine
                    .handle(CLIENT, attach_with_correlation(CALLER_CALL, 1, 11))
                    .await;
                assert!(
                    matches!(attached, CmdResult::Ok { .. }),
                    "{name}: {attached:?}"
                );
            }
            let failed = if lender_deleted {
                join_at(&rig, JoinPoint::BeforeRecord, async {
                    rig.engine.calls.remove(BROWSER_CALL);
                })
                .await
            } else {
                rig.engine
                    .join_retarget_fault
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                rig.join().await
            };
            let CmdResult::Error { reason } = &failed else {
                panic!("{name}: the join fails: {failed:?}");
            };
            assert!(
                !reason.contains("delete call caller-call") && !reason.contains("stopped"),
                "{name}: the host is not stopped: {reason}"
            );
            assert!(rig.engine.joins.is_empty(), "{name}");
            let host_far = rig
                .engine
                .calls
                .get(CALLER_CALL)
                .expect("host")
                .far
                .is_some();
            assert!(host_far, "{name}: still two legs");
            // Caller to callee relays again, and both blocks are in force in the actor that holds
            // the call for them.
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
                "{name}: caller to callee relays again"
            );
            assert!(rig
                .engine
                .calls
                .get(CALLER_CALL)
                .expect("host")
                .promotion_reasons
                .contains(&PromotionReason::DtmfBlock));
            assert_eq!(
                blocks_in_force(&rig, CALLER_CALL).await,
                [true, true],
                "{name}: both blocks stand"
            );
        }
    });
}

/// The route to the relay exists exactly as long as the join: set by it, gone at the unjoin and at
/// the end of either call.
#[test]
fn the_route_to_the_relay_lasts_as_long_as_the_join() {
    on_big_stack(async {
        for ending in ["unjoin", "delete the lender", "delete the host"] {
            let rig = rig(HostKeying::Plain).await;
            let routed = |rig: &Rig| {
                [CALLER_CALL, BROWSER_CALL]
                    .map(|call_id| rig.engine.media().is_routed_joined(call_id))
            };
            assert_eq!(routed(&rig), [false, false]);
            rig.join_ok().await;
            assert_eq!(routed(&rig), [true, true], "{ending}");
            match ending {
                "unjoin" => unjoin_ok(&rig).await,
                "delete the lender" => {
                    rig.engine
                        .handle(
                            CLIENT,
                            Command::Delete {
                                call_id: BROWSER_CALL.into(),
                                from_tag: BROWSER_TAG.into(),
                                to_tag: None,
                            },
                        )
                        .await;
                }
                _ => {
                    rig.engine
                        .handle(
                            CLIENT,
                            Command::Delete {
                                call_id: CALLER_CALL.into(),
                                from_tag: CALLER_TAG.into(),
                                to_tag: None,
                            },
                        )
                        .await;
                }
            }
            assert_eq!(routed(&rig), [false, false], "{ending}");
        }
    });
}

/// A two-party host's block on the leg that stays goes with it into the relay; the block of the leg
/// the join releases ends with that leg.
#[test]
fn a_two_party_hosts_dtmf_block_on_the_kept_leg_stands_in_the_relay() {
    on_big_stack(async {
        let rig = two_leg_rig().await;
        dtmf(&rig, CALLER_CALL, CALLER_TAG, true).await;
        rig.join_ok().await;
        assert_eq!(blocks_in_force(&rig, CALLER_CALL).await, [true, false]);
    });
}

// ---- a two-party host put back while its DTMF blocks and interception stand ----

/// Both parties of a two-leg host send a telephone-event (RFC 4733) and the packets that reach
/// either party within a moment, counted. `blocks` of the call stand when none does.
async fn events_crossing(rig: &Rig) -> usize {
    use super::pcap_capture::event_packet;
    let (callee, toward_engine) = rig.callee.as_ref().expect("callee");
    for sequence in 0..5u16 {
        rig.caller
            .send_to(
                &event_packet(900 + sequence, 0xCA11_E700, 5),
                rig.caller_media,
            )
            .await
            .expect("caller event");
        callee
            .send_to(
                &event_packet(900 + sequence, 0xCA11_EE00, 7),
                *toward_engine,
            )
            .await
            .expect("callee event");
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mut buffer = [0u8; 2048];
    let mut crossed = 0;
    while rig.caller.try_recv_from(&mut buffer).is_ok() {
        crossed += 1;
    }
    while callee.try_recv_from(&mut buffer).is_ok() {
        crossed += 1;
    }
    crossed
}

async fn block_both_legs_of_the_host(rig: &Rig, name: &str) {
    dtmf(rig, CALLER_CALL, CALLER_TAG, true).await;
    let callee = rig
        .engine
        .handle(
            CLIENT,
            Command::BlockDtmf {
                call_id: CALLER_CALL.into(),
                from_tag: CALLER_TAG.into(),
                to_tag: Some(CALLEE_TAG.into()),
            },
        )
        .await;
    assert!(matches!(callee, CmdResult::Ok { .. }), "{name}: {callee:?}");
}

/// The host is put back after its lender is deleted mid-join, and `act` runs at the moment its
/// relay-only actor is up and the join has not returned. Returns the join's answer.
async fn join_failing_with_the_host_restored<F, Fut>(rig: &Rig, act: F) -> CmdResult
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::BeforeRecord);
    let driver = async {
        reached.notified().await;
        rig.engine.calls.remove(BROWSER_CALL);
        let (reached, resume_hold) = rig.engine.join_pause.arm(JoinPoint::InHold);
        resume.notify_one();
        reached.notified().await;
        act().await;
        resume_hold.notify_one();
    };
    let (result, ()) = tokio::join!(rig.join(), driver);
    result
}

/// A telephone-event of a blocked party never reaches the other, not through the kernel relay the
/// call had and not through the actor that takes it back before its block lands: the call is put
/// back as a relay-only actor with its blocks (and taps) already on it, never as a `Forward` rule.
#[test]
fn a_blocked_telephone_event_never_crosses_while_a_failed_join_puts_the_host_back() {
    on_big_stack(async {
        for intercepted in [false, true] {
            let mut rig = two_leg_rig_with_events().await;
            let _config = with_x3_config(&mut rig);
            let name = format!("intercepted={intercepted}");
            block_both_legs_of_the_host(&rig, &name).await;
            if intercepted {
                let attached = rig
                    .engine
                    .handle(CLIENT, attach_with_correlation(CALLER_CALL, 1, 11))
                    .await;
                assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
            }
            assert_eq!(
                events_crossing(&rig).await,
                0,
                "{name}: blocked before the join"
            );
            let crossed = std::sync::atomic::AtomicUsize::new(usize::MAX);
            let failed = join_failing_with_the_host_restored(&rig, || async {
                crossed.store(
                    events_crossing(&rig).await,
                    std::sync::atomic::Ordering::SeqCst,
                );
            })
            .await;
            assert!(
                matches!(&failed, CmdResult::Error { .. }),
                "{name}: {failed:?}"
            );
            assert_eq!(
                crossed.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "{name}: no blocked event crossed"
            );
            assert_eq!(
                events_crossing(&rig).await,
                0,
                "{name}: nor after the restore"
            );
            assert_eq!(
                blocks_in_force(&rig, CALLER_CALL).await,
                [true, true],
                "{name}"
            );
        }
    });
}

/// A host that cannot be put back relays nothing: its endpoints drop, no `Forward` rule is left to
/// carry what its blocks or its warrant held back.
#[test]
fn a_two_party_host_that_cannot_be_put_back_drops_everything() {
    on_big_stack(async {
        let mut rig = two_leg_rig_with_events().await;
        let _config = with_x3_config(&mut rig);
        block_both_legs_of_the_host(&rig, "host").await;
        let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::BeforeRecord);
        let driver = async {
            reached.notified().await;
            rig.engine.calls.remove(BROWSER_CALL);
            // The relay cannot be rebuilt from what the call holds.
            if let Some(mut call) = rig.engine.calls.get_mut(CALLER_CALL) {
                call.relay_flows.truncate(1);
            }
            resume.notify_one();
        };
        let (failed, ()) = tokio::join!(rig.join(), driver);
        let CmdResult::Error { reason } = &failed else {
            panic!("the join fails: {failed:?}");
        };
        assert!(reason.contains("stopped"), "{reason}");
        assert_eq!(events_crossing(&rig).await, 0, "no event");
        rig.caller_sends(300, 5).await;
        let (callee, _) = rig.callee.as_ref().expect("callee");
        let mut buffer = [0u8; 2048];
        assert!(
            tokio::time::timeout(Duration::from_millis(300), callee.recv_from(&mut buffer))
                .await
                .is_err(),
            "no audio is relayed by a call reported stopped"
        );
    });
}
