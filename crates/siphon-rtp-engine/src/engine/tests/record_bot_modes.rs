//! A voice bot's audio is in the decoded recording whatever the bridge's processing profile: the
//! recording holds the bot as rendered toward the caller, with echo cancellation, noise
//! suppression and the local turn-taking stages on or off.

use super::*;
use siphon_rtp_proto::{
    RecordingChannels, RecordingDirection, RecordingEndReason, RecordingFormat,
};

fn start_stereo(call_id: &str, directory: &std::path::Path, ogg: bool) -> Command {
    Command::StartRecording {
        call_id: call_id.into(),
        from_tag: "tag-a".into(),
        recording_dir: Some(directory.to_string_lossy().into_owned()),
        format: Some(if ogg {
            RecordingFormat::OggOpus
        } else {
            RecordingFormat::Wav
        }),
        direction: Some(RecordingDirection::Both),
        channels: Some(RecordingChannels::Stereo),
        max_duration_ms: None,
        silence_ms: None,
        path: None,
        bitrate_bps: None,
        additional_sources: Vec::new(),
    }
}

/// The profile of a bridge on a 16 kHz wire with the given stages on.
fn profile(echo_cancellation: bool, noise_suppression: bool, local_turns: bool) -> ProfileFlags {
    ProfileFlags {
        ws_sample_rate: Some(16_000),
        echo_cancellation,
        noise_suppression,
        ws_vad: local_turns,
        ws_barge_in: local_turns,
        ..Default::default()
    }
}

/// An engine-answered call (`answer_local`) whose own profile is `profile`, before any bot.
async fn anchored_call_with(
    call_id: &str,
    profile: ProfileFlags,
    pcma: bool,
) -> (Engine<UdpLoopbackDatapath>, UdpSocket, SocketAddr) {
    use crate::srtp_bridge::run_redirect_dispatcher;
    let engine = Engine::new(UdpLoopbackDatapath::new());
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let (phone_a, addr_a) = phone().await;
    let answered = engine
        .handle(
            CLIENT,
            Command::AnswerLocal {
                call_id: call_id.into(),
                from_tag: "tag-a".into(),
                sdp: if pcma {
                    sdp_single_codec(addr_a, 8, "PCMA")
                } else {
                    sdp_single_codec(addr_a, 0, "PCMU")
                },
                profile,
            },
        )
        .await;
    let caller_target = sdp::parse(&ok_sdp_text(&answered))
        .expect("answer sdp")
        .remote_rtp;
    assert!(engine.media().is_media_call(call_id));
    (engine, phone_a, caller_target)
}

/// Run one call: answer, record and hand to a bot in `order`, let both talk, stop, and return the
/// interleaved stereo samples.
async fn recorded_call(
    call_id: &str,
    flags: ProfileFlags,
    record_first: bool,
    pcma_bursty: bool,
) -> Recorded {
    let (engine, phone, target) = anchored_call_with(call_id, flags.clone(), pcma_bursty).await;
    let mut events = engine.register_client(CLIENT);
    let directory = tempfile::tempdir().expect("tempdir");
    let (ws_uri, frames, bot) = takeover_ws_server().await;
    let mut id = None;
    for step in 0..2 {
        if (step == 0) == record_first {
            let started = engine
                .handle(CLIENT, start_stereo(call_id, directory.path(), pcma_bursty))
                .await;
            id = match started {
                CmdResult::Ok {
                    recording_id: Some(id),
                    ..
                } => Some(id),
                other => panic!("the recording starts, got {other:?}"),
            };
        } else {
            let attached = engine
                .handle(
                    CLIENT,
                    Command::AttachWsBridge(
                        siphon_rtp_proto::WsBridgeAttach::new(
                            call_id.into(),
                            "tag-a".into(),
                            ws_uri.clone(),
                        )
                        .with_profile(flags.clone()),
                    ),
                )
                .await;
            assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
            let _ = expect_bridge_start(&frames).await;
        }
    }
    // Both parties speak a 1 kHz square wave, never a constant level: the Ogg Opus encoder
    // high-passes its input (RFC 6716 §5 leaves the pre-filter to the encoder; libopus VoIP
    // `hp_cutoff` sits at 60 Hz or above), so a DC level is gone from the file within a frame.
    let bot_pcm: Vec<i16> = (0..320)
        .map(|index| if (index / 8) % 2 == 0 { 8000 } else { -8000 })
        .collect();
    let mut l16 = vec![0u8; 640];
    siphon_rtp_media::bridge::pcm_to_l16_le(&bot_pcm, &mut l16);
    tokio::time::sleep(Duration::from_millis(350)).await;
    for sequence in 0..60u16 {
        phone
            .send_to(
                &if pcma_bursty {
                    // A-law 0x2A / 0xAA and mu-law 0x00 / 0x80 are the loudest negative and
                    // positive levels (ITU-T G.711).
                    square_wave_rtp(8, sequence, 0x2A, 0xAA)
                } else {
                    square_wave_rtp(0, sequence, 0x00, 0x80)
                },
                target,
            )
            .await
            .expect("caller send");
        // The bot speaks in a burst, with quiet before and after: a turn.
        if (20..40).contains(&sequence) {
            bot.send(l16.clone()).expect("bot send");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let stopped = engine
        .handle(
            CLIENT,
            Command::StopRecording {
                call_id: call_id.into(),
                from_tag: "tag-a".into(),
                recording_id: id,
            },
        )
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    for _ in 0..60u16 {
        if let Ok(Ok(Event::RecordingFinished { path, reason, .. })) =
            timeout(Duration::from_millis(200), events.recv_async()).await
        {
            assert_eq!(reason, RecordingEndReason::Stopped);
            let bytes = std::fs::read(path.expect("a file")).expect("read");
            if pcma_bursty {
                return decode_ogg_opus(&bytes);
            }
            let wav = siphon_rtp_media::player::WavSource::parse(&bytes).expect("valid WAV");
            return Recorded {
                channels: wav.channels().into(),
                samples: wav.samples().to_vec(),
                frame: 320,
            };
        }
    }
    panic!("no recording_finished arrived");
}

/// A 20 ms G.711 packet of a 1 kHz square wave between two code words, `negative` first.
fn square_wave_rtp(payload_type: u8, sequence: u16, negative: u8, positive: u8) -> Vec<u8> {
    let mut packet = g711_rtp(payload_type, sequence, 0x0A0A_0A0A, negative);
    for (index, byte) in packet[12..].iter_mut().enumerate() {
        if (index / 4) % 2 == 1 {
            *byte = positive;
        }
    }
    packet
}

/// A decoded recording: interleaved samples, the channel count the file declares, and the length
/// of one 20 ms frame in interleaved values.
struct Recorded {
    samples: Vec<i16>,
    channels: usize,
    frame: usize,
}

/// Decode an Ogg Opus file with the repo's own Opus decoder and a minimal Ogg page reader
/// (RFC 3533 framing, RFC 7845 headers): the channel count is read from `OpusHead`, and audio is
/// decoded to stereo at 48 kHz.
fn decode_ogg_opus(bytes: &[u8]) -> Recorded {
    let mut packets: Vec<Vec<u8>> = Vec::new();
    let mut partial: Vec<u8> = Vec::new();
    let mut offset = 0;
    while offset + 27 <= bytes.len() {
        assert_eq!(
            &bytes[offset..offset + 4],
            b"OggS",
            "an Ogg page at {offset}"
        );
        let segments = usize::from(bytes[offset + 26]);
        let table = &bytes[offset + 27..offset + 27 + segments];
        let mut position = offset + 27 + segments;
        for &length in table {
            partial.extend_from_slice(&bytes[position..position + usize::from(length)]);
            position += usize::from(length);
            if length < 255 {
                packets.push(std::mem::take(&mut partial));
            }
        }
        offset = position;
    }
    assert!(packets[0].starts_with(b"OpusHead"), "RFC 7845 §5.1");
    let channels = usize::from(packets[0][9]);
    let mut decoder =
        siphon_rtp_codec::opus::decoder::OpusDecoder::new(48_000, channels).expect("decoder");
    let mut samples = Vec::new();
    let mut pcm = vec![0i16; 960 * 2 * 6];
    for packet in &packets[2..] {
        let written = decoder
            .decode(Some(packet), &mut pcm, 960 * 6, false)
            .expect("decode");
        samples.extend_from_slice(&pcm[..written * channels]);
    }
    Recorded {
        samples,
        channels,
        frame: 960 * channels,
    }
}

fn frames_with(recorded: &Recorded, channel: usize, party: impl Fn(i16) -> bool) -> usize {
    recorded
        .samples
        .chunks(recorded.frame)
        .filter(|frame| {
            frame
                .iter()
                .skip(channel)
                .step_by(recorded.channels)
                .any(|&s| party(s))
        })
        .count()
}

async fn assert_both_parties(call_id: &str, flags: ProfileFlags, record_first: bool) {
    assert_pcma_bursty(call_id, flags, record_first, false).await;
}

async fn assert_pcma_bursty(
    call_id: &str,
    flags: ProfileFlags,
    record_first: bool,
    pcma_bursty: bool,
) {
    let recorded = recorded_call(call_id, flags, record_first, pcma_bursty).await;
    assert_eq!(recorded.channels, 2, "the file declares two channels");
    let caller = frames_with(&recorded, 0, |sample| sample < -1000);
    let bot = frames_with(&recorded, 1, |sample| sample > 1000);
    assert!(caller >= 15, "the caller is on the left ({caller} frames)");
    assert!(bot >= 12, "the bot is on the right ({bot} frames)");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_bot_is_recorded_with_local_turn_taking_on() {
    assert_both_parties("modes-turns", profile(true, true, true), false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_bot_is_recorded_with_echo_cancellation_alone() {
    assert_both_parties("modes-aec", profile(true, false, false), false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_bot_is_recorded_with_echo_cancellation_alone_when_recording_started_first() {
    assert_both_parties("modes-aec-first", profile(true, false, false), true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_bot_is_recorded_with_every_stage_off() {
    assert_both_parties("modes-raw", profile(false, false, false), false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_bot_is_recorded_with_every_stage_off_when_recording_started_first() {
    assert_both_parties("modes-raw-first", profile(false, false, false), true).await;
}

// Ogg Opus stereo, a PCMA near leg and a bot that speaks in a burst, with the recording started
// before the bot attaches, under each profile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ogg_opus_recording_of_a_pcma_call_holds_a_bursty_bot_under_bot_turns() {
    assert_pcma_bursty("dep-turns", profile(true, false, false), true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ogg_opus_recording_of_a_pcma_call_holds_a_bursty_bot_under_the_default_profile() {
    let default = ProfileFlags {
        ws_sample_rate: Some(16_000),
        ..Default::default()
    };
    assert_pcma_bursty("dep-default", default, true, true).await;
}
