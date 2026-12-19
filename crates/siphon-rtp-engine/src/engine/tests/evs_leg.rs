//! What the engine does with an EVS leg. With the `evs` feature EVS is decoded and encoded, so every
//! feature that needs the audio works on it, and a call between EVS and another codec transcodes.
//!
//! - A relay of EVS to EVS runs no codec, in any build, and forwards every packet as it arrived.
//! - A WebSocket tee and a decoded recording decode the leg's audio in both payload formats of
//!   TS 26.445 Annex A, beside an untouched relay.
//! - G.711 <-> EVS and AMR-WB <-> EVS calls transcode in both directions, checked on the audio.
//! - A peer's codec mode request steers the rate of what is sent back to it, within the peer's
//!   `br-recv`.
//! - Noise suppression, echo cancellation, prompts, echo and a WebSocket takeover work on an EVS leg.
//! - EVS is offered as a transcode target and advertised as a capability, in an `evs` build only.

use super::tee_undecodable::{relay_on, rtp_packet};
use super::*;

const EVS_PAYLOAD_TYPE: u8 = 110;

/// The media section of an EVS leg with `a=fmtp` parameters (`bw=nb-wb` keeps the decoder at
/// 16 kHz, which is what the audio checks below count samples at).
fn evs_media(fmtp: &'static str) -> impl Fn(SocketAddr) -> String {
    move |addr: SocketAddr| {
        format!(
            "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
             m=audio {port} RTP/AVP {pt}\r\na=rtpmap:{pt} EVS/16000\r\n\
             a=fmtp:{pt} {fmtp}\r\na=rtcp-mux\r\n",
            ip = addr.ip(),
            port = addr.port(),
            pt = EVS_PAYLOAD_TYPE,
        )
    }
}

/// `count` pseudo-random octets: any bit pattern decodes, which is what the decoder is held to.
fn noise(count: usize, seed: u32) -> Vec<u8> {
    let mut state = seed | 1;
    (0..count)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect()
}

/// A header-full payload of one 13.2 kbit/s frame: the table-of-contents octet and 33 octets.
fn header_full_13k2(seed: u32) -> Vec<u8> {
    let mut payload = vec![0x04];
    payload.extend(noise(33, seed));
    payload.push(0); // 35 octets: not the size of any compact payload
    payload
}

/// A compact payload of one 13.2 kbit/s frame: 264 bits and nothing else.
fn compact_13k2(seed: u32) -> Vec<u8> {
    noise(33, seed)
}

/// A header-full payload of one AMR-WB IO 12.65 kbit/s frame (Q set), in the AMR-WB bit order.
fn header_full_io_12k65(seed: u32) -> Vec<u8> {
    let mut payload = vec![0xFF, 0x32];
    payload.extend(noise(32, seed));
    payload
}

fn evs_packet(sequence: u16, payload: &[u8]) -> Vec<u8> {
    rtp_packet(
        EVS_PAYLOAD_TYPE,
        sequence,
        u32::from(sequence) * 320,
        0x0E0E_0E0E,
        payload,
    )
}

/// The EVS payloads a terminal with the `a=fmtp` parameters `fmtp` sends for `frames` frames of a
/// `frequency` Hz tone, made by the engine's own encoder: real speech-band content for the
/// transcoding checks, with the phase running on from frame to frame.
#[cfg(feature = "evs")]
pub(super) fn evs_tone_payloads(fmtp: &str, frames: usize, frequency: u32) -> Vec<Vec<u8>> {
    use siphon_rtp_codec::evs::codec::EvsRtpEncoder;
    use siphon_rtp_codec::evs_fmtp::EvsParams;
    use siphon_rtp_codec::Encoder as _;
    let params = EvsParams::parse(fmtp).expect("valid fmtp");
    let mut encoder = EvsRtpEncoder::negotiated(&params, 20).expect("an EVS encoder");
    let codec = encoder.params();
    let samples = codec.frame_samples();
    let rate = f64::from(codec.sample_rate_hz);
    let mut payloads = Vec::new();
    for frame in 0..frames {
        let pcm: Vec<i16> = (0..samples)
            .map(|index| {
                let time = (frame * samples + index) as f64 / rate;
                ((time * f64::from(frequency) * std::f64::consts::TAU).sin() * 8000.0) as i16
            })
            .collect();
        let mut payload = vec![0u8; 400];
        let written = encoder.encode(&pcm, &mut payload).expect("encode");
        payload.truncate(written);
        payloads.push(payload);
    }
    payloads
}

#[cfg(feature = "evs")]
/// The RMS of `samples` and the share of it carried by a `frequency` Hz tone (1.0 for a pure one,
/// near 0 for noise or another tone), by correlation with the tone's sine and cosine.
pub(super) fn tone_share(samples: &[i16], rate_hz: u32, frequency: u32) -> (f64, f64) {
    let (mut in_phase, mut quadrature, mut energy) = (0.0f64, 0.0f64, 0.0f64);
    for (index, &sample) in samples.iter().enumerate() {
        let angle =
            std::f64::consts::TAU * f64::from(frequency) * index as f64 / f64::from(rate_hz);
        let value = f64::from(sample);
        in_phase += value * angle.sin();
        quadrature += value * angle.cos();
        energy += value * value;
    }
    let count = samples.len().max(1) as f64;
    let rms = (energy / count).sqrt();
    let amplitude = 2.0 * (in_phase.hypot(quadrature)) / count;
    (rms, amplitude / (rms * std::f64::consts::SQRT_2).max(1.0))
}

/// An RTP packet as heard on a phone: its payload type and payload.
#[cfg(feature = "evs")]
pub(super) struct Heard {
    pub(super) payload_type: u8,
    pub(super) payload: Vec<u8>,
}

#[cfg(feature = "evs")]
/// Every RTP packet `socket` receives until it has heard nothing for 300 ms (at most `limit`).
pub(super) async fn collect_packets(socket: &UdpSocket, limit: usize) -> Vec<Heard> {
    let mut packets = Vec::new();
    let mut buffer = [0u8; 2048];
    while packets.len() < limit {
        match timeout(Duration::from_millis(300), socket.recv_from(&mut buffer)).await {
            Ok(Ok((length, _))) => {
                if let Ok(packet) = siphon_rtp_media::rtp::RtpPacket::parse(&buffer[..length]) {
                    packets.push(Heard {
                        payload_type: packet.payload_type,
                        payload: packet.payload.to_vec(),
                    });
                }
            }
            _ => break,
        }
    }
    packets
}

/// Decode the EVS payloads of `packets` with the parameters `fmtp` and return the 16 kHz (or the
/// stream's own rate) PCM and that rate.
#[cfg(feature = "evs")]
pub(super) fn decode_evs(packets: &[Heard], fmtp: &str) -> (Vec<i16>, u32) {
    use siphon_rtp_codec::evs::codec::EvsRtpDecoder;
    use siphon_rtp_codec::evs_fmtp::EvsParams;
    use siphon_rtp_codec::Decoder as _;
    let params = EvsParams::parse(fmtp).expect("valid fmtp");
    let mut decoder = EvsRtpDecoder::negotiated(&params, 20).expect("an EVS decoder");
    let rate = decoder.params().sample_rate_hz;
    let mut pcm = Vec::new();
    for packet in packets {
        let mut out = vec![0i16; 48_000];
        let written = decoder
            .decode(&packet.payload, &mut out)
            .expect("EVS the pipeline sent");
        pcm.extend_from_slice(&out[..written]);
    }
    (pcm, rate)
}

#[cfg(feature = "evs")]
/// Decode the G.711 packets of `packets` (A-law when `alaw`) to 8 kHz PCM.
pub(super) fn decode_g711(packets: &[Heard], alaw: bool) -> Vec<i16> {
    use siphon_rtp_codec::g711::G711;
    use siphon_rtp_codec::Decoder as _;
    let mut decoder = if alaw { G711::alaw() } else { G711::ulaw() };
    let mut pcm = Vec::new();
    for packet in packets {
        let mut out = vec![0i16; 160];
        let written = decoder.decode(&packet.payload, &mut out).expect("g711");
        pcm.extend_from_slice(&out[..written]);
    }
    pcm
}

#[cfg(feature = "evs")]
/// A 1 kHz A-law RTP packet `index` of a stream: 20 ms at 8 kHz.
pub(super) fn alaw_tone_packet(index: u16, ssrc: u32, frequency: u32) -> Vec<u8> {
    use siphon_rtp_codec::g711::G711;
    use siphon_rtp_codec::Encoder as _;
    let mut encoder = G711::alaw();
    let pcm: Vec<i16> = (0..160usize)
        .map(|offset| {
            let time = (usize::from(index) * 160 + offset) as f64 / 8000.0;
            ((time * f64::from(frequency) * std::f64::consts::TAU).sin() * 8000.0) as i16
        })
        .collect();
    let mut payload = vec![0u8; 160];
    let written = encoder.encode(&pcm, &mut payload).expect("alaw");
    rtp_packet(8, index, u32::from(index) * 160, ssrc, &payload[..written])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_evs_relay_forwards_every_packet_and_decodes_nothing() {
    // Holds in every build, `evs` or not: a relay never reaches the codec factory.
    let (engine, (phone_a, near_addr), (phone_b, _far_addr)) =
        relay_on("evs-relay", evs_media("bw=nb-wb"), evs_media("bw=nb-wb")).await;
    let payloads = [
        header_full_13k2(1),
        compact_13k2(2),
        header_full_io_12k65(3),
        vec![0x0F],
        vec![0x0D, 1, 2, 3], // a reserved frame type: relayed all the same, the engine does not read it
        Vec::new(),
    ];
    for (index, payload) in payloads.iter().enumerate() {
        let packet = evs_packet(index as u16, payload);
        phone_a.send_to(&packet, near_addr).await.expect("a send");
        let (received, _) = recv(&phone_b).await;
        assert_eq!(received, packet, "packet {index} is relayed as it arrived");
    }
    assert!(
        !engine.media().is_media_call("evs-relay"),
        "an EVS relay is the in-kernel forward: no media actor, no codec"
    );
    assert_eq!(
        engine
            .calls
            .get("evs-relay")
            .expect("call present")
            .pipeline,
        PipelineKind::Passthrough
    );
}

#[cfg(feature = "evs")]
mod decoding {
    use super::super::tee_undecodable::{
        assert_relayed_verbatim, attach_caller_tee, detach_and_count,
    };
    use super::*;
    use siphon_rtp_proto::{RecordingDirection, RecordingEndReason, RecordingFormat};

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_ws_tee_hears_an_evs_leg_in_both_payload_formats_and_the_relay_is_untouched() {
        let (engine, (phone_a, near_addr), (phone_b, _far_addr)) =
            relay_on("evs-tee", evs_media("bw=nb-wb"), evs_media("bw=nb-wb")).await;
        let mut events = engine.register_client(CLIENT);
        let frames = attach_caller_tee(&engine, "evs-tee").await;

        // Six payloads the decoder takes (header-full, compact, AMR-WB IO, a two-frame packet, a
        // SID and a NO_DATA, which conceal or comfort noise) and two it cannot: a reserved frame
        // type and a table of contents longer than the packet.
        let mut two_frames = vec![0x44, 0x04];
        two_frames.extend(noise(66, 9));
        let mut sid = vec![0x0C];
        sid.extend(noise(6, 10));
        let payloads: Vec<(Vec<u8>, bool)> = vec![
            (header_full_13k2(1), true),
            (compact_13k2(2), true),
            (header_full_io_12k65(3), true),
            (two_frames, true),
            (sid, true),
            (vec![0x0F], true),
            (vec![0x0D, 1, 2, 3], false),
            (vec![0x04, 1, 2], false),
        ];
        // the RTP timestamp runs on by the frames each payload carries (RFC 3550 §5.1), so the
        // two-frame packet is not read as a repeat of the frame the next packet starts with
        let mut timestamp = 0u32;
        let packets: Vec<Vec<u8>> = payloads
            .iter()
            .enumerate()
            .map(|(index, (payload, _))| {
                let packet = rtp_packet(
                    EVS_PAYLOAD_TYPE,
                    index as u16,
                    timestamp,
                    0x0E0E_0E0E,
                    payload,
                );
                timestamp += if index == 3 { 640 } else { 320 };
                packet
            })
            .collect();
        assert_relayed_verbatim((&phone_a, near_addr), &phone_b, &packets).await;

        // the tee's frames are the decoder's 16 kHz PCM, 20 ms of 16-bit samples each
        let audio = next_tee_audio(&frames).await;
        assert_eq!(audio.len(), 640, "one 20 ms frame at 16 kHz");
        assert!(audio.iter().any(|&octet| octet != 0), "the tee hears audio");

        let (sent, dropped) = detach_and_count(&engine, &mut events, "evs-tee").await;
        let decodable = payloads.iter().filter(|(_, decodable)| *decodable).count() as u64;
        assert_eq!(
            sent,
            decodable + 1,
            "one tee frame per decodable packet, the two-frame packet counting for two"
        );
        assert_eq!(
            dropped, 2,
            "the two payloads that are not EVS count against the tee"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_decoded_recording_of_an_evs_call_holds_its_audio() {
        let (engine, (phone_a, near_addr), (phone_b, _far_addr)) =
            relay_on("evs-record", evs_media("bw=nb-wb"), evs_media("bw=nb-wb")).await;
        let mut events = engine.register_client(CLIENT);
        let directory = tempfile::tempdir().expect("tempdir");
        let started = engine
            .handle(
                CLIENT,
                Command::StartRecording {
                    call_id: "evs-record".into(),
                    from_tag: "tag-a".into(),
                    recording_dir: Some(directory.path().display().to_string()),
                    format: Some(RecordingFormat::Wav),
                    direction: Some(RecordingDirection::Ingress),
                    channels: None,
                    max_duration_ms: None,
                    silence_ms: None,
                    path: None,
                    bitrate_bps: None,
                    additional_sources: Vec::new(),
                },
            )
            .await;
        let recording_id = match started {
            CmdResult::Ok {
                recording_id: Some(id),
                ..
            } => id,
            other => panic!("an EVS leg records: {other:?}"),
        };
        let packets: Vec<Vec<u8>> = (0..30u16)
            .map(|sequence| {
                evs_packet(
                    sequence,
                    &if sequence % 2 == 0 {
                        header_full_13k2(u32::from(sequence))
                    } else {
                        compact_13k2(u32::from(sequence))
                    },
                )
            })
            .collect();
        assert_relayed_verbatim((&phone_a, near_addr), &phone_b, &packets).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let stopped = engine
            .handle(
                CLIENT,
                Command::StopRecording {
                    call_id: "evs-record".into(),
                    from_tag: "tag-a".into(),
                    recording_id: Some(recording_id.clone()),
                },
            )
            .await;
        assert!(matches!(stopped, CmdResult::Ok { .. }), "stop: {stopped:?}");
        let (finished_id, path, duration_ms, reason) = next_recording_finished(&mut events)
            .await
            .expect("a recording_finished event arrives");
        assert_eq!(finished_id, recording_id);
        assert_eq!(reason, RecordingEndReason::Stopped);
        let bytes = std::fs::read(path.expect("the file")).expect("the file exists");
        let wav = siphon_rtp_media::player::WavSource::parse(&bytes).expect("a valid WAV");
        assert_eq!(wav.sample_rate_hz(), 16_000, "the decoder's own rate");
        assert_eq!(wav.samples().len(), 30 * 320, "20 ms of audio per packet");
        assert!(duration_ms >= 590, "{duration_ms} ms of audio");
        assert!(wav.samples().iter().any(|&sample| sample != 0));
    }

    /// `record_call` on EVS: a recording needs only the audio, so the live call is not decoded and
    /// re-encoded (CPU, and a second coding generation, for nothing). The call stays a relay, each party is decoded beside it into its
    /// own file, and what the parties hear is what they were sent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn record_call_on_an_evs_call_records_both_parties_off_a_relay() {
        use crate::srtp_bridge::run_redirect_dispatcher;
        let engine = Engine::new(UdpLoopbackDatapath::new());
        let mut events = engine.register_client(CLIENT);
        tokio::spawn(run_redirect_dispatcher(
            engine.datapath().rx(),
            engine.bridge(),
            engine.media(),
            engine.ws(),
            engine.conference(),
            None,
        ));
        let (phone_a, addr_a) = phone().await;
        let (phone_b, addr_b) = phone().await;
        let directory = tempfile::tempdir().expect("tempdir");
        let offered = engine
            .handle(
                CLIENT,
                Command::Offer {
                    call_id: "evs-rc".into(),
                    from_tag: "tag-a".into(),
                    sdp: evs_media("bw=nb-wb")(addr_a),
                    profile: Default::default(),
                    association: None,
                },
            )
            .await;
        let far_addr = sdp::parse(&ok_sdp_text(&offered))
            .expect("offer")
            .remote_rtp;
        let answered = engine
            .handle(
                CLIENT,
                Command::Answer {
                    call_id: "evs-rc".into(),
                    from_tag: "tag-a".into(),
                    to_tag: "tag-b".into(),
                    sdp: evs_media("bw=nb-wb")(addr_b),
                    profile: ProfileFlags {
                        record_call: true,
                        record_path: Some(directory.path().display().to_string()),
                        ..Default::default()
                    },
                    association: None,
                },
            )
            .await;
        assert!(
            matches!(answered, CmdResult::Ok { .. }),
            "an EVS call is recorded, not refused: {answered:?}"
        );
        let near_addr = sdp::parse(&ok_sdp_text(&answered))
            .expect("answer")
            .remote_rtp;
        {
            // held in userspace by the recording as a promoted relay (its in-kernel `Forward` rules
            // are what a demotion puts back), not rebuilt as a decode and re-encode pipeline
            let call = engine.calls.get("evs-rc").expect("call");
            assert!(
                !call.relay_flows.is_empty(),
                "a promoted relay keeps its flows"
            );
            assert!(call
                .promotion_reasons
                .contains(&PromotionReason::AudioRecording));
        }

        for sequence in 0..20u16 {
            let toward_b = evs_packet(sequence, &header_full_13k2(u32::from(sequence)));
            phone_a.send_to(&toward_b, near_addr).await.expect("a send");
            assert_eq!(recv(&phone_b).await.0, toward_b, "B hears what A sent");
            let toward_a = evs_packet(sequence, &compact_13k2(100 + u32::from(sequence)));
            phone_b.send_to(&toward_a, far_addr).await.expect("b send");
            assert_eq!(recv(&phone_a).await.0, toward_a, "A hears what B sent");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        engine
            .handle(
                CLIENT,
                Command::Delete {
                    call_id: "evs-rc".into(),
                    from_tag: "tag-a".into(),
                    to_tag: None,
                },
            )
            .await;
        let mut finished = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while finished.len() < 2 {
            let Ok(Ok(event)) = tokio::time::timeout_at(deadline, events.recv_async()).await else {
                break;
            };
            if let Event::RecordingFinished {
                recording_id, path, ..
            } = event
            {
                finished.push((recording_id, path));
            }
        }
        finished.sort();
        assert_eq!(
            finished
                .iter()
                .map(|(id, _)| id.as_str())
                .collect::<Vec<_>>(),
            ["evs-rc-a", "evs-rc-b"]
        );
        for (id, path) in finished {
            let bytes = std::fs::read(path.expect("the file")).expect("the file exists");
            let wav = siphon_rtp_media::player::WavSource::parse(&bytes).expect("a valid WAV");
            assert_eq!(wav.sample_rate_hz(), 16_000, "{id}");
            assert_eq!(
                wav.samples().len(),
                20 * 320,
                "{id}: one frame per packet that party sent"
            );
            assert!(wav.samples().iter().any(|&sample| sample != 0), "{id}");
        }
    }

    /// Noise suppression, echo cancellation and beep detection decode and re-encode the leg, which an
    /// EVS leg now does: the answer is accepted and the call runs the pipeline.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn noise_suppression_echo_cancellation_and_beep_detection_run_on_an_evs_call() {
        use crate::srtp_bridge::run_redirect_dispatcher;
        for (name, profile) in [
            (
                "noise suppression",
                ProfileFlags {
                    noise_suppression: true,
                    ..Default::default()
                },
            ),
            (
                "echo cancellation",
                ProfileFlags {
                    echo_cancellation: true,
                    ..Default::default()
                },
            ),
            (
                "beep detection",
                ProfileFlags {
                    beep_detection: true,
                    ..Default::default()
                },
            ),
        ] {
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
            let (phone_b, addr_b) = phone().await;
            let offered = engine
                .handle(
                    CLIENT,
                    Command::Offer {
                        call_id: "evs-dsp".into(),
                        from_tag: "tag-a".into(),
                        sdp: evs_media("bw=nb-wb;dtx=0")(addr_a),
                        profile: Default::default(),
                        association: None,
                    },
                )
                .await;
            let far_addr = sdp::parse(&ok_sdp_text(&offered))
                .expect("offer")
                .remote_rtp;
            let answered = engine
                .handle(
                    CLIENT,
                    Command::Answer {
                        call_id: "evs-dsp".into(),
                        from_tag: "tag-a".into(),
                        to_tag: "tag-b".into(),
                        sdp: evs_media("bw=nb-wb;dtx=0")(addr_b),
                        profile,
                        association: None,
                    },
                )
                .await;
            assert!(
                matches!(answered, CmdResult::Ok { .. }),
                "{name} on EVS is accepted: {answered:?}"
            );
            assert!(engine.media().is_media_call("evs-dsp"), "{name}");
            let near_addr = sdp::parse(&ok_sdp_text(&answered))
                .expect("answer")
                .remote_rtp;
            // and audio crosses the pipeline as EVS, both ways
            let tone = evs_tone_payloads("bw=nb-wb;dtx=0", 10, 1000);
            for (sequence, payload) in tone.iter().enumerate() {
                let sequence = sequence as u16;
                phone_a
                    .send_to(&evs_packet(sequence, payload), near_addr)
                    .await
                    .expect("a send");
                phone_b
                    .send_to(&evs_packet(sequence, payload), far_addr)
                    .await
                    .expect("b send");
            }
            assert!(
                !collect_packets(&phone_b, 3).await.is_empty(),
                "{name}: B hears A"
            );
            assert!(
                !collect_packets(&phone_a, 3).await.is_empty(),
                "{name}: A hears B"
            );
        }
    }

    /// Echo sends A's own audio back to A, encoded as EVS: the tone A sent comes back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn echo_on_an_evs_leg_sends_the_audio_back_as_evs() {
        let fmtp = "bw=nb-wb;dtx=0";
        let (engine, (phone_a, near_addr), (_phone_b, _far_addr)) =
            relay_on("evs-echo", evs_media(fmtp), evs_media(fmtp)).await;
        let echoed = engine
            .handle(
                CLIENT,
                Command::Echo {
                    call_id: "evs-echo".into(),
                    from_tag: "tag-a".into(),
                    to_tag: None,
                    enabled: true,
                },
            )
            .await;
        assert!(matches!(echoed, CmdResult::Ok { .. }), "echo: {echoed:?}");
        for (sequence, payload) in evs_tone_payloads(fmtp, 40, 1000).iter().enumerate() {
            let sequence = sequence as u16;
            phone_a
                .send_to(&evs_packet(sequence, payload), near_addr)
                .await
                .expect("a send");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let heard = collect_packets(&phone_a, 60).await;
        assert!(heard.len() >= 20, "{} echoed packets", heard.len());
        assert!(heard
            .iter()
            .all(|packet| packet.payload_type == EVS_PAYLOAD_TYPE));
        let (pcm, rate) = decode_evs(&heard, fmtp);
        let (rms, share) = tone_share(&pcm[pcm.len() / 2..], rate, 1000);
        assert!(rms > 1000.0, "the echo is audible: rms {rms}");
        assert!(share > 0.8, "the echo is A's 1 kHz tone: share {share}");
    }

    /// A prompt played to an EVS leg reaches it as EVS.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_prompt_played_to_an_evs_leg_reaches_it_as_evs() {
        let fmtp = "bw=nb-wb;dtx=0";
        let (engine, (phone_a, _near_addr), (_phone_b, _far_addr)) =
            relay_on("evs-prompt", evs_media(fmtp), evs_media(fmtp)).await;
        let played = engine
            .handle(
                CLIENT,
                Command::PlayMedia {
                    call_id: "evs-prompt".into(),
                    from_tag: "tag-a".into(),
                    source: PlayMediaSource::Tone {
                        tone: "ringback_eu".into(),
                    },
                    repeat_times: None,
                    start_pos_ms: None,
                    duration_ms: None,
                    overlay: false,
                    gain_decibels: None,
                    to_tag: None,
                },
            )
            .await;
        assert!(matches!(played, CmdResult::Ok { .. }), "play: {played:?}");
        // the prompt is played to the leg of tag-a, A
        let heard = collect_packets(&phone_a, 40).await;
        assert!(heard.len() >= 10, "{} prompt packets", heard.len());
        assert!(heard
            .iter()
            .all(|packet| packet.payload_type == EVS_PAYLOAD_TYPE));
        let (pcm, _) = decode_evs(&heard, fmtp);
        let (rms, _) = tone_share(&pcm, 16_000, 425);
        assert!(rms > 300.0, "the prompt is audible: rms {rms}");
    }

    /// A WebSocket takeover of an EVS leg: the leg's audio goes up the socket decoded, and what the
    /// server sends down reaches the leg as EVS.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_websocket_takeover_of_an_evs_leg_streams_up_and_sends_evs_down() {
        let fmtp = "bw=nb-wb;dtx=0";
        let (engine, (phone_a, near_addr), (_phone_b, _far_addr)) =
            relay_on("evs-takeover", evs_media(fmtp), evs_media(fmtp)).await;
        let (ws_uri, frames, downlink) = takeover_ws_server().await;
        let attached = engine
            .handle(
                CLIENT,
                Command::AttachWsBridge {
                    call_id: "evs-takeover".into(),
                    from_tag: "tag-a".into(),
                    ws_uri,
                    profile: None,
                    metadata: None,
                },
            )
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        assert!(engine.ws().is_ws_call("evs-takeover"));
        for (sequence, payload) in evs_tone_payloads(fmtp, 10, 1000).iter().enumerate() {
            phone_a
                .send_to(&evs_packet(sequence as u16, payload), near_addr)
                .await
                .expect("a send");
        }
        let mut uplink_audio = false;
        for _ in 0..40 {
            let Ok(Ok(frame)) = timeout(Duration::from_secs(2), frames.recv_async()).await else {
                break;
            };
            if let tokio_tungstenite::tungstenite::Message::Binary(bytes) = frame {
                uplink_audio |= bytes.iter().any(|&octet| octet != 0);
                if uplink_audio {
                    break;
                }
            }
        }
        assert!(uplink_audio, "the leg's decoded audio reaches the server");
        // the server speaks: 20 ms frames of a tone, as L16 at the bridge's rate
        let rate = 16_000usize;
        let mut pcm = vec![0u8; rate / 50 * 2];
        for index in 0..rate / 50 {
            let value = ((index as f64 / rate as f64 * 1000.0 * std::f64::consts::TAU).sin()
                * 8000.0) as i16;
            pcm[index * 2..index * 2 + 2].copy_from_slice(&value.to_le_bytes());
        }
        for _ in 0..20 {
            downlink.send(pcm.clone()).expect("queue downlink");
        }
        let heard = collect_packets(&phone_a, 30).await;
        assert!(!heard.is_empty(), "the server's audio reaches A");
        assert!(heard
            .iter()
            .all(|packet| packet.payload_type == EVS_PAYLOAD_TYPE));
        decode_evs(&heard, fmtp);
    }

    /// One audio check of a G.711 <-> EVS call, the EVS side `evs_is_a`: the tone one side sends is
    /// what the other hears, in the codec the other negotiated.
    async fn g711_evs_call_carries_a_tone_both_ways(evs_is_a: bool) {
        let fmtp = "bw=nb-wb;dtx=0";
        let call_id = if evs_is_a { "evs-g711-a" } else { "g711-evs-a" };
        let (engine, (phone_a, near_addr), (phone_b, far_addr)) = if evs_is_a {
            relay_on(call_id, evs_media(fmtp), |addr| {
                sdp_single_codec(addr, 8, "PCMA")
            })
            .await
        } else {
            relay_on(
                call_id,
                |addr| sdp_single_codec(addr, 8, "PCMA"),
                evs_media(fmtp),
            )
            .await
        };
        assert!(engine.media().is_media_call(call_id), "the call transcodes");
        let (evs_phone, evs_engine, g711_phone, g711_engine) = if evs_is_a {
            (&phone_a, near_addr, &phone_b, far_addr)
        } else {
            (&phone_b, far_addr, &phone_a, near_addr)
        };
        // EVS to G.711
        for (sequence, payload) in evs_tone_payloads(fmtp, 40, 1000).iter().enumerate() {
            evs_phone
                .send_to(&evs_packet(sequence as u16, payload), evs_engine)
                .await
                .expect("evs send");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let heard = collect_packets(g711_phone, 60).await;
        assert!(heard.len() >= 20, "{} G.711 packets", heard.len());
        assert!(heard.iter().all(|packet| packet.payload_type == 8));
        let pcm = decode_g711(&heard, true);
        let (rms, share) = tone_share(&pcm[pcm.len() / 2..], 8000, 1000);
        assert!(rms > 1000.0, "EVS to G.711 is audible: rms {rms}");
        assert!(share > 0.8, "EVS to G.711 keeps the tone: share {share}");
        // G.711 to EVS
        for index in 0..40u16 {
            g711_phone
                .send_to(&alaw_tone_packet(index, 0x0B0B_0B0B, 1000), g711_engine)
                .await
                .expect("g711 send");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let heard = collect_packets(evs_phone, 60).await;
        assert!(heard.len() >= 20, "{} EVS packets", heard.len());
        assert!(heard
            .iter()
            .all(|packet| packet.payload_type == EVS_PAYLOAD_TYPE));
        let (pcm, rate) = decode_evs(&heard, fmtp);
        let (rms, share) = tone_share(&pcm[pcm.len() / 2..], rate, 1000);
        assert!(rms > 1000.0, "G.711 to EVS is audible: rms {rms}");
        assert!(share > 0.8, "G.711 to EVS keeps the tone: share {share}");
    }

    /// An EVS caller bridged to a G.711 callee: the call transcodes both ways with the audio intact.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_evs_caller_is_transcoded_to_a_g711_callee_and_back() {
        g711_evs_call_carries_a_tone_both_ways(true).await;
    }

    /// A G.711 caller bridged to an EVS callee: the same, with the roles swapped.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_g711_caller_is_transcoded_to_an_evs_callee_and_back() {
        g711_evs_call_carries_a_tone_both_ways(false).await;
    }

    /// A peer that declares `max-red` sends each frame again in the next packet (the registration
    /// refers to RFC 4867 §8.1, where a repeat is an ordinary frame of a later packet and the RTP
    /// timestamp is that of the packet's first frame). The pipeline decodes each frame once: G.711
    /// comes out at the rate the frames were made, not at twice that with the tone broken up.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn frames_a_peer_sends_again_in_a_later_packet_are_decoded_once() {
        let fmtp = "bw=nb-wb;dtx=0;hf-only=1;max-red=40";
        let (engine, (phone_a, near_addr), (phone_b, _)) =
            relay_on("evs-redundant", evs_media(fmtp), |addr| {
                sdp_single_codec(addr, 8, "PCMA")
            })
            .await;
        assert!(engine.media().is_media_call("evs-redundant"));
        let frames = evs_tone_payloads(fmtp, 40, 1000);
        // one frame is a table-of-contents octet and its bits (no CMR octet was asked for)
        assert!(frames.iter().all(|frame| frame[0] & 0x80 == 0));
        for (index, frame) in frames.iter().enumerate() {
            let (timestamp, payload) = if index == 0 {
                (0, frame.clone())
            } else {
                // the previous frame again, then this one: [ToC (F=1), ToC, bits, bits]
                let previous = &frames[index - 1];
                let mut payload = vec![previous[0] | 0x40, frame[0]];
                payload.extend_from_slice(&previous[1..]);
                payload.extend_from_slice(&frame[1..]);
                ((index as u32 - 1) * 320, payload)
            };
            let packet = rtp_packet(
                EVS_PAYLOAD_TYPE,
                index as u16,
                timestamp,
                0x0E0E_0E0E,
                &payload,
            );
            phone_a.send_to(&packet, near_addr).await.expect("send");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let heard = collect_packets(&phone_b, 100).await;
        assert!(
            (30..=40).contains(&heard.len()),
            "one G.711 packet per frame sent, not per frame carried: {}",
            heard.len()
        );
        let pcm = decode_g711(&heard, true);
        let (rms, share) = tone_share(&pcm[pcm.len() / 2..], 8000, 1000);
        assert!(rms > 1000.0, "audible: rms {rms}");
        assert!(share > 0.8, "the tone is unbroken: share {share}");
    }

    /// A peer's codec mode request steers what is sent back to it (3GPP TS 26.445 A.2.2.1.1): the
    /// header-full CMR octet of a payload A sends changes the size of the compact frames B's audio
    /// is encoded to for A, clamped to A's `br-recv`, and "no request" returns to the start rate.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_peers_cmr_changes_the_rate_sent_back_to_it() {
        use siphon_rtp_codec::evs::frame::PrimaryRate;
        use siphon_rtp_codec::evs::rtp::{Cmr, RequestedRate};
        use siphon_rtp_codec::evs_fmtp::EvsBandwidth;
        let fmtp = "bw=nb-wb;dtx=0;br-recv=5.9-16.4";
        let (engine, (phone_a, near_addr), (phone_b, far_addr)) =
            relay_on("evs-cmr", evs_media(fmtp), |addr| {
                sdp_single_codec(addr, 8, "PCMA")
            })
            .await;
        assert!(engine.media().is_media_call("evs-cmr"));
        let request = |rate: PrimaryRate| {
            Cmr::Primary {
                bandwidth: EvsBandwidth::Wideband,
                rate: RequestedRate::Fixed(rate),
            }
            .to_octet()
            .expect("a CMR octet")
        };
        // a header-full payload of A's: the CMR octet, then one 13.2 kbit/s frame
        let from_a = |sequence: u16, cmr: u8| {
            let mut payload = vec![cmr, 0x04];
            payload.extend(noise(33, u32::from(sequence)));
            evs_packet(sequence, &payload)
        };
        let mut sequence = 0u16;
        let mut b_index = 0u16;
        // the compact payload size B's audio is encoded to, after A sent `cmr` (None: nothing sent)
        let mut sizes_after = async |cmr: Option<u8>| {
            if let Some(cmr) = cmr {
                phone_a
                    .send_to(&from_a(sequence, cmr), near_addr)
                    .await
                    .expect("a send");
                sequence += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            for _ in 0..10 {
                phone_b
                    .send_to(&alaw_tone_packet(b_index, 0x0C0C_0C0C, 1000), far_addr)
                    .await
                    .expect("b send");
                b_index += 1;
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            let heard = collect_packets(&phone_a, 20).await;
            assert!(heard.len() >= 5, "{} packets", heard.len());
            // the last packets, after the request took hold
            heard
                .iter()
                .rev()
                .take(4)
                .map(|packet| packet.payload.len())
                .collect::<Vec<_>>()
        };
        // the start rate, 13.2 kbit/s: 264 bits
        assert_eq!(sizes_after(None).await, [33; 4], "13.2 kbit/s to start");
        // 7.2 kbit/s: 144 bits
        assert_eq!(
            sizes_after(Some(request(PrimaryRate::Rate7200))).await,
            [18; 4],
            "a request for 7.2 kbit/s"
        );
        // 24.4 kbit/s asked, 16.4 kbit/s allowed by br-recv: 328 bits
        assert_eq!(
            sizes_after(Some(request(PrimaryRate::Rate24400))).await,
            [41; 4],
            "a request above br-recv is clamped to 16.4 kbit/s"
        );
        // withdrawn: back to where the stream started
        assert_eq!(
            sizes_after(Some(0xFF)).await,
            [33; 4],
            "no request returns to the start rate"
        );
    }
}

/// An EVS offer in a build with the `evs` feature, answered by AMR-WB, is bridged and carries a tone
/// both ways, in either role.
#[cfg(all(feature = "evs", feature = "amr"))]
mod amr_wb {
    use super::*;

    fn amr_wb_media(addr: SocketAddr) -> String {
        format!(
            "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
             m=audio {port} RTP/AVP 96\r\na=rtpmap:96 AMR-WB/16000\r\n\
             a=fmtp:96 mode-change-capability=2\r\na=rtcp-mux\r\n",
            ip = addr.ip(),
            port = addr.port(),
        )
    }

    /// An RFC 4867 bandwidth-efficient AMR-WB packet of a tone, `index` of a stream.
    fn amr_wb_tone_packet(
        encoder: &mut Box<dyn siphon_rtp_codec::Encoder>,
        index: u16,
        ssrc: u32,
    ) -> Vec<u8> {
        let pcm: Vec<i16> = (0..320usize)
            .map(|offset| {
                let time = (usize::from(index) * 320 + offset) as f64 / 16_000.0;
                ((time * 1000.0 * std::f64::consts::TAU).sin() * 8000.0) as i16
            })
            .collect();
        let mut payload = vec![0u8; 256];
        let written = encoder.encode(&pcm, &mut payload).expect("amr-wb");
        rtp_packet(96, index, u32::from(index) * 320, ssrc, &payload[..written])
    }

    async fn amr_wb_evs_call_carries_a_tone_both_ways(evs_is_a: bool) {
        use siphon_rtp_codec::factory::{decoder_for, encoder_for, CodecSpec};
        let fmtp = "bw=nb-wb;dtx=0";
        let call_id = if evs_is_a { "evs-amr-a" } else { "amr-evs-a" };
        let (engine, (phone_a, near_addr), (phone_b, far_addr)) = if evs_is_a {
            relay_on(call_id, evs_media(fmtp), amr_wb_media).await
        } else {
            relay_on(call_id, amr_wb_media, evs_media(fmtp)).await
        };
        assert!(engine.media().is_media_call(call_id), "the call transcodes");
        let (evs_phone, evs_engine, amr_phone, amr_engine) = if evs_is_a {
            (&phone_a, near_addr, &phone_b, far_addr)
        } else {
            (&phone_b, far_addr, &phone_a, near_addr)
        };
        let amr_spec = CodecSpec::new(96, "AMR-WB", 16_000, 1, 20);
        // EVS to AMR-WB
        for (sequence, payload) in evs_tone_payloads(fmtp, 40, 1000).iter().enumerate() {
            evs_phone
                .send_to(&evs_packet(sequence as u16, payload), evs_engine)
                .await
                .expect("evs send");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let heard = collect_packets(amr_phone, 60).await;
        assert!(heard.len() >= 20, "{} AMR-WB packets", heard.len());
        let mut decoder = decoder_for(&amr_spec).expect("amr-wb decoder");
        let mut pcm = Vec::new();
        for packet in &heard {
            let mut out = vec![0i16; 320];
            let written = decoder.decode(&packet.payload, &mut out).expect("amr-wb");
            pcm.extend_from_slice(&out[..written]);
        }
        let (rms, share) = tone_share(&pcm[pcm.len() / 2..], 16_000, 1000);
        assert!(rms > 1000.0, "EVS to AMR-WB is audible: rms {rms}");
        assert!(share > 0.8, "EVS to AMR-WB keeps the tone: share {share}");
        // AMR-WB to EVS
        let mut encoder = encoder_for(&amr_spec).expect("amr-wb encoder");
        for index in 0..40u16 {
            amr_phone
                .send_to(
                    &amr_wb_tone_packet(&mut encoder, index, 0x0D0D_0D0D),
                    amr_engine,
                )
                .await
                .expect("amr send");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let heard = collect_packets(evs_phone, 60).await;
        assert!(heard.len() >= 20, "{} EVS packets", heard.len());
        let (pcm, rate) = decode_evs(&heard, fmtp);
        let (rms, share) = tone_share(&pcm[pcm.len() / 2..], rate, 1000);
        assert!(rms > 1000.0, "AMR-WB to EVS is audible: rms {rms}");
        assert!(share > 0.8, "AMR-WB to EVS keeps the tone: share {share}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_evs_caller_is_transcoded_to_an_amr_wb_callee_and_back() {
        amr_wb_evs_call_carries_a_tone_both_ways(true).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_amr_wb_caller_is_transcoded_to_an_evs_callee_and_back() {
        amr_wb_evs_call_carries_a_tone_both_ways(false).await;
    }
}

/// With the `evs` feature EVS is a transcode target the engine offers (on its own payload type with
/// the full bit rate and bandwidth range) and a capability the node advertises; without it, neither.
#[test]
fn evs_is_offered_and_advertised_only_with_the_evs_feature() {
    let targets = super::transcode_codec_specs("EVS");
    let lowercase = super::transcode_codec_specs("evs");
    let codecs = super::supported_codecs();
    let advertised = codecs.iter().any(|name| name.eq_ignore_ascii_case("EVS"));
    if cfg!(feature = "evs") {
        assert_eq!(targets.len(), 1, "{targets:?}");
        assert_eq!(targets, lowercase);
        assert_eq!(targets[0].payload_type, 127);
        assert_eq!(targets[0].clock_rate_hz, 16_000);
        assert!(advertised, "{codecs:?}");
    } else {
        assert!(targets.is_empty());
        assert!(lowercase.is_empty());
        assert!(!advertised, "{codecs:?}");
    }
}
