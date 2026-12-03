use super::*;
use crate::evs::frame::{AmrWbIoMode, PrimaryRate};
use crate::evs::rtp::cmr::RequestedRate;
use crate::evs::rtp::payload::Packet;
use crate::factory::{decoder_for, CodecSpec};

fn spec(fmtp: &str, ptime_ms: u8) -> CodecSpec {
    CodecSpec::new(96, "EVS", 16_000, 1, ptime_ms)
        .with_evs_params(Some(EvsParams::parse(fmtp).unwrap()))
}

/// The encoder is built directly: `encoder_for` still refuses EVS until the engine offers it.
fn encoder(fmtp: &str, ptime_ms: u8) -> Box<dyn Encoder> {
    Box::new(EvsRtpEncoder::negotiated(&EvsParams::parse(fmtp).unwrap(), ptime_ms).unwrap())
}

/// A voiced-looking frame: a pulse train through a resonance.
fn speech(samples: usize, offset: usize) -> Vec<i16> {
    let (mut first, mut second) = (0.0f64, 0.0f64);
    (0..samples)
        .map(|index| {
            let pulse = if (index + offset).is_multiple_of(100) {
                6000.0
            } else {
                0.0
            };
            let value = pulse + 1.6 * first - 0.8 * second;
            second = first;
            first = value;
            (value * 0.5).clamp(-20_000.0, 20_000.0) as i16
        })
        .collect()
}

fn primary(bandwidth: EvsBandwidth, rate: PrimaryRate) -> Cmr {
    Cmr::Primary {
        bandwidth,
        rate: RequestedRate::Fixed(rate),
    }
}

/// Encode `frames` frames of speech and return the payload lengths.
fn lengths(encoder: &mut dyn Encoder, frames: usize) -> Vec<usize> {
    let samples = encoder.frame_samples();
    let mut out = vec![0u8; 4096];
    (0..frames)
        .map(|frame| {
            let pcm = speech(samples, frame * samples);
            encoder.encode(&pcm, &mut out).unwrap()
        })
        .collect()
}

#[test]
fn the_input_rate_and_the_frame_follow_the_bandwidth_and_ptime() {
    for (fmtp, rate) in [
        ("bw=nb", 8_000),
        ("bw=nb-wb", 16_000),
        ("bw=nb-swb", 32_000),
        ("bw=nb-fb", 48_000),
        ("", 48_000),
    ] {
        let encoder = encoder(fmtp, 20);
        assert_eq!(encoder.params().sample_rate_hz, rate, "{fmtp}");
        assert_eq!(encoder.frame_samples(), rate as usize / 50, "{fmtp}");
        assert_eq!(encoder.rtp_clock_rate_hz(), 16_000);
        assert!(!encoder.is_stateless());
    }
    let encoder = encoder("bw=nb-wb", 60);
    assert_eq!(encoder.params().ptime_ms, 60);
    assert_eq!(encoder.frame_samples(), 960);
    // not a multiple of the frame: the nearest below, at least one frame, at most 12
    assert_eq!(super::tests::encoder("bw=nb-wb", 50).params().ptime_ms, 40);
    assert_eq!(super::tests::encoder("bw=nb-wb", 0).params().ptime_ms, 20);
    assert_eq!(
        super::tests::encoder("bw=nb-wb", 255).params().ptime_ms,
        240
    );
}

#[test]
fn a_configuration_the_encoder_cannot_honour_is_refused() {
    for fmtp in [
        "bw=nb;br=32",
        "ch-aw-recv=3;br=7.2",
        "bw=swb-fb;evs-mode-switch=1",
    ] {
        assert!(
            matches!(
                EvsRtpEncoder::negotiated(&EvsParams::parse(fmtp).unwrap(), 20),
                Err(CodecError::Unsupported(_))
            ),
            "{fmtp}"
        );
    }
    // a malformed parameter is refused too, as for the decoder
    let params = EvsParams {
        malformed: true,
        ..EvsParams::default()
    };
    assert!(EvsRtpEncoder::negotiated(&params, 20).is_err());
}

#[test]
fn a_wrong_sized_frame_or_a_small_output_buffer_is_an_error_not_a_panic() {
    let mut encoder = encoder("br=13.2;bw=nb-wb;dtx=0", 20);
    let mut out = [0u8; 4096];
    assert!(matches!(
        encoder.encode(&[0; 100], &mut out),
        Err(CodecError::BadFrameSize {
            expected: 320,
            got: 100
        })
    ));
    let pcm = speech(320, 0);
    assert!(matches!(
        encoder.encode(&pcm, &mut out[..10]),
        Err(CodecError::OutputTooSmall { .. })
    ));
    // and it still encodes afterwards
    assert_eq!(encoder.encode(&pcm, &mut out).unwrap(), 33);
}

#[test]
fn a_13_2_frame_is_33_octets_compact_and_34_header_full() {
    let compact = lengths(&mut *encoder("br=13.2;bw=nb-wb;dtx=0", 20), 10);
    assert!(compact.iter().all(|length| *length == 33), "{compact:?}");
    let header_full = lengths(&mut *encoder("br=13.2;bw=nb-wb;dtx=0;hf-only=1", 20), 10);
    assert!(
        header_full.iter().all(|length| *length == 34),
        "{header_full:?}"
    );
}

#[test]
fn several_frames_make_one_header_full_packet() {
    let mut encoder = encoder("br=13.2;bw=nb-wb;dtx=0", 60);
    let samples = encoder.frame_samples();
    let mut out = [0u8; 4096];
    let written = encoder.encode(&speech(samples, 0), &mut out).unwrap();
    // 3 ToC octets and 3 frames of 33 octets
    assert_eq!(written, 3 + 3 * 33);
    let packet = Packet::parse(&out[..written], false).unwrap();
    assert_eq!(packet.frame_count(), 3);
}

#[test]
fn dtx_sends_a_sid_then_nothing_between_updates() {
    let mut encoder = encoder("br=13.2;bw=nb-wb;dtx=1", 20);
    let samples = encoder.frame_samples();
    let mut out = [0u8; 4096];
    let mut sizes = Vec::new();
    for frame in 0..100 {
        let pcm = if frame < 10 {
            speech(samples, frame * samples)
        } else {
            vec![0; samples]
        };
        sizes.push(encoder.encode(&pcm, &mut out).unwrap());
    }
    assert!(sizes[..10].iter().all(|size| *size == 33), "{sizes:?}");
    // the primary SID is 48 bits, compact
    // after the hangover: a SID, then nothing until the next update
    assert!(sizes[10..].contains(&6), "no SID in {sizes:?}");
    assert!(sizes[10..].contains(&0), "DTX sent every frame: {sizes:?}");
    assert!(
        sizes[10..].iter().all(|size| matches!(size, 33 | 6 | 0)),
        "{sizes:?}"
    );
}

#[test]
fn dtx_off_never_stays_silent() {
    let mut encoder = encoder("br=13.2;bw=nb-wb;dtx=0", 20);
    let samples = encoder.frame_samples();
    let mut out = [0u8; 4096];
    for _ in 0..30 {
        assert!(encoder.encode(&vec![0; samples], &mut out).unwrap() > 0);
    }
}

#[test]
fn a_codec_mode_request_from_the_engine_changes_the_next_frame() {
    let mut encoder = encoder("br=7.2-32;bw=nb-wb;dtx=0", 20);
    assert_eq!(lengths(&mut *encoder, 3), [33, 33, 33]);
    // the raw header-full CMR octet: wideband 32 kbit/s
    encoder.request_mode(0xA7);
    assert_eq!(lengths(&mut *encoder, 3), [80, 80, 80]);
    // a request above the range is clamped to its top (br 32 here), one below to its bottom
    encoder.request_mode(0xAB);
    assert_eq!(lengths(&mut *encoder, 2), [80, 80]);
    encoder.request_mode(0xA1);
    assert_eq!(lengths(&mut *encoder, 2), [18, 18]);
    // 15 withdraws it: back to where the stream started
    encoder.request_mode(crate::NO_MODE_REQUEST);
    assert_eq!(lengths(&mut *encoder, 2), [33, 33]);
    // a byte with no H bit that is not "none" is not a CMR
    encoder.request_mode(0xA7);
    encoder.request_mode(0x07);
    assert_eq!(lengths(&mut *encoder, 1), [80]);
}

#[test]
fn the_cmr_parameter_set_to_minus_one_ignores_requests() {
    let mut encoder = encoder("br=7.2-32;bw=nb-wb;dtx=0;cmr=-1", 20);
    encoder.request_mode(0xA7);
    assert_eq!(lengths(&mut *encoder, 2), [33, 33]);
}

#[test]
fn a_request_for_the_amr_wb_io_mode_needs_evs_mode_switch() {
    let io = Cmr::AmrWbIo(AmrWbIoMode::from_index(2).unwrap())
        .to_octet()
        .unwrap();
    let mut without = encoder("br=7.2-32;bw=nb-wb;dtx=0", 20);
    without.request_mode(io);
    assert_eq!(lengths(&mut *without, 2), [33, 33]);
    let mut with = encoder("br=7.2-32;bw=nb-wb;dtx=0;evs-mode-switch=1", 20);
    // starts in IO mode 2 (12.65 kbit/s): 253 bits, 3 + 253 padded to 256, compact
    assert_eq!(lengths(&mut *with, 2), [32, 32]);
    with.request_mode(0xA4);
    assert_eq!(lengths(&mut *with, 2), [33, 33]);
    with.request_mode(io);
    assert_eq!(lengths(&mut *with, 2), [32, 32]);
}

#[test]
fn a_channel_aware_request_switches_the_partial_copy_on() {
    let mut encoder = EvsRtpEncoder::negotiated(
        &EvsParams::parse("br=7.2-32;bw=nb-swb;dtx=0;hf-only=1").unwrap(),
        20,
    )
    .unwrap();
    assert!(encoder.send_mode().channel_aware.is_none());
    assert!(encoder.request_cmr(Cmr::ChannelAware {
        bandwidth: EvsBandwidth::Wideband,
        high_criticality: true,
        offset: 3,
    }));
    assert_eq!(
        encoder
            .send_mode()
            .channel_aware
            .map(|setting| setting.offset),
        Some(3)
    );
    let samples = encoder.frame_samples();
    let mut out = [0u8; 4096];
    for frame in 0..6 {
        let written = encoder
            .encode(&speech(samples, frame * samples), &mut out)
            .unwrap();
        // the channel-aware frame is a 13.2 kbit/s frame of 33 octets plus its ToC
        assert_eq!(written, 34, "frame {frame}");
    }
    // the request is repeated: no change, so no new mode
    assert!(!encoder.request_cmr(Cmr::ChannelAware {
        bandwidth: EvsBandwidth::Wideband,
        high_criticality: true,
        offset: 3,
    }));
    // a withdrawn request ends it
    assert!(encoder.request_cmr(Cmr::NoRequest));
    assert!(encoder.send_mode().channel_aware.is_none());
}

#[test]
fn a_cmr_this_side_asks_for_goes_into_the_payloads_and_keeps_them_header_full() {
    let mut encoder =
        EvsRtpEncoder::negotiated(&EvsParams::parse("br=13.2;bw=nb-wb;dtx=0").unwrap(), 20)
            .unwrap();
    let samples = encoder.frame_samples();
    let mut out = [0u8; 4096];
    let request = primary(EvsBandwidth::Wideband, PrimaryRate::Rate24400);
    assert!(encoder.set_outgoing_request(Some(request)));
    for frame in 0..2 {
        let written = encoder
            .encode(&speech(samples, frame * samples), &mut out)
            .unwrap();
        // CMR octet, ToC, 33 octets
        assert_eq!(written, 35);
        assert_eq!(out[0], 0xA6, "wideband 24.4 kbit/s");
        let packet = Packet::parse(&out[..written], false).unwrap();
        assert_eq!(packet.cmr(), Some(request));
    }
    assert!(encoder.set_outgoing_request(None));
    assert_eq!(
        encoder.encode(&speech(samples, 0), &mut out).unwrap(),
        33,
        "compact again"
    );
    // a request with no octet is refused
    assert!(!encoder.set_outgoing_request(Some(Cmr::Unassigned(0xE8))));
}

#[test]
fn cmr_one_sends_a_cmr_octet_in_every_header_full_payload_and_minus_one_never() {
    let mut always = EvsRtpEncoder::negotiated(
        &EvsParams::parse("br=13.2;bw=nb-wb;dtx=0;cmr=1").unwrap(),
        20,
    )
    .unwrap();
    let samples = always.frame_samples();
    let mut out = [0u8; 4096];
    let written = always.encode(&speech(samples, 0), &mut out).unwrap();
    assert_eq!((written, out[0]), (35, 0xFF), "no request is 0xFF");
    let mut never = EvsRtpEncoder::negotiated(
        &EvsParams::parse("br=13.2;bw=nb-wb;dtx=0;cmr=-1").unwrap(),
        20,
    )
    .unwrap();
    assert!(!never.set_outgoing_request(Some(Cmr::NoRequest)));
    assert_eq!(never.encode(&speech(samples, 0), &mut out).unwrap(), 33);
}

#[test]
fn hf_only_never_pads_and_the_default_pads_a_colliding_payload() {
    // a header-full payload of one 2.8 kbit/s frame (first bit 1) is 8 octets, not a compact size,
    // and needs no padding in either mode; the guaranteed collision is covered by the packetizer's
    // own tests. Here: the same stream in both modes differs only by the compact form.
    let mut compact = encoder("br=5.9;bw=nb-wb;dtx=0", 20);
    let mut header_full = encoder("br=5.9;bw=nb-wb;dtx=0;hf-only=1", 20);
    let a = lengths(&mut *compact, 40);
    let b = lengths(&mut *header_full, 40);
    for (compact, header_full) in a.iter().zip(&b) {
        assert!(
            compact == header_full || compact + 1 == *header_full,
            "{a:?} against {b:?}"
        );
    }
}

#[test]
fn what_the_encoder_writes_the_decoder_decodes_as_a_smoke_check() {
    for fmtp in [
        "br=13.2;bw=nb-wb;dtx=0",
        "br=24.4;bw=nb-wb;dtx=0;hf-only=1",
        "evs-mode-switch=1;bw=nb-wb;dtx=0",
        "br=9.6;bw=nb;dtx=0",
    ] {
        let mut encoder = encoder(fmtp, 20);
        let mut decoder = decoder_for(&spec_for_decoder(fmtp)).unwrap();
        let samples = encoder.frame_samples();
        let mut payload = [0u8; 4096];
        let mut pcm = vec![0i16; decoder.frame_samples() * 12];
        let mut energy = 0i64;
        for frame in 0..30 {
            let written = encoder
                .encode(&speech(samples, frame * samples), &mut payload)
                .unwrap();
            let decoded = decoder.decode(&payload[..written], &mut pcm).unwrap();
            assert_eq!(decoded, decoder.frame_samples(), "{fmtp}");
            energy += pcm[..decoded]
                .iter()
                .map(|s| i64::from(*s).pow(2))
                .sum::<i64>();
        }
        assert!(energy > 0, "{fmtp}: silence came out");
    }
}

/// The decoder of the stream the peer's parameters describe, for what we send: the peer sends no
/// wider than it accepts here, and the receive-side limits are the send-side ones in this test.
fn spec_for_decoder(fmtp: &str) -> CodecSpec {
    let params = EvsParams::parse(fmtp).unwrap();
    let params = EvsParams {
        bandwidth_send: params.bandwidth_recv.or(params.bandwidth),
        ..params
    };
    CodecSpec::new(96, "EVS", 16_000, 1, 20).with_evs_params(Some(params))
}

#[test]
fn a_header_full_cmr_the_decoder_read_is_the_request_for_the_other_direction() {
    let spec = spec("bw=nb-wb;hf-only=1", 20);
    let mut decoder = decoder_for(&spec).unwrap();
    let mut pcm = vec![0i16; 4096];
    assert_eq!(decoder.last_mode_request(), None);
    // CMR WB 13.2 kbit/s, then a 13.2 kbit/s frame ToC and its 33 zero octets
    let mut payload = vec![0xA4, 0x04];
    payload.extend([0u8; 33]);
    decoder.decode(&payload, &mut pcm).unwrap();
    assert_eq!(decoder.last_mode_request(), Some(0xA4));
    // "no request" and no CMR are None
    payload[0] = 0xFF;
    decoder.decode(&payload, &mut pcm).unwrap();
    assert_eq!(decoder.last_mode_request(), None);
    decoder.decode(&payload[1..], &mut pcm).unwrap();
    assert_eq!(decoder.last_mode_request(), None);
}

/// Narrowband content at `samples` per frame: a few sinusoids below 3 kHz under a slow envelope,
/// so the detector sees nothing above 4 kHz whatever the sampling rate. `rate_hz` is the rate of
/// the PCM handed to the encoder.
fn narrowband_speech(samples: usize, rate_hz: usize, frame: usize) -> Vec<i16> {
    (0..samples)
        .map(|index| {
            let time = (frame * samples + index) as f64 / rate_hz as f64;
            let envelope = 0.6 + 0.4 * (2.0 * std::f64::consts::PI * 3.0 * time).sin();
            let tones: f64 = [220.0, 640.0, 1_450.0, 2_600.0]
                .iter()
                .map(|hertz| (2.0 * std::f64::consts::PI * hertz * time).sin())
                .sum();
            (tones * envelope * 3_000.0) as i16
        })
        .collect()
}

/// The coded bandwidth (`bwidth` of the encoder state) after each of `frames` frames of
/// narrowband input, with `silence` frames of digital silence after them.
fn coded_bandwidths(fmtp: &str, frames: usize, silence: usize) -> Vec<i16> {
    let mut encoder = EvsRtpEncoder::negotiated(&EvsParams::parse(fmtp).unwrap(), 20).unwrap();
    let samples = encoder.frame_samples();
    let rate_hz = samples * 50;
    let mut out = vec![0u8; 4096];
    let mut bandwidths = Vec::new();
    for frame in 0..frames + silence {
        let pcm = if frame < frames {
            narrowband_speech(samples, rate_hz, frame)
        } else {
            vec![0i16; samples]
        };
        encoder.encode(&pcm, &mut out).unwrap();
        bandwidths.push(encoder.state.bwidth);
    }
    bandwidths
}

/// The reference encoder codes the bandwidth the signal has and has no lowest bandwidth, so there
/// is no reference output of a floored stream to compare against: this checks the floor itself,
/// on the encoder state the codec reads the bandwidth from.
///
/// The detector needs about 480 frames of narrowband input before it drops from its start
/// bandwidth, so the streams run 700.
#[test]
fn narrowband_input_is_coded_at_or_above_the_bandwidth_floor() {
    use crate::evs::cnst::{FB, SWB};
    // with no floor the detector's answer stands: narrowband in the end
    let free = coded_bandwidths("br=13.2;bw=nb-wb;dtx=0", 700, 0);
    assert!(
        free[600..].iter().all(|bandwidth| *bandwidth == NB),
        "the test signal must be narrowband, and the floor what moves it: {free:?}"
    );
    for (fmtp, floor) in [
        ("br=13.2;bw=wb;dtx=0", WB),
        ("br=24.4;bw=wb-swb;dtx=0", WB),
        ("br=13.2;bw=swb;dtx=0", SWB),
        ("br=24.4;bw=fb;dtx=0", FB),
        // DTX on, and silence after the speech: the SID frames keep the floor too
        ("br=13.2;bw=wb-swb", WB),
        ("br=13.2;bw=swb", SWB),
    ] {
        let coded = coded_bandwidths(fmtp, 700, 60);
        assert!(
            coded.iter().all(|bandwidth| *bandwidth >= floor),
            "{fmtp}: {coded:?}"
        );
    }
}

/// The lowest rates [`SendConfig`] keeps for a floor are the lowest the encoder codes that wide.
#[test]
fn the_lowest_rate_for_a_floor_is_the_lowest_that_codes_it() {
    use crate::evs::cnst::{FB, SWB};
    use crate::evs_fmtp::BITRATES;
    for (bandwidth, floor, lowest) in [("swb", SWB, 9_600), ("fb", FB, 16_400)] {
        for rate in BITRATES {
            // the encoder as the rate alone sets it up, no clamp of the rate range
            let kbps = format!("{}.{}", rate / 1000, (rate % 1000) / 100);
            let fmtp = format!("br={kbps};bw=nb-{bandwidth};dtx=0");
            // `bw=nb-..` has no floor, so ask the encoder for the floor directly
            let mut encoder =
                EvsRtpEncoder::negotiated(&EvsParams::parse(&fmtp).unwrap(), 20).unwrap();
            encoder.config.bandwidth_floor = match floor {
                SWB => EvsBandwidth::SuperWideband,
                _ => EvsBandwidth::Fullband,
            };
            let samples = encoder.frame_samples();
            let mut out = vec![0u8; 4096];
            let mut last = NB;
            for frame in 0..40 {
                let pcm = narrowband_speech(samples, samples * 50, frame);
                encoder.encode(&pcm, &mut out).unwrap();
                last = encoder.state.bwidth;
            }
            assert_eq!(
                last >= floor,
                rate >= lowest,
                "{bandwidth} at {rate} bit/s: {last}"
            );
        }
    }
}
