//! The fax tone detector against tones it did not make: spandsp's modem connect-tone generator
//! (`tests/vectors/fax-tones`, written by `tools/fax-fixtures/run_tones.sh`; `manifest.json` records
//! that spandsp's own detector hears each file), clean and under noise, and against recorded speech,
//! which must never read as a fax tone.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::fs;
use std::path::PathBuf;

use siphon_rtp_dsp::{FaxTone, FaxToneDetection, FaxToneDetector};

fn load_pcm(path: &str) -> Vec<i16> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(path);
    let bytes = fs::read(&path).expect("committed PCM vector");
    assert_eq!(bytes.len() % 2, 0, "{}: not whole samples", path.display());
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| i16::from_le_bytes(pair))
        .collect()
}

/// Every detection over `samples` at `rate`, fed in 20 ms frames.
fn detect(samples: &[i16], rate: u32) -> Vec<FaxToneDetection> {
    let mut detector = FaxToneDetector::new(rate).unwrap();
    samples
        .chunks(rate as usize / 50)
        .filter_map(|frame| detector.process(frame))
        .collect()
}

/// `samples` with deterministic white noise added `snr_db` below the tone's own level.
fn with_noise(samples: &[i16], snr_db: f64) -> Vec<i16> {
    let active: Vec<f64> = samples
        .iter()
        .filter(|&&sample| sample != 0)
        .map(|&sample| f64::from(sample))
        .collect();
    let power = active.iter().map(|sample| sample * sample).sum::<f64>() / active.len() as f64;
    // Uniform noise on [-a, a] has power a²/3.
    let amplitude = (3.0 * power / 10f64.powf(snr_db / 10.0)).sqrt();
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    samples
        .iter()
        .map(|&sample| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let uniform = (state >> 11) as f64 / (1u64 << 53) as f64 * 2.0 - 1.0;
            (f64::from(sample) + amplitude * uniform)
                .round()
                .clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16
        })
        .collect()
}

/// The tone spandsp wrote in `name`, heard once and placed where the tone starts in the file. That
/// is after the file's 200 ms lead-in and, for an answer tone, after the 200 ms of silence spandsp
/// puts first as T.30 §4.1.1 asks of a called terminal, so it is read from the samples.
fn assert_heard(name: &str, tone: FaxTone) {
    let samples = load_pcm(&format!("fax-tones/{name}.pcm"));
    let starts_ms = samples.iter().position(|&sample| sample != 0).unwrap() as u64 / 8;
    for (label, signal) in [
        ("clean", samples.clone()),
        ("20 dB SNR", with_noise(&samples, 20.0)),
    ] {
        let detections = detect(&signal, 8_000);
        assert_eq!(
            detections
                .iter()
                .map(|detection| detection.tone)
                .collect::<Vec<_>>(),
            [tone],
            "{name} ({label}): {detections:?}"
        );
        assert!(
            detections[0].start_offset_ms.abs_diff(starts_ms) <= 50,
            "{name} ({label}): the tone starts at {starts_ms} ms: {detections:?}"
        );
    }
}

#[test]
fn spandsp_cng_is_heard_as_cng() {
    assert_heard("cng", FaxTone::Cng);
}

#[test]
fn spandsp_ced_is_heard_as_ced() {
    assert_heard("ced", FaxTone::Ced);
}

#[test]
fn spandsp_answer_tones_of_v8_and_v25_are_heard_as_ced() {
    for name in ["ans-pr", "ansam", "ansam-pr"] {
        assert_heard(name, FaxTone::Ced);
    }
}

#[test]
fn recorded_speech_is_never_a_fax_tone() {
    let speech = load_pcm("neural_vad_speech.pcm");
    assert!(detect(&speech, 16_000).is_empty());
    // The same speech at 8 kHz: every second sample of a band limited to below 4 kHz by the
    // recording's own content is close enough for a negative test.
    let narrow: Vec<i16> = speech.iter().step_by(2).copied().collect();
    assert!(detect(&narrow, 8_000).is_empty());
}
