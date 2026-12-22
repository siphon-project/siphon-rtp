//! The production echo canceller (MDF + GCC-PHAT delay estimation + two-path DTD) against **real
//! speech**: the 30 s recording committed for the neural-VAD conformance test
//! (`tests/vectors/neural_vad_speech.pcm`, 16 kHz, see `tests/vectors/README.md`).
//!
//! Why real speech and not the shaped noise the unit tests use. Shaped noise leaves every bin of the
//! correlation block occupied, speech does not: most of a speech block's bins are nearly empty, the
//! phase transform gives every bin unit weight whatever it holds, and what fills the empty ones (the
//! block edge's leakage, phase-coherent between *any* two signals) decides the correlation surface. A
//! no-echo line with a caller talking over the far end therefore false-locked on speech about half the
//! time while passing every test written against shaped noise. These tests are the ones that notice.
//!
//! The vector is one recording, so the two "talkers" are two stretches of it that never overlap in
//! content (a far end and a caller that say different things, with the same voice). There is no second
//! committed speech vector, and none is added: a second voice would be third-party audio.
//!
//! Public API only. A scenario is a far-end stream, a microphone stream made of an echo of it (a
//! four-tap path 60 ms behind) plus whatever else the scenario puts on the line, and a 20 ms frame
//! loop; what is asserted is what a caller would hear.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use siphon_rtp_dsp::{DelayReport, EchoCanceller, Resampler};

/// The committed 16 kHz speech recording (30 s).
const SPEECH_16K: &[u8] = include_bytes!("vectors/neural_vad_speech.pcm");

fn speech(rate_hz: u32) -> Vec<i16> {
    let wide: Vec<i16> = SPEECH_16K
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| i16::from_le_bytes(*pair))
        .collect();
    if rate_hz == 16_000 {
        return wide;
    }
    let mut narrow = Vec::new();
    Resampler::new(16_000, rate_hz)
        .expect("resampler")
        .process(&wide, &mut narrow);
    narrow
}

/// `seconds` of the recording from `start_seconds` (wrapping), scaled by `gain`.
fn segment(rate_hz: u32, start_seconds: f32, seconds: usize, gain: f32) -> Vec<f32> {
    let source = speech(rate_hz);
    let start = (start_seconds * rate_hz as f32) as usize;
    (0..seconds * rate_hz as usize)
        .map(|index| gain * f32::from(source[(start + index) % source.len()]) / 32_768.0)
        .collect()
}

fn to_i16(value: f32) -> i16 {
    (value * 32_768.0).round().clamp(-32_768.0, 32_767.0) as i16
}

/// Deterministic white noise in `[-amplitude, amplitude]`.
fn noise(len: usize, amplitude: f32, seed: u64) -> Vec<f32> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            amplitude * ((state >> 40) as f32 / (1u64 << 24) as f32 * 2.0 - 1.0)
        })
        .collect()
}

/// A 100 ms on / 100 ms off DTMF digit stream (RFC 4733 event frequencies) from `start_seconds` to the
/// end, one pseudo-random digit after another.
fn dtmf(rate_hz: u32, seconds: usize, start_seconds: f32, seed: u64) -> Vec<f32> {
    let lows = [697.0f32, 770.0, 852.0, 941.0];
    let highs = [1209.0f32, 1336.0, 1477.0, 1633.0];
    let segment_len = rate_hz as usize / 10;
    let mut out = vec![0.0f32; seconds * rate_hz as usize];
    let start = (start_seconds * rate_hz as f32) as usize;
    let picks = noise(2 * (out.len() / (2 * segment_len) + 1), 1.0, seed);
    let mut digit = 0usize;
    let mut n = start;
    while n + segment_len <= out.len() {
        let low = lows[((picks[2 * digit] * 0.5 + 0.5) * 3.999) as usize];
        let high = highs[((picks[2 * digit + 1] * 0.5 + 0.5) * 3.999) as usize];
        for index in 0..segment_len {
            let t = (n + index) as f32 / rate_hz as f32;
            out[n + index] = 0.3
                * ((2.0 * std::f32::consts::PI * low * t).sin()
                    + (2.0 * std::f32::consts::PI * high * t).sin());
        }
        digit += 1;
        n += 2 * segment_len;
    }
    out
}

/// `far` through a four-tap symmetric path at `gain`, `delay` samples behind.
fn echo_of(far: &[f32], gain: f32, delay: usize) -> Vec<f32> {
    let taps = [0.125 * gain, 0.375 * gain, 0.375 * gain, 0.125 * gain];
    (0..far.len())
        .map(|n| {
            taps.iter()
                .enumerate()
                .filter(|(tap, _)| n >= delay + tap)
                .map(|(tap, weight)| weight * far[n - delay - tap])
                .sum()
        })
        .collect()
}

/// The production build: 64 ms MDF tail, 256 ms search window, GCC-PHAT lock, two-path DTD.
fn production(rate_hz: u32) -> EchoCanceller {
    let tail = (rate_hz * 64 / 1000) as usize;
    let search = ((rate_hz * 256 / 1000) as usize).min(EchoCanceller::MAX_DELAY_SEARCH_SAMPLES);
    EchoCanceller::with_mdf_delay_estimation(rate_hz, tail, search)
        .expect("build")
        .with_two_path_dtd()
}

struct Run {
    /// Frame index of the first lock, if any.
    first_lock: Option<usize>,
    /// Frames the canceller rewrote.
    altered: usize,
    /// Microphone-aligned output (the canceller's own latency removed).
    output: Vec<f32>,
}

fn run(rate_hz: u32, microphone: &[f32], far: &[f32]) -> Run {
    let mut canceller = production(rate_hz);
    let latency = canceller.mdf_block_size().expect("mdf");
    let frame = canceller.frame_samples();
    let mic: Vec<i16> = microphone.iter().map(|&v| to_i16(v)).collect();
    let far: Vec<i16> = far.iter().map(|&v| to_i16(v)).collect();
    let frames = mic.len().min(far.len()) / frame;
    let mut out = vec![0i16; frames * frame];
    let mut first_lock = None;
    let mut altered = 0;
    for index in 0..frames {
        let range = index * frame..(index + 1) * frame;
        let mut samples = mic[range.clone()].to_vec();
        canceller.cancel(&mut samples, &far[range.clone()]);
        if samples != mic[range.clone()] {
            altered += 1;
        }
        out[range].copy_from_slice(&samples);
        while let Some(report) = canceller.take_delay_report() {
            if let DelayReport::Locked(lock) = report {
                if lock.first_lock && first_lock.is_none() {
                    first_lock = Some(index);
                }
            }
        }
    }
    // The MDF delays its output by one block; shift it back so it lines up with the microphone.
    let output = (0..frames * frame)
        .map(|n| f32::from(out.get(n + latency).copied().unwrap_or(0)) / 32_768.0)
        .collect();
    Run {
        first_lock,
        altered,
        output,
    }
}

/// ERLE in dB of `output` against the echo it should have removed, over `[from, to)` seconds:
/// `Σ echo² / Σ (output − (mic − echo))²`. 0 dB is a pass-through, negative is worse than that.
fn erle_db(
    rate_hz: u32,
    microphone: &[f32],
    echo: &[f32],
    output: &[f32],
    from: f32,
    to: f32,
) -> f64 {
    let (start, end) = (
        (from * rate_hz as f32) as usize,
        (to * rate_hz as f32) as usize,
    );
    let end = end.min(output.len());
    let (mut echo_energy, mut error_energy) = (0.0f64, 0.0f64);
    for n in start..end {
        let ideal = f64::from(microphone[n] - echo[n]);
        let error = f64::from(output[n]) - ideal;
        echo_energy += f64::from(echo[n]).powi(2);
        error_energy += error * error;
    }
    10.0 * (echo_energy.max(1e-12) / error_energy.max(1e-12)).log10()
}

fn mix(parts: &[&[f32]]) -> Vec<f32> {
    let len = parts.iter().map(|part| part.len()).min().unwrap_or(0);
    (0..len)
        .map(|n| parts.iter().map(|part| part[n]).sum())
        .collect()
}

// ---- no echo on the line: nothing may be located, nothing may be rewritten ----

/// Two real talkers that share nothing, no echo: far end `0 s..`, caller from `near_start`. The
/// canceller must stay out of the way (#402): no lock, not one rewritten frame.
fn no_echo_pair(rate_hz: u32, near_start: f32, near_gain: f32) -> Run {
    let far = segment(rate_hz, 0.0, 28, 1.0);
    let near: Vec<f32> = segment(rate_hz, near_start, 28, near_gain);
    run(rate_hz, &near, &far)
}

#[test]
fn a_real_talker_over_a_real_far_end_with_no_echo_is_never_located() {
    let mut located = Vec::new();
    for rate_hz in [16_000u32, 8_000] {
        for near_start in [11.0f32, 13.0, 15.0, 17.0] {
            for near_gain in [1.0f32, 0.3] {
                let outcome = no_echo_pair(rate_hz, near_start, near_gain);
                if outcome.first_lock.is_some() || outcome.altered > 0 {
                    located.push((
                        rate_hz,
                        near_start,
                        near_gain,
                        outcome.first_lock,
                        outcome.altered,
                    ));
                }
            }
        }
    }
    assert!(
        located.is_empty(),
        "(rate, caller start s, caller gain, first lock frame, frames rewritten) on a line with no \
         echo: {located:?}"
    );
}

#[test]
fn dtmf_over_a_real_far_end_with_no_echo_is_never_located() {
    let mut located = Vec::new();
    for rate_hz in [16_000u32, 8_000] {
        for start in [2.0f32, 5.0, 9.0] {
            let far = segment(rate_hz, 0.0, 28, 1.0);
            let near = dtmf(rate_hz, 28, start, 7);
            let outcome = run(rate_hz, &near, &far);
            if outcome.first_lock.is_some() || outcome.altered > 0 {
                located.push((rate_hz, start, outcome.first_lock, outcome.altered));
            }
        }
    }
    assert!(
        located.is_empty(),
        "(rate, digits start s, first lock frame, frames rewritten) on a line with no echo: {located:?}"
    );
}

// ---- an echo of real speech: located early, cancelled ----

#[test]
fn an_echo_of_real_speech_is_located_within_three_seconds_and_cancelled() {
    for rate_hz in [16_000u32, 8_000] {
        for gain in [0.4f32, 0.1] {
            let far = segment(rate_hz, 0.0, 28, 1.0);
            let echo = echo_of(&far, gain, (rate_hz * 60 / 1000) as usize);
            let outcome = run(rate_hz, &echo, &far);
            let lock = outcome.first_lock.expect("an echo this clean is located");
            assert!(
                lock <= 150,
                "rate {rate_hz} gain {gain}: first lock at frame {lock} (150 frames = 3 s)"
            );
            let erle = erle_db(rate_hz, &echo, &echo, &outcome.output, 24.0, 28.0);
            assert!(
                erle >= 20.0,
                "rate {rate_hz} gain {gain}: ERLE {erle:.1} dB over the last 4 s"
            );
        }
    }
}

// ---- a caller talking over the echo ----
//
// The recording has no stretch that is both a far end and a caller with a controlled echo-to-noise
// ratio, and the defect below is about exactly that ratio, so this scenario uses speech-shaped
// noise: a 4 Hz syllabic envelope over coloured noise.

fn shaped_speech(rate_hz: u32, seconds: usize, seed: u64) -> Vec<f32> {
    let uniform = noise(seconds * rate_hz as usize, 1.0, seed);
    let phase = (uniform[0] * 0.5 + 0.5) * std::f32::consts::PI;
    let mut state = 0.0f32;
    uniform
        .iter()
        .enumerate()
        .map(|(n, &sample)| {
            let t = n as f32 / rate_hz as f32;
            let envelope = 0.5 + 0.5 * (2.0 * std::f32::consts::PI * 4.0 * t + phase).sin();
            let envelope = 0.08 + 0.92 * envelope * envelope;
            state = 0.35 * sample + 0.65 * state;
            state * envelope * 0.9
        })
        .collect()
}

/// A caller who is silent except for `from..to` seconds.
fn only_between(rate_hz: u32, mut signal: Vec<f32>, from: f32, to: f32) -> Vec<f32> {
    for (n, sample) in signal.iter_mut().enumerate() {
        let t = n as f32 / rate_hz as f32;
        if t < from || t >= to {
            *sample = 0.0;
        }
    }
    signal
}

/// Line noise at -34 dBFS peak (white, in the microphone), a far end and a caller that talks over the
/// echo for 15 s: with the echo about 10 dB over the noise no block ever removes the 10 dB that
/// convergence is judged by, so the filter has to be protected from the caller by something else.
/// Without that it learns the caller (0 dB or worse during the talk, 6 dB left over afterwards, the
/// noise-limited ceiling being 15).
#[test]
fn a_noisy_uplink_keeps_its_double_talk_protection() {
    let rate_hz = 8_000u32;
    let mut missed = Vec::new();
    for seed in 0..6u64 {
        let far = shaped_speech(rate_hz, 35, 100 + seed);
        let echo = echo_of(&far, 0.2, (rate_hz * 60 / 1000) as usize);
        let caller = only_between(rate_hz, shaped_speech(rate_hz, 35, 200 + seed), 10.0, 25.0);
        let line_noise = noise(far.len(), 0.0175, 300 + seed);
        let microphone = mix(&[&echo, &caller, &line_noise]);
        let outcome = run(rate_hz, &microphone, &far);
        let during = erle_db(rate_hz, &microphone, &echo, &outcome.output, 12.0, 25.0);
        let after = erle_db(rate_hz, &microphone, &echo, &outcome.output, 31.0, 35.0);
        if during < 4.0 || after < 12.0 {
            missed.push((
                seed,
                (during * 10.0).round() / 10.0,
                (after * 10.0).round() / 10.0,
            ));
        }
    }
    assert!(
        missed.is_empty(),
        "(seed, ERLE dB during the talk, ERLE dB after it): {missed:?}"
    );
}

// ---- a caller who talks over the start of the far end, and a path that moves in place ----

/// ERLE over the last 10 s of a 60 s call (the recording wraps) in which the caller (a stretch of the
/// recording that shares no content with the far end) speaks for one second shortly after the far end
/// starts: hello over a greeting. The filter is still bootstrapping, so it learns the caller, and
/// whatever protects it afterwards must not hold it there.
fn erle_after_hello(
    rate_hz: u32,
    gain: f32,
    talk: (f32, f32),
    caller_start: f32,
    line_noise_peak: f32,
) -> f64 {
    let far = segment(rate_hz, 0.0, 60, 1.0);
    let echo = echo_of(&far, gain, (rate_hz * 60 / 1000) as usize);
    let caller = only_between(
        rate_hz,
        segment(rate_hz, caller_start - talk.0, 60, 1.0),
        talk.0,
        talk.1,
    );
    let line_noise = noise(far.len(), line_noise_peak, 400 + caller_start as u64);
    let microphone = mix(&[&echo, &caller, &line_noise]);
    let outcome = run(rate_hz, &microphone, &far);
    erle_db(rate_hz, &microphone, &echo, &outcome.output, 50.0, 60.0)
}

fn hello_misses(gain: f32, floor_db: f64, talks: &[(f32, f32)]) -> Vec<(u32, f32, f32, f64)> {
    let mut missed = Vec::new();
    for rate_hz in [8_000u32, 16_000] {
        for &talk in talks {
            for caller_start in [10.0f32, 14.0, 18.0] {
                let erle = erle_after_hello(rate_hz, gain, talk, caller_start, 0.0);
                if erle < floor_db {
                    missed.push((rate_hz, talk.0, caller_start, (erle * 10.0).round() / 10.0));
                }
            }
        }
    }
    missed
}

#[test]
fn a_caller_saying_hello_over_a_greeting_at_gain_0_1_does_not_leave_the_echo_uncancelled() {
    let missed = hello_misses(0.1, 15.0, &[(1.6, 2.6), (2.0, 3.0)]);
    assert!(
        missed.is_empty(),
        "(rate, caller talks from s, caller stretch from s, ERLE dB over the last 10 s): {missed:?}"
    );
}

#[test]
fn a_caller_saying_hello_over_a_greeting_at_gain_0_03_does_not_leave_the_echo_uncancelled() {
    let missed = hello_misses(0.03, 5.0, &[(1.6, 2.6), (2.0, 3.0)]);
    assert!(
        missed.is_empty(),
        "(rate, caller talks from s, caller stretch from s, ERLE dB over the last 10 s): {missed:?}"
    );
}

/// A caller over the start of the call on a line with white noise at about -58 dBFS (RMS), where the
/// echo at gain 0.1 is only some 20 dB over the noise: a quiet syllable drops the background's
/// echo-only correlation under its threshold now and then. A copy that needs one unbroken run of
/// blocks completes on 11 of the 18 cases of the sweep below and leaves the wrecked foreground under
/// 9 dB over the last 10 s on the rest; a run that a missed block only shortens repairs 16 of 18. A
/// count over a sweep (both rates, hello over a greeting and a caller over the first 15 s, three
/// caller stretches each) rather than hand-picked cases, so no one case decides it: at least 15 of
/// 18 must be repaired. The sweep is 18 cases, not more, because each is a 60 s call.
#[test]
fn a_caller_over_the_start_on_a_noisy_line_is_cancelled_again_afterwards() {
    let mut repaired = 0;
    let mut cases = 0;
    let mut missed = Vec::new();
    for rate_hz in [8_000u32, 16_000] {
        for talk in [(1.6f32, 2.6f32), (2.0, 3.0), (0.0, 15.0)] {
            for caller_start in [10.0f32, 14.0, 22.0] {
                let erle = erle_after_hello(rate_hz, 0.1, talk, caller_start, 0.002);
                cases += 1;
                if erle >= 9.0 {
                    repaired += 1;
                } else {
                    missed.push((rate_hz, talk.0, caller_start, (erle * 10.0).round() / 10.0));
                }
            }
        }
    }
    assert!(
        repaired >= 15,
        "only {repaired} of {cases} cases over 9 dB; (rate, caller talks from s, caller stretch from s, \
         ERLE dB over the last 10 s) of the rest: {missed:?}"
    );
}

/// A caller who talks over the whole start of the call (the first 15 s) at a low echo gain: both
/// filters learn the caller during the bootstrap and the foreground is then held by its double-talk
/// freeze. The background must not keep a filter that is louder than the microphone for the rest of
/// the call: it restarts from zero and repairs the foreground well inside the 35 s that follow.
#[test]
fn a_caller_talking_over_the_whole_start_at_gain_0_1_is_cancelled_again_afterwards() {
    let missed = hello_misses(0.1, 15.0, &[(0.0, 15.0)]);
    assert!(
        missed.is_empty(),
        "(rate, caller talks from s, caller stretch from s, ERLE dB over the last 10 s): {missed:?}"
    );
}

#[test]
fn a_caller_talking_over_the_whole_start_at_gain_0_03_is_cancelled_again_afterwards() {
    let missed = hello_misses(0.03, 5.0, &[(0.0, 15.0)]);
    assert!(
        missed.is_empty(),
        "(rate, caller talks from s, caller stretch from s, ERLE dB over the last 10 s): {missed:?}"
    );
}

/// A random 40 ms path: a direct tap, then a decaying random tail, scaled to `energy`.
fn random_path(rate_hz: u32, seed: u64, energy: f32) -> Vec<f32> {
    let taps = (rate_hz * 40 / 1000) as usize;
    let random = noise(taps, 1.0, seed);
    let mut path: Vec<f32> = (0..taps)
        .map(|k| {
            if k == 0 {
                0.9
            } else {
                0.35 * random[k] * (-(k as f32) / (rate_hz as f32 * 0.012)).exp()
            }
        })
        .collect();
    let total: f32 = path.iter().map(|tap| tap * tap).sum();
    let scale = (energy / total).sqrt();
    path.iter_mut().for_each(|tap| *tap *= scale);
    path
}

/// `far` through `path_before` until `swap_at` seconds and through `path_after` from then on, both
/// `delay` samples behind (the delay estimate stays valid, only the path inside it changes).
fn echo_through_swapped_paths(
    rate_hz: u32,
    far: &[f32],
    path_before: &[f32],
    path_after: &[f32],
    swap_at: f32,
    delay: usize,
) -> Vec<f32> {
    let swap = (swap_at * rate_hz as f32) as usize;
    (0..far.len())
        .map(|n| {
            let path = if n < swap { path_before } else { path_after };
            path.iter()
                .enumerate()
                .filter(|(tap, _)| n >= delay + tap)
                .map(|(tap, weight)| weight * far[n - delay - tap])
                .sum()
        })
        .collect()
}

/// An echo path that changes in place (the same delay, an unrelated 40 ms response of equal energy)
/// after the filter has converged on the old one. Every block under the double-talk threshold used to
/// re-arm the freeze for good, so a filter that had latched converged stayed wrong.
#[test]
fn an_echo_path_swapped_in_place_is_cancelled_again_within_ten_seconds() {
    let mut missed = Vec::new();
    for rate_hz in [8_000u32, 16_000] {
        for seed in 0..3u64 {
            let far = segment(rate_hz, 0.0, 28, 1.0);
            let before = random_path(rate_hz, 10 + seed, 0.09);
            let after = random_path(rate_hz, 20 + seed, 0.09);
            let echo = echo_through_swapped_paths(
                rate_hz,
                &far,
                &before,
                &after,
                10.0,
                (rate_hz * 60 / 1000) as usize,
            );
            let outcome = run(rate_hz, &echo, &far);
            let erle = erle_db(rate_hz, &echo, &echo, &outcome.output, 20.0, 28.0);
            if erle < 15.0 {
                missed.push((rate_hz, seed, (erle * 10.0).round() / 10.0));
            }
        }
    }
    assert!(
        missed.is_empty(),
        "(rate, seed, ERLE dB over 20 to 28 s, the path having changed at 10 s): {missed:?}"
    );
}
