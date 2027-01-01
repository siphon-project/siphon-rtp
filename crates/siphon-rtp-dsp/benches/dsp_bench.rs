//! Criterion perf gates for the DSP hot paths. `cargo bench -p siphon-rtp-dsp`.
//!
//!   - `resample_8k_16k_20ms` — the telephony→voice-AI upsample of one 20 ms frame (160 → 320
//!     samples). The per-output-sample cost is a polyphase FIR dot (`siphon_rtp_simd::fir_dot_f32`).
//!   - `vad_energy_320` — the energy VAD's per-frame sum-of-squares (`fir`-free reduction via
//!     `siphon_rtp_simd::sum_sq_i16`).
//!   - `neural_vad_16k_window` — one 32 ms (512-sample) window through the whole Silero v5 graph:
//!     the 256-point transform as a filter-bank convolution, four encoder convolutions + ReLU, the
//!     LSTM cell, the output convolution and the sigmoid. ~680 K multiply-accumulates, every dot
//!     through `siphon_rtp_simd::fir_dot_f32`. This is the cost per 32 ms per concurrent call.
//!   - `neural_vad_stream_16k_20ms` / `neural_vad_stream_8k_20ms` — what a leg pays per media tick
//!     once the window cost is amortised over the frame clock (a window completes every 1.6 frames
//!     at 20 ms), narrowband additionally paying the 8 → 16 kHz polyphase resample.
//!   - `ns_8k_20ms` / `ns_16k_20ms` — one 20 ms noise-suppression frame (√Hann WOLA STFT + a real
//!     FFT/IFFT hop + the decision-directed Wiener gain over `N/2+1` bins), reported as µs/frame.
//!   - `beep_8k_20ms` / `beep_16k_20ms` — one 20 ms frame through the record-tone ("voicemail
//!     beep") detector: the √Hann WOLA analysis FFT per 16 ms hop plus the per-hop concentration /
//!     second-tone / peak-interpolation scan over the 200…3400 Hz band. Measured on a steady in-band
//!     tone, the worst case (every rule runs to completion instead of returning early).
//!   - `fax_tone_8k_20ms` / `fax_tone_16k_20ms` — the same analysis run as the CNG/CED detector on a
//!     steady 2100 Hz tone: what a leg armed with `fax_detection` pays per frame.
//!   - `aec_8k_20ms` / `aec_16k_20ms` — one NLMS echo-cancel frame (L=256): per sample a SIMD
//!     estimate dot (`siphon_rtp_simd::fir_dot_f32`) + a scalar NLMS weight update.
//!   - `aec_twopath_8k_20ms` — one two-path/NCC echo-cancel frame (L=256): two SIMD estimate dots per
//!     sample (foreground + background) + the background NLMS update + the per-frame NCC accumulators,
//!     i.e. the extra per-frame cost the double-talk-robust path pays over the single-filter one.
//!   - `aec_mdf_8k_20ms` / `aec_mdf_16k_20ms` — one 20 ms frame through the MDF / partitioned-block
//!     frequency-domain backend over a 256 ms tail (16 partitions): the overlap-save block FFTs plus the
//!     per-partition gradient-constraint IFFT/FFT pairs. The heaviest AEC path; the µs/frame informs the
//!     inline-vs-DSP-worker decision for the (later) engine integration.
//!
//! No per-frame heap on the steady-state path: the resampler reuses its history/branches and the
//! caller-owned output vector; the VAD reduces in place; the noise suppressor's FFT/WOLA/PSD scratch
//! and the canceller's weights/ring are all preallocated (a counting-allocator test asserts zero
//! per-frame allocation).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use siphon_rtp_dsp::{
    EchoCanceller, EnergyVad, FaxToneDetector, NeuralVad, NeuralVadStream, NoiseSuppressor,
    RecordToneDetector, Resampler, NEURAL_VAD_WINDOW_SAMPLES,
};

fn bench_resampler(criterion: &mut Criterion) {
    // 8 kHz → 16 kHz, one 20 ms frame (160 samples) → ~320 out: the WS/voice-AI bridge upsample.
    let input: Vec<i16> = (0..160)
        .map(|n| ((n as f32 * 0.1).sin() * 8000.0) as i16)
        .collect();

    criterion.bench_function("resample_8k_16k_20ms", |bencher| {
        let mut resampler = Resampler::new(8000, 16000).expect("build");
        let mut output = Vec::with_capacity(400);
        bencher.iter(|| {
            output.clear();
            resampler.process(black_box(&input), &mut output);
            black_box(output.len())
        });
    });
}

fn bench_vad_energy(criterion: &mut Criterion) {
    // One 20 ms frame at 16 kHz (320 samples).
    let frame: Vec<i16> = (0..320).map(|n| (n as i16).wrapping_mul(101)).collect();

    criterion.bench_function("vad_energy_320", |bencher| {
        bencher.iter(|| black_box(EnergyVad::energy(black_box(&frame))));
    });
}

fn bench_neural_vad(criterion: &mut Criterion) {
    // A deterministic voiced-ish window: harmonics under a slow envelope, so the network runs its
    // full path (a silent window takes the same instruction count — there is no data-dependent
    // branching in a convolution — but a realistic input keeps the numbers honest).
    let window: Vec<i16> = (0..NEURAL_VAD_WINDOW_SAMPLES)
        .map(|index| {
            let time = index as f32 / 16_000.0;
            let envelope = 0.6 + 0.4 * (2.0 * std::f32::consts::PI * 4.0 * time).sin();
            let voiced = (2.0 * std::f32::consts::PI * 140.0 * time).sin()
                + 0.5 * (2.0 * std::f32::consts::PI * 420.0 * time).sin()
                + 0.25 * (2.0 * std::f32::consts::PI * 1_100.0 * time).sin();
            (voiced * envelope * 6_000.0) as i16
        })
        .collect();

    // The headline number: one 32 ms window through the whole graph — the 256-point transform as a
    // filter-bank convolution, four encoder convolutions with ReLU, the LSTM cell, the output
    // convolution and the sigmoid. This is paid once per 32 ms per concurrent call.
    criterion.bench_function("neural_vad_16k_window", |bencher| {
        let mut detector = NeuralVad::new();
        bencher.iter(|| black_box(detector.speech_probability(black_box(&window))));
    });

    // What the WS bridge actually pays per media tick: most 20 ms frames only accumulate, and one
    // in every 1.6 frames completes a window and runs the network. Amortised, this is the per-frame
    // cost a leg carries.
    let frame_16k: Vec<i16> = (0..320).map(|index| window[index % window.len()]).collect();
    criterion.bench_function("neural_vad_stream_16k_20ms", |bencher| {
        let mut stream = NeuralVadStream::new(16_000).expect("build");
        bencher.iter(|| black_box(stream.is_speech(black_box(&frame_16k))));
    });

    // The narrowband leg additionally pays an 8 → 16 kHz polyphase resample of every frame.
    let frame_8k: Vec<i16> = (0..160)
        .map(|index| window[(index * 2) % window.len()])
        .collect();
    criterion.bench_function("neural_vad_stream_8k_20ms", |bencher| {
        let mut stream = NeuralVadStream::new(8_000).expect("build");
        bencher.iter(|| black_box(stream.is_speech(black_box(&frame_8k))));
    });
}

fn bench_noise_suppression(criterion: &mut Criterion) {
    // A deterministic noisy 20 ms frame; the suppressor runs the STFT hops internally.
    let make_frame = |frame_len: usize, seed: u32| -> Vec<i16> {
        let mut lcg = seed;
        (0..frame_len)
            .map(|index| {
                lcg = lcg.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let voiced = 3000.0 * (index as f32 * 0.16).sin();
                let noise = ((lcg >> 8) as i32 % 4000 - 2000) as f32;
                (voiced + noise) as i16
            })
            .collect()
    };

    let mut nb = NoiseSuppressor::new(8_000).expect("build");
    let nb_frame = make_frame(160, 0x1111);
    criterion.bench_function("ns_8k_20ms", |bencher| {
        let mut frame = nb_frame.clone();
        bencher.iter(|| {
            frame.copy_from_slice(&nb_frame);
            nb.process(black_box(&mut frame));
            black_box(frame[0])
        });
    });

    let mut wb = NoiseSuppressor::new(16_000).expect("build");
    let wb_frame = make_frame(320, 0x2222);
    criterion.bench_function("ns_16k_20ms", |bencher| {
        let mut frame = wb_frame.clone();
        bencher.iter(|| {
            frame.copy_from_slice(&wb_frame);
            wb.process(black_box(&mut frame));
            black_box(frame[0])
        });
    });
}

fn bench_record_tone_detection(criterion: &mut Criterion) {
    // A steady in-band tone: the worst case for the detector, because every per-hop rule runs to
    // completion (a frame that fails the concentration test returns early and is cheaper).
    let make_tone = |frame_len: usize, rate: f32| -> Vec<i16> {
        (0..frame_len)
            .map(|index| {
                (8000.0 * (2.0 * std::f32::consts::PI * 1400.0 * index as f32 / rate).sin()) as i16
            })
            .collect()
    };

    let mut narrowband = RecordToneDetector::new(8_000).expect("build");
    let narrowband_frame = make_tone(160, 8_000.0);
    criterion.bench_function("beep_8k_20ms", |bencher| {
        bencher.iter(|| black_box(narrowband.process(black_box(&narrowband_frame))));
    });

    let mut wideband = RecordToneDetector::new(16_000).expect("build");
    let wideband_frame = make_tone(320, 16_000.0);
    criterion.bench_function("beep_16k_20ms", |bencher| {
        bencher.iter(|| black_box(wideband.process(black_box(&wideband_frame))));
    });

    // The fax tone detector on a steady in-band tone (the CED case: every rule runs and the run
    // keeps tracking), what a leg armed with `fax_detection` pays per frame.
    let make_ced = |frame_len: usize, rate: f32| -> Vec<i16> {
        (0..frame_len)
            .map(|index| {
                (8000.0 * (2.0 * std::f32::consts::PI * 2100.0 * index as f32 / rate).sin()) as i16
            })
            .collect()
    };
    let mut fax_narrowband = FaxToneDetector::new(8_000).expect("build");
    let fax_narrowband_frame = make_ced(160, 8_000.0);
    criterion.bench_function("fax_tone_8k_20ms", |bencher| {
        bencher.iter(|| black_box(fax_narrowband.process(black_box(&fax_narrowband_frame))));
    });
    let mut fax_wideband = FaxToneDetector::new(16_000).expect("build");
    let fax_wideband_frame = make_ced(320, 16_000.0);
    criterion.bench_function("fax_tone_16k_20ms", |bencher| {
        bencher.iter(|| black_box(fax_wideband.process(black_box(&fax_wideband_frame))));
    });
}

/// A canceller already holding a **confident** delay lock, plus the frame stream that put it there.
///
/// The estimating canceller cancels only once it has located an echo, and a periodic single-frame
/// fixture never gives it one, so benching it on such a fixture would measure an idle estimator
/// rather than what a leg with echo pays. This feeds white noise and its echo at a quarter of the
/// window until the lock lands; the bench then cycles the same frames, so the filter stays converged.
struct LockedCanceller {
    canceller: EchoCanceller,
    far: Vec<Vec<i16>>,
    near: Vec<Vec<i16>>,
}

fn locked_canceller(mut canceller: EchoCanceller) -> LockedCanceller {
    let frame = canceller.frame_samples();
    let delay = canceller
        .delay_search_range()
        .expect("an estimating canceller")
        / 4;
    let frames = 400;
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let far_stream: Vec<i16> = (0..frames * frame)
        .map(|_| {
            // xorshift64: deterministic white noise without a dependency.
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            ((state >> 48) as i16) / 3
        })
        .collect();
    let near_stream: Vec<i16> = (0..frames * frame)
        .map(|n| {
            n.checked_sub(delay)
                .map_or(0, |source| far_stream[source] / 4)
        })
        .collect();
    let far: Vec<Vec<i16>> = far_stream.chunks(frame).map(<[i16]>::to_vec).collect();
    let near: Vec<Vec<i16>> = near_stream.chunks(frame).map(<[i16]>::to_vec).collect();
    // Warm up until the lock has landed *and* the filter has had whole passes over the stream to
    // converge, so every window is measured in the same state (locked and adapting). A wide window
    // locks late (it needs three whole blocks of audio). Before the pre-peak guard the 512 ms windows
    // never left the frozen double-talk state on this fixture however long they ran, so they timed
    // the cheap frozen path (about 9 µs); with the guard they converge and time the adapting path
    // (about 28 µs, like the narrower windows). That is a state change, not a cost regression.
    let mut passes_after_lock = 0;
    for _ in 0..20 {
        for (far_frame, near_frame) in far.iter().zip(&near) {
            let mut mic = near_frame.clone();
            canceller.cancel(&mut mic, far_frame);
        }
        if canceller.estimated_bulk_delay().is_some() {
            passes_after_lock += 1;
            if passes_after_lock == 3 {
                break;
            }
        }
    }
    assert!(
        canceller.estimated_bulk_delay().is_some(),
        "the bench fixture must reach a confident lock"
    );
    assert!(
        !canceller.double_talk_active(),
        "the bench fixture must end adapting, not frozen on a double-talk verdict"
    );
    LockedCanceller {
        canceller,
        far,
        near,
    }
}

/// Bench one locked canceller, cycling its frame stream.
fn bench_locked(bencher: &mut criterion::Bencher<'_>, locked: &mut LockedCanceller) {
    let frames = locked.far.len();
    let mut index = 0;
    let mut mic = locked.near[0].clone();
    bencher.iter(|| {
        mic.copy_from_slice(&locked.near[index]);
        locked
            .canceller
            .cancel(black_box(&mut mic), black_box(&locked.far[index]));
        index = (index + 1) % frames;
        black_box(mic[0])
    });
}

/// Deterministic white noise frames (xorshift64), `frames` of `frame` samples, at `amplitude` of i16
/// full scale.
fn noise_frames(seed: u64, frames: usize, frame: usize, amplitude: f32) -> Vec<Vec<i16>> {
    let mut state = seed | 1;
    (0..frames)
        .map(|_| {
            (0..frame)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    (((state >> 40) as f32 / (1u64 << 24) as f32 * 2.0 - 1.0)
                        * amplitude
                        * 32_767.0) as i16
                })
                .collect()
        })
        .collect()
}

/// The production build at `rate`: 64 ms MDF tail, 256 ms search window, GCC-PHAT, two-path DTD.
fn production_canceller(rate: u32) -> EchoCanceller {
    EchoCanceller::with_mdf_delay_estimation(
        rate,
        (rate * 64 / 1000) as usize,
        (rate * 256 / 1000) as usize,
    )
    .expect("build")
    .with_two_path_dtd()
}

/// A leg that **never locks**: the far end and the microphone are independent loud noise, so the
/// estimator has nothing to find and runs its whole correlation (taper, two forward FFTs, the
/// phase-transformed cross-power, an inverse FFT, a full-surface peak scan) on every block for the
/// life of the call. This is what every line with no echo pays, so it is the cost a fleet mostly
/// carries, and it was unmeasured while the estimator only ever saw the frames the double-talk
/// screens let through.
fn bench_unlocked_leg(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("aec_never_locked");
    for rate in [8_000u32, 16_000] {
        let frame = (rate / 50) as usize;
        let far = noise_frames(0x1111, 400, frame, 0.3);
        let near = noise_frames(0x2222, 400, frame, 0.3);
        let mut canceller = production_canceller(rate);
        let mut mic = near[0].clone();
        // Past the first whole blocks, so the estimator is in its steady cost.
        for _ in 0..2 {
            for (far_frame, near_frame) in far.iter().zip(&near) {
                mic.copy_from_slice(near_frame);
                canceller.cancel(&mut mic, far_frame);
            }
        }
        assert!(
            canceller.estimated_bulk_delay().is_none(),
            "the bench fixture must stay unlocked"
        );
        let mut index = 0;
        group.bench_function(format!("{}k_20ms", rate / 1000), |bencher| {
            bencher.iter(|| {
                mic.copy_from_slice(&near[index]);
                canceller.cancel(black_box(&mut mic), black_box(&far[index]));
                index = (index + 1) % far.len();
                black_box(mic[0])
            });
        });
    }
    group.finish();
}

/// A **locked** leg with a caller talking over the echo all the time: the estimator keeps taking every
/// block (its peak is flat, so it widens and scans the whole surface), the MDF holds its frozen
/// double-talk state and still pays the filter, the NCC and the divergence test, and the near end is
/// louder than the echo. The state a barge-in call lives in.
fn bench_double_talk_leg(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("aec_double_talk");
    for rate in [8_000u32, 16_000] {
        let mut locked = locked_canceller(production_canceller(rate));
        let frame = locked.canceller.frame_samples();
        let talker = noise_frames(0x3333, locked.near.len(), frame, 0.4);
        for (near_frame, talk) in locked.near.iter_mut().zip(&talker) {
            for (sample, &extra) in near_frame.iter_mut().zip(talk) {
                *sample = sample.saturating_add(extra);
            }
        }
        // Let the verdict settle on the talker.
        for _ in 0..3 {
            for (far_frame, near_frame) in locked.far.iter().zip(&locked.near) {
                let mut mic = near_frame.clone();
                locked.canceller.cancel(&mut mic, far_frame);
            }
        }
        assert!(
            locked.canceller.double_talk_active(),
            "the bench fixture must end in the double-talk state"
        );
        group.bench_function(format!("{}k_20ms", rate / 1000), |bencher| {
            bench_locked(bencher, &mut locked);
        });
    }
    group.finish();
}

/// Speech-shaped frames: coloured noise (one-pole low-pass) under a syllabic envelope (about 4 Hz,
/// never closing, so every block of the far end stays excited), deterministic.
fn syllable_frames(seed: u64, frames: usize, frame: usize, amplitude: f32) -> Vec<Vec<i16>> {
    let mut state = seed | 1;
    let mut low_passed = 0.0f32;
    let mut sample_index = 0usize;
    (0..frames)
        .map(|_| {
            (0..frame)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    let white = (state >> 40) as f32 / (1u64 << 24) as f32 * 2.0 - 1.0;
                    low_passed = 0.7 * low_passed + 0.3 * white;
                    let phase = sample_index as f32 * 4.0 / frame as f32 / 50.0;
                    sample_index += 1;
                    let envelope = 0.55 + 0.45 * (2.0 * std::f32::consts::PI * phase).sin();
                    (low_passed * envelope * amplitude * 32_767.0) as i16
                })
                .collect()
        })
        .collect()
}

/// The **parted, both-filters-adapting** state of the two-path MDF at the engine's long-tail
/// posture: the background runs as a filter of its own and adapts on every far-end-active block while
/// the foreground adapts too, so each block pays two filters (two outputs, two error transforms, two
/// sets of per-partition gradient constraints). `aec_long_tail` times the state before that (white
/// noise far end, clean echo, the foreground adapting with a shadowing background, one filter's
/// cost): the best case. (CI only compiles the criterion benches, `--no-run`; the 10% regression gate is
/// the iai-callgrind set, so none of the AEC benches is gated.) On speech the foreground
/// freezes within seconds of a caller speaking over the far end, the two part, and they stay parted
/// until a copy or a reset joins them, which a line with a little noise on it rarely provokes, so
/// this is the state a call spends most of its time in and the figure to size by.
///
/// The fixture is one 8 s pass of speech-shaped far end (coloured noise under a syllabic envelope),
/// a 3 ms echo path at a quarter of its level, line noise at -54 dBFS peak, and a caller of the far
/// end's level over one second of it (a hello over a greeting). It is cycled, so the number is the
/// mean over the cycle: the second of caller (parted, foreground frozen, background adapting) and the
/// seven after it (parted, both adapting). The setup asserts that the background runs and the
/// foreground is not held for at least 70% of the frames.
fn bench_parted_state(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("aec_parted_state");
    // `millis == 0` is the production estimating build (64 ms filter, 256 ms search window), the
    // others are the long-tail posture at that tail.
    for &(rate, millis) in &[
        (8_000u32, 64u32),
        (8_000, 256),
        (8_000, 512),
        (8_000, 1_000),
        (8_000, 0),
        (16_000, 64),
        (16_000, 256),
        (16_000, 512),
        (16_000, 1_000),
        (16_000, 0),
    ] {
        let frame = (rate / 50) as usize;
        let path = (rate * 3 / 1000) as usize;
        let frames = 400;
        let far = syllable_frames(0x5EED_0001, frames, frame, 0.3);
        let far_stream: Vec<i16> = far.iter().flatten().copied().collect();
        let echo_stream: Vec<i16> = (0..far_stream.len())
            .map(|n| {
                n.checked_sub(path)
                    .map_or(0, |source| far_stream[source] / 4)
            })
            .collect();
        let echo: Vec<Vec<i16>> = echo_stream.chunks(frame).map(<[i16]>::to_vec).collect();
        let caller = syllable_frames(0x5EED_0002, frames, frame, 0.3);
        let line_noise = noise_frames(0x5EED_0003, frames, frame, 0.002);
        // The caller speaks over frames 20..70 (one second, a hello over a greeting) of each pass.
        let talking: Vec<Vec<i16>> = (0..frames)
            .map(|index| {
                (0..frame)
                    .map(|n| {
                        let talk = if (20..70).contains(&index) {
                            caller[index][n]
                        } else {
                            0
                        };
                        echo[index][n]
                            .saturating_add(talk)
                            .saturating_add(line_noise[index][n])
                    })
                    .collect()
            })
            .collect();
        let mut canceller = if millis == 0 {
            production_canceller(rate)
        } else {
            EchoCanceller::with_mdf_long_tail(rate, (rate * millis / 1000) as usize)
                .expect("build")
                .with_two_path_dtd()
        };
        let mut mic = echo[0].clone();
        let mut states = vec![(false, false); frames];
        for pass in 0..12 {
            for (index, (far_frame, talking_frame)) in far.iter().zip(&talking).enumerate() {
                mic.copy_from_slice(talking_frame);
                canceller.cancel(&mut mic, far_frame);
                if pass == 11 {
                    let parted = canceller.background_is_running();
                    states[index] = (parted, canceller.double_talk_active());
                }
            }
        }
        let both = states.iter().filter(|state| state.0 && !state.1).count();
        assert!(
            both * 10 >= frames * 7,
            "the bench fixture must spend its cycle with both filters adapting ({both} of {frames} frames)"
        );
        let mut index = 0;
        let name = if millis == 0 {
            format!("{}k_production", rate / 1000)
        } else {
            format!("{}k_{millis}ms", rate / 1000)
        };
        group.bench_function(name, |bencher| {
            bencher.iter(|| {
                mic.copy_from_slice(&talking[index]);
                canceller.cancel(black_box(&mut mic), black_box(&far[index]));
                index = (index + 1) % frames;
                black_box(mic[0])
            });
        });
    }
    group.finish();
}

fn bench_aec(criterion: &mut Criterion) {
    const TAIL: usize = 256;

    // A far-end (reference) and a near-end microphone frame; near carries an echo-like copy of far.
    let far_8k: Vec<i16> = (0..160)
        .map(|n| ((n as f32 * 0.13).sin() * 8_000.0) as i16)
        .collect();
    let near_8k: Vec<i16> = (0..160)
        .map(|n| ((n as f32 * 0.13).sin() * 2_000.0 + (n as f32 * 0.05).sin() * 3_000.0) as i16)
        .collect();

    criterion.bench_function("aec_8k_20ms", |bencher| {
        let mut canceller = EchoCanceller::new(8_000, TAIL).expect("build");
        let mut near = near_8k.clone();
        bencher.iter(|| {
            near.copy_from_slice(&near_8k);
            canceller.cancel(black_box(&mut near), black_box(&far_8k));
            black_box(near[0])
        });
    });

    let far_16k: Vec<i16> = (0..320)
        .map(|n| ((n as f32 * 0.09).sin() * 8_000.0) as i16)
        .collect();
    let near_16k: Vec<i16> = (0..320)
        .map(|n| ((n as f32 * 0.09).sin() * 2_000.0 + (n as f32 * 0.04).sin() * 3_000.0) as i16)
        .collect();

    criterion.bench_function("aec_16k_20ms", |bencher| {
        let mut canceller = EchoCanceller::new(16_000, TAIL).expect("build");
        let mut near = near_16k.clone();
        bencher.iter(|| {
            near.copy_from_slice(&near_16k);
            canceller.cancel(black_box(&mut near), black_box(&far_16k));
            black_box(near[0])
        });
    });

    // The two-path/NCC double-talk detector: a second (foreground) estimate dot per sample plus the
    // per-frame NCC accumulators, on top of the single-filter cost above (~2× the per-sample MAC).
    criterion.bench_function("aec_twopath_8k_20ms", |bencher| {
        let mut canceller = EchoCanceller::new(8_000, TAIL)
            .expect("build")
            .with_two_path_dtd();
        let mut near = near_8k.clone();
        bencher.iter(|| {
            near.copy_from_slice(&near_8k);
            canceller.cancel(black_box(&mut near), black_box(&far_8k));
            black_box(near[0])
        });
    });

    // The amortized per-frame cost with GCC-PHAT delay estimation on: every frame buffers the raw
    // near/far into the estimation block and, once per `block_size` samples, pays two forward real
    // FFTs + a phase-transformed cross-power + an inverse FFT. Search range 512 → 1024-point blocks
    // (one GCC block every ~6.4 frames at 8 kHz).
    let mut delay_estimating =
        locked_canceller(EchoCanceller::with_delay_estimation(8_000, TAIL, 512).expect("build"));
    criterion.bench_function("aec_delayest_8k_20ms", |bencher| {
        bench_locked(bencher, &mut delay_estimating);
    });

    // What the search window costs. The estimation FFT is sized at ≥ 2× the range and rounded to a
    // power of two, so the per-block work grows with the window while the blocks themselves get
    // *rarer* (a block is `block_size` samples however long that is) — the two effects nearly cancel
    // in the amortized per-frame figure, which is exactly why the window's real prices are the two
    // this bench cannot show: the estimator's per-leg memory, and the audio needed before the first
    // lock (`FIRST_LOCK_CONFIRMATIONS` whole blocks). Both scale with the block, so a wider window is
    // cheap per frame and expensive at call setup. Swept at both media rates because the underlying
    // cap is a sample count: the same milliseconds buy a different block at 8 and 16 kHz.
    //
    // 256 ms is the engine default and 512 ms the widest window the *search* cap reaches at 16 kHz;
    // 128 ms is the previous default, kept as the comparison point for what raising it actually cost
    // per frame. Note that is the search cap, not the tail cap — the two were the same number until
    // the tail had to reach a relay-length echo path, and the long-tail sweep below now runs to 1 s.
    let mut window_group = criterion.benchmark_group("aec_delay_search_window");
    for &(rate, millis) in &[
        (8_000u32, 128u32),
        (8_000, 256),
        (8_000, 512),
        (16_000, 128),
        (16_000, 256),
        (16_000, 512),
    ] {
        let search_range = (rate * millis / 1000) as usize;
        // The engine's own configuration, so this measures what ships: a 64 ms MDF tail, the MDF
        // backend, and the two-path DTD (`build_echo_canceller`). Only the window varies.
        let tail = (rate * 64 / 1000) as usize;
        let mut locked = locked_canceller(
            EchoCanceller::with_mdf_delay_estimation(rate, tail, search_range)
                .expect("build")
                .with_two_path_dtd(),
        );
        window_group.bench_function(format!("{}k_{millis}ms", rate / 1000), |bencher| {
            bench_locked(bencher, &mut locked);
        });
    }
    window_group.finish();

    // The MDF / partitioned-block frequency-domain backend covering a 256 ms tail (2048 taps @ 8 kHz,
    // 16 partitions of 128; 4096 taps @ 16 kHz, 16 partitions of 256). Per 20 ms frame it processes one
    // or two 256-/512-point overlap-save blocks; each block is the filter FFT (an inverse), the error
    // FFT (a forward), and — per partition — the gradient-constraint IFFT/FFT pair (the canonical MDF
    // cost). This is the heaviest AEC path; the µs/frame here informs whether the engine runs it inline
    // or on a bounded DSP worker (that wiring is a later PR).
    // Loud far-end + a quiet echo-like near-end so the Geigel screen never trips and the *adapting*
    // MDF path (the per-partition gradient-constraint IFFT/FFT pairs — the dominant cost) is measured
    // every frame, not the cheap frozen-filter path.
    let far_loud_8k: Vec<i16> = (0..160)
        .map(|n| ((n as f32 * 0.13).sin() * 24_000.0) as i16)
        .collect();
    let near_quiet_8k: Vec<i16> = (0..160)
        .map(|n| ((n as f32 * 0.13).sin() * 1_500.0) as i16)
        .collect();
    const MDF_TAIL_8K: usize = 2048;
    criterion.bench_function("aec_mdf_8k_20ms", |bencher| {
        let mut canceller = EchoCanceller::with_mdf(8_000, MDF_TAIL_8K).expect("build");
        let mut near = near_quiet_8k.clone();
        bencher.iter(|| {
            near.copy_from_slice(&near_quiet_8k);
            canceller.cancel(black_box(&mut near), black_box(&far_loud_8k));
            black_box(near[0])
        });
    });

    let far_loud_16k: Vec<i16> = (0..320)
        .map(|n| ((n as f32 * 0.09).sin() * 24_000.0) as i16)
        .collect();
    let near_quiet_16k: Vec<i16> = (0..320)
        .map(|n| ((n as f32 * 0.09).sin() * 1_500.0) as i16)
        .collect();
    const MDF_TAIL_16K: usize = 4096;
    criterion.bench_function("aec_mdf_16k_20ms", |bencher| {
        let mut canceller = EchoCanceller::with_mdf(16_000, MDF_TAIL_16K).expect("build");
        let mut near = near_quiet_16k.clone();
        bencher.iter(|| {
            near.copy_from_slice(&near_quiet_16k);
            canceller.cancel(black_box(&mut near), black_box(&far_loud_16k));
            black_box(near[0])
        });
    });

    // What the long-tail posture costs, which is the number that keeps it opt-in.
    //
    // Cost is linear in the partition count `K = tail / block_size` with an **FFT** constant, not a
    // multiply-accumulate one: `process_block` runs the gradient constraint's IFFT/FFT pair inside
    // the per-partition loop, so an adapting block is `2K + 3` transforms. The sweep starts at the
    // engine's own 64 ms residual tail (`K = 4`; the estimating build adds one partition for its
    // pre-peak guard, `K = 5`, about +15% on the one-filter state, ~29% in the parted state) so the ratio to a path-length tail is read straight off, at both
    // media rates because the same milliseconds are twice the taps at 16 kHz. It ends at the 1 s
    // ceiling the engine accepts, which is the worst corner an operator sizing concurrency has to
    // budget for.
    let mut tail_group = criterion.benchmark_group("aec_long_tail");
    for &(rate, millis) in &[
        (8_000u32, 64u32),
        (8_000, 256),
        (8_000, 512),
        (8_000, 1_000),
        (16_000, 64),
        (16_000, 256),
        (16_000, 512),
        (16_000, 1_000),
    ] {
        let (far, near_template) = if rate == 8_000 {
            (&far_loud_8k, &near_quiet_8k)
        } else {
            (&far_loud_16k, &near_quiet_16k)
        };
        let tail = (rate * millis / 1000) as usize;
        tail_group.bench_function(format!("{}k_{millis}ms", rate / 1000), |bencher| {
            // The engine's own long-tail configuration: no estimator, two-path DTD.
            let mut canceller = EchoCanceller::with_mdf_long_tail(rate, tail)
                .expect("build")
                .with_two_path_dtd();
            let mut near = near_template.clone();
            bencher.iter(|| {
                near.copy_from_slice(near_template);
                canceller.cancel(black_box(&mut near), black_box(far));
                black_box(near[0])
            });
        });
    }
    tail_group.finish();

    // The residual-echo suppressor chained after the time-domain NLMS: on top of the linear cancel it
    // pays, per 20 ms frame, a √Hann WOLA STFT over the residual (one or two 256-point forward+inverse
    // FFT hops + the per-bin decision-directed Wiener gain) and an analysis-only forward FFT of the
    // frame-synchronous echo estimate. The extra per-frame cost the residual post-filter adds — the
    // number that informs whether the engine runs it inline or on a DSP worker (that wiring is a later
    // PR). Loud far-end + quiet echo-like near-end so the Geigel screen never freezes the linear filter.
    criterion.bench_function("aec_res_8k_20ms", |bencher| {
        let mut canceller = EchoCanceller::new(8_000, TAIL)
            .expect("build")
            .with_residual_suppression()
            .expect("res");
        let mut near = near_quiet_8k.clone();
        bencher.iter(|| {
            near.copy_from_slice(&near_quiet_8k);
            canceller.cancel(black_box(&mut near), black_box(&far_loud_8k));
            black_box(near[0])
        });
    });
}

criterion_group!(
    benches,
    bench_resampler,
    bench_vad_energy,
    bench_neural_vad,
    bench_noise_suppression,
    bench_record_tone_detection,
    bench_aec,
    bench_unlocked_leg,
    bench_double_talk_leg,
    bench_parted_state
);
criterion_main!(benches);
