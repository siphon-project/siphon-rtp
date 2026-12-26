//! Criterion perf gate for a bot joined to a call: the per-tick cost an egress direction pays to
//! mix the bot in (queue push + `JoinBed::refill` + `mix_into`) and the transport task's per-frame cost to fan
//! one decoded frame to its hearers. `cargo bench -p siphon-rtp-media --bench join_bed_bench`.
//!
//! Each is one 20 ms frame at the egress rates the transcode path selects. The neighbour to hold
//! these against is `playback_bench`: an overlay mix is the same shape of work (add a source into
//! the frame the leg is about to encode).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};
use siphon_rtp_media::bridge::join::{JoinBed, JoinPlayoutWriter};

/// The egress rates a transcoding leg selects, with the 20 ms frame each implies.
const EGRESS_RATES: [(&str, u32, usize); 3] = [
    ("8k", 8_000, 160),
    ("16k", 16_000, 320),
    ("48k", 48_000, 960),
];

fn ramp(samples: usize) -> Vec<i16> {
    (0..samples).map(|n| ((n * 37) % 4_000) as i16).collect()
}

/// One tick of the bed: push a frame into the queue, refill the ring, mix it in. The push and the
/// refill are in the figure because an empty ring would measure the early return, not the mix.
fn bench_mix(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("join_bed_mix");
    for (name, rate, samples) in EGRESS_RATES {
        let (mut writer, reader, _) = JoinPlayoutWriter::new(rate, rate, None).expect("rate");
        let mut bed = JoinBed::new(rate, reader);
        let bot = ramp(samples);
        let mut party = ramp(samples);
        group.bench_function(BenchmarkId::from_parameter(name), |bencher| {
            bencher.iter(|| {
                writer.push_frame(&bot);
                bed.refill();
                black_box(bed.mix_into(black_box(&mut party)))
            });
        });
    }
    group.finish();
}

/// Push a frame and refill, without the mix: the difference to `join_bed_mix` is the mix itself.
/// The ring is never drained here, so it runs full and each refill drops the oldest samples.
fn bench_refill(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("join_bed_refill");
    for (name, rate, samples) in EGRESS_RATES {
        let (mut writer, reader, _) = JoinPlayoutWriter::new(rate, rate, None).expect("rate");
        let mut bed = JoinBed::new(rate, reader);
        let bot = ramp(samples);
        group.bench_function(BenchmarkId::from_parameter(name), |bencher| {
            bencher.iter(|| {
                writer.push_frame(&bot);
                black_box(bed.refill())
            });
        });
    }
    group.finish();
}

/// The transport task's per-frame cost, with the refill of each hearer in the figure (so the queues
/// drain): one 16 kHz bot frame fanned to an 8 kHz and a 48 kHz hearer
/// (the resampling case), and to a single equal-rate hearer (the pass-through whisper case).
fn bench_writer(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("join_writer_push");
    let bot = ramp(320);
    {
        let (mut writer, first, second) =
            JoinPlayoutWriter::new(16_000, 8_000, Some(48_000)).expect("rates");
        let mut first_bed = JoinBed::new(8_000, first);
        let mut second_bed = JoinBed::new(48_000, second.expect("second"));
        group.bench_function("join_16k_to_8k_and_48k", |bencher| {
            bencher.iter(|| {
                writer.push_frame(black_box(&bot));
                first_bed.refill();
                second_bed.refill();
            });
        });
    }
    {
        let (mut writer, first, _) = JoinPlayoutWriter::new(16_000, 16_000, None).expect("rates");
        let mut bed = JoinBed::new(16_000, first);
        group.bench_function("whisper_16k_passthrough", |bencher| {
            bencher.iter(|| {
                writer.push_frame(black_box(&bot));
                bed.refill();
            });
        });
    }
    group.finish();
}

criterion_group!(benches, bench_mix, bench_refill, bench_writer);
criterion_main!(benches);
