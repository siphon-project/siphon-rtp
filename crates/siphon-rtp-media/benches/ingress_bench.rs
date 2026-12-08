//! Per-packet receive statistics (RFC 3550 §6.4.1): the cost every ingress RTP packet of every call
//! pays in `IngressStats::on_rtp` + `observe_arrival`, for the ordinary one-source stream and for
//! two sources interleaved on one stream.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use siphon_rtp_codec::factory::{encoder_for, CodecSpec};
use siphon_rtp_media::ingress::IngressStats;
use siphon_rtp_media::ssrc_mix::SsrcMixer;

fn bench_single_source(criterion: &mut Criterion) {
    let mut stats = IngressStats::new(8000);
    let mut sequence = 0u16;
    let mut timestamp = 0u32;
    let mut arrival = 0u64;
    criterion.bench_function("ingress_stats_one_source_per_packet", |bencher| {
        bencher.iter(|| {
            sequence = sequence.wrapping_add(1);
            timestamp = timestamp.wrapping_add(160);
            arrival += 20_000;
            stats.on_rtp(black_box(0x1111_2222), black_box(sequence), timestamp);
            stats.observe_arrival(black_box(arrival));
        });
    });
}

fn bench_two_interleaved_sources(criterion: &mut Criterion) {
    let mut stats = IngressStats::new(8000);
    let mut sequence = 0u16;
    let mut timestamp = 0u32;
    let mut arrival = 0u64;
    let mut second = false;
    criterion.bench_function(
        "ingress_stats_two_interleaved_sources_per_packet",
        |bencher| {
            bencher.iter(|| {
                if second {
                    stats.on_rtp(
                        black_box(0x3333_4444),
                        sequence.wrapping_add(30_000),
                        timestamp,
                    );
                } else {
                    sequence = sequence.wrapping_add(1);
                    timestamp = timestamp.wrapping_add(160);
                    stats.on_rtp(black_box(0x1111_2222), black_box(sequence), timestamp);
                }
                second = !second;
                arrival += 10_000;
                stats.observe_arrival(black_box(arrival));
            });
        },
    );
}

/// One 20 ms packet of two interleaved sources through the mixer: decode (per-source decoder), place
/// on the RTP timeline and release what both sources have delivered. The extra cost a leg pays only
/// once it shows several sources on one stream.
fn bench_ssrc_mix(criterion: &mut Criterion) {
    let spec = CodecSpec::new(0, "PCMU", 8000, 1, 20);
    let mut payload = [0u8; 160];
    let written = encoder_for(&spec)
        .unwrap()
        .encode(&[1_000i16; 160], &mut payload)
        .unwrap();
    let mut mixer = SsrcMixer::new(spec).unwrap();
    let mut index = 0u64;
    criterion.bench_function("ssrc_mix_push_and_drain_per_packet", |bencher| {
        bencher.iter(|| {
            let source = (index % 2) as u32;
            let frame = index / 2;
            mixer
                .push(
                    0xA000 + source,
                    (frame * 160) as u32,
                    frame * 20_000 + u64::from(source) * 500,
                    black_box(&payload[..written]),
                )
                .unwrap();
            while let Some(chunk) = mixer.drain() {
                black_box(chunk);
            }
            index += 1;
        });
    });
}

criterion_group!(
    benches,
    bench_single_source,
    bench_two_interleaved_sources,
    bench_ssrc_mix
);
criterion_main!(benches);
