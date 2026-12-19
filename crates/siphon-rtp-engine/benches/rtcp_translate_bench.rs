//! Per-RTCP-packet cost of translating the RTCP of a stream a bridge renumbers (RFC 3550 §7.1,
//! `siphon_rtp_engine::egress_track`): the mapping is read from the flow's own record, so this is
//! what each relayed RTCP datagram pays on a flow that renumbers, on top of its SRTCP transform.
//!
//! - `rtcp_translate_sender_report` — an SR with one report block: sender SSRC, RTP timestamp, the
//!   block's SSRC_n and extended highest sequence number.
//! - `rtcp_translate_receiver_report_and_nack` — the receiver's compound: an RR with a block and a
//!   Generic NACK naming the relayed stream.
//! - `rtcp_translate_unrenumbered` — the same SR across flows that renumber nothing: the cost every
//!   other call pays (two uncontended lock reads).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use siphon_rtp_engine::egress_track::{
    continue_stream, translate_report, translate_report_in_place, EgressTrack, StreamPosition,
};
use siphon_rtp_media::rtcp::{
    write_nack, write_receiver_report, write_sender_report, ReceptionReport,
};

const SSRC: u32 = 0x0A0A_0A0A;

fn warmed(track: &EgressTrack, ssrc: u32) {
    let mut scratch = Vec::new();
    let mut packet = vec![0x80, 0x00, 0x00, 0x01, 0, 0, 0, 160];
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.resize(172, 0xFF);
    continue_stream(track, &packet, &mut scratch, |_| None).unwrap();
    track.commit();
}

fn bench_translate(criterion: &mut Criterion) {
    let forward = EgressTrack::continuing(Some(StreamPosition {
        ssrc: SSRC,
        sequence: 5_000,
        timestamp: 800_000,
        cycles: 0,
    }));
    warmed(&forward, SSRC);
    let reverse = EgressTrack::continuing(Some(StreamPosition {
        ssrc: 0x0B0B_0B0B,
        sequence: 9_000,
        timestamp: 900_000,
        cycles: 0,
    }));
    // Both streams have sent their first packet: a stream still waiting for it has its reports
    // withheld, which is not what this measures.
    warmed(&reverse, 0x0B0B_0B0B);
    let block = ReceptionReport {
        ssrc: 0x0B0B_0B0B,
        extended_highest_seq: 70_000,
        jitter: 7,
        ..ReceptionReport::default()
    };
    let mut buffer = [0u8; 64];
    let length = write_sender_report(
        SSRC,
        0xE000_0000_8000_0000,
        160_000,
        10,
        1_000,
        &[block],
        &mut buffer,
    )
    .unwrap();
    let sender_report = buffer[..length].to_vec();
    let mut feedback = Vec::new();
    let length = write_receiver_report(0x0B0B_0B0B, &[block], &mut buffer).unwrap();
    feedback.extend_from_slice(&buffer[..length]);
    let length = write_nack(0x0B0B_0B0B, SSRC, 5_000, 0x0003, &mut buffer).unwrap();
    feedback.extend_from_slice(&buffer[..length]);

    let mut working = sender_report.clone();
    // A sender's clock runs on: each report is later than the last (RFC 3550 §4).
    let mut clock = 1u64 << 40;
    criterion.bench_function("rtcp_translate_sender_report", |bencher| {
        bencher.iter(|| {
            working.copy_from_slice(&sender_report);
            clock += 1 << 20;
            working[8..16].copy_from_slice(&clock.to_be_bytes());
            let commit =
                translate_report_in_place(Some(&forward), Some(&reverse), black_box(&mut working));
            // The compound has left: its counts move (the bridges do this after protect).
            if let Some(commit) = commit {
                forward.commit_report(commit);
            }
            black_box(working.len())
        });
    });
    let mut scratch = Vec::new();
    criterion.bench_function("rtcp_translate_receiver_report_and_nack", |bencher| {
        bencher.iter(|| {
            let translated = translate_report(
                Some(&reverse),
                Some(&forward),
                black_box(&feedback),
                &mut scratch,
            );
            black_box(translated.map(|(translated, commit)| {
                reverse.commit_report(commit);
                translated.len()
            }))
        });
    });
    let plain_forward = EgressTrack::default();
    let plain_reverse = EgressTrack::default();
    criterion.bench_function("rtcp_translate_unrenumbered", |bencher| {
        bencher.iter(|| {
            let translated = translate_report(
                Some(&plain_forward),
                Some(&plain_reverse),
                black_box(&sender_report),
                &mut scratch,
            );
            black_box(translated.map(|(translated, commit)| {
                plain_forward.commit_report(commit);
                translated.len()
            }))
        });
    });
}

criterion_group!(benches, bench_translate);
criterion_main!(benches);
