#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]
//! The per-record cost of `pcap_spool::reorder::ReorderBuffer` in a capture's writer.
//!
//! Steady state of a captured call: two media actors (each party's ingress) feed one queue at 50
//! packets a second each, one of them queuing its packet up to 2 ms late, so the buffer holds about a
//! window's worth (some 10 records) and every new record releases the oldest. Reported per record.

use std::net::SocketAddr;

use bytes::Bytes;
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use siphon_rtp_engine::pcap_spool::reorder::{ReorderBuffer, REORDER_WINDOW_MICROS};
use siphon_rtp_media::pcap::CapturedPacket;

fn records(count: u64) -> Vec<CapturedPacket> {
    let caller: SocketAddr = "203.0.113.5:40000".parse().expect("addr");
    let callee: SocketAddr = "198.51.100.7:40002".parse().expect("addr");
    let engine: SocketAddr = "192.0.2.1:20000".parse().expect("addr");
    let payload = Bytes::from(vec![0x80; 172]);
    let base = 1_700_000_000_000_000u64;
    (0..count)
        .map(|index| {
            let stamp = base + index * 10_000;
            if index % 2 == 0 {
                CapturedPacket::new(caller, engine, payload.clone(), stamp)
            } else {
                // the other actor: its packet was stamped 2 ms before the one queued ahead of it
                CapturedPacket::new(callee, engine, payload.clone(), stamp - 12_000)
            }
        })
        .collect()
}

fn bench_reorder(criterion: &mut Criterion) {
    let input = records(4_096);
    let mut group = criterion.benchmark_group("pcap_reorder");
    group.throughput(criterion::Throughput::Elements(input.len() as u64));
    group.bench_function("push_and_release_per_record", |bencher| {
        bencher.iter_batched(
            || input.clone(),
            |batch| {
                let mut buffer = ReorderBuffer::default();
                let mut released = 0usize;
                for record in batch {
                    buffer.push(record);
                    while let Some(ready) = buffer.pop_ready(0) {
                        black_box(&ready);
                        released += 1;
                    }
                }
                black_box(released)
            },
            criterion::BatchSize::LargeInput,
        );
    });
    group.finish();
    // keep the window referenced so a change to it shows up next to the number
    black_box(REORDER_WINDOW_MICROS);
}

criterion_group!(benches, bench_reorder);
criterion_main!(benches);
