#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

//! The per-message cost of the generic data channel host (`siphon-rtp-dtls`), with no sockets and no
//! DTLS record layer: one message from `send` on one host to the `Message` event out of
//! `handle_packet` on the other (SCTP, RFC 9260, in memory), including the rate limiter and the SACK
//! that keeps the window moving. The rate limiter runs but is set far above what the loop sends, or the
//! receiver would (correctly) close the channel on the bench's first millions of messages.

use std::time::Instant;

use bytes::Bytes;
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use siphon_rtp_dtls::{DataChannelEvent, DataChannelHost, DataChannelLimits, DtlsRole};

/// Move packets both ways until neither side has any.
fn settle(now: Instant, client: &mut DataChannelHost, server: &mut DataChannelHost) {
    for _ in 0..32 {
        let mut moved = false;
        while let Some(packet) = client.poll_transmit(now) {
            moved = true;
            server.handle_packet(now, &packet);
        }
        while let Some(packet) = server.poll_transmit(now) {
            moved = true;
            client.handle_packet(now, &packet);
        }
        if !moved {
            return;
        }
    }
}

fn bench(criterion: &mut Criterion) {
    let now = Instant::now();
    let mut client = DataChannelHost::new(DtlsRole::Client);
    let mut server = DataChannelHost::with_limits(
        DtlsRole::Server,
        DataChannelLimits {
            max_messages_per_second: u32::MAX,
            burst: u32::MAX,
            ..DataChannelLimits::default()
        },
    );
    client.start(now).unwrap();
    settle(now, &mut client, &mut server);
    client.open_channel(now, "bench").unwrap();
    settle(now, &mut client, &mut server);
    assert!(server.is_open(0), "the channel opened");

    let mut group = criterion.benchmark_group("datachannel_host");
    for size in [16usize, 1024] {
        let message = Bytes::from(vec![0x5Au8; size]);
        group.bench_function(format!("send_to_message_{size}b"), |bencher| {
            bencher.iter(|| {
                let now = Instant::now();
                client.send(now, 0, true, &message).unwrap();
                while let Some(packet) = client.poll_transmit(now) {
                    for event in server.handle_packet(now, black_box(&packet)) {
                        black_box(matches!(event, DataChannelEvent::Message { .. }));
                    }
                }
                // The SACK the receiver answers with keeps the sender's window moving.
                while let Some(packet) = server.poll_transmit(now) {
                    client.handle_packet(now, &packet);
                }
            });
        });
    }
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
