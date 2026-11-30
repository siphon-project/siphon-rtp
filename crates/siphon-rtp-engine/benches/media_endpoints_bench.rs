//! The per-packet cost of the TURN own-media-endpoint check
//! ([`MediaEndpointRegistry`]): the sharded-map read the built-in TURN server runs for every relayed
//! packet whose peer is in the denied loopback or private range, against a registry holding a busy
//! node's worth of endpoints.
//!
//! `cargo bench -p siphon-rtp --bench media_endpoints_bench`

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

use std::net::SocketAddr;
use std::sync::Arc;

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use siphon_rtp_datapath::{Endpoint, EndpointId};
use siphon_rtp_engine::media_endpoints::MediaEndpointRegistry;
use siphon_rtp_turn::{OwnMediaEndpoints, PeerMode, TurnConfig};

/// 20 000 live endpoints: 10 000 calls with an RTP and an RTCP port each.
const ENDPOINTS: u16 = 20_000;

fn registry() -> MediaEndpointRegistry {
    let registry = MediaEndpointRegistry::new();
    for index in 0..ENDPOINTS {
        registry.register(
            Endpoint {
                id: EndpointId(u64::from(index)),
                local_addr: SocketAddr::from(([192, 0, 2, 10], 10_000 + index)),
            },
            None,
        );
    }
    registry
}

fn liveness_check(criterion: &mut Criterion) {
    let registry = registry();
    let live: SocketAddr = "192.0.2.10:20000".parse().expect("address");
    let dead_port: SocketAddr = "192.0.2.10:9000".parse().expect("address");
    let other_ip: SocketAddr = "192.0.2.99:20000".parse().expect("address");
    let mut group = criterion.benchmark_group("turn_own_endpoints/is_live_media_endpoint");
    group.bench_function("live", |bencher| {
        bencher.iter(|| registry.is_live_media_endpoint(black_box(live)));
    });
    group.bench_function("dead_port_same_ip", |bencher| {
        bencher.iter(|| registry.is_live_media_endpoint(black_box(dead_port)));
    });
    group.bench_function("unknown_ip", |bencher| {
        bencher.iter(|| registry.is_live_media_endpoint(black_box(other_ip)));
    });
    group.finish();
}

fn host_check(criterion: &mut Criterion) {
    let registry = registry();
    let ip = "192.0.2.10".parse().expect("ip");
    criterion.bench_function("turn_own_endpoints/hosts_media_on", |bencher| {
        bencher.iter(|| registry.hosts_media_on(black_box(ip)));
    });
}

/// The whole per-packet allow check the allocation actor runs for every relayed datagram, in both
/// peer modes, against a busy node's registry.
fn relay_allow_check(criterion: &mut Criterion) {
    let registry: Arc<MediaEndpointRegistry> = Arc::new(registry());
    let live: SocketAddr = "192.0.2.10:20000".parse().expect("address");
    let mapped_live: SocketAddr = "[::ffff:192.0.2.10]:20000".parse().expect("address");
    let dead_port: SocketAddr = "192.0.2.10:9000".parse().expect("address");
    let public: SocketAddr = "198.51.100.7:20000".parse().expect("address");
    let mut group = criterion.benchmark_group("turn_peers/relay_peer_permitted");
    for (name, mode) in [
        ("own_media", PeerMode::OwnMedia),
        ("denylist", PeerMode::Denylist),
    ] {
        let mut config = TurnConfig::new("realm", b"secret".to_vec());
        config.peer_mode = mode;
        config.own_media_endpoints = Some(registry.clone());
        for (case, peer) in [
            ("live", live),
            ("live_ipv4_mapped", mapped_live),
            ("dead_port_same_ip", dead_port),
            ("public", public),
        ] {
            group.bench_function(format!("{name}/{case}"), |bencher| {
                bencher.iter(|| config.relay_peer_permitted(black_box(peer)));
            });
        }
    }
    group.finish();
}

/// The per-packet allow check of a call-bound allocation (`turn_tag`, RFC 8656 §21), against the
/// same busy node with a quarter of its calls tagged: the tag lookup plus the call's own endpoint
/// scan plus the node's live-set backstop, next to the node-wide check above.
fn call_bound_check(criterion: &mut Criterion) {
    let registry: Arc<MediaEndpointRegistry> = Arc::new(registry());
    // 2 500 calls of two endpoints each (RTP and RTCP), tagged `call-<n>`.
    for call in 0..2_500u64 {
        let first = EndpointId(call * 2);
        let second = EndpointId(call * 2 + 1);
        registry
            .bind_call(
                &format!("call-key-{call}"),
                1,
                &format!("call-{call}"),
                &[first, second],
                0,
            )
            .expect("bind");
    }
    let generation = registry.call_binding("call-1250").expect("bound");
    // Call 1250 owns endpoints 2500 and 2501: ports 12500 and 12501.
    let own: SocketAddr = "192.0.2.10:12500".parse().expect("address");
    let mapped_own: SocketAddr = "[::ffff:192.0.2.10]:12500".parse().expect("address");
    let another_call: SocketAddr = "192.0.2.10:20000".parse().expect("address");
    let dead_port: SocketAddr = "192.0.2.10:9000".parse().expect("address");
    let binding = siphon_rtp_turn::CallBinding::pinned_to("call-1250", generation);
    let mut config = TurnConfig::new("realm", b"secret".to_vec());
    config.peer_mode = PeerMode::OwnMedia;
    config.own_media_endpoints = Some(registry.clone());
    let mut group = criterion.benchmark_group("turn_peers/relay_peer_permitted_bound");
    for (case, peer) in [
        ("own_call", own),
        ("own_call_ipv4_mapped", mapped_own),
        ("another_call", another_call),
        ("dead_port_same_ip", dead_port),
    ] {
        group.bench_function(case, |bencher| {
            bencher.iter(|| config.relay_peer_permitted_bound(&binding, black_box(peer)));
        });
    }
    group.finish();
    criterion.bench_function("turn_own_endpoints/call_hosts_media_on", |bencher| {
        let ip = "192.0.2.10".parse().expect("ip");
        bencher.iter(|| registry.call_hosts_media_on("call-1250", generation, black_box(ip)));
    });
}

criterion_group!(
    benches,
    liveness_check,
    host_check,
    relay_allow_check,
    call_bound_check
);
criterion_main!(benches);
