#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

//! The per-message cost of a general WebRTC data channel (RFC 8831) through the engine's channel
//! router, with no sockets: SCTP (RFC 9260) and DCEP (RFC 8832) run in memory between a peer-side host
//! and the engine's channel driver, minus only the DTLS record layer (the DTLS bridge bench's).
//!
//! * `route_text_to_event` / `route_binary_to_event`: the peer's SCTP packet through the driver to the
//!   controller's `data_channel_message` in its ordered queue (the router's own cost is the part of
//!   this above the `datachannel_host_bench` receive cost).
//! * `send_text_to_packet`: the controller's `send_data_channel` through the driver mailbox to the
//!   peer's SCTP packet.
//!
//! Before the timed runs the bench counts heap allocations per message with a counting allocator and
//! prints them. The event owns its call id, leg tag, label and payload strings (the controller
//! connection keeps them), so the router allocates a small fixed number per message; there is no
//! per-message task or lock.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use siphon_rtp_dtls::{DataChannelEvent, DataChannelHost, DtlsRole};
use siphon_rtp_engine::data_channel_metrics::DataChannelMetrics;
use siphon_rtp_engine::data_events::{DataEventQueue, DataEventReceiver};
use siphon_rtp_engine::floor_channel::{
    floor_channel, ChannelConfig, ChannelDriver, ChannelTarget, FloorChannelHandle, FloorScope,
    FloorSink, FLOOR_CHANNEL_LABEL,
};

/// A pass-through allocator that counts every allocation.
struct CountingAllocator;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: delegates straight to the system allocator; only bumps a relaxed counter.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

const CHANNEL_LABEL: &str = "chat";
/// A signalling-sized message.
const MESSAGE: [u8; 64] = [0x5A; 64];

/// Move packets both ways until neither side has any.
fn settle(peer: &mut DataChannelHost, driver: &mut ChannelDriver) {
    for _ in 0..32 {
        let now = Instant::now();
        let mut moved = false;
        while let Some(packet) = peer.poll_transmit(now) {
            moved = true;
            driver.on_packet(now, &packet);
        }
        let mut replies = Vec::new();
        driver.drain_with(now, |packet| replies.push(packet));
        moved |= !replies.is_empty();
        for packet in replies {
            peer.handle_packet(now, &packet);
        }
        if !moved {
            return;
        }
    }
}

/// The logical time one message advances the rig by. The SCTP host's per-channel rate limit
/// (10 000 messages a second) reads the `now` it is given, so a bench that sent at memory speed on
/// the wall clock would trip it and have the channel closed with `rate`; stepping a logical clock keeps
/// the traffic at 1 000 messages a second, well inside it, and makes the run deterministic.
const MESSAGE_INTERVAL: Duration = Duration::from_millis(1);

struct Rig {
    clock: Instant,
    peer: DataChannelHost,
    driver: ChannelDriver,
    handle: FloorChannelHandle,
    events: DataEventReceiver,
    _queue: DataEventQueue,
    /// Heap allocations made inside the engine's driver (its SCTP side, the router, the event and
    /// the SACK it answers with), as opposed to the peer's own host.
    driver_allocations: usize,
}

/// A rig whose leg counts its messages, as every production leg does, or one that does not, to show
/// what the counters cost.
fn rig(counted: bool) -> Rig {
    let queue = DataEventQueue::new(4096);
    let (handle, plan) = floor_channel(
        FloorSink {
            scope: FloorScope::Call("bench-call".into()),
            tag: "leg".into(),
            events: None,
            label: FLOOR_CHANNEL_LABEL.into(),
            data_events: Some(queue.clone()),
        },
        ChannelConfig {
            metrics: counted.then(|| std::sync::Arc::new(DataChannelMetrics::default())),
            ..ChannelConfig::default()
        },
    );
    let mut driver = ChannelDriver::new(DtlsRole::Server, plan);
    let mut peer = DataChannelHost::new(DtlsRole::Client);
    peer.start(Instant::now()).unwrap();
    settle(&mut peer, &mut driver);
    peer.open_channel(Instant::now(), CHANNEL_LABEL).unwrap();
    settle(&mut peer, &mut driver);
    let events = queue.receiver();
    assert!(
        matches!(
            events.try_recv(),
            Some(siphon_rtp_proto::Event::DataChannelOpen { .. })
        ),
        "the channel opened"
    );
    Rig {
        clock: Instant::now(),
        peer,
        driver,
        handle,
        events,
        _queue: queue,
        driver_allocations: 0,
    }
}

/// One inbound message from the peer's SCTP packet to the controller's event.
fn route(rig: &mut Rig, binary: bool, message: &Bytes) {
    rig.clock += MESSAGE_INTERVAL;
    let now = rig.clock;
    rig.peer.send(now, 0, binary, message).unwrap();
    let mut acknowledgements = Vec::new();
    while let Some(packet) = rig.peer.poll_transmit(now) {
        let before = ALLOCATIONS.load(Ordering::Relaxed);
        rig.driver.on_packet(now, black_box(&packet));
        rig.driver_allocations += ALLOCATIONS.load(Ordering::Relaxed) - before;
    }
    // The SACK the engine answers with keeps the association's window moving.
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    rig.driver
        .drain_with(now, |packet| acknowledgements.push(packet));
    let event = rig.events.try_recv().unwrap();
    rig.driver_allocations += ALLOCATIONS.load(Ordering::Relaxed) - before;
    for packet in acknowledgements {
        rig.peer.handle_packet(now, &packet);
    }
    black_box(event);
}

/// One outbound message from `send_data_channel` to the peer's SCTP packet.
fn send(rig: &mut Rig, message: &Bytes) {
    rig.clock += MESSAGE_INTERVAL;
    let now = rig.clock;
    let pending = rig
        .handle
        .submit_data(
            ChannelTarget::Label(CHANNEL_LABEL.into()),
            false,
            message.clone(),
        )
        .unwrap();
    let outbound = rig.driver.writer().unwrap().try_recv().unwrap();
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    rig.driver.on_outbound(now, outbound);
    let mut packets = Vec::new();
    rig.driver.drain_with(now, |packet| packets.push(packet));
    rig.driver_allocations += ALLOCATIONS.load(Ordering::Relaxed) - before;
    for packet in packets {
        for event in rig.peer.handle_packet(now, black_box(&packet)) {
            black_box(matches!(event, DataChannelEvent::Message { .. }));
        }
    }
    rig.driver.complete_sends(&Ok(()));
    drop(pending);
    while let Some(packet) = rig.peer.poll_transmit(now) {
        rig.driver.on_packet(now, &packet);
    }
}

/// Heap allocations one iteration of `step` makes inside the driver (what `rig.driver_allocations`
/// accumulates), averaged over a steady-state run.
fn allocations_per_message(rig: &mut Rig, step: impl Fn(&mut Rig)) -> f64 {
    const RUNS: usize = 1000;
    for _ in 0..RUNS {
        step(rig);
    }
    rig.driver_allocations = 0;
    for _ in 0..RUNS {
        step(rig);
    }
    rig.driver_allocations as f64 / RUNS as f64
}

fn bench(criterion: &mut Criterion) {
    let message = Bytes::from_static(&MESSAGE);

    let mut text = rig(true);
    let mut binary = rig(true);
    let mut outbound = rig(true);
    // Counting a message is two relaxed adds and no allocation: a leg without the counters allocates
    // exactly as many times per message as one with them.
    let mut uncounted_text = rig(false);
    let mut uncounted_send = rig(false);
    assert_eq!(
        allocations_per_message(&mut rig(true), |rig| route(rig, false, &message)),
        allocations_per_message(&mut uncounted_text, |rig| route(rig, false, &message)),
        "the message counters allocate nothing on ingress"
    );
    assert_eq!(
        allocations_per_message(&mut rig(true), |rig| send(rig, &message)),
        allocations_per_message(&mut uncounted_send, |rig| send(rig, &message)),
        "the message counters allocate nothing on send"
    );
    eprintln!(
        "driver allocations per message (64 B payload, the engine's SCTP side included, the peer's \
         excluded): text ingress {:.1}, binary ingress {:.1}, send {:.1}",
        allocations_per_message(&mut text, |rig| route(rig, false, &message)),
        allocations_per_message(&mut binary, |rig| route(rig, true, &message)),
        allocations_per_message(&mut outbound, |rig| send(rig, &message)),
    );

    let mut group = criterion.benchmark_group("data_channel_router");
    group.bench_function("route_text_to_event", |bencher| {
        bencher.iter(|| route(&mut text, false, &message));
    });
    group.bench_function("route_binary_to_event", |bencher| {
        bencher.iter(|| route(&mut binary, true, &message));
    });
    group.bench_function("send_text_to_packet", |bencher| {
        bencher.iter(|| send(&mut outbound, &message));
    });
    // The same ingress with the counters off: the difference is what counting costs.
    group.bench_function("route_text_to_event_uncounted", |bencher| {
        bencher.iter(|| route(&mut uncounted_text, false, &message));
    });
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
