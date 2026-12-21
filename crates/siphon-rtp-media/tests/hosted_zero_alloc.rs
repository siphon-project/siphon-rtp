//! The hosted bridge shell must make **zero heap allocations per frame** in steady state: a decoded
//! frame in through the actor's sink, the core's tick (noise suppression, echo cancellation, VAD),
//! the bot's audio in through the downlink, and the playout chunk popped for the party. A counting
//! global allocator proves it across a long steady-speech run; the pools, queues and scratch are
//! all sized at construction, outside the armed window.
//!
//! Warm-up allocations are expected and allowed: flume's bounded queues are `VecDeque`s that grow to
//! their high-water mark on first fill (they are not preallocated to the bound), so every queue is
//! driven to its deepest point once before the armed window opens.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use siphon_rtp_dsp::EchoCanceller;
use siphon_rtp_media::bridge::protocol::{Direction, Encoding, Endianness, MediaFormat};
use siphon_rtp_media::bridge::{hosted_uplink, playout_mono, BridgeCore, HostedBridge};
use siphon_rtp_media::fanout::MediaSink;

/// A pass-through allocator that counts allocations, so a test can assert a hot loop made none.
struct CountingAllocator;

thread_local! {
    // Only the measuring thread arms counting, so the sample is this loop's allocations, not the
    // libtest harness's background churn. `const`-initialised so `alloc` never itself allocates.
    static ARMED: Cell<bool> = const { Cell::new(false) };
    // Per thread too: the tests in this file run in parallel, and another test's allocations must not
    // land in this one's window.
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

// SAFETY: every call delegates straight to the system allocator; we only bump a relaxed counter, and
// only when the current thread has armed counting.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ARMED.with(Cell::get) {
            ALLOCATIONS.with(|count| count.set(count.get() + 1));
        }
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

fn to_l16(pcm: &[i16]) -> Vec<u8> {
    pcm.iter().flat_map(|sample| sample.to_le_bytes()).collect()
}

/// What each tick of a measured run does on top of one party frame in and one bot frame out.
#[derive(Clone, Copy)]
enum Scenario {
    /// Nothing extra: the steady state.
    Steady,
    /// The drop-oldest paths: two party frames and three bot frames per tick (the accumulator and the
    /// playout queue overflow), and a burst past the packet queue every 50 ticks.
    Overflow,
    /// A loud party talks over the bot every other 25 ticks, with barge-in on (`true`) or off.
    TalkOver { barge_in: bool },
}

struct Shape {
    /// The party's decoded rate; the sink converts it to `wire_rate` when they differ.
    party_rate: u32,
    wire_rate: u32,
    ptime_ms: u8,
    processing: bool,
    scenario: Scenario,
}

/// Allocations across `MEASURED` ticks after a warm-up that drives every queue to its deepest point.
fn hosted_allocations(shape: &Shape) -> usize {
    const MEASURED: usize = 1000;
    const WARMUP: usize = 300;

    let frame = shape.wire_rate as usize / 1000 * usize::from(shape.ptime_ms);
    let mut core = BridgeCore::new(
        MediaFormat {
            encoding: Encoding::L16,
            sample_rate: shape.wire_rate,
            channels: 1,
            bit_depth: 16,
            endianness: Endianness::Little,
            ptime: shape.ptime_ms,
        },
        "hosted_1",
        "call_1",
        Direction::Duplex,
        8,
    );
    let barge_in = !matches!(shape.scenario, Scenario::TalkOver { barge_in: false });
    if shape.processing {
        core = core
            .with_noise_suppression(true)
            .with_vad(1_000_000, 5, barge_in)
            .with_echo_canceller(Some(
                EchoCanceller::with_mdf_delay_estimation(shape.wire_rate, 512, 1_024)
                    .expect("build aec")
                    .with_two_path_dtd(),
            ));
    } else if matches!(shape.scenario, Scenario::TalkOver { .. }) {
        core = core.with_vad(1_000_000, 3, barge_in);
    }
    let (mut sink, uplink, reader) = hosted_uplink(
        shape.party_rate,
        shape.wire_rate,
        shape.ptime_ms,
        "hosted_1",
    )
    .expect("rates");
    let mut bridge = HostedBridge::new(core, uplink).expect("rates match");

    let party_frame = shape.party_rate as usize / 1000 * usize::from(shape.ptime_ms);
    let loud = vec![4000i16; party_frame];
    let quiet = vec![30i16; party_frame];
    let bot = to_l16(&vec![1500i16; frame]);
    let mut uplink_out = vec![0u8; frame * 2 + 64];
    let mut played = vec![0i16; shape.party_rate as usize / 1000 * 20];

    let mut run_tick = |sink: &mut siphon_rtp_media::bridge::HostedUplinkSink,
                        bridge: &mut HostedBridge,
                        tick: usize| {
        match shape.scenario {
            Scenario::Steady => {
                sink.write_pcm(&loud);
                bridge.on_ws_binary(&bot);
            }
            Scenario::Overflow => {
                sink.write_pcm(&loud);
                sink.write_pcm(&loud);
                for _ in 0..3 {
                    bridge.on_ws_binary(&bot);
                }
                if tick.rem_euclid(50) == 0 {
                    for _ in 0..40 {
                        sink.write_pcm(&loud);
                    }
                }
            }
            Scenario::TalkOver { .. } => {
                let talking = (tick / 25) % 2 == 1;
                sink.write_pcm(if talking { &loud } else { &quiet });
                bridge.on_ws_binary(&bot);
            }
        }
        let result = bridge.tick(&mut uplink_out);
        // Play out toward the party (not in the overflow scenario: that one lets the queue overrun).
        if !matches!(shape.scenario, Scenario::Overflow) {
            reader.pop_into(&mut played);
        }
        std::hint::black_box((result, &played));
    };

    for tick in 0..WARMUP {
        run_tick(&mut sink, &mut bridge, tick);
        // The press queue is the shell's to drain; the core's per-press message allocates by design.
        while bridge.next_control().is_some() {}
    }

    ARMED.with(|armed| armed.set(true));
    let before = ALLOCATIONS.with(Cell::get);
    for tick in WARMUP..WARMUP + MEASURED {
        run_tick(&mut sink, &mut bridge, tick);
    }
    let after = ALLOCATIONS.with(Cell::get);
    ARMED.with(|armed| armed.set(false));
    after - before
}

fn steady(wire_rate: u32, ptime_ms: u8, processing: bool) -> Shape {
    Shape {
        party_rate: wire_rate,
        wire_rate,
        ptime_ms,
        processing,
        scenario: Scenario::Steady,
    }
}

#[test]
fn the_hosted_tick_allocates_nothing_in_steady_state() {
    let allocations = hosted_allocations(&steady(8_000, 20, false));
    assert_eq!(
        allocations, 0,
        "allocated {allocations} times over 1000 ticks"
    );
}

#[test]
fn the_hosted_tick_with_ns_aec_and_vad_allocates_nothing_in_steady_state() {
    let allocations = hosted_allocations(&steady(8_000, 20, true));
    assert_eq!(
        allocations, 0,
        "NS + AEC + VAD: allocated {allocations} times"
    );
}

#[test]
fn a_16_khz_wire_allocates_nothing_in_steady_state() {
    let allocations = hosted_allocations(&steady(16_000, 20, true));
    assert_eq!(allocations, 0, "16 kHz: allocated {allocations} times");
}

#[test]
fn a_40_ms_frame_allocates_nothing_in_steady_state() {
    let allocations = hosted_allocations(&steady(8_000, 40, false));
    assert_eq!(allocations, 0, "40 ms: allocated {allocations} times");
}

#[test]
fn an_8_khz_party_on_a_16_khz_wire_allocates_nothing_in_steady_state() {
    let allocations = hosted_allocations(&Shape {
        party_rate: 8_000,
        ..steady(16_000, 20, false)
    });
    assert_eq!(
        allocations, 0,
        "8k party / 16k wire: allocated {allocations} times"
    );
}

#[test]
fn a_48_khz_party_on_an_8_khz_wire_allocates_nothing_in_steady_state() {
    let allocations = hosted_allocations(&Shape {
        party_rate: 48_000,
        ..steady(8_000, 20, false)
    });
    assert_eq!(
        allocations, 0,
        "48k party / 8k wire: allocated {allocations} times"
    );
}

#[test]
fn the_drop_oldest_paths_allocate_nothing() {
    let allocations = hosted_allocations(&Shape {
        scenario: Scenario::Overflow,
        ..steady(8_000, 20, false)
    });
    assert_eq!(
        allocations, 0,
        "uplink accumulator, packet queue and playout overrun: allocated {allocations} times"
    );
}

#[test]
fn the_sink_side_of_a_dtmf_press_allocates_nothing() {
    let (mut sink, uplink, _reader) = hosted_uplink(8_000, 8_000, 20, "t").expect("rates");
    let core = BridgeCore::new(
        MediaFormat::telephony_default(),
        "hosted_1",
        "call_1",
        Direction::Duplex,
        8,
    );
    let mut bridge = HostedBridge::new(core, uplink).expect("rates match");
    // Warm-up: flume's queue grows to its high-water mark on first fill, so fill it once and drain it.
    for _ in 0..16 {
        sink.on_dtmf('1', 40);
    }
    let mut out = [0u8; 1024];
    bridge.tick(&mut out);
    while bridge.next_control().is_some() {}
    ARMED.with(|armed| armed.set(true));
    let before = ALLOCATIONS.with(Cell::get);
    for _ in 0..16 {
        sink.on_dtmf('5', 120);
    }
    let after = ALLOCATIONS.with(Cell::get);
    ARMED.with(|armed| armed.set(false));
    assert_eq!(after - before, 0);
}

/// Barge-in adds the playout flush and nothing else: the same stimulus with barge-in off costs the same
/// (the turn edges' own control messages are the core's, per turn rather than per frame).
#[test]
fn a_barge_in_flush_allocates_no_more_than_the_same_turns_without_it() {
    let with = hosted_allocations(&Shape {
        scenario: Scenario::TalkOver { barge_in: true },
        ..steady(8_000, 20, false)
    });
    let without = hosted_allocations(&Shape {
        scenario: Scenario::TalkOver { barge_in: false },
        ..steady(8_000, 20, false)
    });
    assert_eq!(
        with, without,
        "barge-in flush: {with} vs {without} without it"
    );
}

#[test]
fn a_playout_flush_allocates_nothing() {
    let (mut writer, reader) = playout_mono(8_000, 5);
    let mut out = [0i16; 160];
    for _ in 0..3 {
        writer.push_pcm(&[1i16; 480]);
        writer.flush();
        reader.pop_into(&mut out);
    }
    ARMED.with(|armed| armed.set(true));
    let before = ALLOCATIONS.with(Cell::get);
    for _ in 0..100 {
        writer.push_pcm(&[1i16; 480]);
        writer.flush();
        reader.pop_into(&mut out);
    }
    let after = ALLOCATIONS.with(Cell::get);
    ARMED.with(|armed| armed.set(false));
    assert_eq!(after - before, 0);
}

/// What one press costs end to end: the core builds a `dtmf` message from owned strings (the stream id,
/// the digit and the track label), once per press and never per frame. Counted exactly, with the
/// pending messages drained in the armed loop so nothing accumulates.
#[test]
fn one_dtmf_press_costs_exactly_three_allocations_in_the_core() {
    const PRESSES: usize = 1000;
    let (mut sink, uplink, _reader) = hosted_uplink(8_000, 8_000, 20, "t").expect("rates");
    let core = BridgeCore::new(
        MediaFormat::telephony_default(),
        "hosted_1",
        "call_1",
        Direction::Duplex,
        8,
    );
    let mut bridge = HostedBridge::new(core, uplink).expect("rates match");
    let mut out = [0u8; 1024];
    for _ in 0..50 {
        sink.on_dtmf('5', 120);
        bridge.tick(&mut out);
        while bridge.next_control().is_some() {}
    }
    ARMED.with(|armed| armed.set(true));
    let before = ALLOCATIONS.with(Cell::get);
    for _ in 0..PRESSES {
        sink.on_dtmf('5', 120);
        bridge.tick(&mut out);
        while let Some(message) = bridge.next_control() {
            std::hint::black_box(&message);
            // Dropping the message frees its strings; only allocations are counted.
        }
    }
    let after = ALLOCATIONS.with(Cell::get);
    ARMED.with(|armed| armed.set(false));
    assert_eq!(after - before, 3 * PRESSES);
}

/// The actor-side flush (the reader's, not the writer's) returns its buffers to the pool: after warm-up a
/// fill-and-flush cycle allocates nothing.
#[test]
fn an_actor_side_flush_allocates_nothing() {
    let (mut writer, reader) = playout_mono(8_000, 5);
    for _ in 0..3 {
        writer.push_pcm(&[1i16; 480]);
        reader.flush();
    }
    ARMED.with(|armed| armed.set(true));
    let before = ALLOCATIONS.with(Cell::get);
    for _ in 0..100 {
        writer.push_pcm(&[1i16; 480]);
        reader.flush();
    }
    let after = ALLOCATIONS.with(Cell::get);
    ARMED.with(|armed| armed.set(false));
    assert_eq!(after - before, 0);
}
