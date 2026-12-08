//! Receive statistics run on every ingress RTP packet of every call, so the ordinary one-source
//! stream must do **zero heap allocation** per packet. A counting global allocator proves a tight
//! `on_rtp` + `observe_arrival` loop allocates nothing, and that two sources already known to the
//! table (the interleaved case) cost nothing per packet either; only a source's first packet may
//! grow the table.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

use siphon_rtp_codec::factory::{encoder_for, CodecSpec};
use siphon_rtp_media::ingress::IngressStats;
use siphon_rtp_media::ssrc_mix::SsrcMixer;

/// A pass-through allocator that counts allocations on the armed thread only.
struct CountingAllocator;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
}

// SAFETY: delegates straight to the system allocator; only bumps a relaxed counter when armed.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ARMED.with(Cell::get) {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        }
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

fn allocations_during(body: impl FnOnce()) -> usize {
    ARMED.with(|armed| armed.set(true));
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    body();
    let after = ALLOCATIONS.load(Ordering::Relaxed);
    ARMED.with(|armed| armed.set(false));
    after - before
}

#[test]
fn one_source_makes_no_heap_allocation_per_packet() {
    let mut stats = IngressStats::new(8000);
    // The first packet latches the source, inline in the struct.
    let allocations = allocations_during(|| {
        for index in 0..10_000u32 {
            stats.on_rtp(0x1111_2222, index as u16, index * 160);
            stats.observe_arrival(u64::from(index) * 20_000);
        }
    });
    assert_eq!(allocations, 0, "one-source receive stats must not allocate");
    assert_eq!(stats.cumulative_lost(), 0);
}

#[test]
fn known_interleaved_sources_make_no_heap_allocation_per_packet() {
    let mut stats = IngressStats::new(8000);
    // Warm up: both sources are in the table (the one allocation is the second source's slot).
    for index in 0..8u32 {
        stats.on_rtp(1, index as u16, index * 160);
        stats.observe_arrival(u64::from(index) * 20_000);
        stats.on_rtp(2, 30_000 + index as u16, index * 160);
        stats.observe_arrival(u64::from(index) * 20_000 + 1_000);
    }
    let allocations = allocations_during(|| {
        for index in 8..10_000u32 {
            stats.on_rtp(1, index as u16, index * 160);
            stats.observe_arrival(u64::from(index) * 20_000);
            stats.on_rtp(2, 30_000u16.wrapping_add(index as u16), index * 160);
            stats.observe_arrival(u64::from(index) * 20_000 + 1_000);
        }
    });
    assert_eq!(allocations, 0, "known sources must not allocate per packet");
    assert_eq!(stats.cumulative_lost(), 0);
}

#[test]
fn the_mixer_makes_no_heap_allocation_per_packet_once_its_sources_are_known() {
    let spec = CodecSpec::new(0, "PCMU", 8000, 1, 20);
    let mut payload = [0u8; 160];
    let written = encoder_for(&spec)
        .expect("encoder")
        .encode(&[1_000i16; 160], &mut payload)
        .expect("encode");
    let mut mixer = SsrcMixer::new(spec).expect("mixer");
    let mut run = |frames: std::ops::Range<u64>| {
        for frame in frames {
            for source in 0..2u32 {
                mixer
                    .push(
                        0xA000 + source,
                        (frame * 160) as u32,
                        frame * 20_000 + u64::from(source) * 500,
                        &payload[..written],
                    )
                    .expect("push");
                while let Some(chunk) = mixer.drain() {
                    std::hint::black_box(chunk);
                }
            }
        }
    };
    // Warm up: both sources have their decoders and the ring has wrapped.
    run(0..64);
    let allocations = allocations_during(|| run(64..5_000));
    assert_eq!(allocations, 0, "the mix must not allocate per packet");
}
