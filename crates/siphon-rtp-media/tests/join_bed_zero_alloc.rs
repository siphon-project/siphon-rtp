//! A bot joined to a call is mixed into every egress frame, so the bed's per-tick work (queue ->
//! ring -> frame) and the writer's per-frame work (resample -> queue) must do **zero heap
//! allocation** once warm, the invariant every hot path in this crate holds. A counting global
//! allocator proves a tight loop allocates nothing after warm-up.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

use siphon_rtp_media::bridge::join::{JoinBed, JoinPlayoutWriter};

/// A pass-through allocator that counts allocations, so a test can assert a hot loop made none.
struct CountingAllocator;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    // Only the measuring thread arms counting, so harness threads cannot be mistaken for the loop.
    static ARMED: Cell<bool> = const { Cell::new(false) };
}

// SAFETY: every call delegates straight to the system allocator; we only bump a relaxed counter,
// and only when the current thread has armed counting.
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

/// One 20 ms frame of a ramp at `rate`.
fn frame(rate: u32) -> Vec<i16> {
    (0..rate as usize / 50)
        .map(|n| (n % 2_000) as i16)
        .collect()
}

#[test]
fn refill_and_mix_allocate_nothing_in_steady_state() {
    for rate in [8_000u32, 16_000, 48_000] {
        let (mut writer, reader, _) = JoinPlayoutWriter::new(rate, rate, None).expect("rate");
        let mut bed = JoinBed::new(rate, reader);
        let bot = frame(rate);
        let mut party = frame(rate);
        // Warm up: the queue recycles its chunks after the first lap.
        for _ in 0..200 {
            writer.push_frame(&bot);
            bed.refill();
            bed.mix_into(&mut party);
        }
        let allocations = allocations_during(|| {
            for _ in 0..2_000 {
                writer.push_frame(&bot);
                assert!(bed.refill());
                assert!(bed.mix_into(&mut party));
            }
        });
        assert_eq!(allocations, 0, "{rate} Hz");
    }
}

#[test]
fn a_resampling_writer_allocates_nothing_in_steady_state() {
    // A 16 kHz bot into an 8 kHz and a 48 kHz hearer.
    let (mut writer, first, second) =
        JoinPlayoutWriter::new(16_000, 8_000, Some(48_000)).expect("rates");
    let second = second.expect("second hearer");
    let mut first_bed = JoinBed::new(8_000, first);
    let mut second_bed = JoinBed::new(48_000, second);
    let bot = frame(16_000);
    let mut offerer = frame(8_000);
    let mut answerer = frame(48_000);
    for _ in 0..200 {
        writer.push_frame(&bot);
        first_bed.refill();
        second_bed.refill();
        first_bed.mix_into(&mut offerer);
        second_bed.mix_into(&mut answerer);
    }
    let allocations = allocations_during(|| {
        for _ in 0..2_000 {
            writer.push_frame(&bot);
            assert!(first_bed.refill());
            assert!(second_bed.refill());
            assert!(first_bed.mix_into(&mut offerer));
            assert!(second_bed.mix_into(&mut answerer));
        }
    });
    assert_eq!(allocations, 0);
}

#[test]
fn a_burst_that_fills_the_queue_to_its_bound_then_allocates_nothing_in_steady_state() {
    let (mut writer, reader, _) = JoinPlayoutWriter::new(16_000, 16_000, None).expect("rate");
    let mut bed = JoinBed::new(16_000, reader);
    let bot = frame(16_000);
    let mut party = frame(16_000);
    // The burst: far more than the queue holds, so it overruns and the ring overflows, once.
    for _ in 0..200 {
        writer.push_frame(&bot);
    }
    while bed.refill() {}
    assert!(bed.dropped_samples() > 0, "the burst overflowed the ring");
    // Steady state afterwards: one frame in, one out per tick.
    for _ in 0..200 {
        writer.push_frame(&bot);
        bed.refill();
        bed.mix_into(&mut party);
    }
    let allocations = allocations_during(|| {
        for _ in 0..2_000 {
            writer.push_frame(&bot);
            assert!(bed.refill());
            assert!(bed.mix_into(&mut party));
        }
    });
    assert_eq!(allocations, 0);
}
