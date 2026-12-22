//! The echo canceller must do **zero per-frame heap allocation** on the hot path (a performance
//! invariant): the adaptive filter weights, the far-end delay ring, and all scratch live on the
//! [`EchoCanceller`], sized once in `new`. A counting global allocator proves a tight `cancel` loop
//! allocates nothing after warm-up.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

use siphon_rtp_dsp::EchoCanceller;

/// A pass-through allocator that counts allocations, so a test can assert a hot loop made none.
struct CountingAllocator;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
/// Bytes requested while counting is armed. Separate from [`ALLOCATIONS`] because the hot-path tests
/// want "how many times" and the footprint test wants "how much" — a leg's steady-state state size is
/// published to operators sizing a fleet, and until this existed that figure was only ever estimated.
static ALLOCATED_BYTES: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    // Only the measuring thread arms counting. A *global* counter would also catch the libtest
    // harness's background-thread allocations that land inside the wall-clock loop window — spurious
    // on a slow (CI) runner. `const`-initialised so accessing it in `alloc` never itself allocates
    // (no lazy Key / destructor registration), keeping the allocator re-entrancy-safe.
    static ARMED: Cell<bool> = const { Cell::new(false) };
    // Arms the *byte* counter only, and deliberately does not touch [`ALLOCATIONS`]. The footprint
    // test is the one test here that allocates heavily while measuring, and [`ALLOCATIONS`] is a
    // global: arming both from it would add its construction to whatever hot-loop window another
    // test has open on another thread, failing that test for allocations it did not make. Separate
    // flags keep the two measurements from seeing each other.
    static BYTES_ARMED: Cell<bool> = const { Cell::new(false) };
}

// SAFETY: every call delegates straight to the system allocator; we only bump a relaxed counter, and
// only when the current thread has armed counting.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ARMED.with(Cell::get) {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        }
        if BYTES_ARMED.with(Cell::get) {
            ALLOCATED_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

#[test]
fn cancel_frame_makes_no_heap_allocation() {
    const TAIL: usize = 256;
    const FRAME: usize = 160; // 8 kHz / 20 ms

    // Setup (allocates freely) — the canceller's state and the reusable frame buffers.
    let mut canceller = EchoCanceller::new(8_000, TAIL).expect("build");
    let reference: Vec<i16> = (0..FRAME)
        .map(|index| ((index as i16).wrapping_mul(211)).wrapping_sub(3_000))
        .collect();
    let source: Vec<i16> = (0..FRAME)
        .map(|index| ((index as i16).wrapping_mul(97)).wrapping_add(500))
        .collect();
    let mut near = source.clone();

    // Warm up one frame so any one-time lazy init is paid before we sample.
    canceller.cancel(&mut near, &reference);

    // Arm counting on *this* thread only, so the sample is the cancel loop's own allocations — not
    // the libtest harness's background-thread churn during the same window.
    ARMED.with(|armed| armed.set(true));
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    for _ in 0..2_000 {
        // Refresh the near-end in place (no allocation) so cancel operates on a fresh frame.
        near.copy_from_slice(&source);
        canceller.cancel(&mut near, &reference);
        std::hint::black_box(near[0]);
    }
    let after = ALLOCATIONS.load(Ordering::Relaxed);
    ARMED.with(|armed| armed.set(false));

    assert_eq!(
        after,
        before,
        "cancel allocated {} times across 2000 frames (must be zero)",
        after - before
    );
}

/// The two-path (foreground/background) + NCC path is also zero per-frame heap: the second (foreground)
/// filter and the copy are `copy_from_slice` into a buffer preallocated in `new`, and the NCC
/// accumulators are stack scalars — no allocation anywhere on the hot path, on either a single-talk
/// (copy-firing) or a double-talk (frozen) frame. This drives both regimes inside the measured window.
#[test]
fn cancel_two_path_makes_no_heap_allocation() {
    const TAIL: usize = 256;
    const FRAME: usize = 160; // 8 kHz / 20 ms

    let mut canceller = EchoCanceller::new(8_000, TAIL)
        .expect("build")
        .with_two_path_dtd();
    // An echo-like reference (single-talk → copies fire) and a loud near-end (double-talk → frozen).
    let reference: Vec<i16> = (0..FRAME)
        .map(|index| ((index as i16).wrapping_mul(211)).wrapping_sub(3_000))
        .collect();
    let echo_only: Vec<i16> = reference.iter().map(|&sample| sample / 4).collect();
    let near_end_talk: Vec<i16> = (0..FRAME)
        .map(|index| ((index as i16).wrapping_mul(157)).wrapping_add(9_000))
        .collect();
    let mut near = echo_only.clone();

    // Warm up (lets the foreground copy in, so both the copy and no-copy branches run under measurement).
    for _ in 0..8 {
        near.copy_from_slice(&echo_only);
        canceller.cancel(&mut near, &reference);
    }

    ARMED.with(|armed| armed.set(true));
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    for cycle in 0..2_000 {
        // Alternate single-talk and double-talk frames so both decision branches are measured.
        if cycle % 2 == 0 {
            near.copy_from_slice(&echo_only);
        } else {
            near.copy_from_slice(&near_end_talk);
        }
        canceller.cancel(&mut near, &reference);
        std::hint::black_box(near[0]);
    }
    let after = ALLOCATIONS.load(Ordering::Relaxed);
    ARMED.with(|armed| armed.set(false));

    assert_eq!(
        after,
        before,
        "two-path cancel allocated {} times across 2000 frames (must be zero)",
        after - before
    );
}

/// The GCC-PHAT delay-estimation path is also zero per-frame heap: the estimation block, spectra,
/// cross-power, correlation, and accumulator are all preallocated in `with_delay_estimation`, and the
/// real FFT/IFFT are allocation-free — so even the frames on which a full GCC block fires allocate
/// nothing. The measured window spans many blocks so the FFT path is exercised inside it.
#[test]
fn cancel_with_delay_estimation_makes_no_heap_allocation() {
    const TAIL: usize = 160;
    const FRAME: usize = 160; // 8 kHz / 20 ms
    const SEARCH_RANGE: usize = 512; // → 1024-point GCC blocks, one every ~6.4 frames

    let mut canceller =
        siphon_rtp_dsp::EchoCanceller::with_delay_estimation(8_000, TAIL, SEARCH_RANGE)
            .expect("build");
    let reference: Vec<i16> = (0..FRAME)
        .map(|index| ((index as i16).wrapping_mul(211)).wrapping_sub(3_000))
        .collect();
    let source: Vec<i16> = (0..FRAME)
        .map(|index| ((index as i16).wrapping_mul(97)).wrapping_add(500))
        .collect();
    let mut near = source.clone();

    // Warm up enough frames to fill and process several estimation blocks (so the estimator has
    // locked and any one-time init is paid) before we sample.
    for _ in 0..64 {
        near.copy_from_slice(&source);
        canceller.cancel(&mut near, &reference);
    }

    ARMED.with(|armed| armed.set(true));
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    for _ in 0..2_000 {
        near.copy_from_slice(&source);
        canceller.cancel(&mut near, &reference);
        std::hint::black_box(near[0]);
    }
    let after = ALLOCATIONS.load(Ordering::Relaxed);
    ARMED.with(|armed| armed.set(false));

    assert_eq!(
        after,
        before,
        "cancel-with-estimation allocated {} times across 2000 frames (must be zero)",
        after - before
    );
}

/// The MDF / partitioned-block frequency-domain backend is also zero per-frame heap: the `K` partition
/// weight spectra, the reference-spectrum delay line, the per-bin delay-line power, all FFT scratch, and
/// the block-assembly / output rings are preallocated in `with_mdf`, and the real FFT/IFFT are
/// allocation-free — so even the frames on which one or two overlap-save blocks fire (each running the
/// filter FFT + `K` per-partition gradient-constraint IFFT/FFT pairs) allocate nothing. Runs the
/// two-path variant so the per-block NCC path is measured too.
#[test]
fn cancel_mdf_makes_no_heap_allocation() {
    const TAIL: usize = 1024; // 8 partitions of 128 @ 8 kHz
    const FRAME: usize = 160; // 8 kHz / 20 ms

    let mut canceller = EchoCanceller::with_mdf(8_000, TAIL)
        .expect("build")
        .with_two_path_dtd();
    let reference: Vec<i16> = (0..FRAME)
        .map(|index| ((index as i16).wrapping_mul(211)).wrapping_sub(3_000))
        .collect();
    let echo_only: Vec<i16> = reference.iter().map(|&sample| sample / 4).collect();
    let mut near = echo_only.clone();

    // Warm up enough frames that the block/output rings and the two-path bootstrap have settled and any
    // one-time init is paid before we sample.
    for _ in 0..32 {
        near.copy_from_slice(&echo_only);
        canceller.cancel(&mut near, &reference);
    }

    ARMED.with(|armed| armed.set(true));
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    for _ in 0..2_000 {
        near.copy_from_slice(&echo_only);
        canceller.cancel(&mut near, &reference);
        std::hint::black_box(near[0]);
    }
    let after = ALLOCATIONS.load(Ordering::Relaxed);
    ARMED.with(|armed| armed.set(false));

    assert_eq!(
        after,
        before,
        "MDF cancel allocated {} times across 2000 frames (must be zero)",
        after - before
    );
}

/// The long-tail mode at the widest tail the cap allows, run at the rate that turns that tail into
/// the **most partitions** — 8 kHz, where the cap is 128 blocks of 128 samples against 64 blocks of
/// 256 at 16 kHz. Same backend as `with_mdf`, but this is the configuration that runs the most
/// per-block gradient-constraint IFFT/FFT pairs of anything here, so a preallocation miss in the
/// per-partition loop shows up here first. Each constructor carries its own test in this file
/// because such a miss would be invisible in any of the others.
///
/// `TAIL` reads the cap rather than restating it: this test used to pin 8192 and call it "the widest
/// tail the cap allows", which stopped being true the moment the cap moved, leaving it quietly
/// proving the preallocation for half the worst case.
#[test]
fn cancel_mdf_long_tail_makes_no_heap_allocation() {
    const TAIL: usize = EchoCanceller::MAX_TAIL_SAMPLES_SUPPORTED;
    const FRAME: usize = 160; // 8 kHz / 20 ms

    let mut canceller = EchoCanceller::with_mdf_long_tail(8_000, TAIL)
        .expect("build")
        .with_two_path_dtd();
    let reference: Vec<i16> = (0..FRAME)
        .map(|index| ((index as i16).wrapping_mul(211)).wrapping_sub(3_000))
        .collect();
    let echo_only: Vec<i16> = reference.iter().map(|&sample| sample / 4).collect();
    let mut near = echo_only.clone();

    for _ in 0..64 {
        near.copy_from_slice(&echo_only);
        canceller.cancel(&mut near, &reference);
    }

    ARMED.with(|armed| armed.set(true));
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    for _ in 0..2_000 {
        near.copy_from_slice(&echo_only);
        canceller.cancel(&mut near, &reference);
        std::hint::black_box(near[0]);
    }
    let after = ALLOCATIONS.load(Ordering::Relaxed);
    ARMED.with(|armed| armed.set(false));

    assert_eq!(
        after,
        before,
        "long-tail MDF cancel allocated {} times across 2000 frames (must be zero)",
        after - before
    );
}

/// The MDF + GCC-PHAT delay-estimation path is zero per-frame heap too: on top of the MDF state, the
/// estimation block/spectra/correlation are preallocated in `with_mdf_delay_estimation`, so the frames
/// on which a GCC block fires (and a committed re-align re-slices the alignment ring) still allocate
/// nothing.
#[test]
fn cancel_mdf_with_delay_estimation_makes_no_heap_allocation() {
    const TAIL: usize = 512;
    const FRAME: usize = 160;
    const SEARCH_RANGE: usize = 512;

    let mut canceller =
        EchoCanceller::with_mdf_delay_estimation(8_000, TAIL, SEARCH_RANGE).expect("build");
    let reference: Vec<i16> = (0..FRAME)
        .map(|index| ((index as i16).wrapping_mul(211)).wrapping_sub(3_000))
        .collect();
    let source: Vec<i16> = (0..FRAME)
        .map(|index| ((index as i16).wrapping_mul(97)).wrapping_add(500))
        .collect();
    let mut near = source.clone();

    for _ in 0..64 {
        near.copy_from_slice(&source);
        canceller.cancel(&mut near, &reference);
    }

    ARMED.with(|armed| armed.set(true));
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    for _ in 0..2_000 {
        near.copy_from_slice(&source);
        canceller.cancel(&mut near, &reference);
        std::hint::black_box(near[0]);
    }
    let after = ALLOCATIONS.load(Ordering::Relaxed);
    ARMED.with(|armed| armed.set(false));

    assert_eq!(
        after,
        before,
        "MDF cancel-with-estimation allocated {} times across 2000 frames (must be zero)",
        after - before
    );
}

/// The production build (MDF, GCC-PHAT, two-path) with its **background filter** doing all of its
/// work inside the measured window: a converged echo, then the echo path flipped in sign (so the
/// foreground freezes and the background has to re-converge and be copied over it), then a loud
/// talker (so the background diverges and is reset to the foreground). The copy, the reset, the
/// second set of transforms and the smoothing state all run on preallocated buffers.
#[test]
fn cancel_production_two_path_background_makes_no_heap_allocation() {
    const FRAME: usize = 160;
    const DELAY: usize = 80;
    let mut canceller = EchoCanceller::with_mdf_delay_estimation(8_000, 512, 1_024)
        .expect("build")
        .with_two_path_dtd();
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let mut noise = |scale: i32| -> i16 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (((state >> 48) as i16) as i32 / scale) as i16
    };
    let frames = 1_400usize;
    let far: Vec<i16> = (0..frames * FRAME).map(|_| noise(3)).collect();
    let talker: Vec<i16> = (0..frames * FRAME).map(|_| noise(2)).collect();
    let mut near = vec![0i16; FRAME];
    let mut run_frame = |canceller: &mut EchoCanceller, index: usize| {
        for (offset, sample) in near.iter_mut().enumerate() {
            let at = index * FRAME + offset;
            let echo = at.checked_sub(DELAY).map_or(0, |source| far[source] / 4);
            // Frames 500..: the path flips sign. Frames 900..1000: a talker on top.
            let echo = if index >= 500 { -echo } else { echo };
            let caller = if (900..1_000).contains(&index) {
                talker[at]
            } else {
                0
            };
            *sample = echo.saturating_add(caller);
        }
        canceller.cancel(&mut near, &far[index * FRAME..(index + 1) * FRAME]);
        std::hint::black_box(near[0]);
    };
    // Past the lock and the first convergence before sampling.
    for index in 0..300 {
        run_frame(&mut canceller, index);
    }
    ARMED.with(|armed| armed.set(true));
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    for index in 300..frames {
        run_frame(&mut canceller, index);
    }
    let after = ALLOCATIONS.load(Ordering::Relaxed);
    ARMED.with(|armed| armed.set(false));
    assert_eq!(
        after,
        before,
        "two-path MDF with a background filter allocated {} times across {} frames (must be zero)",
        after - before,
        frames - 300
    );
}

/// The chained residual-echo suppressor is zero per-frame heap too: both WOLA rings, the FFT scratch,
/// the per-bin leakage / smoothing / gain state, the per-hop echo-power queue, and the near-snapshot /
/// echo-estimate scratch on the canceller are all preallocated in `with_residual_suppression` /
/// `new`, and the real FFT/IFFT hops the post-filter runs are allocation-free — so a tight cancel loop
/// with the RES on allocates nothing after warm-up. Driven with an echo-like near-end so the RES's
/// suppression path (leakage update + per-bin gain) is exercised inside the measured window.
#[test]
fn cancel_with_residual_suppression_makes_no_heap_allocation() {
    const TAIL: usize = 256;
    const FRAME: usize = 160; // 8 kHz / 20 ms

    let mut canceller = EchoCanceller::new(8_000, TAIL)
        .expect("build")
        .with_residual_suppression()
        .expect("res");
    let reference: Vec<i16> = (0..FRAME)
        .map(|index| ((index as i16).wrapping_mul(211)).wrapping_sub(3_000))
        .collect();
    // An echo-like near-end (a scaled copy of the reference) so the residual carries residual echo the
    // RES suppresses — driving the leakage-update and gain branches under measurement.
    let echo_like: Vec<i16> = reference.iter().map(|&sample| sample / 4).collect();
    let mut near = echo_like.clone();

    // Warm up so the RES seeds its state and any one-time lazy init is paid before we sample.
    for _ in 0..16 {
        near.copy_from_slice(&echo_like);
        canceller.cancel(&mut near, &reference);
    }

    ARMED.with(|armed| armed.set(true));
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    for _ in 0..2_000 {
        near.copy_from_slice(&echo_like);
        canceller.cancel(&mut near, &reference);
        std::hint::black_box(near[0]);
    }
    let after = ALLOCATIONS.load(Ordering::Relaxed);
    ARMED.with(|armed| armed.set(false));

    assert_eq!(
        after,
        before,
        "cancel-with-residual-suppression allocated {} times across 2000 frames (must be zero)",
        after - before
    );
}

/// What a long-tail leg actually costs in memory, measured rather than estimated.
///
/// The per-leg state size is published to operators sizing concurrency (the control reference and
/// the voice-AI cookbook both quote it), and it was quoted for a long time as roughly half what it
/// is: the estimate counted the filter weights and missed that the MDF holds a second array of the
/// same shape, `x_spectra`, for the partitioned far-end spectra. An estimate nothing checks drifts,
/// so this pins it.
///
/// Asserted as a band rather than an exact figure — the allocator rounds, and the point is to catch
/// a doubling, not a byte. Print the measured value with `DUMP_GOLDEN=1 cargo test -p siphon-rtp-dsp
/// --test aec_zero_alloc -- --nocapture`.
#[test]
fn long_tail_construction_footprint_matches_the_published_figure() {
    /// Bytes the heap is asked for while building a wideband long-tail canceller of `tail` taps.
    fn footprint(tail: usize) -> (usize, usize) {
        BYTES_ARMED.with(|armed| armed.set(true));
        let before = ALLOCATED_BYTES.load(Ordering::Relaxed);
        let canceller = EchoCanceller::with_mdf_long_tail(16_000, tail)
            .expect("build wideband tail")
            .with_two_path_dtd();
        let after = ALLOCATED_BYTES.load(Ordering::Relaxed);
        BYTES_ARMED.with(|armed| armed.set(false));
        (after - before, canceller.mdf_partitions().unwrap_or(0))
    }

    // The old ceiling and the new one, at the rate that makes both worst-case.
    let (old_ceiling, old_partitions) = footprint(8_192);
    let (new_ceiling, new_partitions) = footprint(16_000);

    if std::env::var_os("DUMP_GOLDEN").is_some() {
        eprintln!(
            "long-tail footprint @16 kHz: {old_partitions} partitions {old_ceiling} B \
             ({:.0} KiB) → {new_partitions} partitions {new_ceiling} B ({:.0} KiB)",
            old_ceiling as f64 / 1024.0,
            new_ceiling as f64 / 1024.0
        );
    }

    // ~552 KiB at the 1 s ceiling: three `partitions × bins` complex arrays dominate (the foreground
    // weights, the background weights the two-path detector adds, and the far-end spectra), plus the
    // far-end ring and the time-domain vectors the MDF path still allocates. A band, not an exact
    // figure — the point is to catch a doubling, not a byte.
    assert!(
        (510 * 1024..600 * 1024).contains(&new_ceiling),
        "long-tail leg footprint {new_ceiling} bytes is outside the published band; if this is a \
         deliberate change, update the figure in docs/control/json.md, docs/cookbook/voice-ai.md \
         and the ProfileFlags docs in the same commit"
    );
    // Footprint is **affine** in the partition count, not proportional: a fixed part (the bin- and
    // block-sized scratch, which depends only on the rate) plus a marginal part per partition. That
    // distinction is why doubling the tail is less than double the state — 303 KiB → 552 KiB here,
    // 1.82× for 1.97× the partitions — and it is what lets an operator scale the published figure to
    // whatever tail they configure instead of measuring each one.
    //
    // The marginal cost is exact and derivable: per partition the MDF holds one `weights`, one
    // background `weights` and one `x_spectra` complex bin array (3 × 257 × 8 B at this rate) and the
    // tail grows the two time-domain vectors by a block each (2 × 256 × 4 B) — 8216 B. Asserting the
    // margin rather than the ratio keeps this meaningful if the fixed part ever changes.
    let marginal = (new_ceiling - old_ceiling) / (new_partitions - old_partitions);
    assert_eq!(
        marginal, 8_216,
        "per-partition state changed: {old_partitions}→{new_partitions} partitions took \
         {old_ceiling}→{new_ceiling} bytes, i.e. {marginal} B per partition"
    );
}
