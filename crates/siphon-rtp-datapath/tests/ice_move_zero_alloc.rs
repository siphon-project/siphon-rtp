//! A pending later nomination sits on the per-packet path of its endpoint until it commits or lapses
//! (docs/security-and-nat.md §4 layer 4, "a later nomination"), so what the gate does per datagram
//! while one stands must do **zero heap allocation**: the media that does not confirm it, the probes a
//! capped proposal refuses, the engine's verdicts on probes that did not authenticate, and the streams
//! the path already carries. A counting global allocator proves a tight loop of them allocates nothing.
//! This covers the shared state machine; the loopback backend's own receive-path calls into it are
//! measured the same way in its unit tests (`udp/ice_alloc_tests.rs`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::SocketAddr;

use siphon_rtp_datapath::{
    IceMoveProbeAdmission, IceMoveState, IceMoveVerdict, ICE_MOVE_PROBES_PER_PROPOSAL,
};

/// A pass-through allocator that counts allocations on the armed thread only.
struct CountingAllocator;

thread_local! {
    static COUNT: Cell<usize> = const { Cell::new(0) };
    // Only the measuring thread arms counting, so the harness's other threads are not miscounted.
    // `const`-initialised so `alloc` never itself allocates.
    static ARMED: Cell<bool> = const { Cell::new(false) };
}

// SAFETY: delegates straight to the system allocator; only bumps a thread-local counter when armed.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ARMED.with(Cell::get) {
            COUNT.with(|count| count.set(count.get() + 1));
        }
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

/// A G.711 RTP packet of stream `ssrc`.
fn rtp(ssrc: u32, sequence: u16) -> Vec<u8> {
    let mut packet = vec![0x80, 0x00];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 0, 160]);
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(&[0xAB; 160]);
    packet
}

#[test]
fn a_standing_proposal_costs_no_allocation_per_datagram() {
    let pending: SocketAddr = "192.0.2.20:40000".parse().expect("address");
    let mut state = IceMoveState::default();
    assert!(state.learn_stream(0x0A0A_0A0A, 1));
    state.propose(pending, 1, 0, None);
    // A stream the path never carried: media that does not confirm the move.
    let stranger = rtp(0x5555_5555, 1);
    let carried = 0x0A0A_0A0A;
    // Use the proposal's probes up, so the loop sees the capped admission a flood meets.
    for _ in 0..ICE_MOVE_PROBES_PER_PROPOSAL {
        assert_eq!(
            state.offer_probe(pending, 1, 10),
            IceMoveProbeAdmission::Probe
        );
        assert_eq!(
            state.settle_probe((pending, state.proposal_number()), 1, 10, false),
            IceMoveVerdict::Pending
        );
    }

    let proposal = state.proposal_number();
    ARMED.with(|armed| armed.set(true));
    for now in 0..10_000u64 {
        assert_eq!(
            state.try_commit((pending, &stranger), 1, now),
            IceMoveVerdict::Pending
        );
        assert_eq!(
            state.offer_probe(pending, 1, now),
            IceMoveProbeAdmission::Capped
        );
        assert_eq!(
            state.settle_probe((pending, proposal), 1, now, false),
            IceMoveVerdict::Pending
        );
        assert!(!state.learn_stream(carried, 2));
    }
    ARMED.with(|armed| armed.set(false));

    let allocations = COUNT.with(Cell::get);
    assert_eq!(
        allocations, 0,
        "a standing proposal allocated {allocations} times over 10 000 datagrams"
    );
    // Positive control: the loop really ran against a live proposal.
    assert_eq!(
        state.proposal().map(|proposal| proposal.source),
        Some(pending)
    );
    assert_eq!(state.probes_capped(), 10_000);
}
