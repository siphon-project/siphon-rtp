#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

//! Telling an accepted consent check from a refused one runs under the agent map's guard for every
//! check on the selected pair, so it must not allocate: it reads the response's message type from the
//! first two octets and does not parse the response.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use siphon_rtp_engine::ice::driver::is_binding_success;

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

#[test]
fn recognising_a_binding_success_response_allocates_nothing() {
    let transaction = [7u8; 12];
    let success = siphon_rtp_stun::binding_success_response(
        &transaction,
        "192.0.2.9:4000".parse().expect("address"),
        Some(b"password"),
    );
    let request = siphon_rtp_stun::binding_request(&transaction, "a:b", b"password");
    let error = siphon_rtp_stun::client::binding_error_response(
        &transaction,
        487,
        "Role Conflict",
        Some(b"password"),
    );
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    for _ in 0..1000 {
        assert!(is_binding_success(std::hint::black_box(&success)));
        assert!(!is_binding_success(std::hint::black_box(&request)));
        assert!(!is_binding_success(std::hint::black_box(&error)));
        assert!(!is_binding_success(std::hint::black_box(&[0x01])));
        assert!(!is_binding_success(std::hint::black_box(&[])));
    }
    let allocations = ALLOCATIONS.load(Ordering::Relaxed) - before;
    assert_eq!(allocations, 0, "the check allocated {allocations} times");
}
