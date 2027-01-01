//! The loopback backend's per-datagram calls into a later nomination's state (docs/security-and-nat.md
//! §4 layer 4, "a later nomination") do **zero heap allocation** while a proposal stands: the gate's
//! verdict on media from the proposed source of a plain leg ([`Inner::ice_verdict`] into
//! `commit_move`) and of a keyed leg whose probes are used up (into `offer_probe`), the engine's
//! verdicts on probes that did not authenticate, and media on the selected path (the no-proposal
//! cost: an SSRC parse and up to [`crate::ICE_MOVE_STREAMS`] compares). A counting global allocator
//! proves a tight loop of them allocates nothing on the measuring thread.

#![allow(
    unsafe_code,
    reason = "test only: the counting allocator delegates to the system allocator"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::SocketAddr;

use super::ice::IceGate;
use super::route::Route;
use super::UdpLoopbackDatapath;
use crate::{Datapath, IceConfig, IceMoveAuthority, ICE_MOVE_PROBES_PER_PROPOSAL};

/// A pass-through allocator that counts allocations on the armed thread only.
struct CountingAllocator;

thread_local! {
    static COUNT: Cell<usize> = const { Cell::new(0) };
    // `const`-initialised so `alloc` never itself allocates.
    static ARMED: Cell<bool> = const { Cell::new(false) };
}

// SAFETY: delegates straight to the system allocator; only bumps a thread-local counter when armed.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ARMED.with(Cell::get) {
            COUNT.with(|count| count.set(count.get() + 1));
        }
        // SAFETY: the caller's contract for `alloc` is passed through unchanged.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract for `dealloc` is passed through unchanged.
        unsafe { System.dealloc(ptr, layout) }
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

/// An endpoint with `first` selected (carrying stream `0x0A0A_0A0A`), classified `authority`, and a
/// move proposed to `second`.
async fn proposed(
    datapath: &UdpLoopbackDatapath,
    authority: IceMoveAuthority,
    (first, second): (SocketAddr, SocketAddr),
) -> crate::EndpointId {
    let endpoint = datapath.alloc_endpoint().await.expect("alloc").id;
    datapath.set_ice(
        endpoint,
        Some(IceConfig {
            local_ufrag: "ENG".into(),
            local_pwd: "engpass".into(),
        }),
    );
    datapath.set_ice_move_authority(endpoint, authority);
    let inner = &datapath.inner;
    let generation = inner.session_generation(endpoint);
    assert!(inner.commit_nomination(endpoint, first, (500, Some([1; 12])), generation));
    // The path's stream, learned as the receive path learns it: from media the gate accepted.
    let stats = inner
        .endpoints
        .get(&endpoint)
        .expect("endpoint")
        .stats
        .clone();
    let route = Route::resolve(inner, endpoint, &stats);
    assert!(inner.ice_verdict(endpoint, &route, first, &rtp(0x0A0A_0A0A, 1)) == IceGate::Accept);
    // Fresh in the session every endpoint here shares (the same credentials): one id per call.
    static TRANSACTION: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(2);
    let transaction = TRANSACTION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    assert!(!inner.commit_nomination(endpoint, second, (100, Some([transaction; 12])), generation));
    endpoint
}

#[tokio::test(flavor = "current_thread")]
async fn the_receive_path_allocates_nothing_per_datagram_while_a_proposal_stands() {
    let datapath = UdpLoopbackDatapath::new();
    let first: SocketAddr = "192.0.2.10:40000".parse().expect("address");
    let second: SocketAddr = "192.0.2.20:40000".parse().expect("address");
    let plain = proposed(&datapath, IceMoveAuthority::Media, (first, second)).await;
    let keyed = proposed(&datapath, IceMoveAuthority::Authenticated, (first, second)).await;
    let inner = &datapath.inner;
    let stats = |endpoint| {
        inner
            .endpoints
            .get(&endpoint)
            .expect("endpoint")
            .stats
            .clone()
    };
    let (plain_stats, keyed_stats) = (stats(plain), stats(keyed));
    let plain_route = Route::resolve(inner, plain, &plain_stats);
    let keyed_route = Route::resolve(inner, keyed, &keyed_stats);
    assert_eq!(plain_route.pending, Some(second));
    assert_eq!(keyed_route.pending, Some(second));
    // A stream the path never carried (does not confirm), and the one it does.
    let stranger = rtp(0x5555_5555, 1);
    let carried = rtp(0x0A0A_0A0A, 2);
    // Use the keyed proposal's probes up, so the loop sees the capped admission a flood meets; keep
    // one probe to settle as unauthenticated in the loop.
    let mut last_probe = None;
    for _ in 0..ICE_MOVE_PROBES_PER_PROPOSAL {
        assert!(inner.ice_verdict(keyed, &keyed_route, second, &stranger) == IceGate::Reject);
        let probe = datapath.take_ice_move_probes().pop().expect("a probe");
        assert!(!datapath.settle_ice_move_probe(&probe, false));
        last_probe = Some(probe);
    }
    let probe = last_probe.expect("probes were taken");

    ARMED.with(|armed| armed.set(true));
    for _ in 0..10_000 {
        assert!(inner.ice_verdict(plain, &plain_route, second, &stranger) == IceGate::Reject);
        assert!(inner.ice_verdict(keyed, &keyed_route, second, &stranger) == IceGate::Reject);
        assert!(!datapath.settle_ice_move_probe(&probe, false));
        assert!(inner.ice_verdict(plain, &plain_route, first, &carried) == IceGate::Accept);
        assert!(inner.ice_verdict(keyed, &keyed_route, first, &carried) == IceGate::Accept);
    }
    ARMED.with(|armed| armed.set(false));

    let allocations = COUNT.with(Cell::get);
    assert_eq!(
        allocations, 0,
        "the receive path allocated {allocations} times over 10 000 rounds"
    );
    // Positive controls: the loop ran against live proposals, the keyed one capping every datagram.
    assert_eq!(datapath.ice_validated_source(plain), Some(first));
    assert_eq!(datapath.ice_validated_source(keyed), Some(first));
    assert_eq!(datapath.ice_move_counters(keyed).probes_capped, 10_000);
    assert!(datapath.take_ice_move_probes().is_empty());
}
