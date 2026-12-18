//! A call whose both legs are DTLS-SRTP (`PipelineKind::DtlsBoth`) runs two transforms per datagram,
//! one under each association (RFC 3711 under two DTLS keyings, RFC 5764). The second must add
//! **zero** per-packet heap allocation over the single-transform relay toward a plain peer: both write
//! into the scratch buffers the bridge keeps.
//!
//! A counting global allocator proves it. A steady-state loop of `handle` through a plain-peer bridge
//! (`PipelineKind::Dtls`) is the baseline, which pays the datapath's own send cost, and the same loop
//! through the two-association bridge must allocate no more often, for RTP and for RTCP.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
use siphon_rtp_datapath::{Datapath, Endpoint, FlowAction, RxPacket, SourceFilter};
use siphon_rtp_dtls::{DtlsCertificate, DtlsRole, DtlsSession, Fingerprint};
use siphon_rtp_engine::dtls_bridge::{DtlsBridge, DtlsCallPlan};
use siphon_rtp_srtp::leg::SecureLeg;
use tokio::net::UdpSocket;

struct CountingAllocator;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    // Per thread, like `ARMED`: two tests measuring at once on their own threads must not count each
    // other's allocations.
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

// SAFETY: delegates straight to the system allocator; only bumps a thread-local counter when armed.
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

const FRAMES: usize = 1_000;

fn rtp(sequence: u16, ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 111];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&(u32::from(sequence) * 960).to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.resize(92, 0xAB);
    packet
}

fn receiver_report(ssrc: u32) -> Vec<u8> {
    let mut report = vec![0x80, 201, 0x00, 0x01];
    report.extend_from_slice(&ssrc.to_be_bytes());
    report
}

async fn peer_handshake(
    socket: Arc<UdpSocket>,
    engine: SocketAddr,
    cert: &DtlsCertificate,
    fingerprint: &Fingerprint,
) -> SecureLeg {
    let mut session = DtlsSession::new(
        cert,
        DtlsRole::Client,
        fingerprint.clone(),
        Duration::from_millis(200),
    )
    .expect("session");
    session.start(Instant::now()).expect("flight");
    while let Some(record) = session.poll_transmit() {
        socket.send_to(&record, engine).await.expect("send");
    }
    let mut buffer = [0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !session.is_keyed() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let wait = session.poll_timeout().map_or(remaining, |at| {
            at.saturating_duration_since(Instant::now()).min(remaining)
        });
        match tokio::time::timeout(wait, socket.recv_from(&mut buffer)).await {
            Ok(Ok((len, _))) => {
                session
                    .handle_datagram(Instant::now(), &buffer[..len])
                    .expect("record");
            }
            _ => session.handle_timeout(Instant::now()).expect("timer"),
        }
        while let Some(record) = session.poll_transmit() {
            socket.send_to(&record, engine).await.expect("send");
        }
    }
    session
        .keying()
        .map(|keying| keying.to_secure_leg())
        .expect("keyed")
}

struct Peer {
    socket: Arc<UdpSocket>,
    address: SocketAddr,
    cert: DtlsCertificate,
    endpoint: Endpoint,
}

async fn peer(datapath: &UdpLoopbackDatapath, octet: u8) -> Peer {
    let endpoint = datapath.alloc_endpoint().await.expect("endpoint");
    datapath
        .install_flow(endpoint.id, FlowAction::Redirect)
        .expect("redirect");
    let socket = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, octet), 0))
            .await
            .expect("bind"),
    );
    Peer {
        address: socket.local_addr().expect("addr"),
        socket,
        cert: DtlsCertificate::generate().expect("cert"),
        endpoint,
    }
}

/// `symmetric`: the secure leg is gated on any source and left to the symmetric reply latch.
fn plan(own: &Peer, other: &Peer, engine: &DtlsCertificate, symmetric: bool) -> DtlsCallPlan {
    DtlsCallPlan {
        tls_ids: siphon_rtp_engine::dtls_bridge::SessionTlsIds::default(),
        plain_endpoint: other.endpoint.id,
        plain_source: SourceFilter::Exact(other.address.ip()),
        plain_dst: other.address,
        secure_endpoint: own.endpoint.id,
        secure_source: if symmetric {
            SourceFilter::Any
        } else {
            SourceFilter::Exact(own.address.ip())
        },
        secure_dst: own.address,
        secure_local: own.endpoint.local_addr,
        certificate: engine.clone(),
        role: DtlsRole::Server,
        peer_fingerprint: own.cert.fingerprint(),
        gate_on_ice: false,
        latch_off: false,
        ice_validated: None,
        plain_rtcp: None,
    }
}

/// Allocations over `FRAMES` relayed packets from the sender's association, toward a second DTLS
/// association (`both`) or toward a plain peer, RTCP or RTP. `retag`: the receiver expects another
/// payload type number for the same codec, so every RTP packet is renumbered (RFC 3264 §8.3.2).
/// `symmetric`: both legs are gated on any source rather than exactly. A both-DTLS leg passes its reply
/// latch either way.
async fn allocations_over(both: bool, rtcp: bool, retag: bool, symmetric: bool) -> usize {
    let datapath = UdpLoopbackDatapath::new();
    let sender = peer(&datapath, 2).await;
    let receiver = peer(&datapath, 3).await;
    let engine = DtlsCertificate::generate().expect("cert");
    let bridge = Arc::new(DtlsBridge::new(datapath.clone()));
    if both {
        bridge.register_both(
            plan(&sender, &receiver, &engine, symmetric),
            plan(&receiver, &sender, &engine, symmetric),
        );
    } else {
        bridge.register(plan(&sender, &receiver, &engine, symmetric));
    }
    if retag {
        assert!(bridge.set_payload_type_map(sender.endpoint.id, &[(111, 96)]));
    }
    let rx = datapath.rx();
    let dispatch = bridge.clone();
    let dispatcher = tokio::spawn(async move {
        while let Ok(packet) = rx.recv_async().await {
            dispatch.handle(packet).await;
        }
    });
    let mut leg = peer_handshake(
        sender.socket.clone(),
        sender.endpoint.local_addr,
        &sender.cert,
        &engine.fingerprint(),
    )
    .await;
    if both {
        peer_handshake(
            receiver.socket.clone(),
            receiver.endpoint.local_addr,
            &receiver.cert,
            &engine.fingerprint(),
        )
        .await;
    }
    dispatcher.abort();
    let packet = |data: Vec<u8>| RxPacket {
        endpoint: sender.endpoint.id,
        source: sender.address,
        arrival: 0,
        data: Bytes::from(data),
    };
    // Warm-up: the engine installs its legs a moment after the peers finish, and the buffers grow
    // once to the largest datagram.
    let mut drain = [0u8; 2048];
    let mut keyed = false;
    for sequence in 0..50u16 {
        let mut sealed = Vec::new();
        leg.protect(&rtp(sequence, 0x0A0A_0A0A), &mut sealed)
            .expect("protect");
        bridge.handle(packet(sealed)).await;
        if tokio::time::timeout(
            Duration::from_millis(100),
            receiver.socket.recv_from(&mut drain),
        )
        .await
        .is_ok()
        {
            keyed = true;
            break;
        }
    }
    assert!(keyed, "the bridge keyed its legs");
    {
        assert_eq!(
            bridge.latched_source(sender.endpoint.id),
            Some(sender.address),
            "the measured packets pass a latched leg"
        );
    }
    let mut measured: Vec<RxPacket> = Vec::with_capacity(FRAMES + 64);
    for sequence in 100..(100 + FRAMES as u16 + 64) {
        let plaintext = if rtcp {
            receiver_report(0x0A0A_0A0A)
        } else {
            rtp(sequence, 0x0A0A_0A0A)
        };
        let mut sealed = Vec::new();
        leg.protect(&plaintext, &mut sealed).expect("protect");
        measured.push(packet(sealed));
    }
    let timed = measured.split_off(64);
    for warm in measured {
        bridge.handle(warm).await;
    }
    let before = ALLOCATIONS.with(Cell::get);
    ARMED.with(|armed| armed.set(true));
    for item in timed {
        bridge.handle(item).await;
    }
    ARMED.with(|armed| armed.set(false));
    ALLOCATIONS.with(Cell::get) - before
}

#[tokio::test(flavor = "current_thread")]
async fn the_second_association_of_a_both_dtls_relay_allocates_no_more_than_a_plain_peers() {
    for (label, rtcp) in [("SRTP", false), ("SRTCP", true)] {
        let single = allocations_over(false, rtcp, false, false).await;
        let double = allocations_over(true, rtcp, false, false).await;
        println!(
            "{label}: {double} allocations over {FRAMES} packets against {single} for a plain peer"
        );
        assert!(
            double <= single,
            "{label} between two DTLS associations allocates {double} times over {FRAMES} packets \
             against {single} for a plain peer through the same bridge"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn translating_the_payload_type_allocates_nothing_per_packet() {
    // The same codec under another number on each side: every packet is renumbered, while the taps
    // and interception still see the sender's number. Toward a plain peer and toward a second DTLS
    // association, that adds no allocation over the untranslated relay.
    for (label, both) in [("plain peer", false), ("second association", true)] {
        let untranslated = allocations_over(both, false, false, false).await;
        let translated = allocations_over(both, false, true, false).await;
        println!(
            "{label}: {translated} allocations over {FRAMES} translated packets against {untranslated}"
        );
        assert!(
            translated <= untranslated,
            "{label}: translating the payload type allocates {translated} times over {FRAMES} \
             packets against {untranslated} without it"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn the_reply_latch_of_a_both_dtls_leg_allocates_nothing_per_packet() {
    // Every both-DTLS leg without ICE admits each packet through its reply latch after its own
    // association opened it (docs/security-and-nat.md §4 layer 3), gated exactly or, signalled
    // `symmetric`, on any source. Neither adds an allocation over the plain peer's relay, which
    // carries a latch too.
    for (label, rtcp) in [("SRTP", false), ("SRTCP", true)] {
        let plain = allocations_over(false, rtcp, false, false).await;
        for (gate, symmetric) in [("exact", false), ("symmetric", true)] {
            let latched = allocations_over(true, rtcp, false, symmetric).await;
            println!(
                "{label}, {gate}: {latched} allocations over {FRAMES} latched packets against \
                 {plain} for a plain peer"
            );
            assert!(
                latched <= plain,
                "{label}, {gate}: the latched relay allocates {latched} times over {FRAMES} \
                 packets against {plain} for a plain peer"
            );
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn the_latch_of_a_one_association_dtls_leg_allocates_nothing_per_packet() {
    // A DTLS peer toward a plain peer (`PipelineKind::Dtls`, the offerer and the transcrypt twins)
    // admits every packet through its reply latch after its association opened it (docs/security-and-
    // nat.md §4 layer 3), gated exactly or on any source: no allocation at all per packet.
    for (label, rtcp) in [("SRTP", false), ("SRTCP", true)] {
        for (gate, symmetric) in [("exact", false), ("symmetric", true)] {
            let allocations = allocations_over(false, rtcp, false, symmetric).await;
            println!("{label}, {gate}: {allocations} allocations over {FRAMES} latched packets");
            assert_eq!(
                allocations, 0,
                "{label}, {gate}: the latched one-association relay allocates per packet"
            );
        }
    }
}
