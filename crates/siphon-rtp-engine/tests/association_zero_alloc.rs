//! A phone call that rides a data-only association must add **no per-packet heap allocation** over an
//! ordinary DTLS media leg: its media goes through the same bridge flow to the same kind of owner,
//! the actor's mailbox (`PipelineTarget::Call`); only the moment the owner is named differs
//! (`DtlsBridge::set_media_owner` on an association that already ran its handshake, against the
//! owner named at registration).
//!
//! A counting global allocator proves it: a steady-state loop of `DtlsBridge::handle` over SRTP from
//! the app is measured on an ordinary pipeline leg and on an associated one, and the associated one
//! may allocate no more often. (What both pay is the media mailbox's own `try_send`; that is the
//! existing hop, not something an association adds.)

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use siphon_rtp_codec::factory::CodecSpec;
use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
use siphon_rtp_datapath::{Datapath, EndpointId, FlowAction, RxPacket, SourceFilter};
use siphon_rtp_dtls::{DtlsCertificate, DtlsRole, DtlsSession, Fingerprint};
use siphon_rtp_engine::dtls_bridge::{DtlsBridge, DtlsCallPlan, KeyedParty, PipelineTarget};
use siphon_rtp_engine::media_pipeline::{DirectionConfig, EchoProfile, MediaCall, MediaRegistry};
use siphon_rtp_srtp::leg::SecureLeg;
use tokio::net::UdpSocket;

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

const FRAMES: usize = 1_000;

fn rtp(sequence: u16) -> Vec<u8> {
    let mut packet = vec![0x80, 0x00];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&(u32::from(sequence) * 160).to_be_bytes());
    packet.extend_from_slice(&0x0A0A_0A0Au32.to_be_bytes());
    packet.extend_from_slice(&[0x55u8; 160]);
    packet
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

fn direction(
    (ingress, egress): (EndpointId, EndpointId),
    egress_dst: SocketAddr,
    source: SocketAddr,
    egress_ssrc: u32,
) -> DirectionConfig {
    let codec = CodecSpec::new(0, "PCMU", 8_000, 1, 20);
    DirectionConfig {
        ingress_endpoint: ingress,
        accepted_source: SourceFilter::Exact(source.ip()),
        egress_endpoint: egress,
        egress_dst,
        decoder: siphon_rtp_codec::factory::decoder_for(&codec).expect("decoder"),
        encoder: siphon_rtp_codec::factory::encoder_for(&codec).expect("encoder"),
        egress_ssrc,
        egress_payload_type: 0,
        telephone_event_in: None,
        comfort_noise_in: None,
        telephone_event_out: None,
        noise_suppression: false,
        echo: EchoProfile::default(),
        beep_detection: false,
        beep_cadence_guard_ms: None,
        produce_echo_reference: false,
        ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
        ingress_codec: None,
    }
}

/// How the media owner of the leg is named.
#[derive(Clone, Copy)]
enum Owner {
    /// At registration, as every DTLS media leg does.
    Ordinary,
    /// After the association's handshake ran with no media owner (a data-only call), as a phone call
    /// does when it rides it.
    Associated,
}

async fn allocations_over(owner: Owner) -> usize {
    let datapath = UdpLoopbackDatapath::new();
    let plain = datapath.alloc_endpoint().await.expect("endpoint");
    let secure = datapath.alloc_endpoint().await.expect("endpoint");
    datapath
        .install_flow(secure.id, FlowAction::Redirect)
        .expect("redirect");
    let desk = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
        .await
        .expect("bind");
    let peer = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
            .await
            .expect("bind"),
    );
    let (desk_addr, peer_addr) = (
        desk.local_addr().expect("addr"),
        peer.local_addr().expect("addr"),
    );
    let engine_cert = DtlsCertificate::generate().expect("cert");
    let peer_cert = DtlsCertificate::generate().expect("cert");
    let bridge = Arc::new(DtlsBridge::new(datapath.clone()));
    let plan = || DtlsCallPlan {
        tls_ids: siphon_rtp_engine::dtls_bridge::SessionTlsIds::default(),
        plain_endpoint: plain.id,
        plain_source: SourceFilter::Exact(desk_addr.ip()),
        plain_dst: desk_addr,
        secure_endpoint: secure.id,
        secure_source: SourceFilter::Exact(peer_addr.ip()),
        secure_dst: peer_addr,
        secure_local: secure.local_addr,
        certificate: engine_cert.clone(),
        role: DtlsRole::Server,
        peer_fingerprint: peer_cert.fingerprint(),
        gate_on_ice: false,
        latch_off: false,
        ice_validated: None,
        plain_rtcp: None,
    };
    let media = Arc::new(MediaRegistry::default());
    let target = PipelineTarget::Call {
        media: media.clone(),
        call_id: "phone".to_string(),
        party: KeyedParty::Caller,
    };
    let call = MediaCall::new(
        "phone",
        "app",
        Some("desk".into()),
        direction((secure.id, plain.id), desk_addr, peer_addr, 0xB000_0001),
        direction((plain.id, secure.id), peer_addr, desk_addr, 0xA000_0001),
        true,
    )
    .with_caller_secure_pending();
    let (call, target) = match owner {
        Owner::Ordinary => {
            media.register(call, datapath.clone(), None);
            bridge.register_for_pipeline(plan(), target);
            (None, None)
        }
        Owner::Associated => {
            // The data-only call: the association runs and keeps its key, no media owner.
            bridge.register_for_pipeline(plan(), PipelineTarget::DataOnly);
            (Some(call), Some(target))
        }
    };
    let rx = datapath.rx();
    let dispatch = bridge.clone();
    let dispatcher = tokio::spawn(async move {
        while let Ok(packet) = rx.recv_async().await {
            dispatch.handle(packet).await;
        }
    });
    let mut leg = peer_handshake(
        peer.clone(),
        secure.local_addr,
        &peer_cert,
        &engine_cert.fingerprint(),
    )
    .await;
    for _ in 0..100 {
        if bridge.has_key(secure.id) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    dispatcher.abort();
    if let (Some(call), Some(target)) = (call, target) {
        // The phone call: its actor is registered, the association's media goes to it, and the key
        // the association retained keys it.
        media.register(call, datapath.clone(), None);
        assert!(bridge.set_media_owner(secure.id, target));
        assert!(bridge.renegotiate(&plan()), "the association is kept");
    }
    let packet = |data: Vec<u8>| RxPacket {
        endpoint: secure.id,
        source: peer_addr,
        arrival: 0,
        data: Bytes::from(data),
    };
    // Warm-up: the actor takes the first packets and relays them to the desk.
    let mut drain = [0u8; 2048];
    let mut relayed = false;
    for sequence in 0..50u16 {
        let mut sealed = Vec::new();
        leg.protect(&rtp(sequence), &mut sealed).expect("protect");
        bridge.handle(packet(sealed)).await;
        if tokio::time::timeout(Duration::from_millis(100), desk.recv_from(&mut drain))
            .await
            .is_ok()
        {
            relayed = true;
            break;
        }
    }
    assert!(relayed, "the app's audio reaches the desk through the leg");
    let mut measured: Vec<RxPacket> = Vec::with_capacity(FRAMES + 64);
    for sequence in 100..(100 + FRAMES as u16 + 64) {
        let mut sealed = Vec::new();
        leg.protect(&rtp(sequence), &mut sealed).expect("protect");
        measured.push(packet(sealed));
    }
    let timed = measured.split_off(64);
    for warm in measured {
        bridge.handle(warm).await;
    }
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    ARMED.with(|armed| armed.set(true));
    for item in timed {
        bridge.handle(item).await;
    }
    ARMED.with(|armed| armed.set(false));
    ALLOCATIONS.load(Ordering::Relaxed) - before
}

#[tokio::test(flavor = "current_thread")]
async fn an_associated_leg_allocates_no_more_per_packet_than_an_ordinary_dtls_leg() {
    let ordinary = allocations_over(Owner::Ordinary).await;
    println!("ordinary DTLS media leg: {ordinary} allocations over {FRAMES} packets");
    let associated = allocations_over(Owner::Associated).await;
    println!("associated leg: {associated} allocations over {FRAMES} packets");
    assert!(
        associated <= ordinary,
        "the associated leg allocates {associated} times over {FRAMES} packets against {ordinary} \
         for an ordinary DTLS media leg"
    );
}
