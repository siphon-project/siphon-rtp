//! Criterion perf gate for a **phone call on a data-only association**: the per-packet cost of the
//! app's SRTP crossing the bridge flow to the call's media actor, on a leg whose media owner was named
//! when its association's handshake already ran (the phone call that rides a data-only call) against
//! one named at registration (an ordinary DTLS media leg).
//!
//! `DtlsBridge::handle` is that whole hop: flow lookup, source gate, RFC 7983 demux, and the owner's
//! mailbox. The two points must match: the association changes who owns the flow's media, not what it
//! costs a packet to reach the owner, and CI fails on a regression against the committed baseline.
//!
//! - `ordinary_dtls_media_leg` - the owner named at registration.
//! - `associated_leg` - the owner named by `DtlsBridge::set_media_owner` on a running association
//!   that retained its key, then keyed by `renegotiate`.
//!
//! Each iteration seals a fresh packet outside the measurement: SRTP replay protection (RFC 3711
//! section 3.3) rejects a repeated index, so re-sending one packet would measure the reject branch.
//!
//! `cargo bench -p siphon-rtp --bench association_bench`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use criterion::{black_box, criterion_group, criterion_main, BatchSize, Criterion};
use siphon_rtp_codec::factory::CodecSpec;
use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
use siphon_rtp_datapath::{Datapath, EndpointId, FlowAction, RxPacket, SourceFilter};
use siphon_rtp_dtls::{DtlsCertificate, DtlsRole, DtlsSession, Fingerprint};
use siphon_rtp_engine::dtls_bridge::{DtlsBridge, DtlsCallPlan, KeyedParty, PipelineTarget};
use siphon_rtp_engine::media_pipeline::{DirectionConfig, EchoProfile, MediaCall, MediaRegistry};
use siphon_rtp_srtp::leg::SecureLeg;
use tokio::net::UdpSocket;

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
    Ordinary,
    Associated,
}

struct Rig {
    bridge: Arc<DtlsBridge<UdpLoopbackDatapath>>,
    leg: SecureLeg,
    secure: EndpointId,
    peer: SocketAddr,
    sequence: u16,
    _keep: Vec<Box<dyn std::any::Any>>,
}

fn rig(runtime: &tokio::runtime::Runtime, owner: Owner) -> Rig {
    runtime.block_on(async move {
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
        let leg = peer_handshake(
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
            media.register(call, datapath.clone(), None);
            assert!(bridge.set_media_owner(secure.id, target));
            assert!(bridge.renegotiate(&plan()), "the association is kept");
        }
        Rig {
            bridge,
            leg,
            secure: secure.id,
            peer: peer_addr,
            sequence: 0,
            _keep: vec![
                Box::new(datapath),
                Box::new(desk),
                Box::new(peer),
                Box::new(media),
            ],
        }
    })
}

fn association(criterion: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let _guard = runtime.enter();
    let mut group = criterion.benchmark_group("association_media_hop_8k_20ms");
    for (label, owner) in [
        ("ordinary_dtls_media_leg", Owner::Ordinary),
        ("associated_leg", Owner::Associated),
    ] {
        let mut rig = rig(&runtime, owner);
        group.bench_function(label, |bencher| {
            bencher.iter_batched(
                || {
                    rig.sequence = rig.sequence.wrapping_add(1);
                    let mut sealed = Vec::new();
                    rig.leg
                        .protect(&rtp(rig.sequence), &mut sealed)
                        .expect("protect");
                    RxPacket {
                        endpoint: rig.secure,
                        source: rig.peer,
                        arrival: 0,
                        data: Bytes::from(sealed),
                    }
                },
                |packet| runtime.block_on(rig.bridge.handle(black_box(packet))),
                BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

criterion_group!(benches, association);
criterion_main!(benches);
