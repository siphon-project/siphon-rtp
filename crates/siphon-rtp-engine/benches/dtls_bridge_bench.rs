//! Criterion perf gate for the **DTLS-SRTP bridge relay** — the per-packet cost of a call whose one
//! leg is keyed by a DTLS handshake and whose other leg is plain RTP (`PipelineKind::Dtls`).
//!
//! `DtlsBridge::handle` is that whole per-packet path: flow lookup → source gate → RFC 7983 demux →
//! SRTP/SRTCP (de)crypt → forward send. The points, all on one call keyed by a real handshake run
//! during setup:
//!
//! - `plain_rtp_to_secure` — plain RTP encrypted toward the DTLS peer.
//! - `secure_rtp_to_plain` — the DTLS peer's SRTP decrypted toward the plain peer.
//! - `secure_rtcp_to_plain_rtcp_port` — the DTLS peer's SRTCP decrypted onto the plain peer's
//!   separate RTCP port (RFC 5761 §5.1.1). The delta against `secure_rtp_to_plain` is the RTCP split.
//! - `plain_rtcp_port_to_secure` — plain RTCP from that port, encrypted as SRTCP.
//! - `secure_rtp_to_plain_tapped` — the same packet with one plaintext tap on the leg (a decoded
//!   recording or a WebSocket tee on a bridged call). The delta against `secure_rtp_to_plain` is what
//!   a tapped bridge leg pays per packet: one copy of the plaintext and a `try_send`.
//! - `bundled_video_secure_to_plain` and `bundled_video_plain_to_secure` — a 1200 byte video packet
//!   (RFC 8843: one association, told from the audio by payload type) crossing the same leg. The
//!   delta against `secure_rtp_to_plain` is the demux, and the larger payload.
//! - `egress_track_forward` and `egress_track_rewrite` — what each relayed packet pays to record the
//!   stream a hold in the decoding actor may have to continue (`siphon_rtp_engine::egress_track`):
//!   the steady state, and the renumbering a released call keeps for the rest of its life (a copy of
//!   the packet into the bridge's own buffer and two header writes). Both are already inside every
//!   `handle` point above; these two isolate them.
//! - `transcrypt_plain_rtp_to_secure` and `transcrypt_secure_rtp_to_plain` — the same two paths on a
//!   call whose plain peer is keyed by SDES (`PipelineKind::DtlsOffererTranscrypt`): a second SRTP
//!   transform per packet, RFC 3711 under two keyings. The delta against `plain_rtp_to_secure` and
//!   `secure_rtp_to_plain` is what the second transform costs.
//! - `transcrypt_plain_rtcp_port_to_secure` and `transcrypt_secure_rtcp_to_plain_port` — the same on
//!   the plain peer's separate RTCP port (an SDES caller that does not multiplex RTCP).
//! - `dtls_both_near_rtp_to_far`, `dtls_both_far_rtp_to_near` and `dtls_both_near_rtcp_to_far` — a
//!   call whose both legs are DTLS-SRTP (`PipelineKind::DtlsBoth`): unprotected under the sender's
//!   association, protected under the receiver's (RFC 3711 under two DTLS keyings). The delta against
//!   `transcrypt_secure_rtp_to_plain` is what a second DTLS association costs over an SDES one, and
//!   against `secure_rtp_to_plain` what the second transform costs. Both legs pass their reply
//!   latch; the far leg is signalled `symmetric` (gated on any source), the near one exactly.
//! - `dtls_both_pre_key_drop` — SRTP from a keyed leg while the other association has not keyed. It
//!   is dropped before any crypto, so it has to stay cheaper than a relayed packet.
//! - `unkeyed_drop` — SRTP arriving before any handshake has keyed the leg. It has to stay cheaper
//!   than a keyed packet: a peer that floods before the handshake must not cost more than one that
//!   completes it.
//!
//! Every accepted point includes the forward send on the loopback datapath, because that is part of
//! what one relayed packet costs. Each iteration runs `handle` to completion on a current-thread
//! runtime, so every point includes the same `block_on` and the deltas stay comparable.
//!
//! The decrypt points seal a fresh packet per iteration in `iter_batched`, outside the measurement:
//! SRTP and SRTCP replay protection (RFC 3711 §3.3, §3.4) reject a repeated index, so re-sending one
//! sealed packet would measure the replay-reject branch and report the crypto as free.
//!
//! `cargo bench -p siphon-rtp --bench dtls_bridge_bench`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use criterion::{black_box, criterion_group, criterion_main, BatchSize, Criterion};
use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
use siphon_rtp_datapath::{Datapath, EndpointId, FlowAction, RxPacket, SourceFilter};
use siphon_rtp_dtls::{DtlsCertificate, DtlsRole, DtlsSession, Fingerprint};
use siphon_rtp_engine::dtls_bridge::{DtlsBridge, DtlsCallPlan, DtlsVideoPlan, PlainRtcp};
use siphon_rtp_engine::egress_track::{continue_stream, EgressTrack, StreamPosition};
use siphon_rtp_srtp::leg::SecureLeg;
use siphon_rtp_srtp::sdes::SrtpKeyMaterial;
use siphon_rtp_srtp::SrtpContext;
use tokio::net::UdpSocket;

/// 8 kHz / 20 ms of µ-law.
const FRAME_BYTES: usize = 160;

/// A µ-law RTP packet (PT 0).
fn rtp_packet(sequence: u16, ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 0x00];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&(u32::from(sequence) * 160).to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(&[0xFFu8; FRAME_BYTES]);
    packet
}

/// An empty RTCP receiver report (RFC 3550 §6.4.2).
fn rtcp_receiver_report(ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 201, 0x00, 0x01];
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet
}

fn packet(endpoint: EndpointId, source: SocketAddr, data: Bytes) -> RxPacket {
    RxPacket {
        endpoint,
        source,
        arrival: 0,
        data,
    }
}

/// Drive the DTLS peer's handshake over its socket until it keys, and return its `SecureLeg`.
///
/// Sans-I/O, so one loop rather than a transport plus two pump tasks. The peer is the DTLS **client**
/// here, so it needs no post-key retention: the engine owns the last flight in that direction
/// (RFC 6347 §4.2.4).
async fn peer_handshake(
    socket: Arc<UdpSocket>,
    engine_secure: SocketAddr,
    peer_cert: &DtlsCertificate,
    engine_fingerprint: &Fingerprint,
) -> SecureLeg {
    use std::time::Instant;

    let mut session = DtlsSession::new(
        peer_cert,
        DtlsRole::Client,
        engine_fingerprint.clone(),
        Duration::from_millis(200),
    )
    .expect("peer session");
    session.start(Instant::now()).expect("peer first flight");
    while let Some(record) = session.poll_transmit() {
        socket
            .send_to(&record, engine_secure)
            .await
            .expect("peer send");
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
                    .expect("peer accepts the record");
            }
            _ => session.handle_timeout(Instant::now()).expect("peer timer"),
        }
        while let Some(record) = session.poll_transmit() {
            socket
                .send_to(&record, engine_secure)
                .await
                .expect("peer send");
        }
    }
    session
        .keying()
        .map(|keying| keying.to_secure_leg())
        .expect("the peer's DTLS handshake completed")
}

fn dtls_bridge_handle(criterion: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let _guard = runtime.enter();

    let datapath = UdpLoopbackDatapath::new();
    let (plain, plain_rtcp, secure, unkeyed_plain, unkeyed_secure) = runtime.block_on(async {
        (
            datapath.alloc_endpoint().await.expect("plain"),
            datapath.alloc_endpoint().await.expect("plain rtcp"),
            datapath.alloc_endpoint().await.expect("secure"),
            datapath.alloc_endpoint().await.expect("unkeyed plain"),
            datapath.alloc_endpoint().await.expect("unkeyed secure"),
        )
    });
    // Only the handshake travels the datapath's receive path; the measured packets are handed to
    // `handle` directly.
    datapath
        .install_flow(secure.id, FlowAction::Redirect)
        .expect("redirect secure");

    let (phone_a, phone_a_rtcp, peer_b) = runtime.block_on(async {
        (
            UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
                .await
                .expect("bind a"),
            UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
                .await
                .expect("bind a rtcp"),
            Arc::new(
                UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
                    .await
                    .expect("bind b"),
            ),
        )
    });
    let addr_a = phone_a.local_addr().expect("addr a");
    let addr_a_rtcp = phone_a_rtcp.local_addr().expect("addr a rtcp");
    let addr_b = peer_b.local_addr().expect("addr b");

    let engine_cert = DtlsCertificate::generate().expect("engine cert");
    let peer_cert = DtlsCertificate::generate().expect("peer cert");
    let plan = |plain_endpoint: EndpointId, secure_endpoint: EndpointId, secure_local, rtcp| {
        DtlsCallPlan {
            tls_ids: siphon_rtp_engine::dtls_bridge::SessionTlsIds::default(),
            plain_endpoint,
            plain_source: SourceFilter::Exact(addr_a.ip()),
            plain_dst: addr_a,
            secure_endpoint,
            secure_source: SourceFilter::Exact(addr_b.ip()),
            secure_dst: addr_b,
            secure_local,
            certificate: engine_cert.clone(),
            role: DtlsRole::Server,
            peer_fingerprint: peer_cert.fingerprint(),
            gate_on_ice: false,
            latch_off: false,
            ice_validated: None,
            plain_rtcp: rtcp,
        }
    };

    let bridge = Arc::new(DtlsBridge::new(datapath.clone()));
    bridge.register(plan(
        plain.id,
        secure.id,
        secure.local_addr,
        Some(PlainRtcp {
            endpoint: plain_rtcp.id,
            source: SourceFilter::Exact(addr_a_rtcp.ip()),
            dst: addr_a_rtcp,
        }),
    ));
    // A video stream bundled on the same association, toward a phone of its own.
    let (video_endpoint, phone_video) = runtime.block_on(async {
        (
            datapath.alloc_endpoint().await.expect("plain video"),
            UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
                .await
                .expect("bind video"),
        )
    });
    let addr_video = phone_video.local_addr().expect("addr video");
    assert!(bridge.attach_video(&DtlsVideoPlan {
        secure_endpoint: secure.id,
        plain_endpoint: video_endpoint.id,
        plain_source: SourceFilter::Exact(addr_video.ip()),
        plain_dst: addr_video,
        payload_types: vec![96],
        to_secure: true,
        to_plain: true,
    }));
    // A second call that never handshakes, for the unkeyed drop.
    let unkeyed = DtlsBridge::new(datapath.clone());
    unkeyed.register(plan(
        unkeyed_plain.id,
        unkeyed_secure.id,
        unkeyed_secure.local_addr,
        None,
    ));

    let mut peer_leg = runtime.block_on(async {
        let rx = datapath.rx();
        let dispatch = bridge.clone();
        let dispatcher = tokio::spawn(async move {
            while let Ok(packet) = rx.recv_async().await {
                dispatch.handle(packet).await;
            }
        });
        let mut leg = peer_handshake(
            peer_b.clone(),
            secure.local_addr,
            &peer_cert,
            &engine_cert.fingerprint(),
        )
        .await;
        dispatcher.abort();

        // The engine installs its leg a moment after the peer finishes: wait until a packet relays.
        let mut buffer = [0u8; 2048];
        for sequence in 0..50u16 {
            let mut sealed = Vec::new();
            leg.protect(&rtp_packet(sequence, 0x0B0B_0B0B), &mut sealed)
                .expect("peer protect");
            bridge
                .handle(packet(secure.id, addr_b, Bytes::from(sealed)))
                .await;
            if tokio::time::timeout(Duration::from_millis(100), phone_a.recv_from(&mut buffer))
                .await
                .is_ok()
            {
                return leg;
            }
        }
        panic!("the bridge never keyed its leg");
    });

    let mut group = criterion.benchmark_group("dtls_bridge_handle");

    let mut sequence = 1_000u16;
    group.bench_function("plain_rtp_to_secure", |bencher| {
        bencher.iter_batched(
            || {
                sequence = sequence.wrapping_add(1);
                Bytes::from(rtp_packet(sequence, 0x0A0A_0A0A))
            },
            |frame| runtime.block_on(bridge.handle(black_box(packet(plain.id, addr_a, frame)))),
            BatchSize::SmallInput,
        )
    });

    let mut sequence = 1_000u16;
    group.bench_function("secure_rtp_to_plain", |bencher| {
        bencher.iter_batched(
            || {
                sequence = sequence.wrapping_add(1);
                let mut sealed = Vec::new();
                peer_leg
                    .protect(&rtp_packet(sequence, 0x0B0B_0B0B), &mut sealed)
                    .expect("peer protect rtp");
                Bytes::from(sealed)
            },
            |sealed| runtime.block_on(bridge.handle(black_box(packet(secure.id, addr_b, sealed)))),
            BatchSize::SmallInput,
        )
    });

    group.bench_function("secure_rtcp_to_plain_rtcp_port", |bencher| {
        bencher.iter_batched(
            || {
                let mut sealed = Vec::new();
                peer_leg
                    .protect(&rtcp_receiver_report(0x0B0B_0B0B), &mut sealed)
                    .expect("peer protect rtcp");
                Bytes::from(sealed)
            },
            |sealed| runtime.block_on(bridge.handle(black_box(packet(secure.id, addr_b, sealed)))),
            BatchSize::SmallInput,
        )
    });

    let video_frame = |sequence: u16, ssrc: u32| {
        let mut packet = vec![0x80, 96];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&(u32::from(sequence) * 3000).to_be_bytes());
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.resize(1200, 0xAB);
        packet
    };
    let mut sequence = 1_000u16;
    group.bench_function("bundled_video_secure_to_plain", |bencher| {
        bencher.iter_batched(
            || {
                sequence = sequence.wrapping_add(1);
                let mut sealed = Vec::new();
                peer_leg
                    .protect(&video_frame(sequence, 0x5151_5151), &mut sealed)
                    .expect("peer protect video");
                Bytes::from(sealed)
            },
            |sealed| runtime.block_on(bridge.handle(black_box(packet(secure.id, addr_b, sealed)))),
            BatchSize::SmallInput,
        )
    });

    let mut sequence = 1_000u16;
    group.bench_function("bundled_video_plain_to_secure", |bencher| {
        bencher.iter_batched(
            || {
                sequence = sequence.wrapping_add(1);
                Bytes::from(video_frame(sequence, 0x6161_6161))
            },
            |frame| {
                runtime.block_on(bridge.handle(black_box(packet(
                    video_endpoint.id,
                    addr_video,
                    frame,
                ))))
            },
            BatchSize::SmallInput,
        )
    });

    let report = Bytes::from(rtcp_receiver_report(0x0A0A_0A0A));
    group.bench_function("plain_rtcp_port_to_secure", |bencher| {
        bencher.iter(|| {
            runtime.block_on(bridge.handle(black_box(packet(
                plain_rtcp.id,
                addr_a_rtcp,
                report.clone(),
            ))))
        })
    });

    let unkeyed_frame = Bytes::from(rtp_packet(1, 0x0B0B_0B0B));
    group.bench_function("unkeyed_drop", |bencher| {
        bencher.iter(|| {
            runtime.block_on(unkeyed.handle(black_box(packet(
                unkeyed_secure.id,
                addr_b,
                unkeyed_frame.clone(),
            ))))
        })
    });

    // Last, because the tap stays on the leg. Its consumer is drained in the setup closure, outside
    // the measurement; the copy is paid on every packet whether or not the consumer has room.
    let (tap, tapped) = flume::bounded(64);
    assert!(bridge.add_plain_tap(secure.id, "rec-1", tap));
    // A stream of its own: a fresh SSRC is a fresh SRTP crypto context on the peer and on the bridge
    // (RFC 3711 §3.2.3), so no point can hand the peer an index another point already sent under the
    // same SSRC (RFC 3711 §3.3.1), and the sequence wraps on (rollover counter) however long it runs.
    const TAPPED_SSRC: u32 = 0x0D0D_0D0D;
    let mut sequence = 1_000u16;
    group.bench_function("secure_rtp_to_plain_tapped", |bencher| {
        bencher.iter_batched(
            || {
                while tapped.try_recv().is_ok() {}
                sequence = sequence.wrapping_add(1);
                let mut sealed = Vec::new();
                peer_leg
                    .protect(&rtp_packet(sequence, TAPPED_SSRC), &mut sealed)
                    .expect("peer protect rtp");
                Bytes::from(sealed)
            },
            |sealed| runtime.block_on(bridge.handle(black_box(packet(secure.id, addr_b, sealed)))),
            BatchSize::SmallInput,
        )
    });

    group.finish();
}

/// The per-packet cost of recording (and, after a release, renumbering) the stream a bridge flow
/// forwards.
fn egress_track(c: &mut Criterion) {
    let mut group = c.benchmark_group("egress_track");
    let packet = rtp_packet(1000, 0x0A0A_0A0A);
    let steady = EgressTrack::default();
    let mut scratch = Vec::new();
    group.bench_function("egress_track_forward", |bencher| {
        bencher.iter(|| {
            let sent =
                continue_stream(&steady, black_box(&packet), &mut scratch, |_| None).is_some();
            steady.commit();
            black_box(sent)
        })
    });
    let continuing = EgressTrack::continuing(Some(StreamPosition {
        ssrc: 0x0A0A_0A0A,
        sequence: 5000,
        timestamp: 800_000,
        cycles: 0,
    }));
    group.bench_function("egress_track_rewrite", |bencher| {
        bencher.iter(|| {
            let sent =
                continue_stream(&continuing, black_box(&packet), &mut scratch, |_| None).is_some();
            continuing.commit();
            black_box(sent)
        })
    });
    // A guarded flow (one that feeds an SRTP leg) also follows the stream for restarts of its numbering.
    let guarded = EgressTrack::guarded();
    group.bench_function("egress_track_guarded", |bencher| {
        bencher.iter(|| {
            let sent =
                continue_stream(&guarded, black_box(&packet), &mut scratch, |_| None).is_some();
            guarded.commit();
            black_box(sent)
        })
    });
    group.finish();
}

/// The double-transform points: the DTLS peer on the secure endpoint, an SDES desk phone on the plain one.
fn dtls_bridge_transcrypt(criterion: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let _guard = runtime.enter();

    let datapath = UdpLoopbackDatapath::new();
    let (plain, plain_rtcp, secure) = runtime.block_on(async {
        (
            datapath.alloc_endpoint().await.expect("plain"),
            datapath.alloc_endpoint().await.expect("plain rtcp"),
            datapath.alloc_endpoint().await.expect("secure"),
        )
    });
    datapath
        .install_flow(secure.id, FlowAction::Redirect)
        .expect("redirect secure");
    let (desk, desk_rtcp, peer_b) = runtime.block_on(async {
        (
            UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
                .await
                .expect("bind desk"),
            UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
                .await
                .expect("bind desk rtcp"),
            Arc::new(
                UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
                    .await
                    .expect("bind b"),
            ),
        )
    });
    let addr_desk_rtcp = desk_rtcp.local_addr().expect("addr rtcp");
    let (addr_desk, addr_b) = (
        desk.local_addr().expect("addr"),
        peer_b.local_addr().expect("addr"),
    );
    let engine_cert = DtlsCertificate::generate().expect("engine cert");
    let peer_cert = DtlsCertificate::generate().expect("peer cert");
    let toward_desk = SrtpKeyMaterial::generate().expect("key");
    let from_desk = SrtpKeyMaterial::generate().expect("key");
    let bridge = Arc::new(DtlsBridge::new(datapath.clone()));
    bridge.register(DtlsCallPlan {
        tls_ids: siphon_rtp_engine::dtls_bridge::SessionTlsIds::default(),
        plain_endpoint: plain.id,
        plain_source: SourceFilter::Exact(addr_desk.ip()),
        plain_dst: addr_desk,
        secure_endpoint: secure.id,
        secure_source: SourceFilter::Exact(addr_b.ip()),
        secure_dst: addr_b,
        secure_local: secure.local_addr,
        certificate: engine_cert.clone(),
        role: DtlsRole::Server,
        peer_fingerprint: peer_cert.fingerprint(),
        gate_on_ice: false,
        latch_off: false,
        ice_validated: None,
        plain_rtcp: Some(PlainRtcp {
            endpoint: plain_rtcp.id,
            source: SourceFilter::Exact(addr_desk_rtcp.ip()),
            dst: addr_desk_rtcp,
        }),
    });
    assert!(bridge.set_plain_leg(
        secure.id,
        Arc::new(std::sync::Mutex::new(SecureLeg::new(
            &toward_desk,
            &from_desk
        )))
    ));
    let mut peer_leg = runtime.block_on(async {
        let rx = datapath.rx();
        let dispatch = bridge.clone();
        let dispatcher = tokio::spawn(async move {
            while let Ok(packet) = rx.recv_async().await {
                dispatch.handle(packet).await;
            }
        });
        let mut leg = peer_handshake(
            peer_b.clone(),
            secure.local_addr,
            &peer_cert,
            &engine_cert.fingerprint(),
        )
        .await;
        dispatcher.abort();
        let mut buffer = [0u8; 2048];
        for sequence in 0..50u16 {
            let mut sealed = Vec::new();
            leg.protect(&rtp_packet(sequence, 0x0B0B_0B0B), &mut sealed)
                .expect("peer protect");
            bridge
                .handle(packet(secure.id, addr_b, Bytes::from(sealed)))
                .await;
            if tokio::time::timeout(Duration::from_millis(100), desk.recv_from(&mut buffer))
                .await
                .is_ok()
            {
                return leg;
            }
        }
        panic!("the bridge never keyed its leg");
    });

    let mut desk_out = SrtpContext::from_key_material(&from_desk);
    let mut desk_rtcp_out = siphon_rtp_srtp::srtcp::SrtcpContext::from_key_material(&from_desk);
    let mut group = criterion.benchmark_group("dtls_bridge_handle");
    let mut sequence = 1_000u16;
    group.bench_function("transcrypt_plain_rtp_to_secure", |bencher| {
        bencher.iter_batched(
            || {
                sequence = sequence.wrapping_add(1);
                let mut sealed = Vec::new();
                desk_out
                    .protect(&rtp_packet(sequence, 0x0A0A_0A0A), &mut sealed)
                    .expect("desk protect");
                Bytes::from(sealed)
            },
            |sealed| {
                runtime.block_on(bridge.handle(black_box(packet(plain.id, addr_desk, sealed))))
            },
            BatchSize::SmallInput,
        )
    });
    let mut sequence = 1_000u16;
    group.bench_function("transcrypt_secure_rtp_to_plain", |bencher| {
        bencher.iter_batched(
            || {
                sequence = sequence.wrapping_add(1);
                let mut sealed = Vec::new();
                peer_leg
                    .protect(&rtp_packet(sequence, 0x0B0B_0B0B), &mut sealed)
                    .expect("peer protect rtp");
                Bytes::from(sealed)
            },
            |sealed| runtime.block_on(bridge.handle(black_box(packet(secure.id, addr_b, sealed)))),
            BatchSize::SmallInput,
        )
    });
    group.bench_function("transcrypt_plain_rtcp_port_to_secure", |bencher| {
        bencher.iter_batched(
            || {
                let mut sealed = Vec::new();
                desk_rtcp_out
                    .protect(&rtcp_receiver_report(0x0A0A_0A0A), &mut sealed)
                    .expect("desk protect rtcp");
                Bytes::from(sealed)
            },
            |sealed| {
                runtime.block_on(bridge.handle(black_box(packet(
                    plain_rtcp.id,
                    addr_desk_rtcp,
                    sealed,
                ))))
            },
            BatchSize::SmallInput,
        )
    });
    group.bench_function("transcrypt_secure_rtcp_to_plain_port", |bencher| {
        bencher.iter_batched(
            || {
                let mut sealed = Vec::new();
                peer_leg
                    .protect(&rtcp_receiver_report(0x0B0B_0B0B), &mut sealed)
                    .expect("peer protect rtcp");
                Bytes::from(sealed)
            },
            |sealed| runtime.block_on(bridge.handle(black_box(packet(secure.id, addr_b, sealed)))),
            BatchSize::SmallInput,
        )
    });
    group.finish();
}

/// Two WebRTC peers, each on its own DTLS association with the engine, keyed by real handshakes.
fn dtls_bridge_both(criterion: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let _guard = runtime.enter();

    let datapath = UdpLoopbackDatapath::new();
    let (near, far, lone, waiting) = runtime.block_on(async {
        (
            datapath.alloc_endpoint().await.expect("near"),
            datapath.alloc_endpoint().await.expect("far"),
            datapath.alloc_endpoint().await.expect("lone"),
            datapath.alloc_endpoint().await.expect("waiting"),
        )
    });
    for endpoint in [&near, &far, &lone, &waiting] {
        datapath
            .install_flow(endpoint.id, FlowAction::Redirect)
            .expect("redirect");
    }
    let bind = |octet| async move {
        Arc::new(
            UdpSocket::bind((Ipv4Addr::new(127, 0, 0, octet), 0))
                .await
                .expect("bind"),
        )
    };
    let (alice, bob, carol, dave) =
        runtime.block_on(async { (bind(2).await, bind(3).await, bind(4).await, bind(5).await) });
    let address = |socket: &Arc<UdpSocket>| socket.local_addr().expect("addr");
    let (addr_alice, addr_bob, addr_carol) = (address(&alice), address(&bob), address(&carol));
    let engine_cert = DtlsCertificate::generate().expect("engine cert");
    let certs: Vec<DtlsCertificate> = (0..4)
        .map(|_| DtlsCertificate::generate().expect("peer cert"))
        .collect();
    let plan = |own: &siphon_rtp_datapath::Endpoint,
                own_addr: SocketAddr,
                cert: &DtlsCertificate,
                other: &siphon_rtp_datapath::Endpoint,
                other_addr: SocketAddr,
                symmetric: bool| DtlsCallPlan {
        tls_ids: siphon_rtp_engine::dtls_bridge::SessionTlsIds::default(),
        plain_endpoint: other.id,
        plain_source: SourceFilter::Exact(other_addr.ip()),
        plain_dst: other_addr,
        secure_endpoint: own.id,
        secure_source: if symmetric {
            SourceFilter::Any
        } else {
            SourceFilter::Exact(own_addr.ip())
        },
        secure_dst: own_addr,
        secure_local: own.local_addr,
        certificate: engine_cert.clone(),
        role: DtlsRole::Server,
        peer_fingerprint: cert.fingerprint(),
        gate_on_ice: false,
        latch_off: false,
        ice_validated: None,
        plain_rtcp: None,
    };
    let addr_dave = address(&dave);
    let bridge = Arc::new(DtlsBridge::new(datapath.clone()));
    // Bob's leg is signalled `symmetric`, gated on any source; Alice's is gated exactly. Both pass
    // the reply latch (docs/security-and-nat.md §4 layer 3).
    bridge.register_both(
        plan(&near, addr_alice, &certs[0], &far, addr_bob, false),
        plan(&far, addr_bob, &certs[1], &near, addr_alice, true),
    );
    // A second call where only Carol's leg keys: Dave never answers his handshake.
    bridge.register_both(
        plan(&lone, addr_carol, &certs[2], &waiting, addr_dave, false),
        plan(&waiting, addr_dave, &certs[3], &lone, addr_carol, false),
    );
    let (mut alice_leg, mut bob_leg, mut carol_leg) = runtime.block_on(async {
        let rx = datapath.rx();
        let dispatch = bridge.clone();
        let dispatcher = tokio::spawn(async move {
            while let Ok(packet) = rx.recv_async().await {
                dispatch.handle(packet).await;
            }
        });
        let fingerprint = engine_cert.fingerprint();
        let legs = tokio::join!(
            peer_handshake(alice.clone(), near.local_addr, &certs[0], &fingerprint),
            peer_handshake(bob.clone(), far.local_addr, &certs[1], &fingerprint),
            peer_handshake(carol.clone(), lone.local_addr, &certs[2], &fingerprint),
        );
        for endpoint in [near.id, far.id, lone.id] {
            bridge.wait_for_key(endpoint, Duration::from_secs(5)).await;
        }
        dispatcher.abort();
        legs
    });

    let mut group = criterion.benchmark_group("dtls_bridge_handle");
    let mut sequence = 1_000u16;
    group.bench_function("dtls_both_near_rtp_to_far", |bencher| {
        bencher.iter_batched(
            || {
                sequence = sequence.wrapping_add(1);
                let mut sealed = Vec::new();
                alice_leg
                    .protect(&rtp_packet(sequence, 0x0A0A_0A0A), &mut sealed)
                    .expect("alice protect");
                Bytes::from(sealed)
            },
            |sealed| {
                runtime.block_on(bridge.handle(black_box(packet(near.id, addr_alice, sealed))))
            },
            BatchSize::SmallInput,
        )
    });
    let mut sequence = 1_000u16;
    group.bench_function("dtls_both_far_rtp_to_near", |bencher| {
        bencher.iter_batched(
            || {
                sequence = sequence.wrapping_add(1);
                let mut sealed = Vec::new();
                bob_leg
                    .protect(&rtp_packet(sequence, 0x0B0B_0B0B), &mut sealed)
                    .expect("bob protect");
                Bytes::from(sealed)
            },
            |sealed| runtime.block_on(bridge.handle(black_box(packet(far.id, addr_bob, sealed)))),
            BatchSize::SmallInput,
        )
    });
    group.bench_function("dtls_both_near_rtcp_to_far", |bencher| {
        bencher.iter_batched(
            || {
                let mut sealed = Vec::new();
                alice_leg
                    .protect(&rtcp_receiver_report(0x0A0A_0A0A), &mut sealed)
                    .expect("alice protect rtcp");
                Bytes::from(sealed)
            },
            |sealed| {
                runtime.block_on(bridge.handle(black_box(packet(near.id, addr_alice, sealed))))
            },
            BatchSize::SmallInput,
        )
    });
    let mut sequence = 1_000u16;
    group.bench_function("dtls_both_pre_key_drop", |bencher| {
        bencher.iter_batched(
            || {
                sequence = sequence.wrapping_add(1);
                let mut sealed = Vec::new();
                carol_leg
                    .protect(&rtp_packet(sequence, 0x0C0C_0C0C), &mut sealed)
                    .expect("carol protect");
                Bytes::from(sealed)
            },
            |sealed| {
                runtime.block_on(bridge.handle(black_box(packet(lone.id, addr_carol, sealed))))
            },
            BatchSize::SmallInput,
        )
    });
    group.finish();
}

/// A one-association DTLS leg gated on any source: each datagram passes the reply latch after the
/// peer's association opened it (RFC 3550 §8; docs/security-and-nat.md §4 layer 3), so the delta to
/// `secure_rtp_to_plain` is the latch's per-packet cost.
fn dtls_bridge_latched(criterion: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let _guard = runtime.enter();
    let datapath = UdpLoopbackDatapath::new();
    let (plain, secure) = runtime.block_on(async {
        (
            datapath.alloc_endpoint().await.expect("plain"),
            datapath.alloc_endpoint().await.expect("secure"),
        )
    });
    datapath
        .install_flow(secure.id, FlowAction::Redirect)
        .expect("redirect secure");
    let (phone_a, peer_b) = runtime.block_on(async {
        (
            UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
                .await
                .expect("bind a"),
            Arc::new(
                UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
                    .await
                    .expect("bind b"),
            ),
        )
    });
    let addr_a = phone_a.local_addr().expect("addr a");
    let addr_b = peer_b.local_addr().expect("addr b");
    let engine_cert = DtlsCertificate::generate().expect("engine cert");
    let peer_cert = DtlsCertificate::generate().expect("peer cert");
    let bridge = Arc::new(DtlsBridge::new(datapath.clone()));
    bridge.register(DtlsCallPlan {
        tls_ids: siphon_rtp_engine::dtls_bridge::SessionTlsIds::default(),
        plain_endpoint: plain.id,
        plain_source: SourceFilter::Exact(addr_a.ip()),
        plain_dst: addr_a,
        secure_endpoint: secure.id,
        secure_source: SourceFilter::Any,
        secure_dst: addr_b,
        secure_local: secure.local_addr,
        certificate: engine_cert.clone(),
        role: DtlsRole::Server,
        peer_fingerprint: peer_cert.fingerprint(),
        gate_on_ice: false,
        latch_off: false,
        ice_validated: None,
        plain_rtcp: None,
    });
    let mut peer_leg = runtime.block_on(async {
        let rx = datapath.rx();
        let dispatch = bridge.clone();
        let dispatcher = tokio::spawn(async move {
            while let Ok(packet) = rx.recv_async().await {
                dispatch.handle(packet).await;
            }
        });
        let mut leg = peer_handshake(
            peer_b.clone(),
            secure.local_addr,
            &peer_cert,
            &engine_cert.fingerprint(),
        )
        .await;
        dispatcher.abort();
        let mut buffer = [0u8; 2048];
        for sequence in 0..50u16 {
            let mut sealed = Vec::new();
            leg.protect(&rtp_packet(sequence, 0x0B0B_0B0B), &mut sealed)
                .expect("peer protect");
            bridge
                .handle(packet(secure.id, addr_b, Bytes::from(sealed)))
                .await;
            if tokio::time::timeout(Duration::from_millis(100), phone_a.recv_from(&mut buffer))
                .await
                .is_ok()
            {
                return leg;
            }
        }
        panic!("the bridge never keyed its leg");
    });
    assert_eq!(bridge.latched_source(secure.id), Some(addr_b));

    let mut group = criterion.benchmark_group("dtls_bridge_handle");
    let mut sequence = 1_000u16;
    group.bench_function("latched_secure_rtp_to_plain", |bencher| {
        bencher.iter_batched(
            || {
                sequence = sequence.wrapping_add(1);
                let mut sealed = Vec::new();
                peer_leg
                    .protect(&rtp_packet(sequence, 0x0B0B_0B0B), &mut sealed)
                    .expect("peer protect rtp");
                Bytes::from(sealed)
            },
            |sealed| runtime.block_on(bridge.handle(black_box(packet(secure.id, addr_b, sealed)))),
            BatchSize::SmallInput,
        )
    });
    group.finish();
}

criterion_group!(
    benches,
    dtls_bridge_handle,
    dtls_bridge_transcrypt,
    dtls_bridge_both,
    dtls_bridge_latched,
    egress_track
);
criterion_main!(benches);
