//! Criterion perf gate for the **secure media pipeline** — the per-packet cost a call pays when its
//! far leg is encrypted and its media still has to be decoded.
//!
//! `MediaCall::process` is the whole per-packet transform (source gate → SRTP `unprotect` → decode →
//! resample → encode → SRTP `protect`), so benching it end-to-end measures exactly what a
//! `SrtpMedia` / `DtlsMedia` leg costs against a plaintext `Media` leg of the same shape. Three
//! points:
//!
//! - `plaintext` — a µ-law↔A-law transcode with no crypto: the baseline.
//! - `secure` — the same transcode with the far leg's SRTP (de)crypt on both directions. The delta is
//!   the crypto, and it is what a WebRTC (DTLS) leg pays once its handshake has keyed the pipeline —
//!   a keyed `DtlsMedia` leg *is* this path, byte for byte.
//! - `pending_key` — the same call before its DTLS handshake completed, where every packet must be
//!   dropped. This exists to keep the security gate honest about its cost: it has to be a branch on
//!   the way in, not work that gets thrown away, so an unkeyed leg must be cheaper than a keyed one
//!   rather than more expensive (a peer that floods before the handshake must not cost more than one).
//!
//! `cargo bench -p siphon-rtp --bench secure_pipeline_bench`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use siphon_rtp_codec::factory::CodecSpec;
use siphon_rtp_datapath::{EndpointId, RxPacket, SourceFilter};
use siphon_rtp_engine::media_pipeline::{DirectionConfig, MediaCall};
use siphon_rtp_srtp::leg::SecureLeg;
use siphon_rtp_srtp::sdes::SrtpKeyMaterial;

const A_ADDR: &str = "127.0.0.2:5000";
const B_ADDR: &str = "127.0.0.3:6000";
/// 8 kHz / 20 ms.
const FRAME_SAMPLES: usize = 160;

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("addr")
}

fn spec(payload_type: u8, name: &str) -> CodecSpec {
    CodecSpec::new(payload_type, name, 8_000, 1, 20)
}

/// One direction of a µ-law(A) ↔ A-law(B) transcode.
fn direction(
    ingress: u64,
    egress: u64,
    egress_dst: &str,
    source: &str,
    ingress_codec: &CodecSpec,
    egress_codec: &CodecSpec,
    egress_ssrc: u32,
) -> DirectionConfig {
    DirectionConfig {
        ingress_endpoint: EndpointId(ingress),
        accepted_source: SourceFilter::Exact(addr(source).ip()),
        egress_endpoint: EndpointId(egress),
        egress_dst: addr(egress_dst),
        decoder: siphon_rtp_codec::factory::decoder_for(ingress_codec).expect("decoder"),
        encoder: siphon_rtp_codec::factory::encoder_for(egress_codec).expect("encoder"),
        egress_ssrc,
        egress_payload_type: egress_codec.payload_type,
        telephone_event_in: None,
        comfort_noise_in: None,
        telephone_event_out: None,
        noise_suppression: false,
        echo: siphon_rtp_engine::media_pipeline::EchoProfile::default(),
        beep_detection: false,
        beep_cadence_guard_ms: None,
        produce_echo_reference: false,
        ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
        ingress_codec: None,
    }
}

/// A µ-law(A) ↔ A-law(B) transcoding call. `secure` picks the far-leg crypto posture.
fn call(secure: Secure) -> MediaCall {
    let ulaw = spec(0, "PCMU");
    let alaw = spec(8, "PCMA");
    let a_to_b = direction(1, 2, B_ADDR, A_ADDR, &ulaw, &alaw, 0xB000_0001);
    let b_to_a = direction(2, 1, A_ADDR, B_ADDR, &alaw, &ulaw, 0xA000_0001);
    let call = MediaCall::new("bench", "tag-a", Some("tag-b".into()), a_to_b, b_to_a, true);
    match secure {
        Secure::None => call,
        Secure::Keyed => {
            let key = SrtpKeyMaterial::from_inline_bytes(&[7u8; 30]).expect("30 bytes");
            call.with_far_secure_leg(Arc::new(Mutex::new(SecureLeg::new(&key, &key))))
        }
        // The DTLS shape before its handshake lands: keyed later, dropping until then.
        Secure::Pending => call.with_far_secure_pending(),
    }
}

#[derive(Clone, Copy)]
enum Secure {
    None,
    Keyed,
    Pending,
}

/// A µ-law RTP packet (12-byte header + 160-byte payload) arriving from A.
fn ulaw_packet(sequence: u16) -> Vec<u8> {
    let mut packet = vec![0x80, 0x00];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&(u32::from(sequence) * FRAME_SAMPLES as u32).to_be_bytes());
    packet.extend_from_slice(&0x0A0A_0A0Au32.to_be_bytes());
    packet.extend_from_slice(&[0xFFu8; FRAME_SAMPLES]);
    packet
}

fn bench_secure_pipeline(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("media_pipeline_process_8k_20ms");
    for (label, secure) in [
        ("plaintext", Secure::None),
        ("secure", Secure::Keyed),
        ("pending_key", Secure::Pending),
    ] {
        group.bench_function(label, |bencher| {
            let mut call = call(secure);
            // One packet whose sequence is bumped in place each iteration (monotonic, no per-iter
            // allocation), so the ingress stats and the SRTP replay window both see a real stream.
            let mut packet = ulaw_packet(0);
            let mut sequence: u16 = 0;
            let mut out = Vec::with_capacity(4);
            let mut events = Vec::with_capacity(4);
            bencher.iter(|| {
                sequence = sequence.wrapping_add(1);
                packet[2..4].copy_from_slice(&sequence.to_be_bytes());
                out.clear();
                events.clear();
                let accepted = call.process(
                    &RxPacket {
                        endpoint: EndpointId(1),
                        source: addr(A_ADDR),
                        arrival: u64::from(sequence) * 20_000,
                        data: bytes::Bytes::copy_from_slice(&packet),
                    },
                    &mut out,
                    &mut events,
                );
                black_box(accepted)
            });
        });
    }
    group.finish();
}

/// The per-packet cost of a **secure↔secure** transcoding call — both parties on SDES-SRTP with the
/// pipeline decoding between them, which is what a recorded internal call between two SRTP desk
/// phones runs. Against the `secure` arm above (one leg, plaintext caller) the delta is the second
/// party's crypto: one extra `unprotect` on ingress and one extra `protect` on egress per packet.
///
/// Benched on its own rather than as another arm of the group above, because its ingress is
/// ciphertext: the packets are pre-sealed under A's key into a replay-safe ring, and the leg is
/// rebuilt when the ring wraps so the SRTP replay window never rejects a repeat. Sealing inside the
/// loop would measure a `protect` the real ingress path never performs.
///
/// `caller_secure` is the same ring into the offerer's transcode twin (`SrtpOffererMedia`): the caller
/// on SDES, the callee plaintext — one `unprotect` on ingress and nothing on egress toward B.
fn bench_secure_transcrypt_pipeline(criterion: &mut Criterion) {
    const RING: usize = 256;
    let a_key = SrtpKeyMaterial::from_inline_bytes(&[0xA7u8; 30]).expect("30 bytes");
    let b_key = SrtpKeyMaterial::from_inline_bytes(&[0xB7u8; 30]).expect("30 bytes");
    // A's own sender context, standing in for the caller's phone.
    let mut peer = siphon_rtp_srtp::SrtpContext::from_key_material(&a_key);
    let ring: Vec<Vec<u8>> = (0..RING)
        .map(|sequence| {
            let mut sealed = Vec::with_capacity(256);
            peer.protect(&ulaw_packet(sequence as u16), &mut sealed)
                .expect("seed protect");
            sealed
        })
        .collect();
    let both_secure = || {
        let near = Arc::new(Mutex::new(SecureLeg::new(&a_key, &a_key)));
        let far = Arc::new(Mutex::new(SecureLeg::new(&b_key, &b_key)));
        call(Secure::None).with_both_secure_legs(near, far)
    };
    let caller_secure = || {
        let near = Arc::new(Mutex::new(SecureLeg::new(&a_key, &a_key)));
        call(Secure::None).with_near_secure_leg(near)
    };
    let builds: [(&str, &dyn Fn() -> MediaCall); 2] = [
        ("both_secure", &both_secure),
        ("caller_secure", &caller_secure),
    ];
    for (label, build) in builds {
        criterion.bench_function(
            &format!("media_pipeline_process_8k_20ms/{label}"),
            |bencher| {
                let mut media_call = build();
                let mut index = 0usize;
                let mut out = Vec::with_capacity(4);
                let mut events = Vec::with_capacity(4);
                bencher.iter(|| {
                    if index == 0 {
                        media_call = build(); // fresh replay window so the ring repeats
                    }
                    out.clear();
                    events.clear();
                    let accepted = media_call.process(
                        &RxPacket {
                            endpoint: EndpointId(1),
                            source: addr(A_ADDR),
                            arrival: index as u64 * 20_000,
                            data: bytes::Bytes::copy_from_slice(&ring[index]),
                        },
                        &mut out,
                        &mut events,
                    );
                    index = if index + 1 == RING { 0 } else { index + 1 };
                    black_box(accepted)
                });
            },
        );
    }
}

/// The per-packet crypto a **WebSocket-takeover** leg pays once its offerer is secure. The takeover
/// datapath has exactly two crypto sites — the registry's ingress `unprotect` on the way to the
/// bridge, and the drain task's egress `protect` on the way out — so benching the two calls measures
/// the whole delta between a plaintext takeover and a secure one.
///
/// `pending_key` is the DTLS window before the handshake lands, where both directions must drop. It
/// has to be a branch, not work thrown away: a peer flooding an unkeyed leg must cost less than a
/// keyed one, not more.
fn bench_ws_secure_leg(criterion: &mut Criterion) {
    use siphon_rtp_engine::ws_bridge::WsSecureLeg;

    let key = SrtpKeyMaterial::from_inline_bytes(&[9u8; 30]).expect("30 bytes");
    let clear = ulaw_packet(0);

    let mut group = criterion.benchmark_group("ws_secure_leg_8k_20ms");

    group.bench_function("protect_egress", |bencher| {
        let leg = WsSecureLeg::keyed(SecureLeg::new(&key, &key));
        let mut packet = clear.clone();
        let mut sequence: u16 = 0;
        let mut out = Vec::with_capacity(packet.len() + 16);
        bencher.iter(|| {
            sequence = sequence.wrapping_add(1);
            packet[2..4].copy_from_slice(&sequence.to_be_bytes());
            out.clear();
            black_box(leg.protect_egress(&packet, &mut out))
        });
    });

    // Both crypto sites of one 20 ms frame: the peer seals a packet exactly as a real offerer does,
    // the leg's ingress unseals it for the bridge, and the leg's egress seals the reply. Measured as
    // a round trip because the RFC 3711 §3.3.2 replay window means an ingress packet can only be
    // unprotected once — so a per-iteration `unprotect` needs its own freshly-sealed input anyway.
    group.bench_function("ingress_plus_egress_roundtrip", |bencher| {
        let mut peer = SecureLeg::new(&key, &key);
        let leg = WsSecureLeg::keyed(SecureLeg::new(&key, &key));
        let mut packet = clear.clone();
        let mut sequence: u16 = 0;
        let mut sealed = Vec::with_capacity(packet.len() + 16);
        let mut out = Vec::with_capacity(packet.len() + 16);
        bencher.iter(|| {
            sequence = sequence.wrapping_add(1);
            packet[2..4].copy_from_slice(&sequence.to_be_bytes());
            sealed.clear();
            peer.protect(&packet, &mut sealed).expect("peer protect");
            out.clear();
            black_box((
                leg.unprotect_ingress(&sealed),
                leg.protect_egress(&packet, &mut out),
            ))
        });
    });

    group.bench_function("protect_egress_pending_key", |bencher| {
        let leg = WsSecureLeg::pending();
        let mut out = Vec::with_capacity(clear.len() + 16);
        bencher.iter(|| {
            out.clear();
            black_box(leg.protect_egress(&clear, &mut out))
        });
    });

    group.finish();
}

/// The per-packet cost of a secure **video** stream (SDES-SRTP, `video_relay: anchor`), which the
/// userspace SRTP bridge carries as 1200 byte packets, not the 160 byte audio frames above. The
/// `leg_*` arms are the crypto the bridge adds (RFC 3711 `unprotect`, `protect`, and both for a
/// transcrypt between two SDES parties). The bridge around them (source gate, latch, send) is
/// proven allocation-free beside a plain relay in `tests/srtp_bridge_video_zero_alloc.rs`.
fn bench_secure_video(criterion: &mut Criterion) {
    const RING: usize = 512;
    let a_key = SrtpKeyMaterial::from_inline_bytes(&[0xA7u8; 30]).expect("30 bytes");
    let b_key = SrtpKeyMaterial::from_inline_bytes(&[0xB8u8; 30]).expect("30 bytes");
    let packet = |sequence: u16| {
        let mut packet = vec![0x80, 96];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&u32::from(sequence).wrapping_mul(3000).to_be_bytes());
        packet.extend_from_slice(&0xCAFE_F00Du32.to_be_bytes());
        packet.resize(1200, 0xAB);
        packet
    };
    // A ring of packets sealed under A's key, replay-safe, and the leg rebuilt when it wraps.
    let sealed_ring = |count: usize| -> Vec<Vec<u8>> {
        let mut sender = SecureLeg::new(&a_key, &a_key);
        (0..count)
            .map(|index| {
                let mut sealed = Vec::new();
                sender
                    .protect(&packet(index as u16), &mut sealed)
                    .expect("protect");
                sealed
            })
            .collect()
    };
    let mut group = criterion.benchmark_group("srtp_video_1200b");
    group.bench_function("leg_unprotect", |bencher| {
        let ring = sealed_ring(RING);
        let mut leg = SecureLeg::new(&a_key, &a_key);
        let mut out = Vec::with_capacity(1500);
        let mut index = 0usize;
        bencher.iter(|| {
            if index == RING {
                index = 0;
                leg = SecureLeg::new(&a_key, &a_key);
            }
            out.clear();
            let kind = leg.unprotect(&ring[index], &mut out);
            index += 1;
            black_box(kind)
        });
    });
    group.bench_function("leg_protect", |bencher| {
        let mut leg = SecureLeg::new(&b_key, &b_key);
        let mut plain = packet(0);
        let mut sequence: u16 = 0;
        let mut out = Vec::with_capacity(1500);
        bencher.iter(|| {
            sequence = sequence.wrapping_add(1);
            plain[2..4].copy_from_slice(&sequence.to_be_bytes());
            out.clear();
            black_box(leg.protect(&plain, &mut out))
        });
    });
    group.bench_function("leg_transcrypt", |bencher| {
        let ring = sealed_ring(RING);
        let mut near = SecureLeg::new(&a_key, &a_key);
        let mut far = SecureLeg::new(&b_key, &b_key);
        let mut plain = Vec::with_capacity(1500);
        let mut sealed = Vec::with_capacity(1500);
        let mut index = 0usize;
        bencher.iter(|| {
            if index == RING {
                index = 0;
                near = SecureLeg::new(&a_key, &a_key);
            }
            plain.clear();
            sealed.clear();
            let _ = near.unprotect(&ring[index], &mut plain);
            index += 1;
            black_box(far.protect(&plain, &mut sealed))
        });
    });
    group.finish();
}

/// The per-frame cost of a **single-leg** engine-answered call (an IVR leg: the caller's packet in,
/// the engine's comfort-noise frame out) without and with lawful interception (ETSI TS 103 221-2 X3).
/// The untapped arm is the call's own cost and the gate for the egress hook in `push_egress` (it
/// must stay within 10 % of the same loop without the hook); the tapped arm adds the ingress and the
/// egress tap plus the recycled-buffer hand-back the delivery task does, so it is an upper bound on
/// what an intercepted call costs.
fn bench_single_leg_interception(criterion: &mut Criterion) {
    let single_leg = || {
        let spec = spec(0, "PCMU");
        let direction = || direction(1, 1, A_ADDR, A_ADDR, &spec, &spec, 0xE000_0001);
        MediaCall::new("bench", "tag-a", None, direction(), direction(), true)
            .with_comfort_idle(None)
    };
    let mut group = criterion.benchmark_group("media_pipeline_single_leg_frame_8k_20ms");
    // The third arm is a call under two deliveries (two warrants): the set of two taps.
    for (label, deliveries) in [("untapped", 0usize), ("x3_tapped", 1), ("x3_tapped_two", 2)] {
        group.bench_function(label, |bencher| {
            let mut media_call = single_leg();
            let channels: Vec<_> = (0..deliveries)
                .map(|_| siphon_rtp_engine::x3::x3_channel(4096))
                .collect();
            if deliveries > 0 {
                let set = |direction| {
                    siphon_rtp_engine::x3::X3Taps::new(
                        channels
                            .iter()
                            .map(|(factory, _)| factory.tap(addr(B_ADDR), direction))
                            .collect(),
                    )
                };
                media_call.start_x3_single_leg((
                    set(siphon_rtp_li::PayloadDirection::FromTarget),
                    set(siphon_rtp_li::PayloadDirection::ToTarget),
                ));
            }
            let mut packet = ulaw_packet(0);
            let mut sequence: u16 = 0;
            let mut out = Vec::with_capacity(4);
            let mut events = Vec::with_capacity(4);
            bencher.iter(|| {
                sequence = sequence.wrapping_add(1);
                packet[2..4].copy_from_slice(&sequence.to_be_bytes());
                out.clear();
                events.clear();
                media_call.process(
                    &RxPacket {
                        endpoint: EndpointId(1),
                        source: addr(A_ADDR),
                        arrival: u64::from(sequence) * 20_000,
                        data: bytes::Bytes::copy_from_slice(&packet),
                    },
                    &mut out,
                    &mut events,
                );
                media_call.tick(&mut out, &mut events);
                // What the delivery task does: frame, then hand the buffer back.
                for (_, delivery) in &channels {
                    while let Ok(delivered) = delivery.packets.try_recv() {
                        let _ = delivery.recycle.try_send(delivered.payload);
                    }
                }
                black_box(out.len())
            });
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_secure_video,
    bench_secure_pipeline,
    bench_secure_transcrypt_pipeline,
    bench_ws_secure_leg,
    bench_single_leg_interception
);
criterion_main!(benches);
