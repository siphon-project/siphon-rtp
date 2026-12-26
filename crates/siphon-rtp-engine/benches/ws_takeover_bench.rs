//! Criterion perf gate for the **WebSocket-takeover ingress path** — the per-packet cost leg A pays
//! between the datapath's `Redirect` and the bridge's decoder.
//!
//! `WsRegistry::dispatch` is that whole transform: source gate → (on a secure leg) SRTP `unprotect`
//! → symmetric-RTP latch → mailbox. It is the only per-packet code a takeover call runs on ingress,
//! so benching it end-to-end measures exactly what one call's uplink costs. Five points:
//!
//! - `plaintext` — gate + latch + mailbox on a settled leg, which is every packet after the first.
//!   The baseline.
//! - `plaintext_no_latch` — the same leg with an ICE-managed egress, where the latch is switched off
//!   at the top. The delta against `plaintext` is the entire cost of the latch, and it is the number
//!   that matters here: it is paid by every packet of every takeover call.
//! - `rebind` — a source that moves on every packet, so the latch takes its write path (re-publishing
//!   the egress watch) rather than the settled read. The worst case, and unreachable in practice: a
//!   peer would have to rebind its NAT every 20 ms to pay it.
//! - `dropped` — an off-source packet. This keeps the gate honest about its cost the way the secure
//!   pipeline's `pending_key` point does: rejection has to be a branch on the way in, so flooding a
//!   takeover leg from an unsignalled address must be *cheaper* than sending it real media.
//! - `secure` — the same leg with SRTP (de)crypt in front of the gate's successor. The delta against
//!   `plaintext` is the crypto a secure offerer's uplink pays.
//!
//! Two things are held constant rather than optimised away, so the deltas stay comparable: every
//! accepted point drains one message from the bridge's bounded mailbox (a real bridge consumes it,
//! and without that the channel fills and `dispatch` starts measuring the drop path instead), and
//! every point clones a preallocated [`Bytes`] rather than copying the frame, so no point is
//! measuring an allocator.
//!
//! The `secure` point must build a **fresh** packet per iteration: SRTP replay protection
//! (RFC 3711 §3.3) rejects a re-sent sequence number, so dispatching one pre-sealed packet in a loop
//! silently measures the replay-reject branch and reports the crypto as free. `iter_batched` keeps
//! that sealing out of the measurement.
//!
//! Lawful interception of a takeover leg (ETSI TS 103 221-2 X3) adds one watch borrow and one copy
//! per delivery to each path, so it is benched against the untapped legs above:
//!
//! - `plaintext_x3` / `plaintext_x3_two` — the `plaintext` leg with one and two deliveries tapping its
//!   ingress. The delta against `plaintext` is what an intercepted call's uplink pays.
//! - `drain` / `drain_x3` / `drain_x3_two` — the bridge's drain step (`downlink_datagram`) on a plain
//!   leg with no, one and two deliveries, and `drain_secure` / `drain_secure_x3` on an SRTP leg. The
//!   delta is what an intercepted call's downlink pays.
//!
//! Each tapped point hands the delivered buffers back to the taps, as the delivery task does after
//! framing, so the bench measures the steady state and not the allocator.
//!
//! `ws_takeover_actor_tick` is the other half, for a takeover hosted in the media actor (a secure,
//! ICE or transcoding call): one iteration is one 20 ms ptime of the whole call. `transcode` decodes
//! both parties and re-encodes each toward the other (the baseline); `takeover` decodes both, feeds
//! the taken party's audio to the hosted uplink (8 kHz up to the bot's 16 kHz), pushes the bot's
//! frame into the party-rate queue and plays the taken party a chunk and the parked party digital
//! silence.
//!
//! `cargo bench -p siphon-rtp --bench ws_takeover_bench`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use criterion::{black_box, criterion_group, criterion_main, BatchSize, Criterion};
use siphon_rtp_codec::g711::G711;
use siphon_rtp_codec::Encoder;
use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
use siphon_rtp_datapath::{Datapath, EndpointId, RxPacket, SourceFilter};
use siphon_rtp_engine::media_pipeline::{DirectionConfig, MediaCall, SplitAttach};
use siphon_rtp_engine::ws_bridge::{WsCallPlan, WsEgress, WsRegistry, WsSecureLeg};
use siphon_rtp_engine::ws_x3::{downlink_datagram, WsTapSet};
use siphon_rtp_engine::x3::{x3_channel, X3Delivery, X3Taps};
use siphon_rtp_li::PayloadDirection;
use siphon_rtp_media::bridge::hosted::{hosted_uplink, HostedUplinkSink};
use siphon_rtp_media::bridge::split::playout_mono;
use siphon_rtp_media::fanout::MediaSink;
use siphon_rtp_media::rtp::{write_packet, RtpHeader};
use siphon_rtp_srtp::leg::SecureLeg;
use siphon_rtp_srtp::sdes::SrtpKeyMaterial;
use std::sync::Mutex;

const PEER: &str = "127.0.0.2:41000";
const OFF_SOURCE: &str = "198.51.100.7:41000";
/// 8 kHz / 20 ms of µ-law.
const FRAME_BYTES: usize = 160;

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("addr")
}

/// A µ-law RTP packet (PT 0), the shape a takeover leg's uplink actually carries.
fn rtp_packet(sequence: u16, ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 0x00];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&(u32::from(sequence) * 160).to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(&[0xFFu8; FRAME_BYTES]);
    packet
}

fn key(seed: u8) -> SrtpKeyMaterial {
    SrtpKeyMaterial::from_inline_bytes(&[seed; 30]).expect("30 bytes")
}

/// One received datagram. `data` is cloned from a preallocated [`Bytes`] (a refcount bump), so no
/// bench point is measuring the allocator instead of `dispatch`.
fn packet(endpoint: EndpointId, source: SocketAddr, data: &Bytes) -> RxPacket {
    RxPacket {
        endpoint,
        source,
        arrival: 0,
        data: data.clone(),
    }
}

/// Register one takeover leg and hand back the registry plus its mailbox, so each point can drain
/// what it feeds and none of them drifts into measuring a full channel.
///
/// `endpoint` is a **real** endpoint on `datapath`, not a synthetic id: `dispatch` stamps the leg's
/// liveness for the idle sweep on every accepted packet, and that stamp is a map lookup plus an
/// atomic store which only happens for an endpoint the datapath actually knows. Handing it an id
/// that misses would measure the lookup miss and quietly under-report the real per-packet cost.
fn registry(
    datapath: &UdpLoopbackDatapath,
    endpoint: EndpointId,
    secure: Option<Arc<WsSecureLeg>>,
    ice_managed: bool,
) -> (WsRegistry, flume::Receiver<Bytes>) {
    let (registry, mailbox, _egress) =
        registry_with_egress(datapath, endpoint, secure, ice_managed);
    (registry, mailbox)
}

/// [`registry`], also handing back the leg's egress state, which holds its interception taps.
fn registry_with_egress(
    datapath: &UdpLoopbackDatapath,
    endpoint: EndpointId,
    secure: Option<Arc<WsSecureLeg>>,
    ice_managed: bool,
) -> (WsRegistry, flume::Receiver<Bytes>, Arc<WsEgress>) {
    let registry = WsRegistry::default();
    let egress = Arc::new(WsEgress::new(addr(PEER), ice_managed));
    let (rtp_in, rtp_in_rx) = flume::bounded::<Bytes>(1024);
    registry.register(WsCallPlan {
        ingress_payload_type: None,
        call_id: "bench".to_string(),
        endpoint_a: endpoint,
        accepted_source: SourceFilter::Exact(addr(PEER).ip()),
        ice_pending: false,
        secure,
        egress: egress.clone(),
        activity: Arc::new(datapath.clone()),
        rtp_in,
        // The registry only ever aborts these; a takeover leg's real bridge and drain tasks are not
        // on the ingress path being measured.
        bridge_task: tokio::spawn(std::future::pending()),
        drain_task: tokio::spawn(std::future::pending()),
        rtcp_tap: None,
    });
    (registry, rtp_in_rx, egress)
}

/// The taps of `deliveries` interceptions (ingress `FromTarget`, egress `ToTarget`) and the ends the
/// delivery task would hold.
fn tap_set(deliveries: usize) -> (WsTapSet, Vec<X3Delivery>) {
    let channels: Vec<_> = (0..deliveries).map(|_| x3_channel(4096)).collect();
    let engine = addr("198.51.100.1:20000");
    let set = WsTapSet {
        ingress: X3Taps::new(
            channels
                .iter()
                .map(|(factory, _)| factory.tap(engine, PayloadDirection::FromTarget))
                .collect(),
        ),
        egress: X3Taps::new(
            channels
                .iter()
                .map(|(factory, _)| factory.tap(engine, PayloadDirection::ToTarget))
                .collect(),
        ),
    };
    (
        set,
        channels.into_iter().map(|(_, delivery)| delivery).collect(),
    )
}

/// Hand every delivered buffer back to the taps, as the delivery task does after framing.
fn return_buffers(deliveries: &[X3Delivery]) {
    for delivery in deliveries {
        while let Ok(packet) = delivery.packets.try_recv() {
            let _ = delivery.recycle.try_send(packet.payload);
        }
    }
}

fn ws_takeover_dispatch(criterion: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    // `WsCallPlan` holds two `JoinHandle`s, so registration needs a runtime in scope.
    let _guard = runtime.enter();
    let mut group = criterion.benchmark_group("ws_takeover_dispatch");

    // Six real endpoints on one backend, so each point's liveness stamp does its real work.
    let datapath = UdpLoopbackDatapath::new();
    let endpoints: Vec<EndpointId> = runtime.block_on(async {
        let mut ids = Vec::new();
        for _ in 0..6 {
            ids.push(datapath.alloc_endpoint().await.expect("endpoint").id);
        }
        ids
    });

    let peer = addr(PEER);
    let frame = Bytes::from(rtp_packet(1, 0x0A0A_0A0A));

    // Settled: gate + latch + mailbox, the latch already on this source.
    let (plain, plain_rx) = registry(&datapath, endpoints[0], None, false);
    group.bench_function("plaintext", |bencher| {
        bencher.iter(|| {
            plain.dispatch(black_box(packet(endpoints[0], peer, &frame)));
            let _ = plain_rx.try_recv();
        })
    });

    // The same leg with the latch switched off (an ICE-managed egress): the delta is the latch.
    let (no_latch, no_latch_rx) = registry(&datapath, endpoints[1], None, true);
    group.bench_function("plaintext_no_latch", |bencher| {
        bencher.iter(|| {
            no_latch.dispatch(black_box(packet(endpoints[1], peer, &frame)));
            let _ = no_latch_rx.try_recv();
        })
    });

    // The latch's write path on every packet — a source that never settles. Addresses are resolved
    // up front; parsing one per iteration would measure the parser, not the latch.
    let (rebind, rebind_rx) = registry(&datapath, endpoints[2], None, false);
    let sources: Vec<SocketAddr> = (41000u16..41064)
        .map(|port| SocketAddr::new(peer.ip(), port))
        .collect();
    let mut next = 0usize;
    group.bench_function("rebind", |bencher| {
        bencher.iter(|| {
            next = (next + 1) % sources.len();
            rebind.dispatch(black_box(packet(endpoints[2], sources[next], &frame)));
            let _ = rebind_rx.try_recv();
        })
    });

    // An off-source flood: the gate must reject it more cheaply than it accepts real media.
    let off_source = addr(OFF_SOURCE);
    group.bench_function("dropped", |bencher| {
        bencher.iter(|| plain.dispatch(black_box(packet(endpoints[0], off_source, &frame))))
    });

    // A secure leg: SRTP `unprotect` in front of the same gate and latch. Each iteration gets a fresh
    // sequence number, or RFC 3711 §3.3 replay protection would reject every packet after the first
    // and the point would report the crypto as costing nothing.
    let engine_key = key(0x11);
    let peer_key = key(0x22);
    let mut peer_leg = SecureLeg::new(&peer_key, &engine_key);
    let (secure, secure_rx) = registry(
        &datapath,
        endpoints[3],
        Some(Arc::new(WsSecureLeg::keyed(SecureLeg::new(
            &engine_key,
            &peer_key,
        )))),
        false,
    );
    let mut sequence = 0u16;
    group.bench_function("secure", |bencher| {
        bencher.iter_batched(
            || {
                sequence = sequence.wrapping_add(1);
                let mut sealed = Vec::new();
                peer_leg
                    .protect(&rtp_packet(sequence, 0x0A0A_0A0A), &mut sealed)
                    .expect("peer protect");
                Bytes::from(sealed)
            },
            |sealed| {
                secure.dispatch(black_box(packet(endpoints[3], peer, &sealed)));
                let _ = secure_rx.try_recv();
            },
            BatchSize::SmallInput,
        )
    });

    // The settled leg with one and two deliveries tapping its ingress.
    for (name, deliveries, endpoint) in [
        ("plaintext_x3", 1, endpoints[4]),
        ("plaintext_x3_two", 2, endpoints[5]),
    ] {
        let (tapped, tapped_rx, egress) = registry_with_egress(&datapath, endpoint, None, false);
        let (set, channels) = tap_set(deliveries);
        egress.taps().set(set);
        group.bench_function(name, |bencher| {
            bencher.iter(|| {
                tapped.dispatch(black_box(packet(endpoint, peer, &frame)));
                let _ = tapped_rx.try_recv();
                return_buffers(&channels);
            })
        });
    }
    group.finish();

    // The bridge's drain step: encrypt on a secure leg, then deliver what was sent.
    let mut group = criterion.benchmark_group("ws_takeover_drain");
    let downlink = rtp_packet(1, 0xE0E0_0001);
    let egress = WsEgress::new(addr(PEER), false);
    let mut sealed = Vec::new();
    for (name, deliveries) in [("drain", 0), ("drain_x3", 1), ("drain_x3_two", 2)] {
        let (set, channels) = tap_set(deliveries);
        egress.taps().set(set);
        let taps = egress.taps().subscribe();
        group.bench_function(name, |bencher| {
            bencher.iter(|| {
                let sent = downlink_datagram(black_box(&downlink), None, &mut sealed, &taps, peer);
                black_box(sent);
                return_buffers(&channels);
            })
        });
    }
    let secure_leg = WsSecureLeg::keyed(SecureLeg::new(&key(0x11), &key(0x22)));
    for (name, deliveries) in [("drain_secure", 0), ("drain_secure_x3", 1)] {
        let (set, channels) = tap_set(deliveries);
        egress.taps().set(set);
        let taps = egress.taps().subscribe();
        group.bench_function(name, |bencher| {
            bencher.iter(|| {
                let sent = downlink_datagram(
                    black_box(&downlink),
                    Some(&secure_leg),
                    &mut sealed,
                    &taps,
                    peer,
                );
                black_box(sent);
                return_buffers(&channels);
            })
        });
    }
    group.finish();
}

const A_ADDR: &str = "127.0.0.2:5000";
const B_ADDR: &str = "127.0.0.3:6000";

struct SharedUplink(Arc<Mutex<HostedUplinkSink>>);

impl MediaSink for SharedUplink {
    fn write_pcm(&mut self, pcm: &[i16]) {
        if let Ok(mut sink) = self.0.lock() {
            sink.write_pcm(pcm);
        }
    }
    fn tag(&self) -> Option<&str> {
        Some("takeover")
    }
}

/// What a tee or a recording is to the tick: a fork that takes a frame and keeps nothing.
struct CountingTap(usize, &'static str);

impl MediaSink for CountingTap {
    fn write_pcm(&mut self, pcm: &[i16]) {
        self.0 = self.0.wrapping_add(pcm.len());
    }
    fn tag(&self) -> Option<&str> {
        Some(self.1)
    }
}

fn ulaw_call() -> MediaCall {
    let make =
        |ingress: u64, source: &str, egress: u64, destination: &str, ssrc: u32| DirectionConfig {
            ingress_endpoint: EndpointId(ingress),
            accepted_source: SourceFilter::Exact(addr(source).ip()),
            egress_endpoint: EndpointId(egress),
            egress_dst: addr(destination),
            decoder: Box::new(G711::ulaw()),
            encoder: Box::new(G711::ulaw()),
            egress_ssrc: ssrc,
            egress_payload_type: 0,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
            ingress_codec: None,
            noise_suppression: false,
            echo: siphon_rtp_engine::media_pipeline::EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
        };
    MediaCall::new(
        "takeover-bench",
        "tag-a",
        Some("tag-b".to_string()),
        make(1, A_ADDR, 2, B_ADDR, 0xB000_0001),
        make(2, B_ADDR, 1, A_ADDR, 0xA000_0001),
        true,
    )
}

fn ulaw_packet(endpoint: u64, source: &str, sequence: u16, ssrc: u32) -> RxPacket {
    let mut pcm = [0i16; 160];
    for (index, sample) in pcm.iter_mut().enumerate() {
        *sample = ((index as i32 * 97 + i32::from(sequence) * 13) % 6000 - 3000) as i16;
    }
    let mut payload = [0u8; 160];
    G711::ulaw().encode(&pcm, &mut payload).expect("encode");
    let header = RtpHeader {
        marker: false,
        payload_type: 0,
        sequence,
        timestamp: u32::from(sequence) * 160,
        ssrc,
    };
    let mut buffer = vec![0u8; 12 + payload.len()];
    let len = write_packet(&header, &payload, &mut buffer).expect("write");
    buffer.truncate(len);
    RxPacket {
        endpoint: EndpointId(endpoint),
        source: addr(source),
        arrival: u64::from(sequence) * 20_000,
        data: Bytes::from(buffer),
    }
}

fn ws_takeover_actor_tick(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("ws_takeover_actor_tick");
    let packets: Vec<(RxPacket, RxPacket)> = (0..2_000u16)
        .map(|sequence| {
            (
                ulaw_packet(1, A_ADDR, sequence, 0xA111_0001),
                ulaw_packet(2, B_ADDR, sequence, 0xB222_0001),
            )
        })
        .collect();
    // `held` is a takeover of a call a tee and a recording hold: both parties' ingress forked to the
    // tee, and what the taken party hears recorded (the bot) through the heard sink.
    // `offerer` says which party the bot took: the answerer swaps the fork, the playout and the
    // heard sink onto the other direction.
    for (name, takeover, held, offerer) in [
        ("transcode", false, false, true),
        ("takeover", true, false, true),
        ("takeover_held", true, true, true),
        ("takeover_answerer", true, false, false),
        ("takeover_answerer_held", true, true, false),
    ] {
        let mut call = ulaw_call();
        let mut writer = None;
        if held {
            call.add_fork(true, Box::new(CountingTap(0, "tee")));
            call.add_fork(false, Box::new(CountingTap(0, "tee")));
        }
        if takeover {
            let (sink, _uplink, _reader) =
                hosted_uplink(8_000, 16_000, 20, "takeover").expect("uplink");
            call.add_fork(offerer, Box::new(SharedUplink(Arc::new(Mutex::new(sink)))));
            let (queue_writer, reader) = playout_mono(8_000, 12);
            let mut attach = SplitAttach::takeover(offerer, reader, 8_000, Default::default());
            if held {
                attach = attach.with_heard(vec![(
                    "tee".to_string(),
                    Box::new(CountingTap(0, "tee")) as Box<dyn MediaSink>,
                )]);
            }
            call.attach_split(attach);
            writer = Some(queue_writer);
        }
        let frame: Vec<i16> = (0..160)
            .map(|index| ((index * 31) % 4000) as i16 - 2000)
            .collect();
        let (mut out, mut events) = (Vec::new(), Vec::new());
        let mut index = 0usize;
        group.bench_function(name, |bencher| {
            bencher.iter(|| {
                let (a, b) = &packets[index % packets.len()];
                index += 1;
                out.clear();
                events.clear();
                if let Some(writer) = writer.as_mut() {
                    writer.push_pcm(&frame);
                }
                call.process(a, &mut out, &mut events);
                call.process(b, &mut out, &mut events);
                call.tick(&mut out, &mut events);
                black_box(out.len())
            });
        });
    }
    group.finish();
}

criterion_group!(benches, ws_takeover_dispatch, ws_takeover_actor_tick);
criterion_main!(benches);
