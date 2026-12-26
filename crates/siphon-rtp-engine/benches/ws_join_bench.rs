//! Criterion perf gate for a **joined bot**: what one 20 ms tick of a two-party call costs while a
//! bot is mixed into what both parties hear, against the same call transcoding plainly.
//!
//! One iteration is one ptime of the whole call: both parties' packets are decoded and re-encoded
//! toward each other, and then
//!
//! - `transcode` is the plain G.711 call (the baseline),
//! - `joined` adds the bot at the legs' own rate: its frame is queued for each hearer, the tick
//!   refills each party's bed, and each party's frame is mixed with the bot before it is encoded; this
//!   is the cost the media actor pays,
//! - `joined_resampled_bot` is `joined` with a 16 kHz bot, so the transport task's one resample per
//!   hearer is in the loop too (it runs off the actor, on the bot's own task),
//! - `joined_bot_only` is the same call with both parties silent, so the tick sends each party a
//!   bot-only frame (the bed refill, a silent frame, the mix and the encode) and nothing is decoded,
//! - `joined_amr_wb_speech_packet` and `joined_amr_wb_sid_dropped` (with the `amr` feature) are the
//!   per-packet cost a joined direction pays to tell a party in DTX from speech: an AMR-WB speech
//!   packet decoded through that check, and a SID packet dropped by it while the bot is sent alone,
//! - `silent_bot_only_baseline` is that silent tick on a call with no bot: the empty tick the
//!   bot-only frame is measured against.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

use std::net::SocketAddr;

use bytes::Bytes;
use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use siphon_rtp_codec::g711::G711;
use siphon_rtp_codec::{Decoder, Encoder};
use siphon_rtp_datapath::{EndpointId, RxPacket, SourceFilter};
use siphon_rtp_engine::media_pipeline::{DirectionConfig, JoinAttach, MediaCall};
use siphon_rtp_media::bridge::join::{JoinBed, JoinPlayoutWriter};
use siphon_rtp_media::rtp::{write_packet, RtpHeader};

const A_ADDR: &str = "127.0.0.2:5000";
const B_ADDR: &str = "127.0.0.3:6000";

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("addr")
}

fn ulaw_call() -> MediaCall {
    call_of(|| (Box::new(G711::ulaw()), Box::new(G711::ulaw())), 0)
}

/// A two-party call whose both directions run the codec `codec` builds, on `payload_type`.
fn call_of(
    codec: impl Fn() -> (Box<dyn Decoder>, Box<dyn Encoder>),
    payload_type: u8,
) -> MediaCall {
    let make = |ingress: u64, source: &str, egress: u64, dst: &str, ssrc: u32| {
        let (decoder, encoder) = codec();
        DirectionConfig {
            ingress_endpoint: EndpointId(ingress),
            accepted_source: SourceFilter::Exact(addr(source).ip()),
            egress_endpoint: EndpointId(egress),
            egress_dst: addr(dst),
            decoder,
            encoder,
            egress_ssrc: ssrc,
            egress_payload_type: payload_type,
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
        }
    };
    MediaCall::new(
        "join-bench",
        "tag-a",
        Some("tag-b".to_string()),
        make(1, A_ADDR, 2, B_ADDR, 0xB000_0001),
        make(2, B_ADDR, 1, A_ADDR, 0xA000_0001),
        true,
    )
}

fn packet(endpoint: u64, source: &str, sequence: u16, ssrc: u32) -> RxPacket {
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

fn joined_call(wire_rate_hz: u32) -> (MediaCall, JoinPlayoutWriter) {
    let mut call = ulaw_call();
    let (writer, reader_a, reader_b) =
        JoinPlayoutWriter::new(wire_rate_hz, 8_000, Some(8_000)).expect("rates");
    call.attach_join(JoinAttach {
        toward_a: Some(JoinBed::new(8_000, reader_a)),
        toward_b: reader_b.map(|reader| JoinBed::new(8_000, reader)),
        epoch: Default::default(),
        issued: 0,
        rejected: Default::default(),
    });
    (call, writer)
}

fn bench(criterion: &mut Criterion) {
    let packets: Vec<(RxPacket, RxPacket)> = (0..512u16)
        .map(|sequence| {
            (
                packet(1, A_ADDR, sequence, 0xA111_0001),
                packet(2, B_ADDR, sequence, 0xB222_0001),
            )
        })
        .collect();
    let bot: Vec<i16> = (0..160)
        .map(|index: i32| ((index * 31) % 4000 - 2000) as i16)
        .collect();
    let wide_bot: Vec<i16> = (0..320)
        .map(|index: i32| ((index * 31) % 4000 - 2000) as i16)
        .collect();

    let mut group = criterion.benchmark_group("ws_join_tick");
    group.throughput(Throughput::Elements(1));

    let mut plain = ulaw_call();
    let (mut out, mut events) = (Vec::new(), Vec::new());
    let mut cursor = 0usize;
    group.bench_function("transcode", |bencher| {
        bencher.iter(|| {
            let (a, b) = &packets[cursor % packets.len()];
            cursor += 1;
            out.clear();
            plain.process(a, &mut out, &mut events);
            plain.process(b, &mut out, &mut events);
            plain.tick(&mut out, &mut events);
            std::hint::black_box(&out);
        });
    });

    let (mut joined, mut writer) = joined_call(8_000);
    let mut cursor = 0usize;
    group.bench_function("joined", |bencher| {
        bencher.iter(|| {
            let (a, b) = &packets[cursor % packets.len()];
            cursor += 1;
            out.clear();
            writer.push_frame(&bot);
            joined.process(a, &mut out, &mut events);
            joined.process(b, &mut out, &mut events);
            joined.tick(&mut out, &mut events);
            std::hint::black_box(&out);
        });
    });

    let (mut wide, mut wide_writer) = joined_call(16_000);
    let mut cursor = 0usize;
    group.bench_function("joined_resampled_bot", |bencher| {
        bencher.iter(|| {
            let (a, b) = &packets[cursor % packets.len()];
            cursor += 1;
            out.clear();
            wide_writer.push_frame(&wide_bot);
            wide.process(a, &mut out, &mut events);
            wide.process(b, &mut out, &mut events);
            wide.tick(&mut out, &mut events);
            std::hint::black_box(&out);
        });
    });

    let (mut silent_joined, mut writer) = joined_call(8_000);
    group.bench_function("joined_bot_only", |bencher| {
        bencher.iter(|| {
            out.clear();
            writer.push_frame(&bot);
            silent_joined.tick(&mut out, &mut events);
            std::hint::black_box(&out);
        });
    });

    let mut silent = ulaw_call();
    group.bench_function("silent_bot_only_baseline", |bencher| {
        bencher.iter(|| {
            out.clear();
            silent.tick(&mut out, &mut events);
            std::hint::black_box(&out);
        });
    });
    #[cfg(feature = "amr")]
    amr_wb(&mut group);
    group.finish();
}

/// The per-packet cost of the DTX check on a joined AMR-WB direction.
#[cfg(feature = "amr")]
fn amr_wb(group: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>) {
    use siphon_rtp_codec::amr::AmrWb;
    let call = || call_of(|| (Box::new(AmrWb::new()), Box::new(AmrWb::new())), 96);
    let mut speech = vec![0u8; 128];
    let pcm: Vec<i16> = (0..320)
        .map(|index: i32| ((index * 97) % 6000 - 3000) as i16)
        .collect();
    let length = AmrWb::new().encode(&pcm, &mut speech).expect("encode");
    speech.truncate(length);
    let rtp = |sequence: u16, payload: &[u8]| {
        let header = RtpHeader {
            marker: false,
            payload_type: 96,
            sequence,
            timestamp: u32::from(sequence) * 320,
            ssrc: 0xA111_0001,
        };
        let mut buffer = vec![0u8; 12 + payload.len()];
        let len = write_packet(&header, payload, &mut buffer).expect("write");
        buffer.truncate(len);
        RxPacket {
            endpoint: EndpointId(1),
            source: addr(A_ADDR),
            arrival: u64::from(sequence) * 20_000,
            data: Bytes::from(buffer),
        }
    };
    let speech_packets: Vec<RxPacket> =
        (0..512u16).map(|sequence| rtp(sequence, &speech)).collect();
    let sid = [0xF0, 0x4C, 0, 0, 0, 0, 0];
    let (mut out, mut events) = (Vec::new(), Vec::new());

    let mut joined = call();
    let (writer, reader, _) = JoinPlayoutWriter::new(16_000, 16_000, None).expect("rates");
    joined.attach_join(JoinAttach {
        toward_a: None,
        toward_b: Some(JoinBed::new(16_000, reader)),
        epoch: Default::default(),
        issued: 0,
        rejected: Default::default(),
    });
    let mut cursor = 0usize;
    group.bench_function("joined_amr_wb_speech_packet", |bencher| {
        bencher.iter(|| {
            let packet = &speech_packets[cursor % speech_packets.len()];
            cursor += 1;
            out.clear();
            joined.process(packet, &mut out, &mut events);
            joined.tick(&mut out, &mut events);
            std::hint::black_box(&out);
        });
    });
    drop(writer);

    // The bot alone: the party is silent, the tick is sending bot-only frames, and a SID packet
    // reaches the direction and is dropped.
    let mut alone = call();
    let (mut writer, reader, _) = JoinPlayoutWriter::new(16_000, 16_000, None).expect("rates");
    alone.attach_join(JoinAttach {
        toward_a: None,
        toward_b: Some(JoinBed::new(16_000, reader)),
        epoch: Default::default(),
        issued: 0,
        rejected: Default::default(),
    });
    let bot: Vec<i16> = vec![1_500; 320];
    for _ in 0..16 {
        writer.push_frame(&bot);
        alone.tick(&mut out, &mut events);
    }
    let sid_packet = rtp(600, &sid);
    group.bench_function("joined_amr_wb_sid_dropped", |bencher| {
        bencher.iter(|| {
            out.clear();
            writer.push_frame(&bot);
            alone.process(&sid_packet, &mut out, &mut events);
            alone.tick(&mut out, &mut events);
            std::hint::black_box(&out);
        });
    });
}

criterion_group!(benches, bench);
criterion_main!(benches);
