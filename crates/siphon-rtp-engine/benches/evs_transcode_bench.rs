//! Criterion perf gate for **EVS transcoding** in the media pipeline: the per-packet cost of one
//! channel of a call between EVS and G.711 or AMR-WB.
//!
//! `MediaCall::process` is the whole per-packet transform (source gate, jitter buffer, decode,
//! resample, encode), so it is benched end to end, one 20 ms packet per iteration:
//!
//! - `g711_to_evs_13k2_wb` / `evs_13k2_wb_to_g711`: A-law to and from EVS at 13.2 kbit/s wideband.
//! - `amr_wb_to_evs_13k2_wb` / `evs_13k2_wb_to_amr_wb` (with the `amr` feature): the same against
//!   AMR-WB 12.65 kbit/s.
//!
//! The EVS side is the engine's own default for a VoLTE-like answer (`br=13.2;bw=wb`, DTX off so that
//! every packet does the full encode). EVS ingress is a ring of packets the encoder made from a
//! speech-band tone, replayed with fresh sequence numbers; the call is rebuilt when the ring wraps.
//!
//! `cargo bench -p siphon-rtp --features evs --bench evs_transcode_bench`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

#[cfg(feature = "evs")]
mod evs_bench {
    use std::net::SocketAddr;

    use criterion::{black_box, Criterion};
    use siphon_rtp_codec::factory::{decoder_for, encoder_for, CodecSpec, EvsParams};
    use siphon_rtp_datapath::{EndpointId, RxPacket, SourceFilter};
    use siphon_rtp_engine::media_pipeline::{DirectionConfig, MediaCall};

    const A_ADDR: &str = "127.0.0.2:5000";
    const B_ADDR: &str = "127.0.0.3:6000";
    const RING: usize = 256;
    const EVS_FMTP: &str = "br=13.2;bw=wb;dtx=0";

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("addr")
    }

    fn evs_spec() -> CodecSpec {
        CodecSpec::new(110, "EVS", 16_000, 1, 20)
            .with_evs_params(Some(EvsParams::parse(EVS_FMTP).expect("fmtp")))
    }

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
            decoder: decoder_for(ingress_codec).expect("decoder"),
            encoder: encoder_for(egress_codec).expect("encoder"),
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

    fn call(a_codec: &CodecSpec, b_codec: &CodecSpec) -> MediaCall {
        let a_to_b = direction(1, 2, B_ADDR, A_ADDR, a_codec, b_codec, 0xB000_0001);
        let b_to_a = direction(2, 1, A_ADDR, B_ADDR, b_codec, a_codec, 0xA000_0001);
        MediaCall::new("bench", "tag-a", Some("tag-b".into()), a_to_b, b_to_a, true)
    }

    /// `RING` RTP packets of `codec` carrying a tone, made by its own encoder.
    fn ring(codec: &CodecSpec, clock_step: u32) -> Vec<Vec<u8>> {
        let mut encoder = encoder_for(codec).expect("encoder");
        let params = encoder.params();
        let samples = params.frame_samples();
        let rate = f64::from(params.sample_rate_hz);
        (0..RING)
            .map(|index| {
                let pcm: Vec<i16> = (0..samples)
                    .map(|offset| {
                        let time = (index * samples + offset) as f64 / rate;
                        ((time * 1000.0 * std::f64::consts::TAU).sin() * 8000.0) as i16
                    })
                    .collect();
                let mut payload = vec![0u8; 400];
                let written = encoder.encode(&pcm, &mut payload).expect("encode");
                let mut packet = vec![0x80, codec.payload_type];
                packet.extend_from_slice(&(index as u16).to_be_bytes());
                packet.extend_from_slice(&(index as u32 * clock_step).to_be_bytes());
                packet.extend_from_slice(&0x0A0A_0A0Au32.to_be_bytes());
                packet.extend_from_slice(&payload[..written]);
                packet
            })
            .collect()
    }

    fn pair(
        criterion: &mut Criterion,
        label: &str,
        a_codec: &CodecSpec,
        b_codec: &CodecSpec,
        clock_step: u32,
    ) {
        let packets = ring(a_codec, clock_step);
        criterion.bench_function(&format!("evs_transcode_20ms/{label}"), |bencher| {
            let mut media_call = call(a_codec, b_codec);
            let mut index = 0usize;
            let mut out = Vec::with_capacity(4);
            let mut events = Vec::with_capacity(4);
            bencher.iter(|| {
                if index == 0 {
                    media_call = call(a_codec, b_codec);
                }
                out.clear();
                events.clear();
                let accepted = media_call.process(
                    &RxPacket {
                        endpoint: EndpointId(1),
                        source: addr(A_ADDR),
                        arrival: index as u64 * 20_000,
                        data: bytes::Bytes::copy_from_slice(&packets[index]),
                    },
                    &mut out,
                    &mut events,
                );
                index = if index + 1 == RING { 0 } else { index + 1 };
                black_box(accepted)
            });
        });
    }

    pub fn bench(criterion: &mut Criterion) {
        let alaw = CodecSpec::new(8, "PCMA", 8_000, 1, 20);
        pair(criterion, "g711_to_evs_13k2_wb", &alaw, &evs_spec(), 160);
        pair(criterion, "evs_13k2_wb_to_g711", &evs_spec(), &alaw, 320);
        #[cfg(feature = "amr")]
        {
            let amr_wb = CodecSpec::new(96, "AMR-WB", 16_000, 1, 20);
            pair(
                criterion,
                "amr_wb_to_evs_13k2_wb",
                &amr_wb,
                &evs_spec(),
                320,
            );
            pair(
                criterion,
                "evs_13k2_wb_to_amr_wb",
                &evs_spec(),
                &amr_wb,
                320,
            );
        }
    }
}

#[cfg(feature = "evs")]
criterion::criterion_group!(benches, evs_bench::bench);
#[cfg(feature = "evs")]
criterion::criterion_main!(benches);

/// Without the `evs` feature there is no EVS codec to bench.
#[cfg(not(feature = "evs"))]
fn main() {}
