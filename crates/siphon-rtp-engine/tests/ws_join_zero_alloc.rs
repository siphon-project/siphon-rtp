//! A joined bot's steady-state cost in the media actor allocates nothing of its own.
//!
//! One loop drives both directions of a two-party call with a bot joined to both: the bot's 16 kHz
//! frame is resampled once per hearer into the playout queues, the actor's tick refills each bed, and
//! each party's frame is mixed with the bot before it is encoded. A counting global allocator proves
//! the only heap use left is the datagram each sent packet carries (`Bytes::copy_from_slice`, exactly
//! what the plain transcode path pays): allocations never exceed packets sent. Run once with both
//! parties talking (the bot rides their frames) and once with both silent (the bot's own frames).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use siphon_rtp_codec::g711::G711;
use siphon_rtp_codec::Encoder;
use siphon_rtp_datapath::{EndpointId, RxPacket, SourceFilter};
use siphon_rtp_engine::media_pipeline::{DirectionConfig, JoinAttach, MediaCall};
use siphon_rtp_media::bridge::join::{JoinBed, JoinPlayoutWriter};
use siphon_rtp_media::rtp::{write_packet, RtpHeader};

struct CountingAllocator;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static MEASURING: std::sync::Mutex<()> = std::sync::Mutex::new(());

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

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("addr")
}

const A_ADDR: &str = "127.0.0.2:5000";
const B_ADDR: &str = "127.0.0.3:6000";

fn ulaw_call() -> MediaCall {
    let make = |ingress: u64, source: &str, egress: u64, dst: &str, ssrc: u32| DirectionConfig {
        ingress_endpoint: EndpointId(ingress),
        accepted_source: SourceFilter::Exact(addr(source).ip()),
        egress_endpoint: EndpointId(egress),
        egress_dst: addr(dst),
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
        "join-alloc",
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

/// A sink that counts what it is written: the plaintext fork and the heard egress tap of one label.
struct CountingSink(&'static str, Arc<AtomicUsize>);

impl siphon_rtp_media::fanout::MediaSink for CountingSink {
    fn write_pcm(&mut self, pcm: &[i16]) {
        self.1.fetch_add(pcm.len(), Ordering::Relaxed);
    }
    fn tag(&self) -> Option<&str> {
        Some(self.0)
    }
}

fn joined_ticks(parties_talk: bool) -> (usize, usize, u64) {
    joined_ticks_with(parties_talk, None).0
}

/// [`joined_ticks`], with a heard sink on the direction toward A: a tee's callee fork muted by its
/// label and an egress tap of the same label standing in for it. Returns what each was written.
fn joined_ticks_with(
    parties_talk: bool,
    heard: Option<(Arc<AtomicUsize>, Arc<AtomicUsize>)>,
) -> ((usize, usize, u64), ()) {
    let _turn = MEASURING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut call = ulaw_call();
    let (mut writer, reader_a, reader_b) =
        JoinPlayoutWriter::new(16_000, 8_000, Some(8_000)).expect("rates");
    call.attach_join(JoinAttach {
        toward_a: Some(JoinBed::new(8_000, reader_a)),
        toward_b: reader_b.map(|reader| JoinBed::new(8_000, reader)),
        epoch: Arc::default(),
        issued: 0,
        rejected: Arc::default(),
    });
    if let Some((fork_written, tap_written)) = heard {
        call.add_fork(false, Box::new(CountingSink("tee", fork_written)));
        assert!(call.add_heard(
            0,
            true,
            vec![(
                "tee".to_string(),
                Box::new(CountingSink("tee", tap_written))
            )],
        ));
    }
    // The bot's audio: 20 ms of 16 kHz mono.
    let bot_frame: Vec<i16> = (0..320)
        .map(|index: i32| ((index * 31) % 4000 - 2000) as i16)
        .collect();
    let packets: Vec<(RxPacket, RxPacket)> = (0..600u16)
        .map(|sequence| {
            (
                packet(1, A_ADDR, sequence, 0xA111_0001),
                packet(2, B_ADDR, sequence, 0xB222_0001),
            )
        })
        .collect();
    let (mut out, mut events) = (Vec::new(), Vec::new());
    let mut step = |call: &mut MediaCall, a: &RxPacket, b: &RxPacket| -> usize {
        out.clear();
        events.clear();
        writer.push_frame(&bot_frame);
        if parties_talk {
            call.process(a, &mut out, &mut events);
            call.process(b, &mut out, &mut events);
        }
        call.tick(&mut out, &mut events);
        std::hint::black_box(&out);
        out.len()
    };
    for (a, b) in packets.iter().take(200) {
        step(&mut call, a, b);
    }
    ARMED.with(|armed| armed.set(true));
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    let dropped_before = call.joined_dropped_samples();
    let mut sent = 0usize;
    for (a, b) in packets.iter().skip(200) {
        sent += step(&mut call, a, b);
    }
    let allocated = ALLOCATIONS.load(Ordering::Relaxed) - before;
    ARMED.with(|armed| armed.set(false));
    let dropped = call.joined_dropped_samples() - dropped_before;
    ((allocated, sent, dropped), ())
}

#[test]
fn a_joined_tick_with_both_parties_talking_allocates_only_the_datagrams_it_sends() {
    let (allocated, sent, _) = joined_ticks(true);
    assert!(
        sent >= 790,
        "both parties are sent a frame per packet: {sent}"
    );
    assert_eq!(
        allocated, sent,
        "{allocated} allocations for {sent} packets: one is the datagram each carries, anything more is the join's"
    );
}

#[test]
fn a_joined_tick_with_both_parties_silent_allocates_only_the_datagrams_it_sends() {
    let (allocated, sent, dropped) = joined_ticks(false);
    assert!(
        (700..=810).contains(&sent),
        "the bot alone is sent to both parties once per ptime, and no more: {sent}"
    );
    assert_eq!(
        dropped, 0,
        "the bot kept pace with the call in steady state"
    );
    assert_eq!(
        allocated, sent,
        "{allocated} allocations for {sent} packets: one is the datagram each carries, anything more is the join's"
    );
}

/// A direction that carries a heard sink (a tee or a recording of a joined call) pays nothing more
/// per frame: the muted fork is skipped by label and the egress tap is written the mixed frame.
#[test]
fn a_joined_tick_with_a_heard_sink_allocates_only_the_datagrams_it_sends() {
    for parties_talk in [true, false] {
        let fork = Arc::new(AtomicUsize::new(0));
        let tap = Arc::new(AtomicUsize::new(0));
        let ((allocated, sent, _), ()) =
            joined_ticks_with(parties_talk, Some((fork.clone(), tap.clone())));
        assert_eq!(
            allocated, sent,
            "talking {parties_talk}: {allocated} allocations for {sent} packets"
        );
        assert_eq!(
            fork.load(Ordering::Relaxed),
            0,
            "the plaintext fork of the label is muted while the egress tap stands in for it"
        );
        assert!(
            tap.load(Ordering::Relaxed) >= 160 * 100,
            "the egress tap is written what the hearer hears: {}",
            tap.load(Ordering::Relaxed)
        );
    }
}
