//! A takeover's steady-state tick in the media actor allocates nothing of its own.
//!
//! One loop drives both directions of a two-party call through everything a takeover does per 20 ms:
//! the taken party's packet is decoded and goes to the hosted uplink sink (converted to the bot's
//! rate), the other party's packet is decoded and goes nowhere, the bot's mono frame is pushed into
//! the party-rate playout queue, and the actor's tick plays the taken party a chunk and the parked
//! party digital silence. A counting global allocator proves the only heap use left is the datagram
//! each sent packet carries (`Bytes::copy_from_slice`, exactly what the plain transcode path pays):
//! allocations never exceed packets sent. The shell is in the loop (the bot's frame in, the
//! uplink drained out each tick), so the uplink queue never overflows and the sink's frames are
//! asserted to have reached the shell, not been dropped oldest-first.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use siphon_rtp_codec::g711::G711;
use siphon_rtp_codec::Encoder;
use siphon_rtp_datapath::{EndpointId, RxPacket, SourceFilter};
use siphon_rtp_engine::media_pipeline::{DirectionConfig, MediaCall, SplitAttach};
use siphon_rtp_media::bridge::hosted::{hosted_uplink, HostedBridge};
use siphon_rtp_media::bridge::protocol::{Direction, Encoding, Endianness, MediaFormat};
use siphon_rtp_media::bridge::BridgeCore;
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
        "takeover-alloc",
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

/// The hosted uplink's sink behind the shared handle the engine's takeover uses.
struct Shared(Arc<Mutex<siphon_rtp_media::bridge::hosted::HostedUplinkSink>>);

impl siphon_rtp_media::fanout::MediaSink for Shared {
    fn write_pcm(&mut self, pcm: &[i16]) {
        if let Ok(mut sink) = self.0.lock() {
            sink.write_pcm(pcm);
        }
    }
    fn tag(&self) -> Option<&str> {
        Some("takeover")
    }
}

/// What a measured run saw: the allocations, the packets the call sent, the uplink bytes the shell
/// took off the sink and the frames the sink had to drop.
struct Measured {
    allocated: usize,
    sent: usize,
    uplink_bytes: usize,
    dropped_frames: u64,
}

/// A tee's or a recording's tap: takes each frame and keeps nothing.
struct Tap(usize, &'static str);

impl siphon_rtp_media::fanout::MediaSink for Tap {
    fn write_pcm(&mut self, pcm: &[i16]) {
        self.0 = self.0.wrapping_add(pcm.len());
    }
    fn tag(&self) -> Option<&str> {
        Some(self.1)
    }
}

/// `prompt`: an endless tone plays to the parked party all the while (an injection ticks ahead of
/// the isolation's silence, on the party's own stream).
///
/// `held`: the call also carries a tee (both parties' ingress forked, the parked party's fork muted) whose callee channel is the
/// bot (a heard sink on the playout tick).
fn takeover_ticks(held: bool, offerer: bool, prompt: bool) -> Measured {
    let _turn = MEASURING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut call = ulaw_call();
    // The taken party runs at 8 kHz; the bot at 16 kHz.
    let (sink, uplink, reader) = hosted_uplink(8_000, 16_000, 20, "takeover").expect("uplink");
    let stats = sink.stats().clone();
    call.add_fork(offerer, Box::new(Shared(Arc::new(Mutex::new(sink)))));
    let mut attach = SplitAttach::takeover(offerer, reader, 8_000, Default::default());
    if held {
        // The tee's callee fork is muted for the takeover, and its label carries the bot instead.
        call.add_fork(true, Box::new(Tap(0, "tee")));
        call.add_fork(false, Box::new(Tap(0, "tee")));
        attach = attach.with_heard(vec![(
            "tee".to_string(),
            Box::new(Tap(0, "tee")) as Box<dyn siphon_rtp_media::fanout::MediaSink>,
        )]);
    }
    call.attach_split(attach);
    if prompt {
        let mut started = Vec::new();
        // The parked party: B when the offerer is taken, A when the answerer is.
        call.start_play_audio(
            !offerer,
            siphon_rtp_engine::media_pipeline::PlayRequest::Tone(
                siphon_rtp_media::tone::ToneSpec::resolve("1700/1000*inf").expect("tone"),
            ),
            siphon_rtp_media::playback::Gain::from_decibels(0),
            None,
            1,
            &mut started,
        )
        .expect("the prompt starts toward the parked party");
    }
    let core = BridgeCore::new(
        MediaFormat {
            encoding: Encoding::L16,
            sample_rate: 16_000,
            channels: 1,
            bit_depth: 16,
            endianness: Endianness::Little,
            ptime: 20,
        },
        "takeover-alloc",
        "takeover-alloc",
        Direction::Duplex,
        8,
    );
    let mut shell = HostedBridge::new(core, uplink).expect("shell");

    // The bot's audio: 20 ms of 16 kHz mono L16.
    let bot_frame: Vec<u8> = (0..320)
        .flat_map(|index: i32| (((index * 31) % 4000 - 2000) as i16).to_le_bytes())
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
    let mut uplink_out = vec![0u8; 4096];
    let mut uplink_bytes = 0usize;
    let mut step = |call: &mut MediaCall, a: &RxPacket, b: &RxPacket| -> (usize, usize) {
        out.clear();
        events.clear();
        shell.on_ws_binary(&bot_frame);
        call.process(a, &mut out, &mut events);
        call.process(b, &mut out, &mut events);
        call.tick(&mut out, &mut events);
        // The shell: take what the actor queued, hand the bot's frame to the party's queue.
        let tick = shell.tick(&mut uplink_out);
        std::hint::black_box(&out);
        (out.len(), tick.uplink_bytes)
    };
    for (a, b) in packets.iter().take(200) {
        step(&mut call, a, b);
    }
    ARMED.with(|armed| armed.set(true));
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    let mut sent = 0usize;
    for (a, b) in packets.iter().skip(200) {
        let (packets_sent, bytes) = step(&mut call, a, b);
        sent += packets_sent;
        uplink_bytes += bytes;
    }
    let allocated = ALLOCATIONS.load(Ordering::Relaxed) - before;
    ARMED.with(|armed| armed.set(false));
    Measured {
        allocated,
        sent,
        uplink_bytes,
        dropped_frames: stats.dropped_frames(),
    }
}

#[test]
fn a_takeover_tick_allocates_only_the_datagrams_it_sends() {
    assert_tick_allocates_only_datagrams(false, true, false);
}

/// A prompt toward the parked party: the same bound, one datagram per packet sent and nothing else.
#[test]
fn a_takeover_tick_with_a_prompt_toward_the_parked_party_allocates_only_the_datagrams_it_sends() {
    assert_tick_allocates_only_datagrams(false, true, true);
}

#[test]
fn a_held_takeover_tick_with_a_prompt_toward_the_parked_party_allocates_only_the_datagrams_it_sends(
) {
    assert_tick_allocates_only_datagrams(true, true, true);
}

#[test]
fn a_held_takeover_tick_with_a_tee_allocates_only_the_datagrams_it_sends() {
    assert_tick_allocates_only_datagrams(true, true, false);
}

#[test]
fn an_answerer_takeover_tick_allocates_only_the_datagrams_it_sends() {
    assert_tick_allocates_only_datagrams(false, false, false);
}

#[test]
fn an_answerer_takeover_tick_with_a_prompt_toward_the_parked_offerer_allocates_only_the_datagrams_it_sends(
) {
    assert_tick_allocates_only_datagrams(false, false, true);
}

#[test]
fn a_held_answerer_takeover_tick_with_a_tee_allocates_only_the_datagrams_it_sends() {
    assert_tick_allocates_only_datagrams(true, false, false);
}

fn assert_tick_allocates_only_datagrams(held: bool, offerer: bool, prompt: bool) {
    let measured = takeover_ticks(held, offerer, prompt);
    assert!(
        measured.sent >= 700,
        "the tick sends to both parties: {}",
        measured.sent
    );
    // 400 measured ticks of 20 ms at 16 kHz mono L16: the sink fed the shell, which handed it on.
    assert!(
        measured.uplink_bytes >= 380 * 640,
        "the taken party's audio reached the shell: {} bytes",
        measured.uplink_bytes
    );
    assert_eq!(
        measured.dropped_frames, 0,
        "the drained path, not the overflow path"
    );
    assert_eq!(
        measured.allocated, measured.sent,
        "{} allocations for {} packets: one is the datagram each carries, anything more is the takeover's",
        measured.allocated, measured.sent
    );
}
