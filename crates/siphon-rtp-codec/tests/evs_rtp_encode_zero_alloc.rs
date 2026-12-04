//! Zero-per-frame-allocation gate for the EVS send path: encode and packetize, through the
//! [`EvsRtpEncoder`], the [`Encoder`] the engine will run.
//!
//! `cargo test -p siphon-rtp-codec --features evs --test evs_rtp_encode_zero_alloc` (release is
//! faster).
//!
//! Each stream is built, which allocates its encoder state and nothing else is allowed to allocate
//! after that: a counting global allocator measures the allocator calls over every frame, with no
//! warm-up. The signal has speech, digital silence (DTX: SID and NO_DATA) and a tone, and the
//! streams between them run every EVS primary rate, the 5.9 kbit/s mode, the channel-aware mode,
//! the AMR-WB IO modes, both payload formats, several frames to a packet, and codec mode requests
//! that switch between them.
#![cfg(feature = "evs")]
#![allow(clippy::expect_used, reason = "test harness: a panic reports failure")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

use siphon_rtp_codec::evs::codec::EvsRtpEncoder;
use siphon_rtp_codec::evs::frame::{AmrWbIoMode, PrimaryRate};
use siphon_rtp_codec::evs::rtp::cmr::RequestedRate;
use siphon_rtp_codec::evs::rtp::Cmr;
use siphon_rtp_codec::evs_fmtp::EvsBandwidth;
use siphon_rtp_codec::factory::EvsParams;
use siphon_rtp_codec::Encoder;

struct CountingAllocator;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
}

// SAFETY: every call delegates straight to the system allocator; we only bump a relaxed counter, and
// only when the current thread has armed counting.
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

fn count_allocations(body: impl FnOnce()) -> usize {
    ARMED.with(|armed| armed.set(true));
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    body();
    let after = ALLOCATIONS.load(Ordering::Relaxed);
    ARMED.with(|armed| armed.set(false));
    after - before
}

/// 40 frames of speech, 60 of digital silence, 20 of speech and 10 of a tone, at `khz` kHz.
fn signal(khz: usize) -> Vec<i16> {
    let frame = khz * 20;
    let mut state = 12_345u32;
    let (mut first, mut second) = (0.0f64, 0.0f64);
    let mut pcm = Vec::new();
    for index in 0..40 * frame {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let noise = f64::from((state >> 16) & 0xFFFF) / 65_536.0 - 0.5;
        let pulse = if index % (100 * khz / 16) == 0 {
            6000.0
        } else {
            0.0
        };
        let value = pulse + noise * 600.0 + 1.6 * first - 0.8 * second;
        second = first;
        first = value;
        pcm.push((value * 0.5).clamp(-20_000.0, 20_000.0) as i16);
    }
    pcm.extend(std::iter::repeat_n(0i16, 60 * frame));
    for index in 0..20 * frame {
        pcm.push((((index * 37) % 4000) as i16) - 2000);
    }
    pcm.extend((0..10 * frame).map(|index| {
        (8000.0 * (2.0 * std::f64::consts::PI * 1000.0 * index as f64 / (khz * 1000) as f64).sin())
            as i16
    }));
    pcm
}

fn primary(bandwidth: EvsBandwidth, rate: PrimaryRate) -> u8 {
    Cmr::Primary {
        bandwidth,
        rate: RequestedRate::Fixed(rate),
    }
    .to_octet()
    .expect("octet")
}

#[test]
fn encoding_and_packetizing_evs_makes_no_heap_allocation() {
    let io = |mode: u8| {
        Cmr::AmrWbIo(AmrWbIoMode::from_index(mode).expect("mode"))
            .to_octet()
            .expect("octet")
    };
    let channel_aware = Cmr::ChannelAware {
        bandwidth: EvsBandwidth::SuperWideband,
        high_criticality: true,
        offset: 5,
    }
    .to_octet()
    .expect("octet");
    let super_wide = EvsBandwidth::SuperWideband;
    let full = EvsBandwidth::Fullband;
    // (a=fmtp, kHz, frames to a packet, requests: frame -> CMR octet)
    #[allow(clippy::type_complexity)]
    let streams: Vec<(&str, usize, usize, Vec<(usize, u8)>)> = vec![
        ("br=13.2;bw=nb-wb", 16, 1, vec![]),
        ("br=13.2;bw=nb-wb;hf-only=1", 16, 1, vec![]),
        ("br=7.2;bw=nb;dtx=0", 8, 1, vec![]),
        ("br=5.9;bw=nb-wb", 16, 1, vec![]),
        ("br=13.2;bw=nb-swb;ch-aw-recv=5", 32, 1, vec![]),
        ("br=13.2;bw=nb-wb", 16, 3, vec![]),
        (
            "br=5.9-128;bw=nb-fb;dtx=0",
            48,
            1,
            vec![
                (1, primary(super_wide, PrimaryRate::Rate9600)),
                (6, primary(super_wide, PrimaryRate::Rate16400)),
                (12, primary(super_wide, PrimaryRate::Rate24400)),
                (20, primary(full, PrimaryRate::Rate32000)),
                (28, primary(full, PrimaryRate::Rate48000)),
                (36, primary(full, PrimaryRate::Rate64000)),
                (44, primary(full, PrimaryRate::Rate96000)),
                (52, primary(full, PrimaryRate::Rate128000)),
                (60, channel_aware),
                (90, primary(super_wide, PrimaryRate::Rate13200)),
            ],
        ),
        (
            "br=5.9-128;bw=nb-fb",
            48,
            1,
            vec![
                (45, primary(EvsBandwidth::Wideband, PrimaryRate::Rate7200)),
                (70, primary(EvsBandwidth::Narrowband, PrimaryRate::Rate8000)),
            ],
        ),
        (
            "evs-mode-switch=1;bw=nb-wb;dtx=0",
            16,
            1,
            vec![
                (10, io(0)),
                (20, io(8)),
                (30, primary(EvsBandwidth::Wideband, PrimaryRate::Rate13200)),
                (50, io(4)),
                (80, primary(EvsBandwidth::Wideband, PrimaryRate::Rate24400)),
            ],
        ),
        ("evs-mode-switch=1;bw=nb-wb", 16, 1, vec![]),
    ];
    for (fmtp, khz, per_packet, requests) in streams {
        let pcm = signal(khz);
        let mut encoder = EvsRtpEncoder::negotiated(
            &EvsParams::parse(fmtp).expect("fmtp"),
            (20 * per_packet) as u8,
        )
        .expect("EVS encoder");
        let samples = encoder.frame_samples();
        assert_eq!(samples, khz * 20 * per_packet, "{fmtp}");
        let mut out = vec![0u8; 4096];
        let mut sent = 0usize;
        let mut silent = 0usize;
        let allocations = count_allocations(|| {
            for (index, chunk) in pcm.chunks_exact(samples).enumerate() {
                for (at, octet) in &requests {
                    if *at == index * per_packet {
                        encoder.request_mode(*octet);
                    }
                }
                match encoder.encode(chunk, &mut out) {
                    Ok(0) => silent += 1,
                    Ok(_) => sent += 1,
                    Err(error) => panic!("{fmtp}: {error}"),
                }
            }
        });
        assert_eq!(
            allocations, 0,
            "{fmtp}: allocator calls over {sent} payloads"
        );
        assert!(sent > 20, "{fmtp}: only {sent} payloads sent");
        if !fmtp.contains("dtx=0") {
            assert!(silent > 0, "{fmtp}: DTX never stayed silent");
        }
    }
}
