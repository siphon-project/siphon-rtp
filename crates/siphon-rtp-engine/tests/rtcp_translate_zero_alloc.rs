//! Translating the RTCP a renumbering flow relays (RFC 3550 §7.1, `siphon_rtp_engine::egress_track`)
//! must allocate nothing in the steady state: the mapping is read from the flow's own record, the
//! compound is rewritten in place, and the copy a relay that does not own the datagram makes goes
//! into the buffer it keeps and reuses.
//!
//! A counting global allocator proves it over the loop the bridges run per RTCP datagram, on a flow
//! that renumbers by every mechanism: a hold continuation, a fresh SSRC and a guarded restart.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use siphon_rtp_engine::egress_track::{
    continue_stream, translate_report, translate_report_in_place, EgressTrack, StreamPosition,
};
use siphon_rtp_media::rtcp::{
    write_nack, write_receiver_report, write_sender_report, ReceptionReport,
};

/// A pass-through allocator that counts the allocations of each armed thread, on that thread: the
/// tests run side by side, and one of them allocates by design.
struct CountingAllocator;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

/// How many allocations this thread has made while armed.
fn allocations() -> usize {
    ALLOCATIONS.with(Cell::get)
}

// SAFETY: delegates straight to the system allocator; only bumps the thread's counter when armed.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ARMED.with(Cell::get) {
            ALLOCATIONS.with(|count| count.set(count.get() + 1));
        }
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

const SSRC: u32 = 0x0A0A_0A0A;
const CYCLES: usize = 5_000;

fn packet(sequence: u16) -> Vec<u8> {
    let mut packet = vec![0x80, 0x00];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&(u32::from(sequence) * 160).to_be_bytes());
    packet.extend_from_slice(&SSRC.to_be_bytes());
    packet.resize(172, 0xFF);
    packet
}

/// The RTCP a flow relays: a sender report with a report block, and the receiver report and NACK a
/// receiver sends back, as one compound.
fn compounds(relayed_ssrc: u32) -> (Vec<u8>, Vec<u8>) {
    let block = ReceptionReport {
        ssrc: relayed_ssrc,
        extended_highest_seq: 70_000,
        ..ReceptionReport::default()
    };
    let mut sender_report = [0u8; 64];
    let length = write_sender_report(
        SSRC,
        0xE000_0000_8000_0000,
        160_000,
        10,
        1_000,
        &[block],
        &mut sender_report,
    )
    .expect("fits");
    let mut feedback = vec![0u8; 0];
    let mut receiver_report = [0u8; 64];
    let length_rr =
        write_receiver_report(0x0B0B_0B0B, &[block], &mut receiver_report).expect("fits");
    feedback.extend_from_slice(&receiver_report[..length_rr]);
    let mut nack = [0u8; 16];
    let length_nack =
        write_nack(0x0B0B_0B0B, relayed_ssrc, 4_000, 0x0003, &mut nack).expect("fits");
    feedback.extend_from_slice(&nack[..length_nack]);
    (sender_report[..length].to_vec(), feedback)
}

/// A sender's clock runs on: each Sender Report is stamped later than the last (RFC 3550 §4), in place.
fn stamp(report: &mut [u8], clock: &mut u64) {
    *clock += 1 << 20;
    report[8..16].copy_from_slice(&clock.to_be_bytes());
}

fn allocations_over(forward: &EgressTrack, reverse: &EgressTrack, relayed_ssrc: u32) -> usize {
    let (mut sender_report, feedback) = compounds(relayed_ssrc);
    let mut clock = 1u64 << 40;
    let mut scratch = Vec::new();
    let mut in_place = sender_report.clone();
    // One warm-up of each shape sizes the scratch and takes the locks' first path.
    stamp(&mut sender_report, &mut clock);
    let (_, commit) = translate_report(Some(forward), Some(reverse), &sender_report, &mut scratch)
        .expect("translated");
    forward.commit_report(commit);
    in_place.clone_from(&sender_report);
    stamp(&mut in_place, &mut clock);
    let commit =
        translate_report_in_place(Some(forward), Some(reverse), &mut in_place).expect("translated");
    forward.commit_report(commit);
    let before = allocations();
    ARMED.with(|armed| armed.set(true));
    for _ in 0..CYCLES {
        stamp(&mut sender_report, &mut clock);
        let (relayed, commit) =
            translate_report(Some(forward), Some(reverse), &sender_report, &mut scratch)
                .expect("translated");
        std::hint::black_box(relayed);
        forward.commit_report(commit);
        let (relayed, commit) =
            translate_report(Some(reverse), Some(forward), &feedback, &mut scratch)
                .expect("translated");
        std::hint::black_box(relayed);
        reverse.commit_report(commit);
        in_place.clone_from(&sender_report);
        stamp(&mut in_place, &mut clock);
        let commit = translate_report_in_place(Some(forward), Some(reverse), &mut in_place)
            .expect("translated");
        forward.commit_report(commit);
    }
    ARMED.with(|armed| armed.set(false));
    allocations() - before
}

/// Send `frames` packets through `track` so it has the numbering it keeps for the rest of the call.
fn warm(track: &EgressTrack, frames: u16) {
    let mut scratch = Vec::new();
    for sequence in 0..frames {
        continue_stream(track, &packet(sequence), &mut scratch, |_| None).expect("forwarded");
        track.commit();
    }
}

#[test]
fn translating_after_a_hold_continuation_allocates_nothing() {
    let forward = EgressTrack::continuing(Some(StreamPosition {
        ssrc: SSRC,
        sequence: 5_000,
        timestamp: 800_000,
        cycles: 0,
    }));
    warm(&forward, 4);
    let reverse = EgressTrack::default();
    assert!(forward.renumbers());
    assert_eq!(allocations_over(&forward, &reverse, 0x0C0C_0C0C), 0);
}

#[test]
fn translating_a_fresh_ssrc_allocates_nothing() {
    let forward = EgressTrack::default();
    forward.resolve_lost();
    warm(&forward, 4);
    let reverse = EgressTrack::default();
    let relayed = forward.admit(&packet(5));
    let siphon_rtp_engine::egress_track::Admission::Rewrite { ssrc, .. } = relayed else {
        panic!("a fresh stream is rewritten");
    };
    forward.commit();
    assert_eq!(allocations_over(&forward, &reverse, ssrc), 0);
}

#[test]
fn translating_a_guarded_restart_allocates_nothing() {
    let forward = EgressTrack::guarded();
    warm(&forward, 1_000);
    // The peer restarts its numbering: the flow carries on from its own position.
    let mut scratch = Vec::new();
    for sequence in 0..4u16 {
        continue_stream(&forward, &packet(sequence), &mut scratch, |_| None).expect("forwarded");
        forward.commit();
    }
    let reverse = EgressTrack::default();
    assert!(forward.renumbers());
    assert_eq!(allocations_over(&forward, &reverse, SSRC), 0);
}

#[test]
fn recording_the_sender_counts_of_a_guarded_flow_that_renumbers_nothing_allocates_nothing() {
    let forward = EgressTrack::guarded();
    warm(&forward, 10);
    let reverse = EgressTrack::default();
    assert!(!forward.renumbers());
    assert_eq!(allocations_over(&forward, &reverse, SSRC), 0);
}

/// The actor that holds a call relays the reports of a party that keeps RTCP on a port of its own
/// through the party's track (RFC 5761 §5.1.1, RFC 3550 §6.4.1): the copy it renames and translates
/// goes into a buffer it keeps, so each compound costs the one allocation every datagram does, its
/// own bytes.
#[test]
fn relaying_a_held_partys_report_on_its_own_rtcp_port_allocates_only_the_datagram() {
    use siphon_rtp_datapath::{EndpointId, RxPacket, SourceFilter};
    use siphon_rtp_engine::media_pipeline::{
        DirectionConfig, EchoProfile, HeldEgress, HeldResume, HeldTaps, MediaCall, RtcpRelay,
    };
    let direction = |ingress: u64, egress: u64, source: &str, destination: &str| {
        let spec = siphon_rtp_codec::factory::CodecSpec::new(0, "PCMU", 8000, 1, 20);
        DirectionConfig {
            ingress_endpoint: EndpointId(ingress),
            accepted_source: SourceFilter::Exact(source.parse().unwrap()),
            egress_endpoint: EndpointId(egress),
            egress_dst: format!("{destination}:6000").parse().unwrap(),
            decoder: siphon_rtp_codec::factory::decoder_for(&spec).unwrap(),
            encoder: siphon_rtp_codec::factory::encoder_for(&spec).unwrap(),
            egress_ssrc: 0xE0E0_0001,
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
    };
    // The bridge flow the party's stream is taken over from, after a restart of its numbering.
    let bridge = EgressTrack::guarded();
    warm(&bridge, 1_000);
    let mut scratch = Vec::new();
    for sequence in 0..4u16 {
        continue_stream(&bridge, &packet(sequence), &mut scratch, |_| None).expect("forwarded");
        bridge.commit();
    }
    let relay = RtcpRelay::new(
        EndpointId(3),
        SourceFilter::Exact("192.0.2.1".parse().unwrap()),
        EndpointId(4),
        "192.0.2.2:6001".parse().unwrap(),
    )
    .from_party(true);
    let mut call = MediaCall::new(
        "held",
        "tag-a",
        None,
        direction(1, 2, "192.0.2.1", "192.0.2.2"),
        direction(2, 1, "192.0.2.2", "192.0.2.1"),
        false,
    )
    .with_rtcp_relays(vec![relay])
    .gated_for_hold();
    let sender_totals = bridge.sender_totals();
    call.resume_held(HeldResume {
        toward_a: HeldEgress::default(),
        toward_b: HeldEgress {
            last: bridge.seal(),
            ..HeldEgress::default()
        },
        taps_a: HeldTaps {
            sender_totals,
            ..HeldTaps::default()
        },
        taps_b: HeldTaps::default(),
        ungate: true,
    });
    let (mut sender_report, _) = compounds(SSRC);
    let mut clock = 1u64 << 40;
    // Built before arming: building a packet allocates, relaying one must not beyond its bytes.
    let packets: Vec<RxPacket> = (0..CYCLES + 8)
        .map(|_| {
            stamp(&mut sender_report, &mut clock);
            RxPacket {
                endpoint: EndpointId(3),
                source: "192.0.2.1:5001".parse().unwrap(),
                arrival: 0,
                data: bytes::Bytes::from(sender_report.clone()),
            }
        })
        .collect();
    let mut out = Vec::with_capacity(8);
    let mut events = Vec::with_capacity(8);
    let mut run = |range: std::ops::Range<usize>, call: &mut MediaCall| -> usize {
        let mut sent = 0;
        for packet in &packets[range] {
            out.clear();
            events.clear();
            call.process(packet, &mut out, &mut events);
            for index in 0..out.len() {
                call.datagram_outcome(index, true);
            }
            sent += out.len();
        }
        sent
    };
    assert_eq!(run(0..8, &mut call), 8, "warm-up");
    let before = allocations();
    ARMED.with(|armed| armed.set(true));
    let sent = run(8..CYCLES + 8, &mut call);
    ARMED.with(|armed| armed.set(false));
    assert_eq!(sent, CYCLES);
    assert_eq!(allocations() - before, CYCLES);
}
