//! Deterministic instruction-count gate (valgrind/callgrind) for the T.38 per-datagram hot path.
//!
//! The wall-clock numbers live in `udptl_codec.rs`; this counts instructions (stable on CI) to fail on
//! a `>10%` regression. Measured is what the fax terminal does per UDPTL datagram: on receive, the
//! UDPTL decode, in-order delivery and IFP decode with a walk of its fields; on send, the IFP encode
//! and the UDPTL encode with redundancy. The datagram is an ECM page frame (a 256-octet HDLC frame)
//! with two secondaries. After receive, the T.30 step: HDLC reassembly of the page frame's fields and
//! the FCD frame parse; the receiver taking one packet of non-ECM page data; and the receiver storing
//! one ECM frame. Building the input runs in the `setup` fn and is not counted. See the CI
//! `perf-gate` job.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

use iai_callgrind::{
    library_benchmark, library_benchmark_group, main, Callgrind, EventKind, LibraryBenchmarkConfig,
};
use std::hint::black_box;

use siphon_rtp_fax::t30::{FcdFrame, Fcf, Frame, ImageData, Receiver, ReceiverConfig};
use siphon_rtp_fax::{
    DataField, DataRate, FieldType, HdlcAssembler, HdlcEvent, IfpPacket, MessageType, Syntax,
    UdptlPacket, UdptlReceiver, UdptlSender,
};

const FRAME: [u8; 256] = [0x5a; 256];

fn page_frame_fields() -> [DataField<'static>; 2] {
    [
        DataField {
            field_type: FieldType::HdlcData,
            data: Some(&FRAME),
        },
        DataField {
            field_type: FieldType::HdlcFcsOk,
            data: None,
        },
    ]
}

fn page_frame_ifp() -> Vec<u8> {
    let mut ifp = Vec::new();
    IfpPacket::encode(
        MessageType::Data(DataRate::V17At14400),
        &page_frame_fields(),
        Syntax::Syntax2002,
        &mut ifp,
    )
    .expect("encodes");
    ifp
}

/// A sender that has already sent two datagrams, so the measured one carries two secondaries, and
/// buffers sized so the measured encode does not allocate.
fn send_setup() -> (UdptlSender, Vec<u8>, Vec<u8>) {
    let ifp = page_frame_ifp();
    let mut sender = UdptlSender::new(2, 1400);
    let mut scratch = Vec::new();
    for _ in 0..2 {
        scratch.clear();
        sender.encode(&ifp, &mut scratch).expect("encodes");
    }
    (sender, Vec::with_capacity(512), Vec::with_capacity(1500))
}

/// The third datagram of a stream and a receiver that has delivered the first two.
fn receive_setup() -> (UdptlReceiver, Vec<u8>) {
    let ifp = page_frame_ifp();
    let mut sender = UdptlSender::new(2, 1400);
    let mut receiver = UdptlReceiver::new();
    let mut datagram = Vec::new();
    for _ in 0..2 {
        datagram.clear();
        sender.encode(&ifp, &mut datagram).expect("encodes");
        let packet = UdptlPacket::decode(&datagram).expect("decodes");
        receiver.receive(&packet, |_, _| {});
    }
    datagram.clear();
    sender.encode(&ifp, &mut datagram).expect("encodes");
    (receiver, datagram)
}

#[library_benchmark]
#[bench::page_frame(setup = receive_setup)]
fn udptl_receive(input: (UdptlReceiver, Vec<u8>)) {
    let (mut receiver, datagram) = input;
    let packet = UdptlPacket::decode(black_box(&datagram)).expect("decodes");
    // The delivered IFP is decoded after `receive` returns, not inside its callback: decoding in the
    // callback let the count depend on how the binary happened to be laid out (adding an unrelated
    // bench to this binary moved it from 636 to 1647 instructions with the same code), because the
    // callback's work could land outside the function callgrind collects in.
    let mut delivered: Option<&[u8]> = None;
    receiver.receive(&packet, |_, primary| delivered = Some(primary));
    let decoded = IfpPacket::decode(black_box(delivered.expect("delivered")), Syntax::Syntax2002)
        .expect("decodes");
    let mut octets = 0usize;
    for field in decoded.fields() {
        octets += field.data.map_or(0, <[u8]>::len);
    }
    black_box(octets);
}

#[library_benchmark]
#[bench::page_frame(setup = send_setup)]
fn udptl_send(input: (UdptlSender, Vec<u8>, Vec<u8>)) {
    let (mut sender, mut ifp, mut out) = input;
    IfpPacket::encode(
        MessageType::Data(DataRate::V17At14400),
        black_box(&page_frame_fields()),
        Syntax::Syntax2002,
        &mut ifp,
    )
    .expect("encodes");
    sender.encode(&ifp, &mut out).expect("encodes");
    black_box(out.len());
}

/// An ECM FCD frame: address, control, FCF, frame number 0, then 252 octets of T.4 data.
const FCD_FRAME: [u8; 256] = {
    let mut frame = [0x5a; 256];
    frame[0] = 0xFF;
    frame[1] = 0xC0;
    frame[2] = 0x60;
    frame[3] = 0x00;
    frame
};

fn t30_setup() -> HdlcAssembler {
    HdlcAssembler::new()
}

#[library_benchmark]
#[bench::fcd_frame(setup = t30_setup)]
fn t30_receive(mut assembler: HdlcAssembler) {
    let fields = [
        DataField {
            field_type: FieldType::HdlcData,
            data: Some(&FCD_FRAME),
        },
        DataField {
            field_type: FieldType::HdlcFcsOk,
            data: None,
        },
    ];
    let mut octets = 0usize;
    for field in black_box(fields) {
        if let Some(HdlcEvent::Frame { octets: frame, .. }) = assembler.push(field) {
            let frame = Frame::parse(frame).expect("parses");
            octets += FcdFrame::parse(frame.fif).expect("parses").data.len();
        }
    }
    black_box(octets);
}

/// A receiver in the middle of a page: DCS (V.17 14400) accepted, TCF passed, page data flowing.
fn receiver_setup() -> Receiver {
    let mut receiver = Receiver::new(ReceiverConfig {
        send_ced: false,
        ..ReceiverConfig::default()
    })
    .expect("valid config");
    receiver.start(0);
    receiver.frame(
        Frame {
            final_frame: true,
            fcf: Fcf::Dcs,
            x: true,
            fif: &[0x00, 0x47, 0x1E],
        },
        100,
    );
    receiver.image_data(&[0; 2700], 200);
    receiver.image_end(1_700);
    assert_eq!(receiver.image_data(&[0x5a; 53], 1_800), ImageData::Page);
    receiver
}

#[library_benchmark]
#[bench::page_data(setup = receiver_setup)]
fn t30_receiver_page_data(mut receiver: Receiver) -> Receiver {
    // One packet of page data as spandsp paces it at 14 400 bit/s: 53 octets.
    black_box(receiver.image_data(black_box(&[0x5a; 53]), 1_900));
    // Returned, so its drop (and the free of its ECM block store) runs outside the measurement.
    receiver
}

/// A receiver in an ECM block: the v2-ecm fixture's DCS (ECM, 256-octet frames) and training
/// accepted, frame 0 of the block held.
fn ecm_setup() -> (Receiver, [u8; 257]) {
    let mut receiver = Receiver::new(ReceiverConfig {
        send_ced: false,
        ..ReceiverConfig::default()
    })
    .expect("valid config");
    receiver.start(0);
    receiver.frame(
        Frame {
            final_frame: true,
            fcf: Fcf::Dcs,
            x: true,
            fif: &[0x00, 0x46, 0x1F, 0x22],
        },
        100,
    );
    receiver.image_data(&[0; 2700], 200);
    receiver.image_end(1_700);
    let mut fif = [0x5a; 257];
    fif[0] = 0;
    receiver.frame(
        Frame {
            final_frame: false,
            fcf: Fcf::Fcd,
            x: false,
            fif: &fif,
        },
        1_800,
    );
    while receiver.poll().is_some() {}
    // Frame 1, bit-reversed as T.38 carries it (T.4 A.3.6.1).
    fif[0] = 1u8.reverse_bits();
    (receiver, fif)
}

#[library_benchmark]
#[bench::fcd_frame(setup = ecm_setup)]
fn t30_receiver_ecm_frame(input: (Receiver, [u8; 257])) -> Receiver {
    let (mut receiver, fif) = input;
    receiver.frame(
        Frame {
            final_frame: false,
            fcf: Fcf::Fcd,
            x: false,
            fif: black_box(&fif),
        },
        1_900,
    );
    black_box(receiver.next_deadline());
    // Returned, so its drop runs outside the measurement.
    receiver
}

library_benchmark_group!(
    name = fax;
    benchmarks = udptl_receive,
        udptl_send,
        t30_receive,
        t30_receiver_page_data,
        t30_receiver_ecm_frame
);

main!(
    config = LibraryBenchmarkConfig::default()
        .tool(Callgrind::default().soft_limits([(EventKind::Ir, 10.0)]));
    library_benchmark_groups = fax
);
