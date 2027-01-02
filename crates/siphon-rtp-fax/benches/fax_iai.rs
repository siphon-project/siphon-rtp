//! Deterministic instruction-count gate (valgrind/callgrind) for the T.38 per-datagram hot path.
//!
//! The wall-clock numbers live in `udptl_codec.rs`; this counts instructions (stable on CI) to fail on
//! a `>10%` regression. Measured is what the fax terminal does per UDPTL datagram: on receive, the
//! UDPTL decode, in-order delivery and IFP decode with a walk of its fields; on send, the IFP encode
//! and the UDPTL encode with redundancy. The datagram is an ECM page frame (a 256-octet HDLC frame)
//! with two secondaries. After receive, the T.30 step: HDLC reassembly of the page frame's fields and
//! the FCD frame parse; the receiver taking one packet of non-ECM page data; and the receiver storing
//! one ECM frame. Last, the receiving terminal taking one such datagram end to end (UDPTL, IFP,
//! HDLC, the ECM block store). On the sending side, the transmitter cutting one full ECM block into
//! its 256 FCD frames and handing them out, and the sending terminal putting one datagram of a
//! partial page on the wire (an FCD frame's `hdlc-data` part with two secondaries). For the page
//! data, an A4 fine page (the first fixture page, 2200 lines) decoded from MMR in ECM-frame pieces,
//! and the same page's rows coded MR. For TIFF Class F, that page of the source file prepared for
//! sending as MR (decoded from the file's MMR, coded again), and the page received MR without ECM
//! collected and written into a file. Building the input runs in the `setup` fn and is not counted.
//! See the CI `perf-gate` job.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

use iai_callgrind::{
    library_benchmark, library_benchmark_group, main, Callgrind, EventKind, LibraryBenchmarkConfig,
};
use std::hint::black_box;

#[path = "../tests/common/tiff.rs"]
mod tiff;

use siphon_rtp_fax::t30::{
    Coding, FcdFrame, Fcf, Frame, ImageData, Negotiated, Receiver, ReceiverConfig, SignallingRate,
    Transmitter, TransmitterConfig, TransmitterOutput,
};
use siphon_rtp_fax::t4::{EncoderConfig, PageDecoder, PageEncoder};
use siphon_rtp_fax::terminal::{
    LinkConfig, ReceivingConfig, ReceivingTerminal, SendingConfig, SendingEvent, SendingTerminal,
    T38Link,
};
use siphon_rtp_fax::tiff::{Document, PageCollector, PagePreparer, TiffWriter};
use siphon_rtp_fax::{
    DataField, DataRate, FieldType, HdlcAssembler, HdlcEvent, IfpPacket, Indicator, MessageType,
    Syntax, UdptlPacket, UdptlReceiver, UdptlSender,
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

/// The far end's datagram for one IFP packet: 2002 syntax, redundancy 2.
fn peer_datagram(
    peer: &mut UdptlSender,
    message: MessageType,
    fields: &[DataField<'_>],
) -> Vec<u8> {
    let mut ifp = Vec::new();
    IfpPacket::encode(message, fields, Syntax::Syntax2002, &mut ifp).expect("encodes");
    let mut datagram = Vec::new();
    peer.encode(&ifp, &mut datagram).expect("fits");
    datagram
}

/// A whole HDLC frame and its FCS-OK in one datagram, the way a gateway packs an ECM frame.
fn frame_datagram(peer: &mut UdptlSender, rate: DataRate, frame: &Frame<'_>) -> Vec<u8> {
    let mut octets = Vec::new();
    frame.encode(&mut octets);
    peer_datagram(
        peer,
        MessageType::Data(rate),
        &[
            DataField {
                field_type: FieldType::HdlcData,
                data: Some(&octets),
            },
            DataField {
                field_type: FieldType::HdlcFcsOk,
                data: None,
            },
        ],
    )
}

fn fcd_frame(fif: &[u8]) -> Frame<'_> {
    Frame {
        final_frame: false,
        fcf: Fcf::Fcd,
        x: false,
        fif,
    }
}

/// A receiving terminal that took the v2-ecm fixture's DCS (ECM, 256-octet frames), its training
/// and frame 0 of the first block, all as datagrams; and the far end that sent them.
fn ecm_terminal() -> (ReceivingTerminal, UdptlSender) {
    let mut terminal = ReceivingTerminal::new(ReceivingConfig {
        link: LinkConfig {
            version: 2,
            redundancy: 2,
            max_datagram: 1_400,
        },
        receiver: ReceiverConfig {
            send_ced: false,
            ..ReceiverConfig::default()
        },
    })
    .expect("valid config");
    let mut peer = UdptlSender::new(2, 1_400);
    let zeros = [0u8; 270];
    let mut datagrams = vec![
        peer_datagram(
            &mut peer,
            MessageType::Indicator(Indicator::V21Preamble),
            &[],
        ),
        frame_datagram(
            &mut peer,
            DataRate::V21,
            &Frame {
                final_frame: true,
                fcf: Fcf::Dcs,
                x: true,
                fif: &[0x00, 0x46, 0x1F, 0x22],
            },
        ),
        peer_datagram(
            &mut peer,
            MessageType::Indicator(Indicator::V17LongTraining14400),
            &[],
        ),
    ];
    for _ in 0..10 {
        datagrams.push(peer_datagram(
            &mut peer,
            MessageType::Data(DataRate::V17At14400),
            &[DataField {
                field_type: FieldType::T4NonEcmData,
                data: Some(&zeros),
            }],
        ));
    }
    datagrams.push(peer_datagram(
        &mut peer,
        MessageType::Data(DataRate::V17At14400),
        &[DataField {
            field_type: FieldType::T4NonEcmSignalEnd,
            data: None,
        }],
    ));
    let mut fif = [0x5au8; 257];
    fif[0] = 0;
    datagrams.push(frame_datagram(
        &mut peer,
        DataRate::V17At14400,
        &fcd_frame(&fif),
    ));
    terminal.start(0);
    for (index, datagram) in (1u64..).zip(&datagrams) {
        terminal
            .receive(datagram, index * 20, |_| {})
            .expect("udptl");
    }
    while terminal.poll_event().is_some() {}
    let mut out = Vec::new();
    while terminal.poll_transmit(1_000, &mut out).expect("fits") {
        out.clear();
    }
    (terminal, peer)
}

/// The ECM terminal and the datagram carrying frame 1 of the block.
fn terminal_setup() -> (ReceivingTerminal, Vec<u8>) {
    let (terminal, mut peer) = ecm_terminal();
    let mut fif = [0x5au8; 257];
    fif[0] = 1u8.reverse_bits();
    let datagram = frame_datagram(&mut peer, DataRate::V17At14400, &fcd_frame(&fif));
    (terminal, datagram)
}

#[library_benchmark]
#[bench::fcd_datagram(setup = terminal_setup)]
fn terminal_receive(input: (ReceivingTerminal, Vec<u8>)) -> ReceivingTerminal {
    let (mut terminal, datagram) = input;
    terminal
        .receive(black_box(&datagram), 2_000, |data| {
            black_box(data);
        })
        .expect("udptl");
    // Returned, so its drop runs outside the measurement.
    terminal
}

/// A transmitter that negotiated ECM with the v2-ecm fixture receiver's DIS and was asked for its
/// first block, and a page longer than a block.
fn transmitter_setup() -> (Transmitter, Vec<u8>) {
    let response = |fcf, fif| Frame {
        final_frame: true,
        fcf,
        x: false,
        fif,
    };
    let mut transmitter = Transmitter::new(TransmitterConfig::default()).expect("valid config");
    transmitter.start(0);
    transmitter.frame(
        response(
            Fcf::Dis,
            &[0x20, 0x77, 0x1F, 0x23, 0x01, 0x89, 0x01, 0x01, 0x01, 0x18],
        ),
        100,
    );
    transmitter.frame(response(Fcf::Cfr, &[]), 4_000);
    let mut asked = false;
    while let Some(output) = transmitter.poll() {
        asked |= matches!(output, TransmitterOutput::LoadBlock { .. });
    }
    assert!(asked, "a block asked for");
    (transmitter, vec![0x5a; 256 * 256 + 1])
}

#[library_benchmark]
#[bench::full_block(setup = transmitter_setup)]
fn t30_transmitter_ecm_block(input: (Transmitter, Vec<u8>)) -> (Transmitter, Vec<u8>) {
    let (mut transmitter, page) = input;
    black_box(transmitter.load_block(black_box(&page), 5_000));
    black_box(transmitter.block_frames().map(<[u8]>::len).sum::<usize>());
    // Returned, so their drop runs outside the measurement.
    (transmitter, page)
}

/// A sending terminal that negotiated ECM with the v2-ecm fixture receiver, trained, and has the
/// first partial page of a page longer than a block queued; and the time on its clock.
fn sending_terminal() -> (SendingTerminal, u64) {
    let link = LinkConfig {
        version: 2,
        redundancy: 2,
        max_datagram: 400,
    };
    let mut terminal = SendingTerminal::new(SendingConfig {
        link,
        transmitter: TransmitterConfig::default(),
    })
    .expect("valid config");
    let mut peer = T38Link::new(link);
    let mut now = 0;
    let mut out = Vec::new();
    terminal.start(now);
    for (fcf, fif) in [
        (
            Fcf::Dis,
            &[0x20, 0x77, 0x1F, 0x23, 0x01, 0x89, 0x01, 0x01, 0x01, 0x18][..],
        ),
        (Fcf::Cfr, &[][..]),
    ] {
        let mut frame = Vec::new();
        Frame {
            final_frame: true,
            fcf,
            x: false,
            fif,
        }
        .encode(&mut frame);
        peer.send_frames(&[frame], now);
        while let Some(at) = peer.next_deadline() {
            now = now.max(at);
            out.clear();
            peer.poll_transmit(now, &mut out).expect("peer datagram");
            terminal.receive(&out, now).expect("udptl");
        }
        // Our answer goes out: TSI, DCS and the training check after the DIS.
        while let Some(at) = terminal.next_deadline().filter(|&at| at <= now + 2_000) {
            now = now.max(at);
            terminal.tick(now);
            out.clear();
            terminal.poll_transmit(now, &mut out).expect("datagram");
        }
    }
    while let Some(event) = terminal.poll_event() {
        if event == SendingEvent::PageWanted(1) {
            assert!(terminal.supply_page(1, &vec![0x5a; 256 * 256 + 1], now));
            return (terminal, now);
        }
    }
    panic!("no page asked for");
}

/// A sending terminal one datagram into its first partial page: the next one due is an FCD frame's
/// `hdlc-data` packet with two secondaries; and the time it is due.
fn sending_setup() -> (SendingTerminal, u64) {
    let (mut terminal, mut now) = sending_terminal();
    let mut out = Vec::new();
    // The training indicator and its copies, then the first part of frame 0.
    for _ in 0..4 {
        now = now.max(terminal.next_deadline().expect("due"));
        terminal.tick(now);
        out.clear();
        assert!(terminal.poll_transmit(now, &mut out).expect("datagram"));
    }
    let due = now.max(terminal.next_deadline().expect("due"));
    (terminal, due)
}

#[library_benchmark]
#[bench::hdlc_datagram(setup = sending_setup)]
fn terminal_send(input: (SendingTerminal, u64)) -> SendingTerminal {
    let (mut terminal, now) = input;
    let mut out = Vec::with_capacity(512);
    terminal.tick(now);
    assert!(terminal
        .poll_transmit(black_box(now), &mut out)
        .expect("datagram"));
    black_box(&out);
    // Returned, so its drop runs outside the measurement.
    terminal
}

fn fixture_page() -> Vec<u8> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t38/source.tif");
    tiff::strips(&std::fs::read(path).unwrap()).swap_remove(0)
}

fn page_decode_setup() -> (PageDecoder, Vec<u8>) {
    let data = fixture_page();
    let mut decoder = PageDecoder::new(Coding::Mmr, 1728).unwrap();
    // Warm up: the decoder's buffers grow to the page's needs once.
    decoder.push(&data, &mut |_| {}).unwrap();
    decoder.finish(&mut |_| {}).unwrap();
    decoder.reset();
    (decoder, data)
}

/// The rows a page decode hands out, ignored. A named `fn`, not a closure in the benchmark: the
/// decoder is generic over the row sink, and an instance specialised on a closure of the measured
/// function carries that function's name, which callgrind's collection toggle then matches too and
/// stops collecting in (the whole page measured 6456 instructions that way).
fn ignore_row(_row: &[u8]) {}

#[library_benchmark]
#[bench::mmr_a4_fine(setup = page_decode_setup)]
fn t4_decode_page(input: (PageDecoder, Vec<u8>)) -> (PageDecoder, Vec<u8>) {
    let (mut decoder, data) = input;
    for piece in black_box(&data).chunks(256) {
        decoder.push(piece, &mut ignore_row).unwrap();
    }
    let stats = decoder.finish(&mut ignore_row).unwrap();
    assert_eq!(stats.lines, 2200, "the whole page decoded");
    (decoder, data)
}

fn page_encode_setup() -> (PageEncoder, Vec<Vec<u8>>, Vec<u8>) {
    let (mut decoder, data) = page_decode_setup();
    let mut rows = Vec::new();
    decoder
        .push(&data, &mut |row| rows.push(row.to_vec()))
        .unwrap();
    decoder.finish(&mut |row| rows.push(row.to_vec())).unwrap();
    let encoder = PageEncoder::new(EncoderConfig {
        coding: Coding::Mr,
        width: 1728,
        one_dimensional_interval: 4,
        minimum_line_bits: 0,
    })
    .unwrap();
    (encoder, rows, Vec::with_capacity(256 * 1024))
}

#[library_benchmark]
#[bench::mr_a4_fine(setup = page_encode_setup)]
fn t4_encode_page(
    input: (PageEncoder, Vec<Vec<u8>>, Vec<u8>),
) -> (PageEncoder, Vec<Vec<u8>>, Vec<u8>) {
    let (mut encoder, rows, mut out) = input;
    for row in black_box(&rows) {
        encoder.encode_row(row, &mut out).unwrap();
    }
    encoder.finish_page(&mut out);
    black_box(&out);
    (encoder, rows, out)
}

fn source_file() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/t38/source.tif"
    ))
    .unwrap()
}

fn mr_fine() -> Negotiated {
    Negotiated {
        rate: SignallingRate::V17At14400,
        fine: true,
        coding: Coding::Mr,
        ecm_frame_size: None,
        recording_length: 0,
        minimum_scan_line_ms: 0,
        remote_ident: None,
    }
}

fn prepare_setup() -> (Vec<u8>, PagePreparer, Vec<u8>) {
    let file = source_file();
    let mut preparer = PagePreparer::new().unwrap();
    let mut out = Vec::new();
    // Warm up: the buffers grow to the page's needs and the encoder is kept.
    let document = Document::parse(&file).unwrap();
    preparer
        .prepare(&document, &document.pages()[0], &mr_fine(), &mut out)
        .unwrap();
    (file, preparer, out)
}

#[library_benchmark]
#[bench::mmr_to_mr_a4_fine(setup = prepare_setup)]
fn tiff_prepare_page(input: (Vec<u8>, PagePreparer, Vec<u8>)) -> (Vec<u8>, PagePreparer, Vec<u8>) {
    let (file, mut preparer, mut out) = input;
    {
        let document = Document::parse(&file).unwrap();
        let prepared = preparer
            .prepare(
                &document,
                &document.pages()[0],
                black_box(&mr_fine()),
                &mut out,
            )
            .unwrap();
        assert_eq!(prepared.lines, 2200, "the whole page prepared");
    }
    (file, preparer, out)
}

fn collect_setup() -> (PageCollector, Vec<u8>, Vec<u8>) {
    // The page as a non-ECM receiver gets it: MR at fine, no fill.
    let (_, _, data) = prepare_setup();
    let mut collector = PageCollector::new(1728).unwrap();
    let mut written = Vec::with_capacity(512 * 1024);
    // Warm up, as for the decoder.
    collector.start(Coding::Mr, true);
    collector.push(&data).unwrap();
    let collected = collector.finish().unwrap();
    TiffWriter::new(&mut written)
        .add_page(&mut written, &collected.page)
        .unwrap();
    (collector, data, written)
}

#[library_benchmark]
#[bench::mr_received_a4_fine(setup = collect_setup)]
fn tiff_collect_page(
    input: (PageCollector, Vec<u8>, Vec<u8>),
) -> (PageCollector, Vec<u8>, Vec<u8>) {
    let (mut collector, data, mut written) = input;
    let mut writer = TiffWriter::new(&mut written);
    collector.start(Coding::Mr, true);
    for piece in black_box(&data).chunks(300) {
        collector.push(piece).unwrap();
    }
    let collected = collector.finish().unwrap();
    assert_eq!(collected.page.lines, 2200, "the whole page collected");
    writer.add_page(&mut written, &collected.page).unwrap();
    black_box(&written);
    (collector, data, written)
}

library_benchmark_group!(
    name = fax;
    benchmarks = udptl_receive,
        udptl_send,
        t30_receive,
        t30_receiver_page_data,
        t30_receiver_ecm_frame,
        t30_transmitter_ecm_block,
        terminal_receive,
        terminal_send,
        t4_decode_page,
        t4_encode_page,
        tiff_prepare_page,
        tiff_collect_page
);

main!(
    config = LibraryBenchmarkConfig::default()
        .tool(Callgrind::default().soft_limits([(EventKind::Ir, 10.0)]));
    library_benchmark_groups = fax
);
