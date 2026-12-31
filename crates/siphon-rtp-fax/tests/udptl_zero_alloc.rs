//! The T.38 receive and send paths run once per UDPTL datagram of a fax call, so they must do **zero
//! per-datagram heap allocation** (a performance invariant): decoding borrows from the datagram, the
//! receiver delivers slices of it, the HDLC assembler fills the one buffer it allocated up front, the
//! T.30 parsers borrow from the frame, and the sender reuses its redundancy history buffers once they
//! have grown to the largest IFP packet sent, and the T.38 link reuses its schedule and image buffer
//! once they have held the largest signal. The T.4/T.6 page decoder and encoder reuse their line
//! and input buffers from one page to the next, and so do the TIFF page preparer, the received-page
//! collector and the file writer. A counting global allocator proves a tight loop over
//! both paths allocates nothing after warm-up. Mirrors the dsp crate's `tone_detect_zero_alloc`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

#[path = "common/tiff.rs"]
mod tiff;

use siphon_rtp_fax::t30::{
    Coding, FcdFrame, Fcf, Frame, ImageData, Negotiated, Output, PartialPageRequest, Receiver,
    ReceiverConfig, ReceiverEvent, SignallingRate, Transmitter, TransmitterConfig,
    TransmitterOutput,
};
use siphon_rtp_fax::t4::{EncoderConfig, PageDecoder, PageEncoder};
use siphon_rtp_fax::terminal::{
    LinkConfig, PageData, ReceivingConfig, ReceivingTerminal, SendingConfig, SendingEvent,
    SendingTerminal, T38Link,
};
use siphon_rtp_fax::tiff::{Document, PageCollector, PagePreparer, TiffWriter};
use siphon_rtp_fax::{
    DataField, DataRate, FieldType, HdlcAssembler, HdlcEvent, IfpPacket, Indicator, MessageType,
    Syntax, UdptlPacket, UdptlReceiver, UdptlSender,
};

/// A pass-through allocator that counts allocations, so a test can assert a hot loop made none.
struct CountingAllocator;

thread_local! {
    // Only the measuring thread arms counting, and counts its own allocations, so neither the libtest
    // harness nor another test running in parallel lands in the window. `const`-initialised so
    // touching them in `alloc` never allocates.
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

/// Allocations the current thread makes while running `body`.
fn allocations_in(body: impl FnOnce()) -> usize {
    let before = ALLOCATIONS.with(Cell::get);
    ARMED.with(|armed| armed.set(true));
    body();
    ARMED.with(|armed| armed.set(false));
    ALLOCATIONS.with(Cell::get) - before
}

// SAFETY: every call delegates straight to the system allocator; we only bump a thread-local
// counter, and only when the current thread has armed counting.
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

#[test]
fn receive_and_send_paths_make_no_heap_allocation() {
    // An ECM FCD frame: address, control, FCF, frame number 0, then 252 octets of T.4 data.
    let mut frame = [0x5au8; 256];
    frame[..4].copy_from_slice(&[0xFF, 0xC0, 0x60, 0x00]);
    let fields = [
        DataField {
            field_type: FieldType::HdlcData,
            data: Some(&frame),
        },
        DataField {
            field_type: FieldType::HdlcFcsOk,
            data: None,
        },
    ];
    let mut ifp = Vec::with_capacity(512);
    let mut datagram = Vec::with_capacity(1500);
    let mut sender = UdptlSender::new(2, 1400);
    let mut receiver = UdptlReceiver::new();
    let mut assembler = HdlcAssembler::new();
    let mut octets = 0usize;

    let round = |sender: &mut UdptlSender,
                 receiver: &mut UdptlReceiver,
                 assembler: &mut HdlcAssembler,
                 ifp: &mut Vec<u8>,
                 datagram: &mut Vec<u8>,
                 drop_this_one: bool| {
        ifp.clear();
        datagram.clear();
        IfpPacket::encode(
            MessageType::Data(DataRate::V17At14400),
            &fields,
            Syntax::Syntax2002,
            ifp,
        )
        .expect("encodes");
        sender.encode(ifp, datagram).expect("encodes");
        // Every third datagram is "lost", so the recovery path runs inside the window too.
        if drop_this_one {
            return 0;
        }
        let packet = UdptlPacket::decode(datagram).expect("decodes");
        let mut seen = 0;
        receiver.receive(&packet, |_, primary| {
            let decoded = IfpPacket::decode(primary, Syntax::Syntax2002).expect("decodes");
            for field in decoded.fields() {
                if let Some(HdlcEvent::Frame { octets, .. }) = assembler.push(field) {
                    let frame = Frame::parse(octets).expect("parses");
                    assert_eq!(frame.fcf, Fcf::Fcd);
                    seen += FcdFrame::parse(frame.fif).expect("parses").data.len();
                }
            }
        });
        seen
    };

    // Warm up: the sender's history buffers grow to the IFP size here, once.
    for index in 0..8 {
        octets += round(
            &mut sender,
            &mut receiver,
            &mut assembler,
            &mut ifp,
            &mut datagram,
            index % 3 == 2,
        );
    }

    let allocations = allocations_in(|| {
        for index in 0..3000 {
            octets += round(
                &mut sender,
                &mut receiver,
                &mut assembler,
                &mut ifp,
                &mut datagram,
                index % 3 == 2,
            );
        }
    });

    assert!(octets > 0, "the loop delivered data");
    assert_eq!(
        allocations, 0,
        "the T.38 and T.30 receive paths allocated {allocations} times across 3000 datagrams"
    );
}

#[test]
fn receiving_page_data_makes_no_heap_allocation() {
    let mut receiver = Receiver::new(ReceiverConfig {
        send_ced: false,
        ..ReceiverConfig::default()
    })
    .unwrap();
    receiver.start(0);
    // V.17 14400, fine, MR: the DCS of the fixture sessions. Then 1.5 s of TCF.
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
    assert_eq!(receiver.image_data(&[0x5a; 300], 1_800), ImageData::Page);
    while let Some(output) = receiver.poll() {
        assert!(!matches!(
            output,
            Output::Event(siphon_rtp_fax::t30::ReceiverEvent::Failed { .. })
        ));
    }

    let chunk = [0x5au8; 300];
    let mut pages = 0usize;
    let allocations = allocations_in(|| {
        for index in 0..3000u64 {
            if receiver.image_data(&chunk, 1_800 + index * 20) == ImageData::Page {
                pages += 1;
            }
        }
    });
    assert_eq!(pages, 3000);
    assert_eq!(
        allocations, 0,
        "page data allocated {allocations} times across 3000 packets"
    );
}

#[test]
fn receiving_ecm_frames_makes_no_heap_allocation() {
    let mut receiver = Receiver::new(ReceiverConfig {
        send_ced: false,
        ..ReceiverConfig::default()
    })
    .unwrap();
    receiver.start(0);
    // The v2-ecm fixture's DCS: V.17 14400, fine, ECM with 256-octet frames, T.6.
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
    let mut fif = [0x5au8; 257];
    fn fcd(fif: &[u8]) -> Frame<'_> {
        Frame {
            final_frame: false,
            fcf: Fcf::Fcd,
            x: false,
            fif,
        }
    }
    // The first frame opens the page (an event queued once per page, not per frame).
    fif[0] = 0;
    receiver.frame(fcd(&fif), 1_800);
    while receiver.poll().is_some() {}

    let allocations = allocations_in(|| {
        for round in 0..12u64 {
            for number in 0..=u8::MAX {
                // Frame numbers go bit-reversed on T.38 (T.4 A.3.6.1).
                fif[0] = number.reverse_bits();
                receiver.frame(fcd(&fif), 1_800 + round * 100);
            }
        }
    });
    assert_eq!(
        allocations, 0,
        "FCD frames allocated {allocations} times across 3072 frames"
    );
}

/// The far end of a T.38 session, encoding IFP packets into UDPTL datagrams.
struct Peer(UdptlSender);

impl Peer {
    fn datagram(&mut self, message: MessageType, fields: &[DataField<'_>]) -> Vec<u8> {
        let mut ifp = Vec::new();
        IfpPacket::encode(message, fields, Syntax::Syntax2002, &mut ifp).unwrap();
        let mut datagram = Vec::new();
        self.0.encode(&ifp, &mut datagram).unwrap();
        datagram
    }

    /// One HDLC frame at `rate`, `chunk` octets per packet, then its FCS-OK.
    fn frame(&mut self, rate: DataRate, frame: &Frame<'_>, chunk: usize) -> Vec<Vec<u8>> {
        let mut octets = Vec::new();
        frame.encode(&mut octets);
        let mut datagrams: Vec<Vec<u8>> = octets
            .chunks(chunk)
            .map(|piece| {
                self.datagram(
                    MessageType::Data(rate),
                    &[DataField {
                        field_type: FieldType::HdlcData,
                        data: Some(piece),
                    }],
                )
            })
            .collect();
        datagrams.push(self.datagram(
            MessageType::Data(rate),
            &[DataField {
                field_type: FieldType::HdlcFcsOk,
                data: None,
            }],
        ));
        datagrams
    }
}

#[test]
fn the_receiving_terminal_takes_ecm_datagrams_without_heap_allocation() {
    let mut terminal = ReceivingTerminal::new(ReceivingConfig {
        link: LinkConfig {
            version: 2,
            redundancy: 2,
            max_datagram: 400,
        },
        receiver: ReceiverConfig {
            send_ced: false,
            ..ReceiverConfig::default()
        },
    })
    .unwrap();
    // Redundancy 2: every datagram also carries the two before it, as in a real session.
    let mut peer = Peer(UdptlSender::new(2, 400));
    let mut setup = vec![peer.datagram(MessageType::Indicator(Indicator::V21Preamble), &[])];
    // The v2-ecm fixture's DCS: V.17 14400, fine, ECM with 256-octet frames, T.6.
    setup.extend(peer.frame(
        DataRate::V21,
        &Frame {
            final_frame: true,
            fcf: Fcf::Dcs,
            x: true,
            fif: &[0x00, 0x46, 0x1F, 0x22],
        },
        1,
    ));
    setup.push(peer.datagram(MessageType::Indicator(Indicator::V17LongTraining14400), &[]));
    let zeros = [0u8; 270];
    for _ in 0..10 {
        setup.push(peer.datagram(
            MessageType::Data(DataRate::V17At14400),
            &[DataField {
                field_type: FieldType::T4NonEcmData,
                data: Some(&zeros),
            }],
        ));
    }
    setup.push(peer.datagram(
        MessageType::Data(DataRate::V17At14400),
        &[DataField {
            field_type: FieldType::T4NonEcmSignalEnd,
            data: None,
        }],
    ));
    setup.push(peer.datagram(MessageType::Indicator(Indicator::V17LongTraining14400), &[]));
    // FCD frames as spandsp sends them at 14400: 53 octets per packet. The first one opens the
    // page (an event queued once per page, not per frame), so it is part of the warm-up.
    let mut fif = [0x5au8; 257];
    fn fcd(fif: &[u8]) -> Frame<'_> {
        Frame {
            final_frame: false,
            fcf: Fcf::Fcd,
            x: false,
            fif,
        }
    }
    fif[0] = 0;
    setup.extend(peer.frame(DataRate::V17At14400, &fcd(&fif), 53));
    let mut measured = Vec::new();
    for _ in 0..4 {
        for number in 0..=u8::MAX {
            // Frame numbers go bit-reversed on T.38 (T.4 A.3.6.1).
            fif[0] = number.reverse_bits();
            measured.extend(peer.frame(DataRate::V17At14400, &fcd(&fif), 53));
        }
    }

    let mut now = 0;
    let mut page_octets = 0usize;
    terminal.start(now);
    for datagram in &setup {
        now += 20;
        terminal.receive(datagram, now, |_| {}).unwrap();
    }
    let mut events = Vec::new();
    while let Some(event) = terminal.poll_event() {
        events.push(event);
    }
    // In ECM page reception, so the measured frames go into the block.
    assert!(
        matches!(events.as_slice(), [ReceiverEvent::Negotiated(negotiated), ReceiverEvent::PageStarted(1)] if negotiated.ecm_frame_size == Some(256)),
        "{events:?}"
    );
    let mut out = Vec::with_capacity(400);
    while terminal.poll_transmit(now, &mut out).unwrap() {
        out.clear();
    }

    let allocations = allocations_in(|| {
        for datagram in &measured {
            now += 20;
            terminal
                .receive(datagram, now, |data| {
                    if let PageData::Data(octets) = data {
                        page_octets += octets.len();
                    }
                })
                .unwrap();
        }
    });
    assert_eq!(
        allocations,
        0,
        "{} datagrams allocated {allocations} times",
        measured.len()
    );
    assert_eq!(terminal.invalid_frames(), 0);
    assert_eq!(terminal.malformed_packets(), 0);
    assert!(
        terminal.poll_event().is_none(),
        "no block is final without a PPS"
    );
    assert_eq!(page_octets, 0);
}

#[test]
fn the_transmitter_cuts_and_resends_ecm_blocks_without_heap_allocation() {
    let mut transmitter = Transmitter::new(TransmitterConfig {
        pages: 1,
        ..TransmitterConfig::default()
    })
    .unwrap();
    let response = |fcf, fif| Frame {
        final_frame: true,
        fcf,
        x: false,
        fif,
    };
    transmitter.start(0);
    // The v2-ecm fixture receiver's DIS: V.17, fine, MR, T.6, ECM.
    transmitter.frame(
        response(
            Fcf::Dis,
            &[0x20, 0x77, 0x1F, 0x23, 0x01, 0x89, 0x01, 0x01, 0x01, 0x18],
        ),
        100,
    );
    transmitter.frame(response(Fcf::Cfr, &[]), 4_000);
    let mut outputs = Vec::new();
    while let Some(output) = transmitter.poll() {
        outputs.push(output);
    }
    assert_eq!(
        outputs.last(),
        Some(&TransmitterOutput::LoadBlock { page: 1, block: 0 }),
        "{outputs:?}"
    );
    let page = vec![0x5Au8; 300 * 256];
    let mut request = PartialPageRequest::none();
    for frame in (0..=u8::MAX).step_by(3) {
        request.set(frame, true);
    }

    let mut taken = 0;
    let mut sent = 0;
    let mut blocks = 0;
    let first = allocations_in(|| {
        taken = transmitter.load_block(&page, 5_000);
        while let Some(output) = transmitter.poll() {
            if let TransmitterOutput::Block { .. } = output {
                blocks += 1;
            }
        }
        sent += transmitter.block_frames().map(<[u8]>::len).sum::<usize>();
    });
    // The PPS goes out as a frame of its own, outside the measured block path.
    transmitter.block_sent(10_000);
    while transmitter.poll().is_some() {}
    let again = allocations_in(|| {
        transmitter.frame(response(Fcf::Ppr, request.octets()), 11_000);
        while let Some(output) = transmitter.poll() {
            if let TransmitterOutput::Block { .. } = output {
                blocks += 1;
            }
        }
        sent += transmitter.block_frames().map(<[u8]>::len).sum::<usize>();
    });
    assert_eq!(first, 0, "cutting a block allocated {first} times");
    assert_eq!(again, 0, "sending frames again allocated {again} times");
    assert_eq!(taken, 256 * 256);
    assert_eq!(blocks, 2);
    // 256 frames, then the 86 asked for again, each with its 4 header octets; 3 RCP each time.
    assert_eq!(sent, (256 + 86) * (4 + 256) + 2 * 3 * 3);
}

#[test]
fn the_sending_terminal_paces_an_ecm_block_out_without_heap_allocation() {
    let link = LinkConfig {
        version: 2,
        redundancy: 2,
        max_datagram: 400,
    };
    let mut terminal = SendingTerminal::new(SendingConfig {
        link,
        transmitter: TransmitterConfig::default(),
    })
    .unwrap();
    let mut peer = T38Link::new(link);
    let mut out = Vec::new();
    let mut now = 0;
    // The receiver's frames, delivered as its link paces them.
    let answer =
        |terminal: &mut SendingTerminal, peer: &mut T38Link, now: &mut u64, frame: Vec<u8>| {
            peer.send_frames(&[frame], *now);
            let mut datagram = Vec::new();
            while let Some(at) = peer.next_deadline() {
                *now = (*now).max(at);
                datagram.clear();
                peer.poll_transmit(*now, &mut datagram).unwrap();
                terminal.receive(&datagram, *now).unwrap();
            }
        };
    // Run the terminal until it has nothing due; how many datagrams it sent.
    let run = |terminal: &mut SendingTerminal, now: &mut u64, out: &mut Vec<u8>, limit: usize| {
        let mut sent = 0;
        while sent < limit {
            let Some(at) = terminal.next_deadline() else {
                break;
            };
            *now = (*now).max(at);
            terminal.tick(*now);
            out.clear();
            if terminal.poll_transmit(*now, out).unwrap() {
                sent += 1;
            }
            // Stop at the first post-message command: the PPS waits for an answer.
            if terminal.next_deadline().is_some_and(|at| at > *now + 2_000) {
                break;
            }
        }
        sent
    };
    terminal.start(now);
    // The v2-ecm fixture receiver's DIS: V.17, fine, MR, T.6, ECM.
    let dis = [0x20, 0x77, 0x1F, 0x23, 0x01, 0x89, 0x01, 0x01, 0x01, 0x18];
    let frame = |fcf: Fcf, fif: &[u8]| {
        let mut octets = Vec::new();
        Frame {
            final_frame: true,
            fcf,
            x: false,
            fif,
        }
        .encode(&mut octets);
        octets
    };
    answer(&mut terminal, &mut peer, &mut now, frame(Fcf::Dis, &dis));
    run(&mut terminal, &mut now, &mut out, usize::MAX);
    answer(&mut terminal, &mut peer, &mut now, frame(Fcf::Cfr, &[]));
    let mut wanted = None;
    while let Some(event) = terminal.poll_event() {
        if let SendingEvent::PageWanted(page) = event {
            wanted = Some(page);
        }
    }
    assert_eq!(wanted, Some(1));
    let page = vec![0x5Au8; 2 * 256 * 256];
    assert!(terminal.supply_page(1, &page, now));
    // The first block grows the schedule and the image buffer.
    let first = run(&mut terminal, &mut now, &mut out, usize::MAX);
    assert!(first > 1_500, "a whole block: {first} datagrams");
    // Every frame of it again.
    let mut request = PartialPageRequest::none();
    for number in 0..=u8::MAX {
        request.set(number, true);
    }
    answer(
        &mut terminal,
        &mut peer,
        &mut now,
        frame(Fcf::Ppr, request.octets()),
    );
    let mut sent = 0;
    // All of it but the end, where the PPS frames are handed out (once per partial page).
    let allocations = allocations_in(|| {
        sent = run(&mut terminal, &mut now, &mut out, first - 20);
    });
    assert_eq!(sent, first - 20);
    assert_eq!(
        allocations, 0,
        "{sent} datagrams of a partial page allocated {allocations} times"
    );
}

#[test]
fn decoding_and_encoding_a_page_makes_no_heap_allocation() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t38/source.tif");
    let page = tiff::strips(&std::fs::read(path).unwrap()).swap_remove(0);
    let mut decoder = PageDecoder::new(Coding::Mmr, 1728).unwrap();
    let mut rows: Vec<Vec<u8>> = Vec::new();
    decoder
        .push(&page, &mut |row| rows.push(row.to_vec()))
        .unwrap();
    decoder.finish(&mut |_| {}).unwrap();
    let mut encoder = PageEncoder::new(EncoderConfig {
        coding: Coding::Mr,
        width: 1728,
        one_dimensional_interval: 4,
        minimum_line_bits: 192,
    })
    .unwrap();
    let mut out = Vec::new();
    for row in &rows {
        encoder.encode_row(row, &mut out).unwrap();
    }
    encoder.finish_page(&mut out);
    let capacity = out.capacity();

    // The second page: the decoder fed in ECM-frame pieces, the encoder into the same buffer.
    let mut lines = 0usize;
    let decoding = allocations_in(|| {
        decoder.reset();
        for piece in page.chunks(256) {
            decoder.push(piece, &mut |_| lines += 1).unwrap();
        }
        decoder.finish(&mut |_| lines += 1).unwrap();
    });
    let encoding = allocations_in(|| {
        out.clear();
        for row in &rows {
            encoder.encode_row(row, &mut out).unwrap();
        }
        encoder.finish_page(&mut out);
    });
    assert_eq!(lines, rows.len());
    assert_eq!(out.capacity(), capacity);
    assert_eq!(decoding, 0, "page decode allocated");
    assert_eq!(encoding, 0, "page encode allocated");
}

#[test]
fn preparing_collecting_and_writing_a_page_makes_no_heap_allocation() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t38/source.tif");
    let file = std::fs::read(path).unwrap();
    let document = Document::parse(&file).unwrap();
    let negotiated = Negotiated {
        rate: SignallingRate::V17At14400,
        fine: true,
        coding: Coding::Mr,
        ecm_frame_size: None,
        recording_length: 0,
        minimum_scan_line_ms: 0,
        remote_ident: None,
    };
    let mut preparer = PagePreparer::new().unwrap();
    let mut data = Vec::new();
    let mut collector = PageCollector::new(1728).unwrap();
    let mut written = Vec::new();
    // The first pass grows every buffer: the page prepared as MR, then received and written.
    let mut run = |data: &mut Vec<u8>, written: &mut Vec<u8>| {
        preparer
            .prepare(&document, &document.pages()[0], &negotiated, data)
            .unwrap();
        let mut writer = TiffWriter::new(written);
        collector.start(Coding::Mr, true);
        for piece in data.chunks(300) {
            collector.push(piece).unwrap();
        }
        let collected = collector.finish().unwrap();
        assert_eq!(collected.page.lines, 2200);
        writer.add_page(written, &collected.page).unwrap();
    };
    run(&mut data, &mut written);
    let length = written.len();
    let allocations = allocations_in(|| run(&mut data, &mut written));
    assert_eq!(written.len(), length);
    assert_eq!(allocations, 0, "prepare, collect and write allocated");
}
