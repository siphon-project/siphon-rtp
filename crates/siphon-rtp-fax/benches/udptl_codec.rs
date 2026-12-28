//! Per-datagram cost of the T.38 receive and send paths: the work the fax terminal does for every
//! UDPTL datagram of a call, and the T.30 step after it (HDLC reassembly and frame parsing).
//!
//! The datagram is the heaviest common shape: an ECM page frame (T.30 §A: a 256-octet HDLC frame
//! carried as `hdlc-data` + `hdlc-fcs-OK`) at V.17 14400, with two redundant secondaries of the same
//! size, the depth a typical gateway sends. The sending terminal's partial page goes out the same
//! way, in 54-octet parts of those frames.

#![allow(clippy::expect_used)]

use criterion::{black_box, criterion_group, criterion_main, BatchSize, Criterion};
use siphon_rtp_fax::t30::{
    FcdFrame, Fcf, Frame, ImageData, PartialPageSignal, PostMessage, Receiver, ReceiverConfig,
    Transmitter, TransmitterConfig, TransmitterOutput,
};
use siphon_rtp_fax::terminal::{
    LinkConfig, PageData, ReceivingConfig, ReceivingTerminal, SendingConfig, SendingEvent,
    SendingTerminal, T38Link,
};
use siphon_rtp_fax::{
    DataField, DataRate, FieldType, HdlcAssembler, HdlcEvent, IfpPacket, Indicator, MessageType,
    Syntax, UdptlPacket, UdptlReceiver, UdptlSender,
};

fn page_frame_ifp() -> Vec<u8> {
    let frame = [0x5au8; 256];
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
    let mut out = Vec::new();
    IfpPacket::encode(
        MessageType::Data(DataRate::V17At14400),
        &fields,
        Syntax::Syntax2002,
        &mut out,
    )
    .expect("encodes");
    out
}

fn benchmarks(criterion: &mut Criterion) {
    let ifp = page_frame_ifp();
    let mut sender = UdptlSender::new(2, 1400);
    let mut datagram = Vec::new();
    for _ in 0..3 {
        datagram.clear();
        sender.encode(&ifp, &mut datagram).expect("encodes");
    }

    criterion.bench_function("udptl_receive_decode_page_frame", |bencher| {
        let mut receiver = UdptlReceiver::new();
        let mut sequence = 0u16;
        bencher.iter(|| {
            // Re-stamp the sequence so every iteration is a fresh in-order datagram.
            datagram[..2].copy_from_slice(&sequence.to_be_bytes());
            sequence = sequence.wrapping_add(1);
            let packet = UdptlPacket::decode(black_box(&datagram)).expect("decodes");
            let mut octets = 0usize;
            receiver.receive(&packet, |_, primary| {
                if let Ok(ifp) = IfpPacket::decode(primary, Syntax::Syntax2002) {
                    for field in ifp.fields() {
                        octets += field.data.map_or(0, <[u8]>::len);
                    }
                }
            });
            black_box(octets)
        });
    });

    criterion.bench_function("udptl_send_encode_page_frame", |bencher| {
        let frame = [0x5au8; 256];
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
        let mut sender = UdptlSender::new(2, 1400);
        let mut ifp = Vec::with_capacity(512);
        let mut out = Vec::with_capacity(1500);
        bencher.iter(|| {
            ifp.clear();
            out.clear();
            IfpPacket::encode(
                MessageType::Data(DataRate::V17At14400),
                black_box(&fields),
                Syntax::Syntax2002,
                &mut ifp,
            )
            .expect("encodes");
            sender.encode(&ifp, &mut out).expect("encodes");
            black_box(out.len())
        });
    });
}

fn t30_benchmarks(criterion: &mut Criterion) {
    // An ECM FCD frame as it arrives: address, control, FCF, frame number, 252 octets of T.4 data.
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
    criterion.bench_function("t30_assemble_parse_fcd_frame", |bencher| {
        let mut assembler = HdlcAssembler::new();
        bencher.iter(|| {
            let mut octets = 0usize;
            for field in black_box(&fields) {
                if let Some(HdlcEvent::Frame { octets: frame, .. }) = assembler.push(*field) {
                    let frame = Frame::parse(frame).expect("parses");
                    octets += FcdFrame::parse(frame.fif).expect("parses").data.len();
                }
            }
            black_box(octets)
        });
    });
}

/// A receiver that has accepted the fixture sessions' DCS (V.17 14400) at `now`, ready for TCF.
fn trained_receiver() -> Receiver {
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
    receiver
}

fn receiver_benchmarks(criterion: &mut Criterion) {
    // One packet of page data as spandsp paces it at 14 400 bit/s: 53 octets per 30 ms.
    let chunk = [0x5au8; 53];
    criterion.bench_function("t30_receiver_page_data", |bencher| {
        let mut receiver = trained_receiver();
        receiver.image_data(&[0; 2700], 200);
        receiver.image_end(1_700);
        assert_eq!(receiver.image_data(&chunk, 1_800), ImageData::Page);
        bencher.iter(|| black_box(receiver.image_data(black_box(&chunk), 1_900)));
    });
    criterion.bench_function("t30_receiver_training_data", |bencher| {
        let mut receiver = trained_receiver();
        let zeros = [0u8; 53];
        receiver.image_data(&zeros, 200);
        bencher.iter(|| black_box(receiver.image_data(black_box(&zeros), 300)));
    });
}

/// A receiver that accepted the v2-ecm fixture's DCS (ECM, 256-octet frames) and its training.
fn ecm_receiver() -> Receiver {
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
    while receiver.poll().is_some() {}
    receiver
}

fn ecm_benchmarks(criterion: &mut Criterion) {
    // One full ECM block: 256 FCD frames of 256 octets, its PPS, MCF, and the block's 64 KiB handed
    // to the caller. Divide by 256 for the cost of a frame.
    criterion.bench_function("t30_receiver_ecm_block", |bencher| {
        let mut receiver = ecm_receiver();
        let mut fif = [0x5au8; 257];
        let mut pps = Vec::with_capacity(PartialPageSignal::OCTETS);
        let mut block = 0u8;
        bencher.iter(|| {
            for number in 0..=u8::MAX {
                fif[0] = number.reverse_bits();
                receiver.frame(
                    Frame {
                        final_frame: false,
                        fcf: Fcf::Fcd,
                        x: false,
                        fif: black_box(&fif),
                    },
                    2_000,
                );
            }
            pps.clear();
            PartialPageSignal {
                post_message: PostMessage::PartialPage,
                page: 0,
                block,
                frames: 256,
            }
            .encode(&mut pps)
            .expect("256 frames");
            block = block.wrapping_add(1);
            receiver.frame(
                Frame {
                    final_frame: true,
                    fcf: Fcf::Pps,
                    x: false,
                    fif: &pps,
                },
                2_000,
            );
            while let Some(output) = receiver.poll() {
                black_box(output);
            }
            black_box(receiver.block_data().len())
        });
    });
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

fn fcd(fif: &[u8]) -> Frame<'_> {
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
    datagrams.push(frame_datagram(&mut peer, DataRate::V17At14400, &fcd(&fif)));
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

fn terminal_benchmarks(criterion: &mut Criterion) {
    // One ECM block through the whole receive path: 256 datagrams, each an FCD frame with two
    // redundant secondaries, through UDPTL, IFP, HDLC reassembly and the block store. Divide by 256
    // for the cost of a datagram. The terminal is set up afresh per batch (not timed): a datagram
    // can be taken only once, its sequence number then being behind.
    criterion.bench_function("terminal_receive_ecm_block", |bencher| {
        bencher.iter_batched(
            || {
                let (terminal, mut peer) = ecm_terminal();
                let mut fif = [0x5au8; 257];
                let datagrams: Vec<Vec<u8>> = (1..=u8::MAX)
                    .chain([0])
                    .map(|number| {
                        fif[0] = number.reverse_bits();
                        frame_datagram(&mut peer, DataRate::V17At14400, &fcd(&fif))
                    })
                    .collect();
                (terminal, datagrams)
            },
            |(mut terminal, datagrams)| {
                let mut octets = 0usize;
                for datagram in &datagrams {
                    terminal
                        .receive(black_box(datagram), 2_000, |data| {
                            if let PageData::Data(data) = data {
                                octets += data.len();
                            }
                        })
                        .expect("udptl");
                }
                black_box(octets);
                // Returned, so the drop is not timed.
                terminal
            },
            BatchSize::LargeInput,
        );
    });
}

/// The v2-ecm fixture receiver's DIS: V.17, fine, MR, T.6, ECM.
const ECM_DIS: [u8; 10] = [0x20, 0x77, 0x1F, 0x23, 0x01, 0x89, 0x01, 0x01, 0x01, 0x18];

fn response(fcf: Fcf, fif: &[u8]) -> Frame<'_> {
    Frame {
        final_frame: true,
        fcf,
        x: false,
        fif,
    }
}

/// A transmitter that negotiated ECM with 256-octet frames and was asked for its first block.
fn ecm_transmitter() -> Transmitter {
    let mut transmitter = Transmitter::new(TransmitterConfig::default()).expect("valid config");
    transmitter.start(0);
    transmitter.frame(response(Fcf::Dis, &ECM_DIS), 100);
    transmitter.frame(response(Fcf::Cfr, &[]), 4_000);
    while let Some(output) = transmitter.poll() {
        if let TransmitterOutput::LoadBlock { .. } = output {
            return transmitter;
        }
    }
    panic!("no block asked for");
}

fn transmitter_benchmarks(criterion: &mut Criterion) {
    // One full ECM block sent: 64 KiB cut into 256 FCD frames, every frame and the RCPs handed out,
    // the PPS, and the MCF that asks for the next block. The page never ends, so every block is a
    // full one. Divide by 256 for the cost of a frame.
    criterion.bench_function("t30_transmitter_ecm_block", |bencher| {
        let mut transmitter = ecm_transmitter();
        let page = vec![0x5au8; 256 * 256 + 1];
        bencher.iter(|| {
            let taken = transmitter.load_block(black_box(&page), 5_000);
            assert_eq!(taken, 256 * 256, "a full block every time");
            let octets: usize = transmitter.block_frames().map(<[u8]>::len).sum();
            transmitter.block_sent(6_000);
            transmitter.transmitted(6_000);
            transmitter.frame(response(Fcf::Mcf, &[]), 7_000);
            while let Some(output) = transmitter.poll() {
                black_box(output);
            }
            black_box(octets)
        });
    });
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

fn sending_terminal_benchmarks(criterion: &mut Criterion) {
    // One full ECM partial page out through the whole send path, as the clock reaches each
    // datagram: the training indicator, 256 FCD frames of 260 octets in 54-octet hdlc-data packets
    // with two redundant secondaries each, their FCS indications, three RCP, the signal end and the
    // PPS it calls for. About 1550 datagrams: divide by that for the cost of one.
    criterion.bench_function("terminal_send_ecm_block", |bencher| {
        bencher.iter_batched(
            sending_terminal,
            |(mut terminal, mut now)| {
                let mut out = Vec::with_capacity(512);
                let mut datagrams = 0usize;
                while let Some(at) = terminal.next_deadline().filter(|&at| at <= now + 2_000) {
                    now = now.max(at);
                    terminal.tick(now);
                    out.clear();
                    if terminal.poll_transmit(now, &mut out).expect("datagram") {
                        datagrams += 1;
                    }
                }
                assert!(datagrams > 1_500, "a whole partial page");
                black_box(datagrams);
                // Returned, so the drop is not timed.
                terminal
            },
            BatchSize::LargeInput,
        );
    });
}

criterion_group!(
    benches,
    benchmarks,
    t30_benchmarks,
    receiver_benchmarks,
    ecm_benchmarks,
    transmitter_benchmarks,
    terminal_benchmarks,
    sending_terminal_benchmarks
);
criterion_main!(benches);
