//! The per-datagram cost of the engine's fax terminals ([`ReceiveCore`], [`SendCore`]).
//!
//! A T.38 sender's whole session (training, one page, the post-message exchange and DCN) is
//! captured once from the fax crate's sending terminal, then replayed into a fresh terminal per
//! iteration with its timers run at the captured times. The throughput is per datagram, so the
//! number reads as the cost of one datagram on the reactor: the source gate, the latch, UDPTL and
//! IFP decoding, the T.30 state machine and the page data pushed into the collector, plus the
//! answers staged. The page's decode and TIFF append are counted too: the actor runs them on the
//! blocking pool, but they are still work the box does per page.
//!
//! The sending terminal is measured the same way against a captured receiver's session; its
//! per-page cost, coding the page from the TIFF for the DCS, is counted in too.
//!
//! All addresses are the RFC 5737 documentation range.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use criterion::{black_box, criterion_group, criterion_main, BatchSize, Criterion, Throughput};
use siphon_rtp_datapath::{EndpointId, RxPacket, SourceFilter};
use siphon_rtp_engine::fax_terminal::{
    FaxReceiveConfig, FaxRole, FaxSendConfig, ReceiveCore, SendCore,
};
use siphon_rtp_fax::t30::{Coding, PageQuality, ReceiverConfig, TransmitterConfig};
use siphon_rtp_fax::t4::{EncoderConfig, PageEncoder};
use siphon_rtp_fax::terminal::{
    LinkConfig, PageData, ReceivingConfig, ReceivingTerminal, SendingConfig, SendingEvent,
    SendingTerminal,
};
use siphon_rtp_fax::tiff::{Document, FaxQuality, PagePreparer, TiffWriter, WrittenPage};

const ENDPOINT: EndpointId = EndpointId(1);
const LINK: LinkConfig = LinkConfig {
    version: 2,
    redundancy: 2,
    max_datagram: 400,
};

fn caller() -> SocketAddr {
    "198.51.100.1:5004".parse().unwrap()
}

fn config(ecm: bool) -> FaxReceiveConfig {
    FaxReceiveConfig {
        call_id: "fax-bench".into(),
        from_tag: "caller".into(),
        fax_id: "fax-1".into(),
        sip_call_id: None,
        endpoint: ENDPOINT,
        accepted_source: SourceFilter::Exact(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
        learns: true,
        egress_dst: caller(),
        terminal: ReceivingConfig {
            link: LINK,
            receiver: ReceiverConfig {
                local_ident: "0002".into(),
                ecm,
                ..ReceiverConfig::default()
            },
        },
        path: PathBuf::from("/nonexistent/fax.tif"),
        partial: PathBuf::from("/nonexistent/fax.tif.partial"),
        events: None,
    }
}

/// A one-page document of 400 fine lines with a diagonal band.
fn document() -> Vec<u8> {
    let mut encoder = PageEncoder::new(EncoderConfig {
        coding: Coding::Mmr,
        width: 1728,
        one_dimensional_interval: 4,
        minimum_line_bits: 0,
    })
    .unwrap();
    let mut data = Vec::new();
    for line in 0..400usize {
        let mut row = vec![0u8; 216];
        let start = (line * 9) % 1600;
        for pel in start..start + 64 {
            row[pel / 8] |= 0x80 >> (pel % 8);
        }
        encoder.encode_row(&row, &mut data).unwrap();
    }
    encoder.finish_page(&mut data);
    let mut file = Vec::new();
    let mut writer = TiffWriter::new(&mut file);
    writer
        .add_page(
            &mut file,
            &WrittenPage {
                coding: Coding::Mmr,
                fine: true,
                width: 1728,
                lines: 400,
                data: &data,
                quality: FaxQuality::default(),
            },
        )
        .unwrap();
    file
}

/// What the replay feeds: each input at its time.
enum Input {
    Datagram(RxPacket),
    Tick,
}

/// One session of the sending terminal against a receiving core, every input to the core recorded.
fn capture(ecm: bool) -> Vec<(u64, Input)> {
    let file = document();
    let source = Document::parse(&file).unwrap();
    let mut sender = SendingTerminal::new(SendingConfig {
        link: LINK,
        transmitter: TransmitterConfig {
            local_ident: "0001".into(),
            pages: 1,
            ecm,
            ..TransmitterConfig::default()
        },
    })
    .unwrap();
    let mut preparer = PagePreparer::new().unwrap();
    let mut page = Vec::new();
    let mut core = ReceiveCore::new(&config(ecm)).unwrap();
    let mut inputs = Vec::new();
    let mut out = Vec::new();
    let mut now = 0;
    core.start(0);
    sender.start(0);
    loop {
        if let Some(work) = core.take_work() {
            core.page_done(work.run(), now);
        }
        if core.ending().is_some() {
            return inputs;
        }
        let Some(next) = [core.next_deadline(), sender.next_deadline()]
            .into_iter()
            .flatten()
            .min()
        else {
            return inputs;
        };
        now = now.max(next);
        core.tick(now);
        inputs.push((now, Input::Tick));
        loop {
            out.clear();
            if core.poll_transmit(now, &mut out).is_none() {
                break;
            }
            sender.receive(&out, now).unwrap();
        }
        sender.tick(now);
        while let Some(event) = sender.poll_event() {
            if let SendingEvent::PageWanted(number) = event {
                let negotiated = sender.negotiated().unwrap().clone();
                preparer
                    .prepare(&source, &source.pages()[0], &negotiated, &mut page)
                    .unwrap();
                assert!(sender.supply_page(number, &page, now));
            }
        }
        loop {
            out.clear();
            if !sender.poll_transmit(now, &mut out).unwrap() {
                break;
            }
            let packet = RxPacket {
                endpoint: ENDPOINT,
                source: caller(),
                arrival: 0,
                data: Bytes::copy_from_slice(&out),
            };
            core.datagram(&packet, now);
            inputs.push((now, Input::Datagram(packet)));
        }
    }
}

/// Replay `inputs` into `core`, as the actor would drive it.
fn replay(mut core: ReceiveCore, inputs: &[(u64, Input)]) -> ReceiveCore {
    let mut out = Vec::with_capacity(512);
    for (now, input) in inputs {
        match input {
            Input::Datagram(packet) => {
                black_box(core.datagram(packet, *now));
            }
            Input::Tick => core.tick(*now),
        }
        while core.poll_transmit(*now, &mut out).is_some() {
            out.clear();
        }
        if let Some(work) = core.take_work() {
            core.page_done(work.run(), *now);
        }
        core.take_events().for_each(drop);
    }
    assert!(core.ending().is_some(), "the replayed session ends");
    core
}

fn send_config(ecm: bool) -> FaxSendConfig {
    FaxSendConfig {
        call_id: "fax-bench".into(),
        from_tag: "caller".into(),
        fax_id: "fax-2".into(),
        sip_call_id: None,
        endpoint: ENDPOINT,
        accepted_source: SourceFilter::Exact(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
        learns: true,
        egress_dst: caller(),
        terminal: SendingConfig {
            link: LINK,
            transmitter: TransmitterConfig {
                local_ident: "0001".into(),
                pages: 1,
                ecm,
                ..TransmitterConfig::default()
            },
        },
        path: PathBuf::from("/nonexistent/out.tif"),
        document: Arc::from(document()),
        events: None,
    }
}

/// One session of a receiving terminal against a sending core, every input to the core recorded.
fn capture_send(ecm: bool) -> Vec<(u64, Input)> {
    let mut far = ReceivingTerminal::new(ReceivingConfig {
        link: LINK,
        receiver: ReceiverConfig {
            local_ident: "0002".into(),
            ecm,
            ..ReceiverConfig::default()
        },
    })
    .unwrap();
    let mut core = SendCore::new(&send_config(ecm)).unwrap();
    let mut inputs = Vec::new();
    let mut out = Vec::new();
    let mut now = 0;
    core.start(0);
    far.start(0);
    loop {
        if let Some(work) = core.take_work() {
            core.prepare_done(work.run(), now);
        }
        if core.ending().is_some() {
            return inputs;
        }
        let Some(next) = [core.next_deadline(), far.next_deadline()]
            .into_iter()
            .flatten()
            .min()
        else {
            return inputs;
        };
        now = now.max(next);
        core.tick(now);
        inputs.push((now, Input::Tick));
        loop {
            out.clear();
            if core.poll_transmit(now, &mut out).is_none() {
                break;
            }
            let mut ended = false;
            far.receive(&out, now, |data| {
                if matches!(data, PageData::PageEnded) {
                    ended = true;
                }
            })
            .unwrap();
            if ended {
                far.page_complete(PageQuality::Good, now);
            }
        }
        far.tick(now);
        while far.poll_event().is_some() {}
        loop {
            out.clear();
            if !far.poll_transmit(now, &mut out).unwrap() {
                break;
            }
            let packet = RxPacket {
                endpoint: ENDPOINT,
                source: caller(),
                arrival: 0,
                data: Bytes::copy_from_slice(&out),
            };
            core.datagram(&packet, now);
            inputs.push((now, Input::Datagram(packet)));
        }
    }
}

/// Replay `inputs` into a sending `core`, as the actor would drive it.
fn replay_send(mut core: SendCore, inputs: &[(u64, Input)]) -> SendCore {
    let mut out = Vec::with_capacity(512);
    for (now, input) in inputs {
        match input {
            Input::Datagram(packet) => {
                black_box(core.datagram(packet, *now));
            }
            Input::Tick => core.tick(*now),
        }
        while core.poll_transmit(*now, &mut out).is_some() {
            out.clear();
        }
        if let Some(work) = core.take_work() {
            core.prepare_done(work.run(), *now);
        }
        core.take_events().for_each(drop);
    }
    assert!(core.ending().is_some(), "the replayed session ends");
    core
}

fn benches(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("fax_terminal");
    for (label, ecm) in [
        ("receive_session_ecm", true),
        ("receive_session_no_ecm", false),
    ] {
        let inputs = capture(ecm);
        let datagrams = inputs
            .iter()
            .filter(|(_, input)| matches!(input, Input::Datagram(_)))
            .count();
        group.throughput(Throughput::Elements(u64::try_from(datagrams).unwrap()));
        group.bench_function(label, |bencher| {
            bencher.iter_batched(
                || {
                    let mut core = ReceiveCore::new(&config(ecm)).unwrap();
                    core.start(0);
                    core
                },
                |core| replay(core, &inputs),
                BatchSize::SmallInput,
            );
        });
    }

    for (label, ecm) in [("send_session_ecm", true), ("send_session_no_ecm", false)] {
        let inputs = capture_send(ecm);
        let datagrams = inputs
            .iter()
            .filter(|(_, input)| matches!(input, Input::Datagram(_)))
            .count();
        group.throughput(Throughput::Elements(u64::try_from(datagrams).unwrap()));
        group.bench_function(label, |bencher| {
            bencher.iter_batched(
                || {
                    let mut core = SendCore::new(&send_config(ecm)).unwrap();
                    core.start(0);
                    core
                },
                |core| replay_send(core, &inputs),
                BatchSize::SmallInput,
            );
        });
    }

    // The drop path, where a flood lands: refused at the source gate before any decoding.
    group.throughput(Throughput::Elements(1));
    let spoofed = RxPacket {
        endpoint: ENDPOINT,
        source: "192.0.2.66:5004".parse().unwrap(),
        arrival: 0,
        data: Bytes::from_static(&[0x00, 0x01, 0x01, 0x00, 0x00, 0x00]),
    };
    let mut core = ReceiveCore::new(&config(true)).unwrap();
    core.start(0);
    group.bench_function("dropped_by_source_gate", |bencher| {
        bencher.iter(|| black_box(core.datagram(black_box(&spoofed), 10)));
    });
    group.finish();
}

criterion_group!(fax_terminal, benches);
criterion_main!(fax_terminal);
