//! TIFF Class F per page, on the first fixture page (A4 at 7.7 lines/mm, 1728 x 2200). Throughput is
//! in lines.
//!
//! - `tiff_read`: checking the two-page source file (libtiff, MMR), done once per `fax_send`.
//! - `tiff_prepare_page`: one page made ready for sending, decoded from the file's MMR and coded
//!   again: MR at fine (the usual non-ECM case), MH at standard (a receiver with neither MR nor
//!   fine: every second line), and MMR under ECM.
//! - `tiff_collect_page`: one received page through the collector and into the file: MR without
//!   ECM as it arrived (clean, stored as received) and MH with damaged lines (decoded twice and
//!   coded again).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

#[path = "../tests/common/tiff.rs"]
mod tiff;

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, Criterion, Throughput};

use siphon_rtp_fax::t30::{Coding, Negotiated, SignallingRate};
use siphon_rtp_fax::t4::{EncoderConfig, PageDecoder, PageEncoder};
use siphon_rtp_fax::tiff::{Document, PageCollector, PagePreparer, TiffWriter};

const WIDTH: u16 = 1728;
const LINES: u64 = 2200;

fn source_file() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/t38/source.tif"
    ))
    .unwrap()
}

fn negotiated(coding: Coding, fine: bool) -> Negotiated {
    Negotiated {
        rate: SignallingRate::V17At14400,
        fine,
        coding,
        ecm_frame_size: (coding == Coding::Mmr).then_some(256),
        recording_length: 0,
        minimum_scan_line_ms: 0,
        remote_ident: None,
    }
}

/// The first page coded `coding` (no fill), as a receiver gets it.
fn received(file: &[u8], coding: Coding) -> Vec<u8> {
    let mut decoder = PageDecoder::new(Coding::Mmr, WIDTH).unwrap();
    let mut rows = Vec::new();
    let strip = tiff::strips(file).swap_remove(0);
    decoder
        .push(&strip, &mut |row| rows.push(row.to_vec()))
        .unwrap();
    decoder.finish(&mut |row| rows.push(row.to_vec())).unwrap();
    let mut encoder = PageEncoder::new(EncoderConfig {
        coding,
        width: WIDTH,
        one_dimensional_interval: 4,
        minimum_line_bits: 0,
    })
    .unwrap();
    let mut out = Vec::new();
    for row in &rows {
        encoder.encode_row(row, &mut out).unwrap();
    }
    encoder.finish_page(&mut out);
    out
}

fn benchmarks(criterion: &mut Criterion) {
    let file = source_file();

    let mut group = criterion.benchmark_group("tiff_read");
    group.bench_function("two_pages", |bencher| {
        bencher.iter(|| Document::parse(black_box(&file)).unwrap().pages().len());
    });
    group.finish();

    let document = Document::parse(&file).unwrap();
    let page = &document.pages()[0];
    let mut preparer = PagePreparer::new().unwrap();
    let mut out = Vec::with_capacity(512 * 1024);
    let mut group = criterion.benchmark_group("tiff_prepare_page");
    group.throughput(Throughput::Elements(LINES));
    for (name, coding, fine) in [
        ("mr_fine", Coding::Mr, true),
        ("mh_standard", Coding::Mh, false),
        ("mmr_fine", Coding::Mmr, true),
    ] {
        let wanted = negotiated(coding, fine);
        group.bench_function(name, |bencher| {
            bencher.iter(|| {
                preparer
                    .prepare(&document, page, black_box(&wanted), &mut out)
                    .unwrap()
                    .lines
            });
        });
    }
    group.finish();

    let clean = received(&file, Coding::Mr);
    let mut damaged = received(&file, Coding::Mh);
    let at = damaged.len() * 3 / 4;
    damaged[at] = 0xff;
    damaged[at + 1] = 0xff;
    let mut collector = PageCollector::new(WIDTH).unwrap();
    let mut written = Vec::with_capacity(512 * 1024);
    let mut group = criterion.benchmark_group("tiff_collect_page");
    group.throughput(Throughput::Elements(LINES));
    for (name, coding, data) in [
        ("mr_clean", Coding::Mr, &clean),
        ("mh_repaired", Coding::Mh, &damaged),
    ] {
        group.bench_function(name, |bencher| {
            bencher.iter(|| {
                let mut writer = TiffWriter::new(&mut written);
                collector.start(coding, true);
                // A packet of non-ECM page data at a time.
                for piece in black_box(data).chunks(300) {
                    collector.push(piece).unwrap();
                }
                let collected = collector.finish().unwrap();
                writer.add_page(&mut written, &collected.page).unwrap();
                written.len()
            });
        });
    }
    group.finish();
}

criterion_group!(benches, benchmarks);
criterion_main!(benches);
