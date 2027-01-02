//! T.4/T.6 page decode and encode, per A4 page at 7.7 lines/mm (1728 x 2200, the first fixture
//! page: bars, checkerboard, diagonals, blank bands and a dot field). Throughput is in lines, so
//! criterion reports the cost per scan line too. A receiving terminal decodes each page once for
//! copy quality; a sending terminal decodes the source and encodes it again when the receiver
//! needs another coding.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

#[path = "../tests/common/tiff.rs"]
mod tiff;

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, Criterion, Throughput};

use siphon_rtp_fax::t30::Coding;
use siphon_rtp_fax::t4::{EncoderConfig, PageDecoder, PageEncoder};

const WIDTH: u16 = 1728;

fn source_page() -> Vec<u8> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t38/source.tif");
    tiff::strips(&std::fs::read(path).unwrap()).swap_remove(0)
}

fn rows_of(coding: Coding, data: &[u8]) -> Vec<Vec<u8>> {
    let mut decoder = PageDecoder::new(coding, WIDTH).unwrap();
    let mut rows = Vec::new();
    decoder
        .push(data, &mut |row| rows.push(row.to_vec()))
        .unwrap();
    decoder.finish(&mut |row| rows.push(row.to_vec())).unwrap();
    rows
}

fn config(coding: Coding) -> EncoderConfig {
    EncoderConfig {
        coding,
        width: WIDTH,
        one_dimensional_interval: 4,
        minimum_line_bits: 0,
    }
}

fn encoded(coding: Coding, rows: &[Vec<u8>]) -> Vec<u8> {
    let mut encoder = PageEncoder::new(config(coding)).unwrap();
    let mut out = Vec::new();
    for row in rows {
        encoder.encode_row(row, &mut out).unwrap();
    }
    encoder.finish_page(&mut out);
    out
}

fn benchmarks(criterion: &mut Criterion) {
    let rows = rows_of(Coding::Mmr, &source_page());
    let lines = rows.len() as u64;
    let codings = [("mmr", Coding::Mmr), ("mr", Coding::Mr), ("mh", Coding::Mh)];

    let mut group = criterion.benchmark_group("t4_decode_page");
    group.throughput(Throughput::Elements(lines));
    for (name, coding) in codings {
        let data = encoded(coding, &rows);
        let mut decoder = PageDecoder::new(coding, WIDTH).unwrap();
        group.bench_function(name, |bencher| {
            bencher.iter(|| {
                decoder.reset();
                let mut black = 0u32;
                // Fed in 256-octet pieces, an ECM frame at a time.
                for piece in black_box(&data).chunks(256) {
                    decoder
                        .push(piece, &mut |row| black += u32::from(row[0]))
                        .unwrap();
                }
                black_box(decoder.finish(&mut |_| {}).unwrap());
                black
            });
        });
    }
    group.finish();

    let mut group = criterion.benchmark_group("t4_encode_page");
    group.throughput(Throughput::Elements(lines));
    for (name, coding) in codings {
        let mut encoder = PageEncoder::new(config(coding)).unwrap();
        let mut out = Vec::with_capacity(256 * 1024);
        group.bench_function(name, |bencher| {
            bencher.iter(|| {
                out.clear();
                for row in black_box(&rows) {
                    encoder.encode_row(row, &mut out).unwrap();
                }
                encoder.finish_page(&mut out);
                out.len()
            });
        });
    }
    group.finish();
}

criterion_group!(benches, benchmarks);
criterion_main!(benches);
