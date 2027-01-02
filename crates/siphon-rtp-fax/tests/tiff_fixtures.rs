//! TIFF Class F against files other software wrote and read.
//!
//! Reading: `source.tif` (libtiff, MMR), spandsp's `received.tif` of each fixture session (MR with
//! fill bits, `FillOrder` 2) and the variants `tools/fax-fixtures/tiff_variants.sh` wrote through
//! libtiff (MH big-endian at standard resolution, MMR `FillOrder` 2 in cm, MR) must all read, and
//! each page prepared for sending must decode to exactly the rows Pillow reads from the source.
//!
//! Writing: three received pages are collected and written as `tiff/written.tif`, which
//! `tools/fax-fixtures/check_written.py` checked with Pillow and ImageMagick. The test holds the
//! writer to that file byte for byte, so the third-party check stays valid until the file is
//! written again (set `SIPHON_RTP_FAX_WRITE_FIXTURES=1`, then run the script on it).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;

use common::raster::{check_rows, fixture, fnv1a64, source_digests};
use siphon_rtp_fax::t30::{Coding, Negotiated, SignallingRate};
use siphon_rtp_fax::t4::PageDecoder;
use siphon_rtp_fax::tiff::{Document, PageCollector, PagePreparer, TiffWriter};
use siphon_rtp_fax::Syntax;

const WIDTH: u16 = 1728;

fn negotiated(coding: Coding, fine: bool, minimum_scan_line_ms: u8) -> Negotiated {
    Negotiated {
        rate: SignallingRate::V17At14400,
        fine,
        coding,
        ecm_frame_size: (coding == Coding::Mmr).then_some(256),
        recording_length: 0,
        minimum_scan_line_ms,
        remote_ident: None,
    }
}

fn decode(coding: Coding, data: &[u8]) -> Vec<Vec<u8>> {
    let mut decoder = PageDecoder::new(coding, WIDTH).unwrap();
    let mut rows = Vec::new();
    decoder
        .push(data, &mut |row| rows.push(row.to_vec()))
        .unwrap();
    let stats = decoder.finish(&mut |row| rows.push(row.to_vec())).unwrap();
    assert_eq!(stats.bad_lines, 0);
    assert!(stats.terminated);
    rows
}

/// A file to read, how its pages are coded, and the source rows each page holds.
struct Case {
    path: &'static str,
    coding: Coding,
    fine: bool,
    fill_order_reversed: bool,
    pages: Vec<Vec<u64>>,
}

fn cases() -> Vec<Case> {
    let source = source_digests();
    let crop = vec![source[0][1700..2200].to_vec()];
    let spandsp = |path| Case {
        path,
        coding: Coding::Mr,
        fine: true,
        fill_order_reversed: true,
        pages: source.clone(),
    };
    vec![
        Case {
            path: "t38/source.tif",
            coding: Coding::Mmr,
            fine: true,
            fill_order_reversed: false,
            pages: source.clone(),
        },
        spandsp("t38/v2-no-ecm/received.tif"),
        spandsp("t38/v2-ecm/received.tif"),
        spandsp("t38/v2-ecm-mh/received.tif"),
        Case {
            path: "tiff/mh-be.tif",
            coding: Coding::Mh,
            fine: false,
            fill_order_reversed: false,
            pages: crop.clone(),
        },
        Case {
            path: "tiff/mmr-lsb-cm.tif",
            coding: Coding::Mmr,
            fine: true,
            fill_order_reversed: true,
            pages: crop.clone(),
        },
        Case {
            path: "tiff/mr.tif",
            coding: Coding::Mr,
            fine: true,
            fill_order_reversed: false,
            pages: crop,
        },
    ]
}

#[test]
fn files_written_by_libtiff_and_spandsp_read_and_send_as_pillows_rows() {
    let mut preparer = PagePreparer::new().unwrap();
    let mut out = Vec::new();
    for case in cases() {
        let data = fs::read(fixture(case.path)).unwrap();
        let document = Document::parse(&data).unwrap();
        assert_eq!(document.pages().len(), case.pages.len(), "{}", case.path);
        for (page, digests) in document.pages().iter().zip(&case.pages) {
            let what = format!("{} page {}", case.path, page.number);
            assert_eq!(page.coding, case.coding, "{what}");
            assert_eq!(page.fine, case.fine, "{what}");
            assert_eq!(page.fill_order_reversed, case.fill_order_reversed, "{what}");
            assert_eq!(page.lines as usize, digests.len(), "{what}");
            // Into each coding at the page's own resolution, with fill where there is no ECM.
            for coding in [Coding::Mh, Coding::Mr, Coding::Mmr] {
                let prepared = preparer
                    .prepare(
                        &document,
                        page,
                        &negotiated(coding, page.fine, 10),
                        &mut out,
                    )
                    .unwrap();
                assert_eq!(prepared.lines, page.lines);
                check_rows(
                    &format!("{what} as {coding:?}"),
                    &decode(coding, &out),
                    digests,
                );
            }
        }
    }
}

#[test]
fn a_fine_file_to_a_standard_receiver_sends_every_second_source_row() {
    let data = fs::read(fixture("t38/source.tif")).unwrap();
    let document = Document::parse(&data).unwrap();
    let mut preparer = PagePreparer::new().unwrap();
    let mut out = Vec::new();
    let page = &document.pages()[0];
    let prepared = preparer
        .prepare(&document, page, &negotiated(Coding::Mh, false, 0), &mut out)
        .unwrap();
    assert_eq!(prepared.lines, 1100);
    let every_second: Vec<u64> = source_digests()[0].iter().step_by(2).copied().collect();
    check_rows("standard", &decode(Coding::Mh, &out), &every_second);
}

/// Three received pages written as a file: clean MR without ECM, clean MMR under ECM, and MH with
/// damaged lines.
fn written_file() -> Vec<u8> {
    let no_ecm = common::sender_non_ecm_signals(&common::read_log("v2-no-ecm"), Syntax::Syntax2002);
    let ecm = common::sender_pages(&common::read_log("v2-ecm"), Syntax::Syntax2002);
    let mut damaged =
        common::sender_pages(&common::read_log("v2-ecm-mh"), Syntax::Syntax2002).swap_remove(0);
    // Ones across two octets in the lower half of the page: a few lines do not decode.
    let at = damaged.len() * 3 / 4;
    damaged[at] = 0xff;
    damaged[at + 1] = 0xff;
    let received: [(Coding, &[u8]); 3] = [
        (Coding::Mr, &no_ecm[1]),
        (Coding::Mmr, &ecm[1]),
        (Coding::Mh, &damaged),
    ];
    let mut collector = PageCollector::new(WIDTH).unwrap();
    let mut file = Vec::new();
    let mut writer = TiffWriter::new(&mut file);
    for (coding, data) in received {
        collector.start(coding, true);
        for piece in data.chunks(300) {
            collector.push(piece).unwrap();
        }
        let collected = collector.finish().unwrap();
        writer.add_page(&mut file, &collected.page).unwrap();
    }
    file
}

#[test]
fn the_writer_makes_exactly_the_file_pillow_and_imagemagick_checked() {
    let ours = written_file();
    let path = fixture("tiff/written.tif");
    if std::env::var_os("SIPHON_RTP_FAX_WRITE_FIXTURES").is_some() {
        fs::write(&path, &ours).unwrap();
    }
    let checked = fs::read(&path).unwrap();
    assert!(
        ours == checked,
        "the writer's output changed: write it again and check it"
    );
}

#[test]
fn the_written_file_reads_back_with_its_pages_as_received() {
    let file = written_file();
    let document = Document::parse(&file).unwrap();
    let pages = document.pages();
    assert_eq!(pages.len(), 3);
    assert_eq!(
        pages.iter().map(|page| page.coding).collect::<Vec<_>>(),
        [Coding::Mr, Coding::Mmr, Coding::Mh]
    );
    let source = source_digests();
    let no_ecm = common::sender_non_ecm_signals(&common::read_log("v2-no-ecm"), Syntax::Syntax2002);
    let ecm = common::sender_pages(&common::read_log("v2-ecm"), Syntax::Syntax2002);
    // The clean pages are stored as they arrived.
    assert_eq!(document.strip(&pages[0]), no_ecm[1].as_slice());
    assert_eq!(document.strip(&pages[1]), ecm[1].as_slice());
    check_rows(
        "page 1",
        &decode(Coding::Mr, document.strip(&pages[0])),
        &source[0],
    );
    check_rows(
        "page 2",
        &decode(Coding::Mmr, document.strip(&pages[1])),
        &source[1],
    );
    // The repaired page decodes cleanly; only rows standing in for bad lines differ from the
    // source, and each of those repeats the row above.
    let rows = decode(Coding::Mh, document.strip(&pages[2]));
    assert_eq!(rows.len(), source[0].len());
    let differing: Vec<usize> = (0..rows.len())
        .filter(|&row| fnv1a64(&rows[row]) != source[0][row])
        .collect();
    assert!(!differing.is_empty());
    for &row in &differing {
        assert_eq!(rows[row], rows[row - 1], "row {row}");
    }
}
