//! The T.4/T.6 codec against independent coders of the same two pages.
//!
//! `source.tif` holds the fixture pages coded MMR by libtiff; in the fixture sessions spandsp coded
//! them again for its receiver: MR without ECM (`v2-no-ecm`), MMR under ECM (`v2-ecm`) and MH under
//! ECM (`v2-ecm-mh`). Pillow decoded `source.tif` into `source-rows.txt` (a digest per row, see
//! `tools/fax-fixtures/raster_digest.py`).
//!
//! The decoder must turn every one of those streams into exactly Pillow's rows, with no bad line
//! and the page's RTC or EOFB seen. The encoder, given those rows, must code them as spandsp and
//! libtiff did, bit for bit: the T.4 and T.6 coding procedures leave no choice of code for a
//! given row and reference, so only fill (zeros before an EOL, T.4 §4.1.3) and what follows the
//! end of the page may differ, and both are normalised away before comparing. (spandsp's non-ECM
//! pages carry two 1 bits after RTC; nothing reads past RTC.)
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;
use std::path::PathBuf;

use siphon_rtp_fax::t30::Coding;
use siphon_rtp_fax::t4::{EncoderConfig, PageDecoder, PageEncoder};
use siphon_rtp_fax::Syntax;

const WIDTH: u16 = 1728;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/t38")
        .join(name)
}

/// FNV-1a 64, as `raster_digest.py` computes it.
fn fnv1a64(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325, |digest, &octet| {
        (digest ^ u64::from(octet)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// Pillow's digest of every row of each page.
fn source_digests() -> Vec<Vec<u64>> {
    let mut pages: Vec<Vec<u64>> = Vec::new();
    for line in fs::read_to_string(fixture("source-rows.txt"))
        .unwrap()
        .lines()
    {
        let fields: Vec<&str> = line.split(' ').collect();
        let page: usize = fields[0].parse().unwrap();
        let first: usize = fields[1].parse().unwrap();
        let last: usize = fields[2].parse().unwrap();
        let digest = u64::from_str_radix(fields[3], 16).unwrap();
        if pages.len() < page {
            pages.resize(page, Vec::new());
        }
        assert_eq!(pages[page - 1].len(), first);
        pages[page - 1].extend(std::iter::repeat_n(digest, last - first + 1));
    }
    pages
}

/// Decodes one page, fed in pieces of `chunk` octets the way it arrives off the line.
fn decode(
    coding: Coding,
    data: &[u8],
    chunk: usize,
) -> (Vec<Vec<u8>>, siphon_rtp_fax::t4::PageStats) {
    let mut decoder = PageDecoder::new(coding, WIDTH).unwrap();
    let mut rows = Vec::new();
    for piece in data.chunks(chunk) {
        decoder
            .push(piece, &mut |row| rows.push(row.to_vec()))
            .unwrap();
    }
    let stats = decoder.finish(&mut |row| rows.push(row.to_vec())).unwrap();
    (rows, stats)
}

fn check_rows(what: &str, rows: &[Vec<u8>], digests: &[u64]) {
    assert_eq!(rows.len(), digests.len(), "{what}: lines");
    for (index, (row, &digest)) in rows.iter().zip(digests).enumerate() {
        assert_eq!(fnv1a64(row), digest, "{what}: row {index}");
    }
}

/// The bits of `data` up to the end of its RTC or EOFB, with every run of 11 or more zeros before a
/// 1 cut to 11: fill removed, every EOL in its shortest form.
fn without_fill(data: &[u8], coding: Coding) -> Vec<bool> {
    up_to_terminator(normalised(data), coding)
}

/// `bits` cut after the page's terminator, six EOLs (with their tag bits in MR) or EOFB. An EOL
/// never occurs inside line data (T.4 §4.1.2), so the first terminator ends the page.
fn up_to_terminator(mut bits: Vec<bool>, coding: Coding) -> Vec<bool> {
    let eol: Vec<bool> = "000000000001".chars().map(|bit| bit == '1').collect();
    let mut terminator = Vec::new();
    let (eols, tag) = match coding {
        Coding::Mh => (6, false),
        Coding::Mr => (6, true),
        Coding::Mmr => (2, false),
    };
    for _ in 0..eols {
        terminator.extend_from_slice(&eol);
        if tag {
            terminator.push(true);
        }
    }
    let end = bits
        .windows(terminator.len())
        .position(|window| window == terminator.as_slice())
        .expect("a page ends with its terminator");
    bits.truncate(end + terminator.len());
    bits
}

fn normalised(data: &[u8]) -> Vec<bool> {
    let mut bits = Vec::with_capacity(data.len() * 8);
    let mut zeros = 0usize;
    for index in 0..data.len() * 8 {
        if data[index / 8] & (0x80 >> (index % 8)) == 0 {
            zeros += 1;
        } else {
            bits.extend(std::iter::repeat_n(false, zeros.min(11)));
            bits.push(true);
            zeros = 0;
        }
    }
    bits
}

fn encode(config: EncoderConfig, rows: &[Vec<u8>]) -> Vec<u8> {
    let mut encoder = PageEncoder::new(config).unwrap();
    let mut out = Vec::new();
    for row in rows {
        encoder.encode_row(row, &mut out).unwrap();
    }
    encoder.finish_page(&mut out);
    out
}

fn config(coding: Coding) -> EncoderConfig {
    EncoderConfig {
        coding,
        width: WIDTH,
        // The pages are fine (7.7 lines/mm): K = 4 (T.4 §4.2.1.3.1).
        one_dimensional_interval: 4,
        minimum_line_bits: 0,
    }
}

/// Every page of a case, and how it was coded.
struct Stream {
    what: String,
    coding: Coding,
    pages: Vec<Vec<u8>>,
}

fn streams() -> Vec<Stream> {
    let packets = common::read_log("v2-no-ecm");
    // The first non-ECM signal is the training check, the rest are the pages.
    let non_ecm = common::sender_non_ecm_signals(&packets, Syntax::Syntax2002);
    vec![
        Stream {
            what: "libtiff MMR (source.tif)".into(),
            coding: Coding::Mmr,
            pages: common::tiff::strips(&fs::read(fixture("source.tif")).unwrap()),
        },
        Stream {
            what: "spandsp MR without ECM (v2-no-ecm)".into(),
            coding: Coding::Mr,
            pages: non_ecm[1..].to_vec(),
        },
        Stream {
            what: "spandsp MMR under ECM (v2-ecm)".into(),
            coding: Coding::Mmr,
            pages: common::sender_pages(&common::read_log("v2-ecm"), Syntax::Syntax2002),
        },
        Stream {
            what: "spandsp MH under ECM (v2-ecm-mh)".into(),
            coding: Coding::Mh,
            pages: common::sender_pages(&common::read_log("v2-ecm-mh"), Syntax::Syntax2002),
        },
    ]
}

#[test]
fn every_independent_coding_of_the_pages_decodes_to_pillows_rows() {
    let digests = source_digests();
    assert_eq!(digests.len(), 2);
    for stream in streams() {
        assert_eq!(stream.pages.len(), 2, "{}: pages", stream.what);
        for (page, data) in stream.pages.iter().enumerate() {
            let what = format!("{} page {}", stream.what, page + 1);
            let (rows, stats) = decode(stream.coding, data, 54);
            check_rows(&what, &rows, &digests[page]);
            assert_eq!(stats.bad_lines, 0, "{what}");
            assert!(stats.terminated, "{what}: RTC or EOFB");
        }
    }
}

#[test]
fn the_decoder_gives_the_same_rows_whatever_the_pieces() {
    let digests = source_digests();
    for stream in streams() {
        let data = &stream.pages[0];
        for chunk in [1, 7, 256, data.len()] {
            let (rows, stats) = decode(stream.coding, data, chunk);
            check_rows(
                &format!("{} in pieces of {chunk}", stream.what),
                &rows,
                &digests[0],
            );
            assert_eq!(stats.bad_lines, 0);
        }
    }
}

#[test]
fn the_encoder_codes_the_pages_bit_for_bit_as_spandsp_and_libtiff_did() {
    for stream in streams() {
        for (page, theirs) in stream.pages.iter().enumerate() {
            let what = format!("{} page {}", stream.what, page + 1);
            let (rows, _) = decode(stream.coding, theirs, theirs.len());
            let ours = encode(config(stream.coding), &rows);
            let ours_bits = without_fill(&ours, stream.coding);
            let theirs_bits = without_fill(theirs, stream.coding);
            if let Some(first) = ours_bits.iter().zip(&theirs_bits).position(|(a, b)| a != b) {
                panic!("{what}: first difference at normalised bit {first}");
            }
            let tail = |bits: &[bool]| -> String {
                bits[bits.len().saturating_sub(120)..]
                    .iter()
                    .map(|&bit| if bit { '1' } else { '0' })
                    .collect()
            };
            assert_eq!(
                ours_bits.len(),
                theirs_bits.len(),
                "{what}: length\nours   {}\ntheirs {}",
                tail(&ours_bits),
                tail(&theirs_bits)
            );
        }
    }
}

/// The bits of `data` from its first EOL to the end of its terminator, as sent: nothing normalised.
fn raw_page(data: &[u8], coding: Coding) -> Vec<bool> {
    let bits: Vec<bool> = (0..data.len() * 8)
        .map(|index| data[index / 8] & (0x80 >> (index % 8)) != 0)
        .collect();
    let first_one = bits.iter().position(|&bit| bit).unwrap();
    up_to_terminator(bits[first_one - 11..].to_vec(), coding)
}

#[test]
fn without_a_minimum_scan_line_time_the_mr_page_is_bit_for_bit_spandsps_fill_and_all() {
    // v2-no-ecm's DCS: 14 400 bit/s, minimum scan line time code 111 (0 ms, T.30 Table 2 bits 21
    // to 23): no fill is due, so none is normalised away. Only the zero octet spandsp sends ahead
    // of the first EOL is left out.
    let packets = common::read_log("v2-no-ecm");
    let pages = common::sender_non_ecm_signals(&packets, Syntax::Syntax2002);
    for (page, theirs) in pages[1..].iter().enumerate() {
        let (rows, _) = decode(Coding::Mr, theirs, theirs.len());
        let ours = encode(config(Coding::Mr), &rows);
        assert_eq!(
            raw_page(&ours, Coding::Mr),
            raw_page(theirs, Coding::Mr),
            "page {}",
            page + 1
        );
    }
}

/// Bit offsets just past each EOL of `data` (where each line's code starts, before MR's tag bit).
fn line_starts(data: &[u8]) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut zeros = 0;
    for index in 0..data.len() * 8 {
        if data[index / 8] & (0x80 >> (index % 8)) == 0 {
            zeros += 1;
        } else {
            if zeros >= 11 {
                starts.push(index + 1);
            }
            zeros = 0;
        }
    }
    starts
}

fn flip(data: &[u8], bit: usize) -> Vec<u8> {
    let mut damaged = data.to_vec();
    damaged[bit / 8] ^= 0x80 >> (bit % 8);
    damaged
}

#[test]
fn a_damaged_mh_line_costs_that_line_alone() {
    let digests = source_digests();
    let page = &common::sender_pages(&common::read_log("v2-ecm-mh"), Syntax::Syntax2002)[0];
    let starts = line_starts(page);
    // Line 1500 is in the dot field: a code in its middle turned into another.
    let line = 1500;
    let middle = (starts[line] + starts[line + 1]) / 2;
    let (rows, stats) = decode(Coding::Mh, &flip(page, middle), 54);
    assert_eq!(stats.lines as usize, digests[0].len());
    assert_eq!(stats.bad_lines, 1);
    assert_eq!(stats.longest_bad_run, 1);
    assert!(stats.terminated);
    for (index, row) in rows.iter().enumerate() {
        let expected = if index == line {
            digests[0][line - 1]
        } else {
            digests[0][index]
        };
        assert_eq!(fnv1a64(row), expected, "row {index}");
    }
}

#[test]
fn a_damaged_mr_line_costs_the_lines_up_to_the_next_one_dimensional_line() {
    let digests = source_digests();
    let packets = common::read_log("v2-no-ecm");
    let page = &common::sender_non_ecm_signals(&packets, Syntax::Syntax2002)[1];
    let starts = line_starts(page);
    // With K = 4, line 1501 is the first 2D line after the 1D line 1500: it and the two 2D lines
    // coded against it are lost, line 1504 (1D) decodes again.
    let line = 1501;
    let middle = (starts[line] + starts[line + 1]) / 2;
    // A single flipped bit can code another valid 2D line (the mode codes are short), which no
    // decoder can tell. Ones over a whole octet cannot form an EOL, and here make the line too long.
    let mut damaged = page.to_vec();
    damaged[middle / 8] = 0xff;
    let (rows, stats) = decode(Coding::Mr, &damaged, 54);
    assert_eq!(stats.lines as usize, digests[0].len());
    assert_eq!(stats.bad_lines, 3);
    assert_eq!(stats.longest_bad_run, 3);
    for (index, row) in rows.iter().enumerate() {
        let expected = if (line..line + 3).contains(&index) {
            digests[0][line - 1]
        } else {
            digests[0][index]
        };
        assert_eq!(fnv1a64(row), expected, "row {index}");
    }
}

#[test]
fn damaged_or_cut_off_mmr_fails_the_page_cleanly() {
    let page = &common::sender_pages(&common::read_log("v2-ecm"), Syntax::Syntax2002)[0];
    let mut decoder = PageDecoder::new(Coding::Mmr, WIDTH).unwrap();
    let damaged = flip(page, page.len() * 4);
    let mut lines = 0;
    let error = damaged
        .chunks(256)
        .find_map(|block| decoder.push(block, &mut |_| lines += 1).err())
        .or_else(|| decoder.finish(&mut |_| lines += 1).err())
        .expect("damaged MMR is refused");
    assert!(
        matches!(error, siphon_rtp_fax::t4::T4Error::Corrupt { line } if line > 0 && line < 2200)
    );
    let mut decoder = PageDecoder::new(Coding::Mmr, WIDTH).unwrap();
    decoder
        .push(&page[..page.len() / 2 + 1], &mut |_| {})
        .unwrap();
    assert!(matches!(
        decoder.finish(&mut |_| {}),
        Err(siphon_rtp_fax::t4::T4Error::Corrupt { .. })
    ));
}
