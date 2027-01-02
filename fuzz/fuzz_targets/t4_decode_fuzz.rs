#![no_main]

//! T.4/T.6 page data off the line: MH, MR or MMR from a hostile sender, in arbitrary pieces. The
//! decoder must never panic, hand out only rows of the page width, keep its counts consistent and
//! its input buffer bounded. Whatever rows it hands out, the encoder's coding of them must decode
//! back to the same rows (a differential check of the two directions on arbitrary content).

use libfuzzer_sys::fuzz_target;
use siphon_rtp_fax::t30::Coding;
use siphon_rtp_fax::t4::{EncoderConfig, PageDecoder, PageEncoder, MAX_PAGE_LINES};

fuzz_target!(|data: &[u8]| {
    let Some((&control, stream)) = data.split_first() else {
        return;
    };
    let coding = match control % 3 {
        0 => Coding::Mh,
        1 => Coding::Mr,
        _ => Coding::Mmr,
    };
    let width: u16 = if control & 0x04 == 0 { 16 } else { 1728 };
    let chunk = usize::from(control >> 3) + 1;

    let mut decoder = PageDecoder::new(coding, width).expect("valid width");
    let mut rows: Vec<Vec<u8>> = Vec::new();
    let mut keep = |row: &[u8]| {
        assert_eq!(row.len(), usize::from(width / 8));
        if rows.len() < 64 {
            rows.push(row.to_vec());
        }
    };
    let mut failed = false;
    for piece in stream.chunks(chunk) {
        if decoder.push(piece, &mut keep).is_err() {
            failed = true;
            break;
        }
    }
    let stats = match decoder.finish(&mut keep) {
        Ok(stats) => stats,
        Err(_) => {
            failed = true;
            decoder.stats()
        }
    };
    assert!(stats.bad_lines <= stats.lines);
    assert!(stats.longest_bad_run <= stats.bad_lines);
    assert!(stats.lines <= MAX_PAGE_LINES);
    if coding == Coding::Mmr {
        assert_eq!(stats.bad_lines, 0);
    }
    if failed || rows.is_empty() {
        return;
    }

    let mut encoder = PageEncoder::new(EncoderConfig {
        coding,
        width,
        one_dimensional_interval: 1 + control % 4,
        minimum_line_bits: u32::from(control % 5) * 20,
    })
    .expect("valid width");
    let mut coded = Vec::new();
    for row in &rows {
        encoder.encode_row(row, &mut coded).expect("row of the width");
    }
    encoder.finish_page(&mut coded);
    let mut again = PageDecoder::new(coding, width).expect("valid width");
    let mut decoded = Vec::new();
    again
        .push(&coded, &mut |row| decoded.push(row.to_vec()))
        .expect("our own coding decodes");
    let stats = again
        .finish(&mut |row| decoded.push(row.to_vec()))
        .expect("our own coding decodes");
    assert!(stats.terminated);
    assert_eq!(stats.bad_lines, 0);
    assert_eq!(decoded, rows);
});
