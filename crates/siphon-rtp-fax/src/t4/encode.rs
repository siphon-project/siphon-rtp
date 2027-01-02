//! Coding rows as T.4 MH and MR or T.6 MMR page data.

use crate::t30::{Coding, Negotiated};

use super::bits::BitWriter;
use super::decode::find_b1;
use super::line::{row_to_line, Line};
use super::tables::{
    Code, BLACK_MAKE_UP, BLACK_TERMINATING, EOL, EXTENDED_MAKE_UP, HORIZONTAL, PASS, VERTICAL_0,
    VERTICAL_LEFT_1, VERTICAL_LEFT_2, VERTICAL_LEFT_3, VERTICAL_RIGHT_1, VERTICAL_RIGHT_2,
    VERTICAL_RIGHT_3, WHITE_MAKE_UP, WHITE_TERMINATING,
};
use super::{check_width, T4Error};

/// How pages are to be coded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncoderConfig {
    /// The coding.
    pub coding: Coding,
    /// Pels per line: a multiple of 8, at most [`super::MAX_WIDTH`].
    pub width: u16,
    /// MR only: every this many lines one is coded one-dimensionally, the parameter K of T.4
    /// §4.2.1.1 (2 at 3.85 lines/mm, 4 at 7.7).
    pub one_dimensional_interval: u8,
    /// MH and MR: the fewest bits a coded line, its fill and the EOL after it take, so that it
    /// lasts the receiver's minimum scan line time (T.4 §4.1.3). 0 for none, as under ECM.
    pub minimum_line_bits: u32,
}

impl EncoderConfig {
    /// The coding a session's DCS settled on, for pages `width` pels wide: K from the resolution,
    /// and fill only without ECM, from the minimum scan line time at the signalling rate.
    pub fn for_negotiation(negotiated: &Negotiated, width: u16) -> Self {
        let minimum_line_bits = if negotiated.ecm_frame_size.is_some() {
            // Under ECM a coded line is its data and EOL alone, no fill (T.4 §A.3.6.2 item 2).
            0
        } else {
            negotiated.rate.bit_rate() * u32::from(negotiated.minimum_scan_line_ms) / 1000
        };
        Self {
            coding: negotiated.coding,
            width,
            one_dimensional_interval: if negotiated.fine { 4 } else { 2 },
            minimum_line_bits,
        }
    }
}

/// Codes pages row by row into a caller's buffer.
///
/// A page is [`Self::encode_row`] for each row, then [`Self::finish_page`], which writes RTC (MH,
/// MR) or EOFB (MMR) and pads the last octet; the encoder is then ready for the next page.
#[derive(Debug)]
pub struct PageEncoder {
    config: EncoderConfig,
    writer: BitWriter,
    /// Bits written in the page so far.
    written: u64,
    /// Bits of the current line's data (MH, MR), for its fill.
    line_start: u64,
    /// Lines coded in the page so far.
    lines: u32,
    reference: Line,
    current: Line,
}

impl PageEncoder {
    /// An encoder for `config`.
    ///
    /// # Errors
    /// [`T4Error::Width`] for a width no T.4 page has.
    pub fn new(config: EncoderConfig) -> Result<Self, T4Error> {
        check_width(config.width)?;
        let mut encoder = Self {
            config: EncoderConfig {
                one_dimensional_interval: config.one_dimensional_interval.max(1),
                ..config
            },
            writer: BitWriter::default(),
            written: 0,
            line_start: 0,
            lines: 0,
            reference: Line::new(),
            current: Line::new(),
        };
        encoder.start_page();
        Ok(encoder)
    }

    /// The configuration in use.
    pub fn config(&self) -> EncoderConfig {
        self.config
    }

    fn start_page(&mut self) {
        self.writer = BitWriter::default();
        self.written = 0;
        self.line_start = 0;
        self.lines = 0;
        // The line above the first is an imaginary white line (T.6 §2.2.1); in MH and MR the
        // first line is one-dimensional anyway (T.4 §4.2.2).
        self.reference.clear(self.config.width);
        self.reference.seal(self.config.width);
    }

    fn put(&mut self, code: Code, out: &mut Vec<u8>) {
        self.writer
            .put(u32::from(code.bits), u32::from(code.length), out);
        self.written += u64::from(code.length);
    }

    fn put_bits(&mut self, bits: u32, length: u32, out: &mut Vec<u8>) {
        self.writer.put(bits, length, out);
        self.written += u64::from(length);
    }

    /// Ends the line coded since `line_start` with its fill and an EOL (T.4 §4.1.2, §4.1.3),
    /// followed in MR by the tag bit of the line to come (§4.2.2).
    fn end_line(&mut self, next_one_dimensional: bool, out: &mut Vec<u8>) {
        let tag = u32::from(self.config.coding == Coding::Mr);
        // The total coded scan line is data, fill and EOL, plus the tag bit in MR (T.4 clause 3,
        // §4.1.3, §4.2.3).
        let used = self.written - self.line_start + u64::from(EOL.length) + u64::from(tag);
        let fill = u64::from(self.config.minimum_line_bits).saturating_sub(used);
        self.writer.zeros(fill as usize, out);
        self.written += fill;
        self.put(EOL, out);
        if tag == 1 {
            self.put_bits(u32::from(next_one_dimensional), 1, out);
        }
    }

    /// Codes one row, packed most significant bit first with 1 for black, `width / 8` octets.
    ///
    /// # Errors
    /// [`T4Error::RowLength`] for a row of another length, and [`T4Error::TooManyLines`] past
    /// [`super::MAX_PAGE_LINES`].
    pub fn encode_row(&mut self, row: &[u8], out: &mut Vec<u8>) -> Result<(), T4Error> {
        let expected = usize::from(self.config.width / 8);
        if row.len() != expected {
            return Err(T4Error::RowLength {
                expected,
                got: row.len(),
            });
        }
        if self.lines >= super::MAX_PAGE_LINES {
            return Err(T4Error::TooManyLines);
        }
        row_to_line(row, self.config.width, &mut self.current);
        let one_dimensional = match self.config.coding {
            Coding::Mh => true,
            Coding::Mr => self
                .lines
                .is_multiple_of(u32::from(self.config.one_dimensional_interval)),
            Coding::Mmr => false,
        };
        if self.config.coding != Coding::Mmr {
            if self.lines == 0 {
                // The EOL that starts the page (T.4 §4.1.2) has no line before it to fill.
                self.put(EOL, out);
                if self.config.coding == Coding::Mr {
                    self.put_bits(1, 1, out);
                }
            } else {
                self.end_line(one_dimensional, out);
            }
            self.line_start = self.written;
        }
        if one_dimensional {
            self.encode_one_dimensional(out);
        } else {
            self.encode_two_dimensional(out);
        }
        std::mem::swap(&mut self.reference, &mut self.current);
        self.lines += 1;
        Ok(())
    }

    /// Ends the page: RTC after MH or MR data (six EOLs, the first ending the last line, T.4
    /// §4.1.4 and §4.2.4), EOFB after MMR (T.6 §2.4.1.1), and zeros to the end of the octet.
    pub fn finish_page(&mut self, out: &mut Vec<u8>) {
        match self.config.coding {
            Coding::Mh | Coding::Mr => {
                if self.lines > 0 {
                    self.end_line(true, out);
                } else {
                    self.put(EOL, out);
                    if self.config.coding == Coding::Mr {
                        self.put_bits(1, 1, out);
                    }
                }
                for _ in 1..6 {
                    self.put(EOL, out);
                    if self.config.coding == Coding::Mr {
                        self.put_bits(1, 1, out);
                    }
                }
            }
            Coding::Mmr => {
                self.put(EOL, out);
                self.put(EOL, out);
            }
        }
        self.writer.flush(out);
        self.start_page();
    }

    /// One run of `black` or white: make-up codes, then a terminating code (T.4 §4.1.1, Table 3b
    /// note for runs of 2624 pels and more).
    fn run(&mut self, black: bool, mut run: u32, out: &mut Vec<u8>) {
        let (terminating, make_up) = if black {
            (&BLACK_TERMINATING, &BLACK_MAKE_UP)
        } else {
            (&WHITE_TERMINATING, &WHITE_MAKE_UP)
        };
        while run >= 2624 {
            self.put(EXTENDED_MAKE_UP[12], out);
            run -= 2560;
        }
        if run >= 64 {
            let multiple = run / 64;
            let code = if multiple <= 27 {
                make_up[multiple as usize - 1]
            } else {
                EXTENDED_MAKE_UP[multiple as usize - 28]
            };
            self.put(code, out);
            run %= 64;
        }
        self.put(terminating[run as usize], out);
    }

    fn encode_one_dimensional(&mut self, out: &mut Vec<u8>) {
        let width = u32::from(self.config.width);
        let mut position = 0u32;
        let mut black = false;
        for index in 0..self.current.changes().len() {
            let change = u32::from(self.current.changes()[index]);
            self.run(black, change - position, out);
            position = change;
            black = !black;
        }
        self.run(black, width - position, out);
    }

    /// The coding procedure of T.4 §4.2.1.3.3 and Figure 7 (T.6 §2.2.4 for MMR): pass mode when b2
    /// is left of a1, vertical mode when a1 is within 3 pels of b1, horizontal mode otherwise.
    fn encode_two_dimensional(&mut self, out: &mut Vec<u8>) {
        let width = i32::from(self.config.width);
        let mut a0: i32 = -1;
        let mut black = false;
        let mut search = 0usize;
        // Index of a1 on the coding line.
        let mut next = 0usize;
        while a0 < width {
            let current = self.current.sealed();
            let reference = self.reference.sealed();
            let a1 = i32::from(current[next]);
            let b1_index = find_b1(reference, search, a0, black);
            let b1 = i32::from(reference[b1_index]);
            let b2 = i32::from(reference[b1_index + 1]);
            if b2 < a1 {
                self.put(PASS, out);
                a0 = b2;
                search = b1_index;
            } else if (a1 - b1).abs() <= 3 {
                let code = match a1 - b1 {
                    -3 => VERTICAL_LEFT_3,
                    -2 => VERTICAL_LEFT_2,
                    -1 => VERTICAL_LEFT_1,
                    0 => VERTICAL_0,
                    1 => VERTICAL_RIGHT_1,
                    2 => VERTICAL_RIGHT_2,
                    _ => VERTICAL_RIGHT_3,
                };
                self.put(code, out);
                a0 = a1;
                black = !black;
                next += 1;
                search = b1_index.saturating_sub(1);
            } else {
                let a2 = i32::from(current[next + 1]);
                let start = a0.max(0);
                self.put(HORIZONTAL, out);
                self.run(black, (a1 - start) as u32, out);
                self.run(!black, (a2 - a1) as u32, out);
                a0 = a2;
                next += 2;
                search = b1_index;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::super::decode::PageDecoder;
    use super::*;
    use crate::t30::SignallingRate;

    fn bits(data: &[u8]) -> String {
        data.iter().map(|octet| format!("{octet:08b}")).collect()
    }

    fn config(coding: Coding, width: u16) -> EncoderConfig {
        EncoderConfig {
            coding,
            width,
            one_dimensional_interval: 2,
            minimum_line_bits: 0,
        }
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

    fn decode(coding: Coding, width: u16, data: &[u8]) -> Vec<Vec<u8>> {
        let mut decoder = PageDecoder::new(coding, width).unwrap();
        let mut rows = Vec::new();
        decoder
            .push(data, &mut |row| rows.push(row.to_vec()))
            .unwrap();
        let stats = decoder.finish(&mut |row| rows.push(row.to_vec())).unwrap();
        assert!(stats.terminated);
        assert_eq!(stats.bad_lines, 0);
        rows
    }

    #[test]
    fn mh_codes_runs_between_eols_and_ends_with_rtc() {
        // White 4 (1011), black 4 (011), white 8 (10011).
        let data = encode(config(Coding::Mh, 16), &[vec![0x0f, 0x00]]);
        let expected = format!(
            "{}{}{}",
            "000000000001",
            "1011 011 10011".replace(' ', ""),
            "000000000001".repeat(6)
        );
        assert_eq!(&bits(&data)[..expected.len()], expected);
        assert!(bits(&data)[expected.len()..].chars().all(|bit| bit == '0'));
    }

    #[test]
    fn mr_tags_every_kth_line_one_dimensional() {
        let rows = vec![vec![0x0f, 0x00]; 3];
        let data = encode(config(Coding::Mr, 16), &rows);
        // Line 1: EOL 1, MH. Line 2: EOL 0, three V0. Line 3: EOL 1, MH. RTC with tags 1.
        let expected = [
            "000000000001",
            "1",
            "101101110011",
            "000000000001",
            "0",
            "111",
            "000000000001",
            "1",
            "101101110011",
        ]
        .concat()
        .replace(' ', "");
        assert_eq!(&bits(&data)[..expected.len()], expected);
        assert_eq!(
            &bits(&data)[expected.len()..expected.len() + 78],
            "0000000000011".repeat(6)
        );
    }

    #[test]
    fn mmr_codes_two_dimensionally_from_the_first_line_and_ends_with_eofb() {
        // Against all white: b1 = b2 = 16, so H white 4 black 4, then V0 at the width.
        let data = encode(
            config(Coding::Mmr, 16),
            &[vec![0x0f, 0x00], vec![0x0f, 0x00]],
        );
        let expected = [
            "001",
            "1011",
            "011",
            "1",
            "111",
            "000000000001",
            "000000000001",
        ]
        .concat();
        assert_eq!(&bits(&data)[..expected.len()], expected);
    }

    #[test]
    fn pass_mode_is_used_when_b2_is_left_of_a1() {
        // Reference: black 4..9. Coding line: black 12..16. b1 4, b2 9, a1 12: pass, then H.
        let data = encode(
            config(Coding::Mmr, 16),
            &[vec![0x0f, 0x80], vec![0x00, 0x0f]],
        );
        // Line 1 against all white: H white 4 (1011) black 5 (0011), V0 at the width. Line 2: pass
        // (a0 to 9), then b1 is the width, 4 from a1 = 12: H white 3 (1000) black 4 (011).
        let expected = ["001 1011 0011 1", "0001 001 1000 011", "000000000001"]
            .concat()
            .replace(' ', "");
        assert_eq!(&bits(&data)[..expected.len()], expected);
        let rows = decode(Coding::Mmr, 16, &data);
        assert_eq!(rows, vec![vec![0x0f, 0x80], vec![0x00, 0x0f]]);
    }

    #[test]
    fn fill_pads_each_line_to_the_minimum_bits() {
        let config = EncoderConfig {
            minimum_line_bits: 48,
            ..config(Coding::Mh, 16)
        };
        let data = encode(config, &[vec![0x0f, 0x00], vec![0x0f, 0x00]]);
        let text = bits(&data);
        // First EOL, then 12 data bits + 24 fill + 12 EOL = 48, twice.
        let line = format!("{}{}{}", "101101110011", "0".repeat(24), "000000000001");
        assert!(
            text.starts_with(&format!("000000000001{line}{line}")),
            "{text}"
        );
    }

    #[test]
    fn mr_fill_goes_before_the_eol_and_its_tag() {
        let config = EncoderConfig {
            minimum_line_bits: 48,
            ..config(Coding::Mr, 16)
        };
        let data = encode(config, &[vec![0x0f, 0x00], vec![0x0f, 0x00]]);
        let text = bits(&data);
        // Line 1 (1D): 12 data bits + 23 fill + EOL + tag 0 = 48 (the tag counts, T.4 clause 3);
        // then line 2 (2D): three V0.
        let expected = format!(
            "0000000000011{}{}0000000000010111",
            "101101110011",
            "0".repeat(23)
        );
        assert!(text.starts_with(&expected), "{text}");
    }

    #[test]
    fn long_runs_use_extended_make_up_codes() {
        // 4864 white pels: 2560 + make-up 2304 + terminating 0.
        let row = vec![0u8; 608];
        let data = encode(config(Coding::Mh, 4864), std::slice::from_ref(&row));
        let expected = ["000000000001", "000000011111", "000000010111", "00110101"].concat();
        assert_eq!(&bits(&data)[..expected.len()], expected);
        assert_eq!(decode(Coding::Mh, 4864, &data), vec![row]);
    }

    #[test]
    fn wrong_row_lengths_are_refused() {
        let mut encoder = PageEncoder::new(config(Coding::Mh, 16)).unwrap();
        let mut out = Vec::new();
        assert_eq!(
            encoder.encode_row(&[0], &mut out),
            Err(T4Error::RowLength {
                expected: 2,
                got: 1
            })
        );
        assert!(PageEncoder::new(config(Coding::Mh, 12)).is_err());
    }

    #[test]
    fn an_empty_page_is_rtc_alone() {
        let data = encode(config(Coding::Mh, 16), &[]);
        assert_eq!(&bits(&data)[..72], "000000000001".repeat(6));
    }

    #[test]
    fn the_negotiation_sets_k_and_fill() {
        let mut negotiated = Negotiated {
            rate: SignallingRate::V29At9600,
            fine: true,
            coding: Coding::Mr,
            ecm_frame_size: None,
            recording_length: 0,
            minimum_scan_line_ms: 20,
            remote_ident: None,
        };
        let config = EncoderConfig::for_negotiation(&negotiated, 1728);
        assert_eq!(config.one_dimensional_interval, 4);
        assert_eq!(config.minimum_line_bits, 192);
        negotiated.fine = false;
        negotiated.ecm_frame_size = Some(256);
        let config = EncoderConfig::for_negotiation(&negotiated, 1728);
        assert_eq!(config.one_dimensional_interval, 2);
        assert_eq!(config.minimum_line_bits, 0);
    }

    /// Rows from a fixed generator: runs of every length, both colours at the edges.
    fn pseudo_random_rows(width: u16, count: usize, seed: u32) -> Vec<Vec<u8>> {
        let mut state = seed;
        let mut next = move || {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345) & 0x7fff_ffff;
            state >> 8
        };
        (0..count)
            .map(|_| {
                let mut row = vec![0u8; usize::from(width / 8)];
                let mut position = 0usize;
                let mut black = next() % 2 == 0;
                while position < usize::from(width) {
                    let run = 1 + (next() as usize % if next() % 4 == 0 { 300 } else { 6 });
                    let end = (position + run).min(usize::from(width));
                    if black {
                        for pel in position..end {
                            row[pel / 8] |= 0x80 >> (pel % 8);
                        }
                    }
                    position = end;
                    black = !black;
                }
                row
            })
            .collect()
    }

    #[test]
    fn every_coding_decodes_back_to_the_rows() {
        // Not the oracle (that is the fixture tests against spandsp and libtiff), but a wide net
        // for the mode choice: runs at every distance from the reference line's changes.
        for width in [8, 16, 1728, 2048] {
            let rows = pseudo_random_rows(width, 60, u32::from(width));
            for coding in [Coding::Mh, Coding::Mr, Coding::Mmr] {
                let data = encode(config(coding, width), &rows);
                assert_eq!(
                    decode(coding, width, &data),
                    rows,
                    "{coding:?} width {width}"
                );
            }
        }
    }

    #[test]
    fn the_encoder_starts_each_page_afresh() {
        let rows = pseudo_random_rows(1728, 5, 7);
        let mut encoder = PageEncoder::new(config(Coding::Mr, 1728)).unwrap();
        let mut first = Vec::new();
        for row in &rows {
            encoder.encode_row(row, &mut first).unwrap();
        }
        encoder.finish_page(&mut first);
        let mut second = Vec::new();
        for row in &rows {
            encoder.encode_row(row, &mut second).unwrap();
        }
        encoder.finish_page(&mut second);
        assert_eq!(first, second);
    }
}
