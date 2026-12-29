//! Decoding of T.4 MH and MR and T.6 MMR page data into rows.
//!
//! A page arrives in pieces (non-ECM data fields, or ECM blocks), so [`PageDecoder`] is fed octets
//! as they come and hands each row to the caller as soon as it is complete. MH and MR lines end in
//! an EOL; a line that does not decode is counted bad, the previous row stands in for it, and
//! decoding picks up at the next EOL (T.4 §4.1.2), which is what copy quality is judged on. MMR has
//! no EOLs to resynchronise on and only travels under ECM, which has already corrected the data,
//! so there a coding error fails the page.

use crate::t30::Coding;

use super::bits::BitReader;
use super::line::{fill_row, push_change, Line};
use super::tables::{
    Code, BLACK_MAKE_UP, BLACK_TERMINATING, EOL, EXTENDED_MAKE_UP, HORIZONTAL, PASS, VERTICAL_0,
    VERTICAL_LEFT_1, VERTICAL_LEFT_2, VERTICAL_LEFT_3, VERTICAL_RIGHT_1, VERTICAL_RIGHT_2,
    VERTICAL_RIGHT_3, WHITE_MAKE_UP, WHITE_TERMINATING,
};
use super::{check_width, T4Error};

/// The most lines a page may have. T.30 allows unlimited length, but a page that long is a stream
/// that never sends RTC; the cap bounds the work a hostile sender can cause.
pub const MAX_PAGE_LINES: u32 = 32_768;

/// The longest coded line kept while waiting for the rest of it: a line of the widest page (4864
/// pels) alternating every pel needs about 8 KiB in MH. Anything longer is not a line.
const MAX_LINE_OCTETS: usize = 32 * 1024;

/// An EOL is at least 11 zeros and a 1 (T.4 §4.1.2): fill zeros before it make the run longer.
const EOL_ZEROS: u32 = 11;

/// RTC: six consecutive EOLs (T.4 §4.1.4), each followed by a 1 tag bit in MR (§4.2.4).
const RTC_EOLS: u8 = 6;

/// What a page's decoding found.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PageStats {
    /// Rows handed out, bad ones included.
    pub lines: u32,
    /// Lines that did not decode and were replaced by the row before them. Always 0 for MMR.
    pub bad_lines: u32,
    /// The longest run of consecutive bad lines.
    pub longest_bad_run: u32,
    /// Whether the page ended with RTC (MH, MR) or EOFB (MMR) rather than with the end of its data.
    pub terminated: bool,
}

/// Why a line did not decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineError {
    /// The data so far is a valid start: more is needed.
    NeedMore,
    /// Not a valid line.
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Looking for an EOL: before the first line, after a bad one, and in the fill and EOLs after
    /// a line. `zeros` counts the zeros read so far in the current run.
    Eol { zeros: u32 },
    /// After an EOL in MR: the tag bit says how the next line is coded (T.4 §4.2.2).
    Tag,
    /// At the start of a line.
    Line { two_dimensional: bool },
    /// RTC or EOFB was seen, or the page failed: everything after it is ignored.
    Ended,
}

/// Decodes one page of MH, MR or MMR data, octets in, rows out.
///
/// Rows are packed most significant bit first, 1 for black (T.4 §4.1, TIFF
/// `PhotometricInterpretation` 0), `width / 8` octets each.
#[derive(Debug)]
pub struct PageDecoder {
    coding: Coding,
    width: u16,
    /// Data not yet decoded, from the octet holding `position`.
    pending: Vec<u8>,
    position: usize,
    state: State,
    /// The line above, the reference of two-dimensional coding (T.4 §4.2.1.3.1).
    reference: Line,
    current: Line,
    /// Whether `reference` was decoded rather than stood in for: MR lines coded against a bad line
    /// are bad too, until the next one-dimensional line (T.4 §4.2.1.1).
    reference_valid: bool,
    /// The last row handed out, repeated for a bad line.
    row: Vec<u8>,
    stats: PageStats,
    bad_run: u32,
    /// Consecutive EOLs, towards RTC.
    eols: u8,
    failed: Option<T4Error>,
}

impl PageDecoder {
    /// A decoder for pages of `width` pels (a multiple of 8, at most 4864) coded `coding`.
    ///
    /// # Errors
    /// [`T4Error::Width`] for a width no T.4 page has.
    pub fn new(coding: Coding, width: u16) -> Result<Self, T4Error> {
        check_width(width)?;
        let mut decoder = Self {
            coding,
            width,
            pending: Vec::new(),
            position: 0,
            state: State::Ended,
            reference: Line::new(),
            current: Line::new(),
            reference_valid: true,
            row: vec![0; usize::from(width / 8)],
            stats: PageStats::default(),
            bad_run: 0,
            eols: 0,
            failed: None,
        };
        decoder.reset();
        Ok(decoder)
    }

    /// Starts a new page with the same coding and width, keeping the buffers.
    pub fn reset(&mut self) {
        self.pending.clear();
        self.position = 0;
        self.state = match self.coding {
            Coding::Mh | Coding::Mr => State::Eol { zeros: 0 },
            Coding::Mmr => State::Line {
                two_dimensional: true,
            },
        };
        // The line above the first is an imaginary white line (T.6 §2.2.1).
        self.reference.clear(self.width);
        self.reference.seal(self.width);
        self.reference_valid = true;
        self.row.fill(0);
        self.stats = PageStats::default();
        self.bad_run = 0;
        self.eols = 0;
        self.failed = None;
    }

    /// Starts a new page coded `coding`, keeping the width and the buffers.
    pub fn reset_coding(&mut self, coding: Coding) {
        self.coding = coding;
        self.reset();
    }

    /// The page's statistics so far.
    pub fn stats(&self) -> PageStats {
        self.stats
    }

    /// Whether RTC or EOFB ended the page.
    pub fn is_terminated(&self) -> bool {
        self.stats.terminated
    }

    /// Decodes `data`, the next octets of the page, calling `row` with every row completed.
    ///
    /// # Errors
    /// [`T4Error::Corrupt`] when MMR data does not decode, and [`T4Error::TooManyLines`] past
    /// [`MAX_PAGE_LINES`]. After an error the rest of the page is ignored and the same error is
    /// returned again.
    pub fn push(&mut self, data: &[u8], row: &mut impl FnMut(&[u8])) -> Result<(), T4Error> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        if self.state == State::Ended {
            return Ok(());
        }
        self.pending.extend_from_slice(data);
        let result = self.run(false, row);
        self.compact();
        result
    }

    /// Ends the page: decodes what is left as the end of the data and returns the page's
    /// statistics.
    ///
    /// A last line not followed by an EOL counts when the bits after it are fill; MH or MR data that
    /// stops in the middle of a line counts one bad line.
    ///
    /// # Errors
    /// As [`Self::push`], and [`T4Error::Corrupt`] when MMR data stops in the middle of a line.
    pub fn finish(&mut self, row: &mut impl FnMut(&[u8])) -> Result<PageStats, T4Error> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        self.run(true, row)?;
        self.state = State::Ended;
        Ok(self.stats)
    }

    fn compact(&mut self) {
        let consumed = self.position / 8;
        if consumed > 0 {
            self.pending.drain(..consumed);
            self.position -= consumed * 8;
        }
    }

    /// Ends the page on `error`, which every later call returns too.
    fn fail(&mut self, error: T4Error) -> T4Error {
        self.failed = Some(error);
        self.state = State::Ended;
        error
    }

    fn run(&mut self, at_end: bool, row: &mut impl FnMut(&[u8])) -> Result<(), T4Error> {
        loop {
            match self.state {
                State::Ended => return Ok(()),
                State::Eol { zeros } => {
                    if !self.scan_eol(zeros) {
                        return Ok(());
                    }
                }
                State::Tag => {
                    let mut reader = BitReader::new(&self.pending, self.position);
                    let Some(one_dimensional) = reader.bit() else {
                        return Ok(());
                    };
                    self.position = reader.position();
                    self.state = State::Line {
                        two_dimensional: !one_dimensional,
                    };
                }
                State::Line { two_dimensional } => {
                    if !self.line(two_dimensional, at_end, row)? {
                        return Ok(());
                    }
                }
            }
        }
    }

    /// Reads on in the EOL search; `false` when the data ran out first.
    fn scan_eol(&mut self, mut zeros: u32) -> bool {
        let mut reader = BitReader::new(&self.pending, self.position);
        while let Some(bit) = reader.bit() {
            if !bit {
                zeros = zeros.saturating_add(1);
            } else if zeros >= EOL_ZEROS {
                self.position = reader.position();
                self.eols = self.eols.saturating_add(1);
                if self.eols >= RTC_EOLS {
                    self.stats.terminated = true;
                    self.state = State::Ended;
                } else if self.coding == Coding::Mr {
                    self.state = State::Tag;
                } else {
                    self.state = State::Line {
                        two_dimensional: false,
                    };
                }
                return true;
            } else {
                // A 1 too early: not an EOL, keep looking.
                zeros = 0;
            }
        }
        self.position = reader.position();
        self.state = State::Eol { zeros };
        false
    }

    /// Decodes the line at `position`; `false` when it needs more data.
    fn line(
        &mut self,
        two_dimensional: bool,
        at_end: bool,
        row: &mut impl FnMut(&[u8]),
    ) -> Result<bool, T4Error> {
        if self.coding == Coding::Mmr {
            return self.mmr_line(at_end, row);
        }
        let reader = BitReader::new(&self.pending, self.position);
        // An EOL straight after an EOL: part of RTC, not a line.
        let leading = leading_zeros(&reader);
        if leading >= EOL_ZEROS {
            self.state = State::Eol { zeros: 0 };
            return Ok(true);
        }
        if leading as usize == reader.available() {
            // Only zeros so far: fill, or the start of a line or an EOL.
            if at_end {
                self.state = State::Ended;
            }
            return Ok(false);
        }
        if two_dimensional && !self.reference_valid {
            // Coded against a line that was not decoded: as bad as it.
            self.bad_line(row)?;
            return Ok(true);
        }
        let mut reader = reader;
        let decoded = if two_dimensional {
            decode_two_dimensional(&mut reader, self.width, &self.reference, &mut self.current)
        } else {
            decode_one_dimensional(&mut reader, self.width, &mut self.current)
        };
        match decoded {
            Ok(()) => {
                // The line is good once an EOL follows it: at least 11 zeros (fill included).
                let zeros = leading_zeros(&reader);
                if zeros >= EOL_ZEROS || (at_end && zeros as usize == reader.available()) {
                    self.position = reader.position();
                    self.good_line(row)?;
                    self.eols = 0;
                    self.state = State::Eol { zeros: 0 };
                    Ok(true)
                } else if zeros as usize == reader.available() {
                    // Not enough data after the line to tell.
                    self.wait_or_truncate(at_end, row)
                } else {
                    // Coded data where the EOL should be: the line was longer than the page.
                    self.bad_line(row)?;
                    Ok(true)
                }
            }
            Err(LineError::NeedMore) => self.wait_or_truncate(at_end, row),
            Err(LineError::Invalid) => {
                self.bad_line(row)?;
                Ok(true)
            }
        }
    }

    /// A line cut short by the end of the data so far: wait for more, or at the end of the page
    /// count it bad.
    fn wait_or_truncate(
        &mut self,
        at_end: bool,
        row: &mut impl FnMut(&[u8]),
    ) -> Result<bool, T4Error> {
        let waiting = self.pending.len() - self.position / 8;
        if at_end || waiting > MAX_LINE_OCTETS {
            self.bad_line(row)?;
            if at_end {
                self.state = State::Ended;
                return Ok(false);
            }
            return Ok(true);
        }
        Ok(false)
    }

    fn mmr_line(&mut self, at_end: bool, row: &mut impl FnMut(&[u8])) -> Result<bool, T4Error> {
        let mut reader = BitReader::new(&self.pending, self.position);
        let leading = leading_zeros(&reader);
        if leading as usize == reader.available() {
            // Nothing, or padding after the last line.
            if at_end {
                self.state = State::Ended;
            }
            return Ok(false);
        }
        if leading >= EOL_ZEROS {
            // EOFB: two EOLs (T.6 §2.4.1.1). Anything else this long in zeros is not MMR.
            if reader.available() < 24 {
                // At the end of the data, a cut-off EOFB after the last line ends the page all
                // the same.
                if at_end {
                    self.state = State::Ended;
                }
                return Ok(false);
            }
            if reader.peek(24) == (u32::from(EOL.bits) << 12) | u32::from(EOL.bits) {
                reader.advance(24);
                self.position = reader.position();
                self.stats.terminated = true;
                self.state = State::Ended;
                return Ok(false);
            }
            return Err(self.fail(self.corrupt()));
        }
        match decode_two_dimensional(&mut reader, self.width, &self.reference, &mut self.current) {
            Ok(()) => {
                self.position = reader.position();
                self.good_line(row)?;
                Ok(true)
            }
            Err(LineError::NeedMore) => {
                let waiting = self.pending.len() - self.position / 8;
                if at_end || waiting > MAX_LINE_OCTETS {
                    return Err(self.fail(self.corrupt()));
                }
                Ok(false)
            }
            Err(LineError::Invalid) => Err(self.fail(self.corrupt())),
        }
    }

    fn corrupt(&self) -> T4Error {
        T4Error::Corrupt {
            line: self.stats.lines,
        }
    }

    fn count_line(&mut self) -> Result<(), T4Error> {
        if self.stats.lines >= MAX_PAGE_LINES {
            return Err(self.fail(T4Error::TooManyLines));
        }
        self.stats.lines += 1;
        Ok(())
    }

    fn good_line(&mut self, row: &mut impl FnMut(&[u8])) -> Result<(), T4Error> {
        self.count_line()?;
        std::mem::swap(&mut self.reference, &mut self.current);
        self.reference.seal(self.width);
        self.reference_valid = true;
        self.bad_run = 0;
        fill_row(self.reference.changes(), self.width, &mut self.row);
        row(&self.row);
        Ok(())
    }

    /// The line at `position` did not decode: the row above stands in for it, and decoding resumes
    /// at the next EOL. The search starts at the line's own start, not where the error showed: an
    /// error can show only after part of the EOL that ends the line was read as a code, and the
    /// EOL "can never be found within a valid line of data" (T.4 §4.1.2), so the first EOL from the
    /// line's start is the one that ends it.
    fn bad_line(&mut self, row: &mut impl FnMut(&[u8])) -> Result<(), T4Error> {
        self.count_line()?;
        self.stats.bad_lines += 1;
        self.bad_run += 1;
        self.stats.longest_bad_run = self.stats.longest_bad_run.max(self.bad_run);
        self.reference_valid = false;
        self.eols = 0;
        row(&self.row);
        self.state = State::Eol { zeros: 0 };
        Ok(())
    }
}

/// Zeros from the reader's position up to the next 1 or the end of the data.
fn leading_zeros(reader: &BitReader<'_>) -> u32 {
    let mut probe = *reader;
    let mut zeros = 0u32;
    while probe.available() > 0 {
        let word = probe.peek(32);
        let available = probe.available().min(32) as u32;
        let run = word.leading_zeros().min(available);
        zeros = zeros.saturating_add(run);
        if run < available {
            break;
        }
        probe.advance(run as usize);
        if zeros > EOL_ZEROS + 32 {
            // Plenty to decide on; the EOL scan reads the rest.
            break;
        }
    }
    zeros
}

// Run-length code lookup, built at compile time from T.4 Tables 2, 3a and 3b. An entry packs the
// run length (bits 8 and up), the kind (bits 4 to 7) and the code length (bits 0 to 3).

const KIND_INVALID: u32 = 0;
const KIND_TERMINATING: u32 = 1;
const KIND_MAKE_UP: u32 = 2;
const KIND_EOL: u32 = 3;

const WHITE_BITS: u32 = 12;
const BLACK_BITS: u32 = 13;

const fn insert(table: &mut [u32], bits: u32, code: Code, kind: u32, run: u32) {
    let shift = bits - code.length as u32;
    let first = (code.bits as usize) << shift;
    let count = 1usize << shift;
    let entry = (run << 8) | (kind << 4) | code.length as u32;
    let mut index = 0;
    while index < count {
        table[first + index] = entry;
        index += 1;
    }
}

const fn run_table<const SIZE: usize>(
    bits: u32,
    terminating: &[Code; 64],
    make_up: &[Code; 27],
) -> [u32; SIZE] {
    let mut table = [KIND_INVALID; SIZE];
    let mut index = 0;
    while index < 64 {
        insert(
            &mut table,
            bits,
            terminating[index],
            KIND_TERMINATING,
            index as u32,
        );
        index += 1;
    }
    index = 0;
    while index < 27 {
        insert(
            &mut table,
            bits,
            make_up[index],
            KIND_MAKE_UP,
            64 * (index as u32 + 1),
        );
        index += 1;
    }
    index = 0;
    while index < 13 {
        insert(
            &mut table,
            bits,
            EXTENDED_MAKE_UP[index],
            KIND_MAKE_UP,
            1792 + 64 * index as u32,
        );
        index += 1;
    }
    insert(&mut table, bits, EOL, KIND_EOL, 0);
    table
}

static WHITE_RUNS: [u32; 1 << WHITE_BITS] =
    run_table(WHITE_BITS, &WHITE_TERMINATING, &WHITE_MAKE_UP);
static BLACK_RUNS: [u32; 1 << BLACK_BITS] =
    run_table(BLACK_BITS, &BLACK_TERMINATING, &BLACK_MAKE_UP);

/// Reads one run of `black` or white: make-up codes, then a terminating code (T.4 §4.1.1).
fn read_run(reader: &mut BitReader<'_>, black: bool, limit: u32) -> Result<u32, LineError> {
    let (table, bits): (&[u32], u32) = if black {
        (&BLACK_RUNS, BLACK_BITS)
    } else {
        (&WHITE_RUNS, WHITE_BITS)
    };
    let mut run = 0u32;
    loop {
        let entry = table[reader.peek(bits) as usize];
        let length = (entry & 0xf) as usize;
        let kind = (entry >> 4) & 0xf;
        if kind == KIND_INVALID || length > reader.available() {
            // A code may be cut off by the end of the data so far (which reads as zeros).
            return Err(if reader.available() < bits as usize {
                LineError::NeedMore
            } else {
                LineError::Invalid
            });
        }
        if kind == KIND_EOL {
            // An EOL inside a line: the line is short. Resynchronise on this EOL.
            return Err(LineError::Invalid);
        }
        reader.advance(length);
        run += entry >> 8;
        if run > limit {
            return Err(LineError::Invalid);
        }
        if kind == KIND_TERMINATING {
            return Ok(run);
        }
    }
}

/// Decodes a one-dimensional (MH) line (T.4 §4.1.1): alternating white and black runs, starting
/// with white, that add up to the width.
fn decode_one_dimensional(
    reader: &mut BitReader<'_>,
    width: u16,
    line: &mut Line,
) -> Result<(), LineError> {
    line.clear(width);
    let width = u32::from(width);
    let mut position = 0u32;
    let mut black = false;
    while position < width {
        let run = read_run(reader, black, width - position)?;
        position += run;
        if position < width {
            push_change(line, position as u16).map_err(|()| LineError::Invalid)?;
        }
        black = !black;
    }
    Ok(())
}

// Two-dimensional mode lookup on 7 bits (T.4 Table 4, T.6 Table 1). An entry packs the mode
// (bits 4 and up) and the code length (bits 0 to 3).

const MODE_INVALID: u32 = 0;
const MODE_PASS: u32 = 1;
const MODE_HORIZONTAL: u32 = 2;
/// Vertical modes: `MODE_VERTICAL + 3 + offset`, offset -3 to 3.
const MODE_VERTICAL: u32 = 3;
const MODE_BITS: u32 = 7;

const fn mode_table() -> [u32; 1 << MODE_BITS] {
    let mut table = [MODE_INVALID; 1 << MODE_BITS];
    let modes = [
        (PASS, MODE_PASS),
        (HORIZONTAL, MODE_HORIZONTAL),
        (VERTICAL_LEFT_3, MODE_VERTICAL),
        (VERTICAL_LEFT_2, MODE_VERTICAL + 1),
        (VERTICAL_LEFT_1, MODE_VERTICAL + 2),
        (VERTICAL_0, MODE_VERTICAL + 3),
        (VERTICAL_RIGHT_1, MODE_VERTICAL + 4),
        (VERTICAL_RIGHT_2, MODE_VERTICAL + 5),
        (VERTICAL_RIGHT_3, MODE_VERTICAL + 6),
    ];
    let mut index = 0;
    while index < modes.len() {
        let (code, mode) = modes[index];
        let shift = MODE_BITS - code.length as u32;
        let first = (code.bits as usize) << shift;
        let mut fill = 0;
        while fill < 1 << shift {
            table[first + fill] = (mode << 4) | code.length as u32;
            fill += 1;
        }
        index += 1;
    }
    table
}

static MODES: [u32; 1 << MODE_BITS] = mode_table();

/// The first changing element of the reference line right of `a0` whose colour is opposite to
/// `a0`'s (T.4 §4.2.1.3.1: b1), searched from index `from`. Index parity is colour: changes to black
/// sit at even indices. The sentinels at the end guarantee a match.
pub(super) fn find_b1(reference: &[u16], from: usize, a0: i32, black: bool) -> usize {
    let mut index = from;
    if (index % 2 == 1) != black {
        index += 1;
    }
    while i32::from(reference[index]) <= a0 {
        index += 2;
    }
    index
}

/// Decodes a two-dimensional line (T.4 §4.2.1.3, T.6 §2.2) against `reference`, whose changing
/// elements end with sentinels at the width.
fn decode_two_dimensional(
    reader: &mut BitReader<'_>,
    width: u16,
    reference: &Line,
    line: &mut Line,
) -> Result<(), LineError> {
    line.clear(width);
    let reference = reference.sealed();
    let width = i32::from(width);
    // a0 starts on an imaginary white pel left of the line (T.4 §4.2.1.3.4).
    let mut a0: i32 = -1;
    let mut black = false;
    let mut search = 0usize;
    while a0 < width {
        let entry = MODES[reader.peek(MODE_BITS) as usize];
        let length = (entry & 0xf) as usize;
        let mode = entry >> 4;
        if mode == MODE_INVALID || length > reader.available() {
            return Err(if reader.available() < MODE_BITS as usize {
                LineError::NeedMore
            } else {
                // EOL, an extension (uncompressed mode is not supported) or garbage.
                LineError::Invalid
            });
        }
        reader.advance(length);
        let b1_index = find_b1(reference, search, a0, black);
        let b1 = i32::from(reference[b1_index]);
        let b2 = i32::from(reference[b1_index + 1]);
        match mode {
            MODE_PASS => {
                // b2 has to be on the line, left of a1 (T.4 §4.2.1.3.2 a).
                if b2 >= width {
                    return Err(LineError::Invalid);
                }
                a0 = b2;
                search = b1_index;
            }
            MODE_HORIZONTAL => {
                let start = a0.max(0);
                let first = read_run(reader, black, (width - start) as u32)?;
                let a1 = start + first as i32;
                let second = read_run(reader, !black, (width - a1) as u32)?;
                let a2 = a1 + second as i32;
                for change in [a1, a2] {
                    if change < width {
                        push_change(line, change as u16).map_err(|()| LineError::Invalid)?;
                    }
                }
                a0 = a2;
                search = b1_index;
            }
            _ => {
                let a1 = b1 + mode as i32 - (MODE_VERTICAL + 3) as i32;
                if a1 <= a0 || a1 > width {
                    return Err(LineError::Invalid);
                }
                if a1 < width {
                    push_change(line, a1 as u16).map_err(|()| LineError::Invalid)?;
                }
                a0 = a1;
                black = !black;
                search = b1_index.saturating_sub(1);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::super::bits::BitWriter;
    use super::*;

    /// Writes code words given as bit strings, spaces ignored.
    fn stream(codes: &[&str]) -> Vec<u8> {
        let mut writer = BitWriter::default();
        let mut out = Vec::new();
        for code in codes {
            for bit in code.chars().filter(|c| !c.is_whitespace()) {
                writer.put(u32::from(bit == '1'), 1, &mut out);
            }
        }
        writer.flush(&mut out);
        out
    }

    fn decode(coding: Coding, width: u16, data: &[u8]) -> (Vec<Vec<u8>>, PageStats) {
        let mut decoder = PageDecoder::new(coding, width).unwrap();
        let mut rows = Vec::new();
        decoder
            .push(data, &mut |row| rows.push(row.to_vec()))
            .unwrap();
        let stats = decoder.finish(&mut |row| rows.push(row.to_vec())).unwrap();
        (rows, stats)
    }

    const EOL_BITS: &str = "000000000001";
    const RTC: [&str; 6] = [EOL_BITS; 6];

    /// A 16-pel line: white 4 (1011), black 4 (011), white 8 (10011).
    const LINE_4_4_8: &str = "1011 011 10011";

    #[test]
    fn decodes_a_one_dimensional_line_between_eols() {
        let data = stream(&[EOL_BITS, LINE_4_4_8, EOL_BITS, LINE_4_4_8, EOL_BITS]);
        let (rows, stats) = decode(Coding::Mh, 16, &data);
        assert_eq!(rows, vec![vec![0x0f, 0x00], vec![0x0f, 0x00]]);
        assert_eq!(stats.lines, 2);
        assert_eq!(stats.bad_lines, 0);
        assert!(!stats.terminated);
    }

    #[test]
    fn rtc_ends_the_page_and_ignores_what_follows() {
        let mut codes = vec![EOL_BITS, LINE_4_4_8];
        codes.extend(RTC);
        codes.push(LINE_4_4_8);
        let (rows, stats) = decode(Coding::Mh, 16, &stream(&codes));
        assert_eq!(rows.len(), 1);
        assert!(stats.terminated);
    }

    #[test]
    fn fill_before_an_eol_is_skipped() {
        let data = stream(&[
            "0000 0000",
            EOL_BITS,
            LINE_4_4_8,
            "0000 0000 0000 0000 0000",
            EOL_BITS,
            LINE_4_4_8,
            "000",
            EOL_BITS,
        ]);
        let (rows, stats) = decode(Coding::Mh, 16, &data);
        assert_eq!(rows, vec![vec![0x0f, 0x00]; 2]);
        assert_eq!(stats.bad_lines, 0);
    }

    #[test]
    fn a_line_with_too_few_pels_is_bad_and_the_row_above_stands_in() {
        // White 4, black 4, then EOL: 8 of 16 pels.
        let data = stream(&[
            EOL_BITS, LINE_4_4_8, EOL_BITS, "1011 011", EOL_BITS, LINE_4_4_8, EOL_BITS,
        ]);
        let (rows, stats) = decode(Coding::Mh, 16, &data);
        assert_eq!(rows, vec![vec![0x0f, 0x00]; 3]);
        assert_eq!(stats.lines, 3);
        assert_eq!(stats.bad_lines, 1);
        assert_eq!(stats.longest_bad_run, 1);
    }

    #[test]
    fn a_line_with_too_many_pels_is_bad() {
        // White 4, black 4, white 9 (10100): 17 of 16.
        let data = stream(&[EOL_BITS, "1011 011 10100", EOL_BITS, LINE_4_4_8, EOL_BITS]);
        let (rows, stats) = decode(Coding::Mh, 16, &data);
        assert_eq!(rows, vec![vec![0x00, 0x00], vec![0x0f, 0x00]]);
        assert_eq!(stats.bad_lines, 1);
    }

    #[test]
    fn data_where_the_eol_should_be_makes_the_line_bad() {
        // A complete line, then white 4 before the EOL.
        let data = stream(&[EOL_BITS, LINE_4_4_8, "1011", EOL_BITS, LINE_4_4_8, EOL_BITS]);
        let (_, stats) = decode(Coding::Mh, 16, &data);
        assert_eq!(stats.lines, 2);
        assert_eq!(stats.bad_lines, 1);
    }

    #[test]
    fn consecutive_bad_lines_make_a_run() {
        let data = stream(&[
            EOL_BITS, "1011", EOL_BITS, "011", EOL_BITS, "1", EOL_BITS, LINE_4_4_8, EOL_BITS,
            "1011", EOL_BITS,
        ]);
        let (_, stats) = decode(Coding::Mh, 16, &data);
        assert_eq!(stats.lines, 5);
        assert_eq!(stats.bad_lines, 4);
        assert_eq!(stats.longest_bad_run, 3);
    }

    #[test]
    fn ten_zeros_and_a_one_in_a_bad_line_are_not_an_eol() {
        // The bad line holds "0000000000 1" (one zero short of an EOL) before a valid-looking
        // line: the search must run on to the real EOL, so that line is part of the bad one.
        let data = stream(&[
            EOL_BITS,
            "1011",
            "0000000000 1",
            LINE_4_4_8,
            EOL_BITS,
            LINE_4_4_8,
            EOL_BITS,
        ]);
        let (rows, stats) = decode(Coding::Mh, 16, &data);
        assert_eq!(stats.lines, 2);
        assert_eq!(stats.bad_lines, 1);
        assert_eq!(rows[1], vec![0x0f, 0x00]);
    }

    #[test]
    fn five_eols_are_not_rtc() {
        let mut codes = vec![EOL_BITS, LINE_4_4_8];
        codes.extend([EOL_BITS; 5]);
        codes.extend([LINE_4_4_8, EOL_BITS]);
        let (rows, stats) = decode(Coding::Mh, 16, &stream(&codes));
        assert_eq!(rows.len(), 2);
        assert!(!stats.terminated);
    }

    #[test]
    fn data_in_any_chunks_decodes_to_the_same_rows() {
        let mut codes = vec![EOL_BITS];
        for _ in 0..5 {
            codes.extend([LINE_4_4_8, "0000000", EOL_BITS]);
        }
        codes.extend(RTC);
        let data = stream(&codes);
        let (whole, _) = decode(Coding::Mh, 16, &data);
        for chunk in 1..data.len() {
            let mut decoder = PageDecoder::new(Coding::Mh, 16).unwrap();
            let mut rows = Vec::new();
            for piece in data.chunks(chunk) {
                decoder
                    .push(piece, &mut |row| rows.push(row.to_vec()))
                    .unwrap();
            }
            let stats = decoder.finish(&mut |row| rows.push(row.to_vec())).unwrap();
            assert_eq!(rows, whole, "chunks of {chunk}");
            assert!(stats.terminated);
            assert_eq!(stats.bad_lines, 0);
        }
    }

    #[test]
    fn a_last_line_without_an_eol_counts_when_only_fill_follows() {
        let data = stream(&[EOL_BITS, LINE_4_4_8, "000"]);
        let (rows, stats) = decode(Coding::Mh, 16, &data);
        assert_eq!(rows.len(), 1);
        assert_eq!(stats.bad_lines, 0);
    }

    #[test]
    fn data_ending_in_the_middle_of_a_line_counts_one_bad_line() {
        let data = stream(&[EOL_BITS, LINE_4_4_8, EOL_BITS, "1011 011"]);
        let (rows, stats) = decode(Coding::Mh, 16, &data);
        assert_eq!(rows.len(), 2);
        assert_eq!(stats.bad_lines, 1);
    }

    #[test]
    fn make_up_and_terminating_codes_add_up() {
        // 1728 pels: white 1700 = make-up 1664 (011000) + terminating 36 (00010101), then black 28
        // (000011001100).
        let data = stream(&[EOL_BITS, "011000 00010101 000011001100", EOL_BITS]);
        let (rows, stats) = decode(Coding::Mh, 1728, &data);
        assert_eq!(stats.bad_lines, 0);
        let row = &rows[0];
        assert!(row[..212].iter().all(|&octet| octet == 0));
        assert_eq!(row[212], 0x0f);
        assert!(row[213..].iter().all(|&octet| octet == 0xff));
    }

    #[test]
    fn mr_decodes_vertical_pass_and_horizontal_modes() {
        // Line 1 (1D): white 4, black 4, white 8. Line 2 (2D) against it: V0 (black at 4), VR1
        // (white at 9), then V0 at the width (b1 = 16): white 4, black 5, white 7.
        // Line 3 (2D): pass (b1 4, b2 9 -> a0 9), then H white 3 (1000) black 4 (011): changes at
        // 12 and 16: white 12, black 4.
        let data = stream(&[
            EOL_BITS,
            "1",
            LINE_4_4_8,
            EOL_BITS,
            "0",
            "1 011 1",
            EOL_BITS,
            "0",
            "0001 001 1000 011",
            EOL_BITS,
        ]);
        let (rows, stats) = decode(Coding::Mr, 16, &data);
        assert_eq!(stats.bad_lines, 0, "{rows:02x?}");
        assert_eq!(
            rows,
            vec![vec![0x0f, 0x00], vec![0x0f, 0x80], vec![0x00, 0x0f]]
        );
    }

    #[test]
    fn mr_lines_after_a_bad_line_are_bad_until_the_next_one_dimensional_line() {
        let data = stream(&[
            EOL_BITS, "1", "1011", // bad: too short
            EOL_BITS, "0", "1 1 1", // 2D against a bad line
            EOL_BITS, "1", LINE_4_4_8, // 1D: good again
            EOL_BITS, "0", "1 1 1", // 2D against a good line: same row
            EOL_BITS,
        ]);
        let (rows, stats) = decode(Coding::Mr, 16, &data);
        assert_eq!(stats.lines, 4);
        assert_eq!(stats.bad_lines, 2);
        assert_eq!(rows[2], vec![0x0f, 0x00]);
        assert_eq!(rows[3], vec![0x0f, 0x00]);
    }

    #[test]
    fn mr_rtc_is_six_eols_each_with_a_tag_bit() {
        let mut codes = vec![EOL_BITS, "1", LINE_4_4_8];
        for _ in 0..6 {
            codes.extend([EOL_BITS, "1"]);
        }
        let (rows, stats) = decode(Coding::Mr, 16, &stream(&codes));
        assert_eq!(rows.len(), 1);
        assert!(stats.terminated);
    }

    #[test]
    fn mmr_decodes_lines_without_eols_and_ends_at_eofb() {
        // Line 1 against all white: H white 4 black 4 puts a0 at 8, still white; b1 is the width,
        // so V0 ends the line. Line 2: V0 three times repeats it.
        let data = stream(&["001 1011 011", "1", "1 1 1", EOL_BITS, EOL_BITS]);
        let (rows, stats) = decode(Coding::Mmr, 16, &data);
        assert_eq!(rows, vec![vec![0x0f, 0x00], vec![0x0f, 0x00]]);
        assert!(stats.terminated);
    }

    #[test]
    fn mmr_padding_after_the_last_line_is_not_an_error() {
        let data = stream(&["001 1011 011", "1", "0000"]);
        let (rows, stats) = decode(Coding::Mmr, 16, &data);
        assert_eq!(rows.len(), 1);
        assert!(!stats.terminated);
    }

    #[test]
    fn mmr_coding_errors_fail_the_page() {
        // VR3 from a0 = -1 on an all-white reference: b1 = 16, a1 = 19 > width.
        let data = stream(&["0000011", "1111 1111"]);
        let mut decoder = PageDecoder::new(Coding::Mmr, 16).unwrap();
        let error = decoder.push(&data, &mut |_| {}).unwrap_err();
        assert_eq!(error, T4Error::Corrupt { line: 0 });
        assert_eq!(decoder.push(&[0], &mut |_| {}), Err(error));
        assert_eq!(decoder.finish(&mut |_| {}), Err(error));
    }

    #[test]
    fn mmr_cut_off_in_a_line_fails_at_the_end() {
        let data = stream(&["001 1011"]);
        let mut decoder = PageDecoder::new(Coding::Mmr, 16).unwrap();
        decoder.push(&data, &mut |_| {}).unwrap();
        assert_eq!(
            decoder.finish(&mut |_| {}),
            Err(T4Error::Corrupt { line: 0 })
        );
    }

    #[test]
    fn mmr_refuses_a_pass_with_no_b2_on_the_line() {
        // Against all white, b1 and b2 are both the width: there is nothing to pass.
        let data = stream(&["0001", "1111 1111"]);
        let mut decoder = PageDecoder::new(Coding::Mmr, 16).unwrap();
        assert_eq!(
            decoder.push(&data, &mut |_| {}),
            Err(T4Error::Corrupt { line: 0 })
        );
    }

    #[test]
    fn mmr_refuses_a_vertical_mode_left_of_a0() {
        // Line 1: H white 4 black 2, H white 2 black 2, V0: changes at 4, 6, 8 and 10. Line 2:
        // pass (b1 4, b2 6) puts a0 at 6; b1 is then 8 and VL3 would put a1 at 5, left of a0.
        let data = stream(&[
            "001 1011 11",
            "001 0111 11",
            "1",
            "0001",
            "0000010",
            "1111 1111",
        ]);
        let mut decoder = PageDecoder::new(Coding::Mmr, 16).unwrap();
        let mut rows = Vec::new();
        assert_eq!(
            decoder.push(&data, &mut |row| rows.push(row.to_vec())),
            Err(T4Error::Corrupt { line: 1 })
        );
        assert_eq!(rows, vec![vec![0x0c, 0xc0]]);
    }

    #[test]
    fn mmr_one_eol_is_not_eofb() {
        let data = stream(&[
            "001 1011 011",
            "1",
            EOL_BITS,
            "1 1 1",
            "0000 0000 0000 0000",
        ]);
        let mut decoder = PageDecoder::new(Coding::Mmr, 16).unwrap();
        assert_eq!(
            decoder.push(&data, &mut |_| {}),
            Err(T4Error::Corrupt { line: 1 })
        );
        assert!(!decoder.is_terminated());
    }

    #[test]
    fn mmr_refuses_uncompressed_mode() {
        let data = stream(&["0000001 111", "0000 0000"]);
        let mut decoder = PageDecoder::new(Coding::Mmr, 16).unwrap();
        assert!(decoder.push(&data, &mut |_| {}).is_err());
    }

    #[test]
    fn endless_fill_does_not_grow_the_buffer() {
        let mut decoder = PageDecoder::new(Coding::Mh, 1728).unwrap();
        let zeros = [0u8; 4096];
        for _ in 0..64 {
            decoder.push(&zeros, &mut |_| {}).unwrap();
        }
        assert!(decoder.pending.len() <= 1);
        let stats = decoder.finish(&mut |_| {}).unwrap();
        assert_eq!(stats.lines, 0);
    }

    #[test]
    fn a_line_that_never_ends_is_dropped_past_the_limit() {
        // White 0 (00110101) and black 0 (0000110111) alternating never reach the width but
        // never end either: past the limit the line counts bad and the search moves on.
        let mut decoder = PageDecoder::new(Coding::Mh, 1728).unwrap();
        let pattern = stream(&[EOL_BITS, "00110101 0000110111 00110101 0000110111"]);
        decoder.push(&pattern, &mut |_| {}).unwrap();
        let filler = stream(&["00110101 0000110111"; 512]);
        for _ in 0..40 {
            decoder.push(&filler, &mut |_| {}).unwrap();
        }
        assert!(decoder.pending.len() <= MAX_LINE_OCTETS + filler.len());
    }

    #[test]
    fn reset_starts_a_new_page() {
        let data = stream(&[EOL_BITS, LINE_4_4_8, EOL_BITS]);
        let mut decoder = PageDecoder::new(Coding::Mh, 16).unwrap();
        decoder.push(&data, &mut |_| {}).unwrap();
        decoder.finish(&mut |_| {}).unwrap();
        decoder.reset();
        assert_eq!(decoder.stats(), PageStats::default());
        let mut rows = 0;
        decoder.push(&data, &mut |_| rows += 1).unwrap();
        assert_eq!(rows, 1);
    }

    #[test]
    fn widths_no_page_has_are_refused() {
        assert_eq!(
            PageDecoder::new(Coding::Mh, 1727).unwrap_err(),
            T4Error::Width(1727)
        );
        assert!(PageDecoder::new(Coding::Mh, 0).is_err());
        assert!(PageDecoder::new(Coding::Mh, 4872).is_err());
    }
}
