//! A scan line as its changing elements: the positions where the colour changes, left to right,
//! starting from white (T.4 §4.2.1.3.1, T.6 §2.2.2). MH, MR and MMR all code that form, so lines are decoded into
//! it and encoded from it, and converted to and from packed rows only at the edge.

/// The changing elements of one line. Even indices are changes to black, odd ones back to white.
///
/// A sealed line ends with three copies of the width: [`super::decode::find_b1`] and the encoder
/// find `b1` and `b2` on it without bounds checks failing, whatever the parity.
#[derive(Debug, Clone, Default)]
pub(crate) struct Line {
    changes: Vec<u16>,
    /// Changes before the sentinels.
    count: usize,
}

impl Line {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Empties the line, an all-white line once sealed.
    pub(crate) fn clear(&mut self, width: u16) {
        self.changes.clear();
        self.count = 0;
        // A line is never longer than its width in changes, plus the sentinels.
        self.changes.reserve(usize::from(width) + 3);
    }

    /// Ends the line with its sentinels.
    pub(crate) fn seal(&mut self, width: u16) {
        self.count = self.changes.len();
        self.changes.extend_from_slice(&[width; 3]);
    }

    /// The changes, without sentinels.
    pub(crate) fn changes(&self) -> &[u16] {
        &self.changes[..self.count]
    }

    /// The changes and the sentinels.
    pub(crate) fn sealed(&self) -> &[u16] {
        &self.changes
    }
}

/// Adds a change at `position`, right of every change so far. A change at the position of the last
/// one undoes it: two changes at one pel are none (a zero-length run). Further left is an error.
pub(crate) fn push_change(line: &mut Line, position: u16) -> Result<(), ()> {
    match line.changes.last() {
        Some(&last) if last == position => {
            line.changes.pop();
            Ok(())
        }
        Some(&last) if last > position => Err(()),
        _ => {
            line.changes.push(position);
            Ok(())
        }
    }
}

/// Paints `changes` into `row`, packed most significant bit first, 1 for black.
pub(crate) fn fill_row(changes: &[u16], width: u16, row: &mut [u8]) {
    row.fill(0);
    for span in changes.chunks(2) {
        let start = usize::from(span[0]);
        let end = usize::from(span.get(1).copied().unwrap_or(width));
        set_black(row, start, end);
    }
}

fn set_black(row: &mut [u8], start: usize, end: usize) {
    if start >= end {
        return;
    }
    let first = start / 8;
    let last = (end - 1) / 8;
    let head = 0xffu8 >> (start % 8);
    let tail = 0xffu8 << (7 - (end - 1) % 8);
    if first == last {
        row[first] |= head & tail;
        return;
    }
    row[first] |= head;
    row[first + 1..last].fill(0xff);
    row[last] |= tail;
}

/// Reads the changing elements of a packed row (1 for black) of `width` pels into `line`, sealed.
pub(crate) fn row_to_line(row: &[u8], width: u16, line: &mut Line) {
    line.clear(width);
    let width = usize::from(width);
    let mut position = 0usize;
    let mut black = false;
    while position < width {
        match next_change(row, position, black, width) {
            Some(change) => {
                line.changes.push(change as u16);
                position = change;
                black = !black;
            }
            None => break,
        }
    }
    line.seal(width as u16);
}

/// The first pel at or after `position` that is not `black`, if any before `width`.
fn next_change(row: &[u8], position: usize, black: bool, width: usize) -> Option<usize> {
    let invert = if black { 0xff } else { 0x00 };
    let mut index = position / 8;
    // Pels of the current colour read as 0; the first 1 is the change.
    let mut octet = (row[index] ^ invert) & (0xff >> (position % 8));
    loop {
        if octet != 0 {
            let change = index * 8 + octet.leading_zeros() as usize;
            return (change < width).then_some(change);
        }
        index += 1;
        if index * 8 >= width {
            return None;
        }
        octet = row[index] ^ invert;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn line_of(changes: &[u16], width: u16) -> Line {
        let mut line = Line::new();
        line.clear(width);
        for &change in changes {
            push_change(&mut line, change).unwrap();
        }
        line.seal(width);
        line
    }

    #[test]
    fn a_sealed_line_ends_with_three_sentinels() {
        let line = line_of(&[3, 9], 16);
        assert_eq!(line.changes(), [3, 9]);
        assert_eq!(line.sealed(), [3, 9, 16, 16, 16]);
    }

    #[test]
    fn a_change_at_the_last_position_undoes_it_and_one_further_left_is_refused() {
        let mut line = Line::new();
        line.clear(16);
        push_change(&mut line, 4).unwrap();
        push_change(&mut line, 4).unwrap();
        assert!(line.changes.is_empty());
        push_change(&mut line, 5).unwrap();
        assert_eq!(push_change(&mut line, 2), Err(()));
    }

    #[test]
    fn fill_row_paints_spans_within_and_across_octets() {
        let mut row = [0u8; 3];
        fill_row(&[1, 3, 6, 18], 24, &mut row);
        assert_eq!(row, [0b0110_0011, 0xff, 0b1100_0000]);
        fill_row(&[20], 24, &mut row);
        assert_eq!(row, [0, 0, 0x0f]);
        fill_row(&[], 24, &mut row);
        assert_eq!(row, [0; 3]);
        fill_row(&[0], 24, &mut row);
        assert_eq!(row, [0xff; 3]);
    }

    #[test]
    fn row_to_line_finds_every_change() {
        let mut line = Line::new();
        row_to_line(&[0b0110_0011, 0xff, 0b1100_0000], 24, &mut line);
        assert_eq!(line.changes(), [1, 3, 6, 18]);
        row_to_line(&[0xff; 3], 24, &mut line);
        assert_eq!(line.changes(), [0]);
        row_to_line(&[0; 3], 24, &mut line);
        assert_eq!(line.changes(), [] as [u16; 0]);
        row_to_line(&[0x00, 0x00, 0x01], 24, &mut line);
        assert_eq!(line.changes(), [23]);
        assert_eq!(line.sealed(), [23, 24, 24, 24]);
    }

    #[test]
    fn row_and_line_convert_both_ways_for_every_pattern_of_a_short_row() {
        let mut line = Line::new();
        let mut row = [0u8; 2];
        for pattern in 0..=u16::MAX {
            let packed = pattern.to_be_bytes();
            row_to_line(&packed, 16, &mut line);
            fill_row(line.changes(), 16, &mut row);
            assert_eq!(row, packed, "{pattern:016b}");
            assert_eq!(
                line.changes().len(),
                (1..16)
                    .filter(|&bit| (pattern >> (16 - bit)) & 1 != (pattern >> (15 - bit)) & 1)
                    .count()
                    + usize::from(pattern & 0x8000 != 0),
                "{pattern:016b}"
            );
        }
    }
}
