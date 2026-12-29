//! Bit access in line order: the first bit sent on the line is the most significant bit of the first
//! octet (T.4 §4.1; TIFF `FillOrder` 1). T.38 carries T.4 data in that order, in non-ECM data
//! fields and in ECM FCD frames alike, so neither side reverses bits.

/// Reads bits from a byte slice, most significant bit first.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BitReader<'a> {
    data: &'a [u8],
    /// Bit offset of the next unread bit.
    position: usize,
}

impl<'a> BitReader<'a> {
    pub(crate) fn new(data: &'a [u8], position: usize) -> Self {
        Self { data, position }
    }

    pub(crate) fn position(&self) -> usize {
        self.position
    }

    /// Bits left to read.
    pub(crate) fn available(&self) -> usize {
        (self.data.len() * 8).saturating_sub(self.position)
    }

    /// The next `count` bits (at most 32), right-aligned, without consuming them. Bits past the end
    /// read as 0: the caller compares the length of what it matched with [`Self::available`].
    pub(crate) fn peek(&self, count: u32) -> u32 {
        debug_assert!((1..=32).contains(&count));
        let byte = self.position / 8;
        let shift = self.position % 8;
        let word = match self.data.get(byte..byte + 8) {
            // The common case: a whole word to load at once.
            Some(octets) => {
                let mut window = [0u8; 8];
                window.copy_from_slice(octets);
                u64::from_be_bytes(window)
            }
            None => {
                let mut window = [0u8; 8];
                let end = self.data.len().min(byte + 5);
                if byte < end {
                    window[..end - byte].copy_from_slice(&self.data[byte..end]);
                }
                u64::from_be_bytes(window)
            }
        };
        // At least 40 bits loaded from the octet holding `position`, of which `shift` are read.
        ((word << shift) >> (64 - count)) as u32
    }

    pub(crate) fn advance(&mut self, count: usize) {
        self.position += count;
    }

    /// Reads one bit, or `None` at the end of the data.
    pub(crate) fn bit(&mut self) -> Option<bool> {
        let octet = *self.data.get(self.position / 8)?;
        let bit = octet & (0x80 >> (self.position % 8)) != 0;
        self.position += 1;
        Some(bit)
    }
}

/// Writes bits most significant first, appending whole octets to the caller's buffer.
#[derive(Debug, Clone, Default)]
pub(crate) struct BitWriter {
    /// Bits not yet written out, right-aligned.
    pending: u64,
    /// How many bits of `pending` are in use (always fewer than 8 between calls).
    count: u32,
}

impl BitWriter {
    /// Appends the low `length` bits of `bits` (at most 32).
    pub(crate) fn put(&mut self, bits: u32, length: u32, out: &mut Vec<u8>) {
        debug_assert!(length <= 32);
        if length == 0 {
            return;
        }
        self.pending = (self.pending << length) | u64::from(bits & (u32::MAX >> (32 - length)));
        self.count += length;
        while self.count >= 8 {
            self.count -= 8;
            out.push((self.pending >> self.count) as u8);
        }
        self.pending &= (1u64 << self.count) - 1;
    }

    /// Appends `length` zero bits.
    pub(crate) fn zeros(&mut self, mut length: usize, out: &mut Vec<u8>) {
        while length > 0 {
            let step = length.min(32);
            self.put(0, step as u32, out);
            length -= step;
        }
    }

    /// Pads the last octet with zeros and writes it out.
    pub(crate) fn flush(&mut self, out: &mut Vec<u8>) {
        if self.count > 0 {
            let pad = 8 - self.count;
            self.put(0, pad, out);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn peek_reads_most_significant_bit_first_across_octets() {
        let data = [0b1010_0000, 0b0000_1111];
        let reader = BitReader::new(&data, 0);
        assert_eq!(reader.peek(3), 0b101);
        let reader = BitReader::new(&data, 6);
        assert_eq!(reader.peek(8), 0b0000_0011);
        assert_eq!(reader.available(), 10);
    }

    #[test]
    fn peek_reads_zero_past_the_end() {
        let data = [0xff];
        let reader = BitReader::new(&data, 4);
        assert_eq!(reader.peek(8), 0b1111_0000);
        let empty = BitReader::new(&[], 0);
        assert_eq!(empty.peek(32), 0);
        assert_eq!(empty.available(), 0);
    }

    #[test]
    fn peek_reads_thirty_two_bits_at_any_offset() {
        let data = [0x12, 0x34, 0x56, 0x78, 0x9a];
        for offset in 0..8 {
            let reader = BitReader::new(&data, offset);
            let expected = ((0x12_3456_789a_u64 << offset) >> 8) as u32;
            assert_eq!(reader.peek(32), expected, "offset {offset}");
        }
    }

    #[test]
    fn bit_reads_one_at_a_time_and_stops_at_the_end() {
        let data = [0b1000_0001];
        let mut reader = BitReader::new(&data, 0);
        let bits: Vec<bool> = std::iter::from_fn(|| reader.bit()).collect();
        assert_eq!(bits, [true, false, false, false, false, false, false, true]);
        assert_eq!(reader.position(), 8);
    }

    #[test]
    fn writer_packs_codes_most_significant_bit_first() {
        let mut writer = BitWriter::default();
        let mut out = Vec::new();
        writer.put(0b101, 3, &mut out);
        writer.put(0b0000_0000_0001, 12, &mut out);
        assert_eq!(out, [0b1010_0000]);
        writer.flush(&mut out);
        assert_eq!(out, [0b1010_0000, 0b0000_0010]);
    }

    #[test]
    fn writer_masks_bits_above_the_length_and_writes_long_zero_runs() {
        let mut writer = BitWriter::default();
        let mut out = Vec::new();
        writer.put(0xffff_ffff, 4, &mut out);
        writer.zeros(70, &mut out);
        writer.put(1, 1, &mut out);
        writer.flush(&mut out);
        assert_eq!(out.len(), 10);
        assert_eq!(out[0], 0xf0);
        assert!(out[1..9].iter().all(|&octet| octet == 0));
        assert_eq!(out[9], 0b0010_0000);
        writer.put(0xdead_beef, 32, &mut out);
        assert_eq!(&out[10..], [0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn reader_reads_back_what_the_writer_wrote() {
        let mut writer = BitWriter::default();
        let mut out = Vec::new();
        let codes = [(0b11, 2), (0b0001, 4), (0b1_0101_0101, 9), (0, 5), (1, 1)];
        for (bits, length) in codes {
            writer.put(bits, length, &mut out);
        }
        writer.flush(&mut out);
        let mut reader = BitReader::new(&out, 0);
        for (bits, length) in codes {
            assert_eq!(reader.peek(length), bits);
            reader.advance(length as usize);
        }
    }
}
