//! The subset of ASN.1 BASIC-ALIGNED PER (ITU-T X.691 (02/2021)) that T.38 Annex A needs.
//!
//! T.38 clause 7.1: "The ASN.1 encoding in Annex A should employ the BASIC-ALIGNED version of packed
//! encoding rules (PER)". Annex A uses only a handful of PER constructs, so this is a small bit
//! reader and writer with exactly those, each citing the X.691 clause it implements:
//!
//! - bit-fields of 1 to 8 bits, concatenated without padding (§11.1.4);
//! - octet alignment before every octet-aligned bit-field, padding with zero bits (§11.1.4);
//! - the two-octet constrained whole number (§11.5.7.3), used for `seq-number` and for the
//!   `field-data` length;
//! - the normally small non-negative whole number (§11.6), used for extension enumeration indices;
//! - the unconstrained length determinant, unfragmented (§11.9.3.6, §11.9.3.7).
//!
//! Bits are numbered MSB first within an octet (§11.3.2; T.38 §7.1.1 uses the same order).

use crate::error::FaxCodecError;

/// Largest count an unfragmented length determinant carries (X.691 §11.9.3.7: two octets, bit 8 set
/// and bit 7 clear in the first, 14 bits of value).
pub(crate) const MAX_UNFRAGMENTED_LENGTH: usize = 16_383;

/// Reads PER bit-fields from a byte slice, MSB first.
pub(crate) struct BitReader<'a> {
    bytes: &'a [u8],
    /// Position in bits from the start of `bytes`.
    position: usize,
}

impl<'a> BitReader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn remaining_bits(&self) -> usize {
        self.bytes.len() * 8 - self.position
    }

    fn require(&self, bits: usize) -> Result<(), FaxCodecError> {
        let remaining = self.remaining_bits();
        if bits > remaining {
            return Err(FaxCodecError::Truncated {
                offset: self.position,
                needed: bits - remaining,
            });
        }
        Ok(())
    }

    /// Read one bit.
    pub(crate) fn bit(&mut self) -> Result<bool, FaxCodecError> {
        Ok(self.bits(1)? == 1)
    }

    /// Read a bit-field of `count` bits (1 to 8) as a non-negative binary integer (§11.3).
    pub(crate) fn bits(&mut self, count: u32) -> Result<u8, FaxCodecError> {
        debug_assert!((1..=8).contains(&count));
        self.require(count as usize)?;
        let mut value = 0u8;
        for _ in 0..count {
            let byte = self.bytes[self.position / 8];
            let bit = (byte >> (7 - (self.position % 8))) & 1;
            value = (value << 1) | bit;
            self.position += 1;
        }
        Ok(value)
    }

    /// Skip to the next octet boundary (§11.1.4), requiring the skipped padding bits to be zero:
    /// §11.1.4 pads with "(zero to seven) zero bits", so a set bit there means the encoder laid the
    /// structure out differently from how it is being read.
    pub(crate) fn align(&mut self) -> Result<(), FaxCodecError> {
        let padding = (8 - self.position % 8) % 8;
        if padding > 0 && self.bits(padding as u32)? != 0 {
            return Err(FaxCodecError::NonZeroPadding);
        }
        Ok(())
    }

    /// Read `count` whole octets, which must start on an octet boundary.
    pub(crate) fn octets(&mut self, count: usize) -> Result<&'a [u8], FaxCodecError> {
        debug_assert_eq!(self.position % 8, 0);
        self.require(count * 8)?;
        let start = self.position / 8;
        self.position += count * 8;
        Ok(&self.bytes[start..start + count])
    }

    /// Read a two-octet constrained whole number (§11.5.7.3), octet-aligned.
    pub(crate) fn two_octets(&mut self) -> Result<u16, FaxCodecError> {
        self.align()?;
        let octets = self.octets(2)?;
        Ok(u16::from_be_bytes([octets[0], octets[1]]))
    }

    /// Read a normally small non-negative whole number (§11.6). Only the short form (value 0 to 63)
    /// is accepted: T.38 defines no extension index that needs the long one.
    pub(crate) fn normally_small(&mut self) -> Result<u8, FaxCodecError> {
        if self.bit()? {
            return Err(FaxCodecError::ExtensionIndexTooLarge);
        }
        self.bits(6)
    }

    /// Read an unconstrained length determinant (§11.9.3.6 and §11.9.3.7), octet-aligned. The
    /// fragmented form (§11.9.3.8) is refused.
    pub(crate) fn length(&mut self) -> Result<usize, FaxCodecError> {
        self.align()?;
        let first = self.octets(1)?[0];
        if first & 0x80 == 0 {
            return Ok(usize::from(first));
        }
        if first & 0x40 != 0 {
            return Err(FaxCodecError::FragmentedLength);
        }
        let second = self.octets(1)?[0];
        Ok((usize::from(first & 0x3f) << 8) | usize::from(second))
    }

    /// Read an unconstrained length determinant followed by that many octets (an open type field,
    /// §11.2, or an unconstrained OCTET STRING, §17.8).
    pub(crate) fn length_prefixed(&mut self) -> Result<&'a [u8], FaxCodecError> {
        // The length determinant ends on an octet boundary, so the octets follow directly.
        let length = self.length()?;
        self.octets(length)
    }

    /// Bit offset from the start, for building an independent reader at a recorded position.
    pub(crate) fn position(&self) -> usize {
        self.position
    }

    /// A reader over the same bytes starting at bit `position`.
    pub(crate) fn at(bytes: &'a [u8], position: usize) -> Self {
        Self { bytes, position }
    }

    /// End of an outermost encoding (§11.1.4): the padding to the octet boundary must be zero bits,
    /// and no octet may follow.
    pub(crate) fn finish(mut self) -> Result<(), FaxCodecError> {
        self.align()?;
        let trailing = self.bytes.len() - self.position / 8;
        if trailing > 0 {
            return Err(FaxCodecError::TrailingOctets(trailing));
        }
        Ok(())
    }
}

/// Appends PER bit-fields to a caller-owned buffer, MSB first.
///
/// Writes always append to the end of `out`; bits of a partly filled final octet are tracked by
/// `bit_in_octet`, and every unwritten bit of that octet is already zero, which is exactly the zero
/// padding §11.1.4 requires when the writer aligns or finishes.
pub(crate) struct BitWriter<'a> {
    out: &'a mut Vec<u8>,
    /// Bits already used in the final octet of `out`, 0 when it is complete.
    bit_in_octet: u32,
}

impl<'a> BitWriter<'a> {
    pub(crate) fn new(out: &'a mut Vec<u8>) -> Self {
        Self {
            out,
            bit_in_octet: 0,
        }
    }

    /// Append one bit.
    pub(crate) fn bit(&mut self, value: bool) {
        self.bits(u8::from(value), 1);
    }

    /// Append the low `count` bits (1 to 8) of `value`, most significant first.
    pub(crate) fn bits(&mut self, value: u8, count: u32) {
        debug_assert!((1..=8).contains(&count));
        debug_assert!(count == 8 || value >> count == 0);
        for index in (0..count).rev() {
            if self.bit_in_octet == 0 {
                self.out.push(0);
            }
            let bit = (value >> index) & 1;
            if let Some(last) = self.out.last_mut() {
                *last |= bit << (7 - self.bit_in_octet);
            }
            self.bit_in_octet = (self.bit_in_octet + 1) % 8;
        }
    }

    /// Pad with zero bits to the next octet boundary (§11.1.4).
    pub(crate) fn align(&mut self) {
        self.bit_in_octet = 0;
    }

    /// Append whole octets on an octet boundary.
    pub(crate) fn octets(&mut self, bytes: &[u8]) {
        self.align();
        self.out.extend_from_slice(bytes);
    }

    /// Append a two-octet constrained whole number (§11.5.7.3), octet-aligned.
    pub(crate) fn two_octets(&mut self, value: u16) {
        self.octets(&value.to_be_bytes());
    }

    /// Append a normally small non-negative whole number (§11.6), short form only.
    pub(crate) fn normally_small(&mut self, value: u8) {
        debug_assert!(value <= 63);
        self.bit(false);
        self.bits(value, 6);
    }

    /// Append an unconstrained length determinant (§11.9.3.6, §11.9.3.7), octet-aligned.
    pub(crate) fn length(&mut self, length: usize) -> Result<(), FaxCodecError> {
        if length > MAX_UNFRAGMENTED_LENGTH {
            return Err(FaxCodecError::TooManyElements(length));
        }
        self.align();
        if length < 128 {
            // Checked just above: below 128 it is one octet.
            self.out.push(length as u8);
        } else {
            self.out
                .extend_from_slice(&(0x8000 | length as u16).to_be_bytes());
        }
        Ok(())
    }

    /// Append an unconstrained length determinant and the octets it counts (§11.2, §17.8).
    pub(crate) fn length_prefixed(&mut self, bytes: &[u8]) -> Result<(), FaxCodecError> {
        self.length(bytes.len())?;
        self.octets(bytes);
        Ok(())
    }

    /// Complete an outermost encoding (§11.1.4): pad to the octet boundary, and replace an empty
    /// encoding with a single zero octet.
    pub(crate) fn finish(mut self, start: usize) {
        self.align();
        if self.out.len() == start {
            self.out.push(0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bits_pack_msb_first_without_padding() {
        let mut out = Vec::new();
        let mut writer = BitWriter::new(&mut out);
        writer.bit(true);
        writer.bits(0b010, 3);
        writer.bits(0b1111, 4);
        writer.bits(0b1, 1);
        writer.finish(0);
        assert_eq!(out, [0b1010_1111, 0b1000_0000]);
    }

    #[test]
    fn aligned_fields_start_on_an_octet_boundary_after_zero_padding() {
        let mut out = Vec::new();
        let mut writer = BitWriter::new(&mut out);
        writer.bit(true);
        writer.two_octets(0x1234);
        writer.finish(0);
        assert_eq!(out, [0x80, 0x12, 0x34]);
    }

    #[test]
    fn an_empty_outermost_encoding_is_one_zero_octet() {
        // X.691 §11.1.4: an empty bit string becomes a single all-zero octet.
        let mut out = Vec::new();
        let writer = BitWriter::new(&mut out);
        writer.finish(0);
        assert_eq!(out, [0x00]);
    }

    #[test]
    fn length_determinant_uses_one_octet_below_128_and_two_up_to_16383() {
        // X.691 §11.9.3.6 / §11.9.3.7.
        for (length, expected) in [
            (0usize, vec![0x00]),
            (127, vec![0x7f]),
            (128, vec![0x80, 0x80]),
            (16_383, vec![0xbf, 0xff]),
        ] {
            let mut out = Vec::new();
            BitWriter::new(&mut out).length(length).expect("encodable");
            assert_eq!(out, expected, "length {length}");
            assert_eq!(BitReader::new(&out).length().expect("decodes"), length);
        }
    }

    #[test]
    fn a_length_too_long_for_one_fragment_is_refused_both_ways() {
        let mut out = Vec::new();
        assert_eq!(
            BitWriter::new(&mut out).length(16_384),
            Err(FaxCodecError::TooManyElements(16_384))
        );
        // X.691 §11.9.3.8: 0b11 in the top bits announces fragmentation.
        assert_eq!(
            BitReader::new(&[0xc1]).length(),
            Err(FaxCodecError::FragmentedLength)
        );
    }

    #[test]
    fn normally_small_short_form_is_a_zero_bit_and_six_bits() {
        // X.691 §11.6.1.
        let mut out = Vec::new();
        let mut writer = BitWriter::new(&mut out);
        writer.normally_small(5);
        writer.finish(0);
        assert_eq!(out, [0b0000_1010]);
        assert_eq!(BitReader::new(&out).normally_small().expect("decodes"), 5);
        assert_eq!(
            BitReader::new(&[0x80]).normally_small(),
            Err(FaxCodecError::ExtensionIndexTooLarge)
        );
    }

    #[test]
    fn reading_past_the_end_reports_the_offset_and_the_shortfall() {
        let mut reader = BitReader::new(&[0xff]);
        reader.bits(5).expect("in range");
        assert_eq!(
            reader.bits(4),
            Err(FaxCodecError::Truncated {
                offset: 5,
                needed: 1
            })
        );
        assert_eq!(
            BitReader::new(&[0x05, 0x01]).length_prefixed(),
            Err(FaxCodecError::Truncated {
                offset: 8,
                needed: 32
            })
        );
    }

    #[test]
    fn padding_before_an_aligned_field_must_be_zero() {
        // One bit, then a two-octet field: the seven padding bits in between must be zero.
        let mut reader = BitReader::new(&[0b1000_0000, 0x12, 0x34]);
        assert!(reader.bit().expect("in range"));
        assert_eq!(reader.two_octets(), Ok(0x1234));

        let mut reader = BitReader::new(&[0b1000_0001, 0x12, 0x34]);
        assert!(reader.bit().expect("in range"));
        assert_eq!(reader.two_octets(), Err(FaxCodecError::NonZeroPadding));
    }

    #[test]
    fn finish_rejects_non_zero_padding_and_trailing_octets() {
        let mut reader = BitReader::new(&[0b1100_0001]);
        reader.bits(2).expect("in range");
        assert_eq!(reader.finish(), Err(FaxCodecError::NonZeroPadding));

        let mut reader = BitReader::new(&[0b1100_0000, 0x00]);
        reader.bits(2).expect("in range");
        assert_eq!(reader.finish(), Err(FaxCodecError::TrailingOctets(1)));

        let mut reader = BitReader::new(&[0b1100_0000]);
        reader.bits(2).expect("in range");
        assert_eq!(reader.finish(), Ok(()));
    }
}
