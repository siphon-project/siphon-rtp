//! The DIS, DTC and DCS facsimile information field (T.30 Table 2).
//!
//! Bits are numbered from 1 as Table 2 numbers them, eight to an octet. Bit 1 is the first bit T.30
//! transmits, and T.38 carries the first transmitted bit in the most significant bit of an octet
//! (T.38 §7.1.2), so bit `n` is `0x80 >> ((n - 1) % 8)` of octet `(n - 1) / 8`. A multi-bit field
//! reads its lowest-numbered bit as its most significant: Table 2's "11 12 13 14 = 0 1 0 0" is the
//! value `0b0100`. Every eighth bit from bit 24 on is an extend field (Table 2 note 5): 1 when another
//! octet follows.

use super::T30Error;

/// Octets bits 1 to 24 take: the basic capabilities every DIS, DTC and DCS carries (Table 2,
/// "Basic G3 capability" of Figure 10).
pub const BASIC_OCTETS: usize = 3;
/// Largest FIF the builder writes: bits 1 to 128. Table 2 of the 2005 edition stops at bit 128.
pub const MAX_OCTETS: usize = 16;

/// Table 2 bit numbers used by name in this crate.
pub mod bits {
    /// Real-time Internet fax (ITU-T T.38).
    pub const T38: u16 = 3;
    /// DIS/DTC: 64-octet ECM frames preferred (0 = 256).
    pub const OCTETS_64_PREFERRED: u16 = 7;
    /// DIS/DTC: ready to transmit a facsimile document (polling). DCS: set to 0.
    pub const READY_TO_TRANSMIT: u16 = 9;
    /// Receiver fax operation.
    pub const RECEIVER: u16 = 10;
    /// First of the four data signalling rate bits (11 to 14).
    pub const DATA_SIGNALLING_RATE: u16 = 11;
    /// R8 x 7.7 lines/mm (fine) and/or 200 x 200 pels/25.4 mm.
    pub const FINE: u16 = 15;
    /// Two-dimensional coding (T.4 MR).
    pub const TWO_DIMENSIONAL: u16 = 16;
    /// First of the two recording width bits (17, 18).
    pub const RECORDING_WIDTH: u16 = 17;
    /// First of the two recording length bits (19, 20).
    pub const RECORDING_LENGTH: u16 = 19;
    /// First of the three minimum scan line time bits (21 to 23).
    pub const MINIMUM_SCAN_LINE_TIME: u16 = 21;
    /// Uncompressed mode.
    pub const UNCOMPRESSED: u16 = 26;
    /// Error correction mode.
    pub const ECM: u16 = 27;
    /// DCS: ECM frame size, 0 = 256 octets, 1 = 64 octets. DIS/DTC: set to 0.
    pub const FRAME_SIZE_64: u16 = 28;
    /// T.6 (MMR) coding.
    pub const T6: u16 = 31;
    /// R8 x 15.4 lines/mm (superfine).
    pub const SUPERFINE: u16 = 41;
    /// DIS/DTC: inch-based resolution preferred. DCS: resolution type, 1 = inch-based.
    pub const INCH_BASED: u16 = 44;
    /// DIS/DTC: metric-based resolution preferred.
    pub const METRIC_PREFERRED: u16 = 45;
    /// North American Letter.
    pub const LETTER: u16 = 76;
    /// North American Legal.
    pub const LEGAL: u16 = 77;
}

/// Bits 11 to 14 of a DIS or DTC: the modems the terminal can receive (or transmit) with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModemCapability {
    /// `0000`: V.27 ter fall-back mode (2400 bit/s only).
    V27terFallback,
    /// `0100`: V.27 ter.
    V27ter,
    /// `1000`: V.29.
    V29,
    /// `1100`: V.27 ter and V.29.
    V27terAndV29,
    /// `1101`: V.27 ter, V.29 and V.17.
    V27terV29AndV17,
    /// Any other value: reserved, not used or invalid in a DIS (Table 2). Kept, not refused, so a
    /// receiver can still pick the modem the other bits allow.
    Other(u8),
}

impl ModemCapability {
    fn from_bits(value: u8) -> Self {
        match value {
            0b0000 => Self::V27terFallback,
            0b0100 => Self::V27ter,
            0b1000 => Self::V29,
            0b1100 => Self::V27terAndV29,
            0b1101 => Self::V27terV29AndV17,
            other => Self::Other(other),
        }
    }

    /// The four-bit value of bits 11 to 14.
    #[must_use]
    pub fn bits(self) -> u8 {
        match self {
            Self::V27terFallback => 0b0000,
            Self::V27ter => 0b0100,
            Self::V29 => 0b1000,
            Self::V27terAndV29 => 0b1100,
            Self::V27terV29AndV17 => 0b1101,
            Self::Other(value) => value & 0x0F,
        }
    }
}

/// Bits 11 to 14 of a DCS or CTC: the one modem and rate the transmitter will use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignallingRate {
    /// `0000`: 2400 bit/s, V.27 ter.
    V27terAt2400,
    /// `0100`: 4800 bit/s, V.27 ter.
    V27terAt4800,
    /// `1100`: 7200 bit/s, V.29.
    V29At7200,
    /// `1000`: 9600 bit/s, V.29.
    V29At9600,
    /// `1101`: 7200 bit/s, V.17.
    V17At7200,
    /// `1001`: 9600 bit/s, V.17.
    V17At9600,
    /// `0101`: 12 000 bit/s, V.17.
    V17At12000,
    /// `0001`: 14 400 bit/s, V.17.
    V17At14400,
}

impl SignallingRate {
    /// Every rate, fastest first: the order a transmitter falls back in.
    pub const ALL: [SignallingRate; 8] = [
        Self::V17At14400,
        Self::V17At12000,
        Self::V17At9600,
        Self::V29At9600,
        Self::V17At7200,
        Self::V29At7200,
        Self::V27terAt4800,
        Self::V27terAt2400,
    ];

    fn from_bits(value: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|rate| rate.bits() == value)
    }

    /// The four-bit value of bits 11 to 14.
    #[must_use]
    pub const fn bits(self) -> u8 {
        match self {
            Self::V27terAt2400 => 0b0000,
            Self::V27terAt4800 => 0b0100,
            Self::V29At7200 => 0b1100,
            Self::V29At9600 => 0b1000,
            Self::V17At7200 => 0b1101,
            Self::V17At9600 => 0b1001,
            Self::V17At12000 => 0b0101,
            Self::V17At14400 => 0b0001,
        }
    }

    /// The rate in bit/s.
    #[must_use]
    pub const fn bit_rate(self) -> u32 {
        match self {
            Self::V27terAt2400 => 2400,
            Self::V27terAt4800 => 4800,
            Self::V29At7200 | Self::V17At7200 => 7200,
            Self::V29At9600 | Self::V17At9600 => 9600,
            Self::V17At12000 => 12_000,
            Self::V17At14400 => 14_400,
        }
    }
}

/// A received DIS, DTC or DCS information field.
///
/// Bits the sender did not transmit read as `None`: past the end of the FIF, or past the first octet
/// whose extend bit is 0. Which bits mean what depends on the signal (Table 2 has a DIS/DTC column
/// and a DCS column); the accessors say which they apply to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities<'a> {
    octets: &'a [u8],
}

impl<'a> Capabilities<'a> {
    /// Take the FIF of a DIS, DTC or DCS frame.
    ///
    /// # Errors
    /// [`T30Error::FifLength`] when it is shorter than the basic capabilities (bits 1 to 24).
    pub fn parse(fif: &'a [u8]) -> Result<Self, T30Error> {
        if fif.len() < BASIC_OCTETS {
            return Err(T30Error::FifLength {
                signal: "DIS/DTC/DCS",
                minimum: BASIC_OCTETS,
                length: fif.len(),
            });
        }
        // Table 2 note 5: an extend bit of 0 ends the field. Octets after it are not part of it.
        let mut length = BASIC_OCTETS;
        while length < fif.len() && fif[length - 1] & 0x01 != 0 {
            length += 1;
        }
        Ok(Self {
            octets: &fif[..length],
        })
    }

    /// The octets that make up the field (up to and including the last one the extend bits reach).
    #[must_use]
    pub fn octets(&self) -> &'a [u8] {
        self.octets
    }

    /// Bit `number` (1-based, Table 2 numbering), or `None` if it was not transmitted.
    #[must_use]
    pub fn bit(&self, number: u16) -> Option<bool> {
        let index = usize::from(number.checked_sub(1)?);
        let octet = self.octets.get(index / 8)?;
        Some(octet & (0x80 >> (index % 8)) != 0)
    }

    /// `width` bits from bit `first` on, the lowest-numbered bit most significant. `None` if any of
    /// them was not transmitted. `width` is at most 8.
    #[must_use]
    pub fn field(&self, first: u16, width: u16) -> Option<u8> {
        let mut value = 0u8;
        for number in first..first.checked_add(width.min(8))? {
            value = (value << 1) | u8::from(self.bit(number)?);
        }
        Some(value)
    }

    /// Bit 3: real-time Internet fax (T.38).
    #[must_use]
    pub fn t38(&self) -> Option<bool> {
        self.bit(bits::T38)
    }

    /// Bit 10: receiver fax operation.
    #[must_use]
    pub fn receiver(&self) -> Option<bool> {
        self.bit(bits::RECEIVER)
    }

    /// DIS/DTC bits 11 to 14: the modems on offer.
    #[must_use]
    pub fn modem_capability(&self) -> Option<ModemCapability> {
        self.field(bits::DATA_SIGNALLING_RATE, 4)
            .map(ModemCapability::from_bits)
    }

    /// DCS/CTC bits 11 to 14: the selected rate.
    ///
    /// # Errors
    /// [`T30Error::SignallingRate`] for a value Table 2 marks invalid, reserved or not used in a DCS.
    pub fn signalling_rate(&self) -> Result<SignallingRate, T30Error> {
        // Always present: bits 11 to 14 are inside the basic octets `parse` requires.
        let value = self.field(bits::DATA_SIGNALLING_RATE, 4).unwrap_or(0xFF);
        SignallingRate::from_bits(value).ok_or(T30Error::SignallingRate(value))
    }

    /// Bit 15: R8 x 7.7 lines/mm (fine resolution).
    #[must_use]
    pub fn fine(&self) -> Option<bool> {
        self.bit(bits::FINE)
    }

    /// Bit 16: two-dimensional coding (MR).
    #[must_use]
    pub fn two_dimensional(&self) -> Option<bool> {
        self.bit(bits::TWO_DIMENSIONAL)
    }

    /// Bits 17 and 18, raw: recording width. In a DCS `00` is 215 mm, `01` 303 mm, `10` 255 mm; in a
    /// DIS/DTC `00` is 215 mm only, `01` all three, `10` 215 and 255 mm (Table 2).
    #[must_use]
    pub fn recording_width(&self) -> Option<u8> {
        self.field(bits::RECORDING_WIDTH, 2)
    }

    /// Bits 19 and 20, raw: recording length. `00` A4, `01` unlimited, `10` B4 in a DCS; `10` is
    /// "A4 and B4" in a DIS/DTC (Table 2).
    #[must_use]
    pub fn recording_length(&self) -> Option<u8> {
        self.field(bits::RECORDING_LENGTH, 2)
    }

    /// Bits 21 to 23, raw: minimum scan line time (Table 2; `111` is 0 ms).
    #[must_use]
    pub fn minimum_scan_line_time(&self) -> Option<u8> {
        self.field(bits::MINIMUM_SCAN_LINE_TIME, 3)
    }

    /// Bit 27: error correction mode.
    #[must_use]
    pub fn ecm(&self) -> Option<bool> {
        self.bit(bits::ECM)
    }

    /// DCS bit 28: 64-octet ECM frames (0 means 256).
    #[must_use]
    pub fn frame_size_64(&self) -> Option<bool> {
        self.bit(bits::FRAME_SIZE_64)
    }

    /// Bit 31: T.6 coding (MMR).
    #[must_use]
    pub fn t6(&self) -> Option<bool> {
        self.bit(bits::T6)
    }

    /// Bit 41: R8 x 15.4 lines/mm (superfine).
    #[must_use]
    pub fn superfine(&self) -> Option<bool> {
        self.bit(bits::SUPERFINE)
    }

    /// Bit 44: inch-based resolution (preferred in a DIS/DTC, selected in a DCS).
    #[must_use]
    pub fn inch_based(&self) -> Option<bool> {
        self.bit(bits::INCH_BASED)
    }

    /// DIS/DTC bit 45: metric-based resolution preferred.
    #[must_use]
    pub fn metric_preferred(&self) -> Option<bool> {
        self.bit(bits::METRIC_PREFERRED)
    }

    /// Bit 76: North American Letter.
    #[must_use]
    pub fn letter(&self) -> Option<bool> {
        self.bit(bits::LETTER)
    }

    /// Bit 77: North American Legal.
    #[must_use]
    pub fn legal(&self) -> Option<bool> {
        self.bit(bits::LEGAL)
    }
}

/// Builds a DIS, DTC or DCS information field bit by bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CapabilitiesBuilder {
    octets: [u8; MAX_OCTETS],
}

impl CapabilitiesBuilder {
    /// All bits 0.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set or clear bit `number` (1 to 128). Extend bits are managed by [`Self::encode`]; setting
    /// one here has no effect on the output.
    ///
    /// # Errors
    /// [`T30Error::CapabilityBit`] for a bit number outside 1 to 128.
    pub fn set(&mut self, number: u16, value: bool) -> Result<&mut Self, T30Error> {
        let index = usize::from(number.wrapping_sub(1));
        if number == 0 || index / 8 >= MAX_OCTETS {
            return Err(T30Error::CapabilityBit(number));
        }
        let mask = 0x80 >> (index % 8);
        if value {
            self.octets[index / 8] |= mask;
        } else {
            self.octets[index / 8] &= !mask;
        }
        Ok(self)
    }

    /// Write `value` into `width` bits from bit `first` on, the lowest-numbered bit most
    /// significant (`width` at most 8; higher bits of `value` are ignored).
    ///
    /// # Errors
    /// [`T30Error::CapabilityBit`] if the field reaches past bit 128.
    pub fn set_field(&mut self, first: u16, width: u16, value: u8) -> Result<&mut Self, T30Error> {
        let width = width.min(8);
        for offset in 0..width {
            let bit = (value >> (width - 1 - offset)) & 1 != 0;
            self.set(first + offset, bit)?;
        }
        Ok(self)
    }

    /// Bits 11 to 14 for a DIS or DTC.
    pub fn modem_capability(&mut self, modems: ModemCapability) -> &mut Self {
        // Bits 11 to 14 are always in range.
        let _ = self.set_field(bits::DATA_SIGNALLING_RATE, 4, modems.bits());
        self
    }

    /// Bits 11 to 14 for a DCS or CTC.
    pub fn signalling_rate(&mut self, rate: SignallingRate) -> &mut Self {
        let _ = self.set_field(bits::DATA_SIGNALLING_RATE, 4, rate.bits());
        self
    }

    /// Append the field to `out`: the basic three octets plus every further octet up to the last
    /// one with a bit set, with the extend bit (24, 32, ...) of each octet but the last set.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut length = BASIC_OCTETS;
        for (index, octet) in self.octets.iter().enumerate().skip(BASIC_OCTETS) {
            // The extend bit itself is not content.
            if octet & !0x01 != 0 {
                length = index + 1;
            }
        }
        for (index, &octet) in self.octets[..length].iter().enumerate() {
            // Bits 8 and 16 are capabilities; the extend fields start at bit 24 (octet 3).
            if index < BASIC_OCTETS - 1 {
                out.push(octet);
            } else {
                out.push((octet & !0x01) | u8::from(index + 1 < length));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The DIS FIF from the v2-ecm fixture (side B, spandsp's receiver).
    const FIXTURE_DIS: [u8; 10] = [0x20, 0x77, 0x1F, 0x23, 0x01, 0x89, 0x01, 0x01, 0x01, 0x18];

    #[test]
    fn reads_the_fixture_dis_as_wireshark_does() {
        // Wireshark 4.6.4: T.38 set, receiver, rate 0x0d (V.27 ter, V.29 and V.17), fine, 2-D,
        // width 0x00, length 0x01 (unlimited), scan line time 0x07, ECM, T.6, superfine, metric
        // preferred, inch not preferred, letter and legal.
        let dis = Capabilities::parse(&FIXTURE_DIS).unwrap();
        assert_eq!(dis.t38(), Some(true));
        assert_eq!(dis.receiver(), Some(true));
        assert_eq!(
            dis.modem_capability(),
            Some(ModemCapability::V27terV29AndV17)
        );
        assert_eq!(dis.fine(), Some(true));
        assert_eq!(dis.two_dimensional(), Some(true));
        assert_eq!(dis.recording_width(), Some(0));
        assert_eq!(dis.recording_length(), Some(1));
        assert_eq!(dis.minimum_scan_line_time(), Some(7));
        assert_eq!(dis.ecm(), Some(true));
        assert_eq!(dis.t6(), Some(true));
        assert_eq!(dis.superfine(), Some(true));
        assert_eq!(dis.metric_preferred(), Some(true));
        assert_eq!(dis.inch_based(), Some(false));
        assert_eq!(dis.letter(), Some(true));
        assert_eq!(dis.legal(), Some(true));
        assert_eq!(dis.octets().len(), 10);
    }

    #[test]
    fn bits_past_the_last_extend_are_absent() {
        // Octet 3 has its extend bit (24) clear: octet 4 is not part of the field.
        let caps = Capabilities::parse(&[0x00, 0x00, 0x00, 0xFF]).unwrap();
        assert_eq!(caps.octets().len(), 3);
        assert_eq!(caps.bit(24), Some(false));
        assert_eq!(caps.bit(25), None);
        assert_eq!(caps.ecm(), None);
        assert_eq!(caps.bit(0), None);
    }

    #[test]
    fn an_extend_bit_without_a_following_octet_ends_at_the_data() {
        let caps = Capabilities::parse(&[0x00, 0x00, 0x01]).unwrap();
        assert_eq!(caps.octets().len(), 3);
        assert_eq!(caps.ecm(), None);
    }

    #[test]
    fn a_fif_shorter_than_the_basic_bits_is_refused() {
        assert_eq!(
            Capabilities::parse(&[0x00, 0x00]),
            Err(T30Error::FifLength {
                signal: "DIS/DTC/DCS",
                minimum: 3,
                length: 2
            })
        );
    }

    #[test]
    fn dcs_rates_follow_table_2() {
        for (value, rate, bit_rate) in [
            (0b0000, SignallingRate::V27terAt2400, 2400),
            (0b0100, SignallingRate::V27terAt4800, 4800),
            (0b1000, SignallingRate::V29At9600, 9600),
            (0b1100, SignallingRate::V29At7200, 7200),
            (0b0001, SignallingRate::V17At14400, 14_400),
            (0b0101, SignallingRate::V17At12000, 12_000),
            (0b1001, SignallingRate::V17At9600, 9600),
            (0b1101, SignallingRate::V17At7200, 7200),
        ] {
            // Bits 11 to 14 are the third to sixth bits of octet 2.
            let fif = [0x00, value << 2, 0x00];
            let dcs = Capabilities::parse(&fif).unwrap();
            assert_eq!(dcs.signalling_rate(), Ok(rate));
            assert_eq!(rate.bit_rate(), bit_rate);
            assert_eq!(rate.bits(), value);
        }
        for invalid in [0b0010, 0b0110, 0b1010, 0b1110, 0b0011, 0b1111] {
            let fif = [0x00, invalid << 2, 0x00];
            let dcs = Capabilities::parse(&fif).unwrap();
            assert_eq!(
                dcs.signalling_rate(),
                Err(T30Error::SignallingRate(invalid))
            );
        }
    }

    #[test]
    fn builder_reproduces_the_fixture_dis() {
        let mut builder = CapabilitiesBuilder::new();
        for bit in [
            bits::T38,
            bits::RECEIVER,
            bits::FINE,
            bits::TWO_DIMENSIONAL,
            bits::ECM,
            bits::T6,
            bits::SUPERFINE,
            bits::METRIC_PREFERRED,
            bits::LETTER,
            bits::LEGAL,
        ] {
            builder.set(bit, true).unwrap();
        }
        builder
            .modem_capability(ModemCapability::V27terV29AndV17)
            .set_field(bits::RECORDING_LENGTH, 2, 0b01)
            .unwrap()
            .set_field(bits::MINIMUM_SCAN_LINE_TIME, 3, 0b111)
            .unwrap();
        let mut out = Vec::new();
        builder.encode(&mut out);
        assert_eq!(out, FIXTURE_DIS);
    }

    #[test]
    fn builder_writes_the_basic_octets_with_no_extend() {
        let mut out = Vec::new();
        CapabilitiesBuilder::new()
            .signalling_rate(SignallingRate::V17At14400)
            .encode(&mut out);
        assert_eq!(out, [0x00, 0x04, 0x00]);
    }

    #[test]
    fn builder_refuses_bits_outside_the_table() {
        let mut builder = CapabilitiesBuilder::new();
        assert_eq!(builder.set(0, true).err(), Some(T30Error::CapabilityBit(0)));
        assert_eq!(
            builder.set(129, true).err(),
            Some(T30Error::CapabilityBit(129))
        );
        assert!(builder.set(128, true).is_ok());
    }

    #[test]
    fn builder_output_parses_back_bit_for_bit() {
        for number in 1..=128u16 {
            if number >= 24 && number % 8 == 0 {
                continue;
            }
            let mut builder = CapabilitiesBuilder::new();
            builder.set(number, true).unwrap();
            let mut out = Vec::new();
            builder.encode(&mut out);
            let caps = Capabilities::parse(&out).unwrap();
            assert_eq!(caps.octets().len(), out.len(), "bit {number}");
            for other in 1..=u16::try_from(out.len() * 8).unwrap() {
                let extend = other >= 24 && other % 8 == 0;
                if !extend {
                    assert_eq!(
                        caps.bit(other),
                        Some(other == number),
                        "bit {number}/{other}"
                    );
                }
            }
        }
    }
}
