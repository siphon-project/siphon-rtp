//! The code words of ITU-T T.4 (07/2003) Tables 2, 3a, 3b and 4, written as the bit strings the
//! Recommendation prints, so each row can be checked against it by eye. T.6 Tables 1 to 3 are the
//! same codes.

/// A code word, right-aligned in `bits`, `length` bits long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Code {
    pub(crate) bits: u16,
    pub(crate) length: u8,
}

/// A code word from its bit string, at compile time. Not a valid string fails the build.
const fn code(bits: &str) -> Code {
    let bytes = bits.as_bytes();
    assert!(!bytes.is_empty() && bytes.len() <= 16);
    let mut value = 0u16;
    let mut index = 0;
    while index < bytes.len() {
        assert!(bytes[index] == b'0' || bytes[index] == b'1');
        value = (value << 1) | (bytes[index] - b'0') as u16;
        index += 1;
    }
    Code {
        bits: value,
        length: bytes.len() as u8,
    }
}

/// T.4 Table 2: white terminating codes, indexed by run length 0 to 63.
#[rustfmt::skip]
pub(crate) const WHITE_TERMINATING: [Code; 64] = [
    code("00110101"), code("000111"), code("0111"), code("1000"), // 0-3
    code("1011"), code("1100"), code("1110"), code("1111"), // 4-7
    code("10011"), code("10100"), code("00111"), code("01000"), // 8-11
    code("001000"), code("000011"), code("110100"), code("110101"), // 12-15
    code("101010"), code("101011"), code("0100111"), code("0001100"), // 16-19
    code("0001000"), code("0010111"), code("0000011"), code("0000100"), // 20-23
    code("0101000"), code("0101011"), code("0010011"), code("0100100"), // 24-27
    code("0011000"), code("00000010"), code("00000011"), code("00011010"), // 28-31
    code("00011011"), code("00010010"), code("00010011"), code("00010100"), // 32-35
    code("00010101"), code("00010110"), code("00010111"), code("00101000"), // 36-39
    code("00101001"), code("00101010"), code("00101011"), code("00101100"), // 40-43
    code("00101101"), code("00000100"), code("00000101"), code("00001010"), // 44-47
    code("00001011"), code("01010010"), code("01010011"), code("01010100"), // 48-51
    code("01010101"), code("00100100"), code("00100101"), code("01011000"), // 52-55
    code("01011001"), code("01011010"), code("01011011"), code("01001010"), // 56-59
    code("01001011"), code("00110010"), code("00110011"), code("00110100"), // 60-63
];

/// T.4 Table 2: black terminating codes, indexed by run length 0 to 63.
#[rustfmt::skip]
pub(crate) const BLACK_TERMINATING: [Code; 64] = [
    code("0000110111"), code("010"), code("11"), code("10"), // 0-3
    code("011"), code("0011"), code("0010"), code("00011"), // 4-7
    code("000101"), code("000100"), code("0000100"), code("0000101"), // 8-11
    code("0000111"), code("00000100"), code("00000111"), code("000011000"), // 12-15
    code("0000010111"), code("0000011000"), code("0000001000"), code("00001100111"), // 16-19
    code("00001101000"), code("00001101100"), code("00000110111"), code("00000101000"), // 20-23
    code("00000010111"), code("00000011000"), code("000011001010"), code("000011001011"), // 24-27
    code("000011001100"), code("000011001101"), code("000001101000"), code("000001101001"), // 28-31
    code("000001101010"), code("000001101011"), code("000011010010"), code("000011010011"), // 32-35
    code("000011010100"), code("000011010101"), code("000011010110"), code("000011010111"), // 36-39
    code("000001101100"), code("000001101101"), code("000011011010"), code("000011011011"), // 40-43
    code("000001010100"), code("000001010101"), code("000001010110"), code("000001010111"), // 44-47
    code("000001100100"), code("000001100101"), code("000001010010"), code("000001010011"), // 48-51
    code("000000100100"), code("000000110111"), code("000000111000"), code("000000100111"), // 52-55
    code("000000101000"), code("000001011000"), code("000001011001"), code("000000101011"), // 56-59
    code("000000101100"), code("000001011010"), code("000001100110"), code("000001100111"), // 60-63
];

/// T.4 Table 3a: white make-up codes, index i for run length 64 * (i + 1), 64 to 1728.
#[rustfmt::skip]
pub(crate) const WHITE_MAKE_UP: [Code; 27] = [
    code("11011"), code("10010"), code("010111"), code("0110111"), // 64-256
    code("00110110"), code("00110111"), code("01100100"), code("01100101"), // 320-512
    code("01101000"), code("01100111"), code("011001100"), code("011001101"), // 576-768
    code("011010010"), code("011010011"), code("011010100"), code("011010101"), // 832-1024
    code("011010110"), code("011010111"), code("011011000"), code("011011001"), // 1088-1280
    code("011011010"), code("011011011"), code("010011000"), code("010011001"), // 1344-1536
    code("010011010"), code("011000"), code("010011011"), // 1600-1728
];

/// T.4 Table 3a: black make-up codes, index i for run length 64 * (i + 1), 64 to 1728.
#[rustfmt::skip]
pub(crate) const BLACK_MAKE_UP: [Code; 27] = [
    code("0000001111"), code("000011001000"), code("000011001001"), code("000001011011"), // 64-256
    code("000000110011"), code("000000110100"), code("000000110101"), code("0000001101100"), // 320-512
    code("0000001101101"), code("0000001001010"), code("0000001001011"), code("0000001001100"), // 576-768
    code("0000001001101"), code("0000001110010"), code("0000001110011"), code("0000001110100"), // 832-1024
    code("0000001110101"), code("0000001110110"), code("0000001110111"), code("0000001010010"), // 1088-1280
    code("0000001010011"), code("0000001010100"), code("0000001010101"), code("0000001011010"), // 1344-1536
    code("0000001011011"), code("0000001100100"), code("0000001100101"), // 1600-1728
];

/// T.4 Table 3b: make-up codes of both colours, index i for run length 1792 + 64 * i, 1792 to
/// 2560. Longer runs repeat the 2560 code (Table 3b note).
#[rustfmt::skip]
pub(crate) const EXTENDED_MAKE_UP: [Code; 13] = [
    code("00000001000"), code("00000001100"), code("00000001101"), code("000000010010"), // 1792-1984
    code("000000010011"), code("000000010100"), code("000000010101"), code("000000010110"), // 2048-2240
    code("000000010111"), code("000000011100"), code("000000011101"), code("000000011110"), // 2304-2496
    code("000000011111"), // 2560-2560
];

/// T.4 Table 3a: end of line.
pub(crate) const EOL: Code = code("000000000001");

/// T.4 Table 4: pass mode.
pub(crate) const PASS: Code = code("0001");
/// T.4 Table 4: horizontal mode, followed by the two runs' codes.
pub(crate) const HORIZONTAL: Code = code("001");
/// T.4 Table 4: vertical mode, a1 just under b1.
pub(crate) const VERTICAL_0: Code = code("1");
/// T.4 Table 4: vertical mode, a1 one pel right of b1.
pub(crate) const VERTICAL_RIGHT_1: Code = code("011");
/// T.4 Table 4: vertical mode, a1 two pels right of b1.
pub(crate) const VERTICAL_RIGHT_2: Code = code("000011");
/// T.4 Table 4: vertical mode, a1 three pels right of b1.
pub(crate) const VERTICAL_RIGHT_3: Code = code("0000011");
/// T.4 Table 4: vertical mode, a1 one pel left of b1.
pub(crate) const VERTICAL_LEFT_1: Code = code("010");
/// T.4 Table 4: vertical mode, a1 two pels left of b1.
pub(crate) const VERTICAL_LEFT_2: Code = code("000010");
/// T.4 Table 4: vertical mode, a1 three pels left of b1.
pub(crate) const VERTICAL_LEFT_3: Code = code("0000010");
/// T.4 Table 4: the two-dimensional extension prefix `0000001`, before three extension bits.
#[cfg(test)]
pub(crate) const EXTENSION_2D_PREFIX: Code = code("0000001");

#[cfg(test)]
mod tests {
    use super::*;

    fn bit_string(code: Code) -> String {
        format!("{:0width$b}", code.bits, width = usize::from(code.length))
    }

    fn assert_prefix_free(codes: &[Code]) {
        for (index, first) in codes.iter().enumerate() {
            assert!((1..=16).contains(&first.length));
            assert!(u32::from(first.bits) < (1_u32 << first.length));
            for second in &codes[index + 1..] {
                let (shorter, longer) = if first.length <= second.length {
                    (first, second)
                } else {
                    (second, first)
                };
                assert_ne!(
                    longer.bits >> (longer.length - shorter.length),
                    shorter.bits,
                    "{} is a prefix of {}",
                    bit_string(*shorter),
                    bit_string(*longer),
                );
            }
        }
    }

    fn colour_codes(terminating: &[Code; 64], make_up: &[Code; 27]) -> Vec<Code> {
        terminating
            .iter()
            .chain(make_up)
            .chain(&EXTENDED_MAKE_UP)
            .copied()
            .collect()
    }

    #[test]
    fn white_codes_including_end_of_line_are_prefix_free() {
        let mut codes = colour_codes(&WHITE_TERMINATING, &WHITE_MAKE_UP);
        codes.push(EOL);
        assert_prefix_free(&codes);
    }

    #[test]
    fn black_codes_including_end_of_line_are_prefix_free() {
        let mut codes = colour_codes(&BLACK_TERMINATING, &BLACK_MAKE_UP);
        codes.push(EOL);
        assert_prefix_free(&codes);
    }

    fn assert_kraft_inequality(codes: &[Code]) {
        // Scale every term by 2^16 to check the sum with exact integer arithmetic.
        let capacity = 1_u32 << 16;
        let mut total = 0_u32;
        for code in codes {
            assert!((1..=16).contains(&code.length));
            total += 1_u32 << (16 - code.length);
        }
        assert!(
            total <= capacity,
            "Kraft sum {total}/{capacity} exceeds one"
        );
    }

    #[test]
    fn white_codes_without_end_of_line_satisfy_kraft_inequality() {
        assert_kraft_inequality(&colour_codes(&WHITE_TERMINATING, &WHITE_MAKE_UP));
    }

    #[test]
    fn black_codes_without_end_of_line_satisfy_kraft_inequality() {
        assert_kraft_inequality(&colour_codes(&BLACK_TERMINATING, &BLACK_MAKE_UP));
    }

    #[test]
    fn two_dimensional_mode_codes_are_prefix_free() {
        assert_prefix_free(&[
            PASS,
            HORIZONTAL,
            VERTICAL_0,
            VERTICAL_RIGHT_1,
            VERTICAL_RIGHT_2,
            VERTICAL_RIGHT_3,
            VERTICAL_LEFT_1,
            VERTICAL_LEFT_2,
            VERTICAL_LEFT_3,
            EXTENSION_2D_PREFIX,
        ]);
    }

    #[test]
    fn terminating_codes_match_table_two() {
        for (run, white, black) in [
            (0, "00110101", "0000110111"),
            (1, "000111", "010"),
            (2, "0111", "11"),
            (7, "1111", "00011"),
            (12, "001000", "0000111"),
            (18, "0100111", "0000001000"),
            (26, "0010011", "000011001010"),
            (32, "00011011", "000001101010"),
            (33, "00010010", "000001101011"),
            (45, "00000100", "000001010101"),
            (52, "01010101", "000000100100"),
            (63, "00110100", "000001100111"),
        ] {
            assert_eq!(bit_string(WHITE_TERMINATING[run]), white, "white {run}");
            assert_eq!(bit_string(BLACK_TERMINATING[run]), black, "black {run}");
        }
    }

    #[test]
    fn make_up_codes_match_table_three_a() {
        for (run, white, black) in [
            (64, "11011", "0000001111"),
            (128, "10010", "000011001000"),
            (192, "010111", "000011001001"),
            (256, "0110111", "000001011011"),
            (448, "01100100", "000000110101"),
            (512, "01100101", "0000001101100"),
            (704, "011001100", "0000001001011"),
            (1024, "011010101", "0000001110100"),
            (1280, "011011001", "0000001010010"),
            (1472, "010011000", "0000001010101"),
            (1664, "011000", "0000001100100"),
            (1728, "010011011", "0000001100101"),
        ] {
            let index = run / 64 - 1;
            assert_eq!(bit_string(WHITE_MAKE_UP[index]), white, "white {run}");
            assert_eq!(bit_string(BLACK_MAKE_UP[index]), black, "black {run}");
        }
        assert_eq!(bit_string(EOL), "000000000001");
    }

    #[test]
    fn two_dimensional_mode_codes_match_table_four() {
        for (code, expected) in [
            (PASS, "0001"),
            (HORIZONTAL, "001"),
            (VERTICAL_0, "1"),
            (VERTICAL_RIGHT_1, "011"),
            (VERTICAL_RIGHT_2, "000011"),
            (VERTICAL_RIGHT_3, "0000011"),
            (VERTICAL_LEFT_1, "010"),
            (VERTICAL_LEFT_2, "000010"),
            (VERTICAL_LEFT_3, "0000010"),
            (EXTENSION_2D_PREFIX, "0000001"),
        ] {
            assert_eq!(bit_string(code), expected);
        }
    }

    #[test]
    fn extended_make_up_codes_match_table_three_b() {
        for (run, expected) in [
            (1792, "00000001000"),
            (1856, "00000001100"),
            (1920, "00000001101"),
            (1984, "000000010010"),
            (2048, "000000010011"),
            (2112, "000000010100"),
            (2176, "000000010101"),
            (2240, "000000010110"),
            (2304, "000000010111"),
            (2368, "000000011100"),
            (2432, "000000011101"),
            (2496, "000000011110"),
            (2560, "000000011111"),
        ] {
            assert_eq!(
                bit_string(EXTENDED_MAKE_UP[(run - 1792) / 64]),
                expected,
                "run {run}",
            );
        }
    }
}
