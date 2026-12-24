//! Subscriber identifications: CSI, TSI, CIG and the other 20-digit numeric fields.
//!
//! T.30 §5.3.6.2.4 to §5.3.6.2.6: 20 characters from Table 3 (digits, "+" and space), "the least
//! significant bit of the least significant digit shall be the first bit transmitted". The least
//! significant digit is the last character of the number as written, so the characters go out last
//! first, each one LSB first. T.38 puts the first transmitted bit in the most significant bit of an
//! octet (T.38 §7.1.2), which makes each octet the character bit-reversed. A short number sits at the
//! least significant end of the 20 digits, with spaces filling the most significant positions, so on
//! the wire its last digit comes first and the padding last (as spandsp sends it).

use super::T30Error;

/// Octets of every identification field.
pub const IDENT_OCTETS: usize = 20;

fn allowed(character: u8) -> bool {
    // Table 3 without "*" and "#", which §5.3.6.2.4 excludes.
    character.is_ascii_digit() || character == b'+' || character == b' '
}

/// Decode an identification FIF into the number it carries, without its padding.
///
/// Returns the characters as written (most significant first) in `out`, which is cleared first, and
/// trimmed of leading and trailing spaces.
///
/// # Errors
/// [`T30Error::FifLength`] unless the FIF is exactly 20 octets, and [`T30Error::IdentCharacter`] for
/// a character outside Table 3.
pub fn decode(fif: &[u8], out: &mut String) -> Result<(), T30Error> {
    out.clear();
    if fif.len() != IDENT_OCTETS {
        return Err(T30Error::FifLength {
            signal: "identification",
            minimum: IDENT_OCTETS,
            length: fif.len(),
        });
    }
    for &octet in fif.iter().rev() {
        let character = octet.reverse_bits();
        if !allowed(character) {
            out.clear();
            return Err(T30Error::IdentCharacter(character));
        }
        out.push(char::from(character));
    }
    let trimmed = out.trim();
    if trimmed.len() != out.len() {
        let (start, length) = (out.len() - out.trim_start().len(), trimmed.len());
        out.drain(..start);
        out.truncate(length);
    }
    Ok(())
}

/// Encode `number` as an identification FIF, appending 20 octets to `out`.
///
/// # Errors
/// [`T30Error::IdentTooLong`] for more than 20 characters and [`T30Error::IdentCharacter`] for a
/// character outside Table 3. Nothing is appended on error.
pub fn encode(number: &str, out: &mut Vec<u8>) -> Result<(), T30Error> {
    let bytes = number.as_bytes();
    if bytes.len() > IDENT_OCTETS {
        return Err(T30Error::IdentTooLong(bytes.len()));
    }
    if let Some(&bad) = bytes.iter().find(|&&character| !allowed(character)) {
        return Err(T30Error::IdentCharacter(bad));
    }
    let padding = IDENT_OCTETS - bytes.len();
    out.extend(bytes.iter().rev().map(|character| character.reverse_bits()));
    out.extend(std::iter::repeat_n(b' '.reverse_bits(), padding));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The CSI FIF spandsp sent in the fixtures for the number "0002" (Wireshark: Number:0002):
    /// '2', '0', '0', '0' bit-reversed, then 16 spaces.
    const FIXTURE_CSI: [u8; 20] = [
        0x4C, 0x0C, 0x0C, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
        0x04, 0x04, 0x04, 0x04, 0x04,
    ];

    #[test]
    fn decodes_the_fixture_csi() {
        let mut number = String::new();
        decode(&FIXTURE_CSI, &mut number).unwrap();
        assert_eq!(number, "0002");
    }

    #[test]
    fn encodes_the_fixture_csi() {
        let mut out = Vec::new();
        encode("0002", &mut out).unwrap();
        assert_eq!(out, FIXTURE_CSI);
    }

    #[test]
    fn a_full_international_number_round_trips() {
        let mut out = Vec::new();
        encode("+00 1 01 0000000001", &mut out).unwrap();
        assert_eq!(out.len(), 20);
        let mut number = String::new();
        decode(&out, &mut number).unwrap();
        assert_eq!(number, "+00 1 01 0000000001");
    }

    #[test]
    fn spaces_inside_the_number_are_kept() {
        let mut out = Vec::new();
        encode(" 12 3 ", &mut out).unwrap();
        let mut number = String::new();
        decode(&out, &mut number).unwrap();
        assert_eq!(number, "12 3");
    }

    #[test]
    fn an_all_space_ident_decodes_empty() {
        let mut number = String::from("stale");
        decode(&[0x04; 20], &mut number).unwrap();
        assert_eq!(number, "");
    }

    #[test]
    fn refuses_characters_outside_table_3() {
        let mut out = Vec::new();
        assert_eq!(
            encode("12#4", &mut out),
            Err(T30Error::IdentCharacter(b'#'))
        );
        assert_eq!(encode("abc", &mut out), Err(T30Error::IdentCharacter(b'a')));
        assert!(out.is_empty());
        let mut fif = FIXTURE_CSI;
        fif[19] = b'*'.reverse_bits();
        let mut number = String::new();
        assert_eq!(
            decode(&fif, &mut number),
            Err(T30Error::IdentCharacter(b'*'))
        );
        assert!(number.is_empty());
    }

    #[test]
    fn refuses_wrong_lengths() {
        let mut out = Vec::new();
        assert_eq!(
            encode("012345678901234567890", &mut out),
            Err(T30Error::IdentTooLong(21))
        );
        let mut number = String::new();
        assert_eq!(
            decode(&FIXTURE_CSI[..19], &mut number),
            Err(T30Error::FifLength {
                signal: "identification",
                minimum: 20,
                length: 19
            })
        );
    }
}
