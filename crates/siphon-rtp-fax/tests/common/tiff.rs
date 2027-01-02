//! The strips of the fixture TIFF files, for the tests and benches that need the coded pages in
//! them. Not a TIFF reader: it trusts the file (one we generated) and indexes it directly.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

/// The strips of a TIFF file, one per page: enough of TIFF 6.0 §2 to find them, for a file we
/// generated ourselves.
pub fn strips(data: &[u8]) -> Vec<Vec<u8>> {
    let little = &data[..2] == b"II";
    let u16_at = |at: usize| {
        let bytes = [data[at], data[at + 1]];
        if little {
            u16::from_le_bytes(bytes)
        } else {
            u16::from_be_bytes(bytes)
        }
    };
    let u32_at = |at: usize| {
        let bytes = [data[at], data[at + 1], data[at + 2], data[at + 3]];
        if little {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        }
    };
    let value = |entry: usize| {
        if u16_at(entry + 2) == 3 {
            u32::from(u16_at(entry + 8))
        } else {
            u32_at(entry + 8)
        }
    };
    let mut strips = Vec::new();
    let mut ifd = u32_at(4) as usize;
    while ifd != 0 {
        let count = usize::from(u16_at(ifd));
        let (mut offset, mut length) = (None, None);
        for index in 0..count {
            let entry = ifd + 2 + 12 * index;
            match u16_at(entry) {
                273 => offset = Some(value(entry) as usize),
                279 => length = Some(value(entry) as usize),
                _ => {}
            }
        }
        let (offset, length) = (offset.unwrap(), length.unwrap());
        strips.push(data[offset..offset + length].to_vec());
        ifd = u32_at(ifd + 2 + 12 * count) as usize;
    }
    strips
}
