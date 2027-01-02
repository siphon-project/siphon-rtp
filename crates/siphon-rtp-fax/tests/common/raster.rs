//! The oracle for decoded pages: Pillow's digest of every row of the fixture pages, written by
//! `tools/fax-fixtures/raster_digest.py` into `source-rows.txt`.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;

/// FNV-1a 64, as `raster_digest.py` computes it.
pub fn fnv1a64(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325, |digest, &octet| {
        (digest ^ u64::from(octet)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// A file under `tests/fixtures`.
pub fn fixture(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(path)
}

/// Pillow's digest of every row of each page of `source.tif`.
pub fn source_digests() -> Vec<Vec<u64>> {
    let mut pages: Vec<Vec<u64>> = Vec::new();
    for line in fs::read_to_string(fixture("t38/source-rows.txt"))
        .unwrap()
        .lines()
    {
        let fields: Vec<&str> = line.split(' ').collect();
        let page: usize = fields[0].parse().unwrap();
        let first: usize = fields[1].parse().unwrap();
        let last: usize = fields[2].parse().unwrap();
        let digest = u64::from_str_radix(fields[3], 16).unwrap();
        if pages.len() < page {
            pages.resize(page, Vec::new());
        }
        assert_eq!(pages[page - 1].len(), first);
        pages[page - 1].extend(std::iter::repeat_n(digest, last - first + 1));
    }
    pages
}

/// Asserts that `rows` are exactly the rows `digests` describe.
pub fn check_rows(what: &str, rows: &[Vec<u8>], digests: &[u64]) {
    assert_eq!(rows.len(), digests.len(), "{what}: lines");
    for (index, (row, &digest)) in rows.iter().zip(digests).enumerate() {
        assert_eq!(fnv1a64(row), digest, "{what}: row {index}");
    }
}
