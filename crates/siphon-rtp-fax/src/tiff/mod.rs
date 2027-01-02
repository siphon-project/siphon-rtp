//! TIFF Class F, the file format fax pages are kept in (TIFF 6.0, and the Class F profile of
//! RFC 2306 that fixes what a fax TIFF holds).
//!
//! - [`reader`]: the pages of a document to send, a strict subset of Class F. Everything outside it
//!   is refused with the reason, since the bytes come from a file the engine was only pointed at.
//! - [`prepare`]: one of those pages coded the way the receiver's DIS allowed.
//! - [`writer`]: received pages into a Class F file, one strip per page, with the received data kept
//!   as it arrived unless lines had to be repaired.
//! - [`collect`]: a received page put together while it arrives: its copy quality, and the clean
//!   data the writer stores.

pub mod collect;
pub mod prepare;
pub mod reader;
pub mod writer;

use thiserror::Error;

use crate::t30::Coding;
use crate::t4::T4Error;

pub use collect::{CollectedPage, PageCollector};
pub use prepare::{PagePreparer, PreparedPage};
pub use reader::{Document, Page};
pub use writer::{FaxQuality, TiffWriter, WrittenPage};

/// The page width this profile takes: 1728 pels, A4 at 8 pels/mm (T.4 §2.1 a). B4 and A3 come later.
pub const PAGE_WIDTH: u16 = 1728;

/// The most pages a document may have. Bounds the work a hostile file can cause; a fax of more
/// pages than this is not one a PBX sends.
pub const MAX_PAGES: usize = 1_000;

/// Horizontal resolution of every T.4 page: 8 pels/mm, recorded as 204 pels per inch (RFC 2306,
/// `XResolution`).
pub const X_DPI: u32 = 204;
/// Vertical resolution of a standard page: 3.85 lines/mm, recorded as 98 lines per inch.
pub const STANDARD_DPI: u32 = 98;
/// Vertical resolution of a fine page: 7.7 lines/mm, recorded as 196 lines per inch.
pub const FINE_DPI: u32 = 196;

/// TIFF tag numbers (TIFF 6.0 Appendix A; the fax tags of RFC 2306).
pub(crate) mod tag {
    pub const NEW_SUBFILE_TYPE: u16 = 254;
    pub const IMAGE_WIDTH: u16 = 256;
    pub const IMAGE_LENGTH: u16 = 257;
    pub const BITS_PER_SAMPLE: u16 = 258;
    pub const COMPRESSION: u16 = 259;
    pub const PHOTOMETRIC: u16 = 262;
    pub const FILL_ORDER: u16 = 266;
    pub const STRIP_OFFSETS: u16 = 273;
    pub const ORIENTATION: u16 = 274;
    pub const SAMPLES_PER_PIXEL: u16 = 277;
    pub const ROWS_PER_STRIP: u16 = 278;
    pub const STRIP_BYTE_COUNTS: u16 = 279;
    pub const X_RESOLUTION: u16 = 282;
    pub const Y_RESOLUTION: u16 = 283;
    pub const PLANAR_CONFIGURATION: u16 = 284;
    pub const T4_OPTIONS: u16 = 292;
    pub const T6_OPTIONS: u16 = 293;
    pub const RESOLUTION_UNIT: u16 = 296;
    pub const PAGE_NUMBER: u16 = 297;
    pub const BAD_FAX_LINES: u16 = 326;
    pub const CLEAN_FAX_DATA: u16 = 327;
    pub const CONSECUTIVE_BAD_FAX_LINES: u16 = 328;
}

/// TIFF field types (TIFF 6.0 §2, "Types").
pub(crate) mod field_type {
    pub const SHORT: u16 = 3;
    pub const LONG: u16 = 4;
    pub const RATIONAL: u16 = 5;
}

/// `Compression` 3: T.4 coding, MH or MR as `T4Options` bit 0 says (TIFF 6.0 §11).
pub(crate) const COMPRESSION_T4: u32 = 3;
/// `Compression` 4: T.6 coding, MMR.
pub(crate) const COMPRESSION_T6: u32 = 4;
/// `T4Options` bit 0: two-dimensional (MR) coding.
pub(crate) const T4_TWO_DIMENSIONAL: u32 = 1;
/// `T4Options` bit 2: fill bits before each EOL so that it ends on an octet boundary.
pub(crate) const T4_FILL_BITS: u32 = 4;

/// Why a TIFF file was refused, or a page could not be prepared or written. The text is the detail
/// the engine reports as `fax-bad-tiff`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TiffError {
    /// Not a TIFF file: no `II*\0` or `MM\0*` header.
    #[error("not a TIFF file")]
    NotTiff,
    /// An offset or count points outside the file.
    #[error("{0} points outside the file")]
    OutOfBounds(&'static str),
    /// The chain of pages loops back on itself.
    #[error("the page chain loops")]
    Loop,
    /// More pages than [`MAX_PAGES`].
    #[error("more than {MAX_PAGES} pages")]
    TooManyPages,
    /// A page lacks a field the profile needs.
    #[error("page {page}: no {field}")]
    Missing {
        /// The page, from 1.
        page: usize,
        /// The field.
        field: &'static str,
    },
    /// A field of another type or count than TIFF 6.0 gives it, or a zero denominator.
    #[error("page {page}: {field} is malformed")]
    Malformed {
        /// The page, from 1.
        page: usize,
        /// The field.
        field: &'static str,
    },
    /// A field holds something this profile does not take.
    #[error("page {page}: {field} {value} is not supported")]
    Unsupported {
        /// The page, from 1.
        page: usize,
        /// The field.
        field: &'static str,
        /// What it holds.
        value: u64,
    },
    /// A resolution other than 204 x 98 or 204 x 196 dpi (or its metric equivalent).
    #[error("page {page}: resolution {x} x {y} per {unit} is not a fax resolution")]
    Resolution {
        /// The page, from 1.
        page: usize,
        /// Horizontal resolution, rounded.
        x: u32,
        /// Vertical resolution, rounded.
        y: u32,
        /// `inch` or `cm`.
        unit: &'static str,
    },
    /// The page's data does not decode, or decodes to fewer lines than its `ImageLength`.
    #[error("page {page}: the coded data {reason}")]
    BadData {
        /// The page, from 1.
        page: usize,
        /// What was wrong.
        reason: String,
    },
    /// A page to write that does not fit the profile, or a file past 4 GiB.
    #[error("cannot write page: {0}")]
    Write(&'static str),
    /// The T.4/T.6 codec refused.
    #[error(transparent)]
    Codec(#[from] T4Error),
}

/// The `Compression` and `T4Options`/`T6Options` values a page coded `coding` is stored with.
pub(crate) fn compression_of(coding: Coding) -> (u32, u32) {
    match coding {
        Coding::Mh => (COMPRESSION_T4, 0),
        Coding::Mr => (COMPRESSION_T4, T4_TWO_DIMENSIONAL),
        Coding::Mmr => (COMPRESSION_T6, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_coding_maps_to_its_compression_and_options() {
        assert_eq!(compression_of(Coding::Mh), (3, 0));
        assert_eq!(compression_of(Coding::Mr), (3, 1));
        assert_eq!(compression_of(Coding::Mmr), (4, 0));
    }

    #[test]
    fn errors_read_as_the_detail_of_a_refusal() {
        assert_eq!(TiffError::NotTiff.to_string(), "not a TIFF file");
        assert_eq!(
            TiffError::OutOfBounds("StripOffsets").to_string(),
            "StripOffsets points outside the file"
        );
        assert_eq!(TiffError::Loop.to_string(), "the page chain loops");
        assert_eq!(TiffError::TooManyPages.to_string(), "more than 1000 pages");
        assert_eq!(
            TiffError::Missing {
                page: 2,
                field: "ImageWidth"
            }
            .to_string(),
            "page 2: no ImageWidth"
        );
        assert_eq!(
            TiffError::Unsupported {
                page: 1,
                field: "ImageWidth",
                value: 2048
            }
            .to_string(),
            "page 1: ImageWidth 2048 is not supported"
        );
        assert_eq!(
            TiffError::Resolution {
                page: 1,
                x: 200,
                y: 200,
                unit: "inch"
            }
            .to_string(),
            "page 1: resolution 200 x 200 per inch is not a fax resolution"
        );
        assert_eq!(
            TiffError::BadData {
                page: 3,
                reason: "has 12 bad lines".into()
            }
            .to_string(),
            "page 3: the coded data has 12 bad lines"
        );
        assert_eq!(
            TiffError::Write("file past 4 GiB").to_string(),
            "cannot write page: file past 4 GiB"
        );
        assert_eq!(
            TiffError::from(T4Error::TooManyLines).to_string(),
            "page longer than 32768 lines"
        );
    }
}
