//! T.4 and T.6 page coding: the MH and MR codes of ITU-T T.4 and the MMR code of T.6, both ways.
//!
//! The receiving side decodes what arrives to judge copy quality (non-ECM) and count lines, and
//! keeps the coded data itself as the received page. The sending side decodes the source page and
//! codes it again in what the receiver's DIS allows. Rows are packed most significant bit first, 1
//! for black, the TIFF `PhotometricInterpretation` 0 layout.

mod bits;
pub mod decode;
pub mod encode;
mod line;
mod tables;

use thiserror::Error;

use crate::t30::PageQuality;

pub use decode::{PageDecoder, PageStats, MAX_PAGE_LINES};
pub use encode::{EncoderConfig, PageEncoder};

/// The widest page T.4 codes: 4864 pels, A3 at 400 pels/25.4 mm (T.4 §2.1 h).
pub const MAX_WIDTH: u16 = 4864;

/// Why a page could not be decoded or encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum T4Error {
    /// A page width that is not a whole number of octets between 8 and [`MAX_WIDTH`].
    #[error("page width {0} is not a multiple of 8 between 8 and 4864 pels")]
    Width(u16),
    /// MMR data that does not decode: under ECM the data was already checked, so the page is lost.
    #[error("MMR data does not decode at line {line}")]
    Corrupt {
        /// Lines decoded before the error.
        line: u32,
    },
    /// More lines than [`MAX_PAGE_LINES`].
    #[error("page longer than {MAX_PAGE_LINES} lines")]
    TooManyLines,
    /// A row of another length than the page width says.
    #[error("row of {got} octets, the page width needs {expected}")]
    RowLength {
        /// Octets the width needs.
        expected: usize,
        /// Octets given.
        got: usize,
    },
}

fn check_width(width: u16) -> Result<(), T4Error> {
    if width == 0 || !width.is_multiple_of(8) || width > MAX_WIDTH {
        return Err(T4Error::Width(width));
    }
    Ok(())
}

// Copy quality. T.30 §5.3.6.1.7 leaves the criteria for MCF, RTP and RTN to the receiver; these are
// ours. A bad line costs one scan line of the image (the one above is repeated), which a reader
// does not notice when it is isolated and does when lines are lost together: a run of 8 lines at
// 3.85 lines/mm (16 at 7.7) is 2 mm, the height of a small character, so a longer run can lose a
// whole line of text. Spread out, 2% bad lines is still a readable page that the next one should
// improve on after retraining (RTP), and above 10% the page is not worth keeping (RTN).

/// The share of bad lines, in percent, above which a page is confirmed with RTP.
pub const DEGRADED_PERCENT: u32 = 2;
/// The share of bad lines, in percent, above which a page is refused with RTN.
pub const BAD_PERCENT: u32 = 10;
/// The longest run of bad lines a page at 3.85 lines/mm may have before RTN; twice that at 7.7.
pub const BAD_RUN_STANDARD: u32 = 8;

/// How a received page's decoding rates for T.30's post-message response.
pub fn copy_quality(stats: &PageStats, fine: bool) -> PageQuality {
    let lines = stats.lines.max(1);
    let run_limit = if fine {
        BAD_RUN_STANDARD * 2
    } else {
        BAD_RUN_STANDARD
    };
    let percent =
        |limit: u32| u64::from(stats.bad_lines) * 100 > u64::from(limit) * u64::from(lines);
    if stats.lines == 0 || percent(BAD_PERCENT) || stats.longest_bad_run > run_limit {
        PageQuality::Bad
    } else if percent(DEGRADED_PERCENT) {
        PageQuality::Degraded
    } else {
        PageQuality::Good
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats(lines: u32, bad_lines: u32, longest_bad_run: u32) -> PageStats {
        PageStats {
            lines,
            bad_lines,
            longest_bad_run,
            terminated: true,
        }
    }

    #[test]
    fn a_clean_page_is_good() {
        assert_eq!(copy_quality(&stats(2200, 0, 0), true), PageQuality::Good);
    }

    #[test]
    fn up_to_two_percent_of_scattered_bad_lines_is_still_good() {
        assert_eq!(copy_quality(&stats(1000, 20, 1), false), PageQuality::Good);
        assert_eq!(
            copy_quality(&stats(1000, 21, 1), false),
            PageQuality::Degraded
        );
    }

    #[test]
    fn above_ten_percent_is_bad() {
        assert_eq!(
            copy_quality(&stats(1000, 100, 1), false),
            PageQuality::Degraded
        );
        assert_eq!(copy_quality(&stats(1000, 101, 1), false), PageQuality::Bad);
    }

    #[test]
    fn a_long_run_of_bad_lines_is_bad_and_fine_allows_twice_the_run() {
        assert_eq!(copy_quality(&stats(1000, 8, 8), false), PageQuality::Good);
        assert_eq!(copy_quality(&stats(1000, 9, 9), false), PageQuality::Bad);
        assert_eq!(copy_quality(&stats(2000, 16, 16), true), PageQuality::Good);
        assert_eq!(copy_quality(&stats(2000, 17, 17), true), PageQuality::Bad);
    }

    #[test]
    fn a_page_without_lines_is_bad() {
        assert_eq!(copy_quality(&stats(0, 0, 0), false), PageQuality::Bad);
    }

    #[test]
    fn widths_are_checked() {
        assert!(check_width(1728).is_ok());
        assert!(check_width(8).is_ok());
        assert!(check_width(MAX_WIDTH).is_ok());
        assert_eq!(check_width(0), Err(T4Error::Width(0)));
        assert_eq!(check_width(1730), Err(T4Error::Width(1730)));
        assert_eq!(check_width(4872), Err(T4Error::Width(4872)));
    }

    #[test]
    fn errors_say_what_went_wrong() {
        assert_eq!(
            T4Error::Corrupt { line: 7 }.to_string(),
            "MMR data does not decode at line 7"
        );
        assert_eq!(
            T4Error::Width(1730).to_string(),
            "page width 1730 is not a multiple of 8 between 8 and 4864 pels"
        );
        assert_eq!(
            T4Error::RowLength {
                expected: 216,
                got: 215
            }
            .to_string(),
            "row of 215 octets, the page width needs 216"
        );
        assert_eq!(
            T4Error::TooManyLines.to_string(),
            "page longer than 32768 lines"
        );
    }
}
