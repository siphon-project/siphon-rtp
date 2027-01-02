//! Received pages into a TIFF Class F file.
//!
//! One strip per page (`RowsPerStrip` = `ImageLength`), so that a reader can hand each page's coded
//! data on undecoded, as a PDF `/CCITTFaxDecode` stream for example. The strip is the page's T.4 or
//! T.6 data: MH and MR as `Compression` 3 with `T4Options`, MMR as `Compression` 4, `FillOrder` 1
//! (the order the data has on the line), the resolution of the DCS, `PageNumber`, and the fax quality
//! fields `BadFaxLines`, `CleanFaxData` and `ConsecutiveBadFaxLines` (RFC 2306).
//!
//! The writer appends to a caller's buffer page by page and links each new page from the one before;
//! the file is complete after any page. File I/O is the caller's.

use crate::t30::Coding;

use super::{compression_of, field_type, tag, TiffError, FINE_DPI, MAX_PAGES, STANDARD_DPI, X_DPI};

/// `NewSubfileType` bit 1: one page of a multi-page document.
const SUBFILE_PAGE: u32 = 2;
/// `ResolutionUnit` 2: inch.
const UNIT_INCH: u32 = 2;
/// `CleanFaxData` 0: no line was bad.
const CLEAN: u32 = 0;
/// `CleanFaxData` 1: bad lines were there and have been regenerated.
const REGENERATED: u32 = 1;
/// `CleanFaxData` 2: bad lines are there and were not regenerated.
const UNCLEAN: u32 = 2;
/// Entries in each page's directory.
const ENTRIES: usize = 21;

/// What the reception of a page made of it, for the fax quality fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FaxQuality {
    /// Lines received bad (`BadFaxLines`).
    pub bad_lines: u32,
    /// The longest run of them (`ConsecutiveBadFaxLines`).
    pub consecutive_bad_lines: u32,
    /// Whether the stored data was coded again from the repaired rows, so it holds no bad line
    /// (`CleanFaxData` 1 rather than 2).
    pub regenerated: bool,
}

impl FaxQuality {
    fn clean_fax_data(&self) -> u32 {
        if self.bad_lines == 0 {
            CLEAN
        } else if self.regenerated {
            REGENERATED
        } else {
            UNCLEAN
        }
    }
}

/// One page to write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrittenPage<'a> {
    /// How `data` is coded.
    pub coding: Coding,
    /// 7.7 lines/mm rather than 3.85.
    pub fine: bool,
    /// Pels per line.
    pub width: u16,
    /// Lines on the page.
    pub lines: u32,
    /// The page's coded data, in line order (most significant bit first).
    pub data: &'a [u8],
    /// How the page was received.
    pub quality: FaxQuality,
}

/// Writes a TIFF Class F file one page at a time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TiffWriter {
    /// Where the offset of the next page's directory goes: the header's first-page offset, then the
    /// last page's next-page offset.
    link_at: usize,
    pages: usize,
}

impl TiffWriter {
    /// Starts a file in `out`, replacing what it held, with the little-endian header and no page.
    pub fn new(out: &mut Vec<u8>) -> Self {
        out.clear();
        out.extend_from_slice(b"II*\0");
        out.extend_from_slice(&0u32.to_le_bytes());
        Self {
            link_at: 4,
            pages: 0,
        }
    }

    /// Pages written so far.
    pub fn pages(&self) -> usize {
        self.pages
    }

    /// Appends `page` to the file in `out`.
    ///
    /// # Errors
    /// [`TiffError::Write`] for a page without lines or data, of a width T.4 has no page for, past
    /// [`MAX_PAGES`], or that would take the file past 4 GiB. `out` is left as it was.
    pub fn add_page(&mut self, out: &mut Vec<u8>, page: &WrittenPage<'_>) -> Result<(), TiffError> {
        if page.lines == 0 || page.data.is_empty() {
            return Err(TiffError::Write("page without data"));
        }
        if page.width == 0 || !page.width.is_multiple_of(8) || page.width > crate::t4::MAX_WIDTH {
            return Err(TiffError::Write("page width not a T.4 width"));
        }
        if self.pages == MAX_PAGES {
            return Err(TiffError::Write("too many pages"));
        }
        // Every offset is checked before anything is written, so a refused page leaves `out` as
        // it was. Directories start on a word boundary (TIFF 6.0 §2).
        let offset =
            |length: usize| u32::try_from(length).map_err(|_| TiffError::Write("file past 4 GiB"));
        let strip_at = offset(out.len())?;
        let strip_length = offset(page.data.len())?;
        let padded = page.data.len() + page.data.len() % 2;
        let directory_at = out.len() + padded;
        let directory = offset(directory_at)?;
        let rationals_at = offset(directory_at + 2 + 12 * ENTRIES + 4)?;
        offset(directory_at + 2 + 12 * ENTRIES + 4 + 16)?;
        out.extend_from_slice(page.data);
        out.resize(directory_at, 0);
        self.append(out, page, strip_at, strip_length, directory, rationals_at);
        Ok(())
    }

    fn append(
        &mut self,
        out: &mut Vec<u8>,
        page: &WrittenPage<'_>,
        strip_at: u32,
        strip_length: u32,
        directory: u32,
        rationals_at: u32,
    ) {
        let (compression, options) = compression_of(page.coding);
        let options_tag = if page.coding == Coding::Mmr {
            tag::T6_OPTIONS
        } else {
            tag::T4_OPTIONS
        };
        let page_index = u32::try_from(self.pages).unwrap_or(u32::MAX) & 0xffff;
        // In ascending tag order (TIFF 6.0 §2). PageNumber's second value, the page count, is 0:
        // unknown while the fax is still arriving.
        let entries: [(u16, u16, u32, u32); ENTRIES] = [
            (tag::NEW_SUBFILE_TYPE, field_type::LONG, 1, SUBFILE_PAGE),
            (
                tag::IMAGE_WIDTH,
                field_type::SHORT,
                1,
                u32::from(page.width),
            ),
            (tag::IMAGE_LENGTH, field_type::LONG, 1, page.lines),
            (tag::BITS_PER_SAMPLE, field_type::SHORT, 1, 1),
            (tag::COMPRESSION, field_type::SHORT, 1, compression),
            (tag::PHOTOMETRIC, field_type::SHORT, 1, 0),
            (tag::FILL_ORDER, field_type::SHORT, 1, 1),
            (tag::STRIP_OFFSETS, field_type::LONG, 1, strip_at),
            (tag::ORIENTATION, field_type::SHORT, 1, 1),
            (tag::SAMPLES_PER_PIXEL, field_type::SHORT, 1, 1),
            (tag::ROWS_PER_STRIP, field_type::LONG, 1, page.lines),
            (tag::STRIP_BYTE_COUNTS, field_type::LONG, 1, strip_length),
            (tag::X_RESOLUTION, field_type::RATIONAL, 1, rationals_at),
            (tag::Y_RESOLUTION, field_type::RATIONAL, 1, rationals_at + 8),
            (tag::PLANAR_CONFIGURATION, field_type::SHORT, 1, 1),
            (options_tag, field_type::LONG, 1, options),
            (tag::RESOLUTION_UNIT, field_type::SHORT, 1, UNIT_INCH),
            (tag::PAGE_NUMBER, field_type::SHORT, 2, page_index),
            (
                tag::BAD_FAX_LINES,
                field_type::LONG,
                1,
                page.quality.bad_lines,
            ),
            (
                tag::CLEAN_FAX_DATA,
                field_type::SHORT,
                1,
                page.quality.clean_fax_data(),
            ),
            (
                tag::CONSECUTIVE_BAD_FAX_LINES,
                field_type::LONG,
                1,
                page.quality.consecutive_bad_lines,
            ),
        ];
        // ENTRIES fits a u16 by construction.
        out.extend_from_slice(&(ENTRIES as u16).to_le_bytes());
        for (tag, field_type, count, value) in entries {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&field_type.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
            if field_type == field_type::SHORT {
                // A SHORT sits in the first two octets of the value field, a second SHORT
                // (PageNumber's count, 0) in the next two.
                out.extend_from_slice(&value.to_le_bytes()[..2]);
                out.extend_from_slice(&[0, 0]);
            } else {
                out.extend_from_slice(&value.to_le_bytes());
            }
        }
        let next_at = out.len();
        out.extend_from_slice(&0u32.to_le_bytes());
        let y_dpi = if page.fine { FINE_DPI } else { STANDARD_DPI };
        for value in [X_DPI, 1, y_dpi, 1] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        out[self.link_at..self.link_at + 4].copy_from_slice(&directory.to_le_bytes());
        self.link_at = next_at;
        self.pages += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tiff::reader::Document;

    fn page(data: &[u8], coding: Coding, fine: bool) -> WrittenPage<'_> {
        WrittenPage {
            coding,
            fine,
            width: 1728,
            lines: 2200,
            data,
            quality: FaxQuality::default(),
        }
    }

    /// The value of `tag` in the directory at `directory`, as the raw 4-octet value field.
    fn field(file: &[u8], directory: usize, tag: u16) -> Option<[u8; 4]> {
        let count = usize::from(u16::from_le_bytes([file[directory], file[directory + 1]]));
        (0..count).find_map(|index| {
            let at = directory + 2 + 12 * index;
            (u16::from_le_bytes([file[at], file[at + 1]]) == tag)
                .then(|| file[at + 8..at + 12].try_into().unwrap())
        })
    }

    fn first_directory(file: &[u8]) -> usize {
        u32::from_le_bytes(file[4..8].try_into().unwrap()) as usize
    }

    #[test]
    fn an_empty_file_is_a_header_and_no_page() {
        let mut out = vec![0xaa; 3];
        let writer = TiffWriter::new(&mut out);
        assert_eq!(out, b"II*\0\0\0\0\0");
        assert_eq!(writer.pages(), 0);
    }

    #[test]
    fn our_reader_reads_back_each_coding_and_resolution() {
        let mut out = Vec::new();
        let mut writer = TiffWriter::new(&mut out);
        let cases = [
            (Coding::Mh, false, vec![1u8, 2, 3]),
            (Coding::Mr, true, vec![4, 5]),
            (Coding::Mmr, true, vec![6, 7, 8, 9]),
        ];
        for (coding, fine, data) in &cases {
            writer
                .add_page(&mut out, &page(data, *coding, *fine))
                .unwrap();
        }
        assert_eq!(writer.pages(), 3);
        let document = Document::parse(&out).unwrap();
        assert_eq!(document.pages().len(), 3);
        for (read, (coding, fine, data)) in document.pages().iter().zip(&cases) {
            assert_eq!(read.coding, *coding);
            assert_eq!(read.fine, *fine);
            assert_eq!(read.lines, 2200);
            assert!(!read.fill_order_reversed);
            assert_eq!(document.strip(read), data.as_slice());
        }
    }

    #[test]
    fn every_directory_starts_on_a_word_boundary() {
        let mut out = Vec::new();
        let mut writer = TiffWriter::new(&mut out);
        writer
            .add_page(&mut out, &page(&[1, 2, 3], Coding::Mh, false))
            .unwrap();
        writer
            .add_page(&mut out, &page(&[1], Coding::Mh, false))
            .unwrap();
        let first = first_directory(&out);
        assert_eq!(first % 2, 0);
        let next_at = first + 2 + 12 * ENTRIES;
        let second = u32::from_le_bytes(out[next_at..next_at + 4].try_into().unwrap()) as usize;
        assert_eq!(second % 2, 0);
    }

    #[test]
    fn the_class_f_fields_carry_the_page_number_and_its_quality() {
        let mut out = Vec::new();
        let mut writer = TiffWriter::new(&mut out);
        writer
            .add_page(&mut out, &page(&[1, 2], Coding::Mh, false))
            .unwrap();
        let mut damaged = page(&[3, 4], Coding::Mr, false);
        damaged.quality = FaxQuality {
            bad_lines: 12,
            consecutive_bad_lines: 5,
            regenerated: true,
        };
        writer.add_page(&mut out, &damaged).unwrap();
        let first = first_directory(&out);
        let next_at = first + 2 + 12 * ENTRIES;
        let second = u32::from_le_bytes(out[next_at..next_at + 4].try_into().unwrap()) as usize;
        assert_eq!(field(&out, first, tag::PAGE_NUMBER), Some([0, 0, 0, 0]));
        assert_eq!(field(&out, second, tag::PAGE_NUMBER), Some([1, 0, 0, 0]));
        assert_eq!(field(&out, first, tag::CLEAN_FAX_DATA), Some([0; 4]));
        assert_eq!(field(&out, second, tag::BAD_FAX_LINES), Some([12, 0, 0, 0]));
        assert_eq!(field(&out, second, tag::CLEAN_FAX_DATA), Some([1, 0, 0, 0]));
        assert_eq!(
            field(&out, second, tag::CONSECUTIVE_BAD_FAX_LINES),
            Some([5, 0, 0, 0])
        );
        assert_eq!(field(&out, second, tag::T4_OPTIONS), Some([1, 0, 0, 0]));
        assert_eq!(field(&out, first, tag::T4_OPTIONS), Some([0; 4]));
        assert_eq!(
            field(&out, first, tag::ROWS_PER_STRIP),
            Some(2200u32.to_le_bytes())
        );
    }

    #[test]
    fn mmr_pages_carry_t6_options_and_no_t4_options() {
        let mut out = Vec::new();
        let mut writer = TiffWriter::new(&mut out);
        writer
            .add_page(&mut out, &page(&[1], Coding::Mmr, true))
            .unwrap();
        let first = first_directory(&out);
        assert_eq!(field(&out, first, tag::COMPRESSION), Some([4, 0, 0, 0]));
        assert_eq!(field(&out, first, tag::T6_OPTIONS), Some([0; 4]));
        assert_eq!(field(&out, first, tag::T4_OPTIONS), None);
    }

    #[test]
    fn clean_fax_data_says_whether_bad_lines_were_regenerated() {
        let quality = |bad_lines, regenerated| FaxQuality {
            bad_lines,
            consecutive_bad_lines: bad_lines,
            regenerated,
        };
        assert_eq!(quality(0, false).clean_fax_data(), 0);
        assert_eq!(quality(0, true).clean_fax_data(), 0);
        assert_eq!(quality(3, true).clean_fax_data(), 1);
        assert_eq!(quality(3, false).clean_fax_data(), 2);
    }

    #[test]
    fn directory_entries_are_in_ascending_tag_order() {
        let mut out = Vec::new();
        let mut writer = TiffWriter::new(&mut out);
        writer
            .add_page(&mut out, &page(&[1], Coding::Mr, true))
            .unwrap();
        let first = first_directory(&out);
        let tags: Vec<u16> = (0..ENTRIES)
            .map(|index| {
                let at = first + 2 + 12 * index;
                u16::from_le_bytes([out[at], out[at + 1]])
            })
            .collect();
        assert!(tags.windows(2).all(|pair| pair[0] < pair[1]), "{tags:?}");
    }

    #[test]
    fn a_page_that_does_not_fit_is_refused_and_the_file_left_as_it_was() {
        let mut out = Vec::new();
        let mut writer = TiffWriter::new(&mut out);
        let before = out.clone();
        let mut empty = page(&[], Coding::Mh, false);
        assert_eq!(
            writer.add_page(&mut out, &empty),
            Err(TiffError::Write("page without data"))
        );
        empty.data = &[1];
        empty.lines = 0;
        assert!(writer.add_page(&mut out, &empty).is_err());
        let mut narrow = page(&[1], Coding::Mh, false);
        narrow.width = 1730;
        assert_eq!(
            writer.add_page(&mut out, &narrow),
            Err(TiffError::Write("page width not a T.4 width"))
        );
        assert_eq!(out, before);
        assert_eq!(writer.pages(), 0);
    }

    #[test]
    fn the_page_count_is_capped() {
        let mut out = Vec::new();
        let mut writer = TiffWriter::new(&mut out);
        for _ in 0..MAX_PAGES {
            writer
                .add_page(&mut out, &page(&[1], Coding::Mh, false))
                .unwrap();
        }
        assert_eq!(
            writer.add_page(&mut out, &page(&[1], Coding::Mh, false)),
            Err(TiffError::Write("too many pages"))
        );
        assert_eq!(Document::parse(&out).unwrap().pages().len(), MAX_PAGES);
    }
}
