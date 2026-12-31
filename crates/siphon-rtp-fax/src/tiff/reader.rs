//! The pages of a TIFF Class F document to send.
//!
//! A strict subset: each page is one strip of 1728-pel bilevel data, `PhotometricInterpretation` 0
//! (0 is white), coded MH or MR (`Compression` 3) or MMR (`Compression` 4) without uncompressed
//! mode, at 204 x 98 or 204 x 196 dpi (or 80 x 38.5 / 80 x 77 per cm). `FillOrder` may be 1 or 2,
//! and the file little- or big-endian. Anything else is refused with the reason, because the file
//! is untrusted input: every offset and count is checked against the file, the page chain may not
//! loop, and the number of pages is capped.

use std::ops::Range;

use crate::t30::Coding;
use crate::t4::MAX_PAGE_LINES;

use super::{
    field_type, tag, TiffError, COMPRESSION_T4, COMPRESSION_T6, FINE_DPI, MAX_PAGES, PAGE_WIDTH,
    STANDARD_DPI, T4_FILL_BITS, T4_TWO_DIMENSIONAL, X_DPI,
};

/// `ResolutionUnit` 2: inch (TIFF 6.0, the default).
const UNIT_INCH: u32 = 2;
/// `ResolutionUnit` 3: centimetre.
const UNIT_CENTIMETRE: u32 = 3;
/// `NewSubfileType` bits for a reduced-resolution copy (bit 0) and a transparency mask (bit 2):
/// neither is a page.
const SUBFILE_NOT_A_PAGE: u32 = 0b101;

/// One page of a document: how it is coded and where its strip is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// The page, from 1.
    pub number: usize,
    /// How the strip is coded.
    pub coding: Coding,
    /// 7.7 lines/mm (196 dpi) rather than 3.85 (98 dpi).
    pub fine: bool,
    /// Pels per line: [`PAGE_WIDTH`].
    pub width: u16,
    /// Lines on the page (`ImageLength`).
    pub lines: u32,
    /// `FillOrder` 2: the first pel of each octet is its least significant bit.
    pub fill_order_reversed: bool,
    strip: Range<usize>,
}

/// A TIFF Class F document, checked page by page, borrowing the file.
#[derive(Debug, Clone)]
pub struct Document<'a> {
    data: &'a [u8],
    pages: Vec<Page>,
}

impl<'a> Document<'a> {
    /// Reads and checks every page of `data`.
    ///
    /// # Errors
    /// The first thing in the file outside the profile, as a [`TiffError`].
    pub fn parse(data: &'a [u8]) -> Result<Self, TiffError> {
        let file = File::new(data)?;
        let mut offset = file.u32_at(4, "the first page")?;
        let mut visited: Vec<u32> = Vec::new();
        let mut pages = Vec::new();
        while offset != 0 {
            if visited.contains(&offset) {
                return Err(TiffError::Loop);
            }
            if pages.len() == MAX_PAGES {
                return Err(TiffError::TooManyPages);
            }
            visited.push(offset);
            let (page, next) = file.page(pages.len() + 1, offset)?;
            pages.push(page);
            offset = next;
        }
        if pages.is_empty() {
            return Err(TiffError::Missing {
                page: 1,
                field: "page",
            });
        }
        Ok(Self { data, pages })
    }

    /// The pages, in order.
    pub fn pages(&self) -> &[Page] {
        &self.pages
    }

    /// The coded data of `page`, as stored (in its `FillOrder`).
    pub fn strip(&self, page: &Page) -> &'a [u8] {
        // The range was checked against this file when the page was read.
        self.data.get(page.strip.clone()).unwrap_or_default()
    }
}

/// One entry of an image file directory (TIFF 6.0 §2).
#[derive(Debug, Clone, Copy)]
struct Entry {
    tag: u16,
    field_type: u16,
    count: u32,
    /// Where the entry's value field starts: the value itself when it fits in 4 octets.
    value_at: usize,
}

/// The file, with its byte order.
struct File<'a> {
    data: &'a [u8],
    little_endian: bool,
}

impl<'a> File<'a> {
    fn new(data: &'a [u8]) -> Result<Self, TiffError> {
        let little_endian = match data.get(..4) {
            Some(b"II*\0") => true,
            Some(b"MM\0*") => false,
            _ => return Err(TiffError::NotTiff),
        };
        Ok(Self {
            data,
            little_endian,
        })
    }

    fn bytes<const N: usize>(&self, at: usize, what: &'static str) -> Result<[u8; N], TiffError> {
        at.checked_add(N)
            .and_then(|end| self.data.get(at..end))
            .and_then(|slice| <[u8; N]>::try_from(slice).ok())
            .ok_or(TiffError::OutOfBounds(what))
    }

    fn u16_at(&self, at: usize, what: &'static str) -> Result<u16, TiffError> {
        let bytes = self.bytes::<2>(at, what)?;
        Ok(if self.little_endian {
            u16::from_le_bytes(bytes)
        } else {
            u16::from_be_bytes(bytes)
        })
    }

    fn u32_at(&self, at: usize, what: &'static str) -> Result<u32, TiffError> {
        let bytes = self.bytes::<4>(at, what)?;
        Ok(if self.little_endian {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        })
    }

    /// The page whose directory is at `offset`, and the offset of the next one.
    fn page(&self, number: usize, offset: u32) -> Result<(Page, u32), TiffError> {
        let start = offset as usize;
        let count = usize::from(self.u16_at(start, "a page directory")?);
        let entries_at = start + 2;
        let next_at = entries_at + 12 * count;
        let next = self.u32_at(next_at, "a page directory")?;
        let mut fields = Fields::new(number);
        for index in 0..count {
            let at = entries_at + 12 * index;
            let entry = Entry {
                tag: self.u16_at(at, "a page directory")?,
                field_type: self.u16_at(at + 2, "a page directory")?,
                count: self.u32_at(at + 4, "a page directory")?,
                value_at: at + 8,
            };
            fields.take(self, entry)?;
        }
        Ok((fields.into_page(self.data.len())?, next))
    }

    /// The single SHORT or LONG an entry holds.
    fn scalar(&self, page: usize, entry: Entry, field: &'static str) -> Result<u32, TiffError> {
        if entry.count != 1 {
            return Err(TiffError::Unsupported {
                page,
                field,
                value: u64::from(entry.count),
            });
        }
        match entry.field_type {
            field_type::SHORT => Ok(u32::from(self.u16_at(entry.value_at, field)?)),
            field_type::LONG => self.u32_at(entry.value_at, field),
            _ => Err(TiffError::Malformed { page, field }),
        }
    }

    /// The single RATIONAL an entry points to, as numerator and denominator.
    fn rational(
        &self,
        page: usize,
        entry: Entry,
        field: &'static str,
    ) -> Result<(u32, u32), TiffError> {
        if entry.field_type != field_type::RATIONAL || entry.count != 1 {
            return Err(TiffError::Malformed { page, field });
        }
        let at = self.u32_at(entry.value_at, field)? as usize;
        let numerator = self.u32_at(at, field)?;
        let denominator = self.u32_at(at.saturating_add(4), field)?;
        if denominator == 0 {
            return Err(TiffError::Malformed { page, field });
        }
        Ok((numerator, denominator))
    }
}

/// The fields of one page directory that the profile looks at.
struct Fields {
    page: usize,
    width: Option<u32>,
    lines: Option<u32>,
    bits_per_sample: u32,
    samples_per_pixel: u32,
    compression: Option<u32>,
    photometric: Option<u32>,
    fill_order: u32,
    orientation: u32,
    planar_configuration: u32,
    rows_per_strip: u32,
    strip_offset: Option<u32>,
    strip_length: Option<u32>,
    t4_options: u32,
    t6_options: u32,
    x_resolution: Option<(u32, u32)>,
    y_resolution: Option<(u32, u32)>,
    resolution_unit: u32,
    subfile_type: u32,
}

impl Fields {
    /// The defaults TIFF 6.0 gives the fields a page may leave out.
    fn new(page: usize) -> Self {
        Self {
            page,
            width: None,
            lines: None,
            bits_per_sample: 1,
            samples_per_pixel: 1,
            compression: None,
            photometric: None,
            fill_order: 1,
            orientation: 1,
            planar_configuration: 1,
            rows_per_strip: u32::MAX,
            strip_offset: None,
            strip_length: None,
            t4_options: 0,
            t6_options: 0,
            x_resolution: None,
            y_resolution: None,
            resolution_unit: UNIT_INCH,
            subfile_type: 0,
        }
    }

    fn take(&mut self, file: &File<'_>, entry: Entry) -> Result<(), TiffError> {
        let page = self.page;
        let scalar = |field| file.scalar(page, entry, field);
        match entry.tag {
            tag::NEW_SUBFILE_TYPE => self.subfile_type = scalar("NewSubfileType")?,
            tag::IMAGE_WIDTH => self.width = Some(scalar("ImageWidth")?),
            tag::IMAGE_LENGTH => self.lines = Some(scalar("ImageLength")?),
            tag::BITS_PER_SAMPLE => self.bits_per_sample = scalar("BitsPerSample")?,
            tag::COMPRESSION => self.compression = Some(scalar("Compression")?),
            tag::PHOTOMETRIC => self.photometric = Some(scalar("PhotometricInterpretation")?),
            tag::FILL_ORDER => self.fill_order = scalar("FillOrder")?,
            // One strip per page: a second offset is a second strip.
            tag::STRIP_OFFSETS => self.strip_offset = Some(scalar("StripOffsets")?),
            tag::ORIENTATION => self.orientation = scalar("Orientation")?,
            tag::SAMPLES_PER_PIXEL => self.samples_per_pixel = scalar("SamplesPerPixel")?,
            tag::ROWS_PER_STRIP => self.rows_per_strip = scalar("RowsPerStrip")?,
            tag::STRIP_BYTE_COUNTS => self.strip_length = Some(scalar("StripByteCounts")?),
            tag::X_RESOLUTION => {
                self.x_resolution = Some(file.rational(page, entry, "XResolution")?);
            }
            tag::Y_RESOLUTION => {
                self.y_resolution = Some(file.rational(page, entry, "YResolution")?);
            }
            tag::PLANAR_CONFIGURATION => {
                self.planar_configuration = scalar("PlanarConfiguration")?;
            }
            tag::T4_OPTIONS => self.t4_options = scalar("T4Options")?,
            tag::T6_OPTIONS => self.t6_options = scalar("T6Options")?,
            tag::RESOLUTION_UNIT => self.resolution_unit = scalar("ResolutionUnit")?,
            // Everything else (PageNumber, the fax quality fields, descriptions) does not change
            // how the page is sent.
            _ => {}
        }
        Ok(())
    }

    fn unsupported(&self, field: &'static str, value: u32) -> TiffError {
        TiffError::Unsupported {
            page: self.page,
            field,
            value: u64::from(value),
        }
    }

    fn require(&self, value: Option<u32>, field: &'static str) -> Result<u32, TiffError> {
        value.ok_or(TiffError::Missing {
            page: self.page,
            field,
        })
    }

    fn into_page(self, file_length: usize) -> Result<Page, TiffError> {
        if self.subfile_type & SUBFILE_NOT_A_PAGE != 0 {
            return Err(self.unsupported("NewSubfileType", self.subfile_type));
        }
        let width = self.require(self.width, "ImageWidth")?;
        if width != u32::from(PAGE_WIDTH) {
            return Err(self.unsupported("ImageWidth", width));
        }
        let lines = self.require(self.lines, "ImageLength")?;
        if lines == 0 || lines > MAX_PAGE_LINES {
            return Err(self.unsupported("ImageLength", lines));
        }
        for (value, field) in [
            (self.bits_per_sample, "BitsPerSample"),
            (self.samples_per_pixel, "SamplesPerPixel"),
            (self.orientation, "Orientation"),
            (self.planar_configuration, "PlanarConfiguration"),
        ] {
            if value != 1 {
                return Err(self.unsupported(field, value));
            }
        }
        // 0 is white (TIFF 6.0 §3): the sense T.4 codes, and the one Class F requires.
        let photometric = self.require(self.photometric, "PhotometricInterpretation")?;
        if photometric != 0 {
            return Err(self.unsupported("PhotometricInterpretation", photometric));
        }
        let fill_order_reversed = match self.fill_order {
            1 => false,
            2 => true,
            other => return Err(self.unsupported("FillOrder", other)),
        };
        let coding = self.coding()?;
        if self.rows_per_strip < lines {
            return Err(self.unsupported("RowsPerStrip", self.rows_per_strip));
        }
        let fine = self.fine()?;
        let strip = self.strip(file_length)?;
        Ok(Page {
            number: self.page,
            coding,
            fine,
            width: PAGE_WIDTH,
            lines,
            fill_order_reversed,
            strip,
        })
    }

    fn coding(&self) -> Result<Coding, TiffError> {
        let compression = self.require(self.compression, "Compression")?;
        match compression {
            COMPRESSION_T4 => {
                // Bit 1, uncompressed mode, and any bit TIFF 6.0 leaves undefined are refused.
                if self.t4_options & !(T4_TWO_DIMENSIONAL | T4_FILL_BITS) != 0 {
                    return Err(self.unsupported("T4Options", self.t4_options));
                }
                Ok(if self.t4_options & T4_TWO_DIMENSIONAL != 0 {
                    Coding::Mr
                } else {
                    Coding::Mh
                })
            }
            COMPRESSION_T6 => {
                // Bit 1 is uncompressed mode; TIFF 6.0 defines no other bit.
                if self.t6_options != 0 {
                    return Err(self.unsupported("T6Options", self.t6_options));
                }
                Ok(Coding::Mmr)
            }
            other => Err(self.unsupported("Compression", other)),
        }
    }

    /// Whether the page is fine, from a resolution that must be one of T.4's.
    fn fine(&self) -> Result<bool, TiffError> {
        let x = self.x_resolution.ok_or(TiffError::Missing {
            page: self.page,
            field: "XResolution",
        })?;
        let y = self.y_resolution.ok_or(TiffError::Missing {
            page: self.page,
            field: "YResolution",
        })?;
        // Hundredths of an inch per unit: 2.54 cm to the inch.
        let (unit, per_inch) = match self.resolution_unit {
            UNIT_INCH => ("inch", 100),
            UNIT_CENTIMETRE => ("cm", 254),
            other => return Err(self.unsupported("ResolutionUnit", other)),
        };
        let rounded = |(numerator, denominator): (u32, u32), scale: u64| {
            let denominator = u64::from(denominator) * 100;
            (u64::from(numerator) * scale + denominator / 2) / denominator
        };
        let x_dpi = rounded(x, per_inch);
        let y_dpi = rounded(y, per_inch);
        // 80 and 38.5 or 77 per cm come to 203, 98 and 196 dpi, so the inch figures are allowed one
        // less for a file that recorded metric values.
        let near = |dpi: u64, target: u32| dpi == u64::from(target) || dpi + 1 == u64::from(target);
        let fine = if near(y_dpi, FINE_DPI) {
            Some(true)
        } else if near(y_dpi, STANDARD_DPI) {
            Some(false)
        } else {
            None
        };
        match fine {
            Some(fine) if near(x_dpi, X_DPI) => Ok(fine),
            _ => Err(TiffError::Resolution {
                page: self.page,
                x: u32::try_from(rounded(x, 100)).unwrap_or(u32::MAX),
                y: u32::try_from(rounded(y, 100)).unwrap_or(u32::MAX),
                unit,
            }),
        }
    }

    fn strip(&self, file_length: usize) -> Result<Range<usize>, TiffError> {
        let offset = self.require(self.strip_offset, "StripOffsets")? as usize;
        let length = self.require(self.strip_length, "StripByteCounts")? as usize;
        if length == 0 {
            return Err(self.unsupported("StripByteCounts", 0));
        }
        let end = offset
            .checked_add(length)
            .filter(|&end| end <= file_length)
            .ok_or(TiffError::OutOfBounds("StripOffsets"))?;
        Ok(offset..end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A one-page little-endian file with the given entries (tag, type, count, value) in its
    /// directory and an 8-octet strip; RATIONAL values point at 204/1 or the value given as the
    /// numerator over 1, stored after the directory.
    fn file(entries: &[(u16, u16, u32, u32)], big_endian: bool) -> Vec<u8> {
        let put16 = |out: &mut Vec<u8>, value: u16| {
            out.extend_from_slice(&if big_endian {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            });
        };
        let put32 = |out: &mut Vec<u8>, value: u32| {
            out.extend_from_slice(&if big_endian {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            });
        };
        let mut out = Vec::new();
        out.extend_from_slice(if big_endian { b"MM\0*" } else { b"II*\0" });
        put32(&mut out, 16);
        out.extend_from_slice(&[0; 8]); // the strip, at 8
        let directory_length = 2 + 12 * entries.len() + 4;
        let mut rationals = 16 + directory_length;
        put16(&mut out, u16::try_from(entries.len()).unwrap());
        let mut extra = Vec::new();
        for &(tag, field_type, count, value) in entries {
            put16(&mut out, tag);
            put16(&mut out, field_type);
            put32(&mut out, count);
            if field_type == field_type::RATIONAL {
                put32(&mut out, u32::try_from(rationals).unwrap());
                put32(&mut extra, value);
                put32(&mut extra, 1);
                rationals += 8;
            } else if field_type == field_type::SHORT {
                put16(&mut out, u16::try_from(value).unwrap());
                put16(&mut out, 0);
            } else {
                put32(&mut out, value);
            }
        }
        put32(&mut out, 0);
        out.extend_from_slice(&extra);
        out
    }

    fn base() -> Vec<(u16, u16, u32, u32)> {
        vec![
            (tag::IMAGE_WIDTH, field_type::SHORT, 1, 1728),
            (tag::IMAGE_LENGTH, field_type::LONG, 1, 2200),
            (tag::COMPRESSION, field_type::SHORT, 1, 4),
            (tag::PHOTOMETRIC, field_type::SHORT, 1, 0),
            (tag::STRIP_OFFSETS, field_type::LONG, 1, 8),
            (tag::STRIP_BYTE_COUNTS, field_type::LONG, 1, 8),
            (tag::X_RESOLUTION, field_type::RATIONAL, 1, 204),
            (tag::Y_RESOLUTION, field_type::RATIONAL, 1, 196),
        ]
    }

    fn with(changes: &[(u16, u16, u32, u32)]) -> Vec<(u16, u16, u32, u32)> {
        let mut entries = base();
        for change in changes {
            entries.retain(|entry| entry.0 != change.0);
            entries.push(*change);
        }
        entries.sort_by_key(|entry| entry.0);
        entries
    }

    fn without(tag: u16) -> Vec<(u16, u16, u32, u32)> {
        base().into_iter().filter(|entry| entry.0 != tag).collect()
    }

    fn parse(entries: &[(u16, u16, u32, u32)]) -> Result<Page, TiffError> {
        let data = file(entries, false);
        Document::parse(&data).map(|document| document.pages()[0].clone())
    }

    #[test]
    fn a_minimal_mmr_page_reads_with_the_tiff_defaults() {
        let page = parse(&base()).unwrap();
        assert_eq!(page.number, 1);
        assert_eq!(page.coding, Coding::Mmr);
        assert!(page.fine);
        assert_eq!(page.width, 1728);
        assert_eq!(page.lines, 2200);
        assert!(!page.fill_order_reversed);
        assert_eq!(page.strip, 8..16);
    }

    #[test]
    fn both_byte_orders_read_the_same() {
        let (little_file, big_file) = (file(&base(), false), file(&base(), true));
        let little = Document::parse(&little_file).unwrap();
        let big = Document::parse(&big_file).unwrap();
        assert_eq!(little.pages(), big.pages());
        assert_eq!(big.strip(&big.pages()[0]), &[0; 8]);
    }

    #[test]
    fn t4_options_choose_mh_or_mr() {
        let page = parse(&with(&[(tag::COMPRESSION, field_type::SHORT, 1, 3)])).unwrap();
        assert_eq!(page.coding, Coding::Mh);
        let page = parse(&with(&[
            (tag::COMPRESSION, field_type::SHORT, 1, 3),
            (tag::T4_OPTIONS, field_type::LONG, 1, 5),
        ]))
        .unwrap();
        assert_eq!(page.coding, Coding::Mr);
    }

    #[test]
    fn uncompressed_mode_and_undefined_option_bits_are_refused() {
        for options in [2, 8, 0x8000_0000] {
            assert_eq!(
                parse(&with(&[
                    (tag::COMPRESSION, field_type::SHORT, 1, 3),
                    (tag::T4_OPTIONS, field_type::LONG, 1, options),
                ])),
                Err(TiffError::Unsupported {
                    page: 1,
                    field: "T4Options",
                    value: u64::from(options)
                })
            );
        }
        assert!(matches!(
            parse(&with(&[(tag::T6_OPTIONS, field_type::LONG, 1, 2)])),
            Err(TiffError::Unsupported {
                field: "T6Options",
                ..
            })
        ));
    }

    #[test]
    fn standard_and_metric_resolutions_are_recognised() {
        let page = parse(&with(&[(tag::Y_RESOLUTION, field_type::RATIONAL, 1, 98)])).unwrap();
        assert!(!page.fine);
        // 80 x 77 per cm (the fixture builder stores whole numerators; 38.5 has its own test).
        let page = parse(&with(&[
            (tag::RESOLUTION_UNIT, field_type::SHORT, 1, 3),
            (tag::X_RESOLUTION, field_type::RATIONAL, 1, 80),
            (tag::Y_RESOLUTION, field_type::RATIONAL, 1, 77),
        ]))
        .unwrap();
        assert!(page.fine);
    }

    #[test]
    fn a_metric_standard_page_of_38_5_lines_per_cm_reads() {
        let fields = Fields {
            x_resolution: Some((80, 1)),
            y_resolution: Some((385, 10)),
            resolution_unit: UNIT_CENTIMETRE,
            ..Fields::new(1)
        };
        assert_eq!(fields.fine(), Ok(false));
    }

    #[test]
    fn other_resolutions_are_refused_with_what_the_file_says() {
        assert_eq!(
            parse(&with(&[
                (tag::X_RESOLUTION, field_type::RATIONAL, 1, 200),
                (tag::Y_RESOLUTION, field_type::RATIONAL, 1, 200),
            ])),
            Err(TiffError::Resolution {
                page: 1,
                x: 200,
                y: 200,
                unit: "inch"
            })
        );
        assert!(matches!(
            parse(&with(&[(tag::Y_RESOLUTION, field_type::RATIONAL, 1, 391)])),
            Err(TiffError::Resolution { .. })
        ));
        assert!(matches!(
            parse(&with(&[(tag::RESOLUTION_UNIT, field_type::SHORT, 1, 1)])),
            Err(TiffError::Unsupported {
                field: "ResolutionUnit",
                ..
            })
        ));
    }

    #[test]
    fn a_zero_denominator_is_malformed() {
        let mut data = file(&base(), false);
        // The last 8 octets are YResolution's rational: zero its denominator.
        let at = data.len() - 4;
        data[at..].copy_from_slice(&[0; 4]);
        assert_eq!(
            Document::parse(&data).unwrap_err(),
            TiffError::Malformed {
                page: 1,
                field: "YResolution"
            }
        );
    }

    #[test]
    fn every_required_field_is_named_when_missing() {
        for (tag, field) in [
            (tag::IMAGE_WIDTH, "ImageWidth"),
            (tag::IMAGE_LENGTH, "ImageLength"),
            (tag::COMPRESSION, "Compression"),
            (tag::PHOTOMETRIC, "PhotometricInterpretation"),
            (tag::STRIP_OFFSETS, "StripOffsets"),
            (tag::STRIP_BYTE_COUNTS, "StripByteCounts"),
            (tag::X_RESOLUTION, "XResolution"),
            (tag::Y_RESOLUTION, "YResolution"),
        ] {
            assert_eq!(
                parse(&without(tag)),
                Err(TiffError::Missing { page: 1, field }),
                "{field}"
            );
        }
    }

    #[test]
    fn values_outside_the_profile_are_refused_by_field() {
        let cases: [(u16, u16, u32, &str); 12] = [
            (tag::IMAGE_WIDTH, field_type::SHORT, 2048, "ImageWidth"),
            (tag::IMAGE_LENGTH, field_type::LONG, 0, "ImageLength"),
            (tag::IMAGE_LENGTH, field_type::LONG, 32_769, "ImageLength"),
            (tag::BITS_PER_SAMPLE, field_type::SHORT, 8, "BitsPerSample"),
            (
                tag::SAMPLES_PER_PIXEL,
                field_type::SHORT,
                3,
                "SamplesPerPixel",
            ),
            (tag::COMPRESSION, field_type::SHORT, 1, "Compression"),
            (tag::COMPRESSION, field_type::SHORT, 2, "Compression"),
            (
                tag::PHOTOMETRIC,
                field_type::SHORT,
                1,
                "PhotometricInterpretation",
            ),
            (tag::FILL_ORDER, field_type::SHORT, 3, "FillOrder"),
            (tag::ORIENTATION, field_type::SHORT, 3, "Orientation"),
            (tag::ROWS_PER_STRIP, field_type::LONG, 2199, "RowsPerStrip"),
            (tag::NEW_SUBFILE_TYPE, field_type::LONG, 1, "NewSubfileType"),
        ];
        for (tag, field_type, value, field) in cases {
            assert_eq!(
                parse(&with(&[(tag, field_type, 1, value)])),
                Err(TiffError::Unsupported {
                    page: 1,
                    field,
                    value: u64::from(value)
                }),
                "{field} {value}"
            );
        }
    }

    #[test]
    fn fill_order_2_is_read_and_flagged() {
        let page = parse(&with(&[(tag::FILL_ORDER, field_type::SHORT, 1, 2)])).unwrap();
        assert!(page.fill_order_reversed);
    }

    #[test]
    fn a_page_of_several_strips_is_refused() {
        assert_eq!(
            parse(&with(&[(tag::STRIP_OFFSETS, field_type::LONG, 2, 8)])),
            Err(TiffError::Unsupported {
                page: 1,
                field: "StripOffsets",
                value: 2
            })
        );
    }

    #[test]
    fn a_field_of_the_wrong_type_is_malformed() {
        assert_eq!(
            parse(&with(&[(tag::IMAGE_WIDTH, field_type::RATIONAL, 1, 1728)])),
            Err(TiffError::Malformed {
                page: 1,
                field: "ImageWidth"
            })
        );
        assert_eq!(
            parse(&with(&[(tag::X_RESOLUTION, field_type::LONG, 1, 204)])),
            Err(TiffError::Malformed {
                page: 1,
                field: "XResolution"
            })
        );
    }

    #[test]
    fn a_strip_past_the_end_or_empty_is_refused() {
        assert_eq!(
            parse(&with(&[(
                tag::STRIP_BYTE_COUNTS,
                field_type::LONG,
                1,
                1 << 20
            )])),
            Err(TiffError::OutOfBounds("StripOffsets"))
        );
        assert_eq!(
            parse(&with(&[(
                tag::STRIP_OFFSETS,
                field_type::LONG,
                1,
                u32::MAX
            )])),
            Err(TiffError::OutOfBounds("StripOffsets"))
        );
        assert_eq!(
            parse(&with(&[(tag::STRIP_BYTE_COUNTS, field_type::LONG, 1, 0)])),
            Err(TiffError::Unsupported {
                page: 1,
                field: "StripByteCounts",
                value: 0
            })
        );
    }

    #[test]
    fn a_strip_that_ends_at_the_end_of_the_file_reads() {
        let entries = with(&[]);
        let length = u32::try_from(file(&entries, false).len()).unwrap();
        let page = parse(&with(&[(
            tag::STRIP_OFFSETS,
            field_type::LONG,
            1,
            length - 8,
        )]))
        .unwrap();
        assert_eq!(page.strip, (length as usize - 8)..length as usize);
    }

    #[test]
    fn the_longest_page_reads_and_one_line_more_does_not() {
        let page = parse(&with(&[(
            tag::IMAGE_LENGTH,
            field_type::LONG,
            1,
            MAX_PAGE_LINES,
        )]))
        .unwrap();
        assert_eq!(page.lines, MAX_PAGE_LINES);
        assert!(parse(&with(&[(
            tag::IMAGE_LENGTH,
            field_type::LONG,
            1,
            MAX_PAGE_LINES + 1
        )]))
        .is_err());
    }

    #[test]
    fn rows_per_strip_equal_to_the_page_length_is_one_strip() {
        let page = parse(&with(&[(tag::ROWS_PER_STRIP, field_type::LONG, 1, 2200)])).unwrap();
        assert_eq!(page.lines, 2200);
    }

    #[test]
    fn not_a_tiff_or_cut_short_is_refused() {
        assert_eq!(Document::parse(b"").unwrap_err(), TiffError::NotTiff);
        assert_eq!(
            Document::parse(b"GIF89a\0\0").unwrap_err(),
            TiffError::NotTiff
        );
        assert_eq!(
            Document::parse(b"II*\0").unwrap_err(),
            TiffError::OutOfBounds("the first page")
        );
        let data = file(&base(), false);
        for length in 8..data.len() {
            assert!(Document::parse(&data[..length]).is_err(), "cut at {length}");
        }
    }

    #[test]
    fn a_file_without_pages_is_refused() {
        assert_eq!(
            Document::parse(b"II*\0\0\0\0\0").unwrap_err(),
            TiffError::Missing {
                page: 1,
                field: "page"
            }
        );
    }

    #[test]
    fn a_page_chain_that_loops_is_refused() {
        let mut data = file(&base(), false);
        // The next-page offset sits just before the rationals: point it back at the directory.
        let next_at = 16 + 2 + 12 * base().len();
        data[next_at..next_at + 4].copy_from_slice(&16u32.to_le_bytes());
        assert_eq!(Document::parse(&data).unwrap_err(), TiffError::Loop);
    }

    #[test]
    fn the_page_count_is_capped() {
        // MAX_PAGES + 1 directories that each point at the next one, sharing one strip.
        let mut entries = base();
        entries.sort_by_key(|entry| entry.0);
        let mut data = file(&entries, false);
        let directory = data[16..16 + 2 + 12 * entries.len()].to_vec();
        let rationals = data[16 + 2 + 12 * entries.len() + 4..].to_vec();
        let rationals_at = u32::try_from(data.len()).unwrap();
        data.extend_from_slice(&rationals);
        let first = data.len();
        data[4..8].copy_from_slice(&u32::try_from(first).unwrap().to_le_bytes());
        let directory_length = directory.len() + 4;
        for index in 0..=MAX_PAGES {
            let mut copy = directory.clone();
            // Repoint the two rationals (the last two entries) at the shared copy.
            for (slot, offset) in [(entries.len() - 2, 0u32), (entries.len() - 1, 8)] {
                let at = 2 + 12 * slot + 8;
                copy[at..at + 4].copy_from_slice(&(rationals_at + offset).to_le_bytes());
            }
            data.extend_from_slice(&copy);
            let next = if index == MAX_PAGES {
                0
            } else {
                u32::try_from(first + (index + 1) * directory_length).unwrap()
            };
            data.extend_from_slice(&next.to_le_bytes());
        }
        assert_eq!(Document::parse(&data).unwrap_err(), TiffError::TooManyPages);
    }
}
