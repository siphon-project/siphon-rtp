//! A page of a document to send, coded the way the session's DCS settled on.
//!
//! Every page is decoded and coded again, even when the file already holds it in the negotiated
//! coding: a TIFF strip need not start with an EOL, end with RTC or EOFB, or carry the fill the
//! receiver's minimum scan line time asks for (T.4 §4.1.3), and decoding first means a damaged source
//! page fails the send with a reason instead of reaching the receiver as a bad page.
//!
//! The resolution follows the DCS: a fine page to a receiver without fine is reduced by sending
//! every second line, the usual way to halve T.4's vertical resolution; a standard page in a fine
//! session sends each line twice.

use crate::t30::Negotiated;
use crate::t4::{EncoderConfig, PageDecoder, PageEncoder, T4Error};

use super::reader::{Document, Page};
use super::{TiffError, PAGE_WIDTH};

/// What preparing a page made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreparedPage {
    /// Lines coded, after any change of resolution.
    pub lines: u32,
}

/// Prepares pages for sending, keeping its buffers from page to page.
#[derive(Debug)]
pub struct PagePreparer {
    decoder: PageDecoder,
    /// A `FillOrder` 2 strip, its octets reversed into line order.
    reversed: Vec<u8>,
    /// The encoder of the last page, kept while the negotiation stays the same.
    encoder: Option<PageEncoder>,
}

impl PagePreparer {
    /// A preparer for the pages a [`Document`] holds.
    ///
    /// # Errors
    /// None in practice: the page width is T.4's.
    pub fn new() -> Result<Self, TiffError> {
        Ok(Self {
            decoder: PageDecoder::new(crate::t30::Coding::Mh, PAGE_WIDTH)?,
            reversed: Vec::new(),
            encoder: None,
        })
    }

    /// Codes `page` of `document` into `out` (replacing what it held) the way `negotiated` says.
    ///
    /// # Errors
    /// [`TiffError::BadData`] when the page's data does not decode cleanly to its `ImageLength`
    /// lines.
    pub fn prepare(
        &mut self,
        document: &Document<'_>,
        page: &Page,
        negotiated: &Negotiated,
        out: &mut Vec<u8>,
    ) -> Result<PreparedPage, TiffError> {
        let result = self.code(document, page, negotiated, out);
        if result.is_err() {
            // The encoder may have stopped in the middle of the page: start the next one afresh.
            self.encoder = None;
        }
        result
    }

    fn code(
        &mut self,
        document: &Document<'_>,
        page: &Page,
        negotiated: &Negotiated,
        out: &mut Vec<u8>,
    ) -> Result<PreparedPage, TiffError> {
        out.clear();
        let Self {
            decoder,
            reversed,
            encoder,
        } = self;
        let mut data = document.strip(page);
        if page.fill_order_reversed {
            // FillOrder 2: the first pel of an octet is its least significant bit (TIFF 6.0 §8).
            reversed.clear();
            reversed.extend(data.iter().map(|octet| octet.reverse_bits()));
            data = reversed;
        }
        let config = EncoderConfig::for_negotiation(negotiated, page.width);
        let encoder = match encoder {
            Some(encoder) if encoder.config() == config => encoder,
            slot => slot.insert(PageEncoder::new(config)?),
        };
        // How many times each source line goes out: every second line dropped going from fine to
        // standard, each line twice the other way.
        let (keep_every, repeat) = match (page.fine, negotiated.fine) {
            (true, false) => (2, 1),
            (false, true) => (1, 2),
            _ => (1, 1),
        };
        let mut decoded = 0u32;
        let mut coded = 0u32;
        let mut failure: Option<T4Error> = None;
        let mut row = |row: &[u8]| {
            // Rows past ImageLength are not part of the page.
            if decoded < page.lines && failure.is_none() && decoded.is_multiple_of(keep_every) {
                for _ in 0..repeat {
                    if let Err(error) = encoder.encode_row(row, out) {
                        failure = Some(error);
                    }
                    coded += 1;
                }
            }
            decoded += 1;
        };
        decoder.reset_coding(page.coding);
        let decoding = decoder
            .push(data, &mut row)
            .and_then(|()| decoder.finish(&mut row));
        let bad_data = |reason: String| TiffError::BadData {
            page: page.number,
            reason,
        };
        match decoding {
            Ok(stats) if stats.bad_lines > 0 => {
                return Err(bad_data(format!("has {} bad lines", stats.bad_lines)));
            }
            Ok(_) => {}
            // MMR that stops decoding only after the page's last line: trailing octets, not the page.
            Err(T4Error::Corrupt { line }) if line >= page.lines => {}
            Err(error) => return Err(bad_data(error.to_string())),
        }
        if let Some(error) = failure {
            return Err(error.into());
        }
        if decoded < page.lines {
            return Err(bad_data(format!(
                "decodes to {decoded} of {} lines",
                page.lines
            )));
        }
        encoder.finish_page(out);
        Ok(PreparedPage { lines: coded })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::t30::capabilities::SignallingRate;
    use crate::t30::Coding;
    use crate::tiff::writer::{FaxQuality, TiffWriter, WrittenPage};

    /// A page of `lines` rows that change every line, so dropped or doubled lines show.
    fn rows(lines: u32) -> Vec<Vec<u8>> {
        (0..lines)
            .map(|line| {
                let mut row = vec![0u8; usize::from(PAGE_WIDTH / 8)];
                let at = (line as usize * 7) % row.len();
                row[at] = 0xf0;
                row[(at + 3) % 216] = 0x0f;
                row
            })
            .collect()
    }

    fn encode(coding: Coding, fine: bool, rows: &[Vec<u8>]) -> Vec<u8> {
        let mut encoder = PageEncoder::new(EncoderConfig {
            coding,
            width: PAGE_WIDTH,
            one_dimensional_interval: if fine { 4 } else { 2 },
            minimum_line_bits: 0,
        })
        .unwrap();
        let mut out = Vec::new();
        for row in rows {
            encoder.encode_row(row, &mut out).unwrap();
        }
        encoder.finish_page(&mut out);
        out
    }

    fn decode(coding: Coding, data: &[u8]) -> Vec<Vec<u8>> {
        let mut decoder = PageDecoder::new(coding, PAGE_WIDTH).unwrap();
        let mut out = Vec::new();
        decoder
            .push(data, &mut |row: &[u8]| out.push(row.to_vec()))
            .unwrap();
        let stats = decoder
            .finish(&mut |row: &[u8]| out.push(row.to_vec()))
            .unwrap();
        assert_eq!(stats.bad_lines, 0);
        out
    }

    fn file(coding: Coding, fine: bool, data: &[u8], lines: u32) -> Vec<u8> {
        let mut out = Vec::new();
        let mut writer = TiffWriter::new(&mut out);
        writer
            .add_page(
                &mut out,
                &WrittenPage {
                    coding,
                    fine,
                    width: PAGE_WIDTH,
                    lines,
                    data,
                    quality: FaxQuality::default(),
                },
            )
            .unwrap();
        out
    }

    fn negotiated(coding: Coding, fine: bool, ecm: bool, minimum_scan_line_ms: u8) -> Negotiated {
        Negotiated {
            rate: SignallingRate::V17At14400,
            fine,
            coding,
            ecm_frame_size: ecm.then_some(256),
            recording_length: 0,
            minimum_scan_line_ms,
            remote_ident: None,
        }
    }

    fn prepare(file: &[u8], negotiated: &Negotiated) -> Result<(Vec<u8>, PreparedPage), TiffError> {
        let document = Document::parse(file).unwrap();
        let mut preparer = PagePreparer::new().unwrap();
        let mut out = Vec::new();
        let prepared = preparer.prepare(&document, &document.pages()[0], negotiated, &mut out)?;
        Ok((out, prepared))
    }

    #[test]
    fn a_page_is_recoded_into_whatever_coding_was_negotiated() {
        let source = rows(30);
        for from in [Coding::Mh, Coding::Mr, Coding::Mmr] {
            let tiff = file(from, true, &encode(from, true, &source), 30);
            for to in [Coding::Mh, Coding::Mr, Coding::Mmr] {
                let wanted = negotiated(to, true, to == Coding::Mmr, 0);
                let (out, prepared) = prepare(&tiff, &wanted).unwrap();
                assert_eq!(prepared.lines, 30);
                // Bit for bit what our encoder makes of the rows: the coding is canonical.
                assert_eq!(out, encode(to, true, &source), "{from:?} -> {to:?}");
            }
        }
    }

    #[test]
    fn a_fine_page_to_a_standard_receiver_sends_every_second_line() {
        let source = rows(31);
        let tiff = file(Coding::Mmr, true, &encode(Coding::Mmr, true, &source), 31);
        let (out, prepared) = prepare(&tiff, &negotiated(Coding::Mh, false, false, 0)).unwrap();
        assert_eq!(prepared.lines, 16);
        let kept: Vec<Vec<u8>> = source.iter().step_by(2).cloned().collect();
        assert_eq!(decode(Coding::Mh, &out), kept);
    }

    #[test]
    fn a_standard_page_in_a_fine_session_sends_each_line_twice() {
        let source = rows(10);
        let tiff = file(Coding::Mh, false, &encode(Coding::Mh, false, &source), 10);
        let (out, prepared) = prepare(&tiff, &negotiated(Coding::Mr, true, false, 0)).unwrap();
        assert_eq!(prepared.lines, 20);
        let doubled: Vec<Vec<u8>> = source
            .iter()
            .flat_map(|row| [row.clone(), row.clone()])
            .collect();
        assert_eq!(decode(Coding::Mr, &out), doubled);
    }

    #[test]
    fn without_ecm_the_lines_carry_the_negotiated_fill() {
        let source = rows(10);
        let tiff = file(Coding::Mmr, false, &encode(Coding::Mmr, false, &source), 10);
        let (plain, _) = prepare(&tiff, &negotiated(Coding::Mh, false, false, 0)).unwrap();
        let (filled, _) = prepare(&tiff, &negotiated(Coding::Mh, false, false, 20)).unwrap();
        // 20 ms at 14400 bit/s is 288 bits a line, far more than these lines take.
        assert!(filled.len() >= 10 * 288 / 8, "{}", filled.len());
        assert!(plain.len() < filled.len());
        assert_eq!(decode(Coding::Mh, &filled), source);
        // Under ECM there is no fill, whatever the scan line time.
        let (ecm, _) = prepare(&tiff, &negotiated(Coding::Mh, false, true, 20)).unwrap();
        assert_eq!(ecm, plain);
    }

    #[test]
    fn a_fill_order_2_strip_is_reversed_before_decoding() {
        let source = rows(12);
        let reversed: Vec<u8> = encode(Coding::Mr, true, &source)
            .iter()
            .map(|octet| octet.reverse_bits())
            .collect();
        let mut tiff = file(Coding::Mr, true, &reversed, 12);
        // Set FillOrder (SHORT 1 written by our writer) to 2 in place.
        let directory = u32::from_le_bytes(tiff[4..8].try_into().unwrap()) as usize;
        let count = usize::from(u16::from_le_bytes([tiff[directory], tiff[directory + 1]]));
        let entry = (0..count)
            .map(|index| directory + 2 + 12 * index)
            .find(|&at| u16::from_le_bytes([tiff[at], tiff[at + 1]]) == 266)
            .unwrap();
        tiff[entry + 8] = 2;
        let (out, _) = prepare(&tiff, &negotiated(Coding::Mr, true, false, 0)).unwrap();
        assert_eq!(out, encode(Coding::Mr, true, &source));
    }

    #[test]
    fn rows_past_image_length_are_left_out() {
        let source = rows(20);
        let tiff = file(Coding::Mh, true, &encode(Coding::Mh, true, &source), 15);
        let (out, prepared) = prepare(&tiff, &negotiated(Coding::Mh, true, false, 0)).unwrap();
        assert_eq!(prepared.lines, 15);
        assert_eq!(decode(Coding::Mh, &out), source[..15]);
    }

    #[test]
    fn a_page_shorter_than_its_image_length_is_refused() {
        let source = rows(20);
        // One line short is enough.
        let tiff = file(Coding::Mmr, true, &encode(Coding::Mmr, true, &source), 21);
        assert_eq!(
            prepare(&tiff, &negotiated(Coding::Mmr, true, true, 0)).unwrap_err(),
            TiffError::BadData {
                page: 1,
                reason: "decodes to 20 of 21 lines".into()
            }
        );
    }

    #[test]
    fn a_damaged_source_page_is_refused_not_sent() {
        let source = rows(40);
        let mut data = encode(Coding::Mh, true, &source);
        let middle = data.len() / 2;
        data[middle] = 0xff;
        data[middle + 1] = 0xf0;
        let tiff = file(Coding::Mh, true, &data, 40);
        assert!(matches!(
            prepare(&tiff, &negotiated(Coding::Mh, true, false, 0)),
            Err(TiffError::BadData { page: 1, ref reason }) if reason.ends_with("bad lines")
        ));
        let mut data = encode(Coding::Mmr, true, &source);
        let middle = data.len() / 2;
        data[middle..].fill(0);
        let tiff = file(Coding::Mmr, true, &data, 40);
        assert!(matches!(
            prepare(&tiff, &negotiated(Coding::Mmr, true, true, 0)),
            Err(TiffError::BadData { page: 1, .. })
        ));
    }

    #[test]
    fn a_page_after_a_refused_one_is_coded_from_its_own_start() {
        let source = rows(40);
        let mut data = encode(Coding::Mmr, true, &source);
        let middle = data.len() / 2;
        data[middle..].fill(0);
        let damaged = file(Coding::Mmr, true, &data, 40);
        let clean = file(Coding::Mmr, true, &encode(Coding::Mmr, true, &source), 40);
        let wanted = negotiated(Coding::Mr, true, false, 0);
        let mut preparer = PagePreparer::new().unwrap();
        let mut out = Vec::new();
        let document = Document::parse(&damaged).unwrap();
        assert!(preparer
            .prepare(&document, &document.pages()[0], &wanted, &mut out)
            .is_err());
        let document = Document::parse(&clean).unwrap();
        preparer
            .prepare(&document, &document.pages()[0], &wanted, &mut out)
            .unwrap();
        assert_eq!(out, encode(Coding::Mr, true, &source));
        // And the encoder kept for the same negotiation starts each page afresh too.
        let mut again = Vec::new();
        preparer
            .prepare(&document, &document.pages()[0], &wanted, &mut again)
            .unwrap();
        assert_eq!(again, out);
    }

    #[test]
    fn mmr_junk_after_the_last_line_is_not_part_of_the_page() {
        let source = rows(20);
        let mut data = encode(Coding::Mmr, true, &source);
        // Drop the EOFB (its 24 bits and the padding) and leave octets in its place: zeros, which
        // end the data like padding, and 0x02, which is no MMR code and fails the decoder just
        // after the page's last line.
        data.truncate(data.len() - 3);
        for junk in [0x00, 0x02] {
            let mut junked = data.clone();
            junked.extend_from_slice(&[junk; 4]);
            let tiff = file(Coding::Mmr, true, &junked, 20);
            let (out, prepared) = prepare(&tiff, &negotiated(Coding::Mmr, true, true, 0)).unwrap();
            assert_eq!(prepared.lines, 20);
            assert_eq!(out, encode(Coding::Mmr, true, &source));
        }
    }
}
