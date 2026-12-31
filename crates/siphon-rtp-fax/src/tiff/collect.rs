//! A received page put together while its data arrives.
//!
//! The data is decoded as it comes, to count the page's lines and judge its copy quality (T.30
//! §5.3.6.1.7), and kept as received. A page that arrived clean is stored as it arrived. A non-ECM
//! page with bad lines is decoded again at the end and coded afresh from the rows the decoder
//! handed out, the bad ones replaced by the line above, so that every stored strip decodes cleanly:
//! a reader that copies strips into a PDF undecoded would otherwise pass corrupt data on. The quality
//! fields still record the reception (`BadFaxLines`, and `CleanFaxData` 1, regenerated).

use crate::t30::{Coding, PageQuality};
use crate::t4::{copy_quality, EncoderConfig, PageDecoder, PageEncoder, PageStats, T4Error};

use super::writer::{FaxQuality, WrittenPage};

/// A page as it was collected: what the decoder found and what to store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollectedPage<'a> {
    /// What decoding the received data found.
    pub stats: PageStats,
    /// The copy quality, for the post-message response.
    pub quality: PageQuality,
    /// The page to write: the received data, or its repair.
    pub page: WrittenPage<'a>,
}

/// Collects one received page at a time, keeping its buffers from page to page.
#[derive(Debug)]
pub struct PageCollector {
    coding: Coding,
    fine: bool,
    width: u16,
    decoder: PageDecoder,
    received: Vec<u8>,
    repaired: Vec<u8>,
    /// The encoder of the last repair, kept while the coding and resolution stay the same.
    encoder: Option<PageEncoder>,
}

impl PageCollector {
    /// A collector for pages `width` pels wide.
    ///
    /// # Errors
    /// [`T4Error::Width`] for a width no T.4 page has.
    pub fn new(width: u16) -> Result<Self, T4Error> {
        Ok(Self {
            coding: Coding::Mh,
            fine: false,
            width,
            decoder: PageDecoder::new(Coding::Mh, width)?,
            received: Vec::new(),
            repaired: Vec::new(),
            encoder: None,
        })
    }

    /// Starts a page coded `coding`, at fine resolution or not, as the DCS said.
    pub fn start(&mut self, coding: Coding, fine: bool) {
        self.coding = coding;
        self.fine = fine;
        self.decoder.reset_coding(coding);
        self.received.clear();
        self.repaired.clear();
    }

    /// Takes the next octets of the page's data, in line order.
    ///
    /// # Errors
    /// What [`PageDecoder::push`] returns: MMR that does not decode, or a page too long. The data is
    /// still kept, and the error returned again by [`Self::finish`].
    pub fn push(&mut self, data: &[u8]) -> Result<(), T4Error> {
        self.received.extend_from_slice(data);
        self.decoder.push(data, &mut |_: &[u8]| {})
    }

    /// Ends the page.
    ///
    /// # Errors
    /// As [`PageDecoder::finish`]: under ECM a page that does not decode is lost, not repaired.
    pub fn finish(&mut self) -> Result<CollectedPage<'_>, T4Error> {
        let stats = self.decoder.finish(&mut |_: &[u8]| {})?;
        let regenerated = stats.bad_lines > 0;
        if regenerated {
            if let Err(error) = self.repair() {
                // The encoder may have stopped in the middle of the page.
                self.encoder = None;
                return Err(error);
            }
        }
        let data = if regenerated {
            &self.repaired
        } else {
            &self.received
        };
        Ok(CollectedPage {
            stats,
            quality: copy_quality(&stats, self.fine),
            page: WrittenPage {
                coding: self.coding,
                fine: self.fine,
                width: self.width,
                lines: stats.lines,
                data,
                quality: FaxQuality {
                    bad_lines: stats.bad_lines,
                    consecutive_bad_lines: stats.longest_bad_run,
                    regenerated,
                },
            },
        })
    }

    /// Decodes the received data again and codes every row it hands out, in the page's own coding
    /// with no fill: the file is not bound by a minimum scan line time.
    fn repair(&mut self) -> Result<(), T4Error> {
        let config = EncoderConfig {
            coding: self.coding,
            width: self.width,
            one_dimensional_interval: if self.fine { 4 } else { 2 },
            minimum_line_bits: 0,
        };
        let Self {
            decoder,
            received,
            repaired,
            encoder,
            ..
        } = self;
        let encoder = match encoder {
            Some(encoder) if encoder.config() == config => encoder,
            slot => slot.insert(PageEncoder::new(config)?),
        };
        repaired.clear();
        decoder.reset();
        // Every row has the page's width, so coding it cannot fail; the first error is kept anyway.
        let mut failure = None;
        let mut row = |row: &[u8]| {
            if failure.is_none() {
                failure = encoder.encode_row(row, repaired).err();
            }
        };
        decoder.push(received, &mut row)?;
        decoder.finish(&mut row)?;
        if let Some(error) = failure {
            return Err(error);
        }
        encoder.finish_page(repaired);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIDTH: u16 = 64;

    /// A small page: stripes that change every few lines.
    fn rows(lines: usize) -> Vec<Vec<u8>> {
        (0..lines)
            .map(|line| {
                (0..usize::from(WIDTH / 8))
                    .map(|octet| ((line / 3 + octet) % 5) as u8 * 0x31)
                    .collect()
            })
            .collect()
    }

    fn encode(coding: Coding, fine: bool, rows: &[Vec<u8>]) -> Vec<u8> {
        let mut encoder = PageEncoder::new(EncoderConfig {
            coding,
            width: WIDTH,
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

    fn decode(coding: Coding, data: &[u8]) -> (Vec<Vec<u8>>, PageStats) {
        let mut decoder = PageDecoder::new(coding, WIDTH).unwrap();
        let mut out = Vec::new();
        decoder
            .push(data, &mut |row: &[u8]| out.push(row.to_vec()))
            .unwrap();
        let stats = decoder
            .finish(&mut |row: &[u8]| out.push(row.to_vec()))
            .unwrap();
        (out, stats)
    }

    #[test]
    fn a_clean_page_is_kept_exactly_as_received() {
        let source = rows(40);
        for coding in [Coding::Mh, Coding::Mr, Coding::Mmr] {
            let data = encode(coding, true, &source);
            let mut collector = PageCollector::new(WIDTH).unwrap();
            collector.start(coding, true);
            for piece in data.chunks(7) {
                collector.push(piece).unwrap();
            }
            let collected = collector.finish().unwrap();
            assert_eq!(collected.stats.lines, 40);
            assert_eq!(collected.quality, PageQuality::Good);
            assert_eq!(collected.page.data, data.as_slice(), "{coding:?}");
            assert_eq!(collected.page.lines, 40);
            assert_eq!(collected.page.coding, coding);
            assert!(collected.page.fine);
            assert_eq!(collected.page.quality, FaxQuality::default());
        }
    }

    /// MH data for `source` with one line's code damaged so that it does not decode.
    fn damaged_mh(source: &[Vec<u8>]) -> Vec<u8> {
        let mut data = encode(Coding::Mh, false, source);
        // Well inside the page: twelve 1 bits are no MH code at all.
        let middle = data.len() / 2;
        data[middle] = 0xff;
        data[middle + 1] = 0xf0;
        data
    }

    #[test]
    fn a_page_with_bad_lines_is_stored_as_the_repaired_rows_coded_again() {
        let source = rows(40);
        let data = damaged_mh(&source);
        let (expected_rows, expected_stats) = decode(Coding::Mh, &data);
        assert!(expected_stats.bad_lines > 0);
        let mut collector = PageCollector::new(WIDTH).unwrap();
        collector.start(Coding::Mh, false);
        collector.push(&data).unwrap();
        let collected = collector.finish().unwrap();
        assert_eq!(collected.stats, expected_stats);
        assert_ne!(collected.page.data, data.as_slice());
        assert_eq!(
            collected.page.quality,
            FaxQuality {
                bad_lines: expected_stats.bad_lines,
                consecutive_bad_lines: expected_stats.longest_bad_run,
                regenerated: true,
            }
        );
        // The stored data decodes cleanly to exactly the rows the damaged page gave.
        let (rows, stats) = decode(Coding::Mh, collected.page.data);
        assert_eq!(stats.bad_lines, 0);
        assert!(stats.terminated);
        assert_eq!(rows, expected_rows);
        assert_eq!(collected.page.lines, stats.lines);
    }

    #[test]
    fn a_repaired_mr_page_stays_mr_with_the_k_of_its_resolution() {
        let source = rows(40);
        let mut data = encode(Coding::Mr, true, &source);
        let middle = data.len() / 2;
        data[middle] = 0xff;
        let (expected_rows, expected_stats) = decode(Coding::Mr, &data);
        assert!(expected_stats.bad_lines > 0);
        let mut collector = PageCollector::new(WIDTH).unwrap();
        collector.start(Coding::Mr, true);
        collector.push(&data).unwrap();
        let collected = collector.finish().unwrap();
        assert_eq!(collected.page.coding, Coding::Mr);
        // Coded as T.4 codes a fine page: K = 4 (T.4 §4.2.1.1).
        assert_eq!(
            collected.page.data,
            encode(Coding::Mr, true, &expected_rows)
        );
    }

    #[test]
    fn the_next_page_starts_clean_in_its_own_coding() {
        let source = rows(20);
        let mut collector = PageCollector::new(WIDTH).unwrap();
        collector.start(Coding::Mh, false);
        collector.push(&damaged_mh(&rows(40))).unwrap();
        assert!(collector.finish().unwrap().page.quality.regenerated);
        let data = encode(Coding::Mmr, true, &source);
        collector.start(Coding::Mmr, true);
        collector.push(&data).unwrap();
        let collected = collector.finish().unwrap();
        assert_eq!(collected.page.data, data.as_slice());
        assert_eq!(collected.page.lines, 20);
        assert!(!collected.page.quality.regenerated);
    }

    #[test]
    fn mmr_that_does_not_decode_fails_the_page() {
        let mut data = encode(Coding::Mmr, true, &rows(40));
        let middle = data.len() / 2;
        data[middle..].fill(0);
        let mut collector = PageCollector::new(WIDTH).unwrap();
        collector.start(Coding::Mmr, true);
        let pushed = collector.push(&data);
        let finished = collector.finish().map(|page| page.stats);
        assert!(matches!(
            pushed.err().or(finished.err()),
            Some(T4Error::Corrupt { .. })
        ));
    }

    #[test]
    fn a_page_of_garbage_rates_bad() {
        let mut collector = PageCollector::new(WIDTH).unwrap();
        collector.start(Coding::Mh, false);
        collector.push(&[0xff; 64]).unwrap();
        let collected = collector.finish().unwrap();
        assert_eq!(collected.quality, PageQuality::Bad);
        assert_eq!(collected.page.lines, 0);
    }

    #[test]
    fn a_width_no_page_has_is_refused() {
        assert_eq!(PageCollector::new(1730).unwrap_err(), T4Error::Width(1730));
    }
}
