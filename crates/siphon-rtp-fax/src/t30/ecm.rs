//! Error correction mode frames: FCD, PPS, EOR, PPR and CTC (T.30 Annex A, T.4 Annex A).
//!
//! Counters and frame numbers are binary numbers sent least significant bit first (T.4 A.3.6.1 for
//! the frame number, the same order for the PPS counters of T.30 Figure A.1). T.38 carries the first
//! transmitted bit in the most significant bit (T.38 §7.1.2), so each of those octets is the number
//! bit-reversed. The PPR map is a bit string whose first transmitted bit is frame 0 (T.30 A.4.4,
//! note 2), so frame `n` is `0x80 >> (n % 8)` of octet `n / 8`.

use super::capabilities::{Capabilities, SignallingRate};
use super::T30Error;

/// Frames in a full ECM block (T.30 A.3.3).
pub const BLOCK_FRAMES: usize = 256;
/// Largest FCD facsimile data field (T.4 A.3.6.2: 256 or 64 octets).
pub const MAX_FCD_DATA: usize = 256;
/// Octets of a PPR map: one bit per frame of a block (T.30 A.4.4).
pub const PPR_OCTETS: usize = BLOCK_FRAMES / 8;

/// A facsimile coded data frame (T.4 A.3.6): frame number and up to 256 octets of T.4 data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FcdFrame<'a> {
    /// Position in the block, 0 to 255.
    pub number: u8,
    /// The facsimile data field.
    pub data: &'a [u8],
}

impl<'a> FcdFrame<'a> {
    /// Parse the FIF of an FCD frame.
    ///
    /// # Errors
    /// [`T30Error::FcdDataLength`] unless the data field is 1 to 256 octets.
    pub fn parse(fif: &'a [u8]) -> Result<Self, T30Error> {
        let [number, data @ ..] = fif else {
            return Err(T30Error::FcdDataLength(0));
        };
        if data.is_empty() || data.len() > MAX_FCD_DATA {
            return Err(T30Error::FcdDataLength(data.len()));
        }
        Ok(Self {
            number: number.reverse_bits(),
            data,
        })
    }

    /// Append the FIF (frame number, then data) to `out`.
    ///
    /// # Errors
    /// [`T30Error::FcdDataLength`] unless the data field is 1 to 256 octets. Nothing is appended.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), T30Error> {
        if self.data.is_empty() || self.data.len() > MAX_FCD_DATA {
            return Err(T30Error::FcdDataLength(self.data.len()));
        }
        out.push(self.number.reverse_bits());
        out.extend_from_slice(self.data);
        Ok(())
    }
}

/// The post-message command carried as FCF2 of a PPS or EOR (T.30 Figure A.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostMessage {
    /// `0000 0000`: a partial page boundary, the page continues with the next block.
    PartialPage,
    /// `1111 0001`: end of message, back to phase B.
    Eom,
    /// `1111 0010`: multipage signal, another page follows.
    Mps,
    /// `1111 0100`: end of procedure.
    Eop,
    /// `1111 1001`: procedure interrupt, end of message.
    PriEom,
    /// `1111 1010`: procedure interrupt, multipage signal.
    PriMps,
    /// `1111 1100`: procedure interrupt, end of procedure.
    PriEop,
}

impl PostMessage {
    /// Decode an FCF2 octet.
    ///
    /// The table writes the first bit as 1, which is the X bit of the matching non-ECM command.
    /// Terminals that set it to their own X value exist, so the first bit is not checked.
    ///
    /// # Errors
    /// [`T30Error::Fcf2`] for "the other bit combinations", which Figure A.2 says are not used.
    pub fn decode(octet: u8) -> Result<Self, T30Error> {
        if octet == 0 {
            return Ok(Self::PartialPage);
        }
        Ok(match octet & 0x7F {
            0x71 => Self::Eom,
            0x72 => Self::Mps,
            0x74 => Self::Eop,
            0x79 => Self::PriEom,
            0x7A => Self::PriMps,
            0x7C => Self::PriEop,
            _ => return Err(T30Error::Fcf2(octet)),
        })
    }

    /// The FCF2 octet as Figure A.2 writes it.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::PartialPage => 0x00,
            Self::Eom => 0xF1,
            Self::Mps => 0xF2,
            Self::Eop => 0xF4,
            Self::PriEom => 0xF9,
            Self::PriMps => 0xFA,
            Self::PriEop => 0xFC,
        }
    }
}

/// The FIF of a PPS (T.30 A.4.3, Figure A.1): FCF2, then page, block and frame counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartialPageSignal {
    /// What follows the block.
    pub post_message: PostMessage,
    /// Page counter, modulo 256, from 0.
    pub page: u8,
    /// Block counter within the page, modulo 256, from 0.
    pub block: u8,
    /// Frames in the block, 1 to 256. The wire carries this minus one.
    pub frames: u16,
}

impl PartialPageSignal {
    /// FIF octets: FCF2 and the three counters.
    pub const OCTETS: usize = 4;

    /// Parse the FIF of a PPS frame.
    ///
    /// # Errors
    /// [`T30Error::FifLength`] unless the FIF is 4 octets, and [`T30Error::Fcf2`].
    pub fn parse(fif: &[u8]) -> Result<Self, T30Error> {
        let &[fcf2, page, block, frames] = fif else {
            return Err(T30Error::FifLength {
                signal: "PPS",
                minimum: Self::OCTETS,
                length: fif.len(),
            });
        };
        Ok(Self {
            post_message: PostMessage::decode(fcf2)?,
            page: page.reverse_bits(),
            block: block.reverse_bits(),
            frames: u16::from(frames.reverse_bits()) + 1,
        })
    }

    /// Append the FIF to `out`.
    ///
    /// # Errors
    /// [`T30Error::BlockFrames`] unless `frames` is 1 to 256. Nothing is appended.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), T30Error> {
        let last = self
            .frames
            .checked_sub(1)
            .and_then(|last| u8::try_from(last).ok())
            .ok_or(T30Error::BlockFrames(self.frames))?;
        out.extend_from_slice(&[
            self.post_message.code(),
            self.page.reverse_bits(),
            self.block.reverse_bits(),
            last.reverse_bits(),
        ]);
        Ok(())
    }
}

/// The FIF of an EOR (T.30 A.4.3, Figure A.2): FCF2 only.
///
/// # Errors
/// [`T30Error::FifLength`] unless the FIF is one octet, and [`T30Error::Fcf2`].
pub fn parse_end_of_retransmission(fif: &[u8]) -> Result<PostMessage, T30Error> {
    let &[fcf2] = fif else {
        return Err(T30Error::FifLength {
            signal: "EOR",
            minimum: 1,
            length: fif.len(),
        });
    };
    PostMessage::decode(fcf2)
}

/// The FIF of a PPR (T.30 A.4.4): one bit per frame of the block, 1 for a frame to send again.
///
/// Bits past the last frame of a short block are 1 (A.4.4 note 1), so callers check frames
/// `0..frames` of the block the PPR answers, never the whole map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartialPageRequest {
    map: [u8; PPR_OCTETS],
}

impl PartialPageRequest {
    /// A request for no frame at all (every bit 0).
    #[must_use]
    pub const fn none() -> Self {
        Self {
            map: [0; PPR_OCTETS],
        }
    }

    /// A request for every frame from `frames` on (the extra bits of a short block, A.4.4 note 1)
    /// and none before it: the starting point a receiver marks missing frames into.
    #[must_use]
    pub fn for_block(frames: u16) -> Self {
        let mut request = Self::none();
        for frame in 0..=u8::MAX {
            if u16::from(frame) >= frames {
                request.set(frame, true);
            }
        }
        request
    }

    /// Parse the FIF of a PPR frame.
    ///
    /// # Errors
    /// [`T30Error::FifLength`] unless the FIF is 32 octets.
    pub fn parse(fif: &[u8]) -> Result<Self, T30Error> {
        let map = fif.try_into().map_err(|_| T30Error::FifLength {
            signal: "PPR",
            minimum: PPR_OCTETS,
            length: fif.len(),
        })?;
        Ok(Self { map })
    }

    /// Whether frame `number` is requested again.
    #[must_use]
    pub fn requested(&self, number: u8) -> bool {
        self.map[usize::from(number / 8)] & (0x80 >> (number % 8)) != 0
    }

    /// Mark frame `number` as requested (`true`) or received (`false`).
    pub fn set(&mut self, number: u8, requested: bool) {
        let mask = 0x80 >> (number % 8);
        let octet = &mut self.map[usize::from(number / 8)];
        if requested {
            *octet |= mask;
        } else {
            *octet &= !mask;
        }
    }

    /// How many of the first `frames` frames are requested.
    #[must_use]
    pub fn requested_count(&self, frames: u16) -> usize {
        (0..=u8::MAX)
            .take(usize::from(frames))
            .filter(|&frame| self.requested(frame))
            .count()
    }

    /// The 32 FIF octets.
    #[must_use]
    pub fn octets(&self) -> &[u8; PPR_OCTETS] {
        &self.map
    }
}

/// The FIF of a CTC (T.30 A.4.1): bits 1 to 16 of a DCS, of which only 11 to 14 (the rate) count.
///
/// # Errors
/// [`T30Error::FifLength`] unless the FIF is 2 octets, and [`T30Error::SignallingRate`].
pub fn parse_continue_to_correct(fif: &[u8]) -> Result<SignallingRate, T30Error> {
    let &[first, second] = fif else {
        return Err(T30Error::FifLength {
            signal: "CTC",
            minimum: 2,
            length: fif.len(),
        });
    };
    // Padded to the basic three octets so the DCS accessor reads bits 11 to 14.
    Capabilities::parse(&[first, second, 0])?.signalling_rate()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fcd_frame_numbers_are_bit_reversed() {
        // Fixture v2-ecm: frame 0 carries 0x00, frame 1 carries 0x80 (Wireshark: Frame num 1).
        assert_eq!(FcdFrame::parse(&[0x00, 0xFF]).unwrap().number, 0);
        assert_eq!(FcdFrame::parse(&[0x80, 0xFF]).unwrap().number, 1);
        assert_eq!(FcdFrame::parse(&[0x01, 0xFF]).unwrap().number, 128);
        let frame = FcdFrame::parse(&[0xB1, 0x12, 0x34]).unwrap();
        assert_eq!(frame.number, 141);
        assert_eq!(frame.data, [0x12, 0x34]);
    }

    #[test]
    fn fcd_data_length_is_one_to_256() {
        assert_eq!(FcdFrame::parse(&[]), Err(T30Error::FcdDataLength(0)));
        assert_eq!(FcdFrame::parse(&[0x00]), Err(T30Error::FcdDataLength(0)));
        let mut fif = vec![0x00; 258];
        assert_eq!(FcdFrame::parse(&fif), Err(T30Error::FcdDataLength(257)));
        fif.pop();
        assert_eq!(FcdFrame::parse(&fif).unwrap().data.len(), 256);
    }

    #[test]
    fn fcd_encode_parse_agree() {
        let data = [0xA5; 64];
        for number in [0, 1, 127, 255] {
            let mut out = Vec::new();
            FcdFrame {
                number,
                data: &data,
            }
            .encode(&mut out)
            .unwrap();
            assert_eq!(
                FcdFrame::parse(&out),
                Ok(FcdFrame {
                    number,
                    data: &data
                })
            );
        }
        let mut out = Vec::new();
        assert_eq!(
            FcdFrame {
                number: 0,
                data: &[]
            }
            .encode(&mut out),
            Err(T30Error::FcdDataLength(0))
        );
        assert!(out.is_empty());
    }

    #[test]
    fn parses_the_fixture_pps_eop() {
        // v2-ecm fixture, side A: `ff c8 fd f4 80 80 b1`. Wireshark: post-message command 244
        // (EOP), page counter 1, block counter 1, frame counter 141.
        let pps = PartialPageSignal::parse(&[0xF4, 0x80, 0x80, 0xB1]).unwrap();
        assert_eq!(
            pps,
            PartialPageSignal {
                post_message: PostMessage::Eop,
                page: 1,
                block: 1,
                frames: 142
            }
        );
        let mut out = Vec::new();
        pps.encode(&mut out).unwrap();
        assert_eq!(out, [0xF4, 0x80, 0x80, 0xB1]);
    }

    #[test]
    fn pps_with_a_null_fcf2_is_a_partial_page_boundary() {
        let pps = PartialPageSignal::parse(&[0x00, 0x00, 0x00, 0xFF]).unwrap();
        assert_eq!(pps.post_message, PostMessage::PartialPage);
        assert_eq!(pps.frames, 256);
    }

    #[test]
    fn pps_encode_refuses_an_impossible_frame_count() {
        let mut out = Vec::new();
        for frames in [0, 257] {
            let pps = PartialPageSignal {
                post_message: PostMessage::Mps,
                page: 0,
                block: 0,
                frames,
            };
            assert_eq!(pps.encode(&mut out), Err(T30Error::BlockFrames(frames)));
        }
        assert!(out.is_empty());
    }

    #[test]
    fn fcf2_values_follow_figure_a2() {
        for post_message in [
            PostMessage::PartialPage,
            PostMessage::Eom,
            PostMessage::Mps,
            PostMessage::Eop,
            PostMessage::PriEom,
            PostMessage::PriMps,
            PostMessage::PriEop,
        ] {
            assert_eq!(PostMessage::decode(post_message.code()), Ok(post_message));
        }
        // First bit 0: the same commands from a terminal that wrote its X bit there.
        assert_eq!(PostMessage::decode(0x74), Ok(PostMessage::Eop));
        for unused in [0x01, 0x80, 0xF3, 0xFF, 0x73] {
            assert_eq!(PostMessage::decode(unused), Err(T30Error::Fcf2(unused)));
        }
    }

    #[test]
    fn eor_and_pps_lengths_are_checked() {
        assert_eq!(parse_end_of_retransmission(&[0xF2]), Ok(PostMessage::Mps));
        assert!(matches!(
            parse_end_of_retransmission(&[]),
            Err(T30Error::FifLength { signal: "EOR", .. })
        ));
        assert!(matches!(
            PartialPageSignal::parse(&[0xF2, 0, 0]),
            Err(T30Error::FifLength { signal: "PPS", .. })
        ));
    }

    #[test]
    fn ppr_bit_n_is_frame_n_first_bit_first() {
        // T.30 Figure A.3: "0 0 1 0 ...": frame 2 is the third transmitted bit.
        let mut fif = [0u8; 32];
        fif[0] = 0b0010_0000;
        let request = PartialPageRequest::parse(&fif).unwrap();
        assert!(request.requested(2));
        assert!(!request.requested(0));
        assert!(!request.requested(1));
        assert_eq!(request.requested_count(256), 1);
    }

    #[test]
    fn ppr_for_frames_2_and_5_as_wireshark_reads_it() {
        // Checked with Wireshark 4.6.4's T.30 dissector (in a T.38 hdlc-data field): "Frame
        // counter: 2, Frames: 2, 5".
        let mut request = PartialPageRequest::none();
        request.set(2, true);
        request.set(5, true);
        let mut expected = [0u8; 32];
        expected[0] = 0b0010_0100;
        assert_eq!(request.octets(), &expected);
        assert_eq!(request.requested_count(256), 2);
        assert_eq!(PartialPageRequest::parse(&expected), Ok(request));
    }

    #[test]
    fn ppr_for_a_short_block_marks_the_extra_bits() {
        // Figure A.5: frames past N are 1.
        let mut request = PartialPageRequest::for_block(142);
        assert_eq!(request.requested_count(142), 0);
        assert!(request.requested(142));
        assert!(request.requested(255));
        request.set(1, true);
        request.set(3, true);
        assert_eq!(request.requested_count(142), 2);
        assert_eq!(request.octets()[0], 0b0101_0000);
        request.set(1, false);
        assert_eq!(request.requested_count(142), 1);
        assert_eq!(
            PartialPageRequest::for_block(256),
            PartialPageRequest::none()
        );
    }

    #[test]
    fn ppr_must_be_32_octets() {
        assert!(matches!(
            PartialPageRequest::parse(&[0; 31]),
            Err(T30Error::FifLength { signal: "PPR", .. })
        ));
    }

    #[test]
    fn ctc_carries_a_dcs_rate() {
        // Bits 11 to 14 = 0b1000 (V.29 9600).
        assert_eq!(
            parse_continue_to_correct(&[0x00, 0b0010_0000]),
            Ok(SignallingRate::V29At9600)
        );
        assert!(matches!(
            parse_continue_to_correct(&[0x00]),
            Err(T30Error::FifLength { signal: "CTC", .. })
        ));
        assert_eq!(
            parse_continue_to_correct(&[0x00, 0b0000_1000]),
            Err(T30Error::SignallingRate(0b0010))
        );
    }
}
