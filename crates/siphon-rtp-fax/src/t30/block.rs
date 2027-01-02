//! One ECM block on the receiving side: the FCD frames of a partial page, collected by frame number
//! across the first transmission and every retransmission, until the block is complete or the
//! transmitter gives up on it (T.30 Annex A).
//!
//! The storage is allocated once, for a full block of 256 frames of 256 octets (T.30 A.3.3), and
//! every frame lands at its own slot, so storing a frame never allocates. Only when the block is
//! final are the frames compacted, in frame order, into one run of T.4 data.

use super::ecm::{FcdFrame, PartialPageRequest, BLOCK_FRAMES, MAX_FCD_DATA};

/// The frames of the block being received.
#[derive(Debug)]
pub(crate) struct EcmBlock {
    /// Frame `n` at `n * MAX_FCD_DATA` until [`Self::assemble`] compacts them.
    data: Box<[u8]>,
    /// Octets received for each frame; 0 for a frame not (yet) received.
    lengths: [u16; BLOCK_FRAMES],
    /// The frame size the DCS selected: 256 or 64 octets (T.30 A.3.2).
    frame_size: usize,
    /// Length of the compacted block after [`Self::assemble`].
    assembled: usize,
}

impl EcmBlock {
    pub(crate) fn new() -> Self {
        Self {
            data: vec![0; BLOCK_FRAMES * MAX_FCD_DATA].into_boxed_slice(),
            lengths: [0; BLOCK_FRAMES],
            frame_size: MAX_FCD_DATA,
            assembled: 0,
        }
    }

    /// Start a new block of frames of `frame_size` octets.
    pub(crate) fn start(&mut self, frame_size: usize) {
        self.lengths = [0; BLOCK_FRAMES];
        self.frame_size = frame_size.min(MAX_FCD_DATA);
        self.assembled = 0;
    }

    /// Keep a frame that arrived with a good FCS. A frame longer than the block's frame size is not
    /// a frame of this block and is dropped, so the PPR asks for it again; a frame already held is
    /// kept as first received (a retransmission carries the same data).
    ///
    /// Returns whether the frame was kept.
    pub(crate) fn store(&mut self, frame: FcdFrame<'_>) -> bool {
        let slot = usize::from(frame.number);
        if frame.data.len() > self.frame_size || self.lengths[slot] != 0 {
            return false;
        }
        let start = slot * MAX_FCD_DATA;
        self.data[start..start + frame.data.len()].copy_from_slice(frame.data);
        // At most MAX_FCD_DATA (256), checked above.
        self.lengths[slot] = frame.data.len() as u16;
        true
    }

    /// The PPR for a block of `frames` frames: every frame not held, and the extra bits past the
    /// block, set (T.30 A.4.4 and its note 1).
    pub(crate) fn missing(&self, frames: u16) -> PartialPageRequest {
        let mut request = PartialPageRequest::for_block(frames);
        for (number, &length) in (0..=u8::MAX).zip(&self.lengths).take(usize::from(frames)) {
            request.set(number, length == 0);
        }
        request
    }

    /// How many of the first `frames` frames are not held.
    pub(crate) fn missing_count(&self, frames: u16) -> u16 {
        // At most 256 frames.
        self.lengths
            .iter()
            .take(usize::from(frames))
            .filter(|&&length| length == 0)
            .count() as u16
    }

    /// Compact frames `0..frames` into one run of data in frame order, leaving out frames not held,
    /// and return it. The block is final after this: storing more frames needs [`Self::start`].
    pub(crate) fn assemble(&mut self, frames: u16) -> &[u8] {
        let mut write = 0;
        for slot in 0..usize::from(frames).min(BLOCK_FRAMES) {
            let length = usize::from(self.lengths[slot]);
            let start = slot * MAX_FCD_DATA;
            self.data.copy_within(start..start + length, write);
            write += length;
        }
        self.lengths = [0; BLOCK_FRAMES];
        self.assembled = write;
        &self.data[..write]
    }

    /// The block [`Self::assemble`] produced last.
    pub(crate) fn assembled(&self) -> &[u8] {
        &self.data[..self.assembled]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(number: u8, data: &[u8]) -> FcdFrame<'_> {
        FcdFrame { number, data }
    }

    #[test]
    fn a_full_block_assembles_in_frame_order() {
        let mut block = EcmBlock::new();
        block.start(256);
        // Arrival order does not matter, frame number does.
        for number in (0..=u8::MAX).rev() {
            assert!(block.store(frame(number, &[number; 256])));
        }
        assert_eq!(block.missing_count(256), 0);
        assert_eq!(block.missing(256), PartialPageRequest::none());
        let data = block.assemble(256);
        assert_eq!(data.len(), 65_536);
        assert!(data
            .chunks(256)
            .zip(0..=u8::MAX)
            .all(|(chunk, number)| chunk.iter().all(|&octet| octet == number)));
    }

    #[test]
    fn missing_frames_and_the_extra_bits_of_a_short_block_are_requested() {
        let mut block = EcmBlock::new();
        block.start(256);
        for number in [0, 1, 3, 4] {
            block.store(frame(number, &[0x5A; 256]));
        }
        let request = block.missing(5);
        assert_eq!(block.missing_count(5), 1);
        assert!(!request.requested(0));
        assert!(request.requested(2));
        // A.4.4 note 1: frames 5 to 255 do not exist and are set.
        assert!((5..=u8::MAX).all(|number| request.requested(number)));
        // Frame 2 is 0x20 of octet 0; 5 to 7 are 0x07, the rest 0xFF.
        assert_eq!(request.octets()[0], 0x20 | 0x07);
        assert!(request.octets()[1..].iter().all(|&octet| octet == 0xFF));
    }

    #[test]
    fn a_retransmitted_frame_fills_its_slot_once() {
        let mut block = EcmBlock::new();
        block.start(256);
        block.store(frame(0, &[1; 256]));
        block.store(frame(2, &[3; 100]));
        assert_eq!(block.missing_count(3), 1);
        assert!(block.store(frame(1, &[2; 256])));
        assert!(!block.store(frame(1, &[9; 256])), "held already");
        assert_eq!(block.missing_count(3), 0);
        let data = block.assemble(3).to_vec();
        assert_eq!(data.len(), 612);
        assert_eq!(&data[..256], &[1; 256]);
        assert_eq!(&data[256..512], &[2; 256]);
        assert_eq!(&data[512..], &[3; 100]);
        assert_eq!(block.assembled(), &data[..]);
    }

    #[test]
    fn a_frame_longer_than_the_frame_size_is_not_kept() {
        let mut block = EcmBlock::new();
        block.start(64);
        assert!(!block.store(frame(0, &[0; 65])));
        assert!(block.store(frame(0, &[0; 64])));
        assert!(block.store(frame(1, &[1; 64])));
        // 64-octet frames are compacted out of their 256-octet slots.
        let data = block.assemble(2);
        assert_eq!(data.len(), 128);
        assert_eq!(&data[64..], &[1; 64]);
    }

    #[test]
    fn frames_not_held_are_left_out_when_the_block_is_given_up() {
        let mut block = EcmBlock::new();
        block.start(256);
        block.store(frame(0, &[1; 256]));
        block.store(frame(2, &[3; 256]));
        let data = block.assemble(3);
        assert_eq!(data.len(), 512);
        assert_eq!(&data[256..], &[3; 256]);
    }

    #[test]
    fn frames_past_the_block_are_not_assembled() {
        let mut block = EcmBlock::new();
        block.start(256);
        block.store(frame(0, &[1; 10]));
        block.store(frame(7, &[7; 10]));
        assert_eq!(block.assemble(1), &[1; 10]);
    }

    #[test]
    fn starting_a_block_forgets_the_previous_one() {
        let mut block = EcmBlock::new();
        block.start(256);
        block.store(frame(0, &[1; 10]));
        block.start(256);
        assert_eq!(block.missing_count(1), 1);
        assert!(block.store(frame(0, &[2; 10])));
        assert_eq!(block.assemble(1), &[2; 10]);
    }
}
