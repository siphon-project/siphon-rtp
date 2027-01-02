//! One ECM block on the sending side: up to 256 FCD frames cut from a page's coded data, kept as
//! finished HDLC frames so that a PPR can ask for any of them again (T.30 Annex A, T.4 A.3).
//!
//! The storage is allocated once, for a full block of 256 frames of 256 octets with their frame
//! headers, and the header of each slot (address, control, FCD and the frame number) never
//! changes, so loading a block copies only the data and handing out a frame never allocates.

use super::ecm::{BLOCK_FRAMES, MAX_FCD_DATA};
use super::frame::{Fcf, Frame};

/// Address, control, FCF and frame number in front of an FCD frame's data (T.4 A.3.6).
const HEADER: usize = 4;
/// One frame's room: header and the largest data field.
const SLOT: usize = HEADER + MAX_FCD_DATA;

/// The frames of the block being sent.
#[derive(Debug)]
pub(crate) struct SendBlock {
    /// Frame `n` at `n * SLOT`: its header, then its data.
    slots: Box<[u8]>,
    /// Data octets of each frame of the loaded block.
    lengths: [u16; BLOCK_FRAMES],
    /// Frames in the loaded block, 0 before the first load.
    frames: u16,
}

/// A frame's address, control (not final: more frames follow in the same signal) and FCF.
fn frame_head(fcf: Fcf) -> [u8; 3] {
    let mut head = Vec::with_capacity(3);
    Frame {
        final_frame: false,
        fcf,
        x: false,
        fif: &[],
    }
    .encode(&mut head);
    let mut out = [0; 3];
    out.copy_from_slice(&head[..3]);
    out
}

/// The RCP frame that ends a partial page's frames (T.4 A.3.6.3). FCD and RCP have no X bit.
pub(crate) fn rcp_frame() -> [u8; 3] {
    frame_head(Fcf::Rcp)
}

impl SendBlock {
    pub(crate) fn new() -> Self {
        let mut slots = vec![0; BLOCK_FRAMES * SLOT].into_boxed_slice();
        let head = frame_head(Fcf::Fcd);
        for (number, slot) in (0..=u8::MAX).zip(slots.as_chunks_mut::<SLOT>().0) {
            slot[..3].copy_from_slice(&head);
            // The frame number goes least significant bit first (T.4 A.3.6.1), which T.38 carries
            // bit-reversed (T.38 §7.1.2).
            slot[3] = number.reverse_bits();
        }
        Self {
            slots,
            lengths: [0; BLOCK_FRAMES],
            frames: 0,
        }
    }

    /// Cut the start of `data` into frames of `frame_size` octets (256 or 64, T.30 A.3.2), as many
    /// as a block holds, the last one shorter if `data` ends there. Returns the octets taken.
    pub(crate) fn load(&mut self, data: &[u8], frame_size: usize) -> usize {
        let frame_size = frame_size.clamp(1, MAX_FCD_DATA);
        let mut taken = 0;
        let mut frames = 0;
        for (chunk, slot) in data
            .chunks(frame_size)
            .zip(self.slots.as_chunks_mut::<SLOT>().0)
        {
            slot[HEADER..HEADER + chunk.len()].copy_from_slice(chunk);
            // At most MAX_FCD_DATA (256) octets.
            self.lengths[frames] = chunk.len() as u16;
            taken += chunk.len();
            frames += 1;
        }
        // At most BLOCK_FRAMES (256) frames.
        self.frames = frames as u16;
        taken
    }

    /// Frames in the loaded block.
    pub(crate) fn frames(&self) -> u16 {
        self.frames
    }

    /// Frame `number`'s HDLC octets (address, control, FCF and FIF). Empty for a frame past the
    /// loaded block.
    pub(crate) fn frame(&self, number: u8) -> &[u8] {
        if u16::from(number) >= self.frames {
            return &[];
        }
        let start = usize::from(number) * SLOT;
        &self.slots[start..start + HEADER + usize::from(self.lengths[usize::from(number)])]
    }
}

#[cfg(test)]
mod tests {
    use super::super::ecm::FcdFrame;
    use super::*;

    #[test]
    fn frames_carry_the_fixture_header_and_a_bit_reversed_number() {
        let mut block = SendBlock::new();
        let data: Vec<u8> = (0..=255).cycle().take(3 * 256).collect();
        assert_eq!(block.load(&data, 256), 768);
        assert_eq!(block.frames(), 3);
        // Fixture v2-ecm, side A: frame 0 starts `ff c0 60 00`, frame 1 `ff c0 60 80`.
        assert_eq!(block.frame(0)[..4], [0xFF, 0xC0, 0x60, 0x00]);
        assert_eq!(block.frame(1)[..4], [0xFF, 0xC0, 0x60, 0x80]);
        let frame = Frame::parse(block.frame(2)).unwrap();
        assert_eq!(frame.fcf, Fcf::Fcd);
        assert!(!frame.final_frame);
        let fcd = FcdFrame::parse(frame.fif).unwrap();
        assert_eq!(fcd.number, 2);
        assert_eq!(fcd.data, &data[512..]);
        assert!(block.frame(3).is_empty(), "past the block");
    }

    #[test]
    fn a_block_holds_256_frames_and_takes_no_more() {
        let mut block = SendBlock::new();
        let data = vec![0xA5; 256 * 256 + 10];
        assert_eq!(block.load(&data, 256), 65_536);
        assert_eq!(block.frames(), 256);
        assert_eq!(block.frame(255).len(), 4 + 256);
        assert_eq!(block.load(&data, 64), 256 * 64, "64-octet frames");
        assert_eq!(block.frame(255).len(), 4 + 64);
    }

    #[test]
    fn the_last_frame_of_a_page_is_short() {
        let mut block = SendBlock::new();
        assert_eq!(block.load(&[7; 300], 256), 300);
        assert_eq!(block.frames(), 2);
        assert_eq!(
            FcdFrame::parse(Frame::parse(block.frame(1)).unwrap().fif)
                .unwrap()
                .data,
            [7; 44]
        );
    }

    #[test]
    fn a_smaller_block_after_a_bigger_one_forgets_the_rest() {
        let mut block = SendBlock::new();
        block.load(&[1; 2560], 256);
        assert_eq!(block.load(&[2; 10], 256), 10);
        assert_eq!(block.frames(), 1);
        assert!(block.frame(1).is_empty());
        assert_eq!(block.frame(0)[4..], [2; 10]);
        assert_eq!(block.load(&[], 256), 0);
        assert_eq!(block.frames(), 0);
    }

    #[test]
    fn rcp_is_the_fixture_octets() {
        // Fixture v2-ecm, side A: `d001800002ffc061`, RCP with the control field not final.
        assert_eq!(rcp_frame(), [0xFF, 0xC0, 0x61]);
    }
}
