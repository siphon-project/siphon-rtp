//! Writing an EVS RTP payload, 3GPP TS 26.445 Annex A.2: the compact and the header-full format.
//! The reading side is [`super::payload`]; this is its inverse, and the two are held to each other
//! and to the reference's own depacketizer in `tests/evs_rtp_encode_oracle.rs`.
//!
//! # What is written
//!
//! **Compact** (A.2.1) is one frame and no header, only for what has a compact form:
//!
//! - an EVS primary speech frame or the primary SID is the frame's bits as the codec wrote them
//!   (A.2.1.1), except the 2.8 kbit/s frame when its first bit is 1, which would be read as an
//!   AMR-WB IO SID behind a CMR octet (A.2.1.3);
//! - an AMR-WB IO speech frame is a 3-bit CMR, the speech bits in the AMR-WB order with the first
//!   bit `d(0)` moved to the end, and zero bits up to the compact size (A.2.1.2).
//!
//! **Header-full** (A.2.2) is everything else, and every payload under `hf-only=1`: an optional CMR
//! octet, one table-of-contents octet per frame (`H` = 0, `F`, `E`, `Q`, `FT`), then each frame's
//! bits padded to an octet. An AMR-WB IO SID carries its STI bit and four CMI bits after its 35
//! bits (A.2.2.1.3) and, without `hf-only`, always follows a CMR octet, because 48 bits would be
//! the primary SID's compact size (A.2.1.3).
//!
//! # Telling the formats apart (A.2.3.1)
//!
//! Without `hf-only` a receiver reads a payload of one of the 22 compact sizes as compact. A
//! header-full payload that is one of those sizes is therefore padded with zero octets until it is
//! not, except 56 bits behind a CMR octet (its first bit is 1, which a compact 2.8 kbit/s frame
//! never has).

use super::payload::FrameType;
use crate::evs::frame::AmrWbIoMode;
use crate::CodecError;

/// The payload sizes in bits that a receiver reads as compact (A.2.1.3).
const COMPACT_SIZES: [usize; 22] = [
    48, 56, 136, 144, 160, 184, 192, 256, 264, 288, 320, 328, 368, 400, 464, 480, 488, 640, 960,
    1280, 1920, 2560,
];

/// The compact payload size, in bits, of each AMR-WB IO mode 0 to 8 (A.2.1.3).
const COMPACT_IO_BITS: [usize; 9] = [136, 184, 256, 288, 320, 368, 400, 464, 480];

/// The 3-bit CMR field of a compact AMR-WB IO frame that asks for nothing (A.2.1.2: 7, the
/// all-ones value, is "no request").
pub const COMPACT_IO_NO_REQUEST: u8 = 7;

/// One frame to put in a payload: what it is and its stored bits, most significant bit first, with
/// zero bits to the octet boundary. For an AMR-WB IO frame the bits are in the AMR-WB order (what
/// the reference writes with `indices_to_serial`), and for an IO SID they include the STI and CMI.
#[derive(Debug, Clone, Copy)]
pub struct FrameToWrite<'a> {
    /// The frame's type; its ToC value and size follow from it.
    pub frame_type: FrameType,
    /// The stored bits. At least [`FrameType::stored_bits`] of them, rounded up to octets.
    pub bits: &'a [u8],
}

/// How a payload is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadStyle {
    /// `hf-only=1`: every payload is header-full and none is padded (A.2.3.2).
    pub header_full_only: bool,
    /// The header-full CMR octet to send (`H` = 1), or `None` for no CMR octet.
    pub cmr_octet: Option<u8>,
    /// The 3-bit CMR field of a compact AMR-WB IO frame.
    pub compact_io_cmr: u8,
}

fn bit(octets: &[u8], index: usize) -> u8 {
    octets
        .get(index / 8)
        .map_or(0, |octet| (octet >> (7 - index % 8)) & 1)
}

/// Appends bits to a caller-owned buffer, refusing to run past its end.
struct BitWriter<'a> {
    out: &'a mut [u8],
    bits: usize,
}

impl<'a> BitWriter<'a> {
    fn new(out: &'a mut [u8]) -> Self {
        Self { out, bits: 0 }
    }

    fn push(&mut self, value: u8) -> Result<(), CodecError> {
        let at = self.bits / 8;
        let have = self.out.len();
        let octet = self.out.get_mut(at).ok_or(CodecError::OutputTooSmall {
            needed: at + 1,
            have,
        })?;
        if self.bits.is_multiple_of(8) {
            *octet = 0;
        }
        *octet |= (value & 1) << (7 - self.bits % 8);
        self.bits += 1;
        Ok(())
    }
}

/// Whether `frame_type` has a compact form (A.2.1) and that form's size in bits.
fn compact_size(frame_type: FrameType, bits: &[u8]) -> Option<usize> {
    match frame_type {
        // A.2.1.3: a compact 2.8 kbit/s frame starts with a 0 bit
        FrameType::Primary(rate) if rate.bits_per_second() == 2_800 => {
            (bit(bits, 0) == 0).then_some(56)
        }
        FrameType::Primary(_) | FrameType::PrimarySid => Some(frame_type.speech_bits()),
        FrameType::AmrWbIo(mode) => COMPACT_IO_BITS.get(usize::from(mode.index())).copied(),
        _ => None,
    }
}

fn write_compact(
    frame_type: FrameType,
    bits: &[u8],
    size: usize,
    compact_io_cmr: u8,
    out: &mut [u8],
) -> Result<usize, CodecError> {
    let mut writer = BitWriter::new(out);
    if let FrameType::AmrWbIo(mode) = frame_type {
        let speech = AmrWbIoMode::bits(mode) as usize;
        // A.2.1.2: CMR, d(1) .. d(n-1), d(0), then zero bits
        for shift in (0..3).rev() {
            writer.push(compact_io_cmr >> shift)?;
        }
        for index in 1..speech {
            writer.push(bit(bits, index))?;
        }
        writer.push(bit(bits, 0))?;
    } else {
        for index in 0..frame_type.speech_bits() {
            writer.push(bit(bits, index))?;
        }
    }
    while writer.bits < size {
        writer.push(0)?;
    }
    Ok(size / 8)
}

/// The table-of-contents octet of one frame (A.2.2.1.2): `H` = 0, `F`, `E` for the AMR-WB IO
/// mode, `Q` (set: the sender knows of no damage, as the reference encoder writes it for every
/// IO frame) and the 4-bit type.
fn toc_octet(frame_type: FrameType, follows: bool) -> u8 {
    let io = frame_type.is_amr_wb_io();
    (u8::from(follows) << 6)
        | (u8::from(io) << 5)
        | (u8::from(io && !matches!(frame_type, FrameType::SpeechLost { .. })) << 4)
        | frame_type.frame_type_index()
}

fn push_octet(out: &mut [u8], at: &mut usize, octet: u8) -> Result<(), CodecError> {
    let have = out.len();
    *out.get_mut(*at).ok_or(CodecError::OutputTooSmall {
        needed: *at + 1,
        have,
    })? = octet;
    *at += 1;
    Ok(())
}

/// Write `frames` as one payload in `style`, returning its length in octets.
///
/// # Errors
/// [`CodecError::OutputTooSmall`] if `out` cannot hold the payload; [`CodecError::Malformed`] for
/// no frames at all, or a frame given fewer bits than its type stores.
pub fn write_payload(
    frames: &[FrameToWrite<'_>],
    style: PayloadStyle,
    out: &mut [u8],
) -> Result<usize, CodecError> {
    let first = frames
        .first()
        .ok_or(CodecError::Malformed("an EVS payload needs a frame"))?;
    if frames
        .iter()
        .any(|frame| frame.bits.len() < frame.frame_type.stored_bits().div_ceil(8))
    {
        return Err(CodecError::Malformed(
            "an EVS frame has fewer bits than its type stores",
        ));
    }
    // A.2.1: the compact format is one frame, without a CMR octet
    if !style.header_full_only && frames.len() == 1 && style.cmr_octet.is_none() {
        if let Some(size) = compact_size(first.frame_type, first.bits) {
            return write_compact(
                first.frame_type,
                first.bits,
                size,
                style.compact_io_cmr,
                out,
            );
        }
    }
    let io_sid = frames
        .iter()
        .any(|frame| frame.frame_type == FrameType::AmrWbIoSid);
    // A.2.1.3: an IO SID without `hf-only` is always behind a CMR octet
    let cmr_octet = match style.cmr_octet {
        None if io_sid && !style.header_full_only => Some(0xFF),
        other => other,
    };
    let mut at = 0;
    if let Some(octet) = cmr_octet {
        push_octet(out, &mut at, octet | 0x80)?;
    }
    for (index, frame) in frames.iter().enumerate() {
        push_octet(
            out,
            &mut at,
            toc_octet(frame.frame_type, index + 1 < frames.len()),
        )?;
    }
    for frame in frames {
        let stored = frame.frame_type.stored_bits();
        for octet in 0..stored.div_ceil(8) {
            let mut value = frame.bits.get(octet).copied().unwrap_or(0);
            // zero padding bits after the last stored bit (A.2.2.1)
            let used = stored.saturating_sub(octet * 8);
            if used < 8 {
                value &= 0xFFu8 << (8 - used);
            }
            push_octet(out, &mut at, value)?;
        }
    }
    if !style.header_full_only {
        // A.2.3.1: a size a receiver would read as compact is padded until it is not
        while COMPACT_SIZES.contains(&(at * 8))
            && !(at == 7 && out.first().is_some_and(|octet| octet & 0x80 != 0))
        {
            push_octet(out, &mut at, 0)?;
        }
    }
    Ok(at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::frame::PrimaryRate;
    use crate::evs::rtp::payload::{Packet, PayloadFormat};

    const STYLE: PayloadStyle = PayloadStyle {
        header_full_only: false,
        cmr_octet: None,
        compact_io_cmr: COMPACT_IO_NO_REQUEST,
    };

    fn primary(rate: PrimaryRate) -> FrameType {
        FrameType::Primary(rate)
    }

    fn write(frames: &[FrameToWrite<'_>], style: PayloadStyle) -> Vec<u8> {
        let mut out = [0u8; 4096];
        let length = write_payload(frames, style, &mut out).unwrap();
        out[..length].to_vec()
    }

    #[test]
    fn a_primary_frame_is_its_bits_in_the_compact_format() {
        // A.2.1.1: the 13.2 kbit/s frame, 33 octets, no header
        let bits = [0x5Au8; 33];
        let payload = write(
            &[FrameToWrite {
                frame_type: primary(PrimaryRate::Rate13200),
                bits: &bits,
            }],
            STYLE,
        );
        assert_eq!(payload, bits);
    }

    #[test]
    fn a_primary_frame_is_a_toc_octet_and_its_bits_in_the_header_full_format() {
        let bits = [0x5Au8; 33];
        let payload = write(
            &[FrameToWrite {
                frame_type: primary(PrimaryRate::Rate13200),
                bits: &bits,
            }],
            PayloadStyle {
                header_full_only: true,
                ..STYLE
            },
        );
        // H=0 F=0 E=0 Q=0 FT=4 (13.2 kbit/s)
        assert_eq!(payload[0], 0x04);
        assert_eq!(&payload[1..], &bits);
    }

    #[test]
    fn the_2k8_frame_is_compact_only_while_its_first_bit_is_zero() {
        let mut bits = [0u8; 7];
        bits[0] = 0x7F;
        let compact = write(
            &[FrameToWrite {
                frame_type: primary(PrimaryRate::Rate2800),
                bits: &bits,
            }],
            STYLE,
        );
        assert_eq!(compact, bits);
        bits[0] = 0x80;
        let header_full = write(
            &[FrameToWrite {
                frame_type: primary(PrimaryRate::Rate2800),
                bits: &bits,
            }],
            STYLE,
        );
        // ToC (FT=0) and 7 octets: 8 octets, not a compact size
        assert_eq!(header_full[0], 0x00);
        assert_eq!(header_full.len(), 8);
        assert_eq!(&header_full[1..], &bits);
    }

    #[test]
    fn the_primary_sid_is_compact_at_48_bits() {
        let bits = [0xA5u8; 6];
        let payload = write(
            &[FrameToWrite {
                frame_type: FrameType::PrimarySid,
                bits: &bits,
            }],
            STYLE,
        );
        assert_eq!(payload, bits);
    }

    #[test]
    fn an_io_frame_is_cmr_then_bits_with_the_first_bit_last_in_the_compact_format() {
        // mode 0 (6.60 kbit/s): 132 bits d(0)..d(131); take d(0) = 1, d(1) = 0, d(2) = 1, rest 0
        let mut bits = [0u8; 17];
        bits[0] = 0b1010_0000;
        let payload = write(
            &[FrameToWrite {
                frame_type: FrameType::AmrWbIo(AmrWbIoMode::from_index(0).unwrap()),
                bits: &bits,
            }],
            STYLE,
        );
        assert_eq!(payload.len(), 17);
        // CMR 111, then d(1) = 0, d(2) = 1, d(3..) = 0 ...
        assert_eq!(payload[0], 0b1110_1000);
        // d(0) is bit 3 + 131 = 134, then zeros to bit 136
        assert_eq!(bit(&payload, 3 + 131), 1);
    }

    #[test]
    fn an_io_frame_is_toc_with_e_and_q_set_in_the_header_full_format() {
        let bits = [0u8; 17];
        let payload = write(
            &[FrameToWrite {
                frame_type: FrameType::AmrWbIo(AmrWbIoMode::from_index(0).unwrap()),
                bits: &bits,
            }],
            PayloadStyle {
                header_full_only: true,
                ..STYLE
            },
        );
        // E=1 Q=1 FT=0
        assert_eq!(payload[0], 0x30);
        assert_eq!(payload.len(), 18);
    }

    #[test]
    fn an_io_sid_always_follows_a_cmr_octet_and_keeps_sti_and_cmi() {
        // 35 SID bits, STI = 1, CMI = 0010: 40 bits
        let bits = [0x00, 0x00, 0x00, 0x00, 0b0001_0010];
        let payload = write(
            &[FrameToWrite {
                frame_type: FrameType::AmrWbIoSid,
                bits: &bits,
            }],
            STYLE,
        );
        assert_eq!(payload[0], 0xFF);
        // E=1 Q=1 FT=9
        assert_eq!(payload[1], 0x39);
        assert_eq!(payload.len(), 7);
        // 7 octets with the first bit set are told apart from a compact 2.8 kbit/s frame
        let packet = Packet::parse(&payload, false).unwrap();
        assert_eq!(packet.format(), PayloadFormat::HeaderFull);
    }

    #[test]
    fn a_header_full_payload_of_a_compact_size_is_padded_until_it_is_not() {
        // six NO_DATA frames are six ToC octets, 48 bits, the primary SID's compact size; one
        // zero octet makes 56 bits, the 2.8 kbit/s size, so a second one follows (A.2.3.1)
        let frames = [FrameToWrite {
            frame_type: FrameType::NoData { amr_wb_io: false },
            bits: &[],
        }; 6];
        let padded = write(&frames, STYLE);
        assert_eq!(padded.len(), 8);
        assert_eq!(&padded[..6], &[0x4F, 0x4F, 0x4F, 0x4F, 0x4F, 0x0F]);
        assert_eq!(&padded[6..], &[0, 0]);
        // hf-only=1 never pads (A.2.3.2)
        let unpadded = write(
            &frames,
            PayloadStyle {
                header_full_only: true,
                ..STYLE
            },
        );
        assert_eq!(unpadded.len(), 6);
    }

    #[test]
    fn a_cmr_octet_in_front_of_56_bits_is_not_padded() {
        // CMR + five NO_DATA ToC octets + ... = 7 octets starting with a 1 bit is read as header-full
        let frames = [FrameToWrite {
            frame_type: FrameType::NoData { amr_wb_io: false },
            bits: &[],
        }; 6];
        let payload = write(
            &frames,
            PayloadStyle {
                cmr_octet: Some(0xFF),
                ..STYLE
            },
        );
        assert_eq!(payload.len(), 7);
        assert_eq!(payload[0], 0xFF);
    }

    #[test]
    fn several_frames_set_f_on_all_but_the_last_and_follow_the_table_of_contents() {
        let first = [0xFFu8; 6];
        let second = [0x00u8; 6];
        let payload = write(
            &[
                FrameToWrite {
                    frame_type: FrameType::PrimarySid,
                    bits: &first,
                },
                FrameToWrite {
                    frame_type: FrameType::NoData { amr_wb_io: false },
                    bits: &[],
                },
                FrameToWrite {
                    frame_type: FrameType::PrimarySid,
                    bits: &second,
                },
            ],
            STYLE,
        );
        // F=1 FT=12, F=1 FT=15, F=0 FT=12, then the two SIDs' octets
        assert_eq!(&payload[..3], &[0x4C, 0x4F, 0x0C]);
        assert_eq!(&payload[3..9], &first);
        assert_eq!(&payload[9..], &second);
    }

    #[test]
    fn a_cmr_octet_keeps_the_frame_out_of_the_compact_format() {
        let bits = [0x11u8; 33];
        let payload = write(
            &[FrameToWrite {
                frame_type: primary(PrimaryRate::Rate13200),
                bits: &bits,
            }],
            PayloadStyle {
                cmr_octet: Some(0xA4),
                ..STYLE
            },
        );
        assert_eq!(payload[0], 0xA4);
        assert_eq!(payload[1], 0x04);
        assert_eq!(payload.len(), 35);
    }

    #[test]
    fn padding_bits_of_the_last_octet_are_written_as_zero() {
        // IO mode 0 is 132 bits: the low 4 bits of the 17th octet are padding
        let bits = [0xFFu8; 17];
        let payload = write(
            &[FrameToWrite {
                frame_type: FrameType::AmrWbIo(AmrWbIoMode::from_index(0).unwrap()),
                bits: &bits,
            }],
            PayloadStyle {
                header_full_only: true,
                ..STYLE
            },
        );
        assert_eq!(payload[17], 0xF0);
    }

    #[test]
    fn a_small_buffer_or_a_missing_frame_is_an_error_not_a_panic() {
        let bits = [0u8; 33];
        let frame = [FrameToWrite {
            frame_type: primary(PrimaryRate::Rate13200),
            bits: &bits,
        }];
        let mut small = [0u8; 10];
        assert!(matches!(
            write_payload(&frame, STYLE, &mut small),
            Err(CodecError::OutputTooSmall { .. })
        ));
        assert!(write_payload(&[], STYLE, &mut small).is_err());
        let short = [FrameToWrite {
            frame_type: primary(PrimaryRate::Rate13200),
            bits: &bits[..4],
        }];
        let mut out = [0u8; 64];
        assert!(write_payload(&short, STYLE, &mut out).is_err());
    }

    #[test]
    fn every_payload_reads_back_as_the_frames_that_were_written() {
        // the depacketizer is an independent reader of the layout (smoke check; the proof is the
        // reference depacketizer in the oracle test)
        for rate in PrimaryRate::ALL {
            let frame_type = primary(rate);
            let octets = frame_type.speech_bits().div_ceil(8);
            let bits = vec![0x35u8; octets];
            for header_full_only in [false, true] {
                let payload = write(
                    &[FrameToWrite {
                        frame_type,
                        bits: &bits,
                    }],
                    PayloadStyle {
                        header_full_only,
                        ..STYLE
                    },
                );
                let packet = Packet::parse(&payload, header_full_only).unwrap();
                let frames: Vec<_> = packet.frames().collect();
                assert_eq!(frames.len(), 1);
                assert_eq!(frames[0].frame_type, frame_type);
            }
        }
    }
}
