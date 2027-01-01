//! Reassembly of HDLC frames from T.38 data fields (T.38 Table 5).
//!
//! An `hdlc-data` field carries some or all of one frame, from the address octet up to but not
//! including the FCS, with bit stuffing removed. The frame ends with an `hdlc-fcs-OK` or
//! `hdlc-fcs-BAD` field (with `-sig-end` when the V.21 carrier stops too); `hdlc-sig-end` alone
//! marks the carrier stopping. One IFP packet may hold several fields and so several frames.

use crate::ifp::{DataField, FieldType};

/// Largest frame kept: the 260 octets of an ECM FCD frame (address, control, FCF, frame number and
/// 256 data octets, T.30 A.3.2) with room for longer non-standard frames. A peer that sends more is
/// reported as [`HdlcEvent::BadFrame`] rather than buffered without bound.
pub const MAX_FRAME_OCTETS: usize = 1024;

/// What one data field completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HdlcEvent<'a> {
    /// A frame whose FCS the sending gateway checked, address octet first. Valid until the next
    /// call to [`HdlcAssembler::push`].
    Frame {
        /// The frame octets.
        octets: &'a [u8],
        /// The field also ended the HDLC signal (`hdlc-fcs-OK-sig-end`).
        signal_end: bool,
    },
    /// A frame the gateway received with a bad FCS, an empty frame, or one past
    /// [`MAX_FRAME_OCTETS`]. Its octets are discarded.
    BadFrame {
        /// The field also ended the HDLC signal.
        signal_end: bool,
    },
    /// The HDLC signal ended (`hdlc-sig-end`). Any frame in progress had no FCS indication and is
    /// discarded; `discarded` says whether there was one.
    SignalEnd {
        /// Octets of an unfinished frame were thrown away.
        discarded: bool,
    },
}

/// Collects `hdlc-data` octets of one direction into frames.
///
/// Holds one buffer, allocated once, so feeding it allocates nothing.
#[derive(Debug)]
pub struct HdlcAssembler {
    buffer: Vec<u8>,
    /// The frame in `buffer` was handed out and goes at the next push.
    delivered: bool,
    /// The frame in progress outgrew [`MAX_FRAME_OCTETS`].
    overflow: bool,
    /// IFP packets went missing while this frame was in progress: it cannot be whole.
    lost: bool,
}

impl Default for HdlcAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl HdlcAssembler {
    /// An empty assembler.
    #[must_use]
    pub fn new() -> Self {
        Self {
            buffer: Vec::with_capacity(MAX_FRAME_OCTETS),
            delivered: false,
            overflow: false,
            lost: false,
        }
    }

    /// Feed one data field. Returns what it completed, if anything.
    ///
    /// Field types that are not HDLC (`t4-non-ecm-data`, `cm-message`, ...) are skipped, as T.38
    /// Table 5's note requires of a field type the receiver does not handle; they do not touch a
    /// frame in progress.
    ///
    /// T.38 Table 5 gives the FCS and signal-end field types no field data. A peer that attaches
    /// some anyway can only mean the last octets of the frame, so they are appended before the frame
    /// ends rather than dropped.
    #[inline]
    pub fn push(&mut self, field: DataField<'_>) -> Option<HdlcEvent<'_>> {
        if self.delivered {
            self.start_frame();
        }
        let (fcs_ok, signal_end) = match field.field_type {
            FieldType::HdlcData => {
                self.append(field.data.unwrap_or_default());
                return None;
            }
            FieldType::HdlcFcsOk => (true, false),
            FieldType::HdlcFcsBad => (false, false),
            FieldType::HdlcFcsOkSignalEnd => (true, true),
            FieldType::HdlcFcsBadSignalEnd => (false, true),
            FieldType::HdlcSignalEnd => {
                let discarded = !self.buffer.is_empty() || self.overflow || self.lost;
                self.delivered = true;
                return Some(HdlcEvent::SignalEnd { discarded });
            }
            _ => return None,
        };
        self.append(field.data.unwrap_or_default());
        self.delivered = true;
        if fcs_ok && !self.overflow && !self.lost && !self.buffer.is_empty() {
            Some(HdlcEvent::Frame {
                octets: &self.buffer,
                signal_end,
            })
        } else {
            Some(HdlcEvent::BadFrame { signal_end })
        }
    }

    /// Drop any frame in progress, for when the signal changes under it (a new indicator, the call
    /// moving to another phase).
    pub fn reset(&mut self) {
        self.start_frame();
    }

    /// IFP packets of this direction went missing (UDPTL reported a gap it could not recover).
    /// The frame in progress lost octets, so it ends as [`HdlcEvent::BadFrame`] whatever its FCS
    /// field says, and so does a frame whose start was in the lost packets. Data until that frame's
    /// FCS field is discarded. When the gap fell exactly between two frames, the next whole frame is
    /// discarded with it: the receiver asks for it again, which costs less than taking a frame that
    /// is missing its start.
    pub fn lost(&mut self) {
        if self.delivered {
            self.start_frame();
        }
        self.buffer.clear();
        self.lost = true;
    }

    fn start_frame(&mut self) {
        self.buffer.clear();
        self.delivered = false;
        self.overflow = false;
        self.lost = false;
    }

    fn append(&mut self, data: &[u8]) {
        if self.overflow || self.lost {
            return;
        }
        if self.buffer.len() + data.len() > MAX_FRAME_OCTETS {
            self.overflow = true;
            self.buffer.clear();
        } else {
            self.buffer.extend_from_slice(data);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(octets: &[u8]) -> DataField<'_> {
        DataField {
            field_type: FieldType::HdlcData,
            data: Some(octets),
        }
    }

    fn end(field_type: FieldType) -> DataField<'static> {
        DataField {
            field_type,
            data: None,
        }
    }

    #[test]
    fn joins_a_frame_sent_one_octet_per_packet() {
        // As spandsp paces V.21: one octet per packet, then fcs-OK-sig-end.
        let mut assembler = HdlcAssembler::new();
        for octet in [0xFF, 0xC8] {
            assert_eq!(assembler.push(data(&[octet])), None);
        }
        assert_eq!(assembler.push(data(&[0x21])), None);
        assert_eq!(
            assembler.push(end(FieldType::HdlcFcsOkSignalEnd)),
            Some(HdlcEvent::Frame {
                octets: &[0xFF, 0xC8, 0x21],
                signal_end: true
            })
        );
    }

    #[test]
    fn two_frames_in_one_packet_come_out_one_by_one() {
        // T.38 Table 5 example: HDLC-Data, FCS-OK, HDLC-Data, FCS-OK-Sig-End.
        let mut assembler = HdlcAssembler::new();
        assert_eq!(assembler.push(data(&[0xFF, 0xC0, 0x02])), None);
        assert_eq!(
            assembler.push(end(FieldType::HdlcFcsOk)),
            Some(HdlcEvent::Frame {
                octets: &[0xFF, 0xC0, 0x02],
                signal_end: false
            })
        );
        assert_eq!(assembler.push(data(&[0xFF, 0xC8, 0x01])), None);
        assert_eq!(
            assembler.push(end(FieldType::HdlcFcsOkSignalEnd)),
            Some(HdlcEvent::Frame {
                octets: &[0xFF, 0xC8, 0x01],
                signal_end: true
            })
        );
    }

    #[test]
    fn a_bad_fcs_discards_the_frame_and_the_next_starts_clean() {
        let mut assembler = HdlcAssembler::new();
        assembler.push(data(&[0xFF, 0xC0, 0x60, 0x00, 0x11]));
        assert_eq!(
            assembler.push(end(FieldType::HdlcFcsBad)),
            Some(HdlcEvent::BadFrame { signal_end: false })
        );
        assembler.push(data(&[0xFF, 0xC0, 0x60, 0x80, 0x22]));
        assert_eq!(
            assembler.push(end(FieldType::HdlcFcsOk)),
            Some(HdlcEvent::Frame {
                octets: &[0xFF, 0xC0, 0x60, 0x80, 0x22],
                signal_end: false
            })
        );
        assert_eq!(
            assembler.push(end(FieldType::HdlcFcsBadSignalEnd)),
            Some(HdlcEvent::BadFrame { signal_end: true })
        );
    }

    #[test]
    fn an_fcs_with_no_data_is_a_bad_frame() {
        let mut assembler = HdlcAssembler::new();
        assert_eq!(
            assembler.push(end(FieldType::HdlcFcsOk)),
            Some(HdlcEvent::BadFrame { signal_end: false })
        );
    }

    #[test]
    fn signal_end_reports_a_discarded_partial_frame() {
        let mut assembler = HdlcAssembler::new();
        assert_eq!(
            assembler.push(end(FieldType::HdlcSignalEnd)),
            Some(HdlcEvent::SignalEnd { discarded: false })
        );
        assembler.push(data(&[0xFF, 0xC8]));
        assert_eq!(
            assembler.push(end(FieldType::HdlcSignalEnd)),
            Some(HdlcEvent::SignalEnd { discarded: true })
        );
        assembler.push(data(&[0xFF, 0xC8, 0x21]));
        assert_eq!(
            assembler.push(end(FieldType::HdlcFcsOk)),
            Some(HdlcEvent::Frame {
                octets: &[0xFF, 0xC8, 0x21],
                signal_end: false
            })
        );
    }

    #[test]
    fn data_attached_to_an_fcs_field_ends_the_frame() {
        let mut assembler = HdlcAssembler::new();
        assembler.push(data(&[0xFF, 0xC8]));
        assert_eq!(
            assembler.push(DataField {
                field_type: FieldType::HdlcFcsOkSignalEnd,
                data: Some(&[0x21]),
            }),
            Some(HdlcEvent::Frame {
                octets: &[0xFF, 0xC8, 0x21],
                signal_end: true
            })
        );
    }

    #[test]
    fn non_hdlc_fields_are_skipped_without_touching_the_frame() {
        let mut assembler = HdlcAssembler::new();
        assembler.push(data(&[0xFF, 0xC8]));
        assert_eq!(
            assembler.push(DataField {
                field_type: FieldType::T4NonEcmData,
                data: Some(&[0x00, 0x00]),
            }),
            None
        );
        assert_eq!(assembler.push(end(FieldType::CmMessage)), None);
        assembler.push(data(&[0x21]));
        assert_eq!(
            assembler.push(end(FieldType::HdlcFcsOk)),
            Some(HdlcEvent::Frame {
                octets: &[0xFF, 0xC8, 0x21],
                signal_end: false
            })
        );
    }

    #[test]
    fn an_overlong_frame_is_bad_and_bounded() {
        let mut assembler = HdlcAssembler::new();
        let chunk = [0x55; 300];
        for _ in 0..10 {
            assert_eq!(assembler.push(data(&chunk)), None);
        }
        assert!(assembler.buffer.capacity() <= MAX_FRAME_OCTETS);
        assert_eq!(
            assembler.push(end(FieldType::HdlcFcsOk)),
            Some(HdlcEvent::BadFrame { signal_end: false })
        );
        assembler.push(data(&[0xFF, 0xC8, 0x21]));
        assert_eq!(
            assembler.push(end(FieldType::HdlcFcsOk)),
            Some(HdlcEvent::Frame {
                octets: &[0xFF, 0xC8, 0x21],
                signal_end: false
            })
        );
    }

    #[test]
    fn a_frame_of_exactly_the_limit_is_kept() {
        let mut assembler = HdlcAssembler::new();
        assembler.push(data(&[0x00; MAX_FRAME_OCTETS]));
        assert!(matches!(
            assembler.push(end(FieldType::HdlcFcsOk)),
            Some(HdlcEvent::Frame { octets, .. }) if octets.len() == MAX_FRAME_OCTETS
        ));
    }

    #[test]
    fn a_loss_mid_frame_makes_it_bad_and_the_next_frame_starts_clean() {
        let mut assembler = HdlcAssembler::new();
        assembler.push(data(&[0xFF, 0xC0, 0x60, 0x00]));
        assembler.lost();
        // The rest of the frame arrives, and its FCS says OK: octets are still missing.
        assert_eq!(assembler.push(data(&[0x11; 100])), None);
        assert_eq!(
            assembler.push(end(FieldType::HdlcFcsOk)),
            Some(HdlcEvent::BadFrame { signal_end: false })
        );
        assembler.push(data(&[0xFF, 0xC0, 0x60, 0x80]));
        assert_eq!(
            assembler.push(end(FieldType::HdlcFcsOk)),
            Some(HdlcEvent::Frame {
                octets: &[0xFF, 0xC0, 0x60, 0x80],
                signal_end: false
            })
        );
    }

    #[test]
    fn a_loss_that_took_a_frame_start_discards_its_tail() {
        let mut assembler = HdlcAssembler::new();
        assembler.push(data(&[0xFF, 0xC8, 0x21]));
        assert!(matches!(
            assembler.push(end(FieldType::HdlcFcsOk)),
            Some(HdlcEvent::Frame { .. })
        ));
        // The packet with the next frame's address, control and FCF is gone.
        assembler.lost();
        assembler.push(data(&[0x5A; 50]));
        assert_eq!(
            assembler.push(end(FieldType::HdlcFcsOkSignalEnd)),
            Some(HdlcEvent::BadFrame { signal_end: true })
        );
    }

    #[test]
    fn signal_end_after_a_loss_reports_a_discarded_frame() {
        let mut assembler = HdlcAssembler::new();
        assembler.lost();
        assert_eq!(
            assembler.push(end(FieldType::HdlcSignalEnd)),
            Some(HdlcEvent::SignalEnd { discarded: true })
        );
        assert_eq!(
            assembler.push(end(FieldType::HdlcSignalEnd)),
            Some(HdlcEvent::SignalEnd { discarded: false })
        );
    }

    #[test]
    fn reset_drops_the_frame_in_progress() {
        let mut assembler = HdlcAssembler::new();
        assembler.push(data(&[0xFF, 0xC8, 0x99]));
        assembler.reset();
        assembler.push(data(&[0xFF, 0xC8, 0x21]));
        assert_eq!(
            assembler.push(end(FieldType::HdlcFcsOk)),
            Some(HdlcEvent::Frame {
                octets: &[0xFF, 0xC8, 0x21],
                signal_end: false
            })
        );
    }
}
