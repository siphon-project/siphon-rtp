//! The RTP streams an ICE path carries, which a later nomination's move must continue
//! (docs/security-and-nat.md §4 layer 4, "a later nomination"; RFC 3550 §8, §A.1).
//!
//! One definition for both datapaths: the XDP kernel program keeps an [`IceStreams`] table per ICE
//! flow in its `ICE_STREAMS` map and updates it with [`ice_stream_update`] on every RTP datagram the
//! layer-4 gate accepts, and the shared later-nomination engine in userspace follows the same cap,
//! the same window and the same [`continues_stream`] arithmetic. [`ICE_STREAM_VECTORS`] is one
//! vector set both are tested against, so the two cannot drift.
//!
//! Also here: the bound on the copies a proposed source gets up to userspace
//! ([`ice_pending_admit`]), so a hostile source never gets an unbounded slow path.

/// How many distinct RTP streams (SSRCs, RFC 3550 §8) the current path of a plain ICE leg remembers,
/// so a move continues any of them: audio, video, its retransmission stream, a probe stream (BUNDLE,
/// RFC 9143). Learned from what the gate accepted on the path; once full, no more are learned.
pub const ICE_MOVE_STREAMS: usize = 8;

/// How far ahead of the last sequence number the path carried on a stream a packet may be and still
/// continue it (RFC 3550 §A.1 `MAX_DROPOUT`): a minute of 20 ms audio. A packet behind it, or further
/// ahead, does not continue the stream and cannot commit a move.
pub const ICE_MOVE_SEQUENCE_WINDOW: u16 = 3_000;

/// Whether sequence number `sequence` continues a stream whose last one was `last`: ahead of it by at
/// most [`ICE_MOVE_SEQUENCE_WINDOW`], modulo 2^16.
#[inline(always)]
#[must_use]
pub fn continues_stream(last: u16, sequence: u16) -> bool {
    let ahead = sequence.wrapping_sub(last);
    (1..=ICE_MOVE_SEQUENCE_WINDOW).contains(&ahead)
}

/// Value in the kernel's `ICE_STREAMS` map, keyed like `FLOWS` by the flow's
/// [`FlowKey`](crate::FlowKey): the streams the ICE flow's current path carries, the first `count`
/// slots. Created by userspace with the flow when its path is to be tracked
/// ([`FlowAction::ice_track_streams`](crate::FlowAction)), updated in-kernel, read and reset by
/// userspace, and removed with the flow.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct IceStreams {
    /// Each stream's SSRC (host order).
    pub ssrcs: [u32; ICE_MOVE_STREAMS],
    /// The last sequence number the path carried on each stream, slot for slot with `ssrcs`.
    pub sequences: [u16; ICE_MOVE_STREAMS],
    /// How many slots hold a stream, at most [`ICE_MOVE_STREAMS`].
    pub count: u8,
    /// Explicit tail padding so the layout is fully initialised, always zero.
    pub reserved: [u8; 7],
}

/// What [`ice_stream_update`] did with one accepted RTP datagram.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IceStreamUpdate {
    /// A stream the path already carries: its last sequence number is now this one.
    Carried,
    /// A new stream, kept in the next free slot.
    Learned,
    /// A new stream, and every slot is taken: nothing is kept.
    Full,
}

/// Record RTP `(ssrc, sequence)`, accepted on the path, in `streams`: a stream the path carries gets
/// this as its last sequence number (every accepted packet, in order or not, so a move continues from
/// where the path left it), a new one takes the next free slot while there is one. A bounded loop of
/// [`ICE_MOVE_STREAMS`] steps, so the kernel verifier accepts it.
#[inline(always)]
pub fn ice_stream_update(streams: &mut IceStreams, ssrc: u32, sequence: u16) -> IceStreamUpdate {
    let count = usize::from(streams.count).min(ICE_MOVE_STREAMS);
    // Every access is a checked `get`: no indexing, so no panic path the verifier would have to
    // follow into the program's panic handler.
    let mut slot = 0;
    while slot < ICE_MOVE_STREAMS {
        if slot >= count {
            break;
        }
        if streams.ssrcs.get(slot) == Some(&ssrc) {
            if let Some(last) = streams.sequences.get_mut(slot) {
                *last = sequence;
            }
            return IceStreamUpdate::Carried;
        }
        slot += 1;
    }
    match (
        streams.ssrcs.get_mut(count),
        streams.sequences.get_mut(count),
    ) {
        (Some(free_ssrc), Some(free_sequence)) => {
            *free_ssrc = ssrc;
            *free_sequence = sequence;
            // `count < ICE_MOVE_STREAMS`, which is far below `u8::MAX`.
            streams.count = (count + 1) as u8;
            IceStreamUpdate::Learned
        }
        _ => IceStreamUpdate::Full,
    }
}

/// Whether RTP `(ssrc, sequence)` continues a stream `streams` holds: the same SSRC, and a sequence
/// number [`continues_stream`] from the last one the path carried on it.
#[inline(always)]
#[must_use]
pub fn ice_stream_continues(streams: &IceStreams, ssrc: u32, sequence: u16) -> bool {
    let count = usize::from(streams.count).min(ICE_MOVE_STREAMS);
    let mut slot = 0;
    while slot < ICE_MOVE_STREAMS {
        if slot >= count {
            break;
        }
        if let (Some(&carried), Some(&last)) =
            (streams.ssrcs.get(slot), streams.sequences.get(slot))
        {
            if carried == ssrc && continues_stream(last, sequence) {
                return true;
            }
        }
        slot += 1;
    }
    false
}

/// Whether one more datagram from the source a move is proposed to may go up to userspace, given the
/// `budget` left on the flow ([`FlowAction::ice_pending_budget`](crate::FlowAction)): `Some` with
/// the budget left after it, `None` once it is spent (or no move is proposed, a budget of `0`).
/// Userspace grants the budget with each proposal, so a source, hostile or not, gets at most that
/// many copies per proposal; the rest is dropped in-kernel.
#[inline(always)]
#[must_use]
pub fn ice_pending_admit(budget: u8) -> Option<u8> {
    budget.checked_sub(1)
}

/// Whether a datagram the layer-4 gate refused from `(source_ipv4, source_port)` (host order) comes
/// from the source a move is proposed to, `pending`.
#[inline(always)]
#[must_use]
pub fn ice_move_pending_from(
    pending: Option<(u32, u16)>,
    source_ipv4: u32,
    source_port: u16,
) -> bool {
    matches!(pending, Some((ipv4, port)) if ipv4 == source_ipv4 && port == source_port)
}

/// One step of [`ICE_STREAM_VECTORS`].
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IceStreamStep {
    /// The path accepted RTP `(ssrc, sequence)`; `learned` is whether it was a new stream that was
    /// kept (a carried stream, or a new one with every slot taken, is not).
    Carried {
        /// The datagram's SSRC.
        ssrc: u32,
        /// Its sequence number.
        sequence: u16,
        /// Whether it was kept as a new stream.
        learned: bool,
    },
    /// RTP `(ssrc, sequence)` from the proposed source; `continues` is whether it continues a stream
    /// the path carried, and so would commit the move.
    Proposed {
        /// The datagram's SSRC.
        ssrc: u32,
        /// Its sequence number.
        sequence: u16,
        /// Whether it continues a carried stream.
        continues: bool,
    },
}

/// The vectors every implementation of the stream rule is tested against: the kernel's
/// [`ice_stream_update`] / [`ice_stream_continues`] here, the shared userspace engine in
/// `siphon-rtp-datapath`. Steps apply in order to one path that starts with no streams.
#[doc(hidden)]
pub const ICE_STREAM_VECTORS: &[IceStreamStep] = &[
    // Nothing carried yet: nothing continues.
    IceStreamStep::Proposed {
        ssrc: 0xA,
        sequence: 1,
        continues: false,
    },
    IceStreamStep::Carried {
        ssrc: 0xA,
        sequence: 100,
        learned: true,
    },
    // The window: 1..=3000 ahead of the last, modulo 2^16.
    IceStreamStep::Proposed {
        ssrc: 0xA,
        sequence: 100,
        continues: false,
    },
    IceStreamStep::Proposed {
        ssrc: 0xA,
        sequence: 99,
        continues: false,
    },
    IceStreamStep::Proposed {
        ssrc: 0xA,
        sequence: 101,
        continues: true,
    },
    IceStreamStep::Proposed {
        ssrc: 0xA,
        sequence: 3_100,
        continues: true,
    },
    IceStreamStep::Proposed {
        ssrc: 0xA,
        sequence: 3_101,
        continues: false,
    },
    // Another SSRC continues nothing.
    IceStreamStep::Proposed {
        ssrc: 0xB,
        sequence: 101,
        continues: false,
    },
    // Every accepted packet moves the stream's last sequence, behind or ahead.
    IceStreamStep::Carried {
        ssrc: 0xA,
        sequence: 50,
        learned: false,
    },
    IceStreamStep::Proposed {
        ssrc: 0xA,
        sequence: 51,
        continues: true,
    },
    IceStreamStep::Proposed {
        ssrc: 0xA,
        sequence: 101,
        continues: true,
    },
    IceStreamStep::Carried {
        ssrc: 0xA,
        sequence: 65_535,
        learned: false,
    },
    // Across the wrap.
    IceStreamStep::Proposed {
        ssrc: 0xA,
        sequence: 0,
        continues: true,
    },
    IceStreamStep::Proposed {
        ssrc: 0xA,
        sequence: 2_999,
        continues: true,
    },
    IceStreamStep::Proposed {
        ssrc: 0xA,
        sequence: 3_000,
        continues: false,
    },
    IceStreamStep::Proposed {
        ssrc: 0xA,
        sequence: 65_535,
        continues: false,
    },
    // Up to eight streams, then no more are learned.
    IceStreamStep::Carried {
        ssrc: 0xB,
        sequence: 7,
        learned: true,
    },
    IceStreamStep::Carried {
        ssrc: 0xC,
        sequence: 7,
        learned: true,
    },
    IceStreamStep::Carried {
        ssrc: 0xD,
        sequence: 7,
        learned: true,
    },
    IceStreamStep::Carried {
        ssrc: 0xE,
        sequence: 7,
        learned: true,
    },
    IceStreamStep::Carried {
        ssrc: 0xF,
        sequence: 7,
        learned: true,
    },
    IceStreamStep::Carried {
        ssrc: 0x10,
        sequence: 7,
        learned: true,
    },
    IceStreamStep::Carried {
        ssrc: 0x11,
        sequence: 7,
        learned: true,
    },
    IceStreamStep::Carried {
        ssrc: 0x12,
        sequence: 7,
        learned: false,
    },
    IceStreamStep::Proposed {
        ssrc: 0x11,
        sequence: 8,
        continues: true,
    },
    IceStreamStep::Proposed {
        ssrc: 0x12,
        sequence: 8,
        continues: false,
    },
    // A full table still keeps every carried stream current.
    IceStreamStep::Carried {
        ssrc: 0xB,
        sequence: 40_000,
        learned: false,
    },
    IceStreamStep::Proposed {
        ssrc: 0xB,
        sequence: 8,
        continues: false,
    },
    IceStreamStep::Proposed {
        ssrc: 0xB,
        sequence: 40_001,
        continues: true,
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ice_streams_abi_is_stable() {
        use core::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<IceStreams>(), 56);
        assert_eq!(align_of::<IceStreams>(), 4);
        assert_eq!(offset_of!(IceStreams, ssrcs), 0);
        assert_eq!(offset_of!(IceStreams, sequences), 32);
        assert_eq!(offset_of!(IceStreams, count), 48);
        assert_eq!(offset_of!(IceStreams, reserved), 49);
    }

    #[test]
    fn the_kernel_stream_rule_passes_every_vector() {
        let mut streams = IceStreams::default();
        for (index, step) in ICE_STREAM_VECTORS.iter().enumerate() {
            match *step {
                IceStreamStep::Carried {
                    ssrc,
                    sequence,
                    learned,
                } => {
                    let update = ice_stream_update(&mut streams, ssrc, sequence);
                    assert_eq!(
                        update == IceStreamUpdate::Learned,
                        learned,
                        "step {index}: {step:?} gave {update:?}"
                    );
                }
                IceStreamStep::Proposed {
                    ssrc,
                    sequence,
                    continues,
                } => assert_eq!(
                    ice_stream_continues(&streams, ssrc, sequence),
                    continues,
                    "step {index}: {step:?}"
                ),
            }
        }
        // Positive control: the vectors reach a full table, so the cap was exercised.
        assert_eq!(usize::from(streams.count), ICE_MOVE_STREAMS);
    }

    #[test]
    fn a_new_stream_in_a_full_table_is_refused_and_changes_nothing() {
        let mut streams = IceStreams::default();
        for ssrc in 1..=8 {
            assert_eq!(
                ice_stream_update(&mut streams, ssrc, 1),
                IceStreamUpdate::Learned
            );
        }
        let before = streams;
        assert_eq!(ice_stream_update(&mut streams, 9, 1), IceStreamUpdate::Full);
        assert_eq!(streams, before);
        assert_eq!(
            ice_stream_update(&mut streams, 3, 2),
            IceStreamUpdate::Carried
        );
        assert_eq!(streams.sequences[2], 2);
    }

    #[test]
    fn a_corrupt_count_never_reads_or_writes_past_the_table() {
        // Userspace writes the table; a count beyond the cap is treated as the cap.
        let mut streams = IceStreams {
            count: 200,
            ..IceStreams::default()
        };
        assert_eq!(
            ice_stream_update(&mut streams, 0x77, 5),
            IceStreamUpdate::Full
        );
        assert!(!ice_stream_continues(&streams, 0x77, 6));
    }

    #[test]
    fn continuation_is_one_to_three_thousand_ahead_modulo_the_wrap() {
        assert!(!continues_stream(10, 10));
        assert!(continues_stream(10, 11));
        assert!(continues_stream(10, 3_010));
        assert!(!continues_stream(10, 3_011));
        assert!(!continues_stream(10, 9));
        assert!(continues_stream(65_000, 2_464));
        assert!(!continues_stream(65_000, 2_465));
    }

    #[test]
    fn a_proposed_source_gets_only_its_budget_of_copies() {
        let mut budget = 3u8;
        let mut admitted = 0;
        for _ in 0..100 {
            if let Some(left) = ice_pending_admit(budget) {
                budget = left;
                admitted += 1;
            }
        }
        assert_eq!(admitted, 3);
        assert_eq!(ice_pending_admit(0), None, "no proposal, nothing goes up");
    }

    #[test]
    fn only_the_proposed_transport_is_the_pending_source() {
        let pending = Some((0xC000_0205, 41_000));
        assert!(ice_move_pending_from(pending, 0xC000_0205, 41_000));
        assert!(!ice_move_pending_from(pending, 0xC000_0205, 41_001));
        assert!(!ice_move_pending_from(pending, 0xC000_0206, 41_000));
        assert!(!ice_move_pending_from(None, 0xC000_0205, 41_000));
    }
}
