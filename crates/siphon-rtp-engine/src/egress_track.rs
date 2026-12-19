//! What a crypto bridge flow forwarded last, so one RTP stream can change hands without the party
//! receiving it seeing a new stream.
//!
//! A call held in the decoding media actor and released back to its crypto bridge moves each
//! party's egress between two owners that would otherwise number it independently. On an SRTP leg
//! that is not cosmetic: the receiver estimates the rollover counter from the sequence numbers of one
//! SSRC (RFC 3711 §3.3.1), so a sequence that jumps by more than half the number space under the same
//! SSRC makes the receiver's index guess wrong and every following packet fail authentication.
//! Continuing the same SSRC with `sequence + 1` keeps that estimate right.
//!
//! Each bridge flow therefore records the position of the stream it forwards ([`EgressTrack`]). Going
//! to the actor, [`EgressTrack::seal`] stops the flow and hands that position over. Coming back, the
//! rebuilt flow starts from [`EgressTrack::continuing`] and, on the first packet of the same SSRC,
//! fixes a constant sequence and timestamp offset for the rest of the call.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

mod rtcp;
mod streams;

pub use rtcp::{
    translate_report, translate_report_in_place, translate_report_keeping_original, ReportCommit,
};
pub use streams::SenderTotals;
use streams::{Epoch, Offset, StreamTable};

/// Where one RTP stream stands (RFC 3550 §5.1): its SSRC, sequence number and timestamp. Whether it
/// names the last packet sent or the next one to send is said by whatever holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamPosition {
    pub ssrc: u32,
    pub sequence: u16,
    /// How many times `sequence` has wrapped since the stream was first counted, so a position is
    /// the extended sequence number of RFC 3550 §6.4.1 and A.1 (`cycles << 16 | sequence`) and a
    /// receiver's cycle count is not lost when a stream changes owner.
    pub cycles: u16,
    pub timestamp: u32,
}

impl StreamPosition {
    /// The extended sequence number (RFC 3550 §6.4.1).
    #[must_use]
    pub fn extended(&self) -> u32 {
        u32::from(self.cycles) << 16 | u32::from(self.sequence)
    }
}

/// The last packet a flow forwarded, and when.
#[derive(Clone, Copy, Debug)]
pub struct LastForwarded {
    pub position: StreamPosition,
    pub at: Instant,
}

/// What a flow does with one RTP packet it is about to forward.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Forward it as it is.
    Forward,
    /// Forward it with this sequence number and timestamp instead, which continue the stream the
    /// previous owner was sending (see [`EgressTrack::continuing`]).
    Rewrite {
        sequence: u16,
        timestamp: u32,
        /// The SSRC to send it under: the packet's own, or the fresh one a flow that could not learn
        /// where the previous owner's stream stood sends under ([`EgressTrack::resolve_lost`]).
        ssrc: u32,
    },
    /// Do not forward it: the flow has been sealed and another owner sends this stream now.
    Refuse,
}

/// How far behind its highest sequence number a stream may reorder before it is told apart from a
/// restart: the width of the send window beneath it, which refuses anything older anyway.
const REORDER_TOLERANCE: i32 = 64;

/// The longest arrival spacing between consecutive packets a timestamp step is learned from. Past
/// it the gap is silence, not a frame (RFC 3551 §4.1: a suppressed silence leaves a hole in the
/// timestamps).
const MAX_FRAME_SPACING: Duration = Duration::from_secs(1);

/// How far a learned timestamp step may change in one measurement: a few frames of packetisation, not
/// a gap in the clock.
const MAX_STEP_RATIO: u32 = 8;

/// How many consecutive in-order packets of a stream whose cycle is unknown pin it against the flow's
/// own record of what it sent: the receiver's own sequence tracking has re-synchronised by then
/// (RFC 3550 Appendix A.1, `MIN_SEQUENTIAL`), and the record, which has followed the stream since, is
/// within `CYCLE_TRUST` of it.
const CYCLE_SETTLE_PACKETS: u8 = 8;

#[derive(Default)]
struct TrackState {
    /// Everything the flow knows of each stream it relays, one record per stream, given up whole
    /// (see [`streams`]): what it forwarded, how it numbers it, and what its reports counted.
    table: StreamTable,
    /// This flow feeds an SRTP leg, so a discontinuity in what it forwards is renumbered.
    guarded: bool,
    /// The position the packet admitted last goes out with, recorded by [`EgressTrack::commit`] once
    /// it has been protected: a packet the sender refused must leave no mark.
    pending: Option<(StreamPosition, Instant)>,
    sealed: bool,
    /// Nothing is forwarded until [`EgressTrack::resolve`] says where the stream stands: the flow was
    /// registered while the actor that owned the stream was still running.
    awaiting: bool,
    /// Every packet leaves under its own SSRC XOR this, which is never zero: a fresh stream for the
    /// rest of the call.
    fresh_mask: Option<u32>,
    /// The last generation given to an epoch (see `Epoch::generation`).
    generations: u32,
}

/// The record of one flow's forwarded stream. One writer (the flow's own datagram handler) and one
/// occasional reader (the engine moving the call), so a plain mutex held for a handful of
/// instructions.
#[derive(Default)]
pub struct EgressTrack {
    state: Mutex<TrackState>,
    /// Mirrors `sealed || awaiting`, so the per-packet "does this flow forward at all" check before the
    /// latch is one relaxed load rather than a second lock.
    refusing: AtomicBool,
    /// How many RTCP fields translation withheld, and how many of them over a conflict between two
    /// maps (see `rtcp`).
    rtcp_withheld: AtomicU64,
    rtcp_conflicts: AtomicU64,
}

impl TrackState {
    /// Number a packet of a guarded flow: verbatim while the peer's sequence is continuous, and on a
    /// discontinuity (a jump back beyond reordering, or a jump forward of half the space or more,
    /// which a receiver's rollover estimate reads as one) carrying on from the flow's high-water
    /// mark with a timestamp moved on as a hold moves it. Returns the numbering and whether it
    /// differs from the peer's.
    fn remap(
        &mut self,
        ssrc: u32,
        sequence: u16,
        timestamp: u32,
        now: Instant,
        sent: impl FnOnce(u32) -> Option<u16>,
    ) -> (u16, u32, bool) {
        // A stream whose incoming numbering was forgotten is followed anew, like one never seen.
        let followed = self.table.index_of(ssrc).filter(|&index| {
            self.table.streams[index]
                .as_ref()
                .is_some_and(|stream| stream.epoch.is_some() && !stream.forgotten)
        });
        let index = match followed {
            Some(index) => index,
            None => self.follow(ssrc, sequence, timestamp, now, sent),
        };
        self.table.touch(index);
        let Some(mut epoch) = self.table.streams[index]
            .as_ref()
            .and_then(|stream| stream.epoch)
        else {
            return (sequence, timestamp, false);
        };
        let delta = i32::from(i16::from_ne_bytes(
            sequence.wrapping_sub(epoch.peer_high).to_ne_bytes(),
        ));
        let mut restarted = false;
        if delta < -REORDER_TOLERANCE {
            let quiet = now.saturating_duration_since(epoch.out_at);
            let interval = epoch.interval.max(Duration::from_millis(1));
            let frames = ((quiet.as_nanos() + interval.as_nanos() / 2) / interval.as_nanos())
                .clamp(1, 1_000_000) as u32;
            epoch.sequence_offset = epoch.out_sequence.wrapping_add(1).wrapping_sub(sequence);
            // The restarted stream starts again in cycle 0 of the sender's numbering, and carries on
            // in the flow's own cycle, so a receiver's report returns to the sender's with the
            // cycle count it would have counted itself.
            epoch.extended_offset = epoch
                .out_extended
                .wrapping_add(1)
                .wrapping_sub(u32::from(sequence));
            epoch.timestamp_offset = epoch
                .out_timestamp
                .wrapping_add(epoch.step.wrapping_mul(frames))
                .wrapping_sub(timestamp);
            epoch.peer_high = sequence;
            epoch.peer_extended = u32::from(sequence);
            epoch.peer_timestamp = timestamp;
            epoch.arrived = now;
            epoch.sr_unconfirmed = true;
            epoch.settling = 0;
            epoch.generation = self.next_generation();
            restarted = true;
            tracing::warn!(
                target: "siphon_rtp::media",
                ssrc,
                "the sequence number of a relayed stream restarted or jumped; the flow carries on from its \
                 own position (RFC 3550 §7.1) so a secure peer's SRTP index never repeats"
            );
        } else if delta > 0 {
            // A gap breaks the run the cycle is settled by.
            epoch.settling = if delta == 1 {
                epoch.settling.saturating_add(1)
            } else {
                0
            };
            if delta == 1 {
                // Learned only from consecutive packets with sane spacing: a silence suppressed
                // between two of them (RFC 3551 §4.1, RFC 3389) is a gap in the clock, not a longer
                // frame, and would otherwise be added again at every later restart.
                let spacing = now.saturating_duration_since(epoch.arrived);
                if spacing <= MAX_FRAME_SPACING {
                    let step = timestamp.wrapping_sub(epoch.peer_timestamp);
                    let plausible = step != 0
                        && step < 1 << 20
                        && (!epoch.step_known
                            || (step <= epoch.step.saturating_mul(MAX_STEP_RATIO)
                                && step.saturating_mul(MAX_STEP_RATIO) >= epoch.step));
                    if plausible {
                        epoch.step = step;
                        epoch.step_known = true;
                    }
                    epoch.interval =
                        (epoch.interval * 7 + spacing.max(Duration::from_millis(1))) / 8;
                }
            }
            epoch.peer_high = sequence;
            epoch.peer_extended = epoch.peer_extended.wrapping_add(delta.unsigned_abs());
            epoch.peer_timestamp = timestamp;
            epoch.arrived = now;
        }
        let out_sequence = sequence.wrapping_add(epoch.sequence_offset);
        let out_timestamp = timestamp.wrapping_add(epoch.timestamp_offset);
        let advance =
            i16::from_ne_bytes(out_sequence.wrapping_sub(epoch.out_sequence).to_ne_bytes());
        if advance > 0 {
            epoch.out_extended = epoch
                .out_extended
                .wrapping_add(u32::from(advance.unsigned_abs()));
            epoch.out_sequence = out_sequence;
            epoch.out_timestamp = out_timestamp;
            epoch.out_at = now;
        }
        // A stream whose cycle the flow could not tell is pinned once it has run in order for a while:
        // the flow's own record of what it sent has followed it since and is near enough to trust
        // (RFC 3550 A.1). The record is read in the epoch's own numbering, as `out_sequence` is.
        // Not a stream the flow may have carried before and has no record of (`Stream::lost`): the
        // record it would be pinned by began when it returned, in a cycle that was a guess.
        let lost = self.table.streams[index].is_some_and(|stream| stream.lost);
        if !lost && !epoch.cycle_known && epoch.settling >= CYCLE_SETTLE_PACKETS && delta > 0 {
            let out_ssrc = ssrc ^ self.fresh_mask.unwrap_or(0);
            let settled = self.table.streams[index]
                .as_ref()
                .and_then(|stream| stream.sent_before_shift(out_ssrc))
                .and_then(|(record, _)| trusted_extend(record, out_sequence));
            if let Some(extended) = settled {
                epoch.cycle_known = true;
                epoch.out_extended = extended;
                // Extended on both sides: the peer's numbering counted its own wraps since the flow
                // first saw it, so a wrap the two crossed together is not added again.
                epoch.extended_offset = extended.wrapping_sub(epoch.peer_extended);
                epoch.generation = self.next_generation();
            }
        }
        let renumbered = epoch.sequence_offset != 0 || epoch.timestamp_offset != 0;
        if let Some(stream) = self.table.streams[index].as_mut() {
            stream.epoch = Some(epoch);
            if restarted {
                if let Some(counts) = stream.counts.as_mut() {
                    counts.note_restart();
                }
            }
        }
        (out_sequence, out_timestamp, renumbered)
    }

    /// Start following a stream this flow has no numbering for (never seen, given up, or forgotten
    /// with the peer's association), in its record, and return the record's place.
    ///
    /// The sender's own record is the authority on where the stream stands: an SSRC that was followed
    /// before and came back carries on from what the leg has sent, not from the peer's numbering,
    /// which has restarted (RFC 3711 §3.3.1, §9.1; RFC 3550 §8.2).
    fn follow(
        &mut self,
        ssrc: u32,
        sequence: u16,
        timestamp: u32,
        now: Instant,
        sent: impl FnOnce(u32) -> Option<u16>,
    ) -> usize {
        let index = self.table.claim(ssrc, self.fresh_mask.is_some());
        let generation = self.next_generation();
        let mut epoch = Epoch {
            generation,
            peer_high: sequence,
            peer_extended: u32::from(sequence),
            peer_timestamp: timestamp,
            sequence_offset: 0,
            extended_offset: 0,
            timestamp_offset: 0,
            out_sequence: sequence,
            out_extended: u32::from(sequence),
            cycle_known: true,
            sr_unconfirmed: false,
            settling: 0,
            out_timestamp: timestamp,
            out_at: now,
            step: 160,
            step_known: false,
            interval: Duration::from_millis(20),
            arrived: now,
        };
        let Some(stream) = self.table.streams[index] else {
            return index;
        };
        let out_ssrc = ssrc ^ self.fresh_mask.unwrap_or(0);
        // What the flow sent of this stream, in the numbering the epoch counts in: the forwarded
        // record is past the hand-over offset, which is added on top of the epoch, so the epoch is
        // placed against the record less that offset. Placed against the record itself, a
        // continuation (and the wrap it crossed) would be counted twice (RFC 3550 A.1).
        let (shift_sequence, _, _) = stream.shift();
        let record = stream.sent_before_shift(out_ssrc);
        // A stream this flow forwarded before carries on in the cycle it had reached, even when
        // no low-16-bit rewrite is needed (RFC 3550 A.1): the receiver's cycle count is the
        // flow's, not the peer's. The nearest cycle is only trusted within a quarter of the
        // sequence space of the record (the same check as the sender's own position below); a
        // return after a longer gap may be in any cycle, and what needs it is withheld. A stream a
        // hand-over fixed the numbering of is placed by that offset instead.
        let governed = stream.resume.is_some() || stream.offset.is_some();
        if let Some((record, _)) = record {
            epoch.sr_unconfirmed = true;
            match trusted_extend(record, sequence) {
                Some(extended) => {
                    epoch.extended_offset = extended.wrapping_sub(u32::from(sequence));
                    epoch.out_extended = extended;
                }
                None => epoch.cycle_known = governed,
            }
        }
        let mut restarted = false;
        if let Some(highest) = sent(out_ssrc) {
            // The sender counts what went out, past the hand-over offset: back into the epoch's.
            let highest = highest.wrapping_sub(shift_sequence);
            let behind = i32::from(i16::from_ne_bytes(
                highest.wrapping_sub(sequence).to_ne_bytes(),
            ));
            if behind >= 0 {
                // The peer's first packet of this stream is at or below what was already sent
                // under its SSRC (a restore or rebuild closed everything up to there, or the
                // flow gave this stream up): carry on from the sender's own position at once,
                // not when the peer has caught up.
                epoch.sequence_offset = highest.wrapping_add(1).wrapping_sub(sequence);
                // The sender's own cycle, so a receiver's cycle count is not lost (RFC 3550 A.1):
                // the cycle this flow recorded for the stream, when the record is near enough.
                let anchored = record.and_then(|(record, _)| trusted_extend(record, highest));
                epoch.cycle_known = anchored.is_some() || governed;
                epoch.sr_unconfirmed = true;
                let highest_extended = anchored.unwrap_or(u32::from(highest));
                epoch.extended_offset = highest_extended
                    .wrapping_add(1)
                    .wrapping_sub(u32::from(sequence));
                epoch.out_sequence = highest;
                epoch.out_extended = highest_extended;
                restarted = true;
                if let Some((_, last)) = record {
                    epoch.timestamp_offset = last.wrapping_add(epoch.step).wrapping_sub(timestamp);
                    epoch.out_timestamp = last;
                }
                tracing::warn!(
                    target: "siphon_rtp::media",
                    ssrc,
                    "a relayed stream returned with numbering behind what was already sent under \
                     its SSRC; the flow carries on from the sender's own position (RFC 3550 §8.2)"
                );
            }
        }
        if let Some(stream) = self.table.streams[index].as_mut() {
            stream.epoch = Some(epoch);
            stream.forgotten = false;
            if restarted {
                if let Some(counts) = stream.counts.as_mut() {
                    counts.note_restart();
                }
            }
        }
        index
    }

    /// A generation no epoch of this flow has had (see `Epoch::generation`).
    fn next_generation(&mut self) -> u32 {
        self.generations = self.generations.wrapping_add(1);
        self.generations
    }

    /// The most recent advancing stream's high-water mark.
    fn current(&self) -> Option<LastForwarded> {
        let index = self.table.current?;
        self.table.streams[index]?.forwarded
    }

    /// Fold a packet sent as `position` into its stream's high-water mark: the mark only moves
    /// forward, by wrap-aware distance, and the stream that advanced becomes the current one.
    fn record(&mut self, mut position: StreamPosition, at: Instant) {
        let masked = self.fresh_mask.is_some();
        let source = position.ssrc ^ self.fresh_mask.unwrap_or(0);
        // The stream's own record: a guarded flow made it when it admitted the packet, any other
        // flow makes it here, giving another stream up when there is no room.
        let index = self.table.claim(source, masked);
        let Some(stream) = self.table.streams[index].as_mut() else {
            return;
        };
        match stream.forwarded {
            Some(last) if last.position.ssrc == position.ssrc => {
                let advance = i16::from_ne_bytes(
                    position
                        .sequence
                        .wrapping_sub(last.position.sequence)
                        .to_ne_bytes(),
                );
                if advance <= 0 {
                    return;
                }
                // RFC 3550 A.1: a wrap of the 16-bit number is a new cycle of the extended one.
                position.cycles =
                    u16::try_from(extend_near(last.position.extended(), position.sequence) >> 16)
                        .unwrap_or(0);
            }
            // The first packet sent of it (or the first under this SSRC).
            _ => {}
        }
        stream.forwarded = Some(LastForwarded { position, at });
        self.table.current = Some(index);
        self.table.touch(index);
    }
}

/// How far the sender may stand from a stream's record for the nearest cycle to be trusted.
const CYCLE_TRUST: u32 = 1 << 14;

/// The extended sequence number (RFC 3550 §6.4.1, A.1) of `sequence` nearest to `reference`: the
/// cycle that puts it within half the number space of where the stream was last known to stand.
fn extend_near(reference: u32, sequence: u16) -> u32 {
    let low = u16::try_from(reference & 0xFFFF).unwrap_or(0);
    let delta = i16::from_ne_bytes(sequence.wrapping_sub(low).to_ne_bytes());
    reference.wrapping_add_signed(i32::from(delta))
}

/// [`extend_near`], when `sequence` is within a quarter of the sequence space of `reference`: only
/// then is the nearest cycle the right one, a longer gap could have crossed a whole cycle unseen.
fn trusted_extend(reference: u32, sequence: u16) -> Option<u32> {
    let extended = extend_near(reference, sequence);
    (extended.abs_diff(reference) <= CYCLE_TRUST).then_some(extended)
}

/// The SSRC, sequence number and timestamp of an RTP packet, or `None` for anything that is not one
/// (too short, not version 2, or an RTCP packet, told apart by its payload-type byte, RFC 5761 §4).
fn rtp_header(packet: &[u8]) -> Option<(u32, u16, u32)> {
    let header = packet.get(..12)?;
    if header[0] >> 6 != 2 || (64..=95).contains(&(header[1] & 0x7f)) {
        return None;
    }
    Some((
        u32::from_be_bytes([header[8], header[9], header[10], header[11]]),
        u16::from_be_bytes([header[2], header[3]]),
        u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
    ))
}

/// Write `sequence`, `timestamp` and `ssrc` into the RTP header of `packet` (a no-op on a short one).
pub fn write_header_fields(packet: &mut [u8], sequence: u16, timestamp: u32, ssrc: u32) {
    if let Some(header) = packet.get_mut(..12) {
        header[2..4].copy_from_slice(&sequence.to_be_bytes());
        header[4..8].copy_from_slice(&timestamp.to_be_bytes());
        header[8..12].copy_from_slice(&ssrc.to_be_bytes());
    }
}

impl EgressTrack {
    /// A track for a flow that takes over a stream another owner was sending: `next` is the position
    /// that owner's next packet would have had. The first RTP packet of that SSRC the flow forwards
    /// is numbered `next`, and every later one keeps the same offset.
    pub fn continuing(next: Option<StreamPosition>) -> Self {
        let mut state = TrackState::default();
        state.table.resume(next, false);
        Self {
            state: Mutex::new(state),
            refusing: AtomicBool::new(false),
            rtcp_withheld: AtomicU64::new(0),
            rtcp_conflicts: AtomicU64::new(0),
        }
    }

    /// A track for a flow registered **before** the actor that owns its stream has stopped, so the
    /// endpoint never has no owner. It refuses everything until [`Self::resolve`].
    pub fn awaiting() -> Self {
        Self {
            state: Mutex::new(TrackState {
                awaiting: true,
                ..TrackState::default()
            }),
            refusing: AtomicBool::new(true),
            rtcp_withheld: AtomicU64::new(0),
            rtcp_conflicts: AtomicU64::new(0),
        }
    }

    /// Say where the stream stands now the previous owner has stopped (`next`: the position its next
    /// packet would have had; `None` when it is not known, in which case the peer's own numbering
    /// stands) and start forwarding.
    pub fn resolve(&self, next: Option<StreamPosition>) {
        if let Ok(mut state) = self.state.lock() {
            let masked = state.fresh_mask.is_some();
            // A flow that sends under fresh SSRCs continues nobody's numbering.
            state.table.resume(next.filter(|_| !masked), masked);
            state.awaiting = false;
            self.refusing.store(state.sealed, Ordering::Relaxed);
        }
        #[cfg(test)]
        test_hooks::opened(self);
    }

    /// Start forwarding with **no** knowledge of where the previous owner's stream stood. Its position
    /// is unknown, so it may have sent under the peer's SSRC well past the peer's own numbering (an
    /// actor sends on a clock of its own, a peer in DTX sends little): resuming the peer's numbering
    /// under that SSRC could reuse an SRTP index under the same key, which breaks the keystream
    /// (RFC 3711 §3.3.1, §9.1). So every packet of this flow leaves under a **fresh random SSRC** for
    /// the rest of the call, keeping the peer's sequence number and timestamp. A new SSRC is a new
    /// SRTP crypto context at the receiver and at the sending `SecureLeg` (rollover counter 0,
    /// RFC 3711 §3.2.1), and a source changing SSRC is legitimate (RFC 3550 §8.2).
    pub fn resolve_lost(&self) {
        let mut bytes = [0u8; 4];
        let mask = match getrandom::fill(&mut bytes) {
            Ok(()) => u32::from_be_bytes(bytes),
            Err(_) => 0,
        };
        if let Ok(mut state) = self.state.lock() {
            // Zero would be the identity, so a failed or unlucky draw falls back to a fixed mask.
            state.fresh_mask = Some(if mask == 0 { 0x5A5A_5A5A } else { mask });
            state.table.forget_continuations();
            state.awaiting = false;
            self.refusing.store(state.sealed, Ordering::Relaxed);
        }
    }

    /// Decide what to do with one RTP packet of the stream this flow forwards, and record the
    /// position it goes out with. Packets that are not RTP are [`Admission::Forward`]ed unrecorded.
    pub fn admit(&self, packet: &[u8]) -> Admission {
        self.admit_at(packet, Instant::now())
    }

    /// [`Self::admit`] with the arrival instant supplied, so a test controls the clock.
    pub fn admit_at(&self, packet: &[u8], now: Instant) -> Admission {
        self.admit_with(packet, now, |_| None)
    }

    /// [`Self::admit_at`] where `sent` reports the highest sequence number the sender has sent under
    /// an SSRC. Asked only when a guarded flow meets a stream it is not following, so the common
    /// packet pays nothing for it.
    pub fn admit_with(
        &self,
        packet: &[u8],
        now: Instant,
        sent: impl FnOnce(u32) -> Option<u16>,
    ) -> Admission {
        let Some((ssrc, sequence, timestamp)) = rtp_header(packet) else {
            return Admission::Forward;
        };
        let Ok(mut state) = self.state.lock() else {
            // Poisoned by a panic elsewhere: forwarding unrecorded beats dropping the call's media.
            return Admission::Forward;
        };
        state.pending = None;
        if state.sealed || state.awaiting {
            return Admission::Refuse;
        }
        let (sequence, timestamp, renumbered) = if state.guarded {
            state.remap(ssrc, sequence, timestamp, now, sent)
        } else {
            (sequence, timestamp, false)
        };
        if let Some(mask) = state.fresh_mask {
            let out_ssrc = ssrc ^ mask;
            state.pending = Some((
                StreamPosition {
                    ssrc: out_ssrc,
                    sequence,
                    timestamp,
                    cycles: 0,
                },
                now,
            ));
            return Admission::Rewrite {
                sequence,
                timestamp,
                ssrc: out_ssrc,
            };
        }
        // RFC 3550 §8.2: a stream that is not the one the previous owner was sending is a new
        // source, and numbers itself. Only the same SSRC continues, and it continues whenever it
        // shows up: another stream arriving first does not spend the position.
        let index = state.table.index_of(ssrc);
        let resumed = index
            .and_then(|index| state.table.streams[index].as_ref())
            .and_then(|stream| stream.resume);
        if let (Some(index), Some(next)) = (index, resumed) {
            state.table.fix_offset(
                index,
                Offset {
                    sequence: next.sequence.wrapping_sub(sequence),
                    // The receiver's cycle count carries on from the previous owner's (RFC 3550
                    // A.1), so a report on the continued stream returns to the source's own
                    // numbering, which starts again in cycle 0 here.
                    extended_sequence: next.extended().wrapping_sub(u32::from(sequence)),
                    start_extended: next.extended(),
                    timestamp: next.timestamp.wrapping_sub(timestamp),
                    peer_high: sequence,
                    high: 0,
                },
            );
        }
        let mut out_cycles = 0;
        let offset = index
            .and_then(|index| state.table.streams[index].as_mut())
            .and_then(|stream| stream.offset.as_mut());
        let (admission, out_sequence, out_timestamp) = match offset {
            Some(offset) => {
                // A packet from before the first one this flow took over would land on an index the
                // previous owner already used under the same SSRC and key (RFC 3711 §3.3.1, §9.1).
                let relative = offset.high
                    + i64::from(i16::from_ne_bytes(
                        sequence.wrapping_sub(offset.peer_high).to_ne_bytes(),
                    ));
                if relative < 0 {
                    return Admission::Refuse;
                }
                if relative > offset.high {
                    offset.high = relative;
                    offset.peer_high = sequence;
                }
                let out_sequence = sequence.wrapping_add(offset.sequence);
                let out_timestamp = timestamp.wrapping_add(offset.timestamp);
                // In-order progress from the first packet, over the cycle the previous owner reached.
                let extended = i64::from(offset.start_extended).wrapping_add(relative);
                out_cycles = u16::try_from((extended >> 16) & 0xFFFF).unwrap_or(0);
                (
                    Admission::Rewrite {
                        sequence: out_sequence,
                        timestamp: out_timestamp,
                        ssrc,
                    },
                    out_sequence,
                    out_timestamp,
                )
            }
            _ if renumbered => (
                Admission::Rewrite {
                    sequence,
                    timestamp,
                    ssrc,
                },
                sequence,
                timestamp,
            ),
            _ => (Admission::Forward, sequence, timestamp),
        };
        // The position is the high-water mark of its SSRC, not the last arrival (a delayed packet
        // must not pull it back, or whoever takes over would restart at an index already sent), and
        // it is recorded only by `commit`, once the packet has actually been protected.
        state.pending = Some((
            StreamPosition {
                ssrc,
                sequence: out_sequence,
                timestamp: out_timestamp,
                cycles: out_cycles,
            },
            now,
        ));
        admission
    }

    /// Record the packet [`Self::admit`] last allowed as sent. Called once it has been protected (or,
    /// toward a plain peer, at once): a packet the sender refused leaves no mark, so a delayed packet
    /// of a stream whose mark was forgotten cannot become its high-water.
    pub fn commit(&self) {
        if let Ok(mut state) = self.state.lock() {
            if let Some((position, at)) = state.pending.take() {
                state.record(position, at);
            }
        }
    }

    /// Follow this flow's forwarded streams for restarts of their numbering and renumber one that
    /// restarts: the flow feeds an SRTP leg. See `Epoch`.
    pub fn guard(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.guarded = true;
        }
    }

    /// The peer whose streams this flow forwards started a new association (a new DTLS handshake,
    /// RFC 8842 §3.1), so it may restart their numbering anywhere, even a few packets behind where it
    /// stood: nothing it sends next is a late packet of the old numbering. Forget how the peer
    /// numbered its streams and keep what this flow sent, so a guarded flow places the next packet of
    /// each stream after the sender's own position (RFC 3550 §7.1; RFC 3711 §3.3.1 refuses a reused
    /// index) rather than reading a restart inside the reorder tolerance as reordering.
    ///
    /// The numbering of what was already sent stays in each stream's record, for the reports that
    /// come back on it (RFC 3550 §7.1); what the source reports of itself is withheld until its next
    /// packet is followed anew (§7.2). Only a guarded flow follows a peer's numbering at all.
    pub fn forget_incoming(&self) {
        if let Ok(mut state) = self.state.lock() {
            let guarded = state.guarded;
            for stream in state.table.streams.iter_mut().flatten() {
                stream.forgotten =
                    guarded && (stream.epoch.is_some() || stream.forwarded.is_some());
                if let Some(counts) = stream.counts.as_mut() {
                    counts.note_restart();
                }
            }
            state.pending = None;
        }
    }

    /// A track for a flow that feeds an SRTP leg, which renumbers a stream that restarts.
    #[must_use]
    pub fn guarded() -> Self {
        let track = Self::default();
        track.guard();
        track
    }

    /// The packet [`Self::admit`] last allowed was refused by the sender with `error`. For an index it
    /// had already sent, or a jump it cannot place, a packet merely reordered or repeated within the
    /// send window is the window's to refuse; one far from where the sender stands means this flow
    /// lost track of the stream, so it is renumbered from the sender's own position, whatever its
    /// record says.
    pub fn refused(
        &self,
        error: &siphon_rtp_srtp::SrtpError,
        sent: impl FnOnce(u32) -> Option<u16>,
    ) {
        use siphon_rtp_srtp::SrtpError;
        if matches!(error, SrtpError::IndexReused | SrtpError::SequenceJump) {
            self.resync(sent);
        }
    }

    fn resync(&self, sent: impl FnOnce(u32) -> Option<u16>) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let Some((position, _)) = state.pending.take() else {
            return;
        };
        if !state.guarded {
            return;
        }
        let Some(highest) = sent(position.ssrc) else {
            return;
        };
        let behind = i32::from(i16::from_ne_bytes(
            highest.wrapping_sub(position.sequence).to_ne_bytes(),
        ));
        if (0..=REORDER_TOLERANCE).contains(&behind) {
            return;
        }
        let in_ssrc = position.ssrc ^ state.fresh_mask.unwrap_or(0);
        let generation = state.next_generation();
        let Some(stream) = state.table.get_mut(in_ssrc) else {
            return;
        };
        // The sender counts what went out, past the hand-over offset, and the epoch counts before
        // it: both the sender's position and the flow's record of it are read in the epoch's
        // numbering, so the offset is not counted twice (RFC 3550 A.1).
        let (shift_sequence, _, _) = stream.shift();
        let highest = highest.wrapping_sub(shift_sequence);
        // In the cycle this flow recorded for the stream, or unknown when it has no record of it
        // or one too far from where the sender stands.
        let anchored = stream
            .sent_before_shift(position.ssrc)
            .and_then(|(record, _)| trusted_extend(record, highest));
        let highest_extended = anchored.unwrap_or(u32::from(highest));
        let Some(epoch) = stream.epoch.as_mut() else {
            return;
        };
        epoch.sequence_offset = highest.wrapping_sub(epoch.peer_high);
        epoch.extended_offset = highest_extended.wrapping_sub(epoch.peer_extended);
        epoch.out_sequence = highest;
        epoch.out_extended = highest_extended;
        epoch.cycle_known = anchored.is_some();
        epoch.sr_unconfirmed = true;
        epoch.settling = 0;
        epoch.generation = generation;
        tracing::warn!(
            target: "siphon_rtp::media",
            ssrc = in_ssrc,
            "the sender refused a relayed packet far from where it stands; the flow carries on from \
             the sender's own position (RFC 3711 §3.3.1)"
        );
    }

    /// Stop this flow forwarding and report the last packet it sent. Every packet admitted after
    /// this is [`Admission::Refuse`]d, so the position returned is final: the engine reads it and
    /// the new owner numbers its first packet after it without the two ever sending the same one.
    pub fn seal(&self) -> Option<LastForwarded> {
        let mut state = self.state.lock().ok()?;
        state.sealed = true;
        self.refusing.store(true, Ordering::Relaxed);
        state.current()
    }

    /// How many streams' records this flow gave up for others (see `StreamTable::evictions`).
    #[must_use]
    pub fn evictions(&self) -> u64 {
        self.state.lock().map_or(0, |state| state.table.evictions)
    }

    /// Whether this flow forwards nothing at the moment (sealed, or awaiting its stream's position).
    /// Read before any latch decision, so a packet that cannot be forwarded cannot teach a fresh
    /// latch a source either.
    pub fn refusing(&self) -> bool {
        self.refusing.load(Ordering::Relaxed)
    }

    /// The high-water mark of `ssrc`, if this flow forwarded it.
    #[cfg(test)]
    pub(crate) fn position_of(&self, ssrc: u32) -> Option<StreamPosition> {
        let state = self.state.lock().ok()?;
        state
            .table
            .streams
            .iter()
            .flatten()
            .filter_map(|stream| stream.forwarded)
            .find(|last| last.position.ssrc == ssrc)
            .map(|last| last.position)
    }

    /// The last packet forwarded, if any.
    #[cfg(test)]
    pub fn last(&self) -> Option<LastForwarded> {
        self.state.lock().ok().and_then(|state| state.current())
    }
}

/// The datagram to forward in place of `packet`, per `track`'s verdict: `packet` itself, a copy in
/// `scratch` carrying the continued sequence number and timestamp, or `None` when the flow has been
/// sealed and must send nothing more. `sent` reports what the sender has sent under an SSRC, for a
/// flow that feeds an SRTP leg (see [`EgressTrack::admit_with`]).
pub fn continue_stream<'a>(
    track: &EgressTrack,
    packet: &'a [u8],
    scratch: &'a mut Vec<u8>,
    sent: impl FnOnce(u32) -> Option<u16>,
) -> Option<&'a [u8]> {
    match track.admit_with(packet, Instant::now(), sent) {
        Admission::Forward => Some(packet),
        Admission::Refuse => None,
        Admission::Rewrite {
            sequence,
            timestamp,
            ssrc,
        } => {
            scratch.clear();
            scratch.extend_from_slice(packet);
            write_header_fields(scratch, sequence, timestamp, ssrc);
            Some(scratch.as_slice())
        }
    }
}

/// [`continue_stream`] for a packet the caller already owns: continue it in place. `false` when the
/// flow has been sealed and the packet must not be sent.
pub fn continue_in_place(track: &EgressTrack, packet: &mut [u8]) -> bool {
    continue_in_place_with(track, packet, |_| None)
}

/// [`continue_in_place`] where `sent` reports the highest sequence number the leg that seals the
/// packet has sent under an SSRC, so a guarded flow renumbers a stream that returns behind it.
pub fn continue_in_place_with(
    track: &EgressTrack,
    packet: &mut [u8],
    sent: impl FnOnce(u32) -> Option<u16>,
) -> bool {
    match track.admit_with(packet, Instant::now(), sent) {
        Admission::Forward => true,
        Admission::Refuse => false,
        Admission::Rewrite {
            sequence,
            timestamp,
            ssrc,
        } => {
            write_header_fields(packet, sequence, timestamp, ssrc);
            true
        }
    }
}

/// Report why a packet could not be encrypted for a peer. A refusal for reusing an SRTP index is
/// never routine (it means a stream was handed between owners with the wrong numbering, and the
/// sender context stopped a keystream being reused, RFC 3711 §9.1), so it is an `error!` with its
/// context; anything else stays a `debug!`.
pub fn log_protect_failure(error: &siphon_rtp_srtp::SrtpError, context: &str, refused_so_far: u64) {
    use siphon_rtp_srtp::SrtpError;
    if matches!(
        error,
        SrtpError::IndexReused | SrtpError::SequenceJump | SrtpError::IndexExhausted
    ) {
        tracing::error!(
            target: "siphon_rtp::media",
            context,
            refused_so_far,
            %error,
            "refused to protect a packet that would reuse a keystream under this key (RFC 3711 §9.1); \
             a changed key or a renumbered stream is needed"
        );
    } else {
        tracing::debug!(?error, context, "egress encrypt failed; dropping packet");
    }
}

/// The timestamp the first packet after a hand-over carries: the last one's, advanced by the time
/// that has passed on the stream's own clock (RFC 3550 §5.1 — a timestamp is a sampling instant, so a
/// silence between two packets is in the numbers), counted in whole frames and never less than one.
///
/// `ticks_per_second` is the RTP clock of the stream and `frame_ticks` the timestamp step of one
/// packet, both in RTP clock units. Pure arithmetic, so the clock is a parameter.
pub fn continuation_timestamp(
    last_timestamp: u32,
    elapsed: Duration,
    ticks_per_second: u32,
    frame_ticks: u32,
) -> u32 {
    if frame_ticks == 0 {
        return last_timestamp;
    }
    let elapsed_ticks = elapsed
        .as_micros()
        .saturating_mul(u128::from(ticks_per_second))
        / 1_000_000;
    // Round to the nearest frame, and never go backwards: the next packet is at least one frame on.
    let frames = ((elapsed_ticks + u128::from(frame_ticks) / 2) / u128::from(frame_ticks)).max(1);
    let advance = frames.saturating_mul(u128::from(frame_ticks));
    // Truncation is the RTP timestamp's own modulo-2^32 arithmetic.
    last_timestamp.wrapping_add((advance & u128::from(u32::MAX)) as u32)
}

/// A test's stand-in for another thread's packet handler that holds the same track.
#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::RefCell;

    type Hook = Box<dyn FnMut(&super::EgressTrack)>;

    thread_local! {
        /// Run at the instant a flow that was awaiting its stream starts forwarding, on the thread
        /// that opened it: what a handler racing the release would do right then.
        pub(crate) static ON_OPENED: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    pub(super) fn opened(track: &super::EgressTrack) {
        // Taken out while it runs, so a hook that opens a track itself does not re-enter.
        if let Some(mut hook) = ON_OPENED.with(|hook| hook.borrow_mut().take()) {
            hook(track);
            ON_OPENED.with(|slot| *slot.borrow_mut() = Some(hook));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Admit a packet and, if it is let through, record it as sent: the sender protected it.
    trait Sent {
        fn sent(&self, packet: &[u8]) -> Admission;
    }

    impl Sent for EgressTrack {
        fn sent(&self, packet: &[u8]) -> Admission {
            let admission = self.admit(packet);
            if admission != Admission::Refuse {
                self.commit();
            }
            admission
        }
    }

    fn rtp(sequence: u16, timestamp: u32, ssrc: u32) -> Vec<u8> {
        let mut packet = vec![0x80, 0x00];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&timestamp.to_be_bytes());
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend_from_slice(&[0xFF; 160]);
        packet
    }

    #[test]
    fn records_the_position_of_what_it_forwards() {
        let track = EgressTrack::default();
        let now = Instant::now();
        assert_eq!(
            track.admit_at(&rtp(7, 1120, 0xAABB_CCDD), now),
            Admission::Forward
        );
        track.commit();
        let last = track.last().expect("a packet was forwarded");
        assert_eq!(
            last.position,
            StreamPosition {
                ssrc: 0xAABB_CCDD,
                sequence: 7,
                timestamp: 1120,
                cycles: 0,
            }
        );
        assert_eq!(last.at, now);
    }

    #[test]
    fn rtcp_and_short_datagrams_are_forwarded_unrecorded() {
        let track = EgressTrack::default();
        // A sender report: payload-type byte 200 is 72 under the marker bit (RFC 5761 §4).
        let mut report = rtp(1, 1, 1);
        report[1] = 200;
        assert_eq!(track.sent(&report), Admission::Forward);
        assert_eq!(track.sent(&[0x80, 0x00, 0x00]), Admission::Forward);
        assert!(track.last().is_none());
    }

    #[test]
    fn seal_reports_the_last_packet_and_refuses_everything_after() {
        let track = EgressTrack::default();
        track.sent(&rtp(41, 6560, 9));
        let sealed = track.seal().expect("last packet");
        assert_eq!(sealed.position.sequence, 41);
        assert_eq!(track.sent(&rtp(42, 6720, 9)), Admission::Refuse);
        assert_eq!(
            track.seal().expect("still the same").position.sequence,
            41,
            "a refused packet is not recorded"
        );
    }

    #[test]
    fn a_continuing_track_numbers_its_first_packet_after_the_previous_owner() {
        let track = EgressTrack::continuing(Some(StreamPosition {
            ssrc: 5,
            sequence: 1001,
            timestamp: 160_160,
            cycles: 0,
        }));
        // The peer's own numbering is unrelated to what the previous owner sent.
        assert_eq!(
            track.sent(&rtp(50, 8000, 5)),
            Admission::Rewrite {
                sequence: 1001,
                timestamp: 160_160,
                ssrc: 5,
            }
        );
        assert_eq!(
            track.sent(&rtp(51, 8160, 5)),
            Admission::Rewrite {
                sequence: 1002,
                timestamp: 160_320,
                ssrc: 5,
            },
            "the offset holds for the rest of the stream"
        );
        assert_eq!(
            track.last().expect("recorded").position.sequence,
            1002,
            "what is recorded is what went out, so a second hold continues from it"
        );
    }

    #[test]
    fn the_offset_follows_the_sequence_number_across_its_wrap() {
        let track = EgressTrack::continuing(Some(StreamPosition {
            ssrc: 5,
            sequence: 3,
            timestamp: 0,
            cycles: 0,
        }));
        assert_eq!(
            track.sent(&rtp(65_534, 0, 5)),
            Admission::Rewrite {
                sequence: 3,
                timestamp: 0,
                ssrc: 5,
            }
        );
        // Peer 65535 -> 4, peer 0 -> 5: wrapping arithmetic on both sides.
        assert_eq!(
            track.sent(&rtp(65_535, 160, 5)),
            Admission::Rewrite {
                sequence: 4,
                timestamp: 160,
                ssrc: 5,
            }
        );
        assert_eq!(
            track.sent(&rtp(0, 320, 5)),
            Admission::Rewrite {
                sequence: 5,
                timestamp: 320,
                ssrc: 5,
            }
        );
    }

    #[test]
    fn another_ssrc_is_a_new_stream_and_is_not_renumbered() {
        let track = EgressTrack::continuing(Some(StreamPosition {
            ssrc: 5,
            sequence: 1001,
            timestamp: 160_160,
            cycles: 0,
        }));
        assert_eq!(track.sent(&rtp(50, 8000, 6)), Admission::Forward);
        assert_eq!(
            track.sent(&rtp(51, 8160, 6)),
            Admission::Forward,
            "RFC 3550 §8.2: a different source numbers itself"
        );
    }

    #[test]
    fn a_track_with_nothing_to_continue_forwards_untouched() {
        let track = EgressTrack::continuing(None);
        assert_eq!(track.sent(&rtp(50, 8000, 5)), Admission::Forward);
    }

    #[test]
    fn continuing_a_stream_copies_only_when_it_rewrites() {
        let track = EgressTrack::continuing(Some(StreamPosition {
            ssrc: 5,
            sequence: 100,
            timestamp: 5000,
            cycles: 0,
        }));
        let mut scratch = Vec::new();
        let packet = rtp(7, 70, 5);
        let sent = continue_stream(&track, &packet, &mut scratch, |_| None).expect("forwarded");
        assert_eq!(&sent[2..4], &100u16.to_be_bytes());
        assert_eq!(&sent[4..8], &5000u32.to_be_bytes());
        assert_eq!(
            &packet[2..4],
            &7u16.to_be_bytes(),
            "the original is untouched"
        );
        let mut in_place = rtp(8, 230, 5);
        assert!(continue_in_place(&track, &mut in_place));
        assert_eq!(&in_place[2..4], &101u16.to_be_bytes());
        track.seal();
        assert!(continue_stream(&track, &packet, &mut scratch, |_| None).is_none());
        assert!(!continue_in_place(&track, &mut in_place));
    }

    #[test]
    fn a_reordered_packet_does_not_move_the_recorded_position_back() {
        // Forwarded 100, then the delayed 99: the stream stands at 100, so whoever takes over starts
        // at 101 and never reuses the SRTP index 100 (RFC 3711 §3.3.1, §9.1).
        let track = EgressTrack::default();
        track.sent(&rtp(100, 16_000, 9));
        assert_eq!(track.sent(&rtp(99, 15_840, 9)), Admission::Forward);
        let sealed = track.seal().expect("last");
        assert_eq!(sealed.position.sequence, 100);
        assert_eq!(sealed.position.timestamp, 16_000);
    }

    #[test]
    fn the_high_water_position_follows_the_sequence_across_its_wrap() {
        let track = EgressTrack::default();
        track.sent(&rtp(65_535, 0, 9));
        track.sent(&rtp(0, 160, 9));
        track.sent(&rtp(65_534, 0, 9));
        assert_eq!(track.seal().expect("last").position.sequence, 0);
    }

    #[test]
    fn a_delayed_packet_from_before_the_takeover_is_refused_not_mapped_onto_a_used_index() {
        // The actor sent through 1000, so the first packet (peer 50) is 1001. A late peer 49 would map
        // to 1000: an index already used under this SSRC and key.
        let track = EgressTrack::continuing(Some(StreamPosition {
            ssrc: 5,
            sequence: 1001,
            timestamp: 160_160,
            cycles: 0,
        }));
        assert!(matches!(
            track.sent(&rtp(50, 8000, 5)),
            Admission::Rewrite { sequence: 1001, .. }
        ));
        assert_eq!(track.sent(&rtp(49, 7840, 5)), Admission::Refuse);
        assert!(matches!(
            track.sent(&rtp(52, 8320, 5)),
            Admission::Rewrite { sequence: 1003, .. }
        ));
        // Behind the high-water mark but not before the base: reordering inside the stream is fine.
        assert!(matches!(
            track.sent(&rtp(51, 8160, 5)),
            Admission::Rewrite { sequence: 1002, .. }
        ));
    }

    #[test]
    fn the_refusal_of_packets_before_the_base_survives_the_sequence_wrap() {
        let track = EgressTrack::continuing(Some(StreamPosition {
            ssrc: 5,
            sequence: 10,
            timestamp: 0,
            cycles: 0,
        }));
        assert!(matches!(
            track.sent(&rtp(65_535, 0, 5)),
            Admission::Rewrite { sequence: 10, .. }
        ));
        assert!(matches!(
            track.sent(&rtp(1, 320, 5)),
            Admission::Rewrite { sequence: 12, .. }
        ));
        assert_eq!(track.sent(&rtp(65_534, 0, 5)), Admission::Refuse);
    }

    #[test]
    fn a_track_awaiting_its_position_forwards_nothing_until_it_is_resolved() {
        let track = EgressTrack::awaiting();
        assert_eq!(track.sent(&rtp(7, 70, 5)), Admission::Refuse);
        assert!(track.last().is_none(), "a refused packet is not recorded");
        track.resolve(Some(StreamPosition {
            ssrc: 5,
            sequence: 300,
            timestamp: 9_000,
            cycles: 0,
        }));
        assert!(matches!(
            track.sent(&rtp(8, 80, 5)),
            Admission::Rewrite { sequence: 300, .. }
        ));
        let none = EgressTrack::awaiting();
        none.resolve(None);
        assert_eq!(none.sent(&rtp(8, 80, 5)), Admission::Forward);
    }

    #[test]
    fn a_flow_that_lost_its_stream_position_sends_under_a_fresh_ssrc_keeping_the_peers_numbering() {
        let track = EgressTrack::awaiting();
        track.resolve_lost();
        let Admission::Rewrite {
            sequence,
            timestamp,
            ssrc,
        } = track.sent(&rtp(700, 112_000, 0x0A0A_0A0A))
        else {
            panic!("a fresh stream is rewritten");
        };
        assert_eq!(
            (sequence, timestamp),
            (700, 112_000),
            "the peer's own numbering"
        );
        assert_ne!(
            ssrc, 0x0A0A_0A0A,
            "never the SSRC the previous owner may have used"
        );
        // The same peer stream keeps the same fresh SSRC, and another peer SSRC gets another.
        let Admission::Rewrite { ssrc: again, .. } = track.sent(&rtp(701, 112_160, 0x0A0A_0A0A))
        else {
            panic!("rewritten");
        };
        assert_eq!(again, ssrc);
        let Admission::Rewrite { ssrc: other, .. } = track.sent(&rtp(1, 1, 0x0C0C_0C0C)) else {
            panic!("rewritten");
        };
        assert_ne!(other, again);
        assert_eq!(track.seal().expect("last").position.ssrc, other);
        // And in the packet that goes out.
        let mut packet = rtp(5, 5, 0x0A0A_0A0A);
        let fresh = EgressTrack::default();
        fresh.resolve_lost();
        assert!(continue_in_place(&fresh, &mut packet));
        assert_ne!(&packet[8..12], &0x0A0A_0A0Au32.to_be_bytes());
        assert_eq!(&packet[2..4], &5u16.to_be_bytes());
    }

    #[test]
    fn a_delayed_packet_after_another_stream_does_not_pull_its_own_mark_back() {
        let track = EgressTrack::default();
        track.sent(&rtp(100, 16_000, 0xA));
        track.sent(&rtp(1, 160, 0xB));
        track.sent(&rtp(99, 15_840, 0xA));
        assert_eq!(track.position_of(0xA).expect("A").sequence, 100);
        assert_eq!(track.position_of(0xB).expect("B").sequence, 1);
        assert_eq!(
            track.seal().expect("current").position.ssrc,
            0xB,
            "the stream that last advanced is the one a successor continues"
        );
    }

    #[test]
    fn another_stream_arriving_first_does_not_spend_the_position_to_resume() {
        let track = EgressTrack::continuing(Some(StreamPosition {
            ssrc: 0xA,
            sequence: 500,
            timestamp: 80_000,
            cycles: 0,
        }));
        assert_eq!(track.sent(&rtp(7, 70, 0xB)), Admission::Forward);
        assert!(matches!(
            track.sent(&rtp(30, 4_800, 0xA)),
            Admission::Rewrite {
                sequence: 500,
                timestamp: 80_000,
                ssrc: 0xA
            }
        ));
        assert_eq!(track.sent(&rtp(8, 230, 0xB)), Admission::Forward);
    }

    #[test]
    fn a_flow_remembers_the_marks_of_a_few_streams_and_gives_up_the_oldest() {
        let track = EgressTrack::default();
        for ssrc in 1..=9u32 {
            track.sent(&rtp(10, 0, ssrc));
        }
        assert!(track.position_of(1).is_none(), "the oldest went");
        for ssrc in 2..=9u32 {
            assert!(track.position_of(ssrc).is_some());
        }
    }

    fn guarded() -> EgressTrack {
        EgressTrack::guarded()
    }

    /// The numbering a guarded flow sends `packet` under.
    fn numbered(track: &EgressTrack, packet: &[u8]) -> (u16, u32, u32) {
        match track.sent(packet) {
            Admission::Forward => {
                let (ssrc, sequence, timestamp) = rtp_header(packet).expect("rtp");
                (sequence, timestamp, ssrc)
            }
            Admission::Rewrite {
                sequence,
                timestamp,
                ssrc,
            } => (sequence, timestamp, ssrc),
            Admission::Refuse => panic!("refused"),
        }
    }

    #[test]
    fn a_guarded_flow_forwards_a_continuous_stream_verbatim_through_loss_and_reordering() {
        let track = guarded();
        for (sequence, timestamp) in [
            (100u16, 16_000u32),
            (101, 16_160),
            (105, 16_800),
            (103, 16_480),
        ] {
            assert_eq!(track.sent(&rtp(sequence, timestamp, 9)), Admission::Forward);
        }
        // Wrapping is not a discontinuity either.
        let track = guarded();
        for sequence in [65_534u16, 65_535, 0, 1] {
            assert_eq!(track.sent(&rtp(sequence, 0, 9)), Admission::Forward);
        }
    }

    #[test]
    fn a_restart_inside_the_reorder_tolerance_carries_on_once_the_peer_is_known_to_have_restarted()
    {
        // The peer sent 1..=64 and its association restarted; it starts again at 1. Read against
        // the old numbering that is 63 behind, a late packet, and would go out on an index already
        // sent. Once told the peer restarted, the flow places it after its own position.
        let sent_by_the_sender = |_| Some(64u16);
        let stale = guarded();
        let fresh = guarded();
        for track in [&stale, &fresh] {
            for sequence in 1..=64u16 {
                track.sent(&rtp(sequence, u32::from(sequence) * 160, 9));
            }
        }
        assert_eq!(
            stale.admit_with(&rtp(1, 160, 9), Instant::now(), sent_by_the_sender),
            Admission::Forward,
            "without the restart known, a reordering"
        );
        fresh.forget_incoming();
        match fresh.admit_with(&rtp(1, 160, 9), Instant::now(), sent_by_the_sender) {
            Admission::Rewrite {
                sequence,
                timestamp,
                ssrc,
            } => {
                assert_eq!(sequence, 65, "after the sender's own high-water mark");
                assert!(
                    timestamp > 64 * 160,
                    "the timestamp moves on too: {timestamp}"
                );
                assert_eq!(ssrc, 9, "the same source");
            }
            other => panic!("expected a renumbering, got {other:?}"),
        }
        fresh.commit();
        let (next, _, _) = numbered(&fresh, &rtp(2, 320, 9));
        assert_eq!(next, 66, "and the stream carries on from there");
    }

    #[test]
    fn a_stream_that_restarts_at_zero_after_30000_carries_on_from_the_flows_own_position() {
        let track = guarded();
        for sequence in 29_998..=30_000u16 {
            track.sent(&rtp(sequence, u32::from(sequence) * 160, 9));
        }
        let (sequence, timestamp, ssrc) = numbered(&track, &rtp(0, 0, 9));
        assert_eq!(sequence, 30_001, "high-water + 1");
        assert!(
            timestamp > 30_000 * 160,
            "the timestamp moves forward too: {timestamp}"
        );
        assert_eq!(ssrc, 9);
        let (next, next_timestamp, _) = numbered(&track, &rtp(1, 160, 9));
        assert_eq!(next, 30_002);
        assert_eq!(next_timestamp.wrapping_sub(timestamp), 160);
    }

    #[test]
    fn a_forward_jump_of_49000_is_renumbered_not_forwarded() {
        // At rollover 0 a receiver reads 1000 -> 50000 as an old packet of a rollover that never was.
        let track = guarded();
        track.sent(&rtp(1_000, 160_000, 9));
        let (sequence, _, _) = numbered(&track, &rtp(50_000, 8_000_000, 9));
        assert_eq!(sequence, 1_001);
        let (sequence, _, _) = numbered(&track, &rtp(50_001, 8_000_160, 9));
        assert_eq!(sequence, 1_002);
    }

    #[test]
    fn an_ssrc_reused_after_a_gap_with_a_new_sequence_base_is_renumbered() {
        let track = guarded();
        for sequence in 500..510u16 {
            track.sent(&rtp(sequence, u32::from(sequence) * 160, 9));
        }
        let (sequence, _, ssrc) = numbered(&track, &rtp(61_000, 3, 9));
        assert_eq!((sequence, ssrc), (510, 9));
    }

    #[test]
    fn a_flow_that_does_not_feed_an_srtp_leg_forwards_a_restart_verbatim() {
        let track = EgressTrack::default();
        track.sent(&rtp(30_000, 0, 9));
        assert_eq!(track.sent(&rtp(0, 0, 9)), Admission::Forward);
    }

    #[test]
    fn a_packet_the_sender_refused_leaves_no_mark() {
        let track = EgressTrack::default();
        track.sent(&rtp(100, 0, 9));
        // Admitted, then the sender refused it: not committed.
        assert_eq!(track.admit(&rtp(150, 0, 9)), Admission::Forward);
        assert_eq!(track.admit(&rtp(101, 0, 9)), Admission::Forward);
        track.commit();
        assert_eq!(track.position_of(9).expect("mark").sequence, 101);
    }

    #[test]
    fn eviction_gives_up_the_stream_that_advanced_least_recently() {
        let track = EgressTrack::default();
        for ssrc in 1..=8u32 {
            track.sent(&rtp(10, 0, ssrc));
        }
        // 1 advances, so 2 is now the least recently advanced.
        track.sent(&rtp(11, 0, 1));
        track.sent(&rtp(10, 0, 9));
        assert!(track.position_of(1).is_some(), "recently advanced: kept");
        assert!(
            track.position_of(2).is_none(),
            "least recently advanced: given up"
        );
        assert!(track.position_of(9).is_some());
    }

    /// What a sender has sent, by SSRC: the authority a guarded flow asks when it meets a stream it is
    /// not following.
    #[derive(Default)]
    struct Sender(std::collections::HashMap<u32, u16>);

    impl Sender {
        /// Admit, record in the sender as protected, and commit.
        fn send(&mut self, track: &EgressTrack, packet: &[u8], now: Instant) -> (u16, u32, u32) {
            let known = self.0.clone();
            let admission = track.admit_with(packet, now, |ssrc| known.get(&ssrc).copied());
            let (ssrc, sequence, timestamp) = rtp_header(packet).expect("rtp");
            let numbered = match admission {
                Admission::Forward => (sequence, timestamp, ssrc),
                Admission::Rewrite {
                    sequence,
                    timestamp,
                    ssrc,
                } => (sequence, timestamp, ssrc),
                Admission::Refuse => panic!("refused"),
            };
            let entry = self.0.entry(numbered.2).or_insert(numbered.0);
            if i16::from_ne_bytes(numbered.0.wrapping_sub(*entry).to_ne_bytes()) > 0 {
                *entry = numbered.0;
            }
            track.commit();
            numbered
        }
    }

    #[test]
    fn a_restarted_stream_keeps_its_renumbering_when_more_streams_than_epochs_follow() {
        let (mut sender, track, now) = (Sender::default(), guarded(), Instant::now());
        for sequence in 29_998..=30_000u16 {
            sender.send(&track, &rtp(sequence, u32::from(sequence) * 160, 1), now);
        }
        // SSRC 1 restarts at zero and is renumbered from 30001.
        assert_eq!(sender.send(&track, &rtp(0, 0, 1), now).0, 30_001);
        // Eight more streams follow, each fresh: the oldest epoch used to be the one given up.
        for ssrc in 2..=9u32 {
            sender.send(&track, &rtp(500, 0, ssrc), now);
        }
        assert_eq!(
            sender.send(&track, &rtp(1, 160, 1), now).0,
            30_002,
            "the renumbering of the restarted stream survived"
        );
    }

    #[test]
    fn a_restarted_stream_whose_epoch_was_given_up_carries_on_from_the_senders_own_position() {
        let (mut sender, track, now) = (Sender::default(), guarded(), Instant::now());
        // Nine streams, every one restarted so that every epoch is renumbering.
        for ssrc in 1..=9u32 {
            for sequence in 29_998..=30_000u16 {
                sender.send(&track, &rtp(sequence, u32::from(sequence) * 160, ssrc), now);
            }
            assert_eq!(sender.send(&track, &rtp(0, 0, ssrc), now).0, 30_001);
        }
        // The first one comes back still numbering from its restart: verbatim it would be an index
        // the sender sent long ago.
        let (sequence, _, ssrc) = sender.send(&track, &rtp(1, 160, 1), now);
        assert_eq!((sequence, ssrc), (30_002, 1));
    }

    #[test]
    fn a_packet_the_sender_refused_far_from_where_it_stands_renumbers_the_stream() {
        let (mut sender, track, now) = (Sender::default(), guarded(), Instant::now());
        for sequence in 1_000..=1_010u16 {
            sender.send(&track, &rtp(sequence, u32::from(sequence) * 160, 9), now);
        }
        // The peer's numbering jumps to a place the flow does not place, and the sender refuses it.
        track.admit_with(&rtp(1_300, 0, 9), now, |_| None);
        track.refused(&siphon_rtp_srtp::SrtpError::IndexReused, |ssrc| {
            sender.0.get(&ssrc).copied()
        });
        let (sequence, _, _) = sender.send(&track, &rtp(1_301, 160, 9), now);
        assert_eq!(sequence, 1_011, "from the sender's own position");
    }

    #[test]
    fn a_peer_resuming_below_a_restored_mark_is_heard_at_once_by_an_independent_receiver() {
        use siphon_rtp_srtp::leg::SecureLeg;
        use siphon_rtp_srtp::sdes::SrtpKeyMaterial;
        use siphon_rtp_srtp::SrtpContext;
        let local = SrtpKeyMaterial::from_inline_bytes(&[1; 30]).expect("key");
        let remote = SrtpKeyMaterial::from_inline_bytes(&[2; 30]).expect("key");
        // The leg that sent up to 1000 under SSRC 9, and the standby rebuilt from its checkpoint.
        let mut sent = SecureLeg::new(&local, &remote);
        let mut wire = Vec::new();
        sent.protect(&rtp(1_000, 160_000, 9), &mut wire)
            .expect("sent");
        let mut restored = SecureLeg::new(&local, &remote);
        restored.seed_rollover(&sent.rollover_snapshot());
        let track = guarded();
        let now = Instant::now();
        // The peer resumes at 950 (a call restored behind the stream's high-water mark).
        let packet = rtp(950, 152_000, 9);
        let Admission::Rewrite {
            sequence,
            timestamp,
            ssrc,
        } = track.admit_with(&packet, now, |ssrc| restored.highest_sent(ssrc))
        else {
            panic!("a packet below the restored mark must be renumbered");
        };
        assert_eq!(sequence, 1_001);
        let mut renumbered = packet.clone();
        write_header_fields(&mut renumbered, sequence, timestamp, ssrc);
        restored
            .protect(&renumbered, &mut wire)
            .expect("protects at once");
        track.commit();
        // Anyone holding the key decrypts it: the receiver that saw index 1000 estimates 1001.
        let mut receiver = SrtpContext::from_key_material(&local);
        let mut seen = Vec::new();
        let mut plain = Vec::new();
        let mut earlier = SecureLeg::new(&local, &remote);
        earlier
            .protect(&rtp(1_000, 160_000, 9), &mut seen)
            .expect("sent");
        receiver.unprotect(&seen, &mut plain).expect("index 1000");
        receiver
            .unprotect(&wire, &mut plain)
            .expect("index 1001 decrypts at once");
        assert_eq!(&plain[2..4], &1_001u16.to_be_bytes());
    }

    #[test]
    fn a_repeat_inside_the_send_window_does_not_renumber_the_stream() {
        let (mut sender, track, now) = (Sender::default(), guarded(), Instant::now());
        for sequence in 1_000..=1_010u16 {
            sender.send(&track, &rtp(sequence, u32::from(sequence) * 160, 9), now);
        }
        track.admit_with(&rtp(1_008, 0, 9), now, |_| None);
        track.refused(&siphon_rtp_srtp::SrtpError::IndexReused, |ssrc| {
            sender.0.get(&ssrc).copied()
        });
        let (sequence, _, _) = sender.send(&track, &rtp(1_011, 160, 9), now);
        assert_eq!(
            sequence, 1_011,
            "a duplicate is the send window's to refuse"
        );
    }

    #[test]
    fn a_silence_between_two_consecutive_packets_does_not_become_the_timestamp_step() {
        let (mut sender, track) = (Sender::default(), guarded());
        let start = Instant::now();
        let at = |milliseconds: u64| start + Duration::from_millis(milliseconds);
        for sequence in 100..=105u16 {
            let elapsed = u64::from(sequence - 100) * 20;
            sender.send(
                &track,
                &rtp(sequence, u32::from(sequence) * 160, 9),
                at(elapsed),
            );
        }
        // Ten seconds of suppressed silence between two consecutive sequence numbers.
        let (_, after_silence, _) =
            sender.send(&track, &rtp(106, 106 * 160 + 80_000, 9), at(100 + 10_000));
        // The peer restarts its numbering 20 ms later: the flow moves on by one frame, not by the
        // silence it mistook for one.
        let (_, restarted, _) = sender.send(&track, &rtp(1, 0, 9), at(100 + 10_020));
        assert_eq!(
            restarted.wrapping_sub(after_silence),
            160,
            "one frame after the last packet, not another ten seconds"
        );
    }

    #[test]
    fn writes_the_sequence_and_timestamp_into_the_header() {
        let mut packet = rtp(1, 2, 3);
        write_header_fields(&mut packet, 0xABCD, 0x0102_0304, 0x0A0B_0C0D);
        assert_eq!(&packet[2..8], &[0xAB, 0xCD, 0x01, 0x02, 0x03, 0x04]);
        assert_eq!(&packet[8..12], &0x0A0B_0C0Du32.to_be_bytes());
        let mut short = [0u8; 4];
        write_header_fields(&mut short, 1, 1, 1);
        assert_eq!(short, [0u8; 4]);
    }

    #[test]
    fn the_continuation_timestamp_advances_by_the_elapsed_clock_in_whole_frames() {
        // 8 kHz clock, 20 ms frames of 160 ticks.
        let advance = |elapsed_ms: u64| {
            continuation_timestamp(1000, Duration::from_millis(elapsed_ms), 8000, 160) - 1000
        };
        assert_eq!(advance(0), 160, "never less than one frame");
        assert_eq!(advance(5), 160);
        assert_eq!(advance(20), 160);
        assert_eq!(advance(41), 320, "nearest whole frame");
        assert_eq!(
            advance(1000),
            8000,
            "a second of silence is a second of ticks"
        );
    }

    #[test]
    fn the_continuation_timestamp_wraps_like_an_rtp_timestamp() {
        assert_eq!(
            continuation_timestamp(u32::MAX - 79, Duration::ZERO, 8000, 160),
            80
        );
        assert_eq!(continuation_timestamp(7, Duration::ZERO, 8000, 0), 7);
    }
}
