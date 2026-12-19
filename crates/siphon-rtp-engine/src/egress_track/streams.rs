//! Everything a flow knows of one stream, in one record, and the one table of those records.
//!
//! A flow knows several things of a stream it relays: the last packet it sent of it, how a guarded
//! flow numbers it since its last restart, the offset a hand-over fixed, and the totals its Sender
//! Reports have shown the receiver. The RTCP translation (RFC 3550 §7.1, §7.2) reads all of them
//! together, so they are kept together: one [`Stream`] per source SSRC, in one fixed table
//! ([`StreamTable`]) that gives a stream up **whole**. There is no second table that could still
//! hold part of a stream the first one gave up, so no two views of a stream can disagree.
//!
//! A stream given up while the flow relayed it under other numbers, another SSRC or carried-over
//! counts leaves a [`Tombstone`] in a bounded ring keyed by the same SSRC: whatever names it later is
//! withheld (RFC 3550 §7.2: a translator omits what it cannot translate), until its RTP comes back
//! and it is followed anew, from what the tombstone kept: the last packet sent of it and the totals
//! its reports had shown. When the ring itself overflows, the flow no longer knows which sources it
//! gave up, and says so ([`StreamTable::overflowed`]). Nothing here allocates.

use std::time::{Duration, Instant};

use super::{LastForwarded, StreamPosition};

/// How many streams a flow keeps a record of. A ninth gives up the one whose numbering matters
/// least; [`SecureLeg`](siphon_rtp_srtp::leg::SecureLeg) still refuses any index it has already
/// sent, whatever this forgot.
pub(super) const STREAM_SLOTS: usize = 8;

/// How many given-up streams a flow remembers.
pub(super) const TOMBSTONE_SLOTS: usize = 8;

/// Sender Reports after a restart signal within which a decrease in counts is read as the restart.
pub(super) const RESTART_PATIENCE: u8 = 3;

/// A constant shift of one stream's sequence number and timestamp, fixed by the first packet a flow
/// forwarded of a stream it took over from another owner.
#[derive(Clone, Copy, Debug)]
pub(super) struct Offset {
    pub(super) sequence: u16,
    /// `sequence` over the extended numbering (RFC 3550 §6.4.1), anchored where the flow took the
    /// stream over, so RTCP can return a receiver's cycle count to the sender's: both numberings are
    /// taken to start in cycle 0 at the first packet this offset fixed.
    pub(super) extended_sequence: u32,
    /// The extended position (RFC 3550 §6.4.1) the first packet this offset fixed went out with: the
    /// cycle the previous owner had reached, which a receiver that wrapped meanwhile counts in.
    pub(super) start_extended: u32,
    pub(super) timestamp: u32,
    /// The highest peer sequence number seen, and how far it is past the first one (the base), so a
    /// packet from before the base is told by its wrap-aware distance (RFC 3550 Appendix A.1 style).
    pub(super) peer_high: u16,
    pub(super) high: i64,
}

/// How a guarded flow numbers one incoming stream on the way out.
///
/// A plain source may restart its sequence number under the same SSRC (legal RTP: a re-INVITE to
/// another media server behind a B2BUA) or reuse an SSRC after a long gap. Relayed verbatim onto an
/// SRTP leg that is a stream whose index the leg has already sent, or whose jump no receiver can place
/// in the right rollover (RFC 3711 §3.3.1), and the leg's send window would refuse it for as long as
/// the old indices stay in range: a one-way outage. A translator may renumber a source's stream
/// (RFC 3550 §7.1, §8.2), so on a discontinuity the flow carries on from its own high-water mark.
///
/// Everything here is in the numbering **before** the hand-over [`Offset`] of the same stream is
/// added: the offset is applied on top of it, to the RTP and to the RTCP alike.
#[derive(Clone, Copy)]
pub(super) struct Epoch {
    /// The highest sequence number and its timestamp the peer sent, as the peer numbered it.
    pub(super) peer_high: u16,
    /// `peer_high` over the peer's own cycles, counted from where the flow first saw the stream (or
    /// its last restart) as cycle 0: what `extended_offset` is added to.
    pub(super) peer_extended: u32,
    pub(super) peer_timestamp: u32,
    /// What the flow adds to the peer's numbering, constant until the next discontinuity.
    pub(super) sequence_offset: u16,
    /// `sequence_offset` over the extended numbering (RFC 3550 §6.4.1): what an extended highest
    /// sequence number is moved by, anchored at the flow's own cycle count of `out_extended`.
    pub(super) extended_offset: u32,
    pub(super) timestamp_offset: u32,
    /// The highest position sent in the flow's own numbering, and when it advanced.
    pub(super) out_sequence: u16,
    /// `out_sequence` extended by the cycles of the flow's own numbering.
    pub(super) out_extended: u32,
    /// Whether the cycle of `extended_offset` is known. A stream that comes back after a gap the
    /// flow cannot measure (its record is gone, or the sender stands more than a quarter of the
    /// sequence space from it) may be in any cycle; its low 16 bits are exact but a report returned
    /// with a guessed cycle would be a lie, so what depends on it is withheld (RFC 3550 §7.2) until
    /// a later anchor settles it.
    pub(super) cycle_known: bool,
    /// The stream's numbering restarted (or was rebuilt) and no Sender Report has been seen since
    /// that falls in the new epoch: a delayed report of the old one may still arrive, with a newer NTP
    /// time, so reports are withheld until one does (see `rtcp`).
    pub(super) sr_unconfirmed: bool,
    /// Which numbering this epoch is: it changes whenever the epoch's offsets or cycle do (a restart,
    /// a rebuild, a resync, the cycle settling), so what was decided under one generation is never
    /// applied to another (see `rtcp`).
    pub(super) generation: u32,
    /// Consecutive in-order packets since the cycle became unknown (see `cycle_known`).
    pub(super) settling: u8,
    pub(super) out_timestamp: u32,
    pub(super) out_at: Instant,
    /// The timestamp step of consecutive packets and their arrival spacing, to move a continued
    /// timestamp on by the quiet there has been in whole frames, as a hold does.
    pub(super) step: u32,
    /// Whether `step` was learned from the stream, not guessed: a guessed one may be replaced by any
    /// sane measurement, a learned one only by a plausible change of packetisation.
    pub(super) step_known: bool,
    pub(super) interval: Duration,
    pub(super) arrived: Instant,
}

impl Epoch {
    /// Whether the flow moves this stream's numbering on from its own position: the flow has
    /// renumbered it, so the numbering is not the peer's and cannot be dropped and rebuilt.
    pub(super) fn renumbering(&self) -> bool {
        self.sequence_offset != 0 || self.extended_offset != 0 || self.timestamp_offset != 0
    }
}

/// What a Sender Report said of one source's packet and octet counts, so the receiver of the relayed
/// stream reads counts that never run backwards (RFC 3550 §6.4.1). See `rtcp`.
#[derive(Clone, Copy)]
pub(super) struct SenderCounts {
    /// The NTP timestamp of the newest Sender Report seen: an older one is a reordered or delayed
    /// report and moves nothing (RFC 3550 §6.4.1: the NTP timestamp orders the reports).
    pub(super) newest_ntp: u64,
    /// The packet and octet counts of that report as the source sent them, and the highest total
    /// relayed so far (the base a restarted epoch carries on from).
    pub(super) last_in: (u32, u32),
    pub(super) high_out: (u32, u32),
    /// What is added to the source's counts: the total it had relayed when it restarted them.
    pub(super) base: (u32, u32),
    /// The source's numbering restarted since the last report, so a count below the last one is a
    /// restart rather than a reordered report.
    pub(super) restarted: bool,
    /// How many more newer reports may arrive without the counts decreasing before `restarted` lapses:
    /// a restarted source can send a report that still shows the old, higher counts first.
    pub(super) patience: u8,
}

impl SenderCounts {
    /// The source's numbering restarted: its next Sender Report may restart its counts too, which
    /// the receiver must not see as the counts running backwards.
    pub(super) fn note_restart(&mut self) {
        self.restarted = true;
        self.patience = RESTART_PATIENCE;
    }
}

/// The totals the Sender Reports of a flow's streams had shown their receiver, each under the SSRC
/// the receiver reads it by. A stream that changes owner under the same SSRC (a hold, a release, a
/// new key) is one stream to its receiver, and its counts are cumulative for as long as that SSRC
/// is sent (RFC 3550 §6.4.1), so they go with it beside its RTP position
/// ([`EgressTrack::sender_totals`](super::EgressTrack::sender_totals)).
///
/// Boxed, and absent when there is nothing to hand on: it rides in messages that are moved by
/// value, and is read per report, never per RTP packet.
#[derive(Clone, Default)]
pub struct SenderTotals {
    pub(super) handed: Option<Box<Handed>>,
}

impl SenderTotals {
    /// These totals, for an owner that has not watched the streams since they were taken (the
    /// flow a hold is released to, the flow of a new key): a source may have started its counts
    /// again meanwhile, so the next report of each is read as one after a restart and held to what
    /// the receiver read either way (RFC 3550 §6.4.1).
    #[must_use]
    pub fn before_a_restart(mut self) -> Self {
        if let Some(handed) = self.handed.as_deref_mut() {
            let live = handed.live.iter_mut().flatten().map(|entry| &mut entry.1);
            let given_up = handed
                .given_up
                .iter_mut()
                .flatten()
                .map(|entry| &mut entry.1);
            for counts in live.chain(given_up).flatten() {
                counts.note_restart();
            }
        }
        self
    }
}

/// What a flow hands on of its streams' counts.
#[derive(Clone, Copy, Default)]
pub(super) struct Handed {
    /// The streams the flow had a record of: the SSRC the receiver reads each by, its counts, and
    /// whether the flow could not place its reports ([`Stream::lost`]).
    pub(super) live: [Option<(u32, Option<SenderCounts>, bool)>; STREAM_SLOTS],
    /// The streams it had given up: the receiver still holds their totals, and a stream that
    /// returns to the next owner is held to them (or stays unplaceable, the `bool`).
    given_up: [Option<(u32, Option<SenderCounts>, bool)>; TOMBSTONE_SLOTS],
    /// The flow had lost count of what it gave up ([`StreamTable::overflowed`]): so has whoever
    /// takes its streams over.
    overflowed: bool,
}

#[cfg(test)]
impl SenderTotals {
    /// The SSRCs the totals are of.
    pub(crate) fn streams_named(&self) -> Vec<u32> {
        self.handed
            .iter()
            .flat_map(|handed| handed.live.iter().flatten())
            .filter_map(|(ssrc, counts, _)| counts.map(|_| *ssrc))
            .collect()
    }
}

/// Everything one flow knows of one stream, keyed by the SSRC its source sends it under.
#[derive(Clone, Copy)]
pub(super) struct Stream {
    pub(super) ssrc: u32,
    /// The high-water mark of what the flow sent of it, as it went out (under the relayed SSRC, after
    /// every renumbering): a delayed packet must not pull it back. `None` until a packet of it has
    /// actually been sent.
    pub(super) forwarded: Option<LastForwarded>,
    /// How a guarded flow numbers it since its last restart.
    pub(super) epoch: Option<Epoch>,
    /// The peer started a new association (`EgressTrack::forget_incoming`): how it numbers the
    /// stream from here is not known until its next packet, which is followed anew. What the flow
    /// already sent stays described by `epoch` and `offset`, so a receiver's report on it is still
    /// translated by them; what the source says of itself (a Sender Report) is withheld.
    pub(super) forgotten: bool,
    /// The record was made after the flow had lost count of what it gave up
    /// ([`StreamTable::overflowed`]) and no tombstone came back with it: the flow may have carried
    /// this stream before, under numbers and with totals it no longer has. The cycle the receiver
    /// counts it in and the totals its reports had shown cannot be told, now or after any run of
    /// packets (the record they would be told from began at the return), so what depends on either
    /// is withheld for as long as the flow lives (RFC 3550 §7.2).
    pub(super) lost: bool,
    /// The position the previous owner's next packet would have had, until the first RTP packet of
    /// this SSRC spends it: a packet of another stream does not.
    pub(super) resume: Option<StreamPosition>,
    /// The offset that first packet fixed, for the rest of the call.
    pub(super) offset: Option<Offset>,
    /// The sender-info counts of its Sender Reports, kept across `EgressTrack::forget_incoming`
    /// because the receiver's stream carries on through it.
    pub(super) counts: Option<SenderCounts>,
    /// When the stream last showed itself, on the table's own counter.
    touched: u64,
}

impl Stream {
    fn new(ssrc: u32) -> Self {
        Self {
            ssrc,
            forwarded: None,
            epoch: None,
            forgotten: false,
            lost: false,
            resume: None,
            offset: None,
            counts: None,
            touched: 0,
        }
    }

    /// Whether the cycle the receiver counts this stream in is known to the flow: a guarded flow
    /// follows it, placed it, and did not make the record after losing count of what it gave up.
    pub(super) fn cycle_known(&self) -> bool {
        !self.lost && self.epoch.is_none_or(|epoch| epoch.cycle_known)
    }

    /// What the hand-over offset adds to the sequence number, the extended sequence number and the
    /// timestamp of this stream: nothing when the flow did not take it over.
    pub(super) fn shift(&self) -> (u16, u32, u32) {
        self.offset.map_or((0, 0, 0), |offset| {
            (offset.sequence, offset.extended_sequence, offset.timestamp)
        })
    }

    /// The extended sequence number and timestamp the flow last sent of this stream under
    /// `out_ssrc`, **in the numbering its epoch counts in**: what went out, less the hand-over
    /// offset. An epoch is placed against this and never against the forwarded record itself, which
    /// is past the continuation: placed against that, the continuation (and any wrap it crossed)
    /// would be counted once in the epoch and again when the offset is added (RFC 3550 A.1).
    pub(super) fn sent_before_shift(&self, out_ssrc: u32) -> Option<(u32, u32)> {
        let last = self
            .forwarded
            .filter(|last| last.position.ssrc == out_ssrc)?;
        let (_, extended, timestamp) = self.shift();
        Some((
            last.position.extended().wrapping_sub(extended),
            last.position.timestamp.wrapping_sub(timestamp),
        ))
    }

    /// The flow continues this stream from a previous owner: its record is never given up, the
    /// offset holds for the rest of the call.
    fn continued(&self) -> bool {
        self.resume.is_some() || self.offset.is_some()
    }

    /// The flow relays it under other numbers than its source's, or cannot tell its cycle.
    fn renumbered(&self) -> bool {
        self.epoch.is_some_and(|epoch| epoch.renumbering()) || !self.cycle_known()
    }

    /// Whether giving this stream up loses something its RTCP depends on: it was relayed under
    /// another SSRC or other numbers, its counts were being carried, its next numbering is not
    /// known yet (`forgotten`) or its cycle never will be (`lost`, inside `renumbered`). A stream
    /// relayed exactly as its source sent it leaves nothing behind: what names it later needs no
    /// translation.
    fn leaves_a_tombstone(&self, masked: bool) -> bool {
        (masked && self.forwarded.is_some())
            || self.renumbered()
            || self.counts.is_some()
            || self.forgotten
    }
}

/// A stream the flow gave up while its RTCP depended on what the record held.
#[derive(Clone, Copy)]
struct Tombstone {
    ssrc: u32,
    /// The last packet the flow sent of it, and the totals its Sender Reports had shown the
    /// receiver: what the receiver still holds of the stream, handed back if its RTP returns so it
    /// is placed against where it stood (RFC 3550 A.1) and its counts carry on (§6.4.1).
    forwarded: Option<LastForwarded>,
    counts: Option<SenderCounts>,
    /// The stream was already one the flow could not place (`Stream::lost`): it still is.
    lost: bool,
}

/// The streams of one flow: one record each, given up whole.
#[derive(Default)]
pub(super) struct StreamTable {
    pub(super) streams: [Option<Stream>; STREAM_SLOTS],
    tombstones: [Option<Tombstone>; TOMBSTONE_SLOTS],
    /// The tombstone overwritten next once the ring is full.
    tombstone_next: usize,
    /// A tombstone was overwritten: a source given up for good may exist, with numbers, a name or
    /// counts the flow no longer has. What the flow does not know is then not provably not one of
    /// them, for as long as the flow lives.
    pub(super) overflowed: bool,
    /// The flow took over the totals of a previous owner's streams ([`Self::adopt`]): it holds the
    /// Sender Reports it relays to them whether or not it follows its streams' numbering.
    pub(super) adopted: bool,
    /// How many records (a stream's, or a tombstone's) were given up to make room for another. Never
    /// silent: it is logged, and what names a given-up stream is withheld and counted.
    pub(super) evictions: u64,
    /// The stream that most recently advanced: the one a successor continues. Never given up.
    pub(super) current: Option<usize>,
    /// Counts what the streams do, to give up the least recently seen.
    tick: u64,
}

impl StreamTable {
    pub(super) fn index_of(&self, ssrc: u32) -> Option<usize> {
        self.streams
            .iter()
            .position(|stream| matches!(stream, Some(stream) if stream.ssrc == ssrc))
    }

    pub(super) fn get(&self, ssrc: u32) -> Option<&Stream> {
        self.streams
            .iter()
            .flatten()
            .find(|stream| stream.ssrc == ssrc)
    }

    pub(super) fn get_mut(&mut self, ssrc: u32) -> Option<&mut Stream> {
        self.streams
            .iter_mut()
            .flatten()
            .find(|stream| stream.ssrc == ssrc)
    }

    /// The stream showed itself: it is the most recently seen.
    pub(super) fn touch(&mut self, index: usize) {
        self.tick += 1;
        if let Some(stream) = self.streams.get_mut(index).and_then(Option::as_mut) {
            stream.touched = self.tick;
        }
    }

    /// The record of the stream `ssrc`, whose RTP the flow carries: the one it has, else a new one,
    /// for which another stream is given up when the table is full (`masked`: the flow renames what
    /// it carries). A stream that was given up and returns gets back what its tombstone kept.
    pub(super) fn claim(&mut self, ssrc: u32, masked: bool) -> usize {
        if let Some(index) = self.index_of(ssrc) {
            return index;
        }
        let mut stream = Stream::new(ssrc);
        // With no tombstone on a flow that has overwritten one, the stream may be one the flow
        // carried and gave up for good: nothing says where the receiver holds it (RFC 3550 §7.2).
        // Decided before room is made for it: a tombstone this very claim overwrites was still
        // there to say the stream was not given up.
        if !self.revive(&mut stream) {
            stream.lost = self.overflowed;
        }
        let index = match self.streams.iter().position(Option::is_none) {
            Some(index) => index,
            None => self.give_up(ssrc, masked),
        };
        self.streams[index] = Some(stream);
        self.touch(index);
        index
    }

    /// The record of the source `ssrc` for the counts of its Sender Reports: the one it has, else a
    /// new one **if there is room**. A report never gives a stream up, and a source the flow gave
    /// up, or may have (the ring overflowed), has counts the flow cannot carry on from: `None`, and
    /// the report is withheld.
    pub(super) fn claim_for_report(&mut self, ssrc: u32) -> Option<usize> {
        if let Some(index) = self.index_of(ssrc) {
            return Some(index);
        }
        if self.overflowed || self.given_up(ssrc) {
            return None;
        }
        let index = self.streams.iter().position(Option::is_none)?;
        self.streams[index] = Some(Stream::new(ssrc));
        self.touch(index);
        Some(index)
    }

    /// Whether the flow gave the stream `ssrc` up and remembers it.
    pub(super) fn given_up(&self, ssrc: u32) -> bool {
        self.tombstones
            .iter()
            .flatten()
            .any(|tombstone| tombstone.ssrc == ssrc)
    }

    /// Whether the flow remembers any stream it gave up.
    pub(super) fn any_given_up(&self) -> bool {
        self.tombstones.iter().any(Option::is_some)
    }

    /// The SSRCs of the streams the flow gave up and remembers.
    pub(super) fn given_up_sources(&self) -> [Option<u32>; TOMBSTONE_SLOTS] {
        let mut sources = [None; TOMBSTONE_SLOTS];
        for (source, tombstone) in sources.iter_mut().zip(&self.tombstones) {
            *source = tombstone.map(|tombstone| tombstone.ssrc);
        }
        sources
    }

    /// Give up the record of one stream for `newcomer` and return its place. The whole record
    /// goes, and with it everything the flow knew of the stream, so nothing of it is left to be read
    /// as if the stream were still carried. The one whose numbering matters least goes first: never
    /// the stream a successor continues or one the flow continues itself, a stream the flow has not
    /// renumbered before one it has, the least recently seen before the others.
    fn give_up(&mut self, newcomer: u32, masked: bool) -> usize {
        let current = self.current;
        let victim = self
            .streams
            .iter()
            .enumerate()
            .filter(|(index, _)| Some(*index) != current)
            .filter_map(|(index, stream)| stream.as_ref().map(|stream| (index, stream)))
            .filter(|(_, stream)| !stream.continued())
            .min_by_key(|(_, stream)| (stream.renumbered(), stream.touched))
            .map(|(index, _)| index)
            // Not reached: at most the continued stream and the current one are kept out of eight.
            .unwrap_or(0);
        if let Some(stream) = self.streams[victim].take() {
            self.evictions += 1;
            tracing::warn!(
                target: "siphon_rtp::media",
                ssrc = newcomer,
                given_up = stream.ssrc,
                "more streams than a flow keeps a record of; the one whose numbering matters least \
                 was given up, whole"
            );
            if stream.leaves_a_tombstone(masked) {
                self.bury(Tombstone {
                    ssrc: stream.ssrc,
                    forwarded: stream.forwarded,
                    counts: stream.counts,
                    lost: stream.lost,
                });
            }
        }
        if self.current == Some(victim) {
            self.current = None;
        }
        victim
    }

    /// Remember a stream that was given up. A full ring loses an older one, and says so.
    fn bury(&mut self, tombstone: Tombstone) {
        let slot = match self.tombstones.iter().position(Option::is_none) {
            Some(slot) => slot,
            None => {
                self.evictions += 1;
                self.overflowed = true;
                let slot = self.tombstone_next;
                self.tombstone_next = (slot + 1) % TOMBSTONE_SLOTS;
                slot
            }
        };
        self.tombstones[slot] = Some(tombstone);
    }

    /// The stream of `stream` is carried again: it is no longer given up, and what its tombstone
    /// kept is handed back. Its source may have restarted its counts meanwhile, so the next report
    /// is read as one after a restart (RFC 3550 §6.4.1: the receiver's totals never run backwards).
    /// How the flow numbered it is gone with the record: it is followed anew from the mark.
    /// Returns whether there was a tombstone.
    fn revive(&mut self, stream: &mut Stream) -> bool {
        let Some(tombstone) = self
            .tombstones
            .iter_mut()
            .find(|slot| matches!(slot, Some(tombstone) if tombstone.ssrc == stream.ssrc))
            .and_then(Option::take)
        else {
            return false;
        };
        stream.forwarded = tombstone.forwarded;
        stream.counts = tombstone.counts;
        stream.lost = tombstone.lost;
        if let Some(counts) = stream.counts.as_mut() {
            counts.note_restart();
        }
        true
    }

    /// What this flow hands on of its streams' counts, each named by the SSRC its receiver reads
    /// (`mask`: what the flow renames them by), or `None` when there is nothing. Every stream it
    /// has a record of is named, counted or not: what the flow could not place stays unplaceable
    /// for the next owner, and when the flow had lost count of what it gave up, the streams it
    /// does not name are the ones nothing is known of.
    pub(super) fn handed(&self, mask: u32) -> Option<Box<Handed>> {
        let mut handed = Handed {
            overflowed: self.overflowed,
            ..Handed::default()
        };
        let live = self
            .streams
            .iter()
            .flatten()
            .map(|stream| (stream.ssrc ^ mask, stream.counts, stream.lost));
        for (slot, entry) in handed.live.iter_mut().zip(live) {
            *slot = Some(entry);
        }
        let given_up = self
            .tombstones
            .iter()
            .flatten()
            .filter(|tombstone| tombstone.counts.is_some() || tombstone.lost)
            .map(|tombstone| (tombstone.ssrc ^ mask, tombstone.counts, tombstone.lost));
        for (slot, entry) in handed.given_up.iter_mut().zip(given_up) {
            *slot = Some(entry);
        }
        let anything = handed.overflowed
            || handed
                .live
                .iter()
                .flatten()
                .any(|(_, counts, lost)| counts.is_some() || *lost)
            || handed.given_up.iter().any(Option::is_some);
        anything.then(|| Box::new(handed))
    }

    /// What a previous owner knew of the stream `ssrc`, taken into what this flow already holds
    /// of it, a record or a tombstone: the counts it has stay, the ones it lacks are taken, and it
    /// is as unplaceable here as it was there. `false` when this flow holds nothing of it.
    fn merge(&mut self, ssrc: u32, counts: Option<SenderCounts>, lost: bool) -> bool {
        let record = self
            .streams
            .iter_mut()
            .flatten()
            .find(|stream| stream.ssrc == ssrc);
        if let Some(stream) = record {
            stream.counts = stream.counts.or(counts);
            stream.lost |= lost;
            return true;
        }
        let tombstone = self
            .tombstones
            .iter_mut()
            .flatten()
            .find(|tombstone| tombstone.ssrc == ssrc);
        if let Some(tombstone) = tombstone {
            tombstone.counts = tombstone.counts.or(counts);
            tombstone.lost |= lost;
            return true;
        }
        false
    }

    /// Carry on from what a previous owner of this flow's streams handed on. What this flow
    /// already holds of a stream, a record or a tombstone, takes what the previous owner knew of
    /// it, whether that owner still carried the stream or had given it up ([`Self::merge`]). A
    /// stream it holds nothing of gets a record; one there is no room for, and every one the
    /// previous owner had given up, is remembered as given up, so its counts come back with its
    /// RTP and a report of it before that is not taken for a first report. When the previous owner
    /// had lost count of what it gave up, a stream this flow has a record of and the hand-over
    /// does not name may be one of those: its reports cannot be placed (RFC 3550 §7.2).
    pub(super) fn adopt(&mut self, handed: &Handed) {
        self.adopted = true;
        for (ssrc, counts, lost) in handed.live.iter().flatten().copied() {
            // Nothing to carry on of a stream the previous owner had shown no totals of, unless it
            // had lost count: then a record says this one was not among what it gave up.
            let nothing = counts.is_none() && !lost;
            if self.merge(ssrc, counts, lost) || (nothing && !handed.overflowed) {
                continue;
            }
            match self.claim_for_report(ssrc) {
                Some(_) => {
                    self.merge(ssrc, counts, lost);
                }
                None if nothing => {}
                None => self.bury(Tombstone {
                    ssrc,
                    forwarded: None,
                    counts,
                    lost,
                }),
            }
        }
        for (ssrc, counts, lost) in handed.given_up.iter().flatten().copied() {
            if !self.merge(ssrc, counts, lost) {
                self.bury(Tombstone {
                    ssrc,
                    forwarded: None,
                    counts,
                    lost,
                });
            }
        }
        if handed.overflowed {
            let named = |ssrc: u32| {
                let live = handed.live.iter().flatten().map(|entry| entry.0);
                let given_up = handed.given_up.iter().flatten().map(|entry| entry.0);
                live.chain(given_up).any(|known| known == ssrc)
            };
            for stream in self.streams.iter_mut().flatten() {
                stream.lost |= !named(stream.ssrc);
            }
            self.overflowed = true;
        }
    }

    /// Set the position the stream `next` names is to resume from, in place of any other: `None`
    /// when no stream is taken over.
    pub(super) fn resume(&mut self, next: Option<StreamPosition>, masked: bool) {
        for stream in self.streams.iter_mut().flatten() {
            stream.resume = None;
        }
        if let Some(next) = next {
            let index = self.claim(next.ssrc, masked);
            if let Some(stream) = self.streams[index].as_mut() {
                stream.resume = Some(next);
            }
        }
    }

    /// The flow sends under fresh SSRCs from here: it continues no previous owner's numbering.
    pub(super) fn forget_continuations(&mut self) {
        for stream in self.streams.iter_mut().flatten() {
            stream.resume = None;
            stream.offset = None;
        }
    }

    /// The first packet of the stream at `index` fixed `offset` for it. A flow continues one stream.
    pub(super) fn fix_offset(&mut self, index: usize, offset: Offset) {
        for stream in self.streams.iter_mut().flatten() {
            stream.offset = None;
        }
        if let Some(stream) = self.streams.get_mut(index).and_then(Option::as_mut) {
            stream.resume = None;
            stream.offset = Some(offset);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forwarded(ssrc: u32) -> Option<LastForwarded> {
        Some(LastForwarded {
            position: StreamPosition {
                ssrc,
                sequence: 1,
                cycles: 0,
                timestamp: 160,
            },
            at: Instant::now(),
        })
    }

    fn counts() -> SenderCounts {
        SenderCounts {
            newest_ntp: 1,
            last_in: (10, 1_600),
            high_out: (10, 1_600),
            base: (0, 0),
            restarted: false,
            patience: 0,
        }
    }

    #[test]
    fn a_claimed_stream_keeps_its_place_and_a_ninth_gives_up_the_least_recently_seen() {
        let mut table = StreamTable::default();
        for ssrc in 1..=8u32 {
            let index = table.claim(ssrc, false);
            assert_eq!(table.claim(ssrc, false), index, "one record per stream");
        }
        assert!(table.streams.iter().all(Option::is_some));
        assert_eq!(table.evictions, 0);
        // 1 shows itself again, so 2 is the least recently seen.
        table.touch(table.index_of(1).expect("kept"));
        table.claim(9, false);
        assert!(table.index_of(2).is_none());
        assert!(table.index_of(1).is_some() && table.index_of(9).is_some());
        assert_eq!(table.evictions, 1);
    }

    #[test]
    fn a_stream_relayed_as_it_is_leaves_no_tombstone_and_one_with_state_does() {
        let mut table = StreamTable::default();
        for ssrc in 1..=8u32 {
            table.claim(ssrc, false);
        }
        // 1 is the least recently seen and holds nothing its RTCP depends on.
        table.claim(9, false);
        assert!(!table.given_up(1) && !table.any_given_up());
        // 2 has counts: giving it up is remembered.
        table.get_mut(2).expect("kept").counts = Some(counts());
        table.claim(10, false);
        assert!(table.given_up(2));
        assert_eq!(table.given_up_sources().iter().flatten().count(), 1);
        // A flow that renames what it carries remembers every stream it sent.
        table.get_mut(3).expect("kept").forwarded = forwarded(3);
        table.claim(11, true);
        assert!(table.given_up(3));
        // And a stream whose next numbering is not known yet is still not known once given up.
        table.get_mut(4).expect("kept").forgotten = true;
        table.claim(12, false);
        assert!(table.given_up(4));
    }

    #[test]
    fn the_whole_record_goes_and_a_returning_stream_gets_its_mark_and_counts_back() {
        let mut table = StreamTable::default();
        for ssrc in 1..=8u32 {
            table.claim(ssrc, false);
        }
        let first = table.get_mut(1).expect("kept");
        first.counts = Some(counts());
        first.forwarded = forwarded(1);
        first.forgotten = true;
        first.resume = None;
        table.claim(9, false);
        assert!(table.get(1).is_none() && table.given_up(1));
        // A report of it cannot make a record again: its counts are the tombstone's.
        assert_eq!(table.claim_for_report(1), None);
        let index = table.claim(1, false);
        let returned = table.streams[index].expect("claimed");
        assert!(!table.given_up(1), "carried again");
        assert!(
            returned.epoch.is_none() && !returned.forgotten,
            "how it was numbered is gone: it is followed anew"
        );
        assert_eq!(
            returned.forwarded.expect("handed back").position.sequence,
            1,
            "from where the flow last sent it"
        );
        let counts = returned.counts.expect("handed back");
        assert_eq!(counts.high_out, (10, 1_600));
        assert!(counts.restarted && counts.patience == RESTART_PATIENCE);
    }

    #[test]
    fn the_current_and_a_continued_stream_are_never_given_up() {
        let mut table = StreamTable::default();
        table.resume(
            Some(StreamPosition {
                ssrc: 1,
                sequence: 9,
                cycles: 0,
                timestamp: 0,
            }),
            false,
        );
        for ssrc in 2..=8u32 {
            table.claim(ssrc, false);
        }
        table.current = table.index_of(2);
        table.claim(9, false);
        assert!(table.index_of(1).is_some(), "continued");
        assert!(table.index_of(2).is_some(), "current");
        assert!(table.index_of(3).is_none());
        // The offset the first packet fixes keeps it for the rest of the call.
        let index = table.index_of(1).expect("kept");
        table.fix_offset(
            index,
            Offset {
                sequence: 1,
                extended_sequence: 1,
                start_extended: 9,
                timestamp: 0,
                peer_high: 8,
                high: 0,
            },
        );
        assert!(table.streams[index].expect("kept").resume.is_none());
        for ssrc in 10..=30u32 {
            table.claim(ssrc, false);
        }
        assert!(table.index_of(1).is_some());
        table.forget_continuations();
        assert!(table.get(1).expect("kept").offset.is_none());
    }

    #[test]
    fn a_report_takes_a_free_record_and_never_gives_a_stream_up() {
        let mut table = StreamTable::default();
        for ssrc in 1..=7u32 {
            table.claim(ssrc, false);
        }
        let index = table.claim_for_report(20).expect("room for one");
        assert_eq!(table.claim_for_report(20), Some(index));
        assert_eq!(table.claim_for_report(21), None, "full: withheld");
        assert_eq!(table.evictions, 0);
    }

    #[test]
    fn a_full_ring_of_tombstones_loses_one_and_says_so() {
        let mut table = StreamTable::default();
        // Every stream has counts, so every one given up is remembered.
        for ssrc in 1..=17u32 {
            let index = table.claim(ssrc, false);
            table.streams[index].as_mut().expect("claimed").counts = Some(counts());
        }
        // Nine were given up: eight are remembered, the first is lost.
        assert!(table.overflowed);
        assert!(!table.given_up(1));
        for ssrc in 2..=9u32 {
            assert!(table.given_up(ssrc));
        }
        assert_eq!(table.evictions, 10, "nine streams and one tombstone");
        // Nothing the flow does not know can be given a record for its reports any more.
        assert_eq!(table.claim_for_report(99), None);
    }

    #[test]
    fn a_stream_claimed_with_no_tombstone_after_one_was_overwritten_is_lost_for_good() {
        let mut table = StreamTable::default();
        // Seventeen streams with counts: the claim of the seventeenth overwrites the tombstone of
        // the first. Until then every stream without a tombstone was provably a new one.
        for ssrc in 1..=17u32 {
            let index = table.claim(ssrc, false);
            let stream = table.streams[index].as_mut().expect("claimed");
            assert!(!stream.lost, "nothing was lost before this claim");
            stream.counts = Some(counts());
        }
        assert!(table.overflowed && !table.given_up(1));
        // One the flow still remembers comes back as itself.
        let index = table.claim(5, false);
        assert!(!table.streams[index].expect("claimed").lost);
        // The first has no tombstone any more, and neither has a stream never seen: the flow
        // cannot tell them apart, and can place neither (RFC 3550 §7.2).
        for ssrc in [1u32, 99] {
            let index = table.claim(ssrc, false);
            let stream = table.streams[index].expect("claimed");
            assert!(stream.lost && !stream.cycle_known());
        }
        // Given up and back again, it is still not placed.
        for ssrc in 200..=207u32 {
            table.claim(ssrc, false);
        }
        assert!(table.index_of(99).is_none() && table.given_up(99));
        let index = table.claim(99, false);
        assert!(table.streams[index].expect("claimed").lost);
    }

    #[test]
    fn what_went_out_is_read_in_the_epochs_numbering_less_the_hand_over_offset() {
        let mut stream = Stream::new(7);
        stream.forwarded = Some(LastForwarded {
            position: StreamPosition {
                ssrc: 7,
                sequence: 464,
                cycles: 1,
                timestamp: 480_000,
            },
            at: Instant::now(),
        });
        assert_eq!(stream.sent_before_shift(7), Some((66_000, 480_000)));
        assert_eq!(stream.sent_before_shift(8), None, "under another SSRC");
        stream.offset = Some(Offset {
            sequence: 64_000,
            extended_sequence: 64_000,
            start_extended: 65_000,
            timestamp: 160_000,
            peer_high: 2_000,
            high: 1_000,
        });
        assert_eq!(stream.shift(), (64_000, 64_000, 160_000));
        assert_eq!(stream.sent_before_shift(7), Some((2_000, 320_000)));
    }
}
