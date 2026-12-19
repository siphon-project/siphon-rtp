//! The RTCP a renumbering flow relays, translated to match the RTP it renumbers (RFC 3550 §7.1).
//!
//! [`EgressTrack`] already owns the whole renumbering of a flow: the SSRC mask a flow that lost its
//! stream's position sends under, the offset a hand-over from the decoding actor fixed, and the
//! per-stream epochs a guarded flow moves on at every restart of a peer's numbering. This module
//! reads **those same numbers** as a [`StreamMap`], so the RTCP describing a stream is translated by
//! exactly what the RTP of that stream got, at the same epoch: a Sender Report's RTP timestamp, a
//! receiver's report blocks and a NACK's packet ids all name the packets that were really sent.
//!
//! Everything the flow knows of a stream is one record of one table (`streams`), given up whole, so
//! what is read here of a stream is either all of it or a tombstone: never a mapping built from
//! what one table kept of a stream another table gave up.
//!
//! A packet travels from one party to the other, so two tracks are involved: the one of the flow that
//! relays it (the stream its sender sends) and the one of the flow going the other way (the stream
//! it reports on). See [`siphon_rtp_media::rtcp_translate`].

use siphon_rtp_media::rtcp::packet_type;
use std::sync::atomic::Ordering;
use std::time::Instant;

use siphon_rtp_media::rtcp_translate::{
    translate_compound, validate, Reference, StreamMap, StreamMapping, Translation,
};

use super::streams::{SenderCounts, SenderTotals, Stream, STREAM_SLOTS, TOMBSTONE_SLOTS};
use super::{EgressTrack, TrackState};

/// How many Sender Reports of one compound are decided: a compound has one per reporting source
/// (RFC 3550 §6.1), and a flow keeps a record of that many sources. A compound with more is beyond
/// what the flow can decide and is withheld whole (RFC 3550 §7.2), never relayed as its sources
/// counted it.
const REPORT_SLOTS: usize = STREAM_SLOTS;

/// What a Sender Report's counts become as relayed (see [`TrackState::map`]).
#[derive(Clone, Copy)]
struct RelayedCounts {
    ssrc: u32,
    ntp_timestamp: u64,
    rtp_timestamp: u32,
    sent: (u32, u32),
    /// The generation of the stream's epoch this report was decided under (`None`: it had none), so
    /// that what was decided for one numbering is never confirmed for another that replaced it.
    generation: Option<u32>,
    /// `None`: the report cannot be placed (the flow has no record of its source and no room for
    /// one, it is not newer, or it is of an epoch the flow cannot tell), so the compound is withheld.
    relayed: Option<(u32, u32)>,
}

/// The counts each of a flow's records holds, by source SSRC, copied to settle a compound's Sender
/// Reports against: a source the compound is the first to report takes a place still free.
type WorkingCounts = [Option<(u32, Option<SenderCounts>)>; STREAM_SLOTS];

/// The flow sent RTP of the stream, under the SSRC it sends it as now.
const FORWARDED: u8 = 1;
/// The stream is taken over from a previous owner and its first packet has not fixed how yet.
const PENDING: u8 = 1 << 1;
/// The cycle of the stream's extended numbering is not known.
const UNSETTLED: u8 = 1 << 2;
/// The peer's numbering was forgotten and no packet of the stream has been followed since.
const FORGOTTEN: u8 = 1 << 3;
/// A guarded flow follows the stream's RTP (it has admitted a packet of it).
const FOLLOWED: u8 = 1 << 4;

/// One stream's record as the translation reads it: the whole renumbering the RTP path applies,
/// the guarded flow's epoch and the hand-over offset on top of it already added up.
#[derive(Clone, Copy)]
struct StreamView {
    ssrc: u32,
    flags: u8,
    sequence_offset: u16,
    extended_offset: u32,
    timestamp_offset: u32,
}

impl StreamView {
    fn of(stream: &Stream, mask: u32) -> Self {
        let mut flags = 0;
        let (mut sequence_offset, mut extended_offset, mut timestamp_offset) = (0u16, 0u32, 0u32);
        if stream
            .forwarded
            .is_some_and(|last| last.position.ssrc == stream.ssrc ^ mask)
        {
            flags |= FORWARDED;
        }
        if stream.resume.is_some() {
            flags |= PENDING;
        }
        if stream.forgotten {
            flags |= FORGOTTEN;
        }
        // The guarded flow's own renumbering of this stream, from its restarts (`remap`).
        if let Some(epoch) = stream.epoch {
            flags |= FOLLOWED;
            // Its cycle is not known, or never will be (`Stream::lost`). Read only where the flow
            // follows the stream's numbering: a flow that is not guarded moves no sequence number,
            // timestamp or count (all it can do is rename, by one mask for every stream), so a
            // stream it has no tombstone of has nothing it could translate wrongly.
            if !stream.cycle_known() {
                flags |= UNSETTLED;
            }
            sequence_offset = epoch.sequence_offset;
            extended_offset = epoch.extended_offset;
            timestamp_offset = epoch.timestamp_offset;
        }
        // Then the offset a hand-over fixed, applied on top of that, as the RTP path applies it. A
        // flow that sends under a fresh SSRC holds none (`StreamTable::forget_continuations`).
        let (sequence, extended, timestamp) = stream.shift();
        Self {
            ssrc: stream.ssrc,
            flags,
            sequence_offset: sequence_offset.wrapping_add(sequence),
            extended_offset: extended_offset.wrapping_add(extended),
            timestamp_offset: timestamp_offset.wrapping_add(timestamp),
        }
    }

    fn is(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

/// A copy of what [`EgressTrack`] renumbers, taken under **one** lock of the track's state, so the
/// RTCP of a whole compound (a 31-block report names 31 streams) is translated from it without
/// touching the lock the RTP admission of the same flow contends for. Fixed size, so taking it
/// allocates nothing. It is a [`StreamMap`], reading the same numbers `EgressTrack::admit_with`
/// applies, step for step, so RTCP follows the RTP.
#[derive(Clone, Copy)]
pub struct TrackMap {
    /// Whether the flow renumbers anything (a map is also taken of a guarded flow with Sender
    /// Reports to record, and of a flow that renumbers nothing, for the claim it makes on SSRCs).
    renumbers: bool,
    /// What every SSRC the flow forwards is XORed with: zero when it renames nothing.
    mask: u32,
    /// The flow's streams, one view per record: all the flow knows of a stream is in its one view.
    streams: [Option<StreamView>; STREAM_SLOTS],
    /// The streams the flow gave up and remembers.
    given_up: [Option<u32>; TOMBSTONE_SLOTS],
    /// The flow gave up more streams than it remembers: one it does not know now may be one of them.
    overflowed: bool,
    relayed_counts: [Option<RelayedCounts>; REPORT_SLOTS],
    /// Whether this flow records Sender Reports (it is guarded, or it adopted totals): a report it
    /// has no decision for then was beyond what it keeps, not one it need not translate.
    counting: bool,
}

/// Which way a compound that names a stream travels, relative to the stream.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Naming {
    /// With the stream: its own source speaks of it (sender info, SDES, BYE, a feedback's sender).
    Source,
    /// Against it: its receiver reports on what it was sent (a report block, a feedback's target).
    Receiver,
}

impl TrackMap {
    /// What the flow knows of the stream its source sends as `source`, for a compound that names
    /// it travelling `naming` way. One decision from one record, for every field of both directions:
    ///
    /// - a stream whose record the flow gave up is [`Reference::Missing`], and so is one it may have
    ///   given up (the ring of tombstones overflowed) wherever passing it on could show a number or
    ///   a name the other side never saw: RFC 3550 §7.2, a translator omits what it cannot translate;
    /// - a stream whose cycle is not known, or whose first packet after a hand-over or a new
    ///   association has not fixed its numbering, is withheld for every field that needs the numbers;
    /// - otherwise the mapping is exactly what the RTP got (RFC 3550 §7.1).
    fn reference(&self, source: u32, naming: Naming) -> Reference {
        let Some(view) = self
            .streams
            .iter()
            .flatten()
            .find(|view| view.ssrc == source)
        else {
            return self.unrecorded(source, naming);
        };
        if view.is(UNSETTLED) {
            return Reference::Unsettled;
        }
        if view.is(PENDING) {
            return Reference::Pending;
        }
        let masked = self.mask != 0;
        // What the source says of itself after the peer's numbering was forgotten is in a numbering
        // the flow has not seen a packet of: its sequence numbers and timestamps are not known
        // (RFC 3550 §7.2), and on a flow that renames it not even the unnumbered fields are relayed
        // (the variant that passes those leaves the SSRC as it is). What its receiver reports is
        // about what was sent, which the record still describes.
        if naming == Naming::Source && view.is(FORGOTTEN) {
            return if masked {
                Reference::Unsettled
            } else {
                Reference::Pending
            };
        }
        if masked && !view.is(FORWARDED) {
            // The mask applies to every SSRC the flow forwards, and only to those. A stream the
            // flow follows but has sent nothing of yet has no relayed name the receiver knows and
            // will get one with its first packet: until then nothing naming it is certain. A source
            // the flow only has reports of (another flow's stream of the same leg, a bundled video
            // this flow does not carry) is not this flow's to rename.
            return if view.is(FOLLOWED) {
                Reference::Unsettled
            } else {
                self.unrecorded(source, naming)
            };
        }
        if masked
            || view.sequence_offset != 0
            || view.extended_offset != 0
            || view.timestamp_offset != 0
        {
            Reference::Mapped(StreamMapping {
                source_ssrc: source,
                relayed_ssrc: source ^ self.mask,
                sequence_offset: view.sequence_offset,
                extended_sequence_offset: view.extended_offset,
                timestamp_offset: view.timestamp_offset,
            })
        } else if view.is(FORWARDED) {
            Reference::Owned
        } else {
            Reference::Unknown
        }
    }

    /// What the flow can say of a source it carries no stream of.
    fn unrecorded(&self, source: u32, naming: Naming) -> Reference {
        let masked = self.mask != 0;
        if self.given_up.iter().flatten().any(|&known| known == source) {
            // Given up while it was relayed under another name, other numbers or carried counts:
            // passed on as it is, it would name what the other side never saw.
            return Reference::Missing;
        }
        match naming {
            // A flow that renames what it carries and has lost count of what it gave up cannot say
            // whether an identity it does not know was one of those: sent on, it would name a
            // source the receiver only ever saw under its relayed name, and leak the original SSRC.
            // On a flow that renames nothing an identity is the source's own, and passes.
            Naming::Source if masked && self.overflowed => Reference::Missing,
            // The receiver was never shown a stream by that name from a flow that renames (it was
            // given up, or is another flow's), and a flow that has lost count of what it gave up
            // cannot say the stream was not one it renumbered.
            Naming::Receiver if masked || self.overflowed => Reference::Missing,
            _ => Reference::Unknown,
        }
    }
}

impl StreamMap for TrackMap {
    fn by_source(&self, ssrc: u32) -> Option<StreamMapping> {
        match self.source_reference(ssrc) {
            Reference::Mapped(mapping) => Some(mapping),
            _ => None,
        }
    }

    fn by_relayed(&self, ssrc: u32) -> Option<StreamMapping> {
        match self.relayed_reference(ssrc) {
            Reference::Mapped(mapping) => Some(mapping),
            _ => None,
        }
    }

    /// What the counts of a Sender Report this map was taken for become (see [`TrackState::map`],
    /// which settled them under the same lock). A report the map has no decision for on a flow that
    /// records them was beyond what it decides: withheld (RFC 3550 §7.2).
    ///
    /// The decision is the one made for **this occurrence**, the `occurrence`th Sender Report of
    /// the compound, as they were settled one after the other. Never one found by what the report
    /// says: a compound can repeat a report octet for octet, and the repeat was decided as a
    /// repeat (it is not newer than what came before it, RFC 3550 §6.4.1), or not at all.
    fn sender_counts(
        &self,
        occurrence: usize,
        source_ssrc: u32,
        ntp_timestamp: u64,
        rtp_timestamp: u32,
        packet_count: u32,
        octet_count: u32,
    ) -> Option<(u32, u32)> {
        let recorded = self
            .relayed_counts
            .get(occurrence)
            .and_then(Option::as_ref)
            .filter(|counts| {
                counts.ssrc == source_ssrc
                    && counts.ntp_timestamp == ntp_timestamp
                    && counts.rtp_timestamp == rtp_timestamp
                    && counts.sent == (packet_count, octet_count)
            });
        match recorded {
            Some(counts) => counts.relayed,
            None if self.counting => None,
            None => Some((packet_count, octet_count)),
        }
    }

    /// Until the first packet of a stream the flow took over fixes its offset, nothing says how the
    /// RTP will be numbered (RFC 3550 §7.2: what depends on it is withheld, not guessed). Only
    /// that: the SSRC is the sender's, so anything that names it and no sequence number or timestamp
    /// is translated as usual.
    fn pending(&self, ssrc: u32) -> bool {
        self.streams
            .iter()
            .flatten()
            .any(|view| view.ssrc == ssrc && view.is(PENDING))
    }

    fn source_reference(&self, ssrc: u32) -> Reference {
        self.reference(ssrc, Naming::Source)
    }

    /// What the flow knows of a stream the receiver sees as `ssrc`: the stream its source sends as
    /// `ssrc` less the mask, read from the same record as [`Self::source_reference`].
    fn relayed_reference(&self, ssrc: u32) -> Reference {
        self.reference(ssrc ^ self.mask, Naming::Receiver)
    }
}

impl TrackState {
    /// Whether any stream of this flow is relayed under other numbers than the sender's, or will be
    /// once its first packet fixes how (RTCP before that cannot be translated and is refused), or
    /// was when the flow gave it up.
    ///
    /// Counts that are carried on from a base are not numbers of that kind: they rewrite the
    /// Sender Report that shows them ([`Self::map`] finds it when it settles the compound) and
    /// nothing else, so a flow whose only change is a base still passes every other compound, with
    /// its extended reports and feedback, as it is.
    fn renumbers(&self) -> bool {
        self.fresh_mask.is_some()
            || self.table.overflowed
            || self.table.any_given_up()
            || self.table.streams.iter().flatten().any(|stream| {
                stream.resume.is_some()
                    || stream.shift() != (0, 0, 0)
                    || stream
                        .epoch
                        .is_some_and(|epoch| !epoch.cycle_known || epoch.renumbering())
            })
    }

    /// Whether this flow records the Sender Reports it relays and holds them to its totals: one
    /// that is guarded (a restart of a source it follows may restart the counts), and one that
    /// adopted the totals of a stream from a previous owner, guarded or not (the receiver read
    /// them under the SSRC this flow still sends, RFC 3550 §6.4.1).
    fn counts_reports(&self) -> bool {
        self.guarded || self.table.adopted
    }

    /// Settle one Sender Report's counts on the flow's own record of `source_ssrc` (a diagnostic and
    /// test path: the packet path settles a copy and commits it once the compound has left).
    fn relay_counts(
        &mut self,
        source_ssrc: u32,
        ntp_timestamp: u64,
        packet_count: u32,
        octet_count: u32,
    ) -> Option<(u32, u32)> {
        let index = self.table.claim_for_report(source_ssrc)?;
        self.table.touch(index);
        let stream = self.table.streams[index].as_mut()?;
        settle_counts(&mut stream.counts, ntp_timestamp, packet_count, octet_count)
    }

    /// The map of this state, or `None` when the flow renumbers nothing and there is nothing else to
    /// record or claim (it would map nothing, so it is not even copied; `force` asks for the map
    /// anyway, for the claim a flow that carries a stream unrenumbered makes on its SSRC). The
    /// Sender Reports of `report` (an RTCP compound this flow is about to relay) are settled against a
    /// **copy** of the counts, on every guarded flow whether or not it renumbers yet, so the totals a
    /// source had sent before its first restart are known when the restart comes: the state itself
    /// moves only when the compound is sent ([`EgressTrack::commit_report`]).
    fn map(
        &self,
        report: Option<&[u8]>,
        now: impl Fn() -> Instant,
        force: bool,
    ) -> Option<TrackMap> {
        // The common flow, one that renumbers nothing and records nothing, is told before anything
        // is copied or settled: it costs the lock and this scan.
        let mut renumbers = self.renumbers();
        let counting = self.counts_reports();
        if !renumbers && !force && !counting {
            return None;
        }
        let mut relayed_counts = [None; REPORT_SLOTS];
        if let Some(report) = report.filter(|_| counting) {
            if validate(report).is_ok() {
                // More reports than are decided here leave the compound undecided: it is
                // translated, never passed as one that needs nothing, and the report without a
                // decision withholds it (RFC 3550 §7.2).
                renumbers |= self.settle_reports(report, &mut relayed_counts, &now);
            } else {
                // A compound that is refused (RFC 3550 §6.1 shape) records nothing, and its Sender
                // Reports are not read. While a stream's next numbering is not known, one of them
                // could be that stream's: the compound takes the path that refuses it, not the
                // path of a flow with nothing to decide. So does it while a source's counts are
                // carried on from a base, or may be about to restart: an unread report of that
                // source would show them raw.
                renumbers |= self.table.streams.iter().flatten().any(|stream| {
                    stream.forgotten
                        || stream
                            .counts
                            .is_some_and(|counts| counts.base != (0, 0) || counts.restarted)
                });
            }
        }
        // Settling the counts may have moved one (a restart base) or refused one (it cannot be
        // placed): the compound is then translated, not passed as it is, and the counts it shows are
        // the ones committed.
        renumbers |= relayed_counts
            .iter()
            .flatten()
            .any(|entry| entry.relayed != Some(entry.sent));
        if !renumbers && !force && relayed_counts[0].is_none() {
            return None;
        }
        let mask = self.fresh_mask.unwrap_or(0);
        let mut streams = [None; STREAM_SLOTS];
        for (view, stream) in streams.iter_mut().zip(&self.table.streams) {
            *view = stream.as_ref().map(|stream| StreamView::of(stream, mask));
        }
        Some(TrackMap {
            renumbers,
            mask,
            streams,
            given_up: self.table.given_up_sources(),
            overflowed: self.table.overflowed,
            relayed_counts,
            counting,
        })
    }

    /// Decide what the counts of each Sender Report of `report` become, into `decisions`, against a
    /// copy of the counts each stream's record holds (two reports of one source in a compound are
    /// settled one after the other). Returns `true` when the compound has more Sender Reports than
    /// `decisions` holds: the rest have no decision.
    ///
    /// A report of a source the flow has no record of takes one of the records still free, as it
    /// will when the compound is committed; with none free, or when the flow gave the source up or
    /// may have, its counts cannot be carried on from anything and it is withheld.
    fn settle_reports(
        &self,
        report: &[u8],
        decisions: &mut [Option<RelayedCounts>; REPORT_SLOTS],
        now: &impl Fn() -> Instant,
    ) -> bool {
        // Copied only when the compound has a Sender Report at all.
        let mut copied: Option<WorkingCounts> = None;
        let mut entries = decisions.iter_mut();
        for (ssrc, ntp_timestamp, rtp_timestamp, packets, octets) in sender_reports(report) {
            let Some(entry) = entries.next() else {
                return true;
            };
            let work = copied.get_or_insert_with(|| {
                let mut work = [None; STREAM_SLOTS];
                for (entry, stream) in work.iter_mut().zip(&self.table.streams) {
                    *entry = stream.as_ref().map(|stream| (stream.ssrc, stream.counts));
                }
                work
            });
            let stream = self.table.get(ssrc);
            let epoch = stream.and_then(|stream| stream.epoch);
            let slot = work
                .iter()
                .position(|entry| matches!(entry, Some((known, _)) if *known == ssrc))
                .or_else(|| {
                    // No record: one of the free ones, unless the source was given up (its counts
                    // went with it) or may have been.
                    let free = !self.table.overflowed && !self.table.given_up(ssrc);
                    let slot = work.iter().position(Option::is_none).filter(|_| free)?;
                    work[slot] = Some((ssrc, None));
                    Some(slot)
                });
            let relayed = slot
                .filter(|_| {
                    self.report_is_of_the_current_epoch(stream, ntp_timestamp, rtp_timestamp, now)
                })
                .and_then(|slot| work[slot].as_mut())
                .and_then(|(_, counts)| settle_counts(counts, ntp_timestamp, packets, octets));
            *entry = Some(RelayedCounts {
                ssrc,
                ntp_timestamp,
                rtp_timestamp,
                sent: (packets, octets),
                generation: epoch.map(|epoch| epoch.generation),
                relayed,
            });
        }
        false
    }

    /// Whether a Sender Report with this RTP timestamp can be told to be of the current epoch of its
    /// source's stream (`stream`: the flow's record of it, if it has one). After a restart of the
    /// stream's numbering a newer NTP time alone does not say so: a delayed report of the old epoch
    /// can be newer than the last one seen. Until a report falls where the new epoch's RTP now stands
    /// (the latest RTP timestamp it was seen at, moved on by the wall-clock time since at the
    /// stream's rate, within a generous margin) the reports of the source are withheld; a stream that
    /// has not restarted is never in doubt.
    ///
    /// A report with a zero NTP time (a sender without a wallclock, RFC 3550 §6.4.1) cannot be
    /// ordered by it at all, so that check is its only placement, whether or not the stream
    /// restarted: it must fall where the epoch's RTP stands. A stream that never restarted has no
    /// epoch to check against and no offset to confuse, so its report is placed by arrival.
    ///
    /// A stream whose incoming numbering was forgotten (the peer's new association) has no current
    /// epoch until its next packet: no report of it can be placed, in the old numbering or the new.
    fn report_is_of_the_current_epoch(
        &self,
        stream: Option<&Stream>,
        ntp_timestamp: u64,
        rtp_timestamp: u32,
        now: impl FnOnce() -> Instant,
    ) -> bool {
        // Nor can one of a stream the flow may have carried before and has no record of: the
        // totals its reports had shown the receiver are lost, and a first report could run them
        // backwards (RFC 3550 §6.4.1, §7.2).
        if stream.is_some_and(|stream| stream.forgotten || stream.lost) {
            return false;
        }
        // No epoch to place it in: the stream never restarted, or the flow follows no numbering
        // (one toward a plain party, the track of an actor that holds the call), and then none
        // will ever be kept. The report is placed by arrival, zero NTP time or not: withholding
        // those of a sender without a wallclock for as long as its counts carry a base, or may be
        // about to restart, would silence it for the rest of the call. [`settle_counts`] still
        // holds it to what the receiver read.
        let Some(epoch) = stream.and_then(|stream| stream.epoch) else {
            return true;
        };
        if !epoch.sr_unconfirmed && ntp_timestamp != 0 {
            return true;
        }
        let rate = u64::from(epoch.step) * 1_000_000_000
            / u64::try_from(epoch.interval.as_nanos().max(1)).unwrap_or(u64::MAX);
        let elapsed = now().saturating_duration_since(epoch.arrived).as_secs();
        let expected = epoch
            .peer_timestamp
            .wrapping_add(u32::try_from(rate.saturating_mul(elapsed)).unwrap_or(u32::MAX));
        let distance = rtp_timestamp.wrapping_sub(expected);
        let distance = distance.min(distance.wrapping_neg());
        // Half a minute of the stream's own clock, and never less than half a minute at 8 kHz.
        u64::from(distance) <= 30 * rate.max(8_000)
    }
}

/// Serial-number arithmetic (RFC 1982 style): `count` is below `last` when within half the number
/// space under it.
fn below(count: u32, last: u32) -> bool {
    count != last && count.wrapping_sub(last) >= 1 << 31
}

/// RFC 3550 §6.4.1: the counts are cumulative for as long as the SSRC is sent, and the relayed
/// SSRC carries on through a restart of the source's numbering (a re-keyed peer, a re-INVITE to
/// another media server). A source that restarts its counts there would show the receiver of the
/// relayed stream a total that runs backwards, so the highest total already relayed is carried
/// over as a base.
///
/// `counts` is what one stream's record holds of its source's reports (`None`: none yet). Reports
/// are ordered by their NTP timestamp, not by arrival, by serial-number arithmetic over the 64-bit
/// timestamp (RFC 3550 §4 gives it a wrap; RFC 1982 style). Only a report **strictly newer** than
/// the last recorded one tells which epoch it is of: its counts are relayed, and a decrease in one
/// after a restart signal is the new epoch. A report with a zero NTP time has no order to tell it
/// by; the caller placed it (by its RTP timestamp where the stream has an epoch, by arrival where
/// it has none), and it is the next one by arrival. Any other
/// report (a delayed one, a repeat or a step of the source's clock) cannot be placed in an epoch,
/// so **once the counts carry a base, or a restart may be about to give them one**, its sender
/// info is **withheld** (RFC 3550 §7.2) and it moves no state and spends no patience: forwarding
/// its counts raw could run the relayed total backwards, and adding the base to a count of the
/// other epoch could run it ahead. `None` is the withheld case. Until then there is no epoch to
/// mistake: the counts are the source's own, and every report is relayed as the source sent it.
fn settle_counts(
    counts: &mut Option<SenderCounts>,
    ntp_timestamp: u64,
    packet_count: u32,
    octet_count: u32,
) -> Option<(u32, u32)> {
    // A zero NTP time orders nothing (RFC 3550 §6.4.1 lets a sender without a wallclock send it):
    // the caller placed such a report (by its RTP timestamp where the stream has an epoch, by
    // arrival where it has none), so it is the next one by arrival and leaves the NTP order it is
    // not part of as it was.
    let by_arrival = ntp_timestamp == 0;
    let Some(mut entry) = *counts else {
        *counts = Some(SenderCounts {
            newest_ntp: ntp_timestamp,
            last_in: (packet_count, octet_count),
            high_out: (packet_count, octet_count),
            base: (0, 0),
            restarted: false,
            patience: 0,
        });
        return Some((packet_count, octet_count));
    };
    // The order places a report only where there is something to place it in: counts carried
    // on from a base, or a restart that may be about to give them one. A source whose counts go
    // on as it sent them is relayed as it reports, in whatever order its clock puts its reports
    // (a wallclock set back, a repeat): withholding those would silence it toward its receiver
    // until the clock had caught up, for nothing the receiver could not have read from the
    // source itself (RFC 3550 §7.1).
    let ahead = ntp_timestamp.wrapping_sub(entry.newest_ntp);
    let ordered = entry.base != (0, 0) || entry.restarted;
    if ordered && !by_arrival && entry.newest_ntp != 0 && (ahead == 0 || ahead >= 1 << 63) {
        return None;
    }
    if entry.restarted {
        if below(packet_count, entry.last_in.0) || below(octet_count, entry.last_in.1) {
            entry.base = entry.high_out;
            entry.restarted = false;
        } else {
            entry.patience = entry.patience.saturating_sub(1);
            entry.restarted = entry.patience > 0;
        }
    }
    let relayed = (
        packet_count.wrapping_add(entry.base.0),
        octet_count.wrapping_add(entry.base.1),
    );
    // RFC 3550 §6.4.1: each count is a total since the source started sending, so no report in
    // order shows one below what an earlier one showed. Under a base the totals are this flow's
    // own (§7.2: it rewrote them), and a report that would take one back (one without a wallclock
    // that arrives after a newer one, a source that started its counts again with nothing to say
    // so) cannot be placed: its sender info is withheld rather than rewritten to a total the
    // source never reported. Nothing above has been stored, so it moves nothing. With no base the
    // counts are the source's own words and go on as it sent them.
    if entry.base != (0, 0)
        && (below(relayed.0, entry.high_out.0) || below(relayed.1, entry.high_out.1))
    {
        return None;
    }
    if !by_arrival {
        entry.newest_ntp = ntp_timestamp;
    }
    entry.last_in = (packet_count, octet_count);
    if !below(relayed.0, entry.high_out.0) {
        entry.high_out.0 = relayed.0;
    }
    if !below(relayed.1, entry.high_out.1) {
        entry.high_out.1 = relayed.1;
    }
    *counts = Some(entry);
    Some(relayed)
}

/// The sender SSRC, packet count and octet count of each Sender Report (RFC 3550 §6.4.1) of a
/// compound, read as far as the packet lengths allow. It validates nothing: [`translate_compound`] does.
fn sender_reports(report: &[u8]) -> impl Iterator<Item = (u32, u64, u32, u32, u32)> + '_ {
    let mut offset = 0;
    std::iter::from_fn(move || loop {
        let header = report.get(offset..offset + 4)?;
        let end = offset + (usize::from(u16::from_be_bytes([header[2], header[3]])) + 1) * 4;
        let packet = report.get(offset..end)?;
        offset = end;
        if header[1] == packet_type::SENDER_REPORT {
            let word = |at: usize| {
                packet
                    .get(at..at + 4)
                    .map(|bytes| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            };
            if let (Some(ssrc), Some(high), Some(low), Some(rtp), Some(packets), Some(octets)) =
                (word(4), word(8), word(12), word(16), word(20), word(24))
            {
                let ntp_timestamp = u64::from(high) << 32 | u64::from(low);
                return Some((ssrc, ntp_timestamp, rtp, packets, octets));
            }
        }
    })
}

impl EgressTrack {
    /// The totals this flow's Sender Reports have shown their receiver, to hand on with the
    /// streams when another owner takes them over (see [`SenderTotals`]).
    #[must_use]
    pub fn sender_totals(&self) -> SenderTotals {
        let handed = self
            .state
            .lock()
            .ok()
            .and_then(|state| state.table.handed(state.fresh_mask.unwrap_or(0)));
        SenderTotals { handed }
    }

    /// Carry on from the totals a previous owner of this flow's streams had shown the receiver
    /// (RFC 3550 §6.4.1: cumulative for as long as the SSRC is sent). A flow that sends under fresh
    /// SSRCs continues nobody's streams. To be called **before** the flow forwards anything: a
    /// report relayed first would go out as its source's first.
    pub fn adopt_sender_totals(&self, totals: &SenderTotals) {
        let (Some(handed), Ok(mut state)) = (totals.handed.as_deref(), self.state.lock()) else {
            return;
        };
        if state.fresh_mask.is_none() {
            state.table.adopt(handed);
        }
    }

    /// The map of this flow's renumbering, in one lock (see [`TrackMap`]); `report` is the compound
    /// about to be relayed, whose Sender Report counts are recorded when the flow is guarded.
    fn map(&self, report: Option<&[u8]>, force: bool) -> Option<TrackMap> {
        #[cfg(test)]
        tests::SNAPSHOTS.with(|taken| taken.set(taken.get() + 1));
        self.state.lock().ok()?.map(report, Instant::now, force)
    }

    /// The compound `report` was taken for has left: now its Sender Reports move the counts, and a
    /// report that fell in the stream's current epoch confirms it. A compound that was withheld,
    /// refused or lost on the way (SRTCP protect failed, no key yet) moves nothing, because its
    /// [`ReportCommit`] is never handed back. A report decided under an epoch that has been replaced
    /// since (the stream's RTP restarted between the snapshot and now) confirms nothing of the new
    /// one: only the total it showed the receiver is kept, so the counts never run backwards.
    pub fn commit_report(&self, report: Option<ReportCommit>) {
        let Some(report) = report else {
            return;
        };
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        for entry in report.entries.iter().flatten() {
            let Some((packets, octets)) = entry.relayed else {
                continue;
            };
            // The record of the source: the one it has, else one of the free ones the decision
            // counted on. If the room went meanwhile (to a stream's RTP), nothing is recorded: the
            // next report of the source is its first again.
            let Some(index) = state.table.claim_for_report(entry.ssrc) else {
                continue;
            };
            state.table.touch(index);
            let Some(stream) = state.table.streams[index].as_mut() else {
                continue;
            };
            let forgotten = stream.forgotten;
            let current = stream.epoch.as_mut().filter(|_| !forgotten);
            let generation = current.as_ref().map(|epoch| epoch.generation);
            if generation != entry.generation {
                // Decided under another numbering than the stream has now: nothing of the new one
                // is confirmed, and the report is not settled against it. What the receiver was
                // shown still is the floor of the totals (RFC 3550 §6.4.1: cumulative for as long
                // as the SSRC is sent).
                match stream.counts.as_mut() {
                    Some(counts) => {
                        if !below(packets, counts.high_out.0) {
                            counts.high_out.0 = packets;
                        }
                        if !below(octets, counts.high_out.1) {
                            counts.high_out.1 = octets;
                        }
                    }
                    // The stream's first report: without a record of it the next one, of the new
                    // numbering, would go out as a first report, and a source that restarted its
                    // counts with its numbering would run the receiver's totals backwards. The
                    // record is the one settling it would have made, read as before a restart, so
                    // the next report is held to it as to any other record.
                    None => {
                        let mut counts = SenderCounts {
                            newest_ntp: entry.ntp_timestamp,
                            last_in: entry.sent,
                            high_out: (packets, octets),
                            base: (
                                packets.wrapping_sub(entry.sent.0),
                                octets.wrapping_sub(entry.sent.1),
                            ),
                            restarted: false,
                            patience: 0,
                        };
                        counts.note_restart();
                        stream.counts = Some(counts);
                    }
                }
                continue;
            }
            if let Some(epoch) = current {
                epoch.sr_unconfirmed = false;
            }
            settle_counts(
                &mut stream.counts,
                entry.ntp_timestamp,
                entry.sent.0,
                entry.sent.1,
            );
        }
    }

    /// Whether this flow relays any stream under other numbers than its sender's, so the RTCP going
    /// either way across it needs translating. One lock; for the RTCP path use [`translate_report`].
    #[must_use]
    pub fn renumbers(&self) -> bool {
        self.map(None, false).is_some_and(|map| map.renumbers)
    }
}

/// One lock per lookup: for diagnostics and tests. The packet path translates from a `TrackMap`.
impl StreamMap for EgressTrack {
    fn by_source(&self, ssrc: u32) -> Option<StreamMapping> {
        self.map(None, false)?.by_source(ssrc)
    }

    fn by_relayed(&self, ssrc: u32) -> Option<StreamMapping> {
        self.map(None, false)?.by_relayed(ssrc)
    }

    fn sender_counts(
        &self,
        _occurrence: usize,
        source_ssrc: u32,
        ntp_timestamp: u64,
        _rtp_timestamp: u32,
        packet_count: u32,
        octet_count: u32,
    ) -> Option<(u32, u32)> {
        self.state
            .lock()
            .ok()?
            .relay_counts(source_ssrc, ntp_timestamp, packet_count, octet_count)
    }

    fn pending(&self, ssrc: u32) -> bool {
        self.map(None, false).is_some_and(|map| map.pending(ssrc))
    }
}

/// The streams a compound speaks of, as the tracks of the flows that relay them: the flow relaying
/// the compound (the streams its sender sends) and the flows going the other way (the streams it
/// reports on, which are one flow's, or two when a bundled leg's audio and video both are).
type Maps = (Option<TrackMap>, (Option<TrackMap>, Option<TrackMap>));

/// Take the maps of `forward` and `reverse` (one lock each), settling the Sender Reports of
/// `datagram` against a guarded `forward` (nothing moves until [`EgressTrack::commit_report`]). The
/// boolean says whether anything renumbers. When something does, a reverse flow that renumbers nothing is mapped too, so
/// the claim it makes on the SSRCs it carries unrenumbered is heard, not read as "unknown" (two
/// flows of a bundle disagreeing on an SSRC are a conflict).
fn take_maps(
    maps: &mut Maps,
    forward: Option<&EgressTrack>,
    reverse: [Option<&EgressTrack>; 2],
    datagram: &[u8],
) -> Option<bool> {
    // A flow that forwards nothing of its stream (sealed for a hand-over, or awaiting where the
    // stream stands and the totals that come with it) relays no RTCP of it either, whichever port
    // it arrived on: a Sender Report relayed now would go out as its source's first and be what
    // the flow counts on from (RFC 3550 §6.4.1, §7.2).
    if forward.is_some_and(EgressTrack::refusing) {
        return None;
    }
    Some(take_maps_of(maps, forward, reverse, datagram))
}

fn take_maps_of(
    maps: &mut Maps,
    forward: Option<&EgressTrack>,
    reverse: [Option<&EgressTrack>; 2],
    datagram: &[u8],
) -> bool {
    // The maps are written into the caller's slots, and only the ones there is something to say
    // of: a flow that renumbers nothing costs its lock and a scan, not a copy of a map.
    if let Some(map) = forward.and_then(|track| track.map(Some(datagram), false)) {
        maps.0 = Some(map);
    }
    // When the forward flow renumbers, every reverse flow is mapped, and in one lock: it is heard
    // even if it renumbers nothing itself.
    let forced = maps.0.as_ref().is_some_and(|map| map.renumbers);
    if let Some(map) = reverse[0].and_then(|track| track.map(None, forced)) {
        maps.1 .0 = Some(map);
    }
    if let Some(map) = reverse[1].and_then(|track| track.map(None, forced)) {
        maps.1 .1 = Some(map);
    }
    let renumbers = forced
        || [&maps.1 .0, &maps.1 .1]
            .into_iter()
            .flatten()
            .any(|map| map.renumbers);
    if renumbers && !forced {
        if maps.1 .0.is_none() {
            maps.1 .0 = reverse[0].and_then(|track| track.map(None, true));
        }
        if maps.1 .1.is_none() {
            maps.1 .1 = reverse[1].and_then(|track| track.map(None, true));
        }
    }
    renumbers
}

/// What a compound's Sender Reports recorded when it was translated, handed back to the flow that
/// relayed it ([`EgressTrack::commit_report`]) once the compound has actually left (after SRTCP
/// protect, when the leg has a key). Dropping it moves nothing: a compound that never reached the
/// receiver must not count in the totals the receiver is shown.
#[derive(Clone)]
#[must_use = "hand it to EgressTrack::commit_report once the compound has been sent"]
pub struct ReportCommit {
    entries: [Option<RelayedCounts>; REPORT_SLOTS],
}

/// What `maps` recorded for the forward flow, when it recorded anything.
fn commit_of(maps: &Maps) -> Option<ReportCommit> {
    let map = maps.0.as_ref()?;
    map.relayed_counts[0].is_some().then_some(ReportCommit {
        entries: map.relayed_counts,
    })
}

/// `datagram`, an RTCP compound packet relayed by the flow of `forward` (its sender's stream, `None`
/// when the flow carries none of it), with every field naming a renumbered stream moved to what the
/// receiver sees: itself when nothing is renumbered, a translated copy in `scratch` otherwise, and
/// `None` when the compound is malformed, which a relay that renumbers must not forward as if it were
/// translated, or when nothing of it is left to send (RFC 3550 §6.1, §7.1, §7.2).
///
/// A compound with anything the flow cannot translate with certainty is withheld whole; see
/// [`siphon_rtp_media::rtcp_translate`]. `reverse` is the track of the flow going the other way,
/// whose streams the packet reports on. Between SRTCP unprotect and protect (RFC 3711 §3.4), where
/// the plaintext is a buffer the bridge owns anyway, so the steady state allocates nothing.
///
/// Nothing the compound recorded has moved: the [`ReportCommit`] returned with it goes to
/// [`EgressTrack::commit_report`] of `forward` once the compound has been sent.
pub fn translate_report<'a>(
    forward: Option<&EgressTrack>,
    reverse: Option<&EgressTrack>,
    datagram: &'a [u8],
    scratch: &'a mut Vec<u8>,
) -> Option<(&'a [u8], Option<ReportCommit>)> {
    let mut maps: Maps = (None, (None, None));
    if !take_maps(&mut maps, forward, [reverse, None], datagram)? {
        return Some((datagram, commit_of(&maps)));
    }
    scratch.clear();
    scratch.extend_from_slice(datagram);
    let length = translate_in(&maps, [forward, reverse, None], scratch.as_mut_slice())?;
    let scratch: &'a Vec<u8> = scratch;
    Some((&scratch[..length], commit_of(&maps)))
}

/// [`translate_report`] for a datagram the caller owns: translated in place. `None` when it must
/// not be forwarded (withheld or malformed: the buffer may be half written).
pub fn translate_report_in_place(
    forward: Option<&EgressTrack>,
    reverse: Option<&EgressTrack>,
    datagram: &mut Vec<u8>,
) -> Option<Option<ReportCommit>> {
    let mut maps: Maps = (None, (None, None));
    if take_maps(&mut maps, forward, [reverse, None], datagram)? {
        // What the translation left to send: a packet it cut out is gone from the buffer.
        let length = translate_in(&maps, [forward, reverse, None], datagram.as_mut_slice())?;
        datagram.truncate(length);
    }
    Some(commit_of(&maps))
}

/// [`translate_report_in_place`] for a compound that may speak of two flows' streams, `reverse`
/// being the tracks of the flows going the other way (a bundled leg's audio and video), each SSRC of
/// the compound mapped by whichever knows it. What the sender sent is kept in `original` when
/// something is translated: `Some(true)`; `Some(false)` when nothing is, `None` when the compound
/// must not be forwarded.
pub fn translate_report_keeping_original(
    forward: Option<&EgressTrack>,
    reverse: [Option<&EgressTrack>; 2],
    datagram: &mut Vec<u8>,
    original: &mut Vec<u8>,
) -> Option<(bool, Option<ReportCommit>)> {
    let mut maps: Maps = (None, (None, None));
    if !take_maps(&mut maps, forward, reverse, datagram)? {
        return Some((false, commit_of(&maps)));
    }
    original.clear();
    original.extend_from_slice(datagram);
    let length = translate_in(
        &maps,
        [forward, reverse[0], reverse[1]],
        datagram.as_mut_slice(),
    )?;
    datagram.truncate(length);
    Some((true, commit_of(&maps)))
}

/// Translate `datagram` by `maps`, count what was withheld on the first of `tracks` there is, and
/// return how much of it is left to send: `None` when it is malformed or nothing is.
fn translate_in(
    maps: &Maps,
    tracks: [Option<&EgressTrack>; 3],
    datagram: &mut [u8],
) -> Option<usize> {
    match translate_compound(datagram, &maps.0, &maps.1) {
        Ok(translation) => {
            if let Some(track) = tracks.into_iter().flatten().next() {
                track.count_withheld(&translation);
            }
            (translation.length > 0).then_some(translation.length)
        }
        Err(error) => {
            tracing::debug!(
                target: "siphon_rtp::media",
                %error,
                "a malformed RTCP compound crossing a renumbering flow was dropped rather than \
                 relayed untranslated (RFC 3550 §6.1, §7.1, §7.2)"
            );
            None
        }
    }
}

impl EgressTrack {
    /// Count the RTCP fields a translation withheld. The count is read by the tests only: nothing
    /// exports it as a metric.
    fn count_withheld(&self, translation: &Translation) {
        self.rtcp_withheld
            .fetch_add(translation.withheld as u64, Ordering::Relaxed);
        self.rtcp_conflicts
            .fetch_add(translation.conflicts as u64, Ordering::Relaxed);
    }

    /// Count `compounds` this flow's owner withheld before the flow had its track.
    pub(crate) fn count_rtcp_withheld(&self, compounds: u64) {
        self.rtcp_withheld.fetch_add(compounds, Ordering::Relaxed);
    }

    /// How many RTCP report blocks, sender infos, feedback packets and FIR entries this flow's
    /// translation withheld because the numbers they depend on are not known (RFC 3550 §7.2).
    #[must_use]
    pub fn rtcp_withheld(&self) -> u64 {
        self.rtcp_withheld.load(Ordering::Relaxed)
    }

    /// How many of those were withheld because two flows of a bundled leg disagreed on an SSRC.
    #[must_use]
    pub fn rtcp_conflicts(&self) -> u64 {
        self.rtcp_conflicts.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use std::cell::Cell;

    use siphon_rtp_media::rtcp::{
        write_nack, write_receiver_report, write_sender_report, ReceptionReport,
    };

    use super::super::{Admission, StreamPosition};
    use super::*;

    thread_local! {
        /// How many times a track's state was locked to take a map, on this thread.
        pub(super) static SNAPSHOTS: Cell<usize> = const { Cell::new(0) };
    }

    /// [`super::translate_report`], the compound sent at once: the tests that are not about the
    /// moment of the commit see a flow whose compounds all leave.
    fn translate_report<'a>(
        forward: Option<&EgressTrack>,
        reverse: Option<&EgressTrack>,
        datagram: &'a [u8],
        scratch: &'a mut Vec<u8>,
    ) -> Option<&'a [u8]> {
        let (translated, commit) = super::translate_report(forward, reverse, datagram, scratch)?;
        if let Some(track) = forward {
            track.commit_report(commit);
        }
        Some(translated)
    }

    /// What `forward` makes of `datagram` now, with nothing committed.
    fn translate_report_uncommitted(forward: &EgressTrack, datagram: &[u8]) -> Vec<u8> {
        let mut scratch = Vec::new();
        let (translated, _) = super::translate_report(Some(forward), None, datagram, &mut scratch)
            .expect("translated");
        translated.to_vec()
    }

    fn translate_report_in_place(
        forward: Option<&EgressTrack>,
        reverse: Option<&EgressTrack>,
        datagram: &mut Vec<u8>,
    ) -> bool {
        let Some(commit) = super::translate_report_in_place(forward, reverse, datagram) else {
            return false;
        };
        if let Some(track) = forward {
            track.commit_report(commit);
        }
        true
    }

    fn translate_report_keeping_original(
        forward: Option<&EgressTrack>,
        reverse: [Option<&EgressTrack>; 2],
        datagram: &mut Vec<u8>,
        original: &mut Vec<u8>,
    ) -> Option<bool> {
        let (translated, commit) =
            super::translate_report_keeping_original(forward, reverse, datagram, original)?;
        if let Some(track) = forward {
            track.commit_report(commit);
        }
        Some(translated)
    }

    fn receiver_report(reporter: u32, blocks: &[(u32, u32)]) -> Vec<u8> {
        let reports: Vec<ReceptionReport> = blocks
            .iter()
            .map(|&(ssrc, extended_highest_seq)| ReceptionReport {
                ssrc,
                extended_highest_seq,
                ..ReceptionReport::default()
            })
            .collect();
        let mut out = vec![0u8; 8 + 24 * reports.len()];
        let length = write_receiver_report(reporter, &reports, &mut out).expect("fits");
        out.truncate(length);
        out
    }

    fn counted_sender_report(ssrc: u32, rtp_timestamp: u32, packets: u32, octets: u32) -> Vec<u8> {
        // Every report is newer than the one before: a sender's clock runs on (RFC 3550 §4).
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1 << 40);
        let ntp = NEXT.fetch_add(1 << 20, Ordering::Relaxed);
        counted_sender_report_at(ssrc, ntp, rtp_timestamp, packets, octets)
    }

    fn counted_sender_report_at(
        ssrc: u32,
        ntp_timestamp: u64,
        rtp_timestamp: u32,
        packets: u32,
        octets: u32,
    ) -> Vec<u8> {
        let mut out = [0u8; 28];
        let length = write_sender_report(
            ssrc,
            ntp_timestamp,
            rtp_timestamp,
            packets,
            octets,
            &[],
            &mut out,
        )
        .expect("fits");
        out[..length].to_vec()
    }

    fn nack(sender: u32, media: u32, packet_id: u16) -> Vec<u8> {
        let mut out = [0u8; 16];
        let length = write_nack(sender, media, packet_id, 0, &mut out).expect("fits");
        out[..length].to_vec()
    }

    fn word(datagram: &[u8], at: usize) -> u32 {
        u32::from_be_bytes([
            datagram[at],
            datagram[at + 1],
            datagram[at + 2],
            datagram[at + 3],
        ])
    }

    fn rtp(sequence: u16, timestamp: u32, ssrc: u32) -> Vec<u8> {
        let mut packet = vec![0x80, 0x00];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&timestamp.to_be_bytes());
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend_from_slice(&[0xFF; 160]);
        packet
    }

    /// Admit and commit a packet, returning how it went out.
    fn send(track: &EgressTrack, sequence: u16, timestamp: u32, ssrc: u32) -> (u16, u32, u32) {
        let admission = track.admit(&rtp(sequence, timestamp, ssrc));
        track.commit();
        match admission {
            Admission::Rewrite {
                sequence,
                timestamp,
                ssrc,
            } => (sequence, timestamp, ssrc),
            Admission::Forward => (sequence, timestamp, ssrc),
            Admission::Refuse => panic!("refused"),
        }
    }

    /// The mapping must turn the peer's numbers into the numbers the RTP packet really left with.
    fn assert_follows_rtp(track: &EgressTrack, sequence: u16, timestamp: u32, ssrc: u32) {
        let (out_sequence, out_timestamp, out_ssrc) = send(track, sequence, timestamp, ssrc);
        let mapping = track.by_source(ssrc).expect("renumbered");
        assert_eq!(mapping.relayed_ssrc, out_ssrc);
        assert_eq!(sequence.wrapping_add(mapping.sequence_offset), out_sequence);
        assert_eq!(
            timestamp.wrapping_add(mapping.timestamp_offset),
            out_timestamp
        );
        assert_eq!(track.by_relayed(out_ssrc), Some(mapping));
    }

    #[test]
    fn a_stream_relayed_as_it_is_has_no_mapping() {
        let track = EgressTrack::guarded();
        send(&track, 10, 1600, 7);
        send(&track, 11, 1760, 7);
        assert_eq!(track.by_source(7), None);
        assert!(!track.renumbers());
    }

    #[test]
    fn the_mapping_of_a_hold_continuation_is_the_offset_the_rtp_got() {
        let track = EgressTrack::continuing(Some(StreamPosition {
            ssrc: 7,
            sequence: 1001,
            timestamp: 160_160,
            cycles: 0,
        }));
        assert_follows_rtp(&track, 50, 8000, 7);
        assert_follows_rtp(&track, 51, 8160, 7);
        assert!(track.renumbers());
        assert_eq!(track.by_source(8), None, "another stream is not renumbered");
    }

    #[test]
    fn the_mapping_of_a_fresh_ssrc_flow_is_the_mask_and_the_peers_own_numbers() {
        let track = EgressTrack::awaiting();
        track.resolve_lost();
        assert_follows_rtp(&track, 700, 112_000, 0x0A0A_0A0A);
        let mapping = track.by_source(0x0A0A_0A0A).expect("masked");
        assert_eq!((mapping.sequence_offset, mapping.timestamp_offset), (0, 0));
        assert_ne!(mapping.relayed_ssrc, 0x0A0A_0A0A);
        // A source that sent nothing through the flow has no relayed identity.
        assert_eq!(track.by_source(0x0B0B_0B0B), None);
    }

    #[test]
    fn the_mapping_of_a_guarded_restart_follows_every_epoch() {
        let track = EgressTrack::guarded();
        send(&track, 5000, 800_000, 7);
        send(&track, 5001, 800_160, 7);
        assert_eq!(track.by_source(7), None);
        // The peer restarts its sequence: the flow carries on from its own position.
        assert_follows_rtp(&track, 100, 5_000, 7);
        assert_follows_rtp(&track, 101, 5_160, 7);
        // And restarts again: the mapping is the new epoch's, as the RTP is.
        assert_follows_rtp(&track, 30_000, 9_000_000, 7);
        assert_follows_rtp(&track, 30_001, 9_000_160, 7);
    }

    #[test]
    fn a_hold_continuation_and_a_restart_compose_as_the_rtp_does() {
        let track = EgressTrack::continuing(Some(StreamPosition {
            ssrc: 7,
            sequence: 2000,
            timestamp: 640_000,
            cycles: 0,
        }));
        track.guard();
        assert_follows_rtp(&track, 50, 8000, 7);
        assert_follows_rtp(&track, 51, 8160, 7);
        assert_follows_rtp(&track, 40_000, 77_000, 7);
        assert_follows_rtp(&track, 40_001, 77_160, 7);
    }

    #[test]
    fn forgetting_the_incoming_numbering_forgets_its_mapping_with_the_rtp() {
        let track = EgressTrack::guarded();
        send(&track, 5000, 800_000, 7);
        send(&track, 100, 5_000, 7);
        assert!(track.by_source(7).is_some());
        track.forget_incoming();
        assert_eq!(track.by_source(7), None);
        // The next packet of the stream is placed after the sender's own position again (which the
        // SRTP leg reports: the last packet went out as 5001), and the mapping is back, with the RTP.
        let Admission::Rewrite { sequence, .. } =
            track.admit_with(&rtp(3, 100, 7), Instant::now(), |_| Some(5001))
        else {
            panic!("a stream returning behind the sender is renumbered");
        };
        track.commit();
        assert_eq!(sequence, 5002);
        let mapping = track.by_source(7).expect("renumbered again");
        assert_eq!(3u16.wrapping_add(mapping.sequence_offset), sequence);
    }

    #[test]
    fn counts_run_on_across_a_restart_of_the_sources_numbering() {
        let track = EgressTrack::guarded();
        send(&track, 5000, 800_000, 7);
        assert_eq!(
            track.sender_counts(0, 7, 10, 0, 100, 16_000),
            Some((100, 16_000))
        );
        assert_eq!(
            track.sender_counts(0, 7, 20, 0, 150, 24_000),
            Some((150, 24_000))
        );
        // A late report is not a restart.
        assert_eq!(
            track.sender_counts(0, 7, 30, 0, 140, 22_400),
            Some((140, 22_400))
        );
        assert_eq!(
            track.sender_counts(0, 7, 40, 0, 200, 32_000),
            Some((200, 32_000))
        );
        // The source restarts its numbering and its counts.
        send(&track, 100, 5_000, 7);
        assert_eq!(
            track.sender_counts(0, 7, 50, 0, 5, 800),
            Some((205, 32_800))
        );
        assert_eq!(
            track.sender_counts(0, 7, 60, 0, 10, 1_600),
            Some((210, 33_600))
        );
        assert!(track.renumbers());
    }

    #[test]
    fn a_continuation_resumes_in_the_cycle_the_previous_owner_reached() {
        let track = EgressTrack::continuing(Some(StreamPosition {
            ssrc: 7,
            sequence: 1_000,
            cycles: 1,
            timestamp: 160_000,
        }));
        send(&track, 50_000, 8_000, 7);
        let mapping = track.by_source(7).expect("renumbered");
        // The receiver's extended 66537 is the sender's 50001, not 115537.
        assert_eq!(
            66_537u32.wrapping_sub(mapping.extended_sequence_offset),
            50_001
        );
        // And the position the flow records carries the cycle on to whoever takes over next.
        let last = track.seal().expect("sent");
        assert_eq!((last.position.cycles, last.position.sequence), (1, 1_000));
    }

    #[test]
    fn a_stream_that_comes_back_behind_the_sender_carries_on_in_the_senders_cycle() {
        let track = EgressTrack::guarded();
        // Through the wrap of the flow's own numbering: 65530..=65535, then 0..=4.
        for sequence in (65_530u16..=65_535).chain(0..=4) {
            send(&track, sequence, u32::from(sequence) * 160, 7);
        }
        track.forget_incoming();
        // The peer starts again at 2, behind the 4 sent: the flow carries on from 5 of cycle 1.
        let admission = track.admit_with(&rtp(2, 320, 7), Instant::now(), |_| Some(4));
        track.commit();
        assert!(matches!(admission, Admission::Rewrite { sequence: 5, .. }));
        let mapping = track.by_source(7).expect("renumbered");
        assert_eq!(mapping.extended_sequence_offset, 65_541 - 2);
    }

    #[test]
    fn a_resync_far_from_the_sender_carries_on_in_the_senders_cycle() {
        let track = EgressTrack::guarded();
        for sequence in (65_530u16..=65_535).chain(0..=4) {
            send(&track, sequence, u32::from(sequence) * 160, 7);
        }
        let admission = track.admit(&rtp(5, 800, 7));
        assert!(matches!(admission, Admission::Forward));
        // The sender refuses it: it stands at 3000 (cycle 1), far past the flow's record.
        track.refused(&siphon_rtp_srtp::SrtpError::SequenceJump, |_| Some(3_000));
        let mapping = track.by_source(7).expect("renumbered");
        assert_eq!(
            mapping.extended_sequence_offset,
            (65_536 + 3_000) - 65_541,
            "the sender's own cycle on the flow's side, and the peer's own wrap (it went through 65535 \
             to 5) counted on the peer's side"
        );
    }

    #[test]
    fn a_ninth_stream_evicts_the_oldest_and_what_names_it_is_withheld_and_counted() {
        let track = EgressTrack::default();
        track.resolve_lost();
        let start = Instant::now();
        let mut relayed = Vec::new();
        for (index, ssrc) in (1u32..=9).enumerate() {
            let at = start + std::time::Duration::from_millis(20 * index as u64);
            let Admission::Rewrite { ssrc: out, .. } = track.admit_at(&rtp(1, 160, ssrc), at)
            else {
                panic!("a flow that lost the stream sends under fresh SSRCs");
            };
            track.commit();
            relayed.push(out);
        }
        assert_eq!(
            track.evictions(),
            1,
            "the ninth stream gave the first up, and said so"
        );
        let report = receiver_report(0x0BAD, &[(relayed[0], 1), (relayed[8], 1)]);
        let mut scratch = Vec::new();
        // The block about the stream whose record was given up cannot be translated: nothing of the
        // compound is sent, and that is counted once.
        assert!(translate_report(None, Some(&track), &report, &mut scratch).is_none());
        assert_eq!(track.rtcp_withheld(), 1);
        // A compound that names only the ninth, which is carried, goes on translated.
        let report = receiver_report(0x0BAD, &[(relayed[8], 1)]);
        let translated =
            translate_report(None, Some(&track), &report, &mut scratch).expect("translated");
        assert_eq!(word(translated, 8), 9);
    }

    #[test]
    fn two_flows_that_disagree_on_a_stream_withhold_the_compound_and_count_the_conflict() {
        let audio = EgressTrack::continuing(Some(StreamPosition {
            ssrc: 7,
            sequence: 1_000,
            cycles: 0,
            timestamp: 160_000,
        }));
        let video = EgressTrack::continuing(Some(StreamPosition {
            ssrc: 7,
            sequence: 2_000,
            cycles: 0,
            timestamp: 90_000,
        }));
        send(&audio, 500, 8_000, 7);
        send(&video, 500, 8_000, 7);
        let mut datagram = receiver_report(0x0BAD, &[(7, 1_001), (8, 5)]);
        let mut original = Vec::new();
        let translated = translate_report_keeping_original(
            None,
            [Some(&audio), Some(&video)],
            &mut datagram,
            &mut original,
        );
        assert_eq!(translated, None);
        assert_eq!(audio.rtcp_conflicts(), 1);
        assert_eq!(audio.rtcp_withheld(), 1, "once, however many fields");
    }

    #[test]
    fn a_flow_that_carries_a_stream_unrenumbered_still_claims_it_against_another_flows_mapping() {
        // The video flow renames source 3 to a fresh SSRC; the audio flow carries that very SSRC as
        // it is (and renumbers nothing). A block about it has two owners: it is a conflict, not a win
        // for the flow that renumbers.
        let video = EgressTrack::default();
        video.resolve_lost();
        let Admission::Rewrite { ssrc: relayed, .. } = video.admit(&rtp(1, 160, 3)) else {
            panic!("a flow that lost the stream renames it");
        };
        video.commit();
        let audio = EgressTrack::default();
        send(&audio, 1, 160, relayed);
        let mut datagram = receiver_report(0x0BAD, &[(relayed, 1)]);
        let mut original = Vec::new();
        let translated = translate_report_keeping_original(
            None,
            [Some(&video), Some(&audio)],
            &mut datagram,
            &mut original,
        );
        assert_eq!(translated, None);
        assert_eq!(video.rtcp_conflicts(), 1);
    }

    #[test]
    fn a_continuation_that_only_moves_the_cycle_is_a_renumbering() {
        // Resumes at 1000 of cycle 1 and the source's first packet is 1000: the low 16 bits are not
        // rewritten, but the receiver counts in another cycle than the source.
        let track = EgressTrack::continuing(Some(StreamPosition {
            ssrc: 7,
            sequence: 1_000,
            cycles: 1,
            timestamp: 160_000,
        }));
        send(&track, 1_000, 160_000, 7);
        assert!(track.renumbers());
        let mapping = track.by_source(7).expect("renumbered");
        assert_eq!(
            66_537u32.wrapping_sub(mapping.extended_sequence_offset),
            1_001
        );
    }

    #[test]
    fn forgetting_the_incoming_numbering_keeps_the_cycle_without_a_rewrite() {
        let track = EgressTrack::guarded();
        for sequence in (65_530u16..=65_535).chain(0..=4) {
            send(&track, sequence, u32::from(sequence) * 160, 7);
        }
        track.forget_incoming();
        // The peer's next packet is 5: no low-16 rewrite, but the flow is in cycle 1.
        let admission = track.admit(&rtp(5, 800, 7));
        track.commit();
        assert!(matches!(
            admission,
            Admission::Forward | Admission::Rewrite { sequence: 5, .. }
        ));
        assert!(track.renumbers());
        let mapping = track.by_source(7).expect("renumbered");
        assert_eq!(mapping.extended_sequence_offset, 65_536);
    }

    #[test]
    fn a_resync_across_a_gap_the_flow_cannot_measure_withholds_the_compound() {
        let track = EgressTrack::guarded();
        send(&track, 100, 16_000, 7);
        track.admit(&rtp(101, 16_160, 7));
        // The sender says it stands at 40000: 39900 past the record, more than a quarter of the
        // space, so the cycle cannot be told.
        track.refused(&siphon_rtp_srtp::SrtpError::SequenceJump, |_| Some(40_000));
        let mut report = receiver_report(0x0BAD, &[(7, 40_001)]);
        report.extend(nack(0x0BAD, 7, 40_001));
        let mut scratch = Vec::new();
        assert!(translate_report(None, Some(&track), &report, &mut scratch).is_none());
        // Even a block about another stream goes with it: one compound, one decision.
        let other = receiver_report(0x0BAD, &[(7, 40_001), (8, 5)]);
        assert!(translate_report(None, Some(&track), &other, &mut scratch).is_none());
        assert_eq!(track.rtcp_withheld(), 2, "each compound once");
    }

    #[test]
    fn a_cycle_unsettled_on_a_masking_flow_does_not_hide_its_ssrc_mapping() {
        // The flow renames every SSRC it carries, and a resync across an unmeasurable gap left the
        // stream's cycle unsettled. Its BYE must not go on under the source's own SSRC: the mapping
        // is known, the compound is withheld instead.
        let track = EgressTrack::default();
        track.guard();
        track.resolve_lost();
        let Admission::Rewrite { ssrc: relayed, .. } = track.admit(&rtp(100, 16_000, 7)) else {
            panic!("a flow that lost the stream renames it");
        };
        track.commit();
        track.admit(&rtp(101, 16_160, 7));
        track.refused(&siphon_rtp_srtp::SrtpError::SequenceJump, |_| Some(40_000));
        let mut bye = receiver_report(0x0BAD, &[]);
        bye.extend_from_slice(&[0x81, 0xCB, 0x00, 0x01]);
        bye.extend_from_slice(&7u32.to_be_bytes());
        let mut scratch = Vec::new();
        assert!(translate_report(Some(&track), None, &bye, &mut scratch).is_none());
        let mut pli = receiver_report(0x0BAD, &[]);
        pli.extend_from_slice(&[0x81, 0xCE, 0x00, 0x02]);
        pli.extend_from_slice(&0x0BADu32.to_be_bytes());
        pli.extend_from_slice(&relayed.to_be_bytes());
        assert!(translate_report(None, Some(&track), &pli, &mut scratch).is_none());
    }

    #[test]
    fn the_first_cycle_anchor_after_a_rebuild_is_trusted_like_a_resync() {
        let track = EgressTrack::guarded();
        send(&track, 100, 16_000, 7);
        track.forget_incoming();
        // The peer's next packet is 20000: 19900 past the record, more than a quarter of the space.
        track.admit(&rtp(20_000, 3_200_000, 7));
        track.commit();
        let report = receiver_report(0x0BAD, &[(7, 20_001)]);
        let mut scratch = Vec::new();
        assert!(translate_report(None, Some(&track), &report, &mut scratch).is_none());
    }

    #[test]
    fn a_withheld_compound_moves_no_count_state() {
        let forward = EgressTrack::guarded();
        send(&forward, 5_000, 800_000, 7);
        let mut scratch = Vec::new();
        let first = counted_sender_report_at(7, 10, 800_000, 100, 16_000);
        assert!(translate_report(Some(&forward), None, &first, &mut scratch).is_some());
        // A report that carries 7's counts and a block about a stream whose numbering is pending:
        // withheld whole, and the 200 it carried is not what the total becomes.
        let pending = EgressTrack::continuing(Some(StreamPosition {
            ssrc: 9,
            sequence: 1,
            cycles: 0,
            timestamp: 0,
        }));
        let mut withheld = counted_sender_report_at(7, 20, 800_960, 200, 32_000);
        withheld[0] = 0x81;
        withheld[2..4].copy_from_slice(&12u16.to_be_bytes());
        let block = receiver_report(0x0BAD, &[(9, 1)]);
        withheld.extend_from_slice(&block[8..]);
        assert!(
            translate_report(Some(&forward), Some(&pending), &withheld, &mut scratch).is_none()
        );
        // The source restarts: the base is the 100 that was sent, not the 200 that was not.
        send(&forward, 100, 5_000, 7);
        let restarted = counted_sender_report_at(7, 30, 5_160, 5, 800);
        let translated = translate_report(Some(&forward), None, &restarted, &mut scratch)
            .expect("translated")
            .to_vec();
        assert_eq!(word(&translated, 20), 105);
    }

    #[test]
    fn an_old_epoch_report_with_a_newer_ntp_is_withheld_until_the_new_epoch_has_been_seen() {
        let forward = EgressTrack::guarded();
        send(&forward, 5_000, 800_000, 7);
        let mut scratch = Vec::new();
        let first = counted_sender_report_at(7, 10, 800_000, 100, 16_000);
        assert!(translate_report(Some(&forward), None, &first, &mut scratch).is_some());
        // The source restarts its numbering (new epoch, timestamps near 5000).
        send(&forward, 100, 5_000, 7);
        // A delayed report of the old epoch, with a newer NTP time than the last, is withheld: it
        // would otherwise be given the new epoch's offset.
        let old = counted_sender_report_at(7, 15, 800_960, 150, 24_000);
        assert!(translate_report(Some(&forward), None, &old, &mut scratch).is_none());
        // One that falls in the new epoch is relayed, and settles it.
        let new = counted_sender_report_at(7, 20, 5_160, 5, 800);
        assert!(translate_report(Some(&forward), None, &new, &mut scratch).is_some());
        let later = counted_sender_report_at(7, 25, 5_320, 6, 960);
        assert!(translate_report(Some(&forward), None, &later, &mut scratch).is_some());
    }

    #[test]
    fn a_sender_without_a_wallclock_keeps_its_reports_once_its_epoch_is_settled() {
        let forward = EgressTrack::guarded();
        send(&forward, 5_000, 800_000, 7);
        let mut scratch = Vec::new();
        // RFC 3550 §6.4.1: a sender without a wallclock sends a zero NTP time. Before any restart
        // nothing can be confused with it, so its report is relayed.
        let first = counted_sender_report_at(7, 0, 800_000, 100, 16_000);
        assert!(translate_report(Some(&forward), None, &first, &mut scratch).is_some());
        // The source restarts its numbering (new epoch, timestamps near 5000).
        send(&forward, 100, 5_000, 7);
        // A delayed report of the old epoch cannot be told by its NTP time, so it is placed by its
        // RTP timestamp, which is nowhere near the new epoch's: withheld.
        let old = counted_sender_report_at(7, 0, 800_960, 150, 24_000);
        assert!(translate_report(Some(&forward), None, &old, &mut scratch).is_none());
        // One that falls in the new epoch is relayed, carried on from the 100 that was sent.
        let new = counted_sender_report_at(7, 0, 5_160, 5, 800);
        let translated = translate_report(Some(&forward), None, &new, &mut scratch)
            .expect("a zero NTP report that falls in the epoch is relayed")
            .to_vec();
        assert_eq!(word(&translated, 20), 105);
        // And every one after it, for good, not only the first.
        let later = counted_sender_report_at(7, 0, 5_320, 6, 960);
        let translated = translate_report(Some(&forward), None, &later, &mut scratch)
            .expect("so is the next")
            .to_vec();
        assert_eq!(word(&translated, 20), 106);
    }

    #[test]
    fn once_the_ring_of_given_up_sources_overflows_references_to_unknown_sources_are_withheld() {
        let track = EgressTrack::guarded();
        // Seventeen streams, every one restarted so that every epoch renumbers it: eight are
        // followed, the ring keeps the eight given up last, and the first one's record is gone.
        for ssrc in 1u32..=17 {
            send(&track, 5_000, 800_000, ssrc);
            send(&track, 100, 5_000, ssrc);
        }
        let mut scratch = Vec::new();
        let forgotten = receiver_report(0x0BAD, &[(1, 5_001)]);
        assert!(translate_report(None, Some(&track), &forgotten, &mut scratch).is_none());
        // A stream that is mapped now, and a reporter the flow never carried (a receive-only party's
        // SSRC is an identity, not a reference to a renumbered stream), go on.
        let known = receiver_report(0x0BAD, &[(17, 105)]);
        assert!(translate_report(None, Some(&track), &known, &mut scratch).is_some());
        // A new association of the peer does not bring back what the flow forgot: the receiver was
        // sent that stream under numbers the flow no longer has, so a block about it stays withheld.
        track.forget_incoming();
        assert!(translate_report(None, Some(&track), &forgotten, &mut scratch).is_none());
    }

    #[test]
    fn a_given_up_source_is_withheld_by_identity_and_by_reference_on_a_masking_flow() {
        let track = EgressTrack::default();
        track.resolve_lost();
        let start = Instant::now();
        let mut relayed = Vec::new();
        for (index, ssrc) in (1u32..=9).enumerate() {
            let at = start + std::time::Duration::from_millis(20 * index as u64);
            let Admission::Rewrite { ssrc: out, .. } = track.admit_at(&rtp(1, 160, ssrc), at)
            else {
                panic!("a flow that lost the stream sends under fresh SSRCs");
            };
            track.commit();
            relayed.push(out);
        }
        // A BYE of the first source (given up for the ninth) behind a report of nobody's: the BYE
        // would name the source's own SSRC, which the receiver never saw, so it is withheld.
        let mut compound = receiver_report(0x0BAD, &[]);
        compound.extend_from_slice(&[0x81, 0xCB, 0x00, 0x01, 0, 0, 0, 1]);
        let mut scratch = Vec::new();
        assert!(translate_report(Some(&track), None, &compound, &mut scratch).is_none());
        assert_eq!(track.rtcp_withheld(), 1);
        // The ninth is carried: its BYE goes on under the name the receiver knows.
        let mut compound = receiver_report(0x0BAD, &[]);
        compound.extend_from_slice(&[0x81, 0xCB, 0x00, 0x01, 0, 0, 0, 9]);
        let translated =
            translate_report(Some(&track), None, &compound, &mut scratch).expect("translated");
        assert_eq!(translated.len(), 16);
        assert_eq!(word(translated, 12), relayed[8]);
    }

    #[test]
    fn a_ninth_renumbered_stream_leaves_a_record_so_references_to_the_first_are_withheld() {
        let track = EgressTrack::guarded();
        // Nine streams, every one restarted so that every epoch renumbers it.
        for ssrc in 1u32..=9 {
            send(&track, 5_000, 800_000, ssrc);
            send(&track, 100, 5_000, ssrc);
        }
        assert!(track.evictions() >= 1);
        // The first stream's mapping was given up with its epoch. A block about it would pass
        // through under numbers it no longer has (the sender restarted), so it is withheld.
        let report = receiver_report(0x0BAD, &[(1, 5_001), (9, 105)]);
        let mut scratch = Vec::new();
        assert!(translate_report(None, Some(&track), &report, &mut scratch).is_none());
        assert_eq!(track.rtcp_withheld(), 1);
        // A stream that is followed again is no longer given up.
        send(&track, 7_000, 900_000, 1);
        let report = receiver_report(0x0BAD, &[(1, 7_001)]);
        let translated =
            translate_report(None, Some(&track), &report, &mut scratch).expect("translated");
        assert_eq!(translated.len(), 8 + 24);
    }

    #[test]
    fn an_unsettled_cycle_settles_once_the_stream_runs_in_order_again() {
        let track = EgressTrack::guarded();
        send(&track, 100, 16_000, 7);
        track.forget_incoming();
        // The peer's next packet is 20000: 19900 past the record, more than a quarter of the space,
        // so the cycle cannot be told, and what names the stream is withheld.
        send(&track, 20_000, 3_200_000, 7);
        let report = receiver_report(0x0BAD, &[(7, 20_001)]);
        let mut scratch = Vec::new();
        assert!(translate_report(None, Some(&track), &report, &mut scratch).is_none());
        // The stream goes on in order: the flow's own record of what it sent has followed it, and
        // pins the cycle. RTCP is not withheld for good.
        for step in 1..=u16::from(super::super::CYCLE_SETTLE_PACKETS) + 1 {
            send(&track, 20_000 + step, 3_200_000 + 160 * u32::from(step), 7);
        }
        let report = receiver_report(0x0BAD, &[(7, 20_010)]);
        let translated = translate_report(None, Some(&track), &report, &mut scratch)
            .expect("the cycle is known again");
        assert_eq!(translated.len(), 8 + 24);
        // Nothing moved the numbers, so the extended sequence number comes back as it went.
        assert_eq!(word(translated, 16), 20_010);
    }

    #[test]
    fn an_unsettled_cycle_does_not_settle_across_a_gap_in_the_run() {
        let track = EgressTrack::guarded();
        send(&track, 100, 16_000, 7);
        track.forget_incoming();
        send(&track, 20_000, 3_200_000, 7);
        // Every other packet is lost: the run is never consecutive, so nothing is pinned.
        for step in 1..=20u16 {
            send(
                &track,
                20_000 + step * 2,
                3_200_000 + 320 * u32::from(step),
                7,
            );
        }
        let report = receiver_report(0x0BAD, &[(7, 20_041)]);
        let mut scratch = Vec::new();
        assert!(translate_report(None, Some(&track), &report, &mut scratch).is_none());
    }

    #[test]
    fn two_reports_that_differ_only_in_their_rtp_timestamp_are_each_placed_by_their_own() {
        let forward = EgressTrack::guarded();
        send(&forward, 5_000, 800_000, 7);
        let mut scratch = Vec::new();
        let first = counted_sender_report_at(7, 10, 800_000, 100, 16_000);
        assert!(translate_report(Some(&forward), None, &first, &mut scratch).is_some());
        // The numbering restarts. Two reports of one source with the same NTP time and counts: one
        // falls in the new epoch, the other is of the old one. They must not share a decision.
        send(&forward, 100, 5_000, 7);
        let mut compound = counted_sender_report_at(7, 20, 5_160, 5, 800);
        compound.extend(counted_sender_report_at(7, 20, 800_960, 5, 800));
        assert!(translate_report(Some(&forward), None, &compound, &mut scratch).is_none());
        assert_eq!(forward.rtcp_withheld(), 1);
    }

    #[test]
    fn a_report_decided_under_one_epoch_confirms_nothing_of_the_next() {
        let forward = EgressTrack::guarded();
        send(&forward, 5_000, 800_000, 7);
        let mut scratch = Vec::new();
        let first = counted_sender_report_at(7, 10, 800_000, 100, 16_000);
        assert!(translate_report(Some(&forward), None, &first, &mut scratch).is_some());
        // The numbering restarts: epoch A, and a report that falls in it is translated...
        send(&forward, 100, 5_000, 7);
        let in_epoch_a = counted_sender_report_at(7, 20, 5_160, 5, 800);
        let (_, commit) = super::translate_report(Some(&forward), None, &in_epoch_a, &mut scratch)
            .expect("translated");
        // ...but before it is sent the numbering restarts again: epoch B.
        send(&forward, 60_000, 9_000_000, 7);
        forward.commit_report(commit);
        // Epoch A's report confirmed nothing of B: a delayed report of A (newer NTP time, A's
        // timestamps) is still not taken for B's.
        let stale = counted_sender_report_at(7, 30, 5_320, 6, 960);
        assert!(translate_report(Some(&forward), None, &stale, &mut scratch).is_none());
        // One that falls in B is.
        let fresh = counted_sender_report_at(7, 40, 9_000_160, 7, 1_120);
        assert!(translate_report(Some(&forward), None, &fresh, &mut scratch).is_some());
    }

    #[test]
    fn a_compound_that_never_leaves_records_nothing() {
        let forward = EgressTrack::guarded();
        send(&forward, 5_000, 800_000, 7);
        let mut scratch = Vec::new();
        let report = counted_sender_report_at(7, 10, 800_000, 100, 16_000);
        // Translated, then lost on the way (protect refused, no key yet): the commit is dropped.
        let (_, commit) =
            super::translate_report(Some(&forward), None, &report, &mut scratch).expect("ok");
        assert!(commit.is_some());
        // So the same report is still the first of its stream: its counts are relayed, not "a repeat".
        assert_eq!(
            forward.sender_counts(0, 7, 10, 0, 100, 16_000),
            Some((100, 16_000))
        );
    }

    #[test]
    fn a_sender_without_a_wallclock_keeps_its_reports_once_its_epoch_is_settled_on_a_masking_flow()
    {
        // The same on a flow that renames the stream: placed by the RTP timestamp, not the NTP.
        let forward = EgressTrack::default();
        forward.guard();
        forward.resolve_lost();
        send(&forward, 5_000, 800_000, 7);
        let mut scratch = Vec::new();
        let first = counted_sender_report_at(7, 0, 800_000, 100, 16_000);
        assert!(translate_report(Some(&forward), None, &first, &mut scratch).is_some());
        send(&forward, 100, 5_000, 7);
        let old = counted_sender_report_at(7, 0, 800_960, 150, 24_000);
        assert!(translate_report(Some(&forward), None, &old, &mut scratch).is_none());
        let new = counted_sender_report_at(7, 0, 5_160, 5, 800);
        assert!(translate_report(Some(&forward), None, &new, &mut scratch).is_some());
    }

    #[test]
    fn after_the_ring_overflows_a_masking_flow_withholds_an_identity_it_does_not_know() {
        let track = EgressTrack::default();
        track.resolve_lost();
        let start = Instant::now();
        // Twenty streams: twelve are given up, the ring remembers eight, so the first one's record
        // is gone.
        let mut carried = 0;
        for (index, ssrc) in (1u32..=20).enumerate() {
            let at = start + std::time::Duration::from_millis(20 * index as u64);
            assert!(matches!(
                track.admit_at(&rtp(1, 160, ssrc), at),
                Admission::Rewrite { .. }
            ));
            track.commit();
            carried = ssrc;
        }
        // A reporter the flow does not know, behind a report of nobody's: its identity could be the
        // source whose record was overwritten, and sent as it is it would name that source's own
        // SSRC, which the receiver never saw. Withheld.
        let forgotten = receiver_report(1, &[]);
        let mut scratch = Vec::new();
        assert!(translate_report(Some(&track), None, &forgotten, &mut scratch).is_none());
        assert_eq!(track.rtcp_withheld(), 1);
        // The stream the flow carries goes on under the name the receiver knows.
        let known = receiver_report(carried, &[]);
        assert!(translate_report(Some(&track), None, &known, &mut scratch).is_some());
        // A new association of the peer does not bring back what the flow forgot: the identity
        // could still be the original SSRC of a stream the receiver only knows by its relayed name.
        track.forget_incoming();
        assert!(translate_report(Some(&track), None, &forgotten, &mut scratch).is_none());
    }

    #[test]
    fn a_flow_that_renumbers_nothing_hands_back_nothing_to_commit() {
        let forward = EgressTrack::default();
        let reverse = EgressTrack::default();
        let datagram = [0x80, 0xC8, 0x00, 0x01, 0x00, 0x00, 0x00, 0x07];
        let mut scratch = Vec::new();
        let (relayed, commit) =
            super::translate_report(Some(&forward), Some(&reverse), &datagram, &mut scratch)
                .expect("forwarded");
        assert!(std::ptr::eq(relayed.as_ptr(), datagram.as_ptr()));
        assert!(commit.is_none());
    }

    #[test]
    fn a_flow_that_renumbers_nothing_passes_every_packet_type_as_it_is() {
        let forward = EgressTrack::default();
        let reverse = EgressTrack::default();
        let mut compound = receiver_report(7, &[]);
        compound.extend_from_slice(&[0x8F, 0xCF, 0x00, 0x01, 0x00, 0x00, 0x00, 0x07]);
        compound.extend_from_slice(&[
            0x8F, 0xCE, 0x00, 0x03, 0, 0, 0, 7, 0, 0, 0, 0, b'R', b'E', b'M', b'B', 0, 0, 0, 0,
        ]);
        let mut scratch = Vec::new();
        let relayed = translate_report(Some(&forward), Some(&reverse), &compound, &mut scratch)
            .expect("forwarded");
        assert!(std::ptr::eq(relayed.as_ptr(), compound.as_ptr()));
    }

    #[test]
    fn a_flow_that_renumbers_drops_what_it_cannot_translate_and_translates_remb_and_app() {
        // The flow renames the SSRC it carries (7); the other direction's flow (2) renames its own.
        let forward = EgressTrack::default();
        forward.resolve_lost();
        let Admission::Rewrite { ssrc: relayed, .. } = forward.admit(&rtp(1, 160, 7)) else {
            panic!("a flow that lost the stream renames it");
        };
        forward.commit();
        let mut compound = receiver_report(7, &[]);
        // An extended report (RFC 3611), and an APP packet from the stream's source.
        compound.extend_from_slice(&[0x80, 0xCF, 0x00, 0x01, 0, 0, 0, 7]);
        compound.extend_from_slice(&[0x80, 0xCC, 0x00, 0x02, 0, 0, 0, 7, b'T', b'E', b'S', b'T']);
        let mut scratch = Vec::new();
        let translated =
            translate_report(Some(&forward), None, &compound, &mut scratch).expect("translated");
        // The report and the APP packet stay, under the relayed SSRC; the XR is gone and counted.
        assert_eq!(translated.len(), 8 + 12);
        assert_eq!(word(translated, 4), relayed);
        assert_eq!(word(translated, 12), relayed);
        assert_eq!(forward.rtcp_withheld(), 1);
        // A compound of nothing but what it cannot translate is withheld whole.
        let xr = [0x80, 0xCF, 0x00, 0x01, 0, 0, 0, 7];
        assert!(translate_report(Some(&forward), None, &xr, &mut scratch).is_none());
    }

    #[test]
    fn a_packet_the_translation_drops_is_gone_from_the_buffer_the_wrappers_hand_back() {
        let forward = EgressTrack::default();
        forward.resolve_lost();
        let Admission::Rewrite { ssrc: relayed, .. } = forward.admit(&rtp(1, 160, 7)) else {
            panic!("a flow that lost the stream renames it");
        };
        forward.commit();
        let mut compound = receiver_report(7, &[]);
        compound.extend_from_slice(&[0x80, 0xCF, 0x00, 0x01, 0, 0, 0, 7]);
        // In place: what is left to send is the receiver report, under the relayed SSRC.
        let mut in_place = compound.clone();
        assert!(super::translate_report_in_place(Some(&forward), None, &mut in_place).is_some());
        assert_eq!(
            in_place.len(),
            8,
            "the extended report is not left in the buffer"
        );
        assert_eq!(word(&in_place, 4), relayed);
        // The same keeping what the sender sent.
        let mut kept = compound.clone();
        let mut original = Vec::new();
        let (translated, _) = super::translate_report_keeping_original(
            Some(&forward),
            [None, None],
            &mut kept,
            &mut original,
        )
        .expect("translated");
        assert!(translated);
        assert_eq!(kept.len(), 8);
        assert_eq!(original, compound);
    }

    #[test]
    fn a_stream_is_given_up_whole_and_the_one_that_stays_keeps_everything() {
        // A masking guarded flow. Stream 1 restarts, so it is renumbered and the last to go; eight
        // more streams follow, and the ninth stream gives up stream 2, the least recently seen of
        // those the flow relays as they are. Nothing of stream 2 is left to translate by, and
        // nothing of stream 1 is missing.
        let track = EgressTrack::default();
        track.guard();
        track.resolve_lost();
        let start = Instant::now();
        let at = |step: u64| start + std::time::Duration::from_millis(20 * step);
        track.admit_at(&rtp(5_000, 800_000, 1), at(0));
        track.commit();
        track.admit_at(&rtp(100, 5_000, 1), at(1));
        track.commit();
        for (step, ssrc) in (2u32..=9).enumerate() {
            track.admit_at(&rtp(1, 160, ssrc), at(step as u64 + 2));
            track.commit();
        }
        let mask = track
            .state
            .lock()
            .expect("lock")
            .fresh_mask
            .expect("masked");
        // A BYE naming stream 2 would leave under its own SSRC, which the receiver never saw.
        let mut bye = receiver_report(0x0BAD, &[]);
        bye.extend_from_slice(&[0x81, 0xCB, 0x00, 0x01, 0, 0, 0, 2]);
        let mut scratch = Vec::new();
        assert!(translate_report(Some(&track), None, &bye, &mut scratch).is_none());
        // And a report block about it, from the other direction.
        let report = receiver_report(0x0BAD, &[(2 ^ mask, 1)]);
        assert!(translate_report(None, Some(&track), &report, &mut scratch).is_none());
        // Stream 1 is still the flow's, by name and by number: the receiver's 5001 was its 100.
        let mut bye = receiver_report(0x0BAD, &[]);
        bye.extend_from_slice(&[0x81, 0xCB, 0x00, 0x01, 0, 0, 0, 1]);
        let translated =
            translate_report(Some(&track), None, &bye, &mut scratch).expect("translated");
        assert_eq!(word(translated, 12), 1 ^ mask);
        let report = receiver_report(0x0BAD, &[(1 ^ mask, 5_001)]);
        let translated =
            translate_report(None, Some(&track), &report, &mut scratch).expect("translated");
        assert_eq!((word(translated, 8), word(translated, 16)), (1, 100));
    }

    #[test]
    fn counts_adjusted_for_a_restart_are_what_goes_out_on_a_flow_with_no_other_offset() {
        let forward = EgressTrack::guarded();
        send(&forward, 5_000, 800_000, 7);
        let mut scratch = Vec::new();
        let first = counted_sender_report_at(7, 10, 800_000, 100, 16_000);
        assert!(translate_report(Some(&forward), None, &first, &mut scratch).is_some());
        // The incoming numbering is forgotten and the stream resumes 1000 on, in order: no numbers
        // move, but the source's counts restart.
        forward.forget_incoming();
        send(&forward, 6_000, 960_000, 7);
        let restarted = counted_sender_report_at(7, 20, 960_160, 5, 800);
        let translated = translate_report(Some(&forward), None, &restarted, &mut scratch)
            .expect("translated")
            .to_vec();
        assert_eq!(
            word(&translated, 20),
            105,
            "the total carried over is what is sent"
        );
        let next = counted_sender_report_at(7, 30, 960_320, 8, 1_280);
        let translated = translate_report(Some(&forward), None, &next, &mut scratch)
            .expect("translated")
            .to_vec();
        assert_eq!(word(&translated, 20), 108, "and the next continues from it");
    }

    #[test]
    fn an_unsettled_cycle_settles_across_a_wrap_the_two_numberings_crossed_together() {
        let track = EgressTrack::guarded();
        send(&track, 45_000, 7_200_000, 7);
        track.forget_incoming();
        // Resumes at 65530, more than a quarter of the space from the record, so the cycle is
        // unknown; then eight more in order, through the wrap to 2.
        let mut sequence = 65_530u16;
        let mut timestamp = 10_000_000u32;
        send(&track, sequence, timestamp, 7);
        for _ in 0..8 {
            sequence = sequence.wrapping_add(1);
            timestamp += 160;
            send(&track, sequence, timestamp, 7);
        }
        assert_eq!(sequence, 2);
        // The receiver's extended highest sequence number is 65538 (cycle 1, sequence 2), and the
        // sender is in the same cycle: nothing moves.
        let report = receiver_report(0x0BAD, &[(7, 65_538)]);
        let mut scratch = Vec::new();
        let translated = translate_report(None, Some(&track), &report, &mut scratch)
            .expect("the cycle is known again");
        assert_eq!(word(translated, 16), 65_538);
    }

    #[test]
    fn a_sender_report_that_cannot_be_placed_in_an_epoch_is_withheld_and_moves_no_state() {
        let track = EgressTrack::guarded();
        send(&track, 5000, 800_000, 7);
        assert_eq!(
            track.sender_counts(0, 7, 10, 0, 1000, 160_000),
            Some((1000, 160_000))
        );
        // Delayed (older by its NTP timestamp) or repeated, while the counts are the source's own
        // and no restart is in sight: there is no epoch to mistake, and it goes on as sent.
        assert_eq!(
            track.sender_counts(0, 7, 5, 0, 900, 144_000),
            Some((900, 144_000))
        );
        assert_eq!(
            track.sender_counts(0, 7, 10, 0, 1000, 160_000),
            Some((1000, 160_000))
        );
        // The source restarts; the next newer report is the new epoch, carried on from 1000.
        send(&track, 100, 5_000, 7);
        assert_eq!(
            track.sender_counts(0, 7, 20, 0, 5, 800),
            Some((1005, 160_800))
        );
        // A delayed report of the old epoch must not be relayed under the new base, nor raw.
        assert_eq!(track.sender_counts(0, 7, 15, 0, 990, 158_400), None);
        assert_eq!(
            track.sender_counts(0, 7, 30, 0, 8, 1_280),
            Some((1008, 161_280))
        );
    }

    #[test]
    fn the_ntp_order_of_reports_is_a_serial_number_order_that_survives_the_wrap() {
        let track = EgressTrack::guarded();
        send(&track, 5000, 800_000, 7);
        let late = u64::MAX - 5;
        assert_eq!(
            track.sender_counts(0, 7, late, 0, 10, 1_600),
            Some((10, 1_600))
        );
        // The source restarts, so the order is what places its reports from here.
        send(&track, 100, 5_000, 7);
        // 3 after the wrap is newer than `u64::MAX - 5`, not older.
        assert_eq!(
            track.sender_counts(0, 7, 3, 0, 20, 3_200),
            Some((20, 3_200))
        );
        // Half the space or more ahead is not told apart from behind: a clock step is withheld.
        assert_eq!(track.sender_counts(0, 7, 3 + (1 << 63), 0, 30, 4_800), None);
    }

    #[test]
    fn a_restart_is_the_first_newer_report_whose_counts_decrease() {
        let track = EgressTrack::guarded();
        send(&track, 5000, 800_000, 7);
        assert_eq!(
            track.sender_counts(0, 7, 10, 0, 1200, 192_000),
            Some((1200, 192_000))
        );
        send(&track, 100, 5_000, 7);
        // The source still reports its old total once after the restart: not a decrease.
        assert_eq!(
            track.sender_counts(0, 7, 20, 0, 1210, 193_600),
            Some((1210, 193_600))
        );
        // Then it starts again: the highest total known is the base.
        assert_eq!(
            track.sender_counts(0, 7, 30, 0, 4, 640),
            Some((1214, 194_240))
        );
    }

    /// RFC 3550 §6.4.1: the counts are totals since the source started sending, so the receiver
    /// never reads one below what it has read. A report without a wallclock that arrives after a
    /// newer one cannot be told from it by its NTP time, and under a restart base it would go out
    /// below the total already relayed: it is withheld (§7.2) and moves nothing.
    #[test]
    fn a_report_that_would_run_the_relayed_totals_backwards_is_withheld_and_moves_no_state() {
        let forward = EgressTrack::guarded();
        send(&forward, 5_000, 800_000, 7);
        let mut scratch = Vec::new();
        let first = counted_sender_report_at(7, 0, 800_000, 100, 16_000);
        assert!(translate_report(Some(&forward), None, &first, &mut scratch).is_some());
        // The source restarts its numbering and its counts: the base is the 100 that was sent.
        send(&forward, 100, 5_000, 7);
        let sixth = counted_sender_report_at(7, 0, 5_320, 6, 960);
        let translated = translate_report(Some(&forward), None, &sixth, &mut scratch)
            .expect("the first report of the new epoch")
            .to_vec();
        assert_eq!(
            (word(&translated, 20), word(&translated, 24)),
            (106, 16_960)
        );
        // The report before it arrives after it: 105 is below the 106 the receiver has read.
        let fifth = counted_sender_report_at(7, 0, 5_160, 5, 800);
        assert!(translate_report(Some(&forward), None, &fifth, &mut scratch).is_none());
        // Nothing moved: the next report is carried on from the same base and the same last count.
        let seventh = counted_sender_report_at(7, 0, 5_480, 7, 1_120);
        let translated = translate_report(Some(&forward), None, &seventh, &mut scratch)
            .expect("the next report in order")
            .to_vec();
        assert_eq!(
            (word(&translated, 20), word(&translated, 24)),
            (107, 17_120)
        );
    }

    /// The floor is told by serial-number arithmetic: a total that wrapped is ahead, not behind, and
    /// either count alone going backwards withholds the report.
    #[test]
    fn the_floor_of_the_relayed_totals_respects_the_wrap_of_a_count() {
        let track = EgressTrack::guarded();
        send(&track, 5_000, 800_000, 7);
        assert_eq!(
            track.sender_counts(0, 7, 10, 0, u32::MAX - 10, 1_000),
            Some((u32::MAX - 10, 1_000))
        );
        // The source restarts its numbering and its counts: the base is what was relayed.
        send(&track, 100, 5_000, 7);
        assert_eq!(
            track.sender_counts(0, 7, 20, 0, 9, 200),
            Some((u32::MAX - 1, 1_200))
        );
        // The relayed packet total wraps: 1 is two packets on.
        assert_eq!(track.sender_counts(0, 7, 30, 0, 12, 300), Some((1, 1_300)));
        // A newer report whose packet total is behind, then one whose octet total is.
        assert_eq!(track.sender_counts(0, 7, 40, 0, 11, 400), None);
        assert_eq!(track.sender_counts(0, 7, 50, 0, 13, 250), None);
        // Neither moved the record: the next report in order is relayed.
        assert_eq!(track.sender_counts(0, 7, 60, 0, 13, 350), Some((2, 1_350)));
    }

    /// A restarted stream whose 6 went out as 1006, handed to another owner and taken back under
    /// the same SSRC (RFC 3550 §6.4.1: cumulative for as long as the SSRC is sent).
    fn handed_over_after_1006() -> (SenderTotals, StreamPosition) {
        let old = EgressTrack::guarded();
        send(&old, 5_000, 800_000, 7);
        assert_eq!(
            old.sender_counts(0, 7, 10, 0, 1_000, 160_000),
            Some((1_000, 160_000))
        );
        send(&old, 100, 5_000, 7);
        assert_eq!(
            old.sender_counts(0, 7, 20, 0, 6, 960),
            Some((1_006, 160_960))
        );
        let totals = old.sender_totals();
        let last = old.seal().expect("sent").position;
        let next = StreamPosition {
            sequence: last.sequence.wrapping_add(1),
            timestamp: last.timestamp.wrapping_add(160),
            ..last
        };
        (totals, next)
    }

    #[test]
    fn the_totals_of_a_streams_reports_go_with_it_to_the_flow_that_takes_it_over() {
        let (totals, next) = handed_over_after_1006();
        let track = EgressTrack::continuing(Some(next));
        track.guard();
        track.adopt_sender_totals(&totals);
        send(&track, 101, 5_160, 7);
        assert_eq!(
            track.sender_counts(0, 7, 30, 0, 7, 1_120),
            Some((1_007, 161_120))
        );
        // Without them the same report is the first of its source, relayed as sent.
        let bare = EgressTrack::continuing(Some(next));
        bare.guard();
        send(&bare, 101, 5_160, 7);
        assert_eq!(bare.sender_counts(0, 7, 30, 0, 7, 1_120), Some((7, 1_120)));
    }

    #[test]
    fn a_source_that_restarted_its_counts_while_its_stream_was_elsewhere_is_carried_on() {
        let (totals, next) = handed_over_after_1006();
        let track = EgressTrack::continuing(Some(next));
        track.guard();
        track.adopt_sender_totals(&totals.before_a_restart());
        send(&track, 101, 5_160, 7);
        // 2 is below the 6 last reported: the totals the receiver read are the base.
        assert_eq!(
            track.sender_counts(0, 7, 30, 0, 2, 320),
            Some((1_008, 161_280))
        );
    }

    #[test]
    fn a_flow_that_sends_under_fresh_ssrcs_carries_on_nobodys_totals() {
        let (totals, _) = handed_over_after_1006();
        let track = EgressTrack::guarded();
        track.resolve_lost();
        track.adopt_sender_totals(&totals);
        send(&track, 101, 5_160, 7);
        // The receiver reads a new SSRC: its first report is a first report.
        assert_eq!(track.sender_counts(0, 7, 30, 0, 7, 1_120), Some((7, 1_120)));
    }

    #[test]
    fn handed_over_totals_are_named_by_the_ssrc_the_receiver_reads() {
        // The old flow sent source 7 under a fresh SSRC.
        let old = EgressTrack::guarded();
        old.resolve_lost();
        let (_, _, relayed_ssrc) = send(&old, 10, 1_600, 7);
        assert_ne!(relayed_ssrc, 7);
        assert_eq!(
            old.sender_counts(0, 7, 10, 0, 100, 16_000),
            Some((100, 16_000))
        );
        let totals = old.sender_totals().before_a_restart();
        let track = EgressTrack::guarded();
        track.adopt_sender_totals(&totals);
        // The stream the receiver read those totals of is the relayed one, carried on from them...
        assert_eq!(
            track.sender_counts(0, relayed_ssrc, 20, 0, 5, 800),
            Some((105, 16_800))
        );
        // ...and the source's own SSRC is a stream the receiver has not read before.
        assert_eq!(track.sender_counts(0, 7, 20, 0, 5, 800), Some((5, 800)));
    }

    /// A stream the flow gave up keeps the totals its receiver read in the record of what was
    /// given up, and the receiver still holds them when the flow changes owner: the stream that
    /// returns to the next owner carries on from them (RFC 3550 §6.4.1).
    #[test]
    fn the_totals_of_a_stream_the_flow_gave_up_go_with_the_hand_over_too() {
        let old = EgressTrack::guarded();
        send(&old, 5_000, 800_000, 7);
        assert_eq!(
            old.sender_counts(0, 7, 10, 0, 1_000, 160_000),
            Some((1_000, 160_000))
        );
        send(&old, 100, 5_000, 7);
        assert_eq!(
            old.sender_counts(0, 7, 20, 0, 6, 960),
            Some((1_006, 160_960))
        );
        // Eight more streams, each renumbered too: the record of 7, the one seen longest ago, is
        // given up for them.
        for ssrc in 20u32..28 {
            send(&old, 5_000, 800_000, ssrc);
            send(&old, 100, 5_000, ssrc);
        }
        assert_eq!(old.sender_counts(0, 7, 30, 0, 7, 1_120), None, "given up");
        let totals = old.sender_totals();
        let last = old.seal().expect("sent").position;
        let track = EgressTrack::continuing(Some(StreamPosition {
            sequence: last.sequence.wrapping_add(1),
            ..last
        }));
        track.guard();
        track.adopt_sender_totals(&totals);
        // Still given up to the new owner: a report of it is not relayed as a first report.
        assert_eq!(track.sender_counts(0, 7, 30, 0, 7, 1_120), None);
        // Its RTP returns, and its counts carry on from what the receiver read.
        send(&track, 101, 5_160, 7);
        assert_eq!(
            track.sender_counts(0, 7, 40, 0, 7, 1_120),
            Some((1_007, 161_120))
        );
    }

    /// The next owner made its record of a stream before it adopted the hand-over, and the
    /// previous owner had given that stream up: the totals it remembered still go on.
    #[test]
    fn the_totals_of_a_given_up_stream_reach_a_record_the_next_owner_already_made() {
        let old = EgressTrack::guarded();
        send(&old, 5_000, 800_000, 7);
        assert!(old.sender_counts(0, 7, 10, 0, 1_000, 160_000).is_some());
        send(&old, 100, 5_000, 7);
        assert_eq!(
            old.sender_counts(0, 7, 20, 0, 6, 960),
            Some((1_006, 160_960))
        );
        for ssrc in 20u32..28 {
            send(&old, 5_000, 800_000, ssrc);
            send(&old, 100, 5_000, ssrc);
        }
        assert_eq!(old.sender_counts(0, 7, 30, 0, 7, 1_120), None, "given up");
        let totals = old.sender_totals();
        let track = EgressTrack::guarded();
        send(&track, 101, 5_160, 7);
        track.adopt_sender_totals(&totals);
        assert_eq!(
            track.sender_counts(0, 7, 40, 0, 7, 1_120),
            Some((1_007, 161_120))
        );
    }

    /// A flow that lost count of what it gave up cannot say a source is new to its receiver, and
    /// neither can the flow that takes its streams over (RFC 3550 §7.2).
    #[test]
    fn a_flow_that_lost_count_of_what_it_gave_up_hands_that_on() {
        let old = EgressTrack::guarded();
        for ssrc in 1u32..=17 {
            send(&old, 5_000, 800_000, ssrc);
            send(&old, 100, 5_000, ssrc);
        }
        assert_eq!(
            old.sender_counts(0, 1, 10, 0, 5, 800),
            None,
            "lost count of"
        );
        let totals = old.sender_totals();
        let track = EgressTrack::guarded();
        track.adopt_sender_totals(&totals);
        assert_eq!(track.sender_counts(0, 1, 10, 0, 5, 800), None);
        assert!(track.renumbers());
    }

    /// An owner that relays the streams' reports and none of their RTP (the actor that holds the
    /// call) runs the same track: the reports are held to the totals handed on, a compound that
    /// was not sent has moved nothing, and what it hands back has moved with what it relayed.
    #[test]
    fn an_owner_that_relays_only_reports_holds_them_to_the_handed_totals() {
        let (totals, _) = handed_over_after_1006();
        let holder = EgressTrack::guarded();
        holder.adopt_sender_totals(&totals);
        let counts = |compound: &[u8], index: usize| {
            (
                word(compound, index * 28 + 20),
                word(compound, index * 28 + 24),
            )
        };
        let mut scratch = Vec::new();
        // Two reports of the stream and one of a stream the totals do not name.
        let mut compound = counted_sender_report_at(7, 30, 0, 7, 1_120);
        compound.extend(counted_sender_report_at(9, 30, 0, 3, 480));
        compound.extend(counted_sender_report_at(7, 40, 0, 8, 1_280));
        // Not sent: the same compound is placed again.
        assert!(super::translate_report(Some(&holder), None, &compound, &mut scratch).is_some());
        let relayed =
            translate_report(Some(&holder), None, &compound, &mut scratch).expect("placed");
        assert_eq!(counts(relayed, 0), (1_007, 161_120));
        assert_eq!(counts(relayed, 1), (3, 480), "its source's own words");
        assert_eq!(counts(relayed, 2), (1_008, 161_280));
        // A compound whose second report is older than what was relayed is withheld whole, and
        // its first report has moved nothing: the same one is carried on afterwards.
        let mut late = counted_sender_report_at(7, 50, 0, 9, 1_440);
        late.extend(counted_sender_report_at(7, 35, 0, 7, 1_120));
        assert!(translate_report(Some(&holder), None, &late, &mut scratch).is_none());
        let relayed =
            translate_report(Some(&holder), None, &late[..28], &mut scratch).expect("placed");
        assert_eq!(counts(relayed, 0), (1_009, 161_440));
        // One that would take the receiver's totals back is withheld too.
        let back = counted_sender_report_at(7, 55, 0, 5, 800);
        assert!(translate_report(Some(&holder), None, &back, &mut scratch).is_none());
        // What the next owner adopts has moved with what was relayed.
        let track = EgressTrack::guarded();
        track.adopt_sender_totals(&holder.sender_totals().before_a_restart());
        send(&track, 101, 5_160, 7);
        assert_eq!(
            track.sender_counts(0, 7, 60, 0, 10, 1_600),
            Some((1_010, 161_600))
        );
    }

    #[test]
    fn a_stream_with_no_room_in_the_next_owners_table_is_remembered_as_given_up() {
        let (totals, _) = handed_over_after_1006();
        let full = EgressTrack::guarded();
        for ssrc in 20u32..28 {
            send(&full, 10, 1_600, ssrc);
        }
        full.adopt_sender_totals(&totals);
        assert_eq!(full.sender_counts(0, 7, 30, 0, 7, 1_120), None);
        assert!(SenderTotals::default().before_a_restart().handed.is_none());
    }

    /// A stream that came back to a flow that had lost count of what it gave up cannot have its
    /// reports placed (RFC 3550 §7.2), and no more by the flow that takes it over, though that flow
    /// made its record of the stream before it was handed anything.
    #[test]
    fn a_stream_the_previous_owner_could_not_place_stays_unplaceable_in_a_record_made_before() {
        let old = EgressTrack::guarded();
        for ssrc in 1u32..=17 {
            send(&old, 5_000, 800_000, ssrc);
            send(&old, 100, 5_000, ssrc);
        }
        send(&old, 200, 9_000, 1);
        let mut scratch = Vec::new();
        let report = counted_sender_report_at(1, 10, 9_160, 5, 800);
        assert!(translate_report(Some(&old), None, &report, &mut scratch).is_none());
        let totals = old.sender_totals();
        let last = old.seal().expect("sent").position;
        assert_eq!(last.ssrc, 1);
        // The record of the continued stream exists before the hand-over is adopted.
        let track = EgressTrack::continuing(Some(StreamPosition {
            sequence: last.sequence.wrapping_add(1),
            timestamp: last.timestamp.wrapping_add(160),
            ..last
        }));
        track.guard();
        track.adopt_sender_totals(&totals);
        send(&track, 201, 9_160, 1);
        let report = counted_sender_report_at(1, 20, 9_320, 6, 960);
        assert!(translate_report(Some(&track), None, &report, &mut scratch).is_none());
    }

    /// The previous owner had lost count of what it gave up, and the stream is one it does not
    /// name: it may be one of those, whatever record the next owner already made of it.
    #[test]
    fn a_record_made_before_a_hand_over_that_lost_count_and_does_not_name_it_is_unplaceable() {
        let old = EgressTrack::guarded();
        for ssrc in 1u32..=17 {
            send(&old, 5_000, 800_000, ssrc);
            send(&old, 100, 5_000, ssrc);
        }
        let totals = old.sender_totals();
        let mut scratch = Vec::new();
        for (ssrc, placed) in [(1, false), (17, true)] {
            let track = EgressTrack::guarded();
            send(&track, 200, 9_000, ssrc);
            track.adopt_sender_totals(&totals);
            let report = counted_sender_report_at(ssrc, 10, 9_160, 5, 800);
            assert_eq!(
                translate_report(Some(&track), None, &report, &mut scratch).is_some(),
                placed,
                "stream {ssrc}"
            );
        }
    }

    #[test]
    fn totals_handed_over_never_replace_the_counts_a_flow_already_has() {
        let (totals, _) = handed_over_after_1006();
        let track = EgressTrack::guarded();
        send(&track, 10, 1_600, 7);
        assert_eq!(
            track.sender_counts(0, 7, 30, 0, 50, 8_000),
            Some((50, 8_000))
        );
        track.adopt_sender_totals(&totals);
        assert_eq!(
            track.sender_counts(0, 7, 40, 0, 51, 8_160),
            Some((51, 8_160))
        );
        // A flow with no counts hands nothing over.
        assert!(EgressTrack::guarded().sender_totals().handed.is_none());
    }

    #[test]
    fn counts_of_a_source_beyond_the_kept_sources_are_withheld_not_relayed_raw() {
        let track = EgressTrack::guarded();
        send(&track, 5000, 800_000, 7);
        // The stream the flow carries has one of the flow's records; the reports of seven other
        // sources take the rest, and an eighth is one more than the flow keeps.
        for ssrc in 100..100 + STREAM_SLOTS as u32 - 1 {
            assert_eq!(track.sender_counts(0, ssrc, 1, 0, 5, 800), Some((5, 800)));
        }
        assert_eq!(track.sender_counts(0, 999, 1, 0, 5, 800), None);
        assert_eq!(track.evictions(), 0, "a report gives no stream up");
    }

    #[test]
    fn every_sender_report_of_a_compound_is_translated_up_to_the_sources_kept() {
        let forward = EgressTrack::guarded();
        send(&forward, 5000, 800_000, 7);
        let first = counted_sender_report_at(7, 10, 800_000, 1000, 160_000);
        let mut datagram = first.clone();
        datagram.extend(counted_sender_report_at(20, 10, 1, 50, 8_000));
        datagram.extend(counted_sender_report_at(21, 10, 1, 51, 8_160));
        let mut scratch = Vec::new();
        assert!(translate_report(Some(&forward), None, &datagram, &mut scratch).is_some());
        send(&forward, 100, 5_000, 7);
        let compound_at = |ntp: u64| {
            let mut compound = Vec::new();
            for (index, ssrc) in [7u32, 20, 21, 22, 23, 24, 25, 26].into_iter().enumerate() {
                compound.extend(counted_sender_report_at(
                    ssrc,
                    ntp,
                    1,
                    5 + index as u32,
                    800,
                ));
            }
            compound
        };
        let compound = compound_at(20);
        let translated =
            translate_report(Some(&forward), None, &compound, &mut scratch).expect("translated");
        // The restarted source's counts carry on; the other seven are as sent; none is withheld.
        let packets = |datagram: &[u8], index: usize| word(datagram, index * 28 + 20);
        assert_eq!(packets(translated, 0), 1005);
        for index in 1..8 {
            assert_eq!(packets(translated, index), 5 + index as u32);
        }
        assert_eq!(forward.rtcp_withheld(), 0);
        // A ninth report is more than the flow keeps counts for: its sender info is withheld.
        let mut ninth = compound_at(30);
        ninth.extend(counted_sender_report_at(27, 30, 1, 9, 800));
        assert!(translate_report(Some(&forward), None, &ninth, &mut scratch).is_none());
        assert_eq!(forward.rtcp_withheld(), 1);
    }

    #[test]
    fn a_refused_compound_records_no_counts() {
        let forward = EgressTrack::guarded();
        send(&forward, 5000, 800_000, 7);
        assert_eq!(
            forward.sender_counts(0, 7, 10, 0, 1000, 160_000),
            Some((1000, 160_000))
        );
        send(&forward, 100, 5_000, 7);
        // A report of the new epoch followed by bytes that are no RTCP packet: refused whole.
        let mut refused = counted_sender_report_at(7, 20, 1, 5, 800);
        refused.extend_from_slice(&[0x80, 0xC9]);
        let mut scratch = Vec::new();
        assert!(translate_report(Some(&forward), None, &refused, &mut scratch).is_none());
        // Nothing of it was recorded: the next good report is still the restart.
        let good = counted_sender_report_at(7, 20, 1, 5, 800);
        let translated =
            translate_report(Some(&forward), None, &good, &mut scratch).expect("translated");
        assert_eq!(word(translated, 20), 1005);
    }

    #[test]
    fn counts_run_on_across_a_rekey_that_forgot_the_incoming_numbering() {
        let track = EgressTrack::guarded();
        send(&track, 5000, 800_000, 7);
        assert_eq!(
            track.sender_counts(0, 7, 10, 0, 300, 48_000),
            Some((300, 48_000))
        );
        track.forget_incoming();
        send(&track, 4, 90, 7);
        assert_eq!(
            track.sender_counts(0, 7, 20, 0, 2, 320),
            Some((302, 48_320))
        );
    }

    #[test]
    fn counts_that_keep_growing_through_a_restart_are_not_offset() {
        let track = EgressTrack::guarded();
        send(&track, 5000, 800_000, 7);
        assert_eq!(
            track.sender_counts(0, 7, 10, 0, 100, 16_000),
            Some((100, 16_000))
        );
        send(&track, 100, 5_000, 7);
        assert_eq!(
            track.sender_counts(0, 7, 20, 0, 120, 19_200),
            Some((120, 19_200))
        );
    }

    #[test]
    fn a_compound_is_translated_into_a_copy_and_the_original_is_kept() {
        let forward = EgressTrack::continuing(Some(StreamPosition {
            ssrc: 7,
            sequence: 1001,
            timestamp: 160_160,
            cycles: 0,
        }));
        send(&forward, 50, 8000, 7);
        let sender_report = [
            0x80, 0xC8, 0x00, 0x06, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x02, 0x00, 0x00, 0x1F, 0x40, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x01, 0x20,
        ];
        let mut scratch = Vec::new();
        let relayed = translate_report(Some(&forward), None, &sender_report, &mut scratch)
            .expect("translated");
        // 8000 + (160_160 - 8000)
        assert_eq!(relayed[16..20], 160_160u32.to_be_bytes());
        assert_eq!(sender_report[16..20], 8000u32.to_be_bytes());
        let mut in_place = sender_report.to_vec();
        assert!(translate_report_in_place(
            Some(&forward),
            None,
            &mut in_place
        ));
        assert_eq!(in_place[16..20], 160_160u32.to_be_bytes());
    }

    #[test]
    fn nothing_is_copied_when_nothing_is_renumbered() {
        let forward = EgressTrack::default();
        let reverse = EgressTrack::default();
        let datagram = [0x80, 0xC8, 0x00, 0x01, 0x00, 0x00, 0x00, 0x07];
        let mut scratch = Vec::new();
        let relayed = translate_report(Some(&forward), Some(&reverse), &datagram, &mut scratch)
            .expect("forwarded");
        assert!(std::ptr::eq(relayed.as_ptr(), datagram.as_ptr()));
        assert!(scratch.is_empty());
    }

    #[test]
    fn a_malformed_compound_on_a_renumbering_flow_is_not_forwarded() {
        let forward = EgressTrack::awaiting();
        forward.resolve_lost();
        let mut scratch = Vec::new();
        assert!(
            translate_report(Some(&forward), None, &[0x80, 0xC8, 0x00], &mut scratch).is_none()
        );
        let mut garbage = vec![0x40, 0xC8, 0x00, 0x01, 0, 0, 0, 7];
        assert!(!translate_report_in_place(
            Some(&forward),
            None,
            &mut garbage
        ));
        assert_eq!(garbage, [0x40, 0xC8, 0x00, 0x01, 0, 0, 0, 7]);
    }

    #[test]
    fn the_reverse_track_translates_what_a_packet_reports_on() {
        // The sender's stream is relayed under a fresh SSRC (the reverse track); the packet that
        // travels the other way is a receiver report whose block names it.
        let reverse = EgressTrack::awaiting();
        reverse.resolve_lost();
        let (_, _, relayed_ssrc) = send(&reverse, 700, 112_000, 0x0A0A_0A0A);
        let forward = EgressTrack::default();
        let mut report = vec![
            0x81, 0xC9, 0x00, 0x07, 0x00, 0x00, 0x00, 0x09, // reporter
        ];
        report.extend_from_slice(&relayed_ssrc.to_be_bytes());
        report.extend_from_slice(&[0; 20]);
        assert!(translate_report_in_place(
            Some(&forward),
            Some(&reverse),
            &mut report
        ));
        assert_eq!(report[8..12], 0x0A0A_0A0Au32.to_be_bytes());
    }

    #[test]
    fn a_report_on_a_continuation_that_wraps_the_low_half_returns_to_the_senders_cycle() {
        // The previous owner's next packet would have been 1000; the peer's first is 50000.
        let track = EgressTrack::continuing(Some(StreamPosition {
            ssrc: 7,
            sequence: 1000,
            timestamp: 160_000,
            cycles: 0,
        }));
        send(&track, 50_000, 8_000, 7);
        send(&track, 50_001, 8_160, 7);
        let mut scratch = Vec::new();
        // The receiver reports 1001 of the stream it was sent, in cycle 0 and in cycle 1.
        for (reported, sent) in [(1_001u32, 50_001u32), (0x0001_03E9, 0x0001_C351)] {
            let report = receiver_report(9, &[(7, reported)]);
            let relayed =
                translate_report(None, Some(&track), &report, &mut scratch).expect("translated");
            assert_eq!(word(relayed, 16), sent, "reported {reported:#x}");
        }
    }

    #[test]
    fn rtcp_naming_a_stream_before_the_continuations_first_packet_withholds_the_whole_compound() {
        let track = EgressTrack::continuing(Some(StreamPosition {
            ssrc: 7,
            sequence: 1000,
            timestamp: 160_000,
            cycles: 0,
        }));
        assert!(
            track.renumbers(),
            "the flow will renumber what it takes over"
        );
        let mut scratch = Vec::new();
        // The sender's report cannot be given a timestamp yet: the whole compound is withheld.
        let sender_report = counted_sender_report(7, 8_000, 10, 1_600);
        assert!(translate_report(Some(&track), None, &sender_report, &mut scratch).is_none());
        // So is a report with a block about it (its sequence number is in no numbering yet), once.
        let report = receiver_report(9, &[(7, 1_001), (8, 1_001)]);
        assert!(translate_report(None, Some(&track), &report, &mut scratch).is_none());
        assert_eq!(
            track.rtcp_withheld(),
            2,
            "each withheld compound is counted once"
        );
        // The first packet fixes the offset, and the same sender report is then translated whole.
        send(&track, 50, 8_000, 7);
        let relayed =
            translate_report(Some(&track), None, &sender_report, &mut scratch).expect("translated");
        assert_eq!(word(relayed, 16), 160_000);
    }

    #[test]
    fn the_counts_before_a_flows_first_restart_are_known_when_it_comes() {
        // A guarded flow forwards a continuous stream and its reports unchanged...
        let track = EgressTrack::guarded();
        let mut scratch = Vec::new();
        for sequence in 100..105u16 {
            send(&track, sequence, u32::from(sequence) * 160, 7);
        }
        let before = counted_sender_report(7, 16_000, 1_000, 160_000);
        assert_eq!(
            translate_report(Some(&track), None, &before, &mut scratch),
            Some(before.as_slice()),
            "nothing renumbered yet"
        );
        // ...then the source restarts its numbering and its counts under the same SSRC.
        send(&track, 5, 800, 7);
        let after = counted_sender_report(7, 960, 5, 800);
        let relayed =
            translate_report(Some(&track), None, &after, &mut scratch).expect("translated");
        assert_eq!(
            (word(relayed, 20), word(relayed, 24)),
            (1_005, 160_800),
            "the receiver of the relayed SSRC never sees its totals run backwards"
        );
    }

    #[test]
    fn a_compound_takes_one_lock_per_track_however_many_streams_it_names() {
        let forward = EgressTrack::guarded();
        let reverse = EgressTrack::guarded();
        for sequence in 100..105u16 {
            send(&forward, sequence, u32::from(sequence) * 160, 7);
        }
        send(&forward, 5, 800, 7);
        send(&reverse, 300, 48_000, 9);
        send(&reverse, 5, 800, 9);
        assert!(forward.renumbers() && reverse.renumbers());
        let blocks: Vec<(u32, u32)> = (0..31u32)
            .map(|index| (7 + index * 2, 40 + index))
            .collect();
        let report = receiver_report(9, &blocks);
        let mut scratch = Vec::new();
        SNAPSHOTS.with(|taken| taken.set(0));
        assert!(translate_report(Some(&forward), Some(&reverse), &report, &mut scratch).is_some());
        assert_eq!(SNAPSHOTS.with(Cell::get), 2, "one map per track");
        let mut in_place = report.clone();
        SNAPSHOTS.with(|taken| taken.set(0));
        assert!(translate_report_in_place(
            Some(&forward),
            Some(&reverse),
            &mut in_place
        ));
        assert_eq!(SNAPSHOTS.with(Cell::get), 2, "one map per track");
        let mut original = Vec::new();
        SNAPSHOTS.with(|taken| taken.set(0));
        assert_eq!(
            translate_report_keeping_original(
                Some(&forward),
                [Some(&reverse), Some(&forward)],
                &mut in_place,
                &mut original
            ),
            Some(true)
        );
        assert_eq!(SNAPSHOTS.with(Cell::get), 3, "one map per track");
    }

    /// Admit and commit a packet at `at`, returning the SSRC it went out under.
    fn send_at(track: &EgressTrack, sequence: u16, timestamp: u32, ssrc: u32, at: Instant) -> u32 {
        let admission = track.admit_at(&rtp(sequence, timestamp, ssrc), at);
        track.commit();
        match admission {
            Admission::Rewrite { ssrc, .. } => ssrc,
            Admission::Forward => ssrc,
            Admission::Refuse => panic!("refused"),
        }
    }

    #[test]
    fn a_given_up_stream_is_withheld_whatever_a_duplicate_of_another_refreshed() {
        // A masking guarded flow. Streams 1 to 8 each restart from 5000 to 100, so each is
        // renumbered; a duplicate of stream 1 then shows it alive without advancing what it sent.
        let track = EgressTrack::default();
        track.guard();
        track.resolve_lost();
        let start = Instant::now();
        let mut step = 0u64;
        let mut at = || {
            step += 1;
            start + std::time::Duration::from_millis(20 * step)
        };
        let mut relayed = [0u32; 10];
        for ssrc in 1u32..=8 {
            send_at(&track, 5_000, 800_000, ssrc, at());
            relayed[ssrc as usize] = send_at(&track, 100, 5_000, ssrc, at());
        }
        track.admit_at(&rtp(100, 5_000, 1), at());
        track.commit();
        // A ninth stream: one stream is given up for it, and it is given up whole.
        send_at(&track, 1, 160, 9, at());
        let mut scratch = Vec::new();
        // Stream 2 was the one: a block about it (the receiver's 5001 was the source's 100) must not
        // go back under numbers the source never sent.
        let report = receiver_report(0x0BAD, &[(relayed[2], 5_001)]);
        assert!(
            translate_report(None, Some(&track), &report, &mut scratch).is_none(),
            "a stream that was given up is not translated by what is left of it"
        );
        // Stream 1 is carried still, with everything the flow knows of it.
        let report = receiver_report(0x0BAD, &[(relayed[1], 5_001)]);
        let translated = translate_report(None, Some(&track), &report, &mut scratch)
            .expect("the stream that stayed is translated");
        assert_eq!((word(translated, 8), word(translated, 16)), (1, 100));
    }

    /// A guarded flow that continues stream 7 from the previous owner's 65000 at the peer's 1000,
    /// and has carried it on to the peer's 2000 (its own 66000, past the wrap).
    fn continued_past_the_wrap(at: &mut impl FnMut() -> Instant) -> EgressTrack {
        let track = EgressTrack::continuing(Some(StreamPosition {
            ssrc: 7,
            sequence: 65_000,
            cycles: 0,
            timestamp: 160_000,
        }));
        track.guard();
        for sequence in 1_000u16..2_000 {
            send_at(&track, sequence, u32::from(sequence) * 160, 7, at());
        }
        track
    }

    #[test]
    fn a_continued_stream_keeps_its_cycle_when_more_streams_than_the_flow_follows_arrive() {
        let start = Instant::now();
        let mut step = 0u64;
        let mut at = || {
            step += 1;
            start + std::time::Duration::from_millis(step)
        };
        let track = continued_past_the_wrap(&mut at);
        // Eight more streams, every one restarted so the flow renumbers it; the continued stream
        // advances before the last of them, so it is the most recent in what the flow sent.
        for ssrc in 11u32..=17 {
            send_at(&track, 5_000, 800_000, ssrc, at());
            send_at(&track, 100, 5_000, ssrc, at());
        }
        send_at(&track, 2_000, 320_000, 7, at());
        send_at(&track, 5_000, 800_000, 18, at());
        send_at(&track, 100, 5_000, 18, at());
        send_at(&track, 2_001, 320_160, 7, at());
        // The receiver's 66001 (cycle 1, 465) is the source's 2001: the wrap the continuation
        // crossed is counted once.
        let report = receiver_report(0x0BAD, &[(7, 66_001)]);
        let mut scratch = Vec::new();
        let translated = translate_report(None, Some(&track), &report, &mut scratch)
            .expect("the continued stream is known");
        assert_eq!(word(translated, 16), 2_001);
    }

    #[test]
    fn a_continued_stream_rebuilt_after_a_rekey_counts_the_continuations_wrap_once() {
        let start = Instant::now();
        let mut step = 0u64;
        let mut at = || {
            step += 1;
            start + std::time::Duration::from_millis(step)
        };
        let track = continued_past_the_wrap(&mut at);
        send_at(&track, 2_000, 320_000, 7, at());
        // The peer re-keys and carries on in order: the stream is followed anew, placed against
        // what the flow sent (66000), which is in the numbering after the continuation.
        track.forget_incoming();
        send_at(&track, 2_001, 320_160, 7, at());
        let report = receiver_report(0x0BAD, &[(7, 66_001)]);
        let mut scratch = Vec::new();
        let translated = translate_report(None, Some(&track), &report, &mut scratch)
            .expect("the continued stream is known");
        assert_eq!(word(translated, 16), 2_001);
    }

    #[test]
    fn more_sender_reports_than_a_compound_records_withhold_it_on_a_flow_that_renumbers_nothing() {
        // Nothing is renumbered and every report would go on as it is: the ninth is still more than
        // the flow can decide, so the compound does not take the path of one that needs nothing.
        let forward = EgressTrack::guarded();
        send(&forward, 5_000, 800_000, 7);
        let mut compound = Vec::new();
        for (index, ssrc) in [7u32, 20, 21, 22, 23, 24, 25, 26, 27]
            .into_iter()
            .enumerate()
        {
            compound.extend(counted_sender_report_at(
                ssrc,
                10,
                800_000,
                5 + index as u32,
                800,
            ));
        }
        let mut scratch = Vec::new();
        assert!(translate_report(Some(&forward), None, &compound, &mut scratch).is_none());
        assert_eq!(forward.rtcp_withheld(), 1);
        // The same for nine reports of one source, each newer than the last.
        let forward = EgressTrack::guarded();
        send(&forward, 5_000, 800_000, 7);
        let mut compound = Vec::new();
        for index in 0..9u32 {
            compound.extend(counted_sender_report_at(
                7,
                10 + u64::from(index),
                800_000,
                5 + index,
                800,
            ));
        }
        assert!(translate_report(Some(&forward), None, &compound, &mut scratch).is_none());
        assert_eq!(forward.rtcp_withheld(), 1);
    }

    #[test]
    fn a_forgotten_numbering_withholds_the_sources_reports_and_still_returns_what_was_sent() {
        let track = EgressTrack::guarded();
        send(&track, 5_000, 800_000, 7);
        // The source restarts: its 100 goes out as 5001.
        send(&track, 100, 5_000, 7);
        let mut scratch = Vec::new();
        let settled = counted_sender_report_at(7, 10, 5_160, 5, 800);
        assert!(translate_report(Some(&track), None, &settled, &mut scratch).is_some());
        // The peer starts a new association: how it numbers the stream from here is not known.
        track.forget_incoming();
        // The receiver's report is about what was sent, which the record still describes: its 5001
        // is the source's 100, not 5001 (RFC 3550 §7.1).
        let report = receiver_report(0x0BAD, &[(7, 5_001)]);
        let translated =
            translate_report(None, Some(&track), &report, &mut scratch).expect("translated");
        assert_eq!(word(translated, 16), 100);
        // The source's own Sender Report is in a numbering no packet has shown yet: withheld, not
        // sent with a timestamp the receiver would read against the old one (RFC 3550 §7.2).
        let early = counted_sender_report_at(7, 20, 320, 1, 160);
        assert!(translate_report(Some(&track), None, &early, &mut scratch).is_none());
        assert_eq!(track.rtcp_withheld(), 1);
        // What only names the source goes on: its SSRC is its own on a flow that renames nothing.
        let silent = receiver_report(7, &[]);
        let translated =
            translate_report(Some(&track), None, &silent, &mut scratch).expect("relayed");
        assert_eq!(word(translated, 4), 7);
        // Its next packet fixes the numbering, and a report that falls in it is translated.
        let Admission::Rewrite { timestamp, .. } =
            track.admit_with(&rtp(3, 160, 7), Instant::now(), |_| Some(5_001))
        else {
            panic!("a stream returning behind the sender is renumbered");
        };
        track.commit();
        let placed = counted_sender_report_at(7, 30, 320, 1, 160);
        let translated =
            translate_report(Some(&track), None, &placed, &mut scratch).expect("translated");
        assert_eq!(word(translated, 16), timestamp.wrapping_add(160));
        assert_eq!(word(translated, 20), 6, "and the counts carry on");
    }

    #[test]
    fn a_stream_a_masking_flow_follows_but_has_not_sent_is_withheld_until_it_has() {
        let track = EgressTrack::default();
        track.guard();
        track.resolve_lost();
        // Admitted, and not sent yet (the leg has still to protect it): the receiver knows no name
        // for the stream, and its own SSRC is not one a masking flow shows.
        let Admission::Rewrite { ssrc: relayed, .. } = track.admit(&rtp(1, 160, 7)) else {
            panic!("a flow that lost the stream renames it");
        };
        let mut bye = receiver_report(0x0BAD, &[]);
        bye.extend_from_slice(&[0x81, 0xCB, 0x00, 0x01, 0, 0, 0, 7]);
        let mut scratch = Vec::new();
        assert!(translate_report(Some(&track), None, &bye, &mut scratch).is_none());
        track.commit();
        let translated =
            translate_report(Some(&track), None, &bye, &mut scratch).expect("translated");
        assert_eq!(word(translated, 12), relayed);
    }

    #[test]
    fn a_given_up_stream_takes_its_counts_with_it_and_gets_them_back_when_it_returns() {
        let track = EgressTrack::guarded();
        let mut scratch = Vec::new();
        // Eight streams relayed as they are, each with a Sender Report: nothing is renumbered.
        for ssrc in 1u32..=8 {
            send(&track, 5_000, 800_000, ssrc);
            let report = counted_sender_report_at(ssrc, 10, 800_000, 100, 16_000);
            assert!(translate_report(Some(&track), None, &report, &mut scratch).is_some());
        }
        assert!(!track.renumbers());
        // A ninth gives up the first, whole: the totals its reports had shown go with it.
        send(&track, 5_000, 800_000, 9);
        assert_eq!(track.evictions(), 1);
        let report = counted_sender_report_at(1, 20, 800_160, 101, 16_160);
        assert!(
            translate_report(Some(&track), None, &report, &mut scratch).is_none(),
            "its counts cannot be carried on from a record the flow no longer has"
        );
        assert_eq!(track.rtcp_withheld(), 1);
        // The stream comes back, its counts restarted: the total the receiver saw is the base.
        send(&track, 6_000, 960_000, 1);
        let report = counted_sender_report_at(1, 30, 960_160, 5, 800);
        let translated =
            translate_report(Some(&track), None, &report, &mut scratch).expect("translated");
        assert_eq!((word(translated, 20), word(translated, 24)), (105, 16_800));
    }

    #[test]
    fn a_given_up_stream_that_returns_is_placed_against_what_the_flow_last_sent_of_it() {
        let track = EgressTrack::guarded();
        // Stream 1 runs through the wrap of the sequence number, then jumps to 40000, which the flow
        // renumbers: it has sent it up to extended 65541 (cycle 1, 5), the source's 40000.
        for sequence in (65_530u16..=65_535).chain(0..=4) {
            send(&track, sequence, u32::from(sequence) * 160, 1);
        }
        assert_eq!(send(&track, 40_000, 6_400_000, 1).0, 5);
        // Eight more renumbered streams: the first is given up, whole.
        for ssrc in 2u32..=9 {
            send(&track, 5_000, 800_000, ssrc);
            send(&track, 100, 5_000, ssrc);
        }
        let report = receiver_report(0x0BAD, &[(1, 65_541)]);
        let mut scratch = Vec::new();
        assert!(translate_report(None, Some(&track), &report, &mut scratch).is_none());
        // It returns, behind what the sender sent under its SSRC (5). What the flow last sent of it
        // came back with it, so it carries on in the cycle the receiver counts in and is not taken
        // for a stream in a cycle nobody can tell: the receiver's 65542 is the source's 40001
        // (RFC 3550 A.1).
        let admission = track.admit_with(&rtp(40_001, 6_400_160, 1), Instant::now(), |_| Some(5));
        track.commit();
        assert!(matches!(admission, Admission::Rewrite { sequence: 6, .. }));
        let report = receiver_report(0x0BAD, &[(1, 65_542)]);
        let translated =
            translate_report(None, Some(&track), &report, &mut scratch).expect("translated");
        assert_eq!(word(translated, 16), 40_001);
    }

    #[test]
    fn once_tombstones_overflow_a_report_of_a_source_the_flow_does_not_know_is_withheld() {
        let track = EgressTrack::guarded();
        // Seventeen streams, every one restarted: nine are given up, eight remembered.
        for ssrc in 1u32..=17 {
            send(&track, 5_000, 800_000, ssrc);
            send(&track, 100, 5_000, ssrc);
        }
        // The first one's counts, if it had any, are gone with its tombstone: a Sender Report of a
        // source the flow has no record of could be its, and is not relayed as a first report.
        let report = counted_sender_report_at(1, 10, 5_160, 5, 800);
        let mut scratch = Vec::new();
        assert!(translate_report(Some(&track), None, &report, &mut scratch).is_none());
        let report = counted_sender_report_at(99, 10, 5_160, 5, 800);
        assert!(translate_report(Some(&track), None, &report, &mut scratch).is_none());
        // A stream the flow carries keeps its reports.
        let report = counted_sender_report_at(17, 10, 5_160, 5, 800);
        assert!(translate_report(Some(&track), None, &report, &mut scratch).is_some());
    }

    #[test]
    fn a_resync_of_a_continued_stream_counts_the_continuation_once() {
        // Continued from the previous owner's 65000 at the peer's 1000, carried on to 1010.
        let track = EgressTrack::continuing(Some(StreamPosition {
            ssrc: 7,
            sequence: 65_000,
            cycles: 0,
            timestamp: 160_000,
        }));
        track.guard();
        for sequence in 1_000u16..=1_010 {
            send(&track, sequence, u32::from(sequence) * 160, 7);
        }
        // The peer jumps to 1300 and the sender refuses it: it stands at 200 of the next cycle.
        track.admit(&rtp(1_300, 208_000, 7));
        track.refused(&siphon_rtp_srtp::SrtpError::SequenceJump, |_| Some(200));
        let (sequence, _, _) = send(&track, 1_301, 208_160, 7);
        assert_eq!(sequence, 201, "after the sender's own position");
        // The receiver's 65737 (cycle 1, 201) is the source's 1301.
        let report = receiver_report(0x0BAD, &[(7, 65_737)]);
        let mut scratch = Vec::new();
        let translated =
            translate_report(None, Some(&track), &report, &mut scratch).expect("translated");
        assert_eq!(word(translated, 16), 1_301);
    }

    #[test]
    fn a_stream_sent_before_the_flow_was_guarded_is_forgotten_with_the_rest() {
        // The flow carried the stream before it fed an SRTP leg, so it follows no numbering of it
        // yet; the peer's new association still makes its next numbering unknown.
        let track = EgressTrack::default();
        send(&track, 5_000, 800_000, 7);
        track.guard();
        track.forget_incoming();
        let mut scratch = Vec::new();
        let early = counted_sender_report_at(7, 10, 320, 1, 160);
        assert!(translate_report(Some(&track), None, &early, &mut scratch).is_none());
        // Nor does it slip through in a compound that is not well formed, which a flow with
        // nothing to decide would pass as it came.
        let mut malformed = early.clone();
        malformed.extend_from_slice(&[0x80, 0xC9]);
        assert!(translate_report(Some(&track), None, &malformed, &mut scratch).is_none());
        send(&track, 5_001, 800_160, 7);
        let placed = counted_sender_report_at(7, 20, 800_320, 2, 320);
        assert!(translate_report(Some(&track), None, &placed, &mut scratch).is_some());
    }

    #[test]
    fn a_stream_that_returns_after_its_tombstone_was_overwritten_is_withheld_for_good() {
        let track = EgressTrack::guarded();
        // Stream 1 runs through the wrap of the sequence number, then jumps to 40000, which the
        // flow renumbers: it has sent it up to extended 65541 (cycle 1, 5). Its report is relayed.
        for sequence in (65_530u16..=65_535).chain(0..=4) {
            send(&track, sequence, u32::from(sequence) * 160, 1);
        }
        assert_eq!(send(&track, 40_000, 6_400_000, 1).0, 5);
        let mut scratch = Vec::new();
        let report = counted_sender_report_at(1, 10, 6_400_160, 100, 16_000);
        assert!(translate_report(Some(&track), None, &report, &mut scratch).is_some());
        // Sixteen more renumbered streams: the first is given up, and the seventeenth overwrites
        // its tombstone. Nothing is left of where it stood or of the totals it had shown.
        for ssrc in 2u32..=17 {
            send(&track, 5_000, 800_000, ssrc);
            send(&track, 100, 5_000, ssrc);
        }
        // It returns at 10, ahead of the 5 the sender last sent under its SSRC, so it goes out as
        // it is and the receiver reads it as 65546 (cycle 1). The flow cannot know that cycle.
        let start = Instant::now();
        let admission = track.admit_with(&rtp(10, 1_600, 1), start, |_| Some(5));
        track.commit();
        assert!(!matches!(admission, Admission::Refuse));
        let block = receiver_report(0x0BAD, &[(1, 65_546)]);
        assert!(
            translate_report(None, Some(&track), &block, &mut scratch).is_none(),
            "a block in a cycle the flow no longer knows is not passed as the source's"
        );
        // Nor are its Sender Reports first reports: the totals the receiver saw are lost.
        let report = counted_sender_report_at(1, 20, 1_760, 2, 320);
        assert!(translate_report(Some(&track), None, &report, &mut scratch).is_none());
        // Running in order settles nothing: the record it would settle against began at the
        // return, in a cycle that was a guess (RFC 3550 A.1; §7.2).
        for step in 1u16..=12 {
            let at = start + std::time::Duration::from_millis(20 * u64::from(step));
            let packet = rtp(10 + step, 1_600 + 160 * u32::from(step), 1);
            track.admit_with(&packet, at, |_| None);
            track.commit();
        }
        let block = receiver_report(0x0BAD, &[(1, 65_558)]);
        assert!(translate_report(None, Some(&track), &block, &mut scratch).is_none());
        let report = counted_sender_report_at(1, 30, 3_680, 14, 2_240);
        assert!(translate_report(Some(&track), None, &report, &mut scratch).is_none());
        // A stream the flow has carried since before anything was lost is not touched by this.
        let block = receiver_report(0x0BAD, &[(17, 105)]);
        assert!(translate_report(None, Some(&track), &block, &mut scratch).is_some());
    }

    #[test]
    fn a_ninth_sender_report_that_repeats_the_first_is_not_decided_by_the_first() {
        let forward = EgressTrack::guarded();
        send(&forward, 5_000, 800_000, 7);
        let mut compound = Vec::new();
        for index in 0..8u32 {
            compound.extend(counted_sender_report_at(
                7,
                10 + u64::from(index),
                800_000,
                5 + index,
                800,
            ));
        }
        // The ninth is the first again, octet for octet: one more than is decided (RFC 3550 §7.2).
        compound.extend(counted_sender_report_at(7, 10, 800_000, 5, 800));
        let mut scratch = Vec::new();
        assert!(translate_report(Some(&forward), None, &compound, &mut scratch).is_none());
        assert_eq!(forward.rtcp_withheld(), 1);
    }

    /// A flow that renumbers nothing of a source relays its reports as the source sent them, in
    /// whatever order its clock puts them: a wallclock that was set back must not silence the
    /// source toward its receiver until the clock has caught up (RFC 3550 §6.4.1, §7.1).
    #[test]
    fn a_report_whose_clock_stepped_back_is_relayed_as_sent_while_nothing_is_renumbered() {
        let forward = EgressTrack::guarded();
        send(&forward, 5_000, 800_000, 7);
        let mut scratch = Vec::new();
        for (ntp, timestamp, packets) in
            [(20, 800_000, 100), (10, 800_160, 110), (11, 800_320, 120)]
        {
            let report = counted_sender_report_at(7, ntp, timestamp, packets, packets * 160);
            assert_eq!(
                translate_report(Some(&forward), None, &report, &mut scratch),
                Some(&report[..]),
                "the report stamped {ntp}"
            );
        }
        assert_eq!(forward.rtcp_withheld(), 0);
        // Once the source restarts and its counts are carried on, the order is what places a
        // report: one that is not newer is withheld.
        send(&forward, 100, 5_000, 7);
        let restarted = counted_sender_report_at(7, 30, 5_160, 5, 800);
        let relayed =
            translate_report(Some(&forward), None, &restarted, &mut scratch).expect("placed");
        assert_eq!(word(relayed, 20), 125);
        let late = counted_sender_report_at(7, 25, 5_320, 6, 960);
        assert!(translate_report(Some(&forward), None, &late, &mut scratch).is_none());
    }

    /// A flow that forwards nothing yet (it awaits where its stream stands, and the totals that
    /// come with it) relays no report of that stream either, whichever port the report arrived on:
    /// one relayed now would go out as its source's first, and be what the flow counts on from
    /// (RFC 3550 §6.4.1, §7.2).
    #[test]
    fn a_flow_that_awaits_its_stream_relays_no_report_of_it() {
        let (totals, next) = handed_over_after_1006();
        let track = EgressTrack::awaiting();
        track.guard();
        let mut scratch = Vec::new();
        let early = counted_sender_report_at(7, 30, 5_160, 7, 1_120);
        assert!(super::translate_report(Some(&track), None, &early, &mut scratch).is_none());
        let mut in_place = early.clone();
        assert!(super::translate_report_in_place(Some(&track), None, &mut in_place).is_none());
        let mut original = Vec::new();
        assert!(super::translate_report_keeping_original(
            Some(&track),
            [None, None],
            &mut in_place,
            &mut original
        )
        .is_none());
        // Told where the stream stands, it carries on from the totals the receiver has read.
        track.adopt_sender_totals(&totals.before_a_restart());
        track.resolve(Some(next));
        send(&track, 101, 5_160, 7);
        assert_eq!(
            track.sender_counts(0, 7, 40, 0, 8, 1_280),
            Some((1_008, 161_280))
        );
    }

    /// A sender without a wallclock stamps its reports zero (RFC 3550 §6.4.1). A flow that follows
    /// no numbering has no epoch to place them in, ever, so it places them by arrival: they keep
    /// flowing after it adopted a stream's totals, carried on from them, and one that would take
    /// the receiver's totals back is still withheld.
    #[test]
    fn a_source_without_a_wallclock_keeps_its_reports_on_a_flow_that_follows_no_numbering() {
        let (totals, _) = handed_over_after_1006();
        let track = EgressTrack::default();
        track.adopt_sender_totals(&totals.before_a_restart());
        send(&track, 101, 5_160, 7);
        let mut scratch = Vec::new();
        let mut relay = |packets: u32| {
            let report = counted_sender_report_at(7, 0, 5_320, packets, packets * 160);
            translate_report(Some(&track), None, &report, &mut scratch).map(|sent| word(sent, 20))
        };
        assert_eq!(relay(8), Some(1_008));
        assert_eq!(relay(9), Some(1_009));
        assert_eq!(relay(10), Some(1_010));
        assert_eq!(relay(11), Some(1_011));
        // Not in order by arrival, and it would run the receiver's totals backwards.
        assert_eq!(relay(9), None);
        assert_eq!(relay(12), Some(1_012));
    }

    /// A compound that is refused is not read, so while a source's counts may be about to restart
    /// it is not passed as one with nothing to decide either (RFC 3550 §6.1, §6.4.1).
    #[test]
    fn a_malformed_compound_is_not_passed_while_a_sources_counts_may_restart() {
        let fresh = EgressTrack::default();
        send(&fresh, 5_000, 800_000, 7);
        // No base: the source's counts were its own all along, and are read as before a restart.
        let old = EgressTrack::guarded();
        send(&old, 5_000, 800_000, 7);
        assert!(old.sender_counts(0, 7, 10, 0, 100, 16_000).is_some());
        let track = EgressTrack::default();
        track.adopt_sender_totals(&old.sender_totals().before_a_restart());
        send(&track, 5_001, 800_160, 7);
        // A Sender Report whose length runs past the datagram.
        let mut malformed = counted_sender_report_at(7, 20, 800_320, 5, 800);
        malformed[3] = 9;
        let mut scratch = Vec::new();
        assert!(translate_report(Some(&fresh), None, &malformed, &mut scratch).is_some());
        assert!(translate_report(Some(&track), None, &malformed, &mut scratch).is_none());
    }

    /// A flow toward a plain party follows no restart of its streams' numbering, and still carries
    /// on the totals it adopted with a stream (RFC 3550 §6.4.1): the receiver read them under the
    /// same SSRC. Carrying them on does not make it a flow that renumbers: what names no count
    /// passes as it is.
    #[test]
    fn a_flow_that_follows_no_restarts_carries_on_the_totals_it_adopted() {
        let (totals, _) = handed_over_after_1006();
        let track = EgressTrack::default();
        track.adopt_sender_totals(&totals.before_a_restart());
        send(&track, 101, 5_160, 7);
        let mut scratch = Vec::new();
        // An extended report (RFC 3611) with a receiver report: nothing in it is a count.
        let mut other = vec![0x80, 0xC9, 0x00, 0x01, 0, 0, 0, 9];
        other.extend_from_slice(&[0x80, 0xCF, 0x00, 0x01, 0, 0, 0, 9]);
        assert_eq!(
            translate_report(Some(&track), None, &other, &mut scratch),
            Some(&other[..])
        );
        assert!(!track.renumbers());
        let report = counted_sender_report_at(7, 30, 5_320, 8, 1_280);
        let relayed = translate_report(Some(&track), None, &report, &mut scratch).expect("relayed");
        assert_eq!((word(relayed, 20), word(relayed, 24)), (1_008, 161_280));
    }

    #[test]
    fn a_repeated_sender_report_is_decided_as_the_repeat_it_is() {
        let forward = EgressTrack::guarded();
        send(&forward, 5_000, 800_000, 7);
        let mut scratch = Vec::new();
        let before = counted_sender_report_at(7, 5, 800_000, 100, 16_000);
        assert!(translate_report(Some(&forward), None, &before, &mut scratch).is_some());
        // The source restarts, and its counts with it: they are carried on from a base.
        send(&forward, 100, 5_000, 7);
        // Two reports in order, then the first again: the repeat is not newer than the second and
        // cannot be placed, whatever was decided of the report it repeats. Sent, the receiver would
        // read counts that run backwards (RFC 3550 §6.4.1).
        let mut compound = counted_sender_report_at(7, 10, 5_160, 5, 800);
        compound.extend(counted_sender_report_at(7, 20, 5_320, 6, 960));
        compound.extend(counted_sender_report_at(7, 10, 5_160, 5, 800));
        assert!(translate_report(Some(&forward), None, &compound, &mut scratch).is_none());
        assert_eq!(forward.rtcp_withheld(), 1);
    }

    #[test]
    fn a_packet_a_renumbering_flow_cannot_translate_is_cut_and_the_rest_goes_on_and_commits() {
        let forward = EgressTrack::guarded();
        send(&forward, 5_000, 800_000, 7);
        let mut scratch = Vec::new();
        let before = counted_sender_report_at(7, 5, 800_000, 100, 16_000);
        assert!(translate_report(Some(&forward), None, &before, &mut scratch).is_some());
        // The source restarts: its 100 goes out as 5001, and its counts restart with it.
        send(&forward, 100, 5_000, 7);
        let first = counted_sender_report_at(7, 10, 5_160, 5, 800);
        assert!(translate_report(Some(&forward), None, &first, &mut scratch).is_some());
        // A Sender Report the flow can translate, with an extended report (RFC 3611) it cannot:
        // the extended report is cut out, the Sender Report goes on translated (RFC 3550 §7.2).
        let alone = counted_sender_report_at(7, 20, 5_320, 6, 960);
        let mut compound = alone.clone();
        compound.extend_from_slice(&[0x80, 0xCF, 0x00, 0x01, 0, 0, 0, 7]);
        let expected = translate_report_uncommitted(&forward, &alone);
        let (translated, commit) =
            super::translate_report(Some(&forward), None, &compound, &mut scratch)
                .expect("the rest goes on");
        assert_eq!(translated, expected.as_slice());
        assert_ne!(
            word(translated, 16),
            5_320,
            "in the numbering the RTP went out with"
        );
        assert_eq!(forward.rtcp_withheld(), 1, "the cut packet is counted");
        // What it recorded is committed like any other compound that left: the same report again
        // is then no longer newer than the last (RFC 3550 §6.4.1), which it was until the commit.
        assert!(commit.is_some());
        forward.commit_report(commit);
        assert!(translate_report(Some(&forward), None, &alone, &mut scratch).is_none());
    }

    #[test]
    fn a_malformed_compound_is_not_passed_while_a_streams_next_numbering_is_not_known() {
        let track = EgressTrack::default();
        send(&track, 5_000, 800_000, 7);
        track.guard();
        track.forget_incoming();
        // Its Sender Reports are not read (RFC 3550 §6.1: the compound is refused), and one could
        // be of the stream whose numbering no packet has shown yet.
        let mut malformed = counted_sender_report_at(7, 10, 320, 1, 160);
        malformed.extend_from_slice(&[0x80, 0xC9]);
        let mut scratch = Vec::new();
        assert!(translate_report(Some(&track), None, &malformed, &mut scratch).is_none());
    }

    #[test]
    fn a_stream_given_up_while_its_next_numbering_is_not_known_keeps_its_reports_withheld() {
        let track = EgressTrack::guarded();
        // Relayed as it is, no counts carried: given up now, it would leave nothing behind.
        send(&track, 5_000, 800_000, 7);
        track.forget_incoming();
        // Eight more streams: the forgotten one is given up for the last.
        for ssrc in 20u32..28 {
            send(&track, 100, 16_000, ssrc);
        }
        // Its Sender Report is still in a numbering no packet has shown: not a first report of a
        // source the flow never carried (RFC 3550 §7.2).
        let early = counted_sender_report_at(7, 10, 320, 1, 160);
        let mut scratch = Vec::new();
        assert!(translate_report(Some(&track), None, &early, &mut scratch).is_none());
    }

    #[test]
    fn a_flow_that_only_renames_translates_a_returning_stream_exactly_with_no_tombstone() {
        // A flow that is not guarded moves no sequence number, timestamp or count of what it
        // carries: all it does is rename, by one mask for every stream. So a stream that returns
        // after its tombstone was overwritten has nothing the flow could have got wrong, unlike on
        // a guarded flow: its name is the same as before, and its numbers are its source's own.
        let track = EgressTrack::default();
        track.resolve_lost();
        let start = Instant::now();
        let mut first = 0;
        for (index, ssrc) in (1u32..=17).enumerate() {
            let at = start + std::time::Duration::from_millis(20 * index as u64);
            let Admission::Rewrite { ssrc: out, .. } = track.admit_at(&rtp(5, 800, ssrc), at)
            else {
                panic!("a flow that lost the stream sends under fresh SSRCs");
            };
            track.commit();
            if ssrc == 1 {
                first = out;
            }
        }
        let at = start + std::time::Duration::from_secs(1);
        let Admission::Rewrite {
            ssrc: again,
            sequence,
            timestamp,
        } = track.admit_at(&rtp(10, 1_600, 1), at)
        else {
            panic!("renamed");
        };
        track.commit();
        assert_eq!((again, sequence, timestamp), (first, 10, 1_600));
        // The receiver's block returns to the source under its own SSRC with the receiver's own
        // count of cycles, which no relay stood between (RFC 3550 §7.1).
        let block = receiver_report(0x0BAD, &[(first, 65_546)]);
        let mut scratch = Vec::new();
        let translated =
            translate_report(None, Some(&track), &block, &mut scratch).expect("translated");
        assert_eq!((word(translated, 8), word(translated, 16)), (1, 65_546));
        // The source's report goes on under the relayed name, its timestamp and counts as sent.
        let report = counted_sender_report_at(1, 10, 1_760, 2, 320);
        let translated =
            translate_report(Some(&track), None, &report, &mut scratch).expect("translated");
        assert_eq!(word(translated, 4), first);
        assert_eq!(
            (
                word(translated, 16),
                word(translated, 20),
                word(translated, 24)
            ),
            (1_760, 2, 320)
        );
    }

    #[test]
    fn the_first_report_a_receiver_was_shown_is_the_floor_after_the_numbering_was_forgotten() {
        let track = EgressTrack::guarded();
        send(&track, 5_000, 800_000, 7);
        // The stream's first Sender Report is translated, and still on its way out.
        let first = counted_sender_report_at(7, 10, 800_000, 100, 16_000);
        let mut scratch = Vec::new();
        let (_, commit) =
            super::translate_report(Some(&track), None, &first, &mut scratch).expect("relayed");
        // The peer starts a new association before the send is committed: the report was decided
        // under a numbering the stream no longer has.
        track.forget_incoming();
        track.commit_report(commit);
        // The stream carries on, and its source has restarted its counts. The receiver was shown
        // 100 packets under this SSRC: the totals carry on from there and never run backwards
        // (RFC 3550 §6.4.1: cumulative for as long as the SSRC is sent).
        send(&track, 5_001, 800_160, 7);
        let restarted = counted_sender_report_at(7, 20, 800_320, 5, 800);
        let translated =
            translate_report(Some(&track), None, &restarted, &mut scratch).expect("translated");
        assert_eq!((word(translated, 20), word(translated, 24)), (105, 16_800));
    }

    #[test]
    fn the_first_report_a_receiver_was_shown_is_the_floor_after_a_restart_of_the_numbering() {
        let track = EgressTrack::guarded();
        send(&track, 5_000, 800_000, 7);
        let first = counted_sender_report_at(7, 10, 800_000, 100, 16_000);
        let mut scratch = Vec::new();
        let (_, commit) =
            super::translate_report(Some(&track), None, &first, &mut scratch).expect("relayed");
        // The source restarts its numbering before the send is committed.
        send(&track, 100, 5_000, 7);
        track.commit_report(commit);
        let restarted = counted_sender_report_at(7, 20, 5_160, 5, 800);
        let translated =
            translate_report(Some(&track), None, &restarted, &mut scratch).expect("translated");
        assert_eq!((word(translated, 20), word(translated, 24)), (105, 16_800));
    }
}
