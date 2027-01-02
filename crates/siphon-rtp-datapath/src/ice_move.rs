//! Following a later ICE nomination (docs/security-and-nat.md §4 layer 4, "a later nomination"): the
//! one rule both backends move an endpoint's path by, and the per-endpoint state it keeps.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use bytes::Bytes;

use crate::{rtp_media_ssrc, EndpointId};

/// What may move one ICE endpoint's path to a later nomination, set by the engine from how the leg is
/// keyed ([`Datapath::set_ice_move_authority`](crate::Datapath::set_ice_move_authority)).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IceMoveAuthority {
    /// The hardened ICE rule only: a later nomination moves the path at once when it is a nominating
    /// check of equal or higher PRIORITY than the selected one (RFC 8445 §8.1.1, the ice-lite rule of
    /// before), from any authenticated source, a peer-reflexive one included (a NAT that rebinds puts
    /// the peer on a transport no SDP carried, RFC 8445 §7.3.1.3), outside the
    /// [`ICE_MOVE_HOLD_DOWN_MICROS`] of the last move, and never twice on one check: a replay or
    /// retransmission of a check the session saw (RFC 8489 §6), on any of its endpoints, moves nothing.
    /// No media has to confirm it, so once the session has forgotten a check
    /// ([`IceNominationMemory::has_forgotten`]) every later nomination is refused until an ICE restart. The default, so an endpoint the engine has not classified (or whose keying just
    /// changed) still follows its peer the way ICE alone allows: a leg whose media the engine cannot
    /// read (SRTP relayed end to end, a seat, a takeover, a data-only association, a joined or lent
    /// leg, an SDES bridge party), and a keyed leg before its first key is installed. Before keys exist
    /// there is no SRTP to steal, and a DTLS handshake on the moved path still checks the peer's
    /// certificate fingerprint against the signalled one (RFC 5763 §5). A full agent's later
    /// nomination is not followed under this rule (docs/security-and-nat.md §4 layer 4).
    #[default]
    IceRule,
    /// A plain RTP leg: a fresh nominating check from any source, signalled or peer-reflexive, of any
    /// PRIORITY, only proposes a move, and the peer's media from the proposed source, continuing a
    /// stream the path carried (its SSRC, and its sequence within [`ICE_MOVE_SEQUENCE_WINDOW`]),
    /// commits it at the gate ([`ice_move_confirmed`]). The check alone never moves the path. A path
    /// that has carried no stream has nothing a move could continue, so its later nominations follow
    /// the [`IceRule`](Self::IceRule) instead (its peer is never locked out, and it refuses every one
    /// once the session forgot a check); a full agent's proposal is not followed there. A packet in
    /// the stream's SSRC spoofed from the proposed source right after a fresh nomination can steer the
    /// path there; that residual risk is declared in docs/security-and-nat.md.
    Media,
    /// A leg whose media the engine authenticates (SRTP it holds the keys of): the gate never commits.
    /// A datagram from the proposed source, signalled or peer-reflexive, becomes an [`IceMoveProbe`],
    /// and only the engine's verification of its authentication tag confirms the move
    /// ([`Datapath::settle_ice_move_probe`](crate::Datapath::settle_ice_move_probe)).
    Authenticated,
}

/// A datagram from the source an [`IceMoveAuthority::Authenticated`] endpoint's path is proposed to
/// move to, copied for the engine to verify. It was not delivered: nothing about the leg changed on its
/// account. `epoch` is the endpoint's authority epoch when it was taken; a keying change since (which
/// resets the authority) makes the datapath refuse to commit on it. `proposal` numbers the proposal it
/// probes, so the verdict on a probe of an earlier proposal cannot settle a later one's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IceMoveProbe {
    /// The endpoint whose path may move.
    pub endpoint: EndpointId,
    /// The proposed source the datagram came from.
    pub source: SocketAddr,
    /// The endpoint's authority epoch when the probe was taken.
    pub epoch: u64,
    /// The number of the proposal it probes.
    pub proposal: u64,
    /// The datagram, as received.
    pub data: Bytes,
}

/// What an endpoint did not follow ([`Datapath::ice_move_counters`](crate::Datapath::ice_move_counters)),
/// since its current ICE session began.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IceMoveCounters {
    /// Later nominations not followed: on an [`IceMoveAuthority::IceRule`] endpoint one of lower
    /// priority than the selected nomination, one inside the hold-down of the last move, one after the
    /// session forgot a check, or a full agent's proposal; on an [`IceMoveAuthority::Media`] endpoint
    /// whose path has carried no stream, the same (it follows the rule until it carries one).
    pub refusals: u64,
    /// Datagrams from a proposed source not handed to the engine because a probe was in flight or the
    /// proposal had used its [`ICE_MOVE_PROBES_PER_PROPOSAL`].
    pub probes_capped: u64,
    /// ICE sessions that went fail-closed: their replay memory forgot a check, or could not have seen
    /// all of them ([`IceNominationMemory::forget_unseen`]). Counted in the backend's totals only.
    pub sessions_fail_closed: u64,
}

/// How many probes one proposal may hand the engine to verify, so a spray from a proposed source costs
/// at most this many authentication checks per proposal, not one per packet. A peer that moved sends
/// media every packet time, so the first or second probe normally confirms; the rest absorb loss and
/// reordering at the move.
pub const ICE_MOVE_PROBES_PER_PROPOSAL: u8 = 8;

// How many streams a path remembers (`ICE_MOVE_STREAMS`), how far ahead a packet may continue one
// (`ICE_MOVE_SEQUENCE_WINDOW`) and the arithmetic (`continues_stream`) are the kernel's own, so both
// datapaths judge a move by one definition.
pub use siphon_rtp_ebpf_common::ice_streams::{
    continues_stream, IceStreams, ICE_MOVE_SEQUENCE_WINDOW, ICE_MOVE_STREAMS,
};

/// One RTP stream the current path of an [`IceMoveAuthority::Media`] endpoint carries: its SSRC and
/// the last sequence number the path carried on it, which a move must continue (RFC 3550 §8, §A.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IceMoveStream {
    /// The stream's SSRC.
    pub ssrc: u32,
    /// The last sequence number the path carried on it.
    pub last_sequence: u16,
}

/// The SSRC and sequence number of an RTP media packet (`None` for RTCP and anything not RTP).
#[must_use]
pub fn rtp_media_stream(datagram: &[u8]) -> Option<(u32, u16)> {
    let ssrc = rtp_media_ssrc(datagram)?;
    // `rtp_media_ssrc` checked the 12-byte fixed header.
    Some((ssrc, u16::from_be_bytes([datagram[2], datagram[3]])))
}

/// The streams a datapath-kept [`IceStreams`] table holds, in the engine's form: the first of the
/// returned slots (the count, at most [`ICE_MOVE_STREAMS`] whatever the table says).
#[must_use]
pub fn ice_move_streams(streams: &IceStreams) -> ([IceMoveStream; ICE_MOVE_STREAMS], usize) {
    let mut carried = [IceMoveStream::default(); ICE_MOVE_STREAMS];
    let count = usize::from(streams.count).min(ICE_MOVE_STREAMS);
    for (slot, stream) in carried.iter_mut().enumerate().take(count) {
        *stream = IceMoveStream {
            ssrc: streams.ssrcs[slot],
            last_sequence: streams.sequences[slot],
        };
    }
    (carried, count)
}

/// How many distinct sources of a refused later nomination an endpoint logs; refusals past them are
/// only counted.
pub const ICE_MOVE_LOGGED_REFUSALS: usize = 8;

/// How long an ICE endpoint's path stays where a move put it before another move may be committed, in
/// microseconds on [`Datapath::now_micros`](crate::Datapath::now_micros).
///
/// docs/security-and-nat.md §4 layer 4, "a later nomination": RFC 8445 §8.1.1 forbids a controlling agent
/// to nominate a second pair, and deployed browsers do it anyway, so the engine follows one with bounds
/// rather than refuse it. This is the hysteresis bound: five seconds is the mean interval of RFC 7675 §5.1
/// consent checks, so a path a peer moves to is kept for at least one consent interval, in which the peer
/// either keeps refreshing it or lets it lapse, and peers that alternate between pairs move the gate at most
/// once per interval instead of once per check.
pub const ICE_MOVE_HOLD_DOWN_MICROS: u64 = 5_000_000;

/// How long a proposed move of an ICE endpoint's path waits for the peer's media from the proposed source
/// before it lapses, in microseconds on [`Datapath::now_micros`](crate::Datapath::now_micros). A peer that nominated a pair and moved
/// to it sends its next packet within a packet time; one that nominated and stayed (an RFC 5245
/// aggressive nominator checking a pair it does not use) never does, and its proposal lapses with no
/// effect. The same five seconds as [`ICE_MOVE_HOLD_DOWN_MICROS`], one consent interval.
pub const ICE_MOVE_PENDING_MICROS: u64 = 5_000_000;

/// A move of an ICE endpoint's path to `source`, proposed under ICE session `generation` at `proposed_at`
/// (microseconds on [`Datapath::now_micros`](crate::Datapath::now_micros)) and waiting for the peer's media from `source` to commit it.
/// See [`Datapath::propose_ice_move`](crate::Datapath::propose_ice_move).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IceMoveProposal {
    /// The peer's address the path would move to.
    pub source: SocketAddr,
    /// The ICE session generation the nomination was made in; a restart voids the proposal.
    pub generation: u64,
    /// When it was proposed, in the backend's microsecond clock; the pending window runs from here.
    pub proposed_at: u64,
    /// The PRIORITY of the nominating check that proposed it (`None` for a full agent's proposal): a
    /// committed move makes it the selected nomination's, so the peer's checks of the pair it now uses
    /// are not refused as lower than the pair it left.
    pub priority: Option<u32>,
}

/// How many nominating checks one ICE session remembers, to refuse a replay of one (RFC 8489 §6: a new
/// request carries a new transaction ID, a retransmission the same one).
///
/// A browser may nominate on every consent check of its selected pair (RFC 7675 §5.1: every 5 s on
/// average, as often as every 2.5 s). 2048 checks at 2.5 s is about 85 minutes of one endpoint's
/// checks, and each is remembered as a 64-bit keyed hash of its transaction ID, so the memory costs
/// 16 KiB per session. The memory is the session's, not an endpoint's: every endpoint that carries the
/// session's credentials (both legs of a call offered with one set, their RTCP endpoints) shares it,
/// so a check seen on one is a replay on all of them, and RTP plus RTCP, or two legs on one set, fill
/// it two to four times faster (about 21 to 42 minutes). Once a session has had to forget a check, a replay of it would look fresh again, so
/// from then on no later nomination in that session moves a path without proof: see
/// [`IceNominationMemory::has_forgotten`].
pub const ICE_REMEMBERED_NOMINATIONS: usize = 2048;

/// The nominating checks one ICE session has seen ([`ICE_REMEMBERED_NOMINATIONS`]), shared by every
/// endpoint that carries the session's credentials. A new session (an ICE restart's new credentials,
/// RFC 8445 §9.1.1.1) starts with an empty one.
///
/// Each check is kept as a 64-bit hash of its transaction ID under a key drawn for this memory, so an
/// attacker cannot choose transaction IDs that collide. A collision can only make a fresh check look
/// like a replay, which refuses a move; it never lets a replay through.
pub struct IceNominationMemory {
    seen: Box<[u64]>,
    next: usize,
    len: usize,
    forgotten: bool,
    hasher: std::hash::RandomState,
}

impl Default for IceNominationMemory {
    fn default() -> Self {
        Self {
            seen: vec![0; ICE_REMEMBERED_NOMINATIONS].into_boxed_slice(),
            next: 0,
            len: 0,
            forgotten: false,
            hasher: std::hash::RandomState::new(),
        }
    }
}

impl std::fmt::Debug for IceNominationMemory {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IceNominationMemory")
            .field("len", &self.len)
            .field("forgotten", &self.forgotten)
            .finish_non_exhaustive()
    }
}

impl IceNominationMemory {
    /// Remember a nominating check's `transaction`; returns whether it is new (not a replay or a
    /// retransmission). When the memory is full the oldest check is forgotten, and the session is
    /// marked for it ([`Self::has_forgotten`]).
    pub fn first_sight_of(&mut self, transaction: [u8; 12]) -> bool {
        use std::hash::BuildHasher;
        let key = self.hasher.hash_one(transaction);
        if self.seen[..self.len].contains(&key) {
            return false;
        }
        if self.len == self.seen.len() {
            self.forgotten = true;
        } else {
            self.len += 1;
        }
        self.seen[self.next] = key;
        self.next = (self.next + 1) % self.seen.len();
        true
    }

    /// Treat the session as having forgotten checks: nominating checks of it were answered where this
    /// memory never saw them (by the node a call was restored from, or by the engine before the
    /// answer, more than it could hand over), so a replay of one would look fresh. Returns whether it had not already forgotten.
    pub fn forget_unseen(&mut self) -> bool {
        !std::mem::replace(&mut self.forgotten, true)
    }

    /// Whether this session has forgotten a check it saw, so a replay of that one would look fresh.
    /// From then on a later nomination in the session moves a path only on proof the leg gives (the
    /// peer's media stream on a plain leg, an authenticated probe on a keyed one); a leg that can give
    /// none refuses it, until an ICE restart starts a new session.
    #[must_use]
    pub fn has_forgotten(&self) -> bool {
        self.forgotten
    }
}

/// One ICE endpoint's state for following a later nomination (docs/security-and-nat.md §4 layer 4,
/// "a later nomination"): the move waiting for the peer's media and when the last one was committed.
/// The nominating checks already seen are the session's ([`IceNominationMemory`]).
#[derive(Debug, Default, Clone)]
pub struct IceMoveState {
    proposal: Option<IceMoveProposal>,
    last_move: Option<u64>,
    /// The streams the current path carries ([`ICE_MOVE_STREAMS`]), the first `stream_count` slots.
    streams: [u32; ICE_MOVE_STREAMS],
    stream_count: usize,
    /// The last sequence number the path carried on each of those streams, slot for slot. Shared with
    /// the receive path's cached route, which writes it for every packet the gate accepts on the path,
    /// so a move is checked against where the stream is now.
    sequences: Arc<[AtomicU32; ICE_MOVE_STREAMS]>,
    /// Probes handed to the engine for the standing proposal.
    probes: u8,
    /// Whether one of them is still being verified.
    probe_in_flight: bool,
    /// Proposals made so far, numbering the standing one ([`IceMoveProbe::proposal`]).
    proposals: u64,
    /// Datagrams from a proposed source not probed because a probe was in flight or the proposal had
    /// used its [`ICE_MOVE_PROBES_PER_PROPOSAL`].
    probes_capped: u64,
    /// Later nominations not followed on an [`IceMoveAuthority::IceRule`] endpoint.
    refusals: u64,
    /// The proposed sources already logged as refused ([`ICE_MOVE_LOGGED_REFUSALS`]).
    refused_logged: Vec<SocketAddr>,
}

/// What [`IceMoveState::offer_probe`] decided about a datagram from the proposed source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IceMoveProbeAdmission {
    /// Hand it to the engine to verify.
    Probe,
    /// Not this one: a probe is in flight, or the proposal used its probes. Counted.
    Capped,
    /// The proposal can no longer be confirmed and is gone.
    Withdrawn,
    /// There is no proposal from this source.
    None,
}

/// What [`IceMoveState::try_commit`] decided about a datagram from the proposed source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IceMoveVerdict {
    /// The move is committed: the datagram's source is the path from now on.
    Committed,
    /// Not this datagram; the proposal still stands.
    Pending,
    /// The proposal can no longer be confirmed (it lapsed, or belongs to an earlier session) and is
    /// gone: the caller stops looking for it.
    Withdrawn,
    /// There was no proposal.
    None,
}

impl IceMoveState {
    /// Whether a move may be committed at `now`: outside the hold-down of the last one
    /// ([`ice_move_allowed`]), whatever committed it.
    #[must_use]
    pub fn move_allowed(&self, now: u64) -> bool {
        ice_move_allowed(self.last_move, now)
    }

    /// The move waiting for the peer's media, if any.
    #[must_use]
    pub fn proposal(&self) -> Option<IceMoveProposal> {
        self.proposal
    }

    /// Propose moving to `source` under session `generation` at `now`, for a nominating check of
    /// `priority` (`None` for a full agent's proposal), replacing an earlier proposal. The new
    /// proposal starts with all its probes.
    pub fn propose(
        &mut self,
        source: SocketAddr,
        generation: u64,
        now: u64,
        priority: Option<u32>,
    ) {
        self.proposal = Some(IceMoveProposal {
            source,
            generation,
            proposed_at: now,
            priority,
        });
        self.probes = 0;
        self.probe_in_flight = false;
        self.proposals += 1;
    }

    /// The number of the standing proposal ([`IceMoveProbe::proposal`]).
    #[must_use]
    pub fn proposal_number(&self) -> u64 {
        self.proposals
    }

    /// The path moved by the ICE rule ([`IceMoveAuthority::IceRule`]) at `now`: whatever was proposed
    /// goes, the hold-down starts as after any other move, and the moved path learns its own streams.
    pub fn moved_by_rule(&mut self, now: u64) {
        self.withdraw_any();
        self.last_move = Some(now);
        self.clear_streams();
    }

    /// Drop the standing proposal, whatever it names, and any probe of it in flight.
    pub fn withdraw_any(&mut self) {
        self.proposal = None;
        self.probe_in_flight = false;
    }

    /// Learn that the current path carries RTP stream `ssrc`, last at `sequence`. Returns whether it
    /// was new and kept; a known stream's sequence is the receive path's to keep current.
    pub fn learn_stream(&mut self, ssrc: u32, sequence: u16) -> bool {
        if self.streams().contains(&ssrc) || self.stream_count == ICE_MOVE_STREAMS {
            return false;
        }
        self.streams[self.stream_count] = ssrc;
        self.sequences[self.stream_count].store(u32::from(sequence), Ordering::Relaxed);
        self.stream_count += 1;
        true
    }

    /// The per-stream last sequence numbers, slot for slot with [`Self::streams`], for the receive
    /// path to keep current.
    #[must_use]
    pub fn stream_sequences(&self) -> Arc<[AtomicU32; ICE_MOVE_STREAMS]> {
        Arc::clone(&self.sequences)
    }

    /// The streams the current path carries, with the last sequence number of each, in the first of
    /// the returned slots (the count).
    #[must_use]
    pub fn carried_streams(&self) -> ([IceMoveStream; ICE_MOVE_STREAMS], usize) {
        let mut carried = [IceMoveStream::default(); ICE_MOVE_STREAMS];
        for (slot, ssrc) in self.streams().iter().enumerate() {
            carried[slot] = IceMoveStream {
                ssrc: *ssrc,
                last_sequence: (self.sequences[slot].load(Ordering::Relaxed) & 0xFFFF) as u16,
            };
        }
        (carried, self.stream_count)
    }

    /// The RTP streams the current path is known to carry.
    #[must_use]
    pub fn streams(&self) -> &[u32] {
        &self.streams[..self.stream_count]
    }

    /// Forget the streams of the path: a new ICE session's path, or a moved one, learns its own.
    pub fn clear_streams(&mut self) {
        self.stream_count = 0;
    }

    /// Count a later nomination of `source` not followed on an [`IceMoveAuthority::IceRule`] endpoint.
    /// Returns whether this source was not refused before, so the caller logs it once.
    pub fn refuse(&mut self, source: SocketAddr) -> bool {
        self.refusals += 1;
        if self.refused_logged.contains(&source)
            || self.refused_logged.len() == ICE_MOVE_LOGGED_REFUSALS
        {
            return false;
        }
        self.refused_logged.push(source);
        true
    }

    /// Later nominations not followed on this endpoint ([`IceMoveCounters::refusals`]).
    #[must_use]
    pub fn refusals(&self) -> u64 {
        self.refusals
    }

    /// The endpoint's counters, as [`IceMoveCounters`] (`sessions_fail_closed` is a backend total).
    #[must_use]
    pub fn counters(&self) -> IceMoveCounters {
        IceMoveCounters {
            refusals: self.refusals,
            probes_capped: self.probes_capped,
            sessions_fail_closed: 0,
        }
    }

    /// Datagrams from a proposed source that were not probed ([`IceMoveProbeAdmission::Capped`]).
    #[must_use]
    pub fn probes_capped(&self) -> u64 {
        self.probes_capped
    }

    /// Whether a datagram from `source`, arriving at `now` while the session is `generation`, is
    /// handed to the engine as a probe of the proposal: one at a time, at most
    /// [`ICE_MOVE_PROBES_PER_PROPOSAL`] per proposal. A proposal that can no longer be confirmed is
    /// dropped here.
    pub fn offer_probe(
        &mut self,
        source: SocketAddr,
        generation: u64,
        now: u64,
    ) -> IceMoveProbeAdmission {
        let Some(proposal) = self.proposal.filter(|proposal| proposal.source == source) else {
            return IceMoveProbeAdmission::None;
        };
        if proposal.generation != generation || ice_move_lapsed(&proposal, self.last_move, now) {
            self.proposal = None;
            self.probe_in_flight = false;
            return IceMoveProbeAdmission::Withdrawn;
        }
        if self.probe_in_flight || self.probes >= ICE_MOVE_PROBES_PER_PROPOSAL {
            self.probes_capped += 1;
            return IceMoveProbeAdmission::Capped;
        }
        self.probes += 1;
        self.probe_in_flight = true;
        IceMoveProbeAdmission::Probe
    }

    /// The engine's verdict on the probe from `source` of proposal number `proposal`: `authenticated`
    /// when its tag verified under the leg's key. The in-flight probe is settled either way, so the
    /// next datagram may probe again while the proposal stands; a probe of an earlier proposal settles
    /// nothing, since the standing one's own probe may be in flight. Commits when the probe
    /// authenticated, `source` is still the proposal under session `generation`, and the move is
    /// outside the hold-down of the last one and before the proposal lapsed. No stream continuity is
    /// asked: the tag is the proof.
    pub fn settle_probe(
        &mut self,
        (source, proposal_number): (SocketAddr, u64),
        generation: u64,
        now: u64,
        authenticated: bool,
    ) -> IceMoveVerdict {
        let Some(proposal) = self
            .proposal
            .filter(|proposal| proposal.source == source && proposal_number == self.proposals)
        else {
            return IceMoveVerdict::None;
        };
        self.probe_in_flight = false;
        if proposal.generation != generation || ice_move_lapsed(&proposal, self.last_move, now) {
            self.proposal = None;
            return IceMoveVerdict::Withdrawn;
        }
        if !authenticated || !ice_move_allowed(self.last_move, now) {
            return IceMoveVerdict::Pending;
        }
        self.proposal = None;
        self.last_move = Some(now);
        self.clear_streams();
        IceMoveVerdict::Committed
    }

    /// Drop the proposal if it names `source`; returns whether it did.
    pub fn withdraw(&mut self, source: SocketAddr) -> bool {
        if self
            .proposal
            .is_some_and(|proposal| proposal.source == source)
        {
            self.proposal = None;
            return true;
        }
        false
    }

    /// Decide whether `datagram` from `source`, arriving at `now` while the endpoint's session is
    /// `generation`, commits the proposal ([`ice_move_confirmed`]) against the streams the path carries;
    /// a committed move starts the hold-down, and the moved path keeps the stream that committed it and
    /// learns the others again.
    pub fn try_commit(
        &mut self,
        (source, datagram): (SocketAddr, &[u8]),
        generation: u64,
        now: u64,
    ) -> IceMoveVerdict {
        let (carried, count) = self.carried_streams();
        self.try_commit_against((source, datagram), generation, now, &carried[..count])
    }

    /// [`Self::try_commit`] against `carried`, the streams the path carries as the backend's datapath
    /// keeps them (the XDP kernel's `ICE_STREAMS` table) rather than this state's own.
    pub fn try_commit_against(
        &mut self,
        (source, datagram): (SocketAddr, &[u8]),
        generation: u64,
        now: u64,
        carried: &[IceMoveStream],
    ) -> IceMoveVerdict {
        let Some(proposal) = self.proposal else {
            return IceMoveVerdict::None;
        };
        if proposal.generation != generation || ice_move_lapsed(&proposal, self.last_move, now) {
            self.proposal = None;
            return IceMoveVerdict::Withdrawn;
        }
        if !ice_move_confirmed(
            &proposal,
            (source, datagram),
            generation,
            self.last_move,
            now,
            carried,
        ) {
            return IceMoveVerdict::Pending;
        }
        self.proposal = None;
        self.last_move = Some(now);
        self.clear_streams();
        if let Some((ssrc, sequence)) = rtp_media_stream(datagram) {
            self.learn_stream(ssrc, sequence);
        }
        IceMoveVerdict::Committed
    }
}

/// Whether a move of an ICE endpoint's path may be proposed or committed at `now`, given when the last one
/// was committed (`None` for never): the hold-down of [`ICE_MOVE_HOLD_DOWN_MICROS`].
#[must_use]
pub fn ice_move_allowed(last_move: Option<u64>, now: u64) -> bool {
    last_move.is_none_or(|at| now.saturating_sub(at) >= ICE_MOVE_HOLD_DOWN_MICROS)
}

/// Whether `proposal` has lapsed at `now`: [`ICE_MOVE_PENDING_MICROS`] after it was made, or after the
/// hold-down of the last move ended if it was made inside it, so a peer that moves during the hold-down
/// is still followed once it ends.
#[must_use]
pub fn ice_move_lapsed(proposal: &IceMoveProposal, last_move: Option<u64>, now: u64) -> bool {
    let hold_down_end = last_move.map_or(0, |at| at.saturating_add(ICE_MOVE_HOLD_DOWN_MICROS));
    let waits_from = proposal.proposed_at.max(hold_down_end);
    now.saturating_sub(waits_from) > ICE_MOVE_PENDING_MICROS
}

/// Whether `datagram`, arriving from `source` at `now` on an ICE endpoint whose current session is
/// `generation`, commits `proposal`: the one rule both backends commit a move by
/// (docs/security-and-nat.md §4 layer 4, "a later nomination").
///
/// It commits only when it comes from the proposed source, under the session the move was proposed in,
/// before the proposal lapsed ([`ICE_MOVE_PENDING_MICROS`]) and outside the hold-down of the last move
/// ([`ice_move_allowed`]), and it is the peer's media: RTP continuing one of the streams the current
/// path carries (`streams`): the same SSRC (RFC 3550 §8) and a sequence number at most
/// [`ICE_MOVE_SEQUENCE_WINDOW`] ahead of the last one the path carried on it. A path that has carried
/// no stream has nothing to continue, so nothing commits a move on it. A nomination
/// alone, or a datagram of any other kind (STUN, RTCP, DTLS), never moves the gate: a leg whose media is
/// DTLS (a data-only association, a DTLS-SRTP leg still keying) is not an [`IceMoveAuthority::Media`]
/// leg.
#[must_use]
pub fn ice_move_confirmed(
    proposal: &IceMoveProposal,
    (source, datagram): (SocketAddr, &[u8]),
    generation: u64,
    last_move: Option<u64>,
    now: u64,
    streams: &[IceMoveStream],
) -> bool {
    if source != proposal.source
        || generation != proposal.generation
        || ice_move_lapsed(proposal, last_move, now)
        || !ice_move_allowed(last_move, now)
    {
        return false;
    }
    // `None` for RTCP and anything that is not RTP (RFC 5761 §4).
    rtp_media_stream(datagram).is_some_and(|(ssrc, sequence)| {
        streams
            .iter()
            .any(|stream| stream.ssrc == ssrc && continues_stream(stream.last_sequence, sequence))
    })
}
