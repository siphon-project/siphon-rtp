//! The ice-lite responder's session state on [`Inner`]: swapping an endpoint's credentials and
//! committing a nomination, which take the same lock so a check validated against one session is
//! never committed into the next (RFC 8445 §9.1.1.1).
//!
//! Every credential change starts a new **session generation** for the endpoint. A check is stamped
//! with the generation that was current when its credentials were read, and commits only if that
//! generation still is, so neither a restart nor a restart that comes back to the same credentials
//! (A, then B, then A again) can let a check of an earlier session through.

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use bytes::Bytes;
use dashmap::DashMap;

use super::route::Route;
use super::{Inner, StatsAtomic};
use crate::udp_relay::{emit_now, relay_egress, RelayEgress};
use crate::{
    EndpointId, IceConfig, IceMoveAuthority, IceMoveProbe, IceMoveProbeAdmission, IceMoveState,
    IceMoveVerdict, IceNominationMemory, SourceLatch, ICE_MOVE_STREAMS,
};

/// The credentials that name an ICE session: every endpoint that carries the same pair answers the
/// same checks, so it shares one [`IceNominationMemory`].
type SessionCredentials = (String, String);

/// One session's nomination memory, shared by the endpoints that carry its credentials.
type SharedMemory = Arc<Mutex<IceNominationMemory>>;

/// Everything the backend keeps to follow a later nomination (docs/security-and-nat.md §4 layer 4, "a
/// later nomination"). Per-endpoint writes are taken under the endpoint's `ice_nominated` entry, like
/// every other write to the selected path.
#[derive(Default)]
pub(super) struct IceMoveTable {
    /// The move waiting for the peer's media, the hold-down, the path's streams and the probe and
    /// refusal accounting.
    pub(super) state: DashMap<EndpointId, IceMoveState>,
    /// The nomination memory of each live ICE session, by its credentials. Held weakly: the
    /// endpoints carrying the session own it, and it goes with the last of them.
    pub(super) sessions: DashMap<SessionCredentials, Weak<Mutex<IceNominationMemory>>>,
    /// The session memory each endpoint with credentials shares, and the credentials naming it.
    pub(super) memories: DashMap<EndpointId, (SharedMemory, SessionCredentials)>,
    /// The session memory an endpoint keeps while it carries no credentials, for the same ones
    /// installed again; dropped with the endpoint.
    pub(super) kept: DashMap<EndpointId, (SharedMemory, SessionCredentials)>,
    /// What may commit a move, with the epoch it was set in ([`IceMoveProbe::epoch`]).
    pub(super) authority: DashMap<EndpointId, (IceMoveAuthority, u64)>,
    /// The last epoch handed out; never repeats, so a probe of an earlier keying never matches.
    epoch: AtomicU64,
    /// Moves committed and not yet taken by the engine ([`Datapath::take_ice_moves`](crate::Datapath::take_ice_moves)).
    committed: Mutex<Vec<(EndpointId, SocketAddr)>>,
    /// Probes waiting for the engine ([`Datapath::take_ice_move_probes`](crate::Datapath::take_ice_move_probes)).
    probes: Mutex<Vec<IceMoveProbe>>,
    /// Refusals and capped probes over the backend's lifetime ([`Datapath::ice_move_totals`](crate::Datapath::ice_move_totals)).
    refusals_total: AtomicU64,
    probes_capped_total: AtomicU64,
    /// Sessions that went fail-closed ([`IceMoveCounters::sessions_fail_closed`](crate::IceMoveCounters)).
    sessions_fail_closed_total: AtomicU64,
}

/// Lock `mutex`, taking the value of a poisoned one: these queues hold plain data a panicking holder
/// cannot have left half-written.
fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// The STUN transaction ID of `datagram` (RFC 8489 §5, bytes 8..20), for a datagram long enough to
/// hold the header; a check the responder authenticated always is.
pub(super) fn transaction_of(datagram: &[u8]) -> Option<[u8; 12]> {
    datagram.get(8..20)?.try_into().ok()
}

/// Verdict of the layer-4 ICE gate for one datagram (`docs/security-and-nat.md` §4 layer 4).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum IceGate {
    /// The endpoint carries no ICE credentials — layers 2 and 3 apply instead.
    NotIce,
    /// An ICE endpoint whose source a connectivity check validated.
    Accept,
    /// An ICE endpoint, and this is not the validated source (or nothing is validated yet).
    Reject,
}

/// The layer-4 ICE verdict for one datagram arriving on `endpoint` from `source`
/// (docs/security-and-nat.md §4 layer 4; RFC 8445 §7).
///
/// On an endpoint carrying ICE credentials the connectivity-check responder ([`handle_stun`]) —
/// or, for a full RFC 8445 agent, the engine through [`Datapath::adopt_source`] — is the **only**
/// thing that adopts a media source. Traffic is accepted only from that adopted source: nothing
/// before a check has validated one, and nothing from a different source afterwards, so an ICE
/// leg never blind-latches its first sender the way a plain relay's layer 3 may. The signalled
/// address is deliberately not consulted; a peer-reflexive candidate legitimately sends from a
/// transport the SDP never carried (RFC 8445 §7.3.1.3).
///
/// One definition, consulted by both delivery paths — the in-kernel-style relay
/// ([`FlowAction::Forward`]) and the userspace slow path ([`FlowAction::Redirect`]) — so the two
/// cannot drift on what an ICE leg is allowed to receive. Read from the receive task's [`Route`].
pub(super) fn ice_gate(route: &Route, source: SocketAddr) -> IceGate {
    if !route.ice {
        return IceGate::NotIce;
    }
    if route.latch.is_some_and(|latch| latch.source == source) {
        IceGate::Accept
    } else {
        IceGate::Reject
    }
}

impl Inner {
    /// [`ice_gate`] plus what a later nomination adds to it (docs/security-and-nat.md §4 layer 4, "a
    /// later nomination"): a datagram the gate refuses from the source a move is proposed to may be
    /// the peer's media that commits it, and the first media the gate accepts on a path teaches the
    /// path its stream's SSRC, which a move must continue. Both are off the common path: the first
    /// only for the proposed source, the second once per path.
    pub(super) fn ice_verdict(
        &self,
        endpoint: EndpointId,
        route: &Route,
        source: SocketAddr,
        payload: &[u8],
    ) -> IceGate {
        match ice_gate(route, source) {
            IceGate::Reject if route.pending == Some(source) => match route.authority {
                IceMoveAuthority::Media if self.commit_move(endpoint, source, payload) => {
                    IceGate::Accept
                }
                // Never delivered: copied for the engine to authenticate, and refused here.
                IceMoveAuthority::Authenticated => {
                    self.offer_probe(endpoint, source, payload);
                    IceGate::Reject
                }
                _ => IceGate::Reject,
            },
            IceGate::Accept => {
                let stream = crate::rtp_media_stream(payload);
                let ssrc = stream.map(|(ssrc, _)| ssrc);
                if let Some(ssrc) = ssrc.filter(|_| route.latch.is_some_and(|l| l.ssrc.is_none())) {
                    self.learn_stream(endpoint, source, ssrc);
                }
                if let Some((ssrc, sequence)) =
                    stream.filter(|_| route.authority == IceMoveAuthority::Media)
                {
                    let streams = &route.streams[..route.stream_count];
                    match streams.iter().position(|carried| *carried == ssrc) {
                        // Where the stream is now, for a move to continue. Right after a move a
                        // route cached before it can still accept one packet from the old path and
                        // write its sequence here; harmless, as the next packet on the new path
                        // overwrites it, and a later move only needs a sequence ahead of it.
                        Some(slot) => {
                            if let Some(sequences) = &route.sequences {
                                sequences[slot].store(u32::from(sequence), Ordering::Relaxed);
                            }
                        }
                        None if route.stream_count < ICE_MOVE_STREAMS => {
                            self.learn_move_stream(endpoint, source, (ssrc, sequence));
                        }
                        None => {}
                    }
                }
                IceGate::Accept
            }
            verdict => verdict,
        }
    }

    /// Publish `endpoint`'s ICE-validated source to its subscribers, if it has any. The source is read
    /// inside the publisher's own lock, so a check validated while a subscription is being set up can
    /// never be overwritten by an older reading.
    pub(super) fn publish_ice_validated(&self, endpoint: EndpointId) {
        if let Some(publisher) = self.ice_validated.get(&endpoint) {
            publisher.send_if_modified(|published| {
                let validated = self.latched.get(&endpoint).map(|latch| latch.source);
                if *published == validated {
                    return false;
                }
                *published = validated;
                true
            });
        }
    }

    /// The endpoint's current ICE session generation (`0` before any credentials were installed).
    /// Read it **before** the credentials a check is validated against: a swap installs the
    /// credentials first and bumps the generation second, so a generation read first can only be
    /// older than the credentials, never newer, and an older one is refused at commit.
    pub(super) fn session_generation(&self, endpoint: EndpointId) -> u64 {
        self.ice_generation.get(&endpoint).map_or(0, |entry| *entry)
    }

    /// Commit the nomination of a check validated under session `generation`, if that session is
    /// still the current one (RFC 8445 §9.1.1.1: a restart's new credentials are a new session, and a
    /// check of the old one must not touch the path in it). The first nomination of a session selects
    /// `source` as the endpoint's media path. A later one is a later nomination, which RFC 8445 §8.1.1
    /// forbids and browsers send anyway; it is followed only within bounds (docs/security-and-nat.md
    /// §4 layer 4, "a later nomination"), and only in a check not seen before (`transaction`, `None`
    /// for one the engine authenticated and answered itself). How depends on the endpoint's
    /// [`IceMoveAuthority`]: under the ICE rule it moves the path at once if its priority is at least
    /// the selected one's, outside the hold-down and only while the session still remembers every
    /// check it saw; otherwise, from any source, it proposes a move, which the peer's own stream or
    /// an authenticated probe then has to confirm. Returns whether the source was selected.
    pub(super) fn commit_nomination(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        (priority, transaction): (u32, Option<[u8; 12]>),
        generation: u64,
    ) -> bool {
        self.commit_nomination_between(endpoint, source, (priority, transaction), generation, || {})
    }

    /// [`Self::commit_nomination`] with `between` run after the session is checked, and before the
    /// source is written or the move proposed. Production passes nothing; a test passes a
    /// closure that races a restart against exactly that window.
    ///
    /// The generation check and the source write or proposal all happen while the
    /// endpoint's nomination entry is held, the lock [`Self::install_ice`] takes to swap
    /// credentials. A check validated under the old session therefore either commits whole before
    /// the swap (and the swap then clears its nomination) or finds the new generation and drops.
    pub(super) fn commit_nomination_between(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        (priority, transaction): (u32, Option<[u8; 12]>),
        generation: u64,
        between: impl FnOnce(),
    ) -> bool {
        match self.ice_nominated.entry(endpoint) {
            dashmap::mapref::entry::Entry::Occupied(mut selected) => {
                if !self.session_is(endpoint, generation) {
                    return false;
                }
                let fresh =
                    transaction.is_none_or(|transaction| self.first_sight(endpoint, transaction));
                if !fresh {
                    return false;
                }
                // The pair the path already uses: nothing moves, and nothing is refused. Its
                // nomination's priority becomes the selected one's, the pair it is now.
                if self
                    .latched
                    .get(&endpoint)
                    .is_some_and(|latch| latch.source == source)
                {
                    selected.insert(priority);
                    return false;
                }
                let authority = self.move_authority(endpoint).0;
                let silent = authority == IceMoveAuthority::Media
                    && self
                        .ice_moves
                        .state
                        .get(&endpoint)
                        .is_none_or(|state| state.streams().is_empty());
                match authority {
                    // A plain leg whose path has carried no stream has none a move could continue:
                    // its peer (a receive-only one, or one whose first pair never worked) is followed
                    // on the ICE rule instead, so it is never locked out, and, like any leg on that
                    // rule, it refuses every later nomination once the session forgot a check.
                    IceMoveAuthority::Media if silent => {
                        self.follow_ice_rule(endpoint, source, (priority, &mut selected), between)
                    }
                    // A plain leg's later nomination, from a signalled or a peer-reflexive source, is
                    // a proposal the peer's own media stream commits; a keyed leg's, one an
                    // authenticated probe commits. Neither ever moves on the check alone.
                    IceMoveAuthority::Media | IceMoveAuthority::Authenticated => {
                        between();
                        self.propose_held(endpoint, source, generation, Some(priority));
                        false
                    }
                    IceMoveAuthority::IceRule => {
                        self.follow_ice_rule(endpoint, source, (priority, &mut selected), between)
                    }
                }
            }
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                if !self.session_is(endpoint, generation) {
                    return false;
                }
                // A check the session already saw (on this endpoint or another carrying the same
                // credentials) selects nothing: replayed to an endpoint not nominated yet (an RTCP
                // endpoint, the other leg), it would hand a stranger the path. Nor does any check
                // once the session has forgotten one, since a replay of that would look fresh. One
                // the engine authenticated and answered itself (`None`) is exempt, and an ICE
                // restart's new session selects on the wire again.
                if transaction.is_some_and(|transaction| {
                    self.session_forgot(endpoint) || !self.first_sight(endpoint, transaction)
                }) {
                    return false;
                }
                // Held to the end of the arm: dropping it would release the lock before the write.
                let _held = vacant.insert(priority);
                between();
                self.select_source(endpoint, source);
                true
            }
        }
    }

    /// The hardened ICE rule, for a leg that can give no proof of its peer
    /// ([`IceMoveAuthority::IceRule`]): a fresh nominating check of equal or higher priority than the
    /// selected one moves the path at once, outside the hold-down of the last move. Once the session
    /// has forgotten a check it saw, a replay of that check would look fresh, and such a leg cannot
    /// tell it from the peer: every later nomination is refused until an ICE restart. Called with the
    /// nomination entry held; returns whether the path moved.
    fn follow_ice_rule(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        (priority, selected): (
            u32,
            &mut dashmap::mapref::entry::OccupiedEntry<'_, EndpointId, u32>,
        ),
        between: impl FnOnce(),
    ) -> bool {
        if self.session_forgot(endpoint) {
            self.refuse_move(endpoint, source, "after the session forgot a check it saw");
            return false;
        }
        if !crate::nomination_supersedes(Some(*selected.get()), priority) {
            self.refuse_move(endpoint, source, "of lower priority");
            return false;
        }
        let now = self.micros();
        if self
            .ice_moves
            .state
            .get(&endpoint)
            .is_some_and(|state| !state.move_allowed(now))
        {
            self.refuse_move(endpoint, source, "inside the hold-down of the last move");
            return false;
        }
        selected.insert(priority);
        between();
        self.move_by_rule(endpoint, source, now);
        true
    }

    /// Adopt `source` on the strength of a nomination of PRIORITY `priority` the engine authenticated
    /// itself (a check answered before the answer, RFC 8445 §7.3.1.5). It is the commit a nominating
    /// check makes, so the early phase and the responder share one priority rule (§8.1.1) and one
    /// write. The generation is read first, as the receive loop does (see [`Self::session_generation`]).
    pub(super) fn adopt_nominated(&self, endpoint: EndpointId, source: SocketAddr, priority: u32) {
        let generation = self.session_generation(endpoint);
        self.commit_nomination(endpoint, source, (priority, None), generation);
    }

    /// Record `transaction` as a nominating check of `endpoint`'s session, which every endpoint
    /// carrying the same credentials shares; returns whether it is new. An endpoint with no session
    /// memory (no credentials) has nothing to check against and treats the check as seen.
    fn first_sight(&self, endpoint: EndpointId, transaction: [u8; 12]) -> bool {
        let Some(memory) = self.ice_moves.memories.get(&endpoint) else {
            return false;
        };
        let (fresh, crossed) = {
            let mut memory = locked(&memory.0);
            let before = memory.has_forgotten();
            let fresh = memory.first_sight_of(transaction);
            (fresh, !before && memory.has_forgotten())
        };
        if crossed {
            self.session_failed_closed(endpoint, "its replay memory forgot its oldest check");
        }
        fresh
    }

    /// Count, and log once (the session crosses only once), an ICE session going fail-closed: from
    /// now on no later nomination in it moves a path on the ICE rule until an ICE restart.
    fn session_failed_closed(&self, endpoint: EndpointId, why: &'static str) {
        self.ice_moves
            .sessions_fail_closed_total
            .fetch_add(1, Ordering::Relaxed);
        tracing::info!(
            target: "siphon_rtp::ice",
            ?endpoint, why,
            "ICE session fail-closed: later nominations move a path only on proof until an ICE restart"
        );
    }

    /// [`Datapath::mark_ice_checks_unseen`](crate::Datapath::mark_ice_checks_unseen): the session
    /// `config` names, on `endpoint`, had nominating checks this backend never saw, so its memory is
    /// made fail-closed now, and kept on the endpoint for when the credentials are installed.
    pub(super) fn mark_checks_unseen(&self, endpoint: EndpointId, config: &IceConfig) {
        self.with_session_memory(
            endpoint,
            config,
            IceNominationMemory::forget_unseen,
            "nominating checks of it were answered elsewhere",
        );
    }

    /// [`Datapath::seed_ice_checks`](crate::Datapath::seed_ice_checks): the session `config` names,
    /// on `endpoint`, had these nominating checks answered before this backend saw them; each is
    /// entered into its memory as seen, so a replay of one is refused as if it had been seen here.
    pub(super) fn seed_checks(
        &self,
        endpoint: EndpointId,
        config: &IceConfig,
        transactions: &[[u8; 12]],
    ) {
        self.with_session_memory(
            endpoint,
            config,
            |memory| {
                let before = memory.has_forgotten();
                for transaction in transactions {
                    memory.first_sight_of(*transaction);
                }
                !before && memory.has_forgotten()
            },
            "its replay memory forgot its oldest check",
        );
    }

    /// Apply `update` to the memory of the session `config` names, counting the session fail-closed
    /// when `update` reports it crossed, and keep that memory on `endpoint` for when the credentials
    /// are installed (they may not be yet, or may be cleared for now).
    fn with_session_memory(
        &self,
        endpoint: EndpointId,
        config: &IceConfig,
        update: impl FnOnce(&mut IceNominationMemory) -> bool,
        why: &'static str,
    ) {
        let _held = self.ice_nominated.entry(endpoint);
        if !self.endpoints.contains_key(&endpoint) {
            return;
        }
        let credentials = (config.local_ufrag.clone(), config.local_pwd.clone());
        let memory = self.session_memory(&credentials);
        let crossed = update(&mut locked(&memory));
        if crossed {
            self.session_failed_closed(endpoint, why);
        }
        let carried = self
            .ice_moves
            .memories
            .get(&endpoint)
            .is_some_and(|carried| carried.1 == credentials);
        if !carried {
            if let Some((_, (previous, previous_credentials))) =
                self.ice_moves.kept.remove(&endpoint)
            {
                self.release_session_memory(previous, &previous_credentials);
            }
            self.ice_moves.kept.insert(endpoint, (memory, credentials));
        }
    }

    /// Whether `endpoint`'s session has forgotten a nominating check it saw
    /// ([`IceNominationMemory::has_forgotten`]). An endpoint with no session memory counts as having
    /// forgotten, so it never moves on the ICE rule.
    fn session_forgot(&self, endpoint: EndpointId) -> bool {
        self.ice_moves
            .memories
            .get(&endpoint)
            .is_none_or(|memory| locked(&memory.0).has_forgotten())
    }

    /// Share the nomination memory of the session `config` names with `endpoint`, creating it for the
    /// session's first endpoint. A new set of credentials is a new session with an empty memory.
    fn attach_session_memory(&self, endpoint: EndpointId, config: &IceConfig) {
        let credentials = (config.local_ufrag.clone(), config.local_pwd.clone());
        if self
            .ice_moves
            .memories
            .get(&endpoint)
            .is_some_and(|memory| memory.1 == credentials)
        {
            return;
        }
        // The memory the endpoint kept while its credentials were cleared (or was handed before they
        // were installed) is the session's, if the credentials are the same ones.
        // While kept, it is still the live one the session's entry names, so this finds it.
        let memory = self.session_memory(&credentials);
        if let Some((_, (kept, kept_credentials))) = self.ice_moves.kept.remove(&endpoint) {
            self.release_session_memory(kept, &kept_credentials);
        }
        let previous = self
            .ice_moves
            .memories
            .insert(endpoint, (memory, credentials));
        if let Some((memory, credentials)) = previous {
            self.release_session_memory(memory, &credentials);
        }
    }

    /// The priority of the nominating check behind `endpoint`'s standing proposal, if it had one: on
    /// a commit it becomes the selected pair's, so the peer's checks of the pair it now uses are not
    /// counted as lower-priority refusals.
    fn proposed_priority(&self, endpoint: EndpointId) -> Option<u32> {
        self.ice_moves
            .state
            .get(&endpoint)
            .and_then(|state| state.proposal().and_then(|proposal| proposal.priority))
    }

    /// The live memory of the session `credentials` name, created empty for its first holder.
    fn session_memory(&self, credentials: &SessionCredentials) -> SharedMemory {
        let mut session = self
            .ice_moves
            .sessions
            .entry(credentials.clone())
            .or_default();
        match session.upgrade() {
            Some(memory) => memory,
            None => {
                let memory = Arc::new(Mutex::new(IceNominationMemory::default()));
                *session = Arc::downgrade(&memory);
                memory
            }
        }
    }

    /// `endpoint` no longer carries its session's credentials, for now: it keeps the memory, so the
    /// same credentials installed again (the engine clears them between gathering and the answer, or
    /// between early checks and the answer) resume the session's memory rather than a fresh one in
    /// which every check it saw is new again. Other credentials, or the endpoint's removal, drop it.
    fn park_session_memory(&self, endpoint: EndpointId) {
        if let Some((_, carried)) = self.ice_moves.memories.remove(&endpoint) {
            if let Some((previous, credentials)) = self.ice_moves.kept.insert(endpoint, carried) {
                self.release_session_memory(previous, &credentials);
            }
        }
    }

    /// `endpoint` goes: its share of any session memory, carried or kept, goes with it.
    fn detach_session_memory(&self, endpoint: EndpointId) {
        for map in [&self.ice_moves.memories, &self.ice_moves.kept] {
            if let Some((_, (memory, credentials))) = map.remove(&endpoint) {
                self.release_session_memory(memory, &credentials);
            }
        }
    }

    /// Drop one endpoint's share of a session memory, and the session's entry once no endpoint
    /// carries it any more.
    fn release_session_memory(&self, memory: SharedMemory, credentials: &SessionCredentials) {
        drop(memory);
        self.ice_moves
            .sessions
            .remove_if(credentials, |_, session| session.strong_count() == 0);
    }

    /// Record that the path of a [`IceMoveAuthority::Media`] endpoint carries stream `ssrc`, from a
    /// datagram the gate accepted from `source`, which must still be the path.
    fn learn_move_stream(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        (ssrc, sequence): (u32, u16),
    ) {
        let _held = self.ice_nominated.entry(endpoint);
        if self
            .latched
            .get(&endpoint)
            .is_none_or(|latch| latch.source != source)
        {
            return;
        }
        if self
            .ice_moves
            .state
            .entry(endpoint)
            .or_default()
            .learn_stream(ssrc, sequence)
        {
            self.touch(endpoint);
        }
    }

    /// [`Datapath::set_ice_move_authority`](crate::Datapath::set_ice_move_authority). A new epoch
    /// every time, and whatever was proposed or probed under the old authority is dropped: a keying
    /// change resets the authority, so nothing verified under the old keys can commit after it.
    pub(super) fn set_move_authority(&self, endpoint: EndpointId, authority: IceMoveAuthority) {
        let _held = self.ice_nominated.entry(endpoint);
        // Nothing for an endpoint already removed: its entries went with it, and none may come back.
        if !self.endpoints.contains_key(&endpoint) {
            return;
        }
        let epoch = self.ice_moves.epoch.fetch_add(1, Ordering::Relaxed) + 1;
        self.ice_moves
            .authority
            .insert(endpoint, (authority, epoch));
        if let Some(mut state) = self.ice_moves.state.get_mut(&endpoint) {
            state.clear_streams();
            state.withdraw_any();
        }
        locked(&self.ice_moves.probes).retain(|probe| probe.endpoint != endpoint);
        self.touch(endpoint);
    }

    /// The endpoint's move authority and its epoch (`IceRule`, `0` when never set).
    pub(super) fn move_authority(&self, endpoint: EndpointId) -> (IceMoveAuthority, u64) {
        self.ice_moves
            .authority
            .get(&endpoint)
            .map_or((IceMoveAuthority::IceRule, 0), |entry| *entry)
    }

    /// Copy a datagram from the proposed source of an [`IceMoveAuthority::Authenticated`] endpoint
    /// for the engine to verify, if the proposal admits a probe now ([`IceMoveState::offer_probe`]).
    fn offer_probe(&self, endpoint: EndpointId, source: SocketAddr, payload: &[u8]) {
        let _held = self.ice_nominated.entry(endpoint);
        let (authority, epoch) = self.move_authority(endpoint);
        if authority != IceMoveAuthority::Authenticated {
            return;
        }
        let generation = self.live_generation(endpoint);
        let now = self.micros();
        let (admission, proposal) = match self.ice_moves.state.get_mut(&endpoint) {
            Some(mut state) => (
                state.offer_probe(source, generation, now),
                state.proposal_number(),
            ),
            None => (IceMoveProbeAdmission::None, 0),
        };
        match admission {
            IceMoveProbeAdmission::Probe => locked(&self.ice_moves.probes).push(IceMoveProbe {
                endpoint,
                source,
                epoch,
                proposal,
                data: Bytes::copy_from_slice(payload),
            }),
            // The receive path stops looking for it.
            IceMoveProbeAdmission::Withdrawn => self.touch(endpoint),
            IceMoveProbeAdmission::Capped => {
                self.ice_moves
                    .probes_capped_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            IceMoveProbeAdmission::None => {}
        }
    }

    /// [`Datapath::take_ice_move_probes`](crate::Datapath::take_ice_move_probes).
    pub(super) fn take_probes(&self) -> Vec<IceMoveProbe> {
        std::mem::take(&mut *locked(&self.ice_moves.probes))
    }

    /// [`Datapath::settle_ice_move_probe`](crate::Datapath::settle_ice_move_probe): taken under the
    /// endpoint's nomination entry, so the epoch, the session, the proposal and the hold-down are read
    /// and the path written in one step, never against a restart, a re-key or a newer proposal.
    pub(super) fn settle_probe(&self, probe: &IceMoveProbe, authenticated: bool) -> bool {
        let endpoint = probe.endpoint;
        let held = self.ice_nominated.entry(endpoint);
        let (authority, epoch) = self.move_authority(endpoint);
        let current = authority == IceMoveAuthority::Authenticated && epoch == probe.epoch;
        let generation = self.live_generation(endpoint);
        let now = self.micros();
        let priority = self.proposed_priority(endpoint);
        let verdict = match self.ice_moves.state.get_mut(&endpoint) {
            Some(mut state) => state.settle_probe(
                (probe.source, probe.proposal),
                generation,
                now,
                authenticated && current,
            ),
            None => IceMoveVerdict::None,
        };
        match verdict {
            IceMoveVerdict::Committed => {
                if let (dashmap::mapref::entry::Entry::Occupied(mut selected), Some(priority)) =
                    (held, priority)
                {
                    selected.insert(priority);
                }
                self.move_path(endpoint, probe.source, None);
                true
            }
            IceMoveVerdict::Withdrawn => {
                self.touch(endpoint);
                false
            }
            IceMoveVerdict::Pending | IceMoveVerdict::None => false,
        }
    }

    /// The endpoint's session generation, or `0` with no credentials (no session: `0` matches no
    /// proposal, so one is withdrawn).
    fn live_generation(&self, endpoint: EndpointId) -> u64 {
        if self.ice.contains_key(&endpoint) {
            self.session_generation(endpoint)
        } else {
            0
        }
    }

    /// Make `source` the endpoint's path after a committed move, keeping `ssrc` as the stream it
    /// carries, and queue the move for the engine. Called with the nomination entry held.
    fn move_path(&self, endpoint: EndpointId, source: SocketAddr, ssrc: Option<u32>) {
        self.latched.insert(endpoint, SourceLatch { source, ssrc });
        self.touch(endpoint);
        self.publish_ice_validated(endpoint);
        locked(&self.ice_moves.committed).push((endpoint, source));
    }

    /// [`Datapath::ice_move_counters`](crate::Datapath::ice_move_counters).
    pub(super) fn move_counters(&self, endpoint: EndpointId) -> crate::IceMoveCounters {
        self.ice_moves
            .state
            .get(&endpoint)
            .map(|state| state.counters())
            .unwrap_or_default()
    }

    /// [`Datapath::ice_move_totals`](crate::Datapath::ice_move_totals).
    pub(super) fn move_totals(&self) -> crate::IceMoveCounters {
        crate::IceMoveCounters {
            refusals: self.ice_moves.refusals_total.load(Ordering::Relaxed),
            probes_capped: self.ice_moves.probes_capped_total.load(Ordering::Relaxed),
            sessions_fail_closed: self
                .ice_moves
                .sessions_fail_closed_total
                .load(Ordering::Relaxed),
        }
    }

    /// Drop `endpoint`'s ICE session and everything kept to follow a later nomination on it, as it
    /// goes: its credentials, generation and path, then the nomination entry itself. All under that
    /// entry, so a nomination, move or probe settling against the endpoint either completes before
    /// the removal (and is removed with it) or finds no session and writes nothing back.
    pub(super) fn forget_ice(&self, endpoint: EndpointId) {
        let entry = self.ice_nominated.entry(endpoint);
        self.ice.remove(&endpoint);
        self.ice_generation.remove(&endpoint);
        self.latched.remove(&endpoint);
        self.ice_moves.state.remove(&endpoint);
        self.ice_moves.authority.remove(&endpoint);
        self.detach_session_memory(endpoint);
        locked(&self.ice_moves.probes).retain(|probe| probe.endpoint != endpoint);
        locked(&self.ice_moves.committed).retain(|(moved, _)| *moved != endpoint);
        if let dashmap::mapref::entry::Entry::Occupied(nominated) = entry {
            nominated.remove();
        }
    }

    /// [`Datapath::propose_ice_move`](crate::Datapath::propose_ice_move), taken under the
    /// endpoint's nomination entry like every write to its path.
    pub(super) fn propose_move(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        generation: u64,
    ) -> bool {
        let _held = self.ice_nominated.entry(endpoint);
        self.session_is(endpoint, generation)
            && self.propose_held(endpoint, source, generation, None)
    }

    /// [`Datapath::withdraw_ice_move`](crate::Datapath::withdraw_ice_move), under the endpoint's
    /// nomination entry like every write to its path, so it cannot interleave with a commit.
    pub(super) fn withdraw_move(&self, endpoint: EndpointId, source: SocketAddr) -> bool {
        let _held = self.ice_nominated.entry(endpoint);
        let withdrawn = self
            .ice_moves
            .state
            .get_mut(&endpoint)
            .is_some_and(|mut state| state.withdraw(source));
        if withdrawn {
            // The receive path stops looking for it.
            self.touch(endpoint);
        }
        withdrawn
    }

    /// Record the proposal, for a nominating check of `priority` (`None` for a full agent's), with the
    /// nomination entry held and the session checked. Not for the source the path already is, nor
    /// before the session selected any path.
    fn propose_held(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        generation: u64,
        priority: Option<u32>,
    ) -> bool {
        match self.latched.get(&endpoint).map(|latch| latch.source) {
            Some(current) if current != source => {}
            _ => return false,
        }
        if self.move_authority(endpoint).0 == IceMoveAuthority::IceRule {
            // Only a full agent proposes here: under the ICE rule a later nomination moves on its
            // priority as the responder sees it, and a full agent's never moves (as before the rule
            // was hardened).
            self.refuse_move(endpoint, source, "proposed by a full agent");
            return false;
        }
        // A plain leg's proof is the peer's stream continuing from the new source: a path that has
        // carried none has nothing to continue, so nothing may move it (until an ICE restart's first
        // nomination selects afresh).
        if self.move_authority(endpoint).0 == IceMoveAuthority::Media
            && self
                .ice_moves
                .state
                .get(&endpoint)
                .is_none_or(|state| state.streams().is_empty())
        {
            self.refuse_move(endpoint, source, "before its path carried a stream");
            return false;
        }
        let mut state = self.ice_moves.state.entry(endpoint).or_default();
        let now = self.micros();
        state.propose(source, generation, now, priority);
        drop(state);
        // The receive path reads the proposal from its cached route.
        self.touch(endpoint);
        true
    }

    /// Count, and log once per source, a later nomination of `source` the endpoint does not follow,
    /// for `why`. Called with the nomination entry held.
    fn refuse_move(&self, endpoint: EndpointId, source: SocketAddr, why: &'static str) {
        self.ice_moves
            .refusals_total
            .fetch_add(1, Ordering::Relaxed);
        let mut state = self.ice_moves.state.entry(endpoint).or_default();
        if state.refuse(source) {
            tracing::info!(
                target: "siphon_rtp::ice",
                ?endpoint, %source, refusals = state.refusals(), why,
                "later ICE nomination not followed"
            );
        }
    }

    /// Move `endpoint`'s path to `source` at `now` on a later nomination the ICE rule follows, which
    /// starts the hold-down. Called with the nomination entry held, for a source that is not the path.
    fn move_by_rule(&self, endpoint: EndpointId, source: SocketAddr, now: u64) {
        self.ice_moves
            .state
            .entry(endpoint)
            .or_default()
            .moved_by_rule(now);
        self.move_path(endpoint, source, None);
    }

    /// Commit the proposed move of `endpoint`'s path if `datagram`, refused by the layer-4 gate as
    /// coming from `source`, confirms it ([`ice_move_confirmed`]). A committed move makes `source`
    /// the path, keeps the stream's SSRC, starts the hold-down and queues the move for the engine.
    /// A proposal that can no longer be confirmed (lapsed, or of an earlier session) is dropped.
    /// Returns whether the move was committed.
    pub(super) fn commit_move(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        datagram: &[u8],
    ) -> bool {
        let held = self.ice_nominated.entry(endpoint);
        // The route the receive path read may predate a re-keying: only a plain leg's media commits.
        if self.move_authority(endpoint).0 != IceMoveAuthority::Media {
            return false;
        }
        let generation = self.live_generation(endpoint);
        let now = self.micros();
        let stream_ssrc = self.latched.get(&endpoint).and_then(|latch| latch.ssrc);
        let priority = self.proposed_priority(endpoint);
        let verdict = match self.ice_moves.state.get_mut(&endpoint) {
            Some(mut state) => state.try_commit((source, datagram), generation, now),
            None => IceMoveVerdict::None,
        };
        match verdict {
            IceMoveVerdict::Committed => {
                if let (dashmap::mapref::entry::Entry::Occupied(mut selected), Some(priority)) =
                    (held, priority)
                {
                    selected.insert(priority);
                }
            }
            IceMoveVerdict::Withdrawn => {
                // The receive path stops looking for it.
                self.touch(endpoint);
                return false;
            }
            IceMoveVerdict::Pending | IceMoveVerdict::None => return false,
        }
        self.move_path(endpoint, source, stream_ssrc);
        true
    }

    /// [`Datapath::take_ice_moves`](crate::Datapath::take_ice_moves).
    pub(super) fn take_moves(&self) -> Vec<(EndpointId, SocketAddr)> {
        std::mem::take(&mut *locked(&self.ice_moves.committed))
    }

    /// Learn the RTP SSRC of the stream the selected path of `endpoint` carries, from the first
    /// media datagram the layer-4 gate accepted from it: the stream a move must continue (RFC 3550
    /// §8). Once per path; the route then carries it and stops asking.
    pub(super) fn learn_stream(&self, endpoint: EndpointId, source: SocketAddr, ssrc: u32) {
        let _held = self.ice_nominated.entry(endpoint);
        let learned = match self.latched.get_mut(&endpoint) {
            Some(mut latch) if latch.source == source && latch.ssrc.is_none() => {
                latch.ssrc = Some(ssrc);
                true
            }
            _ => false,
        };
        if learned {
            self.touch(endpoint);
        }
    }

    /// Whether `generation` is the endpoint's current session and it still has credentials.
    fn session_is(&self, endpoint: EndpointId, generation: u64) -> bool {
        self.ice.contains_key(&endpoint) && self.session_generation(endpoint) == generation
    }

    /// The write a selected nomination makes: the validated source becomes the endpoint's latch.
    /// Called with the nomination entry held, so it is atomic with the order it was selected by.
    fn select_source(&self, endpoint: EndpointId, source: SocketAddr) {
        self.latched
            .insert(endpoint, SourceLatch { source, ssrc: None });
        self.touch(endpoint);
        self.publish_ice_validated(endpoint);
    }

    /// Adopt `source` for a full agent's selection made under session `generation`, if that session
    /// is still current. The agent's outcome may have been queued before a restart landed; adopting
    /// it after would put the old session's pair on the new one. Taken under the same entry as a
    /// swap and a commit. Returns whether the source was adopted.
    pub(super) fn adopt_in_session(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        generation: u64,
    ) -> bool {
        let _held = self.ice_nominated.entry(endpoint);
        if !self.session_is(endpoint, generation) {
            return false;
        }
        self.select_source(endpoint, source);
        true
    }

    /// Install (or clear with `None`) an endpoint's responder credentials. New credentials are a new
    /// ICE session (RFC 8445 §9.1.1.1): the old session's nomination priority no longer orders it,
    /// while the validated source stays, since media continues on the old pair until the new session
    /// nominates one (§9.3). Installing the credentials already installed changes nothing.
    ///
    /// Taken under the nomination entry, in the same order [`Self::commit_nomination`] takes it, so
    /// the swap and a commit never interleave.
    pub(super) fn install_ice(&self, endpoint: EndpointId, config: Option<IceConfig>) {
        let entry = self.ice_nominated.entry(endpoint);
        let changed = self.ice.get(&endpoint).map(|installed| installed.clone()) != config;
        match config {
            Some(config) => {
                let restarted = self
                    .ice
                    .get(&endpoint)
                    .is_some_and(|previous| previous.local_ufrag != config.local_ufrag);
                // Not for an endpoint already removed, which nothing would detach again.
                if self.endpoints.contains_key(&endpoint) {
                    self.attach_session_memory(endpoint, &config);
                }
                self.ice.insert(endpoint, config);
                if restarted {
                    // RFC 7675 §5.1 consent is a property of the ICE session: the new one starts
                    // its own window now, rather than inheriting a stamp that may be nearly
                    // expired. An endpoint with no validated peer (`0`) has no window to rebase.
                    if let Some(entry) = self.endpoints.get(&endpoint) {
                        if entry.stats.last_consent.load(Ordering::Relaxed) != 0 {
                            let now = self.clock.load(Ordering::Relaxed);
                            entry.stats.last_consent.store(now, Ordering::Relaxed);
                        }
                    }
                    if let dashmap::mapref::entry::Entry::Occupied(nominated) = entry {
                        nominated.remove();
                    }
                    // A new session follows its own nominations: the old one's proposal, hold-down
                    // and remembered checks go with it.
                    self.ice_moves.state.remove(&endpoint);
                }
            }
            None => {
                self.ice.remove(&endpoint);
                self.park_session_memory(endpoint);
                if let dashmap::mapref::entry::Entry::Occupied(nominated) = entry {
                    nominated.remove();
                }
                self.ice_moves.state.remove(&endpoint);
            }
        }
        if changed {
            // After the credentials, so a check that read the generation first is never newer than
            // the credentials it read second (see `session_generation`).
            *self.ice_generation.entry(endpoint).or_insert(0) += 1;
        }
    }
}

/// Answer a STUN connectivity check on an ICE-enabled endpoint: validate the request against our
/// local credentials, adopt the validated source as the media path, and reply with a Binding
/// success response (RFC 8445 §7.3 / RFC 5389). Invalid checks are dropped silently.
pub(super) fn handle_stun(
    socket: &UdpSocket,
    endpoint: EndpointId,
    source: SocketAddr,
    datagram: &[u8],
    (ice, generation): (&IceConfig, u64),
    inner: &Inner,
    stats: &StatsAtomic,
) {
    // The USERNAME must address us (our ufrag first) and MESSAGE-INTEGRITY must verify with our
    // local password — a challenge an off-path attacker cannot forge without the SDP it never saw.
    // Shared with the XDP backend so the two datapaths cannot drift on what authenticates a check.
    let (response, nomination) = match crate::respond_to_stun_check(datagram, ice, source) {
        crate::StunCheckOutcome::Respond {
            response,
            nomination,
        } => (response, nomination),
        crate::StunCheckOutcome::Drop => {
            stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };
    // Valid check: answered (RFC 8445 §7.3), but a lite agent selects a pair only on a USE-CANDIDATE
    // check (§7.3.1.5 / §6.1.3.2), so a browser checking from every interface moves the path only for
    // the pair it nominates. A later nomination of another pair only proposes a move, which the peer's
    // media must confirm (docs/security-and-nat.md §4 layer 4, "a later nomination").
    if let Some(priority) = nomination {
        let transaction = transaction_of(datagram);
        inner.commit_nomination(endpoint, source, (priority, transaction), generation);
    }
    // The check also counts as activity so the media-timeout sweep treats the path as alive.
    let now = inner.clock.load(Ordering::Relaxed);
    stats.last_seen.store(now, Ordering::Relaxed);
    // RFC 7675 §5.1: a valid check from the source ICE validated is the peer's consent to keep
    // sending. A valid check from any other source (another interface of the peer, a stranger who
    // somehow holds the credentials) is answered but proves nothing about the validated path, so it
    // is not counted. The latch is read after the nomination above, so the check that validates a
    // source also stamps it.
    // And only of the session the check was validated under: a restart that landed since the
    // credentials were read makes this check one of the previous session's (RFC 8445 §9.1.1.1).
    if inner.session_is(endpoint, generation)
        && inner
            .latched
            .get(&endpoint)
            .is_some_and(|latch| latch.source == source)
    {
        stats.last_consent.store(now, Ordering::Relaxed);
    }
    // The answer to a check that arrived through the allocation goes back through it.
    let egress = match inner.turn_relay.get(&endpoint) {
        Some(relay) => relay_egress(&relay, source, &response),
        None => RelayEgress::Direct,
    };
    // Shed on a full send buffer, like media: the peer retransmits an unanswered check.
    match emit_now(socket, egress, source, &response) {
        Ok(sent) => {
            stats.packets_out.fetch_add(1, Ordering::Relaxed);
            stats.bytes_out.fetch_add(sent as u64, Ordering::Relaxed);
        }
        Err(error) => {
            tracing::debug!(?endpoint, %error, "failed to send STUN response");
        }
    }
}
