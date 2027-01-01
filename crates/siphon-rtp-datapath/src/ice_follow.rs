//! Following a later ICE nomination (docs/security-and-nat.md §4 layer 4, "a later nomination"), once
//! for every backend: the rules a nomination, a proposal, a probe and a committed move obey, the
//! per-session replay memory and its fail-closed state, the hold-down, and the counters.
//!
//! A backend keeps its own per-endpoint ICE state (the credentials, the session generation, the
//! nominated priority whose entry is the lock every write to a path takes, and the path itself) and
//! lends it to [`IceFollow`] through [`IceFollowHost`]. The rules never touch a socket, a kernel map
//! or a route cache: what a backend must do when a path or a proposal changes is the host's
//! [`refresh`](IceFollowHost::refresh) and [`set_path`](IceFollowHost::set_path).
//!
//! Every credential change starts a new **session generation** for the endpoint. A check is stamped
//! with the generation that was current when its credentials were read, and commits only if that
//! generation still is, so neither a restart nor a restart that comes back to the same credentials
//! (A, then B, then A again) can let a check of an earlier session through.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use bytes::Bytes;
use dashmap::mapref::entry::{Entry, OccupiedEntry};
use dashmap::DashMap;

use crate::{
    ice_move_streams, EndpointId, IceConfig, IceMoveAuthority, IceMoveCounters, IceMoveProbe,
    IceMoveProbeAdmission, IceMoveProposal, IceMoveState, IceMoveStream, IceMoveVerdict,
    IceNominationMemory, IceStreams, SourceLatch, ICE_MOVE_STREAMS,
};

/// The credentials that name an ICE session: every endpoint that carries the same pair answers the
/// same checks, so it shares one [`IceNominationMemory`].
type SessionCredentials = (String, String);

/// One session's nomination memory, shared by the endpoints that carry its credentials.
type SharedMemory = Arc<Mutex<IceNominationMemory>>;

/// What a backend lends [`IceFollow`]: its per-endpoint ICE state, and what it does when a path or a
/// proposal changes.
pub trait IceFollowHost {
    /// The nominated PRIORITY per endpoint (RFC 8445 §8.1.1). Its entry is the lock every write to an
    /// endpoint's path, proposal or session is taken under, so a nomination, a move, a probe and a
    /// credential swap never interleave.
    fn nominated(&self) -> &DashMap<EndpointId, u32>;
    /// The ice-lite responder's credentials per endpoint: an endpoint without any runs no ICE session.
    fn credentials(&self) -> &DashMap<EndpointId, IceConfig>;
    /// The session generation per endpoint, bumped on every change of credentials.
    fn generations(&self) -> &DashMap<EndpointId, u64>;
    /// Whether `endpoint` is still allocated. Nothing is kept for one already removed, which nothing
    /// would remove again.
    fn is_allocated(&self, endpoint: EndpointId) -> bool;
    /// The endpoint's path: the source ICE selected, and the stream's SSRC once learned.
    fn path(&self, endpoint: EndpointId) -> Option<SourceLatch<SocketAddr>>;
    /// Make `path` the endpoint's path (a selection or a committed move): the backend's enforcement
    /// follows it, and its subscribers hear of it. Called with the nomination entry held.
    fn set_path(&self, endpoint: EndpointId, path: SourceLatch<SocketAddr>);
    /// Record `ssrc` as the stream the path carries, if the path is still `source` and has none yet;
    /// returns whether it was recorded. Called with the nomination entry held.
    fn learn_path_ssrc(&self, endpoint: EndpointId, source: SocketAddr, ssrc: u32) -> bool;
    /// Forget the endpoint's path, as the endpoint goes.
    fn remove_path(&self, endpoint: EndpointId);
    /// The endpoint's proposal, streams or authority changed: whatever the backend derived from them
    /// for its receive path is stale.
    fn refresh(&self, endpoint: EndpointId);
    /// The backend's clock in **real microseconds** (monotonic), which proposals, probes and the
    /// hold-down are timed on. Not a backend tick of another unit: the 5 s hold-down and the pending
    /// window are counted in it, and would silently change length.
    fn now_micros(&self) -> u64;
    /// An ICE restart replaced the endpoint's credentials: RFC 7675 §5.1 consent is a property of the
    /// session, so the new one starts its own window now.
    fn session_restarted(&self, endpoint: EndpointId);
    /// The streams the endpoint's path carries as the backend's datapath keeps them, read each time
    /// the engine judges a move by them: the XDP kernel's `ICE_STREAMS` entry, updated on every
    /// datagram the gate accepts. `None` when the engine's own table is the one the receive path keeps
    /// current (UDP), the default.
    fn path_streams(&self, endpoint: EndpointId) -> Option<IceStreams> {
        let _ = endpoint;
        None
    }
}

/// Everything a backend keeps to follow a later nomination (docs/security-and-nat.md §4 layer 4, "a
/// later nomination"), and the rules over it. Per-endpoint writes are taken under the endpoint's
/// [`IceFollowHost::nominated`] entry, like every other write to the selected path.
#[derive(Default)]
pub struct IceFollow {
    /// The move waiting for the peer's media, the hold-down, the path's streams and the probe and
    /// refusal accounting.
    pub(crate) state: DashMap<EndpointId, IceMoveState>,
    /// The nomination memory of each live ICE session, by its credentials. Held weakly: the
    /// endpoints carrying the session own it, and it goes with the last of them.
    pub(crate) sessions: DashMap<SessionCredentials, Weak<Mutex<IceNominationMemory>>>,
    /// The session memory each endpoint with credentials shares, and the credentials naming it.
    pub(crate) memories: DashMap<EndpointId, (SharedMemory, SessionCredentials)>,
    /// The session memory an endpoint keeps while it carries no credentials, for the same ones
    /// installed again; dropped with the endpoint.
    kept: DashMap<EndpointId, (SharedMemory, SessionCredentials)>,
    /// What may commit a move, with the epoch it was set in ([`IceMoveProbe::epoch`]).
    pub(crate) authority: DashMap<EndpointId, (IceMoveAuthority, u64)>,
    /// The last epoch handed out; never repeats, so a probe of an earlier keying never matches.
    epoch: AtomicU64,
    /// Moves committed and not yet taken by the engine ([`Datapath::take_ice_moves`](crate::Datapath::take_ice_moves)).
    committed: Mutex<Vec<(EndpointId, SocketAddr)>>,
    /// Probes waiting for the engine ([`Datapath::take_ice_move_probes`](crate::Datapath::take_ice_move_probes)).
    probes: Mutex<Vec<IceMoveProbe>>,
    /// Refusals and capped probes over the backend's lifetime ([`Datapath::ice_move_totals`](crate::Datapath::ice_move_totals)).
    refusals_total: AtomicU64,
    probes_capped_total: AtomicU64,
    /// Sessions that went fail-closed ([`IceMoveCounters::sessions_fail_closed`]).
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

impl IceFollow {
    /// The endpoint's current ICE session generation (`0` before any credentials were installed).
    /// Read it **before** the credentials a check is validated against: a swap installs the
    /// credentials first and bumps the generation second, so a generation read first can only be
    /// older than the credentials, never newer, and an older one is refused at commit.
    pub fn session_generation(host: &impl IceFollowHost, endpoint: EndpointId) -> u64 {
        host.generations().get(&endpoint).map_or(0, |entry| *entry)
    }

    /// Whether `generation` is the endpoint's current session and it still has credentials.
    pub fn session_is(host: &impl IceFollowHost, endpoint: EndpointId, generation: u64) -> bool {
        host.credentials().contains_key(&endpoint)
            && Self::session_generation(host, endpoint) == generation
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
    pub fn commit_nomination(
        &self,
        host: &impl IceFollowHost,
        endpoint: EndpointId,
        source: SocketAddr,
        (priority, transaction): (u32, Option<[u8; 12]>),
        generation: u64,
    ) -> bool {
        self.commit_nomination_between(
            host,
            endpoint,
            source,
            (priority, transaction),
            generation,
            || {},
        )
    }

    /// [`Self::commit_nomination`] with `between` run after the session is checked, and before the
    /// source is written or the move proposed. Production passes nothing; a test passes a
    /// closure that races a restart against exactly that window. A test hook, hidden from the docs.
    ///
    /// The generation check and the source write or proposal all happen while the
    /// endpoint's nomination entry is held, the lock [`Self::install_ice`] takes to swap
    /// credentials. A check validated under the old session therefore either commits whole before
    /// the swap (and the swap then clears its nomination) or finds the new generation and drops.
    #[doc(hidden)]
    pub fn commit_nomination_between(
        &self,
        host: &impl IceFollowHost,
        endpoint: EndpointId,
        source: SocketAddr,
        (priority, transaction): (u32, Option<[u8; 12]>),
        generation: u64,
        between: impl FnOnce(),
    ) -> bool {
        match host.nominated().entry(endpoint) {
            Entry::Occupied(mut selected) => {
                if !Self::session_is(host, endpoint, generation) {
                    return false;
                }
                let fresh =
                    transaction.is_none_or(|transaction| self.first_sight(endpoint, transaction));
                if !fresh {
                    return false;
                }
                // The pair the path already uses: nothing moves, and nothing is refused. Its
                // nomination's priority becomes the selected one's, the pair it is now.
                if host
                    .path(endpoint)
                    .is_some_and(|path| path.source == source)
                {
                    selected.insert(priority);
                    return false;
                }
                let authority = self.move_authority(endpoint).0;
                let silent = authority == IceMoveAuthority::Media
                    && self.carried_streams(host, endpoint).1 == 0;
                match authority {
                    // A plain leg whose path has carried no stream has none a move could continue:
                    // its peer (a receive-only one, or one whose first pair never worked) is followed
                    // on the ICE rule instead, so it is never locked out, and, like any leg on that
                    // rule, it refuses every later nomination once the session forgot a check.
                    IceMoveAuthority::Media if silent => self.follow_ice_rule(
                        host,
                        endpoint,
                        source,
                        (priority, &mut selected),
                        between,
                    ),
                    // A plain leg's later nomination, from a signalled or a peer-reflexive source, is
                    // a proposal the peer's own media stream commits; a keyed leg's, one an
                    // authenticated probe commits. Neither ever moves on the check alone.
                    IceMoveAuthority::Media | IceMoveAuthority::Authenticated => {
                        between();
                        self.propose_held(host, endpoint, source, generation, Some(priority));
                        false
                    }
                    IceMoveAuthority::IceRule => self.follow_ice_rule(
                        host,
                        endpoint,
                        source,
                        (priority, &mut selected),
                        between,
                    ),
                }
            }
            Entry::Vacant(vacant) => {
                if !Self::session_is(host, endpoint, generation) {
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
                host.set_path(endpoint, SourceLatch { source, ssrc: None });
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
        host: &impl IceFollowHost,
        endpoint: EndpointId,
        source: SocketAddr,
        (priority, selected): (u32, &mut OccupiedEntry<'_, EndpointId, u32>),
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
        let now = host.now_micros();
        if self
            .state
            .get(&endpoint)
            .is_some_and(|state| !state.move_allowed(now))
        {
            self.refuse_move(endpoint, source, "inside the hold-down of the last move");
            return false;
        }
        selected.insert(priority);
        between();
        self.state.entry(endpoint).or_default().moved_by_rule(now);
        self.move_path(host, endpoint, source, None);
        true
    }

    /// Adopt `source` on the strength of a nomination of PRIORITY `priority` the engine authenticated
    /// itself (a check answered before the answer, RFC 8445 §7.3.1.5). It is the commit a nominating
    /// check makes, so the early phase and the responder share one priority rule (§8.1.1) and one
    /// write. The generation is read first, as the receive path does (see
    /// [`Self::session_generation`]).
    pub fn adopt_nominated(
        &self,
        host: &impl IceFollowHost,
        endpoint: EndpointId,
        source: SocketAddr,
        priority: u32,
    ) {
        let generation = Self::session_generation(host, endpoint);
        self.commit_nomination(host, endpoint, source, (priority, None), generation);
    }

    /// Record `transaction` as a nominating check of `endpoint`'s session, which every endpoint
    /// carrying the same credentials shares; returns whether it is new. An endpoint with no session
    /// memory (no credentials) has nothing to check against and treats the check as seen.
    fn first_sight(&self, endpoint: EndpointId, transaction: [u8; 12]) -> bool {
        let Some(memory) = self.memories.get(&endpoint) else {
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
        self.sessions_fail_closed_total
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
    pub fn mark_checks_unseen(
        &self,
        host: &impl IceFollowHost,
        endpoint: EndpointId,
        config: &IceConfig,
    ) {
        self.with_session_memory(
            host,
            (endpoint, config),
            IceNominationMemory::forget_unseen,
            "nominating checks of it were answered elsewhere",
        );
    }

    /// [`Datapath::seed_ice_checks`](crate::Datapath::seed_ice_checks): the session `config` names,
    /// on `endpoint`, had these nominating checks answered before this backend saw them; each is
    /// entered into its memory as seen, so a replay of one is refused as if it had been seen here.
    pub fn seed_checks(
        &self,
        host: &impl IceFollowHost,
        endpoint: EndpointId,
        config: &IceConfig,
        transactions: &[[u8; 12]],
    ) {
        self.with_session_memory(
            host,
            (endpoint, config),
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
        host: &impl IceFollowHost,
        (endpoint, config): (EndpointId, &IceConfig),
        update: impl FnOnce(&mut IceNominationMemory) -> bool,
        why: &'static str,
    ) {
        let _held = host.nominated().entry(endpoint);
        if !host.is_allocated(endpoint) {
            return;
        }
        let credentials = (config.local_ufrag.clone(), config.local_pwd.clone());
        let memory = self.session_memory(&credentials);
        let crossed = update(&mut locked(&memory));
        if crossed {
            self.session_failed_closed(endpoint, why);
        }
        let carried = self
            .memories
            .get(&endpoint)
            .is_some_and(|carried| carried.1 == credentials);
        if !carried {
            if let Some((_, (previous, previous_credentials))) = self.kept.remove(&endpoint) {
                self.release_session_memory(previous, &previous_credentials);
            }
            self.kept.insert(endpoint, (memory, credentials));
        }
    }

    /// Whether `endpoint`'s session has forgotten a nominating check it saw
    /// ([`IceNominationMemory::has_forgotten`]). An endpoint with no session memory counts as having
    /// forgotten, so it never moves on the ICE rule.
    fn session_forgot(&self, endpoint: EndpointId) -> bool {
        self.memories
            .get(&endpoint)
            .is_none_or(|memory| locked(&memory.0).has_forgotten())
    }

    /// Share the nomination memory of the session `config` names with `endpoint`, creating it for the
    /// session's first endpoint. A new set of credentials is a new session with an empty memory.
    fn attach_session_memory(&self, endpoint: EndpointId, config: &IceConfig) {
        let credentials = (config.local_ufrag.clone(), config.local_pwd.clone());
        if self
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
        if let Some((_, (kept, kept_credentials))) = self.kept.remove(&endpoint) {
            self.release_session_memory(kept, &kept_credentials);
        }
        let previous = self.memories.insert(endpoint, (memory, credentials));
        if let Some((memory, credentials)) = previous {
            self.release_session_memory(memory, &credentials);
        }
    }

    /// The priority of the nominating check behind `endpoint`'s standing proposal, if it had one: on
    /// a commit it becomes the selected pair's, so the peer's checks of the pair it now uses are not
    /// counted as lower-priority refusals.
    fn proposed_priority(&self, endpoint: EndpointId) -> Option<u32> {
        self.state
            .get(&endpoint)
            .and_then(|state| state.proposal().and_then(|proposal| proposal.priority))
    }

    /// The live memory of the session `credentials` name, created empty for its first holder.
    fn session_memory(&self, credentials: &SessionCredentials) -> SharedMemory {
        let mut session = self.sessions.entry(credentials.clone()).or_default();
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
        if let Some((_, carried)) = self.memories.remove(&endpoint) {
            if let Some((previous, credentials)) = self.kept.insert(endpoint, carried) {
                self.release_session_memory(previous, &credentials);
            }
        }
    }

    /// `endpoint` goes: its share of any session memory, carried or kept, goes with it.
    fn detach_session_memory(&self, endpoint: EndpointId) {
        for map in [&self.memories, &self.kept] {
            if let Some((_, (memory, credentials))) = map.remove(&endpoint) {
                self.release_session_memory(memory, &credentials);
            }
        }
    }

    /// Drop one endpoint's share of a session memory, and the session's entry once no endpoint
    /// carries it any more.
    fn release_session_memory(&self, memory: SharedMemory, credentials: &SessionCredentials) {
        drop(memory);
        self.sessions
            .remove_if(credentials, |_, session| session.strong_count() == 0);
    }

    /// Record that the path of a [`IceMoveAuthority::Media`] endpoint carries stream `ssrc`, last at
    /// `sequence`, from a datagram the gate accepted from `source`, which must still be the path.
    pub fn learn_move_stream(
        &self,
        host: &impl IceFollowHost,
        endpoint: EndpointId,
        source: SocketAddr,
        (ssrc, sequence): (u32, u16),
    ) {
        let _held = host.nominated().entry(endpoint);
        if host.path(endpoint).is_none_or(|path| path.source != source) {
            return;
        }
        if self
            .state
            .entry(endpoint)
            .or_default()
            .learn_stream(ssrc, sequence)
        {
            host.refresh(endpoint);
        }
    }

    /// [`Datapath::set_ice_move_authority`](crate::Datapath::set_ice_move_authority). A new epoch
    /// every time, and whatever was proposed or probed under the old authority is dropped: a keying
    /// change resets the authority, so nothing verified under the old keys can commit after it.
    pub fn set_move_authority(
        &self,
        host: &impl IceFollowHost,
        endpoint: EndpointId,
        authority: IceMoveAuthority,
    ) {
        let _held = host.nominated().entry(endpoint);
        // Nothing for an endpoint already removed: its entries went with it, and none may come back.
        if !host.is_allocated(endpoint) {
            return;
        }
        let epoch = self.epoch.fetch_add(1, Ordering::Relaxed) + 1;
        self.authority.insert(endpoint, (authority, epoch));
        if let Some(mut state) = self.state.get_mut(&endpoint) {
            state.clear_streams();
            state.withdraw_any();
        }
        locked(&self.probes).retain(|probe| probe.endpoint != endpoint);
        host.refresh(endpoint);
    }

    /// The endpoint's move authority and its epoch (`IceRule`, `0` when never set).
    #[must_use]
    pub fn move_authority(&self, endpoint: EndpointId) -> (IceMoveAuthority, u64) {
        self.authority
            .get(&endpoint)
            .map_or((IceMoveAuthority::IceRule, 0), |entry| *entry)
    }

    /// Copy a datagram from the proposed source of an [`IceMoveAuthority::Authenticated`] endpoint
    /// for the engine to verify, if the proposal admits a probe now ([`IceMoveState::offer_probe`]).
    pub fn offer_probe(
        &self,
        host: &impl IceFollowHost,
        endpoint: EndpointId,
        source: SocketAddr,
        payload: &[u8],
    ) {
        let _held = host.nominated().entry(endpoint);
        let (authority, epoch) = self.move_authority(endpoint);
        if authority != IceMoveAuthority::Authenticated {
            return;
        }
        let generation = Self::live_generation(host, endpoint);
        let now = host.now_micros();
        let (admission, proposal) = match self.state.get_mut(&endpoint) {
            Some(mut state) => (
                state.offer_probe(source, generation, now),
                state.proposal_number(),
            ),
            None => (IceMoveProbeAdmission::None, 0),
        };
        match admission {
            IceMoveProbeAdmission::Probe => locked(&self.probes).push(IceMoveProbe {
                endpoint,
                source,
                epoch,
                proposal,
                data: Bytes::copy_from_slice(payload),
            }),
            // The receive path stops looking for it.
            IceMoveProbeAdmission::Withdrawn => host.refresh(endpoint),
            IceMoveProbeAdmission::Capped => {
                self.probes_capped_total.fetch_add(1, Ordering::Relaxed);
            }
            IceMoveProbeAdmission::None => {}
        }
    }

    /// [`Datapath::take_ice_move_probes`](crate::Datapath::take_ice_move_probes).
    pub fn take_probes(&self) -> Vec<IceMoveProbe> {
        std::mem::take(&mut *locked(&self.probes))
    }

    /// [`Datapath::settle_ice_move_probe`](crate::Datapath::settle_ice_move_probe): taken under the
    /// endpoint's nomination entry, so the epoch, the session, the proposal and the hold-down are read
    /// and the path written in one step, never against a restart, a re-key or a newer proposal.
    pub fn settle_probe(
        &self,
        host: &impl IceFollowHost,
        probe: &IceMoveProbe,
        authenticated: bool,
    ) -> bool {
        let endpoint = probe.endpoint;
        let held = host.nominated().entry(endpoint);
        let (authority, epoch) = self.move_authority(endpoint);
        let current = authority == IceMoveAuthority::Authenticated && epoch == probe.epoch;
        let generation = Self::live_generation(host, endpoint);
        let now = host.now_micros();
        let priority = self.proposed_priority(endpoint);
        let verdict = match self.state.get_mut(&endpoint) {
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
                if let (Entry::Occupied(mut selected), Some(priority)) = (held, priority) {
                    selected.insert(priority);
                }
                self.move_path(host, endpoint, probe.source, None);
                true
            }
            IceMoveVerdict::Withdrawn => {
                host.refresh(endpoint);
                false
            }
            IceMoveVerdict::Pending | IceMoveVerdict::None => false,
        }
    }

    /// The endpoint's session generation, or `0` with no credentials (no session: `0` matches no
    /// proposal, so one is withdrawn).
    fn live_generation(host: &impl IceFollowHost, endpoint: EndpointId) -> u64 {
        if host.credentials().contains_key(&endpoint) {
            Self::session_generation(host, endpoint)
        } else {
            0
        }
    }

    /// Make `source` the endpoint's path after a committed move, keeping `ssrc` as the stream it
    /// carries, and queue the move for the engine. Called with the nomination entry held.
    fn move_path(
        &self,
        host: &impl IceFollowHost,
        endpoint: EndpointId,
        source: SocketAddr,
        ssrc: Option<u32>,
    ) {
        host.set_path(endpoint, SourceLatch { source, ssrc });
        locked(&self.committed).push((endpoint, source));
    }

    /// [`Datapath::ice_move_counters`](crate::Datapath::ice_move_counters).
    #[must_use]
    pub fn move_counters(&self, endpoint: EndpointId) -> IceMoveCounters {
        self.state
            .get(&endpoint)
            .map(|state| state.counters())
            .unwrap_or_default()
    }

    /// [`Datapath::ice_move_totals`](crate::Datapath::ice_move_totals).
    #[must_use]
    pub fn move_totals(&self) -> IceMoveCounters {
        IceMoveCounters {
            refusals: self.refusals_total.load(Ordering::Relaxed),
            probes_capped: self.probes_capped_total.load(Ordering::Relaxed),
            sessions_fail_closed: self.sessions_fail_closed_total.load(Ordering::Relaxed),
        }
    }

    /// Drop `endpoint`'s ICE session and everything kept to follow a later nomination on it, as it
    /// goes: its credentials, generation and path, then the nomination entry itself. All under that
    /// entry, so a nomination, move or probe settling against the endpoint either completes before
    /// the removal (and is removed with it) or finds no session and writes nothing back.
    pub fn forget_ice(&self, host: &impl IceFollowHost, endpoint: EndpointId) {
        let entry = host.nominated().entry(endpoint);
        host.credentials().remove(&endpoint);
        host.generations().remove(&endpoint);
        host.remove_path(endpoint);
        self.state.remove(&endpoint);
        self.authority.remove(&endpoint);
        self.detach_session_memory(endpoint);
        locked(&self.probes).retain(|probe| probe.endpoint != endpoint);
        locked(&self.committed).retain(|(moved, _)| *moved != endpoint);
        if let Entry::Occupied(nominated) = entry {
            nominated.remove();
        }
    }

    /// [`Datapath::propose_ice_move`](crate::Datapath::propose_ice_move), taken under the
    /// endpoint's nomination entry like every write to its path.
    pub fn propose_move(
        &self,
        host: &impl IceFollowHost,
        endpoint: EndpointId,
        source: SocketAddr,
        generation: u64,
    ) -> bool {
        let _held = host.nominated().entry(endpoint);
        Self::session_is(host, endpoint, generation)
            && self.propose_held(host, endpoint, source, generation, None)
    }

    /// [`Datapath::withdraw_ice_move`](crate::Datapath::withdraw_ice_move), under the endpoint's
    /// nomination entry like every write to its path, so it cannot interleave with a commit.
    pub fn withdraw_move(
        &self,
        host: &impl IceFollowHost,
        endpoint: EndpointId,
        source: SocketAddr,
    ) -> bool {
        let _held = host.nominated().entry(endpoint);
        let withdrawn = self
            .state
            .get_mut(&endpoint)
            .is_some_and(|mut state| state.withdraw(source));
        if withdrawn {
            // The receive path stops looking for it.
            host.refresh(endpoint);
        }
        withdrawn
    }

    /// Record the proposal, for a nominating check of `priority` (`None` for a full agent's), with the
    /// nomination entry held and the session checked. Not for the source the path already is, nor
    /// before the session selected any path.
    fn propose_held(
        &self,
        host: &impl IceFollowHost,
        endpoint: EndpointId,
        source: SocketAddr,
        generation: u64,
        priority: Option<u32>,
    ) -> bool {
        match host.path(endpoint).map(|path| path.source) {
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
            && self.carried_streams(host, endpoint).1 == 0
        {
            self.refuse_move(endpoint, source, "before its path carried a stream");
            return false;
        }
        let mut state = self.state.entry(endpoint).or_default();
        let now = host.now_micros();
        state.propose(source, generation, now, priority);
        drop(state);
        // The receive path reads the proposal from what it derived.
        host.refresh(endpoint);
        true
    }

    /// Count, and log once per source, a later nomination of `source` the endpoint does not follow,
    /// for `why`. Called with the nomination entry held.
    fn refuse_move(&self, endpoint: EndpointId, source: SocketAddr, why: &'static str) {
        self.refusals_total.fetch_add(1, Ordering::Relaxed);
        let mut state = self.state.entry(endpoint).or_default();
        if state.refuse(source) {
            tracing::info!(
                target: "siphon_rtp::ice",
                ?endpoint, %source, refusals = state.refusals(), why,
                "later ICE nomination not followed"
            );
        }
    }

    /// Commit the proposed move of `endpoint`'s path if `datagram`, refused by the layer-4 gate as
    /// coming from `source`, confirms it ([`ice_move_confirmed`](crate::ice_move_confirmed)). A
    /// committed move makes `source` the path, keeps the stream's SSRC, starts the hold-down and
    /// queues the move for the engine. A proposal that can no longer be confirmed (lapsed, or of an
    /// earlier session) is dropped. Returns whether the move was committed.
    pub fn commit_move(
        &self,
        host: &impl IceFollowHost,
        endpoint: EndpointId,
        source: SocketAddr,
        datagram: &[u8],
    ) -> bool {
        let held = host.nominated().entry(endpoint);
        // What the receive path read may predate a re-keying: only a plain leg's media commits.
        if self.move_authority(endpoint).0 != IceMoveAuthority::Media {
            return false;
        }
        let generation = Self::live_generation(host, endpoint);
        let now = host.now_micros();
        let stream_ssrc = host.path(endpoint).and_then(|path| path.ssrc);
        let priority = self.proposed_priority(endpoint);
        let verdict = match self.state.get_mut(&endpoint) {
            Some(mut state) => match host.path_streams(endpoint) {
                // Where the datapath's stream table says the streams are now, read at this commit.
                Some(kept) => {
                    let (carried, count) = ice_move_streams(&kept);
                    state.try_commit_against((source, datagram), generation, now, &carried[..count])
                }
                None => state.try_commit((source, datagram), generation, now),
            },
            None => IceMoveVerdict::None,
        };
        match verdict {
            IceMoveVerdict::Committed => {
                if let (Entry::Occupied(mut selected), Some(priority)) = (held, priority) {
                    selected.insert(priority);
                }
            }
            IceMoveVerdict::Withdrawn => {
                // The receive path stops looking for it.
                host.refresh(endpoint);
                return false;
            }
            IceMoveVerdict::Pending | IceMoveVerdict::None => return false,
        }
        self.move_path(host, endpoint, source, stream_ssrc);
        true
    }

    /// The move standing for `endpoint`, waiting for its confirmation: what a backend's receive path
    /// lets through to be judged (the XDP kernel's pending source). Read-only.
    #[must_use]
    pub fn proposal(&self, endpoint: EndpointId) -> Option<IceMoveProposal> {
        self.state.get(&endpoint).and_then(|state| state.proposal())
    }

    /// The streams the engine itself holds for `endpoint`'s path, in the first of the returned slots:
    /// after a move, only the stream that committed it. What a backend that keeps its stream table in
    /// its datapath writes there when the engine resets it. Read-only.
    #[must_use]
    pub fn learned_streams(
        &self,
        endpoint: EndpointId,
    ) -> ([IceMoveStream; ICE_MOVE_STREAMS], usize) {
        self.state
            .get(&endpoint)
            .map_or(([IceMoveStream::default(); ICE_MOVE_STREAMS], 0), |state| {
                state.carried_streams()
            })
    }

    /// The streams `endpoint`'s path carries as a move is judged by them: the backend's datapath table
    /// ([`IceFollowHost::path_streams`]) where it keeps one, the engine's own otherwise.
    fn carried_streams(
        &self,
        host: &impl IceFollowHost,
        endpoint: EndpointId,
    ) -> ([IceMoveStream; ICE_MOVE_STREAMS], usize) {
        match host.path_streams(endpoint) {
            Some(kept) => ice_move_streams(&kept),
            None => self.learned_streams(endpoint),
        }
    }

    /// [`Datapath::take_ice_moves`](crate::Datapath::take_ice_moves).
    pub fn take_moves(&self) -> Vec<(EndpointId, SocketAddr)> {
        std::mem::take(&mut *locked(&self.committed))
    }

    /// Learn the RTP SSRC of the stream the selected path of `endpoint` carries, from the first
    /// media datagram the layer-4 gate accepted from it: the stream a move must continue (RFC 3550
    /// §8). Once per path; the receive path then carries it and stops asking.
    pub fn learn_stream(
        host: &impl IceFollowHost,
        endpoint: EndpointId,
        source: SocketAddr,
        ssrc: u32,
    ) {
        let _held = host.nominated().entry(endpoint);
        if host.learn_path_ssrc(endpoint, source, ssrc) {
            host.refresh(endpoint);
        }
    }

    /// Adopt `source` for a full agent's selection made under session `generation`, if that session
    /// is still current. The agent's outcome may have been queued before a restart landed; adopting
    /// it after would put the old session's pair on the new one. Taken under the same entry as a
    /// swap and a commit. Returns whether the source was adopted.
    pub fn adopt_in_session(
        host: &impl IceFollowHost,
        endpoint: EndpointId,
        source: SocketAddr,
        generation: u64,
    ) -> bool {
        let _held = host.nominated().entry(endpoint);
        if !Self::session_is(host, endpoint, generation) {
            return false;
        }
        host.set_path(endpoint, SourceLatch { source, ssrc: None });
        true
    }

    /// Install (or clear with `None`) an endpoint's responder credentials. New credentials are a new
    /// ICE session (RFC 8445 §9.1.1.1): the old session's nomination priority no longer orders it,
    /// while the validated source stays, since media continues on the old pair until the new session
    /// nominates one (§9.3). Installing the credentials already installed changes nothing.
    ///
    /// Taken under the nomination entry, in the same order [`Self::commit_nomination`] takes it, so
    /// the swap and a commit never interleave.
    pub fn install_ice(
        &self,
        host: &impl IceFollowHost,
        endpoint: EndpointId,
        config: Option<IceConfig>,
    ) {
        let entry = host.nominated().entry(endpoint);
        let credentials = host.credentials();
        let changed = credentials
            .get(&endpoint)
            .map(|installed| installed.clone())
            != config;
        match config {
            Some(config) => {
                let restarted = credentials
                    .get(&endpoint)
                    .is_some_and(|previous| previous.local_ufrag != config.local_ufrag);
                // Not for an endpoint already removed, which nothing would detach again.
                if host.is_allocated(endpoint) {
                    self.attach_session_memory(endpoint, &config);
                }
                credentials.insert(endpoint, config);
                if restarted {
                    host.session_restarted(endpoint);
                    if let Entry::Occupied(nominated) = entry {
                        nominated.remove();
                    }
                    // A new session follows its own nominations: the old one's proposal, hold-down
                    // and remembered checks go with it.
                    self.state.remove(&endpoint);
                }
            }
            None => {
                credentials.remove(&endpoint);
                self.park_session_memory(endpoint);
                if let Entry::Occupied(nominated) = entry {
                    nominated.remove();
                }
                self.state.remove(&endpoint);
            }
        }
        if changed {
            // After the credentials, so a check that read the generation first is never newer than
            // the credentials it read second (see `session_generation`).
            *host.generations().entry(endpoint).or_insert(0) += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU64;

    use siphon_rtp_ebpf_common::ice_streams::{
        ice_stream_update, IceStreamStep, ICE_STREAM_VECTORS,
    };

    use super::*;
    use crate::{ice_move_confirmed, IceMoveProposal};

    const ENDPOINT: EndpointId = EndpointId(7);

    fn rtp(ssrc: u32, sequence: u16) -> Vec<u8> {
        let mut packet = vec![0x80, 0x00];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&0u32.to_be_bytes());
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend_from_slice(b"audio");
        packet
    }

    /// A backend that keeps its stream table in its datapath, like the XDP kernel's `ICE_STREAMS`.
    #[derive(Default)]
    struct DatapathTableHost {
        nominated: DashMap<EndpointId, u32>,
        credentials: DashMap<EndpointId, IceConfig>,
        generations: DashMap<EndpointId, u64>,
        paths: DashMap<EndpointId, SourceLatch<SocketAddr>>,
        table: Mutex<Option<IceStreams>>,
        now: AtomicU64,
    }

    impl IceFollowHost for DatapathTableHost {
        fn nominated(&self) -> &DashMap<EndpointId, u32> {
            &self.nominated
        }
        fn credentials(&self) -> &DashMap<EndpointId, IceConfig> {
            &self.credentials
        }
        fn generations(&self) -> &DashMap<EndpointId, u64> {
            &self.generations
        }
        fn is_allocated(&self, _endpoint: EndpointId) -> bool {
            true
        }
        fn path(&self, endpoint: EndpointId) -> Option<SourceLatch<SocketAddr>> {
            self.paths.get(&endpoint).map(|path| *path)
        }
        fn set_path(&self, endpoint: EndpointId, path: SourceLatch<SocketAddr>) {
            self.paths.insert(endpoint, path);
        }
        fn learn_path_ssrc(&self, endpoint: EndpointId, source: SocketAddr, ssrc: u32) -> bool {
            match self.paths.get_mut(&endpoint) {
                Some(mut path) if path.source == source && path.ssrc.is_none() => {
                    path.ssrc = Some(ssrc);
                    true
                }
                _ => false,
            }
        }
        fn remove_path(&self, endpoint: EndpointId) {
            self.paths.remove(&endpoint);
        }
        fn refresh(&self, _endpoint: EndpointId) {}
        fn now_micros(&self) -> u64 {
            self.now.load(Ordering::Relaxed)
        }
        fn session_restarted(&self, _endpoint: EndpointId) {}
        fn path_streams(&self, _endpoint: EndpointId) -> Option<IceStreams> {
            *locked(&self.table)
        }
    }

    fn path() -> SocketAddr {
        "192.0.2.10:40000".parse().expect("address")
    }

    fn moved() -> SocketAddr {
        "198.51.100.20:41000".parse().expect("address")
    }

    /// A plain leg selected on `path()`, whose engine table learned stream `0xA` at sequence 10.
    fn selected_plain_leg(table: Option<IceStreams>) -> (IceFollow, DatapathTableHost) {
        let (follow, host) = selected_plain_leg_unlearned(table);
        follow.learn_move_stream(&host, ENDPOINT, path(), (0xA, 10));
        assert_eq!(follow.learned_streams(ENDPOINT).1, 1);
        (follow, host)
    }

    /// A plain leg selected on `path()` whose engine table learned nothing, as on a backend whose
    /// datapath keeps the stream table and never reports a stream to the engine.
    fn selected_plain_leg_unlearned(table: Option<IceStreams>) -> (IceFollow, DatapathTableHost) {
        let follow = IceFollow::default();
        let host = DatapathTableHost {
            table: Mutex::new(table),
            now: AtomicU64::new(1_000_000),
            ..DatapathTableHost::default()
        };
        follow.install_ice(
            &host,
            ENDPOINT,
            Some(IceConfig {
                local_ufrag: "ufrag".into(),
                local_pwd: "password-of-24-characters".into(),
            }),
        );
        follow.adopt_nominated(&host, ENDPOINT, path(), 100);
        assert_eq!(host.path(ENDPOINT).map(|path| path.source), Some(path()));
        follow.set_move_authority(&host, ENDPOINT, IceMoveAuthority::Media);
        (follow, host)
    }

    #[test]
    fn a_plain_leg_proposes_and_moves_on_the_datapath_table_alone() {
        // Nothing reports a stream to the engine: only the datapath's table says the path carries
        // one. Every judgement of the streams (silent path, proposal, commit) asks the host.
        let mut table = IceStreams::default();
        ice_stream_update(&mut table, 0xA, 5_000);
        let (follow, host) = selected_plain_leg_unlearned(Some(table));
        assert_eq!(follow.learned_streams(ENDPOINT).1, 0);
        let generation = IceFollow::session_generation(&host, ENDPOINT);
        assert!(!follow.commit_nomination(
            &host,
            ENDPOINT,
            moved(),
            (50, Some([3; 12])),
            generation
        ));
        assert_eq!(follow.proposal(ENDPOINT).map(|p| p.source), Some(moved()));
        assert_eq!(follow.move_counters(ENDPOINT).refusals, 0);
        assert!(follow.commit_move(&host, ENDPOINT, moved(), &rtp(0xA, 5_001)));
        assert_eq!(host.path(ENDPOINT).map(|path| path.source), Some(moved()));

        // Control: with an empty datapath table the same leg is silent and refuses the proposal
        // a full agent makes (no stream a move could continue).
        let (follow, host) = selected_plain_leg_unlearned(Some(IceStreams::default()));
        assert!(!follow.propose_move(&host, ENDPOINT, moved(), generation));
        assert_eq!(follow.proposal(ENDPOINT), None);
        assert_eq!(follow.move_counters(ENDPOINT).refusals, 1);
    }

    #[test]
    fn a_move_is_judged_against_the_datapath_table_read_at_commit() {
        // The datapath carried stream 0xA on to 5000; the engine's own table still says 10.
        let mut table = IceStreams::default();
        ice_stream_update(&mut table, 0xA, 5_000);
        let (follow, host) = selected_plain_leg(Some(table));
        let generation = IceFollow::session_generation(&host, ENDPOINT);
        assert!(!follow.commit_nomination(
            &host,
            ENDPOINT,
            moved(),
            (50, Some([1; 12])),
            generation
        ));
        assert_eq!(follow.proposal(ENDPOINT).map(|p| p.source), Some(moved()));
        // Continues the engine's stale copy, not where the stream is now: refused.
        assert!(!follow.commit_move(&host, ENDPOINT, moved(), &rtp(0xA, 11)));
        assert_eq!(host.path(ENDPOINT).map(|path| path.source), Some(path()));
        // Positive control: continuing the datapath's table commits the move.
        assert!(follow.commit_move(&host, ENDPOINT, moved(), &rtp(0xA, 5_001)));
        assert_eq!(host.path(ENDPOINT).map(|path| path.source), Some(moved()));
        assert_eq!(follow.proposal(ENDPOINT), None);
    }

    #[test]
    fn a_silent_path_is_judged_by_the_datapath_table_not_the_engine_copy() {
        // The engine learned a stream, but the datapath's table carries none: the path is silent,
        // so a later nomination of higher priority follows the ICE rule and moves at once.
        let (follow, host) = selected_plain_leg(Some(IceStreams::default()));
        let generation = IceFollow::session_generation(&host, ENDPOINT);
        assert!(follow.commit_nomination(
            &host,
            ENDPOINT,
            moved(),
            (200, Some([2; 12])),
            generation
        ));
        assert_eq!(host.path(ENDPOINT).map(|path| path.source), Some(moved()));

        // Positive control: with a stream in the datapath's table the same nomination only proposes.
        let mut table = IceStreams::default();
        ice_stream_update(&mut table, 0xA, 10);
        let (follow, host) = selected_plain_leg(Some(table));
        assert!(!follow.commit_nomination(
            &host,
            ENDPOINT,
            moved(),
            (200, Some([2; 12])),
            generation
        ));
        assert_eq!(host.path(ENDPOINT).map(|path| path.source), Some(path()));
        assert_eq!(follow.proposal(ENDPOINT).map(|p| p.source), Some(moved()));
    }

    #[test]
    fn the_engine_stream_rule_passes_the_kernel_vectors() {
        // The engine's own table, kept as the UDP receive path keeps it: a carried stream's sequence
        // stored, a new one learned through the engine's cap.
        let mut state = IceMoveState::default();
        let proposal = IceMoveProposal {
            source: moved(),
            generation: 1,
            proposed_at: 0,
            priority: None,
        };
        for (index, step) in ICE_STREAM_VECTORS.iter().enumerate() {
            match *step {
                IceStreamStep::Carried {
                    ssrc,
                    sequence,
                    learned,
                } => {
                    let slot = state.streams().iter().position(|carried| *carried == ssrc);
                    let kept = match slot {
                        Some(slot) => {
                            state.stream_sequences()[slot]
                                .store(u32::from(sequence), std::sync::atomic::Ordering::Relaxed);
                            false
                        }
                        None => state.learn_stream(ssrc, sequence),
                    };
                    assert_eq!(kept, learned, "step {index}: {step:?}");
                }
                IceStreamStep::Proposed {
                    ssrc,
                    sequence,
                    continues,
                } => {
                    let (carried, count) = state.carried_streams();
                    assert_eq!(
                        ice_move_confirmed(
                            &proposal,
                            (moved(), &rtp(ssrc, sequence)),
                            1,
                            None,
                            0,
                            &carried[..count],
                        ),
                        continues,
                        "step {index}: {step:?}"
                    );
                }
            }
        }
        // Positive control: the vectors filled the table, so the cap was exercised.
        assert_eq!(state.streams().len(), ICE_MOVE_STREAMS);
    }

    #[test]
    fn a_datapath_table_reads_as_the_engine_streams_capped() {
        let mut table = IceStreams::default();
        ice_stream_update(&mut table, 0xA, 7);
        ice_stream_update(&mut table, 0xB, 9);
        let (carried, count) = ice_move_streams(&table);
        assert_eq!(count, 2);
        assert_eq!(
            carried[0],
            IceMoveStream {
                ssrc: 0xA,
                last_sequence: 7
            }
        );
        assert_eq!(
            carried[1],
            IceMoveStream {
                ssrc: 0xB,
                last_sequence: 9
            }
        );
        table.count = 200;
        assert_eq!(ice_move_streams(&table).1, ICE_MOVE_STREAMS);
    }
}
