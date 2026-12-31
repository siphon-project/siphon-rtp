//! The datapath thread's STUN demux on an ICE endpoint: forward to the engine's agent, answer and adopt
//! as the ice-lite responder, and publish what was adopted to the userspace consumers that follow it.
//! Shared with the control plane by `Arc`, so a `set_ice` / `set_ice_agent` between bursts is visible
//! on the very next packet.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;

use bytes::Bytes;
use dashmap::DashMap;
use siphon_rtp_datapath::{
    EndpointId, IceAgentMode, IceConfig, IceDatapathEvent, IceMoveState, IceMoveVerdict,
};

use crate::{EndpointRecord, IceAgentRegistration, Loader};

/// The ICE state the datapath thread needs to demux STUN out of the redirected stream: the
/// per-endpoint credentials (to answer a check) and the full-agent registrations (where to forward
/// it).
#[derive(Clone)]
pub(crate) struct IceDemux {
    pub(crate) ice: Arc<DashMap<EndpointId, IceConfig>>,
    pub(crate) ice_agents: Arc<DashMap<EndpointId, IceAgentRegistration>>,
    /// The source ICE has adopted per endpoint — the userspace record behind
    /// `Datapath::ice_validated_source`. Written by the ice-lite responder on this thread and by
    /// `Datapath::adopt_source` on the control plane; the kernel flow's latch fields are the
    /// enforcement copy of the same decision.
    pub(crate) adopted: Arc<DashMap<EndpointId, SocketAddr>>,
    /// PRIORITY of the nominated pair behind `adopted` per endpoint — see `Inner::ice_nominated`.
    pub(crate) nominated: Arc<DashMap<EndpointId, u32>>,
    /// The endpoint's ICE session generation — see [`swap_credentials`].
    pub(crate) generation: Arc<DashMap<EndpointId, u64>>,
    /// Tick of the last validated check per endpoint — see `Inner::ice_last_check`.
    pub(crate) last_check: Arc<DashMap<EndpointId, u64>>,
    /// Tick of the last check that counts as RFC 7675 consent per endpoint — see
    /// `Inner::ice_consent`.
    pub(crate) consent: Arc<DashMap<EndpointId, u64>>,
    /// Subscribers to `adopted` — see `Inner::ice_validated`.
    pub(crate) validated: Arc<DashMap<EndpointId, tokio::sync::watch::Sender<Option<SocketAddr>>>>,
    /// Later nominations being followed — see [`IceMoves`].
    pub(crate) moves: IceMoves,
}

/// The state behind following a later nomination (docs/security-and-nat.md §4 layer 4, "a later
/// nomination"), shared by the control plane and the datapath thread like the rest of the ICE maps.
#[derive(Clone, Default)]
pub(crate) struct IceMoves {
    /// Per endpoint: the move waiting for the peer's media, the last move, the nominations seen.
    /// Written under the endpoint's `nominated` entry, like every write to the adopted source.
    pub(crate) state: Arc<DashMap<EndpointId, IceMoveState>>,
    /// The peer's signalled candidates per ice-lite endpoint, the only addresses a move may go to.
    pub(crate) candidates: Arc<DashMap<EndpointId, Box<[SocketAddr]>>>,
    /// Moves committed and not yet taken by the engine (`Datapath::take_ice_moves`).
    pub(crate) committed: Arc<Mutex<Vec<(EndpointId, SocketAddr)>>>,
}

impl IceMoves {
    fn push_committed(&self, endpoint: EndpointId, source: SocketAddr) {
        self.committed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((endpoint, source));
    }

    /// The committed moves, oldest first, emptying the queue.
    pub(crate) fn take_committed(&self) -> Vec<(EndpointId, SocketAddr)> {
        std::mem::take(
            &mut *self
                .committed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

/// Read-modify-write `endpoint`'s kernel flow with `change`. Best-effort like
/// [`adopt_source_in_kernel`]: no flow, nothing to write; a map error is logged. Returns the flow as
/// read, before `change`, when there was one.
fn update_kernel_flow(
    loader: &Mutex<Loader>,
    endpoints: &DashMap<EndpointId, EndpointRecord>,
    endpoint: EndpointId,
    change: impl FnOnce(&mut siphon_rtp_ebpf_common::FlowAction),
) -> Option<siphon_rtp_ebpf_common::FlowAction> {
    let key = endpoints.get(&endpoint).map(|record| record.flow_key)?;
    let mut loader = loader
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let existing = match loader.flow(key) {
        Ok(Some(action)) => action,
        Ok(None) => return None,
        Err(error) => {
            tracing::warn!(target: "siphon_rtp::datapath", ?endpoint, %error, "reading the flow for an ICE move failed");
            return None;
        }
    };
    let mut updated = existing;
    change(&mut updated);
    if updated != existing {
        if let Err(error) = loader.set_flow(key, updated) {
            tracing::warn!(target: "siphon_rtp::datapath", ?endpoint, %error, "writing an ICE move into the kernel flow failed");
        }
    }
    Some(existing)
}

/// Write the source a move is proposed to into `endpoint`'s kernel flow (or clear it with `None`), so
/// the classifier hands that source's datagrams up instead of dropping them
/// (`rewrite::ice_move_pending_from`). An IPv6 source cannot be expressed and is never proposed.
pub(crate) fn set_pending_in_kernel(
    loader: &Mutex<Loader>,
    endpoints: &DashMap<EndpointId, EndpointRecord>,
    endpoint: EndpointId,
    pending: Option<SocketAddr>,
) {
    update_kernel_flow(loader, endpoints, endpoint, |flow| match pending {
        Some(SocketAddr::V4(source)) => {
            flow.ice_pending_ipv4 = u32::from_be_bytes(source.ip().octets());
            flow.ice_pending_port = source.port();
            flow.ice_pending = 1;
        }
        _ => {
            flow.ice_pending_ipv4 = 0;
            flow.ice_pending_port = 0;
            flow.ice_pending = 0;
        }
    });
}

/// The ICE state and the kernel the datapath thread writes it into.
pub(crate) type Kernel<'a> = (
    &'a IceDemux,
    &'a Mutex<Loader>,
    &'a DashMap<EndpointId, EndpointRecord>,
);

/// [`IceDemux::classify_with`] for the datapath thread: an adoption is written into the kernel latch
/// and published, a proposed move into the kernel's pending fields, both under the lock a restart
/// takes, so a source of an earlier session never lands in a new one.
pub(crate) fn classify_into_kernel(
    (ice, loader, endpoints): Kernel<'_>,
    (endpoint, source): (EndpointId, SocketAddr),
    payload: &[u8],
    arrival: u64,
) -> StunDisposition {
    ice.classify_with(
        endpoint,
        source,
        payload,
        arrival,
        (
            |adopted| {
                adopt_source_in_kernel(loader, endpoints, endpoint, adopted);
                publish_adopted(&ice.adopted, &ice.validated, endpoint);
            },
            |pending| set_pending_in_kernel(loader, endpoints, endpoint, Some(pending)),
        ),
    )
}

/// Whether a non-STUN datagram the classifier handed up from `source` goes on to the consumer. On an
/// ICE endpoint the classifier hands up a source ICE has not adopted only when a later nomination
/// proposed it (`rewrite::ice_move_pending_from`): the peer's media from there commits the move
/// ([`IceDemux::commit_move`]) or the datagram is dropped. A committed datagram reaches a `Redirect`
/// consumer like any accepted media; on a `Forward` flow the kernel relays the next one, and this one
/// is dropped. Every other datagram goes on.
pub(crate) fn admit_unadopted(
    (ice, loader, endpoints): Kernel<'_>,
    (endpoint, source): (EndpointId, SocketAddr),
    payload: &[u8],
    arrival: u64,
) -> bool {
    if !ice.ice.contains_key(&endpoint)
        || ice.adopted.get(&endpoint).map(|adopted| *adopted) == Some(source)
    {
        return true;
    }
    let flow = endpoints
        .get(&endpoint)
        .map(|record| record.flow_key)
        .and_then(|key| {
            let loader = loader
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            loader.flow(key).ok().flatten()
        });
    let stream = flow
        .filter(|flow| flow.ice_stream_known != 0)
        .map(|flow| flow.latched_ssrc);
    let committed = ice.commit_move(
        (endpoint, source),
        payload,
        (arrival, stream),
        |moved| latch_move_in_kernel(loader, endpoints, endpoint, moved),
        || set_pending_in_kernel(loader, endpoints, endpoint, None),
    );
    committed && flow.is_some_and(|flow| flow.kind == siphon_rtp_ebpf_common::action::REDIRECT)
}

/// Write a committed move into `endpoint`'s kernel flow: latch `source`, keeping the learned stream,
/// and clear the pending fields.
pub(crate) fn latch_move_in_kernel(
    loader: &Mutex<Loader>,
    endpoints: &DashMap<EndpointId, EndpointRecord>,
    endpoint: EndpointId,
    source: SocketAddr,
) {
    let SocketAddr::V4(source) = source else {
        return;
    };
    update_kernel_flow(loader, endpoints, endpoint, |flow| {
        flow.latched_ipv4 = u32::from_be_bytes(source.ip().octets());
        flow.latched_port = source.port();
        flow.latch_valid = 1;
        flow.ice_pending_ipv4 = 0;
        flow.ice_pending_port = 0;
        flow.ice_pending = 0;
    });
}

/// Publish `endpoint`'s adopted source to its `Datapath::watch_ice_validated` subscribers, if it has
/// any. The source is read inside the publisher's own lock, so a check adopted while a subscription is
/// being set up can never be overwritten by an older reading.
pub(crate) fn publish_adopted(
    adopted: &DashMap<EndpointId, SocketAddr>,
    validated: &DashMap<EndpointId, tokio::sync::watch::Sender<Option<SocketAddr>>>,
    endpoint: EndpointId,
) {
    if let Some(publisher) = validated.get(&endpoint) {
        publisher.send_if_modified(|published| {
            let current = adopted.get(&endpoint).map(|entry| *entry);
            if *published == current {
                return false;
            }
            *published = current;
            true
        });
    }
}

/// Write an ICE-adopted source into `endpoint`'s kernel flow, which is what the classifier's layer-4
/// gate compares every media datagram against (`rewrite::ice_media_allowed`). Until this lands, an
/// ICE flow forwards nothing at all — that is the intended posture: media follows ICE's decision, not
/// the first packet to arrive.
///
/// Best-effort by design: an endpoint with no flow installed yet simply has nothing to write to, and
/// the adoption is re-applied when the flow is installed (`install_flow` carries the adopted latch
/// forward). Never panics — a poisoned lock is recovered, a map error is logged.
pub(crate) fn adopt_source_in_kernel(
    loader: &Mutex<Loader>,
    endpoints: &DashMap<EndpointId, EndpointRecord>,
    endpoint: EndpointId,
    source: SocketAddr,
) {
    let SocketAddr::V4(source) = source else {
        // The kernel ABI is IPv4-only; a v6 ICE leg cannot be gated in-kernel, so leave the flow
        // ungated-but-empty rather than adopt something the classifier cannot represent.
        tracing::debug!(
            target: "siphon_rtp::datapath",
            ?endpoint,
            "ICE adopted an IPv6 source; the IPv4 kernel flow ABI cannot express it"
        );
        return;
    };
    let Some(key) = endpoints.get(&endpoint).map(|record| record.flow_key) else {
        return;
    };
    let mut loader = loader
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let existing = match loader.flow(key) {
        Ok(Some(action)) => action,
        Ok(None) => return,
        Err(error) => {
            tracing::warn!(target: "siphon_rtp::datapath", ?endpoint, %error, "reading the flow to adopt an ICE source failed");
            return;
        }
    };
    let mut updated = existing;
    // Host order, matching what the kernel's latch state machine reads and compares (see
    // `siphon-rtp-ebpf::forward_in_kernel`).
    updated.latched_ipv4 = u32::from_be_bytes(source.ip().octets());
    updated.latched_port = source.port();
    // A selected path's stream is learned afresh by the kernel (`ice_stream_known`); authentication,
    // not SSRC continuity, gates the selection itself. Any proposed move is void.
    updated.latched_ssrc = 0;
    updated.latch_valid = 1;
    updated.ice_stream_known = 0;
    updated.ice_pending_ipv4 = 0;
    updated.ice_pending_port = 0;
    updated.ice_pending = 0;
    if let Err(error) = loader.set_flow(key, updated) {
        tracing::warn!(target: "siphon_rtp::datapath", ?endpoint, %error, "writing the ICE-adopted source into the kernel flow failed");
    }
}

/// The endpoint's current ICE session generation (`0` before any credentials were installed). Read it
/// **before** the credentials a check is validated against: [`swap_credentials`] installs the
/// credentials first and bumps the generation second, so a generation read first can only be older
/// than the credentials, never newer, and an older one is refused at commit.
pub(crate) fn session_generation(
    generation: &DashMap<EndpointId, u64>,
    endpoint: EndpointId,
) -> u64 {
    generation.get(&endpoint).map_or(0, |entry| *entry)
}

/// Install (or clear with `None`) an endpoint's responder credentials. New credentials are a new ICE
/// session (RFC 8445 §9.1.1.1): it selects afresh and follows its own nominations, while the
/// adopted source stays, since media continues on the old pair until the new session nominates one
/// (§9.3). Every change of credentials also starts a new **session generation**, so a check or a
/// full agent's selection made under an earlier session cannot commit even if the credentials come
/// back to what they were. Taken under the nomination entry [`IceDemux::commit_nomination`] commits
/// under, so the swap and a commit never interleave.
pub(crate) fn swap_credentials(
    maps: Maps<'_>,
    endpoint: EndpointId,
    config: Option<IceConfig>,
    now_tick: u64,
) {
    use dashmap::mapref::entry::Entry;
    let Maps {
        ice,
        nominated,
        generation,
        consent,
        moves,
    } = maps;
    let entry = nominated.entry(endpoint);
    let changed = ice.get(&endpoint).map(|installed| installed.clone()) != config;
    match (entry, config) {
        (Entry::Occupied(nominated), Some(config)) => {
            let restarted = ice
                .get(&endpoint)
                .is_some_and(|previous| previous.local_ufrag != config.local_ufrag);
            ice.insert(endpoint, config);
            if restarted {
                rebase_consent(consent, endpoint, now_tick);
                nominated.remove();
                // A new session follows its own nominations.
                moves.remove(&endpoint);
            }
        }
        (Entry::Occupied(nominated), None) => {
            ice.remove(&endpoint);
            consent.remove(&endpoint);
            nominated.remove();
            moves.remove(&endpoint);
        }
        (Entry::Vacant(_vacant), Some(config)) => {
            let restarted = ice
                .get(&endpoint)
                .is_some_and(|previous| previous.local_ufrag != config.local_ufrag);
            ice.insert(endpoint, config);
            if restarted {
                rebase_consent(consent, endpoint, now_tick);
            }
        }
        (Entry::Vacant(_vacant), None) => {
            ice.remove(&endpoint);
            consent.remove(&endpoint);
            moves.remove(&endpoint);
        }
    }
    if changed {
        *generation.entry(endpoint).or_insert(0) += 1;
    }
}

/// The per-endpoint ICE maps [`swap_credentials`] changes together.
pub(crate) struct Maps<'a> {
    pub(crate) ice: &'a DashMap<EndpointId, IceConfig>,
    pub(crate) nominated: &'a DashMap<EndpointId, u32>,
    pub(crate) generation: &'a DashMap<EndpointId, u64>,
    pub(crate) consent: &'a DashMap<EndpointId, u64>,
    pub(crate) moves: &'a DashMap<EndpointId, IceMoveState>,
}

/// RFC 7675 §5.1 consent is a property of the ICE session: a restart starts its window at `now_tick`
/// rather than inheriting a stamp that may be nearly expired. An endpoint with no validated peer
/// (no record) has no window to rebase. Mirrors the loopback backend's `Inner::install_ice`.
fn rebase_consent(consent: &DashMap<EndpointId, u64>, endpoint: EndpointId, now_tick: u64) {
    if let Some(mut stamp) = consent.get_mut(&endpoint) {
        *stamp = now_tick;
    }
}

/// The tick of the last check that counted as RFC 7675 consent for `endpoint`: `None` without ICE
/// credentials, `Some(0)` when no check from a validated source has arrived yet. Shared by the
/// `Datapath` impl and the NIC-free tests.
pub(crate) fn consent_tick(
    ice: &DashMap<EndpointId, IceConfig>,
    consent: &DashMap<EndpointId, u64>,
    endpoint: EndpointId,
) -> Option<u64> {
    ice.contains_key(&endpoint)
        .then(|| consent.get(&endpoint).map_or(0, |stamp| *stamp))
}

/// Run `adopt` for a full agent's selection made under session `session`, if that session is still the
/// endpoint's current one and it still has credentials; `false` when it has moved on. Under the
/// nomination entry a swap and a commit take, so the check and the adoption are one step.
pub(crate) fn adopt_in_session(
    maps: (&DashMap<EndpointId, IceConfig>, &DashMap<EndpointId, u32>),
    generation: &DashMap<EndpointId, u64>,
    endpoint: EndpointId,
    session: u64,
    adopt: impl FnOnce(),
) -> bool {
    let (ice, nominated) = maps;
    let _held = nominated.entry(endpoint);
    if !ice.contains_key(&endpoint) || session_generation(generation, endpoint) != session {
        return false;
    }
    adopt();
    true
}

/// Microseconds per [`Datapath::now_ticks`] tick (one wall-second). The datapath thread's arrival
/// stamps are microseconds; [`Datapath::last_activity`] and the consent tick are in ticks.
const MICROS_PER_TICK: u64 = 1_000_000;

/// The tick an arrival stamp (microseconds since the datapath origin) falls in. Never `0`, the
/// "no packet yet" sentinel, so a check in the very first second still counts.
pub(crate) fn tick_of_arrival(arrival_micros: u64) -> u64 {
    (arrival_micros / MICROS_PER_TICK).max(1)
}

/// One STUN datagram's disposition on the datapath thread, decided by [`IceDemux::classify`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StunDisposition {
    /// Not an ICE endpoint — leave the datagram on the normal redirect path (a TURN allocation actor
    /// on a `Redirect` flow legitimately receives STUN-shaped bytes).
    NotIce,
    /// Consumed by ICE. It has already been forwarded to the agent; the two remaining side-effects
    /// are the caller's, so the decision itself stays I/O-free and testable without a NIC:
    /// transmit `respond` back to the source, and write `adopt` into the kernel's layer-4 gate.
    Consumed {
        /// The ice-lite responder's Binding success response, when the check authenticated.
        respond: Option<Vec<u8>>,
        /// A newly adopted media source — `None` when nothing changed, so the kernel map is written
        /// once per adoption rather than once per check.
        adopt: Option<SocketAddr>,
    },
}

impl IceDemux {
    /// Commit the nomination of a check validated under session `session`, while that session is still
    /// the endpoint's current one (RFC 8445 §9.1.1.1). The first nomination of a session adopts `source`.
    /// A later one from another source proposes a move, as the loopback backend's responder does
    /// (docs/security-and-nat.md §4 layer 4, "a later nomination"): only from a signalled candidate and
    /// in a check not seen before (`transaction`), handing `write_pending` the proposed source for the
    /// kernel flow; the peer's media then commits it ([`commit_move`]). The session check, the adoption
    /// and both writes run while the nomination entry `Datapath::set_ice` swaps credentials under is
    /// held. Returns whether the adopted source *changed*, so the kernel map is written once per path.
    pub(crate) fn commit_nomination(
        &self,
        endpoint: EndpointId,
        (source, priority, transaction): (SocketAddr, u32, Option<[u8; 12]>),
        (session, now_micros): (u64, u64),
        write_adopted: impl FnOnce(SocketAddr),
        write_pending: impl FnOnce(SocketAddr),
    ) -> bool {
        let current = || {
            self.ice.contains_key(&endpoint)
                && session_generation(&self.generation, endpoint) == session
        };
        match self.nominated.entry(endpoint) {
            dashmap::mapref::entry::Entry::Occupied(_held) => {
                if !current() {
                    return false;
                }
                let fresh = transaction.is_none_or(|transaction| {
                    self.moves
                        .state
                        .entry(endpoint)
                        .or_default()
                        .first_sight_of(transaction)
                });
                let signalled = self
                    .moves
                    .candidates
                    .get(&endpoint)
                    .is_some_and(|candidates| candidates.contains(&source));
                let elsewhere = self
                    .adopted
                    .get(&endpoint)
                    .is_some_and(|adopted| *adopted != source);
                if fresh && signalled && elsewhere && source.is_ipv4() {
                    self.moves
                        .state
                        .entry(endpoint)
                        .or_default()
                        .propose(source, session, now_micros);
                    write_pending(source);
                }
                false
            }
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                if !current() {
                    return false;
                }
                // Held to the end of the arm: dropping it would release the lock before the writes.
                let _held = vacant.insert(priority);
                if let Some(transaction) = transaction {
                    self.moves
                        .state
                        .entry(endpoint)
                        .or_default()
                        .first_sight_of(transaction);
                }
                self.adopt(endpoint, source, write_adopted)
            }
        }
    }

    /// Commit the proposed move of `endpoint`'s path if `datagram`, which the classifier handed up from
    /// `source` (the proposed source: every other refused one is dropped in-kernel), confirms it
    /// ([`IceMoveState::try_commit`]) as the continuation of `stream_ssrc`, the stream the kernel
    /// learned on the current path. A committed move is handed to `write_latch` for the kernel flow,
    /// becomes the adopted source, is published and queued for the engine; a withdrawn proposal is
    /// handed to `clear_pending`. Taken under the nomination entry a restart and a selection take.
    /// Returns whether the move was committed.
    pub(crate) fn commit_move(
        &self,
        (endpoint, source): (EndpointId, SocketAddr),
        datagram: &[u8],
        (now_micros, stream_ssrc): (u64, Option<u32>),
        write_latch: impl FnOnce(SocketAddr),
        clear_pending: impl FnOnce(),
    ) -> bool {
        let _held = self.nominated.entry(endpoint);
        // No credentials is no session: `0` matches no proposal, so it is withdrawn.
        let generation = if self.ice.contains_key(&endpoint) {
            session_generation(&self.generation, endpoint)
        } else {
            0
        };
        let verdict = match self.moves.state.get_mut(&endpoint) {
            Some(mut state) => {
                state.try_commit((source, datagram), generation, now_micros, stream_ssrc)
            }
            None => IceMoveVerdict::None,
        };
        match verdict {
            IceMoveVerdict::Committed => {
                self.adopted.insert(endpoint, source);
                write_latch(source);
                publish_adopted(&self.adopted, &self.validated, endpoint);
                self.moves.push_committed(endpoint, source);
                true
            }
            IceMoveVerdict::Withdrawn => {
                clear_pending();
                false
            }
            IceMoveVerdict::Pending | IceMoveVerdict::None => false,
        }
    }

    /// `Datapath::propose_ice_move`: record a move a full agent proposed for session `session`, under
    /// the nomination entry, and hand `write_pending` the source for the kernel flow. Not when the
    /// session has moved on, nothing is adopted yet, `source` already is the path, or it is IPv6 (the
    /// kernel ABI cannot express it).
    pub(crate) fn propose_move(
        &self,
        (endpoint, source): (EndpointId, SocketAddr),
        (session, now_micros): (u64, u64),
        write_pending: impl FnOnce(SocketAddr),
    ) -> bool {
        let _held = self.nominated.entry(endpoint);
        let current = self.ice.contains_key(&endpoint)
            && session_generation(&self.generation, endpoint) == session;
        let elsewhere = self
            .adopted
            .get(&endpoint)
            .is_some_and(|adopted| *adopted != source);
        if !current || !elsewhere || !source.is_ipv4() {
            return false;
        }
        self.moves
            .state
            .entry(endpoint)
            .or_default()
            .propose(source, session, now_micros);
        write_pending(source);
        true
    }

    /// Record `source` as the endpoint's adopted one and, if that moved it, hand it to
    /// `write_adopted`. Called with the nomination entry held.
    fn adopt(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        write_adopted: impl FnOnce(SocketAddr),
    ) -> bool {
        let changed = self.adopted.insert(endpoint, source) != Some(source);
        if changed {
            write_adopted(source);
        }
        changed
    }

    /// See [`consent_tick`].
    #[cfg(test)]
    pub(crate) fn consent_tick(&self, endpoint: EndpointId) -> Option<u64> {
        consent_tick(&self.ice, &self.consent, endpoint)
    }

    /// Decide what happens to a STUN datagram that arrived on `endpoint` from `source`, performing
    /// the forward-to-agent side-effect. Mirrors the loopback backend's `recv_loop` demux exactly:
    /// forward to the agent first (so it sees Binding responses too), then let the responder answer
    /// unless the endpoint is [`IceAgentMode::ForwardOnly`] — where answering behind a full agent's
    /// back would adopt a source the checklist never selected.
    #[cfg(test)]
    pub(crate) fn classify(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        datagram: &[u8],
        tick: u64,
    ) -> StunDisposition {
        self.classify_with(endpoint, source, datagram, tick, (|_| {}, |_| {}))
    }

    /// [`Self::classify`] with `write_adopted` run, under the lock a restart takes, when the check
    /// moves the adopted source: the datapath thread's kernel flow write and publication.
    pub(crate) fn classify_with(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        datagram: &[u8],
        tick: u64,
        (write_adopted, write_pending): (impl FnOnce(SocketAddr), impl FnOnce(SocketAddr)),
    ) -> StunDisposition {
        let registration = self.ice_agents.get(&endpoint).map(|entry| entry.clone());
        if let Some(registration) = registration.as_ref() {
            // Bounded sink, drop-on-full — never stall the datapath thread on a slow consumer.
            let _ = registration.events.try_send(IceDatapathEvent {
                endpoint,
                source,
                arrival_tick: tick,
                datagram: Bytes::copy_from_slice(datagram),
            });
            if registration.mode == IceAgentMode::ForwardOnly {
                return StunDisposition::Consumed {
                    respond: None,
                    adopt: None,
                };
            }
        }
        // The session first, the credentials second: see `session_generation`.
        let session = session_generation(&self.generation, endpoint);
        let Some(config) = self.ice.get(&endpoint).map(|entry| entry.clone()) else {
            // No ICE credentials at all. If a full agent is registered the datagram is still ICE's
            // (it was forwarded above); otherwise this is not an ICE endpoint and the datagram
            // belongs on the redirect path.
            return match registration {
                Some(_) => StunDisposition::Consumed {
                    respond: None,
                    adopt: None,
                },
                None => StunDisposition::NotIce,
            };
        };
        match siphon_rtp_datapath::respond_to_stun_check(datagram, &config, source) {
            siphon_rtp_datapath::StunCheckOutcome::Respond {
                response,
                nomination,
            } => {
                // An authenticated check proves the path is alive, so it counts as activity for the
                // media-timeout sweep exactly as it does on the loopback backend — otherwise a leg
                // still establishing (or held, exchanging only consent checks) would be reaped.
                self.last_check.insert(endpoint, tick_of_arrival(tick));
                // Every authenticated check is answered (RFC 8445 §7.3), but a lite agent selects a
                // pair only on a USE-CANDIDATE check (§7.3.1.5 / §6.1.3.2): a peer checking from every
                // interface moves the path only for the pair it nominates, and a later nomination
                // only proposes a move the peer's media must confirm. Report the adoption only when it *changes*,
                // so the kernel map is written once per path rather than on every repeated check.
                let transaction = datagram
                    .get(8..20)
                    .and_then(|id| <[u8; 12]>::try_from(id).ok());
                let changed = nomination.is_some_and(|priority| {
                    self.commit_nomination(
                        endpoint,
                        (source, priority, transaction),
                        (session, tick),
                        write_adopted,
                        write_pending,
                    )
                });
                // RFC 7675 §5.1: a valid check from the source ICE validated is the peer's consent
                // to keep sending; one from any other source is answered but proves nothing about
                // the validated path. Read after the nomination, so the check that validates a
                // source also stamps it, and only for the session the check was validated under: a
                // restart that landed since makes it one of the previous session's (RFC 8445
                // §9.1.1.1). One in-place store, no allocation once the endpoint has a record.
                if self.ice.contains_key(&endpoint)
                    && session_generation(&self.generation, endpoint) == session
                    && self
                        .adopted
                        .get(&endpoint)
                        .is_some_and(|adopted| *adopted == source)
                {
                    self.consent.insert(endpoint, tick_of_arrival(tick));
                }
                StunDisposition::Consumed {
                    respond: Some(response),
                    adopt: changed.then_some(source),
                }
            }
            siphon_rtp_datapath::StunCheckOutcome::Drop => StunDisposition::Consumed {
                respond: None,
                adopt: None,
            },
        }
    }
}
