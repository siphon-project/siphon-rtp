//! The ice-lite responder's session state on [`Inner`]: swapping an endpoint's credentials and
//! committing a nomination, which take the same lock so a check validated against one session is
//! never committed into the next (RFC 8445 §9.1.1.1).
//!
//! Every credential change starts a new **session generation** for the endpoint. A check is stamped
//! with the generation that was current when its credentials were read, and commits only if that
//! generation still is, so neither a restart nor a restart that comes back to the same credentials
//! (A, then B, then A again) can let a check of an earlier session through.

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::Ordering;

use super::route::Route;
use super::{Inner, StatsAtomic};
use crate::udp_relay::{emit_now, relay_egress, RelayEgress};
use crate::{EndpointId, IceConfig, IceMoveVerdict, SourceLatch};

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
            IceGate::Reject if route.pending == Some(source) => {
                if self.commit_move(endpoint, source, payload) {
                    IceGate::Accept
                } else {
                    IceGate::Reject
                }
            }
            IceGate::Accept => {
                if route.latch.is_some_and(|latch| latch.ssrc.is_none()) {
                    if let Some(ssrc) = crate::rtp_media_ssrc(payload) {
                        self.learn_stream(endpoint, source, ssrc);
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
    /// `source` as the endpoint's media path. A later one from another source is a later nomination,
    /// which RFC 8445 §8.1.1 forbids and browsers send anyway; it is followed only within bounds
    /// (docs/security-and-nat.md §4 layer 4, "a later nomination"): from a signalled candidate, in a
    /// check not seen before (`transaction`, `None` for one the engine authenticated and answered
    /// itself), it proposes a move, which the peer's own media then has to confirm. Returns whether
    /// the source was selected.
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
            dashmap::mapref::entry::Entry::Occupied(_held) => {
                if !self.session_is(endpoint, generation) {
                    return false;
                }
                let fresh =
                    transaction.is_none_or(|transaction| self.first_sight(endpoint, transaction));
                if fresh && self.is_signalled(endpoint, source) {
                    between();
                    self.propose_held(endpoint, source, generation);
                }
                false
            }
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                if !self.session_is(endpoint, generation) {
                    return false;
                }
                // Held to the end of the arm: dropping it would release the lock before the write.
                let _held = vacant.insert(priority);
                if let Some(transaction) = transaction {
                    self.first_sight(endpoint, transaction);
                }
                between();
                self.select_source(endpoint, source);
                true
            }
        }
    }

    /// Adopt `source` on the strength of a nomination of PRIORITY `priority` the engine authenticated
    /// itself (a check answered before the answer, RFC 8445 §7.3.1.5). It is the commit a nominating
    /// check makes, so the early phase and the responder share one priority rule (§8.1.1) and one
    /// write. The generation is read first, as the receive loop does (see [`Self::session_generation`]).
    pub(super) fn adopt_nominated(&self, endpoint: EndpointId, source: SocketAddr, priority: u32) {
        let generation = self.session_generation(endpoint);
        self.commit_nomination(endpoint, source, (priority, None), generation);
    }

    /// Record `transaction` as a nominating check of `endpoint`; returns whether it is new.
    fn first_sight(&self, endpoint: EndpointId, transaction: [u8; 12]) -> bool {
        self.ice_moves
            .entry(endpoint)
            .or_default()
            .first_sight_of(transaction)
    }

    /// Whether `source` is one of the peer's signalled candidates on this ice-lite endpoint.
    fn is_signalled(&self, endpoint: EndpointId, source: SocketAddr) -> bool {
        self.ice_remote_candidates
            .get(&endpoint)
            .is_some_and(|candidates| candidates.contains(&source))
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
        self.session_is(endpoint, generation) && self.propose_held(endpoint, source, generation)
    }

    /// [`Datapath::withdraw_ice_move`](crate::Datapath::withdraw_ice_move), under the endpoint's
    /// nomination entry like every write to its path, so it cannot interleave with a commit.
    pub(super) fn withdraw_move(&self, endpoint: EndpointId, source: SocketAddr) -> bool {
        let _held = self.ice_nominated.entry(endpoint);
        let withdrawn = self
            .ice_moves
            .get_mut(&endpoint)
            .is_some_and(|mut state| state.withdraw(source));
        if withdrawn {
            // The receive path stops looking for it.
            self.touch(endpoint);
        }
        withdrawn
    }

    /// Record the proposal, with the nomination entry held and the session checked. Not for the
    /// source the path already is, nor before the session selected any path.
    fn propose_held(&self, endpoint: EndpointId, source: SocketAddr, generation: u64) -> bool {
        match self.latched.get(&endpoint).map(|latch| latch.source) {
            Some(current) if current != source => {}
            _ => return false,
        }
        let now = self.micros();
        self.ice_moves
            .entry(endpoint)
            .or_default()
            .propose(source, generation, now);
        // The receive path reads the proposal from its cached route.
        self.touch(endpoint);
        true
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
        let _held = self.ice_nominated.entry(endpoint);
        // No credentials is no session: `0` matches no proposal, so it is withdrawn.
        let generation = if self.ice.contains_key(&endpoint) {
            self.session_generation(endpoint)
        } else {
            0
        };
        let now = self.micros();
        let stream_ssrc = self.latched.get(&endpoint).and_then(|latch| latch.ssrc);
        let verdict = match self.ice_moves.get_mut(&endpoint) {
            Some(mut state) => state.try_commit((source, datagram), generation, now, stream_ssrc),
            None => IceMoveVerdict::None,
        };
        match verdict {
            IceMoveVerdict::Committed => {}
            IceMoveVerdict::Withdrawn => {
                // The receive path stops looking for it.
                self.touch(endpoint);
                return false;
            }
            IceMoveVerdict::Pending | IceMoveVerdict::None => return false,
        }
        self.latched.insert(
            endpoint,
            SourceLatch {
                source,
                ssrc: stream_ssrc,
            },
        );
        self.touch(endpoint);
        self.publish_ice_validated(endpoint);
        match self.ice_moves_committed.lock() {
            Ok(mut committed) => committed.push((endpoint, source)),
            Err(poisoned) => poisoned.into_inner().push((endpoint, source)),
        }
        true
    }

    /// [`Datapath::take_ice_moves`](crate::Datapath::take_ice_moves).
    pub(super) fn take_moves(&self) -> Vec<(EndpointId, SocketAddr)> {
        match self.ice_moves_committed.lock() {
            Ok(mut committed) => std::mem::take(&mut *committed),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        }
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
                    self.ice_moves.remove(&endpoint);
                }
            }
            None => {
                self.ice.remove(&endpoint);
                if let dashmap::mapref::entry::Entry::Occupied(nominated) = entry {
                    nominated.remove();
                }
                self.ice_moves.remove(&endpoint);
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
