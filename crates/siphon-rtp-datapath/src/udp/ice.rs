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

use super::{Inner, StatsAtomic};
use crate::udp_relay::{emit_now, relay_egress, RelayEgress};
use crate::{EndpointId, IceConfig, SourceLatch};

impl Inner {
    /// The endpoint's current ICE session generation (`0` before any credentials were installed).
    /// Read it **before** the credentials a check is validated against: a swap installs the
    /// credentials first and bumps the generation second, so a generation read first can only be
    /// older than the credentials, never newer, and an older one is refused at commit.
    pub(super) fn session_generation(&self, endpoint: EndpointId) -> u64 {
        self.ice_generation.get(&endpoint).map_or(0, |entry| *entry)
    }

    /// Commit the nomination of a check validated under session `generation`: select `source` as the
    /// endpoint's media path if that session is still the current one (RFC 8445 §9.1.1.1: a
    /// restart's new credentials are a new session, and a check of the old one must neither select a
    /// source in it nor set the priority later nominations are ordered by). Returns whether the
    /// source was selected.
    pub(super) fn commit_nomination(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        priority: u32,
        generation: u64,
    ) -> bool {
        self.commit_nomination_between(endpoint, source, priority, generation, || {})
    }

    /// [`Self::commit_nomination`] with `between` run after the session is checked and the priority
    /// recorded, and before the source is written. Production passes nothing; a test passes a
    /// closure that races a restart against exactly that window.
    ///
    /// The generation check, the priority update and the source write all happen while the
    /// endpoint's nomination entry is held, the lock [`Self::install_ice`] takes to swap
    /// credentials. A check validated under the old session therefore either commits whole before
    /// the swap (and the swap then clears its nomination) or finds the new generation and drops.
    pub(super) fn commit_nomination_between(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        priority: u32,
        generation: u64,
        between: impl FnOnce(),
    ) -> bool {
        match self.ice_nominated.entry(endpoint) {
            dashmap::mapref::entry::Entry::Occupied(mut selected) => {
                if !self.session_is(endpoint, generation) {
                    return false;
                }
                let supersedes = crate::nomination_supersedes(Some(*selected.get()), priority);
                if supersedes {
                    selected.insert(priority);
                    between();
                    self.select_source(endpoint, source);
                }
                supersedes
            }
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                if !self.session_is(endpoint, generation) {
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

    /// Adopt `source` on the strength of a nomination of PRIORITY `priority` the engine authenticated
    /// itself (a check answered before the answer, RFC 8445 §7.3.1.5). It is the commit a nominating
    /// check makes, so the early phase and the responder share one priority rule (§8.1.1) and one
    /// write. The generation is read first, as the receive loop does (see [`Self::session_generation`]).
    pub(super) fn adopt_nominated(&self, endpoint: EndpointId, source: SocketAddr, priority: u32) {
        let generation = self.session_generation(endpoint);
        self.commit_nomination(endpoint, source, priority, generation);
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
                }
            }
            None => {
                self.ice.remove(&endpoint);
                if let dashmap::mapref::entry::Entry::Occupied(nominated) = entry {
                    nominated.remove();
                }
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
    // check (§7.3.1.5 / §6.1.3.2), and among several nominations the highest PRIORITY wins (§8.1.1) —
    // so a browser checking from every interface moves the path only for the pair it nominates, and a
    // lower-priority later nomination never moves an established one.
    if let Some(priority) = nomination {
        inner.commit_nomination(endpoint, source, priority, generation);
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
