//! The ice-lite responder on [`Inner`]: the layer-4 gate over the receive task's cached route, the
//! answer to a connectivity check, and the state [`IceFollow`] follows a later nomination on, lent as
//! its [`IceFollowHost`]. The rules themselves (a nomination, a proposal, a probe, a move, the
//! session's replay memory) are the shared ones in [`crate::IceFollow`], the same for every backend.

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::Ordering;

use dashmap::DashMap;

use super::route::Route;
use super::{Inner, StatsAtomic};
use crate::udp_relay::{emit_now, relay_egress, RelayEgress};
use crate::{
    EndpointId, IceConfig, IceFollow, IceFollowHost, IceMoveAuthority, IceMoveProbe, SourceLatch,
    ICE_MOVE_STREAMS,
};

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
                IceMoveAuthority::Media
                    if self.ice_moves.commit_move(self, endpoint, source, payload) =>
                {
                    IceGate::Accept
                }
                // Never delivered: copied for the engine to authenticate, and refused here.
                IceMoveAuthority::Authenticated => {
                    self.ice_moves.offer_probe(self, endpoint, source, payload);
                    IceGate::Reject
                }
                _ => IceGate::Reject,
            },
            IceGate::Accept => {
                let stream = crate::rtp_media_stream(payload);
                let ssrc = stream.map(|(ssrc, _)| ssrc);
                if let Some(ssrc) = ssrc.filter(|_| route.latch.is_some_and(|l| l.ssrc.is_none())) {
                    IceFollow::learn_stream(self, endpoint, source, ssrc);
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
                            self.ice_moves.learn_move_stream(
                                self,
                                endpoint,
                                source,
                                (ssrc, sequence),
                            );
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

    /// [`IceFollow::session_generation`].
    pub(super) fn session_generation(&self, endpoint: EndpointId) -> u64 {
        IceFollow::session_generation(self, endpoint)
    }

    /// [`IceFollow::session_is`].
    pub(super) fn session_is(&self, endpoint: EndpointId, generation: u64) -> bool {
        IceFollow::session_is(self, endpoint, generation)
    }

    /// [`IceFollow::commit_nomination`].
    pub(super) fn commit_nomination(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        nomination: (u32, Option<[u8; 12]>),
        generation: u64,
    ) -> bool {
        self.ice_moves
            .commit_nomination(self, endpoint, source, nomination, generation)
    }

    /// [`IceFollow::commit_nomination_between`].
    #[cfg(test)]
    pub(super) fn commit_nomination_between(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        nomination: (u32, Option<[u8; 12]>),
        generation: u64,
        between: impl FnOnce(),
    ) -> bool {
        self.ice_moves
            .commit_nomination_between(self, endpoint, source, nomination, generation, between)
    }

    /// [`IceFollow::adopt_nominated`].
    pub(super) fn adopt_nominated(&self, endpoint: EndpointId, source: SocketAddr, priority: u32) {
        self.ice_moves
            .adopt_nominated(self, endpoint, source, priority);
    }

    /// [`IceFollow::mark_checks_unseen`].
    pub(super) fn mark_checks_unseen(&self, endpoint: EndpointId, config: &IceConfig) {
        self.ice_moves.mark_checks_unseen(self, endpoint, config);
    }

    /// [`IceFollow::seed_checks`].
    pub(super) fn seed_checks(
        &self,
        endpoint: EndpointId,
        config: &IceConfig,
        transactions: &[[u8; 12]],
    ) {
        self.ice_moves
            .seed_checks(self, endpoint, config, transactions);
    }

    /// [`IceFollow::set_move_authority`].
    pub(super) fn set_move_authority(&self, endpoint: EndpointId, authority: IceMoveAuthority) {
        self.ice_moves.set_move_authority(self, endpoint, authority);
    }

    /// [`IceFollow::move_authority`].
    pub(super) fn move_authority(&self, endpoint: EndpointId) -> (IceMoveAuthority, u64) {
        self.ice_moves.move_authority(endpoint)
    }

    /// [`IceFollow::take_probes`].
    pub(super) fn take_probes(&self) -> Vec<IceMoveProbe> {
        self.ice_moves.take_probes()
    }

    /// [`IceFollow::settle_probe`].
    pub(super) fn settle_probe(&self, probe: &IceMoveProbe, authenticated: bool) -> bool {
        self.ice_moves.settle_probe(self, probe, authenticated)
    }

    /// [`IceFollow::move_counters`].
    pub(super) fn move_counters(&self, endpoint: EndpointId) -> crate::IceMoveCounters {
        self.ice_moves.move_counters(endpoint)
    }

    /// [`IceFollow::move_totals`].
    pub(super) fn move_totals(&self) -> crate::IceMoveCounters {
        self.ice_moves.move_totals()
    }

    /// [`IceFollow::forget_ice`].
    pub(super) fn forget_ice(&self, endpoint: EndpointId) {
        self.ice_moves.forget_ice(self, endpoint);
    }

    /// [`IceFollow::propose_move`].
    pub(super) fn propose_move(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        generation: u64,
    ) -> bool {
        self.ice_moves
            .propose_move(self, endpoint, source, generation)
    }

    /// [`IceFollow::withdraw_move`].
    pub(super) fn withdraw_move(&self, endpoint: EndpointId, source: SocketAddr) -> bool {
        self.ice_moves.withdraw_move(self, endpoint, source)
    }

    /// [`IceFollow::take_moves`].
    pub(super) fn take_moves(&self) -> Vec<(EndpointId, SocketAddr)> {
        self.ice_moves.take_moves()
    }

    /// [`IceFollow::adopt_in_session`].
    pub(super) fn adopt_in_session(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        generation: u64,
    ) -> bool {
        IceFollow::adopt_in_session(self, endpoint, source, generation)
    }

    /// [`IceFollow::install_ice`].
    pub(super) fn install_ice(&self, endpoint: EndpointId, config: Option<IceConfig>) {
        self.ice_moves.install_ice(self, endpoint, config);
    }
}

/// What [`IceFollow`] follows a later nomination on: the loopback backend's own ICE maps and latch,
/// and its cached routes, which every change of a path, proposal or stream makes stale.
impl IceFollowHost for Inner {
    fn nominated(&self) -> &DashMap<EndpointId, u32> {
        &self.ice_nominated
    }

    fn credentials(&self) -> &DashMap<EndpointId, IceConfig> {
        &self.ice
    }

    fn generations(&self) -> &DashMap<EndpointId, u64> {
        &self.ice_generation
    }

    fn is_allocated(&self, endpoint: EndpointId) -> bool {
        self.endpoints.contains_key(&endpoint)
    }

    fn path(&self, endpoint: EndpointId) -> Option<SourceLatch<SocketAddr>> {
        self.latched.get(&endpoint).map(|latch| *latch)
    }

    fn set_path(&self, endpoint: EndpointId, path: SourceLatch<SocketAddr>) {
        self.latched.insert(endpoint, path);
        self.touch(endpoint);
        self.publish_ice_validated(endpoint);
    }

    fn learn_path_ssrc(&self, endpoint: EndpointId, source: SocketAddr, ssrc: u32) -> bool {
        match self.latched.get_mut(&endpoint) {
            Some(mut latch) if latch.source == source && latch.ssrc.is_none() => {
                latch.ssrc = Some(ssrc);
                true
            }
            _ => false,
        }
    }

    fn remove_path(&self, endpoint: EndpointId) {
        self.latched.remove(&endpoint);
    }

    fn refresh(&self, endpoint: EndpointId) {
        self.touch(endpoint);
    }

    fn now_micros(&self) -> u64 {
        self.micros()
    }

    fn session_restarted(&self, endpoint: EndpointId) {
        // RFC 7675 §5.1 consent is a property of the ICE session: the new one starts its own window
        // now, rather than inheriting a stamp that may be nearly expired. An endpoint with no
        // validated peer (`0`) has no window to rebase.
        if let Some(entry) = self.endpoints.get(&endpoint) {
            if entry.stats.last_consent.load(Ordering::Relaxed) != 0 {
                let now = self.clock.load(Ordering::Relaxed);
                entry.stats.last_consent.store(now, Ordering::Relaxed);
            }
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
