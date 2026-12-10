//! The datapath thread's STUN demux on an ICE endpoint: forward to the engine's agent, answer and adopt
//! as the ice-lite responder, and publish what was adopted to the userspace consumers that follow it.
//! Shared with the control plane by `Arc`, so a `set_ice` / `set_ice_agent` between bursts is visible
//! on the very next packet.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use dashmap::DashMap;
use siphon_rtp_datapath::{EndpointId, IceAgentMode, IceConfig, IceDatapathEvent};

use crate::IceAgentRegistration;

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
    /// Subscribers to `adopted` — see `Inner::ice_validated`.
    pub(crate) validated: Arc<DashMap<EndpointId, tokio::sync::watch::Sender<Option<SocketAddr>>>>,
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
/// session (RFC 8445 §9.1.1.1): the old session's nomination priority no longer orders it, while the
/// adopted source stays, since media continues on the old pair until the new session nominates one
/// (§9.3). Every change of credentials also starts a new **session generation**, so a check or a
/// full agent's selection made under an earlier session cannot commit even if the credentials come
/// back to what they were. Taken under the nomination entry [`IceDemux::commit_nomination`] commits
/// under, so the swap and a commit never interleave.
pub(crate) fn swap_credentials(
    ice: &DashMap<EndpointId, IceConfig>,
    nominated: &DashMap<EndpointId, u32>,
    generation: &DashMap<EndpointId, u64>,
    endpoint: EndpointId,
    config: Option<IceConfig>,
) {
    use dashmap::mapref::entry::Entry;
    let entry = nominated.entry(endpoint);
    let changed = ice.get(&endpoint).map(|installed| installed.clone()) != config;
    match (entry, config) {
        (Entry::Occupied(nominated), Some(config)) => {
            let restarted = ice
                .get(&endpoint)
                .is_some_and(|previous| previous.local_ufrag != config.local_ufrag);
            ice.insert(endpoint, config);
            if restarted {
                nominated.remove();
            }
        }
        (Entry::Occupied(nominated), None) => {
            ice.remove(&endpoint);
            nominated.remove();
        }
        (Entry::Vacant(_vacant), Some(config)) => {
            ice.insert(endpoint, config);
        }
        (Entry::Vacant(_vacant), None) => {
            ice.remove(&endpoint);
        }
    }
    if changed {
        *generation.entry(endpoint).or_insert(0) += 1;
    }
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
    /// Commit the nomination of a check validated under session `session`: adopt `source` when it
    /// supersedes the nominated pair, but only while that session is still the endpoint's current one
    /// (RFC 8445 §9.1.1.1: a check of a restarted session's predecessor selects nothing in it, and
    /// must not set the priority later nominations are ordered by). The session check, the priority,
    /// the adoption and `write_adopted` (the kernel flow write and the publication) all run while the
    /// nomination entry `Datapath::set_ice` swaps credentials under is held. Returns whether the
    /// adopted source *changed*, so the kernel map is written once per path.
    pub(crate) fn commit_nomination(
        &self,
        endpoint: EndpointId,
        (source, priority): (SocketAddr, u32),
        session: u64,
        write_adopted: impl FnOnce(SocketAddr),
    ) -> bool {
        let current = || {
            self.ice.contains_key(&endpoint)
                && session_generation(&self.generation, endpoint) == session
        };
        match self.nominated.entry(endpoint) {
            dashmap::mapref::entry::Entry::Occupied(mut selected) => {
                if !current() {
                    return false;
                }
                let supersedes =
                    siphon_rtp_datapath::nomination_supersedes(Some(*selected.get()), priority);
                if supersedes {
                    selected.insert(priority);
                    return self.adopt(endpoint, source, write_adopted);
                }
                false
            }
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                if !current() {
                    return false;
                }
                // Held to the end of the arm: dropping it would release the lock before the writes.
                let _held = vacant.insert(priority);
                self.adopt(endpoint, source, write_adopted)
            }
        }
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
        self.classify_with(endpoint, source, datagram, tick, |_| {})
    }

    /// [`Self::classify`] with `write_adopted` run, under the lock a restart takes, when the check
    /// moves the adopted source: the datapath thread's kernel flow write and publication.
    pub(crate) fn classify_with(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        datagram: &[u8],
        tick: u64,
        write_adopted: impl FnOnce(SocketAddr),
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
                // pair only on a USE-CANDIDATE check (§7.3.1.5 / §6.1.3.2), and the highest
                // nominated PRIORITY wins (§8.1.1): a peer checking from every interface moves the
                // path only for the pair it nominates. Report the adoption only when it *changes*,
                // so the kernel map is written once per path rather than on every repeated check.
                let changed = nomination.is_some_and(|priority| {
                    self.commit_nomination(endpoint, (source, priority), session, write_adopted)
                });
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
