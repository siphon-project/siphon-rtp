//! The engine-side supervisor that actually **runs** RFC 7675 consent freshness: one
//! [`ConsentChecker`] per ICE endpoint, registered when a leg negotiates ICE, driven once per
//! media-sweep tick, and torn down with its call.
//!
//! The checker itself is pure logic; this module is the registry plus the tick loop around it, and is
//! deliberately **still free of I/O**. It never touches a socket and never calls the datapath: it is
//! given the current ICE-validated source per endpoint and returns [`ConsentOutcome`]s the engine
//! executes (`Datapath::send` for a check, teardown for a failure). That keeps the whole consent path
//! testable on a logical tick clock with no runtime, no sockets, and no `Instant::now()`.
//!
//! **Where checks are sent (the load-bearing decision).** A consent check goes to the endpoint's
//! [`Datapath::ice_validated_source`] — the address the peer proved it can receive on by answering a
//! MESSAGE-INTEGRITY-signed connectivity check (RFC 8445 §7.3). Never the signalled `c=` address: for
//! a NATed peer that is an unusable private address, so probing it would fail consent on healthy
//! calls and reap them. An endpoint with no validated source yet is simply not probed — it has no
//! pair to keep alive, and a genuinely dead leg is still reaped by the media-timeout sweep
//! (`docs/security-and-nat.md` §4 layer 6).
//!
//! [`Datapath::ice_validated_source`]: siphon_rtp_datapath::Datapath::ice_validated_source

use std::net::SocketAddr;

use dashmap::DashMap;
use siphon_rtp_datapath::{EndpointId, IceDatapathEvent};
use siphon_rtp_ice::agent::{AgentAction, AgentConfig, IceAgent, IceState};
use siphon_rtp_stun::client::IceRole;

use super::consent::{ConsentAction, ConsentChecker, ConsentParams};

/// Bound on the datapath→engine STUN event queue. Consent traffic is a handful of datagrams per
/// endpoint per interval, and the queue is drained every sweep tick, so this is deep enough that a
/// burst of peer checks is never lost while still bounding memory under a flood (drop-on-full — a
/// dropped response only delays a refresh; it never blocks the datapath's receive loop).
const EVENT_QUEUE_DEPTH: usize = 1024;

/// Consent-freshness tunables, in **sweep ticks** (the daemon advances one tick per wall second).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsentConfig {
    /// Ticks between fresh checks, before jitter (RFC 7675 §5.1 recommends ~5 s, randomised).
    pub interval_ticks: u64,
    /// Ticks with no correlated response after which the pair is declared dead (RFC 7675 §5.1: 30 s).
    pub timeout_ticks: u64,
    /// Per-check retransmission timeout in ticks (RFC 8489 §6.2.1).
    pub rto_ticks: u64,
}

impl Default for ConsentConfig {
    /// The RFC 7675 §5.1 defaults: probe every ~5 s, give up after 30 s without a response.
    fn default() -> Self {
        Self {
            interval_ticks: 5,
            timeout_ticks: 30,
            rto_ticks: 1,
        }
    }
}

/// What the engine must do for one endpoint as a result of [`ConsentSupervisor::poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsentOutcome {
    /// Transmit `datagram` from `endpoint` to `dst` (a fresh check or a retransmit).
    Send {
        /// The endpoint to source the check from — checks egress the same port the media does.
        endpoint: EndpointId,
        /// The validated peer path being probed.
        dst: SocketAddr,
        /// The STUN Binding request bytes.
        datagram: Vec<u8>,
    },
    /// Consent expired on `endpoint`: the peer stopped answering. Tear `call_id` down.
    Failed {
        /// The endpoint whose pair went dead.
        endpoint: EndpointId,
        /// The call that owns it.
        call_id: String,
    },
}

/// One registered ICE endpoint's consent state.
#[derive(Debug)]
struct ConsentEntry {
    /// The call this endpoint belongs to — carried so a failure names the call to tear down.
    call_id: String,
    /// Our own ufrag (the second half of the check USERNAME, RFC 8445 §7.1.2).
    local_ufrag: String,
    /// The peer's ufrag (the first half).
    remote_ufrag: String,
    /// The peer's password — signs our check and verifies its response.
    remote_pwd: String,
    /// Our ICE role + tie-breaker (RFC 8445 §5.2). An ICE-lite agent is always **controlled**
    /// (RFC 8445 §6.1.1), which is our posture until the full agent lands.
    role: IceRole,
    /// `None` until the peer has validated a source; created at the tick the pair first appears, so a
    /// leg is never failed for a window in which it had nothing to probe.
    checker: Option<ConsentChecker>,
}

/// The per-engine registry of consent checkers. Shared (`DashMap`) because registration happens on
/// the control path (`answer`) while polling happens on the sweeper task.
#[derive(Debug)]
pub struct ConsentSupervisor {
    config: ConsentConfig,
    entries: DashMap<EndpointId, ConsentEntry>,
    /// The sink handed to `Datapath::set_ice_agent`, and the matching receiver drained each tick.
    events_tx: flume::Sender<IceDatapathEvent>,
    events_rx: flume::Receiver<IceDatapathEvent>,
}

impl ConsentSupervisor {
    /// Build a supervisor with the given cadence.
    #[must_use]
    pub fn new(config: ConsentConfig) -> Self {
        let (events_tx, events_rx) = flume::bounded(EVENT_QUEUE_DEPTH);
        Self {
            config,
            entries: DashMap::new(),
            events_tx,
            events_rx,
        }
    }

    /// The STUN event sink to hand to [`siphon_rtp_datapath::Datapath::set_ice_agent`]. Cloned per
    /// endpoint; all endpoints feed this one queue, drained by [`Self::drain_events`].
    #[must_use]
    pub fn events(&self) -> flume::Sender<IceDatapathEvent> {
        self.events_tx.clone()
    }

    /// Number of endpoints currently under consent — the leak assertion's hook (it must drain to 0
    /// once every call is torn down).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no endpoint is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Start (or replace) consent for `endpoint`. Called once per ICE-enabled endpoint at answer
    /// time, with the credentials of the peer that endpoint faces — checks are signed with the
    /// **peer's** password (RFC 8445 §7.1.2), so the near and far legs of one call use different
    /// credentials and must be registered separately.
    pub fn register(
        &self,
        endpoint: EndpointId,
        call_id: &str,
        local_ufrag: &str,
        remote_ufrag: &str,
        remote_pwd: &str,
    ) {
        self.entries.insert(
            endpoint,
            ConsentEntry {
                call_id: call_id.to_string(),
                local_ufrag: local_ufrag.to_string(),
                remote_ufrag: remote_ufrag.to_string(),
                remote_pwd: remote_pwd.to_string(),
                role: IceRole::Controlled(tie_breaker(endpoint)),
                checker: None,
            },
        );
    }

    /// Stop consent for `endpoint` (its call was torn down, or the endpoint was freed).
    pub fn unregister(&self, endpoint: EndpointId) {
        self.entries.remove(&endpoint);
    }

    /// Stop consent for every endpoint of `call_id`.
    pub fn unregister_call(&self, call_id: &str) {
        self.entries.retain(|_, entry| entry.call_id != call_id);
    }

    /// Drain the datapath's STUN queue into the checkers, correlating each Binding response with the
    /// endpoint that sent the check. MUST run before [`Self::poll`] each tick so a response that
    /// arrived this second refreshes consent before expiry is evaluated. Requests and uncorrelated
    /// datagrams are ignored by the checker (the datapath responder already answered any check).
    pub fn drain_events(&self) {
        // `try_recv` in a loop, never `recv`: the sweeper must not block on an empty queue.
        while let Ok(event) = self.events_rx.try_recv() {
            let Some(mut entry) = self.entries.get_mut(&event.endpoint) else {
                continue;
            };
            if let Some(checker) = entry.checker.as_mut() {
                // Stamp the refresh at the datapath's arrival tick, not "now" — the response may have
                // waited in the queue, and consent is a freshness measure of the *path*.
                checker.on_response(&event.datagram, event.arrival_tick);
            }
        }
    }

    /// Drive every registered endpoint at `now_tick`, resolving each one's current validated peer via
    /// `validated_source`. Returns the datagrams to transmit and the calls whose consent expired.
    pub fn poll(
        &self,
        validated_source: impl Fn(EndpointId) -> Option<SocketAddr>,
        now_tick: u64,
    ) -> Vec<ConsentOutcome> {
        let mut outcomes = Vec::new();
        for mut entry in self.entries.iter_mut() {
            let endpoint = *entry.key();
            let entry = entry.value_mut();
            // No validated pair yet (or any more): nothing to probe. Do not start — or keep — a
            // consent clock against a path the peer never proved; the media-timeout sweep is what
            // reaps a leg that never comes alive.
            let Some(dst) = validated_source(endpoint) else {
                entry.checker = None;
                continue;
            };
            // Arm on first sight of the pair, and re-arm if the peer re-validated from a new address
            // (NAT rebind): consent follows the validated path, it does not chase the old one.
            let checker = match entry.checker.as_mut() {
                Some(checker) if checker.remote_addr() == dst => checker,
                _ => entry.checker.insert(ConsentChecker::new(
                    ConsentParams {
                        remote_addr: dst,
                        local_ufrag: entry.local_ufrag.clone(),
                        remote_ufrag: entry.remote_ufrag.clone(),
                        remote_pwd: entry.remote_pwd.clone(),
                        priority: crate::sdp::HOST_CANDIDATE_PRIORITY,
                        role: entry.role,
                        interval_ticks: self.config.interval_ticks,
                        timeout_ticks: self.config.timeout_ticks,
                        rto_ticks: self.config.rto_ticks,
                        // Per-endpoint seed so many calls' checks do not synchronise, yet a given
                        // endpoint's schedule stays reproducible in tests.
                        seed: tie_breaker(endpoint),
                    },
                    now_tick,
                )),
            };
            match checker.poll(now_tick) {
                ConsentAction::Idle => {}
                ConsentAction::SendCheck { dst, datagram } => outcomes.push(ConsentOutcome::Send {
                    endpoint,
                    dst,
                    datagram,
                }),
                ConsentAction::Failed => outcomes.push(ConsentOutcome::Failed {
                    endpoint,
                    call_id: entry.call_id.clone(),
                }),
            }
        }
        outcomes
    }
}

/// A per-endpoint 64-bit value used as the ICE tie-breaker (RFC 8445 §5.2) and the jitter seed.
/// Derived by splitmix64 from the endpoint id so it is well-spread and reproducible: as an ICE-lite
/// agent we are always the **controlled** side and never resolve a role conflict, so this value is
/// never security-relevant. The full agent (which does resolve conflicts) must mint it from the CSPRNG
/// instead — flagged where that lands, not silently inherited.
fn tie_breaker(endpoint: EndpointId) -> u64 {
    let mut state = endpoint.0.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    state = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    state = (state ^ (state >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    state ^ (state >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use siphon_rtp_stun as stun;

    const ENDPOINT: EndpointId = EndpointId(7);
    const PEER: &str = "192.0.2.7:40000";

    fn supervisor() -> ConsentSupervisor {
        ConsentSupervisor::new(ConsentConfig {
            interval_ticks: 5,
            timeout_ticks: 30,
            rto_ticks: 1,
        })
    }

    fn registered() -> ConsentSupervisor {
        let supervisor = supervisor();
        supervisor.register(
            ENDPOINT,
            "call-1",
            "engUfrag",
            "peerUfrag",
            "peer-password-000000000",
        );
        supervisor
    }

    fn peer_addr() -> SocketAddr {
        PEER.parse().expect("addr")
    }

    /// The validated-source resolver for a peer that has passed a connectivity check.
    fn validated(_endpoint: EndpointId) -> Option<SocketAddr> {
        Some(peer_addr())
    }

    /// The resolver for an endpoint on which no check has validated anything yet.
    fn unvalidated(_endpoint: EndpointId) -> Option<SocketAddr> {
        None
    }

    #[test]
    fn does_not_probe_an_endpoint_with_no_validated_pair() {
        let supervisor = registered();
        // 100 ticks — well past the 30-tick timeout. A leg whose peer never ran a check must never be
        // failed by consent: there is no pair to have lost. (The media-timeout sweep reaps it.)
        for tick in 0..100 {
            assert!(
                supervisor.poll(unvalidated, tick).is_empty(),
                "no outcome at tick {tick}"
            );
        }
    }

    #[test]
    fn probes_the_validated_source_not_the_signalled_address() {
        let supervisor = registered();
        let outcomes = supervisor.poll(validated, 0);
        let [ConsentOutcome::Send {
            endpoint,
            dst,
            datagram,
        }] = outcomes.as_slice()
        else {
            panic!("expected exactly one check, got {outcomes:?}");
        };
        assert_eq!(*endpoint, ENDPOINT, "checks egress the media endpoint");
        assert_eq!(*dst, peer_addr(), "the check goes to the validated path");

        let message = stun::parse(datagram).expect("a valid STUN check");
        assert!(message.is_binding_request());
        // RFC 8445 §7.1.2: USERNAME is <remote-ufrag>:<local-ufrag>, signed with the peer's password.
        assert_eq!(message.username(), Some("peerUfrag:engUfrag"));
        assert!(stun::verify_message_integrity(
            datagram,
            b"peer-password-000000000"
        ));
        // An ICE-lite agent is always the controlled side (RFC 8445 §6.1.1).
        assert!(
            stun::client::ice_controlled(&message).is_some(),
            "the check advertises ICE-CONTROLLED"
        );
    }

    /// Build the peer's success response to a check the supervisor emitted, as the datapath would
    /// deliver it through the full-agent seam.
    fn response_event(datagram: &[u8], password: &[u8], arrival_tick: u64) -> IceDatapathEvent {
        let request = stun::parse(datagram).expect("parse check");
        let response =
            stun::binding_success_response(&request.transaction_id, peer_addr(), Some(password));
        IceDatapathEvent {
            endpoint: ENDPOINT,
            source: peer_addr(),
            arrival_tick,
            datagram: Bytes::from(response),
        }
    }

    fn sent(outcomes: &[ConsentOutcome]) -> Vec<u8> {
        match outcomes {
            [ConsentOutcome::Send { datagram, .. }] => datagram.clone(),
            other => panic!("expected one check, got {other:?}"),
        }
    }

    #[test]
    fn an_answered_check_keeps_the_call_alive_indefinitely() {
        let supervisor = registered();
        // Run well past the 30-tick timeout, answering every check the peer receives.
        for tick in 0..90 {
            supervisor.drain_events();
            let outcomes = supervisor.poll(validated, tick);
            for outcome in &outcomes {
                match outcome {
                    ConsentOutcome::Send { datagram, .. } => {
                        let event = response_event(datagram, b"peer-password-000000000", tick);
                        supervisor
                            .events()
                            .try_send(event)
                            .expect("queue has capacity");
                    }
                    ConsentOutcome::Failed { .. } => {
                        panic!("consent must not fail while the peer answers (tick {tick})")
                    }
                }
            }
        }
    }

    #[test]
    fn a_silent_peer_fails_consent_at_the_timeout() {
        let supervisor = registered();
        for tick in 0..30 {
            let outcomes = supervisor.poll(validated, tick);
            assert!(
                !outcomes
                    .iter()
                    .any(|outcome| matches!(outcome, ConsentOutcome::Failed { .. })),
                "must not fail before the timeout (tick {tick})"
            );
        }
        // At exactly timeout_ticks past arming, the pair is declared dead and names its call.
        let outcomes = supervisor.poll(validated, 30);
        assert_eq!(
            outcomes,
            vec![ConsentOutcome::Failed {
                endpoint: ENDPOINT,
                call_id: "call-1".to_string(),
            }]
        );
    }

    #[test]
    fn a_forged_response_does_not_refresh_consent() {
        let supervisor = registered();
        let check = sent(&supervisor.poll(validated, 0));
        // Correct transaction id, wrong password — an off-path forgery must not hold the call up.
        supervisor
            .events()
            .try_send(response_event(&check, b"WRONG-PASSWORD", 1))
            .expect("capacity");
        supervisor.drain_events();
        for tick in 1..30 {
            let _ = supervisor.poll(validated, tick);
        }
        assert!(
            supervisor
                .poll(validated, 30)
                .iter()
                .any(|outcome| matches!(outcome, ConsentOutcome::Failed { .. })),
            "a forged response must leave consent expiring on schedule"
        );
    }

    #[test]
    fn a_rebinding_peer_re_arms_consent_on_the_new_validated_path() {
        let supervisor = registered();
        let _ = supervisor.poll(validated, 0);
        // The peer re-validates from a new source (NAT rebind); the datapath adopts it.
        let rebound: SocketAddr = "192.0.2.9:41000".parse().expect("addr");
        let outcomes = supervisor.poll(|_| Some(rebound), 1);
        let [ConsentOutcome::Send { dst, .. }] = outcomes.as_slice() else {
            panic!("expected a check on the new path, got {outcomes:?}");
        };
        assert_eq!(*dst, rebound, "consent follows the newly validated path");
        // The re-arm resets the window, so the old path's elapsed time cannot fail the new pair.
        for tick in 2..=30 {
            assert!(
                !supervisor
                    .poll(|_| Some(rebound), tick)
                    .iter()
                    .any(|outcome| matches!(outcome, ConsentOutcome::Failed { .. })),
                "re-armed consent must not inherit the old pair's clock (tick {tick})"
            );
        }
    }

    #[test]
    fn unregistering_drains_the_registry() {
        let supervisor = registered();
        supervisor.register(
            EndpointId(8),
            "call-2",
            "eng",
            "peer",
            "password-0000000000000",
        );
        assert_eq!(supervisor.len(), 2);
        supervisor.unregister_call("call-1");
        assert_eq!(supervisor.len(), 1);
        supervisor.unregister(EndpointId(8));
        assert!(supervisor.is_empty(), "no consent state outlives its calls");
    }

    #[test]
    fn events_for_an_unregistered_endpoint_are_discarded() {
        let supervisor = supervisor();
        supervisor
            .events()
            .try_send(IceDatapathEvent {
                endpoint: EndpointId(99),
                source: peer_addr(),
                arrival_tick: 0,
                datagram: Bytes::from_static(b"not even stun"),
            })
            .expect("capacity");
        supervisor.drain_events();
        assert!(supervisor.is_empty());
    }

    #[test]
    fn endpoints_get_distinct_jitter_seeds() {
        // Two endpoints must not schedule their checks on identical ticks (RFC 7675 §5.1 asks for
        // randomisation so a box full of calls does not emit one synchronised burst).
        assert_ne!(tie_breaker(EndpointId(1)), tie_breaker(EndpointId(2)));
        assert_ne!(tie_breaker(EndpointId(1)), 0, "a zero seed would stick");
    }
}

// ---- RFC 8445 full agent -----------------------------------------------------------------------

/// Whether `datagram` is a STUN Binding success response (RFC 8489 §5: the message type is the first
/// two octets). The agent's own answer to an accepted check is one, which is how the supervisor
/// tells an accepted consent check from one the agent refused.
#[must_use]
pub fn is_binding_success(datagram: &[u8]) -> bool {
    // RFC 8489 §5: a 20-octet header whose message type is the first two octets and whose magic
    // cookie follows the length. Read in place: the agent built this datagram itself.
    datagram.len() >= 20
        && u16::from_be_bytes([datagram[0], datagram[1]]) == siphon_rtp_stun::BINDING_SUCCESS
        && datagram[4..8] == [0x21, 0x12, 0xA4, 0x42]
}

/// What a full agent made of a move the datapath committed ([`AgentSupervisor::confirm_move`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommittedMove {
    /// The agent followed: its selection and consent are on the moved pair.
    Followed,
    /// The agent no longer stood behind the move: the datapath goes back to `to`, the pair the agent
    /// still has selected, under its datapath ICE `session` (`None` if it has none).
    Revert {
        /// The pair the agent has selected.
        to: Option<SocketAddr>,
        /// The datapath ICE session the agent runs in.
        session: u64,
    },
    /// No agent runs on the endpoint: an ice-lite endpoint's move has no one to tell.
    NoAgent,
}

/// What [`AgentSupervisor::poll`] asks the engine to do for one endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentOutcome {
    /// Transmit `datagram` from `endpoint` to `dst` (a connectivity check).
    Send {
        /// The endpoint to source it from.
        endpoint: EndpointId,
        /// Where to send it.
        dst: SocketAddr,
        /// The STUN datagram.
        datagram: Vec<u8>,
    },
    /// ICE selected a pair (RFC 8445 §8.1.1). `remote` is now the media path for `endpoint`.
    Selected {
        /// The endpoint whose path was decided.
        endpoint: EndpointId,
        /// The call that owns it.
        call_id: String,
        /// The peer transport address media must use.
        remote: SocketAddr,
        /// The datapath's ICE session generation the agent was started under
        /// ([`siphon_rtp_datapath::Datapath::ice_generation`]): an outcome queued before a restart
        /// carries the old one, and the datapath refuses to adopt it.
        session: u64,
    },
    /// After completion the peer nominated another pair built from its signalled candidates, and a
    /// fresh check of it succeeded (docs/security-and-nat.md §4 layer 4, "a later nomination"). The
    /// engine proposes the move to the datapath, which commits it only when the peer's media arrives
    /// from `remote`; nothing moves before.
    MoveProposed {
        /// The endpoint whose path may move.
        endpoint: EndpointId,
        /// The call that owns it.
        call_id: String,
        /// The peer transport address the path may move to.
        remote: SocketAddr,
        /// The datapath's ICE session generation the agent was started under, as on `Selected`.
        session: u64,
    },
    /// The move proposed to `remote` no longer stands: the peer took the nomination back, nominated
    /// another pair, or the pair failed. The datapath drops the proposal so a later datagram from
    /// `remote` commits nothing.
    MoveWithdrawn {
        /// The endpoint whose path was proposed to move.
        endpoint: EndpointId,
        /// The call that owns it.
        call_id: String,
        /// The peer transport address the withdrawn proposal named.
        remote: SocketAddr,
    },
    /// A datagram from this endpoint's TURN server (RFC 5766), not from an ICE peer. The allocation
    /// shares the endpoint's 5-tuple with the checks, so the two are told apart by source: only the
    /// server's own address lands here, and it goes to the `TurnClient` rather than the checklist —
    /// an Allocate/Refresh response fed to the agent would simply be dropped as uncorrelated, and
    /// the allocation would never come up.
    TurnDatagram {
        /// The endpoint whose allocation it belongs to.
        endpoint: EndpointId,
        /// The raw STUN/TURN bytes.
        datagram: Vec<u8>,
    },
    /// Every candidate pair failed (RFC 8445 §8.1.2): there is no usable path. Tear the call down.
    Failed {
        /// The endpoint whose checklist was exhausted.
        endpoint: EndpointId,
        /// The call that owns it.
        call_id: String,
    },
}

/// How many distinct sources an endpoint remembers from its early checks. A browser checks from a
/// handful of candidate pairs before its answer; the cap only bounds a peer that sprays sources.
const EARLY_SOURCE_CAP: usize = 16;

/// How many nominating checks' transaction IDs an endpoint keeps from before its answer, to hand to
/// the datapath's replay memory at the answer ([`EarlyNominations`]). Past it the session starts
/// fail-closed, and since the memory is shared by every endpoint with the session's credentials, the
/// other leg of the call then takes no first nomination from the wire: its call has no path. So the
/// cap is sized for the slowest honest peer, not the typical one: a callee that gathers for seconds
/// before it answers (a slow STUN or TURN server) keeps checking, and nominating, in its fast ping
/// phase meanwhile, easily past a few dozen. It is cheap to be generous: the list is transient (it
/// lives from the offer to the answer or the reap), only the holder of the engine's password can
/// add to it (each check is authenticated first), a retransmission counts once, and 256 IDs are
/// 3 KiB per endpoint armed for early checks.
const EARLY_NOMINATION_CAP: usize = 256;

/// The nominating checks an endpoint answered before its answer, under the credentials it was armed
/// with: each authenticated with the engine's password, so only its holder could have sent one, and
/// each a check the datapath's replay memory never saw. Seeded into that memory at the answer, so a
/// replay of one is refused; when more arrived than it keeps (256), one could
/// not be handed over and the session starts fail-closed. A non-nominating check is not kept: it
/// cannot be replayed as a nomination (USE-CANDIDATE sits under MESSAGE-INTEGRITY, RFC 8445 §7.1.2).
#[derive(Debug, Clone, Default)]
pub struct EarlyNominations {
    /// Their transaction IDs (RFC 8489 §5), each once: a retransmission carries the same ID.
    pub transactions: Vec<[u8; 12]>,
    /// More arrived than it keeps (256).
    pub overflowed: bool,
}

impl EarlyNominations {
    fn note(&mut self, transaction: [u8; 12]) {
        if self.transactions.contains(&transaction) {
            return;
        }
        if self.transactions.len() == EARLY_NOMINATION_CAP {
            self.overflowed = true;
        } else {
            self.transactions.push(transaction);
        }
    }
}

/// What an endpoint armed for early checks remembered, handed back at its answer
/// ([`AgentSupervisor::take_early`]).
#[derive(Debug, Clone)]
pub struct EarlyHeld {
    /// One check per source, the latest winning, oldest source first.
    pub checks: Vec<EarlyCheck>,
    /// The credentials the checks were answered under.
    pub local: siphon_rtp_ice::agent::Credentials,
    /// The nominating checks answered under them.
    pub nominations: EarlyNominations,
}

/// RFC 8445 §7.3.1.1 / RFC 8489 §14.8: the error code of a role conflict.
const ERROR_ROLE_CONFLICT: u16 = 487;

/// One authenticated check answered before the peer's answer.
#[derive(Debug, Clone)]
pub struct EarlyCheck {
    /// Where the check came from: a peer-reflexive candidate when the SDP never carried it.
    pub source: SocketAddr,
    /// The peer's ufrag the check claimed, the second half of its USERNAME (RFC 8445 §7.2.2). A check
    /// is only evidence of the session the answer then names, so the answer's ufrag must equal it.
    pub remote_ufrag: String,
    /// The engine's own ufrag and password the check was authenticated under. A re-offer before the
    /// first answer can rotate them, and a nomination proved under the old pair proves nothing under
    /// the new one, so only a check stamped with the credentials in force at the answer counts.
    pub local: siphon_rtp_ice::agent::Credentials,
    /// A check of this source and session carried USE-CANDIDATE (§7.3.1.5). Recorded, never acted on
    /// before the answer, and kept when a later check of the same session carries none: a
    /// controlling agent keeps checking a nominated pair (consent) without nominating it again.
    pub nominating: bool,
    /// The highest PRIORITY a nominating check of this source and session carried (§7.3.1.3), which
    /// orders competing nominations (§8.1.1); the latest check's when none nominated.
    pub priority: u32,
    datagram: bytes::Bytes,
}

/// An endpoint the engine offered ICE on, answering the checks that arrive before its answer.
///
/// RFC 8445 §7.3: an agent answers a check without knowing the peer's candidates, authenticated with
/// its **own** credentials, which the offer minted. Until the answer there is no agent to do it (it
/// needs the peer's credentials and candidates), so this answers in its place and remembers what it
/// authenticated. That is all it does: it never latches a source, never nominates, and never counts as
/// activity, because before the answer there is no peer to latch to and an unanswered call must still
/// meet its setup timeout (docs/security-and-nat.md, layer 2).
#[derive(Debug)]
struct EarlyEntry {
    call_id: String,
    local: siphon_rtp_ice::agent::Credentials,
    /// The role the engine will hold: controlling under the full agent, which offered; controlled
    /// under ICE-lite, where the peer controls (RFC 8445 §6.1.1).
    engine_controls: bool,
    /// One entry per source, the latest check winning, oldest source first.
    held: Vec<EarlyCheck>,
    /// Every nominating check answered under `local`, for the datapath's replay memory.
    nominations: EarlyNominations,
}

/// One endpoint's registered agent.
#[derive(Debug)]
struct AgentEntry {
    call_id: String,
    /// The local transport address the agent's checks egress from.
    local: SocketAddr,
    agent: IceAgent,
    /// The remote of the media path as last reported: the `Selected` outcome, then each move the
    /// datapath committed ([`AgentSupervisor::confirm_move`]). The selection is reported once; a later
    /// nomination is a `MoveProposed`, and the path it moves to is recorded here when it is confirmed.
    announced: Option<SocketAddr>,
    /// The datapath ICE session this agent runs in, carried on its `Selected` outcome.
    session: u64,
    /// The TURN server this endpoint relays through, when it gathered a relayed candidate. Traffic
    /// from this address is the allocation's, not a peer's.
    turn_server: Option<SocketAddr>,
    /// When the peer last proved it still wanted the selected pair: the selection itself, then each
    /// valid Binding request it sends on that pair (its RFC 7675 §5.1 consent check, which the agent
    /// answers). `None` until a pair is selected.
    last_consent_ms: Option<u64>,
}

/// The per-engine registry of full ICE agents, one per ICE-enabled endpoint.
///
/// Mirrors [`ConsentSupervisor`]: shared (`DashMap`) because registration happens on the control path
/// while polling happens on the driver task, and pure with respect to I/O — it returns
/// [`AgentOutcome`]s for the engine to execute.
#[derive(Debug)]
pub struct AgentSupervisor {
    agents: DashMap<EndpointId, AgentEntry>,
    /// The TURN server each endpoint relays through, kept apart from the agents. An allocation is
    /// made while gathering, before the endpoint's agent is registered (and re-registered on a
    /// re-offer), so the routing must survive and attach to whichever agent is registered later.
    turn_servers: DashMap<EndpointId, SocketAddr>,
    /// Endpoints offered ICE whose answer has not come: checks are answered here, not by an agent.
    early: DashMap<EndpointId, EarlyEntry>,
    events_tx: flume::Sender<IceDatapathEvent>,
    events_rx: flume::Receiver<IceDatapathEvent>,
}

impl Default for AgentSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentSupervisor {
    /// Build an empty supervisor.
    #[must_use]
    pub fn new() -> Self {
        let (events_tx, events_rx) = flume::bounded(EVENT_QUEUE_DEPTH);
        Self {
            agents: DashMap::new(),
            turn_servers: DashMap::new(),
            early: DashMap::new(),
            events_tx,
            events_rx,
        }
    }

    /// The STUN sink to hand to [`siphon_rtp_datapath::Datapath::set_ice_agent`].
    #[must_use]
    pub fn events(&self) -> flume::Sender<IceDatapathEvent> {
        self.events_tx.clone()
    }

    /// How many endpoints are running an agent (the leak assertion's hook).
    #[must_use]
    pub fn len(&self) -> usize {
        self.agents.len()
    }

    /// Whether no endpoint has an agent.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.agents.is_empty()
    }

    /// Start an agent on `endpoint`, whose socket is bound at `local`.
    ///
    /// The agent knows the endpoint by its **host candidate**, which carries the *advertised*
    /// address (RFC 8445 §5.1.1.1), not by the socket's bound address: behind a 1:1 NAT or on an
    /// interface with an advertised override the two differ. A datagram that reached the socket
    /// reached that candidate (the socket is its base, RFC 8445 §5.1.1.2), so the agent is told it
    /// arrived there. Left as the bound address, no inbound check would match a pair or a local
    /// candidate and every one would be dropped unanswered (§7.3.1.3).
    pub fn register(
        &self,
        endpoint: EndpointId,
        call_id: &str,
        local: SocketAddr,
        config: AgentConfig,
        now_ms: u64,
        session: u64,
    ) {
        let local = config
            .local_candidates
            .iter()
            .find(|candidate| candidate.kind == siphon_rtp_ice::CandidateKind::Host)
            .map_or(local, |host| host.address);
        // RFC 8656: an allocation gathered before this agent existed shares its 5-tuple, so its
        // responses must reach the allocation, not this agent's checklist.
        let turn_server = self.turn_servers.get(&endpoint).map(|server| *server);
        // The ufrag the answer names: an early check only counts toward this session if it claimed it.
        let remote_ufrag = config.remote_credentials.ufrag.clone();
        let local_credentials = config.local_credentials.clone();
        // Handover without a gap: the agent goes in first, and `drain_events` prefers an agent, so a
        // check dequeued from here on is the agent's. Only then is the early entry removed (so nothing
        // more is held), and what it held is replayed.
        self.agents.insert(
            endpoint,
            AgentEntry {
                call_id: call_id.to_string(),
                local,
                agent: IceAgent::new(config, now_ms),
                announced: None,
                session,
                turn_server,
                last_consent_ms: None,
            },
        );
        let Some((_, early)) = self.early.remove(&endpoint) else {
            return;
        };
        // RFC 8445 §7.3.1.3: the checks answered before this agent existed revealed the peer's
        // peer-reflexive candidates. Feeding them in puts each source into the checklist and queues
        // the triggered check (§7.3.1.4); the answers they need were already sent, so the actions are
        // not. A check that claimed another ufrag than the answer's belongs to another session.
        if let Some(mut entry) = self.agents.get_mut(&endpoint) {
            for check in early
                .held
                .iter()
                .filter(|c| c.remote_ufrag == remote_ufrag && c.local == local_credentials)
            {
                let _ = entry
                    .agent
                    .on_datagram(local, check.source, &check.datagram, now_ms);
            }
        }
    }

    /// Answer the connectivity checks arriving on `endpoint` before the peer's answer, with the
    /// engine's own credentials (RFC 8445 §7.3). Binding responses are sent from here; the sources
    /// that authenticated are kept for [`Self::register`]. Nothing is adopted and no media path
    /// opens: only the agent, once it exists, may choose a pair.
    pub fn arm_early(
        &self,
        endpoint: EndpointId,
        call_id: &str,
        ufrag: &str,
        pwd: &str,
        engine_controls: bool,
    ) {
        self.early.insert(
            endpoint,
            EarlyEntry {
                call_id: call_id.to_string(),
                local: siphon_rtp_ice::agent::Credentials::new(ufrag, pwd),
                engine_controls,
                held: Vec::new(),
                nominations: EarlyNominations::default(),
            },
        );
    }

    /// The call's engine credentials changed while `endpoint` still awaits its answer (a re-offer
    /// before the first answer rotated them): answer under the new pair from now on and forget what
    /// the old one authenticated. A no-op on an endpoint that is not armed.
    pub fn rekey_early(&self, endpoint: EndpointId, ufrag: &str, pwd: &str) {
        if let Some(mut early) = self.early.get_mut(&endpoint) {
            if early.local.ufrag != ufrag || early.local.pwd != pwd {
                early.local = siphon_rtp_ice::agent::Credentials::new(ufrag, pwd);
                early.held.clear();
                early.nominations = EarlyNominations::default();
            }
        }
    }

    /// Stop answering early checks on `endpoint` and hand back what it remembered, or `None` when it
    /// was not armed (an agent already took it over, or it never was).
    pub fn take_early(&self, endpoint: EndpointId) -> Option<EarlyHeld> {
        self.early.remove(&endpoint).map(|(_, early)| EarlyHeld {
            checks: early.held,
            local: early.local,
            nominations: early.nominations,
        })
    }

    /// How many endpoints are answering early checks (the leak assertion's hook).
    #[must_use]
    pub fn early_len(&self) -> usize {
        self.early.len()
    }

    /// Keep the agent already running on `endpoint` when the exchange has not restarted (RFC 8839
    /// §4.4.1.1, RFC 8445 §9): the same local and remote credentials mean the same session, so its
    /// checklist, learned peer-reflexive pairs and selected pair must survive a re-answer. Any
    /// `remote_candidates` the re-answer signals are added to it. Returns whether such an agent
    /// existed (and so whether a new one must not replace it).
    pub fn keep_running(
        &self,
        endpoint: EndpointId,
        local: &siphon_rtp_ice::agent::Credentials,
        remote: &siphon_rtp_ice::agent::Credentials,
        remote_candidates: &[siphon_rtp_ice::Candidate],
    ) -> bool {
        let Some(mut entry) = self.agents.get_mut(&endpoint) else {
            return false;
        };
        if !entry.agent.runs_session(local, remote) {
            return false;
        }
        for candidate in remote_candidates {
            entry.agent.add_remote_candidate(candidate);
        }
        true
    }

    /// Stop every agent belonging to `call_id`.
    pub fn unregister_call(&self, call_id: &str) {
        self.agents.retain(|_, entry| entry.call_id != call_id);
        self.early.retain(|_, entry| entry.call_id != call_id);
    }

    /// Stop the agent on one endpoint, leaving the call's others running — a leg released while its
    /// call lives on (the peer of a leg moved into a conference room).
    pub fn unregister(&self, endpoint: EndpointId) {
        self.agents.remove(&endpoint);
        self.early.remove(&endpoint);
    }

    /// Whether an agent runs on `endpoint`: its transport is the agent's to decide, whoever owns the
    /// media on it.
    #[must_use]
    pub fn runs(&self, endpoint: EndpointId) -> bool {
        self.agents.contains_key(&endpoint)
    }

    /// The agent state for `endpoint` (diagnostics and tests).
    #[must_use]
    pub fn state(&self, endpoint: EndpointId) -> Option<IceState> {
        self.agents.get(&endpoint).map(|entry| entry.agent.state())
    }

    /// How many pairs `endpoint`'s checklist holds — diagnostics and tests.
    #[must_use]
    pub fn checklist_len(&self, endpoint: EndpointId) -> Option<usize> {
        self.agents
            .get(&endpoint)
            .map(|entry| entry.agent.checklist().len())
    }

    /// Hand a trickled remote candidate to `endpoint`'s agent (RFC 8838 §4.2). Returns how many
    /// pairs it created — `0` for an endpoint with no agent, or a candidate its component/family
    /// cannot pair with.
    pub fn add_remote_candidate(
        &self,
        endpoint: EndpointId,
        candidate: &siphon_rtp_ice::Candidate,
    ) -> usize {
        self.agents
            .get_mut(&endpoint)
            .map_or(0, |mut entry| entry.agent.add_remote_candidate(candidate))
    }

    /// Feed the datapath's forwarded STUN into the agents. MUST run before [`Self::poll`], so a check
    /// that arrived this tick is answered on this tick rather than the next.
    /// Every remote transport address this endpoint's checklist may probe.
    ///
    /// A relayed candidate can only reach a peer the TURN server holds a permission for (RFC 5766
    /// §9), so the allocation needs exactly this set: the remotes of every pair, including the
    /// peer-reflexive ones discovered mid-session, which is why it is read each tick rather than once
    /// from the offer.
    #[must_use]
    pub fn remote_addresses(&self, endpoint: EndpointId) -> Vec<SocketAddr> {
        let Some(entry) = self.agents.get(&endpoint) else {
            return Vec::new();
        };
        let mut seen: Vec<SocketAddr> = Vec::new();
        for pair in entry.agent.checklist().pairs() {
            if !seen.contains(&pair.remote.address) {
                seen.push(pair.remote.address);
            }
        }
        seen
    }

    /// Declare the TURN server `endpoint` relays through, so its datagrams are routed to the
    /// allocation instead of the checklist. Called once the allocation is live, and it holds for an
    /// agent registered afterwards as well as one already running.
    pub fn set_turn_server(&self, endpoint: EndpointId, server: Option<SocketAddr>) {
        match server {
            Some(server) => {
                self.turn_servers.insert(endpoint, server);
            }
            None => {
                self.turn_servers.remove(&endpoint);
            }
        }
        if let Some(mut entry) = self.agents.get_mut(&endpoint) {
            entry.turn_server = server;
        }
    }

    pub fn drain_events(&self, now_ms: u64) -> Vec<AgentOutcome> {
        let mut outcomes = Vec::new();
        while let Ok(event) = self.events_rx.try_recv() {
            let Some(mut entry) = self.agents.get_mut(&event.endpoint) else {
                self.answer_early(&event, &mut outcomes);
                continue;
            };
            // RFC 5766: the allocation shares this 5-tuple with the connectivity checks, so tell them
            // apart by source. The TURN server's own responses drive the `TurnClient`; feeding them
            // to the checklist would drop them as uncorrelated and the allocation would never come up.
            if entry.turn_server == Some(event.source) {
                outcomes.push(AgentOutcome::TurnDatagram {
                    endpoint: event.endpoint,
                    datagram: event.datagram.to_vec(),
                });
                continue;
            }
            let local = entry.local;
            let actions = entry
                .agent
                .on_datagram(local, event.source, &event.datagram, now_ms);
            let endpoint = event.endpoint;
            // RFC 7675 §5.1: a valid check from the selected remote, answered, is the peer's consent.
            // A check from any other source, or one the agent did not accept, is not.
            let consent = entry
                .agent
                .selected_pair()
                .is_some_and(|(_, remote)| remote == event.source)
                && actions.iter().any(|action| {
                    matches!(
                        action,
                        AgentAction::Send { to, datagram, .. } if *to == event.source
                            && is_binding_success(datagram)
                    )
                });
            Self::translate(&mut entry, endpoint, actions, &mut outcomes);
            if consent {
                entry.last_consent_ms = Some(now_ms);
            }
            Self::note_selection(&mut entry, now_ms);
        }
        outcomes
    }

    /// The datapath moved `endpoint`'s media path to `remote` (its `take_ice_moves`): the agent's
    /// selection follows, and so does consent (RFC 7675 §5.1), whose clock restarts on the new pair at
    /// `now_ms`: the move was confirmed by a fresh authenticated check of it and the peer's media from
    /// it, which is the consent the old pair's clock no longer measures.
    ///
    /// The agent is the one source of truth for the path of an endpoint it runs: the datapath commits
    /// only what the agent proposed, but the agent may have withdrawn or replaced the proposal while
    /// the commit was in flight. Then it does not follow, and [`CommittedMove::Revert`] names the pair
    /// it still stands behind, for the caller to put the datapath back on.
    pub fn confirm_move(
        &self,
        endpoint: EndpointId,
        remote: SocketAddr,
        now_ms: u64,
    ) -> CommittedMove {
        let Some(mut entry) = self.agents.get_mut(&endpoint) else {
            return CommittedMove::NoAgent;
        };
        if !entry.agent.confirm_move(remote) {
            return CommittedMove::Revert {
                to: entry.announced,
                session: entry.session,
            };
        }
        entry.announced = Some(remote);
        entry.last_consent_ms = Some(now_ms);
        CommittedMove::Followed
    }

    /// Start the consent clock the first time `entry` is seen with a pair selected.
    fn note_selection(entry: &mut AgentEntry, now_ms: u64) {
        if entry.announced.is_some() && entry.last_consent_ms.is_none() {
            entry.last_consent_ms = Some(now_ms);
        }
    }

    /// The endpoints whose selected pair has had no consent from the peer for `timeout_ms` as of
    /// `now_ms` (RFC 7675 §5.1: 30 s). Idle for an agent with no pair selected: a checklist that
    /// never succeeds is reported as [`AgentOutcome::Failed`] instead. Says nothing about whether a
    /// peer is *expected* to send consent (a SIP endpoint that never does is silent from the start),
    /// so the caller keeps to the calls it judges this way.
    pub fn consent_expired(&self, now_ms: u64, timeout_ms: u64) -> Vec<EndpointId> {
        self.agents
            .iter()
            .filter(|entry| {
                entry
                    .last_consent_ms
                    .is_some_and(|last| now_ms.saturating_sub(last) >= timeout_ms)
            })
            .map(|entry| *entry.key())
            .collect()
    }

    /// An event on an endpoint with no agent: answer it when the endpoint is armed for early checks
    /// (RFC 8445 §7.3), discard it otherwise. An unauthenticated check proves nothing and changes
    /// nothing: it is neither answered nor remembered.
    fn answer_early(&self, event: &IceDatapathEvent, outcomes: &mut Vec<AgentOutcome>) {
        let Some(mut early) = self.early.get_mut(&event.endpoint) else {
            return;
        };
        // The allocation's own traffic shares the 5-tuple (RFC 5766), as it does for an agent.
        if self.turn_servers.get(&event.endpoint).map(|server| *server) == Some(event.source) {
            outcomes.push(AgentOutcome::TurnDatagram {
                endpoint: event.endpoint,
                datagram: event.datagram.to_vec(),
            });
            return;
        }
        let Ok(message) = siphon_rtp_stun::parse(&event.datagram) else {
            return;
        };
        // §7.3: the USERNAME addresses us (`local:remote`) and MESSAGE-INTEGRITY verifies with OUR
        // password.
        let mut username = message.username().unwrap_or_default().splitn(2, ':');
        let (local_ufrag, remote_ufrag) = (username.next(), username.next());
        let Some(remote_ufrag) = remote_ufrag.filter(|_| local_ufrag == Some(&early.local.ufrag))
        else {
            return;
        };
        if !message.is_binding_request()
            || !siphon_rtp_stun::verify_message_integrity(
                &event.datagram,
                early.local.pwd.as_bytes(),
            )
        {
            return;
        }
        // RFC 8445 §7.3.1.1: a check claiming the role the engine holds is a role conflict. It is
        // refused so the peer switches; a refused check reveals nothing, so it is not remembered.
        let conflicting = if early.engine_controls {
            siphon_rtp_stun::client::ice_controlling(&message).is_some()
        } else {
            siphon_rtp_stun::client::ice_controlled(&message).is_some()
        };
        if conflicting {
            outcomes.push(AgentOutcome::Send {
                endpoint: event.endpoint,
                dst: event.source,
                datagram: siphon_rtp_stun::client::binding_error_response(
                    &message.transaction_id,
                    ERROR_ROLE_CONFLICT,
                    "Role Conflict",
                    Some(early.local.pwd.as_bytes()),
                ),
            });
            return;
        }
        outcomes.push(AgentOutcome::Send {
            endpoint: event.endpoint,
            dst: event.source,
            datagram: siphon_rtp_stun::binding_success_response(
                &message.transaction_id,
                event.source,
                Some(early.local.pwd.as_bytes()),
            ),
        });
        let mut check = EarlyCheck {
            source: event.source,
            remote_ufrag: remote_ufrag.to_string(),
            local: early.local.clone(),
            nominating: siphon_rtp_stun::client::has_use_candidate(&message),
            priority: siphon_rtp_stun::client::priority(&message).unwrap_or(0),
            datagram: event.datagram.clone(),
        };
        if check.nominating {
            early.nominations.note(message.transaction_id);
        }
        // One entry per source, the latest check winning, so a replayed check cannot push another
        // source out; the number of distinct sources is bounded, the oldest source going first. A
        // later check of the same session only refreshes what the earlier one nominated: it keeps
        // the nomination and the highest nominating PRIORITY, and a check of another session
        // replaces the entry outright.
        if let Some(previous) = early.held.iter().find(|held| {
            held.source == check.source
                && held.remote_ufrag == check.remote_ufrag
                && held.local == check.local
        }) {
            if previous.nominating {
                if check.nominating {
                    check.priority = check.priority.max(previous.priority);
                } else {
                    check.nominating = true;
                    check.priority = previous.priority;
                }
            }
        }
        early.held.retain(|held| held.source != check.source);
        if early.held.len() == EARLY_SOURCE_CAP {
            early.held.remove(0);
        }
        early.held.push(check);
    }

    /// Drive every agent at `now_ms`.
    pub fn poll(&self, now_ms: u64) -> Vec<AgentOutcome> {
        let mut outcomes = Vec::new();
        for mut entry in self.agents.iter_mut() {
            let endpoint = *entry.key();
            let entry = entry.value_mut();
            let actions = entry.agent.poll(now_ms);
            Self::translate(entry, endpoint, actions, &mut outcomes);
            Self::note_selection(entry, now_ms);
        }
        outcomes
    }

    /// Convert the agent's actions into engine outcomes, reporting each selection once: the first,
    /// and again whenever it moves to a pair with another remote.
    fn translate(
        entry: &mut AgentEntry,
        endpoint: EndpointId,
        actions: Vec<AgentAction>,
        outcomes: &mut Vec<AgentOutcome>,
    ) {
        for action in actions {
            match action {
                AgentAction::Send { to, datagram, .. } => outcomes.push(AgentOutcome::Send {
                    endpoint,
                    dst: to,
                    datagram,
                }),
                AgentAction::MoveProposed { remote, .. } => {
                    outcomes.push(AgentOutcome::MoveProposed {
                        endpoint,
                        call_id: entry.call_id.clone(),
                        remote,
                        session: entry.session,
                    });
                }
                AgentAction::Selected { remote, .. } => {
                    if entry.announced != Some(remote) {
                        entry.announced = Some(remote);
                        outcomes.push(AgentOutcome::Selected {
                            endpoint,
                            call_id: entry.call_id.clone(),
                            remote,
                            session: entry.session,
                        });
                    }
                }
                AgentAction::StateChanged(IceState::Failed) => {
                    outcomes.push(AgentOutcome::Failed {
                        endpoint,
                        call_id: entry.call_id.clone(),
                    });
                }
                AgentAction::StateChanged(_) => {}
                AgentAction::MoveWithdrawn { remote } => {
                    outcomes.push(AgentOutcome::MoveWithdrawn {
                        endpoint,
                        call_id: entry.call_id.clone(),
                        remote,
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod agent_supervisor_tests {
    use super::*;
    use siphon_rtp_ice::agent::Credentials;
    use siphon_rtp_ice::{Candidate, CandidateKind};

    fn address(text: &str) -> SocketAddr {
        text.parse().expect("socket address")
    }

    fn agent_config(
        local: &str,
        local_ufrag: &str,
        remote: &str,
        remote_ufrag: &str,
        controlling: bool,
    ) -> AgentConfig {
        AgentConfig::new(
            Credentials::new(local_ufrag, format!("{local_ufrag}passwordpasswordpw")),
            Credentials::new(remote_ufrag, format!("{remote_ufrag}passwordpasswordpw")),
            controlling,
            if controlling { 1 } else { 2 },
        )
        .with_candidates(
            vec![Candidate::new(
                "h".to_string(),
                1,
                address(local),
                CandidateKind::Host,
                65535,
            )],
            vec![Candidate::new(
                "h".to_string(),
                1,
                address(remote),
                CandidateKind::Host,
                65535,
            )],
        )
    }

    /// RFC 8445 §5.1.1.1 / §7.3.1.3: the host candidate carries the advertised address while the
    /// socket is bound elsewhere (a 1:1 NAT). A check that reached the socket reached that
    /// candidate, so the agent must answer it rather than drop it for matching no local candidate.
    #[test]
    fn a_check_on_a_socket_bound_away_from_its_advertised_candidate_is_answered() {
        let supervisor = AgentSupervisor::new();
        let endpoint = EndpointId(7);
        let advertised = "203.0.113.7:40000";
        let bound = address("192.0.2.5:40000");
        let peer_address = "198.51.100.9:50000";
        supervisor.register(
            endpoint,
            "call",
            bound,
            agent_config(advertised, "ENGINE", peer_address, "PEER", false),
            0,
            0,
        );
        // The peer, controlling, probes the advertised address.
        let mut peer = IceAgent::new(
            agent_config(peer_address, "PEER", advertised, "ENGINE", true),
            0,
        );
        let check = peer
            .poll(0)
            .into_iter()
            .find_map(|action| match action {
                AgentAction::Send { datagram, .. } => Some(datagram),
                _ => None,
            })
            .expect("the peer probes");
        supervisor
            .events()
            .send(IceDatapathEvent {
                endpoint,
                source: address(peer_address),
                arrival_tick: 0,
                datagram: check.into(),
            })
            .expect("queue");
        let outcomes = supervisor.drain_events(0);
        assert!(
            outcomes.iter().any(|outcome| matches!(
                outcome,
                AgentOutcome::Send { dst, .. } if *dst == address(peer_address)
            )),
            "the check is answered: {outcomes:?}"
        );
    }

    fn entry(call_id: &str) -> AgentEntry {
        AgentEntry {
            call_id: call_id.to_string(),
            local: address("203.0.113.7:40000"),
            agent: IceAgent::new(
                agent_config(
                    "203.0.113.7:40000",
                    "ENGINE",
                    "198.51.100.9:50000",
                    "PEER",
                    false,
                ),
                0,
            ),
            announced: None,
            session: 3,
            turn_server: None,
            last_consent_ms: None,
        }
    }

    #[test]
    fn a_selection_is_announced_once_and_a_later_nomination_is_only_proposed() {
        let mut entry = entry("call");
        let endpoint = EndpointId(9);
        let first = address("198.51.100.9:50000");
        let moved = address("198.51.100.9:50002");
        let local = address("203.0.113.7:40000");
        let mut outcomes = Vec::new();
        AgentSupervisor::translate(
            &mut entry,
            endpoint,
            vec![
                AgentAction::Selected {
                    local,
                    remote: first,
                },
                AgentAction::Selected {
                    local,
                    remote: first,
                },
            ],
            &mut outcomes,
        );
        assert_eq!(outcomes.len(), 1, "{outcomes:?}");
        assert!(matches!(
            outcomes[0],
            AgentOutcome::Selected { remote, session: 3, .. } if remote == first
        ));
        assert_eq!(entry.announced, Some(first));

        outcomes.clear();
        AgentSupervisor::translate(
            &mut entry,
            endpoint,
            vec![AgentAction::MoveProposed {
                local,
                remote: moved,
            }],
            &mut outcomes,
        );
        assert!(matches!(
            outcomes.as_slice(),
            [AgentOutcome::MoveProposed { remote, session: 3, .. }] if *remote == moved
        ));
        assert_eq!(
            entry.announced,
            Some(first),
            "a proposal is not the path: only a confirmed move updates what was announced"
        );
    }

    #[test]
    fn a_confirmed_move_takes_the_selection_and_the_consent_clock_with_it() {
        // The engine's agent (controlled) completes against a controlling peer with two host
        // candidates, then the peer nominates its second one, the datapath confirms the move.
        let supervisor = AgentSupervisor::new();
        let endpoint = EndpointId(7);
        let engine = "203.0.113.7:40000";
        let first = address("198.51.100.9:50000");
        let moved = address("198.51.100.9:50002");
        let config = agent_config(engine, "ENGINE", "198.51.100.9:50000", "PEER", false);
        let mut remote_candidates = config.remote_candidates.clone();
        remote_candidates.push(Candidate::new(
            "h2".to_string(),
            1,
            moved,
            CandidateKind::Host,
            65000,
        ));
        let local_candidates = config.local_candidates.clone();
        let config = config.with_candidates(local_candidates, remote_candidates);
        supervisor.register(endpoint, "call", address(engine), config, 0, 5);
        let mut peer = IceAgent::new(
            agent_config("198.51.100.9:50000", "PEER", engine, "ENGINE", true),
            0,
        );
        let deliver = |source: SocketAddr, datagram: Vec<u8>| {
            supervisor
                .events()
                .send(IceDatapathEvent {
                    endpoint,
                    source,
                    arrival_tick: 0,
                    datagram: datagram.into(),
                })
                .expect("queue");
        };
        let mut selected = None;
        for now in (0..2_000).step_by(10) {
            for action in peer.poll(now) {
                if let AgentAction::Send { from, datagram, .. } = action {
                    deliver(from, datagram);
                }
            }
            let mut outcomes = supervisor.drain_events(now);
            outcomes.extend(supervisor.poll(now));
            for outcome in outcomes {
                match outcome {
                    AgentOutcome::Send { dst, datagram, .. } if dst == first => {
                        for action in peer.on_datagram(first, address(engine), &datagram, now) {
                            if let AgentAction::Send { from, datagram, .. } = action {
                                deliver(from, datagram);
                            }
                        }
                    }
                    AgentOutcome::Selected { remote, .. } => selected = Some(remote),
                    _ => {}
                }
            }
        }
        assert_eq!(selected, Some(first));
        assert_eq!(
            supervisor.confirm_move(endpoint, address("192.0.2.99:1"), 2_000),
            CommittedMove::Revert {
                to: Some(first),
                session: 5
            },
            "a move the agent never proposed is reverted to its selection"
        );

        // The peer nominates its second candidate; the engine checks it and proposes the move.
        deliver(
            moved,
            siphon_rtp_stun::client::binding_request_ice(
                &[9u8; 12],
                "ENGINE:PEER",
                b"ENGINEpasswordpasswordpw",
                1_000,
                siphon_rtp_stun::client::IceRole::Controlling(1),
                true,
            ),
        );
        let mut proposal = None;
        for now in (2_000..3_000).step_by(10) {
            let mut outcomes = supervisor.drain_events(now);
            outcomes.extend(supervisor.poll(now));
            for outcome in outcomes {
                match outcome {
                    AgentOutcome::Send { dst, datagram, .. } if dst == moved => {
                        let Ok(message) = siphon_rtp_stun::parse(&datagram) else {
                            continue;
                        };
                        if message.is_binding_request() {
                            deliver(
                                moved,
                                siphon_rtp_stun::binding_success_response(
                                    &message.transaction_id,
                                    address(engine),
                                    Some(b"PEERpasswordpasswordpw"),
                                ),
                            );
                        }
                    }
                    AgentOutcome::MoveProposed {
                        remote, session, ..
                    } => proposal = Some((remote, session)),
                    AgentOutcome::Selected { .. } => {
                        panic!("a later nomination is not a selection")
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(proposal, Some((moved, 5)));

        // Confirmed at 40 s: consent restarts there, so it has not expired at 60 s (30 s timeout)
        // although the first pair's clock would have.
        assert_eq!(
            supervisor.confirm_move(endpoint, moved, 40_000),
            CommittedMove::Followed
        );
        assert!(supervisor.consent_expired(60_000, 30_000).is_empty());
        assert_eq!(supervisor.consent_expired(70_000, 30_000), vec![endpoint]);
        assert_eq!(
            supervisor
                .agents
                .get(&endpoint)
                .and_then(|entry| entry.agent.selected_pair())
                .map(|(_, remote)| remote),
            Some(moved)
        );
    }
}
