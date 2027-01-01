//! An ICE leg of a decoding (media-actor) call: the actor follows the pair ICE selected, as the
//! crypto bridges and the single-leg calls already do.
//!
//! The answer builds the actor from the SDP, so it gates each party's media to the `c=` address and
//! aims its egress there. For an ICE party behind a NAT that is its srflx candidate (or an address
//! it never signalled, RFC 8445 §7.3.1.3), while its checks and media come from where the NAT maps
//! it. The datapath's layer-4 gate admits only the source a nominating check validated (§7.3.1.5,
//! docs/security-and-nat.md §4), and the actor then refused every packet of it as unsignalled and
//! sent its own into the void. Under `--ice-full` the agent's selection reaches the actor through the
//! sweep, but only when it changes: an actor built after it (a re-answer that rebuilds it, a relay
//! promoted into it) is seeded from the datapath instead. On a lite engine nothing reached it at all.

use std::net::SocketAddr;

use siphon_rtp_datapath::{Datapath, EndpointId, SourceFilter};
use siphon_rtp_proto::ProfileFlags;

use crate::media_pipeline::{MediaCall, MediaControl};

use super::super::negotiate::{bridge_source_filter, SourcePosture};
use super::super::Engine;
use super::AnswerWiring;

#[cfg(test)]
tokio::task_local! {
    /// Test hook: runs in `follow_actor_ice` after a full agent's seed is decided and before it is
    /// delivered, so a test can land a newer selection in between. Scoped to the test's own task.
    pub(in crate::engine) static ICE_SEED_HOOK: std::sync::Arc<dyn Fn(EndpointId) + Send + Sync>;
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Take ICE off `endpoint` of `call_id`, whose connectivity check no longer gates it. A flow the SDES
    /// bridge holds on it was drawn open on the strength of that check, so it is narrowed to the address
    /// its flow was registered toward (what the peer signalled) first (`SrtpBridge::ice_disarmed`): were
    /// the install that follows to fail, the old flow would otherwise keep an open gate on an endpoint
    /// nothing gates any more. A held call's bridge flows are parked in its hold record, so the same
    /// narrowing is applied there, and remembered for a held actor rebuilt after a failed answer.
    pub(in crate::engine) fn disarm_ice(&self, call_id: &str, endpoint: EndpointId) {
        let was_ice = self.datapath.watch_ice_validated(endpoint).is_some();
        self.bridge.ice_disarmed(endpoint);
        if was_ice {
            self.narrow_held_plans(call_id, endpoint);
        }
        self.datapath.set_ice(endpoint, None);
    }

    /// The gate `hold` narrowed `endpoint` to while ICE was off it, unless ICE is on the endpoint again
    /// (the datapath then gates it, so the narrowing no longer stands). The hold's record is never
    /// edited back: whether the endpoint carries ICE is read from the datapath at each use.
    pub(in crate::engine) fn held_narrowing(
        &self,
        hold: &crate::engine::promote::secure_hold::SecureHold,
        endpoint: EndpointId,
    ) -> Option<SourceFilter> {
        hold.narrowed
            .iter()
            .find(|(narrowed, _)| *narrowed == endpoint)
            .filter(|_| self.datapath.watch_ice_validated(endpoint).is_none())
            .map(|(_, gate)| *gate)
    }

    /// Whether `hold` narrowed `endpoint` and ICE has been put back on it since.
    pub(in crate::engine) fn held_narrowed_and_armed(
        &self,
        hold: &crate::engine::promote::secure_hold::SecureHold,
        endpoint: EndpointId,
    ) -> bool {
        hold.narrowed
            .iter()
            .any(|(narrowed, _)| *narrowed == endpoint)
            && self.datapath.watch_ice_validated(endpoint).is_some()
    }

    /// The held plans of `call_id` on `endpoint`, narrowed from open to the address they send toward.
    fn narrow_held_plans(&self, call_id: &str, endpoint: EndpointId) {
        let Some(mut call) = self.calls.get_mut(call_id) else {
            return;
        };
        let Some(hold) = call.secure_hold.as_mut() else {
            return;
        };
        let sends_toward = hold
            .plans
            .iter()
            .find(|plan| plan.out_endpoint == endpoint)
            .map(|plan| plan.out_dst);
        let narrowed =
            sends_toward.map_or(SourceFilter::Closed, |addr| SourceFilter::Exact(addr.ip()));
        let mut changed = false;
        for plan in hold
            .plans
            .iter_mut()
            .filter(|plan| plan.endpoint == endpoint && plan.accepted_source == SourceFilter::Any)
        {
            plan.accepted_source = narrowed;
            changed = true;
        }
        if changed {
            hold.narrowed.push((endpoint, narrowed));
        }
    }

    /// The source gate of one SDES-bridge flow's ingress endpoint. An endpoint an ICE check gates is
    /// [`SourcePosture::Ice`]: the bridge's own gate runs open because the datapath's layer-4 gate
    /// already admits only the pair a connectivity check validated, and that pair legitimately need not
    /// be the signalled address (RFC 8445 §7.3.1.3, §7.3.1.5), so gating on the address too would drop
    /// a NATed peer's media (docs/security-and-nat.md §4 layers 2 and 4). Anywhere else it is the
    /// signalled-source gate the profile asks for.
    pub(in crate::engine) fn bridge_gate(
        &self,
        endpoint: EndpointId,
        profile: &ProfileFlags,
        addr: SocketAddr,
        asymmetric: bool,
    ) -> SourceFilter {
        if self.datapath.watch_ice_validated(endpoint).is_some() {
            SourcePosture::Ice.gate(addr)
        } else {
            bridge_source_filter(profile, addr, asymmetric)
        }
    }

    /// Whether connectivity checks run on a leg toward a peer that is (`peer_is_lite`) or is not a lite
    /// agent. Between a lite engine (no `--ice-full`) and a lite peer none do: neither side initiates
    /// a check, and each sends to the other's candidate, which for a lite agent is its host candidate,
    /// the address its `c=` names (RFC 8445 §2.5, §8.2.2). Such a leg is run as a non-ICE leg: no
    /// responder on it, so the layer-4 gate does not wait for a validation that never comes, and the
    /// signalled-source gate and destination of layers 2 and 3 apply instead.
    pub(in crate::engine) fn checks_run_against(&self, peer_is_lite: bool) -> bool {
        self.ice_agents.is_some() || !peer_is_lite
    }

    /// Whether an answered leg whose SDP put ICE on it (`signalled`) is run as an ICE leg: only when
    /// a check is coming ([`Engine::checks_run_against`]). `signalled` is, for the near leg (A), that
    /// A offered ICE (`ice: force` mints credentials toward B alone); for the far leg (B), that B's
    /// answer carries ICE and `ice: remove` left it on — the credentials alone do not say.
    pub(in crate::engine) fn ice_leg(&self, signalled: bool, peer_is_lite: bool) -> bool {
        signalled && self.checks_run_against(peer_is_lite)
    }

    /// The ICE legs of an answered call the actor must follow: an ICE leg whose endpoint carries ICE,
    /// and not a borrowed association endpoint (`follow_association_ice` follows that one). A lite
    /// peer's leg of a lite engine is not an ICE leg ([`Engine::checks_run_against`]), so it keeps its
    /// signalled destination and is never held for a selection.
    fn ice_endpoints(&self, wiring: &AnswerWiring<'_>) -> Vec<EndpointId> {
        [(wiring.near, wiring.near_ice), (wiring.far, wiring.far_ice)]
            .into_iter()
            .filter(|(leg, ice)| *ice && !leg.borrowed)
            .map(|(leg, _)| leg.rtp.id)
            .filter(|endpoint| self.datapath.watch_ice_validated(*endpoint).is_some())
            .collect()
    }

    /// Withhold the actor's egress toward every ice-lite leg until the follower delivers the source a
    /// nominating check validated: a lite agent sends nothing before it has a valid pair, and then to
    /// that pair's remote candidate, not to the `c=` (RFC 8445 §12.1.1). Applied before the actor is
    /// registered, so its first tick cannot beat it. A full agent's leg is not held: its selection
    /// is seeded or reported by the sweep.
    pub(super) fn await_lite_ice(&self, wiring: &AnswerWiring<'_>, call: MediaCall) -> MediaCall {
        if self.ice_agents.is_some() {
            return call;
        }
        self.ice_endpoints(wiring)
            .into_iter()
            .fold(call, MediaCall::with_egress_awaiting_ice)
    }

    /// Point the actor the answer just registered at the pair ICE selected on each of its ICE legs.
    /// Called for the media-actor kinds only: the crypto bridges follow ICE themselves.
    pub(super) fn follow_answer_ice(&self, wiring: &AnswerWiring<'_>) {
        self.follow_actor_ice(wiring.call_id, self.ice_endpoints(wiring));
    }

    /// Point a media actor registered for `call_id` at the pair ICE selected on each of `endpoints`
    /// that carries ICE (RFC 8445 §12.1.1), and keep it there:
    /// - a full agent's selection is read back from the datapath, where the agent adopted it, by the
    ///   actor itself when it takes the seed ([`MediaControl::IceSeed`]), so a newer one cannot be
    ///   overtaken by it. The sweep
    ///   reports a selection only when it changes, and a re-answer with the same credentials keeps the
    ///   running agent and its pair (§9), so an actor built after it would otherwise never hear of it;
    ///   a later selection still arrives through the sweep;
    /// - an ice-lite leg gets the follower ([`Engine::follow_single_leg_ice`]), which replays the
    ///   validated source and follows a later nomination (§8.1.1). It ends with the endpoint
    ///   ([`Engine::release_endpoint`]) or once no owner takes the source.
    ///
    /// A leg without ICE is left to the actor's own signalled-source gate and latch.
    pub(in crate::engine) fn follow_actor_ice(
        &self,
        call_id: &str,
        endpoints: impl IntoIterator<Item = EndpointId>,
    ) {
        for endpoint in endpoints {
            if self.datapath.watch_ice_validated(endpoint).is_none() {
                continue;
            }
            if self.ice_agents.is_some() {
                // The actor reads the pair when it takes the seed, not here: a selection the sweep
                // adopts and reports between now and then is queued ahead of the seed, and a seed
                // carrying the pair read here would land on top of it and put the actor back on the
                // older pair for good (the sweep reports each selection once).
                #[cfg(test)]
                let _ = ICE_SEED_HOOK.try_with(|hook| hook(endpoint));
                self.media
                    .control(call_id, MediaControl::IceSeed { endpoint });
            }
            self.follow_single_leg_ice(endpoint);
        }
    }
}
