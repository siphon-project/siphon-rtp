//! An ice-lite leg of a decoding (media-actor) call: the actor follows the source the lite responder
//! validates, as the crypto bridges and the single-leg calls already do.
//!
//! The answer builds the actor from the SDP, so it gates each party's media to the `c=` address and
//! aims its egress there. For an ICE party behind a NAT that is its srflx candidate (or an address
//! it never signalled, RFC 8445 §7.3.1.3), while its checks and media come from where the NAT maps
//! it. The datapath's layer-4 gate admits only the source a nominating check validated (§7.3.1.5,
//! docs/security-and-nat.md §4), and the actor then refused every packet of it as unsignalled and
//! sent its own into the void. Under `--ice-full` the agent's selection reaches the actor through the
//! sweep; on a lite engine nothing did.

use siphon_rtp_datapath::{Datapath, EndpointId};

use crate::media_pipeline::MediaCall;

use super::super::Engine;
use super::AnswerWiring;

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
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

    /// The legs of an answered call whose source an ice-lite responder validates and the actor must
    /// therefore follow: an ICE leg whose endpoint is armed, no full agent (its selection arrives
    /// through the sweep), and not a borrowed association endpoint (`follow_association_ice` follows
    /// that one). A lite peer's leg is not an ICE leg ([`Engine::checks_run_against`]), so it keeps
    /// its signalled destination and is never held for a selection.
    fn lite_ice_endpoints(&self, wiring: &AnswerWiring<'_>) -> Vec<EndpointId> {
        [(wiring.near, wiring.near_ice), (wiring.far, wiring.far_ice)]
            .into_iter()
            .filter(|(leg, _)| !leg.borrowed)
            .filter(|(leg, ice)| self.lite_validated_source(leg.rtp.id, *ice).is_some())
            .map(|(leg, _)| leg.rtp.id)
            .collect()
    }

    /// Withhold the actor's egress toward every ice-lite leg until the follower delivers the source a
    /// nominating check validated: a lite agent sends nothing before it has a valid pair, and then to
    /// that pair's remote candidate, not to the `c=` (RFC 8445 §12.1.1). Applied before the actor is
    /// registered, so its first tick cannot beat it.
    pub(super) fn await_lite_ice(&self, wiring: &AnswerWiring<'_>, call: MediaCall) -> MediaCall {
        self.lite_ice_endpoints(wiring)
            .into_iter()
            .fold(call, MediaCall::with_egress_awaiting_ice)
    }

    /// Follow each ice-lite leg's validated source into the actor the answer just registered. The
    /// follower replays the current source first, so an actor rebuilt by a re-offer starts from the
    /// pair already validated, and it keeps following a later nomination (§8.1.1). It ends with the
    /// endpoint ([`Engine::release_endpoint`]) or once no owner takes the source.
    pub(super) fn follow_lite_ice(&self, wiring: &AnswerWiring<'_>) {
        for endpoint in self.lite_ice_endpoints(wiring) {
            self.follow_single_leg_ice(endpoint);
        }
    }
}
