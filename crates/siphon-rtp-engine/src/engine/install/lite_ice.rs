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
    /// The legs of an answered call whose source an ice-lite responder validates and the actor must
    /// therefore follow: an ICE-armed endpoint, no full agent (its selection arrives through the
    /// sweep), and not a borrowed association endpoint (`follow_association_ice` follows that one).
    fn lite_ice_endpoints(&self, wiring: &AnswerWiring<'_>) -> Vec<EndpointId> {
        [wiring.near, wiring.far]
            .into_iter()
            .filter(|leg| !leg.borrowed)
            .map(|leg| leg.rtp.id)
            .filter(|endpoint| self.lite_validated_source(*endpoint, true).is_some())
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
