//! Keeping a superseded transport from re-latching after a renegotiation moves a peer
//! (docs/security-and-nat.md §4 layer 3).
//!
//! When a rule toward an endpoint names a new signalled destination, the peer that endpoint hears
//! from has moved. The replaced socket can keep sending its old stream for a while, and the first
//! packet into an empty latch would pin it again. So the transport the latch held is written into
//! the kernel flow as [`latch_state::SUPERSEDED`]: the classifier refuses that one transport and
//! learns any other, after which the latch is an ordinary one again.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use dashmap::DashMap;
use siphon_rtp_datapath::{EndpointId, ForwardRule};
use siphon_rtp_ebpf_common::{latch_state, FlowAction, FlowKey};

use crate::{learned_latch_from_action, Loader};

/// Per-endpoint state the supersede step needs across flow installs.
#[derive(Default)]
pub(crate) struct Supersede {
    /// The signalled destination the latest `Forward` rule toward each endpoint names: the peer that
    /// endpoint hears from. A rule naming another one is a move of that peer.
    peer_signalled: DashMap<EndpointId, SocketAddr>,
    /// The source each endpoint's kernel latch held when its own flow was last rewritten, which
    /// rebuilds the action with nothing latched. A move noticed after that rewrite supersedes this.
    replaced_latch: DashMap<EndpointId, SocketAddrV4>,
}

impl Supersede {
    /// Before `endpoint`'s flow at `key` is rewritten with `fresh`: remember the source its latch
    /// held, and keep a superseded transport barred across the rewrite.
    pub(crate) fn before_rewrite(
        &self,
        loader: &Loader,
        endpoint: EndpointId,
        key: FlowKey,
        fresh: &mut FlowAction,
    ) {
        if let Ok(Some(previous)) = loader.flow(key) {
            if let Some(latched) = learned_latch_from_action(&previous) {
                self.replaced_latch.insert(endpoint, latched.source);
            }
            carry_superseded(&previous, fresh);
        }
    }

    /// After a `Forward` `rule` was installed: when it names a different signalled destination for
    /// its out endpoint (flow at `key`, `None` when unknown) than the rule before it did, bar the
    /// transport that endpoint's latch held. An ICE endpoint is left alone; its latch is the
    /// check-validated path.
    pub(crate) fn after_forward(
        &self,
        loader: &mut Loader,
        rule: &ForwardRule,
        key: Option<FlowKey>,
        is_ice: bool,
    ) {
        let peer = rule.out_endpoint;
        let Some(destination) = rule.out_dst else {
            return;
        };
        let previous = self.peer_signalled.insert(peer, destination);
        if !siphon_rtp_datapath::signalled_peer_moved(previous, Some(destination)) || is_ice {
            return;
        }
        let Some(key) = key else {
            return;
        };
        let replaced = self.replaced_latch.remove(&peer).map(|(_, source)| source);
        let existing = match loader.flow(key) {
            Ok(Some(existing)) => existing,
            Ok(None) => return,
            Err(error) => {
                tracing::warn!(target: "siphon_rtp::datapath", endpoint = ?peer, %error, "reading the flow to supersede its latch failed");
                return;
            }
        };
        if let Some(updated) = superseded_action(&existing, replaced, destination) {
            if let Err(error) = loader.set_flow(key, updated) {
                tracing::warn!(target: "siphon_rtp::datapath", endpoint = ?peer, %error, "writing the superseded latch into the kernel flow failed");
            }
        }
    }

    /// Drop everything kept for `endpoint` when it is removed.
    pub(crate) fn forget(&self, endpoint: EndpointId) {
        self.peer_signalled.remove(&endpoint);
        self.replaced_latch.remove(&endpoint);
    }
}

/// `existing` with its latch superseded by a move of its peer to `destination`: the source it had
/// latched (or, when its own rewrite already emptied the latch, `replaced`) is stored as the one
/// transport it may not learn. `None` when there is nothing to bar, the latch is already superseded,
/// or the barred transport would be the new peer itself.
fn superseded_action(
    existing: &FlowAction,
    replaced: Option<SocketAddrV4>,
    destination: SocketAddr,
) -> Option<FlowAction> {
    let barred = match existing.latch_valid {
        latch_state::LATCHED => {
            SocketAddrV4::new(Ipv4Addr::from(existing.latched_ipv4), existing.latched_port)
        }
        latch_state::NONE => replaced?,
        _ => return None,
    };
    if SocketAddr::V4(barred) == destination {
        return None;
    }
    let mut updated = *existing;
    updated.latched_ipv4 = u32::from(*barred.ip());
    updated.latched_port = barred.port();
    updated.latched_ssrc = 0;
    updated.latch_valid = latch_state::SUPERSEDED;
    Some(updated)
}

/// Keep a superseded transport barred across a rewrite of the flow, which builds the action with
/// nothing latched: the bar lasts until the flow learns a source, not until its next install.
fn carry_superseded(previous: &FlowAction, fresh: &mut FlowAction) {
    if previous.latch_valid == latch_state::SUPERSEDED && fresh.latch_valid == latch_state::NONE {
        fresh.latched_ipv4 = previous.latched_ipv4;
        fresh.latched_port = previous.latched_port;
        fresh.latched_ssrc = 0;
        fresh.latch_valid = latch_state::SUPERSEDED;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::latched_action;

    #[test]
    fn a_move_supersedes_the_latched_source_and_never_the_new_peer() {
        let old: SocketAddr = "198.51.100.10:5000".parse().expect("address");
        let moved: SocketAddr = "198.51.100.10:5004".parse().expect("address");
        let updated = superseded_action(&latched_action(latch_state::LATCHED), None, moved)
            .expect("the latched source is barred");
        assert_eq!(updated.latch_valid, latch_state::SUPERSEDED);
        assert_eq!(
            SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(updated.latched_ipv4),
                updated.latched_port
            )),
            old
        );
        assert_eq!(updated.latched_ssrc, 0);
        // A superseded flow reports nothing learned to the sweep.
        assert_eq!(learned_latch_from_action(&updated), None);
        // The peer moving back onto the latched transport is not barred from it.
        assert_eq!(
            superseded_action(&latched_action(latch_state::LATCHED), None, old),
            None
        );
    }

    #[test]
    fn a_move_noticed_after_the_flows_own_rewrite_bars_what_that_rewrite_replaced() {
        let replaced = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 5000);
        let moved: SocketAddr = "198.51.100.10:5004".parse().expect("address");
        let updated = superseded_action(&latched_action(latch_state::NONE), Some(replaced), moved)
            .expect("the replaced source is barred");
        assert_eq!(updated.latch_valid, latch_state::SUPERSEDED);
        assert_eq!(updated.latched_port, 5000);
        // Nothing latched and nothing replaced: nothing to bar.
        assert_eq!(
            superseded_action(&latched_action(latch_state::NONE), None, moved),
            None
        );
    }

    #[test]
    fn a_rewrite_keeps_a_superseded_transport_barred_but_never_overwrites_a_latch() {
        let previous = superseded_action(
            &latched_action(latch_state::LATCHED),
            None,
            "198.51.100.10:5004".parse().expect("address"),
        )
        .expect("superseded");
        let mut fresh = latched_action(latch_state::NONE);
        fresh.latched_ipv4 = 0;
        fresh.latched_port = 0;
        carry_superseded(&previous, &mut fresh);
        assert_eq!(fresh.latch_valid, latch_state::SUPERSEDED);
        assert_eq!(fresh.latched_port, 5000);
        // An ICE posture that stamped an adoption is not touched.
        let mut adopted = latched_action(latch_state::LATCHED);
        adopted.latched_port = 7000;
        carry_superseded(&previous, &mut adopted);
        assert_eq!(adopted.latch_valid, latch_state::LATCHED);
        assert_eq!(adopted.latched_port, 7000);
        // A plain previous latch is not carried: a rewrite empties it, as it always has.
        let mut fresh = latched_action(latch_state::NONE);
        carry_superseded(&latched_action(latch_state::LATCHED), &mut fresh);
        assert_eq!(fresh.latch_valid, latch_state::NONE);
    }
}
