//! What a call's media owner carries into its successor when two calls' legs are joined into one relay
//! (`join_leg`) or taken apart again: each party's source gate, the reply latch it had learned and the
//! address it is sent to. Nothing here derives a gate: the gate in force is read off the owner that
//! enforced it and handed on unchanged, so a handover never reopens a leg to a source the previous
//! owner had refused (RFC 3550 §8, docs/security-and-nat.md layers 2 and 3).

use std::net::SocketAddr;

use siphon_rtp_datapath::{EndpointId, SourceFilter};

use crate::reply_latch::SymmetricLatch;

use super::MediaCall;

/// What a single-leg caller's answer to a later offer of the engine's tells its media owner
/// ([`MediaCall::answer_peer`]): one message, so the actor applies all of it or none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerAnswer {
    /// The caller's endpoint.
    pub endpoint: EndpointId,
    /// Whether the caller receives media under the answered direction (RFC 3264 §6.1).
    pub receives: bool,
    /// Where the answer moved the caller, when it did.
    pub moved: Option<PeerMove>,
}

/// Where a renegotiation moved a party to ([`MediaCall::move_peer`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerMove {
    /// The source gate drawn around the new signalled address.
    pub gate: SourceFilter,
    /// The new signalled RTP address.
    pub destination: SocketAddr,
    /// The new signalled RTCP address.
    pub rtcp: SocketAddr,
    /// When the move was made, on the datapath's microsecond clock.
    pub moved_at: u64,
}

impl MediaCall {
    /// Install, on every direction that receives on `endpoint`, the source gate and reply latch the
    /// previous owner had in force, and on every direction that sends from it, the address the party
    /// is sent to. A direction facing another endpoint is left alone.
    pub fn carry_ingress(
        &mut self,
        endpoint: EndpointId,
        gate: SourceFilter,
        latch: &SymmetricLatch,
        destination: Option<SocketAddr>,
    ) {
        for direction in [&mut self.a_to_b, &mut self.b_to_a] {
            if direction.ingress_endpoint == endpoint {
                direction.accepted_source = gate;
                direction.source_latch = latch.clone();
            }
            if direction.egress_endpoint == endpoint {
                if let Some(destination) = destination {
                    direction.egress_dst = destination;
                }
            }
        }
    }

    /// Apply a single-leg caller's answer to a later offer of the engine's: its direction, and the
    /// move when it made one.
    pub fn answer_peer(&mut self, answer: PeerAnswer) {
        self.set_peer_receives(answer.receives);
        if let Some(moved) = answer.moved {
            self.move_peer(answer.endpoint, moved);
        }
    }

    /// Move the party facing `endpoint` to the address a renegotiation signalled, on its own media
    /// owner: the direction sending from `endpoint` aims at `destination` (RTCP at `rtcp`, when it
    /// keeps a port of its own), and the direction receiving on it takes `gate` and starts from a
    /// fresh latch that refuses the transport it was on until the new stream is learned or the bar
    /// runs out (RFC 3264 §8, RFC 3550 §8; docs/security-and-nat.md §4 layers 2 and 3,
    /// "superseded"). The old socket can keep sending its old stream after the move, and on the same
    /// address it passes the gate, so without the bar it would take the empty latch first and lock
    /// the new stream out by SSRC. `moved_at` is a reading of the datapath's microsecond clock.
    pub fn move_peer(&mut self, endpoint: EndpointId, moved: PeerMove) {
        let PeerMove {
            gate,
            destination,
            rtcp,
            moved_at,
        } = moved;
        let was = [&self.a_to_b, &self.b_to_a]
            .into_iter()
            .find(|direction| direction.egress_endpoint == endpoint)
            .map(|direction| direction.egress_dst);
        for direction in [&mut self.a_to_b, &mut self.b_to_a] {
            if direction.ingress_endpoint == endpoint {
                direction.accepted_source = gate;
                direction.source_latch =
                    direction
                        .source_latch
                        .after_move(was, Some(destination), moved_at);
            }
            if direction.egress_endpoint == endpoint {
                direction.egress_dst = destination;
                if let Some((rtcp_endpoint, _)) = direction.rtcp_out {
                    direction.rtcp_out = Some((rtcp_endpoint, rtcp));
                }
            }
        }
    }

    /// Hold each party's decoder to the one audio payload type its own description numbered
    /// (RFC 3264 §6.1): A's ingress is the `a_to_b` direction, B's the `b_to_a`.
    pub fn set_ingress_audio_payload_types(&mut self, a: Option<u8>, b: Option<u8>) {
        self.a_to_b.ingress_audio_payload_type = a;
        self.b_to_a.ingress_audio_payload_type = b;
    }

    /// The gate in force on the direction receiving on `endpoint` (tests).
    #[cfg(test)]
    pub(crate) fn gate_of(&self, endpoint: EndpointId) -> Option<SourceFilter> {
        [&self.a_to_b, &self.b_to_a]
            .into_iter()
            .find(|direction| direction.ingress_endpoint == endpoint)
            .map(|direction| direction.accepted_source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_carried_gate_and_destination_reach_only_the_directions_facing_the_endpoint() {
        let mut call = super::super::tests::ulaw_alaw_call();
        let [first, second] = call.endpoints();
        let before = call.gate_of(second);
        let destination: SocketAddr = "198.51.100.9:4000".parse().expect("address");
        call.carry_ingress(
            first,
            SourceFilter::Closed,
            &SymmetricLatch::default(),
            Some(destination),
        );
        assert_eq!(call.gate_of(first), Some(SourceFilter::Closed));
        assert_eq!(
            call.gate_of(second),
            before,
            "the other party keeps its gate"
        );
    }

    #[test]
    fn a_moved_party_is_sent_to_its_new_address_and_its_old_transport_is_barred() {
        let mut call = super::super::tests::ulaw_alaw_call();
        let [first, second] = call.endpoints();
        let before = call.gate_of(second);
        let facing = [&call.a_to_b, &call.b_to_a]
            .into_iter()
            .find(|direction| direction.egress_endpoint == first)
            .map(|direction| direction.egress_dst)
            .expect("a direction sends from the endpoint");
        let destination: SocketAddr = "198.51.100.9:4002".parse().expect("address");
        let gate = SourceFilter::Exact(destination.ip());
        call.move_peer(
            first,
            PeerMove {
                gate,
                destination,
                rtcp: destination,
                moved_at: 1_000,
            },
        );
        let sending = [&call.a_to_b, &call.b_to_a]
            .into_iter()
            .find(|direction| direction.egress_endpoint == first)
            .expect("a direction sends from the endpoint");
        assert_eq!(sending.egress_dst, destination);
        let receiving = [&call.a_to_b, &call.b_to_a]
            .into_iter()
            .find(|direction| direction.ingress_endpoint == first)
            .expect("a direction receives on the endpoint");
        assert_eq!(receiving.accepted_source, gate);
        assert_eq!(receiving.source_latch.source(), None, "a fresh latch");
        assert_eq!(
            receiving.source_latch.superseded(),
            Some(facing),
            "the transport it moved from is barred"
        );
        assert_eq!(call.gate_of(second), before, "the other party is untouched");
    }

    #[test]
    fn a_move_back_onto_the_same_transport_bars_nothing() {
        let mut call = super::super::tests::ulaw_alaw_call();
        let [first, _] = call.endpoints();
        let facing = [&call.a_to_b, &call.b_to_a]
            .into_iter()
            .find(|direction| direction.egress_endpoint == first)
            .map(|direction| direction.egress_dst)
            .expect("a direction sends from the endpoint");
        call.move_peer(
            first,
            PeerMove {
                gate: SourceFilter::Exact(facing.ip()),
                destination: facing,
                rtcp: facing,
                moved_at: 1_000,
            },
        );
        let receiving = [&call.a_to_b, &call.b_to_a]
            .into_iter()
            .find(|direction| direction.ingress_endpoint == first)
            .expect("a direction receives on the endpoint");
        assert_eq!(receiving.source_latch.superseded(), None);
    }

    #[test]
    fn payload_types_are_held_per_party() {
        let mut call = super::super::tests::ulaw_alaw_call();
        call.set_ingress_audio_payload_types(Some(0), Some(111));
        assert_eq!(call.a_to_b.ingress_audio_payload_type, Some(0));
        assert_eq!(call.b_to_a.ingress_audio_payload_type, Some(111));
    }
}
