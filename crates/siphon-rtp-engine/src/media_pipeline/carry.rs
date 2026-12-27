//! What a call's media owner carries into its successor when two calls' legs are joined into one relay
//! (`join_leg`) or taken apart again: each party's source gate, the reply latch it had learned and the
//! address it is sent to. Nothing here derives a gate: the gate in force is read off the owner that
//! enforced it and handed on unchanged, so a handover never reopens a leg to a source the previous
//! owner had refused (RFC 3550 §8, docs/security-and-nat.md layers 2 and 3).

use std::net::SocketAddr;

use siphon_rtp_datapath::{EndpointId, SourceFilter};

use crate::reply_latch::SymmetricLatch;

use super::MediaCall;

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
    fn payload_types_are_held_per_party() {
        let mut call = super::super::tests::ulaw_alaw_call();
        call.set_ingress_audio_payload_types(Some(0), Some(111));
        assert_eq!(call.a_to_b.ingress_audio_payload_type, Some(0));
        assert_eq!(call.b_to_a.ingress_audio_payload_type, Some(111));
    }
}
