//! A host whose kept leg keeps its RTCP on a port of its own (RFC 5761 §5.1.1: it declined
//! `a=rtcp-mux`, so its RTCP is on the port it signalled, RFC 3605).
//!
//! The join's relay is an RTP translator (RFC 3550 §7), and for a host that multiplexes it already
//! carries RTCP both ways on the one port. A host that does not gets the same two directions on its
//! two ports, with the machinery a plain party beside a DTLS one has always had
//! (`MediaCall::with_rtcp_relays` / `with_plain_rtcp_port`, built by `plain_rtcp_relay`): the
//! host's RTCP port is read behind the same source gate as its RTP port and relayed to the browser as
//! SRTCP on the browser's own key, and the browser's RTCP, multiplexed on its RTP port, is sent to
//! the host's RTCP port, never to its RTP port. A host keyed by SDES opens its SRTCP under its own key
//! first (RFC 3711 §3.4).

use std::net::SocketAddr;

use siphon_rtp_datapath::{Datapath, DatapathError, FlowAction, SourceFilter};

use super::super::Engine;
use super::plan::LegRead;
use super::restore::HeldLeg;
use crate::dtls_bridge::PlainRtcp;
use crate::media_pipeline::MediaCall;

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Where the host's RTCP goes: the address its peer's RTCP rule forwarded to when the call
    /// relayed in the kernel (which follows a latched peer), else the RTCP port it signalled, else
    /// the port after its RTP port (RFC 3550 §11).
    fn host_rtcp_destination(host: &LegRead, host_remote: SocketAddr) -> SocketAddr {
        let rtcp = host.seat.leg.rtcp.map(|endpoint| endpoint.id);
        let relayed = host
            .seat
            .relay_flows
            .iter()
            .find_map(|(_, action)| match action {
                FlowAction::Forward(rule) if Some(rule.out_endpoint) == rtcp => rule.out_dst,
                _ => None,
            });
        relayed.or(host.seat.leg.remote_rtcp).unwrap_or_else(|| {
            let mut next = host_remote;
            next.set_port(host_remote.port().wrapping_add(1));
            next
        })
    }

    /// The source gate of the host's RTCP port: the rule the kernel enforced on it when the call
    /// relayed there, else the gate its RTP port was carried in with. Never wider than the RTP
    /// port's (docs/security-and-nat.md §4 layer 2), and a closed gate stays closed.
    fn host_rtcp_gate(host: &HeldLeg<'_>) -> SourceFilter {
        let rtcp = host.read.seat.leg.rtcp.map(|endpoint| endpoint.id);
        host.read
            .seat
            .relay_flows
            .iter()
            .find_map(|(endpoint, action)| match action {
                FlowAction::Forward(rule) if Some(*endpoint) == rtcp => Some(rule.accepted_source),
                _ => None,
            })
            .unwrap_or(host.taken.gate)
    }

    /// `call` with the host's separate RTCP port carried by the relay, or `call` as it is when the
    /// host multiplexes.
    pub(super) fn with_host_rtcp(
        &self,
        call: MediaCall,
        host: &HeldLeg<'_>,
        lent: &HeldLeg<'_>,
    ) -> MediaCall {
        let Some(rtcp) = host.read.seat.leg.rtcp else {
            return call;
        };
        let plain = PlainRtcp {
            endpoint: rtcp.id,
            source: Self::host_rtcp_gate(host),
            dst: Self::host_rtcp_destination(host.read, host.remote),
        };
        // The host is party A, the lent browser party B and the secure side; the browser's key
        // lands with its flow's retarget and the relay drops until it does (RFC 5764 §4.2).
        let relay = Self::plain_rtcp_relay(
            &plain,
            lent.read.seat.leg.rtp.id,
            lent.remote,
            false,
            host.key.as_ref(),
        );
        call.with_rtcp_relays(vec![relay])
            .with_plain_rtcp_port(false, Some((plain.endpoint, plain.dst)))
    }

    /// Hand the host's RTCP port to the relay's actor, which is registered and routes it. Before
    /// this the kernel's own rule forwarded it toward the peer the join releases.
    pub(super) fn redirect_host_rtcp(&self, host: &LegRead) -> Result<(), DatapathError> {
        match host.seat.leg.rtcp {
            Some(rtcp) => self.datapath.install_flow(rtcp.id, FlowAction::Redirect),
            None => Ok(()),
        }
    }
}
