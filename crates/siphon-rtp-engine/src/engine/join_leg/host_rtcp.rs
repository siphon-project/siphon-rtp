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
//!
//! Where the host's RTCP port is: the last real RTCP address it signalled (a hold's `0.0.0.0` names
//! none), with the call's `received-from` hint applied as the kernel's RTCP rule applies it; and then,
//! once, where its own RTCP came from (symmetric RTCP, RFC 4961, in the actor): the first admitted
//! report of the SSRC its RTP latched on, or any SRTCP that authenticates, and never for an
//! `asymmetric` host. A host that signalled no such address is sent no RTCP before it has sent some: the
//! relay drops toward it, it never aims at the RTP port or guesses a port.

use std::net::{Ipv4Addr, SocketAddr};

use siphon_rtp_datapath::{Datapath, DatapathError, FlowAction};

use super::super::Engine;
use super::plan::LegRead;
use super::restore::HeldLeg;
use crate::dtls_bridge::PlainRtcp;
use crate::media_pipeline::MediaCall;

/// The destination of a leg's RTCP that is not known yet: it names no place, so the actor sends
/// nothing there (`Direction::push_egress`) until the leg's own RTCP says where it is.
const UNKNOWN: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// `call` with the host's separate RTCP port carried by the relay, or `call` as it is when the
    /// host multiplexes.
    ///
    /// The relay's source gate is the one in force on the host's RTP port (carried from the actor, or
    /// the kernel rule's): RTCP is admitted from no source its RTP is not (`RtpLock`, which also
    /// holds an open gate to the IP the RTP has locked to). The browser's key lands with its flow's
    /// retarget and the relay drops until it does (RFC 5764 §4.2).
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
            source: host.taken.gate,
            dst: host.read.rtcp_destination.unwrap_or(UNKNOWN),
        };
        // The host is party A, the lent browser party B and the secure side.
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
        #[cfg(test)]
        if host.seat.leg.rtcp.is_some() && self.join_pause.take_host_rtcp_redirect_fault() {
            return Err(DatapathError::UnknownEndpoint(host.seat.leg.rtp.id));
        }
        match host.seat.leg.rtcp {
            Some(rtcp) => self.datapath.install_flow(rtcp.id, FlowAction::Redirect),
            None => Ok(()),
        }
    }
}
