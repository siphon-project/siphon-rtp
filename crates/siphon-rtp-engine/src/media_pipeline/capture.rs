//! The spool capture taps of a media actor (`start_capture`, the offer's `capture` flag).
//!
//! Each direction carries a [`CaptureTap`] that [`Direction::handle`](super::Direction) calls on the
//! **decrypted** slice, in the same place as the lawful-interception tap and for the same reasons: a
//! secure leg is captured as the plaintext RTP it carries rather than as the ciphertext on the wire,
//! and a datagram the engine refuses (a forged or replayed packet, an unsignalled source) is never
//! written down as the call's media. On a muxed call RTCP arrives on the same endpoint and takes the
//! same path. A call whose RTCP rides a port of its own gets a companion [`RtcpRelay`] that the
//! capture adds ([`ActorCapture::companion_relays`]) so that RTCP reaches the actor at all.

use std::net::SocketAddr;

use siphon_rtp_datapath::EndpointId;

use super::{Direction, MediaCall, RtcpRelay};
use crate::pcap_spool::CaptureTap;

/// The taps of one media direction: what it accepts from its sender, and what it sends its receiver.
/// Each belongs to the capture of the party it concerns, so with a file per leg the ingress goes to
/// the sender's file and the egress to the receiver's. Either is absent when that party's leg is not
/// captured.
pub(super) struct DirectionCapture {
    /// The datagrams accepted from the sending party, decrypted.
    pub(super) ingress: Option<CaptureTap>,
    /// What the direction sends toward the receiving party, from the engine's endpoint for it.
    pub(super) egress: Option<CaptureTap>,
    /// The same for a send that goes out another endpoint, the party's RTCP port.
    pub(super) egress_rtcp: Option<CaptureTap>,
}

/// The taps of one companion RTCP relay.
pub(super) struct RelayCapture {
    pub(super) ingress: Option<CaptureTap>,
    pub(super) egress: Option<CaptureTap>,
}

/// Which party of the call: the offerer (A) or the answerer (B).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Party {
    A,
    B,
}

/// What a [`MediaControl::StartCapture`](super::MediaControl::StartCapture) installs on an actor.
/// It replaces whatever capture the actor had: a leg that is absent is not captured.
pub struct ActorCapture {
    /// The capture of leg A: a tap stamped with the engine endpoint A's packets arrive on. It takes
    /// A's ingress and what the engine sends A.
    pub leg_a: Option<CaptureTap>,
    /// Leg B's, likewise. On a single-leg call both name the one socket.
    pub leg_b: Option<CaptureTap>,
    /// RTCP relays the actor does not have yet and that exist only for the capture (a plain call's
    /// RTCP on its own port is relayed by the kernel until a capture takes it to userspace).
    pub companion_relays: Vec<RtcpRelay>,
    /// The party each companion RTCP relay's ingress endpoint belongs to, for relays the actor
    /// already has (a secure transcode call's) and for the ones in [`Self::companion_relays`].
    pub companion_parties: Vec<(EndpointId, Party)>,
    /// The engine-local address of every endpoint the call sends or receives on, so each direction
    /// and relay can stamp what it carries with the right address.
    pub endpoint_locals: Vec<(EndpointId, SocketAddr)>,
}

fn local_of(locals: &[(EndpointId, SocketAddr)], endpoint: EndpointId) -> Option<SocketAddr> {
    locals
        .iter()
        .find(|(known, _)| *known == endpoint)
        .map(|(_, local)| *local)
}

impl DirectionCapture {
    /// The taps of `direction` when `from` is its sender's leg capture and `to` its receiver's. The
    /// engine endpoints it sends from are looked up in `locals`; one it does not know is not
    /// captured rather than captured with a wrong source.
    fn of(
        direction: &Direction,
        from: Option<&CaptureTap>,
        to: Option<&CaptureTap>,
        locals: &[(EndpointId, SocketAddr)],
    ) -> Option<Self> {
        let egress = to
            .zip(local_of(locals, direction.egress_endpoint))
            .map(|(tap, local)| tap.at(local));
        let egress_rtcp = to
            .zip(
                direction
                    .rtcp_out
                    .and_then(|(endpoint, _)| local_of(locals, endpoint)),
            )
            .map(|(tap, local)| tap.at(local));
        let ingress = from.cloned();
        (ingress.is_some() || egress.is_some()).then_some(Self {
            ingress,
            egress,
            egress_rtcp,
        })
    }
}

impl Direction {
    /// Record a datagram this direction is sending: `plaintext` is the RTP or RTCP packet before any
    /// SRTP protection, `destination` where it goes (after any latch), `on_rtcp_port` whether it
    /// leaves from the party's separate RTCP endpoint.
    pub(super) fn capture_sent(
        &self,
        plaintext: &[u8],
        destination: SocketAddr,
        on_rtcp_port: bool,
    ) {
        // The pcap capture a crypto bridge fed before it was held here: its feed moved into this
        // direction with the party's other taps, and goes on being fed what is sent (the plaintext,
        // before the receiver's crypto, to where it really goes), so one capture runs across the hold.
        if self.plain_taps.capturing() {
            let endpoint = match self.rtcp_out {
                Some((endpoint, _)) if on_rtcp_port => endpoint,
                _ => self.egress_endpoint,
            };
            // A consumer that has gone is pruned from the set when the next ingress datagram finds it.
            self.plain_taps.offer_capture(
                crate::plain_tap::BridgeHop::Egress,
                endpoint,
                destination,
                plaintext,
            );
        }
        let Some(capture) = &self.capture else {
            return;
        };
        let tap = if on_rtcp_port {
            &capture.egress_rtcp
        } else {
            &capture.egress
        };
        if let Some(tap) = tap {
            tap.offer_sent(destination, plaintext, self.egress_telephone_event());
        }
    }

    /// The payload type the receiving party knows RFC 4733 events by.
    fn egress_telephone_event(&self) -> Option<u8> {
        if self.telephone_event_out.is_some() {
            return self.telephone_event_out;
        }
        let incoming = self.telephone_event_in?;
        Some(
            self.payload_type_map
                .iter()
                .find(|(from, _)| *from == incoming)
                .map_or(incoming, |(_, to)| *to),
        )
    }
}

impl MediaCall {
    /// Install a spool capture, replacing the one running (a re-offer's new pipeline, a leg added
    /// to or taken off a capture): what the previous taps held is simply no longer fed.
    pub fn start_capture(&mut self, capture: ActorCapture) {
        let ActorCapture {
            leg_a,
            leg_b,
            companion_relays,
            companion_parties,
            endpoint_locals,
        } = capture;
        self.a_to_b.capture = DirectionCapture::of(
            &self.a_to_b,
            leg_a.as_ref(),
            leg_b.as_ref(),
            &endpoint_locals,
        );
        self.b_to_a.capture = DirectionCapture::of(
            &self.b_to_a,
            leg_b.as_ref(),
            leg_a.as_ref(),
            &endpoint_locals,
        );
        for relay in companion_relays {
            self.rtcp
                .retain(|existing| existing.ingress_endpoint != relay.ingress_endpoint);
            self.rtcp.push(relay);
        }
        for relay in &mut self.rtcp {
            let party = companion_parties
                .iter()
                .find(|(endpoint, _)| *endpoint == relay.ingress_endpoint)
                .map(|(_, party)| *party);
            relay.capture = party.and_then(|party| {
                let (from, to) = match party {
                    Party::A => (leg_a.as_ref(), leg_b.as_ref()),
                    Party::B => (leg_b.as_ref(), leg_a.as_ref()),
                };
                let ingress = from
                    .zip(local_of(&endpoint_locals, relay.ingress_endpoint))
                    .map(|(tap, local)| tap.at(local));
                let egress = to
                    .zip(local_of(&endpoint_locals, relay.egress_endpoint))
                    .map(|(tap, local)| tap.at(local));
                (ingress.is_some() || egress.is_some()).then_some(RelayCapture { ingress, egress })
            });
        }
        self.rtcp
            .retain(|relay| !relay.capture_owned || relay.capture.is_some());
    }

    /// End the spool capture: the taps go, and so do the companion relays only the capture needed.
    pub fn stop_capture(&mut self) {
        self.a_to_b.capture = None;
        self.b_to_a.capture = None;
        self.rtcp.retain(|relay| !relay.capture_owned);
        for relay in &mut self.rtcp {
            relay.capture = None;
        }
    }

    /// Whether a spool capture is installed (test and observability helper).
    #[must_use]
    pub fn is_capturing(&self) -> bool {
        self.a_to_b.capture.is_some() || self.b_to_a.capture.is_some()
    }
}

impl RtcpRelay {
    /// Mark this relay as existing only for a capture, so [`MediaCall::stop_capture`] removes it.
    #[must_use]
    pub fn for_capture(mut self) -> Self {
        self.capture_owned = true;
        self
    }
}

impl super::MediaRegistry {
    /// Route datagrams arriving on `endpoints` (companion RTCP ports) to `call_id`'s actor. Sent
    /// after the actor has been given the relays that handle them, so none lands before its relay.
    /// Returns whether the call has an actor.
    pub fn route_companion_rtcp(&self, call_id: &str, endpoints: &[EndpointId]) -> bool {
        let Some(mut handle) = self.calls.get_mut(call_id) else {
            return false;
        };
        for endpoint in endpoints {
            self.routes.insert(*endpoint, handle.mailbox.clone());
            if !handle.rtcp_endpoints.contains(endpoint) {
                handle.rtcp_endpoints.push(*endpoint);
            }
        }
        true
    }

    /// Stop routing `endpoints` to `call_id`'s actor: only the ones [`Self::route_companion_rtcp`]
    /// routed for it, never an endpoint another call owns.
    pub fn unroute_companion_rtcp(&self, call_id: &str, endpoints: &[EndpointId]) {
        let Some(mut handle) = self.calls.get_mut(call_id) else {
            return;
        };
        for endpoint in endpoints {
            if handle.rtcp_endpoints.contains(endpoint) {
                handle.rtcp_endpoints.retain(|routed| routed != endpoint);
                self.routes.remove(endpoint);
                self.observed.remove(endpoint);
            }
        }
    }
}
