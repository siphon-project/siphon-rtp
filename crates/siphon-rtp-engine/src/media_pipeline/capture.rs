//! The spool capture taps of a media actor (`start_capture`, the offer's `capture` flag).
//!
//! Each direction carries a [`CaptureTap`] that [`Direction::handle`](super::Direction) calls on the
//! **decrypted** slice, in the same place as the lawful-interception tap and for the same reasons: a
//! secure leg is captured as the plaintext RTP it carries rather than as the ciphertext on the wire,
//! and a datagram the engine refuses (a forged or replayed packet, an unsignalled source) is never
//! written down as the call's media. On a muxed call RTCP arrives on the same endpoint and takes the
//! same path. A call whose RTCP rides a port of its own gets a companion [`RtcpRelay`] that the
//! capture adds ([`ActorCapture::companion_relays`]) so that RTCP reaches the actor at all.

use siphon_rtp_datapath::EndpointId;

use super::{MediaCall, RtcpRelay};
use crate::pcap_spool::CaptureTap;

/// What a [`MediaControl::StartCapture`](super::MediaControl::StartCapture) installs on an actor.
pub struct ActorCapture {
    /// Leg A's ingress: a tap stamped with the engine endpoint A's packets arrive on.
    pub leg_a: CaptureTap,
    /// Leg B's ingress, likewise. On a single-leg call both name the one socket.
    pub leg_b: CaptureTap,
    /// RTCP relays the actor does not have yet and that exist only for the capture (a plain call's
    /// RTCP on its own port is relayed by the kernel until a capture takes it to userspace).
    pub companion_relays: Vec<RtcpRelay>,
    /// Taps for companion RTCP endpoints, by ingress endpoint, for relays the actor already has (a
    /// secure transcode call's) and for the ones in [`Self::companion_relays`].
    pub companion_taps: Vec<(EndpointId, CaptureTap)>,
}

impl MediaCall {
    /// Install a spool capture, replacing one already running (a re-offer's new pipeline, or a
    /// restart of the same capture): the previous sink is simply no longer fed.
    pub fn start_capture(&mut self, capture: ActorCapture) {
        let ActorCapture {
            leg_a,
            leg_b,
            companion_relays,
            companion_taps,
        } = capture;
        self.a_to_b.capture = Some(leg_a);
        self.b_to_a.capture = Some(leg_b);
        for relay in companion_relays {
            self.rtcp
                .retain(|existing| existing.ingress_endpoint != relay.ingress_endpoint);
            self.rtcp.push(relay);
        }
        for (endpoint, tap) in companion_taps {
            if let Some(relay) = self
                .rtcp
                .iter_mut()
                .find(|relay| relay.ingress_endpoint == endpoint)
            {
                relay.capture = Some(tap);
            }
        }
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
