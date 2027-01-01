//! The inbound key that checks a later ICE nomination's probe, and its lookup on a DTLS leg
//! (docs/security-and-nat.md §4 layer 4, "a later nomination").

use std::sync::{Arc, Mutex};

use siphon_rtp_datapath::{Datapath, EndpointId, IceMoveProbe};
use siphon_rtp_srtp::leg::SecureLeg;

use super::{Direction, DtlsBridge, SharedSecureLeg};

/// The inbound key that checks a probe on one endpoint, wherever the engine holds it.
pub(crate) enum IceProbeKey {
    /// A leg keyed from the SDP, or a DTLS leg a media actor owns.
    Leg(Arc<Mutex<SecureLeg>>),
    /// A DTLS leg its bridge relays, `None` until the handshake keys it.
    Handshake(SharedSecureLeg),
}

impl IceProbeKey {
    /// Whether the key is installed: a DTLS leg's once its handshake keyed it, any other at once. A
    /// poisoned lock counts as not keyed, so the leg stays on the ICE rule.
    pub(crate) fn is_keyed(&self) -> bool {
        match self {
            Self::Leg(_) => true,
            Self::Handshake(leg) => leg.lock().is_ok_and(|leg| leg.is_some()),
        }
    }

    /// Verify `probe` with this key and settle it while the key is still locked, so a re-key in
    /// place cannot land between the check and the commit. A poisoned key settles as unauthenticated.
    pub(crate) fn settle(&self, datapath: &impl Datapath, probe: &IceMoveProbe) -> bool {
        let poisoned = || {
            tracing::error!(
                target: "siphon_rtp::ice",
                endpoint = ?probe.endpoint, source = %probe.source,
                "later ICE nomination not followed: the leg's key lock is poisoned"
            );
            datapath.settle_ice_move_probe(probe, false)
        };
        match self {
            Self::Leg(leg) => match leg.lock() {
                Ok(leg) => datapath.settle_ice_move_probe(probe, leg.authenticates(&probe.data)),
                Err(_) => poisoned(),
            },
            Self::Handshake(leg) => match leg.lock() {
                Ok(leg) => {
                    let authenticated = leg
                        .as_ref()
                        .is_some_and(|leg| leg.authenticates(&probe.data));
                    datapath.settle_ice_move_probe(probe, authenticated)
                }
                Err(_) => poisoned(),
            },
        }
    }
}

impl<D: Datapath> DtlsBridge<D> {
    /// The key that decrypts what `endpoint`'s DTLS peer sends: the flow's own leg on a relaying
    /// association (empty until the handshake keys it), the leg retained for a media actor on a
    /// pipeline one. Read only: the probe is verified, never received. `None` for an endpoint that is
    /// not the DTLS-facing side of an association on this bridge.
    pub(crate) fn ice_probe_key(&self, endpoint: EndpointId) -> Option<IceProbeKey> {
        let flow = self.flows.get(&endpoint)?;
        match &flow.direction {
            Direction::Decrypt { .. } => Some(IceProbeKey::Handshake(flow.secure.clone())),
            Direction::Pipeline { .. } => {
                drop(flow);
                self.pipeline_keys
                    .get(&endpoint)
                    .map(|leg| IceProbeKey::Leg(leg.clone()))
            }
            Direction::Encrypt => None,
        }
    }
}
