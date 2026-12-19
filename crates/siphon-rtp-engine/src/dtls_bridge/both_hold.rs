//! Holding a call relayed between two DTLS associations (`PipelineKind::DtlsBoth`) in the decoding
//! media actor, and handing it back.
//!
//! As on a one-association bridge ([`super::hold`]), the associations never move: each leg's
//! handshake driver, its retransmission answers and its ICE destination stay on its own endpoint, so
//! neither peer sees a new handshake (RFC 8842 §5.5). What changes owner is the media. Both relaying
//! flows become pipeline flows feeding the one actor still encrypted, each for its own party, and
//! each association's `SecureLeg` moves out of its slot into the actor whole: master key, rollover
//! counter, replay window and SRTCP index (RFC 3711 §3.3.1). The release puts the same two legs back
//! into two relaying flows, each stream carrying on from where the actor left it.

use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use siphon_rtp_datapath::{Datapath, EndpointId, SourceFilter};
use siphon_rtp_srtp::leg::SecureLeg;

use crate::egress_track::{EgressTrack, LastForwarded, StreamPosition};
use crate::media_pipeline::HeldTaps;

use super::{Direction, DtlsBridge, PeerLeg, PipelineTarget, SharedSecureLeg};

/// One leg of a both-DTLS call as the bridge relays it, read without changing it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct BothLegView {
    /// The gate on the leg's endpoint (open on an ICE leg, whose gate the datapath owns).
    pub(crate) gate: SourceFilter,
    /// Where the leg's peer is now: the signalled address or what ICE selected, `None` while a
    /// gated leg has no pair yet.
    pub(crate) destination: Option<SocketAddr>,
}

/// What the bridge let go of for one party.
pub(crate) struct BothLegHeld {
    /// The key this party's association produced, now shared with the actor.
    pub(crate) leg: Arc<Mutex<SecureLeg>>,
    /// The last packet forwarded toward this party (what the other party sent).
    pub(crate) toward: Option<LastForwarded>,
    /// The taps on the flow this party sends into.
    pub(crate) taps: HeldTaps,
}

/// What the bridge takes back for one party from the actor that held the call.
pub(crate) struct BothLegGiveBack {
    pub(crate) leg: SecureLeg,
    /// The gate on the party's own endpoint, as the actor left it.
    pub(crate) gate: SourceFilter,
    /// The position of the actor's next packet toward this party.
    pub(crate) next_toward: Option<StreamPosition>,
    /// The taps on the flow this party sends into.
    pub(crate) taps: HeldTaps,
}

impl<D: Datapath + Clone + 'static> DtlsBridge<D> {
    /// One leg of a both-DTLS call, or why it cannot be held: it is not relaying toward a second
    /// association, its handshake has not keyed it, or it carries bundled video (RFC 8843).
    fn both_leg_view(&self, endpoint: EndpointId) -> Result<BothLegView, &'static str> {
        let flow = self
            .flows
            .get(&endpoint)
            .ok_or("no DTLS flow on the endpoint")?;
        if !matches!(flow.direction, Direction::Decrypt { .. }) || !flow.bridges_dtls() {
            return Err("the DTLS leg is not relaying toward a second DTLS association");
        }
        if flow.video.is_some() {
            return Err("the DTLS leg carries bundled video");
        }
        if !flow.secure.lock().is_ok_and(|leg| leg.is_some()) {
            return Err("the DTLS handshake has not completed");
        }
        Ok(BothLegView {
            gate: flow.accepted_source,
            destination: self
                .destinations
                .get(&endpoint)
                .and_then(|destination| *destination.borrow()),
        })
    }

    /// Both legs of a both-DTLS call (A's first), or the reason they cannot be held.
    pub(crate) fn hold_both_view(
        &self,
        near: EndpointId,
        far: EndpointId,
    ) -> Result<(BothLegView, BothLegView), &'static str> {
        Ok((self.both_leg_view(near)?, self.both_leg_view(far)?))
    }

    /// Let go of both legs of a both-DTLS call: both relaying flows are sealed first-hand, so the
    /// positions returned are final, then each association's `SecureLeg` moves out of its slot and
    /// each flow becomes a pipeline flow feeding `targets` (A's, B's) still encrypted. The legs are
    /// retained for a renegotiation, which rebuilds the actor and re-keys it from them.
    ///
    /// Re-checks what [`Self::hold_both_view`] checked first, and changes nothing when that fails.
    pub(crate) fn hold_both(
        &self,
        (near, far): (EndpointId, EndpointId),
        (near_target, far_target): (PipelineTarget, PipelineTarget),
    ) -> Result<(BothLegHeld, BothLegHeld), &'static str> {
        self.hold_both_view(near, far)?;
        // Each flow's track is the stream toward the *other* party.
        let toward_far = self.seal_both_flow(near);
        let toward_near = self.seal_both_flow(far);
        let near_leg = self.take_both_leg(near, near_target);
        let far_leg = self.take_both_leg(far, far_target);
        match (near_leg, far_leg) {
            (Ok((near_leg, near_taps)), Ok((far_leg, far_taps))) => Ok((
                BothLegHeld {
                    leg: near_leg,
                    toward: toward_near,
                    taps: near_taps,
                },
                BothLegHeld {
                    leg: far_leg,
                    toward: toward_far,
                    taps: far_taps,
                },
            )),
            // Only a concurrent teardown gets here (both were keyed and relaying a moment ago):
            // whatever was taken stays retained for the deregistration that is under way.
            (Err(reason), _) | (_, Err(reason)) => Err(reason),
        }
    }

    fn seal_both_flow(&self, endpoint: EndpointId) -> Option<LastForwarded> {
        self.flows.get(&endpoint).and_then(|flow| flow.track.seal())
    }

    /// Move one leg's key out of its slot and turn its flow into a pipeline flow toward `target`.
    fn take_both_leg(
        &self,
        endpoint: EndpointId,
        target: PipelineTarget,
    ) -> Result<(Arc<Mutex<SecureLeg>>, HeldTaps), &'static str> {
        let destination = self
            .destinations
            .get(&endpoint)
            .map(|destination| destination.clone());
        let mut flow = self
            .flows
            .get_mut(&endpoint)
            .ok_or("no DTLS flow on the endpoint")?;
        let Direction::Decrypt { dtls_in } = &flow.direction else {
            return Err("the DTLS leg is not relaying");
        };
        let dtls_in = dtls_in.clone();
        let leg = flow
            .secure
            .lock()
            .map_err(|_| "the DTLS leg's key is poisoned")?
            .take()
            .ok_or("the DTLS handshake has not completed")?;
        let taps = HeldTaps {
            x3: std::mem::take(&mut flow.x3),
            // Without the taps whose consumer has gone (src/plain_tap.rs).
            plain: std::mem::take(&mut flow.plain_taps).live(),
            // What the leg's latch learned goes with it, so the actor refuses a second stream the
            // bridge would have refused (RFC 3550 §8). The flow keeps its own latch for the release.
            latch: flow
                .latch
                .as_ref()
                .map(|latch| latch.carry())
                .unwrap_or_default(),
            sender_totals: flow.track.sender_totals(),
        };
        flow.direction = Direction::Pipeline {
            dtls_in,
            target,
            keyed: Arc::new(AtomicBool::new(true)),
        };
        flow.out_dst = None;
        // A pipeline flow's records go to its own peer.
        flow.secure_dst = destination;
        flow.plain_leg = None;
        drop(flow);
        let leg = Arc::new(Mutex::new(leg));
        self.pipeline_keys.insert(endpoint, leg.clone());
        Ok((leg, taps))
    }

    /// Take a held both-DTLS call back: the actor has stopped and returned both keys, so each
    /// pipeline flow turns back into the relaying flow it was, around the same `SecureLeg`, each
    /// opening what its own peer sends and sealing it under the other's association. Each stream
    /// toward a party carries on from where the actor left it, guarded as the bridge's flows always
    /// are (`both.rs`). Fails, changing nothing, when either leg is not held.
    pub(crate) fn release_both(
        &self,
        (near, far): (EndpointId, EndpointId),
        (near_back, far_back): (BothLegGiveBack, BothLegGiveBack),
        positions_lost: bool,
    ) -> Result<(), &'static str> {
        for endpoint in [near, far] {
            let held = self
                .flows
                .get(&endpoint)
                .is_some_and(|flow| matches!(flow.direction, Direction::Pipeline { .. }));
            if !held {
                return Err("the DTLS leg is not held");
            }
            if !self.destinations.contains_key(&endpoint) {
                return Err("no DTLS association on the endpoint");
            }
        }
        let near_slot: SharedSecureLeg = Arc::new(Mutex::new(Some(near_back.leg)));
        let far_slot: SharedSecureLeg = Arc::new(Mutex::new(Some(far_back.leg)));
        // What arrives from A goes toward B, numbered after the actor's last packet toward B.
        self.relay_both_flow(
            near,
            (near_slot.clone(), near_back.gate, near_back.taps),
            (far, far_slot.clone()),
            (far_back.next_toward, positions_lost),
        )?;
        self.relay_both_flow(
            far,
            (far_slot, far_back.gate, far_back.taps),
            (near, near_slot),
            (near_back.next_toward, positions_lost),
        )?;
        self.pipeline_keys.remove(&near);
        self.pipeline_keys.remove(&far);
        Ok(())
    }

    fn relay_both_flow(
        &self,
        endpoint: EndpointId,
        (own, gate, taps): (SharedSecureLeg, SourceFilter, HeldTaps),
        (other_endpoint, other): (EndpointId, SharedSecureLeg),
        (next, lost): (Option<StreamPosition>, bool),
    ) -> Result<(), &'static str> {
        let other_destination = self
            .destinations
            .get(&other_endpoint)
            .map(|destination| destination.clone())
            .ok_or("no DTLS association on the other endpoint")?;
        let mut flow = self
            .flows
            .get_mut(&endpoint)
            .ok_or("no DTLS flow on the endpoint")?;
        let Direction::Pipeline { dtls_in, .. } = &flow.direction else {
            return Err("the DTLS leg is not held");
        };
        let dtls_in = dtls_in.clone();
        // A new track, not the sealed one: its outgoing position is the actor's next (and a guarded
        // track asks the other leg what it has sent before it follows a stream). It carries no
        // incoming epochs, the state `forget_incoming` resets a re-keyed leg's track to, so a peer
        // that re-keyed while held (or re-keys right after) is never judged against numbering from
        // before the hold.
        let track = if lost {
            let track = EgressTrack::default();
            track.resolve_lost();
            track
        } else {
            EgressTrack::continuing(next)
        };
        // RFC 3550 §6.4.1: the totals this leg's Sender Reports had shown go on with its stream.
        track.adopt_sender_totals(&taps.sender_totals);
        // The stream feeds the other association's SRTP leg: a restart of the peer's numbering is
        // renumbered past what that leg already sent (RFC 3711 §3.3.1, RFC 3550 §7.1).
        track.guard();
        flow.direction = Direction::Decrypt { dtls_in };
        flow.accepted_source = gate;
        flow.out_endpoint = other_endpoint;
        flow.out_dst = None;
        flow.secure_dst = Some(other_destination);
        flow.secure = own;
        flow.plain_leg = Some(PeerLeg::Dtls(other));
        flow.x3 = taps.x3;
        // A recording or tee stopped while the actor held the call is not handed back.
        flow.plain_taps = taps.plain.live();
        // What the actor's latch learned comes back with the leg: a stream it latched, or a rebind
        // it followed, is the one the bridge keeps (RFC 3550 §8).
        if let Some(latch) = &flow.latch {
            latch.resume(taps.latch);
        }
        flow.track = Arc::new(track);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dtls_bridge::DtlsCallPlan;
    use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
    use siphon_rtp_dtls::{DtlsCertificate, DtlsRole};
    use siphon_rtp_srtp::sdes::SrtpKeyMaterial;

    fn plan(
        own: &siphon_rtp_datapath::Endpoint,
        other: &siphon_rtp_datapath::Endpoint,
        engine: &DtlsCertificate,
        dst: &str,
    ) -> DtlsCallPlan {
        DtlsCallPlan {
            tls_ids: super::super::SessionTlsIds::default(),
            plain_endpoint: other.id,
            plain_source: SourceFilter::Any,
            plain_dst: "192.0.2.9:4000".parse().expect("addr"),
            secure_endpoint: own.id,
            secure_source: SourceFilter::Any,
            secure_dst: dst.parse().expect("addr"),
            secure_local: own.local_addr,
            certificate: engine.clone(),
            role: DtlsRole::Server,
            peer_fingerprint: DtlsCertificate::generate().expect("cert").fingerprint(),
            gate_on_ice: false,
            latch_off: false,
            ice_validated: None,
            plain_rtcp: None,
        }
    }

    fn leg() -> SecureLeg {
        let key = || SrtpKeyMaterial::generate().expect("key");
        SecureLeg::new(&key(), &key())
    }

    async fn bridge() -> (DtlsBridge<UdpLoopbackDatapath>, EndpointId, EndpointId) {
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("near");
        let far = datapath.alloc_endpoint().await.expect("far");
        let engine = DtlsCertificate::generate().expect("cert");
        let bridge = DtlsBridge::new(datapath);
        bridge.register_both(
            plan(&near, &far, &engine, "192.0.2.1:4000"),
            plan(&far, &near, &engine, "192.0.2.2:4000"),
        );
        (bridge, near.id, far.id)
    }

    /// Key both associations' slots, as their handshakes would.
    fn key_both(bridge: &DtlsBridge<UdpLoopbackDatapath>, near: EndpointId, far: EndpointId) {
        for endpoint in [near, far] {
            let slot = bridge.flows.get(&endpoint).expect("flow").secure.clone();
            *slot.lock().expect("slot") = Some(leg());
        }
    }

    fn pipeline(bridge: &DtlsBridge<UdpLoopbackDatapath>, endpoint: EndpointId) -> bool {
        bridge
            .flows
            .get(&endpoint)
            .is_some_and(|flow| matches!(flow.direction, Direction::Pipeline { .. }))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nothing_is_held_before_both_handshakes_have_keyed() {
        let (bridge, near, far) = bridge().await;
        // RFC 5764 §4.2: no SRTP keys before the handshake.
        assert_eq!(
            bridge.hold_both_view(near, far).err(),
            Some("the DTLS handshake has not completed")
        );
        assert!(bridge
            .hold_both(
                (near, far),
                (PipelineTarget::DataOnly, PipelineTarget::DataOnly)
            )
            .is_err());
        assert!(!pipeline(&bridge, near) && !pipeline(&bridge, far));
        assert_eq!(bridge.session_count(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hold_moves_both_legs_out_and_the_release_puts_the_same_legs_back() {
        let (bridge, near, far) = bridge().await;
        key_both(&bridge, near, far);
        let view = bridge.hold_both_view(near, far).expect("both keyed");
        assert_eq!(view.0.gate, SourceFilter::Any);
        assert_eq!(
            view.0.destination,
            Some("192.0.2.1:4000".parse().expect("addr"))
        );
        assert_eq!(
            view.1.destination,
            Some("192.0.2.2:4000".parse().expect("addr"))
        );

        let (near_held, far_held) = bridge
            .hold_both(
                (near, far),
                (PipelineTarget::DataOnly, PipelineTarget::DataOnly),
            )
            .expect("held");
        assert!(pipeline(&bridge, near) && pipeline(&bridge, far));
        let slot_empty = |endpoint: EndpointId| {
            bridge
                .flows
                .get(&endpoint)
                .is_some_and(|flow| flow.secure.lock().is_ok_and(|leg| leg.is_none()))
        };
        assert!(
            slot_empty(near) && slot_empty(far),
            "the keys left both flows' slots"
        );
        assert!(
            bridge.has_key(near) && bridge.has_key(far),
            "each association still counts as keyed: its key is the actor's now"
        );
        // Retained for a renegotiation, the very objects the actor was given.
        for (endpoint, held) in [(near, &near_held), (far, &far_held)] {
            let retained = bridge.retained(endpoint).expect("retained");
            assert!(Arc::ptr_eq(&retained, &held.leg));
        }
        // Both associations stay running: the hold starts no handshake (RFC 8842 §5.5).
        assert_eq!(bridge.session_count(), 2);
        // A second hold finds nothing relaying.
        assert!(bridge.hold_both_view(near, far).is_err());

        let take =
            |held: &BothLegHeld| std::mem::replace(&mut *held.leg.lock().expect("leg"), leg());
        let back = |leg: SecureLeg| BothLegGiveBack {
            leg,
            gate: SourceFilter::Any,
            next_toward: None,
            taps: HeldTaps::default(),
        };
        bridge
            .release_both(
                (near, far),
                (back(take(&near_held)), back(take(&far_held))),
                false,
            )
            .expect("released");
        assert!(!pipeline(&bridge, near) && !pipeline(&bridge, far));
        assert!(bridge.has_key(near) && bridge.has_key(far));
        assert!(bridge.retained(near).is_none() && bridge.retained(far).is_none());
        // Each flow opens under its own association and seals under the other's: A's flow's peer is
        // B's slot, and the reverse.
        let slot = |endpoint: EndpointId| bridge.flows.get(&endpoint).expect("flow").secure.clone();
        let peer = |endpoint: EndpointId| match bridge
            .flows
            .get(&endpoint)
            .expect("flow")
            .plain_leg
            .clone()
        {
            Some(PeerLeg::Dtls(slot)) => slot,
            _ => panic!("a relaying flow toward the other association"),
        };
        assert!(Arc::ptr_eq(&peer(near), &slot(far)));
        assert!(Arc::ptr_eq(&peer(far), &slot(near)));
        assert!(bridge.hold_both_view(near, far).is_ok(), "relaying again");
    }

    /// `own`'s plan toward `other`'s association, its peer authenticated by `peer`; with `ice`, the
    /// leg is managed by ICE and its pair is what `ice` publishes.
    fn plan_of(
        own: &siphon_rtp_datapath::Endpoint,
        other: &siphon_rtp_datapath::Endpoint,
        (engine, peer): (&DtlsCertificate, &DtlsCertificate),
        dst: &str,
        ice: Option<tokio::sync::watch::Receiver<Option<SocketAddr>>>,
    ) -> DtlsCallPlan {
        DtlsCallPlan {
            peer_fingerprint: peer.fingerprint(),
            gate_on_ice: ice.is_some(),
            ice_validated: ice,
            ..plan(own, other, engine, dst)
        }
    }

    /// Hold both legs and give them back at once, A's actor having learned `learned`.
    fn hold_and_release(
        bridge: &DtlsBridge<UdpLoopbackDatapath>,
        (near, far): (EndpointId, EndpointId),
        learned: crate::reply_latch::SymmetricLatch,
    ) {
        let (near_held, far_held) = bridge
            .hold_both(
                (near, far),
                (PipelineTarget::DataOnly, PipelineTarget::DataOnly),
            )
            .expect("held");
        let take =
            |held: &BothLegHeld| std::mem::replace(&mut *held.leg.lock().expect("leg"), leg());
        let back = |leg: SecureLeg, latch| BothLegGiveBack {
            leg,
            gate: SourceFilter::Any,
            next_toward: None,
            taps: HeldTaps {
                latch,
                ..HeldTaps::default()
            },
        };
        bridge
            .release_both(
                (near, far),
                (
                    back(take(&near_held), learned),
                    back(take(&far_held), Default::default()),
                ),
                false,
            )
            .expect("released");
    }

    /// Whether `endpoint`'s latch refuses an authenticated stream under a new SSRC from `stranger`.
    fn refuses_stranger(
        bridge: &DtlsBridge<UdpLoopbackDatapath>,
        endpoint: EndpointId,
        stranger: &str,
    ) -> bool {
        let latch = bridge
            .flows
            .get(&endpoint)
            .and_then(|flow| flow.latch.clone())
            .expect("the leg is latched");
        latch.admit(stranger.parse().expect("addr"), Some(0x0D0D_0001), 0)
            == super::super::latch::Admission::Refused
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stream_the_actor_learned_is_the_latch_after_the_release_and_a_repeated_answer() {
        // Held before any RTP reached the bridge: the actor learned A's stream, from a rebind of the
        // signalled port. The release hands the bridge the stream, the source and the reply, and a
        // repeated answer keeps all three, so a stranger SSRC from another port is dropped.
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("near");
        let far = datapath.alloc_endpoint().await.expect("far");
        let engine = DtlsCertificate::generate().expect("cert");
        let (peer_a, peer_b) = (
            DtlsCertificate::generate().expect("cert"),
            DtlsCertificate::generate().expect("cert"),
        );
        let bridge = DtlsBridge::new(datapath);
        let register = || {
            bridge.register_both(
                plan_of(&near, &far, (&engine, &peer_a), "192.0.2.1:4000", None),
                plan_of(&far, &near, (&engine, &peer_b), "192.0.2.2:4000", None),
            )
        };
        register();
        key_both(&bridge, near.id, far.id);
        let rebound: SocketAddr = "192.0.2.1:4010".parse().expect("addr");
        let mut learned = crate::reply_latch::SymmetricLatch::default();
        learned.admit(rebound, Some(0x0A0A_0A0A), 0);
        hold_and_release(&bridge, (near.id, far.id), learned);
        assert_eq!(bridge.latched_source(near.id), Some(rebound));
        let reply = |bridge: &DtlsBridge<UdpLoopbackDatapath>| {
            bridge
                .destinations
                .get(&near.id)
                .and_then(|destination| *destination.borrow())
        };
        assert_eq!(
            reply(&bridge),
            Some(rebound),
            "the reply follows the rebind"
        );
        register();
        assert_eq!(bridge.latched_source(near.id), Some(rebound));
        assert_eq!(reply(&bridge), Some(rebound));
        assert!(refuses_stranger(&bridge, near.id, "192.0.2.1:4020"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_leg_that_leaves_ice_relays_latched_after_the_release() {
        // An ICE leg carries no latch (its pair is ICE's, §4 layer 4). A re-offer that drops ICE but
        // keeps the association, answered while the actor holds the call, must leave the leg latched
        // by the time it relays again.
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("near");
        let far = datapath.alloc_endpoint().await.expect("far");
        let engine = DtlsCertificate::generate().expect("cert");
        let (peer_a, peer_b) = (
            DtlsCertificate::generate().expect("cert"),
            DtlsCertificate::generate().expect("cert"),
        );
        let signalled = "192.0.2.1:4000";
        let pair = tokio::sync::watch::Sender::new(Some(signalled.parse().expect("addr")));
        let bridge = DtlsBridge::new(datapath);
        bridge.register_both(
            plan_of(
                &near,
                &far,
                (&engine, &peer_a),
                signalled,
                Some(pair.subscribe()),
            ),
            plan_of(&far, &near, (&engine, &peer_b), "192.0.2.2:4000", None),
        );
        key_both(&bridge, near.id, far.id);
        assert!(bridge
            .flows
            .get(&near.id)
            .is_some_and(|flow| flow.latch.is_none()));
        let (near_held, far_held) = bridge
            .hold_both(
                (near.id, far.id),
                (PipelineTarget::DataOnly, PipelineTarget::DataOnly),
            )
            .expect("held");
        assert!(bridge.renegotiate(&plan_of(&near, &far, (&engine, &peer_a), signalled, None)));
        let source: SocketAddr = signalled.parse().expect("addr");
        let mut learned = crate::reply_latch::SymmetricLatch::default();
        learned.admit(source, Some(0x0A0A_0A0A), 0);
        let take =
            |held: &BothLegHeld| std::mem::replace(&mut *held.leg.lock().expect("leg"), leg());
        let back = |leg: SecureLeg, latch| BothLegGiveBack {
            leg,
            gate: SourceFilter::Any,
            next_toward: None,
            taps: HeldTaps {
                latch,
                ..HeldTaps::default()
            },
        };
        bridge
            .release_both(
                (near.id, far.id),
                (
                    back(take(&near_held), learned),
                    back(take(&far_held), Default::default()),
                ),
                false,
            )
            .expect("released");
        assert_eq!(bridge.latched_source(near.id), Some(source));
        assert!(refuses_stranger(&bridge, near.id, "192.0.2.1:4020"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_leg_whose_association_was_replaced_relays_latched_after_the_release() {
        // A re-offer with a new certificate while the actor holds the call starts a new association
        // on A's leg (RFC 8842 §3.1), registered as a pipeline leg. When the release turns it back
        // into a relaying leg, it must carry a latch like any leg without ICE.
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("near");
        let far = datapath.alloc_endpoint().await.expect("far");
        let engine = DtlsCertificate::generate().expect("cert");
        let (peer_a, peer_b) = (
            DtlsCertificate::generate().expect("cert"),
            DtlsCertificate::generate().expect("cert"),
        );
        let signalled = "192.0.2.1:4000";
        let bridge = DtlsBridge::new(datapath);
        bridge.register_both(
            plan_of(&near, &far, (&engine, &peer_a), signalled, None),
            plan_of(&far, &near, (&engine, &peer_b), "192.0.2.2:4000", None),
        );
        key_both(&bridge, near.id, far.id);
        let (near_held, far_held) = bridge
            .hold_both(
                (near.id, far.id),
                (PipelineTarget::DataOnly, PipelineTarget::DataOnly),
            )
            .expect("held");
        let renewed = DtlsCertificate::generate().expect("cert");
        let replacing = plan_of(&near, &far, (&engine, &renewed), signalled, None);
        assert!(!bridge.renegotiate(&replacing), "a new association");
        bridge.retire_unless_kept(&replacing);
        bridge.register_for_pipeline(replacing, PipelineTarget::DataOnly);
        let source: SocketAddr = signalled.parse().expect("addr");
        let mut learned = crate::reply_latch::SymmetricLatch::default();
        learned.admit(source, Some(0x0A0A_0A0A), 0);
        let take =
            |held: &BothLegHeld| std::mem::replace(&mut *held.leg.lock().expect("leg"), leg());
        let back = |leg: SecureLeg, latch| BothLegGiveBack {
            leg,
            gate: SourceFilter::Any,
            next_toward: None,
            taps: HeldTaps {
                latch,
                ..HeldTaps::default()
            },
        };
        bridge
            .release_both(
                (near.id, far.id),
                (
                    back(take(&near_held), learned),
                    back(take(&far_held), Default::default()),
                ),
                false,
            )
            .expect("released");
        assert_eq!(bridge.latched_source(near.id), Some(source));
        assert!(refuses_stranger(&bridge, near.id, "192.0.2.1:4020"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_release_of_a_call_that_is_not_held_changes_nothing() {
        let (bridge, near, far) = bridge().await;
        key_both(&bridge, near, far);
        let back = || BothLegGiveBack {
            leg: leg(),
            gate: SourceFilter::Any,
            next_toward: None,
            taps: HeldTaps::default(),
        };
        assert_eq!(
            bridge.release_both((near, far), (back(), back()), false),
            Err("the DTLS leg is not held")
        );
        assert!(bridge.hold_both_view(near, far).is_ok());
    }
}
