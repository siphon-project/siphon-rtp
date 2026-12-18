//! Two DTLS-SRTP associations bridged under one call (`PipelineKind::DtlsBoth`): a WebRTC caller and
//! a WebRTC callee, each terminated by the engine with its own handshake, fingerprint and setup role
//! (RFC 5764 §4, RFC 5763 §5, RFC 8842), and neither party's keying ever shown to the other.
//!
//! It is the DTLS twin of the SDES transcrypt (`PipelineKind::DtlsOffererTranscrypt`), built from the
//! same flow: each endpoint is a relaying secure flow ([`Direction::Decrypt`]) with its own `dtls_in`,
//! its own driver and its own [`Association`], and its other-side slot ([`PeerLeg::Dtls`]) is the
//! very leg the *other* association's driver fills. Per datagram: the RFC 7983 demux hands a DTLS
//! record to the flow's own session; SRTP/SRTCP is unprotected under the sender's association and
//! protected under the receiver's (RFC 3711 on both), the payload never decoded. Until both legs
//! are keyed nothing crosses, and what arrives meanwhile is dropped as pre-key, never as a stranger.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use siphon_rtp_datapath::{Datapath, EndpointId};
use siphon_rtp_srtp::leg::SecureLeg;

use crate::dtls_session::{spawn_session, DriverPlan, SessionOutcome};
use crate::egress_track::EgressTrack;
use crate::ingress::RefusalLog;

use super::latch::{latch_for, IngressLatch};
use super::{
    Association, Direction, DtlsBridge, DtlsCallPlan, Flow, SecureDestination, SharedPlainLeg,
    SharedSecureLeg, INBOUND_CAPACITY,
};

/// The leg on the far side of a relaying flow's second transform: what the flow re-keys a datagram
/// for after its own association opened it (or, on a plain flow, opens it with first).
#[derive(Clone)]
pub(crate) enum PeerLeg {
    /// A peer keyed by SDES (RFC 4568), which has its leg from the SDP, before any packet.
    Sdes(SharedPlainLeg),
    /// A peer keyed by its own DTLS association (RFC 5764), whose leg is `None` until that
    /// association's handshake fills it.
    Dtls(SharedSecureLeg),
}

impl PeerLeg {
    /// The SDES leg, when the peer is keyed by SDES.
    pub(crate) fn sdes(&self) -> Option<SharedPlainLeg> {
        match self {
            Self::Sdes(leg) => Some(leg.clone()),
            Self::Dtls(_) => None,
        }
    }

    /// Whether the other side is a DTLS association of its own.
    pub(crate) fn is_dtls(&self) -> bool {
        matches!(self, Self::Dtls(_))
    }

    /// Whether a datagram could be re-keyed for the peer now. An SDES peer always can; a DTLS peer
    /// once its handshake completed (RFC 5764 §4.2: no SRTP keys before then).
    pub(crate) fn is_keyed(&self) -> bool {
        match self {
            Self::Sdes(_) => true,
            Self::Dtls(leg) => leg.lock().is_ok_and(|guard| guard.is_some()),
        }
    }

    /// Run `transform` on the peer's leg. `None` when a DTLS peer is not keyed yet, or the leg's
    /// mutex is poisoned, which is logged.
    pub(crate) fn with<R>(&self, transform: impl FnOnce(&mut SecureLeg) -> R) -> Option<R> {
        match self {
            Self::Sdes(leg) => match leg.lock() {
                Ok(mut leg) => Some(transform(&mut leg)),
                Err(_) => {
                    tracing::error!("DTLS bridge SDES-leg mutex poisoned; dropping packet");
                    None
                }
            },
            Self::Dtls(leg) => match leg.lock() {
                Ok(mut guard) => guard.as_mut().map(transform),
                Err(_) => {
                    tracing::error!("DTLS bridge peer-association mutex poisoned; dropping packet");
                    None
                }
            },
        }
    }
}

/// One leg's association as the bridge runs it: the slot its driver keys, the mailbox its DTLS
/// records go to, and where its peer is.
struct LegRuntime {
    secure: SharedSecureLeg,
    dtls_in: flume::Sender<bytes::Bytes>,
    destination: SecureDestination,
    /// The association was already running and is kept (RFC 8842 §5.5: no new handshake).
    kept: bool,
    /// The leg's symmetric reply latch, when it carries one (`latch.rs`).
    latch: Option<Arc<IngressLatch>>,
}

impl<D: Datapath + Clone + 'static> DtlsBridge<D> {
    /// Register a call whose **both** legs are DTLS-SRTP, each terminated by the engine: `near` is
    /// the caller's association, `far` the callee's. Each plan's `secure_*` fields, role, certificate,
    /// fingerprint and ICE gate describe that leg; its `plain_*` fields are not read, because the
    /// other side of each leg is the other plan's secure endpoint, and both peers multiplex RTCP
    /// (RFC 5764 §4.1 keys a separate RTCP component with an association of its own, which the
    /// engine refuses before it gets here).
    ///
    /// Calling it again is a renegotiation: a leg whose peer fingerprint and engine role are
    /// unchanged keeps its running association (RFC 8842 §3.1, §5.5) and only its gate and
    /// destination follow the new plan; a leg whose identity changed starts a new handshake, and the
    /// other leg relays toward it once it keys. Taps, interception and payload-type maps are the
    /// call's, so they stay on the rebuilt flows. The caller installs `FlowAction::Redirect` on both
    /// endpoints and tears the call down with [`Self::deregister`].
    ///
    /// Returns the secure endpoints whose association was kept. An install that fails after this
    /// leaves those registered (their flow, key and session): the party never handshakes again
    /// (RFC 8842 §5.5), so a retried answer must find them, and only the legs this call started are
    /// taken back.
    pub fn register_both(&self, near: DtlsCallPlan, far: DtlsCallPlan) -> Vec<EndpointId> {
        let (near_endpoint, far_endpoint) = (near.secure_endpoint, far.secure_endpoint);
        // Neither endpoint keeps a stream of a previous shape: no bundled video, no plain RTCP port.
        for endpoint in [near_endpoint, far_endpoint] {
            self.detach_video(endpoint);
            let previous_rtcp = self
                .flows
                .get(&endpoint)
                .and_then(|flow| flow.rtcp_out.map(|(rtcp, _)| rtcp));
            if let Some(rtcp) = previous_rtcp {
                self.flows.remove(&rtcp);
            }
        }
        let near_gate = near.secure_source;
        let far_gate = far.secure_source;
        let near_leg = self.keep_or_start(near);
        let far_leg = self.keep_or_start(far);
        self.insert_both_flow(
            (near_endpoint, near_gate, &near_leg),
            (far_endpoint, &far_leg),
        );
        self.insert_both_flow(
            (far_endpoint, far_gate, &far_leg),
            (near_endpoint, &near_leg),
        );
        [(near_endpoint, &near_leg), (far_endpoint, &far_leg)]
            .into_iter()
            .filter(|(_, leg)| leg.kept)
            .map(|(endpoint, _)| endpoint)
            .collect()
    }

    /// Keep the association running on `plan`'s secure endpoint when it is the one `plan` describes
    /// and a relaying flow holds its key, or retire whatever is there and start a new one; and give
    /// the leg the reply latch this registration of it carries.
    fn keep_or_start(&self, mut plan: DtlsCallPlan) -> LegRuntime {
        plan.plain_rtcp = None;
        // Decided before the leg is re-pointed, from the latch of the registration this replaces.
        let previous = self
            .flows
            .get(&plan.secure_endpoint)
            .and_then(|flow| flow.latch.clone());
        let (latch, _) = latch_for(&plan, previous.as_deref(), self.datapath.now_micros());
        let mut leg = self.keep_or_start_association(plan);
        if let Some(latch) = &latch {
            latch.bind(leg.destination.clone());
        }
        if leg.kept {
            // The reply stays where the replaced latch steered it, which re-pointing the leg reset to
            // the signalled address.
            if let Some(latch) = &latch {
                latch.publish_adopted();
            }
        } else if let Some(latch) = &latch {
            // A new association starts at the signalled address (RFC 5763 §5: its handshake goes
            // where the SDP says, and no record of it has authenticated anything yet). The bar on a
            // superseded transport, the stream the replaced latch learned and the source it adopted
            // all hold only under the association they were learned under (RFC 3711 §3.3, RFC 5764
            // §4.2: a new association's keys authenticate only its party).
            latch.forget_association();
        }
        leg.latch = latch;
        leg
    }

    /// The association half of [`Self::keep_or_start`].
    fn keep_or_start_association(&self, plan: DtlsCallPlan) -> LegRuntime {
        let relaying = self.flows.get(&plan.secure_endpoint).and_then(|flow| {
            match &flow.direction {
                Direction::Decrypt { dtls_in } => Some((flow.secure.clone(), dtls_in.clone())),
                // A pipeline flow's key is in its actor, not in the flow: that association cannot be
                // turned into a relaying one here, so a switch from the media twin starts afresh.
                Direction::Encrypt | Direction::Pipeline { .. } => None,
            }
        });
        if let Some((secure, dtls_in)) = relaying {
            // `renegotiate` re-gates the flow and re-points the destination and the ICE follower; it
            // is `false` when the association's identity changed (RFC 8842 §3.1).
            if self.renegotiate(&plan) {
                if let Some(destination) = self
                    .destinations
                    .get(&plan.secure_endpoint)
                    .map(|entry| entry.value().clone())
                {
                    return LegRuntime {
                        secure,
                        dtls_in,
                        destination,
                        kept: true,
                        latch: None,
                    };
                }
            }
        }
        self.start_association(plan)
    }

    /// A new association on `plan`'s secure endpoint, its driver keying a fresh slot.
    fn start_association(&self, plan: DtlsCallPlan) -> LegRuntime {
        self.retire(plan.secure_endpoint);
        self.associations
            .insert(plan.secure_endpoint, Association::of(&plan));
        let secure: SharedSecureLeg = Arc::new(Mutex::new(None));
        let destination: SecureDestination = Arc::new(tokio::sync::watch::Sender::new(
            self.initial_destination(&plan),
        ));
        // Bounded: a stalled association drops the newest record, which DTLS retransmits.
        let (dtls_in, inbound) = flume::bounded(INBOUND_CAPACITY);
        let session = spawn_session(DriverPlan {
            datapath: self.datapath.clone(),
            secure_endpoint: plan.secure_endpoint,
            destination: destination.clone(),
            inbound,
            certificate: plan.certificate,
            role: plan.role,
            peer_fingerprint: plan.peer_fingerprint,
            outcome: SessionOutcome::Relay {
                secure: secure.clone(),
                signal: self.key_signal.clone(),
            },
            floor_channel: self
                .floor_channels
                .get(&plan.secure_endpoint)
                .map(|channel| channel.clone()),
            keying: None,
        });
        self.sessions.insert(plan.secure_endpoint, session);
        self.follow(
            plan.secure_endpoint,
            plan.ice_validated,
            Some(destination.clone()),
        );
        self.destinations
            .insert(plan.secure_endpoint, destination.clone());
        LegRuntime {
            secure,
            dtls_in,
            destination,
            kept: false,
            latch: None,
        }
    }

    /// Where a new association on `plan`'s endpoint starts sending. A leg gated on ICE keeps the pair
    /// the displaced association was using (RFC 8445 §9.3: a new DTLS association does not restart
    /// ICE), or waits for one; any other leg starts at its signalled address.
    pub(super) fn initial_destination(&self, plan: &DtlsCallPlan) -> Option<SocketAddr> {
        if !plan.gate_on_ice {
            return Some(plan.secure_dst);
        }
        self.destinations
            .get(&plan.secure_endpoint)
            .and_then(|destination| *destination.borrow())
    }

    /// Install the flow of one leg of a both-DTLS call: what arrives from `own`'s peer is opened
    /// under `own`'s association and sealed under `other`'s, toward wherever `other`'s peer is now.
    fn insert_both_flow(
        &self,
        (endpoint, gate, own): (EndpointId, siphon_rtp_datapath::SourceFilter, &LegRuntime),
        (other_endpoint, other): (EndpointId, &LegRuntime),
    ) {
        let previous = self.flows.get(&endpoint).map(|flow| {
            // The stream toward the other peer continues only while the association it is sealed
            // under does (RFC 3711 §3.3.1: a reused index under the same key is refused).
            let toward_same_peer =
                other.kept && flow.plain_leg.as_ref().is_some_and(PeerLeg::is_dtls);
            (
                flow.x3.clone(),
                // Without the taps whose consumer has gone, as at every hand-over
                // (src/plain_tap.rs): a removed recording or tee is not handed back.
                flow.plain_taps.clone().live(),
                flow.payload_type_map.clone(),
                flow.rtp_closed,
                toward_same_peer.then(|| flow.track.clone()),
            )
        });
        let (x3, plain_taps, payload_type_map, rtp_closed, track) = previous.unwrap_or_default();
        // This leg's own association restarted: its peer handshook anew and may restart its streams
        // anywhere, inside the reorder tolerance included. The engine knows, so it does not guess: the
        // incoming numbering is forgotten and the outgoing high-water marks toward the kept peer stay.
        if !own.kept {
            if let Some(track) = &track {
                track.forget_incoming();
            }
        }
        // Guarded: the other peer's association may outlive a re-key of this one, and this peer's
        // new association may restart its stream's numbering under the same SSRC. The kept context
        // toward the other peer would refuse those indices as reused (RFC 3711 §3.3.1), so the flow
        // renumbers a restart past what that context sent (RFC 3550 §7.1).
        let track = track.unwrap_or_else(|| self.track_replacing(endpoint, EgressTrack::guarded()));
        self.flows.insert(
            endpoint,
            Flow {
                direction: Direction::Decrypt {
                    dtls_in: own.dtls_in.clone(),
                },
                accepted_source: gate,
                out_endpoint: other_endpoint,
                // Toward the other DTLS peer: follows that leg's ICE, so it is read per packet.
                out_dst: None,
                secure_dst: Some(other.destination.clone()),
                secure: own.secure.clone(),
                plain_leg: Some(PeerLeg::Dtls(other.secure.clone())),
                x3,
                plain_taps,
                rtcp_only: false,
                rtcp_of: None,
                refusals: Arc::new(RefusalLog::default()),
                video: None,
                rtp_closed,
                // Both peers multiplex: RTCP goes where RTP goes, as SRTCP.
                rtcp_out: None,
                track,
                payload_type_map,
                latch: own.latch.clone(),
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_sdes_peer_is_keyed_from_the_start_and_a_dtls_peer_once_its_handshake_fills_it() {
        let key = || siphon_rtp_srtp::sdes::SrtpKeyMaterial::generate().expect("key");
        let sdes = PeerLeg::Sdes(Arc::new(Mutex::new(SecureLeg::new(&key(), &key()))));
        assert!(sdes.is_keyed());
        assert!(!sdes.is_dtls());
        assert!(sdes.sdes().is_some());
        assert_eq!(sdes.with(|_| 7), Some(7));

        let slot: SharedSecureLeg = Arc::new(Mutex::new(None));
        let dtls = PeerLeg::Dtls(slot.clone());
        assert!(dtls.is_dtls());
        assert!(dtls.sdes().is_none());
        assert!(
            !dtls.is_keyed(),
            "no SRTP keys before the handshake (RFC 5764 §4.2)"
        );
        assert_eq!(dtls.with(|_| 7), None);
        *slot.lock().expect("slot") = Some(SecureLeg::new(&key(), &key()));
        assert!(dtls.is_keyed());
        assert_eq!(dtls.with(|_| 7), Some(7));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_leg_bridged_to_a_second_dtls_association_is_not_held_in_the_actor() {
        use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
        use siphon_rtp_datapath::SourceFilter;
        use siphon_rtp_dtls::{DtlsCertificate, DtlsRole};
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("near");
        let far = datapath.alloc_endpoint().await.expect("far");
        let engine = DtlsCertificate::generate().expect("cert");
        let plan = |own: &siphon_rtp_datapath::Endpoint,
                    other: &siphon_rtp_datapath::Endpoint,
                    dst: &str| DtlsCallPlan {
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
        };
        let bridge = DtlsBridge::new(datapath.clone());
        bridge.register_both(
            plan(&near, &far, "192.0.2.1:4000"),
            plan(&far, &near, "192.0.2.2:4000"),
        );
        // Each association owns only its own leg's flow: the other leg's flow relays toward it but
        // decrypts under its own association, so a rollback keeping one never keeps the other.
        assert_eq!(bridge.association_endpoints(near.id), vec![near.id]);
        assert_eq!(bridge.association_endpoints(far.id), vec![far.id]);
        // The hold hands one association's key to the actor; the other leg would relay toward it.
        assert_eq!(
            bridge.hold_view(near.id, far.id).err(),
            Some("the DTLS leg is bridged to a second DTLS association")
        );
        assert!(bridge
            .hold(
                near.id,
                far.id,
                crate::dtls_bridge::PipelineTarget::DataOnly
            )
            .is_err());
        assert!(bridge.owns(near.id) && bridge.owns(far.id));
        assert_eq!(bridge.session_count(), 2);
    }

    /// Send one packet and one Sender Report of `ssrc` through `track`, as a flow that relays them.
    fn relay_a_counted_report(track: &crate::egress_track::EgressTrack, ssrc: u32) {
        let mut packet = vec![0x80, 0, 0, 10, 0, 0, 0x06, 0x40];
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend_from_slice(&[0xFF; 160]);
        let _ = track.admit(&packet);
        track.commit();
        let mut report = [0u8; 28];
        let length = siphon_rtp_media::rtcp::write_sender_report(
            ssrc,
            1 << 40,
            1_600,
            100,
            16_000,
            &[],
            &mut report,
        )
        .expect("fits");
        let mut scratch = Vec::new();
        let (_, commit) = crate::egress_track::translate_report(
            Some(track),
            None,
            &report[..length],
            &mut scratch,
        )
        .expect("relayed");
        track.commit_report(commit);
    }

    /// RFC 3550 §6.4.1: the counts of a Sender Report are totals for as long as the SSRC is sent.
    /// A new association of a peer (RFC 8842 §3.1) gives its leg's flow a new track, and the
    /// receiver still reads the stream under the same SSRC: the totals go on to the new track.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_new_association_takes_over_the_sender_totals_of_the_flow_it_replaces() {
        use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
        use siphon_rtp_datapath::SourceFilter;
        use siphon_rtp_dtls::{DtlsCertificate, DtlsRole};
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("near");
        let far = datapath.alloc_endpoint().await.expect("far");
        let engine = DtlsCertificate::generate().expect("cert");
        // A new fingerprint each time: every registration is a new association.
        let plan = |own: &siphon_rtp_datapath::Endpoint, other: &siphon_rtp_datapath::Endpoint| {
            DtlsCallPlan {
                tls_ids: super::super::SessionTlsIds::default(),
                plain_endpoint: other.id,
                plain_source: SourceFilter::Any,
                plain_dst: "192.0.2.9:4000".parse().expect("addr"),
                secure_endpoint: own.id,
                secure_source: SourceFilter::Any,
                secure_dst: "192.0.2.1:4000".parse().expect("addr"),
                secure_local: own.local_addr,
                certificate: engine.clone(),
                role: DtlsRole::Server,
                peer_fingerprint: DtlsCertificate::generate().expect("cert").fingerprint(),
                gate_on_ice: false,
                latch_off: false,
                ice_validated: None,
                plain_rtcp: None,
            }
        };
        let bridge = DtlsBridge::new(datapath.clone());
        bridge.register_both(plan(&near, &far), plan(&far, &near));
        let track_of = |endpoint| bridge.flows.get(&endpoint).expect("flow").track.clone();
        let replaced = track_of(near.id);
        relay_a_counted_report(&replaced, 0x0A0A_0A0A);
        bridge.register_both(plan(&near, &far), plan(&far, &near));
        let track = track_of(near.id);
        assert!(!Arc::ptr_eq(&track, &replaced), "a new track");
        assert_eq!(track.sender_totals().streams_named(), vec![0x0A0A_0A0A]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_re_registration_hands_over_only_the_live_taps() {
        // A removed tap's consumer is gone (its decoder was stopped, src/plain_tap.rs): the flow a
        // re-registration builds takes over the live taps only, as every hand-over does.
        use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
        use siphon_rtp_datapath::SourceFilter;
        use siphon_rtp_dtls::{DtlsCertificate, DtlsRole};
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("near");
        let far = datapath.alloc_endpoint().await.expect("far");
        let engine = DtlsCertificate::generate().expect("cert");
        let fingerprint = DtlsCertificate::generate().expect("cert").fingerprint();
        let plan = |own: &siphon_rtp_datapath::Endpoint, other: &siphon_rtp_datapath::Endpoint| {
            DtlsCallPlan {
                tls_ids: super::super::SessionTlsIds::default(),
                plain_endpoint: other.id,
                plain_source: SourceFilter::Any,
                plain_dst: "192.0.2.9:4000".parse().expect("addr"),
                secure_endpoint: own.id,
                secure_source: SourceFilter::Any,
                secure_dst: "192.0.2.1:4000".parse().expect("addr"),
                secure_local: own.local_addr,
                certificate: engine.clone(),
                role: DtlsRole::Server,
                peer_fingerprint: siphon_rtp_dtls::Fingerprint::new(
                    fingerprint.hash_function.clone(),
                    fingerprint.bytes.clone(),
                ),
                gate_on_ice: false,
                latch_off: false,
                ice_validated: None,
                plain_rtcp: None,
            }
        };
        let bridge = DtlsBridge::new(datapath.clone());
        bridge.register_both(plan(&near, &far), plan(&far, &near));
        let (live, _kept) = flume::bounded(4);
        let (gone, consumer) = flume::bounded(4);
        assert!(bridge.add_plain_tap(near.id, "tee", live));
        assert!(bridge.add_plain_tap(near.id, "rec", gone));
        drop(consumer);
        bridge.register_both(plan(&near, &far), plan(&far, &near));
        assert_eq!(bridge.plain_tap_tags(near.id), vec!["tee".to_string()]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_retired_association_cannot_key_the_one_that_replaced_it() {
        // RFC 8842 §3.1: a new tls-id is a new association. The retired session keyed its own slot;
        // a key it delivers late (its abort lands at its next await) must not reach the new
        // association's slot, nor the other leg's flow that now relays toward it.
        use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
        use siphon_rtp_datapath::SourceFilter;
        use siphon_rtp_dtls::{DtlsCertificate, DtlsRole};
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("near");
        let far = datapath.alloc_endpoint().await.expect("far");
        let engine = DtlsCertificate::generate().expect("cert");
        let near_fingerprint = DtlsCertificate::generate().expect("cert").fingerprint();
        let far_fingerprint = DtlsCertificate::generate().expect("cert").fingerprint();
        let plan = |own: &siphon_rtp_datapath::Endpoint,
                    other: &siphon_rtp_datapath::Endpoint,
                    fingerprint: &siphon_rtp_dtls::Fingerprint,
                    tls_id: &str| DtlsCallPlan {
            tls_ids: super::super::SessionTlsIds {
                peer: Some(tls_id.into()),
                local: None,
            },
            plain_endpoint: other.id,
            plain_source: SourceFilter::Any,
            plain_dst: "192.0.2.9:4000".parse().expect("addr"),
            secure_endpoint: own.id,
            secure_source: SourceFilter::Any,
            secure_dst: "192.0.2.1:4000".parse().expect("addr"),
            secure_local: own.local_addr,
            certificate: engine.clone(),
            role: DtlsRole::Server,
            peer_fingerprint: siphon_rtp_dtls::Fingerprint::new(
                fingerprint.hash_function.clone(),
                fingerprint.bytes.clone(),
            ),
            gate_on_ice: false,
            latch_off: false,
            ice_validated: None,
            plain_rtcp: None,
        };
        let bridge = DtlsBridge::new(datapath.clone());
        bridge.register_both(
            plan(&near, &far, &near_fingerprint, "near-first"),
            plan(&far, &near, &far_fingerprint, "far-first"),
        );
        let retired = bridge.flows.get(&far.id).expect("far flow").secure.clone();
        bridge.register_both(
            plan(&near, &far, &near_fingerprint, "near-first"),
            plan(&far, &near, &far_fingerprint, "far-second"),
        );
        let key = || siphon_rtp_srtp::sdes::SrtpKeyMaterial::generate().expect("key");
        *retired.lock().expect("slot") = Some(SecureLeg::new(&key(), &key()));
        assert!(
            !bridge.has_key(far.id),
            "the late key stays in the retired slot"
        );
        let near_flow = bridge.flows.get(&near.id).expect("near flow");
        assert!(
            !near_flow.plain_leg.as_ref().is_some_and(PeerLeg::is_keyed),
            "the near leg relays toward the new association, not the retired one"
        );
        assert_eq!(bridge.session_count(), 2);
    }
}
