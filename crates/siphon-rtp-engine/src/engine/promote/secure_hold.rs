//! Holding a crypto-bridged call in the decoding media actor.
//!
//! A call on a crypto bridge (`Srtp`, `SrtpOfferer`, `SrtpTranscrypt`, `Dtls`, `DtlsOfferer`, the
//! transcrypt kinds, and `DtlsBoth`, whose two associations are held together in
//! [`dtls_both_hold`](super::dtls_both_hold)) relays
//! SRTP without decoding it, so nothing that needs the audio can attach to it. Holding it moves the
//! two legs' media into a [`MediaCall`] **without a re-INVITE and without rebuilding any crypto
//! state**: the actor takes the very `SecureLeg`s the bridge held (master keys, rollover counters,
//! replay windows and SRTCP index untouched; the DTLS association never leaves the bridge), continues
//! each egress stream under the SSRC, with the next sequence number and a timestamp that has moved on
//! by the elapsed clock, so the party receiving it sees one stream (RFC 3711 §3.3.1, RFC 3550 §5.1),
//! and takes over the taps the bridge flows carried. Releasing is the reverse, in
//! [`secure_release`](super::secure_release).
//!
//! The actor is registered **before** the bridge lets go and starts gated, so there is no instant at
//! which an endpoint has no owner (docs/security-and-nat.md §4). A plain `Passthrough` relay has no
//! such state to carry: a kernel `Forward` cannot renumber a stream, so its actor numbers its own
//! under a fresh SSRC and releasing returns the carrier's stream verbatim, which is a legitimate SSRC
//! change (RFC 3550 §8.2) and is handled by [`Engine::promote_to_processing`].

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use siphon_rtp_codec::factory::CodecSpec;
use siphon_rtp_datapath::{Datapath, EndpointId, SourceFilter};
use siphon_rtp_srtp::leg::SecureLeg;

use crate::dtls_bridge::hold::{DtlsGiveBack, DtlsHeld};
use crate::dtls_bridge::{PipelineTarget, PlainRtcp};
use crate::media_pipeline::{
    EchoProfile, HeldEgress, HeldResume, HeldTaps, MediaCall, MediaControl, RtcpRelay, SecureLegs,
    SecureSide,
};
use crate::srtp_bridge::hold::{CarriedFlow, SharedBridgePlan};
use crate::srtp_bridge::BridgeFlowPlan;

use super::super::negotiate::{
    build_transcode_pair, secure_rtcp_relays, RtcpKeying, TranscodePair,
};
use super::super::{Engine, Leg, Party, PipelineKind, PromotionReason};
use super::held_parties::{held_resume, HeldSide};
use super::party_keying::PartyKeying;
use super::secure_release::HeldCarry;
use crate::engine::ClientId;

/// The refusal token for a call with no far party answered yet.
pub(in crate::engine) const NOT_ANSWERED: &str = "ws-split-not-answered";

/// What a call remembers while a crypto bridge is held in the decoding actor.
#[derive(Clone)]
pub(in crate::engine) struct SecureHold {
    /// The crypto-bridge kind the call goes back to on release. Updated by a re-offer answered while
    /// held, which may resolve to another bridge kind.
    pub(in crate::engine) original: PipelineKind,
    /// Whether the near and far RTP flows latched to the peer's observed source before the hold.
    pub(super) latch: (bool, bool),
    /// An SDES bridge's flows as they were, which release registers again (their gate and destination
    /// are corrected from the actor once it has stopped).
    pub(in crate::engine) plans: Vec<BridgeFlowPlan>,
    /// Endpoints whose ICE was taken off while the call was held, with the gate each was narrowed to
    /// (the address its peer signalled): what a held actor rebuilt after a failed answer starts from,
    /// so an ICE leg's open gate never outlives the check that gated it.
    pub(in crate::engine) narrowed: Vec<(EndpointId, SourceFilter)>,
    /// A DTLS bridge's plain side as it was: its gate, where decrypted media went, and its separate
    /// RTCP port when it has one.
    pub(in crate::engine) plain: Option<(SourceFilter, SocketAddr, Option<PlainRtcp>)>,
    /// The state of an actor stopped for a re-offer's answer, until the replacement has taken it.
    pub(super) carry: Option<Box<HeldCarry>>,
    /// A release of this hold is under way (it awaits the actor's surrender), so a second entry
    /// is a no-op rather than a second release of the same bridge.
    pub(in crate::engine) releasing: bool,
    /// The addresses the two parties signalled (A's, B's) when the actor last took over the call. A
    /// latch learned from a source is only carried while the address it was signalled from stays.
    pub(super) signalled: (Option<SocketAddr>, Option<SocketAddr>),
}

impl std::fmt::Debug for SecureHold {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the legs, whose contexts hold key material.
        formatter
            .debug_struct("SecureHold")
            .field("original", &self.original)
            .finish_non_exhaustive()
    }
}

impl PipelineKind {
    /// The transcoding kind that carries a crypto bridge's call in the media actor — what the call is
    /// while it is held, and what an answer to a re-offer resolves to while it stays held.
    pub(in crate::engine) fn held_twin(self) -> Option<Self> {
        Some(match self {
            Self::Srtp => Self::SrtpMedia,
            Self::SrtpOfferer => Self::SrtpOffererMedia,
            Self::SrtpTranscrypt => Self::SrtpTranscryptMedia,
            Self::Dtls => Self::DtlsMedia,
            Self::DtlsOfferer => Self::DtlsOffererMedia,
            Self::DtlsOffererTranscrypt => Self::DtlsOffererTranscryptMedia,
            Self::DtlsTranscrypt => Self::DtlsTranscryptMedia,
            Self::DtlsBoth => Self::DtlsBothMedia,
            _ => return None,
        })
    }

    /// The one DTLS party of a one-association DTLS bridge (B on a `Dtls` call, A on a `DtlsOfferer`
    /// one; the transcrypt kinds are the same two shapes with the other party keyed by SDES), read off
    /// [`PipelineKind::party_keying`]. Refused by name for a kind that has none, or two.
    pub(super) fn sole_dtls_party(self) -> Result<Party, String> {
        self.party_keying()
            .and_then(PartyKeying::sole_dtls_party)
            .ok_or_else(|| format!("a {self:?} call has no single DTLS party to hold or release"))
    }
}

/// Everything a hold reads off the call record, taken in one pass so the rest runs without the map.
pub(in crate::engine) struct HoldInputs {
    pub(super) owner: ClientId,
    pub(super) from_tag: String,
    pub(super) to_tag: String,
    pub(super) pipeline: PipelineKind,
    pub(super) near: Leg,
    pub(super) far: Leg,
    near_codec: CodecSpec,
    far_codec: CodecSpec,
    near_telephone_event: Option<u8>,
    far_telephone_event: Option<u8>,
    /// The comfort-noise type A's pauses arrive on: the one in the SDP A **received** (B's answer),
    /// RFC 3264 §6.1 / §7.
    near_ingress_comfort_noise: Option<u8>,
    /// The comfort-noise type B's pauses arrive on: the one in the SDP B received (A's offer).
    far_ingress_comfort_noise: Option<u8>,
    /// The legs that are `asymmetric`: whatever rebuilds the actor installs no learning latch there.
    latch_off: super::super::LegLatchOff,
}

/// The two parties' media addresses and gates a hold builds the actor's directions from.
pub(in crate::engine) struct HeldDirections {
    pub(in crate::engine) near_gate: SourceFilter,
    pub(in crate::engine) far_gate: SourceFilter,
    /// Where each party is now.
    pub(in crate::engine) near_dst: SocketAddr,
    pub(in crate::engine) far_dst: SocketAddr,
}

/// An SDES bridge's companion RTCP, as `(gate, destination)` of A's relay then B's: A's is gated to
/// A's source and forwards to B's RTCP address, B's the mirror.
pub(super) type SdesRtcp = ((SourceFilter, SocketAddr), (SourceFilter, SocketAddr));

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The refusals of a split: a call that is not a plain answered two-party call, or that already
    /// has one of the things a split would collide with. Each carries its token first so a controller
    /// can match on it.
    pub(in crate::engine) fn ws_split_refusal(&self, call_id: &str) -> Result<(), String> {
        self.bridge_hold_refusal(call_id, "ws-split")
    }

    /// The same refusals for a takeover of one party from the media actor, under the takeover's own
    /// tokens (`ws-takeover-seated`, `ws-takeover-already-bridged`, `ws-takeover-not-answered`).
    pub(in crate::engine) fn ws_takeover_refusal(&self, call_id: &str) -> Result<(), String> {
        self.bridge_hold_refusal(call_id, "ws-takeover")
    }

    fn bridge_hold_refusal(&self, call_id: &str, family: &str) -> Result<(), String> {
        // A transient claim of a join refused on a verb is not a join; the dispatcher guard (or the
        // hold's own) keeps a join from committing meanwhile.
        let joined = self.joins.peer_of(call_id).is_some();
        let refused = self
            .owned_call_internal(call_id, |call| {
                if matches!(call.pipeline, PipelineKind::Joined | PipelineKind::Lent) || joined {
                    Some((
                        "joined",
                        "the call's leg is joined with another call's in one relay (join_leg); \
                         unjoin_leg first",
                    ))
                } else if call.pipeline == PipelineKind::Seated
                    || call.seat.is_some()
                    || call.seating
                {
                    Some(("seated", "the call's leg is seated in a conference room"))
                } else if call.local_answer.is_some() {
                    Some(("answer-local", "the engine answered this call itself"))
                } else if call.pipeline == PipelineKind::Ws
                    || call.promotion_reasons.contains(&PromotionReason::WsSplit)
                    || call
                        .promotion_reasons
                        .contains(&PromotionReason::WsTakeover)
                    || call.promotion_reasons.contains(&PromotionReason::WsJoin)
                {
                    Some((
                        "already-bridged",
                        "the call already has a WebSocket takeover, a joined bot or a split",
                    ))
                } else if call.is_single_leg() || call.far_codec.is_none() {
                    Some(("not-answered", "the call has no answered far party"))
                } else {
                    None
                }
            })
            .ok_or_else(|| "call no longer exists".to_string())?;
        match refused {
            Some((token, reason)) => Err(format!("{family}-{token}: {reason}")),
            None => Ok(()),
        }
    }

    /// Whether `call_id` is a crypto-bridged call currently held in the decoding actor.
    pub(in crate::engine) fn is_secure_held(&self, call_id: &str) -> bool {
        self.owned_call_internal(call_id, |call| call.secure_hold.is_some())
            .unwrap_or(false)
    }

    pub(in crate::engine) fn hold_inputs(&self, call_id: &str) -> Result<HoldInputs, String> {
        self.owned_call_internal(call_id, |call| {
            Some(HoldInputs {
                owner: call.owner,
                from_tag: call.from_tag.clone(),
                to_tag: call.to_tag.clone()?,
                pipeline: call.pipeline,
                near: call.near,
                far: call.far?,
                near_codec: call.near_codec.clone()?,
                far_codec: call.far_codec.clone()?,
                near_telephone_event: call.near_telephone_event.map(|event| event.payload_type),
                far_telephone_event: call.far_telephone_event,
                near_ingress_comfort_noise: call.far_comfort_noise,
                far_ingress_comfort_noise: call.near_comfort_noise(),
                latch_off: call.latch_off,
            })
        })
        .ok_or_else(|| "call no longer exists".to_string())?
        .ok_or_else(|| format!("{NOT_ANSWERED}: the call has no answered far party"))
    }

    /// The actor's two directions, each built for the codec its party sends and the other receives.
    pub(in crate::engine) fn held_media_call(
        &self,
        call_id: &str,
        inputs: &HoldInputs,
        directions: &HeldDirections,
        latch: bool,
    ) -> Result<MediaCall, String> {
        let (a_to_b, b_to_a) = build_transcode_pair(&TranscodePair {
            near_endpoint: inputs.near.rtp.id,
            near_source: directions.near_gate,
            near_dst: directions.near_dst,
            far_endpoint: inputs.far.rtp.id,
            far_source: directions.far_gate,
            far_dst: directions.far_dst,
            near_codec: &inputs.near_codec,
            far_codec: &inputs.far_codec,
            near_telephone_event: inputs.near_telephone_event,
            far_telephone_event: inputs.far_telephone_event,
            // RFC 3389 §2: each party's comfort-noise type, so its pauses are told from speech. A
            // call restored from a checkpoint negotiated none, as far as the checkpoint records.
            near_comfort_noise: inputs.near_ingress_comfort_noise,
            far_comfort_noise: inputs.far_ingress_comfort_noise,
            // A call that needed any of these would not have resolved to a crypto bridge.
            noise_suppression: false,
            echo: EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
        })
        .map_err(|(direction, reason)| {
            format!("cannot decode the held call ({direction}): {reason}")
        })?;
        Ok(MediaCall::new(
            call_id.to_string(),
            inputs.from_tag.clone(),
            Some(inputs.to_tag.clone()),
            a_to_b,
            b_to_a,
            latch,
        )
        // An `asymmetric` leg never learns, whichever way its actor is rebuilt; the other keeps `latch`.
        .with_leg_latch(
            latch && !inputs.latch_off.near,
            latch && !inputs.latch_off.far,
        ))
    }

    /// Hold a crypto-bridged call in the decoding media actor ([`PromotionReason::WsSplit`]). The
    /// caller has validated ownership and the refusals; nothing is changed when this fails.
    pub(in crate::engine) async fn hold_secure(&self, call_id: &str) -> Result<(), String> {
        let inputs = self.hold_inputs(call_id)?;
        match inputs.pipeline {
            PipelineKind::Srtp | PipelineKind::SrtpOfferer | PipelineKind::SrtpTranscrypt => {
                self.hold_sdes_bridge(call_id, inputs).await
            }
            PipelineKind::Dtls
            | PipelineKind::DtlsOfferer
            | PipelineKind::DtlsOffererTranscrypt
            | PipelineKind::DtlsTranscrypt => self.hold_dtls_bridge(call_id, inputs).await,
            PipelineKind::DtlsBoth => self.hold_dtls_both(call_id, inputs).await,
            other => Err(format!("a {other:?} call is not on a crypto bridge")),
        }
    }

    pub(super) fn record_hold(&self, call_id: &str, hold: SecureHold) {
        if let Some(mut call) = self.calls.get_mut(call_id) {
            if let Some(twin) = hold.original.held_twin() {
                self.set_pipeline(&mut call, twin);
            }
            call.secure_hold = Some(hold);
        }
    }

    // ---- SDES-SRTP bridges ---------------------------------------------------------------------

    /// The actor of a held SDES call: the two directions with the bridge's own legs threaded in as the
    /// kind says, the companion RTCP relays keyed on the same legs (RFC 3711, RFC 5761 §5.1.1), and
    /// gated until it is told where each stream stands.
    pub(super) fn sdes_actor(
        &self,
        call_id: &str,
        (inputs, kind): (&HoldInputs, PipelineKind),
        directions: &HeldDirections,
        latch: bool,
        legs: SecureLegs,
        rtcp: Option<SdesRtcp>,
    ) -> Result<MediaCall, String> {
        let missing = |party: &str| format!("the call's bridge holds no {party} SRTP leg");
        let (near_leg, far_leg) = legs;
        let call = self.held_media_call(call_id, inputs, directions, latch)?;
        let call = match kind {
            PipelineKind::Srtp => {
                call.with_far_secure_leg(far_leg.clone().ok_or_else(|| missing("far"))?)
            }
            PipelineKind::SrtpOfferer => {
                call.with_near_secure_leg(near_leg.clone().ok_or_else(|| missing("near"))?)
            }
            _ => call.with_both_secure_legs(
                near_leg.clone().ok_or_else(|| missing("near"))?,
                far_leg.clone().ok_or_else(|| missing("far"))?,
            ),
        };
        let mut relays = Vec::new();
        if let (Some((near_rtcp, far_rtcp)), Some(((near_gate, far_dst), (far_gate, near_dst)))) =
            (inputs.near.rtcp.zip(inputs.far.rtcp), rtcp)
        {
            let keying = match kind {
                PipelineKind::Srtp => RtcpKeying::Leg(far_leg.ok_or_else(|| missing("far"))?),
                PipelineKind::SrtpOfferer => {
                    RtcpKeying::NearLeg(near_leg.ok_or_else(|| missing("near"))?)
                }
                _ => RtcpKeying::BothLegs {
                    near: near_leg.ok_or_else(|| missing("near"))?,
                    far: far_leg.ok_or_else(|| missing("far"))?,
                },
            };
            relays = secure_rtcp_relays(
                near_rtcp.id,
                near_gate,
                far_dst,
                far_rtcp.id,
                far_gate,
                near_dst,
                &keying,
            );
        }
        Ok(call
            .with_rtcp_relays(relays)
            .with_app_events(self.call_app_queue(call_id))
            .gated_for_hold())
    }

    async fn hold_sdes_bridge(&self, call_id: &str, inputs: HoldInputs) -> Result<(), String> {
        let (near, far) = (inputs.near, inputs.far);
        // A's RTP endpoint first: its flow names both parties, which is how the bridge reads both legs.
        let mut endpoints = vec![near.rtp.id, far.rtp.id];
        let rtcp = near.rtcp.zip(far.rtcp);
        endpoints.extend(rtcp.into_iter().flat_map(|(near, far)| [near.id, far.id]));
        let Some(view) = self.bridge.hold_view(&endpoints) else {
            return Err("the call's SRTP bridge has no flows to hold".to_string());
        };
        let plan = |endpoint: EndpointId| view.plans.iter().find(|plan| plan.endpoint == endpoint);
        let latched = |endpoint: EndpointId| {
            view.latched
                .iter()
                .find(|(latched, _)| *latched == endpoint)
                .map(|(_, source)| *source)
        };
        let (Some(near_plan), Some(far_plan)) = (plan(near.rtp.id), plan(far.rtp.id)) else {
            return Err("the call's SRTP bridge has no RTP flows to hold".to_string());
        };
        let directions = HeldDirections {
            near_gate: near_plan.accepted_source,
            far_gate: far_plan.accepted_source,
            // Where each party is: the source its flow latched, else the address it signalled.
            near_dst: latched(near.rtp.id).unwrap_or(far_plan.out_dst),
            far_dst: latched(far.rtp.id).unwrap_or(near_plan.out_dst),
        };
        let latch = (near_plan.latch, far_plan.latch);
        let sdes_rtcp = match rtcp {
            Some((near_rtcp, far_rtcp)) => {
                let (near_plan, far_plan) = (
                    plan(near_rtcp.id).ok_or("the call's SRTP bridge lost an RTCP flow")?,
                    plan(far_rtcp.id).ok_or("the call's SRTP bridge lost an RTCP flow")?,
                );
                Some((
                    (near_plan.accepted_source, near_plan.out_dst),
                    (far_plan.accepted_source, far_plan.out_dst),
                ))
            }
            None => None,
        };
        let call = self.sdes_actor(
            call_id,
            (&inputs, inputs.pipeline),
            &directions,
            latch.0 || latch.1,
            (view.near_leg.clone(), view.far_leg.clone()),
            sdes_rtcp,
        )?;
        // An ICE leg's egress waits for the pair ICE validated and then follows it, as the bridge did
        // (RFC 8445 §12.1.1): on an engine without a full agent the actor is built with that leg's
        // egress held, and a follower hands it the validated source once it has taken the call.
        let ice_legs: Vec<EndpointId> = [near.rtp.id, far.rtp.id]
            .into_iter()
            .filter(|endpoint| self.datapath.watch_ice_validated(*endpoint).is_some())
            .collect();
        let call = if self.ice_agents.is_some() {
            call
        } else {
            ice_legs.iter().fold(call, |call, endpoint| {
                call.with_egress_awaiting_ice(*endpoint)
            })
        };
        // Registered first: the endpoints are still the bridge's, so nothing reaches the actor yet,
        // and the instant the bridge lets go the actor is there to take the next datagram.
        self.media
            .register(call, self.datapath.clone(), self.event_sink(inputs.owner));

        let held = self.bridge.hold(&endpoints);
        let flow = |endpoint: EndpointId| held.iter().find(|flow| flow.endpoint == endpoint);
        let resume = HeldResume {
            toward_a: HeldEgress {
                last: flow(far.rtp.id).and_then(|flow| flow.last),
                destination: Some(directions.near_dst),
                ..HeldEgress::default()
            },
            toward_b: HeldEgress {
                last: flow(near.rtp.id).and_then(|flow| flow.last),
                destination: Some(directions.far_dst),
                ..HeldEgress::default()
            },
            taps_a: flow(near.rtp.id)
                .map(|flow| flow.taps.clone())
                .unwrap_or_default(),
            taps_b: flow(far.rtp.id)
                .map(|flow| flow.taps.clone())
                .unwrap_or_default(),
            ungate: true,
        };
        if !self
            .media
            .control(call_id, MediaControl::ResumeHeld(Box::new(resume)))
        {
            // The actor cannot be reached, so it cannot be left owning the call: put the bridge back
            // as it was (nothing was sent by the actor, so no stream needs continuing).
            self.media.stop(call_id).await;
            self.bridge.register_shared(SharedBridgePlan {
                near_leg: view.near_leg,
                far_leg: view.far_leg,
                flows: view.plans,
                carried: held
                    .into_iter()
                    .map(|flow| CarriedFlow {
                        endpoint: flow.endpoint,
                        resume: None,
                        awaiting: false,
                        taps: flow.taps,
                    })
                    .collect(),
            });
            return Err("media actor unavailable".to_string());
        }
        self.follow_actor_ice(call_id, ice_legs);
        self.record_hold(
            call_id,
            SecureHold {
                original: inputs.pipeline,
                latch,
                plans: view.plans,
                narrowed: Vec::new(),
                plain: None,
                carry: None,
                releasing: false,
                signalled: (near.remote_rtp, far.remote_rtp),
            },
        );
        Ok(())
    }

    // ---- DTLS-SRTP bridges ---------------------------------------------------------------------

    /// The relay that carries a DTLS leg's plain peer's separate RTCP port toward the DTLS peer, as
    /// SRTCP on the leg's key once it is delivered (RFC 5761 §5.1.1: the plain peer keeps RTCP on a
    /// port of its own; the DTLS peer multiplexes).
    ///
    /// A plain peer keyed by SDES (`sdes`) sends its separate RTCP as SRTCP, opened under its own leg
    /// first (RFC 3711 §3.4).
    pub(in crate::engine) fn plain_rtcp_relay(
        plain_rtcp: &PlainRtcp,
        secure_endpoint: EndpointId,
        secure_destination: SocketAddr,
        secure_is_near: bool,
        sdes: Option<&Arc<Mutex<SecureLeg>>>,
    ) -> RtcpRelay {
        let relay = RtcpRelay::new(
            plain_rtcp.endpoint,
            plain_rtcp.source,
            secure_endpoint,
            secure_destination,
        )
        // The plain party's reports: the caller's when the DTLS party is the callee.
        .from_party(!secure_is_near)
        .with_pending_secure(SecureSide::Egress);
        match sdes {
            Some(leg) => relay.with_secure_ingress(leg.clone()),
            None => relay,
        }
    }

    async fn hold_dtls_bridge(&self, call_id: &str, inputs: HoldInputs) -> Result<(), String> {
        let (near, far) = (inputs.near, inputs.far);
        let kind = inputs.pipeline;
        // The DTLS party is B on a `Dtls` call and A on a `DtlsOfferer` one.
        let dtls_party = kind.sole_dtls_party()?;
        let secure_is_near = dtls_party == Party::Near;
        let (secure, plain) = if secure_is_near {
            (near, far)
        } else {
            (far, near)
        };
        let dtls = self.dtls_bridge();
        // RFC 5764 §4.2: the actor is built from the leg's SRTP key, which exists only once the DTLS
        // handshake completes. A hold that arrives while it runs waits for it (bounded) rather than
        // refusing; the call can be deleted meanwhile, and nothing has been changed yet.
        if self.await_dtls_key(secure.rtp.id).await != crate::dtls_bridge::KeyWait::Keyed
            && !self.calls.contains_key(call_id)
        {
            return Err("call no longer exists".to_string());
        }
        let view = dtls
            .hold_view(secure.rtp.id, plain.rtp.id)
            .map_err(str::to_string)?;
        let secure_destination = view
            .secure_destination
            .or(secure.remote_rtp)
            .ok_or_else(|| "the DTLS leg has no destination yet".to_string())?;
        let directions = if secure_is_near {
            HeldDirections {
                near_gate: view.secure_gate,
                far_gate: view.plain_gate,
                near_dst: secure_destination,
                far_dst: view.plain_dst,
            }
        } else {
            HeldDirections {
                near_gate: view.plain_gate,
                far_gate: view.secure_gate,
                near_dst: view.plain_dst,
                far_dst: secure_destination,
            }
        };
        let mut call = self.held_media_call(call_id, &inputs, &directions, true)?;
        // A plain party keyed by SDES: the actor takes its leg as the bridge's flows had it.
        if let Some(leg) = &view.plain_leg {
            call = if secure_is_near {
                call.with_far_secure_leg(leg.clone())
            } else {
                call.with_near_secure_leg(leg.clone())
            };
        }
        let mut call = call
            .with_app_events(self.call_app_queue(call_id))
            .gated_for_hold();
        if let Some(rtcp) = &view.plain_rtcp {
            call = call.with_rtcp_relays(vec![Self::plain_rtcp_relay(
                rtcp,
                secure.rtp.id,
                secure_destination,
                secure_is_near,
                view.plain_leg.as_ref(),
            )]);
        }
        self.media
            .register(call, self.datapath.clone(), self.event_sink(inputs.owner));

        let party = dtls_party.keyed_party();
        let held = match dtls.hold(
            secure.rtp.id,
            plain.rtp.id,
            PipelineTarget::Call {
                media: self.media.clone(),
                call_id: call_id.to_string(),
                party,
            },
        ) {
            Ok(held) => held,
            Err(reason) => {
                self.media.stop(call_id).await;
                return Err(reason.to_string());
            }
        };
        let DtlsHeld {
            leg,
            toward_plain,
            toward_secure,
            secure_taps,
            plain_taps,
            plain_leg,
        } = held;
        let secure_side = HeldSide {
            last_toward: toward_secure,
            taps: secure_taps,
            rtcp: None,
        };
        // RTCP toward the plain peer goes to the port it keeps RTCP on.
        let plain_side = HeldSide {
            last_toward: toward_plain,
            taps: plain_taps,
            rtcp: view.plain_rtcp.map(|rtcp| (rtcp.endpoint, rtcp.dst)),
        };
        let resume = if secure_is_near {
            held_resume(&directions, secure_side, plain_side)
        } else {
            held_resume(&directions, plain_side, secure_side)
        };
        // The key follows the resume, and lifts the gate itself.
        let delivered = self.deliver_held_dtls(call_id, resume, &[(dtls_party, leg.clone())]);
        if !delivered {
            // Hand the leg back to the bridge it came from; nothing was sent, so no stream moved.
            self.media.stop(call_id).await;
            self.restore_dtls_untouched(
                &plain,
                secure.rtp.id,
                (view.plain_gate, view.plain_dst, view.plain_rtcp),
                &leg,
                plain_leg,
            );
            return Err("media actor unavailable".to_string());
        }
        // An ICE leg follows the pair ICE selected (RFC 8445 §8.1.1), and a later selection.
        self.follow_actor_ice(call_id, [secure.rtp.id]);
        self.record_hold(
            call_id,
            SecureHold {
                original: kind,
                latch: (false, false),
                plans: Vec::new(),
                narrowed: Vec::new(),
                plain: Some((view.plain_gate, view.plain_dst, view.plain_rtcp)),
                carry: None,
                releasing: false,
                signalled: (near.remote_rtp, far.remote_rtp),
            },
        );
        Ok(())
    }

    /// Put a DTLS leg back after a hold whose actor could not be reached: the actor never ran, and the
    /// leg is taken out of its shared handle whoever else still holds it.
    fn restore_dtls_untouched(
        &self,
        plain: &Leg,
        secure: EndpointId,
        (gate, dst, rtcp): (SourceFilter, SocketAddr, Option<PlainRtcp>),
        leg: &Arc<Mutex<SecureLeg>>,
        plain_leg: Option<Arc<Mutex<SecureLeg>>>,
    ) {
        let dtls = self.dtls_bridge();
        let _ = dtls.take_retained(secure);
        let Some(leg) = super::secure_release::take_leg(leg) else {
            tracing::error!(
                target: "siphon_rtp::media",
                "a DTLS leg could not be taken back from a hold whose actor was unreachable"
            );
            return;
        };
        let give = DtlsGiveBack {
            leg,
            plain_endpoint: plain.rtp.id,
            plain_gate: gate,
            plain_dst: dst,
            plain_rtcp: rtcp,
            positions_lost: false,
            next_toward_plain: None,
            next_toward_secure: None,
            secure_taps: HeldTaps::default(),
            plain_taps: HeldTaps::default(),
            plain_leg,
        };
        if let Err(reason) = dtls.release(secure, give) {
            tracing::error!(target: "siphon_rtp::media", reason, "DTLS leg restore failed");
        }
    }
}
