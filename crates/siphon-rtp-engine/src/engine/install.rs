//! Installing an answered call's media path: ICE on its endpoints, the SRTP and DTLS crypto
//! bridges, the transcoding media actor (plaintext or with a secure far party), the in-datapath
//! plain relay, and the RFC 4103 text stream.

use siphon_rtp_codec::factory::CodecSpec;
use siphon_rtp_datapath::{
    Datapath, EndpointId, FlowAction, ForwardRule, IceAgentMode, IceConfig, LatchPolicy,
};
use siphon_rtp_dtls::DtlsRole;
use siphon_rtp_proto::{CmdResult, Event, ProfileFlags};
use siphon_rtp_srtp::leg::{SecureLeg, SecureLegRollover};
use siphon_rtp_srtp::sdes::CryptoAttribute;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use crate::ice::IceCredentials;
use crate::media_pipeline::{DirectionConfig, EchoProfile, MediaCall, RtcpRelay};
use crate::rtcp_relay::{RtcpRelayCall, RtcpRelayLeg};
use crate::sdp;
use crate::srtp_bridge::{BridgeFlowPlan, BridgeLeg};
use crate::text_pipeline::{TextCall, TextDirectionConfig};

use super::answer::{ingress_rule, with_ptime_override};
use super::negotiate::{
    apply_received_from, bridge_source_filter, build_transcode_pair, filter_component,
    ice_tie_breaker, peer_ice_credentials, RtcpKeying, TranscodePair,
};
use super::{boxed_error_result, Engine, Leg, PipelineKind};

mod dtls;
mod dtls_both;
pub(super) mod lite_ice;

/// Which of a bridged call's two parties are secure, and the key pair that keys each: the engine's
/// own key toward that party (what it advertised in the SDP that party received) and that party's
/// own answered key. At least one side is `Some` — a bridge with neither belongs on the datapath's
/// plain `Forward` path, not on the `Redirect` slow path.
struct BridgeKeying {
    /// The near (A, offerer) party's `(engine key toward A, A's own key)`.
    near: Option<(CryptoAttribute, CryptoAttribute)>,
    /// The far (B, answerer) party's `(engine key toward B, B's own key)`.
    far: Option<(CryptoAttribute, CryptoAttribute)>,
}

/// What every media-pipeline arm of [`Engine::answer`] wires from, resolved once so the arms cannot
/// drift on which address gates or aims a leg: both legs, each peer's effective ingress gate and
/// pre-latch destination (the same pair, see `answer`), and what the far party's SDP negotiated.
#[derive(Clone, Copy)]
pub(super) struct AnswerWiring<'a> {
    pub(super) call_id: &'a str,
    pub(super) from_tag: &'a str,
    pub(super) to_tag: &'a str,
    pub(super) profile: &'a ProfileFlags,
    /// The legs that never learn a source (`asymmetric`), each by its own party's profile.
    pub(super) latch_off: super::LegLatchOff,
    /// The far party's SDP: B's answer, or B's re-offer when A is answering it.
    pub(super) info: &'a sdp::MediaInfo,
    pub(super) near: Leg,
    pub(super) far: Leg,
    pub(super) near_gate_rtp: Option<SocketAddr>,
    pub(super) near_gate_rtcp: Option<SocketAddr>,
    pub(super) far_gate_rtp: SocketAddr,
    pub(super) far_gate_rtcp: SocketAddr,
    pub(super) near_media_dst: Option<SocketAddr>,
    pub(super) near_rtcp_dst: Option<SocketAddr>,
    pub(super) far_media_dst: SocketAddr,
    pub(super) far_rtcp_dst: SocketAddr,
    /// ICE runs on the near (A-facing) leg.
    pub(super) near_ice: bool,
    /// ICE runs on the far (B-facing) leg.
    pub(super) far_ice: bool,
    /// A's codec, with the `ptime=<N>` override applied.
    pub(super) near_codec: Option<&'a CodecSpec>,
    pub(super) near_telephone_event: Option<u8>,
    /// A's negotiated RFC 3389 comfort-noise payload type, if any.
    pub(super) near_comfort_noise: Option<u8>,
    pub(super) ptime_override: Option<u8>,
    /// The engine's DTLS role on a DTLS-SRTP far leg.
    pub(super) dtls_role: DtlsRole,
    /// A terminated DTLS-SRTP offerer: A's fingerprint, which the handshake verifies, the role the
    /// engine answered A with, and the `a=tls-id` values of that association (RFC 8842 §3.1). `None` unless the call is a [`PipelineKind::DtlsOfferer`].
    pub(super) near_dtls: Option<(
        &'a sdp::Fingerprint,
        DtlsRole,
        &'a crate::dtls_bridge::SessionTlsIds,
    )>,
    /// The terminated DTLS offerer bundled a WebRTC data channel with its audio and the engine
    /// answered it: A's MCPTT floor rides it (`NearDtls`).
    pub(super) near_data_channel: bool,
    /// The negotiated directions of the two parties (near, far) of a phone call on an association.
    pub(super) directions: Option<(crate::sdp::MediaDirection, crate::sdp::MediaDirection)>,
    /// The borrowed endpoint of a phone call on an association and the traffic its actor counts for
    /// the borrowing leg ([`crate::leg_traffic`]).
    pub(super) traffic: Option<&'a (EndpointId, std::sync::Arc<crate::leg_traffic::LegTraffic>)>,
    /// Endpoints a full ICE agent runs on; a DTLS handshake waits for a selection only on those.
    pub(super) agent_endpoints: &'a [EndpointId],
}

/// What a transcoding arm of [`Engine::answer`] reads beyond the legs.
struct TranscodeInputs {
    /// A's signalled RTP address.
    a_rtp: SocketAddr,
    near_codec: CodecSpec,
    /// B's codec, with the `ptime=<N>` override applied.
    far_codec: CodecSpec,
}

impl AnswerWiring<'_> {
    /// A's signalled address and both codecs, or the refusal under `context`.
    fn transcode_inputs(&self, context: &str) -> Result<TranscodeInputs, Box<CmdResult>> {
        let Some(a_rtp) = self.near.remote_rtp else {
            return Err(boxed_error_result(
                context,
                &"near leg has no signalled address",
            ));
        };
        let Some(near_codec) = self.near_codec.cloned() else {
            return Err(boxed_error_result(
                context,
                &"offer carried no usable audio codec",
            ));
        };
        let Some(far_codec) = self
            .info
            .primary_codec()
            .map(|codec| with_ptime_override(&codec, self.ptime_override))
        else {
            return Err(boxed_error_result(
                context,
                &"answer carried no usable audio codec",
            ));
        };
        Ok(TranscodeInputs {
            a_rtp,
            near_codec,
            far_codec,
        })
    }

    /// Both transcode directions: each gated to its peer's effective source (the `received-from` IP
    /// when supplied, not a possibly-private `c=`) and aimed at its pre-latch destination, with the
    /// profile's noise suppression, echo cancellation and record-tone detection.
    fn transcode_pair<'b>(&'b self, inputs: &'b TranscodeInputs) -> TranscodePair<'b> {
        TranscodePair {
            near_endpoint: self.near.rtp.id,
            near_source: self.near_gate(self.near_gate_rtp.unwrap_or(inputs.a_rtp)),
            near_dst: self.near_media_dst.unwrap_or(inputs.a_rtp),
            far_endpoint: self.far.rtp.id,
            far_source: self.far_gate(self.far_gate_rtp),
            far_dst: self.far_media_dst,
            near_codec: &inputs.near_codec,
            far_codec: &inputs.far_codec,
            near_telephone_event: self.near_telephone_event,
            far_telephone_event: self
                .info
                .primary_telephone_event()
                .map(|event| event.payload_type),
            near_comfort_noise: self.near_comfort_noise,
            // Known gap, left out of the join work on purpose: the comfort-noise type recognised on
            // B's ingress (the one a join keeps the bot audible across, RFC 3389) is matched against
            // B's own answer only, at the far codec's clock rate. A B that sends comfort noise on a
            // type it offered but its answer did not carry is not recognised, so the bot is not kept
            // continuous across that party's DTX. It shares its wiring with the telephone-event
            // types, which is why it is not changed here.
            far_comfort_noise: self
                .info
                .comfort_noise_payload_type(inputs.far_codec.clock_rate_hz),
            noise_suppression: self.profile.noise_suppression,
            echo: EchoProfile::from_profile(self.profile),
            beep_detection: self.profile.beep_detection,
            beep_cadence_guard_ms: self.profile.beep_cadence_guard_ms,
        }
    }

    /// The transcoding actor for this answer's two directions, latching unless `no-latch` is set.
    fn media_call(&self, (a_to_b, b_to_a): (DirectionConfig, DirectionConfig)) -> MediaCall {
        let latch = !self.profile.flags.iter().any(|flag| flag == "no-latch");
        let call = MediaCall::new(
            self.call_id.to_string(),
            self.from_tag.to_string(),
            Some(self.to_tag.to_string()),
            a_to_b,
            b_to_a,
            latch,
        )
        // An `asymmetric` leg never learns its peer's source (docs/security-and-nat.md §4 layer 3);
        // the other leg keeps `latch`.
        .with_leg_latch(latch && !self.latch_off.near, latch && !self.latch_off.far);
        // A phone call on an association has its egress gates drawn from the directions this
        // exchange negotiated, before the actor is registered or keyed.
        let (toward_near, toward_far) = self.directions.map_or((true, true), |(near, far)| {
            super::association::egress_gates(near, far)
        });
        let call = call.with_egress_gates(toward_near, toward_far);
        match self.traffic {
            Some((endpoint, traffic)) => call.with_borrowed_traffic(*endpoint, traffic.clone()),
            None => call,
        }
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Install the media path `pipeline` names for an answered call, returning a plain relay's
    /// forward flows (empty for every other shape) so `block` can flip them to `Drop` and back.
    pub(super) fn install_answer_pipeline(
        &self,
        pipeline: PipelineKind,
        wiring: &AnswerWiring<'_>,
        far_local_crypto: Option<CryptoAttribute>,
        near_local_crypto: Option<CryptoAttribute>,
        near_remote_crypto: Option<CryptoAttribute>,
        owner_events: Option<flume::Sender<Event>>,
    ) -> Result<Vec<(EndpointId, FlowAction)>, Box<CmdResult>> {
        match pipeline {
            // An answer never resolves to a data-only leg: only `answer_local` and `offer_local` make
            // one, and neither goes through here.
            PipelineKind::DataOnly => {
                return Err(boxed_error_result(
                    "answer",
                    &"the call is a data-only call (internal)",
                ));
            }
            // An answer never resolves to a seat: only `conference_seat` moves a leg into a room.
            PipelineKind::Seated => {
                return Err(boxed_error_result(
                    "answer",
                    &"the call's leg is seated in a conference room (internal)",
                ));
            }
            // An answer never resolves to a join: only `join_leg` makes one.
            PipelineKind::Joined | PipelineKind::Lent => {
                return Err(boxed_error_result(
                    "answer",
                    &"the call's leg is joined with another call's (internal)",
                ));
            }
            PipelineKind::Srtp => {
                // `resolve_pipeline` only yields `Srtp` when `far_local_crypto` is set, so this is an
                // internal invariant; answer gracefully rather than panic on the control path.
                let Some(far_local) = far_local_crypto else {
                    return Err(boxed_error_result(
                        "SRTP bridge",
                        &"far leg has no local crypto (internal)",
                    ));
                };
                // Secure far (B) leg → userspace SRTP bridge: terminate SRTP/SRTCP on B and relay
                // plaintext on A. B's answer must carry its SDES key to key the inbound contexts.
                let Some(far_remote) = wiring.info.crypto.first().copied() else {
                    return Err(boxed_error_result(
                        "SAVP answer",
                        &"missing a=crypto in the answer",
                    ));
                };
                self.install_srtp_bridge(
                    wiring,
                    BridgeKeying {
                        near: None,
                        far: Some((far_local, far_remote)),
                    },
                )?;
            }
            PipelineKind::SrtpOfferer => {
                // A secure **offerer** toward a plain callee: the exact mirror of the arm above, with
                // the crypto ops swapped. The engine is A's cryptographic far side — it advertised its
                // own key in the answer A received — so A's ingress is decrypted here and relayed to B
                // in the clear, and B's plaintext is encrypted toward A under the engine's key. A's own
                // key never reaches B, which is the defect this closes: without a key of its own the
                // engine passed A's `a=crypto` straight through to the callee and answered A in the
                // clear.
                let (Some(near_local), Some(near_remote)) = (near_local_crypto, near_remote_crypto)
                else {
                    return Err(boxed_error_result(
                        "SRTP bridge",
                        &"secure offerer has no engine key or no peer key (internal)",
                    ));
                };
                self.install_srtp_bridge(
                    wiring,
                    BridgeKeying {
                        near: Some((near_local, near_remote)),
                        far: None,
                    },
                )?;
            }
            PipelineKind::SrtpTranscrypt => {
                // Both parties negotiated SDES-SRTP, under keys that have nothing to do with each
                // other — two SRTP-only desk phones calling each other is the ordinary case. The
                // engine is the cryptographic far side of *both*: it advertised its own key to each,
                // so it holds four contexts and re-encrypts every datagram from one party's key to
                // the other's. The payload is never decoded, so any codec crosses, and neither
                // party's key is ever shown to the other.
                let (Some(near_local), Some(near_remote), Some(far_local)) =
                    (near_local_crypto, near_remote_crypto, far_local_crypto)
                else {
                    return Err(boxed_error_result(
                        "SRTP transcrypt",
                        &"a transcrypt is missing one party's engine key or peer key (internal)",
                    ));
                };
                let Some(far_remote) = wiring.info.crypto.first().copied() else {
                    return Err(boxed_error_result(
                        "SAVP answer",
                        &"missing a=crypto in the answer",
                    ));
                };
                self.install_srtp_bridge(
                    wiring,
                    BridgeKeying {
                        near: Some((near_local, near_remote)),
                        far: Some((far_local, far_remote)),
                    },
                )?;
            }
            PipelineKind::Dtls => self.install_dtls_bridge(wiring)?,
            PipelineKind::DtlsOfferer => self.install_dtls_offerer_bridge(wiring)?,
            PipelineKind::DtlsOffererTranscrypt | PipelineKind::DtlsTranscrypt => {
                let secure_is_near = pipeline == PipelineKind::DtlsOffererTranscrypt;
                let keys = Self::transcrypt_sdes_keys(
                    wiring,
                    secure_is_near,
                    (far_local_crypto, near_local_crypto, near_remote_crypto),
                    "DTLS-SRTP transcrypt",
                )?;
                self.install_transcrypt_bridge(wiring, secure_is_near, keys)?;
            }
            PipelineKind::DtlsOffererTranscryptMedia | PipelineKind::DtlsTranscryptMedia => {
                let secure_is_near = pipeline == PipelineKind::DtlsOffererTranscryptMedia;
                let keys = Self::transcrypt_sdes_keys(
                    wiring,
                    secure_is_near,
                    (far_local_crypto, near_local_crypto, near_remote_crypto),
                    "DTLS-SRTP transcrypt transcode",
                )?;
                self.install_transcrypt_media(wiring, secure_is_near, keys, owner_events)?;
            }
            PipelineKind::DtlsMedia => self.install_dtls_media(wiring, owner_events)?,
            PipelineKind::DtlsOffererMedia => {
                self.install_dtls_offerer_media(wiring, owner_events)?;
            }
            PipelineKind::DtlsBothMedia => self.install_dtls_both_media(wiring, owner_events)?,
            PipelineKind::DtlsBoth => self.install_dtls_both_bridge(wiring)?,
            PipelineKind::SrtpMedia => {
                self.install_srtp_media(wiring, far_local_crypto, owner_events)?;
            }
            PipelineKind::SrtpOffererMedia => {
                // A secure caller toward a plain callee whose call needs the decoded audio: the
                // offerer bridge's topology with the caller's leg held in the media actor instead.
                let (Some(near_local), Some(near_remote)) = (near_local_crypto, near_remote_crypto)
                else {
                    return Err(boxed_error_result(
                        "secure offerer transcode",
                        &"a secure offerer has no engine key or no peer key (internal)",
                    ));
                };
                self.install_srtp_transcrypt_media(
                    wiring,
                    (near_local, near_remote),
                    None,
                    owner_events,
                )?;
            }
            PipelineKind::SrtpTranscryptMedia => {
                // Both parties SDES **and** the call needs the audio decoded — a recorded internal
                // call between two SRTP desk phones, or a secure pair whose codecs differ. The
                // transcrypt bridge cannot serve it (it never decodes), so the media actor holds
                // both parties' legs instead and the plaintext between them reaches the pipeline.
                let (Some(near_local), Some(near_remote), Some(far_local)) =
                    (near_local_crypto, near_remote_crypto, far_local_crypto)
                else {
                    return Err(boxed_error_result(
                        "SRTP transcrypt transcode",
                        &"a secure↔secure transcode is missing one party's engine key or peer key \
                          (internal)",
                    ));
                };
                self.install_srtp_transcrypt_media(
                    wiring,
                    (near_local, near_remote),
                    Some(far_local),
                    owner_events,
                )?;
            }
            PipelineKind::Media => self.install_media(wiring, owner_events)?,
            // Named rather than a wildcard, so a new pipeline kind has to choose its install here
            // instead of silently falling through to a plaintext relay.
            PipelineKind::Passthrough | PipelineKind::Ws => {
                return self.install_plain_relay(wiring)
            }
        }
        if pipeline.is_transcode() {
            self.follow_answer_ice(wiring);
        }
        Ok(Vec::new())
    }

    /// The userspace SDES-SRTP bridge, keyed for whichever of the two parties negotiated SRTP.
    ///
    /// Each party that is secure contributes a [`SecureLeg`] from the engine's own key toward it
    /// (`local`) and that party's answered key (`remote`). Every flow then names which party's leg
    /// decrypts its ingress and which encrypts its egress, so the three shapes are one construction:
    /// B secure only (`Srtp`), A secure only (`SrtpOfferer`), or **both** under different keys
    /// (`SrtpTranscrypt`), where A's ingress is decrypted with A's key and re-encrypted with B's, and
    /// the reverse. Every leg endpoint is redirected so the bridge sees both directions.
    fn install_srtp_bridge(
        &self,
        wiring: &AnswerWiring<'_>,
        keying: BridgeKeying,
    ) -> Result<(), Box<CmdResult>> {
        let AnswerWiring {
            profile,
            latch_off,
            near,
            far,
            near_gate_rtp,
            near_gate_rtcp,
            far_gate_rtp,
            far_gate_rtcp,
            near_media_dst,
            near_rtcp_dst,
            far_media_dst,
            far_rtcp_dst,
            ..
        } = *wiring;
        // Which party sits on each side of a flow's transform. A flow whose ingress faces A decrypts
        // with A's leg (if A is secure) and encrypts with B's (if B is); one facing B is the mirror.
        // A party that is plaintext contributes `None` on both sides, which is what collapses this
        // back to the one-sided bridge.
        let near_side = keying.near.is_some().then_some(BridgeLeg::Near);
        let far_side = keying.far.is_some().then_some(BridgeLeg::Far);
        let (Some(a_rtp), Some(a_rtcp)) = (near.remote_rtp, near.remote_rtcp) else {
            return Err(boxed_error_result(
                "SRTP bridge",
                &"near leg has no signalled address",
            ));
        };
        let redirected: Vec<EndpointId> = near.endpoint_ids().chain(far.endpoint_ids()).collect();
        // A leg whose transport an RFC 8445 agent owns is never steered by media: an authenticated
        // connectivity check is the only thing that may move it (docs/security-and-nat.md §4 layer
        // 4), which is what the datapath expresses as `LatchPolicy::Off` on an ICE leg. RTCP keeps
        // its peer leg's setting: it carries no SSRC, so `SymmetricLatch` never lets it aim a reply
        // on its own, but the rejection half still drops RTCP from a source that is not the latched
        // stream.
        // An `asymmetric` leg never learns its peer's source either: it sends to the signalled
        // address. Each leg takes its own party's posture.
        let near_latch =
            !latch_off.near && !wiring.near_ice && !wiring.agent_endpoints.contains(&near.rtp.id);
        let far_latch =
            !latch_off.far && !wiring.far_ice && !wiring.agent_endpoints.contains(&far.rtp.id);
        let mut flows = vec![
            // A's ingress → out the far endpoint toward B. Gated to A's effective source (its
            // `received-from` public IP when the offer supplied one).
            BridgeFlowPlan {
                endpoint: near.rtp.id,
                ingress_leg: near_side,
                egress_leg: far_side,
                accepted_source: bridge_source_filter(
                    profile,
                    near_gate_rtp.unwrap_or(a_rtp),
                    latch_off.near,
                ),
                latch: near_latch,
                out_endpoint: far.rtp.id,
                out_dst: far_media_dst,
                rtcp_of: None,
            },
            // B's ingress → out the near endpoint toward A.
            BridgeFlowPlan {
                endpoint: far.rtp.id,
                ingress_leg: far_side,
                egress_leg: near_side,
                accepted_source: bridge_source_filter(profile, far_gate_rtp, latch_off.far),
                latch: far_latch,
                out_endpoint: near.rtp.id,
                out_dst: near_media_dst.unwrap_or(a_rtp),
                rtcp_of: None,
            },
        ];
        if let (Some(near_rtcp), Some(far_rtcp)) = (near.rtcp, far.rtcp) {
            flows.push(BridgeFlowPlan {
                endpoint: near_rtcp.id,
                ingress_leg: near_side,
                egress_leg: far_side,
                accepted_source: bridge_source_filter(
                    profile,
                    near_gate_rtcp.unwrap_or(a_rtcp),
                    latch_off.near,
                ),
                latch: near_latch,
                out_endpoint: far_rtcp.id,
                out_dst: far_rtcp_dst,
                rtcp_of: Some(near.rtp.id),
            });
            flows.push(BridgeFlowPlan {
                endpoint: far_rtcp.id,
                ingress_leg: far_side,
                egress_leg: near_side,
                accepted_source: bridge_source_filter(profile, far_gate_rtcp, latch_off.far),
                latch: far_latch,
                out_endpoint: near_rtcp.id,
                out_dst: near_rtcp_dst.unwrap_or(a_rtcp),
                rtcp_of: Some(far.rtp.id),
            });
        }
        // RFC 3711 §3.3.1: the rollover counter belongs to the stream, not to the key — both sides
        // estimate it from the sequence numbers they have seen. This runs again on every renegotiation
        // of a live call, so a leg rebuilt from the keys alone would restart both counters at 0 while
        // the peer's keep counting, and every packet past the first sequence wrap would then
        // authenticate against the wrong index. Carry the live legs' rollover into the rebuilt ones,
        // exactly as an HA restore does — including across a re-key, since a new master key does not
        // restart the stream's packet index.
        //
        // Both are read from A's RTP endpoint, whose one flow faces A on ingress and B on egress and
        // so names both parties. Seeding a transcrypt from a single leg would cross-seed one party's
        // counters into the other's, which is worse than not seeding at all.
        let (previous_near, previous_far) = self.bridge.rollover_snapshots(near.rtp.id);
        let build = |keys: Option<(CryptoAttribute, CryptoAttribute)>,
                     previous: Option<SecureLegRollover>| {
            let (local, remote) = keys?;
            let mut leg = SecureLeg::new(&local.key, &remote.key);
            if let Some(rollover) = previous.as_ref() {
                leg.seed_rollover(rollover);
            }
            Some(Arc::new(Mutex::new(leg)))
        };
        // A re-offer that keeps a party's keys keeps that party's live `SecureLeg`: its send window is
        // what stops an SRTP index being sent twice under one key (RFC 3711 §9.1), and a rebuilt leg
        // would start that window empty. New keys are a new stream and get a new leg.
        let keep = |party: BridgeLeg, keys: &Option<(CryptoAttribute, CryptoAttribute)>| {
            let (local, remote) = keys.as_ref()?;
            let live = self.bridge.party_leg(near.rtp.id, party)?;
            // Only the key that changed is replaced, in place: a peer that changes just its own key
            // must not make this leg forget what it already sent under the key it still sends with.
            // Judged against the live leg's own keys, never the call record: a re-offer writes the
            // peer's new key to the record before this install runs (RFC 4568 §5.1.2).
            live.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .adopt(Some(&local.key), Some(&remote.key));
            Some(live)
        };
        let near_leg =
            keep(BridgeLeg::Near, &keying.near).or_else(|| build(keying.near, previous_near));
        let far_leg = keep(BridgeLeg::Far, &keying.far).or_else(|| build(keying.far, previous_far));
        self.bridge
            .register_shared(crate::srtp_bridge::hold::SharedBridgePlan {
                near_leg,
                far_leg,
                flows,
                carried: Vec::new(),
            });
        // Redirected only now that the flows (each with its source gate and latch) are registered.
        self.redirect_registered(
            redirected.iter().copied(),
            "install SRTP bridge redirect",
            || {
                self.bridge.deregister(redirected.iter().copied());
            },
        )
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Secure (RTP/SAVP) far (B) leg whose codec differs from the plaintext near (A) leg: the media
    /// actor decrypts B's SRTP, transcodes, and encrypts toward B (and the reverse), sharing one
    /// SecureLeg across both directions. Under rtcp-mux, RTCP rides the muxed RTP endpoint and is
    /// (de)crypted there too; when not muxed, the companion RTCP endpoints are redirected and
    /// SRTCP-(de)crypted through the same SecureLeg (docs/security-and-nat.md).
    fn install_srtp_media(
        &self,
        wiring: &AnswerWiring<'_>,
        far_local_crypto: Option<CryptoAttribute>,
        owner_events: Option<flume::Sender<Event>>,
    ) -> Result<(), Box<CmdResult>> {
        let AnswerWiring { near, far, .. } = *wiring;
        // `resolve_pipeline` only yields `SrtpMedia` when `far_local_crypto` is set; treat a missing
        // key as an internal error rather than panicking on the control path.
        let Some(far_local) = far_local_crypto else {
            return Err(boxed_error_result(
                "SRTP transcode",
                &"far leg has no local crypto (internal)",
            ));
        };
        let Some(far_remote) = wiring.info.crypto.first().copied() else {
            return Err(boxed_error_result(
                "SAVP answer",
                &"missing a=crypto in the answer",
            ));
        };
        let inputs = wiring.transcode_inputs("secure media pipeline")?;
        let directions = build_transcode_pair(&wiring.transcode_pair(&inputs)).map_err(
            |(direction, reason)| {
                boxed_error_result(&format!("secure media pipeline ({direction})"), &reason)
            },
        )?;
        let mut redirected = vec![near.rtp.id, far.rtp.id];
        let leg = self.media_sdes_leg(wiring, true, &far_local, &far_remote);
        // Non-muxed companion RTCP: relayed through the shared SecureLeg — A's RTCP encrypted toward
        // secure B, B's SRTCP decrypted toward plaintext A — so a non-muxed secure-transcode leg keeps
        // RTCP flowing (RFC 3711 SRTCP; RFC 5761 keeps it on its own port). Muxed calls leave this empty.
        let mut rtcp_relays = Vec::new();
        if let (Some(near_rtcp), Some(far_rtcp), Some(a_rtcp)) =
            (near.rtcp, far.rtcp, near.remote_rtcp)
        {
            redirected.extend([near_rtcp.id, far_rtcp.id]);
            rtcp_relays = wiring.rtcp_relays(
                near_rtcp.id,
                far_rtcp.id,
                a_rtcp,
                &RtcpKeying::Leg(leg.clone()),
            );
        }
        let call = wiring
            .media_call(directions)
            .with_far_secure_leg(leg)
            .with_rtcp_relays(rtcp_relays);
        let call = call.with_app_events(self.call_app_queue(wiring.call_id));
        let call = self.apply_hold_carry(
            wiring.call_id,
            call,
            None,
            (wiring.near.remote_rtp, Some(wiring.info.remote_rtp)),
        );
        // A rebuilt actor on an intercepted call is tapped before it can take its first packet, not
        // once the carry that follows the answer puts the taps back (ETSI TS 103 221-2 §5.2).
        let mut call = call;
        self.pretap_relay(wiring.call_id, &mut call);
        let call = self.await_lite_ice(wiring, call);
        self.media
            .register(call, self.datapath.clone(), owner_events);
        // Registered first: the first redirected datagram must find its actor.
        self.redirect_registered(redirected, "install secure media redirect", || {
            self.media.deregister(wiring.call_id);
        })
    }

    /// The secure↔secure transcode: both parties on SDES-SRTP, and the call needs the decoded audio.
    ///
    /// The twin of [`Engine::install_srtp_media`] with a second [`SecureLeg`] on the near side. Each
    /// direction decrypts under the party it faces and encrypts under the party it forwards to, so
    /// the engine is the cryptographic far side of both and neither key ever reaches the other —
    /// the same posture as the transcrypt bridge, but with the plaintext delivered to the pipeline
    /// so a recording, a prompt, the DSP and a codec change have something to attach to.
    ///
    /// Both parties' SRTP rollovers are carried across a renegotiation (RFC 3711 §3.3.1). Seeding
    /// only one would leave the other party's ROC restarting at 0 on every re-INVITE, which its
    /// peer cannot verify — the same defect the bridge's two-leg rollover read exists to avoid.
    ///
    /// `far_local` is `None` for a plaintext callee (`PipelineKind::SrtpOffererMedia`): the caller's
    /// leg alone is threaded in, and B's side stays in the clear.
    fn install_srtp_transcrypt_media(
        &self,
        wiring: &AnswerWiring<'_>,
        near_keys: (CryptoAttribute, CryptoAttribute),
        far_local: Option<CryptoAttribute>,
        owner_events: Option<flume::Sender<Event>>,
    ) -> Result<(), Box<CmdResult>> {
        let AnswerWiring { near, far, .. } = *wiring;
        let (near_local, near_remote) = near_keys;
        let far_keys = match far_local {
            None => None,
            Some(far_local) => {
                let Some(far_remote) = wiring.info.crypto.first().copied() else {
                    return Err(boxed_error_result(
                        "SAVP answer",
                        &"missing a=crypto in the answer",
                    ));
                };
                Some((far_local, far_remote))
            }
        };
        let inputs = wiring.transcode_inputs("secure↔secure media pipeline")?;
        let directions = build_transcode_pair(&wiring.transcode_pair(&inputs)).map_err(
            |(direction, reason)| {
                boxed_error_result(
                    &format!("secure↔secure media pipeline ({direction})"),
                    &reason,
                )
            },
        )?;
        let mut redirected = vec![near.rtp.id, far.rtp.id];
        // A call held for a split hands its live legs to the replacement (promote/secure_release.rs).
        let near_leg = self
            .carried_sdes_leg(wiring.call_id, false, (&near_local, &near_remote))
            .or_else(|| {
                let live = self.media.secure_legs(wiring.call_id).0?;
                live.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .adopt(Some(&near_local.key), Some(&near_remote.key));
                Some(live)
            })
            .unwrap_or_else(|| {
                let mut near_leg = SecureLeg::new(&near_local.key, &near_remote.key);
                if let Some(rollover) = self.media.near_rollover_snapshot(wiring.call_id) {
                    near_leg.seed_rollover(&rollover);
                }
                Arc::new(Mutex::new(near_leg))
            });
        let far_leg = far_keys.map(|(far_local, far_remote)| {
            self.carried_sdes_leg(wiring.call_id, true, (&far_local, &far_remote))
                .or_else(|| {
                    let live = self.media.secure_legs(wiring.call_id).1?;
                    live.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .adopt(Some(&far_local.key), Some(&far_remote.key));
                    Some(live)
                })
                .unwrap_or_else(|| {
                    let mut far_leg = SecureLeg::new(&far_local.key, &far_remote.key);
                    if let Some(rollover) = self.media.rollover_snapshot(wiring.call_id) {
                        far_leg.seed_rollover(&rollover);
                    }
                    Arc::new(Mutex::new(far_leg))
                })
        });
        // Non-muxed companion RTCP, keyed on both sides for the same reason the RTP directions are.
        let mut rtcp_relays = Vec::new();
        if let (Some(near_rtcp), Some(far_rtcp), Some(a_rtcp)) =
            (near.rtcp, far.rtcp, near.remote_rtcp)
        {
            redirected.extend([near_rtcp.id, far_rtcp.id]);
            let keying = match &far_leg {
                Some(far) => RtcpKeying::BothLegs {
                    near: near_leg.clone(),
                    far: far.clone(),
                },
                None => RtcpKeying::NearLeg(near_leg.clone()),
            };
            rtcp_relays = wiring.rtcp_relays(near_rtcp.id, far_rtcp.id, a_rtcp, &keying);
        }
        let call = wiring.media_call(directions);
        let call = match far_leg {
            Some(far_leg) => call.with_both_secure_legs(near_leg, far_leg),
            None => call.with_near_secure_leg(near_leg),
        }
        .with_rtcp_relays(rtcp_relays);
        let call = call.with_app_events(self.call_app_queue(wiring.call_id));
        let call = self.apply_hold_carry(
            wiring.call_id,
            call,
            None,
            (wiring.near.remote_rtp, Some(wiring.info.remote_rtp)),
        );
        // A rebuilt actor on an intercepted call is tapped before it can take its first packet, not
        // once the carry that follows the answer puts the taps back (ETSI TS 103 221-2 §5.2).
        let mut call = call;
        self.pretap_relay(wiring.call_id, &mut call);
        let call = self.await_lite_ice(wiring, call);
        self.media
            .register(call, self.datapath.clone(), owner_events);
        // Registered first: the first redirected datagram must find its actor.
        self.redirect_registered(redirected, "install secure↔secure media redirect", || {
            self.media.deregister(wiring.call_id);
        })
    }

    /// Userspace media slow path: redirect both RTP legs to a per-call transcode/record/DTMF actor.
    /// A's codec is the offer's primary codec; B's is the answer's. RTCP (non-mux) still relays
    /// in-datapath — it is not transcoded.
    fn install_media(
        &self,
        wiring: &AnswerWiring<'_>,
        owner_events: Option<flume::Sender<Event>>,
    ) -> Result<(), Box<CmdResult>> {
        let AnswerWiring {
            profile,
            latch_off,
            info,
            near,
            far,
            near_gate_rtcp,
            far_gate_rtcp,
            near_ice,
            far_ice,
            ..
        } = *wiring;
        let inputs = wiring.transcode_inputs("media pipeline")?;
        let directions = build_transcode_pair(&wiring.transcode_pair(&inputs)).map_err(
            |(direction, reason)| {
                boxed_error_result(&format!("media pipeline ({direction})"), &reason)
            },
        )?;
        // Relay companion RTCP in-datapath when not muxed (RTCP is never transcoded). The gate keys
        // on each side's effective source (`received-from` IP when supplied); the forward destination
        // stays the real signalled address.
        if let (Some(near_rtcp), Some(far_rtcp)) = (near.rtcp, far.rtcp) {
            let _ = self.datapath.install_flow(
                near_rtcp.id,
                FlowAction::Forward(ingress_rule(
                    far_rtcp.id,
                    Some(info.remote_rtcp),
                    near_gate_rtcp,
                    profile,
                    latch_off.near,
                    near_ice,
                )),
            );
            let _ = self.datapath.install_flow(
                far_rtcp.id,
                FlowAction::Forward(ingress_rule(
                    near_rtcp.id,
                    near.remote_rtcp,
                    Some(far_gate_rtcp),
                    profile,
                    latch_off.far,
                    far_ice,
                )),
            );
        }
        let call = wiring.media_call(directions);
        let call = call.with_app_events(self.call_app_queue(wiring.call_id));
        // A rebuilt actor on an intercepted call is tapped before it can take its first packet, not
        // once the carry that follows the answer puts the taps back (ETSI TS 103 221-2 §5.2).
        let mut call = call;
        self.pretap_relay(wiring.call_id, &mut call);
        let call = self.await_lite_ice(wiring, call);
        self.media
            .register(call, self.datapath.clone(), owner_events);
        // Redirect the RTP legs to the actor (mux ⇒ RTCP rides these; the actor relays it), registered
        // first so the first redirected datagram finds it.
        self.redirect_registered([near.rtp.id, far.rtp.id], "install media redirect", || {
            self.media.deregister(wiring.call_id);
        })
    }

    /// Put one of a plain relay's `Forward` rules on the datapath, unless a split bridge holds the
    /// call. Then the endpoints are the actor's `Redirect`, and a `Forward` rule would take them back
    /// and cross the two parties for as long as it took to put the actor back; the rule is only
    /// recorded (in the call's `relay_flows`), for the detach to install.
    fn install_relay_flow(
        &self,
        call_id: &str,
        endpoint: EndpointId,
        action: FlowAction,
    ) -> Result<(), siphon_rtp_datapath::DatapathError> {
        if self.has_split_verb(call_id) {
            return Ok(());
        }
        self.datapath.install_flow(endpoint, action)
    }

    /// Plain relay: the in-datapath Forward fast path. Each endpoint's rule gates its ingress to the
    /// peer's effective source and latches per policy (RTPBleed fix — docs/security-and-nat.md §4):
    /// `near` receives from A (`near_gate_rtp`, A's `received-from` public IP when supplied, else the
    /// signalled `near.remote_rtp`); `far` from B (`far_gate_rtp`). The forward destination is that
    /// same effective address, so a NATed peer is aimed at its public one from the first packet rather
    /// than at the private `c=` it advertised. Returns the installed flows.
    fn install_plain_relay(
        &self,
        wiring: &AnswerWiring<'_>,
    ) -> Result<Vec<(EndpointId, FlowAction)>, Box<CmdResult>> {
        let AnswerWiring {
            call_id,
            from_tag,
            to_tag,
            profile,
            latch_off,
            near,
            far,
            near_gate_rtp,
            near_gate_rtcp,
            far_gate_rtp,
            far_gate_rtcp,
            near_media_dst,
            near_rtcp_dst,
            far_media_dst,
            far_rtcp_dst,
            near_ice,
            far_ice,
            ..
        } = *wiring;
        // A call that carries an MCPTT floor stream has its audio RTCP read in userspace (RFC 3550
        // §6.7: a client's floor control rides APP packets in it, 3GPP TS 24.380 §8), while RTP
        // stays on the in-kernel relay. The flag goes on the rules that receive the RTCP: the
        // companion RTCP endpoints, or the RTP endpoints when RTCP is muxed with RTP (RFC 5761).
        let floor_call = near.floor.is_some() || far.floor.is_some();
        let muxed = near.rtcp.is_none() || far.rtcp.is_none();
        let rtcp_rule = |rule: ForwardRule| {
            if floor_call {
                rule.with_rtcp_to_userspace()
            } else {
                rule
            }
        };
        let mut relay_flows = Vec::new();
        let mut rtcp_legs = Vec::new();
        let near_rule = ingress_rule(
            far.rtp.id,
            Some(far_media_dst),
            near_gate_rtp,
            profile,
            latch_off.near,
            near_ice,
        );
        let near_rule = if muxed {
            rtcp_rule(near_rule)
        } else {
            near_rule
        };
        let near_action = FlowAction::Forward(near_rule);
        if let Err(error) = self.install_relay_flow(call_id, near.rtp.id, near_action) {
            return Err(boxed_error_result("install near->far RTP flow", &error));
        }
        relay_flows.push((near.rtp.id, near_action));
        let far_rule = ingress_rule(
            near.rtp.id,
            near_media_dst,
            Some(far_gate_rtp),
            profile,
            latch_off.far,
            far_ice,
        );
        let far_rule = if muxed { rtcp_rule(far_rule) } else { far_rule };
        let far_action = FlowAction::Forward(far_rule);
        if let Err(error) = self.install_relay_flow(call_id, far.rtp.id, far_action) {
            return Err(boxed_error_result("install far->near RTP flow", &error));
        }
        relay_flows.push((far.rtp.id, far_action));
        if muxed && floor_call {
            rtcp_legs.push(RtcpRelayLeg::new(
                RtcpRelay::new(
                    near.rtp.id,
                    near_rule.accepted_source,
                    far.rtp.id,
                    far_media_dst,
                ),
                from_tag,
            ));
            if let Some(egress_dst) = near_media_dst {
                rtcp_legs.push(RtcpRelayLeg::new(
                    RtcpRelay::new(
                        far.rtp.id,
                        far_rule.accepted_source,
                        near.rtp.id,
                        egress_dst,
                    ),
                    to_tag,
                ));
            }
        }

        // Companion RTCP relay when not muxed. (Under mux, RTCP rides the RTP endpoints already.)
        if let (Some(near_rtcp), Some(far_rtcp)) = (near.rtcp, far.rtcp) {
            let near_rtcp_rule = rtcp_rule(ingress_rule(
                far_rtcp.id,
                Some(far_rtcp_dst),
                near_gate_rtcp,
                profile,
                latch_off.near,
                near_ice,
            ));
            let near_rtcp_action = FlowAction::Forward(near_rtcp_rule);
            if let Err(error) = self.install_relay_flow(call_id, near_rtcp.id, near_rtcp_action) {
                return Err(boxed_error_result("install near->far RTCP flow", &error));
            }
            relay_flows.push((near_rtcp.id, near_rtcp_action));
            let far_rtcp_rule = rtcp_rule(ingress_rule(
                near_rtcp.id,
                near_rtcp_dst,
                Some(far_gate_rtcp),
                profile,
                latch_off.far,
                far_ice,
            ));
            let far_rtcp_action = FlowAction::Forward(far_rtcp_rule);
            if let Err(error) = self.install_relay_flow(call_id, far_rtcp.id, far_rtcp_action) {
                return Err(boxed_error_result("install far->near RTCP flow", &error));
            }
            relay_flows.push((far_rtcp.id, far_rtcp_action));
            if floor_call {
                rtcp_legs.push(RtcpRelayLeg::new(
                    RtcpRelay::new(
                        near_rtcp.id,
                        near_rtcp_rule.accepted_source,
                        far_rtcp.id,
                        far_rtcp_dst,
                    ),
                    from_tag,
                ));
                if let Some(egress_dst) = near_rtcp_dst {
                    rtcp_legs.push(RtcpRelayLeg::new(
                        RtcpRelay::new(
                            far_rtcp.id,
                            far_rtcp_rule.accepted_source,
                            near_rtcp.id,
                            egress_dst,
                        ),
                        to_tag,
                    ));
                }
            }
        }
        // The consumer of the RTCP those rules hand up. A re-answer replaces it; a call that no
        // longer carries a floor stream drops the one it had.
        if floor_call {
            self.media.rtcp_relays().register(
                RtcpRelayCall::new(call_id, rtcp_legs, self.call_app_queue(call_id)),
                self.datapath.clone(),
            );
        } else {
            self.media.rtcp_relays().deregister(call_id);
        }
        Ok(relay_flows)
    }
}

/// What arming an answered call's ICE reads: the engine's credentials, both legs, what each peer
/// signalled, and the candidates each leg presented.
pub(super) struct AnswerIce<'a> {
    pub(super) call_id: &'a str,
    /// The engine's own ICE-lite credentials for the call.
    pub(super) creds: &'a IceCredentials,
    /// The far party's SDP: B's answer, or B's re-offer when A is answering it.
    pub(super) info: &'a sdp::MediaInfo,
    pub(super) near: Leg,
    pub(super) far: Leg,
    pub(super) near_remote_ice: &'a Option<IceCredentials>,
    pub(super) near_remote_candidates: &'a Vec<siphon_rtp_ice::Candidate>,
    /// What the near leg presents to A.
    pub(super) near_ice_candidates: &'a Vec<siphon_rtp_ice::Candidate>,
    /// What the far leg presents to B.
    pub(super) far_ice_candidates: &'a Vec<siphon_rtp_ice::Candidate>,
    /// A is answering a re-offer from B.
    pub(super) reversed: bool,
    pub(super) near_peer_is_lite: bool,
    /// `ice: remove` took ICE off the far leg: B's leg is never armed, whatever B's SDP carries.
    pub(super) far_ice_removed: bool,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Arm ICE on an answered call's endpoints — a full RFC 8445 agent where the operator enabled one
    /// and the peer gave credentials and candidates, RFC 7675 consent or the ice-lite responder
    /// otherwise — and return the endpoints a full agent now runs on.
    pub(super) fn arm_answer_ice(&self, ice: &AnswerIce<'_>) -> Vec<EndpointId> {
        let AnswerIce {
            call_id,
            creds,
            info,
            near,
            far,
            near_remote_ice,
            near_remote_candidates,
            near_ice_candidates,
            far_ice_candidates,
            reversed,
            near_peer_is_lite,
            far_ice_removed,
        } = *ice;
        let mut agent_endpoints: Vec<EndpointId> = Vec::new();
        let config = IceConfig {
            local_ufrag: creds.ufrag.clone(),
            local_pwd: creds.pwd.clone(),
        };
        // `near` faces A (which offered ICE); enable the responder on its RTP and, under
        // non-mux, its companion RTCP endpoint. `far` faces B; enable only when B also offered
        // ICE. With consent freshness on, each side is promoted to the datapath's **full-agent**
        // seam instead (responder + STUN forwarding) and registered with the credentials of the
        // peer *that* side faces — an outbound check is signed with the peer's password, so the
        // two legs are not interchangeable (RFC 8445 §7.1.2).
        let far_remote_ice = if info.ice_mismatch {
            // RFC 8839 §5.3: B says our offer's ICE reached it altered, so ICE is unusable on that
            // leg. Treat B as non-ICE — the endpoints below are cleared and the leg falls back to
            // the signalled-source gate.
            tracing::info!(
                target: "siphon_rtp::control",
                %call_id,
                "peer answered a=ice-mismatch (RFC 8839 §5.3) — running the far leg without ICE"
            );
            None
        } else if far_ice_removed {
            // `ice: remove` took ICE off the far leg at offer: B was never given the engine's
            // credentials (RFC 8839 §4.2.5), so ICE in its SDP cannot describe a session with us.
            None
        } else {
            peer_ice_credentials(info)
        };
        // B's leg uses ICE only when B's SDP carries it unaltered, `ice: remove` left it on, and a check
        // is coming: a lite B of a lite engine runs none (RFC 8445 §8.2.2).
        let far_uses_ice = info.is_ice()
            && !info.ice_mismatch
            && !far_ice_removed
            && self.checks_run_against(info.ice_lite);
        if !far_uses_ice {
            // B's leg runs without ICE. Gathering at offer time installed the responder on the far
            // endpoints (that is how it received its own Binding responses), and leaving it there
            // would arm the layer-4 gate — which forwards media *only* from a STUN-validated
            // source — on a leg that will never send a check, blackholing B's media. Clear it, so
            // the far leg falls back to the signalled-source gate like any non-ICE leg.
            for endpoint in far.endpoint_ids() {
                self.datapath.set_ice(endpoint, None);
            }
        }
        // A's leg uses ICE only when A itself offered it: the engine mints credentials for the call
        // under `ice: force` too, toward B, and A's plain endpoints must not be armed on that account
        // — the layer-4 gate would drop every packet of a peer that never sends a check. A lite A of a
        // lite engine never sends one either (RFC 8445 §8.2.2).
        let near_uses_ice = near_remote_ice.is_some() && self.checks_run_against(near_peer_is_lite);
        if !near_uses_ice {
            for endpoint in near.endpoint_ids() {
                self.datapath.set_ice(endpoint, None);
            }
        }
        let sides = [
            (
                if near_uses_ice {
                    near.endpoint_ids().collect::<Vec<_>>()
                } else {
                    Vec::new()
                },
                near_remote_ice,
                near_remote_candidates,
            ),
            (
                if far_uses_ice {
                    far.endpoint_ids().collect::<Vec<_>>()
                } else {
                    Vec::new()
                },
                &far_remote_ice,
                &info.candidates,
            ),
        ];
        // RFC 8445 §6.1.1: the offerer of the exchange controls, unless it is a lite agent, which
        // never can. B answering: A offered, so A controls the near leg (we control it only when A
        // is lite), and we offered to B, so we control the far leg either way. A answering B's
        // re-offer is the same rule the other way round: B controls the far leg unless it is lite,
        // and we offered B's re-offer to A, so we control the near leg.
        let (near_controlling, far_controlling) = if reversed {
            (true, info.ice_lite)
        } else {
            (near_peer_is_lite, true)
        };
        // Full RFC 8445 agent, when the operator enabled it and this side's peer gave us both
        // credentials and candidates. It supersedes consent on that side: a full agent runs its
        // own checks, and RFC 7675 consent is what a *lite* agent does instead.
        let full_ice_sides = [
            (
                near.endpoint_ids().collect::<Vec<_>>(),
                near_remote_ice,
                near_remote_candidates,
                near_ice_candidates,
                near_controlling,
            ),
            (
                if far_uses_ice {
                    far.endpoint_ids().collect::<Vec<_>>()
                } else {
                    Vec::new()
                },
                &far_remote_ice,
                &info.candidates,
                far_ice_candidates,
                far_controlling,
            ),
        ];
        if let Some(agents) = &self.ice_agents {
            for (endpoints, remote, remote_candidates, local_candidates, controlling) in
                full_ice_sides
            {
                // A peer with credentials and no candidates yet (RFC 8838 trickle) still gets the
                // agent: the SDP said "full", so the agent must be there. It waits for a trickled
                // candidate or a peer-reflexive one from the peer's own checks (RFC 8445 §7.3.1.3).
                let Some(remote) = remote else {
                    continue;
                };
                for endpoint in endpoints {
                    let Some(local_addr) = self.endpoint_address(endpoint) else {
                        continue;
                    };
                    // Only this endpoint's own component takes part in its checklist.
                    let component = if endpoint == near.rtp.id || endpoint == far.rtp.id {
                        1
                    } else {
                        2
                    };
                    let local_credentials = siphon_rtp_ice::agent::Credentials::new(
                        creds.ufrag.clone(),
                        creds.pwd.clone(),
                    );
                    let remote_credentials = siphon_rtp_ice::agent::Credentials::new(
                        remote.ufrag.clone(),
                        remote.pwd.clone(),
                    );
                    // The same credentials are the same session (RFC 8445 §9): a re-answer keeps the
                    // running agent, with what it has learned and selected, and only adds candidates.
                    if agents.keep_running(
                        endpoint,
                        &local_credentials,
                        &remote_credentials,
                        &filter_component(remote_candidates, component),
                    ) {
                        agent_endpoints.push(endpoint);
                        continue;
                    }
                    let agent_config = siphon_rtp_ice::agent::AgentConfig::new(
                        local_credentials,
                        remote_credentials,
                        controlling,
                        ice_tie_breaker(),
                    )
                    .with_candidates(
                        filter_component(local_candidates, component),
                        filter_component(remote_candidates, component),
                    )
                    // No candidate at all yet (RFC 8838 trickle) is waited for; a component the
                    // peer's candidates simply do not cover (RTCP against an RTP-only offer) is not.
                    .awaiting_candidates(remote_candidates.is_empty());
                    self.datapath.set_ice_agent(
                        endpoint,
                        config.clone(),
                        // The agent owns request handling: answering needs the role (§7.3.1.1),
                        // the checklist (§7.3.1.3) and the nomination flag (§7.3.1.5), none of
                        // which the datapath has. It is also then the only thing that may adopt a
                        // source, so media cannot start before ICE has chosen a pair.
                        IceAgentMode::ForwardOnly,
                        agents.events(),
                    );
                    let session = self.datapath.ice_generation(endpoint);
                    agents.register(endpoint, call_id, local_addr, agent_config, 0, session);
                    agent_endpoints.push(endpoint);
                }
            }
        }

        // An endpoint armed at offer to answer early checks (`arm_early_ice`) that no agent took over
        // is the lite or consent path's now. Its datapath state is cleared first: the early arming
        // left it forward-only, which would keep the responder below silent. What it remembered is
        // kept for the end: the lite responder adopts the nominating source that claimed this answer's
        // ufrag, and only that one (RFC 8445 §7.3.1.5); a leg answered without ICE adopts nothing.
        let mut early_held = Vec::new();
        for endpoint in far.endpoint_ids() {
            if let Some(held) = self.early_ice.take_early(endpoint) {
                if !agent_endpoints.contains(&endpoint) {
                    self.datapath.set_ice(endpoint, None);
                    early_held.push((endpoint, held));
                }
            }
        }

        for (endpoints, remote, remote_candidates) in sides {
            for endpoint in endpoints {
                if agent_endpoints.contains(&endpoint) {
                    continue; // a full agent already owns this endpoint
                }
                let rtp = if near.endpoint_ids().any(|id| id == endpoint) {
                    near.rtp.id
                } else {
                    far.rtp.id
                };
                self.signal_lite_candidates(rtp, [endpoint], remote_candidates);
                match (&self.consent, remote) {
                    (Some(consent), Some(remote)) => {
                        self.datapath.set_ice_agent(
                            endpoint,
                            config.clone(),
                            // Consent is a lite-agent behaviour: the datapath keeps answering
                            // checks, and the sink exists only so Binding *responses* reach the
                            // checker (RFC 7675 §4).
                            IceAgentMode::RespondAndForward,
                            consent.events(),
                        );
                        consent.register(
                            endpoint,
                            call_id,
                            &creds.ufrag,
                            &remote.ufrag,
                            &remote.pwd,
                        );
                    }
                    // Consent is off, or this peer signalled ICE without usable credentials:
                    // the ice-lite responder alone (RFC 7675 §4 — a lite agent answers checks
                    // and never initiates them).
                    _ => self.datapath.set_ice(endpoint, Some(config.clone())),
                }
            }
        }
        if let (true, Some(remote)) = (far_uses_ice, &far_remote_ice) {
            for (endpoint, held) in &early_held {
                if let Some((source, priority)) =
                    Self::early_nominated_source(held, creds, &remote.ufrag)
                {
                    // With its nomination priority, so a delayed lower one cannot move the path.
                    self.datapath
                        .adopt_nominated_source(*endpoint, source, priority);
                }
            }
        }
        agent_endpoints
    }
}

/// What installing an answered call's RFC 4103 text stream reads: both legs, what each party kept,
/// and the keys a secure stream is bridged with.
#[derive(Clone, Copy)]
pub(super) struct AnswerText<'a> {
    pub(super) call_id: &'a str,
    pub(super) from_tag: &'a str,
    pub(super) to_tag: &'a str,
    pub(super) profile: &'a ProfileFlags,
    /// The legs that never learn a source (`asymmetric`), each by its own party's profile.
    pub(super) latch_off: super::LegLatchOff,
    /// The far party's SDP: B's answer, or B's re-offer when A is answering it.
    pub(super) info: &'a sdp::MediaInfo,
    pub(super) near: Leg,
    pub(super) far: Leg,
    /// Both parties kept a plaintext text stream.
    pub(super) text_accepted: bool,
    /// Both parties kept a secure (SDES-SRTP) text stream.
    pub(super) secure_text_accepted: bool,
    /// A's `received-from`, which tightens the near text gate like the audio one.
    pub(super) offer_received_from: Option<IpAddr>,
    pub(super) near_text_local_crypto: Option<CryptoAttribute>,
    pub(super) near_text_remote_crypto: Option<CryptoAttribute>,
    pub(super) far_text_local_crypto: Option<CryptoAttribute>,
    pub(super) text_t140_payload_type: Option<u8>,
    pub(super) text_red_payload_type: Option<u8>,
}

/// What installing the text stream leaves for the call record.
pub(super) struct AnsweredText {
    /// B's signalled text address, when a text stream was relayed.
    pub(super) far_text_remote: Option<SocketAddr>,
    /// The in-kernel plaintext text flows (near text, then far text); empty otherwise.
    pub(super) text_relay_flows: Vec<(EndpointId, FlowAction)>,
    /// A secure text stream is now registered on the userspace text processor.
    pub(super) secure_text_registered: bool,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Install an answered call's RFC 4103 text stream: the in-kernel relay for a plaintext stream,
    /// or the userspace SDES-SRTP bridge for a secure one. `secure_text_events_sink` receives
    /// `Event::Text` from a secure stream when the controller asked for it.
    pub(super) fn install_answer_text(
        &self,
        text: &AnswerText<'_>,
        secure_text_events_sink: Option<flume::Sender<Event>>,
    ) -> Result<AnsweredText, Box<CmdResult>> {
        let AnswerText {
            call_id,
            from_tag,
            to_tag,
            profile,
            latch_off,
            info,
            near,
            far,
            text_accepted,
            secure_text_accepted,
            offer_received_from,
            near_text_local_crypto,
            near_text_remote_crypto,
            far_text_local_crypto,
            text_t140_payload_type,
            text_red_payload_type,
        } = *text;
        // RFC 4103 text relay — a second stream, wired independently of the audio pipeline kind (its
        // endpoints are distinct, so it relays whether audio is a plain relay, transcode, or SRTP
        // bridge). When both legs hold a text endpoint and B accepted a plaintext stream, install the
        // in-datapath Forward flows `near.text ↔ far.text`. Each direction carries its OWN RTPBleed
        // source-gate + symmetric latch (`ingress_rule` — the same defence the audio relay uses; the
        // gate is per-stream, docs/security-and-nat.md §4). Text is forwarded verbatim (RED/T.140 is
        // not parsed in PR 1). Text does not use ICE here (`ice = false`).
        let mut far_text_remote = None;
        // The two installed text `Forward` flows (near text, then far text), kept so a text-observability
        // feature can promote the text stream to userspace and demote it back to these (mirrors the audio
        // `relay_flows`). Empty when no plaintext text stream was negotiated.
        let mut text_relay_flows: Vec<(EndpointId, FlowAction)> = Vec::new();
        if let (Some(near_text), Some(far_text), Some(b_text)) =
            (near.text, far.text, info.text.as_ref())
        {
            // `text_accepted` already excludes a secure-text offer (no plaintext downgrade) and a WS
            // takeover; only a genuine plaintext↔plaintext stream installs the in-kernel `Forward` relay.
            if text_accepted && !b_text.secure && b_text.remote_rtp.port() != 0 {
                let b_text_rtp = b_text.remote_rtp;
                far_text_remote = Some(b_text_rtp);
                // Gate each side's text ingress to its signalled source, tightened to the
                // `received-from` public IP when the proxy supplied one, and aim each direction at
                // that same effective address until the latch forms (the audio-leg posture).
                let near_text_gate = apply_received_from(near.text_remote_rtp, offer_received_from);
                let far_text_gate = apply_received_from(Some(b_text_rtp), profile.received_from)
                    .unwrap_or(b_text_rtp);
                let near_text_action = FlowAction::Forward(ingress_rule(
                    far_text.id,
                    Some(far_text_gate),
                    near_text_gate,
                    profile,
                    latch_off.near,
                    false,
                ));
                if let Err(error) = self.datapath.install_flow(near_text.id, near_text_action) {
                    return Err(boxed_error_result("install near->far text flow", &error));
                }
                let far_text_action = FlowAction::Forward(ingress_rule(
                    near_text.id,
                    near_text_gate,
                    Some(far_text_gate),
                    profile,
                    latch_off.far,
                    false,
                ));
                if let Err(error) = self.datapath.install_flow(far_text.id, far_text_action) {
                    return Err(boxed_error_result("install far->near text flow", &error));
                }
                text_relay_flows.push((near_text.id, near_text_action));
                text_relay_flows.push((far_text.id, far_text_action));
            }
        }

        // RFC 4103 SECURE text (SDES-SRTP) — the per-leg `SecureLeg` bridge. Unlike the plaintext relay
        // it cannot run in-kernel (SRTP must be terminated in userspace), so it is registered on the
        // text processor from the start: both text endpoints `Redirect`ed, one `SecureLeg` per leg with
        // its OWN SDES keys (near = engine↔A, far = engine↔B), and held there for the call's life
        // (docs/security-and-nat.md Layer 5f — mirrors the audio SDES bridge). A→B text is decrypted on
        // the near leg and re-encrypted on the far leg (and B→A the reverse), so the two sides re-key
        // independently and no plaintext ever crosses to a secure peer. A mixed secure/plaintext text
        // bridge was refused above (declined), never keyed here.
        let mut secure_text_registered = false;
        if secure_text_accepted {
            if let (
                Some(near_text),
                Some(far_text),
                Some(b_text),
                Some(near_local),
                Some(near_remote),
                Some(far_local),
                Some(a_text_dst),
            ) = (
                near.text,
                far.text,
                info.text.as_ref(),
                near_text_local_crypto,
                near_text_remote_crypto,
                far_text_local_crypto,
                near.text_remote_rtp,
            ) {
                if let Some(far_remote) = b_text.crypto.first().copied() {
                    let b_text_rtp = b_text.remote_rtp;
                    far_text_remote = Some(b_text_rtp);
                    // Same per-stream source gate + symmetric-latch posture as the plaintext text relay
                    // and the audio SDES bridge: gate each side to its signalled source, tightened to the
                    // `received-from` public IP when the proxy supplied one, and aim each direction at
                    // that same effective address until the latch forms (docs/security-and-nat.md §4).
                    let near_text_gate =
                        apply_received_from(near.text_remote_rtp, offer_received_from);
                    let far_text_gate =
                        apply_received_from(Some(b_text_rtp), profile.received_from)
                            .unwrap_or(b_text_rtp);
                    let near_rule = ingress_rule(
                        far_text.id,
                        Some(far_text_gate),
                        near_text_gate,
                        profile,
                        latch_off.near,
                        false,
                    );
                    let far_rule = ingress_rule(
                        near_text.id,
                        Some(near_text_gate.unwrap_or(a_text_dst)),
                        Some(far_text_gate),
                        profile,
                        latch_off.far,
                        false,
                    );
                    let latch = (
                        near_rule.latch != LatchPolicy::Off,
                        far_rule.latch != LatchPolicy::Off,
                    );
                    // One `SecureLeg` per text leg (its own SDES keys), each shared by both directions —
                    // exactly as the audio bridge shares a leg's contexts (single-owner actor ⇒ the
                    // `Mutex` is uncontended).
                    // Carry the live legs' SRTP rollover into the rebuilt ones (RFC 3711 §3.3.1) — a
                    // renegotiation re-registers the text actor, and restarting either counter at 0
                    // breaks a stream that has already run past a sequence wrap, exactly as it does
                    // on the audio legs above.
                    // A renegotiation that repeats a key keeps the actor's live leg and its send window
                    // (RFC 3711 §9.1); only a changed key is replaced, in place.
                    let (near_leg, far_leg) = match self.text.secure_legs(call_id) {
                        Some((near_live, far_live)) => {
                            near_live
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .adopt(Some(&near_local.key), Some(&near_remote.key));
                            far_live
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .adopt(Some(&far_local.key), Some(&far_remote.key));
                            (near_live, far_live)
                        }
                        None => (
                            Arc::new(Mutex::new(SecureLeg::new(
                                &near_local.key,
                                &near_remote.key,
                            ))),
                            Arc::new(Mutex::new(SecureLeg::new(&far_local.key, &far_remote.key))),
                        ),
                    };
                    let a_to_b = TextDirectionConfig {
                        ingress_endpoint: near_text.id,
                        accepted_source: near_rule.accepted_source,
                        egress_endpoint: far_text.id,
                        egress_dst: b_text_rtp,
                        t140_payload_type: text_t140_payload_type,
                        red_payload_type: text_red_payload_type,
                        secure_ingress: Some(near_leg.clone()), // decrypt A's ingress
                        secure_egress: Some(far_leg.clone()),   // encrypt egress toward B
                    };
                    let b_to_a = TextDirectionConfig {
                        ingress_endpoint: far_text.id,
                        accepted_source: far_rule.accepted_source,
                        egress_endpoint: near_text.id,
                        egress_dst: a_text_dst,
                        t140_payload_type: text_t140_payload_type,
                        red_payload_type: text_red_payload_type,
                        secure_ingress: Some(far_leg), // decrypt B's ingress
                        secure_egress: Some(near_leg), // encrypt egress toward A
                    };
                    let text_call = TextCall::new(
                        call_id,
                        from_tag,
                        Some(to_tag.to_string()),
                        a_to_b,
                        b_to_a,
                        latch.0 || latch.1,
                    )
                    .with_leg_latch(latch.0, latch.1);
                    // Event::Text flows only when the controller asked for it (parity with the plaintext
                    // path); the CDR content QoS accrues regardless (read via `final_counters`).
                    self.text
                        .register(text_call, self.datapath.clone(), secure_text_events_sink);
                    secure_text_registered = true;
                    // Redirect both text endpoints so the dispatcher routes them to the text actor,
                    // registered first so the first redirected datagram finds it (and its keys).
                    for endpoint in [near_text.id, far_text.id] {
                        if let Err(error) =
                            self.datapath.install_flow(endpoint, FlowAction::Redirect)
                        {
                            self.text.deregister(call_id);
                            return Err(boxed_error_result("install secure text redirect", &error));
                        }
                    }
                }
            }
        }
        Ok(AnsweredText {
            far_text_remote,
            text_relay_flows,
            secure_text_registered,
        })
    }
}
