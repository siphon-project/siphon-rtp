//! The `answer_local` verb: the engine answers a single-leg offer itself (IVR, echo, announcement).

use super::LegBind;
use siphon_rtp_codec::factory::{self, CodecSpec};
use siphon_rtp_datapath::{AddressFamily, Datapath, IceAgentMode, IceConfig, SourceFilter};
use siphon_rtp_dtls::{DtlsRole, Fingerprint as DtlsFingerprint};
use siphon_rtp_proto::{CmdResult, ProfileFlags};
use siphon_rtp_srtp::leg::SecureLeg;
use siphon_rtp_srtp::sdes::CryptoAttribute;
use std::collections::HashSet;
use std::sync::Arc;

use crate::dtls_bridge::DtlsCallPlan;
use crate::ice;
use crate::media_pipeline::MediaControl;
use crate::sdp::{self, EngineMedia, IceRewrite, ImageRewrite, SecurityAdvertisement, TextRewrite};

use super::negotiate::{
    bridge_source_filter, filter_component, ice_directive, ice_tie_breaker, parse_codec_flags,
    peer_ice_credentials, resolve_rtcp_mux, IceDirective,
};
use super::takeover::{ws_takeover_media_address, WsBridgeProcessing, WsBridgeSetup};
use super::{
    boxed_error_result, error_result, ok_sdp, unknown_call, Call, CallerMediaLeg, ClientId, Engine,
    Leg, PipelineKind, PromoteMode, PromotionReason,
};

/// What bridging a single-leg answer to a WebSocket server reads: the negotiated codec and SDP,
/// the caller's keying and ICE, and the endpoint the answer advertised.
/// The locally answered leg [`Engine::key_local_pipeline`] keys.
struct LocalLeg<'a> {
    near_rtp: siphon_rtp_datapath::Endpoint,
    info: &'a sdp::MediaInfo,
    profile: &'a ProfileFlags,
    ice_running: bool,
}

/// Where [`Engine::register_single_leg_dtls`] puts the handshake.
struct SingleLegDtls<'a> {
    near_rtp: siphon_rtp_datapath::Endpoint,
    peer: std::net::SocketAddr,
    accepted_source: SourceFilter,
    gate_on_ice: bool,
    peer_fingerprint: &'a sdp::Fingerprint,
    peer_setup: Option<sdp::Setup>,
}

/// What a single-leg local call is registered from.
pub(super) struct LocalCallSpec<'a> {
    pub(super) client: ClientId,
    pub(super) call_id: &'a str,
    pub(super) from_tag: String,
    pub(super) near_rtp: siphon_rtp_datapath::Endpoint,
    pub(super) near_rtcp: Option<siphon_rtp_datapath::Endpoint>,
    pub(super) near_advertised: std::net::IpAddr,
    pub(super) peer: LocalPeer,
    pub(super) profile: &'a ProfileFlags,
    /// Whether the call is made before the caller has answered, so its silence is judged against
    /// the setup ceiling until the first packet arrives (see `Call::anchored_before_answer`).
    pub(super) anchored_before_answer: bool,
}

/// What the call records of its one party's signalling: everything an `answer_local` reads off the
/// caller's offer and an `offer_local` only learns from the caller's answer.
pub(super) struct LocalPeer {
    pub(super) remote_rtp: Option<std::net::SocketAddr>,
    pub(super) remote_rtcp: Option<std::net::SocketAddr>,
    pub(super) secure: bool,
    pub(super) direction: sdp::MediaDirection,
    pub(super) telephone_events: Vec<sdp::TelephoneEvent>,
}

impl LocalPeer {
    /// The party as its SDP signalled it.
    pub(super) fn signalled(info: &sdp::MediaInfo) -> Self {
        Self {
            remote_rtp: Some(info.remote_rtp),
            remote_rtcp: Some(info.remote_rtcp),
            secure: info.secure,
            direction: info.direction,
            telephone_events: info.telephone_events(),
        }
    }

    /// A party that has signalled nothing yet (an engine offer awaiting its answer).
    pub(super) fn unsignalled() -> Self {
        Self {
            remote_rtp: None,
            remote_rtcp: None,
            secure: false,
            direction: sdp::MediaDirection::default(),
            telephone_events: Vec::new(),
        }
    }
}

/// What arms the RFC 8445 agent of a single-leg call.
pub(super) struct IceArming<'a> {
    /// The engine's own credentials.
    pub(super) config: IceConfig,
    /// The peer's credentials; without them no agent can run.
    pub(super) peer: Option<&'a ice::IceCredentials>,
    /// The peer's candidates.
    pub(super) remote_candidates: &'a [siphon_rtp_ice::Candidate],
    /// The candidates the engine advertised.
    pub(super) local_candidates: &'a [siphon_rtp_ice::Candidate],
    /// The engine's ICE role. RFC 8445 §6.1.1: the offerer controls, and so does a full agent facing
    /// a lite one.
    pub(super) controlling: bool,
}

pub(super) struct LocalTakeover<'a> {
    pub(super) call_id: &'a str,
    pub(super) ws_uri: String,
    pub(super) chosen: CodecSpec,
    pub(super) offerer_security: &'a WsTakeoverSecurity,
    pub(super) near_local_crypto: Option<CryptoAttribute>,
    pub(super) ice_config: Option<IceConfig>,
    pub(super) info: &'a sdp::MediaInfo,
    pub(super) profile: &'a ProfileFlags,
    pub(super) near_rtp: siphon_rtp_datapath::Endpoint,
    pub(super) peer_ice: &'a Option<ice::IceCredentials>,
    pub(super) ice_candidates: &'a [siphon_rtp_ice::Candidate],
    pub(super) answer_sdp: String,
    /// The engine's ICE role on the takeover leg (RFC 8445 §6.1.1).
    pub(super) controlling: bool,
    /// The creation of the call this takeover was begun on ([`Call::instance`]).
    pub(super) instance: u64,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// What an `answer_local` on `call_id` finds already registered: `Ok(false)` for nothing,
    /// `Ok(true)` for a single-leg call `client` owns (which the answer replaces), and a refusal for
    /// anything else.
    ///
    /// Ownership first (A3 — docs/security-and-nat.md §5): a call another client owns gets the same
    /// `unknown call` every cross-client reference does, and is left untouched.
    ///
    /// A call with a far leg is refused, never replaced. It is a two-party relay, or an offer whose
    /// far leg a B side may still answer onto — and this verb writes a single-leg call, so replacing
    /// it would cut the far party off mid-call. A controller that sends this believes the leg is
    /// one-legged when it is not; an explicit refusal tells it so, where replacing the relay would
    /// silently end the far party's audio. `reoffer` renegotiates a live relay on its own ports, and
    /// `delete` is how a controller starts over.
    ///
    /// Re-answering a single-leg call the client owns is the in-dialog re-offer on an IVR /
    /// announcement / controller-anchored leg (a hold, a resume, an RFC 4028 session refresh), which
    /// a controller answers with another `answer_local` on the same call-id. That is replacement on
    /// fresh ports, the same as a repeated `offer` (see `replace_offered_call`).
    fn local_call_gate(&self, client: ClientId, call_id: &str) -> Result<bool, Box<CmdResult>> {
        let Some(existing) = self.calls.get(call_id) else {
            return Ok(false);
        };
        if !existing.admits(client, call_id) {
            return Err(Box::new(unknown_call(call_id)));
        }
        if existing.far.is_some() {
            return Err(Box::new(CmdResult::Error {
                reason: "answer_local: call-has-a-far-leg: the call-id is a two-party call (a \
                         relay, or an offer awaiting its answer); answer_local writes a single-leg \
                         call and will not replace it. Use reoffer to renegotiate the relay, or \
                         delete it first"
                    .to_string(),
            }));
        }
        Ok(true)
    }

    /// The engine's own keying for a secure takeover leg — its SDES key (RFC 4568) or its
    /// certificate fingerprint plus the complement of the offerer's `a=setup` (RFC 5763 §5). The
    /// SDES key is returned too, so the `SecureLeg` encrypts egress with exactly the key this answer
    /// told the peer to decrypt with. On an error the call's `endpoints` are freed.
    async fn local_answer_keying(
        &self,
        offerer_security: &WsTakeoverSecurity,
        endpoints: &[siphon_rtp_datapath::Endpoint],
    ) -> Result<(Option<SecurityAdvertisement>, Option<CryptoAttribute>), Box<CmdResult>> {
        Ok(match offerer_security {
            WsTakeoverSecurity::Plain => (None, None),
            // Under the tag and suite of the offer line accepted (RFC 4568 §5.1.2).
            WsTakeoverSecurity::Sdes { peer_key } => match CryptoAttribute::answer_to(peer_key) {
                Ok(local) => (Some(SecurityAdvertisement::Secure(local)), Some(local)),
                Err(error) => {
                    self.free(endpoints).await;
                    return Err(boxed_error_result(
                        "answer_local: generate SDES key",
                        &error,
                    ));
                }
            },
            WsTakeoverSecurity::Dtls { peer_setup, .. } => {
                let Some(certificate) = self.dtls_certificate.as_ref() else {
                    self.free(endpoints).await;
                    return Err(boxed_error_result(
                        "answer_local",
                        &"ws-takeover-unkeyable: engine has no DTLS certificate",
                    ));
                };
                // The answerer's `a=setup` for the offerer's (RFC 4145 §4.1, RFC 5763 §5): an
                // `active` offerer, or one that sent no `a=setup`, makes the engine passive (the DTLS
                // server); `passive` or `actpass` makes it active.
                let (setup, _) = super::negotiate::answerer_dtls_setup(*peer_setup, None);
                let fingerprint = certificate.fingerprint();
                (
                    Some(SecurityAdvertisement::Dtls {
                        fingerprint: sdp::Fingerprint {
                            hash_function: fingerprint.hash_function,
                            bytes: fingerprint.bytes,
                        },
                        setup,
                        tls_id: None,
                    }),
                    None,
                )
            }
        })
    }

    /// The candidates and agent configuration of a single-leg answer that runs ICE, none without
    /// credentials. Neither a single-leg local answer nor a conference seat relays text or fax.
    pub(super) async fn gather_local_ice(
        &self,
        credentials: Option<&ice::IceCredentials>,
        (near_rtp, near_rtcp, near_advertised): (
            siphon_rtp_datapath::Endpoint,
            Option<siphon_rtp_datapath::Endpoint>,
            std::net::IpAddr,
        ),
    ) -> (Vec<siphon_rtp_ice::Candidate>, Option<IceConfig>) {
        let Some(credentials) = credentials else {
            return (Vec::new(), None);
        };
        let config = IceConfig {
            local_ufrag: credentials.ufrag.clone(),
            local_pwd: credentials.pwd.clone(),
        };
        let leg = Leg::audio_only(near_rtp, near_rtcp, near_advertised);
        let candidates = self.gather_leg_candidates(&leg, &config).await;
        (candidates, Some(config))
    }

    /// Tear down the single-leg call a re-answer replaces — the same end-of-call path as `delete`,
    /// so the CDR is emitted and its ports, endpoint index entries, datapath flows, pipelines and
    /// quota slot are all released — and re-check the call-id is now free.
    ///
    /// The removal is conditional on the call still being this client's single-leg call, so a
    /// relay that took the id while the replacement's ports were being bound is refused rather
    /// than destroyed. `None` means the call-id is free to register.
    async fn replace_local_call(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
    ) -> Result<(), Box<CmdResult>> {
        if let Some((_, previous)) = self.calls.remove_if(call_id, |_, call| {
            call.admits(client, call_id) && call.far.is_none()
        }) {
            // A re-answer of the same dialog is the same call to the target, so a lawful
            // interception on it is handed to the replacement rather than ended with the old
            // pipeline: the delivery connection, Correlation ID and sequence carry on. Marked
            // before the teardown below, which would otherwise end it.
            self.begin_x3_hand_over(client, call_id, from_tag);
            tracing::info!(
                target: "siphon_rtp::control",
                %call_id,
                "answer_local replaces the single-leg call with the same id — tearing the old one \
                 down first"
            );
            // No `MediaTimeout` event: the controller caused this, it is not a dead path.
            self.finish_call(call_id, &previous, "replaced").await;
        }
        match self.local_call_gate(client, call_id) {
            Ok(false) => Ok(()),
            // Another `answer_local` on the same id registered while this one was tearing down.
            Ok(true) => {
                self.abandon_x3_hand_over(call_id).await;
                Err(Box::new(CmdResult::Error {
                    reason: "answer_local: a concurrent answer_local registered this call-id first"
                        .to_string(),
                }))
            }
            Err(refusal) => {
                self.abandon_x3_hand_over(call_id).await;
                Err(refusal)
            }
        }
    }

    /// Record the half-built call before selecting the codec, so the reject path exercises the same
    /// teardown as a live call (frees the ports + releases the client quota). `to_tag: None` — there
    /// is no far leg. `near_codec` is set to the chosen codec below, right before promotion.
    fn register_local_call(&self, spec: LocalCallSpec<'_>) {
        let (client, call_id) = (spec.client, spec.call_id);
        let call = self.new_local_call(spec);
        self.calls.insert(call_id.to_string(), call);
        self.index_new_call(call_id, client);
    }

    /// The [`Call`] of a single-leg local call: the one leg the caller reaches, no far leg and no
    /// pipeline yet. Shared by `answer_local`, which knows the caller's media address, and
    /// `offer_local`, which does not until the answer arrives.
    pub(super) fn new_local_call(&self, spec: LocalCallSpec<'_>) -> Call {
        let LocalCallSpec {
            client,
            call_id: _,
            from_tag,
            near_rtp,
            near_rtcp,
            near_advertised,
            peer,
            profile,
            anchored_before_answer,
        } = spec;
        Call {
            owner: client,
            created_tick: self.datapath.now_ticks(),
            anchored_before_answer,
            started_at_unix_ms: super::unix_time_ms(),
            near_media_started_at_unix_ms: None,
            far_media_started_at_unix_ms: None,
            ice: None,
            // A single-leg local answer mints no ICE of its own, so there is no pair to keep
            // consent on either side.
            near_remote_ice: None,
            far_remote_ice: None,
            near_remote_candidates: Vec::new(),
            near_peer_is_lite: false,
            far_local_candidates: Vec::new(),
            near_local_candidates: Vec::new(),
            // No far leg to take ICE off.
            far_ice_removed: false,
            from_tag,
            to_tag: None,
            near: Leg {
                rtp: near_rtp,
                rtcp: near_rtcp,
                remote_rtp: peer.remote_rtp,
                remote_rtcp: peer.remote_rtcp,
                advertised_ip: near_advertised,
                // A single-leg local answer relays no text stream.
                text: None,
                text_remote_rtp: None,
                // Neither a single-leg local answer nor a conference seat relays fax.
                image: None,
                image_remote: None,
                floor: None,
                floor_remote: None,
                floor_format: siphon_rtp_proto::ControlFormat::Mcptt,
                video: None,
            },
            // No B-facing leg, and never will be: this verb *is* the answer (see the allocation
            // comment above). `answer` refuses to run on such a call rather than inventing one.
            far: None,
            caller_media_leg: CallerMediaLeg::Near,
            far_local_crypto: None,
            far_remote_crypto: None,
            far_dtls: false,
            far_dtls_role: None,
            far_downgraded_to_plain: false,
            far_rtcp_fallback: false,
            // Recorded for symmetry; a single-leg call never reaches `answer`.
            near_secure: peer.secure,
            // A single-leg call's keying lives on the takeover leg, not on the two-party pair.
            near_local_crypto: None,
            near_remote_crypto: None,
            near_dtls: None,
            near_codec: None,
            // A single-leg local answer never reaches `answer`, so the offered set is unused.
            near_offered_codecs: Vec::new(),
            near_codec_withheld: false,
            far_codec: None,
            // The caller's own direction. A single-leg call has no second party, so the far default
            // never contributes — `legs_expected_to_send` only walks a far leg that exists.
            near_direction: peer.direction,
            far_direction: sdp::MediaDirection::default(),
            // Settled with the codec below, like `near_codec`.
            near_telephone_event: None,
            near_offered_telephone_events: peer.telephone_events,
            far_telephone_event: None,
            pipeline: PipelineKind::Passthrough,
            // Refused above: a locally answered call synthesizes its own audio, so it can never
            // be a fax relay.
            fax_passthrough: false,
            near_sip_call_id: profile.sip_call_id.clone(),
            far_sip_call_id: None,
            caller_source_posture: super::negotiate::SourcePosture::from_profile(profile),
            near_secure_key: None,
            relay_flows: Vec::new(),
            promotion_reasons: HashSet::new(),
            offer_received_from: profile.received_from,
            // No far party, so no far hint and no re-offer from one.
            far_received_from: None,
            pending_far_reoffer: None,
            // Set below once the answered codec is known (a single-leg local answer negotiates CN
            // at the chosen codec's clock rate); left `None` for the reject path.
            comfort_noise_payload_type: None,
            text_t140_payload_type: None,
            text_red_payload_type: None,
            // A single-leg local answer negotiates no text stream.
            text_relay_flows: Vec::new(),
            text_promotion_reasons: HashSet::new(),
            text_events: false,
            text_secure: false,
            near_text_remote_crypto: None,
            far_text_local_crypto: None,
            near_text_local_crypto: None,
            // Set once the local answer is complete (see the end of `answer_local`).
            video: super::call_video::CallVideo::default(),
            local_answer: None,
            seat: None,
            seating: false,
            secure_hold: None,
            local_offer: None,
            instance: super::next_call_instance(),
        }
    }

    /// WebSocket bridge (mod_audio_stream / voice-AI) on a single-leg answer — the same
    /// `ProfileFlags::ws_uri` takeover `offer` honours, and the shape the voice-AI feature actually
    /// wants: "the AI answers the call". `answer_local` already means *the engine is the far side*,
    /// so `ws_uri` simply replaces the locally-generated far side (prompt / echo) with the WS server.
    /// There is no leg B to reconcile, no `to_tag`, and no ordering question about which side arrives
    /// first — and the answer above already picked exactly ONE encodable codec, so the L16 bridge
    /// format is unambiguous here in a way it is not on the offer path.
    ///
    /// It bridges the call's only endpoint, which is also the one this answer advertised — the same
    /// rule `offer` follows ("bridge what the peer was told to send to") and the same endpoint
    /// `promote_to_processing`'s single-leg branch reflects on.
    ///
    /// A dial failure fails the command: returning `ok` while the requested bridge is not up would
    /// connect a caller to nothing and give the controller no way to notice, so it is torn down and
    /// reported exactly like `no-encodable-codec` (the controller renders a real SIP failure).
    pub(super) async fn answer_local_takeover(&self, takeover: LocalTakeover<'_>) -> CmdResult {
        let LocalTakeover {
            call_id,
            ws_uri,
            chosen,
            offerer_security,
            near_local_crypto,
            ice_config,
            info,
            profile,
            near_rtp,
            peer_ice,
            ice_candidates,
            answer_sdp,
            controlling,
            instance,
        } = takeover;
        // Record the negotiated ingress codec + the takeover pipeline before the bridge is built.
        // `far_codec` stays `None`: the WS server is the far side and it speaks L16, not an RTP
        // codec — a `far_codec` here would claim a far RTP party that does not exist (`offer`'s WS
        // arm records the same shape).
        if let Some(mut call) = self
            .calls
            .get_mut(call_id)
            .filter(|call| call.instance == instance)
        {
            call.near_codec = Some(chosen.clone());
            call.pipeline = PipelineKind::Ws;
        }
        // The takeover leg's SRTP state (RFC 3711). SDES is keyed right here — the answer above
        // carries the engine's own key and the offer carried the peer's, so both halves are known
        // synchronously. DTLS starts **unkeyed**: the RFC 5764 handshake only completes after this
        // command has returned, and until it does the registry drops ingress *and* refuses egress
        // rather than emitting anything in the clear.
        let secure = match offerer_security {
            WsTakeoverSecurity::Plain => None,
            WsTakeoverSecurity::Sdes { peer_key } => {
                // Key direction (RFC 4568 / `SecureLeg::new`): encrypt egress with the key this
                // answer advertised, decrypt ingress with the key the offer carried.
                let Some(local) = near_local_crypto else {
                    self.teardown_call_instance(call_id, Some(instance)).await;
                    return error_result(
                        "ws bridge",
                        &"ws-takeover-unkeyable: no engine SDES key was minted (internal)",
                    );
                };
                Some(Arc::new(crate::ws_bridge::WsSecureLeg::keyed(
                    SecureLeg::new(&local.key, &peer_key.key),
                )))
            }
            WsTakeoverSecurity::Dtls { .. } => {
                Some(Arc::new(crate::ws_bridge::WsSecureLeg::pending()))
            }
        };
        // An ICE takeover leg starts with the source gate OPEN, because a connectivity check
        // legitimately arrives from a peer-reflexive transport the SDP never carried (RFC 8445
        // §7.3.1.3) — safe only because `ice_pending` drops **all** media until the agent selects,
        // at which point the gate narrows to the selected pair.
        let ice_pending = ice_config.is_some();
        // Aim the downlink at the caller's `received-from` public IP when the control supplied
        // one, and gate its ingress on the same address — identical to the offer path.
        let a_media = ws_takeover_media_address(info.remote_rtp, profile.received_from);
        let accepted_source = if ice_pending {
            SourceFilter::Any
        } else {
            bridge_source_filter(profile, a_media)
        };
        // The dial is the one long await of the setup, and the call-id can be deleted and created
        // again meanwhile. Dialled here, ahead of the setup, so that what comes back from it is
        // checked against the creation of the call this takeover began on: a failed dial then ends
        // only that call, and a successful one for a call that is gone is dropped unused.
        let socket = match self.dial_ws(call_id, &ws_uri).await {
            Ok(socket) => socket,
            Err(reason) => {
                self.teardown_call_instance(call_id, Some(instance)).await;
                return error_result("ws bridge", &reason);
            }
        };
        if !self
            .calls
            .get(call_id)
            .is_some_and(|call| call.instance == instance)
        {
            return error_result("ws bridge", &super::takeover::SUPERSEDED_DIAL);
        }
        if let Err(reason) = self
            .setup_ws_bridge(WsBridgeSetup {
                call_id,
                ws_uri: &ws_uri,
                endpoint_a: near_rtp.id,
                a_rtp: a_media,
                codec: Some(&chosen),
                accepted_source,
                ice_pending,
                secure,
                processing: WsBridgeProcessing::from_profile(profile),
                // Negotiation-time: a fresh egress watch, and no relay displaced (there is none
                // yet) — so there is nothing for a detach to put back either.
                egress: None,
                takeover: None,
                socket: Some(socket),
            })
            .await
        {
            self.teardown_call_instance(call_id, Some(instance)).await;
            return error_result("ws bridge", &reason);
        }
        // Arm the full RFC 8445 agent on the takeover endpoint. `ForwardOnly`: the agent owns
        // request handling (the §7.3.1.1 role conflict, §7.3.1.3 peer-reflexive discovery and
        // §7.3.1.5 nomination all need state the datapath does not have), so the datapath answers
        // nothing here. Done after the bridge is registered so a selection always finds its route.
        if let Some(config) = ice_config {
            if !self.arm_single_leg_ice(
                call_id,
                near_rtp,
                IceArming {
                    config,
                    peer: peer_ice.as_ref(),
                    remote_candidates: &info.candidates,
                    local_candidates: ice_candidates,
                    controlling,
                },
            ) {
                self.teardown_call_instance(call_id, Some(instance)).await;
                return error_result(
                    "ws bridge",
                    &"ws-takeover-ice-unsupported: no ICE agent available (internal)",
                );
            }
        }
        // A DTLS-SRTP takeover leg needs the handshake in front of its endpoint: the bridge keeps
        // the RFC 7983 demux (DTLS records drive the handshake, media is forwarded on) and hands
        // the derived key to the WS leg, which is the single owner of the crypto — the same shape
        // a DTLS conference seat and a `DtlsMedia` call use. Registered last so the WS route
        // exists before any packet can be released to it.
        if let WsTakeoverSecurity::Dtls {
            peer_fingerprint,
            peer_setup,
        } = offerer_security
        {
            let target = crate::dtls_bridge::PipelineTarget::Ws {
                ws: self.ws.clone(),
                call_id: call_id.to_string(),
            };
            let dtls = SingleLegDtls {
                near_rtp,
                peer: info.remote_rtp,
                accepted_source,
                gate_on_ice: ice_pending,
                peer_fingerprint,
                peer_setup: *peer_setup,
            };
            if !self.register_single_leg_dtls(dtls, target) {
                self.teardown_call_instance(call_id, Some(instance)).await;
                return error_result(
                    "ws bridge",
                    &"ws-takeover-unkeyable: engine has no DTLS certificate",
                );
            }
        }
        tracing::info!(
            target: "siphon_rtp::media",
            call_id = %call_id,
            offerer = %info.remote_rtp,
            codec = %chosen.encoding_name,
            role = "uas_local_ws",
            "websocket bridge attached to the single-leg answer"
        );
        // Deliberately no RFC 3389 comfort noise on this path: CN egress is generated by the
        // promoted media actor, which a takeover call does not have. Advertising CN the bridge can
        // never send would be an answer the media path cannot back, so the answer stays silent
        // about it (`force_answer_codec` already dropped it from the m-line).
        self.ok_sdp_keyed(call_id, answer_sdp, None, profile).await
    }

    /// Key the single-leg pipeline for a secure offerer. The answer above already advertises the
    /// engine's own SDES key or DTLS fingerprint — that part was always correct — and until now it
    /// was the *media path* that had nothing behind it, which is why the verb refused a secure
    /// offerer outright rather than answering keying it could not honour.
    ///
    /// The single-leg shape is its own: both directions face the same caller on the same endpoint,
    /// and the caller is the secure side, so each direction both decrypts what arrives and encrypts
    /// what leaves (`attach_near_secure_leg`). The two-leg method keys A-plaintext/B-secure and
    /// would leave an IVR that decrypted the caller and answered it in the clear.
    /// Arm the full RFC 8445 agent on a single-leg call's one endpoint (`ForwardOnly`: the agent owns
    /// request handling — the §7.3.1.1 role conflict, §7.3.1.3 peer-reflexive discovery and §7.3.1.5
    /// nomination all need state the datapath does not have — so the datapath answers nothing).
    /// Returns `false` when no agent is running or the offer carried no credentials, both of which
    /// the callers check before anything is allocated.
    fn arm_single_leg_ice(
        &self,
        call_id: &str,
        near_rtp: siphon_rtp_datapath::Endpoint,
        arming: IceArming<'_>,
    ) -> bool {
        let IceArming {
            config,
            peer,
            remote_candidates,
            controlling,
            local_candidates,
        } = arming;
        let (Some(agents), Some(peer)) = (self.ice_agents.clone(), peer) else {
            return false;
        };
        let agent_config = siphon_rtp_ice::agent::AgentConfig::new(
            siphon_rtp_ice::agent::Credentials::new(
                config.local_ufrag.clone(),
                config.local_pwd.clone(),
            ),
            siphon_rtp_ice::agent::Credentials::new(peer.ufrag.clone(), peer.pwd.clone()),
            controlling,
            ice_tie_breaker(),
        )
        .with_candidates(
            filter_component(local_candidates, 1),
            filter_component(remote_candidates, 1),
        );
        self.datapath.set_ice_agent(
            near_rtp.id,
            config,
            IceAgentMode::ForwardOnly,
            agents.events(),
        );
        agents.register(near_rtp.id, call_id, near_rtp.local_addr, agent_config, 0);
        true
    }

    /// Put the DTLS-SRTP handshake in front of a single-leg call's one endpoint: the bridge keeps the
    /// RFC 7983 demux (DTLS records drive the handshake, media is forwarded on) and hands the derived
    /// key to `target`, the single owner of the crypto — a WebSocket takeover leg, or the engine's own
    /// pipeline. Returns `false` when the engine has no DTLS certificate.
    fn register_single_leg_dtls(
        &self,
        dtls: SingleLegDtls<'_>,
        target: crate::dtls_bridge::PipelineTarget,
    ) -> bool {
        let Some(certificate) = self.dtls_certificate.clone() else {
            return false;
        };
        // The role matching the `a=setup` the answer advertised (RFC 4145 §4.1, RFC 5763 §5).
        let (_, role): (sdp::Setup, DtlsRole) =
            super::negotiate::answerer_dtls_setup(dtls.peer_setup, None);
        self.dtls_bridge().register_for_pipeline(
            DtlsCallPlan {
                // One muxed endpoint; the "plain" side is unused in pipeline mode (the target owns
                // egress), so it mirrors the secure one.
                plain_endpoint: dtls.near_rtp.id,
                plain_source: dtls.accepted_source,
                plain_dst: dtls.peer,
                secure_endpoint: dtls.near_rtp.id,
                secure_source: dtls.accepted_source,
                secure_dst: dtls.peer,
                secure_local: dtls.near_rtp.local_addr,
                certificate,
                role,
                peer_fingerprint: DtlsFingerprint::new(
                    dtls.peer_fingerprint.hash_function.clone(),
                    dtls.peer_fingerprint.bytes.clone(),
                ),
                // RFC 8445 §12: key the pair ICE chose, but only when an agent is actually running —
                // otherwise no selection is coming and the handshake would hang.
                gate_on_ice: dtls.gate_on_ice,
                ice_validated: None,
                plain_rtcp: None,
            },
            target,
        );
        true
    }

    async fn key_local_pipeline(
        &self,
        call_id: &str,
        offerer_security: &WsTakeoverSecurity,
        near_local_crypto: Option<CryptoAttribute>,
        leg: LocalLeg<'_>,
    ) -> Option<CmdResult> {
        match offerer_security {
            WsTakeoverSecurity::Plain => {}
            WsTakeoverSecurity::Sdes { peer_key } => {
                // SDES is keyed synchronously: this answer carries the engine's key and the offer
                // carried the peer's, so both halves are known now (RFC 4568). Key direction per
                // `SecureLeg::new`: encrypt egress with ours, decrypt ingress with theirs.
                let Some(local) = near_local_crypto else {
                    self.teardown_call(call_id).await;
                    return Some(error_result(
                        "answer_local",
                        &"secure-offerer-unkeyable: no engine SDES key was minted (internal)",
                    ));
                };
                let leg = Arc::new(std::sync::Mutex::new(SecureLeg::new(
                    &local.key,
                    &peer_key.key,
                )));
                if let Some(mut call) = self.calls.get_mut(call_id) {
                    call.near_secure_key = Some(super::NearSecureKey(leg.clone()));
                }
                if !self
                    .media
                    .control(call_id, MediaControl::AttachNearSecureLeg { leg })
                {
                    self.teardown_call(call_id).await;
                    return Some(error_result(
                        "answer_local",
                        &"secure-offerer-unkeyable: media actor unavailable",
                    ));
                }
            }
            // DTLS-SRTP (RFC 5764): the handshake runs in front of the endpoint and hands its key to
            // the pipeline, which started gated (`with_near_secure_pending`) and neither decodes nor
            // sends anything until then. Keyed on the pair ICE selects when an agent runs.
            WsTakeoverSecurity::Dtls {
                peer_fingerprint,
                peer_setup,
            } => {
                let accepted_source = if leg.ice_running {
                    SourceFilter::Any
                } else {
                    let expected =
                        ws_takeover_media_address(leg.info.remote_rtp, leg.profile.received_from);
                    bridge_source_filter(leg.profile, expected)
                };
                let target = crate::dtls_bridge::PipelineTarget::Call {
                    media: self.media.clone(),
                    call_id: call_id.to_string(),
                    party: crate::dtls_bridge::KeyedParty::SoleParty,
                };
                let dtls = SingleLegDtls {
                    near_rtp: leg.near_rtp,
                    peer: leg.info.remote_rtp,
                    accepted_source,
                    gate_on_ice: leg.ice_running,
                    peer_fingerprint,
                    peer_setup: *peer_setup,
                };
                if !self.register_single_leg_dtls(dtls, target) {
                    self.teardown_call(call_id).await;
                    return Some(error_result(
                        "answer_local",
                        &"secure-offerer-unkeyable: engine has no DTLS certificate",
                    ));
                }
            }
        }
        None
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Single-leg UAS answer ([`Command::AnswerLocal`]): the engine *is* the far side (IVR / echo /
    /// announcement). Given the offerer's SDP and **no** peer, it synthesises an RFC 3264 answer that
    /// advertises **one** audio codec chosen from the offer (plus the telephone-event PT), and engages
    /// the transcoder now so a later PCM prompt / echo encodes to the chosen codec — rather than
    /// waiting for an answer that never comes. When no offered codec is encodable in this build it
    /// tears the half-built session down and returns [`CmdResult::Error`] with reason
    /// `"no-encodable-codec"` (the controller renders SIP 488) — RFC 3264 §6.1: the answer selects only
    /// from the **offered** formats, never a codec the engine cannot produce.
    ///
    /// **One leg, not two.** Unlike [`Self::offer`], which binds a B-facing leg because a B side may
    /// still answer, this verb *is* the answer: there is no `to_tag`, no far party, and no second
    /// socket pair. The call holds only the caller-facing (`near`) leg — the socket this answer
    /// advertises, the source-gate anchor, the endpoint the single-leg pipeline reflects on, and the
    /// one leg its CDR reports. A later [`Self::answer`] on such a call is refused rather than served
    /// from an invented leg, and [`Command::Checkpoint`] likewise (there is no two-party state to
    /// replicate).
    ///
    /// Two profile flags therefore have nothing to act on here and are ignored: `address family`
    /// (which picks the *far* leg's family for v4↔v6 interworking — the answer must reach the caller,
    /// so it stays in the offer's family per RFC 4566 §5.7) and `direction[1]` (the far leg's named
    /// interface). `direction[0]` still selects the caller-facing interface, and the `rtcp-mux`
    /// directive is applied with its near-side meaning: this SDP is an *answer*, and RFC 5761 §5.1.1
    /// only mixes RTCP into the RTP port when both ends agreed.
    ///
    /// When the profile carries [`ProfileFlags::ws_uri`] the *far side is the WebSocket server* rather
    /// than the local prompt/echo pipeline: the engine dials it and bridges the caller's audio to it
    /// (the "AI answers the call" shape), exactly as [`Self::offer`] does for a 2-party call. The
    /// transcoder is not engaged in that mode — the bridge owns the leg — and a failed dial fails the
    /// command rather than answering `ok` with nothing attached.
    ///
    /// A secure caller is terminated on whichever of the two carries the call: SDES keyed at answer
    /// time, DTLS-SRTP by a handshake in front of the endpoint. An ICE caller runs the full agent on
    /// its leg when the engine runs agents (`--ice-full`), and the media goes to the pair it selects
    /// (RFC 8445 §12); with no agent the answer declines ICE (RFC 8839 §5.1). A takeover on an ICE
    /// caller has no such fallback, since the bridge cannot follow a selection nobody makes, and is
    /// refused instead.
    pub(super) async fn answer_local(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: String,
        sdp: &str,
        profile: &ProfileFlags,
    ) -> CmdResult {
        // A call-id already registered: refuse what this verb must not replace, before anything
        // else, so a refused command has no side effect at all.
        let replacing = match self.local_call_gate(client, call_id) {
            Ok(replacing) => replacing,
            Err(refusal) => return *refusal,
        };
        // Soft per-client call quota — a new session, gated exactly like `offer` (A3 / DoS, docs §5).
        // Re-answering the client's own single-leg call adds no session (the old one is torn down
        // below), so it is admitted at a full quota.
        if !replacing && self.client_call_count(client) >= self.max_calls_per_client {
            return CmdResult::Error {
                reason: "per-client call quota exceeded".to_string(),
            };
        }
        if let Err(reason) = self.validate_and_reserve(profile) {
            return CmdResult::Error {
                reason: format!("answer_local: {reason}"),
            };
        }
        // `answer_local` terminates the call on the engine and synthesizes its audio, which is the
        // opposite of forwarding the payload untouched. There is nothing to relay a fax to.
        if profile.fax_passthrough {
            return CmdResult::Error {
                reason: "answer_local: fax-passthrough-needs-a-peer-leg: fax_passthrough forwards \
                         the payload verbatim, and answer_local terminates the call on the engine \
                         with synthesized audio, so there is no peer to forward to"
                    .to_string(),
            };
        }
        let info = match sdp::parse(sdp) {
            Ok(info) => info,
            Err(error) => {
                return CmdResult::Error {
                    reason: format!("answer_local SDP parse failed: {error}"),
                }
            }
        };

        // How the caller secured its own media (RFC 3711): SDES-SRTP (RFC 4568, `RTP/SAVP` +
        // `a=crypto`) or DTLS-SRTP (RFC 5764, `UDP/TLS/RTP/SAVP[F]` + `a=fingerprint`). This verb is
        // the only one that can answer a secure offerer, because it *writes A's answer itself* —
        // `offer`/`answer` derive A's answer from B's SDP and so have nowhere to put the engine's own
        // keying (see the guard at the top of `offer`).
        //
        // A secure offerer is supported only in **takeover** mode (`ws_uri`), where the WS server is
        // A's far side and the SRTP terminates on the bridge's own leg. The plaintext single-leg IVR /
        // echo pipeline has no `SecureLeg`, so a secure offer there is refused rather than answered
        // with keying nothing backs (which is what it used to do: it echoed A's own `a=crypto` /
        // `a=fingerprint` straight back).
        let takeover = profile.ws_uri.is_some();
        let offerer_security = match resolve_offerer_security(&info) {
            Ok(security) => security,
            Err(reason) => return CmdResult::Error { reason },
        };
        // ICE on a takeover leg (RFC 8445). The bridge's drain task owns this leg's egress, so a
        // selection has to reach the registry as well as the datapath — `WsRegistry::ice_selected`,
        // driven from `drive_ice_agents`, exactly as a conference seat is.
        //
        // RFC 8839 §5.3: an offer whose default destination matches none of its own candidates was
        // rewritten in transit, so ICE describes a topology the media no longer follows; fall back to
        // the signalled address instead of negotiating ICE we cannot trust.
        let ice_mismatch = siphon_rtp_ice::is_ice_mismatch(info.remote_rtp, &info.candidates)
            && ice_directive(profile) != Some(IceDirective::Force);
        let offered_ice = match ice_directive(profile) {
            _ if ice_mismatch => false,
            Some(IceDirective::Force) => true,
            Some(IceDirective::Remove) => false,
            None => info.is_ice(),
        };
        // A takeover leg runs ICE only as a **full** RFC 8445 agent. The ice-lite responder adopts the
        // validated source into the datapath's own latch, which gates a `Forward` rule — and a
        // takeover leg is `Redirect`, so that gate never runs and the bridge's egress would keep going
        // to the signalled `c=`. Rather than ship a leg that is open at layer 2 and deaf at layer 4,
        // refuse: the controller learns it before it commits to the dialog.
        let peer_ice = peer_ice_credentials(&info);
        // Whether a full agent can run on the leg: the engine runs agents, and the offer carries
        // credentials and candidates for it to check against.
        let agent_possible =
            self.ice_agents.is_some() && peer_ice.is_some() && !info.candidates.is_empty();
        // A local leg (IVR / announcement / echo / voicemail) runs the agent when it can, exactly as a
        // takeover leg does. When it cannot, it declines ICE in its answer (RFC 8839 §5.1: an answer
        // without ICE attributes means ICE is not used) and runs on the signalled address — which is
        // how a SIP phone that attaches candidates to plain RTP keeps working on an engine without
        // `--ice-full`. It used to echo the offerer's own credentials back and run nothing.
        let want_ice = offered_ice && (takeover || agent_possible);
        if want_ice {
            if self.ice_agents.is_none() {
                return CmdResult::Error {
                    reason: "ws-takeover-ice-unsupported: an ICE offerer needs the full RFC 8445 \
                             agent for a WebSocket takeover (start the engine with --ice-full)"
                        .to_string(),
                };
            }
            if peer_ice.is_none() || info.candidates.is_empty() {
                return CmdResult::Error {
                    reason: "ws-takeover-ice-unsupported: the ICE offer carries no usable \
                             credentials or candidates, so no agent can run on the takeover leg"
                        .to_string(),
                };
            }
        }

        // The caller's video, decided before anything is bound so a refusal has no side effect.
        let plain_caller =
            matches!(offerer_security, WsTakeoverSecurity::Plain) && !(want_ice || info.is_ice());
        let local_video =
            match super::call_video_local::local_video_decision(sdp, profile, plain_caller) {
                Ok(decision) => decision,
                Err(reason) => return CmdResult::Error { reason },
            };

        // ONE leg, not two. `offer` allocates a near *and* a far because a B side may still answer it;
        // this verb knows from the start that none is coming, so it binds only the socket pair the
        // caller is told about. That leg is `near`, the caller-facing side by the same convention
        // `answer` follows (its SDP goes to A and advertises `near`), and it holds both halves of the
        // one party: the caller's signalled address — the source-gate / reflect target — and the socket
        // the caller sends to. Binding a second, never-advertised pair would idle two ports (four
        // unmuxed) per IVR / announcement / echo / voice-AI call for a leg no packet can ever reach.
        let near_family = AddressFamily::of(info.remote_rtp.ip());
        let (near_mux, _) = resolve_rtcp_mux(info.rtcp_mux, &profile.rtcp_mux);
        let near_per_leg = if near_mux { 1 } else { 2 };
        // `direction[0]` names the caller-facing interface, exactly as it does on a 2-leg call; the
        // second slot has no leg to select here and is ignored.
        let (near_interface, _) = self.interfaces.resolve_direction(&profile.direction);
        let (near_bind, near_advertised_override) = Self::leg_binding(near_interface, near_family);
        let near_leg = LegBind::new(near_bind, near_advertised_override);
        let near_endpoints = match self
            .alloc_endpoints(near_per_leg, near_family, near_leg)
            .await
        {
            Ok(endpoints) => endpoints,
            Err(reason) => return CmdResult::Error { reason },
        };
        let near_rtp = near_endpoints[0];
        let near_rtcp = (!near_mux).then(|| near_endpoints[1]);
        let near_advertised = near_advertised_override.unwrap_or_else(|| near_rtp.local_addr.ip());
        let mut endpoints: Vec<_> = near_endpoints.to_vec();
        // The MCPTT floor stream, if the offer carries one: terminated on an endpoint of its own.
        let local_floor = self
            .anchor_local_floor(sdp, profile, near_family, near_leg, &mut endpoints)
            .await;
        // The caller's video, on endpoints of its own; a bind failure declines it and says why.
        let (anchored_video, video_declined) = self
            .bind_local_video(
                local_video,
                near_rtp.local_addr.ip(),
                near_advertised,
                &mut endpoints,
            )
            .await;

        // The answer goes back to the offerer and advertises the leg it was allocated for — the socket
        // the caller sends to, and the one the single-leg pipeline listens on.
        let engine = EngineMedia {
            rtp: near_rtp.local_addr,
            rtcp: near_rtcp.map(|endpoint| endpoint.local_addr),
            advertised_ip: near_advertised,
        };
        let mux_override = (!profile.rtcp_mux.is_empty()).then_some(near_mux);
        // The engine's own keying for a secure takeover leg — its SDES key (RFC 4568) or its
        // certificate fingerprint plus the complement of the offerer's `a=setup` (RFC 5763 §5). The
        // SDES key is kept so the `SecureLeg` below encrypts egress with exactly the key this answer
        // told the peer to decrypt with.
        let (security, near_local_crypto) = match self
            .local_answer_keying(&offerer_security, &endpoints)
            .await
        {
            Ok(keying) => keying,
            Err(result) => return *result,
        };
        // ICE (RFC 8839 §5): re-originate with the engine's own credentials and gathered candidates
        // when the takeover leg runs an agent. The answer *is* the candidate list — there is no second
        // chance without trickle (RFC 8445 §5.1.1) — so gather before it is written. Anything else
        // passes the peer's ICE through untouched, exactly as before.
        let ice_credentials = if want_ice {
            match ice::generate_credentials() {
                Some(credentials) => Some(credentials),
                None => {
                    self.free(&endpoints).await;
                    return error_result(
                        "answer_local",
                        &"could not mint ICE credentials (OS RNG unavailable)",
                    );
                }
            }
        } else {
            None
        };
        let (ice_candidates, ice_config) = self
            .gather_local_ice(
                ice_credentials.as_ref(),
                (near_rtp, near_rtcp, near_advertised),
            )
            .await;
        let ice_rewrite = local_ice_rewrite(
            ice_credentials.as_ref(),
            &ice_candidates,
            self.advertises_lite(),
            ice_mismatch,
            &info,
        );
        let mut rewritten =
            // A single-leg local answer (IVR/echo) carries audio only: no text, no fax, nothing else.
            // `rewrite` leaves those sections as the offer wrote them and they are declined below.
            match sdp::rewrite(
                sdp,
                engine,
                ice_rewrite,
                security,
                mux_override,
                TextRewrite::None,
            ImageRewrite::None,
                ) {
                Ok(rewritten) => rewritten,
                Err(error) => {
                    self.free(&endpoints).await;
                    return CmdResult::Error {
                        reason: format!("answer_local SDP rewrite failed: {error}"),
                    };
                }
            };
        // RFC 3264 §6: the engine is the answerer here, so every stream it does not carry is declined
        // with port 0 rather than handed back as the offer wrote it.
        // A DTLS caller that offered a WebRTC data channel (RFC 8841) carries its MCPTT floor on it.
        let data_channel = matches!(offerer_security, WsTakeoverSecurity::Dtls { .. })
            && sdp::parse_data_channel(sdp).is_some();
        rewritten.sdp = self.present_local_floor(
            rewritten.sdp,
            local_floor,
            near_advertised,
            profile,
            data_channel,
            anchored_video
                .as_ref()
                .map(|(leg, _)| leg.engine_media(near_advertised)),
        );
        // rtpengine `replace: [origin]`: hide the originator's real IP behind the engine's advertised
        // address (topology hiding).
        if profile.replace.iter().any(|field| field == "origin") {
            rewritten.sdp = sdp::rewrite_origin(&rewritten.sdp, engine.advertised_ip);
        }

        // Only now, with the replacement's ports bound and every validation passed, is the call it
        // replaces torn down: a re-answer that fails above leaves the caller's live media alone.
        if let Err(refusal) = self.replace_local_call(client, call_id, &from_tag).await {
            self.free(&endpoints).await;
            return *refusal;
        }
        let floor_channel_tag = from_tag.clone();
        self.register_local_call(LocalCallSpec {
            client,
            call_id,
            from_tag,
            near_rtp,
            near_rtcp,
            near_advertised,
            peer: LocalPeer::signalled(&info),
            profile,
            // This command *is* the answer: the caller is already in a live dialog and starts
            // sending one round trip later, so there is no setup phase to spare it from the
            // dead-path ceiling.
            anchored_before_answer: false,
        });
        // The re-answer of an intercepted dialog: the interception is the replacement's now, and is
        // tapped onto its pipeline once that is up. A withdrawal that arrived while the old call was
        // going away ends it here. Anything that fails after this ends the call, and with it the
        // interception, loudly (`teardown_call`).
        self.settle_x3_hand_over(call_id).await;
        if let Some(floor) = local_floor {
            self.install_local_floor(call_id, profile, floor);
        }
        // After the floor is recorded on the call, so a refused video drop frees every endpoint the
        // call bound, the floor's included.
        if let Err(refusal) = self.install_anchored_video(call_id, &anchored_video).await {
            return *refusal;
        }
        // The data channel's plan goes to the endpoint's DTLS driver before that driver is
        // registered (below, in `key_local_pipeline` or the takeover).
        if data_channel {
            let plan = self.new_call_floor_channel(call_id, &floor_channel_tag, client, profile);
            self.dtls_bridge().attach_floor_channel(near_rtp.id, plan);
        }

        // Pick the ONE negotiated codec (RFC 3264 §6.1). The candidate set is the offerer's own
        // offered audio codecs, in offer order, edited by the profile's codec policy with answer-side
        // semantics; the winner is the first candidate this build can actually *encode*
        // (`factory::encoder_for` is the single source of truth — G.711/G.722/G.726/GSM always,
        // AMR-WB/AMR only under the `amr` build feature).
        let policy = parse_codec_flags(&profile.flags);
        let candidates = answer_codec_candidates(&info, &policy);
        let Some(chosen) = candidates
            .into_iter()
            .find(|spec| factory::encoder_for(spec).is_ok())
        else {
            // No offered codec is encodable in this build — tear the half-built session down and let
            // the controller render SIP 488. The reason string is matched on by the SIPhon side.
            self.teardown_call(call_id).await;
            return CmdResult::Error {
                reason: "no-encodable-codec".to_string(),
            };
        };

        // Media-plane lifecycle: a single-leg UAS answer (IVR / echo / announcement) — the engine *is*
        // the far side, so there is no peer and no far codec to negotiate; it answers with the one
        // codec it picked from the offer and transcodes prompt/echo into it. Correlated by `call_id`.
        tracing::info!(
            target: "siphon_rtp::media",
            call_id = %call_id,
            offerer = %info.remote_rtp,
            codec = %chosen.encoding_name,
            role = "uas_local",
            "call created"
        );

        // Narrow the answer's `m=audio` to the single chosen codec (+ the telephone-event payload
        // type that goes with it) on the already rewritten address (RFC 3264 §6.1 — the answer offers
        // exactly one format back).
        let telephone_event =
            sdp::TelephoneEvent::accompanying(&info.telephone_events(), Some(&chosen));
        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.near_telephone_event = telephone_event;
        }
        let mut answer_sdp = sdp::force_answer_codec(&rewritten.sdp, &chosen, telephone_event);
        answer_sdp = answered_as_the_engine(&answer_sdp, info.direction, anchored_video.as_ref());

        if let Some(ws_uri) = profile.ws_uri.clone() {
            // A takeover leg's media goes to the WebSocket server, so the interception of a
            // re-answered dialog is tapped onto the bridge, as it is onto a pipeline.
            let result = self
                .answer_local_takeover(LocalTakeover {
                    call_id,
                    ws_uri,
                    chosen,
                    offerer_security: &offerer_security,
                    near_local_crypto,
                    ice_config,
                    info: &info,
                    profile,
                    near_rtp,
                    peer_ice: &peer_ice,
                    ice_candidates: &ice_candidates,
                    answer_sdp,
                    // RFC 8445 §6.1.1: the answerer controls only a lite offerer.
                    controlling: info.ice_lite,
                    instance: self.calls.get(call_id).map_or(0, |call| call.instance),
                })
                .await;
            if matches!(result, CmdResult::Ok { .. }) {
                self.carry_x3_across_answer(call_id).await;
            }
            return result;
        }

        // When the caller offered RFC 3389 comfort noise at the chosen codec's clock rate, negotiate it
        // back so the single-leg leg can send real CN packets during idle gaps (the caller renders
        // them) rather than looping the caller's audio back (self-echo). No match ⇒ the idle egress
        // falls back to audio-encoded low-level comfort noise on the chosen codec.
        let comfort_noise_payload_type = info.comfort_noise_payload_type(chosen.clock_rate_hz);
        if let Some(cn_pt) = comfort_noise_payload_type {
            answer_sdp = sdp::add_comfort_noise(&answer_sdp, cn_pt, chosen.clock_rate_hz);
        }
        // The controller's `a=key-mgmt`, before the answer is kept for `offer_far` to hand back.
        answer_sdp = match self.keyed_or_teardown(call_id, &answer_sdp, profile).await {
            Ok(keyed) => keyed,
            Err(refusal) => return *refusal,
        };

        if let Some(refusal) = self
            .engage_local_pipeline(
                call_id,
                LocalEngage {
                    chosen,
                    comfort_noise_payload_type,
                    offerer_security: &offerer_security,
                    near_local_crypto,
                    ice: ice_config.map(|config| IceArming {
                        config,
                        peer: peer_ice.as_ref(),
                        remote_candidates: &info.candidates,
                        local_candidates: &ice_candidates,
                        // RFC 8445 §6.1.1: the answerer controls only a lite offerer.
                        controlling: info.ice_lite,
                    }),
                    info: &info,
                    profile,
                    near_rtp,
                    kept_offer: sdp,
                    kept_answer: &answer_sdp,
                },
            )
            .await
        {
            return refusal;
        }

        // The pipeline is up and keyed: put a carried interception's taps on it.
        self.carry_x3_across_answer(call_id).await;
        super::call_video::with_video_declined(ok_sdp(answer_sdp, None), video_declined)
    }
}

/// What [`Engine::engage_local_pipeline`] puts a single-leg call on the engine's own media pipeline
/// from.
pub(super) struct LocalEngage<'a> {
    pub(super) chosen: CodecSpec,
    pub(super) comfort_noise_payload_type: Option<u8>,
    pub(super) offerer_security: &'a WsTakeoverSecurity,
    pub(super) near_local_crypto: Option<CryptoAttribute>,
    /// The agent to arm, when the leg runs ICE.
    pub(super) ice: Option<IceArming<'a>>,
    pub(super) info: &'a sdp::MediaInfo,
    pub(super) profile: &'a ProfileFlags,
    pub(super) near_rtp: siphon_rtp_datapath::Endpoint,
    /// The caller's SDP and the engine's, kept for `offer_far` to grow the call from.
    pub(super) kept_offer: &'a str,
    pub(super) kept_answer: &'a str,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Put a registered single-leg call, whose codec is settled and whose keying and ICE are known,
    /// on the engine's own pipeline: the transcoder, the ICE agent and the SRTP or DTLS keying of the
    /// caller. Shared by `answer_local` (the answer it just wrote) and `offer_local` (the caller's
    /// answer to the engine's offer), so the two end in the same call. `Some` is the refusal, and the
    /// call has been torn down.
    pub(super) async fn engage_local_pipeline(
        &self,
        call_id: &str,
        engage: LocalEngage<'_>,
    ) -> Option<CmdResult> {
        let LocalEngage {
            chosen,
            comfort_noise_payload_type,
            offerer_security,
            near_local_crypto,
            ice,
            info,
            profile,
            near_rtp,
            kept_offer,
            kept_answer,
        } = engage;
        let ice_running = ice.is_some();
        // Engage the transcoder now (single-leg, no far side). After this answer the offerer sends the
        // chosen codec, so set `near_codec = chosen` *before* promoting: `promote_to_processing`'s
        // single-leg branch (far_codec == None) uses `near_codec` for both decode and encode, yielding
        // a processing pipeline that decodes the caller's chosen codec and re-encodes prompt/echo PCM
        // back into it. The negotiated CN payload type rides along so the promote wires comfort-idle.
        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.near_codec = Some(chosen.clone());
            call.comfort_noise_payload_type = comfort_noise_payload_type;
            if ice_running {
                call.caller_source_posture = super::negotiate::SourcePosture::Ice;
            }
        }
        if let Err(reason) = self
            .hold_in_userspace(call_id, PromotionReason::MediaOp, PromoteMode::Processing)
            .await
        {
            self.teardown_call(call_id).await;
            return Some(error_result("answer_local: engage transcoder", &reason));
        }
        // Record the chosen egress codec + the promoted pipeline for observability. Promotion already
        // set `pipeline = Media`; `far_codec` mirrors `near_codec` for a single-leg IVR (encode == the
        // codec the caller will send).
        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.far_codec = Some(chosen);
            call.pipeline = PipelineKind::Media;
            // Kept so `offer_far` can grow the call into a relay behind this very answer.
            call.keep_local_answer(kept_offer, kept_answer);
        }
        self.withhold_egress_unless_received(call_id, info.direction);

        let ice_config_present = ice.is_some();
        if let Some(arming) = ice {
            if !self.arm_single_leg_ice(call_id, near_rtp, arming) {
                self.teardown_call(call_id).await;
                return Some(error_result(
                    "answer_local",
                    &"ice-unsupported: no ICE agent (internal)",
                ));
            }
        }
        self.key_local_pipeline(
            call_id,
            offerer_security,
            near_local_crypto,
            LocalLeg {
                near_rtp,
                info,
                profile,
                ice_running: ice_config_present,
            },
        )
        .await
    }
}

/// The ordered candidate audio codecs a single-leg [`Command::AnswerLocal`] may answer with, derived
/// from the offer and edited by the profile's [`sdp::CodecPolicy`] with **answer-side** semantics
/// (RFC 3264 §6.1 — the answer may select only from the formats the offer contained, so nothing is
/// ever injected). The caller then takes the first candidate this build can *encode*.
///
/// - `strip` / `mask` / `consume-X` (`policy.remove`) — remove X from the candidate set.
/// - `except` / `accept-X` (`policy.keep`) — a keep-list: when non-empty, only the kept codecs survive.
/// - `offer-X` (`policy.order`) — priority ordering: listed codecs float to the front, in flag order.
/// - `transcode-X` (`policy.add`) — a *preference* among the offered codecs (a candidate whose encoding
///   name matches an `add` entry floats forward). It never injects a codec the caller did not offer.
///
/// The two float operations are a single stable sort (offer order is preserved among equals), with the
/// explicit `offer` ordering taking precedence over the `transcode` preference.
pub(super) fn answer_codec_candidates(
    info: &sdp::MediaInfo,
    policy: &sdp::CodecPolicy,
) -> Vec<CodecSpec> {
    // The offerer's own audio codecs, in offer order, telephone-event already excluded.
    order_codec_candidates(info.audio_codecs(), policy)
}

/// Edit `candidates` by the profile's codec flags, as [`answer_codec_candidates`] describes: drop the
/// removed codecs, keep only a keep-list when there is one, then float `offer`-ordered codecs and
/// `transcode` preferences forward without reordering the rest. Shared with the conference seat the
/// engine offers itself, which edits its own codec list by the same rules.
pub(super) fn order_codec_candidates(
    mut candidates: Vec<CodecSpec>,
    policy: &sdp::CodecPolicy,
) -> Vec<CodecSpec> {
    // `strip`/`mask`/`consume-X`: drop the named codec from the answer candidate set.
    if !policy.remove.is_empty() {
        candidates.retain(|spec| !policy.remove.contains(&spec.encoding_name));
    }
    // `except`/`accept-X`: a keep-list — when present, only these codecs may be answered with.
    if !policy.keep.is_empty() {
        candidates.retain(|spec| policy.keep.contains(&spec.encoding_name));
    }
    // `offer`-order (primary) then `transcode`-preference (secondary): float preferred codecs to the
    // front without dropping any — a stable sort keeps the offered order among equal keys.
    candidates.sort_by_key(|spec| {
        let order_rank = policy
            .order
            .iter()
            .position(|name| name == &spec.encoding_name)
            .unwrap_or(usize::MAX);
        let add_rank = usize::from(
            !policy
                .add
                .iter()
                .any(|added| added.encoding_name == spec.encoding_name),
        );
        (order_rank, add_rank)
    });
    candidates
}

/// How the **offerer's own** media is secured on a WebSocket-takeover leg, resolved from its SDP.
///
/// A takeover call has no leg B — the WS server is A's far side — so the engine is A's cryptographic
/// peer and must terminate whatever A negotiated (RFC 3711). This is the offerer's posture, not the
/// `transport_protocol` far-leg posture the two-leg verbs resolve.
#[derive(Debug, Clone)]
pub(super) enum WsTakeoverSecurity {
    /// Plaintext `RTP/AVP` — no SRTP on the leg.
    Plain,
    /// SDES-SRTP (RFC 4568, `RTP/SAVP` + `a=crypto`): the peer's key, ready to pair with the engine's
    /// own once the answer mints it. Keyed synchronously.
    Sdes { peer_key: CryptoAttribute },
    /// DTLS-SRTP (RFC 5764, `UDP/TLS/RTP/SAVP[F]`): keyed only when the handshake completes, so the
    /// leg starts unkeyed. `peer_setup` decides the engine's own role (RFC 5763 §5).
    Dtls {
        peer_fingerprint: sdp::Fingerprint,
        peer_setup: Option<sdp::Setup>,
    },
}

/// Resolve a single-leg offerer's security posture, refusing every shape the engine cannot actually
/// terminate rather than accepting it and bridging nothing.
///
/// It no longer takes `takeover`. A secure offerer without one used to be refused here, because the
/// single-leg local pipeline carried no `SecureLeg` — it now terminates SDES-SRTP on one, exactly as
/// a conference seat and a takeover leg already did, so the posture is the same question whichever
/// media path will consume it. DTLS-SRTP is terminated on the local pipeline too, keyed by a
/// handshake in front of its endpoint.
///
/// The reason strings lead with a stable token (`ws-takeover-unkeyable`) so a controller can branch
/// on the failure without parsing prose.
pub(super) fn resolve_offerer_security(
    info: &sdp::MediaInfo,
) -> Result<WsTakeoverSecurity, String> {
    if !info.secure {
        return Ok(WsTakeoverSecurity::Plain);
    }
    if info.dtls {
        // RFC 5763 §5: without the peer's certificate fingerprint the handshake cannot be bound to
        // the signalling, so there is nothing to authenticate the DTLS peer against.
        let Some(peer_fingerprint) = info.fingerprint.clone() else {
            return Err(
                "answer_local: ws-takeover-unkeyable: UDP/TLS/RTP/SAVPF offer without an \
                 a=fingerprint"
                    .to_string(),
            );
        };
        return Ok(WsTakeoverSecurity::Dtls {
            peer_fingerprint,
            peer_setup: info.setup,
        });
    }
    // RFC 4568: a secure `RTP/SAVP` offer with no usable `a=crypto` cannot key the inbound context,
    // and downgrading it to plaintext is never an option (docs/security-and-nat.md layer 5).
    let Some(peer_key) = info.crypto.first().copied() else {
        return Err(
            "answer_local: ws-takeover-unkeyable: RTP/SAVP offer without a usable a=crypto"
                .to_string(),
        );
    };
    Ok(WsTakeoverSecurity::Sdes { peer_key })
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Send nothing to a caller that offered `sendonly` or `inactive` (RFC 3264 §6.1): not the
    /// single-leg pipeline's idle comfort noise, not a prompt. One stream of a SIPREC session is the
    /// common case (RFC 7866 §6: the SRC sends, the SRS only receives). The decode, and so a tee or a
    /// recording on the call, runs as usual; only the send is withheld.
    fn withhold_egress_unless_received(&self, call_id: &str, offered: sdp::MediaDirection) {
        if !offered.receives() {
            self.media.control(
                call_id,
                crate::media_pipeline::MediaControl::PeerReceives(false),
            );
        }
    }
}

/// The parts of an answer the engine writes from the caller's own offer that have to describe the
/// engine rather than the caller: the direction is the complement of the offered one (RFC 3264
/// §6.1), and the caller's own `a=ssrc` / `a=msid` / `a=extmap` lines are dropped (RFC 5576, RFC
/// 8830, RFC 8285), which would otherwise tell a WebRTC caller the engine sends with its SSRC.
/// The answer is the whole ICE decision for a single-leg call: re-originated with the engine's own
/// credentials when an agent runs, and otherwise stripped, never the offerer's own echoed.
fn local_ice_rewrite<'a>(
    credentials: Option<&'a ice::IceCredentials>,
    candidates: &'a [siphon_rtp_ice::Candidate],
    lite: bool,
    ice_mismatch: bool,
    info: &sdp::MediaInfo,
) -> IceRewrite<'a> {
    match credentials {
        Some(credentials) => IceRewrite::Reoriginate(sdp::IceAdvertisement {
            lite,
            ufrag: credentials.ufrag.as_str(),
            pwd: credentials.pwd.as_str(),
            candidates,
        }),
        // RFC 8839 §5.3: say why ICE is absent rather than dropping it silently, so the offerer
        // stops waiting for checks that will never come.
        None if ice_mismatch => IceRewrite::Mismatch,
        // `ICE=remove`, or an ICE offer this engine cannot run an agent for: the leg runs on the
        // signalled address, so the peer's ICE is stripped rather than echoed back at it (the
        // same thing `offer` does for this directive).
        None if info.is_ice() => IceRewrite::Strip,
        None => IceRewrite::Keep,
    }
}

/// The video section answers its own offered direction, when one is anchored (RFC 3264 §6.1).
fn answered_as_the_engine(
    answer: &str,
    offered: sdp::MediaDirection,
    video: Option<&(super::call_video::VideoLeg, sdp::VideoStream)>,
) -> String {
    let answered = sdp::own_stream_identity(&sdp::answer_direction(answer, offered), None);
    match video {
        Some((_, stream)) => sdp::answer_video_direction(&answered, stream.direction),
        None => answered,
    }
}
