//! A call whose one leg is a WebRTC data channel and nothing else (RFC 8841): `answer_local` of an
//! SDP whose only section is `m=application`, and the verbs that refuse what such a call cannot do.
//!
//! The leg owns a transport endpoint, its ICE (the lite responder or the full agent, as the engine is
//! configured) and the DTLS association SCTP rides on (RFC 8261 §5), whose channels are the generic
//! ones of [`crate::floor_channel`]. It has **no media actor**: there is no audio behind it until a
//! later re-offer adds a bundled `m=audio` to the same association (RFC 8843).
//!
//! The association runs with [`siphon_rtp_dtls::KeyingPolicy::Optional`]: RFC 5764 §4.1.1 makes
//! `use_srtp` optional, so a peer that carries only data channels may not negotiate it. How the
//! handshake ended is recorded ([`crate::dtls_bridge::DtlsBridge::association_keying`]) because the
//! SRTP keys can only come from this handshake's exporter (RFC 5764 §4.2), so audio can join a keyed
//! association and cannot join an unkeyed one.
//!
//! The `offer_local` side is in [`super::data_only_offer`], the re-offer in
//! [`super::data_only_reoffer`].

use siphon_rtp_datapath::{AddressFamily, Datapath, Endpoint, FlowAction, IceConfig, SourceFilter};
use siphon_rtp_dtls::DtlsRole;
use siphon_rtp_proto::{CmdResult, Command, ProfileFlags, VideoRelay};

use crate::dtls_bridge::PipelineTarget;
use crate::ice::{self, IceCredentials};
use crate::sdp::{self, DataOnlyDescription, IceAdvertisement};

use super::answer_local::{IceArming, LocalCallSpec, LocalPeer, SingleLegDtls};
use super::dispatch::{command_call_id, command_name};
use super::local_origin::LocalOrigin;
use super::near_dtls::NearDtls;
use super::negotiate::{
    answerer_dtls_setup, bridge_source_filter, generate_tls_id, ice_directive,
    peer_ice_credentials, IceDirective,
};
use super::takeover::ws_takeover_media_address;
use super::{error_result, ok_sdp, ClientId, Engine, LegBind, PipelineKind};

/// The stable token a data-only SDP is refused with by every verb that relays or mixes audio.
pub(super) const NOT_RELAYABLE: &str = "data-only-offer-not-relayable";

/// The refusal of a profile asking a data-only call for something it has no media for.
pub(super) fn profile_refusal(verb: &str, profile: &ProfileFlags) -> Option<CmdResult> {
    let unsupported = if profile.ws_uri.is_some() {
        "ws_uri"
    } else if profile.fax_passthrough {
        "fax_passthrough"
    } else if profile.ws_tee.is_some() {
        "ws_tee"
    } else if profile.record_call {
        "record_call"
    } else if profile.capture.is_some() {
        "capture"
    } else if profile.video_relay == VideoRelay::Anchor {
        "video_relay"
    } else {
        return None;
    };
    Some(error_result(
        verb,
        &format!(
            "data-only-no-media: a data-only call carries data channels and no media, so \
             {unsupported} has nothing to act on"
        ),
    ))
}

/// What the peer signalled of its SCTP end (RFC 8841 §5.1, §6), or the refusal. An offer without
/// `a=sctp-port` is invalid (§5.1), and a port other than 5000 cannot be served: the SCTP stack
/// fixes both ports of an association it initiates (`rtc-sctp` 0.21.1), so the INIT would go to the
/// wrong port. A port of zero is the peer closing, or never opening, the association (§9.3, §10.3).
/// An absent `a=max-message-size` is 64 KiB and `0` is no bound (§6.1).
pub(super) fn peer_sctp(offer: &sdp::DataOnlyOffer) -> Result<siphon_rtp_dtls::PeerSctp, String> {
    let Some(port) = offer.sctp_port else {
        return Err(
            "data-only-sctp-port-missing: the data channel section carries no a=sctp-port (RFC 8841 \
             §5.1: the m= line is invalid)"
                .to_string(),
        );
    };
    if port != 0 && port != sdp::DATA_CHANNEL_SCTP_PORT {
        return Err(format!(
            "data-only-sctp-port-unsupported: the peer's a=sctp-port is {port}; the engine's SCTP \
             stack can only associate with a peer on {} (or close it with 0)",
            sdp::DATA_CHANNEL_SCTP_PORT
        ));
    }
    Ok(siphon_rtp_dtls::PeerSctp {
        port,
        max_message_size: match offer.max_message_size {
            None => Some(siphon_rtp_dtls::PEER_DEFAULT_MAX_MESSAGE_SIZE),
            Some(0) => None,
            Some(size) => Some(size as usize),
        },
    })
}

/// The `a=sctp-port` the engine answers with: its own 5000, or 0 to a peer that closed.
pub(super) fn answered_sctp_port(peer: &siphon_rtp_dtls::PeerSctp) -> u16 {
    if peer.port == 0 {
        0
    } else {
        sdp::DATA_CHANNEL_SCTP_PORT
    }
}

/// What a data-only leg is brought up from, once its SDP is read and its endpoint is bound.
pub(super) struct DataOnlyLeg<'a> {
    pub(super) call_id: &'a str,
    pub(super) near_rtp: Endpoint,
    /// The peer's transport as its SDP signalled it.
    pub(super) info: &'a sdp::MediaInfo,
    pub(super) profile: &'a ProfileFlags,
    pub(super) peer_fingerprint: &'a sdp::Fingerprint,
    /// The peer's `a=setup`, from which the engine's role is the complement.
    pub(super) peer_setup: Option<sdp::Setup>,
    /// The agent to arm, when the leg runs ICE.
    pub(super) ice: Option<IceArming<'a>>,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The refusal for a verb a data-only call cannot take, or `None` when the command is not
    /// addressed to such a call or is one it answers: `delete`, `query`, a re-offer, a re-answer
    /// (`answer_local` replaces the call), `ice_candidate`, `send_data_channel` and
    /// `open_data_channel`.
    ///
    /// Everything else acts on media the call does not have (`play_media`, `start_recording`,
    /// `silence_media`, `offer_far`, `conference_seat`, an interception, ...). Each is refused by name
    /// instead of being half-served or answered with a success that did nothing.
    pub(super) fn data_only_call_refusal(
        &self,
        client: ClientId,
        command: &Command,
    ) -> Option<CmdResult> {
        let call_id = command_call_id(command)?;
        if command.is_conference() {
            return None;
        }
        self.owned_call(client, call_id, |call| {
            call.pipeline == PipelineKind::DataOnly
        })
        .filter(|data_only| *data_only)?;
        match command {
            Command::Delete { .. }
            | Command::Query { .. }
            // Completes a data-only `offer_local` call still waiting for its answer.
            | Command::Answer { .. }
            | Command::Reoffer { .. }
            | Command::AnswerLocal { .. }
            | Command::IceCandidate { .. }
            | Command::SendDataChannel { .. }
            | Command::OpenDataChannel { .. } => None,
            Command::Checkpoint { .. } => Some(error_result(
                "checkpoint",
                &PipelineKind::DataOnly
                    .checkpoint_refusal()
                    .unwrap_or("a data-only call cannot be checkpointed"),
            )),
            other => Some(error_result(
                command_name(other),
                &"data-only-call: the call carries data channels and no media; only reoffer, \
                  send_data_channel, open_data_channel, delete and query act on it",
            )),
        }
    }

    /// The refusal of a data-only SDP handed to a verb that relays or mixes audio, or `None`. A relay
    /// would hand the other party a session with no media path, so the SDP is refused by name before
    /// anything is allocated; `answer_local` and `offer_local` are the verbs that terminate it.
    pub(super) fn data_only_relay_refusal(
        &self,
        client: ClientId,
        command: &Command,
    ) -> Option<CmdResult> {
        let (sdp, call_id) = match command {
            // An offer on an association names its own refusal for a session that is not a data
            // channel and audio (`association-sdp-invalid`).
            Command::Offer {
                association: Some(_),
                ..
            } => return None,
            Command::Offer { sdp, .. }
            | Command::ConferenceJoin { sdp, .. }
            | Command::ConferenceAnswer { sdp, .. }
            | Command::ForwardJoin { sdp, .. }
            | Command::ForwardAnswer { sdp, .. }
            | Command::SubscribeAnswer { sdp, .. } => (sdp, None),
            // The answer that completes an `offer_local` data-only offer is the one data-only SDP an
            // `answer` takes.
            Command::Answer { sdp, call_id, .. } => (sdp, Some(call_id.as_str())),
            _ => return None,
        };
        if !sdp::is_data_only(sdp) {
            return None;
        }
        if call_id.is_some_and(|call_id| {
            self.owned_call(client, call_id, |call| {
                call.pipeline == PipelineKind::DataOnly
            }) == Some(true)
        }) {
            return None;
        }
        Some(error_result(
            command_name(command),
            &format!(
                "{NOT_RELAYABLE}: the SDP's only section is a WebRTC data channel (RFC 8841), which \
                 this verb has no media path for; terminate it on the engine with answer_local or \
                 offer_local"
            ),
        ))
    }

    /// The ICE decision of a data-only leg: whether a responder or agent runs on it. RFC 8839 §5.3: an
    /// offer whose default destination matches none of its own candidates was rewritten in transit,
    /// so ICE describes a topology the media no longer follows and the signalled address is used.
    pub(super) fn data_only_wants_ice(
        &self,
        profile: &ProfileFlags,
        info: &sdp::MediaInfo,
    ) -> Result<bool, String> {
        let mismatch = siphon_rtp_ice::is_ice_mismatch(info.remote_rtp, &info.candidates)
            && ice_directive(profile) != Some(IceDirective::Force);
        let offered = match ice_directive(profile) {
            _ if mismatch => false,
            Some(IceDirective::Force) => true,
            Some(IceDirective::Remove) => false,
            None => info.is_ice(),
        };
        self.single_leg_ice_wanted(false, offered, &peer_ice_credentials(info), info)
    }

    /// Arm ICE on a data-only leg's endpoint: the full RFC 8445 agent under `--ice-full`, else the
    /// lite responder (RFC 8445 §5.1.1). The DTLS handshake of the leg waits for the pair ICE chooses
    /// (RFC 8445 §12) and follows the source a later nomination moves it to (§12.1.1), through the
    /// bridge itself, so no owner is told here. Records the session on the call, so a re-offer can
    /// tell a restart from a restatement.
    pub(super) fn arm_data_only_ice(
        &self,
        call_id: &str,
        near_rtp: Endpoint,
        arming: IceArming<'_>,
    ) -> bool {
        if self.ice_agents.is_some() {
            return self.arm_single_leg_ice(call_id, near_rtp, arming);
        }
        let IceArming {
            config,
            peer,
            remote_candidates,
            local_candidates,
            controlling,
        } = arming;
        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.ice = Some(IceCredentials {
                ufrag: config.local_ufrag.clone(),
                pwd: config.local_pwd.clone(),
            });
            call.near_remote_ice = peer.cloned();
            call.near_remote_candidates = remote_candidates.to_vec();
            call.near_local_candidates = local_candidates.to_vec();
            call.near_peer_is_lite = controlling;
        }
        self.datapath.set_ice(near_rtp.id, Some(config));
        self.signal_lite_candidates(near_rtp.id, [near_rtp.id], remote_candidates);
        self.datapath.watch_ice_validated(near_rtp.id).is_some()
    }

    /// Record the ICE session of a data-only call armed under the full agent, which
    /// `arm_single_leg_ice` does not (only the lite responder's arming does).
    pub(super) fn record_data_only_ice(&self, call_id: &str, arming: &IceArming<'_>) {
        if self.ice_agents.is_none() {
            return;
        }
        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.ice = Some(IceCredentials {
                ufrag: arming.config.local_ufrag.clone(),
                pwd: arming.config.local_pwd.clone(),
            });
            call.near_remote_ice = arming.peer.cloned();
            call.near_remote_candidates = arming.remote_candidates.to_vec();
            call.near_local_candidates = arming.local_candidates.to_vec();
            call.near_peer_is_lite = arming.controlling;
        }
    }

    /// The source gate of a data-only leg's DTLS flow: any source under ICE, whose layer-4 gate admits
    /// only the pair a check validated (docs/security-and-nat.md §4), else the signalled address, drawn
    /// as the profile's `symmetric` and `subnet-source` flags say.
    fn data_only_source(
        info: &sdp::MediaInfo,
        profile: &ProfileFlags,
        ice_running: bool,
    ) -> SourceFilter {
        if ice_running {
            SourceFilter::Any
        } else {
            bridge_source_filter(
                profile,
                ws_takeover_media_address(info.remote_rtp, profile.received_from),
                profile.asymmetric(),
            )
        }
    }

    /// The DTLS plan of a data-only leg. The role is the one passed when the association already
    /// runs (RFC 8842 §5.3: a subsequent exchange keeps it), else the complement of the peer's
    /// `a=setup` (RFC 5763 §5).
    pub(super) fn data_only_dtls_plan(
        &self,
        leg: &DataOnlyLeg<'_>,
        kept_role: Option<DtlsRole>,
    ) -> Option<crate::dtls_bridge::DtlsCallPlan> {
        let ice_running = leg.ice.is_some();
        let mut plan = self.single_leg_dtls_plan(SingleLegDtls {
            near_rtp: leg.near_rtp,
            peer: leg.info.remote_rtp,
            accepted_source: Self::data_only_source(leg.info, leg.profile, ice_running),
            gate_on_ice: ice_running,
            latch_off: leg.profile.asymmetric(),
            peer_fingerprint: leg.peer_fingerprint,
            peer_setup: leg.peer_setup,
        })?;
        if let Some(role) = kept_role {
            plan.role = role;
        }
        // The `a=tls-id` values this exchange settled (RFC 8842 §4), recorded on the call before the
        // leg is brought up: part of the association's identity (§3.1), which a phone call that
        // later borrows the association presents the same way.
        if let Some(call) = self.calls.get(leg.call_id) {
            if let Some(near_dtls) = call.near_dtls.as_ref() {
                plan.tls_ids = crate::dtls_bridge::SessionTlsIds {
                    peer: near_dtls.peer_tls_id.clone(),
                    local: near_dtls.local_tls_id.clone(),
                };
            }
        }
        Some(plan)
    }

    /// Bring a registered data-only call up on its endpoint: the flow that routes the leg's datagrams
    /// to the DTLS bridge, ICE, and the DTLS association with its channel driver. The call is torn
    /// down and the refusal returned when any step cannot be taken.
    pub(super) async fn bring_up_data_only_leg(
        &self,
        leg: DataOnlyLeg<'_>,
    ) -> Result<(), Box<CmdResult>> {
        let call_id = leg.call_id;
        if let Err(error) = self
            .datapath
            .install_flow(leg.near_rtp.id, FlowAction::Redirect)
        {
            self.teardown_call(call_id).await;
            return Err(Box::new(error_result("data-only leg", &error)));
        }
        if let Some(arming) = &leg.ice {
            self.record_data_only_ice(call_id, arming);
        }
        let ice_running = leg.ice.is_some();
        let Some(plan) = self.data_only_dtls_plan(&leg, None) else {
            self.teardown_call(call_id).await;
            return Err(Box::new(error_result(
                "data-only leg",
                &"dtls-unavailable: engine has no DTLS certificate",
            )));
        };
        // Armed before the association exists, so the handshake finds its gate already drawn.
        if let Some(arming) = leg.ice {
            if !self.arm_data_only_ice(call_id, leg.near_rtp, arming) {
                self.teardown_call(call_id).await;
                return Err(Box::new(error_result(
                    "data-only leg",
                    &"ice-unsupported: no ICE agent could be armed (internal)",
                )));
            }
        }
        let plan = crate::dtls_bridge::DtlsCallPlan {
            ice_validated: self.lite_validated_source(leg.near_rtp.id, ice_running),
            ..plan
        };
        self.dtls_bridge()
            .register_for_pipeline(plan, PipelineTarget::DataOnly);
        Ok(())
    }

    /// The answer to a data-only offer, or the offer of a data-only call: the engine's own description
    /// of its end (RFC 8841 §5), under the next origin of the call.
    pub(super) fn data_only_sdp(&self, spec: &DataOnlySpec<'_>) -> Option<String> {
        let fingerprint = self.engine_fingerprint()?;
        Some(sdp::data_only_description(&DataOnlyDescription {
            session_id: spec.origin.session_id(),
            session_version: spec.origin.session_version(),
            advertised: spec.advertised,
            port: spec.port,
            mid: spec.mid,
            bundle: spec.bundle,
            sctp_port: spec.sctp_port,
            ice: spec.ice.map(|(credentials, candidates)| IceAdvertisement {
                lite: self.advertises_lite(),
                ufrag: &credentials.ufrag,
                pwd: &credentials.pwd,
                candidates,
            }),
            fingerprint: &fingerprint,
            setup: spec.setup,
            tls_id: spec.tls_id,
            // RFC 8841 §6.1: what the leg's SCTP stack enforces, the configured limit.
            max_message_size: self.data_channel_settings.limits.max_message_size,
        }))
    }

    /// [`Command::AnswerLocal`] of an SDP whose only section is a data channel (RFC 8841): the engine
    /// terminates the session itself. It answers with its own ICE (the lite responder or the full
    /// agent, as configured), its fingerprint and the `a=setup` that completes the offerer's
    /// (RFC 8842 §5.3), `a=sctp-port:5000`, `a=max-message-size` and `a=end-of-candidates`, in a bundle
    /// of the one mid (RFC 8843 §7.1). Re-answering a data-only call the client owns replaces it, as
    /// for every single-leg call.
    pub(super) async fn answer_local_data_only(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: String,
        sdp: &str,
        profile: &ProfileFlags,
    ) -> CmdResult {
        let replacing = match self.local_call_gate(client, call_id) {
            Ok(replacing) => replacing,
            Err(refusal) => return *refusal,
        };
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
        if let Some(refusal) = profile_refusal("answer_local", profile) {
            return refusal;
        }
        let offer = match sdp::parse_data_only(sdp) {
            Ok(offer) => offer,
            Err(error) => {
                return CmdResult::Error {
                    reason: format!("answer_local SDP parse failed: {error}"),
                }
            }
        };
        let info = &offer.info;
        // RFC 8842 §5: the association is authenticated against the signalled fingerprint, so an
        // offer without one has nothing to bind the handshake to (RFC 5763 §5).
        let Some(peer_fingerprint) = info.fingerprint.clone() else {
            return error_result(
                "answer_local",
                &"data-only-fingerprint-missing: the offer carries no a=fingerprint (RFC 5763 §5)",
            );
        };
        let peer = match peer_sctp(&offer) {
            Ok(peer) => peer,
            Err(reason) => return error_result("answer_local", &reason),
        };
        let want_ice = match self.data_only_wants_ice(profile, info) {
            Ok(wanted) => wanted,
            Err(reason) => return CmdResult::Error { reason },
        };
        let peer_ice = peer_ice_credentials(info);

        let family = AddressFamily::of(info.remote_rtp.ip());
        let (interface, _) = self.interfaces.resolve_direction(&profile.direction);
        let (bind, advertised_override) = Self::leg_binding(interface, family);
        let endpoints = match self
            .alloc_endpoints(1, family, LegBind::new(bind, advertised_override))
            .await
        {
            Ok(endpoints) => endpoints,
            Err(reason) => return CmdResult::Error { reason },
        };
        let near_rtp = endpoints[0];
        let advertised = advertised_override.unwrap_or_else(|| near_rtp.local_addr.ip());

        let credentials = if want_ice {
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
        let (candidates, ice_config) = self
            .gather_local_ice(credentials.as_ref(), (near_rtp, None, advertised))
            .await;
        // RFC 8842 §5.3: the answerer's `a=setup`, and an `a=tls-id` of its own when the offer
        // carried one.
        let (setup, role) = answerer_dtls_setup(info.setup, None);
        let local_tls_id = if info.tls_id.is_some() {
            match generate_tls_id() {
                Some(tls_id) => Some(tls_id),
                None => {
                    self.free(&endpoints).await;
                    return error_result(
                        "answer_local",
                        &"could not mint a tls-id (OS RNG unavailable)",
                    );
                }
            }
        } else {
            None
        };
        let previous_origin = self.last_local_origin(call_id, replacing);
        let Some(answer) = self.data_only_sdp(&DataOnlySpec {
            origin: LocalOrigin::following(previous_origin),
            advertised,
            port: near_rtp.local_addr.port(),
            mid: offer.mid.as_deref(),
            bundle: offer.bundled,
            sctp_port: answered_sctp_port(&peer),
            ice: credentials
                .as_ref()
                .map(|credentials| (credentials, &candidates[..])),
            setup,
            tls_id: local_tls_id.as_deref(),
        }) else {
            self.free(&endpoints).await;
            return error_result(
                "answer_local",
                &"dtls-unavailable: engine has no DTLS certificate",
            );
        };

        // Only now, with the endpoint bound and every validation passed, is the call it replaces torn
        // down: a re-answer that fails above leaves the peer's live association alone.
        if let Err(refusal) = self.replace_local_call(client, call_id, &from_tag).await {
            self.free(&endpoints).await;
            return *refusal;
        }
        let channel_tag = from_tag.clone();
        self.register_local_call(LocalCallSpec {
            client,
            call_id,
            from_tag,
            near_rtp,
            near_rtcp: None,
            near_advertised: advertised,
            peer: LocalPeer::signalled(info),
            profile,
            // This command *is* the answer: the peer starts sending one round trip later.
            anchored_before_answer: false,
            origin: previous_origin,
        });
        // The interception of a re-answered dialog cannot follow it onto a call with no media: it
        // ends, loudly, with the old call.
        self.abandon_x3_hand_over(call_id).await;
        if let Some(mut call) = self.calls.get_mut(call_id) {
            self.set_pipeline(&mut call, PipelineKind::DataOnly);
            call.near_dtls = Some(NearDtls {
                peer_fingerprint: peer_fingerprint.clone(),
                peer_setup: info.setup,
                peer_tls_id: info.tls_id.clone(),
                role: Some(role),
                local_tls_id,
                data_channel: None,
            });
        }
        // The channels' plan goes to the endpoint's driver before that driver is registered.
        let plan = self.new_call_floor_channel(call_id, &channel_tag, client, profile);
        self.dtls_bridge().attach_floor_channel(near_rtp.id, plan);
        self.dtls_bridge().set_channel_peer(near_rtp.id, peer);
        let ice = ice_config.map(|config| IceArming {
            config,
            peer: peer_ice.as_ref(),
            remote_candidates: &info.candidates,
            local_candidates: &candidates,
            // RFC 8445 §6.1.1: the answerer controls only a lite offerer.
            controlling: info.ice_lite,
        });
        if let Err(refusal) = self
            .bring_up_data_only_leg(DataOnlyLeg {
                call_id,
                near_rtp,
                info,
                profile,
                peer_fingerprint: &peer_fingerprint,
                peer_setup: info.setup,
                ice,
            })
            .await
        {
            return *refusal;
        }
        tracing::info!(
            target: "siphon_rtp::media",
            call_id = %call_id,
            peer = %info.remote_rtp,
            ice = want_ice,
            role = "uas_local_data_only",
            "call created"
        );
        ok_sdp(answer, None)
    }
}

/// What the engine's own description of a data-only session is written from.
pub(super) struct DataOnlySpec<'a> {
    /// Whether the section is in a bundle group: always for an offer, as the peer's was for an answer
    /// (RFC 8843 §7.3).
    pub(super) bundle: bool,
    /// The `a=sctp-port` written: 5000, or 0 answering a peer that closed the association.
    pub(super) sctp_port: u16,
    pub(super) origin: LocalOrigin,
    pub(super) advertised: std::net::IpAddr,
    pub(super) port: u16,
    pub(super) mid: Option<&'a str>,
    /// The engine's ICE identity and its gathered candidates, when the leg runs ICE.
    pub(super) ice: Option<(&'a IceCredentials, &'a [siphon_rtp_ice::Candidate])>,
    pub(super) setup: sdp::Setup,
    pub(super) tls_id: Option<&'a str>,
}

/// The [`IceConfig`] of `credentials`.
pub(super) fn ice_config_of(credentials: &IceCredentials) -> IceConfig {
    IceConfig {
        local_ufrag: credentials.ufrag.clone(),
        local_pwd: credentials.pwd.clone(),
    }
}
