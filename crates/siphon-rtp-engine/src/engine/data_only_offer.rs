//! `offer_local` of a data-only session, and the peer's answer that completes it (RFC 8841).
//!
//! A profile whose `transport_protocol` is `UDP/DTLS/SCTP` asks for an offer whose only section is
//! `m=application <port> UDP/DTLS/SCTP webrtc-datachannel`. The engine is the offerer, so its
//! `a=setup` is `actpass` (RFC 8842 §5.1) and the peer's answer picks the DTLS role. The engine
//! always offers `use_srtp` in its own DTLS (RFC 5764 §4.1.1), so audio added to the association
//! later has keys to ride on whenever the peer takes them. Until the answer the call is pending, as
//! every `offer_local` call is: it holds its endpoint and nothing else.

use siphon_rtp_datapath::{AddressFamily, Datapath, FlowAction};
use siphon_rtp_proto::{CmdResult, ProfileFlags};

use crate::ice::{self};
use crate::sdp;

use super::answer_local::{IceArming, LocalCallSpec, LocalPeer};
use super::data_only::{ice_config_of, profile_refusal, DataOnlyLeg, DataOnlySpec};
use super::local_origin::LocalOrigin;
use super::near_dtls::NearDtls;
use super::negotiate::{
    answerer_dtls_setup, generate_tls_id, ice_directive, peer_ice_credentials, IceDirective,
    SourcePosture,
};
use super::offer::far_address_family;
use super::offer_local::{
    answer_refusal, setup_answers, Completion, LocalIngress, LocalOfferState, MuxPosture,
    OfferedIce, OfferedKeying, PendingLocalOffer, OFFER_GENERATION, SUPERSEDED,
};
use super::{error_result, ok_sdp, unknown_call, ClientId, Engine, LegBind, PipelineKind};

/// The `transport_protocol` a profile names to ask `offer_local` for a data-only offer (RFC 8841).
const TRANSPORT: &str = "UDP/DTLS/SCTP";

/// The `a=mid` of the offer's one section (RFC 5888 §4).
const MID: &str = "0";

/// Whether `profile` asks `offer_local` for a data-only offer.
pub(super) fn asks_for_data_only(profile: &ProfileFlags) -> bool {
    profile
        .transport_protocol
        .as_deref()
        .is_some_and(|transport| transport.trim().eq_ignore_ascii_case(TRANSPORT))
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// [`siphon_rtp_proto::Command::OfferLocal`] for a data-only profile: bind the one leg toward the
    /// peer and return the engine's offer for it. ICE (`ice: force`) needs the full agent, as an
    /// audio `offer_local` does: it is the controlling agent of the exchange it offers (RFC 8445
    /// §6.1.1) and its candidates ride the offer (the engine gathers to completion, no trickle).
    pub(super) async fn offer_local_data_only(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: String,
        profile: &ProfileFlags,
    ) -> CmdResult {
        match self.calls.get(call_id) {
            Some(existing) if !existing.admits(client, call_id) => return unknown_call(call_id),
            Some(_) => {
                return error_result(
                    "offer_local",
                    &"call-exists: the call-id already names a call; offer_local never replaces \
                      one (delete it first)",
                )
            }
            None => {}
        }
        if self.client_call_count(client) >= self.max_calls_per_client {
            return CmdResult::Error {
                reason: "per-client call quota exceeded".to_string(),
            };
        }
        if let Err(reason) = self.validate_and_reserve(profile) {
            return error_result("offer_local", &reason);
        }
        if let Some(refusal) = profile_refusal("offer_local", profile) {
            return refusal;
        }
        let ice_wanted = ice_directive(profile) == Some(IceDirective::Force);
        if ice_wanted && self.ice_agents.is_none() {
            return error_result(
                "offer_local",
                &"ice-unsupported: ICE on a one-legged call needs the full RFC 8445 agent (start \
                  the engine with --ice-full)",
            );
        }
        if self.dtls_certificate.is_none() {
            return error_result(
                "offer_local",
                &"dtls-unavailable: engine has no DTLS certificate",
            );
        }
        let Some(tls_id) = generate_tls_id() else {
            return error_result(
                "offer_local",
                &"could not mint a tls-id (OS RNG unavailable)",
            );
        };

        let family = far_address_family(profile).unwrap_or(AddressFamily::V4);
        let (interface, _) = self.interfaces.resolve_direction(&profile.direction);
        let (bind, advertised_override) = Self::leg_binding(interface, family);
        let endpoints = match self
            .alloc_endpoints(1, family, LegBind::new(bind, advertised_override))
            .await
        {
            Ok(endpoints) => endpoints,
            Err(reason) => return CmdResult::Error { reason },
        };
        let rtp = endpoints[0];
        let advertised = advertised_override.unwrap_or_else(|| rtp.local_addr.ip());

        let offered_ice = if ice_wanted {
            let Some(credentials) = ice::generate_credentials() else {
                self.free(&endpoints).await;
                return error_result(
                    "offer_local",
                    &"could not mint ICE credentials (OS RNG unavailable)",
                );
            };
            let (candidates, _) = self
                .gather_local_ice(Some(&credentials), (rtp, None, advertised))
                .await;
            // Nothing may latch or stamp before the answer names a peer to gate on
            // (docs/security-and-nat.md, layer 2): the agent arms from the answer's credentials.
            self.datapath.set_ice(rtp.id, None);
            Some(OfferedIce {
                credentials,
                candidates,
            })
        } else {
            None
        };
        let origin = LocalOrigin::mint();
        let Some(offer_text) = self.data_only_sdp(&DataOnlySpec {
            origin,
            advertised,
            port: rtp.local_addr.port(),
            mid: Some(MID),
            bundle: true,
            sctp_port: sdp::DATA_CHANNEL_SCTP_PORT,
            ice: offered_ice
                .as_ref()
                .map(|ice| (&ice.credentials, &ice.candidates[..])),
            setup: sdp::Setup::Actpass,
            tls_id: Some(&tls_id),
        }) else {
            self.free(&endpoints).await;
            return error_result(
                "offer_local",
                &"dtls-unavailable: engine has no DTLS certificate",
            );
        };

        let mut call = self.new_local_call(LocalCallSpec {
            client,
            call_id,
            from_tag,
            near_rtp: rtp,
            near_rtcp: None,
            near_advertised: advertised,
            peer: LocalPeer::unsignalled(),
            profile,
            // The peer sends nothing before it has answered: silence until then is setup.
            anchored_before_answer: true,
            origin: Some(origin),
        });
        call.pipeline = PipelineKind::DataOnly;
        call.local_offer = Some(LocalOfferState::Pending(Box::new(PendingLocalOffer {
            offer_sdp: offer_text.clone(),
            profile: profile.clone(),
            offered: Vec::new(),
            events: Vec::new(),
            keying: OfferedKeying::Dtls {
                setup: sdp::Setup::Actpass,
            },
            ice: offered_ice,
            mux: MuxPosture::Required,
            data_only_tls_id: Some(tls_id),
            generation: OFFER_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        })));
        let inserted = match self.calls.entry(call_id.to_string()) {
            dashmap::mapref::entry::Entry::Occupied(_) => false,
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                vacant.insert(Box::new(call));
                true
            }
        };
        if !inserted {
            self.free(&endpoints).await;
            return error_result(
                "offer_local",
                &"call-exists: another command registered this call-id first",
            );
        }
        self.index_new_call(call_id, client);
        // Nothing the peer or anyone else sends is delivered anywhere until the answer installs the
        // leg behind its source gate: a datagram on this endpoint is dropped.
        if let Err(error) = self.datapath.install_flow(rtp.id, FlowAction::Drop) {
            tracing::warn!(target: "siphon_rtp::media", call_id = %call_id, %error, "could not park the offered endpoint");
        }
        tracing::info!(
            target: "siphon_rtp::media",
            call_id = %call_id,
            local = %rtp.local_addr,
            role = "uas_local_data_only_offer",
            "call created, offer made"
        );
        self.note_session_description(call_id, &offer_text);
        ok_sdp(offer_text, None)
    }

    /// The caller's answer to a data-only offer (RFC 3264 §6, RFC 8841), checked against what the
    /// offer asked, then engaged: the association registered with the role the answer's `a=setup`
    /// settles (RFC 8842 §5.3), ICE armed against the answer's credentials, the channels live. A
    /// refused answer leaves the call pending and allocated, because an ACK cannot be answered with
    /// a 488: the controller deletes it.
    pub(super) async fn complete_data_only_offer(
        &self,
        (client, call_id, from_tag): (ClientId, &str, &str),
        to_tag: String,
        (answer, answer_profile): (&str, &ProfileFlags),
        pending: PendingLocalOffer,
    ) -> CmdResult {
        let refuse = |token: &str, reason: &str| CmdResult::Error {
            reason: answer_refusal(token, reason),
        };
        let offered = match sdp::parse_data_only(answer) {
            Ok(offered) => offered,
            Err(error) => {
                return refuse(
                    "answer-sdp-invalid",
                    &format!("the answer's SDP is not a data-only session: {error}"),
                )
            }
        };
        let info = &offered.info;
        let peer = match super::data_only::peer_sctp(&offered) {
            Ok(peer) => peer,
            Err(reason) => {
                return CmdResult::Error {
                    reason: answer_refusal("answer-sdp-invalid", &reason),
                }
            }
        };
        // RFC 3264 §6: an answerer declines a stream with port 0.
        if info.remote_rtp.port() == 0 {
            return refuse(
                "answer-rejected",
                "the answer declined the data channel section (port 0, RFC 3264 §6)",
            );
        }
        let Some(local) = self.calls.get(call_id).map(|call| call.near.rtp.local_addr) else {
            return error_result("answer", &SUPERSEDED);
        };
        if AddressFamily::of(info.remote_rtp.ip()) != AddressFamily::of(local.ip()) {
            return refuse(
                "address-family-mismatch",
                &format!(
                    "the answer's address {} is not in the family of the offered {local}",
                    info.remote_rtp.ip()
                ),
            );
        }
        // RFC 5763 §5: without the peer's fingerprint the handshake is not bound to signalling.
        let Some(peer_fingerprint) = info.fingerprint.clone() else {
            return refuse(
                "dtls-fingerprint-missing",
                "the DTLS answer carries no a=fingerprint (RFC 5763 §5)",
            );
        };
        // RFC 5763 §5: the answer is `active` or `passive` and decides the roles.
        let Some(peer_setup) = info
            .setup
            .filter(|answered| setup_answers(sdp::Setup::Actpass, *answered))
        else {
            return refuse(
                "dtls-setup-invalid",
                "the answer's a=setup is missing or does not answer the offered role (RFC 5763 §5)",
            );
        };
        // RFC 8839 §5.1: an answer with credentials and candidates is checked against; one without
        // ICE means ICE is not used, and one whose default destination matches none of its
        // candidates was altered in transit (§5.3); both run on the signalled address.
        let peer_ice = if pending.ice.is_some()
            && !info.ice_mismatch
            && !siphon_rtp_ice::is_ice_mismatch(info.remote_rtp, &info.candidates)
        {
            match peer_ice_credentials(info) {
                Some(_) if info.candidates.is_empty() => return refuse(
                    "ice-no-candidates",
                    "the ICE answer carries no candidates for the agent to check (RFC 8839 §5.1)",
                ),
                other => other,
            }
        } else {
            None
        };
        let ingress = LocalIngress {
            audio_payload_type: 0,
            event_payload_type: None,
            event_clock_rate_hz: None,
            other_formats_answered: false,
            also_audio_payload_types: 0,
        };
        let pending = match self.consume_pending_offer(
            client,
            call_id,
            from_tag,
            pending.generation,
            &to_tag,
            ingress,
        ) {
            Ok(pending) => *pending,
            Err(reason) => return error_result("answer", &reason),
        };
        let completion = Completion {
            client,
            call_id,
            from_tag,
            generation: pending.generation,
        };
        let mut profile = pending.profile.clone();
        profile.received_from = answer_profile.received_from.or(profile.received_from);
        profile.key_mgmt = None;
        let (_, role) = answerer_dtls_setup(Some(peer_setup), None);
        let near_rtp = {
            let Some(mut call) = self.calls.get_mut(call_id) else {
                return error_result("answer", &SUPERSEDED);
            };
            if !completion.is_current(&call) {
                return error_result("answer", &SUPERSEDED);
            }
            // The call is answered now: its silence is judged against the media timeout from this
            // moment, not the setup ceiling that ran from the offer.
            call.anchored_before_answer = false;
            call.created_tick = self.datapath.now_ticks();
            call.near.remote_rtp = Some(info.remote_rtp);
            call.near.remote_rtcp = Some(info.remote_rtp);
            call.near_secure = true;
            call.offer_received_from = profile.received_from;
            call.caller_source_posture = SourcePosture::from_profile(&profile);
            call.near_dtls = Some(NearDtls {
                peer_fingerprint: peer_fingerprint.clone(),
                peer_setup: Some(peer_setup),
                peer_tls_id: info.tls_id.clone(),
                role: Some(role),
                local_tls_id: pending.data_only_tls_id.clone(),
                data_channel: None,
            });
            call.near.rtp
        };
        // RFC 8839 §5.1: an answer without ICE means ICE is not used, and no datapath ICE state may
        // be left to gate the leg.
        if pending.ice.is_some() && peer_ice.is_none() {
            self.datapath.set_ice(near_rtp.id, None);
        }
        let channel_tag = from_tag.to_string();
        let plan = self.new_call_floor_channel(call_id, &channel_tag, client, &profile);
        self.dtls_bridge().attach_floor_channel(near_rtp.id, plan);
        self.dtls_bridge().set_channel_peer(near_rtp.id, peer);
        let ice_credentials = pending.ice.as_ref().map(|ice| ice.credentials.clone());
        let ice_candidates = pending
            .ice
            .as_ref()
            .map(|ice| ice.candidates.clone())
            .unwrap_or_default();
        let ice = ice_credentials
            .as_ref()
            .filter(|_| peer_ice.is_some())
            .map(|credentials| IceArming {
                config: ice_config_of(credentials),
                peer: peer_ice.as_ref(),
                remote_candidates: &info.candidates,
                local_candidates: &ice_candidates,
                // RFC 8445 §6.1.1: the offerer controls.
                controlling: true,
            });
        if let Err(refusal) = self
            .bring_up_data_only_leg(DataOnlyLeg {
                call_id,
                near_rtp,
                info,
                profile: &profile,
                peer_fingerprint: &peer_fingerprint,
                peer_setup: Some(peer_setup),
                ice,
            })
            .await
        {
            return *refusal;
        }
        tracing::info!(
            target: "siphon_rtp::media",
            call_id = %call_id,
            %to_tag,
            answerer = %info.remote_rtp,
            role = "uas_local_data_only_offer",
            "offer answered"
        );
        ok_sdp(pending.offer_sdp, Some(to_tag))
    }
}
