//! The re-offer of a data-only call (RFC 8841, RFC 8842, RFC 8445 §9).
//!
//! A re-offer that restates the session's ICE credentials and DTLS identity changes nothing: the
//! association, its SCTP association and its channels carry on. A new `a=ice-ufrag` / `a=ice-pwd` is
//! an ICE restart (RFC 8445 §9.1.1.1): the answer carries fresh local credentials and the engine's
//! candidates again, the agent or responder runs the new session, and the DTLS association is kept
//! when the fingerprint and the `a=tls-id` are unchanged (RFC 8842 §5.5) — the channels never see
//! it. A changed fingerprint or `a=tls-id` is a **new** association (RFC 8842 §3.1): the old one
//! is retired, every channel closes with `association_lost`, and the new handshake runs in its
//! place.
//!
//! Adding audio to the call is the next step of the same design and is not served yet: a re-offer
//! that adds an `m=audio` is refused with the stable token `data-only-audio-add-pending`.

use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::{CmdResult, ProfileFlags};

use crate::dtls_bridge::PipelineTarget;
use crate::ice::{self, IceCredentials};
use crate::sdp;

use super::answer_local::IceArming;
use super::data_only::{ice_config_of, profile_refusal, DataOnlyLeg, DataOnlySpec, NOT_RELAYABLE};
use super::local_origin::LocalOrigin;
use super::negotiate::{
    answerer_dtls_setup, generate_tls_id, peer_ice_credentials, setup_for_role,
};
use super::{error_result, ok_sdp, unknown_call, ClientId, Engine, PipelineKind};

/// What a data-only re-offer reads off its call, copied out from under the registry guard.
struct CallState {
    near_rtp: siphon_rtp_datapath::Endpoint,
    advertised: std::net::IpAddr,
    ice: Option<IceCredentials>,
    previous_remote_ice: Option<IceCredentials>,
    local_candidates: Vec<siphon_rtp_ice::Candidate>,
    near_dtls: Option<super::near_dtls::NearDtls>,
    origin: Option<LocalOrigin>,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The data-only part of a `reoffer`: `Some` when the call is a data-only one (whatever the SDP
    /// is), or when a data-only SDP is offered to a call that relays audio (refused by name); `None`
    /// for an audio re-offer of an audio call, which the ordinary path serves.
    pub(super) async fn reoffer_data_only_gate(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        sdp: &str,
        profile: &ProfileFlags,
    ) -> Option<CmdResult> {
        let data_only_call = self.owned_call(client, call_id, |call| {
            call.pipeline == PipelineKind::DataOnly
        });
        // A data-only re-offer is an offer on the session like any other: it holds the session, so no
        // phone call's offer reads the transport it is about to restart (RFC 3264 §4), and one that
        // would take a riding phone call's audio away without saying so is refused.
        let reserved = data_only_call == Some(true) && sdp::is_data_only(sdp);
        if reserved {
            if let Err(refusal) = self.reserve_data_only_session(call_id) {
                return Some(*refusal);
            }
            #[cfg(test)]
            self.reservation_pause().await;
            let result = self
                .reoffer_data_only(client, call_id, from_tag, sdp, profile)
                .await;
            self.release_session(call_id, false);
            return Some(result);
        }
        match (data_only_call, sdp::is_data_only(sdp)) {
            (Some(true), _) => Some(
                self.reoffer_data_only(client, call_id, from_tag, sdp, profile)
                    .await,
            ),
            (Some(false), true) => Some(error_result(
                "re-offer",
                &format!(
                    "{NOT_RELAYABLE}: the call relays audio, and a re-offer whose only section is a \
                     WebRTC data channel (RFC 8841) has no media path to renegotiate"
                ),
            )),
            (None, true) => Some(unknown_call(call_id)),
            _ => None,
        }
    }

    fn data_only_call_state(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
    ) -> Option<CallState> {
        self.owned_call(client, call_id, |call| {
            (call.from_tag == from_tag).then(|| CallState {
                near_rtp: call.near.rtp,
                advertised: call.near.advertised_ip,
                ice: call.ice.clone(),
                previous_remote_ice: call.near_remote_ice.clone(),
                local_candidates: call.near_local_candidates.clone(),
                near_dtls: call.near_dtls.clone(),
                origin: call.local_origin,
            })
        })
        .flatten()
    }

    /// Re-offer on a data-only call: the answer is the engine's description of the session as it now
    /// stands.
    pub(super) async fn reoffer_data_only(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        sdp: &str,
        profile: &ProfileFlags,
    ) -> CmdResult {
        let Some(state) = self.data_only_call_state(client, call_id, from_tag) else {
            return unknown_call(call_id);
        };
        // A session re-offer carries the audio of a phone call too, which the association serves
        // (`super::association`); a data-only one, while a phone call rides the association, would
        // take the audio away without saying so.
        if !sdp::is_data_only(sdp) && sdp.lines().any(|line| line.starts_with("m=audio")) {
            return Box::pin(self.reoffer_session(client, call_id, from_tag, sdp, profile)).await;
        }
        if let Some(refusal) = profile_refusal("re-offer", profile) {
            return refusal;
        }
        let offer = match sdp::parse_data_only(sdp) {
            Ok(offer) => offer,
            Err(error) => {
                return CmdResult::Error {
                    reason: format!("re-offer SDP parse failed: {error}"),
                }
            }
        };
        let info = &offer.info;
        let Some(peer_fingerprint) = info.fingerprint.clone() else {
            return error_result(
                "re-offer",
                &"data-only-fingerprint-missing: the re-offer carries no a=fingerprint (RFC 5763 §5)",
            );
        };
        let peer = match super::data_only::peer_sctp(&offer) {
            Ok(peer) => peer,
            Err(reason) => return error_result("re-offer", &reason),
        };
        let Some(mut near_dtls) = state.near_dtls.clone() else {
            return error_result(
                "re-offer",
                &"the data-only call has no DTLS state (internal)",
            );
        };

        // RFC 8445 §9.1.1.1: new credentials are a restart. ICE is neither added nor taken off a
        // running leg by a re-offer: its media owner would have to be rebuilt.
        let new_remote_ice = peer_ice_credentials(info);
        let restart =
            match (&state.previous_remote_ice, &new_remote_ice) {
                (Some(previous), Some(new)) => previous != new,
                (None, None) => false,
                (None, Some(_)) => return error_result(
                    "re-offer",
                    &"reoffer-ice-added: the leg runs without ICE, and a re-offer cannot add it",
                ),
                (Some(_), None) => return error_result(
                    "re-offer",
                    &"reoffer-ice-removed: the leg runs ICE, and a re-offer cannot take it off; \
                      restate the offer with its ICE credentials",
                ),
            };
        // RFC 8445 §9.1.1.1: a restarting agent MUST use new credentials.
        let credentials = if restart {
            match ice::generate_credentials() {
                Some(credentials) => Some(credentials),
                None => {
                    return error_result(
                        "re-offer",
                        &"could not mint ICE credentials (OS RNG unavailable)",
                    )
                }
            }
        } else {
            state.ice.clone()
        };

        // RFC 8842 §3.1: a changed fingerprint or `a=tls-id` is a new association, whose role and
        // `a=tls-id` the answer settles afresh (§5.3); the same one keeps both (§5.5).
        near_dtls.restate(info);
        let kept_role = near_dtls.role;
        let (setup, role) = match kept_role {
            Some(role) => (setup_for_role(role), role),
            None => answerer_dtls_setup(info.setup, None),
        };
        if kept_role.is_none() {
            near_dtls.role = Some(role);
            near_dtls.local_tls_id = info.tls_id.as_ref().and_then(|_| generate_tls_id());
        }

        let Some(answer) = self.data_only_sdp(&DataOnlySpec {
            origin: LocalOrigin::following(state.origin),
            advertised: state.advertised,
            port: state.near_rtp.local_addr.port(),
            mid: offer.mid.as_deref(),
            bundle: offer.bundled,
            sctp_port: super::data_only::answered_sctp_port(&peer),
            ice: credentials
                .as_ref()
                .map(|credentials| (credentials, &state.local_candidates[..])),
            setup,
            tls_id: near_dtls.local_tls_id.as_deref(),
        }) else {
            return error_result(
                "re-offer",
                &"dtls-unavailable: engine has no DTLS certificate",
            );
        };

        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.near.remote_rtp = Some(info.remote_rtp);
            call.near.remote_rtcp = Some(info.remote_rtp);
            call.near_dtls = Some(near_dtls);
            if profile.received_from.is_some() {
                call.offer_received_from = profile.received_from;
            }
        }
        let arming = || {
            credentials.as_ref().map(|credentials| IceArming {
                config: ice_config_of(credentials),
                peer: new_remote_ice.as_ref(),
                remote_candidates: &info.candidates,
                local_candidates: &state.local_candidates,
                // RFC 8445 §6.1.1: the offerer controls, and here the peer re-offered, unless it is a
                // lite agent, which can never control.
                controlling: info.ice_lite,
            })
        };
        // The new session runs against the datapath's adopted source, which is left alone: media
        // keeps flowing on the previously selected pair until the new session selects one
        // (RFC 8445 §9.3).
        if restart {
            if let Some(arming) = arming() {
                self.record_data_only_ice(call_id, &arming);
                if !self.arm_data_only_ice(call_id, state.near_rtp, arming) {
                    return error_result(
                        "re-offer",
                        &"ice-unsupported: no ICE agent could be armed (internal)",
                    );
                }
            }
        } else if let Some(mut call) = self.calls.get_mut(call_id) {
            call.near_remote_candidates = info.candidates.clone();
        }
        let leg = DataOnlyLeg {
            call_id,
            near_rtp: state.near_rtp,
            info,
            profile,
            peer_fingerprint: &peer_fingerprint,
            peer_setup: info.setup,
            ice: arming(),
        };
        let Some(plan) = self.data_only_dtls_plan(&leg, kept_role) else {
            return error_result(
                "re-offer",
                &"dtls-unavailable: engine has no DTLS certificate",
            );
        };
        // RFC 8842 §5.5: the association an unchanged fingerprint and role name is kept, re-pointed
        // at what the new exchange settled. Anything else is registered, which retires the old one.
        let previous_peer = self.dtls_bridge().set_channel_peer(state.near_rtp.id, peer);
        let kept = kept_role.is_some() && self.dtls_bridge().renegotiate(&plan);
        // RFC 8841 §9.3: on a kept DTLS association a new SCTP port closes the SCTP association and
        // starts another, a port of zero closes it, and a new message size applies at once.
        if kept && previous_peer != Some(peer) {
            if let Some(channel) = self
                .call_floor_channels
                .get(&(call_id.to_string(), from_tag.to_string()))
            {
                channel.value().handle.set_peer(peer);
            }
        }
        if !kept {
            // A phone call riding the association it replaces has lost its transport and its key
            // (RFC 8842 §3.1): it ends first, reported `association_lost`.
            self.end_phone_of_data_only(call_id).await;
            self.dtls_bridge()
                .register_for_pipeline(plan, PipelineTarget::DataOnly);
        }
        tracing::info!(
            target: "siphon_rtp::media",
            call_id = %call_id,
            peer = %info.remote_rtp,
            ice_restart = restart,
            association_kept = kept,
            "re-offer of a data-only call"
        );
        ok_sdp(answer, None)
    }
}
