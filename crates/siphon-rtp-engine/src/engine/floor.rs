//! The MCPTT floor-control stream of a two-party call (3GPP TS 24.380; SDP per TS 24.379).
//!
//! Where audio is relayed between the parties, the floor stream is **terminated** on the engine, one
//! endpoint per party: what a party sends on it reaches the controller as `rtcp_app`, and what the
//! controller sends goes to that party. Nothing is relayed from one party's floor stream to the
//! other's. The legs live in [`crate::call_floor`]; this is the offer/answer-time wiring.
//!
//! The endpoints are `Redirect` ones, so the stream works whether the call's audio rides the
//! in-kernel relay, the SRTP bridge or the userspace pipeline. They are part of the leg's endpoint
//! set ([`super::Leg::all_endpoint_ids`]), which is what frees them with the call, keeps them in the
//! media-timeout sweep's liveness reading, and carries them through a re-offer unchanged.

use super::LegBind;
use std::net::{IpAddr, SocketAddr};

use siphon_rtp_datapath::{AddressFamily, Datapath, Endpoint, FlowAction};
use siphon_rtp_proto::{ControlFormat, ProfileFlags};
use siphon_rtp_srtp::srtcp_gcm::FloorMasterKey;

use crate::call_floor::CallFloorLeg;
use crate::floor_channel::{
    floor_channel, ChannelConfig, FloorChannelHandle, FloorChannelPlan, FloorScope, FloorSink,
};
use crate::sdp::{self, EngineMedia};

use super::install::AnswerWiring;
use super::negotiate::{apply_received_from, bridge_source_filter, random_ssrc};
use super::{ClientId, Engine};

/// The floor data channel of one DTLS leg of a two-party call, and the SSRC the engine's floor
/// messages to it carry when the controller names none (minted once per leg, RFC 3550 §8.1).
#[derive(Clone)]
pub(super) struct CallFloorChannel {
    pub(super) handle: FloorChannelHandle,
    pub(super) ssrc: u32,
}

/// What anchoring an offer's floor stream leaves for the call.
#[derive(Default)]
pub(super) struct OfferFloor {
    /// The A-facing endpoint, when the offer carried a floor stream the engine anchored.
    pub(super) near: Option<Endpoint>,
    /// The B-facing endpoint.
    pub(super) far: Option<Endpoint>,
    /// A's signalled floor address.
    pub(super) near_remote: Option<SocketAddr>,
    /// The offerer's floor SRTCP keys from its own profile, held until the answer registers its leg.
    pub(super) near_keys: Vec<FloorMasterKey>,
    /// The format the offer's floor section carried, which both legs present and the answer echoes.
    pub(super) format: ControlFormat,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The `rtcp_app` queue of the controller that owns `call_id`, for a pipeline that reads APP
    /// packets out of the call's audio RTCP.
    pub(super) fn call_app_queue(&self, call_id: &str) -> Option<crate::app_events::AppEventQueue> {
        let owner = self.owned_call_internal(call_id, |call| call.owner)?;
        self.app_event_queue(owner)
    }

    /// The `floor_fmtp` a re-offer presents: the profile's, else the one the floor stream was set up
    /// with, on a call restored from a checkpoint as on the one that set it up.
    pub(super) fn reoffer_floor_fmtp(
        &self,
        call_id: &str,
        tag: &str,
        profile: &ProfileFlags,
    ) -> Option<String> {
        profile
            .floor_fmtp
            .clone()
            .or_else(|| self.conference.floors().fmtp(call_id, tag))
    }

    /// The limits and counters a leg's data channels run under: the operator's settings and the
    /// engine's metrics. The one place a production leg's [`ChannelConfig`] comes from.
    pub(super) fn channel_config(&self) -> ChannelConfig {
        ChannelConfig {
            limits: self.data_channel_settings.limits,
            metrics: Some(self.metrics.data_channel().clone()),
        }
    }

    /// Create the floor data channel of leg `tag` of `call_id` (a DTLS leg that offered a WebRTC data
    /// channel, RFC 8841): the handle is kept for `send_rtcp_app`, the plan goes to the DTLS driver of
    /// the leg's endpoint ([`crate::dtls_bridge::DtlsBridge::attach_floor_channel`]) before it is
    /// registered. Events go to the controller that owns the call.
    pub(super) fn new_call_floor_channel(
        &self,
        call_id: &str,
        tag: &str,
        owner: ClientId,
        profile: &ProfileFlags,
    ) -> FloorChannelPlan {
        let (handle, plan) = floor_channel(
            FloorSink {
                scope: FloorScope::Call(call_id.to_string()),
                tag: tag.to_string(),
                events: self.app_event_queue(owner),
                label: crate::floor_channel::channel_label(profile),
                data_events: self.data_event_queue(owner),
            },
            self.channel_config(),
        );
        self.call_floor_channels.insert(
            (call_id.to_string(), tag.to_string()),
            CallFloorChannel {
                handle,
                ssrc: random_ssrc(),
            },
        );
        plan
    }

    /// [`crate::media_pipeline::validate_profile`], then install the profile's floor keys in the ledger
    /// ([`Self::reserve_floor_keys`]): the one check `offer`, `answer` and `answer_local` run before
    /// anything is allocated.
    ///
    /// # Errors
    /// The reason the profile or the ledger refused.
    pub(super) fn validate_and_reserve(&self, profile: &ProfileFlags) -> Result<(), String> {
        crate::media_pipeline::validate_profile(profile)?;
        self.check_capture_request(profile.capture.as_ref())?;
        self.reserve_floor_keys(profile)
            .map_err(|reason| format!("floor_keys: {reason}"))
    }

    /// Install the profile's floor keys in the SRTCP send-index ledger before a call is set up
    /// (RFC 7714 §8): a ledger at its entry cap refuses a new key here, so the offer, answer or
    /// `answer_local` that carries it fails with the reason, and nothing is allocated.
    ///
    /// # Errors
    /// The reason the ledger refused the keys.
    pub(super) fn reserve_floor_keys(&self, profile: &ProfileFlags) -> Result<(), String> {
        crate::floor_srtcp::master_keys_reserved(
            self.conference.srtcp_ledger(),
            &profile.floor_keys,
        )
        .map(|_| ())
    }

    /// Hold the offerer's floor keys until the answer registers its floor leg (the offerer's keys
    /// come from the offer's profile, the answerer's from the answer's).
    pub(super) fn hold_offer_floor_keys(&self, call_id: &str, keys: Vec<FloorMasterKey>) {
        self.conference.floors().hold_offer_keys(call_id, keys);
    }

    /// Anchor the floor stream an offer carries: one `Redirect`-bound endpoint per leg, in the
    /// leg's family and on its interface, like the text and fax streams. A WebSocket-bridged call
    /// has no B leg and anchors nothing. A floor stream in another address family than the leg's
    /// audio is not anchored, and the legs without one decline it in what they present.
    ///
    /// Never fails the call: the floor is a stream of its own, and one that cannot be brought up is
    /// declined (as the fax stream's is) rather than costing the call its audio.
    pub(super) async fn anchor_offer_floor(
        &self,
        profile: &ProfileFlags,
        offer: &str,
        families: ((AddressFamily, LegBind), (AddressFamily, LegBind)),
        endpoints: &mut Vec<Endpoint>,
    ) -> OfferFloor {
        let ((near_family, near_bind), (far_family, far_bind)) = families;
        let Some(offered) =
            sdp::parse_floor(offer, profile.control_formats()).filter(|_| profile.ws_uri.is_none())
        else {
            return OfferFloor::default();
        };
        if AddressFamily::of(offered.remote.ip()) != near_family {
            tracing::debug!(
                "the floor stream is in another address family than the call; declined"
            );
            return OfferFloor::default();
        }
        // Fail closed: keys the controller asked for that cannot be applied decline the stream rather
        // than serve it in the clear (the profile was validated, so this does not happen).
        let near_keys = match crate::floor_srtcp::master_keys(&profile.floor_keys) {
            Ok(keys) => keys,
            Err(reason) => {
                tracing::error!(%reason, "the floor keys cannot be applied; the floor stream is declined");
                return OfferFloor::default();
            }
        };
        let near = self.alloc_floor_endpoint(near_family, near_bind).await;
        let far = self.alloc_floor_endpoint(far_family, far_bind).await;
        let (Some(near), Some(far)) = (near, far) else {
            self.free(&[near, far].into_iter().flatten().collect::<Vec<_>>())
                .await;
            return OfferFloor::default();
        };
        endpoints.extend([near, far]);
        OfferFloor {
            near: Some(near),
            far: Some(far),
            near_remote: Some(offered.remote),
            near_keys,
            format: offered.format,
        }
    }

    /// One redirected floor endpoint, or `None` (logged) when the datapath cannot give one.
    async fn alloc_floor_endpoint(&self, family: AddressFamily, bind: LegBind) -> Option<Endpoint> {
        let endpoint = match self.alloc_endpoints(1, family, bind).await {
            Ok(mut allocated) => allocated.remove(0),
            Err(reason) => {
                tracing::warn!(%reason, "no endpoint for the floor stream; it is declined");
                return None;
            }
        };
        if let Err(error) = self
            .datapath
            .install_flow(endpoint.id, FlowAction::Redirect)
        {
            tracing::warn!(%error, "could not redirect the floor endpoint; the stream is declined");
            self.free(&[endpoint]).await;
            return None;
        }
        Some(endpoint)
    }

    /// Anchor the floor stream of a single-leg local answer (the engine is the far side): one
    /// endpoint, on the caller-facing leg. `None` when the offer carries none, or it cannot be
    /// brought up (then declined).
    pub(super) async fn anchor_local_floor(
        &self,
        offer: &str,
        profile: &ProfileFlags,
        family: AddressFamily,
        bind: LegBind,
        endpoints: &mut Vec<Endpoint>,
    ) -> Option<(Endpoint, SocketAddr, ControlFormat)> {
        let offered = sdp::parse_floor(offer, profile.control_formats())?;
        if AddressFamily::of(offered.remote.ip()) != family {
            tracing::debug!(
                "the floor stream is in another address family than the call; declined"
            );
            return None;
        }
        let endpoint = self.alloc_floor_endpoint(family, bind).await?;
        endpoints.push(endpoint);
        Some((endpoint, offered.remote, offered.format))
    }

    /// The single-leg answer with its floor section answered on the engine's endpoint (TS 24.380
    /// §14.3.1) and every other stream declined.
    pub(super) fn present_local_floor(
        &self,
        answer: String,
        floor: Option<(Endpoint, SocketAddr, ControlFormat)>,
        advertised: IpAddr,
        profile: &ProfileFlags,
        data_channel: bool,
        video: Option<EngineMedia>,
    ) -> String {
        let anchored = match floor {
            Some((endpoint, _, _)) => sdp::anchor_floor(
                &answer,
                EngineMedia {
                    rtp: endpoint.local_addr,
                    rtcp: None,
                    advertised_ip: advertised,
                },
                profile.floor_fmtp.as_deref(),
                profile.control_formats(),
            ),
            None => answer,
        };
        // RFC 8841: a DTLS caller's data channel is answered on the audio's own transport (BUNDLE).
        let anchored = if data_channel {
            sdp::anchor_data_channel(
                &anchored,
                self.data_channel_settings.limits.max_message_size,
            )
        } else {
            anchored
        };
        // The caller's video, answered on the engine's own endpoints when a locally answered call
        // anchors it ([`super::call_video_local`]); declined like every other stream otherwise.
        let anchored = match video {
            Some(engine) => {
                let anchored = sdp::anchor_video(&anchored, engine, sdp::VideoKeying::Plain);
                // One format, the first offered (RFC 3264 §6.1): what the far party must accept too.
                match sdp::first_video_format(&anchored) {
                    Some(payload_type) => sdp::keep_video_format(&anchored, payload_type),
                    None => anchored,
                }
            }
            None => anchored,
        };
        sdp::decline_unanswered_with_data_channel(
            anchored,
            sdp::Answered {
                floor: floor.is_some(),
                data_channel,
                video: video.is_some(),
                ..sdp::Answered::default()
            },
        )
    }

    /// Record a single-leg call's floor endpoint on its leg and start serving the stream, for the
    /// controller that owns the call and under the caller's leg tag.
    pub(super) fn install_local_floor(
        &self,
        call_id: &str,
        profile: &ProfileFlags,
        (endpoint, signalled, format): (Endpoint, SocketAddr, ControlFormat),
    ) {
        let Some((tag, owner)) = self.calls.get_mut(call_id).map(|mut call| {
            call.near.floor = Some(endpoint);
            call.near.floor_remote = Some(signalled);
            call.near.floor_format = format;
            (call.from_tag.clone(), call.owner)
        }) else {
            return;
        };
        let gate = apply_received_from(Some(signalled), profile.received_from).unwrap_or(signalled);
        // The profile was validated before the call was set up; a set that still fails declines the
        // protection loudly by not serving the stream, never by serving it in the clear.
        let keys = match crate::floor_srtcp::master_keys(&profile.floor_keys) {
            Ok(keys) => keys,
            Err(reason) => {
                tracing::error!(call_id, %reason, "the floor keys cannot be applied; the floor stream is not served");
                return;
            }
        };
        self.conference.floors().register(
            &self.datapath,
            CallFloorLeg {
                call_id: call_id.to_string(),
                tag,
                endpoint: endpoint.id,
                destination: gate,
                accepted_source: bridge_source_filter(profile, gate, profile.asymmetric()),
                ssrc: random_ssrc(),
                events: self.app_event_queue(owner),
                keys,
                fmtp: profile.floor_fmtp.clone(),
                format,
                restore: None,
                learns: !profile.asymmetric(),
            },
        );
    }

    /// Install the floor legs of an answered call: terminated on both parties' endpoints, so what
    /// each sends reaches the controller. The SDP written for the party that offered carries the
    /// engine's endpoint and the controller's `a=fmtp:MCPTT` (TS 24.380 §14.3.1) through the
    /// presentation's [`sdp::FloorRewrite`].
    ///
    /// If the answerer declined the stream (no live `m=application … MCPTT` in its answer) nothing is
    /// registered and the offerer's section is answered declined with the rest of the answer. The
    /// endpoints stay allocated to the call until it ends, like any other stream's. `reversed` is A
    /// answering a re-offer from B: the legs were registered by the first answer and do not move.
    pub(super) fn install_answer_floor(
        &self,
        wiring: &AnswerWiring<'_>,
        answer: &str,
        reversed: bool,
    ) {
        let (near, far) = (&wiring.near, &wiring.far);
        let (Some(near_endpoint), Some(far_endpoint)) = (near.floor, far.floor) else {
            return;
        };
        if reversed {
            return;
        }
        let call_id = wiring.call_id;
        let Some((owner, offer_received_from)) = self
            .calls
            .get(call_id)
            .map(|call| (call.owner, call.offer_received_from))
        else {
            return;
        };
        // The answerer echoes the format the offer carried (RFC 3264 §6), nothing else.
        let Some(answered) = sdp::parse_floor(answer, &[near.floor_format]) else {
            tracing::debug!(
                target: "siphon_rtp::media", call_id,
                "the answerer declined the floor stream; it is not served"
            );
            return;
        };
        let Some(near_signalled) = near.floor_remote else {
            tracing::warn!(
                target: "siphon_rtp::media", call_id,
                "the offerer's floor address is unknown; the floor stream is not served"
            );
            return;
        };
        let near_gate = apply_received_from(Some(near_signalled), offer_received_from)
            .unwrap_or(near_signalled);
        let far_gate = apply_received_from(Some(answered.remote), wiring.profile.received_from)
            .unwrap_or(answered.remote);
        let events = self.app_event_queue(owner);
        let floors = self.conference.floors();
        // Each party's keys are its own: the offerer's from its offer, the answerer's from its answer.
        let near_keys = floors.take_offer_keys(call_id);
        let far_keys = match crate::floor_srtcp::master_keys(&wiring.profile.floor_keys) {
            Ok(keys) => keys,
            Err(reason) => {
                tracing::error!(call_id, %reason, "the answerer's floor keys cannot be applied; the floor stream is not served");
                return;
            }
        };
        for (endpoint, tag, gate, keys, learns) in [
            (
                near_endpoint,
                wiring.from_tag,
                near_gate,
                near_keys,
                !wiring.latch_off.near,
            ),
            (
                far_endpoint,
                wiring.to_tag,
                far_gate,
                far_keys,
                !wiring.latch_off.far,
            ),
        ] {
            floors.register(
                &self.datapath,
                CallFloorLeg {
                    call_id: call_id.to_string(),
                    tag: tag.to_string(),
                    endpoint: endpoint.id,
                    destination: gate,
                    accepted_source: bridge_source_filter(wiring.profile, gate, !learns),
                    ssrc: random_ssrc(),
                    events: events.clone(),
                    keys,
                    fmtp: wiring.profile.floor_fmtp.clone(),
                    format: near.floor_format,
                    restore: None,
                    learns,
                },
            );
        }
        if let Some(mut call) = self.calls.get_mut(call_id) {
            if let Some(stored) = call.far.as_mut() {
                stored.floor_remote = Some(answered.remote);
                stored.floor_format = answered.format;
            }
        }
        tracing::info!(
            target: "siphon_rtp::media", call_id,
            "serving the MCPTT floor stream of both parties"
        );
    }
}
