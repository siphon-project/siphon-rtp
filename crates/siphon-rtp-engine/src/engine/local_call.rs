//! The single-leg call `answer_local` and `offer_local` register: what it is built from
//! ([`LocalCallSpec`], [`LocalPeer`]) and the [`Call`] they share.

use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::ProfileFlags;
use std::collections::HashSet;

use crate::sdp;

use super::{Call, CallerMediaLeg, ClientId, Engine, Leg, PipelineKind};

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
    /// The origin of the last description the controller received for the call, `None` before any
    /// (see `Call::local_origin`).
    pub(super) origin: Option<super::local_origin::LocalOrigin>,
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

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Record the half-built call before selecting the codec, so the reject path exercises the same
    /// teardown as a live call (frees the ports + releases the client quota). `to_tag: None` — there
    /// is no far leg. `near_codec` is set to the chosen codec below, right before promotion.
    pub(super) fn register_local_call(&self, spec: LocalCallSpec<'_>) {
        let (client, call_id) = (spec.client, spec.call_id);
        let call = self.new_local_call(spec);
        self.calls.insert(call_id.to_string(), Box::new(call));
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
            origin,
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
                borrowed: false,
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
            near_last_real_remote: None,
            near_last_real_remote_rtcp: None,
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
            near_offered_comfort_noise: Vec::new(),
            far_telephone_event: None,
            far_comfort_noise: None,
            pipeline: PipelineKind::Passthrough,
            // Refused above: a locally answered call synthesizes its own audio, so it can never
            // be a fax relay.
            fax_passthrough: false,
            near_sip_call_id: profile.sip_call_id.clone(),
            far_sip_call_id: None,
            caller_source_posture: super::negotiate::SourcePosture::from_profile(profile),
            latch_off: super::LegLatchOff {
                near: profile.asymmetric(),
                far: false,
            },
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
            collapsed_kept_is_caller: None,
            seat: None,
            seating: false,
            secure_hold: None,
            local_offer: None,
            ws_drops: Vec::new(),
            local_origin: origin,
            relayed_origins: Default::default(),
            payload_type_map: super::payload_type_map::PayloadTypeMap::default(),
            instance: super::next_call_instance(),
            fax: None,
            fax_t38: Default::default(),
        }
    }
}
