//! A phone call whose WebRTC side rides the transport of a data-only call (`association` on
//! `offer` and `answer`).
//!
//! The app's data-only session (RFC 8841) is one ICE session and one DTLS association for as long as
//! it lives (RFC 8842 §5.5). A phone call adds a bundled `m=audio` section to that session by
//! re-offer (RFC 8843 §7), and its SRTP keys come out of the association's first handshake
//! (RFC 5764 §4.2), so the engine does not bind a second endpoint or run a second handshake: the
//! phone call is a call like any other, with one difference on its associated side. That leg
//! **borrows** the data-only call's endpoint ([`super::Leg`]'s `borrowed`, as a bundled video leg
//! owns none of its audio's), and its media actor is the owner of the association's media for as long
//! as the phone call lives ([`crate::dtls_bridge::DtlsBridge::set_media_owner`]).
//!
//! The data-only call keeps the session: its `m=application` answer, its ICE state, its channels and
//! the one outstanding offer (RFC 3264 §8: a second offer before the first is answered is refused,
//! [`OFFER_PENDING`]). The phone call keeps its audio. [`crate::sdp::split_session_offer`] cuts the
//! app's session offer in two, each owner answers its own section, and
//! [`crate::sdp::session_answer`] writes the one answer the app receives, the sections in the order
//! it offered them (RFC 3264 §6).
//!
//! Both sides are served. `side: near` is the app calling out: it offers the session, the phone call
//! answers its audio section. `side: far` is the app being rung (`super::association_far`): the
//! phone call's far leg borrows the transport, the engine writes the session re-offer toward the app
//! and the app's answer completes the phone call.

use siphon_rtp_datapath::{Datapath, Endpoint, EndpointId, SourceFilter};
use siphon_rtp_proto::{Association, AssociationSide, CmdResult, ProfileFlags};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crate::dtls_bridge::{AssociationKeying, KeyedParty, PipelineTarget};
use crate::ice::IceCredentials;
use crate::leg_traffic::LegTraffic;
use crate::sdp;

use super::local_origin::LocalOrigin;
use super::near_dtls::NearDtls;
use super::negotiate::{bridge_source_filter, SourcePosture};
use super::{error_result, unknown_call, ClientId, Engine, Leg, PipelineKind};

/// The named call is not a live data-only call this controller owns.
pub(super) const NOT_FOUND: &str = "association-not-found";
/// The named call is live and owned, and is not a data-only call.
pub(super) const NOT_DATA_ONLY: &str = "association-not-data-only";
/// A phone call already rides this association: one at a time (a second one is a later release).
pub(super) const BUSY: &str = "association-busy";
/// The association's first handshake negotiated no `use_srtp` (RFC 5764 §4.1.1), so its SRTP keys do
/// not exist and audio cannot join it (RFC 5764 §4.2): the app has to restart ICE and DTLS.
pub(super) const UNKEYED: &str = "dtls-association-unkeyed";
/// The association's handshake has not completed, so there is no key to give audio yet.
pub(super) const KEYING_PENDING: &str = "dtls-association-pending";
/// An offer on this session is waiting for its answer (RFC 3264 §4: one offer at a time).
pub(super) const OFFER_PENDING: &str = "association-offer-pending";
/// The app's session offer is not what a phone call rides: one `m=application`, one `m=audio`.
pub(super) const SDP_INVALID: &str = "association-sdp-invalid";
/// The offer names another DTLS identity than the association's: a new association, which a phone
/// call cannot ride before it has run its own handshake (RFC 8842 §3.1).
pub(super) const DTLS_CHANGED: &str = "association-dtls-changed";
/// An offer names the other side of the association than the phone call already rides.
pub(super) const SIDE_CHANGED: &str = "association-side-changed";
/// An answer arrived on an association whose session offer is not waiting for one.
pub(super) const NO_OFFER_PENDING: &str = "association-no-offer-pending";
/// The app declined the phone call's audio section (port 0, RFC 3264 §6): the phone call ended.
pub(super) const AUDIO_REJECTED: &str = "association-audio-rejected";
/// The association a phone call rode was replaced by the re-offer (RFC 8842 §3.1) and the phone call
/// ended with it; the new association has no audio yet.
pub(super) const ASSOCIATION_LOST: &str = "association-lost";
/// The session re-offer asks something else of the phone call's audio than it last answered.
pub(super) const AUDIO_CHANGED: &str = "association-audio-changed";
/// The session offer's audio is not in the data channel's bundle group (RFC 8843 §7.3).
pub(super) const AUDIO_NOT_BUNDLED: &str = "association-audio-not-bundled";
/// A data-only call's re-offer carries audio, and no phone call is associated to give it.
pub(super) const AUDIO_NEEDS_ASSOCIATION: &str = "data-only-audio-needs-association";

/// What an offer on a borrowed leg reads of the data-only call that owns its transport.
#[derive(Debug, Clone)]
pub(super) struct Borrow {
    /// The borrowed leg is the call's far leg: the app answers the offer (`side: far`).
    pub(super) far: bool,
    pub(super) endpoint: Endpoint,
    pub(super) advertised: IpAddr,
    pub(super) ice: Option<IceCredentials>,
    pub(super) local_candidates: Vec<siphon_rtp_ice::Candidate>,
    pub(super) near_dtls: NearDtls,
}

/// The state of one association: which phone call rides it and what the app's session looks like.
#[derive(Debug, Clone)]
pub(super) struct Associated {
    pub(super) phone: String,
    /// Which side of the phone call rides the association: the app offered (`near`) or is rung
    /// (`far`).
    pub(super) side: AssociationSide,
    /// The sections the app offered, in its order, for every answer to come.
    pub(super) layout: sdp::SessionLayout,
    /// The `m=application` section the data-only call answered it with.
    pub(super) application: Vec<String>,
    /// The `m=audio` section the phone call answered it with, once it has.
    pub(super) audio: Vec<String>,
    /// An offer waits for its answer (RFC 3264 §4).
    pub(super) pending: bool,
    /// Not a phone call: a re-offer of the data-only call's own session holds the association for
    /// the time it takes, so that no phone offer reads the transport it is about to change.
    pub(super) transient: bool,
}

/// The audio section an association had, kept after its phone call ended so an `inactive` re-offer
/// that is still in flight is answered inactive on the same m-line (RFC 3264 §6.1).
#[derive(Debug, Clone)]
pub(super) struct FreedAudio {
    pub(super) mid: Option<String>,
    /// The session's sections as the phone call left them: the next call recycles the audio
    /// m-line in its place (RFC 3264 §8.2).
    pub(super) layout: sdp::SessionLayout,
}

/// The phone calls riding associations, and the audio sections they freed. Drained with the calls.
#[derive(Default)]
pub(super) struct Associations {
    /// By the data-only call's key.
    pub(super) by_data_only: dashmap::DashMap<String, Associated>,
    /// Phone call key → data-only call key.
    pub(super) by_phone: dashmap::DashMap<String, String>,
    pub(super) freed: dashmap::DashMap<String, FreedAudio>,
    /// The `m=application` section each data-only call last described its session with, which a
    /// session offer toward the app restates unchanged (RFC 3264 §8).
    pub(super) descriptions: dashmap::DashMap<String, Vec<String>>,
    /// The task following the ICE-validated source of a phone call's association into its audio.
    pub(super) followers: dashmap::DashMap<String, tokio::task::JoinHandle<()>>,
    /// What each phone call's borrowing leg carried: the borrowed endpoint and the traffic its media
    /// actor counted. Kept from the call's first answer to the end of its CDR, across the actor
    /// rebuilds of its renegotiations ([`crate::leg_traffic`]).
    pub(super) traffic: dashmap::DashMap<String, (EndpointId, Arc<LegTraffic>)>,
}

#[cfg(test)]
impl Associations {
    pub(super) fn is_empty(&self) -> bool {
        self.by_data_only.is_empty()
            && self.by_phone.is_empty()
            && self.freed.is_empty()
            && self.followers.is_empty()
            && self.traffic.is_empty()
    }
}

pub(super) fn split_refusal(verb: &str, error: &sdp::SplitError) -> CmdResult {
    match error {
        sdp::SplitError::Invalid(reason) => refusal(verb, SDP_INVALID, reason),
        sdp::SplitError::NotBundled => refusal(
            verb,
            AUDIO_NOT_BUNDLED,
            "the audio section is not in the data channel's a=group:BUNDLE (RFC 8843 §7.3), so it \
             would have a transport of its own",
        ),
    }
}

impl Associated {
    /// A re-offer of the data-only call's own session, holding it while it is answered.
    fn transient() -> Self {
        Self {
            phone: String::new(),
            side: AssociationSide::Near,
            layout: sdp::SessionLayout {
                sections: Vec::new(),
            },
            application: Vec::new(),
            audio: Vec::new(),
            pending: true,
            transient: true,
        }
    }
}

pub(super) fn refusal(verb: &str, token: &str, reason: &str) -> CmdResult {
    error_result(verb, &format!("{token}: {reason}"))
}

/// What the data-only call an association names offers a phone call.
pub(super) struct DataOnlyCall {
    pub(super) key: String,
    pub(super) from_tag: String,
    pub(super) endpoint: Endpoint,
    pub(super) advertised: IpAddr,
    pub(super) ice: Option<IceCredentials>,
    pub(super) local_candidates: Vec<siphon_rtp_ice::Candidate>,
    pub(super) near_dtls: NearDtls,
}

impl DataOnlyCall {
    pub(super) fn borrow(&self, far: bool) -> Borrow {
        // The data channel is the data-only call's: the phone call terminates audio only.
        let mut near_dtls = self.near_dtls.clone();
        near_dtls.data_channel = None;
        Borrow {
            far,
            endpoint: self.endpoint,
            advertised: self.advertised,
            ice: self.ice.clone(),
            local_candidates: self.local_candidates.clone(),
            near_dtls,
        }
    }
}

impl super::install::AnswerWiring<'_> {
    /// The source gate around the near leg's address. A near leg that rides a data-only call's
    /// association is gated as that call gated it, on the exact address: the answer's profile
    /// (`symmetric`, `subnet-source`) is about the party that answered, and must not widen the gate
    /// of a transport it does not own, or a stranger could latch the app's call
    /// (docs/security-and-nat.md §4 layer 2).
    pub(super) fn near_gate(&self, addr: SocketAddr) -> SourceFilter {
        if self.near.borrowed {
            SourcePosture::Exact.gate(addr)
        } else {
            bridge_source_filter(self.profile, addr, self.latch_off.near)
        }
    }

    /// The source gate around the far leg's address: [`Self::near_gate`]'s twin for a far leg that
    /// rides a data-only call's association (the app was rung).
    pub(super) fn far_gate(&self, addr: SocketAddr) -> SourceFilter {
        if self.far.borrowed {
            SourcePosture::Exact.gate(addr)
        } else {
            bridge_source_filter(self.profile, addr, self.latch_off.far)
        }
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The data-only call `association` names, when this controller owns it and its association can
    /// carry audio.
    pub(super) fn data_only_call_of(
        &self,
        verb: &str,
        client: ClientId,
        association: &Association,
    ) -> Result<DataOnlyCall, Box<CmdResult>> {
        let not_found = || {
            Box::new(refusal(
                verb,
                NOT_FOUND,
                "the association names no live call this controller owns",
            ))
        };
        let Some(call) = self.calls.get(&association.call_id) else {
            return Err(not_found());
        };
        if !call.admits(client, &association.call_id) {
            return Err(not_found());
        }
        if call.pipeline != PipelineKind::DataOnly {
            return Err(Box::new(refusal(
                verb,
                NOT_DATA_ONLY,
                "the named call is not a data-only call; an association rides the transport of one \
                 made by answer_local or offer_local from an m=application session",
            )));
        }
        if call.from_tag != association.from_tag {
            return Err(not_found());
        }
        let Some(near_dtls) = call.near_dtls.clone().filter(|dtls| dtls.role.is_some()) else {
            return Err(Box::new(refusal(
                verb,
                NOT_FOUND,
                "the data-only call has no DTLS association yet",
            )));
        };
        let data_only = DataOnlyCall {
            key: association.call_id.clone(),
            from_tag: call.from_tag.clone(),
            endpoint: call.near.rtp,
            advertised: call.near.advertised_ip,
            ice: call.ice.clone(),
            local_candidates: call.near_local_candidates.clone(),
            near_dtls,
        };
        drop(call);
        // RFC 5764 §4.2: the SRTP keys come from the first handshake's exporter.
        match self.dtls_bridge().association_keying(data_only.endpoint.id) {
            Some(AssociationKeying::Keyed) => Ok(data_only),
            Some(AssociationKeying::Unkeyed) => Err(Box::new(refusal(
                verb,
                UNKEYED,
                "the association's handshake negotiated no use_srtp (RFC 5764 §4.1.1), so it \
                 carries data channels only; restart ICE and DTLS to add audio",
            ))),
            Some(AssociationKeying::Pending) => Err(Box::new(refusal(
                verb,
                KEYING_PENDING,
                "the association's DTLS handshake has not completed",
            ))),
            None => Err(not_found()),
        }
    }

    /// Whether `phone` is a call riding the association of `data_only`.
    pub(super) fn rides(&self, phone: &str, data_only: &str) -> bool {
        self.associations
            .by_phone
            .get(phone)
            .is_some_and(|key| key.value() == data_only)
    }

    /// One phone call at a time, and one offer at a time: reserved before anything is built, so two
    /// offers racing for the association cannot both get it (RFC 3264 §4). The reservation is the
    /// data-only call's, whichever side of the phone call rides it.
    pub(super) fn reserve_session(
        &self,
        verb: &str,
        (data_only, phone): (&str, &str),
        side: AssociationSide,
        layout: &sdp::SessionLayout,
    ) -> Result<Reservation, Box<CmdResult>> {
        match self.associations.by_data_only.entry(data_only.to_string()) {
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                vacant.insert(Associated {
                    phone: phone.to_string(),
                    side,
                    layout: layout.clone(),
                    application: Vec::new(),
                    audio: Vec::new(),
                    pending: true,
                    transient: false,
                });
                Ok(Reservation::Fresh)
            }
            dashmap::mapref::entry::Entry::Occupied(mut occupied) => {
                if occupied.get().transient {
                    return Err(Box::new(refusal(
                        verb,
                        OFFER_PENDING,
                        "a re-offer of this session is being answered (RFC 3264 §4)",
                    )));
                }
                if occupied.get().phone != phone {
                    return Err(Box::new(refusal(
                        verb,
                        BUSY,
                        "a phone call already rides this association; one at a time",
                    )));
                }
                if occupied.get().side != side {
                    return Err(Box::new(refusal(
                        verb,
                        SIDE_CHANGED,
                        "the phone call rides this association on the other side; end it with \
                         delete before the other side is used",
                    )));
                }
                if occupied.get().pending {
                    return Err(Box::new(refusal(
                        verb,
                        OFFER_PENDING,
                        "an offer on this session is waiting for its answer (RFC 3264 §4)",
                    )));
                }
                occupied.get_mut().pending = true;
                Ok(Reservation::Renewed)
            }
        }
    }

    /// Give back a reservation [`Self::reserve_session`] made for an offer that will not be relayed.
    pub(super) fn release_reservation(&self, data_only: &str, reserved: Reservation) {
        match reserved {
            Reservation::Fresh => {
                self.associations.by_data_only.remove(data_only);
            }
            Reservation::Renewed => {
                if let Some(mut record) = self.associations.by_data_only.get_mut(data_only) {
                    record.pending = false;
                }
            }
        }
    }

    /// `offer` with an `association`: the app's session re-offer, served by the data-only call for
    /// its `m=application` section and by a phone call for its `m=audio` one. Returns the offer for
    /// the party at the far end of the phone call.
    pub(super) async fn offer_associated(
        &self,
        client: ClientId,
        (call_id, from_tag): (String, String),
        sdp: &str,
        profile: &ProfileFlags,
        association: &Association,
    ) -> CmdResult {
        const VERB: &str = "offer";
        if association.side == AssociationSide::Far {
            return self
                .offer_ringing(client, (call_id, from_tag), sdp, profile, association)
                .await;
        }
        if let Some(reason) = unsupported_near_profile(profile) {
            return refusal(VERB, "association-profile", reason);
        }
        let data_only = match self.data_only_call_of(VERB, client, association) {
            Ok(data_only) => data_only,
            Err(result) => return *result,
        };
        let cut = match sdp::split_session_offer(sdp) {
            Ok(cut) => cut,
            Err(error) => return split_refusal(VERB, &error),
        };
        if cut.audio_disabled {
            return refusal(
                VERB,
                SDP_INVALID,
                "the audio section is disabled (port 0, RFC 3264 §8.2); a phone call is ended with \
                 delete",
            );
        }
        // The data channel's own half must be one the data-only call can serve, checked before
        // anything is changed: its answer comes after the phone call's, and cannot then refuse.
        match sdp::parse_data_only(&cut.application_only) {
            Ok(offer) => {
                if let Err(reason) = super::data_only::peer_sctp(&offer) {
                    return error_result(VERB, &reason);
                }
            }
            Err(error) => return refusal(VERB, SDP_INVALID, &error.to_string()),
        }
        // The audio the app offers must be keyed by the association it already has (RFC 8842 §3.1).
        match sdp::parse(&cut.audio_only) {
            Ok(info) => {
                let same = info.fingerprint.as_ref().is_some_and(|fingerprint| {
                    fingerprint
                        .hash_function
                        .eq_ignore_ascii_case(&data_only.near_dtls.peer_fingerprint.hash_function)
                        && fingerprint.bytes == data_only.near_dtls.peer_fingerprint.bytes
                }) && info.tls_id == data_only.near_dtls.peer_tls_id;
                if !(info.dtls && same) {
                    return refusal(
                        VERB,
                        DTLS_CHANGED,
                        "the session offer's DTLS identity is not the association's (RFC 8842 \
                         §3.1): a phone call rides the association the data-only call runs",
                    );
                }
            }
            Err(error) => return refusal(VERB, SDP_INVALID, &error.to_string()),
        }

        let renews = self.rides(&call_id, &data_only.key);
        let reserved = match self.reserve_session(
            VERB,
            (&data_only.key, &call_id),
            AssociationSide::Near,
            &cut.layout,
        ) {
            Ok(reserved) => reserved,
            Err(refused) => return *refused,
        };
        let release = |engine: &Self| engine.release_reservation(&data_only.key, reserved);

        #[cfg(test)]
        self.reservation_pause().await;

        // The phone call takes its half first: it can refuse (a dropped codec, a profile it cannot
        // honour), and the shared transport must not have moved when it does. The offerer's leg is
        // built from the data-only call as it is now; the call then follows what the data-only call
        // becomes (an ICE restart in this very offer) below.
        let result = if renews {
            self.reoffer(client, &call_id, &from_tag, &cut.audio_only, profile)
                .await
        } else {
            self.offer_borrowing(
                client,
                call_id.clone(),
                from_tag,
                &cut.audio_only,
                profile,
                Some(&data_only.borrow(false)),
            )
            .await
        };
        if matches!(result, CmdResult::Error { .. }) {
            release(self);
            return result;
        }

        // The data-only call answers its own section: it restates the association (RFC 8842 §5.5),
        // restarts ICE when the credentials changed (RFC 8445 §9.1.1.1) and settles the SCTP
        // parameters (RFC 8841 §9.3).
        let data_only_profile = ProfileFlags {
            received_from: profile.received_from,
            ..ProfileFlags::default()
        };
        let answered = self
            .reoffer_data_only(
                client,
                &data_only.key,
                &data_only.from_tag,
                &cut.application_only,
                &data_only_profile,
            )
            .await;
        let application = match &answered {
            CmdResult::Ok {
                sdp: Some(answer), ..
            } => sdp::application_section(answer),
            _ => None,
        };
        let (Some(application), Ok(data_only)) = (
            application,
            self.data_only_call_of(VERB, client, association),
        ) else {
            // The phone call was made for an offer that will not be relayed.
            if !renews {
                self.teardown_call(&call_id).await;
            }
            release(self);
            return match answered {
                CmdResult::Error { .. } => answered,
                _ => refusal(
                    VERB,
                    NOT_FOUND,
                    "the data-only call could not answer the offer",
                ),
            };
        };
        self.sync_phone_from_data_only(&call_id, &data_only);
        if let Some(mut record) = self.associations.by_data_only.get_mut(&data_only.key) {
            record.layout = cut.layout;
            record.application = application;
            record.pending = true;
        }
        self.associations
            .by_phone
            .insert(call_id, data_only.key.clone());
        self.associations.freed.remove(&data_only.key);
        result
    }

    /// `answer`, with the `association` the offer it answers named: the far party's answer completes
    /// the phone call, and the answer for the app is the session's, written here from both sections.
    pub(super) async fn answer_associated_aware(
        &self,
        client: ClientId,
        (call_id, from_tag, to_tag): (&str, &str, String),
        sdp: &str,
        profile: &ProfileFlags,
        association: Option<&Association>,
    ) -> CmdResult {
        let riding = self
            .associations
            .by_phone
            .get(call_id)
            .map(|key| key.value().clone());
        if let Some(named) = association {
            if riding.as_deref() != Some(named.call_id.as_str()) {
                return refusal(
                    "answer",
                    NOT_FOUND,
                    "the call does not ride the association the answer names",
                );
            }
        }
        // The app is the far party of this phone call: its answer completes the ring.
        if let Some(key) = riding
            .as_deref()
            .filter(|key| self.side_of(key) == Some(AssociationSide::Far))
        {
            return self
                .answer_ringing(client, (call_id, from_tag, to_tag), sdp, profile, key)
                .await;
        }
        let result = self
            .answer_command(client, call_id, from_tag, to_tag, sdp, profile)
            .await;
        let Some(data_only) = riding else {
            return result;
        };
        let CmdResult::Ok {
            sdp: Some(audio_answer),
            ..
        } = &result
        else {
            return result;
        };
        // Only the far party's answer to the app's offer is written for the app: an answer the app
        // itself gives to a re-offer of the far party's carries no section of its own to serve.
        let answers_the_app = self
            .owned_call(client, call_id, |call| call.from_tag == from_tag)
            .unwrap_or(false);
        if !answers_the_app {
            return refusal(
                "answer",
                "association-reoffer-unsupported",
                "a re-offer from the far party of a phone call on an association is not served yet",
            );
        }
        match self.compose_session_answer(&data_only, audio_answer) {
            Some(session) => {
                let mut composed = result;
                if let CmdResult::Ok { sdp, .. } = &mut composed {
                    *sdp = Some(session);
                }
                self.commit_local_description(&data_only, &composed);
                composed
            }
            None => refusal(
                "answer",
                SDP_INVALID,
                "the phone call's answer carries no audio section (internal)",
            ),
        }
    }

    /// The one answer to the app's session offer: its sections in the order it offered them, the
    /// data channel as the data-only call answered it and the audio as the phone call did.
    fn compose_session_answer(&self, data_only: &str, audio_answer: &str) -> Option<String> {
        let (layout, application) = {
            let record = self.associations.by_data_only.get(data_only)?;
            (record.layout.clone(), record.application.clone())
        };
        let audio_mid = layout
            .sections
            .iter()
            .find(|section| section.kind == sdp::SectionKind::Audio)
            .and_then(|section| section.mid.clone());
        let (audio, audio_lite) = sdp::answered_audio_section(audio_answer, audio_mid.as_deref())?;
        // The answer's direction is its media-level attribute, else its session-level one, which the
        // section alone does not carry (RFC 3264 §5.1): it is written on the section the app gets.
        let audio = match sdp::parse(audio_answer) {
            Ok(info) => sdp::with_direction(&audio, info.direction),
            Err(_) => audio,
        };
        let (origin, advertised, lite) = {
            let call = self.calls.get(data_only)?;
            (
                LocalOrigin::following(call.local_origin),
                call.near.advertised_ip,
                call.ice.is_some() && self.advertises_lite(),
            )
        };
        let session = sdp::session_answer(&sdp::SessionAnswer {
            session_id: origin.session_id(),
            session_version: origin.session_version(),
            advertised,
            layout: &layout,
            application: &application,
            audio: &audio,
            lite: lite || audio_lite,
        });
        let mut record = self.associations.by_data_only.get_mut(data_only)?;
        record.audio = audio;
        record.pending = false;
        Some(session)
    }

    /// The directions a phone call on an association has negotiated once this answer lands: the
    /// near party's as its offer stated them and the far party's as this answer states them. `None`
    /// for a call that rides no association, and for the answer to a far party's re-offer (which an
    /// association does not serve).
    pub(super) fn association_directions(
        &self,
        call_id: &str,
        answers_the_offer: bool,
        answer: &sdp::MediaInfo,
    ) -> Option<(sdp::MediaDirection, sdp::MediaDirection)> {
        if !answers_the_offer || !self.associations.by_phone.contains_key(call_id) {
            return None;
        }
        let near = self.calls.get(call_id)?.near_direction;
        Some((near, answer.direction))
    }

    /// The traffic of `phone`'s borrowing leg, started on its first answer: the borrowed endpoint and
    /// the counters its media actor adds to. `None` for a call that rides no association.
    pub(super) fn association_traffic(
        &self,
        phone: &str,
        (near, far): (&Leg, &Leg),
    ) -> Option<(EndpointId, Arc<LegTraffic>)> {
        let endpoint = if near.borrowed {
            near.rtp.id
        } else if far.borrowed {
            far.rtp.id
        } else {
            return None;
        };
        let traffic = self
            .associations
            .traffic
            .entry(phone.to_string())
            .or_insert_with(|| (endpoint, Arc::default()));
        Some(traffic.value().clone())
    }

    /// The counters of `leg` of the call `call_id`, when the leg borrows its endpoint: what its own
    /// media actor counted, since the endpoint's datapath counters are the association's. Zero for a
    /// leg that owns its endpoints, whose counters [`Engine::leg_counters`] reads from the datapath.
    pub(super) fn borrowed_leg_counters(
        &self,
        call_id: &str,
        leg: &Leg,
    ) -> siphon_rtp_datapath::EndpointStats {
        if !leg.borrowed {
            return siphon_rtp_datapath::EndpointStats::default();
        }
        self.associations
            .traffic
            .get(call_id)
            .map(|entry| entry.value().1.snapshot())
            .unwrap_or_default()
    }

    /// Which side of its phone call rides the association of the data-only call `data_only`.
    pub(super) fn side_of(&self, data_only: &str) -> Option<AssociationSide> {
        self.associations
            .by_data_only
            .get(data_only)
            .filter(|record| !record.transient)
            .map(|record| record.side)
    }

    /// The phone call's ICE state follows the data-only call's, which a restart moved on.
    pub(super) fn sync_phone_from_data_only(&self, phone: &str, data_only: &DataOnlyCall) {
        // The app's leg of a ringing call carries none of the call's own ICE state: its transport is
        // presented and answered by the data-only call, and only the candidates it shows are kept.
        if self.side_of(&data_only.key) == Some(AssociationSide::Far) {
            if let Some(mut call) = self.calls.get_mut(phone) {
                call.far_local_candidates = data_only.local_candidates.clone();
            }
            return;
        }
        let remote = self.calls.get(&data_only.key).map(|call| {
            (
                call.near_remote_ice.clone(),
                call.near_remote_candidates.clone(),
                call.near_peer_is_lite,
            )
        });
        if let (Some((remote_ice, remote_candidates, peer_is_lite)), Some(mut call)) =
            (remote, self.calls.get_mut(phone))
        {
            call.ice = data_only.ice.clone();
            call.near_remote_ice = remote_ice;
            call.near_remote_candidates = remote_candidates;
            call.near_local_candidates = data_only.local_candidates.clone();
            call.near_peer_is_lite = peer_is_lite;
            call.near_dtls = Some(data_only.borrow(false).near_dtls);
        }
    }

    /// Make the phone call the owner of the association's media, before its pipeline is installed:
    /// the association's retained key is handed to the pipeline's actor by the install itself
    /// (`DtlsBridge::renegotiate`), and what arrives before then is dropped by the actor's own
    /// pending gate.
    pub(super) fn claim_association_media(
        &self,
        call_id: &str,
        endpoint: EndpointId,
        party: KeyedParty,
    ) -> bool {
        self.dtls_bridge().set_media_owner(
            endpoint,
            PipelineTarget::Call {
                media: self.media.clone(),
                call_id: call_id.to_string(),
                party,
            },
        )
    }

    /// [`Engine::install_answer_pipeline`] of an answered call, on the transport of a data-only
    /// call when the near leg rides one: the phone call becomes the owner of the association's
    /// media before its actor exists, so the key the association already holds reaches that actor as
    /// its install renegotiates, and it follows the association's ICE selection from then on.
    pub(super) fn install_answer_pipeline_on(
        &self,
        pipeline: PipelineKind,
        wiring: &super::install::AnswerWiring<'_>,
        (far_local_crypto, near_local_crypto, near_remote_crypto): (
            Option<siphon_rtp_srtp::sdes::CryptoAttribute>,
            Option<siphon_rtp_srtp::sdes::CryptoAttribute>,
            Option<siphon_rtp_srtp::sdes::CryptoAttribute>,
        ),
        owner_events: Option<flume::Sender<siphon_rtp_proto::Event>>,
    ) -> Result<Vec<(EndpointId, siphon_rtp_datapath::FlowAction)>, Box<CmdResult>> {
        // The association is the near leg's (the app offered, its keys are the caller's) or the far
        // leg's (the app was rung, its keys are the callee's).
        let (rides, shared, party) = if wiring.near.borrowed {
            (true, wiring.near.rtp.id, KeyedParty::Caller)
        } else {
            (wiring.far.borrowed, wiring.far.rtp.id, KeyedParty::Callee)
        };
        let riding = rides && self.claim_association_media(wiring.call_id, shared, party);
        let installed = self.install_answer_pipeline(
            pipeline,
            wiring,
            far_local_crypto,
            near_local_crypto,
            near_remote_crypto,
            owner_events,
        );
        if riding {
            if installed.is_ok() {
                self.follow_association_ice(wiring.call_id, shared);
            } else {
                // The phone call stays in the table, and so does its reservation: the controller
                // retries its answer or deletes the call, and until then no second phone call takes
                // the transport and the data-only call's end reaches this one. Only the media goes
                // back to the data-only call.
                self.dtls_bridge()
                    .set_media_owner(shared, PipelineTarget::DataOnly);
                self.data_only_holds_its_endpoint(shared);
            }
        }
        installed
    }

    /// Follow the association's ICE-validated source into the phone call's audio: it sends to the
    /// pair ICE selected and follows a later nomination to another (RFC 8445 §12.1.1, §8.1.1). The
    /// current source is delivered first, which the pipeline built after the selection has not seen.
    pub(super) fn follow_association_ice(&self, phone: &str, endpoint: EndpointId) {
        let Some(mut validated) = self.datapath.watch_ice_validated(endpoint) else {
            return;
        };
        let media = self.media.clone();
        let follower = tokio::spawn(async move {
            loop {
                let source = *validated.borrow_and_update();
                if let Some(remote) = source {
                    // A control message on a bounded mailbox: refused for a moment under load, and
                    // offered again, for as long as the call lives.
                    let mut wait = std::time::Duration::from_millis(20);
                    while !media.ice_selected(endpoint, remote) {
                        if !media.owns(endpoint) {
                            break;
                        }
                        tokio::time::sleep(wait).await;
                        wait = (wait * 2).min(std::time::Duration::from_secs(1));
                    }
                }
                if validated.changed().await.is_err() {
                    return;
                }
            }
        });
        if let Some((_, previous)) = self.associations.followers.remove(phone) {
            previous.abort();
        }
        self.associations
            .followers
            .insert(phone.to_string(), follower);
    }

    /// The phone call `call_id` ended: the association is the data-only call's again, with the
    /// audio section the phone call had kept as an inactive m-line for the late re-offer that is
    /// still in flight (RFC 3264 §8.2, §6.1), which the next phone call recycles.
    pub(super) fn release_phone_association(&self, call_id: &str) {
        // After the call's CDR, which read the counters of its borrowing leg.
        self.associations.traffic.remove(call_id);
        if let Some((_, follower)) = self.associations.followers.remove(call_id) {
            follower.abort();
        }
        let Some((_, data_only)) = self.associations.by_phone.remove(call_id) else {
            // Not mapped yet: an offer still making this call holds a reservation under its name,
            // which its end releases (the offer then finds it gone and fails).
            self.associations
                .by_data_only
                .retain(|_, record| record.transient || record.phone != call_id);
            return;
        };
        let freed = self
            .associations
            .by_data_only
            .remove_if(&data_only, |_, record| record.phone == call_id)
            .map(|(_, record)| FreedAudio {
                mid: record
                    .layout
                    .sections
                    .iter()
                    .find(|section| section.kind == sdp::SectionKind::Audio)
                    .and_then(|section| section.mid.clone()),
                layout: record.layout,
            });
        // The data-only call is gone too when it is the one that ended first: nothing to hand back.
        let endpoint = self.calls.get(&data_only).map(|call| call.near.rtp.id);
        if let Some(endpoint) = endpoint {
            self.dtls_bridge()
                .set_media_owner(endpoint, PipelineTarget::DataOnly);
            self.data_only_holds_its_endpoint(endpoint);
            if let Some(freed) = freed {
                self.associations.freed.insert(data_only, freed);
            }
        }
    }

    /// The data-only call has its endpoint's media back: the phone call that borrowed it classified it
    /// for its own keys, and a data-only association follows a later nomination on the ICE rule alone
    /// (docs/security-and-nat.md §4 layer 4), its DTLS records being no media the datapath can check.
    fn data_only_holds_its_endpoint(&self, endpoint: EndpointId) {
        self.ice_awaiting_keys.remove(&endpoint);
        self.datapath
            .set_ice_move_authority(endpoint, siphon_rtp_datapath::IceMoveAuthority::IceRule);
    }

    /// The phone call riding the association of data-only call `call_id`, as the controller that owns
    /// it knows it: its call-id, owner and `from_tag`. Read before the data-only call ends, because
    /// ending it ends the phone call too and the controller has to be told of it.
    pub(super) fn phone_call_riding(&self, call_id: &str) -> Option<(String, ClientId, String)> {
        let phone = self
            .associations
            .by_data_only
            .get(call_id)
            .filter(|record| !record.transient)?
            .phone
            .clone();
        let call = self.calls.get(&phone)?;
        Some((phone.clone(), call.owner, call.from_tag.clone()))
    }

    /// The data-only call `call_id` ends: the phone call riding its association loses its transport
    /// and ends with it, reported as `association_lost`, and the audio section it had is forgotten.
    pub(super) async fn end_phone_of_data_only(&self, call_id: &str) {
        self.associations.freed.remove(call_id);
        self.associations.descriptions.remove(call_id);
        let Some(phone) = self
            .associations
            .by_data_only
            .get(call_id)
            .map(|record| record.phone.clone())
        else {
            return;
        };
        if let Some((_, call)) = self.calls.remove(&phone) {
            tracing::info!(
                target: "siphon_rtp::media",
                call_id = %phone,
                association = %call_id,
                "the association's data-only call ended; the phone call riding it ends with it"
            );
            Box::pin(self.finish_call(&phone, &call, "association_lost")).await;
        }
        self.associations.by_phone.remove(&phone);
        self.associations.by_data_only.remove(call_id);
    }

    /// The refusal of a verb on a phone call that rides an association and cannot be served on it.
    pub(super) fn association_call_refusal(
        &self,
        client: ClientId,
        command: &siphon_rtp_proto::Command,
    ) -> Option<CmdResult> {
        // Verbs that would move the borrowed endpoint out of the data-only call's transport.
        if let siphon_rtp_proto::Command::Checkpoint { call_id, .. }
        | siphon_rtp_proto::Command::ConferenceSeat { call_id, .. } = command
        {
            self.associations.by_phone.get(call_id)?;
            return Some(refusal(
                super::dispatch::command_name(command),
                "association-call",
                "the phone call's WebRTC leg is the data-only call's transport, which an \
                 established association cannot hand to a standby or to a room; end the phone call \
                 first",
            ));
        }
        let siphon_rtp_proto::Command::Reoffer {
            call_id, from_tag, ..
        } = command
        else {
            return None;
        };
        let data_only = self.associations.by_phone.get(call_id)?.value().clone();
        let from_near = self.owned_call(client, call_id, |call| call.from_tag == *from_tag)?;
        // The call's own party (its `from_tag`) offers the session: the app when it called out, the
        // desk when it rings the app. Its re-offer is the session's, sent with `offer` and the
        // association; the other party's is not served on this key.
        let rings_the_app = self.side_of(&data_only) == Some(AssociationSide::Far);
        Some(if from_near {
            refusal(
                "re-offer",
                "association-reoffer-via-offer",
                if rings_the_app {
                    "the desk's re-offer of a phone call that rings the app is the session's next \
                     offer: send it with offer and the association (side far)"
                } else {
                    "the app's re-offer of a phone call on an association is its session's: send it \
                     with offer and the association"
                },
            )
        } else {
            refusal(
                "re-offer",
                "association-reoffer-unsupported",
                if rings_the_app {
                    "the app's re-offer of a phone call that rings it is its session's: it arrives on \
                     the data-only call"
                } else {
                    "a re-offer from the far party of a phone call on an association is not served yet"
                },
            )
        })
    }

    /// What a re-offer of the data-only call carries beyond the data channel: an audio section.
    ///
    /// * While a phone call rides the association, it is the session's own re-offer (an ICE restart,
    ///   RFC 8445 §9): the data-only call restarts its ICE, the phone call follows it, and the audio
    ///   is answered as it stands, on the new credentials.
    /// * After the phone call ended, an `inactive` audio section is the app closing the m-line the
    ///   call left: answered inactive on the same port, mid and bundle (RFC 3264 §6.1), with no
    ///   pipeline behind it.
    /// * Anything else asks for audio the data-only call cannot give by itself.
    pub(super) async fn reoffer_session(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        sdp: &str,
        profile: &ProfileFlags,
    ) -> CmdResult {
        const VERB: &str = "re-offer";
        let cut = match sdp::split_session_offer(sdp) {
            Ok(cut) => cut,
            Err(error) => return split_refusal(VERB, &error),
        };
        // One reservation for every offer on the session, taken atomically with the check: a phone
        // call's offer, this re-offer and a data-only one cannot interleave.
        let phone = match self.associations.by_data_only.entry(call_id.to_string()) {
            dashmap::mapref::entry::Entry::Occupied(mut occupied) => {
                if occupied.get().pending {
                    return refusal(
                        VERB,
                        OFFER_PENDING,
                        "an offer on this session is waiting for its answer (RFC 3264 §4)",
                    );
                }
                occupied.get_mut().pending = true;
                Some(occupied.get().phone.clone())
            }
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                vacant.insert(Associated::transient());
                None
            }
        };
        #[cfg(test)]
        self.reservation_pause().await;
        let result = match &phone {
            Some(phone) => {
                self.reoffer_session_with_audio(client, (call_id, from_tag), phone, &cut, profile)
                    .await
            }
            None => {
                self.reoffer_session_without_audio(client, (call_id, from_tag), &cut, profile)
                    .await
            }
        };
        self.release_session(call_id, phone.is_some());
        result
    }

    /// Give the session back after an offer on it: a transient reservation goes, a phone call's
    /// record stays with its offer settled (it was answered here).
    pub(super) fn release_session(&self, call_id: &str, phone_rides: bool) {
        if phone_rides {
            if let Some(mut record) = self.associations.by_data_only.get_mut(call_id) {
                record.pending = false;
            }
        } else {
            self.associations
                .by_data_only
                .remove_if(call_id, |_, record| record.transient);
        }
    }

    /// Reserve the session for a re-offer of the data-only call's own section, or the refusal.
    pub(super) fn reserve_data_only_session(&self, call_id: &str) -> Result<(), Box<CmdResult>> {
        match self.associations.by_data_only.entry(call_id.to_string()) {
            dashmap::mapref::entry::Entry::Occupied(occupied) => {
                Err(Box::new(if occupied.get().pending {
                    refusal(
                        "re-offer",
                        OFFER_PENDING,
                        "an offer on this session is waiting for its answer (RFC 3264 §4)",
                    )
                } else {
                    refusal(
                    "re-offer",
                    BUSY,
                    "a phone call rides this association, so a re-offer of its session carries the \
                     phone call's audio section",
                )
                }))
            }
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                vacant.insert(Associated::transient());
                Ok(())
            }
        }
    }

    /// A re-offer of a session no phone call rides.
    async fn reoffer_session_without_audio(
        &self,
        client: ClientId,
        (call_id, from_tag): (&str, &str),
        cut: &sdp::SessionOffer,
        profile: &ProfileFlags,
    ) -> CmdResult {
        const VERB: &str = "re-offer";
        let freed = self
            .associations
            .freed
            .get(call_id)
            .map(|freed| freed.mid.clone());
        if !cut.audio_inactive && !cut.audio_disabled {
            return refusal(
                VERB,
                AUDIO_NEEDS_ASSOCIATION,
                "the re-offer adds audio to a data-only call; make the phone call with offer and \
                 the association of this call",
            );
        }
        // An inactive audio section: answered inactive when the call had one, declined otherwise.
        let answered = self
            .reoffer_data_only(client, call_id, from_tag, &cut.application_only, profile)
            .await;
        let CmdResult::Ok {
            sdp: Some(data_only_answer),
            ..
        } = &answered
        else {
            return answered;
        };
        let Some(application) = sdp::application_section(data_only_answer) else {
            return answered;
        };
        let audio_mid = cut
            .layout
            .sections
            .iter()
            .find(|section| section.kind == sdp::SectionKind::Audio)
            .and_then(|section| section.mid.clone());
        // A disabled section stays disabled (port 0, RFC 3264 §8.2), and so does a section the call
        // never had; one the call left is answered inactive on its port.
        let keeps_port = freed.is_some() && !cut.audio_disabled;
        let audio = if keeps_port {
            sdp::inactive_audio_section(&cut.audio_only, audio_mid.as_deref(), &application)
        } else {
            sdp::declined_audio_section(&cut.audio_only)
        };
        let Some(audio) = audio else {
            return refusal(VERB, SDP_INVALID, "the audio section cannot be answered");
        };
        let mut layout = cut.layout.clone();
        if !keeps_port {
            // A declined section leaves its bundle (RFC 8843 §7.3.1).
            for section in &mut layout.sections {
                if section.kind == sdp::SectionKind::Audio {
                    section.grouped = false;
                }
            }
        }
        let Some(advertised_and_origin) = self.calls.get(call_id).map(|call| {
            (
                call.near.advertised_ip,
                LocalOrigin::following(call.local_origin),
                call.ice.is_some() && self.advertises_lite(),
            )
        }) else {
            return unknown_call(call_id);
        };
        let (advertised, origin, lite) = advertised_and_origin;
        let session = sdp::session_answer(&sdp::SessionAnswer {
            session_id: origin.session_id(),
            session_version: origin.session_version(),
            advertised,
            layout: &layout,
            application: &application,
            audio: &audio,
            lite,
        });
        let result = super::ok_sdp(session, None);
        self.commit_local_description(call_id, &result);
        result
    }

    /// Why a session re-offer asks the phone call's audio for more than it last answered: a
    /// direction, or a codec the call negotiated that the offer no longer lists. `None` when it
    /// restates it, as an ICE restart does.
    fn session_audio_change(
        &self,
        phone: &str,
        far: bool,
        cut: &sdp::SessionOffer,
    ) -> Option<String> {
        if cut.audio_inactive || cut.audio_disabled {
            return Some("the session re-offer holds or disables the audio".to_string());
        }
        let offered = sdp::parse(&cut.audio_only).ok()?;
        let call = self.calls.get(phone)?;
        // The app's own leg: the near one when it offered, the far one when it was rung.
        let (direction, negotiated) = if far {
            (call.far_direction, call.far_codec.as_ref()?)
        } else {
            (call.near_direction, call.near_codec.as_ref()?)
        };
        if offered.direction != direction {
            return Some("the session re-offer changes the audio's direction".to_string());
        }
        (!offered
            .audio_codecs()
            .iter()
            .any(|codec| super::negotiate::same_codec(codec, negotiated)))
        .then(|| "the session re-offer no longer lists the codec the call negotiated".to_string())
    }

    /// The re-offer of a session whose audio a phone call carries: the data-only call answers its
    /// section (restarting ICE if the credentials changed), the phone call follows, and the audio
    /// section is the phone call's own answer, restated on the transport as it now is.
    async fn reoffer_session_with_audio(
        &self,
        client: ClientId,
        (call_id, from_tag): (&str, &str),
        phone: &str,
        cut: &sdp::SessionOffer,
        profile: &ProfileFlags,
    ) -> CmdResult {
        const VERB: &str = "re-offer";
        // The audio is answered as the phone call last answered it, so an offer that asks anything
        // else of it is the phone call's to renegotiate (`offer` with the association), and is
        // refused before the shared transport changes (RFC 3264 §6.1).
        let far = self.side_of(call_id) == Some(AssociationSide::Far);
        if let Some(reason) = self.session_audio_change(phone, far, cut) {
            return refusal(VERB, AUDIO_CHANGED, &reason);
        }
        let answered = self
            .reoffer_data_only(client, call_id, from_tag, &cut.application_only, profile)
            .await;
        let CmdResult::Ok {
            sdp: Some(data_only_answer),
            ..
        } = &answered
        else {
            return answered;
        };
        let Some(application) = sdp::application_section(data_only_answer) else {
            return answered;
        };
        let association = Association {
            call_id: call_id.to_string(),
            from_tag: from_tag.to_string(),
            side: AssociationSide::Near,
        };
        let Ok(data_only) = self.data_only_call_of(VERB, client, &association) else {
            return refusal(
                VERB,
                ASSOCIATION_LOST,
                "the re-offer replaced the association the phone call rode (RFC 8842 §3.1), which \
                 ended with it; the new association has no audio yet",
            );
        };
        self.sync_phone_from_data_only(phone, &data_only);
        let audio = {
            let Some(mut record) = self.associations.by_data_only.get_mut(call_id) else {
                return refusal(
                    VERB,
                    ASSOCIATION_LOST,
                    "the re-offer replaced the association the phone call rode",
                );
            };
            record.application = application.clone();
            sdp::retransport_audio(&record.audio, &application)
        };
        let layout = self
            .associations
            .by_data_only
            .get(call_id)
            .map(|record| record.layout.clone())
            .unwrap_or_else(|| cut.layout.clone());
        let origin = LocalOrigin::following(data_only_origin(self, call_id));
        let session = sdp::session_answer(&sdp::SessionAnswer {
            session_id: origin.session_id(),
            session_version: origin.session_version(),
            advertised: data_only.advertised,
            layout: &layout,
            application: &application,
            audio: &audio,
            lite: data_only.ice.is_some() && self.advertises_lite(),
        });
        if let Some(mut record) = self.associations.by_data_only.get_mut(call_id) {
            record.audio = audio;
        }
        let result = super::ok_sdp(session, None);
        self.commit_local_description(call_id, &result);
        result
    }

    /// Test hook: park the caller right after it reserved the session, until the test lets it go.
    #[cfg(test)]
    pub(super) async fn reservation_pause(&self) {
        let gate = self
            .reservation_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some((reached, proceed)) = gate {
            reached.notify_one();
            proceed.notified().await;
        }
    }

    /// Whether every association registry has drained, for the leak assertions of the tests.
    #[cfg(test)]
    pub(super) fn association_registries_are_empty(&self) -> bool {
        self.associations.is_empty()
    }

    /// Session descriptions the data-only calls hold for a ring toward the app.
    #[cfg(test)]
    pub(super) fn associations_described(&self) -> usize {
        self.associations.descriptions.len()
    }

    /// Phone calls riding associations right now.
    #[cfg(test)]
    pub(super) fn associations_in_flight(&self) -> usize {
        self.associations.by_phone.len()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Reservation {
    Fresh,
    Renewed,
}

pub(super) fn data_only_origin<D: Datapath + Clone + Send + 'static>(
    engine: &Engine<D>,
    call_id: &str,
) -> Option<LocalOrigin> {
    engine.calls.get(call_id).and_then(|call| call.local_origin)
}

/// The profile flags a phone call the app places (`side: near`) cannot honour. The profile of that
/// offer describes the far party, whose half follows the rules of any other call (`rtcp_mux`, SDES and
/// transcoding included); the app's half takes its transport from the association
/// (RFC 8843 §7.3), whatever `rtcp_mux` says. What is refused is what acts on both halves at once.
pub(super) fn unsupported_near_profile(profile: &ProfileFlags) -> Option<&'static str> {
    if profile.ws_uri.is_some() {
        Some("a WebSocket takeover needs a media endpoint of its own")
    } else if profile.fax_passthrough {
        Some("fax passthrough relays a payload the associated leg decrypts and decodes")
    } else {
        None
    }
}

/// The profile flags a phone call that rings the app (`side: far`) cannot honour: its offer faces
/// the app, whose half is the association's, and each acts on a media path of its own, which the
/// associated leg does not have.
pub(super) fn unsupported_profile(profile: &ProfileFlags) -> Option<&'static str> {
    if profile.ws_uri.is_some() {
        Some("a WebSocket takeover needs a media endpoint of its own")
    } else if !profile.rtcp_mux.is_empty() {
        Some("the associated leg multiplexes RTCP on the association (RFC 5761, RFC 8843)")
    } else if profile.fax_passthrough {
        Some("fax passthrough relays a payload the associated leg decrypts and decodes")
    } else {
        None
    }
}

/// Whether media may flow toward the near party and toward the far party, from their negotiated
/// directions: nothing toward a party that declared `sendonly` or `inactive`, nothing from one that
/// declared `recvonly` or `inactive` (RFC 3264 §5.1, §8.4).
pub(super) fn egress_gates(near: sdp::MediaDirection, far: sdp::MediaDirection) -> (bool, bool) {
    let receives = |direction| {
        matches!(
            direction,
            sdp::MediaDirection::SendRecv | sdp::MediaDirection::RecvOnly
        )
    };
    let sends = |direction| {
        matches!(
            direction,
            sdp::MediaDirection::SendRecv | sdp::MediaDirection::SendOnly
        )
    };
    (receives(near) && sends(far), receives(far) && sends(near))
}
