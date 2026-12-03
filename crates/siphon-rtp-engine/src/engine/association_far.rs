//! A phone call that rings the app on the transport of its data-only call (`association` with
//! `side: far` on `offer` and `answer`).
//!
//! The desk is the offerer of the phone call, an ordinary leg (plain, SDES or DTLS, as the existing
//! kinds decide). The app is its **far** leg, and that leg **borrows** the data-only call's endpoint
//! ([`super::Leg`]'s `borrowed`): the app's ICE session and DTLS association are the data-only call's
//! for as long as it lives (RFC 8842 §5.5), and the phone call adds a bundled `m=audio` section to
//! that session by re-offer (RFC 8843 §7, RFC 3264 §8).
//!
//! * `offer` (the desk's SDP) is the **session re-offer** toward the app: the data-only call's own
//!   `m=application` section, unchanged except that its `a=setup` is `actpass`, which RFC 8842 §5.5 requires
//!   of a subsequent offer even when the association is kept (the fingerprint and `a=tls-id` are what
//!   keep it), and the audio section the phone call presents to its far party. The audio section recycles the m-line, and its mid, that an
//!   earlier phone call freed (RFC 3264 §8.2, RFC 8843 §7); with none freed it is appended with a
//!   mid the session does not use. Every live mid is in the one `a=group:BUNDLE` (RFC 8843 §7.1).
//!   Its transport attributes are the data-only call's, identical across the bundle (RFC 8843 §7.3):
//!   the ICE credentials and candidates are kept (no restart), the fingerprint is the engine's, and
//!   the section carries the `a=tls-id` the association has (RFC 8842 §5.2).
//! * `answer` (the app's SDP on the phone call's key) is cut like any session description
//!   ([`crate::sdp::split_session_offer`]): the `m=application` section is validated against the
//!   association (same DTLS identity and the complementary role, RFC 8842 §5.5), the `m=audio` one
//!   completes the phone call, and the answer for the desk is the phone call's. New ICE credentials
//!   in the app's answer (its edge restarted ICE server-side) are adopted for the association
//!   (RFC 8445 §9) and the association is kept.
//!
//! Codecs offered to the app are the desk's, in the desk's order, as the profile's codec directives
//! (`codec-transcode-X`, `codec-offer-X`, ...) change them: the engine adds nothing the controller
//! did not name, so the offer is the same for the same inputs.

use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::{Association, AssociationSide, CmdResult, ProfileFlags};

use crate::sdp;

use super::association::{
    refusal, split_refusal, unsupported_profile, DataOnlyCall, Reservation, ASSOCIATION_LOST,
    AUDIO_REJECTED, DTLS_CHANGED, NOT_FOUND, NO_OFFER_PENDING, SDP_INVALID,
};
use super::local_origin::LocalOrigin;
use super::negotiate::peer_ice_credentials;
use super::{ok_sdp, ClientId, Engine};

/// The points a test parks a ring at: the name of the point, and the (`reached`, `proceed`) pair.
#[cfg(test)]
pub(super) type RingGates = std::sync::Mutex<
    std::collections::HashMap<
        &'static str,
        (
            std::sync::Arc<tokio::sync::Notify>,
            std::sync::Arc<tokio::sync::Notify>,
        ),
    >,
>;

/// What the session re-offer toward the app is written from, settled before anything is built.
struct RingPlan {
    layout: sdp::SessionLayout,
    /// The data-only call's `m=application` section, restated as a subsequent offer.
    application: Vec<String>,
    audio_mid: String,
}

fn mid_line(section: &[String]) -> Option<String> {
    section
        .iter()
        .find_map(|line| line.strip_prefix("a=mid:"))
        .map(|mid| mid.trim().to_string())
        .filter(|mid| !mid.is_empty())
}

/// The refusal of a ring whose data-only call ended while it was being made.
fn ring_lost() -> CmdResult {
    refusal(
        "offer",
        ASSOCIATION_LOST,
        "the data-only call ended while the offer was being made; the phone call was not made",
    )
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The `m=application` section and the section order the next session offer takes: the session
    /// as it stands for a phone call that already rides it, else the data-only call's own section
    /// with the audio line a previous phone call freed (RFC 3264 §8.2) or a new one after it.
    fn ring_plan(
        &self,
        data_only: &DataOnlyCall,
        renews: bool,
    ) -> Result<RingPlan, Box<CmdResult>> {
        const VERB: &str = "offer";
        if data_only.near_dtls.role.is_none() {
            return Err(Box::new(refusal(
                VERB,
                NOT_FOUND,
                "the data-only call has no DTLS association yet",
            )));
        }
        let held = if renews {
            self.associations
                .by_data_only
                .get(&data_only.key)
                .map(|record| (record.application.clone(), Some(record.layout.clone())))
        } else {
            self.associations
                .descriptions
                .get(&data_only.key)
                .map(|section| (section.value().clone(), None))
        };
        let Some((application, kept_layout)) = held.filter(|(section, _)| !section.is_empty())
        else {
            return Err(Box::new(refusal(
                VERB,
                NOT_FOUND,
                "the data-only call has no session description to restate",
            )));
        };
        let Some(application_mid) = mid_line(&application) else {
            return Err(Box::new(refusal(
                VERB,
                super::association::AUDIO_NOT_BUNDLED,
                "the data channel section carries no a=mid, so audio cannot join its bundle \
                 (RFC 8843 §7.1)",
            )));
        };
        // RFC 8842 §5.5: a subsequent offer that keeps the association MUST carry `a=setup:actpass`
        // (with the unchanged fingerprint and the previously assigned `a=tls-id`); the app's answer
        // then keeps the roles by naming the complement of the engine's (`answer_keeps_association`).
        let application = sdp::application_with_setup(&application, "actpass");
        let freed = if renews {
            None
        } else {
            self.associations
                .freed
                .get(&data_only.key)
                .map(|freed| freed.layout.clone())
        };
        let grouped = |mut layout: sdp::SessionLayout| {
            for section in &mut layout.sections {
                section.grouped = true;
            }
            layout
        };
        let layout = match kept_layout.or(freed) {
            Some(layout) => grouped(layout),
            None => {
                let audio_mid = sdp::fresh_audio_mid(Some(&application_mid));
                sdp::SessionLayout {
                    sections: vec![
                        sdp::SessionSection {
                            kind: sdp::SectionKind::Application,
                            mid: Some(application_mid),
                            grouped: true,
                        },
                        sdp::SessionSection {
                            kind: sdp::SectionKind::Audio,
                            mid: Some(audio_mid),
                            grouped: true,
                        },
                    ],
                }
            }
        };
        let Some(audio_mid) = layout
            .sections
            .iter()
            .find(|section| section.kind == sdp::SectionKind::Audio)
            .and_then(|section| section.mid.clone())
        else {
            return Err(Box::new(refusal(
                VERB,
                SDP_INVALID,
                "the session's audio section has no mid",
            )));
        };
        Ok(RingPlan {
            layout,
            application,
            audio_mid,
        })
    }

    /// `offer` with an `association` of `side: far`: the desk's offer, answered with the session
    /// re-offer toward the app (see the module documentation). On a phone call that already rides
    /// the association it is the desk's re-offer of that call (a hold, a resume, a server-side
    /// hang-up with the audio `a=inactive`), presented to the app as the session's next offer
    /// (RFC 3264 §8.4).
    pub(super) async fn offer_ringing(
        &self,
        client: ClientId,
        (call_id, from_tag): (String, String),
        sdp: &str,
        profile: &ProfileFlags,
        association: &Association,
    ) -> CmdResult {
        const VERB: &str = "offer";
        if let Some(reason) = unsupported_profile(profile) {
            return refusal(VERB, "association-profile", reason);
        }
        let data_only = match self.data_only_call_of(VERB, client, association) {
            Ok(data_only) => data_only,
            Err(result) => return *result,
        };
        // One audio section: the phone call carries audio, and the association has one m-line for it.
        let sections = sdp.lines().filter(|line| line.starts_with("m=")).count();
        if sections != 1 || sdp::parse(sdp).is_err() {
            return refusal(
                VERB,
                SDP_INVALID,
                "the desk's offer must be one audio section; a phone call on an association has one \
                 audio m-line",
            );
        }
        let renews = self.rides(&call_id, &data_only.key);
        #[cfg(test)]
        self.ring_pause("before-reserve").await;
        // Reserved first, and the data-only call read after: an ICE restart that completed before the
        // reservation is the session the offer restates, and none can start while it is held
        // (RFC 3264 §4).
        let reserved = match self.reserve_session(
            VERB,
            (&data_only.key, &call_id),
            AssociationSide::Far,
            &sdp::SessionLayout {
                sections: Vec::new(),
            },
        ) {
            Ok(reserved) => reserved,
            Err(refused) => return *refused,
        };
        let data_only = match self.data_only_call_of(VERB, client, association) {
            Ok(data_only) => data_only,
            Err(result) => {
                self.release_ring(&call_id, &data_only.key, reserved);
                return *result;
            }
        };
        let instance = self.call_instance(&data_only.key);
        let plan = match self.ring_plan(&data_only, renews) {
            Ok(plan) => plan,
            Err(result) => {
                self.release_ring(&call_id, &data_only.key, reserved);
                return *result;
            }
        };
        #[cfg(test)]
        self.reservation_pause().await;
        // The data-only call may have ended while the reservation waited: nothing is built on a
        // transport that is gone (its end already took the reservation with it).
        if !self.ring_holds(&data_only.key, instance, (&call_id, renews)) {
            self.release_ring(&call_id, &data_only.key, reserved);
            return ring_lost();
        }

        // The phone call is built from the desk's offer first: it can refuse (a profile it cannot
        // honour, a desk it cannot terminate), and the shared transport must not have moved then.
        let result = if renews {
            self.reoffer(client, &call_id, &from_tag, sdp, profile)
                .await
        } else {
            self.offer_borrowing(
                client,
                call_id.clone(),
                from_tag,
                sdp,
                profile,
                Some(&data_only.borrow(true)),
            )
            .await
        };
        #[cfg(test)]
        self.ring_pause("after-build").await;
        let CmdResult::Ok {
            sdp: Some(presented),
            ..
        } = &result
        else {
            self.release_ring(&call_id, &data_only.key, reserved);
            return result;
        };
        // And again after every await: the build suspends on the datapath, and the data-only call's
        // end in that time ended the reservation and the phone call it could not yet see.
        if !self.ring_holds(&data_only.key, instance, (&call_id, true)) {
            if !renews {
                self.teardown_call(&call_id).await;
            }
            self.release_ring(&call_id, &data_only.key, reserved);
            return ring_lost();
        }
        let Some(session) = self.session_reoffer(&data_only, &plan, presented) else {
            return self.abandon_ring(&call_id, &data_only.key, reserved).await;
        };
        if let Some(mut record) = self.associations.by_data_only.get_mut(&data_only.key) {
            record.layout = plan.layout;
            record.application = plan.application;
            record.audio = session.audio;
            record.pending = true;
        }
        self.associations
            .by_phone
            .insert(call_id, data_only.key.clone());
        self.associations.freed.remove(&data_only.key);
        let offered = ok_sdp(session.text, None);
        // RFC 3264 §8: the next description of the session is one version above this one.
        self.commit_local_description(&data_only.key, &offered);
        offered
    }

    /// Test hook: park the ring at `point` until the test lets it go.
    #[cfg(test)]
    async fn ring_pause(&self, point: &'static str) {
        let gate = self
            .ring_gates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(point);
        if let Some((reached, proceed)) = gate {
            reached.notify_one();
            proceed.notified().await;
        }
    }

    /// Whether the ring still holds the session: the data-only call it read is the one registered,
    /// and its reservation is this phone call's; with `built`, the phone call it made still exists.
    fn ring_holds(&self, data_only: &str, instance: Option<u64>, phone: (&str, bool)) -> bool {
        let (phone, built) = phone;
        instance.is_some()
            && self.call_instance(data_only) == instance
            && (!built || self.calls.contains_key(phone))
            && self
                .associations
                .by_data_only
                .get(data_only)
                .is_some_and(|record| record.phone == phone && record.pending)
    }

    /// Give back a ring's reservation, only while it is still this phone call's.
    fn release_ring(&self, phone: &str, data_only: &str, reserved: Reservation) {
        match reserved {
            Reservation::Fresh => {
                self.associations
                    .by_data_only
                    .remove_if(data_only, |_, record| record.phone == phone);
            }
            Reservation::Renewed => {
                if let Some(mut record) = self.associations.by_data_only.get_mut(data_only) {
                    if record.phone == phone {
                        record.pending = false;
                    }
                }
            }
        }
    }

    /// An offer that cannot be relayed: the phone call made for it goes, and the reservation.
    async fn abandon_ring(
        &self,
        call_id: &str,
        data_only: &str,
        reserved: Reservation,
    ) -> CmdResult {
        if reserved == Reservation::Fresh {
            self.teardown_call(call_id).await;
        }
        self.release_ring(call_id, data_only, reserved);
        refusal(
            "offer",
            SDP_INVALID,
            "the phone call's offer carries no audio section to put in the session",
        )
    }

    /// The session offer toward the app, written from the data-only call's section and the audio
    /// section the phone call presented to its far party.
    fn session_reoffer(
        &self,
        data_only: &DataOnlyCall,
        plan: &RingPlan,
        presented: &str,
    ) -> Option<RingOffer> {
        let (audio, presented_lite) =
            sdp::answered_audio_section(presented, Some(&plan.audio_mid))?;
        // RFC 8843 §7.3: the transport attributes of the bundle are identical across it, and they
        // are the data-only call's.
        let audio = sdp::retransport_audio(&audio, &plan.application);
        let origin =
            LocalOrigin::following(super::association::data_only_origin(self, &data_only.key));
        let lite = data_only.ice.is_some() && self.advertises_lite();
        let text = sdp::session_answer(&sdp::SessionAnswer {
            session_id: origin.session_id(),
            session_version: origin.session_version(),
            advertised: data_only.advertised,
            layout: &plan.layout,
            application: &plan.application,
            audio: &audio,
            lite: lite || (presented_lite && data_only.ice.is_some()),
        });
        Some(RingOffer { text, audio })
    }

    /// `answer` on a phone call that rings the app: the app's answer to the session re-offer.
    pub(super) async fn answer_ringing(
        &self,
        client: ClientId,
        (call_id, from_tag, to_tag): (&str, &str, String),
        sdp: &str,
        profile: &ProfileFlags,
        data_only_key: &str,
    ) -> CmdResult {
        const VERB: &str = "answer";
        // The answer is the app's, the phone call's far party: the desk's tag is the call's.
        if !self
            .owned_call(client, call_id, |call| call.from_tag == from_tag)
            .unwrap_or(false)
        {
            return refusal(
                VERB,
                "association-reoffer-unsupported",
                "a re-offer from the app of a phone call that rings it is the session's: it arrives \
                 on the data-only call",
            );
        }
        let Some(layout) = self
            .associations
            .by_data_only
            .get(data_only_key)
            .filter(|record| record.pending && record.phone == call_id)
            .map(|record| record.layout.clone())
        else {
            return refusal(
                VERB,
                NO_OFFER_PENDING,
                "no session offer toward the app is waiting for this answer",
            );
        };
        let cut = match sdp::split_session_offer(sdp) {
            Ok(cut) => cut,
            Err(error) => return split_refusal(VERB, &error),
        };
        if !cut.layout.same_sections_as(&layout) {
            return refusal(
                VERB,
                SDP_INVALID,
                "the answer's sections are not the offered ones in the offered order (RFC 3264 §6)",
            );
        }
        let Some(data_only_from_tag) = self
            .calls
            .get(data_only_key)
            .map(|call| call.from_tag.clone())
        else {
            return refusal(VERB, NOT_FOUND, "the data-only call is gone");
        };
        let named = Association {
            call_id: data_only_key.to_string(),
            from_tag: data_only_from_tag,
            side: AssociationSide::Far,
        };
        let data_only = match self.data_only_call_of(VERB, client, &named) {
            Ok(data_only) => data_only,
            Err(result) => return *result,
        };
        let application = match sdp::parse_data_only(&cut.application_only) {
            Ok(application) => application,
            Err(error) => return refusal(VERB, SDP_INVALID, &error.to_string()),
        };
        // RFC 8842 §5.5: the association is the one the data-only call runs. A different identity or
        // role would be a new association, which the phone call cannot ride before it has run its own
        // handshake, and which registering would tear the data channels down for.
        if !self.answer_keeps_association(&data_only, &application.info) {
            return refusal(
                VERB,
                DTLS_CHANGED,
                "the app's answer names another DTLS identity or role than the association's \
                 (RFC 8842 §5.5)",
            );
        }
        if cut.audio_disabled {
            // RFC 3264 §6: the app declined the audio. The phone call ends, and its m-line is free
            // for the next one (RFC 3264 §8.2).
            self.teardown_call(call_id).await;
            return refusal(
                VERB,
                AUDIO_REJECTED,
                "the app declined the audio section (port 0, RFC 3264 §6); the phone call ended",
            );
        }
        let audio_mid = layout
            .sections
            .iter()
            .find(|section| section.kind == sdp::SectionKind::Audio)
            .and_then(|section| section.mid.clone());
        // The mid names the section in the app's bundle; the desk's leg is not in one, and its
        // offer carried none (RFC 5888 §4).
        let for_desk: String = cut
            .audio_only
            .split("\r\n")
            .filter(|line| !line.starts_with("a=mid:"))
            .collect::<Vec<_>>()
            .join("\r\n");
        let result = self
            .answer_command(client, call_id, from_tag, to_tag, &for_desk, profile)
            .await;
        if matches!(result, CmdResult::Error { .. }) {
            return result;
        }
        self.adopt_answered_ice(&data_only, &application.info);
        if let Some(mut record) = self.associations.by_data_only.get_mut(data_only_key) {
            if let Some((audio, _)) =
                sdp::answered_audio_section(&cut.audio_only, audio_mid.as_deref())
            {
                // What the app answered is its own side, whether it wrote its direction on the
                // section or on the session; what the engine restates in its answers to the app's
                // re-offers is the engine's, the complement (RFC 3264 §5.1, §6.1).
                let own = sdp::parse(&cut.audio_only)
                    .map(|info| info.direction)
                    .unwrap_or_default();
                record.audio = sdp::with_direction(&audio, own.answered());
            }
            record.pending = false;
        }
        result
    }

    /// Whether the app's `m=application` answer is on the association the data-only call runs: its
    /// fingerprint and `a=tls-id`, and the role complementary to the engine's (RFC 8842 §5.5).
    fn answer_keeps_association(&self, data_only: &DataOnlyCall, info: &sdp::MediaInfo) -> bool {
        let keeps_identity = info.fingerprint.as_ref().is_some_and(|fingerprint| {
            fingerprint
                .hash_function
                .eq_ignore_ascii_case(&data_only.near_dtls.peer_fingerprint.hash_function)
                && fingerprint.bytes == data_only.near_dtls.peer_fingerprint.bytes
        }) && info.tls_id == data_only.near_dtls.peer_tls_id;
        let complements = match data_only.near_dtls.role {
            Some(siphon_rtp_dtls::DtlsRole::Client) => info.setup == Some(sdp::Setup::Passive),
            Some(siphon_rtp_dtls::DtlsRole::Server) => info.setup == Some(sdp::Setup::Active),
            None => false,
        };
        keeps_identity && complements
    }

    /// Adopt the ICE credentials the app answered with when they are not the ones it offered with:
    /// its edge restarted ICE server-side (RFC 8445 §9), and the association is kept. The engine's
    /// own credentials are the ones the session offer carried (the answerer cannot change them), so
    /// only the peer's side of the session moves: the responder or agent is re-armed against it.
    fn adopt_answered_ice(&self, data_only: &DataOnlyCall, info: &sdp::MediaInfo) {
        let Some(answered) = peer_ice_credentials(info) else {
            return;
        };
        let Some(local) = data_only.ice.as_ref() else {
            return;
        };
        let current = self
            .calls
            .get(&data_only.key)
            .and_then(|call| call.near_remote_ice.clone());
        if current.as_ref() == Some(&answered) {
            return;
        }
        tracing::info!(
            target: "siphon_rtp::media",
            call_id = %data_only.key,
            "the app answered with new ICE credentials (RFC 8445 §9): adopted, association kept"
        );
        let arming = super::answer_local::IceArming {
            config: super::data_only::ice_config_of(local),
            peer: Some(&answered),
            remote_candidates: &info.candidates,
            local_candidates: &data_only.local_candidates,
            // RFC 8445 §6.1.1: the engine offered this exchange, so it controls (a lite peer cannot).
            controlling: true,
        };
        self.record_data_only_ice(&data_only.key, &arming);
        if !self.arm_data_only_ice(&data_only.key, data_only.endpoint, arming) {
            tracing::warn!(
                target: "siphon_rtp::media",
                call_id = %data_only.key,
                "no ICE agent could be armed against the app's new credentials"
            );
        }
    }

    /// Remember the `m=application` section of the description a data-only call just returned, which
    /// the session offer of a phone call that rings the app restates (RFC 3264 §8).
    pub(super) fn note_session_description(&self, call_id: &str, description: &str) {
        if let Some(section) = sdp::application_section(description) {
            self.associations
                .descriptions
                .insert(call_id.to_string(), section);
        }
    }
}

/// The session offer toward the app and the audio section it carries.
struct RingOffer {
    text: String,
    audio: Vec<String>,
}
