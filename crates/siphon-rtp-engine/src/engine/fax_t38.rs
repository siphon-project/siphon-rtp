//! The switch to T.38 from the engine's side: `fax_t38_offer` writes the re-INVITE's offer on an
//! armed call, `fax_t38_answer` takes the peer's answer and starts the terminal exactly as the peer's
//! own switch does ([`Engine::fax_switch`]), and `fax_t38_cancel` withdraws the offer after the peer
//! refused it, handing back the call's audio as an offer.
//!
//! An offer changes nothing on the call until it is answered (RFC 3264 §8: the session is the one
//! last agreed until the answer arrives): the audio and an armed sender's CNG go on, and only the
//! image endpoint the offer names is bound. That endpoint has no flow until the answer, so whatever
//! reaches it before is discarded by the datapath.
//!
//! The verbs and the peer's own switch each await (a bind, a pipeline stop), so a call carries a
//! `busy` mark while one of them is between its check and its last write: the others are refused
//! `fax-t38-busy` rather than interleaving with it. An offer belongs to the fax it was made for:
//! `fax_stop` withdraws it. An answer carries nothing that names the offer it answers, so a stale
//! one cannot be told from a current one; the controller never has two offers outstanding, since a
//! re-INVITE is not sent while another is in progress (RFC 3261 §14.1), and a cancel ends the one.

use siphon_rtp_datapath::{AddressFamily, Datapath, Endpoint};
use siphon_rtp_proto::{CmdResult, ProfileFlags};

use crate::sdp::{self, t38, EngineMedia, ImageTransport, ParsedSdp};

use super::local_origin::LocalOrigin;
use super::{ok_empty, ok_sdp, unknown_call, ClientId, Engine, LegBind};

/// An offer of the engine's that is out: its image endpoint (also the call's `near.image`, so the
/// call's teardown frees it) and the fax it was made for.
#[derive(Debug, Clone)]
struct OfferOut {
    endpoint: Endpoint,
    fax_id: String,
}

/// What a single-leg call keeps for the switch the engine offers: its last description with live
/// audio, which a withdrawn offer hands back, the offer still out, and whether a switch is being
/// made.
#[derive(Debug, Clone, Default)]
pub(super) struct T38Offering {
    /// The last description the controller received for the call that carries live audio.
    audio_description: Option<String>,
    offered: Option<OfferOut>,
    busy: bool,
}

impl T38Offering {
    /// Keep `description` as the call's audio, when it has a live `m=audio` stream.
    pub(super) fn note_description(&mut self, description: &str) {
        if has_live_audio(description) {
            self.audio_description = Some(description.to_string());
        }
    }

    /// The peer answered the engine's offer and refused its image stream (port 0): the session
    /// now has that m-line, which every later offer keeps in place at port 0 (RFC 3264 §8).
    fn note_refused_image(&mut self) {
        if let Some(audio) = self.audio_description.as_mut() {
            if !audio.lines().any(|line| line.starts_with("m=image ")) {
                audio.push_str("m=image 0 udptl t38\r\n");
            }
        }
    }
}

/// Whether `description` has an `m=audio` section with a port other than 0.
fn has_live_audio(description: &str) -> bool {
    description.lines().any(|line| {
        line.strip_prefix("m=audio ")
            .and_then(|rest| rest.split(' ').next())
            .is_some_and(|port| port != "0")
    })
}

/// `description`, an answer or an offer the engine gave the caller, restated as an offer of the
/// same audio. A DTLS-SRTP role becomes `actpass`: a later offer states it so even to keep the
/// existing association (RFC 8842 §5.5), its `a=tls-id` and fingerprints unchanged saying it is kept.
fn restate_as_offer(description: &str) -> String {
    let mut text = String::with_capacity(description.len());
    for line in description.split_inclusive('\n') {
        let bare = line.trim_end_matches(['\r', '\n']);
        if bare == "a=setup:active" || bare == "a=setup:passive" {
            text.push_str("a=setup:actpass");
            text.push_str(&line[bare.len()..]);
        } else {
            text.push_str(line);
        }
    }
    text
}

fn refusal(verb: &str, token: &str, detail: &str) -> CmdResult {
    super::error_result(verb, &format!("fax-{token}: {detail}"))
}

/// The address the engine advertises for `endpoint`: the leg's, unless its family differs.
fn advertised_for(endpoint: Endpoint, advertised: std::net::IpAddr) -> std::net::IpAddr {
    if advertised.is_ipv4() == endpoint.local_addr.is_ipv4() {
        advertised
    } else {
        endpoint.local_addr.ip()
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Record the audio description a reply hands the controller on a single-leg call.
    pub(super) fn note_audio_description(&self, call_id: &str, result: &CmdResult) {
        if let CmdResult::Ok {
            sdp: Some(description),
            ..
        } = result
        {
            if let Some(mut call) = self
                .calls
                .get_mut(call_id)
                .filter(|call| call.far.is_none())
            {
                call.fax_t38.note_description(description);
            }
        }
    }

    /// Mark the call busy with a switch, unless another is being made. Whether it was marked.
    pub(super) fn begin_t38_switch(&self, call_id: &str) -> bool {
        self.calls.get_mut(call_id).is_some_and(|mut call| {
            let free = !call.fax_t38.busy;
            call.fax_t38.busy = true;
            free
        })
    }

    /// The switch [`Self::begin_t38_switch`] marked is over.
    pub(super) fn end_t38_switch(&self, call_id: &str) {
        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.fax_t38.busy = false;
        }
    }

    /// Take the engine's offer out of the call, if one is: the caller frees the endpoint returned.
    pub(super) fn withdraw_t38_offer(&self, call_id: &str) -> Option<Endpoint> {
        let mut call = self.calls.get_mut(call_id)?;
        let withdrawn = call.fax_t38.offered.take()?.endpoint;
        if call
            .near
            .image
            .is_some_and(|image| image.id == withdrawn.id)
        {
            call.near.image = None;
        }
        Some(withdrawn)
    }

    /// [`siphon_rtp_proto::Command::FaxT38Offer`].
    pub(super) async fn fax_t38_offer(&self, client: ClientId, call_id: &str) -> CmdResult {
        const VERB: &str = "fax_t38_offer";
        let checked = {
            let Some(mut call) = self.calls.get_mut(call_id) else {
                return unknown_call(call_id);
            };
            if !call.admits(client, call_id) {
                return unknown_call(call_id);
            }
            let Some(arm) = call.fax.as_ref().filter(|arm| !arm.finished()).cloned() else {
                return refusal(
                    VERB,
                    "not-armed",
                    "no fax_receive or fax_send is armed on the call",
                );
            };
            if arm.session.is_some()
                || (call.near.image.is_some() && call.fax_t38.offered.is_none())
            {
                return refusal(VERB, "t38-switched", "the call is on T.38 already");
            }
            if call.fax_t38.busy {
                return refusal(VERB, "t38-busy", "a switch to T.38 is being made; retry");
            }
            if call.fax_t38.offered.is_some() {
                return refusal(
                    VERB,
                    "t38-offer-pending",
                    "a T.38 offer is out; fax_t38_answer or fax_t38_cancel it first",
                );
            }
            let Some(audio) = call.fax_t38.audio_description.clone() else {
                return refusal(
                    VERB,
                    "not-answered",
                    "the call has no audio description yet",
                );
            };
            call.fax_t38.busy = true;
            (call.near, arm, audio, call.local_origin)
        };
        let (near, arm, audio, previous) = checked;
        let result = self
            .offer_t38_endpoint(call_id, near, &arm, &audio, previous)
            .await;
        self.end_t38_switch(call_id);
        result
    }

    /// Bind the offer's image endpoint and write the offer, with the call marked busy.
    async fn offer_t38_endpoint(
        &self,
        call_id: &str,
        near: super::Leg,
        arm: &super::fax_control::FaxArm,
        audio: &str,
        previous: Option<LocalOrigin>,
    ) -> CmdResult {
        const VERB: &str = "fax_t38_offer";
        // The peer's image stream comes from where its audio does, so the endpoint is bound in the
        // audio's family, on its interface.
        let audio_ip = near.rtp.local_addr.ip();
        let bind = LegBind::new(
            (!audio_ip.is_unspecified()).then_some(audio_ip),
            Some(near.advertised_ip),
        );
        let endpoint = match self
            .alloc_endpoints(1, AddressFamily::of(audio_ip), bind)
            .await
            .and_then(|mut bound| {
                bound
                    .pop()
                    .ok_or_else(|| "no image endpoint was bound".to_string())
            }) {
            Ok(endpoint) => endpoint,
            Err(reason) => return super::error_result(VERB, &format!("fax-switch: {reason}")),
        };
        let advertised_ip = advertised_for(endpoint, near.advertised_ip);
        let engine = EngineMedia {
            rtp: endpoint.local_addr,
            rtcp: None,
            advertised_ip,
        };
        let origin = LocalOrigin::following(previous);
        let offer = origin.apply(&t38::offer(audio, engine, arm.max_rate_bps), advertised_ip);
        // The bind awaited: the fax must still be the one armed (a `fax_stop` or a delete may have
        // got in). The offer's origin is the call's at once, so whatever description comes next
        // follows it.
        let taken = self.calls.get_mut(call_id).is_some_and(|mut call| {
            let current = call.fax.as_ref().is_some_and(|current| {
                current.fax_id == arm.fax_id && current.session.is_none() && !current.finished()
            });
            if current {
                call.fax_t38.offered = Some(OfferOut {
                    endpoint,
                    fax_id: arm.fax_id.clone(),
                });
                call.near.image = Some(endpoint);
                call.local_origin = Some(origin);
            }
            current
        });
        if !taken {
            self.release_endpoint(endpoint.id).await;
            return refusal(
                VERB,
                "not-armed",
                "the fax was stopped or the call ended while the offer was being made",
            );
        }
        tracing::info!(target: "siphon_rtp::fax", %call_id, fax_id = %arm.fax_id, image = %endpoint.local_addr, "offered T.38");
        ok_sdp(offer, None)
    }

    /// [`siphon_rtp_proto::Command::FaxT38Answer`].
    pub(super) async fn fax_t38_answer(
        &self,
        client: ClientId,
        call_id: &str,
        answer: &str,
        profile: &ProfileFlags,
    ) -> CmdResult {
        const VERB: &str = "fax_t38_answer";
        let Some((owner, latch_off, arm, offered)) = self.owned_call(client, call_id, |call| {
            (
                call.owner,
                call.latch_off,
                call.fax.as_ref().filter(|arm| !arm.finished()).cloned(),
                call.fax_t38.offered.clone(),
            )
        }) else {
            return unknown_call(call_id);
        };
        let Some((offered, arm)) = offered
            .zip(arm)
            .filter(|(offered, arm)| offered.fax_id == arm.fax_id)
        else {
            return refusal(VERB, "t38-no-offer", "no T.38 offer of the engine's is out");
        };
        let endpoint = offered.endpoint;
        // The answer keeps the offer's m-lines (RFC 3264 §6): the audio at port 0, and the image
        // stream accepted with a port, or refused at port 0.
        let image = match sdp::parse_session(answer) {
            Ok(ParsedSdp::ImageOnly(image)) => Some(image),
            Ok(ParsedSdp::Audio(info)) if info.remote_rtp.port() == 0 => info.image,
            _ => None,
        }
        .filter(|image| image.remote.port() != 0 && image.transport == ImageTransport::Udptl);
        let Some(image) = image else {
            if answer.lines().any(|line| line.starts_with("m=image 0 ")) {
                if let Some(mut call) = self.calls.get_mut(call_id) {
                    call.fax_t38.note_refused_image();
                }
            }
            return refusal(
                VERB,
                "t38-no-image",
                "the answer accepts no m=image udptl t38 stream",
            );
        };
        if image.remote.is_ipv4() != endpoint.local_addr.is_ipv4() {
            return refusal(
                VERB,
                "t38-unsupported",
                "the answer puts the image stream in another address family than the offer",
            );
        }
        let negotiation = match t38::accept_answer(answer, arm.max_rate_bps) {
            Ok(negotiation) => negotiation,
            Err(error) => return refusal(VERB, "t38-unsupported", &error.to_string()),
        };
        // Claim the offer before the switch awaits, marking the call busy: a cancel or a second
        // answer meanwhile is refused rather than freeing the endpoint under the switch. The
        // endpoint stays the call's `near.image`, so a teardown meanwhile frees it.
        let claimed = self.calls.get_mut(call_id).map(|mut call| {
            if call.fax_t38.busy {
                return Err("t38-busy");
            }
            let current = call
                .fax_t38
                .offered
                .as_ref()
                .is_some_and(|out| out.endpoint.id == endpoint.id && out.fax_id == arm.fax_id);
            if !current {
                return Err("t38-no-offer");
            }
            call.fax_t38.offered = None;
            call.fax_t38.busy = true;
            Ok(())
        });
        match claimed {
            Some(Ok(())) => {}
            Some(Err(token)) => {
                return refusal(
                    VERB,
                    token,
                    "the offer changed while the answer was checked",
                )
            }
            None => return unknown_call(call_id),
        }
        let engaged = self
            .engage_fax_session(super::fax_control::FaxSession {
                verb: VERB,
                call_id,
                owner,
                arm: &arm,
                endpoint,
                remote: image.remote,
                negotiation,
                profile,
                asymmetric: latch_off.near,
            })
            .await;
        // Free the endpoint of a failed switch only while the call still holds it: a teardown that
        // ran meanwhile has freed it already.
        let held = self.calls.get_mut(call_id).is_some_and(|mut call| {
            call.fax_t38.busy = false;
            let held =
                engaged.is_err() && call.near.image.is_some_and(|image| image.id == endpoint.id);
            if held {
                call.near.image = None;
            }
            held
        });
        match engaged {
            Ok(()) => ok_empty(),
            Err(result) => {
                if held {
                    self.release_endpoint(endpoint.id).await;
                }
                *result
            }
        }
    }

    /// [`siphon_rtp_proto::Command::FaxT38Cancel`].
    pub(super) async fn fax_t38_cancel(&self, client: ClientId, call_id: &str) -> CmdResult {
        const VERB: &str = "fax_t38_cancel";
        let (withdrawn, description) = {
            let Some(mut call) = self.calls.get_mut(call_id) else {
                return unknown_call(call_id);
            };
            if !call.admits(client, call_id) {
                return unknown_call(call_id);
            }
            if call.fax_t38.busy {
                return refusal(VERB, "t38-busy", "a switch to T.38 is being made; retry");
            }
            if call.near.image.is_some() && call.fax_t38.offered.is_none() {
                return refusal(VERB, "t38-switched", "the call is on T.38");
            }
            let Some(audio) = call.fax_t38.audio_description.clone() else {
                return refusal(
                    VERB,
                    "not-answered",
                    "the call has no audio description yet",
                );
            };
            let withdrawn = call.fax_t38.offered.take().map(|out| out.endpoint);
            if withdrawn.is_some() {
                call.near.image = None;
            }
            // The description's origin is the call's at once, so whatever comes next follows it.
            let origin = LocalOrigin::following(call.local_origin);
            call.local_origin = Some(origin);
            let advertised = call.near.advertised_ip;
            (
                withdrawn,
                origin.apply(&restate_as_offer(&audio), advertised),
            )
        };
        if let Some(endpoint) = withdrawn {
            self.release_endpoint(endpoint.id).await;
            tracing::info!(target: "siphon_rtp::fax", %call_id, "withdrew the T.38 offer");
        }
        ok_sdp(description, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_description_with_live_audio_is_kept() {
        let mut offering = T38Offering::default();
        offering.note_description("v=0\r\nm=audio 0 RTP/AVP 0\r\nm=image 4000 udptl t38\r\n");
        assert!(offering.audio_description.is_none());
        offering.note_description("v=0\r\nm=audio 30000 RTP/AVP 0\r\n");
        assert_eq!(
            offering.audio_description.as_deref(),
            Some("v=0\r\nm=audio 30000 RTP/AVP 0\r\n")
        );
        offering.note_description("v=0\r\nm=audio 0 RTP/AVP 0\r\nm=image 4000 udptl t38\r\n");
        assert_eq!(
            offering.audio_description.as_deref(),
            Some("v=0\r\nm=audio 30000 RTP/AVP 0\r\n"),
            "a T.38 description leaves the audio one in place"
        );
    }

    #[test]
    fn a_restated_offer_puts_a_dtls_role_back_to_actpass_and_changes_nothing_else() {
        let answer =
            "v=0\r\nm=audio 30000 UDP/TLS/RTP/SAVP 0\r\na=setup:active\r\na=tls-id:abc\r\n";
        assert_eq!(
            restate_as_offer(answer),
            "v=0\r\nm=audio 30000 UDP/TLS/RTP/SAVP 0\r\na=setup:actpass\r\na=tls-id:abc\r\n"
        );
        assert_eq!(
            restate_as_offer("m=audio 1 RTP/AVP 0\na=setup:passive\n"),
            "m=audio 1 RTP/AVP 0\na=setup:actpass\n"
        );
        let plain = "v=0\r\nm=audio 30000 RTP/AVP 0\r\na=sendrecv\r\n";
        assert_eq!(restate_as_offer(plain), plain);
    }
}
