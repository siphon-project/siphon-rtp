//! The steps of `answer` that sit after the pipeline is chosen: the streams beside the audio, the
//! pipeline resolution, and the reply.

use siphon_rtp_codec::factory::CodecSpec;
use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::{CmdResult, ProfileFlags};
use siphon_rtp_srtp::sdes::CryptoAttribute;

use crate::engine::install::{AnswerText, AnswerWiring, AnsweredText};
use crate::engine::negotiate::{
    resolve_pipeline, resolve_pipeline_kind, settle_secure_offerer, NearDtlsAnswer,
};
use crate::engine::promote::secure_release::HeldAnswer;
use crate::engine::{Engine, Leg, PipelineKind};
use crate::sdp;

use super::{lead_with_codec, log_answer_applied, negotiated_near_codec, ReversedAnswer};

/// What an applied answer still needs to settle, log and present.
pub(super) struct AnswerFinish<'a> {
    pub(super) call_id: &'a str,
    pub(super) to_tag: &'a str,
    pub(super) sdp: &'a str,
    pub(super) profile: &'a ProfileFlags,
    pub(super) reversed: Option<&'a ReversedAnswer>,
    pub(super) near: &'a Leg,
    pub(super) info: &'a sdp::MediaInfo,
    pub(super) near_codec: Option<&'a CodecSpec>,
    pub(super) pipeline: PipelineKind,
    pub(super) pinned: Option<crate::engine::record_call::PinnedRecordings>,
}

/// What [`Engine::install_answer_streams`] brought up beside the audio.
pub(super) struct AnsweredStreams {
    pub(super) text: AnsweredText,
    /// B's signalled UDPTL address, when a T.38 stream was relayed. `None` otherwise.
    pub(super) far_image_remote: Option<std::net::SocketAddr>,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The streams beside the audio, installed after its pipeline: the text stream, the T.38 fax
    /// relay and the MCPTT floor stream. `reply` is the answer SDP the controller sent and whether
    /// it is the reversed answer (A answering B's re-offer).
    pub(super) fn install_answer_streams(
        &self,
        wiring: &AnswerWiring<'_>,
        reply: (&str, bool),
        text: &AnswerText<'_>,
        secure_text_events_sink: Option<flume::Sender<siphon_rtp_proto::Event>>,
    ) -> Result<AnsweredStreams, Box<CmdResult>> {
        let text_installed = self.install_answer_text(text, secure_text_events_sink)?;

        // The T.38 fax relay, if both legs anchored one and B accepted it. It is installed after the
        // audio/text wiring and independently of it: a fax stream is its own inbound surface with its
        // own gate and latch, and a failure to bring it up must not fail the call's audio.
        let far_image_remote = self.install_answer_image(
            text.call_id,
            text.profile,
            text.latch_off,
            text.info,
            &text.near,
            &text.far,
            text.offer_received_from,
        );

        // The MCPTT floor stream is terminated on both parties' endpoints.
        self.install_answer_floor(wiring, reply.0, reply.1);
        Ok(AnsweredStreams {
            text: text_installed,
            far_image_remote,
        })
    }

    /// The end of an applied answer: the pinned recordings settled, the answer logged, and the video
    /// stream (see `call_video`) settled, installed and presented, then the reply to the controller.
    pub(super) async fn finish_answer(
        &self,
        finish: AnswerFinish<'_>,
        (presented, answer_to_tag): (String, String),
    ) -> CmdResult {
        let AnswerFinish {
            call_id,
            to_tag,
            sdp,
            profile,
            reversed,
            near,
            info,
            near_codec,
            pipeline,
            pinned,
        } = finish;
        if let Err(reason) = self.settle_answered_media(call_id, pinned, profile).await {
            // A relay that cannot carry the two numberings must not forward the call on one.
            tracing::error!(
                target: "siphon_rtp::media",
                call_id,
                reason,
                "answer applied but its payload-type translation could not be installed"
            );
            return CmdResult::Error {
                reason: format!("answer: payload-type-map-unavailable: {reason}"),
            };
        }
        log_answer_applied(call_id, to_tag, reversed, near, info, near_codec, pipeline);
        self.video_reply(
            call_id,
            (sdp, profile, reversed.is_some()),
            (presented, answer_to_tag),
        )
        .await
    }

    /// How this call's media is carried (an SRTP bridge for a secure leg, the userspace media slow
    /// path for transcode or record, or the in-datapath plain relay), resolved before the SDP is
    /// presented because a transcoding call presents each party only its own codec; and, where a
    /// pipeline carries a secure offerer's keying, that offerer's settled DTLS answer (see
    /// `settle_secure_offerer`).
    pub(super) async fn resolve_answer_pipeline(
        &self,
        call_id: &str,
        near_codec: Option<&CodecSpec>,
        (info, profile, reversed): (&sdp::MediaInfo, &ProfileFlags, bool),
        (far_local_crypto, near_local_crypto, far_dtls): (
            Option<CryptoAttribute>,
            Option<CryptoAttribute>,
            bool,
        ),
        near_dtls: Option<&crate::engine::NearDtls>,
    ) -> Result<(PipelineKind, Option<NearDtlsAnswer>), Box<CmdResult>> {
        let resolved = resolve_pipeline_kind(
            near_codec,
            info,
            profile,
            far_local_crypto,
            near_local_crypto,
            far_dtls,
            near_dtls.is_some(),
        );
        // B answering the engine's DTLS offer must pick the role; B's own re-offer may leave it open.
        if !reversed && far_dtls {
            refuse_roleless_dtls_answer("the callee's answer", info.setup)?;
        }
        refuse_unmuxed_dtls_answer(resolved, info)?;
        // A call on a data-only association runs its media in an actor, never in a crypto bridge
        // (below): the kind an answer resolves to is compared with the live one as that actor's.
        let riding = self.associations.by_phone.contains_key(call_id);
        let resolved = if riding {
            on_association(resolved)
        } else {
            resolved
        };
        // Ahead of everything this answer would change: the reversed exchange refused already, before
        // it wrote A's answer (`refuse_reversed_switch`).
        if !reversed {
            // A call held for a split is on its twin by the hold, not by a choice the answer is
            // making: the answer keeps it there (`settle_held_pipeline`) and the release returns it.
            let current = self
                .calls
                .get(call_id)
                .filter(|call| call.secure_hold.is_none())
                .map(|call| call.pipeline);
            refuse_transcrypt_switch(current, resolved)?;
        }
        let pipeline = resolve_pipeline(
            near_codec,
            info,
            profile,
            far_local_crypto,
            near_local_crypto,
            far_dtls,
            near_dtls.is_some(),
        )
        .map_err(|reason| {
            Box::new(CmdResult::Error {
                reason: format!("answer: {reason}"),
            })
        })?;
        // A call held for a split stays on the actor's kind (promote/secure_hold.rs).
        // Boxed: its future holds a whole release and this sits inside the answer's.
        let held = Box::pin(self.settle_held_pipeline(
            call_id,
            pipeline,
            (
                info.fingerprint.as_ref(),
                near_dtls.map(|keying| &keying.peer_fingerprint),
            ),
        ))
        .await;
        if matches!(held, HeldAnswer::SplitRefusesRekey(_)) {
            // RFC 5764 / RFC 8842 §3.1: the new association would key a leg the actor does not have.
            let reason = if self.has_actor_takeover(call_id) {
                "answer: ws-takeover-renegotiation: a DTLS re-handshake cannot be followed while a \
                 WebSocket takeover holds the call (the parties stay isolated); send \
                 detach_ws_bridge first"
            } else {
                "answer: ws-split-renegotiation: a DTLS re-handshake cannot be followed \
                 while a split holds the call (the parties stay isolated); send \
                 detach_ws_split first"
            };
            return Err(Box::new(CmdResult::Error {
                reason: reason.to_string(),
            }));
        }
        if matches!(held, HeldAnswer::ReleaseInFlight(_)) {
            return Err(Box::new(CmdResult::Error {
                reason:
                    "answer: secure-release-in-progress: the held call is being handed back to \
                         its bridge; send the answer again once that has finished"
                        .to_string(),
            }));
        }
        if matches!(held, HeldAnswer::ReleaseFailed(_)) {
            return Err(Box::new(CmdResult::Error {
                reason: "answer: secure-release-failed: the held call could not be handed back to \
                         its bridge for the new association, so the new association was not \
                         installed; retry, or detach first"
                    .to_string(),
            }));
        }
        if matches!(held, HeldAnswer::SwitchRefused(_)) {
            return Err(Box::new(CmdResult::Error {
                reason: "answer: secure-transcrypt-renegotiation-unsupported: a new DTLS \
                         association together with the transcode twin would replace the SDES \
                         party's leg of a held call; answer them separately"
                    .to_string(),
            }));
        }
        let pipeline = held.pipeline();
        // A call whose near leg rides a data-only association runs its media in an actor: the
        // association's media is handed to one owner, which holds the key (`super::association`),
        // and a crypto bridge would register an association of its own on the shared endpoint.
        let pipeline = if riding {
            on_association(pipeline)
        } else {
            pipeline
        };
        // A split on a call that was plain when it began cannot go back to a crypto bridge because
        // the re-offer made a leg secure: the bridge would relay one party to the other.
        let pipeline = self.keep_split_on_actor(call_id, pipeline);
        let settled = settle_secure_offerer(
            pipeline,
            (near_local_crypto.is_some(), near_dtls),
            far_dtls || far_local_crypto.is_some(),
            (reversed, profile, self.engine_fingerprint()),
        )?;
        Ok((pipeline, settled))
    }
}

/// The pipeline kind a call on a data-only association runs for `kind`: the association's media is
/// handed to one owner, which holds the key (`super::association`), and a crypto bridge would
/// register an association of its own on the shared endpoint, so every DTLS kind that could be a
/// bridge is its media-actor twin.
fn on_association(kind: PipelineKind) -> PipelineKind {
    match kind {
        PipelineKind::DtlsOfferer => PipelineKind::DtlsOffererMedia,
        PipelineKind::DtlsOffererTranscrypt => PipelineKind::DtlsOffererTranscryptMedia,
        PipelineKind::Dtls => PipelineKind::DtlsMedia,
        PipelineKind::DtlsTranscrypt => PipelineKind::DtlsTranscryptMedia,
        PipelineKind::DtlsBoth => PipelineKind::DtlsBothMedia,
        other => other,
    }
}

/// Refuse a DTLS-SRTP answer that picks no role. The engine offers `actpass` (or a role a `dtls`
/// directive chose), and the answerer MUST answer `active` or `passive` (RFC 5763 §5, RFC 8842
/// §5.3): an `actpass` or `holdconn` answer leaves no side to start the handshake, so the leg would
/// never key and a call gated on its keys would stay muted behind an `ok`. An answer without
/// `a=setup` takes the RFC 4145 §4.1 default and is not refused here.
fn refuse_roleless_dtls_answer(
    whose: &str,
    setup: Option<sdp::Setup>,
) -> Result<(), Box<CmdResult>> {
    if matches!(setup, Some(sdp::Setup::Actpass | sdp::Setup::Holdconn)) {
        let setup = if setup == Some(sdp::Setup::Actpass) {
            "actpass"
        } else {
            "holdconn"
        };
        return Err(Box::new(CmdResult::Error {
            reason: format!(
                "answer: secure-answer-unkeyable: {whose} on a DTLS-SRTP leg carries \
                 a=setup:{setup}, which picks no DTLS role; the answerer must answer \
                 a=setup:active or a=setup:passive (RFC 5763 §5, RFC 8842 §5.3)"
            ),
        }));
    }
    Ok(())
}

/// The fingerprint of a terminated DTLS caller's answer to a re-offer from the callee, or the
/// refusal, before anything on the call changes. The answer must name the certificate the handshake
/// verifies (RFC 5763 §5), pick a role ([`refuse_roleless_dtls_answer`]) and multiplex RTCP: A's
/// DTLS-SRTP leg runs one association on its RTP port (RFC 5764 §3), so A's RTCP on a port of its
/// own would have no keying (RFC 5761 §5.1.1).
pub(super) fn keyable_caller_answer(
    answered: &sdp::MediaInfo,
) -> Result<sdp::Fingerprint, Box<CmdResult>> {
    let Some(fingerprint) = answered.fingerprint.clone() else {
        return Err(Box::new(crate::engine::error_result(
            "answer",
            &"the caller's answer to a re-offer on its DTLS-SRTP leg carries no a=fingerprint",
        )));
    };
    refuse_roleless_dtls_answer("the caller's answer to a re-offer", answered.setup)?;
    if !answered.rtcp_mux {
        return Err(Box::new(CmdResult::Error {
            reason: "answer: secure-answerer-unsupported: the caller's answer to a re-offer on its \
                     DTLS-SRTP leg does not multiplex RTCP, which needs a DTLS association per port \
                     (RFC 5764 §3); answer a=rtcp-mux"
                .to_string(),
        }));
    }
    Ok(fingerprint)
}

/// Refuse a DTLS-SRTP callee that does not multiplex RTCP on a call whose caller is SDES- or
/// DTLS-keyed. B was offered `a=rtcp-mux` (a secure caller's own RTCP layout never decides B's), and
/// DTLS-SRTP runs one association on the RTP port (RFC 5764 §3): the callee's RTCP on a port of its
/// own would have no keying and no bridge, so the answer is refused rather than left with an RTCP
/// flow that never works (RFC 5761 §5.1.1: without mux the offerer would have to use separate ports).
fn refuse_unmuxed_dtls_answer(
    resolved: PipelineKind,
    info: &sdp::MediaInfo,
) -> Result<(), Box<CmdResult>> {
    if matches!(
        resolved,
        PipelineKind::DtlsTranscrypt
            | PipelineKind::DtlsTranscryptMedia
            | PipelineKind::DtlsBothMedia
            | PipelineKind::DtlsBoth
    ) && !info.rtcp_mux
    {
        return Err(Box::new(CmdResult::Error {
            reason:
                "answer: secure-answerer-unsupported: a DTLS-SRTP callee that does not multiplex \
                     RTCP needs a DTLS association per port (RFC 5764 §3); answer a=rtcp-mux"
                    .to_string(),
        }));
    }
    Ok(())
}

/// Refuse an answer that would move a live DTLS-to-SDES transcrypt between its crypto
/// bridge and its transcode twin (secure-transcrypt-renegotiation-unsupported), or a live call with
/// DTLS on both legs between `DtlsBoth` and `DtlsBothMedia`
/// (secure-dtls-both-renegotiation-unsupported). The kept
/// association's flows either relay or feed an actor, and the callee's SDES leg lives in the bridge
/// or in the actor accordingly; moving both together is not carried. A pure comparison of the live
/// kind with the one the answer resolves to, so it can run ahead of every side effect of the answer
/// (ICE, the call record) and leave the call as it was.
fn refuse_transcrypt_switch(
    current: Option<PipelineKind>,
    resolved: PipelineKind,
) -> Result<(), Box<CmdResult>> {
    use PipelineKind::{
        DtlsOffererTranscrypt, DtlsOffererTranscryptMedia, DtlsTranscrypt, DtlsTranscryptMedia,
    };
    // The callee's SDES leg of one family and the caller's of the other live in the bridge or in the
    // actor alike, so the two families are checked the same way.
    if matches!(
        (current, resolved),
        (Some(DtlsOffererTranscrypt), DtlsOffererTranscryptMedia)
            | (Some(DtlsOffererTranscryptMedia), DtlsOffererTranscrypt)
            | (Some(DtlsTranscrypt), DtlsTranscryptMedia)
            | (Some(DtlsTranscryptMedia), DtlsTranscrypt)
    ) {
        return Err(Box::new(CmdResult::Error {
            reason: "answer: secure-transcrypt-renegotiation-unsupported: the answer would move a \
                     live DTLS-to-SDES transcrypt between the crypto bridge and the \
                     media pipeline"
                .to_string(),
        }));
    }
    // Two DTLS associations: on the bridge each flow holds its own association's key and relays it,
    // on the twin each association keys the media actor (and its retained copy is the actor's). A
    // kept association never runs a new handshake (RFC 8842 §5.5), so moving it between the two would
    // leave the new owner without a key the peer has no reason to produce again.
    if matches!(
        (current, resolved),
        (Some(PipelineKind::DtlsBoth), PipelineKind::DtlsBothMedia)
            | (Some(PipelineKind::DtlsBothMedia), PipelineKind::DtlsBoth)
    ) {
        return Err(Box::new(CmdResult::Error {
            reason: "answer: secure-dtls-both-renegotiation-unsupported: the answer would move a                      live call with a DTLS-SRTP association on each leg between the crypto bridge                      and the media pipeline"
                .to_string(),
        }));
    }
    Ok(())
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// A re-offer from the far party being answered by A: each party stays on the codec it
    /// negotiated. On a relay both share one, and it is the one A's answer selected from B's list
    /// (RFC 3264 §6.1); on a transcode A was shown only its own codec, so B's is the one B already
    /// had. Leading B's list with it lets the codec machinery read it as B's primary, so the pipeline
    /// decision does not move on a renegotiation that changes no codec.
    pub(super) fn lead_far_reoffer(
        &self,
        call_id: &str,
        answered: &sdp::MediaInfo,
        far: &mut sdp::MediaInfo,
    ) {
        let Some((transcoding, stored)) = self.calls.get(call_id).map(|call| {
            (
                // A relay promoted to userspace keeps `Media` on the call but transcodes nothing.
                call.pipeline.is_transcode() && call.relay_flows.is_empty(),
                call.far_codec.clone(),
            )
        }) else {
            return;
        };
        let far_codec = match answered.primary_codec() {
            Some(selected)
                if !transcoding
                    && far.audio_codecs().iter().any(|offered| {
                        crate::engine::negotiate::same_codec(offered, &selected)
                    }) =>
            {
                Some(selected)
            }
            _ => stored,
        };
        if let Some(far_codec) = far_codec.as_ref() {
            lead_with_codec(far, far_codec);
        }
    }

    /// [`refuse_transcrypt_switch`] for A's answer to B's re-offer, predicted from what the answer
    /// would settle (A's codec as `negotiated_near_codec` would pick it from A's answered list), before
    /// that answer is written to the call.
    pub(super) fn refuse_reversed_switch(
        &self,
        call_id: &str,
        answered: &sdp::MediaInfo,
        far: &sdp::MediaInfo,
        profile: &ProfileFlags,
    ) -> Result<(), Box<CmdResult>> {
        let Some(call) = self.calls.get(call_id) else {
            return Ok(());
        };
        if let Some(reason) =
            super::super::reoffer::near_answer_keying_refusal(call.near_local_crypto, answered)
        {
            return Err(Box::new(CmdResult::Error {
                reason: format!("answer: {reason}"),
            }));
        }
        let answered_codecs = answered.audio_codecs();
        let offered = if answered_codecs.is_empty() {
            call.near_offered_codecs.clone()
        } else {
            answered_codecs
        };
        // A codec the answer cannot settle is refused later, with its own reason.
        let Ok(near_codec) = negotiated_near_codec(
            &offered,
            call.near_codec.clone(),
            far.primary_codec().as_ref(),
            call.near_codec_withheld,
        ) else {
            return Ok(());
        };
        let resolved = resolve_pipeline_kind(
            near_codec.as_ref(),
            far,
            profile,
            call.far_local_crypto,
            call.near_local_crypto,
            call.far_dtls,
            call.near_dtls.is_some(),
        );
        // Held for a split, the call is on its twin by the hold (see the forward exchange).
        let current = call.secure_hold.is_none().then_some(call.pipeline);
        refuse_transcrypt_switch(current, resolved)
    }
}
