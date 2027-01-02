//! The `answer` verb: record B's SDP, install the relay or media pipeline, and present the near
//! leg.

use siphon_rtp_codec::factory::{CodecSpec, OPUS_MAX_PTIME_MS};
use siphon_rtp_datapath::{Datapath, EndpointId, ForwardRule, LatchPolicy, SourceFilter};
use siphon_rtp_dtls::DtlsRole;
use siphon_rtp_proto::{CmdResult, ProfileFlags};
use siphon_rtp_srtp::sdes::CryptoAttribute;

use crate::ice::IceCredentials;
use crate::sdp::{self, IceRewrite, SecurityAdvertisement, TextRewrite};

use super::install::{AnswerIce, AnswerText, AnswerWiring, AnsweredText};
use super::negotiate::{
    answer_gate_addresses, answered_ice, cannot_bridge, describe_codec, far_received_from_hint,
    far_security, near_security, peer_ice_credentials, present_leg_in_receiver_numbers, same_codec,
    setup_for_role, CodecPresentation, LegPresentation, NearDtlsAnswer,
};
use super::payload_type_map::{settle_answer_numbers, PayloadTypeChanges, PayloadTypeMap};
use super::takeover::AnswerTakeover;

mod steps;
use super::Leg;
use super::{error_result, unknown_call, ClientId, Engine, Party, PipelineKind, PromotionReason};
use steps::{AnswerFinish, AnsweredStreams};

/// A's answer to a re-offer from B, as [`Engine::answer`] carries it: the far party's SDP (B's
/// re-offer) drives the media wiring as B's answer usually does, A's answer SDP is what gets
/// presented to B, and this is what else the answer needs from A's side.
struct ReversedAnswer {
    /// Whether A's answer carries an `m=text` section at all.
    carries_text: bool,
    /// Whether A's answer kept the text stream (a non-zero `m=text` port).
    near_accepted_text: bool,
    /// The engine's text key toward A, which A was shown when B's re-offer was presented to it and
    /// has now answered against — reused, never re-minted (RFC 4568).
    near_text_local_crypto: Option<CryptoAttribute>,
    /// The engine's DTLS role on the far leg, kept unless B's re-offer forces the other one.
    far_dtls_role: Option<DtlsRole>,
    /// Whether A's answer carries `a=rtcp-mux`. The SDP presented to B is rewritten from A's answer,
    /// not from B's re-offer, so this is what its `a=rtcp-mux` line starts from.
    near_rtcp_mux: bool,
}

/// Move `codec` to the head of `info`'s format list, so the codec machinery reads it as the
/// stream's primary codec. A no-op when `info` does not list it.
fn lead_with_codec(info: &mut sdp::MediaInfo, codec: &CodecSpec) {
    let Some(payload_type) = info
        .audio_codecs()
        .iter()
        .find(|offered| same_codec(offered, codec))
        .map(|offered| offered.payload_type)
    else {
        return;
    };
    if let Some(index) = info
        .payload_types
        .iter()
        .position(|&listed| listed == payload_type)
    {
        let payload_type = info.payload_types.remove(index);
        info.payload_types.insert(0, payload_type);
    }
}

/// The exchange an answer completes, as [`Engine::answer`] resolves it before wiring anything.
struct AnswerExchange {
    /// The answer's own `to_tag`, echoed back as given.
    answer_to_tag: String,
    /// The dialog's A tag, whichever party is answering.
    dialog_from_tag: String,
    /// The dialog's B tag, whichever party is answering.
    to_tag: String,
    /// The far party's SDP: B's answer, or B's re-offer when A is answering it.
    info: sdp::MediaInfo,
    /// Set when A is answering a re-offer from B.
    reversed: Option<ReversedAnswer>,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Resolve which exchange an answer completes and the far party's SDP it wires from, recording
    /// A's answer on A's leg when A is answering a re-offer from B.
    fn resolve_answer_exchange(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        to_tag: String,
        sdp: &str,
        profile: &ProfileFlags,
    ) -> Result<AnswerExchange, Box<CmdResult>> {
        // Which exchange this answer completes. Usually B answering an offer or re-offer from A, with
        // the tags as the call has them. The other is A answering a re-offer from B, which arrives with
        // the dialog's tags reversed (`from_tag` is B's, `to_tag` is A's) and is accepted only while a
        // re-offer from B is outstanding, so a stray reversed answer cannot rewrite a live call. Only
        // the owning client may answer (A3 — docs/security-and-nat.md §5); to anyone else the call is
        // unknown.
        let far_reoffer_sdp = match self.calls.get(call_id) {
            Some(call) if call.admits(client, call_id) => {
                if call.from_tag == from_tag {
                    None
                } else if call.to_tag.as_deref() == Some(from_tag) && call.from_tag == to_tag {
                    let Some(far_reoffer_sdp) = call.pending_far_reoffer.clone() else {
                        return Err(Box::new(CmdResult::Error {
                            reason:
                                "answer carries the dialog's tags reversed but no re-offer from \
                                     the far party is outstanding"
                                    .to_string(),
                        }));
                    };
                    Some(far_reoffer_sdp)
                } else {
                    return Err(Box::new(CmdResult::Error {
                        reason: "from_tag mismatch on answer".to_string(),
                    }));
                }
            }
            _ => return Err(Box::new(unknown_call(call_id))),
        };
        // The answer's own `to_tag`, echoed back as given; from here on `from_tag`/`to_tag` are the
        // dialog's (A's and B's) whichever party is answering.
        let answer_to_tag = to_tag;
        let dialog_from_tag = if far_reoffer_sdp.is_some() {
            answer_to_tag.clone()
        } else {
            from_tag.to_string()
        };
        let to_tag = if far_reoffer_sdp.is_some() {
            from_tag.to_string()
        } else {
            answer_to_tag.clone()
        };

        let answered = match sdp::parse(sdp) {
            Ok(info) => info,
            Err(error) => {
                return Err(Box::new(CmdResult::Error {
                    reason: format!("answer SDP parse failed: {error}"),
                }))
            }
        };
        // `info` is the **far** party's SDP for the rest of this function, whichever way round the
        // exchange ran: B's answer usually, B's re-offer when A is answering it. Everything below that
        // wires the media path reads B's side from `info` and A's side from the call.
        let (info, reversed) = match far_reoffer_sdp {
            None => (answered, None),
            Some(far_reoffer_sdp) => {
                let mut far = match sdp::parse(&far_reoffer_sdp) {
                    Ok(info) => info,
                    Err(error) => {
                        return Err(Box::new(error_result(
                            "answer: re-offer from the far party",
                            &error,
                        )));
                    }
                };
                // Each party stays on the codec it negotiated, and a switch of the media path the
                // kept DTLS association cannot follow is refused, both before A's answer is written
                // to the call (answer/steps.rs).
                self.lead_far_reoffer(call_id, &answered, &mut far);
                self.refuse_reversed_switch(call_id, &answered, &far, profile)?;
                // A's answer is A's new state: record it on A's leg, exactly as a re-offer from A
                // records A's offer. Its `received-from` is the address A's answer arrived from.
                let Some(mut call) = self.calls.get_mut(call_id) else {
                    return Err(Box::new(unknown_call(call_id)));
                };
                // A terminated DTLS offerer answers the engine's `actpass` re-offer (RFC 8842 §5.5): its
                // answer settles the roles and names the certificate the handshake verifies. One that
                // cannot key A's leg is refused before anything on the call changes (steps.rs).
                if let Some(near_dtls) = call.near_dtls.as_mut() {
                    let fingerprint = steps::keyable_caller_answer(&answered)?;
                    near_dtls.answered(fingerprint, answered.setup, answered.tls_id.clone());
                }
                call.near.remote_rtp = Some(answered.remote_rtp);
                call.near.remote_rtcp = Some(answered.remote_rtcp);
                call.record_near_answer_crypto(&answered);
                let answered_codecs = answered.audio_codecs();
                if !answered_codecs.is_empty() {
                    call.near_offered_codecs = answered_codecs;
                }
                if let Some(telephone_event) = answered.primary_telephone_event() {
                    call.near_telephone_event = Some(telephone_event);
                    call.near_offered_telephone_events = answered.telephone_events();
                }
                // Comfort noise is refreshed on every answer, telephone-event or not.
                call.near_offered_comfort_noise = answered.comfort_noise_payload_types();
                // A's answer states A's own direction — this is how A accepts (or declines) a hold B
                // asked for. `far_direction` needs nothing here: `info` below is B's re-offer, i.e. B's
                // own SDP, so the single write at the end of `answer` is right whichever way round the
                // exchange ran.
                call.near_direction = answered.direction;
                call.near_remote_ice = peer_ice_credentials(&answered);
                call.near_remote_candidates = answered.candidates.clone();
                call.near_peer_is_lite = answered.ice_lite;
                if profile.received_from.is_some() {
                    call.offer_received_from = profile.received_from;
                }
                if let Some(text) = answered
                    .text
                    .as_ref()
                    .filter(|text| text.remote_rtp.port() != 0)
                {
                    call.near.text_remote_rtp = Some(text.remote_rtp);
                    if let Some(key) = text.crypto.first().filter(|_| text.secure) {
                        call.near_text_remote_crypto = Some(*key);
                    }
                }
                let context = ReversedAnswer {
                    carries_text: answered.text.is_some(),
                    near_accepted_text: answered
                        .text
                        .as_ref()
                        .is_some_and(|text| text.remote_rtp.port() != 0),
                    near_text_local_crypto: call.near_text_local_crypto,
                    far_dtls_role: call.far_dtls_role,
                    near_rtcp_mux: answered.rtcp_mux,
                };
                drop(call);
                (far, Some(context))
            }
        };
        Ok(AnswerExchange {
            answer_to_tag,
            dialog_from_tag,
            to_tag,
            info,
            reversed,
        })
    }
}

/// What presenting an answer's SDP to the party it is delivered to reads.
#[derive(Clone, Copy)]
struct AnswerPresentation<'a> {
    call_id: &'a str,
    /// The answer SDP as received.
    sdp: &'a str,
    profile: &'a ProfileFlags,
    /// The far party's SDP: B's answer, or B's re-offer when A is answering it.
    info: &'a sdp::MediaInfo,
    /// Set when A is answering a re-offer from B.
    reversed: Option<&'a ReversedAnswer>,
    near: Leg,
    far: Leg,
    near_codec: Option<&'a CodecSpec>,
    ptime_override: Option<u8>,
    near_telephone_event: Option<sdp::TelephoneEvent>,
    /// The call transcodes, so each party is shown only its own codec.
    transcoding: bool,
    ice_creds: Option<&'a IceCredentials>,
    near_ice_candidates: &'a Vec<siphon_rtp_ice::Candidate>,
    far_ice_candidates: &'a Vec<siphon_rtp_ice::Candidate>,
    /// `ice: remove` took ICE off the far leg.
    far_ice_removed: bool,
    near_local_crypto: Option<CryptoAttribute>,
    far_local_crypto: Option<CryptoAttribute>,
    near_text_local_crypto: Option<CryptoAttribute>,
    far_text_local_crypto: Option<CryptoAttribute>,
    far_dtls: bool,
    far_downgraded_to_plain: bool,
    /// The DTLS keying A is answered with when the engine terminates A's DTLS-SRTP: the engine's
    /// fingerprint, the `a=setup` it settled on and the `a=tls-id` it assigned.
    near_dtls_presentation: Option<&'a (sdp::Fingerprint, sdp::Setup, Option<String>)>,
    /// The mids of the data channel the engine answers to A itself (`NearDtls`), when it terminates
    /// A's DTLS.
    data_channel: Option<&'a (String, String)>,
    secure_text_accepted: bool,
    text_accepted: bool,
    dtls_role: DtlsRole,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Rewrite the answer SDP for the party it is delivered to: the near leg to A when B answered,
    /// the far leg to B when A answered B's re-offer.
    fn present_answer(
        &self,
        presented: &AnswerPresentation<'_>,
    ) -> Result<(String, PayloadTypeChanges), Box<CmdResult>> {
        let AnswerPresentation {
            call_id,
            sdp,
            profile,
            info,
            reversed,
            near,
            far,
            near_codec,
            ptime_override,
            near_telephone_event,
            transcoding,
            ice_creds,
            near_ice_candidates,
            far_ice_candidates,
            far_ice_removed,
            near_local_crypto,
            far_local_crypto,
            near_text_local_crypto,
            far_text_local_crypto,
            far_dtls,
            far_downgraded_to_plain,
            near_dtls_presentation,
            data_channel,
            secure_text_accepted,
            text_accepted,
            dtls_role,
        } = *presented;
        // RFC 5761: each leg's mux state was fixed at offer — its companion RTCP endpoint exists iff it
        // is non-muxed. The SDP presented to a party is rewritten from the *other* party's, so its
        // `a=rtcp-mux` line must not decide what this party is told. Present the leg's own state
        // explicitly whenever a directive drove it or the input disagrees with it, so the SDP matches
        // the ports the engine actually bound; an answer carries `a=rtcp-mux` only if the offer did
        // (RFC 5761 §5.1.1). When they agree, mirror the input (`None`) and leave its bytes alone.
        let mux_directive = !profile.rtcp_mux.is_empty();
        // The SDP rewritten here is the answer as received: B's answer when B answered, A's when A
        // answered B's re-offer. Its `a=rtcp-mux` line is the input each override starts from.
        let input_mux = reversed.map_or(info.rtcp_mux, |reversed| reversed.near_rtcp_mux);
        let near_mux_override =
            (mux_directive || input_mux != near.rtcp.is_none()).then_some(near.rtcp.is_none());
        let far_mux_override =
            (mux_directive || input_mux != far.rtcp.is_none()).then_some(far.rtcp.is_none());
        // A transcoding call sends each party its own codec, so the SDP it is presented must advertise
        // that codec, never leak the other party's (RFC 3264 §6). A plain relay / SRTP bridge / WS leg
        // shares one codec across both sides, so its SDP already presents it — left untouched.
        let presented_codec = match reversed {
            None => near_codec.map(|codec| {
                (
                    with_ptime_override(codec, ptime_override),
                    near_telephone_event,
                )
            }),
            Some(_) => info.primary_codec().map(|codec| {
                (
                    with_ptime_override(&codec, ptime_override),
                    info.primary_telephone_event(),
                )
            }),
        };
        let codec = match presented_codec.as_ref() {
            Some((codec, telephone_event)) if transcoding => CodecPresentation::Own {
                codec,
                telephone_event: *telephone_event,
            },
            _ => CodecPresentation::AsReceived,
        };

        let presentation = match reversed {
            // B answered: this SDP is delivered to A, so it presents the near leg — with the same
            // advertised IP the offer picked for it (the near interface's advertised address). On a
            // secure (SDES or DTLS) far leg A's side is plain.
            None => LegPresentation {
                engine: near.engine_media(),
                ice: self.answer_ice_presentation(ice_creds, near_ice_candidates),
                security: near_security(
                    near_local_crypto,
                    near_dtls_presentation.cloned(),
                    far_local_crypto.is_some() || far_dtls,
                ),
                mux_override: near_mux_override,
                image: near.image_rewrite(info.image.is_some()),
                floor: near.floor_rewrite(profile.floor_fmtp.as_deref()),
                text: if near.text.is_none() {
                    TextRewrite::None
                } else if secure_text_accepted {
                    near.text_anchor(near_text_local_crypto)
                        .unwrap_or(TextRewrite::Decline)
                } else if text_accepted && far.text.is_some() {
                    near.text_anchor(None).unwrap_or(TextRewrite::Decline)
                } else {
                    // A was offered text but B did not accept a matching stream (declined, mixed, or
                    // WS) — decline it back to A (`m=text 0`, RFC 3264 §6), never downgraded or mixed.
                    TextRewrite::Decline
                },
                codec,
            },
            // A answered B's re-offer: this SDP is delivered to B, so it presents the far leg as the
            // original offer did, in an answer's terms — the engine's DTLS role in force rather than
            // `actpass`, and its own SDES key under the tag of the line B's re-offer is keyed from
            // (RFC 4568 §5.1.2: the answer echoes the chosen line's tag).
            Some(reversed) => {
                let dtls = if far_dtls {
                    let Some(fingerprint) = self.engine_fingerprint() else {
                        return Err(Box::new(error_result(
                            "DTLS-SRTP answer",
                            &"engine has no DTLS certificate",
                        )));
                    };
                    Some((fingerprint, setup_for_role(dtls_role)))
                } else {
                    None
                };
                let under_offered_tag =
                    |local: CryptoAttribute, offered: Option<&CryptoAttribute>| CryptoAttribute {
                        tag: offered.map_or(local.tag, |offered| offered.tag),
                        ..local
                    };
                let far_crypto =
                    far_local_crypto.map(|local| under_offered_tag(local, info.crypto.first()));
                let far_text_crypto = far_text_local_crypto.map(|local| {
                    under_offered_tag(
                        local,
                        info.text.as_ref().and_then(|text| text.crypto.first()),
                    )
                });
                LegPresentation {
                    engine: far.engine_media(),
                    image: far.image_rewrite(info.image.is_some()),
                    floor: far.floor_rewrite(profile.floor_fmtp.as_deref()),
                    // B's leg as the original offer presented it: without ICE when `ice: remove` took
                    // it off, whatever credentials the call holds for A's leg (RFC 8839 §4.2.5).
                    ice: if far_ice_removed {
                        IceRewrite::Strip
                    } else {
                        self.answer_ice_presentation(ice_creds, far_ice_candidates)
                    },
                    // A's answer is rewritten for B, so when the engine terminates A's keying (SDES or
                    // DTLS) none of it may reach B: B's leg is plaintext unless B has keying of its own,
                    // the same rule the original offer applied.
                    security: far_security(far_downgraded_to_plain, dtls, far_crypto).or(
                        (near_local_crypto.is_some() || near_dtls_presentation.is_some())
                            .then_some(SecurityAdvertisement::Plain),
                    ),
                    mux_override: far_mux_override,
                    text: if far.text.is_none() {
                        // No far text endpoint to anchor A's text to, and passing it through would
                        // hand B A's own text address.
                        if reversed.carries_text {
                            TextRewrite::Decline
                        } else {
                            TextRewrite::None
                        }
                    } else if secure_text_accepted {
                        far.text_anchor(far_text_crypto)
                            .unwrap_or(TextRewrite::Decline)
                    } else if text_accepted && near.text.is_some() {
                        far.text_anchor(None).unwrap_or(TextRewrite::Decline)
                    } else {
                        TextRewrite::Decline
                    },
                    codec,
                }
            }
        };
        let receiver_numbers = (&profile.replace[..], &profile.receiver_formats[..]);
        let (presented, changes) =
            match present_leg_in_receiver_numbers(sdp, presentation, receiver_numbers, call_id) {
                Ok(rewritten) => rewritten,
                Err(error) => {
                    return Err(Box::new(CmdResult::Error {
                        reason: format!("answer SDP rewrite failed: {error}"),
                    }))
                }
            };
        // Only a leg whose DTLS the engine terminates has a channel to answer (`NearDtls`).
        let channel = data_channel.filter(|_| near_dtls_presentation.is_some());
        let limit = self.data_channel_settings.limits.max_message_size;
        Ok((answer_data_channel(presented, channel, limit), changes))
    }
}

/// Which RFC 4103 text stream an answer relays, and the engine's near text key for a secure one.
struct AnswerTextAcceptance {
    /// Both parties kept a secure (SDES-SRTP) text stream.
    secure_text_accepted: bool,
    /// Both parties kept a plaintext text stream.
    text_accepted: bool,
    /// The engine's own near text SDES key, for a secure stream.
    near_text_local_crypto: Option<CryptoAttribute>,
}

/// Decide an answer's RFC 4103 text stream from what each party kept. `becoming_ws` declines any
/// text on a call turning into a WebSocket leg; `reversed` is set when A is answering B's re-offer.
fn accept_answer_text(
    becoming_ws: bool,
    reversed: Option<&ReversedAnswer>,
    near: &Leg,
    far: &Leg,
    info: &sdp::MediaInfo,
    near_text_remote_crypto: Option<CryptoAttribute>,
    far_text_local_crypto: Option<CryptoAttribute>,
) -> Result<AnswerTextAcceptance, Box<CmdResult>> {
    // RFC 4103 text: relay the stream when it was anchored at offer (both legs hold a text
    // endpoint) AND both parties kept a matching stream (a non-zero `m=text` port). A party
    // declining (port 0), or a secure/plaintext mismatch, declines the text in the SDP this answer
    // presents too (`m=text 0`, RFC 3264 §6) — never bridged. A call turning into a WS leg here
    // declines any text anchored at offer rather than advertising a text port it will not serve.
    //
    // Whether A offered a secure (SDES-SRTP) text stream we anchored: both its own text key (A's,
    // from the offer) and the engine's far text key (minted at offer) are present iff we did.
    let a_offered_secure_text =
        near_text_remote_crypto.is_some() && far_text_local_crypto.is_some();
    // When A is the one answering (B's re-offer), A must have kept the stream too.
    let near_kept_text = reversed.is_none_or(|reversed| reversed.near_accepted_text);
    // Secure text is accepted only when A offered it AND B's SDP carries a secure text stream with
    // a usable `a=crypto` on a non-zero port. A mixed case (A secure / B plaintext, or A plaintext /
    // B secure) is refused below (declined), never bridged — the "never silently bridge
    // secure↔insecure" rule (docs/security-and-nat.md Layer 5/5d).
    let secure_text_accepted = !becoming_ws
        && near_kept_text
        && a_offered_secure_text
        && near.text.is_some()
        && far.text.is_some()
        && info.text.as_ref().is_some_and(|text| {
            text.secure && !text.crypto.is_empty() && text.remote_rtp.port() != 0
        });
    // Plaintext text is accepted only when A did NOT offer secure text (else it would be a downgrade
    // of A's secure offer) and B's SDP carries a plaintext stream on a non-zero port.
    let text_accepted = !becoming_ws
        && near_kept_text
        && !a_offered_secure_text
        && info
            .text
            .as_ref()
            .is_some_and(|text| !text.secure && text.remote_rtp.port() != 0);
    // The engine's own near text SDES key (RFC 4568), used below to build the near text
    // `SecureLeg`. Minted for an answer to A, which advertises it as `RTP/SAVP` + `a=crypto`; when
    // A is answering B's re-offer, A was already shown the stored one and answered against it, so
    // that one is kept — failing closed rather than keying a stream A cannot decrypt.
    let near_text_local_crypto = match (reversed, secure_text_accepted) {
        (_, false) => None,
        // Answering A's secure text offer: the engine's key goes under the tag and suite of the line
        // it accepted from A (RFC 4568 §5.1.2), exactly as the audio key does.
        (Some(reversed), true) => match reversed.near_text_local_crypto {
            Some(crypto) => Some(crypto),
            None => {
                return Err(Box::new(error_result(
                    "answer secure text",
                    &"the re-offer A answered carried no engine near text a=crypto",
                )))
            }
        },
        (None, true) => {
            let Some(accepted) = near_text_remote_crypto else {
                return Err(Box::new(error_result(
                    "answer secure text",
                    &"A's secure text offer carried no keyable a=crypto",
                )));
            };
            match CryptoAttribute::answer_to(&accepted) {
                Ok(crypto) => Some(crypto),
                Err(error) => {
                    return Err(Box::new(error_result(
                        "answer: generate text SDES key",
                        &error,
                    )))
                }
            }
        }
    };
    Ok(AnswerTextAcceptance {
        secure_text_accepted,
        text_accepted,
        near_text_local_crypto,
    })
}

/// The engine's DTLS role on a DTLS-SRTP far leg. Answering B, the engine is the offerer and
/// takes the complement of B's `a=setup` (RFC 5763 §5): a `passive` peer, or one that answered no
/// `a=setup` (passive by the RFC 4145 §4.1 answer default), makes it the client, an `active` one
/// the server. A answering B's re-offer makes the engine B's answerer: to `active` or `passive` it
/// takes the complement (RFC 4145 §4.1; a re-offer without `a=setup` is `active` by the offer
/// default), and to `actpass` it keeps the role in force — a change of negotiated roles is a new
/// association (RFC 8842 §3.1).
fn answer_dtls_role(reversed: Option<&ReversedAnswer>, setup: Option<sdp::Setup>) -> DtlsRole {
    match (reversed, setup) {
        (None, Some(sdp::Setup::Passive) | None) => DtlsRole::Client,
        (None, _) => DtlsRole::Server,
        (Some(_), Some(sdp::Setup::Active) | None) => DtlsRole::Server,
        (Some(_), Some(sdp::Setup::Passive)) => DtlsRole::Client,
        (Some(reversed), _) => reversed.far_dtls_role.unwrap_or(DtlsRole::Server),
    }
}

/// What an answer reads from the stored call, snapshotted under the registry guard and released.
struct AnswerState {
    /// The call was answered before, so this answer completes a renegotiation (RFC 3264 §8) and
    /// re-installs a media path its features are attached to.
    answered_before: bool,
    /// The legs that never learn a source, as the call recorded them before this answer.
    latch_off: super::LegLatchOff,
    near: Leg,
    far: Leg,
    ice_creds: Option<IceCredentials>,
    near_remote_ice: Option<IceCredentials>,
    near_remote_candidates: Vec<siphon_rtp_ice::Candidate>,
    near_peer_is_lite: bool,
    near_local_candidates: Vec<siphon_rtp_ice::Candidate>,
    far_local_candidates: Vec<siphon_rtp_ice::Candidate>,
    far_ice_removed: bool,
    far_local_crypto: Option<CryptoAttribute>,
    near_local_crypto: Option<CryptoAttribute>,
    near_remote_crypto: Option<CryptoAttribute>,
    near_dtls: Option<super::NearDtls>,
    far_dtls: bool,
    far_downgraded_to_plain: bool,
    near_secure: bool,
    near_negotiation: NearNegotiation,
    offer_pipeline: PipelineKind,
    offer_received_from: Option<std::net::IpAddr>,
    stored_far_received_from: Option<std::net::IpAddr>,
    near_text_remote_crypto: Option<CryptoAttribute>,
    far_text_local_crypto: Option<CryptoAttribute>,
    text_t140_payload_type: Option<u8>,
    text_red_payload_type: Option<u8>,
    text_events: bool,
}

/// Leg A's side of the negotiation as the stored call holds it when an answer arrives: what A
/// offered, and what was selected from it so far.
struct NearNegotiation {
    /// The codec A is held on: its first-listed one until an answer says otherwise.
    codec: Option<CodecSpec>,
    offered_codecs: Vec<CodecSpec>,
    /// The codec policy took `codec` out of the offer B saw.
    codec_withheld: bool,
    telephone_event: Option<sdp::TelephoneEvent>,
    offered_telephone_events: Vec<sdp::TelephoneEvent>,
    /// The RFC 3389 comfort-noise payload types A declared, by clock rate.
    offered_comfort_noise: Vec<(u32, u8)>,
}

impl NearNegotiation {
    /// Leg A's codec and the telephone-event payload type that goes with it, both settled by B's
    /// `answered` codec: the codec by [`negotiated_near_codec`], and of the event payload types A
    /// declared the one at that codec's clock rate (RFC 4733 §2.1 — the event stream runs at the
    /// clock of the audio it accompanies). A call restored from an HA snapshot declared none here
    /// and keeps the one it had selected.
    ///
    /// # Errors
    /// The refusal of [`negotiated_near_codec`], as the `answer` result.
    fn settle(
        self,
        answered: Option<&CodecSpec>,
    ) -> Result<(Option<CodecSpec>, Option<sdp::TelephoneEvent>), Box<CmdResult>> {
        let codec = negotiated_near_codec(
            &self.offered_codecs,
            self.codec,
            answered,
            self.codec_withheld,
        )
        .map_err(|reason| Box::new(error_result("answer", &reason)))?;
        let telephone_event =
            sdp::TelephoneEvent::accompanying(&self.offered_telephone_events, codec.as_ref())
                .or(self.telephone_event);
        Ok((codec, telephone_event))
    }
}

/// What an answer records on the call once its media path is installed.
struct AnswerRecord<'a> {
    to_tag: &'a str,
    /// The legs that never learn a source once this answer is installed.
    latch_off: super::LegLatchOff,
    info: &'a sdp::MediaInfo,
    far_text_remote: Option<std::net::SocketAddr>,
    /// B's signalled UDPTL address, when a T.38 stream was relayed. `None` otherwise.
    far_image_remote: Option<std::net::SocketAddr>,
    near_codec: Option<&'a CodecSpec>,
    near_telephone_event: Option<sdp::TelephoneEvent>,
    payload_type_map: PayloadTypeMap,
    ptime_override: Option<u8>,
    pipeline: PipelineKind,
    relay_flows: Vec<(
        siphon_rtp_datapath::EndpointId,
        siphon_rtp_datapath::FlowAction,
    )>,
    text_relay_flows: Vec<(
        siphon_rtp_datapath::EndpointId,
        siphon_rtp_datapath::FlowAction,
    )>,
    secure_text_registered: bool,
    near_text_local_crypto: Option<CryptoAttribute>,
    far_received_from: Option<std::net::IpAddr>,
    near_ice_candidates: Vec<siphon_rtp_ice::Candidate>,
    far_dtls: bool,
    dtls_role: DtlsRole,
    /// A terminated DTLS offerer's settled association: the role the engine answered A with and the
    /// `a=tls-id` it assigned, kept so a renegotiation re-presents both (RFC 8842 §5.3, §5.5).
    near_dtls: Option<(DtlsRole, Option<String>)>,
    /// The answering party's SIP `Call-ID` and which leg that party is on: the far leg, or the near
    /// leg when A answers a re-offer from B.
    answerer_sip_call_id: Option<(super::Party, &'a str)>,
}

/// The answering party's SIP `Call-ID` and the leg it belongs to: the far leg for B's answer, the
/// near leg when A answers a re-offer from B (`reversed`).
fn answerer_sip_call_id(profile: &ProfileFlags, reversed: bool) -> Option<(Party, &str)> {
    let party = if reversed { Party::Near } else { Party::Far };
    profile.sip_call_id.as_deref().map(|id| (party, id))
}

/// Media-plane lifecycle: negotiation is complete — the call now relays or transcodes. The
/// pipeline kind tells an operator at a glance how the media is handled (Media/SrtpMedia
/// transcode, SRTP bridge, WS leg, or a plain Passthrough relay). Pairs with "call created".
/// `answered_by` is `near` when A answered a re-offer from B.
fn log_answer_applied(
    call_id: &str,
    to_tag: &str,
    reversed: Option<&ReversedAnswer>,
    near: &Leg,
    info: &sdp::MediaInfo,
    near_codec: Option<&CodecSpec>,
    pipeline: PipelineKind,
) {
    let near_codec_name = near_codec
        .map(|codec| codec.encoding_name.as_str())
        .unwrap_or("-");
    let far_codec_name = info.primary_codec().map(|codec| codec.encoding_name);
    let (answered_by, answerer) = match reversed {
        Some(_) => (Party::Near, near.remote_rtp),
        None => (Party::Far, Some(info.remote_rtp)),
    };
    tracing::info!(
        target: "siphon_rtp::media",
        call_id = %call_id,
        to_tag = %to_tag,
        answered_by = answered_by.label(),
        answerer = %answerer.map_or_else(|| "-".to_string(), |address| address.to_string()),
        near_codec = near_codec_name,
        far_codec = far_codec_name.as_deref().unwrap_or("-"),
        pipeline = ?pipeline,
        "answer applied"
    );
}

/// Refuse an SDES-SRTP answer from a leg the engine offered plain RTP.
///
/// RFC 3264 §6.1: an answer keeps the transport its offer carried. B was offered this stream with
/// no key of the engine's, and answers `RTP/SAVP` with its own `a=crypto` (RFC 4568). Nothing can
/// carry that: B will send SRTP nobody holds the context for, and expects SRTP under a key it was
/// never given. Relaying it, which is what a plain pipeline does, hands B's ciphertext to a party
/// that negotiated plain RTP and answers that party's `RTP/AVP` offer with `RTP/SAVP` carrying B's
/// key. Refusing tells the controller that this leg has to be *offered* SRTP.
fn refuse_secure_answer_to_plain_offer(
    info: &sdp::MediaInfo,
    far_offered_secure: bool,
) -> Result<(), Box<CmdResult>> {
    if !info.secure || info.dtls || far_offered_secure {
        return Ok(());
    }
    Err(Box::new(CmdResult::Error {
        reason: "answer: secure-answer-to-plain-offer: the answer is RTP/SAVP with a=crypto, but \
                 this leg was offered plain RTP and holds no key of the engine's (RFC 3264 §6.1). \
                 Offer it SRTP with transport_protocol RTP/SAVP, or have it answer RTP/AVP."
            .to_string(),
    }))
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Snapshot what an answer reads from the call, refusing a call `client` does not own and one
    /// the engine answered itself.
    fn answer_state(&self, client: ClientId, call_id: &str) -> Result<AnswerState, Box<CmdResult>> {
        match self.calls.get(call_id) {
            Some(call) if call.admits(client, call_id) => {
                // A call the engine answered itself (`answer_local`) has no B-facing leg and no second
                // party to answer *with* — the caller is already talking to the single-leg pipeline on
                // the engine's only socket. Refuse plainly: relaying B's media onto that socket would
                // point leg B at the caller's own endpoint and break the live call.
                let Some(far) = call.far else {
                    return Err(Box::new(CmdResult::Error {
                        reason:
                            "call was answered locally (answer_local) and has no far leg to answer"
                                .to_string(),
                    }));
                };
                Ok(AnswerState {
                    near: call.near,
                    far,
                    ice_creds: call.ice.clone(),
                    near_remote_ice: call.near_remote_ice.clone(),
                    near_remote_candidates: call.near_remote_candidates.clone(),
                    near_peer_is_lite: call.near_peer_is_lite,
                    near_local_candidates: call.near_local_candidates.clone(),
                    far_local_candidates: call.far_local_candidates.clone(),
                    far_ice_removed: call.far_ice_removed,
                    far_local_crypto: call.far_local_crypto,
                    near_local_crypto: call.near_local_crypto,
                    near_remote_crypto: call.near_remote_crypto,
                    near_dtls: call.near_dtls.clone(),
                    far_dtls: call.far_dtls,
                    far_downgraded_to_plain: call.far_downgraded_to_plain,
                    near_secure: call.near_secure,
                    near_negotiation: NearNegotiation {
                        codec: call.near_codec.clone(),
                        offered_codecs: call.near_offered_codecs.clone(),
                        codec_withheld: call.near_codec_withheld,
                        telephone_event: call.near_telephone_event,
                        offered_telephone_events: call.near_offered_telephone_events.clone(),
                        offered_comfort_noise: call.near_offered_comfort_noise.clone(),
                    },
                    offer_pipeline: call.pipeline,
                    offer_received_from: call.offer_received_from,
                    stored_far_received_from: call.far_received_from,
                    near_text_remote_crypto: call.near_text_remote_crypto,
                    far_text_local_crypto: call.far_text_local_crypto,
                    text_t140_payload_type: call.text_t140_payload_type,
                    text_red_payload_type: call.text_red_payload_type,
                    text_events: call.text_events,
                    answered_before: call.to_tag.is_some(),
                    latch_off: call.latch_off,
                })
            }
            _ => Err(Box::new(unknown_call(call_id))),
        }
    }

    /// Each leg's ICE candidates for an answer: the near leg's are what A was (or is now being) shown,
    /// the far leg's what B was offered. Gathered the first time a leg is presented — for the same
    /// reason the far leg's were at offer, the SDP carrying them is the complete list that party will
    /// ever see from us — and re-used after that, since the ports never move. None without
    /// credentials, and none for a far leg `ice: remove` took ICE off, which presents none and so
    /// gathers none.
    async fn answer_candidates(
        &self,
        (near, near_stored): (&Leg, &[siphon_rtp_ice::Candidate]),
        (far, far_stored): (&Leg, &[siphon_rtp_ice::Candidate]),
        creds: Option<&IceCredentials>,
        far_ice_removed: bool,
    ) -> (
        Vec<siphon_rtp_ice::Candidate>,
        Vec<siphon_rtp_ice::Candidate>,
    ) {
        let Some(creds) = creds else {
            return (Vec::new(), Vec::new());
        };
        let near_candidates = self.leg_candidates(near, near_stored, creds).await;
        let far_candidates = if far_ice_removed {
            Vec::new()
        } else {
            self.leg_candidates(far, far_stored, creds).await
        };
        (near_candidates, far_candidates)
    }

    /// Settle the fallback RTCP port B's leg was offered beside `a=rtcp-mux` for a terminated DTLS-SRTP
    /// offerer, now that B has answered (RFC 5761 §5.1.1). Kept when B declined multiplexing, so B's
    /// RTCP has a port for the DTLS bridge to carry; released when B multiplexes, so it is not held
    /// unused for the life of the call. The first answer settles it either way. The registry guard is
    /// released before the endpoint is freed.
    async fn settle_far_rtcp_fallback(
        &self,
        call_id: &str,
        mut far: Leg,
        info: &sdp::MediaInfo,
    ) -> Leg {
        let released = match self.calls.get_mut(call_id) {
            Some(mut call) if call.far_rtcp_fallback => {
                call.far_rtcp_fallback = false;
                let released = if info.rtcp_mux { far.rtcp.take() } else { None };
                if let Some(stored) = call.far.as_mut().filter(|_| released.is_some()) {
                    stored.rtcp = None;
                }
                released
            }
            _ => None,
        };
        if let Some(endpoint) = released {
            self.endpoint_calls.remove(&endpoint.id);
            self.awaiting_media.remove(&endpoint.id);
            self.free(&[endpoint]).await;
        }
        far
    }

    /// Record an installed answer on the call: B's addresses and codec, the pipeline and its flows,
    /// the text stream's state, and what the next renegotiation keeps.
    fn record_answer(&self, call_id: &str, record: AnswerRecord<'_>) {
        let AnswerRecord {
            to_tag,
            latch_off,
            info,
            far_text_remote,
            far_image_remote,
            near_codec,
            near_telephone_event,
            payload_type_map,
            ptime_override,
            pipeline,
            relay_flows,
            text_relay_flows,
            secure_text_registered,
            near_text_local_crypto,
            far_received_from,
            near_ice_candidates,
            far_dtls,
            dtls_role,
            near_dtls,
            answerer_sip_call_id,
        } = record;
        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.to_tag = Some(to_tag.to_string());
            call.latch_off = latch_off;
            match answerer_sip_call_id {
                Some((Party::Near, id)) => call.near_sip_call_id = Some(id.to_string()),
                Some((Party::Far, id)) => call.far_sip_call_id = Some(id.to_string()),
                None => {}
            }
            // The far leg is present — this path ran only because the guard above unwrapped it.
            if let Some(far) = call.far.as_mut() {
                far.remote_rtp = Some(info.remote_rtp);
                far.remote_rtcp = Some(info.remote_rtcp);
                // The far side's signalled text address (its answer's `m=text`/`c=`), for the text
                // relay's reverse forward destination + gate anchor. `None` when no text was relayed.
                far.text_remote_rtp = far_text_remote;
                // Likewise B's fax address, for a later re-offer and for teardown bookkeeping.
                far.image_remote = far_image_remote;
            }
            // Store the *effective* (ptime-overridden) codecs so an HA checkpoint captures the override
            // and a restore rebuilds the transcode at the same packetization (inert for a plain relay).
            call.near_codec = near_codec.cloned();
            call.far_codec = info
                .primary_codec()
                .map(|codec| with_ptime_override(&codec, ptime_override));
            call.near_telephone_event = near_telephone_event;
            call.payload_type_map = payload_type_map;
            // The far leg's RFC 4733 telephone-event PT from its answer, so `block DTMF` can gate leg
            // B's telephone-event even on a plain relay.
            call.far_telephone_event = info
                .primary_telephone_event()
                .map(|event| event.payload_type);
            // RFC 3389 §2: the comfort-noise type at the far codec's clock rate, so a rebuild of the
            // call on the decoding actor tells B's pauses from speech as the answer's own wiring does.
            call.far_comfort_noise = call
                .far_codec
                .as_ref()
                .and_then(|codec| info.comfort_noise_payload_type(codec.clock_rate_hz));
            // B's own direction, for the idle reaper. This is where hold becomes visible on an answered
            // call: A offers `sendonly` and B answers `recvonly` (RFC 3264 §8.4), so neither party is
            // expected to send and the call is held rather than dead.
            call.far_direction = info.direction;
            self.set_pipeline(&mut call, pipeline);
            call.relay_flows = relay_flows;
            // The in-kernel text `Forward` flows, kept so text observability can promote/demote the
            // text stream while the audio relay stays on its own fast path. Empty for a secure text
            // stream (it never runs in-kernel).
            call.text_relay_flows = text_relay_flows;
            // A secure (SDES-SRTP) text stream is now registered on the userspace text processor and
            // stays there for the call's life (SRTP cannot relay in-kernel): mark it and take a
            // permanent promotion hold so `release_text_hold` never demotes it back to the kernel.
            call.text_secure = secure_text_registered;
            if secure_text_registered {
                call.text_promotion_reasons.insert(PromotionReason::Secure);
                // Keep the engine's own near text SDES key (the one advertised to A in this answer) so a
                // re-offer from B re-presents the SAME `a=crypto` to A, never minting a new one (RFC
                // 4568). `near_text_local_crypto` is always `Some` once the secure text leg registered.
                call.near_text_local_crypto = near_text_local_crypto;
            }
            // The peer's SDES key (secure answer), kept so an HA checkpoint can re-key the bridge.
            call.far_remote_crypto = info.crypto.first().copied();
            // B's ICE credentials from its answer — what an outbound consent check to B is addressed
            // and signed with (RFC 8445 §7.1.2). None on a far leg `ice: remove` took ICE off: B was
            // given no engine credentials, so ICE in its SDP is not a session with us.
            call.far_remote_ice = if call.far_ice_removed {
                None
            } else {
                peer_ice_credentials(info)
            };
            // B's hint as this answer resolved it, for the next renegotiation to keep or refresh.
            call.far_received_from = far_received_from;
            // What A has now been shown for the near leg, re-presented on a re-offer from B.
            call.near_local_candidates = near_ice_candidates;
            if far_dtls {
                call.far_dtls_role = Some(dtls_role);
            }
            // A terminated DTLS offerer's settled role and `a=tls-id`, which a renegotiation keeps
            // presenting while the association lasts (RFC 8842 §5.3, §5.5).
            if let (Some((role, local_tls_id)), Some(stored)) = (near_dtls, call.near_dtls.as_mut())
            {
                stored.role = Some(role);
                stored.local_tls_id = local_tls_id;
            }
            // This answer completes whatever exchange was outstanding.
            call.pending_far_reoffer = None;
        }
    }
}

/// The mids of the WebRTC data channel a terminated DTLS offerer bundled with its audio: the engine
/// answers the section itself (B never saw it) and carries A's MCPTT floor on it. Not on a re-offer
/// from B (`reversed`), which answers A's leg to B.
fn terminated_data_channel(
    near_dtls: Option<&super::NearDtls>,
    reversed: bool,
) -> Option<(String, String)> {
    near_dtls
        .and_then(|keying| keying.data_channel.clone())
        .filter(|_| !reversed)
}

/// A's answer with the data channel section the engine answers itself (see `NearDtls`).
fn answer_data_channel(
    answer: String,
    channel: Option<&(String, String)>,
    max_message_size: usize,
) -> String {
    match channel {
        Some((audio_mid, mid)) => {
            sdp::answer_terminated_data_channel(&answer, audio_mid, mid, max_message_size)
        }
        None => answer,
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    #[allow(clippy::too_many_lines)]
    pub(super) async fn answer(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        to_tag: String,
        sdp: &str,
        profile: &ProfileFlags,
    ) -> CmdResult {
        if let Err(reason) = self.validate_and_reserve(profile) {
            return CmdResult::Error {
                reason: format!("answer: {reason}"),
            };
        }
        if let Some(refusal) = super::fax_control::fax_detection_refusal("answer", profile, false) {
            return refusal;
        }
        let AnswerExchange {
            answer_to_tag,
            dialog_from_tag,
            to_tag,
            info,
            reversed,
        } = match self.resolve_answer_exchange(client, call_id, from_tag, to_tag, sdp, profile) {
            Ok(exchange) => exchange,
            Err(result) => return *result,
        };
        let from_tag: &str = &dialog_from_tag;

        // Snapshot the leg endpoints under the guard, then release it.
        let AnswerState {
            near,
            far,
            ice_creds,
            near_remote_ice,
            near_remote_candidates,
            near_peer_is_lite,
            near_local_candidates,
            far_local_candidates,
            far_ice_removed,
            far_local_crypto,
            near_local_crypto,
            near_remote_crypto,
            near_dtls,
            far_dtls,
            far_downgraded_to_plain,
            near_secure,
            near_negotiation,
            offer_pipeline,
            offer_received_from,
            stored_far_received_from,
            near_text_remote_crypto,
            far_text_local_crypto,
            text_t140_payload_type,
            text_red_payload_type,
            text_events,
            answered_before,
            latch_off,
        } = match self.answer_state(client, call_id) {
            Ok(state) => state,
            Err(result) => return *result,
        };
        // The answering party's leg joins the legs already off when its profile carries `asymmetric`
        // (its creation, or the flag handed back by `settle_latch_policy` on a later answer): B's leg
        // for an answer, A's when A answers a re-offer from B. The other leg keeps its own posture.
        let latch_off = latch_off.with(
            if reversed.is_some() {
                Party::Near
            } else {
                Party::Far
            },
            profile.asymmetric(),
        );
        let far = self.settle_far_rtcp_fallback(call_id, far, &info).await;
        let near_data_channel = terminated_data_channel(near_dtls.as_ref(), reversed.is_some());
        // The owner's async event sink (DTMF events flow here from the media actor), if registered.
        // In a shared scope the answering client need not be the one that created the call.
        let owner = self.owned_call_internal(call_id, |call| call.owner);
        let owner_events = self.event_sink(owner.unwrap_or(client));
        // Cloned up front for the secure text actor: `owner_events` is moved into the audio pipeline's
        // actor registration below, so the secure-text branch (which registers its own text actor after
        // that) takes its event sink here. `Event::Text` flows only when the controller asked for it.
        let secure_text_events_sink = owner_events.clone().filter(|_| text_events);

        // RFC 3264 §6.1: B's answer selects the format, and that answer is relayed to A unmodified on
        // every non-transcoding pipeline — so if B picked something A offered, A sends it too and the
        // call is a plain relay. Adopt it as A's codec here, before anything reads `near_codec`: the
        // pipeline decision, the WebSocket bridge, the answer-side codec presentation and the CDR all
        // then name the codec A is really sending, instead of whichever one A happened to list first.
        let near_offered_comfort_noise = near_negotiation.offered_comfort_noise.clone();
        let (near_codec, near_telephone_event) =
            match near_negotiation.settle(info.primary_codec().as_ref()) {
                Ok(settled) => settled,
                Err(result) => return *result,
            };
        // RFC 3389 §2: a comfort-noise payload type is of one clock rate, the one of the audio it
        // accompanies, so of those A declared the one at its codec's rate is the negotiated one.
        let near_comfort_noise = near_codec.as_ref().and_then(|codec| {
            near_offered_comfort_noise
                .iter()
                .find(|(clock_rate_hz, _)| *clock_rate_hz == codec.clock_rate_hz)
                .map(|(_, payload_type)| *payload_type)
        });

        // rtpengine `received-from`: the real post-NAT source the SIP proxy saw each request come
        // from. A's hint (stored on the call: from its offer, refreshed by its re-offer or by its
        // answer to B's) tightens the near (A) leg's ingress gate; B's tightens the far (B) leg's. B's
        // is this answer's when B is answering and it carries one, and otherwise the one stored from B's
        // earlier answer or re-offer — so a renegotiation that omits it keeps gating a NATed B on its
        // public address instead of falling back to the private `c=` it signalled. Both keep the
        // signalled port and only override the gated source IP — every gate path below uses these
        // effective addresses so the source gate is uniform (docs/security-and-nat.md §4 layer 2).
        // `None` ⇒ the signalled address is used unchanged. The same pair is what the relay *aims* at
        // before the latch forms — see the destination bindings below.
        let far_received_from =
            far_received_from_hint(reversed.is_some(), profile, stored_far_received_from);
        let addresses = answer_gate_addresses(&near, &info, offer_received_from, far_received_from);

        if reversed.is_none() {
            if let Err(refusal) =
                refuse_secure_answer_to_plain_offer(&info, far_local_crypto.is_some() || far_dtls)
            {
                return *refusal;
            }
        }

        let (pipeline, near_dtls_settled) = match self
            .resolve_answer_pipeline(
                call_id,
                near_codec.as_ref(),
                (&info, profile, reversed.is_some()),
                (far_local_crypto, near_local_crypto, far_dtls),
                near_dtls.as_ref(),
            )
            .await
        {
            Ok(resolved) => resolved,
            Err(result) => return *result,
        };
        // rtpengine `ptime=<N>` override: force the packetization of the synthesized (transcoded)
        // egress toward both parties. Overriding the negotiated codec ptime here is the single source
        // of truth — it flows to the egress encoder's frame size and the repacketizer (the RTP cadence,
        // RFC 3550 §5.1), to the SDP `a=ptime` presented on a transcoding call, and to the HA snapshot
        // (so a restore rebuilds at the same ptime). Inert on a plain relay / bridge (which forward RTP
        // verbatim and never re-encode); only a transcoding pipeline can re-frame.
        let ptime_override = parse_ptime_override(&profile.flags);
        // A WS-bridged call has no B leg to relay to (the WS server is A's far side); it never
        // transcodes A↔B, so its answer is never codec-rewritten.
        let becoming_ws = offer_pipeline == PipelineKind::Ws || profile.ws_uri.is_some();
        let transcoding = !becoming_ws && pipeline.is_transcode();

        // A call that becomes a takeover here keeps the takeover meaning of `ice: remove`: no ICE agent
        // runs for a takeover leg on offer/answer (see `offer_takeover_refusal`), so a `ws_uri` named
        // first at answer drops the credentials minted for A's leg, as naming it at offer would have.
        let ice_creds = ice_creds.filter(|_| !(far_ice_removed && becoming_ws));
        let (near_ice_candidates, far_ice_candidates) = self
            .answer_candidates(
                (&near, &near_local_candidates),
                (&far, &far_local_candidates),
                ice_creds.as_ref(),
                far_ice_removed,
            )
            .await;
        let AnswerTextAcceptance {
            secure_text_accepted,
            text_accepted,
            near_text_local_crypto,
        } = match accept_answer_text(
            becoming_ws,
            reversed.as_ref(),
            &near,
            &far,
            &info,
            near_text_remote_crypto,
            far_text_local_crypto,
        ) {
            Ok(accepted) => accepted,
            Err(result) => return *result,
        };
        let dtls_role = answer_dtls_role(reversed.as_ref(), info.setup);
        let (rewritten, presented_changes) = match self.present_answer(&AnswerPresentation {
            call_id,
            sdp,
            profile,
            info: &info,
            reversed: reversed.as_ref(),
            near,
            far,
            near_codec: near_codec.as_ref(),
            ptime_override,
            near_telephone_event,
            transcoding,
            ice_creds: answered_ice(&ice_creds, reversed.is_some(), &near_remote_ice, &info),
            near_ice_candidates: &near_ice_candidates,
            far_ice_candidates: &far_ice_candidates,
            far_ice_removed,
            near_local_crypto,
            far_local_crypto,
            near_text_local_crypto,
            far_text_local_crypto,
            far_dtls,
            far_downgraded_to_plain,
            near_dtls_presentation: near_dtls_settled.as_ref().map(NearDtlsAnswer::presented),
            data_channel: near_data_channel.as_ref(),
            secure_text_accepted,
            text_accepted,
            dtls_role,
        }) {
            Ok(rewritten) => rewritten,
            Err(result) => return *result,
        };
        // SRTP that runs end to end cannot be carried on another payload type (RFC 3711 §3.4).
        if !presented_changes.is_empty()
            && pipeline == PipelineKind::Passthrough
            && near_secure
            && near_local_crypto.is_none()
            && near_dtls_settled.is_none()
        {
            return super::payload_type_map::end_to_end_srtp_refusal("answer");
        }
        // The party the answer was delivered to may have been shown its own numbers (RFC 3264 §8.3.2).
        let (payload_type_map, near_codec, near_telephone_event) = settle_answer_numbers(
            &presented_changes,
            (!profile.receiver_formats.is_empty(), reversed.is_some()),
            (near_codec, near_telephone_event),
            (info.primary_telephone_event(), transcoding),
        );

        // WebSocket bridge: if this call is (or is now being) bridged to a WS media server, leg A's
        // audio is already (or now) pumped to the WS — the A↔B relay/transcode path is deliberately
        // not wired (the WS server is A's far side). The bridge is normally stood up at offer; honour
        // `ws_uri` arriving first at answer too (set it up against A's stored codec/address).
        let already_ws = offer_pipeline == PipelineKind::Ws;
        if already_ws || profile.ws_uri.is_some() {
            return self
                .answer_ws_takeover(
                    &AnswerTakeover {
                        call_id,
                        profile,
                        info: &info,
                        near,
                        near_gate_rtp: addresses.near_gate_rtp,
                        near_codec: near_codec.as_ref(),
                        near_secure,
                        near_latch_off: latch_off.near,
                        ice_offerer: ice_creds.is_some(),
                        already_ws,
                        to_tag: &to_tag,
                        far_received_from,
                    },
                    near_ice_candidates,
                    rewritten,
                    answer_to_tag,
                )
                .await;
        }

        // ICE per leg only when both ends use it and a check is coming (`Engine::ice_leg`).
        let creds = ice_creds.is_some();
        let near_ice = self.ice_leg(creds && near_remote_ice.is_some(), near_peer_is_lite);
        let far_ice = self.ice_leg(creds && info.is_ice() && !far_ice_removed, info.ice_lite);

        // Enable the ICE connectivity-check responder on the endpoints facing an ICE peer *before*
        // any relay flow is installed, so an ICE leg is STUN-gated from its first packet — the
        // datapath's layer-4 gate then forwards media only from a validated source and a Forward flow
        // is never live with a blind-latch window (docs/security-and-nat.md §4 layer 4; RFC 8445).
        // Endpoints on which a full ICE agent ends up running — consulted later by the DTLS plan,
        // which must hold its handshake for a selection only when one is actually coming.
        let agent_endpoints = match &ice_creds {
            Some(creds) => self.arm_answer_ice(&AnswerIce {
                call_id,
                creds,
                info: &info,
                near,
                far,
                near_remote_ice: &near_remote_ice,
                near_remote_candidates: &near_remote_candidates,
                near_ice_candidates: &near_ice_candidates,
                far_ice_candidates: &far_ice_candidates,
                reversed: reversed.is_some(),
                near_peer_is_lite,
                far_ice_removed,
            }),
            None => Vec::new(),
        };

        // The `ptime=<N>` override (resolved with the pipeline, above) applied to A's codec from here on.
        let near_codec = near_codec.map(|codec| with_ptime_override(&codec, ptime_override));
        let traffic = self.association_traffic(call_id, (&near, &far));
        let wiring = AnswerWiring {
            call_id,
            from_tag,
            to_tag: &to_tag,
            profile,
            latch_off,
            info: &info,
            near,
            far,
            near_gate_rtp: addresses.near_gate_rtp,
            near_gate_rtcp: addresses.near_gate_rtcp,
            far_gate_rtp: addresses.far_gate_rtp,
            far_gate_rtcp: addresses.far_gate_rtcp,
            near_media_dst: addresses.near_media_dst,
            near_rtcp_dst: addresses.near_rtcp_dst,
            far_media_dst: addresses.far_media_dst,
            far_rtcp_dst: addresses.far_rtcp_dst,
            near_ice,
            far_ice,
            near_codec: near_codec.as_ref(),
            near_telephone_event: near_telephone_event.map(|event| event.payload_type),
            near_comfort_noise,
            ptime_override,
            dtls_role,
            near_dtls: near_dtls_settled.as_ref().map(NearDtlsAnswer::wiring),
            near_data_channel: near_data_channel.is_some() && near_dtls_settled.is_some(),
            agent_endpoints: &agent_endpoints,
            directions: self.association_directions(call_id, reversed.is_none(), &info),
            traffic: traffic.as_ref(),
        };
        let pinned = self.pin_call_recordings(call_id, answered_before);
        // For a passthrough relay, remember the installed forward actions so `block` can flip the
        // endpoints to `Drop` and `unblock` can restore them.
        // A held call's old actor stops here, right before its replacement is installed.
        self.carry_held_actor(call_id).await;
        let relay_flows = match self.install_answer_pipeline_on(
            pipeline,
            &wiring,
            (far_local_crypto, near_local_crypto, near_remote_crypto),
            owner_events,
        ) {
            Ok(flows) => flows,
            Err(result) => {
                self.restore_held_actor(call_id).await;
                return *result;
            }
        };

        let AnsweredStreams {
            text:
                AnsweredText {
                    far_text_remote,
                    text_relay_flows,
                    secure_text_registered,
                },
            far_image_remote,
        } = match self.install_answer_streams(
            &wiring,
            (sdp, reversed.is_some()),
            &AnswerText {
                call_id,
                from_tag,
                to_tag: &to_tag,
                profile,
                latch_off,
                info: &info,
                near,
                far,
                text_accepted,
                secure_text_accepted,
                offer_received_from,
                near_text_local_crypto,
                near_text_remote_crypto,
                far_text_local_crypto,
                text_t140_payload_type,
                text_red_payload_type,
            },
            secure_text_events_sink,
        ) {
            Ok(streams) => streams,
            Err(result) => return *result,
        };

        self.record_answer(
            call_id,
            AnswerRecord {
                to_tag: &to_tag,
                latch_off,
                info: &info,
                far_text_remote,
                far_image_remote,
                near_codec: near_codec.as_ref(),
                near_telephone_event,
                payload_type_map,
                ptime_override,
                pipeline,
                relay_flows,
                text_relay_flows,
                secure_text_registered,
                near_text_local_crypto,
                far_received_from,
                near_ice_candidates,
                far_dtls,
                dtls_role,
                near_dtls: near_dtls_settled.map(NearDtlsAnswer::recorded),
                answerer_sip_call_id: answerer_sip_call_id(profile, reversed.is_some()),
            },
        );

        // Boxed: the wiring built above (each party's negotiated payload types included) is live across
        // the awaits that precede this, and the finish carries the pipeline too; unboxed the answer's
        // future outgrows a test thread's stack.
        Box::pin(self.finish_answer(
            AnswerFinish {
                call_id,
                to_tag: &to_tag,
                sdp,
                profile,
                reversed: reversed.as_ref(),
                near: &near,
                info: &info,
                near_codec: near_codec.as_ref(),
                pipeline,
                pinned,
            },
            (rewritten, answer_to_tag),
        ))
        .await
    }
}

/// Upper bound on a control-`ptime` override, in milliseconds.
///
/// The **same** ceiling the negotiated (SDP `a=ptime`) path uses, deliberately: the engine must not
/// answer one number to `a=ptime:60` and a different one to `ptime=60` on the control flag. It was
/// previously 40, justified by keeping the egress frame inside the transcode scratch buffer — that
/// rationale went away when those buffers were sized from [`OPUS_MAX_PTIME_MS`] (48 kHz × 120 ms ×
/// 2 channels), so all that remained was a second, lower, silent ceiling.
///
/// 120 ms is RFC 7587 §6.1's `maxptime` default for Opus and comfortably legal elsewhere (G.711 at
/// 120 ms is a 960-byte payload, well inside an MTU). RFC 4566 §6 makes ptime advisory in any case,
/// and how much one-way latency to trade for packet-rate is the operator's call — which is what the
/// control flag exists to express.
pub(super) const MAX_PTIME_OVERRIDE_MS: u8 = OPUS_MAX_PTIME_MS;

/// Parse rtpengine's `ptime=<N>` flag into an egress packetization override in milliseconds, clamped
/// to `1..=MAX_PTIME_OVERRIDE_MS`. `None` when the flag is absent or unparseable — the negotiated
/// (SDP `a=ptime`) packetization then stands. The first well-formed `ptime=` flag wins.
///
/// A clamp is logged rather than applied silently: a controller that asked for 200 ms and got 120
/// otherwise has no way to tell its request was not honoured.
pub(super) fn parse_ptime_override(flags: &[String]) -> Option<u8> {
    flags.iter().find_map(|flag| {
        flag.strip_prefix("ptime=")
            .and_then(|value| value.trim().parse::<u16>().ok())
            .filter(|&value| value >= 1)
            .map(|value| {
                if value > u16::from(MAX_PTIME_OVERRIDE_MS) {
                    tracing::warn!(
                        target: "siphon_rtp::control",
                        requested_ms = value,
                        clamped_ms = MAX_PTIME_OVERRIDE_MS,
                        "ptime override above the ceiling; clamping"
                    );
                }
                (value.min(u16::from(MAX_PTIME_OVERRIDE_MS))) as u8
            })
    })
}

/// Apply a `ptime` override to a codec: `Some(ms)` returns a clone repacketized to `ms`, `None`
/// leaves the negotiated ptime. Sample-based codecs (G.711/G.722/G.726/L16/CN) honour any ptime;
/// a frame-based codec (AMR) sends one 20 ms frame per 20 ms of it, up to four in a packet;
/// building the encoder from the returned spec is what re-frames the egress.
pub(super) fn with_ptime_override(codec: &CodecSpec, override_ms: Option<u8>) -> CodecSpec {
    match override_ms {
        Some(ptime_ms) => {
            let mut overridden = codec.clone();
            overridden.ptime_ms = ptime_ms.max(1);
            overridden
        }
        None => codec.clone(),
    }
}

/// The codec leg A ends up actually sending, given the codecs A offered (`offered`, captured at offer),
/// A's first-listed one (`primary`) and the one B selected in its answer (`answered`).
///
/// RFC 3264 §6.1: the **answerer** picks the format for the stream. Every non-transcoding pipeline
/// relays B's answer to A byte-for-byte, so when B selects a codec A offered, both parties end up on
/// *that* codec and the call is a plain relay — the payload type, clock rate and parameters A will use
/// are precisely the ones in the answer, which is why the answer's spec is adopted wholesale rather
/// than A's own entry for the same codec.
///
/// Holding A to the codec it happened to list first instead would force a needless transcode on any
/// call whose answerer picked a lower preference (a G.722-first offer answered as G.711 is transcoded
/// for nothing), and would fail the call outright when A's first choice is a codec the engine has no
/// implementation for (a G.729-first offer answered as G.711: `decoder_for("G729")` is `Unsupported`,
/// so the whole answer is rejected even though nothing needed to be decoded).
///
/// The transcoder engages only where the two sides genuinely diverge: B answered a codec A never
/// offered (reachable only when `codec-transcode` put a codec in the far offer that was not in A's),
/// or `withheld_from_far` says the profile removed A's own codec from what B saw (`codec-mask` /
/// `codec-consume`). There A stays on a codec of its own offer and the engine bridges the two, which
/// is what those flags exist to ask for: its first-listed one when the engine can transcode it, else
/// the next it listed that the engine can, in A's order of preference. An offer that leads with a
/// codec the engine only relays (EVS without the `evs` feature) and follows it with ones it runs is a call that works, so it is
/// not refused over the one that leads.
///
/// # Errors
/// When the call needs the transcoder and nothing A offered can be bridged to what B answered: the
/// reason, naming A's first codec, B's, and what the codec factory said of the one that failed.
pub(super) fn negotiated_near_codec(
    offered: &[CodecSpec],
    primary: Option<CodecSpec>,
    answered: Option<&CodecSpec>,
    withheld_from_far: bool,
) -> Result<Option<CodecSpec>, String> {
    let (Some(primary), Some(answered)) = (primary.as_ref(), answered) else {
        return Ok(primary);
    };
    // `codec-mask-X` / `codec-consume-X` (and a `codec-offer` whitelist that omits X) mean exactly
    // "keep A on X and transcode it" — the operator removed A's own codec from what B was offered, so
    // B could not have selected it and its answer is not evidence that A moved. Honour that: the
    // transcoder is what those flags are for. Otherwise a codec B selected from A's offer is adopted.
    if !withheld_from_far && offered.iter().any(|spec| same_codec(spec, answered)) {
        return Ok(Some(answered.clone()));
    }
    // A codec A shares with B needs no codec run at all, so it counts whatever the engine builds.
    let bridges =
        |near: &CodecSpec| same_codec(near, answered) || cannot_bridge(near, answered).is_none();
    if bridges(primary) {
        return Ok(Some(primary.clone()));
    }
    match offered.iter().find(|spec| bridges(spec)) {
        Some(shared) if same_codec(shared, answered) => Ok(Some(answered.clone())),
        Some(near) => Ok(Some(near.clone())),
        None => Err(format!(
            "none of the offered codecs, {} first, can be transcoded to the answered {}: {}",
            describe_codec(primary),
            describe_codec(answered),
            cannot_bridge(primary, answered).unwrap_or_default(),
        )),
    }
}

/// Build the relay rule for one ingress endpoint: gate its incoming source to the SDP-signalled
/// peer and latch `SignalledOnly` by default, or accept-any + `Symmetric` when the `symmetric`
/// profile flag is set (or the peer address is not yet known). The RTPBleed-safe default —
/// see `docs/security-and-nat.md` §4.7.
pub(super) fn ingress_rule(
    out_endpoint: EndpointId,
    out_dst: Option<std::net::SocketAddr>,
    expected_source: Option<std::net::SocketAddr>,
    profile: &ProfileFlags,
    asymmetric: bool,
    ice: bool,
) -> ForwardRule {
    if ice {
        // ICE (RFC 8445) validates the source via STUN connectivity checks — the datapath's STUN
        // responder adopts the validated candidate as the media path and is the *only* thing that
        // latches an ICE endpoint. So media must never blind-latch here (the B1 hole): accept any
        // source at the rule level, but never move the latch from media (`LatchPolicy::Off`). The
        // datapath's layer-4 ICE-media gate then forwards only STUN-validated media and drops
        // everything else — docs/security-and-nat.md §4 layer 4.
        return ForwardRule {
            out_endpoint,
            out_dst,
            accepted_source: SourceFilter::Any,
            latch: LatchPolicy::Off,
            rtcp_to_userspace: false,
        };
    }
    if asymmetric {
        // `asymmetric`: the leg never learns a source (docs/security-and-nat.md §4 layer 3,
        // "asymmetric"). Media goes to the signalled destination only, and is admitted from the
        // signalled address only (layer 2) — with none known yet, from nowhere, so nothing is guessed.
        let accepted_source = match expected_source {
            Some(addr) if profile.flags.iter().any(|flag| flag == "subnet-source") => {
                SourceFilter::Subnet(addr.ip(), if addr.is_ipv4() { 24 } else { 64 })
            }
            Some(addr) => SourceFilter::Exact(addr.ip()),
            None => SourceFilter::Closed,
        };
        return ForwardRule::asymmetric(out_endpoint, out_dst, accepted_source);
    }
    let symmetric = profile.flags.iter().any(|flag| flag == "symmetric");
    let Some(addr) = expected_source.filter(|_| !symmetric) else {
        // Symmetric leg, or the peer's address is not yet known: accept any source and latch.
        return ForwardRule::symmetric(out_endpoint, out_dst);
    };
    // Default: exact source-IP gate (the tightest RTPBleed defence). `subnet-source` loosens it to
    // the signalled IP's /24 (v4) or /64 (v6) for carriers that re-NAT or split RTP/RTCP within a
    // block (docs/security-and-nat.md §9).
    let accepted_source = if profile.flags.iter().any(|flag| flag == "subnet-source") {
        let prefix = if addr.is_ipv4() { 24 } else { 64 };
        SourceFilter::Subnet(addr.ip(), prefix)
    } else {
        SourceFilter::Exact(addr.ip())
    };
    ForwardRule {
        out_endpoint,
        out_dst,
        accepted_source,
        latch: LatchPolicy::SignalledOnly,
        rtcp_to_userspace: false,
    }
}
