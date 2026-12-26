//! SDP presentation, security, ICE, DTLS and codec-policy helpers shared by the negotiation verbs.

use siphon_rtp_codec::factory::{self, CodecSpec};
use siphon_rtp_datapath::{Datapath, EndpointId, SourceFilter};
use siphon_rtp_proto::ProfileFlags;
use siphon_rtp_srtp::leg::SecureLeg;
use siphon_rtp_srtp::sdes::CryptoAttribute;
use std::sync::{Arc, Mutex};

use crate::ice::IceCredentials;
use crate::media_pipeline::{DirectionConfig, RtcpRelay, SecureSide};
use crate::sdp::{self, EngineMedia, IceRewrite, ImageRewrite, SecurityAdvertisement, TextRewrite};
use std::net::SocketAddr;

use super::{Engine, Leg, PipelineKind};

/// What the engine shows one party about the leg that faces it. Every SDP the engine hands a party is
/// built from one of these and [`present_leg`]: `offer` presents the far leg to B, `answer` the near
/// leg to A, and a re-offer or a reversed answer whichever leg faces the party it is *delivered to*.
/// The leg decides what is shown, not the verb — three hand-built presentations drifting apart is how
/// a re-offer came to hand B the offerer's own port.
pub(super) struct LegPresentation<'a> {
    /// The leg's engine endpoints (`c=`, `m=audio`, `a=rtcp`).
    pub(super) engine: EngineMedia,
    /// The leg's ICE posture (RFC 8839 §5).
    pub(super) ice: IceRewrite<'a>,
    /// The leg's audio transport security, or `None` to leave the input's transport as it is.
    pub(super) security: Option<SecurityAdvertisement>,
    /// The leg's bound RTCP mux state, when a `rtcp-mux` directive asked for it to be presented
    /// explicitly (RFC 5761); `None` mirrors the input.
    pub(super) mux_override: Option<bool>,
    /// The leg's RFC 4103 text stream.
    pub(super) text: TextRewrite,
    /// The leg's T.38 fax stream.
    pub(super) image: ImageRewrite,
    /// The leg's MCPTT floor-control stream.
    pub(super) floor: sdp::FloorRewrite<'a>,
    /// Which audio codecs the party is shown.
    pub(super) codec: CodecPresentation<'a>,
}

/// Which audio codecs a presented SDP lists.
pub(super) enum CodecPresentation<'a> {
    /// The input's own list, unchanged — a relay, where both parties share the codec.
    AsReceived,
    /// The offer-side codec policy (`codec-strip/mask/consume/offer/transcode/except`), as `offer`
    /// applies it to B.
    Policy(&'a sdp::CodecPolicy),
    /// Only the leg's own negotiated codec (plus its telephone-event PT). A transcoding call sends
    /// each party its own codec whatever the other one uses, so presenting the other party's list
    /// would offer a codec this leg never receives (RFC 3264 §6).
    Own {
        codec: &'a CodecSpec,
        telephone_event: Option<sdp::TelephoneEvent>,
    },
}

/// Rewrite `sdp` to present one leg, as described by `presentation`, and apply the profile's
/// rtpengine `replace` directives with that leg's advertised address. An unsupported `replace` token
/// is logged rather than silently ignored (pre-public-review B15).
pub(super) fn present_leg(
    sdp: &str,
    presentation: LegPresentation<'_>,
    replace: &[String],
    call_id: &str,
) -> Result<String, sdp::SdpError> {
    present_leg_in_receiver_numbers(sdp, presentation, (replace, &[]), call_id)
        .map(|(presented, _)| presented)
}

/// [`present_leg`], with the audio formats renumbered to the ones the receiving party has already
/// agreed (`profile.receiver_formats`, RFC 3264 §8.3.2), after the codec presentation has chosen what
/// is listed. Also returns what moved, as `(number before, number presented)`, which is the
/// translation between the two parties' numbers; empty when no number moved.
pub(super) fn present_leg_in_receiver_numbers(
    sdp: &str,
    presentation: LegPresentation<'_>,
    (replace, receiver_formats): (&[String], &[siphon_rtp_proto::AgreedFormat]),
    call_id: &str,
) -> Result<(String, Vec<(u8, u8)>), sdp::SdpError> {
    let advertised_ip = presentation.engine.advertised_ip;
    let presented = sdp::rewrite(
        sdp,
        presentation.engine,
        presentation.ice,
        presentation.security,
        presentation.mux_override,
        presentation.text,
        presentation.image,
    )?
    .sdp;
    // RFC 4566 §5.7: a passed-through video section keeps the connection it inherited from the
    // session line this rewrite just pointed at the engine.
    let mut presented = sdp::keep_passthrough_connection(sdp, &presented);
    presented = presentation.floor.apply(&presented);
    match presentation.codec {
        CodecPresentation::AsReceived => {}
        CodecPresentation::Policy(policy) => {
            if !policy.is_noop() {
                presented = sdp::apply_codec_policy(&presented, policy);
            }
        }
        CodecPresentation::Own {
            codec,
            telephone_event,
        } => {
            presented = sdp::force_answer_codec(&presented, codec, telephone_event);
        }
    }
    let sdp::Renumbered {
        sdp: presented,
        changes,
    } = sdp::renumber_to_receiver(&presented, receiver_formats)?;
    // rtpengine `replace`: rewrite the o= line to the leg's advertised address (topology hiding) —
    // the interface's advertised IP, not the bound one.
    let (replaced, unsupported_replace) =
        apply_replace_directives(&presented, replace, advertised_ip);
    if !unsupported_replace.is_empty() {
        tracing::warn!(
            %call_id,
            tokens = ?unsupported_replace,
            "ignoring unsupported rtpengine `replace` directive(s); only `origin` is honoured",
        );
    }
    Ok((replaced, changes))
}

/// The audio transport security the far leg presents to B. One rule for every SDP B is sent, so B is
/// never told two different things about one leg: a `dtls: off` downgrade forces plaintext
/// `RTP/AVP`; a DTLS-SRTP leg advertises the engine's fingerprint and `setup` (RFC 5764 / RFC 5763);
/// an SDES leg advertises the engine's own `a=crypto` (RFC 4568); anything else passes the input's
/// transport through.
pub(super) fn far_security(
    downgraded_to_plain: bool,
    dtls: Option<(sdp::Fingerprint, sdp::Setup)>,
    local_crypto: Option<CryptoAttribute>,
) -> Option<SecurityAdvertisement> {
    if downgraded_to_plain {
        Some(SecurityAdvertisement::Plain)
    } else if let Some((fingerprint, setup)) = dtls {
        Some(SecurityAdvertisement::Dtls {
            fingerprint,
            setup,
            tls_id: None,
        })
    } else {
        local_crypto.map(SecurityAdvertisement::Secure)
    }
}

/// The audio transport security the near leg presents to A. The mirror of [`far_security`], and it
/// had to become one: it could previously only ever say "plaintext" or "unchanged", which is why a
/// secure *offerer* was never terminated on this path.
///
/// * `near_dtls` set — the engine terminates A's DTLS-SRTP, so it **is** A's DTLS peer: advertise
///   its own fingerprint, the `a=setup` it settled on and the `a=tls-id` it assigned (RFC 5763 §5,
///   RFC 8842 §5.3), and strip A's own keying.
/// * `near_local_crypto` set — the engine minted its own SDES key for A, so it **is** A's
///   cryptographic far side: advertise that key and strip A's own (RFC 4568).
/// * otherwise, a secure far leg means the engine terminates SRTP there and A's side is plaintext:
///   force `RTP/AVP` and strip the other party's keying.
/// * otherwise, leave the transport alone.
pub(super) fn near_security(
    near_local_crypto: Option<CryptoAttribute>,
    near_dtls: Option<(sdp::Fingerprint, sdp::Setup, Option<String>)>,
    far_secure: bool,
) -> Option<SecurityAdvertisement> {
    if let Some((fingerprint, setup, tls_id)) = near_dtls {
        return Some(SecurityAdvertisement::Dtls {
            fingerprint,
            setup,
            tls_id,
        });
    }
    match near_local_crypto {
        Some(local) => Some(SecurityAdvertisement::Secure(local)),
        None => far_secure.then_some(SecurityAdvertisement::Plain),
    }
}

/// The `a=setup` and DTLS role the engine takes when it **answers** a DTLS-SRTP offer, following the
/// answer table of RFC 4145 §4.1 and RFC 5763 §5.
///
/// * `actpass` leaves the choice to the answerer. RFC 5763 §5 recommends `active`, which lets the
///   handshake run in parallel with the answer, so the engine is `active` unless a `dtls: passive`
///   directive asks for `passive`.
/// * `passive` makes the engine `active`.
/// * `active`, or no `a=setup` at all, makes it `passive`: "The default value of the setup attribute
///   in an offer/answer exchange is 'active' in the offer and 'passive' in the answer" (RFC 4145 §4.1).
/// * `holdconn` is answered `passive` too. RFC 4145 answers it with `holdconn`, but a DTLS-SRTP offer
///   carries `actpass` (RFC 8842 §5.2), and a passive engine never starts a handshake the offerer did
///   not ask for.
pub(super) fn answerer_dtls_setup(
    offered: Option<sdp::Setup>,
    directive: Option<DtlsDirective>,
) -> (sdp::Setup, siphon_rtp_dtls::DtlsRole) {
    let setup = match offered {
        Some(sdp::Setup::Actpass) => match directive {
            Some(DtlsDirective::Role(sdp::Setup::Passive)) => sdp::Setup::Passive,
            _ => sdp::Setup::Active,
        },
        Some(sdp::Setup::Passive) => sdp::Setup::Active,
        Some(sdp::Setup::Active | sdp::Setup::Holdconn) | None => sdp::Setup::Passive,
    };
    let role = match setup {
        sdp::Setup::Active => siphon_rtp_dtls::DtlsRole::Client,
        _ => siphon_rtp_dtls::DtlsRole::Server,
    };
    (setup, role)
}

/// A new unique `a=tls-id` value for a DTLS association the engine answers (RFC 8842 §5.3): 20 random
/// octets as 40 lowercase hex digits, inside the RFC 8842 §4 grammar of 20 to 255 characters from
/// ALPHA / DIGIT / `+` / `/` / `-` / `_`. `None` only when the OS random source fails, which the caller
/// refuses on rather than answering with a predictable value.
pub(super) fn generate_tls_id() -> Option<String> {
    let mut bytes = [0u8; 20];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// The engine's `a=setup` for the DTLS role it plays (RFC 4145 §4): the client is `active`, the
/// server `passive`.
pub(super) fn setup_for_role(role: siphon_rtp_dtls::DtlsRole) -> sdp::Setup {
    match role {
        siphon_rtp_dtls::DtlsRole::Client => sdp::Setup::Active,
        siphon_rtp_dtls::DtlsRole::Server => sdp::Setup::Passive,
    }
}

/// How the engine answers a DTLS-SRTP offerer it terminates: what A is shown (the engine's
/// fingerprint, its `a=setup` and its `a=tls-id`), the DTLS role the bridge runs, and A's own
/// fingerprint, which the handshake verifies.
pub(super) struct NearDtlsAnswer {
    presentation: (sdp::Fingerprint, sdp::Setup, Option<String>),
    role: siphon_rtp_dtls::DtlsRole,
    peer_fingerprint: sdp::Fingerprint,
    /// A's `a=tls-id` and the engine's, which identify the association with the fingerprint and
    /// the role (RFC 8842 §3.1).
    tls_ids: crate::dtls_bridge::SessionTlsIds,
}

impl NearDtlsAnswer {
    /// What A's answer presents.
    pub(super) fn presented(&self) -> &(sdp::Fingerprint, sdp::Setup, Option<String>) {
        &self.presentation
    }

    /// What the bridge is wired with: A's fingerprint, the settled role and the association's
    /// `a=tls-id` values.
    pub(super) fn wiring(
        &self,
    ) -> (
        &sdp::Fingerprint,
        siphon_rtp_dtls::DtlsRole,
        &crate::dtls_bridge::SessionTlsIds,
    ) {
        (&self.peer_fingerprint, self.role, &self.tls_ids)
    }

    /// What the call records for a renegotiation: the settled role and the engine's `a=tls-id`.
    pub(super) fn recorded(self) -> (siphon_rtp_dtls::DtlsRole, Option<String>) {
        (self.role, self.presentation.2)
    }
}

/// The secure-offerer checks an answer runs once its pipeline is resolved. A secure offerer (SDES or
/// DTLS) is terminated only by a pipeline that carries its keying: an offerer bridge, a transcrypt,
/// or the transcode twin of either. Anything else is refused, not answered `ok` with A's audio
/// relayed somewhere it should not go. `resolve_pipeline` already picked the shape, so this reads its
/// verdict rather than re-deriving the conditions. A terminated DTLS offerer then has its association
/// settled ([`near_dtls_answer`]).
pub(super) fn settle_secure_offerer(
    pipeline: super::PipelineKind,
    (near_sdes, near_dtls): (bool, Option<&super::NearDtls>),
    far_secure: bool,
    (reversed, profile, engine_fingerprint): (bool, &ProfileFlags, Option<sdp::Fingerprint>),
) -> Result<Option<NearDtlsAnswer>, Box<siphon_rtp_proto::CmdResult>> {
    let near_sdes_carried = matches!(
        pipeline,
        super::PipelineKind::SrtpOfferer
            | super::PipelineKind::SrtpOffererMedia
            | super::PipelineKind::SrtpTranscrypt
            | super::PipelineKind::SrtpTranscryptMedia
            | super::PipelineKind::DtlsTranscrypt
            | super::PipelineKind::DtlsTranscryptMedia
    );
    if (near_sdes && !near_sdes_carried)
        || (near_dtls.is_some()
            && !matches!(
                pipeline,
                super::PipelineKind::DtlsOfferer
                    | super::PipelineKind::DtlsOffererMedia
                    | super::PipelineKind::DtlsOffererTranscrypt
                    | super::PipelineKind::DtlsOffererTranscryptMedia
                    | super::PipelineKind::DtlsBothMedia
                    | super::PipelineKind::DtlsBoth
            ))
    {
        // Naming the *actual* obstacle matters here, because neither "both parties are secure" nor
        // "the call needs the audio decoded" is one any more: an SDES↔SDES pair is carried by
        // `SrtpTranscrypt` or its transcode twin, a secure caller toward a plain callee by an
        // offerer bridge or its transcode twin, whichever keying it used, an SDES and a DTLS party by
        // `DtlsOffererTranscrypt` / `DtlsTranscrypt` or their twins, and two DTLS parties by
        // `DtlsBoth` or its twin `DtlsBothMedia`. A resolver that left a secure offerer on any other kind is a bug, refused
        // here rather than answered with the offerer's keying carried nowhere.
        let why = "both parties are secure and the pair resolved to a pipeline that does not \
                   carry the offerer's keying";
        let supported = if far_secure {
            "two SDES parties, an SDES and a DTLS party, or two DTLS parties are bridged as a \
             transcrypt, and transcoded as one where the call needs the decoded audio"
        } else {
            "a secure caller toward a plain callee is bridged, or transcoded where the call needs \
             the decoded audio"
        };
        return Err(Box::new(siphon_rtp_proto::CmdResult::Error {
            reason: format!("answer: secure-offerer-unsupported: {why}; {supported}"),
        }));
    }
    near_dtls
        .map(|near| near_dtls_answer(near, reversed, profile, engine_fingerprint))
        .transpose()
}

/// Settle a terminated DTLS offerer's association for an answer. B answering: the engine is A's
/// answerer, so its role follows the RFC 4145 §4.1 answer table, with a `dtls` directive choosing only
/// where A's `actpass` leaves the choice open ([`answerer_dtls_setup`]). A kept association keeps its
/// roles instead: B answering A's `actpass` re-offer (RFC 8842 §5.5), or A answering B's re-offer,
/// whose answer already settled the role on the call. A directive never overrides a role in force,
/// which would force a new handshake mid-call.
pub(super) fn near_dtls_answer(
    near: &super::NearDtls,
    reversed: bool,
    profile: &ProfileFlags,
    engine_fingerprint: Option<sdp::Fingerprint>,
) -> Result<NearDtlsAnswer, Box<siphon_rtp_proto::CmdResult>> {
    let Some(fingerprint) = engine_fingerprint else {
        return Err(Box::new(super::error_result(
            "DTLS-SRTP answer",
            &"engine has no DTLS certificate",
        )));
    };
    let (setup, role) = match (reversed, near.role, near.peer_setup) {
        (true, Some(role), _) | (false, Some(role), Some(sdp::Setup::Actpass)) => {
            (setup_for_role(role), role)
        }
        _ => answerer_dtls_setup(near.peer_setup, dtls_directive(profile)),
    };
    // RFC 8842 §5.3: an offer carrying `a=tls-id` gets a new unique value in the answer, and an offer
    // without one gets none ("the answerer MUST NOT insert a 'tls-id' attribute"). A value the engine
    // already assigned to this association is re-presented, never replaced.
    let tls_id = match near.peer_tls_id {
        None => None,
        Some(_) => match near.local_tls_id.clone().or_else(generate_tls_id) {
            Some(tls_id) => Some(tls_id),
            None => {
                return Err(Box::new(super::error_result(
                    "DTLS-SRTP answer",
                    &"no random source for a=tls-id",
                )))
            }
        },
    };
    Ok(NearDtlsAnswer {
        tls_ids: crate::dtls_bridge::SessionTlsIds {
            peer: near.peer_tls_id.clone(),
            local: tls_id.clone(),
        },
        presentation: (fingerprint, setup, tls_id),
        role,
        peer_fingerprint: near.peer_fingerprint.clone(),
    })
}

/// The ICE posture an **offer** presents for the far leg (RFC 8839 §5): `a=ice-mismatch` when the call
/// holds no credentials because the offerer's SDP was altered in transit (§5.3, so it stops waiting for
/// checks that will never come); the offerer's ICE stripped when `ice: remove` took ICE off the far
/// leg; ICE re-originated with the engine's credentials and the leg's gathered candidates when the
/// call has credentials (`lite` says whether as the ICE-lite responder or as a full agent, RFC 8445
/// §5.1.1); otherwise passed through.
///
/// `far_ice_removed` wins over the credentials. Under `remove` they exist only for an ICE offerer,
/// which still needs the engine's `a=ice-ufrag`/`a=ice-pwd` in its answer to use ICE at all (RFC 8839
/// §4.2.5) — they belong to the near leg, and presenting them to B would put ICE on the one leg the
/// directive keeps it off.
pub(super) fn offer_ice_rewrite<'a>(
    credentials: Option<&'a IceCredentials>,
    candidates: &'a [siphon_rtp_ice::Candidate],
    lite: bool,
    mismatch: bool,
    far_ice_removed: bool,
) -> IceRewrite<'a> {
    match credentials {
        None if mismatch => IceRewrite::Mismatch,
        _ if far_ice_removed => IceRewrite::Strip,
        Some(credentials) => IceRewrite::Reoriginate(sdp::IceAdvertisement {
            lite,
            ufrag: credentials.ufrag.as_str(),
            pwd: credentials.pwd.as_str(),
            candidates,
        }),
        None => IceRewrite::Keep,
    }
}

/// The credentials an answer may present: ICE is answered only to a party that offered it (RFC 8839
/// §4.2: an answer carries ICE only in reply to an offer that did), and the engine mints credentials
/// for the call under `ice: force` toward B alone. The answer goes to A (`near_remote_ice` says
/// whether A offered ICE), or to B when A answers B's re-offer (`reversed`, `info` is that offer).
pub(super) fn answered_ice<'a>(
    credentials: &'a Option<IceCredentials>,
    reversed: bool,
    near_remote_ice: &Option<IceCredentials>,
    info: &sdp::MediaInfo,
) -> Option<&'a IceCredentials> {
    credentials.as_ref().filter(|_| {
        if reversed {
            info.is_ice()
        } else {
            near_remote_ice.is_some()
        }
    })
}

/// The ICE posture `answer` presents for a leg, and so the one a leg re-presented as it was answered
/// keeps: ICE re-originated with the engine's credentials and the leg's candidates (as the lite
/// responder when `lite`, RFC 8445 §5.1.1) when the call has credentials (its ICE posture was decided
/// at offer), stripped otherwise.
pub(super) fn answer_ice_rewrite<'a>(
    credentials: Option<&'a IceCredentials>,
    candidates: &'a [siphon_rtp_ice::Candidate],
    lite: bool,
) -> IceRewrite<'a> {
    match credentials {
        Some(credentials) => IceRewrite::Reoriginate(sdp::IceAdvertisement {
            lite,
            ufrag: credentials.ufrag.as_str(),
            pwd: credentials.pwd.as_str(),
            candidates,
        }),
        // No credentials: the party offered no ICE (or its ICE was altered in transit), and an answer
        // carries ICE only in reply to an offer that did (RFC 8839 §4.2), so the other party's is
        // not echoed to it.
        None => IceRewrite::Strip,
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// [`offer_ice_rewrite`] for this engine: `a=ice-lite` only while the lite responder serves its legs.
    pub(super) fn offer_ice_presentation<'a>(
        &self,
        credentials: Option<&'a IceCredentials>,
        candidates: &'a [siphon_rtp_ice::Candidate],
        mismatch: bool,
        far_ice_removed: bool,
    ) -> IceRewrite<'a> {
        offer_ice_rewrite(
            credentials,
            candidates,
            self.advertises_lite(),
            mismatch,
            far_ice_removed,
        )
    }

    /// [`answer_ice_rewrite`] for this engine: `a=ice-lite` only while the lite responder serves its legs.
    pub(super) fn answer_ice_presentation<'a>(
        &self,
        credentials: Option<&'a IceCredentials>,
        candidates: &'a [siphon_rtp_ice::Candidate],
    ) -> IceRewrite<'a> {
        answer_ice_rewrite(credentials, candidates, self.advertises_lite())
    }
}

/// The `a=setup` the engine puts in an **offer** for a DTLS-SRTP leg: `actpass` (RFC 5763 §5), or
/// the role a control `dtls: passive|active|actpass` directive asks for (RFC 4145 §4). Subsequent
/// offers included — RFC 8842 §5.5 has an offerer that keeps the existing association still send
/// `actpass`; the unchanged fingerprint is what says "same association", not a pinned role.
pub(super) fn offered_dtls_setup(directive: Option<DtlsDirective>) -> sdp::Setup {
    match directive {
        Some(DtlsDirective::Role(role)) => role,
        _ => sdp::Setup::Actpass,
    }
}

/// Parse rtpengine codec-manipulation flags into a [`sdp::CodecPolicy`] for the SDP offered to the
/// far side. The NG/JSON front-ends flatten the `codec` dictionary
/// (`docs/ng_control_protocol.md`) into `codec-<op>-<NAME>` flag strings, which map as:
/// - `codec-strip-X` — remove X from the offer. A leg whose first codec was stripped follows B's
///   answer like any other ([`held_on_withheld_codec`]); a stripped codec is still one the near leg
///   may end up on when B answers a codec A never offered, which is *not* rtpengine's "remove it, I
///   do not want it".
/// - `codec-mask-X` / `codec-consume-X` — remove X from the offer but keep it usable near-side for
///   transcoding. Removing A's own codec from what B is offered is read as exactly that request: the
///   answer-time adoption of B's selection is skipped and the near side keeps X, which engages the
///   transcoder because the near/far codecs then differ (see [`negotiated_near_codec`], which also
///   settles what A is held on when the engine cannot transcode X).
/// - `codec-transcode-X` — add X to the offer; the transcoder engages when the far side selects it.
/// - `codec-except-X` / `codec-accept-X` — a keep-list: X is never stripped (the exception to
///   `strip-all` / `mask-all`).
/// - `codec-offer-X` — a whitelist that sets the far offer's codec order (only the listed codecs, in
///   flag order; the first is preferred).
/// - the special value `all` / `full` on strip/mask removes every codec except the keep-list.
///
/// Unknown / not-yet-encodable `transcode` targets are skipped so a forced codec never fails the call
/// at answer. Names are matched case-insensitively (stored uppercased).
pub(super) fn parse_codec_flags(flags: &[String]) -> sdp::CodecPolicy {
    let mut policy = sdp::CodecPolicy::default();
    for flag in flags {
        if let Some(name) = flag
            .strip_prefix("codec-strip-")
            .or_else(|| flag.strip_prefix("codec-mask-"))
            .or_else(|| flag.strip_prefix("codec-consume-"))
        {
            if flag.starts_with("codec-strip-") {
                policy.stripped.push(name.to_ascii_uppercase());
            }
            // The special value `all` / `full` sweeps every codec (bar the keep-list).
            if name.eq_ignore_ascii_case("all") || name.eq_ignore_ascii_case("full") {
                policy.remove_all = true;
            } else {
                policy.remove.push(name.to_ascii_uppercase());
            }
        } else if let Some(name) = flag
            .strip_prefix("codec-except-")
            .or_else(|| flag.strip_prefix("codec-accept-"))
        {
            policy.keep.push(name.to_ascii_uppercase());
        } else if let Some(name) = flag.strip_prefix("codec-offer-") {
            policy.order.push(name.to_ascii_uppercase());
        } else if let Some(name) = flag.strip_prefix("codec-transcode-") {
            policy.add.extend(transcode_codec_specs(name));
        }
    }
    policy
}

/// Whether a leg whose first codec `primary` the policy took out of the far offer is held on it, so
/// the call transcodes whatever B answers: yes for `mask`, `consume` and an `offer` whitelist, which
/// ask for exactly that, and no for `strip`, which only removes. A codec named by both is stripped.
pub(super) fn held_on_withheld_codec(policy: &sdp::CodecPolicy, primary: &CodecSpec) -> bool {
    !policy.stripped.iter().any(|name| {
        name == "ALL" || name == "FULL" || name.eq_ignore_ascii_case(&primary.encoding_name)
    })
}

/// A conventional dynamic RTP payload type for Opus. Not registered — RFC 7587 §7 makes Opus a
/// dynamic payload type — but 111 is what WebRTC endpoints offer in practice, so using it keeps the
/// engine's offer familiar to the peers most likely to answer it. Distinct from the 96 the other
/// dynamic entries in [`transcode_codec_specs`] use, so an offer can carry both.
pub(super) const OPUS_DYNAMIC_PAYLOAD_TYPE: u8 = 111;

/// Map a `codec-transcode-<NAME>` target to the [`CodecSpec`]s the engine offers for it, each one
/// the engine can both advertise and **encode** (so the forced transcode does not fail at answer).
/// Static codecs use their RFC 3551 payload type; dynamic ones use a conventional number, which
/// `sdp::apply_codec_policy` moves when the offer already uses it.
///
/// One spec for every codec but the AMR pair, which is offered in both of its payload formats,
/// bandwidth-efficient first (`sdp::offered_amr`).
///
/// Empty for an unknown name, and — crucially — for a *known* name the codec factory cannot actually
/// build an encoder for. That is enforced by probing [`factory::encoder_for`] rather than by a
/// hand-maintained list, so this table can never drift into advertising a transcode target that fails
/// at answer: AMR-WB without the `amr` build feature simply drops out, and lights up on its own once
/// the factory can serve it (which is exactly how Opus arrived, with no edit here).
pub(super) fn transcode_codec_specs(name: &str) -> Vec<CodecSpec> {
    let upper = name.to_ascii_uppercase();
    // (payload type, RTP clock, rtpmap channels, ptime): the last two are per-codec, not universal —
    // Opus signals `opus/48000/2` (RFC 7587 §7) even for a mono stream.
    let (payload_type, clock_rate_hz, channels, ptime_ms) = match upper.as_str() {
        "PCMU" => (0u8, 8000u32, 1u8, 20u8),
        "PCMA" => (8, 8000, 1, 20),
        "G722" => (9, 8000, 1, 20),
        "GSM" => (3, 8000, 1, 20),
        "G726-32" => (96, 8000, 1, 20),
        "AMR-WB" => return encodable(sdp::offered_amr([96, 97], &upper, 16000).to_vec()),
        "AMR" => return encodable(sdp::offered_amr([98, 99], &upper, 8000).to_vec()),
        // The engine's own offer (`sdp::offered_evs`): present only in a build whose factory has an
        // EVS encoder, which is the `evs` feature.
        "EVS" => return encodable(vec![sdp::offered_evs(sdp::EVS_OFFERED_PAYLOAD_TYPE)]),
        // RFC 7587: 48 kHz clock (§4.1), rtpmap channel count 2 (§7 — normalised by `CodecSpec::new`
        // regardless), 20 ms default ptime (§6.1). The engine's egress is mono, declared as
        // `sprop-stereo=0` by `sdp::egress_fmtp_line`.
        "OPUS" => (
            OPUS_DYNAMIC_PAYLOAD_TYPE,
            siphon_rtp_codec::factory::OPUS_CLOCK_RATE_HZ,
            siphon_rtp_codec::factory::OPUS_RTPMAP_CHANNELS,
            20,
        ),
        _ => return Vec::new(),
    };
    encodable(vec![CodecSpec::new(
        payload_type,
        &upper,
        clock_rate_hz,
        channels,
        ptime_ms,
    )])
}

/// Advertise only what the engine can genuinely encode, see [`transcode_codec_specs`].
fn encodable(mut specs: Vec<CodecSpec>) -> Vec<CodecSpec> {
    specs.retain(|spec| factory::encoder_for(spec).is_ok());
    specs
}

/// The explicit ICE posture requested by the control `profile.ice` field (rtpengine `ICE=…`),
/// overriding the SDP-derived default (mirror the offer). `None` ⇒ no directive, mirror the offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IceDirective {
    /// `force` / `force-relay` — advertise engine ICE-lite regardless of whether the offer carried
    /// ICE (RFC 8445). `force-relay` (relay-only candidates) degrades to `force`: the engine has no
    /// TURN allocator, so only its host candidate is offered — documented in `docs/control/json.md`.
    Force,
    /// `remove` — present the far leg without ICE: strip the offerer's ICE from B's offer and advertise
    /// none there (RFC 8839 §5). The near leg keeps the engine's ICE toward an ICE offerer, which
    /// cannot use ICE unless its answer carries it (RFC 8839 §4.2.5); a takeover leg is the exception.
    Remove,
}

/// Parse `profile.ice` (case/space-insensitive). An unknown token yields `None` (no override), so a
/// controller cannot silently disable ICE with a typo.
pub(super) fn ice_directive(profile: &ProfileFlags) -> Option<IceDirective> {
    match profile.ice.as_deref()?.trim().to_ascii_lowercase().as_str() {
        "force" | "force-relay" => Some(IceDirective::Force),
        "remove" => Some(IceDirective::Remove),
        _ => None,
    }
}

/// The candidates of one ICE component, for the checklist that component's agent forms.
pub(super) fn filter_component(
    candidates: &[siphon_rtp_ice::Candidate],
    component: u16,
) -> Vec<siphon_rtp_ice::Candidate> {
    candidates
        .iter()
        .filter(|candidate| candidate.component == component)
        .cloned()
        .collect()
}

/// A fresh RFC 8445 §5.2 tie-breaker from the OS CSPRNG. Unlike the consent driver's derived value
/// this one really is security-relevant — it decides who wins a role conflict — so it must not be
/// predictable from the endpoint id. Falls back to a fixed value only if the RNG is unavailable, in
/// which case a conflict resolves deterministically rather than not at all.
pub(super) fn ice_tie_breaker() -> u64 {
    let mut bytes = [0u8; 8];
    match getrandom::fill(&mut bytes) {
        Ok(()) => u64::from_be_bytes(bytes),
        Err(_) => 1,
    }
}

/// The peer's own ICE credentials from a parsed offer/answer — what an outbound connectivity check
/// toward that peer is addressed with and signed by (RFC 8445 §7.1.2), as opposed to
/// [`Call::ice`], which is the engine's identity. Both attributes are mandatory together (RFC 8839
/// §5.4), so a peer that signalled only one of them has no usable credential and is treated as
/// having offered none — the leg keeps the responder and simply runs no consent.
pub(super) fn peer_ice_credentials(info: &sdp::MediaInfo) -> Option<IceCredentials> {
    match (info.ice_ufrag.as_ref(), info.ice_pwd.as_ref()) {
        (Some(ufrag), Some(pwd)) => Some(IceCredentials {
            ufrag: ufrag.clone(),
            pwd: pwd.clone(),
        }),
        _ => None,
    }
}

/// The explicit DTLS-SRTP posture requested by the control `profile.dtls` field (rtpengine `DTLS=…`)
/// for a secure (`UDP/TLS/RTP/SAVP[F]`) far leg, overriding the hardcoded offerer role. `None` ⇒ no
/// directive (the RFC 5763 §5 default, `a=setup:actpass`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DtlsDirective {
    /// `off` — no DTLS-SRTP; the far leg is advertised plaintext `RTP/AVP` (RFC 3264) even when a
    /// UDP/TLS transport was requested.
    Off,
    /// `passive` / `active` / `actpass` — advertise DTLS with this `a=setup` role (RFC 4145 §4).
    Role(sdp::Setup),
}

/// Parse `profile.dtls` (case/space-insensitive). An unknown token yields `None` (keep the default
/// `actpass` offerer role).
pub(super) fn dtls_directive(profile: &ProfileFlags) -> Option<DtlsDirective> {
    match profile
        .dtls
        .as_deref()?
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "off" => Some(DtlsDirective::Off),
        "passive" => Some(DtlsDirective::Role(sdp::Setup::Passive)),
        "active" => Some(DtlsDirective::Role(sdp::Setup::Active)),
        "actpass" => Some(DtlsDirective::Role(sdp::Setup::Actpass)),
        _ => None,
    }
}

/// Decide how a call's media is carried once answered: an SRTP bridge (secure far leg), the
/// userspace media slow path (transcode requested or recording on), or the in-datapath plain relay.
/// Whether two specs name the same negotiated codec: the `a=rtpmap` encoding name (case-insensitive,
/// RFC 4566 §6), the RTP clock rate and the channel count. Deliberately **not** the payload type — the
/// two sides of a call may number the same codec differently, and it is the encoding, not the number,
/// that decides whether a transcoder is needed.
pub(super) fn same_codec(left: &CodecSpec, right: &CodecSpec) -> bool {
    left.encoding_name
        .eq_ignore_ascii_case(&right.encoding_name)
        && left.clock_rate_hz == right.clock_rate_hz
        && left.channels == right.channels
}

/// Why the engine cannot transcode between `near` and `far`, or `None` when it can: the first of the
/// two codecs it has no decoder or no encoder for, with the codec factory's own reason. A transcoding
/// call runs both codecs in both directions, so one missing half is enough.
pub(super) fn cannot_bridge(near: &CodecSpec, far: &CodecSpec) -> Option<String> {
    [near, far].into_iter().find_map(|codec| {
        let missing = factory::decoder_for(codec)
            .err()
            .or_else(|| factory::encoder_for(codec).err())?;
        Some(format!("{}: {missing}", describe_codec(codec)))
    })
}

/// A codec as an operator reads it in an SDP: `<encoding>/<clock rate> (payload type <n>)`.
pub(super) fn describe_codec(codec: &CodecSpec) -> String {
    format!(
        "{}/{} (payload type {})",
        codec.encoding_name, codec.clock_rate_hz, codec.payload_type
    )
}

/// Build one transcode direction's config: decode the ingress codec, encode the egress codec, and
/// (when recording) capture the decoded ingress audio. Fails if either codec is unimplemented.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_direction(
    ingress_endpoint: EndpointId,
    accepted_source: SourceFilter,
    egress_endpoint: EndpointId,
    egress_dst: std::net::SocketAddr,
    ingress_codec: &CodecSpec,
    egress_codec: &CodecSpec,
    (telephone_event_in, comfort_noise_in): (Option<u8>, Option<u8>),
    telephone_event_out: Option<u8>,
    noise_suppression: bool,
    echo: crate::media_pipeline::EchoProfile,
    beep_detection: bool,
    beep_cadence_guard_ms: Option<u32>,
) -> Result<DirectionConfig, String> {
    // Name the codec (and which half of the transcode wanted it) in the failure: the factory's error
    // holds a `&'static str`, so on its own it says only "unsupported", leaving an operator to guess
    // which leg's codec the engine could not build.
    let decoder = factory::decoder_for(ingress_codec).map_err(|error| {
        format!(
            "cannot decode the ingress codec {}: {error}",
            describe_codec(ingress_codec)
        )
    })?;
    let encoder = factory::encoder_for(egress_codec).map_err(|error| {
        format!(
            "cannot encode the egress codec {}: {error}",
            describe_codec(egress_codec)
        )
    })?;
    Ok(DirectionConfig {
        ingress_endpoint,
        accepted_source,
        egress_endpoint,
        egress_dst,
        decoder,
        encoder,
        egress_ssrc: random_ssrc(),
        egress_payload_type: egress_codec.payload_type,
        telephone_event_in,
        comfort_noise_in,
        telephone_event_out,
        // The suppressor is built (and rate-gated) inside `Direction::new` from the decoder's native
        // rate; carry only the request here. Inert unless the ingress rate is 8/16 kHz.
        noise_suppression,
        // Likewise the canceller: built and rate-gated in `Direction::new`, so only the request and
        // its posture (search window or long tail, residual post-filter) travel here.
        echo,
        // The detector is built (and rate-gated) inside `Direction::new` from the decoder's native
        // rate; carry only the request and the optional cadence-guard override here.
        beep_detection,
        beep_cadence_guard_ms,
        // A 2-party leg's echo cancellation is symmetric: both directions cancel, so each must also
        // produce the far-end reference the other reads (the audio it sends toward its party). Hence
        // `produce_echo_reference == echo.enabled` here — the two are only ever set apart for a
        // (future) single-leg asymmetric AEC or in the integration tests.
        produce_echo_reference: echo.enabled,
        // The G.107 codec class of the stream this direction decodes (the ingress codec), for the MOS
        // in its periodic quality report — mapped the same way as the HEP QoS / conference paths.
        ingress_mos_codec: crate::conference::hep_codec_for_name(&ingress_codec.encoding_name),
        // A second source on the stream gets a decoder built from the same codec.
        ingress_codec: Some(ingress_codec.clone()),
    })
}

/// The two directions of a two-party transcoding call, described once: A→B decodes the near leg's
/// codec and encodes the far leg's toward B, B→A the reverse. Each side's gate and destination are
/// resolved by the caller (the answer's effective addresses, or a snapshot's signalled ones).
pub(super) struct TranscodePair<'a> {
    pub(super) near_endpoint: EndpointId,
    pub(super) near_source: SourceFilter,
    pub(super) near_dst: std::net::SocketAddr,
    pub(super) far_endpoint: EndpointId,
    pub(super) far_source: SourceFilter,
    pub(super) far_dst: std::net::SocketAddr,
    pub(super) near_codec: &'a CodecSpec,
    pub(super) far_codec: &'a CodecSpec,
    pub(super) near_telephone_event: Option<u8>,
    pub(super) far_telephone_event: Option<u8>,
    /// Each party's negotiated RFC 3389 comfort-noise payload type, if any.
    pub(super) near_comfort_noise: Option<u8>,
    pub(super) far_comfort_noise: Option<u8>,
    pub(super) noise_suppression: bool,
    pub(super) echo: crate::media_pipeline::EchoProfile,
    pub(super) beep_detection: bool,
    pub(super) beep_cadence_guard_ms: Option<u32>,
}

/// Build both directions of `pair`, A→B first. A failure names the direction that could not be
/// built (`"A→B"` or `"B→A"`) alongside the reason, so the caller can put it in its own context.
pub(super) fn build_transcode_pair(
    pair: &TranscodePair<'_>,
) -> Result<(DirectionConfig, DirectionConfig), (&'static str, String)> {
    let a_to_b = build_direction(
        pair.near_endpoint,
        pair.near_source,
        pair.far_endpoint,
        pair.far_dst,
        pair.near_codec,
        pair.far_codec,
        (pair.near_telephone_event, pair.near_comfort_noise),
        pair.far_telephone_event,
        pair.noise_suppression,
        pair.echo,
        pair.beep_detection,
        pair.beep_cadence_guard_ms,
    )
    .map_err(|reason| ("A→B", reason))?;
    let b_to_a = build_direction(
        pair.far_endpoint,
        pair.far_source,
        pair.near_endpoint,
        pair.near_dst,
        pair.far_codec,
        pair.near_codec,
        (pair.far_telephone_event, pair.far_comfort_noise),
        pair.near_telephone_event,
        pair.noise_suppression,
        pair.echo,
        pair.beep_detection,
        pair.beep_cadence_guard_ms,
    )
    .map_err(|reason| ("B→A", reason))?;
    Ok((a_to_b, b_to_a))
}

/// How the companion RTCP relays of a transcoding call with a secure far (B) party are keyed.
pub(super) enum RtcpKeying {
    /// With the SDES leg the call already holds.
    Leg(Arc<Mutex<SecureLeg>>),
    /// With **both** parties' legs, for a secure↔secure call: each relay decrypts under the party it
    /// faces and re-encrypts under the party it forwards to, which is what the RTP directions do.
    BothLegs {
        near: Arc<Mutex<SecureLeg>>,
        far: Arc<Mutex<SecureLeg>>,
    },
    /// With the **offerer's** leg alone, for a secure caller toward a plain callee: A's SRTCP is
    /// decrypted on its way to B, and B's RTCP encrypted on its way to A.
    NearLeg(Arc<Mutex<SecureLeg>>),
    /// Pending until the DTLS handshake delivers a leg; the relays drop until then (RFC 5764).
    Pending,
}

impl super::install::AnswerWiring<'_> {
    /// The secure RTCP relays of the companion RTCP endpoints, each gated to its peer's effective
    /// source: A's toward B's signalled RTCP address, B's toward `a_rtcp`.
    pub(super) fn rtcp_relays(
        &self,
        near_rtcp: EndpointId,
        far_rtcp: EndpointId,
        a_rtcp: std::net::SocketAddr,
        keying: &RtcpKeying,
    ) -> Vec<RtcpRelay> {
        secure_rtcp_relays(
            near_rtcp,
            bridge_source_filter(
                self.profile,
                self.near_gate_rtcp.unwrap_or(a_rtcp),
                self.latch_off.near,
            ),
            self.info.remote_rtcp,
            far_rtcp,
            bridge_source_filter(self.profile, self.far_gate_rtcp, self.latch_off.far),
            a_rtcp,
            keying,
        )
    }
}

/// The two companion (non-muxed) RTCP relays of a transcoding call whose far (B) party is secure:
/// A's RTCP encrypted toward B, B's SRTCP decrypted toward A (RFC 3711; RFC 5761 keeps RTCP on its
/// own port). The caller redirects both endpoints to the actor.
#[allow(clippy::too_many_arguments)]
pub(super) fn secure_rtcp_relays(
    near_rtcp: EndpointId,
    near_source: SourceFilter,
    far_dst: std::net::SocketAddr,
    far_rtcp: EndpointId,
    far_source: SourceFilter,
    near_dst: std::net::SocketAddr,
    keying: &RtcpKeying,
) -> Vec<RtcpRelay> {
    let toward_far = RtcpRelay::new(near_rtcp, near_source, far_rtcp, far_dst).from_party(true);
    let toward_near = RtcpRelay::new(far_rtcp, far_source, near_rtcp, near_dst).from_party(false);
    match keying {
        RtcpKeying::Leg(leg) => vec![
            toward_far.with_secure_egress(leg.clone()),
            toward_near.with_secure_ingress(leg.clone()),
        ],
        // A→B: A's SRTCP in under A's key, out under B's. B→A: the mirror. `RtcpRelay::relay`
        // already runs unprotect→protect, so a transcrypt needs no new relay logic — only both
        // sides named.
        RtcpKeying::BothLegs { near, far } => vec![
            toward_far
                .with_secure_ingress(near.clone())
                .with_secure_egress(far.clone()),
            toward_near
                .with_secure_ingress(far.clone())
                .with_secure_egress(near.clone()),
        ],
        RtcpKeying::NearLeg(near) => vec![
            toward_far.with_secure_ingress(near.clone()),
            toward_near.with_secure_egress(near.clone()),
        ],
        RtcpKeying::Pending => vec![
            toward_far.with_pending_secure(SecureSide::Egress),
            toward_near.with_pending_secure(SecureSide::Ingress),
        ],
    }
}

/// Apply the supported rtpengine `replace` directives to `sdp`, returning the rewritten SDP and the
/// list of requested tokens that were **not** applied.
///
/// Only `origin` is implemented (rewrite the `o=` line's unicast-address to the engine's advertised
/// address for topology hiding, RFC 4566 §5.2). Every other rtpengine `replace` token
/// (`session-connection`, `session-name`, `zero-address`, `SDES`, `force-increment-sdp-ver`, …) is a
/// recognized directive we do not yet honour; rather than silently swallow it (pre-public-review B15)
/// it is returned so the caller surfaces it in a `warn!`. Token matching is ASCII-case-insensitive.
pub(super) fn apply_replace_directives(
    sdp: &str,
    replace: &[String],
    advertised_ip: std::net::IpAddr,
) -> (String, Vec<String>) {
    let mut rewrite_origin = false;
    let mut unsupported = Vec::new();
    for token in replace {
        if token.eq_ignore_ascii_case("origin") {
            rewrite_origin = true;
        } else {
            unsupported.push(token.clone());
        }
    }
    let sdp = if rewrite_origin {
        sdp::rewrite_origin(sdp, advertised_ip)
    } else {
        sdp.to_string()
    };
    (sdp, unsupported)
}

/// A fresh SSRC for a synthesized (transcoded) egress stream, from the OS CSPRNG (RFC 3550 §8 wants
/// a random SSRC). Falls back to a fixed value if the CSPRNG is unavailable — never panics.
pub(super) fn random_ssrc() -> u32 {
    let mut bytes = [0u8; 4];
    if getrandom::fill(&mut bytes).is_err() {
        return 0x5310_0000; // "SIP0" — a stable fallback when the CSPRNG is unavailable
    }
    u32::from_be_bytes(bytes)
}

/// Resolve the rtpengine `rtcp-mux` directive list into the `(near_mux, far_mux)` decision for a
/// call (RFC 5761). `offered` is whether the offer's SDP carried `a=rtcp-mux` (the near side's
/// intent). The first recognised directive wins; an empty/unknown list mirrors the offer.
///
/// - `offer` / `require`: force mux on the generated (far) SDP → 1 far port. The near side follows
///   the offer (mux iff it was offered).
/// - `demux`: present separate RTCP to the far side (2 far ports, strip `a=rtcp-mux`) while the near
///   side stays as offered — the engine bridges a muxed access leg to a non-muxed core.
/// - `reject` / `remove`: no mux either side → 2 ports both sides, `a=rtcp-mux` stripped.
/// - `accept` (or no directive): mirror the offer on both sides (the default behaviour).
pub(super) fn resolve_rtcp_mux(offered: bool, directives: &[String]) -> (bool, bool) {
    for directive in directives {
        match directive.as_str() {
            "offer" | "require" => return (offered, true),
            "demux" => return (offered, false),
            "reject" | "remove" => return (false, false),
            "accept" => return (offered, offered),
            _ => continue,
        }
    }
    (offered, offered)
}

/// Apply an rtpengine `received-from` source hint to a leg's SDP-signalled address: when `hint` is
/// set (the real post-NAT source IP the SIP proxy saw the request come from), return the signalled
/// **port** paired with the hint IP; otherwise the signalled address unchanged. Only the IP the
/// source gate keys on is overridden — never the port (the media port differs from the signalling
/// port), and never the gate *policy* (Exact/Subnet/Any is still chosen by `ingress_rule` /
/// `bridge_source_filter` from the profile flags). This tightens the NAT case: a UA whose `c=`
/// advertised a private (unusable) address is gated precisely to its NAT's public IP rather than
/// forced onto a symmetric/any gate (docs/security-and-nat.md §4 layer 2, RFC 3264).
pub(super) fn apply_received_from(
    signalled: Option<std::net::SocketAddr>,
    hint: Option<std::net::IpAddr>,
) -> Option<std::net::SocketAddr> {
    match (signalled, hint) {
        (Some(addr), Some(ip)) => Some(std::net::SocketAddr::new(ip, addr.port())),
        (addr, _) => addr,
    }
}

/// A peer's media address with its `received-from` hint folded in: the hint IP with the signalled
/// port, or the signalled address when there is no hint. The one rule every path that gates or
/// aims at a peer by its SDP uses — the two-party answer (both legs), and a conference seat — so
/// the gate and the pre-latch destination cannot drift apart between them.
pub(super) fn peer_media_address(
    signalled: std::net::SocketAddr,
    hint: Option<std::net::IpAddr>,
) -> std::net::SocketAddr {
    apply_received_from(Some(signalled), hint).unwrap_or(signalled)
}

/// The source-address gate for an SRTP-bridge leg, mirroring [`ingress_rule`]'s policy: an exact
/// source-IP gate by default (the tightest RTPBleed defence), the signalled /24 (v4) or /64 (v6)
/// under `subnet-source`, or any source under `symmetric`. The bridge enforces this itself because
/// the `Redirect` path bypasses the datapath's Forward-path source gate (docs/security-and-nat.md
/// §4 layer 2).
///
/// `asymmetric` is the leg's own bit (`LegLatchOff`): a leg that never learns takes no `symmetric`
/// posture from the profile of the other party, so it is never opened to any source (RTPbleed
/// class): it gets the exact IP, or the subnet under `subnet-source`.
pub(super) fn bridge_source_filter(
    profile: &ProfileFlags,
    addr: std::net::SocketAddr,
    asymmetric: bool,
) -> SourceFilter {
    let posture = SourcePosture::from_profile(profile);
    if asymmetric && posture == SourcePosture::Any {
        let narrowed = if profile.flags.iter().any(|flag| flag == "subnet-source") {
            SourcePosture::Subnet
        } else {
            SourcePosture::Exact
        };
        return narrowed.gate(addr);
    }
    posture.gate(addr)
}

/// How a leg's source gate is drawn around its expected address, as the profile's `symmetric` and
/// `subnet-source` flags ask (docs/security-and-nat.md §4 layer 2). Kept on the call for a pipeline
/// built after the command that carried the flags — the single-leg anchor `answer_local` promotes
/// into, which is otherwise built from the call alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum SourcePosture {
    /// Only the expected IP — the tightest RTPBleed defence, and the default.
    #[default]
    Exact,
    /// The expected address's /24 (v4) or /64 (v6): `subnet-source`.
    Subnet,
    /// Any source, the latch then following the first stream: `symmetric`, for a peer whose signalled
    /// address is unusable (a NATed UA advertising its private one).
    Any,
    /// An RFC 8445 agent owns the transport: the datapath's layer-4 gate admits only the pair a
    /// connectivity check validated, which legitimately need not be the signalled address (§7.3.1.3),
    /// so the pipeline's own gate opens and the selection narrows it. Egress waits for that selection.
    Ice,
}

impl SourcePosture {
    /// The posture the profile's flags ask for; `symmetric` wins over `subnet-source`.
    pub(super) fn from_profile(profile: &ProfileFlags) -> Self {
        if profile.flags.iter().any(|flag| flag == "symmetric") {
            Self::Any
        } else if profile.flags.iter().any(|flag| flag == "subnet-source") {
            Self::Subnet
        } else {
            Self::Exact
        }
    }

    /// The gate around `addr`.
    pub(super) fn gate(self, addr: std::net::SocketAddr) -> SourceFilter {
        match self {
            Self::Any | Self::Ice => SourceFilter::Any,
            Self::Subnet => {
                let prefix = if addr.is_ipv4() { 24 } else { 64 };
                SourceFilter::Subnet(addr.ip(), prefix)
            }
            Self::Exact => SourceFilter::Exact(addr.ip()),
        }
    }
}

// ---- How an answer is wired: the effective addresses, and the pipeline that carries it ----

/// Both legs' effective source-gate addresses, and the destinations each direction transmits to
/// until that peer's own first accepted packet moves the latch.
///
/// The gate and the destination are the same `(hint IP, signalled port)` pair, deliberately — see
/// [`answer_gate_addresses`] — but they are separate fields because they answer separate questions
/// and only one of them is a security boundary.
pub(super) struct AnswerAddresses {
    pub(super) near_gate_rtp: Option<SocketAddr>,
    pub(super) near_gate_rtcp: Option<SocketAddr>,
    pub(super) far_gate_rtp: SocketAddr,
    pub(super) far_gate_rtcp: SocketAddr,
    pub(super) near_media_dst: Option<SocketAddr>,
    pub(super) near_rtcp_dst: Option<SocketAddr>,
    pub(super) far_media_dst: SocketAddr,
    pub(super) far_rtcp_dst: SocketAddr,
}

/// Which `received-from` hint gates the **far** (B) leg.
///
/// B's hint is this answer's when B is answering and it carries one, and otherwise the one stored
/// from B's earlier answer or re-offer — so a renegotiation that omits it keeps gating a NATed B on
/// its public address instead of falling back to the private `c=` it signalled. On a reversed
/// answer (A answering B's re-offer) the profile belongs to A, so only the stored hint applies.
pub(super) fn far_received_from_hint(
    reversed: bool,
    profile: &ProfileFlags,
    stored: Option<std::net::IpAddr>,
) -> Option<std::net::IpAddr> {
    if reversed {
        stored
    } else {
        profile.received_from.or(stored)
    }
}

/// Fold each leg's rtpengine `received-from` hint — the real post-NAT source the SIP proxy saw the
/// request come from — into the addresses the answer's wiring is built on.
///
/// Both keep the signalled **port** and only override the gated source IP, so the source gate is
/// uniform across every path below (docs/security-and-nat.md §4 layer 2). `None` ⇒ the signalled
/// address is used unchanged.
///
/// The destinations are the same pair, and that is the point. A `received-from` hint is the proxy
/// telling us the peer's signalling really arrived from that public address, so its media almost
/// certainly will too, while the private `c=` it advertised is unroutable: aiming there put the
/// answering party's audio into the void for the whole pre-latch window (~400 ms of a NATed call at
/// 20 ms ptime) and leaked RFC 1918 datagrams off the node.
///
/// It is a better opening guess, not a guarantee — behind a symmetric NAT the public media port need
/// not be the signalled one, and that port on the NAT may even belong to another device. That is
/// precisely why it stays confined to the pre-latch window and never becomes a latch substitute: the
/// latch still governs from the first *accepted* packet onward, and the gate is unchanged, so
/// nothing here widens what the engine will accept.
pub(super) fn answer_gate_addresses(
    near: &Leg,
    info: &sdp::MediaInfo,
    offer_received_from: Option<std::net::IpAddr>,
    far_received_from: Option<std::net::IpAddr>,
) -> AnswerAddresses {
    let near_gate_rtp = apply_received_from(near.remote_rtp, offer_received_from);
    let near_gate_rtcp = apply_received_from(near.remote_rtcp, offer_received_from);
    let far_gate_rtp = peer_media_address(info.remote_rtp, far_received_from);
    let far_gate_rtcp = peer_media_address(info.remote_rtcp, far_received_from);
    AnswerAddresses {
        near_gate_rtp,
        near_gate_rtcp,
        far_gate_rtp,
        far_gate_rtcp,
        near_media_dst: near_gate_rtp,
        near_rtcp_dst: near_gate_rtcp,
        far_media_dst: far_gate_rtp,
        far_rtcp_dst: far_gate_rtcp,
    }
}

/// Resolve how this call's media is carried, or refuse the answer.
///
/// The only refusal is a call pinned to opaque relay (`fax_passthrough`) that resolved to a pipeline
/// which decodes. It belongs here rather than at the call site because `transcode` is *derived*
/// here — nothing asks for it — so this is the only place that knows both codecs and can say which
/// two disagreed.
///
/// # Errors
/// The reason string, ready to return as a `CmdResult::Error`.
pub(super) fn resolve_pipeline(
    near_codec: Option<&CodecSpec>,
    info: &sdp::MediaInfo,
    profile: &ProfileFlags,
    far_local_crypto: Option<CryptoAttribute>,
    near_local_crypto: Option<CryptoAttribute>,
    far_dtls: bool,
    near_dtls: bool,
) -> Result<PipelineKind, String> {
    let pipeline = resolve_pipeline_kind(
        near_codec,
        info,
        profile,
        far_local_crypto,
        near_local_crypto,
        far_dtls,
        near_dtls,
    );
    if profile.fax_passthrough && pipeline.decodes_audio() {
        let describe = |spec: Option<&CodecSpec>| {
            spec.map_or_else(
                || "an unknown codec".to_string(),
                |spec| format!("{}/{}", spec.encoding_name, spec.clock_rate_hz),
            )
        };
        return Err(format!(
            "fax-passthrough-would-transcode: this answer selects {} while the other leg is on \
             {}, which the engine can only bridge by decoding and re-encoding — a fax does not \
             survive that. Answer the offered codec, or drop fax_passthrough.",
            describe(info.primary_codec().as_ref()),
            describe(near_codec),
        ));
    }
    Ok(pipeline)
}

pub(super) fn resolve_pipeline_kind(
    near_codec: Option<&CodecSpec>,
    info: &sdp::MediaInfo,
    profile: &ProfileFlags,
    far_local_crypto: Option<CryptoAttribute>,
    near_local_crypto: Option<CryptoAttribute>,
    far_dtls: bool,
    near_dtls: bool,
) -> PipelineKind {
    // Transcode when the two legs' primary codecs differ in encoding or clock rate.
    let far_codec = info.primary_codec();
    let transcode = match (near_codec, far_codec.as_ref()) {
        (Some(near), Some(far)) => !same_codec(near, far),
        _ => false,
    };
    // `record_call` on a codec that only decodes is served by the relay, not the pipeline. Only the
    // plain arm below does that: a secure leg keeps resolving to its decoding twin (and so to the
    // codec factory's refusal), because a crypto bridge has no decoded audio to record.
    let record_call_on_relay =
        record_call_decodes_on_the_relay(transcode, profile, near_codec, far_codec.as_ref());
    // Everything that cannot be done to a payload the engine only forwards. **Every** arm below
    // tests exactly this, and that is the point: each used to spell the list out for itself, and one
    // of them — the secure far leg — spelled a shorter one, checking only `transcode ||
    // beep_detection`. A recorded `RTP/AVP` ↔ `RTP/SAVP` call on a shared codec therefore resolved to
    // the crypto bridge, which registers no media actor and so has no decoded audio for the
    // `record_call` streams: the answer said `ok`, the audio crossed, and the recording never existed. Noise
    // suppression and echo cancellation were inert on the same calls for the same reason. A new flag
    // is added here and nowhere else.
    let decodes_for_the_whole_call = transcode
        || profile.record_call
        || profile.noise_suppression
        || profile.echo_cancellation
        || profile.beep_detection;
    // A tee streams the decoded audio too, so it is the same kind of reason — but only the plain relay
    // can meet it later: `start_ws_tee` promotes a relay to userspace for the tee's lifetime (relay-
    // only, decoding a copy for the tee beside the verbatim forward) and demotes it on detach. A crypto bridge has no such promotion (it relays ciphertext
    // and holds no media actor to fan out from), so a bridge chosen here is a tee refused there. The
    // plain arm at the bottom therefore tests `decodes_for_the_whole_call`, every other arm this.
    let needs_decoded_audio = decodes_for_the_whole_call || profile.ws_tee.is_some();
    // DTLS-SRTP on **both** legs (two WebRTC endpoints): the engine terminates each association and
    // re-encrypts between them (RFC 5764 §3, RFC 3711). Tested ahead of every arm below, each of
    // which assumes one party is plaintext or SDES-keyed and would take the other's still-encrypted
    // datagrams for plaintext (the DTLS far-leg arm would encrypt A's SRTP a second time). The crypto
    // bridge between the two associations when nothing needs the decoded audio; the transcode twin,
    // which keys each party's directions of the media actor from its own handshake, when something
    // does.
    if near_dtls && far_dtls {
        return if needs_decoded_audio {
            PipelineKind::DtlsBothMedia
        } else {
            PipelineKind::DtlsBoth
        };
    }
    // A terminated DTLS-SRTP **offerer** toward a plain callee: the mirror of the DTLS far leg below.
    // The bridge when nothing needs the decoded audio; the transcode twin, which keys the caller's
    // directions of the media actor from the handshake, when something does.
    if near_dtls && far_local_crypto.is_none() && !far_dtls {
        return if needs_decoded_audio {
            PipelineKind::DtlsOffererMedia
        } else {
            PipelineKind::DtlsOfferer
        };
    }
    // A terminated DTLS-SRTP **offerer** toward an **SDES-SRTP** callee (RFC 5764 toward RFC 4568): the
    // engine is A's DTLS peer and B's SDES peer, under two unrelated keyings. It must be tested ahead
    // of the secure-far-leg arm below, which assumes A is plaintext and would encrypt A's
    // still-encrypted datagrams a second time under B's key. The bridge when nothing needs the decoded
    // audio; the transcode twin, which holds B's leg from the start and A's once the handshake keys
    // it, when something does.
    if near_dtls && far_local_crypto.is_some() && !far_dtls {
        return if needs_decoded_audio {
            PipelineKind::DtlsOffererTranscryptMedia
        } else {
            PipelineKind::DtlsOffererTranscrypt
        };
    }
    // An **SDES-SRTP** offerer toward a DTLS-SRTP callee (RFC 4568 toward RFC 5764): the mirror of the
    // arm above. The engine answers A's key with its own and terminates B's association; A's
    // still-encrypted datagrams must not reach the plain DTLS arm below, which would encrypt them a
    // second time under B's keys. The bridge when nothing needs the decoded audio, the twin when
    // something does.
    if far_dtls && near_local_crypto.is_some() && !near_dtls {
        return if needs_decoded_audio {
            PipelineKind::DtlsTranscryptMedia
        } else {
            PipelineKind::DtlsTranscrypt
        };
    }
    if far_dtls {
        // DTLS-SRTP far leg. Route it through the media pipeline when something actually needs the
        // decoded audio, and through the plain crypto bridge otherwise, which stays cheaper (no
        // decode/re-encode) and is all a same-codec WebRTC↔SIP call needs.
        return if needs_decoded_audio {
            PipelineKind::DtlsMedia
        } else {
            PipelineKind::Dtls
        };
    }
    // Both parties on SDES-SRTP, under different keys: the transcrypt bridge. It must be tested
    // before both arms below, which each assume the *other* party is plaintext — `SrtpOfferer`
    // requires `far_local_crypto.is_none()` and `Srtp` would otherwise claim this call and encrypt
    // A's still-encrypted datagrams a second time under B's key.
    //
    // Like the two one-sided bridges it relays the payload verbatim, so the bridge shape is taken
    // exactly when nothing needs the decoded audio; anything that does takes the transcode twin
    // below, which threads both parties' legs into the media actor instead.
    if near_local_crypto.is_some() && far_local_crypto.is_some() && !far_dtls && !near_dtls {
        return if needs_decoded_audio {
            PipelineKind::SrtpTranscryptMedia
        } else {
            PipelineKind::SrtpTranscrypt
        };
    }
    // A secure **offerer** toward a plain callee: the mirror of the secure-far-leg arm below. The
    // bridge when nothing needs the decoded audio; the transcode twin, which holds the caller's
    // `SecureLeg` in the media actor, when something does — a codec mismatch, recording, NS, AEC,
    // beep detection, a tee.
    if near_local_crypto.is_some() && far_local_crypto.is_none() && !far_dtls {
        return if needs_decoded_audio {
            PipelineKind::SrtpOffererMedia
        } else {
            PipelineKind::SrtpOfferer
        };
    }
    if far_local_crypto.is_some() {
        // Secure far leg: the plain SRTP bridge when both legs share a codec and nothing needs the
        // decoded audio (crypto only), or the secure transcoding media slow path otherwise —
        // decrypt → transcode → encrypt (BGCF/SBC: a secure AMR-WB access leg ↔ a plaintext G.711
        // PSTN leg).
        return if needs_decoded_audio {
            PipelineKind::SrtpMedia
        } else {
            PipelineKind::Srtp
        };
    }
    if decodes_for_the_whole_call && !record_call_on_relay {
        // Recording, noise suppression, echo cancellation, record-tone (beep) detection, or a codec
        // mismatch all need the decoded audio, so force the userspace media slow path instead of the
        // in-kernel passthrough. A tee alone does not: it promotes the relay itself (see above).
        PipelineKind::Media
    } else {
        PipelineKind::Passthrough
    }
}

/// Whether `record_call` is the **only** reason to decode a plain call whose two legs carry EVS, or
/// a codec the engine decodes and cannot encode (none other today).
///
/// A decoded recording only wants the audio, which a relay decodes a copy of beside the verbatim
/// forward (`start_record_call_streams`). Re-encoding the live call through the media pipeline
/// would cost CPU and a second coding generation for nothing, so an EVS call stays a relay (the
/// product decision for EVS; other codecs are recorded through the pipeline as they always were).
/// For a codec with no encoder the pipeline would also refuse the answer for something a
/// recording does not need. Anything else that needs the pipeline (a codec mismatch,
/// noise suppression, echo cancellation, beep detection) still resolves to it and is refused there
/// with the codec factory's reason.
fn record_call_decodes_on_the_relay(
    transcode: bool,
    profile: &ProfileFlags,
    near_codec: Option<&CodecSpec>,
    far_codec: Option<&CodecSpec>,
) -> bool {
    if !profile.record_call
        || transcode
        || profile.noise_suppression
        || profile.echo_cancellation
        || profile.beep_detection
    {
        return false;
    }
    let stays_on_the_relay = |codec: &CodecSpec| {
        factory::decoder_for(codec).is_ok()
            && (codec.is_evs() || factory::encoder_for(codec).is_err())
    };
    match (near_codec, far_codec) {
        (Some(near), Some(far)) => stays_on_the_relay(near) && stays_on_the_relay(far),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use siphon_rtp_srtp::sdes::CryptoSuite;

    fn pcmu_answer() -> sdp::MediaInfo {
        sdp::parse(concat!(
            "v=0\r\n",
            "o=- 1 1 IN IP4 192.0.2.20\r\n",
            "s=-\r\n",
            "c=IN IP4 192.0.2.20\r\n",
            "t=0 0\r\n",
            "m=audio 40000 RTP/AVP 0\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
        ))
        .expect("a well-formed answer")
    }

    fn key() -> CryptoAttribute {
        CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("a key")
    }

    /// Resolve a same-codec call in one security posture: `(near_sdes, far_sdes, near_dtls,
    /// far_dtls)`. Same codec on both legs, so nothing but the profile can force a decode.
    fn resolve(profile: &ProfileFlags, posture: (bool, bool, bool, bool)) -> PipelineKind {
        let info = pcmu_answer();
        let near_codec = info.primary_codec();
        let (near_sdes, far_sdes, near_dtls, far_dtls) = posture;
        resolve_pipeline_kind(
            near_codec.as_ref(),
            &info,
            profile,
            far_sdes.then(key),
            near_sdes.then(key),
            far_dtls,
            near_dtls,
        )
    }

    fn evs_answer() -> sdp::MediaInfo {
        sdp::parse(concat!(
            "v=0\r\n",
            "o=- 1 1 IN IP4 192.0.2.20\r\n",
            "s=-\r\n",
            "c=IN IP4 192.0.2.20\r\n",
            "t=0 0\r\n",
            "m=audio 40000 RTP/AVP 110\r\n",
            "a=rtpmap:110 EVS/16000\r\n",
            "a=fmtp:110 br=5.9-24.4;bw=nb-wb\r\n",
        ))
        .expect("a well-formed EVS answer")
    }

    /// `record_call` on EVS stays a relay with a decoded copy beside it, though the engine can now
    /// encode EVS: a recording needs only the audio, so re-encoding the live call would cost CPU and
    /// a second coding generation for nothing. Everything else that needs the pipeline still
    /// resolves to it, and a secure leg keeps its decoding twin rather than a bridge that would
    /// record nothing.
    #[cfg(feature = "evs")]
    #[test]
    fn record_call_on_an_evs_call_is_a_relay_and_nothing_else_is() {
        let info = evs_answer();
        let near = info.primary_codec();
        let resolve_evs = |profile: &ProfileFlags, near_sdes: bool, far_sdes: bool, dtls: bool| {
            resolve_pipeline_kind(
                near.as_ref(),
                &info,
                profile,
                far_sdes.then(key),
                near_sdes.then(key),
                dtls,
                false,
            )
        };
        let recorded = ProfileFlags {
            record_call: true,
            ..ProfileFlags::default()
        };
        assert_eq!(
            resolve_evs(&ProfileFlags::default(), false, false, false),
            PipelineKind::Passthrough
        );
        assert_eq!(
            resolve_evs(&recorded, false, false, false),
            PipelineKind::Passthrough,
            "a recording decodes a copy beside the relay, the live call is not re-encoded"
        );
        for (name, profile) in [
            (
                "noise suppression",
                ProfileFlags {
                    noise_suppression: true,
                    ..recorded.clone()
                },
            ),
            (
                "echo cancellation",
                ProfileFlags {
                    echo_cancellation: true,
                    ..recorded.clone()
                },
            ),
            (
                "beep detection",
                ProfileFlags {
                    beep_detection: true,
                    ..recorded.clone()
                },
            ),
        ] {
            assert_eq!(
                resolve_evs(&profile, false, false, false),
                PipelineKind::Media,
                "{name} puts the audio back, which needs the pipeline"
            );
        }
        assert_eq!(
            resolve_evs(&recorded, false, true, false),
            PipelineKind::SrtpMedia,
            "a secure leg has no relay to decode a copy beside: it keeps its decoding twin"
        );
        assert_eq!(
            resolve_evs(&recorded, true, true, false),
            PipelineKind::SrtpTranscryptMedia
        );
        assert_eq!(
            resolve_evs(&recorded, false, false, true),
            PipelineKind::DtlsMedia
        );
        // a codec mismatch is a transcode whatever else is asked
        let pcmu = pcmu_answer().primary_codec();
        assert_eq!(
            resolve_pipeline_kind(pcmu.as_ref(), &info, &recorded, None, None, false, false),
            PipelineKind::Media
        );
        // and any other codec with both halves is recorded the way it always was (not changed here)
        let pcmu_info = pcmu_answer();
        assert_eq!(
            resolve_pipeline_kind(
                pcmu.as_ref(),
                &pcmu_info,
                &recorded,
                None,
                None,
                false,
                false
            ),
            PipelineKind::Media
        );
    }

    /// Without the `evs` feature EVS has no decoder either, so `record_call` on it is the pipeline's
    /// to refuse, as for any codec the engine cannot decode.
    #[cfg(not(feature = "evs"))]
    #[test]
    fn record_call_on_an_undecodable_codec_resolves_to_the_pipeline_which_refuses_it() {
        let info = evs_answer();
        let recorded = ProfileFlags {
            record_call: true,
            ..ProfileFlags::default()
        };
        assert_eq!(
            resolve_pipeline_kind(
                info.primary_codec().as_ref(),
                &info,
                &recorded,
                None,
                None,
                false,
                false
            ),
            PipelineKind::Media
        );
    }

    /// A tee streams the *decoded* audio, so it is a reason to decode exactly like a recording.
    /// Every crypto bridge that has a decoding twin resolves to it once a tee is named on the answer —
    /// the bridge relays ciphertext and has no post-decode fan-out to tap, and it cannot be converted
    /// mid-call, so the choice has to be made here. A plain relay is the exception: it can be promoted
    /// to userspace for the tee's lifetime and demoted on detach, so the answer keeps
    /// it on the kernel fast path and leaves the promotion to the tee.
    #[test]
    fn a_ws_tee_decodes_every_bridge_that_has_a_decoding_twin() {
        let teed = ProfileFlags {
            ws_tee: Some("ws://example.invalid/tee".to_string()),
            ..ProfileFlags::default()
        };
        let plain = ProfileFlags::default();
        let secure_callee = (false, true, false, false);
        let both_sdes = (true, true, false, false);
        let dtls_callee = (false, false, false, true);
        let neither = (false, false, false, false);

        assert_eq!(resolve(&plain, secure_callee), PipelineKind::Srtp);
        assert_eq!(resolve(&teed, secure_callee), PipelineKind::SrtpMedia);
        assert_eq!(resolve(&plain, both_sdes), PipelineKind::SrtpTranscrypt);
        assert_eq!(resolve(&teed, both_sdes), PipelineKind::SrtpTranscryptMedia);
        assert_eq!(resolve(&plain, dtls_callee), PipelineKind::Dtls);
        assert_eq!(resolve(&teed, dtls_callee), PipelineKind::DtlsMedia);
        assert_eq!(resolve(&plain, neither), PipelineKind::Passthrough);
        assert_eq!(
            resolve(&teed, neither),
            PipelineKind::Passthrough,
            "a plain relay is promoted by the tee itself, and demoted again on detach"
        );
    }

    /// A secure offerer toward a plain callee: an SDES caller is decoded in its transcode twin when
    /// the call needs the audio, and a DTLS caller — which has no twin yet — is taken off its bridge
    /// so the answer refuses it rather than answering on a bridge that cannot serve the tee.
    #[test]
    fn a_ws_tee_takes_a_secure_offerer_off_its_bridge() {
        let teed = ProfileFlags {
            ws_tee: Some("ws://example.invalid/tee".to_string()),
            ..ProfileFlags::default()
        };
        assert_eq!(
            resolve(&ProfileFlags::default(), (true, false, false, false)),
            PipelineKind::SrtpOfferer
        );
        assert_eq!(
            resolve(&teed, (true, false, false, false)),
            PipelineKind::SrtpOffererMedia
        );
        assert_eq!(
            resolve(&ProfileFlags::default(), (false, false, true, false)),
            PipelineKind::DtlsOfferer
        );
        assert_ne!(
            resolve(&teed, (false, false, true, false)),
            PipelineKind::DtlsOfferer
        );
    }

    /// A DTLS caller toward an SDES callee is the terminated-DTLS-to-SDES transcrypt: the bridge when
    /// nothing needs the decoded audio, its transcode twin when something does. It must be tested
    /// ahead of the plain secure-far-leg arm, which would otherwise take the call for an `Srtp`
    /// bridge and encrypt A's still-encrypted datagrams.
    #[test]
    fn a_dtls_caller_toward_an_sdes_callee_resolves_to_the_dtls_to_sdes_transcrypt() {
        let dtls_to_sdes = (false, true, true, false);
        assert_eq!(
            resolve(&ProfileFlags::default(), dtls_to_sdes),
            PipelineKind::DtlsOffererTranscrypt
        );
        let recorded = ProfileFlags {
            record_call: true,
            ..ProfileFlags::default()
        };
        let teed = ProfileFlags {
            ws_tee: Some("ws://example.invalid/tee".to_string()),
            ..ProfileFlags::default()
        };
        for profile in [&recorded, &teed] {
            assert_eq!(
                resolve(profile, dtls_to_sdes),
                PipelineKind::DtlsOffererTranscryptMedia,
                "anything that needs the audio takes the transcode twin"
            );
        }
        // The neighbouring postures are unchanged: a DTLS caller toward a plain callee, an SDES
        // callee behind a plain caller.
        assert_eq!(
            resolve(&ProfileFlags::default(), (false, false, true, false)),
            PipelineKind::DtlsOfferer
        );
        assert_eq!(
            resolve(&ProfileFlags::default(), (false, true, false, false)),
            PipelineKind::Srtp
        );
        // A codec mismatch is a transcode too.
        let info = pcmu_answer();
        let pcma = CodecSpec::new(8, "PCMA", 8000, 1, 20);
        assert_eq!(
            resolve_pipeline_kind(
                Some(&pcma),
                &info,
                &ProfileFlags::default(),
                Some(key()),
                None,
                false,
                true,
            ),
            PipelineKind::DtlsOffererTranscryptMedia
        );
    }

    /// Two DTLS parties: the crypto bridge between the two associations when nothing needs the
    /// decoded audio, its transcode twin when something does, and never a one-DTLS-leg kind that
    /// would take one party's SRTP for plaintext.
    #[test]
    fn a_dtls_caller_toward_a_dtls_callee_resolves_to_the_bridge_or_its_twin() {
        let dtls_to_dtls = (false, false, true, true);
        assert_eq!(
            resolve(&ProfileFlags::default(), dtls_to_dtls),
            PipelineKind::DtlsBoth
        );
        let decoding = [
            ProfileFlags {
                record_call: true,
                ..ProfileFlags::default()
            },
            ProfileFlags {
                noise_suppression: true,
                ..ProfileFlags::default()
            },
            ProfileFlags {
                echo_cancellation: true,
                ..ProfileFlags::default()
            },
            ProfileFlags {
                beep_detection: true,
                ..ProfileFlags::default()
            },
            ProfileFlags {
                ws_tee: Some("ws://example.invalid/tee".to_string()),
                ..ProfileFlags::default()
            },
        ];
        for profile in &decoding {
            assert_eq!(
                resolve(profile, dtls_to_dtls),
                PipelineKind::DtlsBothMedia,
                "anything that needs the audio takes the transcode twin"
            );
        }
        let info = pcmu_answer();
        let pcma = CodecSpec::new(8, "PCMA", 8000, 1, 20);
        assert_eq!(
            resolve_pipeline_kind(
                Some(&pcma),
                &info,
                &ProfileFlags::default(),
                None,
                None,
                true,
                true,
            ),
            PipelineKind::DtlsBothMedia,
            "a codec mismatch is a transcode too"
        );
    }

    /// An SDES caller toward a DTLS callee is the mirror transcrypt: the bridge when nothing needs
    /// the decoded audio, its transcode twin when something does. Tested ahead of the plain DTLS
    /// far-leg arm, which would encrypt A's still-encrypted datagrams a second time.
    #[test]
    fn an_sdes_caller_toward_a_dtls_callee_resolves_to_the_sdes_to_dtls_transcrypt() {
        let sdes_to_dtls = (true, false, false, true);
        assert_eq!(
            resolve(&ProfileFlags::default(), sdes_to_dtls),
            PipelineKind::DtlsTranscrypt
        );
        let recorded = ProfileFlags {
            record_call: true,
            ..ProfileFlags::default()
        };
        assert_eq!(
            resolve(&recorded, sdes_to_dtls),
            PipelineKind::DtlsTranscryptMedia
        );
        // The neighbours are unchanged: a plain caller toward a DTLS callee, and a DTLS caller
        // toward a DTLS one (refused later, never mistaken for this).
        assert_eq!(
            resolve(&ProfileFlags::default(), (false, false, false, true)),
            PipelineKind::Dtls
        );
        let info = pcmu_answer();
        let pcma = CodecSpec::new(8, "PCMA", 8000, 1, 20);
        assert_eq!(
            resolve_pipeline_kind(
                Some(&pcma),
                &info,
                &ProfileFlags::default(),
                None,
                Some(key()),
                true,
                false,
            ),
            PipelineKind::DtlsTranscryptMedia,
            "a codec mismatch is a transcode"
        );
    }

    /// Every reason to decode takes an SDES offerer to its transcode twin, the codec mismatch
    /// included — which the bridge cannot carry at all.
    #[test]
    fn an_sdes_offerer_that_needs_decoding_is_transcoded() {
        let recorded = ProfileFlags {
            record_call: true,
            ..ProfileFlags::default()
        };
        assert_eq!(
            resolve(&recorded, (true, false, false, false)),
            PipelineKind::SrtpOffererMedia
        );
        let info = pcmu_answer();
        let pcma = CodecSpec::new(8, "PCMA", 8000, 1, 20);
        assert_eq!(
            resolve_pipeline_kind(
                Some(&pcma),
                &info,
                &ProfileFlags::default(),
                None,
                Some(key()),
                false,
                false,
            ),
            PipelineKind::SrtpOffererMedia,
            "a codec mismatch is a transcode"
        );
    }
}
