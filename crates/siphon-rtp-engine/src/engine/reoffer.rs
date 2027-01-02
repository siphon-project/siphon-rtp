//! The `reoffer` verb: renegotiate a live call on its existing ports (RFC 3264 §8), restarting ICE
//! when the peer's credentials change (RFC 8445 §9).

use siphon_rtp_codec::factory::CodecSpec;
use siphon_rtp_datapath::{Datapath, IceAgentMode, IceConfig};
use siphon_rtp_proto::{CmdResult, ProfileFlags};
use siphon_rtp_srtp::sdes::CryptoAttribute;
use std::net::SocketAddr;

use crate::ice::{self, IceCredentials};
use crate::sdp::{self, TextRewrite};

use super::negotiate::{
    dtls_directive, far_security, filter_component, ice_directive, ice_tie_breaker, near_security,
    offered_dtls_setup, parse_codec_flags, peer_ice_credentials, same_codec, CodecPresentation,
    IceDirective, LegPresentation,
};
use super::{error_result, unknown_call, Call, ClientId, Engine, Leg, Party};

mod single_leg;

/// What a re-offer needs from its call, copied out from under the registry guard: which party is
/// re-offering, both legs, and everything either leg has already been presented with — a re-offer
/// re-presents a leg, it never re-decides it.
struct ReofferState {
    /// The re-offering party.
    party: Party,
    near: Leg,
    far: Option<Leg>,
    /// The engine's current ICE credentials (one set for both legs).
    ice: Option<IceCredentials>,
    /// The re-offering party's ICE credentials as last signalled — a change is an ICE restart.
    previous_remote_ice: Option<IceCredentials>,
    /// The codec the re-offering party negotiated; a re-offer that no longer lists it is refused.
    previous_codec: Option<CodecSpec>,
    near_local_candidates: Vec<siphon_rtp_ice::Candidate>,
    far_local_candidates: Vec<siphon_rtp_ice::Candidate>,
    /// `ice: remove` took ICE off the far leg (RFC 8839 §4.2.5).
    far_ice_removed: bool,
    far_local_crypto: Option<CryptoAttribute>,
    /// The engine's own SDES key toward A, so a re-offer re-presents the key A already holds rather
    /// than minting a new one (RFC 4568 — a re-offer restates the session, it does not re-key it).
    near_local_crypto: Option<CryptoAttribute>,
    /// A's own SDES key as last settled.
    near_remote_crypto: Option<CryptoAttribute>,
    near_last_real_remote: Option<SocketAddr>,
    near_last_real_remote_rtcp: Option<SocketAddr>,
    /// A's direction before this re-offer, put back when the re-offer is refused after it was recorded.
    near_direction: sdp::MediaDirection,
    /// A terminated DTLS-SRTP offerer, re-presented to A with the engine's own fingerprint.
    near_dtls: Option<super::NearDtls>,
    far_dtls: bool,
    far_downgraded_to_plain: bool,
    far_text_local_crypto: Option<CryptoAttribute>,
    near_text_local_crypto: Option<CryptoAttribute>,
    /// Whether the negotiated text stream is SDES-SRTP — presented secure on both legs or not at all.
    text_secure: bool,
    /// Whether B's answer accepted the text stream, so the near leg's text was presented anchored.
    text_relayed: bool,
    near_codec: Option<CodecSpec>,
    near_telephone_event: Option<sdp::TelephoneEvent>,
    /// Whether the call transcodes, so each party is presented only its own codec.
    transcoding: bool,
}

impl ReofferState {
    /// Whether the call's text stream is secure and the engine holds no key to present it under to
    /// `presented`: a secure stream must never be presented as plaintext.
    fn secure_text_key_missing(&self, presented: Party) -> bool {
        let key = match presented {
            Party::Far => self.far_text_local_crypto,
            Party::Near => self.near_text_local_crypto,
        };
        self.text_secure && key.is_none()
    }

    /// The engine's key toward A as this exchange settled it: the answering attribute of a re-offer
    /// from A (it names the accepted line's tag, RFC 4568 §5.1.3), else the one already held.
    fn near_answer(
        &self,
        settled: Option<(CryptoAttribute, CryptoAttribute)>,
    ) -> Option<CryptoAttribute> {
        settled
            .map(|(answering, _)| answering)
            .or(self.near_local_crypto)
    }

    /// Whether the re-offer repeats both of A's keys as recorded: master key, salt **and MKI** (the
    /// tag does not matter), so a missing leg need not follow it. An MKI-only change is a change: the
    /// leg emits and expects the MKI (RFC 3711 §3.4), so it has to be told.
    fn sdes_unchanged(&self, (local, remote): (&CryptoAttribute, &CryptoAttribute)) -> bool {
        let same = |held: Option<CryptoAttribute>, offered: &CryptoAttribute| {
            held.is_some_and(|held| held.key == offered.key)
        };
        same(self.near_local_crypto, local) && same(self.near_remote_crypto, remote)
    }

    fn capture(call: &Call, party: Party) -> Self {
        let (previous_remote_ice, previous_codec) = match party {
            Party::Near => (call.near_remote_ice.clone(), call.near_codec.clone()),
            Party::Far => (call.far_remote_ice.clone(), call.far_codec.clone()),
        };
        Self {
            party,
            near: call.near,
            far: call.far,
            ice: call.ice.clone(),
            previous_remote_ice,
            previous_codec,
            near_local_candidates: call.near_local_candidates.clone(),
            far_local_candidates: call.far_local_candidates.clone(),
            far_ice_removed: call.far_ice_removed,
            far_local_crypto: call.far_local_crypto,
            near_local_crypto: call.near_local_crypto,
            near_remote_crypto: call.near_remote_crypto,
            near_last_real_remote: call.near_last_real_remote,
            near_last_real_remote_rtcp: call.near_last_real_remote_rtcp,
            near_direction: call.near_direction,
            near_dtls: call.near_dtls.clone(),
            far_dtls: call.far_dtls,
            far_downgraded_to_plain: call.far_downgraded_to_plain,
            far_text_local_crypto: call.far_text_local_crypto,
            near_text_local_crypto: call.near_text_local_crypto,
            text_secure: call.text_secure,
            text_relayed: call.far.is_some_and(|far| far.text_remote_rtp.is_some()),
            near_codec: call.near_codec.clone(),
            near_telephone_event: call.near_telephone_event,
            // A relay promoted to userspace keeps `Media` on the call but transcodes nothing.
            transcoding: call.pipeline.is_transcode() && call.relay_flows.is_empty(),
        }
    }
}

/// The refusal of a re-offer that no longer lists the codec its party negotiated, or `None`.
fn dropped_codec_refusal(
    state: &ReofferState,
    reoffered: &[siphon_rtp_codec::factory::CodecSpec],
) -> Option<CmdResult> {
    let previous = state.previous_codec.as_ref()?;
    (!reoffered.is_empty()
        && !reoffered
            .iter()
            .any(|offered| same_codec(offered, previous)))
    .then(|| CmdResult::Error {
        reason: format!(
            "re-offer drops the negotiated codec ({} → {}); not supported on a live call — \
                 replace it with a fresh offer instead",
            previous.encoding_name,
            reoffered
                .first()
                .map_or("none", |offered| offered.encoding_name.as_str()),
        ),
    })
}

/// Why a re-offer from B cannot be taken on a secure far leg, or `None` when it keeps the leg keyed
/// the way it is keyed. The answer that completes the exchange re-presents the engine's own key or
/// fingerprint and re-keys the leg from B's SDP, so B must still offer something that answer can
/// select: an `RTP/SAVP` `a=crypto` in the negotiated suite for SDES (RFC 4568 §5.1.2: the answer
/// keeps the chosen line's suite), a fingerprint for DTLS-SRTP (RFC 5763 §5). Anything else would
/// mean bridging B in the clear or presenting keying the engine does not hold — never silently
/// (docs/security-and-nat.md Layer 5).
fn far_reoffer_security_refusal(state: &ReofferState, info: &sdp::MediaInfo) -> Option<String> {
    if let Some(local) = state.far_local_crypto {
        let keeps_sdes = info.secure
            && !info.dtls
            && info
                .crypto
                .first()
                .is_some_and(|offered| offered.suite == local.suite);
        if !keeps_sdes {
            return Some(
                "the far leg is SDES-SRTP (RFC 4568) and B's re-offer does not keep it on the \
                 negotiated crypto-suite; not supported on a live call"
                    .to_string(),
            );
        }
    }
    if state.far_dtls && !(info.dtls && info.fingerprint.is_some()) {
        return Some(
            "the far leg is DTLS-SRTP (RFC 5764) and B's re-offer carries no DTLS fingerprint; not \
             supported on a live call"
                .to_string(),
        );
    }
    None
}

/// Why a re-offer from A cannot be taken on a call whose DTLS-SRTP the engine terminates on A's leg, or
/// `None` when it keeps an association the answer can key. The engine is A's DTLS peer, so A must still
/// offer a DTLS transport with a certificate fingerprint (RFC 5763 §5), on the multiplexed port the
/// bridge keys (RFC 5764 §3). Anything else would bridge A in the clear or leave the bridge with no
/// certificate to verify.
fn near_reoffer_security_refusal(state: &ReofferState, info: &sdp::MediaInfo) -> Option<String> {
    // An SDES-keyed A must restate a key the answer can echo (RFC 4568 §5.1.2).
    if state.near_local_crypto.is_some() && !(info.secure && !info.dtls && !info.crypto.is_empty())
    {
        return Some(
            "the caller's leg is SDES-SRTP (RFC 4568) and A's re-offer carries no usable a=crypto; \
             not supported on a live call"
                .to_string(),
        );
    }
    (state.near_dtls.is_some() && !(info.dtls && info.fingerprint.is_some() && info.rtcp_mux)).then(
        || {
            "the caller's DTLS-SRTP leg (RFC 5764) is terminated by the engine, and A's re-offer does \
             not keep it on a multiplexed UDP/TLS transport with an a=fingerprint; not supported on a \
             live call"
                .to_string()
        },
    )
}

/// A's SDES keying as a re-offer from A restates it, as `(the engine's key toward A, A's key)`, or
/// `None` when A's leg is not SDES-keyed here or the re-offer carries no usable line. The first
/// keyable `a=crypto` is the one accepted; the answer to it echoes that line's tag and suite
/// (RFC 4568 §5.1.2), and the engine's own key is restated rather than re-minted, since a re-offer
/// restates the session (RFC 3264 §8); a re-offer that moves the suite is refused. The key material is what the leg's
/// contexts follow (`SecureLeg::adopt`): the same keys under another tag keep them.
fn near_sdes_after_reoffer(
    state: &ReofferState,
    info: &sdp::MediaInfo,
) -> Result<Option<(CryptoAttribute, CryptoAttribute)>, String> {
    let (Party::Near, Some(local), Some(accepted)) = (
        state.party,
        state.near_local_crypto,
        info.crypto.first().copied(),
    ) else {
        return Ok(None);
    };
    let answering = if local.suite == accepted.suite {
        CryptoAttribute {
            tag: accepted.tag,
            ..local
        }
    } else {
        // RFC 4568 §5.1.2: the answer keeps the crypto-suite of the line it accepts, so a suite that
        // differs from the one the engine's key was minted for would be a new key under a new suite
        // on a live leg. Only one suite is keyable today (`CryptoAttribute::is_keyable`), so this is
        // unreachable; it is refused here, as the far leg's re-offer is, so that a second keyable
        // suite cannot turn into a silent suite change.
        return Err(
            "the caller's leg is SDES-SRTP (RFC 4568) and A's re-offer moves the crypto-suite; not \
             supported on a live call"
                .to_string(),
        );
    };
    Ok(Some((answering, accepted)))
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Commit A's re-keyed SDES once the re-offer has been answered, so a re-offer that is refused
    /// anywhere before this point leaves the old crypto parameters in place (RFC 4568 §7.1.4).
    /// `reply` is the answer already built: an error passes through untouched.
    ///
    /// On a single-leg call the live SRTP leg is moved onto the keys the exchange settled, since no
    /// answer will follow to do it; a two-leg call is re-keyed by its answer. The leg is whichever
    /// owner terminates the caller's SRTP right now: the WebSocket takeover's `WsSecureLeg`, or the
    /// context shared with the engine's own pipeline. If neither can be found (the leg is between
    /// owners during an attach or a detach) the re-offer is refused rather than answered while the
    /// leg keeps the old key.
    ///
    /// Only the key that changed is replaced and a repeated key keeps its context
    /// ([`siphon_rtp_srtp::leg::SecureLeg::adopt_moved`]); the previous inbound key is not kept
    /// alive, as on every other renegotiation. Neither the source gate nor the latch is touched.
    fn commit_near_sdes(
        &self,
        call_id: &str,
        (state, info): (&ReofferState, &sdp::MediaInfo),
        keys: Option<(CryptoAttribute, CryptoAttribute)>,
        reply: CmdResult,
    ) -> CmdResult {
        let committed = self.commit_near_keys(call_id, (state, info), keys, reply);
        if matches!(committed, CmdResult::Error { .. }) && state.party == Party::Near {
            // A's address was recorded before the answer was built. A refused re-offer must not leave
            // it, or the retry from the same address would be judged unmoved (RFC 4568 §7.1.4).
            if let Some(mut call) = self.calls.get_mut(call_id) {
                call.near.remote_rtp = state.near.remote_rtp;
                call.near_last_real_remote = state.near_last_real_remote;
                call.near.remote_rtcp = state.near.remote_rtcp;
                call.near_last_real_remote_rtcp = state.near_last_real_remote_rtcp;
            }
            self.restore_single_leg_direction(call_id, state);
        }
        committed
    }

    fn commit_near_keys(
        &self,
        call_id: &str,
        (state, info): (&ReofferState, &sdp::MediaInfo),
        keys: Option<(CryptoAttribute, CryptoAttribute)>,
        reply: CmdResult,
    ) -> CmdResult {
        let Some((local, remote)) = keys.filter(|_| !matches!(reply, CmdResult::Error { .. }))
        else {
            return reply;
        };
        let moved = peer_moved(state, info);
        // Always offered to a live leg: `adopt` is a no-op for a truly unchanged key and is the only
        // place a repeated key's changed MKI is applied. An unchanged key tolerates a missing leg.
        if state.far.is_none()
            && !self.rekey_single_leg(call_id, (&local, &remote), moved)
            && !state.sdes_unchanged((&local, &remote))
        {
            return rekey_unavailable(call_id);
        }
        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.record_near_sdes(keys);
        }
        reply
    }

    /// A's SDES keying as this re-offer settles it ([`near_sdes_after_reoffer`]), or the refusal: a
    /// suite move, or a **new** key with no live leg to follow it ([`Self::rekey_refusal`]).
    fn settle_near_sdes(
        &self,
        call_id: &str,
        state: &ReofferState,
        info: &sdp::MediaInfo,
    ) -> Result<Option<(CryptoAttribute, CryptoAttribute)>, Box<CmdResult>> {
        let keys = near_sdes_after_reoffer(state, info).map_err(|reason| {
            Box::new(CmdResult::Error {
                reason: format!("re-offer: {reason}"),
            })
        })?;
        match self.rekey_refusal(call_id, state, keys) {
            Some(refusal) => Err(Box::new(refusal)),
            None => Ok(keys),
        }
    }

    /// The refusal of a re-offer that brings a **new** SDES key to a single-leg call whose live SRTP
    /// leg cannot be found (it is between owners during an attach or a detach), decided before any
    /// call state is written so a refused re-offer changes nothing (RFC 4568 §7.1.4). A refresh that
    /// repeats both keys needs no leg and is not refused.
    fn rekey_refusal(
        &self,
        call_id: &str,
        state: &ReofferState,
        keys: Option<(CryptoAttribute, CryptoAttribute)>,
    ) -> Option<CmdResult> {
        let (local, remote) = keys.filter(|_| state.far.is_none())?;
        let owned = self.ws.secure_state(call_id) == Some(true)
            || self
                .calls
                .get(call_id)
                .is_some_and(|call| call.near_secure_key.is_some());
        (!owned && !state.sdes_unchanged((&local, &remote))).then(|| rekey_unavailable(call_id))
    }

    /// Whether a live leg took the new keys.
    pub(super) fn rekey_single_leg(
        &self,
        call_id: &str,
        (local, remote): (&CryptoAttribute, &CryptoAttribute),
        peer_moved: bool,
    ) -> bool {
        if self
            .ws
            .adopt_secure_keys(call_id, &local.key, &remote.key, peer_moved)
        {
            return true;
        }
        let shared = self
            .calls
            .get(call_id)
            .and_then(|call| call.near_secure_key.clone());
        let Some(super::NearSecureKey(leg)) = shared else {
            return false;
        };
        leg.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .adopt_moved(Some(&local.key), Some(&remote.key), peer_moved);
        true
    }
}

fn rekey_unavailable(call_id: &str) -> CmdResult {
    tracing::error!(
        target: "siphon_rtp::media",
        %call_id,
        "re-offer refused: no live SRTP leg to re-key (the leg is between owners)"
    );
    error_result(
        "re-offer",
        &"sdes-rekey-unavailable: the caller's SRTP leg is being handed between owners and cannot \
          be re-keyed now",
    )
}

/// Whether the re-offer moved the re-offering party's media address or port: with a new key, that
/// restarts the stream's crypto context (RFC 4568 §7.1.4).
fn peer_moved(state: &ReofferState, info: &sdp::MediaInfo) -> bool {
    let previous = match state.party {
        // A's current address when it names a place, else the last one that did.
        Party::Near => state
            .near
            .remote_rtp
            .filter(is_real_address)
            .or(state.near_last_real_remote),
        Party::Far => state.far.and_then(|far| far.remote_rtp),
    };
    moved_between(previous, info.remote_rtp)
}

/// Whether `new` is another media address than `previous`. An address that names no place (`0.0.0.0`,
/// the old-style hold of RFC 3264 §8.4, or port 0) is not a move in either direction: a hold and its
/// unhold carry no sender address to compare.
pub(super) fn moved_between(previous: Option<SocketAddr>, new: SocketAddr) -> bool {
    previous.is_some_and(|previous| {
        is_real_address(&previous) && is_real_address(&new) && previous != new
    })
}

pub(super) use crate::media_pipeline::is_real_address;

impl Call {
    /// Move A's media address to the one a re-offer signals, keeping the current one as the last real
    /// one when it names a place (see [`Call::near_last_real_remote`]).
    pub(super) fn set_near_remote_rtp(&mut self, address: SocketAddr) {
        if let Some(real) = self.near.remote_rtp.filter(is_real_address) {
            self.near_last_real_remote = Some(real);
        }
        self.near.remote_rtp = Some(address);
    }

    /// Move A's RTCP address to the one a re-offer signals, keeping the current one as the last real
    /// one when it names a place (see [`Call::near_last_real_remote_rtcp`]).
    fn set_near_remote_rtcp(&mut self, address: SocketAddr) {
        if let Some(real) = self.near.remote_rtcp.filter(is_real_address) {
            self.near_last_real_remote_rtcp = Some(real);
        }
        self.near.remote_rtcp = Some(address);
    }

    /// Record the telephone-event and comfort-noise payload types A declared.
    fn record_near_offered_events(&mut self, info: &sdp::MediaInfo) {
        self.near_offered_telephone_events = info.telephone_events();
        self.near_offered_comfort_noise = info.comfort_noise_payload_types();
    }

    /// The near party's negotiated RFC 3389 comfort-noise payload type: of the ones it declared, the
    /// one at the clock rate of its codec (RFC 3389 §2).
    pub(super) fn near_comfort_noise(&self) -> Option<u8> {
        let codec = self.near_codec.as_ref()?;
        self.near_offered_comfort_noise
            .iter()
            .find(|(clock_rate_hz, _)| *clock_rate_hz == codec.clock_rate_hz)
            .map(|(_, payload_type)| *payload_type)
    }

    /// Record A's keying as [`near_sdes_after_reoffer`] settled it.
    fn record_near_sdes(&mut self, keys: Option<(CryptoAttribute, CryptoAttribute)>) {
        if let Some((local, remote)) = keys {
            self.near_local_crypto = Some(local);
            self.near_remote_crypto = Some(remote);
        }
    }

    /// Record A's keying from its answer to a re-offer from B: the line it accepted is the key it now
    /// sends under (RFC 4568 §5.1.2). The engine's own key toward A is the one that re-offer carried,
    /// so only A's side changes. Without a usable line the answer is refused earlier
    /// (`near_answer_keying_refusal`), so a stale key is never kept.
    pub(super) fn record_near_answer_crypto(&mut self, answered: &sdp::MediaInfo) {
        if self.near_local_crypto.is_some() {
            if let Some(accepted) = answered.crypto.first() {
                self.near_remote_crypto = Some(*accepted);
            }
        }
    }
}

/// Why A's answer to a re-offer from B cannot be taken on an SDES-keyed near leg, or `None`: the
/// answer must still carry a keyable `a=crypto` (RFC 4568 §5.1.2), or the engine would go on
/// decrypting A under a key A has dropped, or bridge A in the clear.
pub(super) fn near_answer_keying_refusal(
    near_local_crypto: Option<CryptoAttribute>,
    answered: &sdp::MediaInfo,
) -> Option<String> {
    (near_local_crypto.is_some()
        && !(answered.secure && !answered.dtls && !answered.crypto.is_empty()))
    .then(|| {
        "the caller's leg is SDES-SRTP (RFC 4568) and its answer carries no usable a=crypto; \
             not supported on a live call"
            .to_string()
    })
}

/// Why this re-offer cannot be taken on the re-offering party's secure leg, or `None`: B's re-offer
/// against [`far_reoffer_security_refusal`], A's against [`near_reoffer_security_refusal`].
fn reoffer_security_refusal(state: &ReofferState, info: &sdp::MediaInfo) -> Option<String> {
    match state.party {
        Party::Far => far_reoffer_security_refusal(state, info),
        Party::Near => near_reoffer_security_refusal(state, info),
    }
}

/// Whether a re-offer presents the leg's bound RTCP-mux state explicitly (RFC 5761).
///
/// Presented when a `rtcp-mux` directive asks for it, or when the re-offering party's SDP disagrees
/// with it — exactly as `answer` does. The presented SDP is rewritten from the *other* party's,
/// whose `a=rtcp-mux` line says nothing about this leg, so mirroring the input would be wrong.
fn reoffer_mux_override(leg: &Leg, info: &sdp::MediaInfo, profile: &ProfileFlags) -> Option<bool> {
    let muxed = leg.rtcp.is_none();
    (!profile.rtcp_mux.is_empty() || info.rtcp_mux != muxed).then_some(muxed)
}

/// A re-offer restates the offering party's text address as it does its audio address (RFC 3264
/// §8): a party that moved network re-INVITEs from the new one, and the text relay is re-gated on it
/// by the answer that completes the exchange. A leg whose text stream was never anchored stays
/// without one, and a text section the party closed (port 0) leaves the stored address alone.
fn move_text_address(leg: &mut Leg, info: &sdp::MediaInfo) {
    if leg.text_remote_rtp.is_none() {
        return;
    }
    if let Some(text) = info
        .text
        .as_ref()
        .filter(|text| text.remote_rtp.port() != 0)
    {
        leg.text_remote_rtp = Some(text.remote_rtp);
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The refusal of a re-offer that adds ICE to a single-leg call served without it, or takes ICE
    /// off one served with it. Neither is a restart (RFC 8445 §9): ICE added to a leg that ran
    /// without it would need its media owner (the pipeline, the bridge) rebuilt withheld, and ICE
    /// taken off leaves the responder's layer-4 gate dropping a peer that will never send another
    /// check. The ice-lite responder of a single-leg call keeps the session it was set up with
    /// (`answer_local/ice_lite.rs`). Answering as though it were one would advertise a session
    /// nothing serves, so it is refused by name. `None` for every other re-offer, and always under
    /// `--ice-full`.
    ///
    /// Asked before **anything** is reserved or written (the floor keys a re-offer carries are
    /// reserved in a ledger the moment the verb is admitted), so a refused re-offer leaves no trace.
    fn lite_reoffer_ice_refusal(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        sdp: &str,
    ) -> Option<CmdResult> {
        if self.ice_agents.is_some() {
            return None;
        }
        let offers_ice = sdp::parse(sdp)
            .ok()
            .map(|info| peer_ice_credentials(&info).is_some())?;
        let runs_ice = self.calls.get(call_id).and_then(|call| {
            (call.admits(client, call_id) && call.far.is_none() && call.from_tag == from_tag)
                .then(|| call.near_remote_ice.is_some())
        })?;
        let reason = match (runs_ice, offers_ice) {
            (false, true) => {
                "reoffer-ice-added: the leg runs without ICE, and a re-offer cannot add it"
            }
            (true, false) => {
                "reoffer-ice-removed: the leg runs ICE, and a re-offer cannot take it off; \
                 restate the offer with its ICE credentials"
            }
            _ => return None,
        };
        Some(CmdResult::Error {
            reason: format!("re-offer: {reason}"),
        })
    }

    /// A re-offer's ICE candidates: the offering leg's, for its rebuilt agent, and the presented
    /// leg's, for the SDP. Both are the ones already advertised when stored — the ports are unchanged,
    /// which is exactly the property that lets media keep flowing across a restart — and are gathered
    /// only when there is nothing stored (ICE added mid-call, or a call restored from a snapshot). A
    /// far leg `ice: remove` took ICE off presents none, so it gathers none either.
    async fn reoffer_candidates(
        &self,
        state: &ReofferState,
        (offering_leg, presented_leg): (Leg, Leg),
        presented_party: Party,
        creds: &IceCredentials,
        far_ice_removed: bool,
    ) -> (
        Vec<siphon_rtp_ice::Candidate>,
        Vec<siphon_rtp_ice::Candidate>,
    ) {
        let (offering_stored, presented_stored) = match state.party {
            Party::Near => (&state.near_local_candidates, &state.far_local_candidates),
            Party::Far => (&state.far_local_candidates, &state.near_local_candidates),
        };
        let uses_ice = |leg_party: Party| leg_party == Party::Near || !far_ice_removed;
        let offering = if uses_ice(state.party) {
            self.leg_candidates(&offering_leg, offering_stored, creds)
                .await
        } else {
            Vec::new()
        };
        let presented = if presented_party == state.party {
            offering.clone()
        } else if uses_ice(presented_party) {
            self.leg_candidates(&presented_leg, presented_stored, creds)
                .await
        } else {
            Vec::new()
        };
        (offering, presented)
    }
}

/// What a re-offer writes on its call once it is certain to be answered.
struct ReofferRecord<'a> {
    party: Party,
    info: &'a sdp::MediaInfo,
    sdp: &'a str,
    profile: &'a ProfileFlags,
    reoffered_codecs: Vec<CodecSpec>,
    new_remote_ice: Option<IceCredentials>,
    ice_creds: Option<IceCredentials>,
    far_ice_removed: bool,
    /// The offering leg's candidates, and the presented leg's.
    candidates: (
        &'a Vec<siphon_rtp_ice::Candidate>,
        &'a Vec<siphon_rtp_ice::Candidate>,
    ),
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    fn record_reoffer(&self, call_id: &str, record: ReofferRecord<'_>) {
        let ReofferRecord {
            party,
            info,
            sdp,
            profile,
            reoffered_codecs,
            new_remote_ice,
            ice_creds,
            far_ice_removed,
            candidates: (offering_candidates, presented_candidates),
        } = record;
        // Record the offering party's new state on its own leg. Its `received-from` hint moves with
        // it when the re-offer carries one (an app that switched network re-INVITEs from a new public
        // address) and is kept when it carries none: one proxy-observed address replaces another, and
        // the latch still governs from the first accepted packet (docs/security-and-nat.md §4 layer 2).
        // The media path itself is re-wired by the answer that completes this exchange.
        if let Some(mut call) = self.calls.get_mut(call_id) {
            match party {
                Party::Near => {
                    call.set_near_remote_rtp(info.remote_rtp);
                    call.set_near_remote_rtcp(info.remote_rtcp);
                    move_text_address(&mut call.near, info);
                    // A re-offer restates A's codec list, so a later `answer` negotiates against it
                    // (the guard above refused a list that drops the negotiated codec); one that
                    // resolves no codec leaves the stored set alone.
                    if !reoffered_codecs.is_empty() {
                        call.near_offered_codecs = reoffered_codecs;
                        call.record_near_offered_events(info);
                    }
                    call.near_remote_ice = new_remote_ice;
                    call.near_remote_candidates = info.candidates.clone();
                    call.near_peer_is_lite = info.ice_lite;
                    // A's re-offer restates its DTLS keying. A changed certificate or `a=tls-id` starts
                    // a new association, which the answer settles afresh (RFC 8842 §3.1, §5.5).
                    call.near_dtls
                        .iter_mut()
                        .for_each(|near_dtls| near_dtls.restate(info));
                    if profile.received_from.is_some() {
                        call.offer_received_from = profile.received_from;
                    }
                    // A re-offer from A supersedes any from B still waiting for an answer.
                    call.pending_far_reoffer = None;
                    // A re-offer restates the offering party's own direction, so this is where hold is
                    // applied *and* where the unhold re-arms the dead-path timer (RFC 3264 §8 — a
                    // subsequent offer modifies the session, and §8.4 makes hold/unhold exactly such an
                    // offer). Taken unconditionally: `sendrecv` is the meaning of an absent attribute,
                    // so "no direction line in this re-offer" genuinely means the party is active again.
                    call.near_direction = info.direction;
                }
                Party::Far => {
                    if let Some(far) = call.far.as_mut() {
                        far.remote_rtp = Some(info.remote_rtp);
                        far.remote_rtcp = Some(info.remote_rtcp);
                        move_text_address(far, info);
                    }
                    call.far_remote_ice = new_remote_ice;
                    if profile.received_from.is_some() {
                        call.far_received_from = profile.received_from;
                    }
                    // Held for A's answer, which re-wires the media path against it.
                    call.pending_far_reoffer = Some(sdp.to_string());
                    // As above, for a re-offer the answering party initiated.
                    call.far_direction = info.direction;
                }
            }
            call.ice = ice_creds.clone();
            // A far leg still awaiting its first answer answers early checks under the credentials
            // the offer advertised (`arm_early_ice`): when they rotate, so do those, and what the old
            // pair authenticated is forgotten.
            if let (Some(creds), Some(far)) = (ice_creds.as_ref(), call.far.as_ref()) {
                for endpoint in far.endpoint_ids() {
                    self.early_ice
                        .rekey_early(endpoint, &creds.ufrag, &creds.pwd);
                }
            }
            // Kept for the answer that completes this exchange, which must not arm B's leg either.
            call.far_ice_removed = far_ice_removed;
            // Both legs' candidates, as now advertised or about to be: the presented leg's are what its
            // party is being told, the offering leg's what its rebuilt agent runs on.
            if ice_creds.is_some() {
                let (near_candidates, far_candidates) = match party {
                    Party::Near => (offering_candidates, presented_candidates),
                    Party::Far => (presented_candidates, offering_candidates),
                };
                call.near_local_candidates = near_candidates.clone();
                if call.far.is_some() {
                    call.far_local_candidates = far_candidates.clone();
                }
            }
        }
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Rebuild the offering leg's agent against the restarted session. Crucially the datapath's
    /// adopted source is left alone: under the layer-4 gate media keeps flowing on the previously
    /// selected pair until the new agent selects one and calls `adopt_source` again (RFC 8445 §9.3 —
    /// an agent continues using the old session's pair until the new one completes).
    ///
    /// A restart always replaces the agent, with or without candidates (RFC 8839 §4.4.1.1): a
    /// candidate-less one starts a fresh wait (RFC 8838), not the old exchange's deadline. A no-op
    /// without `--ice-full` or without credentials on both sides.
    fn rebuild_ice_agents(
        &self,
        call_id: &str,
        offering_leg: Leg,
        (local, remote): (Option<&IceCredentials>, Option<&IceCredentials>),
        (info, offering_candidates): (&sdp::MediaInfo, &[siphon_rtp_ice::Candidate]),
    ) {
        let (Some(agents), Some(creds), Some(remote)) = (self.ice_agents.as_ref(), local, remote)
        else {
            return;
        };
        let config = IceConfig {
            local_ufrag: creds.ufrag.clone(),
            local_pwd: creds.pwd.clone(),
        };
        for endpoint in offering_leg.endpoint_ids() {
            let Some(local_addr) = self.endpoint_address(endpoint) else {
                continue;
            };
            // RFC 5245 §4.1.2.1 component id: 1 = RTP, 2 = RTCP.
            let component = 1 + u16::from(endpoint != offering_leg.rtp.id);
            let agent_config = siphon_rtp_ice::agent::AgentConfig::new(
                siphon_rtp_ice::agent::Credentials::new(creds.ufrag.clone(), creds.pwd.clone()),
                siphon_rtp_ice::agent::Credentials::new(remote.ufrag.clone(), remote.pwd.clone()),
                // §6.1.1: the offerer controls, and here the peer re-offered — unless it is a lite
                // agent, which can never control.
                info.ice_lite,
                ice_tie_breaker(),
            )
            .with_candidates(
                filter_component(offering_candidates, component),
                filter_component(&info.candidates, component),
            )
            .awaiting_candidates(info.candidates.is_empty());
            self.datapath.set_ice_agent(
                endpoint,
                config.clone(),
                IceAgentMode::ForwardOnly,
                agents.events(),
            );
            let session = self.datapath.ice_generation(endpoint);
            agents.register(endpoint, call_id, local_addr, agent_config, 0, session);
        }
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Handle a **re-offer** on a live call (RFC 3264 §8 — a SIP re-INVITE): renegotiate on the
    /// *existing* media ports, and restart ICE if the peer's credentials changed (RFC 8445 §9).
    ///
    /// The contrast with a repeated [`Self::offer`] is the whole point of the verb. An `Offer` on a
    /// live call-id replaces it: the old call is torn down and the replacement binds fresh ports, so
    /// the peer has to be told a new address. A `Reoffer` keeps every port, so the media path is
    /// undisturbed and the dialog continues — which is what a re-INVITE means, and what makes an ICE
    /// restart possible at all (there is nothing to restart if the call was replaced).
    ///
    /// **Either party may re-offer**, resolved by tag: the call's `from_tag` is A (the near leg), its
    /// `to_tag` is B (the far leg), and anything else — including B's tag before B has answered — is
    /// `unknown_call`. Owner-only first (A3 — docs/security-and-nat.md §5).
    ///
    /// **Which leg the SDP presents.** The offering party's SDP describes *its* leg, so that is where
    /// its new address, ICE credentials and `received-from` hint are recorded. The rewritten SDP is
    /// delivered to the *other* party, so it presents the leg facing that party — the far leg for a
    /// re-offer from A, the near leg for one from B — exactly as that party last saw it (RFC 3264 §8:
    /// a subsequent offer modifies the SDP its recipient last received, and an address in it tells the
    /// recipient where to send). The ports do not move, and presenting the offerer's own leg instead
    /// tells the recipient to send its media into the offerer's socket, where the source gate drops
    /// it. A re-offer from B is completed by A's answer, which [`Self::answer`] accepts with the tags
    /// reversed.
    ///
    /// **Scope, stated rather than silently ignored:** this renegotiates the peer's *transport* — its
    /// signalled address and its ICE credentials/candidates. A re-offer that changes the negotiated
    /// codec is **rejected**, not quietly accepted: rebuilding a live transcode pipeline mid-call is
    /// its own piece of work, and answering "ok" while continuing to run the old codec would be worse
    /// than saying no. For the same reason a re-offer from B that drops the far leg's SRTP keying is
    /// refused rather than bridged in the clear.
    pub(super) async fn reoffer(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        sdp: &str,
        profile: &ProfileFlags,
    ) -> CmdResult {
        // A data-only call, or a data-only SDP offered to a call that relays audio.
        if let Some(result) = self
            .reoffer_data_only_gate(client, call_id, from_tag, sdp, profile)
            .await
        {
            return result;
        }
        // The caller of a single-leg call switching it to T.38, as `answer_local` takes it.
        let single_leg_caller = self
            .owned_call(client, call_id, |call| {
                call.far.is_none() && call.from_tag == from_tag
            })
            .unwrap_or(false);
        if single_leg_caller {
            if let Some(result) = self
                .fax_switch("re-offer", client, call_id, sdp, profile)
                .await
            {
                return result;
            }
        }
        if let Some(refusal) = self.lite_reoffer_ice_refusal(client, call_id, from_tag, sdp) {
            return refusal;
        }
        // A joined call answers a re-offer that leaves its codec and DTLS association alone; asked
        // before anything is reserved or written.
        if let Some(refusal) = self.joined_reoffer_refusal(client, call_id, from_tag, sdp) {
            return refusal;
        }
        // A single-leg call keeps the DTLS association its caller leg is keyed under.
        if let Some(refusal) = self.single_leg_dtls_refusal(client, call_id, from_tag, sdp) {
            return refusal;
        }
        // Floor keys the re-offer carries are installed in the SRTCP ledger before anything changes.
        if let Err(reason) = self.reserve_floor_keys(profile) {
            return CmdResult::Error {
                reason: format!("re-offer: floor_keys: {reason}"),
            };
        }
        self.reoffer_admitted(client, call_id, from_tag, sdp, profile)
            .await
    }

    async fn reoffer_admitted(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        sdp: &str,
        profile: &ProfileFlags,
    ) -> CmdResult {
        let info = match sdp::parse(sdp) {
            Ok(info) => info,
            Err(error) => {
                return CmdResult::Error {
                    reason: format!("re-offer SDP parse failed: {error}"),
                }
            }
        };

        // Snapshot what we need under the guard: ownership first, then which party is re-offering.
        let Some(state) = self.calls.get(call_id).and_then(|call| {
            if !call.admits(client, call_id) {
                return None;
            }
            let party = if call.from_tag == from_tag {
                Party::Near
            } else if call.to_tag.as_deref() == Some(from_tag) {
                // `to_tag` is only ever set by an answer, so an unanswered call has no B to re-offer.
                Party::Far
            } else {
                return None;
            };
            Some(ReofferState::capture(&call, party))
        }) else {
            return unknown_call(call_id);
        };
        let party = state.party;
        // A call whose leg is joined with another's: its re-offer is answered as the call's own
        // (RFC 3264 §8) and moves nothing under the join's relay (`join_leg/reoffer.rs`).
        let joined = self.joins.peer_of(call_id).map(|joined| joined.role);
        // The leg the re-offering party talks to, and the one the rewritten SDP presents. A call the
        // engine answered itself (`answer_local`) has no far leg: its caller reaches the near socket,
        // and that is the only leg there is to present.
        let (offering_leg, presented_leg, presented_party) = match (party, state.far) {
            (Party::Near, Some(far)) => (state.near, far, Party::Far),
            (Party::Near, None) => (state.near, state.near, Party::Near),
            (Party::Far, Some(far)) => (far, state.near, Party::Near),
            // `Party::Far` is only resolved from a `to_tag`, which only `answer` sets, and `answer`
            // refuses a call with no far leg.
            (Party::Far, None) => return unknown_call(call_id),
        };

        // A codec change needs a pipeline rebuild we do not do here — say so. What counts as a change
        // is whether the re-offer still *lists* the codec this party negotiated, not whether it leads
        // with it: a phone that offered G.729 first and settled on G.711 restates that same preference
        // order on every re-INVITE (RFC 3264 §8 — a re-offer restates the whole session), and holding
        // it to its first entry would reject a re-offer that renegotiates nothing.
        let reoffered_codecs = info.audio_codecs();
        if let Some(refusal) = dropped_codec_refusal(&state, &reoffered_codecs) {
            return refusal;
        }
        // A secure far leg stays secure: B's re-offer must keep keying it the way it is keyed, or the
        // engine would have to bridge B in the clear or invent keying it cannot answer with — never
        // silently (docs/security-and-nat.md Layer 5). The answer to it re-presents the engine's own
        // key or fingerprint, so B must still offer something that answer can select (RFC 4568 §5.1.2:
        // the answer picks one offered `a=crypto` and keeps its suite). A DTLS-SRTP leg the engine
        // terminates on A's side holds A's re-offer to the same rule.
        if let Some(reason) = reoffer_security_refusal(&state, &info) {
            return CmdResult::Error {
                reason: format!("re-offer: {reason}"),
            };
        }

        let near_sdes = match self.settle_near_sdes(call_id, &state, &info) {
            Ok(keys) => keys,
            Err(refusal) => return *refusal,
        };
        // B's leg carries no ICE once `ice: remove` took it off: at offer, and kept so a re-offer
        // presents B's leg as B last saw it, or by this re-offer toward B restating the directive. A's
        // own leg keeps the engine's ICE either way (RFC 8839 §4.2.5).
        let far_ice_removed = state.far_ice_removed
            || (presented_party == Party::Far
                && ice_directive(profile) == Some(IceDirective::Remove));
        // RFC 8445 §9.1.1.1: an ICE restart is signalled by new credentials on the re-offer. B's are not
        // read on a leg without ICE, so they neither restart ICE nor arm an agent there.
        let new_remote_ice =
            peer_ice_credentials(&info).filter(|_| !(party == Party::Far && far_ice_removed));
        let ice_restart = match (state.previous_remote_ice.as_ref(), new_remote_ice.as_ref()) {
            (Some(previous), Some(new)) => previous != new,
            // Peer added ICE where it had none, or dropped it: both change the ICE session.
            (None, Some(_)) | (Some(_), None) => true,
            (None, None) => false,
        };

        // Fresh local credentials for a restart (§9.1.1.1: a restarting agent MUST use new ones);
        // otherwise keep advertising the ones already in play.
        let ice_creds = if ice_restart && new_remote_ice.is_some() {
            ice::generate_credentials()
        } else {
            state.ice.clone()
        };

        if ice_restart {
            tracing::info!(
                target: "siphon_rtp::media",
                %call_id,
                offered_by = party.label(),
                "ICE restart (RFC 8445 §9): the re-offer carries new peer credentials — new session, \
                 media continues on the current pair until the new one is selected"
            );
        }

        // See `reoffer_candidates`: stored candidates are re-used, and B's leg has none without ICE.
        let (offering_candidates, presented_candidates) = match ice_creds.as_ref() {
            Some(creds) => {
                self.reoffer_candidates(
                    &state,
                    (offering_leg, presented_leg),
                    presented_party,
                    creds,
                    far_ice_removed,
                )
                .await
            }
            None => (Vec::new(), Vec::new()),
        };

        // A secure (SDES-SRTP) text stream is re-presented with the engine's own stored key for the
        // presented leg — the key that party already holds (RFC 4568: a re-offer re-presents the key,
        // it never mints one). That key always exists once the secure text leg registered at answer;
        // fail closed rather than present a secure stream as plaintext if it is somehow absent
        // (docs/security-and-nat.md Layer 5f — never bridge or present secure↔insecure).
        if state.secure_text_key_missing(presented_party) {
            return error_result(
                "re-offer secure text",
                &"secure text stream has no stored engine a=crypto to re-present",
            );
        }
        // The lent leg answers with the engine's own DTLS identity, as its answer to the first offer
        // did, so the association is kept (RFC 8842 §5.5).
        let lent_dtls = match self.lent_dtls_for(call_id, joined) {
            Ok(advertisement) => advertisement,
            Err(refusal) => return *refusal,
        };
        // A call the engine answered itself is answered by the engine again: its caller is shown
        // the engine's own DTLS identity, never its own echoed back (RFC 8842 §5.5, RFC 5763 §5).
        // The single-leg association lives in the DTLS bridge, so it is read from there.
        let lent_dtls = lent_dtls.or_else(|| {
            (state.far.is_none() && state.near_dtls.is_none() && presented_party == Party::Near)
                .then(|| self.association_dtls_advertisement(call_id))
                .flatten()
        });
        let presented_media = presented_leg.engine_media();
        let mux_override = reoffer_mux_override(&presented_leg, &info, profile);
        let codec_policy = parse_codec_flags(&profile.flags);
        let floor_fmtp = self.reoffer_floor_fmtp(call_id, from_tag, profile);
        let floor_fmtp = floor_fmtp.as_deref();
        let presentation = match presented_party {
            // Delivered to B: the far leg, presented as the original offer presented it.
            Party::Far => {
                // RFC 8839 §5.3: the offerer's default destination matches none of its candidates.
                let ice_mismatch =
                    siphon_rtp_ice::is_ice_mismatch(info.remote_rtp, &info.candidates)
                        && ice_directive(profile) != Some(IceDirective::Force);
                let dtls = if state.far_dtls {
                    let Some(fingerprint) = self.engine_fingerprint() else {
                        return error_result(
                            "re-offer DTLS-SRTP",
                            &"engine has no DTLS certificate",
                        );
                    };
                    Some((fingerprint, offered_dtls_setup(dtls_directive(profile))))
                } else {
                    None
                };
                let text = match presented_leg.text_anchor(state.far_text_local_crypto) {
                    Some(anchor) => anchor,
                    // The engine has no text endpoint on this leg to anchor a stream the offerer
                    // added mid-call, and passing it through would hand B the offerer's own (often
                    // private) text address — decline it (RFC 3264 §6/§8.2).
                    None if info.text.is_some() => TextRewrite::Decline,
                    None => TextRewrite::None,
                };
                LegPresentation {
                    engine: presented_media,
                    image: presented_leg.image_rewrite(info.image.is_some()),
                    floor: presented_leg.floor_rewrite(floor_fmtp),
                    ice: self.offer_ice_presentation(
                        ice_creds.as_ref(),
                        &presented_candidates,
                        ice_mismatch,
                        far_ice_removed,
                    ),
                    // A terminated secure offerer's keying never reaches B: B's leg stays the plain
                    // RTP the original offer presented, unless B has keying of its own.
                    security: far_security(
                        state.far_downgraded_to_plain,
                        dtls,
                        state.far_local_crypto,
                    )
                    .or((state.near_local_crypto.is_some()
                        || state.near_dtls.is_some())
                    .then_some(sdp::SecurityAdvertisement::Plain)),
                    mux_override,
                    text,
                    codec: CodecPresentation::Policy(&codec_policy),
                }
            }
            // Delivered to A: the near leg, presented as the answer presented it.
            Party::Near => {
                let text = if state.far.is_none() {
                    // A single-leg call: the near leg's text, if it has any, as its caller knows it.
                    presented_leg
                        .text_anchor(state.near_text_local_crypto)
                        .unwrap_or(TextRewrite::None)
                } else if let Some(secure) = state.near_text_local_crypto {
                    presented_leg
                        .text_anchor(Some(secure))
                        .unwrap_or(TextRewrite::Decline)
                } else if state.text_relayed {
                    presented_leg
                        .text_anchor(None)
                        .unwrap_or(TextRewrite::Decline)
                } else if info.text.is_some() {
                    // A never had a text stream accepted on this call: nothing to anchor it to.
                    TextRewrite::Decline
                } else {
                    TextRewrite::None
                };
                LegPresentation {
                    engine: presented_media,
                    image: presented_leg.image_rewrite(info.image.is_some()),
                    floor: presented_leg.floor_rewrite(floor_fmtp),
                    ice: self.answer_ice_presentation(ice_creds.as_ref(), &presented_candidates),
                    // The key this exchange settled: the answer names the accepted line's tag
                    // (RFC 4568 §5.1.3), which the pre-re-offer record does not carry.
                    security: near_security(
                        state.near_answer(near_sdes),
                        // A terminated DTLS offerer is offered the engine's own fingerprint again
                        // with `actpass` and the `a=tls-id` already assigned to it, which is how a
                        // subsequent offer keeps the association (RFC 8842 §5.5).
                        state
                            .near_dtls
                            .as_ref()
                            .zip(self.engine_fingerprint())
                            .map(|(near, fingerprint)| {
                                (fingerprint, sdp::Setup::Actpass, near.local_tls_id.clone())
                            })
                            .or(lent_dtls),
                        state.far_local_crypto.is_some() || state.far_dtls,
                    ),
                    mux_override,
                    text,
                    // A transcoding call sends A its own codec whatever B uses (RFC 3264 §6). A
                    // single-leg call's re-offer keeps the codec list it was sent: the engine is the
                    // far side there, and choosing for it is `answer_local`'s job.
                    // A joined call's relay runs its negotiated codec, so its answer carries that
                    // codec alone: the party cannot move to another the relay would not decode.
                    codec: match state.near_codec.as_ref() {
                        Some(codec)
                            if (state.far.is_some() && state.transcoding) || joined.is_some() =>
                        {
                            CodecPresentation::Own {
                                codec,
                                telephone_event: state.near_telephone_event,
                            }
                        }
                        _ => CodecPresentation::AsReceived,
                    },
                }
            }
        };
        // A joined call answers before it writes anything: its answer is built, its relay's gates
        // are delivered and the join is checked still standing, so every refusal left both calls as
        // they were (the gates are the only thing the relay is told, and they come last).
        // The guard (the interception lock) is held to the end of the function, which does not
        // await again for a joined call: the end of a join takes the same lock to take the pair, so
        // it cannot run between the check that the join stands and the writes.
        let (early_reply, presentation, _joined_commit) = if joined.is_some() {
            let (reply, numbers) = self
                .reoffer_video_reply(call_id, party, sdp, profile, presentation, true)
                .await;
            if matches!(reply, CmdResult::Error { .. }) {
                return reply;
            }
            let held = match self.commit_joined_reoffer(call_id, &info).await {
                Ok(held) => held,
                Err(refusal) => return *refusal,
            };
            // Only now that nothing can refuse: the numbers the re-offer presented (a joined call is
            // never SRTP end to end between two parties, so this records and does not refuse).
            if let Err(refusal) = self.record_reoffer_numbers(call_id, party, &numbers) {
                return *refusal;
            }
            (Some(reply), None, Some(held))
        } else {
            (None, Some(presentation), None)
        };

        // Before the first write (the ICE agent rebuild below is one): a pipeline that cannot take
        // the direction fails the verb, so a refused re-offer leaves the call as it was.
        if let Err(refusal) = self.deliver_single_leg_gate(call_id, &state, &info).await {
            return *refusal;
        }
        if ice_restart {
            self.rebuild_ice_agents(
                call_id,
                offering_leg,
                (ice_creds.as_ref(), new_remote_ice.as_ref()),
                (&info, &offering_candidates),
            );
        }
        self.restart_lite_responder(
            state.far.is_none() && ice_restart,
            offering_leg.endpoint_ids(),
            ice_creds.as_ref(),
        );
        self.record_reoffer(
            call_id,
            ReofferRecord {
                party,
                info: &info,
                sdp,
                profile,
                reoffered_codecs,
                new_remote_ice,
                ice_creds: ice_creds.clone(),
                far_ice_removed,
                candidates: (&offering_candidates, &presented_candidates),
            },
        );

        log_reoffer(
            call_id,
            (party, presented_party),
            (info.remote_rtp, &presented_media),
            ice_restart,
        );
        let reply = match (early_reply, presentation) {
            (Some(reply), _) => reply,
            (None, Some(presentation)) => {
                self.reoffer_video_reply(call_id, party, sdp, profile, presentation, false)
                    .await
                    .0
            }
            (None, None) => error_result("re-offer", &"no answer was built"),
        };
        // RFC 3264 §6.1: the answer's direction is the complement of the offered one, so a hold
        // offered `sendonly` is answered `recvonly` and the party reads its own hold back.
        // The same holds for a call the engine answered itself: the engine is the answerer of every
        // re-offer there, so a hold is never echoed back, and a declined video section carries
        // none of the offerer's transport or keying lines.
        let reply = if joined.is_none() && state.far.is_none() && party == Party::Near {
            super::join_leg::reoffer::with_bare_declined_video(
                super::join_leg::reoffer::with_answered_direction(reply, info.direction),
            )
        } else if joined.is_some() {
            let reply = super::join_leg::reoffer::with_bare_declined_video(
                super::join_leg::reoffer::with_answered_direction(reply, info.direction),
            );
            if joined == Some(super::join_leg::JoinRole::Host) && state.near_local_crypto.is_none()
            {
                super::join_leg::reoffer::without_crypto(reply)
            } else {
                reply
            }
        } else {
            reply
        };
        self.commit_near_sdes(call_id, (&state, &info), near_sdes, reply)
    }
}

/// Media-plane lifecycle: which party re-offered and what the other one is being shown — the single
/// line that tells an operator where each side has been told to send.
fn log_reoffer(
    call_id: &str,
    (party, presented_party): (Party, Party),
    (offerer, presented_media): (SocketAddr, &sdp::EngineMedia),
    ice_restart: bool,
) {
    tracing::info!(
        target: "siphon_rtp::media",
        call_id = %call_id,
        offered_by = party.label(),
        offerer = %offerer,
        presented_leg = presented_party.label(),
        presented = %SocketAddr::new(presented_media.advertised_ip, presented_media.rtp.port()),
        ice_restart,
        "re-offer"
    );
}

#[cfg(test)]
mod peer_move_tests {
    use super::moved_between;
    use std::net::SocketAddr;

    fn address(text: &str) -> SocketAddr {
        text.parse().expect("address")
    }

    #[test]
    fn another_ip_or_port_is_a_move() {
        assert!(moved_between(
            Some(address("192.0.2.1:4000")),
            address("192.0.2.1:4002")
        ));
        assert!(moved_between(
            Some(address("192.0.2.1:4000")),
            address("192.0.2.9:4000")
        ));
        assert!(!moved_between(
            Some(address("192.0.2.1:4000")),
            address("192.0.2.1:4000")
        ));
    }

    #[test]
    fn an_old_style_hold_and_its_unhold_are_not_moves() {
        // RFC 3264 §8.4: `c=0.0.0.0` names no sender address, in either direction.
        assert!(!moved_between(
            Some(address("192.0.2.1:4000")),
            address("0.0.0.0:4000")
        ));
        assert!(!moved_between(
            Some(address("0.0.0.0:4000")),
            address("192.0.2.1:4002")
        ));
        assert!(!moved_between(
            Some(address("192.0.2.1:4000")),
            address("192.0.2.1:0")
        ));
        assert!(!moved_between(None, address("192.0.2.1:4000")));
    }
}
