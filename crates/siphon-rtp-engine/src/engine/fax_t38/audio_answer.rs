//! The peer's answer to the audio offer `fax_t38_cancel` hands back, which the controller delivers as
//! `answer` on the single-leg call.
//!
//! The engine's T.38 offer keeps the audio in place at port 0 (RFC 3264 §8.2), so a peer that accepts
//! it without an image stream has taken the audio off, and the controller re-offers the audio with
//! the cancel's `sdp`. The peer's answer to that settles where the audio goes from then on: a stream
//! re-enabled by a later offer may come back on another port, and under another SSRC, than the one
//! it left (RFC 3264 §8.3.1). The call's own media pipeline is moved to the answered address in
//! place: its reply goes there, its source gate is drawn around it, and its latch starts afresh,
//! barring the transport the peer left (docs/security-and-nat.md §4 layers 2 and 3, "superseded").
//!
//! Everything that could refuse the answer is checked before anything is written, and the offer is
//! claimed (its generation checked, the call marked busy) in the same guard that takes it out, so a
//! refused or stale answer leaves the call as it was. The offer listed one audio format
//! (`fax_t38_cancel` narrows it), restated the caller leg's keying unchanged, and kept the engine's
//! ICE credentials, so the answer either keeps all of that or is refused.

use std::net::SocketAddr;

use siphon_rtp_datapath::{Datapath, EndpointId};
use siphon_rtp_proto::{CmdResult, ProfileFlags};
use siphon_rtp_srtp::sdes::CryptoAttribute;

use super::super::join_leg::reoffer::AssociationRefusal;
use super::super::negotiate::{peer_ice_credentials, peer_media_address, SourcePosture};
use super::super::pipeline_kind::PipelineKind;
use super::super::reoffer::moved_between;
use super::super::{ok_empty, unknown_call, ClientId, Engine};
use super::AudioOfferOut;
use crate::media_pipeline::{MediaControl, PeerAnswer, PeerMove};
use crate::sdp;

const VERB: &str = "answer";

/// How long the control to the call's media pipeline may wait for room in its mailbox.
const DELIVERY_WAIT: std::time::Duration = std::time::Duration::from_millis(500);

fn refusal(token: &str, detail: &str) -> CmdResult {
    super::super::error_result(VERB, &format!("fax-audio-{token}: {detail}"))
}

/// What the answer is checked against, read from the call under one guard.
struct Snapshot {
    /// The call the answer was checked against ([`super::super::Call::instance`]).
    instance: u64,
    offer: AudioOfferOut,
    /// Where the engine sends the caller's audio now: its signalled address with the hint applied.
    previous: Option<SocketAddr>,
    remote_ice: Option<crate::ice::IceCredentials>,
    posture: SourcePosture,
    received_from: Option<std::net::IpAddr>,
    endpoint: EndpointId,
    endpoint_v4: bool,
    media_pipeline: bool,
    /// The engine's SDES key toward the caller and the caller's, on an SDES-SRTP leg (RFC 4568).
    sdes: Option<(CryptoAttribute, Option<CryptoAttribute>)>,
    /// Whether the call holds the live SRTP leg an SDES re-key is made on.
    secure_leg: bool,
}

/// The keys an SDES answer settles, when they are not the ones the leg runs: the engine's line and
/// the caller's new key.
type Rekey = Option<(CryptoAttribute, CryptoAttribute)>;

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Whether an `answer` on `call_id` from `from_tag` answers the audio offer of a
    /// `fax_t38_cancel`: an answered single-leg call whose caller that is, with the offer out.
    pub(in crate::engine) fn answers_fax_audio_offer(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
    ) -> bool {
        self.owned_call(client, call_id, |call| {
            call.far.is_none()
                && call.from_tag == from_tag
                && call.pending_local_offer().is_none()
                && call.fax_t38.audio_offer.is_some()
        })
        .unwrap_or(false)
    }

    /// The peer's answer to the audio offer of `fax_t38_cancel` ([`Self::answers_fax_audio_offer`]):
    /// the call's audio moves to the answered address, in place on its ports, and the reply carries
    /// no `sdp`.
    pub(in crate::engine) async fn fax_audio_answer(
        &self,
        client: ClientId,
        call_id: &str,
        answer: &str,
        profile: &ProfileFlags,
    ) -> CmdResult {
        let Some(snapshot) = self.owned_call(client, call_id, |call| {
            let offer = call.fax_t38.audio_offer.clone()?;
            let hint = call.offer_received_from;
            Some(Snapshot {
                instance: call.instance,
                offer,
                previous: call
                    .near
                    .remote_rtp
                    .map(|signalled| peer_media_address(signalled, hint)),
                remote_ice: call.near_remote_ice.clone(),
                posture: call.caller_source_posture,
                received_from: profile.received_from.or(hint),
                endpoint: call.caller_leg().rtp.id,
                endpoint_v4: call.caller_leg().rtp.local_addr.is_ipv4(),
                media_pipeline: call.pipeline == PipelineKind::Media,
                sdes: call
                    .near_local_crypto
                    .map(|local| (local, call.near_remote_crypto)),
                secure_leg: call.near_secure_key.is_some(),
            })
        }) else {
            return unknown_call(call_id);
        };
        let Some(snapshot) = snapshot else {
            return refusal("no-offer", "no audio offer of the engine's is out");
        };
        let info = match sdp::parse(answer) {
            Ok(info) => info,
            Err(error) => return refusal("refused", &format!("the answer has no audio: {error}")),
        };
        let destination = peer_media_address(info.remote_rtp, snapshot.received_from);
        let moved = moved_between(snapshot.previous, destination);
        if let Some(refused) = answer_refusal(&snapshot, &info, destination, moved) {
            return refused;
        }
        let rekey = match self.keying_refusal(&snapshot, &info, moved) {
            Ok(rekey) => rekey,
            Err(refused) => return *refused,
        };
        if let Err(refused) = self.claim_audio_offer(call_id, &snapshot) {
            return *refused;
        }
        let result = self
            .apply_audio_answer(call_id, &snapshot, &info, (destination, moved), rekey)
            .await;
        if let Some(mut call) = self
            .calls
            .get_mut(call_id)
            .filter(|call| call.instance == snapshot.instance)
        {
            call.fax_t38.busy = false;
            // A refused answer puts the offer back for a good one.
            if matches!(result, CmdResult::Error { .. }) {
                call.fax_t38.audio_offer = Some(snapshot.offer.clone());
            }
        }
        result
    }

    /// Why the answer's keying cannot be taken, or the SDES keys it moves the leg onto. The offer
    /// restated the caller leg's keying, so the answer keeps it: plain stays plain, a DTLS-SRTP leg
    /// keeps its association (RFC 8842 §5.5, RFC 5763 §5), and an SDES answer keeps the offered
    /// line's tag and suite (RFC 4568 §5.1.2), with a new key of the caller's taken on the leg.
    fn keying_refusal(
        &self,
        snapshot: &Snapshot,
        info: &sdp::MediaInfo,
        moved: bool,
    ) -> Result<Rekey, Box<CmdResult>> {
        if self
            .dtls_bridge()
            .association_identity(snapshot.endpoint)
            .is_some()
        {
            if let Some(refused) = self.dtls_association_refusal(
                snapshot.endpoint,
                info,
                AssociationRefusal {
                    verb: VERB,
                    token: "fax-audio-transport",
                    leg: "the caller's leg",
                    compare_tls_id: false,
                    require_association: true,
                },
            ) {
                return Err(Box::new(refused));
            }
            // The association's own flow owns the transport, with its gate and latch: moving it
            // needs a new registration of the flow, which this answer does not make.
            if moved {
                return Err(Box::new(refusal(
                    "transport",
                    "the caller's leg is DTLS-SRTP and the answer moves its address; not \
                     supported on a live call",
                )));
            }
            return Ok(None);
        }
        let Some((local, remote)) = snapshot.sdes else {
            if info.secure {
                return Err(Box::new(refusal(
                    "transport",
                    "the answer is secure RTP; the offer was plain RTP/AVP",
                )));
            }
            return Ok(None);
        };
        let accepted = info
            .crypto
            .first()
            .copied()
            .filter(|_| info.secure && !info.dtls);
        let Some(accepted) = accepted else {
            return Err(Box::new(refusal(
                "transport",
                "the caller's leg is SDES-SRTP (RFC 4568) and the answer carries no a=crypto",
            )));
        };
        if accepted.tag != local.tag || accepted.suite != local.suite {
            return Err(Box::new(refusal(
                "transport",
                "the answer does not accept the offered a=crypto line (RFC 4568 §5.1.2)",
            )));
        }
        if remote.is_some_and(|remote| remote.key == accepted.key) {
            return Ok(None);
        }
        // A new key of the caller's needs the live leg that decrypts it.
        if !snapshot.secure_leg {
            return Err(Box::new(refusal(
                "transport",
                "the caller's SRTP leg is being handed between owners and cannot be re-keyed now",
            )));
        }
        Ok(Some((local, accepted)))
    }

    /// Take the offer out of the call and mark it busy, if it is still the offer the answer was
    /// checked against on the same call and nothing else is switching it.
    fn claim_audio_offer(&self, call_id: &str, snapshot: &Snapshot) -> Result<(), Box<CmdResult>> {
        let Some(mut call) = self
            .calls
            .get_mut(call_id)
            .filter(|call| call.instance == snapshot.instance)
        else {
            return Err(Box::new(unknown_call(call_id)));
        };
        if call.fax_t38.busy {
            return Err(Box::new(super::refusal(
                VERB,
                "t38-busy",
                "a switch to T.38 is being made; retry",
            )));
        }
        let current = call
            .fax_t38
            .audio_offer
            .as_ref()
            .is_some_and(|offer| offer.generation == snapshot.offer.generation);
        if !current {
            return Err(Box::new(refusal(
                "no-offer",
                "the audio offer was withdrawn or replaced while the answer was checked",
            )));
        }
        call.fax_t38.audio_offer = None;
        call.fax_t38.busy = true;
        Ok(())
    }

    /// Deliver the answered direction and address to the call's media pipeline in one message, then
    /// record them.
    async fn apply_audio_answer(
        &self,
        call_id: &str,
        snapshot: &Snapshot,
        info: &sdp::MediaInfo,
        (destination, moved): (SocketAddr, bool),
        rekey: Rekey,
    ) -> CmdResult {
        if snapshot.media_pipeline {
            // RFC 3264 §6.1: a `recvonly` or `inactive` answer stops what the engine sends.
            let receives = self.leg_receives(info.direction, Some(destination), snapshot.endpoint);
            let peer_move = moved.then(|| PeerMove {
                gate: snapshot.posture.gate(destination),
                destination,
                rtcp: peer_media_address(info.remote_rtcp, snapshot.received_from),
                moved_at: self.datapath().now_micros(),
            });
            let delivered = self
                .media
                .control_within(
                    call_id,
                    MediaControl::AnswerPeer(PeerAnswer {
                        endpoint: snapshot.endpoint,
                        receives,
                        moved: peer_move,
                    }),
                    DELIVERY_WAIT,
                )
                .await;
            if !delivered {
                tracing::error!(
                    target: "siphon_rtp::fax",
                    call_id,
                    "an audio answer did not reach the call's media pipeline (no actor, or its \
                     mailbox stayed full)"
                );
                return refusal(
                    "undelivered",
                    "the media pipeline did not take the answer; nothing was changed",
                );
            }
        }
        // RFC 4568 §7.1.4: a new key restarts the stream's crypto context, on the moved transport.
        if let Some((local, accepted)) = rekey.as_ref() {
            if !self.rekey_single_leg(call_id, (local, accepted), moved) {
                tracing::error!(
                    target: "siphon_rtp::fax",
                    call_id,
                    "the caller's SRTP leg went away between the check and the re-key"
                );
            }
        }
        let Some(mut call) = self
            .calls
            .get_mut(call_id)
            .filter(|call| call.instance == snapshot.instance)
        else {
            return unknown_call(call_id);
        };
        call.set_near_remote_rtp(info.remote_rtp);
        call.near.remote_rtcp = Some(info.remote_rtcp);
        call.near_direction = info.direction;
        if let Some(received_from) = snapshot.received_from {
            call.offer_received_from = Some(received_from);
        }
        if let Some((_, accepted)) = rekey {
            call.near_remote_crypto = Some(accepted);
        }
        drop(call);
        tracing::info!(
            target: "siphon_rtp::fax",
            %call_id,
            peer = %destination,
            moved,
            "the peer answered the audio offer"
        );
        ok_empty()
    }
}

/// Why the answer's audio cannot be taken, if it cannot.
fn answer_refusal(
    snapshot: &Snapshot,
    info: &sdp::MediaInfo,
    destination: SocketAddr,
    moved: bool,
) -> Option<CmdResult> {
    if info.remote_rtp.port() == 0 {
        return Some(refusal(
            "refused",
            "the answer keeps the audio off (port 0); the call has no media",
        ));
    }
    // The caller's leg is bound in one family; an address in the other is unreachable from it.
    if destination.is_ipv4() != snapshot.endpoint_v4 {
        return Some(refusal(
            "transport",
            "the answer's audio address is in another address family than the call's",
        ));
    }
    if let Some(refused) = codec_refusal(&snapshot.offer, info) {
        return Some(refused);
    }
    // The offer kept the engine's ICE credentials, so the answer keeps the peer's: new ones are a
    // restart no offer asked for (RFC 8445 §9.1.1.1).
    if peer_ice_credentials(info) != snapshot.remote_ice {
        return Some(refusal(
            "ice",
            "the answer changes the ICE credentials; the offer restarted nothing",
        ));
    }
    // An ICE agent owns the transport of such a call (RFC 8445 §12): a move is its to make.
    if snapshot.posture == SourcePosture::Ice && moved {
        return Some(refusal(
            "ice",
            "the call runs ICE; an answer that moves its address needs an ICE restart",
        ));
    }
    None
}

/// Why the answer's format cannot be taken: it must take the offered format, as the same codec
/// (RFC 3264 §6.1; a static number needs no `a=rtpmap`, RFC 3551 §6), and under the number the
/// engine already sends on, since the pipeline does not renumber what it sends mid-call.
fn codec_refusal(offer: &AudioOfferOut, info: &sdp::MediaInfo) -> Option<CmdResult> {
    let payload_type = offer.audio_payload_type?;
    if !info.payload_types.contains(&payload_type) {
        return Some(refusal(
            "codec",
            &format!("the answer does not take the offered payload type {payload_type}"),
        ));
    }
    if let (Some((encoding, clock)), Some(mapped)) = (
        offer.codec.as_ref(),
        info.rtpmaps
            .iter()
            .find(|rtpmap| rtpmap.payload_type == payload_type),
    ) {
        if !mapped.encoding_name.eq_ignore_ascii_case(encoding) || mapped.clock_rate_hz != *clock {
            return Some(refusal(
                "codec",
                &format!(
                    "the answer maps payload type {payload_type} to another codec than the offered \
                     {encoding}/{clock}"
                ),
            ));
        }
    }
    if offer
        .egress_payload_type
        .is_some_and(|egress| egress != payload_type)
    {
        return Some(refusal(
            "codec",
            "the call sends this codec under another payload type than the offer's; renumbering \
             it mid-call is not supported",
        ));
    }
    None
}
