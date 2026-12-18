//! Which answered formats an `offer_local` call accepts media on (RFC 3264 §5.1, §6.1).

use siphon_rtp_codec::factory::{self, CodecSpec};

use super::negotiate::same_codec;
use super::offer_local::LocalOfferState;
use super::Call;
use crate::sdp;

/// The offered format an answered one selects, and the payload type the engine receives it on.
///
/// RFC 3264 §5.1, §6.1: the answer may renumber a dynamic payload type, so a format is matched by
/// its encoding name, clock rate and channels and never by its number; for AMR the `octet-align`
/// payload format parameter must agree too (RFC 4867 §8.3.1). The answered spec, with the answer's
/// number and parameters, is what the engine sends; the offered number is what it receives.
pub(super) fn match_offered_format(
    answered: CodecSpec,
    offered: &[CodecSpec],
) -> Option<(CodecSpec, u8)> {
    let listed = offered
        .iter()
        .find(|listed| same_codec(listed, &answered))?;
    let octet_aligned = |spec: &CodecSpec| spec.amr.and_then(|amr| amr.octet_align) == Some(true);
    if answered.is_amr() && octet_aligned(&answered) != octet_aligned(listed) {
        return None;
    }
    let ingress = listed.payload_type;
    Some((answered, ingress))
}

/// The further answered formats a WebSocket bridge may decode alongside the one the call runs on
/// (received on `ingress_payload_type`), each as the answer's spec with the payload type the offer
/// numbered it, which is what the caller sends it on.
///
/// RFC 3264 §6.1: the caller may send any format its answer lists, so every one the offer carried
/// and the engine has a decoder for is a candidate. Whether a candidate can share the leg's PCM
/// shape (rate, channels, frame length, RTP clock) is decided where its decoder is built and
/// registered on the leg (`MediaLeg::add_ingress_decoder`), and only a registered one is accepted
/// at the route: a format that cannot is refused and counted, never fed to the wrong decoder.
pub(super) fn also_decoded_formats(
    info: &sdp::MediaInfo,
    offered: &[CodecSpec],
    ingress_payload_type: u8,
) -> Vec<(u8, CodecSpec)> {
    info.audio_codecs()
        .into_iter()
        .filter_map(|answered| match_offered_format(answered, offered))
        .filter(|(spec, offered_payload_type)| {
            *offered_payload_type != ingress_payload_type && factory::decoder_for(spec).is_ok()
        })
        .map(|(spec, offered_payload_type)| (offered_payload_type, spec))
        .collect()
}

impl Call {
    /// The further answered formats a WebSocket bridge also decodes (see
    /// `LocalOfferState::Answered`); empty on every other call.
    pub(super) fn local_also_decoded(&self) -> Vec<(u8, CodecSpec)> {
        match self.local_offer.as_ref() {
            Some(LocalOfferState::Answered { also_decoded, .. }) => also_decoded.clone(),
            _ => Vec::new(),
        }
    }
}
