//! Which answered formats an `offer_local` call accepts media on (RFC 3264 §5.1, §6.1).

use siphon_rtp_codec::factory::{self, CodecSpec};

use super::negotiate::same_codec;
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

/// The further answered formats a WebSocket bridge also decodes, and their payload types as a bit set.
///
/// RFC 3264 §6.1: the caller may send any format its answer lists, so a WebSocket bridge decodes
/// each one the offer carried and the engine can decode, with the same PCM shape as the one the call
/// runs on (`chosen`, received on `ingress_payload_type`). The rest stay refused (and counted),
/// never fed to the wrong decoder. Each entry is the answer's spec with the number the offer gave
/// it, which is what the caller sends it on.
pub(super) fn also_decoded_formats(
    info: &sdp::MediaInfo,
    offered: &[CodecSpec],
    chosen: &CodecSpec,
    ingress_payload_type: u8,
) -> (Vec<(u8, CodecSpec)>, u128) {
    let also_decoded: Vec<(u8, CodecSpec)> = info
        .audio_codecs()
        .into_iter()
        .filter_map(|answered| match_offered_format(answered, offered))
        .filter(|(spec, offered_payload_type)| {
            *offered_payload_type != ingress_payload_type
                && spec.clock_rate_hz == chosen.clock_rate_hz
                && spec.decode_channels() == chosen.decode_channels()
                && spec.ptime_ms == chosen.ptime_ms
                && factory::decoder_for(spec).is_ok()
        })
        .map(|(spec, offered_payload_type)| (offered_payload_type, spec))
        .collect();
    let mask = also_decoded
        .iter()
        .filter(|(payload_type, _)| *payload_type < 128)
        .fold(0u128, |mask, (payload_type, _)| {
            mask | (1u128 << payload_type)
        });
    (also_decoded, mask)
}
