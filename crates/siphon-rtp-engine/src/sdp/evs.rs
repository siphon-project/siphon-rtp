//! The `audio/EVS` `a=fmtp` parameters of an SDP stream (3GPP TS 26.445 A.3), on their way to the
//! codec spec the decoder and the encoder are built from, and the ones the engine writes when it
//! offers or answers EVS.
//!
//! The 3GPP offer/answer text (A.3) is not available here; the rules below are those of the IANA
//! `audio/EVS` registration it is the source of (see `EvsParams::answered`).
//!
//! Every fmtp line is read this way, because the codec of a payload type is not known until the
//! rtpmaps are, and the parameters are only used for one that turns out to be EVS. A parameter the
//! registration defines with a value it does not permit gives [`EvsParams::malformed`] rather than a
//! default, so the payload type is relayed as it always was and never decoded on a guess.

use siphon_rtp_codec::evs_fmtp::{BandwidthRange, BitrateRange, EvsBandwidth, BITRATES};
use siphon_rtp_codec::factory::{CodecSpec, EvsParams, EVS_CLOCK_RATE_HZ, EVS_ENCODING_NAME};

/// The dynamic payload type the engine offers EVS on. Not a registered number (RFC 3551 §6 leaves
/// 96 to 127 to the session); 127 is the one IMS terminals conventionally use for it, and it keeps
/// clear of the 96 to 99 of the AMR pairs and the 100, 101, 110 and 111 of telephone-event and Opus.
pub(crate) const OFFERED_PAYLOAD_TYPE: u8 = 127;

/// The EVS the engine offers: every bit rate and bandwidth the encoder and the decoder carry, in
/// the EVS primary mode with both payload formats, stated explicitly (`br=5.9-128;bw=nb-fb`) rather
/// than left to the registration's defaults, which mean the same. The parameters are symmetric, so
/// they read the same as an offer and as an answer ([`fmtp_line`]). This is the engine's own
/// choice of what to put in an offer: neither A.3 nor IR.92 prescribes one for a media node.
pub(crate) fn offered(payload_type: u8) -> CodecSpec {
    let params = EvsParams {
        bitrate: Some(BitrateRange {
            low: BITRATES[0],
            high: BITRATES[BITRATES.len() - 1],
        }),
        bandwidth: Some(BandwidthRange {
            low: EvsBandwidth::Narrowband,
            high: EvsBandwidth::Fullband,
        }),
        ..EvsParams::default()
    };
    CodecSpec::new(payload_type, EVS_ENCODING_NAME, EVS_CLOCK_RATE_HZ, 1, 20)
        .with_evs_params(Some(params))
}

/// The `a=fmtp` line the engine writes for an EVS payload type, `None` for another codec or when
/// there is nothing to state. For a payload type taken from a peer's offer it is the answer
/// (`EvsParams::answered`); for the one the engine offers itself ([`offered`]) it is the offer.
pub(super) fn fmtp_line(codec: &CodecSpec) -> Option<String> {
    if !codec.is_evs() {
        return None;
    }
    // an offer with no EVS parameters is still answered with `max-red=0` (RFC 4867 §8.1)
    let body = codec.evs.unwrap_or_default().answered().to_fmtp();
    (!body.is_empty()).then(|| format!("a=fmtp:{} {body}", codec.payload_type))
}

/// Parse an `a=fmtp:<pt> ...` attribute value as the EVS parameters of that payload type. A line with
/// no EVS parameter in it records nothing, so a payload type that declared none keeps the
/// registration's defaults.
pub(super) fn parse_fmtp(value: &str) -> Option<(u8, EvsParams)> {
    let (payload_type, params) = super::split_fmtp(value)?;
    let parsed = EvsParams::parse(params).unwrap_or_else(|error| {
        tracing::debug!(
            target: "siphon_rtp::sdp",
            payload_type,
            %error,
            "an a=fmtp line is not valid audio/EVS parameters"
        );
        EvsParams {
            malformed: true,
            ..EvsParams::default()
        }
    });
    (parsed != EvsParams::default()).then_some((payload_type, parsed))
}

/// The spec of an EVS payload type with the parameters its peer declared: `hf-only` decides how every
/// payload is read, and the widest `bw` the peer sends decides the decoder's output rate.
pub(super) fn negotiated(
    spec: CodecSpec,
    declared: &[(u8, EvsParams)],
    payload_type: u8,
) -> CodecSpec {
    let params = declared
        .iter()
        .find(|(declared_type, _)| *declared_type == payload_type)
        .map(|(_, params)| *params);
    spec.with_evs_params(params)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_engines_own_offer_states_the_full_range() {
        let spec = offered(OFFERED_PAYLOAD_TYPE);
        assert_eq!(
            fmtp_line(&spec).as_deref(),
            Some("a=fmtp:127 br=5.9-128;bw=nb-fb;max-red=0")
        );
        assert_eq!(spec.evs_unsupported(), None);
    }

    #[test]
    fn an_answer_is_the_offer_seen_from_the_other_end() {
        let offered_params =
            EvsParams::parse("br=5.9-24.4;bw=nb-swb;ch-aw-recv=2;dtx-recv=0;br-recv=13.2")
                .expect("parses");
        let spec = CodecSpec::new(110, "EVS", 16_000, 1, 20).with_evs_params(Some(offered_params));
        assert_eq!(
            fmtp_line(&spec).as_deref(),
            Some("a=fmtp:110 br=5.9-24.4;br-send=13.2;bw=nb-swb;max-red=0")
        );
        // nothing declared still gets the engine's own max-red; another codec has none of this kind
        assert_eq!(
            fmtp_line(&CodecSpec::new(110, "EVS", 16_000, 1, 20)).as_deref(),
            Some("a=fmtp:110 max-red=0")
        );
        assert_eq!(fmtp_line(&CodecSpec::new(8, "PCMA", 8000, 1, 20)), None);
    }

    /// The answers to typical VoLTE offers, with what the engine then sends built from the offer.
    #[test]
    fn typical_volte_offers_are_answered_with_their_shared_parameters() {
        let rows = [
            // (the offer's fmtp, the answer's fmtp body, whether an encoder can be built)
            (
                "br=5.9-24.4;bw=nb-swb",
                Some("br=5.9-24.4;bw=nb-swb;max-red=0"),
                true,
            ),
            ("br=13.2;bw=wb", Some("br=13.2;bw=wb;max-red=0"), true),
            // the offerer's own wish for what it receives: not returned
            ("ch-aw-recv=2", Some("max-red=0"), true),
            ("hf-only=1", Some("hf-only=1;max-red=0"), true),
            (
                "br=5.9-24.4;bw=nb-swb;max-red=220",
                // the offerer's max-red is about its own sending: ours is stated, never echoed
                Some("br=5.9-24.4;bw=nb-swb;max-red=0"),
                true,
            ),
            (
                "evs-mode-switch=1;mode-set=0,2",
                Some("evs-mode-switch=1;mode-set=0,2;max-red=0"),
                true,
            ),
            // a floor above wideband cannot be kept in the AMR-WB IO mode: no encoder, so the
            // payload type is not selected
            (
                "bw=swb-fb;evs-mode-switch=1",
                Some("evs-mode-switch=1;bw=swb-fb;max-red=0"),
                false,
            ),
        ];
        for (offer, answer, encodable) in rows {
            let (_, params) = parse_fmtp(&format!("fmtp:110 {offer}")).expect("recorded");
            let spec = CodecSpec::new(110, "EVS", 16_000, 1, 20).with_evs_params(Some(params));
            assert_eq!(
                fmtp_line(&spec),
                answer.map(|body| format!("a=fmtp:110 {body}")),
                "{offer}"
            );
            assert_eq!(
                siphon_rtp_codec::factory::encoder_for(&spec).is_ok(),
                encodable && cfg!(feature = "evs"),
                "{offer}"
            );
        }
    }

    #[test]
    fn a_line_with_evs_parameters_is_recorded_under_its_payload_type() {
        let (payload_type, params) = parse_fmtp("fmtp:110 hf-only=1;bw=nb-wb").expect("recorded");
        assert_eq!(payload_type, 110);
        assert!(params.header_full_only());
        assert!(!params.malformed);
    }

    #[test]
    fn a_line_without_any_is_not_a_declaration() {
        assert_eq!(parse_fmtp("fmtp:110 some-future-parameter=1"), None);
        assert_eq!(parse_fmtp("fmtp:110 annexb=no"), None);
        assert_eq!(parse_fmtp("rtpmap:110 EVS/16000"), None);
    }

    #[test]
    fn a_parameter_the_registration_does_not_permit_is_malformed_not_dropped() {
        let (_, params) = parse_fmtp("fmtp:110 hf-only=maybe").expect("recorded");
        assert!(params.malformed);
    }

    #[test]
    fn only_the_declaring_payload_type_gets_the_parameters() {
        let declared = [(
            110,
            EvsParams {
                hf_only: Some(true),
                ..EvsParams::default()
            },
        )];
        let evs = |payload_type| CodecSpec::new(payload_type, "EVS", 16_000, 1, 20);
        assert!(negotiated(evs(110), &declared, 110).evs.is_some());
        assert_eq!(negotiated(evs(111), &declared, 111).evs, None);
    }
}
