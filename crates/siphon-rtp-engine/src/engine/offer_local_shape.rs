//! The offer an `offer_local` call makes, read off its profile: the security, ICE and RTCP
//! posture ([`resolve_offer_shape`]) and the codecs listed ([`offerable_local_codecs`]).

use siphon_rtp_codec::factory::{self, CodecSpec};
use siphon_rtp_proto::ProfileFlags;

use crate::sdp;

use super::answer_local::order_codec_candidates;
use super::dial_out::candidate_codecs;
use super::negotiate::{
    dtls_directive, ice_directive, offered_dtls_setup, parse_codec_flags, DtlsDirective,
    IceDirective,
};
use super::offer_local::MuxPosture;

/// The security, ICE and RTCP posture a profile asks an offer to carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct OfferShape {
    pub(super) keying: ShapeKeying,
    pub(super) ice: bool,
    pub(super) mux: MuxPosture,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ShapeKeying {
    Plain,
    Sdes,
    Dtls(sdp::Setup),
}

/// Read the security shape of an offer off `profile`, the way `offer` reads the far leg's: a
/// `UDP/TLS` transport is DTLS-SRTP unless `dtls: off` downgrades it to plain, any other transport
/// naming `SAVP` is SDES, and `ice: force` runs ICE. RTCP multiplexing (RFC 5761 §5.1.1): `offer`
/// offers it with a separate port as the fallback, `require` offers it exclusively (RFC 8858) and
/// refuses an answer that declines. A DTLS or ICE leg requires it by default (RFC 8829 §5.1.1, whose
/// transports are multiplexed); a plain or SDES leg offers separate RTCP unless asked.
pub(super) fn resolve_offer_shape(profile: &ProfileFlags) -> Result<OfferShape, String> {
    let transport = profile.transport_protocol.as_deref().unwrap_or_default();
    let directive = dtls_directive(profile);
    let dtls_transport = transport.contains("UDP/TLS");
    let keying = if dtls_transport && !matches!(directive, Some(DtlsDirective::Off)) {
        ShapeKeying::Dtls(offered_dtls_setup(directive))
    } else if !dtls_transport && transport.contains("SAVP") {
        ShapeKeying::Sdes
    } else {
        ShapeKeying::Plain
    };
    let ice = ice_directive(profile) == Some(IceDirective::Force);
    let explicit_mux = profile
        .rtcp_mux
        .iter()
        .find_map(|directive| match directive.as_str() {
            "require" => Some(MuxPosture::Required),
            "offer" => Some(MuxPosture::Offered),
            "demux" | "reject" | "remove" => Some(MuxPosture::Separate),
            _ => None,
        });
    if ice && explicit_mux == Some(MuxPosture::Separate) {
        return Err(
            "offer_local: ice-needs-rtcp-mux: an ICE leg runs one component, so RTCP is \
             multiplexed (RFC 8445 §4.1.1.1); drop the rtcp-mux directive that refuses it"
                .to_string(),
        );
    }
    // An ICE leg runs one component, so it has no fallback port to fall back to.
    let default = if ice || matches!(keying, ShapeKeying::Dtls(_)) {
        MuxPosture::Required
    } else {
        MuxPosture::Separate
    };
    let mux = match explicit_mux {
        Some(_) if ice => MuxPosture::Required,
        Some(explicit) => explicit,
        None => default,
    };
    Ok(OfferShape { keying, ice, mux })
}

/// Every codec this build can both encode and decode for a single-leg pipeline, widest band first,
/// edited by the profile's codec policy with the rules `answer_local` applies to an offer's codecs.
///
/// Which codecs this build can run depends only on the build, so it is decided once per process:
/// building every codec (an Opus and an AMR-WB encoder among them) on each offer would cost call
/// setup far more than the offer itself.
pub(super) fn offerable_local_codecs(profile: &ProfileFlags) -> Vec<CodecSpec> {
    static RUNNABLE: std::sync::OnceLock<Vec<bool>> = std::sync::OnceLock::new();
    let candidates = candidate_codecs();
    let runnable = RUNNABLE.get_or_init(|| {
        candidates
            .iter()
            .map(|spec| factory::decoder_for(spec).is_ok() && factory::encoder_for(spec).is_ok())
            .collect()
    });
    let offered = candidates
        .into_iter()
        .zip(runnable.iter())
        .filter_map(|(spec, runnable)| runnable.then_some(spec))
        .collect();
    order_codec_candidates(offered, &parse_codec_flags(&profile.flags))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(transport: Option<&str>, ice: Option<&str>) -> ProfileFlags {
        ProfileFlags {
            transport_protocol: transport.map(str::to_string),
            ice: ice.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn a_default_profile_offers_plain_rtp_with_separate_rtcp() {
        let shape = resolve_offer_shape(&ProfileFlags::default()).expect("shape");
        assert_eq!(
            shape,
            OfferShape {
                keying: ShapeKeying::Plain,
                ice: false,
                mux: MuxPosture::Separate
            }
        );
    }

    #[test]
    fn the_transport_protocol_picks_sdes_or_dtls_and_a_dtls_leg_multiplexes_by_default() {
        let sdes = resolve_offer_shape(&profile(Some("RTP/SAVP"), None)).expect("sdes");
        assert_eq!(sdes.keying, ShapeKeying::Sdes);
        assert_eq!(sdes.mux, MuxPosture::Separate);
        let dtls = resolve_offer_shape(&profile(Some("UDP/TLS/RTP/SAVPF"), None)).expect("dtls");
        assert_eq!(dtls.keying, ShapeKeying::Dtls(sdp::Setup::Actpass));
        assert_eq!(dtls.mux, MuxPosture::Required);
    }

    #[test]
    fn dtls_off_downgrades_a_udp_tls_transport_to_plain_and_a_role_directive_pins_the_setup() {
        let mut downgraded = profile(Some("UDP/TLS/RTP/SAVPF"), None);
        downgraded.dtls = Some("off".to_string());
        assert_eq!(
            resolve_offer_shape(&downgraded).expect("shape").keying,
            ShapeKeying::Plain
        );
        let mut pinned = profile(Some("UDP/TLS/RTP/SAVPF"), None);
        pinned.dtls = Some("passive".to_string());
        assert_eq!(
            resolve_offer_shape(&pinned).expect("shape").keying,
            ShapeKeying::Dtls(sdp::Setup::Passive)
        );
    }

    #[test]
    fn ice_force_runs_ice_on_a_multiplexed_leg_and_refuses_a_demuxed_one() {
        let shape = resolve_offer_shape(&profile(None, Some("force"))).expect("shape");
        assert!(shape.ice && shape.mux == MuxPosture::Required);
        let mut demuxed = profile(None, Some("force"));
        demuxed.rtcp_mux = vec!["demux".to_string()];
        let reason = resolve_offer_shape(&demuxed).expect_err("refused");
        assert!(reason.contains("ice-needs-rtcp-mux"), "{reason}");
        assert!(
            !resolve_offer_shape(&profile(None, Some("remove")))
                .expect("shape")
                .ice
        );
    }

    #[test]
    fn an_rtcp_mux_directive_decides_multiplexing_either_way() {
        let offer = ProfileFlags {
            rtcp_mux: vec!["offer".to_string()],
            ..Default::default()
        };
        assert_eq!(
            resolve_offer_shape(&offer).expect("shape").mux,
            MuxPosture::Offered
        );
        let require = ProfileFlags {
            rtcp_mux: vec!["require".to_string()],
            ..Default::default()
        };
        assert_eq!(
            resolve_offer_shape(&require).expect("shape").mux,
            MuxPosture::Required
        );
        let mut reject = profile(Some("UDP/TLS/RTP/SAVPF"), None);
        reject.rtcp_mux = vec!["reject".to_string()];
        assert_eq!(
            resolve_offer_shape(&reject).expect("shape").mux,
            MuxPosture::Separate
        );
    }

    #[test]
    fn the_codecs_offered_are_ordered_and_filtered_by_the_codec_flags() {
        let all = offerable_local_codecs(&ProfileFlags::default());
        assert!(all.iter().any(|codec| codec.encoding_name == "PCMU"));
        let flags = ProfileFlags {
            flags: vec![
                "codec-except-PCMA".to_string(),
                "codec-strip-all".to_string(),
            ],
            ..Default::default()
        };
        let kept = offerable_local_codecs(&flags);
        assert_eq!(
            kept.iter()
                .map(|codec| codec.encoding_name.as_str())
                .collect::<Vec<_>>(),
            ["PCMA"]
        );
        let first = ProfileFlags {
            flags: vec!["codec-offer-PCMA".to_string()],
            ..Default::default()
        };
        assert_eq!(
            offerable_local_codecs(&first)
                .first()
                .map(|codec| codec.encoding_name.as_str()),
            Some("PCMA")
        );
    }

    #[test]
    fn every_offered_codec_runs_both_ways() {
        for spec in offerable_local_codecs(&ProfileFlags::default()) {
            assert!(factory::decoder_for(&spec).is_ok(), "{spec:?}");
            assert!(factory::encoder_for(&spec).is_ok(), "{spec:?}");
        }
    }
}
