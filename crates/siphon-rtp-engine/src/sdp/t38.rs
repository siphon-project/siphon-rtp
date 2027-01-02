//! T.38 session parameters in SDP, for a call the engine terminates as a fax endpoint.
//!
//! A relay passes the `a=T38…` attributes through untouched: they are a contract between the two fax
//! endpoints. When the engine *is* one of them it has to read the offer's and state its own, by the
//! offer/answer rules of ITU-T T.38 Annex D §D.2.3.5, with the defaults of Annex H Table H.2 for a
//! parameter the offer leaves out.

use super::{rewrite_image_only, EngineMedia, ImageRewrite, SdpError, CRLF};

/// The highest T.38 version the engine answers with. Its IFP codec speaks the 1998 syntax
/// (versions 0 and 1) and the 2002 syntax (2 and later); the terminal is Group 3 only and never
/// offers V.34 (`T38ModemType` is left at its default, `t38G3FaxOnly`).
pub const ENGINE_T38_VERSION: u8 = 3;
/// The highest rate the fax terminal has: V.17 at 14 400 bit/s.
pub const ENGINE_MAX_BIT_RATE: u32 = 14_400;
/// The largest UDPTL datagram the engine accepts, which the answer declares (`T38FaxMaxDatagram`).
/// Its receiver takes any datagram a UDP packet holds; 400 leaves room for three redundant
/// secondaries at 14 400 bit/s within any path MTU.
pub const ENGINE_MAX_DATAGRAM: u16 = 400;
/// The buffer the answer declares (`T38FaxMaxBuffer`): image data is consumed as each datagram
/// arrives, so this only has to cover a second at the fastest rate (Annex H Table H.2 note 2).
pub const ENGINE_MAX_BUFFER: u16 = 1_800;
/// Redundant secondaries the engine puts in each datagram it sends with `t38UDPRedundancy`, within
/// the depth the offer asks for and the peer's `T38FaxMaxDatagram`.
pub const ENGINE_REDUNDANCY: u8 = 3;

/// Defaults for parameters the offer leaves out (Annex H Table H.2, UDPTL/UDP).
const DEFAULT_MAX_DATAGRAM: u16 = 150;
const DEFAULT_MIN_REDUNDANCY: u8 = 1;

/// The data rate management method (`T38FaxRateManagement`, T.38 §8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateManagement {
    /// Method 1: each gateway generates TCF locally.
    LocalTcf,
    /// Method 2: TCF goes across as data, which UDP requires (Annex H Table H.2 note 4).
    TransferredTcf,
}

/// The UDPTL error correction scheme (`T38FaxUdpEC`, Table D.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCorrection {
    /// `t38UDPNoEC`: no secondaries.
    None,
    /// `t38UDPRedundancy`: redundant secondaries only.
    Redundancy,
    /// `t38UDPFEC`: redundancy or FEC.
    Fec,
}

impl ErrorCorrection {
    fn token(self) -> &'static str {
        match self {
            Self::None => "t38UDPNoEC",
            Self::Redundancy => "t38UDPRedundancy",
            Self::Fec => "t38UDPFEC",
        }
    }
}

/// What an offer's image section asks for, defaults applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct T38Offer {
    /// `T38FaxVersion`, 0 when absent.
    pub version: u8,
    /// `T38FaxRateManagement`, transferred TCF when absent.
    pub rate_management: RateManagement,
    /// `T38FaxMaxDatagram`: the largest datagram the offerer accepts, 150 when absent.
    pub max_datagram: u16,
    /// `T38FaxUdpEC`, redundancy when absent (Annex H Table H.2 note 5).
    pub error_correction: ErrorCorrection,
    /// `T38FaxUdpECDepth`: the fewest and most secondaries the offerer wants per datagram.
    pub min_redundancy: u8,
    /// See `min_redundancy`; `None` for no upper bound.
    pub max_redundancy: Option<u8>,
}

impl Default for T38Offer {
    fn default() -> Self {
        Self {
            version: 0,
            rate_management: RateManagement::TransferredTcf,
            max_datagram: DEFAULT_MAX_DATAGRAM,
            error_correction: ErrorCorrection::Redundancy,
            min_redundancy: DEFAULT_MIN_REDUNDANCY,
            max_redundancy: None,
        }
    }
}

/// Why the engine cannot answer an offer as a T.38 endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum T38Refusal {
    /// `localTCF` must be answered with `localTCF` (§D.2.3.5), and the engine's terminal transfers
    /// TCF, the method UDP requires (T.38 §8.2, Annex H Table H.2 note 4).
    #[error(
        "T38FaxRateManagement:localTCF is not supported over UDPTL; transferredTCF is required"
    )]
    LocalTcf,
    /// An answer to the engine's offer with a higher `T38FaxVersion` than offered, which
    /// §D.2.3.5 forbids: the answer's version is the offer's or lower.
    #[error("the answer raised T38FaxVersion to {0}, above the {ENGINE_T38_VERSION} offered")]
    VersionRaised(u8),
    /// An answer to the engine's offer that picks `t38UDPFEC`: the engine offered
    /// `t38UDPRedundancy` only, since it does not recover lost datagrams from FEC.
    #[error("the answer picked T38FaxUdpEC:t38UDPFEC; t38UDPRedundancy was offered")]
    Fec,
}

/// What the engine answers and how its terminal then talks to the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct T38Negotiation {
    /// `T38FaxVersion` of the answer and of the session: the same as the offer or lower.
    pub version: u8,
    /// `T38MaxBitRate` the answer declares.
    pub max_bit_rate: u32,
    /// `T38FaxUdpEC` of the answer.
    pub error_correction: ErrorCorrection,
    /// Secondaries per datagram the engine sends.
    pub redundancy: u8,
    /// The largest datagram the engine may send: the offer's `T38FaxMaxDatagram`.
    pub peer_max_datagram: u16,
}

/// Read the T.38 attributes of the first `m=image` section of `sdp`. Unparseable values keep the
/// default, as an absent attribute would.
#[must_use]
pub fn parse_offer(sdp: &str) -> T38Offer {
    let mut offer = T38Offer::default();
    for (name, value) in image_attributes(sdp) {
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "t38faxversion" => {
                if let Ok(version) = value.parse() {
                    offer.version = version;
                }
            }
            "t38faxratemanagement" => {
                if value.eq_ignore_ascii_case("localTCF") {
                    offer.rate_management = RateManagement::LocalTcf;
                } else if value.eq_ignore_ascii_case("transferredTCF") {
                    offer.rate_management = RateManagement::TransferredTcf;
                }
            }
            "t38faxmaxdatagram" => {
                if let Ok(size) = value.parse() {
                    offer.max_datagram = size;
                }
            }
            "t38faxudpec" => {
                offer.error_correction = if value.eq_ignore_ascii_case("t38UDPFEC") {
                    ErrorCorrection::Fec
                } else if value.eq_ignore_ascii_case("t38UDPRedundancy") {
                    ErrorCorrection::Redundancy
                } else if value.eq_ignore_ascii_case("t38UDPNoEC") {
                    ErrorCorrection::None
                } else {
                    offer.error_correction
                };
            }
            "t38faxudpecdepth" => {
                // `minred[ maxred]` (Table D.1 item 11).
                let mut depths = value.split_whitespace().map(str::parse::<u8>);
                if let Some(Ok(minimum)) = depths.next() {
                    offer.min_redundancy = minimum;
                    offer.max_redundancy = depths.next().and_then(Result::ok);
                }
            }
            _ => {}
        }
    }
    offer
}

/// Settle what to answer to `offer`, the rate capped at `max_bit_rate` when given.
///
/// # Errors
/// [`T38Refusal::LocalTcf`] for an offer only a local-TCF gateway can answer.
pub fn negotiate(
    offer: &T38Offer,
    max_bit_rate: Option<u32>,
) -> Result<T38Negotiation, T38Refusal> {
    if offer.rate_management == RateManagement::LocalTcf {
        return Err(T38Refusal::LocalTcf);
    }
    // §D.2.3.5: an answerer that supports the offered scheme returns it, otherwise another. The
    // engine sends redundancy and decodes FEC datagrams' primaries but does not recover from FEC, so
    // a FEC offer is answered with redundancy.
    let error_correction = match offer.error_correction {
        ErrorCorrection::None => ErrorCorrection::None,
        ErrorCorrection::Redundancy | ErrorCorrection::Fec => ErrorCorrection::Redundancy,
    };
    let redundancy = match error_correction {
        ErrorCorrection::None => 0,
        _ => {
            let floor = ENGINE_REDUNDANCY.max(offer.min_redundancy);
            offer
                .max_redundancy
                .map_or(floor, |ceiling| floor.min(ceiling))
        }
    };
    Ok(T38Negotiation {
        version: offer.version.min(ENGINE_T38_VERSION),
        max_bit_rate: max_bit_rate.map_or(ENGINE_MAX_BIT_RATE, |cap| cap.min(ENGINE_MAX_BIT_RATE)),
        error_correction,
        redundancy,
        peer_max_datagram: offer.max_datagram,
    })
}

/// The engine's own offer to switch a call to T.38, when `audio` is the last description it gave the
/// peer: every stream of `audio` restated at port 0, which removes it while keeping its place (RFC
/// 3264 §8.2, where a removed stream may omit its attributes), then one `m=image … udptl t38`
/// section at `engine`, added at the end as a new stream or in the slot of an image stream refused
/// earlier (RFC 3264 §8.1), with the engine's T.38
/// attributes. The rate is the terminal's, capped at `max_bit_rate` when given. The `o=` line is the
/// caller's to set.
#[must_use]
pub fn offer(audio: &str, engine: EngineMedia, max_bit_rate: Option<u32>) -> String {
    let address = engine.advertised_ip;
    let family = if address.is_ipv4() { "IP4" } else { "IP6" };
    let mut lines = vec![
        "v=0".to_string(),
        format!("o=- 0 0 IN {family} {address}"),
        "s=-".to_string(),
        format!("c=IN {family} {address}"),
        "t=0 0".to_string(),
    ];
    let rate = max_bit_rate.map_or(ENGINE_MAX_BIT_RATE, |cap| cap.min(ENGINE_MAX_BIT_RATE));
    let image = [
        format!("m=image {} udptl t38", engine.rtp.port()),
        format!("a=T38FaxVersion:{ENGINE_T38_VERSION}"),
        format!("a=T38MaxBitRate:{rate}"),
        "a=T38FaxRateManagement:transferredTCF".to_string(),
        format!("a=T38FaxMaxBuffer:{ENGINE_MAX_BUFFER}"),
        format!("a=T38FaxMaxDatagram:{ENGINE_MAX_DATAGRAM}"),
        format!("a=T38FaxUdpEC:{}", ErrorCorrection::Redundancy.token()),
    ];
    let mut placed = false;
    for media in audio
        .split('\n')
        .filter_map(|line| line.trim_end_matches('\r').strip_prefix("m="))
    {
        let mut fields = media.split(' ');
        let (Some(kind), Some(port), Some(protocol)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        // An image stream refused earlier leaves its slot at port 0, which the new one takes (RFC
        // 3264 §8.1), so the session never holds two image m-lines.
        if !placed && kind == "image" && port == "0" {
            lines.extend(image.iter().cloned());
            placed = true;
            continue;
        }
        let formats: Vec<&str> = fields.collect();
        lines.push(format!("m={kind} 0 {protocol} {}", formats.join(" ")));
    }
    if !placed {
        lines.extend(image);
    }
    let mut text = lines.join(CRLF);
    text.push_str(CRLF);
    text
}

/// How the engine's terminal talks to a peer that answered the engine's own [`offer`] with
/// `answer`, the rate capped at `max_bit_rate` when given. The answer's values are final
/// (§D.2.3.5): its version, its `T38FaxMaxDatagram` as the largest datagram to send, and its error
/// correction, with as many secondaries as [`negotiate`] sends within the answer's depth.
///
/// # Errors
/// [`T38Refusal::LocalTcf`], [`T38Refusal::VersionRaised`] or [`T38Refusal::Fec`] for an answer
/// that does not fit the offer.
pub fn accept_answer(
    answer: &str,
    max_bit_rate: Option<u32>,
) -> Result<T38Negotiation, T38Refusal> {
    let answered = parse_offer(answer);
    if answered.version > ENGINE_T38_VERSION {
        return Err(T38Refusal::VersionRaised(answered.version));
    }
    if answered.error_correction == ErrorCorrection::Fec {
        return Err(T38Refusal::Fec);
    }
    negotiate(&answered, max_bit_rate)
}

/// The answer to the image-only `offer`: its image section anchored at `engine` and carrying the
/// engine's own T.38 attributes in place of the offer's. The `o=` line is the caller's to set.
///
/// # Errors
/// Whatever [`rewrite_image_only`] returns for an SDP that is not a usable fax offer.
pub fn answer(
    offer: &str,
    engine: EngineMedia,
    negotiation: &T38Negotiation,
) -> Result<String, SdpError> {
    let anchored = rewrite_image_only(offer, engine, ImageRewrite::Anchor(engine))?;
    Ok(replace_image_attributes(
        &anchored.sdp,
        &answer_attributes(negotiation),
    ))
}

/// The answer's T.38 attributes. The negotiated booleans (fill bit removal, MMR and JBIG
/// transcoding) are left out: the engine supports none of them, and §D.2.3.5 then forbids them.
fn answer_attributes(negotiation: &T38Negotiation) -> Vec<String> {
    vec![
        format!("a=T38FaxVersion:{}", negotiation.version),
        format!("a=T38MaxBitRate:{}", negotiation.max_bit_rate),
        "a=T38FaxRateManagement:transferredTCF".to_string(),
        format!("a=T38FaxMaxBuffer:{ENGINE_MAX_BUFFER}"),
        format!("a=T38FaxMaxDatagram:{ENGINE_MAX_DATAGRAM}"),
        format!("a=T38FaxUdpEC:{}", negotiation.error_correction.token()),
    ]
}

/// `(name, value)` of every `a=T38…` attribute in the first `m=image` section.
fn image_attributes(sdp: &str) -> impl Iterator<Item = (&str, &str)> {
    let mut in_image = false;
    let mut seen_image = false;
    sdp.split('\n').filter_map(move |raw| {
        let line = raw.trim_end_matches('\r');
        if line.starts_with("m=") {
            in_image = !seen_image && line.starts_with("m=image ");
            seen_image |= in_image;
            return None;
        }
        if !in_image {
            return None;
        }
        let attribute = line.strip_prefix("a=")?;
        let (name, value) = attribute.split_once(':').unwrap_or((attribute, ""));
        name.get(..3)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("t38"))
            .then_some((name, value))
    })
}

/// `sdp` with the first `m=image` section's `a=T38…` attributes replaced by `attributes`, which end
/// the section.
fn replace_image_attributes(sdp: &str, attributes: &[String]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut in_image = false;
    let mut done = false;
    for raw in sdp.split('\n') {
        let line = raw.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with("m=") {
            if in_image {
                out.extend(attributes.iter().cloned());
                done = true;
            }
            in_image = !done && line.starts_with("m=image ");
        } else if in_image
            && line
                .strip_prefix("a=")
                .and_then(|attribute| attribute.get(..3))
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("t38"))
        {
            continue;
        }
        out.push(line.to_string());
    }
    if in_image {
        out.extend(attributes.iter().cloned());
    }
    let mut text = out.join(CRLF);
    text.push_str(CRLF);
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn engine() -> EngineMedia {
        EngineMedia::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 40_000),
            None,
        )
    }

    const OFFER: &str = concat!(
        "v=0\r\n",
        "o=gw 1 2 IN IP4 192.0.2.10\r\n",
        "s=-\r\n",
        "c=IN IP4 192.0.2.10\r\n",
        "t=0 0\r\n",
        "m=image 5004 udptl t38\r\n",
        "a=T38FaxVersion:2\r\n",
        "a=T38MaxBitRate:14400\r\n",
        "a=T38FaxFillBitRemoval\r\n",
        "a=T38FaxRateManagement:transferredTCF\r\n",
        "a=T38FaxMaxBuffer:262\r\n",
        "a=T38FaxMaxDatagram:176\r\n",
        "a=T38FaxUdpEC:t38UDPRedundancy\r\n",
    );

    #[test]
    fn an_offer_reads_its_parameters() {
        assert_eq!(
            parse_offer(OFFER),
            T38Offer {
                version: 2,
                rate_management: RateManagement::TransferredTcf,
                max_datagram: 176,
                error_correction: ErrorCorrection::Redundancy,
                min_redundancy: 1,
                max_redundancy: None,
            }
        );
    }

    #[test]
    fn an_offer_without_parameters_gets_the_annex_h_defaults() {
        let bare = "v=0\r\nc=IN IP4 192.0.2.10\r\nm=image 5004 udptl t38\r\n";
        assert_eq!(parse_offer(bare), T38Offer::default());
        assert_eq!(T38Offer::default().max_datagram, 150);
        assert_eq!(T38Offer::default().version, 0);
    }

    #[test]
    fn names_and_tokens_are_matched_without_case_and_only_in_the_image_section() {
        let sdp = concat!(
            "v=0\r\n",
            "c=IN IP4 192.0.2.10\r\n",
            "a=T38FaxVersion:3\r\n",
            "m=audio 0 RTP/AVP 0\r\n",
            "a=T38FaxMaxDatagram:999\r\n",
            "m=image 5004 udptl t38\r\n",
            "a=t38faxversion:1\r\n",
            "a=T38FAXRATEMANAGEMENT:LOCALTCF\r\n",
            "a=T38FaxUdpEC:t38udpfec\r\n",
            "a=T38FaxUdpECDepth:2 4\r\n",
        );
        assert_eq!(
            parse_offer(sdp),
            T38Offer {
                version: 1,
                rate_management: RateManagement::LocalTcf,
                max_datagram: 150,
                error_correction: ErrorCorrection::Fec,
                min_redundancy: 2,
                max_redundancy: Some(4),
            }
        );
    }

    #[test]
    fn a_value_that_does_not_parse_keeps_the_default() {
        let sdp = concat!(
            "c=IN IP4 192.0.2.10\r\n",
            "m=image 5004 udptl t38\r\n",
            "a=T38FaxVersion:two\r\n",
            "a=T38FaxMaxDatagram:-1\r\n",
            "a=T38FaxUdpEC:t38UDPMagic\r\n",
            "a=T38FaxUdpECDepth:x\r\n",
        );
        assert_eq!(parse_offer(sdp), T38Offer::default());
    }

    #[test]
    fn the_answer_version_is_the_offers_or_ours_whichever_is_lower() {
        for (offered, answered) in [(0, 0), (2, 2), (3, 3), (4, 3), (255, 3)] {
            let offer = T38Offer {
                version: offered,
                ..T38Offer::default()
            };
            assert_eq!(negotiate(&offer, None).unwrap().version, answered);
        }
    }

    #[test]
    fn local_tcf_is_refused() {
        let offer = T38Offer {
            rate_management: RateManagement::LocalTcf,
            ..T38Offer::default()
        };
        assert_eq!(negotiate(&offer, None), Err(T38Refusal::LocalTcf));
    }

    #[test]
    fn fec_is_answered_with_redundancy_and_no_ec_with_none() {
        let fec = T38Offer {
            error_correction: ErrorCorrection::Fec,
            ..T38Offer::default()
        };
        let negotiated = negotiate(&fec, None).unwrap();
        assert_eq!(negotiated.error_correction, ErrorCorrection::Redundancy);
        assert_eq!(negotiated.redundancy, ENGINE_REDUNDANCY);
        let none = T38Offer {
            error_correction: ErrorCorrection::None,
            ..T38Offer::default()
        };
        let negotiated = negotiate(&none, None).unwrap();
        assert_eq!(negotiated.error_correction, ErrorCorrection::None);
        assert_eq!(negotiated.redundancy, 0);
    }

    #[test]
    fn redundancy_depth_stays_within_what_the_offer_asks() {
        let depth = |min_redundancy, max_redundancy| {
            negotiate(
                &T38Offer {
                    min_redundancy,
                    max_redundancy,
                    ..T38Offer::default()
                },
                None,
            )
            .unwrap()
            .redundancy
        };
        assert_eq!(depth(1, None), 3);
        assert_eq!(depth(5, None), 5);
        assert_eq!(depth(1, Some(2)), 2);
        assert_eq!(depth(0, Some(0)), 0);
    }

    #[test]
    fn the_declared_rate_is_ours_capped() {
        let offer = T38Offer::default();
        assert_eq!(negotiate(&offer, None).unwrap().max_bit_rate, 14_400);
        assert_eq!(negotiate(&offer, Some(9_600)).unwrap().max_bit_rate, 9_600);
        assert_eq!(
            negotiate(&offer, Some(33_600)).unwrap().max_bit_rate,
            14_400
        );
    }

    #[test]
    fn the_answer_anchors_the_image_section_and_states_our_attributes() {
        let negotiation = negotiate(&parse_offer(OFFER), Some(9_600)).unwrap();
        assert_eq!(negotiation.peer_max_datagram, 176);
        let answer = answer(OFFER, engine(), &negotiation).unwrap();
        assert_eq!(
            answer,
            concat!(
                "v=0\r\n",
                "o=gw 1 2 IN IP4 192.0.2.10\r\n",
                "s=-\r\n",
                "c=IN IP4 198.51.100.7\r\n",
                "t=0 0\r\n",
                "m=image 40000 udptl t38\r\n",
                "a=T38FaxVersion:2\r\n",
                "a=T38MaxBitRate:9600\r\n",
                "a=T38FaxRateManagement:transferredTCF\r\n",
                "a=T38FaxMaxBuffer:1800\r\n",
                "a=T38FaxMaxDatagram:400\r\n",
                "a=T38FaxUdpEC:t38UDPRedundancy\r\n",
            )
        );
    }

    #[test]
    fn attributes_after_the_image_section_stay_where_they_are() {
        let sdp = concat!(
            "v=0\r\n",
            "c=IN IP4 192.0.2.10\r\n",
            "m=image 5004 udptl t38\r\n",
            "a=T38FaxVersion:0\r\n",
            "m=audio 0 RTP/AVP 0\r\n",
            "a=T38FaxVersion:9\r\n",
        );
        let replaced = replace_image_attributes(sdp, &["a=T38FaxVersion:0".to_string()]);
        assert_eq!(
            replaced,
            concat!(
                "v=0\r\n",
                "c=IN IP4 192.0.2.10\r\n",
                "m=image 5004 udptl t38\r\n",
                "a=T38FaxVersion:0\r\n",
                "m=audio 0 RTP/AVP 0\r\n",
                "a=T38FaxVersion:9\r\n",
            )
        );
    }

    const AUDIO: &str = concat!(
        "v=0\r\n",
        "o=- 7 2 IN IP4 198.51.100.7\r\n",
        "s=-\r\n",
        "c=IN IP4 198.51.100.7\r\n",
        "t=0 0\r\n",
        "m=audio 30000 RTP/AVP 0 101\r\n",
        "a=rtpmap:0 PCMU/8000\r\n",
        "a=rtpmap:101 telephone-event/8000\r\n",
        "a=sendrecv\r\n",
    );

    #[test]
    fn the_offer_removes_the_audio_and_adds_an_image_stream_with_our_attributes() {
        assert_eq!(
            offer(AUDIO, engine(), None),
            concat!(
                "v=0\r\n",
                "o=- 0 0 IN IP4 198.51.100.7\r\n",
                "s=-\r\n",
                "c=IN IP4 198.51.100.7\r\n",
                "t=0 0\r\n",
                "m=audio 0 RTP/AVP 0 101\r\n",
                "m=image 40000 udptl t38\r\n",
                "a=T38FaxVersion:3\r\n",
                "a=T38MaxBitRate:14400\r\n",
                "a=T38FaxRateManagement:transferredTCF\r\n",
                "a=T38FaxMaxBuffer:1800\r\n",
                "a=T38FaxMaxDatagram:400\r\n",
                "a=T38FaxUdpEC:t38UDPRedundancy\r\n",
            )
        );
    }

    #[test]
    fn the_offer_keeps_every_earlier_stream_in_place_and_caps_the_rate() {
        let two = format!("{AUDIO}m=video 0 RTP/AVP 96\r\nm=text 30002 RTP/AVP 98\r\n");
        let offered = offer(&two, engine(), Some(9_600));
        let media: Vec<&str> = offered
            .lines()
            .filter(|line| line.starts_with("m="))
            .collect();
        assert_eq!(
            media,
            [
                "m=audio 0 RTP/AVP 0 101",
                "m=video 0 RTP/AVP 96",
                "m=text 0 RTP/AVP 98",
                "m=image 40000 udptl t38"
            ]
        );
        assert!(offered.contains("a=T38MaxBitRate:9600\r\n"), "{offered}");
        let v6 = EngineMedia::new("[2001:db8::7]:40000".parse().unwrap(), None);
        assert!(offer(AUDIO, v6, None).contains("c=IN IP6 2001:db8::7\r\n"));
    }

    #[test]
    fn the_offer_takes_the_slot_of_an_image_stream_refused_earlier() {
        let refused = format!("{AUDIO}m=image 0 udptl t38\r\nm=text 0 RTP/AVP 98\r\n");
        let offered = offer(&refused, engine(), None);
        let media: Vec<&str> = offered
            .lines()
            .filter(|line| line.starts_with("m="))
            .collect();
        assert_eq!(
            media,
            [
                "m=audio 0 RTP/AVP 0 101",
                "m=image 40000 udptl t38",
                "m=text 0 RTP/AVP 98"
            ]
        );
        assert_eq!(
            parse_offer(&offered).version,
            3,
            "the attributes follow the image line"
        );
    }

    #[test]
    fn the_offer_reads_back_as_an_offer_we_would_answer() {
        let offered = offer(AUDIO, engine(), None);
        assert_eq!(
            parse_offer(&offered),
            T38Offer {
                version: 3,
                rate_management: RateManagement::TransferredTcf,
                max_datagram: ENGINE_MAX_DATAGRAM,
                error_correction: ErrorCorrection::Redundancy,
                min_redundancy: 1,
                max_redundancy: None,
            }
        );
    }

    fn answer_with(attributes: &str) -> String {
        format!(
            "v=0\r\no=gw 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n\
             m=audio 0 RTP/AVP 0\r\nm=image 5004 udptl t38\r\n{attributes}"
        )
    }

    #[test]
    fn an_answer_to_our_offer_settles_the_session_on_its_values() {
        let settled = accept_answer(
            &answer_with(
                "a=T38FaxVersion:0\r\na=T38FaxMaxDatagram:176\r\n\
                 a=T38FaxUdpEC:t38UDPRedundancy\r\na=T38FaxUdpECDepth:1 2\r\n",
            ),
            Some(9_600),
        )
        .expect("accepted");
        assert_eq!(
            settled,
            T38Negotiation {
                version: 0,
                max_bit_rate: 9_600,
                error_correction: ErrorCorrection::Redundancy,
                redundancy: 2,
                peer_max_datagram: 176,
            }
        );
        let plain =
            accept_answer(&answer_with("a=T38FaxUdpEC:t38UDPNoEC\r\n"), None).expect("accepted");
        assert_eq!(plain.error_correction, ErrorCorrection::None);
        assert_eq!(plain.redundancy, 0);
        // Annex H Table H.2 defaults for what the answer leaves out.
        assert_eq!(plain.peer_max_datagram, 150);
        assert_eq!(plain.version, 0);
    }

    #[test]
    fn an_answer_that_does_not_fit_our_offer_is_refused() {
        assert_eq!(
            accept_answer(&answer_with("a=T38FaxVersion:4\r\n"), None),
            Err(T38Refusal::VersionRaised(4))
        );
        assert_eq!(
            accept_answer(&answer_with("a=T38FaxUdpEC:t38UDPFEC\r\n"), None),
            Err(T38Refusal::Fec)
        );
        assert_eq!(
            accept_answer(&answer_with("a=T38FaxRateManagement:localTCF\r\n"), None),
            Err(T38Refusal::LocalTcf)
        );
        assert!(T38Refusal::VersionRaised(4)
            .to_string()
            .contains("above the 3 offered"));
    }

    #[test]
    fn a_non_fax_sdp_has_no_answer() {
        let audio = "v=0\r\nc=IN IP4 192.0.2.10\r\nm=audio 5004 RTP/AVP 0\r\n";
        let negotiation = negotiate(&T38Offer::default(), None).unwrap();
        assert_eq!(
            answer(audio, engine(), &negotiation),
            Err(SdpError::NoImageMedia)
        );
    }
}
