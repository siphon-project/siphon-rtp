//! A session whose only media is a WebRTC data channel (RFC 8841): `m=application <port>
//! UDP/DTLS/SCTP webrtc-datachannel` and nothing else.
//!
//! Every other verb reads an SDP as an audio session, and a session with no `m=audio` is a
//! malformed one for it ([`super::SdpError::NoAudioMedia`]). The data-only shape is therefore parsed
//! by its own entry point ([`parse_data_only`]), reachable only from the verbs that terminate such a
//! call on the engine (`answer_local`, `offer_local`, and the re-offer of one), so a relay verb that
//! is handed one still refuses it instead of relaying a session it has no media path for.
//!
//! The section carries the whole transport on its own (RFC 8843 §7: a bundle of one): its ICE
//! credentials and candidates (RFC 8839), its DTLS fingerprint and `a=setup` (RFC 8842), and the
//! SCTP attributes (RFC 8841 §5). The scan that reads an audio section's transport attributes reads
//! this section's, so a data-only offer yields the same [`MediaInfo`] a DTLS audio offer does, with
//! no payload types.

use std::fmt::Write as _;
use std::net::IpAddr;

use siphon_rtp_ice::END_OF_CANDIDATES_ATTRIBUTE;

use super::{bundled_mids, is_data_channel_media_line, mid_of, section_end};
use crate::sdp::{
    addrtype, media_info, scan, Fingerprint, IceAdvertisement, MediaInfo, SdpError, Setup, CRLF,
};

/// The transport and format tokens of the media line (RFC 8841 §5).
const TRANSPORT: &str = "UDP/DTLS/SCTP";
const MEDIA_LINE_TAIL: &str = "UDP/DTLS/SCTP webrtc-datachannel";

/// What a data-only offer says, read once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataOnlyOffer {
    /// The section's transport, read as an audio section's is: the peer's address, ICE
    /// credentials and candidates, DTLS fingerprint, `a=setup` and `a=tls-id`. It is never an audio
    /// stream: `payload_types` is empty, RTCP is multiplexed (there is none) and the transport is
    /// DTLS.
    pub info: MediaInfo,
    /// The section's `a=mid` (RFC 5888 §4), which the answer echoes, or `None` when it carries none.
    pub mid: Option<String>,
    /// Whether the offer put the section in an `a=group:BUNDLE` (RFC 8843 §7.1). An answer bundles
    /// only what the offer bundled (§7.3).
    pub bundled: bool,
    /// `a=sctp-port` (RFC 8841 §5), when the offer carries one.
    pub sctp_port: Option<u16>,
    /// `a=max-message-size` (RFC 8841 §6), when the offer carries one.
    pub max_message_size: Option<u32>,
}

/// Where the one section of a data-only SDP is: its `m=` line index and exclusive end, `None` when the
/// SDP is not data-only (RFC 8841): a data channel section that is live (a non-zero port, or port 0
/// with `a=bundle-only`, RFC 8843 §6) and the only section there is.
fn data_only_section(lines: &[&str]) -> Option<(usize, usize)> {
    let mut sections = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.starts_with("m="));
    let (start, line) = sections.next()?;
    if sections.next().is_some() {
        return None;
    }
    let value = line.strip_prefix("m=")?;
    if !is_data_channel_media_line(value) {
        return None;
    }
    let end = section_end(lines, start);
    let port = value
        .split_whitespace()
        .nth(1)
        .and_then(|field| field.parse::<u16>().ok())?;
    let live = port != 0
        || lines[start + 1..end]
            .iter()
            .any(|line| line.trim() == "a=bundle-only");
    live.then_some((start, end))
}

fn lines_of(sdp: &str) -> Vec<&str> {
    sdp.split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect()
}

/// Whether `sdp`'s only section is a live WebRTC data channel (RFC 8841), the session shape
/// `answer_local` and `offer_local` serve without any audio.
#[must_use]
pub fn is_data_only(sdp: &str) -> bool {
    data_only_section(&lines_of(sdp)).is_some()
}

/// Parse a data-only SDP (see [`is_data_only`]).
///
/// # Errors
/// [`SdpError::NoAudioMedia`] when the SDP is not a data-only one (an audio session is parsed by
/// [`crate::sdp::parse`], not here), and whatever the transport read reports: a malformed port or no
/// connection address.
pub fn parse_data_only(sdp: &str) -> Result<DataOnlyOffer, SdpError> {
    let lines = lines_of(sdp);
    let (start, end) = data_only_section(&lines).ok_or(SdpError::NoAudioMedia)?;
    // The scan that reads an audio section's transport attributes reads this section's when the
    // section is presented to it as the stream it records: the one media line is rewritten to
    // `m=audio <port> UDP/DTLS/SCTP` for it, and everything else is read as written.
    let port = lines[start]
        .split_whitespace()
        .nth(1)
        .ok_or(SdpError::MediaPort)?;
    let as_audio = lines
        .iter()
        .enumerate()
        .map(|(index, line)| {
            if index == start {
                format!("m=audio {port} {TRANSPORT}")
            } else {
                (*line).to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(CRLF);
    let mut info = media_info(&scan(&as_audio))?;
    // RFC 8841 §5: the transport is DTLS, which has no RTCP and carries no SRTP stream of its own
    // here. SRTP, if the association negotiates `use_srtp`, is for audio added later.
    info.secure = true;
    info.dtls = true;
    info.rtcp_mux = true;
    info.remote_rtcp = info.remote_rtp;
    let attribute = |name: &str| {
        lines[start + 1..end]
            .iter()
            .find_map(|line| line.strip_prefix("a=")?.strip_prefix(name))
            .map(str::trim)
    };
    let mid = mid_of(&lines, start, end);
    let bundled = mid
        .as_deref()
        .is_some_and(|mid| bundled_mids(&lines).contains(&mid));
    Ok(DataOnlyOffer {
        info,
        mid,
        bundled,
        sctp_port: attribute("sctp-port:").and_then(|port| port.parse().ok()),
        max_message_size: attribute("max-message-size:").and_then(|size| size.parse().ok()),
    })
}

/// What the engine writes of its own end of a data-only session, as an answer (RFC 3264 §6) or an
/// offer (§5).
#[derive(Debug, Clone, Copy)]
pub struct DataOnlyDescription<'a> {
    /// The `o=` session id.
    pub session_id: u64,
    /// The `o=` session version.
    pub session_version: u64,
    /// The address the engine advertises, in `c=` and `o=`.
    pub advertised: IpAddr,
    /// The engine's port.
    pub port: u16,
    /// The section's `a=mid`, which also names it in `a=group:BUNDLE` (RFC 8843 §7.1). An offer that
    /// carried none is answered with none, and no bundle group (RFC 5888 §4: a section without a
    /// mid cannot be grouped).
    pub mid: Option<&'a str>,
    /// Whether the section is in an `a=group:BUNDLE` of its mid: always for an offer the engine
    /// makes, and for an answer only when the offer bundled it (RFC 8843 §7.3).
    pub bundle: bool,
    /// The `a=sctp-port` written: 5000 (RFC 8831 §6.2), or 0 to answer a peer that closed the SCTP
    /// association (RFC 8841 §10.3).
    pub sctp_port: u16,
    /// The engine's ICE identity, or `None` for a session that runs without ICE.
    pub ice: Option<IceAdvertisement<'a>>,
    /// The engine's certificate fingerprint (RFC 8122 §5, RFC 5763 §5).
    pub fingerprint: &'a Fingerprint,
    /// The engine's `a=setup`: the complement of the offerer's for an answer (RFC 8842 §5.3),
    /// `actpass` for an offer (RFC 8842 §5.1).
    pub setup: Setup,
    /// The engine's `a=tls-id` (RFC 8842 §4), when the session signals one.
    pub tls_id: Option<&'a str>,
    /// The largest message the engine accepts (`a=max-message-size`, RFC 8841 §6).
    pub max_message_size: usize,
}

/// Write the engine's description of a data-only session.
///
/// RFC 8841 §5: `m=application <port> UDP/DTLS/SCTP webrtc-datachannel` with `a=sctp-port:5000` and
/// `a=max-message-size`, in a bundle of one (RFC 8843 §7.1, §7.2), carrying its own transport
/// attributes: the ICE credentials and candidates (RFC 8839 §5), closed by `a=end-of-candidates`
/// (RFC 8838 §14) because gathering ran to completion before the description was written,
/// `a=ice-lite` at session level when the leg is served by the lite responder (RFC 8445 §5.1.1), the
/// fingerprint (RFC 8122) and `a=setup` (RFC 8842).
#[must_use]
pub fn data_only_description(description: &DataOnlyDescription<'_>) -> String {
    let DataOnlyDescription {
        session_id,
        session_version,
        advertised,
        port,
        mid,
        bundle,
        sctp_port,
        ice,
        fingerprint,
        setup,
        tls_id,
        max_message_size,
    } = *description;
    let addrtype = addrtype(advertised);
    let mut sdp = String::with_capacity(768);
    let _ = write!(
        sdp,
        "v=0{CRLF}o=- {session_id} {session_version} IN {addrtype} {advertised}{CRLF}s=-{CRLF}\
         t=0 0{CRLF}"
    );
    if ice.is_some_and(|ice| ice.lite) {
        let _ = write!(sdp, "a=ice-lite{CRLF}");
    }
    if let Some(mid) = mid.filter(|_| bundle) {
        let _ = write!(sdp, "a=group:BUNDLE {mid}{CRLF}");
    }
    let _ = write!(
        sdp,
        "m=application {port} {MEDIA_LINE_TAIL}{CRLF}c=IN {addrtype} {advertised}{CRLF}"
    );
    if let Some(mid) = mid {
        let _ = write!(sdp, "a=mid:{mid}{CRLF}");
    }
    if let Some(ice) = ice {
        let _ = write!(
            sdp,
            "a=ice-ufrag:{}{CRLF}a=ice-pwd:{}{CRLF}a=ice-options:ice2{CRLF}",
            ice.ufrag, ice.pwd
        );
        for candidate in ice.candidates {
            let _ = write!(sdp, "{}{CRLF}", candidate.to_attribute_line());
        }
        let _ = write!(sdp, "{END_OF_CANDIDATES_ATTRIBUTE}{CRLF}");
    }
    let _ = write!(
        sdp,
        "a={}{CRLF}a=setup:{}{CRLF}",
        fingerprint.to_attribute_value(),
        setup.token()
    );
    if let Some(tls_id) = tls_id {
        let _ = write!(sdp, "a=tls-id:{tls_id}{CRLF}");
    }
    let _ = write!(
        sdp,
        "a=sctp-port:{sctp_port}{CRLF}a=max-message-size:{max_message_size}{CRLF}"
    );
    sdp
}

#[cfg(test)]
mod tests {
    use super::*;
    use siphon_rtp_ice::{Candidate, CandidateKind};

    /// A browser-shaped data-only offer: BUNDLE of its one mid, trickle and renomination in
    /// `a=ice-options`, `actpass`, 262144 as the largest message. Every value is generated for the
    /// test: the credentials, the fingerprint and the RFC 5737 addresses.
    const OFFER: &str = concat!(
        "v=0\r\n",
        "o=- 8392038471029384756 2 IN IP4 127.0.0.1\r\n",
        "s=-\r\n",
        "t=0 0\r\n",
        "a=group:BUNDLE 0\r\n",
        "a=msid-semantic: WMS\r\n",
        "m=application 54321 UDP/DTLS/SCTP webrtc-datachannel\r\n",
        "c=IN IP4 198.51.100.7\r\n",
        "a=candidate:1 1 udp 2113937151 198.51.100.7 54321 typ host generation 0\r\n",
        "a=ice-ufrag:Vq7f\r\n",
        "a=ice-pwd:b3p9mKxw2TnYcQ8dLhJrZs4e\r\n",
        "a=ice-options:trickle renomination\r\n",
        "a=fingerprint:sha-256 0A:1B:2C:3D:4E:5F:60:71:82:93:A4:B5:C6:D7:E8:F9:0A:1B:2C:3D:4E:5F:60:71:82:93:A4:B5:C6:D7:E8:F9\r\n",
        "a=setup:actpass\r\n",
        "a=mid:0\r\n",
        "a=sctp-port:5000\r\n",
        "a=max-message-size:262144\r\n",
    );

    #[test]
    fn a_data_only_offer_is_recognised_and_an_audio_one_is_not() {
        assert!(is_data_only(OFFER));
        let with_audio = OFFER.replace(
            "m=application",
            "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\nc=IN IP4 0.0.0.0\r\nm=application",
        );
        assert!(
            !is_data_only(&with_audio),
            "a second section is not data-only"
        );
        let declined = OFFER.replace("m=application 54321", "m=application 0");
        assert!(!is_data_only(&declined), "port 0 declines the section");
        let legacy = OFFER.replace("UDP/DTLS/SCTP webrtc-datachannel", "DTLS/SCTP 5000");
        assert!(
            !is_data_only(&legacy),
            "the pre-standard transport is not RFC 8841"
        );
        assert!(!is_data_only(""));
        assert_eq!(
            crate::sdp::parse(OFFER),
            Err(SdpError::NoAudioMedia),
            "the audio parse still refuses it, so the relay verbs do too"
        );
    }

    #[test]
    fn the_offers_transport_is_read_from_its_one_section() {
        let offer = parse_data_only(OFFER).expect("parses");
        assert_eq!(
            offer.info.remote_rtp,
            "198.51.100.7:54321"
                .parse::<std::net::SocketAddr>()
                .expect("address")
        );
        assert_eq!(offer.info.remote_rtcp, offer.info.remote_rtp);
        assert!(offer.info.dtls && offer.info.secure && offer.info.rtcp_mux);
        assert_eq!(offer.info.ice_ufrag.as_deref(), Some("Vq7f"));
        assert_eq!(
            offer.info.ice_pwd.as_deref(),
            Some("b3p9mKxw2TnYcQ8dLhJrZs4e")
        );
        assert_eq!(offer.info.candidates.len(), 1);
        assert_eq!(offer.info.setup, Some(Setup::Actpass));
        assert_eq!(
            offer.info.fingerprint.as_ref().map(|f| f.bytes.len()),
            Some(32)
        );
        assert!(offer.info.payload_types.is_empty(), "no audio formats");
        assert_eq!(offer.mid.as_deref(), Some("0"));
        assert!(offer.bundled);
        let unbundled =
            parse_data_only(&OFFER.replace("a=group:BUNDLE 0\r\n", "")).expect("parses");
        assert!(
            !unbundled.bundled,
            "a mid alone is not a bundle (RFC 8843 §7.1)"
        );
        assert_eq!(offer.sctp_port, Some(5000));
        assert_eq!(offer.max_message_size, Some(262_144));
    }

    #[test]
    fn something_that_is_not_a_data_only_offer_is_refused_with_the_audio_error() {
        let audio = "v=0\r\nm=audio 9 RTP/AVP 0\r\nc=IN IP4 198.51.100.7\r\n";
        assert_eq!(parse_data_only(audio), Err(SdpError::NoAudioMedia));
        let no_address = OFFER.replace("c=IN IP4 198.51.100.7\r\n", "");
        assert_eq!(
            parse_data_only(&no_address),
            Err(SdpError::ConnectionAddress)
        );
    }

    fn fingerprint() -> Fingerprint {
        Fingerprint {
            hash_function: "sha-256".into(),
            bytes: (0..32).collect(),
        }
    }

    fn host_candidate() -> Candidate {
        Candidate::new(
            "1".to_string(),
            1,
            "192.0.2.10:40000".parse().expect("address"),
            CandidateKind::Host,
            65535,
        )
    }

    #[test]
    fn the_answer_is_written_line_by_line() {
        let candidates = [host_candidate()];
        let fingerprint = fingerprint();
        let answer = data_only_description(&DataOnlyDescription {
            session_id: 4242,
            session_version: 1,
            advertised: "192.0.2.10".parse().expect("ip"),
            port: 40_000,
            mid: Some("0"),
            bundle: true,
            sctp_port: 5000,
            ice: Some(IceAdvertisement {
                lite: true,
                ufrag: "Ek3d",
                pwd: "Zq9wL2mXc7VtBn4HsRy8Jf5a",
                candidates: &candidates,
            }),
            fingerprint: &fingerprint,
            setup: Setup::Passive,
            tls_id: None,
            max_message_size: 65_536,
        });
        assert_eq!(
            answer,
            concat!(
                "v=0\r\n",
                "o=- 4242 1 IN IP4 192.0.2.10\r\n",
                "s=-\r\n",
                "t=0 0\r\n",
                "a=ice-lite\r\n",
                "a=group:BUNDLE 0\r\n",
                "m=application 40000 UDP/DTLS/SCTP webrtc-datachannel\r\n",
                "c=IN IP4 192.0.2.10\r\n",
                "a=mid:0\r\n",
                "a=ice-ufrag:Ek3d\r\n",
                "a=ice-pwd:Zq9wL2mXc7VtBn4HsRy8Jf5a\r\n",
                "a=ice-options:ice2\r\n",
                "a=candidate:1 1 UDP 2130706431 192.0.2.10 40000 typ host\r\n",
                "a=end-of-candidates\r\n",
                "a=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\n",
                "a=setup:passive\r\n",
                "a=sctp-port:5000\r\n",
                "a=max-message-size:65536\r\n",
            )
        );
        assert!(
            is_data_only(&answer),
            "the engine reads its own description back"
        );
    }

    #[test]
    fn a_full_agent_says_no_ice_lite_and_an_offer_is_actpass_with_a_tls_id() {
        let candidates = [host_candidate()];
        let fingerprint = fingerprint();
        let offer = data_only_description(&DataOnlyDescription {
            session_id: 7,
            session_version: 3,
            advertised: "2001:db8::1".parse().expect("ip"),
            port: 40_002,
            mid: Some("data"),
            bundle: true,
            sctp_port: 5000,
            ice: Some(IceAdvertisement {
                lite: false,
                ufrag: "Aa1b",
                pwd: "Bb2cBb2cBb2cBb2cBb2cBb2c",
                candidates: &candidates,
            }),
            fingerprint: &fingerprint,
            setup: Setup::Actpass,
            tls_id: Some("0a1b2c"),
            max_message_size: 1024,
        });
        assert!(!offer.contains("a=ice-lite"), "{offer}");
        assert!(offer.contains("o=- 7 3 IN IP6 2001:db8::1\r\n"), "{offer}");
        assert!(offer.contains("c=IN IP6 2001:db8::1\r\n"), "{offer}");
        assert!(offer.contains("a=group:BUNDLE data\r\n"), "{offer}");
        assert!(offer.contains("a=mid:data\r\n"), "{offer}");
        assert!(offer.contains("a=setup:actpass\r\n"), "{offer}");
        assert!(offer.contains("a=tls-id:0a1b2c\r\n"), "{offer}");
        assert!(
            offer.ends_with("a=sctp-port:5000\r\na=max-message-size:1024\r\n"),
            "{offer}"
        );
    }

    #[test]
    fn an_offer_without_a_mid_is_answered_without_a_mid_or_a_bundle_group() {
        let fingerprint = fingerprint();
        let answer = data_only_description(&DataOnlyDescription {
            session_id: 1,
            session_version: 1,
            advertised: "192.0.2.10".parse().expect("ip"),
            port: 40_000,
            mid: None,
            bundle: false,
            sctp_port: 5000,
            ice: None,
            fingerprint: &fingerprint,
            setup: Setup::Passive,
            tls_id: None,
            max_message_size: 65_536,
        });
        assert!(!answer.contains("a=mid"), "{answer}");
        assert!(!answer.contains("BUNDLE"), "{answer}");
    }

    #[test]
    fn a_session_without_ice_carries_no_ice_attribute() {
        let fingerprint = fingerprint();
        let answer = data_only_description(&DataOnlyDescription {
            session_id: 1,
            session_version: 1,
            advertised: "192.0.2.10".parse().expect("ip"),
            port: 40_000,
            mid: Some("0"),
            bundle: true,
            sctp_port: 5000,
            ice: None,
            fingerprint: &fingerprint,
            setup: Setup::Active,
            tls_id: None,
            max_message_size: 65_536,
        });
        assert!(!answer.contains("ice"), "{answer}");
        assert!(!answer.contains("candidate"), "{answer}");
        assert!(answer.contains("a=setup:active\r\n"), "{answer}");
    }
}
