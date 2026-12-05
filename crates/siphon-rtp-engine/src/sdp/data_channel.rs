//! The WebRTC data channel section: `m=application <port> UDP/DTLS/SCTP webrtc-datachannel`
//! (RFC 8841).
//!
//! A browser cannot send RTCP APP, so the MCPTT floor control of a browser seat rides a data channel
//! (docs/control/json.md, "Floor control over a WebRTC data channel"). The engine answers the section
//! only when it can honour it:
//!
//! * the audio it answers is DTLS-SRTP (`UDP/TLS/RTP/SAVPF`): SCTP rides the **same DTLS association**
//!   (RFC 8261 §5, RFC 8841 §6), so a leg without DTLS cannot carry a channel and the caller declines
//!   the section;
//! * the offer **bundles** the section with the audio (`a=group:BUNDLE`, RFC 8843): the engine has one
//!   transport per seat, so the section is answered on the audio's own port, ICE credentials,
//!   fingerprint and setup role. An offer that keeps the data channel on a transport of its own is
//!   not answered.
//!
//! The section is re-originated on the finished answer, the way [`super::floor`] re-originates the
//! floor section: [`super::rewrite`] copies an unknown section through, and this pass then replaces
//! everything transport-related in it with the audio section's.

use super::data_channel_map::FloorChannelSdp;
use super::{rewrite_media_line, CRLF};

mod association;
mod data_only;
pub use association::{
    answered_audio_section, application_section, application_with_setup, declined_audio_section,
    fresh_audio_mid, inactive_audio_section, retransport_audio, session_answer,
    split_session_offer, with_direction, SectionKind, SessionAnswer, SessionLayout, SessionOffer,
    SessionSection, SplitError,
};
pub use data_only::{
    data_only_description, is_data_only, parse_data_only, DataOnlyDescription, DataOnlyOffer,
};

/// The SCTP port the engine advertises (`a=sctp-port`, RFC 8841 §5). Both ends of a WebRTC data
/// channel use 5000 (RFC 8831 §6.2); the number is signalled, not demultiplexed on, because the
/// association rides a DTLS association that already identifies the peer.
pub const DATA_CHANNEL_SCTP_PORT: u16 = 5000;

/// The transport and format tokens of the data channel section (RFC 8841 §5).
const TRANSPORT: &str = "UDP/DTLS/SCTP";
const FORMAT: &str = "webrtc-datachannel";

/// A data channel section the offer carries and the engine can answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataChannelMedia {
    /// The section's `a=mid` (RFC 5888 §4), which the answer echoes.
    pub mid: String,
    /// The `a=mid` of the audio section it is bundled with.
    pub audio_mid: String,
}

/// Whether the body of an `m=` line (after `m=`) is a data channel section, whatever its port:
/// `application <port> UDP/DTLS/SCTP webrtc-datachannel` (RFC 8841 §5). The legacy
/// `DTLS/SCTP` transport of the pre-standard drafts is not this.
pub(super) fn is_data_channel_media_line(value: &str) -> bool {
    let mut fields = value.split_whitespace();
    fields.next() == Some("application")
        && fields.next().is_some()
        && fields
            .next()
            .is_some_and(|transport| transport.eq_ignore_ascii_case(TRANSPORT))
        && fields.next() == Some(FORMAT)
}

/// The SDP split into lines with their CRs removed.
pub(super) fn split_lines(sdp: &str) -> Vec<&str> {
    sdp.split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect()
}

/// The exclusive end of the section whose `m=` line is at `start`.
pub(super) fn section_end(lines: &[&str], start: usize) -> usize {
    lines[start + 1..]
        .iter()
        .position(|line| line.starts_with("m="))
        .map_or(lines.len(), |offset| start + 1 + offset)
}

/// `a=mid` of the section `lines[start..end]`.
pub(super) fn mid_of(lines: &[&str], start: usize, end: usize) -> Option<String> {
    lines[start + 1..end]
        .iter()
        .find_map(|line| line.strip_prefix("a=mid:"))
        .map(|mid| mid.trim().to_string())
        .filter(|mid| !mid.is_empty())
}

/// The mids of the session's `a=group:BUNDLE` lines (RFC 8843 §7.1), in order.
pub(super) fn bundled_mids<'a>(lines: &[&'a str]) -> Vec<&'a str> {
    let first_media = lines
        .iter()
        .position(|line| line.starts_with("m="))
        .unwrap_or(lines.len());
    lines[..first_media]
        .iter()
        .filter_map(|line| line.strip_prefix("a=group:BUNDLE"))
        .flat_map(str::split_whitespace)
        .collect()
}

/// Where the first live data channel section is: its `m=` line index and exclusive end. Live is a
/// non-zero port, or port 0 with `a=bundle-only` (RFC 8843 §6), which an answerer may accept.
pub(super) fn locate_data_channel(lines: &[&str], any_port: bool) -> Option<(usize, usize)> {
    for (index, line) in lines.iter().enumerate() {
        let Some(value) = line.strip_prefix("m=") else {
            continue;
        };
        if !is_data_channel_media_line(value) {
            continue;
        }
        let end = section_end(lines, index);
        let port = value
            .split_whitespace()
            .nth(1)
            .and_then(|field| field.parse::<u16>().ok());
        let bundle_only = lines[index + 1..end]
            .iter()
            .any(|line| line.trim() == "a=bundle-only");
        if any_port || port.is_some_and(|port| port != 0) || (port == Some(0) && bundle_only) {
            return Some((index, end));
        }
    }
    None
}

/// The first live `m=audio` section: its `m=` line index and exclusive end.
pub(super) fn locate_audio(lines: &[&str]) -> Option<(usize, usize)> {
    lines.iter().enumerate().find_map(|(index, line)| {
        let value = line.strip_prefix("m=")?;
        let mut fields = value.split_whitespace();
        (fields.next() == Some("audio")
            && fields
                .next()
                .and_then(|port| port.parse::<u16>().ok())
                .is_some_and(|port| port != 0))
        .then(|| (index, section_end(lines, index)))
    })
}

/// The data channel section an offer carries that the engine can answer: a live section with an
/// `a=mid` that the offer bundles with its audio section (RFC 8843). `None` when there is none, or
/// it is not bundled with the audio (a transport of its own, which the engine does not run), and the
/// section is then declined with port 0 (RFC 3264 §6).
#[must_use]
pub fn parse_data_channel(offer: &str) -> Option<DataChannelMedia> {
    let lines = split_lines(offer);
    let (start, end) = locate_data_channel(&lines, false)?;
    let mid = mid_of(&lines, start, end)?;
    let (audio_start, audio_end) = locate_audio(&lines)?;
    let audio_mid = mid_of(&lines, audio_start, audio_end)?;
    let bundled = bundled_mids(&lines);
    (bundled.contains(&mid.as_str()) && bundled.contains(&audio_mid.as_str()))
        .then_some(DataChannelMedia { mid, audio_mid })
}

/// Whether `line` is a transport attribute that the data channel section shares with the audio
/// section it is bundled with (RFC 8843 §7.3: the transport-related attributes are identical across
/// a bundle), and so is copied from the audio section.
pub(super) fn is_shared_transport_line(line: &str) -> bool {
    [
        "a=ice-ufrag:",
        "a=ice-pwd:",
        "a=ice-options:",
        "a=ice-lite",
        "a=candidate:",
        "a=end-of-candidates",
        "a=fingerprint:",
        "a=setup:",
        "a=tls-id:",
    ]
    .iter()
    .any(|prefix| line.starts_with(prefix))
}

/// Re-originate the first live data channel section of `answer` (the answer the engine wrote from
/// the offer, which still carries the offerer's own copy of the section) as RFC 8841 requires:
///
/// * the same port as the audio section it is bundled with (RFC 8843 §8.2: one transport) and the
///   audio's own connection line, never the offerer's address;
/// * the audio section's ICE credentials, candidates, fingerprint and `a=setup` (the DTLS role is
///   the association's, RFC 8841 §6), so the two sections agree as RFC 8843 requires;
/// * `a=mid` echoed, `a=sctp-port:5000` and `a=max-message-size` set to `max_message_size`, the limit
///   the leg's SCTP stack enforces (RFC 8841 §5, §6.1), with the
///   offerer's own values for those, `a=sctpmap` and everything else dropped.
///
/// An answer with no live data channel section, or no audio section to share a transport with, is
/// returned unchanged.
#[must_use]
pub fn anchor_data_channel(answer: &str, max_message_size: usize) -> String {
    anchor(answer, None, false, max_message_size, None)
}

/// [`anchor_data_channel`], with the floor channel the offer negotiated in SDP (RFC 8864): the
/// section also carries `a=dcmap` and, when the controller has floor parameters, `a=dcsa`
/// ([`FloorChannelSdp`]). Every other `a=dcmap` / `a=dcsa` of the offerer's copy is dropped with the
/// rest of its attributes, which declines those mappings (RFC 8864 §6.5: a mapping left out of the
/// answer is declined). Written the same way for each answer to the same offer, so a later answer
/// (RFC 8864 §6.6) repeats the stream id, with the then-current `floor_fmtp`.
#[must_use]
pub fn anchor_data_channel_with_floor(
    answer: &str,
    floor: &FloorChannelSdp<'_>,
    max_message_size: usize,
) -> String {
    anchor(answer, None, false, max_message_size, Some(floor))
}

/// Decline every data channel section of an offer the engine relays to a party that cannot carry one
/// (port 0, RFC 3264 §6), and drop the offer's `a=group:BUNDLE` line, which would name a section
/// that no longer travels. The m-line keeps its place so the answer's order still matches the offer's.
#[must_use]
pub fn decline_data_channels(offer: &str) -> String {
    let lines = split_lines(offer);
    let first_media = lines
        .iter()
        .position(|line| line.starts_with("m="))
        .unwrap_or(lines.len());
    let mut changed = false;
    let out: Vec<String> = lines
        .iter()
        .enumerate()
        .filter_map(|(index, line)| {
            if index < first_media && line.starts_with("a=group:BUNDLE") {
                changed = true;
                return None;
            }
            match line.strip_prefix("m=") {
                Some(value) if is_data_channel_media_line(value) => {
                    let declined = rewrite_media_line(line, 0, None);
                    changed |= declined != *line;
                    Some(declined)
                }
                _ => Some((*line).to_string()),
            }
        })
        .collect();
    if changed {
        out.join(CRLF)
    } else {
        offer.to_string()
    }
}

/// Answer, toward a DTLS party the engine terminates, the data channel section that the answer built
/// from the other party's reply has declined (that party never saw the channel, see
/// [`decline_data_channels`]). The section is revived on the audio's transport as
/// [`anchor_data_channel`] does, with the mids the party offered, and the bundle group and the audio
/// section's `a=mid` that the other party's answer cannot carry are added (RFC 8843 §7).
#[must_use]
pub fn answer_terminated_data_channel(
    answer: &str,
    audio_mid: &str,
    mid: &str,
    max_message_size: usize,
) -> String {
    // The other party may have left the declined section out of its answer altogether: add it (at the
    // end, where a browser puts its data channel) so there is one to answer.
    let with_section;
    let answer = if locate_data_channel(&split_lines(answer), true).is_some() {
        answer
    } else if locate_audio(&split_lines(answer)).is_some() {
        with_section = format!(
            "{}{CRLF}m=application 0 {TRANSPORT} {FORMAT}{CRLF}",
            answer.trim_end_matches(['\r', '\n'])
        );
        &with_section
    } else {
        return answer.to_string();
    };
    let anchored = anchor(answer, Some(mid), true, max_message_size, None);
    let lines = split_lines(&anchored);
    let Some((audio_start, audio_end)) = locate_audio(&lines) else {
        return anchored;
    };
    let first_media = lines
        .iter()
        .position(|line| line.starts_with("m="))
        .unwrap_or(lines.len());
    let has_group = !bundled_mids(&lines).is_empty();
    let has_audio_mid = mid_of(&lines, audio_start, audio_end).is_some();
    if has_group && has_audio_mid {
        return anchored;
    }
    // The audio section's `a=mid` goes at the end of its attributes (after `c=`, RFC 4566 §5), before
    // the empty remainder of an SDP that ends in CRLF.
    let mut mid_at = audio_end;
    while mid_at > audio_start + 1 && lines[mid_at - 1].is_empty() {
        mid_at -= 1;
    }
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 2);
    for (index, line) in lines.iter().enumerate() {
        if index == first_media && !has_group {
            out.push(format!("a=group:BUNDLE {audio_mid} {mid}"));
        }
        if index == mid_at && !has_audio_mid {
            out.push(format!("a=mid:{audio_mid}"));
        }
        out.push((*line).to_string());
    }
    if mid_at == lines.len() && !has_audio_mid {
        out.push(format!("a=mid:{audio_mid}"));
    }
    out.join(CRLF)
}

fn anchor(
    answer: &str,
    mid_override: Option<&str>,
    any_port: bool,
    max_message_size: usize,
    floor: Option<&FloorChannelSdp<'_>>,
) -> String {
    let lines = split_lines(answer);
    let (Some((start, end)), Some((audio_start, audio_end))) =
        (locate_data_channel(&lines, any_port), locate_audio(&lines))
    else {
        return answer.to_string();
    };
    let audio_port = lines[audio_start]
        .strip_prefix("m=")
        .and_then(|value| value.split_whitespace().nth(1))
        .and_then(|port| port.parse::<u16>().ok())
        .unwrap_or(0);
    let Some(mid) = mid_override
        .map(str::to_string)
        .or_else(|| mid_of(&lines, start, end))
    else {
        return answer.to_string();
    };
    let shared: Vec<&str> = lines[audio_start + 1..audio_end]
        .iter()
        .copied()
        .filter(|line| is_shared_transport_line(line))
        .collect();
    let connection = lines[audio_start + 1..audio_end]
        .iter()
        .copied()
        .find(|line| line.starts_with("c="));

    // The last element of an SDP that ends in CRLF is the empty remainder: it stays last.
    let mut trailing = 0;
    if end == lines.len() {
        trailing = lines[start + 1..end]
            .iter()
            .rev()
            .take_while(|line| line.is_empty())
            .count();
    }
    let mut out: Vec<String> = lines[..start]
        .iter()
        .map(|line| (*line).to_string())
        .collect();
    out.push(rewrite_media_line(lines[start], audio_port, None));
    out.extend(connection.map(str::to_string));
    out.push(format!("a=mid:{mid}"));
    out.extend(shared.iter().map(|line| (*line).to_string()));
    out.push(format!("a=sctp-port:{DATA_CHANNEL_SCTP_PORT}"));
    out.push(format!("a=max-message-size:{max_message_size}"));
    if let Some(floor) = floor {
        out.extend(floor.lines());
    }
    out.extend(std::iter::repeat_n(String::new(), trailing));
    out.extend(lines[end..].iter().map(|line| (*line).to_string()));
    out.join(CRLF)
}

#[cfg(test)]
mod tests {
    use super::super::data_channel_map::{
        floor_channel_format, offered_floor_channel, parse_data_channel_maps, DataChannelMap,
        FloorChannelOffer,
    };
    use super::*;
    use siphon_rtp_proto::ControlFormat;

    /// A Chrome-shaped offer: audio and a data channel, bundled, with ICE and DTLS on both.
    const OFFER: &str = concat!(
        "v=0\r\n",
        "o=- 4611731400430051336 2 IN IP4 127.0.0.1\r\n",
        "s=-\r\n",
        "t=0 0\r\n",
        "a=group:BUNDLE 0 1\r\n",
        "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n",
        "c=IN IP4 0.0.0.0\r\n",
        "a=ice-ufrag:browser\r\n",
        "a=ice-pwd:browserpassword0123456789\r\n",
        "a=fingerprint:sha-256 AA:BB\r\n",
        "a=setup:actpass\r\n",
        "a=mid:0\r\n",
        "a=rtcp-mux\r\n",
        "a=rtpmap:111 opus/48000/2\r\n",
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
        "c=IN IP4 0.0.0.0\r\n",
        "a=ice-ufrag:browser\r\n",
        "a=ice-pwd:browserpassword0123456789\r\n",
        "a=fingerprint:sha-256 AA:BB\r\n",
        "a=setup:actpass\r\n",
        "a=mid:1\r\n",
        "a=sctp-port:5000\r\n",
        "a=max-message-size:262144\r\n",
    );

    /// The answer the engine wrote for [`OFFER`] before this pass: audio re-originated, the data
    /// channel section still the offerer's own copy.
    const ANSWER_BEFORE: &str = concat!(
        "v=0\r\n",
        "o=- 4611731400430051336 2 IN IP4 127.0.0.1\r\n",
        "s=-\r\n",
        "t=0 0\r\n",
        "a=group:BUNDLE 0 1\r\n",
        "m=audio 40000 UDP/TLS/RTP/SAVPF 111\r\n",
        "c=IN IP4 198.51.100.9\r\n",
        "a=ice-ufrag:engine\r\n",
        "a=ice-pwd:enginepassword0123456789\r\n",
        "a=candidate:1 1 UDP 2130706431 198.51.100.9 40000 typ host\r\n",
        "a=fingerprint:sha-256 CC:DD\r\n",
        "a=setup:passive\r\n",
        "a=mid:0\r\n",
        "a=rtcp-mux\r\n",
        "a=rtpmap:111 opus/48000/2\r\n",
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
        "c=IN IP4 0.0.0.0\r\n",
        "a=ice-ufrag:browser\r\n",
        "a=ice-pwd:browserpassword0123456789\r\n",
        "a=fingerprint:sha-256 AA:BB\r\n",
        "a=setup:actpass\r\n",
        "a=mid:1\r\n",
        "a=sctp-port:5000\r\n",
        "a=max-message-size:262144\r\n",
    );

    #[test]
    fn a_bundled_data_channel_section_is_recognised_with_its_mid() {
        assert_eq!(
            parse_data_channel(OFFER),
            Some(DataChannelMedia {
                mid: "1".into(),
                audio_mid: "0".into()
            })
        );
    }

    #[test]
    fn the_legacy_dtls_sctp_transport_is_not_a_data_channel() {
        let offer = OFFER.replace("UDP/DTLS/SCTP webrtc-datachannel", "DTLS/SCTP 5000");
        assert_eq!(parse_data_channel(&offer), None);
    }

    #[test]
    fn a_data_channel_outside_the_bundle_is_not_answerable() {
        // The engine runs one transport per seat: a section on a transport of its own is declined.
        let offer = OFFER.replace("a=group:BUNDLE 0 1", "a=group:BUNDLE 0");
        assert_eq!(parse_data_channel(&offer), None);
        let no_group = OFFER.replace("a=group:BUNDLE 0 1\r\n", "");
        assert_eq!(parse_data_channel(&no_group), None);
    }

    #[test]
    fn a_data_channel_without_a_mid_is_not_answerable() {
        let offer = OFFER.replace("a=mid:1\r\n", "");
        assert_eq!(parse_data_channel(&offer), None);
    }

    #[test]
    fn a_declined_data_channel_is_not_live() {
        let offer = OFFER.replace(
            "m=application 9 UDP/DTLS/SCTP",
            "m=application 0 UDP/DTLS/SCTP",
        );
        assert_eq!(parse_data_channel(&offer), None);
    }

    #[test]
    fn a_bundle_only_data_channel_at_port_zero_is_live() {
        // RFC 8843 §6: port 0 with a=bundle-only is a section the answerer may accept.
        let offer = OFFER
            .replace(
                "m=application 9 UDP/DTLS/SCTP",
                "m=application 0 UDP/DTLS/SCTP",
            )
            .replace("a=mid:1\r\n", "a=mid:1\r\na=bundle-only\r\n");
        assert_eq!(
            parse_data_channel(&offer),
            Some(DataChannelMedia {
                mid: "1".into(),
                audio_mid: "0".into()
            })
        );
    }

    #[test]
    fn the_answer_section_shares_the_audio_transport_and_states_sctp_parameters() {
        let answer = anchor_data_channel(ANSWER_BEFORE, 65_536);
        let expected = concat!(
            "v=0\r\n",
            "o=- 4611731400430051336 2 IN IP4 127.0.0.1\r\n",
            "s=-\r\n",
            "t=0 0\r\n",
            "a=group:BUNDLE 0 1\r\n",
            "m=audio 40000 UDP/TLS/RTP/SAVPF 111\r\n",
            "c=IN IP4 198.51.100.9\r\n",
            "a=ice-ufrag:engine\r\n",
            "a=ice-pwd:enginepassword0123456789\r\n",
            "a=candidate:1 1 UDP 2130706431 198.51.100.9 40000 typ host\r\n",
            "a=fingerprint:sha-256 CC:DD\r\n",
            "a=setup:passive\r\n",
            "a=mid:0\r\n",
            "a=rtcp-mux\r\n",
            "a=rtpmap:111 opus/48000/2\r\n",
            "m=application 40000 UDP/DTLS/SCTP webrtc-datachannel\r\n",
            "c=IN IP4 198.51.100.9\r\n",
            "a=mid:1\r\n",
            "a=ice-ufrag:engine\r\n",
            "a=ice-pwd:enginepassword0123456789\r\n",
            "a=candidate:1 1 UDP 2130706431 198.51.100.9 40000 typ host\r\n",
            "a=fingerprint:sha-256 CC:DD\r\n",
            "a=setup:passive\r\n",
            "a=sctp-port:5000\r\n",
            "a=max-message-size:65536\r\n",
        );
        assert_eq!(answer, expected);
    }

    #[test]
    fn an_answer_without_a_data_channel_section_is_unchanged() {
        let audio_only = ANSWER_BEFORE
            .split("m=application")
            .next()
            .expect("audio part")
            .to_string();
        assert_eq!(anchor_data_channel(&audio_only, 65_536), audio_only);
    }

    #[test]
    fn anchoring_is_idempotent() {
        let once = anchor_data_channel(ANSWER_BEFORE, 65_536);
        assert_eq!(anchor_data_channel(&once, 65_536), once);
    }

    #[test]
    fn a_section_followed_by_another_keeps_its_place() {
        let answer = format!("{ANSWER_BEFORE}m=video 9 UDP/TLS/RTP/SAVPF 96\r\n");
        let anchored = anchor_data_channel(&answer, 65_536);
        assert!(
            anchored.ends_with("a=max-message-size:65536\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\n")
        );
    }

    /// What the other party's plain answer looks like once the engine has re-originated it toward the
    /// DTLS party: the audio section, and the data channel section that party declined.
    const TERMINATED_ANSWER_BEFORE: &str = concat!(
        "v=0\r\n",
        "o=- 1 1 IN IP4 198.51.100.9\r\n",
        "s=-\r\n",
        "t=0 0\r\n",
        "m=audio 40000 UDP/TLS/RTP/SAVPF 0\r\n",
        "c=IN IP4 198.51.100.9\r\n",
        "a=ice-ufrag:engine\r\n",
        "a=fingerprint:sha-256 CC:DD\r\n",
        "a=setup:passive\r\n",
        "a=rtpmap:0 PCMU/8000\r\n",
        "m=application 0 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    );

    #[test]
    fn a_declined_section_is_revived_with_the_bundle_the_party_offered() {
        let answer = answer_terminated_data_channel(TERMINATED_ANSWER_BEFORE, "0", "1", 65_536);
        let expected = concat!(
            "v=0\r\n",
            "o=- 1 1 IN IP4 198.51.100.9\r\n",
            "s=-\r\n",
            "t=0 0\r\n",
            "a=group:BUNDLE 0 1\r\n",
            "m=audio 40000 UDP/TLS/RTP/SAVPF 0\r\n",
            "c=IN IP4 198.51.100.9\r\n",
            "a=ice-ufrag:engine\r\n",
            "a=fingerprint:sha-256 CC:DD\r\n",
            "a=setup:passive\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "a=mid:0\r\n",
            "m=application 40000 UDP/DTLS/SCTP webrtc-datachannel\r\n",
            "c=IN IP4 198.51.100.9\r\n",
            "a=mid:1\r\n",
            "a=ice-ufrag:engine\r\n",
            "a=fingerprint:sha-256 CC:DD\r\n",
            "a=setup:passive\r\n",
            "a=sctp-port:5000\r\n",
            "a=max-message-size:65536\r\n",
        );
        assert_eq!(answer, expected);
    }

    #[test]
    fn reviving_adds_the_section_when_the_other_partys_answer_left_it_out() {
        let audio_only = TERMINATED_ANSWER_BEFORE
            .split("m=application")
            .next()
            .expect("audio part");
        let answer = answer_terminated_data_channel(audio_only, "0", "1", 65_536);
        assert_eq!(
            answer,
            answer_terminated_data_channel(TERMINATED_ANSWER_BEFORE, "0", "1", 65_536)
        );
    }

    #[test]
    fn an_answer_with_no_audio_is_left_alone() {
        let nothing = "v=0\r\ns=-\r\nt=0 0\r\n";
        assert_eq!(
            answer_terminated_data_channel(nothing, "0", "1", 65_536),
            nothing
        );
    }

    #[test]
    fn declining_toward_the_other_party_zeroes_the_port_and_drops_the_bundle() {
        let declined = decline_data_channels(OFFER);
        assert!(declined.contains("m=application 0 UDP/DTLS/SCTP webrtc-datachannel\r\n"));
        assert!(!declined.contains("a=group:BUNDLE"));
        assert!(declined.contains("m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"));
        // Nothing to decline: returned as it was.
        let audio_only = "v=0\r\ns=-\r\nt=0 0\r\nm=audio 9 RTP/AVP 0\r\n";
        assert_eq!(decline_data_channels(audio_only), audio_only);
    }

    /// What a client that maps its floor channel in SDP offers (RFC 8864 §5): the stream, its label
    /// and subprotocol, and the floor parameters it wants.
    fn offer_with_dcmap(extra: &str) -> String {
        format!(
            "{OFFER}a=dcmap:0 label=\"mcptt-floor\";subprotocol=\"MCPTT\";ordered=true\r\n\
             a=dcsa:0 fmtp:MCPTT mc_queueing;mc_priority=8;mc_implicit_request\r\n{extra}"
        )
    }

    /// The engine's answer text for [`offer_with_dcmap`] before this pass: the offerer's copy of the
    /// section, mappings included.
    fn answer_before_with_dcmap(extra: &str) -> String {
        format!(
            "{ANSWER_BEFORE}a=dcmap:0 label=\"mcptt-floor\";subprotocol=\"MCPTT\";ordered=true\r\n\
             a=dcsa:0 fmtp:MCPTT mc_queueing;mc_priority=8;mc_implicit_request\r\n{extra}"
        )
    }

    fn floor_of(offer: &str, fmtp: &str) -> String {
        let FloorChannelOffer::Accepted(map) = offered_floor_channel(offer, "mcptt-floor") else {
            panic!("the offer maps the floor channel");
        };
        anchor_data_channel_with_floor(
            &answer_before_with_dcmap(""),
            &FloorChannelSdp {
                map: &map,
                fmtp: Some((floor_channel_format(&map, &[ControlFormat::Mcptt]), fmtp)),
            },
            65_536,
        )
    }

    /// RFC 8841 §6.1: the advertised bound is the limit the SCTP stack enforces, so it is whatever
    /// the operator configured, not a constant.
    #[test]
    fn a_join_answer_echoes_the_floor_mapping_and_carries_the_engines_floor_fmtp() {
        let answer = floor_of(&offer_with_dcmap(""), "mc_queueing;mc_priority=8");
        assert!(
            answer.ends_with(concat!(
                "a=max-message-size:65536\r\n",
                "a=dcmap:0 label=\"mcptt-floor\";subprotocol=\"MCPTT\";ordered=true\r\n",
                "a=dcsa:0 fmtp:MCPTT mc_queueing;mc_priority=8\r\n"
            )),
            "{answer}"
        );
        // The client's own wish list is not echoed: only the engine's parameters are in the answer.
        assert!(!answer.contains("mc_implicit_request"), "{answer}");
    }

    #[test]
    fn an_unrelated_dcmap_of_the_offer_is_left_out_of_the_answer() {
        // RFC 8864 §6.5: a mapping the answer omits is declined.
        let offer = offer_with_dcmap("a=dcmap:2 label=\"chat\"\r\na=dcsa:2 fmtp:x y\r\n");
        let answer = anchor_data_channel_with_floor(
            &answer_before_with_dcmap("a=dcmap:2 label=\"chat\"\r\na=dcsa:2 fmtp:x y\r\n"),
            &FloorChannelSdp {
                map: &DataChannelMap {
                    stream_id: 0,
                    label: Some("mcptt-floor".into()),
                    subprotocol: Some("MCPTT".into()),
                    ordered: true,
                    partially_reliable: false,
                },
                fmtp: Some((ControlFormat::Mcptt, "mc_queueing")),
            },
            65_536,
        );
        assert!(offer.contains("a=dcmap:2"));
        assert_eq!(answer.matches("a=dcmap:").count(), 1, "{answer}");
        assert_eq!(answer.matches("a=dcsa:").count(), 1, "{answer}");
        assert!(
            !answer.contains("chat") && !answer.contains("fmtp:x"),
            "{answer}"
        );
    }

    #[test]
    fn an_empty_floor_fmtp_echoes_the_mapping_with_no_dcsa() {
        let answer = floor_of(&offer_with_dcmap(""), "");
        assert!(
            answer.contains("a=dcmap:0 label=\"mcptt-floor\""),
            "{answer}"
        );
        assert!(!answer.contains("a=dcsa:"), "{answer}");
    }

    #[test]
    fn a_client_without_a_dcmap_is_answered_exactly_as_before() {
        // The DCEP path is unchanged: no dcmap in the offer, no floor mapping to write.
        assert_eq!(
            offered_floor_channel(OFFER, "mcptt-floor"),
            FloorChannelOffer::Absent
        );
        assert!(!anchor_data_channel(ANSWER_BEFORE, 65_536).contains("a=dcmap"));
    }

    #[test]
    fn a_later_answer_repeats_the_stream_id_with_the_current_floor_fmtp() {
        // RFC 8864 §6.6: a re-offer repeats the mapping; the answer repeats it with the same id.
        let offer = offer_with_dcmap("");
        let first = floor_of(&offer, "mc_queueing;mc_priority=8");
        let second = floor_of(&offer, "mc_queueing;mc_priority=9;mc_granted");
        assert!(first.contains("a=dcmap:0 ") && second.contains("a=dcmap:0 "));
        assert!(second.ends_with("a=dcsa:0 fmtp:MCPTT mc_queueing;mc_priority=9;mc_granted\r\n"));
        assert!(!second.contains("mc_priority=8"));
    }

    #[test]
    fn the_mcvideo_variant_answers_with_its_label_and_token() {
        let offer = OFFER.to_string()
            + "a=dcmap:0 label=\"mcvideo-tx\";subprotocol=\"MCVideo\";ordered=true\r\n";
        let FloorChannelOffer::Accepted(map) = offered_floor_channel(&offer, "mcvideo-tx") else {
            panic!("mapped");
        };
        let answer = anchor_data_channel_with_floor(
            ANSWER_BEFORE,
            &FloorChannelSdp {
                map: &map,
                fmtp: Some((
                    floor_channel_format(&map, &[ControlFormat::Mcvideo]),
                    "mc_queueing",
                )),
            },
            65_536,
        );
        assert!(
            answer.ends_with(concat!(
                "a=dcmap:0 label=\"mcvideo-tx\";subprotocol=\"MCVideo\";ordered=true\r\n",
                "a=dcsa:0 fmtp:MCVideo mc_queueing\r\n"
            )),
            "{answer}"
        );
    }

    #[test]
    fn anchoring_with_the_floor_is_idempotent() {
        let once = floor_of(&offer_with_dcmap(""), "mc_queueing");
        let map = parse_data_channel_maps(&once).remove(0);
        let twice = anchor_data_channel_with_floor(
            &once,
            &FloorChannelSdp {
                map: &map,
                fmtp: Some((ControlFormat::Mcptt, "mc_queueing")),
            },
            65_536,
        );
        assert_eq!(twice, once);
    }

    #[test]
    fn the_anchored_section_advertises_the_configured_max_message_size() {
        let answer = anchor_data_channel(ANSWER_BEFORE, 4096);
        assert!(answer.contains("a=max-message-size:4096\r\n"), "{answer}");
        assert!(!answer.contains("a=max-message-size:65536"), "{answer}");
        assert!(!answer.contains("a=max-message-size:262144"), "{answer}");
    }

    #[test]
    fn the_terminated_section_advertises_the_configured_max_message_size() {
        let answer = answer_terminated_data_channel(TERMINATED_ANSWER_BEFORE, "0", "1", 131_072);
        assert!(answer.contains("a=max-message-size:131072\r\n"), "{answer}");
        assert!(!answer.contains("a=max-message-size:65536"), "{answer}");
    }
}
