//! The session SDP of a phone call that rides a data-only call's transport (RFC 8843, RFC 8841).
//!
//! The app's data-only session is one SDP session for as long as it lives: its `m=application`
//! section keeps its place, and a phone call adds a bundled `m=audio` section by re-offer
//! (RFC 3264 §8, RFC 8843 §7). The engine serves the two sections from two places: the data-only
//! call answers the `m=application` section (its own re-offer machinery, which also settles an ICE
//! restart and a changed message size), and the phone call's pipeline answers the `m=audio` one.
//! This module cuts an app's session offer into the two offers those places read and writes the
//! one session answer the app receives, with the sections in the order it offered them
//! (RFC 3264 §6: the answer has the same number of `m=` lines, in the same order).
//!
//! RFC 8843 §7.3 makes the transport attributes of a bundle identical across its sections, so the
//! audio offer the pipeline reads takes its address and its ICE and DTLS attributes from the
//! `m=application` section, whichever of those the app's `m=audio` carried.

use std::fmt::Write as _;
use std::net::IpAddr;

use super::{
    bundled_mids, is_data_channel_media_line, is_shared_transport_line, mid_of, section_end,
    split_lines,
};
use crate::sdp::{addrtype, CRLF};

/// What kind of section one `m=` line of a session is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionKind {
    /// The WebRTC data channel (RFC 8841).
    Application,
    /// The phone call's audio.
    Audio,
}

/// One section of a session, as much of it as the answer needs to keep its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSection {
    pub kind: SectionKind,
    /// The section's `a=mid` (RFC 5888 §4), which its answer echoes.
    pub mid: Option<String>,
    /// The section is in the session's `a=group:BUNDLE` (RFC 8843 §7.1). An answer bundles only
    /// what the offer bundled (§7.3), and a section it declines leaves the group (§7.3.1).
    pub grouped: bool,
}

/// The order and identity of the sections an app offered, kept for the answers to come.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLayout {
    pub sections: Vec<SessionSection>,
}

impl SessionLayout {
    /// Whether `other` has the same sections in the same order with the same mids (RFC 3264 §6: an
    /// answer has the offer's `m=` lines in the offer's order; RFC 5888 §4: it echoes their mids).
    /// Bundle membership may differ, because an answer can decline a section.
    #[must_use]
    pub fn same_sections_as(&self, other: &Self) -> bool {
        self.sections.len() == other.sections.len()
            && self
                .sections
                .iter()
                .zip(&other.sections)
                .all(|(ours, theirs)| ours.kind == theirs.kind && ours.mid == theirs.mid)
    }
}

/// Why a session offer cannot be cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SplitError {
    /// It is not one `m=application` and one `m=audio`.
    Invalid(String),
    /// Its live audio and data channel are not in one `a=group:BUNDLE` (RFC 8843 §7.3): the audio
    /// would have a transport of its own, which the association does not run.
    NotBundled,
}

/// An app's session offer cut into what each owner of a section reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionOffer {
    pub layout: SessionLayout,
    /// The session with its `m=application` section only: the data-only call's re-offer.
    pub application_only: String,
    /// The session with its `m=audio` section only, on the transport of the `m=application` one:
    /// the audio offer the phone call's pipeline is built from.
    pub audio_only: String,
    /// The audio section's direction attribute, `sendrecv` when it names none (RFC 3264 §5.1).
    pub audio_inactive: bool,
    /// The audio section is disabled: port 0 and not `a=bundle-only` (RFC 3264 §8.2). Its answer
    /// keeps port 0.
    pub audio_disabled: bool,
}

/// The first line of `lines` that is the `m=` line of an audio section, its port ignored.
fn locate_any_audio(lines: &[&str]) -> Option<(usize, usize)> {
    lines.iter().enumerate().find_map(|(index, line)| {
        line.strip_prefix("m=")
            .filter(|value| value.split_whitespace().next() == Some("audio"))
            .map(|_| (index, section_end(lines, index)))
    })
}

fn locate_application(lines: &[&str]) -> Option<(usize, usize)> {
    lines.iter().enumerate().find_map(|(index, line)| {
        line.strip_prefix("m=")
            .filter(|value| is_data_channel_media_line(value))
            .map(|_| (index, section_end(lines, index)))
    })
}

/// The lines before the first `m=` line, without their bundle group.
fn session_header(lines: &[&str], keep_group: Option<&str>) -> Vec<String> {
    let first_media = lines
        .iter()
        .position(|line| line.starts_with("m="))
        .unwrap_or(lines.len());
    let mut header: Vec<String> = lines[..first_media]
        .iter()
        .filter(|line| !line.starts_with("a=group:BUNDLE"))
        .map(|line| (*line).to_string())
        .collect();
    if let Some(group) = keep_group {
        header.push(format!("a=group:BUNDLE {group}"));
    }
    header
}

/// Whether both mids are in one `a=group:BUNDLE` line.
fn in_one_group(lines: &[&str], first: Option<&str>, second: Option<&str>) -> bool {
    let (Some(first), Some(second)) = (first, second) else {
        return false;
    };
    let first_media = lines
        .iter()
        .position(|line| line.starts_with("m="))
        .unwrap_or(lines.len());
    lines[..first_media]
        .iter()
        .filter_map(|line| line.strip_prefix("a=group:BUNDLE"))
        .any(|group| {
            let mids: Vec<&str> = group.split_whitespace().collect();
            mids.contains(&first) && mids.contains(&second)
        })
}

fn nonempty(lines: &[&str]) -> impl Iterator<Item = String> {
    let kept: Vec<String> = lines
        .iter()
        .filter(|line| !line.is_empty())
        .map(|line| (*line).to_string())
        .collect();
    kept.into_iter()
}

/// Cut an app's session offer into the two offers its sections are served from.
///
/// # Errors
/// The offer is not exactly one data channel section and one audio section: a phone call rides the
/// one association its data-only call runs, which carries one audio section at a time.
pub fn split_session_offer(offer: &str) -> Result<SessionOffer, SplitError> {
    let lines = split_lines(offer);
    let (Some((app_start, app_end)), Some((audio_start, audio_end))) =
        (locate_application(&lines), locate_any_audio(&lines))
    else {
        return Err(SplitError::Invalid(
            "the session offer must carry one m=application and one m=audio section".into(),
        ));
    };
    let section_count = lines.iter().filter(|line| line.starts_with("m=")).count();
    if section_count != 2 {
        return Err(SplitError::Invalid(format!(
            "the session offer carries {section_count} sections; a phone call on a data-only \
             association is one m=application and one m=audio"
        )));
    }
    let application_mid = mid_of(&lines, app_start, app_end);
    let audio_mid = mid_of(&lines, audio_start, audio_end);
    let bundle = bundled_mids(&lines);
    let in_bundle = |mid: &Option<String>| mid.as_deref().is_some_and(|mid| bundle.contains(&mid));
    let (application_grouped, audio_grouped) = (in_bundle(&application_mid), in_bundle(&audio_mid));
    let audio_disabled = lines[audio_start].split_whitespace().nth(1) == Some("0")
        && !lines[audio_start + 1..audio_end]
            .iter()
            .any(|line| line.trim() == "a=bundle-only");
    // RFC 8843 §7.3: a live section shares the transport of the group it is in. Audio the offer
    // does not put in the data channel's group would be given a transport it never asked for.
    if !audio_disabled && !in_one_group(&lines, application_mid.as_deref(), audio_mid.as_deref()) {
        return Err(SplitError::NotBundled);
    }

    // The application-only offer: its group names its own mid when the offer bundled it.
    let application_group = application_mid.as_deref().filter(|_| application_grouped);
    let mut application_only = session_header(&lines, application_group);
    application_only.extend(nonempty(&lines[app_start..app_end]));
    application_only.push(String::new());

    // The audio-only offer: the audio section's own lines, its address and transport attributes
    // those of the application section (RFC 8843 §7.3).
    let app_connection = lines[app_start + 1..app_end]
        .iter()
        .find(|line| line.starts_with("c="));
    let app_port = lines[app_start].split_whitespace().nth(1).unwrap_or("9");
    let mut audio_only = session_header(&lines, None);
    let audio_line: Vec<&str> = lines[audio_start].split_whitespace().collect();
    if audio_line.len() < 4 {
        return Err(SplitError::Invalid(
            "the m=audio line carries no formats".into(),
        ));
    }
    audio_only.push(format!("m=audio {app_port} {}", audio_line[2..].join(" ")));
    audio_only.extend(app_connection.map(|line| (*line).to_string()));
    audio_only.extend(
        lines[audio_start + 1..audio_end]
            .iter()
            .filter(|line| {
                !line.is_empty()
                    && !line.starts_with("c=")
                    && *line != &"a=bundle-only"
                    && !is_shared_transport_line(line)
            })
            .map(|line| (*line).to_string()),
    );
    audio_only.extend(
        lines[app_start + 1..app_end]
            .iter()
            .filter(|line| is_shared_transport_line(line))
            .map(|line| (*line).to_string()),
    );
    audio_only.push(String::new());

    let audio_inactive = lines[audio_start + 1..audio_end]
        .iter()
        .any(|line| line.trim() == "a=inactive");
    let (first_kind, second_kind) = if app_start < audio_start {
        (SectionKind::Application, SectionKind::Audio)
    } else {
        (SectionKind::Audio, SectionKind::Application)
    };
    let section_of = |kind| SessionSection {
        kind,
        mid: if kind == SectionKind::Application {
            application_mid.clone()
        } else {
            audio_mid.clone()
        },
        grouped: if kind == SectionKind::Application {
            application_grouped
        } else {
            audio_grouped
        },
    };
    Ok(SessionOffer {
        layout: SessionLayout {
            sections: vec![section_of(first_kind), section_of(second_kind)],
        },
        application_only: application_only.join(CRLF),
        audio_only: audio_only.join(CRLF),
        audio_inactive,
        audio_disabled,
    })
}

/// The `m=application` section of a data-only answer: its lines from the media line to the end,
/// without a trailing blank.
#[must_use]
pub fn application_section(answer: &str) -> Option<Vec<String>> {
    let lines = split_lines(answer);
    let (start, end) = locate_application(&lines)?;
    Some(nonempty(&lines[start..end]).collect())
}

/// The first audio section of an audio answer: its lines from the media line to the end, with
/// `a=mid` set to `mid` (the section keeps the mid the app gave it, RFC 8843 §7.3), and whether the
/// answer carried `a=ice-lite` at session level.
#[must_use]
pub fn answered_audio_section(answer: &str, mid: Option<&str>) -> Option<(Vec<String>, bool)> {
    let lines = split_lines(answer);
    let (start, end) = locate_any_audio(&lines)?;
    let first_media = lines
        .iter()
        .position(|line| line.starts_with("m="))
        .unwrap_or(0);
    let lite = lines[..first_media].contains(&"a=ice-lite");
    let mut section: Vec<String> = nonempty(&lines[start..end])
        .filter(|line| !line.starts_with("a=mid:") || mid.is_none())
        .collect();
    if let Some(mid) = mid {
        // After the connection line, where a section's attributes begin (RFC 4566 §5).
        let at = section
            .iter()
            .position(|line| line.starts_with("c="))
            .map_or(1, |index| index + 1);
        section.insert(at, format!("a=mid:{mid}"));
    }
    Some((section, lite))
}

/// `application`, the `m=application` section of a data-only description, restated for an offer on
/// the association it already runs: its `a=setup` becomes `setup` (`actpass`, which RFC 8842 §5.5
/// requires of every subsequent offer, the fingerprint and `a=tls-id` keeping the association).
#[must_use]
pub fn application_with_setup(application: &[String], setup: &str) -> Vec<String> {
    application
        .iter()
        .map(|line| {
            if line.starts_with("a=setup:") {
                format!("a=setup:{setup}")
            } else {
                line.clone()
            }
        })
        .collect()
}

/// The `a=mid` a new audio section of the session takes: the smallest decimal number the session's
/// data channel does not already use (RFC 5888 §4: a mid is unique within the session).
#[must_use]
pub fn fresh_audio_mid(application_mid: Option<&str>) -> String {
    (0u32..)
        .map(|number| number.to_string())
        .find(|candidate| Some(candidate.as_str()) != application_mid)
        .unwrap_or_default()
}

/// What the one answer to an app's session offer is written from.
#[derive(Debug, Clone, Copy)]
pub struct SessionAnswer<'a> {
    pub session_id: u64,
    pub session_version: u64,
    pub advertised: IpAddr,
    pub layout: &'a SessionLayout,
    pub application: &'a [String],
    pub audio: &'a [String],
    /// The ICE leg is served by the lite responder (RFC 8445 §5.1.1).
    pub lite: bool,
}

/// Write the answer to an app's session offer: the sections in the order they were offered, bundled
/// as the offer bundled them (RFC 8843 §7.3).
#[must_use]
pub fn session_answer(answer: &SessionAnswer<'_>) -> String {
    let SessionAnswer {
        session_id,
        session_version,
        advertised,
        layout,
        application,
        audio,
        lite,
    } = *answer;
    let addrtype = addrtype(advertised);
    let mut sdp = String::with_capacity(2048);
    let _ = write!(
        sdp,
        "v=0{CRLF}o=- {session_id} {session_version} IN {addrtype} {advertised}{CRLF}s=-{CRLF}\
         t=0 0{CRLF}"
    );
    if lite {
        let _ = write!(sdp, "a=ice-lite{CRLF}");
    }
    let mids: Vec<&str> = layout
        .sections
        .iter()
        .filter(|section| section.grouped)
        .filter_map(|section| section.mid.as_deref())
        .collect();
    if !mids.is_empty() {
        let _ = write!(sdp, "a=group:BUNDLE {}{CRLF}", mids.join(" "));
    }
    for section in &layout.sections {
        let lines = match section.kind {
            SectionKind::Application => application,
            SectionKind::Audio => audio,
        };
        for line in lines {
            let _ = write!(sdp, "{line}{CRLF}");
        }
    }
    sdp
}

/// `section` with its direction attribute set to `direction`: the audio section's own direction
/// lines are dropped and the one that holds is written (`sendrecv`, the default, as no line;
/// RFC 3264 §5.1). The effective direction of a description is the media-level attribute, else the
/// session-level one (`MediaInfo::direction`), which a section cut from a session does not carry.
#[must_use]
pub fn with_direction(section: &[String], direction: crate::sdp::MediaDirection) -> Vec<String> {
    let mut out: Vec<String> = section
        .iter()
        .filter(|line| {
            line.strip_prefix("a=")
                .and_then(crate::sdp::MediaDirection::parse)
                .is_none()
        })
        .cloned()
        .collect();
    if direction != crate::sdp::MediaDirection::SendRecv {
        out.push(format!("a={}", direction.token()));
    }
    out
}

/// The audio section that answers an `inactive` audio offer on a transport whose phone call has
/// ended (RFC 3264 §6.1: an inactive stream is answered inactive): the port, the mid and the
/// bundle membership are the ones the call had, the transport attributes are the association's
/// (taken from its `m=application` answer), one format of the offer is kept, and no media is
/// behind it.
#[must_use]
pub fn inactive_audio_section(
    offered_audio: &str,
    mid: Option<&str>,
    application: &[String],
) -> Option<Vec<String>> {
    let lines = split_lines(offered_audio);
    let (start, end) = locate_any_audio(&lines)?;
    let offered: Vec<&str> = lines[start].split_whitespace().collect();
    let (port, connection) = {
        let media_line = application.first()?;
        let port = media_line.split_whitespace().nth(1)?.to_string();
        let connection = application
            .iter()
            .find(|line| line.starts_with("c="))?
            .clone();
        (port, connection)
    };
    // One format: the first the offer lists, with its own rtpmap and fmtp lines (RFC 3264 §6.1).
    let format = *offered.get(3)?;
    let mut section = vec![
        format!("m=audio {port} {} {format}", offered.get(2)?),
        connection,
    ];
    section.extend(mid.map(|mid| format!("a=mid:{mid}")));
    section.extend(
        application
            .iter()
            .filter(|line| is_shared_transport_line(line))
            .cloned(),
    );
    section.extend(
        lines[start + 1..end]
            .iter()
            .filter(|line| {
                line.strip_prefix("a=rtpmap:")
                    .or_else(|| line.strip_prefix("a=fmtp:"))
                    .and_then(|rest| rest.split_whitespace().next())
                    .is_some_and(|number| number == format)
            })
            .map(|line| (*line).to_string()),
    );
    section.push("a=rtcp-mux".to_string());
    section.push("a=inactive".to_string());
    Some(section)
}

/// The audio section of a re-offer the engine declines (RFC 3264 §6): port 0, the formats the offer
/// listed, the mid the app gave it.
#[must_use]
pub fn declined_audio_section(offered_audio: &str) -> Option<Vec<String>> {
    let lines = split_lines(offered_audio);
    let (start, end) = locate_any_audio(&lines)?;
    let offered: Vec<&str> = lines[start].split_whitespace().collect();
    let formats = offered.get(3..)?.join(" ");
    let mut section = vec![format!("m=audio 0 {} {formats}", offered.get(2)?)];
    section.extend(mid_of(&lines, start, end).map(|mid| format!("a=mid:{mid}")));
    Some(section)
}

/// `audio`, a phone call's answer section, restated on the transport the `m=application` answer
/// now describes (RFC 8843 §7.3: the transport attributes are identical across a bundle): its port
/// and connection address, its ICE credentials and candidates, its fingerprint and `a=setup`.
#[must_use]
pub fn retransport_audio(audio: &[String], application: &[String]) -> Vec<String> {
    let mut section = Vec::with_capacity(audio.len() + 8);
    if let Some(media_line) = audio.first() {
        let fields: Vec<&str> = media_line.split_whitespace().collect();
        let port = application
            .first()
            .and_then(|line| line.split_whitespace().nth(1))
            .or_else(|| fields.get(1).copied())
            .unwrap_or("9");
        section.push(format!(
            "m=audio {port} {}",
            fields.get(2..).unwrap_or_default().join(" ")
        ));
    }
    section.extend(
        application
            .iter()
            .find(|line| line.starts_with("c="))
            .cloned(),
    );
    section.extend(
        audio
            .iter()
            .skip(1)
            .filter(|line| !line.starts_with("c=") && !is_shared_transport_line(line))
            .cloned(),
    );
    section.extend(
        application
            .iter()
            .filter(|line| is_shared_transport_line(line))
            .cloned(),
    );
    section
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A browser-shaped session offer: the data channel first (it came first in the session), then
    /// the audio a phone call added. Generated credentials, a generated fingerprint, RFC 5737.
    const OFFER: &str = concat!(
        "v=0\r\n",
        "o=- 4611731400430051337 3 IN IP4 127.0.0.1\r\n",
        "s=-\r\n",
        "t=0 0\r\n",
        "a=group:BUNDLE 0 1\r\n",
        "m=application 54321 UDP/DTLS/SCTP webrtc-datachannel\r\n",
        "c=IN IP4 198.51.100.7\r\n",
        "a=ice-ufrag:Vq7f\r\n",
        "a=ice-pwd:b3p9mKxw2TnYcQ8dLhJrZs4e\r\n",
        "a=fingerprint:sha-256 0A:1B:2C\r\n",
        "a=setup:actpass\r\n",
        "a=mid:0\r\n",
        "a=sctp-port:5000\r\n",
        "a=max-message-size:262144\r\n",
        "m=audio 9 UDP/TLS/RTP/SAVPF 111 0 8\r\n",
        "c=IN IP4 0.0.0.0\r\n",
        "a=bundle-only\r\n",
        "a=mid:1\r\n",
        "a=sendrecv\r\n",
        "a=rtcp-mux\r\n",
        "a=rtpmap:111 opus/48000/2\r\n",
        "a=fmtp:111 minptime=10;useinbandfec=1\r\n",
        "a=rtpmap:0 PCMU/8000\r\n",
        "a=rtpmap:8 PCMA/8000\r\n",
    );

    #[test]
    fn a_session_offer_is_cut_into_the_two_offers_its_sections_are_served_from() {
        let cut = split_session_offer(OFFER).expect("splits");
        assert_eq!(
            cut.layout,
            SessionLayout {
                sections: vec![
                    SessionSection {
                        kind: SectionKind::Application,
                        mid: Some("0".into()),
                        grouped: true,
                    },
                    SessionSection {
                        kind: SectionKind::Audio,
                        mid: Some("1".into()),
                        grouped: true,
                    },
                ],
            }
        );
        assert_eq!(
            cut.application_only,
            concat!(
                "v=0\r\n",
                "o=- 4611731400430051337 3 IN IP4 127.0.0.1\r\n",
                "s=-\r\n",
                "t=0 0\r\n",
                "a=group:BUNDLE 0\r\n",
                "m=application 54321 UDP/DTLS/SCTP webrtc-datachannel\r\n",
                "c=IN IP4 198.51.100.7\r\n",
                "a=ice-ufrag:Vq7f\r\n",
                "a=ice-pwd:b3p9mKxw2TnYcQ8dLhJrZs4e\r\n",
                "a=fingerprint:sha-256 0A:1B:2C\r\n",
                "a=setup:actpass\r\n",
                "a=mid:0\r\n",
                "a=sctp-port:5000\r\n",
                "a=max-message-size:262144\r\n",
            )
        );
        assert_eq!(
            cut.audio_only,
            concat!(
                "v=0\r\n",
                "o=- 4611731400430051337 3 IN IP4 127.0.0.1\r\n",
                "s=-\r\n",
                "t=0 0\r\n",
                "m=audio 54321 UDP/TLS/RTP/SAVPF 111 0 8\r\n",
                "c=IN IP4 198.51.100.7\r\n",
                "a=mid:1\r\n",
                "a=sendrecv\r\n",
                "a=rtcp-mux\r\n",
                "a=rtpmap:111 opus/48000/2\r\n",
                "a=fmtp:111 minptime=10;useinbandfec=1\r\n",
                "a=rtpmap:0 PCMU/8000\r\n",
                "a=rtpmap:8 PCMA/8000\r\n",
                "a=ice-ufrag:Vq7f\r\n",
                "a=ice-pwd:b3p9mKxw2TnYcQ8dLhJrZs4e\r\n",
                "a=fingerprint:sha-256 0A:1B:2C\r\n",
                "a=setup:actpass\r\n",
            )
        );
        assert!(!cut.audio_inactive);
    }

    #[test]
    fn an_inactive_audio_section_is_recognised() {
        let inactive = OFFER.replace("a=sendrecv", "a=inactive");
        assert!(
            split_session_offer(&inactive)
                .expect("splits")
                .audio_inactive
        );
    }

    #[test]
    fn a_session_that_is_not_one_channel_and_one_audio_section_is_refused() {
        assert!(split_session_offer("v=0\r\n").is_err());
        let audio_only = OFFER.replace(
            "m=application 54321 UDP/DTLS/SCTP webrtc-datachannel",
            "m=video 54321 UDP/TLS/RTP/SAVPF 96",
        );
        assert!(split_session_offer(&audio_only).is_err());
        let three = format!("{OFFER}m=video 9 UDP/TLS/RTP/SAVPF 96\r\n");
        assert!(split_session_offer(&three).is_err());
    }

    #[test]
    fn live_audio_outside_the_data_channels_bundle_group_is_refused() {
        let unbundled = OFFER.replace("a=group:BUNDLE 0 1\r\n", "");
        assert_eq!(split_session_offer(&unbundled), Err(SplitError::NotBundled));
        let two_groups = OFFER.replace(
            "a=group:BUNDLE 0 1\r\n",
            "a=group:BUNDLE 0\r\na=group:BUNDLE 1\r\n",
        );
        assert_eq!(
            split_session_offer(&two_groups),
            Err(SplitError::NotBundled)
        );
    }

    #[test]
    fn disabled_audio_is_cut_without_a_bundle_and_is_marked_disabled() {
        let disabled = OFFER
            .replace("m=audio 9 ", "m=audio 0 ")
            .replace("a=bundle-only\r\n", "")
            .replace("a=group:BUNDLE 0 1", "a=group:BUNDLE 0");
        let cut = split_session_offer(&disabled).expect("a disabled section needs no group");
        assert!(cut.audio_disabled);
        assert!(!cut.layout.sections[1].grouped);
        // Port 0 with bundle-only is a live section of the bundle (RFC 8843 §6).
        let live = OFFER.replace("m=audio 9 ", "m=audio 0 ");
        assert!(!split_session_offer(&live).expect("splits").audio_disabled);
    }

    #[test]
    fn the_session_answer_keeps_the_order_and_bundle_the_app_offered() {
        let cut = split_session_offer(OFFER).expect("splits");
        let application = vec![
            "m=application 40000 UDP/DTLS/SCTP webrtc-datachannel".to_string(),
            "c=IN IP4 192.0.2.10".to_string(),
            "a=mid:0".to_string(),
            "a=setup:passive".to_string(),
            "a=sctp-port:5000".to_string(),
        ];
        let audio_answer = concat!(
            "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nt=0 0\r\n",
            "m=audio 40000 UDP/TLS/RTP/SAVPF 0\r\n",
            "c=IN IP4 192.0.2.10\r\n",
            "a=setup:passive\r\n",
            "a=rtcp-mux\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
        );
        let (audio, lite) = answered_audio_section(audio_answer, Some("1")).expect("audio");
        assert!(!lite);
        let answer = session_answer(&SessionAnswer {
            session_id: 4_611_731_400_430_051_337,
            session_version: 4,
            advertised: "192.0.2.10".parse().expect("address"),
            layout: &cut.layout,
            application: &application,
            audio: &audio,
            lite: false,
        });
        assert_eq!(
            answer,
            concat!(
                "v=0\r\n",
                "o=- 4611731400430051337 4 IN IP4 192.0.2.10\r\n",
                "s=-\r\n",
                "t=0 0\r\n",
                "a=group:BUNDLE 0 1\r\n",
                "m=application 40000 UDP/DTLS/SCTP webrtc-datachannel\r\n",
                "c=IN IP4 192.0.2.10\r\n",
                "a=mid:0\r\n",
                "a=setup:passive\r\n",
                "a=sctp-port:5000\r\n",
                "m=audio 40000 UDP/TLS/RTP/SAVPF 0\r\n",
                "c=IN IP4 192.0.2.10\r\n",
                "a=mid:1\r\n",
                "a=setup:passive\r\n",
                "a=rtcp-mux\r\n",
                "a=rtpmap:0 PCMU/8000\r\n",
            )
        );
    }

    #[test]
    fn an_offer_with_the_audio_first_is_answered_audio_first() {
        let audio_first = concat!(
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n",
            "a=group:BUNDLE 0 1\r\n",
            "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\nc=IN IP4 198.51.100.7\r\na=mid:0\r\n",
            "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.7\r\n",
            "a=mid:1\r\na=sctp-port:5000\r\n",
        );
        let cut = split_session_offer(audio_first).expect("splits");
        assert_eq!(cut.layout.sections[0].kind, SectionKind::Audio);
        assert_eq!(cut.layout.sections[1].kind, SectionKind::Application);
    }

    #[test]
    fn a_restated_application_section_takes_the_setup_of_the_role_the_association_keeps() {
        let application = vec![
            "m=application 40000 UDP/DTLS/SCTP webrtc-datachannel".to_string(),
            "c=IN IP4 192.0.2.10".to_string(),
            "a=setup:actpass".to_string(),
            "a=mid:0".to_string(),
        ];
        // RFC 8842 §5.5: a subsequent offer on a kept association names the role, never actpass.
        assert_eq!(
            application_with_setup(&application, "passive"),
            vec![
                "m=application 40000 UDP/DTLS/SCTP webrtc-datachannel",
                "c=IN IP4 192.0.2.10",
                "a=setup:passive",
                "a=mid:0",
            ]
        );
    }

    #[test]
    fn a_fresh_audio_mid_is_the_smallest_number_the_session_does_not_use() {
        assert_eq!(fresh_audio_mid(Some("0")), "1");
        assert_eq!(fresh_audio_mid(Some("1")), "0");
        assert_eq!(fresh_audio_mid(Some("data")), "0");
        assert_eq!(fresh_audio_mid(None), "0");
    }

    #[test]
    fn an_offered_session_lists_the_sections_in_their_order_and_bundles_every_live_mid() {
        let layout = SessionLayout {
            sections: vec![
                SessionSection {
                    kind: SectionKind::Application,
                    mid: Some("0".into()),
                    grouped: true,
                },
                SessionSection {
                    kind: SectionKind::Audio,
                    mid: Some("1".into()),
                    grouped: true,
                },
            ],
        };
        let application = vec![
            "m=application 40000 UDP/DTLS/SCTP webrtc-datachannel".to_string(),
            "c=IN IP4 192.0.2.10".to_string(),
            "a=mid:0".to_string(),
            "a=setup:active".to_string(),
        ];
        let audio_offer = concat!(
            "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nt=0 0\r\na=ice-lite\r\n",
            "m=audio 40000 UDP/TLS/RTP/SAVPF 0 8\r\n",
            "c=IN IP4 192.0.2.10\r\n",
            "a=setup:active\r\n",
            "a=rtcp-mux\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
        );
        let (audio, lite) = answered_audio_section(audio_offer, Some("1")).expect("audio");
        assert!(lite);
        let offer = session_answer(&SessionAnswer {
            session_id: 7,
            session_version: 5,
            advertised: "192.0.2.10".parse().expect("address"),
            layout: &layout,
            application: &application,
            audio: &audio,
            lite,
        });
        assert_eq!(
            offer,
            concat!(
                "v=0\r\n",
                "o=- 7 5 IN IP4 192.0.2.10\r\n",
                "s=-\r\n",
                "t=0 0\r\n",
                "a=ice-lite\r\n",
                "a=group:BUNDLE 0 1\r\n",
                "m=application 40000 UDP/DTLS/SCTP webrtc-datachannel\r\n",
                "c=IN IP4 192.0.2.10\r\n",
                "a=mid:0\r\n",
                "a=setup:active\r\n",
                "m=audio 40000 UDP/TLS/RTP/SAVPF 0 8\r\n",
                "c=IN IP4 192.0.2.10\r\n",
                "a=mid:1\r\n",
                "a=setup:active\r\n",
                "a=rtcp-mux\r\n",
                "a=rtpmap:0 PCMU/8000\r\n",
            )
        );
    }

    #[test]
    fn an_answer_that_reorders_or_renames_the_offered_sections_does_not_match_the_layout() {
        let cut = split_session_offer(OFFER).expect("splits");
        assert!(cut.layout.same_sections_as(&cut.layout));
        let audio_first = concat!(
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n",
            "a=group:BUNDLE 0 1\r\n",
            "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\nc=IN IP4 198.51.100.7\r\na=mid:1\r\n",
            "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.7\r\n",
            "a=mid:0\r\na=sctp-port:5000\r\n",
        );
        let other = split_session_offer(audio_first).expect("splits");
        assert!(!cut.layout.same_sections_as(&other.layout));
        let renamed = OFFER
            .replace("a=mid:1", "a=mid:7")
            .replace("BUNDLE 0 1", "BUNDLE 0 7");
        let renamed = split_session_offer(&renamed).expect("splits");
        assert!(!cut.layout.same_sections_as(&renamed.layout));
    }

    #[test]
    fn a_sections_direction_is_set_to_the_one_that_holds() {
        use crate::sdp::MediaDirection;
        let section = vec![
            "m=audio 9 RTP/AVP 0".to_string(),
            "a=recvonly".to_string(),
            "a=rtpmap:0 PCMU/8000".to_string(),
        ];
        let with = |direction| with_direction(&section, direction);
        let rest = vec![
            "m=audio 9 RTP/AVP 0".to_string(),
            "a=rtpmap:0 PCMU/8000".to_string(),
        ];
        assert_eq!(with(MediaDirection::SendRecv), rest);
        for (direction, token) in [
            (MediaDirection::SendOnly, "a=sendonly"),
            (MediaDirection::RecvOnly, "a=recvonly"),
            (MediaDirection::Inactive, "a=inactive"),
        ] {
            let mut expected = rest.clone();
            expected.push(token.to_string());
            assert_eq!(with(direction), expected);
        }
    }

    #[test]
    fn an_inactive_offer_is_answered_inactive_on_the_associations_port_and_mid() {
        let offered = OFFER.replace("a=sendrecv", "a=inactive");
        let application = vec![
            "m=application 40000 UDP/DTLS/SCTP webrtc-datachannel".to_string(),
            "c=IN IP4 192.0.2.10".to_string(),
            "a=mid:0".to_string(),
            "a=ice-ufrag:eng1".to_string(),
            "a=setup:passive".to_string(),
        ];
        let section = inactive_audio_section(&offered, Some("1"), &application).expect("section");
        assert_eq!(
            section,
            vec![
                "m=audio 40000 UDP/TLS/RTP/SAVPF 111",
                "c=IN IP4 192.0.2.10",
                "a=mid:1",
                "a=ice-ufrag:eng1",
                "a=setup:passive",
                "a=rtpmap:111 opus/48000/2",
                "a=fmtp:111 minptime=10;useinbandfec=1",
                "a=rtcp-mux",
                "a=inactive",
            ]
        );
    }
}
