//! The floor channel of a WebRTC data channel section, negotiated in SDP (RFC 8864): `a=dcmap` maps a
//! SCTP stream to a channel without the DATA_CHANNEL_OPEN of RFC 8832, and `a=dcsa` carries SDP
//! attributes for it (RFC 8864 §5.2.1: `a=dcsa:<stream-id> <attribute>`).
//!
//! 3GPP TS 24.380 §14 defines `mc_queueing`, `mc_priority` and the rest only as `a=fmtp:MCPTT` on an
//! `m=application <port> udp MCPTT` section, and a browser cannot send RTCP APP, so its floor control
//! runs on a data channel (see [`crate::floor_channel`]) whose section has nowhere to put them. The
//! convention here, siphon-rtp's own and not a 3GPP one:
//!
//! ```text
//! a=dcmap:<id> label="mcptt-floor";subprotocol="MCPTT";ordered=true
//! a=dcsa:<id> fmtp:MCPTT <profile.floor_fmtp>
//! ```
//!
//! The subprotocol `"MCPTT"` / `"MCVideo"` is an unregistered, local value (RFC 8864 §5.1.4 leaves the
//! `subprotocol` parameter to the application, §9.1 registers none); it equals the format token the
//! UDP floor section uses (TS 24.380 §14, TS 24.581 §4.3.3.1).
//!
//! The functions here only read an offer's `a=dcmap` lines and write the answer's (or the engine
//! offer's) pair; the data channel section module places them in the re-originated section.

use siphon_rtp_proto::ControlFormat;

use super::data_channel::{locate_data_channel, split_lines};

/// The `a=dcmap` of one stream (RFC 8864 §5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataChannelMap {
    /// The SCTP stream identifier the channel runs on (RFC 8864 §5.1: the `<stream-id>`).
    pub stream_id: u16,
    /// The channel label (RFC 8864 §5.1.1), absent when the mapping carries none.
    pub label: Option<String>,
    /// The subprotocol (RFC 8864 §5.1.2).
    pub subprotocol: Option<String>,
    /// `ordered` (RFC 8864 §5.1.3), `true` when absent.
    pub ordered: bool,
    /// `max-retr` or `max-time` is present (RFC 8864 §5.1.5, §5.1.6): the channel is not reliable.
    pub partially_reliable: bool,
}

/// What an offer's `a=dcmap` lines say about the floor channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FloorChannelOffer {
    /// No mapping carries the floor label (or the offer has no `a=dcmap` at all): the channel is
    /// opened by DCEP, as before.
    Absent,
    /// The offer maps the floor label with `max-retr` or `max-time`. Floor control needs an ordered
    /// reliable channel, so the mapping is not answered (RFC 8864 §6.5: left out of the answer, it
    /// is declined).
    Refused,
    /// A mapping the engine answers.
    Accepted(DataChannelMap),
}

/// Split an `a=dcmap` parameter list on `;`, not inside a quoted string (RFC 8864 §5.1: label and
/// subprotocol are quoted, and may hold a `;`).
fn split_parameters(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (index, character) in text.char_indices() {
        match character {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ';' if !quoted => {
                parts.push(&text[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    parts
}

/// The text of a quoted string value, its backslash escapes removed, or `None` when it is not one.
fn unquote(value: &str) -> Option<String> {
    let inner = value.strip_prefix('"')?.strip_suffix('"')?;
    let mut text = String::with_capacity(inner.len());
    let mut escaped = false;
    for character in inner.chars() {
        if escaped {
            text.push(character);
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else {
            text.push(character);
        }
    }
    (!escaped).then_some(text)
}

/// A quoted string with `"` and `\` escaped.
fn quote(value: &str) -> String {
    let mut text = String::with_capacity(value.len() + 2);
    text.push('"');
    for character in value.chars() {
        if matches!(character, '"' | '\\') {
            text.push('\\');
        }
        text.push(character);
    }
    text.push('"');
    text
}

/// One `a=dcmap` attribute value (after `a=dcmap:`): `<stream-id> [<parameters>]`.
fn parse_map(value: &str) -> Option<DataChannelMap> {
    let value = value.trim();
    let (identifier, parameters) = match value.split_once(char::is_whitespace) {
        Some((identifier, rest)) => (identifier, rest.trim()),
        None => (value, ""),
    };
    // RFC 8864 §5.1: a stream identifier is 0..=65534 (65535 is reserved by RFC 9260 §3.3.2.2... the
    // SCTP stack never uses it).
    let stream_id = identifier
        .parse::<u16>()
        .ok()
        .filter(|id| *id != u16::MAX)?;
    let mut map = DataChannelMap {
        stream_id,
        label: None,
        subprotocol: None,
        ordered: true,
        partially_reliable: false,
    };
    if parameters.is_empty() {
        return Some(map);
    }
    for parameter in split_parameters(parameters) {
        let (name, value) = parameter.trim().split_once('=').unwrap_or((parameter, ""));
        match name.trim() {
            "label" => map.label = unquote(value.trim()),
            "subprotocol" => map.subprotocol = unquote(value.trim()),
            "ordered" => map.ordered = !value.trim().eq_ignore_ascii_case("false"),
            "max-retr" | "max-time" => map.partially_reliable = true,
            _ => {}
        }
    }
    Some(map)
}

/// The `a=dcmap` lines of the first live data channel section of `sdp` (RFC 8864 §5.1), in order. A
/// line that does not parse is left out.
#[must_use]
pub fn parse_data_channel_maps(sdp: &str) -> Vec<DataChannelMap> {
    let lines = split_lines(sdp);
    let Some((start, end)) = locate_data_channel(&lines, false) else {
        return Vec::new();
    };
    lines[start + 1..end]
        .iter()
        .filter_map(|line| line.strip_prefix("a=dcmap:"))
        .filter_map(parse_map)
        .collect()
}

/// What `offer` says about a floor channel labelled `label`: the first `a=dcmap` with that label.
#[must_use]
pub fn offered_floor_channel(offer: &str, label: &str) -> FloorChannelOffer {
    match parse_data_channel_maps(offer)
        .into_iter()
        .find(|map| map.label.as_deref() == Some(label))
    {
        None => FloorChannelOffer::Absent,
        // RFC 8864 §5.1.5, §5.1.6: a floor channel is ordered and reliable (RFC 8831 §6.4).
        Some(map) if map.partially_reliable => FloorChannelOffer::Refused,
        Some(map) => FloorChannelOffer::Accepted(map),
    }
}

/// The stream id of the `a=dcmap` of `sdp` that carries `label`: what an offerer reads from the
/// answer to learn whether its mapping was accepted (RFC 8864 §6.5).
#[must_use]
pub fn floor_channel_stream(sdp: &str, label: &str) -> Option<u16> {
    match offered_floor_channel(sdp, label) {
        FloorChannelOffer::Accepted(map) => Some(map.stream_id),
        FloorChannelOffer::Absent | FloorChannelOffer::Refused => None,
    }
}

/// The format token the `a=dcsa` line carries for `map`: the mapping's subprotocol when it names an
/// accepted control format, else the first accepted one (`accepted` is the profile's
/// `transmission_control_formats`, MCPTT by default).
#[must_use]
pub fn floor_channel_format(map: &DataChannelMap, accepted: &[ControlFormat]) -> ControlFormat {
    map.subprotocol
        .as_deref()
        .and_then(ControlFormat::from_token)
        .filter(|format| accepted.contains(format))
        .or_else(|| accepted.first().copied())
        .unwrap_or(ControlFormat::Mcptt)
}

/// The floor channel a section carries: its mapping, and the `a=dcsa:<id> fmtp:` token and parameters.
#[derive(Debug, Clone, Copy)]
pub struct FloorChannelSdp<'a> {
    /// The `a=dcmap` to write. An answer echoes the offer's (RFC 8864 §6.4: same stream id, label,
    /// subprotocol and ordering).
    pub map: &'a DataChannelMap,
    /// `a=dcsa:<id> fmtp:<token> <parameters>` (RFC 8864 §5.2.1), the controller's `floor_fmtp`
    /// verbatim. `None`, or an empty parameter string, writes no `a=dcsa`.
    pub fmtp: Option<(ControlFormat, &'a str)>,
}

impl FloorChannelSdp<'_> {
    /// The lines of the section: `a=dcmap`, then the `a=dcsa` when there are parameters. The caller
    /// has validated the parameters ([`super::validate_floor_fmtp`]).
    pub(super) fn lines(&self) -> Vec<String> {
        let map = self.map;
        let mut parameters = Vec::new();
        if let Some(label) = &map.label {
            parameters.push(format!("label={}", quote(label)));
        }
        if let Some(subprotocol) = &map.subprotocol {
            parameters.push(format!("subprotocol={}", quote(subprotocol)));
        }
        parameters.push(format!("ordered={}", map.ordered));
        let mut lines = vec![format!(
            "a=dcmap:{} {}",
            map.stream_id,
            parameters.join(";")
        )];
        if let Some((format, fmtp)) = self.fmtp.filter(|(_, fmtp)| !fmtp.is_empty()) {
            lines.push(format!(
                "a=dcsa:{} fmtp:{} {fmtp}",
                map.stream_id,
                format.token()
            ));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client's offer with the floor channel mapped (the RFC 8864 §5 example shape).
    fn offer(extra: &str) -> String {
        format!(
            concat!(
                "v=0\r\n",
                "o=- 1 2 IN IP4 127.0.0.1\r\n",
                "s=-\r\n",
                "t=0 0\r\n",
                "a=group:BUNDLE 0 1\r\n",
                "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n",
                "c=IN IP4 0.0.0.0\r\n",
                "a=mid:0\r\n",
                "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
                "c=IN IP4 0.0.0.0\r\n",
                "a=mid:1\r\n",
                "a=setup:actpass\r\n",
                "a=sctp-port:5000\r\n",
                "a=max-message-size:262144\r\n",
                "{}",
            ),
            extra
        )
    }

    fn floor_map() -> DataChannelMap {
        DataChannelMap {
            stream_id: 0,
            label: Some("mcptt-floor".into()),
            subprotocol: Some("MCPTT".into()),
            ordered: true,
            partially_reliable: false,
        }
    }

    #[test]
    fn the_floor_mapping_is_read_with_its_stream_label_subprotocol_and_ordering() {
        let sdp = offer(concat!(
            "a=dcmap:0 label=\"mcptt-floor\";subprotocol=\"MCPTT\";ordered=true\r\n",
            "a=dcsa:0 fmtp:MCPTT mc_queueing;mc_priority=8;mc_implicit_request\r\n",
        ));
        assert_eq!(
            offered_floor_channel(&sdp, "mcptt-floor"),
            FloorChannelOffer::Accepted(floor_map())
        );
        assert_eq!(floor_channel_stream(&sdp, "mcptt-floor"), Some(0));
    }

    #[test]
    fn ordering_defaults_to_true_and_false_is_read() {
        let sdp =
            offer("a=dcmap:4 label=\"mcptt-floor\"\r\na=dcmap:6 label=\"x\";ordered=false\r\n");
        let maps = parse_data_channel_maps(&sdp);
        assert_eq!(maps.len(), 2);
        assert!(maps[0].ordered && maps[0].subprotocol.is_none());
        assert!(!maps[1].ordered);
    }

    #[test]
    fn a_semicolon_or_escaped_quote_inside_a_quoted_label_does_not_split_it() {
        let sdp = offer("a=dcmap:2 label=\"a;b\\\"c\";subprotocol=\"MCPTT\"\r\n");
        let maps = parse_data_channel_maps(&sdp);
        assert_eq!(maps[0].label.as_deref(), Some("a;b\"c"));
        assert_eq!(maps[0].subprotocol.as_deref(), Some("MCPTT"));
    }

    #[test]
    fn no_dcmap_and_a_dcmap_for_another_label_leave_the_floor_to_dcep() {
        assert_eq!(
            offered_floor_channel(&offer(""), "mcptt-floor"),
            FloorChannelOffer::Absent
        );
        let other = offer("a=dcmap:0 label=\"chat\"\r\n");
        assert_eq!(
            offered_floor_channel(&other, "mcptt-floor"),
            FloorChannelOffer::Absent
        );
    }

    #[test]
    fn a_floor_mapping_with_max_retr_or_max_time_is_refused() {
        for parameter in ["max-retr=3", "max-time=500"] {
            let sdp = offer(&format!(
                "a=dcmap:0 label=\"mcptt-floor\";subprotocol=\"MCPTT\";{parameter}\r\n"
            ));
            assert_eq!(
                offered_floor_channel(&sdp, "mcptt-floor"),
                FloorChannelOffer::Refused,
                "{parameter}"
            );
        }
    }

    #[test]
    fn a_malformed_dcmap_line_is_skipped() {
        let sdp = offer(concat!(
            "a=dcmap:x label=\"mcptt-floor\"\r\n",
            "a=dcmap:65535 label=\"mcptt-floor\"\r\n",
            "a=dcmap:8 label=mcptt-floor\r\n",
        ));
        let maps = parse_data_channel_maps(&sdp);
        // The unquoted label is read as no label: it is not the floor channel.
        assert_eq!(maps.len(), 1);
        assert_eq!(maps[0].label, None);
        assert_eq!(
            offered_floor_channel(&sdp, "mcptt-floor"),
            FloorChannelOffer::Absent
        );
    }

    #[test]
    fn a_dcmap_in_a_declined_section_is_not_read() {
        let sdp = offer("a=dcmap:0 label=\"mcptt-floor\"\r\n").replace(
            "m=application 9 UDP/DTLS/SCTP",
            "m=application 0 UDP/DTLS/SCTP",
        );
        assert!(parse_data_channel_maps(&sdp).is_empty());
    }

    #[test]
    fn the_answer_pair_is_written_in_the_rfc_8864_shape() {
        let map = floor_map();
        let floor = FloorChannelSdp {
            map: &map,
            fmtp: Some((ControlFormat::Mcptt, "mc_queueing;mc_priority=8")),
        };
        assert_eq!(
            floor.lines(),
            vec![
                "a=dcmap:0 label=\"mcptt-floor\";subprotocol=\"MCPTT\";ordered=true".to_string(),
                "a=dcsa:0 fmtp:MCPTT mc_queueing;mc_priority=8".to_string(),
            ]
        );
    }

    #[test]
    fn an_empty_or_absent_fmtp_writes_no_dcsa() {
        let map = floor_map();
        for fmtp in [None, Some((ControlFormat::Mcptt, ""))] {
            let lines = FloorChannelSdp { map: &map, fmtp }.lines();
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(lines[0].starts_with("a=dcmap:0 "));
        }
    }

    #[test]
    fn a_label_with_a_quote_or_backslash_is_escaped_and_reads_back() {
        let map = DataChannelMap {
            label: Some("a\"b\\c;d".into()),
            ..floor_map()
        };
        let line = FloorChannelSdp {
            map: &map,
            fmtp: None,
        }
        .lines()
        .remove(0);
        assert_eq!(
            parse_map(line.strip_prefix("a=dcmap:").expect("prefix")),
            Some(map)
        );
    }

    #[test]
    fn the_dcsa_token_follows_the_subprotocol_when_the_profile_accepts_it() {
        let video = DataChannelMap {
            subprotocol: Some("MCVideo".into()),
            ..floor_map()
        };
        assert_eq!(
            floor_channel_format(&video, &[ControlFormat::Mcvideo, ControlFormat::Mcptt]),
            ControlFormat::Mcvideo
        );
        // A subprotocol the profile does not accept, or an unknown one: the first accepted format.
        assert_eq!(
            floor_channel_format(&video, &[ControlFormat::Mcptt]),
            ControlFormat::Mcptt
        );
        let unknown = DataChannelMap {
            subprotocol: Some("other".into()),
            ..floor_map()
        };
        assert_eq!(
            floor_channel_format(&unknown, &[ControlFormat::Mcvideo]),
            ControlFormat::Mcvideo
        );
    }
}
