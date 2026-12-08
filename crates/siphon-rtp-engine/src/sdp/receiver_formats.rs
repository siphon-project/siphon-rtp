//! Presenting an SDP in the payload-type numbers its receiver has already agreed.
//!
//! RFC 3264 §8.3.2: once a session has agreed a payload-type number for a format, later SDP in that
//! session keeps it. A bridge presents one party's SDP to the other, and the numbers in it are the
//! first party's, so a party that agreed `101 telephone-event` is told `96` because the other side
//! happens to use that. [`renumber_to_receiver`] puts the receiver's numbers back, on the first audio
//! `m=` line and the `a=rtpmap` / `a=fmtp` / `a=rtcp-fb` lines that name its formats.

use siphon_rtp_codec::factory::CodecSpec;
use siphon_rtp_proto::{validate_receiver_formats, AgreedFormat};

use super::{amr, audio_section, parse_rtpmap, SdpError, DEFAULT_PTIME_MS};

/// RFC 3551 §6 assigns the static payload types 0 to 34 (and reserves the range up to 95). A format
/// carried on one of them is named by its number, so it cannot move.
const LAST_STATIC_PAYLOAD_TYPE: u8 = 34;

/// An SDP presented in its receiver's numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Renumbered {
    /// The SDP, byte for byte the input when no number moved.
    pub sdp: String,
    /// Every format whose number moved, as `(number in the input, number presented)`, in `m=` order.
    /// Empty when nothing moved. This is the translation a relay applies to the packets of the two
    /// parties.
    pub changes: Vec<(u8, u8)>,
}

/// A format as an `a=rtpmap` (or the static table) names it: upper-cased encoding, clock rate and
/// channels, which is what makes two payload types the same format (RFC 4566 §6).
type FormatKey = (String, u32, u8);

/// Renumber the first audio `m=` line of `sdp` to the numbers `agreed` holds.
///
/// * A format the receiver agreed (same encoding without regard to case, clock rate and channels;
///   a telephone-event is therefore matched per clock rate) takes the receiver's number. One agreed
///   entry serves one format of the SDP, in `m=` order.
/// * A format the receiver never saw keeps its number when no agreed number claims it, else takes
///   the lowest free dynamic number (RFC 3551 §3, 96 to 127) that no agreed number and no other
///   format uses.
/// * A static number (0 to 34) never moves unless the receiver agreed that format on another number.
/// * Later audio sections, and every other media section, are left as they are.
///
/// An empty `agreed` returns the input unchanged.
///
/// # Errors
/// [`SdpError::ReceiverFormats`] when `agreed` is not a payload-type table, and
/// [`SdpError::NoFreePayloadType`] when a colliding format finds no dynamic number left.
pub fn renumber_to_receiver(sdp: &str, agreed: &[AgreedFormat]) -> Result<Renumbered, SdpError> {
    validate_receiver_formats(agreed)?;
    let unchanged = || Renumbered {
        sdp: sdp.to_string(),
        changes: Vec::new(),
    };
    if agreed.is_empty() {
        return Ok(unchanged());
    }
    let lines: Vec<&str> = sdp.split_inclusive('\n').collect();
    let Some(media_index) = lines
        .iter()
        .position(|line| is_audio_media_line(line.trim_end_matches(['\r', '\n'])))
    else {
        return Ok(unchanged());
    };
    let section = audio_section(&lines, media_index);
    let media_line = lines[media_index].trim_end_matches(['\r', '\n']);
    let mut fields = media_line.splitn(4, ' ');
    let (Some(media), Some(port), Some(protocol), Some(format_list)) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Ok(unchanged());
    };
    let formats: Vec<Option<u8>> = format_list
        .split(' ')
        .map(|token| token.parse::<u8>().ok())
        .collect();
    let rtpmaps: Vec<(u8, FormatKey)> = lines[section.clone()]
        .iter()
        .filter_map(|line| {
            let map = parse_rtpmap(line.trim_end_matches(['\r', '\n']).strip_prefix("a=")?)?;
            Some((
                map.payload_type,
                (
                    map.encoding_name.to_ascii_uppercase(),
                    map.clock_rate_hz,
                    map.channels,
                ),
            ))
        })
        .collect();
    let numbers: Vec<u8> = formats.iter().flatten().copied().collect();
    let targets = assign_numbers(&numbers, &rtpmaps, agreed)?;
    let changes: Vec<(u8, u8)> = numbers
        .iter()
        .zip(&targets)
        .filter(|(before, after)| before != after)
        .map(|(before, after)| (*before, *after))
        .collect();
    if changes.is_empty() {
        return Ok(unchanged());
    }
    let moved = |number: &str| -> Option<String> {
        let number = number.parse::<u8>().ok()?;
        let (_, after) = changes.iter().find(|(before, _)| *before == number)?;
        Some(after.to_string())
    };

    let mut rewritten = String::with_capacity(sdp.len() + 8);
    for (index, line) in lines.iter().enumerate() {
        let body = line.trim_end_matches(['\r', '\n']);
        let terminator = &line[body.len()..];
        if index == media_index {
            let presented: Vec<String> = format_list
                .split(' ')
                .map(|token| moved(token).unwrap_or_else(|| token.to_string()))
                .collect();
            rewritten.push_str(&format!(
                "{media} {port} {protocol} {}{terminator}",
                presented.join(" ")
            ));
            continue;
        }
        match section
            .contains(&index)
            .then(|| renumber_attribute(body, &moved))
            .flatten()
        {
            Some(renumbered) => {
                rewritten.push_str(&renumbered);
                rewritten.push_str(terminator);
            }
            None => rewritten.push_str(line),
        }
    }
    Ok(Renumbered {
        sdp: rewritten,
        changes,
    })
}

/// Whether `line` opens an audio media description (RFC 4566 §5.14).
fn is_audio_media_line(line: &str) -> bool {
    line.starts_with("m=audio ") || line == "m=audio"
}

/// `a=rtpmap`, `a=fmtp` or `a=rtcp-fb` for a number that moved, written for its new number. `None`
/// for any other line, and for an attribute whose number did not move (including `a=rtcp-fb:*`).
fn renumber_attribute(line: &str, moved: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let rest = line.strip_prefix("a=")?;
    let (name, value) = rest.split_once(':')?;
    if !matches!(name, "rtpmap" | "fmtp" | "rtcp-fb") {
        return None;
    }
    let (number, tail) = value.split_at(value.find(char::is_whitespace).unwrap_or(value.len()));
    let presented = moved(number)?;
    Some(format!("a={name}:{presented}{tail}"))
}

/// The number each of `numbers` is presented on, in the same order.
fn assign_numbers(
    numbers: &[u8],
    rtpmaps: &[(u8, FormatKey)],
    agreed: &[AgreedFormat],
) -> Result<Vec<u8>, SdpError> {
    let key_of = |number: u8| -> Option<FormatKey> {
        rtpmaps
            .iter()
            .find(|(mapped, _)| *mapped == number)
            .map(|(_, key)| key.clone())
            .or_else(|| {
                // RFC 3551 §6: a static number needs no `a=rtpmap`.
                CodecSpec::from_static_payload_type(number, DEFAULT_PTIME_MS).map(|spec| {
                    (
                        spec.encoding_name.to_ascii_uppercase(),
                        spec.clock_rate_hz,
                        spec.channels,
                    )
                })
            })
    };
    let agreed_key = |format: &AgreedFormat| -> FormatKey {
        (
            format.encoding.to_ascii_uppercase(),
            format.clock_rate,
            format.channels,
        )
    };

    // A format the receiver agreed takes its number; one agreed entry serves one format.
    let mut claimed = vec![false; agreed.len()];
    let mut targets: Vec<Option<u8>> = numbers
        .iter()
        .map(|number| {
            let key = key_of(*number)?;
            let (slot, format) = agreed
                .iter()
                .enumerate()
                .find(|(slot, format)| !claimed[*slot] && agreed_key(format) == key)?;
            claimed[slot] = true;
            Some(format.payload_type)
        })
        .collect();

    // The rest keep their number unless an agreed number is already on it.
    let agreed_numbers: Vec<u8> = agreed.iter().map(|format| format.payload_type).collect();
    let moves_off =
        |number: u8| number > LAST_STATIC_PAYLOAD_TYPE && agreed_numbers.contains(&number);
    let mut taken = agreed_numbers.clone();
    for (target, number) in targets.iter_mut().zip(numbers) {
        if target.is_none() && !moves_off(*number) {
            *target = Some(*number);
            if !taken.contains(number) {
                taken.push(*number);
            }
        }
    }
    for target in targets.iter_mut().filter(|target| target.is_none()) {
        // Shared with the codecs a policy adds to an offer: the lowest free dynamic number.
        let free = amr::free_dynamic_payload_type(&taken).ok_or(SdpError::NoFreePayloadType)?;
        taken.push(free);
        *target = Some(free);
    }
    Ok(targets
        .into_iter()
        .zip(numbers)
        .map(|(target, number)| target.unwrap_or(*number))
        .collect())
}

#[cfg(test)]
mod tests;
