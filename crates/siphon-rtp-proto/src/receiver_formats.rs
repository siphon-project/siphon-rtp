//! The audio formats a party has already agreed in its own dialog, by its own payload-type numbers.
//!
//! RFC 3264 §8.3.2: once a session has agreed a payload-type number for a format, later SDP in that
//! session keeps the number. A bridge presents one party's SDP to the other, so left alone it hands
//! the receiver the *other* party's numbers. A controller names what the receiving party agreed in
//! [`ProfileFlags::receiver_formats`](crate::ProfileFlags::receiver_formats), and the engine presents
//! it those numbers.

use serde::{Deserialize, Serialize};

/// The most formats a [`ProfileFlags::receiver_formats`](crate::ProfileFlags::receiver_formats) list
/// may carry: one per payload-type number a dialog can use (RFC 3551 §3, 0 to 127).
pub const MAX_RECEIVER_FORMATS: usize = 128;

/// The highest RTP payload-type number (RFC 3550 §5.1: a 7-bit field).
const MAX_PAYLOAD_TYPE: u8 = 127;

/// One audio format the receiving party has agreed, and the payload-type number it carries it on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgreedFormat {
    /// The payload-type number the party uses for this format (0 to 127).
    pub payload_type: u8,
    /// The encoding name of its `a=rtpmap` (`PCMU`, `AMR-WB`, `telephone-event`), compared without
    /// regard to case (RFC 4566 §6).
    pub encoding: String,
    /// The RTP clock rate of the `a=rtpmap`. A `telephone-event` is matched per clock rate
    /// (RFC 4733 §2.1), so one party may agree it at 8000 and at 16000 on two numbers.
    pub clock_rate: u32,
    /// The channel count of the `a=rtpmap` (RFC 4566 §6: absent means 1).
    #[serde(default = "default_channels")]
    pub channels: u8,
}

fn default_channels() -> u8 {
    1
}

/// Why a [`ProfileFlags::receiver_formats`](crate::ProfileFlags::receiver_formats) list was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReceiverFormatsError {
    /// More than [`MAX_RECEIVER_FORMATS`] entries.
    #[error("receiver_formats lists {0} formats, at most {MAX_RECEIVER_FORMATS} are allowed")]
    TooMany(usize),
    /// A payload-type number above 127 (RFC 3550 §5.1).
    #[error("receiver_formats payload_type {0} is above 127")]
    PayloadTypeRange(u8),
    /// Two entries on one payload-type number: a dialog binds a number to one format.
    #[error("receiver_formats names payload_type {0} twice")]
    DuplicatePayloadType(u8),
    /// An entry with no encoding name, or with a clock rate or channel count of zero.
    #[error("receiver_formats payload_type {0} has an empty encoding, a zero clock_rate or zero channels")]
    Incomplete(u8),
}

/// Check a [`ProfileFlags::receiver_formats`](crate::ProfileFlags::receiver_formats) list before the
/// engine renumbers an SDP by it.
///
/// # Errors
/// [`ReceiverFormatsError`] naming the first entry that cannot be a dialog's format table.
pub fn validate_receiver_formats(formats: &[AgreedFormat]) -> Result<(), ReceiverFormatsError> {
    if formats.len() > MAX_RECEIVER_FORMATS {
        return Err(ReceiverFormatsError::TooMany(formats.len()));
    }
    let mut seen = [false; MAX_PAYLOAD_TYPE as usize + 1];
    for format in formats {
        if format.payload_type > MAX_PAYLOAD_TYPE {
            return Err(ReceiverFormatsError::PayloadTypeRange(format.payload_type));
        }
        if format.encoding.is_empty() || format.clock_rate == 0 || format.channels == 0 {
            return Err(ReceiverFormatsError::Incomplete(format.payload_type));
        }
        let slot = &mut seen[usize::from(format.payload_type)];
        if *slot {
            return Err(ReceiverFormatsError::DuplicatePayloadType(
                format.payload_type,
            ));
        }
        *slot = true;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn format(payload_type: u8, encoding: &str, clock_rate: u32) -> AgreedFormat {
        AgreedFormat {
            payload_type,
            encoding: encoding.into(),
            clock_rate,
            channels: 1,
        }
    }

    #[test]
    fn a_dialog_table_is_accepted() {
        let table = [
            format(0, "PCMU", 8000),
            format(101, "telephone-event", 8000),
            format(102, "telephone-event", 16000),
        ];
        assert_eq!(validate_receiver_formats(&table), Ok(()));
        assert_eq!(validate_receiver_formats(&[]), Ok(()));
    }

    #[test]
    fn a_number_above_127_is_refused() {
        assert_eq!(
            validate_receiver_formats(&[format(128, "PCMU", 8000)]),
            Err(ReceiverFormatsError::PayloadTypeRange(128))
        );
    }

    #[test]
    fn one_number_on_two_formats_is_refused() {
        assert_eq!(
            validate_receiver_formats(&[format(96, "AMR-WB", 16000), format(96, "AMR", 8000)]),
            Err(ReceiverFormatsError::DuplicatePayloadType(96))
        );
    }

    #[test]
    fn an_entry_without_a_name_or_rate_is_refused() {
        for entry in [
            format(96, "", 8000),
            format(96, "AMR", 0),
            AgreedFormat {
                channels: 0,
                ..format(96, "AMR", 8000)
            },
        ] {
            assert_eq!(
                validate_receiver_formats(&[entry]),
                Err(ReceiverFormatsError::Incomplete(96))
            );
        }
    }

    #[test]
    fn more_than_a_dialog_can_hold_is_refused() {
        let too_many: Vec<AgreedFormat> = (0..=MAX_RECEIVER_FORMATS)
            .map(|_| format(0, "PCMU", 8000))
            .collect();
        assert_eq!(
            validate_receiver_formats(&too_many),
            Err(ReceiverFormatsError::TooMany(MAX_RECEIVER_FORMATS + 1))
        );
    }

    #[test]
    fn channels_default_to_one_on_the_wire() {
        let parsed: AgreedFormat = serde_json::from_str(
            r#"{"payload_type":101,"encoding":"telephone-event","clock_rate":8000}"#,
        )
        .unwrap();
        assert_eq!(parsed, format(101, "telephone-event", 8000));
    }
}
