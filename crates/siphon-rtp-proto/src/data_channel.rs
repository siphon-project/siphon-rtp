//! The types and helpers of the general WebRTC data channel events and verbs
//! ([`crate::Event::DataChannelMessage`], [`crate::Command::SendDataChannel`]).

use serde::{Deserialize, Serialize};

use crate::base64;

/// Why a data channel closed ([`crate::Event::DataChannelClosed`]).
///
/// Deliberately **not** `#[non_exhaustive]`: a controller that treats a close it does not recognise
/// as a peer's choice would not retry a channel the engine shut for its own reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataChannelCloseReason {
    /// The peer reset the stream (RFC 8831 §6.7).
    Peer,
    /// The controller's event queue was full, so the engine closed the channel rather than drop a
    /// message silently.
    Overflow,
    /// The peer sent faster than the leg's message rate limit.
    Rate,
    /// The peer sent a message over the leg's size limit (RFC 8841 §5 `a=max-message-size`).
    TooLarge,
    /// The SCTP association failed, the DTLS association ended, or the leg went away.
    AssociationLost,
    /// The engine closed it at its own initiative.
    Local,
}

/// Which party of a phone call rides the data channel call's transport ([`Association::side`]).
///
/// The names are the call's own (`offer`'s `from_tag` party is near, the answerer far), so a
/// controller that already speaks them says which side of the phone call is the WebRTC app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssociationSide {
    /// The offerer's side: the app calls out.
    Near,
    /// The answerer's side: the app is rung.
    Far,
}

/// A phone call whose WebRTC side shares the transport of an existing data-only call
/// ([`crate::Command::Offer`] and [`crate::Command::Answer`] `association`).
///
/// The named call is the one `answer_local` or `offer_local` made for the app's data-only session
/// (RFC 8841): its ICE session and DTLS association carry the phone call's audio as a bundled
/// `m=audio` section added by re-offer (RFC 8843, RFC 5764 §4.2), while its data channels carry on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Association {
    /// The `call_id` of the data-only call.
    pub call_id: String,
    /// The `from_tag` the data-only call was made with.
    pub from_tag: String,
    /// The side of the phone call that is the app.
    pub side: AssociationSide,
}

/// The text a data channel message carries in the control protocol (RFC 8831 §8): UTF-8 as it is for
/// a string message, base64 (RFC 4648 §4) for a binary one. Invalid UTF-8 in a string message
/// becomes U+FFFD, as a browser reads it.
#[must_use]
pub fn encode_data_channel_payload(binary: bool, data: &[u8]) -> String {
    if binary {
        base64::encode(data)
    } else {
        String::from_utf8_lossy(data).into_owned()
    }
}

/// The octets a `payload` of [`crate::Command::SendDataChannel`] stands for: its UTF-8 bytes for a string
/// message, the decoded bytes for a binary one.
///
/// # Errors
/// A binary `payload` that is not strict base64 (RFC 4648 §4, padding required).
pub fn decode_data_channel_payload(binary: bool, payload: &str) -> Result<Vec<u8>, String> {
    if binary {
        base64::decode(payload).map_err(|error| error.to_string())
    } else {
        Ok(payload.as_bytes().to_vec())
    }
}
