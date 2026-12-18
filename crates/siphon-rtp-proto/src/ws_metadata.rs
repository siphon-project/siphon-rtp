//! The per-attach `metadata` of [`Command::AttachWsBridge`](crate::Command::AttachWsBridge): an
//! opaque JSON object the engine hands to the bot, unread, as `metadata` in the `start` frame that
//! opens the bot's socket.
//!
//! The engine never interprets it. It is bounded because it is held for the life of the dial and
//! written to a socket the controller does not own.
//!
//! Nesting depth needs no bound of its own here: a frame is parsed by `serde_json`, which refuses
//! input nested more than 128 levels deep, so a value that reached the engine from the wire is
//! already shallow; and every level costs at least two serialized bytes, so [`MAX_WS_METADATA_BYTES`]
//! caps one built in process as well.

/// Longest `metadata` the engine accepts, as its compact JSON serialization, in bytes.
///
/// 4 KiB: room for a handful of reason codes and identifiers, well below the control frame limit
/// ([`MAX_FRAME_LEN`](crate::MAX_FRAME_LEN)) and small enough that the `start` frame stays one
/// ordinary WebSocket message.
pub const MAX_WS_METADATA_BYTES: usize = 4096;

/// Why a `metadata` value was refused. The [`Display`](std::fmt::Display) text starts with the
/// stable token a controller can match on.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WsMetadataError {
    /// `metadata` is present but is not a JSON object (an array, string, number or boolean).
    #[error("ws-metadata-not-an-object: metadata must be a JSON object")]
    NotAnObject,
    /// The compact serialization is longer than [`MAX_WS_METADATA_BYTES`].
    #[error(
        "ws-metadata-too-large: metadata is {length} bytes serialized, the limit is {maximum}"
    )]
    TooLarge { length: usize, maximum: usize },
}

/// Check a per-attach `metadata` value: a JSON object whose compact serialization is at most
/// [`MAX_WS_METADATA_BYTES`] bytes. Returns that serialized length.
///
/// The engine relays the object as parsed JSON, not byte for byte: key order and whitespace are
/// normalised on the way to the bot.
///
/// An absent field is `None` and never reaches this; a JSON `null` on the wire decodes to `None` too.
///
/// # Errors
/// [`WsMetadataError::NotAnObject`] for any other JSON type, [`WsMetadataError::TooLarge`] past the
/// bound.
pub fn validate_ws_metadata(metadata: &serde_json::Value) -> Result<usize, WsMetadataError> {
    if !metadata.is_object() {
        return Err(WsMetadataError::NotAnObject);
    }
    // Serializing a `Value` cannot fail (string keys only); a failure would be refused as too large
    // rather than waved through.
    let length = serde_json::to_string(metadata).map_or(usize::MAX, |text| text.len());
    if length > MAX_WS_METADATA_BYTES {
        return Err(WsMetadataError::TooLarge {
            length,
            maximum: MAX_WS_METADATA_BYTES,
        });
    }
    Ok(length)
}
