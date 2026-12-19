//! The vocabulary of several WebSocket tees on one call ([`crate::Command::AttachWsTee`] with a
//! `stream_id`): the per-call bound and the rules a caller-chosen stream id must meet. Re-exported
//! from the crate root.

/// The most WebSocket tees one call can carry at once, the default tee (no `stream_id`) included.
///
/// Each tee holds a WebSocket, a transport task and a bounded frame queue, so the bound keeps one
/// call from being made to hold an unbounded number of them. An attach of a **new** stream id past
/// it is refused with the `ws-tee-limit` token; replacing a tee that exists never counts against it.
pub const MAX_WS_TEES_PER_CALL: usize = 4;

/// Longest [`crate::Command::AttachWsTee`] `stream_id` the engine accepts, in bytes.
pub const MAX_WS_TEE_STREAM_ID_LEN: usize = 64;

/// Why a tee `stream_id` is refused. Every variant's text starts with the `ws-tee-stream-id` token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WsTeeStreamIdError {
    /// The id is the empty string (leave the field out for the default tee).
    #[error("ws-tee-stream-id: must not be empty")]
    Empty,
    /// The id is longer than [`MAX_WS_TEE_STREAM_ID_LEN`] bytes.
    #[error("ws-tee-stream-id: longer than 64 bytes")]
    TooLong,
    /// The id holds a byte outside `[A-Za-z0-9._:-]`.
    #[error("ws-tee-stream-id: only A-Z a-z 0-9 . _ : - are allowed")]
    BadCharacter,
}

/// Check a tee `stream_id`: 1 to [`MAX_WS_TEE_STREAM_ID_LEN`] bytes of `[A-Za-z0-9._:-]`.
///
/// The id is echoed in the WebSocket `start` frame, in `ws_tee_started` / `ws_tee_ended`, and in
/// logs, so the set excludes whitespace, quotes, separators of a path or a URL and every control
/// byte.
pub fn validate_ws_tee_stream_id(stream_id: &str) -> Result<(), WsTeeStreamIdError> {
    if stream_id.is_empty() {
        return Err(WsTeeStreamIdError::Empty);
    }
    if stream_id.len() > MAX_WS_TEE_STREAM_ID_LEN {
        return Err(WsTeeStreamIdError::TooLong);
    }
    if !stream_id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
    {
        return Err(WsTeeStreamIdError::BadCharacter);
    }
    Ok(())
}
