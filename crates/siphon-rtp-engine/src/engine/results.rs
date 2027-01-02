//! The success results a verb answers with.

use siphon_rtp_proto::CmdResult;

/// A success that carries the SDP the verb wrote, and the to-tag of the leg when it has one.
pub(super) fn ok_sdp(sdp: String, to_tag: Option<String>) -> CmdResult {
    CmdResult::Ok {
        sdp: Some(sdp),
        duration_ms: None,
        play_id: None,
        recording_id: None,
        to_tag,
        stats: None,
        streams: Vec::new(),
        video_declined: None,
        stream_id: None,
        fax_id: None,
        fax: None,
    }
}

/// A success that names the recording a `start_recording` began (matched by `recording_finished`).
pub(super) fn ok_recording(recording_id: String) -> CmdResult {
    CmdResult::Ok {
        sdp: None,
        duration_ms: None,
        play_id: None,
        recording_id: Some(recording_id),
        to_tag: None,
        stats: None,
        streams: Vec::new(),
        video_declined: None,
        stream_id: None,
        fax_id: None,
        fax: None,
    }
}

/// A success that names the SCTP stream a data channel was opened on.
pub(super) fn ok_stream(stream_id: u16) -> CmdResult {
    CmdResult::Ok {
        sdp: None,
        duration_ms: None,
        play_id: None,
        recording_id: None,
        to_tag: None,
        stats: None,
        streams: Vec::new(),
        video_declined: None,
        stream_id: Some(stream_id),
        fax_id: None,
        fax: None,
    }
}

/// A bare success (no SDP/stats) — the reply to control verbs like block/silence.
pub(super) fn ok_empty() -> CmdResult {
    CmdResult::Ok {
        sdp: None,
        duration_ms: None,
        play_id: None,
        recording_id: None,
        to_tag: None,
        stats: None,
        streams: Vec::new(),
        video_declined: None,
        stream_id: None,
        fax_id: None,
        fax: None,
    }
}
