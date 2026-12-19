//! **Per-call pcap capture into the engine's spool**: the controller decides which calls are
//! captured and what each file keeps; the engine decides where its files go and how long they stay.
//!
//! A capture is requested either on the offer ([`ProfileFlags::capture`](crate::ProfileFlags::capture)),
//! so the file holds the call from its first packet, or on a live call with
//! [`Command::StartCapture`](crate::Command::StartCapture). It ends with
//! [`Command::StopCapture`](crate::Command::StopCapture) or with the call, and in both cases the engine
//! closes the file, moves it from its `.part` name to its final one, and only then reports
//! [`Event::PcapFinalized`](crate::Event::PcapFinalized). A consumer that waits for that event never
//! reads a half-written file.
//!
//! [`CaptureRequest::name`] is the controller's key for the call, the same one it uses for its own
//! signalling capture, so the two files of one call can be found and merged by name. It becomes part
//! of a file name, so it is checked ([`validate_capture_name`]) before anything is opened.
//!
//! # One file per leg, or one for the call
//!
//! A capture covers either **one party's leg** or **the whole call** ([`CaptureCoverage`]). A leg
//! file holds that party's media in both directions (what the party sent the engine and what the
//! engine sent the party), so a B2BUA call, which is two SIP dialogs with two Call-IDs, is captured
//! as two files, each named for its own dialog. A proxied call is one dialog and is captured as one
//! file for the whole call.
//!
//! A [`ProfileFlags`](crate::ProfileFlags) belongs to the party that sends the command: on `offer`
//! it is the offering party's, on `answer` the answering party's. So a leg capture on the offer
//! names the caller's file, one on the answer names the callee's file, and neither needs a tag. On
//! `start_capture` and `stop_capture` the party is the one `from_tag` names. [`CaptureCoverage::Leg`]
//! is the default, so only a proxy has to say `"coverage":"call"`.
//!
//! On the wire the verbs are flat, like every other verb:
//!
//! ```json
//! {"command":"start_capture","call_id":"c1","from_tag":"a","name":"c1","payload":{"audio":"header_only"}}
//! ```
//!
//! A native siphon-rtp extension; the NG/bencode front-end does not carry it.

use serde::{Deserialize, Serialize};

/// Longest [`CaptureRequest::name`] accepted, in bytes. Leaves room under the 255-byte file-name
/// limit of common filesystems for the node id and the suffixes the engine appends.
pub const MAX_CAPTURE_NAME_LEN: usize = 128;

/// How much of a captured packet's payload is written.
///
/// Deliberately **exhaustive**: a mode this build does not know fails to decode, so the request is
/// refused. Decoding an unknown anonymisation mode into anything at all would risk writing audio the
/// controller asked to keep out of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapturePayload {
    /// The packet as received (after decryption on a secure call).
    Full,
    /// The packet up to the end of its RTP header (fixed header, CSRC list and header extension).
    /// The record keeps the packet's original length, so sequence, timestamp, loss, jitter and
    /// bitrate analysis still work; the content is not in the file.
    HeaderOnly,
}

/// What a capture keeps, per kind of media. Every kind is optional on the wire and defaults to the
/// value documented on its field, so a request that names only `audio` is complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturePayloadPolicy {
    /// Voice packets, comfort noise included. Default [`CapturePayload::HeaderOnly`].
    #[serde(default = "default_audio")]
    pub audio: CapturePayload,
    /// RFC 4733 telephone-event packets, told apart by the leg's negotiated telephone-event payload
    /// type. Default [`CapturePayload::Full`]: the digits are often what the capture is for. They can
    /// also be PINs and card numbers, which is the operator's call to make.
    #[serde(default = "default_full")]
    pub dtmf: CapturePayload,
    /// The RFC 4103 real-time text stream. Default [`CapturePayload::Full`].
    #[serde(default = "default_full")]
    pub text: CapturePayload,
}

fn default_audio() -> CapturePayload {
    CapturePayload::HeaderOnly
}

fn default_full() -> CapturePayload {
    CapturePayload::Full
}

impl Default for CapturePayloadPolicy {
    fn default() -> Self {
        Self {
            audio: default_audio(),
            dtmf: default_full(),
            text: default_full(),
        }
    }
}

/// Which media a capture file holds.
///
/// Deliberately **exhaustive**, like [`CapturePayload`]: a coverage this build does not know fails to
/// decode and the request is refused, rather than capturing more or less than the controller asked.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureCoverage {
    /// One party's leg: what that party sent the engine and what the engine sent that party. The
    /// party is the one whose command carries the request (the offerer on `offer`, the answerer on
    /// `answer`), or the one `from_tag` names on `start_capture`.
    #[default]
    Leg,
    /// The whole call, both parties, in one file (a proxied call, one dialog).
    Call,
}

impl CaptureCoverage {
    fn is_leg(&self) -> bool {
        *self == Self::Leg
    }
}

/// A capture request: carried by [`ProfileFlags::capture`](crate::ProfileFlags::capture) and, with
/// the call it names, by [`CaptureStart`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureRequest {
    /// The controller's key for the call, used in the file name. Must pass [`validate_capture_name`].
    pub name: String,
    /// What the file keeps. Absent ⇒ [`CapturePayloadPolicy::default`].
    #[serde(default, skip_serializing_if = "is_default_policy")]
    pub payload: CapturePayloadPolicy,
    /// One party's leg (default) or the whole call.
    #[serde(default, skip_serializing_if = "CaptureCoverage::is_leg")]
    pub coverage: CaptureCoverage,
}

fn is_default_policy(policy: &CapturePayloadPolicy) -> bool {
    *policy == CapturePayloadPolicy::default()
}

/// [`Command::StartCapture`](crate::Command::StartCapture): begin capturing a live call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureStart {
    pub call_id: String,
    pub from_tag: String,
    #[serde(flatten)]
    pub capture: CaptureRequest,
}

/// [`Command::StopCapture`](crate::Command::StopCapture): end a capture and finalise its file.
/// Idempotent: a call with no capture is not an error.
///
/// With the default [`CaptureCoverage::Leg`] it ends the capture that covers the party `from_tag`
/// names: that party's leg file, or the whole-call file, which covers both parties. With
/// [`CaptureCoverage::Call`] it ends every capture on the call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureStop {
    pub call_id: String,
    pub from_tag: String,
    #[serde(default, skip_serializing_if = "CaptureCoverage::is_leg")]
    pub coverage: CaptureCoverage,
}

/// [`Event::PcapFinalized`](crate::Event::PcapFinalized): a capture file is closed and has its final
/// name. Emitted exactly once per capture that opened a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcapFinalized {
    pub call_id: String,
    /// The party the file is for: the tag of its leg, or, for a whole-call file, the tag the capture
    /// was started with.
    pub from_tag: String,
    /// What the file holds. Absent ⇒ [`CaptureCoverage::Leg`], the party `from_tag`.
    #[serde(default, skip_serializing_if = "CaptureCoverage::is_leg")]
    pub coverage: CaptureCoverage,
    /// The [`CaptureRequest::name`] the capture was started with.
    pub name: String,
    /// The finished file, as the engine's host sees it.
    pub path: String,
    /// Packets written.
    pub packets: u64,
    /// Packets dropped because the writer fell behind. Non-zero means the file has gaps.
    pub dropped: u64,
    pub reason: CaptureEndReason,
}

/// Why a capture ended.
///
/// `#[non_exhaustive]`: engine-emitted and informational; a reason a consumer has not heard of still
/// means "the file is finished".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CaptureEndReason {
    /// The controller stopped it.
    Stopped,
    /// The call was deleted, so the capture went with it.
    CallDeleted,
    /// Writing failed (disk full, permissions). The file holds what was written before the failure.
    WriteError,
    /// A reason this build does not know: what a newer engine's reason decodes to here, so the event
    /// still arrives and still means "the file is finished". This engine never sends it.
    #[serde(other)]
    Unknown,
}

/// Why a [`CaptureRequest::name`] is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CaptureNameError {
    #[error("capture name is empty")]
    Empty,
    #[error("capture name is {len} bytes, longer than {MAX_CAPTURE_NAME_LEN}")]
    TooLong { len: usize },
    #[error("capture name may only hold ASCII letters, digits, '-', '_' and '.', and may not start with '.'")]
    Character,
}

/// Check a capture name before it becomes part of a file name: 1 to [`MAX_CAPTURE_NAME_LEN`] bytes
/// of ASCII letters, digits, `-`, `_` and `.`, not starting with `.`. No separators, so a name can
/// never leave the spool directory, and no leading dot, so it can never be `..` or a hidden file.
pub fn validate_capture_name(name: &str) -> Result<(), CaptureNameError> {
    if name.is_empty() {
        return Err(CaptureNameError::Empty);
    }
    if name.len() > MAX_CAPTURE_NAME_LEN {
        return Err(CaptureNameError::TooLong { len: name.len() });
    }
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.');
    if name.starts_with('.') || !name.bytes().all(allowed) {
        return Err(CaptureNameError::Character);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Command, Event, ProfileFlags};

    #[test]
    fn names_that_are_safe_file_name_parts_pass() {
        for name in [
            "c1",
            "a84b4c76e66710",
            "call-1_2.x",
            "9",
            &"a".repeat(MAX_CAPTURE_NAME_LEN),
        ] {
            assert_eq!(validate_capture_name(name), Ok(()), "{name}");
        }
    }

    #[test]
    fn names_that_could_leave_the_spool_or_hide_are_refused() {
        assert_eq!(validate_capture_name(""), Err(CaptureNameError::Empty));
        for name in [
            "..", ".hidden", "a/b", "a\\b", "../x", "a b", "a@b", "a\0b", "é",
        ] {
            assert_eq!(
                validate_capture_name(name),
                Err(CaptureNameError::Character),
                "{name:?}"
            );
        }
        let long = "a".repeat(MAX_CAPTURE_NAME_LEN + 1);
        assert_eq!(
            validate_capture_name(&long),
            Err(CaptureNameError::TooLong {
                len: MAX_CAPTURE_NAME_LEN + 1
            })
        );
    }

    #[test]
    fn the_default_policy_anonymises_audio_and_keeps_dtmf_and_text() {
        let policy = CapturePayloadPolicy::default();
        assert_eq!(policy.audio, CapturePayload::HeaderOnly);
        assert_eq!(policy.dtmf, CapturePayload::Full);
        assert_eq!(policy.text, CapturePayload::Full);
        let parsed: CapturePayloadPolicy = serde_json::from_str("{}").expect("parses");
        assert_eq!(parsed, policy, "an empty policy on the wire is the default");
    }

    #[test]
    fn a_policy_naming_one_kind_keeps_the_defaults_for_the_rest() {
        let parsed: CapturePayloadPolicy =
            serde_json::from_str(r#"{"audio":"full"}"#).expect("parses");
        assert_eq!(parsed.audio, CapturePayload::Full);
        assert_eq!(parsed.dtmf, CapturePayload::Full);
        assert_eq!(parsed.text, CapturePayload::Full);
        let parsed: CapturePayloadPolicy =
            serde_json::from_str(r#"{"dtmf":"header_only"}"#).expect("parses");
        assert_eq!(parsed.audio, CapturePayload::HeaderOnly);
        assert_eq!(parsed.dtmf, CapturePayload::HeaderOnly);
    }

    #[test]
    fn an_unknown_payload_mode_is_refused_not_guessed() {
        let error = serde_json::from_str::<CapturePayloadPolicy>(r#"{"audio":"scrambled"}"#);
        assert!(
            error.is_err(),
            "an unknown mode must not decode to any mode"
        );
    }

    #[test]
    fn the_verbs_and_event_are_flat_frames_on_the_wire() {
        let start = r#"{"command":"start_capture","call_id":"c1","from_tag":"a","name":"c1","payload":{"audio":"full","dtmf":"full","text":"header_only"}}"#;
        let Command::StartCapture(parsed) = serde_json::from_str(start).expect("parses") else {
            panic!("a start_capture");
        };
        assert_eq!(parsed.call_id, "c1");
        assert_eq!(parsed.capture.name, "c1");
        assert_eq!(parsed.capture.payload.audio, CapturePayload::Full);
        assert_eq!(parsed.capture.payload.text, CapturePayload::HeaderOnly);
        let again = Command::StartCapture(parsed);
        assert_eq!(serde_json::to_string(&again).expect("serialises"), start);

        let minimal = r#"{"command":"start_capture","call_id":"c1","from_tag":"a","name":"c1"}"#;
        let parsed: Command = serde_json::from_str(minimal).expect("parses");
        assert_eq!(
            serde_json::to_string(&parsed).expect("serialises"),
            minimal,
            "a default policy stays off the wire"
        );

        let stop = r#"{"command":"stop_capture","call_id":"c1","from_tag":"a"}"#;
        let parsed: Command = serde_json::from_str(stop).expect("parses");
        assert_eq!(serde_json::to_string(&parsed).expect("serialises"), stop);

        let finalized = Event::PcapFinalized(PcapFinalized {
            call_id: "c1".into(),
            from_tag: "a".into(),
            coverage: CaptureCoverage::Leg,
            name: "c1".into(),
            path: "/spool/2026-12-18/09/c1.node-1.media.pcap".into(),
            packets: 1500,
            dropped: 2,
            reason: CaptureEndReason::CallDeleted,
        });
        let text = serde_json::to_string(&finalized).expect("serialises");
        assert_eq!(
            text,
            r#"{"event":"pcap_finalized","call_id":"c1","from_tag":"a","name":"c1","path":"/spool/2026-12-18/09/c1.node-1.media.pcap","packets":1500,"dropped":2,"reason":"call_deleted"}"#
        );
        assert_eq!(
            serde_json::from_str::<Event>(&text).expect("parses"),
            finalized
        );
    }

    #[test]
    fn a_scope_reaches_the_call_id_of_a_capture_frame() {
        let mut command = Command::StopCapture(CaptureStop {
            call_id: "c1".into(),
            from_tag: "a".into(),
            coverage: CaptureCoverage::Leg,
        });
        assert_eq!(
            command.call_id_mut().map(|id| id.clone()),
            Some("c1".into())
        );
        let mut event = Event::PcapFinalized(PcapFinalized {
            call_id: "c1".into(),
            from_tag: "a".into(),
            coverage: CaptureCoverage::Leg,
            name: "c1".into(),
            path: "p".into(),
            packets: 0,
            dropped: 0,
            reason: CaptureEndReason::Stopped,
        });
        assert_eq!(event.call_id_mut().map(|id| id.clone()), Some("c1".into()));
    }

    #[test]
    fn coverage_defaults_to_one_leg_and_a_call_wide_one_is_spelled_out() {
        let leg =
            r#"{"command":"start_capture","call_id":"c1","from_tag":"a","name":"caller-leg"}"#;
        let Command::StartCapture(parsed) = serde_json::from_str(leg).expect("parses") else {
            panic!("a start_capture");
        };
        assert_eq!(parsed.capture.coverage, CaptureCoverage::Leg);
        assert_eq!(
            serde_json::to_string(&Command::StartCapture(parsed)).expect("serialises"),
            leg,
            "the default coverage stays off the wire"
        );

        let call = r#"{"command":"start_capture","call_id":"c1","from_tag":"a","name":"c1","coverage":"call"}"#;
        let Command::StartCapture(parsed) = serde_json::from_str(call).expect("parses") else {
            panic!("a start_capture");
        };
        assert_eq!(parsed.capture.coverage, CaptureCoverage::Call);
        assert_eq!(
            serde_json::to_string(&Command::StartCapture(parsed)).expect("serialises"),
            call
        );

        let stop = r#"{"command":"stop_capture","call_id":"c1","from_tag":"a","coverage":"call"}"#;
        let Command::StopCapture(parsed) = serde_json::from_str(stop).expect("parses") else {
            panic!("a stop_capture");
        };
        assert_eq!(parsed.coverage, CaptureCoverage::Call);
        assert_eq!(
            serde_json::to_string(&Command::StopCapture(parsed)).expect("serialises"),
            stop
        );
    }

    #[test]
    fn an_unknown_coverage_is_refused_not_guessed() {
        for text in [
            r#"{"name":"c1","coverage":"everything"}"#,
            r#"{"name":"c1","coverage":""}"#,
        ] {
            assert!(
                serde_json::from_str::<CaptureRequest>(text).is_err(),
                "{text}"
            );
        }
    }

    #[test]
    fn each_leg_of_a_b2bua_call_is_named_on_its_own_command() {
        let flags = |name: &str| ProfileFlags {
            capture: Some(CaptureRequest {
                name: name.into(),
                payload: CapturePayloadPolicy::default(),
                coverage: CaptureCoverage::Leg,
            }),
            ..ProfileFlags::default()
        };
        let offer = serde_json::to_string(&flags("caller-dialog")).expect("serialises");
        let answer = serde_json::to_string(&flags("callee-dialog")).expect("serialises");
        assert!(
            offer.contains(r#""capture":{"name":"caller-dialog"}"#),
            "{offer}"
        );
        assert!(
            answer.contains(r#""capture":{"name":"callee-dialog"}"#),
            "{answer}"
        );
    }

    #[test]
    fn a_whole_call_file_reports_its_coverage_and_a_leg_file_does_not() {
        let call = Event::PcapFinalized(PcapFinalized {
            call_id: "c1".into(),
            from_tag: "a".into(),
            coverage: CaptureCoverage::Call,
            name: "c1".into(),
            path: "p".into(),
            packets: 1,
            dropped: 0,
            reason: CaptureEndReason::Stopped,
        });
        let text = serde_json::to_string(&call).expect("serialises");
        assert_eq!(
            text,
            r#"{"event":"pcap_finalized","call_id":"c1","from_tag":"a","coverage":"call","name":"c1","path":"p","packets":1,"dropped":0,"reason":"stopped"}"#
        );
        assert_eq!(serde_json::from_str::<Event>(&text).expect("parses"), call);
        let older = r#"{"event":"pcap_finalized","call_id":"c1","from_tag":"b","name":"x","path":"p","packets":1,"dropped":0,"reason":"stopped"}"#;
        let Event::PcapFinalized(parsed) = serde_json::from_str(older).expect("parses") else {
            panic!("a pcap_finalized");
        };
        assert_eq!(parsed.coverage, CaptureCoverage::Leg);
    }

    #[test]
    fn a_future_end_reason_still_decodes_as_a_finished_file() {
        let parsed: CaptureEndReason = serde_json::from_str(r#""rotated""#).expect("decodes");
        assert_eq!(parsed, CaptureEndReason::Unknown);
    }

    #[test]
    fn the_offer_flag_is_absent_unless_set_and_carries_the_request() {
        let none = ProfileFlags::default();
        let text = serde_json::to_string(&none).expect("serialises");
        assert!(!text.contains("capture"), "{text}");

        let flags = ProfileFlags {
            capture: Some(CaptureRequest {
                name: "c1".into(),
                payload: CapturePayloadPolicy::default(),
                coverage: CaptureCoverage::Leg,
            }),
            ..ProfileFlags::default()
        };
        let text = serde_json::to_string(&flags).expect("serialises");
        assert!(text.contains(r#""capture":{"name":"c1"}"#), "{text}");
        let parsed: ProfileFlags = serde_json::from_str(&text).expect("parses");
        assert_eq!(parsed.capture, flags.capture);
    }
}
