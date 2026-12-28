//! Forward compatibility of the engine-emitted end reasons on the wire.
//!
//! `#[non_exhaustive]` only covers a Rust `match`. A consumer built against an older proto must also
//! *decode* an event carrying a reason a newer engine added, or the whole event is lost and the state
//! change it announces never reaches the controller. Every reason enum carried by an event therefore
//! decodes an unknown string to its `Unknown` variant.

use crate::{
    Event, MediaTimeoutReason, PlayEndReason, RecordingEndReason, WsBridgeEndReason,
    WsSplitEndReason, WsTeeEndReason, X3EndReason,
};

const FUTURE: &str = r#""a_reason_added_by_a_newer_engine""#;

#[test]
fn every_end_reason_decodes_a_reason_it_does_not_know() {
    assert_eq!(
        serde_json::from_str::<WsTeeEndReason>(FUTURE).expect("decodes"),
        WsTeeEndReason::Unknown
    );
    assert_eq!(
        serde_json::from_str::<WsBridgeEndReason>(FUTURE).expect("decodes"),
        WsBridgeEndReason::Unknown
    );
    assert_eq!(
        serde_json::from_str::<PlayEndReason>(FUTURE).expect("decodes"),
        PlayEndReason::Unknown
    );
    assert_eq!(
        serde_json::from_str::<MediaTimeoutReason>(FUTURE).expect("decodes"),
        MediaTimeoutReason::Unknown
    );
    assert_eq!(
        serde_json::from_str::<X3EndReason>(FUTURE).expect("decodes"),
        X3EndReason::Unknown
    );
    assert_eq!(
        serde_json::from_str::<RecordingEndReason>(FUTURE).expect("decodes"),
        RecordingEndReason::Unknown
    );
    assert_eq!(
        serde_json::from_str::<WsSplitEndReason>(FUTURE).expect("decodes"),
        WsSplitEndReason::Unknown
    );
}

#[test]
fn known_reasons_still_decode_as_themselves() {
    assert_eq!(
        serde_json::from_str::<WsSplitEndReason>(r#""restored""#).expect("decodes"),
        WsSplitEndReason::Restored
    );
    assert_eq!(
        serde_json::from_str::<MediaTimeoutReason>(r#""setup_timeout""#).expect("decodes"),
        MediaTimeoutReason::SetupTimeout
    );
}

/// The case that matters: the whole event survives, so a split that ended for a new reason still
/// reaches the controller as "ended", and the call it left isolated is still detached.
#[test]
fn a_split_end_with_a_newer_reason_still_arrives_as_an_end() {
    let frame = r#"{"event":"ws_split_ended","call_id":"c1","from_tag":"a","stream_id":"split-c1","reason":"a_reason_added_by_a_newer_engine"}"#;
    let Event::WsSplitEnded(ended) = serde_json::from_str(frame).expect("decodes") else {
        panic!("a ws_split_ended");
    };
    assert_eq!(ended.call_id, "c1");
    assert_eq!(ended.reason, WsSplitEndReason::Unknown);
}

/// `turn_tag` is additive: an older decoder, which has no such field, must still read the command
/// (serde ignores a field it does not know), and a newer one must read a command without it.
#[test]
fn an_offer_with_a_turn_tag_and_a_field_from_a_newer_engine_still_decodes() {
    use crate::Command;
    let frame = r#"{"command":"offer","call_id":"c1","from_tag":"a","sdp":"v=0\r\n","profile":{"turn_tag":"call-1","a_field_added_by_a_newer_engine":true}}"#;
    let Command::Offer { profile, .. } = serde_json::from_str(frame).expect("decodes") else {
        panic!("an offer");
    };
    assert_eq!(profile.turn_tag.as_deref(), Some("call-1"));
}

#[test]
fn an_answer_without_a_turn_tag_decodes_to_none_and_serializes_without_the_key() {
    use crate::Command;
    let frame =
        r#"{"command":"answer","call_id":"c1","from_tag":"a","to_tag":"b","sdp":"v=0\r\n"}"#;
    let command: Command = serde_json::from_str(frame).expect("decodes");
    let Command::Answer { profile, .. } = &command else {
        panic!("an answer");
    };
    assert_eq!(profile.turn_tag, None);
    let json = serde_json::to_string(&command).expect("serializes");
    assert!(!json.contains("turn_tag"), "{json}");
}

#[test]
fn a_turn_tag_survives_a_round_trip_on_the_wire() {
    use crate::{Command, ProfileFlags};
    let command = Command::Answer {
        call_id: "c1".into(),
        from_tag: "a".into(),
        to_tag: "b".into(),
        sdp: "v=0\r\n".into(),
        association: None,
        profile: ProfileFlags {
            turn_tag: Some("call-1".into()),
            ..Default::default()
        },
    };
    let json = serde_json::to_string(&command).expect("serializes");
    assert!(json.contains(r#""turn_tag":"call-1""#), "{json}");
    assert_eq!(
        serde_json::from_str::<Command>(&json).expect("decodes"),
        command
    );
}

/// A warrant whose target left in a `join_leg` ends with `target_left` on the wire, and an older
/// consumer still reads it as an end.
#[test]
fn x3_target_left_has_its_own_wire_name() {
    assert_eq!(
        serde_json::to_string(&X3EndReason::TargetLeft).expect("encodes"),
        "\"target_left\""
    );
    assert_eq!(
        serde_json::from_str::<X3EndReason>("\"target_left\"").expect("decodes"),
        X3EndReason::TargetLeft
    );
}
