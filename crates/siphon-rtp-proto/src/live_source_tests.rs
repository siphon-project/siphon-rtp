//! Wire vectors for adding a source call to a running recording and taking it out again
//! ([`Command::AddRecordingSource`], [`Command::RemoveRecordingSource`],
//! [`Event::RecordingSourceRemoved`]). Byte-exact, so the controller side can pin the same strings.

use crate::*;

#[test]
fn add_recording_source_names_the_source_and_where_each_direction_goes() {
    let wire = concat!(
        r#"{"command":"add_recording_source","call_id":"c1","from_tag":"t1","recording_id":"rec-4","#,
        r#""source":{"call_id":"c2","from_tag":"t2"},"ingress":"right","egress":"left","label":"consult"}"#
    );
    let command: Command = serde_json::from_str(wire).expect("deserialize");
    assert_eq!(
        command,
        Command::AddRecordingSource {
            call_id: "c1".into(),
            from_tag: "t1".into(),
            recording_id: "rec-4".into(),
            source: RecordingSource {
                call_id: "c2".into(),
                from_tag: "t2".into(),
            },
            ingress: RecordingInput::Right,
            egress: RecordingInput::Left,
            owner_egress: RecordingOwnerEgress::Record,
            label: Some("consult".into()),
        }
    );
    assert_eq!(serde_json::to_string(&command).expect("serialize"), wire);
}

#[test]
fn an_add_without_a_direction_or_label_feeds_nothing_on_that_side() {
    // An absent direction is `none`: the controller names what it wants recorded, nothing is
    // added behind its back. The engine refuses an add with both sides `none`.
    let wire = concat!(
        r#"{"command":"add_recording_source","call_id":"c1","from_tag":"t1","recording_id":"rec-4","#,
        r#""source":{"call_id":"c2","from_tag":"t2"},"ingress":"left"}"#
    );
    let command: Command = serde_json::from_str(wire).expect("deserialize");
    let Command::AddRecordingSource {
        ingress,
        egress,
        owner_egress,
        label,
        ..
    } = &command
    else {
        panic!("not an add_recording_source: {command:?}");
    };
    assert_eq!(*ingress, RecordingInput::Left);
    assert_eq!(*egress, RecordingInput::None);
    // Absent keeps what the owning call plays to its party in the recording, as before the add.
    assert_eq!(*owner_egress, RecordingOwnerEgress::Record);
    assert_eq!(*label, None);
    assert_eq!(serde_json::to_string(&command).expect("serialize"), wire);
}

#[test]
fn an_add_can_mute_what_the_owning_call_plays_to_its_party() {
    // A warm transfer's consult replaces the hold audio in the recording: the caller still hears
    // the ringback, the file carries the consult instead of the two summed.
    let wire = concat!(
        r#"{"command":"add_recording_source","call_id":"c1","from_tag":"t1","recording_id":"rec-4","#,
        r#""source":{"call_id":"c2","from_tag":"t2"},"ingress":"right","egress":"right","#,
        r#""owner_egress":"mute"}"#
    );
    let command: Command = serde_json::from_str(wire).expect("deserialize");
    let Command::AddRecordingSource { owner_egress, .. } = &command else {
        panic!("not an add_recording_source: {command:?}");
    };
    assert_eq!(*owner_egress, RecordingOwnerEgress::Mute);
    assert_eq!(serde_json::to_string(&command).expect("serialize"), wire);
    assert!(serde_json::from_str::<RecordingOwnerEgress>(r#""quiet""#).is_err());
}

#[test]
fn an_unknown_channel_for_a_source_is_refused_not_defaulted() {
    // Exhaustive for the same reason as `RecordingFormat`: audio summed into a channel the
    // controller did not ask for is a ruined recording nobody notices until playback.
    let wire = concat!(
        r#"{"command":"add_recording_source","call_id":"c1","from_tag":"t1","recording_id":"rec-4","#,
        r#""source":{"call_id":"c2","from_tag":"t2"},"ingress":"centre"}"#
    );
    assert!(serde_json::from_str::<Command>(wire).is_err());
}

#[test]
fn remove_recording_source_names_the_recording_and_the_source() {
    let wire = concat!(
        r#"{"command":"remove_recording_source","call_id":"c1","from_tag":"t1","recording_id":"rec-4","#,
        r#""source":{"call_id":"c2","from_tag":"t2"}}"#
    );
    let command: Command = serde_json::from_str(wire).expect("deserialize");
    assert_eq!(
        command,
        Command::RemoveRecordingSource {
            call_id: "c1".into(),
            from_tag: "t1".into(),
            recording_id: "rec-4".into(),
            source: RecordingSource {
                call_id: "c2".into(),
                from_tag: "t2".into(),
            },
        }
    );
    assert_eq!(serde_json::to_string(&command).expect("serialize"), wire);
}

#[test]
fn recording_source_removed_carries_the_label_and_why() {
    let wire = concat!(
        r#"{"event":"recording_source_removed","call_id":"c1","from_tag":"t1","recording_id":"rec-4","#,
        r#""source":{"call_id":"c2","from_tag":"t2"},"label":"consult","reason":"source_ended"}"#
    );
    let event: Event = serde_json::from_str(wire).expect("deserialize");
    assert_eq!(
        event,
        Event::RecordingSourceRemoved {
            call_id: "c1".into(),
            from_tag: "t1".into(),
            recording_id: "rec-4".into(),
            source: RecordingSource {
                call_id: "c2".into(),
                from_tag: "t2".into(),
            },
            label: Some("consult".into()),
            reason: RecordingSourceRemovedReason::SourceEnded,
        }
    );
    assert_eq!(serde_json::to_string(&event).expect("serialize"), wire);
}

#[test]
fn every_removal_reason_has_its_wire_name_and_a_newer_one_decodes_to_unknown() {
    for (reason, name) in [
        (RecordingSourceRemovedReason::Requested, "requested"),
        (RecordingSourceRemovedReason::SourceEnded, "source_ended"),
        (
            RecordingSourceRemovedReason::SourceReleased,
            "source_released",
        ),
    ] {
        assert_eq!(
            serde_json::to_value(reason).expect("serialize"),
            serde_json::json!(name)
        );
        let back: RecordingSourceRemovedReason =
            serde_json::from_value(serde_json::json!(name)).expect("deserialize");
        assert_eq!(back, reason);
    }
    let later: RecordingSourceRemovedReason =
        serde_json::from_value(serde_json::json!("moved_to_mars")).expect("deserialize");
    assert_eq!(later, RecordingSourceRemovedReason::Unknown);
}

#[test]
fn both_commands_and_the_event_are_addressed_to_the_recordings_call() {
    // The scope rewrite (a leg's per-call scope) must move the call the recording runs on, and
    // leave the source alone: the source is a second call with a scope of its own.
    let mut command = Command::AddRecordingSource {
        call_id: "c1".into(),
        from_tag: "t1".into(),
        recording_id: "rec-4".into(),
        source: RecordingSource {
            call_id: "c2".into(),
            from_tag: "t2".into(),
        },
        ingress: RecordingInput::Left,
        egress: RecordingInput::None,
        owner_egress: RecordingOwnerEgress::Record,
        label: None,
    };
    assert_eq!(command.call_id_mut().map(|id| id.as_str()), Some("c1"));
    let mut remove = Command::RemoveRecordingSource {
        call_id: "c1".into(),
        from_tag: "t1".into(),
        recording_id: "rec-4".into(),
        source: RecordingSource {
            call_id: "c2".into(),
            from_tag: "t2".into(),
        },
    };
    assert_eq!(remove.call_id_mut().map(|id| id.as_str()), Some("c1"));
    let mut event = Event::RecordingSourceRemoved {
        call_id: "c1".into(),
        from_tag: "t1".into(),
        recording_id: "rec-4".into(),
        source: RecordingSource {
            call_id: "c2".into(),
            from_tag: "t2".into(),
        },
        label: None,
        reason: RecordingSourceRemovedReason::Requested,
    };
    assert_eq!(event.call_id_mut().map(|id| id.as_str()), Some("c1"));
    let _ = &mut command;
}
