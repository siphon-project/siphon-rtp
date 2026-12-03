//! The `association` of `offer` and `answer`: a phone call whose WebRTC side rides the transport of
//! a data-only call. Explicit JSON literals, so a rename of a field or a side is a failing test and
//! not a silently changed wire.

use crate::{Association, AssociationSide, Command, Request};

const OFFER: &str = concat!(
    r#"{"id":7,"command":"offer","call_id":"phone-1","from_tag":"app","sdp":"v=0",""#,
    r#"association":{"call_id":"app-session","from_tag":"app-dc","side":"near"}}"#,
);

#[test]
fn an_offer_carries_its_association_as_an_object_with_a_lowercase_side() {
    let request: Request = serde_json::from_str(OFFER).expect("decodes");
    let Command::Offer {
        call_id,
        association,
        ..
    } = request.command
    else {
        panic!("an offer");
    };
    assert_eq!(call_id, "phone-1");
    assert_eq!(
        association,
        Some(Association {
            call_id: "app-session".into(),
            from_tag: "app-dc".into(),
            side: AssociationSide::Near,
        })
    );
}

#[test]
fn an_answer_names_the_far_side_the_same_way() {
    let text = concat!(
        r#"{"id":8,"command":"answer","call_id":"phone-1","from_tag":"desk","to_tag":"app","sdp":"v=0","#,
        r#""association":{"call_id":"app-session","from_tag":"app-dc","side":"far"}}"#,
    );
    let request: Request = serde_json::from_str(text).expect("decodes");
    let Command::Answer { association, .. } = request.command else {
        panic!("an answer");
    };
    assert_eq!(
        association.map(|association| association.side),
        Some(AssociationSide::Far)
    );
}

#[test]
fn a_frame_without_an_association_decodes_as_before_and_encodes_without_the_key() {
    let text = r#"{"id":1,"command":"offer","call_id":"c","from_tag":"f","sdp":"v=0"}"#;
    let request: Request = serde_json::from_str(text).expect("decodes");
    let Command::Offer { association, .. } = &request.command else {
        panic!("an offer");
    };
    assert_eq!(*association, None);
    let encoded = serde_json::to_string(&request).expect("encodes");
    assert!(!encoded.contains("association"), "{encoded}");
}

#[test]
fn an_association_round_trips_and_an_unknown_side_is_refused() {
    let request: Request = serde_json::from_str(OFFER).expect("decodes");
    let encoded = serde_json::to_string(&request).expect("encodes");
    let again: Request = serde_json::from_str(&encoded).expect("decodes again");
    assert_eq!(again, request);
    assert!(encoded.contains(r#""side":"near""#), "{encoded}");
    let sideways = OFFER.replace("near", "sideways");
    assert!(serde_json::from_str::<Request>(&sideways).is_err());
}
