//! Fax termination: the shapes [`crate::Command::FaxReceive`], [`crate::Command::FaxSend`],
//! [`crate::Command::FaxStop`] and the `Fax*` events share, and the tone detection a profile arms
//! with `fax_detection` ([`crate::Event::FaxDetected`]).
//!
//! The engine is the fax terminal (ITU-T T.30 over T.38, ITU-T T.38 Annex D UDPTL) on a single-leg
//! call: it answers or calls the remote fax machine and reads or writes a TIFF Class F file
//! (RFC 2306). The controller arms it with a verb and follows it through events; the T.38 re-INVITE
//! itself is the controller's.

use serde::{Deserialize, Serialize};

/// The lowest rate a `max_rate_bps` may cap a fax session at: V.27 ter at 2400 bit/s, the slowest
/// rate T.30 has. A lower cap is refused at the verb.
pub const FAX_MIN_RATE_BPS: u32 = 2_400;

/// Which way the document goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FaxDirection {
    /// The engine receives the document into the armed file.
    Receive,
    /// The engine sends the armed file.
    Send,
    /// A direction this build does not know. This engine never sends it.
    #[serde(other)]
    Unknown,
}

/// Which fax tone [`crate::Event::FaxDetected`] reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FaxSignal {
    /// CNG, the calling tone (ITU-T T.30 §4.2): a fax machine is calling.
    Cng,
    /// CED or ANSam, the answer tone (ITU-T T.30 §4.1): a fax machine answered.
    Ced,
    /// A signal this build does not know. This engine never sends it.
    #[serde(other)]
    Unknown,
}

/// What carries the fax session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FaxTransport {
    /// T.38 over UDPTL, on the call's image stream.
    T38,
    /// The audio stream (G.711), with the fax modems in the engine.
    Audio,
    /// A transport this build does not know. This engine never sends it.
    #[serde(other)]
    Unknown,
}

/// How a page's data is coded, as the TIFF stores it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FaxCompression {
    /// Modified Huffman (ITU-T T.4 §4.1).
    Mh,
    /// Modified READ (ITU-T T.4 §4.2).
    Mr,
    /// Modified Modified READ (ITU-T T.6).
    Mmr,
    /// A coding this build does not know. This engine never sends it.
    #[serde(other)]
    Unknown,
}

/// The verdict on one page (T.30 §5.3.6.1.7, post-message responses).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FaxPageResult {
    /// Confirmed (MCF): the page is good and kept.
    Confirmed,
    /// Kept with degraded copy quality (RTP): the session retrains before the next page.
    Degraded,
    /// Refused (RTN): the copy quality was too poor, the page is not kept, and the sender may send
    /// it again under the same number.
    Rejected,
    /// A result this build does not know. This engine never sends it.
    #[serde(other)]
    Unknown,
}

/// Why a fax session ended without the whole document ([`crate::Event::FaxFailed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FaxFailReason {
    /// Stopped by [`crate::Command::FaxStop`].
    Stopped,
    /// The call ended (hangup, `delete`, a media timeout) while the fax was armed or running.
    CallEnded,
    /// The remote terminal never identified itself (T.30 timer T1).
    T1Expired,
    /// A command or response did not come in time (T.30 timer T2, or a command sent three times).
    Timeout,
    /// The remote terminal disconnected (DCN) before the document was complete.
    RemoteDisconnect,
    /// The remote terminal offered or selected nothing this terminal can work with; `detail` says
    /// what.
    Incompatible,
    /// The remote terminal sent a signal the session cannot act on (polling, a procedure
    /// interrupt).
    Unexpected,
    /// The training check failed at every rate both terminals have.
    TrainingFailed,
    /// The receiver refused a page's copy quality on every try.
    PageRejected,
    /// The received document could not be written to its file; `detail` says why.
    FileError,
    /// A reason this build does not know. This engine never sends it.
    #[serde(other)]
    Unknown,
}

/// What became of one page: [`crate::Event::FaxPage`] and each entry of
/// [`crate::Event::FaxCompleted`]'s `pages`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaxPageReport {
    /// The page number, from 1. A page refused with `rejected` and sent again keeps its number.
    pub page: u32,
    /// Pels per line: 1728 for an A4 page.
    pub width_px: u32,
    /// Horizontal resolution in dots per inch: 204 (T.4's 8 pels/mm, as TIFF Class F records it).
    pub x_resolution: u32,
    /// Vertical resolution in dots per inch: 98 (standard, 3.85 lines/mm) or 196 (fine).
    pub y_resolution: u32,
    /// How the page is coded in the file.
    pub compression: FaxCompression,
    /// Scan lines on the page.
    pub lines: u32,
    /// Lines that did not decode as received (without error correction mode); the stored page has
    /// them repaired from the line above.
    pub bad_lines: u32,
    /// The page's verdict.
    pub result: FaxPageResult,
}

/// The fax state of a call while one is armed or running, in the `query` answer, so a controller
/// that lost its connection can find out where the session is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaxStatus {
    /// The identifier the arming verb answered with.
    pub fax_id: String,
    /// Which way the document goes.
    pub direction: FaxDirection,
    /// What carries the session now: absent while the fax is armed on an audio call that has not
    /// switched to T.38 yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<FaxTransport>,
    /// Pages kept (received) or confirmed (sent) so far.
    pub pages: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CmdResult, Command, Event, PlayEndReason, ProfileFlags, RecordingEndReason};

    fn page_one() -> FaxPageReport {
        FaxPageReport {
            page: 1,
            width_px: 1728,
            x_resolution: 204,
            y_resolution: 196,
            compression: FaxCompression::Mr,
            lines: 2_200,
            bad_lines: 3,
            result: FaxPageResult::Confirmed,
        }
    }

    fn json<T: Serialize>(value: &T) -> String {
        serde_json::to_string(value).expect("serializes")
    }

    #[test]
    fn fax_receive_wire_shape_and_its_minimal_form() {
        let full = Command::FaxReceive {
            call_id: "c".into(),
            from_tag: "f".into(),
            path: "/var/spool/fax/in.tif".into(),
            local_station_id: Some("+1 555 0100".into()),
            ecm: Some(false),
            max_rate_bps: Some(9_600),
            sip_call_id: Some("a84b4c76e66710@pc33.example.com".into()),
        };
        assert_eq!(
            json(&full),
            concat!(
                r#"{"command":"fax_receive","call_id":"c","from_tag":"f","#,
                r#""path":"/var/spool/fax/in.tif","local_station_id":"+1 555 0100","#,
                r#""ecm":false,"max_rate_bps":9600,"#,
                r#""sip_call_id":"a84b4c76e66710@pc33.example.com"}"#
            )
        );
        let minimal = concat!(
            r#"{"command":"fax_receive","call_id":"c","from_tag":"f","#,
            r#""path":"/tmp/in.tif"}"#
        );
        let decoded: Command = serde_json::from_str(minimal).expect("decodes");
        assert_eq!(
            decoded,
            Command::FaxReceive {
                call_id: "c".into(),
                from_tag: "f".into(),
                path: "/tmp/in.tif".into(),
                local_station_id: None,
                ecm: None,
                max_rate_bps: None,
                sip_call_id: None,
            }
        );
        assert_eq!(json(&decoded), minimal);
    }

    #[test]
    fn fax_send_wire_shape_and_its_minimal_form() {
        let full = Command::FaxSend {
            call_id: "c".into(),
            from_tag: "f".into(),
            path: "/var/spool/fax/out.tif".into(),
            local_station_id: Some("+1 555 0100".into()),
            ecm: Some(false),
            max_rate_bps: Some(9_600),
            sip_call_id: Some("a84b4c76e66710@pc33.example.com".into()),
        };
        assert_eq!(
            json(&full),
            concat!(
                r#"{"command":"fax_send","call_id":"c","from_tag":"f","#,
                r#""path":"/var/spool/fax/out.tif","local_station_id":"+1 555 0100","#,
                r#""ecm":false,"max_rate_bps":9600,"#,
                r#""sip_call_id":"a84b4c76e66710@pc33.example.com"}"#
            )
        );
        let minimal = concat!(
            r#"{"command":"fax_send","call_id":"c","from_tag":"f","#,
            r#""path":"/tmp/out.tif"}"#
        );
        let decoded: Command = serde_json::from_str(minimal).expect("decodes");
        assert_eq!(
            decoded,
            Command::FaxSend {
                call_id: "c".into(),
                from_tag: "f".into(),
                path: "/tmp/out.tif".into(),
                local_station_id: None,
                ecm: None,
                max_rate_bps: None,
                sip_call_id: None,
            }
        );
        assert_eq!(json(&decoded), minimal);
    }

    #[test]
    fn fax_stop_wire_shape() {
        let stop = Command::FaxStop {
            call_id: "c".into(),
            from_tag: "f".into(),
            fax_id: "fax-1".into(),
        };
        let wire = r#"{"command":"fax_stop","call_id":"c","from_tag":"f","fax_id":"fax-1"}"#;
        assert_eq!(json(&stop), wire);
        assert_eq!(
            serde_json::from_str::<Command>(wire).expect("decodes"),
            stop
        );
    }

    #[test]
    fn the_t38_switch_verbs_wire_shapes() {
        let offer = Command::FaxT38Offer {
            call_id: "c".into(),
            from_tag: "f".into(),
        };
        let wire = r#"{"command":"fax_t38_offer","call_id":"c","from_tag":"f"}"#;
        assert_eq!(json(&offer), wire);
        assert_eq!(
            serde_json::from_str::<Command>(wire).expect("decodes"),
            offer
        );
        let answer = Command::FaxT38Answer {
            call_id: "c".into(),
            from_tag: "f".into(),
            sdp: "v=0".into(),
            profile: ProfileFlags::default(),
        };
        let minimal = r#"{"command":"fax_t38_answer","call_id":"c","from_tag":"f","sdp":"v=0"}"#;
        assert_eq!(
            serde_json::from_str::<Command>(minimal).expect("decodes"),
            answer
        );
        let cancel = Command::FaxT38Cancel {
            call_id: "c".into(),
            from_tag: "f".into(),
        };
        let wire = r#"{"command":"fax_t38_cancel","call_id":"c","from_tag":"f"}"#;
        assert_eq!(json(&cancel), wire);
        assert_eq!(
            serde_json::from_str::<Command>(wire).expect("decodes"),
            cancel
        );
    }

    #[test]
    fn the_accept_carries_the_fax_id_and_a_query_the_fax_status() {
        let accept: CmdResult =
            serde_json::from_str(r#"{"result":"ok","fax_id":"fax-1"}"#).expect("decodes");
        assert!(matches!(accept, CmdResult::Ok { fax_id: Some(ref id), .. } if id == "fax-1"));
        let status = FaxStatus {
            fax_id: "fax-1".into(),
            direction: FaxDirection::Receive,
            transport: None,
            pages: 0,
        };
        assert_eq!(
            json(&status),
            r#"{"fax_id":"fax-1","direction":"receive","pages":0}"#
        );
        let running = FaxStatus {
            transport: Some(FaxTransport::T38),
            pages: 2,
            ..status
        };
        assert_eq!(
            json(&running),
            r#"{"fax_id":"fax-1","direction":"receive","transport":"t38","pages":2}"#
        );
    }

    #[test]
    fn fax_page_carries_the_page_fields_flat() {
        let event = Event::FaxPage {
            call_id: "c".into(),
            from_tag: "f".into(),
            fax_id: "fax-1".into(),
            sip_call_id: Some("a84b4c76e66710@pc33.example.com".into()),
            direction: FaxDirection::Receive,
            page: page_one(),
        };
        let wire = concat!(
            r#"{"event":"fax_page","call_id":"c","from_tag":"f","fax_id":"fax-1","#,
            r#""sip_call_id":"a84b4c76e66710@pc33.example.com","#,
            r#""direction":"receive","page":1,"width_px":1728,"x_resolution":204,"#,
            r#""y_resolution":196,"compression":"mr","lines":2200,"bad_lines":3,"#,
            r#""result":"confirmed"}"#
        );
        assert_eq!(json(&event), wire);
        assert_eq!(serde_json::from_str::<Event>(wire).expect("decodes"), event);
    }

    #[test]
    fn fax_completed_lists_the_pages_with_the_same_fields() {
        let event = Event::FaxCompleted {
            call_id: "c".into(),
            from_tag: "f".into(),
            fax_id: "fax-1".into(),
            sip_call_id: None,
            direction: FaxDirection::Receive,
            path: "/tmp/in.tif".into(),
            pages: vec![page_one()],
            remote_station_id: Some("0001".into()),
            transport: FaxTransport::T38,
            rate_bps: 14_400,
            ecm: true,
        };
        let wire = concat!(
            r#"{"event":"fax_completed","call_id":"c","from_tag":"f","fax_id":"fax-1","#,
            r#""direction":"receive","path":"/tmp/in.tif","pages":[{"page":1,"width_px":1728,"#,
            r#""x_resolution":204,"y_resolution":196,"compression":"mr","lines":2200,"#,
            r#""bad_lines":3,"result":"confirmed"}],"remote_station_id":"0001","#,
            r#""transport":"t38","rate_bps":14400,"ecm":true}"#
        );
        assert_eq!(json(&event), wire);
        assert_eq!(serde_json::from_str::<Event>(wire).expect("decodes"), event);
    }

    #[test]
    fn fax_failed_and_transport_changed_wire_shapes() {
        let failed = Event::FaxFailed {
            call_id: "c".into(),
            from_tag: "f".into(),
            fax_id: "fax-1".into(),
            sip_call_id: Some("a84b4c76e66710@pc33.example.com".into()),
            direction: FaxDirection::Receive,
            reason: FaxFailReason::CallEnded,
            detail: None,
            pages_transferred: 1,
            partial_path: Some("/tmp/in.tif".into()),
        };
        assert_eq!(
            json(&failed),
            concat!(
                r#"{"event":"fax_failed","call_id":"c","from_tag":"f","fax_id":"fax-1","#,
                r#""sip_call_id":"a84b4c76e66710@pc33.example.com","#,
                r#""direction":"receive","reason":"call_ended","pages_transferred":1,"#,
                r#""partial_path":"/tmp/in.tif"}"#
            )
        );
        let changed = Event::FaxTransportChanged {
            call_id: "c".into(),
            from_tag: "f".into(),
            fax_id: "fax-1".into(),
            sip_call_id: Some("a84b4c76e66710@pc33.example.com".into()),
            transport: FaxTransport::T38,
        };
        assert_eq!(
            json(&changed),
            concat!(
                r#"{"event":"fax_transport_changed","call_id":"c","from_tag":"f","#,
                r#""fax_id":"fax-1","sip_call_id":"a84b4c76e66710@pc33.example.com","#,
                r#""transport":"t38"}"#
            )
        );
    }

    #[test]
    fn fax_detected_wire_shape_and_its_minimal_form() {
        let detected = Event::FaxDetected {
            call_id: "c".into(),
            from_tag: "f".into(),
            to_tag: Some("t".into()),
            sip_call_id: Some("a84b4c76e66710@pc33.example.com".into()),
            signal: FaxSignal::Cng,
            frequency_hz: 1100.5,
            offset_ms: 200,
        };
        assert_eq!(
            json(&detected),
            concat!(
                r#"{"event":"fax_detected","call_id":"c","from_tag":"f","to_tag":"t","#,
                r#""sip_call_id":"a84b4c76e66710@pc33.example.com","signal":"cng","#,
                r#""frequency_hz":1100.5,"offset_ms":200}"#
            )
        );
        let minimal = Event::FaxDetected {
            call_id: "c".into(),
            from_tag: "f".into(),
            to_tag: None,
            sip_call_id: None,
            signal: FaxSignal::Ced,
            frequency_hz: 2100.0,
            offset_ms: 0,
        };
        let wire = json(&minimal);
        assert_eq!(
            wire,
            concat!(
                r#"{"event":"fax_detected","call_id":"c","from_tag":"f","signal":"ced","#,
                r#""frequency_hz":2100.0,"offset_ms":0}"#
            )
        );
        assert_eq!(serde_json::from_str::<Event>(&wire).unwrap(), minimal);
    }

    #[test]
    fn fax_detection_is_a_profile_flag_omitted_when_unset() {
        let profile: crate::ProfileFlags =
            serde_json::from_str(r#"{"fax_detection":true}"#).unwrap();
        assert!(profile.fax_detection);
        assert_eq!(json(&profile), r#"{"fax_detection":true}"#);
        assert_eq!(json(&crate::ProfileFlags::default()), "{}");
    }

    #[test]
    fn every_fax_enum_decodes_a_value_it_does_not_know() {
        let future = r#""added_by_a_newer_engine""#;
        assert_eq!(
            serde_json::from_str::<FaxSignal>(future).unwrap(),
            FaxSignal::Unknown
        );
        assert_eq!(
            serde_json::from_str::<FaxDirection>(future).unwrap(),
            FaxDirection::Unknown
        );
        assert_eq!(
            serde_json::from_str::<FaxTransport>(future).unwrap(),
            FaxTransport::Unknown
        );
        assert_eq!(
            serde_json::from_str::<FaxCompression>(future).unwrap(),
            FaxCompression::Unknown
        );
        assert_eq!(
            serde_json::from_str::<FaxPageResult>(future).unwrap(),
            FaxPageResult::Unknown
        );
        assert_eq!(
            serde_json::from_str::<FaxFailReason>(future).unwrap(),
            FaxFailReason::Unknown
        );
        // The whole event survives a reason it does not know.
        let wire = concat!(
            r#"{"event":"fax_failed","call_id":"c","from_tag":"f","fax_id":"x","#,
            r#""direction":"send","reason":"added_by_a_newer_engine","pages_transferred":0}"#
        );
        assert!(matches!(
            serde_json::from_str::<Event>(wire).unwrap(),
            Event::FaxFailed {
                reason: FaxFailReason::Unknown,
                ..
            }
        ));
    }

    #[test]
    fn every_fail_reason_has_its_snake_case_name() {
        for (reason, name) in [
            (FaxFailReason::Stopped, "stopped"),
            (FaxFailReason::CallEnded, "call_ended"),
            (FaxFailReason::T1Expired, "t1_expired"),
            (FaxFailReason::Timeout, "timeout"),
            (FaxFailReason::RemoteDisconnect, "remote_disconnect"),
            (FaxFailReason::Incompatible, "incompatible"),
            (FaxFailReason::Unexpected, "unexpected"),
            (FaxFailReason::TrainingFailed, "training_failed"),
            (FaxFailReason::PageRejected, "page_rejected"),
            (FaxFailReason::FileError, "file_error"),
        ] {
            assert_eq!(json(&reason), format!("\"{name}\""));
        }
        for (result, name) in [
            (FaxPageResult::Confirmed, "confirmed"),
            (FaxPageResult::Degraded, "degraded"),
            (FaxPageResult::Rejected, "rejected"),
        ] {
            assert_eq!(json(&result), format!("\"{name}\""));
        }
    }

    #[test]
    fn arming_a_fax_ends_a_prompt_and_a_recording_as_fax() {
        assert_eq!(json(&PlayEndReason::Fax), r#""fax""#);
        assert_eq!(json(&RecordingEndReason::Fax), r#""fax""#);
    }
}
