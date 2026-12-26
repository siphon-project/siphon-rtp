//! [`Command::AttachWsBridge`](crate::Command::AttachWsBridge): the payload of the takeover attach.
//!
//! On the wire it is flat, like every other verb (the struct's fields sit beside `command`):
//!
//! ```json
//! {"command":"attach_ws_bridge","call_id":"c1","from_tag":"a","ws_uri":"wss://bot.example.net/call"}
//! ```
//!
//! The struct is `#[non_exhaustive]` so a field added later does not break a consumer: build one with
//! [`WsBridgeAttach::new`] and the `with_*` setters.

use serde::{Deserialize, Serialize};

use crate::{ProfileFlags, TakeoverParty};

/// What the bot's WebSocket does to the call it attaches to ([`WsBridgeAttach::mode`], echoed on
/// [`Event::WsBridgeStarted`](crate::Event::WsBridgeStarted) and
/// [`Event::WsBridgeEnded`](crate::Event::WsBridgeEnded)).
///
/// Deliberately not `#[non_exhaustive]` and with no catch-all: a value this build does not know
/// fails the frame, because reading it as `takeover` would park a party of a live call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsBridgeMode {
    /// The bot stands in for one party, which is parked (what an attach always did before this
    /// field existed).
    #[default]
    Takeover,
    /// The bot is a third participant: it hears a mono mix of both parties and both parties hear it.
    Join,
    /// The bot hears the same mix, but only [`WsBridgeAttach::whisper_to`] hears the bot.
    Whisper,
}

/// [`Command::AttachWsBridge`](crate::Command::AttachWsBridge): what to attach and how. See the
/// command for what each field means.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct WsBridgeAttach {
    pub call_id: String,
    pub from_tag: String,
    /// `ws://` or `wss://` URI of the media server the engine dials as a client.
    pub ws_uri: String,
    /// The bridge's wire rate and uplink processing (see above). Omitted from the wire when
    /// `None`, and defaulted when absent, so either side may predate it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<ProfileFlags>,
    /// Opaque per-attach JSON **object**, sent unread as `metadata` in the `start` frame the bot's
    /// socket opens with (for instance why a caller is handed back to it). It belongs to this
    /// attach alone: a re-point sends the new attach's value, and an attach without one sends
    /// none, never the one it replaces. Must be an object of at most [`MAX_WS_METADATA_BYTES`](crate::MAX_WS_METADATA_BYTES)
    /// serialized bytes, else refused (`ws-metadata-not-an-object`, `ws-metadata-too-large`) before
    /// anything is dialled. Omitted from the wire when `None` (a JSON `null` reads as absent), so
    /// either side may predate it; a bot that ignores `metadata` is unaffected. Not checkpointed
    /// (a WebSocket bridge is not restored).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    /// Which party of an answered two-party call the bot takes over: the offerer (the call's
    /// `from_tag`, the A leg, the default) or the answerer (the `to_tag` leg). The other party is
    /// parked. Omitted from the wire when `None`, and absent means the offerer, so either side may
    /// predate it. An unknown value is refused as a frame, never read as the offerer. Naming
    /// `answerer` always takes the engine's media-actor path; `party-mismatch` refuses a request
    /// that names a different party than the running takeover, `no-answerer` one that names the
    /// answerer of a call that has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub party: Option<TakeoverParty>,
    /// What the bot does to the call: `takeover` (the default), `join` or `whisper`. Omitted from
    /// the wire when `None`, and absent means `takeover`, so either side may predate it. An unknown
    /// value is refused as a frame, never read as a takeover.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<WsBridgeMode>,
    /// The only party that hears the bot in `whisper` mode (`offerer` or `answerer`). Required by
    /// `whisper` and refused with any other mode. Omitted from the wire when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub whisper_to: Option<TakeoverParty>,
}

impl WsBridgeAttach {
    /// An attach of the call's offerer with no profile and no metadata.
    pub fn new(call_id: String, from_tag: String, ws_uri: String) -> Self {
        Self {
            call_id,
            from_tag,
            ws_uri,
            profile: None,
            metadata: None,
            party: None,
            mode: None,
            whisper_to: None,
        }
    }

    /// The effective mode: [`WsBridgeMode::Takeover`] when the frame named none.
    pub fn mode(&self) -> WsBridgeMode {
        self.mode.unwrap_or_default()
    }

    /// Set the bridge's wire rate and uplink processing.
    #[must_use]
    pub fn with_profile(mut self, profile: ProfileFlags) -> Self {
        self.profile = Some(profile);
        self
    }

    /// Set the per-attach `start` frame metadata.
    #[must_use]
    pub fn with_metadata(mut self, metadata: serde_json::Value) -> Self {
        self.metadata = Some(metadata);
        self
    }

    /// Set the party the bot takes over.
    #[must_use]
    pub fn with_party(mut self, party: TakeoverParty) -> Self {
        self.party = Some(party);
        self
    }

    /// Set what the bot does to the call.
    #[must_use]
    pub fn with_mode(mut self, mode: WsBridgeMode) -> Self {
        self.mode = Some(mode);
        self
    }

    /// Set the party that hears a whispering bot.
    #[must_use]
    pub fn with_whisper_to(mut self, whisper_to: TakeoverParty) -> Self {
        self.whisper_to = Some(whisper_to);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Command;

    #[test]
    fn an_old_shape_frame_round_trips_byte_identical() {
        let frame = concat!(
            r#"{"command":"attach_ws_bridge","call_id":"c1","from_tag":"a","#,
            r#""ws_uri":"wss://bot.example.net/call","metadata":{"why":"handback"},"#,
            r#""party":"answerer"}"#
        );
        let command: Command = serde_json::from_str(frame).expect("parses");
        let Command::AttachWsBridge(ref attach) = command else {
            panic!("not an attach: {command:?}");
        };
        assert_eq!(attach.call_id, "c1");
        assert_eq!(attach.party, Some(TakeoverParty::Answerer));
        assert_eq!(serde_json::to_string(&command).expect("serializes"), frame);
    }

    #[test]
    fn a_minimal_frame_omits_every_optional_field() {
        let frame = concat!(
            r#"{"command":"attach_ws_bridge","call_id":"c1","from_tag":"a","#,
            r#""ws_uri":"ws://bot.example.net/call"}"#
        );
        let command = Command::AttachWsBridge(WsBridgeAttach::new(
            "c1".into(),
            "a".into(),
            "ws://bot.example.net/call".into(),
        ));
        assert_eq!(serde_json::to_string(&command).expect("serializes"), frame);
        assert_eq!(
            serde_json::from_str::<Command>(frame).expect("parses"),
            command
        );
    }

    #[test]
    fn the_builders_set_each_optional_field() {
        let attach =
            WsBridgeAttach::new("c1".into(), "a".into(), "ws://bot.example.net/call".into())
                .with_profile(ProfileFlags::default())
                .with_metadata(serde_json::json!({"k": 1}))
                .with_party(TakeoverParty::Answerer);
        assert!(attach.profile.is_some());
        assert_eq!(attach.metadata, Some(serde_json::json!({"k": 1})));
        assert_eq!(attach.party, Some(TakeoverParty::Answerer));
    }

    #[test]
    fn the_scope_rewrites_the_call_id_of_an_attach() {
        let mut command = Command::AttachWsBridge(WsBridgeAttach::new(
            "c1".into(),
            "a".into(),
            "ws://bot.example.net/call".into(),
        ));
        *command.call_id_mut().expect("has a call id") = "scoped/c1".to_string();
        let Command::AttachWsBridge(attach) = command else {
            panic!("not an attach");
        };
        assert_eq!(attach.call_id, "scoped/c1");
    }

    #[test]
    fn mode_and_whisper_to_serialize_as_snake_case_and_omit_when_none() {
        let frame = concat!(
            r#"{"command":"attach_ws_bridge","call_id":"c1","from_tag":"a","#,
            r#""ws_uri":"ws://bot.example.net/call","mode":"whisper","#,
            r#""whisper_to":"answerer"}"#
        );
        let command = Command::AttachWsBridge(
            WsBridgeAttach::new("c1".into(), "a".into(), "ws://bot.example.net/call".into())
                .with_mode(WsBridgeMode::Whisper)
                .with_whisper_to(TakeoverParty::Answerer),
        );
        assert_eq!(serde_json::to_string(&command).expect("serializes"), frame);
        assert_eq!(
            serde_json::from_str::<Command>(frame).expect("parses"),
            command
        );
        let Command::AttachWsBridge(attach) = command else {
            panic!("not an attach");
        };
        assert_eq!(attach.mode, Some(WsBridgeMode::Whisper));
        assert_eq!(attach.whisper_to, Some(TakeoverParty::Answerer));
        assert_eq!(attach.mode(), WsBridgeMode::Whisper);
    }

    #[test]
    fn an_attach_without_mode_reads_as_takeover() {
        let attach = WsBridgeAttach::new("c1".into(), "a".into(), "ws://h/s".into());
        assert_eq!(attach.mode, None);
        assert_eq!(attach.mode(), WsBridgeMode::Takeover);
        assert_eq!(WsBridgeMode::default(), WsBridgeMode::Takeover);
    }

    #[test]
    fn each_mode_has_its_wire_name() {
        for (mode, name) in [
            (WsBridgeMode::Takeover, r#""takeover""#),
            (WsBridgeMode::Join, r#""join""#),
            (WsBridgeMode::Whisper, r#""whisper""#),
        ] {
            assert_eq!(serde_json::to_string(&mode).expect("serializes"), name);
            assert_eq!(
                serde_json::from_str::<WsBridgeMode>(name).expect("parses"),
                mode
            );
        }
    }

    #[test]
    fn a_mode_this_build_does_not_know_fails_the_frame() {
        let frame = concat!(
            r#"{"command":"attach_ws_bridge","call_id":"c1","from_tag":"a","#,
            r#""ws_uri":"ws://h/s","mode":"eavesdrop"}"#
        );
        assert!(serde_json::from_str::<Command>(frame).is_err());
    }
}
