//! `send_data_channel` and `open_data_channel`: the controller's half of the general WebRTC data
//! channels of a two-party call's DTLS leg (RFC 8831). The inbound half is the router in
//! [`crate::floor_channel`], which raises the `data_channel_*` events.
//!
//! Both verbs are owner-only, like `send_rtcp_app`: a call another controller owns is "unknown".
//! They go through the same driver mailbox as a floor send, so the leg's driver, which owns the SCTP
//! association and the channel table, is the one place that decides whether a channel is open.

use bytes::Bytes;
use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::{decode_data_channel_payload, CmdResult, Command};

use crate::floor_channel::{ChannelTarget, FloorChannelError, FloorChannelHandle};

use super::{error_result, ok_empty, ok_stream, unknown_call, ClientId, Engine};

/// What a `send_data_channel` command carries.
pub(super) struct DataSend {
    pub(super) call_id: String,
    pub(super) from_tag: String,
    pub(super) label: Option<String>,
    pub(super) stream_id: Option<u16>,
    pub(super) binary: bool,
    pub(super) payload: String,
}

/// The channel a send names: exactly one of label or stream.
fn target_of(label: Option<String>, stream_id: Option<u16>) -> Result<ChannelTarget, String> {
    match (label, stream_id) {
        (Some(label), None) if !label.is_empty() => Ok(ChannelTarget::Label(label)),
        (Some(_), None) => Err("label must not be empty".to_owned()),
        (None, Some(stream)) => Ok(ChannelTarget::Stream(stream)),
        _ => Err("name exactly one of label and stream_id".to_owned()),
    }
}

/// The reason token a refused send or open answers with. The tokens are part of the control
/// protocol (docs/control/json.md) and are relayed verbatim, so each is a whole `reason`.
fn refusal(verb: &str, error: FloorChannelError) -> CmdResult {
    let token = match error {
        FloorChannelError::NotOpen | FloorChannelError::Gone => "not_open",
        FloorChannelError::Congested => "congested",
        FloorChannelError::TooLarge { .. } => "too_large",
        other => return error_result(verb, &other),
    };
    CmdResult::Error {
        reason: token.to_owned(),
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The verbs that write to a party's data channels: `send_rtcp_app` (floor control, which rides
    /// the floor data channel of a browser leg), `send_data_channel` and `open_data_channel`.
    pub(super) async fn dispatch_channel(&self, client: ClientId, command: Command) -> CmdResult {
        match command {
            Command::SendRtcpApp {
                call_id,
                conference_id,
                from_tag,
                except_from_tags,
                stream,
                ssrc,
                name,
                subtype,
                payload,
            } => {
                self.send_rtcp_app(
                    client,
                    super::rtcp_app::AppSend {
                        call_id,
                        conference_id,
                        from_tag,
                        except_from_tags,
                        stream,
                        ssrc,
                        name,
                        subtype,
                        payload,
                    },
                )
                .await
            }
            Command::SendDataChannel {
                call_id,
                from_tag,
                label,
                stream_id,
                binary,
                payload,
            } => {
                self.send_data_channel(
                    client,
                    DataSend {
                        call_id,
                        from_tag,
                        label,
                        stream_id,
                        binary,
                        payload,
                    },
                )
                .await
            }
            Command::OpenDataChannel {
                call_id,
                from_tag,
                label,
                protocol,
            } => {
                self.open_data_channel(client, &call_id, &from_tag, &label, protocol.as_deref())
                    .await
            }
            other => error_result("data channel", &format!("not a channel verb: {other:?}")),
        }
    }

    /// The data channel handle of leg `tag` of `call_id`, for the controller that owns the call.
    /// `Err` is the answer to give: an unknown (or not owned) call, or a leg with no data channel.
    fn owned_data_channel(
        &self,
        client: ClientId,
        call_id: &str,
        tag: &str,
    ) -> Result<FloorChannelHandle, Box<CmdResult>> {
        if self.owned_call(client, call_id, |_| ()).is_none() {
            return Err(Box::new(unknown_call(call_id)));
        }
        self.call_floor_channels
            .get(&(call_id.to_string(), tag.to_string()))
            .map(|entry| entry.value().handle.clone())
            .ok_or_else(|| {
                Box::new(CmdResult::Error {
                    reason: "not_open".to_owned(),
                })
            })
    }

    /// Close the general channel `stream_id` of leg `tag` of the call keyed `call_key`, because a
    /// control connection took events for it off the controller's queue and did not write them
    /// (it ended, or a write failed). Resuming the channel would leave a silent gap in a stream that
    /// must never lose a message, so it is reset and reported closed with `overflow` instead.
    pub fn close_undelivered_data_channel(&self, call_key: &str, tag: &str, stream_id: u16) {
        if let Some(entry) = self
            .call_floor_channels
            .get(&(call_key.to_string(), tag.to_string()))
        {
            entry.value().handle.close_undelivered(stream_id);
        }
    }

    /// Send a message on a data channel ([`siphon_rtp_proto::Command::SendDataChannel`]). `ok` only
    /// once the message is on the wire.
    pub(super) async fn send_data_channel(&self, client: ClientId, send: DataSend) -> CmdResult {
        let target = match target_of(send.label, send.stream_id) {
            Ok(target) => target,
            Err(reason) => return error_result("send_data_channel", &reason),
        };
        let payload = match decode_data_channel_payload(send.binary, &send.payload) {
            Ok(payload) => Bytes::from(payload),
            Err(reason) => {
                return error_result(
                    "send_data_channel",
                    &format!("payload is not base64: {reason}"),
                )
            }
        };
        let handle = match self.owned_data_channel(client, &send.call_id, &send.from_tag) {
            Ok(handle) => handle,
            Err(result) => return *result,
        };
        let pending = match handle.submit_data(target, send.binary, payload) {
            Ok(pending) => pending,
            Err(error) => return refusal("send_data_channel", error),
        };
        match pending.wait().await {
            Ok(()) => ok_empty(),
            Err(error) => refusal("send_data_channel", error),
        }
    }

    /// Open a data channel ([`siphon_rtp_proto::Command::OpenDataChannel`]) and answer with the
    /// stream identifier. The `data_channel_open` event follows the peer's ACK.
    pub(super) async fn open_data_channel(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        label: &str,
        protocol: Option<&str>,
    ) -> CmdResult {
        if label.is_empty() {
            return error_result("open_data_channel", &"label must not be empty");
        }
        let handle = match self.owned_data_channel(client, call_id, from_tag) {
            Ok(handle) => handle,
            Err(result) => return *result,
        };
        let pending = match handle.open_data(label, protocol.unwrap_or_default()) {
            Ok(pending) => pending,
            Err(error) => return refusal("open_data_channel", error),
        };
        match pending.wait().await {
            Ok(stream_id) => ok_stream(stream_id),
            Err(error) => refusal("open_data_channel", error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_send_names_exactly_one_channel_selector() {
        assert_eq!(
            target_of(Some("chat".into()), None),
            Ok(ChannelTarget::Label("chat".into()))
        );
        assert_eq!(target_of(None, Some(4)), Ok(ChannelTarget::Stream(4)));
        assert!(target_of(None, None).is_err());
        assert!(target_of(Some("chat".into()), Some(4)).is_err());
        assert!(target_of(Some(String::new()), None).is_err());
    }

    #[test]
    fn each_refusal_is_its_own_token() {
        let reason = |error| match refusal("send_data_channel", error) {
            CmdResult::Error { reason } => reason,
            other => panic!("{other:?}"),
        };
        assert_eq!(reason(FloorChannelError::NotOpen), "not_open");
        assert_eq!(reason(FloorChannelError::Gone), "not_open");
        assert_eq!(reason(FloorChannelError::Congested), "congested");
        assert_eq!(
            reason(FloorChannelError::TooLarge { limit: 1 }),
            "too_large"
        );
        assert!(reason(FloorChannelError::Refused("boom".into())).contains("boom"));
        assert!(reason(FloorChannelError::NoVerdict).contains("send_data_channel"));
    }
}
