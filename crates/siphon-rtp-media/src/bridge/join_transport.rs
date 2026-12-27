//! The **transport** of a bot that joins (or whispers into) a running call: the bot's WebSocket, the
//! uplink it hears and the playout it speaks into ([`super::join`]).
//!
//! The uplink is a tee's ([`super::tee`]): both parties' decoded PCM feeds one shared mono
//! [`super::tee::TeeMixer`] (the saturating sum of the two) and its wire frames go out as binary
//! frames. The downlink is mono L16 at the wire rate: each binary frame is decoded once, here on the
//! transport task, and handed to a [`JoinPlayoutWriter`], which resamples it once per hearer into
//! that hearer's egress rate. The media actor never decodes or resamples the bot.
//!
//! A telephone-event a party sent is announced as a `dtmf` frame, tracked `inbound` for the offerer
//! and `outbound` for the answerer, as a tee labels its channels. The control frames the bot may send
//! are `clear` (flush what is queued) and `stop` (end the stream); anything else has nothing to act on
//! in a call the bot only listens to and speaks into.
//!
//! Every write is bounded by [`crate::bridge::WS_WRITE_TIMEOUT`]; a peer that stops reading ends the
//! stream with an error rather than holding the call's tasks.

use bytes::Bytes;
use futures_util::StreamExt;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::bridge::join::JoinPlayoutWriter;
use crate::bridge::protocol::{
    ControlMessage, Direction, DtmfData, MediaFormat, StartData, StopData,
};
use crate::bridge::ws::{close_handshake, send_within, BridgeError};
use crate::fanout::MediaSink;

/// Telephone-events queued for the transport at most; past it the oldest news is not worth keeping
/// and the newest is dropped (a digit is a few bytes, and the bound is only a guard on a stalled peer).
pub const JOIN_DTMF_QUEUE: usize = 32;

/// Why a join's transport ended, reported once when [`run_ws_join`] returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinEndReason {
    /// The bot closed the connection (or the stream just ended).
    ServerClosed,
    /// The bot sent a `stop` control frame.
    ServerStopped,
    /// The call side went away: every uplink sink was dropped.
    CallEnded,
    /// The engine ended the stream (a detach, a delete, a renegotiation it cannot follow): `stop` and
    /// a WebSocket Close were sent first, so the bot is told rather than cut off.
    EngineStopped,
}

/// Why the engine ends a join's stream, sent to the bot as the `reason` of its `stop` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinStopReason {
    /// A controller's detach.
    Detached,
    /// The call is being deleted.
    CallEnded,
    /// The stream cannot go on (a renegotiation it cannot follow, an actor that does not answer).
    TransportError,
}

impl JoinStopReason {
    /// The wire word, the same one the lifecycle event carries.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Detached => "detached",
            Self::CallEnded => "call_ended",
            Self::TransportError => "transport_error",
        }
    }
}

/// The channels a join's transport is driven through, bundled so the transport's signature stays
/// readable.
pub struct JoinStreams {
    /// The assembled mono uplink frames.
    pub frames: flume::Receiver<Vec<u8>>,
    /// Where a written frame's buffer goes back to.
    pub recycle: flume::Sender<Vec<u8>>,
    /// The parties' telephone-events.
    pub dtmf: flume::Receiver<JoinDtmf>,
    /// Fires (or is dropped) when the engine ends the stream.
    pub shutdown: tokio::sync::oneshot::Receiver<JoinStopReason>,
}

/// The scratch a decoded frame lives in is kept at most this long (samples): a frame of the longest
/// ptime at the highest wire rate, twice.
const SCRATCH_SAMPLES: usize = crate::bridge::audio::MAX_FRAME_SAMPLES * 2;

/// A telephone-event one party sent, on its way to the bot as a `dtmf` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinDtmf {
    /// `inbound` for the offerer, `outbound` for the answerer.
    pub track: &'static str,
    /// The digit (`0`-`9`, `*`, `#`, `A`-`D`).
    pub digit: char,
    /// The event's duration in milliseconds.
    pub duration_ms: u32,
}

/// One party's uplink fork: the tee sink that carries the party's decoded audio into the shared mono
/// mix, and the telephone-events it sends, which the sink forwards to the transport.
pub struct JoinUplinkSink<S: MediaSink> {
    inner: S,
    track: &'static str,
    dtmf: flume::Sender<JoinDtmf>,
    /// Set by the engine when this fork could not be taken off the actor: a sink the actor may carry
    /// onto a later actor must then be inert, never a second writer into a finished join's mix.
    retired: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl<S: MediaSink> JoinUplinkSink<S> {
    /// Wrap `inner` (a [`super::tee::WsTeeSink`] for the party), announcing its telephone-events on
    /// `dtmf` under `track`.
    #[must_use]
    pub fn new(
        inner: S,
        track: &'static str,
        dtmf: flume::Sender<JoinDtmf>,
        retired: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        Self {
            inner,
            track,
            dtmf,
            retired,
        }
    }

    fn is_retired(&self) -> bool {
        self.retired.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl<S: MediaSink> MediaSink for JoinUplinkSink<S> {
    fn write_pcm(&mut self, pcm: &[i16]) {
        if !self.is_retired() {
            self.inner.write_pcm(pcm);
        }
    }

    fn frame_undecodable(&mut self) {
        if !self.is_retired() {
            self.inner.frame_undecodable();
        }
    }

    fn on_dtmf(&mut self, digit: char, duration_ms: u32) {
        if self.is_retired() {
            return;
        }
        // Bounded and never blocking: the actor's tick must not wait on the bot's socket.
        let _ = self.dtmf.try_send(JoinDtmf {
            track: self.track,
            digit,
            duration_ms,
        });
    }

    fn finish(&mut self) {
        self.inner.finish();
    }

    fn tag(&self) -> Option<&str> {
        self.inner.tag()
    }
}

/// The `start` message of a join's stream: the tee's wire plan announced as [`Direction::Duplex`]
/// (the bot both hears the call and speaks into it), carrying the controller's opaque `metadata`.
#[must_use]
pub fn join_start_message(
    stream_id: &str,
    call_id: &str,
    format: MediaFormat,
    tracks: Vec<String>,
    metadata: Option<serde_json::Value>,
) -> ControlMessage {
    ControlMessage::Start(StartData {
        stream_id: stream_id.to_string(),
        call_id: call_id.to_string(),
        direction: Direction::Duplex,
        media: format,
        tracks,
        metadata,
    })
}

/// Run a join's transport until the bot closes, sends `stop`, or the call side goes away: send
/// `start`, write each assembled uplink frame as a binary frame (handing its buffer back through
/// `recycle`), announce each telephone-event, and feed every inbound binary frame (mono L16 little
/// endian at the wire rate) to `writer`. A `clear` flushes the playout queues. Whatever ended the
/// stream, what the bot had sent and the actor had not played is dropped before this returns.
///
/// Generic over the socket IO so it tests over an in-memory duplex.
///
/// # Errors
///
/// A WebSocket error, a failed `start` serialisation, or a write that stalled past the bound.
pub async fn run_ws_join<S>(
    socket: WebSocketStream<S>,
    start: ControlMessage,
    streams: JoinStreams,
    stream_id: &str,
    mut writer: JoinPlayoutWriter,
) -> Result<JoinEndReason, BridgeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let outcome = drive_ws_join(socket, start, streams, stream_id, &mut writer).await;
    writer.flush();
    outcome
}

async fn drive_ws_join<S>(
    socket: WebSocketStream<S>,
    start: ControlMessage,
    streams: JoinStreams,
    stream_id: &str,
    writer: &mut JoinPlayoutWriter,
) -> Result<JoinEndReason, BridgeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let JoinStreams {
        frames,
        recycle,
        dtmf,
        mut shutdown,
    } = streams;
    let (mut sink, mut stream) = socket.split();
    send_within(&mut sink, Message::text(start.to_json()?)).await?;

    // A frame may end anywhere: a half sample waits for its partner.
    let mut carry_byte: Option<u8> = None;
    let mut decoded: Vec<i16> = Vec::new();
    let mut dtmf_open = true;
    let reason = loop {
        tokio::select! {
            // In this order: the engine sends its stop before it lets go of the uplink, and the end
            // that closes the uplink must not win the race and be told as the call going away; the
            // uplink and the key presses come before what the bot sends, which must not starve them.
            biased;
            // The engine ends the stream: the bot is told (RFC 6455 §5.5.1 Close follows below).
            stopped = &mut shutdown => {
                // A sender dropped without a word is the call going away.
                let why = stopped.unwrap_or(JoinStopReason::CallEnded);
                let stop = ControlMessage::Stop(StopData {
                    stream_id: stream_id.to_string(),
                    reason: why.as_str().to_string(),
                });
                let _ = send_within(&mut sink, Message::text(stop.to_json()?)).await;
                break JoinEndReason::EngineStopped;
            }
            received = frames.recv_async() => match received {
                Ok(frame) => {
                    let result =
                        send_within(&mut sink, Message::binary(Bytes::copy_from_slice(&frame))).await;
                    let _ = recycle.send(frame);
                    result?;
                }
                Err(_) => break JoinEndReason::CallEnded,
            },
            press = dtmf.recv_async(), if dtmf_open => match press {
                Ok(press) => {
                    let message = ControlMessage::Dtmf(DtmfData {
                        stream_id: stream_id.to_string(),
                        digit: press.digit.to_string(),
                        track: press.track.to_string(),
                        duration_ms: press.duration_ms,
                    });
                    send_within(&mut sink, Message::text(message.to_json()?)).await?;
                }
                // Every sender is gone: the uplink arm reports the call's end.
                Err(_) => dtmf_open = false,
            },
            incoming = stream.next() => match incoming {
                Some(Ok(Message::Binary(bytes))) => {
                    decode_frame(&bytes, &mut carry_byte, &mut decoded);
                    writer.push_frame(&decoded);
                    // A message is capped at the dial ([`crate::bridge::ws::MAX_INBOUND_MESSAGE_BYTES`]);
                    // what a large one grew the scratch to is not kept.
                    if decoded.capacity() > SCRATCH_SAMPLES {
                        decoded = Vec::new();
                    }
                }
                Some(Ok(Message::Text(text))) => match ControlMessage::from_json(text.as_str()) {
                    Ok(ControlMessage::Stop(_)) => break JoinEndReason::ServerStopped,
                    Ok(ControlMessage::Clear(_)) => {
                        carry_byte = None;
                        writer.flush();
                    }
                    Ok(_) => {}
                    Err(error) => tracing::debug!(%error, "ws join ignoring malformed control frame"),
                },
                Some(Ok(Message::Close(_))) | None => break JoinEndReason::ServerClosed,
                Some(Ok(_)) => {} // ping / pong: handled by tungstenite
                Some(Err(error)) => return Err(error.into()),
            },
        }
    };
    // Whatever ended the stream: before the closing handshake, which can take a second, what the
    // bot said and the actor has not played goes, so nothing plays after the end is reported.
    writer.flush();
    close_handshake(&mut sink, &mut stream).await;
    Ok(reason)
}

/// Decode a binary frame into `decoded` (cleared first), joining a half sample left over from the
/// previous frame with the first byte of this one.
fn decode_frame(bytes: &[u8], carry_byte: &mut Option<u8>, decoded: &mut Vec<i16>) {
    decoded.clear();
    let mut bytes = bytes;
    if let Some(low) = carry_byte.take() {
        let Some((&high, rest)) = bytes.split_first() else {
            *carry_byte = Some(low);
            return;
        };
        decoded.push(i16::from_le_bytes([low, high]));
        bytes = rest;
    }
    let (pairs, tail) = bytes.as_chunks::<2>();
    decoded.extend(pairs.iter().map(|pair| i16::from_le_bytes(*pair)));
    *carry_byte = tail.first().copied();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::join::JoinBed;
    use crate::bridge::protocol::{ClearData, Encoding, Endianness, StopData};
    use crate::bridge::split::playout_chunk_samples;
    use crate::bridge::tee::{plan_ws_tee, TeeChannel, WsTeeSink};
    use futures_util::SinkExt;
    use std::time::Duration;
    use tokio::time::timeout;
    use tokio_tungstenite::tungstenite::protocol::Role;

    const BOUND: Duration = Duration::from_secs(10);

    fn mono_format(sample_rate: u32) -> MediaFormat {
        MediaFormat {
            encoding: Encoding::L16,
            sample_rate,
            channels: 1,
            bit_depth: 16,
            endianness: Endianness::Little,
            ptime: 20,
        }
    }

    struct Rig {
        bot: WebSocketStream<tokio::io::DuplexStream>,
        bed: JoinBed,
        mixer: std::sync::Arc<std::sync::Mutex<crate::bridge::tee::TeeMixer>>,
        dtmf: flume::Sender<JoinDtmf>,
        shutdown: Option<tokio::sync::oneshot::Sender<JoinStopReason>>,
        task: tokio::task::JoinHandle<Result<JoinEndReason, BridgeError>>,
    }

    async fn rig(metadata: Option<serde_json::Value>) -> Rig {
        let (engine_io, bot_io) = tokio::io::duplex(256 * 1024);
        let engine_ws = WebSocketStream::from_raw_socket(engine_io, Role::Client, None).await;
        let bot = WebSocketStream::from_raw_socket(bot_io, Role::Server, None).await;
        let plan = plan_ws_tee(mono_format(16_000), true, false);
        let (writer, reader, _) = JoinPlayoutWriter::new(16_000, 8_000, None).expect("writer");
        let bed = JoinBed::new(8_000, reader);
        let (dtmf, dtmf_rx) = flume::bounded(JOIN_DTMF_QUEUE);
        let start = join_start_message("ws-join", "call-1", plan.format, plan.tracks, metadata);
        let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
        let streams = JoinStreams {
            frames: plan.frames,
            recycle: plan.recycle,
            dtmf: dtmf_rx,
            shutdown: shutdown_rx,
        };
        let task =
            tokio::spawn(
                async move { run_ws_join(engine_ws, start, streams, "ws-join", writer).await },
            );
        Rig {
            bot,
            bed,
            mixer: plan.mixer,
            dtmf,
            shutdown: Some(shutdown),
            task,
        }
    }

    async fn next_text(bot: &mut WebSocketStream<tokio::io::DuplexStream>) -> serde_json::Value {
        loop {
            match timeout(BOUND, bot.next()).await.expect("within the bound") {
                Some(Ok(Message::Text(text))) => {
                    return serde_json::from_str(text.as_str()).expect("json");
                }
                Some(Ok(_)) => {}
                other => panic!("expected a text frame, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn start_is_a_duplex_mono_stream_carrying_the_metadata() {
        let mut rig = rig(Some(serde_json::json!({"reason": "coach"}))).await;
        let start = next_text(&mut rig.bot).await;
        assert_eq!(start["type"], "start");
        assert_eq!(start["data"]["direction"], "duplex");
        assert_eq!(start["data"]["media"]["channels"], 1);
        assert_eq!(start["data"]["media"]["sampleRate"], 16_000);
        assert_eq!(start["data"]["metadata"]["reason"], "coach");
        assert_eq!(start["data"]["streamId"], "ws-join");
        assert_eq!(
            start["data"]["tracks"],
            serde_json::json!(["inbound", "outbound"])
        );
        rig.bot.close(None).await.expect("close");
        let reason = timeout(BOUND, rig.task)
            .await
            .expect("bound")
            .expect("join");
        assert_eq!(reason.expect("clean end"), JoinEndReason::ServerClosed);
    }

    #[tokio::test]
    async fn a_start_without_metadata_omits_the_field() {
        let mut rig = rig(None).await;
        let start = next_text(&mut rig.bot).await;
        assert!(start["data"].get("metadata").is_none(), "{start}");
        rig.task.abort();
    }

    #[tokio::test]
    async fn both_parties_are_summed_into_one_mono_uplink_frame() {
        let mut rig = rig(None).await;
        let _ = next_text(&mut rig.bot).await;
        let mut caller = WsTeeSink::new(TeeChannel::Caller, rig.mixer.clone(), "join", None);
        let mut callee = WsTeeSink::new(TeeChannel::Callee, rig.mixer.clone(), "join", None);
        caller.write_pcm(&[1_000i16; 320]);
        callee.write_pcm(&[250i16; 320]);
        let frame = loop {
            match timeout(BOUND, rig.bot.next()).await.expect("bound") {
                Some(Ok(Message::Binary(bytes))) => break bytes,
                Some(Ok(_)) => {}
                other => panic!("expected the uplink frame, got {other:?}"),
            }
        };
        assert_eq!(frame.len(), 640, "16 kHz, 20 ms, mono L16");
        assert_eq!(i16::from_le_bytes([frame[0], frame[1]]), 1_250);
        rig.task.abort();
    }

    #[tokio::test]
    async fn the_bots_audio_is_decoded_once_and_queued_at_the_hearers_rate() {
        let mut rig = rig(None).await;
        let _ = next_text(&mut rig.bot).await;
        // 40 ms at 16 kHz, one constant; sent in two frames split mid-sample.
        let mut bytes = Vec::new();
        for _ in 0..640 {
            bytes.extend_from_slice(&3_000i16.to_le_bytes());
        }
        rig.bot
            .send(Message::binary(bytes[..101].to_vec()))
            .await
            .expect("send");
        rig.bot
            .send(Message::binary(bytes[101..].to_vec()))
            .await
            .expect("send");
        let mut frame = vec![0i16; playout_chunk_samples(8_000)];
        for _ in 0..500 {
            if rig.bed.refill() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(rig.bed.mix_into(&mut frame), "bot audio reached the bed");
        let steady = &frame[frame.len() / 2..];
        assert!(
            steady.iter().all(|sample| (2_500..=3_500).contains(sample)),
            "a constant stays a constant through the resampler: {steady:?}"
        );
        rig.task.abort();
    }

    #[tokio::test]
    async fn a_telephone_event_is_announced_as_a_dtmf_frame_on_its_track() {
        let mut rig = rig(None).await;
        let _ = next_text(&mut rig.bot).await;
        rig.dtmf
            .send(JoinDtmf {
                track: "outbound",
                digit: '5',
                duration_ms: 120,
            })
            .expect("queued");
        let message = next_text(&mut rig.bot).await;
        assert_eq!(message["type"], "dtmf");
        assert_eq!(message["data"]["digit"], "5");
        assert_eq!(message["data"]["track"], "outbound");
        assert_eq!(message["data"]["durationMs"], 120);
        assert_eq!(message["data"]["streamId"], "ws-join");
        rig.task.abort();
    }

    #[tokio::test]
    async fn clear_flushes_what_is_queued_and_stop_ends_the_stream() {
        let mut rig = rig(None).await;
        let _ = next_text(&mut rig.bot).await;
        let pcm = vec![2_000i16; 320 * 5];
        let bytes: Vec<u8> = pcm.iter().flat_map(|sample| sample.to_le_bytes()).collect();
        rig.bot.send(Message::binary(bytes)).await.expect("send");
        let clear = ControlMessage::Clear(ClearData {
            stream_id: "ws-join".into(),
            play_id: None,
            reason: None,
        });
        rig.bot
            .send(Message::text(clear.to_json().expect("json")))
            .await
            .expect("send");
        let stop = ControlMessage::Stop(StopData {
            stream_id: "ws-join".into(),
            reason: "done".into(),
        });
        rig.bot
            .send(Message::text(stop.to_json().expect("json")))
            .await
            .expect("send");
        let reason = timeout(BOUND, rig.task)
            .await
            .expect("bound")
            .expect("join");
        assert_eq!(reason.expect("clean end"), JoinEndReason::ServerStopped);
        assert!(!rig.bed.refill(), "the stream's end flushed the queue");
    }

    #[test]
    fn a_half_sample_waits_for_its_partner_in_the_next_frame() {
        let mut carry = None;
        let mut decoded = Vec::new();
        decode_frame(&[0x34, 0x12, 0x78], &mut carry, &mut decoded);
        assert_eq!(decoded, [0x1234]);
        assert_eq!(carry, Some(0x78));
        decode_frame(&[0x56], &mut carry, &mut decoded);
        assert_eq!(decoded, [0x5678]);
        assert_eq!(carry, None);
        decode_frame(&[0x01], &mut carry, &mut decoded);
        assert!(decoded.is_empty());
        decode_frame(&[], &mut carry, &mut decoded);
        assert_eq!(carry, Some(0x01), "an empty frame keeps the half sample");
    }

    #[tokio::test]
    async fn the_uplink_sink_forwards_audio_and_tags_without_blocking_on_dtmf() {
        let plan = plan_ws_tee(mono_format(8_000), true, false);
        let (sender, receiver) = flume::bounded(1);
        let inner = WsTeeSink::new(TeeChannel::Caller, plan.mixer.clone(), "join-tag", None);
        let retired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut sink = JoinUplinkSink::new(inner, "inbound", sender, retired);
        assert_eq!(sink.tag(), Some("join-tag"));
        sink.on_dtmf('1', 80);
        sink.on_dtmf('2', 80); // the queue is full: dropped, never blocked
        assert_eq!(receiver.try_iter().count(), 1);
    }

    #[test]
    fn a_retired_uplink_sink_writes_and_announces_nothing() {
        let plan = plan_ws_tee(mono_format(8_000), true, false);
        let (sender, receiver) = flume::bounded(4);
        let inner = WsTeeSink::new(TeeChannel::Caller, plan.mixer.clone(), "join-tag", None);
        let retired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut sink = JoinUplinkSink::new(inner, "inbound", sender, retired.clone());
        retired.store(true, std::sync::atomic::Ordering::Release);
        sink.write_pcm(&[1000i16; 160]);
        sink.on_dtmf('1', 80);
        assert_eq!(
            receiver.try_iter().count(),
            0,
            "no press from a retired fork"
        );
        assert!(
            plan.frames.try_recv().is_err(),
            "no audio from a retired fork"
        );
    }

    #[tokio::test]
    async fn an_engine_shutdown_tells_the_bot_stop_and_closes_politely() {
        let mut rig = rig(None).await;
        let _start = next_text(&mut rig.bot).await;
        rig.shutdown
            .take()
            .expect("a shutdown handle")
            .send(JoinStopReason::TransportError)
            .expect("the transport listens");
        let mut stopped = false;
        let mut closed = false;
        while let Ok(Some(Ok(message))) = timeout(BOUND, rig.bot.next()).await {
            match message {
                Message::Text(text) => {
                    stopped |= serde_json::from_str::<serde_json::Value>(text.as_str()).is_ok_and(
                        |frame| {
                            frame["type"] == "stop" && frame["data"]["reason"] == "transport_error"
                        },
                    );
                }
                Message::Close(_) => {
                    closed = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(stopped, "a stop frame before the close");
        assert!(closed, "a WebSocket Close frame");
        let reason = timeout(BOUND, rig.task)
            .await
            .expect("ends")
            .expect("joined");
        assert_eq!(reason.expect("clean end"), JoinEndReason::EngineStopped);
    }

    /// The engine sends its stop and lets go of the uplink in the same breath (a delete drops the
    /// join's sinks right after): the bot is told the stop, not that the call went away.
    #[tokio::test]
    async fn a_stop_sent_as_the_uplink_closes_is_still_told_to_the_bot() {
        for _ in 0..20 {
            let mut rig = rig(None).await;
            let _start = next_text(&mut rig.bot).await;
            let Rig {
                mut bot,
                mixer,
                shutdown,
                task,
                ..
            } = rig;
            drop(mixer);
            shutdown
                .expect("a shutdown handle")
                .send(JoinStopReason::Detached)
                .expect("the transport listens");
            let stop = next_text(&mut bot).await;
            assert_eq!(stop["type"], "stop");
            assert_eq!(stop["data"]["reason"], "detached");
            drop(bot);
            let _ = timeout(BOUND, task).await;
        }
    }

    /// However the stream ends, what the bot said and has not been played goes before the closing
    /// handshake, which a bot that never answers holds for a second.
    #[tokio::test]
    async fn the_queued_bot_audio_is_dropped_before_the_closing_handshake() {
        let mut rig = rig(None).await;
        let _start = next_text(&mut rig.bot).await;
        for _ in 0..5 {
            rig.bot
                .send(Message::binary(vec![0x10u8; 640]))
                .await
                .expect("bot sends");
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while rig.bed.reader().queued() == 0 {
            assert!(std::time::Instant::now() < deadline, "audio queued");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        rig.shutdown
            .take()
            .expect("a shutdown handle")
            .send(JoinStopReason::Detached)
            .expect("the transport listens");
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            !rig.task.is_finished(),
            "still inside the closing handshake"
        );
        assert_eq!(rig.bed.reader().queued(), 0, "nothing plays after the stop");
    }

    /// RFC 6455 §7.1.1: after the engine ends the stream it waits for the bot's Close, at most one
    /// second, and not at all when the bot has answered.
    #[tokio::test]
    async fn the_close_handshake_is_bounded_and_returns_early_when_the_bot_answers() {
        use crate::bridge::ws::close_test_support::{assert_bounded, time_the_close};
        let mut elapsed = Vec::new();
        for answers in [false, true] {
            let mut rig = rig(None).await;
            let _start = next_text(&mut rig.bot).await;
            rig.shutdown
                .take()
                .expect("a shutdown handle")
                .send(JoinStopReason::Detached)
                .expect("the transport listens");
            elapsed.push(time_the_close(rig.bot, answers, rig.task).await);
        }
        assert_bounded(elapsed[0], elapsed[1]);
    }
}
