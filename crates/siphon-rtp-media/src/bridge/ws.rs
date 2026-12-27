//! The async WebSocket transport that drives a [`BridgeSession`].
//!
//! [`run_bridge`] owns one WebSocket connection and pumps it against the session: it sends `start`
//! first, then on every tick emits an uplink audio frame (binary) and renders one downlink frame
//! to RTP; inbound binary frames feed playout, inbound text frames are control. RTP flows in/out
//! over `flume` channels the engine wires to a datapath redirect flow. Generic over the socket IO
//! so it tests over an in-memory duplex with no NIC.

use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::interval;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::bridge::audio::MAX_FRAME_SAMPLES;
use crate::bridge::protocol::ControlMessage;
use crate::bridge::session::BridgeSession;
use crate::bridge::taps::{TakenRecordingTaps, TapSide};
use crate::fanout::MediaSink;
use crate::leg::MAX_RTP_PACKET;

/// Uplink scratch: the longest L16 frame [`BridgeSession::tick`] can emit. The core folds a
/// multi-channel decode to mono at the codec boundary, so this is mono — 48 kHz × the engine's ptime
/// ceiling × 2 B ([`MAX_FRAME_SAMPLES`]) = 11520 B. Derived, not chosen: a fixed 4096 here silently
/// truncated (and, with the staging slot, muted) every leg past 42 ms at 48 kHz.
const UPLINK_CAP: usize = MAX_FRAME_SAMPLES * 2;
/// Downlink scratch: one rendered RTP packet — header plus the largest payload the leg will emit,
/// which is an MTU bound rather than a ptime one (see [`MAX_RTP_PACKET`]).
const DOWNLINK_CAP: usize = MAX_RTP_PACKET;

/// Errors from the WebSocket bridge transport.
#[derive(Debug, thiserror::Error)]
pub enum BridgeError {
    /// A WebSocket protocol/transport error.
    #[error("websocket: {0}")]
    WebSocket(#[from] tokio_tungstenite::tungstenite::Error),
    /// Serializing an outbound control message failed.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    /// A write to the peer did not complete within [`WS_WRITE_TIMEOUT`]: it stopped reading.
    #[error("websocket peer stopped reading (write blocked for {} ms)", WS_WRITE_TIMEOUT.as_millis())]
    WriteStalled,
}

/// How long one write to a WebSocket peer may stay blocked before the stream is given up on.
///
/// A write only blocks once the kernel's send buffer toward the peer is full, which at an audio
/// stream's rate takes a peer that has read nothing for a long while. Past that the peer is not
/// slow, it is stuck: a bridge blocked on it renders no audio to the caller and serves no request
/// from the engine, and a tee holds its frames. Ending the stream instead reports it to the
/// controller (`ws_bridge_ended` / `ws_tee_ended`, reason `transport_error`), which can act on it.
pub const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// The largest WebSocket message or frame the engine accepts from a bot it dialled. Audio arrives in
/// ptime-sized frames (at most [`crate::bridge::audio::MAX_FRAME_SAMPLES`] samples of L16, 11 520
/// bytes); this leaves room for a bot that batches a few hundred milliseconds, and no more, so a
/// peer cannot make a reactor thread buffer and decode a message of tens of megabytes.
pub const MAX_INBOUND_MESSAGE_BYTES: usize = 256 * 1024;

/// Send one message to a WebSocket peer, giving up after [`WS_WRITE_TIMEOUT`]. Every write a bridge
/// or a tee makes goes through here, so no stream can block on a peer for longer than that.
pub(crate) async fn send_within<W>(sink: &mut W, message: Message) -> Result<(), BridgeError>
where
    W: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    match tokio::time::timeout(WS_WRITE_TIMEOUT, sink.send(message)).await {
        Ok(sent) => Ok(sent?),
        Err(_) => Err(BridgeError::WriteStalled),
    }
}

/// Why a takeover bridge stopped, reported once when [`run_bridge`] returns.
///
/// The mirror of [`crate::bridge::TeeEndReason`], and for the same reason: a takeover bridge *is*
/// leg A's far side, so a bridge that ends without the controller asking is one-way audio on a live
/// call. The engine cannot report which end gave up unless the transport says so, and it can only
/// say so if this is a value rather than `()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeEndReason {
    /// The WS server closed the connection (RFC 6455 §5.5.1 close frame, or the stream just ended).
    ServerClosed,
    /// The WS server sent a `stop` control frame.
    ServerStopped,
    /// The call side went away — the RTP-in channel closed, or nothing is left to render RTP to.
    CallEnded,
}

/// Bound on a bridge's control mailbox. Control is a handful of messages per recording's
/// lifetime, never per frame, so this only has to absorb a burst.
pub const BRIDGE_CONTROL_QUEUE: usize = 16;

/// What the engine asks of a running bridge. The session is owned by [`run_bridge`]'s task, so this
/// mailbox is the only way to reach it — no shared state, no lock across the tick.
pub enum BridgeControl {
    /// Attach a recording sink to one party — see [`crate::bridge::taps`].
    AddRecordingTap {
        side: TapSide,
        sink: Box<dyn MediaSink>,
    },
    /// Detach and finish every recording sink tagged `tag`; `done` fires once they are gone, so a
    /// stop can wait for the file to close.
    RemoveRecordingTaps {
        tag: String,
        done: tokio::sync::oneshot::Sender<()>,
    },
    /// Hand every recording sink back, unfinished, to move it onto another media path.
    TakeRecordingTaps {
        reply: tokio::sync::oneshot::Sender<TakenRecordingTaps>,
    },
}

/// Run the bridge until the peer closes, a `stop` is received, or the RTP source ends.
///
/// `rtp_in` carries packets from the call (redirected by the datapath); `rtp_out` carries packets
/// the bridge renders back toward the call. `ptime` is the audio frame interval (e.g. 20 ms).
///
/// `control` is the engine's mailbox into the running session ([`BridgeControl`]); the bridge runs
/// on without it once every sender is gone.
///
/// The [`BridgeEndReason`] names which end ended it, so the engine can raise a `ws_bridge_ended`
/// that distinguishes "the controller detached it" from "the media server went away".
pub async fn run_bridge<S>(
    socket: WebSocketStream<S>,
    session: BridgeSession,
    rtp_in: flume::Receiver<Bytes>,
    rtp_out: flume::Sender<Bytes>,
    control: flume::Receiver<BridgeControl>,
    ptime: Duration,
) -> Result<BridgeEndReason, BridgeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let outcome = drive_bridge(socket, session, rtp_in, rtp_out, &control, ptime).await;
    // However the session ended, release what is still queued for it. The engine keeps a sender
    // for as long as the call is registered, and a flume queue lives while any sender does, so a
    // request left in it (a `done` or `reply` channel) would outlive this task and its requester
    // would wait for an answer that never comes. Dropping the message drops that channel, which
    // is the requester's "the bridge is gone". A peer that stops reading blocks the loop's writes
    // and leaves requests queued, so this is the normal case, not a corner one.
    for message in control.drain() {
        drop(message);
    }
    outcome
}

/// Bound on the whole closing handshake of a stream that is ending (`close_handshake`): a peer that
/// stopped reading, or that never answers the Close, must not keep it alive past this.
pub(crate) const CLOSE_HANDSHAKE_BOUND: Duration = Duration::from_secs(1);

/// End a stream the way RFC 6455 §7.1.1 asks: send a Close (§5.5.1), then wait for the peer's own,
/// so the TCP connection is not reset under audio the peer has yet to read (it would lose the Close,
/// and the `stop` before it). One bound, [`CLOSE_HANDSHAKE_BOUND`], covers the send and the wait,
/// and it returns as soon as the peer's Close arrives (or the stream is over). It runs in the
/// stream's own task, after the end is decided, so nothing that tears a call down waits on it.
pub(crate) async fn close_handshake<W, R>(sink: &mut W, stream: &mut R)
where
    W: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
    R: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    let _ = tokio::time::timeout(CLOSE_HANDSHAKE_BOUND, async {
        if sink.send(Message::Close(None)).await.is_err() {
            return;
        }
        while let Some(Ok(message)) = stream.next().await {
            if matches!(message, Message::Close(_)) {
                break;
            }
        }
    })
    .await;
}

async fn drive_bridge<S>(
    socket: WebSocketStream<S>,
    mut session: BridgeSession,
    rtp_in: flume::Receiver<Bytes>,
    rtp_out: flume::Sender<Bytes>,
    control: &flume::Receiver<BridgeControl>,
    ptime: Duration,
) -> Result<BridgeEndReason, BridgeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut sink, mut stream) = socket.split();

    // The first text frame announces the leg + audio format (mod_audio_fork handshake order).
    send_within(&mut sink, Message::text(session.start_message().to_json()?)).await?;

    let mut ticker = interval(ptime);
    let mut uplink = vec![0u8; UPLINK_CAP];
    let mut downlink = vec![0u8; DOWNLINK_CAP];
    // A closed mailbox completes `recv_async` immediately, every time; polled after that it would
    // spin the task. Once the engine has dropped its sender there is nothing more to hear.
    let mut control_open = true;

    let reason = loop {
        if session.is_stopped() {
            // A `stop` control frame arrived on a previous iteration and the session latched it.
            break BridgeEndReason::ServerStopped;
        }
        tokio::select! {
            incoming = stream.next() => match incoming {
                Some(Ok(Message::Binary(bytes))) => session.on_ws_binary(&bytes),
                Some(Ok(Message::Text(text))) => match ControlMessage::from_json(text.as_str()) {
                    Ok(control) => {
                        if let Some(reply) = session.on_control(control) {
                            send_within(&mut sink, Message::text(reply.to_json()?)).await?;
                        }
                    }
                    Err(error) => tracing::debug!(%error, "bridge ignoring malformed control frame"),
                },
                Some(Ok(Message::Close(_))) | None => break BridgeEndReason::ServerClosed,
                Some(Ok(_)) => {} // ping/pong/raw frames: handled by tungstenite or ignored
                Some(Err(error)) => return Err(error.into()),
            },
            message = control.recv_async(), if control_open => match message {
                Ok(message) => serve_control(&mut session, message),
                Err(_) => control_open = false,
            },
            received = rtp_in.recv_async() => match received {
                Ok(packet) => session.on_rtp(&packet),
                Err(_) => break BridgeEndReason::CallEnded, // RTP source gone (call torn down)
            },
            _ = ticker.tick() => {
                let result = session.tick(&mut uplink, &mut downlink);
                // Turn signals (speech_started/stopped) go out first, so the server reacts to a
                // barge-in or turn endpoint without waiting behind this tick's audio frame.
                while let Some(control) = session.next_control() {
                    send_within(&mut sink, Message::text(control.to_json()?)).await?;
                }
                if result.uplink_bytes > 0 {
                    send_within(&mut sink, Message::binary(uplink[..result.uplink_bytes].to_vec())).await?;
                }
                if result.downlink_bytes > 0 && rtp_out.send(Bytes::copy_from_slice(&downlink[..result.downlink_bytes])).is_err() {
                    break BridgeEndReason::CallEnded; // call side gone
                }
            },
        }
    };

    // The handshake can take its whole bound, and the loop above no longer reads the mailbox: the
    // requests are served here, so a recording stop or a move onto another path does not wait a
    // second on a bot that does not answer the Close.
    let handshake = close_handshake(&mut sink, &mut stream);
    tokio::pin!(handshake);
    loop {
        tokio::select! {
            () = &mut handshake => break,
            message = control.recv_async(), if control_open => match message {
                Ok(message) => serve_control(&mut session, message),
                Err(_) => control_open = false,
            },
        }
    }
    Ok(reason)
}

/// Answer one request of the engine's mailbox against the session.
fn serve_control(session: &mut BridgeSession, message: BridgeControl) {
    match message {
        BridgeControl::AddRecordingTap { side, sink } => session.add_recording_tap(side, sink),
        BridgeControl::RemoveRecordingTaps { tag, done } => {
            session.remove_recording_taps(&tag);
            let _ = done.send(());
        }
        BridgeControl::TakeRecordingTaps { reply } => {
            // A requester that went away drops the sinks, which ends their recordings: the same
            // outcome as a call ending under them.
            let _ = reply.send(session.take_recording_taps());
        }
    }
}

/// Let a stream's task finish its own closing handshake (`close_handshake`) without anything
/// waiting for it: the task is given `bound` and aborted past it. For the ends the engine causes (a
/// detach, a delete, a re-offer), whose reply and teardown must not depend on a bot answering a
/// Close. The watcher is bounded by `bound`, so it ends on its own; nothing is left holding the
/// socket longer than that.
pub fn finish_in_background<T: Send + 'static>(
    mut task: tokio::task::JoinHandle<T>,
    bound: Duration,
) {
    if task.is_finished() {
        return;
    }
    tokio::spawn(async move {
        if tokio::time::timeout(bound, &mut task).await.is_err() {
            task.abort();
            let _ = task.await;
        }
    });
}

/// How long a stream the engine ended is given to finish before it is aborted
/// ([`end_in_background`]): the closing handshake's own bound (`CLOSE_HANDSHAKE_BOUND`, one second,
/// send and wait together) with margin. A task held inside a write to a peer that stopped reading
/// (up to [`WS_WRITE_TIMEOUT`]) is cut at this bound instead, and sends no Close: that peer is not
/// reading anyway.
pub const STREAM_END_BOUND: Duration = Duration::from_secs(3);

/// End a stream from the engine's side: tell its task to stop (it sends the Close and waits for the
/// peer's own, `close_handshake`) and leave it to finish in the background
/// ([`finish_in_background`], [`STREAM_END_BOUND`]). Never waits.
pub fn end_in_background(
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
) {
    if let Some(stop) = stop {
        let _ = stop.send(());
    }
    if let Some(task) = task {
        finish_in_background(task, STREAM_END_BOUND);
    }
}

/// What the transports' tests share to check their closing handshake (RFC 6455 §7.1.1).
#[cfg(test)]
pub(crate) mod close_test_support {
    use super::CLOSE_HANDSHAKE_BOUND;
    use futures_util::StreamExt;
    use std::time::{Duration, Instant};
    use tokio_tungstenite::WebSocketStream;

    /// How long `ended` (a transport the engine has just told to end) takes to finish, against a bot
    /// that `answers` the engine's Close or never reads it.
    pub(crate) async fn time_the_close<T: Send + 'static>(
        bot: WebSocketStream<tokio::io::DuplexStream>,
        answers: bool,
        ended: tokio::task::JoinHandle<T>,
    ) -> Duration {
        // A bot that answers reads, so the Close is seen and answered (tungstenite replies as it
        // reads); one that does not is kept open and unread until the transport is done.
        let (reader, held) = if answers {
            let reader = tokio::spawn(async move {
                let mut bot = bot;
                while bot.next().await.is_some() {}
            });
            (Some(reader), None)
        } else {
            (None, Some(bot))
        };
        let started = Instant::now();
        tokio::time::timeout(Duration::from_secs(10), ended)
            .await
            .expect("the transport ends within the test bound")
            .expect("joined");
        let elapsed = started.elapsed();
        drop((reader, held));
        elapsed
    }

    /// A bot that never answers is waited for the whole bound and not past it; one that answers
    /// ends the stream at once.
    #[track_caller]
    pub(crate) fn assert_bounded(silent: Duration, answering: Duration) {
        assert!(
            silent >= CLOSE_HANDSHAKE_BOUND.mul_f32(0.9) && silent < CLOSE_HANDSHAKE_BOUND * 3,
            "a silent bot is waited for the bound ({CLOSE_HANDSHAKE_BOUND:?}), not less or much more: {silent:?}"
        );
        assert!(
            answering < CLOSE_HANDSHAKE_BOUND / 2,
            "a bot that answers the Close ends the stream early: {answering:?}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::protocol::{Direction, MediaFormat, StopData};
    use crate::bridge::{pcm_to_l16_le, BridgeSession};
    use crate::jitter::JitterBuffer;
    use crate::leg::MediaLeg;
    use crate::rtp::{write_packet, RtpHeader, RtpPacket};
    use siphon_rtp_codec::g711::G711;
    use tokio::time::timeout;
    use tokio_tungstenite::tungstenite::protocol::Role;

    fn session_fixture() -> BridgeSession {
        let leg = MediaLeg::new(
            Box::new(G711::ulaw()),
            Box::new(G711::ulaw()),
            JitterBuffer::new(1, 16),
            0x5555_6666,
            0,
        );
        BridgeSession::new(
            leg,
            MediaFormat::telephony_default(),
            "str_1",
            "call_1",
            Direction::Duplex,
            8,
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_start_frame_on_the_socket_carries_the_sessions_metadata() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_ws = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
        let client_ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
        let (_rtp_in_tx, rtp_in_rx) = flume::unbounded::<Bytes>();
        let (rtp_out_tx, _rtp_out_rx) = flume::unbounded::<Bytes>();
        let bridge = tokio::spawn(run_bridge(
            server_ws,
            session_fixture().with_metadata(Some(serde_json::json!({"reason": "breakout"}))),
            rtp_in_rx,
            rtp_out_tx,
            flume::bounded(1).1,
            Duration::from_millis(10),
        ));
        let (_client_tx, mut client_rx) = client_ws.split();
        let first = timeout(Duration::from_secs(2), client_rx.next())
            .await
            .expect("no timeout")
            .expect("some")
            .expect("ok");
        let Message::Text(text) = first else {
            panic!("first frame must be text, got {first:?}");
        };
        assert!(
            text.as_str()
                .contains(r#""metadata":{"reason":"breakout"}"#),
            "{text}"
        );
        match ControlMessage::from_json(text.as_str()).expect("start") {
            ControlMessage::Start(data) => {
                assert_eq!(
                    data.metadata,
                    Some(serde_json::json!({"reason": "breakout"}))
                );
            }
            other => panic!("expected start, got {other:?}"),
        }
        bridge.abort();
    }

    fn ulaw_packet(sequence: u16, byte: u8) -> Vec<u8> {
        let header = RtpHeader {
            marker: false,
            payload_type: 0,
            sequence,
            timestamp: u32::from(sequence) * 160,
            ssrc: 1,
        };
        let payload = [byte; 160];
        let mut buffer = vec![0u8; 172];
        let len = write_packet(&header, &payload, &mut buffer).expect("write");
        buffer.truncate(len);
        buffer
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bridge_pumps_audio_both_ways_over_websocket() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_ws = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
        let client_ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;

        let (rtp_in_tx, rtp_in_rx) = flume::unbounded::<Bytes>();
        let (rtp_out_tx, rtp_out_rx) = flume::unbounded::<Bytes>();
        let bridge = tokio::spawn(run_bridge(
            server_ws,
            session_fixture(),
            rtp_in_rx,
            rtp_out_tx,
            flume::bounded(1).1,
            Duration::from_millis(10),
        ));

        let (mut client_tx, mut client_rx) = client_ws.split();

        // 1. First frame is `start`.
        let first = timeout(Duration::from_secs(2), client_rx.next())
            .await
            .expect("no timeout")
            .expect("some")
            .expect("ok");
        match first {
            Message::Text(text) => assert!(matches!(
                ControlMessage::from_json(text.as_str()),
                Ok(ControlMessage::Start(_))
            )),
            other => panic!("expected start text frame, got {other:?}"),
        }

        // 2. Downlink: a binary L16 frame from the server is rendered to an RTP packet for the call.
        let mut l16 = [0u8; 320];
        pcm_to_l16_le(&[1000i16; 160], &mut l16);
        client_tx
            .send(Message::binary(l16.to_vec()))
            .await
            .expect("send binary");
        let rtp = timeout(Duration::from_secs(2), rtp_out_rx.recv_async())
            .await
            .expect("no timeout")
            .expect("rtp");
        let packet = RtpPacket::parse(&rtp).expect("parse rtp");
        assert_eq!(packet.payload.len(), 160);
        assert_eq!(packet.ssrc, 0x5555_6666);

        // 3. Uplink: an RTP packet from the call becomes a binary WS frame.
        rtp_in_tx
            .send(Bytes::from(ulaw_packet(7, 0xFF)))
            .expect("feed rtp");
        let mut got_uplink = false;
        for _ in 0..10 {
            let frame = timeout(Duration::from_secs(1), client_rx.next())
                .await
                .expect("no timeout")
                .expect("some")
                .expect("ok");
            if let Message::Binary(bytes) = frame {
                assert_eq!(bytes.len(), 320, "8k/20ms L16 uplink");
                got_uplink = true;
                break;
            }
        }
        assert!(got_uplink, "expected an uplink binary frame");

        // 4. `stop` ends the bridge.
        let stop = ControlMessage::Stop(StopData {
            stream_id: "str_1".into(),
            reason: "done".into(),
        });
        client_tx
            .send(Message::text(stop.to_json().expect("json")))
            .await
            .expect("send stop");
        let outcome = timeout(Duration::from_secs(2), bridge).await.expect("join");
        assert_eq!(
            outcome.expect("task").expect("clean exit"),
            BridgeEndReason::ServerStopped,
            "a `stop` frame is reported as the server stopping it, not as a generic clean exit"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bridge_reports_the_server_closing_the_connection() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_ws = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
        let client_ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;

        let (_rtp_in_tx, rtp_in_rx) = flume::unbounded::<Bytes>();
        let (rtp_out_tx, _rtp_out_rx) = flume::unbounded::<Bytes>();
        let bridge = tokio::spawn(run_bridge(
            server_ws,
            session_fixture(),
            rtp_in_rx,
            rtp_out_tx,
            flume::bounded(1).1,
            Duration::from_millis(10),
        ));

        let (mut client_tx, _client_rx) = client_ws.split();
        client_tx
            .send(Message::Close(None))
            .await
            .expect("send close");

        let outcome = timeout(Duration::from_secs(2), bridge).await.expect("join");
        assert_eq!(
            outcome.expect("task").expect("clean exit"),
            BridgeEndReason::ServerClosed,
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bridge_reports_the_call_going_away() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_ws = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
        let _client_ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;

        let (rtp_in_tx, rtp_in_rx) = flume::unbounded::<Bytes>();
        let (rtp_out_tx, _rtp_out_rx) = flume::unbounded::<Bytes>();
        let bridge = tokio::spawn(run_bridge(
            server_ws,
            session_fixture(),
            rtp_in_rx,
            rtp_out_tx,
            flume::bounded(1).1,
            Duration::from_millis(10),
        ));

        drop(rtp_in_tx); // the call's redirect went away — teardown, not the server's doing
        let outcome = timeout(Duration::from_secs(2), bridge).await.expect("join");
        assert_eq!(
            outcome.expect("task").expect("clean exit"),
            BridgeEndReason::CallEnded,
        );
    }

    fn session_fixture_vad() -> BridgeSession {
        let leg = MediaLeg::new(
            Box::new(G711::ulaw()),
            Box::new(G711::ulaw()),
            JitterBuffer::new(1, 16),
            0x5555_6666,
            0,
        );
        BridgeSession::new(
            leg,
            MediaFormat::telephony_default(),
            "str_1",
            "call_1",
            Direction::Duplex,
            8,
        )
        .with_vad(1_000_000, 3, true)
    }

    fn ulaw_packet_pcm(sequence: u16, pcm: &[i16]) -> Vec<u8> {
        use siphon_rtp_codec::Encoder as _;
        let mut encoder = G711::ulaw();
        let mut payload = [0u8; 160];
        let len = encoder.encode(pcm, &mut payload).expect("encode");
        let header = RtpHeader {
            marker: false,
            payload_type: 0,
            sequence,
            timestamp: u32::from(sequence) * 160,
            ssrc: 1,
        };
        let mut buffer = vec![0u8; 12 + len];
        let written = write_packet(&header, &payload[..len], &mut buffer).expect("write");
        buffer.truncate(written);
        buffer
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bridge_emits_speech_started_over_websocket_on_uplink_speech() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_ws = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
        let client_ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;

        let (rtp_in_tx, rtp_in_rx) = flume::unbounded::<Bytes>();
        let (rtp_out_tx, _rtp_out_rx) = flume::unbounded::<Bytes>();
        let bridge = tokio::spawn(run_bridge(
            server_ws,
            session_fixture_vad(),
            rtp_in_rx,
            rtp_out_tx,
            flume::bounded(1).1,
            Duration::from_millis(10),
        ));

        let (_client_tx, mut client_rx) = client_ws.split();

        // Drain the leading `start` text frame.
        let first = timeout(Duration::from_secs(2), client_rx.next())
            .await
            .expect("no timeout")
            .expect("some")
            .expect("ok");
        assert!(matches!(first, Message::Text(_)), "first frame is start");

        // The caller starts talking: several loud uplink frames.
        for sequence in 0..4 {
            rtp_in_tx
                .send(Bytes::from(ulaw_packet_pcm(sequence, &[4000i16; 160])))
                .expect("feed rtp");
        }

        // A `speech_started` text frame must surface among the WS frames the server receives.
        let mut got_speech_started = false;
        for _ in 0..30 {
            let frame = timeout(Duration::from_secs(1), client_rx.next())
                .await
                .expect("no timeout")
                .expect("some")
                .expect("ok");
            if let Message::Text(text) = frame {
                if matches!(
                    ControlMessage::from_json(text.as_str()),
                    Ok(ControlMessage::SpeechStarted(_))
                ) {
                    got_speech_started = true;
                    break;
                }
            }
        }
        assert!(got_speech_started, "expected a speech_started text frame");

        drop(rtp_in_tx); // ends the bridge (RTP source gone)
        let _ = timeout(Duration::from_secs(2), bridge).await;
    }

    /// A recording sink that counts the non-silent frames it hears and whether it was finished.
    struct CountingSink {
        loud_frames: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        finished: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl MediaSink for CountingSink {
        fn write_pcm(&mut self, pcm: &[i16]) {
            if pcm.iter().any(|&sample| sample.unsigned_abs() > 500) {
                self.loud_frames
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
        fn finish(&mut self) {
            self.finished
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        fn tag(&self) -> Option<&str> {
            Some("rec-1")
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_recording_tap_sent_to_a_running_bridge_hears_both_parties() {
        use std::sync::atomic::Ordering;
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_ws = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
        let client_ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
        let (rtp_in_tx, rtp_in_rx) = flume::unbounded::<Bytes>();
        let (rtp_out_tx, _rtp_out_rx) = flume::unbounded::<Bytes>();
        let (control_tx, control_rx) = flume::bounded(BRIDGE_CONTROL_QUEUE);
        let bridge = tokio::spawn(run_bridge(
            server_ws,
            session_fixture(),
            rtp_in_rx,
            rtp_out_tx,
            control_rx,
            Duration::from_millis(10),
        ));

        let counters = |side| {
            let loud = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            control_tx
                .send(BridgeControl::AddRecordingTap {
                    side,
                    sink: Box::new(CountingSink {
                        loud_frames: loud.clone(),
                        finished: finished.clone(),
                    }),
                })
                .expect("control");
            (loud, finished)
        };
        let (caller_loud, caller_finished) = counters(TapSide::Caller);
        let (heard_loud, heard_finished) = counters(TapSide::Heard);

        let (mut client_tx, _client_rx) = client_ws.split();
        let mut l16 = [0u8; 320];
        pcm_to_l16_le(&[1000i16; 160], &mut l16);
        for sequence in 0..5u16 {
            // µ-law 0x00 is the loudest negative level (ITU-T G.711).
            rtp_in_tx
                .send(Bytes::from(ulaw_packet(sequence, 0x00)))
                .expect("feed rtp");
            client_tx
                .send(Message::binary(l16.to_vec()))
                .await
                .expect("downlink");
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            caller_loud.load(Ordering::SeqCst) > 0,
            "the caller tap hears the caller"
        );
        assert!(
            heard_loud.load(Ordering::SeqCst) > 0,
            "the heard tap hears the bot"
        );

        let (done, finished) = tokio::sync::oneshot::channel();
        control_tx
            .send(BridgeControl::RemoveRecordingTaps {
                tag: "rec-1".into(),
                done,
            })
            .expect("control");
        timeout(Duration::from_secs(2), finished)
            .await
            .expect("no timeout")
            .expect("removed");
        assert!(caller_finished.load(Ordering::SeqCst));
        assert!(heard_finished.load(Ordering::SeqCst));

        let (reply, taken) = tokio::sync::oneshot::channel();
        control_tx
            .send(BridgeControl::TakeRecordingTaps { reply })
            .expect("control");
        let (callers, heards) = timeout(Duration::from_secs(2), taken)
            .await
            .expect("no timeout")
            .expect("taken");
        assert!(
            callers.is_empty() && heards.is_empty(),
            "nothing left after the removal"
        );

        // Dropping the engine's sender must not spin or end the bridge: RTP still flows.
        drop(control_tx);
        rtp_in_tx
            .send(Bytes::from(ulaw_packet(9, 0x00)))
            .expect("bridge still running");
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !bridge.is_finished(),
            "a closed control mailbox does not end the bridge"
        );
        bridge.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_queued_behind_a_stalled_peer_is_released_when_the_bridge_ends() {
        // The peer stops reading, so the bridge blocks writing to it and stops hearing the engine.
        // A request queued in that window must not outlive the bridge: the engine still holds a
        // sender, so a flume queue keeps every message in it alive after the receiver is gone, and
        // a reply channel inside one would never resolve.
        let (client_io, server_io) = tokio::io::duplex(256);
        let server_ws = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
        let client_ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
        let (rtp_in_tx, rtp_in_rx) = flume::unbounded::<Bytes>();
        let (rtp_out_tx, _rtp_out_rx) = flume::unbounded::<Bytes>();
        let (control_tx, control_rx) = flume::bounded(BRIDGE_CONTROL_QUEUE);
        let bridge = tokio::spawn(run_bridge(
            server_ws,
            session_fixture(),
            rtp_in_rx,
            rtp_out_tx,
            control_rx,
            Duration::from_millis(10),
        ));
        // Caller audio, so every tick has an uplink frame for a peer that reads nothing.
        for sequence in 0..20u16 {
            rtp_in_tx
                .send(Bytes::from(ulaw_packet(sequence, 0x00)))
                .expect("feed rtp");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let (done, removed) = tokio::sync::oneshot::channel();
        control_tx
            .send(BridgeControl::RemoveRecordingTaps {
                tag: "rec-1".into(),
                done,
            })
            .expect("queued");
        let (reply, taken) = tokio::sync::oneshot::channel();
        control_tx
            .send(BridgeControl::TakeRecordingTaps { reply })
            .expect("queued");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!bridge.is_finished(), "the bridge is blocked on the peer");

        // The peer gives up.
        drop(client_ws);
        let ended = timeout(Duration::from_secs(2), bridge)
            .await
            .expect("the bridge ends with its peer")
            .expect("bridge task");
        assert!(
            ended.is_err(),
            "a write into a closed peer is a transport error"
        );
        assert!(
            timeout(Duration::from_secs(2), removed).await.is_ok(),
            "the queued removal resolves although the engine still holds a sender"
        );
        assert!(
            timeout(Duration::from_secs(2), taken).await.is_ok(),
            "the queued take resolves too"
        );
        drop(control_tx);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_bot_that_stops_reading_ends_the_bridge_rather_than_stalling_it() {
        // The bot keeps its socket open and reads nothing. Blocked on that write for good, the
        // bridge would stop rendering audio to the caller and stop serving its mailbox, and the
        // controller would never hear that the call has lost its far side.
        let (_client_io, server_io) = tokio::io::duplex(256);
        let server_ws = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
        let (rtp_in_tx, rtp_in_rx) = flume::unbounded::<Bytes>();
        let (rtp_out_tx, _rtp_out_rx) = flume::unbounded::<Bytes>();
        let (_control_tx, control_rx) = flume::bounded(BRIDGE_CONTROL_QUEUE);
        let bridge = tokio::spawn(run_bridge(
            server_ws,
            session_fixture(),
            rtp_in_rx,
            rtp_out_tx,
            control_rx,
            Duration::from_millis(10),
        ));
        for sequence in 0..20u16 {
            let _ = rtp_in_tx.send(Bytes::from(ulaw_packet(sequence, 0x00)));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let ended = timeout(WS_WRITE_TIMEOUT + Duration::from_secs(3), bridge)
            .await
            .expect("the bridge ends by itself")
            .expect("bridge task");
        assert!(
            matches!(ended, Err(BridgeError::WriteStalled)),
            "a stalled bot is a transport failure: {ended:?}"
        );
    }

    #[tokio::test]
    async fn the_close_handshake_waits_for_a_silent_peer_for_the_bound_and_no_longer() {
        use super::close_test_support::{assert_bounded, time_the_close};
        let mut elapsed = Vec::new();
        for answers in [false, true] {
            let (engine_io, bot_io) = tokio::io::duplex(64 * 1024);
            let engine = WebSocketStream::from_raw_socket(engine_io, Role::Client, None).await;
            let bot = WebSocketStream::from_raw_socket(bot_io, Role::Server, None).await;
            let ended = tokio::spawn(async move {
                let (mut sink, mut stream) = engine.split();
                close_handshake(&mut sink, &mut stream).await;
            });
            elapsed.push(time_the_close(bot, answers, ended).await);
        }
        assert_bounded(elapsed[0], elapsed[1]);
    }

    #[tokio::test]
    async fn the_close_handshake_of_a_peer_that_is_gone_returns_at_once() {
        let (engine_io, bot_io) = tokio::io::duplex(64 * 1024);
        let engine = WebSocketStream::from_raw_socket(engine_io, Role::Client, None).await;
        drop(bot_io);
        let (mut sink, mut stream) = engine.split();
        let started = std::time::Instant::now();
        close_handshake(&mut sink, &mut stream).await;
        assert!(started.elapsed() < CLOSE_HANDSHAKE_BOUND / 2);
    }

    /// A bridge that is ending (the call side went away) and waits on a peer that never answers the
    /// Close still serves what the engine asks of it: a recording stop is answered at once, not
    /// dropped and not held for the handshake's whole bound.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_bridge_waiting_for_the_close_still_serves_a_recording_stop() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_ws = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
        // The peer is held and never read: it never answers the Close.
        let _peer = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
        let (rtp_in_tx, rtp_in_rx) = flume::unbounded::<Bytes>();
        let (rtp_out_tx, _rtp_out_rx) = flume::unbounded::<Bytes>();
        let (control_tx, control_rx) = flume::bounded(BRIDGE_CONTROL_QUEUE);
        let bridge = tokio::spawn(run_bridge(
            server_ws,
            session_fixture(),
            rtp_in_rx,
            rtp_out_tx,
            control_rx,
            Duration::from_millis(10),
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(rtp_in_tx);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (done, removed) = tokio::sync::oneshot::channel();
        control_tx
            .send_async(BridgeControl::RemoveRecordingTaps {
                tag: "r".into(),
                done,
            })
            .await
            .expect("queued");
        let answered = timeout(Duration::from_millis(400), removed)
            .await
            .expect("answered well inside the closing handshake");
        assert!(answered.is_ok(), "served, not dropped");
        bridge.abort();
    }
}
