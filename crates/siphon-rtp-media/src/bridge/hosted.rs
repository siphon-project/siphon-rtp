//! The **hosted bridge**: a WebSocket bot for one party of a call whose legs stay in the media actor.
//!
//! The standalone bridge ([`super::session`]) owns a [`crate::leg::MediaLeg`] and is the party's far
//! side. This shell owns no leg at all. The call's media actor keeps the party's leg (keys, source
//! gate, latch, ICE) and talks to the shell through bounded queues, so there is nothing here to
//! move, re-key or re-latch:
//!
//! - **uplink**: the actor's fan-out feeds the party's *decoded* ingress to a [`HostedUplinkSink`], one
//!   call per decoded packet, in the party's own sample rate and in whatever packet length the peer
//!   chose (10, 20, 30, 40 ms and so on). The sink converts to the wire rate ([`hosted_uplink`]) and the
//!   shell accumulates **samples**, then takes exactly one ptime per tick, so the cadence of the
//!   packets never decides the cadence of the audio. The accumulator is bounded at
//!   [`HOSTED_UPLINK_BOUND_MS`] and drops the oldest *samples* beyond it (counted); buffers cycle through
//!   a spare queue, so the steady state allocates nothing. DTMF the actor detected arrives through
//!   [`MediaSink::on_dtmf`] on its own small queue and goes to the bot exactly as on the standalone
//!   bridge (RFC 4733 event, `dtmf` text frame).
//! - **downlink**: the bot's audio runs through the same [`BridgeCore`] the standalone bridge uses (NS,
//!   AEC, VAD, barge-in, `clear`/`mark`) at the wire rate, is converted to the party's rate by the shell
//!   and queued in a mono playout queue ([`super::split::playout_mono`], created at the **party's**
//!   rate) that the actor pops one 20 ms chunk of per tick and plays toward the party. An empty queue
//!   is silence, a full one drops the oldest chunk. The conversion is the shell's, on its own task: the
//!   actor's tick only pops a chunk that is already at the rate it encodes.
//! - **control**: [`HostedControl`], the actor's way to end the shell.
//!
//! # Rates
//!
//! Two rates meet here and each conversion has one owner. The party's decode and encode rate
//! (`party_rate_hz`, one number: they are equal for every codec on this path) is what the actor's fork
//! and playout speak. The wire rate is what the bot and [`BridgeCore`] speak. [`hosted_uplink`] builds
//! both converters from the same pair, and the party-rate playout queue with them, sized from the same
//! ptime ([`hosted_playout_chunks`]), so the queue cannot be built at the wrong rate. [`HostedBridge::new`]
//! refuses a core whose wire rate or ptime is not the one the uplink was built for, and the tick clock
//! is that same ptime.
//!
//! # Echo reference alignment
//!
//! The canceller's far-end reference is the downlink frame [`BridgeCore::tick`] drains, and that same
//! frame goes to the playout queue in the same tick. The actor pops it on its own tick, between zero
//! and one tick later (more with queue depth), so the reference leads the audio the party hears by
//! about one tick plus the network and the phone, and the echo comes back later still. The
//! canceller finds that constant lead with its bulk-delay search.
//!
//! Echo cancellation is verified only where the party rate equals the wire rate. With converting rates
//! (8 kHz party and 16 kHz wire, or the reverse) the linear-phase resamplers in both directions add a
//! pre-peak response that the estimator-aligned canceller does not cover, and it cancels little; that
//! depends on a canceller fix pending in `siphon-rtp-dsp`, shared with the standalone bridge.
//!
//! A *local barge-in* flushes the playout queue in the same tick, so the reference never names audio
//! the party was not about to hear more than one tick late.
//!
//! # Latency ratchet
//!
//! The shell takes one ptime per tick and the accumulator only ever drains, so a late packet (a tick
//! that found fewer than a ptime of samples) leaves the accumulator one frame deeper once the packet
//! arrives, and it stays that deep: the uplink is delayed by that frame from then on, up to the
//! [`HOSTED_UPLINK_BOUND_MS`] bound, past which the oldest samples are dropped and counted. This is
//! deliberate (a steady delay is cheaper for the canceller than a catch-up that skips audio) and it is
//! bounded; the canceller's delay search absorbs the step (see the slip test).
//!
//! # Ending
//!
//! The shell never touches a leg: it ends by returning a [`HostedEndReason`], and the engine decides
//! what that means for the call. Prefer [`HostedControl::Detach`] and awaiting the task over aborting
//! it: a detach closes the socket politely and reports a reason. An abort is still safe, because
//! dropping a [`HostedBridge`] flushes the playout queue, so no bot audio plays on.
//!
//! The sink must be **moved**, not recreated, when the actor re-taps the leg (a re-offer): its queues,
//! resampler history and counters are the stream, and a fresh sink would reset the converter and
//! strand the shell on an uplink nobody feeds. That holds only while the party rate is unchanged: the
//! sink's resampler, the playout queue's chunk size and the shell's downlink resampler are all fixed at
//! the party rate when [`hosted_uplink`] builds them. A re-offer that changes the party's rate must end
//! the shell ([`HostedControl::Detach`]) and build a new uplink, sink, playout reader and shell.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use siphon_rtp_dsp::Resampler;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::interval;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::bridge::audio::{BridgeCore, MAX_FRAME_SAMPLES};
use crate::bridge::protocol::ControlMessage;
use crate::bridge::split::{playout_mono, MonoPlayoutReader, MonoPlayoutWriter, PLAYOUT_CHUNK_MS};
use crate::bridge::wire_rate::{validate_wire_sample_rate, wire_resampler, WireRateError};
use crate::bridge::ws::{close_handshake, send_within, BridgeError};
use crate::fanout::MediaSink;

/// Most audio the uplink accumulator holds, in milliseconds. The actor and the shell run separate
/// clocks, so this absorbs their drift and a scheduling hiccup, and bounds how late the bot can hear
/// the party. Never below two ptimes.
pub const HOSTED_UPLINK_BOUND_MS: u32 = 100;

/// Decoded packets in flight between the actor and the shell. A packet can be as short as 5 ms, so this
/// covers the bound with room to spare; it only bounds the *queue*, the audio bound is
/// [`HOSTED_UPLINK_BOUND_MS`].
pub const HOSTED_UPLINK_MESSAGES: usize = 32;

/// Fewest playout chunks the actor's queue holds for the bot's audio (100 ms); see
/// [`hosted_playout_chunks`].
pub const HOSTED_PLAYOUT_CHUNKS: usize = 5;

/// Detected key presses queued between the actor and the shell. A press is a handful per call.
pub const HOSTED_DTMF_QUEUE: usize = 16;

/// Bound on the control mailbox: a detach, once.
pub const HOSTED_CONTROL_QUEUE: usize = 4;

/// Uplink scratch: the longest mono L16 frame the core can emit.
const UPLINK_CAP: usize = MAX_FRAME_SAMPLES * 2;

/// Playout chunks the actor's queue should hold for a shell ticking at `ptime_ms`: at least
/// [`HOSTED_PLAYOUT_CHUNKS`], and two ptimes of audio for a long ptime (a 60 ms core tick queues three
/// chunks at once, and the actor pops one per 20 ms).
#[must_use]
pub fn hosted_playout_chunks(ptime_ms: u32) -> usize {
    HOSTED_PLAYOUT_CHUNKS.max(2 * ptime_ms as usize / PLAYOUT_CHUNK_MS)
}

/// Why a hosted bridge could not be assembled.
#[derive(Debug, thiserror::Error)]
pub enum HostedError {
    /// The core runs at a different wire rate than the uplink was built for.
    #[error("the core's wire rate is {core_hz} Hz but the uplink converts to {uplink_hz} Hz")]
    WireRateMismatch {
        /// The core's advertised rate.
        core_hz: u32,
        /// The rate the uplink was built for.
        uplink_hz: u32,
    },
    /// The core ticks at a different ptime than the uplink was built for.
    #[error("the core's ptime is {core_ms} ms but the uplink was built for {uplink_ms} ms")]
    PtimeMismatch {
        /// The core's advertised ptime.
        core_ms: u8,
        /// The ptime the uplink was built for.
        uplink_ms: u8,
    },
}

/// Why [`run_hosted_bridge`] failed.
#[derive(Debug, thiserror::Error)]
pub enum HostedRunError {
    /// The pieces handed in do not fit together; nothing was sent.
    #[error(transparent)]
    Setup(#[from] HostedError),
    /// The socket failed.
    #[error(transparent)]
    Transport(#[from] BridgeError),
}

/// Counters of one hosted uplink, shared by the sink (actor side) and the shell.
#[derive(Debug, Default)]
pub struct HostedUplinkStats {
    dropped_frames: AtomicU64,
    dropped_samples: AtomicU64,
    dropped_dtmf: AtomicU64,
    fresh_buffers: AtomicU64,
    shell_gone: AtomicBool,
}

impl HostedUplinkStats {
    /// Decoded packets dropped because the queue between the actor and the shell was full: the shell
    /// was not running at all.
    #[must_use]
    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames.load(Ordering::Relaxed)
    }

    /// Samples (at the wire rate) dropped because the accumulator was past its bound: the shell fell
    /// behind the actor's clock.
    #[must_use]
    pub fn dropped_samples(&self) -> u64 {
        self.dropped_samples.load(Ordering::Relaxed)
    }

    /// Key presses dropped because the queue was full.
    #[must_use]
    pub fn dropped_dtmf(&self) -> u64 {
        self.dropped_dtmf.load(Ordering::Relaxed)
    }

    /// Packet buffers allocated after construction because the spare pool was empty. Zero in steady
    /// state: a rising value is a per-frame allocation on the hot path.
    #[must_use]
    pub fn fresh_buffers(&self) -> u64 {
        self.fresh_buffers.load(Ordering::Relaxed)
    }

    /// Whether the shell has ended (its [`HostedUplink`] is dropped). The actor drops the sink then.
    #[must_use]
    pub fn shell_gone(&self) -> bool {
        self.shell_gone.load(Ordering::Relaxed)
    }
}

/// The actor's end of the uplink: a [`MediaSink`] on the party's decoded ingress. Dropping it ends the
/// shell ([`HostedEndReason::CallEnded`]) once the queued audio has been delivered.
pub struct HostedUplinkSink {
    frames: flume::Sender<Vec<i16>>,
    /// A second receiver on `frames`, used only to drop the oldest packet when the queue is full.
    oldest: flume::Receiver<Vec<i16>>,
    spare_pool: flume::Receiver<Vec<i16>>,
    spare_return: flume::Sender<Vec<i16>>,
    dtmf: flume::Sender<(char, u32)>,
    stats: Arc<HostedUplinkStats>,
    /// Party rate to wire rate, or `None` when they are equal and the packet passes through.
    resampler: Option<Resampler>,
    resampled: Vec<i16>,
    buffer_samples: usize,
    tag: String,
}

/// The shell's end of the uplink, read once per tick.
pub struct HostedUplink {
    frames: flume::Receiver<Vec<i16>>,
    spare: flume::Sender<Vec<i16>>,
    dtmf: flume::Receiver<(char, u32)>,
    stats: Arc<HostedUplinkStats>,
    wire_rate_hz: u32,
    ptime_ms: u8,
    /// The party-rate playout queue's writer; the reader went to the actor.
    playout: MonoPlayoutWriter,
    /// Wire rate to party rate for the downlink, or `None` when they are equal.
    downlink_resampler: Option<Resampler>,
}

impl Drop for HostedUplink {
    fn drop(&mut self) {
        // The sink (held by the actor's fan-out) learns the shell is gone and stops queueing.
        self.stats.shell_gone.store(true, Ordering::Relaxed);
    }
}

/// An uplink for a party whose decoded audio runs at `party_rate_hz`, feeding a bot at `wire_rate_hz`:
/// the sink for the actor's fan-out (labelled `tag`, so the fan-out can detach it without disturbing a
/// recording on the same tap), the shell's end, and the actor's playout reader. The sink converts
/// `party_rate_hz` to the wire rate; the shell converts the bot's audio back and queues it for the
/// reader, which is therefore at `party_rate_hz` and sized from `ptime_ms` ([`hosted_playout_chunks`]).
/// The spare buffers are allocated here, so the first packets allocate nothing either.
///
/// # Errors
///
/// A wire rate the bridge cannot serve ([`validate_wire_sample_rate`]) or a conversion that cannot be built.
pub fn hosted_uplink(
    party_rate_hz: u32,
    wire_rate_hz: u32,
    ptime_ms: u8,
    tag: impl Into<String>,
) -> Result<(HostedUplinkSink, HostedUplink, MonoPlayoutReader), WireRateError> {
    validate_wire_sample_rate(wire_rate_hz)?;
    let resampler = wire_resampler(party_rate_hz, wire_rate_hz)?;
    let downlink_resampler = wire_resampler(wire_rate_hz, party_rate_hz)?;
    // A 40 ms packet at the wire rate fits without growing; a longer one grows its buffer once and the
    // pool keeps the larger buffer.
    let buffer_samples = (wire_rate_hz as usize / 1000 * 40).max(1);
    let (frames, shell_frames) = flume::bounded(HOSTED_UPLINK_MESSAGES);
    // One buffer in flight in the shell, one being filled, and the queue's worth.
    let pool = HOSTED_UPLINK_MESSAGES + 2;
    let (spare_return, spare_pool) = flume::bounded(pool);
    for _ in 0..pool {
        // A full pool is not an error: the bound is the channel's.
        let _ = spare_return.try_send(Vec::with_capacity(buffer_samples));
    }
    let (dtmf, shell_dtmf) = flume::bounded(HOSTED_DTMF_QUEUE);
    let (playout, reader) = playout_mono(
        party_rate_hz,
        hosted_playout_chunks(u32::from(ptime_ms.max(1))),
    );
    let stats = Arc::new(HostedUplinkStats::default());
    let sink = HostedUplinkSink {
        oldest: shell_frames.clone(),
        frames,
        spare_pool,
        spare_return: spare_return.clone(),
        dtmf,
        stats: Arc::clone(&stats),
        resampled: Vec::with_capacity(if resampler.is_some() {
            MAX_FRAME_SAMPLES
        } else {
            0
        }),
        resampler,
        buffer_samples,
        tag: tag.into(),
    };
    let uplink = HostedUplink {
        frames: shell_frames,
        spare: spare_return,
        dtmf: shell_dtmf,
        stats,
        wire_rate_hz,
        ptime_ms,
        playout,
        downlink_resampler,
    };
    Ok((sink, uplink, reader))
}

impl HostedUplinkSink {
    /// The uplink's counters.
    #[must_use]
    pub fn stats(&self) -> &Arc<HostedUplinkStats> {
        &self.stats
    }

    /// Whether the shell has ended. The actor drops the sink then; until it does, nothing is queued.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.stats.shell_gone()
    }
}

impl MediaSink for HostedUplinkSink {
    fn write_pcm(&mut self, pcm: &[i16]) {
        if self.is_closed() {
            return;
        }
        let samples: &[i16] = match self.resampler.as_mut() {
            Some(resampler) => {
                self.resampled.clear();
                resampler.process(pcm, &mut self.resampled);
                &self.resampled
            }
            None => pcm,
        };
        if samples.is_empty() {
            return;
        }
        let mut buffer = self.spare_pool.try_recv().unwrap_or_else(|_| {
            self.stats.fresh_buffers.fetch_add(1, Ordering::Relaxed);
            Vec::with_capacity(self.buffer_samples.max(samples.len()))
        });
        buffer.clear();
        buffer.extend_from_slice(samples);
        // `oldest` is a receiver on this very channel, so it never reads as disconnected: a send that
        // fails is a full queue, and the answer is always to drop the oldest packet.
        if let Err(flume::TrySendError::Full(buffer) | flume::TrySendError::Disconnected(buffer)) =
            self.frames.try_send(buffer)
        {
            if let Ok(oldest) = self.oldest.try_recv() {
                self.stats.dropped_frames.fetch_add(1, Ordering::Relaxed);
                let _ = self.spare_return.try_send(oldest);
            }
            if let Err(
                flume::TrySendError::Full(buffer) | flume::TrySendError::Disconnected(buffer),
            ) = self.frames.try_send(buffer)
            {
                self.stats.dropped_frames.fetch_add(1, Ordering::Relaxed);
                let _ = self.spare_return.try_send(buffer);
            }
        }
    }

    /// RFC 4733 §2.3 telephone-event press, forwarded to the bot as a `dtmf` frame.
    fn on_dtmf(&mut self, digit: char, duration_ms: u32) {
        if self.is_closed() {
            return;
        }
        if self.dtmf.try_send((digit, duration_ms)).is_err() {
            self.stats.dropped_dtmf.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                target: "siphon_rtp::media",
                "hosted bridge dropped a dtmf press: the shell is not draining its queue"
            );
        }
    }

    fn tag(&self) -> Option<&str> {
        Some(&self.tag)
    }
}

/// What one [`HostedBridge::tick`] produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostedTick {
    /// Bytes of cleaned little-endian L16 written to the caller's uplink buffer, 0 when less than a
    /// ptime of uplink audio had accumulated this tick.
    pub uplink_bytes: usize,
    /// The actor's side is gone: its sink was dropped and every queued sample delivered, or nobody is
    /// reading the playout queue any more.
    pub call_ended: bool,
}

/// The shell's synchronous state: one [`BridgeCore`] between the actor's queues and the socket.
/// [`run_hosted_bridge`] drives it; it is public so the per-tick cost is measurable without a socket.
///
/// Dropping it flushes the playout queue, so an aborted shell leaves no bot audio to play on.
pub struct HostedBridge {
    core: BridgeCore,
    uplink: HostedUplink,
    /// Uplink samples (wire rate) not yet taken by a tick, oldest first.
    ring: VecDeque<i16>,
    ring_bound: usize,
    /// One ptime of samples at the wire rate: what a tick takes from the ring.
    frame_samples: usize,
    stage: Vec<i16>,
    /// The core's downlink frame converted to the party's rate.
    downlink_scratch: Vec<i16>,
}

impl HostedBridge {
    /// A shell around `core` (already configured with NS/AEC/VAD, metadata and so on).
    ///
    /// # Errors
    ///
    /// [`HostedError`] when `core` runs at a rate or ptime other than the one `uplink` was built for.
    pub fn new(core: BridgeCore, uplink: HostedUplink) -> Result<Self, HostedError> {
        let format = core.format();
        if format.sample_rate != uplink.wire_rate_hz {
            return Err(HostedError::WireRateMismatch {
                core_hz: format.sample_rate,
                uplink_hz: uplink.wire_rate_hz,
            });
        }
        if format.ptime != uplink.ptime_ms {
            return Err(HostedError::PtimeMismatch {
                core_ms: format.ptime,
                uplink_ms: uplink.ptime_ms,
            });
        }
        let rate = format.sample_rate.max(8_000) as usize;
        let ptime = usize::from(format.ptime.max(1));
        let frame_samples = (rate * ptime / 1000).max(1);
        let bound_ms = (HOSTED_UPLINK_BOUND_MS as usize).max(2 * ptime);
        let ring_bound = rate / 1000 * bound_ms;
        Ok(Self {
            core,
            uplink,
            // The bound plus one longest packet (the ring is trimmed after every packet), so it never grows.
            ring: VecDeque::with_capacity(ring_bound + MAX_FRAME_SAMPLES),
            ring_bound,
            frame_samples,
            stage: vec![0i16; frame_samples],
            downlink_scratch: Vec::with_capacity(MAX_FRAME_SAMPLES),
        })
    }

    /// The `start` message to send as the first text frame.
    #[must_use]
    pub fn start_message(&self) -> ControlMessage {
        self.core.start_message()
    }

    /// Whether a `stop` was received.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.core.is_stopped()
    }

    /// Whether the uplink is actually echo-cancelled against what is played toward the party. Cancelling
    /// is only verified where the party rate equals the wire rate; see the module's "Echo reference
    /// alignment" section for the converting-rate caveat.
    #[must_use]
    pub fn cancels_uplink_echo(&self) -> bool {
        self.core.cancels_uplink_echo()
    }

    /// Take the next tick-originated control message for the server (turn signals, DTMF).
    pub fn next_control(&mut self) -> Option<ControlMessage> {
        self.core.next_control()
    }

    /// Feed an inbound binary frame (the bot's audio, L16 little-endian).
    pub fn on_ws_binary(&mut self, bytes: &[u8]) {
        self.core.on_ws_binary(bytes);
    }

    /// Handle an inbound control frame. A `clear` also drops what the bot already queued toward the
    /// party, or it would play on after the bot asked to stop.
    pub fn on_control(&mut self, message: ControlMessage) -> Option<ControlMessage> {
        if matches!(message, ControlMessage::Clear(_)) {
            self.uplink.playout.flush();
        }
        self.core.on_control(message)
    }

    /// Advance one ptime: queue the actor's key presses for the bot, move the actor's packets into the
    /// accumulator, take exactly one ptime of samples from it (when there is one), run the core
    /// (cleaning into `uplink_out`), and hand the frame the core drained for the party to the playout
    /// queue. Allocation-free in steady state.
    pub fn tick(&mut self, uplink_out: &mut [u8]) -> HostedTick {
        while let Ok((digit, duration_ms)) = self.uplink.dtmf.try_recv() {
            self.core.queue_dtmf(digit, duration_ms);
        }
        let mut disconnected = false;
        loop {
            match self.uplink.frames.try_recv() {
                Ok(packet) => {
                    self.ring.extend(packet.iter().copied());
                    // A full spare queue means the buffer is surplus: drop it.
                    let _ = self.uplink.spare.try_send(packet);
                    // Trim after every packet, so the ring never holds more than the bound plus one
                    // packet, however many a stalled shell finds queued. Late audio is worth less than
                    // current audio: past the bound the oldest samples go.
                    let excess = self.ring.len().saturating_sub(self.ring_bound);
                    if excess > 0 {
                        self.ring.drain(..excess);
                        self.uplink
                            .stats
                            .dropped_samples
                            .fetch_add(excess as u64, Ordering::Relaxed);
                    }
                }
                Err(flume::TryRecvError::Empty) => break,
                Err(flume::TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }
        let delivered = self.ring.len() >= self.frame_samples;
        if delivered {
            let (front, back) = self.ring.as_slices();
            let from_front = front.len().min(self.frame_samples);
            self.stage[..from_front].copy_from_slice(&front[..from_front]);
            self.stage[from_front..].copy_from_slice(&back[..self.frame_samples - from_front]);
            self.ring.drain(..self.frame_samples);
            self.core.on_pcm_uplink(&self.stage);
        }
        let uplink_bytes = self.core.tick(uplink_out);
        if self.core.take_barged_in() {
            // The party talked over the bot: what was queued toward them stops now.
            self.uplink.playout.flush();
        }
        if let Some(frame) = self.core.take_downlink_pcm() {
            match self.uplink.downlink_resampler.as_mut() {
                Some(resampler) => {
                    self.downlink_scratch.clear();
                    resampler.process(frame, &mut self.downlink_scratch);
                    self.uplink.playout.push_pcm(&self.downlink_scratch);
                }
                None => self.uplink.playout.push_pcm(frame),
            }
        }
        HostedTick {
            uplink_bytes,
            call_ended: (disconnected && !delivered && self.ring.len() < self.frame_samples)
                || self.uplink.playout.reader_gone(),
        }
    }

    /// Drop everything queued toward the party. Called when the stream ends, however it ended: the
    /// queue outlives its writer, and a bot that is gone must not play on.
    pub fn finish(&mut self) {
        self.uplink.playout.flush();
    }
}

impl Drop for HostedBridge {
    fn drop(&mut self) {
        // An aborted task drops the shell mid-stream: the party must not play out what was queued.
        self.uplink.playout.flush();
    }
}

/// Why a hosted bridge ended, returned once by [`run_hosted_bridge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostedEndReason {
    /// The server closed the connection (or the stream just ended).
    ServerClosed,
    /// The server sent a `stop` control frame.
    ServerStopped,
    /// The actor's sink was dropped (the call, or the takeover, ended on the actor's side).
    CallEnded,
    /// The actor asked the shell to end ([`HostedControl::Detach`]).
    Detached,
}

/// What the actor asks of a running hosted bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostedControl {
    /// End the shell: close the socket and flush the playout queue.
    Detach,
}

/// Run a hosted bridge until the server closes, sends `stop`, the actor drops the sink or asks for a
/// detach: send `start`, then on every `ptime` tick send the uplink frame and the turn/DTMF messages
/// and queue the downlink frame for the actor. Writes are bounded by [`crate::bridge::WS_WRITE_TIMEOUT`].
/// Generic over the socket IO so it tests over an in-memory duplex.
///
/// However it ends, the playout queue is flushed before the reason is returned.
pub async fn run_hosted_bridge<S>(
    socket: WebSocketStream<S>,
    core: BridgeCore,
    uplink: HostedUplink,
    control: flume::Receiver<HostedControl>,
) -> Result<HostedEndReason, HostedRunError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ptime = Duration::from_millis(u64::from(uplink.ptime_ms.max(1)));
    let mut bridge = HostedBridge::new(core, uplink)?;
    let outcome = drive_hosted(socket, &mut bridge, &control, ptime).await;
    bridge.finish();
    Ok(outcome?)
}

async fn drive_hosted<S>(
    socket: WebSocketStream<S>,
    bridge: &mut HostedBridge,
    control: &flume::Receiver<HostedControl>,
    ptime: Duration,
) -> Result<HostedEndReason, BridgeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut sink, mut stream) = socket.split();
    send_within(&mut sink, Message::text(bridge.start_message().to_json()?)).await?;

    // The default (burst) missed-tick behaviour, as on the standalone bridge: a stalled task runs its
    // missed ticks back to back and is back at the actor's tick count, instead of running slow for
    // good. The bounded drop-oldest playout queue covers the burst.
    let mut ticker = interval(ptime);
    let mut uplink = vec![0u8; UPLINK_CAP];
    let mut control_open = true;

    let reason = loop {
        if bridge.is_stopped() {
            break HostedEndReason::ServerStopped;
        }
        tokio::select! {
            incoming = stream.next() => match incoming {
                Some(Ok(Message::Binary(bytes))) => bridge.on_ws_binary(&bytes),
                Some(Ok(Message::Text(text))) => match ControlMessage::from_json(text.as_str()) {
                    Ok(message) => {
                        if let Some(reply) = bridge.on_control(message) {
                            send_within(&mut sink, Message::text(reply.to_json()?)).await?;
                        }
                    }
                    Err(error) => tracing::debug!(%error, "hosted bridge ignoring malformed control frame"),
                },
                Some(Ok(Message::Close(_))) | None => break HostedEndReason::ServerClosed,
                Some(Ok(_)) => {} // ping / pong: handled by tungstenite
                Some(Err(error)) => return Err(error.into()),
            },
            message = control.recv_async(), if control_open => match message {
                Ok(HostedControl::Detach) => {
                    // What the bot said and the actor has not played goes now, before the closing
                    // handshake, which can take a second: nothing plays after the end is reported.
                    bridge.finish();
                    break HostedEndReason::Detached;
                }
                Err(_) => control_open = false,
            },
            _ = ticker.tick() => {
                let tick = bridge.tick(&mut uplink);
                // Turn signals and key presses go first, so the bot reacts without waiting behind
                // this tick's audio frame.
                while let Some(message) = bridge.next_control() {
                    send_within(&mut sink, Message::text(message.to_json()?)).await?;
                }
                if tick.uplink_bytes > 0 {
                    send_within(&mut sink, Message::binary(uplink[..tick.uplink_bytes].to_vec())).await?;
                }
                if tick.call_ended {
                    break HostedEndReason::CallEnded;
                }
            },
        }
    };

    close_handshake(&mut sink, &mut stream).await;
    Ok(reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::protocol::{ClearData, Direction, DtmfData, MediaFormat, StopData};
    use crate::bridge::split::MonoPlayoutReader;
    use crate::bridge::{l16_le_to_pcm, pcm_to_l16_le};
    use crate::fanout::MediaSink;
    use futures_util::{SinkExt, StreamExt};
    use siphon_rtp_dsp::EchoCanceller;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio_tungstenite::tungstenite::protocol::Role;
    use tokio_tungstenite::tungstenite::Message;

    const FRAME: usize = 160;

    fn core() -> BridgeCore {
        BridgeCore::new(
            MediaFormat::telephony_default(),
            "hosted_1",
            "call_1",
            Direction::Duplex,
            8,
        )
    }

    struct Rig {
        sink: HostedUplinkSink,
        bridge: HostedBridge,
        reader: MonoPlayoutReader,
    }

    fn rig(core: BridgeCore) -> Rig {
        let (sink, uplink, reader) = hosted_uplink(8_000, 8_000, 20, "hosted_1").expect("rates");
        Rig {
            sink,
            bridge: HostedBridge::new(core, uplink).expect("rates match"),
            reader,
        }
    }

    fn l16(pcm: &[i16]) -> Vec<u8> {
        let mut bytes = vec![0u8; pcm.len() * 2];
        pcm_to_l16_le(pcm, &mut bytes);
        bytes
    }

    fn from_l16(bytes: &[u8]) -> Vec<i16> {
        let mut pcm = vec![0i16; bytes.len() / 2];
        l16_le_to_pcm(bytes, &mut pcm);
        pcm
    }

    /// Deterministic LCG, never `rand` and never the wall clock.
    struct Lcg(u32);
    impl Lcg {
        fn next_bipolar(&mut self) -> f32 {
            self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (self.0 >> 8) as f32 / (1u32 << 23) as f32 - 1.0
        }
    }

    #[test]
    fn an_uplink_frame_reaches_the_server_as_little_endian_l16() {
        let mut rig = rig(core());
        let frame: Vec<i16> = (0..FRAME as i16).collect();
        rig.sink.write_pcm(&frame);
        let mut out = [0u8; 1024];
        let tick = rig.bridge.tick(&mut out);
        assert_eq!(tick.uplink_bytes, FRAME * 2);
        assert_eq!(from_l16(&out[..tick.uplink_bytes]), frame);
        assert!(!tick.call_ended);
        let again = rig.bridge.tick(&mut out);
        assert_eq!(
            again.uplink_bytes, 0,
            "no frame, no uplink: the shell never invents audio"
        );
    }

    #[test]
    fn frames_leave_in_order_one_per_tick() {
        let mut rig = rig(core());
        for value in 1..=3i16 {
            rig.sink.write_pcm(&[value; FRAME]);
        }
        let mut out = [0u8; 1024];
        for value in 1..=3i16 {
            let tick = rig.bridge.tick(&mut out);
            assert_eq!(from_l16(&out[..tick.uplink_bytes])[0], value);
        }
    }

    #[test]
    fn a_full_packet_queue_drops_the_oldest_packet_and_counts_it() {
        let mut rig = rig(core());
        for value in 0..(HOSTED_UPLINK_MESSAGES + 3) {
            rig.sink.write_pcm(&[value as i16; FRAME]);
        }
        assert_eq!(rig.sink.stats().dropped_frames(), 3);
    }

    #[test]
    fn a_backlog_past_the_bound_drops_the_oldest_samples_and_counts_them() {
        let mut rig = rig(core());
        // Eight 20 ms frames before one tick: the bound is 100 ms, so the three oldest go.
        for value in 0..8 {
            rig.sink.write_pcm(&[value as i16; FRAME]);
        }
        let mut out = [0u8; 1024];
        let tick = rig.bridge.tick(&mut out);
        assert_eq!(rig.sink.stats().dropped_samples(), 3 * FRAME as u64);
        assert_eq!(
            from_l16(&out[..tick.uplink_bytes])[0],
            3,
            "newest audio kept"
        );
    }

    /// One continuous ramp of samples, cut into packets of `packet_ms` that arrive when their last
    /// sample has been captured, into a 20 ms shell. Returns the uplink samples per tick.
    fn run_cadence(packet_ms: usize, ticks: usize) -> (Vec<Vec<i16>>, Arc<HostedUplinkStats>) {
        let mut rig = rig(core());
        let packet_samples = packet_ms * 8;
        let mut next_sample = 0i16;
        let mut out = [0u8; 1024];
        let mut per_tick = Vec::new();
        for millisecond in 1..=(ticks * 20) {
            if millisecond % packet_ms == 0 {
                let packet: Vec<i16> = (0..packet_samples)
                    .map(|_| {
                        let value = next_sample;
                        next_sample = next_sample.wrapping_add(1);
                        value
                    })
                    .collect();
                rig.sink.write_pcm(&packet);
            }
            if millisecond % 20 == 0 {
                let tick = rig.bridge.tick(&mut out);
                per_tick.push(from_l16(&out[..tick.uplink_bytes]));
            }
        }
        (per_tick, Arc::clone(rig.sink.stats()))
    }

    #[test]
    fn packets_of_any_cadence_give_the_shell_continuous_audio_with_no_drops() {
        for packet_ms in [10, 20, 30, 40] {
            let (per_tick, stats) = run_cadence(packet_ms, 200);
            let mut expected = None::<i16>;
            let mut gaps = 0;
            for (index, frame) in per_tick.iter().enumerate() {
                if frame.is_empty() {
                    if index >= 4 {
                        gaps += 1;
                    }
                    continue;
                }
                assert_eq!(
                    frame.len(),
                    FRAME,
                    "{packet_ms} ms: exactly one ptime per tick"
                );
                for &sample in frame {
                    if let Some(want) = expected {
                        assert_eq!(sample, want, "{packet_ms} ms: the stream is contiguous");
                    }
                    expected = Some(sample.wrapping_add(1));
                }
            }
            assert_eq!(
                gaps, 0,
                "{packet_ms} ms packets: a tick without uplink in steady state"
            );
            assert_eq!(stats.dropped_samples(), 0, "{packet_ms} ms");
            assert_eq!(stats.dropped_frames(), 0, "{packet_ms} ms");
        }
    }

    /// A stall far past the bound: the newest audio is what comes out, every lost packet is counted
    /// exactly once (in samples), and the ring never grows to hold what a stalled shell finds queued.
    #[test]
    fn a_stall_past_the_bound_keeps_the_newest_audio_and_counts_every_loss_once() {
        const PACKET: usize = 2 * FRAME; // 40 ms
        let mut rig = rig(core());
        let capacity = rig.bridge.ring.capacity();
        // 2 s of 40 ms packets, each carrying its own index, written while the shell is stalled.
        let packets = 50usize;
        for index in 0..packets {
            rig.sink.write_pcm(&[index as i16; PACKET]);
        }
        let mut out = [0u8; 1024];
        let mut delivered = Vec::new();
        for _ in 0..20 {
            let tick = rig.bridge.tick(&mut out);
            if tick.uplink_bytes > 0 {
                delivered.push(from_l16(&out[..tick.uplink_bytes])[0]);
            }
        }
        let bound_frames = 100 / 20;
        assert_eq!(
            delivered.len(),
            bound_frames,
            "at most bound/ptime frames come out"
        );
        // The newest 100 ms is the last 2.5 packets: the tail of 47, then 48 and 49 whole.
        assert_eq!(
            delivered,
            vec![47, 48, 48, 49, 49],
            "and they are the newest"
        );
        let stats = rig.sink.stats();
        let lost_packet_samples = stats.dropped_frames() as usize * PACKET;
        assert_eq!(
            lost_packet_samples + stats.dropped_samples() as usize + delivered.len() * FRAME,
            packets * PACKET,
            "every sample is delivered or counted exactly once"
        );
        assert_eq!(
            rig.bridge.ring.capacity(),
            capacity,
            "the ring did not grow to hold the queued packets"
        );
    }

    #[test]
    fn a_source_clock_that_runs_fast_drops_in_a_bounded_counted_way() {
        let mut rig = rig(core());
        let mut out = [0u8; 1024];
        // The actor delivers 20 ms every 19 ms of the shell's clock: 5% fast.
        let mut produced = 0usize;
        let mut consumed = 0usize;
        let mut next_arrival = 19usize;
        for millisecond in 1..=(400 * 20) {
            if millisecond == next_arrival {
                rig.sink.write_pcm(&[1i16; FRAME]);
                produced += FRAME;
                next_arrival += 19;
            }
            if millisecond % 20 == 0 {
                consumed += rig.bridge.tick(&mut out).uplink_bytes / 2;
            }
        }
        let dropped = rig.sink.stats().dropped_samples() as usize;
        assert!(
            dropped > 0,
            "the surplus is dropped, not queued without bound"
        );
        let bound = 100 * 8;
        assert!(
            produced - consumed - dropped <= bound,
            "what is still queued stays within the 100 ms bound"
        );
        assert_eq!(
            rig.sink.stats().dropped_frames(),
            0,
            "the drops are the ring's, counted in samples"
        );
    }

    fn core_at(rate: u32, ptime: u8) -> BridgeCore {
        BridgeCore::new(
            MediaFormat {
                encoding: crate::bridge::protocol::Encoding::L16,
                sample_rate: rate,
                channels: 1,
                bit_depth: 16,
                endianness: crate::bridge::protocol::Endianness::Little,
                ptime,
            },
            "hosted_1",
            "call_1",
            Direction::Duplex,
            8,
        )
    }

    fn tone(rate: u32, hertz: f32, samples: usize, from: usize) -> Vec<i16> {
        (from..from + samples)
            .map(|n| {
                (8000.0 * (2.0 * std::f32::consts::PI * hertz * n as f32 / rate as f32).sin())
                    as i16
            })
            .collect()
    }

    /// Frequency of `samples` at `rate`, from its positive-going zero crossings.
    fn frequency(samples: &[i16], rate: u32) -> f32 {
        let crossings = samples
            .windows(2)
            .filter(|pair| pair[0] < 0 && pair[1] >= 0)
            .count();
        crossings as f32 * rate as f32 / samples.len() as f32
    }

    fn uplink_tone_through(party_rate: u32, wire_rate: u32) -> f32 {
        let (mut sink, uplink, _reader) =
            hosted_uplink(party_rate, wire_rate, 20, "tone").expect("rates");
        let mut bridge = HostedBridge::new(core_at(wire_rate, 20), uplink).expect("rates match");
        let party_frame = party_rate as usize / 50;
        let mut out = [0u8; 4096];
        let mut heard = Vec::new();
        for frame in 0..100 {
            sink.write_pcm(&tone(party_rate, 1000.0, party_frame, frame * party_frame));
            let tick = bridge.tick(&mut out);
            heard.extend(from_l16(&out[..tick.uplink_bytes]));
        }
        assert!(!heard.is_empty());
        // Skip the resampler's start-up, judge the steady tone.
        frequency(&heard[heard.len() / 4..], wire_rate)
    }

    #[test]
    fn a_narrowband_party_reaches_a_wideband_bot_at_the_same_pitch() {
        let measured = uplink_tone_through(8_000, 16_000);
        assert!(
            (measured - 1000.0).abs() < 30.0,
            "1 kHz in, {measured} Hz out"
        );
    }

    #[test]
    fn a_wideband_party_reaches_a_narrowband_bot_at_the_same_pitch() {
        let measured = uplink_tone_through(16_000, 8_000);
        assert!(
            (measured - 1000.0).abs() < 30.0,
            "1 kHz in, {measured} Hz out"
        );
    }

    #[test]
    fn the_bots_wideband_audio_is_played_to_a_narrowband_party_at_the_same_pitch() {
        let (_sink, uplink, reader) = hosted_uplink(8_000, 16_000, 20, "tone").expect("rates");
        let mut bridge = HostedBridge::new(core_at(16_000, 20), uplink).expect("rates match");
        let mut out = [0u8; 4096];
        let mut played = Vec::new();
        let mut chunk = [0i16; 160]; // 20 ms at the party's 8 kHz
        for frame in 0..100 {
            bridge.on_ws_binary(&l16(&tone(16_000, 1000.0, 320, frame * 320)));
            bridge.tick(&mut out);
            if reader.pop_into(&mut chunk) {
                played.extend_from_slice(&chunk);
            }
        }
        assert!(
            played.len() >= 160 * 90,
            "the party was played about 100 chunks"
        );
        let measured = frequency(&played[played.len() / 4..], 8_000);
        assert!(
            (measured - 1000.0).abs() < 30.0,
            "1 kHz from the bot, {measured} Hz played"
        );
    }

    #[test]
    fn a_shell_whose_rate_differs_from_the_uplinks_is_refused() {
        let (_sink, uplink, _reader) = hosted_uplink(8_000, 16_000, 20, "t").expect("rates");
        assert!(HostedBridge::new(core(), uplink).is_err());
    }

    #[test]
    fn a_shell_whose_ptime_differs_from_the_uplinks_is_refused() {
        let (_sink, uplink, _reader) = hosted_uplink(8_000, 8_000, 40, "t").expect("rates");
        assert!(matches!(
            HostedBridge::new(core(), uplink),
            Err(HostedError::PtimeMismatch { .. })
        ));
    }

    #[test]
    fn the_playout_pair_is_made_at_the_party_rate_and_sized_from_the_ptime() {
        // A 60 ms shell on a 16 kHz party: three 20 ms chunks of 320 samples per tick.
        let (_sink, uplink, reader) = hosted_uplink(16_000, 16_000, 60, "t").expect("rates");
        let mut bridge = HostedBridge::new(core_at(16_000, 60), uplink).expect("rates match");
        bridge.on_ws_binary(&l16(&[3i16; 960]));
        let mut out = [0u8; 4096];
        bridge.tick(&mut out);
        assert_eq!(reader.queued(), 3);
        let mut chunk = [0i16; 320];
        assert!(reader.pop_into(&mut chunk));
        assert_eq!(
            reader.stats().truncations(),
            0,
            "the chunk is 20 ms at 16 kHz"
        );
    }

    /// A stalled task resumes with the standalone bridge's clock behaviour: the missed ticks are run in
    /// a burst, so the shell is back at the actor's tick count rather than slow for good.
    #[tokio::test(start_paused = true)]
    async fn after_a_stall_the_shell_catches_up_to_the_actors_tick_count() {
        let mut running = running(core()).await;
        let _ = next_text(&mut running.bot).await;
        // Let the first tick pass, then queue five frames and stall the shell for 100 ms in one jump.
        tokio::time::sleep(Duration::from_millis(1)).await;
        for value in 0..5 {
            running.sink.write_pcm(&[value as i16; FRAME]);
        }
        tokio::time::advance(Duration::from_millis(100)).await;
        let mut frames = 0;
        while let Ok(Some(Ok(message))) =
            tokio::time::timeout(Duration::from_millis(1), running.bot.next()).await
        {
            if matches!(message, Message::Binary(_)) {
                frames += 1;
            }
        }
        assert_eq!(frames, 5, "five missed ticks, five frames delivered");
        running.task.abort();
    }

    #[test]
    fn an_unserviceable_wire_rate_is_refused() {
        assert!(hosted_uplink(8_000, 11_025, 20, "t").is_err());
    }

    #[test]
    fn the_playout_bound_follows_the_ptime() {
        assert_eq!(hosted_playout_chunks(20), 5);
        assert_eq!(hosted_playout_chunks(40), 5);
        assert_eq!(hosted_playout_chunks(60), 6);
        assert_eq!(hosted_playout_chunks(120), 12);
    }

    #[test]
    fn dropping_the_shell_leaves_no_bot_audio_queued() {
        let mut rig = rig(core());
        rig.bridge.on_ws_binary(&l16(&[9i16; FRAME * 3]));
        let mut out = [0u8; 1024];
        rig.bridge.tick(&mut out);
        rig.bridge.tick(&mut out);
        assert_eq!(rig.reader.queued(), 2);
        drop(rig.bridge);
        assert_eq!(rig.reader.queued(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn an_aborted_shell_leaves_no_bot_audio_queued() {
        let mut running = running(core()).await;
        let _ = next_text(&mut running.bot).await;
        running
            .bot
            .send(Message::binary(l16(&[5i16; FRAME * 5])))
            .await
            .expect("bot sends");
        tokio::time::sleep(Duration::from_millis(45)).await;
        assert!(running.reader.queued() > 0);
        running.task.abort();
        let _ = running.task.await;
        assert_eq!(running.reader.queued(), 0);
    }

    #[test]
    fn a_reader_that_is_gone_ends_the_shell_instead_of_churning() {
        let mut rig = rig(core());
        rig.bridge.on_ws_binary(&l16(&[1i16; FRAME * 3]));
        drop(rig.reader);
        let mut out = [0u8; 1024];
        assert!(rig.bridge.tick(&mut out).call_ended);
    }

    #[test]
    fn the_stats_say_when_the_shell_is_gone() {
        let (sink, uplink, _playout) = hosted_uplink(8_000, 8_000, 20, "t").expect("rates");
        assert!(!sink.stats().shell_gone());
        drop(uplink);
        assert!(sink.stats().shell_gone());
    }

    #[test]
    fn an_uplink_buffer_is_recycled_instead_of_allocated_again() {
        let (mut sink, uplink, _reader) = hosted_uplink(8_000, 8_000, 20, "t").expect("rates");
        let mut bridge = HostedBridge::new(core(), uplink).expect("rates match");
        let mut out = [0u8; 1024];
        // More frames than the queue holds, so every spare buffer has been through the cycle.
        for round in 0..(HOSTED_UPLINK_MESSAGES * 4) {
            sink.write_pcm(&[round as i16; FRAME]);
            bridge.tick(&mut out);
        }
        assert_eq!(
            sink.stats().fresh_buffers(),
            0,
            "the pool covered every frame"
        );
    }

    #[test]
    fn dtmf_reaches_the_server_in_the_standalone_bridge_shape() {
        let mut rig = rig(core());
        rig.sink.on_dtmf('5', 120);
        let mut out = [0u8; 1024];
        rig.bridge.tick(&mut out);
        match rig.bridge.next_control() {
            Some(ControlMessage::Dtmf(DtmfData {
                stream_id,
                digit,
                track,
                duration_ms,
            })) => {
                assert_eq!(stream_id, "hosted_1");
                assert_eq!(digit, "5");
                assert_eq!(track, "inbound");
                assert_eq!(duration_ms, 120);
            }
            other => panic!("expected a dtmf message, got {other:?}"),
        }
        assert!(rig.bridge.next_control().is_none());
    }

    #[test]
    fn a_dtmf_burst_past_the_queue_is_counted_not_queued_without_bound() {
        let mut rig = rig(core());
        for _ in 0..(HOSTED_DTMF_QUEUE + 4) {
            rig.sink.on_dtmf('1', 40);
        }
        assert_eq!(rig.sink.stats().dropped_dtmf(), 4);
    }

    #[test]
    fn the_bots_audio_lands_in_the_playout_queue_one_ptime_per_tick() {
        let mut rig = rig(core());
        let speech: Vec<i16> = (0..320).map(|n| n as i16 + 1).collect();
        rig.bridge.on_ws_binary(&l16(&speech));
        let mut out = [0u8; 1024];
        let mut played = [0i16; FRAME];

        rig.bridge.tick(&mut out);
        assert!(rig.reader.pop_into(&mut played));
        assert_eq!(&played[..], &speech[..FRAME]);
        rig.bridge.tick(&mut out);
        assert!(rig.reader.pop_into(&mut played));
        assert_eq!(&played[..], &speech[FRAME..]);
        rig.bridge.tick(&mut out);
        assert!(!rig.reader.pop_into(&mut played), "the bot said no more");
        assert_eq!(played, [0i16; FRAME]);
    }

    #[test]
    fn a_clear_flushes_what_is_queued_for_the_party_and_answers_with_a_mark() {
        let mut rig = rig(core());
        rig.bridge.on_ws_binary(&l16(&[9i16; FRAME * 4]));
        let mut out = [0u8; 1024];
        rig.bridge.tick(&mut out);
        rig.bridge.tick(&mut out);
        assert_eq!(rig.reader.queued(), 2);
        let reply = rig.bridge.on_control(ControlMessage::Clear(ClearData {
            stream_id: "hosted_1".into(),
            play_id: None,
            reason: None,
        }));
        assert!(matches!(reply, Some(ControlMessage::Mark(_))));
        assert_eq!(
            rig.reader.queued(),
            0,
            "queued bot audio does not play after a clear"
        );
        rig.bridge.tick(&mut out);
        let mut played = [0i16; FRAME];
        assert!(
            !rig.reader.pop_into(&mut played),
            "the core's ring was cleared too"
        );
    }

    #[test]
    fn a_local_barge_in_stops_the_bot_toward_the_party_at_once() {
        let mut rig = rig(core().with_vad(1_000_000, 3, true));
        rig.bridge.on_ws_binary(&l16(&[1000i16; FRAME * 6]));
        let mut out = [0u8; 1024];
        rig.bridge.tick(&mut out);
        rig.bridge.tick(&mut out);
        assert_eq!(rig.reader.queued(), 2, "the bot is being played");
        rig.sink.write_pcm(&[4000i16; FRAME]); // the party talks over it
        rig.bridge.tick(&mut out);
        assert_eq!(rig.reader.queued(), 0, "what was queued is dropped");
        let mut played = [0i16; FRAME];
        rig.bridge.tick(&mut out);
        assert!(
            !rig.reader.pop_into(&mut played),
            "and the core's own queue is empty too"
        );
        assert!(matches!(
            rig.bridge.next_control(),
            Some(ControlMessage::SpeechStarted(_))
        ));
    }

    #[test]
    fn a_stop_from_the_server_is_latched() {
        let mut rig = rig(core());
        assert!(!rig.bridge.is_stopped());
        rig.bridge.on_control(ControlMessage::Stop(StopData {
            stream_id: "hosted_1".into(),
            reason: "done".into(),
        }));
        assert!(rig.bridge.is_stopped());
    }

    #[test]
    fn the_call_ending_is_reported_only_after_the_queued_frames_are_delivered() {
        let mut rig = rig(core());
        rig.sink.write_pcm(&[7i16; FRAME]);
        drop(rig.sink);
        let mut out = [0u8; 1024];
        let first = rig.bridge.tick(&mut out);
        assert_eq!(
            first.uplink_bytes,
            FRAME * 2,
            "the last frame still goes out"
        );
        assert!(!first.call_ended);
        let second = rig.bridge.tick(&mut out);
        assert!(second.call_ended);
    }

    #[test]
    fn a_sink_whose_shell_is_gone_reports_it_and_stops_queueing() {
        let (mut sink, uplink, _playout) = hosted_uplink(8_000, 8_000, 20, "t").expect("rates");
        assert!(!sink.is_closed());
        drop(uplink);
        assert!(sink.is_closed());
        for _ in 0..(HOSTED_UPLINK_MESSAGES * 3) {
            sink.write_pcm(&[1i16; FRAME]);
        }
        assert_eq!(
            sink.stats().dropped_frames(),
            0,
            "nothing is churned for a dead shell"
        );
    }

    #[test]
    fn the_sink_carries_the_tag_that_detaches_it() {
        let (sink, _uplink, _playout) = hosted_uplink(8_000, 8_000, 20, "ws-bot").expect("rates");
        assert_eq!(sink.tag(), Some("ws-bot"));
    }

    /// The echo of what was played toward the party is cancelled off its uplink.
    ///
    /// Alignment under test. The canceller's far-end reference is the downlink frame the core drains in
    /// tick N, which the shell hands to the playout queue in that same tick; the actor pops it on its
    /// own tick, between zero and one tick later, and the party's phone then plays it. So the reference
    /// leads the audio the party actually hears by about one tick plus the network, and the echo returns
    /// later still. That constant lead is inside the canceller's bulk-delay search (it estimates the
    /// delay from the signals, as on the standalone bridge, whose reference also precedes its RTP by the
    /// encode, the network and the phone). Here the actor pops one tick after the shell queues, and the
    /// echo returns three ticks after the pop, a linear 0.4 gain.
    fn echo_survival(steps: usize, slip_at: Option<usize>) -> (i128, i128) {
        let mut rig = rig(core().with_echo_canceller(Some(
            EchoCanceller::with_mdf_delay_estimation(8_000, 512, 1_024)
                .expect("build aec")
                .with_two_path_dtd(),
        )));
        assert!(rig.bridge.cancels_uplink_echo());
        let mut bot_rng = Lcg(0x0EC0_3333);
        let mut played_history: Vec<[i16; FRAME]> = Vec::new();
        let mut out = [0u8; 1024];
        let mut arrived = 0i128;
        let mut survived = 0i128;
        let mut late: Option<Vec<i16>> = None;
        for step in 0..steps {
            // The bot speaks continuously: wideband noise, the hardest signal to false-converge on.
            let speech: Vec<i16> = (0..FRAME)
                .map(|_| (5000.0 * bot_rng.next_bipolar()) as i16)
                .collect();
            rig.bridge.on_ws_binary(&l16(&speech));
            // The actor's pop for what the previous shell tick queued.
            let mut played = [0i16; FRAME];
            rig.reader.pop_into(&mut played);
            played_history.push(played);
            // The party's mic: the audio played three ticks ago, attenuated.
            let echo: Vec<i16> = match step.checked_sub(3) {
                Some(source) => played_history[source]
                    .iter()
                    .map(|&sample| (f32::from(sample) * 0.4) as i16)
                    .collect(),
                None => vec![0i16; FRAME],
            };
            if slip_at == Some(step) {
                // A slip: this packet is late and arrives with the next tick's.
                late = Some(echo.clone());
            } else {
                if let Some(held) = late.take() {
                    rig.sink.write_pcm(&held);
                }
                rig.sink.write_pcm(&echo);
            }
            let tick = rig.bridge.tick(&mut out);
            if step >= steps - 100 {
                arrived += echo
                    .iter()
                    .map(|&s| i128::from(s) * i128::from(s))
                    .sum::<i128>();
                survived += from_l16(&out[..tick.uplink_bytes])
                    .iter()
                    .map(|&s| i128::from(s) * i128::from(s))
                    .sum::<i128>();
            }
        }
        (arrived, survived)
    }

    #[test]
    fn the_echo_of_the_audio_played_toward_the_party_is_cancelled() {
        let (arrived, survived) = echo_survival(700, None);
        assert!(arrived > 0, "the test fed an echo");
        // 20 dB of echo return loss enhancement: the converged canceller removes at least 99% of it.
        assert!(
            survived * 100 <= arrived,
            "echo of the played signal was not cancelled: {survived} of {arrived} survived"
        );
    }

    /// One slip mid-run, a tick on which the actor delivered no uplink (so the canceller skips a
    /// reference and the ring sits one frame deeper from then on), and the canceller finds the echo
    /// again within the run.
    #[test]
    fn the_canceller_converges_again_after_one_slip() {
        let (arrived, survived) = echo_survival(1000, Some(400));
        assert!(arrived > 0);
        assert!(
            survived * 100 <= arrived,
            "no re-convergence after a slip: {survived} of {arrived} survived"
        );
    }

    async fn socket_pair() -> (
        tokio_tungstenite::WebSocketStream<tokio::io::DuplexStream>,
        tokio_tungstenite::WebSocketStream<tokio::io::DuplexStream>,
    ) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server =
            tokio_tungstenite::WebSocketStream::from_raw_socket(server_io, Role::Server, None)
                .await;
        let client =
            tokio_tungstenite::WebSocketStream::from_raw_socket(client_io, Role::Client, None)
                .await;
        (client, server)
    }

    struct Running {
        bot: tokio_tungstenite::WebSocketStream<tokio::io::DuplexStream>,
        sink: HostedUplinkSink,
        reader: MonoPlayoutReader,
        control: flume::Sender<HostedControl>,
        task: tokio::task::JoinHandle<Result<HostedEndReason, HostedRunError>>,
    }

    fn spawn(
        core: BridgeCore,
        socket: tokio_tungstenite::WebSocketStream<tokio::io::DuplexStream>,
        bot: tokio_tungstenite::WebSocketStream<tokio::io::DuplexStream>,
    ) -> Running {
        let (sink, uplink, reader) = hosted_uplink(8_000, 8_000, 20, "hosted_1").expect("rates");
        let (control, mailbox) = flume::bounded(HOSTED_CONTROL_QUEUE);
        let task = tokio::spawn(run_hosted_bridge(socket, core, uplink, mailbox));
        Running {
            bot,
            sink,
            reader,
            control,
            task,
        }
    }

    async fn running(core: BridgeCore) -> Running {
        let (client, server) = socket_pair().await;
        spawn(core, client, server)
    }

    async fn next_text(
        bot: &mut tokio_tungstenite::WebSocketStream<tokio::io::DuplexStream>,
    ) -> ControlMessage {
        loop {
            match bot.next().await.expect("a frame").expect("ok") {
                Message::Text(text) => {
                    return ControlMessage::from_json(text.as_str()).expect("json")
                }
                _ => continue,
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_start_frame_comes_first_and_carries_the_metadata() {
        let mut running =
            running(core().with_metadata(Some(serde_json::json!({"reason": "breakout"})))).await;
        let ControlMessage::Start(data) = next_text(&mut running.bot).await else {
            panic!("start first");
        };
        assert_eq!(data.stream_id, "hosted_1");
        assert_eq!(
            data.metadata,
            Some(serde_json::json!({"reason": "breakout"}))
        );
        running.task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn audio_moves_both_ways_over_the_socket() {
        let mut running = running(core()).await;
        let _ = next_text(&mut running.bot).await;

        // Party -> bot.
        running.sink.write_pcm(&[300i16; FRAME]);
        let uplink = loop {
            if let Message::Binary(bytes) = running.bot.next().await.expect("frame").expect("ok") {
                break bytes;
            }
        };
        assert_eq!(from_l16(&uplink), vec![300i16; FRAME]);

        // Bot -> party.
        running
            .bot
            .send(Message::binary(l16(&[-250i16; FRAME])))
            .await
            .expect("bot sends");
        let mut played = [0i16; FRAME];
        let mut got = false;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if running.reader.pop_into(&mut played) {
                got = true;
                break;
            }
        }
        assert!(got, "the bot's audio reached the playout queue");
        assert_eq!(played, [-250i16; FRAME]);
        running.task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn dtmf_goes_out_as_a_text_frame() {
        let mut running = running(core()).await;
        let _ = next_text(&mut running.bot).await;
        running.sink.on_dtmf('#', 200);
        let ControlMessage::Dtmf(data) = next_text(&mut running.bot).await else {
            panic!("a dtmf frame");
        };
        assert_eq!((data.digit.as_str(), data.duration_ms), ("#", 200));
        running.task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_local_turn_is_signalled_to_the_bot() {
        let mut running = running(core().with_vad(1_000_000, 3, true)).await;
        let _ = next_text(&mut running.bot).await;
        running.sink.write_pcm(&[4000i16; FRAME]);
        assert!(matches!(
            next_text(&mut running.bot).await,
            ControlMessage::SpeechStarted(_)
        ));
        running.task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn the_end_reasons_are_reported_and_the_playout_is_flushed() {
        for how in ["stop", "close", "drop", "call", "detach"] {
            let mut running = running(core()).await;
            let _ = next_text(&mut running.bot).await;
            running
                .bot
                .send(Message::binary(l16(&[5i16; FRAME * 5])))
                .await
                .expect("bot sends");
            tokio::time::sleep(Duration::from_millis(45)).await;
            assert!(running.reader.queued() > 0, "{how}: audio is queued");
            let expected = match how {
                "stop" => {
                    let stop = ControlMessage::Stop(StopData {
                        stream_id: "hosted_1".into(),
                        reason: "done".into(),
                    });
                    running
                        .bot
                        .send(Message::text(stop.to_json().expect("json")))
                        .await
                        .expect("stop");
                    HostedEndReason::ServerStopped
                }
                "close" => {
                    running.bot.close(None).await.expect("close");
                    HostedEndReason::ServerClosed
                }
                "drop" => {
                    drop(running.bot);
                    HostedEndReason::ServerClosed
                }
                "call" => {
                    drop(running.sink);
                    HostedEndReason::CallEnded
                }
                _ => {
                    running.control.send(HostedControl::Detach).expect("detach");
                    HostedEndReason::Detached
                }
            };
            let outcome = tokio::time::timeout(Duration::from_secs(5), running.task)
                .await
                .expect("the shell ends")
                .expect("joined");
            if how == "drop" {
                // A peer that vanishes without a close frame is a transport error, as on the
                // standalone bridge; what matters is that the shell ended and flushed.
                drop(outcome);
            } else {
                assert_eq!(outcome.expect("clean end"), expected, "{how}");
            }
            assert_eq!(
                running.reader.queued(),
                0,
                "{how}: nothing plays on after the end"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_close_handshake_is_bounded_and_returns_early_when_the_bot_answers() {
        use crate::bridge::ws::close_test_support::{assert_bounded, time_the_close};
        let mut elapsed = Vec::new();
        for answers in [false, true] {
            let (engine_io, bot_io) = tokio::io::duplex(256 * 1024);
            let socket = WebSocketStream::from_raw_socket(engine_io, Role::Client, None).await;
            let bot = WebSocketStream::from_raw_socket(bot_io, Role::Server, None).await;
            let running = spawn(core(), socket, bot);
            running.control.send(HostedControl::Detach).expect("detach");
            let (bot, task, _keep) = (running.bot, running.task, (running.sink, running.reader));
            elapsed.push(time_the_close(bot, answers, task).await);
        }
        assert_bounded(elapsed[0], elapsed[1]);
    }
}
