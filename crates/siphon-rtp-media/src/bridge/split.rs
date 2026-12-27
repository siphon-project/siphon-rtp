//! The **split bridge** transport: both legs of a call on one duplex stereo WebSocket.
//!
//! The uplink is a tee's ([`super::tee`]): each leg's decoded PCM feeds a shared stereo
//! [`super::tee::TeeMixer`] and its wire frames go out as binary frames. This module adds the
//! downlink. The server's stereo L16 is deinterleaved here, on the transport task, into two **playout
//! queues**, one per party (channel 0 the offerer, channel 1 the answerer), which the media actor
//! reads on its own 20 ms clock ([`PlayoutReader`]). The actor takes one chunk per party per tick and
//! plays silence when a queue is empty, so the two parties never wait on each other and a channel the
//! server leaves quiet is silence rather than a stall.
//!
//! **Queues are bounded and drop the oldest.** A server answers faster than real time in bursts (a
//! synthesised sentence arrives whole), so the bound is [`PLAYOUT_BOUND_MS`] per party: long enough to
//! absorb a burst, short enough that a stalled actor cannot grow a queue without limit and that audio
//! never plays more than that late. Past it the oldest chunk is dropped and counted: late audio is
//! worth less than current audio. The chunk buffers are recycled through a return queue, so a
//! steady-state tick allocates nothing.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use futures_util::StreamExt;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::bridge::protocol::ControlMessage;
use crate::bridge::ws::{close_handshake, send_within, BridgeError};

/// How much audio one playout chunk carries, in milliseconds: the actor's tick.
pub const PLAYOUT_CHUNK_MS: usize = 20;

/// The most audio each party's playout queue holds, in milliseconds.
pub const PLAYOUT_BOUND_MS: usize = 1_000;

/// Chunks a playout queue holds ([`PLAYOUT_BOUND_MS`] of them).
pub const PLAYOUT_CHUNKS: usize = PLAYOUT_BOUND_MS / PLAYOUT_CHUNK_MS;

/// Samples in one playout chunk at `sample_rate_hz`.
#[must_use]
pub fn playout_chunk_samples(sample_rate_hz: u32) -> usize {
    sample_rate_hz as usize / 1000 * PLAYOUT_CHUNK_MS
}

/// Why a split's transport ended, reported once when [`run_ws_split`] returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitEndReason {
    /// The server closed the connection (or the stream just ended).
    ServerClosed,
    /// The server sent a `stop` control frame.
    ServerStopped,
    /// The call side went away: every uplink sink was dropped.
    CallEnded,
}

/// One party's end of the playout queue, read by the media actor.
#[derive(Clone)]
pub struct PlayoutReader {
    chunks: flume::Receiver<Vec<i16>>,
    spare: flume::Sender<Vec<i16>>,
}

impl PlayoutReader {
    /// The oldest queued chunk, or `None` when the queue is empty or the writer is gone (the party
    /// then hears silence). Hand the buffer back through [`Self::recycle`] once it has been read.
    #[must_use]
    pub fn pop(&self) -> Option<Vec<i16>> {
        self.chunks.try_recv().ok()
    }

    /// Return a buffer taken from [`Self::pop`], so the writer fills it again instead of allocating.
    pub fn recycle(&self, buffer: Vec<i16>) {
        // A full spare queue means the buffer is surplus: drop it.
        let _ = self.spare.try_send(buffer);
    }

    /// Chunks waiting.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.chunks.len()
    }

    /// Whether the writer has been dropped, so nothing more will ever be queued. Chunks already
    /// queued can still be popped.
    #[must_use]
    pub fn writer_gone(&self) -> bool {
        self.chunks.is_disconnected()
    }

    /// Drop everything queued. The queue outlives its writer, so a transport that ended (or was
    /// aborted) leaves up to [`PLAYOUT_BOUND_MS`] of the bot's audio here to play out unless the
    /// engine clears it.
    pub fn flush(&self) {
        while let Ok(buffer) = self.chunks.try_recv() {
            self.recycle(buffer);
        }
    }
}

/// One party's queue, writer side.
struct PlayoutQueue {
    chunks: flume::Sender<Vec<i16>>,
    /// A second receiver on `chunks`, used only to drop the oldest chunk when the queue is full.
    oldest: flume::Receiver<Vec<i16>>,
    spare: flume::Receiver<Vec<i16>>,
    /// Where buffers dropped or flushed out of the queue go back to, so the pool stays whole.
    spare_return: flume::Sender<Vec<i16>>,
    /// Samples of the party waiting to fill a chunk.
    pending: Vec<i16>,
    dropped: u64,
}

impl PlayoutQueue {
    /// `prefill` stocks the spare pool at construction, so even the first chunks allocate nothing
    /// (the mono queue's contract). The stereo queue fills its pool lazily, as it always has.
    fn new(chunk_samples: usize, bound_chunks: usize, prefill: bool) -> (Self, PlayoutReader) {
        let (chunks, reader_chunks) = flume::bounded(bound_chunks);
        let (spare_tx, spare) = flume::bounded(bound_chunks + 2);
        if prefill {
            for _ in 0..bound_chunks + 2 {
                // A full pool is not an error: the bound is the channel's.
                let _ = spare_tx.try_send(Vec::with_capacity(chunk_samples));
            }
        }
        let queue = Self {
            spare_return: spare_tx.clone(),
            oldest: reader_chunks.clone(),
            chunks,
            spare,
            pending: Vec::with_capacity(chunk_samples),
            dropped: 0,
        };
        let reader = PlayoutReader {
            chunks: reader_chunks,
            spare: spare_tx,
        };
        (queue, reader)
    }

    /// Queue the full chunk waiting in `pending`, dropping the oldest queued one if the queue is full.
    fn emit(&mut self, chunk_samples: usize) {
        let mut buffer = self
            .spare
            .try_recv()
            .unwrap_or_else(|_| Vec::with_capacity(chunk_samples));
        buffer.clear();
        buffer.extend_from_slice(&self.pending[..chunk_samples]);
        self.pending.drain(..chunk_samples);
        // `oldest` is a receiver on this very channel, so it never reads as disconnected: a send that
        // fails is a full queue, and the answer is always to drop the oldest chunk.
        if let Err(flume::TrySendError::Full(buffer) | flume::TrySendError::Disconnected(buffer)) =
            self.chunks.try_send(buffer)
        {
            if let Ok(oldest) = self.oldest.try_recv() {
                self.dropped += 1;
                let _ = self.spare_return.try_send(oldest);
            }
            if let Err(
                flume::TrySendError::Full(buffer) | flume::TrySendError::Disconnected(buffer),
            ) = self.chunks.try_send(buffer)
            {
                self.dropped += 1;
                let _ = self.spare_return.try_send(buffer);
            }
        }
    }

    fn flush(&mut self) {
        self.pending.clear();
        while let Ok(buffer) = self.oldest.try_recv() {
            let _ = self.spare_return.try_send(buffer);
        }
    }
}

/// The server's downlink: stereo L16 in, two playout queues out. Owned by the transport task.
pub struct PlayoutWriter {
    queues: [PlayoutQueue; 2],
    chunk_samples: usize,
    /// A trailing odd byte of the last frame, awaiting its partner.
    carry_byte: Option<u8>,
    /// A decoded channel-0 sample awaiting its channel-1 partner (a frame ending mid-pair).
    carry_left: Option<i16>,
}

/// The two playout queues of a split at `sample_rate_hz`: the writer for the transport and one
/// reader per party (the offerer's first).
#[must_use]
pub fn playout(sample_rate_hz: u32) -> (PlayoutWriter, [PlayoutReader; 2]) {
    let chunk_samples = playout_chunk_samples(sample_rate_hz).max(1);
    let (first, first_reader) = PlayoutQueue::new(chunk_samples, PLAYOUT_CHUNKS, false);
    let (second, second_reader) = PlayoutQueue::new(chunk_samples, PLAYOUT_CHUNKS, false);
    (
        PlayoutWriter {
            queues: [first, second],
            chunk_samples,
            carry_byte: None,
            carry_left: None,
        },
        [first_reader, second_reader],
    )
}

impl PlayoutWriter {
    /// Take one binary frame of interleaved little-endian L16 stereo. A frame may end anywhere: a
    /// half sample or a lone left sample waits for the next one.
    pub fn push_wire(&mut self, bytes: &[u8]) {
        let mut bytes = bytes;
        if let Some(low) = self.carry_byte.take() {
            let Some((&high, rest)) = bytes.split_first() else {
                self.carry_byte = Some(low);
                return;
            };
            self.push_sample(i16::from_le_bytes([low, high]));
            bytes = rest;
        }
        let (pairs, tail) = bytes.as_chunks::<2>();
        for pair in pairs {
            self.push_sample(i16::from_le_bytes(*pair));
        }
        self.carry_byte = tail.first().copied();
    }

    fn push_sample(&mut self, sample: i16) {
        match self.carry_left.take() {
            None => self.carry_left = Some(sample),
            Some(left) => {
                self.queues[0].pending.push(left);
                self.queues[1].pending.push(sample);
                if self.queues[0].pending.len() >= self.chunk_samples {
                    let chunk_samples = self.chunk_samples;
                    for queue in &mut self.queues {
                        queue.emit(chunk_samples);
                    }
                }
            }
        }
    }

    /// Drop everything queued and half-assembled (the server's `clear`: a barge-in).
    pub fn flush(&mut self) {
        for queue in &mut self.queues {
            queue.flush();
        }
        self.carry_byte = None;
        self.carry_left = None;
    }

    /// Chunks dropped because a queue was full (the party's side of the bot ran ahead of playout).
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.queues[0].dropped + self.queues[1].dropped
    }
}

/// Counters of a mono playout queue, shared by its writer and its reader so the media actor (the
/// reader) can report what the bot's audio did without asking the transport task.
#[derive(Debug, Default)]
pub struct MonoPlayoutStats {
    underruns: AtomicU64,
    overruns: AtomicU64,
    truncations: AtomicU64,
    /// Set by the reader: nobody is listening, so the writer queues nothing.
    muted: std::sync::atomic::AtomicBool,
    /// Counts mutes, so the writer can drop a partial chunk of the audio before one.
    mute_epoch: AtomicU64,
}

impl MonoPlayoutStats {
    /// Pops that found the queue empty and so played silence. An idle bot (nothing queued because
    /// nothing was said) counts here too, once per tick: read it as a rate while the bot is talking.
    #[must_use]
    pub fn underruns(&self) -> u64 {
        self.underruns.load(Ordering::Relaxed)
    }

    /// Chunks dropped because the queue was full: the bot's audio ran ahead of playout and the
    /// oldest was discarded (late audio is worth less than current audio).
    #[must_use]
    pub fn overruns(&self) -> u64 {
        self.overruns.load(Ordering::Relaxed)
    }

    /// Chunks cut short because the reader's buffer was smaller than the chunk: the tick and the
    /// queue disagree on a ptime, and audio was lost.
    #[must_use]
    pub fn truncations(&self) -> u64 {
        self.truncations.load(Ordering::Relaxed)
    }
}

/// The media actor's end of a [`playout_mono`] queue: one party, one chunk per tick.
#[derive(Clone)]
pub struct MonoPlayoutReader {
    reader: PlayoutReader,
    stats: Arc<MonoPlayoutStats>,
    /// Held by every clone of the reader; the writer watches it ([`MonoPlayoutWriter::reader_gone`]).
    _alive: Arc<()>,
}

impl MonoPlayoutReader {
    /// Fill `out` with the oldest queued chunk, or with silence when the queue is empty (counted as
    /// an underrun). Returns whether real audio was written. A chunk shorter than `out` is padded
    /// with silence, a longer one is cut: the caller's tick is the clock, never the queue's.
    /// Caller-owned buffer and a recycled chunk, so a steady-state tick allocates nothing.
    pub fn pop_into(&self, out: &mut [i16]) -> bool {
        match self.reader.pop() {
            Some(chunk) => {
                let count = chunk.len().min(out.len());
                if chunk.len() > out.len() {
                    self.stats.truncations.fetch_add(1, Ordering::Relaxed);
                }
                out[..count].copy_from_slice(&chunk[..count]);
                out[count..].fill(0);
                self.reader.recycle(chunk);
                true
            }
            None => {
                out.fill(0);
                self.stats.underruns.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Chunks waiting.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.reader.queued()
    }

    /// Drop everything queued, so a bot that is gone does not play on.
    pub fn flush(&self) {
        self.reader.flush();
    }

    /// Whether the writer is gone (see [`PlayoutReader::writer_gone`]).
    #[must_use]
    pub fn writer_gone(&self) -> bool {
        self.reader.writer_gone()
    }

    /// Stop (or resume) the writer queueing: while muted, whatever the writer is given is dropped
    /// instead of waiting in the queue, so nothing said while nobody listened is played late.
    /// Muting also drops what is already queued.
    pub fn set_muted(&self, muted: bool) {
        if muted {
            // A new mute: the writer drops what it half-assembled when it sees the epoch move.
            // The flag goes first, so a writer that sees the new epoch also sees the mute and
            // cannot append pre-mute audio after clearing its partial chunk.
            self.stats.muted.store(true, Ordering::Release);
            self.stats.mute_epoch.fetch_add(1, Ordering::AcqRel);
            self.reader.flush();
        } else if self.stats.muted.load(Ordering::Acquire) {
            // A chunk the writer emitted just before it saw the mute is still queued: it goes
            // before the flag is cleared, so nothing said while nobody listened plays on resume.
            // Only on a real resume: unmuting a queue that was never muted keeps what it holds.
            self.reader.flush();
            self.stats.muted.store(false, Ordering::Release);
        }
    }

    /// The queue's counters.
    #[must_use]
    pub fn stats(&self) -> &Arc<MonoPlayoutStats> {
        &self.stats
    }
}

/// The transport side of a [`playout_mono`] queue: PCM in at the wire rate, whole chunks out.
pub struct MonoPlayoutWriter {
    queue: PlayoutQueue,
    chunk_samples: usize,
    stats: Arc<MonoPlayoutStats>,
    reader_alive: std::sync::Weak<()>,
    /// The mute epoch the writer last saw ([`MonoPlayoutStats`]).
    seen_mute_epoch: u64,
}

/// A bounded mono playout queue at `sample_rate_hz`: one [`PLAYOUT_CHUNK_MS`] chunk per actor tick,
/// at most `bound_chunks` queued. Past that the oldest chunk is dropped and counted; an empty queue
/// reads as silence and is counted too ([`MonoPlayoutStats`]).
#[must_use]
pub fn playout_mono(
    sample_rate_hz: u32,
    bound_chunks: usize,
) -> (MonoPlayoutWriter, MonoPlayoutReader) {
    let chunk_samples = playout_chunk_samples(sample_rate_hz).max(1);
    let (queue, reader) = PlayoutQueue::new(chunk_samples, bound_chunks.max(1), true);
    let alive = Arc::new(());
    let stats = Arc::new(MonoPlayoutStats::default());
    (
        MonoPlayoutWriter {
            queue,
            chunk_samples,
            stats: Arc::clone(&stats),
            reader_alive: Arc::downgrade(&alive),
            seen_mute_epoch: 0,
        },
        MonoPlayoutReader {
            reader,
            stats,
            _alive: alive,
        },
    )
}

impl MonoPlayoutWriter {
    /// Take PCM of any length; every full chunk is queued and the remainder waits for the next call.
    pub fn push_pcm(&mut self, pcm: &[i16]) {
        if self.reader_gone() {
            return;
        }
        let epoch = self.stats.mute_epoch.load(Ordering::Acquire);
        if epoch != self.seen_mute_epoch {
            // Audio assembled before a mute is not completed by audio after it.
            self.seen_mute_epoch = epoch;
            self.queue.pending.clear();
        }
        if self.is_muted() {
            self.queue.pending.clear();
            return;
        }
        self.queue.pending.extend_from_slice(pcm);
        while self.queue.pending.len() >= self.chunk_samples {
            let before = self.queue.dropped;
            self.queue.emit(self.chunk_samples);
            let dropped = self.queue.dropped - before;
            if dropped > 0 {
                self.stats.overruns.fetch_add(dropped, Ordering::Relaxed);
            }
        }
    }

    /// Whether the reader has muted the queue ([`MonoPlayoutReader::set_muted`]).
    #[must_use]
    pub fn is_muted(&self) -> bool {
        self.stats.muted.load(Ordering::Acquire)
    }

    /// Drop everything queued and half-assembled (a barge-in, a `clear`, the end of the stream).
    pub fn flush(&mut self) {
        self.queue.flush();
    }

    /// Whether every [`MonoPlayoutReader`] (and its clones) is gone: nobody is playing this queue, so
    /// pushing is pointless and the owner should wind down rather than churn every tick.
    #[must_use]
    pub fn reader_gone(&self) -> bool {
        self.reader_alive.strong_count() == 0
    }

    /// The queue's counters.
    #[must_use]
    pub fn stats(&self) -> &Arc<MonoPlayoutStats> {
        &self.stats
    }
}

/// Run a split's transport until the server closes, sends `stop`, or the call side goes away: send
/// `start`, write each assembled uplink frame as a binary frame (handing its buffer back through
/// `recycle`), and feed every inbound binary frame to `downlink`. A `clear` control frame flushes the
/// playout queues; other control frames have nothing to act on.
///
/// Every write is bounded by [`crate::bridge::WS_WRITE_TIMEOUT`]. Generic over the socket IO so it
/// tests over an in-memory duplex.
pub async fn run_ws_split<S>(
    socket: WebSocketStream<S>,
    start: ControlMessage,
    frames: flume::Receiver<Vec<u8>>,
    recycle: flume::Sender<Vec<u8>>,
    mut downlink: PlayoutWriter,
    stop: tokio::sync::oneshot::Receiver<()>,
) -> Result<SplitEndReason, BridgeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let outcome = drive_ws_split(socket, start, frames, recycle, &mut downlink, stop).await;
    // However the stream ended, what the bot had sent and the actor had not yet played goes with it,
    // before the end is reported: queued audio outlives its writer, and up to a second of a bot that
    // is gone would otherwise play on into a call the controller has been told is silent.
    downlink.flush();
    outcome
}

async fn drive_ws_split<S>(
    socket: WebSocketStream<S>,
    start: ControlMessage,
    frames: flume::Receiver<Vec<u8>>,
    recycle: flume::Sender<Vec<u8>>,
    downlink: &mut PlayoutWriter,
    mut stop: tokio::sync::oneshot::Receiver<()>,
) -> Result<SplitEndReason, BridgeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut sink, mut stream) = socket.split();
    send_within(&mut sink, Message::text(start.to_json()?)).await?;

    let reason = loop {
        tokio::select! {
            incoming = stream.next() => match incoming {
                Some(Ok(Message::Binary(bytes))) => downlink.push_wire(&bytes),
                Some(Ok(Message::Text(text))) => match ControlMessage::from_json(text.as_str()) {
                    Ok(ControlMessage::Stop(_)) => break SplitEndReason::ServerStopped,
                    Ok(ControlMessage::Clear(_)) => downlink.flush(),
                    Ok(_) => {}
                    Err(error) => tracing::debug!(%error, "ws split ignoring malformed control frame"),
                },
                Some(Ok(Message::Close(_))) | None => break SplitEndReason::ServerClosed,
                Some(Ok(_)) => {} // ping / pong: handled by tungstenite
                Some(Err(error)) => return Err(error.into()),
            },
            received = frames.recv_async() => match received {
                Ok(frame) => {
                    let result =
                        send_within(&mut sink, Message::binary(Bytes::copy_from_slice(&frame))).await;
                    let _ = recycle.send(frame);
                    result?;
                }
                Err(_) => break SplitEndReason::CallEnded,
            },
            // The engine ended the split (or is gone): close the stream the way a stream that ends
            // is closed, in this task, so nothing that ended it waits for the peer.
            _ = &mut stop => break SplitEndReason::CallEnded,
        }
    };
    // Whatever ended the stream: before the closing handshake, which can take a second, what the
    // bot said and the actor has not played goes, so nothing plays after the end is reported.
    downlink.flush();
    close_handshake(&mut sink, &mut stream).await;
    Ok(reason)
}

/// Interleave two mono channels into stereo little-endian L16 bytes, as the server sends them.
#[cfg(test)]
fn interleave(left: &[i16], right: &[i16]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (l, r) in left.iter().zip(right) {
        bytes.extend_from_slice(&l.to_le_bytes());
        bytes.extend_from_slice(&r.to_le_bytes());
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::l16_le_to_pcm;
    use crate::bridge::protocol::{
        ClearData, Direction, Encoding, Endianness, MediaFormat, StopData,
    };
    use crate::bridge::tee::{plan_ws_tee, start_message};
    use futures_util::SinkExt;
    use std::time::Duration;
    use tokio_tungstenite::tungstenite::protocol::Role;

    fn drain(reader: &PlayoutReader) -> Vec<i16> {
        let mut samples = Vec::new();
        while let Some(chunk) = reader.pop() {
            samples.extend_from_slice(&chunk);
            reader.recycle(chunk);
        }
        samples
    }

    #[test]
    fn a_stereo_frame_is_deinterleaved_into_the_two_party_queues() {
        let (mut writer, [first, second]) = playout(8_000);
        let left = vec![100i16; 160];
        let right = vec![-200i16; 160];
        writer.push_wire(&interleave(&left, &right));
        assert_eq!(drain(&first), left, "channel 0 is the offerer's");
        assert_eq!(drain(&second), right, "channel 1 is the answerer's");
    }

    #[test]
    fn a_frame_may_end_mid_sample_or_mid_pair_and_nothing_shifts() {
        let (mut writer, [first, second]) = playout(8_000);
        let left: Vec<i16> = (0..160).map(|n| n as i16 + 1).collect();
        let right: Vec<i16> = (0..160).map(|n| -(n as i16) - 1).collect();
        let bytes = interleave(&left, &right);
        // Odd split points: inside a sample, and between a left and its right.
        for piece in [&bytes[..3], &bytes[3..4], &bytes[4..5], &bytes[5..]] {
            writer.push_wire(piece);
        }
        assert_eq!(drain(&first), left);
        assert_eq!(drain(&second), right);
    }

    #[test]
    fn a_partial_chunk_waits_and_a_whole_one_is_released() {
        let (mut writer, [first, _second]) = playout(16_000);
        let chunk = playout_chunk_samples(16_000);
        assert_eq!(chunk, 320);
        writer.push_wire(&interleave(&vec![1i16; chunk - 1], &vec![2i16; chunk - 1]));
        assert_eq!(first.queued(), 0, "less than 20 ms is not a chunk yet");
        writer.push_wire(&interleave(&[1i16], &[2i16]));
        assert_eq!(first.queued(), 1);
    }

    #[test]
    fn a_full_queue_drops_the_oldest_chunk_and_counts_it() {
        let (mut writer, [first, second]) = playout(8_000);
        let total = PLAYOUT_CHUNKS + 5;
        for index in 0..total {
            let value = index as i16;
            writer.push_wire(&interleave(&vec![value; 160], &vec![-value; 160]));
        }
        assert_eq!(first.queued(), PLAYOUT_CHUNKS, "bounded at one second");
        assert_eq!(second.queued(), PLAYOUT_CHUNKS);
        assert_eq!(writer.dropped(), 10, "five oldest chunks of each party");
        let oldest = first.pop().expect("a chunk");
        assert_eq!(oldest[0], 5, "the newest audio is kept");
    }

    #[test]
    fn a_flush_drops_everything_queued_and_half_assembled() {
        let (mut writer, [first, second]) = playout(8_000);
        writer.push_wire(&interleave(&vec![9i16; 200], &vec![9i16; 200]));
        assert_eq!(first.queued(), 1);
        writer.flush();
        assert_eq!(first.queued() + second.queued(), 0);
        writer.push_wire(&interleave(&vec![3i16; 160], &vec![3i16; 160]));
        assert_eq!(
            drain(&first),
            vec![3i16; 160],
            "the 40 samples left over from before the flush are gone"
        );
    }

    #[test]
    fn a_recycled_buffer_is_the_one_the_writer_fills_next() {
        let (mut writer, [first, _second]) = playout(8_000);
        writer.push_wire(&interleave(&[1i16; 160], &[1i16; 160]));
        let chunk = first.pop().expect("a chunk");
        let address = chunk.as_ptr();
        first.recycle(chunk);
        writer.push_wire(&interleave(&[2i16; 160], &[2i16; 160]));
        let again = first.pop().expect("a chunk");
        assert_eq!(again.as_ptr(), address, "no new allocation");
        assert_eq!(again[0], 2);
    }

    #[test]
    fn a_reader_can_flush_what_the_writer_left_behind() {
        let (mut writer, [first, second]) = playout(8_000);
        writer.push_wire(&interleave(&[1i16; 480], &[2i16; 480]));
        drop(writer);
        assert_eq!((first.queued(), second.queued()), (3, 3));
        first.flush();
        second.flush();
        assert_eq!((first.queued(), second.queued()), (0, 0));
    }

    #[test]
    fn a_reader_that_is_gone_does_not_stall_or_panic_the_writer() {
        let (mut writer, [first, second]) = playout(8_000);
        drop(first);
        drop(second);
        for _ in 0..(PLAYOUT_CHUNKS * 2) {
            writer.push_wire(&interleave(&[1i16; 160], &[1i16; 160]));
        }
    }

    fn mono_drain(reader: &MonoPlayoutReader, chunk: usize) -> Vec<i16> {
        let mut samples = Vec::new();
        let mut out = vec![0i16; chunk];
        while reader.queued() > 0 {
            assert!(reader.pop_into(&mut out));
            samples.extend_from_slice(&out);
        }
        samples
    }

    #[test]
    fn a_mono_writer_releases_whole_chunks_and_holds_the_remainder() {
        let (mut writer, reader) = playout_mono(8_000, 5);
        writer.push_pcm(&[1i16; 100]);
        assert_eq!(reader.queued(), 0, "less than 20 ms is not a chunk yet");
        writer.push_pcm(&[2i16; 70]);
        assert_eq!(reader.queued(), 1);
        let drained = mono_drain(&reader, 160);
        assert_eq!(&drained[..100], &[1i16; 100][..]);
        assert_eq!(&drained[100..], &[2i16; 60][..]);
        writer.push_pcm(&[3i16; 150]);
        assert_eq!(
            reader.queued(),
            1,
            "the 10 samples left over complete the next chunk"
        );
    }

    #[test]
    fn a_mono_underrun_plays_silence_and_is_counted() {
        let (_writer, reader) = playout_mono(8_000, 5);
        let mut out = [7i16; 160];
        assert!(!reader.pop_into(&mut out));
        assert_eq!(out, [0i16; 160], "silence, not stale audio");
        assert!(!reader.pop_into(&mut out));
        assert_eq!(reader.stats().underruns(), 2);
    }

    #[test]
    fn a_mono_overrun_drops_the_oldest_chunk_and_counts_it() {
        let (mut writer, reader) = playout_mono(8_000, 5);
        for index in 0..8i16 {
            writer.push_pcm(&[index; 160]);
        }
        assert_eq!(reader.queued(), 5, "bounded");
        assert_eq!(writer.stats().overruns(), 3);
        assert_eq!(reader.stats().overruns(), 3, "one counter for both ends");
        let mut out = [0i16; 160];
        assert!(reader.pop_into(&mut out));
        assert_eq!(out[0], 3, "the newest audio is kept");
    }

    #[test]
    fn a_mono_chunk_is_cut_or_padded_to_the_callers_buffer() {
        let (mut writer, reader) = playout_mono(8_000, 5);
        writer.push_pcm(&[4i16; 320]);
        let mut short = [0i16; 100];
        assert!(reader.pop_into(&mut short));
        assert_eq!(short, [4i16; 100]);
        let mut long = [9i16; 200];
        assert!(reader.pop_into(&mut long));
        assert_eq!(&long[..160], &[4i16; 160][..]);
        assert_eq!(&long[160..], &[0i16; 40][..], "padded with silence");
    }

    #[test]
    fn a_mono_flush_drops_queued_and_half_assembled_audio() {
        let (mut writer, reader) = playout_mono(8_000, 5);
        writer.push_pcm(&[5i16; 200]);
        assert_eq!(reader.queued(), 1);
        writer.flush();
        assert_eq!(reader.queued(), 0);
        writer.push_pcm(&[6i16; 160]);
        assert_eq!(
            mono_drain(&reader, 160),
            vec![6i16; 160],
            "the 40 left over are gone"
        );
    }

    #[test]
    fn a_mono_reader_can_flush_what_the_writer_left_behind() {
        let (mut writer, reader) = playout_mono(8_000, 5);
        writer.push_pcm(&[1i16; 480]);
        drop(writer);
        assert_eq!(reader.queued(), 3);
        reader.flush();
        assert_eq!(reader.queued(), 0);
    }

    #[test]
    fn a_mono_recycled_buffer_is_the_one_the_writer_fills_next() {
        let (mut writer, reader) = playout_mono(8_000, 5);
        writer.push_pcm(&[1i16; 160]);
        let mut out = [0i16; 160];
        assert!(reader.pop_into(&mut out));
        writer.push_pcm(&[2i16; 160]);
        assert!(reader.pop_into(&mut out));
        assert_eq!(out[0], 2);
        assert_eq!(writer.stats().overruns() + reader.stats().underruns(), 0);
    }

    #[test]
    fn a_mono_writer_sees_that_its_reader_is_gone_and_stops_queueing() {
        let (mut writer, reader) = playout_mono(8_000, 5);
        let copy = reader.clone();
        assert!(!writer.reader_gone());
        drop(reader);
        assert!(!writer.reader_gone(), "a clone still reads");
        drop(copy);
        assert!(writer.reader_gone());
        writer.push_pcm(&[1i16; 160 * 20]);
        assert_eq!(
            writer.stats().overruns(),
            0,
            "nothing is churned for a reader that is gone"
        );
    }

    #[test]
    fn a_chunk_cut_to_a_shorter_buffer_is_counted() {
        let (mut writer, reader) = playout_mono(8_000, 5);
        writer.push_pcm(&[4i16; 320]);
        let mut short = [0i16; 100];
        assert!(reader.pop_into(&mut short));
        assert_eq!(reader.stats().truncations(), 1);
        let mut exact = [0i16; 160];
        writer.push_pcm(&[4i16; 160]);
        assert!(reader.pop_into(&mut exact));
        assert_eq!(
            reader.stats().truncations(),
            1,
            "an exact fit loses nothing"
        );
    }

    #[test]
    fn a_mono_writer_survives_a_reader_that_is_gone() {
        let (mut writer, reader) = playout_mono(8_000, 5);
        drop(reader);
        for _ in 0..20 {
            writer.push_pcm(&[1i16; 160]);
        }
    }

    fn format() -> MediaFormat {
        MediaFormat {
            encoding: Encoding::L16,
            sample_rate: 8_000,
            channels: 2,
            bit_depth: 16,
            endianness: Endianness::Little,
            ptime: 20,
        }
    }

    async fn socket_pair() -> (
        WebSocketStream<tokio::io::DuplexStream>,
        WebSocketStream<tokio::io::DuplexStream>,
    ) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
        let client = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
        (client, server)
    }

    #[tokio::test]
    async fn the_transport_announces_a_duplex_stereo_stream_then_moves_audio_both_ways() {
        let (client, mut server) = socket_pair().await;
        let plan = plan_ws_tee(format(), true, false);
        let start = start_message(
            "split-1",
            "call-1",
            plan.format,
            plan.tracks.clone(),
            Direction::Duplex,
        );
        let (writer, [first, second]) = playout(8_000);
        let (_keep, stop) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(run_ws_split(
            client,
            start,
            plan.frames.clone(),
            plan.recycle.clone(),
            writer,
            stop,
        ));

        let announced = server.next().await.expect("frame").expect("ok");
        let Message::Text(text) = announced else {
            panic!("start is a text frame");
        };
        let ControlMessage::Start(data) = ControlMessage::from_json(text.as_str()).expect("json")
        else {
            panic!("a start message");
        };
        assert_eq!(data.direction, Direction::Duplex);
        assert_eq!(data.media.channels, 2);

        // Downlink: the server's stereo lands in the two queues.
        server
            .send(Message::binary(interleave(&[7i16; 160], &[-7i16; 160])))
            .await
            .expect("server sends");
        tokio::time::timeout(Duration::from_secs(2), async {
            while first.queued() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the chunk arrives");
        assert_eq!(drain(&first), vec![7i16; 160]);
        assert_eq!(drain(&second), vec![-7i16; 160]);

        // `clear` flushes what is queued.
        server
            .send(Message::binary(interleave(&[1i16; 160], &[1i16; 160])))
            .await
            .expect("server sends");
        let clear = ControlMessage::Clear(ClearData {
            stream_id: "split-1".into(),
            play_id: None,
            reason: None,
        });
        server
            .send(Message::text(clear.to_json().expect("json")))
            .await
            .expect("clear");

        // Uplink: a stereo mixer frame goes out as one binary frame.
        {
            use crate::bridge::tee::{TeeChannel, WsTeeSink};
            use crate::fanout::MediaSink;
            let mut offerer = WsTeeSink::new(TeeChannel::Caller, plan.mixer.clone(), "split", None);
            let mut answerer =
                WsTeeSink::new(TeeChannel::Callee, plan.mixer.clone(), "split", None);
            offerer.write_pcm(&[500i16; 160]);
            answerer.write_pcm(&[-500i16; 160]);
        }
        let frame = server.next().await.expect("frame").expect("ok");
        let Message::Binary(bytes) = frame else {
            panic!("uplink is a binary frame");
        };
        let mut pcm = vec![0i16; bytes.len() / 2];
        l16_le_to_pcm(&bytes, &mut pcm);
        assert_eq!((pcm[0], pcm[1]), (500, -500), "ch0 offerer, ch1 answerer");

        let stop = ControlMessage::Stop(StopData {
            stream_id: "split-1".into(),
            reason: "done".into(),
        });
        server
            .send(Message::text(stop.to_json().expect("json")))
            .await
            .expect("stop");
        let reason = task.await.expect("joined").expect("ended cleanly");
        assert_eq!(reason, SplitEndReason::ServerStopped);
    }

    /// Whatever the bot had sent and the actor had not played yet does not play on after the stream
    /// ended: the call goes quiet at once, whichever way it ended.
    #[tokio::test]
    async fn the_queues_are_flushed_however_the_stream_ends() {
        for how in ["stop", "close", "drop"] {
            let (client, mut server) = socket_pair().await;
            let plan = plan_ws_tee(format(), true, false);
            let start = start_message("s", "c", plan.format, plan.tracks, Direction::Duplex);
            let (writer, [first, second]) = playout(8_000);
            let (_keep, stop) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(run_ws_split(
                client,
                start,
                plan.frames,
                plan.recycle,
                writer,
                stop,
            ));
            let _ = server.next().await;
            for _ in 0..10 {
                server
                    .send(Message::binary(interleave(&[5i16; 160], &[5i16; 160])))
                    .await
                    .expect("server sends");
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                while first.queued() < 10 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("the audio is queued");
            match how {
                "stop" => {
                    let stop = ControlMessage::Stop(StopData {
                        stream_id: "s".into(),
                        reason: "done".into(),
                    });
                    server
                        .send(Message::text(stop.to_json().expect("json")))
                        .await
                        .expect("stop");
                }
                "close" => server.close(None).await.expect("close"),
                _ => drop(server),
            }
            let _ = task.await.expect("joined");
            assert_eq!(
                (first.queued(), second.queued()),
                (0, 0),
                "{how}: nothing is left to play after the end"
            );
        }
    }

    #[tokio::test]
    async fn a_closing_server_ends_the_transport_as_closed() {
        let (client, mut server) = socket_pair().await;
        let plan = plan_ws_tee(format(), true, false);
        let start = start_message("s", "c", plan.format, plan.tracks, Direction::Duplex);
        let (writer, _readers) = playout(8_000);
        let (_keep, stop) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(run_ws_split(
            client,
            start,
            plan.frames,
            plan.recycle,
            writer,
            stop,
        ));
        let _ = server.next().await;
        server.close(None).await.expect("close");
        assert_eq!(
            task.await.expect("joined").expect("ended cleanly"),
            SplitEndReason::ServerClosed
        );
    }

    #[tokio::test]
    async fn the_close_handshake_is_bounded_and_returns_early_when_the_bot_answers() {
        use crate::bridge::ws::close_test_support::{assert_bounded, time_the_close};
        let mut elapsed = Vec::new();
        for answers in [false, true] {
            let (client, server) = socket_pair().await;
            let plan = plan_ws_tee(format(), true, false);
            let start = start_message("s", "c", plan.format, plan.tracks, Direction::Duplex);
            let (writer, _readers) = playout(8_000);
            let (_keep, stop) = tokio::sync::oneshot::channel();
            let transport = tokio::spawn(run_ws_split(
                client,
                start,
                plan.frames,
                plan.recycle,
                writer,
                stop,
            ));
            // The call side is gone: the frames channel closes and the split ends.
            drop(plan.mixer);
            elapsed.push(time_the_close(server, answers, transport).await);
        }
        assert_bounded(elapsed[0], elapsed[1]);
    }

    /// A chunk the writer emitted just before it saw the mute is still queued when the hold ends: it
    /// goes with the unmute, and does not play on resume.
    #[test]
    fn unmuting_drops_a_chunk_that_slipped_in_before_the_writer_saw_the_mute() {
        let (mut writer, reader) = playout_mono(8_000, 4);
        writer.push_pcm(&vec![7i16; playout_chunk_samples(8_000)]);
        // The reader's mute and flush ran, then the writer, past its check, queued one more.
        reader.stats.muted.store(true, Ordering::Release);
        assert_eq!(reader.queued(), 1);
        reader.set_muted(false);
        assert_eq!(reader.queued(), 0);
        writer.push_pcm(&vec![9i16; playout_chunk_samples(8_000)]);
        assert_eq!(reader.queued(), 1, "and the writer queues again afterwards");
    }

    /// The engine ends a split: what the bot had said and the actor had not played is dropped at the
    /// stop, not after the closing handshake, which a peer that never answers holds for a second.
    #[tokio::test]
    async fn a_stop_drops_the_queued_downlink_before_the_closing_handshake() {
        let (client, mut server) = socket_pair().await;
        let plan = plan_ws_tee(format(), true, false);
        let start = start_message("s", "c", plan.format, plan.tracks, Direction::Duplex);
        let (writer, [first, _second]) = playout(8_000);
        let (stop_tx, stop) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(run_ws_split(
            client,
            start,
            plan.frames,
            plan.recycle,
            writer,
            stop,
        ));
        let _ = server.next().await;
        for _ in 0..5 {
            server
                .send(Message::binary(interleave(&[5i16; 160], &[5i16; 160])))
                .await
                .expect("server sends");
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while first.queued() == 0 {
            assert!(std::time::Instant::now() < deadline, "audio queued");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // The peer is held and never answers the Close.
        stop_tx.send(()).expect("stop");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!task.is_finished(), "still inside the closing handshake");
        assert_eq!(first.queued(), 0, "nothing plays after the stop");
        drop(server);
        let _ = task.await;
    }

    /// Unmuting a queue that was not muted (a refresh that changes no direction) keeps what it holds.
    #[test]
    fn unmuting_a_queue_that_was_never_muted_keeps_what_it_holds() {
        let (mut writer, reader) = playout_mono(8_000, 4);
        writer.push_pcm(&vec![7i16; playout_chunk_samples(8_000)]);
        reader.set_muted(false);
        assert_eq!(reader.queued(), 1);
    }

    /// Half a chunk assembled before a mute is not completed by audio after it.
    #[test]
    fn a_partial_chunk_does_not_survive_a_mute() {
        let (mut writer, reader) = playout_mono(8_000, 4);
        let half = playout_chunk_samples(8_000) / 2;
        writer.push_pcm(&vec![7i16; half]);
        reader.set_muted(true);
        reader.set_muted(false);
        writer.push_pcm(&vec![9i16; half]);
        assert_eq!(reader.queued(), 0, "the halves are not joined into a chunk");
    }

    /// The uplink closes together with the stop (the call going away): the downlink is dropped before
    /// the closing handshake all the same.
    #[tokio::test]
    async fn a_stop_with_the_uplink_closed_drops_the_queued_downlink_before_the_handshake() {
        for _ in 0..10 {
            let (client, mut server) = socket_pair().await;
            let plan = plan_ws_tee(format(), true, false);
            let start = start_message("s", "c", plan.format, plan.tracks, Direction::Duplex);
            let (writer, [first, _second]) = playout(8_000);
            let (_keep, stop) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(run_ws_split(
                client,
                start,
                plan.frames,
                plan.recycle,
                writer,
                stop,
            ));
            let _ = server.next().await;
            for _ in 0..5 {
                server
                    .send(Message::binary(interleave(&[5i16; 160], &[5i16; 160])))
                    .await
                    .expect("server sends");
            }
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while first.queued() == 0 {
                assert!(std::time::Instant::now() < deadline, "audio queued");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            drop(plan.mixer);
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert!(!task.is_finished(), "still inside the closing handshake");
            assert_eq!(first.queued(), 0, "nothing plays once the stream is over");
            drop(server);
            let _ = task.await;
        }
    }
}
