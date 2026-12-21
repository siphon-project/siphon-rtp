//! The bridge session: **takeover mode's** RTP shell around the PCM core.
//!
//! In takeover mode the WS server *is* leg A's far side, so the session owns a [`MediaLeg`] and the
//! RTP boundary sits here: leg A's inbound RTP is jitter-buffered and decoded into the
//! [`BridgeCore`]'s uplink, and the core's downlink playout frame is encoded back into an RTP packet
//! for the call. Everything that is not RTP — uplink cleaning, VAD/barge-in, the playout queue, the
//! WS control protocol — lives in [`BridgeCore`], so a **teed** call (whose media pipeline has
//! already decoded the frame) reuses the identical audio logic without a second jitter buffer.
//!
//! - **Uplink** (call → server): RTP in → [`MediaLeg`] jitter/decode → *(wire-rate conversion)* →
//!   [`BridgeCore`] → L16 WS frame.
//! - **Downlink** (server → call): WS binary frame → [`BridgeCore`] playout → one frame/tick →
//!   *(wire-rate conversion)* → [`MediaLeg`] encode → RTP to the call.
//! - **Barge-in**: `clear` (or the local VAD) drops the queued playout within one tick.
//!
//! **Where the rate boundary sits.** The WS **wire rate** is negotiated independently of the leg's
//! codec rate (see [`super::wire_rate`]), so the RTP shell — this module — owns both conversions and
//! the [`BridgeCore`] inside it runs entirely in the **wire** domain. That placement is deliberate:
//! it keeps the core's uplink, its downlink playout, its noise suppressor and its echo canceller's
//! near-end *and* far-end signals in one single rate, which is exactly what the echo canceller
//! requires (see [`BridgeCore`]'s module docs). A leg whose codec rate already equals the wire rate
//! builds no resampler at all and takes the identical per-tick path it always did.

use crate::bridge::audio::{BridgeCore, MAX_FRAME_SAMPLES, MAX_FRAME_VALUES, MAX_PTIME_MS};
use crate::bridge::protocol::{ControlMessage, Direction, MediaFormat};
use crate::bridge::taps::{RecordingTaps, TakenRecordingTaps, TapSide};
use crate::fanout::MediaSink;
use crate::leg::{MediaLeg, PcmFrame};
use siphon_rtp_dsp::resample::Resampler;
use siphon_rtp_dsp::{EchoCanceller, VoiceDetector};

/// Headroom on a resample buffer for the polyphase filter's fractional remainder, which can put one
/// extra sample in a frame when the rate ratio is not an integer. Mirrors the tee's own slack
/// ([`super::tee`]) — both reserve once at construction so the per-frame path never grows a `Vec`.
const RESAMPLE_SLACK_SAMPLES: usize = 8;

/// What one [`BridgeSession::tick`] produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TickResult {
    /// Bytes written to the uplink (WS binary) buffer, or 0 if nothing to send this tick.
    pub uplink_bytes: usize,
    /// Bytes written to the downlink (RTP-to-call) buffer, or 0 if the playout queue was empty.
    pub downlink_bytes: usize,
}

/// A bidirectional WS↔leg bridge session for one call leg (takeover mode).
pub struct BridgeSession {
    leg: MediaLeg,
    core: BridgeCore,
    /// Audio channels the leg's decoder emits per frame — 1 for every telephony codec, 2 for a
    /// stereo Opus ingress (RFC 7587 §6.1 `sprop-stereo=1`). Cached at construction so the per-tick
    /// path does not pay a virtual call for it; handed to [`BridgeCore::commit_uplink`], which folds
    /// the decoded frame to the mono the WS format advertises.
    decode_channels: u8,
    /// Uplink frames the leg's decoder rejected. Counted so a persistently undecodable stream is
    /// visible rather than silent — a swallowed decode error here means a call that looks healthy
    /// from every angle while carrying no audio at all to the server.
    uplink_decode_errors: u64,
    /// Downlink frames the leg's encoder rejected (e.g. a server frame that is not one codec frame
    /// long, or a payload past the MTU bound). Same reasoning as `uplink_decode_errors`.
    downlink_encode_errors: u64,
    /// Uplink conversion **leg codec rate → wire rate**, or `None` when the two already match (the
    /// default, and the zero-cost path: the leg then decodes straight into the core's staging slot).
    uplink_resampler: Option<Resampler>,
    /// Downlink conversion **wire rate → leg codec rate**, or `None` when they match. Without it a
    /// server rendering at any other rate is encoded sample-for-sample into the leg's codec and the
    /// call hears the wrong speed and pitch — the bug this conversion exists to close.
    downlink_resampler: Option<Resampler>,
    /// Decode target for the **converting** uplink path only: the leg cannot decode into the core's
    /// slot when a conversion sits between them, so it decodes here first. Interleaved values (the
    /// decoder's buffer contract), so it is measured against [`MAX_FRAME_VALUES`]. Empty — and never
    /// touched — when no uplink conversion is engaged.
    uplink_scratch: Vec<i16>,
    /// Converted uplink frame handed to the core. Capacity reserved once from the wire rate and the
    /// ptime ceiling; `clear`ed (never reallocated) each tick.
    uplink_converted: Vec<i16>,
    /// Converted downlink frame handed to the encoder. Same reservation contract as above, sized from
    /// the **leg** rate (the conversion's output).
    downlink_converted: Vec<i16>,
    /// Decoded recordings tapping this call — see [`crate::bridge::taps`]. Empty unless a
    /// recording is running, and an empty set costs the tick two empty loops.
    recording_taps: RecordingTaps,
    /// The negotiated RFC 4733 telephone-event payload type and its clock rate, when the leg has one:
    /// packets on it are events, never audio.
    telephone_event: Option<(u8, u32)>,
    /// Collapses the redundant packets of one press into one event.
    dtmf: crate::dtmf::DtmfDetector,
}

/// The longest frame at `rate_hz` the ptime ceiling allows, in samples.
fn ceiling_frame_samples(rate_hz: u32) -> usize {
    (rate_hz as usize / 1000) * MAX_PTIME_MS
}

/// Capacity for one converted frame at `output_rate_hz`: the longest frame the ptime ceiling allows,
/// plus slack for the polyphase remainder. Reserved once so `Resampler::process` — which *appends*
/// into a `Vec` — never grows it on the per-tick path. The reservation is only exact because both
/// directions clamp their **input** to [`ceiling_frame_samples`] of the conversion's input rate; a
/// frame longer than the ptime ceiling is truncated, exactly as the non-converting path already
/// truncates at [`MAX_FRAME_SAMPLES`].
fn converted_frame_capacity(output_rate_hz: u32) -> usize {
    ceiling_frame_samples(output_rate_hz) + RESAMPLE_SLACK_SAMPLES
}

impl BridgeSession {
    /// Create a session over `leg` for `(stream_id, call_id)` advertising `format`. `playout_cap`
    /// bounds the downlink queue (drop-oldest on overflow — late audio is worthless).
    pub fn new(
        leg: MediaLeg,
        format: MediaFormat,
        stream_id: impl Into<String>,
        call_id: impl Into<String>,
        direction: Direction,
        playout_cap: usize,
    ) -> Self {
        Self {
            decode_channels: leg.decode_channels(),
            leg,
            core: BridgeCore::new(format, stream_id, call_id, direction, playout_cap),
            uplink_decode_errors: 0,
            downlink_encode_errors: 0,
            uplink_resampler: None,
            downlink_resampler: None,
            uplink_scratch: Vec::new(),
            uplink_converted: Vec::new(),
            downlink_converted: Vec::new(),
            recording_taps: RecordingTaps::default(),
            telephone_event: None,
            dtmf: crate::dtmf::DtmfDetector::new(),
        }
    }

    /// Send `metadata` (the controller's opaque per-attach JSON object) as `metadata` in the `start`
    /// frame. `None` sends none.
    #[must_use]
    pub fn with_metadata(mut self, metadata: Option<serde_json::Value>) -> Self {
        self.core = self.core.with_metadata(metadata);
        self
    }

    /// Tell the session which payload type carries RFC 4733 telephone-events, and that stream's clock
    /// rate, which times the durations it reports (not necessarily the audio codec's).
    /// Packets on it are demultiplexed before the audio path: an event payload is four bytes of
    /// digit, volume and duration, and decoding it as audio turns a digit into bogus PCM. Each press
    /// is reported to the server once, as a `dtmf` control message.
    #[must_use]
    pub fn with_telephone_event(mut self, event: Option<(u8, u32)>) -> Self {
        self.telephone_event =
            event.map(|(payload_type, clock_rate_hz)| (payload_type, clock_rate_hz.max(1)));
        self
    }

    /// Attach a decoded recording's sink to one party of this call — see [`TapSide`].
    pub fn add_recording_tap(&mut self, side: TapSide, sink: Box<dyn MediaSink>) {
        self.recording_taps.add(side, sink);
    }

    /// Detach and finish every recording sink tagged `tag` (a recording id).
    pub fn remove_recording_taps(&mut self, tag: &str) {
        self.recording_taps.remove_tagged(tag);
    }

    /// Detach every recording sink, unfinished, to move them onto another media path:
    /// `(caller, heard)`.
    pub fn take_recording_taps(&mut self) -> TakenRecordingTaps {
        self.recording_taps.take_all()
    }

    /// Convert between the leg's codec rate and the negotiated **wire** rate in both directions —
    /// `uplink` is leg → wire (what the server hears), `downlink` is wire → leg (what the call hears).
    /// Build them with [`super::wire_rate::wire_resampler`], which yields `None` when the two rates
    /// are already equal; passing `None` for a direction leaves that direction on the untouched,
    /// zero-cost path it took before wire rates were selectable.
    ///
    /// Both scratch buffers are reserved **here**, from the rate each conversion outputs, so the
    /// per-tick path only ever `clear()`s and refills them.
    #[must_use]
    pub fn with_rate_conversion(
        mut self,
        uplink: Option<Resampler>,
        downlink: Option<Resampler>,
    ) -> Self {
        if let Some(resampler) = uplink.as_ref() {
            // The decoder writes interleaved values into this, so it is the ceiling-sized slot the
            // core would otherwise have lent out (see `BridgeCore::uplink_slot`).
            self.uplink_scratch = vec![0i16; MAX_FRAME_VALUES];
            self.uplink_converted =
                Vec::with_capacity(converted_frame_capacity(resampler.output_rate()));
        }
        if let Some(resampler) = downlink.as_ref() {
            self.downlink_converted =
                Vec::with_capacity(converted_frame_capacity(resampler.output_rate()));
        }
        self.uplink_resampler = uplink;
        self.downlink_resampler = downlink;
        self
    }

    /// The rate the [`BridgeCore`] — and therefore the WS wire, the uplink noise suppressor and both
    /// sides of the echo canceller — runs at, in Hz. Equal to the leg's codec rate unless a wire-rate
    /// conversion was installed.
    #[must_use]
    pub fn wire_sample_rate(&self) -> u32 {
        self.core.format().sample_rate
    }

    /// Whether the uplink is actually being noise-suppressed at the wire rate — see
    /// [`BridgeCore::suppresses_uplink_noise`].
    #[must_use]
    pub fn suppresses_uplink_noise(&self) -> bool {
        self.core.suppresses_uplink_noise()
    }

    /// Whether the uplink is actually being echo-cancelled — see [`BridgeCore::cancels_uplink_echo`].
    #[must_use]
    pub fn cancels_uplink_echo(&self) -> bool {
        self.core.cancels_uplink_echo()
    }

    /// Uplink frames this session's decoder rejected — audio the WS server never received. Non-zero
    /// means the leg is carrying media the bridge cannot decode; see [`BridgeSession::tick`].
    #[must_use]
    pub fn uplink_decode_errors(&self) -> u64 {
        self.uplink_decode_errors
    }

    /// Downlink frames this session's encoder rejected — server audio the call never heard.
    #[must_use]
    pub fn downlink_encode_errors(&self) -> u64 {
        self.downlink_encode_errors
    }

    /// Enable single-channel noise suppression on the uplink audio — see
    /// [`BridgeCore::with_noise_suppression`].
    #[must_use]
    pub fn with_noise_suppression(mut self, enabled: bool) -> Self {
        self.core = self.core.with_noise_suppression(enabled);
        self
    }

    /// Render low-level comfort noise toward the call whenever the server has not supplied a full
    /// ptime, so the leg's egress clock never stops — see [`BridgeCore::with_comfort_idle`]. What a
    /// **takeover** leg always wants: it is the caller's only far side, so a tick that emits nothing
    /// is silence on the wire for as long as the server is quiet.
    #[must_use]
    pub fn with_comfort_idle(mut self, enabled: bool) -> Self {
        self.core = self.core.with_comfort_idle(enabled);
        self
    }

    /// Enable local energy-VAD turn-taking (and optional barge-in) on the uplink — see
    /// [`BridgeCore::with_vad`].
    #[must_use]
    pub fn with_vad(mut self, threshold: i64, hangover_frames: u32, barge_in: bool) -> Self {
        self.core = self.core.with_vad(threshold, hangover_frames, barge_in);
        self
    }

    /// Enable turn-taking with a caller-chosen detector and a leading minimum-speech run — see
    /// [`BridgeCore::with_voice_detector`].
    #[must_use]
    pub fn with_voice_detector(
        mut self,
        detector: VoiceDetector,
        minimum_speech_frames: u32,
        barge_in: bool,
    ) -> Self {
        self.core = self
            .core
            .with_voice_detector(detector, minimum_speech_frames, barge_in);
        self
    }

    /// Attach an echo canceller to the uplink audio — see [`BridgeCore::with_echo_canceller`].
    #[must_use]
    pub fn with_echo_canceller(mut self, echo_canceller: Option<EchoCanceller>) -> Self {
        self.core = self.core.with_echo_canceller(echo_canceller);
        self
    }

    /// Take the next tick-originated control message to send to the server (turn signals), or `None`.
    pub fn next_control(&mut self) -> Option<ControlMessage> {
        self.core.next_control()
    }

    /// The `start` message to send as the first text frame.
    pub fn start_message(&self) -> ControlMessage {
        self.core.start_message()
    }

    /// Whether a `stop` has been received/sent (the driver should close the socket).
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.core.is_stopped()
    }

    /// Frames currently queued for downlink playout.
    #[must_use]
    pub fn playout_depth(&self) -> usize {
        self.core.playout_depth()
    }

    /// Buffered downlink audio in samples — see [`BridgeCore::playout_samples`].
    #[must_use]
    pub fn playout_samples(&self) -> usize {
        self.core.playout_samples()
    }

    /// Feed an inbound RTP packet from the call (uplink ingress).
    pub fn on_rtp(&mut self, packet: &[u8]) {
        if let Some((event_payload_type, _)) = self.telephone_event {
            if let Ok(parsed) = crate::rtp::RtpPacket::parse(packet) {
                if parsed.payload_type == event_payload_type {
                    // The event is not audio: it is accounted, its sequence number is stepped over
                    // (no concealment for it), and the press goes to the server.
                    self.leg.consume_non_audio_rtp(&parsed);
                    if let Ok(presses) = self.dtmf.on_packet(parsed.timestamp, parsed.payload) {
                        self.report_presses(presses);
                    }
                    return;
                }
                // Audio after an event that never ended: that End was lost (RFC 4733 §2.5.1.4).
                let presses = self.dtmf.audio_resumed();
                self.report_presses(presses);
            }
        }
        if let Err(error) = self.leg.ingest_rtp(packet) {
            tracing::debug!(%error, "bridge dropped malformed ingress RTP");
        }
    }

    /// Let an event with no update for a while end (RFC 4733 §2.5.1.4); out of line so the per-tick
    /// path stays as small as it was.
    #[inline(never)]
    fn time_out_event(&mut self) {
        let presses = self.dtmf.tick(self.core.ptime_ms());
        self.report_presses(presses);
    }

    /// Send the presses the detector completed to the server.
    fn report_presses(&mut self, presses: crate::dtmf::DtmfPresses) {
        let Some((_, clock_rate_hz)) = self.telephone_event else {
            return;
        };
        for press in presses {
            // RFC 4733 §2.5: duration is in timestamp units of the event's own clock.
            let duration_ms = u32::from(press.duration) * 1000 / clock_rate_hz;
            self.core.queue_dtmf(press.digit, duration_ms);
        }
    }

    /// Feed an inbound binary WS frame (downlink playout audio, L16 little-endian).
    pub fn on_ws_binary(&mut self, bytes: &[u8]) {
        self.core.on_ws_binary(bytes);
    }

    /// Handle an inbound control message, returning a message to send back when one is warranted.
    pub fn on_control(&mut self, message: ControlMessage) -> Option<ControlMessage> {
        self.core.on_control(message)
    }

    /// Advance one ptime: decode one frame off the leg into the core's uplink, emit the cleaned L16
    /// uplink frame, and render the core's downlink playout frame to an RTP packet for the call.
    ///
    /// The leg decode and the core's playout dequeue touch disjoint state, so the RTP shell may pull
    /// its frame before the core ticks — the echo canceller still references the very downlink frame
    /// this tick renders, and a barge-in still drops it before it is encoded.
    ///
    /// A failed decode or encode is **counted and logged**, never swallowed: dropping it silently
    /// leaves a call that looks healthy from every angle — the socket is up, the ticker runs, RTP
    /// arrives — while the server hears nothing at all.
    pub fn tick(&mut self, uplink_out: &mut [u8], downlink_rtp_out: &mut [u8]) -> TickResult {
        // An event with no update for a while is over, its End lost (RFC 4733 §2.5.1.4): the session's
        // own tick is the clock, so this is as deterministic as the audio it drives.
        // Only a leg that negotiated telephone-events has an event to time out: the common path pays
        // one branch.
        if self.telephone_event.is_some() {
            self.time_out_event();
        }
        // Uplink: decode one PCM frame off the leg's jitter buffer straight into the core's staging
        // slot — no intermediate frame buffer, so the split costs the per-tick path nothing.
        //
        // The slot is the **ceiling**, not this leg's nominal frame, for the same reason the media
        // pipeline hands its decoder a ceiling-sized scratch: what a packet carries is the peer's
        // choice, not the negotiated `a=ptime`. RFC 6716 §3.2 lets an Opus packet hold up to 120 ms
        // whatever was signalled, and RFC 4566 §6 makes `ptime` a recommendation rather than a
        // constraint — sizing the slot at the leg's nominal frame would fail the decode of a longer
        // packet, which is exactly the silent uplink this path already had once.
        //
        // With a wire-rate conversion engaged the decode cannot land in the core's slot — the
        // conversion sits between them — so it lands in this session's own ceiling-sized scratch and
        // the resampled frame is staged instead. Without one, the zero-copy path is unchanged.
        let decoded = match self.uplink_resampler {
            Some(_) => self.leg.next_pcm(&mut self.uplink_scratch),
            None => self.leg.next_pcm(self.core.uplink_slot(MAX_FRAME_VALUES)),
        };
        match decoded {
            Ok(PcmFrame::Decoded(written) | PcmFrame::Concealed(written)) => {
                if let Some(resampler) = self.uplink_resampler.as_mut() {
                    // Fold to mono at the codec boundary first, exactly where `commit_uplink` does it
                    // — resampling interleaved stereo would filter across the channel pair and smear
                    // them into each other. Then convert into the wire rate the core (and the WS
                    // server) work in.
                    let values = written.min(self.uplink_scratch.len());
                    let samples = siphon_rtp_codec::downmix_to_mono(
                        &mut self.uplink_scratch[..values],
                        self.decode_channels,
                    );
                    // Clamp the conversion's input to one ptime-ceiling frame at the *leg's* rate, so
                    // the output can never exceed the capacity reserved for it — the same truncation
                    // `commit_uplink` applies at `MAX_FRAME_SAMPLES` on the non-converting path.
                    // The caller as decoded, at the leg's rate: before the conversion and before any
                    // of the bot-facing processing the core is about to apply.
                    self.recording_taps
                        .write_caller(&self.uplink_scratch[..samples]);
                    let feed = samples
                        .min(MAX_FRAME_SAMPLES)
                        .min(ceiling_frame_samples(resampler.input_rate()));
                    self.uplink_converted.clear();
                    resampler.process(&self.uplink_scratch[..feed], &mut self.uplink_converted);
                    self.core.on_pcm_uplink(&self.uplink_converted);
                } else {
                    self.core.commit_uplink(written, self.decode_channels);
                    // Same tap, zero-copy path: the staged frame is still exactly what was decoded
                    // (leg rate == wire rate here); the core only processes it on its own tick.
                    self.recording_taps.write_caller(self.core.staged_uplink());
                }
            }
            Ok(PcmFrame::Starved) => {} // nothing to play this tick — not a failure
            Err(error) => {
                // First occurrence at `error!`, the rest at `debug!`: a hostile or misconfigured
                // stream must not be able to flood the log one line per ptime.
                self.uplink_decode_errors += 1;
                if self.uplink_decode_errors == 1 {
                    tracing::error!(
                        target: "siphon_rtp::media",
                        %error,
                        nominal_frame_values = self.leg.frame_samples(),
                        channels = self.decode_channels,
                        "ws bridge uplink frame failed to decode — no audio reaches the server \
                         (further failures at debug)"
                    );
                } else {
                    tracing::debug!(
                        target: "siphon_rtp::media",
                        %error,
                        uplink_decode_errors = self.uplink_decode_errors,
                        "ws bridge uplink frame failed to decode — no audio reaches the server"
                    );
                }
            }
        }

        let mut result = TickResult {
            uplink_bytes: self.core.tick(uplink_out),
            downlink_bytes: 0,
        };

        // Downlink: render the frame the core dequeued (absent after a barge-in) toward the call. The
        // core's playout is in the **wire** domain — the server sends at the negotiated wire rate —
        // so convert it back to the leg's codec rate before the encode. Skipping this renders the
        // frame sample-for-sample at the wrong rate: the right samples at the wrong speed and pitch,
        // with no error anywhere unless the encoder happens to reject the length.
        //
        // The frame is **exactly one ptime** at the wire rate, whatever the server's own framing was:
        // the core drains its playout by samples, not by frames. That is what makes the fixed
        // per-ptime timestamp advance in `MediaLeg::packetize` correct — hand it a 40 ms frame, as a
        // server writing 40 ms per turn against a 20 ms ptime used to, and it emits one oversized
        // packet stamped as a single ptime, so timestamps run at half the rate of the audio and every
        // packet overlaps its predecessor. Impeccable packet by packet; unplayable as a stream.
        if let Some(frame) = self.core.take_downlink_pcm() {
            let rendered: &[i16] = match self.downlink_resampler.as_mut() {
                Some(resampler) => {
                    // Same clamp as the uplink. The core already bounds the frame to one ptime, so
                    // this only ever bites on a degenerate ptime/rate pairing; it keeps the hot path
                    // allocation-free regardless.
                    let feed = frame
                        .len()
                        .min(ceiling_frame_samples(resampler.input_rate()));
                    self.downlink_converted.clear();
                    resampler.process(&frame[..feed], &mut self.downlink_converted);
                    &self.downlink_converted
                }
                None => frame,
            };
            let rendered_samples = rendered.len();
            if rendered_samples == 0 {
                // A conversion can legitimately need more input before it emits its first sample;
                // there is simply nothing to render this tick, which is not an encode failure.
                return result;
            }
            // What the caller hears, at the leg's rate. Taken only from a frame the core actually
            // renders: one a barge-in flushed never gets here.
            self.recording_taps.write_heard(rendered);
            match self.leg.encode_rtp(rendered, downlink_rtp_out) {
                Ok(len) => result.downlink_bytes = len,
                Err(error) => {
                    self.downlink_encode_errors += 1;
                    if self.downlink_encode_errors == 1 {
                        tracing::error!(
                            target: "siphon_rtp::media",
                            %error,
                            frame_samples = rendered_samples,
                            "ws bridge downlink frame failed to encode — the call hears nothing \
                             (further failures at debug)"
                        );
                    } else {
                        tracing::debug!(
                            target: "siphon_rtp::media",
                            %error,
                            downlink_encode_errors = self.downlink_encode_errors,
                            "ws bridge downlink frame failed to encode — the call hears nothing"
                        );
                    }
                }
            }
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::protocol::{ClearData, Encoding, Endianness, StopData};
    use crate::bridge::{l16_le_to_pcm, pcm_to_l16_le};
    use crate::jitter::JitterBuffer;
    use crate::rtp::{write_packet, RtpHeader, RtpPacket, FIXED_HEADER_LEN};
    use siphon_rtp_codec::g711::G711;
    use siphon_rtp_codec::l16::L16;

    fn ulaw_session() -> BridgeSession {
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

    /// R8. The protocol asks for one binary frame per ptime and nothing enforces it — a server that
    /// writes 40 ms per turn against a 20 ms ptime is an ordinary default, not a broken client. Each
    /// such frame used to be rendered as one oversized RTP packet whose timestamp advanced by a single
    /// ptime, so timestamps ran at half the rate of the audio and every packet overlapped its
    /// predecessor by 20 ms. Impeccable packet by packet — right payload type, one SSRC, monotonic
    /// sequence, no gaps, correct destination — and unplayable as a stream.
    #[test]
    fn a_server_frame_longer_than_the_ptime_renders_as_whole_ptime_packets() {
        let mut session = ulaw_session(); // 8 kHz wire, 20 ms ptime ⇒ 160 samples per packet
                                          // One 40 ms frame: two ptimes in a single WS write.
        let wire: Vec<i16> = (0..320).map(|n| ((n * 37) % 4000) as i16 - 2000).collect();
        let mut l16 = vec![0u8; wire.len() * 2];
        pcm_to_l16_le(&wire, &mut l16);
        session.on_ws_binary(&l16);

        let mut uplink = [0u8; 4096];
        let mut downlink = [0u8; 4096];
        let mut stamps = Vec::new();
        let mut payload = Vec::new();
        for _ in 0..2 {
            let result = session.tick(&mut uplink, &mut downlink);
            let packet =
                RtpPacket::parse(&downlink[..result.downlink_bytes]).expect("a downlink packet");
            assert_eq!(
                packet.payload.len(),
                160,
                "one ptime of µ-law per packet, never the whole 40 ms frame"
            );
            stamps.push(packet.timestamp);
            payload.extend_from_slice(packet.payload);
        }
        assert_eq!(
            stamps[1].wrapping_sub(stamps[0]),
            160,
            "the timestamp advances by exactly the samples the previous packet carried"
        );

        // No audio is lost or duplicated by the split: the two payloads concatenated are the µ-law
        // encoding of the whole frame, computed independently rather than by decoding our own output.
        use siphon_rtp_codec::Encoder as _;
        let mut reference = vec![0u8; 320];
        G711::ulaw()
            .encode(&wire, &mut reference)
            .expect("reference encode");
        assert_eq!(payload, reference, "the split preserves the audio exactly");
    }

    /// The other half of the same defect. A queue of whole frames popped once per tick drains at one
    /// frame per ptime, so a 40 ms server filled it twice as fast as it emptied: it saturated at the
    /// cap and drop-oldest threw audio away for the rest of the call. Draining by samples matches the
    /// fill rate exactly, whatever the server's framing.
    #[test]
    fn a_forty_millisecond_server_cadence_drains_without_discarding_audio() {
        let mut session = ulaw_session();
        let wire = vec![1234i16; 320]; // 40 ms per write
        let mut l16 = vec![0u8; wire.len() * 2];
        pcm_to_l16_le(&wire, &mut l16);

        let mut uplink = [0u8; 4096];
        let mut downlink = [0u8; 4096];
        let mut emitted = 0usize;
        for _ in 0..40 {
            session.on_ws_binary(&l16);
            // Two ptimes elapse for every 40 ms the server writes.
            for _ in 0..2 {
                let result = session.tick(&mut uplink, &mut downlink);
                assert!(result.downlink_bytes > 0, "every tick renders a packet");
                emitted += 1;
            }
            assert!(
                session.playout_samples() <= 160,
                "the ring tracks the server rather than growing to the cap and dropping"
            );
        }
        assert_eq!(emitted, 80, "40 ms in, two 20 ms packets out, every time");
    }

    /// R6. A takeover leg is the caller's only far side — no second party, no relay behind it — so a
    /// tick that renders nothing is silence on the wire for as long as the WS server is quiet, which
    /// is most of a conversation. That reads to the caller as a dead line and lets the NAT pinhole
    /// toward them expire. Comfort-idle keeps the egress clock running.
    #[test]
    fn a_comfort_idle_leg_keeps_its_egress_clock_running_while_the_server_is_silent() {
        let mut uplink = [0u8; 4096];
        let mut downlink = [0u8; 4096];

        // Without it: nothing at all, which is what a takeover leg used to do between turns.
        let mut plain = ulaw_session();
        assert_eq!(
            plain.tick(&mut uplink, &mut downlink).downlink_bytes,
            0,
            "a leg that is not comfort-idle renders only what the server sent"
        );

        let mut session = ulaw_session().with_comfort_idle(true);
        let mut previous: Option<u32> = None;
        for _ in 0..5 {
            let result = session.tick(&mut uplink, &mut downlink);
            let packet =
                RtpPacket::parse(&downlink[..result.downlink_bytes]).expect("an idle packet");
            assert_eq!(packet.payload.len(), 160, "a full ptime of comfort noise");
            assert_eq!(packet.payload_type, 0, "on the leg's own negotiated codec");
            if let Some(previous) = previous {
                assert_eq!(
                    packet.timestamp.wrapping_sub(previous),
                    160,
                    "the egress clock advances one ptime per tick"
                );
            }
            previous = Some(packet.timestamp);

            // A *comfort* floor, not audible noise: decode it back and check it is far below speech.
            use siphon_rtp_codec::Decoder as _;
            let mut pcm = [0i16; 160];
            G711::ulaw()
                .decode(packet.payload, &mut pcm)
                .expect("decode the floor");
            let peak = pcm.iter().map(|sample| sample.abs()).max().unwrap_or(0);
            assert!(peak < 200, "a faint floor, not a hiss (peak {peak})");
        }
    }

    /// Barge-in drops the bot's queued audio — that is its whole point — but on a comfort-idle leg it
    /// must not also stop the clock, or every barge-in punches a hole in the egress stream.
    #[test]
    fn barge_in_drops_the_queued_audio_but_not_the_egress_clock() {
        let mut session = ulaw_session()
            .with_comfort_idle(true)
            // A trivially-triggered energy gate: any real speech frame opens a turn.
            .with_vad(1, 1, true);

        let loud = vec![8000i16; 320];
        let mut l16 = vec![0u8; loud.len() * 2];
        pcm_to_l16_le(&loud, &mut l16);
        session.on_ws_binary(&l16);
        // The caller speaks: this tick barges in.
        session.on_rtp(&ulaw_packet_pcm(1, &loud[..160]));

        let mut uplink = [0u8; 4096];
        let mut downlink = [0u8; 4096];
        let result = session.tick(&mut uplink, &mut downlink);
        let packet = RtpPacket::parse(&downlink[..result.downlink_bytes]).expect("still emitting");
        assert_eq!(
            packet.payload.len(),
            160,
            "the clock keeps running through a barge-in"
        );
        assert_eq!(
            session.playout_samples(),
            0,
            "and the queued bot audio really was flushed"
        );

        use siphon_rtp_codec::Decoder as _;
        let mut pcm = [0i16; 160];
        G711::ulaw()
            .decode(packet.payload, &mut pcm)
            .expect("decode");
        let peak = pcm.iter().map(|sample| sample.abs()).max().unwrap_or(0);
        assert!(
            peak < 200,
            "what it emits is the comfort floor, not the flushed audio"
        );
    }

    /// **The downlink bug this work package closes.** A server rendering 24 kHz L16 into an 8 kHz
    /// G.711 leg must have its audio resampled before the encode — otherwise 480 samples are handed
    /// to an encoder expecting 160 and the call hears three times the audio in one packet (or a
    /// rejected encode), i.e. the wrong speed and pitch.
    #[test]
    fn a_wideband_server_downlink_is_rendered_at_the_legs_rate() {
        use siphon_rtp_dsp::resample::Resampler;

        // Built through `ulaw_session_at`, so the core's declared wire rate is the 24 kHz the server
        // actually sends. That is what production does (`setup_ws_bridge` puts the negotiated wire
        // rate in the format), and it matters now that the core drains its playout by samples: a
        // format claiming 8 kHz while 24 kHz frames arrive would have it take a third of each frame
        // per tick. The hand-rolled fixture this replaced attached the resampler without moving the
        // format, which no real bridge does.
        let mut session = ulaw_session_at(24_000);

        // One 20 ms frame of a 300 Hz tone sampled at 24 kHz = 480 samples.
        let wire: Vec<i16> = (0..480)
            .map(|n| {
                (8000.0 * (2.0 * std::f32::consts::PI * 300.0 * n as f32 / 24_000.0).sin()) as i16
            })
            .collect();
        let mut l16 = vec![0u8; wire.len() * 2];
        pcm_to_l16_le(&wire, &mut l16);
        session.on_ws_binary(&l16);

        let mut uplink = [0u8; 4096];
        let mut downlink = [0u8; 4096];
        let result = session.tick(&mut uplink, &mut downlink);

        // 160 samples at 8 kHz = one 20 ms µ-law packet: 12-byte header + 160-byte payload.
        assert_eq!(
            result.downlink_bytes,
            FIXED_HEADER_LEN + 160,
            "a 20 ms wire frame must render as exactly one 20 ms RTP packet at the leg's rate"
        );
        assert_eq!(session.downlink_encode_errors(), 0);

        // The rendered payload must equal an **independently** computed reference: resample the same
        // input with a fresh resampler and µ-law encode it directly. (Not an encode/decode round-trip
        // — a shared bug would pass that.)
        let mut reference_pcm = Vec::new();
        Resampler::new(24_000, 8_000)
            .expect("reference conversion")
            .process(&wire, &mut reference_pcm);
        assert_eq!(reference_pcm.len(), 160, "the reference is one 8 kHz frame");
        let mut reference_payload = [0u8; 160];
        let reference_len = {
            use siphon_rtp_codec::Encoder as _;
            G711::ulaw()
                .encode(&reference_pcm, &mut reference_payload)
                .expect("reference encode")
        };
        assert_eq!(
            &downlink[FIXED_HEADER_LEN..result.downlink_bytes],
            &reference_payload[..reference_len],
            "the call must hear exactly the directly-resampled audio"
        );
    }

    /// A µ-law session whose WS wire runs at `wire_rate_hz` — the leg is still 8 kHz G.711, so both
    /// conversions are built unless the requested rate happens to be the leg's own.
    fn ulaw_session_at(wire_rate_hz: u32) -> BridgeSession {
        use crate::bridge::wire_rate::wire_resampler;
        const LEG_RATE_HZ: u32 = 8_000;
        let leg = MediaLeg::new(
            Box::new(G711::ulaw()),
            Box::new(G711::ulaw()),
            JitterBuffer::new(1, 16),
            0x5555_6666,
            0,
        );
        BridgeSession::new(
            leg,
            MediaFormat {
                encoding: Encoding::L16,
                sample_rate: wire_rate_hz,
                channels: 1,
                bit_depth: 16,
                endianness: Endianness::Little,
                ptime: 20,
            },
            "str_1",
            "call_1",
            Direction::Duplex,
            8,
        )
        .with_rate_conversion(
            wire_resampler(LEG_RATE_HZ, wire_rate_hz).expect("uplink conversion"),
            wire_resampler(wire_rate_hz, LEG_RATE_HZ).expect("downlink conversion"),
        )
    }

    /// An 8 kHz G.711 leg asked to stream at 16 kHz must frame **the wire rate**, not its codec rate:
    /// one 20 ms frame is 320 samples = 640 L16 bytes, and `start` must say 16000 rather than lie.
    #[test]
    fn an_8k_leg_streams_the_uplink_at_the_requested_16k_wire_rate() {
        let mut session = ulaw_session_at(16_000);
        assert_eq!(session.wire_sample_rate(), 16_000);
        match session.start_message() {
            ControlMessage::Start(data) => assert_eq!(
                data.media.sample_rate, 16_000,
                "the start envelope must announce the negotiated wire rate"
            ),
            other => panic!("expected start, got {other:?}"),
        }

        session.on_rtp(&ulaw_packet(0, 0xFF));
        let mut uplink = [0u8; 4096];
        let mut downlink = [0u8; 4096];
        let result = session.tick(&mut uplink, &mut downlink);
        assert_eq!(
            result.uplink_bytes, 640,
            "16 kHz × 20 ms mono L16 = 320 samples = 640 bytes"
        );
        assert_eq!(session.uplink_decode_errors(), 0);
    }

    /// Asking for the rate you already have must cost nothing **and** change nothing: no resampler is
    /// installed, and the uplink bytes are identical to a session that was never told about wire
    /// rates at all.
    #[test]
    fn a_wire_rate_equal_to_the_leg_rate_installs_no_conversion() {
        use crate::bridge::wire_rate::wire_resampler;
        assert!(
            wire_resampler(8_000, 8_000).expect("identity").is_none(),
            "no conversion is built for a rate the leg already runs at"
        );

        let pcm: Vec<i16> = (0..160).map(|n| ((n * 137) % 4000) as i16 - 2000).collect();
        let render = |mut session: BridgeSession| -> Vec<u8> {
            session.on_rtp(&ulaw_packet_pcm(0, &pcm));
            let mut uplink = [0u8; 4096];
            let mut downlink = [0u8; 4096];
            let result = session.tick(&mut uplink, &mut downlink);
            uplink[..result.uplink_bytes].to_vec()
        };

        let baseline = render(ulaw_session());
        let requested = render(ulaw_session_at(8_000));
        assert_eq!(baseline.len(), 320, "8 kHz × 20 ms mono L16");
        assert_eq!(
            requested, baseline,
            "requesting the leg's own rate must be byte-identical to not requesting one"
        );
    }

    /// The echo canceller's **near-end** (the staged uplink) and **far-end reference** (the downlink
    /// frame this tick renders) must live in one rate domain and one frame length. This fails if the
    /// wire-rate conversion is ever moved inside the core, which would leave the uplink at the leg's
    /// 8 kHz while the server's downlink stayed at 16 kHz — the canceller would then subtract a
    /// half-length, wrong-domain signal from the speech and degrade it instead of cleaning it.
    #[test]
    fn the_echo_canceller_sees_one_rate_domain_on_both_of_its_inputs() {
        const WIRE_RATE_HZ: u32 = 16_000;
        const WIRE_FRAME_SAMPLES: usize = 320; // 16 kHz × 20 ms

        let canceller = EchoCanceller::new(WIRE_RATE_HZ, WIRE_RATE_HZ as usize / 8)
            .expect("a canceller at the wire rate");
        let mut session = ulaw_session_at(WIRE_RATE_HZ).with_echo_canceller(Some(canceller));

        // The server plays one 20 ms wire frame; the phone sends one 20 ms leg frame.
        let far_end = [3000i16; WIRE_FRAME_SAMPLES];
        let mut l16 = vec![0u8; far_end.len() * 2];
        pcm_to_l16_le(&far_end, &mut l16);
        session.on_ws_binary(&l16);
        session.on_rtp(&ulaw_packet_pcm(0, &[2000i16; 160]));

        let mut uplink = [0u8; 4096];
        let mut downlink = [0u8; 4096];
        let result = session.tick(&mut uplink, &mut downlink);

        // Near end: the uplink the canceller cleaned, in the wire domain.
        assert_eq!(
            result.uplink_bytes,
            WIRE_FRAME_SAMPLES * 2,
            "the near-end frame must be one wire-rate frame"
        );
        // Far end: the same wire frame the server sent — same length, same domain, same tick.
        assert_eq!(
            l16.len(),
            WIRE_FRAME_SAMPLES * 2,
            "the far-end reference must be one wire-rate frame"
        );
        assert_eq!(
            result.uplink_bytes,
            l16.len(),
            "near-end and far-end must be the same frame length, or the canceller is aligning \
             two different signals"
        );
        // …and the call still hears that frame back at its own 8 kHz codec rate.
        assert_eq!(result.downlink_bytes, FIXED_HEADER_LEN + 160);
        assert_eq!(session.downlink_encode_errors(), 0);
    }

    /// A wire rate the **noise suppressor** does not support must degrade that feature and nothing
    /// else: the stream still runs at the 24 kHz the controller negotiated, it is simply not
    /// suppressed. Silently dropping to 16 kHz to keep the suppressor would hand the server frames
    /// that do not match the `start` envelope it was given.
    #[test]
    fn an_unsuppressable_wire_rate_disables_the_cleaning_not_the_stream() {
        let mut session = ulaw_session_at(24_000).with_noise_suppression(true);
        assert_eq!(
            session.wire_sample_rate(),
            24_000,
            "the wire rate the controller asked for is untouched"
        );
        assert!(
            !session.suppresses_uplink_noise(),
            "the suppressor exists only at 8/16 kHz, so it must be off — not forcing a rate change"
        );

        session.on_rtp(&ulaw_packet(0, 0xFF));
        let mut uplink = [0u8; 8192];
        let mut downlink = [0u8; 4096];
        let result = session.tick(&mut uplink, &mut downlink);
        assert_eq!(
            result.uplink_bytes, 960,
            "24 kHz × 20 ms mono L16 = 480 samples = 960 bytes"
        );
        assert_eq!(session.uplink_decode_errors(), 0);
    }

    /// At a rate both features support, raising the wire rate above the leg's codec rate keeps them
    /// engaged — the degradation above is the exception, not the rule.
    #[test]
    fn a_supported_wire_rate_keeps_the_cleaning_engaged() {
        let session = ulaw_session_at(16_000)
            .with_noise_suppression(true)
            .with_echo_canceller(EchoCanceller::new(16_000, 2_000).ok());
        assert!(session.suppresses_uplink_noise(), "16 kHz is supported");
        assert!(session.cancels_uplink_echo(), "16 kHz is supported");
        assert_eq!(session.wire_sample_rate(), 16_000);
    }

    #[test]
    fn start_message_carries_format() {
        let session = ulaw_session();
        match session.start_message() {
            ControlMessage::Start(data) => {
                assert_eq!(data.stream_id, "str_1");
                assert_eq!(data.call_id, "call_1");
                assert_eq!(data.media.sample_rate, 8000);
            }
            other => panic!("expected start, got {other:?}"),
        }
    }

    #[test]
    fn uplink_frames_call_audio_to_ws() {
        let mut session = ulaw_session();
        session.on_rtp(&ulaw_packet(0, 0xFF)); // µ-law 0xFF decodes to 0
        let mut uplink = [0u8; 1024];
        let mut downlink = [0u8; 1024];
        let result = session.tick(&mut uplink, &mut downlink);
        assert_eq!(result.uplink_bytes, 320, "8k/20ms L16 = 320 bytes");
        // Decoded silence → all-zero L16.
        assert!(uplink[..320].iter().all(|&byte| byte == 0));
    }

    fn event_packet(payload_type: u8, sequence: u16, timestamp: u32, end: bool) -> Vec<u8> {
        let header = RtpHeader {
            marker: false,
            payload_type,
            sequence,
            timestamp,
            ssrc: 1,
        };
        // RFC 4733 §2.3: event 5, volume 10, duration 800 timestamp units; the E bit ends the press.
        let payload = [5u8, if end { 0x8A } else { 0x0A }, 0x03, 0x20];
        let mut buffer = vec![0u8; 12 + payload.len()];
        let written = write_packet(&header, &payload, &mut buffer).expect("write");
        buffer.truncate(written);
        buffer
    }

    #[test]
    fn a_telephone_event_is_a_dtmf_message_and_never_audio() {
        let mut session = ulaw_session().with_telephone_event(Some((101, 8000)));
        // A press: a few packets of one event, the last with the End bit (RFC 4733 §2.5.1.4).
        for (sequence, end) in [(0u16, false), (1, false), (2, true), (3, true)] {
            session.on_rtp(&event_packet(101, sequence, 1600, end));
        }
        let mut uplink = [0u8; 1024];
        let mut downlink = [0u8; 1024];
        let result = session.tick(&mut uplink, &mut downlink);
        // Not decoded: the four-byte event payload would otherwise be a 4-sample audio frame that
        // the leg turns into PCM.
        assert_eq!(
            result.uplink_bytes, 0,
            "no audio frame comes from an event payload"
        );
        // The press is reported once, to the server.
        let mut digits = Vec::new();
        while let Some(control) = session.next_control() {
            match control {
                ControlMessage::Dtmf(dtmf) => digits.push((dtmf.digit, dtmf.duration_ms)),
                other => panic!("unexpected control message {other:?}"),
            }
        }
        assert_eq!(
            digits,
            [("5".to_string(), 100)],
            "one press, 800 units at 8 kHz"
        );
        // Audio on its own payload type still decodes.
        session.on_rtp(&ulaw_packet(5, 0xFF));
        assert_eq!(session.tick(&mut uplink, &mut downlink).uplink_bytes, 320);
    }

    #[test]
    fn events_between_audio_cost_no_concealment_and_no_latency() {
        // Audio, ten events (their sequence numbers are in the audio's space), audio: the jitter
        // buffer must not read the ten as lost packets (about 200 ms of concealment).
        let mut session = ulaw_session().with_telephone_event(Some((101, 8000)));
        session.on_rtp(&ulaw_packet(0, 0xFF));
        for sequence in 1..=10u16 {
            session.on_rtp(&event_packet(101, sequence, 1600, sequence == 10));
        }
        session.on_rtp(&ulaw_packet(11, 0xFF));
        let mut uplink = [0u8; 1024];
        let mut downlink = [0u8; 1024];
        assert_eq!(
            session.tick(&mut uplink, &mut downlink).uplink_bytes,
            320,
            "audio 0"
        );
        assert_eq!(
            session.tick(&mut uplink, &mut downlink).uplink_bytes,
            320,
            "audio 11 is the very next frame, not ten concealed ones later"
        );
        assert_eq!(
            session.leg.jitter_stats().losses,
            0,
            "nothing was read as lost"
        );
    }

    #[test]
    fn the_event_clock_is_the_events_own_not_the_codecs() {
        // 800 timestamp units are 100 ms at telephone-event/8000, whatever the audio codec runs at.
        let mut session = ulaw_session().with_telephone_event(Some((101, 8000)));
        session.on_rtp(&event_packet(101, 0, 1600, true));
        let mut uplink = [0u8; 1024];
        let mut downlink = [0u8; 1024];
        let _ = session.tick(&mut uplink, &mut downlink);
        match session.next_control() {
            Some(ControlMessage::Dtmf(dtmf)) => assert_eq!(dtmf.duration_ms, 100),
            other => panic!("expected dtmf, got {other:?}"),
        }
        let mut wide = ulaw_session().with_telephone_event(Some((101, 48_000)));
        wide.on_rtp(&event_packet(101, 0, 1600, true));
        let _ = wide.tick(&mut uplink, &mut downlink);
        match wide.next_control() {
            Some(ControlMessage::Dtmf(dtmf)) => assert_eq!(dtmf.duration_ms, 16, "800/48000"),
            other => panic!("expected dtmf, got {other:?}"),
        }
    }

    #[test]
    fn a_press_whose_end_never_arrives_is_still_reported() {
        let mut uplink = [0u8; 1024];
        let mut downlink = [0u8; 1024];
        // The ticks of the session are the clock: 25 ticks of 20 ms with no update.
        let mut session = ulaw_session().with_telephone_event(Some((101, 8000)));
        session.on_rtp(&event_packet(101, 0, 1600, false));
        for _ in 0..30 {
            let _ = session.tick(&mut uplink, &mut downlink);
        }
        assert!(matches!(
            session.next_control(),
            Some(ControlMessage::Dtmf(_))
        ));
        // Audio resuming completes it too.
        let mut session = ulaw_session().with_telephone_event(Some((101, 8000)));
        session.on_rtp(&event_packet(101, 0, 1600, false));
        session.on_rtp(&ulaw_packet(1, 0xFF));
        assert!(matches!(
            session.next_control(),
            Some(ControlMessage::Dtmf(_))
        ));
        // And so does the next event starting.
        let mut session = ulaw_session().with_telephone_event(Some((101, 8000)));
        session.on_rtp(&event_packet(101, 0, 1600, false));
        session.on_rtp(&event_packet(101, 1, 3200, false));
        assert!(matches!(
            session.next_control(),
            Some(ControlMessage::Dtmf(_))
        ));
    }

    #[test]
    fn without_a_negotiated_event_type_every_packet_is_audio_as_before() {
        let mut session = ulaw_session();
        session.on_rtp(&event_packet(101, 0, 1600, true));
        let mut uplink = [0u8; 1024];
        let mut downlink = [0u8; 1024];
        assert!(session.tick(&mut uplink, &mut downlink).uplink_bytes > 0);
        assert!(session.next_control().is_none());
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

    #[test]
    fn noise_suppression_attenuates_uplink_audio() {
        // Deterministic white-noise PCM frames, identical for both runs.
        let mut state = 0x2247_9BEFu32;
        let mut noise_sample = || {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (((state >> 8) as f32 / (1u32 << 24) as f32) - 0.5) * 2.0 * 2000.0
        };
        let frames: Vec<Vec<i16>> = (0..160)
            .map(|_| (0..160).map(|_| noise_sample() as i16).collect())
            .collect();

        // Total L16-uplink energy over the converged region (past the suppressor's WOLA startup).
        let uplink_energy = |noise_suppression: bool| -> f64 {
            let leg = MediaLeg::new(
                Box::new(G711::ulaw()),
                Box::new(G711::ulaw()),
                JitterBuffer::new(1, 16),
                0x5555_6666,
                0,
            );
            let mut session = BridgeSession::new(
                leg,
                MediaFormat::telephony_default(),
                "str_1",
                "call_1",
                Direction::Duplex,
                8,
            )
            .with_noise_suppression(noise_suppression);

            let mut uplink = [0u8; 1024];
            let mut downlink = [0u8; 1024];
            let mut energy = 0.0f64;
            for (index, frame) in frames.iter().enumerate() {
                session.on_rtp(&ulaw_packet_pcm(index as u16, frame));
                let result = session.tick(&mut uplink, &mut downlink);
                if index < 30 || result.uplink_bytes == 0 {
                    continue;
                }
                let mut pcm = vec![0i16; result.uplink_bytes / 2];
                let count = l16_le_to_pcm(&uplink[..result.uplink_bytes], &mut pcm);
                energy += pcm[..count]
                    .iter()
                    .map(|&sample| f64::from(sample) * f64::from(sample))
                    .sum::<f64>();
            }
            energy
        };

        let off = uplink_energy(false);
        let on = uplink_energy(true);
        assert!(off > 0.0, "sanity: the uplink carries the noise through");
        assert!(
            on < 0.7 * off,
            "noise suppression must attenuate the uplink: on {on:.3e} vs off {off:.3e}"
        );
    }

    #[test]
    fn downlink_renders_ws_audio_to_rtp() {
        let mut session = ulaw_session();
        // One 160-sample frame of L16 little-endian downlink audio.
        let pcm = [4096i16; 160];
        let mut l16 = [0u8; 320];
        pcm_to_l16_le(&pcm, &mut l16);
        session.on_ws_binary(&l16);
        assert_eq!(session.playout_depth(), 1);

        let mut uplink = [0u8; 1024];
        let mut downlink = [0u8; 1024];
        let result = session.tick(&mut uplink, &mut downlink);
        assert!(result.downlink_bytes > 0);
        let packet = RtpPacket::parse(&downlink[..result.downlink_bytes]).expect("parse");
        assert_eq!(packet.payload_type, 0);
        assert_eq!(packet.ssrc, 0x5555_6666);
        assert_eq!(packet.sequence, 0);
        assert_eq!(packet.payload.len(), 160);
        assert_eq!(session.playout_depth(), 0, "frame rendered");
    }

    #[test]
    fn clear_flushes_playout_and_marks() {
        let mut session = ulaw_session();
        let mut l16 = [0u8; 320];
        pcm_to_l16_le(&[1i16; 160], &mut l16);
        session.on_ws_binary(&l16);
        session.on_ws_binary(&l16);
        assert_eq!(session.playout_depth(), 2);

        let reply = session.on_control(ControlMessage::Clear(ClearData {
            stream_id: "str_1".into(),
            play_id: None,
            reason: Some("barge_in".into()),
        }));
        assert_eq!(session.playout_depth(), 0, "barge-in flushed playout");
        assert!(matches!(reply, Some(ControlMessage::Mark(_))));
    }

    #[test]
    fn playout_queue_drops_oldest_on_overflow() {
        let mut session = ulaw_session(); // cap 8
        let mut l16 = [0u8; 320];
        pcm_to_l16_le(&[7i16; 160], &mut l16);
        for _ in 0..12 {
            session.on_ws_binary(&l16);
        }
        assert_eq!(session.playout_depth(), 8, "bounded at cap, oldest dropped");
    }

    #[test]
    fn stop_marks_session_stopped() {
        let mut session = ulaw_session();
        assert!(!session.is_stopped());
        session.on_control(ControlMessage::Stop(StopData {
            stream_id: "str_1".into(),
            reason: "call_ended".into(),
        }));
        assert!(session.is_stopped());
    }

    fn vad_session(threshold: i64, hangover_frames: u32, barge_in: bool) -> BridgeSession {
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
        .with_vad(threshold, hangover_frames, barge_in)
    }

    /// Feed one PCM frame as an uplink RTP packet, advance one tick, and collect the turn signals it
    /// emitted (the sample-tick logical clock — no wall clock).
    fn step(session: &mut BridgeSession, sequence: u16, pcm: &[i16]) -> Vec<ControlMessage> {
        session.on_rtp(&ulaw_packet_pcm(sequence, pcm));
        let mut uplink = [0u8; 1024];
        let mut downlink = [0u8; 1024];
        session.tick(&mut uplink, &mut downlink);
        let mut signals = Vec::new();
        while let Some(message) = session.next_control() {
            signals.push(message);
        }
        signals
    }

    #[test]
    fn vad_emits_turn_signals_on_speech_edges() {
        // threshold 1e6, hangover 3 frames (~60 ms at 20 ms ptime).
        let mut session = vad_session(1_000_000, 3, false);
        let loud = [4000i16; 160]; // mean-square energy 16e6 ≫ threshold
        let silence = [0i16; 160];
        let mut sequence = 0u16;

        // A leading silent frame: no edge, no signal.
        assert!(step(&mut session, sequence, &silence).is_empty());
        sequence += 1;

        // Silence → speech: exactly one speech_started.
        let started = step(&mut session, sequence, &loud);
        sequence += 1;
        assert!(
            matches!(started.as_slice(), [ControlMessage::SpeechStarted(_)]),
            "expected speech_started, got {started:?}"
        );

        // Continued speech emits nothing (signal only on an edge).
        let held = step(&mut session, sequence, &loud);
        sequence += 1;
        assert!(held.is_empty(), "no repeat on sustained speech: {held:?}");

        // Three silent frames are held as speech by the hangover — still no endpoint.
        for _ in 0..3 {
            assert!(step(&mut session, sequence, &silence).is_empty());
            sequence += 1;
        }

        // The frame that exhausts the hangover is the turn endpoint: one speech_stopped.
        let stopped = step(&mut session, sequence, &silence);
        assert!(
            matches!(stopped.as_slice(), [ControlMessage::SpeechStopped(_)]),
            "expected speech_stopped at the endpoint, got {stopped:?}"
        );
    }

    #[test]
    fn barge_in_flushes_playout_within_one_tick_on_speech_start() {
        let mut session = vad_session(1_000_000, 3, true);
        // The bot is speaking: two downlink frames queued for playout.
        let mut l16 = [0u8; 320];
        pcm_to_l16_le(&[1000i16; 160], &mut l16);
        session.on_ws_binary(&l16);
        session.on_ws_binary(&l16);
        assert_eq!(session.playout_depth(), 2);

        // The caller starts talking: a single loud uplink frame flushes the queued playout in this
        // very tick (no server round-trip) and notifies the server.
        let signals = step(&mut session, 0, &[4000i16; 160]);
        assert_eq!(
            session.playout_depth(),
            0,
            "barge-in must flush the queued playout in one tick"
        );
        assert!(
            matches!(signals.as_slice(), [ControlMessage::SpeechStarted(_)]),
            "expected speech_started on barge-in, got {signals:?}"
        );
    }

    #[test]
    fn default_session_emits_no_turn_signals() {
        // No `with_vad` → the turn-taking path is inert and never emits control.
        let mut session = ulaw_session();
        for sequence in 0..5 {
            assert!(
                step(&mut session, sequence, &[4000i16; 160]).is_empty(),
                "no VAD configured must mean no turn signals"
            );
        }
    }

    /// Deterministic LCG (fixed seed) — reproducible white noise, never `rand` / the wall clock.
    struct Lcg(u32);
    impl Lcg {
        fn next_bipolar(&mut self) -> f32 {
            self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (self.0 >> 8) as f32 / (1u32 << 23) as f32 - 1.0
        }
    }

    /// A µ-law session with the uplink echo canceller attached at 8 kHz — the engine's default backend
    /// (MDF partitioned-block + GCC-PHAT delay estimation + two-path DTD).
    fn ulaw_session_with_echo_canceller() -> BridgeSession {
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
        .with_echo_canceller(Some(
            EchoCanceller::with_mdf_delay_estimation(8_000, 512, 1_024)
                .expect("build 8k aec")
                .with_two_path_dtd(),
        ))
    }

    /// Mean per-sample energy of the converged uplink L16 tail when the phone's uplink is a *pure echo*
    /// of the downlink the bridge plays toward it — the far-end reference. Each tick feeds the downlink
    /// (server → call, L16 over WS) and the echo of it as the uplink RTP (call → server, µ-law), then
    /// ticks; a canceller wired to the downlink reference must return far less energy than a plain leg.
    fn converged_uplink_echo_energy(session: &mut BridgeSession) -> f64 {
        const FRAMES: usize = 400;
        const N: usize = 160; // 20 ms @ 8 kHz
        const DELAY: usize = 16; // echo-path delay (samples), recovered by GCC-PHAT
        const RIR: [f32; 5] = [0.20, 0.0, -0.10, 0.0, 0.05]; // fixed, ~12 dB ERL (Geigel-safe)
        let mut rng = Lcg(0x0EC0_B00B);
        let total = FRAMES * N;
        // Committed white far-end (downlink) stream and its echo (the uplink the phone returns).
        let far: Vec<i16> = (0..total)
            .map(|_| (4000.0 * rng.next_bipolar()) as i16)
            .collect();
        let echo: Vec<i16> = (0..total)
            .map(|i| {
                let mut acc = 0.0f32;
                for (k, &tap) in RIR.iter().enumerate() {
                    if let Some(idx) = i.checked_sub(DELAY + k) {
                        acc += tap * f32::from(far[idx]);
                    }
                }
                acc.round().clamp(-32768.0, 32767.0) as i16
            })
            .collect();

        let mut uplink = [0u8; 1024];
        let mut downlink = [0u8; 1024];
        let mut downlink_bytes = [0u8; 2 * N];
        let (mut energy, mut samples) = (0.0f64, 0u64);
        for frame in 0..FRAMES {
            let window = frame * N..(frame + 1) * N;
            // Downlink toward the phone (the far-end reference), as an L16-little-endian WS binary frame.
            let downlink_len = pcm_to_l16_le(&far[window.clone()], &mut downlink_bytes);
            session.on_ws_binary(&downlink_bytes[..downlink_len]);
            // Uplink from the phone = the echo of that downlink, as a µ-law RTP packet.
            session.on_rtp(&ulaw_packet_pcm(frame as u16, &echo[window]));

            let result = session.tick(&mut uplink, &mut downlink);
            if frame < FRAMES / 2 {
                continue; // convergence lead-in (delay lock + MDF settle)
            }
            for chunk in uplink[..result.uplink_bytes].as_chunks::<2>().0 {
                let value = f64::from(i16::from_le_bytes([chunk[0], chunk[1]]));
                energy += value * value;
                samples += 1;
            }
        }
        if samples == 0 {
            0.0
        } else {
            energy / samples as f64
        }
    }

    /// The takeover-mode output, originally captured from the build that owned the RTP decode inside
    /// [`BridgeSession`] itself. See `takeover_path_matches_the_pre_refactor_golden_vector`.
    ///
    /// **Re-baselined once**, when the turn edge moved to *after* the echo canceller so the
    /// canceller's verdict on a frame could veto a turn the caller never started (an agent barging in
    /// on its own returning voice). The digest moved because on a barge-in tick the canceller now
    /// takes the drained downlink as its reference *before* the flush drops that frame, where it
    /// previously saw the post-flush comfort frame — so its adaptation differs from the first barge-in
    /// onward. Nothing else moved, and that was verified rather than assumed: with barge-in disabled
    /// this fixture digests to `12535120463142120925` on both this build and the one before the
    /// reorder, i.e. every non-barge-in tick is byte-identical. The uplink, downlink and control
    /// counts below are unchanged, so the turn signalling itself is untouched on this vector (its
    /// uplink is independent noise, not an echo, so the veto correctly never fires).
    ///
    /// Moved again for #402. That independent noise means the canceller never locates an echo here,
    /// and it now passes the uplink through until it does, where it used to adapt against an
    /// unlocated alignment and rewrite every frame. The new digest is the bridge with no canceller at
    /// all, byte for byte, which `a_canceller_that_located_no_echo_leaves_the_bridge_byte_identical`
    /// asserts directly; the counts are unchanged.
    const GOLDEN_DIGEST: u64 = 15_085_887_301_078_152_745;
    const GOLDEN_UPLINK_FRAMES: usize = 60;
    /// 57, not 60: three downlink frames were dropped by the local barge-in on a speech edge.
    const GOLDEN_DOWNLINK_FRAMES: usize = 57;
    const GOLDEN_CONTROLS: usize = 5;

    /// FNV-1a (64-bit) over a byte stream — a stable, dependency-free digest for the golden vector
    /// below. Deterministic across platforms (no hashing-state randomization).
    fn fnv1a(bytes: &[u8], seed: u64) -> u64 {
        let mut hash = seed;
        for &byte in bytes {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }

    /// Run the full takeover-mode datapath over a fixed input vector and digest everything it
    /// produced: the uplink L16 bytes, the rendered downlink RTP packets, and the control messages.
    /// Every audio stage is engaged (VAD + barge-in, noise suppression, echo cancellation) so the
    /// digest covers the whole per-tick order of operations, not just the framing.
    fn takeover_golden_digest(echo_cancellation: bool) -> (u64, usize, usize, usize) {
        const FRAMES: usize = 60;
        const N: usize = 160; // 20 ms @ 8 kHz

        let leg = MediaLeg::new(
            Box::new(G711::ulaw()),
            Box::new(G711::ulaw()),
            JitterBuffer::new(1, 16),
            0x5555_6666,
            0,
        );
        let mut session = BridgeSession::new(
            leg,
            MediaFormat::telephony_default(),
            "str_golden",
            "call_golden",
            Direction::Duplex,
            8,
        )
        .with_noise_suppression(true)
        .with_vad(1_000_000, 3, true)
        .with_echo_canceller(echo_cancellation.then(|| {
            EchoCanceller::with_mdf_delay_estimation(8_000, 512, 1_024)
                .expect("build 8k aec")
                .with_two_path_dtd()
        }));

        // Committed pseudo-random uplink and downlink streams (fixed seeds — never `rand`/wall clock).
        let mut uplink_rng = Lcg(0x1234_5678);
        let mut downlink_rng = Lcg(0x9ABC_DEF0);

        let mut uplink = [0u8; 1024];
        let mut downlink = [0u8; 1024];
        let mut downlink_bytes = [0u8; 2 * N];
        let mut digest = 0xcbf2_9ce4_8422_2325u64;
        let (mut uplink_frames, mut downlink_frames, mut controls) = (0usize, 0usize, 0usize);

        for frame in 0..FRAMES {
            // A downlink L16 frame every tick, and an uplink RTP packet whose level alternates between
            // loud (speech) and quiet every 12 frames, so the VAD crosses both edges several times.
            let far: Vec<i16> = (0..N)
                .map(|_| (3000.0 * downlink_rng.next_bipolar()) as i16)
                .collect();
            let length = pcm_to_l16_le(&far, &mut downlink_bytes);
            session.on_ws_binary(&downlink_bytes[..length]);

            let gain = if (frame / 12) % 2 == 0 { 5000.0 } else { 20.0 };
            let near: Vec<i16> = (0..N)
                .map(|_| (gain * uplink_rng.next_bipolar()) as i16)
                .collect();
            session.on_rtp(&ulaw_packet_pcm(frame as u16, &near));

            let result = session.tick(&mut uplink, &mut downlink);
            if result.uplink_bytes > 0 {
                uplink_frames += 1;
                digest = fnv1a(&uplink[..result.uplink_bytes], digest);
            }
            if result.downlink_bytes > 0 {
                downlink_frames += 1;
                digest = fnv1a(&downlink[..result.downlink_bytes], digest);
            }
            while let Some(control) = session.next_control() {
                controls += 1;
                digest = fnv1a(control.to_json().expect("json").as_bytes(), digest);
            }
        }
        (digest, uplink_frames, downlink_frames, controls)
    }

    /// The takeover path is byte-for-byte what it was before the PCM-core split: same uplink L16, same
    /// rendered downlink RTP, same control messages, in the same per-tick order. The constants below
    /// were captured from the pre-refactor build — a change to any of them is a behaviour change on
    /// the shipped voice-AI bridge, not a refactor.
    #[test]
    fn takeover_path_matches_the_pre_refactor_golden_vector() {
        let (digest, uplink_frames, downlink_frames, controls) = takeover_golden_digest(true);
        if std::env::var_os("DUMP_GOLDEN").is_some() {
            eprintln!("takeover golden digest {digest}");
        }
        assert_eq!(uplink_frames, GOLDEN_UPLINK_FRAMES, "uplink frame count");
        assert_eq!(
            downlink_frames, GOLDEN_DOWNLINK_FRAMES,
            "downlink frame count"
        );
        assert_eq!(controls, GOLDEN_CONTROLS, "turn-signal count");
        assert_eq!(
            digest, GOLDEN_DIGEST,
            "takeover-mode output changed — this is a behaviour change, not a refactor"
        );
    }

    /// The golden fixture's uplink and downlink are independent streams, so it carries no echo at
    /// all, and a canceller that has located none must leave the bridge exactly as if it were not
    /// there: same uplink bytes, same rendered downlink, same turn signals. Before #402 it ran
    /// against an unlocated alignment and rewrote the uplink.
    #[test]
    fn a_canceller_that_located_no_echo_leaves_the_bridge_byte_identical() {
        assert_eq!(takeover_golden_digest(true), takeover_golden_digest(false));
    }

    /// A bridge session over an `L16/<rate>` leg at `a=ptime:<ptime_ms>` — the cheapest fixture for a
    /// leg whose codec frame is longer than 20 ms at 48 kHz, and proof the long-frame path is not
    /// Opus-specific (RFC 3551 §4.5.11 L16; RFC 4566 §6 `a=ptime`).
    fn l16_session(sample_rate_hz: u32, ptime_ms: u8) -> BridgeSession {
        let leg = MediaLeg::new(
            Box::new(L16::new(sample_rate_hz, ptime_ms)),
            Box::new(L16::new(sample_rate_hz, ptime_ms)),
            JitterBuffer::new(1, 16),
            0x5555_6666,
            11,
        );
        BridgeSession::new(
            leg,
            MediaFormat {
                encoding: Encoding::L16,
                sample_rate: sample_rate_hz,
                channels: 1,
                bit_depth: 16,
                endianness: Endianness::Little,
                ptime: ptime_ms,
            },
            "str_1",
            "call_1",
            Direction::Duplex,
            8,
        )
    }

    /// One RTP packet carrying `pcm` as an L16 payload (RFC 3551 §4.5.11: network byte order).
    fn l16_packet(sequence: u16, pcm: &[i16]) -> Vec<u8> {
        let mut payload = vec![0u8; pcm.len() * 2];
        for (sample, chunk) in pcm.iter().zip(payload.as_chunks_mut::<2>().0) {
            chunk.copy_from_slice(&sample.to_be_bytes());
        }
        let header = RtpHeader {
            marker: false,
            payload_type: 11,
            sequence,
            timestamp: u32::from(sequence) * pcm.len() as u32,
            ssrc: 1,
        };
        let mut buffer = vec![0u8; FIXED_HEADER_LEN + payload.len()];
        let written = write_packet(&header, &payload, &mut buffer).expect("write");
        buffer.truncate(written);
        buffer
    }

    /// A deterministic ramp, so a truncated uplink is distinguishable from a shifted one.
    fn ramp(samples: usize) -> Vec<i16> {
        (0..samples)
            .map(|index| ((index % 4096) as i16).wrapping_mul(7))
            .collect()
    }

    /// A leg whose nominal frame is longer than 20 ms at 48 kHz must still deliver its audio to the
    /// WS server. `L16/48000` at `a=ptime:40` is 1920 samples per frame — more than one 48 kHz 20 ms
    /// frame — and every sample of it has to arrive: not silence, not a truncated half frame.
    #[test]
    fn a_long_ptime_leg_delivers_its_whole_frame_to_the_uplink() {
        const FRAME: usize = 1920; // 48 kHz × 40 ms
        let mut session = l16_session(48_000, 40);
        let pcm = ramp(FRAME);
        session.on_rtp(&l16_packet(0, &pcm));

        let mut uplink = [0u8; 4 * FRAME];
        let mut downlink = [0u8; 4096];
        let result = session.tick(&mut uplink, &mut downlink);

        assert_eq!(
            result.uplink_bytes,
            2 * FRAME,
            "the whole 40 ms frame must reach the uplink, not a 20 ms slice of it"
        );
        let mut back = vec![0i16; FRAME];
        let count = l16_le_to_pcm(&uplink[..result.uplink_bytes], &mut back);
        assert_eq!(count, FRAME);
        assert_eq!(back, pcm, "the uplink audio must be the audio that went in");
    }

    /// The same at the engine's ptime ceiling (`OPUS_MAX_PTIME_MS`), which is what sizes the staging
    /// buffer — a leg at exactly the ceiling must not be one sample short.
    #[test]
    fn a_leg_at_the_ptime_ceiling_delivers_its_whole_frame_to_the_uplink() {
        let ptime_ms = siphon_rtp_codec::factory::OPUS_MAX_PTIME_MS;
        let frame = 48 * usize::from(ptime_ms); // 48 kHz × 120 ms = 5760
        let mut session = l16_session(48_000, ptime_ms);
        let pcm = ramp(frame);
        session.on_rtp(&l16_packet(0, &pcm));

        let mut uplink = vec![0u8; 4 * frame];
        let mut downlink = [0u8; 4096];
        let result = session.tick(&mut uplink, &mut downlink);

        assert_eq!(result.uplink_bytes, 2 * frame);
        let mut back = vec![0i16; frame];
        l16_le_to_pcm(&uplink[..result.uplink_bytes], &mut back);
        assert_eq!(back, pcm);
    }

    /// The reachable-from-a-WebRTC-peer case: an Opus leg at `a=ptime:60` (RFC 7587 §7, RFC 6716
    /// §2.1.4 — 60 ms is a legal Opus frame duration), 2880 samples at the 48 kHz clock RFC 7587
    /// §4.1 pins. Opus is lossy, so this asserts the uplink carries the *frame* and real energy
    /// rather than exact samples.
    #[test]
    fn an_opus_leg_at_ptime_60_delivers_its_whole_frame_to_the_uplink() {
        use siphon_rtp_codec::factory::{CodecSpec, OpusParams};

        const FRAME: usize = 2880; // 48 kHz × 60 ms
        let spec = CodecSpec::new(111, "opus", 48_000, 2, 60).with_opus_params(Some(OpusParams {
            max_average_bitrate: Some(64_000),
            ..OpusParams::default()
        }));
        let decoder = siphon_rtp_codec::factory::decoder_for(&spec).expect("opus decoder");
        let encoder = siphon_rtp_codec::factory::encoder_for(&spec).expect("opus encoder");
        assert_eq!(decoder.frame_samples(), FRAME, "48 kHz × 60 ms, mono");

        let leg = MediaLeg::new(decoder, encoder, JitterBuffer::new(1, 16), 0x5555_6666, 111);
        let mut session = BridgeSession::new(
            leg,
            MediaFormat {
                encoding: Encoding::L16,
                sample_rate: 48_000,
                channels: 1,
                bit_depth: 16,
                endianness: Endianness::Little,
                ptime: 60,
            },
            "str_1",
            "call_1",
            Direction::Duplex,
            8,
        );

        // A 500 Hz tone at 48 kHz — well inside every Opus bandwidth, so it survives the codec.
        let tone: Vec<i16> = (0..FRAME)
            .map(|index| {
                (8000.0 * (std::f64::consts::TAU * 500.0 * index as f64 / 48_000.0).sin()) as i16
            })
            .collect();
        let mut wire_encoder = siphon_rtp_codec::factory::encoder_for(&spec).expect("opus encoder");
        let mut payload = [0u8; 1500];
        let payload_len = wire_encoder.encode(&tone, &mut payload).expect("encode");

        let header = RtpHeader {
            marker: false,
            payload_type: 111,
            sequence: 0,
            timestamp: 0,
            ssrc: 1,
        };
        let mut packet = vec![0u8; FIXED_HEADER_LEN + payload_len];
        let written =
            write_packet(&header, &payload[..payload_len], &mut packet).expect("write packet");
        packet.truncate(written);
        session.on_rtp(&packet);

        let mut uplink = vec![0u8; 4 * FRAME];
        let mut downlink = [0u8; 4096];
        let result = session.tick(&mut uplink, &mut downlink);

        assert_eq!(
            result.uplink_bytes,
            2 * FRAME,
            "the whole 60 ms Opus frame must reach the uplink"
        );
        let mut back = vec![0i16; FRAME];
        l16_le_to_pcm(&uplink[..result.uplink_bytes], &mut back);
        let energy: f64 = back
            .iter()
            .map(|&sample| f64::from(sample) * f64::from(sample))
            .sum::<f64>()
            / FRAME as f64;
        let input_energy: f64 = tone
            .iter()
            .map(|&sample| f64::from(sample) * f64::from(sample))
            .sum::<f64>()
            / FRAME as f64;
        assert!(
            energy > 0.25 * input_energy,
            "the uplink is silent or gutted: {energy:.1} vs {input_energy:.1} in"
        );
    }

    /// What a packet *carries* is the sender's choice, not the negotiated `a=ptime`: RFC 4566 §6
    /// makes `ptime` "the recommended length", and RFC 6716 §3.2 lets an Opus packet hold up to
    /// 120 ms whatever was signalled (which is also why `OpusCodec` snaps a signalled ptime down to a
    /// frame duration it can emit, so a leg's nominal frame can be shorter than what arrives). A
    /// 60 ms packet on a leg negotiated at 20 ms must therefore still decode.
    #[test]
    fn a_packet_longer_than_the_negotiated_ptime_still_reaches_the_uplink() {
        use siphon_rtp_codec::factory::CodecSpec;

        const SENT: usize = 2880; // 48 kHz × 60 ms actually on the wire
        let negotiated = CodecSpec::new(111, "opus", 48_000, 2, 20);
        let decoder = siphon_rtp_codec::factory::decoder_for(&negotiated).expect("opus decoder");
        let encoder = siphon_rtp_codec::factory::encoder_for(&negotiated).expect("opus encoder");
        assert_eq!(
            decoder.frame_samples(),
            960,
            "the leg's nominal frame is 20 ms"
        );

        let leg = MediaLeg::new(decoder, encoder, JitterBuffer::new(1, 16), 0x5555_6666, 111);
        let mut session = BridgeSession::new(
            leg,
            MediaFormat {
                encoding: Encoding::L16,
                sample_rate: 48_000,
                channels: 1,
                bit_depth: 16,
                endianness: Endianness::Little,
                ptime: 20,
            },
            "str_1",
            "call_1",
            Direction::Duplex,
            8,
        );

        // The peer packetizes at 60 ms even though 20 ms was negotiated.
        let long_spec = CodecSpec::new(111, "opus", 48_000, 2, 60);
        let mut peer = siphon_rtp_codec::factory::encoder_for(&long_spec).expect("opus encoder");
        let tone: Vec<i16> = (0..SENT)
            .map(|index| {
                (8000.0 * (std::f64::consts::TAU * 500.0 * index as f64 / 48_000.0).sin()) as i16
            })
            .collect();
        let mut payload = [0u8; 1500];
        let payload_len = peer.encode(&tone, &mut payload).expect("encode");

        let header = RtpHeader {
            marker: false,
            payload_type: 111,
            sequence: 0,
            timestamp: 0,
            ssrc: 1,
        };
        let mut packet = vec![0u8; FIXED_HEADER_LEN + payload_len];
        let written =
            write_packet(&header, &payload[..payload_len], &mut packet).expect("write packet");
        packet.truncate(written);
        session.on_rtp(&packet);

        let mut uplink = vec![0u8; 4 * SENT];
        let mut downlink = [0u8; 4096];
        let result = session.tick(&mut uplink, &mut downlink);

        assert_eq!(
            session.uplink_decode_errors(),
            0,
            "a longer-than-negotiated packet is legal, not a decode failure"
        );
        assert_eq!(
            result.uplink_bytes,
            2 * SENT,
            "the whole 60 ms the peer actually sent must reach the uplink"
        );
    }

    /// A decoder that rejects every frame — stands in for the class of faults that used to vanish
    /// here: a hostile payload, a codec/SDP mismatch, or an output buffer the leg outgrew.
    struct FailingDecoder;

    impl siphon_rtp_codec::Decoder for FailingDecoder {
        fn params(&self) -> siphon_rtp_codec::CodecParams {
            siphon_rtp_codec::CodecParams {
                sample_rate_hz: 8000,
                channels: 1,
                ptime_ms: 20,
            }
        }
        fn frame_samples(&self) -> usize {
            160
        }
        fn decode(
            &mut self,
            _payload: &[u8],
            _out: &mut [i16],
        ) -> Result<usize, siphon_rtp_codec::CodecError> {
            Err(siphon_rtp_codec::CodecError::Malformed(
                "test decoder rejects everything",
            ))
        }
        fn conceal(&mut self, _out: &mut [i16]) -> Result<usize, siphon_rtp_codec::CodecError> {
            Err(siphon_rtp_codec::CodecError::Malformed(
                "test decoder rejects everything",
            ))
        }
    }

    /// An encoder that rejects every frame — the egress counterpart of [`FailingDecoder`].
    struct FailingEncoder;

    impl siphon_rtp_codec::Encoder for FailingEncoder {
        fn params(&self) -> siphon_rtp_codec::CodecParams {
            siphon_rtp_codec::CodecParams {
                sample_rate_hz: 8000,
                channels: 1,
                ptime_ms: 20,
            }
        }
        fn frame_samples(&self) -> usize {
            160
        }
        fn encode(
            &mut self,
            _pcm: &[i16],
            _out: &mut [u8],
        ) -> Result<usize, siphon_rtp_codec::CodecError> {
            Err(siphon_rtp_codec::CodecError::Malformed(
                "test encoder rejects everything",
            ))
        }
    }

    /// The (level, target) of every `tracing` event a closure emitted.
    #[derive(Clone, Default)]
    struct CapturedEvents(std::sync::Arc<std::sync::Mutex<Vec<(tracing::Level, String)>>>);

    /// A minimal `tracing` subscriber that records event levels and targets — enough to prove the
    /// failure path is *observable*, without pulling a subscriber crate into the media plane.
    struct CapturingSubscriber(CapturedEvents);

    impl tracing::Subscriber for CapturingSubscriber {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let metadata = event.metadata();
            if let Ok(mut events) = self.0 .0.lock() {
                events.push((*metadata.level(), metadata.target().to_string()));
            }
        }
        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }

    /// An undecodable uplink is **loud**, not silent: every failure is counted, the first is reported
    /// at `error!` and the rest at `debug!` (a per-ptime `error!` would be a log-flood vector on a
    /// hostile stream). This is the regression guard for the swallowed `if let Ok(..)` that let a
    /// bridged call run for its whole duration carrying no audio, with nothing in the logs.
    #[test]
    fn an_undecodable_uplink_frame_is_counted_and_logged_not_swallowed() {
        const FRAMES: usize = 4;
        let leg = MediaLeg::new(
            Box::new(FailingDecoder),
            Box::new(G711::ulaw()),
            JitterBuffer::new(1, 16),
            0x5555_6666,
            0,
        );
        let mut session = BridgeSession::new(
            leg,
            MediaFormat::telephony_default(),
            "str_1",
            "call_1",
            Direction::Duplex,
            8,
        );

        let captured = CapturedEvents::default();
        let mut uplink = [0u8; 1024];
        let mut downlink = [0u8; 1024];
        tracing::subscriber::with_default(CapturingSubscriber(captured.clone()), || {
            for sequence in 0..FRAMES {
                session.on_rtp(&ulaw_packet(sequence as u16, 0xFF));
                let result = session.tick(&mut uplink, &mut downlink);
                assert_eq!(result.uplink_bytes, 0, "nothing decodable, nothing framed");
            }
        });

        assert_eq!(
            session.uplink_decode_errors(),
            FRAMES as u64,
            "every failed uplink frame must be counted"
        );
        let events = captured.0.lock().expect("captured events").clone();
        let media: Vec<tracing::Level> = events
            .iter()
            .filter(|(_, target)| target == "siphon_rtp::media")
            .map(|(level, _)| *level)
            .collect();
        assert_eq!(
            media.len(),
            FRAMES,
            "one media-target event per failed frame, got {events:?}"
        );
        assert_eq!(media[0], tracing::Level::ERROR, "the first failure is loud");
        assert!(
            media[1..]
                .iter()
                .all(|level| *level == tracing::Level::DEBUG),
            "later failures drop to debug so a hostile stream cannot flood the log: {media:?}"
        );
    }

    /// The downlink counterpart: a playout frame the leg's encoder rejects is counted and logged too
    /// — the call hearing nothing must not be silent in the logs either.
    #[test]
    fn an_unencodable_downlink_frame_is_counted_and_logged() {
        let leg = MediaLeg::new(
            Box::new(G711::ulaw()),
            Box::new(FailingEncoder),
            JitterBuffer::new(1, 16),
            0x5555_6666,
            0,
        );
        let mut session = BridgeSession::new(
            leg,
            MediaFormat::telephony_default(),
            "str_1",
            "call_1",
            Direction::Duplex,
            8,
        );
        let mut l16 = [0u8; 320];
        pcm_to_l16_le(&[1000i16; 160], &mut l16);
        session.on_ws_binary(&l16);
        session.on_ws_binary(&l16);

        let captured = CapturedEvents::default();
        let mut uplink = [0u8; 1024];
        let mut downlink = [0u8; 1024];
        tracing::subscriber::with_default(CapturingSubscriber(captured.clone()), || {
            for _ in 0..2 {
                let result = session.tick(&mut uplink, &mut downlink);
                assert_eq!(result.downlink_bytes, 0);
            }
        });

        assert_eq!(session.downlink_encode_errors(), 2);
        let events = captured.0.lock().expect("captured events").clone();
        let media: Vec<tracing::Level> = events
            .iter()
            .filter(|(_, target)| target == "siphon_rtp::media")
            .map(|(level, _)| *level)
            .collect();
        assert_eq!(media, vec![tracing::Level::ERROR, tracing::Level::DEBUG]);
    }

    #[test]
    fn echo_canceller_cancels_the_uplink_echo_on_the_bridge_datapath() {
        // The canceller must actually run on the uplink using the downlink as its reference: the same
        // echo-laden uplink comes out measurably quieter through a session with the canceller attached
        // than through a plain one — proving the downlink→uplink reference is wired into `tick`.
        let plain_energy = converged_uplink_echo_energy(&mut ulaw_session());
        let cancelled_energy =
            converged_uplink_echo_energy(&mut ulaw_session_with_echo_canceller());

        assert!(plain_energy > 0.0, "plain uplink must carry the echo");
        assert!(
            cancelled_energy < 0.5 * plain_energy,
            "uplink echo not cancelled: {cancelled_energy:.1} vs plain {plain_energy:.1} \
             (canceller did not run on the bridge datapath)"
        );
    }

    /// The standalone ws bridge for a G.711 caller with a 16 kHz bot and `echo_cancellation` on: the
    /// canceller runs at the 16 kHz wire rate on the reference the bot sent, but the phone's echo is
    /// that audio through the wire -> 8 kHz -> (60 ms, gain 0.4) -> 8 kHz -> wire resampling.
    /// Returns the mean energy of the last two seconds of uplink, so a canceller-less session gives
    /// the echo and the difference is the ERLE.
    fn wire_rate_uplink_energy(session: &mut BridgeSession) -> f64 {
        const FRAMES: usize = 600;
        const WIRE_FRAME: usize = 320; // 20 ms @ 16 kHz
        const PARTY_FRAME: usize = 160; // 20 ms @ 8 kHz
        const ECHO_DELAY: usize = 480; // 60 ms @ 8 kHz, three ticks
        const MEASURED_FRAMES: usize = 100;
        let mut rng = Lcg(0x0EC0_B00C);
        // Coloured noise (one-pole low-pass), peak well under full scale so the resamplers never clip.
        let mut state = 0.0f32;
        let far: Vec<i16> = (0..FRAMES * WIRE_FRAME)
            .map(|_| {
                state = 0.3 * 0.3 * rng.next_bipolar() + 0.7 * state;
                (state * 1.5 * 32_768.0) as i16
            })
            .collect();
        let mut party_far = Vec::new();
        Resampler::new(16_000, 8_000)
            .expect("downlink conversion")
            .process(&far, &mut party_far);
        let echo: Vec<i16> = (0..party_far.len())
            .map(|index| {
                index
                    .checked_sub(ECHO_DELAY)
                    .map_or(0, |source| (0.4 * f32::from(party_far[source])) as i16)
            })
            .collect();

        let mut uplink = [0u8; 4096];
        let mut downlink = [0u8; 4096];
        let mut wire_bytes = [0u8; 2 * WIRE_FRAME];
        let (mut energy, mut samples) = (0.0f64, 0u64);
        for frame in 0..FRAMES {
            let wire_len = pcm_to_l16_le(
                &far[frame * WIRE_FRAME..(frame + 1) * WIRE_FRAME],
                &mut wire_bytes,
            );
            session.on_ws_binary(&wire_bytes[..wire_len]);
            session.on_rtp(&ulaw_packet_pcm(
                frame as u16,
                &echo[frame * PARTY_FRAME..(frame + 1) * PARTY_FRAME],
            ));
            let result = session.tick(&mut uplink, &mut downlink);
            if frame < FRAMES - MEASURED_FRAMES {
                continue;
            }
            for chunk in uplink[..result.uplink_bytes].as_chunks::<2>().0 {
                let value = f64::from(i16::from_le_bytes([chunk[0], chunk[1]]));
                energy += value * value;
                samples += 1;
            }
        }
        energy / samples.max(1) as f64
    }

    /// The echo-cancellation bar the equal-rate tests use (20 dB), at a wire rate that differs from the
    /// leg's codec rate. The reference and the near end are both at the wire rate, but the echo went
    /// through two linear-phase resamplers that spread the path ahead of its peak. A canceller aligned
    /// exactly to the located peak models none of that, so it removed only a few dB and the barge-in
    /// echo veto (which needs 10 dB) never fired.
    #[test]
    fn echo_cancellation_holds_the_equal_rate_bar_at_a_wire_rate_above_the_leg_rate() {
        let plain = wire_rate_uplink_energy(&mut ulaw_session_at(16_000));
        let mut cancelled_session = ulaw_session_at(16_000).with_echo_canceller(Some(
            EchoCanceller::with_mdf_delay_estimation(16_000, 1_024, 4_096)
                .expect("build 16k aec")
                .with_two_path_dtd(),
        ));
        let cancelled = wire_rate_uplink_energy(&mut cancelled_session);

        assert!(plain > 0.0, "the plain uplink must carry the echo");
        let removed_db = 10.0 * (plain / cancelled.max(1.0e-9)).log10();
        assert!(
            removed_db >= 20.0,
            "echo removed only {removed_db:.1} dB at party 8 kHz / wire 16 kHz"
        );
    }

    /// A recording sink that keeps every frame it is handed, one `Vec` per frame.
    struct FrameProbe(std::sync::Arc<std::sync::Mutex<Vec<Vec<i16>>>>);

    impl MediaSink for FrameProbe {
        fn write_pcm(&mut self, pcm: &[i16]) {
            if let Ok(mut frames) = self.0.lock() {
                frames.push(pcm.to_vec());
            }
        }
        fn tag(&self) -> Option<&str> {
            Some("rec-1")
        }
    }

    type Frames = std::sync::Arc<std::sync::Mutex<Vec<Vec<i16>>>>;

    fn probe() -> (Box<dyn MediaSink>, Frames) {
        let frames = Frames::default();
        (Box::new(FrameProbe(frames.clone())), frames)
    }

    #[test]
    fn a_recording_tap_holds_the_caller_before_the_bot_facing_processing() {
        // Noise suppression on: the uplink the server gets is processed, and the caller tap must
        // still see the frame exactly as decoded.
        let mut session = ulaw_session().with_noise_suppression(true);
        let (caller, frames) = probe();
        session.add_recording_tap(TapSide::Caller, caller);
        let spoken = [4000i16; 160];
        step(&mut session, 0, &spoken);
        let frames = frames.lock().expect("lock");
        assert_eq!(frames.len(), 1, "one decoded frame per tick");
        let decoded =
            siphon_rtp_codec::g711::ulaw_to_linear(siphon_rtp_codec::g711::linear_to_ulaw(4000));
        assert!(
            frames[0].iter().all(|&sample| sample == decoded),
            "the caller as decoded, not as the noise suppressor left it"
        );
    }

    #[test]
    fn a_recording_tap_hears_only_the_bot_audio_the_caller_was_played() {
        // Two bot frames are queued; the caller barges in on the first tick, which flushes both.
        // The recording must not hold audio the caller never heard.
        let mut session = vad_session(1_000_000, 3, true);
        let (heard, frames) = probe();
        session.add_recording_tap(TapSide::Heard, heard);
        let mut l16 = [0u8; 320];
        pcm_to_l16_le(&[1000i16; 160], &mut l16);
        session.on_ws_binary(&l16);
        session.on_ws_binary(&l16);
        step(&mut session, 0, &[4000i16; 160]);
        step(&mut session, 1, &[0i16; 160]);
        assert!(
            frames.lock().expect("lock").is_empty(),
            "a frame flushed by the barge-in is never recorded"
        );

        // Without an interruption, what is rendered is what is recorded.
        session.on_ws_binary(&l16);
        step(&mut session, 2, &[0i16; 160]);
        let frames = frames.lock().expect("lock");
        assert_eq!(frames.len(), 1);
        assert!(frames[0].iter().all(|&sample| sample == 1000));
    }

    #[test]
    fn removing_a_recording_tap_stops_it_and_taking_them_moves_them() {
        let mut session = ulaw_session();
        let (caller, caller_frames) = probe();
        session.add_recording_tap(TapSide::Caller, caller);
        session.remove_recording_taps("rec-1");
        step(&mut session, 0, &[4000i16; 160]);
        assert!(caller_frames.lock().expect("lock").is_empty());

        let (heard, _) = probe();
        session.add_recording_tap(TapSide::Heard, heard);
        let (callers, heards) = session.take_recording_taps();
        assert_eq!((callers.len(), heards.len()), (0, 1));
    }
}
