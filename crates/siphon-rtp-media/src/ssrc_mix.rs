//! Several RTP sources on **one** stream, decoded apart and mixed on the RTP timeline.
//!
//! An RTP session may carry more than one source (RFC 3550 §8): a SIPREC recorder fed by a sender
//! that put both parties on one `m=` line, a mixer-less conference leg, a stream that changes SSRC
//! while the old source's last packets are still in flight. Each source has its own sequence space
//! and its own timestamp clock (§5.1), and a codec decoder is stateful per stream, so decoding the
//! interleaved packets with one decoder corrupts every source's audio and writing the decoded
//! frames one after another makes the recording as long as the *sum* of the sources, not the call.
//!
//! [`SourceMix`] is the front a decoding path puts in front of its one decoder:
//!
//! * [`InterleaveWatch`] notices the stream really is interleaved (a source comes back after
//!   another was heard), so a plain SSRC change, which every re-INVITE and every restarted sender
//!   makes, keeps the one decoder and the exact path it always had;
//! * once it is, [`SsrcMixer`] gives each SSRC its own decoder, places each decoded frame on a
//!   shared timeline, and hands back the sum in order, as much of it as every live source has
//!   delivered. The output is mono PCM at the codec's rate, whatever number of sources there are.
//!
//! The packets heard before the stream shows it is interleaved (the first of each source, at most
//! one frame per source before the first return) were decoded the plain way, so a mixed recording
//! runs at most one frame per other source over the call.
//!
//! **The timeline.** A source's first packet is anchored where it arrived on the shared arrival
//! clock (the datapath's receive stamp, a logical microsecond value, never `Instant::now()`), and
//! every later packet of that source sits at its RTP timestamp's distance from the first (RFC 3550
//! §5.1, modular arithmetic), so a source keeps its own spacing, gaps included. Different sources
//! are related only by arrival time, which is all they share without RTCP sender reports.
//!
//! **Release.** The mix is handed out up to the earliest end among the sources that sent within
//! [`ACTIVE_WINDOW_MICROS`], so no source's frame is overtaken by the output; a source that falls
//! silent stops holding it back, and the output never lags the arrival clock by more than
//! [`MAX_LAG_MICROS`], so a stretch nobody sent is released as silence and the recording is as long
//! as the call. A frame that arrives behind what was already released loses its late head.
//!
//! **Bounds.** At most [`MAX_RECEIVE_SOURCES`] sources, a quiet one expiring after
//! [`SOURCE_QUIET_MICROS`] to make room, a packet from a source past the cap ignored and counted;
//! the accumulator is a ring of [`RING_MICROS`], and a source that jumps further than that is
//! re-anchored to the arrival clock. Nothing is allocated per packet once a source's decoder
//! exists.

use siphon_rtp_codec::factory::{decoder_for, CodecSpec};
use siphon_rtp_codec::{downmix_to_mono, CodecError, Decoder};

use crate::ingress::{MAX_RECEIVE_SOURCES, SOURCE_QUIET_MICROS};

/// A source that has sent within this window (µs of the arrival clock) holds the output back to its
/// own end, so a frame arriving a little behind its neighbour is still mixed in order.
pub const ACTIVE_WINDOW_MICROS: u64 = 200_000;

/// The most the output may lag the arrival clock (µs). A source late by more than this is trimmed
/// instead of held for, and a stretch with nothing sent is released as silence at this lag.
pub const MAX_LAG_MICROS: u64 = 100_000;

/// The accumulator ring (µs of audio): the farthest ahead of the output a frame may be placed.
pub const RING_MICROS: u64 = 500_000;

/// Frames in a row behind the output after which a source is placed afresh, where it arrives.
const LATE_RESTART_FRAMES: u8 = 5;

/// Longest frame a decoder returns, in interleaved values: 48 kHz x 120 ms (RFC 6716 §3.2) x 2.
const DECODE_SCRATCH: usize = 48 * 120 * 2;

/// Notices an interleaved stream: a source heard again after another one was.
///
/// `A B A` and `A B C A` are interleaving. `A A B B`, one source then the next, is a sender that
/// changed SSRC (RFC 3550 §8.2), which a decoder carries across (and which loses nothing), so it
/// never engages. The sources remembered are bounded by [`MAX_RECEIVE_SOURCES`].
#[derive(Debug, Clone, Copy, Default)]
pub struct InterleaveWatch {
    current: Option<u32>,
    seen: [u32; MAX_RECEIVE_SOURCES],
    count: usize,
}

impl InterleaveWatch {
    /// Note the SSRC of one packet; `true` when it is a source returning after another was heard.
    pub fn observe(&mut self, ssrc: u32) -> bool {
        if self.current == Some(ssrc) {
            return false;
        }
        let returned = self.seen[..self.count].contains(&ssrc);
        if !returned && self.count < MAX_RECEIVE_SOURCES {
            self.seen[self.count] = ssrc;
            self.count += 1;
        }
        self.current = Some(ssrc);
        returned
    }
}

/// Why a packet added nothing to the mix.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum MixError {
    /// [`MAX_RECEIVE_SOURCES`] live sources were already mixed (or the codec could not build another
    /// decoder); the packet was ignored and counted.
    #[error("source ignored: the mix is full")]
    Ignored,
    /// The source's decoder rejected the payload.
    #[error("payload could not be decoded: {0}")]
    Undecodable(CodecError),
}

/// One source in the mix.
struct MixSource {
    ssrc: u32,
    decoder: Box<dyn Decoder>,
    /// Timeline sample the source's timestamp 0 (its first packet) sits at.
    anchor: i64,
    /// The source's RTP timestamp unwrapped, relative to its first packet (RFC 3550 §5.1).
    extended: i64,
    last_timestamp: u32,
    started: bool,
    /// Timeline sample just past the source's newest frame.
    end: i64,
    /// Arrival of its newest packet.
    last_arrival: u64,
    /// Frames in a row that arrived entirely behind what was released.
    late_run: u8,
}

/// The mixer: per-source decoders and the shared timeline. See the module docs.
pub struct SsrcMixer {
    spec: CodecSpec,
    sample_rate_hz: u32,
    rtp_clock_hz: u32,
    channels: u8,
    sources: Vec<MixSource>,
    /// Arrival of the first packet: timeline sample 0.
    origin: Option<u64>,
    latest_arrival: u64,
    /// Summed samples not yet released, indexed `timeline sample % ring`.
    accumulator: Vec<i32>,
    /// Timeline sample the next release starts at.
    cursor: i64,
    /// The release buffer, one frame of the longest ptime long.
    out: Vec<i16>,
    scratch: Vec<i16>,
    ignored_packets: u64,
    late_packets: u64,
}

impl SsrcMixer {
    /// A mixer for sources of `spec`'s codec.
    ///
    /// # Errors
    ///
    /// The codec factory's refusal when `spec` has no decoder in this build.
    pub fn new(spec: CodecSpec) -> Result<Self, CodecError> {
        let probe = decoder_for(&spec)?;
        let params = probe.params();
        let sample_rate_hz = params.sample_rate_hz.max(1);
        let ring = (u64::from(sample_rate_hz) * RING_MICROS / 1_000_000) as usize;
        let frame = (sample_rate_hz as usize / 1000 * 120).max(1);
        Ok(Self {
            sample_rate_hz,
            rtp_clock_hz: probe.rtp_clock_rate_hz().max(1),
            channels: params.channels.max(1),
            sources: Vec::with_capacity(MAX_RECEIVE_SOURCES),
            origin: None,
            latest_arrival: 0,
            accumulator: vec![0; ring.max(1)],
            cursor: 0,
            out: vec![0; frame],
            scratch: vec![0; DECODE_SCRATCH],
            ignored_packets: 0,
            late_packets: 0,
            spec,
        })
    }

    /// Packets from a source past the cap, ignored.
    #[must_use]
    pub fn ignored_packets(&self) -> u64 {
        self.ignored_packets
    }

    /// Frames that arrived entirely behind what was already released.
    #[must_use]
    pub fn late_packets(&self) -> u64 {
        self.late_packets
    }

    /// Sources currently in the mix.
    #[must_use]
    pub fn source_count(&self) -> usize {
        self.sources.len()
    }

    fn ring(&self) -> i64 {
        self.accumulator.len() as i64
    }

    /// Timeline sample of an arrival instant.
    fn wall(&self, arrival_micros: u64) -> i64 {
        let origin = self.origin.unwrap_or(arrival_micros);
        let elapsed = u128::from(arrival_micros.saturating_sub(origin));
        (elapsed * u128::from(self.sample_rate_hz) / 1_000_000) as i64
    }

    /// The slot of `ssrc`, starting a source (and its decoder) for a new one. A full table makes
    /// room by expiring a source quiet for [`SOURCE_QUIET_MICROS`], else refuses.
    fn slot(&mut self, ssrc: u32, arrival_micros: u64) -> Result<usize, MixError> {
        if let Some(index) = self.sources.iter().position(|source| source.ssrc == ssrc) {
            return Ok(index);
        }
        if self.sources.len() >= MAX_RECEIVE_SOURCES {
            let latest = self.latest_arrival.max(arrival_micros);
            let quiet = self
                .sources
                .iter()
                .enumerate()
                .filter(|(_, source)| {
                    latest.saturating_sub(source.last_arrival) > SOURCE_QUIET_MICROS
                })
                .min_by_key(|(_, source)| source.last_arrival)
                .map(|(index, _)| index);
            match quiet {
                Some(index) => {
                    self.sources.swap_remove(index);
                }
                None => {
                    self.ignored_packets = self.ignored_packets.wrapping_add(1);
                    return Err(MixError::Ignored);
                }
            }
        }
        let Ok(decoder) = decoder_for(&self.spec) else {
            self.ignored_packets = self.ignored_packets.wrapping_add(1);
            return Err(MixError::Ignored);
        };
        self.sources.push(MixSource {
            ssrc,
            decoder,
            anchor: 0,
            extended: 0,
            last_timestamp: 0,
            started: false,
            end: i64::MIN,
            last_arrival: arrival_micros,
            late_run: 0,
        });
        Ok(self.sources.len() - 1)
    }

    /// Decode one packet of source `ssrc` and add it to the timeline at its place.
    ///
    /// # Errors
    ///
    /// [`MixError::Ignored`] for a source past the cap, [`MixError::Undecodable`] for a payload its
    /// decoder rejects (the source's later packets are unaffected).
    pub fn push(
        &mut self,
        ssrc: u32,
        timestamp: u32,
        arrival_micros: u64,
        payload: &[u8],
    ) -> Result<(), MixError> {
        self.origin.get_or_insert(arrival_micros);
        let wall = self.wall(arrival_micros);
        let index = self.slot(ssrc, arrival_micros)?;
        self.latest_arrival = self.latest_arrival.max(arrival_micros);
        let Self {
            sources, scratch, ..
        } = self;
        let Some(source) = sources.get_mut(index) else {
            return Err(MixError::Ignored);
        };
        // Each source has a decoder of its own, so a frame the source sends again in a later packet
        // (RFC 4867 §4.3.2 `max-red`, 3GPP TS 26.445 A.2) is decoded once, and what is decoded is
        // placed where its first new frame belongs: the packet's timestamp moved past the frames
        // already decoded.
        let decoded = source
            .decoder
            .decode_at(timestamp, payload, scratch)
            .map_err(MixError::Undecodable)?;
        source.last_arrival = arrival_micros;
        let skipped_ticks = source.decoder.last_skipped_ticks();
        if decoded == 0 && skipped_ticks > 0 {
            return Ok(());
        }
        let timestamp = timestamp.wrapping_add(skipped_ticks);
        let samples = downmix_to_mono(&mut scratch[..decoded], self.channels);
        if source.started {
            let step = timestamp.wrapping_sub(source.last_timestamp) as i32;
            source.extended += i64::from(step);
        } else {
            source.started = true;
            source.extended = 0;
            source.anchor = wall.max(self.cursor);
        }
        source.last_timestamp = timestamp;
        let ring = self.accumulator.len() as i64;
        let offset =
            source.extended * i64::from(self.sample_rate_hz) / i64::from(self.rtp_clock_hz);
        let mut start = source.anchor + offset;
        if start >= self.cursor + ring
            || start < self.cursor - ring
            || source.late_run >= LATE_RESTART_FRAMES
        {
            // The source's clock jumped (a restart, a pause long enough that the output moved on
            // without it), or it has stayed behind the output: place it where it arrives, with its
            // spacing from there on.
            source.late_run = 0;
            source.extended = 0;
            source.anchor = wall.max(self.cursor);
            start = source.anchor;
            if start + samples as i64 > self.cursor + ring {
                // Further ahead than the ring holds: the output has to catch up with the arrival
                // clock first (it releases the stretch as silence), so this frame is dropped and
                // the next one is placed.
                source.started = false;
                return Ok(());
            }
        }
        let length = samples as i64;
        source.end = source.end.max(start + length);
        let (skip, start) = if start < self.cursor {
            (self.cursor - start, self.cursor)
        } else {
            (0, start)
        };
        if skip >= length {
            self.late_packets = self.late_packets.wrapping_add(1);
            source.late_run = source.late_run.saturating_add(1);
            return Ok(());
        }
        source.late_run = 0;
        let room = (self.cursor + ring - start).max(0);
        let take = (length - skip).min(room) as usize;
        let ring = self.accumulator.len();
        for (index, sample) in scratch[skip as usize..skip as usize + take]
            .iter()
            .enumerate()
        {
            let slot = (start as usize + index) % ring;
            self.accumulator[slot] += i32::from(*sample);
        }
        Ok(())
    }

    /// Where the output may be released to: the earliest end among the active sources, never behind
    /// the arrival clock by more than [`MAX_LAG_MICROS`], never past the ring.
    fn release_target(&self) -> i64 {
        let floor = self.wall(self.latest_arrival)
            - (u64::from(self.sample_rate_hz) * MAX_LAG_MICROS / 1_000_000) as i64;
        let earliest_end = self
            .sources
            .iter()
            .filter(|source| {
                self.latest_arrival.saturating_sub(source.last_arrival) <= ACTIVE_WINDOW_MICROS
            })
            .map(|source| source.end)
            .min();
        let target = earliest_end.map_or(floor, |end| end.max(floor));
        target.clamp(self.cursor, self.cursor + self.ring())
    }

    /// The next stretch of mixed audio that can be released, or `None` when there is none yet. Call
    /// until it returns `None` after each [`Self::push`]: one packet can release more than one
    /// frame (a long silence, or a source catching up).
    pub fn drain(&mut self) -> Option<&[i16]> {
        let target = self.release_target();
        self.release(target)
    }

    /// The next stretch of everything still held, up to the end of the newest frame of any source,
    /// or `None` when nothing is. For the end of the call: a source that has gone quiet no longer
    /// holds the output back, so the audio the others delivered after it is released too. Call until
    /// it returns `None`.
    pub fn flush(&mut self) -> Option<&[i16]> {
        let end = self.sources.iter().map(|source| source.end).max()?;
        let target = end.clamp(self.cursor, self.cursor + self.ring());
        self.release(target)
    }

    /// Release up to `target` (at most one output buffer of it).
    fn release(&mut self, target: i64) -> Option<&[i16]> {
        if target <= self.cursor {
            return None;
        }
        let count = ((target - self.cursor) as usize).min(self.out.len());
        let ring = self.accumulator.len();
        for index in 0..count {
            let slot = (self.cursor as usize + index) % ring;
            self.out[index] =
                self.accumulator[slot].clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
            self.accumulator[slot] = 0;
        }
        self.cursor += count as i64;
        Some(&self.out[..count])
    }
}

/// A stream's decoding front: nothing until it is interleaved, then a mixer.
///
/// The decoding path asks [`Self::mixes`] for every packet and, when it says yes, hands the packet
/// to [`Self::push`] and takes the output from [`Self::drain`] instead of using its own decoder.
pub struct SourceMix {
    spec: CodecSpec,
    watch: InterleaveWatch,
    mixer: Option<Box<SsrcMixer>>,
    /// The codec has no decoder this build can make a second one of: never try again.
    unavailable: bool,
}

impl SourceMix {
    /// A front for a stream of `spec`'s codec.
    #[must_use]
    pub fn new(spec: CodecSpec) -> Self {
        Self {
            spec,
            watch: InterleaveWatch::default(),
            mixer: None,
            unavailable: false,
        }
    }

    /// Whether the packet of source `ssrc` goes through the mixer. `false` for every packet of an
    /// ordinary stream, at the price of one comparison; `true` from the packet that shows the stream
    /// is interleaved, for the rest of the call.
    pub fn mixes(&mut self, ssrc: u32) -> bool {
        let interleaved = self.watch.observe(ssrc);
        if self.mixer.is_none() && interleaved && !self.unavailable {
            match SsrcMixer::new(self.spec.clone()) {
                Ok(mixer) => self.mixer = Some(Box::new(mixer)),
                Err(_) => self.unavailable = true,
            }
        }
        self.mixer.is_some()
    }

    /// Add one packet to the mix. Only meaningful after [`Self::mixes`] said so.
    ///
    /// # Errors
    ///
    /// As [`SsrcMixer::push`]; also [`MixError::Ignored`] when there is no mixer.
    pub fn push(
        &mut self,
        ssrc: u32,
        timestamp: u32,
        arrival_micros: u64,
        payload: &[u8],
    ) -> Result<(), MixError> {
        match self.mixer.as_mut() {
            Some(mixer) => mixer.push(ssrc, timestamp, arrival_micros, payload),
            None => Err(MixError::Ignored),
        }
    }

    /// The next releasable stretch of the mix; see [`SsrcMixer::drain`].
    pub fn drain(&mut self) -> Option<&[i16]> {
        self.mixer.as_mut()?.drain()
    }

    /// The next stretch of what is still held at the end of the call; see [`SsrcMixer::flush`].
    pub fn flush(&mut self) -> Option<&[i16]> {
        self.mixer.as_mut()?.flush()
    }

    /// The mixer, once the stream has shown it needs one.
    #[must_use]
    pub fn mixer(&self) -> Option<&SsrcMixer> {
        self.mixer.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RATE: usize = 8000;
    const FRAME: usize = 160;
    const FIRST: u32 = 0xA000_0001;
    const SECOND: u32 = 0xB000_0002;

    fn spec() -> CodecSpec {
        CodecSpec::new(0, "PCMU", 8000, 1, 20)
    }

    /// A G.711 mu-law payload that decodes to a flat tone of roughly `level` (every sample equal).
    fn payload(level: i16) -> Vec<u8> {
        let mut encoder = siphon_rtp_codec::factory::encoder_for(&spec()).expect("encoder");
        let mut out = vec![0u8; 400];
        let length = encoder.encode(&[level; FRAME], &mut out).expect("encode");
        out.truncate(length);
        out
    }

    /// Feed `frames` interleaved frames of two sources, the first at `first_level` and the second at
    /// `second_level`, 20 ms apart in each source and 1 ms apart between them; collect the output.
    fn run(frames: usize, first_level: i16, second_level: i16) -> Vec<i16> {
        let mut mixer = SsrcMixer::new(spec()).expect("mixer");
        let (first, second) = (payload(first_level), payload(second_level));
        let mut output = Vec::new();
        for index in 0..frames {
            let arrival = index as u64 * 20_000;
            let timestamp = (index * FRAME) as u32;
            mixer
                .push(FIRST, 7_000_000 + timestamp, arrival, &first)
                .expect("first");
            while let Some(chunk) = mixer.drain() {
                output.extend_from_slice(chunk);
            }
            mixer
                .push(SECOND, 90_000 + timestamp, arrival + 1_000, &second)
                .expect("second");
            while let Some(chunk) = mixer.drain() {
                output.extend_from_slice(chunk);
            }
        }
        output
    }

    #[test]
    fn the_watch_engages_on_a_source_that_comes_back_and_not_on_a_plain_ssrc_change() {
        let mut changed = InterleaveWatch::default();
        let heard: Vec<bool> = [1, 1, 1, 2, 2, 2, 2]
            .into_iter()
            .map(|ssrc| changed.observe(ssrc))
            .collect();
        assert!(heard.iter().all(|engaged| !engaged), "A A A B B B B");
        let mut interleaved = InterleaveWatch::default();
        let heard: Vec<bool> = [1, 2, 1, 2]
            .into_iter()
            .map(|ssrc| interleaved.observe(ssrc))
            .collect();
        assert_eq!(heard, [false, false, true, true]);
    }

    #[test]
    fn two_interleaved_sources_make_an_output_as_long_as_the_call() {
        // 100 frames of 20 ms from each source over 2 s: one frame behind at most.
        let output = run(100, 2000, 2000);
        let expected = 100 * FRAME;
        assert!(
            output.len() <= expected + FRAME && output.len() + 2 * FRAME >= expected,
            "{} samples for a {expected}-sample call (the sum of the sources would be {})",
            output.len(),
            2 * expected
        );
    }

    #[test]
    fn both_sources_are_audible_in_the_mix() {
        // Each source alone, then both: the mix is the sum (G.711 is lossy, so a tolerance).
        let first_only = run(50, 3000, 0);
        let second_only = run(50, 0, 3000);
        let both = run(50, 3000, 3000);
        let loud = |pcm: &[i16]| i32::from(pcm[pcm.len() / 2]).abs();
        assert!(loud(&first_only) > 2000, "first source audible");
        assert!(loud(&second_only) > 2000, "second source audible");
        let sum = loud(&first_only) + loud(&second_only);
        assert!(
            (loud(&both) - sum).abs() < 400,
            "mix {} is about the sum {sum}",
            loud(&both)
        );
    }

    #[test]
    fn a_source_that_talks_only_part_of_the_call_is_heard_at_its_time() {
        // The second source only sends from frame 50 on, so the first half of the mix is the first
        // source alone and the second half carries both.
        let mut mixer = SsrcMixer::new(spec()).expect("mixer");
        let (first, second) = (payload(3000), payload(-3000));
        let mut output = Vec::new();
        for index in 0..100usize {
            let arrival = index as u64 * 20_000;
            mixer
                .push(FIRST, (index * FRAME) as u32, arrival, &first)
                .expect("first");
            if index >= 50 {
                mixer
                    .push(SECOND, (index * FRAME) as u32, arrival + 500, &second)
                    .expect("second");
            }
            while let Some(chunk) = mixer.drain() {
                output.extend_from_slice(chunk);
            }
        }
        let early = i32::from(output[20 * FRAME]);
        let late = i32::from(output[80 * FRAME]);
        assert!(early > 2500, "first source alone early: {early}");
        assert!(late.abs() < 400, "the two cancel late: {late}");
    }

    #[test]
    fn a_silent_stretch_is_released_as_silence_so_the_length_is_the_calls() {
        let mut mixer = SsrcMixer::new(spec()).expect("mixer");
        let frame = payload(3000);
        let mut output = Vec::new();
        // 10 frames, then a one-second pause (the timestamp advances by the pause), then 10 more.
        for index in 0..10usize {
            mixer
                .push(FIRST, (index * FRAME) as u32, index as u64 * 20_000, &frame)
                .expect("push");
            while let Some(chunk) = mixer.drain() {
                output.extend_from_slice(chunk);
            }
        }
        let resume_ts = (10 * FRAME + RATE) as u32;
        let resume_at = 10 * 20_000 + 1_000_000;
        for index in 0..10usize {
            mixer
                .push(
                    FIRST,
                    resume_ts + (index * FRAME) as u32,
                    resume_at + index as u64 * 20_000,
                    &frame,
                )
                .expect("push");
            while let Some(chunk) = mixer.drain() {
                output.extend_from_slice(chunk);
            }
        }
        let call_samples = 20 * FRAME + RATE;
        assert!(
            output.len() + FRAME >= call_samples && output.len() <= call_samples + FRAME,
            "{} samples for a {call_samples}-sample call",
            output.len()
        );
        assert_eq!(output[10 * FRAME + RATE / 2], 0, "the pause is silence");
    }

    #[test]
    fn a_source_past_the_cap_is_ignored_and_counted() {
        let mut mixer = SsrcMixer::new(spec()).expect("mixer");
        let frame = payload(1000);
        for source in 0..MAX_RECEIVE_SOURCES as u32 {
            mixer.push(100 + source, 0, 0, &frame).expect("within cap");
        }
        assert_eq!(mixer.source_count(), MAX_RECEIVE_SOURCES);
        assert_eq!(mixer.push(999, 0, 100, &frame), Err(MixError::Ignored));
        assert_eq!(mixer.ignored_packets(), 1);
        assert_eq!(mixer.source_count(), MAX_RECEIVE_SOURCES);
    }

    #[test]
    fn a_quiet_source_expires_to_make_room() {
        let mut mixer = SsrcMixer::new(spec()).expect("mixer");
        let frame = payload(1000);
        mixer.push(100, 0, 0, &frame).expect("quiet one");
        for source in 1..MAX_RECEIVE_SOURCES as u32 {
            mixer
                .push(100 + source, 0, SOURCE_QUIET_MICROS + 1_000_000, &frame)
                .expect("live");
        }
        assert_eq!(mixer.source_count(), MAX_RECEIVE_SOURCES);
        mixer
            .push(999, 0, SOURCE_QUIET_MICROS + 2_000_000, &frame)
            .expect("the quiet source made room");
        assert_eq!(mixer.ignored_packets(), 0);
        assert_eq!(mixer.source_count(), MAX_RECEIVE_SOURCES);
    }

    #[test]
    fn an_empty_payload_adds_nothing_and_leaves_the_source_working() {
        let mut mixer = SsrcMixer::new(spec()).expect("mixer");
        let empty: [u8; 0] = [];
        // A zero-length G.711 payload decodes to nothing: not an error, not a sample.
        assert_eq!(mixer.push(FIRST, 0, 0, &empty), Ok(()));
        assert_eq!(mixer.push(FIRST, 160, 20_000, &payload(1000)), Ok(()));
    }

    #[test]
    fn the_front_leaves_an_ordinary_stream_alone() {
        let mut front = SourceMix::new(spec());
        for packet in 0..100u32 {
            assert!(!front.mixes(FIRST), "packet {packet}");
        }
        // A plain SSRC change, the old source never heard again.
        for packet in 0..100u32 {
            assert!(!front.mixes(SECOND), "packet {packet}");
        }
        assert!(front.mixer().is_none());
    }

    #[test]
    fn the_front_engages_on_the_third_packet_of_an_interleaved_stream() {
        let mut front = SourceMix::new(spec());
        assert!(!front.mixes(FIRST));
        assert!(!front.mixes(SECOND));
        assert!(front.mixes(FIRST), "A B A");
        assert!(front.mixes(SECOND));
        assert!(front.mixer().is_some());
    }

    #[test]
    fn a_source_resuming_after_a_long_silence_keeps_being_heard() {
        // DTX / VAD: 10 frames, 600 ms with nothing sent (the timestamp keeps running), then on.
        let mut mixer = SsrcMixer::new(spec()).expect("mixer");
        let frame = payload(3000);
        let mut output = Vec::new();
        let mut send = |mixer: &mut SsrcMixer, timestamp: u32, arrival: u64| {
            mixer.push(FIRST, timestamp, arrival, &frame).expect("push");
            while let Some(chunk) = mixer.drain() {
                output.extend_from_slice(chunk);
            }
        };
        for index in 0..10u32 {
            send(&mut mixer, index * FRAME as u32, u64::from(index) * 20_000);
        }
        let resume_timestamp = 10 * FRAME as u32 + (RATE as u32 * 6 / 10);
        for index in 0..30u32 {
            send(
                &mut mixer,
                resume_timestamp + index * FRAME as u32,
                800_000 + u64::from(index) * 20_000,
            );
        }
        let tail = &output[output.len() - 2 * RATE / 10..];
        let heard = tail.iter().map(|&s| i64::from(s).abs()).sum::<i64>() / tail.len() as i64;
        assert!(heard > 2_000, "the resumed source is audible, not {heard}");
    }

    #[test]
    fn the_watch_engages_when_a_source_returns_after_two_others() {
        let mut watch = InterleaveWatch::default();
        let heard: Vec<bool> = [1, 2, 3, 1, 2, 3]
            .into_iter()
            .map(|ssrc| watch.observe(ssrc))
            .collect();
        assert_eq!(heard, [false, false, false, true, true, true]);
        // A plain run through successive SSRCs never engages, however many.
        let mut changing = InterleaveWatch::default();
        assert!((1..=20u32).all(|ssrc| !changing.observe(ssrc)));
    }
}
