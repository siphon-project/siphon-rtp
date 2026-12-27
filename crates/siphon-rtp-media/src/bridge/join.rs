//! The audio of a bot that **joins** a running two-party call (or whispers into it): the bot is a
//! third source summed into what a party hears, never a replacement for one.
//!
//! Two halves, one per side of the bot's playout queues ([`playout_mono`]):
//!
//! - [`JoinPlayoutWriter`] runs on the transport task. It takes one decoded mono frame at the wire
//!   rate and resamples it once per hearer into that hearer's egress rate, so the media actor never
//!   resamples the bot. A join has two hearers, a whisper has one.
//! - [`JoinBed`] runs on the media actor, one per hearer direction. Each tick it refills a small
//!   fixed ring from the queue and the direction's egress path adds the ring into the frame it is
//!   about to encode ([`JoinBed::mix_into`], a saturating sum).
//!
//! Late audio is worth less than current audio, so a full ring drops its oldest samples
//! ([`JoinBed::dropped_samples`]) rather than growing, and an empty bed leaves the party's frame untouched.
//! Every buffer is sized when the bed or writer is built: a steady-state tick allocates nothing.

use siphon_rtp_dsp::Resampler;

use super::split::{
    playout_chunk_samples, playout_mono, MonoPlayoutReader, MonoPlayoutWriter, PLAYOUT_CHUNKS,
};
use super::wire_rate::{validate_wire_sample_rate, wire_resampler, WireRateError};

/// Chunks (of [`super::split::PLAYOUT_CHUNK_MS`] each) a [`JoinBed`] keeps beyond the egress frame it
/// is built for: one for the chunk that arrives while a frame is being cut, one for a tick of
/// scheduling jitter.
const SLACK_CHUNKS: usize = 2;

/// Longest input frame, in milliseconds, a [`JoinPlayoutWriter`] resamples without growing its
/// scratch. A longer frame still works; it just allocates once.
const WRITER_SCRATCH_MS: usize = 120;

/// The media actor's end: a fixed ring of the bot's audio at one direction's egress rate.
pub struct JoinBed {
    reader: MonoPlayoutReader,
    egress_rate_hz: u32,
    ring: Box<[i16]>,
    /// Index of the oldest sample.
    head: usize,
    /// Samples held.
    len: usize,
    /// One queue chunk, popped here before it is copied into the ring.
    scratch: Box<[i16]>,
    dropped_samples: u64,
}

impl JoinBed {
    /// A bed for a direction whose egress runs at `egress_rate_hz`, fed by `reader` (a queue built
    /// at that same rate by [`JoinPlayoutWriter::new`]), sized for a frame of one chunk (20 ms).
    #[must_use]
    pub fn new(egress_rate_hz: u32, reader: MonoPlayoutReader) -> Self {
        Self::for_frame(egress_rate_hz, 0, reader)
    }

    /// A bed for a direction whose egress frame is `frame_samples` long (its ptime at the egress
    /// rate): the ring holds the whole frame plus two chunks of slack, so a frame can be cut
    /// while the next chunk arrives. Allocated once, here.
    #[must_use]
    pub fn for_frame(egress_rate_hz: u32, frame_samples: usize, reader: MonoPlayoutReader) -> Self {
        let chunk = playout_chunk_samples(egress_rate_hz).max(1);
        let frame_chunks = frame_samples.div_ceil(chunk).max(1);
        Self {
            reader,
            egress_rate_hz,
            ring: vec![0; chunk * (frame_chunks + SLACK_CHUNKS)].into_boxed_slice(),
            head: 0,
            len: 0,
            scratch: vec![0; chunk].into_boxed_slice(),
            dropped_samples: 0,
        }
    }

    /// Pull at most one queued chunk into the ring, dropping the oldest samples when it is full.
    /// Returns whether a chunk arrived. An empty queue counts as an underrun on the queue's stats,
    /// once per call, like any other tick-driven read.
    pub fn refill(&mut self) -> bool {
        if !self.reader.pop_into(&mut self.scratch) {
            return false;
        }
        let capacity = self.ring.len();
        let incoming = self.scratch.len();
        let overflow = (self.len + incoming).saturating_sub(capacity);
        if overflow > 0 {
            self.head = (self.head + overflow) % capacity;
            self.len -= overflow;
            self.dropped_samples += overflow as u64;
        }
        // The ring is a whole number of chunks and every write is one chunk, so the write position
        // is always on the chunk grid and a chunk never straddles the end of the ring (an
        // overflow moves the head, never the tail).
        let tail = (self.head + self.len) % capacity;
        self.ring[tail..tail + incoming].copy_from_slice(&self.scratch);
        self.len += incoming;
        true
    }

    /// Add the oldest `frame.len()` samples of the ring into `frame`, saturating at the `i16`
    /// limits, and consume them. A ring holding fewer samples mixes what it has and leaves the
    /// rest of the frame as it was. Returns whether any bot audio was mixed in.
    pub fn mix_into(&mut self, frame: &mut [i16]) -> bool {
        let count = frame.len().min(self.len);
        if count == 0 {
            return false;
        }
        let capacity = self.ring.len();
        let first = count.min(capacity - self.head);
        for (sample, bot) in frame[..first]
            .iter_mut()
            .zip(&self.ring[self.head..self.head + first])
        {
            *sample = sample.saturating_add(*bot);
        }
        for (sample, bot) in frame[first..count]
            .iter_mut()
            .zip(&self.ring[..count - first])
        {
            *sample = sample.saturating_add(*bot);
        }
        self.head = (self.head + count) % capacity;
        self.len -= count;
        true
    }

    /// The rate the ring is at, which the direction it is installed on must encode at.
    #[must_use]
    pub fn egress_rate_hz(&self) -> u32 {
        self.egress_rate_hz
    }

    /// Whether the ring can serve an egress frame of `frame_samples`: it holds the frame and the
    /// slack. A bed that cannot is refused at attach rather than played wrongly.
    #[must_use]
    pub fn serves_frame(&self, frame_samples: usize) -> bool {
        let chunk = playout_chunk_samples(self.egress_rate_hz).max(1);
        self.ring.len() >= frame_samples + SLACK_CHUNKS * chunk
    }

    /// Whether the bot's transport has dropped its end of the queue: nobody will ever send more, so
    /// the bed is dead weight and the direction should be a plain relay again.
    #[must_use]
    pub fn writer_gone(&self) -> bool {
        self.reader.writer_gone()
    }

    /// Whether the ring holds any audio, so a bot-only frame is worth sending.
    #[must_use]
    pub fn has_audio(&self) -> bool {
        self.len > 0
    }

    /// The ring's size in samples.
    #[must_use]
    pub fn capacity_samples(&self) -> usize {
        self.ring.len()
    }

    /// Samples dropped (oldest first) because the ring was full: the bot ran ahead of the call.
    #[must_use]
    pub fn dropped_samples(&self) -> u64 {
        self.dropped_samples
    }

    /// Samples held. A bot-only frame (one sent when no party frame is going out) is only worth
    /// emitting once this reaches the egress frame length, so a 40 ms ptime leg with one 20 ms
    /// chunk buffered sends nothing rather than a half-silent frame.
    #[must_use]
    pub fn buffered_samples(&self) -> usize {
        self.len
    }

    /// Drop what the ring holds (not what is still queued behind it) and count it as dropped: the
    /// tail of a bot's speech too short for a frame, which would otherwise sit there and be mixed
    /// into the party's speech whenever the next frame came.
    pub fn discard_buffered(&mut self) {
        self.dropped_samples += self.len as u64;
        self.head = 0;
        self.len = 0;
    }

    /// Drop everything held and queued, so a bot that is gone does not play on.
    pub fn clear(&mut self) {
        self.reader.flush();
        self.head = 0;
        self.len = 0;
    }

    /// The queue's counters (underruns, overruns).
    #[must_use]
    pub fn reader(&self) -> &MonoPlayoutReader {
        &self.reader
    }
}

/// One hearer's queue and the conversion into its rate.
struct Hearer {
    writer: MonoPlayoutWriter,
    resampler: Option<Resampler>,
    scratch: Vec<i16>,
}

impl Hearer {
    fn new(
        wire_rate_hz: u32,
        hearer_rate_hz: u32,
    ) -> Result<(Self, MonoPlayoutReader), WireRateError> {
        validate_wire_sample_rate(hearer_rate_hz)?;
        let resampler = wire_resampler(wire_rate_hz, hearer_rate_hz)?;
        let (writer, reader) = playout_mono(hearer_rate_hz, PLAYOUT_CHUNKS);
        let scratch = Vec::with_capacity(hearer_rate_hz as usize / 1000 * WRITER_SCRATCH_MS);
        Ok((
            Self {
                writer,
                resampler,
                scratch,
            },
            reader,
        ))
    }

    fn push(&mut self, pcm: &[i16]) {
        if self.writer.reader_gone() {
            return;
        }
        if self.writer.is_muted() {
            // No bed mixes this hearer in: converting the audio would only queue it to be played
            // late on resume.
            self.writer.push_pcm(&[]);
            return;
        }
        match self.resampler.as_mut() {
            None => self.writer.push_pcm(pcm),
            Some(resampler) => {
                self.scratch.clear();
                resampler.process(pcm, &mut self.scratch);
                self.writer.push_pcm(&self.scratch);
            }
        }
    }
}

/// The transport task's end: one decoded mono frame in at the wire rate, one resampled copy queued
/// per hearer.
pub struct JoinPlayoutWriter {
    first: Hearer,
    second: Option<Hearer>,
    /// The most input one frame may carry before it is resampled: a second of the wire rate, the
    /// length of the queue it feeds, so a bot that floods cannot make the transport resample audio
    /// that would only be dropped.
    max_frame_samples: usize,
}

impl JoinPlayoutWriter {
    /// A writer for a bot streaming at `wire_rate_hz` to one hearer (a whisper) or two (a join),
    /// each at its own egress rate. Returns the writer and one reader per hearer, in the order the
    /// rates were given, each to be handed to that direction's [`JoinBed::new`].
    ///
    /// # Errors
    ///
    /// A rate [`validate_wire_sample_rate`] refuses, or one with no resampler.
    pub fn new(
        wire_rate_hz: u32,
        first_hearer_rate_hz: u32,
        second_hearer_rate_hz: Option<u32>,
    ) -> Result<(Self, MonoPlayoutReader, Option<MonoPlayoutReader>), WireRateError> {
        validate_wire_sample_rate(wire_rate_hz)?;
        let (first, first_reader) = Hearer::new(wire_rate_hz, first_hearer_rate_hz)?;
        let (second, second_reader) = match second_hearer_rate_hz {
            Some(rate) => {
                let (hearer, reader) = Hearer::new(wire_rate_hz, rate)?;
                (Some(hearer), Some(reader))
            }
            None => (None, None),
        };
        Ok((
            Self {
                first,
                second,
                max_frame_samples: wire_rate_hz as usize,
            },
            first_reader,
            second_reader,
        ))
    }

    /// Queue one decoded mono frame (L16 at the wire rate) for every hearer.
    ///
    /// Only the last second of a frame is kept, **before** it is resampled: the queue is a second
    /// long, so anything earlier would be dropped after the work of converting it.
    pub fn push_frame(&mut self, pcm: &[i16]) {
        let pcm = &pcm[pcm.len().saturating_sub(self.max_frame_samples)..];
        self.first.push(pcm);
        if let Some(second) = self.second.as_mut() {
            second.push(pcm);
        }
    }

    /// Drop everything queued, for a `clear` from the bot.
    pub fn flush(&mut self) {
        self.first.writer.flush();
        if let Some(second) = self.second.as_mut() {
            second.writer.flush();
        }
    }

    /// Whether every hearer's reader is gone: nobody plays the bot any more.
    #[must_use]
    pub fn hearers_gone(&self) -> bool {
        self.first.writer.reader_gone()
            && self
                .second
                .as_ref()
                .is_none_or(|hearer| hearer.writer.reader_gone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::split::{playout_chunk_samples, PLAYOUT_CHUNKS};

    /// One 20 ms chunk of a constant at `rate`.
    fn chunk(rate: u32, value: i16) -> Vec<i16> {
        vec![value; playout_chunk_samples(rate)]
    }

    fn bed_with_writer(rate: u32) -> (JoinPlayoutWriter, JoinBed) {
        let (writer, reader, _) =
            JoinPlayoutWriter::new(rate, rate, None).expect("a serviceable rate");
        (writer, JoinBed::new(rate, reader))
    }

    #[test]
    fn discarding_the_buffered_tail_counts_it_as_dropped() {
        let (mut writer, mut bed) = bed_with_writer(8_000);
        writer.push_frame(&chunk(8_000, 7));
        assert!(bed.refill());
        assert_eq!(bed.buffered_samples(), 160);
        bed.discard_buffered();
        assert_eq!(bed.buffered_samples(), 0);
        assert_eq!(bed.dropped_samples(), 160);
        assert!(!bed.has_audio());
    }

    #[test]
    fn the_bed_notices_when_the_writer_is_dropped() {
        let (mut writer, mut bed) = bed_with_writer(8_000);
        assert!(!bed.writer_gone());
        writer.push_frame(&chunk(8_000, 7));
        drop(writer);
        assert!(bed.writer_gone());
        // What was already queued can still be read; the owner decides whether to play it.
        assert!(bed.refill());
        assert_eq!(bed.egress_rate_hz(), 8_000);
    }

    #[test]
    fn a_bed_is_sized_for_the_frame_it_serves() {
        let chunk = playout_chunk_samples(8_000);
        for (frame_ms, chunks) in [
            (10usize, 3usize),
            (20, 3),
            (30, 4),
            (40, 4),
            (60, 5),
            (120, 8),
        ] {
            let frame = 8 * frame_ms;
            let (_writer, reader, _) = JoinPlayoutWriter::new(8_000, 8_000, None).expect("rate");
            let bed = JoinBed::for_frame(8_000, frame, reader);
            assert_eq!(bed.capacity_samples(), chunks * chunk, "{frame_ms} ms");
            assert!(bed.serves_frame(frame), "{frame_ms} ms");
            assert!(!bed.serves_frame(frame + chunk + 1), "{frame_ms} ms");
        }
        // The plain constructor is for the 20 ms chunk: a longer frame is not served.
        let (_writer, reader, _) = JoinPlayoutWriter::new(8_000, 8_000, None).expect("rate");
        let plain = JoinBed::new(8_000, reader);
        assert!(plain.serves_frame(chunk));
        assert!(!plain.serves_frame(2 * chunk));
    }

    #[test]
    fn an_empty_bed_leaves_the_frame_untouched_and_reports_no_audio() {
        let (_writer, mut bed) = bed_with_writer(8_000);
        assert!(!bed.refill());
        let mut frame = chunk(8_000, 1_234);
        assert!(!bed.mix_into(&mut frame));
        assert!(frame.iter().all(|&sample| sample == 1_234));
        assert!(!bed.has_audio());
    }

    #[test]
    fn the_bed_adds_into_the_frame() {
        let (mut writer, mut bed) = bed_with_writer(8_000);
        writer.push_frame(&chunk(8_000, 100));
        assert!(bed.refill());
        let mut frame = chunk(8_000, -30);
        assert!(bed.mix_into(&mut frame));
        assert!(frame.iter().all(|&sample| sample == 70));
        // Consumed: the next tick has nothing from the bot.
        let mut next = chunk(8_000, 5);
        assert!(!bed.mix_into(&mut next));
        assert!(next.iter().all(|&sample| sample == 5));
    }

    #[test]
    fn the_sum_saturates_instead_of_wrapping() {
        let (mut writer, mut bed) = bed_with_writer(8_000);
        writer.push_frame(&chunk(8_000, 30_000));
        writer.push_frame(&chunk(8_000, -30_000));
        assert!(bed.refill());
        assert!(bed.refill());
        let mut loud = chunk(8_000, 20_000);
        assert!(bed.mix_into(&mut loud));
        assert!(loud.iter().all(|&sample| sample == i16::MAX));
        let mut quiet = chunk(8_000, -20_000);
        assert!(bed.mix_into(&mut quiet));
        assert!(quiet.iter().all(|&sample| sample == i16::MIN));
    }

    #[test]
    fn a_full_ring_drops_the_oldest_audio() {
        let (mut writer, mut bed) = bed_with_writer(8_000);
        let capacity_chunks = bed.capacity_samples() / playout_chunk_samples(8_000);
        assert_eq!(capacity_chunks, 3, "three ptimes of audio");
        // Five distinct chunks into a ring of three: 1 and 2 are the oldest and go.
        for value in 1..=5i16 {
            writer.push_frame(&chunk(8_000, value));
            assert!(bed.refill());
        }
        assert_eq!(bed.dropped_samples(), 2 * 160);
        for expected in 3..=5i16 {
            let mut frame = chunk(8_000, 0);
            assert!(bed.mix_into(&mut frame));
            assert!(frame.iter().all(|&sample| sample == expected), "{expected}");
        }
        assert!(!bed.has_audio());
    }

    #[test]
    fn a_frame_longer_than_a_chunk_takes_several_chunks() {
        // 40 ms ptime: two 20 ms chunks fill one egress frame.
        let (mut writer, mut bed) = bed_with_writer(16_000);
        writer.push_frame(&chunk(16_000, 10));
        writer.push_frame(&chunk(16_000, 20));
        assert!(bed.refill());
        assert!(bed.refill());
        let mut frame = vec![0i16; 640];
        assert!(bed.mix_into(&mut frame));
        assert!(frame[..320].iter().all(|&sample| sample == 10));
        assert!(frame[320..].iter().all(|&sample| sample == 20));
    }

    #[test]
    fn a_short_ring_mixes_what_it_has_and_leaves_the_rest() {
        let (mut writer, mut bed) = bed_with_writer(8_000);
        writer.push_frame(&chunk(8_000, 7));
        assert!(bed.refill());
        let mut frame = vec![1i16; 320];
        assert!(bed.mix_into(&mut frame));
        assert!(frame[..160].iter().all(|&sample| sample == 8));
        assert!(frame[160..].iter().all(|&sample| sample == 1));
    }

    #[test]
    fn the_writer_fans_one_frame_to_two_hearers_at_their_own_rates() {
        // A 16 kHz bot into an 8 kHz offerer and a 48 kHz answerer.
        let (mut writer, first, second) =
            JoinPlayoutWriter::new(16_000, 8_000, Some(48_000)).expect("rates");
        let second = second.expect("two hearers have two queues");
        writer.push_frame(&chunk(16_000, 1_000));
        let mut at_8k = vec![0i16; 160];
        let mut at_48k = vec![0i16; 960];
        assert!(first.pop_into(&mut at_8k));
        assert!(second.pop_into(&mut at_48k));
        // A constant in, a constant out once the filter has settled (past its group delay).
        assert!(at_8k[80..]
            .iter()
            .all(|&sample| (sample - 1_000).abs() < 100));
        assert!(at_48k[480..]
            .iter()
            .all(|&sample| (sample - 1_000).abs() < 100));
    }

    #[test]
    fn a_whisper_writer_has_one_queue() {
        let (mut writer, first, second) =
            JoinPlayoutWriter::new(16_000, 8_000, None).expect("rates");
        assert!(second.is_none());
        writer.push_frame(&chunk(16_000, 500));
        assert_eq!(first.queued(), 1);
    }

    #[test]
    fn equal_rates_pass_the_frame_through_unchanged() {
        let (mut writer, first, _) = JoinPlayoutWriter::new(8_000, 8_000, None).expect("rates");
        let samples: Vec<i16> = (0..160).map(|n| n * 3).collect();
        writer.push_frame(&samples);
        let mut out = vec![0i16; 160];
        assert!(first.pop_into(&mut out));
        assert_eq!(out, samples);
    }

    #[test]
    fn an_unserviceable_rate_is_refused() {
        assert!(JoinPlayoutWriter::new(0, 8_000, None).is_err());
        assert!(JoinPlayoutWriter::new(16_000, 12_345, None).is_err());
        assert!(JoinPlayoutWriter::new(16_000, 8_000, Some(96_000)).is_err());
    }

    #[test]
    fn the_writer_notices_when_every_hearer_is_gone() {
        let (writer, first, second) =
            JoinPlayoutWriter::new(8_000, 8_000, Some(8_000)).expect("rates");
        assert!(!writer.hearers_gone());
        drop(first);
        assert!(!writer.hearers_gone());
        drop(second);
        assert!(writer.hearers_gone());
    }

    #[test]
    fn a_frame_longer_than_the_queue_is_clamped_before_it_is_resampled() {
        // Five seconds in one frame at 16 kHz, heard at 8 kHz: only the last second is converted and
        // queued, so nothing overruns.
        let (mut writer, first, _) = JoinPlayoutWriter::new(16_000, 8_000, None).expect("rates");
        let frame: Vec<i16> = (0..80_000).map(|index| (index % 1000) as i16).collect();
        writer.push_frame(&frame);
        assert_eq!(
            first.stats().overruns(),
            0,
            "nothing was dropped after converting"
        );
        assert_eq!(first.queued(), PLAYOUT_CHUNKS);
    }

    #[test]
    fn the_queue_bound_is_a_second_of_audio() {
        let (mut writer, first, _) = JoinPlayoutWriter::new(8_000, 8_000, None).expect("rates");
        for _ in 0..PLAYOUT_CHUNKS + 5 {
            writer.push_frame(&chunk(8_000, 1));
        }
        assert_eq!(first.queued(), PLAYOUT_CHUNKS);
        assert_eq!(first.stats().overruns(), 5);
    }

    #[test]
    fn edge_rates_build_and_mix() {
        for rate in [8_000u32, 16_000, 48_000] {
            let (mut writer, mut bed) = bed_with_writer(rate);
            writer.push_frame(&chunk(rate, 9));
            assert!(bed.refill(), "{rate}");
            let mut frame = chunk(rate, 1);
            assert!(bed.mix_into(&mut frame), "{rate}");
            assert!(frame.iter().all(|&sample| sample == 10), "{rate}");
        }
    }

    #[test]
    fn a_half_buffered_frame_is_visible_to_the_caller() {
        // 40 ms ptime at 16 kHz is 640 samples; one 20 ms chunk is 320 of them.
        let (mut writer, mut bed) = bed_with_writer(16_000);
        writer.push_frame(&chunk(16_000, 10));
        assert!(bed.refill());
        assert_eq!(bed.buffered_samples(), 320);
        assert!(bed.buffered_samples() < 640, "no full egress frame yet");
        writer.push_frame(&chunk(16_000, 20));
        assert!(bed.refill());
        assert_eq!(bed.buffered_samples(), 640);
        let mut frame = vec![0i16; 640];
        assert!(bed.mix_into(&mut frame));
        assert_eq!(bed.buffered_samples(), 0);
    }

    /// `ticks` frames of `frame_len` samples of a rising ramp through the writer, bed and mix; every
    /// mixed frame must continue the ramp where the last one ended, whatever the ring does.
    fn assert_ramp_continuity(rate: u32, frame_len: usize, ticks: usize) {
        let (mut writer, mut bed) = bed_with_writer(rate);
        let mut next: i16 = 1;
        let mut expected: i16 = 1;
        for tick in 0..ticks {
            let ramp: Vec<i16> = (0..frame_len)
                .map(|_| {
                    let value = next;
                    next += 1;
                    value
                })
                .collect();
            writer.push_frame(&ramp);
            while bed.refill() {}
            if bed.buffered_samples() < frame_len {
                continue;
            }
            let mut frame = vec![0i16; frame_len];
            assert!(bed.mix_into(&mut frame), "tick {tick}");
            for (index, sample) in frame.iter().enumerate() {
                assert_eq!(*sample, expected, "tick {tick} sample {index}");
                expected += 1;
            }
        }
        assert!(
            expected > 1 + (frame_len * ticks / 2) as i16,
            "the loop mixed"
        );
        assert_eq!(bed.dropped_samples(), 0);
    }

    #[test]
    fn a_ramp_stays_continuous_across_the_ring_wrap_with_240_sample_frames() {
        // 240 samples never divide the 480-sample ring into whole chunks of 160, so both the
        // refill write and the mix read straddle the ring end.
        assert_ramp_continuity(8_000, 240, 12);
    }

    #[test]
    fn a_ramp_stays_continuous_across_the_ring_wrap_at_a_40_ms_ptime() {
        // 640-sample frames in a 960-sample ring: the read crosses the end every other tick.
        assert_ramp_continuity(16_000, 640, 10);
    }

    #[test]
    fn a_hearer_whose_reader_is_gone_is_not_resampled() {
        let (mut writer, first, second) =
            JoinPlayoutWriter::new(16_000, 8_000, Some(48_000)).expect("rates");
        drop(second);
        writer.push_frame(&chunk(16_000, 100));
        let gone = writer.second.as_ref().expect("two hearers");
        assert!(
            gone.scratch.is_empty(),
            "nothing was resampled for the gone hearer"
        );
        assert_eq!(first.queued(), 1, "the live hearer still gets its audio");
        assert!(!writer.hearers_gone());
    }
}
