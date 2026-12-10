//! **Overlays**: another call's audio summed into a running [`TeeMixer`], and the owner's own audio
//! muted out of it for as long as that call is on.
//!
//! A tee or recording is fed by its own call's taps, which one media actor owns. A source added
//! while it runs ([`siphon_rtp_proto::Command::AddRecordingSource`]) is a *different* call, so its
//! frames come from another actor's thread. They cannot share the owner's rings (two writers on one
//! ring are laid end to end, not mixed) and must not contend the owner's lock on its hot path, so
//! each overlay has a queue of its own:
//!
//! * The overlay's sink resamples on its own thread into a pooled buffer and `try_send`s it on a
//!   bounded queue, dropping the newest frame when full: never blocking, never allocating in steady
//!   state (the [`super::super::multi_source::MultiSourceSink`] contract).
//! * The mixer drains every overlay queue whenever the owner pushes, and sums each overlay into its
//!   channel as it emits a frame, the owner and every overlay added wide and clamped once. With no
//!   overlay the owner's frames are byte for byte what they were.
//! * The owner sends nothing while it is on hold, and a recording that has no frames has no
//!   timeline. So once the owner has been quiet for [`OWNER_QUIET_FRAMES`] frame periods, the
//!   overlays drive the frames on a wall clock ([`OverlayClock`]): after queueing, a sink `try_lock`s
//!   the mixer, and if it wins it emits one frame for every frame period that elapsed since the last
//!   one, the owner's channels as silence. The clock is time, not overlay writes: a consult added
//!   on both directions writes twice per period and still emits once, and a source that goes quiet
//!   (DTX) between writes is silence for that long, not a gap cut out of the file. If the sink loses
//!   the lock, the owner is pushing and drains the queue itself. Nothing waits on the lock.
//! * A catch-up is bounded by the room in the frame channel ([`super::CHANNEL_DEPTH`] frames): a
//!   period in which no party of either call sends anything for longer than that, so nothing runs
//!   the mixer at all, is shortened to it.
//!
//! The quiet test is the owner not pushing for [`OWNER_QUIET_FRAMES`] periods, and every owner push
//! sets the clock to now. An owner that keeps pushing, but sparsely (heavy loss with no concealment,
//! a frame every 60 ms), therefore still paces the frames itself, and an overlay arriving faster than
//! those frames overflows its ring. That is the owner's own push-driven timeline, as it was before
//! overlays existed.
//!
//! While the owner talks, an overlay is placed in the owner's frame it arrives during; while the
//! owner is quiet, in the clock's frame. It primes on [`PRIME_FRAMES`] frames (so a source with a
//! longer ptime than the recording does not stutter), and a gap in it is silence, never a jump.
//!
//! Overlay sinks and mutes hold the mixer **weakly**: the owner's own sinks are what keep it, and the
//! recording it feeds, alive. An overlay never holds a recording open after its call has gone.

use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use siphon_rtp_dsp::resample::Resampler;

use super::{SampleRing, TeeChannel, TeeMixer, CHANNEL_DEPTH, RESAMPLE_SLACK_SAMPLES, RING_FRAMES};
use crate::bridge::audio::MAX_PTIME_MS;
use crate::fanout::MediaSink;

/// Frames an overlay queue holds between its sink and the mixer.
const OVERLAY_QUEUE: usize = 16;
/// Buffers an overlay sink keeps in its own pool, beyond what the queue returns.
const OVERLAY_POOL: usize = OVERLAY_QUEUE + 2;
/// Frames an overlay waits for before it is summed, and again after it ran dry.
pub(super) const PRIME_FRAMES: usize = 2;
/// Frame periods the owner can stay silent for before the overlays drive the frames.
pub(super) const OWNER_QUIET_FRAMES: u32 = (RING_FRAMES / 2) as u32;

/// The wall clock overlays drive a mixer's frames on while its owner is quiet.
pub(super) struct OverlayClock {
    /// When the owner last pushed a frame.
    owner_pushed_at: Instant,
    /// How far the emitted frames reach in wall time.
    written_to: Instant,
    /// One frame's duration; zero until the first overlay attaches.
    period: Duration,
}

impl OverlayClock {
    pub(super) fn new() -> Self {
        let now = Instant::now();
        Self {
            owner_pushed_at: now,
            written_to: now,
            period: Duration::ZERO,
        }
    }

    /// The owner pushed at `now`: it carries the frames up to here.
    pub(super) fn owner_pushed(&mut self, now: Instant) {
        self.owner_pushed_at = now;
        self.written_to = now;
    }

    /// The first overlay attached at `now`; one frame lasts `period`.
    fn start(&mut self, period: Duration, now: Instant) {
        self.period = period;
        self.owner_pushed(now);
    }

    /// Frames the overlays emit at `now`, at most `room`: none while the owner was heard within
    /// [`OWNER_QUIET_FRAMES`] periods, else one per whole period since the last frame. Time past
    /// `room` frames is dropped from the clock, not owed.
    fn due(&mut self, now: Instant, room: usize) -> usize {
        if self.period.is_zero() || now < self.owner_pushed_at + self.period * OWNER_QUIET_FRAMES {
            return 0;
        }
        let elapsed = now.saturating_duration_since(self.written_to).as_nanos();
        let lag = elapsed / self.period.as_nanos();
        let lag = u32::try_from(lag).unwrap_or(u32::MAX);
        self.written_to += self.period * lag;
        usize::try_from(lag).unwrap_or(usize::MAX).min(room)
    }
}

/// One overlay's state inside the mixer.
pub(super) struct Overlay {
    id: u64,
    /// Wire channel it is summed into (0 on a one-channel tee).
    channel: usize,
    ring: SampleRing,
    queue: flume::Receiver<Vec<i16>>,
    returned: flume::Sender<Vec<i16>>,
    /// Summed into frames; false while priming.
    playing: bool,
}

impl Overlay {
    /// Move whatever the sink queued into the ring.
    fn drain(&mut self, dropped: &mut u64) {
        while let Ok(buffer) = self.queue.try_recv() {
            *dropped += self.ring.push(&buffer) as u64;
            let _ = self.returned.try_send(buffer);
        }
    }

    fn prime(&mut self, frame_samples: usize) {
        if !self.playing && self.ring.len() >= frame_samples * PRIME_FRAMES {
            self.playing = true;
        }
    }
}

impl TeeMixer {
    fn add_overlay(
        &mut self,
        channel: TeeChannel,
        rate: u32,
    ) -> (u64, flume::Sender<Vec<i16>>, flume::Receiver<Vec<i16>>) {
        if self.overlays.is_empty() {
            let micros = self.frame_samples as u64 * 1_000_000 / u64::from(rate.max(1));
            self.overlay_clock
                .start(Duration::from_micros(micros.max(1)), Instant::now());
            let wire = self.frame_samples * usize::from(self.channels);
            if self.overlay_sum.len() < wire {
                self.overlay_sum.resize(wire, 0);
            }
        }
        let (queue_sender, queue) = flume::bounded(OVERLAY_QUEUE);
        let (returned, returned_receiver) = flume::bounded(OVERLAY_QUEUE);
        let id = self.next_overlay;
        self.next_overlay += 1;
        let channel = if self.channels == 2 {
            channel.index()
        } else {
            0
        };
        self.overlays.push(Overlay {
            id,
            channel,
            ring: SampleRing::new(self.frame_samples * RING_FRAMES),
            queue,
            returned,
            playing: false,
        });
        (id, queue_sender, returned_receiver)
    }

    fn remove_overlay(&mut self, id: u64) {
        self.overlays.retain(|overlay| overlay.id != id);
    }

    /// How many overlays are summed into this mixer.
    #[must_use]
    pub fn overlays(&self) -> usize {
        self.overlays.len()
    }

    /// Drain every overlay queue into its ring.
    pub(super) fn drain_overlays(&mut self) {
        let mut dropped = 0;
        for overlay in &mut self.overlays {
            overlay.drain(&mut dropped);
        }
        self.dropped += dropped;
    }

    /// An overlay sink queued a frame at `now` and won the lock: drain, and if the owner has been
    /// quiet for long enough, emit the frames the clock says are due.
    fn drive_from_overlay(&mut self, now: Instant) {
        self.drain_overlays();
        let room = CHANNEL_DEPTH.saturating_sub(self.out.len());
        for _ in 0..self.overlay_clock.due(now, room) {
            self.emit();
        }
    }

    /// Sum every playing overlay into the frame being assembled in `wire_scratch` (`samples` per
    /// channel), wide, and clamp once: the result does not depend on the order of the sources. An
    /// overlay short of a frame contributes what it has, then silence, and primes again.
    /// `owner_wide`: the owner's frame is already in `overlay_sum` (a mono mix of both legs, summed
    /// wide), so it is not read back from `wire_scratch`.
    pub(super) fn sum_overlays(&mut self, samples: usize, owner_wide: bool) {
        let channels = usize::from(self.channels);
        let wire = samples * channels;
        if !owner_wide {
            for (sum, &sample) in self.overlay_sum[..wire]
                .iter_mut()
                .zip(self.wire_scratch[..wire].iter())
            {
                *sum = i32::from(sample);
            }
        }
        for overlay in &mut self.overlays {
            overlay.prime(samples);
            if !overlay.playing {
                continue;
            }
            let available = overlay.ring.len().min(samples);
            self.overlay_scratch[..samples].fill(0);
            overlay
                .ring
                .read_into(&mut self.overlay_scratch[..available]);
            if available < samples {
                overlay.playing = false;
            }
            for (index, &sample) in self.overlay_scratch[..samples].iter().enumerate() {
                self.overlay_sum[index * channels + overlay.channel] += i32::from(sample);
            }
        }
        for (slot, &sum) in self.wire_scratch[..wire]
            .iter_mut()
            .zip(self.overlay_sum[..wire].iter())
        {
            *slot = i16::try_from(sum.clamp(i32::from(i16::MIN), i32::from(i16::MAX)))
                .unwrap_or_default();
        }
    }

    /// Whether `channel` (a wire channel index) is muted by a [`TeeMute`].
    pub(super) fn is_muted(&self, channel: usize) -> bool {
        self.muted[channel] > 0
    }
}

/// Sum another call's audio into `mixer`'s `channel` (its only channel on a one-channel tee). `rate`
/// is the mixer's sample rate; the sink resamples into it with `resampler` (`None` when the source
/// already runs at it) and is labelled `tag` for a tagged detach. `None` when the mixer has gone.
#[must_use]
pub fn overlay_sink(
    mixer: &Arc<Mutex<TeeMixer>>,
    channel: TeeChannel,
    rate: u32,
    resampler: Option<Resampler>,
    tag: impl Into<String>,
) -> Option<TeeOverlaySink> {
    let (id, queue, returned) = mixer.lock().ok()?.add_overlay(channel, rate);
    // One frame at the mixer's rate and the ptime ceiling, plus the polyphase remainder: a source
    // frame never outgrows the buffer it is copied into.
    let capacity = rate as usize / 1000 * MAX_PTIME_MS + RESAMPLE_SLACK_SAMPLES;
    let spare = (0..OVERLAY_POOL)
        .map(|_| Vec::with_capacity(capacity))
        .collect();
    let resampled = match resampler {
        Some(_) => Vec::with_capacity(capacity),
        None => Vec::new(),
    };
    Some(TeeOverlaySink {
        id,
        mixer: Arc::downgrade(mixer),
        tag: tag.into(),
        queue,
        returned,
        spare,
        resampler,
        resampled,
        dropped: 0,
    })
}

/// Another call's [`MediaSink`] into a [`TeeMixer`] it does not own. See the module docs.
pub struct TeeOverlaySink {
    id: u64,
    mixer: Weak<Mutex<TeeMixer>>,
    tag: String,
    queue: flume::Sender<Vec<i16>>,
    returned: flume::Receiver<Vec<i16>>,
    spare: Vec<Vec<i16>>,
    resampler: Option<Resampler>,
    resampled: Vec<i16>,
    dropped: u64,
}

impl TeeOverlaySink {
    /// Frames this sink dropped because its queue was full.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

impl TeeOverlaySink {
    /// [`MediaSink::write_pcm`] at `now`: the clock reading the overlay drives the mixer by.
    fn write_at(&mut self, pcm: &[i16], now: Instant) {
        let frame: &[i16] = match self.resampler.as_mut() {
            Some(resampler) => {
                self.resampled.clear();
                resampler.process(pcm, &mut self.resampled);
                &self.resampled
            }
            None => pcm,
        };
        if frame.is_empty() {
            return;
        }
        let Some(mut buffer) = self.spare.pop().or_else(|| self.returned.try_recv().ok()) else {
            self.dropped += 1;
            return;
        };
        buffer.clear();
        buffer.extend_from_slice(frame);
        if let Err(flume::TrySendError::Full(buffer) | flume::TrySendError::Disconnected(buffer)) =
            self.queue.try_send(buffer)
        {
            // The newest frame is the one dropped: what is queued is older and closer to being used.
            self.dropped += 1;
            if self.spare.len() < self.spare.capacity() {
                self.spare.push(buffer);
            }
            return;
        }
        // Never wait: a busy lock is the owner pushing, and the owner drains this queue itself.
        if let Some(mixer) = self.mixer.upgrade() {
            if let Ok(mut guard) = mixer.try_lock() {
                guard.drive_from_overlay(now);
            }
        }
    }
}

impl MediaSink for TeeOverlaySink {
    fn write_pcm(&mut self, pcm: &[i16]) {
        self.write_at(pcm, Instant::now());
    }

    fn frame_undecodable(&mut self) {
        self.dropped += 1;
    }

    fn tag(&self) -> Option<&str> {
        Some(&self.tag)
    }
}

impl Drop for TeeOverlaySink {
    fn drop(&mut self) {
        if let Some(mixer) = self.mixer.upgrade() {
            if let Ok(mut guard) = mixer.lock() {
                guard.remove_overlay(self.id);
            }
        }
    }
}

/// Record silence in place of `mixer`'s `channel` until the returned guard is dropped. The audio
/// still reaches the call; only the tee's frames change. `None` when the mixer has already gone.
#[must_use]
pub fn mute_channel(mixer: &Arc<Mutex<TeeMixer>>, channel: TeeChannel) -> Option<TeeMute> {
    let mut guard = mixer.lock().ok()?;
    let index = channel.index();
    guard.muted[index] = guard.muted[index].saturating_add(1);
    Some(TeeMute {
        mixer: Arc::downgrade(mixer),
        channel: index,
    })
}

/// A channel muted by [`mute_channel`]; unmuted when dropped.
pub struct TeeMute {
    mixer: Weak<Mutex<TeeMixer>>,
    channel: usize,
}

impl Drop for TeeMute {
    fn drop(&mut self) {
        if let Some(mixer) = self.mixer.upgrade() {
            if let Ok(mut guard) = mixer.lock() {
                guard.muted[self.channel] = guard.muted[self.channel].saturating_sub(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::l16_le_to_pcm;
    use crate::bridge::protocol::{Encoding, Endianness, MediaFormat};
    use crate::bridge::tee::{plan_ws_tee, WsTeeSink};

    fn format(channels: u8) -> MediaFormat {
        MediaFormat {
            encoding: Encoding::L16,
            sample_rate: 8000,
            channels,
            bit_depth: 16,
            endianness: Endianness::Little,
            ptime: 20,
        }
    }

    fn samples(bytes: &[u8]) -> Vec<i16> {
        let mut pcm = vec![0i16; bytes.len() / 2];
        let count = l16_le_to_pcm(bytes, &mut pcm);
        pcm.truncate(count);
        pcm
    }

    fn frames(plan: &crate::bridge::tee::WsTeePlan) -> Vec<Vec<i16>> {
        plan.frames
            .try_iter()
            .map(|frame| samples(&frame))
            .collect()
    }

    /// A single-leg stereo recording: the caller left, what the caller heard right.
    fn stereo() -> (crate::bridge::tee::WsTeePlan, WsTeeSink, WsTeeSink) {
        let plan = plan_ws_tee(format(2), true, false);
        let caller = WsTeeSink::new(TeeChannel::Caller, plan.mixer.clone(), "rec-1", None);
        let heard = WsTeeSink::new(TeeChannel::Callee, plan.mixer.clone(), "rec-1", None);
        (plan, caller, heard)
    }

    #[test]
    fn without_an_overlay_the_frames_are_what_they_were() {
        let (plan, mut caller, mut heard) = stereo();
        caller.write_pcm(&[100i16; 160]);
        heard.write_pcm(&[-200i16; 160]);
        let out = frames(&plan);
        assert_eq!(out.len(), 1);
        assert!(out[0].chunks(2).all(|pair| pair == [100, -200]));
    }

    #[test]
    fn an_overlay_is_summed_into_its_channel_only_once_primed() {
        let (plan, mut caller, mut heard) = stereo();
        let mut consult = overlay_sink(&plan.mixer, TeeChannel::Callee, 8000, None, "rec-1+c2")
            .expect("mixer is up");
        // Two frames prime it; the owner is talking, so the owner's frames carry it.
        consult.write_pcm(&[1000i16; 160]);
        consult.write_pcm(&[1000i16; 160]);
        for _ in 0..3 {
            caller.write_pcm(&[100i16; 160]);
            heard.write_pcm(&[-200i16; 160]);
        }
        let out = frames(&plan);
        assert_eq!(out.len(), 3);
        assert!(
            out[0].chunks(2).all(|pair| pair == [100, 800]),
            "{:?}",
            &out[0][..4]
        );
        assert!(out[1].chunks(2).all(|pair| pair == [100, 800]));
        // Ran dry: silence from it, never a repeat or a jump.
        assert!(out[2].chunks(2).all(|pair| pair == [100, -200]));
    }

    #[test]
    fn an_overlay_saturates_rather_than_wrapping() {
        let (plan, mut caller, mut heard) = stereo();
        let mut consult = overlay_sink(&plan.mixer, TeeChannel::Caller, 8000, None, "rec-1+c2")
            .expect("mixer is up");
        consult.write_pcm(&[30_000i16; 160]);
        consult.write_pcm(&[30_000i16; 160]);
        caller.write_pcm(&[10_000i16; 160]);
        heard.write_pcm(&[0i16; 160]);
        let out = frames(&plan);
        assert!(out[0].chunks(2).all(|pair| pair == [i16::MAX, 0]));
    }

    #[test]
    fn a_mono_recording_takes_an_overlay_into_its_one_channel_whatever_side_it_names() {
        let plan = plan_ws_tee(format(1), false, false);
        let mut caller = WsTeeSink::new(TeeChannel::Caller, plan.mixer.clone(), "rec-1", None);
        let mut consult = overlay_sink(&plan.mixer, TeeChannel::Callee, 8000, None, "rec-1+c2")
            .expect("mixer is up");
        consult.write_pcm(&[7i16; 160]);
        consult.write_pcm(&[7i16; 160]);
        caller.write_pcm(&[5i16; 160]);
        let out = frames(&plan);
        assert_eq!(out.len(), 1);
        assert!(out[0].iter().all(|&sample| sample == 12));
    }

    const PERIOD: Duration = Duration::from_millis(20);

    #[test]
    fn an_overlay_drives_the_frames_while_the_owner_is_quiet() {
        // The caller is on hold and nothing plays to it: the recording still has to run for as long
        // as the consult does, or the consult is lost and the timeline compressed.
        let (plan, _caller, _heard) = stereo();
        let mut consult = overlay_sink(&plan.mixer, TeeChannel::Callee, 8000, None, "rec-1+c2")
            .expect("mixer is up");
        let start = Instant::now();
        let mut out = Vec::new();
        for tick in 1..=40u32 {
            consult.write_at(&[500i16; 160], start + PERIOD * tick);
            out.extend(frames(&plan));
        }
        // One frame per elapsed period, give or take the one the clock started inside.
        assert!((39..=40).contains(&out.len()), "{} frames", out.len());
        // The caller's side is silence; the consult is in its channel once primed.
        assert!(out
            .iter()
            .all(|frame| frame.chunks(2).all(|pair| pair[0] == 0)));
        assert!(out[out.len() - 30..]
            .iter()
            .all(|frame| frame.chunks(2).all(|pair| pair == [0, 500])));
    }

    #[test]
    fn a_consult_on_both_channels_drives_one_frame_per_period_not_per_write() {
        // The warm-transfer case: one consult added on ingress and egress writes two frames each
        // period, one per direction, interleaved. The file must run at wall time, not twice it.
        let (plan, _caller, _heard) = stereo();
        let mut said = overlay_sink(&plan.mixer, TeeChannel::Callee, 8000, None, "rec-1+c2")
            .expect("mixer is up");
        let mut heard = overlay_sink(&plan.mixer, TeeChannel::Caller, 8000, None, "rec-1+c2")
            .expect("mixer is up");
        let start = Instant::now();
        let mut out = Vec::new();
        for tick in 1..=100u32 {
            let at = start + PERIOD * tick;
            said.write_at(&[300i16; 160], at);
            heard.write_at(&[-300i16; 160], at + Duration::from_millis(3));
            out.extend(frames(&plan));
        }
        assert!(
            (99..=100).contains(&out.len()),
            "{} frames for 100 periods",
            out.len()
        );
        // Both directions land, each in its own channel, in steady state.
        assert!(out[out.len() - 80..]
            .iter()
            .all(|frame| frame.chunks(2).all(|pair| pair == [-300, 300])));
    }

    #[test]
    fn a_source_that_stops_sending_is_silence_for_that_long_not_a_cut() {
        // DTX: the consult sends nothing for 200 ms, then resumes. Those 200 ms are in the file.
        let (plan, _caller, _heard) = stereo();
        let mut consult = overlay_sink(&plan.mixer, TeeChannel::Callee, 8000, None, "rec-1+c2")
            .expect("mixer is up");
        let start = Instant::now();
        let mut out = Vec::new();
        for tick in (1..=20u32).chain(31..=50) {
            consult.write_at(&[500i16; 160], start + PERIOD * tick);
            out.extend(frames(&plan));
        }
        assert!(
            (49..=50).contains(&out.len()),
            "{} frames for 50 periods",
            out.len()
        );
        let silent = out
            .iter()
            .filter(|frame| frame.iter().all(|&sample| sample == 0))
            .count();
        assert!(silent >= 10, "the gap is {silent} silent frames");
    }

    #[test]
    fn a_catch_up_is_bounded_by_the_frame_channel() {
        let (plan, _caller, _heard) = stereo();
        let mut consult = overlay_sink(&plan.mixer, TeeChannel::Callee, 8000, None, "rec-1+c2")
            .expect("mixer is up");
        consult.write_at(&[1i16; 160], Instant::now() + Duration::from_secs(60));
        let out = frames(&plan);
        assert_eq!(
            out.len(),
            CHANNEL_DEPTH,
            "one minute of silence is not a burst"
        );
        assert_eq!(plan.mixer.lock().expect("lock").dropped, 0);
    }

    #[test]
    fn a_mono_mix_of_both_legs_is_clamped_once_with_its_overlays() {
        let plan = plan_ws_tee(format(1), true, false);
        let mut caller = WsTeeSink::new(TeeChannel::Caller, plan.mixer.clone(), "rec-1", None);
        let mut heard = WsTeeSink::new(TeeChannel::Callee, plan.mixer.clone(), "rec-1", None);
        let mut consult = overlay_sink(&plan.mixer, TeeChannel::Caller, 8000, None, "rec-1+c2")
            .expect("mixer is up");
        consult.write_pcm(&[-30_000i16; 160]);
        consult.write_pcm(&[-30_000i16; 160]);
        caller.write_pcm(&[30_000i16; 160]);
        heard.write_pcm(&[30_000i16; 160]);
        let out = frames(&plan);
        assert!(
            out[0].iter().all(|&sample| sample == 30_000),
            "{:?}",
            &out[0][..2]
        );
    }

    #[test]
    fn overlays_and_the_owner_are_clamped_once_not_in_order() {
        // +30000 then -30000 sums to 0; clamping after the first add would leave a residue.
        let (plan, mut caller, mut heard) = stereo();
        let mut up = overlay_sink(&plan.mixer, TeeChannel::Caller, 8000, None, "rec-1+c2")
            .expect("mixer is up");
        let mut down = overlay_sink(&plan.mixer, TeeChannel::Caller, 8000, None, "rec-1+c3")
            .expect("mixer is up");
        for _ in 0..2 {
            up.write_pcm(&[30_000i16; 160]);
            down.write_pcm(&[-30_000i16; 160]);
        }
        caller.write_pcm(&[10_000i16; 160]);
        heard.write_pcm(&[0i16; 160]);
        let out = frames(&plan);
        assert!(
            out[0].chunks(2).all(|pair| pair == [10_000, 0]),
            "{:?}",
            &out[0][..2]
        );
    }

    #[test]
    fn an_overlay_never_drives_while_the_owner_is_talking() {
        let (plan, mut caller, mut heard) = stereo();
        let mut consult = overlay_sink(&plan.mixer, TeeChannel::Callee, 8000, None, "rec-1+c2")
            .expect("mixer is up");
        let mut emitted = 0;
        for _ in 0..40 {
            consult.write_pcm(&[500i16; 160]);
            caller.write_pcm(&[1i16; 160]);
            heard.write_pcm(&[2i16; 160]);
            emitted += frames(&plan).len();
        }
        // One frame per owner frame: the overlay adds audio, never time.
        assert_eq!(emitted, 40);
    }

    #[test]
    fn a_muted_channel_is_silence_in_the_frames_until_the_mute_goes() {
        let (plan, mut caller, mut heard) = stereo();
        let mute = mute_channel(&plan.mixer, TeeChannel::Callee).expect("mixer is up");
        caller.write_pcm(&[100i16; 160]);
        heard.write_pcm(&[-200i16; 160]);
        drop(mute);
        caller.write_pcm(&[100i16; 160]);
        heard.write_pcm(&[-200i16; 160]);
        let out = frames(&plan);
        assert_eq!(out.len(), 2);
        assert!(out[0].chunks(2).all(|pair| pair == [100, 0]));
        assert!(out[1].chunks(2).all(|pair| pair == [100, -200]));
    }

    #[test]
    fn a_dropped_overlay_leaves_the_mixer_and_a_gone_mixer_ignores_its_overlay() {
        let (plan, caller, heard) = stereo();
        let mut consult = overlay_sink(&plan.mixer, TeeChannel::Callee, 8000, None, "rec-1+c2")
            .expect("mixer is up");
        assert_eq!(plan.mixer.lock().expect("lock").overlays(), 1);
        let second = overlay_sink(&plan.mixer, TeeChannel::Caller, 8000, None, "rec-1+c3")
            .expect("mixer is up");
        drop(second);
        assert_eq!(plan.mixer.lock().expect("lock").overlays(), 1);

        // The overlay never keeps the recording alive: once the owner's sinks and the plan go, the
        // frame stream ends even though the overlay sink is still attached to its own call.
        let frames = plan.frames.clone();
        drop(caller);
        drop(heard);
        drop(plan);
        consult.write_pcm(&[1i16; 160]);
        assert!(frames.recv().is_err(), "the stream ended with its owner");
    }

    #[test]
    fn a_full_overlay_queue_drops_the_newest_frame_and_never_blocks() {
        let (plan, _caller, _heard) = stereo();
        let mut consult = overlay_sink(&plan.mixer, TeeChannel::Callee, 8000, None, "rec-1+c2")
            .expect("mixer is up");
        // Hold the lock as a pushing owner would: the overlay can only queue.
        let guard = plan.mixer.lock().expect("lock");
        for _ in 0..(OVERLAY_QUEUE + 5) {
            consult.write_pcm(&[1i16; 160]);
        }
        drop(guard);
        assert_eq!(consult.dropped(), 5);
    }
}
