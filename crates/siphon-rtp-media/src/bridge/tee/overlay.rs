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
//!   channel (saturating) as it emits a frame. With no overlay the owner's frames are byte for byte
//!   what they were.
//! * The owner sends nothing while it is on hold, and a recording that has no frames has no
//!   timeline. So once the owner has been quiet for [`OWNER_QUIET_FRAMES`] of overlay audio, the
//!   overlay drives the frames itself: after queueing it `try_lock`s the mixer, and if it wins it
//!   emits what it completed, the owner's channels as silence. If it loses, the owner is pushing and
//!   drains the queue itself. Nothing waits on the lock.
//!
//! An overlay is placed by when its audio arrives. It primes on [`PRIME_FRAMES`] frames (so a source
//! with a longer ptime than the recording does not stutter), and a gap in it is silence, never a
//! jump in the recording's timeline.
//!
//! Overlay sinks and mutes hold the mixer **weakly**: the owner's own sinks are what keep it, and the
//! recording it feeds, alive. An overlay never holds a recording open after its call has gone.

use std::sync::{Arc, Mutex, Weak};

use siphon_rtp_dsp::resample::Resampler;

use super::{SampleRing, TeeChannel, TeeMixer, RESAMPLE_SLACK_SAMPLES, RING_FRAMES};
use crate::bridge::audio::MAX_PTIME_MS;
use crate::fanout::MediaSink;

/// Frames an overlay queue holds between its sink and the mixer.
const OVERLAY_QUEUE: usize = 16;
/// Buffers an overlay sink keeps in its own pool, beyond what the queue returns.
const OVERLAY_POOL: usize = OVERLAY_QUEUE + 2;
/// Frames an overlay waits for before it is summed, and again after it ran dry.
pub(super) const PRIME_FRAMES: usize = 2;
/// Frames of overlay audio the owner can stay silent for before the overlay drives the frames.
pub(super) const OWNER_QUIET_FRAMES: usize = RING_FRAMES / 2;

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
    /// Move whatever the sink queued into the ring. Returns the samples that arrived.
    fn drain(&mut self, dropped: &mut u64) -> usize {
        let mut arrived = 0;
        while let Ok(buffer) = self.queue.try_recv() {
            arrived += buffer.len();
            *dropped += self.ring.push(&buffer) as u64;
            let _ = self.returned.try_send(buffer);
        }
        arrived
    }

    fn prime(&mut self, frame_samples: usize) {
        if !self.playing && self.ring.len() >= frame_samples * PRIME_FRAMES {
            self.playing = true;
        }
    }

    fn has_frame(&self, frame_samples: usize) -> bool {
        self.playing && self.ring.len() >= frame_samples
    }
}

impl TeeMixer {
    fn add_overlay(
        &mut self,
        channel: TeeChannel,
    ) -> (u64, flume::Sender<Vec<i16>>, flume::Receiver<Vec<i16>>) {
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

    /// Drain every overlay queue into its ring and count the overlay audio that arrived as time the
    /// owner was quiet. The owner's own push resets that count.
    pub(super) fn drain_overlays(&mut self) {
        let mut arrived = 0;
        let mut dropped = 0;
        for overlay in &mut self.overlays {
            arrived = arrived.max(overlay.drain(&mut dropped));
        }
        self.dropped += dropped;
        if self.frame_samples > 0 {
            self.owner_quiet_samples = self.owner_quiet_samples.saturating_add(arrived);
        }
    }

    /// An overlay sink queued a frame and won the lock: drain, and if the owner has been quiet for
    /// long enough, emit every frame an overlay completed.
    fn drive_from_overlay(&mut self) {
        self.drain_overlays();
        if self.owner_quiet_samples < self.frame_samples * OWNER_QUIET_FRAMES {
            return;
        }
        let samples = self.frame_samples;
        loop {
            for overlay in &mut self.overlays {
                overlay.prime(samples);
            }
            if !self
                .overlays
                .iter()
                .any(|overlay| overlay.has_frame(samples))
            {
                break;
            }
            self.emit();
        }
    }

    /// Sum every playing overlay into the frame being assembled in `wire_scratch` (`samples` per
    /// channel). An overlay short of a frame contributes what it has, then silence, and primes again.
    pub(super) fn sum_overlays(&mut self, samples: usize) {
        let channels = usize::from(self.channels);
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
                let slot = &mut self.wire_scratch[index * channels + overlay.channel];
                *slot = slot.saturating_add(sample);
            }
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
    let (id, queue, returned) = mixer.lock().ok()?.add_overlay(channel);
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

impl MediaSink for TeeOverlaySink {
    fn write_pcm(&mut self, pcm: &[i16]) {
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
                guard.drive_from_overlay();
            }
        }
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

    #[test]
    fn an_overlay_drives_the_frames_while_the_owner_is_quiet() {
        // The caller is on hold and nothing plays to it: the recording still has to run for as long
        // as the consult does, or the consult is lost and the timeline compressed.
        let (plan, _caller, _heard) = stereo();
        let mut consult = overlay_sink(&plan.mixer, TeeChannel::Callee, 8000, None, "rec-1+c2")
            .expect("mixer is up");
        for _ in 0..(OWNER_QUIET_FRAMES + 10) {
            consult.write_pcm(&[500i16; 160]);
        }
        let out = frames(&plan);
        assert!(out.len() >= 10, "the consult drove {} frames", out.len());
        for frame in &out {
            assert!(frame.chunks(2).all(|pair| pair == [0, 500]));
        }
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
