//! A decoded recording being stood up on a call a takeover may mark meanwhile.
//!
//! The recording writes a pending record before it looks at the call's mark, and a takeover marks
//! the call before it reads the pending records and the registered recordings: each side writes
//! before it reads, so at least one sees the other, and the bot is on the channel it replaces from
//! the recording's first frame (the tee's handshake, `start_ws_tee`).

use std::sync::Arc;

use siphon_rtp_datapath::Datapath;
use siphon_rtp_media::bridge::tee::TeeChannel;

use super::super::tee::TeeMixerHandle;
use super::super::{Engine, PromotionReason};
use super::TapSource;

/// A decoded recording that is about to tap a call: enough for a takeover that marks the call
/// meanwhile to put the bot on the channel it replaces.
pub(in crate::engine) struct PendingRecording {
    pub(in crate::engine) recording_id: String,
    pub(in crate::engine) layout: Vec<(TapSource, TeeChannel)>,
    pub(in crate::engine) mixer: TeeMixerHandle,
    pub(in crate::engine) rate: u32,
}

/// Removes a [`PendingRecording`] when the stand-up ends, however it ends.
pub(in crate::engine) struct PendingRecordingGuard {
    pending: Arc<dashmap::DashMap<String, Vec<PendingRecording>>>,
    call_id: String,
    recording_id: String,
}

impl Drop for PendingRecordingGuard {
    fn drop(&mut self) {
        if let Some(mut recordings) = self.pending.get_mut(&self.call_id) {
            recordings.retain(|pending| pending.recording_id != self.recording_id);
        }
        self.pending
            .remove_if(&self.call_id, |_, recordings| recordings.is_empty());
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Record a recording that is about to tap `call_id`, synchronously.
    pub(in crate::engine) fn register_pending_recording(
        &self,
        call_id: &str,
        recording_id: &str,
        layout: &[(TapSource, TeeChannel)],
        mixer: &TeeMixerHandle,
        rate: u32,
    ) -> PendingRecordingGuard {
        self.pending_recordings
            .entry(call_id.to_string())
            .or_default()
            .push(PendingRecording {
                recording_id: recording_id.to_string(),
                layout: layout.to_vec(),
                mixer: mixer.clone(),
                rate,
            });
        PendingRecordingGuard {
            pending: self.pending_recordings.clone(),
            call_id: call_id.to_string(),
            recording_id: recording_id.to_string(),
        }
    }

    /// Whether a recording is still being stood up on `call_id` or is registered.
    ///
    /// The pending records are read **first**: a recording moves from pending to registered, so the
    /// other order can see it in neither (registered after the first read, pending gone before the
    /// second). Seen in both is harmless.
    pub(in crate::engine) fn recording_is_pending_or_registered(
        &self,
        call_id: &str,
        recording_id: &str,
    ) -> bool {
        let pending = self
            .pending_recordings
            .get(call_id)
            .is_some_and(|recordings| {
                recordings
                    .iter()
                    .any(|pending| pending.recording_id == recording_id)
            });
        #[cfg(test)]
        self.between_recording_reads_run();
        pending || self.recordings.contains_key(recording_id)
    }

    /// Test hook: run the hook set between the two reads of a recording's state, once.
    #[cfg(test)]
    fn between_recording_reads_run(&self) {
        let hook = self
            .takeover_hooks
            .between_recording_reads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(hook) = hook {
            hook(&self.recordings);
        }
    }

    /// A takeover that read the pending record put the bot on this recording's view before it was
    /// registered: the egress tap it added is the recording's to remove on a stop.
    pub(super) fn adopt_takeover_egress_leg(&self, call_id: &str, recording_id: &str) {
        // The same for a bot joined to the call (takeover/join/view.rs).
        self.adopt_join_egress_leg(call_id, recording_id);
        if !self.media.takeover_view_has_tag(call_id, recording_id) {
            return;
        }
        if let (Some(taken_is_offerer), Some(mut recording)) = (
            self.media.takeover_is_of_offerer(call_id),
            self.recordings.get_mut(recording_id),
        ) {
            if !recording.egress_legs.contains(&taken_is_offerer) {
                recording.egress_legs.push(taken_is_offerer);
            }
        }
    }

    /// Release the decoded-recording hold a failed stand-up took, unless another recording on the call
    /// still taps it: the hold is one reason per call, so releasing it would demote the call under
    /// that recording (the stop path asks the same question).
    pub(super) async fn release_audio_recording_hold_unless_shared(&self, call_id: &str) {
        let another_still_taps = self.recordings.iter().any(|entry| {
            let other = entry.value();
            other.taps_call(call_id) && other.room.is_none() && other.bridge_taps.is_empty()
        });
        if !another_still_taps {
            self.release_userspace_hold(call_id, PromotionReason::AudioRecording)
                .await;
        }
    }
}
