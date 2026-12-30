//! The `record_call` profile recording, and keeping every decoded recording on a call across the
//! answer to a re-offer.
//!
//! `record_call` asks for one file per party, named `{call}-a.wav` (what the offerer, leg A, sent)
//! and `{call}-b.wav` (what the answerer, leg B, sent), mono at each party's decoded rate. It used
//! to buffer each direction in the media actor and write both files from the actor's teardown,
//! with no event: a recording server watching the directory could not tell a file still being
//! written from a party that never spoke from a file lost to the teardown grace. Each party is now
//! an ordinary decoded recording, streamed to disk and reported by `recording_finished` once the
//! file is in place, with a predictable id, `{call}-a` / `{call}-b`.

use std::sync::Arc;

use siphon_rtp_datapath::Datapath;
use siphon_rtp_media::bridge::taps::TakenRecordingTaps;
use siphon_rtp_media::bridge::tee::{TeeChannel, TeeMixer, WsTeeSink};
use siphon_rtp_media::bridge::wire_rate::wire_resampler;
use siphon_rtp_media::fanout::MediaSink;
use siphon_rtp_proto::{RecordingEndReason, RecordingSourceRemovedReason};

use super::record::{pcm_rate_of, StandUp};
use super::{Engine, PipelineKind, PromoteMode, PromotionReason};

/// A recording's frame assembler, held strongly across a re-answer — see
/// [`Engine::pin_call_recordings`].
pub(super) type PinnedRecordings = Vec<Arc<std::sync::Mutex<TeeMixer>>>;

/// One party of a `record_call` recording: its leg, the suffix its file and id carry, and the
/// codec its PCM is decoded from.
struct Party {
    source_a: bool,
    suffix: &'static str,
}

const PARTIES: [Party; 2] = [
    Party {
        source_a: true,
        suffix: "a",
    },
    Party {
        source_a: false,
        suffix: "b",
    },
];

/// How a re-tapped recording's call is held in userspace, which depends on who owns its media.
#[derive(Clone, Copy)]
pub(super) enum RetapHold {
    /// An answer's carry: the verb holds the call against a join and promotes it.
    Verb,
    /// A join carries the call onto media that decodes already: nothing is held here, and the caller
    /// records the reason.
    Carried,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Start the `record_call` streams for an answered call, one per party, into the profile's
    /// `record_path`. A no-op unless the answer asked for `record_call` and the call decodes (the
    /// flag forces the decode, so a call without a media actor here could not be recorded anyway).
    ///
    /// Idempotent: a party already being recorded under its id is left alone, so the answer to a
    /// re-offer does not start a second file over the first (the running streams were carried onto
    /// the new media path by [`Self::retap_call_recordings`]). A party that cannot be recorded is
    /// logged and skipped; the call itself is never failed for it, which is what the buffered
    /// recorder did too.
    pub(super) async fn start_record_call_streams(
        &self,
        call_id: &str,
        profile: &siphon_rtp_proto::ProfileFlags,
    ) {
        let Some(directory) = profile
            .record_call
            .then_some(profile.record_path.as_deref())
            .flatten()
        else {
            return;
        };
        // The pipeline call has its media actor up. A plain relay has none until a recording holds it
        // in userspace, which `stand_up_recording` does, relay-only: this is the call that records a
        // codec the engine decodes and does not encode (see `resolve_pipeline_kind`), and any other
        // plain relay is not one that asked for the pipeline, so nothing is recorded for it.
        let relay_records = self
            .owned_call_internal(call_id, |call| call.pipeline == PipelineKind::Passthrough)
            .unwrap_or(false);
        if !self.media.is_media_call(call_id) && !relay_records {
            return;
        }
        let Some((near_codec, far_codec, from_tag, to_tag, owner)) =
            self.owned_call_internal(call_id, |call| {
                (
                    call.near_codec.clone(),
                    call.far_codec.clone(),
                    call.from_tag.clone(),
                    call.to_tag.clone(),
                    call.owner,
                )
            })
        else {
            return;
        };
        let stem = super::scope::external(call_id);
        for party in PARTIES {
            let recording_id = format!("{stem}-{}", party.suffix);
            if self.recordings.contains_key(&recording_id) {
                continue;
            }
            let codec = if party.source_a {
                near_codec.as_ref()
            } else {
                far_codec.as_ref()
            };
            let Some(codec) = codec else {
                continue;
            };
            let started = async {
                let rate = pcm_rate_of(codec)?;
                let final_path =
                    std::path::Path::new(directory).join(format!("{recording_id}.wav"));
                let mut partial = final_path.clone().into_os_string();
                partial.push(".partial");
                let partial = std::path::PathBuf::from(partial);
                let file = tokio::fs::File::create(&partial)
                    .await
                    .map_err(|error| format!("open {}: {error}", partial.display()))?;
                self.stand_up_recording(
                    call_id,
                    StandUp {
                        recording_id: recording_id.clone(),
                        from_tag: from_tag.clone(),
                        to_tag: to_tag.clone(),
                        owner,
                        path: partial,
                        file,
                        rename_to: Some(final_path),
                        rate,
                        ptime: codec.ptime_ms.max(1),
                        channels: 1,
                        encoding: crate::recording::RecordingEncoding::Wav,
                        limits: crate::recording::RecordingLimits::default(),
                        // One party per file, on the assembler's first ring whichever leg it is.
                        taps: vec![(true, party.source_a, TeeChannel::Caller, None)],
                    },
                )
                .await
            };
            match started.await {
                Ok(()) => tracing::debug!(
                    target: "siphon_rtp::media",
                    call_id,
                    recording_id,
                    "record_call stream started"
                ),
                Err(reason) => tracing::warn!(
                    target: "siphon_rtp::media",
                    call_id,
                    recording_id,
                    reason,
                    "record_call stream could not start; this party is not recorded"
                ),
            }
        }
    }

    /// Hold every pipeline recording on `call_id` open across an answer that may re-install its
    /// media path.
    ///
    /// Re-registering a call id replaces its media actor, and the old one drops its sinks as soon
    /// as it stops. A recording's sinks are the only strong references to its frame assembler, so
    /// without this the writer would see its input close and finalize the file before
    /// [`Self::retap_call_recordings`] got to move it. Drop the returned handles once that has run.
    /// `None` on a first answer (`answered_before` false): there is no earlier media path, so
    /// nothing can be running yet, and [`Self::settle_answered_media`] has nothing to carry.
    pub(super) fn pin_call_recordings(
        &self,
        call_id: &str,
        answered_before: bool,
    ) -> Option<PinnedRecordings> {
        answered_before.then(|| {
            let mut pinned: PinnedRecordings = self
                .recordings
                .iter()
                .filter(|entry| entry.value().call_id == call_id)
                .filter(|entry| entry.value().on_media_actor())
                .filter_map(|entry| {
                    entry
                        .value()
                        .taps
                        .as_ref()
                        .and_then(|taps| taps.mixer.upgrade())
                })
                .collect();
            // A recording still being stood up holds its assembler the same way.
            if let Some(pending) = self.pending_recordings.get(call_id) {
                pinned.extend(pending.iter().map(|recording| recording.mixer.clone()));
            }
            pinned
        })
    }

    /// Put every pipeline recording on `call_id` back onto the media path the answer to a re-offer
    /// installed: the same file and assembler, fresh sinks decoding from each leg's codec as it now
    /// is, resampled into the file's rate (RFC 3264 §8 lets the answer change the codec).
    ///
    /// A recording whose path cannot carry it any more — the call became a crypto bridge, which has
    /// no decode fan-out — is ended as `call_ended`, and says why in the log, the way a tee that
    /// cannot follow is.
    pub(super) async fn retap_call_recordings(&self, call_id: &str) {
        self.retap_call_recordings_held(call_id, RetapHold::Verb)
            .await;
    }

    async fn retap_call_recordings_held(&self, call_id: &str, hold: RetapHold) {
        let running: Vec<String> = self
            .recordings
            .iter()
            .filter(|entry| entry.value().call_id == call_id && entry.value().on_media_actor())
            .map(|entry| entry.key().clone())
            .collect();
        for recording_id in running {
            if let Err(reason) = self.retap_recording(call_id, &recording_id, hold).await {
                tracing::warn!(
                    target: "siphon_rtp::media",
                    call_id,
                    recording_id,
                    reason,
                    "recording cannot follow the renegotiated media path; ending it"
                );
                self.stop_wav_recording(&recording_id, RecordingEndReason::CallEnded)
                    .await;
            }
        }
    }

    async fn retap_recording(
        &self,
        call_id: &str,
        recording_id: &str,
        hold: RetapHold,
    ) -> Result<(), String> {
        let Some(plan) = self.plan_retap(call_id, recording_id, hold).await? else {
            return Ok(());
        };
        // Off whichever actor still holds them first — the answer may have kept the old one — so
        // a re-tap never leaves two sinks on one ring (the mailbox keeps the order).
        self.detach_recording_sinks(call_id, recording_id, &plan.ingress_legs, &plan.egress_legs)
            .await;
        for (is_ingress, source_a, sink) in plan.sinks {
            if !self
                .attach_recording_sink(call_id, is_ingress, source_a, sink)
                .await
            {
                return Err("media actor unavailable".to_string());
            }
        }
        tracing::info!(
            target: "siphon_rtp::media",
            call_id,
            recording_id,
            "recording re-tapped after renegotiation"
        );
        Ok(())
    }

    /// The sinks of a running recording as they are now needed on `call_id`'s media, every
    /// conversion built before anything is touched. `None` when there is nothing to move (the
    /// writer finished, or a bot's bridge holds the sinks).
    async fn plan_retap(
        &self,
        call_id: &str,
        recording_id: &str,
        hold: RetapHold,
    ) -> Result<Option<RetapPlan>, String> {
        let Some((mixer, rate, taps, ingress_legs, egress_legs)) =
            self.recordings.get(recording_id).and_then(|recording| {
                let taps = recording.taps.as_ref()?;
                Some((
                    taps.mixer.upgrade(),
                    taps.rate,
                    taps.layout.clone(),
                    recording.ingress_legs.clone(),
                    recording.egress_legs.clone(),
                ))
            })
        else {
            return Ok(None);
        };
        // The writer already finished (a limit was reached): nothing left to carry.
        let Some(mixer) = mixer else {
            return Ok(None);
        };
        // A bot has the leg: the recording's sinks are on its bridge session, which an answer does
        // not replace, so they are still where they were.
        if self.bridge_recording_target(call_id).is_some() {
            return Ok(None);
        }
        let (pipeline, near_codec, far_codec) = self
            .owned_call_internal(call_id, |call| {
                (
                    call.pipeline,
                    call.near_codec.clone(),
                    call.far_codec.clone(),
                )
            })
            .ok_or_else(|| "call no longer exists".to_string())?;
        if pipeline.is_crypto_bridge() {
            return Err("the call is now a crypto bridge, which decodes nothing".to_string());
        }
        // A relay the answer turned back into an in-kernel forward has already been promoted again
        // by `carry_holds_across_answer`, on the strength of this recording's hold; this only
        // asserts it, and promotes when nothing else had.
        match hold {
            RetapHold::Verb => {
                self.hold_in_userspace(
                    call_id,
                    PromotionReason::AudioRecording,
                    PromoteMode::RelayOnly,
                )
                .await?;
            }
            // The caller carries the sinks onto media that decodes already and records the reason
            // itself.
            RetapHold::Carried => {}
        }
        let caller_rate = near_codec.as_ref().map(pcm_rate_of).transpose()?;
        let callee_rate = far_codec.as_ref().map(pcm_rate_of).transpose()?;

        // Only the egress legs the recording's own layout taps: a takeover's heard sink (the bot on
        // the channel that carried the parked party) is on a leg the layout may not tap, and the
        // takeover's own re-tap has just adopted it on the new actor; detaching it here would
        // un-mute the re-added fork of the parked party's ingress.
        let egress_legs: Vec<bool> = egress_legs
            .into_iter()
            .filter(|toward_a| {
                taps.iter().any(|(source, _)| {
                    *source
                        == crate::engine::record::TapSource::Egress {
                            toward_a: *toward_a,
                        }
                })
            })
            .collect();
        let mut sinks: Vec<(bool, bool, Box<dyn MediaSink>)> = Vec::new();
        for (source, channel) in taps {
            let (is_ingress, source_a) = source.parts();
            // The callee's own ingress is the only tap fed at the callee's rate; the caller's
            // ingress and everything sent toward the caller run at the caller's.
            let leg_rate = if is_ingress && !source_a {
                callee_rate
            } else {
                caller_rate
            };
            let leg_rate = leg_rate
                .ok_or_else(|| "a recorded leg has no negotiated codec any more".to_string())?;
            let resampler = wire_resampler(leg_rate, rate).map_err(|error| error.to_string())?;
            let sink = WsTeeSink::new(channel, mixer.clone(), recording_id.to_string(), resampler);
            sinks.push((is_ingress, source_a, Box::new(sink)));
        }
        Ok(Some(RetapPlan {
            ingress_legs,
            egress_legs,
            sinks,
        }))
    }

    /// The sinks of every decoded recording running on `call_id`, built for the media the call is
    /// being carried onto, as `(is_ingress, party, sink)` in the call's own single-leg terms. A
    /// recording that cannot follow is ended as `call_ended`, loudly, and carries nothing.
    pub(super) async fn recording_sinks_to_carry(
        &self,
        call_id: &str,
    ) -> Vec<(bool, bool, Box<dyn MediaSink>)> {
        let running: Vec<String> = self
            .recordings
            .iter()
            .filter(|entry| entry.value().call_id == call_id && entry.value().on_media_actor())
            .map(|entry| entry.key().clone())
            .collect();
        let mut carried = Vec::new();
        for recording_id in running {
            match self
                .plan_retap(call_id, &recording_id, RetapHold::Carried)
                .await
            {
                Ok(Some(plan)) => carried.extend(plan.sinks),
                Ok(None) => {}
                Err(reason) => {
                    tracing::warn!(
                        target: "siphon_rtp::media",
                        call_id,
                        recording_id,
                        reason,
                        "recording cannot follow the call onto its new media path; ending it"
                    );
                    self.stop_wav_recording(&recording_id, RecordingEndReason::CallEnded)
                        .await;
                }
            }
        }
        carried
    }

    /// Whether a decoded recording is running on `call_id`'s media actor.
    pub(super) fn has_actor_recording(&self, call_id: &str) -> bool {
        self.recordings
            .iter()
            .any(|entry| entry.value().call_id == call_id && entry.value().on_media_actor())
    }
}

/// A running recording's sinks, built for a media path, and the legs to take its old sinks off.
struct RetapPlan {
    ingress_legs: Vec<bool>,
    egress_legs: Vec<bool>,
    sinks: Vec<(bool, bool, Box<dyn MediaSink>)>,
}

// ---- carrying recordings across a hand-over to and from a voice bot ----

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Whether any decoded recording is running on `call_id`.
    fn records(&self, call_id: &str) -> bool {
        self.recordings
            .iter()
            .any(|entry| entry.value().call_id == call_id && entry.value().room.is_none())
    }

    /// Take every recording sink off `call_id`'s media actor, **unfinished**, so the recording can
    /// move with the leg instead of ending with the actor. Empty when nothing records the call.
    ///
    /// Only the recording sinks (the forks and egress taps) are used from what the actor hands
    /// over: an anchor carrying a tee, a subscription or a pcap capture refuses the hand-over before
    /// this runs. An interception does not refuse it and is not moved by this take: its taps stay on
    /// the actor, and the engine rebuilds them on whatever carries the call next.
    pub(super) async fn take_pipeline_recordings(&self, call_id: &str) -> TakenRecordingTaps {
        // A recording this call was added to cannot follow it onto a bridge: it loses the source.
        self.release_added_sources_for_call(call_id, RecordingSourceRemovedReason::SourceReleased)
            .await;
        if !self.records(call_id) {
            return TakenRecordingTaps::default();
        }
        let (reply, taken) = tokio::sync::oneshot::channel();
        if !self.media.control(
            call_id,
            crate::media_pipeline::MediaControl::TakeAttachments { reply },
        ) {
            return TakenRecordingTaps::default();
        }
        // Bounded like every actor reply on the control path (`crate::mailbox`): an actor that does
        // not answer keeps its sinks, and its recordings end with it.
        let Ok(carried) = crate::mailbox::actor_reply(taken).await else {
            return TakenRecordingTaps::default();
        };
        // On a single-leg anchor the caller's audio is leg A's ingress and what the caller hears
        // goes out on `a_to_b`; whichever slot a sink came from, it is one of those two.
        let [forks_a, forks_b] = carried.forks;
        let [egress_toward_a, egress_toward_b] = carried.egress_taps;
        (
            forks_a.into_iter().chain(forks_b).collect(),
            egress_toward_b.into_iter().chain(egress_toward_a).collect(),
        )
    }

    /// Put recording sinks taken from a pipeline or a bridge onto `call_id`'s single-leg media
    /// actor: the caller's on leg A's ingress, what the caller heard on the egress that reaches it.
    /// A sink that finds no actor is dropped, which ends its recording as the call ending would.
    pub(super) fn give_pipeline_recordings(&self, call_id: &str, taps: TakenRecordingTaps) {
        use crate::media_pipeline::MediaControl;
        let (caller, heard) = taps;
        for sink in caller {
            self.media.control(
                call_id,
                MediaControl::AddFork {
                    source_a: true,
                    sink,
                },
            );
        }
        for sink in heard {
            self.media.control(
                call_id,
                MediaControl::AddEgressFork {
                    toward_a: false,
                    sink,
                },
            );
        }
    }

    /// Take every recording sink off `call_id`'s running bridge, unfinished. Empty when it has none
    /// or there is no bridge.
    pub(super) async fn take_bridge_recordings(&self, call_id: &str) -> TakenRecordingTaps {
        use siphon_rtp_media::bridge::ws::BridgeControl;
        self.release_added_sources_for_call(call_id, RecordingSourceRemovedReason::SourceReleased)
            .await;
        if !self.records(call_id) {
            return TakenRecordingTaps::default();
        }
        let Some(bridge) = self.bridge_recording_target(call_id) else {
            return TakenRecordingTaps::default();
        };
        let request = async {
            let (reply, taken) = tokio::sync::oneshot::channel();
            if bridge
                .control
                .send_async(BridgeControl::TakeRecordingTaps { reply })
                .await
                .is_err()
            {
                return TakenRecordingTaps::default();
            }
            taken.await.unwrap_or_default()
        };
        // Bounded for the reason `detach_recording_sinks` is: a bridge blocked on its WebSocket
        // peer does not read its mailbox. Its sinks then stay with it and end with it, which is
        // what an empty answer means here too.
        match tokio::time::timeout(super::record::BRIDGE_REQUEST_TIMEOUT, request).await {
            Ok(taken) => taken,
            Err(_) => {
                tracing::warn!(
                    target: "siphon_rtp::media",
                    call_id,
                    "ws bridge did not hand its recording taps over in time; its recordings end with it"
                );
                TakenRecordingTaps::default()
            }
        }
    }

    /// Put recording sinks onto `call_id`'s running bridge. A sink with no bridge to take it is
    /// dropped, which ends its recording.
    pub(super) async fn give_bridge_recordings(&self, call_id: &str, taps: TakenRecordingTaps) {
        use siphon_rtp_media::bridge::taps::TapSide;
        use siphon_rtp_media::bridge::ws::BridgeControl;
        let (caller, heard) = taps;
        let Some(bridge) = self.bridge_recording_target(call_id) else {
            return;
        };
        let sides = caller
            .into_iter()
            .map(|sink| (TapSide::Caller, sink))
            .chain(heard.into_iter().map(|sink| (TapSide::Heard, sink)));
        for (side, sink) in sides {
            let _ = bridge
                .control
                .send_async(BridgeControl::AddRecordingTap { side, sink })
                .await;
        }
    }
}
