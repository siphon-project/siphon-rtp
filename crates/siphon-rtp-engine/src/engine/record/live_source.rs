//! Sources added to a **running** decoded recording ([`Command::AddRecordingSource`],
//! [`Command::RemoveRecordingSource`]): another call's audio summed into a recording already being
//! written, for as long as that call is on it, without a new file or a second part.
//!
//! The case it exists for is a warm transfer: the caller is recorded, put on hold, and a second call
//! (the consult) is placed to the transfer target. The consult belongs in the caller's recording,
//! on the same timeline, inside the hold.
//!
//! The media side is [`siphon_rtp_media::bridge::tee::overlay_sink`]: each direction of the source
//! is an overlay on the recording's frame assembler, which drives the file itself while the
//! recorded call is quiet. What lives here is the bookkeeping: validation, the userspace hold on the
//! source, the optional mute of what the recorded call is sent, and taking the source off again,
//! with [`Event::RecordingSourceRemoved`] whenever it comes off a recording that goes on.
//!
//! Two rules differ from a source named at start (`additional_sources`), and the difference is the
//! point: such a source ending ends the recording, while an added source ending only takes it off.
//! A recording that ends takes its added sources with it and says so once, in
//! [`Event::RecordingFinished`].
//!
//! [`Command::AddRecordingSource`]: siphon_rtp_proto::Command::AddRecordingSource
//! [`Command::RemoveRecordingSource`]: siphon_rtp_proto::Command::RemoveRecordingSource

use siphon_rtp_datapath::Datapath;
use siphon_rtp_media::bridge::tee::{mute_channel, overlay_sink, TeeChannel, TeeMute};
use siphon_rtp_media::bridge::wire_rate::wire_resampler;
use siphon_rtp_proto::{
    CmdResult, Event, RecordingInput, RecordingOwnerEgress, RecordingSource,
    RecordingSourceRemovedReason, MAX_RECORDING_SOURCES,
};

use super::super::{ok_empty, ClientId, Engine, PipelineKind, PromoteMode, PromotionReason};
use super::{pcm_rate_of, AudioRecording, TapSource};

/// A source [`Engine::add_recording_source`] put on a running recording.
pub(in crate::engine) struct AddedSource {
    /// The source call, as the controller named it (echoed in the removal event).
    pub(in crate::engine) source: RecordingSource,
    /// The recorded call and its tag, for the removal event.
    recorded_call: String,
    from_tag: String,
    label: Option<String>,
    /// The fork tag on the source call: `{recording_id}+{source call}`, so a tagged detach takes
    /// exactly these sinks and nothing the source call carries for anything else.
    tag: String,
    /// Where each direction of the source goes in the file.
    ingress: Option<TeeChannel>,
    egress: Option<TeeChannel>,
    /// The leg an egress tap sits toward on a pipeline call (what its party hears).
    egress_toward_a: bool,
    /// Held while the source is on: what the recorded call is sent, recorded as silence.
    mute: Option<TeeMute>,
}

impl AudioRecording {
    /// Whether this recording taps `call_id` in any way: as its own call, a start-time source or
    /// an added one. What decides whether a userspace hold on the call may be released.
    pub(in crate::engine) fn taps_call(&self, call_id: &str) -> bool {
        self.call_id_matches(call_id)
            || self
                .added
                .iter()
                .any(|added| added.source.call_id == call_id)
    }
}

/// Everything an add was validated into, before any call is touched.
struct Validated {
    mixer: std::sync::Arc<std::sync::Mutex<siphon_rtp_media::bridge::tee::TeeMixer>>,
    rate: u32,
    source_rate: u32,
    bridged: bool,
    egress_toward_a: bool,
    mute: Option<TeeChannel>,
}

fn channel_of(input: RecordingInput) -> Option<TeeChannel> {
    match input {
        RecordingInput::None => None,
        RecordingInput::Left => Some(TeeChannel::Caller),
        RecordingInput::Right => Some(TeeChannel::Callee),
    }
}

fn refused(reason: impl Into<String>) -> CmdResult {
    CmdResult::Error {
        reason: reason.into(),
    }
}

/// The parts of an [`siphon_rtp_proto::Command::AddRecordingSource`] the engine acts on.
pub(in crate::engine) struct AddSource {
    pub(in crate::engine) call_id: String,
    pub(in crate::engine) from_tag: String,
    pub(in crate::engine) recording_id: String,
    pub(in crate::engine) source: RecordingSource,
    pub(in crate::engine) ingress: RecordingInput,
    pub(in crate::engine) egress: RecordingInput,
    pub(in crate::engine) owner_egress: RecordingOwnerEgress,
    pub(in crate::engine) label: Option<String>,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Sum `request.source`'s audio into the running recording `request.recording_id` of
    /// `request.call_id`. Everything is validated before any call is touched.
    pub(in crate::engine) async fn add_recording_source(
        &self,
        client: ClientId,
        request: AddSource,
    ) -> CmdResult {
        let ingress = channel_of(request.ingress);
        let egress = channel_of(request.egress);
        if ingress.is_none() && egress.is_none() {
            return refused(
                "an added source needs ingress or egress (or both) on a channel; both are none",
            );
        }
        let validated = match self.validate_added_source(client, &request) {
            Ok(validated) => validated,
            Err(reason) => return refused(reason),
        };
        let source_call = request.source.call_id.clone();
        let tag = format!("{}+{source_call}", request.recording_id);

        // Every sink is built before anything is touched, so a rate this engine cannot serve is a
        // refusal on calls as they were.
        let mut sinks = Vec::new();
        for (is_ingress, channel) in [(true, ingress), (false, egress)] {
            let Some(channel) = channel else { continue };
            let resampler = match wire_resampler(validated.source_rate, validated.rate) {
                Ok(resampler) => resampler,
                Err(error) => return refused(error.to_string()),
            };
            let Some(sink) = overlay_sink(
                &validated.mixer,
                channel,
                validated.rate,
                resampler,
                tag.clone(),
            ) else {
                return refused(format!("recording {} has ended", request.recording_id));
            };
            sinks.push((is_ingress, sink));
        }

        if validated.bridged {
            if let Some(mut call) = self.calls.get_mut(&source_call) {
                call.promotion_reasons
                    .insert(PromotionReason::AudioRecording);
            }
        } else if let Err(reason) = self
            .hold_in_userspace(
                &source_call,
                PromotionReason::AudioRecording,
                PromoteMode::RelayOnly,
            )
            .await
        {
            return refused(reason);
        }
        for (is_ingress, sink) in sinks {
            let leg = if is_ingress {
                true
            } else {
                validated.egress_toward_a
            };
            if !self
                .attach_recording_sink(&source_call, is_ingress, leg, Box::new(sink))
                .await
            {
                self.detach_added(
                    &source_call,
                    &tag,
                    ingress.is_some(),
                    egress,
                    validated.egress_toward_a,
                )
                .await;
                self.release_added_hold(&source_call).await;
                return refused(format!("call {source_call}'s media is not running"));
            }
        }
        let mute = validated
            .mute
            .and_then(|channel| mute_channel(&validated.mixer, channel));

        let added = AddedSource {
            source: request.source,
            recorded_call: request.call_id.clone(),
            from_tag: request.from_tag,
            label: request.label,
            tag,
            ingress,
            egress,
            egress_toward_a: validated.egress_toward_a,
            mute,
        };
        // The recording may have ended while the source was being attached: it then takes this
        // source down with it, here, as it would have at its stop.
        let leftover = match self.recordings.get_mut(&request.recording_id) {
            Some(mut recording) => {
                recording.added.push(added);
                None
            }
            None => Some(added),
        };
        if let Some(added) = leftover {
            self.take_added_off(added).await;
            return refused(format!("recording {} has ended", request.recording_id));
        }
        tracing::info!(
            target: "siphon_rtp::media",
            call_id = %request.call_id,
            recording_id = %request.recording_id,
            source = %source_call,
            "source added to a running recording"
        );
        ok_empty()
    }

    fn validate_added_source(
        &self,
        client: ClientId,
        request: &AddSource,
    ) -> Result<Validated, String> {
        let source_call = request.source.call_id.as_str();
        if self.owned_call(client, &request.call_id, |_| ()).is_none() {
            return Err(format!(
                "unknown call: {}",
                super::super::scope::Key(&request.call_id)
            ));
        }
        let (mixer, rate, layout, added) = {
            let recording = self
                .recordings
                .get(&request.recording_id)
                .filter(|recording| {
                    recording.call_id == request.call_id && recording.owner == client
                })
                .ok_or_else(|| {
                    format!(
                        "no decoded recording {} on call {}",
                        request.recording_id, request.call_id
                    )
                })?;
            let taps = recording
                .taps
                .as_ref()
                .filter(|_| recording.room.is_none() && recording.multi.is_none())
                .ok_or_else(|| {
                    "only a single-call wav or ogg_opus recording takes an added source; a room \
                     or multi-source recording does not"
                        .to_string()
                })?;
            let mixer = taps
                .mixer
                .upgrade()
                .ok_or_else(|| format!("recording {} has ended", request.recording_id))?;
            let added: Vec<String> = recording
                .added
                .iter()
                .map(|added| added.source.call_id.clone())
                .collect();
            (mixer, taps.rate, taps.layout.clone(), added)
        };
        if source_call == request.call_id {
            return Err("a recording's own call cannot be added to it as a source".to_string());
        }
        if added.iter().any(|call| call == source_call) {
            return Err(format!(
                "call {source_call} is already a source of recording {}",
                request.recording_id
            ));
        }
        // The recorded call is one source; the added ones share the rest of the limit.
        if 1 + added.len() >= MAX_RECORDING_SOURCES {
            return Err(format!(
                "limit: recording {} already carries {MAX_RECORDING_SOURCES} sources",
                request.recording_id
            ));
        }
        let (pipeline, near_codec, two_leg) = self
            .owned_call(client, source_call, |call| {
                (
                    call.pipeline,
                    call.near_codec.clone(),
                    call.far
                        .as_ref()
                        .is_some_and(|far| far.remote_rtp.is_some()),
                )
            })
            .ok_or_else(|| format!("unknown call: {}", super::super::scope::Key(source_call)))?;
        if pipeline == PipelineKind::Seated {
            return Err(format!(
                "call {source_call} is seated in a conference room, whose audio is the room's"
            ));
        }
        if pipeline.is_crypto_bridge() {
            return Err(format!(
                "call {source_call} relays through a crypto bridge, which decodes nothing to tap"
            ));
        }
        let bridge = self.bridge_recording_target(source_call);
        let (bridged, codec) = match bridge {
            Some(bridge) if bridge.relay_takeover => {
                return Err(format!(
                    "call {source_call} is a relayed two-party call a bot took over; handing it \
                     back would drop the source"
                ))
            }
            Some(bridge) => (true, Some(bridge.codec)),
            None if pipeline == PipelineKind::Ws || self.ws.is_ws_call(source_call) => {
                return Err(format!(
                    "call {source_call}'s WebSocket bridge is not running, so there is no audio \
                     to add"
                ))
            }
            None => (false, near_codec),
        };
        let codec =
            codec.ok_or_else(|| format!("call {source_call} has no negotiated codec to record"))?;
        let source_rate = pcm_rate_of(&codec)?;

        let mute = match request.owner_egress {
            RecordingOwnerEgress::Record => None,
            RecordingOwnerEgress::Mute => Some(muted_channel(&layout)?),
        };
        Ok(Validated {
            mixer,
            rate,
            source_rate,
            bridged,
            // What a source's party hears: on a single-leg call it goes out on `a_to_b` (see
            // `begin_wav_recording`), on a two-party one toward party A.
            egress_toward_a: two_leg,
            mute,
        })
    }

    /// Take `source` off recording `recording_id` of `call_id` and report it as
    /// [`RecordingSourceRemovedReason::Requested`]. The recording goes on.
    pub(in crate::engine) async fn remove_recording_source(
        &self,
        client: ClientId,
        call_id: &str,
        recording_id: &str,
        source: &RecordingSource,
    ) -> CmdResult {
        if self.owned_call(client, call_id, |_| ()).is_none() {
            return refused(format!(
                "unknown call: {}",
                super::super::scope::Key(call_id)
            ));
        }
        let added = match self.recordings.get_mut(recording_id) {
            Some(mut recording) if recording.call_id == call_id && recording.owner == client => {
                let position = recording
                    .added
                    .iter()
                    .position(|added| added.source.call_id == source.call_id);
                match position {
                    Some(position) => recording.added.remove(position),
                    None => {
                        return refused(format!(
                            "call {} is not a source of recording {recording_id}",
                            source.call_id
                        ))
                    }
                }
            }
            _ => {
                return refused(format!(
                    "no decoded recording {recording_id} on call {call_id}"
                ))
            }
        };
        self.remove_added(
            client,
            recording_id,
            added,
            RecordingSourceRemovedReason::Requested,
        )
        .await;
        ok_empty()
    }

    /// Take `call_id` off every recording it was added to, because its call ended or its media
    /// moved where the recording cannot follow; each recording goes on and hears why.
    pub(in crate::engine) async fn release_added_sources_for_call(
        &self,
        call_id: &str,
        reason: RecordingSourceRemovedReason,
    ) {
        let mut released = Vec::new();
        for mut entry in self.recordings.iter_mut() {
            let owner = entry.owner;
            let recording_id = entry.key().clone();
            let recording = entry.value_mut();
            let mut index = 0;
            while index < recording.added.len() {
                if recording.added[index].source.call_id == call_id {
                    released.push((owner, recording_id.clone(), recording.added.remove(index)));
                } else {
                    index += 1;
                }
            }
        }
        for (owner, recording_id, added) in released {
            self.remove_added(owner, &recording_id, added, reason).await;
        }
    }

    /// A recording is ending: take its added sources down with it, silently.
    pub(in crate::engine) async fn drop_added_sources(&self, recording: &mut AudioRecording) {
        for added in std::mem::take(&mut recording.added) {
            self.take_added_off(added).await;
        }
    }

    /// Rebuild the sinks of every recording `call_id` was added to on the actor a re-offer's answer
    /// installed: the old actor took them with it, and the source has not left the recording.
    pub(in crate::engine) async fn retap_added_sources(&self, call_id: &str) {
        if self.bridge_recording_target(call_id).is_some() {
            return;
        }
        let mut wanted = Vec::new();
        for entry in self.recordings.iter() {
            let Some(taps) = entry.taps.as_ref() else {
                continue;
            };
            for added in entry
                .added
                .iter()
                .filter(|added| added.source.call_id == call_id)
            {
                wanted.push((
                    taps.mixer.clone(),
                    taps.rate,
                    added.tag.clone(),
                    added.ingress,
                    added.egress,
                    added.egress_toward_a,
                ));
            }
        }
        if wanted.is_empty() {
            return;
        }
        let Some(Some(codec)) = self.owned_call_internal(call_id, |call| call.near_codec.clone())
        else {
            return;
        };
        let Ok(source_rate) = pcm_rate_of(&codec) else {
            return self
                .release_added_sources_for_call(
                    call_id,
                    RecordingSourceRemovedReason::SourceReleased,
                )
                .await;
        };
        for (mixer, rate, tag, ingress, egress, egress_toward_a) in wanted {
            self.detach_added(call_id, &tag, ingress.is_some(), egress, egress_toward_a)
                .await;
            let Some(mixer) = mixer.upgrade() else {
                continue;
            };
            for (is_ingress, channel) in [(true, ingress), (false, egress)] {
                let Some(channel) = channel else { continue };
                let Ok(resampler) = wire_resampler(source_rate, rate) else {
                    continue;
                };
                let Some(sink) = overlay_sink(&mixer, channel, rate, resampler, tag.clone()) else {
                    continue;
                };
                let leg = if is_ingress { true } else { egress_toward_a };
                self.attach_recording_sink(call_id, is_ingress, leg, Box::new(sink))
                    .await;
            }
        }
    }

    /// Take one added source off and say so: the recording goes on.
    async fn remove_added(
        &self,
        owner: ClientId,
        recording_id: &str,
        added: AddedSource,
        reason: RecordingSourceRemovedReason,
    ) {
        let event = Event::RecordingSourceRemoved {
            call_id: added.recorded_call.clone(),
            from_tag: added.from_tag.clone(),
            recording_id: recording_id.to_string(),
            source: added.source.clone(),
            label: added.label.clone(),
            reason,
        };
        self.take_added_off(added).await;
        tracing::info!(
            target: "siphon_rtp::media",
            recording_id,
            ?reason,
            "source taken off a running recording"
        );
        self.push_event(owner, event);
    }

    /// Detach an added source's sinks, unmute what it muted, and release its hold unless something
    /// else still taps the call.
    async fn take_added_off(&self, added: AddedSource) {
        let call_id = added.source.call_id.clone();
        self.detach_added(
            &call_id,
            &added.tag,
            added.ingress.is_some(),
            added.egress,
            added.egress_toward_a,
        )
        .await;
        drop(added.mute);
        self.release_added_hold(&call_id).await;
    }

    async fn detach_added(
        &self,
        call_id: &str,
        tag: &str,
        ingress: bool,
        egress: Option<TeeChannel>,
        egress_toward_a: bool,
    ) {
        let ingress_legs: &[bool] = if ingress { &[true] } else { &[] };
        let egress_legs = if egress.is_some() {
            vec![egress_toward_a]
        } else {
            Vec::new()
        };
        self.detach_recording_sinks(call_id, tag, ingress_legs, &egress_legs)
            .await;
    }

    async fn release_added_hold(&self, call_id: &str) {
        let still_tapped = self
            .recordings
            .iter()
            .any(|entry| entry.room.is_none() && entry.taps_call(call_id));
        if !still_tapped {
            self.release_userspace_hold(call_id, PromotionReason::AudioRecording)
                .await;
        }
    }
}

/// The one channel of the file that carries what the recorded call is sent, for
/// [`RecordingOwnerEgress::Mute`]. Refused when there is none, or when the party's own voice shares
/// it: muting would silence the party, which is never what "mute the hold audio" means.
fn muted_channel(layout: &[(TapSource, TeeChannel)]) -> Result<TeeChannel, String> {
    let egress = layout
        .iter()
        .find(|(source, _)| matches!(source, TapSource::Egress { .. }))
        .map(|(_, channel)| *channel)
        .ok_or_else(|| {
            "owner_egress mute: the recording does not carry what its call is sent (record it with \
             direction egress or both)"
                .to_string()
        })?;
    let shared = layout
        .iter()
        .any(|(source, channel)| matches!(source, TapSource::Ingress { .. }) && *channel == egress);
    if shared {
        return Err(
            "owner_egress mute: what the call is sent shares a channel with its party's voice"
                .to_string(),
        );
    }
    Ok(egress)
}
