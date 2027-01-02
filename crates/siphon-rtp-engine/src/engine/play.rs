//! Prompt playback toward a leg: WAV files, cached and fetched prompts, and tones.

use siphon_rtp_datapath::Datapath;
use siphon_rtp_media::playback::Gain;
use siphon_rtp_media::player::{PcmPlayer, PcmRepeat, WavError, WavSource};
use siphon_rtp_media::tone::ToneSpec;
use siphon_rtp_proto::{CmdResult, Event, PlayEndReason, PlayMediaSource, PlayRepeat};
use std::sync::Arc;

use crate::conference::ConferenceRegistry;
use crate::media_fetch::{self, MediaFetchLimits};
use crate::media_pipeline::{
    is_engine_play, MediaControl, MediaRegistry, PlayRequest, ENGINE_PLAY_IDS,
};

/// How long an engine tone's start or stop waits for room in a full pipeline mailbox: the actor
/// drains it in far less, so running out means the actor is stuck or gone.
const ENGINE_TONE_DELIVERY: std::time::Duration = std::time::Duration::from_millis(500);

use super::inject::resolve_toward_a;
use super::takeover::actor::PLAY_MEDIA_TAKEN_REASON;
use super::{error_result, ok_empty, unknown_call, ClientId, Engine, PromoteMode, PromotionReason};

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Draw the next monotonic `play_media` playback id.
    ///
    /// Stays below [`ENGINE_PLAY_IDS`], wrapping to 1 there, so a controller's playback is never
    /// mistaken for the engine's own tone.
    pub(super) fn next_play_id(&self) -> u64 {
        controller_play_id(
            self.play_id_counter
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// Shared `play_media` setup: validate ownership, promote an offer-only single-leg IVR call (or a
    /// plain relay) to a **processing** MediaCall so it owns an egress codec, read + parse the WAV,
    /// build the player, resolve the target direction, and start the injection. On success returns
    /// `(duration_ms, play_id)` — the prompt's total playout duration and the playback id the actor
    /// carries on the eventual [`Event::PlayFinished`]; on failure a `CmdResult::Error`.
    ///
    /// Promotion mirrors `set_echo`: an already-transcoding call is used as-is; an offer-only
    /// single-leg call is promoted via [`Self::promote_to_processing`] (the `a47c657` self-echo build)
    /// and held with [`PromotionReason::MediaOp`] for the dialog. That build puts both directions on
    /// the one caller-facing endpoint, and [`MediaCall::process`] always runs the `a_to_b` branch for
    /// that shared endpoint, so the prompt must inject on `a_to_b` (`toward_a = false`) for its
    /// injection to suppress the self-echo and reach the caller — hence the `call_to.is_none()`
    /// override of `resolve_toward_a` (which otherwise returns `true` for an unanswered call).
    async fn start_play(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        source: PlayMediaSource,
        options: PlayOptions,
        to_tag: Option<&str>,
    ) -> Result<(Option<u64>, u64), Box<CmdResult>> {
        let Some(call_to) = self.owned_call(client, call_id, |call| call.to_tag.clone()) else {
            return Err(Box::new(unknown_call(call_id)));
        };
        // The party a WebSocket bot has taken over hears the bot, and a prompt toward it would replace
        // it (the actor ticks an injection before the bot's playout): refused, with nothing changed.
        // The parked party is the one a prompt plays to, on its own stream (RFC 3550 §5.1).
        if self.names_taken_party(
            call_id,
            resolve_toward_a(from_tag, call_to.as_deref(), to_tag),
        ) {
            return Err(Box::new(CmdResult::Error {
                reason: PLAY_MEDIA_TAKEN_REASON.to_string(),
            }));
        }
        // A leg seated in a room hears its prompts from its seat: nothing to promote.
        let seat = self.seated_room(call_id);
        // Promote an offer-only single-leg IVR call (or a plain relay) to a processing MediaCall so a
        // prompt can play with no B leg — the same promote `set_echo` uses. Idempotent on an
        // already-transcoding call. Rejected only when a relay is held for recording / a DTMF block
        // (a relay-only actor cannot synthesize decoded audio — same guard as echo).
        // A call a bot holds on the registry path has no media actor and never will: refuse before a
        // hold is taken, or a `MediaOp` reason would outlive the refused prompt.
        if seat.is_none() && self.bridge_recording_target(call_id).is_some() {
            return Err(Box::new(error_result(
                "play_media",
                &"call is not a media-processing call (a secure bridge or a WebSocket takeover \
                   has no pipeline to inject into)",
            )));
        }
        if seat.is_none() && !self.media.is_transcoding_call(call_id) {
            if let Err(reason) = self
                .hold_in_userspace(call_id, PromotionReason::MediaOp, PromoteMode::Processing)
                .await
            {
                return Err(Box::new(error_result("play_media: promote call", &reason)));
            }
        }
        // `repeat_times` is the total play count; 0/None plays once (PcmRepeat treats 0/1 alike), and
        // `"inf"` plays until stopped — what music on hold, queue music and park music need.
        let repeat = match options.repeat_times {
            None => PcmRepeat::Times(0),
            Some(PlayRepeat::Forever) => PcmRepeat::Forever,
            Some(PlayRepeat::Times(times)) => {
                PcmRepeat::Times(times.min(u64::from(u32::MAX)) as u32)
            }
        };
        let start = options.start_pos_ms.unwrap_or(0).min(u64::from(u32::MAX)) as u32;
        // Resolve the source into something the media actor can play. A recorded prompt is decoded
        // here (the source rate is a property of the file, not of the leg); a tone is only *parsed*
        // here — it is synthesised at the leg's egress rate inside the actor, which is the only place
        // that knows it, so a tone is never resampled.
        let resolved = match source {
            // An inline blob is the controller's own bytes, different on every request by
            // construction, so there is nothing to cache: decode it here.
            PlayMediaSource::Blob { data } => parse_prompt_wav(&data)
                .map_err(|error| error_result("play_media: parse WAV", &error))?,
            // A host file is the case worth caching — a queue with thirty waiting callers plays the
            // same hold music thirty times. Keyed by path + mtime + length, so re-recording a prompt
            // takes effect on the next play with no cache-clearing step.
            PlayMediaSource::File { path } => {
                match self.prompts.get_or_load(std::path::Path::new(&path)).await {
                    Ok(prompt) => ResolvedPlaySource::Pcm(prompt),
                    Err(error) => {
                        return Err(Box::new(error_result("play_media", &error)));
                    }
                }
            }
            PlayMediaSource::Tone { tone } => match ToneSpec::resolve(&tone) {
                Ok(spec) => ResolvedPlaySource::Tone(spec),
                Err(error) => return Err(Box::new(error_result("play_media: tone", &error))),
            },
            PlayMediaSource::Http { url } => {
                // A URL playback cannot be resolved synchronously without blocking the control
                // connection for the whole fetch deadline, so it accepts now and fetches on its own
                // task. What *is* checked synchronously is everything that needs no network — the
                // scheme, the host and the allow-list — so an unusable URL is a plain control error
                // rather than an accepted playback that fails a moment later.
                if let Err(error) = media_fetch::validate_media_url(&url, &self.media_fetch_limits)
                {
                    return Err(Box::new(error_result("play_media: url", &error)));
                }
                let toward_a = play_toward_a(from_tag, call_to.as_deref(), to_tag);
                let play_id = self.next_play_id();
                self.spawn_media_fetch(MediaFetchRequest {
                    client,
                    call_id: call_id.to_string(),
                    from_tag: from_tag.to_string(),
                    to_tag: to_tag.map(str::to_string),
                    url,
                    toward_a,
                    options,
                    repeat,
                    start_pos_ms: start,
                    play_id,
                    seat: seat.clone(),
                    state: Arc::new(std::sync::atomic::AtomicU8::new(
                        crate::media_pipeline::FETCH_PENDING,
                    )),
                });
                // The length is not known until the body has arrived, so the accept reports none.
                return Ok((None, play_id));
            }
            PlayMediaSource::DbId { .. } => {
                return Err(Box::new(error_result(
                    "play_media",
                    &"db-id media source is not supported",
                )))
            }
            // [`PlayMediaSource`] is `#[non_exhaustive]`, so a source added to the contract after
            // this resolver was written lands here. Refuse it exactly as `db_id` is refused —
            // accepting the play would hand the controller a `play_id` and then never emit the
            // `play_finished` it waits on, which is the failure mode this release just removed
            // elsewhere. The error is logged at `warn` by the dispatch wrapper.
            _ => {
                return Err(Box::new(error_result(
                    "play_media",
                    &"media source is not supported by this engine",
                )))
            }
        };
        let (request, source_duration_ms) = match resolved {
            ResolvedPlaySource::Pcm(prompt) => {
                let player =
                    PcmPlayer::from_shared(prompt.mono, prompt.sample_rate_hz, repeat, start);
                let duration = player.duration_ms();
                (PlayRequest::Pcm(Box::new(player)), duration)
            }
            ResolvedPlaySource::Tone(spec) => {
                let duration = spec.total_duration_ms();
                (PlayRequest::Tone(spec), duration)
            }
        };
        // The accepted duration is the source's own length bounded by the `duration_ms` cap; a cap
        // on an endless source *is* the duration, and an uncapped endless one — a `*inf` tone or a
        // `"repeat_times": "inf"` prompt — reports none.
        let duration_ms = match (source_duration_ms, options.duration_ms) {
            (Some(source), Some(cap)) => Some(source.min(cap)),
            (Some(source), None) => Some(source),
            (None, cap) => cap,
        };
        // Offer-only single-leg call: both directions face the caller on one endpoint and `process`
        // always runs the `a_to_b` branch, so inject on `a_to_b` (toward_a = false) — see the doc
        // comment. A normal 2-leg call resolves the target leg from `from_tag` as usual.
        let toward_a = play_toward_a(from_tag, call_to.as_deref(), to_tag);
        let play_id = self.next_play_id();
        let gain = Gain::from_decibels(options.gain_decibels.unwrap_or(0));
        if let Some((conference_id, tag)) = seat {
            // The seat's own prompt, mixed into what it hears; its end is reported for the call.
            let started = self
                .conference
                .ask(&conference_id, |reply| {
                    crate::conference::SeatControl::SeatPlay {
                        tag,
                        request: Box::new(request),
                        overlay: options.overlay,
                        gain,
                        play_id,
                        duration_cap_ms: options.duration_ms,
                        reply,
                    }
                })
                .await;
            return match started {
                Some(Ok(())) => Ok((duration_ms, play_id)),
                Some(Err(error)) => Err(Box::new(error_result("play_media", &error))),
                None => Err(Box::new(error_result(
                    "play_media",
                    &"the seat's room did not start the playback",
                ))),
            };
        }
        // An overlay start can be rejected (all four slots busy), and that rejection has to reach the
        // controller — so it waits for the actor's answer. A superseding start cannot be rejected on
        // capacity grounds, so it stays fire-and-forget exactly as it always was.
        let mut receiver = None;
        let sender = if options.overlay {
            let (sender, reply) = tokio::sync::oneshot::channel();
            receiver = Some(reply);
            Some(sender)
        } else {
            None
        };
        // A call with no media actor — a crypto bridge (`Srtp` / `Dtls`) or a WebSocket takeover — is
        // never promoted by the guard above, so the control message lands nowhere. Report that instead
        // of returning an accepted `play_id` for a prompt no one will ever hear and a `PlayFinished`
        // that will never arrive; the same honesty `play_dtmf` and `silence_media` already keep.
        if !self.media.control(
            call_id,
            MediaControl::PlayAudio {
                toward_a,
                request: Box::new(request),
                overlay: options.overlay,
                gain,
                duration_cap_ms: options.duration_ms,
                play_id,
                reply: sender,
                fetch: None,
            },
        ) {
            return Err(Box::new(error_result(
                "play_media",
                &"call is not a media-processing call (a secure bridge or a WebSocket takeover \
                   has no pipeline to inject into)",
            )));
        }
        if let Some(receiver) = receiver {
            match crate::mailbox::actor_reply(receiver).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    return Err(Box::new(error_result("play_media: overlay", &error)))
                }
                Err(error) => {
                    return Err(Box::new(error_result(
                        "play_media",
                        &format!("media actor gave no answer ({error}) before the overlay started"),
                    )))
                }
            }
        }
        Ok((duration_ms, play_id))
    }

    /// Start a tone the engine plays for itself toward a party (a fax sender's CNG) on the call's
    /// media pipeline, under `play_id`, one of [`ENGINE_PLAY_IDS`]: it supersedes the party's egress
    /// audio like a `play_media` tone, but its end is never reported, no call-wide stop ends it,
    /// and no controller verb can address it. Waits for room in a full mailbox (bounded), so the
    /// start is not lost to a burst of media; whether the pipeline took it.
    pub(super) async fn start_engine_tone(
        &self,
        call_id: &str,
        toward_a: bool,
        play_id: u64,
        spec: ToneSpec,
    ) -> bool {
        debug_assert!(is_engine_play(play_id));
        self.media
            .control_within(
                call_id,
                MediaControl::PlayAudio {
                    toward_a,
                    request: Box::new(PlayRequest::Tone(spec)),
                    overlay: false,
                    gain: Gain::from_decibels(0),
                    duration_cap_ms: None,
                    play_id,
                    reply: None,
                    fetch: None,
                },
                ENGINE_TONE_DELIVERY,
            )
            .await
    }

    /// Stop the engine's tone `play_id` on the call, waiting for room in a full mailbox as the
    /// start does. A stop that cannot be delivered means the pipeline is gone, and the tone with it.
    pub(super) async fn stop_engine_tone(&self, call_id: &str, play_id: u64) {
        let (reply, _) = tokio::sync::oneshot::channel();
        if !self
            .media
            .control_within(
                call_id,
                MediaControl::StopPlayId { play_id, reply },
                ENGINE_TONE_DELIVERY,
            )
            .await
        {
            tracing::debug!(target: "siphon_rtp::media", %call_id, play_id, "no pipeline left to stop the engine's tone on");
        }
    }

    /// Fetch a URL playback's WAV on its own task, then start it on the media actor.
    ///
    /// Off the media path by construction: the media tick never waits on this, and neither does the
    /// control connection — `play_media` has already accepted by the time this runs. The fetch is
    /// bounded by [`Self::media_fetch_limits`], so the task always terminates. Every failure —
    /// timeout, bad status, oversized body, non-WAV bytes, an actor that has gone away — resolves
    /// the playback with `PlayFinished{Error}` under the accepted `play_id`, so a controller
    /// awaiting it is never left hanging.
    fn spawn_media_fetch(&self, request: MediaFetchRequest) {
        let media = self.media.clone();
        let conference = self.conference.clone();
        let limits = self.media_fetch_limits.clone();
        let tls = self.ws_tls_client_config();
        let events = self.event_sink(request.client);
        let pending = PendingFetch {
            call_id: request.call_id.clone(),
            from_tag: request.from_tag.clone(),
            to_tag: request.to_tag.clone(),
            client: request.client,
            // Filled in by `with_abort` once the task exists.
            abort: None,
            state: request.state.clone(),
        };
        let play_id = request.play_id;
        let failure_event = pending.play_finished(play_id, PlayEndReason::Error);
        let pending_key = self.pending_fetches.clone();

        let task = tokio::spawn(async move {
            let outcome = match tls {
                Ok(tls) => fetch_and_start(&media, &conference, &limits, tls, &request).await,
                Err(reason) => Err(reason),
            };
            // The entry is consumed either way: a completed fetch is no longer cancellable, and a
            // failed one has just reported. Removing it here is what keeps the map bounded.
            pending_key.remove(&play_id);
            if let Err(reason) = outcome {
                tracing::warn!(
                    target: "siphon_rtp::control",
                    call_id = %request.call_id,
                    play_id,
                    %reason,
                    "play_media url fetch failed — the playback ends as PlayFinished error"
                );
                if let Some(sender) = events {
                    if sender.try_send(failure_event).is_err() {
                        tracing::debug!(
                            target: "siphon_rtp::control",
                            play_id,
                            "PlayFinished dropped (control queue full or closed)"
                        );
                    }
                }
            }
        });
        self.pending_fetches
            .insert(play_id, pending.with_abort(task.abort_handle()));
    }

    /// Cancel a still-running URL fetch for `play_id`, reporting it as `reason`. Says whether the
    /// fetch was still pending (cancelled and reported here), already handed to the media actor (which
    /// may be playing it: the caller must stop it there), or unknown.
    fn cancel_pending_fetch(&self, play_id: u64, reason: PlayEndReason) -> FetchCancel {
        let Some((_, pending)) = self.pending_fetches.remove(&play_id) else {
            return FetchCancel::None;
        };
        // The flag is set first: a fetch that is past its last await (it parsed the WAV and sends the
        // start with nothing in between) is not stopped by `abort`, but the actor refuses a start whose
        // fetch is cancelled. Only a fetch that was still pending is reported here; one already handed
        // to the actor is reported by the actor, which either refuses it or stops it.
        use std::sync::atomic::Ordering;
        let still_pending = pending
            .state
            .compare_exchange(
                crate::media_pipeline::FETCH_PENDING,
                crate::media_pipeline::FETCH_CANCELLED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok();
        if !still_pending {
            pending
                .state
                .store(crate::media_pipeline::FETCH_CANCELLED, Ordering::Release);
        }
        if let Some(abort) = &pending.abort {
            abort.abort();
        }
        if still_pending || reason != PlayEndReason::Stopped {
            self.push_event(pending.client, pending.play_finished(play_id, reason));
        }
        if still_pending {
            FetchCancel::Pending
        } else {
            FetchCancel::Handed
        }
    }

    /// Whether a URL fetch for a prompt on `call_id` is still running.
    pub(super) fn has_pending_fetch(&self, call_id: &str) -> bool {
        self.pending_fetches
            .iter()
            .any(|entry| entry.value().call_id == call_id)
    }

    /// Cancel every still-running URL fetch on a call, reporting each as `reason`. Returns how many
    /// were cancelled. Called by a call-wide `stop_media` and by call teardown, so a fetch can never
    /// outlive the call it was started for and start playing into a torn-down actor.
    pub(super) fn cancel_pending_fetches_for_call(
        &self,
        call_id: &str,
        reason: PlayEndReason,
    ) -> usize {
        let ids: Vec<u64> = self
            .pending_fetches
            .iter()
            .filter(|entry| entry.value().call_id == call_id)
            .map(|entry| *entry.key())
            .collect();
        ids.into_iter()
            .filter(|play_id| self.cancel_pending_fetch(*play_id, reason) != FetchCancel::None)
            .count()
    }

    /// Inject a prompt / announcement / tone toward a leg ([`Command::PlayMedia`]). Answers
    /// immediately (accept-on-start) with the playback's `play_id` and total `duration_ms`; the
    /// playback's end is reported asynchronously as an [`Event::PlayFinished`] carrying the same
    /// `play_id`. A controller that wants to sequence a following action awaits that event's
    /// `Completed` reason. The NG front-end takes this same entry and never consumes the event
    /// (fire-and-forget).
    ///
    /// `duration_ms` is absent from the accept only when the source is endless and no cap was given
    /// (an `*inf` tone) — there is no finite length to report.
    pub(super) async fn play_media(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        source: PlayMediaSource,
        options: PlayOptions,
        to_tag: Option<&str>,
    ) -> CmdResult {
        match self
            .start_play(client, call_id, from_tag, source, options, to_tag)
            .await
        {
            Ok((duration_ms, play_id)) => CmdResult::Ok {
                sdp: None,
                duration_ms,
                play_id: Some(play_id),
                recording_id: None,
                to_tag: None,
                stats: None,
                streams: Vec::new(),
                video_declined: None,
                stream_id: None,
                fax_id: None,
                fax: None,
            },
            Err(error) => *error,
        }
    }

    /// Stop playback on a call ([`Command::StopMedia`]).
    ///
    /// With no `play_id` this stops everything — the superseding prompt, any DTMF burst and every
    /// overlay — which is the original behaviour. With one, it stops only that playback and leaves
    /// the rest running, and an id no playback holds is an error rather than a hollow success.
    pub(super) async fn stop_media(
        &self,
        client: ClientId,
        call_id: &str,
        _from_tag: &str,
        play_id: Option<u64>,
    ) -> CmdResult {
        if self.owned_call(client, call_id, |_| ()).is_none() {
            return unknown_call(call_id);
        }
        if let Some((conference_id, tag)) = self.seated_room(call_id) {
            let cancelled = match play_id {
                Some(play_id) => {
                    self.cancel_pending_fetch(play_id, PlayEndReason::Stopped) != FetchCancel::None
                }
                None => self.cancel_pending_fetches_for_call(call_id, PlayEndReason::Stopped) > 0,
            };
            let stopped = self
                .conference
                .ask(&conference_id, |reply| {
                    crate::conference::SeatControl::SeatStopPlay {
                        tag,
                        play_id,
                        reply,
                    }
                })
                .await
                == Some(true);
            return match (stopped || cancelled, play_id) {
                (true, _) => ok_empty(),
                (false, Some(play_id)) => error_result(
                    "stop_media",
                    &format!("no playback {play_id} is running on this call"),
                ),
                (false, None) => error_result("stop_media", &"call has no active media playback"),
            };
        }
        let Some(play_id) = play_id else {
            // A URL playback whose fetch is still in flight has no actor state to stop, so cancel it
            // here — otherwise it would start playing seconds after the controller stopped the call.
            let cancelled =
                self.cancel_pending_fetches_for_call(call_id, PlayEndReason::Stopped) > 0;
            return if self.media.control(call_id, MediaControl::StopPlay) || cancelled {
                ok_empty()
            } else {
                error_result("stop_media", &"call has no active media playback")
            };
        };
        // The engine's own tone is not the controller's to stop.
        if is_engine_play(play_id) {
            return error_result(
                "stop_media",
                &format!("no playback {play_id} is running on this call"),
            );
        }
        // Same window, targeted: the id may name a fetch that has not produced audio yet.
        // A fetch already handed to the actor is not answered here: it may be playing, so the stop
        // goes on to the actor (which refuses a cancelled start itself).
        let cancelled = self.cancel_pending_fetch(play_id, PlayEndReason::Stopped);
        if cancelled == FetchCancel::Pending {
            return ok_empty();
        }
        let (sender, receiver) = tokio::sync::oneshot::channel();
        if !self.media.control(
            call_id,
            MediaControl::StopPlayId {
                play_id,
                reply: sender,
            },
        ) {
            return error_result("stop_media", &"call has no active media playback");
        }
        match crate::mailbox::actor_reply(receiver).await {
            Ok(true) => ok_empty(),
            // The fetch was handed to the actor and is cancelled now: the actor refused its start
            // and has nothing to stop, which is the stop the controller asked for, not an error.
            Ok(false) if cancelled == FetchCancel::Handed => ok_empty(),
            Ok(false) => error_result(
                "stop_media",
                &format!("no playback {play_id} is running on this call"),
            ),
            Err(error) => error_result(
                "stop_media",
                &format!("media actor gave no answer ({error}) before the stop was applied"),
            ),
        }
    }

    /// Retune a running playback's playout gain ([`Command::SetPlayGain`]) — how a controller ducks
    /// an overlay bed under a prompt and lifts it again. Addressed by the `play_id` the playback's
    /// accept returned; an id no playback holds is an error, never a hollow success.
    pub(super) async fn set_play_gain(
        &self,
        client: ClientId,
        call_id: &str,
        _from_tag: &str,
        play_id: u64,
        gain_decibels: i32,
    ) -> CmdResult {
        if self.owned_call(client, call_id, |_| ()).is_none() {
            return unknown_call(call_id);
        }
        if let Some((conference_id, tag)) = self.seated_room(call_id) {
            let gain = Gain::from_decibels(gain_decibels);
            return if self
                .conference
                .ask(&conference_id, |reply| {
                    crate::conference::SeatControl::SeatPlayGain {
                        tag,
                        play_id,
                        gain,
                        reply,
                    }
                })
                .await
                == Some(true)
            {
                ok_empty()
            } else {
                error_result(
                    "set_play_gain",
                    &format!("no playback {play_id} is running on this call"),
                )
            };
        }
        // Nor to retune.
        if is_engine_play(play_id) {
            return error_result(
                "set_play_gain",
                &format!("no playback {play_id} is running on this call"),
            );
        }
        let (sender, receiver) = tokio::sync::oneshot::channel();
        if !self.media.control(
            call_id,
            MediaControl::SetPlayGain {
                play_id,
                gain: Gain::from_decibels(gain_decibels),
                reply: sender,
            },
        ) {
            return error_result("set_play_gain", &"call has no active media playback");
        }
        match crate::mailbox::actor_reply(receiver).await {
            Ok(true) => ok_empty(),
            Ok(false) => error_result(
                "set_play_gain",
                &format!("no playback {play_id} is running on this call"),
            ),
            Err(error) => error_result(
                "set_play_gain",
                &format!("media actor gave no answer ({error}) before the gain was applied"),
            ),
        }
    }
}

/// The controller play id for the counter's `count` (which starts at 1): 1 up to just below the
/// engine's range, then round again from 1.
fn controller_play_id(count: u64) -> u64 {
    count.wrapping_sub(1) % (ENGINE_PLAY_IDS - 1) + 1
}

/// Which direction of the call's pipeline carries a playback toward `from_tag`'s party.
///
/// An offer-only single-leg call (no `to_tag`) has both directions facing the caller on one
/// endpoint, and `process` always runs the `a_to_b` branch, so it injects on `a_to_b`
/// (`toward_a = false`); see [`Engine::start_play`]. Any other call resolves the party from the tags.
pub(super) fn play_toward_a(from_tag: &str, call_to: Option<&str>, to_tag: Option<&str>) -> bool {
    if call_to.is_none() {
        false
    } else {
        resolve_toward_a(from_tag, call_to, to_tag)
    }
}

/// The optional knobs on [`Command::PlayMedia`], grouped so the play path carries one parameter
/// rather than six positional ones (and so a new knob is an added field, not another argument to
/// thread through three call sites).
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct PlayOptions {
    /// How many times to play a recorded prompt: a total play count (`0`/`None` plays it once), or
    /// [`PlayRepeat::Forever`] to play until stopped.
    pub(super) repeat_times: Option<PlayRepeat>,
    /// Seek into a recorded prompt before the first frame (and the point each loop rewinds to).
    pub(super) start_pos_ms: Option<u64>,
    /// Hard playout cap. The only bound on an endless source short of a stop — a `*inf` tone or a
    /// `PlayRepeat::Forever` prompt.
    pub(super) duration_ms: Option<u64>,
    /// Mix under the party's live egress instead of replacing it.
    pub(super) overlay: bool,
    /// Playout gain in whole decibels; `None` ⇒ 0 dB (the source's own level).
    pub(super) gain_decibels: Option<i32>,
}

/// A `play_media` source after it has been fetched/read and validated, but before the media actor
/// has turned it into a playback on the leg's egress clock.
pub(super) enum ResolvedPlaySource {
    /// Decoded, downmixed mono samples plus their native rate — from the prompt cache for a host
    /// file, or decoded on the spot for an inline blob or a fetched body. Shared rather than owned,
    /// so a hold bed playing to thirty callers is one buffer and thirty cursors.
    Pcm(crate::prompt_cache::CachedPrompt),
    /// A parsed tone cadence, synthesised later at the leg's own rate.
    Tone(ToneSpec),
}

/// Everything the background fetch task needs to start a URL playback once the bytes arrive.
struct MediaFetchRequest {
    client: ClientId,
    call_id: String,
    from_tag: String,
    to_tag: Option<String>,
    url: String,
    toward_a: bool,
    options: PlayOptions,
    /// How many times to play the fetched prompt (`0`/`1` play it once, `Forever` until stopped).
    repeat: PcmRepeat,
    /// Seek into the fetched prompt before the first frame.
    start_pos_ms: u32,
    play_id: u64,
    /// The room seat (`conference_id`, tag) to play to, when the call's leg is seated in one.
    seat: Option<(String, String)>,
    /// Where this fetch stands ([`crate::media_pipeline::FETCH_PENDING`] and the two after it),
    /// shared with its [`PendingFetch`] so a cancel and the start race through one word.
    state: Arc<std::sync::atomic::AtomicU8>,
}

/// Where a cancelled URL fetch stood.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FetchCancel {
    /// No such fetch.
    None,
    /// Still fetching: cancelled and reported by the canceller.
    Pending,
    /// Already handed to the media actor, which reports it.
    Handed,
}

/// Claim the start of a fetched prompt: `true` once, and only for a fetch nobody cancelled.
fn claim_fetch_start(state: &std::sync::atomic::AtomicU8) -> bool {
    state
        .compare_exchange(
            crate::media_pipeline::FETCH_PENDING,
            crate::media_pipeline::FETCH_HANDED,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .is_ok()
}

/// A URL playback whose fetch has not finished. Holds what a cancellation needs: the call it
/// belongs to, the identifiers its `PlayFinished` is keyed by, and the task to abort.
pub(super) struct PendingFetch {
    call_id: String,
    from_tag: String,
    to_tag: Option<String>,
    client: ClientId,
    abort: Option<tokio::task::AbortHandle>,
    state: Arc<std::sync::atomic::AtomicU8>,
}

impl PendingFetch {
    /// Attach the spawned task's abort handle (built before the task exists, so it is set after).
    fn with_abort(mut self, abort: tokio::task::AbortHandle) -> Self {
        self.abort = Some(abort);
        self
    }

    /// The completion event for this playback, keyed the same way the media actor keys its own.
    fn play_finished(&self, play_id: u64, reason: PlayEndReason) -> Event {
        Event::PlayFinished {
            conference_id: None,
            call_id: self.call_id.clone(),
            from_tag: self.from_tag.clone(),
            to_tag: self.to_tag.clone(),
            play_id,
            reason,
            // A fetch that never produced audio played nothing — say so rather than omit it.
            played_ms: Some(0),
        }
    }
}

/// Fetch a URL playback's WAV and hand it to the media actor.
///
/// Every step is bounded by `limits`, so this future always resolves; the error string it returns
/// on failure is what the control plane logs and what the playback's `PlayFinished{Error}` stands
/// for. Runs on its own task — never on the media path, never on a control connection.
async fn fetch_and_start(
    media: &Arc<MediaRegistry>,
    conference: &Arc<ConferenceRegistry>,
    limits: &MediaFetchLimits,
    tls: Arc<rustls::ClientConfig>,
    request: &MediaFetchRequest,
) -> Result<(), String> {
    let bytes = media_fetch::fetch_media(&request.url, limits, tls)
        .await
        .map_err(|error| error.to_string())?;
    // The fetched bytes are as untrusted as anything else off the network: validated through the
    // same pure-Rust RIFF/WAVE reader every other source uses, which errors rather than panics.
    let wav = WavSource::parse(&bytes).map_err(|error| format!("parse WAV: {error}"))?;
    // Not cached: a fetched body is keyed by a URL whose freshness this engine does not own, and
    // caching it would serve a stale prompt after the origin changed with no way to notice.
    let player = PcmPlayer::from_shared(
        wav.to_mono(),
        wav.sample_rate_hz(),
        request.repeat,
        request.start_pos_ms,
    );
    let gain = Gain::from_decibels(request.options.gain_decibels.unwrap_or(0));
    // Claim the start: a fetch cancelled while its bytes were arriving is not handed over, and its
    // canceller has already reported it.
    if !claim_fetch_start(&request.state) {
        return Ok(());
    }

    if let Some((conference_id, tag)) = request.seat.clone() {
        return match conference
            .ask(&conference_id, |reply| {
                crate::conference::SeatControl::SeatPlay {
                    tag,
                    request: Box::new(PlayRequest::Pcm(Box::new(player))),
                    overlay: request.options.overlay,
                    gain,
                    play_id: request.play_id,
                    duration_cap_ms: request.options.duration_ms,
                    reply,
                }
            })
            .await
        {
            Some(outcome) => outcome,
            None => Err("the seat's room did not start the playback".to_string()),
        };
    }
    let (sender, receiver) = tokio::sync::oneshot::channel();
    if !media.control(
        &request.call_id,
        MediaControl::PlayAudio {
            toward_a: request.toward_a,
            request: Box::new(PlayRequest::Pcm(Box::new(player))),
            overlay: request.options.overlay,
            gain,
            duration_cap_ms: request.options.duration_ms,
            play_id: request.play_id,
            // The fetch always waits for the actor's verdict — unlike a synchronous start, there is
            // no control response left to carry a rejection, so the only way an over-cap overlay can
            // be reported at all is through this reply turning into a `PlayFinished{Error}`.
            reply: Some(sender),
            fetch: Some(request.state.clone()),
        },
    ) {
        return Err("call has no media-processing actor".to_string());
    }
    match crate::mailbox::actor_reply(receiver).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error.to_string()),
        Err(error) => Err(format!(
            "media actor gave no answer ({error}) before the playback started"
        )),
    }
}

/// Parse a WAV buffer for playback. Every source that yields bytes — inline blob, host file,
/// fetched body — validates through this one point, so a malformed buffer is a typed error rather
/// than something each source handles its own way.
pub(super) fn parse_prompt_wav(bytes: &[u8]) -> Result<ResolvedPlaySource, WavError> {
    WavSource::parse(bytes).map(|source| {
        ResolvedPlaySource::Pcm(crate::prompt_cache::CachedPrompt {
            mono: source.to_mono(),
            sample_rate_hz: source.sample_rate_hz(),
        })
    })
}

#[cfg(test)]
impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Register a pending URL fetch by hand, in `state`, for a test of the cancel.
    pub(super) fn insert_pending_fetch_for_test(
        &self,
        client: ClientId,
        call_id: &str,
        play_id: u64,
        state: u8,
    ) -> Arc<std::sync::atomic::AtomicU8> {
        let state = Arc::new(std::sync::atomic::AtomicU8::new(state));
        self.pending_fetches.insert(
            play_id,
            PendingFetch {
                call_id: call_id.to_string(),
                from_tag: "a".to_string(),
                to_tag: None,
                client,
                abort: None,
                state: state.clone(),
            },
        );
        state
    }

    /// Cancel every pending fetch of `call_id` as stopped (the detach and the call-wide stop do).
    pub(super) fn cancel_fetches_for_test(&self, call_id: &str) -> usize {
        self.cancel_pending_fetches_for_call(call_id, PlayEndReason::Stopped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media_pipeline::{FETCH_CANCELLED, FETCH_HANDED, FETCH_PENDING};
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicU8, Ordering};

    #[test]
    fn a_controller_play_id_never_reaches_the_engines_range() {
        use crate::media_pipeline::ENGINE_PLAY_IDS;
        assert_eq!(super::controller_play_id(1), 1);
        assert_eq!(super::controller_play_id(2), 2);
        assert_eq!(
            super::controller_play_id(ENGINE_PLAY_IDS - 1),
            ENGINE_PLAY_IDS - 1
        );
        assert_eq!(super::controller_play_id(ENGINE_PLAY_IDS), 1);
        assert_eq!(super::controller_play_id(u64::MAX), 1);
        assert_eq!(super::controller_play_id(0), 2);
    }

    #[test]
    fn a_start_is_claimed_once_and_never_after_a_cancel() {
        let pending = AtomicU8::new(FETCH_PENDING);
        assert!(claim_fetch_start(&pending));
        assert_eq!(pending.load(Ordering::Acquire), FETCH_HANDED);
        assert!(!claim_fetch_start(&pending), "a second claim loses");
        let cancelled = AtomicU8::new(FETCH_CANCELLED);
        assert!(!claim_fetch_start(&cancelled));
        assert_eq!(cancelled.load(Ordering::Acquire), FETCH_CANCELLED);
    }

    /// A WAV of 160 silent 8 kHz samples, served once over HTTP on loopback.
    fn serve_wav() -> std::net::SocketAddr {
        let mut wav = Vec::new();
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&(36u32 + 320).to_le_bytes());
        wav.extend_from_slice(b"WAVEfmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes());
        wav.extend_from_slice(&8000u32.to_le_bytes());
        wav.extend_from_slice(&16_000u32.to_le_bytes());
        wav.extend_from_slice(&2u16.to_le_bytes());
        wav.extend_from_slice(&16u16.to_le_bytes());
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&320u32.to_le_bytes());
        wav.extend_from_slice(&[0u8; 320]);
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let address = listener.local_addr().expect("address");
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: audio/wav\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    wav.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&wav);
            }
        });
        address
    }

    fn request_for(address: std::net::SocketAddr, state: u8) -> MediaFetchRequest {
        MediaFetchRequest {
            client: ClientId(1),
            call_id: "no-such-call".to_string(),
            from_tag: "a".to_string(),
            to_tag: None,
            url: format!("http://{address}/prompt.wav"),
            toward_a: true,
            options: PlayOptions::default(),
            repeat: PcmRepeat::Times(0),
            start_pos_ms: 0,
            play_id: 7,
            seat: None,
            state: Arc::new(AtomicU8::new(state)),
        }
    }

    async fn run_fetch(state: u8) -> (Result<(), String>, u8) {
        let engine = Engine::new(siphon_rtp_datapath::udp::UdpLoopbackDatapath::new());
        let tls = engine.ws_tls_client_config().expect("tls config");
        let request = request_for(serve_wav(), state);
        let outcome = fetch_and_start(
            &Arc::new(MediaRegistry::default()),
            &Arc::new(ConferenceRegistry::default()),
            &MediaFetchLimits::default(),
            tls,
            &request,
        )
        .await;
        (outcome, request.state.load(Ordering::Acquire))
    }

    #[tokio::test]
    async fn a_fetch_cancelled_while_its_bytes_arrived_hands_nothing_to_the_actor() {
        // With no call behind it a hand-over fails ("no such call"); a cancelled fetch never gets
        // that far, and says nothing.
        let (outcome, state) = run_fetch(FETCH_CANCELLED).await;
        assert_eq!(outcome, Ok(()), "a cancelled fetch ends silently");
        assert_eq!(state, FETCH_CANCELLED);
    }

    #[tokio::test]
    async fn a_pending_fetch_is_handed_to_the_actor() {
        let (outcome, state) = run_fetch(FETCH_PENDING).await;
        assert!(outcome.is_err(), "the hand-over was attempted: {outcome:?}");
        assert_eq!(state, FETCH_HANDED);
    }
}
