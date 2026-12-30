//! WebSocket tees: send-only streaming of a relaying call's decoded audio.

use siphon_rtp_datapath::Datapath;
use siphon_rtp_media::bridge::protocol::MediaFormat;
use siphon_rtp_media::bridge::ws::end_in_background;
use siphon_rtp_proto::{
    validate_ws_tee_stream_id, CmdResult, Command, Event, ProfileFlags, WsTeeDirection,
    WsTeeEndReason, MAX_WS_TEES_PER_CALL,
};
use std::sync::Arc;

use crate::media_pipeline::{MediaControl, RawTee};

use super::record::pcm_rate_of;
use super::{
    error_result, ok_empty, unknown_call, ClientId, Engine, PipelineKind, PromoteMode,
    PromotionReason,
};

pub(super) mod bridge_tap;

mod join_carry;

pub(super) use bridge_tap::BridgeTap;

pub(super) struct WsTee {
    /// The tee's stream id — the event correlator, and what the consumer sees in `start`. The
    /// caller's `stream_id` for a named tee, `tee-<call>` for the default one.
    pub(super) stream_id: String,
    /// Which of the call's tees this is: the caller's `stream_id`, or `None` for the default tee.
    /// Attach, replace and detach address a tee by it.
    pub(super) slot: Option<String>,
    /// The label on every sink and bridge tap this tee attached. Unique per attach, unlike the
    /// stream id, which a call's replacement tee reuses: the new tee's taps go on before the old
    /// one's come off, so removing the old tee by a shared label would take the new one's with it.
    pub(super) tap_tag: String,
    /// The call's offerer tag and owning control client, copied here at attach time: teardown runs
    /// *after* `delete` has already removed the call from the registry, so the end event cannot look
    /// them up any more.
    from_tag: String,
    owner: ClientId,
    /// The frame assembler's counters; read at teardown for the `frames_sent` / `frames_dropped` on
    /// [`Event::WsTeeEnded`], and the assembler itself for a single-call tee's re-tap.
    pub(super) counters: TeeCounters,
    /// Several calls feeding this one tee (SIPREC): their mixer and where each source is. The key
    /// this tee is registered under is source 0.
    pub(super) multi: Option<super::multi_source::MultiSourceFeed>,
    /// Which legs carry a sink for this tee (`true` = leg A / caller), so detach targets exactly them.
    tapped_legs: Vec<bool>,
    /// What a join of a two-party host did to this tee's sinks (`join_carry`).
    joined: join_carry::JoinedTee,
    /// The L16 rate the tee announced in `start`. Every re-tap converts into this one, whatever the
    /// legs negotiate afterwards: the consumer was told a format, and the stream keeps it.
    wire_rate: u32,
    /// The transport task (dial → `start` → drain). On an end the engine causes it is told to stop
    /// ([`Self::stop`]), closes the stream itself and is aborted only past the end bound; it emits
    /// [`Event::WsTeeEnded`] itself when the *server* ends the stream first.
    pub(super) transport: tokio::task::JoinHandle<()>,
    /// Tells the transport the engine is ending the stream, so it sends the Close itself; dropped
    /// with the tee (and so with the engine) it does the same.
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    /// Set once an end event has been emitted for this tee, so the controller sees exactly one
    /// `ws_tee_ended` whether the server or the detach won the race.
    ended: Arc<std::sync::atomic::AtomicBool>,
    /// On a crypto-bridged call: each tapped endpoint and the task decoding its plaintext for the
    /// tee (see [`run_bridge_tee_decoder`]). Empty on a pipeline call, whose sinks sit on the actor's
    /// own post-decode fan-out.
    bridge_taps: Vec<BridgeTap>,
}

impl WsTee {
    /// The legs a removal of this tee's sinks addresses: the ones it taps, and one more removal when
    /// only the lender's party of a join's relay carries a sink of it (the host's route reaches both
    /// parties with any tagged removal).
    fn removal_legs(&self) -> Vec<bool> {
        let mut legs = self.tapped_legs.clone();
        if legs.is_empty() && self.joined.lent {
            legs.push(true);
        }
        legs
    }

    /// Whether the tee's transport already ended on its own (the server closed, stopped or failed)
    /// and reported it. Such a tee streams nothing and is only waiting to be reaped
    /// ([`Engine::reap_ended_ws_tees`]), so the bound, the gauge and the hold ignore it.
    pub(super) fn has_ended(&self) -> bool {
        self.ended.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Serialises tee attaches on one call. An attach checks the per-call bound and its slot at the
/// start, then dials a server (up to seconds) and only then registers the tee, so without this two
/// concurrent attaches both pass the check and the bound, or one slot, is exceeded. Held for the
/// whole attach; the map entry is dropped with the last holder or waiter.
pub(super) struct TeeAttachGate {
    gates: Arc<dashmap::DashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    call_id: String,
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for TeeAttachGate {
    fn drop(&mut self) {
        // Release first, so the map holds the only reference left when nobody else is waiting.
        self.guard.take();
        self.gates
            .remove_if(&self.call_id, |_, gate| Arc::strong_count(gate) == 1);
    }
}

/// A tee that has dialled and is about to tap a call: enough for a takeover that marks the call
/// meanwhile to put the bot on the channel it replaces from the tee's first frame.
pub(super) struct PendingTee {
    pub(super) tap_tag: String,
    /// Which channels the tee taps: (caller, callee).
    pub(super) taps: (bool, bool),
    pub(super) mixer: TeeMixerHandle,
    pub(super) wire_rate: u32,
}

/// Removes a [`PendingTee`] when the attach ends, however it ends.
pub(super) struct PendingTeeGuard {
    pending: Arc<dashmap::DashMap<String, Vec<PendingTee>>>,
    call_id: String,
    tap_tag: String,
}

impl Drop for PendingTeeGuard {
    fn drop(&mut self) {
        if let Some(mut tees) = self.pending.get_mut(&self.call_id) {
            tees.retain(|tee| tee.tap_tag != self.tap_tag);
        }
        self.pending
            .remove_if(&self.call_id, |_, tees| tees.is_empty());
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Record a tee that is about to tap the call, synchronously, so a takeover that reads the pending
    /// tees after marking the call sees it. Removed when the guard drops.
    fn register_pending_tee(
        &self,
        call_id: &str,
        tap_tag: &str,
        mixer: &TeeMixerHandle,
        wire_rate: u32,
        taps: (bool, bool),
    ) -> PendingTeeGuard {
        self.pending_tees
            .entry(call_id.to_string())
            .or_default()
            .push(PendingTee {
                tap_tag: tap_tag.to_string(),
                taps,
                mixer: mixer.clone(),
                wire_rate,
            });
        PendingTeeGuard {
            pending: self.pending_tees.clone(),
            call_id: call_id.to_string(),
            tap_tag: tap_tag.to_string(),
        }
    }

    /// The labels of the tees pending on `call_id` (dialled, not yet registered).
    pub(super) fn pending_tee_tags(&self, call_id: &str) -> Vec<String> {
        self.pending_tees
            .get(call_id)
            .map(|tees| tees.iter().map(|tee| tee.tap_tag.clone()).collect())
            .unwrap_or_default()
    }

    /// Whether a tee labelled `tag` is still being attached or is registered on `call_id`.
    pub(super) fn tee_is_pending_or_registered(&self, call_id: &str, tag: &str) -> bool {
        self.pending_tees
            .get(call_id)
            .is_some_and(|tees| tees.iter().any(|tee| tee.tap_tag == tag))
            || self
                .ws_tees
                .get(call_id)
                .is_some_and(|tees| tees.iter().any(|tee| tee.tap_tag == tag))
    }

    /// Take the call's tee-attach gate, reap the call's tees that ended on their own, and check the
    /// bound and the slot: what every tee attach does first, under one lock so the answer stays true
    /// until the new tee is registered.
    ///
    /// The gate is keyed by the call, so a multi-source tee (registered under its first source) is
    /// serialised against that call's attaches only, not against its other sources. A gate entry is
    /// created by an attach on a call that does not exist and removed when that attach ends; it cannot
    /// outlive its holder.
    pub(super) async fn begin_tee_attach(
        &self,
        call_id: &str,
        slot: Option<&str>,
    ) -> Result<TeeAttachGate, String> {
        let gate = self.tee_gate(call_id);
        let held = self.gate_held(call_id, gate.lock_owned().await);
        self.reap_ended_tees_of(call_id).await;
        self.check_tee_slot(call_id, slot)?;
        Ok(held)
    }

    /// The call's gate, created on first use.
    fn tee_gate(&self, call_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.tee_attach_gates
            .entry(call_id.to_string())
            .or_default()
            .clone()
    }

    /// Wrap a locked gate so it releases (and drops its map entry) when the attach is done.
    fn gate_held(&self, call_id: &str, guard: tokio::sync::OwnedMutexGuard<()>) -> TeeAttachGate {
        TeeAttachGate {
            gates: self.tee_attach_gates.clone(),
            call_id: call_id.to_string(),
            guard: Some(guard),
        }
    }

    /// Test hook: hold the call's gate the way an attach in flight does.
    #[cfg(test)]
    pub(super) async fn hold_tee_attach_for_test(&self, call_id: &str) -> TeeAttachGate {
        let guard = self.tee_gate(call_id).lock_owned().await;
        self.gate_held(call_id, guard)
    }

    /// The sinks that carry the bot into the callee channel of the call's tees while the taken party
    /// hears it: one per tee that taps the callee leg (all of them, or only the one labelled `only`),
    /// each feeding the tee's own frame assembler under the tee's own label. The tee's callee fork
    /// (or, on a crypto bridge, its tap on the other party's plaintext) stops offering the other
    /// party's voice while the sink is on the actor; the caller channel stays the taken party's own.
    pub(super) fn tee_heard_sinks(
        &self,
        call_id: &str,
        party: siphon_rtp_proto::TakeoverParty,
        party_rate: u32,
        only: Option<&str>,
    ) -> Result<crate::media_pipeline::HeardSinks, String> {
        use siphon_rtp_media::bridge::tee::{TeeChannel, WsTeeSink};
        // The channel the bot replaces, and the leg a tee taps it from: the other party's.
        let replaced = super::takeover::actor::replaced_channel(party);
        let replaced_leg_is_a = replaced == TeeChannel::Caller;
        let mut heard: crate::media_pipeline::HeardSinks = Vec::new();
        // Tees that dialled and are not registered yet count too: a takeover marks the call and then
        // reads here, and a tee writes its record before it looks at the mark, so none is missed.
        if let Some(pending) = self.pending_tees.get(call_id) {
            for tee in pending
                .iter()
                .filter(|tee| only.is_none_or(|tag| tag == tee.tap_tag))
                .filter(|tee| match replaced {
                    TeeChannel::Caller => tee.taps.0,
                    TeeChannel::Callee => tee.taps.1,
                })
            {
                let resampler = siphon_rtp_media::bridge::wire_resampler(party_rate, tee.wire_rate)
                    .map_err(|error| format!("a tee cannot take the bot's audio: {error}"))?;
                heard.push((
                    tee.tap_tag.clone(),
                    Box::new(WsTeeSink::new(
                        replaced,
                        tee.mixer.clone(),
                        tee.tap_tag.clone(),
                        resampler,
                    )),
                ));
            }
        }
        let Some(tees) = self.ws_tees.get(call_id) else {
            return Ok(heard);
        };
        for tee in tees.iter() {
            if heard.iter().any(|(tag, _)| *tag == tee.tap_tag) {
                continue;
            }
            let TeeCounters::Mixer(mixer) = &tee.counters else {
                continue;
            };
            if tee.has_ended()
                || !tee.tapped_legs.contains(&replaced_leg_is_a)
                || only.is_some_and(|tag| tag != tee.tap_tag)
            {
                continue;
            }
            let resampler = siphon_rtp_media::bridge::wire_resampler(party_rate, tee.wire_rate)
                .map_err(|error| format!("a tee cannot take the bot's audio: {error}"))?;
            heard.push((
                tee.tap_tag.clone(),
                Box::new(WsTeeSink::new(
                    replaced,
                    mixer.clone(),
                    tee.tap_tag.clone(),
                    resampler,
                )),
            ));
        }
        Ok(heard)
    }

    /// Remove every tee whose transport ended on its own: take its taps off the call, wait for its
    /// task, and release the userspace hold when it was the last pipeline tee, exactly as a detach
    /// does (the end event was already sent by the transport, so none is repeated). Run by the idle
    /// sweep, so a dead tee never keeps a slot, the hold or a gauge count for long.
    ///
    /// A call whose attach is in flight is **skipped** (its gate is taken without waiting): the attach
    /// is between taking the call's hold and registering its tee, and a reap there could demote the
    /// call under the tee being added. The next sweep, or that attach itself, reaps it.
    pub(super) async fn reap_ended_ws_tees(&self) {
        let calls: Vec<String> = self
            .ws_tees
            .iter()
            .filter(|entry| entry.value().iter().any(WsTee::has_ended))
            .map(|entry| entry.key().clone())
            .collect();
        for call_id in calls {
            self.reap_ended_tees_if_idle(&call_id).await;
        }
    }

    /// [`Self::reap_ended_ws_tees`] for one call, skipped while an attach holds the call's gate.
    async fn reap_ended_tees_if_idle(&self, call_id: &str) {
        let Ok(guard) = self.tee_gate(call_id).try_lock_owned() else {
            // Nothing was taken from the map by this path alone: the holder's drop removes the entry.
            return;
        };
        let _held = self.gate_held(call_id, guard);
        self.reap_ended_tees_of(call_id).await;
    }

    /// Reap the call's ended tees. The caller holds the call's gate.
    async fn reap_ended_tees_of(&self, call_id: &str) {
        let ended: Vec<Option<String>> = self
            .ws_tees
            .get(call_id)
            .map(|tees| {
                tees.iter()
                    .filter(|tee| tee.has_ended())
                    .map(|tee| tee.slot.clone())
                    .collect()
            })
            .unwrap_or_default();
        for slot in ended {
            self.end_ws_tee(call_id, slot.as_deref(), WsTeeEndReason::CallEnded, true)
                .await;
        }
    }

    /// [`Command::AttachWsTee`]: one call's own tee, or one fed by several calls when
    /// `additional_sources` is given.
    pub(super) async fn attach_ws_tee_command(
        &self,
        client: ClientId,
        command: Command,
    ) -> CmdResult {
        let Command::AttachWsTee {
            call_id,
            ws_uri,
            direction,
            channels,
            sample_rate,
            additional_sources,
            stream_id,
            ..
        } = command
        else {
            return error_result("attach_ws_tee", &"not an attach_ws_tee command");
        };
        let slot = default_slot_alias(&call_id, stream_id.as_deref());
        let shape = (direction, channels, sample_rate);
        if additional_sources.is_empty() {
            self.attach_ws_tee(client, &call_id, slot, &ws_uri, shape)
                .await
        } else {
            self.attach_multi_source_ws_tee(
                client,
                &call_id,
                slot,
                &additional_sources,
                &ws_uri,
                shape,
            )
            .await
        }
    }

    /// Attach a **WebSocket tee** to an established call ([`Command::AttachWsTee`]): stream the call's
    /// decoded audio to a WS server *while it keeps relaying*.
    ///
    /// The tee is a [`siphon_rtp_media::fanout::MediaSink`] on the same post-decode tap SIPREC forking
    /// uses, so one decode of each stream feeds the peer, the recorder, any SIPREC fork **and** the WS
    /// consumer — never a second [`siphon_rtp_media::leg::MediaLeg`] (two jitter buffers on one stream
    /// make two different concealment decisions, and the consumer would hear artefacts the call never
    /// had). A plain in-kernel relay is promoted to a **relay-only** media call for the tee's
    /// lifetime and demoted again on detach: it forwards every packet exactly as it arrived and
    /// decodes a copy for the tee beside the forward, so the tee never changes what the far party
    /// receives, and a frame it cannot decode is counted in its `frames_dropped` instead of being
    /// dropped from the call.
    ///
    /// This is *not* `ProfileFlags::ws_uri`: takeover makes the WS server leg A's far side and leaves
    /// A↔B unwired, while a tee is send-only and additive. A takeover call therefore cannot be teed —
    /// its media never reaches the media pipeline — and is rejected rather than silently ignored.
    pub(super) async fn attach_ws_tee(
        &self,
        client: ClientId,
        call_id: &str,
        slot: Option<&str>,
        ws_uri: &str,
        (direction, channels, sample_rate): (WsTeeDirection, Option<u8>, Option<u32>),
    ) -> CmdResult {
        if self.owned_call(client, call_id, |_| ()).is_none() {
            return unknown_call(call_id);
        }
        match self
            .start_ws_tee(call_id, slot, ws_uri, direction, channels, sample_rate)
            .await
        {
            Ok(()) => ok_empty(),
            Err(reason) => error_result("attach_ws_tee", &reason),
        }
    }

    /// Stand a tee up on `call_id` (shared by [`Self::attach_ws_tee`] and the `ProfileFlags::ws_tee`
    /// answer-time path, which has already validated ownership).
    ///
    /// `sample_rate` is the requested L16 wire rate, independent of either leg's codec rate; `None`
    /// follows the tapped leg's own PCM rate. It is validated before the call is promoted, before the
    /// server is dialled and before a single sink is attached, so a bad rate leaves the relay exactly
    /// as it was.
    async fn start_ws_tee(
        &self,
        call_id: &str,
        slot: Option<&str>,
        ws_uri: &str,
        direction: WsTeeDirection,
        channels: Option<u8>,
        sample_rate: Option<u32>,
    ) -> Result<(), String> {
        use siphon_rtp_media::bridge::protocol::{Encoding, Endianness};
        use siphon_rtp_media::bridge::tee::plan_ws_tee;
        use siphon_rtp_media::bridge::wire_rate::validate_wire_sample_rate;

        // The id and the per-call bound come first: they are cheap, and a refusal here leaves the
        // call, the relay and the network exactly as they were. The gate keeps them true until this
        // tee is registered.
        let _gate = self.begin_tee_attach(call_id, slot).await?;

        // A WS-takeover call's media is bridged to its own server and never reaches the pipeline, and a
        // secure (SRTP-bridge) call's Redirect path is crypto-only — neither has a fan-out to tap.
        // Reject clearly instead of attaching a sink that would never fire (mirrors `subscribe_request`).
        let pipeline = self
            .owned_call_internal(call_id, |call| call.pipeline)
            .ok_or_else(|| "call no longer exists".to_string())?;
        if self.is_secondary_tee_source(call_id) {
            return Err(
                "the call is a source of a multi-source WebSocket tee, which holds it; detach \
                 that tee first"
                    .to_string(),
            );
        }
        if self.ws.is_ws_call(call_id) || pipeline == PipelineKind::Ws {
            return Err(
                "a WebSocket-takeover call (ws_uri) has no relay path to tee; use one or the other"
                    .to_string(),
            );
        }
        // Which legs feed the tee. A single-leg (offer-only / local-answer) call has no callee, so a
        // `both` request degrades to the caller's monologue rather than stalling on a channel that
        // will never produce a frame (a stereo frame needs *both* rings full). A callee exists only
        // once a far leg has an answered peer address — the discriminator that works *before* promotion
        // (the media registry's equal-endpoints test only exists once an actor is up), and it covers
        // both single-leg shapes: `answer_local` has no far leg at all, an unanswered offer has one
        // with no peer.
        let (near_codec, far_codec, two_leg) = self
            .owned_call_internal(call_id, |call| {
                (
                    call.near_codec.clone(),
                    call.far_codec.clone(),
                    call.far
                        .as_ref()
                        .is_some_and(|far| far.remote_rtp.is_some()),
                )
            })
            .ok_or_else(|| "call no longer exists".to_string())?;
        let (tap_caller, tap_callee) = match direction {
            WsTeeDirection::Caller => (true, false),
            WsTeeDirection::Callee => (false, true),
            WsTeeDirection::Both => (true, two_leg),
        };
        if tap_callee && !two_leg {
            return Err("the call has no callee leg to tee".to_string());
        }
        let stereo_source = tap_caller && tap_callee;

        // The default wire rate is the *caller* leg's decoded PCM rate (the RTP clock is not it —
        // G.722 samples at 16 kHz and clocks RTP at 8 kHz, RFC 3551 §4.5.2), so the common case (both
        // legs on one codec) needs no conversion at all. A callee-only tee follows the callee's rate
        // instead. A controller-requested `sample_rate` overrides both: it is the rate the consumer
        // wants to receive, and every tapped leg is resampled into it.
        let caller_rate = near_codec.as_ref().map(pcm_rate_of).transpose()?;
        let callee_rate = far_codec.as_ref().map(pcm_rate_of).transpose()?;
        let default_wire_rate = if tap_caller {
            caller_rate.ok_or_else(|| "the caller leg has no negotiated codec".to_string())?
        } else {
            callee_rate.ok_or_else(|| "the callee leg has no negotiated codec".to_string())?
        };
        let wire_rate = match sample_rate {
            Some(requested) => {
                validate_wire_sample_rate(requested).map_err(|error| error.to_string())?
            }
            None => default_wire_rate,
        };
        let ptime = near_codec
            .as_ref()
            .map_or(20, |codec| codec.ptime_ms.max(1));
        let wire_channels = match channels {
            Some(requested) if stereo_source => requested.clamp(1, 2),
            Some(_) => 1, // a single-leg tee is mono whatever was asked for
            None if stereo_source => 2,
            None => 1,
        };

        let format = MediaFormat {
            encoding: Encoding::L16,
            sample_rate: wire_rate,
            channels: wire_channels,
            bit_depth: 16,
            endianness: Endianness::Little,
            ptime,
        };

        // Build every conversion (and, on a bridge, every decoder) **before** the dial and the
        // promotion, so a rate or codec this engine cannot serve fails while the call is still
        // untouched — no socket to close, no promoted pipeline to demote, no sink to unwind.
        let taps = self.tee_taps(call_id, (tap_caller, tap_callee), wire_rate)?;

        let plan = plan_ws_tee(format, stereo_source, !tap_caller);
        let stream_id = tee_stream_id(call_id, slot);
        let tap_tag = format!(
            "{stream_id}#{}",
            self.next_tee_attach
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );

        // Dial before attaching anything, so a bad URI or a server that never answers fails
        // cleanly with nothing to unwind. Bounded: see `ws_dial`.
        // A joined call holds the join's claim already (the dispatcher took it): the tee's sinks go
        // to the relay that carries the leg.
        let _verb_hold = self.carried_verb_guard(call_id)?;
        let on_join_claim = _verb_hold.is_none();
        let socket = self.dial_ws(call_id, ws_uri).await?;
        // The dial can take seconds, and the end of a call forces its join to end whatever holds the
        // claim: a tee asked for on a join that is gone is refused and its connection closed, never
        // put on a pipeline the claim did not cover.
        if on_join_claim && self.joins.peer_of(call_id).is_none() {
            drop(socket);
            return Err(
                "call-joined: the join ended while the tee was being started; retry".to_string(),
            );
        }

        // While the party is taken, the tee's callee channel is the bot from its first frame. The
        // record goes first, then the look at the call's mark; a takeover marks first, then reads the
        // records and the registered tees. Each side writes before it reads, so at least one sees the
        // other, and a tee only the takeover saw is muted by label when its fork is added. If the
        // view cannot be confirmed the tee is refused: it would carry the parked party's voice.
        let _pending = (tap_caller || tap_callee).then(|| {
            self.register_pending_tee(
                call_id,
                &tap_tag,
                &plan.mixer,
                wire_rate,
                (tap_caller, tap_callee),
            )
        });
        if tap_caller || tap_callee {
            if let Err(reason) = self
                .tee_joins_takeover_view(
                    call_id,
                    &tap_tag,
                    &plan.mixer,
                    wire_rate,
                    (tap_caller, tap_callee),
                )
                .await
            {
                self.tee_leaves_takeover_view_if_taken(call_id, &tap_tag)
                    .await;
                return Err(reason);
            }
        }
        let (tapped_legs, bridge_taps) = match self
            .attach_tee_taps(call_id, &tap_tag, &plan.mixer, taps)
            .await
        {
            Ok(attached) => attached,
            Err(reason) => {
                self.tee_leaves_takeover_view_if_taken(call_id, &tap_tag)
                    .await;
                return Err(reason);
            }
        };

        // Replacing the tee in this slot (and only that one): the new one's taps are on, so the old
        // one's come off now, by their own label. A pipeline tee keeps the call's hold — the new tee
        // took the same one, and releasing it here would demote the call out from under the tee it
        // now carries.
        if self.has_tee_slot(call_id, slot) {
            self.end_ws_tee(
                call_id,
                slot,
                WsTeeEndReason::Detached,
                !bridge_taps.is_empty(),
            )
            .await;
        }
        let announced = self.announce_ws_tee(
            call_id,
            ws_uri,
            TeeShape {
                direction,
                channels: wire_channels,
                sample_rate: wire_rate,
            },
            (
                socket,
                TeeOutput::single(plan),
                (stream_id, slot.map(str::to_string)),
                tap_tag.clone(),
            ),
            (tapped_legs, bridge_taps),
        );
        if announced.is_err() {
            self.tee_leaves_takeover_view_if_taken(call_id, &tap_tag)
                .await;
        }
        announced
    }

    /// What a tee taps on the call as it stands now: one entry per tapped leg with the conversion
    /// into `wire_rate`, and — on a crypto bridge — each leg's decoder. Built from the call's current
    /// codecs, so a re-tap after a renegotiation decodes and resamples what the legs carry *now*.
    /// Nothing is attached here, so a refusal leaves the call untouched.
    fn tee_taps(
        &self,
        call_id: &str,
        (tap_caller, tap_callee): (bool, bool),
        wire_rate: u32,
    ) -> Result<TeeTaps, String> {
        use siphon_rtp_media::bridge::tee::TeeChannel;
        use siphon_rtp_media::bridge::wire_rate::wire_resampler;
        let (pipeline, near_codec, far_codec, near_endpoint, far_endpoint) = self
            .owned_call_internal(call_id, |call| {
                (
                    call.pipeline,
                    call.near_codec.clone(),
                    call.far_codec.clone(),
                    call.near.rtp.id,
                    call.far.as_ref().map(|far| far.rtp.id),
                )
            })
            .ok_or_else(|| "call no longer exists".to_string())?;
        // A crypto *bridge* relays without decoding, so it has no post-decode fan-out to tap. It
        // does hold each party's plaintext between its two transforms — where lawful interception
        // taps too — so the tee takes a copy of that and decodes it in a task of its own. The bridge
        // keeps relaying untouched: nothing is re-keyed and the call is not rebuilt.
        let bridged = pipeline.is_crypto_bridge();
        let mut plan = Vec::new();
        let mut bridge_decoders = Vec::new();
        for (source_a, channel, codec, endpoint, wanted) in [
            (
                true,
                TeeChannel::Caller,
                near_codec.as_ref(),
                Some(near_endpoint),
                tap_caller,
            ),
            (
                false,
                TeeChannel::Callee,
                far_codec.as_ref(),
                far_endpoint,
                tap_callee,
            ),
        ] {
            if !wanted {
                continue;
            }
            let resampler = match codec.map(pcm_rate_of).transpose()? {
                Some(rate) => wire_resampler(rate, wire_rate).map_err(|error| error.to_string())?,
                None => None,
            };
            // On a bridge, each tapped leg is decoded here, so its decoder has to exist before
            // anything is attached — a codec this build cannot decode is a clean refusal. (A relay
            // or transcode leg was already proven decodable by `pcm_rate_of` above.)
            if bridged {
                let (Some(codec), Some(endpoint)) = (codec, endpoint) else {
                    return Err("a tapped leg has no negotiated codec".to_string());
                };
                let decoder = siphon_rtp_codec::factory::decoder_for(codec)
                    .map_err(|error| format!("decode {}: {error}", codec.encoding_name))?;
                bridge_decoders.push((endpoint, decoder, codec.payload_type));
            }
            plan.push((source_a, channel, resampler));
        }
        Ok(TeeTaps {
            bridged,
            plan,
            bridge_decoders,
        })
    }

    /// Put a tee's taps on the call — on the crypto bridge's plaintext, or on the media actor's
    /// post-decode fan-out — feeding `mixer` under `tap_tag`. Returns the tapped legs and the bridge
    /// decoder tasks, which is what detaching them again needs.
    async fn attach_tee_taps(
        &self,
        call_id: &str,
        tap_tag: &str,
        mixer: &TeeMixerHandle,
        taps: TeeTaps,
    ) -> Result<(Vec<bool>, Vec<BridgeTap>), String> {
        use siphon_rtp_media::bridge::tee::WsTeeSink;
        let TeeTaps {
            bridged,
            plan,
            bridge_decoders,
        } = taps;
        let mut bridge_taps = Vec::new();
        let mut tapped_legs = Vec::new();
        if !bridged {
            // A SIPREC subscription (or a pcap recording / DTMF block / interception) may already
            // hold this relay in userspace with a **relay-only** actor; the tee's sinks attach to it
            // and it decodes a copy for them, still forwarding every packet untouched.
            self.attach_pipeline_tee(call_id, tap_tag, mixer, plan, &mut tapped_legs)
                .await?;
            return Ok((tapped_legs, bridge_taps));
        }
        for ((source_a, channel, resampler), (endpoint, decoder, payload_type)) in
            plan.into_iter().zip(bridge_decoders)
        {
            let sink = WsTeeSink::new(channel, mixer.clone(), tap_tag.to_string(), resampler);
            let (packets, received) = flume::bounded(BRIDGE_TAP_QUEUE);
            if !self.bridge.add_plain_tap(endpoint, tap_tag, packets) {
                self.remove_bridge_taps(call_id, tap_tag, bridge_taps).await;
                return Err("the call's crypto bridge is no longer installed".to_string());
            }
            bridge_taps.push(BridgeTap::spawn(
                endpoint,
                received,
                decoder,
                payload_type,
                sink,
            ));
            tapped_legs.push(source_a);
        }
        Ok((tapped_legs, bridge_taps))
    }

    /// Move a call's tee onto the media path an answer just installed (RFC 3264 §8 — the answer to
    /// a re-offer re-installs the call's media path, and the taps the tee had sit on the path it
    /// replaced). The tee keeps its WebSocket, its stream id, its wire format and its channel
    /// mapping; only its taps are rebuilt, from the codecs the legs carry now, so a codec change is
    /// decoded and resampled into the rate the consumer was told. If the call can no longer be
    /// tapped, the tee is ended with [`WsTeeEndReason::CallEnded`] so the controller hears about it
    /// and can re-attach, rather than keeping a stream that will never carry another frame.
    pub(super) async fn retap_ws_tee(&self, call_id: &str) {
        // A tee that already ended on its own has nothing to follow. (Skipped while an attach holds
        // the call's gate: this runs inside the attach's own promotion as well.)
        self.reap_ended_tees_if_idle(call_id).await;
        // Every tee of the call follows the renegotiation, each by its own slot: ending one that
        // cannot follow leaves the others on the new path.
        let slots: Vec<Option<String>> = self
            .ws_tees
            .get(call_id)
            .map(|tees| tees.iter().map(|tee| tee.slot.clone()).collect())
            .unwrap_or_default();
        for slot in slots {
            self.retap_one_ws_tee(call_id, slot.as_deref()).await;
        }
    }

    /// [`Self::retap_ws_tee`] for the tee in `slot`.
    async fn retap_one_ws_tee(&self, call_id: &str, slot: Option<&str>) {
        let Some((tap_tag, wire_rate, mixer, legs, old_bridge_taps)) =
            self.ws_tees.get_mut(call_id).and_then(|mut tees| {
                let tee = tees.iter_mut().find(|tee| tee.slot.as_deref() == slot)?;
                // A multi-source tee follows a renegotiation in `retap_multi_source`.
                let TeeCounters::Mixer(mixer) = &tee.counters else {
                    return None;
                };
                let mixer = mixer.clone();
                tee.joined.lent = false;
                Some((
                    tee.tap_tag.clone(),
                    tee.wire_rate,
                    mixer,
                    std::mem::take(&mut tee.tapped_legs),
                    std::mem::take(&mut tee.bridge_taps),
                ))
            })
        else {
            return;
        };
        let was_bridged = !old_bridge_taps.is_empty();
        // Off the path the answer replaced. A bridge keeps its plain taps across re-registration,
        // and their decoders were built for the old codec; an actor's sinks are re-added under the
        // same label, so the stale ones come off first (the mailbox keeps the order).
        self.remove_bridge_taps(call_id, &tap_tag, old_bridge_taps)
            .await;
        for source_a in &legs {
            self.media.control(
                call_id,
                MediaControl::RemoveForkTagged {
                    source_a: *source_a,
                    tag: tap_tag.clone(),
                },
            );
        }
        let wanted = (legs.contains(&true), legs.contains(&false));
        let attached = match self.tee_taps(call_id, wanted, wire_rate) {
            Ok(taps) => {
                let taps = self.rechannelled(call_id, slot, taps);
                self.attach_tee_taps(call_id, &tap_tag, &mixer, taps).await
            }
            Err(reason) => Err(reason),
        };
        match attached {
            Ok((tapped_legs, bridge_taps)) => {
                let now_bridged = !bridge_taps.is_empty();
                self.settle_retap(call_id, slot, &tap_tag, tapped_legs, bridge_taps)
                    .await;
                // A tee that moved from the media actor onto a bridge needs no decoding pipeline
                // any more; drop its hold (a bridge is never demoted, so this only clears it).
                // Every tee of a bridged call moves together, so the hold is no one's now.
                if now_bridged && !was_bridged {
                    if let Some(mut call) = self.calls.get_mut(call_id) {
                        call.promotion_reasons.remove(&PromotionReason::WsTee);
                    }
                }
                tracing::info!(
                    target: "siphon_rtp::media",
                    call_id,
                    bridged = now_bridged,
                    "ws tee re-tapped after renegotiation"
                );
            }
            Err(reason) => {
                tracing::warn!(
                    target: "siphon_rtp::media",
                    call_id,
                    reason,
                    "ws tee cannot follow the renegotiated media path; ending it"
                );
                self.end_ws_tee(call_id, slot, WsTeeEndReason::CallEnded, true)
                    .await;
            }
        }
    }

    /// Put a re-tapped tee's new taps back on its registry entry. When the tee is gone by now (the
    /// reaper or a detach removed it while the re-tap was between taking the old taps off and
    /// attaching the new ones), nothing owns the new taps: they come off again, and the hold the
    /// re-tap's promotion may have taken is released unless another tee still needs it.
    pub(super) async fn settle_retap(
        &self,
        call_id: &str,
        slot: Option<&str>,
        tap_tag: &str,
        tapped_legs: Vec<bool>,
        bridge_taps: Vec<BridgeTap>,
    ) {
        let leftover = match self.ws_tees.get_mut(call_id) {
            Some(mut tees) => match tees.iter_mut().find(|tee| tee.slot.as_deref() == slot) {
                Some(tee) => {
                    tee.tapped_legs = tapped_legs;
                    tee.bridge_taps = bridge_taps;
                    return;
                }
                None => (tapped_legs, bridge_taps),
            },
            None => (tapped_legs, bridge_taps),
        };
        let (tapped_legs, bridge_taps) = leftover;
        let bridged = !bridge_taps.is_empty();
        self.remove_bridge_taps(call_id, tap_tag, bridge_taps).await;
        for source_a in tapped_legs {
            self.media.control(
                call_id,
                MediaControl::RemoveForkTagged {
                    source_a,
                    tag: tap_tag.to_string(),
                },
            );
        }
        if !bridged && !self.call_still_held_by_a_tee(call_id) {
            self.release_userspace_hold(call_id, PromotionReason::WsTee)
                .await;
        }
        tracing::debug!(
            target: "siphon_rtp::media",
            call_id,
            "ws tee ended while it was re-tapped; its new taps were removed"
        );
    }

    /// Attach a tee's sinks to the call's media actor, holding the call in userspace for the tee's
    /// lifetime.
    async fn attach_pipeline_tee(
        &self,
        call_id: &str,
        tap_tag: &str,
        mixer: &TeeMixerHandle,
        tap_plan: Vec<TapPlan>,
        tapped_legs: &mut Vec<bool>,
    ) -> Result<(), String> {
        use siphon_rtp_media::bridge::tee::WsTeeSink;
        // Hold the call in userspace for the tee's lifetime. A plain relay is promoted
        // **relay-only**: it keeps forwarding every packet as it arrived, and decodes a copy for the
        // tee beside the forward, so a frame the tee cannot decode costs the tee and not the call.
        // A call that already decodes (a transcode, a prompt, echo) feeds the tee from its own decode.
        self.hold_in_userspace(call_id, PromotionReason::WsTee, PromoteMode::RelayOnly)
            .await?;

        // Attach one sink per tapped leg, carrying the conversion into the wire rate built above.
        for (source_a, channel, resampler) in tap_plan {
            let sink = WsTeeSink::new(channel, mixer.clone(), tap_tag.to_string(), resampler);
            if !self.media.control(
                call_id,
                MediaControl::AddFork {
                    source_a,
                    sink: Box::new(sink),
                },
            ) {
                // Unwind: drop whatever we already attached and release the hold.
                for attached in tapped_legs.iter() {
                    self.media.control(
                        call_id,
                        MediaControl::RemoveForkTagged {
                            source_a: *attached,
                            tag: tap_tag.to_string(),
                        },
                    );
                }
                // Another tee of the call may still need the hold this attach joined.
                if !self.call_still_held_by_a_tee(call_id) {
                    self.release_userspace_hold(call_id, PromotionReason::WsTee)
                        .await;
                }
                return Err("media actor unavailable".to_string());
            }
            tapped_legs.push(source_a);
        }

        Ok(())
    }

    /// Announce a tee whose sinks are attached, start its transport, and register it: shared by the
    /// pipeline and the bridge paths, which differ only in where the audio comes from.
    pub(super) fn announce_ws_tee(
        &self,
        call_id: &str,
        ws_uri: &str,
        shape: TeeShape,
        (socket, plan, (stream_id, slot), tap_tag): (
            TeeSocket,
            TeeOutput,
            (String, Option<String>),
            String,
        ),
        (tapped_legs, bridge_taps): (Vec<bool>, Vec<BridgeTap>),
    ) -> Result<(), String> {
        use siphon_rtp_media::bridge::tee::tee_start_message;
        let TeeShape {
            direction,
            channels: wire_channels,
            sample_rate: wire_rate,
        } = shape;
        let (owner, from_tag) = self
            .owned_call_internal(call_id, |call| (call.owner, call.from_tag.clone()))
            .ok_or_else(|| "call no longer exists".to_string())?;
        // Announced before the transport task is spawned, for the same reason the takeover bridge is
        // (see `setup_ws_bridge`): the task can end — a server that closes on the handshake — before
        // a later announcement would have been enqueued, and `ws_tee_ended` for a stream that was
        // never announced started is not something a consumer keyed on `ws_tee_started` can act on.
        self.emit_call_event(
            call_id,
            Event::WsTeeStarted {
                call_id: call_id.to_string(),
                from_tag: from_tag.clone(),
                stream_id: stream_id.clone(),
                ws_uri: ws_uri.to_string(),
                direction,
                channels: wire_channels,
                sample_rate: wire_rate,
            },
        );
        let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // The server is told the SIP call id; the stream id is what differs between two scopes.
        let start = tee_start_message(
            &stream_id,
            super::scope::call_id(call_id),
            plan.format,
            plan.tracks.clone(),
        );
        let (stop, stop_signal) = tokio::sync::oneshot::channel();
        let transport = {
            let events = self.event_sink(owner);
            let frames = plan.frames;
            let recycle = plan.recycle;
            let counters = plan.counters.clone();
            let call_id = call_id.to_string();
            let from_tag = from_tag.clone();
            let stream_id = stream_id.clone();
            let ended = ended.clone();
            tokio::spawn(async move {
                let outcome = siphon_rtp_media::bridge::run_ws_tee(
                    socket,
                    start,
                    frames,
                    recycle,
                    stop_signal,
                )
                .await;
                let reason = match outcome {
                    Ok(siphon_rtp_media::bridge::TeeEndReason::ServerClosed) => {
                        WsTeeEndReason::ServerClosed
                    }
                    Ok(siphon_rtp_media::bridge::TeeEndReason::ServerStopped) => {
                        WsTeeEndReason::ServerStopped
                    }
                    Ok(siphon_rtp_media::bridge::TeeEndReason::CallEnded) => {
                        WsTeeEndReason::CallEnded
                    }
                    Err(error) => {
                        tracing::debug!(%error, call_id, "ws tee transport ended with an error");
                        WsTeeEndReason::TransportError
                    }
                };
                // The server (or the transport) ended it first — report that, once.
                emit_ws_tee_ended(
                    events.as_ref(),
                    &ended,
                    &call_id,
                    &from_tag,
                    &stream_id,
                    reason,
                    &counters,
                );
            })
        };

        self.ws_tees
            .entry(call_id.to_string())
            .or_default()
            .push(WsTee {
                stream_id,
                slot,
                tap_tag,
                from_tag,
                owner,
                counters: plan.counters,
                multi: plan.multi,
                tapped_legs,
                joined: Default::default(),
                wire_rate,
                transport,
                stop: Some(stop),
                ended,
                bridge_taps,
            });
        tracing::info!(
            target: "siphon_rtp::media",
            call_id,
            ws_uri,
            channels = wire_channels,
            sample_rate = wire_rate,
            "ws tee attached"
        );
        Ok(())
    }

    /// Re-attach every answered SIPREC subscription's raw tees to the call's (new) media actor, one
    /// per accepted stream from that stream's own endpoint toward its own SRS address. A subscription
    /// still awaiting its `subscribe_answer` has no SRS address yet — nothing to re-attach;
    /// `subscribe_answer` installs it on whichever actor is up by then. A declined stream (no
    /// address) has no tee to restore.
    pub(super) fn reattach_subscription_raw_tees(&self, call_id: &str) {
        let tees: Vec<(bool, RawTee)> = self
            .subscriptions
            .get(call_id)
            .map(|list| {
                list.iter()
                    .flat_map(|subscription| subscription.legs.iter())
                    .filter(|leg| !leg.source_gone)
                    .filter_map(|leg| {
                        let srs_dst = leg.srs_rtp?;
                        Some((
                            leg.source_a,
                            RawTee {
                                subscriber_endpoint: leg.endpoint.id,
                                srs_dst,
                            },
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        for (source_a, tee) in tees {
            self.media
                .control(call_id, MediaControl::AddRawTee { source_a, tee });
        }
    }

    /// Apply `ProfileFlags::ws_tee` after an `answer` / `answer_local` succeeded — the declarative twin
    /// of [`Command::AttachWsTee`], so a controller gets a teed call in one round-trip. Attaching only
    /// *after* the answer means the call's media path (and therefore the fan-out to tap) exists.
    ///
    /// A failing tee fails the answer, rather than returning a call that silently is not being streamed:
    /// the controller asked for both, so half of it is not success. The answer's own SDP is preserved on
    /// the success path untouched.
    pub(super) async fn apply_profile_ws_tee(
        &self,
        call_id: &str,
        profile: &ProfileFlags,
        result: CmdResult,
    ) -> CmdResult {
        let Some(ws_tee) = profile.ws_tee.as_deref() else {
            return result;
        };
        if matches!(result, CmdResult::Error { .. }) {
            return result;
        }
        match self
            .start_ws_tee(
                call_id,
                None,
                ws_tee,
                profile.ws_tee_direction.unwrap_or_default(),
                profile.ws_tee_channels,
                profile.ws_tee_sample_rate,
            )
            .await
        {
            Ok(()) => result,
            Err(reason) => error_result("ws_tee", &reason),
        }
    }

    /// Detach one of a call's WebSocket tees ([`Command::DetachWsTee`]): the one named `stream_id`,
    /// or the default tee when none is named. Idempotent — detaching a tee the call does not have (an
    /// id it never attached, or a call with no tee at all) succeeds, so a controller may call it
    /// unconditionally on hangup.
    pub(super) async fn detach_ws_tee(
        &self,
        client: ClientId,
        call_id: &str,
        stream_id: Option<&str>,
    ) -> CmdResult {
        if self.owned_call(client, call_id, |_| ()).is_none() {
            return unknown_call(call_id);
        }
        // The default tee's own id is checked first, as on attach: a call id outside the stream id
        // character set (`<id>@<host>`) announces an id that set would refuse.
        let slot = default_slot_alias(call_id, stream_id);
        if let Some(id) = slot {
            if let Err(error) = validate_ws_tee_stream_id(id) {
                return error_result("detach_ws_tee", &error);
            }
        }
        self.end_ws_tee(call_id, slot, WsTeeEndReason::Detached, true)
            .await;
        ok_empty()
    }

    /// Refuse a tee attach that names a bad `stream_id`, or that would put a new tee past
    /// [`MAX_WS_TEES_PER_CALL`] on the call. Replacing the tee in an existing slot never counts
    /// against the bound.
    ///
    /// A multi-source tee takes its source calls' holds for itself, so a call carries it **alone**:
    /// a single-call tee in another slot on the same call is refused rather than sharing a hold the
    /// two would release out from under each other.
    pub(super) fn check_tee_slot(&self, call_id: &str, slot: Option<&str>) -> Result<(), String> {
        if let Some(id) = slot {
            validate_ws_tee_stream_id(id).map_err(|error| error.to_string())?;
        }
        let Some(tees) = self.ws_tees.get(call_id) else {
            return Ok(());
        };
        let replacing = tees.iter().any(|tee| tee.slot.as_deref() == slot);
        let live = tees.iter().filter(|tee| !tee.has_ended()).count();
        if !replacing && live >= MAX_WS_TEES_PER_CALL {
            return Err(format!(
                "ws-tee-limit: a call carries at most {MAX_WS_TEES_PER_CALL} WebSocket tees; \
                 detach one, or reuse a stream_id to replace it"
            ));
        }
        if tees
            .iter()
            .any(|tee| tee.multi.is_some() && tee.slot.as_deref() != slot)
        {
            return Err(
                "the call is the first source of a multi-source WebSocket tee, which holds it; \
                 detach that tee first"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Whether the call has a tee in `slot`.
    pub(super) fn has_tee_slot(&self, call_id: &str, slot: Option<&str>) -> bool {
        self.ws_tees
            .get(call_id)
            .is_some_and(|tees| tees.iter().any(|tee| tee.slot.as_deref() == slot))
    }

    /// Take the tee in `slot` out of the registry, dropping the call's entry with its last tee.
    pub(super) fn take_tee(&self, call_id: &str, slot: Option<&str>) -> Option<WsTee> {
        let mut tees = self.ws_tees.get_mut(call_id)?;
        let position = tees.iter().position(|tee| tee.slot.as_deref() == slot)?;
        let tee = tees.remove(position);
        let emptied = tees.is_empty();
        drop(tees);
        if emptied {
            self.ws_tees.remove_if(call_id, |_, tees| tees.is_empty());
        }
        Some(tee)
    }

    /// Whether a tee still on the call holds it in userspace: any pipeline tee does (a bridged
    /// call's tee takes no hold), and a multi-source tee's first source is one.
    fn call_still_held_by_a_tee(&self, call_id: &str) -> bool {
        self.ws_tees.get(call_id).is_some_and(|tees| {
            tees.iter()
                .any(|tee| tee.bridge_taps.is_empty() && !tee.has_ended())
        })
    }

    /// Tear **every** tee of a call down (the call is ending, or a re-offer cannot keep them):
    /// remove exactly this tee's sinks (by tag, so a SIPREC subscription on the
    /// same leg is untouched), abort the transport, emit [`Event::WsTeeEnded`] if the transport has not
    /// already, and release the userspace hold — demoting a promoted relay back to the kernel fast path
    /// when nothing else holds it. A no-op when the call has no tee.
    pub(super) async fn stop_ws_tee(&self, call_id: &str, reason: WsTeeEndReason) {
        let slots: Vec<Option<String>> = self
            .ws_tees
            .get(call_id)
            .map(|tees| tees.iter().map(|tee| tee.slot.clone()).collect())
            .unwrap_or_default();
        for slot in slots {
            self.end_ws_tee(call_id, slot.as_deref(), reason, true)
                .await;
        }
    }

    /// End the one tee in `slot`, with the hold release made explicit: a tee being *replaced* by
    /// another pipeline tee passes `false`, because the replacement holds the call for the same
    /// reason and the hold is one flag, not a count. For the same reason the hold is kept, whatever
    /// is asked, while any other tee of the call is still on the pipeline.
    pub(super) async fn end_ws_tee(
        &self,
        call_id: &str,
        slot: Option<&str>,
        reason: WsTeeEndReason,
        release_hold: bool,
    ) {
        let Some(tee) = self.take_tee(call_id, slot) else {
            return;
        };
        // A bridged call's tee: take the taps off the bridge, or the actor holding the call, which
        // drops each decoder's feed, and wait for the decoders to drain and finish. No hold was
        // taken, so none is released below.
        let bridged = !tee.bridge_taps.is_empty();
        let removal_legs = tee.removal_legs();
        self.remove_bridge_taps(call_id, &tee.tap_tag, tee.bridge_taps)
            .await;
        for source_a in removal_legs {
            self.media.control(
                call_id,
                MediaControl::RemoveForkTagged {
                    source_a,
                    tag: tee.tap_tag.clone(),
                },
            );
        }
        // A tee that ends while the party is taken takes the bot's sink and its label off too.
        // The leg the bot replaces on a tee is the parked party's: B's for a taken offerer, A's for a
        // taken answerer.
        let replaced_leg_is_a = self.media.takeover_is_of_offerer(call_id) == Some(false);
        if tee.tapped_legs.contains(&replaced_leg_is_a) && self.media.has_takeover_view(call_id) {
            self.tee_leaves_takeover_view(call_id, &tee.tap_tag).await;
        }
        // …and one that ends while a bot is joined takes its sink off the hearer's egress.
        self.leave_join_view(call_id, &tee.tap_tag).await;
        // Reported first, then the transport is told to close the stream itself in the background
        // (RFC 6455 section 7.1.1): its own end would otherwise win the once-only latch, and the
        // consumer's answer to the Close is never waited for. The task holds the socket, the queued
        // wire frames and the recycle pool for at most `STREAM_END_BOUND` after this, then goes.
        let events = self.event_sink(tee.owner);
        emit_ws_tee_ended(
            events.as_ref(),
            &tee.ended,
            call_id,
            &tee.from_tag,
            &tee.stream_id,
            reason,
            &tee.counters,
        );
        end_in_background(tee.stop, Some(tee.transport));
        // After the end is reported: a multi-source feed ending closes the transport's input, which
        // the transport would otherwise report first, as the call ending.
        if let Some(feed) = tee.multi {
            self.release_multi_source_tee(call_id, &tee.tap_tag, feed)
                .await;
        }
        if !bridged && release_hold && !self.call_still_held_by_a_tee(call_id) {
            self.release_userspace_hold(call_id, PromotionReason::WsTee)
                .await;
        }
    }
}

/// The slot a caller's `stream_id` addresses. The id the default tee announces (`tee-<call>`) is the
/// default slot's own name, so a controller that reads it off `ws_tee_started` and passes it back
/// reaches the default tee, and a second slot can never share its stream id.
fn default_slot_alias<'a>(call_id: &str, stream_id: Option<&'a str>) -> Option<&'a str> {
    stream_id.filter(|id| *id != tee_stream_id(call_id, None))
}

/// The stream id a tee announces: the caller's `stream_id`, or `tee-<call>` for the default tee.
pub(super) fn tee_stream_id(call_id: &str, slot: Option<&str>) -> String {
    match slot {
        Some(id) => id.to_string(),
        None => format!("tee-{}", super::scope::external(call_id)),
    }
}

/// The dialled tee connection, named so the dial and the transport task can be split.
pub(super) type TeeSocket = super::ws_dial::WsClientSocket;

/// A tee's shared frame assembler, as every sink feeding it holds it.
pub(super) type TeeMixerHandle = Arc<std::sync::Mutex<siphon_rtp_media::bridge::tee::TeeMixer>>;

/// One tapped leg: whether it is leg A, the wire channel it feeds, and its conversion into the
/// tee's wire rate (`None` when the leg already runs at it).
type TapPlan = (
    bool,
    siphon_rtp_media::bridge::tee::TeeChannel,
    Option<siphon_rtp_dsp::resample::Resampler>,
);

/// Everything a tee needs to tap a call, built before anything is attached ([`Engine::tee_taps`]).
struct TeeTaps {
    /// The call relays through a crypto bridge, so each leg is decoded from the bridge's plaintext.
    bridged: bool,
    plan: Vec<TapPlan>,
    /// On a bridge, each tapped leg's endpoint, decoder and audio payload type, in `plan` order.
    bridge_decoders: Vec<(
        siphon_rtp_datapath::EndpointId,
        Box<dyn siphon_rtp_codec::Decoder>,
        u8,
    )>,
}

/// The negotiated shape a tee announces in `ws_tee_started`.
pub(super) struct TeeShape {
    pub(super) direction: WsTeeDirection,
    pub(super) channels: u8,
    pub(super) sample_rate: u32,
}

/// Where a tee's lifetime counters come from: the single-call frame assembler, or the multi-source
/// mixer.
#[derive(Clone)]
pub(super) enum TeeCounters {
    Mixer(TeeMixerHandle),
    Multi(Arc<siphon_rtp_media::bridge::multi_source::MultiSourceStats>),
}

impl TeeCounters {
    /// `(frames_sent, frames_dropped)`, or `None`s when a poisoned lock cannot be read.
    pub(super) fn snapshot(&self) -> (Option<u64>, Option<u64>) {
        match self {
            Self::Mixer(mixer) => match mixer.lock() {
                Ok(guard) => (Some(guard.forwarded()), Some(guard.dropped())),
                Err(_) => (None, None),
            },
            Self::Multi(stats) => (Some(stats.forwarded()), Some(stats.dropped())),
        }
    }
}

/// What a tee's transport drains and announces, whichever assembler feeds it.
pub(super) struct TeeOutput {
    pub(super) frames: flume::Receiver<Vec<u8>>,
    pub(super) recycle: flume::Sender<Vec<u8>>,
    pub(super) format: MediaFormat,
    pub(super) tracks: Vec<String>,
    pub(super) counters: TeeCounters,
    pub(super) multi: Option<super::multi_source::MultiSourceFeed>,
}

impl TeeOutput {
    /// The output of a single call's tee.
    fn single(plan: siphon_rtp_media::bridge::tee::WsTeePlan) -> Self {
        Self {
            frames: plan.frames,
            recycle: plan.recycle,
            format: plan.format,
            tracks: plan.tracks,
            counters: TeeCounters::Mixer(plan.mixer),
            multi: None,
        }
    }
}

/// How many plaintext datagrams a bridged call's tap decoder may fall behind by before the bridge
/// drops them for it: about a second of 20 ms packets. The bridge never waits on a consumer.
pub(super) const BRIDGE_TAP_QUEUE: usize = 64;

/// Emit a tee's [`Event::WsTeeEnded`] **exactly once**, whichever of the transport task or a detach
/// gets there first (`ended` is the shared latch they race on). Carries the mixer's lifetime counters
/// so a controller can see whether the consumer kept up.
pub(super) fn emit_ws_tee_ended(
    events: Option<&flume::Sender<Event>>,
    ended: &std::sync::atomic::AtomicBool,
    call_id: &str,
    from_tag: &str,
    stream_id: &str,
    reason: WsTeeEndReason,
    counters: &TeeCounters,
) {
    use std::sync::atomic::Ordering;
    if ended.swap(true, Ordering::SeqCst) {
        return; // already reported
    }
    let (frames_sent, frames_dropped) = counters.snapshot();
    tracing::info!(
        target: "siphon_rtp::media",
        call_id,
        stream_id,
        ?reason,
        frames_sent = frames_sent.unwrap_or(0),
        frames_dropped = frames_dropped.unwrap_or(0),
        "ws tee ended"
    );
    if let Some(sender) = events {
        let _ = sender.try_send(Event::WsTeeEnded {
            call_id: call_id.to_string(),
            from_tag: from_tag.to_string(),
            stream_id: stream_id.to_string(),
            reason,
            frames_sent,
            frames_dropped,
        });
    }
}
