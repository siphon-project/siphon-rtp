//! Taking over one party of an answered two-party call **from inside its media actor**: a WebSocket
//! bot becomes that party's far side while every leg stays where it is.
//!
//! The registry path of [`super`] moves leg A to a bridge task, which is only possible where the
//! engine can hand the leg back verbatim: a plain relay, no keys, no ICE, nothing decoding. A call
//! that is secure (SDES, DTLS), behind ICE, transcoding or on a crypto bridge has state the bridge
//! cannot own without breaking it (an SRTP context has exactly one owner, RFC 3711 §9.1; an ICE
//! agent's selected pair and the DTLS association belong to the leg, RFC 8445 §8.1.1, RFC 5764), so
//! there nothing moves at all:
//!
//! 1. the refusals and the plan (rates, uplink options, the bot's `start` frame) are settled while
//!    the call is untouched,
//! 2. the bot is dialled ([`Engine::dial_ws`], bounded),
//! 3. the call is marked and, if it has an actor, isolated ([`MediaControl::SplitIsolate`]): the
//!    party the bot did not take (the *parked* party) gets digital silence on its own stream, which
//!    keeps its NAT pinhole and its sequence numbers, and the taken party's audio is no longer sent to it,
//! 4. the call is held in the decoding actor ([`PromotionReason::WsTakeover`]): a crypto bridge hands
//!    its legs, keys, rollover counters, replay windows and stream positions over with no re-INVITE
//!    (promote/secure_hold.rs), a plain relay is promoted, a transcoding call already is one,
//! 5. the taken party's decoded ingress is forked to a [`HostedUplinkSink`] and the bot's audio is
//!    played to it from a queue the actor pops once per tick ([`MediaControl::SplitAttach`]), and
//! 6. `ws_bridge_started` is announced and the hosted shell ([`run_hosted_bridge`]) starts.
//!
//! The actor keeps the leg's source gate, latch, keys, ICE state and egress throughout, so nothing in
//! docs/security-and-nat.md about those changes (layer 5d-iv): the bot never owns a socket, and the
//! datapath's `Redirect` set is the one the call already had.
//!
//! A failure after the dial undoes what was done ([`Engine::abandon_attach`],
//! [`Engine::undo_split`]), so a refused attach leaves the call as it was. A detach reverses it:
//! the isolation is lifted by the actor in one epoch-checked step, the shell is told to detach and
//! awaited, `ws_bridge_ended{detached}` goes out, and the hold is released (a crypto bridge gets its
//! legs back where the actor left them, contiguous in index and sequence).
//!
//! **An end nobody asked for** (the bot closes, sends `stop`, or the transport fails) emits
//! `ws_bridge_ended` once and leaves the call exactly as it is: the parties isolated, until the
//! controller detaches. A re-offer is followed ([`Engine::retap_actor_takeover`]) when the taken
//! party's rate is unchanged: the same sink and queue move to the actor the answer installed. A
//! re-offer that changes that rate ends the shell (its resamplers and queue are built for one rate)
//! with `ws_bridge_ended{transport_error}`, not `detached` (the one orderly end, which tells a
//! controller the direct path is back), and leaves the parties isolated until a detach.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use siphon_rtp_datapath::Datapath;
use siphon_rtp_media::bridge::protocol::{
    Direction as WsDirection, Encoding, Endianness, MediaFormat,
};
use siphon_rtp_media::bridge::split::MonoPlayoutReader;
use siphon_rtp_media::bridge::wire_rate::validate_wire_sample_rate;
use siphon_rtp_media::bridge::{
    hosted_uplink, run_hosted_bridge, BridgeCore, HostedControl, HostedEndReason, HostedUplink,
    HostedUplinkSink,
};
use siphon_rtp_media::fanout::MediaSink;
use siphon_rtp_proto::{CmdResult, Event, WsBridgeEndReason};

use crate::media_pipeline::{MediaControl, SplitAttach};

use super::super::record::pcm_rate_of;
use super::super::{
    error_result, ok_empty, ClientId, Engine, PipelineKind, PromoteMode, PromotionReason,
};
use super::{emit_ws_bridge_ended, WsBridgeProcessing};

/// Why a call that is a source of a multi-source WebSocket tee is refused, on both takeover paths.
pub(in crate::engine) const SECONDARY_SOURCE_REASON: &str =
    "ws-takeover-secondary-source: the call is a source of a multi-source WebSocket tee, which \
     holds it; detach that tee first";

/// Why the first source of a multi-source WebSocket tee is refused, on the actor path.
pub(in crate::engine) const PRIMARY_SOURCE_REASON: &str =
    "ws-takeover-multi-source-tee: the call is the first source of a multi-source WebSocket tee, \
     which carries what each source call received; detach that tee first";

/// Why a source of a multi-source recording is refused, on the actor path.
pub(in crate::engine) const RECORDING_SOURCE_REASON: &str =
    "ws-takeover-multi-source-recording: the call is a source of a multi-source recording, whose \
     mix carries what each source call received; stop that recording first";

/// Why a call that is playing a prompt is refused: a prompt toward the taken party and the bot would
/// both be the audio it is played.
pub(in crate::engine) const PROMPT_REASON: &str =
    "ws-takeover-prompt-playing: a prompt or overlay is playing or being fetched on this call; \
     stop_media first, or wait for play_finished";

/// Why a call whose parties number a format differently is refused: its relay retags packets, and
/// the takeover's hand-back has no relay-only actor to give it back to.
pub(in crate::engine) const PAYLOAD_TYPE_MAP_REASON: &str =
    "ws-takeover-payload-type-map: the call's parties number a payload type differently \
     (receiver_formats), which the relay it would go back to has to retag";

/// Why a call in echo-test mode is refused, on both takeover paths: echo reflects each party's own
/// audio back to it, which is the opposite of what a bot standing in for the far side is for.
pub(in crate::engine) const ECHO_REASON: &str =
    "ws-takeover-echo: echo-test mode is on for this call, which reflects each party to itself; \
     turn it off first";

/// Longest a detach waits for the shell to close its socket politely before it aborts it.
const SHELL_CLOSE_WAIT: Duration = Duration::from_secs(2);

/// A live takeover of one party of an actor-hosted call, kept for as long as the call is held for it.
pub(in crate::engine) struct ActorTakeover {
    /// The `streamId` of the `start` frame, which the lifecycle events carry.
    stream_id: String,
    /// The label on the uplink fork, so a detach removes exactly it.
    tap_tag: String,
    /// The call's offerer tag and owner, copied here: teardown runs after the call record is gone.
    from_tag: String,
    owner: ClientId,
    /// The taken party's own rate, which the bot's stream and queue were built for; a re-offer that
    /// changes it ends the stream.
    party_rate: u32,
    /// The sink the actor's fan-out feeds. Shared so a re-offer's new actor feeds the same stream
    /// (the sink's queues, converter history and counters are the stream); the lock is taken by one
    /// actor at a time, for the length of one `write_pcm`, never across an await.
    uplink: Arc<Mutex<HostedUplinkSink>>,
    /// The queue the actor plays to the taken party, kept so a new actor plays the same one.
    reader: MonoPlayoutReader,
    /// The shell's mailbox: a detach, once.
    control: flume::Sender<HostedControl>,
    /// The shell task. It reports its own end when the bot ends the stream first.
    shell: Option<tokio::task::JoinHandle<()>>,
    /// Latch: exactly one `ws_bridge_ended` per started takeover, whoever gets there first.
    ended: Arc<AtomicBool>,
}

/// The actor's fork of the taken party's ingress: a handle on the one [`HostedUplinkSink`], so the
/// sink survives the actor that carried it.
struct SharedUplink {
    inner: Arc<Mutex<HostedUplinkSink>>,
    tag: String,
    /// Whether the poisoned lock has been logged: once, not once per frame.
    poison_logged: bool,
}

impl SharedUplink {
    fn with_sink(&mut self, apply: impl FnOnce(&mut HostedUplinkSink)) {
        match self.inner.lock() {
            Ok(mut sink) => apply(&mut sink),
            Err(_) => {
                if !self.poison_logged {
                    self.poison_logged = true;
                    tracing::error!(
                        target: "siphon_rtp::media",
                        tag = self.tag,
                        "the takeover's uplink sink lock is poisoned; the bot receives no audio from \
                         this call"
                    );
                }
            }
        }
    }
}

impl MediaSink for SharedUplink {
    fn write_pcm(&mut self, pcm: &[i16]) {
        self.with_sink(|sink| sink.write_pcm(pcm));
    }

    fn frame_undecodable(&mut self) {
        self.with_sink(HostedUplinkSink::frame_undecodable);
    }

    fn on_dtmf(&mut self, digit: char, duration_ms: u32) {
        self.with_sink(|sink| sink.on_dtmf(digit, duration_ms));
    }

    fn tag(&self) -> Option<&str> {
        Some(&self.tag)
    }
}

/// What a takeover needs of the call, read once before anything is touched.
struct TakeoverPlan {
    from_tag: String,
    owner: ClientId,
    instance: u64,
    party_rate: u32,
    wire_rate: u32,
    ptime_ms: u8,
    processing: WsBridgeProcessing,
    /// The offerer's endpoints, one per leg, whose DTLS keys the takeover waits for.
    endpoints: [siphon_rtp_datapath::EndpointId; 2],
}

/// The pieces of the bot's side, built before the dial so a configuration that cannot run is a
/// refusal on an untouched call.
struct BotSide {
    core: BridgeCore,
    uplink: HostedUplink,
    sink: HostedUplinkSink,
    reader: MonoPlayoutReader,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Whether a runtime `attach_ws_bridge` on `call_id` takes the actor path: a two-leg call whose
    /// media the registry path could not hand back verbatim (secure, ICE, transcoding, a crypto
    /// bridge, anything already in the actor). A plain relay, including one only an interception
    /// holds, keeps the registry path.
    ///
    /// A relay held by anything else (a tee, a recording, a SIPREC fork, a pcap capture, a DTMF block)
    /// takes it too: those taps live on the actor, which the registry path would have to rebuild.
    ///
    /// An interception must never change the outcome (it follows the wires either way), so the
    /// interception-only exception is applied last: a secure or ICE leg takes the actor path with or
    /// without X3, and only a relay that is otherwise plain is excused by it.
    pub(in crate::engine) fn takes_actor_path(&self, call_id: &str) -> bool {
        let secure_or_ice = self
            .owned_call_internal(call_id, |call| call.near_secure || call.ice.is_some())
            .unwrap_or(false);
        if secure_or_ice {
            return true;
        }
        if self.held_beyond_x3(call_id) {
            return true;
        }
        if self.is_relay_held_for_x3(call_id) {
            return false;
        }
        let in_actor = self.media.is_media_call(call_id);
        self.owned_call_internal(call_id, |call| {
            call.pipeline != PipelineKind::Passthrough || in_actor
        })
        .unwrap_or(false)
    }

    /// Attach a takeover of the offerer from inside the media actor. The caller has validated
    /// ownership and the profile; `requested` is the processing the attach's profile resolved to.
    pub(in crate::engine) async fn attach_actor_takeover(
        &self,
        call_id: &str,
        ws_uri: &str,
        requested: Option<WsBridgeProcessing>,
        metadata: Option<serde_json::Value>,
    ) -> Result<(), String> {
        let plan = self.plan_actor_takeover(call_id, requested.unwrap_or_default())?;
        self.refuse_while_a_prompt_plays(call_id).await?;
        self.await_takeover_keys(call_id, plan.endpoints).await?;
        let stream_id = format!("ws-{}", super::super::scope::external(call_id));
        let tap_tag = format!("takeover-{}", super::super::scope::external(call_id));
        let bot = build_bot_side(call_id, &stream_id, &tap_tag, &plan, metadata)?;

        // Dial first, so a bot that is not there costs the call nothing. Bounded: see `ws_dial`.
        let socket = self.dial_ws(call_id, ws_uri).await?;
        // The dial is a long await: what comes back belongs to the call this attach began on, or to
        // nothing.
        if self.call_instance(call_id) != Some(plan.instance) {
            return Err(super::SUPERSEDED_DIAL.to_string());
        }

        // From here the call changes, and every failure puts it back. An actor the call already has
        // is isolated first of all (RFC 3550 §5.1: the parked party's stream goes on, with silence);
        // one the hold is about to build starts isolated.
        // Checked again here: the keys wait and the dial are long awaits a prompt can start in.
        self.refuse_while_a_prompt_plays(call_id).await?;
        let epoch = self.media.mark_split(call_id);
        // A relay-only actor (a plain relay an interception holds in the userspace pipeline) cannot be
        // isolated: it forwards verbatim, and says so loudly when asked. It is replaced by the hold
        // below, and the replacement registers already isolated (`mark_split`), so nothing is asked of
        // it here.
        if self.media.is_media_call(call_id) && !self.media.is_relay_call(call_id) {
            if let Err(error) = self
                .media
                .control_confirmed(
                    call_id,
                    vec![MediaControl::SplitIsolate {
                        epoch: epoch.clone(),
                    }],
                )
                .await
            {
                // Whether the isolation was applied is not known, so it is not assumed away.
                return Err(self
                    .abandon_attach(
                        call_id,
                        &tap_tag,
                        PromotionReason::WsTakeover,
                        format!("the call could not be isolated: {error}"),
                    )
                    .await);
            }
        }
        let was_relay_only = self.media.is_relay_call(call_id);
        if let Err(reason) = self
            .hold_in_userspace(
                call_id,
                PromotionReason::WsTakeover,
                PromoteMode::Processing,
            )
            .await
        {
            return Err(self
                .abandon_attach(call_id, &tap_tag, PromotionReason::WsTakeover, reason)
                .await);
        }
        if was_relay_only {
            // The relay-only actor a pcap capture tapped was replaced by the processing one, which
            // starts without it: the same capture, and the same files, go onto the new actor.
            self.carry_capture_onto_replaced_actor(call_id).await;
        }
        let BotSide {
            core,
            uplink,
            sink,
            reader,
        } = bot;
        let uplink_sink = Arc::new(Mutex::new(sink));
        if let Err(reason) = self
            .attach_takeover_media(call_id, &tap_tag, &uplink_sink, &reader, plan.party_rate)
            .await
        {
            if let Err(undo) = self
                .undo_split(call_id, &tap_tag, PromotionReason::WsTakeover)
                .await
            {
                // The actor did not confirm the undo, so the call is left as it is: isolated, which
                // is the safe side. A detach finishes the job.
                return Err(format!(
                    "{reason}; the call is left isolated ({undo}), send detach_ws_bridge"
                ));
            }
            return Err(reason);
        }
        // The attach awaited the actor: a delete that ran meanwhile took the actor with it, and the
        // takeover has nothing to be on. Nothing is announced and no shell exists yet, so dropping
        // the bot's side (the socket, the shell's pieces) is all the cleanup there is.
        if self.call_instance(call_id) != Some(plan.instance) {
            self.release_superseded_mark(call_id);
            return Err(super::SUPERSEDED_DIAL.to_string());
        }

        // Announced before the shell exists, like every other stream: the shell can end (a bot that
        // closes on the handshake) before a later announcement would be queued, and an end for a
        // stream never announced is not something a controller can act on.
        self.push_event(
            plan.owner,
            Event::WsBridgeStarted {
                call_id: call_id.to_string(),
                from_tag: plan.from_tag.clone(),
                stream_id: stream_id.clone(),
                ws_uri: ws_uri.to_string(),
                sample_rate: plan.wire_rate,
            },
        );
        let ended = Arc::new(AtomicBool::new(false));
        let (control, control_rx) =
            flume::bounded(siphon_rtp_media::bridge::hosted::HOSTED_CONTROL_QUEUE);
        let shell = {
            let events = self.event_sink(plan.owner);
            let (call_id, from_tag, stream_id) = (
                call_id.to_string(),
                plan.from_tag.clone(),
                stream_id.clone(),
            );
            let ended = ended.clone();
            tokio::spawn(async move {
                let reason = match run_hosted_bridge(socket, core, uplink, control_rx).await {
                    Ok(HostedEndReason::ServerClosed) => WsBridgeEndReason::ServerClosed,
                    Ok(HostedEndReason::ServerStopped) => WsBridgeEndReason::ServerStopped,
                    Ok(HostedEndReason::CallEnded) => WsBridgeEndReason::CallEnded,
                    Ok(HostedEndReason::Detached) => WsBridgeEndReason::Detached,
                    Err(error) => {
                        tracing::debug!(%error, call_id, "ws takeover shell ended with an error");
                        WsBridgeEndReason::TransportError
                    }
                };
                emit_ws_bridge_ended(
                    events.as_ref(),
                    &ended,
                    &call_id,
                    &from_tag,
                    &stream_id,
                    reason,
                );
            })
        };
        self.ws_actor_takeovers.insert(
            call_id.to_string(),
            ActorTakeover {
                stream_id,
                tap_tag,
                from_tag: plan.from_tag,
                owner: plan.owner,
                party_rate: plan.party_rate,
                uplink: uplink_sink,
                reader,
                control,
                shell: Some(shell),
                ended,
            },
        );
        // A delete on another thread can finish between the check above and the insert, and would
        // then have found nothing to drop: the entry, its shell and the bot's socket would outlive the
        // call. Checked again once the entry exists, so one of the two sides always cleans up.
        if self.call_instance(call_id) != Some(plan.instance) {
            self.drop_actor_takeover_for_delete(call_id).await;
            self.release_superseded_mark(call_id);
            return Err(super::SUPERSEDED_DIAL.to_string());
        }
        tracing::info!(
            target: "siphon_rtp::media",
            call_id,
            ws_uri,
            party_sample_rate = plan.party_rate,
            wire_sample_rate = plan.wire_rate,
            "ws takeover attached on the media actor"
        );
        Ok(())
    }

    /// The call this attach marked for a takeover is gone: the mark of a call that no longer exists
    /// would otherwise stay in the registry for good. A call that was re-created under the same id
    /// keeps its own.
    fn release_superseded_mark(&self, call_id: &str) {
        if !self.calls.contains_key(call_id) {
            self.media.unmark_split(call_id);
        }
    }

    /// Everything a takeover reads off the call and refuses on, before a socket is dialled or a flow
    /// is touched. Each refusal carries its token first so a controller can match on it.
    fn plan_actor_takeover(
        &self,
        call_id: &str,
        processing: WsBridgeProcessing,
    ) -> Result<TakeoverPlan, String> {
        // Seated, already bridged, not answered: the same questions a split asks.
        self.ws_takeover_refusal(call_id)?;
        // A multi-source tee takes its sources from any call, two-leg ones included, and holds them.
        if self.is_secondary_tee_source(call_id) {
            return Err(SECONDARY_SOURCE_REASON.to_string());
        }
        if self.is_primary_multi_source_tee(call_id) {
            return Err(PRIMARY_SOURCE_REASON.to_string());
        }
        if self.is_multi_source_recording_source(call_id) {
            return Err(RECORDING_SOURCE_REASON.to_string());
        }
        if self.call_has_payload_type_map(call_id) {
            return Err(PAYLOAD_TYPE_MAP_REASON.to_string());
        }
        // A held call (tees, recordings, SIPREC, pcap, a DTMF block, an interception) is taken over
        // like any other: every tap stays on the actor and keeps running (see the module docs).
        // Echo is the one hold that contradicts a takeover, whose isolation it would reflect around.
        if self.call_is_in_echo(call_id) {
            return Err(ECHO_REASON.to_string());
        }
        let facts = self
            .owned_call_internal(call_id, |call| {
                (
                    call.from_tag.clone(),
                    call.owner,
                    call.instance,
                    call.near_codec.clone(),
                    call.fax_passthrough,
                    call.near.text.is_some() || call.far.is_some_and(|far| far.text.is_some()),
                    call.near.image.is_some() || call.far.is_some_and(|far| far.image.is_some()),
                    call.near.video.is_some()
                        || call.far.is_some_and(|far| far.video.is_some())
                        || !call.video.flows.is_empty()
                        || !call.video.bridged.is_empty(),
                    (call.near.rtp.id, call.far.map(|far| far.rtp.id)),
                )
            })
            .ok_or_else(|| "call no longer exists".to_string())?;
        let (from_tag, owner, instance, codec, fax_passthrough, text, image, video, (near, far)) =
            facts;
        if video {
            return Err(
                "ws-takeover-bundled-video: the call carries a video stream (separate or bundled), \
                 which a takeover of the audio would leave running between the parties; take over a \
                 call without video"
                    .to_string(),
            );
        }
        if text {
            return Err(
                "ws-takeover-text: the call carries an RFC 4103 real-time text stream, which a \
                 takeover of the audio would leave running between the parties"
                    .to_string(),
            );
        }
        if image {
            return Err(
                "ws-takeover-fax-passthrough: the call carries a T.38 fax stream, which a takeover \
                 of the audio would leave running between the parties"
                    .to_string(),
            );
        }
        if fax_passthrough {
            return Err(
                "ws-takeover-fax-passthrough: the call is pinned to opaque relay, so its audio \
                 cannot be decoded for a bot"
                    .to_string(),
            );
        }
        let codec = codec.ok_or_else(|| {
            "ws-takeover-undecodable: the call has no negotiated codec on the offerer's leg"
                .to_string()
        })?;
        let party_rate =
            pcm_rate_of(&codec).map_err(|reason| format!("ws-takeover-undecodable: {reason}"))?;
        let wire_rate = match processing.wire_sample_rate {
            Some(requested) => validate_wire_sample_rate(requested),
            None => validate_wire_sample_rate(party_rate),
        }
        .map_err(|error| format!("ws-takeover-sample-rate: {error}"))?;
        let far = far.ok_or_else(|| {
            "ws-takeover-not-answered: the call has no answered far party".to_string()
        })?;
        Ok(TakeoverPlan {
            from_tag,
            owner,
            instance,
            party_rate,
            wire_rate,
            ptime_ms: codec.ptime_ms.max(1),
            processing,
            endpoints: [near, far],
        })
    }

    /// RFC 5764 §4.2: a DTLS leg has no SRTP key until its handshake completes, and a takeover that
    /// went ahead then would isolate a call whose egress is not yet allowed to send. Waits for every
    /// DTLS leg of the call, within one bound for both together (the engine's DTLS key wait, five
    /// seconds), and refuses with `ws-takeover-dtls-pending` if one is still unkeyed. Nothing has
    /// changed yet.
    async fn await_takeover_keys(
        &self,
        call_id: &str,
        endpoints: [siphon_rtp_datapath::EndpointId; 2],
    ) -> Result<(), String> {
        // One deadline for both legs: waiting out the bound on each in turn would double it.
        let bound = Duration::from_millis(
            self.dtls_key_wait_millis
                .load(std::sync::atomic::Ordering::Relaxed),
        );
        let deadline = tokio::time::Instant::now() + bound;
        for endpoint in endpoints {
            if !self.dtls_bridge().awaits_handshake(endpoint) {
                continue;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match self.dtls_bridge().wait_for_key(endpoint, remaining).await {
                crate::dtls_bridge::KeyWait::Keyed => {}
                crate::dtls_bridge::KeyWait::Gone => {
                    if !self.calls.contains_key(call_id) {
                        return Err("call no longer exists".to_string());
                    }
                }
                crate::dtls_bridge::KeyWait::TimedOut => {
                    return Err(
                        "ws-takeover-dtls-pending: a DTLS handshake of the call has not completed, \
                         so its SRTP key does not exist yet; attach again once media flows"
                            .to_string(),
                    );
                }
            }
        }
        Ok(())
    }

    /// A prompt or an overlay that is playing (or being fetched) on the call is refused a takeover:
    /// what the taken party hears would be the prompt on some ticks and the bot on others, which no
    /// view of the taps can describe. A prompt that starts after this check is not defined by the
    /// takeover (the actor ticks a prompt before the bot).
    async fn refuse_while_a_prompt_plays(&self, call_id: &str) -> Result<(), String> {
        let fetching = self.has_pending_fetch(call_id);
        // Fails closed: an actor that does not say whether a prompt plays is not assumed silent.
        let playing = match self.media.prompt_playing(call_id).await {
            Some(playing) => playing,
            None => self.media.is_media_call(call_id),
        };
        if fetching || playing {
            return Err(PROMPT_REASON.to_string());
        }
        Ok(())
    }

    /// Test hook: park the takeover right after it marked the call, until the test lets it go.
    #[cfg(test)]
    async fn takeover_marked_pause(&self) {
        let gate = self
            .takeover_marked_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some((reached, proceed)) = gate {
            reached.notify_one();
            proceed.notified().await;
        }
    }

    /// Put a takeover on the actor: the fork of the taken party's ingress, then the playout toward it.
    /// Confirmed: this returns `Ok` only once the actor has applied both, because the isolation is
    /// not allowed to be lost to a full mailbox.
    async fn attach_takeover_media(
        &self,
        call_id: &str,
        tap_tag: &str,
        uplink: &Arc<Mutex<HostedUplinkSink>>,
        reader: &MonoPlayoutReader,
        party_rate: u32,
    ) -> Result<(), String> {
        let epoch = self
            .media
            .split_epoch(call_id)
            .ok_or_else(|| "the call is not marked for a takeover".to_string())?;
        // The call's mark says it is a takeover **before** the tees are read, and a tee writes its
        // pending record before it looks at the mark: one of the two sees the other, so no tee is
        // missed by both (`start_ws_tee`). Nothing here waits for a tee's attach, which may be
        // dialling its server.
        self.media.ensure_takeover_view(call_id);
        #[cfg(test)]
        self.takeover_marked_pause().await;
        let pending_at_read = self.pending_tee_tags(call_id);
        // A recording started on a crypto bridge taps the other party's plaintext for the channel that
        // is what the taken party hears, and so does a tee's callee channel; for the takeover that
        // channel is the bot. The labels are on the call's mark too, so an actor registered
        // from now on (a re-offer's answer) starts with the same view.
        let heard = self.takeover_heard_sinks(call_id, party_rate)?;
        for (tag, _) in &heard {
            self.media.add_takeover_view_tag(call_id, tag);
        }
        let attach =
            SplitAttach::takeover(true, reader.clone(), party_rate, epoch).with_heard(heard);
        let rejected = attach.rejected.clone();
        let controls = vec![
            // The offerer is the taken party: its ingress is the A direction's.
            MediaControl::AddFork {
                source_a: true,
                sink: Box::new(SharedUplink {
                    inner: uplink.clone(),
                    tag: tap_tag.to_string(),
                    poison_logged: false,
                }),
            },
            MediaControl::SplitAttach(Box::new(attach)),
        ];
        if let Err(error) = self.media.control_confirmed(call_id, controls).await {
            // Whether the actor applied the attach is not known: a new generation makes a late one a
            // no-op, so it cannot isolate a call whose controller was told it is not.
            self.media.bump_split_epoch(call_id);
            return Err(format!(
                "the takeover could not be put on the call: {error}"
            ));
        }
        // A tee that was pending at the read and has failed since left its sink and label behind.
        for tag in pending_at_read {
            if !self.tee_is_pending_or_registered(call_id, &tag) {
                self.tee_leaves_takeover_view(call_id, &tag).await;
            }
        }
        // Applied is not the same as playing: an actor that cannot play the queue (its rate is not the
        // rate the leg encodes) leaves the party on silence and says so only here.
        if rejected.load(std::sync::atomic::Ordering::Acquire) {
            return Err(format!(
                "ws-takeover-sample-rate: the leg does not encode at {party_rate} Hz, so the \
                 bot's audio cannot be played to it"
            ));
        }
        Ok(())
    }

    /// Detach a takeover of the media actor ([`siphon_rtp_proto::Command::DetachWsBridge`] on a
    /// call that has one). The only thing that lifts the isolation: the actor has to confirm it
    /// applied the removal, under the epoch the takeover is at, before anything else changes. If it
    /// does not, `Err` comes back with the takeover exactly as it was, and the controller sends the
    /// detach again.
    pub(in crate::engine) async fn detach_actor_takeover(&self, call_id: &str) -> CmdResult {
        match self.detach_actor_takeover_inner(call_id).await {
            Ok(()) => ok_empty(),
            Err(reason) => error_result("detach_ws_bridge", &reason),
        }
    }

    /// Whether `call_id` carries a takeover of the media actor: registered, or left held by an attach
    /// that could not undo itself.
    pub(in crate::engine) fn has_actor_takeover(&self, call_id: &str) -> bool {
        self.ws_actor_takeovers.contains_key(call_id)
            || self
                .owned_call_internal(call_id, |call| {
                    call.promotion_reasons
                        .contains(&PromotionReason::WsTakeover)
                })
                .unwrap_or(false)
    }

    async fn detach_actor_takeover_inner(&self, call_id: &str) -> Result<(), String> {
        let tap_tag = self.ws_actor_takeovers.get(call_id).map_or_else(
            || format!("takeover-{}", super::super::scope::external(call_id)),
            |takeover| takeover.tap_tag.clone(),
        );
        // RFC 3550 §5.1 / RFC 3711 §3.3.1: one step on the actor lifts the isolation and takes the
        // fork off, under the epoch this takeover is at; the streams carry on where they were.
        if self.media.is_media_call(call_id) {
            if let Err(error) = self.remove_split_from_actor(call_id, &tap_tag).await {
                return Err(format!(
                    "the media actor did not confirm ({error}); the takeover is still on the call, \
                     send detach_ws_bridge again"
                ));
            }
        }
        // The actor put every recording channel it had moved onto the bot back on the other party.
        self.takeover_heard_ended(call_id);
        if let Some((_, takeover)) = self.ws_actor_takeovers.remove(call_id) {
            self.finish_shell(call_id, takeover, WsBridgeEndReason::Detached)
                .await;
        }
        self.media.unmark_split(call_id);
        self.release_userspace_hold(call_id, PromotionReason::WsTakeover)
            .await;
        tracing::info!(
            target: "siphon_rtp::media",
            call_id,
            "ws takeover detached; the parties hear each other again"
        );
        Ok(())
    }

    /// Stop a takeover's shell and report its end once: a detach and an await, then the flush, then the
    /// end event. The shell closes the socket politely and reports a reason; a shell that does not
    /// answer within [`SHELL_CLOSE_WAIT`] is aborted, which is safe because dropping it flushes the
    /// queue.
    async fn finish_shell(
        &self,
        call_id: &str,
        mut takeover: ActorTakeover,
        reason: WsBridgeEndReason,
    ) {
        stop_shell(&mut takeover).await;
        takeover.reader.flush();
        emit_ws_bridge_ended(
            self.event_sink(takeover.owner).as_ref(),
            &takeover.ended,
            call_id,
            &takeover.from_tag,
            &takeover.stream_id,
            reason,
        );
        self.pump_all_events();
    }

    /// End a takeover's **stream** and leave the parties isolated: the shell stopped, the end reported
    /// once, and everything else as it was (registry entry, mark, hold, isolation) until the
    /// controller detaches. For what the engine itself cannot carry on with: a re-offer that changed
    /// the taken party's rate.
    async fn end_actor_takeover_isolated(&self, call_id: &str, reason: WsBridgeEndReason) {
        let Some(mut entry) = self.ws_actor_takeovers.get_mut(call_id) else {
            return;
        };
        let shell = entry.shell.take();
        let control = entry.control.clone();
        let (reader, events, ended, from_tag, stream_id) = (
            entry.reader.clone(),
            self.event_sink(entry.owner),
            entry.ended.clone(),
            entry.from_tag.clone(),
            entry.stream_id.clone(),
        );
        drop(entry);
        // Reported first: the shell answers the detach it is sent below with an end of its own
        // (`detached`), and the first end wins the once-only latch, which would tell the controller
        // the direct path is back.
        emit_ws_bridge_ended(
            events.as_ref(),
            &ended,
            call_id,
            &from_tag,
            &stream_id,
            reason,
        );
        stop_shell_handle(&control, shell).await;
        // The queue outlives the shell that filled it: what the bot had sent and the actor had not
        // played must not play on after the end is reported.
        reader.flush();
        self.pump_all_events();
    }

    /// A call is being deleted: drop the takeover with it, **without lifting anything**. The isolation
    /// stays on the actor until the actor stops, so no audio crosses while the rest of the teardown
    /// finishes; only the shell and the registry entry go, and the end is reported as `call_ended`.
    pub(in crate::engine) async fn drop_actor_takeover_for_delete(&self, call_id: &str) {
        let Some((_, mut takeover)) = self.ws_actor_takeovers.remove(call_id) else {
            return;
        };
        if let Some(shell) = takeover.shell.take() {
            shell.abort();
            let _ = shell.await;
        }
        takeover.reader.flush();
        emit_ws_bridge_ended(
            self.event_sink(takeover.owner).as_ref(),
            &takeover.ended,
            call_id,
            &takeover.from_tag,
            &takeover.stream_id,
            WsBridgeEndReason::CallEnded,
        );
    }

    /// Move a call's takeover onto the media path an answer just installed (RFC 3264 §8: the answer
    /// to a re-offer re-installs the call's media path, and the actor the bot was on is gone). The bot
    /// keeps its socket, its stream and its queues: the one sink and the one queue are put on the new
    /// actor, which was registered already isolated, so no party's audio reached the other in
    /// between. A re-offer that changed the taken party's rate cannot be followed (the shell's
    /// converters and the queue are fixed at one rate): the shell is ended with `transport_error` (not
    /// `detached`, which says the direct path is back) and the parties stay isolated until the
    /// controller detaches.
    pub(in crate::engine) async fn retap_actor_takeover(&self, call_id: &str) {
        let Some((tap_tag, party_rate, uplink, reader)) =
            self.ws_actor_takeovers.get(call_id).map(|takeover| {
                (
                    takeover.tap_tag.clone(),
                    takeover.party_rate,
                    takeover.uplink.clone(),
                    takeover.reader.clone(),
                )
            })
        else {
            return;
        };
        let current = self
            .owned_call_internal(call_id, |call| call.near_codec.clone())
            .flatten()
            .ok_or_else(|| "the offerer has no negotiated codec".to_string())
            .and_then(|codec| pcm_rate_of(&codec));
        let attached = match current {
            Ok(rate) if rate == party_rate => {
                self.attach_takeover_media(call_id, &tap_tag, &uplink, &reader, party_rate)
                    .await
            }
            Ok(rate) => Err(format!(
                "the taken party now runs at {rate} Hz and the bot's stream was built for {party_rate} Hz"
            )),
            Err(reason) => Err(reason),
        };
        match attached {
            Ok(()) => tracing::info!(
                target: "siphon_rtp::media",
                call_id,
                "ws takeover re-attached after renegotiation"
            ),
            Err(reason) => {
                tracing::warn!(
                    target: "siphon_rtp::media",
                    call_id,
                    reason,
                    "ws takeover cannot follow the renegotiated media path; ending the stream, the \
                     parties stay isolated until it is detached"
                );
                // Not `Detached`, the one orderly end: a controller reading that believes the direct
                // path is back, and both parties are sitting in silence.
                self.end_actor_takeover_isolated(call_id, WsBridgeEndReason::TransportError)
                    .await;
            }
        }
    }

    /// The sinks that carry the bot into the recordings of `call_id` that were started on a crypto
    /// bridge and record what the taken party hears: such a recording took that channel off the other
    /// party's plaintext, which a takeover replaces (the taken party hears the bot, and the other
    /// party's voice never reaches it). One per recording, labelled with the recording's id and
    /// feeding the recording's own frame assembler, so the file goes on: one file, one writer, the
    /// channel changing from the other party to the bot and back.
    ///
    /// Each is recorded as an egress tap the recording owns, so a stop during the takeover removes it
    /// with the rest ([`Engine::detach_recording_sinks`]).
    fn takeover_heard_sinks(
        &self,
        call_id: &str,
        party_rate: u32,
    ) -> Result<crate::media_pipeline::HeardSinks, String> {
        use siphon_rtp_media::bridge::tee::{TeeChannel, WsTeeSink};
        let ids: Vec<String> = self
            .recordings
            .iter()
            .filter(|entry| {
                let recording = entry.value();
                recording.call_id == call_id
                    && !recording.bridge_taps.is_empty()
                    && recording
                        .taps
                        .as_ref()
                        .is_some_and(|taps| taps.heard_on_bridge)
            })
            .map(|entry| entry.key().clone())
            .collect();
        let mut heard: crate::media_pipeline::HeardSinks = Vec::with_capacity(ids.len());
        for recording_id in ids {
            let Some(mut recording) = self.recordings.get_mut(&recording_id) else {
                continue;
            };
            let Some((mixer, rate)) = recording
                .taps
                .as_ref()
                .and_then(|taps| taps.mixer.upgrade().map(|mixer| (mixer, taps.rate)))
            else {
                // The recording is finishing: nothing is left to carry.
                continue;
            };
            let resampler = siphon_rtp_media::bridge::wire_resampler(party_rate, rate)
                .map_err(|error| format!("the recording cannot take the bot's audio: {error}"))?;
            let sink = WsTeeSink::new(TeeChannel::Callee, mixer, recording_id.clone(), resampler);
            if !recording.egress_legs.contains(&true) {
                recording.egress_legs.push(true);
            }
            heard.push((recording_id, Box::new(sink)));
        }
        // …and every tee of the call (each one, however many): its callee channel is what the taken
        // party hears too.
        heard.extend(self.tee_heard_sinks(call_id, party_rate, None)?);
        Ok(heard)
    }

    /// Give a tee that attaches while the party is taken the takeover's view (the bot on its callee
    /// channel), **before** its taps go on, so the other party's voice never reaches it. `Ok` when the
    /// call is not taken or the actor adopted the sink (what a failed attach takes off,
    /// [`Engine::tee_leaves_takeover_view_if_taken`]). **Fails
    /// closed:** a view that cannot be built or confirmed is an `Err` and the tee is refused, never
    /// left on the parked party. The tee has written its pending record
    /// ([`Engine::tee_heard_sinks`] reads it) before it asks, and the takeover marks the call before
    /// it reads, so a tee is seen by at least one of the two; the actor replaces a sink by label, so
    /// being seen by both does not double it.
    pub(in crate::engine) async fn tee_joins_takeover_view(
        &self,
        call_id: &str,
        tap_tag: &str,
        mixer: &super::super::tee::TeeMixerHandle,
        wire_rate: u32,
    ) -> Result<(), String> {
        use siphon_rtp_media::bridge::tee::{TeeChannel, WsTeeSink};
        if !self.media.has_takeover_view(call_id) {
            return Ok(());
        }
        let refusal = |why: String| {
            format!(
                "the call is taken over by a bot and the tee cannot be given its view ({why}); \
                 attach again"
            )
        };
        let party_rate = self
            .owned_call_internal(call_id, |call| call.near_codec.clone())
            .flatten()
            .and_then(|codec| pcm_rate_of(&codec).ok())
            .ok_or_else(|| refusal("the taken party has no codec".to_string()))?;
        let resampler = siphon_rtp_media::bridge::wire_resampler(party_rate, wire_rate)
            .map_err(|error| refusal(error.to_string()))?;
        let sink = WsTeeSink::new(
            TeeChannel::Callee,
            mixer.clone(),
            tap_tag.to_string(),
            resampler,
        );
        let epoch = self
            .media
            .split_epoch(call_id)
            .ok_or_else(|| refusal("the takeover is ending".to_string()))?;
        self.media.add_takeover_view_tag(call_id, tap_tag);
        let issued = epoch.load(std::sync::atomic::Ordering::Acquire);
        let adopted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sent = self
            .media
            .control_confirmed(
                call_id,
                vec![MediaControl::AddHeard {
                    issued,
                    heard: vec![(tap_tag.to_string(), Box::new(sink))],
                    adopted: adopted.clone(),
                }],
            )
            .await;
        if let Err(error) = sent {
            tracing::error!(
                target: "siphon_rtp::media",
                call_id,
                %error,
                "a tee attached while the party is taken could not be given the takeover's view; refused"
            );
            self.media.drop_takeover_view_tag(call_id, tap_tag);
            return Err(refusal(error.to_string()));
        }
        // Confirmed is not adopted: a stale generation, or an actor that is not isolated, drops the
        // sink and leaves the tee's fork on the other party's voice. Refused while the call is taken.
        if !adopted.load(std::sync::atomic::Ordering::Acquire)
            && self.media.has_takeover_view(call_id)
        {
            self.media.drop_takeover_view_tag(call_id, tap_tag);
            return Err(refusal("the takeover is not current".to_string()));
        }
        Ok(())
    }

    /// [`Self::tee_leaves_takeover_view`] for a tee whose attach failed, whether it joined the view
    /// itself or only the takeover's own read saw it: whenever the call is taken.
    pub(in crate::engine) async fn tee_leaves_takeover_view_if_taken(
        &self,
        call_id: &str,
        tap_tag: &str,
    ) {
        if self.media.has_takeover_view(call_id) {
            self.tee_leaves_takeover_view(call_id, tap_tag).await;
        }
    }

    /// Take a tee off the takeover's view: its egress sink on the actor and its label on the call's
    /// mark. A no-op for a tee that never joined it.
    ///
    /// The removal is confirmed by the actor, like the swap it undoes: a lost one would leave a
    /// finished tee's sink on the playout tick until the detach. An actor that is gone has nothing
    /// to remove.
    pub(in crate::engine) async fn tee_leaves_takeover_view(&self, call_id: &str, tap_tag: &str) {
        self.media.drop_takeover_view_tag(call_id, tap_tag);
        let removed = self
            .media
            .control_confirmed(
                call_id,
                vec![MediaControl::RemoveEgressForkTagged {
                    toward_a: true,
                    tag: tap_tag.to_string(),
                }],
            )
            .await;
        if let Err(error) = removed {
            if error != crate::media_pipeline::ConfirmError::NoActor {
                tracing::warn!(
                    target: "siphon_rtp::media",
                    call_id,
                    %error,
                    "a finished tee's sink could not be taken off the takeover; it goes with the detach"
                );
            }
        }
    }

    /// The takeover ended: the recordings that took the bot into their "what the taken party hears"
    /// channel have it back on the other party (the actor did that in the step that lifted the
    /// isolation), so they no longer carry a sink of their own on the actor.
    fn takeover_heard_ended(&self, call_id: &str) {
        for mut entry in self.recordings.iter_mut() {
            let recording = entry.value_mut();
            if recording.call_id == call_id && !recording.bridge_taps.is_empty() {
                recording.egress_legs.clear();
            }
        }
    }

    /// Takeovers of the media actor currently registered (live, or ended and waiting for a detach).
    #[must_use]
    pub fn ws_actor_takeover_count(&self) -> usize {
        self.ws_actor_takeovers.len()
    }

    /// Chunks of the bot's audio waiting to be played to the taken party of `call_id`.
    #[must_use]
    pub fn ws_actor_takeover_queued(&self, call_id: &str) -> Option<usize> {
        self.ws_actor_takeovers
            .get(call_id)
            .map(|takeover| takeover.reader.queued())
    }
}

/// Ask the shell to detach and wait for it, aborting past [`SHELL_CLOSE_WAIT`].
async fn stop_shell(takeover: &mut ActorTakeover) {
    let shell = takeover.shell.take();
    stop_shell_handle(&takeover.control, shell).await;
}

async fn stop_shell_handle(
    control: &flume::Sender<HostedControl>,
    shell: Option<tokio::task::JoinHandle<()>>,
) {
    let Some(mut shell) = shell else {
        return;
    };
    // A full or closed mailbox is a shell that is ending anyway; the wait below covers it.
    let _ = control.try_send(HostedControl::Detach);
    if tokio::time::timeout(SHELL_CLOSE_WAIT, &mut shell)
        .await
        .is_err()
    {
        shell.abort();
        let _ = shell.await;
    }
}

/// Build the bot's side from the plan: the uplink pair and the core the shell runs, at the wire rate
/// and ptime the plan fixed. The core is built exactly as the standalone bridge builds its own from
/// the same profile (noise suppression, echo cancellation, the VAD and barge-in), at the wire rate,
/// because that is the domain both of its inputs are in once the conversion sits in the shell.
fn build_bot_side(
    call_id: &str,
    stream_id: &str,
    tap_tag: &str,
    plan: &TakeoverPlan,
    metadata: Option<serde_json::Value>,
) -> Result<BotSide, String> {
    let (sink, uplink, reader) =
        hosted_uplink(plan.party_rate, plan.wire_rate, plan.ptime_ms, tap_tag)
            .map_err(|error| format!("ws-takeover-sample-rate: {error}"))?;
    let format = MediaFormat {
        encoding: Encoding::L16,
        sample_rate: plan.wire_rate,
        channels: 1,
        bit_depth: 16,
        endianness: Endianness::Little,
        ptime: plan.ptime_ms,
    };
    let processing = plan.processing;
    let mut core = BridgeCore::new(
        format,
        stream_id,
        super::super::scope::call_id(call_id),
        WsDirection::Duplex,
        8, // playout cap (drop-oldest): late audio is worthless
    )
    .with_metadata(metadata)
    .with_noise_suppression(processing.noise_suppression)
    .with_echo_canceller(if processing.echo.enabled {
        crate::media_pipeline::build_echo_canceller(plan.wire_rate, processing.echo)
    } else {
        None
    });
    if let Some(vad) = processing.vad_config {
        let detector = vad.build_detector(plan.wire_rate, plan.ptime_ms)?;
        core = core.with_voice_detector(
            detector,
            vad.minimum_speech_frames(plan.ptime_ms),
            vad.barge_in,
        );
    }
    Ok(BotSide {
        core,
        uplink,
        sink,
        reader,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A poisoned sink lock must not panic the actor, and is reported once rather than once per frame.
    #[test]
    fn a_poisoned_uplink_lock_is_skipped_and_noted_once() {
        let (sink, _uplink, _reader) =
            hosted_uplink(8_000, 16_000, 20, "poisoned").expect("uplink");
        let inner = Arc::new(Mutex::new(sink));
        let poisoner = inner.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.lock();
            std::panic::resume_unwind(Box::new("poison the lock"));
        })
        .join();
        assert!(inner.is_poisoned());
        let mut shared = SharedUplink {
            inner,
            tag: "poisoned".to_string(),
            poison_logged: false,
        };
        shared.write_pcm(&[0i16; 160]);
        assert!(shared.poison_logged, "the first skipped frame is logged");
        shared.write_pcm(&[0i16; 160]);
        shared.on_dtmf('1', 80);
        shared.frame_undecodable();
    }
}
