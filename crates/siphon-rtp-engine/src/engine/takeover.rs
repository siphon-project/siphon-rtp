//! WebSocket takeover bridges: a WebSocket server becomes leg A's far side.

use siphon_rtp_codec::factory::{self, CodecSpec};
use siphon_rtp_datapath::{Datapath, EndpointId, FlowAction, SourceFilter};
use siphon_rtp_dsp::VoiceDetector;
use siphon_rtp_media::bridge::protocol::{Direction as WsDirection, MediaFormat};
use siphon_rtp_media::bridge::ws::{BridgeControl, BRIDGE_CONTROL_QUEUE};
use siphon_rtp_media::bridge::{run_bridge, BridgeEndReason, BridgeSession};
use siphon_rtp_media::jitter::JitterBuffer;
use siphon_rtp_media::leg::MediaLeg;
use siphon_rtp_proto::{
    CmdResult, Event, ProfileFlags, TakeoverParty, WsBridgeEndReason, WsVadEngine,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crate::sdp;

use super::negotiate::{apply_received_from, bridge_source_filter, random_ssrc};
use super::{error_result, ok_empty, unknown_call, ClientId, Engine, Leg, PipelineKind};

pub(super) mod actor;
mod anchor;
pub(super) mod join;
mod shared_refusals;
mod x3;

/// Test hooks of a takeover's stages: parked after it marked the call, parked after the actor applied
/// its attach (each `(reached, proceed)`), and run inside its read of the recordings.
#[cfg(test)]
#[derive(Default)]
pub(super) struct TakeoverHooks {
    pub(super) marked: std::sync::Mutex<Option<TakeoverGate>>,
    pub(super) applied: std::sync::Mutex<Option<TakeoverGate>>,
    pub(super) heard_scan: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Runs once between the two reads of [`Engine::recording_is_pending_or_registered`], with the
    /// registered recordings.
    pub(super) between_recording_reads: std::sync::Mutex<Option<RecordingReadsHook>>,
}

/// A hook run with the registered recordings.
#[cfg(test)]
pub(super) type RecordingReadsHook =
    Box<dyn FnOnce(&dashmap::DashMap<String, super::record::AudioRecording>) + Send>;

/// `(reached, proceed)`: the takeover notifies the first and waits for the second.
#[cfg(test)]
pub(super) type TakeoverGate = (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>);

/// Everything [`Engine::setup_ws_bridge`] needs to stand one WebSocket-takeover bridge up. A struct
/// rather than a parameter list because a secure takeover adds the leg's SRTP state and its ICE gate
/// to an already-wide signature.
pub(super) struct WsBridgeSetup<'a> {
    /// The call the bridge belongs to (also the WS `start` stream id).
    pub(super) call_id: &'a str,
    /// The WebSocket media server to dial (`ws://` or `wss://`).
    pub(super) ws_uri: &'a str,
    /// Leg A's RTP endpoint — redirected to the bridge, and the socket the downlink leaves from.
    pub(super) endpoint_a: EndpointId,
    /// Leg A's signalled transport address: the initial downlink destination (ICE may re-point it).
    pub(super) a_rtp: SocketAddr,
    /// A's negotiated primary codec — the bridge decodes it uplink and encodes it downlink.
    pub(super) codec: Option<&'a CodecSpec>,
    /// The RTPBleed source gate for A's ingress (docs/security-and-nat.md §4 layer 2).
    pub(super) accepted_source: SourceFilter,
    /// A full RFC 8445 agent runs on this leg and has not selected a pair yet: the gate above is open
    /// for peer-reflexive checks, so the registry drops **all** media until the selection lands.
    pub(super) ice_pending: bool,
    /// SRTP crypto for a secure offerer — SDES-keyed up front, or DTLS-pending. `None` = plaintext.
    pub(super) secure: Option<Arc<crate::ws_bridge::WsSecureLeg>>,
    /// The wire rate and uplink processing, resolved from the controller's profile by
    /// [`WsBridgeProcessing::from_profile`]. The wire rate is validated before anything is installed
    /// or dialled.
    pub(super) processing: WsBridgeProcessing,
    /// The downlink destination + latch to **reuse**, on a re-point ([`Engine::start_ws_bridge`] on
    /// a call that already has a bridge). `None` mints a fresh one aimed at `a_rtp`, which is what
    /// every negotiation-time setup wants. Carried across a re-point because it is leg A's state, not
    /// the connection's: an ICE selection that already landed (RFC 8445 §8.1.1) published the chosen
    /// pair there, and the leg's own media may have latched a source since — a fresh one would send
    /// the replacement bridge's downlink back to the signalled `c=` address the NATed peer cannot
    /// receive on.
    pub(super) egress: Option<Arc<crate::ws_bridge::WsEgress>>,
    /// Set only when this bridge is **taking over a live relay** — the flows to switch off, and the
    /// ones a later detach switches back on. `None` at negotiation time, where there is no relay yet.
    pub(super) takeover: Option<WsRelayTakeover>,
    /// The controller's opaque per-attach JSON object, already validated, sent as `metadata` in the
    /// bot's `start` frame. Only a runtime `attach_ws_bridge` sets it; negotiation-time setups send
    /// none. Deliberately **not** kept on [`WsBridge`]: a re-point takes the new attach's value, and
    /// a bridge does not reconnect, so nothing ever needs the old one again.
    pub(super) metadata: Option<serde_json::Value>,
    /// A connection the caller has **already** dialled, used instead of dialling `ws_uri` here.
    ///
    /// Only a re-point supplies one, and it has to: a re-point must stop the outgoing bridge before
    /// the replacement can own the leg, and if the new dial then failed the call would be left
    /// redirected into nothing with the relay-restore plan already dropped. Dialling first turns that
    /// into a clean refusal with the live bridge still up. Everything this function does *before* the
    /// dial — resolving the codec, validating the wire rate, building the resamplers and the detector
    /// — is, on a re-point, a rerun of a computation that already succeeded for these exact
    /// parameters, so nothing between here and the redirect can fail on that path.
    pub(super) socket: Option<WsClientSocket>,
}

/// A takeover bridge's L16 wire rate and uplink processing — everything about a bridge a
/// controller's [`ProfileFlags`] decides, as one value.
///
/// One type, resolved in one place, because four paths build a bridge from a profile: `offer` and
/// `answer` on a two-leg call, `answer_local` on a single-leg one, and a runtime
/// [`Command::AttachWsBridge`](siphon_rtp_proto::Command) that names one. A runtime attach reading
/// its profile any differently would give the same bot a different wire from the same request, and
/// that difference is exactly what a runtime attach without a profile used to show (an 8 kHz
/// `start` where the answer path reported 16 kHz, and no turn-taking).
///
/// [`Default`] is the posture of a bridge nobody configured: the leg's own codec rate, every uplink
/// stage off. An empty profile resolves to it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct WsBridgeProcessing {
    /// The L16 wire rate the WS server exchanges, independent of A's codec rate and applied in both
    /// directions. `None` follows A's codec rate.
    pub(super) wire_sample_rate: Option<u32>,
    /// Clean A's uplink toward the WS server.
    pub(super) noise_suppression: bool,
    /// Cancel A's uplink echo against the downlink the bridge plays toward the call, and how — the
    /// search window or long tail, and whether the residual post-filter is chained.
    pub(super) echo: crate::media_pipeline::EchoProfile,
    /// Local energy-VAD turn-taking / barge-in, when the profile asked for it.
    pub(super) vad_config: Option<WsVadConfig>,
}

impl WsBridgeProcessing {
    /// Resolve the bridge's wire rate and uplink processing from a controller profile:
    /// `ws_sample_rate`, `noise_suppression`, the `echo_*` settings and the `ws_vad*` /
    /// `ws_barge_in` turn-taking. Nothing else in the profile is read.
    pub(super) fn from_profile(profile: &ProfileFlags) -> Self {
        Self {
            wire_sample_rate: profile.ws_sample_rate,
            noise_suppression: profile.noise_suppression,
            echo: crate::media_pipeline::EchoProfile::from_profile(profile),
            vad_config: WsVadConfig::from_profile(profile),
        }
    }
}

/// Check and resolve the profile a runtime [`Command::AttachWsBridge`](siphon_rtp_proto::Command)
/// names, exactly as the negotiation paths treat the profile that carries `ws_uri`.
///
/// # Errors
/// The reason the profile cannot be served — the same refusal `answer_local` gives it, or an
/// unserviceable `ws_sample_rate` — before anything about the call has changed.
fn resolve_attach_profile(profile: &ProfileFlags) -> Result<WsBridgeProcessing, String> {
    crate::media_pipeline::validate_profile(profile)?;
    if profile.capture.is_some() {
        return Err(
            "capture does not apply to a WebSocket takeover; use start_capture on the call"
                .to_string(),
        );
    }
    let processing = WsBridgeProcessing::from_profile(profile);
    if let Some(rate) = processing.wire_sample_rate {
        siphon_rtp_media::bridge::wire_rate::validate_wire_sample_rate(rate)
            .map_err(|error| format!("ws-takeover-sample-rate: {error}"))?;
    }
    Ok(processing)
}

/// Why an attach's `mode` / `whisper_to` cannot be honoured, before anything is looked up, dialled
/// or parked. A refusal and never a fallback: a join or whisper must not silently take a party over.
///
/// Only the combinations of `mode` and `whisper_to` that make no sense are refused here; whether the
/// call can be joined is the plan's question ([`Engine::attach_ws_join`]).
fn join_mode_refusal(
    mode: siphon_rtp_proto::WsBridgeMode,
    whisper_to: Option<siphon_rtp_proto::TakeoverParty>,
) -> Option<&'static str> {
    use siphon_rtp_proto::WsBridgeMode;
    match (mode, whisper_to) {
        (WsBridgeMode::Whisper, None) => Some(
            "ws-takeover-whisper-to-missing: mode whisper names the party that hears the bot \
             (whisper_to: offerer | answerer)",
        ),
        (WsBridgeMode::Takeover | WsBridgeMode::Join, Some(_)) => {
            Some("ws-takeover-whisper-to-unexpected: whisper_to applies to mode whisper only")
        }
        (WsBridgeMode::Join | WsBridgeMode::Whisper, _) | (WsBridgeMode::Takeover, None) => None,
    }
}

/// Check an attach's opaque `metadata` (an object of bounded size) before anything is dialled or
/// stopped, and leave a trace of its size, never its content.
///
/// # Errors
/// `ws-metadata-not-an-object` or `ws-metadata-too-large`.
fn validate_attach_metadata(
    call_id: &str,
    metadata: Option<&serde_json::Value>,
) -> Result<(), String> {
    let Some(value) = metadata else {
        return Ok(());
    };
    let bytes = siphon_rtp_proto::validate_ws_metadata(value).map_err(|error| error.to_string())?;
    tracing::debug!(
        target: "siphon_rtp::media",
        call_id,
        bytes,
        keys = value.as_object().map_or(0, serde_json::Map::len),
        "ws bridge attach carries start metadata"
    );
    Ok(())
}

#[cfg(test)]
impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The wire rate and uplink processing the call's takeover bridge runs, if it has one.
    pub(super) fn ws_bridge_processing(&self, call_id: &str) -> Option<WsBridgeProcessing> {
        self.ws_bridges.get(call_id).map(|bridge| bridge.processing)
    }
}

use super::ws_dial::WsClientSocket;

/// The refusal of a takeover whose call was deleted or created again while its WebSocket was dialled.
pub(super) const SUPERSEDED_DIAL: &str = "call-superseded: the call was deleted or created again \
    while the WebSocket was being dialled";

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Which creation of the call-id is registered now ([`Call::instance`]), `None` when there is none.
    pub(super) fn call_instance(&self, call_id: &str) -> Option<u64> {
        self.calls.get(call_id).map(|call| call.instance)
    }

    /// The telephone-event payload type the caller of `call_id` sends events on and the clock rate of
    /// that stream. For an `offer_local` call it is the offer's number (the caller sends on the
    /// engine's numbering); otherwise the negotiated one. The rate is the event stream's own, which
    /// need not be the audio codec's (RFC 4733 §2.5: a duration counts in the event's clock).
    fn telephone_event_of(&self, call_id: &str) -> Option<(u8, u32)> {
        self.owned_call_internal(call_id, |call| {
            call.local_ingress()
                .and_then(|ingress| ingress.event_payload_type.zip(ingress.event_clock_rate_hz))
                .or(call
                    .near_telephone_event
                    .map(|event| (event.payload_type, event.clock_rate_hz)))
        })
        .flatten()
    }

    /// Whether the caller of `call_id` receives media: false for a party that declared `sendonly` or
    /// `inactive` (RFC 3264 §6.1).
    fn peer_receives(&self, call_id: &str) -> bool {
        self.calls
            .get(call_id)
            .is_none_or(|call| call.near_direction.receives())
    }

    /// Bring a live takeover bridge's downlink in line with the caller's current direction, after a
    /// re-offer or the answer to one changed it (a hold stops the downlink, a resume restarts it).
    /// A no-op for a call with no bridge. Never called with a call registry guard held.
    pub(super) fn sync_ws_peer_receives(&self, call_id: &str) {
        if let Some(egress) = self.ws.egress_of(call_id) {
            egress.set_peer_receives(self.peer_receives(call_id));
            if self
                .calls
                .get(call_id)
                .is_some_and(|call| call.latch_off.near)
            {
                egress.disable_latch();
            }
        }
    }
}

/// Switching a live two-party relay onto a WebSocket takeover, and back again.
///
/// The two halves are recorded together because they are one decision: `displace` is applied with
/// the redirect that hands leg A to the bridge, and `restore` is the exact set of `Forward` rules
/// [`Engine::detach_ws_bridge`] reinstalls to give the call its A↔B path back. Keeping the restore
/// verbatim — rather than recomputing a relay at detach time — is what makes the detach safe: the
/// engine puts back precisely what it took away, gate and latch policy included, and never has to
/// invent a media path from state it does not hold.
#[derive(Clone, Debug)]
pub(super) struct WsRelayTakeover {
    /// Applied when the bridge is installed: every endpoint of the displaced relay goes to
    /// [`FlowAction::Drop`]. Leg B's ingress included — with A's media owned by the bridge there is
    /// nowhere to forward it, and leaving the rule up would mix B's audio into the bridge's downlink
    /// on A's socket. RFC 3264 §8: the parties' negotiated addresses do not move; only what the
    /// engine does with the packets does.
    displace: Vec<(EndpointId, FlowAction)>,
    /// Reinstalled on detach — the call's own `relay_flows`, untouched.
    restore: Vec<(EndpointId, FlowAction)>,
    /// The [`PipelineKind`] the call had before the takeover, restored alongside the flows.
    restore_pipeline: PipelineKind,
    /// The relay was held in the userspace pipeline by a lawful interception alone: its actor is
    /// released when the bridge takes the leg, and the interception follows the leg onto the bridge.
    /// A detach puts the relay back on the kernel path and the interception back on a pipeline.
    release_actor: bool,
}

/// A live WebSocket **takeover** bridge, tracked per call alongside the [`crate::ws_bridge`]
/// registry that routes its packets.
///
/// The registry owns the datapath route and the two tasks; this owns everything the *control plane*
/// needs and the registry has no business knowing: who to send the lifecycle events to, the
/// once-only end latch, the negotiated shape to carry across a re-point, and the relay to restore.
/// It is held here (rather than on the `Call`) for the same reason [`WsTee`] is: the end event is
/// emitted during teardown, *after* `delete` has already removed the call.
pub(super) struct WsBridge {
    /// The call's offerer tag and owning control client, copied at setup so the end event can still
    /// be addressed once the call itself is gone.
    from_tag: String,
    owner: ClientId,
    /// The bridge's `streamId` — the same one the WS `start` frame carries, so a controller can line
    /// the control events up against the media stream.
    stream_id: String,
    /// Where this bridge is currently pointed. Read back by observability and re-point logging.
    ws_uri: String,
    /// Set once an end event has been emitted, so the controller sees exactly one `ws_bridge_ended`
    /// whether the server, the transport or a detach got there first.
    ended: Arc<std::sync::atomic::AtomicBool>,
    /// The leg's negotiated codec, kept so a re-point rebuilds the same coder pair rather than
    /// re-deriving it from a `Call` that (on `answer_local`) may never have recorded one.
    codec: CodecSpec,
    /// Leg A's signalled RTP address — the fresh-watch seed, kept for the record's own sake.
    a_rtp: SocketAddr,
    /// The negotiated L16 wire rate, and the uplink processing the profile asked for. Carried across
    /// a re-point: a controller moving a voice-AI call to a second consumer asked for a different
    /// *destination*, not for its VAD, noise suppression or wire rate to be silently turned off.
    processing: WsBridgeProcessing,
    /// The relay this bridge displaced, or `None` when the bridge *is* the call's negotiated media
    /// path (`ProfileFlags::ws_uri`). This is exactly what makes a detach possible or not — see
    /// [`Engine::detach_ws_bridge`].
    takeover: Option<WsRelayTakeover>,
    /// The mailbox into the running bridge task — the only way to reach its session, which that
    /// task owns. Used to attach and detach decoded-recording taps.
    control: flume::Sender<BridgeControl>,
}

/// What a decoded recording needs to know about a call's running takeover bridge.
pub(super) struct BridgeRecordingTarget {
    pub(super) control: flume::Sender<BridgeControl>,
    /// The leg's codec, which the bridge decodes and encodes in.
    pub(super) codec: CodecSpec,
    /// The bridge displaced a two-leg relay rather than being the call's own media path.
    pub(super) relay_takeover: bool,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Stand up the WebSocket bridge for leg A: install `Redirect` on A's RTP endpoint, dial the WS
    /// server as a client, build a [`BridgeSession`] on a [`MediaLeg`] in A's codec, and spawn the
    /// bridge + the rtp_out→datapath drain task, registering both in the [`WsRegistry`]. The bridge's
    /// `rtp_in` is fed by the redirect dispatcher (gated by `accepted_source` — RTPBleed defence,
    /// `Redirect` skips the datapath gate). Dials both `ws://` and `wss://` (TLS on ring/rustls).
    ///
    /// `wire_sample_rate` is the controller's `ProfileFlags::ws_sample_rate`: the L16 rate the server
    /// exchanges, independent of A's codec rate and applied in **both** directions. `None` keeps the
    /// historical behaviour (follow A's codec). It is validated **before** anything is installed or
    /// dialled, so an unserviceable rate is a clean rejection with no redirect, no socket and no
    /// half-attached leg.
    ///
    /// On a **secure** takeover leg (`setup.secure`) the registry SRTP-decrypts A's ingress before the
    /// bridge sees it and the drain task SRTP-encrypts the downlink before it leaves — fail-closed
    /// both ways, so an unkeyed or failing leg emits nothing rather than plaintext (RFC 3711).
    ///
    /// The dial happens **before** any flow is installed. At negotiation time that only shortens the
    /// window in which A's endpoint is redirected with no route behind it; for a runtime attach it is
    /// load-bearing, because the call is *already carrying audio* and a failed dial must leave it
    /// exactly as it was rather than redirected into nothing. `setup.takeover` then switches the
    /// displaced relay off in the same step as the redirect, so B's media never mixes into the
    /// bridge's downlink on A's socket.
    ///
    /// Emits [`Event::WsBridgeStarted`] on success, and arranges the matching
    /// [`Event::WsBridgeEnded`] for whenever the bridge stops — including when the *server* ends it,
    /// which was previously silent. That silence is the failure this reports: a takeover bridge is
    /// leg A's only far side, so a bridge that dies without a word is a live call gone one-way with
    /// nothing anywhere saying so.
    pub(super) async fn setup_ws_bridge(&self, setup: WsBridgeSetup<'_>) -> Result<(), String> {
        let WsBridgeSetup {
            call_id,
            ws_uri,
            endpoint_a,
            a_rtp,
            codec,
            accepted_source,
            ice_pending,
            secure,
            processing,
            egress: existing_egress,
            takeover,
            metadata,
            socket: dialled,
        } = setup;
        use siphon_rtp_media::bridge::wire_rate::{validate_wire_sample_rate, wire_resampler};
        let WsBridgeProcessing {
            wire_sample_rate,
            noise_suppression,
            echo,
            vad_config,
        } = processing;

        // The lifecycle events are addressed to the call's owner and carry its offerer tag, and both
        // have to be captured now: teardown emits the end event after `delete` has removed the call.
        let Some((from_tag, owner, instance)) = self.owned_call_internal(call_id, |call| {
            (call.from_tag.clone(), call.owner, call.instance)
        }) else {
            return Err("call no longer exists".to_string());
        };

        let Some(codec) = codec else {
            return Err("offer carried no usable audio codec for the WS bridge".to_string());
        };
        // Build A's codec pair for the leg: decode A's RTP → L16 uplink; encode L16 downlink → A's RTP.
        let decoder = factory::decoder_for(codec).map_err(|error| error.to_string())?;
        let encoder = factory::encoder_for(codec).map_err(|error| error.to_string())?;
        let ptime = std::time::Duration::from_millis(u64::from(codec.ptime_ms.max(1)));

        // The leg's PCM rate is what the *decoder* emits, which is not the RTP clock for G.722
        // (16 kHz audio, 8 kHz RTP clock; RFC 3551 §4.5.2). Read it before the decoder moves into the
        // leg — and before the redirect is installed, because the wire rate is resolved against it and
        // a rejection here must leave the call exactly as it found it.
        let leg_pcm_rate = decoder.params().sample_rate_hz;
        let wire_rate = match wire_sample_rate {
            Some(requested) => {
                validate_wire_sample_rate(requested).map_err(|error| error.to_string())?
            }
            None => leg_pcm_rate,
        };
        // Uplink converts the leg into the wire (what the server hears); downlink converts the wire
        // back into the leg (what the call hears). Both are `None` when the rates already match, so a
        // bridge that did not ask for a rate takes the exact path it always took.
        let uplink_resampler =
            wire_resampler(leg_pcm_rate, wire_rate).map_err(|error| error.to_string())?;
        let downlink_resampler =
            wire_resampler(wire_rate, leg_pcm_rate).map_err(|error| error.to_string())?;

        // Dial the WS server (or take the connection the caller already dialled — see
        // `WsBridgeSetup::socket`). Before anything is installed, so a dial that fails leaves the
        // call's datapath untouched, which for a runtime attach means still relaying.
        let _verb_hold = self.join_verb_guard(call_id)?;
        let socket = match dialled {
            Some(socket) => socket,
            None => {
                let socket = self.dial_ws(call_id, ws_uri).await?;
                // The dial is a long await, and the call-id may have been deleted and created again
                // meanwhile: what comes back belongs to the call this setup began on, or to nothing.
                if self.call_instance(call_id) != Some(instance) {
                    return Err(SUPERSEDED_DIAL.to_string());
                }
                socket
            }
        };

        // Which endpoint a relay actor keeps (it is stopped only once the bridge is live; see
        // `switch_leg_to_bridge`).
        let keep_a: Option<EndpointId> = takeover
            .as_ref()
            .is_some_and(|t| t.release_actor)
            .then_some(endpoint_a);

        // A jitter buffer shallow enough for low-latency voice-AI (target 1, cap 16 — the bridge
        // pops one frame per ptime tick, the consumer's cadence being the sample-tick clock).
        let mut leg = MediaLeg::new(
            decoder,
            encoder,
            JitterBuffer::new(1, 16),
            random_ssrc(),
            codec.payload_type,
        );
        let also_decoded = self
            .owned_call_internal(call_id, |call| call.local_also_decoded())
            .unwrap_or_default();
        let ingress_payload_type = self
            .owned_call_internal(call_id, |call| call.local_ingress())
            .flatten()
            .map(|ingress| ingress.audio_payload_type);
        // The route accepts exactly the payload types a decoder was registered for: one source of
        // truth, so no packet is admitted that the leg cannot decode.
        let also_audio = add_also_decoded(&mut leg, call_id, ingress_payload_type, &also_decoded);
        // The WS media format advertised in `start`: L16 at the **negotiated wire rate**, mono, LE.
        // This is authoritative — the server frames binary audio against it in both directions, so it
        // must be the rate the session actually converts to, never the leg's codec rate.
        let format = MediaFormat {
            encoding: siphon_rtp_media::bridge::protocol::Encoding::L16,
            sample_rate: wire_rate,
            channels: 1,
            bit_depth: 16,
            endianness: siphon_rtp_media::bridge::protocol::Endianness::Little,
            ptime: codec.ptime_ms.max(1),
        };
        // The `streamId` the WS `start` frame announces — and, on the control plane, the correlator
        // carried by `ws_bridge_started` / `ws_bridge_ended`. One value, so the two line up.
        // The `start` frame's `callId` is the SIP call id; the stream id carries the scope too, so
        // two scopes of one call id are two streams.
        let stream_id = format!("ws-{}", super::scope::external(call_id));
        let mut session = BridgeSession::new(
            leg,
            format,
            stream_id.clone(),
            super::scope::call_id(call_id).to_string(),
            WsDirection::Duplex,
            8, // playout cap (drop-oldest): late audio is worthless
        )
        // Convert between A's codec rate and the wire rate in both directions (no-ops when equal).
        .with_rate_conversion(uplink_resampler, downlink_resampler)
        // A takeover leg is the caller's only far side: nothing else feeds this call, and a WS server
        // is quiet for most of a conversation. Without an idle floor the leg emits RTP only while the
        // bot is speaking, which reads to the caller as dead air, lets the NAT pinhole toward them
        // expire, and leaves the egress clock stopped between turns.
        .with_comfort_idle(true)
        // The controller's per-attach value for the `start` frame, if it sent one.
        .with_metadata(metadata)
        // RFC 4733 telephone-events are demultiplexed before the audio path, whose decoder would turn
        // a digit into bogus PCM; each press goes to the server as a `dtmf` message. The number the
        // caller sends events on is the offer's, for an `offer_local` call, else the negotiated one.
        .with_telephone_event(self.telephone_event_of(call_id))
        // Clean leg A's uplink audio toward the voice-AI server when requested (rate-gated inside).
        .with_noise_suppression(noise_suppression)
        // Cancel leg A's uplink echo toward the voice-AI server, referenced against the downlink the
        // bridge plays toward the call — so the model does not hear its own speech reflected by the
        // phone. Built at the **wire** rate, because that is the domain both of its inputs are in
        // once the conversion sits in the RTP shell: the near end is the converted uplink and the
        // far-end reference is the server's own downlink frame. Single-sourced from the same
        // `build_echo_canceller` the transcode path uses (an unsupported rate keeps the uplink
        // uncancelled rather than failing the bridge).
        .with_echo_canceller(if echo.enabled {
            crate::media_pipeline::build_echo_canceller(wire_rate, echo)
        } else {
            None
        });
        // Local VAD turn-taking (speech_started/stopped + optional barge-in) when requested. Both
        // the trailing hangover and the leading minimum-speech run are carried in ms and converted
        // to ptime frames now that the codec ptime is known. The neural detector can refuse, which
        // fails the bridge rather than silently downgrading to the detector the controller was
        // trying to avoid.
        //
        // Built at the **wire** rate, not the leg's codec rate: the rate conversion sits in the RTP
        // shell, so by the time a frame reaches the core — where the detector runs — it is already
        // in the wire domain, exactly like the noise suppressor and the echo canceller above.
        // Handing the detector the codec rate would have it frame against a length the audio no
        // longer has. (The neural detector resamples anything that is not 16 kHz into itself.)
        if let Some(vad) = vad_config {
            let ptime_ms = codec.ptime_ms.max(1);
            let detector = vad.build_detector(wire_rate, ptime_ms)?;
            let minimum_speech_frames = vad.minimum_speech_frames(ptime_ms);
            tracing::debug!(
                target: "media",
                %call_id,
                engine = ?vad.engine,
                pcm_rate_hz = wire_rate,
                hangover_frames = vad.hangover_frames(ptime_ms),
                minimum_speech_frames,
                barge_in = vad.barge_in,
                "ws bridge uplink VAD selected"
            );
            session = session.with_voice_detector(detector, minimum_speech_frames, vad.barge_in);
        }

        let (rtp_in_tx, rtp_in_rx) = flume::bounded::<bytes::Bytes>(1024);
        let (rtp_out_tx, rtp_out_rx) = flume::bounded::<bytes::Bytes>(1024);

        // The bridge is announced (`ws_bridge_started`) only once it is live: registered and with the
        // call's leg redirected to it (below), so a controller is never told of a bridge whose
        // redirect was refused. The tasks run from the moment they are spawned, and a WS server that
        // closes on the handshake makes `run_bridge` return almost at once, so the bridge task holds
        // its `ws_bridge_ended` until the start has been enqueued (the event channel is FIFO, so the
        // end can only be queued behind the start). A bridge that never comes up is aborted while it
        // waits here, and reports nothing.
        let (announced, announced_wait) = tokio::sync::oneshot::channel::<()>();

        // Where the downlink goes. Published rather than captured so the leg's own symmetric-RTP
        // latch and an ICE selection can both re-point it mid-call (RFC 8445 §8.1.1) — a takeover
        // leg's egress belongs to this drain task, not to a datapath forward rule, so neither the
        // datapath's latch nor `Datapath::adopt_source` would ever reach it.
        // Reused verbatim on a re-point (see `WsBridgeSetup::egress`), so a selection or a latch that
        // has already landed keeps steering the downlink; minted at `a_rtp` for a first attach.
        let egress_carried = existing_egress.is_some();
        let egress = existing_egress.unwrap_or_else(|| {
            // The call's own breakdown, so a bridge attached again after a detach adds to the
            // drops the earlier one counted.
            let drops = self
                .calls
                .get_mut(call_id)
                .map(|mut call| call.ws_drops_of(endpoint_a))
                .unwrap_or_default();
            Arc::new(crate::ws_bridge::WsEgress::new(a_rtp, ice_pending).with_drops(drops))
        });
        // A bridge stood up on an intercepted call is tapped before either task is spawned, so the
        // first frame in either direction is tapped (the bridge's comfort idle can emit at once and
        // the drain taps what it sends). A re-point carries the leg's egress state, taps
        // included, so only a new leg needs it. ETSI TS 103 221-2 §5.2.
        if !egress_carried {
            self.tap_new_bridge_leg(call_id, endpoint_a, &egress);
        }
        // RFC 3264 §6.1: a party that declared `sendonly` or `inactive` is sent no media at all, not
        // the bot's audio and not comfort idle. Set before either task runs, so not one frame leaves
        // first. The direction is the leg's, so a carried egress takes the call's current one too: a
        // re-point must not keep a flag a hold or a resume has made stale.
        egress.set_peer_receives(self.peer_receives(call_id));
        if self
            .calls
            .get(call_id)
            .is_some_and(|call| call.latch_off.near)
        {
            egress.disable_latch();
        }
        // The bridge: pump A's RTP (rtp_in) ↔ WS, render WS downlink to RTP (rtp_out). Whichever way
        // it ends, say so once — a detach that beat it to the latch has already reported `Detached`.
        let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (control, control_rx) = flume::bounded(BRIDGE_CONTROL_QUEUE);
        let bridge_task = {
            let events = self.event_sink(owner);
            let call_id = call_id.to_string();
            let from_tag = from_tag.clone();
            let stream_id = stream_id.clone();
            let ended = ended.clone();
            tokio::spawn(async move {
                let bridge = run_bridge(socket, session, rtp_in_rx, rtp_out_tx, control_rx, ptime);
                let reason = match bridge.await {
                    Ok(BridgeEndReason::ServerClosed) => WsBridgeEndReason::ServerClosed,
                    Ok(BridgeEndReason::ServerStopped) => WsBridgeEndReason::ServerStopped,
                    Ok(BridgeEndReason::CallEnded) => WsBridgeEndReason::CallEnded,
                    Err(error) => {
                        tracing::debug!(%error, %call_id, "ws bridge exited with error");
                        WsBridgeEndReason::TransportError
                    }
                };
                if announced_wait.await.is_err() {
                    return;
                }
                emit_ws_bridge_ended(
                    events.as_ref(),
                    &ended,
                    &call_id,
                    &from_tag,
                    &stream_id,
                    reason,
                    // The registry path only ever takes the offerer (leg A).
                    TakeoverParty::Offerer,
                );
            })
        };
        // The drain: forward each rendered downlink RTP packet out A's endpoint toward A, encrypting
        // it first on a secure leg. This is the ONLY egress site a takeover call has — `play_media`,
        // `play_dtmf`, recording, SIPREC and the WS tee all refuse a `PipelineKind::Ws` call, and a
        // takeover call has no media actor and no forward rule — so encrypting here covers the whole
        // egress surface of a secure takeover.
        let datapath = self.datapath.clone();
        let drain_endpoint = endpoint_a;
        let drain_secure = secure.clone();
        let drain_egress = egress.subscribe();
        let drain_receives = egress.peer_receives_flag();
        let drain_taps = egress.taps().subscribe();
        let drain_task = tokio::spawn(async move {
            let mut sealed = Vec::new();
            while let Ok(packet) = rtp_out_rx.recv_async().await {
                // Copy the destination out of the watch before any `.await` — never hold its guard
                // across a yield point.
                if !drain_receives.load(std::sync::atomic::Ordering::Relaxed) {
                    continue;
                }
                let Some(destination) = *drain_egress.borrow() else {
                    // An ICE leg before its agent selects: nowhere it may send (RFC 8445 §12).
                    continue;
                };
                // Fail closed: an unkeyed leg (DTLS still handshaking) or a crypto failure drops the
                // frame. Sending it in the clear toward a peer that negotiated SRTP is both
                // unplayable and a confidentiality break. A frame that is sent is first delivered, in
                // plaintext, to the lawful-interception taps of the leg.
                let Some(datagram) = crate::ws_x3::downlink_datagram(
                    &packet,
                    drain_secure.as_deref(),
                    &mut sealed,
                    &drain_taps,
                    destination,
                ) else {
                    continue;
                };
                if let Err(error) = datapath.send(drain_endpoint, destination, datagram).await {
                    tracing::debug!(%error, "ws bridge downlink send failed");
                }
            }
        });

        self.ws.register(crate::ws_bridge::WsCallPlan {
            call_id: call_id.to_string(),
            endpoint_a,
            accepted_source,
            ice_pending,
            secure,
            egress,
            // A takeover leg has no per-call actor to stamp its liveness from, so the registry
            // carries the datapath itself and stamps on each accepted packet.
            activity: Arc::new(self.datapath.clone()),
            rtp_in: rtp_in_tx,
            // An `offer_local` call decodes the one payload type its offer numbered; the route
            // reads it off the call, so a re-point and a detach carry it without being told.
            ingress_payload_type: self
                .owned_call_internal(call_id, |call| call.local_ingress())
                .flatten()
                .map(|ingress| crate::ws_bridge::IngressPayloadTypes {
                    audio: ingress.audio_payload_type,
                    event: ingress.event_payload_type,
                    also_audio,
                }),
            bridge_task,
            drain_task,
            // The leg's own engine address is the capture's destination: a takeover leg
            // terminates the caller's RTCP instead of relaying it anywhere.
            rtcp_tap: self.datapath.rtcp_tap().zip(
                self.owned_call_internal(call_id, |call| {
                    std::iter::once(call.near)
                        .chain(call.far)
                        .find(|leg| leg.rtp.id == endpoint_a)
                        .map(|leg| leg.rtp.local_addr)
                })
                .flatten(),
            ),
        });
        // The bridge now owns the leg's route, so redirecting the live leg to it cannot drop a datagram
        // (a registry sees only what a `Redirect` routes to it, and the registered route carries the
        // source gate). A refusal takes the registration back, stops both tasks without reporting
        // anything, and leaves the call on the path it had.
        if let Err(reason) = self.switch_leg_to_bridge(takeover.as_ref(), endpoint_a, keep_a) {
            if let Some(tasks) = self.ws.deregister(call_id) {
                tasks.joined().await;
            }
            return Err(reason);
        }
        let (from_tag_started, stream_id_started) = (from_tag.clone(), stream_id.clone());
        self.ws_bridges.insert(
            call_id.to_string(),
            WsBridge {
                from_tag,
                owner,
                stream_id,
                ws_uri: ws_uri.to_string(),
                ended,
                codec: codec.clone(),
                a_rtp,
                processing,
                takeover,
                control,
            },
        );
        self.push_event(
            owner,
            Event::ws_bridge_started(
                call_id.to_string(),
                from_tag_started,
                stream_id_started,
                ws_uri.to_string(),
                wire_rate,
                Some(TakeoverParty::Offerer),
            ),
        );
        // The start is enqueued: the bridge task may now report its end.
        let _ = announced.send(());
        tracing::info!(
            target: "siphon_rtp::media",
            call_id,
            ws_uri,
            leg_sample_rate = leg_pcm_rate,
            wire_sample_rate = wire_rate,
            converted = wire_rate != leg_pcm_rate,
            "ws bridge attached"
        );
        Ok(())
    }

    /// Switch the call's live leg to its registered bridge: switch the displaced relay off (all
    /// `Drop`) and redirect A's RTP to the bridge, back to back. Empty at negotiation time (there is
    /// no relay to displace before the call is answered).
    ///
    /// A relay that only an interception held in the userspace pipeline keeps leg A on its actor until
    /// the bridge is registered and tapped (the caller then stops the actor): leg A stays redirected,
    /// so no packet of it is ever dropped or left untapped at the switch. The dispatcher offers a
    /// packet to the actor before the bridge, so a packet takes exactly one path and is delivered once.
    ///
    /// On any refusal the displaced relay is put back (except `keep_a`, which the actor owns), so the
    /// call is left on the path it had.
    fn switch_leg_to_bridge(
        &self,
        takeover: Option<&WsRelayTakeover>,
        endpoint_a: EndpointId,
        keep_a: Option<EndpointId>,
    ) -> Result<(), String> {
        if let Some(takeover) = takeover {
            for (endpoint, action) in &takeover.displace {
                if Some(*endpoint) == keep_a {
                    continue;
                }
                if let Err(error) = self.datapath.install_flow(*endpoint, *action) {
                    let _ = self.restore_displaced_relay_except(takeover, keep_a.as_slice());
                    return Err(format!("displace relay flow for WS takeover: {error}"));
                }
            }
        }
        if let Err(error) = self.datapath.install_flow(endpoint_a, FlowAction::Redirect) {
            // Nothing owns the leg any more, so put the relay back rather than leave the call half
            // displaced with no bridge and no record to detach.
            if let Some(takeover) = takeover {
                let _ = self.restore_displaced_relay_except(takeover, keep_a.as_slice());
            }
            return Err(format!("install WS bridge redirect: {error}"));
        }
        Ok(())
    }

    /// Reinstall the `Forward` rules a takeover displaced, except on the endpoints in `keep`. Shared
    /// by the detach path and by the rollback in [`Self::setup_ws_bridge`].
    ///
    /// Every rule is attempted even after one fails, so a partial restore is as complete as it can
    /// be rather than stopping at the first endpoint — but the failure is both logged at ERROR and
    /// returned, because a leg left without a flow has no media path and the controller has to hear
    /// about it.
    ///
    /// The endpoints in `keep` are left as they are: those a relay actor owns, whose redirect is its
    /// route and must not be replaced by a kernel `Forward` rule.
    fn restore_displaced_relay_except(
        &self,
        takeover: &WsRelayTakeover,
        keep: &[EndpointId],
    ) -> Result<(), String> {
        let mut failure: Option<String> = None;
        for (endpoint, action) in &takeover.restore {
            if keep.contains(endpoint) {
                continue;
            }
            if let Err(error) = self.datapath.install_flow(*endpoint, *action) {
                tracing::error!(
                    %error,
                    ?endpoint,
                    "failed to reinstall a displaced relay flow; the leg has no media path"
                );
                failure.get_or_insert_with(|| error.to_string());
            }
        }
        match failure {
            Some(reason) => Err(reason),
            None => Ok(()),
        }
    }

    /// Run an [`Command::AttachWsBridge`] frame: unpack its fields and hand them to
    /// [`Self::attach_ws_bridge`]. Any other command is a dispatch bug and is refused by name.
    pub(super) async fn attach_ws_bridge_command(
        &self,
        client: ClientId,
        command: siphon_rtp_proto::Command,
    ) -> CmdResult {
        let siphon_rtp_proto::Command::AttachWsBridge(siphon_rtp_proto::WsBridgeAttach {
            call_id,
            ws_uri,
            profile,
            metadata,
            party,
            mode,
            whisper_to,
            ..
        }) = command
        else {
            return error_result(
                "attach_ws_bridge",
                &"not an attach_ws_bridge command".to_string(),
            );
        };
        let mode = mode.unwrap_or_default();
        if let Some(reason) = join_mode_refusal(mode, whisper_to) {
            return error_result("attach_ws_bridge", &reason);
        }
        if mode != siphon_rtp_proto::WsBridgeMode::Takeover {
            // A join names both parties and a whisper names its hearer: `party` picks the one a
            // takeover parks, which neither mode does.
            if party.is_some() {
                return error_result(
                    "attach_ws_bridge",
                    &"ws-takeover-join-party: party applies to a takeover only; a join hears both \
                      parties and a whisper names its hearer with whisper_to",
                );
            }
            return self
                .attach_ws_join(
                    client,
                    &call_id,
                    &ws_uri,
                    profile.as_ref(),
                    metadata,
                    mode,
                    whisper_to,
                )
                .await;
        }
        self.attach_ws_bridge(
            client,
            &call_id,
            &ws_uri,
            profile.as_ref(),
            metadata,
            party.unwrap_or_default(),
        )
        .await
    }

    /// Attach — or re-point — a call's WebSocket **takeover** bridge ([`Command::AttachWsBridge`]).
    ///
    /// The runtime half of what `ProfileFlags::ws_uri` could previously only do at negotiation.
    /// Ownership is checked here (A3 — docs/security-and-nat.md §5); the work is in
    /// [`Self::start_ws_bridge`].
    ///
    /// A `profile` is checked the way `answer_local` checks the one that carries `ws_uri` — the same
    /// [`crate::media_pipeline::validate_profile`], plus the wire rate — and resolved by the same
    /// [`WsBridgeProcessing::from_profile`], before anything is dialled or stopped. Refusing here
    /// matters on an anchored call: past this point the attach stops the engine's pipeline, and a
    /// profile refused after that would cost the caller a re-anchor.
    pub(super) async fn attach_ws_bridge(
        &self,
        client: ClientId,
        call_id: &str,
        ws_uri: &str,
        profile: Option<&ProfileFlags>,
        metadata: Option<serde_json::Value>,
        party: TakeoverParty,
    ) -> CmdResult {
        if self.owned_call(client, call_id, |_| ()).is_none() {
            return unknown_call(call_id);
        }
        // A takeover of a call a bot has joined is a different mode of bridge, never a re-point.
        if let Err(reason) =
            self.refuse_bridge_mode(call_id, siphon_rtp_proto::WsBridgeMode::Takeover)
        {
            return error_result("attach_ws_bridge", &reason);
        }
        let requested = match profile.map(resolve_attach_profile).transpose() {
            Ok(requested) => requested,
            Err(reason) => return error_result("attach_ws_bridge", &reason),
        };
        if let Err(reason) = validate_attach_metadata(call_id, metadata.as_ref()) {
            return error_result("attach_ws_bridge", &reason);
        }
        match self
            .start_ws_bridge(call_id, ws_uri, requested, metadata, party)
            .await
        {
            Ok(()) => ok_empty(),
            Err(reason) => error_result("attach_ws_bridge", &reason),
        }
    }

    /// Stand a takeover bridge up on `call_id`, or move the one it already has.
    ///
    /// **Re-point** (the call already has a bridge). Everything except the destination belongs to
    /// leg A and is carried across: its codec, the negotiated wire rate and uplink processing, the
    /// RTPBleed source gate, the SRTP keying and the egress watch an ICE selection may already have
    /// re-pointed (RFC 8445 §8.1.1). The outgoing bridge is stopped and **awaited** before the
    /// replacement is registered, so two drain tasks never write to A's socket at once — that would
    /// interleave two RTP sequence-number and timestamp series toward one peer (RFC 3550 §5.1).
    ///
    /// **Takeover** (the call has no bridge). Only a plain, answered, two-party relay with nothing
    /// else attached to it can be taken over, because a takeover unwires A↔B and the engine has to
    /// be able to give that path back verbatim on detach. Everything else is refused rather than
    /// half-served:
    ///
    /// * A **secure, ICE or transcoding** call (or one already in the decoding actor) is not refused:
    ///   it is taken over inside the actor ([`Self::attach_actor_takeover`]), the legs never move and
    ///   the other party is parked on silence. Only a plain unheld relay takes the path below.
    /// * A call held in userspace by a recording, a SIPREC subscription, a WS tee or a DTMF block.
    ///   Each of those owns per-packet state built on the media path the takeover would change;
    ///   silently stopping an interception or a recording is worse than refusing to start. (An X3
    ///   interception follows the wires and is carried onto the bridge.)
    /// * A **single-leg** call that is not on the engine's own pipeline (an offer nobody answered
    ///   and nothing promoted). There is no relay to displace and no anchor to return to.
    ///
    /// **Anchor** (a single-leg call on the engine's own pipeline — `answer_local` without `ws_uri`,
    /// or one a detach handed back). The bot takes the leg from the pipeline and a detach hands it
    /// back; see [`Self::attach_to_anchor`].
    ///
    /// `requested` is the processing the attach's own profile resolved to, if it named one: it
    /// replaces a re-pointed bridge's, and sets a takeover's (which otherwise runs with it off).
    async fn start_ws_bridge(
        &self,
        call_id: &str,
        ws_uri: &str,
        requested: Option<WsBridgeProcessing>,
        metadata: Option<serde_json::Value>,
        party: TakeoverParty,
    ) -> Result<(), String> {
        // The answerer exists only on an answered two-party call; checked before anything else so
        // the refusal names the real problem on every path (an anchor, an unanswered offer, a
        // single-leg bridge).
        if party == TakeoverParty::Answerer
            && self
                .owned_call_internal(call_id, |call| call.is_single_leg() || call.far.is_none())
                .unwrap_or(false)
        {
            return Err(NO_ANSWERER_REASON.to_string());
        }
        // --- re-point ------------------------------------------------------------------------
        if let Some(state) = self.ws.route_state(call_id) {
            // A registry-path bridge is always a takeover of the offerer (leg A).
            if party == TakeoverParty::Answerer {
                return Err(
                    "ws-takeover-party-mismatch: the call's takeover is of the offerer, not \
                     the answerer; detach it first"
                        .to_string(),
                );
            }
            let Some(previous) = self.ws_bridges.get(call_id).map(|bridge| {
                (
                    bridge.codec.clone(),
                    bridge.a_rtp,
                    bridge.processing,
                    bridge.takeover.clone(),
                    bridge.ws_uri.clone(),
                )
            }) else {
                // A route with no record is an engine bug, not a controller error: the two are
                // written together. Refuse rather than rebuild a bridge from guessed parameters.
                return Err(
                    "ws-bridge-untracked: the call has a WebSocket route with no bridge record; \
                     delete the call"
                        .to_string(),
                );
            };
            let (codec, a_rtp, carried, takeover, old_uri) = previous;
            // A profile on the re-point replaces the bridge's processing; without one the leg keeps
            // what it had (see `WsBridge::processing`).
            let processing = requested.unwrap_or(carried);
            // Dial first, while the outgoing bridge still owns the leg: a re-point that cannot reach
            // the new consumer must be a clean refusal on a call that is still up, not a call left
            // redirected into nothing with its relay-restore plan already dropped.
            let instance = self.call_instance(call_id);
            let socket = self.dial_ws(call_id, ws_uri).await?;
            // The bridge about to be stopped and replaced is the call's own only while the call-id
            // still names the call the re-point began on.
            if instance.is_none() || self.call_instance(call_id) != instance {
                return Err(SUPERSEDED_DIAL.to_string());
            }
            // A recording follows the leg to the new consumer, as it follows it onto a bot from the
            // anchor: off the outgoing bridge before it stops, onto the new one once it is up.
            let recordings = self.take_bridge_recordings(call_id).await;
            // Re-checked after that await and before the bridge is stopped: a call-id deleted and
            // created again meanwhile names a bridge that is not the one this re-point began on, and
            // stopping it would end the replacement's. The recordings taken belong to the call that
            // is gone, and end with it. (The take is itself an await on the bridge's reply, so this
            // cannot be made atomic with it; the check follows it immediately and precedes every
            // mutation below.)
            if self.call_instance(call_id) != instance {
                drop(recordings);
                return Err(SUPERSEDED_DIAL.to_string());
            }
            self.stop_ws_bridge(call_id, WsBridgeEndReason::Detached)
                .await;
            // And again after the stop's own await, before the replacement bridge is set up on the id.
            if self.call_instance(call_id) != instance {
                drop(recordings);
                return Err(SUPERSEDED_DIAL.to_string());
            }
            let result = self
                .setup_ws_bridge(WsBridgeSetup {
                    call_id,
                    ws_uri,
                    endpoint_a: state.endpoint_a,
                    a_rtp,
                    codec: Some(&codec),
                    accepted_source: state.accepted_source,
                    ice_pending: state.ice_pending,
                    secure: state.secure,
                    processing,
                    egress: Some(state.egress),
                    // Carried forward: a re-point moves the far side, it does not change what the
                    // bridge displaced, so a detach after one still restores the original relay.
                    takeover,
                    // This attach's own value, never the one the replaced bridge sent.
                    metadata,
                    socket: Some(socket),
                })
                .await;
            if result.is_ok() {
                self.give_bridge_recordings(call_id, recordings).await;
                tracing::info!(
                    target: "siphon_rtp::media",
                    call_id,
                    from = %old_uri,
                    to = %ws_uri,
                    "ws bridge re-pointed"
                );
            }
            return result;
        }

        // --- takeover of the engine's own anchor --------------------------------------------
        let anchored = self
            .owned_call_internal(call_id, |call| {
                call.is_single_leg() && call.pipeline == PipelineKind::Media
            })
            .unwrap_or(false)
            && self.media.is_media_call(call_id);
        if anchored {
            return self
                .attach_to_anchor(call_id, ws_uri, requested.unwrap_or_default(), metadata)
                .await;
        }

        // --- takeover from inside the media actor ----------------------------------------------
        // A call the registry path could not hand back verbatim: secure, behind ICE, transcoding, on
        // a crypto bridge. Its legs stay where they are (see `actor`); only the offerer is taken.
        // Naming the answerer takes it on any call: the registry relay path moves leg A, and only
        // the actor can take leg B and park A.
        if party == TakeoverParty::Answerer || self.takes_actor_path(call_id) {
            return self
                .attach_actor_takeover(call_id, ws_uri, requested, metadata, party)
                .await;
        }
        // A takeover of the other party is a mismatch, not an attach: the same party is the
        // registry path's own already-bridged refusal below.
        self.refuse_party_mismatch(call_id, party)?;

        // --- takeover of a live relay ----------------------------------------------------------
        let Some((pipeline, near, near_codec, relay_flows, near_secure, has_ice, received_from)) =
            self.owned_call_internal(call_id, |call| {
                (
                    call.pipeline,
                    call.near,
                    call.near_codec.clone(),
                    call.relay_flows.clone(),
                    call.near_secure,
                    call.ice.is_some(),
                    call.offer_received_from,
                )
            })
        else {
            return Err("call no longer exists".to_string());
        };

        // Checked before the pipeline kind, because each of these *promotes* a plain relay into the
        // media pipeline: reporting the promotion ("this call is Media") would name the symptom,
        // where naming the feature tells the controller what to stop. The order and the reasons are
        // the actor path's (`actor::plan_actor_takeover`), so a warrant never changes which refusal a
        // controller gets.
        // A lawful interception is no reason to refuse: a refusal the target could notice, and the
        // interception is carried onto the bridge instead.
        if self.is_secondary_tee_source(call_id) {
            return Err(actor::SECONDARY_SOURCE_REASON.to_string());
        }
        // A prompt still being fetched would start playing into the call once it is taken over.
        if self.has_pending_fetch(call_id) {
            return Err(actor::PROMPT_REASON.to_string());
        }
        // Only a plain relay reaches here: `takes_actor_path` sent every secure, ICE, transcoding and
        // promoted call to the actor, so a secure offerer, an ICE leg and a non-plain pipeline cannot
        // occur (the old `ws-takeover-secure-offerer`, `-ice-offerer` and `-not-a-plain-relay` runtime
        // refusals went with the cases they covered; `offer` and `answer` still make the first two for
        // `ws_uri`). The call is read again here, though, and another thread may have promoted it
        // since: it is then taken over from the actor like any other.
        let relay_held_for_x3 = self.is_relay_held_for_x3(call_id);
        if near_secure
            || has_ice
            || self.held_beyond_x3(call_id)
            || (!relay_held_for_x3
                && (pipeline != PipelineKind::Passthrough || self.media.is_media_call(call_id)))
        {
            return self
                .attach_actor_takeover(call_id, ws_uri, requested, metadata, party)
                .await;
        }
        if relay_flows.is_empty() {
            return Err(
                "ws-takeover-not-answered: the call has no two-party relay to take over and is not \
                 on the engine's own pipeline (it is unanswered), so there is nothing a detach could \
                 hand it back to; negotiate the takeover with ws_uri instead"
                    .to_string(),
            );
        }
        let Some(codec) = near_codec else {
            return Err("the call has no negotiated codec on the offerer's leg".to_string());
        };
        let Some(signalled) = near.remote_rtp else {
            return Err(
                "the offerer's leg has no signalled address to send the downlink to".to_string(),
            );
        };

        // Where the bridge's downlink goes. The relay this is taking over may have latched leg A's
        // *observed* source (symmetric RTP, docs/security-and-nat.md §4 layer 3), which for a NATed
        // caller is routinely not the port its `c=` advertised — so follow the media path the call
        // is actually using. With nothing observed yet, fall back to the same `received-from`-seeded
        // address the negotiation paths aim at rather than the raw signalled one; the bridge's own
        // latch then corrects it on leg A's first accepted packet.
        let observed = if relay_held_for_x3 {
            self.media.latched_source(near.rtp.id)
        } else {
            None
        };
        let a_rtp = observed
            .or_else(|| self.datapath.latched_source(near.rtp.id))
            .unwrap_or_else(|| ws_takeover_media_address(signalled, received_from));
        // …and the gate stays exactly the one the negotiation installed on this endpoint, rather
        // than a fresh one derived from the signalling: `Redirect` bypasses the datapath's gate, so
        // the registry re-enforces this filter itself and it must not silently widen.
        let accepted_source = relay_flows
            .iter()
            .find_map(|(endpoint, action)| match action {
                FlowAction::Forward(rule) if *endpoint == near.rtp.id => Some(rule.accepted_source),
                _ => None,
            })
            .unwrap_or_else(|| {
                SourceFilter::Exact(ws_takeover_media_address(signalled, received_from).ip())
            });

        let takeover = WsRelayTakeover {
            // Every endpoint of the relay stops: A's because the bridge owns it, B's because there
            // is nowhere to forward B's media to while it does, and the RTCP companions because
            // relaying reports for a stream that is no longer flowing is worse than silence.
            displace: relay_flows
                .iter()
                .map(|(endpoint, _)| (*endpoint, FlowAction::Drop))
                .collect(),
            restore: relay_flows,
            // What the relay is underneath: the interception's hold is taken again on detach.
            restore_pipeline: if relay_held_for_x3 {
                PipelineKind::Passthrough
            } else {
                pipeline
            },
            release_actor: relay_held_for_x3,
        };
        let installed = self
            .setup_ws_bridge(WsBridgeSetup {
                call_id,
                ws_uri,
                endpoint_a: near.rtp.id,
                a_rtp,
                codec: Some(&codec),
                accepted_source,
                // A plain relay has neither: a secure or ICE leg took the actor path above.
                ice_pending: false,
                secure: None,
                // The attach's own profile, or — without one — the leg's own rate with every uplink
                // stage off: the relay being taken over was negotiated without a bridge, so there is no
                // earlier choice to inherit.
                processing: requested.unwrap_or_default(),
                egress: None,
                takeover: Some(takeover.clone()),
                // Nothing has been displaced yet — `setup_ws_bridge` dials before it installs a flow, so
                // a dial failure here leaves the relay exactly as it was.
                metadata,
                socket: None,
            })
            .await;
        if let Err(reason) = installed {
            if relay_held_for_x3 {
                // The actor still owns leg A (it is stopped only once the bridge is live): put the
                // other endpoints back and leave the relay and its taps as they were.
                let _ = self.restore_displaced_relay_except(&takeover, &[near.rtp.id]);
                if !self.media.is_media_call(call_id) {
                    self.rehold_relay_for_x3(call_id).await;
                }
            }
            return Err(reason);
        }
        if relay_held_for_x3 {
            // The bridge is registered and tapped: only now does the actor let go of leg A. Awaited,
            // so a packet it had queued is processed and delivered before it exits, and the bridge
            // never runs alongside it past this point.
            self.media.stop(call_id).await;
        }
        if let Some(mut call) = self.calls.get_mut(call_id) {
            self.set_pipeline(&mut call, PipelineKind::Ws);
        }
        self.carry_x3_across_answer(call_id).await;
        Ok(())
    }

    /// Detach a call's WebSocket takeover bridge ([`Command::DetachWsBridge`]) and put the media
    /// path back.
    ///
    /// Idempotent on a call with no bridge, so a controller may call it unconditionally on hangup.
    /// On a bridge this engine created by **taking over a live relay** it reinstalls that relay's
    /// exact `Forward` rules — the ones it displaced, gate and latch policy included — and the call
    /// carries on where it left off; the datapath's latch is separate state that a flow install does
    /// not disturb, so a NATed leg keeps the path it had.
    ///
    /// On a bridge that was **negotiated** on a single-leg call (`answer_local` or an unanswered
    /// `offer` with `ws_uri`) nothing was displaced, so the leg goes to the engine's own pipeline
    /// instead — the anchor `answer_local` builds when it is not given a `ws_uri` — and prompts,
    /// recording, DTMF and a later `attach_ws_bridge` all work on it (see
    /// [`Self::return_takeover_to_anchor`]). A negotiated takeover on a *two-leg* call is still
    /// refused: it never wired A↔B (leg B's ports exist but its codec was never negotiated against
    /// A's), and answering `ok` while leaving the caller connected to nothing is the failure mode this
    /// verb exists to prevent.
    pub(super) async fn detach_ws_bridge(&self, client: ClientId, call_id: &str) -> CmdResult {
        if self.owned_call(client, call_id, |_| ()).is_none() {
            return unknown_call(call_id);
        }
        // A joined bot has its own record and its own teardown, which restores the relay.
        if self.has_ws_join(call_id) {
            return self.detach_ws_join(call_id).await;
        }
        // A takeover from inside the media actor has no bridge record: its own detach.
        if self.has_actor_takeover(call_id) {
            return self.detach_actor_takeover(call_id).await;
        }
        let Some(takeover) = self
            .ws_bridges
            .get(call_id)
            .map(|bridge| bridge.takeover.clone())
        else {
            // No bridge at all — including a route left behind by an engine bug, which `delete` will
            // clean up. Idempotent, like `detach_ws_tee`.
            return ok_empty();
        };
        let Some(takeover) = takeover else {
            return match self.return_takeover_to_anchor(call_id).await {
                Ok(()) => ok_empty(),
                Err(reason) => error_result("detach_ws_bridge", &reason),
            };
        };
        // An intercepted call goes back onto a pipeline **before** the bridge lets go of leg A: the
        // relay-only actor is registered already tapped and the dispatcher offers a packet to it
        // before the bridge, so from that moment leg A's packets reach the actor, each on one path
        // and delivered once. Leg A and B stay redirected (the actor owns them); only the endpoints
        // it does not own are restored below.
        let to_actor = self.x3_sessions.contains_key(call_id);
        if to_actor {
            if let Some(mut call) = self.calls.get_mut(call_id) {
                self.set_pipeline(&mut call, takeover.restore_pipeline);
            }
            self.carry_x3_across_answer(call_id).await;
        }
        let owned_by_actor: Vec<EndpointId> = if to_actor && self.media.is_media_call(call_id) {
            self.owned_call_internal(call_id, |call| {
                std::iter::once(call.near.rtp.id)
                    .chain(call.far.as_ref().map(|far| far.rtp.id))
                    .collect()
            })
            .unwrap_or_default()
        } else {
            Vec::new()
        };
        self.stop_ws_bridge(call_id, WsBridgeEndReason::Detached)
            .await;
        // Put the relay back exactly as it was. A failure here leaves the call with no audio path,
        // which the controller must hear about — it is the one outcome worse than refusing.
        if let Err(reason) = self.restore_displaced_relay_except(&takeover, &owned_by_actor) {
            self.end_x3_unservable(call_id, &reason).await;
            return error_result("detach_ws_bridge: restore relay flow", &reason);
        }
        if owned_by_actor.is_empty() {
            if let Some(mut call) = self.calls.get_mut(call_id) {
                self.set_pipeline(&mut call, takeover.restore_pipeline);
            }
            // No actor took the relay (not intercepted, or it could not be rebuilt and the
            // interception ended): an interception attached since goes onto the restored relay.
            if !to_actor {
                self.carry_x3_across_answer(call_id).await;
            }
        }
        tracing::info!(
            target: "siphon_rtp::media",
            call_id,
            "ws bridge detached; the displaced relay is back"
        );
        ok_empty()
    }

    /// Tear a call's takeover bridge down: drop its route, abort **and await** the bridge + drain
    /// tasks, and emit [`Event::WsBridgeEnded`] if the bridge task has not already. A no-op when the
    /// call has no bridge.
    ///
    /// Awaiting matters here for the same reason it does for a tee — an aborted task still holds its
    /// socket until the runtime polls it — plus one this has and a tee does not: a re-point stands a
    /// replacement drain up on the same endpoint, and two drains writing to one peer would interleave
    /// two RTP sequence/timestamp series (RFC 3550 §5.1).
    ///
    /// This does **not** restore anything. Detach owns that decision (see [`Self::detach_ws_bridge`])
    /// because the other callers are call teardown, where the endpoints are being freed anyway.
    /// The running takeover bridge on `call_id`, for a decoded recording to tap; `None` when the
    /// call has none.
    pub(super) fn bridge_recording_target(&self, call_id: &str) -> Option<BridgeRecordingTarget> {
        self.ws_bridges
            .get(call_id)
            .map(|bridge| BridgeRecordingTarget {
                control: bridge.control.clone(),
                codec: bridge.codec.clone(),
                relay_takeover: bridge.takeover.is_some(),
            })
    }

    /// Swap the mailbox into `call_id`'s running bridge for one nobody reads, and hand back its
    /// receiver: from the engine's side this is exactly a bridge blocked on a peer that stopped
    /// reading, which no loopback socket reproduces in test time (the kernel grows a socket's send
    /// buffer to megabytes before a write blocks).
    #[cfg(test)]
    pub(crate) fn stall_ws_bridge_mailbox(
        &self,
        call_id: &str,
    ) -> Option<flume::Receiver<BridgeControl>> {
        let mut bridge = self.ws_bridges.get_mut(call_id)?;
        let (control, unread) = flume::bounded(siphon_rtp_media::bridge::ws::BRIDGE_CONTROL_QUEUE);
        bridge.control = control;
        Some(unread)
    }

    pub(super) async fn stop_ws_bridge(&self, call_id: &str, reason: WsBridgeEndReason) {
        let Some((_, bridge)) = self.ws_bridges.remove(call_id) else {
            return;
        };
        // Claim the end latch with the caller's reason **before** the route is dropped. Dropping it
        // closes the bridge's `rtp_in` channel, which the bridge task reads as the call going away —
        // so the two race, and the task would win often enough to report a controller's detach or a
        // re-point as `call_ended`. The reason a caller states is authoritative; the task's own is
        // for the ends nobody asked for.
        let events = self.event_sink(bridge.owner);
        emit_ws_bridge_ended(
            events.as_ref(),
            &bridge.ended,
            call_id,
            &bridge.from_tag,
            &bridge.stream_id,
            reason,
            TakeoverParty::Offerer,
        );
        if let Some(tasks) = self.ws.deregister(call_id) {
            tasks.joined().await;
        }
    }
}

/// Emit a takeover bridge's [`Event::WsBridgeEnded`] **exactly once**, whichever of the bridge task
/// or a detach gets there first (`ended` is the shared latch they race on).
///
/// Unconditionally logged, and at WARN for anything the controller did not ask for: a takeover
/// bridge is leg A's only far side, so the server closing it, stopping it or failing its transport
/// leaves a live call with no audio path. A node with no event consumer registered must still leave
/// a trace of that in its own logs.
fn emit_ws_bridge_ended(
    events: Option<&flume::Sender<Event>>,
    ended: &std::sync::atomic::AtomicBool,
    call_id: &str,
    from_tag: &str,
    stream_id: &str,
    reason: WsBridgeEndReason,
    party: TakeoverParty,
) {
    use std::sync::atomic::Ordering;
    if ended.swap(true, Ordering::SeqCst) {
        return; // already reported
    }
    if matches!(
        reason,
        WsBridgeEndReason::Detached | WsBridgeEndReason::CallEnded
    ) {
        tracing::info!(target: "siphon_rtp::media", call_id, stream_id, ?reason, "ws bridge ended");
    } else {
        tracing::warn!(
            target: "siphon_rtp::media",
            call_id,
            stream_id,
            ?reason,
            "ws takeover bridge ended without a detach — the call has no far side until it is \
             re-pointed or detached"
        );
    }
    if let Some(sender) = events {
        let _ = sender.try_send(Event::ws_bridge_ended(
            call_id.to_string(),
            from_tag.to_string(),
            stream_id.to_string(),
            reason,
            Some(party),
        ));
    }
}

/// Why `party: answerer` is refused on a call with no answered far party.
const NO_ANSWERER_REASON: &str =
    "ws-takeover-no-answerer: the call has no answerer (it is unanswered or single-leg), so \
     there is no second party to take over; name the offerer or answer the call first";

/// Default mean-square energy threshold for the WS uplink VAD (8/16 kHz L16) when the profile does
/// not override it — the 8 kHz/20 ms starting point suggested by `EnergyVad`.
pub(super) const DEFAULT_WS_VAD_THRESHOLD: i64 = 1_000_000;

/// Default trailing hangover for the WS uplink VAD (~200 ms) when the profile does not override it.
pub(super) const DEFAULT_WS_VAD_HANGOVER_MS: u32 = 200;

/// Local-VAD turn-taking config for a WS voice-AI leg, resolved from [`ProfileFlags`] at offer time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct WsVadConfig {
    /// Which detector to run (`ws_vad_engine`); the energy gate unless the controller says otherwise.
    pub(super) engine: WsVadEngine,
    /// Mean-square energy at/above which an uplink frame is speech. Energy detector only.
    pub(super) threshold: i64,
    /// Trailing hangover in milliseconds (converted to ptime frames once the codec ptime is known).
    /// Energy detector only — the neural one holds speech with its own probability hysteresis.
    pub(super) hangover_ms: u32,
    /// Leading minimum-speech run in milliseconds before the speech-start edge fires (0 = none).
    pub(super) minimum_speech_ms: u32,
    /// Flush the downlink playout locally on a speech-start edge (barge-in).
    pub(super) barge_in: bool,
}

impl WsVadConfig {
    /// Resolve the turn-taking config from a profile, or `None` when neither VAD nor barge-in was
    /// requested. Barge-in implies VAD, so either flag turns the detector on.
    pub(super) fn from_profile(profile: &ProfileFlags) -> Option<Self> {
        (profile.ws_vad || profile.ws_barge_in).then(|| Self {
            engine: profile.ws_vad_engine.unwrap_or_default(),
            threshold: profile.ws_vad_threshold.unwrap_or(DEFAULT_WS_VAD_THRESHOLD),
            hangover_ms: profile
                .ws_vad_hangover_ms
                .unwrap_or(DEFAULT_WS_VAD_HANGOVER_MS),
            minimum_speech_ms: profile.ws_vad_min_speech_ms.unwrap_or(0),
            barge_in: profile.ws_barge_in,
        })
    }

    /// Build the detector this config selects for a leg running at `pcm_rate_hz` with a
    /// `ptime_ms` packetization.
    ///
    /// The ptime is what turns the energy gate's hangover from the duration the controller asked
    /// for into the frame count the detector counts in. It is a parameter rather than a field
    /// because the config is resolved from the profile at offer time, before a codec — and so a
    /// ptime — has been picked.
    ///
    /// # Errors
    /// A human-readable reason the bridge could not be stood up. The neural detector is refused
    /// rather than silently downgraded to the energy one: a controller that asked for it did so to
    /// stop barge-in firing on noise, and quietly handing back the detector it was avoiding is the
    /// failure mode that costs someone an afternoon.
    pub(super) fn build_detector(
        &self,
        pcm_rate_hz: u32,
        ptime_ms: u8,
    ) -> Result<VoiceDetector, String> {
        match self.engine {
            WsVadEngine::Energy => Ok(VoiceDetector::energy(
                self.threshold,
                self.hangover_frames(ptime_ms),
            )),
            WsVadEngine::Neural => VoiceDetector::neural(pcm_rate_hz).map_err(|error| {
                format!("neural VAD unavailable for a {pcm_rate_hz} Hz leg: {error}")
            }),
        }
    }

    /// Trailing hangover in ptime frames, at least one.
    pub(super) fn hangover_frames(&self, ptime_ms: u8) -> u32 {
        (self.hangover_ms / u32::from(ptime_ms.max(1))).max(1)
    }

    /// Leading minimum-speech run in ptime frames, at least one (one == no leading requirement).
    pub(super) fn minimum_speech_frames(&self, ptime_ms: u8) -> u32 {
        self.minimum_speech_ms
            .div_ceil(u32::from(ptime_ms.max(1)))
            .max(1)
    }
}

/// RFC 3264 §6.1: the caller may send any format its answer listed. Each further one gets a decoder
/// of its own, built here once and never per packet, keeping its own state across a switch (see
/// `MediaLeg::add_ingress_decoder`). One that cannot share the leg's PCM shape is left out, logged,
/// and refused at the route, counted under `payload_type`.
///
/// Returns the payload types registered, one bit per number: the only ones the route may admit.
/// With any registered, the leg is told its own payload type too, so it takes those and that one
/// only and never decodes a packet with another format's decoder.
///
/// Out of line and synchronous, so its locals are not part of the bridge setup's future.
#[inline(never)]
fn add_also_decoded(
    leg: &mut MediaLeg,
    call_id: &str,
    own_payload_type: Option<u8>,
    also_decoded: &[(u8, CodecSpec)],
) -> u128 {
    let mut registered = 0u128;
    for (payload_type, spec) in also_decoded {
        let added = factory::decoder_for(spec)
            .map_err(|error| error.to_string())
            .and_then(|extra| {
                leg.add_ingress_decoder(*payload_type, extra)
                    .map_err(|error| error.to_string())
            });
        match added {
            Ok(()) if *payload_type < 128 => registered |= 1u128 << payload_type,
            Ok(()) => {}
            Err(reason) => tracing::warn!(
                target: "siphon_rtp::media",
                %call_id,
                payload_type,
                %reason,
                "ws bridge cannot decode an answered format; packets on it will be refused"
            ),
        }
    }
    if let Some(own_payload_type) = own_payload_type.filter(|_| registered != 0) {
        leg.set_ingress_payload_type(own_payload_type);
    }
    registered
}

/// Where a WebSocket-takeover leg's media is **aimed**, from the peer's signalled transport address
/// and the rtpengine `received-from` hint — the same value its ingress gate keys on.
///
/// One address for both, deliberately. The hint is the real post-NAT source the SIP proxy saw the
/// request arrive from, so pairing it with the signalled media port is a better opening guess than
/// the `c=` address itself, which for a NATed UA is an RFC 1918 address it never receives on
/// (docs/security-and-nat.md §4 layer 2). A relay leg can afford to aim at the signalled address and
/// be corrected by the symmetric-RTP latch on the peer's first accepted packet; a takeover leg has no
/// reverse relay direction, so nothing in the datapath ever corrects it and a wrong seed misaddresses
/// the whole call rather than just its opening window.
///
/// Same bound as everywhere else the hint aims a destination: behind a symmetric NAT the public media
/// port need not be the signalled one, so this is a better guess, never a guarantee and never a
/// substitute for the latch that follows it.
pub(super) fn ws_takeover_media_address(
    signalled: std::net::SocketAddr,
    received_from: Option<std::net::IpAddr>,
) -> std::net::SocketAddr {
    apply_received_from(Some(signalled), received_from).unwrap_or(signalled)
}

/// What completing an answer on a WebSocket takeover call reads.
#[derive(Clone, Copy)]
pub(super) struct AnswerTakeover<'a> {
    pub(super) call_id: &'a str,
    pub(super) profile: &'a ProfileFlags,
    /// The far party's SDP: B's answer, or B's re-offer when A is answering it.
    pub(super) info: &'a sdp::MediaInfo,
    pub(super) near: Leg,
    /// A's effective ingress source: its offer's `received-from` IP on the signalled port.
    pub(super) near_gate_rtp: Option<SocketAddr>,
    /// A's negotiated codec, which the bridge decodes uplink and encodes downlink.
    pub(super) near_codec: Option<&'a CodecSpec>,
    /// A's offer was a secure (SRTP) profile.
    pub(super) near_secure: bool,
    /// A's leg never learns a source (`asymmetric`), as the call recorded it: the answering party's
    /// profile says nothing about A's gate.
    pub(super) near_latch_off: bool,
    /// This answer presents A's leg with the engine's ICE credentials (A offered ICE, or `ice: force`).
    pub(super) ice_offerer: bool,
    /// The bridge was already stood up at offer.
    pub(super) already_ws: bool,
    pub(super) to_tag: &'a str,
    /// B's `received-from`, as this answer resolved it.
    pub(super) far_received_from: Option<IpAddr>,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Complete an answer on a call that is, or is now becoming, a WebSocket takeover: leg A's audio
    /// goes to the WS server, A's far side, so the A↔B relay/transcode path is deliberately not wired.
    /// The bridge is normally stood up at offer; a `ws_uri` arriving first at answer is set up here
    /// against A's stored codec and address. `rewritten` is the SDP presented to A.
    pub(super) async fn answer_ws_takeover(
        &self,
        takeover: &AnswerTakeover<'_>,
        near_ice_candidates: Vec<siphon_rtp_ice::Candidate>,
        rewritten: String,
        answer_to_tag: String,
    ) -> CmdResult {
        let AnswerTakeover {
            call_id,
            profile,
            info,
            near,
            near_gate_rtp,
            near_codec,
            near_secure,
            near_latch_off,
            ice_offerer,
            already_ws,
            to_tag,
            far_received_from,
        } = *takeover;
        if !already_ws {
            let Some(signalled) = near.remote_rtp else {
                return error_result("ws bridge", &"near leg has no signalled address");
            };
            // Aim the downlink at leg A's offer `received-from` public IP when one was supplied,
            // and gate its ingress on the same address — identical to the offer path.
            let a_rtp = near_gate_rtp.unwrap_or(signalled);
            if let Some(ws_uri) = profile.ws_uri.clone() {
                // The same refusal the offer path makes, for a `ws_uri` that arrives first at
                // answer: this answer is rewritten from B's SDP, so a secure offerer would get no
                // engine keying and an ICE offerer no agent to re-point the bridge's egress —
                // either way the takeover would terminate nothing. (`near_secure` and the near
                // leg's ICE credentials were both captured at offer.)
                if near_secure {
                    return CmdResult::Error {
                        reason: "answer: ws-takeover-secure-offerer: a WebSocket takeover \
                                 (ws_uri) on a secure (SRTP) offerer is not supported on \
                                 offer/answer — the answer to the offerer cannot carry the \
                                 engine's own keying; use answer_local"
                            .to_string(),
                    };
                }
                if ice_offerer {
                    return CmdResult::Error {
                        reason: "answer: ws-takeover-ice-offerer: a WebSocket takeover (ws_uri) \
                                 on an ICE offerer is not supported on offer/answer — no ICE \
                                 agent is armed for a takeover leg here, so its downlink would \
                                 never follow the selected pair; use answer_local, or \
                                 ICE=remove to drop ICE"
                            .to_string(),
                    };
                }
                if let Err(reason) = self
                    .setup_ws_bridge(WsBridgeSetup {
                        call_id,
                        ws_uri: &ws_uri,
                        endpoint_a: near.rtp.id,
                        a_rtp,
                        codec: near_codec,
                        accepted_source: bridge_source_filter(profile, a_rtp, near_latch_off),
                        // A plain relay has neither: a secure or ICE leg took the actor path above.
                        ice_pending: false,
                        secure: None,
                        processing: WsBridgeProcessing::from_profile(profile),
                        egress: None,
                        takeover: None,
                        // Only the runtime `attach_ws_bridge` carries per-attach metadata.
                        metadata: None,
                        socket: None,
                    })
                    .await
                {
                    return error_result("ws bridge", &reason);
                }
            }
        }
        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.to_tag = Some(to_tag.to_string());
            // The far leg is present — this path ran only because the guard above unwrapped it.
            if let Some(far) = call.far.as_mut() {
                far.remote_rtp = Some(info.remote_rtp);
                far.remote_rtcp = Some(info.remote_rtcp);
            }
            self.set_pipeline(&mut call, PipelineKind::Ws);
            call.far_received_from = far_received_from;
            call.pending_far_reoffer = None;
            call.near_local_candidates = near_ice_candidates;
            // A leg answered without the engine's ICE holds no engine credentials: a takeover named
            // first at answer on a call offered with `ice: remove` dropped the ones minted for A.
            if !ice_offerer {
                call.ice = None;
            }
        }
        // An interception attached at the offer is tapped onto the bridge now: this answer returns
        // before the settle that carries it across on every other path, and without the carry the
        // interception would stay attached with no taps and no `x3_ended`.
        self.carry_x3_across_answer(call_id).await;
        self.ok_sdp_keyed(call_id, rewritten, Some(answer_to_tag), profile)
            .await
    }
}
