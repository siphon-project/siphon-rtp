//! A WebSocket bot that **joins** a running two-party call, or **whispers** into it
//! (`attach_ws_bridge` with `mode: join | whisper`): the bot is a third source summed into what a
//! party hears, never a replacement for one, and it hears a mono mix of both parties.
//!
//! Like the takeover from inside the media actor ([`super::actor`]) a join always runs on the
//! call's decoding actor, so the answer is the same with or without a lawful interception on the
//! call. Unlike it, nothing is isolated and nobody is parked: both parties keep hearing each other.
//!
//! 1. every refusal is settled while the call is untouched ([`Engine::plan_ws_join`]), and the
//!    uplink's conversions are built (so a rate the join cannot serve is refused here),
//! 2. the join claims the call's registry slot (a second attach is refused as already bridged, and
//!    cannot touch what this one does) and the bot is dialled ([`Engine::dial_ws`], bounded),
//! 3. the call is held in the decoding actor ([`PromotionReason::WsJoin`]): a plain relay is promoted,
//!    a crypto bridge hands its legs, keys and stream positions over with no re-INVITE
//!    (promote/secure_hold.rs), a transcoding call already is one,
//! 4. both parties' decoded ingress is forked into one mono mix for the bot, and a bed per hearer is
//!    put on the egress direction facing it ([`MediaControl::JoinAttach`]),
//! 5. the join goes live: `ws_bridge_started` is announced, carrying the mode, and the transport
//!    starts, all in one step that finds the claim and the call still there (a delete that ran
//!    meanwhile fails the attach and announces nothing).
//!
//! The actor keeps the leg's source gate, latch, keys, ICE state and egress throughout, so nothing in
//! docs/security-and-nat.md about those changes (layer 5d-v): the hold is the takeover's, and the
//! bot never owns a socket the datapath routes to.
//!
//! A failure after the dial undoes what was done, so a refused attach leaves the call as it was. That
//! includes the actor refusing the bed after it applied the attach (a leg whose rate or frame length
//! is not what the join was built for): the forks come off, the hold is released and nothing is
//! announced.
//!
//! **An end the bot causes** (it closes the socket, sends `stop`, or the transport fails) restores
//! the call by itself: the transport task reports the call on a bounded channel, a daemon task
//! ([`Engine::drive_ended_joins`]) takes the bot off the actor, removes the forks, releases the hold
//! and emits one `ws_bridge_ended{reason, mode}`. The 1 s sweep ([`Engine::sweep_ended_joins`]) finds
//! any transport that finished without its report being heard and hands it to the same task. A
//! detach is the same teardown with reason `detached`; the first to move the registry entry from
//! live to ending does the work, and the entry stays (as ending) until the hold is released, so there
//! is one teardown and one event. A detach that loses waits for the winner, then answers `ok`; an
//! attach that finds an ending join waits for it too (both bounded). Teardown lives in
//! [`end`].
//!
//! A re-offer is followed when nothing the bot's stream was built for changed ([`Engine::retap_ws_join`]):
//! the forks and the beds move to the actor the answer installed. A rate change, or a media path
//! that cannot carry the bot (a crypto bridge the answer put back on its bridge), ends the join as an
//! end the engine causes: `ws_bridge_ended{transport_error, mode}` and the relay restored.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use siphon_rtp_datapath::Datapath;
use siphon_rtp_media::bridge::join::{JoinBed, JoinPlayoutWriter};
use siphon_rtp_media::bridge::join_transport::{
    join_start_message, run_ws_join, JoinDtmf, JoinEndReason, JoinStopReason, JoinStreams,
    JoinUplinkSink, JOIN_DTMF_QUEUE,
};
use siphon_rtp_media::bridge::protocol::{Encoding, Endianness, MediaFormat};
use siphon_rtp_media::bridge::split::MonoPlayoutReader;
use siphon_rtp_media::bridge::tee::{plan_ws_tee, TeeChannel, WsTeeSink};
use siphon_rtp_media::bridge::wire_rate::validate_wire_sample_rate;
use siphon_rtp_media::bridge::wire_resampler;
use siphon_rtp_proto::{
    CmdResult, Event, ProfileFlags, TakeoverParty, WsBridgeEndReason, WsBridgeMode,
};

use crate::media_pipeline::ConfirmError;
use crate::media_pipeline::{egress_frame_shape, JoinAttach, MediaControl};

use super::super::record::pcm_rate_of;
use super::super::tee::TeeMixerHandle;
use super::super::{
    error_result, ok_empty, unknown_call, ClientId, Engine, PromoteMode, PromotionReason,
};

/// Reports of ended joins the daemon task has not yet taken up. Bounded: past it the report is
/// dropped and the 1 s sweep finds the transport instead, so a burst of closes never grows a queue.
pub(in crate::engine) const JOIN_ENDED_QUEUE: usize = 64;

pub(in crate::engine) mod end;
#[cfg(test)]
pub(in crate::engine) mod end_hook;
mod restored;
mod view;

/// How long a detach or an attach waits for the end of the same call's join that another task is
/// carrying out. Past it the caller gets a transient error and asks again.
const JOIN_SETTLE_BOUND: Duration = Duration::from_secs(10);

/// Where a registered join stands. The registry entry is the latch: whoever moves it from `Live` to
/// `Ending` owns the teardown, and the entry stays until the hold is released.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JoinPhase {
    /// Claimed by an attach that is dialling, holding and attaching; nothing is announced yet.
    Attaching,
    Live,
    /// A teardown is running; the call is not back as it was until the entry is gone.
    Ending,
}

/// A hearer's egress rate and frame size in samples, `None` when nobody hears on that side.
type HearerShape = Option<(u32, usize)>;

/// The transport task's report that its join ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::engine) struct JoinEnded {
    pub(in crate::engine) call_id: String,
    /// Which join of the call-id this is, so a late report never ends a later join of the same id.
    pub(in crate::engine) join_id: u64,
}

/// One hearer's playout: the rate and frame its direction's egress runs at, and the queue the
/// transport fills at that rate.
#[derive(Clone)]
struct HearerSeat {
    rate: u32,
    frame_samples: usize,
    reader: MonoPlayoutReader,
}

/// A live joined (or whispering) bot, kept for as long as the call is held for it.
pub(in crate::engine) struct WsJoin {
    join_id: u64,
    /// The `streamId` of the `start` frame, which the lifecycle events carry.
    stream_id: String,
    /// The label on both uplink forks, so a teardown removes exactly them.
    tap_tag: String,
    /// The call's offerer tag and owner, copied here: teardown runs after the call record is gone.
    from_tag: String,
    owner: ClientId,
    mode: WsBridgeMode,
    whisper_to: Option<TakeoverParty>,
    wire_rate: u32,
    /// Each party's decoded rate (offerer, answerer): what the uplink conversions were built for.
    party_rates: [u32; 2],
    /// The playout of the direction facing the offerer and the one facing the answerer; `None` where
    /// that party does not hear the bot.
    hearers: [Option<HearerSeat>; 2],
    /// The shared mono uplink assembler, kept so a re-offer's new actor feeds the same stream.
    mixer: TeeMixerHandle,
    dtmf: flume::Sender<JoinDtmf>,
    /// The call instance the join was made on: a teardown of an earlier instance of the same call
    /// id must not take this join with it.
    instance: u64,
    /// Detaches the actor did not confirm; at the bound the join ends without it.
    unconfirmed_detaches: u32,
    /// Ends of this join that panicked; at the bound the join is ended without the failing steps.
    failed_ends: u32,
    /// The join's generation, which every control that takes the bot off is issued under.
    epoch: Arc<AtomicU64>,
    /// The transport task.
    transport: Option<tokio::task::JoinHandle<()>>,
    /// Tells the transport to send `stop` and a Close and end; taken by whoever ends the join.
    stop: Option<tokio::sync::oneshot::Sender<JoinStopReason>>,
    /// Why the transport ended, written before it reports.
    end_reason: Arc<Mutex<Option<WsBridgeEndReason>>>,
    phase: tokio::sync::watch::Sender<JoinPhase>,
    /// Set when a fork could not be taken off the actor: it then writes nothing.
    retired: Arc<AtomicBool>,
    /// The labels of the taps and recordings whose channel for the hearer is the egress toward the
    /// hearer (voice and bot), not the other party's plaintext: what the actor was given as its heard
    /// view, kept so a stop takes exactly its own sink off (view.rs).
    pub(in crate::engine) heard: Vec<String>,
    /// Whose heard channel carries the bot now ([`WsJoin::hearer`]); moved by each attach on an actor.
    hearer: Option<TakeoverParty>,
}

impl WsJoin {
    /// The party the bot is recorded on: the one that hears it (the offerer for a join, whose bot is
    /// heard by both, and for a whisper to the offerer; the answerer for a whisper to the answerer).
    /// Recordings and interceptions mirror what each party heard, so the bot is on one channel only.
    ///
    /// The party **as the call stands now**: a hearer that is on hold (RFC 3264 §8.4) is sent no bot,
    /// so a join whose offerer is held is heard, and recorded, on the answerer's channel instead, and
    /// `None` is a join nobody currently hears ([`effective_hearer`]).
    fn hearer(&self) -> Option<TakeoverParty> {
        self.hearer
    }
}

/// Who hears the bot given who can receive: the offerer if it has a seat and receives, else the
/// answerer likewise, `None` when neither does. A whisper has one seat, so it is that party or nobody.
fn effective_hearer(seats: &[Option<HearerSeat>; 2], receives: [bool; 2]) -> Option<TakeoverParty> {
    [
        (TakeoverParty::Offerer, 0usize),
        (TakeoverParty::Answerer, 1usize),
    ]
    .into_iter()
    .find(|(_, index)| seats[*index].is_some() && receives[*index])
    .map(|(party, _)| party)
}

/// The party whose heard channel carries the bot ([`WsJoin::hearer`]).
fn hearer_of(mode: WsBridgeMode, whisper_to: Option<TakeoverParty>) -> TakeoverParty {
    match (mode, whisper_to) {
        (WsBridgeMode::Whisper, Some(TakeoverParty::Answerer)) => TakeoverParty::Answerer,
        _ => TakeoverParty::Offerer,
    }
}

/// What a join needs of the call, read once before anything is touched.
struct JoinPlan {
    from_tag: String,
    owner: ClientId,
    instance: u64,
    wire_rate: u32,
    party_rates: [u32; 2],
    /// Offerer's and answerer's endpoints, whose DTLS keys the join waits for.
    endpoints: [siphon_rtp_datapath::EndpointId; 2],
    /// The rate and egress frame length of the direction facing each party, `None` where it does not
    /// hear the bot.
    hearer_shapes: [Option<(u32, usize)>; 2],
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Run an `attach_ws_bridge` whose `mode` is `join` or `whisper`. The attach's `party` was
    /// refused by the caller; a join names both parties, and a whisper names its hearer.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::engine) async fn attach_ws_join(
        &self,
        client: ClientId,
        call_id: &str,
        ws_uri: &str,
        profile: Option<&ProfileFlags>,
        metadata: Option<serde_json::Value>,
        mode: WsBridgeMode,
        whisper_to: Option<TakeoverParty>,
    ) -> CmdResult {
        if self.owned_call(client, call_id, |_| ()).is_none() {
            return unknown_call(call_id);
        }
        let processing = match profile.map(super::resolve_attach_profile).transpose() {
            Ok(requested) => requested.unwrap_or_default(),
            Err(reason) => return error_result("attach_ws_bridge", &reason),
        };
        if let Some(reason) = profile.and_then(join_profile_refusal) {
            return error_result("attach_ws_bridge", &reason);
        }
        if let Err(reason) = super::validate_attach_metadata(call_id, metadata.as_ref()) {
            return error_result("attach_ws_bridge", &reason);
        }
        match self
            .start_ws_join(call_id, ws_uri, processing, metadata, mode, whisper_to)
            .await
        {
            Ok(()) => ok_empty(),
            Err(reason) => error_result("attach_ws_bridge", &reason),
        }
    }

    /// `ws-takeover-mode-mismatch` when the call already has a bridge of another mode. The same mode
    /// falls through to the `ws-takeover-already-bridged` refusal of the plan. A split names no
    /// mode and is refused as already bridged.
    pub(in crate::engine) fn refuse_bridge_mode(
        &self,
        call_id: &str,
        requested: WsBridgeMode,
    ) -> Result<(), String> {
        let running = self
            .ws_joins
            .get(call_id)
            .map(|join| join.mode)
            .or_else(|| {
                (self.has_actor_takeover(call_id)
                    || self.ws_bridges.contains_key(call_id)
                    || self.ws.route_state(call_id).is_some())
                .then_some(WsBridgeMode::Takeover)
            });
        match running {
            Some(running) if running != requested => Err(format!(
                "ws-takeover-mode-mismatch: the call already has a {} bridge, not a {} one; \
                 detach it first",
                mode_name(running),
                mode_name(requested)
            )),
            _ => Ok(()),
        }
    }

    /// Everything a join reads off the call and refuses on, before a socket is dialled or a flow is
    /// touched. Each refusal carries its token first so a controller can match on it, and they are
    /// the takeover's own wherever the question is the same (seated, answer-local, already bridged,
    /// not answered, a multi-source tee or recording, payload-type map, echo, video, text, fax).
    async fn plan_ws_join(
        &self,
        call_id: &str,
        processing: super::WsBridgeProcessing,
        mode: WsBridgeMode,
        whisper_to: Option<TakeoverParty>,
    ) -> Result<JoinPlan, String> {
        self.refuse_bridge_mode(call_id, mode)?;
        self.ws_takeover_refusal(call_id)?;
        self.takeover_conflict_refusals(call_id)?;
        self.stream_shape_refusal(call_id)?;
        let facts = self
            .owned_call_internal(call_id, |call| {
                (
                    call.from_tag.clone(),
                    call.owner,
                    call.instance,
                    [call.near_codec.clone(), call.far_codec.clone()],
                    (call.near.rtp.id, call.far.map(|far| far.rtp.id)),
                )
            })
            .ok_or_else(|| "call no longer exists".to_string())?;
        let (from_tag, owner, instance, codecs, (near, far)) = facts;
        let far = far.ok_or_else(|| {
            "ws-takeover-not-answered: the call has no answered far party".to_string()
        })?;
        let mut party_rates = [0u32; 2];
        let mut present = Vec::with_capacity(2);
        for (index, (codec, party)) in codecs.iter().zip(["offerer", "answerer"]).enumerate() {
            let codec = codec.as_ref().ok_or_else(|| {
                format!(
                    "ws-takeover-undecodable: the call has no negotiated codec on the {party}'s leg"
                )
            })?;
            party_rates[index] = pcm_rate_of(codec)
                .map_err(|reason| format!("ws-takeover-undecodable: {reason}"))?;
            present.push(codec.clone());
        }
        let shapes = egress_shapes_off_reactor(present)
            .await
            .map_err(|reason| format!("ws-takeover-undecodable: {reason}"))?;
        let shapes = [Some(shapes[0]), Some(shapes[1])];
        // The wire rate: the profile's, else the higher of the two parties' (so neither is
        // downsampled for the bot), validated as the takeover validates it.
        let wire_rate = match processing.wire_sample_rate {
            Some(requested) => validate_wire_sample_rate(requested),
            None => validate_wire_sample_rate(party_rates[0].max(party_rates[1])),
        }
        .map_err(|error| format!("ws-takeover-sample-rate: {error}"))?;
        // Who hears the bot: both parties of a join, the named one of a whisper. The direction facing
        // a party encodes that party's codec.
        let hears = match (mode, whisper_to) {
            (WsBridgeMode::Whisper, Some(TakeoverParty::Offerer)) => [true, false],
            (WsBridgeMode::Whisper, Some(TakeoverParty::Answerer)) => [false, true],
            _ => [true, true],
        };
        let hearer_shapes = [
            shapes[0].filter(|_| hears[0]),
            shapes[1].filter(|_| hears[1]),
        ];
        Ok(JoinPlan {
            from_tag,
            owner,
            instance,
            wire_rate,
            party_rates,
            endpoints: [near, far],
            hearer_shapes,
        })
    }

    async fn start_ws_join(
        &self,
        call_id: &str,
        ws_uri: &str,
        processing: super::WsBridgeProcessing,
        metadata: Option<serde_json::Value>,
        mode: WsBridgeMode,
        whisper_to: Option<TakeoverParty>,
    ) -> Result<(), String> {
        // A join of this call that is being torn down is waited for, so an attach right after a
        // detach finds the call as the detach leaves it.
        self.settle_ending_join(call_id).await;
        let plan = self
            .plan_ws_join(call_id, processing, mode, whisper_to)
            .await?;
        self.await_takeover_keys(call_id, plan.endpoints).await?;
        let external = super::super::scope::external(call_id);
        let stream_id = format!("ws-{external}");

        // The bot's side, built before the dial so a configuration that cannot run is a refusal on
        // an untouched call: the uplink's conversions of both parties and the downlink's.
        for party_rate in plan.party_rates {
            wire_resampler(party_rate, plan.wire_rate)
                .map_err(|error| format!("ws-takeover-sample-rate: {error}"))?;
        }
        let format = MediaFormat {
            encoding: Encoding::L16,
            sample_rate: plan.wire_rate,
            channels: 1,
            bit_depth: 16,
            endianness: Endianness::Little,
            ptime: 20,
        };
        let uplink = plan_ws_tee(format, true, false);
        let hearer_rates = |index: usize| plan.hearer_shapes[index].map(|(rate, _)| rate);
        let (first_rate, second_rate) = match (hearer_rates(0), hearer_rates(1)) {
            (Some(first), second) => (first, second),
            (None, Some(only)) => (only, None),
            (None, None) => {
                return Err("ws-takeover-join-party: nobody hears the bot".to_string());
            }
        };
        let (writer, first_reader, second_reader) =
            JoinPlayoutWriter::new(plan.wire_rate, first_rate, second_rate)
                .map_err(|error| format!("ws-takeover-sample-rate: {error}"))?;
        // The readers come in the order the rates were given: the first hearer's, then the second's.
        let mut readers = std::iter::once(first_reader).chain(second_reader);
        let mut hearers: [Option<HearerSeat>; 2] = [None, None];
        for (slot, shape) in hearers.iter_mut().zip(plan.hearer_shapes) {
            if let Some((rate, frame_samples)) = shape {
                if let Some(reader) = readers.next() {
                    *slot = Some(HearerSeat {
                        rate,
                        frame_samples,
                        reader,
                    });
                }
            }
        }
        let start = join_start_message(
            &stream_id,
            super::super::scope::call_id(call_id),
            uplink.format,
            uplink.tracks.clone(),
            metadata,
        );
        let (dtmf, dtmf_rx) = flume::bounded(JOIN_DTMF_QUEUE);
        // Each join has its own generation space and its own fork label, so nothing one attach does
        // (a rejected one included) can lift the bed, the forks or the hold of another.
        let join_id = self.next_join_id.fetch_add(1, Ordering::Relaxed);
        let epoch = Arc::new(AtomicU64::new(join_id << 32));
        let tap_tag = format!("join-{external}-{join_id}");
        let (stop, stop_rx) = tokio::sync::oneshot::channel::<JoinStopReason>();
        let end_reason = Arc::new(Mutex::new(None));
        let retired = Arc::new(AtomicBool::new(false));
        let streams = JoinStreams {
            frames: uplink.frames,
            recycle: uplink.recycle,
            dtmf: dtmf_rx,
            shutdown: stop_rx,
        };

        // The registry slot is claimed before the call is touched: a racing attach is refused here.
        self.claim_join(
            call_id,
            WsJoin {
                join_id,
                stream_id: stream_id.clone(),
                tap_tag: tap_tag.clone(),
                from_tag: plan.from_tag.clone(),
                owner: plan.owner,
                mode,
                whisper_to,
                wire_rate: plan.wire_rate,
                party_rates: plan.party_rates,
                hearers: hearers.clone(),
                mixer: uplink.mixer.clone(),
                dtmf: dtmf.clone(),
                epoch: epoch.clone(),
                transport: None,
                stop: Some(stop),
                instance: plan.instance,
                unconfirmed_detaches: 0,
                failed_ends: 0,
                end_reason: end_reason.clone(),
                phase: tokio::sync::watch::channel(JoinPhase::Attaching).0,
                retired: retired.clone(),
                heard: Vec::new(),
                hearer: Some(hearer_of(mode, whisper_to)),
            },
        )?;
        let claimed = ClaimedJoin {
            join_id,
            instance: plan.instance,
            ws_uri,
            from_tag: &plan.from_tag,
            owner: plan.owner,
            mode,
            whisper_to,
            wire_rate: plan.wire_rate,
            stream_id,
        };
        let parts = JoinParts {
            tap_tag: &tap_tag,
            mixer: &uplink.mixer,
            dtmf: &dtmf,
            wire_rate: plan.wire_rate,
            party_rates: plan.party_rates,
            hearers: &hearers,
            epoch: &epoch,
            retired: &retired,
            join_id,
        };
        let outcome = self
            .go_live_with_bot(
                call_id, &claimed, &parts, start, streams, writer, end_reason,
            )
            .await;
        if outcome.is_err() {
            // Nothing was announced and no transport runs: dropping the claim, and with it the bot's
            // side (the socket, the queues), is all the cleanup left.
            self.ws_joins.remove_if(call_id, |_, join| {
                join.join_id == join_id && *join.phase.borrow() == JoinPhase::Attaching
            });
        }
        outcome
    }

    /// Claim the call's registry slot for an attach. A join already registered is the attach's
    /// `ws-takeover-already-bridged`.
    fn claim_join(&self, call_id: &str, join: WsJoin) -> Result<(), String> {
        match self.ws_joins.entry(call_id.to_string()) {
            dashmap::mapref::entry::Entry::Occupied(_) => Err(
                "ws-takeover-already-bridged: the call already has a joined bot; detach it first"
                    .to_string(),
            ),
            dashmap::mapref::entry::Entry::Vacant(slot) => {
                slot.insert(join);
                Ok(())
            }
        }
    }

    /// Dial the bot, put the join on the call, and make it live. Every failure puts the call back.
    #[allow(clippy::too_many_arguments)]
    async fn go_live_with_bot(
        &self,
        call_id: &str,
        claimed: &ClaimedJoin<'_>,
        parts: &JoinParts<'_>,
        start: siphon_rtp_media::bridge::protocol::ControlMessage,
        streams: JoinStreams,
        writer: JoinPlayoutWriter,
        end_reason: Arc<Mutex<Option<WsBridgeEndReason>>>,
    ) -> Result<(), String> {
        // Dial first, so a bot that is not there costs the call nothing. Bounded: see `ws_dial`.
        let _verb_hold = self.join_verb_guard(call_id)?;
        let socket = self.dial_ws(call_id, claimed.ws_uri).await?;
        // The dial is a long await: what comes back belongs to the call this attach began on, or to
        // nothing.
        if self.call_instance(call_id) != Some(claimed.instance) {
            return Err(super::SUPERSEDED_DIAL.to_string());
        }

        // From here the call changes, and every failure puts it back.
        let was_relay_only = self.media.is_relay_call(call_id);
        self.hold_in_userspace(call_id, PromotionReason::WsJoin, PromoteMode::Processing)
            .await?;
        if was_relay_only {
            // The relay-only actor a pcap capture tapped was replaced by the processing one, which
            // starts without it: the same capture, and the same files, go onto the new actor.
            self.carry_capture_onto_replaced_actor(call_id).await;
        }
        // The bot on the actor, with the heard view of the taps already on the call in the same
        // batch (view.rs); a tap that attaches from now on waits for this attach to settle, then
        // gives itself the view.
        if let Err(reason) = self.put_join_on_actor(call_id, parts).await {
            self.unwind_join_attach(call_id, claimed.instance, parts)
                .await;
            return Err(reason);
        }
        // Live in one step that finds both the claim and the call still there: a delete that ran
        // meanwhile took the call, and the actor, with it; one that runs after finds a live join to
        // end. The announcement is made under the same guard, so it is never later than the end.
        let Some(mut entry) = self
            .ws_joins
            .get_mut(call_id)
            .filter(|entry| entry.join_id == claimed.join_id)
        else {
            // The claim is gone but this call instance is not necessarily: take what this attach put
            // on the actor off again (a no-op when the instance changed, as its actor went with it).
            self.unwind_join_attach(call_id, claimed.instance, parts)
                .await;
            return Err(super::SUPERSEDED_DIAL.to_string());
        };
        if self.call_instance(call_id) != Some(claimed.instance) {
            drop(entry);
            self.unwind_join_attach(call_id, claimed.instance, parts)
                .await;
            return Err(super::SUPERSEDED_DIAL.to_string());
        }
        let ended = self.join_ended.0.clone();
        let (report_call, stream_id, join_id) = (
            call_id.to_string(),
            claimed.stream_id.clone(),
            claimed.join_id,
        );
        entry.transport = Some(tokio::spawn(async move {
            let reason = match run_ws_join(socket, start, streams, &stream_id, writer).await {
                Ok(JoinEndReason::ServerClosed) => WsBridgeEndReason::ServerClosed,
                Ok(JoinEndReason::ServerStopped) => WsBridgeEndReason::ServerStopped,
                Ok(JoinEndReason::CallEnded) => WsBridgeEndReason::CallEnded,
                Ok(JoinEndReason::EngineStopped) => WsBridgeEndReason::Detached,
                Err(error) => {
                    tracing::debug!(%error, call_id = report_call, "ws join transport ended with an error");
                    WsBridgeEndReason::TransportError
                }
            };
            // An end the engine named first (a rate change) stands.
            if let Ok(mut slot) = end_reason.lock() {
                slot.get_or_insert(reason);
            }
            report_ended(&ended, report_call, join_id);
        }));
        entry.phase.send_replace(JoinPhase::Live);
        self.push_event(
            claimed.owner,
            Event::ws_bridge_started(
                call_id.to_string(),
                claimed.from_tag.to_string(),
                claimed.stream_id.clone(),
                claimed.ws_uri.to_string(),
                claimed.wire_rate,
                None,
            )
            .with_ws_bridge_mode(claimed.mode, claimed.whisper_to),
        );
        drop(entry);
        tracing::info!(
            target: "siphon_rtp::media",
            call_id,
            ws_uri = claimed.ws_uri,
            mode = ?claimed.mode,
            whisper_to = ?claimed.whisper_to,
            wire_sample_rate = claimed.wire_rate,
            "ws join attached on the media actor"
        );
        Ok(())
    }

    /// Put a join on the call's actor: the uplink forks of both parties and a bed on each direction
    /// that carries the bot. Confirmed: `Ok` only once the actor has applied all of it **and**
    /// accepted the beds (a relay-only direction, a rate or a frame it cannot serve refuses them).
    /// On an error the forks may be on the actor (the beds were refused, or the confirmation was
    /// lost): the caller takes them off ([`Self::unwind_join_attach`] / [`Self::remove_join_forks`]).
    async fn put_join_on_actor(&self, call_id: &str, parts: &JoinParts<'_>) -> Result<(), String> {
        let issued = parts.epoch.load(Ordering::Acquire);
        let mut controls = Vec::with_capacity(3);
        for (index, (channel, track)) in [
            (TeeChannel::Caller, "inbound"),
            (TeeChannel::Callee, "outbound"),
        ]
        .into_iter()
        .enumerate()
        {
            let resampler = wire_resampler(parts.party_rates[index], parts.wire_rate)
                .map_err(|error| format!("ws-takeover-sample-rate: {error}"))?;
            let inner = WsTeeSink::new(
                channel,
                parts.mixer.clone(),
                parts.tap_tag.to_string(),
                resampler,
            );
            controls.push(MediaControl::AddFork {
                source_a: index == 0,
                sink: Box::new(JoinUplinkSink::new(
                    inner,
                    track,
                    parts.dtmf.clone(),
                    parts.retired.clone(),
                )),
            });
        }
        // RFC 3264 §5.1, §8.4: a party that declared `sendonly` or `inactive` is sent no media, so
        // no bot is mixed toward it and nothing the bot said meanwhile waits to play when the call
        // resumes. Read here, on every attach and every re-attach: a direction changes only with an
        // offer and its answer, and the answer re-installs the media path and re-attaches the join.
        let receives = self
            .owned_call_internal(call_id, |call| {
                [
                    call.near_direction.receives(),
                    call.far_direction.receives(),
                ]
            })
            .unwrap_or([true, true]);
        let bed = |seat: &Option<HearerSeat>, receives: bool| {
            let seat = seat.as_ref()?;
            // A hearer that does not receive is muted at the writer: what the bot says while it is
            // held is dropped, not queued to be played late on resume (RFC 3264 section 8.4).
            seat.reader.set_muted(!receives);
            if !receives {
                return None;
            }
            Some(JoinBed::for_frame(
                seat.rate,
                seat.frame_samples,
                seat.reader.clone(),
            ))
        };
        // Who hears the bot on this actor, and so whose heard channel carries it: the call's own
        // answer to the question, kept on the join for the taps that attach later.
        let hearer = effective_hearer(parts.hearers, receives);
        if let Some(mut join) = self
            .ws_joins
            .get_mut(call_id)
            .filter(|join| join.join_id == parts.join_id)
        {
            join.hearer = hearer;
        }
        let rejected = Arc::new(AtomicBool::new(false));
        controls.push(MediaControl::JoinAttach(Box::new(JoinAttach {
            toward_a: bed(&parts.hearers[0], receives[0]),
            toward_b: bed(&parts.hearers[1], receives[1]),
            epoch: parts.epoch.clone(),
            issued,
            rejected: rejected.clone(),
        })));
        // The taps' heard view rides in the same batch, right behind the bed (view.rs).
        let mut view = match hearer {
            Some(hearer) => self.join_view_batch(call_id, parts, hearer)?,
            None => None,
        };
        if let Some(control) = view.as_mut().and_then(|batch| batch.control.take()) {
            controls.push(control);
        }
        if let Err(error) = self.media.control_confirmed(call_id, controls).await {
            // Whether the actor applied the attach is not known: a new generation makes a late one a
            // no-op, so it cannot mix a bot the controller was told is not there.
            parts.epoch.fetch_add(1, Ordering::AcqRel);
            return Err(format!("the join could not be put on the call: {error}"));
        }
        // Applied is not the same as accepted: an actor that cannot mix the bot (its egress is not at
        // the rate or frame the bed was built for) leaves the call as it was and says so only here.
        if rejected.load(Ordering::Acquire) {
            return Err(
                "ws-takeover-sample-rate: the call's media path cannot mix the bot into what a \
                 party hears (a leg's rate or frame length differs from what the join was built \
                 for)"
                    .to_string(),
            );
        }
        match view {
            Some(batch) => self.finish_join_view(call_id, batch).await,
            None => Ok(()),
        }
    }

    /// Take the forks off the actor and release the hold of an attach that did not get as far as
    /// being live. The beds, if any were installed, notice their writer gone and drop themselves in
    /// the same step the actor notices it, so a lost confirmation here still leaves the call as a
    /// plain relay. A call that was deleted or created again meanwhile took its actor with it and
    /// has nothing of this attach on it: its (new) actor is never touched.
    async fn unwind_join_attach(&self, call_id: &str, instance: u64, parts: &JoinParts<'_>) {
        if self.call_instance(call_id) != Some(instance) {
            return;
        }
        if self.media.is_media_call(call_id) {
            let issued = parts.epoch.load(Ordering::Acquire);
            if let Err(error) = self.media.join_detach(call_id, issued).await {
                if error != ConfirmError::NoActor {
                    parts.epoch.fetch_add(1, Ordering::AcqRel);
                    tracing::warn!(
                        target: "siphon_rtp::media",
                        call_id,
                        %error,
                        "a refused join could not be confirmed off the actor; its bed drops itself"
                    );
                }
            }
            self.remove_join_forks(call_id, parts.tap_tag, parts.retired)
                .await;
        }
        let hearer = self.ws_joins.get(call_id).and_then(|join| join.hearer());
        self.join_view_ended(call_id, hearer);
        self.release_userspace_hold(call_id, PromotionReason::WsJoin)
            .await;
    }

    /// Remove both uplink forks of a join from the actor, once more if the first try fails. A fork
    /// that cannot be removed is retired: it writes nothing and announces nothing, so an actor that
    /// carries it on (a relay-only actor takes the forks of the one it replaces) never feeds a
    /// finished join's mix.
    async fn remove_join_forks(&self, call_id: &str, tap_tag: &str, retired: &AtomicBool) {
        for attempt in 0..2 {
            let removed = self
                .media
                .control_confirmed(
                    call_id,
                    vec![
                        MediaControl::RemoveForkTagged {
                            source_a: true,
                            tag: tap_tag.to_string(),
                        },
                        MediaControl::RemoveForkTagged {
                            source_a: false,
                            tag: tap_tag.to_string(),
                        },
                    ],
                )
                .await;
            match removed {
                Ok(()) | Err(ConfirmError::NoActor) => return,
                Err(error) => tracing::warn!(
                    target: "siphon_rtp::media",
                    call_id,
                    %error,
                    attempt,
                    "a join's uplink forks could not be removed from the actor"
                ),
            }
        }
        retired.store(true, Ordering::Release);
        tracing::error!(
            target: "siphon_rtp::media",
            call_id,
            "a join's uplink forks could not be removed from the actor; they are retired and write nothing"
        );
    }
}

/// What [`Engine::put_join_on_actor`] needs of a join.
struct JoinParts<'a> {
    tap_tag: &'a str,
    mixer: &'a TeeMixerHandle,
    dtmf: &'a flume::Sender<JoinDtmf>,
    wire_rate: u32,
    party_rates: [u32; 2],
    hearers: &'a [Option<HearerSeat>; 2],
    epoch: &'a Arc<AtomicU64>,
    retired: &'a Arc<AtomicBool>,
    join_id: u64,
}

/// What a live-making attach announces and checks, besides what goes on the actor.
struct ClaimedJoin<'a> {
    join_id: u64,
    instance: u64,
    ws_uri: &'a str,
    from_tag: &'a str,
    owner: ClientId,
    mode: WsBridgeMode,
    whisper_to: Option<TakeoverParty>,
    wire_rate: u32,
    stream_id: String,
}

/// Report a join's end on the bounded channel; past its bound the 1 s sweep finds the transport.
fn report_ended(reports: &flume::Sender<JoinEnded>, call_id: String, join_id: u64) {
    if reports.try_send(JoinEnded { call_id, join_id }).is_err() {
        tracing::warn!(
            target: "siphon_rtp::media",
            "the ended-join queue is full; the 1 s sweep finishes the join"
        );
    }
}

/// The egress shape of each party's leg, found on the blocking pool: it builds a codec's encoder to
/// read the frame it sizes its egress by, which is not work for a reactor thread (cold init of a codec
/// can be long). The actor knows its own frame length, but at plan time there may be no actor yet.
async fn egress_shapes_off_reactor(
    codecs: Vec<siphon_rtp_codec::factory::CodecSpec>,
) -> Result<[(u32, usize); 2], String> {
    tokio::task::spawn_blocking(move || {
        let mut shapes = [(0u32, 0usize); 2];
        for (slot, codec) in shapes.iter_mut().zip(&codecs) {
            *slot = egress_frame_shape(codec)?;
        }
        Ok(shapes)
    })
    .await
    .map_err(|error| format!("the egress shape could not be read: {error}"))?
}

/// Why a profile that asks for more than a join runs is refused: echo cancellation, noise
/// suppression and the `ws_vad*` turn-taking belong to a bridge that is a leg's far side and are
/// refused rather than accepted and ignored, as a split refuses them. Only `ws_sample_rate` applies.
fn join_profile_refusal(profile: &ProfileFlags) -> Option<String> {
    let echo = crate::media_pipeline::EchoProfile::from_profile(profile);
    let asks_for_more = echo != crate::media_pipeline::EchoProfile::default()
        || profile.noise_suppression
        || profile.ws_vad
        || profile.ws_barge_in
        || profile.ws_vad_threshold.is_some()
        || profile.ws_vad_hangover_ms.is_some()
        || profile.ws_vad_engine.is_some()
        || profile.ws_vad_min_speech_ms.is_some();
    asks_for_more.then(|| {
        "ws-takeover-join-profile: the profile asks for more than a join runs (only ws_sample_rate \
         applies: the bot hears a mono mix of both parties, and echo cancellation, noise \
         suppression and the ws_vad* turn-taking belong to a bridge that takes a party over)"
            .to_string()
    })
}

/// How the refusal texts name a mode.
fn mode_name(mode: WsBridgeMode) -> &'static str {
    match mode {
        WsBridgeMode::Takeover => "takeover",
        WsBridgeMode::Join => "join",
        WsBridgeMode::Whisper => "whisper",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_wire_rate_of_a_profile_applies_to_a_join() {
        assert!(join_profile_refusal(&ProfileFlags::default()).is_none());
        assert!(join_profile_refusal(&ProfileFlags {
            ws_sample_rate: Some(16_000),
            ..Default::default()
        })
        .is_none());
        for refused in [
            ProfileFlags {
                echo_cancellation: true,
                ..Default::default()
            },
            ProfileFlags {
                echo_long_tail: true,
                ..Default::default()
            },
            ProfileFlags {
                echo_delay_search_ms: Some(300),
                ..Default::default()
            },
            ProfileFlags {
                noise_suppression: true,
                ..Default::default()
            },
            ProfileFlags {
                ws_vad: true,
                ..Default::default()
            },
            ProfileFlags {
                ws_barge_in: true,
                ..Default::default()
            },
            ProfileFlags {
                ws_vad_threshold: Some(5),
                ..Default::default()
            },
        ] {
            let reason = join_profile_refusal(&refused).expect("refused");
            assert!(reason.starts_with("ws-takeover-join-profile:"), "{reason}");
        }
    }

    #[test]
    fn a_report_for_a_join_that_is_gone_names_it_by_id() {
        let (sender, receiver) = flume::bounded(1);
        report_ended(&sender, "call".to_string(), 7);
        report_ended(&sender, "call".to_string(), 8); // full: dropped, never blocked
        assert_eq!(
            receiver.try_iter().collect::<Vec<_>>(),
            [JoinEnded {
                call_id: "call".to_string(),
                join_id: 7
            }]
        );
    }
}
