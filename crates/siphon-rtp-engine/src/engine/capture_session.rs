//! Per-call media pcap capture into the node's spool: `start_capture`, `stop_capture`, the offer's
//! `capture` flag, and the end of a capture with the call.
//!
//! A capture is one [`CaptureSession`] per call: a [`CaptureSink`] the media actors feed, the writer
//! task that drains it to a `.part` file, and what the capture installed in the media path, so it can
//! be taken out again exactly. The taps sit where the plaintext is ([`media_pipeline`]): on the media
//! actor's decrypted ingress, on the text actor's, and, for a call carried by a crypto bridge, on the
//! bridge's plaintext tap. A plain relay is held in userspace for the capture's life
//! ([`PromotionReason::Capture`]), which takes it off the in-kernel fast path; RTCP on a port of its
//! own is taken with it ([`companion_rtcp`]) so the file holds both halves of the call's reports.
//!
//! Requested on the offer or answer, a capture is **pending** until the call has a media path to tap
//! (an answered call, or an engine-answered one), and starts from [`Engine::carry_capture_across_answer`],
//! which every answer already reaches for the interception taps. The same call carries a running
//! capture onto the pipeline a re-offer's answer rebuilds.
//!
//! [`media_pipeline`]: crate::media_pipeline

mod joined;

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use siphon_rtp_datapath::{Datapath, Endpoint, EndpointId, FlowAction, ForwardRule};
use siphon_rtp_proto::{
    CaptureCoverage, CaptureEndReason, CapturePayload, CaptureRequest, CaptureStart, CaptureStop,
    CmdResult, Command, ProfileFlags,
};

use super::{
    error_result, ok_empty, unknown_call, ClientId, Engine, PipelineKind, PromoteMode,
    PromotionReason,
};
use crate::media_pipeline::{ActorCapture, MediaControl, Party, RtcpRelay};
use crate::pcap_spool::writer::{run_writer, CaptureIdentity, WriterJob, WriterOutcome};
use crate::pcap_spool::{self, CaptureSink, CaptureTap, PcapTotals, SpoolConfig};
use crate::plain_tap::{BridgeHop, BridgedCopy};
use crate::text_pipeline::TextControl;

/// How long a stop waits for the writer to close and rename the file before reporting without it.
const WRITER_CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// A capture asked for on an offer or answer, waiting for the call's media path. The party it is
/// for is the one whose tag it carries: the offerer on an offer, the answerer on an answer.
struct PendingCapture {
    owner: ClientId,
    tag: String,
    request: CaptureRequest,
}

/// What a capture file is to a call whose join collapsed it to one leg (see [`joined`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum LegRole {
    /// The file as it was asked for: its party's, or the whole call's.
    #[default]
    Standard,
    /// The file of the leg a join kept: the call's one leg now, so it holds that party's packets and
    /// what the engine itself sends it, both ways.
    Kept,
}

/// One capture file of a call: one party's leg, or the whole call.
struct LegCapture {
    coverage: CaptureCoverage,
    /// See [`LegRole`].
    role: LegRole,
    /// The party the capture was asked for. A whole-call capture covers both; this is the one whose
    /// tag it was started with.
    party: Party,
    request: CaptureRequest,
    sink: Arc<CaptureSink>,
    stop: tokio::sync::watch::Sender<Option<CaptureEndReason>>,
    writer: tokio::task::JoinHandle<WriterOutcome>,
    part_path: PathBuf,
}

impl LegCapture {
    /// Whether this file holds `party`'s media.
    fn covers(&self, party: Party) -> bool {
        self.coverage == CaptureCoverage::Call || self.party == party
    }
}

/// What a call's captures put in the media path, shared by their files: the taps go where the
/// plaintext is once, whatever the number of files, and each tap feeds the file of the party it
/// concerns.
struct CallCapture {
    legs: Vec<LegCapture>,
    installed: Installed,
}

/// The sink each party's media goes to, `None` for a party that is not captured.
#[derive(Clone, Default)]
struct PartySinks {
    a: Option<Arc<CaptureSink>>,
    b: Option<Arc<CaptureSink>>,
    /// The file of the leg a join kept, which takes the engine's own packets toward that leg too.
    kept: Option<Arc<CaptureSink>>,
}

impl PartySinks {
    fn of<'a>(
        entries: impl Iterator<Item = (CaptureCoverage, Party, LegRole, &'a Arc<CaptureSink>)>,
    ) -> Self {
        let mut sinks = Self::default();
        for (coverage, party, role, sink) in entries {
            if role == LegRole::Kept {
                sinks.kept = Some(sink.clone());
            }
            if coverage == CaptureCoverage::Call || party == Party::A {
                sinks.a = Some(sink.clone());
            }
            if coverage == CaptureCoverage::Call || party == Party::B {
                sinks.b = Some(sink.clone());
            }
        }
        sinks
    }

    fn of_legs(legs: &[LegCapture]) -> Self {
        Self::of(
            legs.iter()
                .map(|leg| (leg.coverage, leg.party, leg.role, &leg.sink)),
        )
    }
}

/// What a capture put into the media path, for taking it out again.
#[derive(Default)]
struct Installed {
    /// Companion RTCP endpoints taken to userspace, with the kernel rule that carried them before.
    rtcp: Vec<(EndpointId, FlowAction)>,
    /// Crypto-bridge endpoints carrying the capture's plaintext tap, and the task draining each.
    bridge: Vec<(EndpointId, tokio::task::JoinHandle<()>)>,
    /// Whether the call's text stream was held in userspace for the capture.
    text: bool,
    /// Whether the audio was held in userspace for the capture.
    audio_held: bool,
}

tokio::task_local! {
    /// The demotions asked for under `captures.change` by the running [`Engine::changing_captures`]:
    /// `(call, audio, text)`.
    static DEFERRED_DEMOTIONS: std::cell::RefCell<Vec<(String, bool, bool)>>;
}

/// The node's capture state, a field of the engine.
pub(super) struct Captures {
    spool: Option<Arc<SpoolConfig>>,
    pub(super) totals: Arc<PcapTotals>,
    sessions: dashmap::DashMap<String, CallCapture>,
    pending: dashmap::DashMap<String, Vec<PendingCapture>>,
    /// Calls whose running capture an ended join has just put on the actor it built for them (see
    /// [`joined`]): the answer carry that follows must not take it off and put it on again.
    carried_by_join: dashmap::DashSet<String>,
    pacer: Arc<pcap_spool::SweepPacer>,
    /// Serialises starting, carrying and ending captures, so a carry never races a stop.
    ///
    /// **Lock order: `x3_sessions.lock` before this, never the reverse.** Code that holds this lock
    /// never takes the interception lock: releasing a hold can carry the interceptions onto the
    /// bridge (which takes it), so the demotion a release asked for while this lock is held is parked
    /// and run by [`Engine::changing_captures`] once the lock is dropped.
    pub(super) change: tokio::sync::Mutex<()>,
}

impl Default for Captures {
    fn default() -> Self {
        Self {
            spool: None,
            totals: Arc::default(),
            sessions: dashmap::DashMap::new(),
            pending: dashmap::DashMap::new(),
            carried_by_join: dashmap::DashSet::new(),
            pacer: Arc::default(),
            change: tokio::sync::Mutex::new(()),
        }
    }
}

impl Captures {
    /// The node's audio ceiling when it has a spool; `None` when it captures nothing.
    pub(super) fn audio_max(&self) -> Option<CapturePayload> {
        self.spool.as_ref().map(|spool| spool.audio_max)
    }
}

/// The node-wide counters `/metrics` renders.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PcapGauges {
    /// Captures running now.
    pub active: u64,
    /// Records written, over the process's life.
    pub packets_written: u64,
    /// Records lost to a full queue, over the process's life.
    pub packets_dropped: u64,
    /// Capture files closed and renamed, over the process's life.
    pub files_finalized: u64,
}

/// What a profile's capture flag asks for, if it does.
pub(super) fn flag_of(
    command: &siphon_rtp_proto::Command,
) -> Option<(String, String, CaptureRequest)> {
    use siphon_rtp_proto::Command;
    let (call_id, from_tag, profile): (&String, &String, &ProfileFlags) = match command {
        Command::Offer {
            call_id,
            from_tag,
            profile,
            ..
        }
        | Command::AnswerLocal {
            call_id,
            from_tag,
            profile,
            ..
        }
        | Command::OfferLocal {
            call_id,
            from_tag,
            profile,
        }
        | Command::Reoffer {
            call_id,
            from_tag,
            profile,
            ..
        } => (call_id, from_tag, profile),
        // The profile of an answer is the answerer's: its leg's file is named for its own tag.
        Command::Answer {
            call_id,
            to_tag,
            profile,
            ..
        } => (call_id, to_tag, profile),
        _ => return None,
    };
    Some((call_id.clone(), from_tag.clone(), profile.capture.clone()?))
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Capture into `config`'s spool. Without it every capture request is refused, never ignored.
    #[must_use]
    pub fn with_pcap_spool(mut self, config: SpoolConfig) -> Self {
        self.captures.spool = Some(Arc::new(config));
        self
    }

    /// The node-wide capture counters.
    #[must_use]
    pub fn pcap_gauges(&self) -> PcapGauges {
        let totals = &self.captures.totals;
        PcapGauges {
            active: self
                .captures
                .sessions
                .iter()
                .map(|call| call.legs.len() as u64)
                .sum(),
            packets_written: totals
                .packets_written
                .load(std::sync::atomic::Ordering::Relaxed),
            packets_dropped: totals
                .packets_dropped
                .load(std::sync::atomic::Ordering::Relaxed),
            files_finalized: totals
                .files_finalized
                .load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    /// Test hook: forget the capture sessions of `call_id`, as a capture that stopped.
    #[cfg(test)]
    pub(super) fn forget_captures_for_test(&self, call_id: &str) {
        self.captures.sessions.remove(call_id);
    }

    /// Whether `call_id` has a capture running (test and observability helper).
    #[must_use]
    pub fn is_capturing(&self, call_id: &str) -> bool {
        self.captures.sessions.contains_key(call_id)
    }

    /// Captures running plus captures waiting for their call's media path (leak probe).
    #[must_use]
    pub fn capture_state_count(&self) -> usize {
        self.captures.sessions.len() + self.captures.pending.len()
    }

    /// How many capture files `call_id` has running (test and observability helper).
    #[must_use]
    pub fn capture_file_count(&self, call_id: &str) -> usize {
        self.captures
            .sessions
            .get(call_id)
            .map_or(0, |call| call.legs.len())
    }

    /// The checks a capture request must pass on this node before anything is allocated: the node
    /// has a spool, and the request does not ask for more audio than the node allows.
    ///
    /// A request above the node's `pcap_audio_max` is **refused**, not reduced: a controller that
    /// asked for `full` audio and silently got headers would believe it holds content it does not.
    ///
    /// # Errors
    /// The reason, ready to return as a `CmdResult::Error`.
    pub(super) fn check_capture_request(
        &self,
        request: Option<&CaptureRequest>,
    ) -> Result<(), String> {
        let Some(request) = request else {
            return Ok(());
        };
        let spool = self.spool_for_capture()?;
        if request.payload.audio == CapturePayload::Full && spool.audio_max != CapturePayload::Full
        {
            return Err(
                "capture: this node keeps audio header_only at most (pcap_audio_max); ask for \
                 audio header_only, or raise the node's ceiling"
                    .to_string(),
            );
        }
        Ok(())
    }

    fn spool_for_capture(&self) -> Result<Arc<SpoolConfig>, String> {
        self.captures.spool.clone().ok_or_else(|| {
            "capture: this node has no pcap spool (set pcap_spool_dir), so it does not capture"
                .to_string()
        })
    }

    /// Remember a capture the profile of an offer or answer asked for, until the call has a media
    /// path to tap. `tag` is the party whose command carried it; a later request for the same party
    /// replaces an earlier one.
    pub(super) fn note_capture_flag(
        &self,
        client: ClientId,
        call_id: &str,
        tag: &str,
        request: CaptureRequest,
    ) {
        let mut pending = self
            .captures
            .pending
            .entry(call_id.to_string())
            .or_default();
        pending.retain(|existing| existing.tag != tag);
        pending.push(PendingCapture {
            owner: client,
            tag: tag.to_string(),
            request,
        });
    }

    /// Forget a flagged capture whose verb was refused, when no call came of it.
    pub(super) fn forget_capture_flag(&self, call_id: &str) {
        if !self.calls.contains_key(call_id) {
            self.captures.pending.remove(call_id);
        }
    }

    /// The party of the call that `tag` names: the offerer's `from_tag` or the answerer's `to_tag`.
    fn party_of(&self, call_id: &str, tag: &str) -> Result<Party, String> {
        self.owned_call_internal(call_id, |call| {
            if call.from_tag == tag {
                Some(Party::A)
            } else if call.to_tag.as_deref() == Some(tag) {
                Some(Party::B)
            } else {
                None
            }
        })
        .ok_or_else(|| "the call no longer exists".to_string())?
        .ok_or_else(|| format!("capture: {tag:?} is not a party of the call"))
    }

    /// The two capture verbs, as one arm of the command dispatch. Returns a boxed future built here,
    /// so the (large) futures of the verbs never sit in the dispatch function's own frame.
    pub(super) fn capture_verb(
        &self,
        client: ClientId,
        verb: Command,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = CmdResult> + Send + '_>> {
        Box::pin(async move {
            match verb {
                Command::StartCapture(start) => self.start_capture_command(client, start).await,
                Command::StopCapture(stop) => self.stop_capture_command(client, stop).await,
                _ => CmdResult::Error {
                    reason: "capture: not a capture verb".into(),
                },
            }
        })
    }

    /// [`Command::StartCapture`](siphon_rtp_proto::Command::StartCapture): capture a live call.
    pub(super) async fn start_capture_command(
        &self,
        client: ClientId,
        start: CaptureStart,
    ) -> CmdResult {
        let CaptureStart {
            call_id,
            from_tag,
            capture,
        } = start;
        if let Err(reason) = siphon_rtp_proto::validate_capture_name(&capture.name) {
            return error_result("start_capture", &format!("capture: {reason}"));
        }
        if let Err(reason) = self.check_capture_request(Some(&capture)) {
            return error_result("start_capture", &reason);
        }
        let Some(ready) = self.owned_call(client, &call_id, media_path_ready) else {
            return unknown_call(&call_id);
        };
        if !ready {
            return error_result(
                "start_capture",
                &"the call has no media path to capture yet (it is not answered)",
            );
        }
        self.changing_captures(async {
            match self
                .begin_capture(client, &call_id, &from_tag, capture)
                .await
            {
                Ok(()) => ok_empty(),
                Err(reason) => error_result("start_capture", &reason),
            }
        })
        .await
    }

    /// Run `body` holding `captures.change`, then the demotions it asked for, with the lock dropped
    /// (the lock order is on [`Captures::change`]). The queue of demotions belongs to this one
    /// invocation, so it never runs another call's entry.
    pub(super) async fn changing_captures<T>(
        &self,
        body: impl std::future::Future<Output = T>,
    ) -> T {
        let (result, deferred) = DEFERRED_DEMOTIONS
            .scope(std::cell::RefCell::new(Vec::new()), async {
                let result = {
                    let _changing = self.captures.change.lock().await;
                    // Boxed: callers sit inside large futures (the answer's).
                    Box::pin(body).await
                };
                let deferred =
                    DEFERRED_DEMOTIONS.with(|queue| std::mem::take(&mut *queue.borrow_mut()));
                (result, deferred)
            })
            .await;
        for (call_id, audio, text) in deferred {
            // Each demotion looks at the call's reasons as they are now: a capture begun since
            // keeps the call held.
            if audio {
                self.demote_if_idle(&call_id).await;
            }
            if text {
                self.demote_text_if_idle(&call_id).await;
            }
        }
        result
    }

    /// Give up the capture's holds on `call_id`: the reasons go now, under `captures.change`, and the
    /// demotion that may follow (which can carry the interceptions, and so take the interception
    /// lock) runs once the lock is dropped, and only if nothing else holds the call by then. Only
    /// called under `changing_captures`.
    async fn drop_capture_holds(&self, call_id: &str, audio: bool, text: bool) {
        if let Some(mut call) = self.calls.get_mut(call_id) {
            if audio {
                call.promotion_reasons.remove(&PromotionReason::Capture);
            }
            if text {
                call.text_promotion_reasons
                    .remove(&PromotionReason::Capture);
            }
        }
        let queued = DEFERRED_DEMOTIONS
            .try_with(|queue| {
                queue.borrow_mut().push((call_id.to_string(), audio, text));
            })
            .is_ok();
        if !queued {
            // Every caller holds `captures.change` and so runs inside `changing_captures`; one that
            // does not would demote (and maybe take the interception lock) with the lock held.
            debug_assert!(
                false,
                "a capture hold was given up outside a capture change"
            );
            tracing::error!(target: "siphon_rtp::media", call_id, "a capture hold was given up outside a capture change; demoting at once");
            if audio {
                self.demote_if_idle(call_id).await;
            }
            if text {
                self.demote_text_if_idle(call_id).await;
            }
        }
    }

    /// [`Command::StopCapture`](siphon_rtp_proto::Command::StopCapture): end a capture and close
    /// its file. Idempotent: a call with no capture is not an error.
    ///
    /// With leg coverage it ends the capture that covers the party `from_tag` names (that party's
    /// file, or the whole-call file); with call coverage, every capture of the call.
    pub(super) async fn stop_capture_command(
        &self,
        client: ClientId,
        stop: CaptureStop,
    ) -> CmdResult {
        if self.owned_call(client, &stop.call_id, |_| ()).is_none() {
            return unknown_call(&stop.call_id);
        }
        self.changing_captures(async {
            match stop.coverage {
                CaptureCoverage::Call => {
                    self.captures.pending.remove(&stop.call_id);
                    self.finish_legs(&stop.call_id, |_| true, CaptureEndReason::Stopped)
                        .await;
                }
                CaptureCoverage::Leg => {
                    let Ok(party) = self.party_of(&stop.call_id, &stop.from_tag) else {
                        return error_result(
                            "stop_capture",
                            &format!("capture: {:?} is not a party of the call", stop.from_tag),
                        );
                    };
                    if let Some(mut pending) = self.captures.pending.get_mut(&stop.call_id) {
                        pending.retain(|capture| capture.tag != stop.from_tag);
                    }
                    self.finish_legs(
                        &stop.call_id,
                        |leg| leg.covers(party),
                        CaptureEndReason::Stopped,
                    )
                    .await;
                }
            }
            ok_empty()
        })
        .await
    }

    /// Start the captures the call's profiles asked for, now that its media path exists; and carry
    /// the running ones onto the pipeline an answer has just (re)installed. Called wherever the
    /// interception taps are carried, so every answer path reaches it.
    pub(super) async fn carry_capture_across_answer(&self, call_id: &str) {
        let running = self.captures.sessions.contains_key(call_id);
        if !running && !self.captures.pending.contains_key(call_id) {
            return;
        }
        self.changing_captures(self.carry_capture_locked(call_id))
            .await;
    }

    /// [`Self::carry_capture_across_answer`] with `captures.change` held.
    async fn carry_capture_locked(&self, call_id: &str) {
        let ready = self
            .owned_call_internal(call_id, media_path_ready)
            .unwrap_or(false);
        if !ready {
            return;
        }
        if self.captures.sessions.contains_key(call_id) {
            // The actor an ended join built already carries the capture, from its first packet.
            if self.captures.carried_by_join.remove(call_id).is_none() {
                self.reinstall_capture(call_id).await;
            }
        }
        let Some((_, pending)) = self.captures.pending.remove(call_id) else {
            return;
        };
        for capture in pending {
            // A party that has not answered yet keeps its request until it does.
            if self.party_of(call_id, &capture.tag).is_err() {
                self.note_capture_flag(capture.owner, call_id, &capture.tag, capture.request);
                continue;
            }
            if let Err(reason) = self
                .begin_capture(capture.owner, call_id, &capture.tag, capture.request)
                .await
            {
                // The offer's flag cannot report back: the verb that carried it was accepted long ago.
                tracing::error!(
                    target: "siphon_rtp::media",
                    call_id,
                    reason,
                    "the capture the call was offered with could not start; the call goes on uncaptured"
                );
            }
        }
    }

    /// Open the file, install the taps, and only then start the writer. Holds `captures.change`.
    #[allow(clippy::too_many_lines)]
    pub(super) async fn begin_capture(
        &self,
        owner: ClientId,
        call_id: &str,
        tag: &str,
        request: CaptureRequest,
    ) -> Result<(), String> {
        let spool = self.spool_for_capture()?;
        self.check_capture_request(Some(&request))?;
        let party = self.party_of(call_id, tag)?;
        let coverage = request.coverage;
        if let Some(call) = self.captures.sessions.get(call_id) {
            for leg in &call.legs {
                let overlaps = coverage == CaptureCoverage::Call
                    || leg.coverage == CaptureCoverage::Call
                    || { leg.party == party };
                if !overlaps {
                    continue;
                }
                let same = leg.request.name == request.name
                    && leg.coverage == coverage
                    && (coverage == CaptureCoverage::Call || leg.party == party);
                // Starting what is already running is not an error; asking for something that
                // would capture the same media twice is.
                return if same {
                    Ok(())
                } else {
                    Err(format!(
                        "capture: the call is already captured as {} ({}); stop that first",
                        leg.request.name,
                        if leg.coverage == CaptureCoverage::Call {
                            "whole call"
                        } else {
                            "one leg"
                        }
                    ))
                };
            }
        }
        let paths = pcap_spool::capture_paths(
            &spool,
            self.cluster.node_id(),
            &request.name,
            SystemTime::now(),
        )
        .map_err(|error| format!("capture: {error}"))?;
        tokio::fs::create_dir_all(&paths.folder)
            .await
            .map_err(|error| {
                format!("capture: cannot create {}: {error}", paths.folder.display())
            })?;
        if tokio::fs::try_exists(&paths.finished)
            .await
            .unwrap_or(false)
        {
            return Err(format!(
                "capture: {} already exists; a capture of that name was already finished in this \
                 folder",
                paths.finished.display()
            ));
        }
        let file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&paths.part)
            .await
            .map_err(|error| format!("capture: cannot open {}: {error}", paths.part.display()))?;
        let (sender, receiver) = flume::bounded(spool.buffer_packets.max(1));
        let sink = CaptureSink::new(sender, request.payload, self.captures.totals.clone());
        // The taps of the files already running are taken out and put back with the new one among
        // them: one set of taps per call, each feeding the file of the party it concerns.
        let existing = self.captures.sessions.remove(call_id).map(|(_, call)| call);
        let (mut legs, previous) = match existing {
            Some(call) => (call.legs, Some(call.installed)),
            None => (Vec::new(), None),
        };
        if let Some(previous) = previous {
            self.remove_installed(call_id, previous, false).await;
        }
        let sinks = PartySinks::of(
            legs.iter()
                .map(|leg| (leg.coverage, leg.party, leg.role, &leg.sink))
                .chain(std::iter::once((coverage, party, LegRole::Standard, &sink))),
        );
        let installed = match self.install_capture_taps(call_id, &sinks).await {
            Ok(installed) => installed,
            Err(reason) => {
                sink.close();
                drop(file);
                let _ = tokio::fs::remove_file(&paths.part).await;
                if !legs.is_empty() {
                    self.rebuild_taps(call_id, legs).await;
                }
                return Err(format!("capture: {reason}"));
            }
        };
        let (stop, stop_receiver) = tokio::sync::watch::channel(None);
        let writer = tokio::spawn(run_writer(WriterJob {
            file,
            part_path: paths.part.clone(),
            final_path: paths.finished,
            receiver,
            sink: sink.clone(),
            stop: stop_receiver,
            identity: CaptureIdentity {
                call_id: call_id.to_string(),
                from_tag: tag.to_string(),
                coverage,
                name: request.name.clone(),
            },
            events: self.event_sink(owner),
            totals: self.captures.totals.clone(),
        }));
        tracing::info!(
            target: "siphon_rtp::media",
            call_id,
            name = %request.name,
            path = %paths.part.display(),
            ?coverage,
            "pcap capture started"
        );
        legs.push(LegCapture {
            coverage,
            role: LegRole::Standard,
            party,
            request,
            sink,
            stop,
            writer,
            part_path: paths.part,
        });
        self.captures
            .sessions
            .insert(call_id.to_string(), CallCapture { legs, installed });
        Ok(())
    }

    /// A running capture follows the call onto a media actor that replaced the one it tapped.
    pub(super) async fn carry_capture_onto_replaced_actor(&self, call_id: &str) {
        if !self.captures.sessions.contains_key(call_id) {
            return;
        }
        self.changing_captures(self.reinstall_capture(call_id))
            .await;
    }

    /// Put a running capture's taps on the call's current media path, replacing what it put on the
    /// one before (a re-offer's answer rebuilds the pipeline and the bridge, and their taps with them).
    async fn reinstall_capture(&self, call_id: &str) {
        let Some((_, call)) = self.captures.sessions.remove(call_id) else {
            return;
        };
        self.remove_installed(call_id, call.installed, false).await;
        self.rebuild_taps(call_id, call.legs).await;
    }

    /// Install the taps of `legs` and register them as the call's captures. If the call's media
    /// path cannot carry them, the files are closed.
    async fn rebuild_taps(&self, call_id: &str, legs: Vec<LegCapture>) {
        let sinks = PartySinks::of_legs(&legs);
        match self.install_capture_taps(call_id, &sinks).await {
            Ok(installed) => {
                self.captures
                    .sessions
                    .insert(call_id.to_string(), CallCapture { legs, installed });
            }
            Err(reason) => {
                tracing::error!(
                    target: "siphon_rtp::media",
                    call_id,
                    reason,
                    "the capture could not follow the call onto its renegotiated media path; \
                     closing its files"
                );
                for leg in &legs {
                    leg.sink.close();
                }
                self.release_capture_holds(call_id).await;
                for leg in legs {
                    self.finish_writer(call_id, leg, CaptureEndReason::Stopped)
                        .await;
                }
            }
        }
    }

    /// Give the call back to the kernel relay if nothing else holds it in userspace.
    pub(super) async fn release_capture_holds(&self, call_id: &str) {
        self.drop_capture_holds(call_id, true, true).await;
    }

    /// End every capture of `call_id`, closing their files. Idempotent.
    pub(super) async fn end_capture(&self, call_id: &str, reason: CaptureEndReason) {
        self.captures.pending.remove(call_id);
        if !self.captures.sessions.contains_key(call_id) {
            return;
        }
        // Boxed: this sits inside the delete path's future, and the close below is large.
        Box::pin(self.changing_captures(self.finish_legs(call_id, |_| true, reason))).await;
    }

    /// End the captures of `call_id` that `select` picks: take their taps out of the media path (all
    /// of them with the last file, and the call goes back to the kernel relay), then wait for each
    /// file to close. Holds `captures.change`.
    async fn finish_legs(
        &self,
        call_id: &str,
        select: impl Fn(&LegCapture) -> bool,
        reason: CaptureEndReason,
    ) {
        let Some((_, call)) = self.captures.sessions.remove(call_id) else {
            return;
        };
        let CallCapture { legs, installed } = call;
        let (done, kept): (Vec<_>, Vec<_>) = legs.into_iter().partition(|leg| select(leg));
        if done.is_empty() {
            self.captures.sessions.insert(
                call_id.to_string(),
                CallCapture {
                    legs: kept,
                    installed,
                },
            );
            return;
        }
        // Nothing more is queued once the taps are gone, and whatever is already queued is written.
        for leg in &done {
            leg.sink.close();
        }
        if kept.is_empty() {
            self.remove_installed(call_id, installed, true).await;
        } else {
            self.remove_installed(call_id, installed, false).await;
            self.rebuild_taps(call_id, kept).await;
        }
        for leg in done {
            self.finish_writer(call_id, leg, reason).await;
        }
    }

    /// Tell a capture's writer to finish and wait for its file to close.
    async fn finish_writer(&self, call_id: &str, leg: LegCapture, reason: CaptureEndReason) {
        let LegCapture { stop, writer, .. } = leg;
        let _ = stop.send(Some(reason));
        match tokio::time::timeout(WRITER_CLOSE_TIMEOUT, writer).await {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                tracing::error!(target: "siphon_rtp::media", call_id, %error, "pcap writer task failed");
            }
            Err(_) => {
                tracing::warn!(target: "siphon_rtp::media", call_id, "pcap writer is slow to close its file; it finishes on its own");
            }
        }
    }

    /// Take a capture's taps out of the media path, and, with `release_holds`, let the call go back
    /// to the kernel relay if nothing else holds it in userspace.
    async fn remove_installed(&self, call_id: &str, installed: Installed, release_holds: bool) {
        let Installed {
            rtcp,
            bridge,
            text,
            audio_held,
        } = installed;
        // A joined call's taps sit on the host's relay beside the other call's: only its own go.
        if !self.restamp_joined_capture(call_id) {
            self.media.control(call_id, MediaControl::StopCapture);
        }
        self.text.control(call_id, TextControl::StopCapture);
        if !rtcp.is_empty() {
            // The kernel relays the RTCP again before the actor stops being sent it.
            for (endpoint, action) in &rtcp {
                if let Err(error) = self.datapath.install_flow(*endpoint, *action) {
                    tracing::warn!(
                        target: "siphon_rtp::media",
                        call_id,
                        %error,
                        "could not hand RTCP back to the kernel relay"
                    );
                }
            }
            let endpoints: Vec<EndpointId> = rtcp.iter().map(|(endpoint, _)| *endpoint).collect();
            self.media.unroute_companion_rtcp(call_id, &endpoints);
        }
        for (endpoint, task) in bridge {
            self.remove_bridge_tap(endpoint);
            task.abort();
        }
        if release_holds {
            self.drop_capture_holds(call_id, audio_held, text).await;
        }
    }

    /// Put the capture's taps wherever `call_id`'s plaintext lives now.
    async fn install_capture_taps(
        &self,
        call_id: &str,
        sinks: &PartySinks,
    ) -> Result<Installed, String> {
        let Some(facts) = self.owned_call_internal(call_id, CallFacts::of) else {
            return Err("the call no longer exists".to_string());
        };
        // A joined call's leg is a party of the host's relay, which carries both calls' captures.
        if let Some((host_id, lender_id)) = self.joins.pair_of(call_id) {
            return self
                .tap_joined_relay(call_id, &host_id, &lender_id, sinks)
                .await;
        }
        match facts.pipeline {
            PipelineKind::DataOnly => Err(
                "a data-only call carries no media to capture (it has data channels only)"
                    .to_string(),
            ),
            PipelineKind::Seated => Err(
                "the call's leg is seated in a conference room, whose actor owns its media"
                    .to_string(),
            ),
            PipelineKind::Ws => {
                Err("a WebSocket-bridged call has no two-party media to capture".to_string())
            }
            pipeline if pipeline.is_crypto_bridge() => self.tap_crypto_bridge(sinks, &facts),
            _ => self.tap_media_actor(call_id, sinks, &facts).await,
        }
    }

    /// A call carried by a media actor: the taps go on its directions, decrypted ingress.
    async fn tap_media_actor(
        &self,
        call_id: &str,
        sinks: &PartySinks,
        facts: &CallFacts,
    ) -> Result<Installed, String> {
        self.hold_in_userspace(call_id, PromotionReason::Capture, PromoteMode::RelayOnly)
            .await?;
        let mut installed = Installed {
            audio_held: true,
            ..Installed::default()
        };
        let plan = companion_rtcp(facts);
        let (leg_a, leg_b) = audio_taps(sinks, facts);
        let capture = ActorCapture {
            leg_a,
            leg_b,
            companion_relays: plan.relays,
            companion_parties: plan.parties,
            endpoint_locals: endpoint_locals(facts),
        };
        if let Err(error) = self
            .media
            .control_confirmed(call_id, vec![MediaControl::StartCapture(Box::new(capture))])
            .await
        {
            self.remove_installed(call_id, installed, true).await;
            return Err(format!("media actor unavailable: {error}"));
        }
        if !plan.redirect.is_empty() {
            let endpoints: Vec<EndpointId> = plan
                .redirect
                .iter()
                .map(|(endpoint, _)| *endpoint)
                .collect();
            // The relays are in the actor before anything is routed to it.
            self.media.route_companion_rtcp(call_id, &endpoints);
            installed.rtcp = plan.redirect;
            for (endpoint, _) in &installed.rtcp {
                if let Err(error) = self.datapath.install_flow(*endpoint, FlowAction::Redirect) {
                    self.remove_installed(call_id, installed, true).await;
                    return Err(format!("could not take RTCP to userspace: {error}"));
                }
            }
        }
        // The RFC 4103 text stream rides its own actor: capture it into the same file. Best effort,
        // as a recording's text is: a text stream that cannot be promoted stays on the kernel relay
        // and the capture says so rather than failing a call it can capture the voice of.
        if let Some((text_a, text_b)) = facts.text_locals {
            match self
                .hold_text_in_userspace(call_id, PromotionReason::Capture)
                .await
            {
                Ok(()) => {
                    let taps = (
                        sinks
                            .a
                            .as_ref()
                            .map(|sink| CaptureTap::text(sink.clone(), text_a)),
                        sinks
                            .b
                            .as_ref()
                            .map(|sink| CaptureTap::text(sink.clone(), text_b)),
                    );
                    if self
                        .text
                        .control(call_id, TextControl::StartCapture { taps })
                    {
                        installed.text = true;
                    } else {
                        // Under `captures.change` (the caller holds it): the demotion is deferred.
                        self.drop_capture_holds(call_id, false, true).await;
                        tracing::warn!(target: "siphon_rtp::text", call_id, "text actor unavailable; the capture holds no text");
                    }
                }
                Err(reason) => {
                    tracing::warn!(target: "siphon_rtp::text", call_id, reason, "the text stream could not be promoted; the capture holds no text");
                }
            }
        }
        Ok(installed)
    }

    /// A call carried by a crypto bridge: the bridge feeds the capture from each flow of the call
    /// (RTP, and the separate RTCP port when there is one), each drained by a task that frames the
    /// copies into the files. The bridge stamps every copy with the address it came from or really
    /// went to, so a NATed peer's latched address is what the file says.
    fn tap_crypto_bridge(
        &self,
        sinks: &PartySinks,
        facts: &CallFacts,
    ) -> Result<Installed, String> {
        let Some(far_endpoint) = facts.far_endpoint else {
            return Err("the call has no answered second leg to capture".to_string());
        };
        let locals = endpoint_locals(facts);
        // Each flow carries what one party sends: that party's file's ingress, and, toward the
        // other party, the other file's egress (the same media, sent on to it).
        let flows = [
            (
                facts.near_endpoint,
                true,
                &sinks.a,
                facts.a_telephone_event,
                &sinks.b,
                facts.b_telephone_event,
            ),
            (
                far_endpoint,
                true,
                &sinks.b,
                facts.b_telephone_event,
                &sinks.a,
                facts.a_telephone_event,
            ),
            (
                facts.near_rtcp.map_or(facts.near_endpoint, |rtcp| rtcp.id),
                false,
                &sinks.a,
                None,
                &sinks.b,
                None,
            ),
            (
                facts.far_rtcp.map_or(far_endpoint, |rtcp| rtcp.id),
                false,
                &sinks.b,
                None,
                &sinks.a,
                None,
            ),
        ];
        let mut installed = Installed::default();
        for (endpoint, required, from_sink, from_event, to_sink, to_event) in flows {
            // A muxed call has no flow of its own for RTCP: it rides the RTP flow.
            if installed.bridge.iter().any(|(taken, _)| *taken == endpoint) {
                continue;
            }
            let (sender, receiver) = flume::bounded(self.captures_bridge_depth());
            if !self.bridge.set_capture(endpoint, Some(sender)) {
                if !required {
                    continue;
                }
                for (endpoint, task) in installed.bridge.drain(..) {
                    self.remove_bridge_tap(endpoint);
                    task.abort();
                }
                return Err("the call's crypto bridge is no longer installed".to_string());
            }
            let relay = BridgeRelay {
                ingress: from_sink.clone(),
                ingress_event: from_event,
                egress: to_sink.clone(),
                egress_event: to_event,
                locals: locals.clone(),
            };
            let task = tokio::spawn(forward_bridge_copies(receiver, relay));
            installed.bridge.push((endpoint, task));
        }
        Ok(installed)
    }

    fn remove_bridge_tap(&self, endpoint: EndpointId) {
        self.bridge.set_capture(endpoint, None);
    }

    fn captures_bridge_depth(&self) -> usize {
        self.captures
            .spool
            .as_ref()
            .map_or(1, |spool| spool.buffer_packets.max(1))
    }

    /// End every capture whose writer stopped on its own (a failed write): the writer has already
    /// closed the file and reported `pcap_finalized`, so what is left is the call's side, which is
    /// the capture's taps and its hold on the relay. Called from the daemon's once-a-second loop.
    pub async fn reap_failed_captures(&self) {
        let failed: Vec<String> = self
            .captures
            .sessions
            .iter()
            .filter(|call| call.legs.iter().any(|leg| leg.writer.is_finished()))
            .map(|call| call.key().clone())
            .collect();
        for call_id in failed {
            self.changing_captures(self.finish_legs(
                &call_id,
                |leg| leg.writer.is_finished(),
                CaptureEndReason::WriteError,
            ))
            .await;
        }
    }

    /// Run the spool's retention sweep if one is due. Called from the daemon's once-a-second loop.
    pub fn sweep_pcap_spool(&self) {
        let Some(spool) = self.captures.spool.clone() else {
            return;
        };
        let now = SystemTime::now();
        if !self.captures.pacer.claim(now, spool.sweep_interval) {
            return;
        }
        let live: HashSet<PathBuf> = self
            .captures
            .sessions
            .iter()
            .flat_map(|call| {
                call.legs
                    .iter()
                    .map(|leg| leg.part_path.clone())
                    .collect::<Vec<_>>()
            })
            .collect();
        let pacer = self.captures.pacer.clone();
        // Blocking filesystem work: never on a runtime worker.
        tokio::task::spawn_blocking(move || {
            match pcap_spool::sweep_spool(&spool, now, &live) {
                Ok(report) => {
                    if report.removed_by_age + report.removed_by_size > 0 {
                        tracing::info!(
                            target: "siphon_rtp::media",
                            removed_by_age = report.removed_by_age,
                            removed_by_size = report.removed_by_size,
                            folders_removed = report.folders_removed,
                            bytes_kept = report.bytes_kept,
                            "pcap spool retention sweep"
                        );
                    }
                }
                Err(error) => {
                    tracing::warn!(target: "siphon_rtp::media", %error, "pcap spool retention sweep failed");
                }
            }
            pacer.finish();
        });
    }
}

/// What the task draining a crypto-bridge flow's copies needs to write both hops.
struct BridgeRelay {
    /// The sending party's file: the copy as it arrived.
    ingress: Option<Arc<CaptureSink>>,
    ingress_event: Option<u8>,
    /// The receiving party's file: the same media as it is sent on.
    egress: Option<Arc<CaptureSink>>,
    egress_event: Option<u8>,
    /// The engine address of every endpoint of the call.
    locals: Vec<(EndpointId, std::net::SocketAddr)>,
}

/// Frame the copies a crypto bridge hands over, until the bridge or the capture ends.
async fn forward_bridge_copies(receiver: flume::Receiver<BridgedCopy>, relay: BridgeRelay) {
    while let Ok(copy) = receiver.recv_async().await {
        let Some(local) = relay
            .locals
            .iter()
            .find(|(endpoint, _)| *endpoint == copy.endpoint)
            .map(|(_, local)| *local)
        else {
            continue;
        };
        let (sink, event) = match copy.hop {
            BridgeHop::Ingress => (&relay.ingress, relay.ingress_event),
            BridgeHop::Egress => (&relay.egress, relay.egress_event),
        };
        let Some(sink) = sink else {
            continue;
        };
        let tap = CaptureTap::audio(sink.clone(), local);
        if tap.is_closed() {
            break;
        }
        match copy.hop {
            BridgeHop::Ingress => {
                tap.offer_between(copy.peer, local, copy.wall_micros, &copy.data, event);
            }
            BridgeHop::Egress => {
                tap.offer_between(local, copy.peer, copy.wall_micros, &copy.data, event);
            }
        }
    }
}

/// What a call looks like to a capture, read off the call record in one pass.
struct CallFacts {
    pipeline: PipelineKind,
    a_local: std::net::SocketAddr,
    b_local: std::net::SocketAddr,
    near_endpoint: EndpointId,
    far_endpoint: Option<EndpointId>,
    a_telephone_event: Option<u8>,
    b_telephone_event: Option<u8>,
    near_rtcp: Option<Endpoint>,
    far_rtcp: Option<Endpoint>,
    text_locals: Option<(std::net::SocketAddr, std::net::SocketAddr)>,
    relay_flows: Vec<(EndpointId, FlowAction)>,
}

impl CallFacts {
    fn of(call: &super::Call) -> Self {
        let caller = call.caller_leg();
        let far = call.far.as_ref();
        // A text stream is relayed between two legs; secure text runs in the text actor from the start.
        let text_locals = (!call.text_relay_flows.is_empty() || call.text_secure)
            .then(|| {
                call.near
                    .text
                    .zip(far.and_then(|far| far.text))
                    .map(|(near, far)| (near.local_addr, far.local_addr))
            })
            .flatten();
        Self {
            pipeline: call.pipeline,
            a_local: call.near.rtp.local_addr,
            b_local: far.map_or(caller.rtp.local_addr, |far| far.rtp.local_addr),
            near_endpoint: call.near.rtp.id,
            far_endpoint: far.map(|far| far.rtp.id),
            a_telephone_event: call.near_telephone_event.map(|event| event.payload_type),
            b_telephone_event: call.far_telephone_event,
            near_rtcp: call.near.rtcp,
            far_rtcp: far.and_then(|far| far.rtcp),
            text_locals,
            relay_flows: call.relay_flows.clone(),
        }
    }
}

/// How RTCP on a port of its own reaches the capture.
struct CompanionRtcpPlan {
    /// Relays the actor needs to forward the RTCP once the kernel stops doing it.
    relays: Vec<RtcpRelay>,
    /// The party each RTCP endpoint's ingress belongs to, for these relays and any the actor has.
    parties: Vec<(EndpointId, Party)>,
    /// The endpoints to take from the kernel relay, with the rule that carried each.
    redirect: Vec<(EndpointId, FlowAction)>,
}

/// Plan the capture of a call's RTCP that rides ports of its own (RFC 3550 §11: RTP port plus one).
///
/// A plain relay's RTCP rules sit in `relay_flows` after the two RTP ones, and the kernel forwards
/// them without the engine seeing a byte. A capture takes them to the actor, which gates them to the
/// signalled source exactly as the kernel rule did and forwards them to the peer's RTCP address.
/// Skipped, and the RTCP left to the kernel, when a rule has no destination yet (a latch the kernel
/// owns) or already hands its RTCP to userspace for another feature. A call with muxed RTCP has no
/// such rules: its RTCP is on the RTP endpoints and is captured there.
fn companion_rtcp(facts: &CallFacts) -> CompanionRtcpPlan {
    let mut plan = CompanionRtcpPlan {
        relays: Vec::new(),
        parties: Vec::new(),
        redirect: Vec::new(),
    };
    let (Some(near), Some(far)) = (facts.near_rtcp, facts.far_rtcp) else {
        return plan;
    };
    plan.parties.push((near.id, Party::A));
    plan.parties.push((far.id, Party::B));
    let rule_of = |endpoint: EndpointId| -> Option<ForwardRule> {
        facts
            .relay_flows
            .iter()
            .find_map(|(flow_endpoint, action)| match action {
                FlowAction::Forward(rule) if *flow_endpoint == endpoint => Some(*rule),
                _ => None,
            })
    };
    let (Some(near_rule), Some(far_rule)) = (rule_of(near.id), rule_of(far.id)) else {
        return plan;
    };
    let (Some(near_destination), Some(far_destination)) = (near_rule.out_dst, far_rule.out_dst)
    else {
        return plan;
    };
    if near_rule.rtcp_to_userspace || far_rule.rtcp_to_userspace {
        return plan;
    }
    plan.relays.push(
        RtcpRelay::new(
            near.id,
            near_rule.accepted_source,
            near_rule.out_endpoint,
            near_destination,
        )
        .for_capture(),
    );
    plan.relays.push(
        RtcpRelay::new(
            far.id,
            far_rule.accepted_source,
            far_rule.out_endpoint,
            far_destination,
        )
        .for_capture(),
    );
    plan.redirect
        .push((near.id, FlowAction::Forward(near_rule)));
    plan.redirect.push((far.id, FlowAction::Forward(far_rule)));
    plan
}

/// The audio taps of a call's two parties, each stamped with the engine address its party reaches.
///
/// A call a join collapsed to one leg has a second tap only for the file of the leg that was kept: the
/// engine's own packets toward that leg (a single-leg actor sends them as its second party) go in the
/// kept file, never in the file of the leg that was released.
fn audio_taps(sinks: &PartySinks, facts: &CallFacts) -> (Option<CaptureTap>, Option<CaptureTap>) {
    let second = sinks
        .b
        .as_ref()
        .or_else(|| sinks.kept.as_ref().filter(|_| facts.far_endpoint.is_none()));
    (
        sinks
            .a
            .as_ref()
            .map(|sink| CaptureTap::audio(sink.clone(), facts.a_local)),
        second.map(|sink| CaptureTap::audio(sink.clone(), facts.b_local)),
    )
}

/// The engine-local address of each endpoint of the call, for stamping what the actor sends.
fn endpoint_locals(facts: &CallFacts) -> Vec<(EndpointId, std::net::SocketAddr)> {
    let mut locals = vec![(facts.near_endpoint, facts.a_local)];
    if let Some(far) = facts.far_endpoint {
        locals.push((far, facts.b_local));
    }
    for rtcp in [facts.near_rtcp, facts.far_rtcp].into_iter().flatten() {
        locals.push((rtcp.id, rtcp.local_addr));
    }
    locals
}

/// Whether the call has something to tap: answered, answered by the engine itself, or a two-party
/// call a join collapsed to its kept leg while it is still joined (it keeps no far codec nor local
/// answer, but the leg's media runs on the join's relay). After the unjoin the call's own actor gives
/// it a far codec again; a host whose restore failed is left on `Passthrough` with none, its media
/// path stopped, so it is not ready.
fn media_path_ready(call: &super::Call) -> bool {
    call.far_codec.is_some()
        || call.is_single_leg_answer()
        || (call.collapsed_kept_is_caller.is_some() && call.pipeline == PipelineKind::Joined)
}
