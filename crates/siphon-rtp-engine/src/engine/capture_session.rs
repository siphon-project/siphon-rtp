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

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use bytes::Bytes;
use siphon_rtp_datapath::{Datapath, Endpoint, EndpointId, FlowAction, ForwardRule};
use siphon_rtp_proto::{
    CaptureEndReason, CapturePayload, CaptureRequest, CaptureStart, CaptureStop, CmdResult,
    Command, ProfileFlags,
};

use super::{
    error_result, ok_empty, unknown_call, ClientId, Engine, PipelineKind, PromoteMode,
    PromotionReason,
};
use crate::media_pipeline::{ActorCapture, MediaControl, RtcpRelay};
use crate::pcap_spool::writer::{run_writer, CaptureIdentity, WriterJob, WriterOutcome};
use crate::pcap_spool::{self, CaptureSink, CaptureTap, PcapTotals, SpoolConfig};
use crate::text_pipeline::TextControl;

/// How long a stop waits for the writer to close and rename the file before reporting without it.
const WRITER_CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// A capture asked for on an offer or answer, waiting for the call's media path.
struct PendingCapture {
    owner: ClientId,
    from_tag: String,
    request: CaptureRequest,
}

/// One live capture.
struct CaptureSession {
    request: CaptureRequest,
    sink: Arc<CaptureSink>,
    stop: tokio::sync::watch::Sender<Option<CaptureEndReason>>,
    writer: tokio::task::JoinHandle<WriterOutcome>,
    part_path: PathBuf,
    installed: Installed,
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

/// The node's capture state, a field of the engine.
pub(super) struct Captures {
    spool: Option<Arc<SpoolConfig>>,
    pub(super) totals: Arc<PcapTotals>,
    sessions: dashmap::DashMap<String, CaptureSession>,
    pending: dashmap::DashMap<String, PendingCapture>,
    pacer: Arc<pcap_spool::SweepPacer>,
    /// Serialises starting, carrying and ending captures, so a carry never races a stop.
    change: tokio::sync::Mutex<()>,
}

impl Default for Captures {
    fn default() -> Self {
        Self {
            spool: None,
            totals: Arc::default(),
            sessions: dashmap::DashMap::new(),
            pending: dashmap::DashMap::new(),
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
        | Command::Answer {
            call_id,
            from_tag,
            profile,
            ..
        }
        | Command::Reoffer {
            call_id,
            from_tag,
            profile,
            ..
        } => (call_id, from_tag, profile),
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
            active: self.captures.sessions.len() as u64,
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
    /// path to tap. The latest request for a call replaces an earlier one.
    pub(super) fn note_capture_flag(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        request: CaptureRequest,
    ) {
        if self.captures.sessions.contains_key(call_id) {
            // Already capturing: the running capture is the call's, and it is carried by every answer.
            return;
        }
        self.captures.pending.insert(
            call_id.to_string(),
            PendingCapture {
                owner: client,
                from_tag: from_tag.to_string(),
                request,
            },
        );
    }

    /// Forget a flagged capture whose verb was refused, when no call came of it.
    pub(super) fn forget_capture_flag(&self, call_id: &str) {
        if !self.calls.contains_key(call_id) {
            self.captures.pending.remove(call_id);
        }
    }

    /// [`Command::StartCapture`](siphon_rtp_proto::Command::StartCapture): capture a live call.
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
        let _changing = self.captures.change.lock().await;
        if let Some(running) = self.captures.sessions.get(&call_id) {
            // Starting what is already running is not an error; naming it something else is.
            return if running.request.name == capture.name {
                ok_empty()
            } else {
                error_result(
                    "start_capture",
                    &format!(
                        "the call is already being captured as {}",
                        running.request.name
                    ),
                )
            };
        }
        if !ready {
            return error_result(
                "start_capture",
                &"the call has no media path to capture yet (it is not answered)",
            );
        }
        match self
            .begin_capture(client, &call_id, &from_tag, capture)
            .await
        {
            Ok(()) => ok_empty(),
            Err(reason) => error_result("start_capture", &reason),
        }
    }

    /// [`Command::StopCapture`](siphon_rtp_proto::Command::StopCapture): end a call's capture and
    /// close its file. Idempotent: a call with no capture is not an error.
    pub(super) async fn stop_capture_command(
        &self,
        client: ClientId,
        stop: CaptureStop,
    ) -> CmdResult {
        if self.owned_call(client, &stop.call_id, |_| ()).is_none() {
            return unknown_call(&stop.call_id);
        }
        self.captures.pending.remove(&stop.call_id);
        self.end_capture(&stop.call_id, CaptureEndReason::Stopped)
            .await;
        ok_empty()
    }

    /// Start a capture the call's profile asked for, now that its media path exists; and carry a
    /// running one onto the pipeline an answer has just (re)installed. Called wherever the
    /// interception taps are carried, so every answer path reaches it.
    pub(super) async fn carry_capture_across_answer(&self, call_id: &str) {
        let running = self.captures.sessions.contains_key(call_id);
        if !running && !self.captures.pending.contains_key(call_id) {
            return;
        }
        let _changing = self.captures.change.lock().await;
        if self.captures.sessions.contains_key(call_id) {
            self.reinstall_capture(call_id).await;
            return;
        }
        let ready = self
            .owned_call_internal(call_id, media_path_ready)
            .unwrap_or(false);
        if !ready {
            return;
        }
        let Some((_, pending)) = self.captures.pending.remove(call_id) else {
            return;
        };
        if let Err(reason) = self
            .begin_capture(pending.owner, call_id, &pending.from_tag, pending.request)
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

    /// Open the file, install the taps, and only then start the writer. Holds `captures.change`.
    async fn begin_capture(
        &self,
        owner: ClientId,
        call_id: &str,
        from_tag: &str,
        request: CaptureRequest,
    ) -> Result<(), String> {
        let spool = self.spool_for_capture()?;
        self.check_capture_request(Some(&request))?;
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
        let installed = match self.install_capture_taps(call_id, &sink).await {
            Ok(installed) => installed,
            Err(reason) => {
                sink.close();
                drop(file);
                let _ = tokio::fs::remove_file(&paths.part).await;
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
                from_tag: from_tag.to_string(),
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
            "pcap capture started"
        );
        self.captures.sessions.insert(
            call_id.to_string(),
            CaptureSession {
                request,
                sink,
                stop,
                writer,
                part_path: paths.part,
                installed,
            },
        );
        Ok(())
    }

    /// Put a running capture's taps on the call's current media path, replacing what it put on the
    /// one before (a re-offer's answer rebuilds the pipeline and the bridge, and their taps with them).
    async fn reinstall_capture(&self, call_id: &str) {
        let Some((sink, previous)) = self
            .captures
            .sessions
            .get_mut(call_id)
            .map(|mut session| (session.sink.clone(), std::mem::take(&mut session.installed)))
        else {
            return;
        };
        self.remove_installed(call_id, previous, false).await;
        match self.install_capture_taps(call_id, &sink).await {
            Ok(installed) => {
                if let Some(mut session) = self.captures.sessions.get_mut(call_id) {
                    session.installed = installed;
                }
            }
            Err(reason) => {
                tracing::error!(
                    target: "siphon_rtp::media",
                    call_id,
                    reason,
                    "the capture could not follow the call onto its renegotiated media path; \
                     closing its file"
                );
                self.finish_session(call_id, CaptureEndReason::Stopped)
                    .await;
            }
        }
    }

    /// End `call_id`'s capture, if any, and close its file. Idempotent.
    pub(super) async fn end_capture(&self, call_id: &str, reason: CaptureEndReason) {
        self.captures.pending.remove(call_id);
        if !self.captures.sessions.contains_key(call_id) {
            return;
        }
        // Boxed: this sits inside the delete path's future, and the close below is large.
        Box::pin(async {
            let _changing = self.captures.change.lock().await;
            self.finish_session(call_id, reason).await;
        })
        .await;
    }

    /// Take a session out of the registry and the media path and wait for its file to close.
    async fn finish_session(&self, call_id: &str, reason: CaptureEndReason) {
        let Some((_, session)) = self.captures.sessions.remove(call_id) else {
            return;
        };
        let CaptureSession {
            sink,
            stop,
            writer,
            installed,
            ..
        } = session;
        // Nothing more is queued once the taps are gone, and whatever is already queued is written.
        sink.close();
        self.remove_installed(call_id, installed, true).await;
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
        self.media.control(call_id, MediaControl::StopCapture);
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
            self.bridge.remove_plain_tap(endpoint, CAPTURE_TAP_TAG);
            task.abort();
        }
        if release_holds {
            if audio_held {
                self.release_userspace_hold(call_id, PromotionReason::Capture)
                    .await;
            }
            if text {
                self.release_text_hold(call_id, PromotionReason::Capture)
                    .await;
            }
        }
    }

    /// Put the capture's taps wherever `call_id`'s plaintext lives now.
    async fn install_capture_taps(
        &self,
        call_id: &str,
        sink: &Arc<CaptureSink>,
    ) -> Result<Installed, String> {
        let Some(facts) = self.owned_call_internal(call_id, CallFacts::of) else {
            return Err("the call no longer exists".to_string());
        };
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
            pipeline if pipeline.is_crypto_bridge() => self.tap_crypto_bridge(sink, &facts),
            _ => self.tap_media_actor(call_id, sink, &facts).await,
        }
    }

    /// A call carried by a media actor: the taps go on its directions, decrypted ingress.
    async fn tap_media_actor(
        &self,
        call_id: &str,
        sink: &Arc<CaptureSink>,
        facts: &CallFacts,
    ) -> Result<Installed, String> {
        self.hold_in_userspace(call_id, PromotionReason::Capture, PromoteMode::RelayOnly)
            .await?;
        let mut installed = Installed {
            audio_held: true,
            ..Installed::default()
        };
        let plan = companion_rtcp(sink, facts);
        let capture = ActorCapture {
            leg_a: CaptureTap::audio(sink.clone(), facts.a_local),
            leg_b: CaptureTap::audio(sink.clone(), facts.b_local),
            companion_relays: plan.relays,
            companion_taps: plan.taps,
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
                        CaptureTap::text(sink.clone(), text_a),
                        CaptureTap::text(sink.clone(), text_b),
                    );
                    if self
                        .text
                        .control(call_id, TextControl::StartCapture { taps })
                    {
                        installed.text = true;
                    } else {
                        self.release_text_hold(call_id, PromotionReason::Capture)
                            .await;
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

    /// A call carried by a crypto bridge: the bridge's plaintext tap on each party's endpoint, each
    /// drained by a task that frames the copy into the capture. RTP only: the bridge offers no
    /// plaintext RTCP tap.
    fn tap_crypto_bridge(
        &self,
        sink: &Arc<CaptureSink>,
        facts: &CallFacts,
    ) -> Result<Installed, String> {
        let Some(far_endpoint) = facts.far_endpoint else {
            return Err("the call has no answered second leg to capture".to_string());
        };
        let parties = [
            (
                facts.near_endpoint,
                facts.a_local,
                facts.a_remote,
                facts.a_telephone_event,
            ),
            (
                far_endpoint,
                facts.b_local,
                facts.b_remote,
                facts.b_telephone_event,
            ),
        ];
        let mut installed = Installed::default();
        for (endpoint, local, remote, telephone_event) in parties {
            let (sender, receiver) = flume::bounded::<Bytes>(self.captures_bridge_depth());
            if !self.bridge.add_plain_tap(endpoint, CAPTURE_TAP_TAG, sender) {
                for (endpoint, task) in installed.bridge.drain(..) {
                    self.bridge.remove_plain_tap(endpoint, CAPTURE_TAP_TAG);
                    task.abort();
                }
                return Err("the call's crypto bridge is no longer installed".to_string());
            }
            let tap = CaptureTap::audio(sink.clone(), local);
            let task = tokio::spawn(forward_bridge_copies(
                receiver,
                tap,
                remote.unwrap_or(local),
                telephone_event,
            ));
            installed.bridge.push((endpoint, task));
        }
        Ok(installed)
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
        let finished: Vec<String> = self
            .captures
            .sessions
            .iter()
            .filter(|session| session.writer.is_finished())
            .map(|session| session.key().clone())
            .collect();
        for call_id in finished {
            let _changing = self.captures.change.lock().await;
            self.finish_session(&call_id, CaptureEndReason::WriteError)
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
            .map(|session| session.part_path.clone())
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

/// Frame the plaintext copies a crypto bridge hands over, until the bridge or the capture ends.
async fn forward_bridge_copies(
    receiver: flume::Receiver<Bytes>,
    tap: CaptureTap,
    source: std::net::SocketAddr,
    telephone_event: Option<u8>,
) {
    while let Ok(copy) = receiver.recv_async().await {
        if tap.is_closed() {
            break;
        }
        tap.offer_now(source, &copy, telephone_event);
    }
}

/// What a call looks like to a capture, read off the call record in one pass.
struct CallFacts {
    pipeline: PipelineKind,
    a_local: std::net::SocketAddr,
    b_local: std::net::SocketAddr,
    a_remote: Option<std::net::SocketAddr>,
    b_remote: Option<std::net::SocketAddr>,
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
            a_remote: call.near.remote_rtp,
            b_remote: far.and_then(|far| far.remote_rtp),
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
    /// Capture taps by RTCP endpoint, for these relays and for any the actor already has.
    taps: Vec<(EndpointId, CaptureTap)>,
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
fn companion_rtcp(sink: &Arc<CaptureSink>, facts: &CallFacts) -> CompanionRtcpPlan {
    let mut plan = CompanionRtcpPlan {
        relays: Vec::new(),
        taps: Vec::new(),
        redirect: Vec::new(),
    };
    let (Some(near), Some(far)) = (facts.near_rtcp, facts.far_rtcp) else {
        return plan;
    };
    plan.taps
        .push((near.id, CaptureTap::audio(sink.clone(), near.local_addr)));
    plan.taps
        .push((far.id, CaptureTap::audio(sink.clone(), far.local_addr)));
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

/// The tag a capture's plaintext tap carries on a crypto-bridge endpoint.
const CAPTURE_TAP_TAG: &str = "pcap-capture";

/// Whether the call has something to tap: answered, or answered by the engine itself.
fn media_path_ready(call: &super::Call) -> bool {
    call.far_codec.is_some() || call.is_single_leg_answer()
}
