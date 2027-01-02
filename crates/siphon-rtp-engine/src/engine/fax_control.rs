//! The fax verbs of a single-leg call: `fax_receive` and `fax_send` arm the engine as the call's
//! fax receiver or sender, the peer's switch to T.38 (an image-only re-offer, delivered as another `answer_local`) starts
//! the terminal ([`crate::fax_terminal`]) on a new image endpoint, and `fax_stop` or the call's end
//! stops it.
//!
//! Arming is a promise about the *next* offer, not a change to the media: the audio keeps flowing
//! until the peer re-offers, so a caller that never switches is still on its call. What arming does
//! change at once is everything else that would talk over the fax: prompts and recordings stop
//! (`PlayFinished` / `RecordingFinished` reason `fax`), and new ones are refused `fax-active`.
//! An armed sender calls with CNG (T.30 §4.2) on the audio until the switch, the tone a far
//! gateway listens for before it re-offers T.38; the engine plays it for itself, so no
//! `PlayFinished` is ever sent for it, and the playback verbs cannot reach it.

use std::path::PathBuf;
use std::sync::Arc;

use siphon_rtp_datapath::{AddressFamily, Datapath, Endpoint, FlowAction};
use siphon_rtp_fax::t30::{ReceiverConfig, TransmitterConfig};
use siphon_rtp_fax::terminal::{LinkConfig, ReceivingConfig, SendingConfig};
use siphon_rtp_fax::tiff::Document;
use siphon_rtp_media::tone::{ToneRepeat, ToneSegment, ToneSpec, ToneSpecError};
use siphon_rtp_proto::{
    CmdResult, Command, Event, FaxDirection, FaxFailReason, FaxStatus, FaxTransport, PlayEndReason,
    ProfileFlags, RecordingEndReason, FAX_MIN_RATE_BPS,
};
use tokio::sync::watch;

use crate::fax_terminal::{FaxProgress, FaxReceiveConfig, FaxSendConfig};
use crate::media_pipeline::MediaControl;
use crate::sdp::{self, t38, EngineMedia, ImageMediaInfo, ImageTransport, ParsedSdp};

use super::local_origin::LocalOrigin;
use super::negotiate::{apply_received_from, bridge_source_filter};
use super::{error_result, ok_empty, ok_sdp, ClientId, Engine, LegBind, PipelineKind};

/// The largest file `fax_send` reads. A fine A4 page coded MMR is tens of kilobytes, so this is
/// hundreds of pages; it bounds what the engine holds for the life of the fax.
const MAX_SEND_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// CNG, the calling tone of a fax terminal that places a call (T.30 §4.2, Figure 9): 1100 Hz,
/// on 0.5 s, off 3 s, repeated until the call switches or the fax ends.
fn calling_tone() -> Result<ToneSpec, ToneSpecError> {
    ToneSpec::new(
        &[ToneSegment::single(1100, 500), ToneSegment::silence(3000)],
        ToneRepeat::Forever,
    )
}

/// What the armed fax does with its document.
#[derive(Debug, Clone)]
pub(super) enum ArmedRole {
    /// Receive into `path`: `partial` is `<path>.partial`, created when the fax was armed; the
    /// pages are written there first.
    Receive { partial: PathBuf },
    /// Send the file at `path`, read and checked when the fax was armed.
    Send(SendDocument),
}

/// A document to send: the file's bytes and what the transmitter needs to know about them.
#[derive(Clone)]
pub(super) struct SendDocument {
    bytes: Arc<[u8]>,
    pages: u32,
    /// Any page is fine: the session asks for fine, and standard pages are sent with each line
    /// twice.
    fine: bool,
}

impl std::fmt::Debug for SendDocument {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SendDocument")
            .field("bytes", &self.bytes.len())
            .field("pages", &self.pages)
            .field("fine", &self.fine)
            .finish()
    }
}

impl ArmedRole {
    fn direction(&self) -> FaxDirection {
        match self {
            Self::Receive { .. } => FaxDirection::Receive,
            Self::Send(_) => FaxDirection::Send,
        }
    }

    /// Undo what arming left on disk: a reception's empty temporary file.
    async fn discard(&self) {
        if let Self::Receive { partial } = self {
            if let Err(error) = tokio::fs::remove_file(partial).await {
                tracing::debug!(target: "siphon_rtp::fax", %error, "no temporary fax file to remove");
            }
        }
    }
}

/// A call's armed fax: what `fax_receive` or `fax_send` asked for, and the running terminal once
/// the peer has switched to T.38.
#[derive(Debug, Clone)]
pub(super) struct FaxArm {
    pub(super) fax_id: String,
    /// The tag the verb named, for every event.
    pub(super) from_tag: String,
    /// The SIP `Call-ID` for every event: the verb's, else the call's own.
    pub(super) sip_call_id: Option<String>,
    pub(super) path: PathBuf,
    pub(super) role: ArmedRole,
    pub(super) local_station_id: Option<String>,
    pub(super) ecm: bool,
    pub(super) max_rate_bps: Option<u32>,
    /// The terminal's progress, once it runs.
    pub(super) progress: Option<watch::Receiver<FaxProgress>>,
    /// The peer's image address and the T.38 parameters the running session was answered with: a
    /// later re-offer is only a refresh if it changes neither.
    pub(super) session: Option<(std::net::SocketAddr, t38::T38Negotiation)>,
    /// A sender's CNG on the audio: the engine play id it runs under until the switch.
    pub(super) calling_tone: Option<u64>,
}

impl FaxArm {
    /// The session has ended and its last event is out: the arm no longer holds the call.
    pub(super) fn finished(&self) -> bool {
        self.progress
            .as_ref()
            .is_some_and(|progress| progress.borrow().finished)
    }

    /// What `query` reports while the fax is armed or running.
    pub(super) fn status(&self) -> Option<FaxStatus> {
        if self.finished() {
            return None;
        }
        let pages = self
            .progress
            .as_ref()
            .map_or(0, |progress| progress.borrow().pages);
        Some(FaxStatus {
            fax_id: self.fax_id.clone(),
            direction: self.role.direction(),
            transport: self.progress.as_ref().map(|_| FaxTransport::T38),
            pages,
        })
    }
}

/// `<path>.partial`, beside the file so the final rename never crosses a filesystem.
fn partial_path(path: &std::path::Path) -> PathBuf {
    let mut partial = path.as_os_str().to_owned();
    partial.push(".partial");
    PathBuf::from(partial)
}

fn fax_refusal(verb: &str, token: &str, detail: &str) -> CmdResult {
    error_result(verb, &format!("fax-{token}: {detail}"))
}

/// The image stream a switched fax runs on, and its gate.
struct FaxStream {
    endpoint: siphon_rtp_datapath::EndpointId,
    accepted_source: siphon_rtp_datapath::SourceFilter,
    learns: bool,
    egress_dst: std::net::SocketAddr,
}

/// A settled switch to T.38, for [`Engine::engage_fax_session`].
pub(super) struct FaxSession<'a> {
    pub(super) verb: &'static str,
    pub(super) call_id: &'a str,
    pub(super) owner: ClientId,
    pub(super) arm: &'a FaxArm,
    pub(super) endpoint: Endpoint,
    /// The peer's image address, as its SDP signalled it.
    pub(super) remote: std::net::SocketAddr,
    pub(super) negotiation: t38::T38Negotiation,
    /// `received_from` and the source flags the gate is drawn with.
    pub(super) profile: &'a ProfileFlags,
    /// The leg does not latch (`asymmetric`).
    pub(super) asymmetric: bool,
}

/// The arguments of `fax_receive` and `fax_send`.
pub(super) struct FaxRequest {
    pub(super) path: String,
    pub(super) local_station_id: Option<String>,
    pub(super) ecm: Option<bool>,
    pub(super) max_rate_bps: Option<u32>,
    pub(super) sip_call_id: Option<String>,
}

impl FaxRequest {
    /// The checks both verbs share; the path when they pass.
    fn check(&self, verb: &str) -> Result<PathBuf, Box<CmdResult>> {
        if self
            .max_rate_bps
            .is_some_and(|rate| rate < FAX_MIN_RATE_BPS)
        {
            return Err(Box::new(fax_refusal(
                verb,
                "bad-rate",
                &format!("max_rate_bps is below the slowest T.30 rate, {FAX_MIN_RATE_BPS} bit/s"),
            )));
        }
        if let Some(Err(reason)) = self
            .sip_call_id
            .as_deref()
            .map(super::validate_sip_call_id_value)
        {
            return Err(Box::new(fax_refusal(verb, "bad-sip-call-id", &reason)));
        }
        let path = PathBuf::from(&self.path);
        if !path.is_absolute() {
            return Err(Box::new(fax_refusal(
                verb,
                "bad-path",
                "the path must be absolute",
            )));
        }
        Ok(path)
    }
}

/// A placeholder T.38 link for checking a terminal's configuration before any session exists.
const CHECK_LINK: LinkConfig = LinkConfig {
    version: 0,
    redundancy: 0,
    max_datagram: t38::ENGINE_MAX_DATAGRAM as usize,
};

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Arm the call as a fax receiver ([`Command::FaxReceive`]).
    pub(super) async fn fax_receive(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        request: FaxRequest,
    ) -> CmdResult {
        const VERB: &str = "fax_receive";
        let instance = match self.fax_armable(VERB, client, call_id) {
            Ok(instance) => instance,
            Err(refusal) => return *refusal,
        };
        let path = match request.check(VERB) {
            Ok(path) => path,
            Err(refusal) => return *refusal,
        };
        // Validate the station id the terminal will send (T.30 §5.3.6.2.4) now, not at the switch.
        let receiver = ReceiverConfig {
            local_ident: request.local_station_id.clone().unwrap_or_default(),
            ..ReceiverConfig::default()
        };
        if let Err(error) = siphon_rtp_fax::terminal::ReceivingTerminal::new(ReceivingConfig {
            link: CHECK_LINK,
            receiver,
        }) {
            return fax_refusal(VERB, "bad-station-id", &error.to_string());
        }
        // The file is created up front, as a recording's is: a bad path fails the verb, not the fax
        // minutes later.
        let partial = partial_path(&path);
        if let Err(error) = tokio::fs::File::create(&partial).await {
            return fax_refusal(
                VERB,
                "bad-path",
                &format!("create {}: {error}", partial.display()),
            );
        }
        self.commit_fax_arm(
            VERB,
            client,
            (call_id, from_tag, instance),
            request,
            path,
            ArmedRole::Receive { partial },
        )
        .await
    }

    /// Arm the call as a fax sender ([`Command::FaxSend`]): the file is read and checked here.
    pub(super) async fn fax_send(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        request: FaxRequest,
    ) -> CmdResult {
        const VERB: &str = "fax_send";
        let instance = match self.fax_armable(VERB, client, call_id) {
            Ok(instance) => instance,
            Err(refusal) => return *refusal,
        };
        let path = match request.check(VERB) {
            Ok(path) => path,
            Err(refusal) => return *refusal,
        };
        let document = match read_send_document(&path).await {
            Ok(document) => document,
            Err((token, detail)) => return fax_refusal(VERB, token, &detail),
        };
        // Validate the station id (T.30 §5.3.6.2.4) and the document's shape against the
        // transmitter now, not at the switch.
        if let Err(error) = siphon_rtp_fax::terminal::SendingTerminal::new(SendingConfig {
            link: CHECK_LINK,
            transmitter: transmitter_config(
                request.local_station_id.as_deref(),
                request.ecm.unwrap_or(true),
                &document,
                request.max_rate_bps,
            ),
        }) {
            return fax_refusal(VERB, "bad-station-id", &error.to_string());
        }
        self.commit_fax_arm(
            VERB,
            client,
            (call_id, from_tag, instance),
            request,
            path,
            ArmedRole::Send(document),
        )
        .await
    }

    /// The part of arming both verbs share, once the request has passed its checks: end what would
    /// talk over the fax and put the arm on the call, if it is still the call that was checked
    /// (`call.0`, `.1` and its creation `instance`, `.2`) and still unarmed.
    async fn commit_fax_arm(
        &self,
        verb: &'static str,
        client: ClientId,
        call: (&str, &str, u64),
        request: FaxRequest,
        path: PathBuf,
        role: ArmedRole,
    ) -> CmdResult {
        let (call_id, from_tag, instance) = call;
        // Checked again: the call may have changed while the file was read or created.
        match self.fax_armable(verb, client, call_id) {
            Ok(current) if current == instance => {}
            other => {
                role.discard().await;
                return other.err().map_or_else(
                    || fax_refusal(verb, "already-armed", "the call changed while it was armed"),
                    |refusal| *refusal,
                );
            }
        }
        let fax_number = self
            .next_fax_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let fax_id = format!("fax-{fax_number}");
        // Nothing may talk over the fax: prompts and recordings end, reason `fax`.
        self.cancel_pending_fetches_for_call(call_id, PlayEndReason::Fax);
        self.media
            .control(call_id, MediaControl::EndPlay(PlayEndReason::Fax));
        self.stop_wav_recordings_for_call(call_id, RecordingEndReason::Fax)
            .await;
        // The commit, under the call's entry with no await: the same creation of the call, and no
        // other arm that got in while the prompts and recordings were stopped.
        let Some(mut call) = self
            .calls
            .get_mut(call_id)
            .filter(|call| call.instance == instance)
        else {
            role.discard().await;
            return super::unknown_call(call_id);
        };
        // The stops above awaited: whatever made the call armable (a single leg on the engine's
        // own media pipeline, answered, unarmed) is checked again, here, where nothing can change it.
        if let Some(refusal) = arm_refusal(verb, &call) {
            drop(call);
            role.discard().await;
            return refusal;
        }
        let sip_call_id = request
            .sip_call_id
            .or_else(|| call.near_sip_call_id.clone());
        let direction = role.direction();
        // A sender calls with CNG until the far end switches (T.30 §4.2), under an engine play id
        // of this arm's own, so a stop for an earlier arm cannot end it.
        let calling = (direction == FaxDirection::Send).then(|| {
            (
                crate::media_pipeline::ENGINE_PLAY_IDS
                    + fax_number % crate::media_pipeline::ENGINE_PLAY_IDS,
                super::play::play_toward_a(from_tag, call.to_tag.as_deref(), None),
            )
        });
        call.fax = Some(FaxArm {
            fax_id: fax_id.clone(),
            from_tag: from_tag.to_string(),
            sip_call_id,
            path,
            role,
            local_station_id: request.local_station_id,
            ecm: request.ecm.unwrap_or(true),
            max_rate_bps: request.max_rate_bps,
            progress: None,
            session: None,
            calling_tone: calling.map(|(play_id, _)| play_id),
        });
        drop(call);
        tracing::info!(target: "siphon_rtp::fax", %call_id, %fax_id, ?direction, "fax armed");
        if let Some((play_id, toward_a)) = calling {
            self.start_calling_tone(call_id, &fax_id, play_id, toward_a)
                .await;
        }
        let mut result = ok_empty();
        if let CmdResult::Ok { fax_id: slot, .. } = &mut result {
            *slot = Some(fax_id);
        }
        result
    }

    /// Start an armed sender's CNG on the audio, then make sure it does not outlive the arm: a
    /// `fax_stop`, a switch or the call's end may have come first, and its stop may have reached
    /// the pipeline before this start did, so the arm is read again after the start and the tone
    /// stopped if the arm is gone or already switched.
    async fn start_calling_tone(&self, call_id: &str, fax_id: &str, play_id: u64, toward_a: bool) {
        let started = match calling_tone() {
            Ok(tone) => {
                self.start_engine_tone(call_id, toward_a, play_id, tone)
                    .await
            }
            Err(error) => {
                tracing::error!(target: "siphon_rtp::fax", %call_id, %error, "the CNG cadence does not build");
                false
            }
        };
        if !started {
            tracing::warn!(target: "siphon_rtp::fax", %call_id, %fax_id, "CNG did not start: the far end is not called as a fax, and must switch on its own");
            return;
        }
        let still_calling = self.calls.get(call_id).is_some_and(|call| {
            call.fax
                .as_ref()
                .is_some_and(|arm| arm.fax_id == fax_id && arm.session.is_none() && !arm.finished())
        });
        if !still_calling {
            self.stop_engine_tone(call_id, play_id).await;
        }
    }

    /// The refusal of `fax_detection` on the `answer` that completes the `offer_local` call
    /// `call_id`, if it is refused: the answer may arm the call it completes, unless that call is a
    /// `ws_uri` takeover. An answer that completes no local offer is checked by `answer` itself.
    pub(super) fn local_answer_fax_detection_refusal(
        &self,
        call_id: &str,
        profile: &ProfileFlags,
    ) -> Option<CmdResult> {
        let takeover = self.calls.get(call_id).and_then(|call| {
            call.pending_local_offer()
                .map(|pending| pending.profile.ws_uri.is_some())
        })?;
        let mut checked = profile.clone();
        checked.ws_uri = takeover.then(String::new);
        fax_detection_refusal("answer", &checked, true)
    }

    /// Arm fax tone detection on a single-leg call's pipeline (`ProfileFlags::fax_detection`),
    /// waiting for room in a full mailbox. Whether the pipeline took it.
    pub(super) async fn arm_fax_detection(&self, call_id: &str) -> bool {
        const DELIVERY_WAIT: std::time::Duration = std::time::Duration::from_millis(500);
        let sip_call_id = self
            .calls
            .get(call_id)
            .and_then(|call| call.near_sip_call_id.clone());
        self.media
            .control_within(
                call_id,
                MediaControl::ArmFaxDetection { sip_call_id },
                DELIVERY_WAIT,
            )
            .await
    }

    /// Whether `verb` may arm `call_id`: a single-leg call on the engine's own media pipeline,
    /// answered, not joined and not already armed. The call's creation instance when it may.
    fn fax_armable(
        &self,
        verb: &str,
        client: ClientId,
        call_id: &str,
    ) -> Result<u64, Box<CmdResult>> {
        let Some(call) = self.calls.get(call_id) else {
            return Err(Box::new(super::unknown_call(call_id)));
        };
        if !call.admits(client, call_id) {
            return Err(Box::new(super::unknown_call(call_id)));
        }
        match arm_refusal(verb, &call) {
            Some(refusal) => Err(Box::new(refusal)),
            None => Ok(call.instance),
        }
    }

    /// Stop the call's armed or running fax ([`Command::FaxStop`]).
    pub(super) async fn fax_stop(
        &self,
        client: ClientId,
        call_id: &str,
        fax_id: &str,
    ) -> CmdResult {
        let Some(mut call) = self.calls.get_mut(call_id) else {
            return super::unknown_call(call_id);
        };
        if !call.admits(client, call_id) {
            return super::unknown_call(call_id);
        }
        if !call
            .fax
            .as_ref()
            .is_some_and(|arm| arm.fax_id == fax_id && !arm.finished())
        {
            return fax_refusal(
                "fax_stop",
                "unknown-id",
                &format!("no fax {fax_id} is armed or running on the call"),
            );
        }
        let owner = call.owner;
        let arm = call.fax.take();
        drop(call);
        // An offer of the engine's made for this fax goes with it.
        if let Some(withdrawn) = self.withdraw_t38_offer(call_id) {
            self.release_endpoint(withdrawn.id).await;
        }
        if let Some(arm) = arm {
            self.end_fax(call_id, owner, &arm, FaxFailReason::Stopped)
                .await;
        }
        ok_empty()
    }

    /// End a call's fax for `reason`: a running terminal stops with DCN and reports itself; an
    /// armed one that never ran reports `FaxFailed` here and leaves no file.
    async fn end_fax(&self, call_id: &str, owner: ClientId, arm: &FaxArm, reason: FaxFailReason) {
        if arm.progress.is_some() {
            // The actor settles its file and sends the last event.
            self.udptl.terminals().stop(call_id, reason);
            return;
        }
        arm.role.discard().await;
        // Still on audio: an armed sender's CNG ends with the fax.
        if let Some(play_id) = arm.calling_tone {
            self.stop_engine_tone(call_id, play_id).await;
        }
        if let Some(events) = self.event_sink(owner) {
            let _ = events.try_send(Event::FaxFailed {
                call_id: call_id.to_string(),
                from_tag: arm.from_tag.clone(),
                fax_id: arm.fax_id.clone(),
                sip_call_id: arm.sip_call_id.clone(),
                direction: arm.role.direction(),
                reason,
                detail: None,
                pages_transferred: 0,
                partial_path: None,
            });
        }
    }

    /// The call is being torn down: its fax ends `call_ended`.
    pub(super) async fn end_fax_with_call(
        &self,
        call_id: &str,
        owner: ClientId,
        arm: Option<&FaxArm>,
    ) {
        // An arm that never ran is reported here; a terminal reports itself.
        if let Some(arm) = arm.filter(|arm| !arm.finished() && arm.progress.is_none()) {
            self.end_fax(call_id, owner, arm, FaxFailReason::CallEnded)
                .await;
        }
        // Any terminal the call had, running, stopping (a `fax_stop` whose DCN is still going out)
        // or finished, is released before the endpoint it sends on is freed: from here it sends
        // nothing more and settles its file at once.
        self.udptl
            .terminals()
            .release(call_id, FaxFailReason::CallEnded);
    }

    /// The refusal for a verb an armed call must not take, or `None`: a prompt or recording would
    /// talk over the fax, a playback verb would reach an armed sender's CNG (the only playback an
    /// armed call has), and a join, a seat or a takeover would move the media the fax is on.
    pub(super) fn fax_active_refusal(
        &self,
        client: ClientId,
        command: &Command,
    ) -> Option<CmdResult> {
        let refused = matches!(
            command,
            Command::PlayMedia { .. }
                | Command::StopMedia { .. }
                | Command::SetPlayGain { .. }
                | Command::PlayDtmf { .. }
                | Command::StartRecording { .. }
                | Command::JoinLeg { .. }
                | Command::ConferenceSeat { .. }
                | Command::AttachWsBridge(_)
                | Command::AttachWsSplit(_)
        );
        if !refused {
            return None;
        }
        let call_id = super::dispatch::command_call_id(command)?;
        self.owned_call(client, call_id, |call| {
            call.fax.as_ref().is_some_and(|arm| !arm.finished())
        })
        .filter(|armed| *armed)?;
        Some(fax_refusal(
            super::dispatch::command_name(command),
            "active",
            "a fax is armed or running on the call; fax_stop it first",
        ))
    }

    /// The peer's switch to T.38 on an armed call: `answer_local` with an image-only offer (or one
    /// whose audio is declined beside an image stream) on a call it would otherwise replace.
    /// `None` when `sdp` is not such an offer, and the answer goes on as usual.
    ///
    /// The call is kept, not replaced: same call, same CDR, same arm. The audio pipeline stops (its
    /// ports stay bound and parked, ready for a switch back), one image endpoint is bound, and the
    /// terminal starts on it.
    pub(super) async fn fax_switch(
        &self,
        verb: &'static str,
        client: ClientId,
        call_id: &str,
        offer: &str,
        profile: &ProfileFlags,
    ) -> Option<CmdResult> {
        let image = match sdp::parse_session(offer) {
            Ok(ParsedSdp::ImageOnly(image)) => image,
            Ok(ParsedSdp::Audio(info)) if info.remote_rtp.port() == 0 => {
                info.image.filter(|image| image.remote.port() != 0)?
            }
            _ => return None,
        };
        let (owner, near, latch_off, arm) = self.owned_call(client, call_id, |call| {
            (
                call.owner,
                call.near,
                call.latch_off,
                call.fax.as_ref().filter(|arm| !arm.finished()).cloned(),
            )
        })?;
        let Some(arm) = arm else {
            return Some(fax_refusal(
                verb,
                "not-armed",
                "the offer switches the call to fax, and no fax_receive or fax_send is armed on it",
            ));
        };
        if image.transport != ImageTransport::Udptl {
            return Some(fax_refusal(
                verb,
                "t38-unsupported",
                "the engine's fax terminal speaks T.38 over UDPTL only",
            ));
        }
        let negotiation = match t38::negotiate(&t38::parse_offer(offer), arm.max_rate_bps) {
            Ok(negotiation) => negotiation,
            Err(refusal) => {
                return Some(fax_refusal(verb, "t38-unsupported", &refusal.to_string()))
            }
        };
        // A refresh of the switched session (RFC 4028, or a re-INVITE that changes nothing) is
        // answered on the endpoint the terminal already runs on.
        if let Some(running) = arm.session {
            if running != (image.remote, negotiation) {
                return Some(fax_refusal(
                    verb,
                    "t38-unsupported",
                    "a running fax session cannot move to another address or change its T.38 \
                     parameters",
                ));
            }
            let endpoint = near.image?;
            return Some(self.fax_answer(
                verb,
                call_id,
                offer,
                endpoint,
                near.advertised_ip,
                &negotiation,
            ));
        }
        // From here the switch awaits: the engine's own T.38 verbs are refused meanwhile, and a
        // switch they are making refuses this one (`fax-t38-busy`).
        if !self.begin_t38_switch(call_id) {
            return Some(fax_refusal(
                verb,
                "t38-busy",
                "the engine's own switch to T.38 is being made; retry",
            ));
        }
        let result = async {
            // An offer of the engine's still out crossed the peer's switch, which the controller
            // answered instead: it is void, and so is its endpoint.
            self.void_fax_audio_offer(call_id);
            if let Some(withdrawn) = self.withdraw_t38_offer(call_id) {
                self.release_endpoint(withdrawn.id).await;
            }
            let endpoint = match self.bind_fax_endpoint(&image, &near).await {
                Ok(endpoint) => endpoint,
                Err(reason) => return error_result(verb, &format!("fax-switch: {reason}")),
            };
            let answer = self.fax_answer(
                verb,
                call_id,
                offer,
                endpoint,
                near.advertised_ip,
                &negotiation,
            );
            if matches!(answer, CmdResult::Error { .. }) {
                self.release_endpoint(endpoint.id).await;
                return answer;
            }
            if let Err(result) = self
                .engage_fax_session(FaxSession {
                    verb,
                    call_id,
                    owner,
                    arm: &arm,
                    endpoint,
                    remote: image.remote,
                    negotiation,
                    profile,
                    asymmetric: latch_off.near,
                })
                .await
            {
                self.release_endpoint(endpoint.id).await;
                return *result;
            }
            answer
        }
        .await;
        self.end_t38_switch(call_id);
        Some(result)
    }

    /// Start the armed fax on `endpoint`, the image stream the switch settled toward `remote`: the
    /// audio stops, the terminal registers, the stream redirects to it, and
    /// `fax_transport_changed` goes out. On `Err` the caller frees the endpoint.
    pub(super) async fn engage_fax_session(
        &self,
        session: FaxSession<'_>,
    ) -> Result<(), Box<CmdResult>> {
        let FaxSession {
            verb,
            call_id,
            owner,
            arm,
            endpoint,
            remote,
            negotiation,
            profile,
            asymmetric,
        } = session;
        // The audio stops before the fax starts, so nothing else sends to the caller.
        self.stop_call_pipeline(call_id).await;
        // The binding and the stop awaited: the fax must still be the one armed, not yet switched
        // (a `fax_stop`, a delete or another switch may have got in), or nothing starts.
        let still_armed = self.calls.get(call_id).is_some_and(|call| {
            call.fax.as_ref().is_some_and(|current| {
                current.fax_id == arm.fax_id && current.session.is_none() && !current.finished()
            })
        });
        if !still_armed {
            return Err(Box::new(fax_refusal(
                verb,
                "not-armed",
                "the fax was stopped or the call changed while the switch was being made",
            )));
        }
        let gate = apply_received_from(Some(remote), profile.received_from).unwrap_or(remote);
        let stream = FaxStream {
            endpoint: endpoint.id,
            accepted_source: bridge_source_filter(profile, gate, asymmetric),
            learns: !asymmetric,
            egress_dst: gate,
        };
        let progress = self
            .start_fax_terminal(call_id, owner, arm, stream, &negotiation)
            .map_err(|reason| Box::new(error_result(verb, &format!("fax-switch: {reason}"))))?;
        // Redirect only once the terminal is registered, so the first datagram finds it.
        if let Err(error) = self
            .datapath
            .install_flow(endpoint.id, FlowAction::Redirect)
        {
            // The terminal already owns the fax's last event: it reports the failure, and the arm
            // goes, so nothing reports it a second time.
            self.udptl
                .terminals()
                .release(call_id, FaxFailReason::Unexpected);
            if let Some(mut call) = self.calls.get_mut(call_id) {
                call.fax = None;
            }
            return Err(Box::new(error_result(
                verb,
                &format!("fax-switch: redirect: {error}"),
            )));
        }
        self.endpoint_calls.insert(endpoint.id, call_id.to_string());
        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.near.image = Some(endpoint);
            call.near.image_remote = Some(remote);
            if let Some(arm) = call.fax.as_mut() {
                arm.progress = Some(progress);
                arm.session = Some((remote, negotiation));
            }
        }
        if let Some(events) = self.event_sink(owner) {
            let _ = events.try_send(Event::FaxTransportChanged {
                call_id: call_id.to_string(),
                from_tag: arm.from_tag.clone(),
                fax_id: arm.fax_id.clone(),
                sip_call_id: arm.sip_call_id.clone(),
                transport: FaxTransport::T38,
            });
        }
        tracing::info!(target: "siphon_rtp::fax", %call_id, fax_id = %arm.fax_id, direction = ?arm.role.direction(), version = negotiation.version, "switched to T.38; the fax session starts");
        Ok(())
    }

    /// Register the terminal `arm` asks for on `stream`, with the link the T.38 answer settled.
    fn start_fax_terminal(
        &self,
        call_id: &str,
        owner: ClientId,
        arm: &FaxArm,
        stream: FaxStream,
        negotiation: &t38::T38Negotiation,
    ) -> Result<watch::Receiver<FaxProgress>, String> {
        let link = LinkConfig {
            version: negotiation.version,
            redundancy: usize::from(negotiation.redundancy),
            max_datagram: usize::from(negotiation.peer_max_datagram),
        };
        let terminals = self.udptl.terminals();
        match &arm.role {
            ArmedRole::Receive { partial } => terminals.register(
                FaxReceiveConfig {
                    call_id: call_id.to_string(),
                    from_tag: arm.from_tag.clone(),
                    fax_id: arm.fax_id.clone(),
                    sip_call_id: arm.sip_call_id.clone(),
                    endpoint: stream.endpoint,
                    accepted_source: stream.accepted_source,
                    learns: stream.learns,
                    egress_dst: stream.egress_dst,
                    terminal: ReceivingConfig {
                        link,
                        receiver: ReceiverConfig {
                            local_ident: arm.local_station_id.clone().unwrap_or_default(),
                            ecm: arm.ecm,
                            max_bit_rate: Some(negotiation.max_bit_rate),
                            ..ReceiverConfig::default()
                        },
                    },
                    path: arm.path.clone(),
                    partial: partial.clone(),
                    events: self.event_sink(owner),
                },
                self.datapath.clone(),
            ),
            ArmedRole::Send(document) => terminals.register_send(
                FaxSendConfig {
                    call_id: call_id.to_string(),
                    from_tag: arm.from_tag.clone(),
                    fax_id: arm.fax_id.clone(),
                    sip_call_id: arm.sip_call_id.clone(),
                    endpoint: stream.endpoint,
                    accepted_source: stream.accepted_source,
                    learns: stream.learns,
                    egress_dst: stream.egress_dst,
                    terminal: SendingConfig {
                        link,
                        transmitter: transmitter_config(
                            arm.local_station_id.as_deref(),
                            arm.ecm,
                            document,
                            Some(negotiation.max_bit_rate),
                        ),
                    },
                    path: arm.path.clone(),
                    document: Arc::clone(&document.bytes),
                    events: self.event_sink(owner),
                },
                self.datapath.clone(),
            ),
        }
    }

    /// The T.38 answer on `endpoint`, with the engine's `o=` continuing the call's last description.
    fn fax_answer(
        &self,
        verb: &str,
        call_id: &str,
        offer: &str,
        endpoint: Endpoint,
        advertised: std::net::IpAddr,
        negotiation: &t38::T38Negotiation,
    ) -> CmdResult {
        let advertised_ip = if advertised.is_ipv4() == endpoint.local_addr.is_ipv4() {
            advertised
        } else {
            endpoint.local_addr.ip()
        };
        let engine = EngineMedia {
            rtp: endpoint.local_addr,
            rtcp: None,
            advertised_ip,
        };
        match t38::answer(offer, engine, negotiation) {
            Ok(answer) => {
                let previous = self.last_local_origin(call_id, true);
                ok_sdp(
                    LocalOrigin::following(previous).apply(&answer, advertised_ip),
                    None,
                )
            }
            Err(error) => fax_refusal(verb, "t38-unsupported", &error.to_string()),
        }
    }

    /// One image endpoint for `image`, on the caller's audio interface when the families agree.
    async fn bind_fax_endpoint(
        &self,
        image: &ImageMediaInfo,
        near: &super::Leg,
    ) -> Result<Endpoint, String> {
        let family = AddressFamily::of(image.remote.ip());
        let audio = near.rtp.local_addr.ip();
        let same_family = audio.is_ipv4() == image.remote.is_ipv4();
        let bind = LegBind::new(
            (same_family && !audio.is_unspecified()).then_some(audio),
            same_family.then_some(near.advertised_ip),
        );
        let mut endpoints = self.alloc_endpoints(1, family, bind).await?;
        endpoints
            .pop()
            .ok_or_else(|| "no image endpoint was bound".to_string())
    }
}

/// Why `verb` may not carry `profile.fax_detection`, if it may not. The detector listens on the
/// engine's own pipeline of a call the engine terminates: `local` says `verb` makes or completes
/// such a call (`answer_local`, `offer_local`, the answer to an `offer_local`). A relayed call is
/// refused, its audio being the two parties' own, and so is a `ws_uri` takeover, whose caller's
/// audio goes to the WebSocket with no pipeline of the engine's to listen on.
pub(super) fn fax_detection_refusal(
    verb: &str,
    profile: &ProfileFlags,
    local: bool,
) -> Option<CmdResult> {
    if !profile.fax_detection {
        return None;
    }
    if !local {
        return Some(error_result(
            verb,
            &"fax-detection-needs-a-local-call: fax_detection listens on a call the engine \
              terminates (answer_local, offer_local); a relayed call is not one",
        ));
    }
    if profile.ws_uri.is_some() {
        return Some(error_result(
            verb,
            &"fax-detection-needs-the-engine-pipeline: a ws_uri takeover hands the caller's \
              audio to the WebSocket, with no pipeline of the engine's to listen on",
        ));
    }
    None
}

/// Why `verb` may not arm `call`, if it may not: a fax needs a single-leg call on the engine's own
/// media pipeline, answered, with no fax armed.
fn arm_refusal(verb: &str, call: &super::Call) -> Option<CmdResult> {
    if call.pending_local_offer().is_some() {
        return Some(fax_refusal(
            verb,
            "not-answered",
            "the engine's offer is not answered yet",
        ));
    }
    if call.far.is_some() || call.seat.is_some() || call.pipeline != PipelineKind::Media {
        return Some(fax_refusal(
            verb,
            "not-single-leg",
            "only a single-leg call the engine answers on its own media pipeline \
             (answer_local or offer_local, no ws takeover) can carry a fax",
        ));
    }
    if call.fax.as_ref().is_some_and(|arm| !arm.finished()) {
        return Some(fax_refusal(
            verb,
            "already-armed",
            "a fax is already armed on the call",
        ));
    }
    None
}

/// Read and check the file `fax_send` names: the refusal token and detail when it cannot be sent.
async fn read_send_document(
    path: &std::path::Path,
) -> Result<SendDocument, (&'static str, String)> {
    use tokio::io::AsyncReadExt;
    let unreadable = |error: std::io::Error| ("bad-path", format!("{}: {error}", path.display()));
    // One open, so the checks and the read are of the same file.
    let file = tokio::fs::File::open(path).await.map_err(unreadable)?;
    let metadata = file.metadata().await.map_err(unreadable)?;
    // A FIFO or a device (`/dev/zero`) has no size to check and may never end.
    if !metadata.is_file() {
        return Err((
            "bad-path",
            format!("{} is not a regular file", path.display()),
        ));
    }
    // The read itself is bounded: a file that grows after the open cannot take more than the cap.
    let mut bytes = Vec::new();
    file.take(MAX_SEND_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(unreadable)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_SEND_FILE_BYTES {
        return Err((
            "bad-tiff",
            format!(
                "{} is over the {MAX_SEND_FILE_BYTES} bytes the engine sends",
                path.display()
            ),
        ));
    }
    let (pages, fine) = {
        let document = Document::parse(&bytes).map_err(|error| ("bad-tiff", error.to_string()))?;
        let pages = u32::try_from(document.pages().len())
            .map_err(|_| ("bad-tiff", "too many pages".to_string()))?;
        (pages, document.pages().iter().any(|page| page.fine))
    };
    Ok(SendDocument {
        bytes: Arc::from(bytes),
        pages,
        fine,
    })
}

/// The transmitter for `document` as the request asks, capped at `max_bit_rate` (the T.38
/// session's `T38MaxBitRate`) once one is known.
fn transmitter_config(
    local_station_id: Option<&str>,
    ecm: bool,
    document: &SendDocument,
    max_bit_rate: Option<u32>,
) -> TransmitterConfig {
    TransmitterConfig {
        local_ident: local_station_id.unwrap_or_default().to_string(),
        pages: document.pages,
        fine: document.fine,
        ecm,
        max_bit_rate,
        ..TransmitterConfig::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_partial_file_sits_beside_the_final_one() {
        assert_eq!(
            partial_path(std::path::Path::new("/var/spool/fax/in.tif")),
            PathBuf::from("/var/spool/fax/in.tif.partial")
        );
    }

    #[test]
    fn a_refusal_carries_the_fax_token() {
        let CmdResult::Error { reason } = fax_refusal("fax_receive", "bad-path", "relative") else {
            panic!("an error");
        };
        assert_eq!(reason, "fax_receive: fax-bad-path: relative");
    }
}
