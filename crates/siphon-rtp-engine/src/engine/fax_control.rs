//! The fax verbs of a single-leg call: `fax_receive` arms the engine as the call's fax receiver,
//! the peer's switch to T.38 (an image-only re-offer, delivered as another `answer_local`) starts
//! the terminal ([`crate::fax_terminal`]) on a new image endpoint, and `fax_stop` or the call's end
//! stops it.
//!
//! Arming is a promise about the *next* offer, not a change to the media: the audio keeps flowing
//! until the peer re-offers, so a caller that never switches is still on its call. What arming does
//! change at once is everything else that would talk over the fax: prompts and recordings stop
//! (`PlayFinished` / `RecordingFinished` reason `fax`), and new ones are refused `fax-active`.

use std::path::PathBuf;

use siphon_rtp_datapath::{AddressFamily, Datapath, Endpoint, FlowAction};
use siphon_rtp_fax::t30::ReceiverConfig;
use siphon_rtp_fax::terminal::{LinkConfig, ReceivingConfig};
use siphon_rtp_proto::{
    CmdResult, Command, Event, FaxDirection, FaxFailReason, FaxStatus, FaxTransport, PlayEndReason,
    ProfileFlags, RecordingEndReason, FAX_MIN_RATE_BPS,
};
use tokio::sync::watch;

use crate::fax_terminal::{FaxProgress, FaxReceiveConfig};
use crate::media_pipeline::MediaControl;
use crate::sdp::{self, t38, EngineMedia, ImageMediaInfo, ImageTransport, ParsedSdp};

use super::local_origin::LocalOrigin;
use super::negotiate::{apply_received_from, bridge_source_filter};
use super::{error_result, ok_empty, ok_sdp, ClientId, Engine, LegBind, PipelineKind};

/// A call's armed fax: what `fax_receive` asked for, and the running terminal once the peer has
/// switched to T.38.
#[derive(Debug)]
pub(super) struct FaxArm {
    pub(super) fax_id: String,
    /// The tag the verb named, for every event.
    pub(super) from_tag: String,
    /// The SIP `Call-ID` for every event: the verb's, else the call's own.
    pub(super) sip_call_id: Option<String>,
    pub(super) path: PathBuf,
    /// `<path>.partial`, created when the fax was armed; the pages are written there first.
    pub(super) partial: PathBuf,
    pub(super) local_station_id: Option<String>,
    pub(super) ecm: bool,
    pub(super) max_rate_bps: Option<u32>,
    /// The terminal's progress, once it runs.
    pub(super) progress: Option<watch::Receiver<FaxProgress>>,
    /// The peer's image address and the T.38 parameters the running session was answered with: a
    /// later re-offer is only a refresh if it changes neither.
    pub(super) session: Option<(std::net::SocketAddr, t38::T38Negotiation)>,
}

impl FaxArm {
    /// The session has ended and its last event is out: the arm no longer holds the call.
    fn finished(&self) -> bool {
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
            direction: FaxDirection::Receive,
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

/// The arguments of `fax_receive`.
pub(super) struct FaxReceiveRequest {
    pub(super) path: String,
    pub(super) local_station_id: Option<String>,
    pub(super) ecm: Option<bool>,
    pub(super) max_rate_bps: Option<u32>,
    pub(super) sip_call_id: Option<String>,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Arm the call as a fax receiver ([`Command::FaxReceive`]).
    pub(super) async fn fax_receive(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        request: FaxReceiveRequest,
    ) -> CmdResult {
        const VERB: &str = "fax_receive";
        let instance = match self.fax_armable(client, call_id) {
            Ok(instance) => instance,
            Err(refusal) => return *refusal,
        };
        if request
            .max_rate_bps
            .is_some_and(|rate| rate < FAX_MIN_RATE_BPS)
        {
            return fax_refusal(
                VERB,
                "bad-rate",
                &format!("max_rate_bps is below the slowest T.30 rate, {FAX_MIN_RATE_BPS} bit/s"),
            );
        }
        if let Some(Err(reason)) = request
            .sip_call_id
            .as_deref()
            .map(super::validate_sip_call_id_value)
        {
            return fax_refusal(VERB, "bad-sip-call-id", &reason);
        }
        let path = PathBuf::from(&request.path);
        if !path.is_absolute() {
            return fax_refusal(VERB, "bad-path", "the path must be absolute");
        }
        // Validate the station id the terminal will send (T.30 §5.3.6.2.4) now, not at the switch.
        let receiver = ReceiverConfig {
            local_ident: request.local_station_id.clone().unwrap_or_default(),
            ..ReceiverConfig::default()
        };
        if let Err(error) = siphon_rtp_fax::terminal::ReceivingTerminal::new(ReceivingConfig {
            link: LinkConfig {
                version: 0,
                redundancy: 0,
                max_datagram: usize::from(t38::ENGINE_MAX_DATAGRAM),
            },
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
        // Checked again: the call may have changed while the file was created.
        match self.fax_armable(client, call_id) {
            Ok(current) if current == instance => {}
            other => {
                let _ = tokio::fs::remove_file(&partial).await;
                return other.err().map_or_else(
                    || fax_refusal(VERB, "already-armed", "the call changed while it was armed"),
                    |refusal| *refusal,
                );
            }
        }
        let fax_id = format!(
            "fax-{}",
            self.next_fax_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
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
            let _ = tokio::fs::remove_file(&partial).await;
            return super::unknown_call(call_id);
        };
        if call.fax.as_ref().is_some_and(|arm| !arm.finished()) {
            drop(call);
            let _ = tokio::fs::remove_file(&partial).await;
            return fax_refusal(VERB, "already-armed", "a fax is already armed on the call");
        }
        let sip_call_id = request
            .sip_call_id
            .or_else(|| call.near_sip_call_id.clone());
        call.fax = Some(FaxArm {
            fax_id: fax_id.clone(),
            from_tag: from_tag.to_string(),
            sip_call_id,
            path,
            partial,
            local_station_id: request.local_station_id,
            ecm: request.ecm.unwrap_or(true),
            max_rate_bps: request.max_rate_bps,
            progress: None,
            session: None,
        });
        drop(call);
        tracing::info!(target: "siphon_rtp::fax", %call_id, %fax_id, "fax reception armed");
        let mut result = ok_empty();
        if let CmdResult::Ok { fax_id: slot, .. } = &mut result {
            *slot = Some(fax_id);
        }
        result
    }

    /// Whether `fax_receive` may arm `call_id`: a single-leg call on the engine's own media
    /// pipeline, answered, not joined and not already armed. The call's creation instance when it may.
    fn fax_armable(&self, client: ClientId, call_id: &str) -> Result<u64, Box<CmdResult>> {
        const VERB: &str = "fax_receive";
        let Some(call) = self.calls.get(call_id) else {
            return Err(Box::new(super::unknown_call(call_id)));
        };
        if !call.admits(client, call_id) {
            return Err(Box::new(super::unknown_call(call_id)));
        }
        if call.pending_local_offer().is_some() {
            return Err(Box::new(fax_refusal(
                VERB,
                "not-answered",
                "the engine's offer is not answered yet",
            )));
        }
        if call.far.is_some() || call.seat.is_some() || call.pipeline != PipelineKind::Media {
            return Err(Box::new(fax_refusal(
                VERB,
                "not-single-leg",
                "only a single-leg call the engine answers on its own media pipeline \
                 (answer_local or offer_local, no ws takeover) can receive a fax",
            )));
        }
        if call.fax.as_ref().is_some_and(|arm| !arm.finished()) {
            return Err(Box::new(fax_refusal(
                VERB,
                "already-armed",
                "a fax is already armed on the call",
            )));
        }
        Ok(call.instance)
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
        if let Err(error) = tokio::fs::remove_file(&arm.partial).await {
            tracing::debug!(target: "siphon_rtp::fax", %call_id, %error, "no temporary fax file to remove");
        }
        if let Some(events) = self.event_sink(owner) {
            let _ = events.try_send(Event::FaxFailed {
                call_id: call_id.to_string(),
                from_tag: arm.from_tag.clone(),
                fax_id: arm.fax_id.clone(),
                sip_call_id: arm.sip_call_id.clone(),
                direction: FaxDirection::Receive,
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
    /// talk over the fax, and a join, a seat or a takeover would move the media the fax is on.
    pub(super) fn fax_active_refusal(
        &self,
        client: ClientId,
        command: &Command,
    ) -> Option<CmdResult> {
        let refused = matches!(
            command,
            Command::PlayMedia { .. }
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
                call.fax.as_ref().filter(|arm| !arm.finished()).map(|arm| {
                    (
                        arm.fax_id.clone(),
                        arm.from_tag.clone(),
                        arm.sip_call_id.clone(),
                        arm.local_station_id.clone(),
                        arm.ecm,
                        arm.max_rate_bps,
                        arm.path.clone(),
                        arm.partial.clone(),
                        arm.session,
                    )
                }),
            )
        })?;
        let Some((fax_id, from_tag, sip_call_id, station, ecm, max_rate, path, partial, session)) =
            arm
        else {
            return Some(fax_refusal(
                verb,
                "not-armed",
                "the offer switches the call to fax, and no fax_receive is armed on it",
            ));
        };
        if image.transport != ImageTransport::Udptl {
            return Some(fax_refusal(
                verb,
                "t38-unsupported",
                "the engine's fax terminal speaks T.38 over UDPTL only",
            ));
        }
        let negotiation = match t38::negotiate(&t38::parse_offer(offer), max_rate) {
            Ok(negotiation) => negotiation,
            Err(refusal) => {
                return Some(fax_refusal(verb, "t38-unsupported", &refusal.to_string()))
            }
        };
        // A refresh of the switched session (RFC 4028, or a re-INVITE that changes nothing) is
        // answered on the endpoint the terminal already runs on.
        if let Some(running) = session {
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
        let endpoint = match self.bind_fax_endpoint(&image, &near).await {
            Ok(endpoint) => endpoint,
            Err(reason) => return Some(error_result(verb, &format!("fax-switch: {reason}"))),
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
            return Some(answer);
        }
        // The audio stops before the fax starts, so nothing else sends to the caller.
        self.stop_call_pipeline(call_id).await;
        // The binding and the stop awaited: the fax must still be the one armed, not yet switched
        // (a `fax_stop`, a delete or another switch may have got in), or nothing starts.
        let still_armed = self.calls.get(call_id).is_some_and(|call| {
            call.fax
                .as_ref()
                .is_some_and(|arm| arm.fax_id == fax_id && arm.session.is_none() && !arm.finished())
        });
        if !still_armed {
            self.release_endpoint(endpoint.id).await;
            return Some(fax_refusal(
                verb,
                "not-armed",
                "the fax was stopped or the call changed while the switch was being made",
            ));
        }
        let gate =
            apply_received_from(Some(image.remote), profile.received_from).unwrap_or(image.remote);
        let config = FaxReceiveConfig {
            call_id: call_id.to_string(),
            from_tag: from_tag.clone(),
            fax_id: fax_id.clone(),
            sip_call_id: sip_call_id.clone(),
            endpoint: endpoint.id,
            accepted_source: bridge_source_filter(profile, gate, latch_off.near),
            learns: !latch_off.near,
            egress_dst: gate,
            terminal: ReceivingConfig {
                link: LinkConfig {
                    version: negotiation.version,
                    redundancy: usize::from(negotiation.redundancy),
                    max_datagram: usize::from(negotiation.peer_max_datagram),
                },
                receiver: ReceiverConfig {
                    local_ident: station.unwrap_or_default(),
                    ecm,
                    max_bit_rate: Some(negotiation.max_bit_rate),
                    ..ReceiverConfig::default()
                },
            },
            path,
            partial,
            events: self.event_sink(owner),
        };
        let progress = match self
            .udptl
            .terminals()
            .register(config, self.datapath.clone())
        {
            Ok(progress) => progress,
            Err(reason) => {
                self.release_endpoint(endpoint.id).await;
                return Some(error_result(verb, &format!("fax-switch: {reason}")));
            }
        };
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
            self.release_endpoint(endpoint.id).await;
            return Some(error_result(
                verb,
                &format!("fax-switch: redirect: {error}"),
            ));
        }
        self.endpoint_calls.insert(endpoint.id, call_id.to_string());
        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.near.image = Some(endpoint);
            call.near.image_remote = Some(image.remote);
            if let Some(arm) = call.fax.as_mut() {
                arm.progress = Some(progress);
                arm.session = Some((image.remote, negotiation));
            }
        }
        if let Some(events) = self.event_sink(owner) {
            let _ = events.try_send(Event::FaxTransportChanged {
                call_id: call_id.to_string(),
                from_tag,
                fax_id: fax_id.clone(),
                sip_call_id,
                transport: FaxTransport::T38,
            });
        }
        tracing::info!(target: "siphon_rtp::fax", %call_id, %fax_id, version = negotiation.version, "switched to T.38; receiving a fax");
        Some(answer)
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
