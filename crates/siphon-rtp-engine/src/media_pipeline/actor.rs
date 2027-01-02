//! The media actor of one call: drains its mailbox, runs [`MediaCall::process`] and performs the
//! datapath I/O and event emission around it. Moved out of the parent module unchanged.

use std::sync::Arc;

use siphon_rtp_datapath::{Datapath, EndpointId};
use siphon_rtp_proto::{Event, PlayEndReason};

use super::{
    FinishedPlay, MediaCall, MediaControl, MediaInput, Outbound, INJECT_TICK,
    QUALITY_INTERVAL_TICKS,
};
use crate::app_events::AppEventQueue;
use crate::leg_traffic::LegTraffic;

/// The endpoint a call borrows and what its party carried over it.
type Borrowed = (EndpointId, Arc<LegTraffic>);

impl MediaCall {
    /// Count what the party behind `endpoint` sends and receives into `traffic`. For a call whose party
    /// rides a transport it does not own (a phone call on a data-only call's association): the
    /// endpoint's datapath counters are then the whole association's, and the actor is the one place
    /// that sees this call's media alone.
    #[must_use]
    pub fn with_borrowed_traffic(mut self, endpoint: EndpointId, traffic: Arc<LegTraffic>) -> Self {
        self.borrowed_traffic = Some((endpoint, traffic));
        self
    }
}

/// How long a stopped media actor is given to run its teardown — report any prompt still in flight —
/// before it is aborted. An upper bound on a wedged actor, not an expected wait.
pub(super) const ACTOR_TEARDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// The async actor for one media-processing call: drain its mailbox, run [`MediaCall::process`], and
/// perform the datapath I/O + event emission. Exits on `Stop`, mailbox close, or task abort.
pub(super) async fn run_media_call<D>(
    mut call: MediaCall,
    inbox: flume::Receiver<MediaInput>,
    datapath: D,
    events: Option<flume::Sender<Event>>,
) where
    D: Datapath,
{
    let inbox = crate::mailbox::ActorInbox::new(inbox); // drained on every exit, see crate::mailbox
    let app_events = call.app_events.clone();
    let borrowed = call.borrowed_traffic.clone();
    let mut outbound = Vec::new();
    let mut emitted = Vec::new();
    // The playout clock drives injected prompts / DTMF (PlayMedia / PlayDtmf). It runs always but is
    // a no-op unless an injection is active; `Skip` keeps it from bursting after a stall.
    let mut ticker = tokio::time::interval(INJECT_TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Periodic per-leg call-quality reporting rides the same ticker (every `QUALITY_INTERVAL_TICKS`),
    // so a 2-party transcode call surfaces RFC 3550 loss/jitter + G.107 MOS on the control channel the
    // way a conference participant does — without any per-packet work.
    let mut ticks_since_quality = 0u64;
    // Call-relative age, advanced one `INJECT_TICK` per playout tick, stamped onto each end-of-call
    // MOS min/max so the CDR can render "worst at M:SS" (rtpengine parity). Approximate under a stalled
    // reactor (the ticker's `Skip` may drop ticks) — a CDR label, never a control/DSP clock.
    let mut elapsed_ms = 0u64;
    loop {
        tokio::select! {
            input = inbox.recv_async() => {
                let Ok(input) = input else { break };
                match input {
                    MediaInput::Packet(packet) => {
                        outbound.clear();
                        emitted.clear();
                        // Stamp media activity for the timeout sweep only when the packet passes the
                        // source gate (a spoofed spray must not keep an idle path alive). A redirected
                        // media leg's ingress otherwise never touches the datapath's `last_seen` (the
                        // Redirect arm doesn't, unlike the in-kernel Forward relay), so without this an
                        // actively-transcoding/echoing call would be reaped mid-call — same fix the
                        // conference actor already applies.
                        let counted = borrowed.as_ref().filter(|(endpoint, _)| *endpoint == packet.endpoint);
                        if let Some((_, traffic)) = counted {
                            traffic.count_in(packet.data.len());
                        }
                        let ingress = call.process(&packet, &mut outbound, &mut emitted);
                        if let Some((_, traffic)) = counted {
                            if ingress.is_dropped() {
                                traffic.count_dropped();
                            } else {
                                traffic.count_accepted();
                            }
                        }
                        ingress.record(&datapath, packet.endpoint);
                        // What a datagram recorded moves only on its send (RFC 3550 §6.4.1).
                        let outcome = |index, sent| call.datagram_outcome(index, sent);
                        send_counted(&datapath, &mut outbound, borrowed.as_ref(), outcome).await;
                        emit_events(&mut emitted, &events, &app_events);
                    }
                    MediaInput::Control(MediaControl::Silence(on)) => call.set_silenced(on),
                    MediaInput::Control(MediaControl::Block(on)) => call.set_blocked(on),
                    MediaInput::Control(MediaControl::PeerReceives(receives)) => {
                        call.set_peer_receives(receives);
                    }
                    MediaInput::Control(MediaControl::AnswerPeer(answer)) => {
                        call.answer_peer(answer);
                    }
                    MediaInput::Control(MediaControl::SetEgressGates { toward_a, toward_b }) => {
                        call.set_egress_gates(toward_a, toward_b);
                    }
                    MediaInput::Control(MediaControl::Echo(on)) => call.set_echo(on),
                    MediaInput::Control(MediaControl::ArmFaxDetection { sip_call_id }) => {
                        call.arm_fax_detection(sip_call_id);
                    }
                    MediaInput::Control(MediaControl::BlockDtmf { source_a, blocked }) => {
                        call.set_dtmf_blocked(source_a, blocked);
                    }
                    MediaInput::Control(MediaControl::SetPayloadTypeMap { a_to_b, b_to_a }) => {
                        call.set_payload_type_map(a_to_b, b_to_a);
                    }
                    MediaInput::Control(MediaControl::PlayAudio {
                        toward_a,
                        request,
                        overlay,
                        gain,
                        duration_cap_ms,
                        play_id,
                        reply,
                        fetch,
                    }) => {
                        // A fetch cancelled after it was handed over (a takeover's detach got there
                        // first) never starts: it is reported stopped here, once, since the canceller
                        // could no longer tell whether it had begun.
                        if fetch.as_ref().is_some_and(|state| {
                            state.load(std::sync::atomic::Ordering::Acquire) == crate::media_pipeline::FETCH_CANCELLED
                        }) {
                            emitted.clear();
                            emitted.push(call.play_finished_event(FinishedPlay {
                                play_id,
                                reason: PlayEndReason::Stopped,
                                played_ms: 0,
                            }));
                            if let Some(reply) = reply {
                                let _ = reply.send(Ok(()));
                            }
                            emit_events(&mut emitted, &events, &app_events);
                        } else {
                            // Starting a superseding prompt displaces any prior one on the direction,
                            // which emits a `PlayFinished{Superseded}` for the old play_id. An overlay
                            // displaces nothing; it is rejected instead when every slot is taken.
                            emitted.clear();
                            let started = if overlay {
                                call.start_play_overlay(
                                    toward_a,
                                    *request,
                                    gain,
                                    duration_cap_ms,
                                    play_id,
                                )
                            } else {
                                call.start_play_audio(
                                    toward_a,
                                    *request,
                                    gain,
                                    duration_cap_ms,
                                    play_id,
                                    &mut emitted,
                                )
                            };
                            if let Err(error) = &started {
                                tracing::warn!(
                                    target: "siphon_rtp::media",
                                    %error,
                                    play_id,
                                    overlay,
                                    "play_media rejected by the media pipeline"
                                );
                            }
                            // Best-effort: the control task may already have given up on the reply.
                            if let Some(reply) = reply {
                                let _ = reply.send(started);
                            }
                            emit_events(&mut emitted, &events, &app_events);
                        }
                    }
                    MediaInput::Control(MediaControl::PlayDtmf { toward_a, digits, duration_ms, volume, pause_ms, reply }) => {
                        emitted.clear();
                        let outcome = call.start_play_dtmf(toward_a, &digits, duration_ms, volume, pause_ms, &mut emitted);
                        let _ = reply.send(outcome);
                        emit_events(&mut emitted, &events, &app_events);
                    }
                    MediaInput::Control(MediaControl::StopPlay) => {
                        // An explicit stop ends every prompt and overlay with `PlayFinished{Stopped}`.
                        emitted.clear();
                        call.stop_play(&mut emitted);
                        emit_events(&mut emitted, &events, &app_events);
                    }
                    MediaInput::Control(MediaControl::EndPlay(reason)) => {
                        emitted.clear();
                        call.end_play(reason, &mut emitted);
                        emit_events(&mut emitted, &events, &app_events);
                    }
                    MediaInput::Control(MediaControl::StopPlayId { play_id, reply }) => {
                        emitted.clear();
                        let stopped = call.stop_play_id(play_id, &mut emitted);
                        let _ = reply.send(stopped);
                        emit_events(&mut emitted, &events, &app_events);
                    }
                    MediaInput::Control(MediaControl::SetPlayGain { play_id, gain, reply }) => {
                        let _ = reply.send(call.set_play_gain(play_id, gain));
                    }
                    MediaInput::Control(MediaControl::AddFork { source_a, sink }) => {
                        call.add_fork(source_a, sink);
                    }
                    MediaInput::Control(MediaControl::TakeAttachments { reply }) => {
                        let _ = reply.send(call.take_attachments());
                    }
                    MediaInput::Control(MediaControl::RemoveFork { source_a }) => {
                        call.remove_forks(source_a);
                    }
                    MediaInput::Control(MediaControl::AddEgressFork { toward_a, sink }) => {
                        call.add_egress_fork(toward_a, sink);
                    }
                    MediaInput::Control(MediaControl::RemoveEgressForkTagged { toward_a, tag }) => {
                        call.remove_egress_forks_tagged(toward_a, &tag);
                    }
                    MediaInput::Control(MediaControl::RemoveForkTagged { source_a, tag }) => {
                        call.remove_forks_tagged(source_a, &tag);
                    }
                    MediaInput::Control(MediaControl::AddRawTee { source_a, tee }) => {
                        call.add_raw_tee(source_a, tee);
                    }
                    MediaInput::Control(MediaControl::RemoveRawTee { source_a, subscriber_endpoint }) => {
                        call.remove_raw_tee(source_a, subscriber_endpoint);
                    }
                    MediaInput::Control(MediaControl::StartRecording { capture }) => {
                        call.start_recording(capture);
                    }
                    MediaInput::Control(MediaControl::StopRecording) => call.stop_recording(),
                    MediaInput::Control(MediaControl::StartCapture(capture)) => call.start_capture(*capture),
                    MediaInput::Control(MediaControl::StopCapture) => call.stop_capture(),
                    MediaInput::Control(MediaControl::StartX3(taps)) => call.start_x3(*taps),
                    MediaInput::Control(MediaControl::StartX3SingleLeg(taps)) => {
                        call.start_x3_single_leg(*taps);
                    }
                    MediaInput::Control(MediaControl::StopX3) => call.stop_x3(),
                    MediaInput::Control(MediaControl::AttachNearSecureLeg { leg }) => {
                        call.attach_near_secure_leg(leg);
                    }
                    MediaInput::Control(MediaControl::AttachCallerSecureLeg { leg }) => {
                        call.attach_caller_secure_leg(leg);
                        tracing::debug!(target: "siphon_rtp::media", "caller's DTLS-SRTP key installed on the media pipeline");
                    }
                    MediaInput::Control(MediaControl::MarkNearSecurePending) => {
                        call.mark_near_secure_pending();
                    }
                    MediaInput::Control(MediaControl::IceSelected { endpoint, remote }) => {
                        call.ice_selected(endpoint, remote);
                    }
                    MediaInput::Control(MediaControl::IceSeed { endpoint }) => {
                        if let Some(remote) = datapath.ice_validated_source(endpoint) {
                            call.ice_selected(endpoint, remote);
                        }
                    }
                    MediaInput::Control(MediaControl::AttachSecureLeg { leg }) => {
                        call.attach_secure_leg(leg);
                        tracing::debug!(target: "siphon_rtp::media", "DTLS-SRTP key installed on the media pipeline");
                    }
                    MediaInput::Control(MediaControl::ResumeHeld(resume)) => call.resume_held(*resume),
                    MediaInput::Control(MediaControl::RemovePlainTap { tag }) => {
                        call.remove_plain_tap(&tag);
                    }
                    MediaInput::Control(MediaControl::SplitAttach(attach)) => call.attach_split(*attach),
                    MediaInput::Control(MediaControl::PromptState { reply }) => {
                        let _ = reply.send(call.has_injection() || call.has_overlay());
                    }
                    MediaInput::Control(MediaControl::AddHeard {
                        issued,
                        toward_a,
                        heard,
                        adopted,
                    }) => {
                        if call.add_heard(issued, toward_a, heard) {
                            adopted.store(true, std::sync::atomic::Ordering::Release);
                        }
                    }
                    MediaInput::Control(MediaControl::SplitDetach { epoch, tag, stop_plays, reply }) => {
                        // A takeover's detach ends every prompt toward the parked party in the same
                        // step, before the parties are reconnected: none leaks into the direct path.
                        emitted.clear();
                        let outcome = call.end_split_ending_plays(epoch, &tag, stop_plays, &mut emitted);
                        emit_events(&mut emitted, &events, &app_events);
                        if let Some(reply) = reply {
                            let _ = reply.send(outcome);
                        }
                    }
                    MediaInput::Control(MediaControl::JoinAttach(attach)) => call.attach_join(*attach),
                    MediaInput::Control(MediaControl::JoinDetach { epoch, reply }) => {
                        let outcome = call.end_join(epoch);
                        if let Some(reply) = reply {
                            let _ = reply.send(outcome);
                        }
                    }
                    MediaInput::Control(MediaControl::SplitIsolate { epoch }) => {
                        call.begin_split(epoch);
                    }
                    MediaInput::Control(MediaControl::Barrier { reply }) => {
                        let _ = reply.send(());
                    }
                    MediaInput::Control(MediaControl::Surrender { reply }) => {
                        let _ = reply.send(call.surrender());
                        break;
                    }
                    MediaInput::Control(MediaControl::Report { reply }) => {
                        // Read-only snapshot for the engine's CDR; the actor keeps running.
                        let _ = reply.send(call.final_quality());
                    }
                    MediaInput::Control(MediaControl::Stop) => break,
                }
            }
            _ = ticker.tick() => {
                elapsed_ms = elapsed_ms.saturating_add(INJECT_TICK.as_millis() as u64);
                if call.needs_egress_tick() {
                    outbound.clear();
                    emitted.clear();
                    // A prompt that drains this tick appends its `PlayFinished{Completed}`; a
                    // comfort-idle single-leg leg emits its continuous comfort-noise frame.
                    call.tick(&mut outbound, &mut emitted);
                    send_counted(&datapath, &mut outbound, borrowed.as_ref(), |_, _| {}).await;
                    emit_events(&mut emitted, &events, &app_events);
                }
                // Periodic per-leg quality estimate (jitter/loss/MOS) on the control channel, so SIPhon
                // sees live 2-party (relay/transcode) call quality without parsing RTCP itself — the
                // control-channel complement to the HEP QoS export. The same sample is folded into the
                // per-direction running aggregate for the end-of-call CDR.
                ticks_since_quality += 1;
                if ticks_since_quality >= QUALITY_INTERVAL_TICKS {
                    ticks_since_quality = 0;
                    call.accumulate_quality(elapsed_ms);
                    emitted.clear();
                    call.build_quality_events(&mut emitted);
                    emit_events(&mut emitted, &events, &app_events);
                }
            }
        }
    }
    // What the mix of an interleaved stream still holds is the end of the recording: hand it to the
    // sinks before they are dropped with the call.
    call.a_to_b.flush_source_mix(None);
    call.b_to_a.flush_source_mix(None);
    // Any prompt still in flight when the actor exits ended with the leg — report it as
    // `PlayFinished{Error}` (best-effort) so a controller awaiting it is released. siphon-sip carries
    // its own fallback timeout, since a hard task-abort may pre-empt this teardown.
    emitted.clear();
    call.finish_pending_plays(&mut emitted);
    emit_events(&mut emitted, &events, &app_events);
}

/// Push every queued control event to the owner's per-client sink, draining the buffer. A full or
/// closed sink drops the event (best-effort, never blocks the actor) — the same posture the per-packet
/// path takes for `Event::Dtmf`.
fn emit_events(
    emitted: &mut Vec<Event>,
    sink: &Option<flume::Sender<Event>>,
    app_events: &Option<AppEventQueue>,
) {
    for event in emitted.drain(..) {
        // The engine's own tone ends unreported: no controller was given its id.
        if matches!(event, Event::PlayFinished { play_id, .. } if super::is_engine_play(play_id)) {
            continue;
        }
        // An RTCP APP event may carry a floor message, so it goes to the controller's APP queue,
        // which sheds its oldest on overflow loudly, not to the lossy ordinary one.
        if matches!(event, Event::RtcpApp { .. }) {
            if let Some(queue) = app_events {
                queue.push(event);
            } else {
                tracing::warn!("RTCP APP event with no controller queue to deliver it to");
            }
            continue;
        }
        if let Some(sink) = sink {
            if sink.try_send(event).is_err() {
                tracing::debug!("media-pipeline event dropped (sink full or closed)");
            }
        }
    }
}

/// Transmit every queued outbound datagram, draining the buffer. Send errors are logged, never
/// propagated — a transient socket error must not stall the actor.
pub(crate) async fn send_all<D: Datapath>(datapath: &D, outbound: &mut Vec<Outbound>) {
    send_counted(datapath, outbound, None, |_, _| {}).await;
}

/// [`send_all`], counting each datagram sent from the borrowed endpoint into its party's traffic: the
/// endpoint's own datapath counter also holds the association's other datagrams. `outcome` is told
/// of each datagram, by its place in `outbound`, whether the datapath took it.
pub(super) async fn send_counted<D: Datapath>(
    datapath: &D,
    outbound: &mut Vec<Outbound>,
    borrowed: Option<&Borrowed>,
    mut outcome: impl FnMut(usize, bool),
) {
    for (index, datagram) in outbound.drain(..).enumerate() {
        let result = datapath
            .send(datagram.endpoint, datagram.dst, &datagram.data)
            .await;
        outcome(index, result.is_ok());
        match result {
            Ok(sent) => {
                if let Some((_, traffic)) =
                    borrowed.filter(|(endpoint, _)| *endpoint == datagram.endpoint)
                {
                    traffic.count_out(sent);
                }
            }
            Err(error) => tracing::debug!(%error, "media-pipeline send failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn play_finished(play_id: u64) -> Event {
        Event::PlayFinished {
            conference_id: None,
            call_id: "call".into(),
            from_tag: "caller".into(),
            to_tag: None,
            play_id,
            reason: PlayEndReason::Error,
            played_ms: Some(20),
        }
    }

    #[test]
    fn the_engine_tone_ends_unreported_and_a_controller_play_is_reported() {
        let (sender, receiver) = flume::bounded(8);
        let mut emitted = vec![
            play_finished(super::super::ENGINE_PLAY_IDS + 3),
            play_finished(7),
        ];
        emit_events(&mut emitted, &Some(sender), &None);
        assert!(emitted.is_empty());
        let delivered: Vec<Event> = receiver.drain().collect();
        assert_eq!(delivered, [play_finished(7)]);
    }
}
