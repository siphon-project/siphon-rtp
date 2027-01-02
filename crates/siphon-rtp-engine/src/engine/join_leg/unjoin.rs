//! Ending a join: `unjoin_leg`, the end of either call, and putting each call back on a pipeline of
//! its own with the association, gate and latch the join's relay had in force.

use std::sync::{Arc, Mutex};

use siphon_rtp_datapath::{Datapath, EndpointId, FlowAction, SourceFilter};
use siphon_rtp_proto::{CmdResult, Event, JoinEndReason};
use siphon_rtp_srtp::leg::SecureLeg;

use crate::media_pipeline::{FinalCallQuality, SurrenderedCall};
use crate::reply_latch::SymmetricLatch;

use super::super::seat_call::goodbye_wire;
use super::super::{
    error_result, ok_empty, unknown_call, ClientId, Engine, Leg, PipelineKind, PromoteMode,
    PromotionReason,
};
use super::plan::JoinRole;

/// What an ended join hands a call back: the gate in force on its leg, the reply latch it learned and
/// where its party is sent to.
pub(in crate::engine) struct CarriedIngress {
    pub(in crate::engine) endpoint: EndpointId,
    pub(in crate::engine) gate: SourceFilter,
    pub(in crate::engine) latch: SymmetricLatch,
    pub(in crate::engine) destination: std::net::SocketAddr,
    /// The leg's telephone-events stay blocked from its peer (`block_dtmf`).
    pub(in crate::engine) dtmf_blocked: bool,
    /// The other party's block, for the relay of a two-party host put back (`false` for a single leg).
    pub(in crate::engine) peer_dtmf_blocked: bool,
    /// The call's recording sinks (`is_ingress`, party, sink), for the actor to start with. Behind a
    /// mutex only because a sink is `Send` but not `Sync`, and the table is shared.
    pub(in crate::engine) sinks: Mutex<Vec<CarriedSink>>,
    /// The SIPREC raw tees of the call's subscriptions (`party A`, tee), on the actor from its first
    /// packet like the sinks.
    pub(in crate::engine) raw_tees: Vec<(bool, crate::media_pipeline::RawTee)>,
    /// The call's pcap capture (the same files), as the taps of the actor it starts with. Behind a
    /// mutex for the same reason as the sinks.
    pub(in crate::engine) capture: Mutex<Option<crate::media_pipeline::ActorCapture>>,
}

/// One recording sink to carry: `(is_ingress, party A, sink)`.
pub(in crate::engine) type CarriedSink = (bool, bool, Box<dyn siphon_rtp_media::fanout::MediaSink>);

/// A call's leg as the join's relay (or a failed commit) hands it back.
pub(super) struct Restored {
    /// The leg's SRTP contexts: its DTLS key (re-delivered through the bridge) or its SDES key.
    pub(super) secure: Option<Arc<Mutex<SecureLeg>>>,
    pub(super) gate: SourceFilter,
    pub(super) latch: SymmetricLatch,
    pub(super) destination: std::net::SocketAddr,
    /// The leg's telephone-events stay blocked from its peer (`block_dtmf`).
    pub(super) dtmf_blocked: bool,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// End a join on the host's request ([`Command::UnjoinLeg`]): both calls go back to their own
    /// local pipelines, and each owner is told.
    ///
    /// [`Command::UnjoinLeg`]: siphon_rtp_proto::Command::UnjoinLeg
    pub(in crate::engine) async fn unjoin_leg(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
    ) -> CmdResult {
        let admitted = self
            .calls
            .get(call_id)
            .map(|call| (call.admits(client, call_id), call.from_tag == from_tag));
        match admitted {
            Some((true, tag_matches)) => {
                let hosts = self
                    .joins
                    .peer_of(call_id)
                    .is_some_and(|joined| joined.role == JoinRole::Host);
                if !hosts {
                    return error_result(
                        "unjoin_leg",
                        &"join-leg-not-joined: the call is not the host of a join",
                    );
                }
                if !tag_matches {
                    return error_result(
                        "unjoin_leg",
                        &"join-leg-leg-unknown: from-tag is not the host's leg",
                    );
                }
            }
            _ => return unknown_call(call_id),
        }
        let Some((host, lender, stopped, claim)) = self
            .end_pair(call_id, None, JoinEndReason::Unjoined, false)
            .await
        else {
            return if self.joins.peer_of(call_id).is_some() {
                error_result(
                    "unjoin_leg",
                    &"join-leg-busy: another operation holds one of the calls; retry",
                )
            } else {
                error_result(
                    "unjoin_leg",
                    &"join-leg-not-joined: the call is not the host of a join",
                )
            };
        };
        // The claim goes, then what a release left alone while the join held the calls is settled.
        drop(claim);
        self.settle_unjoined(&[&host, &lender], &stopped).await;
        if stopped.is_empty() {
            return ok_empty();
        }
        // The join is over, and each owner has been told (`join_ended` with `error`); a call that
        // could not go back to a media path of its own carries nothing until it is deleted.
        error_result(
            "unjoin_leg",
            &format!(
                "internal: the join ended but {} could not be put back on its own media path, \
                 delete {}",
                stopped.join(" and "),
                if stopped.len() == 1 {
                    "that call"
                } else {
                    "those calls"
                }
            ),
        )
    }

    /// The call `call_id` ends (deleted, or reaped): end the join it is part of first, so the other
    /// call goes back to its own pipeline before this one is freed, and tell its owner why. A call
    /// that is not joined is a no-op, so the hook is safe in every teardown path.
    pub(in crate::engine) async fn end_join_of(&self, call_id: &str, reason: JoinEndReason) {
        // A call a join is working on (being made, or being put back) is ended through the join's
        // own end (`end_pair` retries until the claim is free), instead of racing the media paths
        // that are being set up.
        if self.joins.peer_of(call_id).is_none() && !self.joins.is_claimed(call_id) {
            return;
        }
        let Some((host, lender, stopped, claim)) =
            self.end_pair(call_id, Some(call_id), reason, true).await
        else {
            return;
        };
        drop(claim);
        self.settle_unjoined(&[&host, &lender], &stopped).await;
    }

    /// Take the pair `call_id` is part of and dissolve it, under the interception lock. The claim is
    /// handed back to the caller, who drops it after the lock is gone. A pair another owner still
    /// holds the claim of is not ended from under it: the lock is let go and the take tried again
    /// (bounded). When the tries run out, `force` (the end of a call that is going away) takes the
    /// pair regardless, so the join never outlives a deleted call; otherwise the join stands and
    /// the caller answers busy. `None` when the call is not joined, or the join stands.
    async fn end_pair(
        &self,
        call_id: &str,
        ended: Option<&str>,
        reason: JoinEndReason,
        force: bool,
    ) -> Option<(String, String, Vec<String>, super::JoinClaim<'_>)> {
        const TRIES: usize = 200;
        for attempt in 0..=TRIES {
            {
                let _changing = self.x3_sessions.lock.lock().await;
                let last = attempt == TRIES;
                if let Some((host, lender, claim)) = self.joins.take_pair(call_id, last && force) {
                    if claim.tokens.contains(&0) {
                        tracing::error!(target: "siphon_rtp::media", call_id, "the end of a call found its join claimed by another owner and ended the join regardless");
                    }
                    let stopped = self.dissolve_locked(&host, &lender, ended, reason).await;
                    return Some((host, lender, stopped, claim));
                }
                self.joins.peer_of(call_id)?;
                if last {
                    tracing::error!(target: "siphon_rtp::media", call_id, "the end of a join found its claim held by another owner and gave up; the join stands");
                    return None;
                }
            }
            // The bound is 200 tries; a test shortens the wait, not the bound.
            tokio::time::sleep(std::time::Duration::from_millis(if cfg!(test) {
                1
            } else {
                5
            }))
            .await;
        }
        None
    }

    /// End the join of `host_id` and `lender_id`, whose registry entries the caller has taken. The
    /// caller holds the interception sessions lock. `ended` names the call that is going away (it is
    /// not restored); every other call goes back to a local pipeline.
    ///
    /// Returns the calls that could not be put back on a media path of their own: each is left on
    /// the `Passthrough` kind relaying nothing, its interceptions ended (`transport_error`), and its
    /// owner told `join_ended` with `error`; the controller deletes it.
    pub(super) async fn dissolve_locked(
        &self,
        host_id: &str,
        lender_id: &str,
        ended: Option<&str>,
        reason: JoinEndReason,
    ) -> Vec<String> {
        let mut stopped = Vec::new();
        #[cfg(test)]
        self.join_pause.at(super::JoinPoint::BeforeRestore).await;
        // The calls' recordings stay open from the relay's surrender to the sinks standing again on
        // each call's own pipeline.
        let _pinned = self.pin_pair_recordings(host_id, lender_id);
        let surrendered = self.media.surrender(host_id).await;
        // The relay is gone: each call's controls are its own again before its pipeline is rebuilt.
        self.media.unroute_joined(host_id);
        self.media.unroute_joined(lender_id);
        for (call_id, peer_id, is_host) in [(host_id, lender_id, true), (lender_id, host_id, false)]
        {
            if ended == Some(call_id) {
                continue;
            }
            let Some((leg, owner, from_tag, instance)) = self.calls.get(call_id).map(|call| {
                (
                    *call.caller_leg(),
                    call.owner,
                    call.from_tag.clone(),
                    call.instance,
                )
            }) else {
                continue;
            };
            let restored = match surrendered.as_ref() {
                Some(surrendered) => self.restore_from(call_id, &leg, surrendered, is_host).await,
                None => false,
            };
            // A call deleted while it was put back is gone, not unrestorable: no report, nothing to
            // delete.
            if !restored
                && self
                    .calls
                    .get(call_id)
                    .is_none_or(|call| call.instance != instance)
            {
                continue;
            }
            if !restored {
                tracing::error!(
                    target: "siphon_rtp::media",
                    call_id,
                    "the end of a join could not put the call back on its own media path; the call \
                     carries no media until it is deleted"
                );
                // Neither Joined nor Lent any more (the registry no longer says so), and no
                // pipeline of its own: the kind that relays nothing.
                if let Some(mut call) = self.calls.get_mut(call_id) {
                    self.set_pipeline(&mut call, PipelineKind::Passthrough);
                }
                self.end_x3_of_stopped_call_locked(call_id).await;
                stopped.push(call_id.to_string());
            }
            let reported = if restored {
                reason
            } else {
                JoinEndReason::Error
            };
            self.push_event(
                owner,
                Event::JoinEnded {
                    call_id: call_id.to_string(),
                    from_tag,
                    peer_call_id: peer_id.to_string(),
                    reason: reported,
                },
            );
        }
        stopped
    }

    /// Put `call_id` back on a pipeline of its own from what the join's relay surrendered.
    async fn restore_from(
        &self,
        call_id: &str,
        leg: &Leg,
        surrendered: &SurrenderedCall,
        is_host: bool,
    ) -> bool {
        // Party A is the host's leg, party B the lender's: each direction's ingress carries the
        // party's gate and latch, and the direction going out the other way its destination.
        let (secure, gate_index, toward_party) = if is_host {
            (surrendered.near_leg.clone(), 0, 1)
        } else {
            (surrendered.far_leg.clone(), 1, 0)
        };
        let held = &surrendered.held[gate_index];
        let held_toward = &surrendered.held[toward_party];
        let destination = held_toward.destination;
        // The party's RTCP port, where the relay's own RTCP was going (the address its RTCP last
        // came from), so the `BYE` goes where the reports did.
        let rtcp_destination = held_toward.rtcp.map(|(_, destination)| destination);
        // The party sees the relay's stream end and the call's own begin (RFC 3550 §6.3.7).
        let wire = {
            let ssrc = Some(surrendered.held[toward_party].next.ssrc);
            match secure.as_ref().map(|leg| leg.lock()) {
                Some(Ok(mut guard)) => goodbye_wire(ssrc, Some(&mut guard)),
                Some(Err(_)) => None,
                None => goodbye_wire(ssrc, None),
            }
        };
        if let Some(wire) = wire {
            self.send_goodbye_wire(leg, (destination, rtcp_destination), &wire)
                .await;
        }
        self.put_back_on_local_pipeline(
            call_id,
            leg,
            Restored {
                secure,
                gate: surrendered.gates[gate_index].1,
                latch: held.taps.latch.clone(),
                destination,
                dtmf_blocked: surrendered.dtmf_blocked[gate_index],
            },
        )
        .await
    }

    /// Rebuild `call_id`'s own single-leg media pipeline on its endpoint and hand it the leg: the
    /// gate, latch and destination are installed before its first packet, the key is re-delivered
    /// (through the DTLS bridge for a browser, so the association is untouched, RFC 8842 §5.5), the
    /// ICE selection is replayed (RFC 8445 §12) and the call's interceptions follow. The caller holds
    /// the interception sessions lock.
    pub(super) async fn put_back_on_local_pipeline(
        &self,
        call_id: &str,
        leg: &Leg,
        restored: Restored,
    ) -> bool {
        let endpoint = leg.rtp.id;
        // The relay carried a leg's separate RTCP port (`join_leg/host_rtcp.rs`) and its actor is
        // gone: the port is parked, as `conference_seat` parks one, so nothing of it is routed to
        // an actor that no longer exists. The pipeline built below takes the port over if it
        // handles RTCP on it.
        if let Some(rtcp) = leg.rtcp {
            if let Err(error) = self.datapath.install_flow(rtcp.id, FlowAction::Drop) {
                tracing::warn!(target: "siphon_rtp::media", call_id, %error, "a call leaving a join could not park its RTCP port");
            }
        }
        let Some(instance) = self.calls.get_mut(call_id).map(|mut call| {
            self.set_pipeline(&mut call, PipelineKind::Passthrough);
            // A single-leg pipeline is built from a call with no far codec, and records it after.
            call.far_codec = None;
            call.instance
        }) else {
            return false;
        };
        // ICE runs per leg (RFC 8445): the leg's own endpoint says, not the call's credentials.
        let ice = self.runs_ice(endpoint);
        // The call's decoded recordings (the same files) go on the actor as it is built, before its
        // first packet, as the gate, the latch and the DTMF block do.
        let mut sinks = self.recording_sinks_to_carry(call_id).await;
        let recorded = !sinks.is_empty();
        // The WebSocket tees (the same connections) and the SIPREC raw tees go on it the same way.
        let (tee_sinks, raw_tees) = self.native_tee_taps(call_id).await;
        let teed = !tee_sinks.is_empty();
        sinks.extend(tee_sinks);
        // The call's pcap capture goes on the actor the same way: the same files from its first packet.
        let captured = self.capture_to_carry(call_id).await;
        let captured_on_actor = captured.is_some();
        self.join_carry.insert(
            call_id.to_string(),
            CarriedIngress {
                endpoint,
                gate: restored.gate,
                latch: restored.latch,
                destination: restored.destination,
                dtmf_blocked: restored.dtmf_blocked,
                peer_dtmf_blocked: false,
                sinks: Mutex::new(sinks),
                raw_tees,
                capture: Mutex::new(captured),
            },
        );
        let held = self
            .hold_in_userspace_owned(call_id, PromotionReason::MediaOp, PromoteMode::Processing)
            .await;
        // Never left behind for a later build to pick up.
        self.join_carry.remove(call_id);
        #[cfg(test)]
        self.join_pause.at(super::JoinPoint::BeforeHold).await;
        // The call may have been deleted while its pipeline was built (its teardown found no actor
        // yet): the actor just built belongs to nothing, so it stops here.
        let current = self.calls.get(call_id).map(|call| call.instance);
        if current != Some(instance) {
            // Only a call that is gone owns no actor: one created again under the id has its own,
            // which is not this one to stop.
            if current.is_none() {
                self.media.stop(call_id).await;
            }
            return false;
        }
        if let Err(reason) = held {
            tracing::error!(target: "siphon_rtp::media", call_id, %reason, "a call leaving a join could not be given a pipeline");
            return false;
        }
        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.far_codec = call.near_codec.clone();
            self.set_pipeline(&mut call, PipelineKind::Media);
        }
        if let Some(secure) = restored.secure {
            if let Err(reason) = self.key_anchor(call_id, endpoint, secure) {
                tracing::error!(target: "siphon_rtp::media", call_id, reason, "a call leaving a join could not be re-keyed");
                return false;
            }
        }
        if ice {
            self.follow_ice_selection(endpoint);
        }
        // What the call carried through the join: the block was installed with the actor, the
        // decoded recordings (the same files) are put on it.
        if restored.dtmf_blocked {
            if let Some(mut call) = self.calls.get_mut(call_id) {
                call.promotion_reasons.insert(PromotionReason::DtmfBlock);
            }
        }
        if recorded {
            if let Some(mut call) = self.calls.get_mut(call_id) {
                call.promotion_reasons
                    .insert(PromotionReason::AudioRecording);
            }
        }
        if teed {
            if let Some(mut call) = self.calls.get_mut(call_id) {
                call.promotion_reasons.insert(PromotionReason::WsTee);
            }
        }
        if captured_on_actor {
            if let Some(mut call) = self.calls.get_mut(call_id) {
                call.promotion_reasons.insert(PromotionReason::Capture);
            }
            // Already on the actor: the answer carry below leaves it there instead of taking the
            // taps off and putting them on again.
            self.note_capture_carried(call_id);
        }
        self.carry_x3_across_answer_locked(call_id).await;
        self.forget_capture_carried(call_id);
        true
    }

    /// The end-of-call quality a call reports for its own leg while its leg is lent: the host's relay
    /// measured it, so the lender reads its party's direction out of the host's actor.
    pub(in crate::engine) async fn lent_quality(
        &self,
        call_id: &str,
        timeout: std::time::Duration,
    ) -> Option<FinalCallQuality> {
        let host = self.joins.pair_of(call_id).map(|(host, _)| host)?;
        let relay = self.media.final_quality(&host, timeout).await?;
        // The lender is party B: its ingress is the relay's B→A, what it is sent the relay's A→B.
        Some(FinalCallQuality {
            a_to_b: relay.b_to_a,
            b_to_a: relay.a_to_b,
        })
    }
}
