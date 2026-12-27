//! Ending a join: `unjoin_leg`, the end of either call, and putting each call back on a pipeline of
//! its own with the association, gate and latch the join's relay had in force.

use std::sync::{Arc, Mutex};

use siphon_rtp_datapath::{Datapath, EndpointId, SourceFilter};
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
}

/// A call's leg as the join's relay (or a failed commit) hands it back.
pub(super) struct Restored {
    /// The leg's SRTP contexts: its DTLS key (re-delivered through the bridge) or its SDES key.
    pub(super) secure: Option<Arc<Mutex<SecureLeg>>>,
    pub(super) gate: SourceFilter,
    pub(super) latch: SymmetricLatch,
    pub(super) destination: std::net::SocketAddr,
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
        let _changing = self.x3_sessions.lock.lock().await;
        let Some((host, lender)) = self.joins.take_pair(call_id) else {
            return error_result(
                "unjoin_leg",
                &"join-leg-not-joined: the call is not the host of a join",
            );
        };
        self.dissolve_locked(&host, &lender, None, JoinEndReason::Unjoined)
            .await;
        ok_empty()
    }

    /// The call `call_id` ends (deleted, or reaped): end the join it is part of first, so the other
    /// call goes back to its own pipeline before this one is freed, and tell its owner why. A call
    /// that is not joined is a no-op, so the hook is safe in every teardown path.
    pub(in crate::engine) async fn end_join_of(&self, call_id: &str, reason: JoinEndReason) {
        if self.joins.peer_of(call_id).is_none() {
            return;
        }
        let _changing = self.x3_sessions.lock.lock().await;
        let Some((host, lender)) = self.joins.take_pair(call_id) else {
            return;
        };
        self.dissolve_locked(&host, &lender, Some(call_id), reason)
            .await;
    }

    /// End the join of `host_id` and `lender_id`, whose registry entries the caller has taken. The
    /// caller holds the interception sessions lock. `ended` names the call that is going away (it is
    /// not restored); every other call goes back to a local pipeline.
    pub(super) async fn dissolve_locked(
        &self,
        host_id: &str,
        lender_id: &str,
        ended: Option<&str>,
        reason: JoinEndReason,
    ) {
        // Held until the end, so a second join cannot start on either call while they are put back.
        let _hold = (
            self.joins.claims.insert(host_id.to_string(), ()),
            self.joins.claims.insert(lender_id.to_string(), ()),
        );
        let surrendered = self.media.surrender(host_id).await;
        for (call_id, peer_id, is_host) in [(host_id, lender_id, true), (lender_id, host_id, false)]
        {
            if ended == Some(call_id) {
                continue;
            }
            let Some((leg, owner, from_tag)) = self
                .calls
                .get(call_id)
                .map(|call| (*call.caller_leg(), call.owner, call.from_tag.clone()))
            else {
                continue;
            };
            let restored = match surrendered.as_ref() {
                Some(surrendered) => self.restore_from(call_id, &leg, surrendered, is_host).await,
                None => false,
            };
            if !restored {
                tracing::error!(
                    target: "siphon_rtp::media",
                    call_id,
                    "the end of a join could not put the call back on its own media path; the call \
                     carries no media until it is deleted"
                );
                self.end_x3_of_stopped_call(call_id).await;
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
        self.joins.claims.remove(host_id);
        self.joins.claims.remove(lender_id);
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
        let destination = surrendered.held[toward_party].destination;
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
            self.send_goodbye_wire(leg, destination, &wire).await;
        }
        self.put_back_on_local_pipeline(
            call_id,
            leg,
            Restored {
                secure,
                gate: surrendered.gates[gate_index].1,
                latch: held.taps.latch.clone(),
                destination,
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
        let Some(ice) = self.calls.get_mut(call_id).map(|mut call| {
            call.pipeline = PipelineKind::Passthrough;
            // A single-leg pipeline is built from a call with no far codec, and records it after.
            call.far_codec = None;
            call.ice.is_some()
        }) else {
            return false;
        };
        self.join_carry.insert(
            call_id.to_string(),
            CarriedIngress {
                endpoint,
                gate: restored.gate,
                latch: restored.latch,
                destination: restored.destination,
            },
        );
        let held = self
            .hold_in_userspace(call_id, PromotionReason::MediaOp, PromoteMode::Processing)
            .await;
        // Never left behind for a later build to pick up.
        self.join_carry.remove(call_id);
        if let Err(reason) = held {
            tracing::error!(target: "siphon_rtp::media", call_id, %reason, "a call leaving a join could not be given a pipeline");
            return false;
        }
        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.far_codec = call.near_codec.clone();
            call.pipeline = PipelineKind::Media;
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
        self.carry_x3_across_answer_locked(call_id).await;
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
