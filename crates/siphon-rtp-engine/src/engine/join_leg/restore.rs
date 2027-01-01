//! Taking a failed join back: after the commit point an internal failure stops the relay and puts
//! each call back on a media path of its own from the legs already held, or says plainly which call
//! has to be deleted.

use std::sync::{Arc, Mutex};

use siphon_rtp_datapath::{Datapath, FlowAction};
use siphon_rtp_proto::CmdResult;
use siphon_rtp_srtp::leg::SecureLeg;

use super::super::{error_result, unknown_call, Engine, PipelineKind, PromotionReason};
use super::plan::LegRead;
use super::{unjoin, Surrendered};

/// A party's leg as a commit holds it, to put it back with.
pub(super) struct HeldLeg<'a> {
    pub(super) read: &'a LegRead,
    pub(super) key: Option<Arc<Mutex<SecureLeg>>>,
    pub(super) taken: &'a Surrendered,
    pub(super) remote: std::net::SocketAddr,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// An internal failure after the commit point: stop the relay, put each call back on its own
    /// media path from the legs already held, or say plainly which call has to be deleted. `gone` is
    /// a call that no longer exists: nothing is put back for it. A call that cannot be put back loses
    /// its interceptions loudly, never silently.
    pub(super) async fn unwind_commit(
        &self,
        reason: &str,
        host: HeldLeg<'_>,
        lent: HeldLeg<'_>,
        gone: Option<&str>,
        registration: Option<tokio::task::Id>,
        stopped: &mut Vec<String>,
    ) -> CmdResult {
        // Nothing may run beside the pipelines that go back.
        // Only the actor this join registered, by identity: a call deleted and created again under
        // the same id owns its own actor, which is not ours to stop.
        if let Some(registration) = registration {
            self.media
                .stop_registration(&host.read.call_id, registration)
                .await;
        }
        let lent_back = if gone == Some(lent.read.call_id.as_str()) {
            true
        } else {
            self.put_back_on_local_pipeline(
                &lent.read.call_id,
                &lent.read.seat.leg,
                unjoin::Restored {
                    secure: lent.key,
                    gate: lent.taken.gate,
                    latch: lent.taken.latch.clone(),
                    destination: lent.remote,
                    dtmf_blocked: lent.taken.dtmf_blocked,
                },
            )
            .await
        };
        let host_back = if gone == Some(host.read.call_id.as_str()) {
            true
        } else if host.read.seat.single_leg {
            self.put_back_on_local_pipeline(
                &host.read.call_id,
                &host.read.seat.leg,
                unjoin::Restored {
                    secure: host.key,
                    gate: host.taken.gate,
                    latch: host.taken.latch.clone(),
                    destination: host.remote,
                    dtmf_blocked: host.taken.dtmf_blocked,
                },
            )
            .await
        } else if host.read.kernel_relay {
            // The peer was not released, and the flows the call relayed with are known: take them back.
            self.reinstall_kernel_relay(&host).await
        } else {
            // A relay between two actors-owned or bridge-owned legs cannot be rebuilt from the legs
            // held: its bridge flows are gone.
            false
        };
        for (read, back) in [(host.read, host_back), (lent.read, lent_back)] {
            if !back {
                stopped.push(read.call_id.clone());
                self.end_x3_of_stopped_call_locked(&read.call_id).await;
            }
        }
        if let Some(gone) = gone {
            tracing::warn!(target: "siphon_rtp::media", call_id = gone, reason, "join_leg: a call ended during the join");
            return if host_back && lent_back {
                unknown_call(gone)
            } else {
                error_result(
                    "join_leg",
                    &format!(
                        "internal: call {gone} ended during the join and the other call's media path is stopped, delete it"
                    ),
                )
            };
        }
        let undone = match (host_back, lent_back) {
            (true, true) => "both calls are back on their own pipelines".to_string(),
            (false, true) => format!(
                "the host call's media path is stopped, delete call {}",
                host.read.call_id
            ),
            (true, false) => format!(
                "the lent call's media path is stopped, delete call {}",
                lent.read.call_id
            ),
            (false, false) => "both calls' media paths are stopped, delete both calls".to_string(),
        };
        error_result("join_leg", &format!("internal: {reason}; {undone}"))
    }

    /// Put a kernel-relayed call back as the join found it. Without a hold the flows it had go back
    /// into the kernel. A call that was held in userspace (a DTMF block, an interception, a recording, a tee, a
    /// subscription) never gets
    /// a `Forward` rule, which would relay a blocked telephone-event (RFC 4733) or an untapped packet
    /// verbatim: its RTP endpoints are dropped first, the relay-only actor is built from the stored
    /// flows with the block, the gate, the learned latch (`taken`), the interception taps and the
    /// attachments already on it, and only then do the endpoints redirect to it (docs/security-and-nat.md). `false` when
    /// that cannot be done; every RTP endpoint of the call then drops, nothing is relayed.
    pub(super) async fn reinstall_kernel_relay(&self, host: &HeldLeg<'_>) -> bool {
        let read = host.read;
        let blocked = host.taken.dtmf_blocked_legs;
        let intercepted = self.x3_sessions.contains_key(read.call_id.as_str());
        // A recording, a tee, a capture or a SIPREC subscription was fed by the relay-only actor the
        // call had, and goes on a new one the same way (`carry_relay_restore`).
        let attached = self.calls.get(read.call_id.as_str()).is_some_and(|call| {
            call.promotion_reasons.iter().any(|reason| {
                matches!(
                    reason,
                    PromotionReason::AudioRecording
                        | PromotionReason::WsTee
                        | PromotionReason::Capture
                )
            })
        }) || self
            .subscriptions
            .get(read.call_id.as_str())
            .is_some_and(|list| !list.is_empty());
        let held = intercepted || blocked.contains(&true) || attached;
        let flows = &read.seat.relay_flows;
        let mut all = true;
        if held {
            for (endpoint, _) in flows {
                if let Err(error) = self.datapath.install_flow(*endpoint, FlowAction::Drop) {
                    tracing::error!(target: "siphon_rtp::media", call_id = read.call_id, %error, "join_leg: a relay endpoint could not be closed");
                    all = false;
                }
            }
            all = all && self.restore_held_relay(host, intercepted, blocked).await;
            if all {
                // The relay's RTP endpoints redirect to the actor; its RTCP rules go back as they were.
                for (endpoint, action) in flows.iter().skip(2) {
                    if let Err(error) = self.datapath.install_flow(*endpoint, *action) {
                        tracing::error!(target: "siphon_rtp::media", call_id = read.call_id, %error, "join_leg: a kernel relay flow could not be installed again");
                        all = false;
                    }
                }
            }
        } else {
            for (endpoint, action) in flows {
                if let Err(error) = self.datapath.install_flow(*endpoint, *action) {
                    tracing::error!(target: "siphon_rtp::media", call_id = read.call_id, %error, "join_leg: a kernel relay flow could not be installed again");
                    all = false;
                }
            }
        }
        if !all {
            // Nothing is relayed for a call reported stopped, never a half-installed relay.
            for (endpoint, _) in flows {
                let _ = self.datapath.install_flow(*endpoint, FlowAction::Drop);
            }
            return false;
        }
        if intercepted {
            // The capture is already on the actor the call was put back on.
            self.carry_x3_keeping_capture_locked(&read.call_id).await;
        }
        // A release that ended an interception while the claim was held left the pipeline to this
        // join (`demote_if_idle`): settle it now that the call is its own again.
        self.demote_if_idle_owned(&read.call_id).await;
        true
    }

    /// The relay-only actor of a held two-party host, built from its stored flows with its holds on it
    /// before it registers. `false` when a hold cannot be put on it (its capture), in which case no
    /// actor is built and no endpoint is redirected.
    async fn restore_held_relay(
        &self,
        host: &HeldLeg<'_>,
        intercepted: bool,
        blocked: [bool; 2],
    ) -> bool {
        let read = host.read;
        if let Some(mut call) = self.calls.get_mut(&read.call_id) {
            call.promotion_reasons.retain(|reason| {
                !matches!(reason, PromotionReason::X3 | PromotionReason::DtmfBlock)
            });
            if intercepted {
                call.promotion_reasons.insert(PromotionReason::X3);
            }
            if blocked.contains(&true) {
                call.promotion_reasons.insert(PromotionReason::DtmfBlock);
            }
            self.set_pipeline(&mut call, PipelineKind::Passthrough);
        } else {
            return false;
        }
        if !self.carry_relay_restore(&read.call_id, host, blocked).await {
            tracing::error!(target: "siphon_rtp::media", call_id = read.call_id, "join_leg: a two-party host's capture could not be put back");
            return false;
        }
        let promoted = self.promote_passthrough(&read.call_id).await;
        self.join_carry.remove(read.call_id.as_str());
        if let Err(reason) = promoted {
            tracing::error!(target: "siphon_rtp::media", call_id = read.call_id, reason, "join_leg: a two-party host could not be relayed again");
            return false;
        }
        #[cfg(test)]
        self.join_pause.at(super::JoinPoint::InHold).await;
        true
    }

    /// The lender after the host's owner failed to answer: back on its own pipeline from the leg held.
    pub(super) async fn restore_lent_after_failure(
        &self,
        lender_id: &str,
        lent: &LegRead,
        taken: Surrendered,
        remote: std::net::SocketAddr,
    ) -> bool {
        self.put_back_on_local_pipeline(
            lender_id,
            &lent.seat.leg,
            unjoin::Restored {
                secure: taken.secure.map(|leg| Arc::new(Mutex::new(leg))),
                gate: taken.gate,
                latch: taken.latch,
                destination: remote,
                dtmf_blocked: taken.dtmf_blocked,
            },
        )
        .await
    }
}
