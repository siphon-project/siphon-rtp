//! A `reoffer` of a call the engine answered itself (no far leg, not joined): what it must keep of
//! the DTLS association its caller leg is keyed under, and the egress gate the answered direction
//! implies.

use siphon_rtp_datapath::{Datapath, EndpointId};
use siphon_rtp_proto::CmdResult;

use crate::sdp;

use super::super::join_leg::reoffer::AssociationRefusal;
use super::super::{error_result, ClientId, Engine, PipelineKind};
use super::{Party, ReofferState};

/// The refusal of a single-leg call's re-offer that asks for another DTLS association.
pub(in crate::engine) const DTLS_CHANGED: &str = "reoffer-dtls-changed";
/// The refusal of a single-leg re-offer whose direction the media pipeline could not be told.
pub(in crate::engine) const GATE_UNDELIVERED: &str = "reoffer-gate-undelivered";

/// How long a direction change waits for room in the media actor's mailbox.
const DELIVERY_WAIT: std::time::Duration = std::time::Duration::from_millis(500);

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Why a re-offer of a single-leg call cannot be taken on the DTLS association its caller leg is
    /// keyed under, or `None` (no such association, or the re-offer restates it). There is no
    /// re-handshake here, so the answer can only restate the engine's identity: a re-offer that
    /// carries another certificate fingerprint (RFC 8842 §3.1), swaps the roles (RFC 5763 §5; RFC
    /// 4145 §4.1 forbids active/active and passive/passive), or no longer offers DTLS-SRTP at all
    /// (plain RTP or SDES, RFC 5764) is refused by name, before anything is reserved or written.
    /// `actpass` and a restated role stay accepted.
    pub(in crate::engine) fn single_leg_dtls_refusal(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        sdp_text: &str,
    ) -> Option<CmdResult> {
        if self.joins.peer_of(call_id).is_some() {
            return None;
        }
        let endpoint = {
            let call = self.calls.get(call_id)?;
            if !call.admits(client, call_id)
                || call.from_tag != from_tag
                || call.far.is_some()
                || call.near_dtls.is_some()
            {
                return None;
            }
            call.caller_leg().rtp.id
        };
        let info = sdp::parse(sdp_text).ok()?;
        self.dtls_association_refusal(
            endpoint,
            &info,
            AssociationRefusal {
                verb: "reoffer",
                token: DTLS_CHANGED,
                leg: "the caller's leg",
                // The engine answers no `a=tls-id` on a single-leg call, so there is none to hold
                // the re-offer to.
                compare_tls_id: false,
                require_association: false,
            },
        )
    }

    /// The caller endpoint whose egress gate this re-offer drives, for a single-leg call served by
    /// the media pipeline (not joined: a join's relay is told through its own commit).
    fn single_leg_gated_endpoint(&self, call_id: &str, state: &ReofferState) -> Option<EndpointId> {
        if state.party != Party::Near
            || state.far.is_some()
            || self.joins.peer_of(call_id).is_some()
        {
            return None;
        }
        let call = self.calls.get(call_id)?;
        (call.pipeline == PipelineKind::Media).then(|| call.caller_leg().rtp.id)
    }

    /// Tell the media pipeline of a single-leg call whether its caller receives media under the
    /// direction (and address) the re-offer asks for (RFC 3264 §6.1, §8.4): a `sendonly` or
    /// `inactive` caller, or a zero address on a leg that runs no ICE, stops the egress and a
    /// resume restarts it. Delivered, not offered: a pipeline that cannot take it fails the verb, so
    /// the answer never claims a direction the actor does not apply. Called before the re-offer
    /// writes anything.
    pub(super) async fn deliver_single_leg_gate(
        &self,
        call_id: &str,
        state: &ReofferState,
        info: &sdp::MediaInfo,
    ) -> Result<(), Box<CmdResult>> {
        let Some(endpoint) = self.single_leg_gated_endpoint(call_id, state) else {
            return Ok(());
        };
        let receives = self.leg_receives(info.direction, Some(info.remote_rtp), endpoint);
        let delivered = self
            .media
            .control_within(
                call_id,
                crate::media_pipeline::MediaControl::PeerReceives(receives),
                DELIVERY_WAIT,
            )
            .await;
        if delivered {
            return Ok(());
        }
        tracing::error!(
            target: "siphon_rtp::media",
            call_id,
            "a single-leg call's direction did not reach its media pipeline (no actor, or its mailbox stayed full)"
        );
        Err(Box::new(error_result(
            "re-offer",
            &format!("{GATE_UNDELIVERED}: the media pipeline did not take the new direction; nothing was changed"),
        )))
    }

    /// Undo a re-offer's writes that touch the caller's direction when its answer is an error: the
    /// recorded direction goes back, and so does the pipeline's gate (best effort, logged when it
    /// does not arrive, as the answer is already an error).
    pub(super) fn restore_single_leg_direction(&self, call_id: &str, state: &ReofferState) {
        if state.party != Party::Near {
            return;
        }
        let gated = self.single_leg_gated_endpoint(call_id, state);
        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.near_direction = state.near_direction;
        }
        let Some(endpoint) = gated else { return };
        let receives = self.leg_receives(state.near_direction, state.near.remote_rtp, endpoint);
        if !self.media.control(
            call_id,
            crate::media_pipeline::MediaControl::PeerReceives(receives),
        ) {
            tracing::error!(
                target: "siphon_rtp::media",
                call_id,
                "a refused re-offer's direction could not be put back on the media pipeline"
            );
        }
    }
}
