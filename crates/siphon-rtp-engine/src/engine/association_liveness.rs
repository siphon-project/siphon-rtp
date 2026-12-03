//! Liveness of a data channel association: noticing that the peer behind it has gone, and ending
//! what rode it.
//!
//! The SCTP stack sends no heartbeats (`rtc-sctp` has none), so the association has no signal of its
//! own. The signals that exist are the transport's:
//!
//! * **DTLS**: the peer's `close_notify` (RFC 5246 §7.2.1), a fatal alert or a record DTLS cannot
//!   read past (RFC 6347 §4.1), or a handshake that ran out of retransmissions. The sweep finds the
//!   leg's ended driver ([`crate::dtls_bridge::DtlsBridge::take_lost_associations`]: state, not an
//!   event, so none is missed and none describes a replaced association) and
//!   [`Engine::drive_association_liveness`] ends the call.
//! * **ICE-lite**: a lite agent sends no consent checks (RFC 7675 §4) but its peer does, about every
//!   5 s (§5.1). No valid Binding request from the validated source for the configured timeout
//!   (default 30 s, RFC 7675 §5.1's expiry) is the peer gone. Counted by the datapath
//!   ([`siphon_rtp_datapath::Datapath::ice_consent_tick`]) on its logical clock.
//! * **Full agent** (`--ice-full`): the same rule on the agent's side
//!   ([`crate::ice::driver::AgentSupervisor::consent_expired`]), on the ICE driver's millisecond
//!   clock, plus the agent's own report that every pair failed (RFC 8445 §8.1.2), which ends the call
//!   through the dead-path reaper.
//!
//! What ends is the data-only call: its channels (each reported `data_channel_closed` with
//! `association_lost`, once, when its driver goes), any phone call riding its association (ended
//! `association_lost` in the CDR and told to its controller with a `media_timeout`), its endpoint and
//! its DTLS association. The controller hears `media_timeout` for the data-only call itself, the same
//! event every other dead call raises, and re-offers when the app comes back: a call whose peer
//! cannot be reached holds a port and a DTLS driver for nothing.

use siphon_rtp_datapath::{Datapath, EndpointId};
use siphon_rtp_proto::MediaTimeoutReason;

use super::{Engine, PipelineKind};

/// The CDR reason of a data-only call whose association was lost.
const ASSOCIATION_LOST: &str = "association_lost";

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The data-only call whose association runs on `endpoint`, if there is one.
    fn data_only_call_at(&self, endpoint: EndpointId) -> Option<String> {
        let call_id = self.endpoint_calls.get(&endpoint)?.value().clone();
        self.calls
            .get(&call_id)
            .is_some_and(|call| call.pipeline == PipelineKind::DataOnly)
            .then_some(call_id)
    }

    /// End `call_id` because its association is lost, once. Returns whether the call was still live.
    async fn end_lost_association(&self, call_id: &str, cause: &str) -> bool {
        let ended = self
            .reap_call(call_id, ASSOCIATION_LOST, MediaTimeoutReason::NoMedia)
            .await;
        if ended {
            tracing::warn!(
                target: "siphon_rtp::media", %call_id, cause,
                "data channel association lost; its channels closed and the call ended"
            );
        }
        ended
    }

    /// One liveness sweep (the daemon runs it once a second, after `advance_clock`): end every
    /// data-only call whose DTLS association ended, and every ICE-lite one whose peer has sent no
    /// valid consent check for `data_channel_liveness_timeout_secs` ticks. Returns the calls ended.
    ///
    /// A leg that never ran ICE has no consent to wait for and is judged by DTLS alone. A leg whose
    /// pair no check has validated yet is still in setup, and the idle and setup reapers own it.
    /// Deterministic: it reads the datapath's logical clock, so tests advance it with
    /// `advance_clock`.
    pub async fn drive_association_liveness(&self) -> Vec<String> {
        let mut ended = Vec::new();
        for endpoint in self.dtls_bridge().take_lost_associations() {
            if let Some(call_id) = self.data_only_call_at(endpoint) {
                if self.end_lost_association(&call_id, "dtls").await {
                    ended.push(call_id);
                }
            }
        }
        let timeout = self.data_channel_settings.liveness_timeout_secs;
        let now = self.datapath.now_ticks();
        // First pass without an await, so no map guard is held across one.
        let silent: Vec<String> = self
            .calls
            .iter()
            .filter(|entry| entry.value().pipeline == PipelineKind::DataOnly)
            .filter(|entry| {
                let endpoint = entry.value().near.rtp.id;
                // The full agent's legs are judged on its own clock ([`Self::drive_ice_agents`]).
                !self
                    .ice_agents
                    .as_ref()
                    .is_some_and(|agents| agents.runs(endpoint))
            })
            .filter(|entry| {
                // `Some(0)`: ICE, but no valid consent from a validated source yet. `None`: no ICE.
                self.datapath
                    .ice_consent_tick(entry.value().near.rtp.id)
                    .is_some_and(|tick| tick > 0 && now.saturating_sub(tick) >= timeout)
            })
            .map(|entry| entry.key().clone())
            .collect();
        for call_id in silent {
            if self
                .end_lost_association(&call_id, "ice_consent_expired")
                .await
            {
                ended.push(call_id);
            }
        }
        ended
    }

    /// The full agent's half of the liveness sweep, on the ICE driver's clock `now_ms`: end every
    /// data-only call whose selected pair has had no consent from its peer for the configured
    /// timeout. Returns the calls ended.
    pub(super) async fn drive_full_agent_liveness(&self, now_ms: u64) -> Vec<String> {
        let Some(agents) = self.ice_agents.clone() else {
            return Vec::new();
        };
        let timeout_ms = self
            .data_channel_settings
            .liveness_timeout_secs
            .saturating_mul(1000);
        let mut ended = Vec::new();
        for endpoint in agents.consent_expired(now_ms, timeout_ms) {
            let Some(call_id) = self.data_only_call_at(endpoint) else {
                continue;
            };
            if self
                .end_lost_association(&call_id, "ice_consent_expired")
                .await
            {
                ended.push(call_id);
            }
        }
        ended
    }
}
