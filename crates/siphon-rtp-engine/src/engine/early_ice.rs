//! Answering the connectivity checks an ICE far party sends before its answer arrives.
//!
//! The offer presents the engine's ICE credentials to the far party, and a browser starts checking
//! the moment it holds them, which is before its 200 OK reaches the controller and before `answer`.
//! RFC 8445 §7.3 has an agent answer a check without knowing the peer's candidates, authenticated
//! with its **own** password (§7.3.1.1); a source the SDP never carried is a peer-reflexive
//! candidate (§7.3.1.3). Dropping those checks costs the browser its pair until a retransmission
//! after the answer, and a TURN-relayed browser may have nothing else to try.
//!
//! The pre-answer phase is respond-only, under ICE-lite and the full agent alike: the checks are
//! answered and remembered, and nothing else. No source is latched, no pair nominated, and no check
//! counts as activity (so an unanswered call still meets its setup timeout), and the far endpoint's
//! flow stays the pre-answer `Drop`, so no media relays and a Binding response installs no flow.

use siphon_rtp_datapath::{Datapath, IceAgentMode, IceConfig};

use crate::ice::driver::{AgentOutcome, EarlyCheck};
use crate::ice::IceCredentials;

use super::{Engine, Leg};

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Arm the far leg's endpoints to answer checks before the answer, with the credentials the
    /// offer advertised to that party.
    ///
    /// The datapath's responder answers and *latches*, and a latch is the one thing nothing may do
    /// before the answer, so the endpoints are put in forward-only mode instead: the datapath hands
    /// the STUN to the engine, which answers it ([`Engine::drive_early_ice`]) and remembers the
    /// authenticated sources with the ufrag each claimed. `arm_answer_ice` then hands them to the
    /// agent (full), or adopts the nominated one that named the answer's ufrag (lite).
    ///
    /// Nothing is armed without credentials, or for a leg `ice: remove` took ICE off: that party
    /// was never given them. Undone by the answer or, if none comes, with the call's teardown.
    pub(super) fn arm_early_ice(
        &self,
        call_id: &str,
        far: &Leg,
        credentials: Option<&IceCredentials>,
        far_ice_removed: bool,
    ) {
        let Some(credentials) = credentials.filter(|_| !far_ice_removed) else {
            return;
        };
        let config = IceConfig {
            local_ufrag: credentials.ufrag.clone(),
            local_pwd: credentials.pwd.clone(),
        };
        for endpoint in far.endpoint_ids() {
            // The full agent offered, so it controls; ICE-lite is always controlled (§6.1.1).
            self.early_ice.arm_early(
                endpoint,
                call_id,
                &credentials.ufrag,
                &credentials.pwd,
                self.ice_agents.is_some(),
            );
            self.datapath.set_ice_agent(
                endpoint,
                config.clone(),
                IceAgentMode::ForwardOnly,
                self.early_ice.events(),
            );
        }
    }

    /// Answer the early checks queued so far. Driven on the same sub-second tick as the full agents
    /// (`drive_ice_agents`), so under ICE-lite too.
    pub(super) async fn drive_early_ice(&self, now_ms: u64) {
        // Only the answers: gathered allocations run under the full agent, which drives its own.
        for outcome in self.early_ice.drain_events(now_ms) {
            if let AgentOutcome::Send {
                endpoint,
                dst,
                datagram,
            } = outcome
            {
                if let Err(error) = self.datapath.send(endpoint, dst, &datagram).await {
                    tracing::debug!(
                        target: "siphon_rtp::media",
                        ?endpoint, %dst, %error,
                        "failed to answer an early ICE check"
                    );
                }
            }
        }
    }

    /// The source and priority an ICE-lite far leg adopts at its answer, from what its early checks
    /// remembered (RFC 8445 §7.3.1.5): the nominating check with the highest priority (§8.1.1) among
    /// those that claimed the ufrag the answer carries and were authenticated under the engine
    /// credentials in force now. A check for another session, or under rotated credentials, adopts
    /// nothing.
    pub(super) fn early_nominated_source(
        held: &[EarlyCheck],
        local: &IceCredentials,
        remote_ufrag: &str,
    ) -> Option<(std::net::SocketAddr, u32)> {
        held.iter()
            .filter(|check| {
                check.nominating
                    && check.remote_ufrag == remote_ufrag
                    && check.local.ufrag == local.ufrag
                    && check.local.pwd == local.pwd
            })
            .max_by_key(|check| check.priority)
            .map(|check| (check.source, check.priority))
    }
}
