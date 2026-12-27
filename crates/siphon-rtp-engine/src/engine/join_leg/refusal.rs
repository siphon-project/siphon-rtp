//! The verbs a joined call answers, and the one it refuses by name.

use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::{CmdResult, Command};

use super::super::dispatch::{command_call_id, command_name};
use super::super::{error_result, ClientId, Engine};

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The refusal for a verb a joined call (host or lender) cannot take, or `None` when the command
    /// is not addressed to such a call or is one it answers: `delete`, `query`, `ice_candidate`,
    /// `attach_x3` / `detach_x3` (an interception follows the leg), the join verbs themselves (which
    /// answer their own refusals), `checkpoint` (refused by the call's kind, which names it) and the
    /// `stop_*` verbs that only end something.
    ///
    /// Every other verb would rebuild the media path the join's relay owns, so it answers
    /// `<verb>: call-joined: ... (joined with <peer call id>)`. `answer_local` and `reoffer` are in
    /// that set: a controller tests against this token (a re-answer of a lent call would free the
    /// endpoint the join uses).
    pub(in crate::engine) fn joined_call_refusal(
        &self,
        client: ClientId,
        command: &Command,
    ) -> Option<CmdResult> {
        let call_id = command_call_id(command)?;
        if command.is_conference() {
            return None;
        }
        let peer = self.joins.peer_of(call_id)?.peer;
        if !self
            .calls
            .get(call_id)
            .is_some_and(|call| call.admits(client, call_id))
        {
            return None;
        }
        let allowed = matches!(
            command,
            Command::Delete { .. }
                | Command::Query { .. }
                | Command::IceCandidate { .. }
                | Command::AttachX3 { .. }
                | Command::DetachX3 { .. }
                | Command::JoinLeg { .. }
                | Command::UnjoinLeg { .. }
                | Command::Checkpoint { .. }
        );
        if allowed {
            return None;
        }
        Some(error_result(
            command_name(command),
            &format!(
                "call-joined: the call's leg is joined with another call's in one relay, which \
                 owns its media; unjoin_leg first (joined with {peer})"
            ),
        ))
    }
}
