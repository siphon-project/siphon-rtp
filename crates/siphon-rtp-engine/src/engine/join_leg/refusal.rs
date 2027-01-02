//! The verbs a joined call answers, and the one it refuses by name.

use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::{CmdResult, Command};

use super::super::dispatch::{command_call_id, command_name};
use super::super::{error_result, ClientId, Engine};

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// [`Self::join_verb_guard`] for a verb that a joined call answers ([`Self::carried_while_joined`]):
    /// the join's claim is the hold when the verb arrives on a joined call (the dispatcher took it),
    /// so there is no verb guard to take, and `None` is returned. Any other claim or join refuses.
    #[inline(never)]
    pub(in crate::engine) fn carried_verb_guard(
        &self,
        call_id: &str,
    ) -> Result<Option<super::VerbGuard<'_>>, String> {
        match self.join_verb_guard(call_id) {
            Ok(guard) => Ok(Some(guard)),
            Err(_) if self.joins.peer_of(call_id).is_some() && self.joins.is_claimed(call_id) => {
                Ok(None)
            }
            Err(reason) => Err(reason),
        }
    }

    /// The hold every verb that can rebuild a call's media path keeps on its call, from the top of
    /// the dispatch to its end (through every install and the carry that follows): every verb that
    /// names a call except the ones a joined call answers (`delete`, `query`, `ice_candidate`,
    /// `attach_x3`, `detach_x3`, the join verbs and `checkpoint`) and the conference verbs other than
    /// `conference_seat`, which have their own seat claim. A join and such a verb can therefore never overlap: a join that
    /// arrives meanwhile answers `join-leg-busy`, and a verb that arrives on a claimed or joined
    /// call is refused `call-joined` before it changes anything. A `reoffer` of a joined call holds
    /// the join's claim on both calls instead (it is answered, see [`Self::joined_call_refusal`]).
    /// A caller that is not the call's
    /// owner is passed on unguarded: the verb answers it `unknown call`, as for any call. The error
    /// is the refusal's reason.
    pub(in crate::engine) fn join_dispatch_guard(
        &self,
        client: ClientId,
        command: &Command,
    ) -> Result<Option<super::DispatchHold<'_>>, String> {
        let Some(call_id) = Self::joined_call_id(command) else {
            return Ok(None);
        };
        if command.is_conference() || Self::answers_when_joined(command) {
            return Ok(None);
        }
        if self
            .calls
            .get(call_id)
            .is_some_and(|call| !call.admits(client, call_id))
        {
            return Ok(None);
        }
        // The one verb a joined call answers that rebuilds nothing but still writes both calls and
        // tells the relay: it holds the join's own claim, so the end of the join waits for it.
        if matches!(command, Command::Reoffer { .. }) || Self::carried_while_joined(command) {
            match self.joins.claim_joined(call_id) {
                super::JoinedClaim::Held(claim) => {
                    return Ok(Some(super::DispatchHold::Joined(claim)))
                }
                super::JoinedClaim::Busy => {
                    return Err(
                        "join-leg-busy: another operation holds one of the joined calls; \
                                retry"
                            .to_string(),
                    )
                }
                super::JoinedClaim::NotJoined => {}
            }
        }
        self.join_verb_guard(call_id)
            .map(|guard| Some(super::DispatchHold::Verb(guard)))
    }

    /// The call a command addresses for the join's gates: [`command_call_id`], and the call of the
    /// two capture verbs, which the other gates leave to the capture's own refusals.
    fn joined_call_id(command: &Command) -> Option<&str> {
        match command {
            Command::StartCapture(start) => Some(&start.call_id),
            Command::StopCapture(stop) => Some(&stop.call_id),
            other => command_call_id(other),
        }
    }

    /// The verbs that start, stop or change what a join carries (a decoded recording, the DTMF
    /// block, a WebSocket tee, a SIPREC subscription, a pcap capture): a joined call answers them on
    /// the host's relay, where the carried attachments sit, holding the join's claim like `reoffer`
    /// does. A pcap recording, a multi-source recording or tee, a bridge and every other tap stay
    /// `call-joined`.
    fn carried_while_joined(command: &Command) -> bool {
        match command {
            Command::StartCapture(_) | Command::StopCapture(_) => true,
            Command::StopRecording { .. }
            | Command::BlockDtmf { .. }
            | Command::UnblockDtmf { .. }
            | Command::DetachWsTee { .. }
            | Command::SubscribeRequest { .. }
            | Command::SubscribeAnswer { .. }
            | Command::Unsubscribe { .. } => true,
            // A tee fed by several calls holds each of them; a joined call is not a source.
            Command::AttachWsTee {
                additional_sources, ..
            } => additional_sources.is_empty(),
            Command::StartRecording {
                format,
                bitrate_bps,
                additional_sources,
                ..
            } => {
                additional_sources.is_empty()
                    && matches!(
                        super::super::record::decoded_format(
                            format.unwrap_or_default(),
                            *bitrate_bps
                        ),
                        Ok(Some(_))
                    )
            }
            _ => false,
        }
    }

    /// The verbs a joined or claimed call answers (see [`Self::joined_call_refusal`]).
    fn answers_when_joined(command: &Command) -> bool {
        matches!(
            command,
            Command::Delete { .. }
                | Command::Query { .. }
                | Command::IceCandidate { .. }
                | Command::AttachX3 { .. }
                | Command::DetachX3 { .. }
                | Command::JoinLeg { .. }
                | Command::UnjoinLeg { .. }
                | Command::Checkpoint { .. }
        )
    }

    /// The refusal for a verb a joined call (host or lender) cannot take, or `None` when the command
    /// is not addressed to such a call or is one it answers: `delete`, `query`, `ice_candidate`,
    /// `attach_x3` / `detach_x3` (an interception follows the leg), the join verbs themselves (which
    /// answer their own refusals) and `checkpoint` (refused by the call's kind, which names it). The
    /// other `stop_*` verbs are refused with the rest: the tees and prompts they would stop were
    /// released by the join, so there is nothing of the call's own left for them to end.
    ///
    /// A call a join is working on (being made, or being put back) is refused the same way, since
    /// its media owner is changing under it; the refusal then says to retry.
    ///
    /// A decoded `start_recording`, `stop_recording`, `block_dtmf` and `unblock_dtmf` of a joined call
    /// are answered on the host's relay ([`Self::carried_while_joined`]), and so are a WebSocket tee,
    /// a SIPREC subscription and a pcap capture (`start_capture`, `stop_capture`).
    ///
    /// A `reoffer` of a joined call is answered in its restricted form (RFC 3264 §8: it answers its
    /// own party, keeps its own `o=`, ICE and DTLS identity, and changes neither the codec nor the
    /// association). Every other verb would rebuild the media path the join's relay owns, so it
    /// answers `<verb>: call-joined: ... (joined with <peer call id>)`. `answer_local` is in that
    /// set: a controller tests against this token (a re-answer of a lent call would free the
    /// endpoint the join uses).
    pub(in crate::engine) fn joined_call_refusal(
        &self,
        client: ClientId,
        command: &Command,
    ) -> Option<CmdResult> {
        let call_id = Self::joined_call_id(command)?;
        if command.is_conference() {
            return None;
        }
        let peer = self.joins.peer_of(call_id).map(|joined| joined.peer);
        if peer.is_none() && !self.joins.is_claimed(call_id) {
            return None;
        }
        // A claimed id that is not in the table (deleted, or not yet created again) answers like any
        // other verb on an unknown call would not: it is refused, never let through to build a call
        // the join is working on.
        match self.calls.get(call_id) {
            Some(call) if !call.admits(client, call_id) => return None,
            Some(_) => {}
            None => {
                return Some(error_result(
                    command_name(command),
                    &format!("unknown call: {}", super::super::scope::Key(call_id)),
                ))
            }
        }
        if Self::answers_when_joined(command) {
            return None;
        }
        // A re-offer of a joined call is answered in its restricted form (`reoffer.rs`); the claim it
        // takes at the dispatcher refuses it `join-leg-busy` while another operation holds the pair.
        if peer.is_some()
            && (matches!(command, Command::Reoffer { .. }) || Self::carried_while_joined(command))
        {
            return None;
        }
        // The fax verbs name the refusal in their own `fax-` namespace, which their controller tests.
        if matches!(
            command,
            Command::FaxReceive { .. }
                | Command::FaxSend { .. }
                | Command::FaxStop { .. }
                | Command::FaxT38Offer { .. }
                | Command::FaxT38Answer { .. }
                | Command::FaxT38Cancel { .. }
        ) {
            return Some(error_result(
                command_name(command),
                &"fax-call-joined: the call's leg is joined with another call's in one relay; \
                  unjoin_leg first",
            ));
        }
        Some(error_result(
            command_name(command),
            &match peer {
                Some(peer) => format!(
                    "call-joined: the call's leg is joined with another call's in one relay, \
                     which owns its media; unjoin_leg first (joined with {peer})"
                ),
                None => "call-joined: a join_leg is working on the call's media; retry when it \
                         ends"
                    .to_string(),
            },
        ))
    }
}
