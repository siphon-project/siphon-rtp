//! `asymmetric` across the commands of one call (docs/security-and-nat.md §4 layer 3, "asymmetric").
//!
//! The flag is per leg (rtpengine's semantics): it applies to the leg of the party whose profile
//! carries it, so one call can hold a hop between two engines and a NATed caller or a trunk on its
//! other leg. [`profile_party`] is the one mapping from a command to that leg. A leg is set up off
//! (its party's first profile carries the flag) and stays off for the life of the call. Nothing here
//! changes the call: it checks a command's profile and hands the flag back to a later profile of an
//! off leg's party that omits it, so no later command can bring a learning latch in. It runs before
//! the verb, but only for the controller the call admits and only to refuse or to rewrite the
//! command in flight, never to write the call, so a command that is then rejected leaves no trace;
//! the handlers record the leg when the command succeeds.

use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::{CmdResult, Command, ProfileFlags, ASYMMETRIC_FLAG};

use super::{ClientId, Engine, Party};

fn refusal(reason: &str) -> CmdResult {
    CmdResult::Error {
        reason: reason.to_string(),
    }
}

/// The profile a command carries, and whether it addresses a call that already exists.
fn profile_of(command: &mut Command) -> Option<(Option<&str>, &mut ProfileFlags)> {
    match command {
        Command::Reoffer {
            call_id, profile, ..
        }
        | Command::Answer {
            call_id, profile, ..
        }
        | Command::AnswerLocal {
            call_id, profile, ..
        }
        | Command::OfferFar {
            call_id, profile, ..
        }
        | Command::OfferLocal {
            call_id, profile, ..
        } => Some((Some(call_id.as_str()), profile)),
        // A subscription is send-only (fork.rs adds destinations the call's media sends to; it
        // installs no ingress rule, source gate or latch), so the flag has nothing to change there.
        // The contradiction is still refused, like on every verb that carries a profile.
        Command::Offer { profile, .. }
        | Command::SubscribeRequest { profile, .. }
        | Command::SubscribeAnswer { profile, .. }
        | Command::ConferenceJoin { profile, .. }
        | Command::ConferenceOffer { profile, .. }
        | Command::ForwardJoin { profile, .. }
        | Command::ForwardOffer { profile, .. } => Some((None, profile)),
        Command::AttachWsBridge(siphon_rtp_proto::WsBridgeAttach {
            profile: Some(profile),
            ..
        }) => Some((None, profile)),
        _ => None,
    }
}

/// Which leg of an existing call a command's profile belongs to, and whether this is that leg's
/// first profile (its creation, where `asymmetric` may be set) rather than a later one.
///
/// - `reoffer`: the re-offering party's leg, A's when `from_tag` is the call's A tag, else B's.
///   Never a creation: both legs exist.
/// - `answer`: the answering party's leg. B's (far) when `from_tag` is A's, its first answer being
///   the creation of that leg; A's (near) when the tags come reversed, A answering a re-offer from B.
/// - `answer_local`: A's leg. `offer_local`: A's leg. Both set the leg up with the call, so on an
///   existing call it is never a creation.
/// - `offer_far`: B's leg, which it creates when the call has none yet.
fn profile_party(call: &super::Call, command: &Command) -> Option<(Party, bool)> {
    match command {
        Command::Reoffer { from_tag, .. } => Some((
            if *from_tag == call.from_tag {
                Party::Near
            } else {
                Party::Far
            },
            false,
        )),
        Command::Answer { from_tag, .. } => Some(if *from_tag == call.from_tag {
            (Party::Far, call.to_tag.is_none())
        } else {
            (Party::Near, false)
        }),
        Command::AnswerLocal { .. } | Command::OfferLocal { .. } => Some((Party::Near, false)),
        Command::OfferFar { .. } => Some((Party::Far, call.far.is_none())),
        _ => None,
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Refuse what contradicts a leg's latch policy, and carry the leg's `asymmetric` into a later
    /// profile of its party that omits it.
    ///
    /// - `asymmetric` with `symmetric` on one profile is refused on every verb that carries one.
    /// - On a leg that is off, a `symmetric` profile of its party is refused and an omitting profile
    ///   gets the flag back (re-offer, answer, `answer_local`, `offer_far`, `offer_local`).
    /// - A leg that was set up learning cannot be turned off: its running legs would keep learning
    ///   until something rebuilt them. `asymmetric` belongs on the profile that creates the leg;
    ///   anywhere later it is refused (`asymmetric-after-setup`), for that leg only.
    ///
    /// A fresh `offer` replaces the call, so it starts from its own profile. A command for a call the
    /// client is not admitted to is left to its verb to reject, untouched.
    pub(super) fn settle_latch_policy(
        &self,
        client: ClientId,
        command: &mut Command,
    ) -> Option<CmdResult> {
        let party = {
            let (call_id, profile) = profile_of(command)?;
            if let Err(reason) = crate::media_pipeline::refuse_contradictory_latch_flags(profile) {
                return Some(refusal(&reason));
            }
            let call = self.calls.get(call_id?)?;
            if !call.admits(client, call_id?) {
                return None;
            }
            profile_party(&call, command).map(|(party, creation)| (party, creation, call.latch_off))
        };
        let (party, creation, latch_off) = party?;
        let (_, profile) = profile_of(command)?;
        if latch_off.of(party) {
            if profile.symmetric() {
                return Some(refusal(
                    "asymmetric-conflicts-with-symmetric: this leg is asymmetric (never learns a \
                     source), so a `symmetric` profile of its party contradicts it",
                ));
            }
            if !profile.asymmetric() {
                profile.flags.push(ASYMMETRIC_FLAG.to_string());
            }
        } else if profile.asymmetric() && !creation {
            return Some(refusal(
                "asymmetric-after-setup: this leg was set up learning its peer's source, so it \
                 cannot become asymmetric; set `asymmetric` on the profile that creates the leg",
            ));
        }
        None
    }
}
