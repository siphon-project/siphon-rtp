//! Binding a TURN credential to one call (`turn_tag`, RFC 8656 §21, docs/security-and-nat.md §11).
//!
//! A control verb that carries [`ProfileFlags::turn_tag`] names the call's TURN tag. The tag is
//! gated before the verb runs ([`Engine::turn_tag_gate`]: format, whether another call holds it) and
//! claimed once the verb has succeeded ([`Engine::settle_turn_tag`]), entering the call's endpoints
//! in the [`MediaEndpointRegistry`](crate::media_endpoints::MediaEndpointRegistry) under it. The
//! same settle runs after **every** verb that names a call that holds a tag, so a re-offer, a
//! far-leg delete or a video stream that adds or drops an endpoint is followed by the registry at
//! once; the endpoints leave it with each release and the tag with the call's teardown
//! (`teardown_call_instance`, `finish_call`).
//!
//! The settle binds **the creation of the call the command acted on, and only that one**: a verb that
//! makes a call reports the instance it made ([`note_created_instance`], read back by
//! `Engine::dispatch_noting_instance`), a verb on a live call is read before it runs, and a call-id
//! deleted and made again between the verb and its settle is a different creation, which gets
//! nothing bound and the command an error (`call-replaced`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::{is_valid_turn_tag, CmdResult, Command, ProfileFlags, MAX_TURN_TAG_LEN};

use super::dispatch::{command_call_id, command_name};
use super::Engine;
use crate::media_endpoints::CallBindError;

/// The verbs that honour `turn_tag`: the ones that bring up or change a call's media endpoints.
/// Every other verb that carries a profile refuses the field.
const SUPPORTED_VERBS: &str = "offer, answer, reoffer, answer_local, offer_local and offer_far";

tokio::task_local! {
    /// The creation of the call the running command made, `0` while it has made none.
    static CREATED_INSTANCE: Arc<AtomicU64>;
}

/// A process-unique [`Call::instance`](super::Call::instance), noted for the running command.
pub(super) fn next_call_instance() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let instance = NEXT.fetch_add(1, Ordering::Relaxed);
    note_created_instance(instance);
    instance
}

/// Record, for the command running on this task, the creation (`Call::instance`) it just made.
/// A no-op outside a command (a restore, a test building a call).
pub(super) fn note_created_instance(instance: u64) {
    let _ = CREATED_INSTANCE.try_with(|created| created.store(instance, Ordering::Relaxed));
}

/// Run `future` (a command's dispatch) and return the creation of the call it made, if any.
pub(super) async fn tracking_created_instance<T>(
    future: impl std::future::Future<Output = T>,
) -> (T, Option<u64>) {
    let created = Arc::new(AtomicU64::new(0));
    let output = CREATED_INSTANCE.scope(created.clone(), future).await;
    let instance = created.load(Ordering::Relaxed);
    (output, (instance != 0).then_some(instance))
}

/// The profile a command carries, and whether the command honours its `turn_tag`.
fn command_profile(command: &Command) -> Option<(&ProfileFlags, bool)> {
    match command {
        Command::Offer { profile, .. }
        | Command::Reoffer { profile, .. }
        | Command::Answer { profile, .. }
        | Command::AnswerLocal { profile, .. }
        | Command::OfferFar { profile, .. }
        | Command::OfferLocal { profile, .. } => Some((profile, true)),
        Command::SubscribeRequest { profile, .. }
        | Command::SubscribeAnswer { profile, .. }
        | Command::ConferenceJoin { profile, .. }
        | Command::ConferenceOffer { profile, .. }
        | Command::ForwardJoin { profile, .. }
        | Command::ForwardOffer { profile, .. } => Some((profile, false)),
        Command::AttachWsBridge(siphon_rtp_proto::WsBridgeAttach {
            profile: Some(profile),
            ..
        }) => Some((profile, false)),
        _ => None,
    }
}

/// Whether the verb makes a call (and so replaces a live call of the same id, tag and all).
pub(super) fn creates_call(command: &Command) -> bool {
    matches!(
        command,
        Command::Offer { .. } | Command::AnswerLocal { .. } | Command::OfferLocal { .. }
    )
}

fn refusal(verb: &str, token: &str, detail: &str) -> CmdResult {
    CmdResult::Error {
        reason: format!("{verb}: {token}: {detail}"),
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Check a command's `turn_tag` before it runs, and return the tag the command asks to claim.
    ///
    /// Refused with `turn-tag-unsupported` on a verb that does not honour it (rather than leave a
    /// credential node-wide while its controller believes it bound), `turn-tag-invalid` on a
    /// malformed one, `turn-tag-in-use` when another live call holds it, and `turn-tag-mismatch`
    /// when the call already carries a different tag (a verb that replaces the call is exempt: the
    /// old call and its tag go before the new one claims).
    ///
    /// # Errors
    /// The refusal to return as the command's result.
    pub(super) fn turn_tag_gate(
        &self,
        command: &Command,
    ) -> Result<Option<String>, Box<CmdResult>> {
        // A seat's endpoints belong to the room, not to the call, so a bound credential would lose
        // the call's media the moment it is seated: refused rather than left to fail silently.
        if let Command::ConferenceSeat { call_id, .. } = command {
            if self.media_endpoints.call_tag(call_id).is_some() {
                return Err(Box::new(refusal(
                    command_name(command),
                    "turn-tag-unsupported",
                    "a call bound to a turn_tag cannot be seated in a conference room",
                )));
            }
        }
        let Some((profile, supported)) = command_profile(command) else {
            return Ok(None);
        };
        let Some(tag) = profile.turn_tag.as_deref() else {
            return Ok(None);
        };
        let verb = command_name(command);
        if !supported {
            return Err(Box::new(refusal(
                verb,
                "turn-tag-unsupported",
                &format!("turn_tag is honoured on {SUPPORTED_VERBS} only"),
            )));
        }
        if !is_valid_turn_tag(tag) {
            return Err(Box::new(refusal(
                verb,
                "turn-tag-invalid",
                &format!("turn_tag must be 1 to {MAX_TURN_TAG_LEN} bytes of A-Z a-z 0-9 . _ ~ -"),
            )));
        }
        let Some(key) = command_call_id(command) else {
            return Ok(None);
        };
        if self
            .media_endpoints
            .tag_holder(tag, self.datapath.now_ticks())
            .is_some_and(|holder| holder != key)
        {
            return Err(Box::new(refusal(
                verb,
                "turn-tag-in-use",
                "another call holds this turn_tag, or held it within the retention window",
            )));
        }
        if !creates_call(command)
            && self
                .media_endpoints
                .call_tag(key)
                .is_some_and(|held| held != tag)
        {
            return Err(Box::new(refusal(
                verb,
                "turn-tag-mismatch",
                "the call already carries a different turn_tag",
            )));
        }
        Ok(Some(tag.to_string()))
    }

    /// Follow a command with the call's entry in the TURN registry.
    ///
    /// `claim` is the tag the command asked for ([`Self::turn_tag_gate`]); it is taken only when the
    /// command succeeded, so a refused command (a non-owner's, say) never tags a call it did not
    /// create. `instance` is the creation of the call the command made or acted on: the call is bound
    /// only while it is still that creation, and a call-id that was deleted and made again since gets
    /// nothing (`call-replaced`). Without a claim the call's existing tag is re-read against the call
    /// as it is now: its endpoints replaced. A claim that loses a race for the tag tears the call
    /// down and answers `turn-tag-in-use`: a call the controller believes bound must not run
    /// node-wide.
    pub(super) async fn settle_turn_tag(
        &self,
        verb: &str,
        key: Option<&str>,
        claim: Option<&str>,
        instance: Option<u64>,
        result: CmdResult,
    ) -> CmdResult {
        let Some(key) = key else {
            return result;
        };
        let claim = claim.filter(|_| !matches!(result, CmdResult::Error { .. }));
        let registered = self.media_endpoints.call_registration(key);
        let Some(tag) = claim
            .map(str::to_string)
            .or_else(|| registered.as_ref().map(|(tag, _)| tag.clone()))
        else {
            return result;
        };
        // The creation this settle may bind: the one the command acted on, or, for a re-read, the one
        // the tag is already bound to. Never whatever the call-id names by the time we look.
        let wanted = instance.or(registered.map(|(_, held)| held));
        let live = self.calls.get(key).and_then(|call| {
            (Some(call.instance) == wanted)
                .then(|| (call.instance, call.all_endpoint_ids().collect::<Vec<_>>()))
        });
        let Some((instance, endpoints)) = live else {
            // Gone (its own teardown unbinds it) or replaced (the replacement is not ours to bind).
            return if claim.is_some() {
                refusal(
                    verb,
                    "call-replaced",
                    "the call was replaced or ended while the command ran; nothing was bound",
                )
            } else {
                result
            };
        };
        let now = self.datapath.now_ticks();
        match self
            .media_endpoints
            .bind_call(key, instance, &tag, &endpoints, now)
        {
            Ok(()) => {
                // The call may have been torn down between the read above and the bind: its own
                // teardown unbinds before this bind could have landed, so look again, for this
                // creation only.
                if !self
                    .calls
                    .get(key)
                    .is_some_and(|call| call.instance == instance)
                {
                    self.media_endpoints.unbind_call(key, Some(instance), now);
                    if claim.is_some() {
                        return refusal(
                            verb,
                            "call-replaced",
                            "the call ended while the command ran; nothing was bound",
                        );
                    }
                }
                result
            }
            Err(CallBindError::InUse) => {
                tracing::warn!(
                    target: "siphon_rtp::control",
                    call_id = key,
                    "turn_tag lost the race for the tag: tearing the call down"
                );
                self.teardown_call_instance(key, Some(instance)).await;
                refusal(
                    verb,
                    "turn-tag-in-use",
                    "another call holds this turn_tag, or held it within the retention window",
                )
            }
            Err(CallBindError::CallHasOtherTag) => refusal(
                verb,
                "turn-tag-mismatch",
                "the call already carries a different turn_tag",
            ),
            Err(CallBindError::Stale) => refusal(
                verb,
                "call-replaced",
                "a later creation of the call holds the tag; nothing was bound",
            ),
        }
    }

    /// Forget the retired TURN tags whose retention window has ended (the daemon's tick).
    pub fn prune_turn_tags(&self) {
        self.media_endpoints.prune_tags(self.datapath.now_ticks());
    }

    /// How long a retired TURN tag stays taken (`--turn-tag-retention`), in seconds; the daemon's
    /// logical clock advances one tick per second.
    #[must_use]
    pub fn with_turn_tag_retention_secs(self, seconds: u64) -> Self {
        self.media_endpoints.set_tag_retention_ticks(seconds);
        self
    }
}
