//! Where a joined call's attachments go: the relay of a `join_leg` runs in the host call's actor and
//! carries the lender's leg as its party B, so a control written for a call's own (single) leg has to
//! be turned into the relay's two-party terms and sent to the relay's actor.
//!
//! A call whose leg is joined stays a single-leg call for the engine: its decoded recordings and
//! DTMF block are asked for and stopped as for any single-leg call,
//! which addresses the one party as leg A (ingress) and as the direction facing it (egress). The route
//! this registry keeps says which party of which actor that is for as long as the join stands, so
//! every one of those verbs reaches the relay without a second code path.

use super::{MediaControl, MediaRegistry};

impl MediaControl {
    /// A control written for a single-leg call's one party, addressed to party `party_a` of the relay
    /// that carries the call's leg now (A is the host's, B the lender's).
    ///
    /// A joined call has exactly one leg, so every party address in a tap-bearing control means that
    /// leg: ingress forks, egress taps and the DTMF block name the party's own ingress and the egress
    /// that reaches it. `Err` hands back a control that is not about a party's attachments: it is sent
    /// to the call's own actor as it is.
    pub fn for_joined_party(self, party_a: bool) -> Result<Self, Self> {
        Ok(match self {
            Self::AddFork { sink, .. } => Self::AddFork {
                source_a: party_a,
                sink,
            },
            Self::RemoveFork { .. } => Self::RemoveFork { source_a: party_a },
            Self::RemoveForkTagged { tag, .. } => Self::RemoveForkTagged {
                source_a: party_a,
                tag,
            },
            Self::AddEgressFork { sink, .. } => Self::AddEgressFork {
                toward_a: party_a,
                sink,
            },
            Self::RemoveEgressForkTagged { tag, .. } => Self::RemoveEgressForkTagged {
                toward_a: party_a,
                tag,
            },
            Self::BlockDtmf { blocked, .. } => Self::BlockDtmf {
                source_a: party_a,
                blocked,
            },
            other => return Err(other),
        })
    }
}

impl MediaRegistry {
    /// Route the single-leg controls of `call_id` to party `party_a` of the relay registered under
    /// `actor` (see [`MediaControl::for_joined_party`]), until [`Self::unroute_joined`].
    pub fn route_joined(&self, call_id: &str, actor: &str, party_a: bool) {
        self.joined_routes
            .insert(call_id.to_string(), (actor.to_string(), party_a));
    }

    /// End the route of [`Self::route_joined`] for `call_id`.
    pub fn unroute_joined(&self, call_id: &str) {
        self.joined_routes.remove(call_id);
    }

    /// Whether `call_id`'s controls are routed to a join's relay.
    #[must_use]
    pub fn is_routed_joined(&self, call_id: &str) -> bool {
        self.joined_routes.contains_key(call_id)
    }

    /// Where a control for `call_id` is sent: the call's own actor (no allocation), or for a joined
    /// call the relay's actor with the control turned into the relay's terms.
    pub(super) fn resolve<'a>(
        &self,
        call_id: &'a str,
        control: MediaControl,
    ) -> (std::borrow::Cow<'a, str>, MediaControl) {
        match self.joined_routes.get(call_id) {
            Some(route) => {
                let (actor, party_a) = route.value();
                match control.for_joined_party(*party_a) {
                    Ok(control) => (std::borrow::Cow::Owned(actor.clone()), control),
                    Err(control) => (std::borrow::Cow::Borrowed(call_id), control),
                }
            }
            None => (std::borrow::Cow::Borrowed(call_id), control),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lenders_single_leg_controls_name_party_b() {
        match (MediaControl::RemoveEgressForkTagged {
            toward_a: false,
            tag: "recording".into(),
        })
        .for_joined_party(false)
        {
            Ok(MediaControl::RemoveEgressForkTagged { toward_a, tag }) => {
                assert!(!toward_a);
                assert_eq!(tag, "recording");
            }
            _ => panic!("the egress tap keeps its tag"),
        }
        assert!(matches!(
            (MediaControl::BlockDtmf {
                source_a: true,
                blocked: true
            })
            .for_joined_party(false),
            Ok(MediaControl::BlockDtmf {
                source_a: false,
                blocked: true
            })
        ));
    }

    #[test]
    fn a_hosts_single_leg_heard_tap_names_the_direction_facing_party_a() {
        // A single-leg call's heard audio leaves on the direction facing "B" in the actor's terms;
        // on the relay the host's own party is A, so the egress that reaches it faces A.
        assert!(matches!(
            (MediaControl::RemoveEgressForkTagged {
                toward_a: false,
                tag: "t".into()
            })
            .for_joined_party(true),
            Ok(MediaControl::RemoveEgressForkTagged { toward_a: true, .. })
        ));
    }

    #[test]
    fn controls_that_carry_no_attachment_are_sent_as_they_are() {
        assert!(matches!(
            MediaControl::StopX3.for_joined_party(false),
            Err(MediaControl::StopX3)
        ));
        assert!(matches!(
            MediaControl::StopPlay.for_joined_party(false),
            Err(MediaControl::StopPlay)
        ));
    }

    #[test]
    fn the_registry_resolves_a_joined_call_to_the_relays_actor() {
        let registry = MediaRegistry::default();
        let block = || MediaControl::BlockDtmf {
            source_a: true,
            blocked: true,
        };
        let (actor, control) = registry.resolve("lender", block());
        assert_eq!(
            actor, "lender",
            "a call that is not joined keeps its own actor"
        );
        assert!(matches!(
            control,
            MediaControl::BlockDtmf { source_a: true, .. }
        ));
        registry.route_joined("lender", "host", false);
        assert!(registry.is_routed_joined("lender"));
        let (actor, control) = registry.resolve("lender", block());
        assert_eq!(actor, "host");
        assert!(matches!(
            control,
            MediaControl::BlockDtmf {
                source_a: false,
                ..
            }
        ));
        registry.unroute_joined("lender");
        assert!(!registry.is_routed_joined("lender"));
    }
}
