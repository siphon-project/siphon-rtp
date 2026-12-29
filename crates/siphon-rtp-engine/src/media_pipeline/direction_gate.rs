//! What a media call's egress is told about the parties it faces: whether each receives media, and
//! whether the call is blocked.

use super::{MediaCall, MediaControl, MediaInput, MediaRegistry};

impl MediaCall {
    /// Whether the party faced by both egress directions will receive media at all; when not, every
    /// egress datagram is withheld at the send while the decode carries on. Set on a single-leg call, where both directions face the one
    /// caller; a two-party call never changes it.
    pub fn set_peer_receives(&mut self, receives: bool) {
        self.a_to_b.peer_receives = receives;
        self.b_to_a.peer_receives = receives;
    }

    /// Draw the egress gates before the actor exists, so no datagram leaves in the window before a
    /// control message could land: `toward_a` / `toward_b` say whether the party at that side will
    /// receive media at all, as its negotiated direction and its peer's allow (RFC 3264 §5.1, §8.4).
    /// RTCP is never withheld, whatever the direction (RFC 3264 §5.1). The egress toward leg A is
    /// `b_to_a`'s and the egress toward leg B is `a_to_b`'s.
    #[must_use]
    pub fn with_egress_gates(mut self, toward_a: bool, toward_b: bool) -> Self {
        self.b_to_a.peer_receives = toward_a;
        self.a_to_b.peer_receives = toward_b;
        self
    }

    /// [`Self::with_egress_gates`] on a running call: a party's new direction (a hold, or the
    /// resume after it) changes only the egress toward that party.
    pub fn set_egress_gates(&mut self, toward_a: bool, toward_b: bool) {
        self.b_to_a.peer_receives = toward_a;
        self.a_to_b.peer_receives = toward_b;
    }

    /// Toggle full egress blocking on both directions (`Command::BlockMedia`).
    pub fn set_blocked(&mut self, blocked: bool) {
        self.a_to_b.blocked = blocked;
        self.b_to_a.blocked = blocked;
    }
}

impl MediaRegistry {
    /// [`MediaRegistry::control`] for a message that must not be lost to a full mailbox: it waits
    /// up to `wait` for room. `false` when there is no such call, its actor is gone, or the wait ran
    /// out; the caller then fails its verb rather than claim an effect the actor never applied.
    pub async fn control_within(
        &self,
        call_id: &str,
        control: MediaControl,
        wait: std::time::Duration,
    ) -> bool {
        let Some(mailbox) = self.calls.get(call_id).map(|handle| handle.mailbox.clone()) else {
            return false;
        };
        tokio::time::timeout(wait, mailbox.send_async(MediaInput::Control(control)))
            .await
            .is_ok_and(|sent| sent.is_ok())
    }
}
