//! What a media call's egress is told about the parties it faces: whether each receives media, and
//! whether the call is blocked.

use super::MediaCall;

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

    /// Toggle full egress blocking on both directions (`Command::BlockMedia`).
    pub fn set_blocked(&mut self, blocked: bool) {
        self.a_to_b.blocked = blocked;
        self.b_to_a.blocked = blocked;
    }
}
