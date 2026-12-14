//! Which parties of a two-party call still wait for the DTLS handshake that keys their leg.
//!
//! A DTLS-SRTP leg's [`SecureLeg`](siphon_rtp_srtp::leg::SecureLeg) exists only once its handshake
//! has finished (RFC 5764 §4.2), which is after the answer that built the actor. A call with one DTLS
//! party is gated on that one key. A call with DTLS on **both** legs (`PipelineKind::DtlsBothMedia`)
//! runs two handshakes that finish in either order, and each direction decrypts under one party's
//! leg and encrypts under the other's (RFC 3711): opening the call on the first key would hand the
//! other party's still-encrypted media to the decoder as if it were plaintext, and send the first
//! party's audio toward a leg that has no key to seal it with. So the gate is per party, and the
//! call's directions open only once no party is waiting any more.

use super::MediaCall;

/// The parties whose leg is still to be keyed by a handshake. A party that is plaintext, keyed by
/// SDES, or already keyed is not waited for, so a call with one DTLS party opens on its one key
/// exactly as before.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct AwaitedKeys {
    /// The caller (A): `PipelineKind::DtlsOffererMedia` and its twins, and `DtlsBothMedia`.
    pub(super) caller: bool,
    /// The callee (B): `PipelineKind::DtlsMedia` and its twins, and `DtlsBothMedia`.
    pub(super) callee: bool,
}

/// The party whose handshake has just keyed its leg.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum KeyedSide {
    Caller,
    Callee,
}

impl MediaCall {
    /// `side`'s leg has been keyed: stop waiting for it, and lift the gate on both directions once
    /// no party is waited for. Until then both stay inert (RFC 5764: no key, no traffic), because
    /// each direction faces both parties, one on its ingress and one on its egress.
    pub(super) fn key_landed(&mut self, side: KeyedSide) {
        match side {
            KeyedSide::Caller => self.awaited_keys.caller = false,
            KeyedSide::Callee => self.awaited_keys.callee = false,
        }
        if !self.awaited_keys.caller && !self.awaited_keys.callee {
            self.a_to_b.secure_pending = false;
            self.b_to_a.secure_pending = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::ulaw_alaw_call;
    use super::*;

    #[test]
    fn the_directions_open_only_once_no_party_is_waited_for() {
        let mut call = ulaw_alaw_call()
            .with_caller_secure_pending()
            .with_far_secure_pending();
        call.key_landed(KeyedSide::Callee);
        assert!(call.a_to_b.secure_pending && call.b_to_a.secure_pending);
        // The same key landing twice (a renegotiation re-delivering it) opens nothing by itself.
        call.key_landed(KeyedSide::Callee);
        assert!(call.a_to_b.secure_pending && call.b_to_a.secure_pending);
        call.key_landed(KeyedSide::Caller);
        assert!(!call.a_to_b.secure_pending && !call.b_to_a.secure_pending);
    }

    #[test]
    fn a_call_waiting_for_one_party_opens_on_that_partys_key() {
        let mut call = ulaw_alaw_call().with_far_secure_pending();
        call.key_landed(KeyedSide::Callee);
        assert!(!call.a_to_b.secure_pending && !call.b_to_a.secure_pending);
        let mut call = ulaw_alaw_call().with_caller_secure_pending();
        call.key_landed(KeyedSide::Caller);
        assert!(!call.a_to_b.secure_pending && !call.b_to_a.secure_pending);
    }

    #[test]
    fn nothing_waited_for_is_reported_as_such() {
        let keys = AwaitedKeys::default();
        assert!(!keys.caller && !keys.callee);
        assert_eq!(format!("{:?}", KeyedSide::Caller), "Caller");
    }
}
