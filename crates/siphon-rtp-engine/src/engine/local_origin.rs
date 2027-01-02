//! The `o=` line of the descriptions the engine writes as the originator of a single-leg call.
//!
//! RFC 4566 §5.2: `o=` identifies the originator of *this* description, so an answer the engine
//! writes itself (`answer_local`, the answer to a re-offer on that call) is the engine's, never a
//! byte copy of the caller's offer. RFC 3264 §8: a new description from the same originator keeps
//! the session id and raises the session version by exactly one, so a call carries its origin and
//! every later description the engine writes for it continues from it. A relay is the opposite: the
//! far party's `o=` stays (rtpengine semantics), and none of this applies to it.

use std::net::IpAddr;

use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::CmdResult;

use crate::sdp;

use super::Engine;

/// The largest value of `sess-id` and `sess-version` (RFC 4566 §5.2 recommends a 63-bit value so
/// that it fits a signed 64-bit integer everywhere).
const LARGEST: u64 = i64::MAX as u64;

/// The session id and version of the last description the engine wrote on a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LocalOrigin {
    session_id: u64,
    session_version: u64,
}

impl LocalOrigin {
    /// The origin of the first description of a call: a random session id from the OS CSPRNG
    /// (RFC 4566 §5.2 wants it unique per originator and unguessable ids avoid collisions between
    /// restarts), at version 1. Without a CSPRNG the id falls back to the wall clock in
    /// milliseconds, which is the NTP-style id the RFC also names.
    pub(super) fn mint() -> Self {
        let mut bytes = [0u8; 8];
        let session_id = if getrandom::fill(&mut bytes).is_ok() {
            // A 63-bit value, and never 0, which would read as "no id".
            (u64::from_be_bytes(bytes) & LARGEST).max(1)
        } else {
            super::unix_time_ms().unwrap_or(1).max(1)
        };
        Self {
            session_id,
            session_version: 1,
        }
    }

    /// The origin of the next description of the call `self` described last: the same session id
    /// and the version one higher (RFC 3264 §8). The version wraps to 1 past the 63-bit range,
    /// which a call cannot reach in its life.
    #[must_use]
    pub(super) fn next(self) -> Self {
        Self {
            session_id: self.session_id,
            session_version: if self.session_version >= LARGEST {
                1
            } else {
                self.session_version + 1
            },
        }
    }

    /// The origin of the next description of a call that last wrote `previous`, or of its first.
    pub(super) fn following(previous: Option<Self>) -> Self {
        previous.map_or_else(Self::mint, Self::next)
    }

    /// The `o=` session id.
    pub(super) fn session_id(self) -> u64 {
        self.session_id
    }

    /// The `o=` session version.
    pub(super) fn session_version(self) -> u64 {
        self.session_version
    }

    /// The origin an SDP carries, `None` without a well-formed `o=` line.
    pub(super) fn of(description: &str) -> Option<Self> {
        let line = description
            .lines()
            .find_map(|line| line.strip_prefix("o="))?;
        let mut fields = line.split(' ');
        let (_, session_id, session_version) = (fields.next()?, fields.next()?, fields.next()?);
        Some(Self {
            session_id: session_id.parse().ok()?,
            session_version: session_version.parse().ok()?,
        })
    }

    /// `description` with this origin as its `o=`, at the engine's advertised `address`.
    pub(super) fn apply(self, description: &str, address: IpAddr) -> String {
        sdp::set_origin(description, self.session_id, self.session_version, address)
    }
}

/// The `o=` of the last description each party of a relayed call was handed.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct RelayedOrigins {
    pub(super) near: Option<LocalOrigin>,
    pub(super) far: Option<LocalOrigin>,
}

/// Which party a verb's reply is for.
#[derive(Debug, Clone)]
pub(super) enum RelayedTo {
    /// An offer is delivered to B.
    Far,
    /// An answer from the party with this tag: delivered to A when the tag is the call's `from_tag`
    /// (the answer to A's offer), to B otherwise (A's answer to B's re-offer arrives with the tags
    /// reversed).
    AnswerFrom(String),
    /// A re-offer by the party with this tag is delivered to the other party.
    OtherThan(String),
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Remember the `o=` of the description `result` hands `to` on the relayed call `call_id`, for
    /// [`Self::join_leg`] to continue when a two-leg host is left with one leg. A call with no far leg
    /// writes its own descriptions ([`Call::local_origin`]) and records nothing here.
    pub(super) fn note_relayed_origin(&self, call_id: &str, to: &RelayedTo, result: &CmdResult) {
        let CmdResult::Ok {
            sdp: Some(description),
            ..
        } = result
        else {
            return;
        };
        let Some(origin) = LocalOrigin::of(description) else {
            return;
        };
        if let Some(mut call) = self
            .calls
            .get_mut(call_id)
            .filter(|call| call.far.is_some())
        {
            let near = match to {
                RelayedTo::Far => false,
                RelayedTo::AnswerFrom(tag) => call.from_tag == *tag,
                RelayedTo::OtherThan(tag) => call.from_tag != *tag,
            };
            if near {
                call.relayed_origins.near = Some(origin);
            } else {
                call.relayed_origins.far = Some(origin);
            }
        }
    }

    /// The origin of the last description the controller received for `call_id`, when `replacing`
    /// says the call already holds one, so the next description continues it.
    pub(super) fn last_local_origin(&self, call_id: &str, replacing: bool) -> Option<LocalOrigin> {
        replacing
            .then(|| self.calls.get(call_id).and_then(|call| call.local_origin))
            .flatten()
    }

    /// `reply` with the engine's own `o=`, as the next description of `call_id`, when it carries an
    /// SDP and the engine is its originator, which it is on a call with no far party. A relay presents
    /// the other party's description and its origin stays. The call is not changed: what the
    /// controller actually receives is recorded by [`Self::commit_local_description`].
    pub(super) fn with_local_origin(
        &self,
        call_id: &str,
        mut reply: CmdResult,
        address: IpAddr,
    ) -> CmdResult {
        if let CmdResult::Ok {
            sdp: Some(description),
            ..
        } = &mut reply
        {
            let previous = self
                .calls
                .get(call_id)
                .filter(|call| call.far.is_none())
                .map(|call| call.local_origin);
            if let Some(previous) = previous {
                *description = LocalOrigin::following(previous).apply(description, address);
            }
        }
        reply
    }

    /// Record the description `result` returns to the controller as the last one of `call_id`: its
    /// origin, and the answer `offer_far` hands back when the far party answers. Called with the
    /// final result of a command, after everything that can still refuse it has run, so a description
    /// the controller never received uses up no version (RFC 3264 §8: one above the last description
    /// actually sent) and the cached answer is the one the caller holds.
    pub(super) fn commit_local_description(&self, call_id: &str, result: &CmdResult) {
        let CmdResult::Ok {
            sdp: Some(description),
            ..
        } = result
        else {
            return;
        };
        let Some(origin) = LocalOrigin::of(description) else {
            return;
        };
        if let Some(mut call) = self
            .calls
            .get_mut(call_id)
            .filter(|call| call.far.is_none())
        {
            call.local_origin = Some(origin);
            call.refresh_local_answer(description);
            call.fax_t38.note_description(description);
            // A phone call that rings the app restates this section in its session offer.
            if call.pipeline == super::PipelineKind::DataOnly {
                drop(call);
                self.note_session_description(call_id, description);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_minted_origin_is_a_positive_63_bit_id_at_version_one() {
        let origin = LocalOrigin::mint();
        assert!((1..=LARGEST).contains(&origin.session_id()));
        assert_eq!(origin.session_version(), 1);
    }

    #[test]
    fn two_calls_mint_different_session_ids() {
        assert_ne!(
            LocalOrigin::mint().session_id(),
            LocalOrigin::mint().session_id()
        );
    }

    #[test]
    fn the_next_description_keeps_the_id_and_raises_the_version_by_one() {
        let first = LocalOrigin::mint();
        let second = first.next();
        assert_eq!(second.session_id(), first.session_id());
        assert_eq!(second.session_version(), first.session_version() + 1);
        assert_eq!(LocalOrigin::following(Some(second)).session_version(), 3);
    }

    #[test]
    fn a_call_with_no_origin_yet_starts_one() {
        assert_eq!(LocalOrigin::following(None).session_version(), 1);
    }

    #[test]
    fn the_version_wraps_rather_than_leave_the_63_bit_range() {
        let last = LocalOrigin {
            session_id: 5,
            session_version: LARGEST,
        };
        assert_eq!(last.next().session_version(), 1);
        assert_eq!(last.next().session_id(), 5);
    }

    #[test]
    fn an_origin_is_read_back_from_the_sdp_it_was_written_to() {
        let origin = LocalOrigin {
            session_id: 77,
            session_version: 4,
        };
        let written = origin.apply(
            "v=0\r\no=caller 1 1 IN IP4 198.51.100.7\r\ns=-\r\n",
            "203.0.113.5".parse().unwrap(),
        );
        assert_eq!(LocalOrigin::of(&written), Some(origin));
        assert_eq!(LocalOrigin::of("v=0\r\ns=-\r\n"), None);
        assert_eq!(LocalOrigin::of("v=0\r\no=- x 1 IN IP4 a\r\n"), None);
    }

    #[test]
    fn applied_it_writes_the_engine_origin() {
        let origin = LocalOrigin {
            session_id: 77,
            session_version: 4,
        };
        let out = origin.apply(
            "v=0\r\no=caller 1 1 IN IP4 198.51.100.7\r\ns=-\r\n",
            "203.0.113.5".parse().unwrap(),
        );
        assert!(out.contains("o=- 77 4 IN IP4 203.0.113.5\r\n"), "{out}");
    }
}
