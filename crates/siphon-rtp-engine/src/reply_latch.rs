//! The SSRC-consistent reply latch every userspace `Redirect` consumer runs: the transcode pipeline,
//! the conference, the text relay and the WebSocket takeover (docs/security-and-nat.md §4 layer 3).
//!
//! It is the datapath's own state machine, [`source_latch_verdict`], held per stream, with the drop the
//! datapath's `Forward` path makes on a rejected source: each consumer decides it after SRTP
//! authentication and before anything consumes the packet.

use std::net::SocketAddr;

use siphon_rtp_datapath::{source_latch_verdict, SourceLatch, SourceLatchVerdict};

use siphon_rtp_datapath::superseded_bar_pending;
/// How long a superseded transport stays barred: the datapath's window, so every bar, in userspace
/// or on the `Forward` path, runs out alike (docs/security-and-nat.md §4 layer 3, "superseded").
pub(crate) use siphon_rtp_datapath::SUPERSEDED_BAR_MICROS;

/// The SSRC-consistent symmetric-RTP latch for a `Redirect`-path leg (RFC 3550 §8, RFC 4961). The
/// reverse egress destination follows a genuine NAT rebind (a new source that keeps the stream's
/// SSRC), and a hijack spray (a new source with a different SSRC) is dropped. Only **authenticated**
/// datagrams are ever offered here — on a secure leg the caller offers a packet only *after* SRTP
/// `unprotect` succeeds — so a forged, auth-failing packet can never move the reply direction (the
/// fix for the pre-auth, no-SSRC-check re-latch).
#[derive(Default, Clone, Debug)]
pub struct SymmetricLatch {
    latch: Option<SourceLatch<SocketAddr>>,
    /// The transport a renegotiation moved the peer away from, which may not be learned while
    /// nothing is latched: the replaced socket can keep sending its old stream after the move, and on
    /// the same address it passes the source gate, so it would take the empty latch first and lock
    /// the new stream out by SSRC (docs/security-and-nat.md §4 layer 3). Lifted by the first latch,
    /// or once [`SUPERSEDED_BAR_MICROS`] have passed since it was set.
    superseded: Option<Bar>,
}

/// A barred transport, and the reading of the datapath's microsecond clock from which it is not.
/// Copied, never re-armed, wherever the latch is carried, so moving a call between pipelines cannot
/// extend the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Bar {
    transport: SocketAddr,
    lifts_at: u64,
}

impl Bar {
    fn set(transport: SocketAddr, now_micros: u64) -> Self {
        Self {
            transport,
            lifts_at: now_micros.saturating_add(SUPERSEDED_BAR_MICROS),
        }
    }
}

/// What the reply latch decides for one authenticated datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReplyLatch {
    /// Accept the datagram. `Some` is the address the reverse direction should now reply to: the
    /// latched source.
    Accept(Option<SocketAddr>),
    /// Drop the datagram: a new source that cannot prove it is the latched stream, dropped exactly as
    /// the datapath's `Forward` path drops it, before anything consumes it.
    Reject,
}

impl SymmetricLatch {
    /// Admit one authenticated datagram from `source`, whose
    /// [`rtp_media_ssrc`](siphon_rtp_datapath::rtp_media_ssrc) is `ssrc` (`None` for RTCP and anything
    /// else that is not RTP media), that arrived at `now_micros` on the datapath's microsecond clock
    /// (its `RxPacket::arrival`). The state machine decides, with one restriction the kernel adapter
    /// shares: a source learned from a datagram carrying no SSRC is not stored, so RTCP arriving before
    /// any RTP never aims the reply. A superseded transport is refused while nothing has latched and
    /// its bar has not run out. The clock is read only when a bar is set, and nothing allocates.
    pub(crate) fn admit(
        &mut self,
        source: SocketAddr,
        ssrc: Option<u32>,
        now_micros: u64,
    ) -> ReplyLatch {
        if self.latch.is_none() {
            if let Some(bar) = self.superseded {
                if now_micros >= bar.lifts_at {
                    self.superseded = None;
                } else if bar.transport == source {
                    return ReplyLatch::Reject;
                }
            }
        }
        match source_latch_verdict(self.latch, source, ssrc) {
            SourceLatchVerdict::Keep => ReplyLatch::Accept(Some(source)),
            SourceLatchVerdict::Learn(SourceLatch { ssrc: None, .. }) => ReplyLatch::Accept(None),
            SourceLatchVerdict::Learn(latch) => {
                self.latch = Some(latch);
                self.superseded = None;
                ReplyLatch::Accept(Some(source))
            }
            SourceLatchVerdict::Reject => ReplyLatch::Reject,
        }
    }

    /// A fresh latch for a peer a renegotiation moved away from `superseded` at `now_micros`: it
    /// learns like any fresh latch, except from exactly that transport until the first latch or until
    /// [`SUPERSEDED_BAR_MICROS`] have passed.
    pub(crate) fn superseding(superseded: SocketAddr, now_micros: u64) -> Self {
        Self {
            latch: None,
            superseded: Some(Bar::set(superseded, now_micros)),
        }
    }

    /// The transport a renegotiation barred, while nothing has latched since and no datagram has
    /// found the bar run out. A registration that replaces this latch before then carries the bar on
    /// by cloning the latch, deadline included (docs/security-and-nat.md §4 layer 3).
    pub(crate) fn superseded(&self) -> Option<SocketAddr> {
        self.superseded.map(|bar| bar.transport)
    }

    /// The transport a renegotiation barred, while that bar is still pending at `now_micros`: one
    /// that has run out is as good as none and is not carried into a further move.
    pub(crate) fn pending_bar(&self, now_micros: u64) -> Option<SocketAddr> {
        self.superseded
            .filter(|bar| superseded_bar_pending(bar.lifts_at, now_micros))
            .map(|bar| bar.transport)
    }

    /// The SSRC of the stream this latch adopted, once one has been (RFC 3550 §8).
    pub(crate) fn ssrc(&self) -> Option<u32> {
        self.latch.and_then(|latch| latch.ssrc)
    }

    /// The source of the stream this latch adopted, once one has been (RFC 3550 §8).
    pub(crate) fn source(&self) -> Option<SocketAddr> {
        self.latch.map(|latch| latch.source)
    }

    /// The stricter of this latch and `other`, for two holders of one leg handing it back: a learned
    /// stream refuses every source that cannot prove it is that stream, so it beats a bar, and this
    /// one's stream beats `other`'s; between two bars the one that lifts later is kept, with its own
    /// deadline, which is never re-armed (docs/security-and-nat.md §4 layer 3, "superseded").
    pub(crate) fn stricter(self, other: Self) -> Self {
        match (self.latch, other.latch, self.superseded, other.superseded) {
            (Some(_), _, _, _) => self,
            (None, Some(_), _, _) => other,
            (None, None, Some(mine), Some(theirs)) if theirs.lifts_at > mine.lifts_at => other,
            (None, None, None, Some(_)) => other,
            _ => self,
        }
    }

    /// The latch a peer that a renegotiation moved from `was` to `now` at `now_micros` starts from,
    /// while its keys are kept: a fresh one that refuses exactly the transport this one had latched,
    /// else the bar it still carried, with the deadline it was set with, else the address the peer
    /// signalled before the move when nothing ever latched. The replaced socket can keep sending its
    /// old stream, which still authenticates and would take the empty latch first
    /// (docs/security-and-nat.md §4 layer 3, "superseded"). No bar when the peer moved back onto that
    /// very transport.
    pub(crate) fn after_move(
        &self,
        was: Option<SocketAddr>,
        now: Option<SocketAddr>,
        now_micros: u64,
    ) -> Self {
        let bar = match (self.latch, self.superseded, was) {
            (Some(latch), _, _) => Some(Bar::set(latch.source, now_micros)),
            (None, Some(carried), _) if superseded_bar_pending(carried.lifts_at, now_micros) => {
                Some(carried)
            }
            // A bar that ran out is as good as none: fall through to the replaced socket.
            (None, _, Some(signalled)) => Some(Bar::set(signalled, now_micros)),
            (None, _, None) => None,
        };
        Self {
            latch: None,
            superseded: bar.filter(|bar| Some(bar.transport) != now),
        }
    }
}

/// The latch for a relayed stream that carries **no SSRC at all** — a T.38 fax over UDPTL.
///
/// [`SymmetricLatch`] cannot be reused for one. It deliberately does not *store* a source learned
/// from an SSRC-less datagram (the carve-out that keeps RTCP arriving before RTP from aiming the
/// reply), so on a stream that never has an SSRC it returns `Accept(None)` forever and never latches
/// at all. Paired with `SourceFilter::Any` — which is what the opt-in `symmetric` flag installs, and
/// where the latch is then the only constraint left — that degrades to no gate whatever: exactly the
/// RTPBleed-class hole docs/security-and-nat.md §4 layer 3 records as already fixed once for RTP.
///
/// So this one stores it. The underlying state machine already gives the right answer for
/// `ssrc: None` and needs no new policy: the first datagram learns its source, and **every** later
/// source is rejected, because nothing can prove a new one is the same stream. That is the posture
/// the design already describes for an SSRC-less latch — "confirmed by its own source but never
/// moved" — and the only safe reading for an opaque stream. A genuine mid-call NAT rebind therefore
/// kills a fax rather than following it, which is the correct trade: a fax that stops is retried,
/// and a fax that follows an attacker is not a fax.
///
/// It is the same [`source_latch_verdict`] the RTP path uses, called with `ssrc: None`, so the two
/// cannot drift on what counts as a rebind.
#[derive(Default)]
pub(crate) struct OpaqueLatch {
    latch: Option<SourceLatch<SocketAddr>>,
}

impl OpaqueLatch {
    /// Admit one datagram from `source`, having already passed the layer-2 signalled-source gate.
    /// Returns the address the reverse direction should reply to, or [`ReplyLatch::Reject`] to drop.
    pub(crate) fn admit(&mut self, source: SocketAddr) -> ReplyLatch {
        match source_latch_verdict(self.latch, source, Option::None) {
            SourceLatchVerdict::Keep => ReplyLatch::Accept(Some(source)),
            SourceLatchVerdict::Learn(latch) => {
                self.latch = Some(latch);
                ReplyLatch::Accept(Some(source))
            }
            SourceLatchVerdict::Reject => ReplyLatch::Reject,
        }
    }

    /// The latched source, once one datagram has been accepted.
    pub(crate) fn latched(&self) -> Option<SocketAddr> {
        self.latch.map(|latch| latch.source)
    }

    /// A latch already pinned to `source`, for an HA standby resuming a stream the primary had
    /// learned. It is the same state [`Self::admit`] reaches after the first accepted datagram, so
    /// the learn-once rule holds across the failover: a different source is rejected, never learned
    /// (docs/security-and-nat.md §4 layer 5h; the RTPbleed rule).
    pub(crate) fn pinned(source: SocketAddr) -> Self {
        Self {
            latch: Some(SourceLatch { source, ssrc: None }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_expired_bar_is_not_carried_into_a_further_move() {
        let (a, b, c) = (
            address("127.0.0.2:5000"),
            address("127.0.0.2:5004"),
            address("127.0.0.2:5008"),
        );
        let first = SymmetricLatch::superseding(a, 100);
        // Still pending: carried, deadline kept.
        let carried = first.after_move(Some(b), Some(c), 100 + SUPERSEDED_BAR_MICROS - 1);
        assert_eq!(carried.superseded(), Some(a));
        // Run out: the socket just replaced is the one to bar, with a fresh window.
        let mut fresh = first.after_move(Some(b), Some(c), 100 + SUPERSEDED_BAR_MICROS);
        assert_eq!(fresh.superseded(), Some(b));
        let now = 100 + SUPERSEDED_BAR_MICROS;
        assert_eq!(
            fresh.admit(b, Some(7), now + SUPERSEDED_BAR_MICROS - 1),
            ReplyLatch::Reject
        );
        assert_eq!(fresh.admit(c, Some(8), now), ReplyLatch::Accept(Some(c)));
    }

    #[test]
    fn a_moved_peer_starts_barred_against_the_transport_it_left() {
        let old = address("127.0.0.2:5000");
        let new = address("127.0.0.2:5004");
        let mut latched = SymmetricLatch::default();
        assert_eq!(
            latched.admit(old, Some(7), 0),
            ReplyLatch::Accept(Some(old))
        );
        let mut moved = latched.after_move(Some(old), Some(new), 0);
        assert_eq!(moved.superseded(), Some(old));
        assert_eq!(moved.ssrc(), None, "nothing of the old stream is kept");
        assert_eq!(moved.admit(old, Some(7), 0), ReplyLatch::Reject);
        assert_eq!(moved.admit(new, Some(8), 0), ReplyLatch::Accept(Some(new)));
        // A bar nothing has lifted yet is carried to a further move.
        let barred = SymmetricLatch::superseding(old, 0);
        assert_eq!(
            barred
                .after_move(Some(new), Some(address("127.0.0.2:5008")), 0)
                .superseded(),
            Some(old)
        );
        // Back onto the transport it left: nothing to bar.
        assert_eq!(
            latched.after_move(Some(new), Some(old), 0).superseded(),
            None
        );
        // Nothing latched before the move: the address the peer signalled is barred.
        assert_eq!(
            SymmetricLatch::default()
                .after_move(Some(old), Some(new), 0)
                .superseded(),
            Some(old)
        );
        assert_eq!(
            SymmetricLatch::default()
                .after_move(None, Some(new), 0)
                .superseded(),
            None
        );
    }

    #[test]
    fn a_superseding_latch_never_learns_the_transport_it_replaced() {
        let old = address("127.0.0.2:5000");
        let new = address("127.0.0.2:5004");
        let mut latch = SymmetricLatch::superseding(old, 0);
        assert_eq!(latch.admit(old, Some(0x0001_0001), 0), ReplyLatch::Reject);
        assert_eq!(latch.admit(old, None, 0), ReplyLatch::Reject);
        assert_eq!(
            latch.admit(new, Some(0x0002_0002), 0),
            ReplyLatch::Accept(Some(new))
        );
        assert_eq!(latch.ssrc(), Some(0x0002_0002));
        // Once latched, the old transport is just another new source: refused on SSRC, as ever.
        assert_eq!(latch.admit(old, Some(0x0001_0001), 0), ReplyLatch::Reject);
    }

    #[test]
    fn a_bar_lifts_once_its_window_has_passed_even_with_nothing_latched() {
        // A peer that re-offered a new port but stays on its old one is a straggler only for a
        // while: after the window its stream latches like any source (docs/security-and-nat.md §4
        // layer 3, "superseded").
        let old = address("127.0.0.2:5000");
        let set = 1_000;
        let mut latch = SymmetricLatch::superseding(old, set);
        assert_eq!(latch.admit(old, Some(7), set), ReplyLatch::Reject);
        assert_eq!(
            latch.admit(old, Some(7), set + SUPERSEDED_BAR_MICROS - 1),
            ReplyLatch::Reject
        );
        assert_eq!(latch.superseded(), Some(old));
        assert_eq!(
            latch.admit(old, Some(7), set + SUPERSEDED_BAR_MICROS),
            ReplyLatch::Accept(Some(old))
        );
        assert_eq!(latch.ssrc(), Some(7));
        assert_eq!(latch.superseded(), None);
        // A run-out bar is gone even when what finds it is RTCP, which latches nothing.
        let mut quiet = SymmetricLatch::superseding(old, set);
        assert_eq!(
            quiet.admit(old, None, set + SUPERSEDED_BAR_MICROS),
            ReplyLatch::Accept(None)
        );
        assert_eq!(quiet.superseded(), None);
    }

    #[test]
    fn a_carried_bar_keeps_the_deadline_it_was_set_with() {
        let old = address("127.0.0.2:5000");
        let new = address("127.0.0.2:5004");
        let set = 1_000;
        let lifts_at = set + SUPERSEDED_BAR_MICROS;
        let barred = SymmetricLatch::superseding(old, set);
        // Carried by a clone (a hold, a seat, a registration that replaces it) and by a further move,
        // both made later: neither restarts the window.
        let later = set + SUPERSEDED_BAR_MICROS / 2;
        for mut carried in [
            barred.clone(),
            barred.after_move(Some(new), Some(address("127.0.0.2:5008")), later),
        ] {
            assert_eq!(
                carried.admit(old, Some(7), lifts_at - 1),
                ReplyLatch::Reject
            );
            assert_eq!(
                carried.admit(old, Some(7), lifts_at),
                ReplyLatch::Accept(Some(old))
            );
        }
        // A bar a move sets, from what had latched or from what was signalled, starts at the move.
        let mut latched = SymmetricLatch::default();
        assert_eq!(
            latched.admit(old, Some(7), 0),
            ReplyLatch::Accept(Some(old))
        );
        for mut moved in [
            latched.after_move(Some(old), Some(new), later),
            SymmetricLatch::default().after_move(Some(old), Some(new), later),
        ] {
            assert_eq!(
                moved.admit(old, Some(7), later + SUPERSEDED_BAR_MICROS - 1),
                ReplyLatch::Reject
            );
            assert_eq!(
                moved.admit(old, Some(7), later + SUPERSEDED_BAR_MICROS),
                ReplyLatch::Accept(Some(old))
            );
        }
    }

    #[test]
    fn the_stricter_latch_keeps_a_stream_over_a_bar_and_the_later_of_two_bars() {
        let old = address("127.0.0.2:5000");
        let other = address("127.0.0.2:5004");
        let mut learned = SymmetricLatch::default();
        assert_eq!(
            learned.admit(other, Some(7), 0),
            ReplyLatch::Accept(Some(other))
        );
        let barred = SymmetricLatch::superseding(old, 1_000);
        for kept in [
            learned.clone().stricter(barred.clone()),
            barred.clone().stricter(learned.clone()),
        ] {
            assert_eq!(
                kept.ssrc(),
                Some(7),
                "a learned stream is never replaced by a bar"
            );
        }
        let empty = SymmetricLatch::default();
        let mut took = empty.clone().stricter(barred.clone());
        assert_eq!(
            took.superseded(),
            Some(old),
            "a bar is taken over by an empty latch"
        );
        assert_eq!(
            took.admit(old, Some(9), 1_000 + SUPERSEDED_BAR_MICROS - 1),
            ReplyLatch::Reject,
            "with its own deadline"
        );
        assert_eq!(barred.clone().stricter(empty).superseded(), Some(old));
        let later = SymmetricLatch::superseding(other, 5_000);
        assert_eq!(
            barred.clone().stricter(later.clone()).superseded(),
            Some(other)
        );
        assert_eq!(later.stricter(barred).superseded(), Some(other));
    }

    fn address(text: &str) -> SocketAddr {
        text.parse().expect("address")
    }

    #[test]
    fn the_reply_latch_keeps_the_first_ssrc_through_a_same_source_ssrc_change() {
        // The datapath's own state machine: the latched source may change SSRC and stays latched, but
        // the change does not re-pin the latch, so only the stream's first SSRC can move the reply to
        // a new source.
        let first = address("127.0.0.2:5000");
        let rebound = address("127.0.0.2:5002");
        let mut latch = SymmetricLatch::default();
        assert_eq!(
            latch.admit(first, Some(0x1111_1111), 0),
            ReplyLatch::Accept(Some(first))
        );
        assert_eq!(
            latch.admit(first, Some(0x2222_2222), 0),
            ReplyLatch::Accept(Some(first))
        );
        assert_eq!(
            latch.admit(rebound, Some(0x2222_2222), 0),
            ReplyLatch::Reject,
            "a later SSRC is not the rebind key"
        );
        assert_eq!(
            latch.admit(rebound, Some(0x1111_1111), 0),
            ReplyLatch::Accept(Some(rebound)),
            "the first SSRC is"
        );
    }

    #[test]
    fn the_reply_latch_never_pins_on_rtcp_but_drops_it_from_a_new_source_once_latched() {
        let first = address("127.0.0.2:5000");
        let other = address("127.0.0.9:5000");
        let mut latch = SymmetricLatch::default();
        assert_eq!(
            latch.admit(other, None, 0),
            ReplyLatch::Accept(None),
            "RTCP before any RTP aims nothing"
        );
        assert_eq!(
            latch.admit(first, Some(0x1111_1111), 0),
            ReplyLatch::Accept(Some(first)),
            "so the first RTP still latches"
        );
        assert_eq!(
            latch.admit(other, None, 0),
            ReplyLatch::Reject,
            "and a datagram with no SSRC cannot come from anywhere else once it has"
        );
        assert_eq!(latch.admit(first, None, 0), ReplyLatch::Accept(Some(first)));
    }

    #[test]
    fn the_opaque_latch_learns_once_and_never_moves() {
        // A T.38 stream carries no SSRC, so nothing can ever prove a new source is the same stream.
        // The first datagram pins the source and every later one is dropped.
        let fax = address("127.0.0.2:5004");
        let attacker = address("127.0.0.9:5004");
        let mut latch = OpaqueLatch::default();
        assert_eq!(latch.admit(fax), ReplyLatch::Accept(Some(fax)));
        assert_eq!(latch.latched(), Some(fax));
        assert_eq!(
            latch.admit(fax),
            ReplyLatch::Accept(Some(fax)),
            "same source"
        );
        assert_eq!(
            latch.admit(attacker),
            ReplyLatch::Reject,
            "a spray from another source cannot take the stream"
        );
        assert_eq!(latch.latched(), Some(fax), "and cannot move the latch");
        // Even the real peer coming back on a new port is refused: a mid-stream rebind is
        // indistinguishable from a hijack without an SSRC, so the fax stops rather than follows.
        assert_eq!(latch.admit(address("127.0.0.2:5006")), ReplyLatch::Reject);
    }

    #[test]
    fn the_opaque_latch_is_a_gate_where_the_symmetric_one_would_not_be() {
        // The reason `OpaqueLatch` exists at all. `SymmetricLatch` never stores an SSRC-less learn,
        // so on a stream that never carries an SSRC it accepts every source forever — which under
        // the opt-in `symmetric` flag (`SourceFilter::Any`) is the only constraint there is.
        let first = address("127.0.0.2:5004");
        let other = address("127.0.0.9:5004");
        let mut symmetric = SymmetricLatch::default();
        assert_eq!(symmetric.admit(first, None, 0), ReplyLatch::Accept(None));
        assert_eq!(
            symmetric.admit(other, None, 0),
            ReplyLatch::Accept(None),
            "an SSRC-less stream never pins the symmetric latch"
        );

        let mut opaque = OpaqueLatch::default();
        assert_eq!(opaque.admit(first), ReplyLatch::Accept(Some(first)));
        assert_eq!(opaque.admit(other), ReplyLatch::Reject);
    }
}
