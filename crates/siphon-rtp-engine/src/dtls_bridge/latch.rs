//! The symmetric reply latch of a both-DTLS leg (`PipelineKind::DtlsBoth`, `both.rs`): the same
//! SSRC-consistent [`SymmetricLatch`] the SDES bridge runs (docs/security-and-nat.md §4 layer 3),
//! decided after the leg's own association authenticated the datagram (RFC 3711 §3.3).
//!
//! A leg gated on any source (signalled `symmetric`) and not managed by ICE has nothing else that
//! pins it to one party: without the latch, a second transport sending a stream under a new SSRC that
//! authenticates would be relayed beside the party's own. The latch adopts the first authenticated
//! RTP source, follows a NAT rebind of that stream (a new source keeping its SSRC, RFC 3550 §8,
//! RFC 4961), and drops anything else. An ICE-managed leg moves only on an authenticated check
//! (§4 layer 4, RFC 8445 §7.3), and an exactly gated one has no address left to choose, so neither
//! carries a latch.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use siphon_rtp_datapath::{signalled_peer_moved, Datapath, EndpointId, SourceFilter};

use crate::reply_latch::{ReplyLatch, SymmetricLatch};

use super::{DtlsBridge, DtlsCallPlan};

/// One registration's latch on a both-DTLS leg, and the address that registration signalled.
pub(super) struct IngressLatch {
    state: Mutex<LatchState>,
    signalled: SocketAddr,
}

#[derive(Default)]
struct LatchState {
    latch: SymmetricLatch,
    /// The source the latch last steered the reply to.
    adopted: Option<SocketAddr>,
}

/// What the latch made of one authenticated datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Admission {
    /// A new source that cannot prove it is the latched stream: dropped.
    Refused,
    /// Accepted, and the reply stays where it was.
    Unchanged,
    /// Accepted, and the reply now goes to this source.
    Moved(SocketAddr),
}

impl IngressLatch {
    fn new(latch: SymmetricLatch, signalled: SocketAddr, adopted: Option<SocketAddr>) -> Self {
        Self {
            state: Mutex::new(LatchState { latch, adopted }),
            signalled,
        }
    }

    /// Admit one datagram from `source` that already authenticated under the leg's association;
    /// `ssrc` is its [`rtp_media_ssrc`](siphon_rtp_datapath::rtp_media_ssrc). A poisoned lock refuses,
    /// as a latch that can no longer decide must not admit.
    pub(super) fn admit(&self, source: SocketAddr, ssrc: Option<u32>) -> Admission {
        let Ok(mut state) = self.state.lock() else {
            tracing::error!(
                "DTLS bridge latch mutex poisoned; dropping the datagram rather than admitting it \
                 past a latch that can no longer decide"
            );
            return Admission::Refused;
        };
        match state.latch.admit(source, ssrc) {
            ReplyLatch::Reject => Admission::Refused,
            ReplyLatch::Accept(Some(adopted)) if state.adopted != Some(adopted) => {
                state.adopted = Some(adopted);
                Admission::Moved(adopted)
            }
            ReplyLatch::Accept(_) => Admission::Unchanged,
        }
    }

    /// The source the latch steers the reply to, once one was adopted.
    pub(super) fn adopted(&self) -> Option<SocketAddr> {
        self.state.lock().ok()?.adopted
    }
}

/// The latch a registration of `plan` installs, and the adopted source its reply keeps, from
/// `previous`, the latch of the registration it replaces.
///
/// A fresh latch per registration, as the SDES bridge builds one: a renegotiation re-points the leg.
/// What the previous one adopted keeps the reply while the gate still accepts it and the peer was
/// not moved. A re-answer that moves the peer drops it, and the fresh latch refuses exactly that
/// transport until it latches again: the replaced socket can keep sending its old stream, which the
/// open gate would let take the empty latch (docs/security-and-nat.md §4 layer 3, "superseded").
pub(super) fn latch_for(
    plan: &DtlsCallPlan,
    previous: Option<&IngressLatch>,
) -> (Option<Arc<IngressLatch>>, Option<SocketAddr>) {
    if plan.gate_on_ice || matches!(plan.secure_source, SourceFilter::Exact(_)) {
        return (None, None);
    }
    let old = previous.and_then(|previous| Some((previous.signalled, previous.adopted()?)));
    let (latch, kept) = match old {
        Some((signalled, adopted))
            if signalled_peer_moved(Some(signalled), Some(plan.secure_dst)) =>
        {
            let latch = if adopted == plan.secure_dst {
                SymmetricLatch::default()
            } else {
                SymmetricLatch::superseding(adopted)
            };
            (latch, None)
        }
        Some((_, adopted)) if plan.secure_source.accepts(adopted.ip()) => {
            (SymmetricLatch::default(), Some(adopted))
        }
        _ => (SymmetricLatch::default(), None),
    };
    (
        Some(Arc::new(IngressLatch::new(latch, plan.secure_dst, kept))),
        kept,
    )
}

impl<D: Datapath + Clone + 'static> DtlsBridge<D> {
    /// Where `endpoint`'s both-DTLS peer is sending from, once its symmetric latch adopted a source.
    /// `None` before then, and on a leg that carries no latch.
    pub fn latched_source(&self, endpoint: EndpointId) -> Option<SocketAddr> {
        self.flows.get(&endpoint)?.latch.as_ref()?.adopted()
    }

    /// Steer the reply toward `endpoint`'s peer to `adopted`, the source its latch moved to (RFC
    /// 4961): the other leg's flow and this leg's own association read the same destination.
    pub(super) fn follow_latch(&self, endpoint: EndpointId, adopted: SocketAddr) {
        if let Some(destination) = self.destinations.get(&endpoint) {
            let previous = destination.send_replace(Some(adopted));
            tracing::info!(
                target: "siphon_rtp::media",
                ?endpoint,
                ?previous,
                %adopted,
                "DTLS bridge latched its reply to the observed media source"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(text: &str) -> SocketAddr {
        text.parse().expect("address")
    }

    #[test]
    fn the_latch_reports_a_move_only_when_the_reply_changes() {
        let first = address("127.0.0.2:5000");
        let rebound = address("127.0.0.2:5002");
        let other = address("127.0.0.4:5000");
        let latch = IngressLatch::new(SymmetricLatch::default(), first, None);
        assert_eq!(
            latch.admit(first, None),
            Admission::Unchanged,
            "RTCP aims nothing"
        );
        assert_eq!(latch.adopted(), None);
        assert_eq!(latch.admit(first, Some(1)), Admission::Moved(first));
        assert_eq!(latch.admit(first, Some(1)), Admission::Unchanged);
        assert_eq!(
            latch.admit(other, Some(2)),
            Admission::Refused,
            "a second stream"
        );
        assert_eq!(
            latch.admit(rebound, Some(1)),
            Admission::Moved(rebound),
            "a rebind"
        );
        assert_eq!(latch.adopted(), Some(rebound));
    }

    fn plan(source: SourceFilter, gate_on_ice: bool, dst: &str) -> DtlsCallPlan {
        use siphon_rtp_dtls::{DtlsCertificate, DtlsRole};
        let certificate = DtlsCertificate::generate().expect("cert");
        DtlsCallPlan {
            tls_ids: super::super::SessionTlsIds::default(),
            plain_endpoint: EndpointId(2),
            plain_source: SourceFilter::Any,
            plain_dst: address("192.0.2.9:4000"),
            secure_endpoint: EndpointId(1),
            secure_source: source,
            secure_dst: address(dst),
            secure_local: address("127.0.0.1:30000"),
            peer_fingerprint: certificate.fingerprint(),
            certificate,
            role: DtlsRole::Server,
            gate_on_ice,
            ice_validated: None,
            plain_rtcp: None,
        }
    }

    #[test]
    fn only_a_leg_gated_on_any_source_and_not_on_ice_carries_a_latch() {
        let signalled = "192.0.2.1:4000";
        let exact = SourceFilter::Exact(address(signalled).ip());
        assert!(latch_for(&plan(exact, false, signalled), None).0.is_none());
        assert!(latch_for(&plan(SourceFilter::Any, true, signalled), None)
            .0
            .is_none());
        let (latch, kept) = latch_for(&plan(SourceFilter::Any, false, signalled), None);
        assert!(latch.is_some());
        assert_eq!(kept, None);
    }

    #[test]
    fn a_re_registration_keeps_the_reply_unless_the_peer_moved_and_then_refuses_its_old_transport()
    {
        let signalled = "192.0.2.1:4000";
        let behind_nat = address("198.51.100.7:31000");
        let (first, _) = latch_for(&plan(SourceFilter::Any, false, signalled), None);
        let first = first.expect("latch");
        assert_eq!(
            first.admit(behind_nat, Some(7)),
            Admission::Moved(behind_nat)
        );

        // The same answer again: a fresh latch, but the reply stays where the last one steered it.
        let (again, kept) = latch_for(&plan(SourceFilter::Any, false, signalled), Some(&first));
        assert_eq!(kept, Some(behind_nat));
        let again = again.expect("latch");
        assert_eq!(again.adopted(), Some(behind_nat));
        assert_eq!(again.admit(behind_nat, Some(7)), Admission::Unchanged);

        // A gate that no longer accepts the adopted source drops it.
        let subnet = SourceFilter::Subnet(address(signalled).ip(), 24);
        assert_eq!(
            latch_for(&plan(subnet, false, signalled), Some(&first)).1,
            None
        );

        // A re-answer that moves the peer: nothing kept, and the old transport cannot take the latch.
        let moved = "192.0.2.2:4000";
        let (fresh, kept) = latch_for(&plan(SourceFilter::Any, false, moved), Some(&first));
        assert_eq!(kept, None);
        let fresh = fresh.expect("latch");
        assert_eq!(fresh.adopted(), None);
        assert_eq!(fresh.admit(behind_nat, Some(7)), Admission::Refused);
        assert_eq!(
            fresh.admit(address(moved), Some(8)),
            Admission::Moved(address(moved))
        );
    }
}
