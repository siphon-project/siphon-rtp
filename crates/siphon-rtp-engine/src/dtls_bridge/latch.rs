//! The symmetric reply latch of a both-DTLS leg (`PipelineKind::DtlsBoth`, `both.rs`): the same
//! SSRC-consistent [`SymmetricLatch`] the SDES bridge runs (docs/security-and-nat.md §4 layer 3),
//! decided after the leg's own association authenticated the datagram (RFC 3711 §3.3).
//!
//! The source gate checks an address, and on a `symmetric` leg nothing at all, so without the latch a
//! second transport sending a stream under a new SSRC that authenticates would be relayed beside the
//! party's own, and a NAT rebind of the party's stream would be heard while the reply stayed on the
//! old port. The latch adopts the first authenticated RTP source, follows a rebind of that stream (a
//! new source keeping its SSRC, RFC 3550 §8, RFC 4961), and drops anything else. Every leg not
//! managed by ICE carries one, as on the SDES bridge; an ICE leg moves only on an authenticated
//! check (§4 layer 4, RFC 8445 §7.3).
//!
//! A latch belongs to one registration. Its moves are published into the destination watch it was
//! bound to, under its own lock, and the next registration retires it under the same lock before it
//! re-points the leg: a handler still holding a replaced flow can admit, but never steer the
//! destination the new registration set, even when a kept association reuses the watch.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};

use siphon_rtp_datapath::{signalled_peer_moved, Datapath, EndpointId};

use crate::reply_latch::{ReplyLatch, SymmetricLatch};

use super::{DtlsBridge, DtlsCallPlan, SecureDestination};

/// One registration's latch on a both-DTLS leg, and the address that registration signalled.
pub(super) struct IngressLatch {
    state: Mutex<LatchState>,
    signalled: SocketAddr,
    /// Where this registration's reply goes: the leg's destination watch, which the other leg's flow
    /// and this leg's association read. Bound once the leg's runtime exists.
    destination: OnceLock<SecureDestination>,
}

#[derive(Default)]
struct LatchState {
    latch: SymmetricLatch,
    /// The source the latch last steered the reply to.
    adopted: Option<SocketAddr>,
    /// A later registration replaced this one: it publishes nothing more.
    retired: bool,
}

/// What a registration takes over from the latch of the one it replaces.
#[derive(Clone)]
struct Handover {
    signalled: SocketAddr,
    adopted: Option<SocketAddr>,
    /// The bar a move set, while nothing has latched since: the latch itself, so the bar keeps the
    /// deadline it was set with.
    superseded: Option<SymmetricLatch>,
    /// The stream the latch learned (its source and SSRC, RFC 3550 §8), once it learned one.
    stream: Option<SymmetricLatch>,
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
            state: Mutex::new(LatchState {
                latch,
                adopted,
                retired: false,
            }),
            signalled,
            destination: OnceLock::new(),
        }
    }

    /// Publish this latch's moves into `destination` from now on.
    pub(super) fn bind(&self, destination: SecureDestination) {
        let _ = self.destination.set(destination);
    }

    /// Admit one datagram from `source` that already authenticated under the leg's association;
    /// `ssrc` is its [`rtp_media_ssrc`](siphon_rtp_datapath::rtp_media_ssrc), that arrived at
    /// `arrival_micros` on the datapath's microsecond clock. A move is published
    /// before the lock is released, unless a later registration retired the latch, which then
    /// reports none. A poisoned lock refuses, as a latch that can no longer decide must not admit.
    pub(super) fn admit(
        &self,
        source: SocketAddr,
        ssrc: Option<u32>,
        arrival_micros: u64,
    ) -> Admission {
        let Ok(mut state) = self.state.lock() else {
            tracing::error!(
                "DTLS bridge latch mutex poisoned; dropping the datagram rather than admitting it \
                 past a latch that can no longer decide"
            );
            return Admission::Refused;
        };
        match state.latch.admit(source, ssrc, arrival_micros) {
            ReplyLatch::Reject => Admission::Refused,
            ReplyLatch::Accept(Some(adopted))
                if state.adopted != Some(adopted) && !state.retired =>
            {
                state.adopted = Some(adopted);
                if let Some(destination) = self.destination.get() {
                    destination.send_replace(Some(adopted));
                }
                Admission::Moved(adopted)
            }
            ReplyLatch::Accept(_) => Admission::Unchanged,
        }
    }

    /// The latch's state, handed to the media actor that holds the leg so a stranger who sends
    /// first after the hand-over meets an established latch (docs/security-and-nat.md §4 layer 3).
    pub(super) fn carry(&self) -> SymmetricLatch {
        self.state
            .lock()
            .map(|state| state.latch.clone())
            .unwrap_or_default()
    }

    /// Take back the state of the actor that held the leg: when it learned a stream, the latch, the
    /// source it adopted, and the reply, which follows that source (a rebind learned during the hold
    /// included) unless a later registration retired this latch. When it learned none but carries a
    /// bar on a transport a move left, the bar, with the deadline it was set with, unless this latch
    /// is stricter ([`SymmetricLatch::stricter`]): the bridge's latch is never made emptier.
    pub(super) fn resume(&self, latch: SymmetricLatch) {
        let learned = latch.ssrc().and(latch.source());
        if learned.is_none() && latch.superseded().is_none() {
            return;
        }
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let Some(source) = learned else {
            state.latch = std::mem::take(&mut state.latch).stricter(latch);
            return;
        };
        state.latch = latch;
        if state.adopted != Some(source) && !state.retired {
            state.adopted = Some(source);
            if let Some(destination) = self.destination.get() {
                destination.send_replace(Some(source));
            }
        }
    }

    /// Publish the source this latch adopted into its destination, under the lock [`Self::admit`]
    /// publishes under, so a rebind that lands first is never overwritten by the older source the
    /// registration kept: the adopted source and the published destination cannot disagree.
    pub(super) fn publish_adopted(&self) {
        let Ok(state) = self.state.lock() else {
            return;
        };
        if let (Some(adopted), Some(destination), false) =
            (state.adopted, self.destination.get(), state.retired)
        {
            destination.send_replace(Some(adopted));
        }
    }

    /// The leg's association was replaced by a new handshake: drop what was carried from the one
    /// before, the bar on a superseded transport, the stream the replaced latch learned and the
    /// source it adopted. The new association starts at the signalled address, where its handshake
    /// is answered, until its own stream latches.
    ///
    /// Both hold only while the association, and so its keys, is kept: the bar keeps out the old
    /// transport's stragglers, which can still authenticate, and the stream keeps out a second one.
    /// A new association has new keys (RFC 5764 §4.2), so the old stream no longer authenticates
    /// (RFC 3711 §3.3), and a datagram that does comes from the party that just handshook, from
    /// whatever transport and under whatever SSRC it now sends. Kept, the bar would shut that party
    /// out of its own old port for good, and the stream out of a restarted SSRC.
    pub(super) fn forget_association(&self) {
        match self.state.lock() {
            Ok(mut state) => {
                state.latch = SymmetricLatch::default();
                state.adopted = None;
            }
            Err(_) => tracing::error!(
                "DTLS bridge latch mutex poisoned; it refuses every datagram until re-registered"
            ),
        }
    }

    /// The source the latch steers the reply to, once one was adopted.
    pub(super) fn adopted(&self) -> Option<SocketAddr> {
        self.state.lock().ok()?.adopted
    }

    /// Stop publishing, and hand over what the next registration carries on from. Under the lock
    /// [`Self::admit`] publishes under, so no move of this latch lands after it.
    fn retire(&self) -> Handover {
        let mut handover = Handover {
            signalled: self.signalled,
            adopted: None,
            superseded: None,
            stream: None,
        };
        match self.state.lock() {
            Ok(mut state) => {
                state.retired = true;
                handover.adopted = state.adopted;
                handover.superseded = state.latch.superseded().map(|_| state.latch.clone());
                handover.stream = state.latch.ssrc().map(|_| state.latch.clone());
            }
            Err(_) => tracing::error!(
                "DTLS bridge latch mutex poisoned; the replacing registration starts afresh"
            ),
        }
        handover
    }
}

/// The latch a registration of `plan` installs, and the adopted source its reply keeps, from
/// `previous`, the latch of the registration it replaces, which this retires.
///
/// A fresh latch per registration, as the SDES bridge builds one: a renegotiation re-points the leg.
/// What the previous one adopted keeps the reply while the gate still accepts it and the peer was
/// not moved. A re-answer that moves the peer drops it, and the fresh latch refuses exactly that
/// transport until it latches again: the replaced socket can keep sending its old stream, which the
/// gate would let take the empty latch. The bar is carried across further registrations until a
/// source latches, so a repeated answer cannot lift it (docs/security-and-nat.md §4 layer 3,
/// "superseded"). Where the reply is kept, so is the stream the replaced latch learned (its source
/// and SSRC): a fresh latch that kept only the address would adopt whoever sends first after the
/// registration (RFC 3550 §8). Bar, stream and kept reply hold only while the association is kept:
/// when the leg starts a new one the caller drops them ([`IngressLatch::forget_association`]) and
/// does not apply the returned reply, so the new handshake is answered at the signalled address.
///
/// `now_micros` is the datapath's microsecond clock: a bar this registration sets runs out
/// [`SUPERSEDED_BAR_MICROS`](crate::reply_latch::SUPERSEDED_BAR_MICROS) after it, and a carried one
/// keeps the deadline it was set with.
pub(super) fn latch_for(
    plan: &DtlsCallPlan,
    previous: Option<&IngressLatch>,
    now_micros: u64,
) -> (Option<Arc<IngressLatch>>, Option<SocketAddr>) {
    // Retired whatever this registration becomes, before the caller re-points the leg.
    let handover = previous.map(IngressLatch::retire);
    if plan.gate_on_ice || plan.latch_off {
        return (None, None);
    }
    let bar = |transport: SocketAddr| {
        if transport == plan.secure_dst {
            SymmetricLatch::default()
        } else {
            SymmetricLatch::superseding(transport, now_micros)
        }
    };
    let (latch, kept) = match handover {
        Some(Handover {
            signalled,
            adopted: Some(adopted),
            ..
        }) if signalled_peer_moved(Some(signalled), Some(plan.secure_dst)) => (bar(adopted), None),
        // A carried bar keeps the deadline it was set with: a repeated answer neither lifts it nor
        // restarts its window.
        Some(Handover {
            adopted: None,
            superseded: Some(barred),
            ..
        }) if barred.pending_bar(now_micros).is_some() => match barred.pending_bar(now_micros) {
            Some(transport) if transport != plan.secure_dst => (barred, None),
            _ => (SymmetricLatch::default(), None),
        },
        Some(Handover {
            adopted: Some(adopted),
            stream,
            ..
        }) if plan.secure_source.accepts(adopted.ip()) => {
            (stream.unwrap_or_default(), Some(adopted))
        }
        // A move before anything latched: the replaced socket is the destination signalled before
        // it, and it still authenticates under the kept association (docs/security-and-nat.md §4
        // layer 3, "superseded").
        Some(Handover {
            signalled,
            adopted: None,
            ..
        }) if signalled_peer_moved(Some(signalled), Some(plan.secure_dst)) => {
            (bar(signalled), None)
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

    /// Re-decide the reply latch of a leg kept across a renegotiation ([`DtlsBridge::renegotiate`]),
    /// from the latch the previous registration carried, and put the reply back where that latch
    /// steered it: re-pointing the leg reset the destination to the signalled address. A flow
    /// bridged to a second association is decided by `both.rs`; a held flow gets its latch here too,
    /// which the release resumes the actor's stream into.
    pub(super) fn relatch(&self, plan: &DtlsCallPlan) {
        if let Some(latch) = self.install_latch(plan) {
            latch.publish_adopted();
        }
    }

    /// The installing half of [`Self::relatch`]: the flow holds the new latch when this returns.
    pub(super) fn install_latch(&self, plan: &DtlsCallPlan) -> Option<Arc<IngressLatch>> {
        let destination = self
            .destinations
            .get(&plan.secure_endpoint)
            .map(|entry| entry.value().clone())?;
        let mut flow = self.flows.get_mut(&plan.secure_endpoint)?;
        // A held leg has no latch while ICE manages it, and gets one here when the renegotiation
        // drops ICE: the release then resumes into it what the actor learned.
        if flow.bridges_dtls() {
            return None;
        }
        let (latch, _) = latch_for(plan, flow.latch.as_deref(), self.datapath.now_micros());
        if let Some(latch) = &latch {
            latch.bind(destination);
        }
        flow.latch = latch.clone();
        latch
    }

    /// The latch of a leg registered for the media pipeline, which a held leg that is re-keyed (a new
    /// fingerprint or `a=tls-id`, RFC 8842 §3.1) comes back as: a fresh one bound to `destination`,
    /// none on a leg ICE manages. A pipeline flow never admits to it, so it stays empty until the
    /// release resumes what the actor learned into it ([`IngressLatch::resume`]).
    pub(super) fn latch_for_pipeline(
        no_latch: bool,
        signalled: SocketAddr,
        destination: &SecureDestination,
    ) -> Option<Arc<IngressLatch>> {
        if no_latch {
            return None;
        }
        let latch = Arc::new(IngressLatch::new(
            SymmetricLatch::default(),
            signalled,
            None,
        ));
        latch.bind(destination.clone());
        Some(latch)
    }

    /// The latch of a registration that starts a new association on `plan`'s secure endpoint, from
    /// the one it replaces: the reply stays with the stream the replaced latch learned while the gate
    /// accepts it and the peer was not moved (RFC 3550 §8, RFC 4961), and the bar of a move does not
    /// carry, as nothing of the old transport opens under the new keys (`forget_association`).
    pub(super) fn latch_of_new_association(
        &self,
        plan: &DtlsCallPlan,
    ) -> Option<Arc<IngressLatch>> {
        let previous = self
            .flows
            .get(&plan.secure_endpoint)
            .and_then(|flow| flow.latch.clone());
        let (latch, _) = latch_for(plan, previous.as_deref(), self.datapath.now_micros());
        if let Some(latch) = &latch {
            latch.forget_association();
        }
        // The new association handshakes at the signalled address: no reply is kept for it.
        latch
    }

    /// Whether `endpoint`'s flow runs a symmetric latch (`false` on an ICE-gated leg, which moves
    /// only on an authenticated check).
    pub fn has_latch(&self, endpoint: EndpointId) -> bool {
        self.flows
            .get(&endpoint)
            .is_some_and(|flow| flow.latch.is_some())
    }

    /// Admit one authenticated datagram to `latch`, the latch of the flow the handler read for
    /// `endpoint`; a move it reports was already published into that latch's own destination.
    pub(super) fn admit_to_latch(
        &self,
        endpoint: EndpointId,
        latch: &IngressLatch,
        source: SocketAddr,
        ssrc: Option<u32>,
        arrival_micros: u64,
    ) -> Admission {
        let admission = latch.admit(source, ssrc, arrival_micros);
        if let Admission::Moved(adopted) = admission {
            tracing::info!(
                target: "siphon_rtp::media",
                ?endpoint,
                %adopted,
                "DTLS bridge latched its reply to the observed media source"
            );
        }
        admission
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reply_latch::SUPERSEDED_BAR_MICROS;
    use siphon_rtp_datapath::SourceFilter;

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
            latch.admit(first, None, 0),
            Admission::Unchanged,
            "RTCP aims nothing"
        );
        assert_eq!(latch.adopted(), None);
        assert_eq!(latch.admit(first, Some(1), 0), Admission::Moved(first));
        assert_eq!(latch.admit(first, Some(1), 0), Admission::Unchanged);
        assert_eq!(
            latch.admit(other, Some(2), 0),
            Admission::Refused,
            "a second stream"
        );
        assert_eq!(
            latch.admit(rebound, Some(1), 0),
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
            latch_off: false,
            ice_validated: None,
            plain_rtcp: None,
        }
    }

    #[test]
    fn every_leg_not_managed_by_ice_carries_a_latch() {
        // An exact gate checks the address, not the port: a second stream from another port of the
        // party's address, or a NAT rebind to one, is the latch's to decide (RFC 3550 §8, RFC 4961).
        let signalled = "192.0.2.1:4000";
        let exact = SourceFilter::Exact(address(signalled).ip());
        let (latch, kept) = latch_for(&plan(exact, false, signalled), None, 0);
        let latch = latch.expect("an exactly gated leg latches");
        assert_eq!(kept, None);
        assert_eq!(
            latch.admit(address(signalled), Some(1), 0),
            Admission::Moved(address(signalled))
        );
        assert_eq!(
            latch.admit(address("192.0.2.1:4002"), Some(2), 0),
            Admission::Refused,
            "a second stream from another port of the same address"
        );
        assert!(
            latch_for(&plan(SourceFilter::Any, true, signalled), None, 0)
                .0
                .is_none()
        );
        assert!(latch_for(&plan(exact, true, signalled), None, 0)
            .0
            .is_none());
        let (latch, kept) = latch_for(&plan(SourceFilter::Any, false, signalled), None, 0);
        assert!(latch.is_some());
        assert_eq!(kept, None);
    }

    #[test]
    fn an_asymmetric_plan_installs_no_latch_even_on_a_leg_ice_does_not_manage() {
        // `asymmetric`: the leg never learns, so there is no latch to move the reply destination
        // and nothing for a later re-registration to carry over.
        let signalled = "192.0.2.1:4000";
        let exact = SourceFilter::Exact(address(signalled).ip());
        let mut asymmetric = plan(exact, false, signalled);
        asymmetric.latch_off = true;
        let (latch, kept) = latch_for(&asymmetric, None, 0);
        assert!(latch.is_none());
        assert_eq!(kept, None);
        // Moving the peer on a re-answer is no different: still no latch, no bar to carry.
        asymmetric.secure_dst = address("192.0.2.1:4002");
        let (latch, kept) = latch_for(&asymmetric, None, 0);
        assert!(latch.is_none());
        assert_eq!(kept, None);
        // The same plan without the flag does latch (the control).
        let (latch, _) = latch_for(&plan(exact, false, signalled), None, 0);
        assert!(latch.is_some());
    }

    #[test]
    fn a_move_before_the_first_packet_bars_the_previously_signalled_transport() {
        // Nothing latched under the first registration; the re-answer moves the peer to another
        // port of the same address, whose old socket may still be sending: it must not take the
        // empty latch (docs/security-and-nat.md §4 layer 3, "superseded").
        let before = address("192.0.2.1:4000");
        let (first, _) = latch_for(&plan(SourceFilter::Any, false, "192.0.2.1:4000"), None, 0);
        let first = first.expect("latch");
        let (moved, kept) = latch_for(
            &plan(SourceFilter::Any, false, "192.0.2.1:4002"),
            Some(&first),
            0,
        );
        assert_eq!(kept, None);
        let moved = moved.expect("latch");
        assert_eq!(
            moved.admit(before, Some(7), 0),
            Admission::Refused,
            "the previously signalled transport cannot take the latch"
        );
        let new = address("192.0.2.1:4002");
        assert_eq!(moved.admit(new, Some(8), 0), Admission::Moved(new));
        // Moving back onto the previously signalled transport bars nothing.
        let (first, _) = latch_for(&plan(SourceFilter::Any, false, "192.0.2.1:4000"), None, 0);
        let (back, _) = latch_for(
            &plan(SourceFilter::Any, false, "192.0.2.1:4002"),
            first.as_deref(),
            0,
        );
        let (back, _) = latch_for(
            &plan(SourceFilter::Any, false, "192.0.2.1:4000"),
            back.as_deref(),
            0,
        );
        assert_eq!(
            back.expect("latch").admit(before, Some(7), 0),
            Admission::Moved(before)
        );
    }

    #[test]
    fn an_expired_bar_is_not_carried_into_a_further_move() {
        let a = address("192.0.2.1:4000");
        let b = address("192.0.2.1:4002");
        let window = crate::reply_latch::SUPERSEDED_BAR_MICROS;
        let plan_to = |port: u16| plan(SourceFilter::Any, false, &format!("192.0.2.1:{port}"));
        let (first, _) = latch_for(&plan_to(4000), None, 0);
        let first = first.expect("latch");
        assert_eq!(first.admit(a, Some(7), 0), Admission::Moved(a));
        let (to_b, _) = latch_for(&plan_to(4002), Some(&first), 0);
        let to_b = to_b.expect("latch");
        // B -> C after A's window ran out, nothing latched: B is the replaced socket, barred afresh.
        let (to_c, _) = latch_for(&plan_to(4004), Some(&to_b), window);
        let to_c = to_c.expect("latch");
        assert_eq!(to_c.admit(b, Some(9), window), Admission::Refused);
        assert_eq!(
            to_c.admit(b, Some(9), 2 * window),
            Admission::Moved(b),
            "the fresh window, not the expired one"
        );
    }

    #[test]
    fn successive_moves_keep_the_first_bar_and_a_move_back_lifts_it() {
        let a = address("192.0.2.1:4000");
        let plan_to = |port: u16| plan(SourceFilter::Any, false, &format!("192.0.2.1:{port}"));
        let (first, _) = latch_for(&plan_to(4000), None, 0);
        let first = first.expect("latch");
        assert_eq!(first.admit(a, Some(7), 0), Admission::Moved(a));
        // A -> B -> C before anything latched: A stays barred, with the first move's deadline.
        let (to_b, _) = latch_for(&plan_to(4002), Some(&first), 0);
        let to_b = to_b.expect("latch");
        let (to_c, _) = latch_for(&plan_to(4004), Some(&to_b), 1_000);
        let to_c = to_c.expect("latch");
        assert_eq!(to_c.admit(a, Some(7), 1_000), Admission::Refused);
        assert_eq!(
            to_c.admit(a, Some(7), crate::reply_latch::SUPERSEDED_BAR_MICROS),
            Admission::Moved(a),
            "the window the first move set, not one restarted by the second"
        );
        // A -> B -> A: the peer is back on the barred transport, which bars nothing.
        let (back, _) = latch_for(&plan_to(4000), Some(&to_b), 0);
        assert_eq!(
            back.expect("latch").admit(a, Some(7), 0),
            Admission::Moved(a)
        );
    }

    #[test]
    fn a_repeated_registration_before_the_moved_peer_sends_keeps_the_superseded_bar() {
        let old = address("198.51.100.7:31000");
        let (first, _) = latch_for(&plan(SourceFilter::Any, false, "192.0.2.1:4000"), None, 0);
        let first = first.expect("latch");
        assert_eq!(first.admit(old, Some(7), 0), Admission::Moved(old));
        // A re-answer moves the peer: the fresh latch bars the old transport.
        let moved = plan(SourceFilter::Any, false, "192.0.2.2:4000");
        let (barred, _) = latch_for(&moved, Some(&first), 0);
        let barred = barred.expect("latch");
        // The same answer again, before the new transport has sent anything.
        let (again, kept) = latch_for(&moved, Some(&barred), 0);
        assert_eq!(kept, None);
        let again = again.expect("latch");
        assert_eq!(
            again.admit(old, Some(7), 0),
            Admission::Refused,
            "the old transport's stream still cannot take the latch"
        );
        // Moved once more, still before anything latched: the bar stays.
        let (onward, _) = latch_for(
            &plan(SourceFilter::Any, false, "192.0.2.3:4000"),
            Some(&again),
            0,
        );
        let onward = onward.expect("latch");
        assert_eq!(onward.admit(old, Some(7), 0), Admission::Refused);
        let new = address("192.0.2.3:4000");
        assert_eq!(onward.admit(new, Some(8), 0), Admission::Moved(new));
        // Lifted by the first latch, as `SymmetricLatch` lifts it.
        let (after, _) = latch_for(
            &plan(SourceFilter::Any, false, "192.0.2.3:4000"),
            Some(&onward),
            0,
        );
        assert_eq!(after.expect("latch").adopted(), Some(new));
    }

    #[test]
    fn a_bar_carried_by_a_repeated_answer_keeps_the_deadline_its_move_set() {
        // Barred by the move at `moved_at`, carried by a repeated answer half a window later: the
        // carry neither lifts the bar nor restarts its window (docs/security-and-nat.md §4 layer 3).
        let old = address("198.51.100.7:31000");
        let (first, _) = latch_for(&plan(SourceFilter::Any, false, "192.0.2.1:4000"), None, 0);
        let first = first.expect("latch");
        assert_eq!(first.admit(old, Some(7), 0), Admission::Moved(old));
        let moved = plan(SourceFilter::Any, false, "192.0.2.2:4000");
        let moved_at = 1_000;
        let (barred, _) = latch_for(&moved, Some(&first), moved_at);
        let later = moved_at + SUPERSEDED_BAR_MICROS / 2;
        let (again, _) = latch_for(&moved, Some(&barred.expect("latch")), later);
        let again = again.expect("latch");
        let lifts_at = moved_at + SUPERSEDED_BAR_MICROS;
        assert_eq!(again.admit(old, Some(7), lifts_at - 1), Admission::Refused);
        assert_eq!(
            again.admit(old, Some(7), lifts_at),
            Admission::Moved(old),
            "a party that stayed on its old port is heard once the window has passed"
        );
    }

    #[test]
    fn a_new_association_lifts_the_bar_and_a_kept_one_does_not() {
        let old = address("198.51.100.7:31000");
        let (first, _) = latch_for(&plan(SourceFilter::Any, false, "192.0.2.1:4000"), None, 0);
        let first = first.expect("latch");
        assert_eq!(first.admit(old, Some(7), 0), Admission::Moved(old));
        let moved = plan(SourceFilter::Any, false, "192.0.2.2:4000");
        let (kept, _) = latch_for(&moved, Some(&first), 0);
        let kept = kept.expect("latch");
        let (rekeyed, _) = latch_for(&moved, Some(&kept), 0);
        let rekeyed = rekeyed.expect("latch");
        assert_eq!(
            kept.admit(old, Some(7), 0),
            Admission::Refused,
            "kept: barred"
        );
        rekeyed.forget_association();
        assert_eq!(
            rekeyed.admit(old, Some(9), 0),
            Admission::Moved(old),
            "a new association's stream is heard from the old transport"
        );
    }

    #[test]
    fn a_kept_reply_keeps_the_stream_it_was_learned_from() {
        let signalled = "192.0.2.1:4000";
        let behind_nat = address("198.51.100.7:31000");
        let stranger = address("198.51.100.8:31000");
        let (first, _) = latch_for(&plan(SourceFilter::Any, false, signalled), None, 0);
        let first = first.expect("latch");
        assert_eq!(
            first.admit(behind_nat, Some(7), 0),
            Admission::Moved(behind_nat)
        );
        let (again, kept) = latch_for(&plan(SourceFilter::Any, false, signalled), Some(&first), 0);
        let again = again.expect("latch");
        assert_eq!(kept, Some(behind_nat));
        assert_eq!(
            again.admit(stranger, Some(9), 0),
            Admission::Refused,
            "a repeated registration does not hand the latched leg to whoever sends first"
        );
        let rebound = address("198.51.100.7:31002");
        assert_eq!(
            again.admit(rebound, Some(7), 0),
            Admission::Moved(rebound),
            "its own stream still rebinds"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_handler_of_a_replaced_registration_cannot_steer_the_new_one() {
        // A handler read the flow (and its latch) before control re-registered the endpoint, and
        // admits a rebind under the old registration afterwards. The new registration's destination,
        // which the other leg's flow and this leg's association both read, must not move.
        use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
        use siphon_rtp_dtls::{DtlsCertificate, DtlsRole};
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("near");
        let far = datapath.alloc_endpoint().await.expect("far");
        let engine = DtlsCertificate::generate().expect("cert");
        let near_fingerprint = DtlsCertificate::generate().expect("cert").fingerprint();
        let far_fingerprint = DtlsCertificate::generate().expect("cert").fingerprint();
        let leg = |own: &siphon_rtp_datapath::Endpoint,
                   other: &siphon_rtp_datapath::Endpoint,
                   fingerprint: &siphon_rtp_dtls::Fingerprint,
                   dst: &str| DtlsCallPlan {
            tls_ids: super::super::SessionTlsIds::default(),
            plain_endpoint: other.id,
            plain_source: SourceFilter::Any,
            plain_dst: address("192.0.2.9:4000"),
            secure_endpoint: own.id,
            secure_source: SourceFilter::Any,
            secure_dst: address(dst),
            secure_local: own.local_addr,
            certificate: engine.clone(),
            role: DtlsRole::Server,
            peer_fingerprint: siphon_rtp_dtls::Fingerprint::new(
                fingerprint.hash_function.clone(),
                fingerprint.bytes.clone(),
            ),
            gate_on_ice: false,
            latch_off: false,
            ice_validated: None,
            plain_rtcp: None,
        };
        let bridge = DtlsBridge::new(datapath.clone());
        bridge.register_both(
            leg(&near, &far, &near_fingerprint, "192.0.2.1:4000"),
            leg(&far, &near, &far_fingerprint, "192.0.2.2:4000"),
        );
        let stale = bridge
            .flows
            .get(&near.id)
            .and_then(|flow| flow.latch.clone())
            .expect("the near leg latches");
        // Control moves the near party; both associations are kept, so the destination watch is the
        // same one.
        let kept = bridge.register_both(
            leg(&near, &far, &near_fingerprint, "192.0.2.3:4000"),
            leg(&far, &near, &far_fingerprint, "192.0.2.2:4000"),
        );
        assert_eq!(kept.len(), 2);
        let destination = || {
            bridge
                .flows
                .get(&far.id)
                .and_then(|flow| flow.secure_dst.as_ref().and_then(|dst| *dst.borrow()))
        };
        assert_eq!(destination(), Some(address("192.0.2.3:4000")));
        // The stale handler admits a rebind under the replaced registration.
        let rebound = address("198.51.100.7:31000");
        let _ = bridge.admit_to_latch(near.id, &stale, rebound, Some(7), 0);
        assert_eq!(
            destination(),
            Some(address("192.0.2.3:4000")),
            "the other leg still sends where the new registration points"
        );
        assert_eq!(bridge.latched_source(near.id), None);
        bridge.deregister([near.id, far.id]);
    }

    #[test]
    fn a_re_registration_keeps_the_reply_unless_the_peer_moved_and_then_refuses_its_old_transport()
    {
        let signalled = "192.0.2.1:4000";
        let behind_nat = address("198.51.100.7:31000");
        let (first, _) = latch_for(&plan(SourceFilter::Any, false, signalled), None, 0);
        let first = first.expect("latch");
        assert_eq!(
            first.admit(behind_nat, Some(7), 0),
            Admission::Moved(behind_nat)
        );

        // The same answer again: a fresh latch, but the reply stays where the last one steered it.
        let (again, kept) = latch_for(&plan(SourceFilter::Any, false, signalled), Some(&first), 0);
        assert_eq!(kept, Some(behind_nat));
        let again = again.expect("latch");
        assert_eq!(again.adopted(), Some(behind_nat));
        assert_eq!(again.admit(behind_nat, Some(7), 0), Admission::Unchanged);

        // A gate that no longer accepts the adopted source drops it.
        let subnet = SourceFilter::Subnet(address(signalled).ip(), 24);
        assert_eq!(
            latch_for(&plan(subnet, false, signalled), Some(&first), 0).1,
            None
        );

        // A re-answer that moves the peer: nothing kept, and the old transport cannot take the latch.
        let moved = "192.0.2.2:4000";
        let (fresh, kept) = latch_for(&plan(SourceFilter::Any, false, moved), Some(&first), 0);
        assert_eq!(kept, None);
        let fresh = fresh.expect("latch");
        assert_eq!(fresh.adopted(), None);
        assert_eq!(fresh.admit(behind_nat, Some(7), 0), Admission::Refused);
        assert_eq!(
            fresh.admit(address(moved), Some(8), 0),
            Admission::Moved(address(moved))
        );
    }

    #[test]
    fn the_superseded_bar_outlives_a_kept_association_and_not_a_new_one() {
        let old = address("198.51.100.7:31000");
        let (first, _) = latch_for(&plan(SourceFilter::Any, false, "192.0.2.1:4000"), None, 0);
        let first = first.expect("latch");
        assert_eq!(first.admit(old, Some(7), 0), Admission::Moved(old));
        let moved = plan(SourceFilter::Any, false, "192.0.2.2:4000");
        let (kept_keys, _) = latch_for(&moved, Some(&first), 0);
        assert_eq!(
            kept_keys.expect("latch").admit(old, Some(7), 0),
            Admission::Refused,
            "unchanged keys: the old transport's stragglers are barred"
        );
        let (first, _) = latch_for(&plan(SourceFilter::Any, false, "192.0.2.1:4000"), None, 0);
        let first = first.expect("latch");
        assert_eq!(first.admit(old, Some(7), 0), Admission::Moved(old));
        let (new_keys, _) = latch_for(&moved, Some(&first), 0);
        new_keys.as_ref().expect("latch").forget_association();
        assert_eq!(
            new_keys.expect("latch").admit(old, Some(7), 0),
            Admission::Moved(old),
            "new keys: what authenticates is the party, from its old port too"
        );
    }

    #[test]
    fn what_a_holder_learned_comes_back_and_an_empty_latch_changes_nothing() {
        let party = address("127.0.0.2:5000");
        let rebound = address("127.0.0.2:5002");
        let stranger = address("127.0.0.2:5004");
        let bridge = IngressLatch::new(SymmetricLatch::default(), party, None);
        assert_eq!(bridge.admit(party, Some(1), 0), Admission::Moved(party));
        // The holder starts from what the bridge learned: a second stream is refused at once.
        let mut held = bridge.carry();
        assert_eq!(held.ssrc(), Some(1));
        assert_eq!(held.admit(stranger, Some(2), 0), ReplyLatch::Reject);
        assert_eq!(
            held.admit(rebound, Some(1), 0),
            ReplyLatch::Accept(Some(rebound))
        );
        // A holder that learned nothing leaves the bridge's latch as it was.
        bridge.resume(SymmetricLatch::default());
        assert_eq!(bridge.admit(party, Some(1), 0), Admission::Unchanged);
        // One that followed a rebind hands it back, and the reply follows it at once; the
        // transport it left is a second stream now.
        bridge.resume(held);
        assert_eq!(bridge.adopted(), Some(rebound));
        assert_eq!(bridge.admit(rebound, Some(1), 0), Admission::Unchanged);
        assert_eq!(bridge.admit(party, Some(3), 0), Admission::Refused);
    }
}
