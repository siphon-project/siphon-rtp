//! What a leg carried when it owns no endpoint of its own.
//!
//! A leg's CDR counters are its endpoint's datapath counters. A phone call on a data-only call's
//! association borrows that call's endpoint for the app's leg (`engine::association`), so the
//! endpoint's counters are the whole association's: the DTLS handshake, the channels' SCTP and the
//! STUN of ICE, with the phone call's media among them. The phone call's own media actor is the one
//! place that sees exactly that media, so it counts it here, with one atomic add per packet and no
//! allocation, and the engine reads it for the leg's CDR, `query` and `media_started`.
//!
//! The data-only call's own counters stay the endpoint's, and therefore include the phone call's
//! media (docs/control/json.md, "Counters of a phone call on an association").

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use siphon_rtp_datapath::EndpointStats;

/// The media one borrowing leg sent and received, counted by the actor that carries it.
#[derive(Debug, Default)]
pub struct LegTraffic {
    packets_in: AtomicU64,
    bytes_in: AtomicU64,
    packets_out: AtomicU64,
    bytes_out: AtomicU64,
    packets_dropped: AtomicU64,
    accepted: AtomicBool,
    announced: AtomicBool,
}

impl LegTraffic {
    /// A datagram of `length` bytes reached the actor on the borrowed endpoint, before its gates.
    pub fn count_in(&self, length: usize) {
        self.packets_in.fetch_add(1, Ordering::Relaxed);
        self.bytes_in.fetch_add(length as u64, Ordering::Relaxed);
    }

    /// A datagram of `length` bytes left the borrowed endpoint for the leg's party.
    pub fn count_out(&self, length: usize) {
        self.packets_out.fetch_add(1, Ordering::Relaxed);
        self.bytes_out.fetch_add(length as u64, Ordering::Relaxed);
    }

    /// A datagram counted by [`Self::count_in`] was refused or dropped by the actor.
    pub fn count_dropped(&self) {
        self.packets_dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// A datagram counted by [`Self::count_in`] cleared the actor's gates. The actor marks it only
    /// after its verdict, so a datagram still being processed (or about to be dropped for failing
    /// SRTP authentication) never reads as started media.
    pub fn count_accepted(&self) {
        if !self.accepted.load(Ordering::Relaxed) {
            self.accepted.store(true, Ordering::Release);
        }
    }

    /// The counters, in the shape of an endpoint's.
    #[must_use]
    pub fn snapshot(&self) -> EndpointStats {
        EndpointStats {
            packets_in: self.packets_in.load(Ordering::Relaxed),
            packets_out: self.packets_out.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            packets_dropped: self.packets_dropped.load(Ordering::Relaxed),
            packets_lost: 0,
        }
    }

    /// Whether a datagram has cleared the actor's gates: the leg's media has started. This is the
    /// actor's own verdict ([`Self::count_accepted`]), not inferred from `packets_in` and
    /// `packets_dropped`, which the actor updates on either side of processing a datagram.
    #[must_use]
    pub fn started(&self) -> bool {
        self.accepted.load(Ordering::Acquire)
    }

    /// Claim the one `media_started` of this leg: `true` for the first caller only.
    #[must_use]
    pub fn announce(&self) -> bool {
        self.announced
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn a_new_leg_has_carried_nothing() {
        let traffic = LegTraffic::default();
        assert_eq!(traffic.snapshot(), EndpointStats::default());
        assert!(!traffic.started());
    }

    #[test]
    fn counts_packets_and_bytes_each_way() {
        let traffic = LegTraffic::default();
        traffic.count_in(182);
        traffic.count_in(182);
        traffic.count_out(100);
        let stats = traffic.snapshot();
        assert_eq!((stats.packets_in, stats.bytes_in), (2, 364));
        assert_eq!((stats.packets_out, stats.bytes_out), (1, 100));
        assert_eq!(stats.packets_dropped, 0);
    }

    #[test]
    fn media_has_started_only_once_a_packet_cleared_the_gates() {
        let traffic = LegTraffic::default();
        traffic.count_in(10);
        traffic.count_dropped();
        assert!(
            !traffic.started(),
            "the only packet was dropped, so nothing was accepted"
        );
        traffic.count_in(10);
        traffic.count_accepted();
        assert!(traffic.started());
        assert_eq!(traffic.snapshot().packets_dropped, 1);
    }

    #[test]
    fn a_packet_still_in_the_actor_has_not_started_media() {
        // The actor counts a datagram in before it runs the gates and SRTP, and only then knows
        // whether it is dropped. A poll in between must not take an unauthenticated first packet
        // for started media: that would spend the one announcement on nothing.
        let traffic = LegTraffic::default();
        traffic.count_in(10);
        assert!(!traffic.started(), "no verdict on the packet yet");
        traffic.count_accepted();
        assert!(traffic.started());
    }

    #[test]
    fn media_started_is_claimed_once() {
        let traffic = LegTraffic::default();
        assert!(traffic.announce());
        assert!(!traffic.announce());
    }

    #[test]
    fn concurrent_counting_loses_nothing() {
        let traffic = Arc::new(LegTraffic::default());
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let traffic = traffic.clone();
                std::thread::spawn(move || {
                    for _ in 0..1000 {
                        traffic.count_in(2);
                        traffic.count_out(3);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().expect("counting thread");
        }
        let stats = traffic.snapshot();
        assert_eq!((stats.packets_in, stats.bytes_in), (4000, 8000));
        assert_eq!((stats.packets_out, stats.bytes_out), (4000, 12000));
    }

    #[test]
    fn only_one_of_many_claimants_announces() {
        let traffic = Arc::new(LegTraffic::default());
        let claims: Vec<_> = (0..8)
            .map(|_| {
                let traffic = traffic.clone();
                std::thread::spawn(move || traffic.announce())
            })
            .collect();
        let won = claims
            .into_iter()
            .map(|claim| claim.join().expect("claimant"))
            .filter(|won| *won)
            .count();
        assert_eq!(won, 1);
    }
}
