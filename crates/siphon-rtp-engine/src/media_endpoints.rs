//! The engine's live media endpoints, by bound address: the one list the built-in TURN server asks
//! before it relays to a loopback or private peer (RFC 8656 §21, docs/security-and-nat.md §11 R3).
//!
//! A TURN-only client on the engine's own network reaches the engine's media port through a relayed
//! candidate, and that port is on an address the TURN peer denylist refuses. The registry is what
//! lets the server accept exactly those ports and nothing else on the host: an endpoint is entered
//! when [`Engine`](crate::Engine) allocates it (`alloc_endpoints`, or the snapshot restore that
//! re-binds it) and leaves on the single release funnel (`release_endpoint`), so an address is live
//! for as long as a call holds its socket and not a moment longer.
//!
//! The per-packet read, [`OwnMediaEndpoints::is_live_media_endpoint`], is one sharded-map lookup. It is
//! not lock-free: `DashSet::contains` takes a shard read lock, held for the lookup alone and never
//! across an `.await`, which is the registry pattern used throughout the engine. It allocates
//! nothing.
//!
//! An endpoint is entered under every address a peer can name for it: its bound address when that
//! is not a wildcard (matching it by port alone would let a client aim the relay at that port on any
//! private host), and the address its own interface advertises for media (the `c=` / ICE host
//! candidate a peer is told), which differs from the bound one behind NAT or on a wildcard bind.
//! Both carry the socket's port. Never another interface's advertised address: behind a shared NAT
//! address with port forwarding that pair can be a different host. An endpoint with neither (a
//! wildcard bind advertising nothing) is not entered. Addresses are held canonicalised, so an
//! IPv4-mapped spelling and the plain IPv4 one are the same key.

use std::net::{IpAddr, SocketAddr};

use dashmap::DashMap;
use siphon_rtp_datapath::{Endpoint, EndpointId};
use siphon_rtp_turn::OwnMediaEndpoints;

/// The live media endpoints of one engine.
#[derive(Debug, Default)]
pub struct MediaEndpointRegistry {
    /// The addresses each live endpoint is entered under (its bound address, or for a wildcard bind
    /// each advertised address), so a release (which only has the id) removes exactly what
    /// `register` added.
    bound: DashMap<EndpointId, Vec<SocketAddr>>,
    /// The addresses a peer can name, each with how many endpoints hold it, for the per-packet lookup.
    addresses: DashMap<SocketAddr, usize>,
    /// How many live endpoints sit on each IP, for [`OwnMediaEndpoints::hosts_media_on`].
    per_ip: DashMap<IpAddr, usize>,
}

impl MediaEndpointRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enter a freshly bound endpoint under its bound address (unless a wildcard) and, when it
    /// differs, under `advertised`, the address its own interface advertises for it (see the module
    /// doc). Registering an id again replaces its earlier entry: the old addresses are removed first,
    /// so nothing of the first registration outlives the release.
    pub fn register(&self, endpoint: Endpoint, advertised: Option<IpAddr>) {
        let port = endpoint.local_addr.port();
        let mut addresses: Vec<SocketAddr> = Vec::new();
        let bound = endpoint.local_addr.ip().to_canonical();
        if !bound.is_unspecified() {
            addresses.push(SocketAddr::new(bound, port));
        }
        if let Some(ip) = advertised.map(|ip| ip.to_canonical()) {
            let address = SocketAddr::new(ip, port);
            if !ip.is_unspecified() && !addresses.contains(&address) {
                addresses.push(address);
            }
        }
        // RFC 8656 §21: a replaced entry must not leave a stale allowance behind.
        self.release(endpoint.id);
        if addresses.is_empty() {
            return;
        }
        self.bound.insert(endpoint.id, addresses.clone());
        for address in addresses {
            *self.addresses.entry(address).or_insert(0) += 1;
            *self.per_ip.entry(address.ip()).or_insert(0) += 1;
        }
    }

    /// Remove an endpoint on its release. Idempotent: an unknown id is ignored.
    pub fn release(&self, id: EndpointId) {
        let Some((_, addresses)) = self.bound.remove(&id) else {
            return;
        };
        for address in addresses {
            if let Some(mut count) = self.addresses.get_mut(&address) {
                *count = count.saturating_sub(1);
            }
            self.addresses.remove_if(&address, |_, count| *count == 0);
            let ip = address.ip();
            if let Some(mut count) = self.per_ip.get_mut(&ip) {
                *count = count.saturating_sub(1);
            }
            self.per_ip.remove_if(&ip, |_, count| *count == 0);
        }
    }

    /// How many endpoints are live.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bound.len()
    }

    /// Whether no endpoint is live.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bound.is_empty()
    }
}

impl OwnMediaEndpoints for MediaEndpointRegistry {
    fn hosts_media_on(&self, ip: IpAddr) -> bool {
        self.per_ip.contains_key(&ip.to_canonical())
    }

    fn is_live_media_endpoint(&self, endpoint: SocketAddr) -> bool {
        self.addresses.contains_key(&SocketAddr::new(
            endpoint.ip().to_canonical(),
            endpoint.port(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn endpoint(id: u64, ip: [u8; 4], port: u16) -> Endpoint {
        Endpoint {
            id: EndpointId(id),
            local_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port),
        }
    }

    #[test]
    fn a_registered_endpoint_is_live_until_it_is_released() {
        let registry = MediaEndpointRegistry::new();
        let media = endpoint(1, [127, 0, 0, 1], 30_000);
        assert!(!registry.is_live_media_endpoint(media.local_addr));
        registry.register(media, None);
        assert!(registry.is_live_media_endpoint(media.local_addr));
        assert_eq!(registry.len(), 1);
        registry.release(media.id);
        assert!(!registry.is_live_media_endpoint(media.local_addr));
        assert!(registry.is_empty());
    }

    #[test]
    fn only_the_exact_ip_and_port_pair_is_live() {
        let registry = MediaEndpointRegistry::new();
        registry.register(endpoint(1, [127, 0, 0, 1], 30_000), None);
        let same_ip_other_port = SocketAddr::from(([127, 0, 0, 1], 30_001));
        let other_ip_same_port = SocketAddr::from(([127, 0, 0, 2], 30_000));
        assert!(!registry.is_live_media_endpoint(same_ip_other_port));
        assert!(!registry.is_live_media_endpoint(other_ip_same_port));
    }

    #[test]
    fn an_ip_hosts_media_while_any_endpoint_on_it_is_live() {
        let registry = MediaEndpointRegistry::new();
        let first = endpoint(1, [192, 0, 2, 10], 30_000);
        let second = endpoint(2, [192, 0, 2, 10], 30_002);
        registry.register(first, None);
        registry.register(second, None);
        assert!(registry.hosts_media_on(first.local_addr.ip()));
        registry.release(first.id);
        assert!(
            registry.hosts_media_on(second.local_addr.ip()),
            "one still there"
        );
        registry.release(second.id);
        assert!(!registry.hosts_media_on(second.local_addr.ip()));
    }

    #[test]
    fn releasing_twice_or_an_unknown_id_changes_nothing() {
        let registry = MediaEndpointRegistry::new();
        let kept = endpoint(1, [192, 0, 2, 10], 30_000);
        let freed = endpoint(2, [192, 0, 2, 10], 30_002);
        registry.register(kept, None);
        registry.register(freed, None);
        registry.release(freed.id);
        registry.release(freed.id);
        registry.release(EndpointId(99));
        assert!(registry.is_live_media_endpoint(kept.local_addr));
        assert!(registry.hosts_media_on(kept.local_addr.ip()));
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn registering_the_same_endpoint_twice_counts_it_once() {
        let registry = MediaEndpointRegistry::new();
        let media = endpoint(1, [192, 0, 2, 10], 30_000);
        registry.register(media, None);
        registry.register(media, None);
        registry.release(media.id);
        assert!(!registry.hosts_media_on(media.local_addr.ip()));
    }

    fn v4(octets: [u8; 4]) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(octets))
    }

    #[test]
    fn a_wildcard_bound_endpoint_with_no_advertised_address_is_never_live() {
        let registry = MediaEndpointRegistry::new();
        let wildcard = endpoint(1, [0, 0, 0, 0], 30_000);
        registry.register(wildcard, None);
        assert!(registry.is_empty());
        assert!(!registry.is_live_media_endpoint(SocketAddr::from(([10, 0, 0, 5], 30_000))));
        assert!(!registry.is_live_media_endpoint(wildcard.local_addr));
    }

    #[test]
    fn a_wildcard_bound_endpoint_is_live_on_its_advertised_address_and_port_only() {
        let registry = MediaEndpointRegistry::new();
        let wildcard = endpoint(1, [0, 0, 0, 0], 30_000);
        registry.register(wildcard, Some(v4([192, 0, 2, 10])));
        assert!(registry.is_live_media_endpoint(SocketAddr::from(([192, 0, 2, 10], 30_000))));
        assert!(registry.hosts_media_on(v4([192, 0, 2, 10])));
        assert!(!registry.is_live_media_endpoint(SocketAddr::from(([192, 0, 2, 10], 30_001))));
        assert!(!registry.is_live_media_endpoint(SocketAddr::from(([10, 0, 0, 5], 30_000))));
        assert!(!registry.is_live_media_endpoint(wildcard.local_addr));
        assert!(!registry.hosts_media_on(v4([10, 0, 0, 5])));
    }

    #[test]
    fn an_unspecified_advertised_address_is_never_entered() {
        let registry = MediaEndpointRegistry::new();
        registry.register(endpoint(1, [0, 0, 0, 0], 30_000), Some(v4([0, 0, 0, 0])));
        assert!(registry.is_empty());
    }

    #[test]
    fn a_concrete_bind_behind_nat_is_live_on_its_bound_and_its_advertised_address() {
        let registry = MediaEndpointRegistry::new();
        let behind_nat = endpoint(1, [10, 0, 0, 5], 30_000);
        registry.register(behind_nat, Some(v4([203, 0, 113, 5])));
        assert!(registry.is_live_media_endpoint(SocketAddr::from(([10, 0, 0, 5], 30_000))));
        assert!(registry.is_live_media_endpoint(SocketAddr::from(([203, 0, 113, 5], 30_000))));
        assert!(!registry.is_live_media_endpoint(SocketAddr::from(([203, 0, 113, 5], 30_001))));
        registry.release(behind_nat.id);
        assert!(!registry.hosts_media_on(v4([10, 0, 0, 5])));
        assert!(!registry.hosts_media_on(v4([203, 0, 113, 5])));
    }

    #[test]
    fn an_endpoint_is_never_entered_under_another_endpoints_advertised_address() {
        let registry = MediaEndpointRegistry::new();
        registry.register(endpoint(1, [0, 0, 0, 0], 30_000), Some(v4([192, 0, 2, 10])));
        registry.register(
            endpoint(2, [0, 0, 0, 0], 30_002),
            Some(v4([198, 51, 100, 7])),
        );
        assert!(registry.is_live_media_endpoint(SocketAddr::from(([192, 0, 2, 10], 30_000))));
        assert!(registry.is_live_media_endpoint(SocketAddr::from(([198, 51, 100, 7], 30_002))));
        assert!(!registry.is_live_media_endpoint(SocketAddr::from(([198, 51, 100, 7], 30_000))));
        assert!(!registry.is_live_media_endpoint(SocketAddr::from(([192, 0, 2, 10], 30_002))));
    }

    #[test]
    fn releasing_a_wildcard_endpoint_removes_everything_it_added() {
        let registry = MediaEndpointRegistry::new();
        let first = endpoint(1, [0, 0, 0, 0], 30_000);
        let second = endpoint(2, [0, 0, 0, 0], 30_002);
        registry.register(first, Some(v4([192, 0, 2, 10])));
        registry.register(second, Some(v4([192, 0, 2, 10])));
        registry.release(first.id);
        assert!(!registry.is_live_media_endpoint(SocketAddr::from(([192, 0, 2, 10], 30_000))));
        assert!(registry.is_live_media_endpoint(SocketAddr::from(([192, 0, 2, 10], 30_002))));
        assert!(registry.hosts_media_on(v4([192, 0, 2, 10])));
        registry.release(second.id);
        assert!(registry.is_empty());
        assert!(!registry.hosts_media_on(v4([192, 0, 2, 10])));
    }

    #[test]
    fn re_registering_an_id_replaces_its_addresses_and_release_leaves_nothing() {
        let registry = MediaEndpointRegistry::new();
        let media = endpoint(1, [0, 0, 0, 0], 30_000);
        registry.register(media, Some(v4([192, 0, 2, 10])));
        registry.register(media, Some(v4([198, 51, 100, 7])));
        assert!(!registry.is_live_media_endpoint(SocketAddr::from(([192, 0, 2, 10], 30_000))));
        assert!(registry.is_live_media_endpoint(SocketAddr::from(([198, 51, 100, 7], 30_000))));
        registry.release(media.id);
        assert!(registry.is_empty());
        assert!(!registry.hosts_media_on(v4([192, 0, 2, 10])));
        assert!(!registry.hosts_media_on(v4([198, 51, 100, 7])));
        assert!(!registry.is_live_media_endpoint(SocketAddr::from(([198, 51, 100, 7], 30_000))));
    }

    #[test]
    fn an_ipv4_mapped_spelling_matches_the_plain_ipv4_address_both_ways() {
        let registry = MediaEndpointRegistry::new();
        let mapped_bind = Endpoint {
            id: EndpointId(1),
            local_addr: "[::ffff:192.0.2.10]:30000".parse().unwrap(),
        };
        registry.register(mapped_bind, None);
        assert!(registry.is_live_media_endpoint(SocketAddr::from(([192, 0, 2, 10], 30_000))));
        assert!(registry.hosts_media_on(v4([192, 0, 2, 10])));
        let mapped_peer: SocketAddr = "[::ffff:192.0.2.10]:30000".parse().unwrap();
        assert!(registry.is_live_media_endpoint(mapped_peer));
        assert!(registry.hosts_media_on(mapped_peer.ip()));
        registry.release(mapped_bind.id);
        assert!(registry.is_empty());
        assert!(!registry.hosts_media_on(v4([192, 0, 2, 10])));

        let plain_bind = endpoint(2, [192, 0, 2, 11], 30_002);
        registry.register(plain_bind, None);
        let mapped_lookup: SocketAddr = "[::ffff:192.0.2.11]:30002".parse().unwrap();
        assert!(registry.is_live_media_endpoint(mapped_lookup));
    }

    #[test]
    fn concurrent_register_and_release_drain_to_empty() {
        let registry = std::sync::Arc::new(MediaEndpointRegistry::new());
        let threads: Vec<_> = (0..8u64)
            .map(|thread| {
                let registry = registry.clone();
                std::thread::spawn(move || {
                    for round in 0..500u64 {
                        let id = thread * 1_000 + round;
                        let media = Endpoint {
                            id: EndpointId(id),
                            local_addr: SocketAddr::from((
                                [192, 0, 2, 10],
                                20_000 + (id % 9_000) as u16,
                            )),
                        };
                        registry.register(media, None);
                        registry.release(media.id);
                    }
                })
            })
            .collect();
        for handle in threads {
            handle.join().expect("thread");
        }
        // Ports collide across threads (same address, different ids), so the address set may have
        // lost an entry another id still held; what must hold is that nothing is left once every id
        // has been released.
        assert!(registry.is_empty());
        assert!(!registry.hosts_media_on(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))));
    }
}
