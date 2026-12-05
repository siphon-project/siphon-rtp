//! Which peers a relay may exchange traffic with, in either [`PeerMode`] (RFC 8656 §9, §11, §21).
//!
//! Two decisions, both made by the allocation actor: [`TurnConfig::peer_access`] at CreatePermission
//! and ChannelBind (one IP, because a TURN permission names an IP only, RFC 8656 §9) and
//! [`TurnConfig::relay_peer_permitted`] on **every** relayed datagram (a full `(IP, port)`).

use std::net::{IpAddr, SocketAddr};

use crate::{CallBinding, PeerIpPolicy, PeerMode, TurnConfig};

/// How the peer policy treats one peer IP (see [`TurnConfig::peer_access`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerAccess {
    /// The denylist permits it: every port.
    Open,
    /// The host has live media endpoints on it, or a cluster entry covers it: only the live own
    /// endpoints and the entry's `(IP, port range)`, checked per packet.
    OwnEndpointsOnly,
    /// Refused.
    Forbidden,
}

/// Which rule let a relayed packet pass (see [`TurnConfig::relay_peer_route`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelayPeer {
    /// The denylist permits the peer.
    Open,
    /// A live media endpoint of this node.
    OwnMedia,
    /// An address and port of another cluster node's media (RFC 8656 §21).
    Cluster,
}

impl TurnConfig {
    /// How the peer policy treats `ip` at CreatePermission / ChannelBind (RFC 8656 §9.2, §11.2, §21).
    ///
    /// [`PeerMode::OwnMedia`]: [`PeerAccess::OwnEndpointsOnly`] when the host reports live media
    /// endpoints on `ip` or a [`TurnConfig::cluster_peers`] entry covers it, [`PeerAccess::Forbidden`] for every other address, public or not, and also
    /// when no host view is configured (fail closed; the server refuses to start without one).
    ///
    /// [`PeerMode::Denylist`]: an IP the denylist permits is [`PeerAccess::Open`]. One it denies only
    /// as loopback or private is [`PeerAccess::OwnEndpointsOnly`] when the host reports live media
    /// endpoints on it, and [`PeerAccess::Forbidden`] otherwise, as is anything the denylist denies
    /// for another reason (explicit entry, link-local, multicast, unspecified).
    #[cfg(test)]
    pub(crate) fn peer_access(&self, ip: IpAddr) -> PeerAccess {
        self.peer_access_bound(ip, None)
    }

    /// [`peer_access`](Self::peer_access) for an allocation that may be bound to a call.
    ///
    /// A bound allocation (RFC 8656 §21, [`CallBinding`]) is judged by that call's endpoints alone:
    /// [`PeerAccess::OwnEndpointsOnly`] when the call has a live endpoint on `ip`, otherwise
    /// [`PeerAccess::Forbidden`], in either [`PeerMode`]. Neither the denylist, the node's other
    /// endpoints nor a cluster entry widens it, and an ended call hosts nothing.
    pub(crate) fn peer_access_bound(
        &self,
        ip: IpAddr,
        binding: Option<&CallBinding>,
    ) -> PeerAccess {
        // One spelling per peer: an IPv4-mapped IPv6 address is the IPv4 address it wraps
        // (RFC 8656 §21).
        let ip = ip.to_canonical();
        if let Some(binding) = binding {
            let hosted = self
                .own_media_endpoints
                .as_ref()
                .is_some_and(|own| binding.hosts_media_on(own.as_ref(), ip));
            return if hosted {
                PeerAccess::OwnEndpointsOnly
            } else {
                PeerAccess::Forbidden
            };
        }
        let hosted = || {
            self.own_media_endpoints
                .as_ref()
                .is_some_and(|own| own.hosts_media_on(ip))
        };
        match self.peer_mode {
            PeerMode::OwnMedia => {
                // A cluster entry's network is accepted like a host of this node's media: the
                // permission names an IP only (RFC 8656 §9), the per-packet check bounds the port.
                if hosted() || self.cluster_peers.iter().any(|entry| entry.covers_ip(ip)) {
                    PeerAccess::OwnEndpointsOnly
                } else {
                    PeerAccess::Forbidden
                }
            }
            PeerMode::Denylist => {
                let policy: &PeerIpPolicy = &self.denied_peers;
                if policy.permits(ip) {
                    PeerAccess::Open
                } else if policy.denied_only_by_range(ip) && hosted() {
                    PeerAccess::OwnEndpointsOnly
                } else {
                    PeerAccess::Forbidden
                }
            }
        }
    }

    /// Whether a relayed packet to or from `peer` may pass, checked on **every** packet, in both
    /// directions (RFC 8656 §21). There is no fast path that skips it.
    ///
    /// [`PeerMode::OwnMedia`]: while `peer` is a live media endpoint of the host right now, or an
    /// address and port inside a [`TurnConfig::cluster_peers`] entry, so a
    /// permission (IP-only, RFC 8656 §9) opens exactly the ports the host has bound for calls and
    /// none of its other ports, nor a port a finished call has released.
    ///
    /// [`PeerMode::Denylist`]: a permitted peer always passes; one denied only as loopback or private
    /// passes while it is a live media endpoint.
    ///
    /// Allocation-free: a canonicalisation, a policy check and at most one sharded-map read.
    #[must_use]
    pub fn relay_peer_permitted(&self, peer: SocketAddr) -> bool {
        self.relay_peer_route(peer).is_some()
    }

    /// [`relay_peer_permitted`](Self::relay_peer_permitted) for an allocation bound to the call
    /// `binding` names: whether `peer` is a live media endpoint of that call right now.
    #[must_use]
    pub fn relay_peer_permitted_bound(&self, binding: &CallBinding, peer: SocketAddr) -> bool {
        self.relay_peer_route_bound(peer, Some(binding)).is_some()
    }

    /// Which rule lets a relayed packet to or from `peer` pass, `None` when none does.
    pub(crate) fn relay_peer_route(&self, peer: SocketAddr) -> Option<RelayPeer> {
        self.relay_peer_route_bound(peer, None)
    }

    /// [`relay_peer_route`](Self::relay_peer_route) for an allocation that may be bound to a call
    /// (RFC 8656 §21): a bound allocation passes a packet only to or from a live endpoint of its
    /// call, in either [`PeerMode`], never through the denylist, a cluster entry or another call's
    /// endpoint. Checked on every packet, both directions, and allocation-free.
    pub(crate) fn relay_peer_route_bound(
        &self,
        peer: SocketAddr,
        binding: Option<&CallBinding>,
    ) -> Option<RelayPeer> {
        let peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
        if let Some(binding) = binding {
            let live = self
                .own_media_endpoints
                .as_ref()
                .is_some_and(|own| binding.is_live_endpoint(own.as_ref(), peer));
            return live.then_some(RelayPeer::OwnMedia);
        }
        let live = || {
            self.own_media_endpoints
                .as_ref()
                .is_some_and(|own| own.is_live_media_endpoint(peer))
        };
        match self.peer_mode {
            PeerMode::OwnMedia => {
                // RFC 8656 §21: a live own endpoint, or an address and port inside a cluster
                // entry's range. Never an address alone.
                if live() {
                    Some(RelayPeer::OwnMedia)
                } else if self.cluster_peers.iter().any(|entry| entry.contains(peer)) {
                    Some(RelayPeer::Cluster)
                } else {
                    None
                }
            }
            PeerMode::Denylist => {
                let policy = &self.denied_peers;
                if policy.permits(peer.ip()) {
                    Some(RelayPeer::Open)
                } else if policy.denied_only_by_range(peer.ip()) && live() {
                    Some(RelayPeer::OwnMedia)
                } else {
                    None
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::net::{IpAddr, SocketAddr};
    use std::sync::Arc;

    use super::{PeerAccess, RelayPeer};
    use crate::{ClusterPeerSpec, OwnMediaEndpoints, PeerMode, TurnConfig};

    /// A host with media on `192.0.2.10:30000` and `127.0.0.1:30002`.
    struct Host(HashSet<SocketAddr>);

    impl Host {
        fn new() -> Arc<Self> {
            Arc::new(Self(
                ["192.0.2.10:30000", "127.0.0.1:30002"]
                    .iter()
                    .map(|text| text.parse().expect("endpoint"))
                    .collect(),
            ))
        }
    }

    impl OwnMediaEndpoints for Host {
        fn hosts_media_on(&self, ip: IpAddr) -> bool {
            self.0.iter().any(|endpoint| endpoint.ip() == ip)
        }
        fn is_live_media_endpoint(&self, endpoint: SocketAddr) -> bool {
            self.0.contains(&endpoint)
        }
    }

    fn config(mode: PeerMode) -> TurnConfig {
        let mut config = TurnConfig::new("realm", b"secret".to_vec());
        config.peer_mode = mode;
        config.own_media_endpoints = Some(Host::new());
        config
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("ip")
    }

    fn endpoint(text: &str) -> SocketAddr {
        text.parse().expect("endpoint")
    }

    /// A host that also names a call: `call-a` (generation 3) owns `192.0.2.10:30000`.
    struct CallHost;

    impl OwnMediaEndpoints for CallHost {
        fn hosts_media_on(&self, ip: IpAddr) -> bool {
            ip == ip_of("192.0.2.10") || ip == ip_of("127.0.0.1")
        }
        fn is_live_media_endpoint(&self, endpoint: SocketAddr) -> bool {
            endpoint == "192.0.2.10:30000".parse::<SocketAddr>().expect("endpoint")
                || endpoint == "127.0.0.1:30002".parse::<SocketAddr>().expect("endpoint")
        }
        fn call_binding(&self, tag: &str) -> Option<u64> {
            (tag == "call-a").then_some(3)
        }
        fn call_hosts_media_on(&self, tag: &str, generation: u64, ip: IpAddr) -> bool {
            tag == "call-a" && generation == 3 && ip == ip_of("192.0.2.10")
        }
        fn is_call_media_endpoint(&self, tag: &str, generation: u64, endpoint: SocketAddr) -> bool {
            tag == "call-a"
                && generation == 3
                && endpoint == "192.0.2.10:30000".parse::<SocketAddr>().expect("endpoint")
        }
    }

    fn ip_of(text: &str) -> IpAddr {
        text.parse().expect("ip")
    }

    fn call_config(mode: PeerMode) -> TurnConfig {
        let mut config = TurnConfig::new("realm", b"secret".to_vec());
        config.peer_mode = mode;
        config.own_media_endpoints = Some(Arc::new(CallHost));
        config.cluster_peers = vec![ClusterPeerSpec::parse("198.51.100.0/24:20000-20999")
            .expect("entry")
            .resolve(None)
            .expect("ports")];
        config
    }

    #[test]
    fn a_bound_allocation_is_judged_by_its_calls_endpoints_in_both_modes() {
        let binding = crate::CallBinding::pinned_to("call-a", 3);
        for mode in [PeerMode::OwnMedia, PeerMode::Denylist] {
            let config = call_config(mode);
            assert_eq!(
                config.peer_access_bound(ip("192.0.2.10"), Some(&binding)),
                PeerAccess::OwnEndpointsOnly
            );
            // The node hosts media on 127.0.0.1 too, but not this call's.
            for other in ["127.0.0.1", "198.51.100.7", "203.0.113.9", "198.51.100.99"] {
                assert_eq!(
                    config.peer_access_bound(ip(other), Some(&binding)),
                    PeerAccess::Forbidden,
                    "{mode:?} {other}"
                );
            }
            assert_eq!(
                config.relay_peer_route_bound(endpoint("192.0.2.10:30000"), Some(&binding)),
                Some(RelayPeer::OwnMedia)
            );
            for other in [
                "192.0.2.10:30001",
                "127.0.0.1:30002",
                "198.51.100.7:20500",
                "203.0.113.9:40000",
            ] {
                assert_eq!(
                    config.relay_peer_route_bound(endpoint(other), Some(&binding)),
                    None,
                    "{mode:?} {other}"
                );
            }
        }
    }

    #[test]
    fn a_binding_of_another_generation_or_tag_reaches_nothing() {
        let config = call_config(PeerMode::OwnMedia);
        for binding in [
            crate::CallBinding::pinned_to("call-a", 2),
            crate::CallBinding::pinned_to("call-b", 3),
        ] {
            assert_eq!(
                config.peer_access_bound(ip("192.0.2.10"), Some(&binding)),
                PeerAccess::Forbidden
            );
            assert!(!config.relay_peer_permitted_bound(&binding, endpoint("192.0.2.10:30000")));
        }
    }

    #[test]
    fn an_unbound_allocation_keeps_the_node_wide_view_beside_a_bound_one() {
        let config = call_config(PeerMode::OwnMedia);
        assert_eq!(
            config.peer_access_bound(ip("127.0.0.1"), None),
            PeerAccess::OwnEndpointsOnly
        );
        assert_eq!(
            config.peer_access_bound(ip("198.51.100.7"), None),
            PeerAccess::OwnEndpointsOnly,
            "the cluster entry is node-wide only"
        );
        assert!(config.relay_peer_permitted(endpoint("127.0.0.1:30002")));
    }

    #[test]
    fn a_bound_allocation_without_a_host_view_fails_closed() {
        let binding = crate::CallBinding::pinned_to("call-a", 3);
        let config = TurnConfig::new("realm", b"secret".to_vec());
        assert_eq!(
            config.peer_access_bound(ip("203.0.113.9"), Some(&binding)),
            PeerAccess::Forbidden
        );
        assert!(!config.relay_peer_permitted_bound(&binding, endpoint("203.0.113.9:40000")));
    }

    #[test]
    fn own_media_forbids_a_public_peer_at_permission_time() {
        let config = config(PeerMode::OwnMedia);
        assert_eq!(
            config.peer_access(ip("198.51.100.7")),
            PeerAccess::Forbidden
        );
        assert_eq!(config.peer_access(ip("2001:db8::7")), PeerAccess::Forbidden);
    }

    #[test]
    fn own_media_forbids_a_private_peer_the_host_does_not_serve() {
        let config = config(PeerMode::OwnMedia);
        for peer in [
            "10.1.2.3",
            "192.168.0.9",
            "127.0.0.2",
            "169.254.1.1",
            "0.0.0.0",
        ] {
            assert_eq!(
                config.peer_access(ip(peer)),
                PeerAccess::Forbidden,
                "{peer}"
            );
        }
    }

    #[test]
    fn own_media_accepts_an_ip_the_host_serves_and_judges_each_packet_by_port() {
        let config = config(PeerMode::OwnMedia);
        assert_eq!(
            config.peer_access(ip("192.0.2.10")),
            PeerAccess::OwnEndpointsOnly
        );
        assert!(config.relay_peer_permitted(endpoint("192.0.2.10:30000")));
        // The host's IP, a port that is not a live media endpoint.
        assert!(!config.relay_peer_permitted(endpoint("192.0.2.10:30001")));
        assert!(!config.relay_peer_permitted(endpoint("192.0.2.10:22")));
        // A public address is never a live endpoint.
        assert!(!config.relay_peer_permitted(endpoint("198.51.100.7:30000")));
    }

    #[test]
    fn own_media_judges_an_ipv4_mapped_peer_as_the_ipv4_address_it_wraps() {
        let config = config(PeerMode::OwnMedia);
        assert_eq!(
            config.peer_access(ip("::ffff:192.0.2.10")),
            PeerAccess::OwnEndpointsOnly
        );
        assert_eq!(
            config.peer_access(ip("::ffff:198.51.100.7")),
            PeerAccess::Forbidden
        );
        assert!(config.relay_peer_permitted(endpoint("[::ffff:192.0.2.10]:30000")));
        assert!(!config.relay_peer_permitted(endpoint("[::ffff:192.0.2.10]:30001")));
        assert!(!config.relay_peer_permitted(endpoint("[::ffff:198.51.100.7]:30000")));
    }

    #[test]
    fn own_media_without_a_host_view_fails_closed() {
        let mut config = config(PeerMode::OwnMedia);
        config.own_media_endpoints = None;
        assert_eq!(config.peer_access(ip("192.0.2.10")), PeerAccess::Forbidden);
        assert!(!config.relay_peer_permitted(endpoint("192.0.2.10:30000")));
    }

    fn cluster_config(entries: &[&str]) -> TurnConfig {
        let mut config = config(PeerMode::OwnMedia);
        config.cluster_peers = entries
            .iter()
            .map(|text| {
                ClusterPeerSpec::parse(text)
                    .expect("entry")
                    .resolve(Some((30000, 30100)))
                    .expect("ports")
            })
            .collect();
        config
    }

    #[test]
    fn own_media_accepts_a_cluster_ip_at_permission_time_and_a_non_cluster_one_is_refused() {
        let config = cluster_config(&["198.51.100.20:31000-31100", "203.0.113.0/24"]);
        assert_eq!(
            config.peer_access(ip("198.51.100.20")),
            PeerAccess::OwnEndpointsOnly
        );
        assert_eq!(
            config.peer_access(ip("203.0.113.77")),
            PeerAccess::OwnEndpointsOnly
        );
        assert_eq!(
            config.peer_access(ip("::ffff:198.51.100.20")),
            PeerAccess::OwnEndpointsOnly
        );
        // A public peer that is in no entry stays refused, as does a neighbour of an entry.
        assert_eq!(
            config.peer_access(ip("198.51.100.21")),
            PeerAccess::Forbidden
        );
        assert_eq!(config.peer_access(ip("8.8.8.8")), PeerAccess::Forbidden);
        // This node's own host still works beside the list.
        assert_eq!(
            config.peer_access(ip("192.0.2.10")),
            PeerAccess::OwnEndpointsOnly
        );
    }

    #[test]
    fn a_cluster_peer_is_judged_per_packet_by_its_entry_port_range() {
        let config = cluster_config(&["198.51.100.20:31000-31100"]);
        assert!(config.relay_peer_permitted(endpoint("198.51.100.20:31000")));
        assert!(config.relay_peer_permitted(endpoint("198.51.100.20:31100")));
        assert!(!config.relay_peer_permitted(endpoint("198.51.100.20:30999")));
        assert!(!config.relay_peer_permitted(endpoint("198.51.100.20:31101")));
        assert!(!config.relay_peer_permitted(endpoint("198.51.100.20:22")));
        assert!(!config.relay_peer_permitted(endpoint("198.51.100.21:31000")));
        assert!(config.relay_peer_permitted(endpoint("[::ffff:198.51.100.20]:31050")));
        assert!(!config.relay_peer_permitted(endpoint("[::ffff:198.51.100.20]:32000")));
    }

    #[test]
    fn a_cluster_entry_without_ports_covers_the_media_range_only() {
        let config = cluster_config(&["198.51.100.20"]);
        assert!(config.relay_peer_permitted(endpoint("198.51.100.20:30000")));
        assert!(config.relay_peer_permitted(endpoint("198.51.100.20:30100")));
        assert!(!config.relay_peer_permitted(endpoint("198.51.100.20:30101")));
        assert!(!config.relay_peer_permitted(endpoint("198.51.100.20:29999")));
    }

    #[test]
    fn a_cluster_entry_never_widens_what_a_non_cluster_public_peer_may_reach() {
        let config = cluster_config(&["198.51.100.20"]);
        assert!(!config.relay_peer_permitted(endpoint("8.8.8.8:30000")));
        assert!(!config.relay_peer_permitted(endpoint("[2001:db8::7]:30000")));
    }

    #[test]
    fn the_route_names_the_rule_and_this_nodes_own_endpoint_wins_over_its_own_cluster_entry() {
        // The node's own address appears in the shared list: the live endpoint is counted as own
        // media, a port the list covers but no call holds still passes as a cluster peer.
        let config = cluster_config(&["192.0.2.10:30000-30100", "198.51.100.20"]);
        assert_eq!(
            config.relay_peer_route(endpoint("192.0.2.10:30000")),
            Some(RelayPeer::OwnMedia)
        );
        assert_eq!(
            config.relay_peer_route(endpoint("192.0.2.10:30050")),
            Some(RelayPeer::Cluster)
        );
        assert_eq!(
            config.relay_peer_route(endpoint("198.51.100.20:30050")),
            Some(RelayPeer::Cluster)
        );
        assert_eq!(config.relay_peer_route(endpoint("198.51.100.20:22")), None);
    }

    #[test]
    fn the_denylist_mode_ignores_the_cluster_list() {
        let mut config = cluster_config(&["10.9.8.7:30000-30100"]);
        config.peer_mode = PeerMode::Denylist;
        assert_eq!(config.peer_access(ip("10.9.8.7")), PeerAccess::Forbidden);
        assert!(!config.relay_peer_permitted(endpoint("10.9.8.7:30050")));
    }

    #[test]
    fn denylist_keeps_a_public_peer_open_on_every_port() {
        let config = config(PeerMode::Denylist);
        assert_eq!(config.peer_access(ip("198.51.100.7")), PeerAccess::Open);
        assert!(config.relay_peer_permitted(endpoint("198.51.100.7:40000")));
        assert!(config.relay_peer_permitted(endpoint("[::ffff:198.51.100.7]:40000")));
    }

    #[test]
    fn denylist_keeps_the_private_range_exemption_for_live_own_endpoints_only() {
        let config = config(PeerMode::Denylist);
        assert_eq!(
            config.peer_access(ip("127.0.0.1")),
            PeerAccess::OwnEndpointsOnly
        );
        assert!(config.relay_peer_permitted(endpoint("127.0.0.1:30002")));
        assert!(!config.relay_peer_permitted(endpoint("127.0.0.1:30003")));
        assert_eq!(config.peer_access(ip("10.1.2.3")), PeerAccess::Forbidden);
        assert_eq!(config.peer_access(ip("169.254.1.1")), PeerAccess::Forbidden);
    }
}
