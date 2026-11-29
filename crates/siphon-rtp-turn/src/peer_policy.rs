//! Which peers a relay may exchange traffic with, in either [`PeerMode`] (RFC 8656 §9, §11, §21).
//!
//! Two decisions, both made by the allocation actor: [`TurnConfig::peer_access`] at CreatePermission
//! and ChannelBind (one IP, because a TURN permission names an IP only, RFC 8656 §9) and
//! [`TurnConfig::relay_peer_permitted`] on **every** relayed datagram (a full `(IP, port)`).

use std::net::{IpAddr, SocketAddr};

use crate::{PeerIpPolicy, PeerMode, TurnConfig};

/// How the peer policy treats one peer IP (see [`TurnConfig::peer_access`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerAccess {
    /// The denylist permits it: every port.
    Open,
    /// The host has live media endpoints on it: only those `(IP, port)` pairs, checked per packet.
    OwnEndpointsOnly,
    /// Refused.
    Forbidden,
}

impl TurnConfig {
    /// How the peer policy treats `ip` at CreatePermission / ChannelBind (RFC 8656 §9.2, §11.2, §21).
    ///
    /// [`PeerMode::OwnMedia`]: [`PeerAccess::OwnEndpointsOnly`] when the host reports live media
    /// endpoints on `ip`, [`PeerAccess::Forbidden`] for every other address, public or not, and also
    /// when no host view is configured (fail closed; the server refuses to start without one).
    ///
    /// [`PeerMode::Denylist`]: an IP the denylist permits is [`PeerAccess::Open`]. One it denies only
    /// as loopback or private is [`PeerAccess::OwnEndpointsOnly`] when the host reports live media
    /// endpoints on it, and [`PeerAccess::Forbidden`] otherwise, as is anything the denylist denies
    /// for another reason (explicit entry, link-local, multicast, unspecified).
    pub(crate) fn peer_access(&self, ip: IpAddr) -> PeerAccess {
        // One spelling per peer: an IPv4-mapped IPv6 address is the IPv4 address it wraps
        // (RFC 8656 §21).
        let ip = ip.to_canonical();
        let hosted = || {
            self.own_media_endpoints
                .as_ref()
                .is_some_and(|own| own.hosts_media_on(ip))
        };
        match self.peer_mode {
            PeerMode::OwnMedia => {
                if hosted() {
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
    /// [`PeerMode::OwnMedia`]: only while `peer` is a live media endpoint of the host right now, so a
    /// permission (IP-only, RFC 8656 §9) opens exactly the ports the host has bound for calls and
    /// none of its other ports, nor a port a finished call has released.
    ///
    /// [`PeerMode::Denylist`]: a permitted peer always passes; one denied only as loopback or private
    /// passes while it is a live media endpoint.
    ///
    /// Allocation-free: a canonicalisation, a policy check and at most one sharded-map read.
    #[must_use]
    pub fn relay_peer_permitted(&self, peer: SocketAddr) -> bool {
        let peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
        let live = || {
            self.own_media_endpoints
                .as_ref()
                .is_some_and(|own| own.is_live_media_endpoint(peer))
        };
        match self.peer_mode {
            PeerMode::OwnMedia => live(),
            PeerMode::Denylist => {
                let policy = &self.denied_peers;
                policy.permits(peer.ip()) || (policy.denied_only_by_range(peer.ip()) && live())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::net::{IpAddr, SocketAddr};
    use std::sync::Arc;

    use super::PeerAccess;
    use crate::{OwnMediaEndpoints, PeerMode, TurnConfig};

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
