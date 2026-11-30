//! The other nodes of a cluster as TURN relay peers (RFC 8656 §9, §21).
//!
//! A multi-node deployment publishes one TURNS name that resolves to every node, so a browser's
//! allocation can land on a node that is not the one holding its call's media. In
//! [`PeerMode::OwnMedia`](crate::PeerMode) that allocation could relay to nothing. A static list of
//! cluster entries, `<IP or CIDR>[:<port-min>-<port-max>]`, names the addresses and ports of the
//! other nodes' media, and the relay reaches exactly those and no other port on them.
//!
//! An entry is never "every port": it carries a concrete port range, either its own or the media
//! range the operator resolved for it ([`ClusterPeerSpec::resolve`]). The network is bounded too
//! ([`MAX_IPV4_NETWORK_SIZE`], [`MAX_IPV6_NETWORK_SIZE`]), so a typo cannot open a continent.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The widest IPv4 network an entry may name: a `/16` (65 536 addresses). Wider is refused: a
/// cluster is a handful of hosts or one subnet, and a `/8` is a typo or an open relay.
pub const MAX_IPV4_NETWORK_SIZE: u8 = 16;

/// The widest IPv6 network an entry may name: a `/48` (a site).
pub const MAX_IPV6_NETWORK_SIZE: u8 = 48;

/// Why a cluster peer entry was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClusterPeerError {
    /// The entry is not `<IP or CIDR>[:<port-min>-<port-max>]`.
    #[error("cluster peer {entry:?} is not <IP or CIDR>[:<port-min>-<port-max>] ({reason})")]
    Unparsable {
        /// The entry as written.
        entry: String,
        /// What was wrong with it.
        reason: &'static str,
    },
    /// `port-min` is above `port-max`.
    #[error("cluster peer {entry:?}: port-min {min} is above port-max {max}")]
    InvertedPortRange {
        /// The entry as written.
        entry: String,
        /// The lower bound given.
        min: u16,
        /// The upper bound given.
        max: u16,
    },
    /// Port 0 is not a port a peer listens on.
    #[error("cluster peer {entry:?}: port 0 is not a valid media port")]
    PortZero {
        /// The entry as written.
        entry: String,
    },
    /// The unspecified, multicast or broadcast address.
    #[error("cluster peer {entry:?}: {kind} is not a valid relay peer")]
    InvalidAddress {
        /// The entry as written.
        entry: String,
        /// Which kind of address it is.
        kind: &'static str,
    },
    /// The network is wider than the sanity bound.
    #[error(
        "cluster peer {entry:?}: /{prefix} is wider than the widest allowed network, \
         /{MAX_IPV4_NETWORK_SIZE} for IPv4 or /{MAX_IPV6_NETWORK_SIZE} for IPv6"
    )]
    NetworkTooWide {
        /// The entry as written.
        entry: String,
        /// The prefix length given.
        prefix: u8,
    },
    /// The address has bits set below the prefix (`192.0.2.5/24`), which would silently widen.
    #[error("cluster peer {entry:?}: the address has host bits set below /{prefix}; write the network address")]
    HostBitsSet {
        /// The entry as written.
        entry: String,
        /// The prefix length given.
        prefix: u8,
    },
    /// An entry with no port range, and no media port range to fall back to.
    #[error(
        "cluster peer {entry:?} names no port range and the engine has no media port range \
         (--port-min and --port-max) to use instead; an entry never means every port, so give \
         the entry a range or set the media range"
    )]
    NoPortRange {
        /// The entry as written.
        entry: String,
    },
}

/// An IP network: the base address and a prefix length. Held canonicalised (an IPv4-mapped IPv6
/// address is the IPv4 address it wraps, RFC 8656 §21).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Network {
    address: IpAddr,
    prefix: u8,
}

impl Network {
    fn contains(&self, ip: IpAddr) -> bool {
        match (self.address, ip.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(candidate)) => {
                mask_v4(u32::from(candidate), self.prefix) == u32::from(network)
            }
            (IpAddr::V6(network), IpAddr::V6(candidate)) => {
                mask_v6(u128::from(candidate), self.prefix) == u128::from(network)
            }
            _ => false,
        }
    }
}

fn mask_v4(value: u32, prefix: u8) -> u32 {
    match prefix {
        0 => 0,
        1..=31 => value & (u32::MAX << (32 - u32::from(prefix))),
        _ => value,
    }
}

fn mask_v6(value: u128, prefix: u8) -> u128 {
    match prefix {
        0 => 0,
        1..=127 => value & (u128::MAX << (128 - u32::from(prefix))),
        _ => value,
    }
}

/// One entry as the operator wrote it: a network and, optionally, its own port range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterPeerSpec {
    entry: String,
    network: Network,
    ports: Option<(u16, u16)>,
}

impl ClusterPeerSpec {
    /// Parse `<IP or CIDR>[:<port-min>-<port-max>]`. IPv6 with a port range takes brackets,
    /// `[2001:db8::1]:30000-40000` (RFC 3986 §3.2.2); a bare IPv6 address or CIDR takes none.
    ///
    /// # Errors
    /// [`ClusterPeerError`] for an unparsable entry, an inverted range, port 0, an unspecified,
    /// multicast or broadcast address, a network wider than [`MAX_IPV4_NETWORK_SIZE`] /
    /// [`MAX_IPV6_NETWORK_SIZE`], or a network address with host bits set.
    pub fn parse(entry: &str) -> Result<Self, ClusterPeerError> {
        let text = entry.trim();
        let unparsable = |reason| ClusterPeerError::Unparsable {
            entry: entry.to_string(),
            reason,
        };
        let (address_text, ports_text) = split_address_and_ports(text).ok_or_else(|| {
            unparsable("unbalanced brackets or an IPv6 address with a port range and no brackets")
        })?;
        let ports = match ports_text {
            None => None,
            Some(ports_text) => Some(parse_ports(entry, ports_text)?),
        };
        let network = parse_network(entry, address_text)?;
        Ok(Self {
            entry: text.to_string(),
            network,
            ports,
        })
    }

    /// The entry with a concrete port range: its own, or else `default_ports` (the engine's media
    /// range).
    ///
    /// # Errors
    /// [`ClusterPeerError::NoPortRange`] when the entry has none and there is no default: an entry
    /// never means every port.
    pub fn resolve(
        &self,
        default_ports: Option<(u16, u16)>,
    ) -> Result<ClusterPeer, ClusterPeerError> {
        let (low, high) =
            self.ports
                .or(default_ports)
                .ok_or_else(|| ClusterPeerError::NoPortRange {
                    entry: self.entry.clone(),
                })?;
        // The same checks whatever the source of the bounds, so a media range of 0 is no way round
        // the explicit-range refusal.
        check_ports(&self.entry, low, high)?;
        Ok(ClusterPeer {
            network: self.network,
            low,
            high,
        })
    }
}

/// Split `address[:ports]`, with `[address]:ports` for IPv6. `None` when it cannot be split.
fn split_address_and_ports(text: &str) -> Option<(&str, Option<&str>)> {
    if let Some(rest) = text.strip_prefix('[') {
        let (address, after) = rest.split_once(']')?;
        return match after {
            "" => Some((address, None)),
            _ => Some((address, Some(after.strip_prefix(':')?))),
        };
    }
    match text.matches(':').count() {
        0 => Some((text, None)),
        1 => text
            .split_once(':')
            .map(|(address, ports)| (address, Some(ports))),
        // Two or more colons without brackets: a bare IPv6 address or CIDR, and no ports.
        _ => Some((text, None)),
    }
}

fn parse_ports(entry: &str, text: &str) -> Result<(u16, u16), ClusterPeerError> {
    let unparsable = |reason| ClusterPeerError::Unparsable {
        entry: entry.to_string(),
        reason,
    };
    let (low_text, high_text) = text
        .split_once('-')
        .ok_or_else(|| unparsable("the port range is not <port-min>-<port-max>"))?;
    let low: u16 = low_text
        .parse()
        .map_err(|_| unparsable("port-min is not a port number"))?;
    let high: u16 = high_text
        .parse()
        .map_err(|_| unparsable("port-max is not a port number"))?;
    check_ports(entry, low, high)?;
    Ok((low, high))
}

/// Port 0 is no media port, and the range must not be inverted.
fn check_ports(entry: &str, low: u16, high: u16) -> Result<(), ClusterPeerError> {
    if low == 0 || high == 0 {
        return Err(ClusterPeerError::PortZero {
            entry: entry.to_string(),
        });
    }
    if low > high {
        return Err(ClusterPeerError::InvertedPortRange {
            entry: entry.to_string(),
            min: low,
            max: high,
        });
    }
    Ok(())
}

fn parse_network(entry: &str, text: &str) -> Result<Network, ClusterPeerError> {
    let unparsable = |reason| ClusterPeerError::Unparsable {
        entry: entry.to_string(),
        reason,
    };
    let (address_text, prefix_text) = match text.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (text, None),
    };
    let address: IpAddr = address_text
        .parse()
        .map_err(|_| unparsable("not an IP address"))?;
    let full = if address.is_ipv4() { 32 } else { 128 };
    let prefix: u8 = match prefix_text {
        None => full,
        Some(prefix_text) => prefix_text
            .parse()
            .map_err(|_| unparsable("the prefix length is not a number"))?,
    };
    if prefix > full {
        return Err(unparsable("the prefix length is longer than the address"));
    }
    // Judge the prefix in the family it was written in. An IPv4-mapped IPv6 address (RFC 4291
    // §2.5.5.2) is the IPv4 address it wraps, and its prefix counts from the start of the IPv6
    // address: a /N inside ::ffff:0:0/96 is the IPv4 /(N-96). A prefix shorter than /96 reaches
    // beyond the mapped space, so it is refused rather than reinterpreted as an IPv4 prefix.
    let (address, prefix) = match address {
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => {
            if prefix < 96 {
                return Err(ClusterPeerError::NetworkTooWide {
                    entry: entry.to_string(),
                    prefix,
                });
            }
            (address.to_canonical(), prefix - 96)
        }
        _ => (address, prefix),
    };
    // RFC 8656 §21: never relay to an address that is not one host's.
    let invalid = |kind| ClusterPeerError::InvalidAddress {
        entry: entry.to_string(),
        kind,
    };
    if address.is_unspecified() {
        return Err(invalid("the unspecified address"));
    }
    if address.is_multicast() {
        return Err(invalid("a multicast address"));
    }
    if address == IpAddr::V4(Ipv4Addr::BROADCAST) {
        return Err(invalid("the broadcast address"));
    }
    let widest = if address.is_ipv4() {
        MAX_IPV4_NETWORK_SIZE
    } else {
        MAX_IPV6_NETWORK_SIZE
    };
    if prefix < widest {
        return Err(ClusterPeerError::NetworkTooWide {
            entry: entry.to_string(),
            prefix,
        });
    }
    let masked = match address {
        IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(mask_v4(u32::from(v4), prefix))),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(mask_v6(u128::from(v6), prefix))),
    };
    if masked != address {
        return Err(ClusterPeerError::HostBitsSet {
            entry: entry.to_string(),
            prefix,
        });
    }
    Ok(Network { address, prefix })
}

/// One cluster entry with its concrete port range: the addresses and ports of another node's
/// media that this relay may reach (RFC 8656 §21).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ClusterPeer {
    network: Network,
    low: u16,
    high: u16,
}

impl ClusterPeer {
    /// Whether `ip` is inside the entry's network. What CreatePermission and ChannelBind judge
    /// (a TURN permission names an IP only, RFC 8656 §9).
    #[must_use]
    pub fn covers_ip(&self, ip: IpAddr) -> bool {
        self.network.contains(ip)
    }

    /// Whether `peer` is inside the entry's network **and** its port inside the entry's range.
    /// What every relayed packet is judged by (RFC 8656 §21).
    #[must_use]
    pub fn contains(&self, peer: SocketAddr) -> bool {
        (self.low..=self.high).contains(&peer.port()) && self.network.contains(peer.ip())
    }
}

impl fmt::Debug for ClusterPeer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}/{}:{}-{}",
            self.network.address, self.network.prefix, self.low, self.high
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(text: &str) -> ClusterPeerSpec {
        ClusterPeerSpec::parse(text).expect(text)
    }

    fn peer(text: &str, default_ports: Option<(u16, u16)>) -> ClusterPeer {
        spec(text).resolve(default_ports).expect(text)
    }

    fn endpoint(text: &str) -> SocketAddr {
        text.parse().expect(text)
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().expect(text)
    }

    #[test]
    fn parses_an_ipv4_address_with_a_port_range() {
        let entry = peer("192.0.2.10:30000-40000", None);
        assert!(entry.contains(endpoint("192.0.2.10:30000")));
        assert!(entry.contains(endpoint("192.0.2.10:40000")));
        assert!(!entry.contains(endpoint("192.0.2.10:29999")));
        assert!(!entry.contains(endpoint("192.0.2.10:40001")));
        assert!(!entry.contains(endpoint("192.0.2.11:30000")));
    }

    #[test]
    fn parses_an_ipv4_cidr_with_a_port_range() {
        let entry = peer("198.51.100.0/24:20000-20100", None);
        assert!(entry.contains(endpoint("198.51.100.1:20000")));
        assert!(entry.contains(endpoint("198.51.100.254:20100")));
        assert!(!entry.contains(endpoint("198.51.101.1:20000")));
        assert!(!entry.contains(endpoint("198.51.100.1:20101")));
        assert!(entry.covers_ip(ip("198.51.100.77")));
        assert!(!entry.covers_ip(ip("198.51.99.77")));
    }

    #[test]
    fn parses_an_ipv6_address_with_brackets_and_a_port_range() {
        let entry = peer("[2001:db8::1]:30000-40000", None);
        assert!(entry.contains(endpoint("[2001:db8::1]:35000")));
        assert!(!entry.contains(endpoint("[2001:db8::2]:35000")));
        assert!(!entry.contains(endpoint("[2001:db8::1]:50000")));
    }

    #[test]
    fn parses_an_ipv6_cidr_with_and_without_a_port_range() {
        let ranged = peer("[2001:db8:0:1::/64]:30000-40000", None);
        assert!(ranged.contains(endpoint("[2001:db8:0:1::9]:30001")));
        assert!(!ranged.contains(endpoint("[2001:db8:0:2::9]:30001")));
        let bare = peer("2001:db8:0:1::/64", Some((20000, 21000)));
        assert!(bare.contains(endpoint("[2001:db8:0:1::9]:20500")));
        let bare_host = peer("2001:db8::7", Some((20000, 21000)));
        assert!(bare_host.contains(endpoint("[2001:db8::7]:20000")));
        let bracketed_no_ports = peer("[2001:db8::7]", Some((20000, 21000)));
        assert!(bracketed_no_ports.contains(endpoint("[2001:db8::7]:21000")));
    }

    #[test]
    fn an_entry_without_ports_takes_the_media_range() {
        let entry = peer("192.0.2.10", Some((30000, 30100)));
        assert!(entry.contains(endpoint("192.0.2.10:30050")));
        assert!(!entry.contains(endpoint("192.0.2.10:30101")));
        // Its own range wins over the media range.
        let own = peer("192.0.2.10:40000-40010", Some((30000, 30100)));
        assert!(own.contains(endpoint("192.0.2.10:40005")));
        assert!(!own.contains(endpoint("192.0.2.10:30050")));
    }

    #[test]
    fn an_entry_without_ports_and_no_media_range_is_refused() {
        let error = spec("192.0.2.10").resolve(None).unwrap_err();
        assert!(
            matches!(error, ClusterPeerError::NoPortRange { .. }),
            "{error}"
        );
        assert!(error.to_string().contains("never means every port"));
    }

    #[test]
    fn an_ipv4_mapped_spelling_is_the_ipv4_address_it_wraps() {
        let entry = peer("::ffff:192.0.2.10", Some((30000, 30100)));
        assert!(entry.contains(endpoint("192.0.2.10:30000")));
        assert!(entry.contains(endpoint("[::ffff:192.0.2.10]:30000")));
        let plain = peer("192.0.2.10", Some((30000, 30100)));
        assert!(plain.contains(endpoint("[::ffff:192.0.2.10]:30000")));
    }

    #[test]
    fn the_widest_allowed_networks_parse_and_wider_ones_are_refused() {
        assert!(ClusterPeerSpec::parse("10.1.0.0/16:30000-40000").is_ok());
        assert!(ClusterPeerSpec::parse("[2001:db8::/48]:30000-40000").is_ok());
        for text in [
            "10.0.0.0/15:30000-40000",
            "10.0.0.0/8:30000-40000",
            "0.0.0.0/0:30000-40000",
            "[2001:db8::/47]:30000-40000",
            "[2001:db8::/32]:30000-40000",
            "2001:db8::/0",
        ] {
            assert!(
                matches!(
                    ClusterPeerSpec::parse(text),
                    Err(ClusterPeerError::NetworkTooWide { .. })
                        | Err(ClusterPeerError::InvalidAddress { .. })
                ),
                "{text}"
            );
        }
    }

    /// What a refusal must be.
    type Expect = fn(&ClusterPeerError) -> bool;

    #[test]
    fn every_malformed_entry_is_refused() {
        let cases: [(&str, Expect); 16] = [
            ("", |e| matches!(e, ClusterPeerError::Unparsable { .. })),
            ("not-an-ip", |e| {
                matches!(e, ClusterPeerError::Unparsable { .. })
            }),
            ("192.0.2.10:", |e| {
                matches!(e, ClusterPeerError::Unparsable { .. })
            }),
            ("192.0.2.10:30000", |e| {
                matches!(e, ClusterPeerError::Unparsable { .. })
            }),
            ("192.0.2.10:a-b", |e| {
                matches!(e, ClusterPeerError::Unparsable { .. })
            }),
            ("192.0.2.10:30000-99999", |e| {
                matches!(e, ClusterPeerError::Unparsable { .. })
            }),
            ("192.0.2.10/33", |e| {
                matches!(e, ClusterPeerError::Unparsable { .. })
            }),
            ("192.0.2.10/x", |e| {
                matches!(e, ClusterPeerError::Unparsable { .. })
            }),
            ("[2001:db8::1:30000-40000", |e| {
                matches!(e, ClusterPeerError::Unparsable { .. })
            }),
            ("[2001:db8::1]x30000-40000", |e| {
                matches!(e, ClusterPeerError::Unparsable { .. })
            }),
            ("192.0.2.10:40000-30000", |e| {
                matches!(
                    e,
                    ClusterPeerError::InvertedPortRange {
                        min: 40000,
                        max: 30000,
                        ..
                    }
                )
            }),
            ("192.0.2.10:0-100", |e| {
                matches!(e, ClusterPeerError::PortZero { .. })
            }),
            ("192.0.2.10:100-0", |e| {
                matches!(e, ClusterPeerError::PortZero { .. })
            }),
            ("0.0.0.0:30000-40000", |e| {
                matches!(e, ClusterPeerError::InvalidAddress { .. })
            }),
            ("[::]:30000-40000", |e| {
                matches!(e, ClusterPeerError::InvalidAddress { .. })
            }),
            ("192.0.2.5/24:30000-40000", |e| {
                matches!(e, ClusterPeerError::HostBitsSet { .. })
            }),
        ];
        for (text, expected) in cases {
            let error = ClusterPeerSpec::parse(text).unwrap_err();
            assert!(expected(&error), "{text:?} gave {error:?}");
            // The message names the entry so the operator finds it.
            if !text.is_empty() {
                assert!(error.to_string().contains(text.trim()), "{error}");
            }
        }
    }

    #[test]
    fn multicast_and_broadcast_are_refused() {
        for text in [
            "224.0.0.1:30000-40000",
            "239.255.0.0/16:30000-40000",
            "255.255.255.255:30000-40000",
            "[ff02::1]:30000-40000",
        ] {
            assert!(
                matches!(
                    ClusterPeerSpec::parse(text),
                    Err(ClusterPeerError::InvalidAddress { .. })
                ),
                "{text}"
            );
        }
    }

    #[test]
    fn an_ipv4_and_an_ipv6_entry_never_match_each_other() {
        let v4 = peer("192.0.2.10:30000-40000", None);
        let v6 = peer("[2001:db8::1]:30000-40000", None);
        assert!(!v4.covers_ip(ip("2001:db8::1")));
        assert!(!v6.covers_ip(ip("192.0.2.10")));
    }

    #[test]
    fn an_ipv4_mapped_cidr_is_judged_in_its_own_family() {
        // The mapped /120 is the IPv4 /24; it parses and covers exactly that network.
        let entry = peer("[::ffff:192.0.2.0/120]:30000-40000", None);
        assert!(entry.contains(endpoint("192.0.2.77:30000")));
        assert!(!entry.contains(endpoint("192.0.2.77:40001")));
        assert!(!entry.contains(endpoint("192.0.3.1:30000")));
        // The /112 is the IPv4 /16, the widest allowed; a /111 would be an IPv4 /15.
        assert!(ClusterPeerSpec::parse("::ffff:10.1.0.0/112").is_ok());
        assert!(matches!(
            ClusterPeerSpec::parse("::ffff:10.0.0.0/111"),
            Err(ClusterPeerError::NetworkTooWide { .. })
        ));
        // A mapped prefix shorter than /96 reaches beyond the mapped space.
        for text in [
            "::ffff:192.0.2.0/24",
            "::ffff:192.0.2.0/95",
            "::ffff:0.0.0.0/0",
        ] {
            assert!(
                matches!(
                    ClusterPeerSpec::parse(text),
                    Err(ClusterPeerError::NetworkTooWide { .. })
                        | Err(ClusterPeerError::InvalidAddress { .. })
                ),
                "{text}"
            );
        }
        // Host bits are checked in the IPv4 family too.
        assert!(matches!(
            ClusterPeerSpec::parse("[::ffff:192.0.2.5/120]:30000-40000"),
            Err(ClusterPeerError::HostBitsSet { .. })
        ));
    }

    #[test]
    fn the_media_range_fallback_is_validated_like_an_explicit_range() {
        let entry = spec("192.0.2.10");
        assert!(matches!(
            entry.resolve(Some((0, 100))),
            Err(ClusterPeerError::PortZero { .. })
        ));
        assert!(matches!(
            entry.resolve(Some((100, 0))),
            Err(ClusterPeerError::PortZero { .. })
        ));
        assert!(matches!(
            entry.resolve(Some((40000, 30000))),
            Err(ClusterPeerError::InvertedPortRange {
                min: 40000,
                max: 30000,
                ..
            })
        ));
        assert!(entry.resolve(Some((30000, 30000))).is_ok());
    }

    #[test]
    fn debug_shows_the_network_and_ports() {
        let entry = peer("198.51.100.0/24:20000-20100", None);
        assert_eq!(format!("{entry:?}"), "198.51.100.0/24:20000-20100");
    }
}
