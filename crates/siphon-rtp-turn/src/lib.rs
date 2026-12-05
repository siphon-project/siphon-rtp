//! siphon-rtp-turn — the built-in TURN server (RFC 5766), a drop-in for coturn on the WebRTC
//! voice-AI legs.
//!
//! A standalone, always-listening relay: WebRTC clients behind restrictive NAT/firewalls `Allocate`
//! a relay address with a short-lived credential and the engine forwards their media. It is
//! independent of the JSON control plane — clients reach it directly — and draws its relay ports
//! from the **same bounded [`siphon_rtp_datapath::Datapath`] pool** the media plane uses, so the
//! port/FD-exhaustion guard and (later) the XDP/AF_XDP acceleration both apply for free.
//!
//! Design (per the project's concurrency rules):
//! - **Single-owner actor.** All allocation state lives in one task (the `manager` module) reached only
//!   through a bounded `flume` mailbox — no `Arc<Mutex<…>>` over allocation state, no lock held
//!   across an `.await`.
//! - **Pure Rust, zero C.** The STUN/TURN codec and the `MD5`/HMAC-SHA1 credential crypto are
//!   hand-rolled in [`siphon_rtp_stun`]; TLS (M-T6) will be rustls only.
//! - **Deterministic time.** Allocation/permission/channel/nonce lifetimes run on the datapath's
//!   injected logical clock (never `Instant::now()`); only the coturn REST credential's embedded
//!   wall-clock expiry uses a [`UnixClock`], itself injectable for tests.
//!
//! Credentials: the coturn REST profile (`static-auth-secret`) on the RFC 5766 long-term-credential
//! mechanism (MESSAGE-INTEGRITY = HMAC-SHA1, key = `MD5(username:realm:password)`). RFC 8656
//! MESSAGE-INTEGRITY-SHA256 is a deferred seam. The full threat model is `docs/security-and-nat.md`
//! §11.
#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use siphon_rtp_datapath::pktinfo::{self, LocalAddress};
use siphon_rtp_datapath::{Datapath, RxPacket};
use tokio::net::{TcpListener, UdpSocket};
use tokio_rustls::TlsAcceptor;

mod call_binding;
mod cluster_peers;
mod credentials;
mod fastpath;
mod manager;
mod metrics;
mod peer_policy;
pub mod proxy_protocol;
mod server;
pub mod tls;

pub use call_binding::CallBinding;
pub use cluster_peers::{
    ClusterPeer, ClusterPeerError, ClusterPeerSpec, MAX_IPV4_NETWORK_SIZE, MAX_IPV6_NETWORK_SIZE,
};
pub use credentials::{CredentialVerifier, NonceFactory};
pub use fastpath::{ChannelRoute, NoFastPath, TurnFastPath};
pub use manager::AllocationManager;
pub use metrics::{
    AllocationBinding, RefusalReason, RelayDirection, TurnMetrics, TurnMetricsSnapshot,
};
pub use proxy_protocol::{ProxyNetworkError, ProxyNetworks};

use manager::Message;

/// The client→server transport an allocation was created over. Part of the allocation 5-tuple so a
/// client's UDP, TCP, and TLS allocations from the same address never collide (RFC 5766 §2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransportProtocol {
    /// TURN over UDP (`turn:` on UDP).
    Udp,
    /// TURN over TCP (`turn:` on TCP, RFC 6062 client↔server framing).
    Tcp,
    /// TURN over TLS (`turns:`).
    Tls,
}

/// The allocation key (RFC 5766 §2.2): the client transport address, the server transport address it
/// reached, and the transport protocol between them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FiveTuple {
    /// The client's transport address.
    pub client: SocketAddr,
    /// The server transport address the client reached.
    pub server: SocketAddr,
    /// The client→server transport protocol.
    pub transport: TransportProtocol,
    /// Which stream connection this is: 0 for UDP, a process-unique number for every TCP or TLS
    /// connection. A stream allocation belongs to its connection and to no other, whatever address
    /// the connection claims (a PROXY protocol header is the proxy's word, and a closed
    /// connection's address can be reused), so two connections never share or reach each other's
    /// allocation (RFC 8656 §5: the allocation is bound to the transport it was made over).
    pub connection: u64,
}

/// How the server writes back to a client — transport-agnostic so the allocation actor is unit-
/// testable on loopback (and over an in-memory channel) without caring which listener is underneath.
#[derive(Clone)]
pub enum ClientTransport {
    /// A datagram reply on a shared UDP listener socket to the client's address.
    Udp {
        /// The listener socket (shared by all UDP clients).
        socket: Arc<UdpSocket>,
        /// The client's transport address — the reply target.
        peer: SocketAddr,
        /// The local address the request reached, when the listener is bound to the wildcard: the
        /// source every reply must carry (RFC 8489 §6.3). `None` for a specifically bound listener,
        /// whose source is already fixed.
        local: Option<LocalAddress>,
    },
    /// A reply written to a per-connection stream (TCP/TLS) via its writer task's mailbox.
    Stream {
        /// The writer task's mailbox; each `Bytes` is one framed message to write.
        writer: flume::Sender<Bytes>,
    },
}

impl ClientTransport {
    /// Whether this is a stream transport (TCP/TLS) — ChannelData is 4-byte padded on a stream but
    /// not on UDP (RFC 5766 §11.5).
    #[must_use]
    pub(crate) fn is_stream(&self) -> bool {
        matches!(self, ClientTransport::Stream { .. })
    }

    /// Write one already-framed message back to the client. Best-effort: a failed UDP send or a
    /// closed stream writer is logged, not propagated (the reaper / connection teardown handles a
    /// dead client). Returns whether the message was handed to the transport, so a caller counts
    /// only what was delivered.
    pub(crate) async fn send(&self, message: &[u8]) -> bool {
        match self {
            ClientTransport::Udp {
                socket,
                peer,
                local,
            } => match pktinfo::send_from(socket, message, *peer, *local).await {
                Ok(_) => true,
                Err(error) => {
                    tracing::debug!(%peer, %error, "TURN UDP reply failed");
                    false
                }
            },
            ClientTransport::Stream { writer } => {
                let queued = writer
                    .send_async(Bytes::copy_from_slice(message))
                    .await
                    .is_ok();
                if !queued {
                    tracing::debug!("TURN stream writer closed");
                }
                queued
            }
        }
    }
}

/// A wall-clock source for validating the coturn REST credential's embedded expiry timestamp
/// (`username = <unix-expiry>:<id>`). Injected so credential-expiry tests are deterministic — the
/// internal lifetimes use the datapath logical clock instead.
pub trait UnixClock: Send + Sync {
    /// Seconds since the Unix epoch.
    fn now_unix(&self) -> u64;
}

/// The real wall clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemUnixClock;

impl UnixClock for SystemUnixClock {
    fn now_unix(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// A test clock whose Unix time is set explicitly.
#[derive(Debug, Default)]
pub struct FixedUnixClock(AtomicU64);

impl FixedUnixClock {
    /// A clock reading `seconds`.
    #[must_use]
    pub fn new(seconds: u64) -> Self {
        Self(AtomicU64::new(seconds))
    }

    /// Set the current Unix time.
    pub fn set(&self, seconds: u64) {
        self.0.store(seconds, Ordering::Relaxed);
    }
}

impl UnixClock for FixedUnixClock {
    fn now_unix(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Which peer addresses an allocation may relay to/from — the anti-SSRF / anti-reflection denylist
/// (coturn `denied-peer-ip`). A TURN server is an open-relay primitive; this stops a client steering
/// the relay at the server's own infrastructure or at private/loopback ranges
/// (docs/security-and-nat.md §11, R3).
#[derive(Clone, Debug)]
pub struct PeerIpPolicy {
    /// Deny loopback peers (`127.0.0.0/8`, `::1`).
    pub deny_loopback: bool,
    /// Deny RFC 1918 / unique-local private ranges.
    pub deny_private: bool,
    /// Deny link-local (`169.254.0.0/16`, `fe80::/10`).
    pub deny_link_local: bool,
    /// Deny multicast and the unspecified/broadcast addresses.
    pub deny_multicast: bool,
    /// Explicit denied addresses (e.g. the server's own listener / relay IPs).
    pub denied: Vec<IpAddr>,
}

impl Default for PeerIpPolicy {
    /// The secure production default: deny loopback, private, link-local, and multicast peers.
    fn default() -> Self {
        Self {
            deny_loopback: true,
            deny_private: true,
            deny_link_local: true,
            deny_multicast: true,
            denied: Vec::new(),
        }
    }
}

impl PeerIpPolicy {
    /// A fully permissive policy — required by the NIC-free loopback tests, whose peers are on
    /// `127.0.0.0/8`. Never a production default.
    #[must_use]
    pub fn permissive() -> Self {
        Self {
            deny_loopback: false,
            deny_private: false,
            deny_link_local: false,
            deny_multicast: false,
            denied: Vec::new(),
        }
    }

    /// Whether the relay may exchange traffic with `peer` (RFC 5766 §8/§9 permission target).
    #[must_use]
    pub fn permits(&self, peer: IpAddr) -> bool {
        self.permits_with(peer, self.deny_loopback, self.deny_private)
    }

    /// Whether `peer` is denied **only** for being a loopback or private address, so that a host
    /// which knows `peer` is one of its own live media endpoints may still accept it
    /// ([`OwnMediaEndpoints`]). An explicitly [`denied`](Self::denied) address, the unspecified
    /// address, and link-local or multicast addresses (where those are denied) stay refused: RFC 8656
    /// §21 has no reason to relay to them, own endpoint or not.
    #[must_use]
    pub fn denied_only_by_range(&self, peer: IpAddr) -> bool {
        !self.permits(peer) && self.permits_with(peer, false, false)
    }

    /// [`permits`](Self::permits) with the loopback and private denials set explicitly.
    fn permits_with(&self, peer: IpAddr, deny_loopback: bool, deny_private: bool) -> bool {
        // An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is the IPv4 address it wraps for every
        // range and list check, or `::ffff:127.0.0.1` would pass the IPv6 branch as a public address
        // (RFC 8656 §21).
        let peer = peer.to_canonical();
        if self.denied.iter().any(|entry| entry.to_canonical() == peer) {
            return false;
        }
        // The unspecified address (0.0.0.0 / ::) is never a valid relay peer.
        if peer.is_unspecified() {
            return false;
        }
        match peer {
            IpAddr::V4(ip) => {
                if deny_loopback && ip.is_loopback() {
                    return false;
                }
                if deny_private && ip.is_private() {
                    return false;
                }
                if self.deny_link_local && ip.is_link_local() {
                    return false;
                }
                if self.deny_multicast && (ip.is_multicast() || ip.is_broadcast()) {
                    return false;
                }
                true
            }
            IpAddr::V6(ip) => {
                if deny_loopback && ip.is_loopback() {
                    return false;
                }
                // Unique-local fc00::/7 and link-local fe80::/10 by prefix (no stable std helpers).
                let first = ip.octets()[0];
                if deny_private && (first & 0xfe) == 0xfc {
                    return false;
                }
                let segs = ip.segments();
                if self.deny_link_local && (segs[0] & 0xffc0) == 0xfe80 {
                    return false;
                }
                if self.deny_multicast && ip.is_multicast() {
                    return false;
                }
                true
            }
        }
    }
}

/// Which peers a relay may reach (RFC 8656 §21).
///
/// A TURN permission names an IP only (RFC 8656 §9), so in either mode the per-packet check on the
/// full `(IP, port)` is what carries the security.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerMode {
    /// Only the host's own media: CreatePermission and ChannelBind are accepted toward an IP the
    /// host has live media endpoints on and refused with 403 for every other peer (RFC 8656 §9.2,
    /// §11.2), and every relayed datagram, in both directions, must be to or from a live media
    /// endpoint. Needs [`TurnConfig::own_media_endpoints`]; [`Turn::spawn`] refuses without one.
    OwnMedia,
    /// The [`PeerIpPolicy`] denylist: every public peer is allowed, loopback, private, link-local and
    /// multicast peers are refused (loopback and private ones still reach the host's own live media
    /// endpoints). A general-purpose relay for any peer on the internet.
    Denylist,
}

/// The host's view of its own live media endpoints, handed to the TURN server so a client can reach
/// the engine's media ports through a relayed candidate without lifting the peer denylist for every
/// loopback or private peer (RFC 8656 §21, docs/security-and-nat.md §11 R3).
///
/// A TURN permission names an IP only (RFC 8656 §9), so the denylist exemption is two-part. An IP the
/// default policy denies for being loopback or private is accepted at CreatePermission and
/// ChannelBind only when [`hosts_media_on`](Self::hosts_media_on) says the host has media endpoints
/// there; and every relayed packet to or from such a peer, in both directions, is then checked
/// against [`is_live_media_endpoint`](Self::is_live_media_endpoint) at that moment, so a permitted
/// host IP never opens its other ports and a torn-down call's port stops being reachable at once.
///
/// `is_live_media_endpoint` runs on every packet toward a denylisted-range peer and must not block or
/// allocate: a sharded-map read. Peers the policy already permits never reach this trait.
pub trait OwnMediaEndpoints: Send + Sync {
    /// Whether at least one live media endpoint of the host is bound to `ip`.
    fn hosts_media_on(&self, ip: IpAddr) -> bool;
    /// Whether `endpoint` is a live media endpoint of the host right now.
    fn is_live_media_endpoint(&self, endpoint: SocketAddr) -> bool;

    /// The generation of the call the host has registered under `tag`, `None` when no live call
    /// carries it. Asked while a call-bound allocation ([`CallBinding`]; its username id is
    /// `tag.<tag>`) has not yet resolved its tag: the first `Some` is pinned to the allocation, and
    /// only that generation counts from then on. `None` means the allocation reaches nothing yet.
    /// A host that does not name its calls keeps the default, so a bound allocation reaches nothing.
    fn call_binding(&self, _tag: &str) -> Option<u64> {
        None
    }
    /// Whether the call `tag` (as of the pinned `generation`) has a live media endpoint bound to
    /// `ip`. Asked at CreatePermission and ChannelBind for a call-bound allocation, instead of
    /// [`hosts_media_on`](Self::hosts_media_on). `false` once the call has ended or the tag belongs
    /// to another generation, never a fall-back to the node's endpoints.
    fn call_hosts_media_on(&self, _tag: &str, _generation: u64, _ip: IpAddr) -> bool {
        false
    }
    /// Whether `endpoint` is a live media endpoint of the call `tag` (as of `generation`) right now.
    /// Asked on every relayed packet of a call-bound allocation, instead of
    /// [`is_live_media_endpoint`](Self::is_live_media_endpoint); same cost rules (no blocking, no
    /// allocation). `false` once the call has ended.
    fn is_call_media_endpoint(&self, _tag: &str, _generation: u64, _endpoint: SocketAddr) -> bool {
        false
    }
}

/// Static configuration for the TURN server. Lifetimes are in seconds (the logical clock advances
/// ~1 tick/second in the daemon); the secret and realm come from deployment config and are never
/// logged.
#[derive(Clone)]
pub struct TurnConfig {
    /// The authentication realm advertised in the 401 challenge (RFC 5389 §15.7).
    pub realm: String,
    /// The coturn `static-auth-secret` — the REST credential HMAC key (RFC 5766 §4). Never logged.
    pub static_auth_secret: Vec<u8>,
    /// Optional SOFTWARE attribute value advertised in responses (RFC 5389 §15.10).
    pub software: Option<String>,
    /// The IP to advertise in XOR-RELAYED-ADDRESS, when the relay socket's bound IP is not the
    /// publicly reachable one (e.g. the loopback CI backend, or a NAT'd host). `None` advertises the
    /// datapath-assigned address verbatim.
    pub relay_address: Option<IpAddr>,
    /// Default allocation lifetime when the client requests none (RFC 5766 §6.2: 600 s).
    pub default_lifetime: u32,
    /// Maximum allocation lifetime the server will grant.
    pub max_lifetime: u32,
    /// Permission lifetime (RFC 5766 §8: 300 s).
    pub permission_lifetime: u32,
    /// Channel-binding lifetime (RFC 5766 §11: 600 s).
    pub channel_lifetime: u32,
    /// Nonce lifetime in logical ticks before a 438 Stale Nonce (RFC 5389 §10.2).
    pub nonce_lifetime: u64,
    /// Maximum concurrent allocations per credential username — the per-credential quota (→ 486).
    pub max_allocations_per_user: usize,
    /// Maximum concurrent allocations on the whole server — the node total (→ 486, RFC 8656 §7.2);
    /// `None` is bounded only by the datapath's relay pool.
    pub max_allocations: Option<usize>,
    /// Maximum concurrent allocations per client source IP address, whatever the port or the
    /// credential (→ 486, RFC 8656 §7.2); `None` is unlimited.
    pub max_allocations_per_client: Option<usize>,
    /// Optional per-allocation relayed-byte cap; once an allocation would relay past it, it is
    /// ended. `None` is unlimited.
    pub max_bytes_per_allocation: Option<u64>,
    /// Which peers a relay may reach. [`TurnConfig::new`] keeps [`PeerMode::Denylist`] so the
    /// library's own behaviour is unchanged; the daemon defaults to [`PeerMode::OwnMedia`].
    pub peer_mode: PeerMode,
    /// The peer-address denylist (anti-SSRF), consulted in [`PeerMode::Denylist`].
    pub denied_peers: PeerIpPolicy,
    /// The host's own live media endpoints, the one exemption to [`denied_peers`](Self::denied_peers)
    /// (see [`OwnMediaEndpoints`]). `None` keeps the denylist exactly as configured.
    pub own_media_endpoints: Option<Arc<dyn OwnMediaEndpoints>>,
    /// Networks whose TCP and TLS connections must open with a PROXY protocol v1 or v2 header
    /// carrying the client's address (a TLS-terminating proxy in front). Empty (the default) expects
    /// no header from anyone; a header from a source outside these networks is never honoured.
    pub proxy_protocol_from: ProxyNetworks,
    /// How many connections from [`proxy_protocol_from`](Self::proxy_protocol_from) networks may be
    /// waiting for their PROXY protocol header at once; one more is closed at once and counted
    /// `proxy_protocol`. Each costs a socket and a task for up to 5 seconds.
    pub max_pending_proxy_headers: usize,
    /// The other nodes of a cluster: addresses and port ranges of media the relay may also reach in
    /// [`PeerMode::OwnMedia`] (see [`ClusterPeer`], RFC 8656 §21). Empty means this node's own media
    /// only. Ignored in [`PeerMode::Denylist`].
    pub cluster_peers: Vec<ClusterPeer>,
    /// Whether to append FINGERPRINT to responses (harmless; some clients expect it).
    pub include_fingerprint: bool,
}

impl TurnConfig {
    /// A config with the RFC-default lifetimes and the secure denylist, for `realm` + `secret`.
    #[must_use]
    pub fn new(realm: impl Into<String>, static_auth_secret: impl Into<Vec<u8>>) -> Self {
        Self {
            realm: realm.into(),
            static_auth_secret: static_auth_secret.into(),
            software: Some(concat!("siphon-rtp-turn ", env!("CARGO_PKG_VERSION")).to_string()),
            relay_address: None,
            default_lifetime: 600,
            max_lifetime: 3600,
            permission_lifetime: 300,
            channel_lifetime: 600,
            nonce_lifetime: 3600,
            max_allocations_per_user: 16,
            max_allocations: None,
            max_allocations_per_client: None,
            max_bytes_per_allocation: None,
            peer_mode: PeerMode::Denylist,
            denied_peers: PeerIpPolicy::default(),
            own_media_endpoints: None,
            proxy_protocol_from: ProxyNetworks::default(),
            max_pending_proxy_headers: 1024,
            cluster_peers: Vec::new(),
            include_fingerprint: true,
        }
    }

    /// Refuse a configuration that cannot work: a zero lifetime or quota, or a default lifetime the
    /// server would never grant. RFC 8656 §3.2 makes the default lifetime 600 s and §7 has the
    /// server honour a Refresh only up to its own maximum, so a default above the maximum would
    /// advertise a lifetime the server then silently shortens.
    ///
    /// # Errors
    ///
    /// [`TurnError::InvalidConfig`] naming the offending field.
    pub fn validate(&self) -> Result<(), TurnError> {
        let lifetimes = [
            ("default_lifetime", u64::from(self.default_lifetime)),
            ("max_lifetime", u64::from(self.max_lifetime)),
            ("permission_lifetime", u64::from(self.permission_lifetime)),
            ("channel_lifetime", u64::from(self.channel_lifetime)),
            ("nonce_lifetime", self.nonce_lifetime),
        ];
        for (field, value) in lifetimes {
            if value == 0 {
                return Err(TurnError::InvalidConfig(format!("{field} must not be 0")));
            }
        }
        if self.default_lifetime > self.max_lifetime {
            return Err(TurnError::InvalidConfig(format!(
                "default_lifetime ({}) is above max_lifetime ({})",
                self.default_lifetime, self.max_lifetime
            )));
        }
        let quotas = [
            (
                "max_allocations_per_user",
                Some(self.max_allocations_per_user as u64),
            ),
            (
                "max_allocations",
                self.max_allocations.map(|value| value as u64),
            ),
            (
                "max_allocations_per_client",
                self.max_allocations_per_client.map(|value| value as u64),
            ),
            ("max_bytes_per_allocation", self.max_bytes_per_allocation),
        ];
        for (field, value) in quotas {
            if value == Some(0) {
                return Err(TurnError::InvalidConfig(format!("{field} must not be 0")));
            }
        }
        Ok(())
    }
}

/// Errors from constructing or driving the TURN server.
#[derive(Debug, thiserror::Error)]
pub enum TurnError {
    /// The OS CSPRNG failed to seed the nonce secret.
    #[error("failed to gather entropy for the TURN nonce secret: {0}")]
    Entropy(String),
    /// Loading TLS material for the `turns:` listener failed.
    #[error("TURN TLS configuration error: {0}")]
    Tls(String),
    /// A configuration [`TurnConfig::validate`] refuses.
    #[error("invalid TURN configuration: {0}")]
    InvalidConfig(String),
    /// [`PeerMode::OwnMedia`] without the host's own media endpoints to judge peers by.
    #[error(
        "TURN peer mode own-media needs the host's own media endpoints \
         (TurnConfig::own_media_endpoints); refusing to fall back to the denylist"
    )]
    OwnMediaWithoutEndpoints,
}

/// A handle to a running TURN server: a cheap, cloneable sender into the allocation actor. The
/// datapath generic is erased at [`spawn`](Turn::spawn) — the manager task owns the `Arc<D>`.
#[derive(Clone)]
pub struct Turn {
    pub(crate) client_tx: flume::Sender<Message>,
    metrics: Arc<TurnMetrics>,
    proxy_networks: Arc<ProxyNetworks>,
    pending_headers: Arc<tokio::sync::Semaphore>,
}

impl Turn {
    /// Spawn the allocation actor + the relay-inbound dispatcher against `datapath`, returning a
    /// handle. Listeners (`serve_udp`, …) feed client datagrams into the returned handle.
    ///
    /// `unix_clock` validates the REST credential's embedded expiry; pass [`SystemUnixClock`] in
    /// production. The mailbox is bounded (backpressure on the control path; drop-newest for relay
    /// media, where late frames are worthless).
    pub fn spawn<D>(
        datapath: Arc<D>,
        config: TurnConfig,
        unix_clock: Arc<dyn UnixClock>,
    ) -> Result<Self, TurnError>
    where
        D: Datapath + 'static,
    {
        Self::spawn_with_fast_path(datapath, config, unix_clock, Box::new(NoFastPath))
    }

    /// As [`spawn`](Turn::spawn), but driving a kernel channel-relay [`TurnFastPath`] — the XDP
    /// datapath installs each bound channel's rewrite in-kernel so established channel data bypasses
    /// userspace (M-T8). The UDP-loopback backend uses [`NoFastPath`].
    pub fn spawn_with_fast_path<D>(
        datapath: Arc<D>,
        config: TurnConfig,
        unix_clock: Arc<dyn UnixClock>,
        fast_path: Box<dyn TurnFastPath>,
    ) -> Result<Self, TurnError>
    where
        D: Datapath + 'static,
    {
        // Standalone: TURN is the sole consumer of the datapath's shared Redirect stream.
        let relay_rx = datapath.rx();
        Self::spawn_with_relay_source(datapath, config, unix_clock, fast_path, relay_rx)
    }

    /// As [`spawn_with_fast_path`](Turn::spawn_with_fast_path), but draining `relay_rx` for relayed
    /// peer datagrams instead of `datapath.rx()` directly. Use this when a **central redirect
    /// dispatcher** owns the datapath's shared Redirect stream and routes only TURN's relay packets
    /// here — the posture when the engine runs the TURN server and the SRTP media bridge over one
    /// datapath (both use `FlowAction::Redirect`, so the dispatcher demuxes by `EndpointId`). The
    /// provided receiver should deliver only datagrams for TURN relay endpoints.
    pub fn spawn_with_relay_source<D>(
        datapath: Arc<D>,
        config: TurnConfig,
        unix_clock: Arc<dyn UnixClock>,
        fast_path: Box<dyn TurnFastPath>,
        relay_rx: flume::Receiver<RxPacket>,
    ) -> Result<Self, TurnError>
    where
        D: Datapath + 'static,
    {
        // RFC 8656 §21: own-media judges every peer by the host's endpoints, so without them it
        // would refuse everything. Refuse the start rather than quietly run another mode.
        if config.peer_mode == PeerMode::OwnMedia && config.own_media_endpoints.is_none() {
            return Err(TurnError::OwnMediaWithoutEndpoints);
        }
        // Every public spawn path ends here, so a library user cannot start a server whose quota
        // refuses everything or whose lifetime floor exceeds its ceiling.
        config.validate()?;
        let mut nonce_secret = [0u8; 32];
        getrandom::fill(&mut nonce_secret).map_err(|e| TurnError::Entropy(e.to_string()))?;
        let nonce = NonceFactory::new(nonce_secret, config.nonce_lifetime);

        let config_proxy_networks = config.proxy_protocol_from.clone();
        let pending_headers = Arc::new(tokio::sync::Semaphore::new(
            config.max_pending_proxy_headers,
        ));
        let (client_tx, client_rx) = flume::bounded::<Message>(2048);
        let manager =
            AllocationManager::new(datapath.clone(), config, unix_clock, nonce, fast_path);
        let metrics = manager.metrics();
        let proxy_networks = Arc::new(config_proxy_networks);
        tokio::spawn(manager.run(client_rx));

        // Drain redirected peer datagrams into the allocation actor. Drop-newest on a full mailbox —
        // late media is worthless (docs/security-and-nat.md §11; the concurrency rules).
        let relay_tx = client_tx.clone();
        tokio::spawn(async move {
            while let Ok(packet) = relay_rx.recv_async().await {
                let message = Message::RelayInbound {
                    endpoint: packet.endpoint,
                    peer: packet.source,
                    data: packet.data,
                };
                if let Err(flume::TrySendError::Full(_)) = relay_tx.try_send(message) {
                    tracing::trace!("TURN relay mailbox full; dropping inbound peer datagram");
                }
            }
        });

        Ok(Self {
            client_tx,
            metrics,
            proxy_networks,
            pending_headers,
        })
    }

    /// Serve TURN over UDP on `socket` (the `turn:` UDP front door) until the socket errors. All UDP
    /// clients share this one socket; per-client state is keyed by their source 5-tuple.
    pub async fn serve_udp(&self, socket: UdpSocket) -> std::io::Result<()> {
        server::serve_udp(self.client_tx.clone(), socket).await
    }

    /// Serve TURN over TCP (`turn:` on TCP, RFC 6062 client↔server framing) on `listener`.
    pub async fn serve_tcp(&self, listener: TcpListener) -> std::io::Result<()> {
        server::serve_tcp(self.stream_context(), listener).await
    }

    /// Serve TURN over TLS (`turns:`) on `listener`, completing a rustls handshake per connection with
    /// `acceptor` before the TCP framing runs over the encrypted stream.
    pub async fn serve_tls(
        &self,
        listener: TcpListener,
        acceptor: TlsAcceptor,
    ) -> std::io::Result<()> {
        server::serve_tls(self.stream_context(), listener, acceptor).await
    }

    fn stream_context(&self) -> server::StreamContext {
        server::StreamContext {
            client_tx: self.client_tx.clone(),
            proxy_networks: self.proxy_networks.clone(),
            metrics: self.metrics.clone(),
            pending_headers: self.pending_headers.clone(),
        }
    }

    /// The server's live counters (allocations per client transport, relayed bytes, refusals), for
    /// the host's metrics exposition. Cheap to read from any task.
    #[must_use]
    pub fn metrics(&self) -> Arc<TurnMetrics> {
        self.metrics.clone()
    }

    /// Tick the allocation actor's reaper (frees expired allocations/permissions/channels against the
    /// datapath logical clock). The daemon calls this ~once/second; tests call it after advancing the
    /// clock for determinism.
    pub fn reap(&self) {
        let _ = self.client_tx.try_send(Message::Tick);
    }

    /// Stop the allocation actor (its relay endpoints are freed as the manager drops). Listeners
    /// still holding a handle observe the closed mailbox and exit on their next send.
    pub fn shutdown(&self) {
        let _ = self.client_tx.try_send(Message::Shutdown);
    }

    /// The number of live allocations — a metrics surface and the leak-soak's drain-to-zero check.
    pub async fn allocation_count(&self) -> usize {
        let (reply, response) = tokio::sync::oneshot::channel();
        if self
            .client_tx
            .send_async(Message::Count(reply))
            .await
            .is_err()
        {
            return 0;
        }
        response.await.unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::{PeerIpPolicy, TurnConfig, TurnError};
    use std::net::IpAddr;

    #[test]
    fn the_default_config_validates() {
        assert!(TurnConfig::new("realm", "secret").validate().is_ok());
    }

    #[test]
    fn a_zero_lifetime_or_quota_is_refused_by_name() {
        type Mutation = fn(&mut TurnConfig);
        let mutations: [(&str, Mutation); 9] = [
            ("default_lifetime", |c| c.default_lifetime = 0),
            ("max_lifetime", |c| c.max_lifetime = 0),
            ("permission_lifetime", |c| c.permission_lifetime = 0),
            ("channel_lifetime", |c| c.channel_lifetime = 0),
            ("nonce_lifetime", |c| c.nonce_lifetime = 0),
            ("max_allocations_per_user", |c| {
                c.max_allocations_per_user = 0
            }),
            ("max_allocations_per_client", |c| {
                c.max_allocations_per_client = Some(0);
            }),
            ("max_allocations ", |c| c.max_allocations = Some(0)),
            ("max_bytes_per_allocation", |c| {
                c.max_bytes_per_allocation = Some(0);
            }),
        ];
        for (field, mutate) in mutations {
            let mut config = TurnConfig::new("realm", "secret");
            mutate(&mut config);
            let Err(TurnError::InvalidConfig(reason)) = config.validate() else {
                panic!("{field} = 0 must be refused");
            };
            assert!(reason.contains(field.trim_end()), "{field}: {reason}");
        }
    }

    #[test]
    fn a_default_lifetime_above_the_maximum_is_refused() {
        let mut config = TurnConfig::new("realm", "secret");
        config.max_lifetime = 300;
        let Err(TurnError::InvalidConfig(reason)) = config.validate() else {
            panic!("default 600 above max 300 must be refused");
        };
        assert!(reason.contains("default_lifetime") && reason.contains("max_lifetime"));
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("ip")
    }

    #[test]
    fn only_loopback_and_private_are_denied_by_range() {
        let policy = PeerIpPolicy::default();
        for denied_by_range in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.9",
            "172.16.0.1",
            "::1",
            "fd00::7",
        ] {
            assert!(
                policy.denied_only_by_range(ip(denied_by_range)),
                "{denied_by_range}"
            );
        }
        for refused_for_good in [
            "169.254.1.1",
            "fe80::1",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "0.0.0.0",
            "::",
        ] {
            assert!(
                !policy.denied_only_by_range(ip(refused_for_good)),
                "{refused_for_good}"
            );
        }
        // A public address is permitted, not "denied by range".
        assert!(!policy.denied_only_by_range(ip("203.0.113.9")));
    }

    #[test]
    fn an_explicit_entry_is_never_denied_only_by_range() {
        let policy = PeerIpPolicy {
            denied: vec![ip("127.0.0.1")],
            ..PeerIpPolicy::default()
        };
        assert!(!policy.denied_only_by_range(ip("127.0.0.1")));
        assert!(policy.denied_only_by_range(ip("127.0.0.2")));
    }

    #[test]
    fn an_ipv4_mapped_address_is_judged_as_the_ipv4_address_it_wraps() {
        let policy = PeerIpPolicy {
            denied: vec![ip("203.0.113.9")],
            ..PeerIpPolicy::default()
        };
        for mapped in [
            "::ffff:127.0.0.1",
            "::ffff:10.1.2.3",
            "::ffff:169.254.1.1",
            "::ffff:224.0.0.1",
        ] {
            assert!(!policy.permits(ip(mapped)), "{mapped}");
        }
        assert!(policy.denied_only_by_range(ip("::ffff:127.0.0.1")));
        assert!(policy.denied_only_by_range(ip("::ffff:10.1.2.3")));
        assert!(!policy.denied_only_by_range(ip("::ffff:169.254.1.1")));
        // An explicit entry matches in either spelling.
        assert!(!policy.permits(ip("::ffff:203.0.113.9")));
        let mapped_entry = PeerIpPolicy {
            denied: vec![ip("::ffff:203.0.113.9")],
            ..PeerIpPolicy::default()
        };
        assert!(!mapped_entry.permits(ip("203.0.113.9")));
        // A mapped public address stays permitted.
        assert!(policy.permits(ip("::ffff:203.0.113.77")));
    }

    #[test]
    fn a_permissive_policy_denies_nothing_by_range() {
        assert!(!PeerIpPolicy::permissive().denied_only_by_range(ip("127.0.0.1")));
    }
}
