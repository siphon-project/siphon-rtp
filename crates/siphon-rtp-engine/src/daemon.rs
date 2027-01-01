//! The reusable daemon runtime: CLI/config surface plus [`run_with_datapath`], which drives every
//! post-datapath subsystem (control server, built-in TURN, redirect dispatcher, media-timeout
//! sweeper, metrics/HEP/NG front-ends, graceful drain) over **any**
//! [`siphon_rtp_datapath::Datapath`] backend.
//!
//! This is the seam that keeps the XDP fast path out of the engine crate. The default UDP-only
//! `siphon-rtp` binary ([`crate`]'s own `main`) builds a [`UdpLoopbackDatapath`] and calls
//! [`run_with_datapath`]; the separate `siphon-rtp-xdp-daemon` binary — which lives in the excluded
//! `crates/siphon-rtp-xdp` workspace and is the *only* place the eBPF/aya toolchain is pulled in —
//! probes and attaches the kernel datapath, then calls this same runner. Both share one CLI/config-file
//! surface via [`EngineArgs`] + [`FileConfig`] + [`RunConfig`], so the two binaries never drift.
//!
//! `run_with_datapath` advances the media-timeout sweep's logical clock through the additive
//! [`Datapath::advance_clock`] trait method (a no-op default on real-time backends), so the runner
//! stays fully generic without a shim trait that would hit the orphan rule for the out-of-crate
//! `XdpDatapath`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::parser::ValueSource;
use clap::ArgMatches;
use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
use siphon_rtp_datapath::{Datapath, Dscp};
use tokio::net::{TcpListener, UdpSocket};
use tracing_subscriber::EnvFilter;

use crate::config::{
    resolve_defaulted, resolve_list, resolve_optional, FileConfig, InterfaceConfig,
};
use crate::control_secret::resolve_control_secret;
use crate::interface::{InterfaceEntry, InterfaceTable};
use crate::media_fetch::{self, MediaFetchLimits};
use crate::srtp_bridge::run_redirect_dispatcher_with_text;
use crate::turn_server::{spawn_turn, turn_startup_settings};

use crate::{cluster, metrics, server, shutdown, ClientId, Engine};

mod pcap_resolve;
mod x3_resolve;
use pcap_resolve::apply_pcap_spool;
pub use pcap_resolve::{PcapArgs, PcapSettings};
pub(crate) use x3_resolve::resolve_x3;

/// The engine's shared CLI surface, common to every datapath binary. Kept a **flattenable**
/// `clap::Args` (not a top-level `Parser`) so both the default UDP `siphon-rtp` binary and the
/// `siphon-rtp-xdp-daemon` binary embed it verbatim via `#[command(flatten)]` and only the XDP
/// daemon adds its two extra `--xdp-*` knobs. Resolved against an optional `--config` file into a
/// [`RunConfig`] by [`RunConfig::resolve`].
#[derive(clap::Args, Debug)]
pub struct EngineArgs {
    /// Optional config file, YAML (`.yaml`/`.yml`) or deprecated TOML (rtpengine-style declarative config). Any value the file sets
    /// overrides the built-in default; an explicit CLI flag still overrides the file. See
    /// `config.example.yaml` for the schema. A missing or malformed file is a fatal startup error.
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// JSON-over-TCP control listen address.
    #[arg(long, default_value = "127.0.0.1:8080")]
    pub control: SocketAddr,

    /// rtpengine NG/bencode control listen address (UDP) — lets SIPhon / Kamailio / OpenSIPS drive
    /// the engine over the rtpengine protocol unchanged. Off unless given (rtpengine default :22222).
    #[arg(long)]
    pub ng: Option<SocketAddr>,

    /// Realm of the built-in TURN server (RFC 8656 §7.2). TURN is enabled when a realm and a secret
    /// (`SIPHON_RTP_TURN_SECRET` or `--turn-secret-file`) are both set; one without the other is a
    /// fatal startup error. `SIPHON_RTP_TURN_REALM` is the environment form.
    #[arg(long)]
    pub turn_realm: Option<String>,
    /// File holding the built-in TURN server's `static-auth-secret` (coturn `use-auth-secret`), for
    /// a deployment that keeps secrets as files on a volume (also `SIPHON_RTP_TURN_SECRET_FILE`).
    /// One trailing newline is trimmed; an empty file, or this together with
    /// `SIPHON_RTP_TURN_SECRET`, is a fatal startup error.
    #[arg(long, value_name = "PATH")]
    pub turn_secret_file: Option<PathBuf>,
    /// TURN UDP listen address (`turn:`). At least one `--turn-*` listener must be given once TURN
    /// is enabled (see `--turn-realm`).
    #[arg(long)]
    pub turn_udp: Option<SocketAddr>,
    /// TURN TCP listen address (`turn:` over TCP, RFC 6062).
    #[arg(long)]
    pub turn_tcp: Option<SocketAddr>,
    /// TURN TLS listen address (`turns:`). Requires `--turn-tls-cert` and `--turn-tls-key`.
    #[arg(long)]
    pub turn_tls: Option<SocketAddr>,
    /// PEM certificate-chain file for the `turns:` listener.
    #[arg(long)]
    pub turn_tls_cert: Option<PathBuf>,
    /// PEM private-key file for the `turns:` listener.
    #[arg(long)]
    pub turn_tls_key: Option<PathBuf>,
    /// Public IP to advertise in XOR-RELAYED-ADDRESS when the relay socket's bound IP is not the
    /// reachable one (e.g. a NAT'd host). Defaults to the datapath-assigned address.
    #[arg(long)]
    pub turn_relay_ip: Option<IpAddr>,
    /// Which peers the built-in TURN server relays to (RFC 8656 §21): `own-media` (the default)
    /// permits only hosts that carry this node's media and relays only to its live media ports,
    /// refusing every other peer with 403; `denylist` relays to any public peer and refuses
    /// loopback, private, link-local and multicast ones, a general-purpose relay. Config key
    /// `turn_peers`; `SIPHON_RTP_TURN_PEERS` is the environment form.
    #[arg(long, value_enum)]
    pub turn_peers: Option<crate::turn_server::TurnPeers>,
    /// Networks of the TLS-terminating proxies in front of the TURN TCP and TLS listeners, CIDR
    /// blocks or bare addresses, comma separated. A connection from one must open with a PROXY
    /// protocol v1 or v2 header carrying the client address, read before the TLS handshake; one
    /// without is closed and counted `siphon_rtp_turn_refused_total{reason="proxy_protocol"}`. A
    /// header from any other source is never honoured. Config key `turn_proxy_protocol_from`;
    /// `SIPHON_RTP_TURN_PROXY_PROTOCOL_FROM` is the environment form. A `/0` block is refused.
    #[arg(long, value_delimiter = ',', value_name = "CIDR")]
    pub turn_proxy_protocol_from: Vec<String>,
    /// Let the built-in TURN server relay to loopback and private (RFC 1918 / unique-local) peers.
    /// Only with `--turn-peers denylist`.
    ///
    /// Off by default: the server refuses those peers so a client cannot steer the relay at the
    /// operator's own network (RFC 8656 §21 / docs/security-and-nat.md §11, R3). Turn it on only
    /// where the peers genuinely live on a private network (an all-private lab, or a CI run), never
    /// on a TURN server reachable by untrusted clients. Link-local and multicast stay refused.
    #[arg(long, default_value_t = false)]
    pub turn_permit_private_peers: bool,
    /// Other cluster nodes' media the TURN server may also relay to: `<IP or CIDR>[:<port-min>-<port-max>]`,
    /// comma-separated (RFC 8656 §21). Only with `--turn-peers own-media`; see docs/deployment.md.
    #[arg(long, value_delimiter = ',', value_name = "ENTRY")]
    pub turn_cluster_peers: Vec<String>,
    /// Quotas and the lifetime cap of the built-in TURN server (`--turn-max-*`).
    #[command(flatten)]
    pub turn_limits: crate::turn_limits::TurnLimitArgs,
    /// How long a TURN tag stays taken after its call ends: seconds or `<n>s|m|h|d`, default 24 h
    /// (config `turn_tag_retention`, env `SIPHON_RTP_TURN_TAG_RETENTION`; docs/deployment.md).
    #[arg(long, value_name = "DURATION")]
    pub turn_tag_retention: Option<String>,
    /// PEM certificate chain presented to the lawful-interception Mediation Function (ETSI
    /// TS 103 221-2 X3). Interception needs this, `--x3-client-key` and `--x3-ca`; without all
    /// three, `attach_x3` is refused rather than silently delivering nowhere.
    #[arg(long)]
    pub x3_client_cert: Option<PathBuf>,
    /// PEM private-key file for `--x3-client-cert`.
    #[arg(long)]
    pub x3_client_key: Option<PathBuf>,
    /// PEM CA file the Mediation Function's own certificate is verified against (a private PKI).
    #[arg(long)]
    pub x3_ca: Option<PathBuf>,
    /// Network Function ID on every delivered PDU (conditional attribute 6).
    #[arg(long)]
    pub x3_network_function_id: Option<String>,
    /// Interception Point ID on every delivered PDU (conditional attribute 7).
    #[arg(long)]
    pub x3_interception_point_id: Option<String>,
    /// Intercepted packets buffered per interception before content is dropped.
    #[arg(long)]
    pub x3_buffer_packets: Option<usize>,
    /// Idle seconds before a keepalive PDU is sent on the delivery connection.
    #[arg(long)]
    pub x3_keepalive_secs: Option<u64>,

    /// The per-call media pcap spool (`--pcap-*`).
    #[command(flatten)]
    pub pcap: PcapArgs,

    /// Bind relay/media sockets to this IP instead of loopback — the production posture so the relay
    /// is reachable by real peers (docs/security-and-nat.md §11.1). With a `0.0.0.0` bind or a NAT'd
    /// host, pair with `--advertise-ip` to advertise the reachable address in SDP.
    #[arg(long)]
    pub relay_bind_ip: Option<IpAddr>,

    /// Public IP advertised in offer/answer SDP `c=`/`m=`/`o=` (and ICE candidate) when the relay is
    /// bound to a private/NAT'd address — the single-interface 1:1-NAT case (e.g. an AWS Elastic IP).
    /// Same port; the socket still binds `--relay-bind-ip`. Emit-only: it does not affect the socket
    /// bind, the source gate, the in-kernel symmetric-RTP latch, or TURN (use `--turn-relay-ip` for
    /// that). For a multi-network internal/external split use `[[interface]]` + the control
    /// `direction` instead.
    #[arg(long)]
    pub advertise_ip: Option<IpAddr>,

    /// Lowest media port the datapath may bind. Set together with `--port-max` to draw media ports
    /// from a bounded, firewallable range (rtpengine `port-min` parity) instead of OS-ephemeral
    /// ports — required for HA takeover (a standby re-binds the same port). Off unless both are set.
    #[arg(long)]
    pub port_min: Option<u16>,

    /// Highest media port the datapath may bind. Set together with `--port-min`.
    #[arg(long)]
    pub port_max: Option<u16>,

    /// Threads that receive and relay media on the userspace datapath. Endpoints are spread over
    /// them; each waits on its own level-triggered epoll and relays what arrives synchronously, so
    /// this is the relay's parallelism. Default: one per CPU this process may run on (its affinity
    /// mask, so `taskset` or a cgroup cpuset narrows it).
    #[arg(long, value_name = "N")]
    pub relay_threads: Option<std::num::NonZeroUsize>,

    /// Microseconds a relay thread that just found work waits before looking for more, so a busy
    /// thread serves many sockets per wake-up instead of being woken for every packet. Idle threads
    /// still block, so this adds latency only under load, at most the window. A thread reads one
    /// datagram per socket per pass, so the window also caps one socket at one datagram per window
    /// (10 000 per second at 100). `0` turns batching off.
    #[arg(long, value_name = "MICROSECONDS", default_value_t = default_relay_batch_window_us())]
    pub relay_batch_window_us: u64,

    /// DiffServ code point (RFC 2474) stamped on outbound media — the QoS marking a network polices
    /// voice on. Accepts a name (`EF`, `CS3`, `AF41`, `VA`, `BE`, …) or a raw `0`–`63`.
    ///
    /// Defaults to **EF** (46, RFC 3246; RFC 4594 §4.1 assigns it the Telephony service class),
    /// which is the TOS byte 184 an operator knows from Asterisk's `tos_audio` and rtpengine's
    /// `--tos`. `BE` (or `0`) disables marking entirely, leaving the TOS byte untouched so an
    /// upstream marker (tc, a CNI plugin) is not overwritten.
    ///
    /// Applies to every media egress path identically — the userspace relay's sockets, the AF_XDP TX
    /// frames, and the in-kernel XDP_TX rewrite — so a call's marking never depends on which
    /// datapath carried it. It does **not** mark the control, metrics, HEP, or WS-bridge sockets.
    #[arg(long, default_value_t = Dscp::DEFAULT, value_name = "DSCP")]
    pub media_dscp: Dscp,

    /// Prometheus metrics + health HTTP listen address. Off unless given. Exposes `GET /metrics`
    /// (OpenMetrics text), `GET /healthz` (liveness), and `GET /readyz` (readiness).
    #[arg(long)]
    pub metrics_addr: Option<SocketAddr>,

    /// Probe a running engine instead of starting one: ask `GET /healthz` on ADDR (that engine's
    /// `--metrics-addr`) and exit `0` on a `200`, `1` otherwise. Nothing is bound and no
    /// configuration is read. For a container health check on an image with no shell or HTTP
    /// client.
    #[arg(long, value_name = "ADDR")]
    pub healthcheck: Option<SocketAddr>,

    /// Per-connection control request cap (requests/second). 0 disables the limit. A controller
    /// drives every call over one connection at three requests per basic anchored call, so the
    /// default carries ~1600 anchored calls a second; floods beyond it are refused, not processed.
    #[arg(long, default_value_t = server::DEFAULT_MAX_CONTROL_RPS)]
    pub max_control_rps: u64,

    /// Bytes of decoded prompt audio to cache, so a bed played to many callers is decoded once.
    /// `0` disables caching. Keyed by path + mtime + size, so re-recording a prompt takes effect on
    /// the next play with no cache-clearing step.
    #[arg(long, default_value_t = DEFAULT_PROMPT_CACHE_BYTES)]
    pub prompt_cache_bytes: u64,
    /// Highest AMR mode the engine sends, 0 (4.75 kbit/s) to 7 (12.2 kbit/s). Unset: the highest
    /// mode of each stream's negotiated `mode-set` (3GPP TS 26.114 §7.5.2.1.2.1). The mode sent is
    /// always one of the `mode-set`, and never above a codec mode request from the peer.
    #[arg(long, value_parser = clap::value_parser!(u8).range(0..=7))]
    pub amr_max_mode: Option<u8>,
    /// Highest AMR-WB mode the engine sends, 0 (6.60 kbit/s) to 8 (23.85 kbit/s). Unset: the highest
    /// mode of each stream's negotiated `mode-set`; `2` holds wideband legs at 12.65 kbit/s.
    #[arg(long, value_parser = clap::value_parser!(u8).range(0..=8))]
    pub amr_wb_max_mode: Option<u8>,
    /// Codec mode request (RFC 4867 §4.3.1) the engine puts in every AMR payload it sends, asking
    /// the peer for no mode above this one. Unset: 15, no request. Not sent on a stream whose
    /// `mode-set` lacks the mode.
    #[arg(long, value_parser = clap::value_parser!(u8).range(0..=7))]
    pub amr_mode_request: Option<u8>,
    /// The same request on AMR-WB streams, 0 to 8.
    #[arg(long, value_parser = clap::value_parser!(u8).range(0..=8))]
    pub amr_wb_mode_request: Option<u8>,
    /// File holding the control-plane shared secret, read once at start (`SIPHON_RTP_CONTROL_SECRET`
    /// is the direct-value alternative; `SIPHON_RTP_CONTROL_SECRET_FILE` names this file from the
    /// environment). Surrounding whitespace, including the trailing newline every tool writes, is
    /// trimmed. Setting both this and `SIPHON_RTP_CONTROL_SECRET` is a fatal startup error.
    ///
    /// The `*_FILE` convention exists because a compose stack that generates its secrets at first
    /// start into a volume reads its environment files on the host before any container runs, so a
    /// generated secret cannot reach an environment variable without a wrapper shell.
    #[arg(long, value_name = "PATH")]
    pub control_secret_file: Option<PathBuf>,

    /// Reap a call after this many seconds with no accepted media (dead-path detection,
    /// docs/security-and-nat.md §4 layer 6). Advanced on the same logical clock as the sweeper.
    ///
    /// Only legs whose party signalled that it *would* send are measured: a party on hold
    /// (`a=recvonly` / `a=inactive`, RFC 3264 §8.4) may legitimately send nothing, so its silence is
    /// not a dead path. A call where neither party is expected to send is judged by
    /// `--held-media-timeout-secs` instead, and one that has not carried a packet *yet* by
    /// `--setup-timeout-secs`.
    #[arg(long, default_value_t = DEFAULT_MEDIA_TIMEOUT_SECS)]
    pub media_timeout_secs: u64,

    /// Reap a **held** call after this many seconds — one where no party is expected to send at all,
    /// so there is no media whose absence could mean anything. Hold, park and queue are exactly this
    /// state, and they last minutes, so this is deliberately far longer than `--media-timeout-secs`;
    /// it exists only so a call abandoned on hold still ends. `0` disables it (a held call then never
    /// ages out and is freed by `delete` alone).
    #[arg(long, default_value_t = DEFAULT_HELD_MEDIA_TIMEOUT_SECS)]
    pub held_media_timeout_secs: u64,

    /// Reap a call that has **never** carried a packet after this many seconds — one still in setup.
    /// A controller anchors media when it builds the offer, before it dials, so a call that is still
    /// ringing has no media by definition; measuring that against `--media-timeout-secs` races the
    /// controller's own ring timeout and reports a call that rang out as a media fault. This ceiling
    /// is therefore set well above any sane ring timeout, and exists only so an anchor whose
    /// controller never came back is still freed. `0` disables it (such a call is then freed by
    /// `delete` alone). rtpengine calls the same split `silent-timeout`.
    #[arg(long, default_value_t = DEFAULT_SETUP_TIMEOUT_SECS)]
    pub setup_timeout_secs: u64,

    /// Free a push-to-talk forwarding room after this many seconds in which **every** seat has
    /// received nothing at all (no RTP, RTCP or floor packet). Each seat is then reported to the
    /// client that seated it with a `media_timeout` (`reason: no_media`, empty `call_id`, the room
    /// as `conference_id`), and the room and its sockets are freed. It is a backstop for a room
    /// nobody ended, deliberately long: a seat is never reaped on its own (a listener sends no
    /// audio for as long as others talk, `forward_seat_inactive` reports one that went quiet), and a
    /// live group cannot trip it because every receiver sends RTCP receiver reports (RFC 3550
    /// §6.2). `0` disables it (such a room is then freed by `forward_leave` alone).
    #[arg(long, default_value_t = DEFAULT_FORWARD_ROOM_IDLE_SECS)]
    pub forward_room_idle_secs: u64,

    /// Drop an SRTCP send-index ledger entry (one counter per key the engine seals SRTCP under) that
    /// nothing has held for this many seconds. `0`, the default, never drops one: a key that comes
    /// back after its counter was dropped restarts at index 0 and repeats AES-GCM nonces (RFC 7714
    /// §8). Only set it at or above the lifetime the controller enforces on a client key (3GPP TS
    /// 33.180 §9.4.2).
    #[arg(long, default_value_t = 0)]
    pub srtcp_ledger_retention_secs: u64,

    /// The most keys the SRTCP send-index ledger holds (one entry per distinct key material, about
    /// 150 bytes each). At the cap a new key is refused: the verb that carries it (`forward_join`,
    /// `forward_offer`, a dial-out, `offer`, `answer`, `answer_local`, `set_floor_keys`) fails and a
    /// refused-install counter rises; a restore of a checkpoint that would pass it is refused whole.
    /// An entry is never evicted to make room, because its key would restart at index 0 and repeat
    /// AES-GCM nonces (RFC 7714 §8).
    #[arg(long, default_value_t = crate::srtcp_ledger::DEFAULT_MAX_ENTRIES)]
    pub srtcp_ledger_max_entries: usize,

    /// Bounded grace period (seconds) to drain live calls on SIGTERM/SIGINT before exiting. The
    /// daemon stops accepting new control connections immediately, then waits up to this long for
    /// the live session count to reach 0.
    #[arg(long, default_value_t = DEFAULT_SHUTDOWN_GRACE_SECS)]
    pub shutdown_grace_secs: u64,

    /// Bound (milliseconds) on a WebSocket dial the engine makes on a controller's word
    /// (`attach_ws_tee`, `attach_ws_bridge`, a `ws_uri` or `ws_tee` profile): name resolution, TCP
    /// connect, TLS and the WebSocket upgrade together. The command fails when it runs out, and no
    /// other command waits for it. `0` is read as the default.
    #[arg(long, default_value_t = DEFAULT_WS_CONNECT_TIMEOUT_MS)]
    pub ws_connect_timeout_ms: u64,

    /// Bound (milliseconds) on DNS + TCP connect + TLS for a `play_media` fetch from an http(s)
    /// URL, per redirect hop.
    #[arg(long, default_value_t = media_fetch::DEFAULT_CONNECT_TIMEOUT_MS)]
    pub media_fetch_connect_timeout_ms: u64,

    /// Bound (milliseconds) on the wait for response headers on a `play_media` URL fetch.
    #[arg(long, default_value_t = media_fetch::DEFAULT_FIRST_BYTE_TIMEOUT_MS)]
    pub media_fetch_first_byte_timeout_ms: u64,

    /// Bound (milliseconds) on a whole `play_media` URL fetch — every redirect hop and the body
    /// read together. A fetch that outlives it ends the playback with `PlayFinished{error}`.
    #[arg(long, default_value_t = media_fetch::DEFAULT_TOTAL_TIMEOUT_MS)]
    pub media_fetch_timeout_ms: u64,

    /// Largest `play_media` URL response body accepted, in bytes. Checked against Content-Length
    /// up front and enforced again while reading, so a chunked response cannot exceed it either.
    #[arg(long, default_value_t = media_fetch::DEFAULT_MAX_BODY_BYTES)]
    pub media_fetch_max_bytes: usize,

    /// Redirect hops a `play_media` URL fetch follows before giving up. Every hop is re-checked
    /// against the scheme rule and the allow-list.
    #[arg(long, default_value_t = media_fetch::DEFAULT_MAX_REDIRECTS)]
    pub media_fetch_max_redirects: u8,

    /// Restrict `play_media` URL fetches to these hosts (repeat the flag for several; exact,
    /// case-insensitive match, no wildcards). Unset means **unrestricted** — the engine will fetch
    /// any host it can route to, from its own network position. Set this, or an egress policy, when
    /// the control plane is not fully trusted.
    #[arg(long)]
    pub media_fetch_allow_host: Vec<String>,

    /// STUN server to ask for a server-reflexive ICE candidate during gathering (RFC 8445 §5.1.1.2).
    /// Repeat the flag for several. The built-in TURN server answers Binding requests (RFC 8656 §12),
    /// so `--turn-udp`'s address works here.
    ///
    /// Only useful when the engine itself sits behind a NAT it cannot be addressed through. On a
    /// routable media address the reflexive probe returns the address already advertised and is
    /// pruned as redundant (RFC 8445 §5.1.3) — so leaving this unset keeps call setup free of any
    /// network round trip.
    #[arg(long)]
    pub stun_server: Vec<SocketAddr>,

    /// Run a full RFC 8445 ICE agent on ICE legs (checklists, connectivity checks, role conflict
    /// resolution, peer-reflexive discovery, nomination) instead of the ICE-lite responder.
    ///
    /// Off by default: ICE-lite is a valid and simpler posture for a server on a routable address,
    /// and it is what the engine advertises. With this on, media on an ICE leg does not start until
    /// ICE has selected a pair — which is the point, but it is a behaviour change.
    #[arg(long, default_value_t = false)]
    pub ice_full: bool,

    /// TURN server to allocate relayed ICE candidates from: `turn:host[:port]` (UDP, port 3478),
    /// `turn:host[:port]?transport=tcp` (TCP) or `turns:host[:port]` (TLS over TCP, port 5349)
    /// (RFC 7064, RFC 7065, RFC 8656 §3.1). The leg from the server to peers is UDP either way.
    /// Repeat the flag for several: they are raced and the first to allocate wins for each
    /// endpoint; the others are deleted. Hostnames are resolved once at startup; a `turns:` name
    /// is also the name the server certificate is verified against. `turns:` with
    /// `?transport=udp` (DTLS) is refused. Requires `--ice-full` (an ICE-lite agent advertises
    /// host candidates only, RFC 8445 §2.5) and `--turn-client-secret-file`.
    #[arg(long, value_name = "URI")]
    pub turn_client: Vec<String>,

    /// File holding the TURN server's `static-auth-secret` (coturn `use-auth-secret`). Each
    /// allocation mints `<unix expiry>:<node id>` with password `base64(HMAC-SHA1(secret,
    /// username))`. Read once at startup; never passed in argv.
    #[arg(long, value_name = "PATH")]
    pub turn_client_secret_file: Option<PathBuf>,

    /// PEM file with the CA certificate(s) a `turns:` server must chain to. Replaces the public
    /// web roots (which are the default), for a TURN server with a private CA. Refused unless a
    /// `turns:` server is configured.
    #[arg(long, value_name = "PATH")]
    pub turn_client_ca_file: Option<PathBuf>,

    /// Seconds a minted TURN username stays valid past the allocation. The username cannot change
    /// during an allocation (RFC 8656 §7.2), so this must outlive the longest call; every new
    /// allocation mints a fresh one.
    #[arg(long, default_value_t = crate::turn_client_settings::DEFAULT_TURN_CLIENT_TTL_SECS)]
    pub turn_client_ttl: u64,

    /// Actively probe ICE legs for consent freshness (RFC 7675) instead of only answering their
    /// checks, tearing a call down when its peer stops responding on the validated path.
    ///
    /// Off by default on purpose: RFC 7675 §4 says an ICE-**lite** agent does not generate consent
    /// checks, and `a=ice-lite` is what the engine advertises without `--ice-full`, so initiating them is a
    /// deviation the operator opts into. Requires a datapath with the full-agent seam (the UDP
    /// backend); the XDP fast path logs a warning and keeps responder-only behaviour.
    #[arg(long, default_value_t = false)]
    pub ice_consent: bool,

    /// Seconds between ICE consent checks on a validated pair (RFC 7675 §5.1 recommends ~5 s,
    /// randomised). Only used with `--ice-consent`.
    #[arg(long, default_value_t = DEFAULT_CONSENT_INTERVAL_SECS)]
    pub consent_interval_secs: u64,

    /// Seconds without a correlated consent response after which the pair is declared dead and the
    /// call is torn down (RFC 7675 §5.1: 30 s). Only used with `--ice-consent`.
    #[arg(long, default_value_t = DEFAULT_CONSENT_TIMEOUT_SECS)]
    pub consent_timeout_secs: u64,

    /// Stable cluster node identifier reported by the `load` / `node_info` control commands so a SIP
    /// dispatcher can tell engines apart. Defaults to the host's `HOSTNAME` (else `siphon-rtp`).
    #[arg(long)]
    pub node_id: Option<String>,

    /// Advertised maximum concurrent sessions for cluster load reporting (`0` = unlimited). Drives
    /// the normalized load score a dispatcher ranks nodes by; it does not itself cap admission (the
    /// per-client quota and the datapath port pool do that).
    #[arg(long, default_value_t = DEFAULT_MAX_SESSIONS)]
    pub max_sessions: u64,

    /// WebRTC data channel limits and liveness (`--data-channel-*`).
    #[command(flatten)]
    pub data_channel: crate::data_channel_settings::DataChannelArgs,
}

/// The daemon's runtime configuration after merging the CLI with the optional `--config` file.
///
/// Every field is fully resolved (no more precedence to apply): an explicit CLI flag beat the file,
/// the file beat the built-in default. [`run_with_datapath`] reads from here, never from the raw
/// [`EngineArgs`], so there is exactly one place the precedence rule is applied — [`Self::resolve`].
/// XDP-selection knobs are **not** here — they belong to the `siphon-rtp-xdp-daemon` binary, which
/// resolves them alongside this via the same [`FileConfig`] so the engine stays datapath-agnostic.
#[derive(Debug, Clone)]
pub struct RunConfig {
    /// JSON-over-TCP control listen address.
    pub control: SocketAddr,
    /// rtpengine NG/bencode control listen address (UDP); `None` = off.
    pub ng: Option<SocketAddr>,
    /// Bind relay/media sockets to this IP instead of loopback; `None` = loopback.
    pub relay_bind_ip: Option<IpAddr>,
    /// Public IP advertised in rewritten SDP instead of the bind IP; `None` = advertise the bind IP.
    /// Sugar for a lone `default` interface; ignored when [`Self::interfaces`] is non-empty.
    pub advertise_ip: Option<IpAddr>,
    /// Named media interfaces (config-file only). Empty ⇒ a single `default` interface synthesised
    /// from [`Self::relay_bind_ip`] + [`Self::advertise_ip`].
    pub interfaces: Vec<InterfaceConfig>,
    /// Interface used when a call carries no `direction`; `None` ⇒ the first defined interface.
    pub default_interface: Option<String>,
    /// Lowest media port the datapath may bind (paired with [`Self::port_max`]).
    pub port_min: Option<u16>,
    /// Highest media port the datapath may bind (paired with [`Self::port_min`]).
    pub port_max: Option<u16>,
    /// Userspace relay threads; `None` = one per CPU this process may run on.
    pub relay_threads: Option<std::num::NonZeroUsize>,
    /// The relay threads' batching window in microseconds; `0` = off.
    pub relay_batch_window_us: u64,
    /// DiffServ code point (RFC 2474) stamped on outbound media on every egress path. Defaults to
    /// [`Dscp::EF`]; [`Dscp::BE`] disables marking.
    pub media_dscp: Dscp,
    /// Prometheus metrics + health HTTP listen address; `None` = off.
    pub metrics_addr: Option<SocketAddr>,
    /// Per-connection control request cap (requests/second); `0` disables.
    pub max_control_rps: u64,
    /// Bytes of decoded prompt audio to cache; `0` disables caching.
    pub prompt_cache_bytes: u64,
    /// The engine-wide AMR policy: highest mode sent and codec mode request, `None` = defaults.
    pub amr: crate::sdp::AmrPolicy,
    /// The same for AMR-WB.
    pub amr_wb: crate::sdp::AmrPolicy,
    /// File holding the control-plane shared secret; `None` ⇒ the environment variable, or no
    /// authentication at all.
    pub control_secret_file: Option<PathBuf>,
    /// Reap a call after this many seconds with no accepted media, counting only legs whose party
    /// signalled it would send.
    pub media_timeout_secs: u64,
    /// Reap a **held** call — one where no party is expected to send — after this many seconds;
    /// `0` disables it.
    pub held_media_timeout_secs: u64,
    /// Reap a call that has never carried a packet — one still in setup — after this many seconds;
    /// `0` disables it.
    pub setup_timeout_secs: u64,
    /// Free a forwarding room in which no seat has received anything for this many seconds; `0`
    /// disables it.
    pub forward_room_idle_secs: u64,
    /// Drop an unheld SRTCP send-index ledger entry after this many seconds; `0` never drops one.
    pub srtcp_ledger_retention_secs: u64,
    /// The most keys the SRTCP send-index ledger holds; a new key past it is refused.
    pub srtcp_ledger_max_entries: usize,
    /// Bounded SIGTERM/SIGINT drain grace period (seconds).
    pub shutdown_grace_secs: u64,
    /// STUN servers asked for a server-reflexive candidate when gathering; empty ⇒ host-only.
    pub stun_servers: Vec<SocketAddr>,
    /// Run a full RFC 8445 ICE agent on ICE legs (off ⇒ the ICE-lite responder posture).
    pub ice_full: bool,
    /// `turn:` URIs of the TURN servers to allocate relayed candidates from, raced (the first to allocate wins);
    /// empty ⇒ no relayed gathering. Validated and resolved at startup.
    pub turn_client: Vec<String>,
    /// File holding the TURN server's `static-auth-secret`.
    pub turn_client_secret_file: Option<PathBuf>,
    /// CA bundle for `turns:` servers.
    pub turn_client_ca_file: Option<PathBuf>,
    /// Seconds a minted TURN username stays valid.
    pub turn_client_ttl: u64,
    /// Actively run RFC 7675 consent freshness on ICE legs (off ⇒ the ICE-lite responder posture).
    pub ice_consent: bool,
    /// Seconds between consent checks on a validated pair.
    pub consent_interval_secs: u64,
    /// Seconds without a correlated consent response before the pair is declared dead.
    pub consent_timeout_secs: u64,
    /// Realm of the built-in TURN server (`--turn-realm`); `None` falls back to the environment.
    pub turn_realm: Option<String>,
    /// File holding the TURN static-auth-secret (`--turn-secret-file`).
    pub turn_secret_file: Option<PathBuf>,
    /// TURN UDP listen address (`turn:`); `None` = off.
    pub turn_udp: Option<SocketAddr>,
    /// TURN TCP listen address (`turn:` over TCP); `None` = off.
    pub turn_tcp: Option<SocketAddr>,
    /// TURN TLS listen address (`turns:`); `None` = off.
    pub turn_tls: Option<SocketAddr>,
    /// PEM certificate-chain file for the `turns:` listener.
    pub turn_tls_cert: Option<PathBuf>,
    /// PEM private-key file for the `turns:` listener.
    pub turn_tls_key: Option<PathBuf>,
    /// Public IP advertised in XOR-RELAYED-ADDRESS when the bound IP differs.
    pub turn_relay_ip: Option<IpAddr>,
    /// Which peers the TURN server relays to (`--turn-peers`); `None` falls back to the
    /// environment, then to own-media.
    pub turn_peers: Option<crate::turn_server::TurnPeers>,
    /// Proxy networks whose TURN stream connections open with a PROXY protocol header
    /// (`--turn-proxy-protocol-from`); empty falls back to the environment, then to none.
    pub turn_proxy_protocol_from: Vec<String>,
    /// Relay to loopback and private peers (`--turn-permit-private-peers`).
    pub turn_permit_private_peers: bool,
    /// Cluster media peers for TURN (`--turn-cluster-peers`), as written.
    pub turn_cluster_peers: Vec<String>,
    /// The TURN quotas and lifetime cap from flags and config keys; the environment fills the rest
    /// at startup.
    pub turn_limits: crate::turn_limits::TurnLimits,
    /// How long a retired TURN tag stays taken (`--turn-tag-retention`), as written.
    pub turn_tag_retention: Option<String>,
    /// Lawful-interception content delivery (ETSI TS 103 221-2 X3). `None` ⇒ this node is not
    /// provisioned for interception and `attach_x3` is refused.
    pub x3: Option<crate::x3::X3Config>,
    /// The per-call media pcap spool, as written; checked at startup ([`PcapSettings::spool`]).
    pub pcap: PcapSettings,
    /// Bounds a `play_media` fetch from an http(s) URL runs under.
    pub media_fetch: MediaFetchLimits,
    /// Bound on a WebSocket dial: connect, TLS and upgrade together.
    pub ws_connect_timeout: Duration,
    /// Only carried through for the log filter: the file may set it, but the process environment
    /// (`RUST_LOG` / the default-env filter) always wins, so it is applied before anything is logged.
    pub log_filter: Option<String>,
    /// Cluster node id (`load` / `node_info`); `None` here means "fall back to `HOSTNAME`" at build.
    pub node_id: Option<String>,
    /// Advertised maximum concurrent sessions for cluster load reporting (`0` = unlimited).
    pub max_sessions: u64,
    /// The data channel limits and liveness timeout as the CLI and file left them; the environment
    /// and the defaults are applied, and the values validated, at start
    /// ([`DataChannelOptions::resolve`](crate::data_channel_settings::DataChannelOptions::resolve)).
    pub data_channel: crate::data_channel_settings::DataChannelOptions,
}

impl RunConfig {
    /// Merge parsed CLI `args` (plus clap's `matches`, to tell an explicit flag from a defaulted
    /// one) with the optional config `file`, applying the precedence rule documented on the
    /// [`crate::config`] module: explicit CLI > file > default.
    pub fn resolve(args: EngineArgs, matches: &ArgMatches, file: FileConfig) -> Self {
        // A flag counts as "explicit" only when clap sourced it from the command line — a value left
        // at its clap default must not mask a file setting.
        let explicit = |id: &str| matches.value_source(id) == Some(ValueSource::CommandLine);

        // Resolved before the struct literal because it reads several fields of both inputs, which
        // the field-by-field moves below would otherwise have partially consumed.
        let x3 = resolve_x3(&args, &file);
        let data_channel =
            crate::data_channel_settings::DataChannelOptions::merge(&args.data_channel, &file);
        let turn_limits = crate::turn_limits::TurnLimits::merged(args.turn_limits, &file);
        let pcap = PcapSettings::merged(args.pcap.clone(), &file);

        Self {
            control: resolve_defaulted(
                args.control,
                explicit("control"),
                file.control,
                default_control(),
            ),
            ng: resolve_optional(args.ng, file.ng),
            relay_bind_ip: resolve_optional(args.relay_bind_ip, file.relay_bind_ip),
            advertise_ip: resolve_optional(args.advertise_ip, file.advertise_ip),
            interfaces: file.interface,
            default_interface: file.default_interface,
            port_min: resolve_optional(args.port_min, file.port_min),
            port_max: resolve_optional(args.port_max, file.port_max),
            relay_threads: resolve_optional(args.relay_threads, file.relay_threads),
            relay_batch_window_us: resolve_defaulted(
                args.relay_batch_window_us,
                explicit("relay_batch_window_us"),
                file.relay_batch_window_us,
                default_relay_batch_window_us(),
            ),
            media_dscp: resolve_defaulted(
                args.media_dscp,
                explicit("media_dscp"),
                file.media_dscp,
                Dscp::DEFAULT,
            ),
            metrics_addr: resolve_optional(args.metrics_addr, file.metrics_addr),
            max_control_rps: resolve_defaulted(
                args.max_control_rps,
                explicit("max_control_rps"),
                file.max_control_rps,
                server::DEFAULT_MAX_CONTROL_RPS,
            ),
            prompt_cache_bytes: resolve_defaulted(
                args.prompt_cache_bytes,
                explicit("prompt_cache_bytes"),
                file.prompt_cache_bytes,
                DEFAULT_PROMPT_CACHE_BYTES,
            ),
            // A mode the codec does not have is left unset rather than applied: the flag's own
            // range refuses it, and the file is held to the same range here.
            amr: crate::sdp::AmrPolicy {
                max_mode: resolve_optional(args.amr_max_mode, file.amr_max_mode)
                    .filter(|&mode| mode <= 7),
                mode_request: resolve_optional(args.amr_mode_request, file.amr_mode_request)
                    .filter(|&mode| mode <= 7),
            },
            amr_wb: crate::sdp::AmrPolicy {
                max_mode: resolve_optional(args.amr_wb_max_mode, file.amr_wb_max_mode)
                    .filter(|&mode| mode <= 8),
                mode_request: resolve_optional(args.amr_wb_mode_request, file.amr_wb_mode_request)
                    .filter(|&mode| mode <= 8),
            },
            control_secret_file: resolve_optional(
                args.control_secret_file,
                file.control_secret_file,
            ),
            media_timeout_secs: resolve_defaulted(
                args.media_timeout_secs,
                explicit("media_timeout_secs"),
                file.media_timeout_secs,
                DEFAULT_MEDIA_TIMEOUT_SECS,
            ),
            held_media_timeout_secs: resolve_defaulted(
                args.held_media_timeout_secs,
                explicit("held_media_timeout_secs"),
                file.held_media_timeout_secs,
                DEFAULT_HELD_MEDIA_TIMEOUT_SECS,
            ),
            setup_timeout_secs: resolve_defaulted(
                args.setup_timeout_secs,
                explicit("setup_timeout_secs"),
                file.setup_timeout_secs,
                DEFAULT_SETUP_TIMEOUT_SECS,
            ),
            forward_room_idle_secs: resolve_defaulted(
                args.forward_room_idle_secs,
                explicit("forward_room_idle_secs"),
                file.forward_room_idle_secs,
                DEFAULT_FORWARD_ROOM_IDLE_SECS,
            ),
            srtcp_ledger_retention_secs: resolve_defaulted(
                args.srtcp_ledger_retention_secs,
                explicit("srtcp_ledger_retention_secs"),
                file.srtcp_ledger_retention_secs,
                0,
            ),
            srtcp_ledger_max_entries: resolve_defaulted(
                args.srtcp_ledger_max_entries,
                explicit("srtcp_ledger_max_entries"),
                file.srtcp_ledger_max_entries,
                crate::srtcp_ledger::DEFAULT_MAX_ENTRIES,
            ),
            shutdown_grace_secs: resolve_defaulted(
                args.shutdown_grace_secs,
                explicit("shutdown_grace_secs"),
                file.shutdown_grace_secs,
                DEFAULT_SHUTDOWN_GRACE_SECS,
            ),
            // A repeated CLI flag has no "explicit" bit to test, so a non-empty list simply wins over
            // the file (the same precedence, expressed for a `Vec`).
            stun_servers: if args.stun_server.is_empty() {
                file.stun_server.unwrap_or_default()
            } else {
                args.stun_server
            },
            ice_full: resolve_defaulted(args.ice_full, explicit("ice_full"), file.ice_full, false),
            turn_client: resolve_list(args.turn_client, file.turn_client),
            turn_client_secret_file: resolve_optional(
                args.turn_client_secret_file,
                file.turn_client_secret_file,
            ),
            turn_client_ca_file: resolve_optional(
                args.turn_client_ca_file,
                file.turn_client_ca_file,
            ),
            turn_client_ttl: resolve_defaulted(
                args.turn_client_ttl,
                explicit("turn_client_ttl"),
                file.turn_client_ttl,
                crate::turn_client_settings::DEFAULT_TURN_CLIENT_TTL_SECS,
            ),
            ice_consent: resolve_defaulted(
                args.ice_consent,
                explicit("ice_consent"),
                file.ice_consent,
                false,
            ),
            consent_interval_secs: resolve_defaulted(
                args.consent_interval_secs,
                explicit("consent_interval_secs"),
                file.consent_interval_secs,
                DEFAULT_CONSENT_INTERVAL_SECS,
            ),
            consent_timeout_secs: resolve_defaulted(
                args.consent_timeout_secs,
                explicit("consent_timeout_secs"),
                file.consent_timeout_secs,
                DEFAULT_CONSENT_TIMEOUT_SECS,
            ),
            turn_realm: resolve_optional(args.turn_realm, file.turn_realm),
            turn_secret_file: resolve_optional(args.turn_secret_file, file.turn_secret_file),
            turn_udp: resolve_optional(args.turn_udp, file.turn_udp),
            turn_tcp: resolve_optional(args.turn_tcp, file.turn_tcp),
            turn_tls: resolve_optional(args.turn_tls, file.turn_tls),
            turn_tls_cert: resolve_optional(args.turn_tls_cert, file.turn_tls_cert),
            turn_tls_key: resolve_optional(args.turn_tls_key, file.turn_tls_key),
            turn_relay_ip: resolve_optional(args.turn_relay_ip, file.turn_relay_ip),
            turn_peers: resolve_optional(args.turn_peers, file.turn_peers),
            turn_proxy_protocol_from: resolve_list(
                args.turn_proxy_protocol_from,
                file.turn_proxy_protocol_from,
            ),
            turn_permit_private_peers: resolve_defaulted(
                args.turn_permit_private_peers,
                explicit("turn_permit_private_peers"),
                file.turn_permit_private_peers,
                false,
            ),
            turn_cluster_peers: resolve_list(args.turn_cluster_peers, file.turn_cluster_peers),
            turn_limits,
            turn_tag_retention: resolve_optional(
                args.turn_tag_retention,
                file.turn_tag_retention
                    .map(crate::turn_server::TurnTagRetention::into_text),
            ),
            // Interception is provisioned only when all three PEM paths are present. Anything less
            // is treated as "not configured" rather than half-configured: a partially-provisioned
            // node would accept a warrant it cannot deliver on.
            x3,
            pcap,
            ws_connect_timeout: Duration::from_millis(resolve_defaulted(
                args.ws_connect_timeout_ms,
                explicit("ws_connect_timeout_ms"),
                file.ws_connect_timeout_ms,
                DEFAULT_WS_CONNECT_TIMEOUT_MS,
            )),
            media_fetch: MediaFetchLimits {
                connect_timeout: Duration::from_millis(resolve_defaulted(
                    args.media_fetch_connect_timeout_ms,
                    explicit("media_fetch_connect_timeout_ms"),
                    file.media_fetch_connect_timeout_ms,
                    media_fetch::DEFAULT_CONNECT_TIMEOUT_MS,
                )),
                first_byte_timeout: Duration::from_millis(resolve_defaulted(
                    args.media_fetch_first_byte_timeout_ms,
                    explicit("media_fetch_first_byte_timeout_ms"),
                    file.media_fetch_first_byte_timeout_ms,
                    media_fetch::DEFAULT_FIRST_BYTE_TIMEOUT_MS,
                )),
                total_timeout: Duration::from_millis(resolve_defaulted(
                    args.media_fetch_timeout_ms,
                    explicit("media_fetch_timeout_ms"),
                    file.media_fetch_timeout_ms,
                    media_fetch::DEFAULT_TOTAL_TIMEOUT_MS,
                )),
                max_body_bytes: resolve_defaulted(
                    args.media_fetch_max_bytes,
                    explicit("media_fetch_max_bytes"),
                    file.media_fetch_max_bytes,
                    media_fetch::DEFAULT_MAX_BODY_BYTES,
                ),
                max_redirects: resolve_defaulted(
                    args.media_fetch_max_redirects,
                    explicit("media_fetch_max_redirects"),
                    file.media_fetch_max_redirects,
                    media_fetch::DEFAULT_MAX_REDIRECTS,
                ),
                // A repeated CLI flag has no "explicit" bit, so a non-empty list wins over the file.
                allow_hosts: Arc::new(if args.media_fetch_allow_host.is_empty() {
                    file.media_fetch_allow_host.unwrap_or_default()
                } else {
                    args.media_fetch_allow_host
                }),
            },
            log_filter: file.log_filter,
            node_id: resolve_optional(args.node_id, file.node_id),
            max_sessions: resolve_defaulted(
                args.max_sessions,
                explicit("max_sessions"),
                file.max_sessions,
                DEFAULT_MAX_SESSIONS,
            ),
            data_channel,
        }
    }

    /// Build the engine's [`InterfaceTable`] from the resolved config. When `[[interface]]` entries are
    /// present they define the named interfaces (and `advertise_ip` is ignored — a warning is logged
    /// if it was also set); otherwise a single `default` interface is synthesised from `relay_bind_ip`
    /// (loopback when unset) + `advertise_ip`. Both datapath binaries call this once at startup.
    ///
    /// # Errors
    /// Propagates [`InterfaceTable::from_entries`] validation failures (empty table, duplicate family
    /// on one name, unknown `default_interface`) as a human-readable startup error.
    pub fn interface_table(&self) -> Result<InterfaceTable, String> {
        if self.interfaces.is_empty() {
            let bind = self
                .relay_bind_ip
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
            return Ok(InterfaceTable::single(bind, self.advertise_ip));
        }
        if self.advertise_ip.is_some() {
            tracing::warn!(
                "--advertise-ip is ignored when [[interface]] entries are configured; \
                 set `advertised` on the interface instead"
            );
        }
        let entries = self
            .interfaces
            .iter()
            .map(|iface: &InterfaceConfig| {
                InterfaceEntry::new(iface.name.clone(), iface.address, iface.advertised)
            })
            .collect();
        InterfaceTable::from_entries(entries, self.default_interface.as_deref())
    }
}

/// Validate the optional media-port range: both `--port-min` and `--port-max` must be set together
/// and satisfy `min <= max`. Returns `Ok(None)` when neither is set (OS-ephemeral ports), `Ok(Some)`
/// for a valid range, and a human-readable `Err` for a half-set or inverted range (fatal at startup).
/// Pure and unit-tested; both datapath binaries call it once, up front.
pub fn resolve_port_range(
    port_min: Option<u16>,
    port_max: Option<u16>,
) -> Result<Option<(u16, u16)>, String> {
    match (port_min, port_max) {
        (None, None) => Ok(None),
        (Some(min), Some(max)) if min <= max => Ok(Some((min, max))),
        (Some(min), Some(max)) => Err(format!(
            "invalid media port range: --port-min ({min}) must be <= --port-max ({max})"
        )),
        (Some(_), None) => Err("--port-min set without --port-max".to_string()),
        (None, Some(_)) => Err("--port-max set without --port-min".to_string()),
    }
}

/// Build the always-available UDP-loopback datapath from the resolved config: a `--port-min`/
/// `--port-max` range (already validated by [`resolve_port_range`]) draws media ports from a bounded,
/// firewallable window (and enables same-port HA takeover); otherwise a `--relay-bind-ip` binds a
/// routable IP instead of loopback; neither set falls back to OS-ephemeral loopback ports (the
/// NIC-free default). This is the engine's default backend and the `siphon-rtp-xdp-daemon`'s
/// graceful fallback when the kernel fast path is unavailable.
/// The relay batching window's default, in the microseconds the flag and the file take.
pub(crate) fn default_relay_batch_window_us() -> u64 {
    u64::try_from(siphon_rtp_datapath::udp::DEFAULT_RELAY_BATCH_WINDOW.as_micros()).unwrap_or(0)
}

#[must_use]
pub fn build_udp_datapath(
    config: &RunConfig,
    port_range: Option<(u16, u16)>,
) -> UdpLoopbackDatapath {
    let bind_ip = config
        .relay_bind_ip
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let datapath = match port_range {
        Some((min, max)) => UdpLoopbackDatapath::with_port_range(bind_ip, min, max),
        None => match config.relay_bind_ip {
            Some(ip) => UdpLoopbackDatapath::with_bind_ip(ip),
            None => UdpLoopbackDatapath::new(),
        },
    };
    // The DSCP marking (RFC 2474) every media socket this backend binds carries — see
    // `RunConfig::media_dscp`. The microsecond clock is real time (RFC 3550 §6.4.1): the tick clock
    // moves once a second, far too coarse for interarrival jitter, DLSR or an SR's timestamps.
    let datapath = datapath
        .with_monotonic_micros()
        .with_dscp(config.media_dscp)
        .with_relay_batch_window(std::time::Duration::from_micros(
            config.relay_batch_window_us,
        ));
    // The relay's parallelism — see `RunConfig::relay_threads`. Set before any endpoint exists.
    match config.relay_threads {
        Some(threads) => datapath.with_relay_threads(threads),
        None => datapath,
    }
}

/// Built-in default log filter, used only when neither `RUST_LOG` nor the config `log_filter` sets one.
///
/// `info`, with the two rtc-dtls hello parsers capped at `error`. A DTLS-1.3-capable browser puts
/// TLS 1.3 extensions in its DTLS 1.2 ClientHello (`supported_versions` 43, `psk_key_exchange_modes`
/// 45, `key_share` 51; RFC 8446 §4.2), and rtc-dtls logs each one it does not model as a `warn!`
/// ("Unsupported Extension Type"). A server MUST ignore extensions it does not recognise
/// (RFC 5246 §7.4.1.4, RFC 6347 §4.2.1, RFC 8446 §4.1.2), so this is a normal handshake, not a fault;
/// without the cap every browser-to-browser call prints several WARN lines. The level of that line
/// is fixed inside the pinned upstream crate, so it is quieted here. Other rtc-dtls modules keep
/// their normal levels, and an operator's explicit filter is never touched.
pub const DEFAULT_LOG_FILTER: &str = "info,\
rtc_dtls::handshake::handshake_message_client_hello=error,\
rtc_dtls::handshake::handshake_message_server_hello=error";

/// Build the log filter for a configured `log_filter` (`None` = unset). An explicit directive is used
/// verbatim; an unset or unparsable one yields [`DEFAULT_LOG_FILTER`].
pub fn build_log_filter(configured: Option<&str>) -> EnvFilter {
    configured
        .and_then(|directive| EnvFilter::try_new(directive).ok())
        .unwrap_or_else(|| EnvFilter::new(DEFAULT_LOG_FILTER))
}

/// Install the global `tracing` subscriber, applying the log-filter precedence: the process
/// environment (`RUST_LOG` / the default-env filter) wins; the config file's `log_filter` is the
/// next fallback; then the built-in [`DEFAULT_LOG_FILTER`]. Call once per process, before anything
/// is logged.
pub fn init_tracing(config: &RunConfig) {
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| build_log_filter(config.log_filter.as_deref()));
    tracing_subscriber::fmt().with_env_filter(env_filter).init();
}

/// Built-in default for `--control` (kept in one place so the CLI default and the precedence
/// fallback can never drift). Parsing a compile-time-constant literal that is always valid.
fn default_control() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 8080))
}

/// Built-in default for `--max-sessions` (mirrors the clap `default_value_t`). `0` = unlimited: the
/// node advertises no session cap and its load score is driven by CPU alone until one is configured.
const DEFAULT_MAX_SESSIONS: u64 = 0;

/// Default cluster node id when neither `--node-id` nor the config file set one: the host's
/// `HOSTNAME` environment variable if present and non-empty, otherwise the literal `siphon-rtp`.
fn default_node_id() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "siphon-rtp".to_string())
}

/// Built-in default for `--prompt-cache-bytes` (mirrors the clap `default_value_t`): 64 MiB.
///
/// Sized so an ordinary prompt library — a few dozen announcements and a hold bed, each a handful of
/// seconds at 8 kHz — fits entirely, while a directory of long files still cannot grow the daemon
/// without bound.
const DEFAULT_PROMPT_CACHE_BYTES: u64 = 64 * 1024 * 1024;
/// Built-in default for `--media-timeout-secs` (mirrors the clap `default_value_t`).
const DEFAULT_MEDIA_TIMEOUT_SECS: u64 = 30;
/// Built-in default for `--held-media-timeout-secs` (mirrors the clap `default_value_t`): two hours.
///
/// A held call is not silent by accident — no party is expected to send at all — so this is not a
/// dead-path timer and must not be sized like one. It is a backstop against a call abandoned on hold
/// (a park slot nobody retrieves, a queue whose caller hung up without the proxy noticing), and two
/// hours is comfortably past any hold, park or queue wait a PBX has a legitimate reason to hold.
const DEFAULT_HELD_MEDIA_TIMEOUT_SECS: u64 = 7200;
/// Built-in default for `--setup-timeout-secs` (mirrors the clap `default_value_t`): five minutes.
///
/// A call that has never carried a packet is not a dead path — it is one whose media was anchored
/// before it was dialled, and whose far end may simply still be ringing. So this ceiling has to clear
/// any ring timeout a controller could reasonably run: RFC 3261 sets no limit on how long a call may
/// alert, the INVITE transaction's own bound (Timer B / Timer F, §17.1.1.1) is 32 s, and the longest
/// no-answer timers in the field sit around three minutes. Five is past all of them, while still
/// bounding how long an anchor whose controller never came back can hold its ports.
const DEFAULT_SETUP_TIMEOUT_SECS: u64 = 300;
/// Built-in default for `--forward-room-idle-secs` (mirrors the clap `default_value_t`): one hour.
///
/// A forwarding room is silent for as long as nobody talks, and a group call can be quiet for
/// minutes, but its members keep sending RTCP receiver reports (RFC 3550 §6.2), so a room that has
/// heard from none of them for an hour has no members left. It is a backstop against a room nobody
/// ended, not a dead-path timer.
const DEFAULT_FORWARD_ROOM_IDLE_SECS: u64 = 3600;
/// Built-in default for `--shutdown-grace-secs` (mirrors the clap `default_value_t`).
const DEFAULT_SHUTDOWN_GRACE_SECS: u64 = 25;
/// The default bound on a WebSocket dial, in the unit the flag takes.
const DEFAULT_WS_CONNECT_TIMEOUT_MS: u64 =
    crate::engine::DEFAULT_WS_CONNECT_TIMEOUT.as_millis() as u64;
/// How often the full-ICE driver polls its agents. Below the RFC 8445 §14.2 `Ta` of 50 ms, so pacing
/// is decided by the agent rather than by the tick granularity.
const ICE_DRIVER_INTERVAL_MS: u64 = 20;
/// Built-in default for `--consent-interval-secs` (RFC 7675 §5.1 recommends ~5 s, randomised).
const DEFAULT_CONSENT_INTERVAL_SECS: u64 = 5;
/// Built-in default for `--consent-timeout-secs` (RFC 7675 §5.1: consent expires after 30 s).
const DEFAULT_CONSENT_TIMEOUT_SECS: u64 = 30;

/// The first-media detector's own 20 ms-scale ticker (`Event::MediaStarted`), apart from the 1 Hz
/// sweep. A missed tick is skipped, not replayed.
fn spawn_media_started_watcher<D>(engine: Arc<Engine<D>>)
where
    D: Datapath + Clone + Send + Sync + 'static,
{
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_millis(
            crate::engine::MEDIA_STARTED_POLL_MS,
        ));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            engine.detect_media_started();
        }
    });
}

/// Run every post-datapath subsystem over the selected `datapath`: the cluster/engine, control
/// server, built-in TURN server, the single redirect dispatcher, the media-timeout + TURN sweeper,
/// the optional metrics/HEP/NG front-ends, and the graceful-shutdown drain. Generic over the
/// datapath backend `D`, so the UDP-loopback and XDP/AF_XDP paths run through identical wiring — the
/// datapath *selection* (which binary built which backend) is the only place the two differ.
/// Behaviour-preserving for the UDP path (the engine integration tests exercise it unchanged).
///
/// The media-timeout sweep advances the backend's logical clock via [`Datapath::advance_clock`] — a
/// no-op on real-time backends (the XDP fast path derives `now_ticks` from a monotonic kernel clock),
/// which keeps this runner generic without a shim trait that would hit the orphan rule.
pub async fn run_with_datapath<D>(
    datapath: D,
    config: RunConfig,
) -> Result<(), Box<dyn std::error::Error>>
where
    D: Datapath + Clone + Send + Sync + 'static,
{
    // Named-interface table (rtpengine-style): the advertised/bind-IP policy the engine applies at
    // SDP-rewrite time. Built once here so both datapath binaries inherit it; a malformed table is a
    // fatal startup error (never a silent fallback).
    let interfaces = config.interface_table()?;
    // Read before anything is bound, so a malformed collector fails the start instead of leaving
    // a node that runs without the telemetry it was configured to send.
    let hep = crate::hep_export::HepSettings::from_env()?;
    // Likewise TURN's realm, secret and peer mode: half of the pair, an unknown peer spelling, or
    // the private-peer flag beside own-media refuses the start (see `turn_server`).
    let credentials = turn_startup_settings(&config)?;

    // Cluster state for the `load` / `node_info` / `drain` control commands. The node id falls back to
    // the host's `HOSTNAME` (else `siphon-rtp`); the advertised media addresses are the interfaces'
    // advertised IPs (skipping a `0.0.0.0` wildcard, which is not a reachable address to hand a peer).
    let node_id = config.node_id.clone().unwrap_or_else(default_node_id);
    let media_addresses = interfaces.advertised_media_addresses();
    let cluster = Arc::new(cluster::ClusterState::new(
        node_id.clone(),
        config.max_sessions,
        media_addresses,
    ));
    tracing::info!(
        node_id = %node_id,
        max_sessions = config.max_sessions,
        "cluster node identity registered"
    );
    if config.media_fetch.allow_hosts.is_empty() {
        tracing::info!(
            target: "siphon_rtp::control",
            "play_media URL fetches are unrestricted — the engine will fetch any host it can route \
             to; set --media-fetch-allow-host (or an egress policy) if the control plane is not \
             fully trusted"
        );
    } else {
        tracing::info!(
            target: "siphon_rtp::control",
            hosts = ?config.media_fetch.allow_hosts,
            "play_media URL fetches restricted to these hosts"
        );
    }
    crate::sdp::set_amr_policy(false, config.amr);
    crate::sdp::set_amr_policy(true, config.amr_wb);
    // No randomness for the SRTCP ledger: refuse to start rather than run a ledger that cannot tell
    // its own checkpoint from a forged one (RFC 7714 section 8).
    let mut engine = Engine::try_new(datapath.clone())?
        // A zero or nonsensical data channel limit refuses the start.
        .with_data_channel_settings(config.data_channel.resolve()?)
        .with_cluster(cluster.clone())
        .with_interfaces(interfaces)
        .with_prompt_cache_bytes(usize::try_from(config.prompt_cache_bytes).unwrap_or(usize::MAX))
        .with_ws_connect_timeout(config.ws_connect_timeout)
        .with_media_fetch_limits(config.media_fetch.clone())
        .with_turn_tag_retention_secs(crate::turn_server::turn_tag_retention_for(&config)?);
    // 0, the default, never drops a key's SRTCP send-index counter (RFC 7714 §8).
    engine
        .conference()
        .srtcp_ledger()
        .set_retention_secs(config.srtcp_ledger_retention_secs);
    // A new key past the cap is refused and no entry is evicted to make room (RFC 7714 §8).
    engine
        .conference()
        .srtcp_ledger()
        .set_max_entries(config.srtcp_ledger_max_entries);
    tracing::info!(
        target: "siphon_rtp::media",
        retention_secs = config.srtcp_ledger_retention_secs,
        max_entries = config.srtcp_ledger_max_entries,
        "SRTCP send-index ledger (0 retention never drops a key; a new key past max_entries is refused)"
    );
    if let Some(x3) = config.x3.clone() {
        // Logged at startup so an operator can see, without placing a call, that this node will
        // accept a warrant — and, just as importantly, so its absence is visible on a node that
        // will refuse one. The identifiers are node identity, not interception data.
        tracing::info!(
            target: "siphon_rtp::li",
            network_function_id = %x3.network_function_id,
            interception_point_id = %x3.interception_point_id,
            buffer_packets = x3.buffer_packets,
            "lawful-interception content delivery (ETSI TS 103 221-2 X3) is provisioned"
        );
        engine = engine.with_x3(x3);
    }
    engine = apply_pcap_spool(engine, &config.pcap)?;
    if !config.stun_servers.is_empty() {
        tracing::info!(
            target: "siphon_rtp::control",
            servers = ?config.stun_servers,
            "ICE gathering will probe these STUN servers for a server-reflexive candidate"
        );
        engine = engine.with_stun_servers(config.stun_servers.clone());
    }
    if config.ice_full {
        tracing::info!(
            target: "siphon_rtp::media",
            "full RFC 8445 ICE enabled — ICE legs run checklists and connectivity checks; media waits for a selected pair"
        );
        engine = engine.with_full_ice();
    }
    if let Some(turn_client) = crate::turn_client_settings::resolve_turn_client(
        &config.turn_client,
        config.turn_client_secret_file.as_deref(),
        config.turn_client_ttl,
        config.ice_full,
        &node_id,
        config.turn_client_ca_file.as_deref(),
    )
    .await?
    {
        tracing::info!(
            target: "siphon_rtp::control",
            servers = ?turn_client.servers,
            ttl_secs = config.turn_client_ttl,
            "ICE gathering will allocate relayed candidates from these TURN servers (UDP, TCP or TLS), raced"
        );
        engine = engine.with_turn_client(turn_client);
    }
    if config.ice_consent {
        tracing::info!(
            target: "siphon_rtp::media",
            interval_secs = config.consent_interval_secs,
            timeout_secs = config.consent_timeout_secs,
            "RFC 7675 ICE consent freshness enabled — ICE legs are actively probed on their validated pair"
        );
        engine = engine.with_consent(crate::ice::driver::ConsentConfig {
            // One sweeper tick is one wall second, so seconds and ticks are the same unit here.
            interval_ticks: config.consent_interval_secs,
            timeout_ticks: config.consent_timeout_secs,
            ..Default::default()
        });
    }
    let engine = Arc::new(engine);

    // Best-effort host-CPU sampler feeding the `load` command's load score (~1 Hz, off-reactor).
    cluster::spawn_cpu_sampler(cluster, cluster::DEFAULT_CPU_SAMPLE_INTERVAL);

    let listener = TcpListener::bind(config.control).await?;
    tracing::info!(control = %config.control, "siphon-rtp-engine control server listening");

    // Optional control-plane shared secret: from a file, or from the environment. Neither ever
    // appears in argv. Refuses to start if both are given rather than silently preferring one.
    let control_secret = resolve_control_secret(config.control_secret_file.as_deref())?;
    if control_secret.is_some() {
        tracing::info!("control connections require authentication");
    }

    // The built-in TURN server (coturn replacement), if configured. It no longer drains the
    // datapath's Redirect stream itself — the unified dispatcher below feeds it its relay packets.
    let (turn, turn_relay) =
        spawn_turn(Arc::new(datapath.clone()), &config, credentials, &engine).await?;

    // The single redirect dispatcher: own `datapath.rx()` and route each redirected datagram by
    // EndpointId to the SRTP bridge or (when running) the TURN relay — the sole consumer of the
    // shared Redirect stream (docs/security-and-nat.md §11; the datapath's single-dispatcher rule).
    tokio::spawn(run_redirect_dispatcher_with_text(
        datapath.rx(),
        engine.bridge(),
        engine.media(),
        engine.text(),
        engine.udptl(),
        engine.ws(),
        engine.conference(),
        turn_relay,
    ));

    // Full-ICE driver: the RFC's `Ta` pacing is 50 ms and its initial RTO 500 ms, so the agents need
    // a sub-second clock of their own — the 1 Hz media sweep below is far too coarse. Idle (one
    // no-op poll per tick) without `--ice full`, which only answers pre-answer checks (RFC 8445 §7.3).
    {
        let ice_engine = engine.clone();
        tokio::spawn(async move {
            let started = tokio::time::Instant::now();
            let mut ticker =
                tokio::time::interval(std::time::Duration::from_millis(ICE_DRIVER_INTERVAL_MS));
            // Under load a missed tick must not produce a burst of catch-up polls; the agent's own
            // timers are elapsed-based, so skipping is correct and cheaper.
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                for call_id in ice_engine
                    .drive_ice_agents(started.elapsed().as_millis() as u64)
                    .await
                {
                    tracing::warn!(target: "siphon_rtp::media", %call_id, "call torn down: ICE failed");
                }
            }
        });
    }

    // First-media detection (`Event::MediaStarted`): one packetization interval, far finer than the
    // 1 Hz sweep below, because a controller holding a prompt until media flows waits on it. Visits
    // only the endpoints still awaiting their first packet, so it is idle on a settled box.
    spawn_media_started_watcher(engine.clone());

    // Media-timeout sweep: advance the logical clock ~1 tick/second, reap calls idle past the
    // timeout (docs/security-and-nat.md §4 layer 6), and reap expired TURN allocations on the same
    // clock (§11). `advance_clock` is the additive `Datapath` trait method — a no-op on a real-time
    // backend, which advances the deterministic loopback clock and leaves the kernel clock alone.
    let join_driver = engine.clone();
    tokio::spawn(async move { join_driver.drive_ended_joins().await });
    let sweeper = engine.clone();
    let turn_sweeper = turn.clone();
    let timeout_ticks = config.media_timeout_secs;
    let held_timeout_ticks = config.held_media_timeout_secs;
    let setup_timeout_ticks = config.setup_timeout_secs;
    let forward_room_idle_ticks = config.forward_room_idle_secs;
    tracing::info!(
        target: "siphon_rtp::media",
        media_timeout_secs = timeout_ticks,
        held_media_timeout_secs = held_timeout_ticks,
        setup_timeout_secs = setup_timeout_ticks,
        forward_room_idle_secs = forward_room_idle_ticks,
        "media-timeout sweeper enabled"
    );
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            ticker.tick().await;
            sweeper.datapath().advance_clock(1);
            // Propagate any kernel-learned peer source into the sibling leg's forward destination,
            // closing the in-kernel symmetric-RTP loop (docs/security-and-nat.md §4 layer 3); a no-op
            // on the loopback backend (which resolves the latch inline when forwarding).
            sweeper.refresh_latched_destinations().await;
            // The one keyframe request each sending video party gets when a locally answered call's
            // relay goes live, once its stream's SSRC is known from its SDP or the relay (RFC 4585 §6.3.1).
            sweeper.request_video_keyframes().await;
            // An answer_local call's far video is held back for its first IDR so the caller can be
            // handed the far party's out-of-band parameter sets (RFC 6184 §8.1); this returns it to
            // the kernel path once it has been.
            sweeper.sweep_video_injectors();
            // A joined bot whose stream ended without its report being heard: the daemon task above
            // restores the call on the report, this finds the ones it never got.
            sweeper.sweep_ended_joins().await;
            // RFC 7675 consent freshness on ICE legs: probe each validated pair and tear down a call
            // whose peer stopped answering. A no-op unless `--ice-consent` is set. Runs *before* the
            // idle reap so a call the peer just refreshed is not also evaluated as idle this tick.
            sweeper.drive_consent().await;
            sweeper.drive_association_liveness().await;
            // Retired TURN tags whose retention window has ended are forgotten (RFC 8656 §21).
            sweeper.prune_turn_tags();
            for call_id in sweeper
                .reap_idle(timeout_ticks, held_timeout_ticks, setup_timeout_ticks)
                .await
            {
                tracing::warn!(target: "siphon_rtp::media", %call_id, idle_secs = timeout_ticks, held_idle_secs = held_timeout_ticks, setup_idle_secs = setup_timeout_ticks, "media timeout — call reaped");
            }
            // Conference seats keep the two-ceiling rule: a seat is only in the room once its media is
            // negotiated, so it is never in setup. A seat still waiting for its answer is not in the
            // room at all, and is expired on its own below.
            let reaped = sweeper
                .reap_idle_conferences(timeout_ticks, held_timeout_ticks)
                .await;
            if reaped > 0 {
                tracing::warn!(
                    target: "siphon_rtp::media",
                    participants = reaped,
                    idle_secs = timeout_ticks,
                    "media timeout — conference participants reaped"
                );
            }
            // Forwarding-room seats are never reaped for silence (a push-to-talk listener sends
            // nothing for minutes); a seat quiet past the media timeout is reported to the client that
            // seated it, once, and the controller decides.
            let _ = sweeper.scan_inactive_forward_seats(timeout_ticks);
            // A forwarding room that has heard nothing from any seat for the long ceiling has no
            // members left (a live group's receivers send RTCP reports): free it, telling each seat's
            // client. The only reaping a forwarding room gets.
            let rooms = sweeper
                .reap_idle_forward_rooms(forward_room_idle_ticks)
                .await;
            if rooms > 0 {
                tracing::warn!(target: "siphon_rtp::media", rooms, idle_secs = forward_room_idle_ticks, "media timeout — silent forwarding rooms freed");
            }
            // A seat the room offered and nobody answered is in setup, so it takes the setup ceiling.
            let expired = sweeper
                .reap_pending_seats(setup_timeout_ticks, timeout_ticks)
                .await;
            if expired > 0 {
                tracing::warn!(target: "siphon_rtp::media", seats = expired, setup_idle_secs = setup_timeout_ticks, "setup timeout — unanswered conference offers expired");
            }
            let _ = sweeper.sweep_srtcp_ledger();
            sweeper.reap_failed_captures().await;
            sweeper.sweep_pcap_spool();
            if let Some(turn) = &turn_sweeper {
                turn.reap();
            }
        }
    });

    // Optional Prometheus metrics + health HTTP endpoint. Hand-rolled HTTP/1.1 (no hyper/axum) over
    // a dedicated TcpListener; `/metrics` renders the engine's control counters + live gauges.
    if let Some(metrics_addr) = config.metrics_addr {
        let metrics_listener = TcpListener::bind(metrics_addr).await?;
        tracing::info!(metrics = %metrics_addr, "metrics + health HTTP endpoint listening");
        let metrics = engine.metrics();
        let gauge_engine = engine.clone();
        let live = move || {
            let conference = gauge_engine.conference();
            let cluster = gauge_engine.cluster();
            let sessions = gauge_engine.session_count() as u64;
            let max_sessions = cluster.max_sessions();
            let cpu_permille = cluster.cpu_permille();
            metrics::LiveGauges {
                sessions,
                conference_rooms: conference.room_count() as u64,
                conference_participants: conference.participant_count() as u64,
                max_sessions,
                transcode_sessions: gauge_engine.transcode_session_count() as u64,
                load_permille: cluster::load_permille(sessions, max_sessions, cpu_permille),
                cpu_permille,
                draining: cluster.is_draining(),
                ws_tees: gauge_engine.ws_tee_count() as u64,
                ws_bridges: gauge_engine.ws_bridge_count() as u64,
                ws_tee_frames_sent: gauge_engine.ws_tee_frames_sent(),
                ws_tee_frames_dropped: gauge_engine.ws_tee_frames_dropped(),
                srtcp_ledger_entries: conference.srtcp_ledger().len() as u64,
                srtcp_lease_refused: conference.srtcp_ledger().lease_refused(),
                srtcp_ledger_install_refused: conference.srtcp_ledger().install_refused(),
                pcap: gauge_engine.pcap_gauges(),
                ice_moves: gauge_engine.datapath().ice_move_totals(),
            }
        };
        tokio::spawn(metrics::serve_metrics(metrics_listener, metrics, live));
    }

    // Optional HEP telemetry export of relayed RTCP to a VoIPmonitor / Homer collector, enabled by
    // SIPHON_RTP_HEP_COLLECTOR=<host:port> (+ optional SIPHON_RTP_HEP_AGENT_ID). The value was
    // checked above; reaching the collector happens off the startup path, because a collector that
    // is not up yet must not hold media back (see `hep_export`).
    if let Some(settings) = hep {
        let engine = engine.clone();
        tokio::spawn(async move {
            let (exporter, collector) = crate::hep_export::connect_when_reachable(
                &settings,
                crate::hep_export::resolve,
                crate::hep_export::RETRY_INTERVAL,
            )
            .await;
            tracing::info!(host = %settings.host, %collector, "HEP RTCP export enabled");
            // Share the one connected exporter with both the live RTCP loop and the end-of-call
            // RFC 4103 text-QoS export in `finish_call`.
            engine.set_hep_export(exporter, settings.capture_agent_id);
            engine.run_rtcp_export().await;
        });
    }

    // Optional rtpengine NG/bencode control front-end (UDP) — the drop-in for SIPhon/Kamailio/
    // OpenSIPS. NG is unauthenticated by design (trusted control network); the per-client call
    // quota still applies via one dedicated NG client id. DTMF events go out-of-band (a later step).
    if let Some(ng_addr) = config.ng {
        let ng_socket = UdpSocket::bind(ng_addr).await?;
        tracing::info!(ng = %ng_addr, "rtpengine NG control listening");
        let ng_engine = engine.clone();
        tokio::spawn(async move {
            const NG_CLIENT: ClientId = ClientId(u64::MAX);
            let handler = move |command| {
                let engine = ng_engine.clone();
                async move { engine.handle_ng(NG_CLIENT, command).await }
            };
            if let Err(error) = siphon_rtp_ngcompat::server::serve(ng_socket, handler).await {
                tracing::error!(%error, "NG control listener stopped");
            }
        });
    }

    // Graceful shutdown: a watch-backed flag tripped on the first SIGTERM/SIGINT. The accept loop
    // selects on it and stops admitting new control connections; the daemon then drains live calls
    // for a bounded grace period before returning from main so every Drop (sockets, actors) runs.
    let (shutdown_trigger, shutdown_flag) = shutdown::channel();
    tokio::spawn(async move {
        shutdown::wait_for_signal().await;
        tracing::info!("shutdown signal received; draining");
        shutdown_trigger.trigger();
    });

    // Run the control accept loop until shutdown is requested (or the listener errors).
    server::serve_with_options(
        engine.clone(),
        listener,
        control_secret,
        shutdown_flag,
        config.max_control_rps,
    )
    .await?;

    // Drained out of the accept loop: no new connections are admitted. Wait up to the grace period
    // for in-flight calls to finish before returning (and tearing everything down).
    drain_sessions(
        &engine,
        std::time::Duration::from_secs(config.shutdown_grace_secs),
    )
    .await;
    tracing::info!("siphon-rtp-engine shutting down");
    Ok(())
}

/// Poll the live session count down to zero, up to `grace`. Logs how many calls remained if the
/// grace period elapses first (they are then torn down abruptly on return). Deterministic-friendly:
/// a 0 session count returns immediately; a 0 grace skips the wait entirely.
async fn drain_sessions<D>(engine: &Engine<D>, grace: std::time::Duration)
where
    D: Datapath + Clone + Send + 'static,
{
    if engine.session_count() == 0 || grace.is_zero() {
        return;
    }
    tracing::info!(
        sessions = engine.session_count(),
        grace_secs = grace.as_secs(),
        "draining live sessions before exit"
    );
    let deadline = tokio::time::Instant::now() + grace;
    let mut poll = tokio::time::interval(std::time::Duration::from_millis(200));
    loop {
        poll.tick().await;
        let remaining = engine.session_count();
        if remaining == 0 {
            tracing::info!("all sessions drained");
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            tracing::warn!(
                remaining,
                "grace period elapsed; exiting with sessions still live"
            );
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{resolve_port_range, resolve_x3, EngineArgs, RunConfig};
    use crate::config::{FileConfig, InterfaceConfig};
    use crate::control_secret::{
        resolve_control_secret, CONTROL_SECRET_ENV, CONTROL_SECRET_FILE_ENV,
    };
    use crate::media_fetch::MediaFetchLimits;
    use siphon_rtp_datapath::{AddressFamily, Dscp};
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;

    /// The control-secret tests mutate process-wide environment variables, so they run under one
    /// mutex and always restore what they found. Nothing else in this binary reads these two
    /// variables outside `resolve_control_secret`.
    static SECRET_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Clear both control-secret environment variables for the duration of a test, then restore.
    fn with_clean_secret_env<T>(body: impl FnOnce() -> T) -> T {
        let _guard = SECRET_ENV_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let saved_secret = std::env::var(CONTROL_SECRET_ENV).ok();
        let saved_file = std::env::var(CONTROL_SECRET_FILE_ENV).ok();
        std::env::remove_var(CONTROL_SECRET_ENV);
        std::env::remove_var(CONTROL_SECRET_FILE_ENV);
        let outcome = body();
        match saved_secret {
            Some(value) => std::env::set_var(CONTROL_SECRET_ENV, value),
            None => std::env::remove_var(CONTROL_SECRET_ENV),
        }
        match saved_file {
            Some(value) => std::env::set_var(CONTROL_SECRET_FILE_ENV, value),
            None => std::env::remove_var(CONTROL_SECRET_FILE_ENV),
        }
        outcome
    }

    #[test]
    fn a_control_secret_file_is_read_and_its_trailing_newline_trimmed() {
        // Every tool that writes a secret to a file adds a trailing newline, and a secret compared
        // byte-for-byte against the controller's would never match with one attached.
        with_clean_secret_env(|| {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("control.secret");
            std::fs::write(&path, "s3cret\n").expect("write");
            assert_eq!(
                resolve_control_secret(Some(&path)).expect("resolve"),
                Some("s3cret".to_string())
            );
        });
    }

    #[test]
    fn the_secret_file_can_come_from_the_environment_too() {
        // The compose case: the path is known to the image, the file is written into a volume at
        // first start, and nothing has to reach argv.
        with_clean_secret_env(|| {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("control.secret");
            std::fs::write(&path, "  from-env-path  ").expect("write");
            std::env::set_var(CONTROL_SECRET_FILE_ENV, &path);
            assert_eq!(
                resolve_control_secret(None).expect("resolve"),
                Some("from-env-path".to_string())
            );
        });
    }

    #[test]
    fn the_flag_wins_over_the_secret_file_environment_variable() {
        with_clean_secret_env(|| {
            let dir = tempfile::tempdir().expect("tempdir");
            let from_flag = dir.path().join("flag.secret");
            let from_env = dir.path().join("env.secret");
            std::fs::write(&from_flag, "flag").expect("write");
            std::fs::write(&from_env, "env").expect("write");
            std::env::set_var(CONTROL_SECRET_FILE_ENV, &from_env);
            assert_eq!(
                resolve_control_secret(Some(&from_flag)).expect("resolve"),
                Some("flag".to_string()),
                "an explicit path beats the environment's, as every other option resolves"
            );
        });
    }

    #[test]
    fn the_direct_environment_secret_still_works_on_its_own() {
        with_clean_secret_env(|| {
            std::env::set_var(CONTROL_SECRET_ENV, "from-env");
            assert_eq!(
                resolve_control_secret(None).expect("resolve"),
                Some("from-env".to_string())
            );
        });
    }

    #[test]
    fn no_secret_anywhere_leaves_the_control_plane_unauthenticated() {
        with_clean_secret_env(|| {
            assert_eq!(resolve_control_secret(None).expect("resolve"), None);
        });
    }

    #[test]
    fn a_file_and_the_environment_secret_together_refuse_to_start() {
        // The two would be different secrets in every case worth worrying about — a stale variable in
        // a unit file beside a freshly provisioned volume. Quietly picking one means the controller
        // authenticates against a secret the operator did not think was in use.
        with_clean_secret_env(|| {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("control.secret");
            std::fs::write(&path, "from-file").expect("write");
            std::env::set_var(CONTROL_SECRET_ENV, "from-env");
            let error = resolve_control_secret(Some(&path)).expect_err("must refuse");
            let text = error.to_string();
            assert!(text.contains("pick one"), "{text}");
            assert!(text.contains(CONTROL_SECRET_ENV), "{text}");
        });
    }

    #[test]
    fn an_empty_secret_file_refuses_to_start_rather_than_disabling_authentication() {
        // Reading an empty file as "no secret" would silently turn authentication *off* on a node
        // provisioned to require it — the failure this option exists to prevent.
        with_clean_secret_env(|| {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("control.secret");
            std::fs::write(&path, "   \n\t ").expect("write");
            let error = resolve_control_secret(Some(&path)).expect_err("must refuse");
            assert!(error.to_string().contains("is empty"), "{error}");
        });
    }

    #[test]
    fn a_missing_secret_file_is_a_startup_error_naming_the_path() {
        with_clean_secret_env(|| {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("not-there.secret");
            let error = resolve_control_secret(Some(&path)).expect_err("must refuse");
            let text = error.to_string();
            assert!(text.contains("cannot read control-secret file"), "{text}");
            assert!(text.contains("not-there.secret"), "{text}");
        });
    }

    /// `EngineArgs` is a flattenable `clap::Args`, not a top-level `Parser`, so a test parses it the
    /// same way the real binaries do — through a wrapper that flattens it.
    #[derive(clap::Parser)]
    struct TestCommandLine {
        #[command(flatten)]
        engine: EngineArgs,
    }

    /// `EngineArgs` with every flag unset, so an X3 resolution test drives the file side alone.
    fn bare_args() -> EngineArgs {
        <TestCommandLine as clap::Parser>::parse_from(["siphon-rtp"]).engine
    }

    #[test]
    fn the_amr_mode_options_resolve_from_flags_and_file_within_each_codecs_modes() {
        use crate::sdp::AmrPolicy;
        // Nothing set: the defaults, which leave every stream at the highest mode of its set.
        let unset = resolve_from(&["siphon-rtp"], FileConfig::default());
        assert_eq!(
            (unset.amr, unset.amr_wb),
            (AmrPolicy::default(), AmrPolicy::default())
        );
        // The file sets them, a flag overrides the file, and each codec keeps its own.
        let file = || FileConfig {
            amr_max_mode: Some(4),
            amr_wb_max_mode: Some(2),
            amr_wb_mode_request: Some(1),
            ..FileConfig::default()
        };
        let config = resolve_from(&["siphon-rtp", "--amr-wb-max-mode", "8"], file());
        assert_eq!(config.amr.max_mode, Some(4));
        assert_eq!(config.amr.mode_request, None);
        assert_eq!(config.amr_wb.max_mode, Some(8));
        assert_eq!(config.amr_wb.mode_request, Some(1));
        // AMR has no mode 8: the flag refuses it, and a file that names it is not applied.
        let parsed = <TestCommandLine as clap::Parser>::try_parse_from([
            "siphon-rtp",
            "--amr-max-mode",
            "8",
        ]);
        assert!(parsed.is_err());
        let out_of_range = FileConfig {
            amr_max_mode: Some(8),
            amr_wb_mode_request: Some(9),
            ..FileConfig::default()
        };
        let config = resolve_from(&["siphon-rtp"], out_of_range);
        assert_eq!(
            (config.amr.max_mode, config.amr_wb.mode_request),
            (None, None)
        );
    }

    #[test]
    fn the_websocket_connect_timeout_resolves_from_flag_file_and_default() {
        use std::time::Duration;
        let unset = resolve_from(&["siphon-rtp"], FileConfig::default());
        assert_eq!(unset.ws_connect_timeout, Duration::from_secs(3));
        let file = || FileConfig {
            ws_connect_timeout_ms: Some(1_500),
            ..FileConfig::default()
        };
        assert_eq!(
            resolve_from(&["siphon-rtp"], file()).ws_connect_timeout,
            Duration::from_millis(1_500)
        );
        let flag = resolve_from(&["siphon-rtp", "--ws-connect-timeout-ms", "800"], file());
        assert_eq!(flag.ws_connect_timeout, Duration::from_millis(800));
    }

    #[test]
    fn turn_client_defaults_to_off_with_a_day_of_credential_lifetime() {
        let config = resolve_from(&["siphon-rtp"], FileConfig::default());
        assert!(config.turn_client.is_empty());
        assert_eq!(config.turn_client_secret_file, None);
        assert_eq!(config.turn_client_ca_file, None);
        assert_eq!(config.turn_client_ttl, 86_400);
    }

    #[test]
    fn turn_client_options_come_from_the_file_and_the_command_line_wins() {
        let file = || FileConfig {
            turn_client: Some(vec!["turn:192.0.2.1:3478".to_string()]),
            turn_client_secret_file: Some(PathBuf::from("/run/secrets/from-file")),
            turn_client_ttl: Some(600),
            turn_client_ca_file: Some(PathBuf::from("/etc/from-file-ca.pem")),
            ..FileConfig::default()
        };
        let from_file = resolve_from(&["siphon-rtp"], file());
        assert_eq!(from_file.turn_client, vec!["turn:192.0.2.1:3478"]);
        assert_eq!(
            from_file.turn_client_secret_file,
            Some(PathBuf::from("/run/secrets/from-file"))
        );
        assert_eq!(from_file.turn_client_ttl, 600);
        assert_eq!(
            from_file.turn_client_ca_file,
            Some(PathBuf::from("/etc/from-file-ca.pem"))
        );

        let from_flags = resolve_from(
            &[
                "siphon-rtp",
                "--turn-client",
                "turn:192.0.2.2:3478",
                "--turn-client",
                "turn:192.0.2.3:3478",
                "--turn-client-secret-file",
                "/run/secrets/from-flag",
                "--turn-client-ttl",
                "900",
                "--turn-client-ca-file",
                "/etc/from-flag-ca.pem",
            ],
            file(),
        );
        assert_eq!(
            from_flags.turn_client,
            vec!["turn:192.0.2.2:3478", "turn:192.0.2.3:3478"]
        );
        assert_eq!(
            from_flags.turn_client_secret_file,
            Some(PathBuf::from("/run/secrets/from-flag"))
        );
        assert_eq!(from_flags.turn_client_ttl, 900);
        assert_eq!(
            from_flags.turn_client_ca_file,
            Some(PathBuf::from("/etc/from-flag-ca.pem"))
        );
    }

    #[test]
    fn private_turn_peers_are_refused_unless_the_flag_is_set() {
        let none = resolve_from(&["siphon-rtp"], FileConfig::default());
        assert!(!none.turn_permit_private_peers);
        let from_file = resolve_from(
            &["siphon-rtp"],
            FileConfig {
                turn_permit_private_peers: Some(true),
                ..FileConfig::default()
            },
        );
        assert!(from_file.turn_permit_private_peers);
        let from_flag = resolve_from(
            &["siphon-rtp", "--turn-permit-private-peers"],
            FileConfig::default(),
        );
        assert!(from_flag.turn_permit_private_peers);
    }

    #[test]
    fn the_turn_tag_retention_comes_from_the_flag_then_the_file_and_a_bad_one_refuses_the_start() {
        use crate::turn_server::{turn_startup_settings, TurnTagRetention};
        let none = resolve_from(&["siphon-rtp"], FileConfig::default());
        assert_eq!(none.turn_tag_retention, None);
        let from_file = resolve_from(
            &["siphon-rtp"],
            FileConfig {
                turn_tag_retention: Some(TurnTagRetention::Seconds(7200)),
                ..FileConfig::default()
            },
        );
        assert_eq!(from_file.turn_tag_retention.as_deref(), Some("7200"));
        let from_flag = resolve_from(
            &["siphon-rtp", "--turn-tag-retention", "36h"],
            FileConfig {
                turn_tag_retention: Some(TurnTagRetention::Seconds(7200)),
                ..FileConfig::default()
            },
        );
        assert_eq!(from_flag.turn_tag_retention.as_deref(), Some("36h"));
        assert!(turn_startup_settings(&from_flag).is_ok());
        for bad in ["0", "", "soon"] {
            let refused = resolve_from(
                &["siphon-rtp", "--turn-tag-retention", bad],
                FileConfig::default(),
            );
            assert!(turn_startup_settings(&refused).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn spawn_turn_feeds_the_turn_counters_into_the_engine_metrics() {
        use crate::turn_server::{spawn_turn, TurnCredentials};
        use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
        use siphon_rtp_stun::{self as stun, turn};

        let datapath = UdpLoopbackDatapath::new();
        let engine = crate::Engine::new(datapath.clone());
        let config = resolve_from(&["siphon-rtp"], FileConfig::default());

        // Without credentials TURN stays off and nothing is attached.
        let (off, _) = spawn_turn(
            std::sync::Arc::new(datapath.clone()),
            &config,
            None,
            &engine,
        )
        .await
        .expect("spawn");
        assert!(off.is_none());

        let credentials = TurnCredentials {
            realm: "turn.example.com".into(),
            secret: b"secret".to_vec(),
        };
        let (turn_server, _) = spawn_turn(
            std::sync::Arc::new(datapath),
            &config,
            Some(credentials),
            &engine,
        )
        .await
        .expect("spawn");
        let turn_server = turn_server.expect("enabled");
        let listener = tokio::net::UdpSocket::bind(("127.0.0.1", 0))
            .await
            .expect("bind listener");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            let _ = turn_server.serve_udp(listener).await;
        });

        // An Allocate without credentials is answered 401, which the server counts as refused.
        let client = tokio::net::UdpSocket::bind(("127.0.0.1", 0))
            .await
            .expect("bind client");
        let request = stun::MessageBuilder::new(
            turn::message_type(turn::METHOD_ALLOCATE, turn::CLASS_REQUEST),
            &[7u8; 12],
        )
        .attribute(
            turn::ATTR_REQUESTED_TRANSPORT,
            &turn::requested_transport_value(turn::TRANSPORT_UDP),
        )
        .finish(None, true);
        client.send_to(&request, address).await.expect("send");
        let mut buffer = [0u8; 2048];
        let (length, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buffer),
        )
        .await
        .expect("response in time")
        .expect("recv");
        let response = stun::parse(&buffer[..length]).expect("parse");
        assert_eq!(turn::error_code(&response), Some(turn::ERROR_UNAUTHORIZED));

        let body = engine.metrics().render(Default::default(), 0);
        assert!(
            body.contains("siphon_rtp_turn_refused_total{reason=\"unauthorized\"} 1\n"),
            "{body}"
        );
    }

    #[test]
    fn the_turn_realm_and_secret_file_resolve_flag_over_config_file() {
        let file = FileConfig {
            turn_realm: Some("from-file".into()),
            turn_secret_file: Some(PathBuf::from("/run/secrets/file")),
            ..FileConfig::default()
        };
        let from_file = resolve_from(&["siphon-rtp"], file.clone());
        assert_eq!(from_file.turn_realm.as_deref(), Some("from-file"));
        assert_eq!(
            from_file.turn_secret_file,
            Some(PathBuf::from("/run/secrets/file"))
        );
        let from_flag = resolve_from(
            &[
                "siphon-rtp",
                "--turn-realm",
                "from-flag",
                "--turn-secret-file",
                "/run/secrets/flag",
            ],
            file,
        );
        assert_eq!(from_flag.turn_realm.as_deref(), Some("from-flag"));
        assert_eq!(
            from_flag.turn_secret_file,
            Some(PathBuf::from("/run/secrets/flag"))
        );
    }

    #[test]
    fn the_turn_limits_resolve_flag_over_config_key_and_reach_the_turn_config() {
        let file = FileConfig {
            turn_max_allocations: Some(50),
            turn_max_allocations_per_client: Some(4),
            turn_max_lifetime: Some(1800),
            ..FileConfig::default()
        };
        let settings = resolve_from(
            &[
                "siphon-rtp",
                "--turn-max-allocations",
                "9",
                "--turn-max-bytes-per-allocation",
                "65536",
                "--turn-max-allocations-per-credential",
                "2",
            ],
            file,
        );
        let config = crate::turn_server::turn_config(
            "realm".into(),
            b"secret".to_vec(),
            &settings,
            std::sync::Arc::new(crate::media_endpoints::MediaEndpointRegistry::new()),
        )
        .expect("config");
        assert_eq!(config.max_allocations, Some(9), "flag over key");
        assert_eq!(config.max_allocations_per_client, Some(4), "key alone");
        assert_eq!(config.max_lifetime, 1800, "key alone");
        assert_eq!(config.max_bytes_per_allocation, Some(65_536));
        assert_eq!(config.max_allocations_per_user, 2);
    }

    #[test]
    fn a_nonsensical_turn_limit_refuses_the_start_when_turn_is_on() {
        for (argument, value) in [
            ("--turn-max-allocations", "0"),
            ("--turn-max-allocations-per-client", "0"),
            ("--turn-max-lifetime", "599"),
            ("--turn-max-bytes-per-allocation", "0"),
        ] {
            let settings = RunConfig {
                turn_realm: Some("realm".into()),
                ..resolve_from(&["siphon-rtp", argument, value], FileConfig::default())
            };
            let error = crate::turn_server::turn_limits_for(&settings).expect_err(argument);
            assert!(matches!(
                error,
                crate::turn_server::TurnServerSettingsError::Limits(_)
            ));
        }
    }

    #[test]
    fn the_built_in_turn_server_denies_private_peers_by_default_and_permits_them_with_the_flag() {
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let private = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7));
        let unique_local = IpAddr::V6("fd00::7".parse().expect("ula"));
        let link_local = IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1));
        let multicast = IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1));
        let registry = || std::sync::Arc::new(crate::media_endpoints::MediaEndpointRegistry::new());
        let secure = crate::turn_server::turn_config(
            "realm".into(),
            b"secret".to_vec(),
            &resolve_from(
                &["siphon-rtp", "--turn-peers", "denylist"],
                FileConfig::default(),
            ),
            registry(),
        )
        .expect("denylist config");
        for peer in [loopback, private, unique_local] {
            assert!(
                !secure.denied_peers.permits(peer),
                "{peer} denied by default"
            );
        }
        let lab = crate::turn_server::turn_config(
            "realm".into(),
            b"secret".to_vec(),
            &resolve_from(
                &[
                    "siphon-rtp",
                    "--turn-peers",
                    "denylist",
                    "--turn-permit-private-peers",
                ],
                FileConfig::default(),
            ),
            registry(),
        )
        .expect("denylist lab config");
        assert!(
            secure.own_media_endpoints.is_some(),
            "the daemon hands TURN the engine's live media endpoints"
        );
        for peer in [loopback, private, unique_local] {
            assert!(
                lab.denied_peers.permits(peer),
                "{peer} permitted with the flag"
            );
        }
        for peer in [link_local, multicast] {
            assert!(!lab.denied_peers.permits(peer), "{peer} stays denied");
        }
    }

    #[test]
    fn the_built_in_turn_server_relays_only_to_own_media_unless_the_denylist_is_chosen() {
        use siphon_rtp_turn::PeerMode;
        let registry = || std::sync::Arc::new(crate::media_endpoints::MediaEndpointRegistry::new());
        let build = |arguments: &[&str], file: FileConfig| {
            crate::turn_server::turn_config(
                "realm".into(),
                b"secret".to_vec(),
                &resolve_from(arguments, file),
                registry(),
            )
        };
        let default = build(&["siphon-rtp"], FileConfig::default()).expect("default");
        assert_eq!(default.peer_mode, PeerMode::OwnMedia);
        let from_file = build(
            &["siphon-rtp"],
            FileConfig {
                turn_peers: Some(crate::turn_server::TurnPeers::Denylist),
                ..FileConfig::default()
            },
        )
        .expect("file");
        assert_eq!(from_file.peer_mode, PeerMode::Denylist);
        let flag_beats_file = build(
            &["siphon-rtp", "--turn-peers", "own-media"],
            FileConfig {
                turn_peers: Some(crate::turn_server::TurnPeers::Denylist),
                ..FileConfig::default()
            },
        )
        .expect("flag");
        assert_eq!(flag_beats_file.peer_mode, PeerMode::OwnMedia);
        assert!(default.own_media_endpoints.is_some());
    }

    #[test]
    fn the_private_peer_flag_beside_own_media_is_refused_not_ignored() {
        let Err(error) = crate::turn_server::turn_config(
            "realm".into(),
            b"secret".to_vec(),
            &resolve_from(
                &["siphon-rtp", "--turn-permit-private-peers"],
                FileConfig::default(),
            ),
            std::sync::Arc::new(crate::media_endpoints::MediaEndpointRegistry::new()),
        ) else {
            panic!("own-media is the default, so the flag has nothing to widen");
        };
        assert_eq!(
            error,
            crate::turn_server::TurnServerSettingsError::PermitPrivatePeersWithOwnMedia
        );
    }

    #[test]
    fn cluster_peers_come_from_the_flag_or_the_file_and_reach_the_turn_config() {
        let registry = || -> std::sync::Arc<dyn siphon_rtp_turn::OwnMediaEndpoints> {
            std::sync::Arc::new(crate::media_endpoints::MediaEndpointRegistry::new())
        };
        let build = |arguments: &[&str], file: FileConfig| {
            crate::turn_server::turn_config(
                "realm".into(),
                b"secret".to_vec(),
                &resolve_from(arguments, file),
                registry(),
            )
        };
        let from_flag = build(
            &[
                "siphon-rtp",
                "--turn-cluster-peers",
                "198.51.100.20:30000-30010,[2001:db8::21]:30000-30010",
            ],
            FileConfig {
                turn_cluster_peers: Some(vec!["203.0.113.5:40000-40010".to_string()]),
                ..FileConfig::default()
            },
        )
        .expect("flag");
        assert_eq!(
            from_flag.cluster_peers.len(),
            2,
            "the flag wins over the file"
        );
        let from_file = build(
            &["siphon-rtp"],
            FileConfig {
                turn_cluster_peers: Some(vec!["203.0.113.5:40000-40010".to_string()]),
                ..FileConfig::default()
            },
        )
        .expect("file");
        assert_eq!(from_file.cluster_peers.len(), 1);
        assert!(from_file.relay_peer_permitted("203.0.113.5:40005".parse().expect("endpoint")));
        assert!(!from_file.relay_peer_permitted("203.0.113.5:40011".parse().expect("endpoint")));
        // An entry with no range and no --port-min/--port-max is a refused start.
        assert!(build(
            &["siphon-rtp", "--turn-cluster-peers", "198.51.100.20"],
            FileConfig::default()
        )
        .is_err());
        let media_range = build(
            &[
                "siphon-rtp",
                "--turn-cluster-peers",
                "198.51.100.20",
                "--port-min",
                "30000",
                "--port-max",
                "30100",
            ],
            FileConfig::default(),
        )
        .expect("media range");
        assert!(media_range.relay_peer_permitted("198.51.100.20:30100".parse().expect("endpoint")));
        // Beside the denylist the list is refused, not ignored.
        assert!(build(
            &[
                "siphon-rtp",
                "--turn-peers",
                "denylist",
                "--turn-cluster-peers",
                "198.51.100.20:30000-30010",
            ],
            FileConfig::default()
        )
        .is_err());
    }

    /// Resolve a `RunConfig` from a command line + a config file, the way the binaries do.
    fn resolve_from(argv: &[&str], file: FileConfig) -> RunConfig {
        let matches = <TestCommandLine as clap::CommandFactory>::command()
            .get_matches_from(argv.iter().copied());
        let args = <TestCommandLine as clap::FromArgMatches>::from_arg_matches(&matches)
            .expect("args parse")
            .engine;
        RunConfig::resolve(args, &matches, file)
    }

    #[test]
    fn media_is_marked_expedited_forwarding_when_nothing_configures_it() {
        // The whole point of the default: an operator who configures nothing still gets voice
        // marked EF (RFC 3246 / RFC 4594 §4.1 Telephony) rather than best effort.
        let config = resolve_from(&["siphon-rtp"], FileConfig::default());
        assert_eq!(config.media_dscp, Dscp::EF);
        assert_eq!(config.media_dscp.to_tos_byte(), 184);
    }

    #[test]
    fn the_media_dscp_flag_accepts_a_name_or_a_raw_code_point() {
        for (flag, expected) in [("EF", 46), ("cs3", 24), ("AF41", 34), ("BE", 0), ("46", 46)] {
            let config = resolve_from(&["siphon-rtp", "--media-dscp", flag], FileConfig::default());
            assert_eq!(config.media_dscp.value(), expected, "--media-dscp {flag}");
        }
    }

    #[test]
    fn an_out_of_range_media_dscp_is_rejected_at_the_command_line() {
        // 64 does not fit the 6-bit DiffServ field; a typo must be a loud startup failure, never a
        // silently truncated marking.
        let parsed = <TestCommandLine as clap::CommandFactory>::command().try_get_matches_from([
            "siphon-rtp",
            "--media-dscp",
            "64",
        ]);
        assert!(parsed.is_err(), "64 is out of range for a 6-bit DSCP");
    }

    #[test]
    fn the_relay_threads_come_from_the_file_and_the_flag_overrides_it() {
        assert_eq!(
            resolve_from(&["siphon-rtp"], FileConfig::default()).relay_threads,
            None,
            "unset: one per CPU"
        );
        let file = FileConfig {
            relay_threads: std::num::NonZeroUsize::new(3),
            ..FileConfig::default()
        };
        assert_eq!(
            resolve_from(&["siphon-rtp"], file.clone()).relay_threads,
            std::num::NonZeroUsize::new(3)
        );
        assert_eq!(
            resolve_from(&["siphon-rtp", "--relay-threads", "5"], file).relay_threads,
            std::num::NonZeroUsize::new(5)
        );
    }

    #[test]
    fn the_relay_batch_window_comes_from_the_file_and_the_flag_overrides_it() {
        assert_eq!(
            resolve_from(&["siphon-rtp"], FileConfig::default()).relay_batch_window_us,
            crate::daemon::default_relay_batch_window_us()
        );
        let file = FileConfig {
            relay_batch_window_us: Some(250),
            ..FileConfig::default()
        };
        assert_eq!(
            resolve_from(&["siphon-rtp"], file.clone()).relay_batch_window_us,
            250
        );
        assert_eq!(
            resolve_from(&["siphon-rtp", "--relay-batch-window-us", "0"], file)
                .relay_batch_window_us,
            0
        );
    }

    /// Each data channel limit and the liveness timeout is settable from the YAML file and from the
    /// CLI, with the flag winning, and what resolves is what the engine is built with.
    #[test]
    fn every_data_channel_limit_comes_from_the_yaml_file_and_the_flag_overrides_it() {
        let file = FileConfig::parse_yaml(concat!(
            "data_channel_max_message_size: 4096\n",
            "data_channel_max_messages_per_second: 50\n",
            "data_channel_burst: 7\n",
            "data_channel_liveness_timeout_secs: 12\n",
        ))
        .expect("yaml");
        let from_file = resolve_from(&["siphon-rtp"], file.clone())
            .data_channel
            .resolve()
            .expect("valid");
        assert_eq!(from_file.limits.max_message_size, 4096);
        assert_eq!(from_file.limits.max_messages_per_second, 50);
        assert_eq!(from_file.limits.burst, 7);
        assert_eq!(from_file.liveness_timeout_secs, 12);

        let from_flags = resolve_from(
            &[
                "siphon-rtp",
                "--data-channel-max-message-size",
                "8192",
                "--data-channel-max-messages-per-second",
                "60",
                "--data-channel-burst",
                "9",
                "--data-channel-liveness-timeout-secs",
                "45",
            ],
            file,
        )
        .data_channel
        .resolve()
        .expect("valid");
        assert_eq!(from_flags.limits.max_message_size, 8192);
        assert_eq!(from_flags.limits.max_messages_per_second, 60);
        assert_eq!(from_flags.limits.burst, 9);
        assert_eq!(from_flags.liveness_timeout_secs, 45);
    }

    /// With nothing set anywhere the settings are the defaults (and the environment, which a
    /// developer's shell may set, is not consulted by this assertion's inputs: it is the absence).
    #[test]
    fn the_data_channel_options_are_unset_when_nothing_sets_them() {
        assert_eq!(
            resolve_from(&["siphon-rtp"], FileConfig::default()).data_channel,
            crate::data_channel_settings::DataChannelOptions::default()
        );
    }

    /// A zero or nonsensical value from the file or the CLI is refused when the settings are
    /// resolved at start, naming the option.
    #[test]
    fn a_zero_data_channel_limit_from_the_file_or_the_flag_is_refused_at_start() {
        let from_file = FileConfig::parse_yaml("data_channel_burst: 0\n").expect("yaml");
        let error = resolve_from(&["siphon-rtp"], from_file)
            .data_channel
            .resolve()
            .expect_err("zero burst");
        assert!(
            error.to_string().contains("--data-channel-burst"),
            "{error}"
        );
        let error = resolve_from(
            &["siphon-rtp", "--data-channel-max-message-size", "0"],
            FileConfig::default(),
        )
        .data_channel
        .resolve()
        .expect_err("zero size");
        assert!(
            error.to_string().contains("data_channel_max_message_size"),
            "{error}"
        );
    }

    /// The daemon itself refuses to start on a zero or nonsensical data channel setting, naming the
    /// option, before it binds or serves anything.
    #[tokio::test]
    async fn the_daemon_refuses_to_start_on_a_zero_data_channel_limit() {
        for (options, named) in [
            (
                crate::data_channel_settings::DataChannelOptions {
                    max_message_size: Some(0),
                    ..Default::default()
                },
                "--data-channel-max-message-size",
            ),
            (
                crate::data_channel_settings::DataChannelOptions {
                    max_messages_per_second: Some(0),
                    ..Default::default()
                },
                "--data-channel-max-messages-per-second",
            ),
            (
                crate::data_channel_settings::DataChannelOptions {
                    burst: Some(0),
                    ..Default::default()
                },
                "--data-channel-burst",
            ),
            (
                crate::data_channel_settings::DataChannelOptions {
                    liveness_timeout_secs: Some(0),
                    ..Default::default()
                },
                "--data-channel-liveness-timeout-secs",
            ),
        ] {
            let mut config = bare_run_config();
            config.data_channel = options;
            let datapath = siphon_rtp_datapath::udp::UdpLoopbackDatapath::new();
            let error = crate::daemon::run_with_datapath(datapath, config)
                .await
                .expect_err("a zero limit refuses the start");
            assert!(error.to_string().contains(named), "{named}: {error}");
        }
    }

    #[test]
    fn the_built_datapath_stamps_real_microseconds() {
        // The daemon (and the xdp daemon's fallback) build through `build_udp_datapath`: RFC 3550
        // §6.4.1 jitter, DLSR and the SR timestamp pairing need a clock in real microseconds.
        let config = bare_run_config();
        for port_range in [None, Some((40_000, 40_100))] {
            assert_eq!(
                crate::daemon::build_udp_datapath(&config, port_range).microsecond_clock(),
                siphon_rtp_datapath::udp::MicrosecondClock::Monotonic
            );
        }
    }

    #[test]
    fn the_built_datapath_batches_over_the_configured_window() {
        let mut config = bare_run_config();
        config.relay_batch_window_us = 175;
        assert_eq!(
            crate::daemon::build_udp_datapath(&config, None).relay_batch_window(),
            std::time::Duration::from_micros(175)
        );
    }

    #[test]
    fn zero_relay_threads_is_refused_at_the_command_line() {
        let parsed = <TestCommandLine as clap::CommandFactory>::command().try_get_matches_from([
            "siphon-rtp",
            "--relay-threads",
            "0",
        ]);
        assert!(parsed.is_err(), "a relay with no threads relays nothing");
    }

    #[test]
    fn the_built_datapath_runs_the_configured_relay_threads() {
        let mut config = bare_run_config();
        config.relay_threads = std::num::NonZeroUsize::new(3);
        assert_eq!(
            crate::daemon::build_udp_datapath(&config, None).relay_threads(),
            3
        );
        config.relay_threads = None;
        assert_eq!(
            crate::daemon::build_udp_datapath(&config, None).relay_threads(),
            std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
        );
    }

    #[test]
    fn the_config_file_sets_the_media_dscp_and_the_flag_overrides_it() {
        let file = FileConfig {
            media_dscp: Some(Dscp::CS3),
            ..FileConfig::default()
        };
        assert_eq!(
            resolve_from(&["siphon-rtp"], file.clone()).media_dscp,
            Dscp::CS3,
            "the file value applies when the flag is absent"
        );
        assert_eq!(
            resolve_from(&["siphon-rtp", "--media-dscp", "EF"], file).media_dscp,
            Dscp::EF,
            "an explicit flag beats the file"
        );
    }

    #[test]
    fn the_setup_ceiling_defaults_clear_of_any_ring_timeout_and_is_configurable_both_ways() {
        // The default is the load-bearing part: this ceiling exists so a call that is merely still
        // ringing is not read as a dead media path, which it can only do by clearing any ring
        // timeout a controller might run — so it must be well clear of the media ceiling, not a
        // near neighbour of it.
        let default = resolve_from(&["siphon-rtp"], FileConfig::default());
        assert_eq!(
            default.setup_timeout_secs,
            super::DEFAULT_SETUP_TIMEOUT_SECS
        );
        assert!(
            default.setup_timeout_secs >= 5 * default.media_timeout_secs,
            "a setup ceiling near the media one would race a ring timeout, which is the defect"
        );

        let file = FileConfig {
            setup_timeout_secs: Some(600),
            ..FileConfig::default()
        };
        assert_eq!(
            resolve_from(&["siphon-rtp"], file.clone()).setup_timeout_secs,
            600,
            "the file value applies when the flag is absent"
        );
        assert_eq!(
            resolve_from(&["siphon-rtp", "--setup-timeout-secs", "0"], file).setup_timeout_secs,
            0,
            "an explicit flag beats the file, including the `0` that disables the ceiling"
        );
    }

    #[test]
    fn the_srtcp_ledger_entry_cap_has_a_default_and_a_file_and_flag_override() {
        let default = resolve_from(&["siphon-rtp"], FileConfig::default());
        assert_eq!(
            default.srtcp_ledger_max_entries,
            crate::srtcp_ledger::DEFAULT_MAX_ENTRIES
        );
        let file = FileConfig {
            srtcp_ledger_max_entries: Some(5_000),
            ..FileConfig::default()
        };
        assert_eq!(
            resolve_from(&["siphon-rtp"], file.clone()).srtcp_ledger_max_entries,
            5_000
        );
        assert_eq!(
            resolve_from(&["siphon-rtp", "--srtcp-ledger-max-entries", "7"], file)
                .srtcp_ledger_max_entries,
            7,
            "an explicit flag beats the file"
        );
    }

    #[test]
    fn the_srtcp_ledger_never_evicts_by_default_and_retention_is_configurable_both_ways() {
        let default = resolve_from(&["siphon-rtp"], FileConfig::default());
        assert_eq!(default.srtcp_ledger_retention_secs, 0, "never evict");
        let file = FileConfig {
            srtcp_ledger_retention_secs: Some(86_400),
            ..FileConfig::default()
        };
        assert_eq!(
            resolve_from(&["siphon-rtp"], file.clone()).srtcp_ledger_retention_secs,
            86_400
        );
        assert_eq!(
            resolve_from(&["siphon-rtp", "--srtcp-ledger-retention-secs", "0"], file)
                .srtcp_ledger_retention_secs,
            0,
            "an explicit flag beats the file"
        );
    }

    #[test]
    fn the_forward_room_ceiling_defaults_to_an_hour_and_is_configurable_both_ways() {
        let default = resolve_from(&["siphon-rtp"], FileConfig::default());
        assert_eq!(
            default.forward_room_idle_secs,
            super::DEFAULT_FORWARD_ROOM_IDLE_SECS
        );
        assert_eq!(default.forward_room_idle_secs, 3600);

        let file = FileConfig {
            forward_room_idle_secs: Some(120),
            ..FileConfig::default()
        };
        assert_eq!(
            resolve_from(&["siphon-rtp"], file.clone()).forward_room_idle_secs,
            120,
            "the file value applies when the flag is absent"
        );
        assert_eq!(
            resolve_from(&["siphon-rtp", "--forward-room-idle-secs", "0"], file)
                .forward_room_idle_secs,
            0,
            "an explicit flag beats the file, including the `0` that disables the backstop"
        );
    }

    /// A `FileConfig` naming all three lawful-interception PEM paths.
    fn provisioned_file() -> FileConfig {
        FileConfig {
            x3_client_cert: Some(PathBuf::from("/etc/siphon-rtp/li/client.pem")),
            x3_client_key: Some(PathBuf::from("/etc/siphon-rtp/li/client.key")),
            x3_ca: Some(PathBuf::from("/etc/siphon-rtp/li/mdf-ca.pem")),
            ..FileConfig::default()
        }
    }

    #[test]
    fn interception_is_unconfigured_unless_all_three_pem_paths_are_present() {
        // Half-provisioned must count as unprovisioned. A node with a client certificate but no CA
        // could never complete the delivery handshake, so accepting a warrant on it would produce an
        // interception that looks wired and delivers nothing.
        assert!(
            resolve_x3(&bare_args(), &FileConfig::default()).is_none(),
            "nothing set means not provisioned"
        );

        for missing in ["x3_client_cert", "x3_client_key", "x3_ca"] {
            let mut file = provisioned_file();
            match missing {
                "x3_client_cert" => file.x3_client_cert = None,
                "x3_client_key" => file.x3_client_key = None,
                _ => file.x3_ca = None,
            }
            assert!(
                resolve_x3(&bare_args(), &file).is_none(),
                "missing {missing} must leave the node unprovisioned, not half-provisioned"
            );
        }

        assert!(
            resolve_x3(&bare_args(), &provisioned_file()).is_some(),
            "all three present provisions the node"
        );
    }

    #[test]
    fn interception_defaults_the_buffer_depth_and_keepalive() {
        let resolved = resolve_x3(&bare_args(), &provisioned_file()).expect("provisioned");
        let defaults = crate::x3::X3Config::default();
        assert_eq!(resolved.buffer_packets, defaults.buffer_packets);
        assert_eq!(resolved.keepalive, defaults.keepalive);
        // The identity attributes are optional; they are emitted carrying no value when unset.
        assert!(resolved.network_function_id.is_empty());
        assert!(resolved.interception_point_id.is_empty());
    }

    #[test]
    fn interception_reads_the_identity_and_bounds_from_the_file() {
        let mut file = provisioned_file();
        file.x3_network_function_id = Some("siphon-rtp-sbc-01".into());
        file.x3_interception_point_id = Some("media-relay-a".into());
        file.x3_buffer_packets = Some(40_000);
        file.x3_keepalive_secs = Some(15);

        let resolved = resolve_x3(&bare_args(), &file).expect("provisioned");
        assert_eq!(resolved.network_function_id, "siphon-rtp-sbc-01");
        assert_eq!(resolved.interception_point_id, "media-relay-a");
        assert_eq!(resolved.buffer_packets, 40_000);
        assert_eq!(resolved.keepalive, std::time::Duration::from_secs(15));
    }

    /// A `RunConfig` with everything at its off/default value, so a test overrides only the fields it
    /// cares about (the interface-table inputs).
    fn bare_run_config() -> RunConfig {
        RunConfig {
            control: "127.0.0.1:8080".parse().unwrap(),
            ng: None,
            relay_bind_ip: None,
            advertise_ip: None,
            interfaces: Vec::new(),
            default_interface: None,
            port_min: None,
            port_max: None,
            relay_threads: None,
            relay_batch_window_us: crate::daemon::default_relay_batch_window_us(),
            media_dscp: Dscp::DEFAULT,
            metrics_addr: None,
            max_control_rps: 0,
            prompt_cache_bytes: super::DEFAULT_PROMPT_CACHE_BYTES,
            amr: crate::sdp::AmrPolicy::default(),
            amr_wb: crate::sdp::AmrPolicy::default(),
            control_secret_file: None,
            turn_realm: None,
            turn_secret_file: None,
            media_timeout_secs: 30,
            held_media_timeout_secs: super::DEFAULT_HELD_MEDIA_TIMEOUT_SECS,
            setup_timeout_secs: super::DEFAULT_SETUP_TIMEOUT_SECS,
            forward_room_idle_secs: super::DEFAULT_FORWARD_ROOM_IDLE_SECS,
            srtcp_ledger_retention_secs: 0,
            srtcp_ledger_max_entries: crate::srtcp_ledger::DEFAULT_MAX_ENTRIES,
            shutdown_grace_secs: 25,
            stun_servers: Vec::new(),
            ice_full: false,
            turn_client: Vec::new(),
            turn_client_secret_file: None,
            turn_client_ca_file: None,
            turn_client_ttl: crate::turn_client_settings::DEFAULT_TURN_CLIENT_TTL_SECS,
            ice_consent: false,
            consent_interval_secs: 5,
            consent_timeout_secs: 30,
            turn_udp: None,
            turn_tcp: None,
            turn_tls: None,
            turn_tls_cert: None,
            turn_tls_key: None,
            turn_relay_ip: None,
            turn_peers: None,
            turn_proxy_protocol_from: Vec::new(),
            turn_permit_private_peers: false,
            turn_cluster_peers: Vec::new(),
            turn_limits: crate::turn_limits::TurnLimits::default(),
            turn_tag_retention: None,
            x3: None,
            pcap: crate::daemon::PcapSettings::default(),
            media_fetch: MediaFetchLimits::default(),
            ws_connect_timeout: crate::engine::DEFAULT_WS_CONNECT_TIMEOUT,
            log_filter: None,
            node_id: None,
            max_sessions: 0,
            data_channel: crate::data_channel_settings::DataChannelOptions::default(),
        }
    }

    #[test]
    fn interface_table_synthesises_default_from_bind_and_advertise_ip() {
        // No `[[interface]]`: a single `default` interface from relay_bind_ip + advertise_ip (sugar).
        let config = RunConfig {
            relay_bind_ip: Some(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))),
            advertise_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
            ..bare_run_config()
        };
        let table = config.interface_table().expect("single interface");
        let address = table
            .default_interface()
            .exact_address_for(AddressFamily::V4)
            .expect("v4");
        assert_eq!(address.bind, IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)));
        assert_eq!(
            address.advertised,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))
        );
    }

    #[test]
    fn interface_table_with_no_config_is_loopback() {
        let table = bare_run_config()
            .interface_table()
            .expect("loopback default");
        let address = table
            .default_interface()
            .exact_address_for(AddressFamily::V4)
            .expect("v4");
        assert_eq!(address.bind, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(address.advertised, IpAddr::V4(Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn interface_table_builds_named_interfaces_from_config() {
        let config = RunConfig {
            interfaces: vec![
                InterfaceConfig {
                    name: "internal".into(),
                    address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                    advertised: None,
                },
                InterfaceConfig {
                    name: "external".into(),
                    address: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
                    advertised: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
                },
            ],
            default_interface: Some("external".into()),
            ..bare_run_config()
        };
        let table = config.interface_table().expect("named interfaces");
        assert_eq!(table.default_interface().name, "external");
        let (near, far) =
            table.resolve_direction(&["external".to_string(), "internal".to_string()]);
        assert_eq!(
            near.exact_address_for(AddressFamily::V4)
                .unwrap()
                .advertised,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))
        );
        assert_eq!(
            far.exact_address_for(AddressFamily::V4).unwrap().bind,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
        );
    }

    #[test]
    fn interface_table_rejects_an_unknown_default() {
        let config = RunConfig {
            interfaces: vec![InterfaceConfig {
                name: "a".into(),
                address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                advertised: None,
            }],
            default_interface: Some("missing".into()),
            ..bare_run_config()
        };
        assert!(config.interface_table().is_err());
    }

    #[test]
    fn port_range_neither_set_is_ephemeral() {
        assert_eq!(resolve_port_range(None, None), Ok(None));
    }

    #[test]
    fn port_range_valid_window_resolves() {
        assert_eq!(
            resolve_port_range(Some(30000), Some(40000)),
            Ok(Some((30000, 40000)))
        );
        // A single-port range (min == max) is valid.
        assert_eq!(
            resolve_port_range(Some(50000), Some(50000)),
            Ok(Some((50000, 50000)))
        );
    }

    #[test]
    fn port_range_half_set_is_an_error() {
        assert!(resolve_port_range(Some(30000), None).is_err());
        assert!(resolve_port_range(None, Some(40000)).is_err());
    }

    #[test]
    fn port_range_inverted_is_an_error() {
        let error = resolve_port_range(Some(40000), Some(30000)).expect_err("inverted range");
        assert!(
            error.contains("must be <="),
            "message names the constraint: {error}"
        );
    }
}
