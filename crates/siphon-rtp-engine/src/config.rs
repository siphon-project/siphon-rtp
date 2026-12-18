//! Optional config-file support for the daemon (`--config <PATH>`): YAML, with TOML as a deprecated
//! fallback chosen by the file extension.
//!
//! rtpengine ships `/etc/rtpengine/rtpengine.conf`; operators expect to configure siphon-rtp
//! declaratively too, instead of assembling a long CLI-arg line in a unit file. This module defines
//! the file schema ([`FileConfig`]) and the precedence rule that merges it with the CLI.
//!
//! # Precedence (highest wins)
//!
//! 1. an **explicit CLI argument** (something the operator actually typed on the command line),
//! 2. the **config file** value (when `--config` was given and the key is set),
//! 3. the built-in **default**.
//!
//! In other words: the file overrides the built-in defaults, and any CLI flag the operator passes
//! overrides the file. "Explicit on the CLI" is detected in `main.rs` via clap's
//! [`clap::parser::ValueSource::CommandLine`], so a flag left at its clap default does *not* mask a
//! file value. Every field in [`FileConfig`] is `Option<_>`, so a config file only needs to set the
//! keys it wants to override; everything else falls through to the default.
//!
//! The two precedence primitives ([`resolve_defaulted`] and [`resolve_optional`]) are pure and
//! unit-tested; the field-by-field wiring lives in `main.rs` next to the `Args` struct.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{de, Deserialize, Deserializer};
use siphon_rtp_datapath::Dscp;
use thiserror::Error;

/// Failure loading or parsing the `--config` file. Surfaced to the operator as a clear message
/// (never a panic): a missing/unreadable file, a malformed body and a file of an unsupported format
/// are distinct variants so the error text points at the real problem.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// The config file could not be read (missing, wrong permissions, not a file, …).
    #[error("cannot read config file {path}: {source}")]
    Read {
        /// The path that failed to read.
        path: PathBuf,
        /// The underlying I/O error.
        source: std::io::Error,
    },
    /// The file was read but its contents are not valid for its format / do not match the schema.
    #[error("invalid config file {path}: {source}")]
    Parse {
        /// The path that failed to parse.
        path: PathBuf,
        /// The underlying YAML or TOML deserialization error.
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// The file name does not end in a supported extension, so there is no way to know how to read it.
    #[error("cannot read config file {path}: unsupported extension (use .yaml or .yml; .toml is deprecated)")]
    UnsupportedFormat {
        /// The path with the unsupported extension.
        path: PathBuf,
    },
}

/// The syntax of a config file, chosen by its extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    /// `.yaml` / `.yml`: the documented format.
    Yaml,
    /// `.toml`: still read, deprecated.
    Toml,
}

impl ConfigFormat {
    /// The format named by `path`'s extension (case-insensitive), or `None` for any other.
    #[must_use]
    pub fn of_path(path: &Path) -> Option<Self> {
        let extension = path.extension()?.to_str()?.to_ascii_lowercase();
        match extension.as_str() {
            "yaml" | "yml" => Some(Self::Yaml),
            "toml" => Some(Self::Toml),
            _ => None,
        }
    }

    /// Log the deprecation of a TOML config file, naming it and the YAML file that replaces it. A
    /// separate step from loading because the daemon reads its config before it has a log
    /// subscriber (the filter itself comes from the config), so the warning is raised once that exists.
    pub fn warn_if_deprecated(self, path: &Path) {
        if self == Self::Toml {
            tracing::warn!(
                target: "siphon_rtp::config",
                file = %path.display(),
                replacement = %path.with_extension("yaml").display(),
                "TOML config files are deprecated and will stop being read in a future release: \
                 move {} to {} (same keys, YAML syntax; see config.example.yaml)",
                path.display(),
                path.with_extension("yaml").display(),
            );
        }
    }
}

/// One `interface` entry in the config file — a named media interface (rtpengine-style). Repeat
/// the same `name` with a v4 and a v6 `address` to give one interface both families. `advertised`
/// (optional) is the public IP put into rewritten SDP when it differs from the bind `address` (behind
/// 1:1 NAT); omit it for a directly reachable interface.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceConfig {
    /// Interface name, matched against the control `direction` pair (e.g. `internal` / `external`).
    pub name: String,
    /// Local IP the datapath binds and transmits media from.
    pub address: IpAddr,
    /// Public IP advertised in rewritten SDP; omit to advertise the bind `address`.
    #[serde(default)]
    pub advertised: Option<IpAddr>,
}

/// Deserialize a `media_dscp` entry, accepting either a name (`EF`, `CS3`, `AF41`, `VA`, `BE`, ...)
/// or a raw integer `0`-`63` — the same vocabulary the `--media-dscp` flag takes, so an operator
/// writes `media_dscp: EF` or `media_dscp: 46` and gets the same marking.
///
/// Both forms are accepted rather than forcing the file to quote numbers: a bare `46` deserializes
/// as an integer, `EF` as a string.
fn deserialize_media_dscp<'de, D>(deserializer: D) -> Result<Option<Dscp>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Name(String),
        Code(u16),
    }

    match Option::<Raw>::deserialize(deserializer)? {
        None => Ok(None),
        Some(Raw::Name(name)) => name.parse().map(Some).map_err(de::Error::custom),
        Some(Raw::Code(code)) => u8::try_from(code)
            .ok()
            .and_then(Dscp::new)
            .map(Some)
            .ok_or_else(|| de::Error::custom(format!("DSCP must be 0-63, got {code}"))),
    }
}

/// The on-disk schema for the daemon (YAML; TOML is read into the same struct, deprecated). Every field is optional: a config file only sets the keys
/// it overrides, and the rest fall through to the CLI default. Field names mirror the CLI long flags
/// (`--relay-bind-ip` → `relay_bind_ip`, …). Unknown keys are rejected so a typo'd key is a loud
/// parse error, not a silently ignored line.
///
/// See `config.example.yaml` (next to the crate) for a fully-documented sample.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    /// JSON-over-TCP control listen address (`--control`).
    pub control: Option<SocketAddr>,
    /// rtpengine NG/bencode control listen address, UDP (`--ng`).
    pub ng: Option<SocketAddr>,
    /// Bind relay/media sockets to this IP instead of loopback (`--relay-bind-ip`).
    pub relay_bind_ip: Option<IpAddr>,
    /// Public IP to advertise in rewritten SDP (`c=`/`o=`/ICE candidate) instead of the bind IP
    /// (`--advertise-ip`). The single-interface 1:1-NAT case (e.g. an AWS Elastic IP): bind a
    /// private/wildcard address, advertise the routable one — same port, family-matched. For a
    /// multi-network split use `interface` + the control `direction` instead; this is sugar for a
    /// lone `default` interface. The advertised IP never feeds the source gate or latch (not an
    /// RTPbleed vector — see `docs/security-and-nat.md`).
    pub advertise_ip: Option<IpAddr>,
    /// Named media interfaces (rtpengine-style). Each `interface` entry names a local bind address and
    /// an optional advertised public IP; the control `direction` pair then selects which interface the
    /// caller-facing (A) and callee-facing (B) legs land on. When empty, a single `default` interface
    /// is synthesised from `relay_bind_ip` + `advertise_ip`.
    #[serde(default)]
    pub interface: Vec<InterfaceConfig>,
    /// Which named interface to use when a call carries no `direction` (or names an unknown one).
    /// Defaults to the first `interface` defined.
    pub default_interface: Option<String>,
    /// Lowest media port the datapath may bind (`--port-min`). Set together with `port_max` to draw
    /// media ports from a bounded, firewallable range instead of OS-ephemeral ports.
    pub port_min: Option<u16>,
    /// Highest media port the datapath may bind (`--port-max`). Set together with `port_min`.
    pub port_max: Option<u16>,
    /// Userspace relay threads (`--relay-threads`); unset = one per CPU this process may run on.
    /// Zero is refused: a relay with no threads relays nothing.
    pub relay_threads: Option<std::num::NonZeroUsize>,
    /// Relay batching window in microseconds (`--relay-batch-window-us`); `0` turns it off.
    pub relay_batch_window_us: Option<u64>,
    /// DiffServ code point stamped on outbound media (`--media-dscp`). A name (`EF`, `CS3`, `AF41`,
    /// `VA`, `BE`, …) or a raw `0`-`63`; defaults to `EF`. `BE`/`0` disables marking.
    #[serde(default, deserialize_with = "deserialize_media_dscp")]
    pub media_dscp: Option<Dscp>,
    /// Prometheus metrics + health HTTP listen address (`--metrics-addr`).
    pub metrics_addr: Option<SocketAddr>,
    /// Per-connection control request cap, requests/second; 0 disables (`--max-control-rps`).
    pub max_control_rps: Option<u64>,
    /// Bytes of decoded prompt audio to cache; `0` disables (`--prompt-cache-bytes`).
    pub prompt_cache_bytes: Option<u64>,
    /// Highest AMR mode sent, 0 to 7 (`--amr-max-mode`).
    pub amr_max_mode: Option<u8>,
    /// Highest AMR-WB mode sent, 0 to 8 (`--amr-wb-max-mode`).
    pub amr_wb_max_mode: Option<u8>,
    /// AMR codec mode request sent to the peer, 0 to 7 (`--amr-mode-request`).
    pub amr_mode_request: Option<u8>,
    /// AMR-WB codec mode request sent to the peer, 0 to 8 (`--amr-wb-mode-request`).
    pub amr_wb_mode_request: Option<u8>,
    /// File holding the control-plane shared secret, read once at start
    /// (`--control-secret-file`). The one secret the config file may name, because it names a
    /// *path* rather than carrying the secret itself.
    pub control_secret_file: Option<PathBuf>,
    /// Reap a call after this many seconds with no accepted media (`--media-timeout-secs`).
    pub media_timeout_secs: Option<u64>,
    /// Reap a **held** call — one where no party is expected to send — after this many seconds;
    /// `0` disables it (`--held-media-timeout-secs`).
    pub held_media_timeout_secs: Option<u64>,
    /// Reap a call that has never carried a packet — one still in setup — after this many seconds;
    /// `0` disables it (`--setup-timeout-secs`).
    pub setup_timeout_secs: Option<u64>,
    /// Free a forwarding room in which every seat has received nothing for this many seconds;
    /// `0` disables it (`--forward-room-idle-secs`).
    pub forward_room_idle_secs: Option<u64>,
    /// Drop an SRTCP send-index ledger entry nothing has held for this many seconds; `0` never drops
    /// one (`--srtcp-ledger-retention-secs`).
    pub srtcp_ledger_retention_secs: Option<u64>,
    /// The most keys the SRTCP send-index ledger holds; a new key past it is refused, never an old
    /// one evicted (`--srtcp-ledger-max-entries`).
    pub srtcp_ledger_max_entries: Option<usize>,
    /// Bounded SIGTERM/SIGINT drain grace period, seconds (`--shutdown-grace-secs`).
    pub shutdown_grace_secs: Option<u64>,
    /// STUN servers asked for a server-reflexive ICE candidate when gathering (`--stun-server`).
    pub stun_server: Option<Vec<SocketAddr>>,
    /// Run a full RFC 8445 ICE agent on ICE legs (`--ice-full`).
    pub ice_full: Option<bool>,
    /// TURN servers to allocate relayed ICE candidates from, as `turn:host[:port][?transport=tcp]`
    /// or `turns:host[:port]` URIs, raced (`--turn-client`). Requires `ice_full`.
    pub turn_client: Option<Vec<String>>,
    /// File holding the TURN server's `static-auth-secret` (`--turn-client-secret-file`).
    pub turn_client_secret_file: Option<PathBuf>,
    /// CA bundle a `turns:` TURN server must chain to (`--turn-client-ca-file`).
    pub turn_client_ca_file: Option<PathBuf>,
    /// Seconds a minted TURN username stays valid (`--turn-client-ttl`).
    pub turn_client_ttl: Option<u64>,
    /// Actively run RFC 7675 consent freshness on ICE legs (`--ice-consent`).
    pub ice_consent: Option<bool>,
    /// Seconds between ICE consent checks (`--consent-interval-secs`).
    pub consent_interval_secs: Option<u64>,
    /// Seconds without a consent response before the pair is dead (`--consent-timeout-secs`).
    pub consent_timeout_secs: Option<u64>,
    /// Largest WebRTC data channel message accepted and advertised as `a=max-message-size`, bytes
    /// (`--data-channel-max-message-size`). 1024 to 16777216.
    pub data_channel_max_message_size: Option<usize>,
    /// Sustained inbound messages per second one data channel may receive
    /// (`--data-channel-max-messages-per-second`). At least 1.
    pub data_channel_max_messages_per_second: Option<u32>,
    /// Messages one data channel may receive back to back before the rate applies
    /// (`--data-channel-burst`). At least 1.
    pub data_channel_burst: Option<u32>,
    /// Seconds an ICE-lite data channel peer may send no valid consent check before its association
    /// is lost (`--data-channel-liveness-timeout-secs`). 10 to 3600.
    pub data_channel_liveness_timeout_secs: Option<u64>,
    /// Realm of the built-in TURN server (`--turn-realm`).
    pub turn_realm: Option<String>,
    /// File holding the built-in TURN server's static-auth-secret (`--turn-secret-file`).
    pub turn_secret_file: Option<PathBuf>,
    /// TURN UDP listen address (`--turn-udp`).
    pub turn_udp: Option<SocketAddr>,
    /// TURN TCP listen address (`--turn-tcp`).
    pub turn_tcp: Option<SocketAddr>,
    /// TURN TLS listen address (`--turn-tls`).
    pub turn_tls: Option<SocketAddr>,
    /// PEM certificate-chain file for the `turns:` listener (`--turn-tls-cert`).
    pub turn_tls_cert: Option<PathBuf>,
    /// PEM private-key file for the `turns:` listener (`--turn-tls-key`).
    pub turn_tls_key: Option<PathBuf>,
    /// Public IP to advertise in XOR-RELAYED-ADDRESS (`--turn-relay-ip`).
    pub turn_relay_ip: Option<IpAddr>,
    /// Which peers the TURN server relays to, `own-media` or `denylist` (`--turn-peers`).
    pub turn_peers: Option<crate::turn_server::TurnPeers>,
    /// Proxy networks whose TURN TCP and TLS connections open with a PROXY protocol header
    /// (`--turn-proxy-protocol-from`).
    pub turn_proxy_protocol_from: Option<Vec<String>>,
    /// Let the TURN server relay to loopback and private peers (`--turn-permit-private-peers`).
    pub turn_permit_private_peers: Option<bool>,
    /// The other cluster nodes' media the TURN server may also relay to (`--turn-cluster-peers`).
    pub turn_cluster_peers: Option<Vec<String>>,
    /// Most allocations one TURN credential holds (`--turn-max-allocations-per-credential`).
    pub turn_max_allocations_per_credential: Option<usize>,
    /// Most allocations on the TURN server as a whole (`--turn-max-allocations`).
    pub turn_max_allocations: Option<usize>,
    /// Most allocations one client source IP holds (`--turn-max-allocations-per-client`).
    pub turn_max_allocations_per_client: Option<usize>,
    /// Longest TURN allocation lifetime granted, seconds (`--turn-max-lifetime`).
    pub turn_max_lifetime: Option<u32>,
    /// Most bytes one TURN allocation may relay (`--turn-max-bytes-per-allocation`).
    pub turn_max_bytes_per_allocation: Option<u64>,
    /// How long a retired TURN tag stays taken (`--turn-tag-retention`).
    pub turn_tag_retention: Option<crate::turn_server::TurnTagRetention>,
    /// Bound on a WebSocket dial (connect, TLS and upgrade), milliseconds
    /// (`--ws-connect-timeout-ms`).
    pub ws_connect_timeout_ms: Option<u64>,
    /// Bound on DNS + TCP connect + TLS for a `play_media` URL fetch, milliseconds
    /// (`--media-fetch-connect-timeout-ms`).
    pub media_fetch_connect_timeout_ms: Option<u64>,
    /// Bound on the wait for response headers on a `play_media` URL fetch, milliseconds
    /// (`--media-fetch-first-byte-timeout-ms`).
    pub media_fetch_first_byte_timeout_ms: Option<u64>,
    /// Bound on a whole `play_media` URL fetch (redirects + body read), milliseconds
    /// (`--media-fetch-timeout-ms`).
    pub media_fetch_timeout_ms: Option<u64>,
    /// Largest `play_media` URL response body accepted, bytes (`--media-fetch-max-bytes`).
    pub media_fetch_max_bytes: Option<usize>,
    /// Redirect hops a `play_media` URL fetch follows (`--media-fetch-max-redirects`).
    pub media_fetch_max_redirects: Option<u8>,
    /// Hosts a `play_media` URL fetch may dial (`--media-fetch-allow-host`). **Empty (the default)
    /// means unrestricted**: the engine will fetch any host it can route to, from its own network
    /// position. Set this — or an egress policy — if the control plane is not fully trusted.
    pub media_fetch_allow_host: Option<Vec<String>>,
    /// PEM certificate chain the engine presents to the lawful-interception Mediation Function
    /// (`--x3-client-cert`). Interception is enabled only when this, `x3_client_key` and `x3_ca` are
    /// all set; without them `attach_x3` is **refused** rather than accepted and left inert.
    pub x3_client_cert: Option<PathBuf>,
    /// PEM private key for `x3_client_cert` (`--x3-client-key`).
    pub x3_client_key: Option<PathBuf>,
    /// PEM certificate(s) of the private CA that signs the Mediation Function's certificate
    /// (`--x3-ca`). The delivery PKI is private, so the public Mozilla bundle is not it.
    pub x3_ca: Option<PathBuf>,
    /// Network Function ID put on every delivered PDU (`--x3-network-function-id`, TS 103 221-2
    /// conditional attribute 6) — which network element produced it.
    pub x3_network_function_id: Option<String>,
    /// Interception Point ID put on every delivered PDU (`--x3-interception-point-id`, conditional
    /// attribute 7) — where within that element the tap sits.
    pub x3_interception_point_id: Option<String>,
    /// Intercepted packets buffered per interception before content is dropped
    /// (`--x3-buffer-packets`). Deeper than the pcap recorder's queue on purpose: a Mediation
    /// Function outage must be survived, not discarded through.
    pub x3_buffer_packets: Option<usize>,
    /// Idle seconds before a keepalive PDU is sent on the delivery connection
    /// (`--x3-keepalive-secs`).
    pub x3_keepalive_secs: Option<u64>,
    /// Root of the per-call media pcap spool (`--pcap-spool-dir`). Unset: this node does not
    /// capture, and a capture request is refused rather than ignored.
    pub pcap_spool_dir: Option<PathBuf>,
    /// Folder template under the spool, rendered in UTC (`--pcap-layout`). Default `%Y-%m-%d/%H`.
    pub pcap_layout: Option<String>,
    /// Finished captures older than this many seconds are deleted (`--pcap-max-age-secs`).
    pub pcap_max_age_secs: Option<u64>,
    /// The spool is kept under this many bytes, oldest first (`--pcap-max-total-bytes`).
    pub pcap_max_total_bytes: Option<u64>,
    /// Seconds between retention sweeps (`--pcap-sweep-interval-secs`).
    pub pcap_sweep_interval_secs: Option<u64>,
    /// Packets queued per capture before the writer (`--pcap-buffer-packets`).
    pub pcap_buffer_packets: Option<usize>,
    /// The most audio a capture on this node may keep, `header_only` or `full`
    /// (`--pcap-audio-max`); a request for more is refused.
    pub pcap_audio_max: Option<String>,
    /// `tracing` env-filter directive used when the process environment does not set one
    /// (`RUST_LOG` / the default-env filter always win over this).
    pub log_filter: Option<String>,
    /// Stable cluster node identifier advertised by the `load` / `node_info` control commands
    /// (`--node-id`). Defaults to the host's `HOSTNAME` (else `siphon-rtp`) when unset.
    pub node_id: Option<String>,
    /// Advertised maximum concurrent sessions for cluster load reporting; `0` = unlimited
    /// (`--max-sessions`). Drives the normalized load score a dispatcher ranks nodes by.
    pub max_sessions: Option<u64>,
    /// NIC to attach the XDP/AF_XDP kernel datapath to (`--xdp-interface`). Acted on **only** by the
    /// separate `siphon-rtp-xdp-daemon` binary (the excluded XDP workspace); the default UDP-only
    /// `siphon-rtp` engine ignores it. Kept here so both binaries share one TOML schema + parser.
    pub xdp_interface: Option<String>,
    /// NIC queue the XDP/AF_XDP socket binds (`--xdp-queue`), default 0. Read **only** by the
    /// `siphon-rtp-xdp-daemon` binary; the default UDP engine ignores it (shared schema, see above).
    pub xdp_queue: Option<u32>,
}

impl FileConfig {
    /// Load and parse the config file at `path`, reading it as YAML (`.yaml`, `.yml`) or TOML
    /// (`.toml`, deprecated: the deprecation is logged here). Callers that run before the log
    /// subscriber exists use [`Self::load_with_format`] and warn later.
    ///
    /// # Errors
    /// [`ConfigError::UnsupportedFormat`] for any other extension, [`ConfigError::Read`] if the file
    /// can't be read and [`ConfigError::Parse`] if its contents are not valid for its format or
    /// contain an unknown/mistyped key. Never panics.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let (config, format) = Self::load_with_format(path)?;
        format.warn_if_deprecated(path);
        Ok(config)
    }

    /// [`Self::load`] without the deprecation warning, returning the format the file was read as.
    ///
    /// # Errors
    /// As [`Self::load`].
    pub fn load_with_format(path: &Path) -> Result<(Self, ConfigFormat), ConfigError> {
        let format = ConfigFormat::of_path(path).ok_or_else(|| ConfigError::UnsupportedFormat {
            path: path.to_path_buf(),
        })?;
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let parsed = match format {
            ConfigFormat::Yaml => Self::parse_yaml(&text).map_err(Into::into),
            ConfigFormat::Toml => Self::parse_toml(&text).map_err(Into::into),
        };
        parsed
            .map(|config| (config, format))
            .map_err(|source| ConfigError::Parse {
                path: path.to_path_buf(),
                source,
            })
    }

    /// Parse a YAML string into a [`FileConfig`] (the I/O-free core of [`Self::load`], so tests can
    /// exercise the schema without touching the filesystem).
    ///
    /// # Errors
    /// The YAML error for malformed input, a mistyped value or an unknown key.
    pub fn parse_yaml(text: &str) -> Result<Self, serde_saphyr::Error> {
        serde_saphyr::from_str(text)
    }

    /// Parse a TOML string into a [`FileConfig`]: the deprecated syntax, deserialized into the same
    /// struct as [`Self::parse_yaml`].
    ///
    /// # Errors
    /// The TOML error for malformed input, a mistyped value or an unknown key.
    pub fn parse_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}

/// Resolve one value for a CLI flag that has a built-in default (clap `default_value`/
/// `default_value_t`), applying the module precedence: explicit CLI > file > default.
///
/// * `cli_value` — the value clap produced (may be the default or the operator's).
/// * `cli_explicit` — `true` iff the operator actually passed the flag on the command line
///   (`ValueSource::CommandLine`), so a defaulted value never masks the file.
/// * `file_value` — the config-file value, if any.
/// * `default` — the built-in default to fall back to when neither CLI nor file set the value.
pub fn resolve_defaulted<T>(
    cli_value: T,
    cli_explicit: bool,
    file_value: Option<T>,
    default: T,
) -> T {
    if cli_explicit {
        cli_value
    } else {
        file_value.unwrap_or(default)
    }
}

/// Resolve one value for an optional CLI flag (no built-in default; `None` means "feature off"),
/// applying the module precedence: explicit CLI > file. A flag the operator passed always wins; a
/// flag left unset falls through to the file value (which may itself be `None`).
pub fn resolve_optional<T>(cli_value: Option<T>, file_value: Option<T>) -> Option<T> {
    cli_value.or(file_value)
}

/// Resolve a repeatable list flag: a non-empty CLI list wins, else the file's list, else empty.
pub fn resolve_list<T>(cli_values: Vec<T>, file_values: Option<Vec<T>>) -> Vec<T> {
    if cli_values.is_empty() {
        file_values.unwrap_or_default()
    } else {
        cli_values
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// A representative, fully-populated config file deserializes into the expected struct — proves
    /// the field names, types, and address parsing all line up with the CLI.
    #[test]
    fn deserializes_representative_toml_sample() {
        let toml = concat!(
            "control = \"0.0.0.0:8080\"\n",
            "ng = \"0.0.0.0:22222\"\n",
            "relay_bind_ip = \"203.0.113.7\"\n",
            "port_min = 30000\n",
            "port_max = 40000\n",
            "metrics_addr = \"127.0.0.1:9090\"\n",
            "max_control_rps = 500\n",
            "amr_max_mode = 7\n",
            "amr_wb_max_mode = 2\n",
            "amr_wb_mode_request = 2\n",
            "control_secret_file = \"/run/secrets/siphon-rtp-control\"\n",
            "media_timeout_secs = 45\n",
            "held_media_timeout_secs = 3600\n",
            "setup_timeout_secs = 240\n",
            "forward_room_idle_secs = 1800\n",
            "srtcp_ledger_retention_secs = 2592000\n",
            "srtcp_ledger_max_entries = 250000\n",
            "shutdown_grace_secs = 30\n",
            "turn_udp = \"0.0.0.0:3478\"\n",
            "turn_tcp = \"0.0.0.0:3478\"\n",
            "turn_tls = \"0.0.0.0:5349\"\n",
            "turn_tls_cert = \"/etc/siphon-rtp/turn.pem\"\n",
            "turn_tls_key = \"/etc/siphon-rtp/turn.key\"\n",
            "turn_relay_ip = \"203.0.113.7\"\n",
            "turn_permit_private_peers = true\n",
            "log_filter = \"info,siphon_rtp_engine=debug\"\n",
            "node_id = \"rtp-ams-3\"\n",
            "max_sessions = 4000\n",
            "xdp_interface = \"eth0\"\n",
            "xdp_queue = 2\n",
        );

        let config = FileConfig::parse_toml(toml).expect("valid TOML deserializes");

        assert_eq!(
            config.control,
            Some(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 8080)))
        );
        assert_eq!(
            config.ng,
            Some(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 22222)))
        );
        assert_eq!(
            config.relay_bind_ip,
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)))
        );
        assert_eq!(config.port_min, Some(30000));
        assert_eq!(config.port_max, Some(40000));
        assert_eq!(
            config.metrics_addr,
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 9090)))
        );
        assert_eq!(config.max_control_rps, Some(500));
        assert_eq!(
            config.control_secret_file,
            Some(PathBuf::from("/run/secrets/siphon-rtp-control")),
            "the config file names the secret's *path*, never the secret"
        );
        assert_eq!(config.media_timeout_secs, Some(45));
        assert_eq!(config.held_media_timeout_secs, Some(3600));
        assert_eq!(config.amr_max_mode, Some(7));
        assert_eq!(config.amr_wb_max_mode, Some(2));
        assert_eq!(config.amr_mode_request, None);
        assert_eq!(config.amr_wb_mode_request, Some(2));
        assert_eq!(config.setup_timeout_secs, Some(240));
        assert_eq!(config.forward_room_idle_secs, Some(1800));
        assert_eq!(config.srtcp_ledger_retention_secs, Some(2_592_000));
        assert_eq!(config.srtcp_ledger_max_entries, Some(250_000));
        assert_eq!(config.shutdown_grace_secs, Some(30));
        assert_eq!(
            config.turn_tls_cert.as_deref(),
            Some(Path::new("/etc/siphon-rtp/turn.pem"))
        );
        assert_eq!(
            config.turn_relay_ip,
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)))
        );
        assert_eq!(config.turn_permit_private_peers, Some(true));
        assert_eq!(
            config.log_filter.as_deref(),
            Some("info,siphon_rtp_engine=debug")
        );
        assert_eq!(config.node_id.as_deref(), Some("rtp-ams-3"));
        assert_eq!(config.max_sessions, Some(4000));
        assert_eq!(config.xdp_interface.as_deref(), Some("eth0"));
        assert_eq!(config.xdp_queue, Some(2));
    }

    /// The TURN server realm and secret-file keys parse in both formats.
    #[test]
    fn deserializes_the_turn_server_realm_and_secret_file_keys() {
        let from_toml = FileConfig::parse_toml(concat!(
            "turn_realm = \"turn.example.com\"\n",
            "turn_secret_file = \"/run/secrets/siphon-rtp-turn\"\n",
        ))
        .expect("valid TOML deserializes");
        let from_yaml = FileConfig::parse_yaml(concat!(
            "turn_realm: turn.example.com\n",
            "turn_secret_file: /run/secrets/siphon-rtp-turn\n",
        ))
        .expect("valid YAML deserializes");
        assert_eq!(from_toml, from_yaml);
        assert_eq!(from_toml.turn_realm.as_deref(), Some("turn.example.com"));
        assert_eq!(
            from_toml.turn_secret_file,
            Some(PathBuf::from("/run/secrets/siphon-rtp-turn")),
            "the config file names the secret's *path*, never the secret"
        );
    }

    /// The TURN peer mode parses from its two spellings and rejects anything else.
    #[test]
    fn deserializes_the_turn_proxy_protocol_from_list() {
        let config = FileConfig::parse_yaml(
            "turn_proxy_protocol_from: [\"192.0.2.0/24\", \"2001:db8::/32\"]\n",
        )
        .expect("list");
        assert_eq!(
            config.turn_proxy_protocol_from,
            Some(vec![
                "192.0.2.0/24".to_string(),
                "2001:db8::/32".to_string()
            ])
        );
    }

    #[test]
    fn a_list_flag_wins_over_the_file_which_wins_over_empty() {
        let cli = vec!["a".to_string()];
        let file = Some(vec!["b".to_string()]);
        assert_eq!(resolve_list(cli.clone(), file.clone()), cli);
        assert_eq!(resolve_list(Vec::new(), file), vec!["b".to_string()]);
        assert!(resolve_list::<String>(Vec::new(), None).is_empty());
    }

    #[test]
    fn deserializes_the_data_channel_limits_and_liveness_timeout_from_yaml_and_toml() {
        let yaml = FileConfig::parse_yaml(concat!(
            "data_channel_max_message_size: 262144\n",
            "data_channel_max_messages_per_second: 500\n",
            "data_channel_burst: 40\n",
            "data_channel_liveness_timeout_secs: 25\n",
        ))
        .expect("yaml");
        let toml = FileConfig::parse_toml(concat!(
            "data_channel_max_message_size = 262144\n",
            "data_channel_max_messages_per_second = 500\n",
            "data_channel_burst = 40\n",
            "data_channel_liveness_timeout_secs = 25\n",
        ))
        .expect("toml");
        assert_eq!(yaml, toml);
        assert_eq!(yaml.data_channel_max_message_size, Some(262_144));
        assert_eq!(yaml.data_channel_max_messages_per_second, Some(500));
        assert_eq!(yaml.data_channel_burst, Some(40));
        assert_eq!(yaml.data_channel_liveness_timeout_secs, Some(25));
        assert!(FileConfig::parse_yaml("data_channel_burst: -1\n").is_err());
        assert!(FileConfig::parse_yaml("data_channel_burst: many\n").is_err());
    }

    #[test]
    fn deserializes_the_turn_cluster_peers_key_as_a_list() {
        let config = FileConfig::parse_yaml(
            "turn_cluster_peers: [\"198.51.100.20\", \"[2001:db8::21]:30000-40000\"]\n",
        )
        .expect("list");
        assert_eq!(
            config.turn_cluster_peers,
            Some(vec![
                "198.51.100.20".to_string(),
                "[2001:db8::21]:30000-40000".to_string()
            ])
        );
        assert!(FileConfig::parse_yaml("turn_cluster_peers: \"198.51.100.20\"\n").is_err());
    }

    #[test]
    fn deserializes_the_turn_peers_key() {
        use crate::turn_server::TurnPeers;
        let denylist = FileConfig::parse_yaml("turn_peers: denylist\n").expect("denylist");
        assert_eq!(denylist.turn_peers, Some(TurnPeers::Denylist));
        let own_media = FileConfig::parse_yaml("turn_peers: own-media\n").expect("own-media");
        assert_eq!(own_media.turn_peers, Some(TurnPeers::OwnMedia));
        assert!(FileConfig::parse_yaml("turn_peers: open\n").is_err());
    }

    /// The five TURN limit keys parse in both formats, and a negative or fractional one does not.
    #[test]
    fn deserializes_the_turn_limit_keys() {
        let from_yaml = FileConfig::parse_yaml(concat!(
            "turn_max_allocations_per_credential: 3\n",
            "turn_max_allocations: 100\n",
            "turn_max_allocations_per_client: 5\n",
            "turn_max_lifetime: 1200\n",
            "turn_max_bytes_per_allocation: 1048576\n",
        ))
        .expect("yaml");
        let from_toml = FileConfig::parse_toml(concat!(
            "turn_max_allocations_per_credential = 3\n",
            "turn_max_allocations = 100\n",
            "turn_max_allocations_per_client = 5\n",
            "turn_max_lifetime = 1200\n",
            "turn_max_bytes_per_allocation = 1048576\n",
        ))
        .expect("toml");
        assert_eq!(from_yaml, from_toml);
        assert_eq!(from_yaml.turn_max_allocations, Some(100));
        assert_eq!(from_yaml.turn_max_lifetime, Some(1200));
        assert_eq!(from_yaml.turn_max_bytes_per_allocation, Some(1_048_576));
        assert!(FileConfig::parse_yaml("turn_max_allocations: -1\n").is_err());
        assert!(FileConfig::parse_yaml("turn_max_lifetime: 1.5\n").is_err());
    }

    /// The TURN client keys parse, including the repeatable server list.
    #[test]
    fn deserializes_the_turn_client_keys() {
        let toml = concat!(
            "ice_full = true\n",
            "turn_client = [\"turn:relay-a.example.com:3478\", \"turn:192.0.2.7\"]\n",
            "turn_client_secret_file = \"/run/secrets/siphon-rtp-turn-secret\"\n",
            "turn_client_ca_file = \"/etc/siphon-rtp/turn-ca.pem\"\n",
            "turn_client_ttl = 7200\n",
        );
        let config = FileConfig::parse_toml(toml).expect("valid TOML deserializes");
        assert_eq!(
            config.turn_client,
            Some(vec![
                "turn:relay-a.example.com:3478".to_string(),
                "turn:192.0.2.7".to_string()
            ])
        );
        assert_eq!(
            config.turn_client_secret_file,
            Some(PathBuf::from("/run/secrets/siphon-rtp-turn-secret"))
        );
        assert_eq!(
            config.turn_client_ca_file,
            Some(PathBuf::from("/etc/siphon-rtp/turn-ca.pem"))
        );
        assert_eq!(config.turn_client_ttl, Some(7_200));
    }

    /// Every `play_media` URL-fetch bound deserializes, including the host allow-list array.
    #[test]
    fn deserializes_the_media_fetch_bounds() {
        let toml = concat!(
            "media_fetch_connect_timeout_ms = 1500\n",
            "ws_connect_timeout_ms = 2500\n",
            "media_fetch_first_byte_timeout_ms = 4000\n",
            "media_fetch_timeout_ms = 12000\n",
            "media_fetch_max_bytes = 2097152\n",
            "media_fetch_max_redirects = 1\n",
            "media_fetch_allow_host = [\"prompts.internal.example\", \"cdn.internal.example\"]\n",
        );
        let config = FileConfig::parse_toml(toml).expect("valid TOML deserializes");
        assert_eq!(config.media_fetch_connect_timeout_ms, Some(1_500));
        assert_eq!(config.ws_connect_timeout_ms, Some(2_500));
        assert_eq!(config.media_fetch_first_byte_timeout_ms, Some(4_000));
        assert_eq!(config.media_fetch_timeout_ms, Some(12_000));
        assert_eq!(config.media_fetch_max_bytes, Some(2_097_152));
        assert_eq!(config.media_fetch_max_redirects, Some(1));
        assert_eq!(
            config.media_fetch_allow_host.as_deref(),
            Some(
                [
                    "prompts.internal.example".to_string(),
                    "cdn.internal.example".to_string()
                ]
                .as_slice()
            )
        );
    }

    /// The single-interface advertise-IP override deserializes (the 1:1-NAT / Elastic-IP case).
    #[test]
    fn deserializes_advertise_ip() {
        let config = FileConfig::parse_toml("advertise_ip = \"203.0.113.5\"\n").expect("valid");
        assert_eq!(
            config.advertise_ip,
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
        );
        assert!(config.interface.is_empty());
    }

    /// The `[[interface]]` array of tables deserializes: a name, a bind `address`, an optional
    /// `advertised`, and a `default_interface`. A repeated name (v4 + v6) is preserved as two entries
    /// (the table merges them). This is the rtpengine named-interface model.
    #[test]
    fn deserializes_interface_array() {
        let toml = concat!(
            "default_interface = \"external\"\n",
            "[[interface]]\n",
            "name = \"internal\"\n",
            "address = \"10.0.0.1\"\n",
            "[[interface]]\n",
            "name = \"external\"\n",
            "address = \"0.0.0.0\"\n",
            "advertised = \"203.0.113.5\"\n",
            "[[interface]]\n",
            "name = \"external\"\n",
            "address = \"::\"\n",
            "advertised = \"2001:db8::5\"\n",
        );
        let config = FileConfig::parse_toml(toml).expect("valid interface array");
        assert_eq!(config.default_interface.as_deref(), Some("external"));
        assert_eq!(config.interface.len(), 3);
        assert_eq!(config.interface[0].name, "internal");
        assert_eq!(
            config.interface[0].address,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
        );
        assert_eq!(config.interface[0].advertised, None);
        assert_eq!(config.interface[1].name, "external");
        assert_eq!(
            config.interface[1].advertised,
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
        );
        assert!(config.interface[2].address.is_ipv6());
    }

    /// A mistyped key inside an `[[interface]]` table is rejected (`deny_unknown_fields`).
    #[test]
    fn unknown_interface_key_is_rejected() {
        let toml = concat!(
            "[[interface]]\n",
            "name = \"x\"\n",
            "address = \"10.0.0.1\"\n",
            "advertize = \"203.0.113.5\"\n", // typo of `advertised`
        );
        assert!(FileConfig::parse_toml(toml).is_err());
    }

    /// An empty file is valid and yields all-`None` (every key falls through to the CLI default).
    #[test]
    fn empty_file_is_all_none() {
        let config = FileConfig::parse_toml("").expect("empty TOML is valid");
        assert_eq!(config, FileConfig::default());
    }

    /// A partial file only sets the keys it lists; the rest stay `None`.
    #[test]
    fn partial_file_leaves_unset_keys_none() {
        let config = FileConfig::parse_toml("max_control_rps = 1000\n").expect("valid");
        assert_eq!(config.max_control_rps, Some(1000));
        assert_eq!(config.control, None);
        assert_eq!(config.metrics_addr, None);
    }

    /// Precedence for a defaulted flag: explicit CLI beats the file, the file beats the default, and
    /// a defaulted (non-explicit) CLI value never masks the file.
    #[test]
    fn defaulted_precedence_cli_over_file_over_default() {
        // Operator typed `--max-control-rps 900`: CLI wins over the file's 500.
        assert_eq!(resolve_defaulted(900u64, true, Some(500), 300), 900);
        // Operator did not pass the flag: the file's 500 wins over the default 300.
        assert_eq!(resolve_defaulted(300u64, false, Some(500), 300), 500);
        // Neither CLI nor file set it: fall through to the default.
        assert_eq!(resolve_defaulted(300u64, false, None, 300), 300);
    }

    /// Precedence for an optional flag: the CLI value wins; otherwise the file value; else `None`.
    #[test]
    fn optional_precedence_cli_over_file() {
        let cli = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)));
        let file = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 2)));
        assert_eq!(resolve_optional(cli, file), cli);
        assert_eq!(resolve_optional(None, file), file);
        assert_eq!(resolve_optional::<SocketAddr>(None, None), None);
    }

    /// Malformed TOML is a clean `Err`, never a panic (syntactically broken body).
    #[test]
    fn malformed_toml_is_a_clean_error() {
        let result = FileConfig::parse_toml("control = \"not a socket addr\"\n");
        assert!(result.is_err(), "bad socket address must error, not panic");

        let syntax = FileConfig::parse_toml("this is not = = toml\n");
        assert!(syntax.is_err(), "broken TOML syntax must error, not panic");
    }

    /// An unknown/mistyped key is rejected (`deny_unknown_fields`) so a config typo is loud.
    #[test]
    fn zero_relay_threads_is_refused_in_the_file() {
        assert_eq!(
            FileConfig::parse_yaml("relay_threads: 4\n")
                .expect("four")
                .relay_threads,
            std::num::NonZeroUsize::new(4)
        );
        assert!(
            FileConfig::parse_yaml("relay_threads: 0\n").is_err(),
            "a relay with no threads relays nothing"
        );
    }

    #[test]
    fn unknown_key_is_rejected() {
        let result = FileConfig::parse_toml("relay_bind_up = \"127.0.0.1\"\n");
        assert!(result.is_err(), "typo'd key must error, not be ignored");
    }

    /// The shipped `config.example.yaml` parses against the live schema — guards the example and the
    /// [`FileConfig`] struct from drifting apart (a documented key that no longer exists, or a bad
    /// value, fails here). With every non-`control` key commented out, only `control` is set.
    #[test]
    fn shipped_example_config_parses() {
        let example = include_str!("../config.example.yaml");
        let config = FileConfig::parse_yaml(example).expect("config.example.yaml must parse");
        assert_eq!(
            config.control,
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 8080)))
        );
    }

    /// The lawful-interception keys parse into [`FileConfig`]. `deny_unknown_fields` means a typo'd
    /// key is a loud startup error, so this also guards the documented names in the example file.
    #[test]
    fn lawful_interception_keys_parse() {
        let config = FileConfig::parse_toml(concat!(
            "x3_client_cert = \"/etc/siphon-rtp/li/client.pem\"\n",
            "x3_client_key = \"/etc/siphon-rtp/li/client.key\"\n",
            "x3_ca = \"/etc/siphon-rtp/li/mdf-ca.pem\"\n",
            "x3_network_function_id = \"siphon-rtp-sbc-01\"\n",
            "x3_interception_point_id = \"media-relay-a\"\n",
            "x3_buffer_packets = 20000\n",
            "x3_keepalive_secs = 30\n",
        ))
        .expect("x3 keys parse");
        assert_eq!(
            config.x3_client_cert.as_deref(),
            Some(Path::new("/etc/siphon-rtp/li/client.pem"))
        );
        assert_eq!(
            config.x3_ca.as_deref(),
            Some(Path::new("/etc/siphon-rtp/li/mdf-ca.pem"))
        );
        assert_eq!(
            config.x3_network_function_id.as_deref(),
            Some("siphon-rtp-sbc-01")
        );
        assert_eq!(config.x3_buffer_packets, Some(20_000));
        assert_eq!(config.x3_keepalive_secs, Some(30));
    }

    /// The pcap spool keys parse the same from YAML and from the deprecated TOML.
    #[test]
    fn pcap_spool_keys_parse_identically_from_yaml_and_toml() {
        let yaml = FileConfig::parse_yaml(concat!(
            "pcap_spool_dir: /var/spool/siphon-rtp\n",
            "pcap_layout: \"%Y/%j\"\n",
            "pcap_max_age_secs: 3600\n",
            "pcap_max_total_bytes: 1048576\n",
            "pcap_sweep_interval_secs: 60\n",
            "pcap_buffer_packets: 512\n",
            "pcap_audio_max: full\n",
        ))
        .expect("yaml parses");
        let toml = FileConfig::parse_toml(concat!(
            "pcap_spool_dir = \"/var/spool/siphon-rtp\"\n",
            "pcap_layout = \"%Y/%j\"\n",
            "pcap_max_age_secs = 3600\n",
            "pcap_max_total_bytes = 1048576\n",
            "pcap_sweep_interval_secs = 60\n",
            "pcap_buffer_packets = 512\n",
            "pcap_audio_max = \"full\"\n",
        ))
        .expect("toml parses");
        assert_eq!(yaml, toml);
        assert_eq!(
            yaml.pcap_spool_dir.as_deref(),
            Some(Path::new("/var/spool/siphon-rtp"))
        );
        assert_eq!(yaml.pcap_layout.as_deref(), Some("%Y/%j"));
        assert_eq!(yaml.pcap_max_age_secs, Some(3600));
        assert_eq!(yaml.pcap_audio_max.as_deref(), Some("full"));
    }

    /// A real on-disk file is read and parsed by [`FileConfig::load`] (the filesystem path, not just
    /// the string core).
    #[test]
    fn loads_from_a_real_file() {
        let directory = write_config(
            "config.yaml",
            "control: \"127.0.0.1:9000\"\nmax_control_rps: 42\n",
        );
        let config =
            FileConfig::load(&directory.path().join("config.yaml")).expect("on-disk file loads");
        assert_eq!(
            config.control,
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 9000)))
        );
        assert_eq!(config.max_control_rps, Some(42));
    }

    /// A real on-disk file with malformed YAML is a clean [`ConfigError::Parse`], not a panic.
    #[test]
    fn malformed_on_disk_file_yields_parse_error() {
        let directory = write_config("config.yaml", "control: [unclosed\n");
        let error = FileConfig::load(&directory.path().join("config.yaml"))
            .expect_err("broken file must error");
        assert!(matches!(error, ConfigError::Parse { .. }));
    }

    /// `ConfigError::Read` is produced (not a panic) when the file does not exist, and its `Display`
    /// names the path.
    #[test]
    fn missing_file_yields_read_error() {
        let path = Path::new("/nonexistent/siphon-rtp/does-not-exist.yaml");
        let error = FileConfig::load(path).expect_err("missing file must error");
        assert!(matches!(error, ConfigError::Read { .. }));
        assert!(error.to_string().contains("does-not-exist.yaml"));
    }

    /// The lines of the shipped example that set a key once uncommented, as `(key, value)`. A line is
    /// a commented key when it reads `# key: value` with a lowercase snake_case key.
    fn commented_example_keys() -> Vec<(String, String)> {
        include_str!("../config.example.yaml")
            .lines()
            .filter_map(|line| {
                let rest = line.strip_prefix("# ")?;
                let (key, value) = rest.split_once(": ")?;
                let is_key = !key.is_empty()
                    && key
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
                is_key.then(|| (key.to_string(), value.to_string()))
            })
            .collect()
    }

    /// Every key the example documents parses to the same [`FileConfig`] from YAML (`key: value`) and
    /// from TOML (`key = value`): one struct, two deserializers, no drift between them.
    #[test]
    fn every_documented_key_parses_identically_from_yaml_and_toml() {
        let keys = commented_example_keys();
        assert!(
            keys.len() > 50,
            "the example documents the keys: {}",
            keys.len()
        );
        let mut seen = std::collections::HashSet::new();
        for (key, value) in &keys {
            if !seen.insert(key.clone()) {
                continue;
            }
            let from_yaml = FileConfig::parse_yaml(&format!("{key}: {value}\n"))
                .unwrap_or_else(|error| panic!("{key}: {value} as YAML: {error}"));
            let from_toml = FileConfig::parse_toml(&format!("{key} = {value}\n"))
                .unwrap_or_else(|error| panic!("{key} = {value} as TOML: {error}"));
            assert_eq!(from_yaml, from_toml, "{key}");
            assert_ne!(from_yaml, FileConfig::default(), "{key} set nothing");
        }
    }

    /// The whole example, every key uncommented at once, is one document in either format.
    #[test]
    fn the_example_with_every_key_set_is_the_same_document_in_both_formats() {
        let mut seen = std::collections::HashSet::new();
        let (mut yaml, mut toml) = (String::new(), String::new());
        for (key, value) in commented_example_keys() {
            if seen.insert(key.clone()) {
                yaml.push_str(&format!("{key}: {value}\n"));
                toml.push_str(&format!("{key} = {value}\n"));
            }
        }
        assert_eq!(
            FileConfig::parse_yaml(&yaml).expect("yaml"),
            FileConfig::parse_toml(&toml).expect("toml")
        );
    }

    #[test]
    fn interfaces_are_a_list_in_yaml_and_an_array_of_tables_in_toml() {
        let yaml = concat!(
            "interface:\n",
            "  - name: internal\n",
            "    address: \"10.0.0.1\"\n",
            "  - name: external\n",
            "    address: \"0.0.0.0\"\n",
            "    advertised: \"203.0.113.5\"\n",
        );
        let toml = concat!(
            "[[interface]]\nname = \"internal\"\naddress = \"10.0.0.1\"\n",
            "[[interface]]\nname = \"external\"\naddress = \"0.0.0.0\"\n",
            "advertised = \"203.0.113.5\"\n",
        );
        let from_yaml = FileConfig::parse_yaml(yaml).expect("yaml");
        assert_eq!(from_yaml.interface.len(), 2);
        assert_eq!(from_yaml, FileConfig::parse_toml(toml).expect("toml"));
    }

    #[test]
    fn an_unknown_yaml_key_is_refused_like_an_unknown_toml_key() {
        assert!(FileConfig::parse_yaml("contrl: \"127.0.0.1:8080\"\n").is_err());
        assert!(FileConfig::parse_toml("contrl = \"127.0.0.1:8080\"\n").is_err());
        let nested = "interface:\n  - name: a\n    address: \"10.0.0.1\"\n    colour: red\n";
        assert!(FileConfig::parse_yaml(nested).is_err());
    }

    fn write_config(name: &str, text: &str) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(directory.path().join(name), text).expect("write");
        directory
    }

    #[test]
    fn the_extension_picks_the_parser() {
        for (name, text, format) in [
            ("config.yaml", "max_control_rps: 42\n", ConfigFormat::Yaml),
            ("config.yml", "max_control_rps: 42\n", ConfigFormat::Yaml),
            ("CONFIG.YAML", "max_control_rps: 42\n", ConfigFormat::Yaml),
            ("config.toml", "max_control_rps = 42\n", ConfigFormat::Toml),
        ] {
            let directory = write_config(name, text);
            let (config, found) =
                FileConfig::load_with_format(&directory.path().join(name)).expect(name);
            assert_eq!(config.max_control_rps, Some(42), "{name}");
            assert_eq!(found, format, "{name}");
        }
        // The wrong parser for the extension is a parse error, not a silent success.
        let directory = write_config("config.yaml", "max_control_rps = 42\n");
        assert!(matches!(
            FileConfig::load(&directory.path().join("config.yaml")),
            Err(ConfigError::Parse { .. })
        ));
    }

    #[test]
    fn an_unknown_extension_is_refused_naming_the_file_and_the_formats() {
        for name in ["config.json", "config.conf", "config"] {
            let directory = write_config(name, "max_control_rps: 42\n");
            let path = directory.path().join(name);
            let error = FileConfig::load(&path).expect_err(name);
            assert!(
                matches!(error, ConfigError::UnsupportedFormat { .. }),
                "{name}"
            );
            let text = error.to_string();
            assert!(text.contains(name) && text.contains(".yaml"), "{text}");
        }
    }

    /// A tracing writer that keeps what it is given, so a test can read the warning.
    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("capture").extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
        type Writer = Captured;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    fn logged(run: impl FnOnce()) -> String {
        let captured = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(captured.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, run);
        let bytes = captured.0.lock().expect("capture").clone();
        String::from_utf8(bytes).expect("utf8")
    }

    #[test]
    fn a_toml_config_warns_that_it_is_deprecated_and_names_the_yaml_file() {
        let path = Path::new("/etc/siphon-rtp/config.toml");
        let output = logged(|| ConfigFormat::Toml.warn_if_deprecated(path));
        assert!(output.contains("WARN"), "{output}");
        assert!(output.contains("/etc/siphon-rtp/config.toml"), "{output}");
        assert!(output.contains("/etc/siphon-rtp/config.yaml"), "{output}");
        assert!(output.contains("deprecated"), "{output}");
    }

    #[test]
    fn a_yaml_config_does_not_warn() {
        let path = Path::new("/etc/siphon-rtp/config.yaml");
        let output = logged(|| ConfigFormat::Yaml.warn_if_deprecated(path));
        assert!(output.is_empty(), "{output}");
    }

    #[test]
    fn loading_a_toml_file_through_load_warns() {
        let directory = write_config("config.toml", "max_control_rps = 1\n");
        let path = directory.path().join("config.toml");
        let output = logged(|| {
            FileConfig::load(&path).expect("loads");
        });
        assert!(output.contains("deprecated"), "{output}");
    }
}
