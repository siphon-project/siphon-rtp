//! The daemon's built-in TURN server: startup resolution of its realm and secret, its
//! configuration, and spawning its listeners.
//!
//! The realm and the `static-auth-secret` (coturn's `use-auth-secret` REST profile) are resolved
//! once, before anything binds, so a half-configured server is a refused start instead of a TURN
//! server that silently stays off.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use siphon_rtp_datapath::{Datapath, RxPacket};
use siphon_rtp_turn::{
    tls, ClusterPeer, ClusterPeerError, ClusterPeerSpec, NoFastPath, OwnMediaEndpoints,
    PeerIpPolicy, PeerMode, SystemUnixClock, Turn, TurnConfig,
};
use tokio::net::{TcpListener, UdpSocket};

use crate::daemon::RunConfig;
use crate::Engine;

/// Environment variable carrying the TURN realm (`--turn-realm`, config key `turn_realm`).
pub(crate) const TURN_REALM_ENV: &str = "SIPHON_RTP_TURN_REALM";

/// Environment variable carrying the TURN static-auth-secret directly.
pub(crate) const TURN_SECRET_ENV: &str = "SIPHON_RTP_TURN_SECRET";

/// Environment variable naming a file that holds the TURN static-auth-secret, the `*_FILE`
/// convention for a container whose secrets live on a volume (no shell wrapper to read them).
pub(crate) const TURN_SECRET_FILE_ENV: &str = "SIPHON_RTP_TURN_SECRET_FILE";

/// Environment variable carrying the TURN peer mode (`--turn-peers`, config key `turn_peers`).
pub(crate) const TURN_PEERS_ENV: &str = "SIPHON_RTP_TURN_PEERS";

/// Environment variable carrying the proxy networks (`--turn-proxy-protocol-from`, config key
/// `turn_proxy_protocol_from`), comma separated.
pub(crate) const TURN_PROXY_PROTOCOL_FROM_ENV: &str = "SIPHON_RTP_TURN_PROXY_PROTOCOL_FROM";

/// Environment variable carrying the cluster media peers (`--turn-cluster-peers`, config key
/// `turn_cluster_peers`), comma-separated.
pub(crate) const TURN_CLUSTER_PEERS_ENV: &str = "SIPHON_RTP_TURN_CLUSTER_PEERS";

/// Environment variable carrying how long a retired TURN tag stays taken (`--turn-tag-retention`,
/// config key `turn_tag_retention`).
pub(crate) const TURN_TAG_RETENTION_ENV: &str = "SIPHON_RTP_TURN_TAG_RETENTION";

/// How long a retired TURN tag stays taken when nothing is configured: one day, in seconds.
pub const DEFAULT_TURN_TAG_RETENTION_SECS: u64 = 86_400;

/// A TURN tag retention as the config file writes it: a number of seconds or a duration string.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(untagged)]
pub enum TurnTagRetention {
    /// Seconds.
    Seconds(u64),
    /// `<n>`, `<n>s`, `<n>m`, `<n>h` or `<n>d`.
    Text(String),
}

impl TurnTagRetention {
    /// The value as the flag and the environment spell it.
    #[must_use]
    pub fn into_text(self) -> String {
        match self {
            Self::Seconds(seconds) => seconds.to_string(),
            Self::Text(text) => text,
        }
    }
}

/// Parse a retention: whole seconds, or a number with a unit `s`, `m`, `h` or `d`. Zero, an empty
/// value, an unknown unit or an overflow is refused.
///
/// # Errors
/// [`TurnServerSettingsError::TagRetention`] naming the value.
pub fn parse_turn_tag_retention(text: &str) -> Result<u64, TurnServerSettingsError> {
    let invalid = || TurnServerSettingsError::TagRetention {
        value: text.to_string(),
    };
    let trimmed = text.trim();
    let (digits, unit) = match trimmed.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((index, _)) => trimmed.split_at(index),
        None => (trimmed, "s"),
    };
    let multiplier: u64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => return Err(invalid()),
    };
    let seconds = digits
        .parse::<u64>()
        .ok()
        .and_then(|count| count.checked_mul(multiplier))
        .filter(|seconds| *seconds > 0)
        .ok_or_else(invalid)?;
    Ok(seconds)
}

/// The tag retention in seconds: the flag or config key, else `SIPHON_RTP_TURN_TAG_RETENTION`, else
/// a day. Checked at every start, whether or not TURN is on, because the engine holds it.
pub(crate) fn turn_tag_retention_for(settings: &RunConfig) -> Result<u64, TurnServerSettingsError> {
    let environment = env_value(TURN_TAG_RETENTION_ENV)?;
    match settings
        .turn_tag_retention
        .as_deref()
        .or(environment.as_deref())
    {
        Some(text) => parse_turn_tag_retention(text),
        None => Ok(DEFAULT_TURN_TAG_RETENTION_SECS),
    }
}

/// Which peers the built-in TURN server relays to (`--turn-peers`, RFC 8656 §21).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TurnPeers {
    /// Only this node's own media: a permission or channel toward any other peer is refused with 403
    /// and every relayed datagram must reach or come from a live media endpoint. The default.
    #[default]
    OwnMedia,
    /// The anti-SSRF denylist: every public peer is allowed. A general-purpose relay.
    Denylist,
}

impl TurnPeers {
    /// The spelling the flag, the config key and the environment variable take.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            TurnPeers::OwnMedia => "own-media",
            TurnPeers::Denylist => "denylist",
        }
    }
}

impl std::str::FromStr for TurnPeers {
    type Err = TurnServerSettingsError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "own-media" => Ok(TurnPeers::OwnMedia),
            "denylist" => Ok(TurnPeers::Denylist),
            other => Err(TurnServerSettingsError::UnknownPeers {
                value: other.to_string(),
            }),
        }
    }
}

/// Why the TURN server's realm and secret were refused at startup.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TurnServerSettingsError {
    /// A secret from the environment and a secret file at once.
    #[error(
        "both {TURN_SECRET_ENV} and a TURN secret file ({path}) are set; pick one, refusing to \
         guess which secret the TURN server should authenticate with"
    )]
    SecretAndFile {
        /// The secret file.
        path: String,
    },
    /// The secret file could not be read.
    #[error("cannot read TURN secret file {path}: {reason}")]
    UnreadableSecretFile {
        /// The secret file.
        path: String,
        /// The I/O error.
        reason: String,
    },
    /// The secret file holds nothing but whitespace.
    #[error("TURN secret file {path} is empty; remove the option to run without the TURN server")]
    EmptySecretFile {
        /// The secret file.
        path: String,
    },
    /// `SIPHON_RTP_TURN_SECRET` is set to the empty string.
    #[error(
        "{TURN_SECRET_ENV} is set but empty; an empty secret would let anyone mint credentials, \
         unset it to run without the TURN server"
    )]
    EmptySecret,
    /// An environment variable holds a value that is not Unicode.
    #[error("environment variable {name} is not valid Unicode")]
    NotUnicode {
        /// The variable (its value is never printed).
        name: &'static str,
    },
    /// A realm without a secret.
    #[error(
        "a TURN realm is set (--turn-realm, turn_realm or {TURN_REALM_ENV}) but no secret is: \
         give {TURN_SECRET_ENV} or --turn-secret-file, or remove the realm to run without TURN"
    )]
    RealmWithoutSecret,
    /// A secret without a realm.
    #[error(
        "a TURN secret is set ({TURN_SECRET_ENV} or --turn-secret-file) but no realm is: give \
         --turn-realm, turn_realm or {TURN_REALM_ENV}, or remove the secret to run without TURN"
    )]
    SecretWithoutRealm,
    /// `SIPHON_RTP_TURN_PEERS` (or a peer mode given as text) is neither spelling.
    #[error("unknown TURN peer mode {value:?}: expected own-media or denylist ({TURN_PEERS_ENV})")]
    UnknownPeers {
        /// The offending value.
        value: String,
    },
    /// A proxy network that is not an address or a CIDR block, or trusts every source.
    #[error("invalid TURN proxy network ({TURN_PROXY_PROTOCOL_FROM_ENV} / --turn-proxy-protocol-from): {0}")]
    ProxyNetworks(#[from] siphon_rtp_turn::ProxyNetworkError),
    /// A proxy network list with no listener that could receive a PROXY protocol header.
    #[error(
        "--turn-proxy-protocol-from is set but neither --turn-tcp nor --turn-tls is: the header \
         only exists on the stream listeners, so the option would do nothing"
    )]
    ProxyNetworksWithoutStreamListener,
    /// `--turn-permit-private-peers` widens the denylist, which own-media does not consult.
    #[error(
        "--turn-permit-private-peers only applies to the denylist: set --turn-peers denylist \
         (turn_peers: denylist, {TURN_PEERS_ENV}=denylist) to keep it, or drop the flag; refusing \
         to ignore it silently"
    )]
    PermitPrivatePeersWithOwnMedia,
    /// A cluster peer entry that is malformed or unbounded (RFC 8656 §21).
    #[error("--turn-cluster-peers: {0}")]
    ClusterPeer(#[from] ClusterPeerError),
    /// A TURN tag retention that is zero, empty, overflows or has an unknown unit.
    #[error(
        "invalid TURN tag retention {value:?} ({TURN_TAG_RETENTION_ENV} / --turn-tag-retention): \
         expected a positive number of seconds or <n>s, <n>m, <n>h, <n>d"
    )]
    TagRetention {
        /// The offending value.
        value: String,
    },
    /// `--turn-cluster-peers` beside the denylist, which never consults it.
    #[error(
        "--turn-cluster-peers only applies to --turn-peers own-media: the denylist never consults \
         the list, so it would look like a restriction that is not applied; set own-media (the \
         default) or drop the list; refusing to ignore it silently"
    )]
    ClusterPeersWithDenylist,
    /// A quota or lifetime option that cannot work.
    #[error(transparent)]
    Limits(#[from] crate::turn_limits::TurnLimitsError),
}

/// The realm and secret the built-in TURN server authenticates REST credentials against.
#[derive(Clone, PartialEq, Eq)]
pub struct TurnCredentials {
    /// The realm advertised in the 401 challenge (RFC 8656 §7.2).
    pub realm: String,
    /// The static-auth-secret the time-limited credentials are an HMAC of.
    pub secret: Vec<u8>,
}

impl std::fmt::Debug for TurnCredentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TurnCredentials")
            .field("realm", &self.realm)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Resolve the built-in TURN server's credentials: `realm` and `secret_file` are the already
/// merged flag-or-config values, with `SIPHON_RTP_TURN_REALM` / `SIPHON_RTP_TURN_SECRET_FILE` as
/// the fallback, and `SIPHON_RTP_TURN_SECRET` the direct form of the secret.
///
/// TURN is on when a realm **and** a secret are present, off when neither is. Anything in between
/// is a fatal startup error: it used to leave the server silently off, which a deployment finds
/// out about when the first browser fails to allocate.
///
/// Both a secret in the environment and a secret file is refused rather than preferring one, for
/// the reason the control secret does the same: they would be different secrets in every case worth
/// worrying about. One trailing newline (and any other surrounding whitespace) is trimmed from the
/// file; an empty file is refused rather than read as "no secret".
pub(crate) fn resolve_turn_credentials(
    realm: Option<&str>,
    secret_file: Option<&Path>,
) -> Result<Option<TurnCredentials>, TurnServerSettingsError> {
    let realm = match realm {
        Some(realm) => Some(realm.to_string()),
        None => env_value(TURN_REALM_ENV)?,
    }
    .filter(|value| !value.is_empty());
    // Set-but-empty counts as set, as it does for the control secret: an empty secret beside a file
    // is a conflict, and on its own an empty secret, never "TURN off".
    let from_env = env_value(TURN_SECRET_ENV)?;
    let path: Option<PathBuf> = match secret_file {
        Some(path) => Some(path.to_path_buf()),
        None => env_value(TURN_SECRET_FILE_ENV)?
            .filter(|value| !value.is_empty())
            .map(PathBuf::from),
    };
    let secret = match (path, from_env) {
        (Some(path), Some(_)) => {
            return Err(TurnServerSettingsError::SecretAndFile {
                path: path.display().to_string(),
            })
        }
        (Some(path), None) => Some(read_secret_file(&path)?),
        (None, Some(secret)) if secret.is_empty() => {
            return Err(TurnServerSettingsError::EmptySecret)
        }
        (None, secret) => secret,
    };
    match (realm, secret) {
        (None, None) => Ok(None),
        (Some(realm), Some(secret)) => Ok(Some(TurnCredentials {
            realm,
            secret: secret.into_bytes(),
        })),
        (Some(_), None) => Err(TurnServerSettingsError::RealmWithoutSecret),
        (None, Some(_)) => Err(TurnServerSettingsError::SecretWithoutRealm),
    }
}

/// [`resolve_turn_credentials`] over the merged flag-and-config-file options of `settings`.
pub(crate) fn turn_credentials_for(
    settings: &RunConfig,
) -> Result<Option<TurnCredentials>, TurnServerSettingsError> {
    resolve_turn_credentials(
        settings.turn_realm.as_deref(),
        settings.turn_secret_file.as_deref(),
    )
}

/// Everything about the TURN settings that can refuse the start: the realm and secret, and, when
/// TURN is on, the peer mode (an unknown spelling, or the private-peer flag beside own-media) and
/// the quotas and lifetime cap (a zero, a lifetime under the RFC default). Those mean nothing
/// without TURN, so they are not checked then.
pub(crate) fn turn_startup_settings(
    settings: &RunConfig,
) -> Result<Option<TurnCredentials>, TurnServerSettingsError> {
    let credentials = turn_credentials_for(settings)?;
    turn_tag_retention_for(settings)?;
    if credentials.is_some() {
        let peers = turn_peers_for(settings)?;
        turn_cluster_peers_for(settings, peers)?;
        turn_limits_for(settings)?;
    }
    Ok(credentials)
}

/// The value of environment variable `name`: `None` when unset. A value that is not Unicode is a
/// startup error that names the variable and never prints the value, which may be the secret.
fn env_value(name: &'static str) -> Result<Option<String>, TurnServerSettingsError> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(TurnServerSettingsError::NotUnicode { name }),
    }
}

/// Read and trim the secret file.
fn read_secret_file(path: &Path) -> Result<String, TurnServerSettingsError> {
    let contents = std::fs::read_to_string(path).map_err(|error| {
        TurnServerSettingsError::UnreadableSecretFile {
            path: path.display().to_string(),
            reason: error.to_string(),
        }
    })?;
    let secret = contents.trim();
    if secret.is_empty() {
        return Err(TurnServerSettingsError::EmptySecretFile {
            path: path.display().to_string(),
        });
    }
    Ok(secret.to_string())
}

/// The peer mode: `configured` (the flag or the config key) wins over `SIPHON_RTP_TURN_PEERS`, which
/// wins over the default, own-media (RFC 8656 §21). `--turn-permit-private-peers` widens only the
/// denylist, so it with own-media is a startup error instead of a flag that does nothing.
pub(crate) fn resolve_turn_peers(
    configured: Option<TurnPeers>,
    environment: Option<&str>,
    permit_private_peers: bool,
) -> Result<TurnPeers, TurnServerSettingsError> {
    let peers = match (configured, environment) {
        (Some(peers), _) => peers,
        (None, Some(text)) => text.parse()?,
        (None, None) => TurnPeers::default(),
    };
    if peers == TurnPeers::OwnMedia && permit_private_peers {
        return Err(TurnServerSettingsError::PermitPrivatePeersWithOwnMedia);
    }
    Ok(peers)
}

/// The proxy networks: `configured` (the flag or the config key) wins over the environment variable,
/// which wins over none. A list with no TCP or TLS listener is a startup error, not a silent no-op.
pub(crate) fn resolve_proxy_networks(
    configured: &[String],
    environment: Option<&str>,
    has_stream_listener: bool,
) -> Result<siphon_rtp_turn::ProxyNetworks, TurnServerSettingsError> {
    let entries: Vec<&str> = if !configured.is_empty() {
        configured.iter().map(|entry| entry.trim()).collect()
    } else {
        environment
            .map(|text| {
                text.split(',')
                    .map(str::trim)
                    .filter(|entry| !entry.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    };
    let networks = siphon_rtp_turn::ProxyNetworks::parse(entries)?;
    if !networks.is_empty() && !has_stream_listener {
        return Err(TurnServerSettingsError::ProxyNetworksWithoutStreamListener);
    }
    Ok(networks)
}

/// [`resolve_turn_peers`] over the merged options of `settings` and the process environment.
pub(crate) fn turn_peers_for(settings: &RunConfig) -> Result<TurnPeers, TurnServerSettingsError> {
    let environment = env_value(TURN_PEERS_ENV)?;
    resolve_turn_peers(
        settings.turn_peers,
        environment.as_deref(),
        settings.turn_permit_private_peers,
    )
}

/// The cluster media peers: `configured` (the flag or the config key) wins over
/// `SIPHON_RTP_TURN_CLUSTER_PEERS` (comma-separated). An entry without a port range takes
/// `media_ports`, the engine's `--port-min` / `--port-max`; with neither the start is refused, so an
/// entry never means every port. Beside the denylist a non-empty list is refused, not ignored
/// (RFC 8656 §21).
pub(crate) fn resolve_turn_cluster_peers(
    configured: &[String],
    environment: Option<&str>,
    peers: TurnPeers,
    media_ports: Option<(u16, u16)>,
) -> Result<Vec<ClusterPeer>, TurnServerSettingsError> {
    let from_environment: Vec<String>;
    let entries: &[String] = if configured.is_empty() {
        from_environment = match environment {
            Some(text) if !text.trim().is_empty() => text.split(',').map(str::to_string).collect(),
            _ => Vec::new(),
        };
        &from_environment
    } else {
        configured
    };
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    if peers == TurnPeers::Denylist {
        return Err(TurnServerSettingsError::ClusterPeersWithDenylist);
    }
    entries
        .iter()
        .map(|entry| Ok(ClusterPeerSpec::parse(entry)?.resolve(media_ports)?))
        .collect()
}

/// [`resolve_turn_cluster_peers`] over the merged options of `settings` and the process environment.
pub(crate) fn turn_cluster_peers_for(
    settings: &RunConfig,
    peers: TurnPeers,
) -> Result<Vec<ClusterPeer>, TurnServerSettingsError> {
    let environment = env_value(TURN_CLUSTER_PEERS_ENV)?;
    let media_ports = settings.port_min.zip(settings.port_max);
    resolve_turn_cluster_peers(
        &settings.turn_cluster_peers,
        environment.as_deref(),
        peers,
        media_ports,
    )
}

/// The TURN quotas and lifetime cap of `settings`: flag, then config key, then environment.
pub(crate) fn turn_limits_for(
    settings: &RunConfig,
) -> Result<crate::turn_limits::TurnLimits, TurnServerSettingsError> {
    Ok(settings
        .turn_limits
        .resolve(&crate::turn_limits::process_environment)?)
}

/// The built-in TURN server's configuration for `settings`: the realm and secret, the advertised
/// relay address, and the peer denylist.
///
/// The peer mode ([`turn_peers_for`]) is own-media unless the operator chose the denylist. In
/// own-media the relay reaches this node's live media endpoints and nothing else (RFC 8656 §21,
/// docs/security-and-nat.md §11). In the denylist mode loopback, private, link-local and multicast
/// peers are refused, unless `--turn-permit-private-peers` is set, which lifts only the loopback and
/// private-range denials; the engine's own live media endpoints stay reachable either way (R3).
pub(crate) fn turn_config(
    realm: String,
    secret: Vec<u8>,
    settings: &RunConfig,
    own_media: Arc<dyn OwnMediaEndpoints>,
) -> Result<TurnConfig, TurnServerSettingsError> {
    let peers = turn_peers_for(settings)?;
    let limits = turn_limits_for(settings)?;
    let mut config = TurnConfig::new(realm, secret);
    limits.apply(&mut config)?;
    config.own_media_endpoints = Some(own_media);
    config.relay_address = settings.turn_relay_ip;
    config.proxy_protocol_from = resolve_proxy_networks(
        &settings.turn_proxy_protocol_from,
        env_value(TURN_PROXY_PROTOCOL_FROM_ENV)?.as_deref(),
        settings.turn_tcp.is_some() || settings.turn_tls.is_some(),
    )?;
    config.cluster_peers = turn_cluster_peers_for(settings, peers)?;
    if !config.cluster_peers.is_empty() {
        tracing::info!(
            cluster_peers = ?config.cluster_peers,
            "TURN relays to the other cluster nodes' media as well as this node's own \
             (--turn-cluster-peers, RFC 8656 §21)"
        );
    }
    config.peer_mode = match peers {
        TurnPeers::OwnMedia => PeerMode::OwnMedia,
        TurnPeers::Denylist => PeerMode::Denylist,
    };
    if peers == TurnPeers::Denylist {
        tracing::warn!(
            "--turn-peers denylist: the TURN server relays to any public peer, so one valid \
             credential makes this node a general-purpose UDP relay (RFC 8656 §21); the default, \
             own-media, relays only to this node's own media"
        );
    }
    if settings.turn_permit_private_peers {
        config.denied_peers = PeerIpPolicy {
            deny_loopback: false,
            deny_private: false,
            ..PeerIpPolicy::default()
        };
        tracing::warn!(
            "--turn-permit-private-peers: the TURN server will relay to loopback and private \
             peers, which weakens the anti-SSRF default (RFC 8656 §21, security-and-nat.md §11 \
             R3). Never enable it on a server reachable by untrusted clients."
        );
    }
    Ok(config)
}

/// Build and start the TURN server for the resolved `credentials`,
/// spawning whichever of the UDP/TCP/TLS listeners are configured. Returns `None` when TURN is off.
/// Generic over the datapath backend so TURN shares whichever one the daemon selected.
pub(crate) async fn spawn_turn<D>(
    datapath: Arc<D>,
    settings: &RunConfig,
    credentials: Option<TurnCredentials>,
    engine: &Engine<D>,
) -> Result<(Option<Turn>, Option<flume::Sender<RxPacket>>), Box<dyn std::error::Error>>
where
    D: Datapath + Clone + Send + 'static,
{
    let Some(TurnCredentials { realm, secret }) = credentials else {
        return Ok((None, None));
    };

    let config = turn_config(
        realm.clone(),
        secret,
        settings,
        engine.own_media_endpoints(),
    )?;
    let peer_mode = config.peer_mode;
    let proxy_networks_empty = config.proxy_protocol_from.is_empty();
    // TURN's relay packets are fed by the redirect dispatcher (it shares datapath.rx() with the SRTP
    // bridge), not drained by TURN directly. Drop-newest on a full mailbox — late media is worthless.
    let (relay_tx, relay_rx) = flume::bounded(2048);
    let turn = Turn::spawn_with_relay_source(
        datapath,
        config,
        Arc::new(SystemUnixClock),
        Box::new(NoFastPath),
        relay_rx,
    )?;
    engine.metrics().attach_turn(turn.metrics());
    tracing::info!(realm, turn_peers = ?peer_mode, "TURN server enabled (coturn replacement)");
    if !proxy_networks_empty {
        tracing::info!(
            "TURN TCP and TLS connections from the configured proxy networks must open with a \
             PROXY protocol header"
        );
    }

    if let Some(addr) = settings.turn_udp {
        let socket = UdpSocket::bind(addr).await?;
        tracing::info!(turn_udp = %addr, "TURN UDP listening");
        let turn = turn.clone();
        tokio::spawn(async move {
            let _ = turn.serve_udp(socket).await;
        });
    }
    if let Some(addr) = settings.turn_tcp {
        let tcp = TcpListener::bind(addr).await?;
        tracing::info!(turn_tcp = %addr, "TURN TCP listening");
        let turn = turn.clone();
        tokio::spawn(async move {
            let _ = turn.serve_tcp(tcp).await;
        });
    }
    if let Some(addr) = settings.turn_tls {
        let (Some(cert), Some(key)) = (&settings.turn_tls_cert, &settings.turn_tls_key) else {
            return Err("turns: (--turn-tls) requires --turn-tls-cert and --turn-tls-key".into());
        };
        tls::install_crypto_provider();
        let acceptor = tls::acceptor_from_pem(cert, key)?;
        let tls_listener = TcpListener::bind(addr).await?;
        tracing::info!(turn_tls = %addr, "TURN TLS listening");
        let turn = turn.clone();
        tokio::spawn(async move {
            let _ = turn.serve_tls(tls_listener, acceptor).await;
        });
    }

    if settings.turn_udp.is_none() && settings.turn_tcp.is_none() && settings.turn_tls.is_none() {
        tracing::warn!(
            "TURN is configured but no --turn-udp/--turn-tcp/--turn-tls listener was given"
        );
    }
    Ok((Some(turn), Some(relay_tx)))
}

#[cfg(test)]
mod tests {
    use super::{
        resolve_proxy_networks, resolve_turn_cluster_peers, resolve_turn_credentials,
        resolve_turn_peers, TurnPeers, TurnServerSettingsError, TURN_REALM_ENV, TURN_SECRET_ENV,
        TURN_SECRET_FILE_ENV,
    };
    use siphon_rtp_turn::ClusterPeerError;

    fn entries(list: &[&str]) -> Vec<String> {
        list.iter().map(|entry| entry.to_string()).collect()
    }

    #[test]
    fn a_tag_retention_is_seconds_or_a_number_with_a_unit() {
        use super::parse_turn_tag_retention as parse;
        assert_eq!(parse("90").expect("seconds"), 90);
        assert_eq!(parse("90s").expect("s"), 90);
        assert_eq!(parse("15m").expect("m"), 900);
        assert_eq!(parse("24h").expect("h"), 86_400);
        assert_eq!(parse("2d").expect("d"), 172_800);
        assert_eq!(parse(" 5m ").expect("trimmed"), 300);
    }

    #[test]
    fn a_zero_empty_or_nonsense_tag_retention_is_refused() {
        use super::parse_turn_tag_retention as parse;
        for bad in [
            "",
            "0",
            "0h",
            "-5",
            "1w",
            "h",
            "1.5h",
            "ten",
            "1 h",
            "99999999999999999999d",
            "18446744073709551615d",
        ] {
            assert!(
                matches!(
                    parse(bad),
                    Err(TurnServerSettingsError::TagRetention { .. })
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn the_config_file_writes_a_retention_as_a_number_or_a_string() {
        use crate::config::FileConfig;
        let number = FileConfig::parse_yaml("turn_tag_retention: 3600\n").expect("number");
        assert_eq!(
            number.turn_tag_retention.map(|r| r.into_text()).as_deref(),
            Some("3600")
        );
        let text = FileConfig::parse_yaml("turn_tag_retention: 24h\n").expect("string");
        assert_eq!(
            text.turn_tag_retention.map(|r| r.into_text()).as_deref(),
            Some("24h")
        );
        assert_eq!(
            FileConfig::parse_yaml("{}\n")
                .expect("empty")
                .turn_tag_retention,
            None
        );
    }

    #[test]
    fn no_cluster_peers_is_the_default_and_needs_no_media_range() {
        let none = resolve_turn_cluster_peers(&[], None, TurnPeers::OwnMedia, None);
        assert_eq!(none.expect("empty").len(), 0);
        // The denylist is fine without a list, and an empty environment value is no list.
        assert!(
            resolve_turn_cluster_peers(&[], Some("  "), TurnPeers::Denylist, None)
                .expect("empty")
                .is_empty()
        );
    }

    #[test]
    fn the_cluster_peer_flag_wins_over_the_environment() {
        let peers = resolve_turn_cluster_peers(
            &entries(&["198.51.100.20:30000-30010"]),
            Some("203.0.113.5:40000-40010"),
            TurnPeers::OwnMedia,
            None,
        )
        .expect("flag");
        assert_eq!(peers.len(), 1);
        assert!(peers[0].contains("198.51.100.20:30005".parse().expect("endpoint")));
        assert!(!peers[0].contains("203.0.113.5:40005".parse().expect("endpoint")));
    }

    #[test]
    fn the_cluster_peer_environment_is_comma_separated_and_an_entry_takes_the_media_range() {
        let peers = resolve_turn_cluster_peers(
            &[],
            Some("198.51.100.20, [2001:db8::21]:50000-50010"),
            TurnPeers::OwnMedia,
            Some((30000, 30100)),
        )
        .expect("environment");
        assert_eq!(peers.len(), 2);
        assert!(peers[0].contains("198.51.100.20:30100".parse().expect("endpoint")));
        assert!(!peers[0].contains("198.51.100.20:30101".parse().expect("endpoint")));
        assert!(peers[1].contains("[2001:db8::21]:50005".parse().expect("endpoint")));
    }

    #[test]
    fn an_entry_without_ports_and_no_media_range_is_fatal() {
        let error = resolve_turn_cluster_peers(
            &entries(&["198.51.100.20"]),
            None,
            TurnPeers::OwnMedia,
            None,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            TurnServerSettingsError::ClusterPeer(ClusterPeerError::NoPortRange { .. })
        ));
    }

    #[test]
    fn a_malformed_cluster_entry_is_fatal_even_among_good_ones_and_even_empty_between_commas() {
        for environment in [
            "198.51.100.20:1-2,nonsense",
            "198.51.100.20:1-2,,198.51.100.21:1-2",
        ] {
            assert!(
                matches!(
                    resolve_turn_cluster_peers(&[], Some(environment), TurnPeers::OwnMedia, None),
                    Err(TurnServerSettingsError::ClusterPeer(_))
                ),
                "{environment}"
            );
        }
    }

    #[test]
    fn cluster_peers_beside_the_denylist_are_refused() {
        assert_eq!(
            resolve_turn_cluster_peers(
                &entries(&["198.51.100.20:30000-30010"]),
                None,
                TurnPeers::Denylist,
                None
            ),
            Err(TurnServerSettingsError::ClusterPeersWithDenylist)
        );
        assert_eq!(
            resolve_turn_cluster_peers(
                &[],
                Some("198.51.100.20:30000-30010"),
                TurnPeers::Denylist,
                None
            ),
            Err(TurnServerSettingsError::ClusterPeersWithDenylist)
        );
    }

    #[test]
    fn the_peer_mode_defaults_to_own_media() {
        assert_eq!(
            resolve_turn_peers(None, None, false),
            Ok(TurnPeers::OwnMedia)
        );
    }

    #[test]
    fn the_peer_mode_flag_wins_over_the_environment_which_wins_over_the_default() {
        assert_eq!(
            resolve_turn_peers(Some(TurnPeers::OwnMedia), Some("denylist"), false),
            Ok(TurnPeers::OwnMedia)
        );
        assert_eq!(
            resolve_turn_peers(None, Some("denylist"), false),
            Ok(TurnPeers::Denylist)
        );
        assert_eq!(
            resolve_turn_peers(None, Some("own-media"), false),
            Ok(TurnPeers::OwnMedia)
        );
    }

    #[test]
    fn an_unknown_peer_mode_in_the_environment_is_fatal() {
        for value in ["", "open", "Own-Media", "denylist "] {
            assert_eq!(
                resolve_turn_peers(None, Some(value), false),
                Err(TurnServerSettingsError::UnknownPeers {
                    value: value.to_string()
                }),
                "{value:?}"
            );
        }
    }

    #[test]
    fn the_private_peer_flag_needs_the_denylist() {
        assert_eq!(
            resolve_turn_peers(None, None, true),
            Err(TurnServerSettingsError::PermitPrivatePeersWithOwnMedia)
        );
        assert_eq!(
            resolve_turn_peers(Some(TurnPeers::Denylist), None, true),
            Ok(TurnPeers::Denylist)
        );
        assert_eq!(
            resolve_turn_peers(None, Some("denylist"), true),
            Ok(TurnPeers::Denylist)
        );
    }

    #[test]
    fn the_proxy_networks_flag_wins_over_the_environment() {
        let flag = vec!["192.0.2.0/24".to_string()];
        let networks = resolve_proxy_networks(&flag, Some("198.51.100.0/24"), true).unwrap();
        assert!(networks.contains("192.0.2.1".parse().unwrap()));
        assert!(!networks.contains("198.51.100.1".parse().unwrap()));
        let from_environment =
            resolve_proxy_networks(&[], Some("198.51.100.0/24, 2001:db8::/32 ,"), true).unwrap();
        assert!(from_environment.contains("198.51.100.1".parse().unwrap()));
        assert!(from_environment.contains("2001:db8::1".parse().unwrap()));
        assert!(resolve_proxy_networks(&[], None, false).unwrap().is_empty());
    }

    #[test]
    fn a_bad_or_unusable_proxy_network_list_is_a_startup_error() {
        let all = vec!["0.0.0.0/0".to_string()];
        assert!(matches!(
            resolve_proxy_networks(&all, None, true),
            Err(TurnServerSettingsError::ProxyNetworks(_))
        ));
        assert!(matches!(
            resolve_proxy_networks(&[], Some("not-an-address"), true),
            Err(TurnServerSettingsError::ProxyNetworks(_))
        ));
        let some = vec!["192.0.2.0/24".to_string()];
        assert_eq!(
            resolve_proxy_networks(&some, None, false),
            Err(TurnServerSettingsError::ProxyNetworksWithoutStreamListener)
        );
    }

    #[test]
    fn the_peer_mode_spellings_round_trip() {
        for mode in [TurnPeers::OwnMedia, TurnPeers::Denylist] {
            assert_eq!(mode.as_str().parse(), Ok(mode));
        }
    }

    /// These tests mutate process-wide environment variables, so they run under one mutex and
    /// always restore what they found. Nothing else reads these three variables outside
    /// `resolve_turn_credentials`.
    static TURN_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    const VARIABLES: [&str; 3] = [TURN_REALM_ENV, TURN_SECRET_ENV, TURN_SECRET_FILE_ENV];

    /// Run `body` with the three TURN variables set to `values` (unset when `None`), then restore.
    fn with_env<T>(values: [Option<&str>; 3], body: impl FnOnce() -> T) -> T {
        let _guard = TURN_ENV_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let saved: Vec<Option<String>> = VARIABLES
            .iter()
            .map(|name| std::env::var(name).ok())
            .collect();
        for (name, value) in VARIABLES.iter().zip(values) {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
        let outcome = body();
        for (name, value) in VARIABLES.iter().zip(saved) {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
        outcome
    }

    fn secret_file(contents: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("turn.secret");
        std::fs::write(&path, contents).expect("write");
        (dir, path)
    }

    #[test]
    fn neither_realm_nor_secret_leaves_turn_off() {
        with_env([None, None, None], || {
            assert_eq!(resolve_turn_credentials(None, None), Ok(None));
        });
    }

    #[test]
    fn a_secret_file_and_a_realm_enable_turn_and_the_newline_is_trimmed() {
        with_env([None, None, None], || {
            let (_dir, path) = secret_file("s3cret\n");
            let credentials = resolve_turn_credentials(Some("turn.example.com"), Some(&path))
                .expect("resolve")
                .expect("enabled");
            assert_eq!(credentials.realm, "turn.example.com");
            assert_eq!(credentials.secret, b"s3cret");
        });
    }

    #[test]
    fn the_environment_alone_still_enables_turn() {
        with_env([Some("turn.example.com"), Some("direct"), None], || {
            let credentials = resolve_turn_credentials(None, None)
                .expect("resolve")
                .expect("enabled");
            assert_eq!(credentials.realm, "turn.example.com");
            assert_eq!(credentials.secret, b"direct");
        });
    }

    #[test]
    fn the_secret_file_can_come_from_the_environment() {
        let (_dir, path) = secret_file("  from-env-path \n");
        let path_text = path.display().to_string();
        with_env([Some("turn.example.com"), None, Some(&path_text)], || {
            let credentials = resolve_turn_credentials(None, None)
                .expect("resolve")
                .expect("enabled");
            assert_eq!(credentials.secret, b"from-env-path");
        });
    }

    #[test]
    fn the_realm_flag_wins_over_the_environment() {
        with_env([Some("from-env"), Some("direct"), None], || {
            let credentials = resolve_turn_credentials(Some("from-flag"), None)
                .expect("resolve")
                .expect("enabled");
            assert_eq!(credentials.realm, "from-flag");
        });
    }

    #[test]
    fn a_secret_file_beside_the_secret_variable_is_refused() {
        with_env([Some("turn.example.com"), Some("direct"), None], || {
            let (_dir, path) = secret_file("from-file\n");
            let error = resolve_turn_credentials(None, Some(&path)).expect_err("must refuse");
            assert!(
                matches!(error, TurnServerSettingsError::SecretAndFile { .. }),
                "{error}"
            );
        });
    }

    #[test]
    fn an_empty_or_unreadable_secret_file_is_refused() {
        with_env([None, None, None], || {
            let (_dir, path) = secret_file(" \n\t\n");
            let error = resolve_turn_credentials(Some("realm"), Some(&path)).expect_err("empty");
            assert!(
                matches!(error, TurnServerSettingsError::EmptySecretFile { .. }),
                "{error}"
            );
            let missing = path.with_file_name("absent");
            let error =
                resolve_turn_credentials(Some("realm"), Some(&missing)).expect_err("unreadable");
            assert!(
                matches!(error, TurnServerSettingsError::UnreadableSecretFile { .. }),
                "{error}"
            );
        });
    }

    #[test]
    fn a_realm_without_a_secret_is_a_startup_error_not_a_silent_off() {
        with_env([None, None, None], || {
            assert_eq!(
                resolve_turn_credentials(Some("turn.example.com"), None),
                Err(TurnServerSettingsError::RealmWithoutSecret)
            );
        });
        with_env([Some("turn.example.com"), None, None], || {
            assert_eq!(
                resolve_turn_credentials(None, None),
                Err(TurnServerSettingsError::RealmWithoutSecret)
            );
        });
    }

    #[test]
    fn a_secret_without_a_realm_is_a_startup_error_not_a_silent_off() {
        with_env([None, Some("direct"), None], || {
            assert_eq!(
                resolve_turn_credentials(None, None),
                Err(TurnServerSettingsError::SecretWithoutRealm)
            );
        });
        let (_dir, path) = secret_file("from-file\n");
        with_env([None, None, None], || {
            assert_eq!(
                resolve_turn_credentials(None, Some(&path)),
                Err(TurnServerSettingsError::SecretWithoutRealm)
            );
        });
    }

    #[test]
    fn an_empty_secret_variable_beside_a_file_is_the_same_conflict() {
        let (_dir, path) = secret_file("from-file\n");
        with_env([Some("turn.example.com"), Some(""), None], || {
            let error = resolve_turn_credentials(None, Some(&path)).expect_err("must refuse");
            assert!(matches!(
                error,
                TurnServerSettingsError::SecretAndFile { .. }
            ));
        });
    }

    #[test]
    fn an_empty_secret_variable_alone_is_fatal_not_off() {
        with_env([Some("turn.example.com"), Some(""), None], || {
            assert_eq!(
                resolve_turn_credentials(None, None),
                Err(TurnServerSettingsError::EmptySecret)
            );
        });
        with_env([None, Some(""), None], || {
            assert_eq!(
                resolve_turn_credentials(None, None),
                Err(TurnServerSettingsError::EmptySecret)
            );
        });
    }

    #[test]
    fn a_non_unicode_environment_value_is_fatal_and_never_printed() {
        use std::os::unix::ffi::OsStrExt;
        let bad = std::ffi::OsStr::from_bytes(b"s3cr\xffet");
        for name in VARIABLES {
            with_env([None, None, None], || {
                std::env::set_var(name, bad);
                let error = resolve_turn_credentials(None, None).expect_err("refused");
                assert_eq!(error, TurnServerSettingsError::NotUnicode { name });
                let text = error.to_string();
                assert!(text.contains(name) && !text.contains("s3cr"), "{text}");
                std::env::remove_var(name);
            });
        }
    }

    #[test]
    fn an_empty_realm_never_enables_turn() {
        with_env([Some(""), Some("direct"), None], || {
            assert_eq!(
                resolve_turn_credentials(None, None),
                Err(TurnServerSettingsError::SecretWithoutRealm)
            );
        });
        with_env([Some(""), None, None], || {
            assert_eq!(resolve_turn_credentials(None, None), Ok(None));
        });
    }

    #[test]
    fn credentials_never_print_the_secret() {
        let credentials = super::TurnCredentials {
            realm: "turn.example.com".into(),
            secret: b"hunter2".to_vec(),
        };
        let printed = format!("{credentials:?}");
        assert!(!printed.contains("hunter2"), "{printed}");
    }
}
