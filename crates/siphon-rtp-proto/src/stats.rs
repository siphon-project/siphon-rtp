//! The result bodies of the engine-wide and per-call read verbs: [`EngineStatistics`]
//! ([`crate::Command::Statistics`]), [`NodeLoad`] ([`crate::Command::Load`]), [`NodeInfo`]
//! ([`crate::Command::NodeInfo`]) and [`SessionStats`] ([`crate::Command::Query`]).

use serde::{Deserialize, Serialize};

use crate::VideoStats;

fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// Global, process-wide engine counters returned by [`crate::Command::Statistics`]. A read-only snapshot of
/// the operational metrics surface (the same monotonic counters the `/metrics` endpoint renders),
/// plus the live session gauge — never per-call.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineStatistics {
    /// Total `offer` commands accepted since start (monotonic).
    pub offers_total: u64,
    /// Total `answer` commands accepted since start (monotonic).
    pub answers_total: u64,
    /// Total `delete` commands accepted since start (monotonic).
    pub deletes_total: u64,
    /// Total control commands that returned an error result since start (monotonic).
    pub control_errors_total: u64,
    /// Live calls currently in the session registry (a gauge, not a running total).
    pub sessions: u64,
    /// `rtcp_app` events dropped (oldest first) because a controller's APP queue was full. Zero
    /// is omitted from the wire. A floor message lost here is a real loss: alert on any increase.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub rtcp_app_dropped_total: u64,
}

/// This engine's live load, returned by [`crate::Command::Load`] — the cluster-placement view a SIP media
/// dispatcher polls to pick the least-loaded node capable of a call. Every figure is an integer, so
/// the payload compares exactly across the wire (no float ambiguity in a dispatcher's ranking).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeLoad {
    /// Stable identifier for this engine instance (config `node_id`).
    pub node_id: String,
    /// Live calls currently in the session registry (a gauge).
    pub sessions: u64,
    /// Configured maximum concurrent sessions; `0` means "unlimited / not advertised".
    pub max_sessions: u64,
    /// Normalized load in per-mille (0..=1000), where 1000 means at or over capacity. A dispatcher
    /// ranks nodes by this single figure; it folds session utilization with host CPU (when known),
    /// taking whichever is higher — the tighter of the two constraints.
    pub load_permille: u16,
    /// The subset of live sessions that are transcoding — the expensive calls, distinct from plain
    /// relay — so a dispatcher can weight a node's real cost, not just its raw call count.
    pub transcode_sessions: u64,
    /// Host CPU utilization in per-mille (0..=1000), best effort; `None` when unavailable (no sampler
    /// running yet, or a platform without `/proc/stat`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_permille: Option<u16>,
    /// Live bytes allocated (jemalloc `stats.allocated`); `0` when the allocator surface is
    /// unavailable. A steady climb at flat session count signals a leak (see the memory-leak gate).
    pub jemalloc_allocated_bytes: u64,
    /// Whether this node is draining (rejecting new sessions); skip a draining node for placement
    /// even at low load.
    pub draining: bool,
}

/// This engine's static identity and capabilities, returned by [`crate::Command::NodeInfo`]. A dispatcher
/// reads it once (it rarely changes) to route a call only to a node that can actually serve it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInfo {
    /// Stable identifier for this engine instance (config `node_id`).
    pub node_id: String,
    /// Engine software version (the daemon crate version).
    pub version: String,
    /// Media addresses this engine advertises for relayed RTP — the reachable IPs a peer sends to.
    pub media_addresses: Vec<String>,
    /// Codecs this build can relay/transcode (RTP payload names, e.g. `PCMU`, `AMR-WB`).
    pub codecs: Vec<String>,
    /// Capability flags this build ships (e.g. `relay`, `transcode`, `srtp`, `conference`).
    pub features: Vec<String>,
    /// Configured maximum concurrent sessions; `0` means "unlimited / not advertised".
    pub max_sessions: u64,
    /// Whether this node is currently draining.
    pub draining: bool,
}

/// Session statistics returned by [`crate::Command::Query`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStats {
    pub packets_in: u64,
    pub packets_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Packets dropped (jitter overflow, late, malformed).
    pub packets_lost: u64,
    /// The anchored video stream's counters, when the call carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video: Option<VideoStats>,
}
