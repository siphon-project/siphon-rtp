//! Operational metrics, the `/metrics` + health HTTP endpoint, and the control-plane rate limiter.
//!
//! Production hardening for the engine daemon:
//! - [`Metrics`] — a set of process-wide [`AtomicU64`] counters,
//!   shared via `Arc`, rendered to the Prometheus/OpenMetrics text exposition format.
//! - [`serve_metrics`] — a deliberately minimal, hand-rolled HTTP/1.1 server (no hyper/axum/warp,
//!   keeping deps lean and the pure-Rust posture intact) exposing `/metrics`, `/healthz`, `/readyz`.
//! - [`RateLimiter`] — a deterministic token bucket gating per-connection control request rate.
//!
//! Everything here is pure Rust over `std` atomics + Tokio sockets; the only metric that reaches
//! outside is `siphon_rtp_jemalloc_allocated_bytes`, read via `tikv_jemalloc_ctl` (already a leak-gate
//! dependency).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use siphon_rtp_turn::{
    AllocationBinding, RefusalReason, RelayDirection, TransportProtocol, TurnMetrics,
    TurnMetricsSnapshot,
};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// The engine's live gauge values, sampled fresh on each `/metrics` scrape.
///
/// The metrics module holds no engine state; the server is handed a closure that produces these at
/// render time, so the gauges always reflect current registries without a borrow cycle.
#[derive(Debug, Clone, Copy, Default)]
pub struct LiveGauges {
    /// Live calls in the session registry.
    pub sessions: u64,
    /// Live conference rooms in the conference registry.
    pub conference_rooms: u64,
    /// Live conference participants across all rooms.
    pub conference_participants: u64,
    /// Advertised maximum concurrent sessions for cluster load reporting; `0` = unlimited.
    pub max_sessions: u64,
    /// The transcoding subset of live sessions (the expensive, decode/re-encode calls).
    pub transcode_sessions: u64,
    /// Normalized cluster load in per-mille (0..=1000): the higher of session utilization and CPU.
    pub load_permille: u16,
    /// Host CPU utilization in per-mille (best effort); `None` when no sample has been taken yet.
    pub cpu_permille: Option<u16>,
    /// Whether this node is draining (rejecting new sessions) — also drives `/readyz`.
    pub draining: bool,
    /// Live WebSocket tees (send-only audio streams riding a relaying call).
    pub ws_tees: u64,
    /// Live WebSocket takeover bridges (a WS server acting as one party's far side).
    pub ws_bridges: u64,
    /// Wire frames handed to the WS-tee transports over this process's lifetime.
    pub ws_tee_frames_sent: u64,
    /// WS-tee frames dropped because a consumer stalled (bounded queue full), a channel ring
    /// overflowed, or a leg frame could not be decoded for the tee — the calls themselves are never
    /// affected, so this is the metric that distinguishes "the stream is thin" from "the call is bad".
    pub ws_tee_frames_dropped: u64,
    /// Keys with an SRTCP send-index counter in the engine-wide ledger.
    pub srtcp_ledger_entries: u64,
    /// SRTCP seals refused because a key reached the end of its checkpoint lease, over this
    /// process's lifetime.
    pub srtcp_lease_refused: u64,
    /// New SRTCP keys (and whole restores) refused because the ledger was at its entry cap.
    pub srtcp_ledger_install_refused: u64,
    /// The per-call pcap capture counters.
    pub pcap: crate::engine::PcapGauges,
    /// What the datapath did not follow of later ICE nominations, over its lifetime.
    pub ice_moves: siphon_rtp_datapath::IceMoveCounters,
}

/// Process-wide operational counters and gauges, shared via `Arc`.
///
/// Counters are monotonic `AtomicU64`s incremented on the control path; gauges that track live
/// state ([`LiveGauges`], jemalloc live bytes) are read on demand at render time from the engine and
/// the allocator, so they are passed into [`Metrics::render`] rather than stored here.
#[derive(Debug, Default)]
pub struct Metrics {
    offers_total: AtomicU64,
    answers_total: AtomicU64,
    deletes_total: AtomicU64,
    control_errors_total: AtomicU64,
    control_rate_limited_total: AtomicU64,
    conference_joins_total: AtomicU64,
    conference_offers_total: AtomicU64,
    conference_answers_total: AtomicU64,
    conference_leaves_total: AtomicU64,
    scoped_offers_total: AtomicU64,
    /// RTCP APP events (`rtcp_app`) shed because a controller's APP queue was full.
    rtcp_app_dropped_total: AtomicU64,
    /// WebSocket dials that failed, by [`WsDialFailure`] class: timeout, connect, TLS, handshake.
    ws_dial_failures_total: [AtomicU64; 4],
    /// Packets and bytes anchored video streams carried, by direction, added as each call ends.
    video_packets_total: [AtomicU64; 2],
    video_bytes_total: [AtomicU64; 2],
    /// The built-in TURN server's counters, once one is running ([`Metrics::attach_turn`]).
    turn: OnceLock<Arc<TurnMetrics>>,
    /// WebRTC data channel closes by reason and messages and bytes by direction, bumped by every
    /// leg's driver.
    data_channel: Arc<crate::data_channel_metrics::DataChannelMetrics>,
}

/// Why a WebSocket dial failed, as counted in the metrics and named in the log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsDialFailure {
    /// The bound ran out: the endpoint accepted and did not finish TLS or the upgrade, or the
    /// connect itself hung.
    TimedOut,
    /// The TCP connection could not be made or was cut: refused, reset, unreachable, no such host.
    Connect,
    /// The TLS handshake was refused: an untrusted certificate, a protocol mismatch.
    Tls,
    /// The endpoint answered, and not with a WebSocket upgrade: another status, a malformed
    /// response, a URI that is not a WebSocket one.
    Handshake,
}

impl WsDialFailure {
    /// The class as it appears in the log line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TimedOut => "timeout",
            Self::Connect => "connect",
            Self::Tls => "tls",
            Self::Handshake => "handshake",
        }
    }
}

/// A point-in-time read of the monotonic control-plane counters, taken by [`Metrics::snapshot`] for
/// the `statistics` control command. Holds no live gauge — the engine pairs it with its session
/// count when building the [`EngineStatistics`](siphon_rtp_proto::EngineStatistics) reply.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MetricsSnapshot {
    /// Total `offer` commands accepted since start.
    pub offers_total: u64,
    /// Total `answer` commands accepted since start.
    pub answers_total: u64,
    /// Total `delete` commands accepted since start.
    pub deletes_total: u64,
    /// Total control commands that returned an error result since start.
    pub control_errors_total: u64,
    /// Total `rtcp_app` events dropped (oldest first) because a controller's APP queue was full.
    pub rtcp_app_dropped_total: u64,
}

impl Metrics {
    /// A fresh metrics surface with every counter at zero.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Count an accepted `offer` command.
    pub fn record_offer(&self) {
        self.offers_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Count an accepted `answer` command.
    pub fn record_answer(&self) {
        self.answers_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Count an accepted `delete` command.
    pub fn record_delete(&self) {
        self.deletes_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one `rtcp_app` event shed from a full per-client APP queue.
    pub fn record_rtcp_app_dropped(&self) {
        self.rtcp_app_dropped_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Count a control command that produced a [`CmdResult::Error`](siphon_rtp_proto::CmdResult).
    pub fn record_control_error(&self) {
        self.control_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Count a control command rejected by the per-connection rate limiter.
    pub fn record_rate_limited(&self) {
        self.control_rate_limited_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Count a WebSocket dial that failed, under its class.
    pub fn record_ws_dial_failure(&self, class: WsDialFailure) {
        self.ws_dial_failures_total[class as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Count an accepted `conference join` command.
    pub fn record_conference_join(&self) {
        self.conference_joins_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Count an `offer` or `answer_local` that named a scope: a call anchored beside others of its
    /// Call-ID. A counter and not a label, so the series count does not follow the scope names.
    pub fn record_scoped_offer(&self) {
        self.scoped_offers_total.fetch_add(1, Ordering::Relaxed);
    }

    /// How many scoped calls have been anchored since start ([`Self::record_scoped_offer`]).
    pub fn scoped_offers_total(&self) -> u64 {
        self.scoped_offers_total.load(Ordering::Relaxed)
    }

    /// Count a `conference offer` command (a seat the room calls out to).
    pub fn record_conference_offer(&self) {
        self.conference_offers_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Count a `conference answer` command (the answer to a seat the room offered).
    pub fn record_conference_answer(&self) {
        self.conference_answers_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Count an accepted `conference leave` command.
    pub fn record_conference_leave(&self) {
        self.conference_leaves_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Read the global process counters the `statistics` control command exposes — offers, answers,
    /// deletes, and control errors (all monotonic since start). The live `sessions` gauge is *not*
    /// here: it lives on the engine's session registry, which the caller pairs with this snapshot.
    ///
    /// A plain relaxed load of each atomic; the four values are sampled independently (no global
    /// barrier), which is correct for read-only telemetry — `statistics` is a census, not a
    /// transaction.
    /// Export the built-in TURN server's counters from now on (`siphon_rtp_turn_*`). Called once,
    /// when the server starts; a second call is ignored. Without it the series render as zero.
    pub fn attach_turn(&self, turn: Arc<TurnMetrics>) {
        let _ = self.turn.set(turn);
    }

    /// The data channel counters every leg's driver bumps.
    #[must_use]
    pub fn data_channel(&self) -> &Arc<crate::data_channel_metrics::DataChannelMetrics> {
        &self.data_channel
    }

    /// Add one ended call's anchored video counters.
    pub fn record_video(&self, video: &siphon_rtp_proto::VideoStats) {
        self.video_packets_total[0].fetch_add(video.packets_in, Ordering::Relaxed);
        self.video_packets_total[1].fetch_add(video.packets_out, Ordering::Relaxed);
        self.video_bytes_total[0].fetch_add(video.bytes_in, Ordering::Relaxed);
        self.video_bytes_total[1].fetch_add(video.bytes_out, Ordering::Relaxed);
    }

    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            offers_total: self.offers_total.load(Ordering::Relaxed),
            answers_total: self.answers_total.load(Ordering::Relaxed),
            deletes_total: self.deletes_total.load(Ordering::Relaxed),
            control_errors_total: self.control_errors_total.load(Ordering::Relaxed),
            rtcp_app_dropped_total: self.rtcp_app_dropped_total.load(Ordering::Relaxed),
        }
    }

    /// Render the Prometheus/OpenMetrics text exposition for the current counters plus the on-demand
    /// live [`LiveGauges`] (read from the engine at scrape time) and `jemalloc_allocated_bytes`
    /// (live heap).
    ///
    /// The body is valid `text/plain; version=0.0.4`: each series carries a `# HELP` and `# TYPE`
    /// line, then the sample. Series are unlabelled except the TURN ones, which carry one label each.
    #[must_use]
    pub fn render(&self, live: LiveGauges, jemalloc_allocated_bytes: u64) -> String {
        let offers = self.offers_total.load(Ordering::Relaxed);
        let answers = self.answers_total.load(Ordering::Relaxed);
        let deletes = self.deletes_total.load(Ordering::Relaxed);
        let errors = self.control_errors_total.load(Ordering::Relaxed);
        let rate_limited = self.control_rate_limited_total.load(Ordering::Relaxed);
        let conference_joins = self.conference_joins_total.load(Ordering::Relaxed);
        let conference_offers = self.conference_offers_total.load(Ordering::Relaxed);
        let conference_answers = self.conference_answers_total.load(Ordering::Relaxed);
        let conference_leaves = self.conference_leaves_total.load(Ordering::Relaxed);
        let scoped_offers = self.scoped_offers_total.load(Ordering::Relaxed);

        let mut output = String::with_capacity(1024);
        metric(
            &mut output,
            "siphon_rtp_sessions",
            "Live calls in the session registry.",
            "gauge",
            live.sessions,
        );
        metric(
            &mut output,
            "siphon_rtp_conference_rooms",
            "Live conference rooms in the conference registry.",
            "gauge",
            live.conference_rooms,
        );
        metric(
            &mut output,
            "siphon_rtp_conference_participants",
            "Live conference participants across all rooms.",
            "gauge",
            live.conference_participants,
        );
        metric(
            &mut output,
            "siphon_rtp_ws_tees",
            "Live WebSocket tees streaming a relaying call's audio.",
            "gauge",
            live.ws_tees,
        );
        metric(
            &mut output,
            "siphon_rtp_ws_bridges",
            "Live WebSocket takeover bridges (the WS server is one party's far side).",
            "gauge",
            live.ws_bridges,
        );
        metric(
            &mut output,
            "siphon_rtp_ws_tee_frames_sent_total",
            "Audio frames handed to a WebSocket tee transport.",
            "counter",
            live.ws_tee_frames_sent,
        );
        metric(
            &mut output,
            "siphon_rtp_ws_tee_frames_dropped_total",
            "WebSocket tee frames dropped because the consumer stalled or a frame could not be decoded \
             for the tee (the call is unaffected).",
            "counter",
            live.ws_tee_frames_dropped,
        );
        for (class, name, help) in [
            (
                WsDialFailure::TimedOut,
                "siphon_rtp_ws_dial_timeouts_total",
                "WebSocket dials given up at the connect timeout: the endpoint accepted and never finished TLS or the upgrade.",
            ),
            (
                WsDialFailure::Connect,
                "siphon_rtp_ws_dial_connect_failures_total",
                "WebSocket dials whose TCP connection was refused, reset or unroutable.",
            ),
            (
                WsDialFailure::Tls,
                "siphon_rtp_ws_dial_tls_failures_total",
                "WebSocket dials whose TLS handshake was refused.",
            ),
            (
                WsDialFailure::Handshake,
                "siphon_rtp_ws_dial_handshake_failures_total",
                "WebSocket dials answered with something other than an upgrade.",
            ),
        ] {
            metric(
                &mut output,
                name,
                help,
                "counter",
                self.ws_dial_failures_total[class as usize].load(Ordering::Relaxed),
            );
        }
        metric(
            &mut output,
            "siphon_rtp_offers_total",
            "Control offer commands accepted.",
            "counter",
            offers,
        );
        metric(
            &mut output,
            "siphon_rtp_answers_total",
            "Control answer commands accepted.",
            "counter",
            answers,
        );
        metric(
            &mut output,
            "siphon_rtp_deletes_total",
            "Control delete commands accepted.",
            "counter",
            deletes,
        );
        metric(
            &mut output,
            "siphon_rtp_control_errors_total",
            "Control commands that returned an error result.",
            "counter",
            errors,
        );
        use std::fmt::Write as _;
        for (name, help, counters) in [
            (
                "siphon_rtp_video_packets_total",
                "Packets anchored video streams carried, by direction (in from a party, out toward one).",
                &self.video_packets_total,
            ),
            (
                "siphon_rtp_video_bytes_total",
                "Bytes anchored video streams carried, by direction (in from a party, out toward one).",
                &self.video_bytes_total,
            ),
        ] {
            let _ = writeln!(output, "# HELP {name} {help}");
            let _ = writeln!(output, "# TYPE {name} counter");
            for (direction, counter) in ["in", "out"].into_iter().zip(counters) {
                let _ = writeln!(
                    output,
                    "{name}{{direction=\"{direction}\"}} {}",
                    counter.load(Ordering::Relaxed)
                );
            }
        }
        metric(
            &mut output,
            "siphon_rtp_rtcp_app_dropped_total",
            "RTCP APP events shed from a controller's full APP queue (oldest first).",
            "counter",
            self.rtcp_app_dropped_total.load(Ordering::Relaxed),
        );
        metric(
            &mut output,
            "siphon_rtp_control_rate_limited_total",
            "Control commands rejected by the per-connection rate limiter.",
            "counter",
            rate_limited,
        );
        metric(
            &mut output,
            "siphon_rtp_conference_joins_total",
            "Conference join commands accepted.",
            "counter",
            conference_joins,
        );
        metric(
            &mut output,
            "siphon_rtp_conference_offers_total",
            "Conference offer commands accepted.",
            "counter",
            conference_offers,
        );
        metric(
            &mut output,
            "siphon_rtp_conference_answers_total",
            "Conference answer commands accepted.",
            "counter",
            conference_answers,
        );
        metric(
            &mut output,
            "siphon_rtp_conference_leaves_total",
            "Conference leave commands accepted.",
            "counter",
            conference_leaves,
        );
        metric(
            &mut output,
            "siphon_rtp_scoped_offers_total",
            "Offer and answer_local commands that named a call scope.",
            "counter",
            scoped_offers,
        );
        metric(
            &mut output,
            "siphon_rtp_srtcp_ledger_entries",
            "Keys with an SRTCP send-index counter in the engine-wide ledger (RFC 7714 section 8).",
            "gauge",
            live.srtcp_ledger_entries,
        );
        metric(
            &mut output,
            "siphon_rtp_srtcp_lease_refused_total",
            "SRTCP seals refused because a key reached the end of its checkpoint lease.",
            "counter",
            live.srtcp_lease_refused,
        );
        metric(
            &mut output,
            "siphon_rtp_srtcp_ledger_install_refused_total",
            "New SRTCP keys refused because the send-index ledger was at its entry cap.",
            "counter",
            live.srtcp_ledger_install_refused,
        );
        render_pcap(&mut output, live.pcap);
        render_ice_moves(&mut output, live.ice_moves);
        metric(
            &mut output,
            "siphon_rtp_jemalloc_allocated_bytes",
            "Live bytes allocated, per jemalloc stats.allocated.",
            "gauge",
            jemalloc_allocated_bytes,
        );
        // Cluster placement gauges — the same surface the `load` control command reports, so an
        // operator can alert on load / capacity / drain without polling the control plane.
        metric(
            &mut output,
            "siphon_rtp_max_sessions",
            "Advertised maximum concurrent sessions for cluster load reporting (0 = unlimited).",
            "gauge",
            live.max_sessions,
        );
        metric(
            &mut output,
            "siphon_rtp_transcode_sessions",
            "Live transcoding calls (the expensive decode/re-encode subset of sessions).",
            "gauge",
            live.transcode_sessions,
        );
        metric(
            &mut output,
            "siphon_rtp_load_permille",
            "Normalized node load in per-mille (0..=1000): max of session utilization and host CPU.",
            "gauge",
            u64::from(live.load_permille),
        );
        // CPU is best-effort: emit the series only once a sample exists (absent on a fresh start /
        // a platform without /proc/stat), so the gauge never reports a misleading 0.
        if let Some(cpu_permille) = live.cpu_permille {
            metric(
                &mut output,
                "siphon_rtp_cpu_permille",
                "Host CPU utilization in per-mille (0..=1000), sampled from /proc/stat.",
                "gauge",
                u64::from(cpu_permille),
            );
        }
        metric(
            &mut output,
            "siphon_rtp_draining",
            "Whether this node is draining (1) and refusing new sessions, or serving (0).",
            "gauge",
            u64::from(live.draining),
        );
        // Echo-canceller bulk-delay estimation. Read straight from `siphon-rtp-dsp`'s process-wide
        // counters rather than travelling through `LiveGauges`, because a canceller is owned by a
        // single per-call actor and is not reachable from a scrape — the per-leg numbers go out on
        // the `siphon_rtp::media` log target instead, where the call identity is in scope.
        //
        // The pair that matters is `weak_locks_total` against `locks_total`. A ratio near zero is a
        // healthy fleet; a ratio near one says the estimator is committing lags it found in noise,
        // which is what "the echo path is longer than the configured search window" looks like from
        // a dashboard — and it is otherwise indistinguishable from having no echo to cancel, on a
        // canceller that reports no error and shows healthy counters everywhere else.
        let delay_estimation = siphon_rtp_dsp::delay_estimation_counters();
        metric(
            &mut output,
            "siphon_rtp_aec_delay_locks_total",
            "Echo-canceller bulk delays committed by GCC-PHAT (first locks and re-aligns).",
            "counter",
            delay_estimation.locks_total,
        );
        metric(
            &mut output,
            "siphon_rtp_aec_delay_weak_locks_total",
            "Echo cancellers that judged correlation peaks for ~10 s and accepted none (too flat to be \
             an echo, or never repeated at one lag): those legs are uncancelled. Expected on lines \
             with no echo; on legs that carry echo the search window is probably shorter than the \
             path.",
            "counter",
            delay_estimation.weak_locks_total,
        );
        metric(
            &mut output,
            "siphon_rtp_aec_delay_never_locked_total",
            "Echo cancellers that consumed ~10 s of audio without committing any bulk delay.",
            "counter",
            delay_estimation.never_locked_total,
        );
        metric(
            &mut output,
            "siphon_rtp_aec_delay_rewidens_total",
            "Narrowed delay scans that widened back to the full search range because the peak inside \
             the re-lock margin stayed flat: the echo left the margin, or a caller talked over the \
             far end for a few seconds.",
            "counter",
            delay_estimation.rewidens_total,
        );
        let turn = self
            .turn
            .get()
            .map(|turn| turn.snapshot())
            .unwrap_or_default();
        render_turn(&mut output, &turn);
        render_data_channels(&mut output, &self.data_channel);
        output
    }
}

/// Append the WebRTC data channel series: closes by reason, then messages and bytes by direction.
/// Every label value is always present (zero before the first event).
fn render_data_channels(
    output: &mut String,
    channels: &crate::data_channel_metrics::DataChannelMetrics,
) {
    use crate::data_channel_metrics::{MessageDirection, CLOSE_REASONS};
    labeled_series(
        output,
        (
            "siphon_rtp_data_channel_closed_total",
            "WebRTC data channels closed and reported to the controller, by reason.",
            "counter",
        ),
        "reason",
        CLOSE_REASONS.map(|(reason, label)| (label, channels.closes(reason))),
    );
    labeled_series(
        output,
        (
            "siphon_rtp_data_channel_messages_total",
            "WebRTC data channel messages carried, by direction (in from a peer, out toward one).",
            "counter",
        ),
        "direction",
        [
            ("in", channels.messages(MessageDirection::In)),
            ("out", channels.messages(MessageDirection::Out)),
        ],
    );
    labeled_series(
        output,
        (
            "siphon_rtp_data_channel_bytes_total",
            "WebRTC data channel message bytes carried, by direction (in from a peer, out toward one).",
            "counter",
        ),
        "direction",
        [
            ("in", channels.bytes(MessageDirection::In)),
            ("out", channels.bytes(MessageDirection::Out)),
        ],
    );
}

/// Append the built-in TURN server's series: the live allocations per client transport, the relayed
/// payload bytes per direction, and the refusals per reason. Every label value is always present
/// (zero when TURN is off or has not seen one), so a dashboard or alert never has to cope with a
/// series that appears only after its first event.
fn render_turn(output: &mut String, turn: &TurnMetricsSnapshot) {
    labeled_series(
        output,
        (
            "siphon_rtp_turn_allocations",
            "Live TURN allocations, by the transport the client reached the server over.",
            "gauge",
        ),
        "transport",
        TransportProtocol::ALL.map(|transport| (transport.label(), turn.allocations(transport))),
    );
    labeled_series(
        output,
        (
            "siphon_rtp_turn_allocations_total",
            "TURN allocations created since start, by binding: call (the credential's id named a \
             live call, so the allocation reaches that call's media only) or node (it named none).",
            "counter",
        ),
        "binding",
        AllocationBinding::ALL.map(|binding| (binding.label(), turn.allocations_total(binding))),
    );
    labeled_series(
        output,
        (
            "siphon_rtp_turn_relayed_bytes_total",
            "Payload bytes the TURN server has relayed, by direction.",
            "counter",
        ),
        "direction",
        RelayDirection::ALL.map(|direction| (direction.label(), turn.relayed_bytes(direction))),
    );
    labeled_series(
        output,
        (
            "siphon_rtp_turn_refused_total",
            "TURN requests refused and relayed packets dropped, by reason (the 401 that opens every \
             long-term-credential exchange counts as unauthorized).",
            "counter",
        ),
        "reason",
        RefusalReason::ALL.map(|reason| (reason.label(), turn.refused(reason))),
    );
    labeled_series(
        output,
        (
            "siphon_rtp_turn_cluster_relayed_packets_total",
            "Datagrams the TURN server relayed to (to_peer) or from (to_client) another cluster \
             node's media (--turn-cluster-peers).",
            "counter",
        ),
        "direction",
        [
            (
                "to_peer",
                turn.cluster_relayed_packets(RelayDirection::ClientToPeer),
            ),
            (
                "to_client",
                turn.cluster_relayed_packets(RelayDirection::PeerToClient),
            ),
        ],
    );
}

/// Append one labelled series: `# HELP` and `# TYPE` from `(name, help, kind)`, then one
/// `name{label="value"} sample` line per `(value, sample)`. Label values are fixed identifiers (the
/// `label` functions of the TURN metric types), so none needs escaping.
fn labeled_series<const N: usize>(
    output: &mut String,
    (name, help, kind): (&str, &str, &str),
    label: &str,
    samples: [(&str, u64); N],
) {
    use std::fmt::Write as _;
    let _ = writeln!(output, "# HELP {name} {help}");
    let _ = writeln!(output, "# TYPE {name} {kind}");
    for (value, sample) in samples {
        let _ = writeln!(output, "{name}{{{label}=\"{value}\"}} {sample}");
    }
}

/// The per-call pcap capture series.
/// What the datapath did not follow of later ICE nominations (docs/security-and-nat.md §4 layer 4).
fn render_ice_moves(output: &mut String, ice_moves: siphon_rtp_datapath::IceMoveCounters) {
    metric(
        output,
        "siphon_rtp_ice_move_refusals_total",
        "Later ICE nominations not followed (lower priority, inside the hold-down, after the session went fail-closed, a full agent's, or on a plain leg that carried no stream).",
        "counter",
        ice_moves.refusals,
    );
    metric(
        output,
        "siphon_rtp_ice_move_probes_capped_total",
        "Datagrams from a proposed ICE source not probed: one in flight, or the proposal's probes used.",
        "counter",
        ice_moves.probes_capped,
    );
    metric(
        output,
        "siphon_rtp_ice_sessions_fail_closed_total",
        "ICE sessions whose replay memory forgot a check or never saw them all: later nominations move a path only on proof until an ICE restart.",
        "counter",
        ice_moves.sessions_fail_closed,
    );
}

fn render_pcap(output: &mut String, pcap: crate::engine::PcapGauges) {
    metric(
        output,
        "siphon_rtp_pcap_captures",
        "Per-call pcap captures running now.",
        "gauge",
        pcap.active,
    );
    metric(
        output,
        "siphon_rtp_pcap_packets_written_total",
        "Packets written to per-call pcap capture files.",
        "counter",
        pcap.packets_written,
    );
    metric(
        output,
        "siphon_rtp_pcap_packets_dropped_total",
        "Packets a per-call pcap capture lost to a full writer queue.",
        "counter",
        pcap.packets_dropped,
    );
    metric(
        output,
        "siphon_rtp_pcap_files_finalized_total",
        "Per-call pcap capture files closed and renamed to their final name.",
        "counter",
        pcap.files_finalized,
    );
}

/// Append one fully-formed metric series (`# HELP`, `# TYPE`, sample) to `output`.
fn metric(output: &mut String, name: &str, help: &str, kind: &str, value: u64) {
    output.push_str("# HELP ");
    output.push_str(name);
    output.push(' ');
    output.push_str(help);
    output.push('\n');
    output.push_str("# TYPE ");
    output.push_str(name);
    output.push(' ');
    output.push_str(kind);
    output.push('\n');
    output.push_str(name);
    output.push(' ');
    output.push_str(&value.to_string());
    output.push('\n');
}

/// The Prometheus text exposition content type (`text/plain; version=0.0.4`).
pub const METRICS_CONTENT_TYPE: &str = "text/plain; version=0.0.4";

/// The route an HTTP request targets, parsed from its request line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// `GET /metrics` — the Prometheus exposition.
    Metrics,
    /// `GET /healthz` — liveness.
    Healthz,
    /// `GET /readyz` — readiness.
    Readyz,
    /// Anything else (unknown path, non-GET method, or a malformed request line).
    NotFound,
}

/// Classify an HTTP request from its first (request) line, e.g. `GET /metrics HTTP/1.1`.
///
/// Only `GET` is routed; any other method, an unknown path, or a malformed line maps to
/// [`Route::NotFound`] — the parser never panics on hostile input (it only ever splits and matches).
#[must_use]
pub fn route_request_line(request_line: &str) -> Route {
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    if method != "GET" {
        return Route::NotFound;
    }
    // Ignore any query string on the path (`/metrics?foo=bar`).
    let path = target.split('?').next().unwrap_or_default();
    match path {
        "/metrics" => Route::Metrics,
        "/healthz" => Route::Healthz,
        "/readyz" => Route::Readyz,
        _ => Route::NotFound,
    }
}

/// Decide the `/readyz` response from the node's drain state: a draining node is **not ready**
/// (`503`) so orchestration stops sending it new calls, while a serving node is `200`. Pure and
/// unit-tested; the handler just formats the result.
#[must_use]
pub fn readyz_status(draining: bool) -> (&'static str, &'static str) {
    if draining {
        ("503 Service Unavailable", "draining\n")
    } else {
        ("200 OK", "ok\n")
    }
}

/// Build a complete HTTP/1.1 response (status line, headers, body) for `status`/`body`.
///
/// `Connection: close` is always sent — this server serves one request per connection (no
/// keep-alive), which keeps the hand-rolled reader correct and trivially bounded.
fn http_response(status_line: &str, content_type: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Live bytes allocated, per jemalloc (`stats.allocated`), refreshing the cached epoch first.
///
/// Returns 0 if the allocator stats are unavailable (a non-jemalloc target / read failure) so the
/// metrics endpoint never fails on a best-effort gauge.
#[cfg(not(target_env = "msvc"))]
pub(crate) fn jemalloc_allocated_bytes() -> u64 {
    if tikv_jemalloc_ctl::epoch::advance().is_err() {
        return 0;
    }
    tikv_jemalloc_ctl::stats::allocated::read()
        .map(|bytes| bytes as u64)
        .unwrap_or(0)
}

#[cfg(target_env = "msvc")]
pub(crate) fn jemalloc_allocated_bytes() -> u64 {
    0
}

/// Serve the metrics + health HTTP endpoint on `listener` until it errors.
///
/// `live` is a closure read on each `/metrics` scrape so the live gauges reflect current state
/// without the metrics module borrowing the engine's type. Each accepted connection is handled in
/// its own task; a slow or malformed client never blocks the accept loop.
pub async fn serve_metrics<F>(listener: TcpListener, metrics: std::sync::Arc<Metrics>, live: F)
where
    F: Fn() -> LiveGauges + Clone + Send + Sync + 'static,
{
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                tracing::warn!(%error, "metrics listener accept failed");
                return;
            }
        };
        let metrics = metrics.clone();
        let live = live.clone();
        tokio::spawn(async move {
            if let Err(error) = handle_metrics_connection(stream, &metrics, &live).await {
                tracing::debug!(%peer, %error, "metrics connection closed with error");
            }
        });
    }
}

/// Read one request off `stream`, route it, and write the response. One request per connection.
async fn handle_metrics_connection<F>(
    mut stream: TcpStream,
    metrics: &Metrics,
    live: &F,
) -> std::io::Result<()>
where
    F: Fn() -> LiveGauges,
{
    // Read until we have the request line (the first CRLF). Bounded so a client cannot stream
    // unbounded bytes into our buffer before sending a newline (control-plane DoS hygiene).
    const MAX_REQUEST_BYTES: usize = 8192;
    let mut buffer = Vec::with_capacity(256);
    let mut chunk = [0u8; 1024];
    let request_line = loop {
        if let Some(position) = buffer.windows(2).position(|window| window == b"\r\n") {
            break String::from_utf8_lossy(&buffer[..position]).into_owned();
        }
        if buffer.len() >= MAX_REQUEST_BYTES {
            // No request line within the bound — treat as malformed, answer 404, do not panic.
            break String::new();
        }
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            break String::from_utf8_lossy(&buffer).into_owned();
        }
        buffer.extend_from_slice(&chunk[..read]);
    };

    let response = match route_request_line(&request_line) {
        Route::Metrics => {
            let body = metrics.render(live(), jemalloc_allocated_bytes());
            http_response("200 OK", METRICS_CONTENT_TYPE, &body)
        }
        Route::Healthz => http_response("200 OK", "text/plain", "ok\n"),
        Route::Readyz => {
            // Readiness reflects drain state: a draining node answers 503 so an orchestrator / load
            // balancer stops routing new calls to it (the pod stays *live* — /healthz is still 200 —
            // while existing calls finish). Liveness and readiness are deliberately distinct here.
            let (status, body) = readyz_status(live().draining);
            http_response(status, "text/plain", body)
        }
        Route::NotFound => http_response("404 Not Found", "text/plain", "not found\n"),
    };
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await
}

/// A deterministic token-bucket rate limiter for one control connection.
///
/// The bucket holds up to `capacity` tokens and refills at `capacity` tokens per second. The core
/// is countable and unit-testable: refill is driven by an explicit elapsed-seconds value
/// ([`RateLimiter::refill`]), never `Instant::now()`, so tests advance a logical clock. The server
/// wires a `tokio::time` interval to call `refill` each second; `try_acquire` spends one token.
#[derive(Debug)]
pub struct RateLimiter {
    capacity: u64,
    tokens: u64,
    /// A request was refused since the last refill.
    refused_in_window: bool,
    /// That refusal was already handed out by [`take_refusal_report`](Self::take_refusal_report).
    reported_in_window: bool,
}

impl RateLimiter {
    /// A bucket of `capacity` tokens (the per-second request cap), starting full.
    ///
    /// A `capacity` of 0 is treated as "unlimited": [`try_acquire`](Self::try_acquire) always
    /// admits. Otherwise the bucket starts full so a fresh connection may burst up to `capacity`.
    #[must_use]
    pub fn new(capacity: u64) -> Self {
        Self {
            capacity,
            tokens: capacity,
            refused_in_window: false,
            reported_in_window: false,
        }
    }

    /// Whether this limiter enforces any cap (a 0 capacity disables limiting).
    #[must_use]
    pub fn is_unlimited(&self) -> bool {
        self.capacity == 0
    }

    /// Try to spend one token for an incoming request. Returns `true` if admitted (a token was
    /// available, or the limiter is unlimited), `false` if the bucket is empty (rate exceeded).
    pub fn try_acquire(&mut self) -> bool {
        if self.is_unlimited() {
            return true;
        }
        if self.tokens == 0 {
            self.refused_in_window = true;
            return false;
        }
        self.tokens -= 1;
        true
    }

    /// Whether a refusal in the current refill window is still to be reported: `true` once, for the
    /// first refusal since the last [`refill`](Self::refill), and `false` after that until the
    /// next window. Lets the server log a refusing connection once a second instead of once per
    /// refused request, so a flood cannot turn into a log flood.
    pub fn take_refusal_report(&mut self) -> bool {
        if self.refused_in_window && !self.reported_in_window {
            self.reported_in_window = true;
            return true;
        }
        false
    }

    /// Refill the bucket for `elapsed_seconds` of wall time, capped at `capacity`. Deterministic:
    /// the caller supplies the elapsed seconds (logical or real), so the limiter holds no clock.
    pub fn refill(&mut self, elapsed_seconds: u64) {
        if self.is_unlimited() {
            return;
        }
        let added = self.capacity.saturating_mul(elapsed_seconds);
        self.tokens = self.tokens.saturating_add(added).min(self.capacity);
        self.refused_in_window = false;
        self.reported_in_window = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The data channel series: every close reason and both directions are always present, zero
    /// before the first event, so an alert never has to cope with a series that appears late.
    #[test]
    fn renders_the_data_channel_series_with_every_label_present() {
        use crate::data_channel_metrics::MessageDirection;
        use siphon_rtp_proto::DataChannelCloseReason as Reason;
        let metrics = Metrics::new();
        let live = || LiveGauges {
            sessions: 0,
            conference_rooms: 0,
            conference_participants: 0,
            max_sessions: 0,
            transcode_sessions: 0,
            load_permille: 0,
            cpu_permille: None,
            draining: false,
            ws_tees: 0,
            ws_bridges: 0,
            ws_tee_frames_sent: 0,
            ws_tee_frames_dropped: 0,
            srtcp_ledger_entries: 0,
            srtcp_lease_refused: 0,
            srtcp_ledger_install_refused: 0,
            pcap: crate::engine::PcapGauges::default(),
            ice_moves: siphon_rtp_datapath::IceMoveCounters::default(),
        };
        let before = metrics.render(live(), 0);
        for label in [
            "peer",
            "local",
            "overflow",
            "rate",
            "too_large",
            "association_lost",
        ] {
            assert!(
                before.contains(&format!(
                    "siphon_rtp_data_channel_closed_total{{reason=\"{label}\"}} 0\n"
                )),
                "{label} missing from {before}"
            );
        }
        for direction in ["in", "out"] {
            assert!(before.contains(&format!(
                "siphon_rtp_data_channel_messages_total{{direction=\"{direction}\"}} 0\n"
            )));
            assert!(before.contains(&format!(
                "siphon_rtp_data_channel_bytes_total{{direction=\"{direction}\"}} 0\n"
            )));
        }
        assert!(before.contains("# TYPE siphon_rtp_data_channel_closed_total counter\n"));
        assert!(before.contains("# TYPE siphon_rtp_data_channel_messages_total counter\n"));
        assert!(before.contains("# TYPE siphon_rtp_data_channel_bytes_total counter\n"));

        let channels = metrics.data_channel();
        channels.record_close(Reason::AssociationLost);
        channels.record_close(Reason::AssociationLost);
        channels.record_close(Reason::TooLarge);
        channels.record_message(MessageDirection::In, 100);
        channels.record_message(MessageDirection::Out, 40);
        channels.record_message(MessageDirection::Out, 2);
        let after = metrics.render(live(), 0);
        assert!(
            after.contains("siphon_rtp_data_channel_closed_total{reason=\"association_lost\"} 2\n")
        );
        assert!(after.contains("siphon_rtp_data_channel_closed_total{reason=\"too_large\"} 1\n"));
        assert!(after.contains("siphon_rtp_data_channel_closed_total{reason=\"peer\"} 0\n"));
        assert!(after.contains("siphon_rtp_data_channel_messages_total{direction=\"in\"} 1\n"));
        assert!(after.contains("siphon_rtp_data_channel_messages_total{direction=\"out\"} 2\n"));
        assert!(after.contains("siphon_rtp_data_channel_bytes_total{direction=\"in\"} 100\n"));
        assert!(after.contains("siphon_rtp_data_channel_bytes_total{direction=\"out\"} 42\n"));
    }

    #[test]
    fn renders_all_series_with_help_and_type() {
        let metrics = Metrics::new();
        metrics.record_offer();
        metrics.record_offer();
        metrics.record_answer();
        metrics.record_delete();
        metrics.record_control_error();
        metrics.record_rate_limited();
        metrics.record_conference_join();
        metrics.record_conference_join();
        metrics.record_conference_join();
        metrics.record_conference_offer();
        metrics.record_conference_offer();
        metrics.record_conference_answer();
        metrics.record_conference_leave();

        let body = metrics.render(
            LiveGauges {
                sessions: 3,
                conference_rooms: 5,
                conference_participants: 9,
                max_sessions: 4000,
                transcode_sessions: 2,
                load_permille: 203,
                cpu_permille: Some(247),
                draining: true,
                ws_tees: 2,
                ws_bridges: 3,
                ws_tee_frames_sent: 1500,
                ws_tee_frames_dropped: 7,
                srtcp_ledger_entries: 11,
                srtcp_lease_refused: 4,
                srtcp_ledger_install_refused: 6,
                pcap: crate::engine::PcapGauges {
                    active: 2,
                    packets_written: 900,
                    packets_dropped: 5,
                    files_finalized: 3,
                },
                ice_moves: siphon_rtp_datapath::IceMoveCounters {
                    refusals: 12,
                    probes_capped: 13,
                    sessions_fail_closed: 14,
                },
            },
            4096,
        );
        assert!(body.contains(
            "# TYPE siphon_rtp_ice_move_refusals_total counter\nsiphon_rtp_ice_move_refusals_total 12\n"
        ));
        assert!(body.contains(
            "# TYPE siphon_rtp_ice_move_probes_capped_total counter\nsiphon_rtp_ice_move_probes_capped_total 13\n"
        ));
        assert!(body.contains(
            "# TYPE siphon_rtp_ice_sessions_fail_closed_total counter\nsiphon_rtp_ice_sessions_fail_closed_total 14\n"
        ));

        // Gauges reflect the arguments; counters reflect the increments.
        assert!(body.contains("# TYPE siphon_rtp_sessions gauge\nsiphon_rtp_sessions 3\n"));
        assert!(body
            .contains("# TYPE siphon_rtp_conference_rooms gauge\nsiphon_rtp_conference_rooms 5\n"));
        assert!(body.contains("# TYPE siphon_rtp_ws_tees gauge\nsiphon_rtp_ws_tees 2\n"));
        assert!(body.contains("# TYPE siphon_rtp_ws_bridges gauge\nsiphon_rtp_ws_bridges 3\n"));
        assert!(body.contains(
            "# TYPE siphon_rtp_srtcp_ledger_entries gauge\nsiphon_rtp_srtcp_ledger_entries 11\n"
        ));
        assert!(body.contains(
            "# TYPE siphon_rtp_srtcp_lease_refused_total counter\nsiphon_rtp_srtcp_lease_refused_total 4\n"
        ));
        assert!(body.contains(
            "# TYPE siphon_rtp_srtcp_ledger_install_refused_total counter\nsiphon_rtp_srtcp_ledger_install_refused_total 6\n"
        ));
        assert!(
            body.contains("# TYPE siphon_rtp_pcap_captures gauge\nsiphon_rtp_pcap_captures 2\n")
        );
        assert!(body.contains(
            "# TYPE siphon_rtp_pcap_packets_written_total counter\nsiphon_rtp_pcap_packets_written_total 900\n"
        ));
        assert!(body.contains(
            "# TYPE siphon_rtp_pcap_packets_dropped_total counter\nsiphon_rtp_pcap_packets_dropped_total 5\n"
        ));
        assert!(body.contains(
            "# TYPE siphon_rtp_pcap_files_finalized_total counter\nsiphon_rtp_pcap_files_finalized_total 3\n"
        ));
        assert!(body.contains(
            "# TYPE siphon_rtp_ws_tee_frames_dropped_total counter\nsiphon_rtp_ws_tee_frames_dropped_total 7\n"
        ));
        assert!(body.contains(
            "# TYPE siphon_rtp_conference_participants gauge\nsiphon_rtp_conference_participants 9\n"
        ));
        assert!(
            body.contains("# TYPE siphon_rtp_offers_total counter\nsiphon_rtp_offers_total 2\n")
        );
        assert!(body.contains("siphon_rtp_answers_total 1\n"));
        assert!(body.contains("siphon_rtp_deletes_total 1\n"));
        assert!(body.contains("siphon_rtp_control_errors_total 1\n"));
        assert!(body.contains("siphon_rtp_control_rate_limited_total 1\n"));
        assert!(body.contains("siphon_rtp_conference_joins_total 3\n"));
        assert!(body.contains("siphon_rtp_conference_leaves_total 1\n"));
        assert!(body.contains("siphon_rtp_conference_offers_total 2\n"));
        assert!(body.contains("siphon_rtp_conference_answers_total 1\n"));
        assert!(body.contains(
            "# TYPE siphon_rtp_jemalloc_allocated_bytes gauge\nsiphon_rtp_jemalloc_allocated_bytes 4096\n"
        ));
        // Cluster placement gauges.
        assert!(
            body.contains("# TYPE siphon_rtp_max_sessions gauge\nsiphon_rtp_max_sessions 4000\n")
        );
        assert!(body.contains("siphon_rtp_transcode_sessions 2\n"));
        assert!(
            body.contains("# TYPE siphon_rtp_load_permille gauge\nsiphon_rtp_load_permille 203\n")
        );
        assert!(body.contains("siphon_rtp_cpu_permille 247\n"));
        assert!(body.contains("# TYPE siphon_rtp_draining gauge\nsiphon_rtp_draining 1\n"));
        // The echo-canceller delay-estimation counters are process-wide (they live in
        // `siphon-rtp-dsp`, not in `Metrics`), so the *values* belong to whatever else the test
        // binary has cancelled and cannot be asserted here — only that the series are exported and
        // typed. `..._weak_locks_total` against `..._locks_total` is the ratio an operator alerts
        // on, so both have to be present for either to mean anything.
        assert!(body.contains("# TYPE siphon_rtp_aec_delay_locks_total counter\n"));
        assert!(body.contains("# TYPE siphon_rtp_aec_delay_weak_locks_total counter\n"));
        assert!(body.contains("# TYPE siphon_rtp_aec_delay_never_locked_total counter\n"));
        assert!(body.contains("# TYPE siphon_rtp_aec_delay_rewidens_total counter\n"));
        // The four WebSocket dial failure classes, each its own counter.
        for class in [
            "timeouts",
            "connect_failures",
            "tls_failures",
            "handshake_failures",
        ] {
            assert!(body.contains(&format!(
                "# TYPE siphon_rtp_ws_dial_{class}_total counter\nsiphon_rtp_ws_dial_{class}_total 0\n"
            )));
        }
        assert!(body.contains("# TYPE siphon_rtp_scoped_offers_total counter\n"));
        assert!(body.contains("siphon_rtp_scoped_offers_total 0\n"));
        // Every series carries a HELP + TYPE line (52 with the CPU sample present: the three data
        // channel series, the call-bound allocation counter, the four pcap capture series, the
        // two later-ICE-nomination counters, then the fail-closed ICE session counter).
        assert_eq!(body.matches("# HELP ").count(), 52);
        assert_eq!(body.matches("# TYPE ").count(), 52);
    }

    #[test]
    fn render_omits_cpu_gauge_until_sampled() {
        // No CPU sample yet → the cpu series is absent (never a misleading 0), and drain reads 0.
        let body = Metrics::new().render(
            LiveGauges {
                max_sessions: 1000,
                load_permille: 500,
                cpu_permille: None,
                draining: false,
                ..LiveGauges::default()
            },
            0,
        );
        assert!(
            !body.contains("siphon_rtp_cpu_permille"),
            "cpu series omitted when unsampled"
        );
        assert!(body.contains("siphon_rtp_load_permille 500\n"));
        assert!(body.contains("siphon_rtp_draining 0\n"));
        // One fewer series than the CPU-present case (51 vs 52).
        assert_eq!(body.matches("# TYPE ").count(), 51);
    }

    #[test]
    fn ended_calls_add_their_video_counters_by_direction() {
        let metrics = Metrics::default();
        metrics.record_video(&siphon_rtp_proto::VideoStats {
            packets_in: 7,
            packets_out: 5,
            bytes_in: 700,
            bytes_out: 500,
        });
        let body = metrics.render(LiveGauges::default(), 0);
        assert!(body.contains("siphon_rtp_video_packets_total{direction=\"in\"} 7\n"));
        assert!(body.contains("siphon_rtp_video_packets_total{direction=\"out\"} 5\n"));
        assert!(body.contains("siphon_rtp_video_bytes_total{direction=\"in\"} 700\n"));
        assert!(body.contains("siphon_rtp_video_bytes_total{direction=\"out\"} 500\n"));
    }

    #[test]
    fn the_turn_series_render_with_one_label_each_and_are_zero_without_a_server() {
        let body = Metrics::new().render(LiveGauges::default(), 0);
        for expected in [
            "# HELP siphon_rtp_turn_allocations ",
            "# TYPE siphon_rtp_turn_allocations gauge\n",
            "siphon_rtp_turn_allocations{transport=\"udp\"} 0\n",
            "siphon_rtp_turn_allocations{transport=\"tcp\"} 0\n",
            "siphon_rtp_turn_allocations{transport=\"tls\"} 0\n",
            "# HELP siphon_rtp_turn_allocations_total ",
            "# TYPE siphon_rtp_turn_allocations_total counter\n",
            "siphon_rtp_turn_allocations_total{binding=\"call\"} 0\n",
            "siphon_rtp_turn_allocations_total{binding=\"node\"} 0\n",
            "# HELP siphon_rtp_turn_relayed_bytes_total ",
            "# TYPE siphon_rtp_turn_relayed_bytes_total counter\n",
            "siphon_rtp_turn_relayed_bytes_total{direction=\"client_to_peer\"} 0\n",
            "siphon_rtp_turn_relayed_bytes_total{direction=\"peer_to_client\"} 0\n",
            "# HELP siphon_rtp_turn_refused_total ",
            "# TYPE siphon_rtp_turn_refused_total counter\n",
            "siphon_rtp_turn_refused_total{reason=\"unauthorized\"} 0\n",
            "siphon_rtp_turn_refused_total{reason=\"stale_nonce\"} 0\n",
            "siphon_rtp_turn_refused_total{reason=\"quota\"} 0\n",
            "siphon_rtp_turn_refused_total{reason=\"peer_denied\"} 0\n",
            "siphon_rtp_turn_refused_total{reason=\"proxy_protocol\"} 0\n",
            "siphon_rtp_turn_refused_total{reason=\"byte_cap\"} 0\n",
            "# HELP siphon_rtp_turn_cluster_relayed_packets_total ",
            "# TYPE siphon_rtp_turn_cluster_relayed_packets_total counter\n",
            "siphon_rtp_turn_cluster_relayed_packets_total{direction=\"to_peer\"} 0\n",
            "siphon_rtp_turn_cluster_relayed_packets_total{direction=\"to_client\"} 0\n",
        ] {
            assert!(body.contains(expected), "missing {expected:?} in:\n{body}");
        }
    }

    #[test]
    fn an_attached_turn_server_is_read_live_at_every_render() {
        let metrics = Metrics::new();
        let turn = Arc::new(TurnMetrics::default());
        metrics.attach_turn(turn.clone());
        // A second attach is ignored: the first server stays the source.
        metrics.attach_turn(Arc::new(TurnMetrics::default()));
        assert!(Arc::ptr_eq(metrics.turn.get().expect("attached"), &turn));
    }

    #[test]
    fn readyz_reflects_drain_state() {
        // A draining node is not ready (503) so orchestration stops routing new calls to it; a
        // serving node is ready (200). Liveness (/healthz) is unaffected — that stays 200 either way.
        assert_eq!(readyz_status(false), ("200 OK", "ok\n"));
        assert_eq!(
            readyz_status(true),
            ("503 Service Unavailable", "draining\n")
        );
    }

    #[test]
    fn snapshot_reads_the_monotonic_counters() {
        let metrics = Metrics::new();
        // A fresh surface snapshots to all-zero.
        assert_eq!(metrics.snapshot(), MetricsSnapshot::default());

        metrics.record_offer();
        metrics.record_offer();
        metrics.record_answer();
        metrics.record_delete();
        metrics.record_delete();
        metrics.record_delete();
        metrics.record_control_error();
        // Rate-limited / conference counters are not part of the statistics snapshot.
        metrics.record_rate_limited();
        metrics.record_conference_join();

        assert_eq!(
            metrics.snapshot(),
            MetricsSnapshot {
                offers_total: 2,
                answers_total: 1,
                deletes_total: 3,
                control_errors_total: 1,
                rtcp_app_dropped_total: 0,
            }
        );
    }

    #[test]
    fn fresh_metrics_render_zeroes() {
        let body = Metrics::new().render(LiveGauges::default(), 0);
        assert!(body.contains("siphon_rtp_offers_total 0\n"));
        assert!(body.contains("siphon_rtp_sessions 0\n"));
        assert!(body.contains("siphon_rtp_conference_rooms 0\n"));
        assert!(body.contains("siphon_rtp_conference_participants 0\n"));
        assert!(body.contains("siphon_rtp_conference_joins_total 0\n"));
    }

    #[test]
    fn routes_known_paths() {
        assert_eq!(route_request_line("GET /metrics HTTP/1.1"), Route::Metrics);
        assert_eq!(route_request_line("GET /healthz HTTP/1.1"), Route::Healthz);
        assert_eq!(route_request_line("GET /readyz HTTP/1.1"), Route::Readyz);
    }

    #[test]
    fn routes_path_with_query_string() {
        assert_eq!(
            route_request_line("GET /metrics?foo=bar HTTP/1.0"),
            Route::Metrics
        );
    }

    #[test]
    fn unknown_path_is_not_found() {
        assert_eq!(route_request_line("GET /nope HTTP/1.1"), Route::NotFound);
        assert_eq!(route_request_line("GET / HTTP/1.1"), Route::NotFound);
    }

    #[test]
    fn non_get_method_is_not_found() {
        assert_eq!(
            route_request_line("POST /metrics HTTP/1.1"),
            Route::NotFound
        );
        assert_eq!(
            route_request_line("DELETE /healthz HTTP/1.1"),
            Route::NotFound
        );
    }

    #[test]
    fn malformed_request_line_does_not_panic() {
        // Garbage / empty / partial lines must classify as NotFound, never panic.
        assert_eq!(route_request_line(""), Route::NotFound);
        assert_eq!(route_request_line("GET"), Route::NotFound);
        assert_eq!(route_request_line("\0\0\0 \t  "), Route::NotFound);
        assert_eq!(route_request_line("🤖 not http"), Route::NotFound);
    }

    #[test]
    fn rate_limiter_allows_under_cap() {
        let mut limiter = RateLimiter::new(3);
        assert!(limiter.try_acquire());
        assert!(limiter.try_acquire());
        assert!(limiter.try_acquire());
    }

    #[test]
    fn rate_limiter_rejects_over_cap() {
        let mut limiter = RateLimiter::new(2);
        assert!(limiter.try_acquire());
        assert!(limiter.try_acquire());
        assert!(
            !limiter.try_acquire(),
            "third request over a cap of 2 is rejected"
        );
        assert!(!limiter.try_acquire());
    }

    #[test]
    fn rate_limiter_refills() {
        let mut limiter = RateLimiter::new(2);
        assert!(limiter.try_acquire());
        assert!(limiter.try_acquire());
        assert!(!limiter.try_acquire());
        // One second of refill restores the full cap (capacity tokens/second).
        limiter.refill(1);
        assert!(limiter.try_acquire());
        assert!(limiter.try_acquire());
        assert!(!limiter.try_acquire());
    }

    #[test]
    fn rate_limiter_refill_caps_at_capacity() {
        let mut limiter = RateLimiter::new(2);
        // Never spent a token; a long idle does not let the bucket overflow past capacity.
        limiter.refill(100);
        assert!(limiter.try_acquire());
        assert!(limiter.try_acquire());
        assert!(!limiter.try_acquire());
    }

    #[test]
    fn rate_limiter_reports_the_first_refusal_in_a_window_once() {
        let mut limiter = RateLimiter::new(1);
        assert!(limiter.try_acquire());
        assert!(!limiter.take_refusal_report(), "nothing refused yet");
        assert!(!limiter.try_acquire());
        assert!(
            limiter.take_refusal_report(),
            "the first refusal is reported"
        );
        assert!(!limiter.try_acquire());
        assert!(
            !limiter.take_refusal_report(),
            "later refusals in the same window are not reported again"
        );
    }

    #[test]
    fn rate_limiter_refill_rearms_the_refusal_report() {
        let mut limiter = RateLimiter::new(1);
        assert!(limiter.try_acquire());
        assert!(!limiter.try_acquire());
        assert!(limiter.take_refusal_report());
        limiter.refill(1);
        assert!(
            !limiter.take_refusal_report(),
            "a fresh window starts clean"
        );
        assert!(limiter.try_acquire());
        assert!(!limiter.try_acquire());
        assert!(
            limiter.take_refusal_report(),
            "a refusal in the next window is reported again"
        );
    }

    #[test]
    fn rate_limiter_unlimited_never_reports_a_refusal() {
        let mut limiter = RateLimiter::new(0);
        for _ in 0..1000 {
            assert!(limiter.try_acquire());
        }
        assert!(!limiter.take_refusal_report());
    }

    #[test]
    fn rate_limiter_zero_capacity_is_unlimited() {
        let mut limiter = RateLimiter::new(0);
        assert!(limiter.is_unlimited());
        for _ in 0..1000 {
            assert!(limiter.try_acquire());
        }
    }

    #[test]
    fn http_response_has_content_length() {
        let response = http_response("200 OK", "text/plain", "ok\n");
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(response.contains("Content-Length: 3\r\n"));
        assert!(response.contains("Connection: close\r\n"));
        assert!(response.ends_with("\r\n\r\nok\n"));
    }
}
