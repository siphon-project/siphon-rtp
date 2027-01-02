//! The UDP-loopback datapath backend.
//!
//! Every endpoint is a real `tokio` UDP socket bound on loopback; a per-endpoint receive task
//! applies the installed [`FlowAction`]. [`FlowAction::Forward`] re-emits the datagram out the
//! peer endpoint's socket — modelling the XDP_TX rewrite, including symmetric-RTP **latching**
//! (reply to wherever the peer's packets actually arrive from). This backend needs no privileges
//! or NIC, so it is the CI datapath and the behavioural reference the XDP backend must match.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use dashmap::{DashMap, DashSet};
use std::net::UdpSocket;

use crate::dscp::Dscp;
use crate::udp::reactor::{Reactor, Shard};
use crate::udp::route::Route;
use crate::udp_relay::{
    emit, emit_now, is_data_indication, relay_egress, relay_unwrap, RelayEgress, RelayIngress,
};
use crate::{
    classify, rtp_media_ssrc, signalled_peer_moved, source_latch_verdict, AddressFamily, Datapath,
    DatapathError, Endpoint, EndpointId, EndpointStats, FlowAction, ForwardRule, IceAgentMode,
    IceConfig, IceDatapathEvent, LatchPolicy, ObservedRtcp, PacketClass, RxPacket, SourceLatch,
    SourceLatchVerdict,
};
pub(crate) use reactor::MediaSocket;
pub use reactor::{DEFAULT_RELAY_BATCH_WINDOW, RELAY_THREAD_PREFIX};

/// Receive buffer size. RTP/RTCP/STUN/DTLS media datagrams sit well under a 1500-byte MTU; this
/// leaves headroom without paying for jumbo frames the media plane never sees.
const MAX_DATAGRAM: usize = 2048;

/// The logical clock's origin. One rather than zero, because `0` is the value
/// [`StatsAtomic::last_seen`] carries to mean "this endpoint has accepted no packet yet", and a
/// clock starting at zero would let a packet accepted in the very first tick stamp that same value —
/// indistinguishable from never having arrived. The origin itself is arbitrary (nothing reads an
/// absolute tick, only differences), so making it one costs nothing and keeps the sentinel exact.
const FIRST_TICK: u64 = 1;

mod epoll;
mod ice;
mod micros;
use ice::{handle_stun, IceGate};
pub use micros::{MicrosSource, MicrosecondClock};
mod reactor;
mod route;
mod socket_close;
mod supersede;

/// Lock-free per-endpoint counters, mutated from the endpoint's single receive task and snapshotted
/// by `stats`.
struct StatsAtomic {
    packets_in: AtomicU64,
    packets_out: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    packets_dropped: AtomicU64,
    /// Logical-clock tick of the last accepted packet (`0` = none), for the media-timeout sweep.
    last_seen: AtomicU64,
    /// Logical-clock tick of the last Binding request that passed MESSAGE-INTEGRITY **and** came from
    /// the endpoint's ICE-validated source (`0` = none), the peer's RFC 7675 §5.1 consent check.
    last_consent: AtomicU64,
    /// Cumulative RFC 3550 §A.1-style forward-gap loss estimate on this endpoint's **ingress** — the
    /// number of missed inbound RTP media sequence numbers, so a plain relay leg reports network loss
    /// to the CDR. Summable; only ever bumped from the single receive task.
    packets_lost: AtomicU64,
    /// Per-endpoint internal loss-estimator state: the last RTP sequence observed on ingress
    /// ([`RTP_SEQ_NONE`](siphon_rtp_ebpf_common::loss::RTP_SEQ_NONE) before the first packet). Read +
    /// written only by the endpoint's single receive task (`recv_loop` awaits each `dispatch` before
    /// the next `recv_from`), so a plain `Relaxed` load/store carries no read-modify-write race.
    last_rtp_seq: AtomicU64,
    /// Bumped by every control write that changes what a receive task's cached [`Route`] reads
    /// about this endpoint (`Inner::touch`), so the route is resolved again on the next packet.
    generation: AtomicU64,
}

impl Default for StatsAtomic {
    fn default() -> Self {
        Self {
            packets_in: AtomicU64::new(0),
            packets_out: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            packets_dropped: AtomicU64::new(0),
            last_seen: AtomicU64::new(0),
            last_consent: AtomicU64::new(0),
            packets_lost: AtomicU64::new(0),
            // No RTP sequence observed yet — the loss estimate establishes its baseline on the first
            // accepted media packet, not on a spurious 0 -> first-seq gap.
            last_rtp_seq: AtomicU64::new(siphon_rtp_ebpf_common::loss::RTP_SEQ_NONE),
            generation: AtomicU64::new(0),
        }
    }
}

impl StatsAtomic {
    fn snapshot(&self) -> EndpointStats {
        EndpointStats {
            packets_in: self.packets_in.load(Ordering::Relaxed),
            packets_out: self.packets_out.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            packets_dropped: self.packets_dropped.load(Ordering::Relaxed),
            packets_lost: self.packets_lost.load(Ordering::Relaxed),
        }
    }
}

/// One allocated endpoint: its socket, counters, and the relay shard receiving on it.
struct EndpointEntry {
    socket: Arc<MediaSocket>,
    stats: Arc<StatsAtomic>,
    shard: Arc<Shard>,
}

/// A deterministic media-port allocator over a closed `[min, max]` range.
///
/// Unlike OS `:0` ephemeral binding, a port handed out here is drawn from a bounded,
/// operator-configured window — so the media plane can be firewalled to a known range (rtpengine
/// `port-min`/`port-max` parity) and, crucially for HA takeover, a *specific* port can be re-bound
/// on a standby (see [`UdpLoopbackDatapath::alloc_specific`]). Ports are reserved *before* the bind
/// under a lock-free set, so a concurrent allocation never picks the same one; a port that happens
/// to be held by another process on the host is skipped and released.
struct PortAllocator {
    min: u16,
    max: u16,
    /// Round-robin cursor across the range, so successive allocations spread out instead of always
    /// retrying the low end.
    cursor: AtomicUsize,
    /// Ports currently reserved by this backend (reserved before the bind, released on removal).
    reserved: DashSet<u16>,
}

impl PortAllocator {
    fn new(min: u16, max: u16) -> Self {
        Self {
            min,
            max,
            cursor: AtomicUsize::new(0),
            reserved: DashSet::new(),
        }
    }

    /// Inclusive size of the range.
    fn span(&self) -> usize {
        (self.max - self.min) as usize + 1
    }

    /// Reserve the next free port in round-robin order, or `None` when every port in the range is
    /// already reserved. The port is marked used immediately (before the bind) so a concurrent
    /// allocation cannot also pick it.
    fn reserve_next(&self) -> Option<u16> {
        let span = self.span();
        for _ in 0..span {
            let offset = self.cursor.fetch_add(1, Ordering::Relaxed) % span;
            let candidate = self.min + offset as u16;
            if self.reserved.insert(candidate) {
                return Some(candidate);
            }
        }
        None
    }

    /// Reserve a *specific* port (HA restore — re-bind the exact port the primary used). Returns
    /// `false` when the port is outside `[min, max]` or already reserved.
    fn reserve_exact(&self, port: u16) -> bool {
        if port < self.min || port > self.max {
            return false;
        }
        self.reserved.insert(port)
    }

    /// Return a port to the pool (endpoint removed, or a bind that raced a host process failed).
    fn release(&self, port: u16) {
        self.reserved.remove(&port);
    }
}

/// Verdict of the latch gate for one packet.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LatchOutcome {
    /// Forward this packet (and the latch now reflects its source).
    Accept,
    /// Drop this packet — a new source whose SSRC does not match the latched stream (hijack).
    Reject,
}

/// Shared backend state. Held by the public handle (strong) and by receive tasks (weak), so the
/// strong count reaches zero on teardown and [`Drop`] can abort the parked receive tasks.
struct Inner {
    next_id: AtomicU64,
    /// Logical clock (monotonic ticks) for the media-timeout sweep; advanced via `advance_clock`.
    ///
    /// Starts at [`FIRST_TICK`], not at zero, so that the tick an accepted packet stamps can never be
    /// the `0` that [`StatsAtomic::last_seen`] uses to mean "no packet yet". The origin is arbitrary —
    /// only differences between ticks are ever read — but the sentinel is not, and the media-timeout
    /// sweep reasons from it.
    clock: AtomicU64,
    /// The microsecond clock, when it is not the logical one (set once, before the first endpoint).
    /// RFC 3550 §6.4.1 interarrival jitter, DLSR and the SR's NTP/RTP pairing need a clock that runs
    /// in real microseconds; the logical clock moves once a second.
    micros_source: OnceLock<MicrosSource>,
    /// Live (reserved) endpoint count, capped at `max_endpoints` to bound port/FD use.
    live: AtomicUsize,
    /// Maximum concurrent media endpoints; `usize::MAX` is unbounded.
    max_endpoints: usize,
    /// The local IP every endpoint socket binds. Loopback by default (the NIC-free CI posture); a
    /// routable IP in production so relay/media sockets are reachable by real peers.
    bind_ip: IpAddr,
    /// Optional deterministic media-port range. `Some` binds each endpoint from the configured
    /// `[min, max]` window (firewallable; re-bindable on a standby); `None` uses OS `:0` ephemeral
    /// ports (the default / CI posture).
    ports: Option<PortAllocator>,
    /// The DSCP (RFC 2474) every media socket is marked with, as a raw 6-bit code point. Read once
    /// per bind (never on the per-packet path), so an atomic costs nothing and lets
    /// [`UdpLoopbackDatapath::with_dscp`] configure the backend after the `Arc` exists.
    dscp: AtomicU8,
    endpoints: DashMap<EndpointId, EndpointEntry>,
    flows: DashMap<EndpointId, FlowAction>,
    /// Per-endpoint latched peer source (address + RTP SSRC), maintained by [`source_latch_verdict`].
    /// A packet from a new source re-latches only with a matching SSRC — the RTPBleed/hijack gate, not
    /// a blind first-source latch.
    latched: DashMap<EndpointId, SourceLatch<SocketAddr>>,
    /// Per-endpoint source a renegotiation superseded: the latch [`Inner::forget_stale_latches`]
    /// dropped because the signalled peer moved. Until the endpoint latches again, that exact
    /// transport may not be learned: the superseded socket can keep sending its old stream after the
    /// move (its own teardown waits on another exchange), and on the same address it passes the
    /// layer-2 gate, so it would take the empty latch first and lock the new stream out by SSRC.
    /// With the microsecond-clock reading at which it runs out ([`crate::SUPERSEDED_BAR_MICROS`]
    /// on): read, and the clock with it, only for that transport into an empty latch.
    superseded: DashMap<EndpointId, (SocketAddr, u64)>,
    /// Per-endpoint TURN allocation the leg relays through (RFC 5766 §11 ChannelData). Present only
    /// for a leg whose ICE selected a **relayed** local candidate.
    turn_relay: DashMap<EndpointId, crate::TurnRelay>,
    /// How many endpoints have a [`Self::turn_relay`] entry. The relay-forward path reads this one
    /// relaxed atomic before touching the map, so a node with no TURN allocation (the default)
    /// pays nothing per packet for the egress check.
    turn_relay_count: AtomicUsize,
    /// Per-endpoint ICE-lite credentials; when present, STUN checks are answered and the validated
    /// source is adopted as the media path (RFC 8445).
    ice: DashMap<EndpointId, IceConfig>,
    /// PRIORITY of the nominated pair the ice-lite responder selected first per endpoint (RFC 8445
    /// §7.3.1.5), present once a session has selected a path; cleared with the credentials (an ICE
    /// restart brings new ones, §9.1.1.1). Its entry is the lock every write to the path takes.
    ice_nominated: DashMap<EndpointId, u32>,
    /// The endpoint's ICE session generation: bumped whenever its responder credentials change, and
    /// what a check's commit is compared against (see `udp/ice.rs`). Kept until the endpoint goes.
    ice_generation: DashMap<EndpointId, u64>,
    /// Following a later nomination (docs/security-and-nat.md §4 layer 4, "a later nomination").
    ice_moves: ice::IceMoveTable,
    /// Per-endpoint **full-agent** STUN forwarding sink. Present only for endpoints promoted via
    /// [`Datapath::set_ice_agent`]; a STUN datagram on such an endpoint is forwarded here (in
    /// addition to the responder answering inbound checks) so the engine's consent checker can
    /// correlate Binding responses — which the responder path drops. Bounded per-sink; a full sink
    /// drops the event (a lost consent response only delays the refresh, never blocks the reactor).
    ice_events: DashMap<EndpointId, flume::Sender<IceDatapathEvent>>,
    /// Endpoints whose STUN the datapath forwards **without answering** — a full RFC 8445 agent owns
    /// request handling there (see [`IceAgentMode::ForwardOnly`]). Absent ⇒ the responder still runs.
    ice_forward_only: DashMap<EndpointId, ()>,
    /// Per-endpoint publisher of the ICE-validated source, created when a consumer subscribes through
    /// [`Datapath::watch_ice_validated`]. Written wherever `latched` is written on an ICE endpoint: the
    /// responder's validated check and [`Datapath::adopt_source`].
    ice_validated: DashMap<EndpointId, tokio::sync::watch::Sender<Option<SocketAddr>>>,
    redirect_tx: flume::Sender<RxPacket>,
    redirect_rx: flume::Receiver<RxPacket>,
    /// Telemetry tap: when enabled, relayed RTCP is copied here (bounded, dropped on backpressure).
    observe_enabled: AtomicBool,
    observe_tx: flume::Sender<ObservedRtcp>,
    observe_rx: flume::Receiver<ObservedRtcp>,
    /// The threads receiving on every endpoint socket.
    reactor: Reactor,
}

impl Inner {
    /// Apply the installed flow to one received datagram, as `route` resolved it.
    fn dispatch(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        payload: &[u8],
        in_stats: &StatsAtomic,
        route: &Route,
    ) {
        let Some(action) = route.flow else {
            in_stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        match action {
            FlowAction::Forward(rule) => {
                // Layer 1 — RFC 7983 demux: only RTP/RTCP may drive the relay or move the latch;
                // STUN/DTLS/garbage are dropped here. (docs/security-and-nat.md §4 layer 1.)
                if !is_rtp_or_rtcp(payload) {
                    in_stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                // Layer 4 — ICE supersedes blind latching (docs/security-and-nat.md §4 layer 4;
                // RFC 8445 §7). On an ICE endpoint the signalled-source gate (layer 2) and the SSRC
                // re-latch (layer 3) are subsumed by the authenticated connectivity check.
                match self.ice_verdict(endpoint, route, source, payload) {
                    IceGate::Reject => {
                        in_stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    IceGate::Accept => {}
                    IceGate::NotIce => {
                        // Layer 2 — signalled-source gate: only the SDP-signalled peer may send here.
                        // This is the RTPBleed fix; an off-path source on another address is dropped
                        // before it can latch or be forwarded. (docs/security-and-nat.md §4 layer 2;
                        // RFC 3264.)
                        if !rule.accepted_source.accepts(source.ip()) {
                            in_stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                        // Layer 3 — SSRC-consistent latch: a new source re-latches only when it
                        // carries the same RTP SSRC (a genuine NAT rebind), never a hijack spray.
                        // (docs/security-and-nat.md §4 layer 3; RFC 3550 §8.)
                        if rule.latch != LatchPolicy::Off
                            && self.update_latch(
                                endpoint,
                                route.latch,
                                source,
                                rtp_media_ssrc(payload),
                            ) == LatchOutcome::Reject
                        {
                            in_stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                    }
                }

                // The packet is accepted — stamp activity for the media-timeout sweep (§4 layer 6).
                in_stats
                    .last_seen
                    .store(self.clock.load(Ordering::Relaxed), Ordering::Relaxed);

                // RTP forward-gap loss estimate (RFC 3550 §A.1) for a plain userspace relay leg, so its
                // CDR shows inbound network loss even without a transcode actor. RTCP / short datagrams
                // are skipped. Single-task per endpoint (this `recv_loop` drives `dispatch` serially),
                // so a plain Relaxed load/store on `last_rtp_seq` carries no read-modify-write race.
                if rtp_media_ssrc(payload).is_some() {
                    let seq = u16::from_be_bytes([payload[2], payload[3]]);
                    let last = in_stats.last_rtp_seq.load(Ordering::Relaxed);
                    let (updated_last, lost) =
                        siphon_rtp_ebpf_common::loss::rtp_loss_update(last, seq);
                    if lost > 0 {
                        in_stats.packets_lost.fetch_add(lost, Ordering::Relaxed);
                    }
                    in_stats.last_rtp_seq.store(updated_last, Ordering::Relaxed);
                }

                // RFC 3550 §6 / RFC 5761 §4: a rule that asks for it hands the RTCP it admitted to the
                // engine instead of forwarding it, so the engine can read it (an MCPTT floor call's
                // APP packets) and relay it itself. Placed after the gate and the latch above, so an
                // unadmitted source never reaches the consumer; RTP is untouched.
                if rule.rtcp_to_userspace && is_rtcp(payload) {
                    let packet = RxPacket {
                        endpoint,
                        source,
                        arrival: self.micros(),
                        data: Bytes::copy_from_slice(payload),
                    };
                    if self.redirect_tx.send(packet).is_err() {
                        tracing::debug!(?endpoint, "redirect stream has no receiver");
                    }
                    return;
                }

                // Forward toward the peer endpoint: prefer its latched source (symmetric RTP) over
                // its configured destination; drop if neither resolves (never forward into the void).
                // A removed out leg (no entry, or its socket already closed) sends nothing.
                let Some(out) = &route.out else {
                    in_stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                let Some(destination) = out.latched.or(rule.out_dst) else {
                    in_stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                let Some(socket) = out.socket.upgrade() else {
                    in_stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                // RFC 8656 §11.1 / §12: a destination behind the out leg's allocation is reached
                // through the TURN server, so it goes out framed and addressed to the server, the
                // same framing `send` applies. Free when no allocation is installed.
                let egress = if out.turn {
                    match self.turn_relay.get(&rule.out_endpoint) {
                        Some(relay) => relay_egress(&relay, destination, payload),
                        None => RelayEgress::Direct,
                    }
                } else {
                    RelayEgress::Direct
                };
                match emit_now(socket.get_ref(), egress, destination, payload) {
                    Ok(sent) => {
                        out.stats.packets_out.fetch_add(1, Ordering::Relaxed);
                        out.stats
                            .bytes_out
                            .fetch_add(sent as u64, Ordering::Relaxed);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        // A full send buffer or a stalled TURN stream sheds media instead of queueing
                        // it: by the time there is room the packet is late, and late media is loss.
                        tracing::debug!(?endpoint, "forward dropped: out leg cannot take it now");
                        in_stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(error) => {
                        tracing::warn!(?endpoint, %error, "forward send failed");
                        in_stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }

                // Telemetry tap: copy relayed RTCP to observers (off by default; never blocks relay).
                if self.observe_enabled.load(Ordering::Relaxed) && is_rtcp(payload) {
                    let _ = self.observe_tx.try_send(ObservedRtcp {
                        endpoint,
                        source,
                        destination,
                        payload: Bytes::copy_from_slice(payload),
                    });
                }
            }
            FlowAction::Redirect => {
                // Layer 4 — the same ICE gate the relay path enforces, on the userspace slow path
                // (docs/security-and-nat.md §4 layer 4; RFC 8445 §7). A `Redirect` endpoint is how a
                // conference seat, a promoted call, a WebSocket takeover and the SRTP/DTLS bridges
                // receive their media, and an ICE one of those must be gated on the connectivity
                // check exactly as a `Forward` leg is: the consumer's own signalled-source gate
                // cannot do it, because an ICE leg deliberately runs that gate open — a
                // peer-reflexive check legitimately arrives from a transport the SDP never carried
                // (RFC 8445 §7.3.1.3), so the address is not the discriminator here; the
                // MESSAGE-INTEGRITY the responder verified is.
                //
                // Only the *source* is gated, never the packet class: unlike the relay path there is
                // no layer-1 RFC 7983 demux here, because a redirected endpoint is entitled to
                // non-RTP — a DTLS-SRTP leg's handshake records must reach the bridge (RFC 5764),
                // and a TURN allocation's own STUN must reach its client (RFC 5766 §11). STUN never
                // reaches this arm on an ICE endpoint: `recv_loop` hands it to the responder or the
                // full agent first, which is what lets a check through and lets the latch form.
                if self.ice_verdict(endpoint, route, source, payload) == IceGate::Reject {
                    in_stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                let packet = RxPacket {
                    endpoint,
                    source,
                    // The microsecond clock: real time in the daemon (RFC 3550 §6.4.1 jitter needs
                    // it), the logical tick clock in tests so they stay deterministic.
                    arrival: self.micros(),
                    data: Bytes::copy_from_slice(payload),
                };
                if self.redirect_tx.send(packet).is_err() {
                    tracing::debug!(?endpoint, "redirect stream has no receiver");
                }
            }
            FlowAction::Drop => {
                in_stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Forget the latches a reinstalled `rule` on `endpoint` has made stale, after the rule is in
    /// place (so its gate already applies to whatever latches next). A re-answer that moves the far
    /// party re-points both directions: the rule on `endpoint` gates a new source, and the rule
    /// toward `rule.out_endpoint` names a new destination. A latch left over from the replaced peer
    /// would reject the new peer's stream (a new source with a new SSRC is exactly what layer 3
    /// refuses) and keep steering the reply to the old transport, so the new peer is let in through
    /// the gate instead (docs/security-and-nat.md §4 layer 3, "re-answer", "superseded").
    ///
    /// - `endpoint`'s own latch goes when the new gate no longer admits its source: forwarding to a
    ///   source the gate refuses to hear from is never right.
    /// - The peer endpoint's latch goes when the rule toward it moved to a different signalled
    ///   destination ([`signalled_peer_moved`]), which also covers a move to another port on the same
    ///   address that an address-only gate cannot see.
    ///
    /// An ICE endpoint is left alone: there `latched` is the check-validated path, which only a
    /// connectivity check moves (layer 4).
    fn forget_stale_latches(
        &self,
        endpoint: EndpointId,
        previous: Option<FlowAction>,
        rule: &ForwardRule,
    ) {
        if !self.ice.contains_key(&endpoint) {
            self.latched.remove_if(&endpoint, |_, latch| {
                !rule.accepted_source.accepts(latch.source.ip())
            });
        }
        if let Some(FlowAction::Forward(previous)) = previous {
            if previous.out_endpoint == rule.out_endpoint
                && signalled_peer_moved(previous.out_dst, rule.out_dst)
                && !self.ice.contains_key(&rule.out_endpoint)
            {
                self.bar_superseded_peer(rule.out_endpoint, previous.out_dst, rule.out_dst);
            }
        }
    }

    /// Mark `endpoint` written, so every receive task's [`Route`] that reads it (its own, and the
    /// peer leg's that forwards through it) is resolved again on its next packet. Called after the
    /// write it announces, never before, so a route resolved past this bump sees the new state.
    fn touch(&self, endpoint: EndpointId) {
        if let Some(entry) = self.endpoints.get(&endpoint) {
            entry.stats.generation.fetch_add(1, Ordering::Release);
        }
    }

    /// Apply the SSRC-consistent latch ([`source_latch_verdict`]) to a packet arriving on `endpoint`
    /// from `source`, storing what it learns. Returns [`LatchOutcome::Reject`] for a likely hijack (a
    /// new source that cannot prove it is the latched stream); the caller then drops it.
    /// `current` is the latch the receive task's route holds. (docs/security-and-nat.md §4 layer 3.)
    fn update_latch(
        &self,
        endpoint: EndpointId,
        current: Option<SourceLatch<SocketAddr>>,
        source: SocketAddr,
        ssrc: Option<u32>,
    ) -> LatchOutcome {
        match source_latch_verdict(current, source, ssrc) {
            SourceLatchVerdict::Keep => LatchOutcome::Accept,
            SourceLatchVerdict::Learn(latch) => {
                if current.is_none() {
                    // The first latch after a move: never the transport it superseded, while barred.
                    if self
                        .superseded
                        .get(&endpoint)
                        .is_some_and(|bar| bar.0 == source && self.micros() < bar.1)
                    {
                        return LatchOutcome::Reject;
                    }
                    self.superseded.remove(&endpoint);
                }
                self.latched.insert(endpoint, latch);
                // Both legs' routes read this latch (the reply destination is the peer's latch).
                self.touch(endpoint);
                LatchOutcome::Accept
            }
            SourceLatchVerdict::Reject => LatchOutcome::Reject,
        }
    }
}

/// Stops the relay reactor when the last [`UdpLoopbackDatapath`] handle is dropped. Its threads hold
/// the backend strongly (a per-packet `Weak::upgrade` would be a read-modify-write on the one count
/// every thread shares) and sit in `epoll_wait` with no way to notice teardown, so shutting them down
/// is what lets the backend, its sockets and its maps go.
struct Teardown(Arc<Inner>);

impl Drop for Teardown {
    fn drop(&mut self) {
        self.0.reactor.shutdown();
    }
}

/// The always-available, NIC-free datapath backend. Cheaply cloned (shares one `Arc<Inner>`).
#[derive(Clone)]
pub struct UdpLoopbackDatapath {
    inner: Arc<Inner>,
    /// Shared by every clone of this handle; dropping the last one tears the backend down.
    _teardown: Arc<Teardown>,
}

impl Default for UdpLoopbackDatapath {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpLoopbackDatapath {
    /// The flow in force on `endpoint`, or `None` when none was installed (or it was removed): what
    /// the backend does with a datagram arriving there. For diagnostics and for tests that must tell
    /// a parked endpoint (`Drop`) from one still routed to an owner that is gone (`Redirect`).
    #[must_use]
    pub fn flow_action(&self, endpoint: EndpointId) -> Option<FlowAction> {
        self.inner.flows.get(&endpoint).map(|flow| *flow)
    }

    /// Create an empty, unbounded backend (no media-port cap).
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_endpoints(usize::MAX)
    }

    /// Create a backend that allocates at most `max_endpoints` concurrent media endpoints; further
    /// `alloc_endpoint` calls fail with [`DatapathError::PoolExhausted`] until one is freed. This is
    /// the port/FD-exhaustion guard (docs/security-and-nat.md §5). Sockets bind loopback.
    #[must_use]
    pub fn with_max_endpoints(max_endpoints: usize) -> Self {
        Self::build(IpAddr::V4(Ipv4Addr::LOCALHOST), max_endpoints, None)
    }

    /// Create a backend whose endpoint sockets bind `bind_ip` instead of loopback — the production
    /// relay posture, so relay/media sockets are reachable by real peers. Prefer a specific routable
    /// IP (the transmitted source then matches the advertised address); `0.0.0.0` binds every
    /// interface but lets the kernel pick the source per route, so advertise the reachable IP
    /// separately (the TURN server's `--turn-relay-ip`). Unbounded pool.
    #[must_use]
    pub fn with_bind_ip(bind_ip: IpAddr) -> Self {
        Self::build(bind_ip, usize::MAX, None)
    }

    /// As [`with_bind_ip`](Self::with_bind_ip), also bounding the endpoint pool
    /// ([`with_max_endpoints`](Self::with_max_endpoints)).
    #[must_use]
    pub fn with_bind_ip_and_max_endpoints(bind_ip: IpAddr, max_endpoints: usize) -> Self {
        Self::build(bind_ip, max_endpoints, None)
    }

    /// Create a backend that allocates media ports from a deterministic `[port_min, port_max]` range
    /// on `bind_ip`, instead of OS-ephemeral `:0` ports. The range is firewallable (rtpengine
    /// `port-min`/`port-max` parity) and — because a specific port can be re-bound via
    /// [`alloc_specific`](Self::alloc_specific) — is the datapath prerequisite for HA takeover: a
    /// standby behind a floating IP re-binds the exact port a failed primary advertised, so media
    /// survives without a SIP re-INVITE. Unbounded endpoint pool (the range itself bounds ports).
    #[must_use]
    pub fn with_port_range(bind_ip: IpAddr, port_min: u16, port_max: u16) -> Self {
        Self::build(bind_ip, usize::MAX, Some((port_min, port_max)))
    }

    /// Set the DSCP (RFC 2474) applied to every media socket this backend binds — the QoS marking
    /// the network polices voice on. Defaults to [`Dscp::DEFAULT`] (EF, RFC 3246 / RFC 4594 §4.1
    /// Telephony); [`Dscp::BE`] disables marking, leaving the TOS byte untouched.
    ///
    /// Applies to sockets bound *after* this call, which for the daemon is all of them — it is
    /// configured before the first `alloc_endpoint`.
    #[must_use]
    pub fn with_dscp(self, dscp: Dscp) -> Self {
        self.inner.dscp.store(dscp.value(), Ordering::Relaxed);
        self
    }

    /// Set how many relay threads receive on the endpoint sockets (one per CPU this process may run
    /// on, by default). Endpoints are spread over them by id; each thread waits on its own
    /// level-triggered epoll and relays synchronously, so this is the relay's parallelism.
    ///
    /// Applies only before the first endpoint is allocated (the threads start with it), which for
    /// the daemon is always the case.
    #[must_use]
    pub fn with_relay_threads(self, threads: std::num::NonZeroUsize) -> Self {
        if !self.inner.reactor.set_threads(threads.get()) {
            tracing::warn!(
                threads,
                "relay thread count set after the relay started; keeping {}",
                self.inner.reactor.threads()
            );
        }
        self
    }

    /// Set the relay's batching window ([`DEFAULT_RELAY_BATCH_WINDOW`] by default): how long a relay
    /// thread whose last pass found little work sleeps before looking again, so a loaded thread
    /// serves many sockets per wake-up. It caps one socket at one datagram per window, so keep it
    /// well under the fastest stream's packet interval. `Duration::ZERO` turns it off.
    #[must_use]
    pub fn with_relay_batch_window(self, window: std::time::Duration) -> Self {
        self.inner.reactor.set_batch_window(window);
        self
    }

    /// The relay's batching window.
    #[must_use]
    pub fn relay_batch_window(&self) -> std::time::Duration {
        self.inner.reactor.batch_window()
    }

    /// How many relay threads endpoints are spread over.
    #[must_use]
    pub fn relay_threads(&self) -> usize {
        self.inner.reactor.threads()
    }

    /// The DSCP currently applied to newly bound media sockets.
    #[must_use]
    pub fn dscp(&self) -> Dscp {
        // The field only ever holds a value taken from a `Dscp`, so it is always in range.
        Dscp::new(self.inner.dscp.load(Ordering::Relaxed)).unwrap_or(Dscp::BE)
    }

    fn build(bind_ip: IpAddr, max_endpoints: usize, port_range: Option<(u16, u16)>) -> Self {
        let (redirect_tx, redirect_rx) = flume::unbounded();
        let (observe_tx, observe_rx) = flume::bounded(256);
        let inner = Arc::new(Inner {
            next_id: AtomicU64::new(0),
            clock: AtomicU64::new(FIRST_TICK),
            micros_source: OnceLock::new(),
            live: AtomicUsize::new(0),
            max_endpoints,
            bind_ip,
            dscp: AtomicU8::new(Dscp::DEFAULT.value()),
            ports: port_range.map(|(min, max)| PortAllocator::new(min, max)),
            endpoints: DashMap::new(),
            flows: DashMap::new(),
            latched: DashMap::new(),
            superseded: DashMap::new(),
            ice: DashMap::new(),
            ice_nominated: DashMap::new(),
            ice_generation: DashMap::new(),
            ice_moves: ice::IceMoveTable::default(),
            turn_relay: DashMap::new(),
            turn_relay_count: AtomicUsize::new(0),
            ice_events: DashMap::new(),
            ice_forward_only: DashMap::new(),
            ice_validated: DashMap::new(),
            redirect_tx,
            redirect_rx,
            observe_enabled: AtomicBool::new(false),
            observe_tx,
            observe_rx,
            reactor: Reactor::new(Reactor::default_threads()),
        });
        Self {
            _teardown: Arc::new(Teardown(inner.clone())),
            inner,
        }
    }

    /// Advance the logical clock by `ticks`. The media-timeout sweep compares endpoint activity
    /// against this clock; production advances it ~once per second, while tests advance it
    /// explicitly so timeout behaviour is deterministic (never `Instant::now()`).
    pub fn advance_clock(&self, ticks: u64) {
        self.inner.clock.fetch_add(ticks, Ordering::Relaxed);
    }

    /// Resolve the local IP to bind for a requested address family.
    ///
    /// The configured `bind_ip` is used when it already is of that family. When it is not, there
    /// are two cases and they must not be confused:
    ///
    /// - `bind_ip` is itself loopback. This is the NIC-free test posture, where every peer is on
    ///   this host too, so the loopback of the requested family (`127.0.0.1` / `::1`) is reachable
    ///   by them and is used.
    /// - `bind_ip` is anything else, a routable or wildcard address. The backend then has no
    ///   address in the requested family, and the leg is refused with
    ///   [`DatapathError::NoAddressForFamily`]. Loopback is not a substitute here: the bound
    ///   address is what the rewritten SDP advertises in `c=` (RFC 4566 §5.7), and a remote peer
    ///   told to send to `::1` sends to itself. That call connects and carries nothing, with
    ///   every counter at zero, which is worse than a call that is refused.
    ///
    /// A relay that has to serve both families is given an address in each through named
    /// interfaces, which bind by exact address and never come through here.
    fn bind_ip_for(&self, family: AddressFamily) -> Result<IpAddr, DatapathError> {
        match (self.inner.bind_ip, family) {
            (addr @ IpAddr::V4(_), AddressFamily::V4) => Ok(addr),
            (addr @ IpAddr::V6(_), AddressFamily::V6) => Ok(addr),
            (configured, AddressFamily::V4) if configured.is_loopback() => {
                Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
            }
            (configured, AddressFamily::V6) if configured.is_loopback() => {
                Ok(IpAddr::V6(Ipv6Addr::LOCALHOST))
            }
            (_, family) => Err(DatapathError::NoAddressForFamily { family }),
        }
    }

    /// Allocate and bind a media endpoint on `bind_ip`, starting its receive loop. Shared by
    /// [`alloc_endpoint`](Datapath::alloc_endpoint) (the configured/default family) and
    /// [`alloc_endpoint_for`](Datapath::alloc_endpoint_for) (a requested family).
    async fn alloc_on(&self, bind_ip: IpAddr) -> Result<Endpoint, DatapathError> {
        // Reserve a pool slot up front so a concurrent burst cannot overshoot the cap (port/FD
        // exhaustion guard — docs/security-and-nat.md §5). Release the reservation on any failure.
        let reserved = self.inner.live.fetch_add(1, Ordering::AcqRel) + 1;
        if reserved > self.inner.max_endpoints {
            self.inner.live.fetch_sub(1, Ordering::AcqRel);
            return Err(DatapathError::PoolExhausted {
                limit: self.inner.max_endpoints,
            });
        }
        // Bind from the configured port range, or an OS-ephemeral `:0` port when no range is set.
        let dscp = self.dscp();
        let bound = match &self.inner.ports {
            Some(pool) => Self::bind_in_range(bind_ip, pool, dscp).await,
            None => Self::bind_ephemeral(bind_ip, 0, dscp).await,
        };
        let registered = bound.and_then(|(socket, local_addr)| {
            self.register_socket(socket, local_addr)
                .inspect_err(|_| self.release_port(local_addr))
        });
        if registered.is_err() {
            self.inner.live.fetch_sub(1, Ordering::AcqRel);
        }
        registered
    }

    /// Return a range port to the pool after a failed allocation (no-op without a range).
    fn release_port(&self, local_addr: SocketAddr) {
        if let Some(pool) = &self.inner.ports {
            pool.release(local_addr.port());
        }
    }

    /// Allocate an endpoint bound to a **specific** port — the HA-restore primitive: a standby
    /// behind a floating IP re-binds the exact port a failed primary advertised, so media survives
    /// without a SIP re-INVITE. With a port range configured the port must lie within it and be
    /// free (else [`DatapathError::PortUnavailable`]); with no range, any bindable port is accepted.
    /// `family` selects the bind IP the same way [`alloc_endpoint_for`](Datapath::alloc_endpoint_for)
    /// does.
    pub async fn alloc_specific(
        &self,
        family: AddressFamily,
        port: u16,
    ) -> Result<Endpoint, DatapathError> {
        self.alloc_specific_on(self.bind_ip_for(family)?, port)
            .await
    }

    /// Allocate an endpoint bound to a **specific local IP and port** — the interface-aware
    /// HA-restore primitive. Like [`alloc_specific`](Self::alloc_specific) but the caller supplies the
    /// exact bind IP (the snapshot's recorded `local_addr.ip()`) rather than selecting it by family, so
    /// a call pinned to a named interface resumes on the same source IP.
    pub async fn alloc_specific_on(
        &self,
        bind_ip: IpAddr,
        port: u16,
    ) -> Result<Endpoint, DatapathError> {
        let reserved = self.inner.live.fetch_add(1, Ordering::AcqRel) + 1;
        if reserved > self.inner.max_endpoints {
            self.inner.live.fetch_sub(1, Ordering::AcqRel);
            return Err(DatapathError::PoolExhausted {
                limit: self.inner.max_endpoints,
            });
        }
        // Reserve the exact port in the range (so a concurrent alloc can't take it) before binding.
        if let Some(pool) = &self.inner.ports {
            if !pool.reserve_exact(port) {
                self.inner.live.fetch_sub(1, Ordering::AcqRel);
                return Err(DatapathError::PortUnavailable { port });
            }
        }
        let bound = Self::bind_ephemeral(bind_ip, port, self.dscp()).await;
        match bound.and_then(|(socket, local_addr)| self.register_socket(socket, local_addr)) {
            Ok(endpoint) => Ok(endpoint),
            Err(error) => {
                if let Some(pool) = &self.inner.ports {
                    pool.release(port);
                }
                self.inner.live.fetch_sub(1, Ordering::AcqRel);
                Err(error)
            }
        }
    }

    /// Bind a UDP socket on `bind_ip:port` (`port == 0` asks the OS for an ephemeral port), apply
    /// the media DSCP marking, and read back its local address.
    async fn bind_ephemeral(
        bind_ip: IpAddr,
        port: u16,
        dscp: Dscp,
    ) -> Result<(MediaSocket, SocketAddr), DatapathError> {
        let socket = UdpSocket::bind((bind_ip, port)).map_err(DatapathError::Bind)?;
        socket.set_nonblocking(true).map_err(DatapathError::Bind)?;
        let local_addr = socket.local_addr().map_err(DatapathError::Bind)?;
        apply_dscp(&socket, local_addr, dscp);
        // Writability only: the relay reactor does every read (see `MediaSocket`).
        let socket = epoll::register_writable(socket).map_err(DatapathError::Bind)?;
        Ok((socket, local_addr))
    }

    /// Bind an endpoint on the next free port in the configured range. Tries each reservable port
    /// once; a port reservable in our range but held by another process on the host is released and
    /// skipped. `PoolExhausted` when the whole range is taken.
    ///
    /// **Only `EADDRINUSE` is retried.** It is the one failure that is a property of the *port*
    /// rather than of the bind, so another port can still succeed. Every other errno fails for the
    /// whole range — `EMFILE`/`ENFILE` (no descriptors left), `EADDRNOTAVAIL` (the bind address is
    /// not assigned to this host), `ENOBUFS`, `EACCES` — so retrying spends up to `span()` syscalls
    /// to reach the same answer and, worse, reports it as `PoolExhausted`, which names a cause the
    /// operator can act on and is not the real one. The descriptor case is the one that bites: a
    /// container's default 1024 soft limit caps a relay node at roughly 253 calls, and an operator
    /// told the port pool is exhausted widens a range that was never full.
    async fn bind_in_range(
        bind_ip: IpAddr,
        pool: &PortAllocator,
        dscp: Dscp,
    ) -> Result<(MediaSocket, SocketAddr), DatapathError> {
        for _ in 0..pool.span() {
            let Some(port) = pool.reserve_next() else {
                return Err(DatapathError::PoolExhausted { limit: pool.span() });
            };
            match Self::bind_ephemeral(bind_ip, port, dscp).await {
                Ok(bound) => return Ok(bound),
                Err(error) => {
                    pool.release(port);
                    if !is_port_in_use(&error) {
                        return Err(error);
                    }
                }
            }
        }
        Err(DatapathError::PoolExhausted { limit: pool.span() })
    }

    /// Register a freshly bound socket: assign an id, start its receive loop, and record it.
    /// A packet arriving before the entry is in the table finds no flow (none can be installed
    /// before this returns) and is dropped, as it would be on an endpoint with no flow.
    fn register_socket(
        &self,
        socket: MediaSocket,
        local_addr: SocketAddr,
    ) -> Result<Endpoint, DatapathError> {
        let socket = Arc::new(socket);
        let id = EndpointId(self.inner.next_id.fetch_add(1, Ordering::Relaxed));
        let stats = Arc::new(StatsAtomic::default());
        let shard = self
            .inner
            .reactor
            .register(&self.inner, id, socket.clone(), stats.clone())
            .map_err(DatapathError::Bind)?;
        self.inner.endpoints.insert(
            id,
            EndpointEntry {
                socket,
                stats,
                shard,
            },
        );
        Ok(Endpoint { id, local_addr })
    }
}

/// Whether a bind failure means "this port is taken" rather than "this bind cannot work".
///
/// `EADDRINUSE` is the only errno for which the next port in the range is worth trying: the port is
/// held by another process on the host (or another instance sharing the range), and nothing about
/// the address, the process's descriptors or its permissions is wrong. See `bind_in_range`.
fn is_port_in_use(error: &DatapathError) -> bool {
    matches!(error, DatapathError::Bind(io) if io.kind() == std::io::ErrorKind::AddrInUse)
}

/// Mark a bound media socket with `dscp` (RFC 2474) so the network can police it as voice.
///
/// The wire field is the IPv4 TOS byte / IPv6 Traffic Class octet, written as `DSCP << 2` with the
/// ECN bits (RFC 3168) left clear — see [`Dscp::to_tos_byte`]. [`Dscp::BE`] is "do not mark": the
/// option is not set at all, so an operator marking upstream (tc, a CNI plugin) is not overwritten
/// with an explicit zero.
///
/// A socket is marked for the family it is bound to. A dual-stack `::` socket also gets `IP_TOS`,
/// because a datagram sent to a v4-mapped destination leaves through the IPv4 output path and takes
/// the IPv4 option; that call is best-effort (some kernels refuse `IPPROTO_IP` options on an
/// `AF_INET6` socket) and its failure is not itself worth a warning.
///
/// **Failure is never fatal.** A sandbox that forbids the option must not take the call down — QoS
/// marking is advisory, so this logs and carries on rather than failing the bind.
fn apply_dscp(socket: &UdpSocket, local_addr: SocketAddr, dscp: Dscp) {
    if !dscp.is_marked() {
        return;
    }
    let tos = u32::from(dscp.to_tos_byte());
    let socket = socket2::SockRef::from(socket);
    let outcome = match local_addr {
        SocketAddr::V4(_) => socket.set_tos_v4(tos),
        SocketAddr::V6(_) => {
            let result = socket.set_tclass_v6(tos);
            // Dual-stack: v4-mapped destinations egress via IPv4 and read IP_TOS, not IPV6_TCLASS.
            let _ = socket.set_tos_v4(tos);
            result
        }
    };
    if let Err(error) = outcome {
        tracing::warn!(
            target: "datapath",
            %local_addr,
            %dscp,
            tos,
            %error,
            "could not set the media DSCP marking on the endpoint socket; media flows unmarked"
        );
    }
}

/// RFC 7983 first-byte demux on a media socket: only RTP/RTCP ([`PacketClass::Media`], 128–191) may
/// drive the relay or move the latch. STUN/DTLS/TURN/garbage are dropped in M-S1 (ICE/DTLS land in
/// M-S3/M-S4). See `docs/security-and-nat.md` §4 layer 1.
fn is_rtp_or_rtcp(payload: &[u8]) -> bool {
    classify(payload) == PacketClass::Media
}

/// Whether `payload` is specifically RTCP: in the RTP/RTCP demux range with an RTCP payload type —
/// the second byte's 7-bit field in 64..=95 (RFC 5761 §4).
fn is_rtcp(payload: &[u8]) -> bool {
    is_rtp_or_rtcp(payload)
        && matches!(payload.get(1), Some(&byte1) if (64..=95).contains(&(byte1 & 0x7F)))
}

impl Inner {
    /// Everything a datagram that arrived on `endpoint` goes through after the socket read: the
    /// RFC 8656 de-encapsulation of anything the TURN server relayed, the full-agent STUN seam,
    /// the ICE-lite responder, and the installed flow. Shared by the UDP receive loop and by
    /// [`Datapath::ingest_relayed`], so a datagram that reached us over a TURN stream passes the
    /// same ICE gate, source gate, latch, stats and flows as one that arrived on the socket.
    ///
    /// `route` is the caller's cached [`Route`] for `endpoint`, refreshed here when stale.
    /// Synchronous: it runs on a relay shard thread, which has no executor to yield to.
    #[allow(
        clippy::too_many_arguments,
        reason = "one datagram's context, passed by reference rather than bundled per packet"
    )]
    fn receive(
        &self,
        endpoint: EndpointId,
        socket: &UdpSocket,
        stats: &StatsAtomic,
        route: &mut Option<Route>,
        source: SocketAddr,
        buffer: &mut [u8],
        len: usize,
    ) {
        let route = Route::current(route, self, endpoint, stats);
        // RFC 5766 §11 de-encapsulation, **before every other layer**. On a leg relaying through a
        // TURN allocation the peer's traffic arrives from the TURN server wrapped in ChannelData, so
        // unwrapping here — and rewriting the source back to the peer the channel belongs to — is
        // what lets the ICE responder, the source gate, the latch and the relay all keep working in
        // terms of the peer's own address, with no idea a relay is in the path.
        //
        // Scoped to datagrams actually from the allocation's server: ChannelData-shaped bytes from
        // anywhere else are left alone, so this can never be used to spoof a peer address.
        let ingress = {
            let relay = if route.turn {
                self.turn_relay.get(&endpoint)
            } else {
                None
            };
            relay_unwrap(relay.as_deref(), source, &buffer[..len])
        };
        let (payload_range, source) = match ingress {
            RelayIngress::Direct => (0..len, source),
            RelayIngress::Unwrapped { range, peer } => (range, peer),
            RelayIngress::Indication { payload, peer } => {
                // The DATA is smaller than the datagram it arrived in, so it fits the buffer.
                buffer[..payload.len()].copy_from_slice(&payload);
                (0..payload.len(), peer)
            }
            RelayIngress::Drop => {
                stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        // Shadow the raw datagram with the de-encapsulated view; everything below is unchanged.
        let len = {
            let start = payload_range.start;
            let end = payload_range.end;
            if start > 0 {
                buffer.copy_within(start..end, 0);
            }
            end - start
        };

        // RFC 7983 demux for ICE: STUN (first byte 0..=3) drives connectivity checks on endpoints
        // that carry ICE credentials.
        if classify(&buffer[..len]) == PacketClass::Stun {
            // Full-agent seam (RFC 7675 consent): forward the raw STUN to the engine's checker so it
            // can correlate its own Binding responses — which the responder below otherwise drops.
            // Bounded sink, drop-on-full; forwarded for requests too (the checker ignores those).
            if let Some(sender) = self.ice_events.get(&endpoint).map(|entry| entry.clone()) {
                let _ = sender.try_send(IceDatapathEvent {
                    endpoint,
                    source,
                    arrival_tick: self.clock.load(Ordering::Relaxed),
                    datagram: Bytes::copy_from_slice(&buffer[..len]),
                });
            }
            // A full-agent endpoint answers nothing here: the engine's RFC 8445 agent owns request
            // handling (it needs the role, the checklist, and the nomination state to answer
            // correctly) and is the only thing that may adopt a source. Forwarding above already
            // handed it the datagram; stop, so the responder cannot also answer and latch behind the
            // agent's back.
            if self.ice_forward_only.contains_key(&endpoint) {
                return;
            }
            // The generation first, the credentials second: see `Inner::session_generation`.
            let generation = self.session_generation(endpoint);
            if let Some(ice) = self.ice.get(&endpoint).map(|config| config.clone()) {
                handle_stun(
                    socket,
                    endpoint,
                    source,
                    &buffer[..len],
                    (&ice, generation),
                    self,
                    stats,
                );
                return;
            }
            // No ICE credentials: do *not* drop here — fall through to the installed flow. A TURN
            // relay endpoint (`FlowAction::Redirect`, docs/security-and-nat.md §11) must hand
            // whatever the peer sends — including STUN-shaped bytes — to the allocation actor. A
            // media `Forward` endpoint still drops non-RTP inside `dispatch` (the layer-1 demux), so
            // this never lets STUN reach the media latch.
        }
        self.dispatch(endpoint, source, &buffer[..len], stats, route);
    }
}

impl Datapath for UdpLoopbackDatapath {
    async fn alloc_endpoint(&self) -> Result<Endpoint, DatapathError> {
        self.alloc_on(self.inner.bind_ip).await
    }

    async fn alloc_endpoint_for(&self, family: AddressFamily) -> Result<Endpoint, DatapathError> {
        self.alloc_on(self.bind_ip_for(family)?).await
    }

    async fn alloc_endpoint_on_port(
        &self,
        family: AddressFamily,
        port: u16,
    ) -> Result<Endpoint, DatapathError> {
        self.alloc_specific(family, port).await
    }

    async fn alloc_endpoint_on(&self, bind_ip: IpAddr) -> Result<Endpoint, DatapathError> {
        self.alloc_on(bind_ip).await
    }

    async fn alloc_endpoint_on_port_at(
        &self,
        bind_ip: IpAddr,
        port: u16,
    ) -> Result<Endpoint, DatapathError> {
        self.alloc_specific_on(bind_ip, port).await
    }

    fn install_flow(&self, endpoint: EndpointId, action: FlowAction) -> Result<(), DatapathError> {
        if !self.inner.endpoints.contains_key(&endpoint) {
            return Err(DatapathError::UnknownEndpoint(endpoint));
        }
        let previous = self.inner.flows.insert(endpoint, action);
        if let FlowAction::Forward(rule) = action {
            self.inner.forget_stale_latches(endpoint, previous, &rule);
            // `forget_stale_latches` may have dropped the peer's latch, which the peer's route reads.
            self.inner.touch(rule.out_endpoint);
        }
        self.inner.touch(endpoint);
        Ok(())
    }

    fn remove_flow(&self, endpoint: EndpointId) {
        self.inner.flows.remove(&endpoint);
        self.inner.touch(endpoint);
    }

    async fn remove_endpoint(&self, endpoint: EndpointId) {
        // The entry is gone from the map before the per-endpoint state below, so `touch` cannot find
        // it: keep its counters to announce the removal to every route that forwards through it.
        let mut removed_stats = None;
        if let Some((_, entry)) = self.inner.endpoints.remove(&endpoint) {
            removed_stats = Some(entry.stats.clone());
            // Release the range port back to the pool (if a range is configured), reading the bound
            // port off the socket before it is dropped, so the port can be re-allocated.
            if let Some(pool) = &self.inner.ports {
                if let Ok(local) = entry.socket.get_ref().local_addr() {
                    pool.release(local.port());
                }
            }
            // Stop the relay shard receiving on it and wait for the shard to drop its socket clone,
            // then wait out every other holder and drop ours, so the OS socket is fully closed
            // before we return. A range port is then immediately re-bindable — needed for a
            // same-port HA restore and for tight port-churn. (A peer's cached route holds the
            // socket only weakly, but upgrades it for the length of a send; so does `send`.)
            let EndpointEntry { socket, shard, .. } = entry;
            shard.unregister(endpoint, &socket).await;
            socket_close::close_when_unshared(socket).await;
            // Release the pool slot only when an endpoint was actually removed (idempotent).
            self.inner.live.fetch_sub(1, Ordering::AcqRel);
        }
        self.inner.flows.remove(&endpoint);
        self.inner.forget_ice(endpoint);
        self.inner.superseded.remove(&endpoint);
        self.inner.ice_events.remove(&endpoint);
        self.inner.ice_forward_only.remove(&endpoint);
        self.inner.ice_validated.remove(&endpoint);
        if self.inner.turn_relay.remove(&endpoint).is_some() {
            self.inner.turn_relay_count.fetch_sub(1, Ordering::Relaxed);
        }
        if let Some(stats) = removed_stats {
            stats.generation.fetch_add(1, Ordering::Release);
        }
    }

    async fn send(
        &self,
        endpoint: EndpointId,
        dst: SocketAddr,
        data: &[u8],
    ) -> Result<usize, DatapathError> {
        let (socket, stats) = match self.inner.endpoints.get(&endpoint) {
            Some(entry) => (entry.socket.clone(), entry.stats.clone()),
            None => return Err(DatapathError::UnknownEndpoint(endpoint)),
        };
        // RFC 5766 §11: on a leg relaying through a TURN allocation, traffic to a **bound** peer is
        // wrapped in ChannelData and addressed to the server — the peer is not reachable from here
        // directly, that is the whole reason the allocation exists. A destination with no channel
        // (the server itself, or a peer we reach over a host/srflx candidate) is sent untouched.
        let egress = match self.inner.turn_relay.get(&endpoint) {
            Some(relay) => relay_egress(&relay, dst, data),
            None => RelayEgress::Direct,
        };
        let sent = emit(&socket, egress, dst, data)
            .await
            .map_err(DatapathError::Send)?;
        stats.packets_out.fetch_add(1, Ordering::Relaxed);
        stats.bytes_out.fetch_add(sent as u64, Ordering::Relaxed);
        Ok(sent)
    }

    fn stats(&self, endpoint: EndpointId) -> Option<EndpointStats> {
        self.inner
            .endpoints
            .get(&endpoint)
            .map(|e| e.stats.snapshot())
    }

    fn now_ticks(&self) -> u64 {
        self.inner.clock.load(Ordering::Relaxed)
    }

    fn now_micros(&self) -> u64 {
        self.inner.micros()
    }

    /// The loopback backend's clock is purely logical, so the media-timeout sweep drives it through
    /// the trait. Delegates to the inherent [`Self::advance_clock`] (which concrete call sites still
    /// resolve to directly, inherent-over-trait), keeping the advance logic in one place.
    fn advance_clock(&self, ticks: u64) {
        UdpLoopbackDatapath::advance_clock(self, ticks);
    }

    fn last_activity(&self, endpoint: EndpointId) -> Option<u64> {
        self.inner
            .endpoints
            .get(&endpoint)
            .map(|entry| entry.stats.last_seen.load(Ordering::Relaxed))
    }

    fn ice_consent_tick(&self, endpoint: EndpointId) -> Option<u64> {
        let entry = self.inner.endpoints.get(&endpoint)?;
        self.inner
            .ice
            .contains_key(&endpoint)
            .then(|| entry.stats.last_consent.load(Ordering::Relaxed))
    }

    fn note_dropped(&self, endpoint: EndpointId) {
        if let Some(entry) = self.inner.endpoints.get(&endpoint) {
            entry.stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn note_activity(&self, endpoint: EndpointId) {
        if let Some(entry) = self.inner.endpoints.get(&endpoint) {
            entry
                .stats
                .last_seen
                .store(self.inner.clock.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }

    async fn ingest_relayed(&self, endpoint: EndpointId, frame: &[u8]) -> bool {
        // Only the allocation's own stream may deliver here, and only relayed message shapes.
        let Some(first) = frame.first().copied() else {
            return false;
        };
        if !(siphon_rtp_stun::turn::is_channel_data(first) || is_data_indication(frame)) {
            return false;
        }
        let Some(server) = self
            .inner
            .turn_relay
            .get(&endpoint)
            .map(|relay| relay.server)
        else {
            return false;
        };
        let (socket, stats) = match self.inner.endpoints.get(&endpoint) {
            Some(entry) => (entry.socket.clone(), entry.stats.clone()),
            None => return false,
        };
        stats.packets_in.fetch_add(1, Ordering::Relaxed);
        stats
            .bytes_in
            .fetch_add(frame.len() as u64, Ordering::Relaxed);
        let mut buffer = frame.to_vec();
        // A stream frame does not arrive on a relay shard, so it resolves a route of its own.
        let mut route = None;
        self.inner.receive(
            endpoint,
            socket.get_ref(),
            &stats,
            &mut route,
            server,
            &mut buffer,
            frame.len(),
        );
        true
    }

    fn set_turn_relay(&self, endpoint: EndpointId, relay: Option<crate::TurnRelay>) {
        match relay {
            Some(relay) => {
                if self.inner.turn_relay.insert(endpoint, relay).is_none() {
                    self.inner.turn_relay_count.fetch_add(1, Ordering::Relaxed);
                }
            }
            None => {
                if self.inner.turn_relay.remove(&endpoint).is_some() {
                    self.inner.turn_relay_count.fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
        self.inner.touch(endpoint);
    }

    fn turn_relay(&self, endpoint: EndpointId) -> Option<crate::TurnRelay> {
        self.inner
            .turn_relay
            .get(&endpoint)
            .map(|relay| relay.value().clone())
    }

    fn supports_turn_relay(&self) -> bool {
        true
    }

    fn set_ice(&self, endpoint: EndpointId, config: Option<IceConfig>) {
        let cleared = config.is_none();
        self.inner.install_ice(endpoint, config);
        if cleared {
            self.inner.ice_events.remove(&endpoint);
            self.inner.ice_forward_only.remove(&endpoint);
            self.inner.ice_validated.remove(&endpoint);
        }
        self.inner.touch(endpoint);
    }

    fn set_ice_agent(
        &self,
        endpoint: EndpointId,
        config: IceConfig,
        mode: IceAgentMode,
        events: flume::Sender<IceDatapathEvent>,
    ) {
        // The credentials stay installed either way: they arm the layer-4 media gate, which forwards
        // media only from the adopted source. What `mode` decides is who answers checks (and so who
        // may adopt) — the datapath's ice-lite responder, or the engine's full agent.
        self.inner.install_ice(endpoint, Some(config));
        self.inner.ice_events.insert(endpoint, events);
        match mode {
            IceAgentMode::RespondAndForward => {
                self.inner.ice_forward_only.remove(&endpoint);
            }
            IceAgentMode::ForwardOnly => {
                self.inner.ice_forward_only.insert(endpoint, ());
            }
        }
        self.inner.touch(endpoint);
    }

    fn ice_generation(&self, endpoint: EndpointId) -> u64 {
        self.inner.session_generation(endpoint)
    }

    fn propose_ice_move(&self, endpoint: EndpointId, source: SocketAddr, generation: u64) -> bool {
        self.inner.propose_move(endpoint, source, generation)
    }

    fn withdraw_ice_move(&self, endpoint: EndpointId, source: SocketAddr) -> bool {
        self.inner.withdraw_move(endpoint, source)
    }

    fn take_ice_moves(&self) -> Vec<(EndpointId, SocketAddr)> {
        self.inner.take_moves()
    }

    fn set_ice_move_authority(&self, endpoint: EndpointId, authority: crate::IceMoveAuthority) {
        self.inner.set_move_authority(endpoint, authority);
    }

    fn mark_ice_checks_unseen(&self, endpoint: EndpointId, config: &IceConfig) {
        self.inner.mark_checks_unseen(endpoint, config);
    }

    fn seed_ice_checks(&self, endpoint: EndpointId, config: &IceConfig, transactions: &[[u8; 12]]) {
        self.inner.seed_checks(endpoint, config, transactions);
    }

    fn take_ice_move_probes(&self) -> Vec<crate::IceMoveProbe> {
        self.inner.take_probes()
    }

    fn settle_ice_move_probe(&self, probe: &crate::IceMoveProbe, authenticated: bool) -> bool {
        self.inner.settle_probe(probe, authenticated)
    }

    fn ice_move_counters(&self, endpoint: EndpointId) -> crate::IceMoveCounters {
        self.inner.move_counters(endpoint)
    }

    fn ice_move_totals(&self) -> crate::IceMoveCounters {
        self.inner.move_totals()
    }

    fn adopt_source_in_session(
        &self,
        endpoint: EndpointId,
        source: SocketAddr,
        generation: u64,
    ) -> bool {
        self.inner.adopt_in_session(endpoint, source, generation)
    }

    fn adopt_source(&self, endpoint: EndpointId, source: SocketAddr) {
        // Same write the responder performs on a nominating check — relocated to the agent, which on a
        // full-agent endpoint is the only thing entitled to make it.
        self.inner
            .latched
            .insert(endpoint, SourceLatch { source, ssrc: None });
        self.inner.touch(endpoint);
        self.inner.publish_ice_validated(endpoint);
    }

    fn adopt_nominated_source(&self, endpoint: EndpointId, source: SocketAddr, priority: u32) {
        self.inner.adopt_nominated(endpoint, source, priority);
    }

    fn latched_source(&self, endpoint: EndpointId) -> Option<SocketAddr> {
        self.inner.latched.get(&endpoint).map(|latch| latch.source)
    }

    fn latched_ssrc(&self, endpoint: EndpointId) -> Option<u32> {
        self.inner
            .latched
            .get(&endpoint)
            .and_then(|latch| latch.ssrc)
    }

    fn ice_validated_source(&self, endpoint: EndpointId) -> Option<SocketAddr> {
        // Only an ICE endpoint has a *validated* source. On one, `handle_stun` is the sole writer of
        // `latched` — media never creates or moves it (`Inner::dispatch`, layer 4) — so the latch is
        // exactly the check-validated path. On a non-ICE endpoint the same map holds a media latch
        // that no connectivity check ever authenticated; reporting that as validated would let a
        // consent check (and, later, the full agent) treat an unauthenticated source as a selected
        // pair. Gate on the credentials, not on the latch alone.
        if !self.inner.ice.contains_key(&endpoint) {
            return None;
        }
        self.inner.latched.get(&endpoint).map(|latch| latch.source)
    }

    fn watch_ice_validated(
        &self,
        endpoint: EndpointId,
    ) -> Option<tokio::sync::watch::Receiver<Option<SocketAddr>>> {
        // The same credential test as `ice_validated_source`: on a non-ICE endpoint `latched` is a media
        // latch no check authenticated, and nothing gates that endpoint on a check anyway.
        if !self.inner.ice.contains_key(&endpoint) {
            return None;
        }
        let subscription = self
            .inner
            .ice_validated
            .entry(endpoint)
            .or_insert_with(|| tokio::sync::watch::Sender::new(None))
            .subscribe();
        // Catch up with a check validated before this endpoint had a publisher.
        self.inner.publish_ice_validated(endpoint);
        Some(subscription)
    }

    fn observe_rtcp(&self) -> flume::Receiver<ObservedRtcp> {
        self.inner.observe_enabled.store(true, Ordering::Relaxed);
        self.inner.observe_rx.clone()
    }

    fn rtcp_tap(&self) -> Option<flume::Sender<ObservedRtcp>> {
        self.inner
            .observe_enabled
            .load(Ordering::Relaxed)
            .then(|| self.inner.observe_tx.clone())
    }

    /// A clone of the shared Redirect stream; all redirected endpoints feed this one MPMC receiver.
    fn rx(&self) -> flume::Receiver<RxPacket> {
        self.inner.redirect_rx.clone()
    }
}

#[cfg(test)]
mod ice_alloc_tests;
#[cfg(test)]
mod tests {
    // The responder itself now lives in the parent module (shared with the XDP backend), so the STUN
    // codec is only needed here, to build the checks these tests feed it.
    use crate::IceMoveAuthority;
    use siphon_rtp_stun as stun;

    use super::*;
    use crate::{ForwardRule, IceConfig, SourceFilter};
    use std::time::Duration;
    // The test phones are ordinary async sockets; the endpoints under test are the reactor's.
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    const SHORT: Duration = Duration::from_secs(1);
    const NEGATIVE: Duration = Duration::from_millis(150);

    // Tests that bind a fixed port use 28000-29010, below Linux's ephemeral range (32768-60999 by
    // default) and clear of the well-known services that sit there (Syncthing's 21027/22000), and
    // each test its own window. A fixed port inside the ephemeral range can be taken
    // at any moment by a `bind(:0)` in a test running in parallel, which fails the fixed bind with
    // `EADDRINUSE` (or a one-port pool with `PoolExhausted`) for a reason that is not the code's.

    /// A test "phone": a loopback UDP socket standing in for a SIP endpoint.
    async fn phone() -> (UdpSocket, SocketAddr) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind phone");
        let addr = socket.local_addr().expect("phone addr");
        (socket, addr)
    }

    /// A phone whose receive buffer holds `datagrams` small datagrams. The kernel charges each
    /// loopback datagram about 768 bytes of buffer however short it is, so the 208 KiB default
    /// holds fewer than 300: a callee that a relay fills faster than the test task reads it
    /// drops the excess (`UdpRcvbufErrors`), a loss of the harness's socket, not of the relay.
    async fn phone_buffering(datagrams: usize) -> (UdpSocket, SocketAddr) {
        let (socket, addr) = phone().await;
        socket2::SockRef::from(&socket)
            .set_recv_buffer_size(datagrams * 2048)
            .expect("size phone receive buffer");
        (socket, addr)
    }

    /// The reactor's `(waits, datagrams)` once it has counted `expected` datagrams since `before`.
    /// A shard adds a pass's datagrams to its counter after the pass, which is after the last
    /// of them was relayed, so a test that has just received it can read the counter a moment
    /// early: the count is bookkeeping that trails the relay, not a datagram lost.
    async fn counters_after(
        datapath: &UdpLoopbackDatapath,
        before: (u64, u64),
        expected: u64,
    ) -> (u64, u64) {
        let deadline = std::time::Instant::now() + SHORT;
        loop {
            let (waits, datagrams) = datapath.inner.reactor.counters();
            if datagrams - before.1 >= expected || std::time::Instant::now() >= deadline {
                return (waits - before.0, datagrams - before.1);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// Read back the kernel's actual TOS byte for an endpoint this backend bound — proof the
    /// marking reached the socket, not just our own copy of the setting.
    fn readback_tos(datapath: &UdpLoopbackDatapath, endpoint: EndpointId) -> u32 {
        let entry = datapath
            .inner
            .endpoints
            .get(&endpoint)
            .expect("endpoint is registered");
        socket2::SockRef::from(entry.socket.as_ref())
            .tos_v4()
            .expect("getsockopt(IP_TOS)")
    }

    #[tokio::test]
    async fn media_sockets_are_marked_expedited_forwarding_by_default() {
        let datapath = UdpLoopbackDatapath::new();
        assert_eq!(datapath.dscp(), Dscp::EF);
        let endpoint = datapath.alloc_endpoint().await.expect("alloc");
        // DSCP 46 << 2 == 184, the same TOS byte Asterisk writes for `tos_audio=ef`.
        assert_eq!(readback_tos(&datapath, endpoint.id), 184);
    }

    #[tokio::test]
    async fn with_dscp_overrides_the_default_marking() {
        let datapath = UdpLoopbackDatapath::new().with_dscp(Dscp::CS3);
        let endpoint = datapath.alloc_endpoint().await.expect("alloc");
        assert_eq!(readback_tos(&datapath, endpoint.id), 96);
    }

    #[tokio::test]
    async fn best_effort_leaves_the_tos_byte_untouched() {
        // BE means "do not mark" — the option is never set, so the socket keeps the kernel default
        // (0) rather than being explicitly overwritten. An operator marking upstream survives.
        let datapath = UdpLoopbackDatapath::new().with_dscp(Dscp::BE);
        let endpoint = datapath.alloc_endpoint().await.expect("alloc");
        assert_eq!(readback_tos(&datapath, endpoint.id), 0);
    }

    #[tokio::test]
    async fn a_port_range_endpoint_is_marked_too() {
        // The HA/firewallable bind path is a different branch from the ephemeral one; both mark.
        let datapath =
            UdpLoopbackDatapath::with_port_range(IpAddr::V4(Ipv4Addr::LOCALHOST), 28000, 28010);
        let endpoint = datapath.alloc_endpoint().await.expect("alloc");
        assert_eq!(readback_tos(&datapath, endpoint.id), 184);
    }

    #[tokio::test]
    async fn a_restored_specific_port_endpoint_is_marked_too() {
        // `alloc_specific` is the HA-takeover bind; a standby's media must not lose its marking.
        let datapath =
            UdpLoopbackDatapath::with_port_range(IpAddr::V4(Ipv4Addr::LOCALHOST), 28100, 28110);
        let endpoint = datapath
            .alloc_specific(AddressFamily::V4, 28105)
            .await
            .expect("alloc specific");
        assert_eq!(endpoint.local_addr.port(), 28105);
        assert_eq!(readback_tos(&datapath, endpoint.id), 184);
    }

    #[tokio::test]
    async fn an_ipv6_endpoint_is_marked_via_the_traffic_class_octet() {
        let datapath = UdpLoopbackDatapath::with_bind_ip(IpAddr::V6(Ipv6Addr::LOCALHOST));
        let endpoint = datapath
            .alloc_endpoint_for(AddressFamily::V6)
            .await
            .expect("alloc v6");
        let entry = datapath
            .inner
            .endpoints
            .get(&endpoint.id)
            .expect("endpoint is registered");
        let tclass = socket2::SockRef::from(entry.socket.as_ref())
            .tclass_v6()
            .expect("getsockopt(IPV6_TCLASS)");
        assert_eq!(tclass, 184);
    }

    #[tokio::test]
    async fn marking_does_not_disturb_the_relay_path() {
        // The marking is a socket option, not a packet rewrite: a marked endpoint still relays
        // byte-for-byte. Guards against a future "mark by rewriting the datagram" regression.
        let datapath = UdpLoopbackDatapath::new();
        let left = datapath.alloc_endpoint().await.expect("alloc left");
        let right = datapath.alloc_endpoint().await.expect("alloc right");
        let (phone_a, addr_a) = phone().await;
        let (phone_b, addr_b) = phone().await;
        datapath
            .install_flow(
                left.id,
                FlowAction::Forward(ForwardRule::signalled(right.id, Some(addr_b), addr_a.ip())),
            )
            .expect("install flow");
        let packet = [0x80u8, 0x00, 0x12, 0x34, 0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4];
        phone_a
            .send_to(&packet, left.local_addr)
            .await
            .expect("send");
        let (received, _from) = recv(&phone_b).await;
        assert_eq!(received, packet);
    }

    async fn recv(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
        let mut buffer = [0u8; MAX_DATAGRAM];
        let (len, from) = timeout(SHORT, socket.recv_from(&mut buffer))
            .await
            .expect("recv did not time out")
            .expect("recv ok");
        (buffer[..len].to_vec(), from)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relays_in_both_directions() {
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (phone_a, addr_a) = phone().await;
        let (phone_b, addr_b) = phone().await;

        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule {
                    out_endpoint: leg_b.id,
                    out_dst: Some(addr_b),
                    accepted_source: SourceFilter::Any,
                    latch: LatchPolicy::Off,
                    rtcp_to_userspace: false,
                }),
            )
            .expect("flow a");
        datapath
            .install_flow(
                leg_b.id,
                FlowAction::Forward(ForwardRule {
                    out_endpoint: leg_a.id,
                    out_dst: Some(addr_a),
                    accepted_source: SourceFilter::Any,
                    latch: LatchPolicy::Off,
                    rtcp_to_userspace: false,
                }),
            )
            .expect("flow b");

        // A -> engine(leg_a) -> phone_b, leaving from the engine's B-facing port.
        phone_a
            .send_to(&rtp(0x0A0A_0A0A, 1), leg_a.local_addr)
            .await
            .expect("send a");
        let (data, from) = recv(&phone_b).await;
        assert_eq!(data, rtp(0x0A0A_0A0A, 1));
        assert_eq!(from, leg_b.local_addr);

        // B -> engine(leg_b) -> phone_a, leaving from the engine's A-facing port.
        phone_b
            .send_to(&rtp(0x0B0B_0B0B, 1), leg_b.local_addr)
            .await
            .expect("send b");
        let (data, from) = recv(&phone_a).await;
        assert_eq!(data, rtp(0x0B0B_0B0B, 1));
        assert_eq!(from, leg_a.local_addr);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn latching_resolves_unknown_destination() {
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (phone_a, addr_a) = phone().await;
        let (phone_b, addr_b) = phone().await;

        // Toward B we know the address; toward A we do not yet — only latching can resolve it.
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule::symmetric(leg_b.id, Some(addr_b))),
            )
            .expect("flow a");
        datapath
            .install_flow(
                leg_b.id,
                FlowAction::Forward(ForwardRule::symmetric(leg_a.id, None)),
            )
            .expect("flow b");

        // Before A has spoken, B->A has no destination and must be dropped (not delivered).
        phone_b
            .send_to(&rtp(0x0B0B_0B0B, 1), leg_b.local_addr)
            .await
            .expect("send early");
        let mut scratch = [0u8; MAX_DATAGRAM];
        assert!(
            timeout(NEGATIVE, phone_a.recv_from(&mut scratch))
                .await
                .is_err(),
            "B->A must not be delivered before A is latched"
        );

        // A speaks: this latches leg_a's source to phone_a, and is forwarded to B.
        phone_a
            .send_to(&rtp(0x0A0A_0A0A, 1), leg_a.local_addr)
            .await
            .expect("send a");
        let (data, _) = recv(&phone_b).await;
        assert_eq!(data, rtp(0x0A0A_0A0A, 1));

        // Now B->A resolves via the latched address even though out_dst was None.
        phone_b
            .send_to(&rtp(0x0B0B_0B0B, 2), leg_b.local_addr)
            .await
            .expect("send b");
        let (data, from) = recv(&phone_a).await;
        assert_eq!(data, rtp(0x0B0B_0B0B, 2));
        assert_eq!(from, leg_a.local_addr);
        let _ = addr_a;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn redirect_delivers_to_rx_stream() {
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let (phone, addr) = phone().await;
        datapath
            .install_flow(leg.id, FlowAction::Redirect)
            .expect("redirect flow");
        let rx = datapath.rx();

        phone
            .send_to(b"media-frame", leg.local_addr)
            .await
            .expect("send");
        let packet = timeout(SHORT, rx.recv_async())
            .await
            .expect("no timeout")
            .expect("packet");
        assert_eq!(packet.endpoint, leg.id);
        assert_eq!(packet.source, addr);
        assert_eq!(&packet.data[..], b"media-frame");
    }

    /// A scripted microsecond source: returns the next value of `script`, repeating the last.
    fn scripted(script: &'static [u64]) -> MicrosSource {
        let next = Arc::new(AtomicUsize::new(0));
        Arc::new(move || {
            let at = next.fetch_add(1, Ordering::Relaxed).min(script.len() - 1);
            script[at]
        })
    }

    #[test]
    fn the_logical_clock_is_the_default_microsecond_source() {
        let datapath = UdpLoopbackDatapath::new();
        assert_eq!(datapath.microsecond_clock(), MicrosecondClock::Logical);
        assert_eq!(datapath.now_micros(), FIRST_TICK * 20_000);
        datapath.advance_clock(3);
        assert_eq!(datapath.now_micros(), (FIRST_TICK + 3) * 20_000);
    }

    #[test]
    fn a_monotonic_source_drives_now_micros_at_microsecond_resolution() {
        let datapath =
            UdpLoopbackDatapath::new().with_micros_source(scripted(&[10, 17, 1_000_003]));
        assert_eq!(datapath.microsecond_clock(), MicrosecondClock::Monotonic);
        assert_eq!(datapath.now_micros(), 10);
        assert_eq!(datapath.now_micros(), 17);
        assert_eq!(datapath.now_micros(), 1_000_003);
        // The tick clock stays logical: a source never moves it.
        assert_eq!(datapath.now_ticks(), FIRST_TICK);
        datapath.advance_clock(2);
        assert_eq!(datapath.now_ticks(), FIRST_TICK + 2);
    }

    #[test]
    fn the_real_monotonic_clock_never_runs_backwards() {
        let datapath = UdpLoopbackDatapath::new().with_monotonic_micros();
        assert_eq!(datapath.microsecond_clock(), MicrosecondClock::Monotonic);
        let first = datapath.now_micros();
        let second = datapath.now_micros();
        assert!(second >= first);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn redirect_arrival_follows_the_monotonic_source_at_microsecond_resolution() {
        let datapath = UdpLoopbackDatapath::new().with_micros_source(scripted(&[123_457]));
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let (phone, _) = phone().await;
        datapath
            .install_flow(leg.id, FlowAction::Redirect)
            .expect("redirect flow");
        let rx = datapath.rx();
        phone
            .send_to(b"media-frame", leg.local_addr)
            .await
            .expect("send");
        let packet = timeout(SHORT, rx.recv_async())
            .await
            .expect("no timeout")
            .expect("packet");
        assert_eq!(packet.arrival, 123_457);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn redirect_arrival_on_the_logical_clock_is_unchanged() {
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let (phone, _) = phone().await;
        datapath
            .install_flow(leg.id, FlowAction::Redirect)
            .expect("redirect flow");
        let rx = datapath.rx();
        phone
            .send_to(b"media-frame", leg.local_addr)
            .await
            .expect("send");
        let packet = timeout(SHORT, rx.recv_async())
            .await
            .expect("no timeout")
            .expect("packet");
        assert_eq!(packet.arrival, FIRST_TICK * 20_000);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn redirect_delivers_stun_shaped_datagram_raw_without_latching() {
        // A TURN relay endpoint (FlowAction::Redirect, no ICE creds) must hand the allocation actor
        // whatever the peer sends — including a STUN/TURN-shaped datagram (first byte in 0..=3) that
        // a media socket's layer-1 demux would drop — raw, and must never write the media latch.
        // (docs/security-and-nat.md §11.)
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let (phone, addr) = phone().await;
        datapath
            .install_flow(leg.id, FlowAction::Redirect)
            .expect("redirect flow");
        let rx = datapath.rx();

        // First byte 0x00: the STUN/TURN band. On a media (Forward) port this is layer-1 dropped.
        let datagram = [0x00u8, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42, 1, 2, 3, 4];
        phone
            .send_to(&datagram, leg.local_addr)
            .await
            .expect("send");
        let packet = timeout(SHORT, rx.recv_async())
            .await
            .expect("no timeout")
            .expect("packet");
        assert_eq!(packet.endpoint, leg.id);
        assert_eq!(packet.source, addr);
        assert_eq!(&packet.data[..], &datagram);
        // The latch is never written for a Redirect endpoint — the TURN permission model is the
        // source gate, not symmetric-RTP latching.
        assert!(
            datapath.inner.latched.get(&leg.id).is_none(),
            "a Redirect endpoint must never latch"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ice_redirect_endpoint_hands_up_media_only_from_a_stun_validated_source() {
        // The `Redirect` counterpart of `ice_forward_leg_forwards_media_only_from_a_stun_validated_source`.
        // A userspace-owned leg (conference seat, promoted relay, SRTP/DTLS bridge) is a `Redirect`
        // endpoint, and an ICE one must be gated by the same layer 4 the relay path enforces: media
        // reaches its consumer only from the source a connectivity check validated, never before one
        // has, and never from a different source afterwards. Without this the consumer's own
        // signalled-source gate is the only thing left — and an ICE leg deliberately runs that gate
        // open, because a peer-reflexive check legitimately arrives from a transport the SDP never
        // carried (RFC 8445 §7.3.1.3). docs/security-and-nat.md §4 layer 4; RFC 8445 §7.
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        datapath.set_ice(
            leg.id,
            Some(IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            }),
        );
        datapath
            .install_flow(leg.id, FlowAction::Redirect)
            .expect("redirect flow");
        let rx = datapath.rx();

        // Pre-check spray: an attacker's RTP arrives before any connectivity check.
        let (attacker, _) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        attacker
            .send_to(&rtp(0xAAAA_AAAA, 1), leg.local_addr)
            .await
            .expect("attacker send");
        assert!(
            timeout(NEGATIVE, rx.recv_async()).await.is_err(),
            "media before any STUN validation must be dropped, not redirected to the consumer"
        );

        // A valid connectivity check from the real peer adopts its source.
        let (peer, peer_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let check = nominating_check(&[9u8; 12], NOMINATED_PRIORITY);
        peer.send_to(&check, leg.local_addr)
            .await
            .expect("send check");
        let _ = recv(&peer).await; // await the success response so the adoption has completed

        // The validated peer's media now reaches the consumer.
        peer.send_to(&rtp(0x1234_5678, 1), leg.local_addr)
            .await
            .expect("peer rtp");
        let packet = timeout(SHORT, rx.recv_async())
            .await
            .expect("no timeout")
            .expect("packet");
        assert_eq!(packet.source, peer_addr);
        assert_eq!(&packet.data[..], rtp(0x1234_5678, 1).as_slice());

        // A different source spraying after adoption is still rejected — media never creates or
        // moves an ICE endpoint's latch.
        attacker
            .send_to(&rtp(0xBBBB_BBBB, 2), leg.local_addr)
            .await
            .expect("attacker rtp");
        assert!(
            timeout(NEGATIVE, rx.recv_async()).await.is_err(),
            "a different source after adoption must not be redirected (no media re-latch on ICE)"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ice_redirect_endpoint_still_hands_up_non_rtp_from_the_validated_source() {
        // The layer-4 gate on the `Redirect` path is a *source* gate, not the relay path's layer-1
        // RFC 7983 demux. A DTLS-SRTP leg's handshake records (first byte 20..=63) are not RTP and
        // must still reach the DTLS bridge — the handshake keys the pair ICE chose (RFC 5764; RFC
        // 8445 §12), so dropping them would deadlock every secure ICE leg.
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        datapath.set_ice(
            leg.id,
            Some(IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            }),
        );
        datapath
            .install_flow(leg.id, FlowAction::Redirect)
            .expect("redirect flow");
        let rx = datapath.rx();

        let (peer, peer_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let check = nominating_check(&[9u8; 12], NOMINATED_PRIORITY);
        peer.send_to(&check, leg.local_addr)
            .await
            .expect("send check");
        let _ = recv(&peer).await;

        // A DTLS handshake record (content type 22, DTLS 1.2 version) from the validated source.
        let record = [0x16u8, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        peer.send_to(&record, leg.local_addr)
            .await
            .expect("peer dtls");
        let packet = timeout(SHORT, rx.recv_async())
            .await
            .expect("no timeout")
            .expect("packet");
        assert_eq!(packet.source, peer_addr);
        assert_eq!(&packet.data[..], &record);

        // The same record from an unvalidated source is dropped: DTLS runs *over* the pair ICE chose.
        let (attacker, _) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        attacker
            .send_to(&record, leg.local_addr)
            .await
            .expect("attacker dtls");
        assert!(
            timeout(NEGATIVE, rx.recv_async()).await.is_err(),
            "a DTLS record from an unvalidated source must not reach the handshake"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drop_action_and_stats_counters() {
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (phone_a, _addr_a) = phone().await;
        let (phone_b, addr_b) = phone().await;

        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule {
                    out_endpoint: leg_b.id,
                    out_dst: Some(addr_b),
                    accepted_source: SourceFilter::Any,
                    latch: LatchPolicy::Off,
                    rtcp_to_userspace: false,
                }),
            )
            .expect("flow a");
        datapath
            .install_flow(leg_b.id, FlowAction::Drop)
            .expect("drop flow");

        let forwarded = rtp(0x00C0_FFEE, 1);
        phone_a
            .send_to(&forwarded, leg_a.local_addr)
            .await
            .expect("send a");
        let _ = recv(&phone_b).await;
        // B's datagram is dropped by the Drop flow.
        phone_b
            .send_to(b"dropped", leg_b.local_addr)
            .await
            .expect("send b");

        // Poll until the dropped counter lands (the receive task runs asynchronously).
        let mut dropped = 0;
        for _ in 0..50 {
            dropped = datapath.stats(leg_b.id).expect("stats b").packets_dropped;
            if dropped >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(dropped, 1, "B's datagram should be counted as dropped");

        let stats_a = datapath.stats(leg_a.id).expect("stats a");
        assert_eq!(stats_a.packets_in, 1);
        let stats_b = datapath.stats(leg_b.id).expect("stats b");
        assert_eq!(stats_b.packets_out, 1, "one datagram forwarded out of B");
        assert_eq!(stats_b.bytes_out, forwarded.len() as u64);
    }

    // --- TURN relay seam (RFC 5766 §11) --------------------------------------------------------

    /// A stand-in TURN server socket plus the relay config pointing an endpoint at it.
    async fn turn_relay_for(peer: SocketAddr) -> (UdpSocket, crate::TurnRelay, u16) {
        let (server, server_addr) = phone().await;
        const CHANNEL: u16 = 0x4001;
        let relay = crate::TurnRelay {
            carrier: crate::TurnCarrier::Udp,
            server: server_addr,
            channels: vec![(peer, CHANNEL)],
            permitted: vec![peer],
        };
        (server, relay, CHANNEL)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relayed_egress_is_channel_wrapped_and_sent_to_the_turn_server() {
        // The peer is not reachable from this endpoint directly — that is why the allocation exists
        // — so `send` must address the server and wrap, not send to the peer.
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let (_peer_socket, peer_addr) = phone().await;
        let (server, relay, channel) = turn_relay_for(peer_addr).await;
        datapath.set_turn_relay(leg.id, Some(relay));

        let payload = rtp(0x0A0A_0A0A, 1);
        datapath
            .send(leg.id, peer_addr, &payload)
            .await
            .expect("send");

        let (wire, from) = recv(&server).await;
        assert_eq!(
            from.port(),
            leg.local_addr.port(),
            "sent from the leg's own socket"
        );
        let framed = siphon_rtp_stun::turn::parse_channel_data(&wire).expect("ChannelData");
        assert_eq!(framed.channel, channel);
        assert_eq!(
            framed.data,
            &payload[..],
            "the payload rides the channel intact"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forwarded_media_toward_a_channel_bound_peer_is_wrapped_for_the_server() {
        // The kernel-style relay path (`FlowAction::Forward`) must honour the out endpoint's
        // allocation exactly as `send` does: a peer behind the allocation is not reachable directly.
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (source, _) = phone().await;
        let (_peer_socket, peer_addr) = phone().await;
        let (server, relay, channel) = turn_relay_for(peer_addr).await;
        datapath.set_turn_relay(leg_b.id, Some(relay));
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule::symmetric(leg_b.id, Some(peer_addr))),
            )
            .expect("flow");

        let payload = rtp(0x1010_1010, 1);
        source
            .send_to(&payload, leg_a.local_addr)
            .await
            .expect("media in");

        let (wire, from) = recv(&server).await;
        assert_eq!(from.port(), leg_b.local_addr.port(), "from the out leg");
        let framed = siphon_rtp_stun::turn::parse_channel_data(&wire).expect("ChannelData");
        assert_eq!(framed.channel, channel);
        assert_eq!(framed.data, &payload[..]);
        // The relay thread counts a send once `send_to` has returned, which can be after the server
        // already holds the datagram: wait for the count rather than read it once.
        let stats = settled_stats(&datapath, leg_b.id, |stats| stats.packets_out == 1).await;
        assert_eq!(stats.bytes_out, wire.len() as u64, "counts the wire bytes");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forwarded_media_to_a_peer_without_a_channel_still_goes_direct() {
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (source, _) = phone().await;
        let (bound_socket, bound_peer) = phone().await;
        let (direct, direct_addr) = phone().await;
        let (_server, relay, _) = turn_relay_for(bound_peer).await;
        drop(bound_socket);
        datapath.set_turn_relay(leg_b.id, Some(relay));
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule::symmetric(leg_b.id, Some(direct_addr))),
            )
            .expect("flow");

        let payload = rtp(0x1111_1111, 1);
        source
            .send_to(&payload, leg_a.local_addr)
            .await
            .expect("media in");
        let (wire, _) = recv(&direct).await;
        assert_eq!(wire, payload, "an unbound destination is untouched");
    }

    /// A relay whose only knowledge of `peer` is a permission: no channel is bound.
    async fn permission_only_relay_for(peer: SocketAddr) -> (UdpSocket, crate::TurnRelay) {
        let (server, server_addr) = phone().await;
        let relay = crate::TurnRelay {
            carrier: crate::TurnCarrier::Udp,
            server: server_addr,
            channels: Vec::new(),
            permitted: vec![peer],
        };
        (server, relay)
    }

    fn data_indication(peer: SocketAddr, payload: &[u8]) -> Vec<u8> {
        use siphon_rtp_stun::turn;
        let id = [7u8; 12];
        siphon_rtp_stun::MessageBuilder::new(
            turn::message_type(turn::METHOD_DATA, turn::CLASS_INDICATION),
            &id,
        )
        .attribute(
            turn::ATTR_XOR_PEER_ADDRESS,
            &turn::xor_address_value(peer, &id),
        )
        .attribute(turn::ATTR_DATA, payload)
        .finish(None, false)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_data_indication_from_the_server_is_unwrapped_for_a_permitted_peer() {
        // RFC 8656 §11.4: before ChannelBind completes (or after it failed) a peer's packets reach
        // us as Data indications. They must be attributed to the peer exactly like ChannelData.
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (_peer_socket, peer_addr) = phone().await;
        let (callee, callee_addr) = phone().await;
        let (server, relay) = permission_only_relay_for(peer_addr).await;
        datapath.set_turn_relay(leg_a.id, Some(relay));
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule::signalled(
                    leg_b.id,
                    Some(callee_addr),
                    peer_addr.ip(),
                )),
            )
            .expect("flow");

        let payload = rtp(0x2020_2020, 1);
        server
            .send_to(&data_indication(peer_addr, &payload), leg_a.local_addr)
            .await
            .expect("indication in");

        let (relayed, _) = recv(&callee).await;
        assert_eq!(relayed, payload, "the indication's DATA is the media");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_data_indication_naming_an_unpermitted_peer_is_dropped() {
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (_peer_socket, peer_addr) = phone().await;
        let (_stranger_socket, stranger_addr) = phone().await;
        let (callee, callee_addr) = phone().await;
        let (server, relay) = permission_only_relay_for(peer_addr).await;
        datapath.set_turn_relay(leg_a.id, Some(relay));
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule::symmetric(leg_b.id, Some(callee_addr))),
            )
            .expect("flow");

        server
            .send_to(
                &data_indication(stranger_addr, &rtp(0x2121_2121, 1)),
                leg_a.local_addr,
            )
            .await
            .expect("indication in");

        let mut buffer = [0u8; MAX_DATAGRAM];
        assert!(
            timeout(NEGATIVE, callee.recv_from(&mut buffer))
                .await
                .is_err(),
            "the server relays only permitted peers, so any other peer address is not trusted"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_data_indication_from_anywhere_but_the_allocation_server_is_not_unwrapped() {
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (_peer_socket, peer_addr) = phone().await;
        let (callee, callee_addr) = phone().await;
        let (attacker, _) = phone().await;
        let (_server, relay) = permission_only_relay_for(peer_addr).await;
        datapath.set_turn_relay(leg_a.id, Some(relay));
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule::signalled(
                    leg_b.id,
                    Some(callee_addr),
                    peer_addr.ip(),
                )),
            )
            .expect("flow");

        attacker
            .send_to(
                &data_indication(peer_addr, &rtp(0x2222_2222, 1)),
                leg_a.local_addr,
            )
            .await
            .expect("forged");

        let mut buffer = [0u8; MAX_DATAGRAM];
        assert!(
            timeout(NEGATIVE, callee.recv_from(&mut buffer))
                .await
                .is_err(),
            "a forged indication must not be attributed to the permitted peer"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_malformed_data_indication_is_dropped_not_passed_up() {
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (_peer_socket, peer_addr) = phone().await;
        let (callee, callee_addr) = phone().await;
        let (server, relay) = permission_only_relay_for(peer_addr).await;
        datapath.set_turn_relay(leg_a.id, Some(relay));
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule::symmetric(leg_b.id, Some(callee_addr))),
            )
            .expect("flow");

        // A Data indication type with a header that claims more attributes than it carries.
        let mut broken = data_indication(peer_addr, &rtp(0x2323_2323, 1));
        broken.truncate(broken.len() - 6);
        server
            .send_to(&broken, leg_a.local_addr)
            .await
            .expect("broken in");

        let mut buffer = [0u8; MAX_DATAGRAM];
        assert!(timeout(NEGATIVE, callee.recv_from(&mut buffer))
            .await
            .is_err());
        assert_eq!(datapath.stats(leg_a.id).expect("stats").packets_dropped, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn egress_to_a_permitted_peer_without_a_channel_is_a_send_indication() {
        // RFC 8656 §11.1: with a permission but no channel, data to the peer goes to the server as
        // a Send indication carrying XOR-PEER-ADDRESS and DATA.
        use siphon_rtp_stun::turn;
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let (_peer_socket, peer_addr) = phone().await;
        let (server, relay) = permission_only_relay_for(peer_addr).await;
        datapath.set_turn_relay(leg.id, Some(relay));

        let payload = rtp(0x2424_2424, 1);
        datapath
            .send(leg.id, peer_addr, &payload)
            .await
            .expect("send");

        let (wire, from) = recv(&server).await;
        assert_eq!(from.port(), leg.local_addr.port());
        let message = siphon_rtp_stun::parse(&wire).expect("a STUN message");
        assert_eq!(
            message.message_type,
            turn::message_type(turn::METHOD_SEND, turn::CLASS_INDICATION)
        );
        assert_eq!(turn::xor_peer_address(&message), Some(peer_addr));
        assert_eq!(turn::data(&message), Some(&payload[..]));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forwarded_media_to_a_permitted_peer_without_a_channel_is_a_send_indication() {
        use siphon_rtp_stun::turn;
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (source, _) = phone().await;
        let (_peer_socket, peer_addr) = phone().await;
        let (server, relay) = permission_only_relay_for(peer_addr).await;
        datapath.set_turn_relay(leg_b.id, Some(relay));
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule::symmetric(leg_b.id, Some(peer_addr))),
            )
            .expect("flow");

        let payload = rtp(0x2525_2525, 1);
        source
            .send_to(&payload, leg_a.local_addr)
            .await
            .expect("media in");

        let (wire, _) = recv(&server).await;
        let message = siphon_rtp_stun::parse(&wire).expect("a STUN message");
        assert_eq!(
            message.message_type,
            turn::message_type(turn::METHOD_SEND, turn::CLASS_INDICATION)
        );
        assert_eq!(turn::data(&message), Some(&payload[..]));
    }

    // --- Stream carrier (RFC 8656 §3.1, §12.5) ------------------------------------------------

    fn stream_relay_for(
        peer: SocketAddr,
        depth: usize,
    ) -> (flume::Receiver<Bytes>, crate::TurnRelay, u16) {
        let (sender, receiver) = flume::bounded(depth);
        let relay = crate::TurnRelay {
            carrier: crate::TurnCarrier::Stream(sender),
            server: "192.0.2.1:3478".parse().expect("server"),
            channels: vec![(peer, 0x4001)],
            permitted: vec![peer],
        };
        (receiver, relay, 0x4001)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stream_egress_is_padded_channel_data_queued_on_the_stream() {
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let (_peer_socket, peer_addr) = phone().await;
        let (queue, relay, channel) = stream_relay_for(peer_addr, 8);
        datapath.set_turn_relay(leg.id, Some(relay));

        // 13 bytes: the frame is 4 + 13 padded to 20, with the padding outside Length.
        let payload = [0x80u8; 13];
        datapath
            .send(leg.id, peer_addr, &payload)
            .await
            .expect("send");
        let wire = queue.try_recv().expect("queued on the stream");
        assert_eq!(
            wire.len(),
            20,
            "RFC 8656 §12.5: padded to a multiple of four"
        );
        let framed = siphon_rtp_stun::turn::parse_channel_data(&wire).expect("ChannelData");
        assert_eq!(framed.channel, channel);
        assert_eq!(framed.data, &payload[..]);
        assert_eq!(&wire[17..], &[0, 0, 0], "zero padding");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forwarded_media_toward_a_stream_relay_is_queued_and_a_full_queue_sheds_it() {
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (source, _) = phone().await;
        let (_peer_socket, peer_addr) = phone().await;
        let (queue, relay, _) = stream_relay_for(peer_addr, 1);
        datapath.set_turn_relay(leg_b.id, Some(relay));
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule::symmetric(leg_b.id, Some(peer_addr))),
            )
            .expect("flow");

        for sequence in 1..=3 {
            source
                .send_to(&rtp(0x3030_3030, sequence), leg_a.local_addr)
                .await
                .expect("media in");
        }
        // The queue holds one frame; the others were shed rather than queued without bound.
        let first = timeout(SHORT, queue.recv_async())
            .await
            .expect("a frame is queued")
            .expect("open");
        assert!(siphon_rtp_stun::turn::parse_channel_data(&first).is_some());
        tokio::time::sleep(NEGATIVE).await;
        assert!(queue.len() <= 1, "bounded: late media is dropped");
        let dropped = datapath.stats(leg_a.id).expect("stats").packets_dropped;
        assert!(dropped >= 1, "shed packets are counted, got {dropped}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_channel_data_frame_ingested_from_the_stream_flows_like_a_received_datagram() {
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (_peer_socket, peer_addr) = phone().await;
        let (callee, callee_addr) = phone().await;
        let (_queue, relay, channel) = stream_relay_for(peer_addr, 8);
        datapath.set_turn_relay(leg_a.id, Some(relay));
        // Gated to the peer: passes only if the ingest rewrote the source to the peer.
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule::signalled(
                    leg_b.id,
                    Some(callee_addr),
                    peer_addr.ip(),
                )),
            )
            .expect("flow");

        let payload = rtp(0x3131_3131, 1);
        // The stream pads ChannelData (RFC 8656 §12.5); the padding must not reach the media.
        let mut frame = siphon_rtp_stun::turn::encode_channel_data(channel, &payload, true);
        assert!(datapath.ingest_relayed(leg_a.id, &frame).await);
        let (relayed, _) = recv(&callee).await;
        assert_eq!(relayed, payload);
        let stats = datapath.stats(leg_a.id).expect("stats");
        assert_eq!(stats.packets_in, 1);
        assert_eq!(stats.bytes_in, frame.len() as u64);

        // An unbound channel is dropped, not passed up as the server's.
        frame[1] ^= 0x7F;
        assert!(datapath.ingest_relayed(leg_a.id, &frame).await);
        let mut buffer = [0u8; MAX_DATAGRAM];
        assert!(timeout(NEGATIVE, callee.recv_from(&mut buffer))
            .await
            .is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ingest_refuses_an_endpoint_without_a_relay_and_a_stun_response() {
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let (_peer_socket, peer_addr) = phone().await;
        let frame = siphon_rtp_stun::turn::encode_channel_data(0x4001, &rtp(1, 1), true);
        assert!(
            !datapath.ingest_relayed(leg.id, &frame).await,
            "no allocation, nothing to deliver for"
        );
        let (_queue, relay, _) = stream_relay_for(peer_addr, 1);
        datapath.set_turn_relay(leg.id, Some(relay));
        let response = stun::binding_request(&[1u8; 12], "user", b"key");
        assert!(
            !datapath.ingest_relayed(leg.id, &response).await,
            "allocation responses belong to the client, not the media path"
        );
        assert!(!datapath.ingest_relayed(leg.id, &[]).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_ice_answer_to_a_check_that_arrived_over_the_stream_goes_back_through_it() {
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let (_peer_socket, peer_addr) = phone().await;
        let (queue, relay, _) = stream_relay_for(peer_addr, 8);
        datapath.set_turn_relay(leg.id, Some(relay));
        datapath.set_ice(
            leg.id,
            Some(IceConfig {
                local_ufrag: "lufrag".into(),
                local_pwd: "localpassword0123456789".into(),
            }),
        );
        // A nominating check: on an ICE-lite leg only USE-CANDIDATE selects the pair (RFC 8445
        // §7.3.1.5), so a plain one would be answered over the stream but adopt nothing.
        let check = stun::client::binding_request_ice(
            &[3u8; 12],
            "lufrag:rufrag",
            b"localpassword0123456789",
            NOMINATED_PRIORITY,
            stun::client::IceRole::Controlling(1),
            true,
        );
        let frame = siphon_rtp_stun::turn::encode_channel_data(0x4001, &check, true);
        assert!(datapath.ingest_relayed(leg.id, &frame).await);
        let answer = timeout(SHORT, queue.recv_async())
            .await
            .expect("an answer is queued on the stream")
            .expect("open");
        let framed = siphon_rtp_stun::turn::parse_channel_data(&answer).expect("ChannelData");
        let response = stun::parse(framed.data).expect("a STUN response");
        assert_eq!(response.transaction_id, [3u8; 12]);
        assert_eq!(datapath.ice_validated_source(leg.id), Some(peer_addr));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_installed_relay_can_be_read_back_and_clearing_it_removes_it() {
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let (_peer_socket, peer_addr) = phone().await;
        assert_eq!(datapath.turn_relay(leg.id), None);
        let (_server, relay) = permission_only_relay_for(peer_addr).await;
        datapath.set_turn_relay(leg.id, Some(relay.clone()));
        assert_eq!(datapath.turn_relay(leg.id), Some(relay));
        datapath.set_turn_relay(leg.id, None);
        assert_eq!(datapath.turn_relay(leg.id), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_destination_with_no_channel_is_sent_directly_and_unwrapped() {
        // The allocation's own requests go to the server as plain STUN, and a peer reached over a
        // host/srflx candidate must not be wrapped. Only bound peers are relayed.
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let (_bound_socket, bound_peer) = phone().await;
        let (direct, direct_addr) = phone().await;
        let (_server, relay, _) = turn_relay_for(bound_peer).await;
        datapath.set_turn_relay(leg.id, Some(relay));

        let payload = rtp(0x0B0B_0B0B, 1);
        datapath
            .send(leg.id, direct_addr, &payload)
            .await
            .expect("send");

        let (wire, _) = recv(&direct).await;
        assert_eq!(wire, payload, "an unbound destination is untouched");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relayed_ingress_is_unwrapped_and_attributed_to_the_peer_not_the_server() {
        // Everything above this layer — the ICE responder, the source gate, the latch — must see the
        // peer's address. If the server's leaked through, a relayed leg could never pass its own
        // signalled-source gate.
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (_peer_socket, peer_addr) = phone().await;
        let (callee, callee_addr) = phone().await;
        let (server, relay, channel) = turn_relay_for(peer_addr).await;
        datapath.set_turn_relay(leg_a.id, Some(relay));
        // Gate leg A to the *peer* — which only passes if de-encapsulation rewrote the source.
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule::signalled(
                    leg_b.id,
                    Some(callee_addr),
                    peer_addr.ip(),
                )),
            )
            .expect("flow");

        let payload = rtp(0x0C0C_0C0C, 1);
        let framed = siphon_rtp_stun::turn::encode_channel_data(channel, &payload, false);
        server
            .send_to(&framed, leg_a.local_addr)
            .await
            .expect("relayed in");

        let (relayed, _) = recv(&callee).await;
        assert_eq!(
            relayed, payload,
            "the peer's media relays through, de-encapsulated"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn channel_data_from_anywhere_but_the_allocation_server_is_left_alone() {
        // Otherwise an off-path sender could wrap a forged payload in ChannelData and have the
        // datapath attribute it to a bound peer — spoofing the source gate through the relay seam.
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (_peer_socket, peer_addr) = phone().await;
        let (callee, callee_addr) = phone().await;
        let (attacker, _) = phone().await;
        let (_server, relay, channel) = turn_relay_for(peer_addr).await;
        datapath.set_turn_relay(leg_a.id, Some(relay));
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule::signalled(
                    leg_b.id,
                    Some(callee_addr),
                    peer_addr.ip(),
                )),
            )
            .expect("flow");

        let framed =
            siphon_rtp_stun::turn::encode_channel_data(channel, &rtp(0x0D0D_0D0D, 1), false);
        attacker
            .send_to(&framed, leg_a.local_addr)
            .await
            .expect("forged");

        let mut buffer = [0u8; MAX_DATAGRAM];
        assert!(
            timeout(NEGATIVE, callee.recv_from(&mut buffer))
                .await
                .is_err(),
            "forged ChannelData from an unrelated source must not reach the relay"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn channel_data_on_an_unbound_channel_is_dropped_not_passed_up() {
        // Passing it through would hand the media path a datagram sourced from the TURN server.
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (_peer_socket, peer_addr) = phone().await;
        let (callee, callee_addr) = phone().await;
        let (server, relay, channel) = turn_relay_for(peer_addr).await;
        datapath.set_turn_relay(leg_a.id, Some(relay));
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule::symmetric(leg_b.id, Some(callee_addr))),
            )
            .expect("flow");

        let unbound = channel + 1;
        let framed =
            siphon_rtp_stun::turn::encode_channel_data(unbound, &rtp(0x0E0E_0E0E, 1), false);
        server
            .send_to(&framed, leg_a.local_addr)
            .await
            .expect("send");

        let mut buffer = [0u8; MAX_DATAGRAM];
        assert!(
            timeout(NEGATIVE, callee.recv_from(&mut buffer))
                .await
                .is_err(),
            "an unbound channel has no peer to attribute the data to"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stun_from_the_turn_server_still_reaches_the_client_untouched() {
        // The allocation's own responses share the 5-tuple with relayed data; de-encapsulation must
        // not eat them, or the client would never see its Allocate succeed.
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let (_peer_socket, peer_addr) = phone().await;
        let (server, relay, _) = turn_relay_for(peer_addr).await;
        let server_addr = server.local_addr().expect("addr");
        datapath.set_turn_relay(leg.id, Some(relay));
        datapath
            .install_flow(leg.id, FlowAction::Redirect)
            .expect("flow");
        let redirected = datapath.rx();

        let response = siphon_rtp_stun::binding_success_response(&[7u8; 12], peer_addr, None);
        server
            .send_to(&response, leg.local_addr)
            .await
            .expect("send");

        let packet = timeout(SHORT, redirected.recv_async())
            .await
            .expect("the allocation response is delivered")
            .expect("stream open");
        assert_eq!(&packet.data[..], &response[..], "delivered byte-for-byte");
        assert_eq!(packet.source, server_addr);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn clearing_the_relay_puts_the_endpoint_back_on_the_direct_path() {
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let (peer_socket, peer_addr) = phone().await;
        let (_server, relay, _) = turn_relay_for(peer_addr).await;
        datapath.set_turn_relay(leg.id, Some(relay));
        datapath.set_turn_relay(leg.id, None);

        let payload = rtp(0x0F0F_0F0F, 1);
        datapath
            .send(leg.id, peer_addr, &payload)
            .await
            .expect("send");
        let (wire, _) = recv(&peer_socket).await;
        assert_eq!(wire, payload, "unwrapped, straight to the peer");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn send_injects_from_endpoint() {
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let (phone, addr) = phone().await;

        let sent = datapath
            .send(leg.id, addr, b"injected")
            .await
            .expect("send");
        assert_eq!(sent, b"injected".len());
        let (data, from) = recv(&phone).await;
        assert_eq!(data, b"injected");
        assert_eq!(from, leg.local_addr);
        assert_eq!(datapath.stats(leg.id).expect("stats").packets_out, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_latch_reports_the_ssrc_of_the_stream_it_adopted() {
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (phone_a, _) = phone().await;
        let (phone_b, addr_b) = phone().await;
        datapath
            .install_flow(
                near.id,
                FlowAction::Forward(ForwardRule::symmetric(far.id, Some(addr_b))),
            )
            .expect("near flow");
        assert_eq!(datapath.latched_ssrc(near.id), None, "nothing latched yet");
        phone_a
            .send_to(&rtp(0x1234_5678, 1), near.local_addr)
            .await
            .expect("send");
        let _ = recv(&phone_b).await;
        assert_eq!(datapath.latched_ssrc(near.id), Some(0x1234_5678));
        assert_eq!(
            datapath.latched_ssrc(far.id),
            None,
            "the far side sent nothing"
        );
    }

    #[tokio::test]
    async fn install_flow_rejects_unknown_endpoint() {
        let datapath = UdpLoopbackDatapath::new();
        let result = datapath.install_flow(EndpointId(999), FlowAction::Drop);
        assert!(matches!(result, Err(DatapathError::UnknownEndpoint(_))));
        let result = datapath
            .send(
                EndpointId(999),
                "127.0.0.1:5000".parse().expect("addr"),
                b"x",
            )
            .await;
        assert!(matches!(result, Err(DatapathError::UnknownEndpoint(_))));
    }

    #[tokio::test]
    async fn remove_endpoint_frees_state() {
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        assert!(datapath.stats(leg.id).is_some());
        datapath.remove_endpoint(leg.id).await;
        assert!(datapath.stats(leg.id).is_none());
        // Installing a flow on the removed endpoint now fails.
        assert!(matches!(
            datapath.install_flow(leg.id, FlowAction::Drop),
            Err(DatapathError::UnknownEndpoint(_))
        ));
    }

    /// `remove_endpoint` promises the OS socket is closed when it returns, so a range port is at once
    /// re-bindable (an HA restore on the same host). A send in flight holds a clone of the socket the
    /// way `send` does (`entry.socket.clone()`), and a relay thread upgrades its route's weak
    /// reference for the length of a send; the removal has to outlast both.
    #[tokio::test]
    async fn remove_endpoint_returns_only_once_the_socket_is_closed_even_with_a_send_in_flight() {
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let port = leg.local_addr.port();
        let in_flight = datapath
            .inner
            .endpoints
            .get(&leg.id)
            .map(|entry| entry.socket.clone())
            .expect("the endpoint's socket");
        let rebindable = || std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok();
        assert!(!rebindable(), "the endpoint holds its port");

        let removal = datapath.remove_endpoint(leg.id);
        tokio::pin!(removal);
        for _ in 0..50 {
            tokio::select! {
                () = &mut removal => panic!("remove_endpoint returned with a send still in flight"),
                () = tokio::task::yield_now() => {}
            }
        }
        assert!(!rebindable(), "the in-flight send still holds the socket");

        drop(in_flight);
        timeout(Duration::from_secs(5), removal)
            .await
            .expect("remove_endpoint returns once the send is done");
        assert!(
            rebindable(),
            "the port is free the moment remove_endpoint returns"
        );
    }

    /// A holder that never lets go cannot wedge the removal: it gives up after its bound and the
    /// endpoint is gone from the backend regardless.
    #[tokio::test]
    async fn remove_endpoint_gives_up_on_a_socket_holder_that_never_lets_go() {
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let _stuck = datapath
            .inner
            .endpoints
            .get(&leg.id)
            .map(|entry| entry.socket.clone())
            .expect("the endpoint's socket");
        timeout(Duration::from_secs(5), datapath.remove_endpoint(leg.id))
            .await
            .expect("the removal is bounded");
        assert!(datapath.stats(leg.id).is_none());
    }

    #[tokio::test]
    async fn removing_a_full_agent_endpoint_forgets_that_its_agent_owned_the_checks() {
        // Every `--ice-full` leg marks its endpoint forward-only. Endpoint ids are never reused, so
        // an entry the removal leaves behind is one map slot per ICE call, for good.
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let (events_tx, _events_rx) = flume::bounded(1);
        datapath.set_ice_agent(
            leg.id,
            IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            },
            IceAgentMode::ForwardOnly,
            events_tx,
        );
        assert!(datapath.inner.ice_forward_only.contains_key(&leg.id));
        datapath.remove_endpoint(leg.id).await;
        assert!(
            !datapath.inner.ice_forward_only.contains_key(&leg.id),
            "a removed endpoint must leave no forward-only mark behind"
        );
    }

    /// A test phone bound to a specific loopback address (127.0.0.0/8 is all loopback on Linux), so
    /// the source gate — which keys on IP — can be exercised with distinct peers.
    async fn phone_at(ip: Ipv4Addr) -> (UdpSocket, SocketAddr) {
        let socket = UdpSocket::bind((ip, 0)).await.expect("bind phone");
        let addr = socket.local_addr().expect("phone addr");
        (socket, addr)
    }

    /// A minimal RTP packet (V=2, PT=0/PCMU) carrying `ssrc` and `sequence` — enough for the latch
    /// to read an SSRC (RFC 3550 §5.1).
    /// [`crate::ICE_MOVE_HOLD_DOWN_MICROS`] on the logical test clock (20 ms a tick).
    const ICE_MOVE_HOLD_DOWN_TICKS: u64 = crate::ICE_MOVE_HOLD_DOWN_MICROS / 20_000;

    /// PRIORITY a test's nominating check carries unless the test is about ordering.
    const NOMINATED_PRIORITY: u32 = 0x7E00_00FF;

    /// A valid connectivity check for the `ENG` endpoint that nominates its pair (USE-CANDIDATE,
    /// RFC 8445 §7.1.1) with the given PRIORITY.
    fn nominating_check(transaction: &[u8; 12], priority: u32) -> Vec<u8> {
        stun::client::binding_request_ice(
            transaction,
            "ENG:remote",
            b"engpass",
            priority,
            stun::client::IceRole::Controlling(1),
            true,
        )
    }

    /// The same check without USE-CANDIDATE: answered, but it selects nothing.
    fn plain_check(transaction: &[u8; 12], priority: u32) -> Vec<u8> {
        stun::client::binding_request_ice(
            transaction,
            "ENG:remote",
            b"engpass",
            priority,
            stun::client::IceRole::Controlling(1),
            false,
        )
    }

    fn rtp(ssrc: u32, sequence: u16) -> Vec<u8> {
        let mut packet = vec![0x80, 0x00];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&0u32.to_be_bytes()); // timestamp
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend_from_slice(b"audio");
        packet
    }

    /// A minimal RTCP sender report (V=2, PT=200, RFC 3550 §6.4.1) from `ssrc`.
    fn rtcp_sender_report(ssrc: u32) -> Vec<u8> {
        let mut packet = vec![0x80, 200, 0x00, 0x06];
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend_from_slice(&[0u8; 20]);
        packet
    }

    /// Install a near->far relay with `rtcp_to_userspace` set as asked, gated to `addr_near`.
    fn install_relay_with_rtcp_flag(
        datapath: &UdpLoopbackDatapath,
        near: EndpointId,
        far: EndpointId,
        addr_near: SocketAddr,
        addr_far: SocketAddr,
        rtcp_to_userspace: bool,
    ) {
        let mut rule = ForwardRule::signalled(far, Some(addr_far), addr_near.ip());
        rule.rtcp_to_userspace = rtcp_to_userspace;
        datapath
            .install_flow(near, FlowAction::Forward(rule))
            .expect("relay flow");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rtcp_goes_to_the_redirect_stream_when_the_rule_asks_and_rtp_is_still_forwarded() {
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        install_relay_with_rtcp_flag(&datapath, near.id, far.id, addr_a, addr_b, true);
        let rx = datapath.rx();

        let report = rtcp_sender_report(0xA0A0_0001);
        phone_a
            .send_to(&report, near.local_addr)
            .await
            .expect("send rtcp");
        let redirected = timeout(SHORT, rx.recv_async())
            .await
            .expect("the RTCP reaches the redirect stream")
            .expect("open");
        assert_eq!(redirected.endpoint, near.id);
        assert_eq!(redirected.source, addr_a);
        assert_eq!(&redirected.data[..], &report[..], "byte-identical");
        let mut scratch = [0u8; 2048];
        assert!(
            timeout(NEGATIVE, phone_b.recv_from(&mut scratch))
                .await
                .is_err(),
            "the backend does not also forward it: the consumer relays it"
        );

        phone_a
            .send_to(&rtp(0xA0A0_0001, 1), near.local_addr)
            .await
            .expect("send rtp");
        let (data, _) = recv(&phone_b).await;
        assert_eq!(data, rtp(0xA0A0_0001, 1), "RTP is still forwarded");
        assert!(
            timeout(NEGATIVE, rx.recv_async()).await.is_err(),
            "and never redirected"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rtcp_is_forwarded_as_before_when_the_rule_does_not_ask() {
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        install_relay_with_rtcp_flag(&datapath, near.id, far.id, addr_a, addr_b, false);
        let rx = datapath.rx();

        let report = rtcp_sender_report(0xA0A0_0001);
        phone_a
            .send_to(&report, near.local_addr)
            .await
            .expect("send rtcp");
        let (data, _) = recv(&phone_b).await;
        assert_eq!(data, report);
        assert!(
            timeout(NEGATIVE, rx.recv_async()).await.is_err(),
            "nothing is redirected"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rtcp_from_an_unadmitted_source_is_dropped_not_redirected() {
        // RTPBleed: the gate runs before the redirect decision, so an off-path sender cannot put
        // datagrams in front of the engine's RTCP consumer either.
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (_phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (attacker, _) = phone_at(Ipv4Addr::new(127, 0, 0, 66)).await;
        install_relay_with_rtcp_flag(&datapath, near.id, far.id, addr_a, addr_b, true);
        let rx = datapath.rx();

        attacker
            .send_to(&rtcp_sender_report(0xBAD0_0001), near.local_addr)
            .await
            .expect("send rtcp");
        assert!(
            timeout(NEGATIVE, rx.recv_async()).await.is_err(),
            "an unadmitted source's RTCP is not redirected"
        );
        let mut scratch = [0u8; 2048];
        assert!(
            timeout(NEGATIVE, phone_b.recv_from(&mut scratch))
                .await
                .is_err(),
            "nor forwarded"
        );
        assert_eq!(
            datapath.stats(near.id).expect("stats").packets_dropped,
            1,
            "it is counted as dropped"
        );
    }

    // The three RTPBleed checks below are the backend-agnostic ones from `crate::conformance`, which
    // any other backend runs against its own endpoints; this is the UDP-loopback backend's run.

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rtpbleed_off_path_source_is_gated_out() {
        crate::conformance::an_off_path_source_is_gated_out(
            &UdpLoopbackDatapath::new(),
            &crate::conformance::Peers::loopback().await,
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn symmetric_latch_follows_ssrc_rebind_but_rejects_hijack() {
        crate::conformance::the_latch_follows_a_same_ssrc_rebind_but_rejects_a_hijack(
            &UdpLoopbackDatapath::new(),
            &crate::conformance::Peers::loopback().await,
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn re_answer_to_a_new_peer_drops_the_stale_latch() {
        crate::conformance::a_re_answer_that_moves_the_peer_drops_the_stale_latch(
            &UdpLoopbackDatapath::new(),
            &crate::conformance::Peers::loopback().await,
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn re_answer_to_another_port_on_the_same_address_drops_the_stale_latch() {
        // The far side moves its media to another port on the same box. The address-only gate admits
        // both, so only the moved destination can tell the latch is stale.
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (phone_near, addr_near) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (early_peer, addr_early) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        let (answer_peer, addr_answer) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        let answer = |far_peer: SocketAddr| {
            datapath
                .install_flow(
                    near.id,
                    FlowAction::Forward(ForwardRule::signalled(
                        far.id,
                        Some(far_peer),
                        addr_near.ip(),
                    )),
                )
                .expect("near flow");
            datapath
                .install_flow(
                    far.id,
                    FlowAction::Forward(ForwardRule::signalled(
                        near.id,
                        Some(addr_near),
                        far_peer.ip(),
                    )),
                )
                .expect("far flow");
        };

        answer(addr_early);
        early_peer
            .send_to(&rtp(0xEA51_0001, 1), far.local_addr)
            .await
            .expect("send early");
        assert_eq!(recv(&phone_near).await.0, rtp(0xEA51_0001, 1));

        answer(addr_answer);
        answer_peer
            .send_to(&rtp(0xF1A1_0002, 1), far.local_addr)
            .await
            .expect("send answer");
        assert_eq!(recv(&phone_near).await.0, rtp(0xF1A1_0002, 1));
        phone_near
            .send_to(&rtp(0x0EA2_0003, 1), near.local_addr)
            .await
            .expect("send near");
        assert_eq!(recv(&answer_peer).await.0, rtp(0x0EA2_0003, 1));
        let mut scratch = [0u8; MAX_DATAGRAM];
        assert!(
            timeout(NEGATIVE, early_peer.recv_from(&mut scratch))
                .await
                .is_err(),
            "near media must not go to the port the re-answer replaced"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_straggler_from_the_superseded_port_cannot_take_the_latch_back() {
        // The far side moves to another port on the same box, but its old socket keeps sending the
        // old stream after the re-answer (its teardown waits on another exchange). The re-answer
        // dropped the latch, the old port passes the address-only gate, and it must not latch again:
        // otherwise layer 3 refuses the new port's stream for the rest of the call and the reply
        // keeps going to the old port.
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (phone_near, addr_near) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (old_port, addr_old) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        let (new_port, addr_new) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        let answer = |far_peer: SocketAddr| {
            datapath
                .install_flow(
                    near.id,
                    FlowAction::Forward(ForwardRule::signalled(
                        far.id,
                        Some(far_peer),
                        addr_near.ip(),
                    )),
                )
                .expect("near flow");
            datapath
                .install_flow(
                    far.id,
                    FlowAction::Forward(ForwardRule::signalled(
                        near.id,
                        Some(addr_near),
                        far_peer.ip(),
                    )),
                )
                .expect("far flow");
        };

        answer(addr_old);
        old_port
            .send_to(&rtp(0x01D0_0001, 1), far.local_addr)
            .await
            .expect("send from the old port");
        assert_eq!(recv(&phone_near).await.0, rtp(0x01D0_0001, 1));

        answer(addr_new);
        let mut scratch = [0u8; MAX_DATAGRAM];
        for sequence in 2..5 {
            old_port
                .send_to(&rtp(0x01D0_0001, sequence), far.local_addr)
                .await
                .expect("straggler from the old port");
        }
        assert!(
            timeout(NEGATIVE, phone_near.recv_from(&mut scratch))
                .await
                .is_err(),
            "the superseded port's stream is not relayed"
        );

        new_port
            .send_to(&rtp(0x0E30_0002, 1), far.local_addr)
            .await
            .expect("send from the new port");
        assert_eq!(recv(&phone_near).await.0, rtp(0x0E30_0002, 1));
        phone_near
            .send_to(&rtp(0x0EA2_0003, 1), near.local_addr)
            .await
            .expect("send near");
        assert_eq!(recv(&new_port).await.0, rtp(0x0EA2_0003, 1));
        assert!(
            timeout(NEGATIVE, old_port.recv_from(&mut scratch))
                .await
                .is_err(),
            "near media must not go to the port the re-answer replaced"
        );
        assert_eq!(
            datapath.inner.superseded.len(),
            0,
            "the bar lifts once the new port has latched"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_peer_that_stays_on_its_superseded_port_latches_once_the_bar_has_run_out() {
        // The far side re-answers from another port but goes on sending from the old one only.
        // Inside the bar's window that is a straggler; after it, it is the peer's own stream, and a
        // bar that never ran out would leave the call one-way for good (docs/security-and-nat.md §4
        // layer 3, "superseded").
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (phone_near, addr_near) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (old_port, addr_old) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        let (_new_port, addr_new) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        let answer = |far_peer: SocketAddr| {
            datapath
                .install_flow(
                    near.id,
                    FlowAction::Forward(ForwardRule::signalled(
                        far.id,
                        Some(far_peer),
                        addr_near.ip(),
                    )),
                )
                .expect("near flow");
            datapath
                .install_flow(
                    far.id,
                    FlowAction::Forward(ForwardRule::signalled(
                        near.id,
                        Some(addr_near),
                        far_peer.ip(),
                    )),
                )
                .expect("far flow");
        };
        answer(addr_old);
        old_port
            .send_to(&rtp(0x01D0_0001, 1), far.local_addr)
            .await
            .expect("send from the old port");
        assert_eq!(recv(&phone_near).await.0, rtp(0x01D0_0001, 1));

        answer(addr_new);
        // One tick short of the window (a tick is 20 ms on the logical microsecond clock).
        let window_ticks = crate::SUPERSEDED_BAR_MICROS / 20_000;
        datapath.advance_clock(window_ticks - 1);
        let mut scratch = [0u8; MAX_DATAGRAM];
        old_port
            .send_to(&rtp(0x01D0_0001, 2), far.local_addr)
            .await
            .expect("straggler from the old port");
        assert!(
            timeout(NEGATIVE, phone_near.recv_from(&mut scratch))
                .await
                .is_err(),
            "inside the window the old port is barred"
        );

        datapath.advance_clock(1);
        old_port
            .send_to(&rtp(0x01D0_0001, 3), far.local_addr)
            .await
            .expect("the peer, still on its old port");
        assert_eq!(
            recv(&phone_near).await.0,
            rtp(0x01D0_0001, 3),
            "after the window the old port is heard"
        );
        phone_near
            .send_to(&rtp(0x0EA2_0003, 1), near.local_addr)
            .await
            .expect("send near");
        assert_eq!(
            recv(&old_port).await.0,
            rtp(0x0EA2_0003, 1),
            "and replied to"
        );
        assert_eq!(datapath.inner.superseded.len(), 0);
    }

    /// Install the answer for a far peer at `far_peer` on both directions of a near/far pair.
    fn answer_far_peer(
        datapath: &UdpLoopbackDatapath,
        near: &Endpoint,
        far: &Endpoint,
        addr_near: SocketAddr,
        far_peer: SocketAddr,
    ) {
        datapath
            .install_flow(
                near.id,
                FlowAction::Forward(ForwardRule::signalled(
                    far.id,
                    Some(far_peer),
                    addr_near.ip(),
                )),
            )
            .expect("near flow");
        datapath
            .install_flow(
                far.id,
                FlowAction::Forward(ForwardRule::signalled(
                    near.id,
                    Some(addr_near),
                    far_peer.ip(),
                )),
            )
            .expect("far flow");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_move_before_the_first_packet_bars_the_previously_signalled_port() {
        // The far side is answered from one port, then a re-offer moves it to another port on the
        // same box before anything has latched. The replaced socket is still sending: its first
        // packet must not take the empty latch (docs/security-and-nat.md §4 layer 3, "superseded").
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (phone_near, addr_near) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (old_port, addr_old) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        let (new_port, addr_new) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;

        answer_far_peer(&datapath, &near, &far, addr_near, addr_old);
        answer_far_peer(&datapath, &near, &far, addr_near, addr_new);
        let mut scratch = [0u8; MAX_DATAGRAM];
        for sequence in 1..4 {
            old_port
                .send_to(&rtp(0x01D0_0001, sequence), far.local_addr)
                .await
                .expect("straggler from the old port");
        }
        assert!(
            timeout(NEGATIVE, phone_near.recv_from(&mut scratch))
                .await
                .is_err(),
            "the previously signalled port's stream is not relayed"
        );

        new_port
            .send_to(&rtp(0x0E30_0002, 1), far.local_addr)
            .await
            .expect("send from the new port");
        assert_eq!(recv(&phone_near).await.0, rtp(0x0E30_0002, 1));
        phone_near
            .send_to(&rtp(0x0EA2_0003, 1), near.local_addr)
            .await
            .expect("send near");
        assert_eq!(recv(&new_port).await.0, rtp(0x0EA2_0003, 1));
        assert!(
            timeout(NEGATIVE, old_port.recv_from(&mut scratch))
                .await
                .is_err(),
            "near media must not go to the port the re-offer replaced"
        );
        assert_eq!(datapath.inner.superseded.len(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_peer_that_stays_on_its_previously_signalled_port_latches_after_the_bar() {
        // Same ordering, but the peer never moves: once the window has run out its old port is its
        // own stream and is heard.
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (phone_near, addr_near) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (old_port, addr_old) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        let (_new_port, addr_new) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;

        answer_far_peer(&datapath, &near, &far, addr_near, addr_old);
        answer_far_peer(&datapath, &near, &far, addr_near, addr_new);
        let window_ticks = crate::SUPERSEDED_BAR_MICROS / 20_000;
        datapath.advance_clock(window_ticks - 1);
        let mut scratch = [0u8; MAX_DATAGRAM];
        old_port
            .send_to(&rtp(0x01D0_0001, 1), far.local_addr)
            .await
            .expect("straggler");
        assert!(
            timeout(NEGATIVE, phone_near.recv_from(&mut scratch))
                .await
                .is_err(),
            "inside the window the previously signalled port is barred"
        );

        datapath.advance_clock(1);
        old_port
            .send_to(&rtp(0x01D0_0001, 2), far.local_addr)
            .await
            .expect("the peer, still on its old port");
        assert_eq!(recv(&phone_near).await.0, rtp(0x01D0_0001, 2));
        phone_near
            .send_to(&rtp(0x0EA2_0003, 1), near.local_addr)
            .await
            .expect("send near");
        assert_eq!(recv(&old_port).await.0, rtp(0x0EA2_0003, 1));
        assert_eq!(datapath.inner.superseded.len(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn successive_moves_before_any_packet_keep_the_first_bar_and_its_deadline() {
        // A -> B -> C with nothing latched in between: the first socket is still the straggler, and
        // the second move neither drops its bar nor restarts its window.
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (phone_near, addr_near) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (port_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        let (_port_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        let (port_c, addr_c) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        answer_far_peer(&datapath, &near, &far, addr_near, addr_a);
        answer_far_peer(&datapath, &near, &far, addr_near, addr_b);
        let window_ticks = crate::SUPERSEDED_BAR_MICROS / 20_000;
        datapath.advance_clock(window_ticks / 2);
        answer_far_peer(&datapath, &near, &far, addr_near, addr_c);
        let mut scratch = [0u8; MAX_DATAGRAM];
        port_a
            .send_to(&rtp(0x01D0_0001, 1), far.local_addr)
            .await
            .expect("straggler from A");
        assert!(
            timeout(NEGATIVE, phone_near.recv_from(&mut scratch))
                .await
                .is_err(),
            "the first superseded port stays barred across the second move"
        );
        port_c
            .send_to(&rtp(0x0E30_0002, 1), far.local_addr)
            .await
            .expect("send from C");
        assert_eq!(recv(&phone_near).await.0, rtp(0x0E30_0002, 1));
        phone_near
            .send_to(&rtp(0x0EA2_0003, 1), near.local_addr)
            .await
            .expect("send near");
        assert_eq!(recv(&port_c).await.0, rtp(0x0EA2_0003, 1));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_deadline_of_a_carried_bar_is_not_restarted_by_a_later_move() {
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (_phone_near, addr_near) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_port_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        let (_port_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        let (_port_c, addr_c) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        answer_far_peer(&datapath, &near, &far, addr_near, addr_a);
        answer_far_peer(&datapath, &near, &far, addr_near, addr_b);
        let first = datapath.inner.superseded.get(&far.id).map(|bar| *bar);
        datapath.advance_clock(5);
        answer_far_peer(&datapath, &near, &far, addr_near, addr_c);
        let carried = datapath.inner.superseded.get(&far.id).map(|bar| *bar);
        assert_eq!(first.map(|bar| bar.0), Some(addr_a));
        assert_eq!(carried, first, "same transport, same deadline");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_expired_bar_is_not_carried_into_a_further_move() {
        // A -> B, the window runs out, B -> C with nothing latched: B is barred afresh.
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (phone_near, addr_near) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_port_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        let (port_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        let (port_c, addr_c) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        answer_far_peer(&datapath, &near, &far, addr_near, addr_a);
        answer_far_peer(&datapath, &near, &far, addr_near, addr_b);
        datapath.advance_clock(crate::SUPERSEDED_BAR_MICROS / 20_000);
        answer_far_peer(&datapath, &near, &far, addr_near, addr_c);
        let mut scratch = [0u8; MAX_DATAGRAM];
        port_b
            .send_to(&rtp(0x01D0_0001, 1), far.local_addr)
            .await
            .expect("straggler from B");
        assert!(
            timeout(NEGATIVE, phone_near.recv_from(&mut scratch))
                .await
                .is_err(),
            "B, the socket just replaced, is barred"
        );
        port_c
            .send_to(&rtp(0x0E30_0002, 1), far.local_addr)
            .await
            .expect("send from C");
        assert_eq!(recv(&phone_near).await.0, rtp(0x0E30_0002, 1));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn moving_back_onto_a_barred_port_bars_nothing() {
        // A -> B -> A before any packet: A is the signalled peer again and is heard at once.
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (phone_near, addr_near) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (port_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        let (_port_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        answer_far_peer(&datapath, &near, &far, addr_near, addr_a);
        answer_far_peer(&datapath, &near, &far, addr_near, addr_b);
        answer_far_peer(&datapath, &near, &far, addr_near, addr_a);
        assert_eq!(datapath.inner.superseded.len(), 0);
        port_a
            .send_to(&rtp(0x01D0_0001, 1), far.local_addr)
            .await
            .expect("send from A");
        assert_eq!(recv(&phone_near).await.0, rtp(0x01D0_0001, 1));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_superseded_source_is_forgotten_with_its_endpoint() {
        // A peer that never sends from its new port leaves the bar in place; removing the endpoint
        // must take it with it, or every such call leaks one entry.
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (phone_near, addr_near) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (old_port, addr_old) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        let (_new_port, addr_new) = phone_at(Ipv4Addr::new(127, 0, 0, 8)).await;
        let install = |far_peer: SocketAddr| {
            datapath
                .install_flow(
                    near.id,
                    FlowAction::Forward(ForwardRule::signalled(
                        far.id,
                        Some(far_peer),
                        addr_near.ip(),
                    )),
                )
                .expect("near flow");
            datapath
                .install_flow(
                    far.id,
                    FlowAction::Forward(ForwardRule::signalled(
                        near.id,
                        Some(addr_near),
                        far_peer.ip(),
                    )),
                )
                .expect("far flow");
        };
        install(addr_old);
        old_port
            .send_to(&rtp(0x01D0_0001, 1), far.local_addr)
            .await
            .expect("send from the old port");
        assert_eq!(recv(&phone_near).await.0, rtp(0x01D0_0001, 1));
        install(addr_new);
        assert_eq!(
            datapath.inner.superseded.len(),
            1,
            "the move bars the old port"
        );

        datapath.remove_endpoint(near.id).await;
        datapath.remove_endpoint(far.id).await;
        assert_eq!(datapath.inner.superseded.len(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reinstalling_an_unchanged_answer_keeps_a_natted_latch() {
        // A hold or refresh re-INVITE reinstalls the same rules. A NATed far peer signalled an
        // address it does not send from; its learned source must survive, or the reply falls back
        // to the unroutable signalled address until the peer happens to send again.
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (phone_near, addr_near) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (natted_peer, _) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (signalled_peer, addr_signalled) = phone_at(Ipv4Addr::new(127, 0, 0, 9)).await;
        let install = || {
            datapath
                .install_flow(
                    near.id,
                    FlowAction::Forward(ForwardRule::signalled(
                        far.id,
                        Some(addr_signalled),
                        addr_near.ip(),
                    )),
                )
                .expect("near flow");
            datapath
                .install_flow(
                    far.id,
                    FlowAction::Forward(ForwardRule::symmetric(near.id, Some(addr_near))),
                )
                .expect("far flow");
        };

        install();
        natted_peer
            .send_to(&rtp(0x0A7E_0001, 1), far.local_addr)
            .await
            .expect("send natted");
        assert_eq!(recv(&phone_near).await.0, rtp(0x0A7E_0001, 1));

        install();
        phone_near
            .send_to(&rtp(0x0EA2_0002, 1), near.local_addr)
            .await
            .expect("send near");
        assert_eq!(recv(&natted_peer).await.0, rtp(0x0EA2_0002, 1));
        let mut scratch = [0u8; MAX_DATAGRAM];
        assert!(
            timeout(NEGATIVE, signalled_peer.recv_from(&mut scratch))
                .await
                .is_err(),
            "an unchanged reinstall must keep replying to the learned source"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn demux_drops_non_rtp_without_latching() {
        crate::conformance::a_non_media_datagram_is_dropped_without_latching(
            &UdpLoopbackDatapath::new(),
            &crate::conformance::Peers::loopback().await,
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forward_relay_counts_network_loss_from_sequence_gaps() {
        // A plain Forward relay leg (no transcode actor) must still report inbound network loss to the
        // CDR: the datapath folds each accepted RTP sequence into an RFC 3550 §A.1 forward-gap estimate
        // on the ingress endpoint. A deliberate gap in the sequence numbers (nothing dropped by the
        // gate) shows up as `packets_lost`, distinct from `packets_dropped`.
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (peer, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (callee, callee_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 4)).await;
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule::symmetric(leg_b.id, Some(callee_addr))),
            )
            .expect("flow");

        // seq 1 (baseline), 2 (in order), then 5 — 3 and 4 never arrived (two lost) — then 6. One SSRC
        // throughout so the latch stays put. Recv each forwarded datagram before sending the next, so
        // the single receive task has folded packet N's sequence (updating `last_rtp_seq`) before N+1.
        for sequence in [1u16, 2, 5, 6] {
            peer.send_to(&rtp(0x1234_5678, sequence), leg_a.local_addr)
                .await
                .expect("peer send");
            let (data, _) = recv(&callee).await;
            assert_eq!(data, rtp(0x1234_5678, sequence));
        }

        // The two missing sequences (3, 4) are counted as network loss; nothing was gate-dropped.
        let mut lost = 0;
        for _ in 0..50 {
            lost = datapath.stats(leg_a.id).expect("stats").packets_lost;
            if lost >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(lost, 2, "sequence gap 2->5 counts two lost packets");
        assert_eq!(
            datapath.stats(leg_a.id).expect("stats").packets_dropped,
            0,
            "network loss is not an engine-side gate drop"
        );
    }

    #[tokio::test]
    async fn endpoint_pool_is_bounded_and_frees_on_remove() {
        let datapath = UdpLoopbackDatapath::with_max_endpoints(2);
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        // The pool is full — a third allocation fails cleanly, not by exhausting host FDs.
        assert!(matches!(
            datapath.alloc_endpoint().await,
            Err(DatapathError::PoolExhausted { limit: 2 })
        ));
        // Freeing a slot admits a new allocation.
        datapath.remove_endpoint(leg_a.id).await;
        let leg_c = datapath.alloc_endpoint().await.expect("alloc after free");
        let _ = (leg_b, leg_c);
    }

    #[tokio::test]
    async fn port_range_allocates_within_the_configured_window() {
        // Every media port comes from the operator-configured [min, max] window (rtpengine
        // port-min/port-max parity — firewallable), not an arbitrary OS-ephemeral port.
        let (min, max) = (28_900u16, 28_909u16);
        let datapath =
            UdpLoopbackDatapath::with_port_range(IpAddr::V4(Ipv4Addr::LOCALHOST), min, max);
        for _ in 0..6 {
            let endpoint = datapath.alloc_endpoint().await.expect("alloc in range");
            let port = endpoint.local_addr.port();
            assert!(
                (min..=max).contains(&port),
                "port {port} must be within [{min}, {max}]"
            );
        }
    }

    #[tokio::test]
    async fn a_port_held_by_another_process_is_skipped() {
        // The documented reason `bind_in_range` retries at all: a port reservable in our range but
        // already bound on the host (another process, or another siphon-rtp instance sharing the
        // range) is released and skipped, and the allocation lands on the next one.
        let held = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 28_200))
            .expect("hold the first port of the range");

        let datapath =
            UdpLoopbackDatapath::with_port_range(IpAddr::V4(Ipv4Addr::LOCALHOST), 28_200, 28_201);
        let endpoint = datapath
            .alloc_endpoint()
            .await
            .expect("alloc skips the held port");

        assert_eq!(
            endpoint.local_addr.port(),
            28_201,
            "the held port is skipped, not reported as a failure"
        );
        drop(held);
    }

    #[tokio::test]
    async fn a_bind_error_that_is_not_addr_in_use_is_reported_as_itself() {
        // Every bind failure used to be swallowed and retried, so the loop walked the whole span and
        // renamed the cause `PoolExhausted` — on a range that was entirely free. The failure that
        // matters in production is EMFILE (a container's default 1024-descriptor soft limit caps a
        // relay node at ~253 calls), which no other port can fix. EADDRNOTAVAIL on a TEST-NET-1
        // address (RFC 5737 §3) is the deterministic stand-in: unassigned on any conforming host.
        let datapath = UdpLoopbackDatapath::with_port_range(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            28_300,
            28_309,
        );

        let error = datapath
            .alloc_endpoint()
            .await
            .expect_err("binding an unassigned address cannot succeed");

        match error {
            DatapathError::Bind(io) => assert_eq!(
                io.kind(),
                std::io::ErrorKind::AddrNotAvailable,
                "the operating system's own reason is preserved"
            ),
            other => panic!("expected the bind error itself, got {other:?}"),
        }

        let pool = datapath
            .inner
            .ports
            .as_ref()
            .expect("the range is configured");
        assert!(
            pool.reserved.is_empty(),
            "the attempted port is released, not leaked out of the pool"
        );
    }

    #[tokio::test]
    async fn port_range_exhaustion_is_clean() {
        // A two-port range admits exactly two endpoints; the third fails cleanly (no host-FD spray).
        let datapath =
            UdpLoopbackDatapath::with_port_range(IpAddr::V4(Ipv4Addr::LOCALHOST), 28_400, 28_401);
        let _a = datapath.alloc_endpoint().await.expect("alloc a");
        let _b = datapath.alloc_endpoint().await.expect("alloc b");
        assert!(matches!(
            datapath.alloc_endpoint().await,
            Err(DatapathError::PoolExhausted { limit: 2 })
        ));
    }

    #[tokio::test]
    async fn port_range_releases_the_port_on_remove() {
        // A single-port range: the port is reusable once the endpoint that held it is removed.
        let datapath =
            UdpLoopbackDatapath::with_port_range(IpAddr::V4(Ipv4Addr::LOCALHOST), 28_500, 28_500);
        let first = datapath.alloc_endpoint().await.expect("first alloc");
        assert_eq!(first.local_addr.port(), 28_500);
        assert!(
            matches!(
                datapath.alloc_endpoint().await,
                Err(DatapathError::PoolExhausted { limit: 1 })
            ),
            "the only port is taken"
        );
        datapath.remove_endpoint(first.id).await;
        let reused = datapath.alloc_endpoint().await.expect("alloc after free");
        assert_eq!(reused.local_addr.port(), 28_500, "the freed port is reused");
    }

    #[tokio::test]
    async fn alloc_specific_binds_the_exact_port() {
        // The HA-restore primitive: a standby re-binds the exact port a primary advertised.
        let datapath =
            UdpLoopbackDatapath::with_port_range(IpAddr::V4(Ipv4Addr::LOCALHOST), 28_600, 28_610);
        let endpoint = datapath
            .alloc_specific(AddressFamily::V4, 28_605)
            .await
            .expect("bind the exact port");
        assert_eq!(endpoint.local_addr.port(), 28_605);
        // The reserved port is now unavailable to the range allocator and to a second exact request.
        assert!(matches!(
            datapath.alloc_specific(AddressFamily::V4, 28_605).await,
            Err(DatapathError::PortUnavailable { port: 28_605 })
        ));
    }

    #[tokio::test]
    async fn alloc_specific_rejects_out_of_range_ports() {
        let datapath =
            UdpLoopbackDatapath::with_port_range(IpAddr::V4(Ipv4Addr::LOCALHOST), 28_700, 28_702);
        assert!(matches!(
            datapath.alloc_specific(AddressFamily::V4, 50_000).await,
            Err(DatapathError::PortUnavailable { port: 50_000 })
        ));
    }

    #[tokio::test]
    async fn alloc_specific_without_a_range_binds_the_requested_port() {
        // No configured range: the exact port is bound directly (any free port is accepted). A
        // fixed one below the ephemeral range, not one a scratch bind found free and released: a
        // parallel test's `bind(:0)` can take a released ephemeral port before it is bound again.
        let free_port = 28_950;
        let datapath = UdpLoopbackDatapath::new();
        let endpoint = datapath
            .alloc_specific(AddressFamily::V4, free_port)
            .await
            .expect("bind the requested port without a range");
        assert_eq!(endpoint.local_addr.port(), free_port);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn endpoints_bind_the_configured_ip_and_relay() {
        // The production posture: endpoints bind a chosen, routable IP rather than loopback's
        // default, so the relay is reachable by real peers. 127.0.0.0/8 is entirely loopback on
        // Linux, so a non-default 127.0.0.x address exercises the configurability NIC-free.
        let bind_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));
        let datapath = UdpLoopbackDatapath::with_bind_ip(bind_ip);
        let relay = datapath.alloc_endpoint().await.expect("alloc");
        assert_eq!(
            relay.local_addr.ip(),
            bind_ip,
            "the endpoint binds the configured IP, not loopback"
        );

        // It still relays: a Redirect flow delivers a peer datagram raw (the TURN relay path).
        datapath
            .install_flow(relay.id, FlowAction::Redirect)
            .expect("flow");
        let rx = datapath.rx();
        let (peer, peer_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        peer.send_to(b"peer-media", relay.local_addr)
            .await
            .expect("peer send");
        let packet = timeout(SHORT, rx.recv_async())
            .await
            .expect("no timeout")
            .expect("packet");
        assert_eq!(packet.source, peer_addr);
        assert_eq!(&packet.data[..], b"peer-media");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn alloc_endpoint_on_binds_a_per_leg_source_ip_and_emits_from_it() {
        // Named-interface posture: two legs on the *same* datapath bind two *different* source IPs
        // (an `internal` and an `external` address), independent of the datapath's default bind IP.
        // 127.0.0.0/8 is entirely loopback on Linux, so distinct 127.0.0.x addresses exercise per-leg
        // source-IP selection NIC-free.
        let datapath = UdpLoopbackDatapath::new(); // default bind IP = 127.0.0.1
        let internal = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        let external = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3));
        let near = datapath
            .alloc_endpoint_on(internal)
            .await
            .expect("alloc internal");
        let far = datapath
            .alloc_endpoint_on(external)
            .await
            .expect("alloc external");
        assert_eq!(
            near.local_addr.ip(),
            internal,
            "near leg binds the internal source IP, not the default loopback"
        );
        assert_eq!(
            far.local_addr.ip(),
            external,
            "far leg binds the external source IP"
        );

        // A -> engine(near) -> phone_b, forwarded out via the `far` endpoint: phone_b must see the
        // datagram arrive *from the external source IP*, proving the far leg emits from its bind IP.
        let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 4)).await;
        let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 9)).await;
        datapath
            .install_flow(
                near.id,
                FlowAction::Forward(ForwardRule {
                    out_endpoint: far.id,
                    out_dst: Some(addr_b),
                    accepted_source: SourceFilter::Exact(addr_a.ip()),
                    latch: LatchPolicy::SignalledOnly,
                    rtcp_to_userspace: false,
                }),
            )
            .expect("flow");
        phone_a
            .send_to(&rtp(0x0A0A_0A0A, 1), near.local_addr)
            .await
            .expect("send a");
        let (data, from) = recv(&phone_b).await;
        assert_eq!(data, rtp(0x0A0A_0A0A, 1));
        assert_eq!(
            from, far.local_addr,
            "the relayed datagram leaves from the far leg's external source IP"
        );
    }

    #[tokio::test]
    async fn a_closed_source_filter_relays_nothing_and_exact_unspecified_admits_that_source() {
        // An asymmetric leg whose peer address is not known yet admits no source: no datagram is
        // relayed, whoever sends it. (`Exact(0.0.0.0)` is not that: it admits a datagram whose
        // source address is the unspecified one, which a loopback socket cannot send.)
        assert!(!SourceFilter::Closed.accepts(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        assert!(!SourceFilter::Closed.accepts(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(SourceFilter::Exact(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
            .accepts(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("near");
        let far = datapath.alloc_endpoint().await.expect("far");
        let (phone_a, _) = phone_at(Ipv4Addr::new(127, 0, 0, 4)).await;
        let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 9)).await;
        datapath
            .install_flow(
                near.id,
                FlowAction::Forward(ForwardRule::asymmetric(
                    far.id,
                    Some(addr_b),
                    SourceFilter::Closed,
                )),
            )
            .expect("flow");
        for sequence in 1..4 {
            phone_a
                .send_to(&rtp(0x0A0A_0A0A, sequence), near.local_addr)
                .await
                .expect("send");
        }
        let mut scratch = [0u8; 2048];
        assert!(
            timeout(Duration::from_millis(200), phone_b.recv_from(&mut scratch))
                .await
                .is_err(),
            "a closed gate relays nothing"
        );
    }

    #[tokio::test]
    async fn alloc_endpoint_on_port_at_rebinds_a_specific_source_ip_and_port() {
        // Interface-aware HA restore: a standby re-binds the exact (source IP, port) the snapshot
        // recorded, so a call pinned to a named interface resumes on the same source IP.
        let bind_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        let scratch = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("scratch bind");
        let free_port = scratch.local_addr().expect("addr").port();
        drop(scratch);
        let datapath = UdpLoopbackDatapath::new();
        let endpoint = datapath
            .alloc_endpoint_on_port_at(bind_ip, free_port)
            .await
            .expect("rebind the exact source IP and port");
        assert_eq!(endpoint.local_addr.ip(), bind_ip);
        assert_eq!(endpoint.local_addr.port(), free_port);
    }

    #[tokio::test]
    async fn a_routable_bind_ip_refuses_a_family_it_has_no_address_for() {
        // A production relay bound to one routable IPv4 address has no IPv6 address to offer. It
        // used to bind `::1` for a `c=IN IP6` leg and advertise it, so the call answered and no
        // packet could ever arrive. RFC 4566 §5.7: the address in `c=` is where media is sent, and
        // a peer cannot reach this host's loopback. Refusing is the only honest answer.
        let routable = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let datapath = UdpLoopbackDatapath::with_bind_ip(routable);

        let refused = datapath.alloc_endpoint_for(AddressFamily::V6).await;
        assert!(
            matches!(
                refused,
                Err(DatapathError::NoAddressForFamily {
                    family: AddressFamily::V6
                })
            ),
            "a v6 endpoint on a v4-only relay is refused, got {refused:?}"
        );
        assert_eq!(
            datapath.inner.live.load(Ordering::Acquire),
            0,
            "a refused allocation holds no pool slot"
        );

        // The HA-restore path selects its bind IP the same way and must refuse the same way.
        let restored = datapath.alloc_specific(AddressFamily::V6, 28_800).await;
        assert!(
            matches!(
                restored,
                Err(DatapathError::NoAddressForFamily {
                    family: AddressFamily::V6
                })
            ),
            "a v6 restore on a v4-only relay is refused, got {restored:?}"
        );
    }

    #[tokio::test]
    async fn a_routable_v6_bind_ip_refuses_ipv4_the_same_way() {
        let routable = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10));
        let datapath = UdpLoopbackDatapath::with_bind_ip(routable);

        let refused = datapath.alloc_endpoint_for(AddressFamily::V4).await;
        assert!(
            matches!(
                refused,
                Err(DatapathError::NoAddressForFamily {
                    family: AddressFamily::V4
                })
            ),
            "a v4 endpoint on a v6-only relay is refused, got {refused:?}"
        );
    }

    #[tokio::test]
    async fn a_wildcard_bind_ip_refuses_the_other_family() {
        // `0.0.0.0` is every IPv4 interface and no IPv6 one. Its v6 counterpart `::` is not an
        // address a peer can be told to send to either, so there is nothing to fall back on.
        let datapath = UdpLoopbackDatapath::with_bind_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

        let refused = datapath.alloc_endpoint_for(AddressFamily::V6).await;
        assert!(
            matches!(refused, Err(DatapathError::NoAddressForFamily { .. })),
            "got {refused:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn alloc_endpoint_for_v6_binds_loopback_and_round_trips() {
        // A v6-signalled call asks the datapath for a v6 endpoint; it must bind `::1` and relay a
        // datagram between two `::1` sockets (RFC 4566 §5.7 `IN IP6`). The default backend binds
        // loopback v4, so the family is what selects v6 here.
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath
            .alloc_endpoint_for(AddressFamily::V6)
            .await
            .expect("alloc v6 a");
        let leg_b = datapath
            .alloc_endpoint_for(AddressFamily::V6)
            .await
            .expect("alloc v6 b");
        assert!(
            leg_a.local_addr.is_ipv6(),
            "v6 endpoint binds an IPv6 address"
        );
        assert_eq!(leg_a.local_addr.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));

        // Two `::1` phones standing in for the v6 peers.
        let phone_a = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))
            .await
            .expect("bind v6 phone a");
        let addr_a = phone_a.local_addr().expect("v6 addr a");
        let phone_b = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))
            .await
            .expect("bind v6 phone b");
        let addr_b = phone_b.local_addr().expect("v6 addr b");

        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule {
                    out_endpoint: leg_b.id,
                    out_dst: Some(addr_b),
                    accepted_source: SourceFilter::Exact(addr_a.ip()),
                    latch: LatchPolicy::SignalledOnly,
                    rtcp_to_userspace: false,
                }),
            )
            .expect("flow a");

        // A -> engine(leg_a) -> phone_b, leaving from the engine's v6 B-facing port.
        phone_a
            .send_to(&rtp(0x0A0A_0A0A, 1), leg_a.local_addr)
            .await
            .expect("send a");
        let (data, from) = recv(&phone_b).await;
        assert_eq!(data, rtp(0x0A0A_0A0A, 1));
        assert_eq!(from, leg_b.local_addr);
    }

    #[tokio::test]
    async fn clock_and_last_activity_track_endpoints() {
        let datapath = UdpLoopbackDatapath::new();
        assert_eq!(datapath.now_ticks(), FIRST_TICK);
        assert_eq!(
            datapath.last_activity(EndpointId(0)),
            None,
            "unknown endpoint"
        );
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        assert_eq!(
            datapath.last_activity(leg.id),
            Some(0),
            "no packets accepted yet"
        );
        datapath.advance_clock(5);
        assert_eq!(datapath.now_ticks(), FIRST_TICK + 5);
    }

    #[test]
    fn the_clock_never_reports_the_no_packet_sentinel() {
        // `last_activity` says "no packet yet" with the tick `0`, and the media-timeout sweep reads
        // that to tell a call whose path died from one still in setup. A clock that could itself
        // report `0` would let a packet accepted in the first tick stamp the sentinel and read back
        // as one that never arrived, so the origin is one — asserted here rather than left to the
        // constant's comment.
        let datapath = UdpLoopbackDatapath::new();
        assert_ne!(
            datapath.now_ticks(),
            0,
            "a fresh backend must already be past the sentinel"
        );
    }

    #[test]
    fn trait_advance_clock_drives_the_logical_clock() {
        // The generic engine runner (`run_with_datapath<D: Datapath>`) advances the sweep clock
        // through the `Datapath` trait method, not the inherent one — prove the trait method moves
        // the loopback backend's logical clock so the media-timeout sweep stays deterministic.
        fn tick_via_trait<D: Datapath>(datapath: &D, ticks: u64) {
            datapath.advance_clock(ticks);
        }
        let datapath = UdpLoopbackDatapath::new();
        assert_eq!(datapath.now_ticks(), FIRST_TICK);
        tick_via_trait(&datapath, 3);
        tick_via_trait(&datapath, 4);
        assert_eq!(datapath.now_ticks(), FIRST_TICK + 7);
    }

    #[test]
    fn default_trait_advance_clock_is_a_noop() {
        // A backend that does not override `advance_clock` (the real-time XDP posture) gets the
        // additive default no-op: the generic sweep call compiles and does nothing to its clock.
        struct RealtimeStub;
        impl Datapath for RealtimeStub {
            async fn alloc_endpoint(&self) -> Result<Endpoint, DatapathError> {
                Err(DatapathError::PortUnavailable { port: 0 })
            }
            fn install_flow(
                &self,
                _endpoint: EndpointId,
                _action: FlowAction,
            ) -> Result<(), DatapathError> {
                Ok(())
            }
            fn remove_flow(&self, _endpoint: EndpointId) {}
            async fn remove_endpoint(&self, _endpoint: EndpointId) {}
            async fn send(
                &self,
                _endpoint: EndpointId,
                _dst: std::net::SocketAddr,
                _data: &[u8],
            ) -> Result<usize, DatapathError> {
                Ok(0)
            }
            fn stats(&self, _endpoint: EndpointId) -> Option<EndpointStats> {
                None
            }
            fn now_ticks(&self) -> u64 {
                42
            }
            fn last_activity(&self, _endpoint: EndpointId) -> Option<u64> {
                None
            }
            fn set_ice(&self, _endpoint: EndpointId, _config: Option<IceConfig>) {}
            fn rx(&self) -> flume::Receiver<RxPacket> {
                flume::unbounded().1
            }
            fn observe_rtcp(&self) -> flume::Receiver<ObservedRtcp> {
                flume::unbounded().1
            }
        }
        let stub = RealtimeStub;
        stub.advance_clock(1000);
        assert_eq!(
            stub.now_ticks(),
            42,
            "default no-op must not touch the clock"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ice_check_is_answered_and_adopts_the_validated_source() {
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        datapath.set_ice(
            leg_a.id,
            Some(IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            }),
        );
        let (callee, callee_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 4)).await;
        // ICE validation gates the source, so the media rule accepts any source and latches.
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule::symmetric(leg_b.id, Some(callee_addr))),
            )
            .expect("flow");

        let (peer, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        // A valid connectivity check addressed to us, signed with our password.
        let check = nominating_check(&[9u8; 12], NOMINATED_PRIORITY);
        peer.send_to(&check, leg_a.local_addr)
            .await
            .expect("send check");

        // We answer with a Binding success response, integrity-signed with our password.
        let (response, from) = recv(&peer).await;
        assert_eq!(from, leg_a.local_addr);
        let parsed = stun::parse(&response).expect("parse response");
        assert_eq!(parsed.message_type, stun::BINDING_SUCCESS);
        assert!(stun::verify_message_integrity(&response, b"engpass"));

        // The validated source was adopted: the peer's media now relays to the callee.
        peer.send_to(&rtp(0x1234_5678, 1), leg_a.local_addr)
            .await
            .expect("send rtp");
        let (data, _) = recv(&callee).await;
        assert_eq!(data, rtp(0x1234_5678, 1));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ice_forward_leg_forwards_media_only_from_a_stun_validated_source() {
        // B1 regression: a plaintext-RTP + ICE relay leg must never blind-latch the first RTP
        // sender. Media is forwarded only from a source a STUN connectivity check has validated —
        // never a pre-check spray, and never a different source after adoption (the connectivity
        // check, not "first packet wins", is the path). docs/security-and-nat.md §4 layer 4; RFC 8445.
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        datapath.set_ice(
            leg_a.id,
            Some(IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            }),
        );
        let (callee, callee_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 4)).await;
        // The engine installs an ICE leg with an open rule (`Any`/`Off`); the datapath's ICE gate —
        // not the rule — decides, so an un-validated source is dropped regardless of the rule.
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule {
                    out_endpoint: leg_b.id,
                    out_dst: Some(callee_addr),
                    accepted_source: SourceFilter::Any,
                    latch: LatchPolicy::Off,
                    rtcp_to_userspace: false,
                }),
            )
            .expect("flow");

        // Pre-check spray: an attacker's RTP arrives before any connectivity check. It must be
        // dropped — never blind-latched, never forwarded to the callee.
        let (attacker, _) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        attacker
            .send_to(&rtp(0xAAAA_AAAA, 1), leg_a.local_addr)
            .await
            .expect("attacker send");
        let mut scratch = [0u8; MAX_DATAGRAM];
        assert!(
            timeout(NEGATIVE, callee.recv_from(&mut scratch))
                .await
                .is_err(),
            "media before any STUN validation must be dropped, not blind-latched (B1)"
        );

        // A valid connectivity check from the real peer adopts its source.
        let (peer, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let check = nominating_check(&[9u8; 12], NOMINATED_PRIORITY);
        peer.send_to(&check, leg_a.local_addr)
            .await
            .expect("send check");
        let _ = recv(&peer).await; // await the success response so the adoption has completed

        // The validated peer's media now flows to the callee.
        peer.send_to(&rtp(0x1234_5678, 1), leg_a.local_addr)
            .await
            .expect("peer rtp");
        let (data, from) = recv(&callee).await;
        assert_eq!(data, rtp(0x1234_5678, 1));
        assert_eq!(from, leg_b.local_addr);

        // A different source spraying after adoption is rejected — an ICE path only ever follows a
        // fresh validated check, so a later different-source spray cannot steal it via media.
        attacker
            .send_to(&rtp(0xBBBB_BBBB, 2), leg_a.local_addr)
            .await
            .expect("attacker rtp");
        assert!(
            timeout(NEGATIVE, callee.recv_from(&mut scratch))
                .await
                .is_err(),
            "a different source after adoption must not be forwarded (no media re-latch on ICE)"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ice_check_with_bad_integrity_is_dropped() {
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        datapath.set_ice(
            leg.id,
            Some(IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            }),
        );
        let (peer, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        // Signed with the wrong password — an off-path forgery; it must not be answered.
        let forged = stun::binding_request(&[0u8; 12], "ENG:remote", b"WRONG");
        peer.send_to(&forged, leg.local_addr)
            .await
            .expect("send forged");
        let mut scratch = [0u8; MAX_DATAGRAM];
        assert!(
            timeout(NEGATIVE, peer.recv_from(&mut scratch))
                .await
                .is_err(),
            "a check failing MESSAGE-INTEGRITY must be dropped, not answered"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ice_check_counts_as_activity_for_the_media_timeout_sweep() {
        // Consent (RFC 7675): a valid connectivity check refreshes the endpoint's last-activity, so
        // the media-timeout sweep keeps an ICE path alive while checks flow (and reaps it once they
        // stop).
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        datapath.set_ice(
            leg.id,
            Some(IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            }),
        );
        let (peer, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        assert_eq!(datapath.last_activity(leg.id), Some(0), "no activity yet");

        datapath.advance_clock(7);
        let check = stun::binding_request(&[1u8; 12], "ENG:remote", b"engpass");
        peer.send_to(&check, leg.local_addr)
            .await
            .expect("send check");
        // Await the response so the check has been fully processed (activity stamped).
        let _ = recv(&peer).await;

        assert_eq!(
            datapath.last_activity(leg.id),
            Some(FIRST_TICK + 7),
            "a valid consent check stamps activity at the current tick"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ice_validated_source_reports_only_a_check_validated_peer() {
        // The RFC 7675 consent target: the address a MESSAGE-INTEGRITY-verified check adopted
        // (RFC 8445 §7.3) — nothing before that, and nothing a forgery claims.
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        datapath.set_ice(
            leg.id,
            Some(IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            }),
        );
        assert_eq!(
            datapath.ice_validated_source(leg.id),
            None,
            "no check has validated a source yet"
        );

        // A forgery must not become the consent target.
        let (attacker, _) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let forged = stun::binding_request(&[3u8; 12], "ENG:remote", b"WRONG");
        attacker
            .send_to(&forged, leg.local_addr)
            .await
            .expect("send forged");
        let mut scratch = [0u8; MAX_DATAGRAM];
        assert!(
            timeout(NEGATIVE, attacker.recv_from(&mut scratch))
                .await
                .is_err(),
            "the forged check is dropped"
        );
        assert_eq!(
            datapath.ice_validated_source(leg.id),
            None,
            "a check failing MESSAGE-INTEGRITY never adopts a source"
        );

        // The real peer's valid check does.
        let (peer, peer_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let check = nominating_check(&[4u8; 12], NOMINATED_PRIORITY);
        peer.send_to(&check, leg.local_addr)
            .await
            .expect("send check");
        let _ = recv(&peer).await;
        assert_eq!(
            datapath.ice_validated_source(leg.id),
            Some(peer_addr),
            "the validated check's source is the selected path"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_the_validated_peers_checks_refresh_ice_consent() {
        // RFC 7675 §5.1: the peer's periodic Binding requests are its consent. Only a check that
        // passed MESSAGE-INTEGRITY **and** comes from the source ICE validated counts; a stranger's
        // check, even one carrying the right credentials, must not keep a dead path looking alive.
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        assert_eq!(
            datapath.ice_consent_tick(EndpointId(9_999)),
            None,
            "unknown endpoint"
        );
        assert_eq!(
            datapath.ice_consent_tick(leg.id),
            None,
            "an endpoint without ICE credentials has no consent to track"
        );
        datapath.set_ice(
            leg.id,
            Some(IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            }),
        );
        assert_eq!(
            datapath.ice_consent_tick(leg.id),
            Some(0),
            "nothing validated yet"
        );

        let (peer, peer_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (stranger, _) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;

        // A valid check before any source is validated is answered, and is not consent.
        peer.send_to(&plain_check(&[1u8; 12], NOMINATED_PRIORITY), leg.local_addr)
            .await
            .expect("send plain check");
        let _ = recv(&peer).await;
        assert_eq!(datapath.ice_validated_source(leg.id), None);
        assert_eq!(
            datapath.ice_consent_tick(leg.id),
            Some(0),
            "a check before validation is not consent from a validated peer"
        );

        // The nominating check validates the peer, and counts as consent at its tick.
        datapath.advance_clock(3);
        peer.send_to(
            &nominating_check(&[2u8; 12], NOMINATED_PRIORITY),
            leg.local_addr,
        )
        .await
        .expect("send nominating check");
        let _ = recv(&peer).await;
        assert_eq!(datapath.ice_validated_source(leg.id), Some(peer_addr));
        assert_eq!(datapath.ice_consent_tick(leg.id), Some(FIRST_TICK + 3));

        // A stranger with the credentials is answered (it is a valid check) but is not the peer.
        datapath.advance_clock(10);
        stranger
            .send_to(&plain_check(&[3u8; 12], NOMINATED_PRIORITY), leg.local_addr)
            .await
            .expect("send stranger check");
        let _ = recv(&stranger).await;
        assert_eq!(
            datapath.ice_consent_tick(leg.id),
            Some(FIRST_TICK + 3),
            "a stranger's check must not refresh the peer's consent"
        );

        // A forged check from the peer's own address fails MESSAGE-INTEGRITY and is no consent.
        let forged = stun::binding_request(&[4u8; 12], "ENG:remote", b"WRONG");
        peer.send_to(&forged, leg.local_addr)
            .await
            .expect("send forged");
        let mut scratch = [0u8; MAX_DATAGRAM];
        assert!(
            timeout(NEGATIVE, peer.recv_from(&mut scratch))
                .await
                .is_err(),
            "the forged check is dropped"
        );
        assert_eq!(datapath.ice_consent_tick(leg.id), Some(FIRST_TICK + 3));

        // The peer's next consent check refreshes it at the current tick.
        peer.send_to(&plain_check(&[5u8; 12], NOMINATED_PRIORITY), leg.local_addr)
            .await
            .expect("send consent check");
        let _ = recv(&peer).await;
        assert_eq!(datapath.ice_consent_tick(leg.id), Some(FIRST_TICK + 13));
    }

    /// RFC 8445 §9.1.1.1 / RFC 7675 §5.1: consent belongs to an ICE session. A restart with new
    /// credentials gives the peer a fresh window, so a stamp 29 s old does not carry into the new
    /// session and get the call reaped before the new session has validated anything.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ice_restart_rebases_consent_to_the_restart() {
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        datapath.set_ice(
            leg.id,
            Some(IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            }),
        );
        let (peer, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        peer.send_to(
            &nominating_check(&[1u8; 12], NOMINATED_PRIORITY),
            leg.local_addr,
        )
        .await
        .expect("send");
        let _ = recv(&peer).await;
        assert_eq!(datapath.ice_consent_tick(leg.id), Some(FIRST_TICK));
        datapath.advance_clock(29);
        datapath.set_ice(
            leg.id,
            Some(IceConfig {
                local_ufrag: "ENG2".into(),
                local_pwd: "engpass2".into(),
            }),
        );
        assert_eq!(
            datapath.ice_consent_tick(leg.id),
            Some(FIRST_TICK + 29),
            "the new session starts its own window at the restart"
        );
        // An endpoint that never validated a source has no window to rebase.
        let idle = datapath.alloc_endpoint().await.expect("alloc");
        datapath.set_ice(
            idle.id,
            Some(IceConfig {
                local_ufrag: "IDLE".into(),
                local_pwd: "idlepass".into(),
            }),
        );
        datapath.set_ice(
            idle.id,
            Some(IceConfig {
                local_ufrag: "IDLE2".into(),
                local_pwd: "idlepass2".into(),
            }),
        );
        assert_eq!(datapath.ice_consent_tick(idle.id), Some(0));
    }

    /// A check that was validated against the credentials of the session before a restart, and
    /// handled after it, is not consent in the new session (the same generation test a nomination
    /// makes, RFC 8445 §9.1.1.1).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_check_in_flight_under_the_old_session_is_not_consent_after_a_restart() {
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let old = IceConfig {
            local_ufrag: "ENG".into(),
            local_pwd: "engpass".into(),
        };
        datapath.set_ice(leg.id, Some(old.clone()));
        let (peer, peer_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        peer.send_to(
            &nominating_check(&[1u8; 12], NOMINATED_PRIORITY),
            leg.local_addr,
        )
        .await
        .expect("send");
        let _ = recv(&peer).await;
        // The receive task read the generation and the credentials, then the restart landed.
        let old_generation = datapath.inner.session_generation(leg.id);
        datapath.advance_clock(10);
        datapath.set_ice(
            leg.id,
            Some(IceConfig {
                local_ufrag: "ENG2".into(),
                local_pwd: "engpass2".into(),
            }),
        );
        let rebased = datapath.ice_consent_tick(leg.id);
        assert_eq!(rebased, Some(FIRST_TICK + 10));
        datapath.advance_clock(10);
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("socket");
        let entry = datapath.inner.endpoints.get(&leg.id).expect("endpoint");
        super::ice::handle_stun(
            &socket,
            leg.id,
            peer_addr,
            &plain_check(&[2u8; 12], NOMINATED_PRIORITY),
            (&old, old_generation),
            &datapath.inner,
            &entry.stats,
        );
        drop(entry);
        assert_eq!(
            datapath.ice_consent_tick(leg.id),
            rebased,
            "a check of the previous session must not stamp the new one"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn watch_ice_validated_follows_the_nominated_source_until_ice_is_cleared() {
        // The push side of `ice_validated_source`, for a consumer that owns a leg's egress in userspace:
        // RFC 8445 §12.1.1 has an ice-lite leg send nothing before a valid pair, and then send to it.
        // The selected pair is the nominated one (§7.3.1.5), so only a USE-CANDIDATE check publishes.
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        assert!(
            datapath.watch_ice_validated(plain.id).is_none(),
            "an endpoint without ICE credentials has no validated source to follow"
        );
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        datapath.set_ice(
            leg.id,
            Some(IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            }),
        );
        let mut validated = datapath
            .watch_ice_validated(leg.id)
            .expect("an ICE endpoint can be followed");
        assert_eq!(
            *validated.borrow_and_update(),
            None,
            "nothing validated yet"
        );

        // A forgery publishes nothing.
        let (attacker, _) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        attacker
            .send_to(
                &stun::binding_request(&[3u8; 12], "ENG:remote", b"WRONG"),
                leg.local_addr,
            )
            .await
            .expect("send forged");
        assert!(
            timeout(NEGATIVE, validated.changed()).await.is_err(),
            "a check failing MESSAGE-INTEGRITY publishes nothing"
        );

        // A valid check without USE-CANDIDATE is answered and publishes nothing (§7.3.1.5).
        let (peer, peer_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        peer.send_to(&plain_check(&[4u8; 12], 100), leg.local_addr)
            .await
            .expect("send plain check");
        let answer = recv(&peer).await.0;
        assert_eq!(
            stun::parse(&answer).expect("parse").message_type,
            stun::BINDING_SUCCESS
        );
        assert!(
            timeout(NEGATIVE, validated.changed()).await.is_err(),
            "a non-nominating check is answered but selects no pair"
        );

        // The nominating check publishes its source.
        peer.send_to(&nominating_check(&[4u8; 12], 100), leg.local_addr)
            .await
            .expect("send check");
        timeout(std::time::Duration::from_secs(1), validated.changed())
            .await
            .expect("published")
            .expect("publisher alive");
        assert_eq!(*validated.borrow_and_update(), Some(peer_addr));
        let _ = recv(&peer).await;

        // A later subscriber starts at the nominated source instead of waiting for the next check.
        assert_eq!(
            *datapath
                .watch_ice_validated(leg.id)
                .expect("still an ICE endpoint")
                .borrow(),
            Some(peer_addr)
        );

        // A later nomination re-points it once the peer's stream continues from there
        // (docs/security-and-nat.md §4 layer 4, "a later nomination").
        datapath
            .install_flow(leg.id, FlowAction::Redirect)
            .expect("flow");
        let (moved, moved_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 4)).await;
        datapath.set_ice_move_authority(leg.id, IceMoveAuthority::Media);
        peer.send_to(&rtp(0x5555_5555, 1), leg.local_addr)
            .await
            .expect("media on the path");
        // The redirect hands it to the consumer; the path has now carried the stream.
        timeout(
            std::time::Duration::from_secs(1),
            datapath.rx().recv_async(),
        )
        .await
        .expect("the path's media is delivered")
        .expect("receiver alive");
        moved
            .send_to(&nominating_check(&[5u8; 12], 200), leg.local_addr)
            .await
            .expect("send check");
        let _ = recv(&moved).await;
        moved
            .send_to(&rtp(0x5555_5555, 2), leg.local_addr)
            .await
            .expect("media");
        timeout(std::time::Duration::from_secs(1), validated.changed())
            .await
            .expect("re-published")
            .expect("publisher alive");
        assert_eq!(*validated.borrow_and_update(), Some(moved_addr));

        // Clearing the credentials closes the subscription, so a follower stops instead of waiting.
        datapath.set_ice(leg.id, None);
        assert!(
            timeout(std::time::Duration::from_secs(1), validated.changed())
                .await
                .expect("closed promptly")
                .is_err(),
            "the publisher is dropped with the endpoint's ICE state"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_multi_interface_peer_checking_from_every_address_selects_only_the_nominated_one() {
        // The lab bug: a browser with several interfaces checks from each local address and nominates
        // one. Every check is answered, but the path (latch, validated source, media gate) follows the
        // nominated pair only — not whichever address checked last (RFC 8445 §7.3.1.5).
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        datapath.set_ice(
            leg_a.id,
            Some(IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            }),
        );
        let (callee, callee_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 9)).await;
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule::symmetric(leg_b.id, Some(callee_addr))),
            )
            .expect("flow");
        let mut validated = datapath.watch_ice_validated(leg_a.id).expect("ice");

        let (first, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (nominated, nominated_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (last, _) = phone_at(Ipv4Addr::new(127, 0, 0, 4)).await;

        // Before any nomination: answered, nothing selected, media from the checking source dropped.
        first
            .send_to(&plain_check(&[1u8; 12], 300), leg_a.local_addr)
            .await
            .expect("check");
        let _ = recv(&first).await;
        assert_eq!(datapath.ice_validated_source(leg_a.id), None);
        first
            .send_to(&rtp(0x1111_1111, 1), leg_a.local_addr)
            .await
            .expect("rtp");
        let mut scratch = [0u8; MAX_DATAGRAM];
        assert!(
            timeout(NEGATIVE, callee.recv_from(&mut scratch))
                .await
                .is_err(),
            "no pair is selected before a nomination, so media is not forwarded"
        );

        // The nominated source checks in the middle of two plain checks from other addresses.
        nominated
            .send_to(&nominating_check(&[2u8; 12], 200), leg_a.local_addr)
            .await
            .expect("nominate");
        let _ = recv(&nominated).await;
        last.send_to(&plain_check(&[3u8; 12], 400), leg_a.local_addr)
            .await
            .expect("check");
        let answer = recv(&last).await.0;
        assert_eq!(
            stun::parse(&answer).expect("parse").message_type,
            stun::BINDING_SUCCESS,
            "a non-nominating check is still answered (RFC 8445 §7.3)"
        );

        assert_eq!(
            datapath.ice_validated_source(leg_a.id),
            Some(nominated_addr),
            "the path follows the nominated pair, not the last check"
        );
        assert_eq!(*validated.borrow_and_update(), Some(nominated_addr));
        nominated
            .send_to(&rtp(0x2222_2222, 1), leg_a.local_addr)
            .await
            .expect("rtp");
        assert_eq!(recv(&callee).await.0, rtp(0x2222_2222, 1));
    }

    /// An ice-lite leg `a` (credentials `ENG`/`engpass`) bridged to a plain leg `b` whose party sits
    /// at the returned callee socket, with the peer's first pair selected from `first`: the setting
    /// every later-nomination test starts from. Leg `a` is a plain leg ([`IceMoveAuthority::Media`]).
    async fn lite_call_selected_from(
        datapath: &UdpLoopbackDatapath,
        first: &UdpSocket,
    ) -> (Endpoint, Endpoint, UdpSocket) {
        lite_call_selected_with(datapath, first, IceMoveAuthority::Media).await
    }

    /// [`lite_call_selected_from`] with leg `a` classified `authority`.
    async fn lite_call_selected_with(
        datapath: &UdpLoopbackDatapath,
        first: &UdpSocket,
        authority: IceMoveAuthority,
    ) -> (Endpoint, Endpoint, UdpSocket) {
        let (leg_a, leg_b, callee) = lite_call_silent(datapath, first, authority).await;
        first
            .send_to(&rtp(0xABCD_0001, 1), leg_a.local_addr)
            .await
            .expect("media");
        assert_eq!(recv(&callee).await.0, rtp(0xABCD_0001, 1));
        (leg_a, leg_b, callee)
    }

    /// [`lite_call_selected_with`] before the peer sent any media: the path carries no stream yet.
    async fn lite_call_silent(
        datapath: &UdpLoopbackDatapath,
        first: &UdpSocket,
        authority: IceMoveAuthority,
    ) -> (Endpoint, Endpoint, UdpSocket) {
        lite_call_nominated_by(datapath, first, authority, [1u8; 12]).await
    }

    /// A second plain call on the same datapath, whose credentials every call here shares: its first
    /// nomination carries a transaction of its own, or the session would take it for a replay.
    async fn another_lite_call(
        datapath: &UdpLoopbackDatapath,
        first: &UdpSocket,
    ) -> (Endpoint, Endpoint, UdpSocket) {
        let (leg_a, leg_b, callee) =
            lite_call_nominated_by(datapath, first, IceMoveAuthority::Media, [0x61; 12]).await;
        first
            .send_to(&rtp(0xABCD_0001, 1), leg_a.local_addr)
            .await
            .expect("media");
        assert_eq!(recv(&callee).await.0, rtp(0xABCD_0001, 1));
        (leg_a, leg_b, callee)
    }

    /// [`lite_call_silent`] with the first nomination's `transaction`.
    async fn lite_call_nominated_by(
        datapath: &UdpLoopbackDatapath,
        first: &UdpSocket,
        authority: IceMoveAuthority,
        transaction: [u8; 12],
    ) -> (Endpoint, Endpoint, UdpSocket) {
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        datapath.set_ice(
            leg_a.id,
            Some(IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            }),
        );
        datapath.set_ice_move_authority(leg_a.id, authority);
        let (callee, callee_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 9)).await;
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule::symmetric(leg_b.id, Some(callee_addr))),
            )
            .expect("flow a");
        datapath
            .install_flow(
                leg_b.id,
                FlowAction::Forward(ForwardRule::symmetric(leg_a.id, None)),
            )
            .expect("flow b");
        first
            .send_to(&nominating_check(&transaction, 500), leg_a.local_addr)
            .await
            .expect("nominate");
        let _ = recv(first).await;
        (leg_a, leg_b, callee)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_leg_never_classified_follows_a_later_nomination_on_the_ice_rule_alone() {
        // An endpoint the engine has not classified follows its peer the way ICE alone allows: a
        // fresh nominating check of equal or higher priority moves the path at once, no media asked,
        // at most once per hold-down.
        let datapath = UdpLoopbackDatapath::new();
        let (first, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (second, second_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        // A peer-reflexive source, as after a NAT rebind.
        let (rebound, rebound_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 4)).await;
        let (leg_a, _leg_b, callee) =
            lite_call_selected_with(&datapath, &first, IceMoveAuthority::IceRule).await;
        // Lower priority than the selected nomination (500): not followed, and counted.
        second
            .send_to(&nominating_check(&[2u8; 12], 100), leg_a.local_addr)
            .await
            .expect("nominate second low");
        let _ = recv(&second).await;
        assert!(!heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 2)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(first_addr));
        assert_eq!(datapath.ice_move_counters(leg_a.id).refusals, 1);
        // Equal priority: the path moves on the check itself, before any media from there.
        second
            .send_to(&nominating_check(&[3u8; 12], 500), leg_a.local_addr)
            .await
            .expect("nominate second");
        let _ = recv(&second).await;
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(second_addr));
        assert_eq!(datapath.take_ice_moves(), vec![(leg_a.id, second_addr)]);
        assert!(heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 3)).await);
        assert!(datapath.take_ice_move_probes().is_empty());
        // Inside the hold-down of that move, even a fresh check of higher priority is refused.
        rebound
            .send_to(&nominating_check(&[4u8; 12], 900), leg_a.local_addr)
            .await
            .expect("nominate rebound in the hold-down");
        let _ = recv(&rebound).await;
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(second_addr));
        assert_eq!(datapath.ice_move_counters(leg_a.id).refusals, 2);
        datapath.advance_clock(ICE_MOVE_HOLD_DOWN_TICKS);
        // A replay of a check already seen moves nothing, though it would supersede.
        first
            .send_to(&nominating_check(&[1u8; 12], 900), leg_a.local_addr)
            .await
            .expect("replay first");
        let _ = recv(&first).await;
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(second_addr));
        // Control: a fresh check from a peer-reflexive source of higher priority does move it.
        rebound
            .send_to(&nominating_check(&[5u8; 12], 900), leg_a.local_addr)
            .await
            .expect("nominate rebound");
        let _ = recv(&rebound).await;
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(rebound_addr));
        assert!(heard(&rebound, &leg_a, &callee, &rtp(0xABCD_0001, 4)).await);
        assert!(!heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 5)).await);
        // A full agent's proposal is not followed under the rule, and is counted.
        let generation = datapath.ice_generation(leg_a.id);
        assert!(!datapath.propose_ice_move(leg_a.id, second_addr, generation));
        assert_eq!(datapath.ice_move_counters(leg_a.id).refusals, 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_plain_leg_moves_to_a_peer_reflexive_source_only_when_its_stream_follows() {
        // A NAT rebind behind symmetric NAT: the source was never signalled. Its nomination is a
        // proposal, whatever its priority, and the peer's own stream from there commits it. The check
        // alone never moves the path, so a replayed one cannot.
        let datapath = UdpLoopbackDatapath::new();
        let (first, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (rebound, rebound_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 4)).await;
        let (leg_a, _leg_b, callee) = lite_call_selected_from(&datapath, &first).await;
        // A replay of the check already seen, from the new source, proposes nothing: the stream's
        // media from there stays refused.
        rebound
            .send_to(&nominating_check(&[1u8; 12], 900), leg_a.local_addr)
            .await
            .expect("replay from rebound");
        let _ = recv(&rebound).await;
        assert!(!heard(&rebound, &leg_a, &callee, &rtp(0xABCD_0001, 2)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(first_addr));
        // A fresh check of higher priority: proposed, not moved on the check itself.
        rebound
            .send_to(&nominating_check(&[2u8; 12], 900), leg_a.local_addr)
            .await
            .expect("nominate rebound");
        let _ = recv(&rebound).await;
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(first_addr));
        assert!(datapath.take_ice_moves().is_empty());
        // The peer's stream from there commits it.
        assert!(heard(&rebound, &leg_a, &callee, &rtp(0xABCD_0001, 3)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(rebound_addr));
        assert_eq!(datapath.take_ice_moves(), vec![(leg_a.id, rebound_addr)]);
        assert!(!heard(&first, &leg_a, &callee, &rtp(0xABCD_0001, 4)).await);
        assert!(datapath.take_ice_move_probes().is_empty());
        assert_eq!(datapath.ice_move_counters(leg_a.id).refusals, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_authenticated_leg_moves_to_a_peer_reflexive_source_only_on_its_verified_probe() {
        let datapath = UdpLoopbackDatapath::new();
        let (first, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (rebound, rebound_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 4)).await;
        let (leg_a, _leg_b, callee) =
            lite_call_selected_with(&datapath, &first, IceMoveAuthority::Authenticated).await;
        // The nomination alone, which would move an unclassified leg, does not: it is only proposed.
        rebound
            .send_to(&nominating_check(&[3u8; 12], 900), leg_a.local_addr)
            .await
            .expect("nominate rebound");
        let _ = recv(&rebound).await;
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(first_addr));
        assert!(!heard(&rebound, &leg_a, &callee, &rtp(0xABCD_0001, 3)).await);
        let probes = datapath.take_ice_move_probes();
        assert_eq!(probes.len(), 1, "{probes:?}");
        // The probe authenticates the source the SDP never carried.
        assert!(datapath.settle_ice_move_probe(&probes[0], true));
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(rebound_addr));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_probe_of_an_earlier_proposal_does_not_settle_the_standing_ones() {
        let datapath = UdpLoopbackDatapath::new();
        let (first, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (second, _) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (leg_a, _leg_b, callee) = authenticated_call_proposed(&datapath, &first, &second).await;
        assert!(!heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 2)).await);
        let stale = datapath.take_ice_move_probes();
        assert_eq!(stale.len(), 1);
        // The peer nominates the same pair again: a new proposal, whose own probe goes in flight.
        second
            .send_to(&nominating_check(&[5u8; 12], 100), leg_a.local_addr)
            .await
            .expect("nominate second again");
        let _ = recv(&second).await;
        assert!(!heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 3)).await);
        assert_eq!(datapath.take_ice_move_probes().len(), 1);
        // The stale verdict settles nothing: the standing probe is still in flight, so the next
        // datagram is capped rather than probed a second time at once.
        assert!(!datapath.settle_ice_move_probe(&stale[0], true));
        assert!(!heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 4)).await);
        assert!(datapath.take_ice_move_probes().is_empty());
        assert_eq!(datapath.ice_move_counters(leg_a.id).probes_capped, 1);
    }

    /// A leg classified Authenticated with a move proposed to `second`.
    async fn authenticated_call_proposed(
        datapath: &UdpLoopbackDatapath,
        first: &UdpSocket,
        second: &UdpSocket,
    ) -> (Endpoint, Endpoint, UdpSocket) {
        let legs = lite_call_selected_with(datapath, first, IceMoveAuthority::Authenticated).await;
        second
            .send_to(&nominating_check(&[2u8; 12], 100), legs.0.local_addr)
            .await
            .expect("nominate second");
        let _ = recv(second).await;
        legs
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_authenticated_leg_moves_only_on_a_probe_the_engine_verified() {
        let datapath = UdpLoopbackDatapath::new();
        let (first, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (second, second_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (leg_a, leg_b, callee) = authenticated_call_proposed(&datapath, &first, &second).await;

        // The peer's media from the proposed source is not delivered: it becomes a probe.
        assert!(!heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 2)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(first_addr));
        let probes = datapath.take_ice_move_probes();
        assert_eq!(probes.len(), 1, "{probes:?}");
        assert_eq!(probes[0].source, second_addr);
        assert_eq!(&probes[0].data[..], &rtp(0xABCD_0001, 2)[..]);

        // One probe at a time: the next datagram is not copied while that one is verified.
        assert!(!heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 3)).await);
        assert!(datapath.take_ice_move_probes().is_empty());
        assert_eq!(datapath.ice_move_counters(leg_a.id).probes_capped, 1);

        // A probe that did not authenticate moves nothing, and the next datagram probes again.
        assert!(!datapath.settle_ice_move_probe(&probes[0], false));
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(first_addr));
        assert!(!heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 4)).await);
        let probes = datapath.take_ice_move_probes();
        assert_eq!(probes.len(), 1);

        // One that did commits the move, and the path's media both ways follows it.
        assert!(datapath.settle_ice_move_probe(&probes[0], true));
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(second_addr));
        assert_eq!(datapath.take_ice_moves(), vec![(leg_a.id, second_addr)]);
        assert!(heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 5)).await);
        callee
            .send_to(&rtp(0x0000_0B0B, 1), leg_b.local_addr)
            .await
            .expect("callee media");
        assert_eq!(recv(&second).await.0, rtp(0x0000_0B0B, 1));
        assert!(!heard(&first, &leg_a, &callee, &rtp(0xABCD_0001, 6)).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_probe_verified_under_keys_since_replaced_commits_nothing() {
        let datapath = UdpLoopbackDatapath::new();
        let (first, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (second, _) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (leg_a, _leg_b, callee) = authenticated_call_proposed(&datapath, &first, &second).await;
        assert!(!heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 2)).await);
        let probes = datapath.take_ice_move_probes();
        assert_eq!(probes.len(), 1);
        // The leg is re-keyed: the engine resets the authority and classifies it again.
        datapath.set_ice_move_authority(leg_a.id, IceMoveAuthority::IceRule);
        datapath.set_ice_move_authority(leg_a.id, IceMoveAuthority::Authenticated);
        assert!(!datapath.settle_ice_move_probe(&probes[0], true));
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(first_addr));
        assert!(datapath.take_ice_moves().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_proposal_hands_the_engine_a_bounded_number_of_probes() {
        let datapath = UdpLoopbackDatapath::new();
        let (first, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (second, _) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (leg_a, _leg_b, callee) = authenticated_call_proposed(&datapath, &first, &second).await;
        let mut verified = 0;
        for sequence in 2..40u16 {
            assert!(!heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, sequence)).await);
            for probe in datapath.take_ice_move_probes() {
                verified += 1;
                assert!(!datapath.settle_ice_move_probe(&probe, false));
            }
        }
        assert_eq!(verified, usize::from(crate::ICE_MOVE_PROBES_PER_PROPOSAL));
        assert_eq!(
            datapath.ice_move_counters(leg_a.id).probes_capped,
            38 - u64::from(crate::ICE_MOVE_PROBES_PER_PROPOSAL)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_removed_endpoint_leaves_no_move_state_or_probe_behind() {
        let datapath = UdpLoopbackDatapath::new();
        let (first, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (second, _) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (leg_a, leg_b, callee) = authenticated_call_proposed(&datapath, &first, &second).await;
        assert!(!heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 2)).await);
        // Positive control: a probe is queued and state is held before the teardown.
        assert!(!datapath.inner.ice_moves.state.is_empty());
        assert!(!datapath.inner.ice_moves.authority.is_empty());
        assert!(!datapath.inner.ice_moves.memories.is_empty());
        assert!(!datapath.inner.ice_moves.sessions.is_empty());
        datapath.remove_endpoint(leg_a.id).await;
        datapath.remove_endpoint(leg_b.id).await;
        assert!(datapath.take_ice_move_probes().is_empty());
        assert!(datapath.inner.ice_moves.state.is_empty());
        assert!(datapath.inner.ice_moves.authority.is_empty());
        assert!(datapath.inner.ice_moves.memories.is_empty());
        assert!(datapath.inner.ice_moves.sessions.is_empty());
        // A classification arriving after the removal leaves nothing behind either.
        datapath.set_ice_move_authority(leg_a.id, IceMoveAuthority::Authenticated);
        assert!(datapath.inner.ice_moves.authority.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_media_leg_follows_any_stream_its_path_carried() {
        // BUNDLE: audio and video share the path; a move continues either.
        let datapath = UdpLoopbackDatapath::new();
        let (first, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (second, second_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (leg_a, _leg_b, callee) =
            lite_call_selected_with(&datapath, &first, IceMoveAuthority::Media).await;
        assert!(heard(&first, &leg_a, &callee, &rtp(0x0000_7777, 1)).await);
        second
            .send_to(&nominating_check(&[2u8; 12], 100), leg_a.local_addr)
            .await
            .expect("nominate second");
        let _ = recv(&second).await;
        assert!(
            !heard(&second, &leg_a, &callee, &rtp(0x0000_5555, 2)).await,
            "a stream the path never carried"
        );
        assert!(heard(&second, &leg_a, &callee, &rtp(0x0000_7777, 2)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(second_addr));
    }

    /// Whether the callee hears `packet` sent by `from` to leg `a` within the negative window.
    async fn heard(from: &UdpSocket, leg_a: &Endpoint, callee: &UdpSocket, packet: &[u8]) -> bool {
        from.send_to(packet, leg_a.local_addr).await.expect("send");
        let mut scratch = [0u8; MAX_DATAGRAM];
        timeout(NEGATIVE, callee.recv_from(&mut scratch))
            .await
            .is_ok_and(|received| received.is_ok_and(|(length, _)| scratch[..length] == *packet))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_later_nomination_moves_the_path_when_the_peers_media_follows_it() {
        // The browser case: it nominated one pair, then nominates another and sends from there.
        let datapath = UdpLoopbackDatapath::new();
        let (first, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (second, second_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (stranger, _) = phone_at(Ipv4Addr::new(127, 0, 0, 5)).await;
        let (leg_a, leg_b, callee) = lite_call_selected_from(&datapath, &first).await;

        // A lower PRIORITY than the first nomination: priority no longer decides (Chrome ranks by
        // network cost).
        second
            .send_to(&nominating_check(&[2u8; 12], 100), leg_a.local_addr)
            .await
            .expect("nominate second");
        let _ = recv(&second).await;
        assert_eq!(
            datapath.ice_validated_source(leg_a.id),
            Some(first_addr),
            "a nomination alone moves nothing"
        );
        assert!(
            heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 2)).await,
            "the peer's media from the nominated pair commits the move and is forwarded"
        );
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(second_addr));
        assert_eq!(datapath.take_ice_moves(), vec![(leg_a.id, second_addr)]);

        // Both ways: the callee's media now goes to the new pair.
        callee
            .send_to(&rtp(0x0000_0B0B, 1), leg_b.local_addr)
            .await
            .expect("callee media");
        assert_eq!(recv(&second).await.0, rtp(0x0000_0B0B, 1));

        // The old source and a stranger are refused after the move.
        assert!(!heard(&first, &leg_a, &callee, &rtp(0xABCD_0001, 3)).await);
        assert!(!heard(&stranger, &leg_a, &callee, &rtp(0xABCD_0001, 4)).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_replayed_nomination_moves_nothing_from_an_old_pair_or_a_new_source() {
        // An on-path attacker captured the peer's nominating checks and replays them: byte for byte,
        // so MESSAGE-INTEGRITY still verifies, from the old pair's address (spoofed) and from
        // another signalled address. Neither is a fresh check.
        let datapath = UdpLoopbackDatapath::new();
        let (first, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (second, second_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (other, _) = phone_at(Ipv4Addr::new(127, 0, 0, 4)).await;
        let (leg_a, _leg_b, callee) = lite_call_selected_from(&datapath, &first).await;
        let captured_first = nominating_check(&[1u8; 12], 500);
        let captured_move = nominating_check(&[2u8; 12], 100);

        // The peer moves to the second pair.
        second
            .send_to(&captured_move, leg_a.local_addr)
            .await
            .expect("nominate");
        let _ = recv(&second).await;
        assert!(heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 2)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(second_addr));
        datapath.advance_clock(ICE_MOVE_HOLD_DOWN_TICKS);

        // Replayed from the old pair's address, with media in the stream's SSRC behind it.
        first
            .send_to(&captured_first, leg_a.local_addr)
            .await
            .expect("replay");
        let _ = recv(&first).await;
        assert!(!heard(&first, &leg_a, &callee, &rtp(0xABCD_0001, 3)).await);
        // And the move's own check, from a new source.
        other
            .send_to(&captured_move, leg_a.local_addr)
            .await
            .expect("replay");
        let _ = recv(&other).await;
        assert!(!heard(&other, &leg_a, &callee, &rtp(0xABCD_0001, 4)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(second_addr));
        assert!(heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 5)).await);

        // Control: a fresh check from the old pair does move it back.
        first
            .send_to(&nominating_check(&[3u8; 12], 500), leg_a.local_addr)
            .await
            .expect("nominate");
        let _ = recv(&first).await;
        assert!(heard(&first, &leg_a, &callee, &rtp(0xABCD_0001, 6)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(first_addr));
    }

    /// A distinct nominating-check transaction id for each `index`.
    fn transaction(index: u16) -> [u8; 12] {
        let mut transaction = [0x80u8; 12];
        transaction[..2].copy_from_slice(&index.to_be_bytes());
        transaction
    }

    /// Send `count` fresh nominating checks of priority 500 from `from`, the pair leg `a`'s path
    /// already is, starting at transaction `first`: the peer's routine re-nominations.
    async fn renominate(from: &UdpSocket, leg_a: &Endpoint, first: u16, count: u16) {
        for index in first..first + count {
            from.send_to(
                &nominating_check(&transaction(index), 500),
                leg_a.local_addr,
            )
            .await
            .expect("renominate");
            let _ = recv(from).await;
        }
    }

    /// Whether `to` receives `packet`, sent by the callee to leg `b`, within the negative window.
    async fn reaches(callee: &UdpSocket, leg_b: &Endpoint, to: &UdpSocket, packet: &[u8]) -> bool {
        callee
            .send_to(packet, leg_b.local_addr)
            .await
            .expect("send");
        let mut scratch = [0u8; MAX_DATAGRAM];
        timeout(NEGATIVE, to.recv_from(&mut scratch))
            .await
            .is_ok_and(|received| received.is_ok_and(|(length, _)| scratch[..length] == *packet))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_captured_check_replayed_after_hundreds_of_later_checks_moves_nothing() {
        // A passive attacker captures one nominating check and waits for the peer's later checks to
        // push it out of a small replay memory, then replays it from its own address with media in
        // the stream's SSRC. The session remembers far longer than that, so it is still a replay.
        let datapath = UdpLoopbackDatapath::new();
        let (first, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (stranger, _) = phone_at(Ipv4Addr::new(127, 0, 0, 66)).await;
        let (moved, moved_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (leg_a, leg_b, callee) = lite_call_selected_from(&datapath, &first).await;
        let captured = nominating_check(&[0x70; 12], 900);
        first
            .send_to(&captured, leg_a.local_addr)
            .await
            .expect("check");
        let _ = recv(&first).await;
        renominate(&first, &leg_a, 0, 256).await;

        stranger
            .send_to(&captured, leg_a.local_addr)
            .await
            .expect("replay");
        let _ = recv(&stranger).await;
        assert!(!heard(&stranger, &leg_a, &callee, &rtp(0xABCD_0001, 2)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(first_addr));
        // The callee's media still reaches the peer (read first: each packet goes to one place).
        assert!(reaches(&callee, &leg_b, &first, &rtp(0x0000_0B0B, 1)).await);
        assert!(!reaches(&callee, &leg_b, &stranger, &rtp(0x0000_0B0B, 2)).await);

        // Control: a fresh check from another source still moves the path, on the peer's stream.
        moved
            .send_to(&nominating_check(&[0x71; 12], 900), leg_a.local_addr)
            .await
            .expect("nominate");
        let _ = recv(&moved).await;
        assert!(heard(&moved, &leg_a, &callee, &rtp(0xABCD_0001, 3)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(moved_addr));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_check_captured_on_one_endpoint_replayed_to_another_of_its_session_moves_nothing() {
        // Every endpoint of a call carries the same credentials, so a check captured on one verifies
        // on all of them: the session's replay memory is one, shared by all.
        let datapath = UdpLoopbackDatapath::new();
        let (first, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (other, other_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 4)).await;
        let (stranger, _) = phone_at(Ipv4Addr::new(127, 0, 0, 66)).await;
        let (moved, moved_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (leg_a, _leg_b, _callee) = lite_call_selected_from(&datapath, &first).await;
        let (leg_c, leg_d, callee_c) = another_lite_call(&datapath, &other).await;
        let captured = nominating_check(&[0x70; 12], 900);
        first
            .send_to(&captured, leg_a.local_addr)
            .await
            .expect("check");
        let _ = recv(&first).await;

        stranger
            .send_to(&captured, leg_c.local_addr)
            .await
            .expect("replay");
        let _ = recv(&stranger).await;
        assert!(!heard(&stranger, &leg_c, &callee_c, &rtp(0xABCD_0001, 2)).await);
        assert_eq!(datapath.ice_validated_source(leg_c.id), Some(other_addr));
        // The callee's media still reaches the peer (read first: each packet goes to one place).
        assert!(reaches(&callee_c, &leg_d, &other, &rtp(0x0000_0B0B, 1)).await);
        assert!(!reaches(&callee_c, &leg_d, &stranger, &rtp(0x0000_0B0B, 2)).await);

        // Control: a fresh check on that endpoint still moves it, on the peer's stream.
        moved
            .send_to(&nominating_check(&[0x71; 12], 900), leg_c.local_addr)
            .await
            .expect("nominate");
        let _ = recv(&moved).await;
        assert!(heard(&moved, &leg_c, &callee_c, &rtp(0xABCD_0001, 3)).await);
        assert_eq!(datapath.ice_validated_source(leg_c.id), Some(moved_addr));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unclassified_leg_refuses_every_later_nomination_once_its_session_forgot_a_check() {
        // Past the replay memory a captured check would look fresh, and a leg with no proof of its
        // peer cannot tell it from the peer: it fails closed until an ICE restart.
        let datapath = UdpLoopbackDatapath::new();
        let (first, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (second, second_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (leg_a, _leg_b, callee) =
            lite_call_selected_with(&datapath, &first, IceMoveAuthority::IceRule).await;
        // Positive control: before the memory is full, a fresh check of higher priority moves it.
        second
            .send_to(&nominating_check(&[0x70; 12], 900), leg_a.local_addr)
            .await
            .expect("nominate second");
        let _ = recv(&second).await;
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(second_addr));
        datapath.advance_clock(ICE_MOVE_HOLD_DOWN_TICKS);

        // With the helper's check and the move's, all but one of what the memory holds.
        let remaining = u16::try_from(crate::ICE_REMEMBERED_NOMINATIONS - 3).expect("fits");
        renominate(&second, &leg_a, 0, remaining).await;
        assert_eq!(datapath.ice_move_counters(leg_a.id).refusals, 0);
        assert_eq!(datapath.ice_move_totals().sessions_fail_closed, 0);
        first
            .send_to(&nominating_check(&[0x71; 12], 900), leg_a.local_addr)
            .await
            .expect("nominate first while the memory is full");
        let _ = recv(&first).await;
        assert_eq!(
            datapath.ice_validated_source(leg_a.id),
            Some(first_addr),
            "the last check the memory holds still moves it"
        );
        datapath.advance_clock(ICE_MOVE_HOLD_DOWN_TICKS);

        // One more, and the memory forgets its oldest: that one and every later one are refused.
        second
            .send_to(&nominating_check(&[0x72; 12], 900), leg_a.local_addr)
            .await
            .expect("nominate second after the memory forgot");
        let _ = recv(&second).await;
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(first_addr));
        assert!(!heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 2)).await);
        assert_eq!(datapath.ice_move_counters(leg_a.id).refusals, 1);
        assert_eq!(
            datapath.ice_move_totals().sessions_fail_closed,
            1,
            "counted once, as the session crossed"
        );

        // An ICE restart is a new session with an empty memory: it follows nominations again.
        let restarted = |transaction: u8, priority: u32| {
            stun::client::binding_request_ice(
                &[transaction; 12],
                "ENG2:remote",
                b"engpass",
                priority,
                stun::client::IceRole::Controlling(1),
                true,
            )
        };
        datapath.set_ice(
            leg_a.id,
            Some(IceConfig {
                local_ufrag: "ENG2".into(),
                local_pwd: "engpass".into(),
            }),
        );
        first
            .send_to(&restarted(0x73, 500), leg_a.local_addr)
            .await
            .expect("nominate after restart");
        let _ = recv(&first).await;
        second
            .send_to(&restarted(0x74, 900), leg_a.local_addr)
            .await
            .expect("later nomination after restart");
        let _ = recv(&second).await;
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(second_addr));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_plain_leg_still_moves_on_its_stream_once_its_session_forgot_a_check() {
        // The peer's stream is the proof a plain leg gives, forgotten checks or not.
        let datapath = UdpLoopbackDatapath::new();
        let (first, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (second, second_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (leg_a, _leg_b, callee) = lite_call_selected_from(&datapath, &first).await;
        let count = u16::try_from(crate::ICE_REMEMBERED_NOMINATIONS).expect("fits");
        renominate(&first, &leg_a, 0, count).await;
        second
            .send_to(&nominating_check(&[0x70; 12], 100), leg_a.local_addr)
            .await
            .expect("nominate second");
        let _ = recv(&second).await;
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(first_addr));
        // Another stream from there proves nothing.
        assert!(!heard(&second, &leg_a, &callee, &rtp(0x0BAD_0BAD, 1)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(first_addr));
        assert!(heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 2)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(second_addr));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_silent_plain_leg_refuses_a_replay_after_eviction_whatever_rtp_follows() {
        // A plain leg whose path has carried no stream has nothing a move could continue. A check
        // the session has forgotten, replayed from a stranger, then any RTP from the stranger: the
        // path stays, and the refusal is counted.
        let datapath = UdpLoopbackDatapath::new();
        let (first, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (stranger, _) = phone_at(Ipv4Addr::new(127, 0, 0, 66)).await;
        let (moved, moved_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (leg_a, _leg_b, callee) =
            lite_call_silent(&datapath, &first, IceMoveAuthority::Media).await;
        let captured = nominating_check(&[0x70; 12], 900);
        first
            .send_to(&captured, leg_a.local_addr)
            .await
            .expect("check");
        let _ = recv(&first).await;
        // The helper's check and the captured one are the oldest: these push both out.
        let count = u16::try_from(crate::ICE_REMEMBERED_NOMINATIONS).expect("fits");
        renominate(&first, &leg_a, 0, count).await;

        stranger
            .send_to(&captured, leg_a.local_addr)
            .await
            .expect("replay");
        let _ = recv(&stranger).await;
        for sequence in 1..4 {
            assert!(!heard(&stranger, &leg_a, &callee, &rtp(0x5A5A_5A5A, sequence)).await);
        }
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(first_addr));
        assert!(datapath.take_ice_moves().is_empty());
        assert_eq!(datapath.ice_move_counters(leg_a.id).refusals, 1);

        // Control: once the path carries the peer's stream, a fresh nomination moves it on that
        // stream continuing from the new source.
        assert!(heard(&first, &leg_a, &callee, &rtp(0xABCD_0001, 1)).await);
        moved
            .send_to(&nominating_check(&[0x71; 12], 900), leg_a.local_addr)
            .await
            .expect("nominate");
        let _ = recv(&moved).await;
        assert!(heard(&moved, &leg_a, &callee, &rtp(0xABCD_0001, 2)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(moved_addr));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_move_needs_the_streams_sequence_to_continue_from_where_the_path_left_it() {
        // The path carried the stream up to sequence 50: a packet from the proposed source that is
        // behind it, or a minute ahead of it, is no continuation.
        let datapath = UdpLoopbackDatapath::new();
        let (first, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (moved, moved_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (leg_a, _leg_b, callee) = lite_call_selected_from(&datapath, &first).await;
        for sequence in 2..=50 {
            assert!(heard(&first, &leg_a, &callee, &rtp(0xABCD_0001, sequence)).await);
        }
        moved
            .send_to(&nominating_check(&[0x70; 12], 900), leg_a.local_addr)
            .await
            .expect("nominate");
        let _ = recv(&moved).await;
        assert!(!heard(&moved, &leg_a, &callee, &rtp(0xABCD_0001, 10)).await);
        let beyond = 51 + crate::ICE_MOVE_SEQUENCE_WINDOW;
        assert!(!heard(&moved, &leg_a, &callee, &rtp(0xABCD_0001, beyond)).await);
        assert_ne!(datapath.ice_validated_source(leg_a.id), Some(moved_addr));
        assert!(heard(&moved, &leg_a, &callee, &rtp(0xABCD_0001, 51)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(moved_addr));
    }

    /// A second endpoint of leg `a`'s session (credentials `ENG`/`engpass`, as an RTCP endpoint or
    /// the other leg carries them), forwarding to its own callee, not nominated yet.
    async fn second_endpoint_of_the_session(
        datapath: &UdpLoopbackDatapath,
        authority: IceMoveAuthority,
    ) -> (Endpoint, UdpSocket) {
        let leg_c = datapath.alloc_endpoint().await.expect("alloc c");
        let leg_d = datapath.alloc_endpoint().await.expect("alloc d");
        datapath.set_ice(
            leg_c.id,
            Some(IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            }),
        );
        datapath.set_ice_move_authority(leg_c.id, authority);
        let (callee_c, callee_c_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 10)).await;
        datapath
            .install_flow(
                leg_c.id,
                FlowAction::Forward(ForwardRule::symmetric(leg_d.id, Some(callee_c_addr))),
            )
            .expect("flow c");
        datapath
            .install_flow(
                leg_d.id,
                FlowAction::Forward(ForwardRule::symmetric(leg_c.id, None)),
            )
            .expect("flow d");
        let _ = leg_d;
        (leg_c, callee_c)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_check_replayed_to_an_endpoint_of_the_session_not_yet_nominated_selects_nothing() {
        // The first nomination of an endpoint selects its path, so a replay of a check seen on
        // another endpoint of the session would hand a stranger the path outright, and its priority
        // would then refuse the genuine peer's lower one on the ICE rule.
        let datapath = UdpLoopbackDatapath::new();
        let (first, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (peer_c, peer_c_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 4)).await;
        let (stranger, _) = phone_at(Ipv4Addr::new(127, 0, 0, 66)).await;
        let (leg_a, _leg_b, _callee) =
            lite_call_selected_with(&datapath, &first, IceMoveAuthority::IceRule).await;
        let captured = nominating_check(&[0x70; 12], 501);
        first
            .send_to(&captured, leg_a.local_addr)
            .await
            .expect("check");
        let _ = recv(&first).await;
        let (leg_c, callee_c) =
            second_endpoint_of_the_session(&datapath, IceMoveAuthority::IceRule).await;

        stranger
            .send_to(&captured, leg_c.local_addr)
            .await
            .expect("replay");
        let _ = recv(&stranger).await;
        assert_eq!(datapath.ice_validated_source(leg_c.id), None);
        assert!(!heard(&stranger, &leg_c, &callee_c, &rtp(0x5A5A_5A5A, 1)).await);

        // The genuine peer's fresh check selects it, at the lower priority.
        peer_c
            .send_to(&nominating_check(&[0x71; 12], 500), leg_c.local_addr)
            .await
            .expect("nominate");
        let _ = recv(&peer_c).await;
        assert_eq!(datapath.ice_validated_source(leg_c.id), Some(peer_c_addr));
        assert!(heard(&peer_c, &leg_c, &callee_c, &rtp(0x0C0C_0C0C, 1)).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_plain_leg_whose_first_pair_never_carried_media_still_follows_its_peer() {
        // The first selection carried nothing (a pair that never worked, or a receive-only peer):
        // the silent path has no stream a move could continue, so the peer is followed on the ICE
        // rule, and is never locked out of its own leg.
        let datapath = UdpLoopbackDatapath::new();
        let (wrong, wrong_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (right, right_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (leg_a, leg_b, callee) =
            lite_call_silent(&datapath, &wrong, IceMoveAuthority::Media).await;
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(wrong_addr));
        right
            .send_to(&nominating_check(&[0x70; 12], 500), leg_a.local_addr)
            .await
            .expect("nominate right");
        let _ = recv(&right).await;
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(right_addr));
        assert!(reaches(&callee, &leg_b, &right, &rtp(0x0B0B_0B0B, 1)).await);
        assert!(heard(&right, &leg_a, &callee, &rtp(0xABCD_0001, 1)).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn credentials_cleared_and_installed_again_keep_the_sessions_memory() {
        // The engine clears an endpoint's credentials between gathering and the answer, or between
        // early checks and the answer, and installs the same ones again: the checks seen before are
        // still replays after.
        let datapath = UdpLoopbackDatapath::new();
        let (first, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (stranger, _) = phone_at(Ipv4Addr::new(127, 0, 0, 66)).await;
        let (leg_a, _leg_b, callee) =
            lite_call_selected_with(&datapath, &first, IceMoveAuthority::IceRule).await;
        let config = IceConfig {
            local_ufrag: "ENG".into(),
            local_pwd: "engpass".into(),
        };
        let captured = nominating_check(&[0x70; 12], 900);
        first
            .send_to(&captured, leg_a.local_addr)
            .await
            .expect("check");
        let _ = recv(&first).await;
        datapath.set_ice(leg_a.id, None);
        datapath.set_ice(leg_a.id, Some(config));

        stranger
            .send_to(&captured, leg_a.local_addr)
            .await
            .expect("replay");
        let _ = recv(&stranger).await;
        assert_ne!(
            datapath.ice_validated_source(leg_a.id),
            Some(stranger.local_addr().expect("addr"))
        );
        assert!(!heard(&stranger, &leg_a, &callee, &rtp(0x5A5A_5A5A, 1)).await);
        // Control: a fresh check selects.
        first
            .send_to(&nominating_check(&[0x71; 12], 500), leg_a.local_addr)
            .await
            .expect("nominate");
        let _ = recv(&first).await;
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(first_addr));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_fail_closed_session_takes_a_first_nomination_only_from_the_engine_until_an_ice_restart(
    ) {
        // Restored from another node, or with more early checks than the engine could carry: the
        // backend's memory never saw those checks, so a replay of one would look fresh. No check on
        // the wire selects an endpoint of such a session, even as its first nomination (an RTCP
        // endpoint, a restored one re-armed later); one the engine authenticated does, later
        // nominations on the ICE rule are refused, and an ICE restart's new session follows again.
        let datapath = UdpLoopbackDatapath::new();
        let (first, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (second, second_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (stranger, _) = phone_at(Ipv4Addr::new(127, 0, 0, 66)).await;
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let config = |ufrag: &str| IceConfig {
            local_ufrag: ufrag.into(),
            local_pwd: "engpass".into(),
        };
        datapath.mark_ice_checks_unseen(leg.id, &config("ENG"));
        assert_eq!(datapath.ice_move_totals().sessions_fail_closed, 1);
        datapath.set_ice(leg.id, Some(config("ENG")));
        datapath.set_ice_move_authority(leg.id, IceMoveAuthority::IceRule);
        // A check on the wire, perhaps a replay of one the memory never saw, selects nothing.
        stranger
            .send_to(&nominating_check(&[0x70; 12], 500), leg.local_addr)
            .await
            .expect("replay");
        let _ = recv(&stranger).await;
        assert_eq!(datapath.ice_validated_source(leg.id), None);
        // The nomination the engine authenticated itself selects.
        datapath.adopt_nominated_source(leg.id, first_addr, 500);
        assert_eq!(datapath.ice_validated_source(leg.id), Some(first_addr));
        second
            .send_to(&nominating_check(&[0x71; 12], 900), leg.local_addr)
            .await
            .expect("later nomination");
        let _ = recv(&second).await;
        assert_eq!(datapath.ice_validated_source(leg.id), Some(first_addr));
        assert_eq!(datapath.ice_move_counters(leg.id).refusals, 1);
        assert_eq!(datapath.ice_move_totals().sessions_fail_closed, 1);

        datapath.set_ice(leg.id, Some(config("ENG2")));
        let restarted = |transaction: u8, priority: u32| {
            stun::client::binding_request_ice(
                &[transaction; 12],
                "ENG2:remote",
                b"engpass",
                priority,
                stun::client::IceRole::Controlling(1),
                true,
            )
        };
        first
            .send_to(&restarted(0x72, 500), leg.local_addr)
            .await
            .expect("nominate after restart");
        let _ = recv(&first).await;
        second
            .send_to(&restarted(0x73, 900), leg.local_addr)
            .await
            .expect("later nomination after restart");
        let _ = recv(&second).await;
        assert_eq!(datapath.ice_validated_source(leg.id), Some(second_addr));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn checks_answered_before_the_credentials_were_installed_are_replays_after() {
        // The engine answered nominating checks before the answer and hands their transactions over:
        // a replay of one is refused as if seen here, and the session stays open (a fresh check
        // selects), where marking it fail-closed would refuse the genuine peer too.
        let datapath = UdpLoopbackDatapath::new();
        let (first, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (stranger, _) = phone_at(Ipv4Addr::new(127, 0, 0, 66)).await;
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let config = IceConfig {
            local_ufrag: "ENG".into(),
            local_pwd: "engpass".into(),
        };
        datapath.seed_ice_checks(leg.id, &config, &[[0x70; 12], [0x71; 12]]);
        datapath.set_ice(leg.id, Some(config));
        datapath.set_ice_move_authority(leg.id, IceMoveAuthority::IceRule);
        stranger
            .send_to(&nominating_check(&[0x71; 12], 500), leg.local_addr)
            .await
            .expect("replay");
        let _ = recv(&stranger).await;
        assert_eq!(datapath.ice_validated_source(leg.id), None);
        first
            .send_to(&nominating_check(&[0x72; 12], 500), leg.local_addr)
            .await
            .expect("fresh");
        let _ = recv(&first).await;
        assert_eq!(datapath.ice_validated_source(leg.id), Some(first_addr));
        assert_eq!(datapath.ice_move_totals().sessions_fail_closed, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_move_committed_to_a_lower_priority_pair_becomes_the_selected_priority() {
        // A plain leg follows its peer to a pair of lower priority (Chrome ranks by network cost).
        // From then on that pair's priority is the selected one: should the leg fall back to the
        // ICE rule, a nomination that supersedes the pair it now uses is followed.
        let datapath = UdpLoopbackDatapath::new();
        let (first, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (second, second_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (third, third_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 4)).await;
        let (leg_a, _leg_b, callee) = lite_call_selected_from(&datapath, &first).await;
        second
            .send_to(&nominating_check(&[0x70; 12], 100), leg_a.local_addr)
            .await
            .expect("nominate second");
        let _ = recv(&second).await;
        assert!(heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 2)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(second_addr));
        datapath.set_ice_move_authority(leg_a.id, IceMoveAuthority::IceRule);
        datapath.advance_clock(ICE_MOVE_HOLD_DOWN_TICKS);
        // Below the current pair's priority: refused (the control).
        third
            .send_to(&nominating_check(&[0x72; 12], 50), leg_a.local_addr)
            .await
            .expect("nominate third low");
        let _ = recv(&third).await;
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(second_addr));
        assert_eq!(datapath.ice_move_counters(leg_a.id).refusals, 1);
        // Above it, though below the first pair's 500: followed.
        third
            .send_to(&nominating_check(&[0x73; 12], 300), leg_a.local_addr)
            .await
            .expect("nominate third");
        let _ = recv(&third).await;
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(third_addr));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_replay_never_displaces_a_keyed_legs_standing_proposal() {
        // The keyed leg's peer proposed a move to `second`; a check captured on another endpoint of
        // the session, replayed from a stranger, must not take the proposal's place.
        let datapath = UdpLoopbackDatapath::new();
        let (first, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (second, second_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (other, _) = phone_at(Ipv4Addr::new(127, 0, 0, 4)).await;
        let (stranger, _) = phone_at(Ipv4Addr::new(127, 0, 0, 66)).await;
        let (leg_a, _leg_b, callee) = authenticated_call_proposed(&datapath, &first, &second).await;
        let (leg_c, _leg_d, _callee_c) = another_lite_call(&datapath, &other).await;
        let captured = nominating_check(&[0x70; 12], 900);
        other
            .send_to(&captured, leg_c.local_addr)
            .await
            .expect("check");
        let _ = recv(&other).await;

        stranger
            .send_to(&captured, leg_a.local_addr)
            .await
            .expect("replay");
        let _ = recv(&stranger).await;
        assert!(!heard(&stranger, &leg_a, &callee, &rtp(0xABCD_0001, 2)).await);
        assert!(
            datapath.take_ice_move_probes().is_empty(),
            "the stranger's media is not probed"
        );
        // The standing proposal still probes the peer's media, and its verified probe commits.
        assert!(!heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 3)).await);
        let probes = datapath.take_ice_move_probes();
        assert_eq!(probes.len(), 1, "{probes:?}");
        assert_eq!(probes[0].source, second_addr);
        assert!(datapath.settle_ice_move_probe(&probes[0], true));
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(second_addr));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_move_reverted_by_the_engine_keeps_its_hold_down() {
        // The engine reverts a committed move to the pair its full agent announced: the revert is
        // not a move of the peer's, and the hold-down of the move it undoes still stands.
        let datapath = UdpLoopbackDatapath::new();
        let (first, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (second, second_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (leg_a, _leg_b, callee) = lite_call_selected_from(&datapath, &first).await;
        second
            .send_to(&nominating_check(&[0x70; 12], 900), leg_a.local_addr)
            .await
            .expect("nominate second");
        let _ = recv(&second).await;
        assert!(heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 2)).await);
        assert_eq!(datapath.take_ice_moves(), vec![(leg_a.id, second_addr)]);
        let generation = datapath.ice_generation(leg_a.id);
        assert!(datapath.adopt_source_in_session(leg_a.id, first_addr, generation));
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(first_addr));

        second
            .send_to(&nominating_check(&[0x71; 12], 900), leg_a.local_addr)
            .await
            .expect("nominate second again");
        let _ = recv(&second).await;
        assert!(!heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 3)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(first_addr));
        // After it, the same proposal commits on the peer's next packet.
        datapath.advance_clock(ICE_MOVE_HOLD_DOWN_TICKS);
        assert!(heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 4)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(second_addr));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_nomination_signed_with_the_wrong_password_moves_nothing() {
        let datapath = UdpLoopbackDatapath::new();
        let (first, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (second, second_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (leg_a, _leg_b, callee) = lite_call_selected_from(&datapath, &first).await;

        let forged = stun::client::binding_request_ice(
            &[2u8; 12],
            "ENG:remote",
            b"guessed",
            900,
            stun::client::IceRole::Controlling(1),
            true,
        );
        second
            .send_to(&forged, leg_a.local_addr)
            .await
            .expect("forged");
        assert!(!heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 2)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(first_addr));

        // Control: the same check signed with the password moves it.
        second
            .send_to(&nominating_check(&[3u8; 12], 900), leg_a.local_addr)
            .await
            .expect("nominate");
        let _ = recv(&second).await;
        assert!(heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 3)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(second_addr));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_aggressive_nominator_stays_on_the_pair_it_sends_media_from() {
        // RFC 5245 aggressive nomination: USE-CANDIDATE on every check, of every pair, while media
        // stays on the highest-priority one. Nominations of the others propose; no media follows.
        let datapath = UdpLoopbackDatapath::new();
        let (best, best_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (worse, _) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (leg_a, _leg_b, callee) = lite_call_selected_from(&datapath, &best).await;

        for round in 0..4u8 {
            worse
                .send_to(&nominating_check(&[10 + round; 12], 100), leg_a.local_addr)
                .await
                .expect("nominate worse");
            let _ = recv(&worse).await;
            best.send_to(&nominating_check(&[20 + round; 12], 500), leg_a.local_addr)
                .await
                .expect("nominate best");
            let _ = recv(&best).await;
            assert!(
                heard(
                    &best,
                    &leg_a,
                    &callee,
                    &rtp(0xABCD_0001, u16::from(round) + 2)
                )
                .await
            );
            datapath.advance_clock(ICE_MOVE_HOLD_DOWN_TICKS);
        }
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(best_addr));
        assert!(datapath.take_ice_moves().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nominations_that_alternate_move_the_path_at_most_once_per_hold_down() {
        // A peer flapping between two pairs, sending from each as it nominates it.
        let datapath = UdpLoopbackDatapath::new();
        let (first, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (second, second_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (leg_a, _leg_b, callee) = lite_call_selected_from(&datapath, &first).await;

        let mut transaction = 2u8;
        let mut sequence = 2u16;
        for _ in 0..3 {
            for (peer, ..) in [(&second, second_addr), (&first, first_addr)] {
                peer.send_to(&nominating_check(&[transaction; 12], 300), leg_a.local_addr)
                    .await
                    .expect("nominate");
                let _ = recv(peer).await;
                let _ = heard(peer, &leg_a, &callee, &rtp(0xABCD_0001, sequence)).await;
                transaction += 1;
                sequence += 1;
            }
        }
        assert_eq!(
            datapath.take_ice_moves(),
            vec![(leg_a.id, second_addr)],
            "one move inside the hold-down, however often the peer flaps"
        );
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(second_addr));

        // After the hold-down the pending move back commits on the peer's next packet from it.
        datapath.advance_clock(ICE_MOVE_HOLD_DOWN_TICKS);
        assert!(heard(&first, &leg_a, &callee, &rtp(0xABCD_0001, sequence)).await);
        assert_eq!(datapath.take_ice_moves(), vec![(leg_a.id, first_addr)]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn media_of_another_stream_from_the_nominated_pair_moves_nothing() {
        // The move continues the stream the path carries (RFC 3550 §8): another SSRC from the
        // proposed source is not the peer moving.
        let datapath = UdpLoopbackDatapath::new();
        let (first, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (second, second_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (leg_a, _leg_b, callee) = lite_call_selected_from(&datapath, &first).await;

        second
            .send_to(&nominating_check(&[2u8; 12], 900), leg_a.local_addr)
            .await
            .expect("nominate");
        let _ = recv(&second).await;
        assert!(!heard(&second, &leg_a, &callee, &rtp(0x0BAD_0BAD, 1)).await);
        assert!(!heard(&second, &leg_a, &callee, &rtcp_sender_report(0xABCD_0001)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(first_addr));
        assert!(heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 2)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(second_addr));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_proposed_move_lapses_when_no_media_follows_it() {
        let datapath = UdpLoopbackDatapath::new();
        let (first, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (second, _) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let (leg_a, _leg_b, callee) = lite_call_selected_from(&datapath, &first).await;

        second
            .send_to(&nominating_check(&[2u8; 12], 900), leg_a.local_addr)
            .await
            .expect("nominate");
        let _ = recv(&second).await;
        datapath.advance_clock(ICE_MOVE_HOLD_DOWN_TICKS + 1);
        assert!(!heard(&second, &leg_a, &callee, &rtp(0xABCD_0001, 2)).await);
        assert_eq!(datapath.ice_validated_source(leg_a.id), Some(first_addr));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ice_restart_clears_the_nomination_so_a_lower_priority_pair_can_be_selected() {
        // RFC 8445 §9.1.1.1: new credentials are a new session; the old session's nomination priority
        // must not block it. Same credentials re-installed (no restart) keep the nomination.
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let config = |ufrag: &str| IceConfig {
            local_ufrag: ufrag.into(),
            local_pwd: "engpass".into(),
        };
        datapath.set_ice(leg.id, Some(config("ENG")));
        let (old, old_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (new, new_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        old.send_to(&nominating_check(&[1u8; 12], 500), leg.local_addr)
            .await
            .expect("nominate");
        let _ = recv(&old).await;

        datapath.set_ice(leg.id, Some(config("ENG")));
        new.send_to(&nominating_check(&[2u8; 12], 100), leg.local_addr)
            .await
            .expect("nominate");
        let _ = recv(&new).await;
        assert_eq!(
            datapath.ice_validated_source(leg.id),
            Some(old_addr),
            "re-installing the same credentials is not a restart"
        );

        datapath.set_ice(leg.id, Some(config("ENG2")));
        let restarted = stun::client::binding_request_ice(
            &[3u8; 12],
            "ENG2:remote",
            b"engpass",
            100,
            stun::client::IceRole::Controlling(1),
            true,
        );
        new.send_to(&restarted, leg.local_addr)
            .await
            .expect("nominate after restart");
        let _ = recv(&new).await;
        assert_eq!(
            datapath.ice_validated_source(leg.id),
            Some(new_addr),
            "the restarted session starts with no nomination"
        );
    }

    fn signed_nomination(transaction: u8, username: &str, priority: u32) -> Vec<u8> {
        stun::client::binding_request_ice(
            &[transaction; 12],
            username,
            b"engpass",
            priority,
            stun::client::IceRole::Controlling(1),
            true,
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_check_validated_under_old_credentials_is_not_committed_into_a_restarted_session() {
        // The receive thread validates a check, pauses, and the restart's new credentials land
        // before it commits. Validation and commit are split so the interleaving is exact; the
        // receive loop commits through the same `commit_nomination`.
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let config = |ufrag: &str| IceConfig {
            local_ufrag: ufrag.into(),
            local_pwd: "engpass".into(),
        };
        datapath.set_ice(leg.id, Some(config("ENG")));
        let (_old, old_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (new, new_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;

        // Generation first, credentials second: what the receive loop does.
        let generation = datapath.inner.session_generation(leg.id);
        let stale = config("ENG");
        let priority = match crate::respond_to_stun_check(
            &signed_nomination(1, "ENG:remote", 900),
            &stale,
            old_addr,
        ) {
            crate::StunCheckOutcome::Respond { nomination, .. } => {
                nomination.expect("a nominating check")
            }
            crate::StunCheckOutcome::Drop => {
                panic!("the check authenticates under the old session")
            }
        };
        // The restart lands between validation and commit.
        datapath.set_ice(leg.id, Some(config("ENG2")));
        assert!(
            !datapath
                .inner
                .commit_nomination(leg.id, old_addr, (priority, None), generation),
            "a check of the old session selects nothing in the new one"
        );
        assert_eq!(datapath.ice_validated_source(leg.id), None);

        // Nor did it set the priority later nominations are ordered by: a lower one still selects.
        new.send_to(&signed_nomination(2, "ENG2:remote", 100), leg.local_addr)
            .await
            .expect("nominate in the new session");
        let _ = recv(&new).await;
        assert_eq!(datapath.ice_validated_source(leg.id), Some(new_addr));

        // The same split, with no restart in between, commits (on a leg nothing selected yet).
        let fresh = datapath.alloc_endpoint().await.expect("alloc");
        datapath.set_ice(fresh.id, Some(config("ENG")));
        let current = datapath.inner.session_generation(fresh.id);
        assert!(
            datapath
                .inner
                .commit_nomination(fresh.id, new_addr, (200, None), current),
            "a check of the current session commits"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_check_of_a_session_that_came_back_to_the_same_credentials_is_not_committed() {
        // A, then B, then A again: the credentials compare equal, the session is not the same.
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let config = |ufrag: &str| IceConfig {
            local_ufrag: ufrag.into(),
            local_pwd: "engpass".into(),
        };
        datapath.set_ice(leg.id, Some(config("ENG")));
        let (_peer, peer_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let generation = datapath.inner.session_generation(leg.id);

        datapath.set_ice(leg.id, Some(config("ENG2")));
        datapath.set_ice(leg.id, Some(config("ENG")));
        assert!(
            !datapath
                .inner
                .commit_nomination(leg.id, peer_addr, (900, None), generation),
            "the first session's check does not commit into its namesake"
        );
        assert_eq!(datapath.ice_validated_source(leg.id), None);
        assert_ne!(datapath.inner.session_generation(leg.id), generation);
        // A full agent's selection made under the first session is refused the same way, and one
        // made under the current session is adopted.
        assert!(!datapath.adopt_source_in_session(leg.id, peer_addr, generation));
        assert_eq!(datapath.ice_validated_source(leg.id), None);
        let now = datapath.ice_generation(leg.id);
        assert!(datapath.adopt_source_in_session(leg.id, peer_addr, now));
        assert_eq!(datapath.ice_validated_source(leg.id), Some(peer_addr));

        // Re-installing the credentials already installed is not a new session.
        let current = datapath.inner.session_generation(leg.id);
        datapath.set_ice(leg.id, Some(config("ENG")));
        assert_eq!(datapath.inner.session_generation(leg.id), current);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_restart_waits_for_a_commit_in_progress_instead_of_landing_inside_it() {
        // The check passed the session comparison and is about to write its source. A restart that
        // arrives right then must wait for the write, never land between the comparison and it
        // (which would install the old session's source into the new one).
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let config = |ufrag: &str| IceConfig {
            local_ufrag: ufrag.into(),
            local_pwd: "engpass".into(),
        };
        datapath.set_ice(leg.id, Some(config("ENG")));
        let (_peer, peer_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let generation = datapath.inner.session_generation(leg.id);
        let restarted = std::sync::atomic::AtomicBool::new(false);

        std::thread::scope(|scope| {
            let restarter = std::thread::Builder::new();
            let handle = restarter
                .spawn_scoped(scope, || {
                    datapath.set_ice(leg.id, Some(config("ENG2")));
                    restarted.store(true, Ordering::SeqCst);
                })
                .expect("spawn");
            let committed = datapath.inner.commit_nomination_between(
                leg.id,
                peer_addr,
                (900, None),
                generation,
                || {
                    // Give the restart every chance to land inside the commit.
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    assert!(
                        !restarted.load(Ordering::SeqCst),
                        "the restart landed in the middle of a commit"
                    );
                },
            );
            assert!(
                committed,
                "the check was of the current session when it began"
            );
            handle.join().expect("restart thread");
        });
        assert!(restarted.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ice_validated_source_never_reports_a_plain_media_latch() {
        // A non-ICE endpoint latches on media (layer 3). That latch is not authenticated by any
        // connectivity check, so it must never be offered as an ICE-validated path.
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (phone_a, _) = phone().await;
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule {
                    out_endpoint: leg_b.id,
                    out_dst: None,
                    accepted_source: SourceFilter::Any,
                    latch: LatchPolicy::SignalledOnly,
                    rtcp_to_userspace: false,
                }),
            )
            .expect("flow a");

        phone_a
            .send_to(&rtp(0x0A0A_0A0A, 1), leg_a.local_addr)
            .await
            .expect("send a");
        // Let the datagram be processed (it latches; with no out_dst resolved it goes nowhere else).
        tokio::time::sleep(NEGATIVE).await;
        assert_eq!(
            datapath.ice_validated_source(leg_a.id),
            None,
            "a media latch on a non-ICE endpoint is not an ICE-validated source"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_agent_forwards_a_stun_response_the_responder_would_drop() {
        // The full-agent seam (RFC 7675 consent) delivers Binding *responses* — which the ice-lite
        // responder drops (they are not requests) — to the engine's checker via the events sink.
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let (events_tx, events_rx) = flume::bounded(16);
        datapath.set_ice_agent(
            leg.id,
            IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            },
            IceAgentMode::RespondAndForward,
            events_tx,
        );
        datapath.advance_clock(5);

        let (peer, peer_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let response = stun::binding_success_response(&[7u8; 12], peer_addr, Some(b"engpass"));
        peer.send_to(&response, leg.local_addr)
            .await
            .expect("send response");

        let event = timeout(SHORT, events_rx.recv_async())
            .await
            .expect("an event is delivered")
            .expect("the channel stays open");
        assert_eq!(event.endpoint, leg.id);
        assert_eq!(event.source, peer_addr);
        assert_eq!(
            event.arrival_tick,
            FIRST_TICK + 5,
            "stamped at the current logical tick"
        );
        assert_eq!(event.datagram.as_ref(), response.as_slice());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_agent_still_answers_inbound_checks_and_forwards_them() {
        // A full-agent endpoint keeps the ice-lite responder: an inbound check is still answered,
        // and the request is also forwarded to the checker (visibility for later milestones).
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let (events_tx, events_rx) = flume::bounded(16);
        datapath.set_ice_agent(
            leg.id,
            IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            },
            IceAgentMode::RespondAndForward,
            events_tx,
        );

        let (peer, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let check = nominating_check(&[9u8; 12], NOMINATED_PRIORITY);
        peer.send_to(&check, leg.local_addr)
            .await
            .expect("send check");

        let (response, _) = recv(&peer).await;
        assert_eq!(
            stun::parse(&response).expect("parse").message_type,
            stun::BINDING_SUCCESS,
            "the responder still answers inbound checks"
        );
        let event = timeout(SHORT, events_rx.recv_async())
            .await
            .expect("event")
            .expect("open");
        assert_eq!(event.datagram.as_ref(), check.as_slice());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_forward_only_endpoint_answers_nothing_and_adopts_nothing() {
        // A full RFC 8445 agent owns request handling. If the datapath also answered, it would adopt
        // the source behind the agent's back — the agent could then never keep media on the pair it
        // actually selected.
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let (events_tx, events_rx) = flume::bounded(16);
        datapath.set_ice_agent(
            leg.id,
            IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            },
            IceAgentMode::ForwardOnly,
            events_tx,
        );

        let (peer, peer_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        // A perfectly valid check — one the responder would have answered and latched.
        let check = nominating_check(&[9u8; 12], NOMINATED_PRIORITY);
        peer.send_to(&check, leg.local_addr)
            .await
            .expect("send check");

        // It reaches the agent...
        let event = timeout(SHORT, events_rx.recv_async())
            .await
            .expect("forwarded")
            .expect("open");
        assert_eq!(event.datagram.as_ref(), check.as_slice());
        // ...and the datapath itself stays silent and adopts nothing.
        let mut scratch = [0u8; MAX_DATAGRAM];
        assert!(
            timeout(NEGATIVE, peer.recv_from(&mut scratch))
                .await
                .is_err(),
            "the datapath must not answer on a forward-only endpoint"
        );
        assert_eq!(
            datapath.ice_validated_source(leg.id),
            None,
            "and must not adopt a source the agent has not selected"
        );

        // The agent's own decision is what opens the path.
        datapath.adopt_source(leg.id, peer_addr);
        assert_eq!(datapath.ice_validated_source(leg.id), Some(peer_addr));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn media_flows_only_after_the_agent_adopts_a_source() {
        // The behavioural consequence of forward-only: until ICE selects a pair, nothing is forwarded
        // — media follows ICE's decision, not the first sender to arrive.
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (phone_b, addr_b) = phone().await;
        let (events_tx, _events_rx) = flume::bounded(16);
        datapath.set_ice_agent(
            leg_a.id,
            IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            },
            IceAgentMode::ForwardOnly,
            events_tx,
        );
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule {
                    out_endpoint: leg_b.id,
                    out_dst: Some(addr_b),
                    accepted_source: SourceFilter::Any,
                    latch: LatchPolicy::Off,
                    rtcp_to_userspace: false,
                }),
            )
            .expect("flow a");

        phone_a
            .send_to(&rtp(0x0A0A_0A0A, 1), leg_a.local_addr)
            .await
            .expect("send a");
        let mut scratch = [0u8; MAX_DATAGRAM];
        assert!(
            timeout(NEGATIVE, phone_b.recv_from(&mut scratch))
                .await
                .is_err(),
            "no media before ICE selects a pair"
        );

        datapath.adopt_source(leg_a.id, addr_a);
        phone_a
            .send_to(&rtp(0x0A0A_0A0A, 2), leg_a.local_addr)
            .await
            .expect("send a again");
        let (data, _) = recv(&phone_b).await;
        assert_eq!(
            data,
            rtp(0x0A0A_0A0A, 2),
            "media flows on the selected pair"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn clearing_ice_removes_the_full_agent_forwarding_sink() {
        // `set_ice(_, None)` tears down both the responder creds and the full-agent sink.
        let datapath = UdpLoopbackDatapath::new();
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        let (events_tx, events_rx) = flume::bounded(16);
        // Keep a sender alive so the channel stays *connected* after the map drops its clone — else
        // `recv_async` would resolve to `Disconnected` and mask "nothing was forwarded".
        let _keepalive = events_tx.clone();
        datapath.set_ice_agent(
            leg.id,
            IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            },
            IceAgentMode::RespondAndForward,
            events_tx,
        );
        datapath.set_ice(leg.id, None);

        let (peer, peer_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let response = stun::binding_success_response(&[7u8; 12], peer_addr, Some(b"engpass"));
        peer.send_to(&response, leg.local_addr)
            .await
            .expect("send response");
        assert!(
            timeout(NEGATIVE, events_rx.recv_async()).await.is_err(),
            "a cleared full-agent sink forwards nothing"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn observes_relayed_rtcp_only() {
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (peer, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (callee, callee_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 4)).await;
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule::symmetric(leg_b.id, Some(callee_addr))),
            )
            .expect("flow");
        let observations = datapath.observe_rtcp();

        // An RTP packet relays but is not observed (the tap is RTCP-only).
        peer.send_to(&rtp(0x1234_5678, 1), leg_a.local_addr)
            .await
            .expect("rtp");
        assert_eq!(recv(&callee).await.0, rtp(0x1234_5678, 1));

        // An RTCP SR (second byte 200 → PT 72, in 64..=95) relays and is observed.
        let report = vec![0x80u8, 200, 0x00, 0x06, 0x11, 0x22, 0x33, 0x44];
        peer.send_to(&report, leg_a.local_addr).await.expect("rtcp");
        assert_eq!(recv(&callee).await.0, report);

        // The telemetry tap publishes *after* the forward's `send_to` resolves (see
        // `FlowAction::Forward`), so the callee can hold the datagram before the observation is
        // queued. A non-blocking `try_recv` here races that window and fails under load; wait for
        // the observation instead. The negative assertion below stays non-blocking: the RTP was
        // relayed first, so had the tap observed it, it would already sit ahead of this one.
        let observed = timeout(SHORT, observations.recv_async())
            .await
            .expect("the RTCP was observed")
            .expect("the observation channel stays open");
        assert_eq!(observed.endpoint, leg_a.id);
        assert_eq!(observed.destination, callee_addr);
        assert_eq!(&observed.payload[..], &report[..]);
        assert!(observations.try_recv().is_err(), "the RTP was not observed");
    }

    #[tokio::test]
    async fn a_redirect_consumers_refusal_is_counted_on_the_endpoint() {
        let datapath = UdpLoopbackDatapath::new();
        let endpoint = datapath.alloc_endpoint().await.expect("alloc");
        datapath.note_dropped(endpoint.id);
        datapath.note_dropped(endpoint.id);
        assert_eq!(
            datapath.stats(endpoint.id).expect("stats").packets_dropped,
            2
        );
        // An endpoint already released counts nothing and does not panic.
        datapath.remove_endpoint(endpoint.id).await;
        datapath.note_dropped(endpoint.id);
        assert!(datapath.stats(endpoint.id).is_none());
    }

    // --- The receive loop's cached route (`udp/route.rs`) ---------------------------------------
    //
    // Each receive task resolves what its endpoint's flow needs once and reuses it until a control
    // write moves either endpoint. These tests change that state *after* media has flowed, so the
    // route is already cached, and require the very next packet to see the change.

    /// What `at` receives within [`NEGATIVE`], or `None` when nothing arrives.
    async fn delivered(at: &UdpSocket) -> Option<(Vec<u8>, SocketAddr)> {
        let mut buffer = [0u8; MAX_DATAGRAM];
        match timeout(NEGATIVE, at.recv_from(&mut buffer)).await {
            Ok(Ok((len, from))) => Some((buffer[..len].to_vec(), from)),
            _ => None,
        }
    }

    /// A rule with no gate and no latch, so only the flow, the ICE gate and the out leg decide.
    fn open_rule(out_endpoint: EndpointId, out_dst: SocketAddr) -> ForwardRule {
        ForwardRule {
            out_endpoint,
            out_dst: Some(out_dst),
            accepted_source: SourceFilter::Any,
            latch: LatchPolicy::Off,
            rtcp_to_userspace: false,
        }
    }

    /// `endpoint`'s stats once `settled` holds for them (a relay thread counts after it acts).
    async fn settled_stats(
        datapath: &UdpLoopbackDatapath,
        endpoint: EndpointId,
        settled: impl Fn(&EndpointStats) -> bool,
    ) -> EndpointStats {
        timeout(SHORT, async {
            loop {
                if let Some(stats) = datapath.stats(endpoint).filter(|stats| settled(stats)) {
                    return stats;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("the counters settled")
    }

    /// Wait until `endpoint` has counted `count` drops: a dropped packet leaves nothing to receive.
    async fn dropped_reaches(datapath: &UdpLoopbackDatapath, endpoint: EndpointId, count: u64) {
        timeout(SHORT, async {
            while datapath
                .stats(endpoint)
                .map_or(0, |stats| stats.packets_dropped)
                < count
            {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("the drop was counted");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_flow_replaced_after_media_flowed_applies_to_the_next_packet() {
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let other = datapath.alloc_endpoint().await.expect("alloc other");
        let (caller, _) = phone().await;
        let (callee, callee_addr) = phone().await;
        let (third, third_addr) = phone().await;
        datapath
            .install_flow(near.id, FlowAction::Forward(open_rule(far.id, callee_addr)))
            .expect("flow");
        caller
            .send_to(&rtp(1, 1), near.local_addr)
            .await
            .expect("send");
        assert_eq!(recv(&callee).await.0, rtp(1, 1));

        datapath
            .install_flow(near.id, FlowAction::Drop)
            .expect("drop");
        caller
            .send_to(&rtp(1, 2), near.local_addr)
            .await
            .expect("send");
        dropped_reaches(&datapath, near.id, 1).await;
        assert!(
            delivered(&callee).await.is_none(),
            "a Drop flow forwards nothing"
        );

        datapath
            .install_flow(
                near.id,
                FlowAction::Forward(open_rule(other.id, third_addr)),
            )
            .expect("re-point");
        caller
            .send_to(&rtp(1, 3), near.local_addr)
            .await
            .expect("send");
        let (data, from) = recv(&third).await;
        assert_eq!(data, rtp(1, 3));
        assert_eq!(from, other.local_addr, "leaves through the new out leg");
        assert!(delivered(&callee).await.is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ice_armed_after_media_flowed_gates_the_next_packet() {
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (caller, _) = phone().await;
        let (callee, callee_addr) = phone().await;
        datapath
            .install_flow(near.id, FlowAction::Forward(open_rule(far.id, callee_addr)))
            .expect("flow");
        caller
            .send_to(&rtp(1, 1), near.local_addr)
            .await
            .expect("send");
        assert_eq!(recv(&callee).await.0, rtp(1, 1));

        // Credentials arrive (an ICE re-offer): from now on only a check-validated source passes,
        // and the caller has validated nothing (docs/security-and-nat.md §4 layer 4).
        datapath.set_ice(
            near.id,
            Some(IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            }),
        );
        caller
            .send_to(&rtp(1, 2), near.local_addr)
            .await
            .expect("send");
        dropped_reaches(&datapath, near.id, 1).await;
        assert!(
            delivered(&callee).await.is_none(),
            "no validated source yet"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_peer_relatching_after_media_flowed_moves_the_reply_destination() {
        let datapath = UdpLoopbackDatapath::new();
        let leg_a = datapath.alloc_endpoint().await.expect("alloc a");
        let leg_b = datapath.alloc_endpoint().await.expect("alloc b");
        let (phone_a, _) = phone().await;
        let (phone_b, addr_b) = phone().await;
        datapath
            .install_flow(
                leg_a.id,
                FlowAction::Forward(ForwardRule::symmetric(leg_b.id, Some(addr_b))),
            )
            .expect("flow a");
        datapath
            .install_flow(
                leg_b.id,
                FlowAction::Forward(ForwardRule::symmetric(leg_a.id, None)),
            )
            .expect("flow b");
        phone_a
            .send_to(&rtp(0xA, 1), leg_a.local_addr)
            .await
            .expect("a");
        assert_eq!(recv(&phone_b).await.0, rtp(0xA, 1));
        phone_b
            .send_to(&rtp(0xB, 1), leg_b.local_addr)
            .await
            .expect("b");
        assert_eq!(recv(&phone_a).await.0, rtp(0xB, 1));

        // A's NAT rebinds: same SSRC from a new port, so leg A re-latches (RFC 3550 §8). leg B's
        // receive task resolved its destination from A's old latch and must follow the move.
        let (rebound, _) = phone().await;
        rebound
            .send_to(&rtp(0xA, 2), leg_a.local_addr)
            .await
            .expect("a");
        assert_eq!(recv(&phone_b).await.0, rtp(0xA, 2));
        phone_b
            .send_to(&rtp(0xB, 2), leg_b.local_addr)
            .await
            .expect("b");
        assert_eq!(
            recv(&rebound).await.0,
            rtp(0xB, 2),
            "the reply follows the re-latch"
        );
        assert!(
            delivered(&phone_a).await.is_none(),
            "nothing to the old binding"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_turn_relay_set_on_the_peer_after_media_flowed_wraps_the_next_packet() {
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (caller, _) = phone().await;
        let (peer, peer_addr) = phone().await;
        datapath
            .install_flow(near.id, FlowAction::Forward(open_rule(far.id, peer_addr)))
            .expect("flow");
        caller
            .send_to(&rtp(1, 1), near.local_addr)
            .await
            .expect("send");
        assert_eq!(
            recv(&peer).await.0,
            rtp(1, 1),
            "direct before the allocation"
        );

        // ICE selects a relayed candidate on the far leg (RFC 8656 §12).
        let (server, relay, channel) = turn_relay_for(peer_addr).await;
        datapath.set_turn_relay(far.id, Some(relay));
        caller
            .send_to(&rtp(1, 2), near.local_addr)
            .await
            .expect("send");
        let (wire, _) = recv(&server).await;
        let framed = siphon_rtp_stun::turn::parse_channel_data(&wire).expect("ChannelData");
        assert_eq!(framed.channel, channel);
        assert_eq!(framed.data, &rtp(1, 2)[..]);
        assert!(
            delivered(&peer).await.is_none(),
            "never direct once relayed"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn removing_the_peer_after_media_flowed_drops_and_frees_its_port_at_once() {
        // `remove_endpoint` promises the OS socket is closed when it returns (a same-port HA restore
        // re-binds it straight away), so no other leg's cached route may keep it open.
        let datapath =
            UdpLoopbackDatapath::with_port_range(IpAddr::V4(Ipv4Addr::LOCALHOST), 29000, 29010);
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (caller, _) = phone().await;
        let (callee, callee_addr) = phone().await;
        datapath
            .install_flow(near.id, FlowAction::Forward(open_rule(far.id, callee_addr)))
            .expect("flow");
        caller
            .send_to(&rtp(1, 1), near.local_addr)
            .await
            .expect("send");
        assert_eq!(recv(&callee).await.0, rtp(1, 1));

        datapath.remove_endpoint(far.id).await;
        let restored = datapath
            .alloc_specific(AddressFamily::V4, far.local_addr.port())
            .await
            .expect("the removed port re-binds immediately");
        assert_eq!(restored.local_addr.port(), far.local_addr.port());

        caller
            .send_to(&rtp(1, 2), near.local_addr)
            .await
            .expect("send");
        dropped_reaches(&datapath, near.id, 1).await;
        assert!(
            delivered(&callee).await.is_none(),
            "the removed leg sends nothing"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_the_last_handle_ends_every_receive_task_and_frees_the_backend() {
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (caller, _) = phone().await;
        let (callee, callee_addr) = phone().await;
        datapath
            .install_flow(near.id, FlowAction::Forward(open_rule(far.id, callee_addr)))
            .expect("flow");
        let backend = Arc::downgrade(&datapath.inner);

        // A clone keeps the backend running: only the last handle tears it down.
        let clone = datapath.clone();
        drop(datapath);
        caller
            .send_to(&rtp(1, 1), near.local_addr)
            .await
            .expect("send");
        assert_eq!(recv(&callee).await.0, rtp(1, 1), "still relaying");

        drop(clone);
        timeout(SHORT, async {
            while backend.upgrade().is_some() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("every receive task released the backend");
        caller
            .send_to(&rtp(1, 2), near.local_addr)
            .await
            .expect("send");
        assert!(
            delivered(&callee).await.is_none(),
            "nothing relays after teardown"
        );
    }

    // --- The relay reactor (`udp/reactor.rs`) ----------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn allocating_and_removing_in_a_tight_loop_never_loses_a_removal() {
        // Every removal waits for its shard to acknowledge. A wake-up consumed after the command
        // queue was drained, but before the removal was queued, would leave the shard asleep and the
        // removal waiting for ever. One shard, so every command meets the same thread.
        let datapath = UdpLoopbackDatapath::new().with_relay_threads(std::num::NonZeroUsize::MIN);
        timeout(Duration::from_secs(20), async {
            for _ in 0..3000 {
                let endpoint = datapath.alloc_endpoint().await.expect("alloc");
                datapath.remove_endpoint(endpoint.id).await;
            }
        })
        .await
        .expect("every removal was acknowledged");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_relay_forwards_while_the_runtime_that_allocated_it_is_blocked() {
        // The relay runs on its own threads, not on Tokio tasks: a runtime busy with something else
        // (here, this test blocking its only thread) delays no media.
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let caller = std::net::UdpSocket::bind("127.0.0.1:0").expect("caller");
        let callee = std::net::UdpSocket::bind("127.0.0.1:0").expect("callee");
        let callee_addr = callee.local_addr().expect("callee addr");
        datapath
            .install_flow(near.id, FlowAction::Forward(open_rule(far.id, callee_addr)))
            .expect("flow");

        callee.set_read_timeout(Some(SHORT)).expect("timeout");
        let mut buffer = [0u8; MAX_DATAGRAM];
        for sequence in 1..=3 {
            caller
                .send_to(&rtp(1, sequence), near.local_addr)
                .expect("send");
            let (len, from) = callee
                .recv_from(&mut buffer)
                .expect("relayed with the runtime blocked");
            assert_eq!(&buffer[..len], &rtp(1, sequence)[..]);
            assert_eq!(from, far.local_addr);
        }
    }

    #[tokio::test]
    async fn endpoints_spread_over_the_configured_relay_threads() {
        let threads = std::num::NonZeroUsize::new(2).expect("non-zero");
        let datapath = UdpLoopbackDatapath::new().with_relay_threads(threads);
        assert_eq!(datapath.relay_threads(), 2);
        assert_eq!(
            datapath.inner.reactor.started(),
            0,
            "nothing starts before an endpoint"
        );
        let first = datapath.alloc_endpoint().await.expect("alloc");
        assert_eq!(
            datapath.inner.reactor.started(),
            1,
            "a shard starts with its first endpoint"
        );
        for _ in 0..4 {
            datapath.alloc_endpoint().await.expect("alloc");
        }
        assert_eq!(
            datapath.inner.reactor.started(),
            2,
            "never more than configured"
        );

        // Too late to change once relaying: the count stays, so endpoints keep their shard.
        let datapath = datapath.with_relay_threads(std::num::NonZeroUsize::MIN);
        assert_eq!(datapath.relay_threads(), 2);
        datapath.remove_endpoint(first.id).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_second_datagram_waiting_on_a_socket_is_relayed_too() {
        // Level-triggered: the reactor reads one datagram per readiness report and relies on the
        // next wait to report the socket again while anything is left queued on it.
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (caller, _) = phone().await;
        let (callee, callee_addr) = phone().await;
        datapath
            .install_flow(near.id, FlowAction::Forward(open_rule(far.id, callee_addr)))
            .expect("flow");
        for sequence in 1..=32 {
            caller
                .send_to(&rtp(1, sequence), near.local_addr)
                .await
                .expect("send");
        }
        for sequence in 1..=32 {
            assert_eq!(
                recv(&callee).await.0,
                rtp(1, sequence),
                "in order, none lost"
            );
        }
        assert_eq!(datapath.stats(near.id).expect("stats").packets_in, 32);
    }

    // --- The relay's batching window ---------------------------------------------------------------

    /// `count` near legs on a one-thread relay, each forwarding to `callee` through `far`.
    async fn fan_in(
        datapath: &UdpLoopbackDatapath,
        count: usize,
        callee: SocketAddr,
    ) -> Vec<Endpoint> {
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let mut nears = Vec::new();
        for _ in 0..count {
            let near = datapath.alloc_endpoint().await.expect("alloc near");
            datapath
                .install_flow(near.id, FlowAction::Forward(open_rule(far.id, callee)))
                .expect("flow");
            nears.push(near);
        }
        nears
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_batch_window_serves_several_sockets_per_wake_up() {
        let datapath = UdpLoopbackDatapath::new()
            .with_relay_threads(std::num::NonZeroUsize::MIN)
            .with_relay_batch_window(Duration::from_millis(5));
        let (caller, _) = phone().await;
        let (callee, callee_addr) = phone().await;
        let nears = fan_in(&datapath, 20, callee_addr).await;
        let before = datapath.inner.reactor.counters();

        // Twenty legs, one packet each, a quarter of a millisecond apart: five milliseconds of
        // arrivals, which a 5 ms window gathers into a handful of passes instead of twenty.
        for (sequence, near) in nears.iter().enumerate() {
            caller
                .send_to(&rtp(1, sequence as u16), near.local_addr)
                .await
                .expect("send");
            tokio::time::sleep(Duration::from_micros(250)).await;
        }
        for _ in 0..nears.len() {
            recv(&callee).await;
        }
        let (waits, datagrams) = counters_after(&datapath, before, 20).await;
        assert_eq!(datagrams, 20, "every datagram was read");
        assert!(
            waits <= 10,
            "{waits} waits for {datagrams} datagrams: not batched"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn without_a_window_an_idle_relay_takes_one_wake_up_per_packet() {
        let datapath = UdpLoopbackDatapath::new()
            .with_relay_threads(std::num::NonZeroUsize::MIN)
            .with_relay_batch_window(Duration::ZERO);
        assert_eq!(datapath.relay_batch_window(), Duration::ZERO);
        let (caller, _) = phone().await;
        let (callee, callee_addr) = phone().await;
        let nears = fan_in(&datapath, 5, callee_addr).await;
        let before = datapath.inner.reactor.counters();
        for (sequence, near) in nears.iter().enumerate() {
            caller
                .send_to(&rtp(1, sequence as u16), near.local_addr)
                .await
                .expect("send");
            recv(&callee).await;
        }
        let (waits, datagrams) = counters_after(&datapath, before, 5).await;
        assert_eq!(datagrams, 5);
        assert!(waits >= 5, "one blocking wait per spaced packet");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_batching_relay_delays_a_packet_by_at_most_the_window_and_loses_none() {
        let window = Duration::from_millis(2);
        let datapath = UdpLoopbackDatapath::new()
            .with_relay_threads(std::num::NonZeroUsize::MIN)
            .with_relay_batch_window(window);
        let (caller, _) = phone().await;
        let (callee, callee_addr) = phone().await;
        let nears = fan_in(&datapath, 3, callee_addr).await;
        // 3 streams at 500 pps each: busy enough to keep the thread batching, under the one
        // datagram per socket per window the window allows.
        let mut worst = Duration::ZERO;
        for sequence in 0..60u16 {
            for near in &nears {
                let sent = std::time::Instant::now();
                caller
                    .send_to(&rtp(1, sequence), near.local_addr)
                    .await
                    .expect("send");
                recv(&callee).await;
                worst = worst.max(sent.elapsed());
            }
        }
        assert_eq!(
            datapath.stats(nears[0].id).expect("stats").packets_in,
            60,
            "none lost"
        );
        // The window plus scheduling slack on a loaded CI runner.
        assert!(
            worst < window + Duration::from_millis(50),
            "worst delay {worst:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_removal_is_acknowledged_while_the_relay_batches() {
        let datapath = UdpLoopbackDatapath::new()
            .with_relay_threads(std::num::NonZeroUsize::MIN)
            .with_relay_batch_window(Duration::from_millis(20));
        let (caller, _) = phone().await;
        let (callee, callee_addr) = phone().await;
        let nears = fan_in(&datapath, 2, callee_addr).await;
        caller
            .send_to(&rtp(1, 1), nears[0].local_addr)
            .await
            .expect("send");
        recv(&callee).await;
        timeout(SHORT, datapath.remove_endpoint(nears[1].id))
            .await
            .expect("removed within a window, not stuck behind the sleep");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_backlog_is_drained_without_waiting_out_the_window_again() {
        // The window is for a thread whose wake-ups are not amortised. One that finds a full pass
        // of work is already batching, and sleeping then would only shrink its capacity while the
        // backlog grows: that feedback overflowed socket buffers under load.
        let window = Duration::from_millis(200);
        let datapath = UdpLoopbackDatapath::new()
            .with_relay_threads(std::num::NonZeroUsize::MIN)
            .with_relay_batch_window(window);
        let (caller, _) = phone().await;
        let (callee, callee_addr) = phone_buffering(300).await;
        // More ready sockets than one wait returns.
        let nears = fan_in(&datapath, 300, callee_addr).await;
        let started = std::time::Instant::now();
        // One datagram: a small pass, so the thread sleeps the window...
        caller
            .send_to(&rtp(1, 0), nears[0].local_addr)
            .await
            .expect("send");
        recv(&callee).await;
        // ...while a backlog bigger than a pass builds up behind it.
        for near in &nears {
            caller
                .send_to(&rtp(1, 1), near.local_addr)
                .await
                .expect("send");
        }
        for _ in 0..nears.len() {
            recv(&callee).await;
        }
        // One window, then the backlog at full speed: two full passes with no sleep between.
        // Sleeping after each pass, as a full pass must not, takes three windows.
        assert!(
            started.elapsed() < window * 3 / 2,
            "the backlog took {:?}: the thread slept between full passes",
            started.elapsed()
        );
    }
}
