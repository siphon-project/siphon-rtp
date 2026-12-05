//! The allocation actor — the single owner of all TURN allocation state (RFC 5766).
//!
//! Per the project's concurrency rules this is one task holding its state directly (an
//! [`IndexMap`] of allocations, not a shared `Arc<Mutex<…>>`); peers reach it only through the
//! bounded `flume` mailbox of [`Message`]s. It never holds a borrow across an `.await`: each handler
//! reads the decision it needs out of the allocation table, drops the borrow, then performs its
//! socket I/O. Lifetimes (allocation / permission / channel / nonce) all run on the datapath's
//! injected logical clock so the reaper is deterministic.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use indexmap::IndexMap;
use siphon_rtp_datapath::{Datapath, Endpoint, EndpointId, FlowAction};
use siphon_rtp_stun::{self as stun, turn, StunMessage};

use crate::credentials::{AuthResult, CredentialVerifier, NonceFactory};
use crate::fastpath::{ChannelRoute, TurnFastPath};
use crate::metrics::{AllocationBinding, RefusalReason, RelayDirection, TurnMetrics};
use crate::peer_policy::{PeerAccess, RelayPeer};
use crate::{CallBinding, ClientTransport, FiveTuple, TransportProtocol, TurnConfig, UnixClock};

/// A message into the allocation actor.
pub(crate) enum Message {
    /// A datagram from a client (any listener): a STUN request/indication or a ChannelData message.
    Client {
        /// The allocation key derived from the listener.
        five_tuple: FiveTuple,
        /// How to write replies back to this client.
        transport: ClientTransport,
        /// The raw datagram.
        datagram: Bytes,
    },
    /// A datagram a peer sent to a relay endpoint, delivered by the datapath Redirect dispatcher.
    RelayInbound {
        /// The relay endpoint it arrived on.
        endpoint: EndpointId,
        /// The peer's transport address.
        peer: SocketAddr,
        /// The relayed payload.
        data: Bytes,
    },
    /// A stream (TCP/TLS) client connection ended. Its 5-tuple cannot recur, so the allocation it
    /// held can never be used or refreshed again and is deleted now (RFC 8656 §5).
    ConnectionClosed {
        /// The closed connection's 5-tuple.
        five_tuple: FiveTuple,
    },
    /// Sweep expired allocations/permissions/channels against the logical clock.
    Tick,
    /// Reply with the current live-allocation count (observability + the leak-soak drain check).
    Count(tokio::sync::oneshot::Sender<usize>),
    /// Stop the actor.
    Shutdown,
}

/// A peer address in its canonical form: an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) becomes the
/// IPv4 address it wraps. Every peer address the client names or the datapath reports passes through
/// this before the denylist, the permission and channel tables, the own-endpoint lookup and the
/// fast-path offer, so one peer has one spelling everywhere and the mapped form cannot dodge a check
/// made on the plain one (RFC 8656 §21). It also keeps the relay socket sending: an IPv4 socket
/// cannot address a mapped IPv6 destination.
fn canonical(peer: SocketAddr) -> SocketAddr {
    SocketAddr::new(peer.ip().to_canonical(), peer.port())
}

/// The client's source IP address in canonical form, the key of the per-client quota: an
/// IPv4-mapped IPv6 address counts as the IPv4 address it wraps, so one host has one count however
/// the socket reports it. The port is not part of it: a client opens as many source ports as it likes.
fn client_ip(five_tuple: &FiveTuple) -> IpAddr {
    five_tuple.client.ip().to_canonical()
}

/// One channel binding (RFC 5766 §11): the peer it targets and when it expires.
struct ChannelBinding {
    peer: SocketAddr,
    expires_at: u64,
}

/// One TURN allocation (RFC 5766 §2.2).
struct Allocation {
    /// How to reach the client (the reply path for Data/ChannelData).
    transport: ClientTransport,
    /// The relay endpoint drawn from the datapath pool.
    relay: Endpoint,
    /// The credential username (for the per-credential quota).
    username: String,
    /// The call this allocation is bound to, decided once at Allocate (RFC 8656 §21,
    /// [`CallBinding`]). `None` is the node-wide compatibility path.
    binding: Option<CallBinding>,
    /// Expiry tick (logical clock).
    expires_at: u64,
    /// Install-time permissions: peer IP → expiry tick (RFC 5766 §8; per-IP, port-independent).
    permissions: IndexMap<std::net::IpAddr, u64>,
    /// Channel bindings: channel number → binding (RFC 5766 §11).
    channels: IndexMap<u16, ChannelBinding>,
    /// Reverse index: peer address → its bound channel.
    peer_to_channel: HashMap<SocketAddr, u16>,
    /// The last Allocate `(transaction_id, response)` for idempotent retransmission (RFC 5766 §6.2).
    last_allocate: Option<([u8; 12], Bytes)>,
    /// Total bytes relayed, for the per-allocation bandwidth cap.
    bytes_relayed: u64,
}

/// The single-owner allocation manager.
pub struct AllocationManager<D> {
    datapath: Arc<D>,
    config: TurnConfig,
    unix_clock: Arc<dyn UnixClock>,
    nonce: NonceFactory,
    verifier: CredentialVerifier,
    allocations: IndexMap<FiveTuple, Allocation>,
    relay_index: HashMap<EndpointId, FiveTuple>,
    quota: HashMap<String, usize>,
    /// Live allocations per client source IP (canonical form), for the per-client quota.
    client_quota: HashMap<IpAddr, usize>,
    indication_counter: u64,
    fast_path: Box<dyn TurnFastPath>,
    metrics: Arc<TurnMetrics>,
}

impl<D: Datapath> AllocationManager<D> {
    /// Build a manager over `datapath`, authenticating with `config`'s realm + secret.
    #[must_use]
    pub fn new(
        datapath: Arc<D>,
        config: TurnConfig,
        unix_clock: Arc<dyn UnixClock>,
        nonce: NonceFactory,
        fast_path: Box<dyn TurnFastPath>,
    ) -> Self {
        let verifier =
            CredentialVerifier::new(config.static_auth_secret.clone(), config.realm.clone());
        Self {
            datapath,
            config,
            unix_clock,
            nonce,
            verifier,
            allocations: IndexMap::new(),
            relay_index: HashMap::new(),
            quota: HashMap::new(),
            client_quota: HashMap::new(),
            indication_counter: 0,
            fast_path,
            metrics: Arc::new(TurnMetrics::default()),
        }
    }

    /// The counters this manager feeds (shared with [`crate::Turn::metrics`]).
    #[must_use]
    pub fn metrics(&self) -> Arc<TurnMetrics> {
        self.metrics.clone()
    }

    /// Run the actor until the mailbox closes or a [`Message::Shutdown`] arrives.
    pub(crate) async fn run(mut self, mailbox: flume::Receiver<Message>) {
        while let Ok(message) = mailbox.recv_async().await {
            match message {
                Message::Client {
                    five_tuple,
                    transport,
                    datagram,
                } => self.handle_client(five_tuple, transport, &datagram).await,
                Message::RelayInbound {
                    endpoint,
                    peer,
                    data,
                } => self.handle_relay_inbound(endpoint, peer, &data).await,
                // The one removal path, as a Refresh with LIFETIME 0 takes: quota counters, relay
                // endpoint, permissions, channels and the gauge all release together.
                Message::ConnectionClosed { five_tuple } => {
                    self.delete_allocation(&five_tuple).await;
                }
                Message::Tick => self.reap().await,
                Message::Count(reply) => {
                    let _ = reply.send(self.allocations.len());
                }
                Message::Shutdown => break,
            }
        }
        // The actor is stopping (shutdown, or every handle dropped): free what is left through the
        // one removal path, so the gauge, the quota and the relay endpoints do not outlive it.
        let remaining: Vec<FiveTuple> = self.allocations.keys().copied().collect();
        for five_tuple in remaining {
            self.delete_allocation(&five_tuple).await;
        }
    }

    /// Demultiplex a client datagram (RFC 5766 §11: ChannelData vs STUN) and dispatch it.
    async fn handle_client(
        &mut self,
        five_tuple: FiveTuple,
        transport: ClientTransport,
        datagram: &[u8],
    ) {
        let Some(&first) = datagram.first() else {
            return;
        };
        if turn::is_channel_data(first) {
            self.handle_channel_data(five_tuple, datagram).await;
            return;
        }
        let Ok(message) = stun::parse(datagram) else {
            return; // malformed STUN → drop (never panic, A4)
        };
        let method = turn::method_of(message.message_type);
        let class = turn::class_of(message.message_type);
        match class {
            turn::CLASS_INDICATION if method == turn::METHOD_SEND => {
                self.handle_send_indication(five_tuple, &message).await;
            }
            turn::CLASS_REQUEST => match method {
                turn::METHOD_BINDING => {
                    self.handle_binding(five_tuple, &transport, &message).await;
                }
                turn::METHOD_ALLOCATE => {
                    self.handle_allocate(five_tuple, transport, &message, datagram)
                        .await;
                }
                turn::METHOD_REFRESH => {
                    self.handle_refresh(five_tuple, transport, &message, datagram)
                        .await;
                }
                turn::METHOD_CREATE_PERMISSION => {
                    self.handle_create_permission(five_tuple, transport, &message, datagram)
                        .await;
                }
                turn::METHOD_CHANNEL_BIND => {
                    self.handle_channel_bind(five_tuple, transport, &message, datagram)
                        .await;
                }
                _ => {} // unknown method → ignore
            },
            _ => {} // responses / other indications → ignore
        }
    }

    /// Answer a plain STUN Binding request (RFC 8489 §7.3.1) — the reflexive-address probe, not a
    /// TURN method.
    ///
    /// RFC 8656 §12 requires a TURN server to support Binding requests, and the practical payoff is
    /// that the built-in server doubles as the STUN server our own ICE candidate gathering asks for
    /// its server-reflexive address: one listener, one port to firewall, no coturn next door.
    ///
    /// Deliberately **unauthenticated**: RFC 8489 §9.1 makes authentication optional for Binding, and
    /// a client discovering its reflexive address has no credentials to offer yet. The response leaks
    /// only the source address the request already came from, so this adds no exposure — it cannot be
    /// used to enumerate allocations or reach a peer. (A TURN *allocation* still requires long-term
    /// credentials; nothing here changes that.) No amplification either: the response is comparable in
    /// size to the request.
    async fn handle_binding(
        &self,
        five_tuple: FiveTuple,
        transport: &ClientTransport,
        message: &StunMessage,
    ) {
        // The shared codec builds this exact response for the datapath's ICE responder — one
        // definition of "Binding success with XOR-MAPPED-ADDRESS", not a second one here.
        let response = stun::binding_success_response(
            &message.transaction_id,
            five_tuple.client,
            None, // unauthenticated: see the doc comment (RFC 8489 §9.1)
        );
        transport.send(&response).await;
    }

    /// Handle an Allocate request (RFC 5766 §6.2).
    async fn handle_allocate(
        &mut self,
        five_tuple: FiveTuple,
        transport: ClientTransport,
        message: &StunMessage,
        raw: &[u8],
    ) {
        let txid = message.transaction_id;
        let method = turn::METHOD_ALLOCATE;
        let Some((username, key)) = self
            .require_auth(
                method,
                &txid,
                five_tuple.client,
                five_tuple.connection,
                &transport,
                message,
                raw,
            )
            .await
        else {
            return;
        };

        if let Some(existing) = self.allocations.get(&five_tuple) {
            // Idempotent retransmission: same transaction id → resend the cached response.
            if let Some((cached_txid, cached)) = &existing.last_allocate {
                if *cached_txid == txid {
                    let response = cached.clone();
                    transport.send(&response).await;
                    return;
                }
            }
            // A different Allocate on a live 5-tuple → 437 Allocation Mismatch.
            self.send_error(
                method,
                &txid,
                &transport,
                turn::ERROR_ALLOCATION_MISMATCH,
                "Allocation Mismatch",
                Some(&key),
            )
            .await;
            return;
        }

        // RFC 5766 §6.2 / RFC 8656 §7.2: a missing REQUESTED-TRANSPORT is 400 (this includes one the
        // parser ignored for sitting after MESSAGE-INTEGRITY); a present, non-UDP one is 442.
        if message.attribute(turn::ATTR_REQUESTED_TRANSPORT).is_none() {
            self.send_error(
                method,
                &txid,
                &transport,
                turn::ERROR_BAD_REQUEST,
                "Bad Request",
                Some(&key),
            )
            .await;
            return;
        }
        if turn::requested_transport(message) != Some(turn::TRANSPORT_UDP) {
            self.send_error(
                method,
                &txid,
                &transport,
                turn::ERROR_UNSUPPORTED_TRANSPORT,
                "Unsupported Transport Protocol",
                Some(&key),
            )
            .await;
            return;
        }
        // EVEN-PORT / RESERVATION-TOKEN are unsatisfiable on the ephemeral-port pool, which hands
        // out `:0` ports with no number control — reject honestly with 508 rather than silently
        // ignoring the request (deviation from RFC 5766 §6.2; WebRTC never asks for these).
        if turn::has_even_port(message) || turn::has_reservation_token(message) {
            self.send_error(
                method,
                &txid,
                &transport,
                turn::ERROR_INSUFFICIENT_CAPACITY,
                "Insufficient Capacity",
                Some(&key),
            )
            .await;
            return;
        }
        // Allocation quotas → 486 Allocation Quota Reached (RFC 8656 §7.2; docs/security-and-nat.md
        // §11, R4): per credential, per client source IP and on the node as a whole.
        if self.over_allocation_quota(&username, &five_tuple) {
            self.metrics.refused(RefusalReason::Quota);
            tracing::info!(
                client = %five_tuple.client,
                transport = five_tuple.transport.label(),
                reason = "quota",
                quota = self.config.max_allocations_per_user,
                "TURN allocation refused: credential quota reached"
            );
            self.send_error(
                method,
                &txid,
                &transport,
                turn::ERROR_ALLOCATION_QUOTA_REACHED,
                "Allocation Quota Reached",
                Some(&key),
            )
            .await;
            return;
        }
        // Draw a relay endpoint from the bounded datapath pool → 508 on exhaustion (R4).
        let relay = match self.datapath.alloc_endpoint().await {
            Ok(endpoint) => endpoint,
            Err(error) => {
                tracing::debug!(%error, "TURN relay pool exhausted");
                self.send_error(
                    method,
                    &txid,
                    &transport,
                    turn::ERROR_INSUFFICIENT_CAPACITY,
                    "Insufficient Capacity",
                    Some(&key),
                )
                .await;
                return;
            }
        };
        // Peer datagrams on the relay socket come back to this actor via the Redirect dispatcher.
        if self
            .datapath
            .install_flow(relay.id, FlowAction::Redirect)
            .is_err()
        {
            self.datapath.remove_endpoint(relay.id).await;
            self.send_error(
                method,
                &txid,
                &transport,
                turn::ERROR_INSUFFICIENT_CAPACITY,
                "Insufficient Capacity",
                Some(&key),
            )
            .await;
            return;
        }

        let now_tick = self.datapath.now_ticks();
        let lifetime = self.granted_lifetime(message);
        let relay_addr = self.advertised_relay_address(&relay);
        let response = self
            .message_builder(turn::message_type(method, turn::CLASS_SUCCESS), &txid)
            .attribute(
                turn::ATTR_XOR_RELAYED_ADDRESS,
                &turn::xor_address_value(relay_addr, &txid),
            )
            .attribute(turn::ATTR_LIFETIME, &turn::lifetime_value(lifetime))
            .attribute(
                turn::ATTR_XOR_MAPPED_ADDRESS,
                &turn::xor_address_value(five_tuple.client, &txid),
            )
            .finish(Some(&key), self.config.include_fingerprint);

        // RFC 8656 §21: a credential whose REST id names a live call is bound to that call here,
        // once, and stays bound however the call's tag changes afterwards.
        let binding = self.config.call_binding_for(&username);
        let call_bound = binding.is_some();
        let allocation = Allocation {
            transport: transport.clone(),
            relay,
            username: username.clone(),
            binding,
            expires_at: now_tick + u64::from(lifetime),
            permissions: IndexMap::new(),
            channels: IndexMap::new(),
            peer_to_channel: HashMap::new(),
            last_allocate: Some((txid, Bytes::copy_from_slice(&response))),
            bytes_relayed: 0,
        };
        self.relay_index.insert(relay.id, five_tuple);
        self.allocations.insert(five_tuple, allocation);
        *self.quota.entry(username).or_insert(0) += 1;
        *self.client_quota.entry(client_ip(&five_tuple)).or_insert(0) += 1;
        self.metrics.allocation_opened(five_tuple.transport);
        self.metrics.allocation_bound(if call_bound {
            AllocationBinding::Call
        } else {
            AllocationBinding::Node
        });
        tracing::info!(
            client = %five_tuple.client,
            transport = five_tuple.transport.label(),
            relay = %relay_addr,
            quota = self.config.max_allocations_per_user,
            call_bound,
            "TURN allocation created"
        );
        transport.send(&response).await;
    }

    /// Handle a Refresh request (RFC 5766 §7): a LIFETIME of 0 deletes the allocation.
    async fn handle_refresh(
        &mut self,
        five_tuple: FiveTuple,
        transport: ClientTransport,
        message: &StunMessage,
        raw: &[u8],
    ) {
        let txid = message.transaction_id;
        let method = turn::METHOD_REFRESH;
        let Some((_username, key)) = self
            .require_auth(
                method,
                &txid,
                five_tuple.client,
                five_tuple.connection,
                &transport,
                message,
                raw,
            )
            .await
        else {
            return;
        };
        if !self.allocations.contains_key(&five_tuple) {
            self.send_error(
                method,
                &txid,
                &transport,
                turn::ERROR_ALLOCATION_MISMATCH,
                "Allocation Mismatch",
                Some(&key),
            )
            .await;
            return;
        }
        let requested = turn::lifetime(message).unwrap_or(self.config.default_lifetime);
        let granted = if requested == 0 {
            self.delete_allocation(&five_tuple).await;
            0
        } else {
            let lifetime = requested.min(self.config.max_lifetime).max(1);
            let now_tick = self.datapath.now_ticks();
            if let Some(allocation) = self.allocations.get_mut(&five_tuple) {
                allocation.expires_at = now_tick + u64::from(lifetime);
            }
            lifetime
        };
        let response = self
            .message_builder(turn::message_type(method, turn::CLASS_SUCCESS), &txid)
            .attribute(turn::ATTR_LIFETIME, &turn::lifetime_value(granted))
            .finish(Some(&key), self.config.include_fingerprint);
        transport.send(&response).await;
    }

    /// Handle a CreatePermission request (RFC 5766 §9).
    async fn handle_create_permission(
        &mut self,
        five_tuple: FiveTuple,
        transport: ClientTransport,
        message: &StunMessage,
        raw: &[u8],
    ) {
        let txid = message.transaction_id;
        let method = turn::METHOD_CREATE_PERMISSION;
        let Some((_username, key)) = self
            .require_auth(
                method,
                &txid,
                five_tuple.client,
                five_tuple.connection,
                &transport,
                message,
                raw,
            )
            .await
        else {
            return;
        };
        if !self.allocations.contains_key(&five_tuple) {
            self.send_error(
                method,
                &txid,
                &transport,
                turn::ERROR_ALLOCATION_MISMATCH,
                "Allocation Mismatch",
                Some(&key),
            )
            .await;
            return;
        }
        let peers: Vec<SocketAddr> = turn::xor_peer_addresses(message)
            .into_iter()
            .map(canonical)
            .collect();
        if peers.is_empty() {
            self.send_error(
                method,
                &txid,
                &transport,
                turn::ERROR_BAD_REQUEST,
                "Bad Request",
                Some(&key),
            )
            .await;
            return;
        }
        // Any refused peer rejects the whole request with 403 (RFC 8656 §9.2, §21) — install nothing.
        // In own-media mode that is every peer the host has no media endpoint on; in denylist mode a
        // denied range (a host IP of the engine's own endpoints passes). Either way only live
        // ports get packets (`TurnConfig::peer_access`).
        // A call-bound allocation is judged by its call's endpoints alone (`peer_access_bound`).
        let binding = self
            .allocations
            .get(&five_tuple)
            .and_then(|allocation| allocation.binding.as_ref());
        if peers
            .iter()
            .any(|peer| self.config.peer_access_bound(peer.ip(), binding) == PeerAccess::Forbidden)
        {
            self.metrics.refused(RefusalReason::PeerDenied);
            self.send_error(
                method,
                &txid,
                &transport,
                turn::ERROR_FORBIDDEN,
                "Forbidden",
                Some(&key),
            )
            .await;
            return;
        }
        let expiry = self.datapath.now_ticks() + u64::from(self.config.permission_lifetime);
        if let Some(allocation) = self.allocations.get_mut(&five_tuple) {
            for peer in peers {
                allocation.permissions.insert(peer.ip(), expiry);
            }
        }
        let response = self
            .message_builder(turn::message_type(method, turn::CLASS_SUCCESS), &txid)
            .finish(Some(&key), self.config.include_fingerprint);
        transport.send(&response).await;
    }

    /// Handle a ChannelBind request (RFC 5766 §11): bind a channel to a peer (and imply a permission).
    async fn handle_channel_bind(
        &mut self,
        five_tuple: FiveTuple,
        transport: ClientTransport,
        message: &StunMessage,
        raw: &[u8],
    ) {
        let txid = message.transaction_id;
        let method = turn::METHOD_CHANNEL_BIND;
        let Some((_username, key)) = self
            .require_auth(
                method,
                &txid,
                five_tuple.client,
                five_tuple.connection,
                &transport,
                message,
                raw,
            )
            .await
        else {
            return;
        };
        if !self.allocations.contains_key(&five_tuple) {
            self.send_error(
                method,
                &txid,
                &transport,
                turn::ERROR_ALLOCATION_MISMATCH,
                "Allocation Mismatch",
                Some(&key),
            )
            .await;
            return;
        }
        let (Some(channel), Some(peer)) = (
            turn::channel_number(message),
            turn::xor_peer_address(message).map(canonical),
        ) else {
            self.send_error(
                method,
                &txid,
                &transport,
                turn::ERROR_BAD_REQUEST,
                "Bad Request",
                Some(&key),
            )
            .await;
            return;
        };
        // The channel number must be in range, and the peer must be permitted (R3).
        let consistent = self.allocations.get(&five_tuple).is_some_and(|allocation| {
            // RFC 5766 §11.2: a channel must not rebind to a different peer, nor a peer to a
            // different channel.
            allocation
                .channels
                .get(&channel)
                .is_none_or(|binding| binding.peer == peer)
                && allocation
                    .peer_to_channel
                    .get(&peer)
                    .is_none_or(|bound| *bound == channel)
        });
        if !turn::valid_channel_number(channel) || !consistent {
            self.send_error(
                method,
                &txid,
                &transport,
                turn::ERROR_BAD_REQUEST,
                "Bad Request",
                Some(&key),
            )
            .await;
            return;
        }
        // 403 Forbidden for a peer the peer policy refuses (RFC 8656 §11.2, §21).
        let binding = self
            .allocations
            .get(&five_tuple)
            .and_then(|allocation| allocation.binding.as_ref());
        let access = self.config.peer_access_bound(peer.ip(), binding);
        if access == PeerAccess::Forbidden {
            self.metrics.refused(RefusalReason::PeerDenied);
            self.send_error(
                method,
                &txid,
                &transport,
                turn::ERROR_FORBIDDEN,
                "Forbidden",
                Some(&key),
            )
            .await;
            return;
        }
        let now_tick = self.datapath.now_ticks();
        let channel_expiry = now_tick + u64::from(self.config.channel_lifetime);
        let permission_expiry = now_tick + u64::from(self.config.permission_lifetime);
        let mut relay_addr = None;
        if let Some(allocation) = self.allocations.get_mut(&five_tuple) {
            allocation.channels.insert(
                channel,
                ChannelBinding {
                    peer,
                    expires_at: channel_expiry,
                },
            );
            allocation.peer_to_channel.insert(peer, channel);
            // ChannelBind installs/refreshes a permission for the peer (RFC 5766 §11).
            allocation.permissions.insert(peer.ip(), permission_expiry);
            relay_addr = Some(allocation.relay.local_addr);
        }
        // Offer the bound channel to the kernel fast path — UDP client legs only, since the kernel
        // rewrite is UDP-to-UDP (M-T8). The default NoFastPath ignores it. Never for a peer that is
        // exempt as an own media endpoint: the kernel rewrite is fixed at bind time and cannot check
        // that the endpoint is still live on each packet.
        if let (TransportProtocol::Udp, Some(relay), PeerAccess::Open) =
            (five_tuple.transport, relay_addr, access)
        {
            self.fast_path.install_channel(ChannelRoute {
                channel,
                client: five_tuple.client,
                listener: five_tuple.server,
                peer,
                relay,
            });
        }
        let response = self
            .message_builder(turn::message_type(method, turn::CLASS_SUCCESS), &txid)
            .finish(Some(&key), self.config.include_fingerprint);
        transport.send(&response).await;
    }

    /// Handle a Send indication (RFC 5766 §10): client → peer, no auth, no response.
    async fn handle_send_indication(&mut self, five_tuple: FiveTuple, message: &StunMessage) {
        let (Some(peer), Some(data)) = (
            turn::xor_peer_address(message).map(canonical),
            turn::data(message),
        ) else {
            return;
        };
        let binding = self
            .allocations
            .get(&five_tuple)
            .and_then(|allocation| allocation.binding.as_ref());
        let Some(route) = self.relay_peer_allowed(peer, binding) else {
            return;
        };
        let now_tick = self.datapath.now_ticks();
        let relay_id = {
            let Some(allocation) = self.allocations.get(&five_tuple) else {
                return;
            };
            // A Send to a peer with no permission is silently discarded (RFC 5766 §10).
            if allocation
                .permissions
                .get(&peer.ip())
                .is_none_or(|expiry| *expiry <= now_tick)
            {
                return;
            }
            allocation.relay.id
        };
        self.relay_to_peer(&five_tuple, relay_id, peer, route, data)
            .await;
    }

    /// Handle a ChannelData message (RFC 5766 §11.5): client → peer over a bound channel.
    async fn handle_channel_data(&mut self, five_tuple: FiveTuple, datagram: &[u8]) {
        let Some(channel_data) = turn::parse_channel_data(datagram) else {
            return;
        };
        let now_tick = self.datapath.now_ticks();
        let target = {
            let Some(allocation) = self.allocations.get(&five_tuple) else {
                return;
            };
            match allocation.channels.get(&channel_data.channel) {
                Some(channel) if channel.expires_at > now_tick => Some((
                    allocation.relay.id,
                    channel.peer,
                    allocation.binding.as_ref(),
                )),
                _ => None, // no/expired channel → drop
            }
        };
        let Some((relay_id, peer, binding)) = target else {
            return;
        };
        let Some(route) = self.relay_peer_allowed(peer, binding) else {
            return;
        };
        self.relay_to_peer(&five_tuple, relay_id, peer, route, channel_data.data)
            .await;
    }

    /// Relay `data` from the allocation's relay endpoint toward `peer`, honouring the bandwidth cap.
    async fn relay_to_peer(
        &mut self,
        five_tuple: &FiveTuple,
        relay_id: EndpointId,
        peer: SocketAddr,
        route: RelayPeer,
        data: &[u8],
    ) {
        if !self.within_budget(five_tuple, data.len()) {
            self.end_over_byte_cap(five_tuple).await;
            return;
        }
        if let Err(error) = self.datapath.send(relay_id, peer, data).await {
            tracing::debug!(%peer, %error, "TURN relay send failed");
            return;
        }
        if let Some(allocation) = self.allocations.get_mut(five_tuple) {
            allocation.bytes_relayed += data.len() as u64;
        }
        self.metrics
            .relayed(RelayDirection::ClientToPeer, data.len());
        if route == RelayPeer::Cluster {
            self.metrics.cluster_relayed(RelayDirection::ClientToPeer);
        }
    }

    /// Handle a peer's datagram arriving on a relay endpoint (RFC 5766 §8/§10): permission-gate it,
    /// then deliver to the client as ChannelData (if a channel is bound) or a Data indication.
    async fn handle_relay_inbound(&mut self, endpoint: EndpointId, peer: SocketAddr, data: &[u8]) {
        let peer = canonical(peer);
        let Some(&five_tuple) = self.relay_index.get(&endpoint) else {
            return;
        };
        let now_tick = self.datapath.now_ticks();

        enum Frame {
            Channel(u16),
            Indication,
        }
        let routed = 'route: {
            let Some(allocation) = self.allocations.get(&five_tuple) else {
                return;
            };
            // No permission for this peer's IP → drop (RFC 5766 §8).
            if allocation
                .permissions
                .get(&peer.ip())
                .is_none_or(|expiry| *expiry <= now_tick)
            {
                return;
            }
            let Some(route) = self.relay_peer_allowed(peer, allocation.binding.as_ref()) else {
                return;
            };
            // Only a permitted peer's packet can spend the byte cap, so a stranger flooding the
            // relay address cannot end the allocation.
            if !self.within_budget(&five_tuple, data.len()) {
                break 'route None;
            }
            let frame = match allocation.peer_to_channel.get(&peer) {
                Some(&channel)
                    if allocation
                        .channels
                        .get(&channel)
                        .is_some_and(|binding| binding.expires_at > now_tick) =>
                {
                    Frame::Channel(channel)
                }
                _ => Frame::Indication,
            };
            Some((
                allocation.transport.clone(),
                frame,
                allocation.transport.is_stream(),
                route,
            ))
        };
        let Some((transport, frame, pad, route)) = routed else {
            self.end_over_byte_cap(&five_tuple).await;
            return;
        };
        let message = match frame {
            // ChannelData is padded to 4 bytes only on a stream (TCP/TLS) transport (RFC 5766 §11.5).
            Frame::Channel(channel) => turn::encode_channel_data(channel, data, pad),
            Frame::Indication => self.data_indication(peer, data),
        };
        // Counted only when the message reached the client's transport: a closed connection relays
        // nothing, and the budget and the metric must not say it did.
        if transport.send(&message).await {
            if let Some(allocation) = self.allocations.get_mut(&five_tuple) {
                allocation.bytes_relayed += data.len() as u64;
            }
            self.metrics
                .relayed(RelayDirection::PeerToClient, data.len());
            if route == RelayPeer::Cluster {
                self.metrics.cluster_relayed(RelayDirection::PeerToClient);
            }
        }
    }

    /// Whether a relayed packet to or from `peer` may pass, checked on **every** packet (RFC 8656 §21;
    /// the rule is [`TurnConfig::relay_peer_permitted`]) and by which rule. A refused packet is
    /// dropped and counted.
    fn relay_peer_allowed(
        &self,
        peer: SocketAddr,
        binding: Option<&CallBinding>,
    ) -> Option<RelayPeer> {
        let route = self.config.relay_peer_route_bound(peer, binding);
        if route.is_none() {
            self.metrics.refused(RefusalReason::PeerDenied);
            tracing::debug!(%peer, "TURN dropped a relayed packet: peer not permitted by the peer policy");
        }
        route
    }

    /// Authenticate a request; on failure, send the 401/438 challenge and return `None`.
    async fn require_auth(
        &self,
        method: u16,
        txid: &[u8; 12],
        client: SocketAddr,
        connection: u64,
        transport: &ClientTransport,
        message: &StunMessage,
        raw: &[u8],
    ) -> Option<(String, [u8; 16])> {
        let now_tick = self.datapath.now_ticks();
        let unix_now = self.unix_clock.now_unix();
        match self.verifier.authenticate(
            message,
            raw,
            unix_now,
            &self.nonce,
            now_tick,
            client,
            connection,
        ) {
            AuthResult::Ok { username, key } => Some((username, key)),
            AuthResult::Unauthorized => {
                self.metrics.refused(RefusalReason::Unauthorized);
                self.send_challenge(
                    method,
                    txid,
                    client,
                    connection,
                    transport,
                    turn::ERROR_UNAUTHORIZED,
                    "Unauthorized",
                )
                .await;
                None
            }
            AuthResult::StaleNonce => {
                self.metrics.refused(RefusalReason::StaleNonce);
                self.send_challenge(
                    method,
                    txid,
                    client,
                    connection,
                    transport,
                    turn::ERROR_STALE_NONCE,
                    "Stale Nonce",
                )
                .await;
                None
            }
        }
    }

    /// Send a long-term-credential challenge: an error response carrying REALM + a fresh NONCE and no
    /// MESSAGE-INTEGRITY (the client is not yet authenticated). RFC 5389 §10.2.
    async fn send_challenge(
        &self,
        method: u16,
        txid: &[u8; 12],
        client: SocketAddr,
        connection: u64,
        transport: &ClientTransport,
        code: u16,
        reason: &str,
    ) {
        let nonce = self
            .nonce
            .issue(client, connection, self.datapath.now_ticks());
        let response = self
            .message_builder(turn::message_type(method, turn::CLASS_ERROR), txid)
            .attribute(turn::ATTR_ERROR_CODE, &turn::error_code_value(code, reason))
            .attribute(turn::ATTR_REALM, self.config.realm.as_bytes())
            .attribute(turn::ATTR_NONCE, nonce.as_bytes())
            .finish(None, self.config.include_fingerprint);
        transport.send(&response).await;
    }

    /// Send an error response, signed with MESSAGE-INTEGRITY when `key` is `Some` (an authenticated
    /// failure such as 437/442/486/508/403).
    async fn send_error(
        &self,
        method: u16,
        txid: &[u8; 12],
        transport: &ClientTransport,
        code: u16,
        reason: &str,
        key: Option<&[u8; 16]>,
    ) {
        let response = self
            .message_builder(turn::message_type(method, turn::CLASS_ERROR), txid)
            .attribute(turn::ATTR_ERROR_CODE, &turn::error_code_value(code, reason))
            .finish(key.map(|k| &k[..]), self.config.include_fingerprint);
        transport.send(&response).await;
    }

    /// A response builder pre-seeded with the configured SOFTWARE attribute.
    fn message_builder(&self, message_type: u16, txid: &[u8; 12]) -> stun::MessageBuilder {
        let builder = stun::MessageBuilder::new(message_type, txid);
        match &self.config.software {
            Some(software) => builder.attribute(turn::ATTR_SOFTWARE, software.as_bytes()),
            None => builder,
        }
    }

    /// Build a Data indication (RFC 5766 §10) for `data` from `peer` — no SOFTWARE, no integrity, to
    /// keep the per-packet relay path lean.
    fn data_indication(&mut self, peer: SocketAddr, data: &[u8]) -> Vec<u8> {
        let txid = self.next_indication_txid();
        stun::MessageBuilder::new(
            turn::message_type(turn::METHOD_DATA, turn::CLASS_INDICATION),
            &txid,
        )
        .attribute(
            turn::ATTR_XOR_PEER_ADDRESS,
            &turn::xor_address_value(peer, &txid),
        )
        .attribute(turn::ATTR_DATA, data)
        .finish(None, false)
    }

    /// A distinct transaction id for each Data indication (indications are uncorrelated, RFC 5389 §6).
    fn next_indication_txid(&mut self) -> [u8; 12] {
        self.indication_counter = self.indication_counter.wrapping_add(1);
        let mut txid = [0u8; 12];
        txid[4..12].copy_from_slice(&self.indication_counter.to_be_bytes());
        txid
    }

    /// The lifetime to grant: the requested value (or the default) clamped to `[1, max_lifetime]`.
    fn granted_lifetime(&self, message: &StunMessage) -> u32 {
        turn::lifetime(message)
            .unwrap_or(self.config.default_lifetime)
            .min(self.config.max_lifetime)
            .max(1)
    }

    /// The address to advertise in XOR-RELAYED-ADDRESS: the configured public IP (keeping the
    /// datapath-assigned port), or the relay socket's own address when none is configured.
    fn advertised_relay_address(&self, relay: &Endpoint) -> SocketAddr {
        match self.config.relay_address {
            Some(ip) => SocketAddr::new(ip, relay.local_addr.port()),
            None => relay.local_addr,
        }
    }

    /// Whether one more allocation for `username`, from the client in `five_tuple`, would pass a
    /// quota: the per-credential one, the per-client-IP one or the node total (RFC 8656 §7.2).
    fn over_allocation_quota(&self, username: &str, five_tuple: &FiveTuple) -> bool {
        let credential = self.quota.get(username).copied().unwrap_or(0);
        if credential >= self.config.max_allocations_per_user {
            return true;
        }
        if let Some(cap) = self.config.max_allocations_per_client {
            if self
                .client_quota
                .get(&client_ip(five_tuple))
                .copied()
                .unwrap_or(0)
                >= cap
            {
                return true;
            }
        }
        self.config
            .max_allocations
            .is_some_and(|cap| self.allocations.len() >= cap)
    }

    /// End an allocation that would relay past the per-allocation byte cap: the datagram is dropped,
    /// the allocation is freed through the one removal path, and the event is counted and logged.
    /// RFC 8656 has no server-initiated termination message, so the client learns of it as a 437
    /// Allocation Mismatch on its next request (§7.3).
    async fn end_over_byte_cap(&mut self, five_tuple: &FiveTuple) {
        self.metrics.refused(RefusalReason::ByteCap);
        tracing::warn!(
            client = %five_tuple.client,
            cap = ?self.config.max_bytes_per_allocation,
            "TURN allocation ended: it would relay past the per-allocation byte cap"
        );
        self.delete_allocation(five_tuple).await;
    }

    /// Whether relaying `additional` bytes stays within the per-allocation bandwidth cap (R6).
    fn within_budget(&self, five_tuple: &FiveTuple, additional: usize) -> bool {
        match self.config.max_bytes_per_allocation {
            None => true,
            Some(cap) => self
                .allocations
                .get(five_tuple)
                .is_some_and(|allocation| allocation.bytes_relayed + additional as u64 <= cap),
        }
    }

    /// Tear down an allocation: free its relay endpoint and quota slot.
    async fn delete_allocation(&mut self, five_tuple: &FiveTuple) {
        if let Some(allocation) = self.allocations.swap_remove(five_tuple) {
            self.relay_index.remove(&allocation.relay.id);
            self.datapath.remove_endpoint(allocation.relay.id).await;
            self.metrics.allocation_closed(five_tuple.transport);
            // Withdraw every fast-path channel route this allocation installed.
            if five_tuple.transport == TransportProtocol::Udp {
                for (channel, binding) in &allocation.channels {
                    self.fast_path.remove_channel(ChannelRoute {
                        channel: *channel,
                        client: five_tuple.client,
                        listener: five_tuple.server,
                        peer: binding.peer,
                        relay: allocation.relay.local_addr,
                    });
                }
            }
            if let Some(count) = self.quota.get_mut(&allocation.username) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.quota.remove(&allocation.username);
                }
            }
            let client = client_ip(five_tuple);
            if let Some(count) = self.client_quota.get_mut(&client) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.client_quota.remove(&client);
                }
            }
            tracing::debug!(client = %five_tuple.client, "TURN allocation freed");
        }
    }

    /// Sweep expired permissions, channels, and allocations against the logical clock (RFC 5766
    /// §6.2/§8/§11; the TURN analogue of the media-timeout reaper).
    async fn reap(&mut self) {
        let now = self.datapath.now_ticks();
        let mut expired_allocations = Vec::new();
        let mut withdrawn_channels = Vec::new();
        for (five_tuple, allocation) in &mut self.allocations {
            allocation.permissions.retain(|_ip, expiry| *expiry > now);
            let dead: Vec<u16> = allocation
                .channels
                .iter()
                .filter(|(_, binding)| binding.expires_at <= now)
                .map(|(channel, _)| *channel)
                .collect();
            for channel in dead {
                if let Some(binding) = allocation.channels.swap_remove(&channel) {
                    allocation.peer_to_channel.remove(&binding.peer);
                    if five_tuple.transport == TransportProtocol::Udp {
                        withdrawn_channels.push(ChannelRoute {
                            channel,
                            client: five_tuple.client,
                            listener: five_tuple.server,
                            peer: binding.peer,
                            relay: allocation.relay.local_addr,
                        });
                    }
                }
            }
            if allocation.expires_at <= now {
                expired_allocations.push(*five_tuple);
            }
        }
        for route in withdrawn_channels {
            self.fast_path.remove_channel(route);
        }
        for five_tuple in expired_allocations {
            self.delete_allocation(&five_tuple).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::client_ip;
    use crate::{FiveTuple, TransportProtocol};

    fn five_tuple(client: &str) -> FiveTuple {
        FiveTuple {
            client: client.parse().expect("client"),
            server: "192.0.2.1:3478".parse().expect("server"),
            transport: TransportProtocol::Udp,
            connection: 0,
        }
    }

    #[test]
    fn the_client_quota_key_is_the_canonical_ip_without_the_port() {
        assert_eq!(
            client_ip(&five_tuple("198.51.100.7:40000")),
            client_ip(&five_tuple("198.51.100.7:40001"))
        );
        assert_eq!(
            client_ip(&five_tuple("[::ffff:198.51.100.7]:40000")),
            client_ip(&five_tuple("198.51.100.7:40000"))
        );
        assert_ne!(
            client_ip(&five_tuple("198.51.100.7:40000")),
            client_ip(&five_tuple("198.51.100.8:40000"))
        );
    }
}
