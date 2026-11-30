//! WebRTC data channels over the DTLS association: an SCTP association (RFC 9260) carried as DTLS
//! application data (RFC 8261), with the Data Channel Establishment Protocol (RFC 8832) on top and
//! the channel semantics of RFC 8831.
//!
//! [`DataChannelHost`] is sans-I/O like [`crate::DtlsSession`]: it owns no socket, reads no clock and
//! spawns no task. The caller feeds it the SCTP packets a DTLS session surfaced
//! ([`crate::DtlsEvent::ApplicationData`]) through [`DataChannelHost::handle_packet`], writes the
//! packets it drains from [`DataChannelHost::poll_transmit`] back as DTLS application data
//! ([`crate::DtlsSession::write_application_data`]), and arms one timer from
//! [`DataChannelHost::poll_timeout`]. After **every** call that advances it the caller drains
//! `poll_transmit` again and recomputes the deadline. Every `now` is the caller's clock: the rate
//! limiter reads no other.
//!
//! # Who opens the association
//!
//! RFC 8841 §6 leaves the SCTP INIT to either side once the DTLS association is up, and browsers
//! may initiate it (whichever DTLS role they ended up with), so a host always *accepts* an INIT. It also
//! initiates one itself ([`DataChannelHost::start`]) once the DTLS association is keyed, so the
//! association comes up whether or not the peer sends an INIT. The SCTP stack does not resolve two
//! crossing INITs (RFC 9260 §5.2), so the tie is broken by DTLS role: the server yields to the
//! client's INIT and the client ignores the server's. Channels the peer opens (RFC 8832 §6: a
//! DATA_CHANNEL_OPEN on a stream) are accepted whatever their label, provided the stream identifier
//! has the peer's parity (RFC 8832 §6: the DTLS client uses even identifiers, the server odd).
//!
//! # What a message is
//!
//! Each complete SCTP user message on an open channel surfaces as one
//! [`DataChannelEvent::Message`], tagged binary or string by its payload protocol identifier
//! (RFC 8831 §8). [`DataChannelLimits`] bound what a peer may send: a message over the size limit or
//! past the rate limit is counted and its channel closed, never delivered.
//!
//! # Closing
//!
//! A channel closes by resetting its SCTP stream in both directions (RFC 8831 §6.7) with the RFC 6525
//! Outgoing SSN Reset Request. [`DataChannelHost::close_channel`] sends ours; the peer's stack answers
//! with its own, and only then is the stream identifier free for reuse. A reset from the peer closes
//! the channel the same way. Every channel that was reported open is reported closed exactly once
//! ([`DataChannelEvent::ChannelClosed`]), whatever the cause, including loss of the association.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use rtc_datachannel::message::message_channel_ack::DataChannelAck;
use rtc_datachannel::message::message_channel_open::{
    ChannelType, DataChannelOpen, CHANNEL_PRIORITY_NORMAL,
};
use rtc_datachannel::message::Message;
use rtc_sctp::{
    max_payload_size_for_mtu, Association, AssociationHandle, ClientConfig, DatagramEvent,
    Endpoint, EndpointConfig, Event, Payload, PayloadProtocolIdentifier, ServerConfig, StreamEvent,
    TransportConfig,
};
use rtc_shared::marshal::{Marshal, Unmarshal};
use rtc_shared::TransportProtocol;

use crate::DtlsRole;

/// The default for [`DataChannelLimits::max_message_size`], and the `a=max-message-size` the engine
/// advertises (RFC 8841 §5). A floor message is a few dozen octets; the bound only keeps a hostile
/// (but DTLS-authenticated) peer from making the engine reassemble megabytes.
pub const MAX_MESSAGE_SIZE: usize = 65_536;

/// What a peer's absent `a=max-message-size` means (RFC 8841 §6.1: 64 KiB). It bounds what **we**
/// send to a peer that said nothing, and is independent of the limit we accept
/// ([`DataChannelLimits::max_message_size`], which an operator may change).
pub const PEER_DEFAULT_MAX_MESSAGE_SIZE: usize = 65_536;

/// The smallest `max_message_size` a limit may carry: the room a DATA_CHANNEL_OPEN with a long label
/// and protocol needs (RFC 8832 §5.1: two 16-bit lengths, each up to 65 535 octets in theory, a few
/// hundred in practice) plus a usable control message. Below it a channel could not even open.
pub const MIN_CONFIGURABLE_MESSAGE_SIZE: usize = 1024;

/// The largest `max_message_size` a limit may carry. The SCTP receive window is twice it and a
/// message is reassembled in memory before it is delivered, so this bounds what one authenticated
/// peer can make the engine hold (RFC 8841 §6.1 lets a peer ask for no bound; we never grant that).
pub const MAX_CONFIGURABLE_MESSAGE_SIZE: usize = 16 * 1024 * 1024;

/// RFC 8841 §5: the SCTP port both ends use inside the DTLS association. The SCTP
/// stack here keys an association by address pair only, so the number is purely what the SDP's
/// `a=sctp-port` signals and the SCTP common header carries.
const SCTP_PORT: u16 = 5000;

/// The association's fixed identity, as in [`crate::DtlsSession`]: documentation addresses
/// (RFC 5737), never routed. The DTLS association is the only transport, so there is no real address.
const LOCAL: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), SCTP_PORT);
const REMOTE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), SCTP_PORT);

/// The largest SCTP packet the host emits, in octets, so that the DTLS record carrying it stays within
/// about 1200 octets (a conservative path MTU, as browsers use): RFC 8261 §5 puts each SCTP packet in
/// one DTLS record, and a record is the SCTP packet plus 13 (header) + 8 (explicit nonce) + 16 (tag)
/// octets of DTLS 1.2 AES-GCM overhead, 37 in all. 1160 + 37 = 1197. RFC 8261 §5 also forbids relying
/// on IP fragmentation, and `a=max-message-size` is a separate thing: a larger message is fragmented
/// into DATA chunks (RFC 9260 §6.9), each packet within this bound.
pub const SCTP_PACKET_MTU: u32 = 1160;

/// The smallest receive window advertised (RFC 9260 §3.3.2: `a_rwnd` of at least 1500), with room for a
/// few full packets.
const MIN_RECEIVE_WINDOW: u32 = 8 * 1024;

/// One token of the rate limiter, in the bucket's fixed-point unit: tokens are counted in
/// nanotokens so that `elapsed nanoseconds x rate per second` credits exactly, with no per-step
/// truncation to lose a slow refill.
const TOKEN: u128 = 1_000_000_000;

/// What a peer may do to one host, set when the host is built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataChannelLimits {
    /// The largest SCTP user message accepted or sent (RFC 8841 §5 `a=max-message-size`).
    pub max_message_size: usize,
    /// Sustained inbound messages per second on one channel. `0` allows only the burst.
    pub max_messages_per_second: u32,
    /// Messages one channel may receive back to back before the rate applies (the token bucket's
    /// capacity). `0` is treated as `1`.
    pub burst: u32,
}

/// Why a [`DataChannelLimits`] is refused ([`DataChannelLimits::validate`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DataChannelLimitsError {
    /// `max_message_size` is outside `MIN_CONFIGURABLE_MESSAGE_SIZE..=MAX_CONFIGURABLE_MESSAGE_SIZE`.
    #[error(
        "the data channel message size limit is {value}; it must be between \
         {MIN_CONFIGURABLE_MESSAGE_SIZE} and {MAX_CONFIGURABLE_MESSAGE_SIZE} bytes"
    )]
    MessageSize {
        /// The value given.
        value: usize,
    },
    /// `max_messages_per_second` is zero: a channel could never receive past its burst.
    #[error("the data channel message rate must be at least 1 message per second")]
    MessagesPerSecond,
    /// `burst` is zero: a channel could not receive a single message.
    #[error("the data channel burst must be at least 1 message")]
    Burst,
}

impl DataChannelLimits {
    /// Refuse a zero or nonsensical limit, so a bad configuration is a fatal start and never a
    /// channel that cannot receive (a zero rate or burst) or that reassembles without bound.
    ///
    /// # Errors
    /// The first limit out of range ([`DataChannelLimitsError`]).
    pub fn validate(&self) -> Result<(), DataChannelLimitsError> {
        if !(MIN_CONFIGURABLE_MESSAGE_SIZE..=MAX_CONFIGURABLE_MESSAGE_SIZE)
            .contains(&self.max_message_size)
        {
            return Err(DataChannelLimitsError::MessageSize {
                value: self.max_message_size,
            });
        }
        if self.max_messages_per_second == 0 {
            return Err(DataChannelLimitsError::MessagesPerSecond);
        }
        if self.burst == 0 {
            return Err(DataChannelLimitsError::Burst);
        }
        Ok(())
    }
}

impl Default for DataChannelLimits {
    /// Generous for control traffic: 64 KiB messages, 10 000 per second per channel, bursts of 2 000.
    /// A floor channel sends a handful of messages a second, so these change nothing for it.
    fn default() -> Self {
        Self {
            max_message_size: MAX_MESSAGE_SIZE,
            max_messages_per_second: 10_000,
            burst: 2_000,
        }
    }
}

/// A token bucket driven only by the `now` it is given, so tests step it deterministically.
#[derive(Debug)]
struct TokenBucket {
    nanotokens: u128,
    /// `None` until the first [`Self::take`]: a channel the SDP negotiated is registered with no
    /// clock to hand.
    last: Option<Instant>,
}

impl TokenBucket {
    fn new(burst: u32, now: Instant) -> Self {
        Self {
            nanotokens: u128::from(burst.max(1)) * TOKEN,
            last: Some(now),
        }
    }

    /// A full bucket whose clock starts at the first [`Self::take`].
    fn unstarted(burst: u32) -> Self {
        Self {
            nanotokens: u128::from(burst.max(1)) * TOKEN,
            last: None,
        }
    }

    /// Take one token, first crediting the time since the last call at `rate` tokens per second up to
    /// `burst`. `false` when the bucket is empty.
    fn take(&mut self, now: Instant, rate: u32, burst: u32) -> bool {
        let last = self.last.unwrap_or(now);
        let elapsed = now.saturating_duration_since(last).as_nanos();
        self.last = Some(last.max(now));
        let capacity = u128::from(burst.max(1)) * TOKEN;
        self.nanotokens = (self.nanotokens + elapsed * u128::from(rate)).min(capacity);
        if self.nanotokens >= TOKEN {
            self.nanotokens -= TOKEN;
            true
        } else {
            false
        }
    }
}

/// Errors from a data channel operation.
#[derive(Debug, thiserror::Error)]
pub enum DataChannelError {
    /// The SCTP association is not established yet (or is gone).
    #[error("the SCTP association is not established")]
    NotConnected,
    /// No open data channel has this SCTP stream identifier.
    #[error("no open data channel on stream {0}")]
    UnknownChannel(u16),
    /// The message is longer than the host's [`DataChannelLimits::max_message_size`].
    #[error("message of {length} bytes exceeds the {limit} byte limit")]
    TooLarge {
        /// The offending length.
        length: usize,
        /// The limit it broke.
        limit: usize,
    },
    /// The SCTP stack refused the operation.
    #[error("SCTP: {0}")]
    Sctp(String),
}

/// Why a channel closed.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelCloseReason {
    /// We closed it ([`DataChannelHost::close_channel`]).
    Local,
    /// The peer reset the stream (RFC 8831 §6.7).
    Peer,
    /// The consumer could not keep up, so the channel was reset rather than a message dropped
    /// silently ([`DataChannelHost::close_channel_because`]).
    Overflow,
    /// The peer sent faster than [`DataChannelLimits::max_messages_per_second`] allows.
    Rate,
    /// The peer sent a message over [`DataChannelLimits::max_message_size`].
    TooLarge,
    /// The SCTP association failed or was aborted, which ends every channel on it.
    AssociationLost,
}

/// What a host reports to its caller.
#[non_exhaustive]
#[derive(Debug, PartialEq, Eq)]
pub enum DataChannelEvent {
    /// The SCTP association is established (RFC 9260 §5.1).
    Connected,
    /// A channel is open: the peer's DATA_CHANNEL_OPEN was accepted and acknowledged, or the peer
    /// acknowledged ours (RFC 8832 §6).
    ChannelOpened {
        /// The SCTP stream identifier.
        stream_id: u16,
        /// The channel label (RFC 8832 §5.1), UTF-8.
        label: String,
        /// The channel's sub-protocol (RFC 8832 §5.1), UTF-8; empty when none was given.
        protocol: String,
    },
    /// One complete user message on an open channel.
    Message {
        /// The SCTP stream identifier.
        stream_id: u16,
        /// Whether the payload protocol identifier says binary (RFC 8831 §8); `false` is a string.
        binary: bool,
        /// The message bytes (empty for the empty-message identifiers).
        data: Bytes,
    },
    /// A channel that was reported open is closed. Raised exactly once per channel, whatever the
    /// cause, and before [`Self::Lost`] when the association itself failed.
    ChannelClosed {
        /// The SCTP stream identifier. It is reusable once both directions have reset.
        stream_id: u16,
        /// The label the channel was opened with.
        label: String,
        /// Why it closed.
        reason: ChannelCloseReason,
    },
    /// The association failed or was closed by the peer; the host is dead.
    Lost,
}

/// What a host dropped, by cause. The caller logs a counter that moves (this crate has no logger).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DataChannelCounters {
    /// User messages on a stream that never completed a DATA_CHANNEL_OPEN.
    pub unopened_stream: u64,
    /// DATA_CHANNEL_OPEN or other DCEP messages that did not parse, or carried a non-UTF-8 label.
    pub malformed_dcep: u64,
    /// Messages longer than [`DataChannelLimits::max_message_size`].
    pub oversize: u64,
    /// User messages with a payload protocol identifier RFC 8831 §8 does not define.
    pub unknown_protocol_identifier: u64,
    /// Offers of a second SCTP association on the one DTLS association.
    pub extra_associations: u64,
    /// DATA_CHANNEL_ACKs the SCTP stack would not queue.
    pub unsent_acknowledgements: u64,
    /// DATA_CHANNEL_OPENs on a stream identifier of our own parity (RFC 8832 §6).
    pub parity_violation: u64,
    /// Messages past [`DataChannelLimits::max_messages_per_second`].
    pub rate_limited: u64,
    /// DATA_CHANNEL_OPENs on a stream the SDP already negotiated (RFC 8864 §6.5): ignored, never a
    /// reopen.
    pub open_on_negotiated_stream: u64,
}

#[derive(Debug)]
enum ChannelState {
    /// We sent a DATA_CHANNEL_OPEN and wait for the ACK.
    Pending { label: String, protocol: String },
    /// Open both ways.
    Open { label: String, bucket: TokenBucket },
    /// A limit closed the channel (already reported) but messages the peer sent before it saw the
    /// close may still be queued. They are read and discarded first, because the SCTP stack defers the
    /// peer's answering reset while the stream holds unread messages and only retries it from a read,
    /// which `Stream::close` (what sends our reset) switches off. The reset goes out once the queue is
    /// empty.
    Draining,
    /// We reset our direction (or are refusing the channel) and wait for the peer's reset; the
    /// identifier is not reusable until it arrives (RFC 8831 §6.7).
    Closing,
    /// Both sides have reset, but our own RE-CONFIG answering the peer's reset (RFC 6525 §5.2.2) is not
    /// acknowledged yet. A retransmission of it could still reset a stream reopened on this identifier,
    /// so the identifier stays held. `rsn` is that request's sequence number once it has been seen on
    /// the wire.
    Answering { rsn: Option<u32> },
}

/// What the peer signalled of its end of the SCTP association (RFC 8841 §5.1, §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerSctp {
    /// The peer's `a=sctp-port`. `0` is the peer closing (or never establishing) the association
    /// (RFC 8841 §9.3, §10.3): nothing is started and nothing is read. Any other value must be 5000:
    /// the SCTP stack (`rtc-sctp` 0.21.1) fixes both ports of an association it initiates at 5000,
    /// so a peer on another port cannot be sent an INIT, and the engine refuses such an offer.
    pub port: u16,
    /// The largest message the peer accepts (`a=max-message-size`, RFC 8841 §6): `None` is `0` on the
    /// wire, a peer that handles messages of any size. An absent attribute is 64 KiB (§6.1), which
    /// is [`PeerSctp::default`]. A larger message is never sent (§6.1: MUST NOT).
    pub max_message_size: Option<usize>,
}

impl Default for PeerSctp {
    /// A peer on the port every WebRTC endpoint uses (RFC 8831 §6.2) that said nothing of its message
    /// size.
    fn default() -> Self {
        Self {
            port: SCTP_PORT,
            max_message_size: Some(PEER_DEFAULT_MAX_MESSAGE_SIZE),
        }
    }
}

/// One SCTP association and its data channels.
pub struct DataChannelHost {
    role: DtlsRole,
    peer: PeerSctp,
    limits: DataChannelLimits,
    endpoint: Endpoint,
    handle: Option<AssociationHandle>,
    association: Option<Association>,
    channels: HashMap<u16, ChannelState>,
    /// Negotiated channels not yet reported as [`DataChannelEvent::ChannelOpened`]: they are reported
    /// once the association is up.
    unannounced: Vec<(u16, String)>,
    /// Streams the SDP mapped (RFC 8864): a DATA_CHANNEL_OPEN on one is ignored, whatever state it is in.
    negotiated: HashSet<u16>,
    /// Packets drained from the association, not yet handed out.
    outbox: VecDeque<Bytes>,
    connected: bool,
    lost: bool,
    counters: DataChannelCounters,
}

impl DataChannelHost {
    /// A host for the DTLS `role` with the default [`DataChannelLimits`]. It accepts an inbound INIT
    /// whatever the role; a client also initiates through [`Self::start`].
    #[must_use]
    pub fn new(role: DtlsRole) -> Self {
        Self::with_limits(role, DataChannelLimits::default())
    }

    /// As [`Self::new`] with explicit `limits`.
    #[must_use]
    pub fn with_limits(role: DtlsRole, limits: DataChannelLimits) -> Self {
        Self::with_peer(role, limits, PeerSctp::default())
    }

    /// As [`Self::with_limits`], toward a peer whose SCTP port and message size were signalled.
    #[must_use]
    pub fn with_peer(role: DtlsRole, limits: DataChannelLimits, peer: PeerSctp) -> Self {
        let transport = Self::transport(&limits);
        let mut endpoint_config = EndpointConfig::default();
        endpoint_config.max_payload_size(max_payload_size_for_mtu(SCTP_PACKET_MTU));
        Self {
            role,
            peer,
            limits,
            endpoint: Endpoint::new(
                LOCAL,
                TransportProtocol::UDP,
                Arc::new(endpoint_config),
                Some(Arc::new(ServerConfig::new(transport))),
            ),
            handle: None,
            association: None,
            channels: HashMap::new(),
            unannounced: Vec::new(),
            negotiated: HashSet::new(),
            outbox: VecDeque::new(),
            connected: false,
            lost: false,
            counters: DataChannelCounters::default(),
        }
    }

    fn transport(limits: &DataChannelLimits) -> TransportConfig {
        // The receive window advertised to the peer (RFC 9260 §3.3.2 `a_rwnd`): two messages' worth,
        // so one slow reader cannot pin memory.
        // RFC 9260 §3.3.2 forbids an INIT with a_rwnd under 1500, so a tiny message limit is floored.
        let window = u32::try_from(limits.max_message_size.saturating_mul(2))
            .unwrap_or(u32::MAX)
            .max(MIN_RECEIVE_WINDOW);
        TransportConfig::default()
            .with_sctp_port(SCTP_PORT)
            .with_max_message_size(u32::try_from(limits.max_message_size).unwrap_or(u32::MAX))
            .with_max_receive_buffer_size(window)
    }

    /// The peer's current message-size bound (`a=max-message-size`), changed by a subsequent offer
    /// that keeps the SCTP association (RFC 8841 §9.3).
    pub fn set_peer_max_message_size(&mut self, max_message_size: Option<usize>) {
        self.peer.max_message_size = max_message_size;
    }

    /// The limits this host enforces.
    #[must_use]
    pub fn limits(&self) -> DataChannelLimits {
        self.limits
    }

    /// Send the SCTP INIT (RFC 9260 §5.1), whatever the DTLS role. Idempotent, and a no-op once the
    /// peer's INIT has created the association.
    ///
    /// # Errors
    /// [`DataChannelError::Sctp`] when the SCTP stack cannot start the association.
    pub fn start(&mut self, now: Instant) -> Result<(), DataChannelError> {
        // RFC 8841 §9.3: a peer port of zero is no association.
        if self.association.is_some() || self.lost || self.peer.port == 0 {
            return Ok(());
        }
        let (handle, association) = self
            .endpoint
            .connect(
                now,
                ClientConfig::new(Self::transport(&self.limits)),
                REMOTE,
            )
            .map_err(|error| DataChannelError::Sctp(error.to_string()))?;
        self.handle = Some(handle);
        self.association = Some(association);
        Ok(())
    }

    /// Feed one SCTP packet from the DTLS association and report what it produced. Drain
    /// [`Self::poll_transmit`] afterwards.
    pub fn handle_packet(&mut self, now: Instant, packet: &[u8]) -> Vec<DataChannelEvent> {
        let mut events = Vec::new();
        if self.lost || self.peer.port == 0 {
            return events;
        }
        self.note_inbound(packet);
        if let Some((handle, event)) =
            self.endpoint
                .handle(now, REMOTE, None, Bytes::copy_from_slice(packet))
        {
            match event {
                DatagramEvent::NewAssociation(association) => {
                    // A peer INIT. With no association of ours it is simply accepted. If both ends
                    // sent an INIT at once the stack does not resolve the collision (RFC 9260 §5.2),
                    // so the tie is broken by DTLS role: the server abandons its own unconnected
                    // attempt for the client's, and the client ignores the server's INIT, which
                    // leaves exactly the client-initiated association.
                    let yield_to_peer = self.association.is_none()
                        || (self.role == DtlsRole::Server && !self.connected);
                    if yield_to_peer {
                        self.handle = Some(handle);
                        self.association = Some(association);
                    } else {
                        self.counters.extra_associations += 1;
                    }
                }
                DatagramEvent::AssociationEvent(event) => {
                    if let Some(association) = self.association.as_mut() {
                        association.handle_event(event);
                    }
                }
                _ => {}
            }
        }
        self.pump(now, &mut events);
        events
    }

    /// The next SCTP packet to send to the peer (as DTLS application data), if any.
    pub fn poll_transmit(&mut self, now: Instant) -> Option<Bytes> {
        if self.outbox.is_empty() {
            self.drain_association(now);
        }
        self.outbox.pop_front()
    }

    /// Move everything the association has queued into the outbox, noting the RE-CONFIG requests that
    /// answer a peer's reset so their acknowledgement can be recognised.
    fn drain_association(&mut self, now: Instant) {
        let Some(association) = self.association.as_mut() else {
            return;
        };
        let mut sent = Vec::new();
        while let Some(transmit) = association.poll_transmit(now) {
            if let Payload::RawEncode(packets) = transmit.message {
                sent.extend(packets);
            }
        }
        for packet in &sent {
            for parameter in reconfig_parameters(packet) {
                if let ReconfigParameter::OutgoingReset { sequence, streams } = parameter {
                    for stream_id in streams {
                        if let Some(ChannelState::Answering { rsn }) =
                            self.channels.get_mut(&stream_id)
                        {
                            rsn.get_or_insert(sequence);
                        }
                    }
                }
            }
        }
        self.outbox.extend(sent);
    }

    /// RFC 6525 §4.2: a Re-configuration Response for one of our requests. Success (performed, or
    /// nothing to do) completes the answer for the streams that request named; any other result leaves
    /// them held, as the stack retransmits the request.
    fn note_inbound(&mut self, packet: &[u8]) {
        for parameter in reconfig_parameters(packet) {
            if let ReconfigParameter::Response { sequence, result } = parameter {
                if result > 1 {
                    continue;
                }
                self.channels.retain(|_, state| {
                    !matches!(state, ChannelState::Answering { rsn: Some(rsn) } if *rsn == sequence)
                });
            }
        }
    }

    /// When the association next needs [`Self::handle_timeout`], or `None` when no timer is pending.
    #[must_use]
    pub fn poll_timeout(&self) -> Option<Instant> {
        if !self.outbox.is_empty() {
            return None;
        }
        self.association.as_ref()?.poll_timeout()
    }

    /// Fire the association's timer (RFC 9260 §6.3 retransmission, §8.3 heartbeat). Drain
    /// [`Self::poll_transmit`] afterwards.
    pub fn handle_timeout(&mut self, now: Instant) -> Vec<DataChannelEvent> {
        let mut events = Vec::new();
        if let Some(association) = self.association.as_mut() {
            association.handle_timeout(now);
        }
        self.pump(now, &mut events);
        events
    }

    /// Whether the SCTP association is established.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.connected && !self.lost
    }

    /// Whether the association failed or was closed; the host is dead then.
    #[must_use]
    pub fn is_lost(&self) -> bool {
        self.lost
    }

    /// Whether `stream_id` is an open channel.
    #[must_use]
    pub fn is_open(&self, stream_id: u16) -> bool {
        matches!(
            self.channels.get(&stream_id),
            Some(ChannelState::Open { .. })
        )
    }

    /// Register a channel the SDP negotiated (RFC 8864 `a=dcmap`, §6.5): `stream_id` is open without a
    /// DATA_CHANNEL_OPEN, user messages on it are delivered, and [`Self::send`] writes to it, as soon
    /// as the association is up. [`DataChannelEvent::ChannelOpened`] with `label` (and no sub-protocol)
    /// is reported then (on the next call that advances the host when the association is already up),
    /// and the caller binds it as it binds a DCEP channel. The stream is ordered and reliable, as
    /// DCEP's default (RFC 8832 §5.1). A DATA_CHANNEL_OPEN on it is ignored and counted
    /// ([`DataChannelCounters::open_on_negotiated_stream`]), never a reopen. A stream already open
    /// (by DCEP) is left as it is.
    pub fn negotiate_channel(&mut self, stream_id: u16, label: &str) {
        if self.channels.contains_key(&stream_id) || !self.negotiated.insert(stream_id) {
            return;
        }
        self.channels.insert(
            stream_id,
            ChannelState::Open {
                label: label.to_owned(),
                bucket: TokenBucket::unstarted(self.limits.burst),
            },
        );
        self.unannounced.push((stream_id, label.to_owned()));
    }

    /// What this host dropped so far.
    #[must_use]
    pub fn counters(&self) -> DataChannelCounters {
        self.counters
    }

    /// Open a channel labelled `label` (RFC 8832 §5.1: reliable, ordered). The stream identifier
    /// follows RFC 8832 §6: even for the DTLS client, odd for the server, and never one still closing.
    /// The channel is usable once [`DataChannelEvent::ChannelOpened`] reports the peer's ACK.
    ///
    /// # Errors
    /// [`DataChannelError::NotConnected`] before the association is up, or the SCTP stack's refusal.
    pub fn open_channel(&mut self, now: Instant, label: &str) -> Result<u16, DataChannelError> {
        self.open_channel_with_protocol(now, label, "")
    }

    /// As [`Self::open_channel`], naming the channel's sub-protocol (RFC 8832 §5.1, UTF-8; empty for
    /// none). The peer reports it in its [`DataChannelEvent::ChannelOpened`], and so do we on the ACK.
    ///
    /// # Errors
    /// As [`Self::open_channel`].
    pub fn open_channel_with_protocol(
        &mut self,
        now: Instant,
        label: &str,
        protocol: &str,
    ) -> Result<u16, DataChannelError> {
        if !self.is_connected() {
            return Err(DataChannelError::NotConnected);
        }
        let first: u16 = if self.role == DtlsRole::Client { 0 } else { 1 };
        let stream_id = (0..=u16::MAX / 2)
            .map(|index| first + index * 2)
            .find(|candidate| !self.channels.contains_key(candidate))
            .ok_or_else(|| DataChannelError::Sctp("no free stream identifier".to_owned()))?;
        let open = Message::DataChannelOpen(DataChannelOpen {
            channel_type: ChannelType::Reliable,
            priority: CHANNEL_PRIORITY_NORMAL,
            reliability_parameter: 0,
            label: label.as_bytes().to_vec(),
            protocol: protocol.as_bytes().to_vec(),
        })
        .marshal()
        .map_err(|error| DataChannelError::Sctp(error.to_string()))?;
        let association = self
            .association
            .as_mut()
            .ok_or(DataChannelError::NotConnected)?;
        let mut stream = association
            .open_stream(stream_id, PayloadProtocolIdentifier::Binary)
            .map_err(|error| DataChannelError::Sctp(error.to_string()))?;
        stream
            .write_sctp(
                now,
                &Bytes::from(open.to_vec()),
                PayloadProtocolIdentifier::Dcep,
            )
            .map_err(|error| DataChannelError::Sctp(error.to_string()))?;
        self.channels.insert(
            stream_id,
            ChannelState::Pending {
                label: label.to_owned(),
                protocol: protocol.to_owned(),
            },
        );
        Ok(stream_id)
    }

    /// Close an open channel (RFC 8831 §6.7): reset our direction of the stream with an RFC 6525
    /// Outgoing SSN Reset Request. The peer's stack answers by resetting its own direction, and only
    /// then is the identifier reusable. Returns the [`DataChannelEvent::ChannelClosed`] (reason
    /// [`ChannelCloseReason::Local`]) for the caller to report; the peer's answering reset raises no
    /// second one. Drain [`Self::poll_transmit`] afterwards.
    ///
    /// # Errors
    /// [`DataChannelError::UnknownChannel`] when the channel is not open, or the SCTP stack's refusal.
    pub fn close_channel(
        &mut self,
        now: Instant,
        stream_id: u16,
    ) -> Result<DataChannelEvent, DataChannelError> {
        self.close_channel_because(now, stream_id, ChannelCloseReason::Local)
    }

    /// As [`Self::close_channel`], naming the `reason` the caller reports, for a consumer that closes a
    /// channel for its own cause ([`ChannelCloseReason::Overflow`]).
    ///
    /// # Errors
    /// As [`Self::close_channel`].
    pub fn close_channel_because(
        &mut self,
        now: Instant,
        stream_id: u16,
        reason: ChannelCloseReason,
    ) -> Result<DataChannelEvent, DataChannelError> {
        let Some(label) = self.open_label(stream_id) else {
            return Err(DataChannelError::UnknownChannel(stream_id));
        };
        self.reset_stream(now, stream_id)?;
        self.channels.insert(stream_id, ChannelState::Closing);
        Ok(DataChannelEvent::ChannelClosed {
            stream_id,
            label,
            reason,
        })
    }

    fn open_label(&self, stream_id: u16) -> Option<String> {
        match self.channels.get(&stream_id) {
            Some(ChannelState::Open { label, .. }) => Some(label.clone()),
            _ => None,
        }
    }

    /// Queue our RFC 6525 reset of `stream_id`.
    fn reset_stream(&mut self, now: Instant, stream_id: u16) -> Result<(), DataChannelError> {
        let association = self
            .association
            .as_mut()
            .ok_or(DataChannelError::NotConnected)?;
        association
            .stream(stream_id)
            .and_then(|mut stream| stream.close(now))
            .map_err(|error| DataChannelError::Sctp(error.to_string()))
    }

    /// Send one message on an open channel (RFC 8831 §6.6: one SCTP user message). Drain
    /// [`Self::poll_transmit`] afterwards.
    ///
    /// # Errors
    /// [`DataChannelError`] for a channel that is not open, a message over the host's size limit, or
    /// the SCTP stack's refusal.
    pub fn send(
        &mut self,
        now: Instant,
        stream_id: u16,
        binary: bool,
        data: &Bytes,
    ) -> Result<(), DataChannelError> {
        if !self.is_connected() {
            return Err(DataChannelError::NotConnected);
        }
        if !self.is_open(stream_id) {
            return Err(DataChannelError::UnknownChannel(stream_id));
        }
        // RFC 8841 §6.1: never a message past what the peer said it accepts, nor past our own bound.
        let limit = self
            .peer
            .max_message_size
            .map_or(self.limits.max_message_size, |peer| {
                peer.min(self.limits.max_message_size)
            });
        if data.len() > limit {
            return Err(DataChannelError::TooLarge {
                length: data.len(),
                limit,
            });
        }
        // RFC 8831 §6.6: SCTP cannot carry an empty user message, so an empty one travels as one
        // zero byte under the "empty" identifier, which the receiver reads back as empty.
        let (payload, identifier) = match (binary, data.is_empty()) {
            (true, false) => (data.clone(), PayloadProtocolIdentifier::Binary),
            (true, true) => (
                Bytes::from_static(&[0]),
                PayloadProtocolIdentifier::BinaryEmpty,
            ),
            (false, false) => (data.clone(), PayloadProtocolIdentifier::String),
            (false, true) => (
                Bytes::from_static(&[0]),
                PayloadProtocolIdentifier::StringEmpty,
            ),
        };
        let association = self
            .association
            .as_mut()
            .ok_or(DataChannelError::NotConnected)?;
        // A negotiated stream (RFC 8864 §6.5) exists on the association only once one side has used
        // it: the first send of this side opens it.
        let mut stream = match association.stream(stream_id) {
            Ok(stream) => stream,
            Err(_) => association
                .open_stream(stream_id, PayloadProtocolIdentifier::Binary)
                .map_err(|error| DataChannelError::Sctp(error.to_string()))?,
        };
        stream
            .write_sctp(now, &payload, identifier)
            .map(|_| ())
            .map_err(|error| DataChannelError::Sctp(error.to_string()))
    }

    /// Drain the association's events until it is quiet: accept new streams, read every readable one,
    /// and settle stream resets and loss. Reading can complete a reset the stack deferred until the
    /// application drained the stream, so one pass is not enough.
    fn pump(&mut self, now: Instant, events: &mut Vec<DataChannelEvent>) {
        loop {
            let mut readable: Vec<u16> = Vec::new();
            let mut resets: Vec<u16> = Vec::new();
            let mut failed = false;
            {
                let Some(association) = self.association.as_mut() else {
                    return;
                };
                while let Some(event) = association.poll() {
                    match event {
                        Event::Connected => {
                            if !self.connected {
                                self.connected = true;
                                events.push(DataChannelEvent::Connected);
                            }
                        }
                        Event::HandshakeFailed { .. } => failed = true,
                        // The stack reports a stream reset by the peer (RFC 6525) and the loss of the
                        // whole association with the same event, once per stream. Only the
                        // association's own state tells them apart.
                        Event::AssociationLost { id, .. } => resets.push(id),
                        Event::Stream(StreamEvent::Readable { id }) if !readable.contains(&id) => {
                            readable.push(id);
                        }
                        _ => {}
                    }
                }
                // Closed is also the state before the handshake starts, so only a finished
                // handshake that is now closed is a loss; a failed one reports `HandshakeFailed`.
                failed |= !association.is_handshaking() && association.is_closed();
                while let Some(event) = association.poll_endpoint_event() {
                    if let Some(handle) = self.handle {
                        self.endpoint.handle_event(handle, event);
                    }
                }
                while let Some(stream) = association.accept_stream() {
                    let id = stream.stream_identifier();
                    if !readable.contains(&id) {
                        readable.push(id);
                    }
                }
            }
            if failed {
                self.lose(events);
                return;
            }
            // RFC 8864 §6.5: a negotiated channel is open as soon as the association is.
            if self.connected {
                events.extend(self.unannounced.drain(..).map(|(stream_id, label)| {
                    DataChannelEvent::ChannelOpened {
                        stream_id,
                        label,
                        protocol: String::new(),
                    }
                }));
            }
            let quiet = readable.is_empty() && resets.is_empty();
            for stream_id in resets {
                self.peer_reset(now, stream_id, events);
            }
            for stream_id in readable {
                self.read_stream(now, stream_id, events);
            }
            if quiet {
                return;
            }
        }
    }

    /// The association is gone: report every open channel closed, then the loss.
    fn lose(&mut self, events: &mut Vec<DataChannelEvent>) {
        if self.lost {
            return;
        }
        self.lost = true;
        let mut open: Vec<u16> = self
            .channels
            .iter()
            .filter(|(_, state)| matches!(state, ChannelState::Open { .. }))
            .map(|(stream_id, _)| *stream_id)
            .collect();
        open.sort_unstable();
        for stream_id in open {
            if let Some(ChannelState::Open { label, .. }) = self.channels.remove(&stream_id) {
                events.push(DataChannelEvent::ChannelClosed {
                    stream_id,
                    label,
                    reason: ChannelCloseReason::AssociationLost,
                });
            }
        }
        self.channels.clear();
        events.push(DataChannelEvent::Lost);
    }

    /// RFC 6525: the peer reset `stream_id`. The stack performed it and queued our answering reset, which
    /// the peer has not acknowledged yet, so the identifier is held until it is (RFC 8831 §6.7: reuse
    /// only after both directions are reset). An open channel, or one of ours still awaiting its ACK, is reported closed once; one we were
    /// already closing is not reported again.
    fn peer_reset(&mut self, now: Instant, stream_id: u16, events: &mut Vec<DataChannelEvent>) {
        let Some(previous) = self
            .channels
            .insert(stream_id, ChannelState::Answering { rsn: None })
        else {
            self.channels.remove(&stream_id);
            return;
        };
        // A channel we proposed and the peer reset before acknowledging it is closed too: its owner
        // is tracking the open and has to be told it will never complete.
        if let ChannelState::Open { label, .. } | ChannelState::Pending { label, .. } = previous {
            events.push(DataChannelEvent::ChannelClosed {
                stream_id,
                label,
                reason: ChannelCloseReason::Peer,
            });
        }
        // The answer is in the association's queue: put it on the wire's queue now so its sequence
        // number is known. If it never shows up there is nothing to wait for.
        self.drain_association(now);
        if matches!(
            self.channels.get(&stream_id),
            Some(ChannelState::Answering { rsn: None })
        ) {
            self.channels.remove(&stream_id);
        }
    }

    /// Close an open channel for a limit, reporting it in `events`. The reset itself waits until the
    /// stream's queued messages are discarded ([`ChannelState::Draining`]).
    fn close_for(
        &mut self,
        stream_id: u16,
        reason: ChannelCloseReason,
        events: &mut Vec<DataChannelEvent>,
    ) {
        if let Some(ChannelState::Open { label, .. }) =
            self.channels.insert(stream_id, ChannelState::Draining)
        {
            events.push(DataChannelEvent::ChannelClosed {
                stream_id,
                label,
                reason,
            });
        }
    }

    /// Read every complete message waiting on `stream_id`.
    fn read_stream(&mut self, now: Instant, stream_id: u16, events: &mut Vec<DataChannelEvent>) {
        loop {
            let Some(association) = self.association.as_mut() else {
                return;
            };
            let message = match association.stream(stream_id) {
                Ok(mut stream) => match stream.read_sctp() {
                    Ok(Some(chunks)) => {
                        (chunks.ppi, chunks.to_payload(self.limits.max_message_size))
                    }
                    Ok(None) | Err(_) => {
                        self.finish_draining(now, stream_id);
                        return;
                    }
                },
                Err(_) => return,
            };
            let (identifier, payload) = message;
            let Ok(payload) = payload else {
                // RFC 8841 §6.1 leaves an oversize message to the receiver: count it, and end the
                // channel so a peer that ignores `a=max-message-size` cannot keep making us reassemble.
                self.counters.oversize += 1;
                if self.is_open(stream_id) {
                    self.close_for(stream_id, ChannelCloseReason::TooLarge, events);
                }
                continue;
            };
            // A channel we are closing or that the peer reset carries nothing more to anyone: discard.
            if matches!(
                self.channels.get(&stream_id),
                Some(
                    ChannelState::Draining | ChannelState::Closing | ChannelState::Answering { .. }
                )
            ) {
                continue;
            }
            let payload = payload.freeze();
            match identifier {
                PayloadProtocolIdentifier::Dcep => {
                    self.handle_dcep(now, stream_id, &payload, events);
                }
                PayloadProtocolIdentifier::Binary | PayloadProtocolIdentifier::String => {
                    self.deliver(
                        now,
                        stream_id,
                        identifier == PayloadProtocolIdentifier::Binary,
                        payload,
                        events,
                    );
                }
                PayloadProtocolIdentifier::BinaryEmpty | PayloadProtocolIdentifier::StringEmpty => {
                    self.deliver(
                        now,
                        stream_id,
                        identifier == PayloadProtocolIdentifier::BinaryEmpty,
                        Bytes::new(),
                        events,
                    );
                }
                _ => {
                    self.counters.unknown_protocol_identifier += 1;
                }
            }
        }
    }

    fn deliver(
        &mut self,
        now: Instant,
        stream_id: u16,
        binary: bool,
        data: Bytes,
        events: &mut Vec<DataChannelEvent>,
    ) {
        let (rate, burst) = (self.limits.max_messages_per_second, self.limits.burst);
        match self.channels.get_mut(&stream_id) {
            Some(ChannelState::Open { bucket, .. }) => {
                if bucket.take(now, rate, burst) {
                    events.push(DataChannelEvent::Message {
                        stream_id,
                        binary,
                        data,
                    });
                } else {
                    self.counters.rate_limited += 1;
                    self.close_for(stream_id, ChannelCloseReason::Rate, events);
                }
            }
            _ => self.counters.unopened_stream += 1,
        }
    }

    /// The stream's queue is empty: a channel a limit closed can send its reset now (RFC 8831 §6.7).
    /// Doing it earlier would switch reads off with messages still queued, and the stack defers the
    /// peer's answering reset until the stream is drained.
    fn finish_draining(&mut self, now: Instant, stream_id: u16) {
        if !matches!(self.channels.get(&stream_id), Some(ChannelState::Draining)) {
            return;
        }
        if self.reset_stream(now, stream_id).is_ok() {
            self.channels.insert(stream_id, ChannelState::Closing);
        } else {
            self.channels.remove(&stream_id);
        }
    }

    /// RFC 8832 §6: a DATA_CHANNEL_OPEN is acknowledged on the same stream; a DATA_CHANNEL_ACK opens
    /// the channel we proposed.
    fn handle_dcep(
        &mut self,
        now: Instant,
        stream_id: u16,
        payload: &Bytes,
        events: &mut Vec<DataChannelEvent>,
    ) {
        let mut cursor = payload.clone();
        match Message::unmarshal(&mut cursor) {
            Ok(Message::DataChannelOpen(open)) => {
                let (Ok(label), Ok(protocol)) = (
                    String::from_utf8(open.label),
                    String::from_utf8(open.protocol),
                ) else {
                    self.counters.malformed_dcep += 1;
                    return;
                };
                if self.negotiated.contains(&stream_id) {
                    // RFC 8864 §6.5: the SDP opened this stream, so DCEP does not: no ACK, no reopen.
                    self.counters.open_on_negotiated_stream += 1;
                    return;
                }
                // RFC 8832 §6: the DTLS client picks even stream identifiers, the server odd, so a
                // peer's OPEN on our own parity would collide with a channel we may open. Refuse it:
                // no ACK, and reset the stream (RFC 8831 §6.7) unless it is one of ours.
                if self.is_own_parity(stream_id) {
                    self.counters.parity_violation += 1;
                    let ours = self.channels.contains_key(&stream_id);
                    if !ours {
                        self.channels.insert(stream_id, ChannelState::Closing);
                        if self.reset_stream(now, stream_id).is_err() {
                            self.channels.remove(&stream_id);
                        }
                    }
                    return;
                }
                if self.channels.contains_key(&stream_id) {
                    // A repeated OPEN (the ACK was lost): acknowledge again, report nothing new.
                    self.write_ack(now, stream_id);
                    return;
                }
                self.channels.insert(
                    stream_id,
                    ChannelState::Open {
                        label: label.clone(),
                        bucket: TokenBucket::new(self.limits.burst, now),
                    },
                );
                self.write_ack(now, stream_id);
                events.push(DataChannelEvent::ChannelOpened {
                    stream_id,
                    label,
                    protocol,
                });
            }
            Ok(Message::DataChannelAck(_)) => {
                if let Some(ChannelState::Pending { label, protocol }) =
                    self.channels.get(&stream_id)
                {
                    let (label, protocol) = (label.clone(), protocol.clone());
                    self.channels.insert(
                        stream_id,
                        ChannelState::Open {
                            label: label.clone(),
                            bucket: TokenBucket::new(self.limits.burst, now),
                        },
                    );
                    events.push(DataChannelEvent::ChannelOpened {
                        stream_id,
                        label,
                        protocol,
                    });
                }
            }
            Ok(_) | Err(_) => {
                self.counters.malformed_dcep += 1;
            }
        }
    }

    /// Whether `stream_id` has the parity this side opens channels on (RFC 8832 §6).
    fn is_own_parity(&self, stream_id: u16) -> bool {
        stream_id.is_multiple_of(2) == (self.role == DtlsRole::Client)
    }

    fn write_ack(&mut self, now: Instant, stream_id: u16) {
        let Ok(ack) = Message::DataChannelAck(DataChannelAck {}).marshal() else {
            return;
        };
        let Some(association) = self.association.as_mut() else {
            return;
        };
        let written = association.stream(stream_id).and_then(|mut stream| {
            stream.write_sctp(
                now,
                &Bytes::from(ack.to_vec()),
                PayloadProtocolIdentifier::Dcep,
            )
        });
        if written.is_err() {
            self.counters.unsent_acknowledgements += 1;
        }
    }
}

/// What a RE-CONFIG chunk (RFC 6525 §3.1, chunk type 130) carries that the host follows.
enum ReconfigParameter {
    /// Outgoing SSN Reset Request (§4.1, parameter 13).
    OutgoingReset { sequence: u32, streams: Vec<u16> },
    /// Re-configuration Response (§4.4, parameter 16).
    Response { sequence: u32, result: u32 },
}

/// The RE-CONFIG parameters of one SCTP packet (RFC 9260 §3), read defensively: anything that does
/// not fit is skipped, never trusted.
fn reconfig_parameters(packet: &[u8]) -> Vec<ReconfigParameter> {
    const RECONFIG: u8 = 130;
    let mut found = Vec::new();
    let mut at = 12; // common header: ports, verification tag, checksum
    while let Some(header) = packet.get(at..at + 4) {
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let Some(chunk) = packet.get(at..at + length).filter(|_| length >= 4) else {
            break;
        };
        if chunk[0] == RECONFIG {
            let mut parameter = 4;
            while let Some(head) = chunk.get(parameter..parameter + 4) {
                let kind = u16::from_be_bytes([head[0], head[1]]);
                let size = usize::from(u16::from_be_bytes([head[2], head[3]]));
                let Some(body) = chunk
                    .get(parameter + 4..parameter + size)
                    .filter(|_| size >= 4)
                else {
                    break;
                };
                let word = |index: usize| {
                    body.get(index * 4..index * 4 + 4)
                        .map(|bytes| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
                };
                match kind {
                    13 => {
                        if let (Some(sequence), Some(streams)) = (word(0), body.get(12..)) {
                            found.push(ReconfigParameter::OutgoingReset {
                                sequence,
                                streams: streams
                                    .as_chunks::<2>()
                                    .0
                                    .iter()
                                    .map(|pair| u16::from_be_bytes(*pair))
                                    .collect(),
                            });
                        }
                    }
                    16 => {
                        if let (Some(sequence), Some(result)) = (word(0), word(1)) {
                            found.push(ReconfigParameter::Response { sequence, result });
                        }
                    }
                    _ => {}
                }
                parameter += (size + 3) & !3;
            }
        }
        at += (length + 3) & !3;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Move every queued packet from `source` to `destination`, returning how many moved and what
    /// the destination reported.
    fn transfer(
        now: Instant,
        source: &mut DataChannelHost,
        destination: &mut DataChannelHost,
    ) -> (usize, Vec<DataChannelEvent>) {
        let (mut moved, mut events) = (0, Vec::new());
        while let Some(packet) = source.poll_transmit(now) {
            moved += 1;
            events.extend(destination.handle_packet(now, &packet));
        }
        (moved, events)
    }

    /// Run both sides until neither has anything to say, collecting what each reported.
    fn settle(
        now: Instant,
        client: &mut DataChannelHost,
        server: &mut DataChannelHost,
    ) -> (Vec<DataChannelEvent>, Vec<DataChannelEvent>) {
        let (mut client_events, mut server_events) = (Vec::new(), Vec::new());
        for _ in 0..32 {
            let (to_server, server_reported) = transfer(now, client, server);
            let (to_client, client_reported) = transfer(now, server, client);
            server_events.extend(server_reported);
            client_events.extend(client_reported);
            if to_server == 0 && to_client == 0 {
                break;
            }
        }
        (client_events, server_events)
    }

    fn connected_pair(now: Instant) -> (DataChannelHost, DataChannelHost) {
        let mut client = DataChannelHost::new(DtlsRole::Client);
        let mut server = DataChannelHost::new(DtlsRole::Server);
        client.start(now).expect("client starts");
        settle(now, &mut client, &mut server);
        assert!(client.is_connected() && server.is_connected());
        (client, server)
    }

    /// RFC 8261 §5: every SCTP packet rides one DTLS record, and a record past the path MTU is
    /// fragmented by IP or dropped. A large message must therefore be fragmented into DATA chunks
    /// (RFC 9260 §6.9) whose packets, wrapped in DTLS records, stay within about 1200 octets.
    #[test]
    fn a_large_message_is_fragmented_into_dtls_records_within_the_path_mtu() {
        use crate::{DtlsCertificate, DtlsSession};
        const RECORD_BOUND: usize = 1200;
        let now = Instant::now();
        let client_certificate = DtlsCertificate::generate().expect("client certificate");
        let server_certificate = DtlsCertificate::generate().expect("server certificate");
        let mut dtls_client = DtlsSession::new(
            &client_certificate,
            DtlsRole::Client,
            server_certificate.fingerprint(),
            Duration::from_millis(200),
        )
        .expect("client session");
        let mut dtls_server = DtlsSession::new(
            &server_certificate,
            DtlsRole::Server,
            client_certificate.fingerprint(),
            Duration::from_millis(200),
        )
        .expect("server session");
        dtls_client.start(now).expect("first flight");
        let mut established = false;
        for _ in 0..32 {
            while let Some(record) = dtls_client.poll_transmit() {
                dtls_server.handle_datagram(now, &record).expect("server");
            }
            while let Some(record) = dtls_server.poll_transmit() {
                dtls_client.handle_datagram(now, &record).expect("client");
            }
            if dtls_client.is_keyed() && dtls_server.is_keyed() {
                established = true;
                break;
            }
        }
        assert!(established, "the DTLS handshake completed");

        let mut client = DataChannelHost::new(DtlsRole::Client);
        let mut server = DataChannelHost::new(DtlsRole::Server);
        client.start(now).expect("client starts");
        let mut largest_record = 0usize;
        let mut received = Vec::new();
        let message = Bytes::from(
            (0..40_000u32)
                .map(|index| (index % 251) as u8)
                .collect::<Vec<_>>(),
        );
        let mut sent = false;
        for _ in 0..400 {
            // Client to server: SCTP packets become DTLS records, which the server unwraps.
            while let Some(packet) = client.poll_transmit(now) {
                dtls_client
                    .write_application_data(now, &packet)
                    .expect("client writes");
            }
            while let Some(record) = dtls_client.poll_transmit() {
                largest_record = largest_record.max(record.len());
                for event in dtls_server.handle_datagram(now, &record).expect("server") {
                    if let crate::DtlsEvent::ApplicationData(data) = event {
                        for event in server.handle_packet(now, &data) {
                            if let DataChannelEvent::Message { data, .. } = event {
                                received.push(data);
                            }
                        }
                    }
                }
            }
            // Server to client likewise, which also acknowledges the data.
            while let Some(packet) = server.poll_transmit(now) {
                dtls_server
                    .write_application_data(now, &packet)
                    .expect("server writes");
            }
            while let Some(record) = dtls_server.poll_transmit() {
                largest_record = largest_record.max(record.len());
                for event in dtls_client.handle_datagram(now, &record).expect("client") {
                    if let crate::DtlsEvent::ApplicationData(data) = event {
                        client.handle_packet(now, &data);
                    }
                }
            }
            if !sent && client.is_connected() && server.is_connected() {
                client.open_channel(now, "bulk").expect("opens");
                sent = true;
            } else if sent && client.is_open(0) && received.is_empty() {
                client.send(now, 0, true, &message).expect("sends");
            }
            if !received.is_empty() {
                break;
            }
        }
        assert_eq!(received, vec![message], "the message arrived whole");
        assert!(
            largest_record > 1000,
            "the message really was fragmented into full-size records, not sent small ({largest_record})"
        );
        assert!(
            largest_record <= RECORD_BOUND,
            "a DTLS record carrying SCTP is {largest_record} octets, past the {RECORD_BOUND} bound"
        );
    }

    #[test]
    fn a_peer_port_of_zero_starts_nothing_and_reads_nothing() {
        let now = Instant::now();
        let mut closed = DataChannelHost::with_peer(
            DtlsRole::Client,
            DataChannelLimits::default(),
            PeerSctp {
                port: 0,
                ..PeerSctp::default()
            },
        );
        closed.start(now).expect("a no-op");
        assert!(closed.poll_transmit(now).is_none(), "no INIT toward port 0");
        assert!(closed.handle_packet(now, &[0u8; 32]).is_empty());
    }

    /// RFC 8841 §6.1: an SCTP endpoint MUST NOT send a message larger than the peer's maximum.
    #[test]
    fn a_message_over_the_peers_max_message_size_is_refused_and_zero_means_no_peer_bound() {
        let now = Instant::now();
        let peer = |max_message_size| PeerSctp {
            max_message_size,
            ..PeerSctp::default()
        };
        let mut client = DataChannelHost::with_peer(
            DtlsRole::Client,
            DataChannelLimits::default(),
            peer(Some(1024)),
        );
        let mut server = DataChannelHost::new(DtlsRole::Server);
        client.start(now).expect("starts");
        settle(now, &mut client, &mut server);
        client.open_channel(now, "chat").expect("opens");
        settle(now, &mut client, &mut server);
        assert!(matches!(
            client.send(now, 0, true, &Bytes::from(vec![0u8; 1025])),
            Err(DataChannelError::TooLarge { limit: 1024, .. })
        ));
        assert!(client
            .send(now, 0, true, &Bytes::from(vec![0u8; 1024]))
            .is_ok());
        client.set_peer_max_message_size(None);
        assert!(client
            .send(now, 0, true, &Bytes::from(vec![0u8; 5000]))
            .is_ok());
    }

    #[test]
    fn a_client_and_server_host_establish_an_association() {
        let now = Instant::now();
        let mut client = DataChannelHost::new(DtlsRole::Client);
        let mut server = DataChannelHost::new(DtlsRole::Server);
        client.start(now).expect("client starts");
        let (client_events, server_events) = settle(now, &mut client, &mut server);
        assert!(client_events.contains(&DataChannelEvent::Connected));
        assert!(server_events.contains(&DataChannelEvent::Connected));
    }

    #[test]
    fn two_hosts_that_start_at_once_still_end_with_one_working_association() {
        // A browser may initiate SCTP whichever DTLS role it has, so both sides can send an INIT at
        // the same instant (RFC 9260 §5.2 collision handling).
        let now = Instant::now();
        let mut client = DataChannelHost::new(DtlsRole::Client);
        let mut server = DataChannelHost::new(DtlsRole::Server);
        client.start(now).expect("client starts");
        server.start(now).expect("server starts");
        settle(now, &mut client, &mut server);
        assert!(client.is_connected(), "client up");
        assert!(server.is_connected(), "server up");
        client.open_channel(now, "mcptt-floor").expect("opens");
        let (_, server_events) = settle(now, &mut client, &mut server);
        assert!(server_events.iter().any(|event| matches!(
            event,
            DataChannelEvent::ChannelOpened { label, .. } if label == "mcptt-floor"
        )));
        let message = Bytes::from_static(b"\x80\xCC\x00\x00");
        client.send(now, 0, true, &message).expect("sends");
        let (_, server_events) = settle(now, &mut client, &mut server);
        assert!(server_events.contains(&DataChannelEvent::Message {
            stream_id: 0,
            binary: true,
            data: message
        }));
    }

    #[test]
    fn a_channel_opened_with_a_protocol_reports_it_to_both_ends() {
        // RFC 8832 §5.1: the DATA_CHANNEL_OPEN carries a UTF-8 sub-protocol; the opener learns it
        // back on the ACK, the peer from the OPEN.
        let now = Instant::now();
        let (mut client, mut server) = connected_pair(now);
        let stream = client
            .open_channel_with_protocol(now, "chat", "v1.example")
            .expect("opens");
        let (client_events, server_events) = settle(now, &mut client, &mut server);
        let expected = DataChannelEvent::ChannelOpened {
            stream_id: stream,
            label: "chat".to_owned(),
            protocol: "v1.example".to_owned(),
        };
        assert!(server_events.contains(&expected), "{server_events:?}");
        assert!(client_events.contains(&expected), "{client_events:?}");
    }

    #[test]
    fn a_host_that_never_starts_waits_for_the_peers_init() {
        let now = Instant::now();
        let mut server = DataChannelHost::new(DtlsRole::Server);
        assert!(server.poll_transmit(now).is_none());
        assert!(!server.is_connected());
    }

    #[test]
    fn the_channel_the_peer_opens_is_acknowledged_and_carries_binary_messages() {
        let now = Instant::now();
        let (mut client, mut server) = connected_pair(now);
        let stream = client.open_channel(now, "mcptt-floor").expect("opens");
        assert_eq!(stream, 0, "the DTLS client uses even stream identifiers");
        let (client_events, server_events) = settle(now, &mut client, &mut server);
        assert!(server_events.contains(&DataChannelEvent::ChannelOpened {
            stream_id: 0,
            label: "mcptt-floor".to_owned(),
            protocol: String::new()
        }));
        assert!(client_events.contains(&DataChannelEvent::ChannelOpened {
            stream_id: 0,
            label: "mcptt-floor".to_owned(),
            protocol: String::new()
        }));

        let message = Bytes::from_static(&[
            0x80, 0xCC, 0x00, 0x03, 0x11, 0x22, 0x33, 0x44, 0x4D, 0x43, 0x50, 0x54, 0x00, 0x02,
            0x05, 0x00,
        ]);
        client.send(now, 0, true, &message).expect("sends");
        let (_, server_events) = settle(now, &mut client, &mut server);
        assert_eq!(
            server_events,
            vec![DataChannelEvent::Message {
                stream_id: 0,
                binary: true,
                data: message.clone()
            }]
        );

        server.send(now, 0, true, &message).expect("answers");
        let (client_events, _) = settle(now, &mut client, &mut server);
        assert_eq!(
            client_events,
            vec![DataChannelEvent::Message {
                stream_id: 0,
                binary: true,
                data: message
            }]
        );
    }

    #[test]
    fn a_string_message_is_reported_as_a_string() {
        let now = Instant::now();
        let (mut client, mut server) = connected_pair(now);
        client.open_channel(now, "chat").expect("opens");
        settle(now, &mut client, &mut server);
        client
            .send(now, 0, false, &Bytes::from_static(b"hello"))
            .expect("sends");
        let (_, server_events) = settle(now, &mut client, &mut server);
        assert_eq!(
            server_events,
            vec![DataChannelEvent::Message {
                stream_id: 0,
                binary: false,
                data: Bytes::from_static(b"hello")
            }]
        );
    }

    #[test]
    fn an_empty_message_travels_under_the_empty_identifier_and_reads_back_empty() {
        let now = Instant::now();
        let (mut client, mut server) = connected_pair(now);
        client.open_channel(now, "chat").expect("opens");
        settle(now, &mut client, &mut server);
        client.send(now, 0, true, &Bytes::new()).expect("sends");
        let (_, server_events) = settle(now, &mut client, &mut server);
        assert_eq!(
            server_events,
            vec![DataChannelEvent::Message {
                stream_id: 0,
                binary: true,
                data: Bytes::new()
            }]
        );
    }

    #[test]
    fn the_server_side_uses_odd_stream_identifiers() {
        let now = Instant::now();
        let (mut client, mut server) = connected_pair(now);
        assert_eq!(server.open_channel(now, "from-engine").expect("opens"), 1);
        let (_, _) = settle(now, &mut client, &mut server);
        assert!(client.is_open(1) && server.is_open(1));
    }

    #[test]
    fn sending_on_a_channel_that_is_not_open_is_refused() {
        let now = Instant::now();
        let (mut client, _server) = connected_pair(now);
        assert!(matches!(
            client.send(now, 0, true, &Bytes::from_static(b"x")),
            Err(DataChannelError::UnknownChannel(0))
        ));
    }

    #[test]
    fn nothing_can_be_opened_or_sent_before_the_association_is_up() {
        let now = Instant::now();
        let mut server = DataChannelHost::new(DtlsRole::Server);
        assert!(matches!(
            server.open_channel(now, "x"),
            Err(DataChannelError::NotConnected)
        ));
        assert!(matches!(
            server.send(now, 1, true, &Bytes::from_static(b"x")),
            Err(DataChannelError::NotConnected)
        ));
    }

    #[test]
    fn a_message_over_the_limit_is_refused_on_send() {
        let now = Instant::now();
        let (mut client, mut server) = connected_pair(now);
        client.open_channel(now, "chat").expect("opens");
        settle(now, &mut client, &mut server);
        let too_big = Bytes::from(vec![0u8; MAX_MESSAGE_SIZE + 1]);
        assert!(matches!(
            client.send(now, 0, true, &too_big),
            Err(DataChannelError::TooLarge { .. })
        ));
    }

    #[test]
    fn garbage_is_ignored_and_does_not_kill_the_host() {
        let now = Instant::now();
        let mut server = DataChannelHost::new(DtlsRole::Server);
        assert!(server.handle_packet(now, &[]).is_empty());
        assert!(server.handle_packet(now, &[0xFF; 7]).is_empty());
        assert!(server.handle_packet(now, &[0x13; 64]).is_empty());
        assert!(!server.is_lost());
    }

    /// RFC 8832 §5.1 DATA_CHANNEL_OPEN, written out byte for byte (message type 3, reliable, priority
    /// 256, no reliability parameter, a label and no protocol) and delivered by a raw `rtc-sctp`
    /// client that shares no code with the host: the host must read the label and answer with the
    /// one-octet DATA_CHANNEL_ACK of §5.2 (message type 2).
    #[test]
    fn a_rfc_8832_data_channel_open_is_acknowledged_with_the_rfc_ack() {
        let now = Instant::now();
        let mut server = DataChannelHost::new(DtlsRole::Server);
        let mut endpoint = Endpoint::new(
            REMOTE,
            TransportProtocol::UDP,
            Arc::new(EndpointConfig::default()),
            None,
        );
        let (handle, mut raw) = endpoint
            .connect(now, ClientConfig::new(TransportConfig::default()), LOCAL)
            .expect("raw client");
        let mut connected = false;
        let mut acknowledged = Vec::new();
        for _ in 0..16 {
            while let Some(transmit) = raw.poll_transmit(now) {
                if let Payload::RawEncode(packets) = transmit.message {
                    for packet in packets {
                        server.handle_packet(now, &packet);
                    }
                }
            }
            while let Some(packet) = server.poll_transmit(now) {
                if let Some((_, DatagramEvent::AssociationEvent(event))) =
                    endpoint.handle(now, LOCAL, None, packet)
                {
                    raw.handle_event(event);
                }
            }
            while let Some(event) = raw.poll() {
                connected |= matches!(event, Event::Connected);
            }
            while let Some(event) = raw.poll_endpoint_event() {
                endpoint.handle_event(handle, event);
            }
            if connected && raw.stream_ids().is_empty() {
                const OPEN: [u8; 23] = [
                    0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0B, 0x00, 0x00, b'm',
                    b'c', b'p', b't', b't', b'-', b'f', b'l', b'o', b'o', b'r',
                ];
                let mut stream = raw
                    .open_stream(4, PayloadProtocolIdentifier::Dcep)
                    .expect("stream");
                stream
                    .write_sctp(
                        now,
                        &Bytes::from_static(&OPEN),
                        PayloadProtocolIdentifier::Dcep,
                    )
                    .expect("writes the OPEN");
            }
            if let Ok(mut stream) = raw.stream(4) {
                if let Ok(Some(chunks)) = stream.read_sctp() {
                    acknowledged = chunks.to_payload(16).expect("fits").to_vec();
                    assert_eq!(chunks.ppi, PayloadProtocolIdentifier::Dcep);
                    break;
                }
            }
        }
        assert_eq!(
            acknowledged,
            vec![0x02],
            "the DATA_CHANNEL_ACK of RFC 8832 §5.2"
        );
        assert!(server.is_open(4));
    }

    #[test]
    fn a_data_channel_open_with_a_label_that_is_not_utf8_is_refused() {
        let now = Instant::now();
        let (mut client, mut server) = connected_pair(now);
        // Open a stream by hand on the client's association and write a bad-label OPEN.
        let bad = Bytes::from_static(&[
            0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0xFF, 0xFE,
        ]);
        let association = client.association.as_mut().expect("association");
        association
            .open_stream(6, PayloadProtocolIdentifier::Dcep)
            .expect("stream")
            .write_sctp(now, &bad, PayloadProtocolIdentifier::Dcep)
            .expect("writes");
        settle(now, &mut client, &mut server);
        assert!(!server.is_open(6));
        assert_eq!(server.counters().malformed_dcep, 1);
    }

    #[test]
    fn a_user_message_on_a_stream_that_never_opened_is_counted_and_dropped() {
        let now = Instant::now();
        let (mut client, mut server) = connected_pair(now);
        let association = client.association.as_mut().expect("association");
        association
            .open_stream(8, PayloadProtocolIdentifier::Binary)
            .expect("stream")
            .write_sctp(
                now,
                &Bytes::from_static(b"no open first"),
                PayloadProtocolIdentifier::Binary,
            )
            .expect("writes");
        let (_, server_events) = settle(now, &mut client, &mut server);
        assert!(server_events.is_empty());
        assert_eq!(server.counters().unopened_stream, 1);
    }

    #[test]
    fn a_negotiated_stream_delivers_messages_with_no_data_channel_open() {
        // RFC 8864 §6.5: a channel agreed in SDP is open without a DATA_CHANNEL_OPEN (RFC 8832).
        let now = Instant::now();
        let mut client = DataChannelHost::new(DtlsRole::Client);
        let mut server = DataChannelHost::new(DtlsRole::Server);
        client.negotiate_channel(0, "mcptt-floor");
        server.negotiate_channel(0, "mcptt-floor");
        client.start(now).expect("client starts");
        let (client_events, server_events) = settle(now, &mut client, &mut server);
        let opened = DataChannelEvent::ChannelOpened {
            stream_id: 0,
            label: "mcptt-floor".to_owned(),
            protocol: String::new(),
        };
        assert!(client_events.contains(&opened) && server_events.contains(&opened));
        assert!(client.is_open(0) && server.is_open(0));
        let message = Bytes::from_static(&[0x80, 0xCC, 0x00, 0x03, 0x11, 0x22, 0x33, 0x44]);
        client.send(now, 0, true, &message).expect("sends");
        let (_, server_events) = settle(now, &mut client, &mut server);
        assert_eq!(
            server_events,
            vec![DataChannelEvent::Message {
                stream_id: 0,
                binary: true,
                data: message.clone()
            }]
        );
        server.send(now, 0, true, &message).expect("answers");
        let (client_events, _) = settle(now, &mut client, &mut server);
        assert_eq!(
            client_events,
            vec![DataChannelEvent::Message {
                stream_id: 0,
                binary: true,
                data: message
            }]
        );
        assert_eq!(server.counters().unopened_stream, 0);
    }

    #[test]
    fn a_negotiated_stream_opened_after_the_association_is_announced_on_the_next_packet() {
        let now = Instant::now();
        let (mut client, mut server) = connected_pair(now);
        server.negotiate_channel(1, "mcptt-floor");
        client.negotiate_channel(1, "mcptt-floor");
        client
            .send(now, 1, true, &Bytes::from_static(b"first"))
            .expect("sends");
        let (_, server_events) = settle(now, &mut client, &mut server);
        assert_eq!(
            server_events[0],
            DataChannelEvent::ChannelOpened {
                stream_id: 1,
                label: "mcptt-floor".to_owned(),
                protocol: String::new()
            }
        );
        assert!(matches!(
            server_events[1],
            DataChannelEvent::Message { stream_id: 1, .. }
        ));
    }

    #[test]
    fn a_data_channel_open_on_a_negotiated_stream_is_ignored_and_counted() {
        // RFC 8864 §6.5: a negotiated stream is never reopened by DCEP.
        let now = Instant::now();
        let (mut client, mut server) = connected_pair(now);
        server.negotiate_channel(0, "mcptt-floor");
        client.open_channel(now, "mcptt-floor").expect("opens");
        let (client_events, server_events) = settle(now, &mut client, &mut server);
        // The one ChannelOpened is the negotiation's own, reported once the host advanced.
        assert_eq!(
            server_events
                .iter()
                .filter(|event| matches!(event, DataChannelEvent::ChannelOpened { .. }))
                .count(),
            1,
            "{server_events:?}"
        );
        assert!(client_events.is_empty(), "no ACK: {client_events:?}");
        assert_eq!(server.counters().open_on_negotiated_stream, 1);
        assert!(server.is_open(0));
    }

    #[test]
    fn dcep_channels_beside_a_negotiated_one_still_open() {
        let now = Instant::now();
        let (mut client, mut server) = connected_pair(now);
        server.negotiate_channel(1, "mcptt-floor");
        client.negotiate_channel(1, "mcptt-floor");
        // The DTLS client's first free even stream.
        let stream = client.open_channel(now, "other").expect("opens");
        assert_eq!(stream, 0);
        let (_, server_events) = settle(now, &mut client, &mut server);
        assert!(server_events.contains(&DataChannelEvent::ChannelOpened {
            stream_id: 0,
            label: "other".to_owned(),
            protocol: String::new()
        }));
    }

    #[test]
    fn a_negotiated_stream_is_not_handed_out_by_open_channel() {
        let now = Instant::now();
        let (mut client, _server) = connected_pair(now);
        client.negotiate_channel(0, "mcptt-floor");
        assert_eq!(client.open_channel(now, "other").expect("opens"), 2);
    }

    #[test]
    fn the_association_retransmits_a_lost_packet_from_its_timer() {
        let mut now = Instant::now();
        let mut client = DataChannelHost::new(DtlsRole::Client);
        let mut server = DataChannelHost::new(DtlsRole::Server);
        client.start(now).expect("starts");
        // The INIT is lost on the wire.
        assert!(client.poll_transmit(now).is_some());
        let deadline = client.poll_timeout().expect("an INIT timer is armed");
        assert!(deadline > now);
        now = deadline + Duration::from_millis(1);
        client.handle_timeout(now);
        settle(now, &mut client, &mut server);
        assert!(client.is_connected() && server.is_connected());
    }

    // ---- close (RFC 8831 §6.7, RFC 6525) ----

    fn closed_events(events: &[DataChannelEvent]) -> Vec<&DataChannelEvent> {
        events
            .iter()
            .filter(|event| matches!(event, DataChannelEvent::ChannelClosed { .. }))
            .collect()
    }

    fn pair_with_open_channel(now: Instant) -> (DataChannelHost, DataChannelHost) {
        let (mut client, mut server) = connected_pair(now);
        client.open_channel(now, "chat").expect("opens");
        settle(now, &mut client, &mut server);
        assert!(client.is_open(0) && server.is_open(0));
        (client, server)
    }

    #[test]
    fn a_local_close_resets_the_stream_and_the_peer_sees_one_close() {
        let now = Instant::now();
        let (mut client, mut server) = pair_with_open_channel(now);
        let local = client.close_channel(now, 0).expect("closes");
        assert_eq!(
            local,
            DataChannelEvent::ChannelClosed {
                stream_id: 0,
                label: "chat".to_owned(),
                reason: ChannelCloseReason::Local
            }
        );
        assert!(!client.is_open(0), "a closing channel carries no messages");
        let (client_events, server_events) = settle(now, &mut client, &mut server);
        assert_eq!(
            server_events,
            vec![DataChannelEvent::ChannelClosed {
                stream_id: 0,
                label: "chat".to_owned(),
                reason: ChannelCloseReason::Peer
            }],
            "the peer raises exactly one close"
        );
        assert!(
            closed_events(&client_events).is_empty(),
            "the closing side already reported its close; the peer's answering reset adds none"
        );
        assert!(!server.is_open(0));
    }

    #[test]
    fn a_peer_reset_raises_one_close_and_frees_the_id() {
        let now = Instant::now();
        let (mut client, mut server) = pair_with_open_channel(now);
        server.close_channel(now, 0).expect("the server closes");
        let (client_events, _) = settle(now, &mut client, &mut server);
        assert_eq!(
            client_events,
            vec![DataChannelEvent::ChannelClosed {
                stream_id: 0,
                label: "chat".to_owned(),
                reason: ChannelCloseReason::Peer
            }]
        );
        assert!(!client.is_open(0));
        // Both directions are reset, so the client may open on id 0 again.
        assert_eq!(client.open_channel(now, "again").expect("reuses"), 0);
        let (_, server_events) = settle(now, &mut client, &mut server);
        assert!(server_events.contains(&DataChannelEvent::ChannelOpened {
            stream_id: 0,
            label: "again".to_owned(),
            protocol: String::new()
        }));
    }

    #[test]
    fn a_peer_reset_of_a_channel_we_opened_before_its_ack_raises_one_close() {
        // Two hosts that both think they are the DTLS client: the second refuses an OPEN on its own
        // parity (RFC 8832 §6) with no ACK and resets the stream, which is a peer reset of a channel
        // the first still has pending.
        let now = Instant::now();
        let mut opener = DataChannelHost::new(DtlsRole::Client);
        let mut refuser = DataChannelHost::new(DtlsRole::Client);
        opener.start(now).expect("starts");
        settle(now, &mut opener, &mut refuser);
        assert_eq!(opener.open_channel(now, "chat").expect("opens"), 0);
        let (opener_events, _) = settle(now, &mut opener, &mut refuser);
        assert_eq!(
            opener_events,
            vec![DataChannelEvent::ChannelClosed {
                stream_id: 0,
                label: "chat".to_owned(),
                reason: ChannelCloseReason::Peer
            }]
        );
    }

    #[test]
    fn an_id_is_reused_only_after_both_directions_reset() {
        let now = Instant::now();
        let (mut client, mut server) = pair_with_open_channel(now);
        client.close_channel(now, 0).expect("closes");
        // Our direction is reset, the peer's is not yet: id 0 is still held.
        assert_eq!(
            client.open_channel(now, "next").expect("opens"),
            2,
            "stream 0 is not reusable until the peer's reset arrives"
        );
        settle(now, &mut client, &mut server);
        assert_eq!(
            client.open_channel(now, "reuse").expect("opens"),
            0,
            "both directions reset: the lowest free id is back"
        );
        let (_, server_events) = settle(now, &mut client, &mut server);
        assert!(server_events.contains(&DataChannelEvent::ChannelOpened {
            stream_id: 0,
            label: "reuse".to_owned(),
            protocol: String::new()
        }));
    }

    #[test]
    fn closing_a_channel_that_is_not_open_is_refused() {
        let now = Instant::now();
        let (mut client, _server) = connected_pair(now);
        assert!(matches!(
            client.close_channel(now, 4),
            Err(DataChannelError::UnknownChannel(4))
        ));
    }

    #[test]
    fn association_loss_closes_every_open_channel_before_lost() {
        let now = Instant::now();
        let (mut client, mut server) = connected_pair(now);
        client.open_channel(now, "one").expect("opens");
        client.open_channel(now, "two").expect("opens");
        settle(now, &mut client, &mut server);
        client
            .association
            .as_mut()
            .expect("association")
            .abort()
            .expect("aborts");
        let (_, server_events) = settle(now, &mut client, &mut server);
        assert_eq!(
            server_events,
            vec![
                DataChannelEvent::ChannelClosed {
                    stream_id: 0,
                    label: "one".to_owned(),
                    reason: ChannelCloseReason::AssociationLost
                },
                DataChannelEvent::ChannelClosed {
                    stream_id: 2,
                    label: "two".to_owned(),
                    reason: ChannelCloseReason::AssociationLost
                },
                DataChannelEvent::Lost,
            ]
        );
        assert!(server.is_lost());
    }

    #[test]
    fn a_stream_reset_does_not_end_the_association() {
        let now = Instant::now();
        let (mut client, mut server) = pair_with_open_channel(now);
        client.open_channel(now, "second").expect("opens");
        settle(now, &mut client, &mut server);
        client.close_channel(now, 0).expect("closes");
        settle(now, &mut client, &mut server);
        assert!(client.is_connected() && server.is_connected());
        assert!(!server.is_lost());
        client
            .send(now, 2, false, &Bytes::from_static(b"still here"))
            .expect("the other channel works");
        let (_, server_events) = settle(now, &mut client, &mut server);
        assert_eq!(server_events.len(), 1);
    }

    // ---- peer stream-id parity (RFC 8832 §6) ----

    /// A DATA_CHANNEL_OPEN (RFC 8832 §5.1) for the label "x", written on a raw stream of `host`'s
    /// association, bypassing the host's own parity rule.
    fn raw_open(host: &mut DataChannelHost, now: Instant, stream_id: u16) {
        const OPEN: [u8; 13] = [
            0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, b'x',
        ];
        host.association
            .as_mut()
            .expect("association")
            .open_stream(stream_id, PayloadProtocolIdentifier::Dcep)
            .expect("stream")
            .write_sctp(
                now,
                &Bytes::from_static(&OPEN),
                PayloadProtocolIdentifier::Dcep,
            )
            .expect("writes the OPEN");
    }

    #[test]
    fn a_client_refuses_an_open_on_an_even_id_from_the_server() {
        let now = Instant::now();
        let (mut client, mut server) = connected_pair(now);
        raw_open(&mut server, now, 2);
        let (client_events, server_events) = settle(now, &mut client, &mut server);
        assert!(
            client_events.is_empty(),
            "no channel opened: {client_events:?}"
        );
        assert!(!client.is_open(2));
        assert_eq!(client.counters().parity_violation, 1);
        assert!(server_events.is_empty());
        // No ACK was written, and the stream was reset.
        let acknowledged = server
            .association
            .as_mut()
            .expect("association")
            .stream(2)
            .map(|mut stream| matches!(stream.read_sctp(), Ok(Some(_))))
            .unwrap_or(false);
        assert!(!acknowledged, "a refused OPEN is never acknowledged");
    }

    #[test]
    fn a_server_refuses_an_open_on_an_odd_id_from_the_client() {
        let now = Instant::now();
        let (mut client, mut server) = connected_pair(now);
        raw_open(&mut client, now, 3);
        let (_, server_events) = settle(now, &mut client, &mut server);
        assert!(server_events.is_empty(), "{server_events:?}");
        assert!(!server.is_open(3));
        assert_eq!(server.counters().parity_violation, 1);
    }

    #[test]
    fn opens_on_the_peers_own_parity_are_still_accepted() {
        let now = Instant::now();
        let (mut client, mut server) = connected_pair(now);
        client.open_channel(now, "even").expect("opens");
        server.open_channel(now, "odd").expect("opens");
        let (client_events, server_events) = settle(now, &mut client, &mut server);
        assert!(server_events.contains(&DataChannelEvent::ChannelOpened {
            stream_id: 0,
            label: "even".to_owned(),
            protocol: String::new()
        }));
        assert!(client_events.contains(&DataChannelEvent::ChannelOpened {
            stream_id: 1,
            label: "odd".to_owned(),
            protocol: String::new()
        }));
        assert_eq!(client.counters().parity_violation, 0);
        assert_eq!(server.counters().parity_violation, 0);
    }

    // ---- limits ----

    fn limited_pair(
        now: Instant,
        server_limits: DataChannelLimits,
    ) -> (DataChannelHost, DataChannelHost) {
        let mut client = DataChannelHost::new(DtlsRole::Client);
        let mut server = DataChannelHost::with_limits(DtlsRole::Server, server_limits);
        client.start(now).expect("client starts");
        settle(now, &mut client, &mut server);
        client.open_channel(now, "chat").expect("opens");
        settle(now, &mut client, &mut server);
        assert!(server.is_open(0));
        (client, server)
    }

    #[test]
    fn the_default_limits_are_valid() {
        assert_eq!(DataChannelLimits::default().validate(), Ok(()));
    }

    #[test]
    fn a_zero_or_nonsensical_limit_is_refused_with_the_field_named() {
        let default = DataChannelLimits::default();
        let refused = |limits: DataChannelLimits| limits.validate().expect_err("must be refused");
        assert_eq!(
            refused(DataChannelLimits {
                max_message_size: 0,
                ..default
            }),
            DataChannelLimitsError::MessageSize { value: 0 }
        );
        assert_eq!(
            refused(DataChannelLimits {
                max_message_size: MIN_CONFIGURABLE_MESSAGE_SIZE - 1,
                ..default
            }),
            DataChannelLimitsError::MessageSize {
                value: MIN_CONFIGURABLE_MESSAGE_SIZE - 1
            }
        );
        assert_eq!(
            refused(DataChannelLimits {
                max_message_size: MAX_CONFIGURABLE_MESSAGE_SIZE + 1,
                ..default
            }),
            DataChannelLimitsError::MessageSize {
                value: MAX_CONFIGURABLE_MESSAGE_SIZE + 1
            }
        );
        assert_eq!(
            refused(DataChannelLimits {
                max_messages_per_second: 0,
                ..default
            }),
            DataChannelLimitsError::MessagesPerSecond
        );
        assert_eq!(
            refused(DataChannelLimits {
                burst: 0,
                ..default
            }),
            DataChannelLimitsError::Burst
        );
    }

    #[test]
    fn the_range_edges_are_accepted_and_the_error_says_which_limit_and_why() {
        let edge = |max_message_size| DataChannelLimits {
            max_message_size,
            ..DataChannelLimits::default()
        };
        assert_eq!(edge(MIN_CONFIGURABLE_MESSAGE_SIZE).validate(), Ok(()));
        assert_eq!(edge(MAX_CONFIGURABLE_MESSAGE_SIZE).validate(), Ok(()));
        let text = DataChannelLimitsError::MessageSize { value: 7 }.to_string();
        assert!(
            text.contains("7") && text.contains("1024") && text.contains("16777216"),
            "{text}"
        );
        assert!(DataChannelLimitsError::MessagesPerSecond
            .to_string()
            .contains("at least 1"));
        assert!(DataChannelLimitsError::Burst
            .to_string()
            .contains("at least 1"));
    }

    #[test]
    fn a_peer_that_says_nothing_of_its_message_size_is_bounded_at_the_rfc_default_not_at_our_limit()
    {
        // RFC 8841 §6.1: an absent a=max-message-size is 64 KiB, whatever we chose to accept.
        assert_eq!(PEER_DEFAULT_MAX_MESSAGE_SIZE, 65_536);
        assert_eq!(
            PeerSctp::default().max_message_size,
            Some(PEER_DEFAULT_MAX_MESSAGE_SIZE)
        );
    }

    #[test]
    fn the_default_limits_keep_the_floor_channel_unchanged() {
        let limits = DataChannelLimits::default();
        assert_eq!(limits.max_message_size, MAX_MESSAGE_SIZE);
        assert!(limits.max_messages_per_second >= 1_000);
        assert!(limits.burst >= 100);
    }

    #[test]
    fn an_inbound_message_over_the_size_limit_closes_the_channel() {
        let now = Instant::now();
        let limits = DataChannelLimits {
            max_message_size: 100,
            ..DataChannelLimits::default()
        };
        let (mut client, mut server) = limited_pair(now, limits);
        client
            .send(now, 0, true, &Bytes::from(vec![7u8; 200]))
            .expect("the client's own limit is larger");
        let (client_events, server_events) = settle(now, &mut client, &mut server);
        assert_eq!(
            server_events,
            vec![DataChannelEvent::ChannelClosed {
                stream_id: 0,
                label: "chat".to_owned(),
                reason: ChannelCloseReason::TooLarge
            }]
        );
        assert_eq!(server.counters().oversize, 1);
        assert_eq!(
            client_events,
            vec![DataChannelEvent::ChannelClosed {
                stream_id: 0,
                label: "chat".to_owned(),
                reason: ChannelCloseReason::Peer
            }],
            "the sender learns of the close through the stream reset"
        );
    }

    #[test]
    fn a_message_at_the_size_limit_is_delivered() {
        let now = Instant::now();
        let limits = DataChannelLimits {
            max_message_size: 100,
            ..DataChannelLimits::default()
        };
        let (mut client, mut server) = limited_pair(now, limits);
        client
            .send(now, 0, true, &Bytes::from(vec![7u8; 100]))
            .expect("sends");
        let (_, server_events) = settle(now, &mut client, &mut server);
        assert_eq!(server_events.len(), 1);
        assert!(matches!(server_events[0], DataChannelEvent::Message { .. }));
    }

    #[test]
    fn a_burst_over_the_rate_closes_the_channel() {
        let now = Instant::now();
        let limits = DataChannelLimits {
            max_messages_per_second: 10,
            burst: 3,
            ..DataChannelLimits::default()
        };
        let (mut client, mut server) = limited_pair(now, limits);
        for index in 0..5u8 {
            client
                .send(now, 0, true, &Bytes::copy_from_slice(&[index]))
                .expect("sends");
        }
        let (_, server_events) = settle(now, &mut client, &mut server);
        let delivered = server_events
            .iter()
            .filter(|event| matches!(event, DataChannelEvent::Message { .. }))
            .count();
        assert_eq!(delivered, 3, "the burst allowance is delivered");
        assert_eq!(
            closed_events(&server_events),
            vec![&DataChannelEvent::ChannelClosed {
                stream_id: 0,
                label: "chat".to_owned(),
                reason: ChannelCloseReason::Rate
            }]
        );
        assert_eq!(server.counters().rate_limited, 1);
        assert!(!server.is_open(0));
    }

    #[test]
    fn traffic_within_the_limits_changes_nothing() {
        let now = Instant::now();
        let limits = DataChannelLimits {
            max_messages_per_second: 10,
            burst: 3,
            ..DataChannelLimits::default()
        };
        let (mut client, mut server) = limited_pair(now, limits);
        for index in 0..3u8 {
            client
                .send(now, 0, true, &Bytes::copy_from_slice(&[index]))
                .expect("sends");
        }
        let (_, server_events) = settle(now, &mut client, &mut server);
        assert_eq!(server_events.len(), 3);
        assert!(closed_events(&server_events).is_empty());
        assert!(server.is_open(0));
    }

    #[test]
    fn the_token_bucket_refills_deterministically_from_the_clock_it_is_given() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new(2, start);
        assert!(bucket.take(start, 1, 2));
        assert!(bucket.take(start, 1, 2));
        assert!(!bucket.take(start, 1, 2), "the burst is spent");
        // One token per second: 999 ms is not enough, 1 s is.
        assert!(!bucket.take(start + Duration::from_millis(999), 1, 2));
        assert!(bucket.take(start + Duration::from_millis(1_000), 1, 2));
        assert!(!bucket.take(start + Duration::from_millis(1_000), 1, 2));
        // A long idle period refills to the burst and no further.
        let later = start + Duration::from_secs(3_600);
        assert!(bucket.take(later, 1, 2));
        assert!(bucket.take(later, 1, 2));
        assert!(!bucket.take(later, 1, 2));
    }

    #[test]
    fn the_token_bucket_accumulates_fractions_across_many_small_steps() {
        // A refill that truncated each step would never reach one token at 1 per second.
        let start = Instant::now();
        let mut bucket = TokenBucket::new(1, start);
        assert!(bucket.take(start, 1, 1));
        let mut granted = false;
        for step in 1..=1_000u64 {
            granted |= bucket.take(start + Duration::from_millis(step), 1, 1);
        }
        assert!(
            granted,
            "1000 steps of 1 ms add up to one token at 1 per second"
        );
    }

    // ---- wire validation (RFC 6525, RFC 8832) ----

    /// One SCTP packet's chunks as `(type, flags, body)`, from the RFC 9260 §3 layout, decoded here
    /// byte by byte so the encoder is not its own witness.
    fn sctp_chunks(packet: &[u8]) -> Vec<(u8, u8, Vec<u8>)> {
        let mut chunks = Vec::new();
        let mut at = 12; // the common header: ports, verification tag, checksum
        while at + 4 <= packet.len() {
            let length = usize::from(u16::from_be_bytes([packet[at + 2], packet[at + 3]]));
            assert!(length >= 4 && at + length <= packet.len(), "chunk length");
            chunks.push((
                packet[at],
                packet[at + 1],
                packet[at + 4..at + length].to_vec(),
            ));
            at += (length + 3) & !3;
        }
        chunks
    }

    /// The stream identifiers of an RFC 6525 §4.1 Outgoing SSN Reset Request parameter (type 13) in a
    /// RE-CONFIG chunk (type 130) body.
    fn outgoing_reset_streams(body: &[u8]) -> Option<Vec<u16>> {
        let mut at = 0;
        while at + 4 <= body.len() {
            let kind = u16::from_be_bytes([body[at], body[at + 1]]);
            let length = usize::from(u16::from_be_bytes([body[at + 2], body[at + 3]]));
            if kind == 13 {
                // type, length, request seq, response seq, sender last TSN, then the stream ids
                return Some(
                    body[at + 16..at + length]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|pair| u16::from_be_bytes(*pair))
                        .collect(),
                );
            }
            at += (length + 3) & !3;
        }
        None
    }

    fn packet_hex(packet: &[u8]) -> String {
        let mut text = String::from("000000");
        for byte in packet {
            text.push_str(&format!(" {byte:02x}"));
        }
        text
    }

    /// Run Wireshark's dissector over `packets` (SCTP over IP, protocol 132) and return `tshark -V`.
    /// `None` when Wireshark is not installed, so a machine without it does not fail the test.
    fn tshark_dissection(label: &str, packets: &[Vec<u8>]) -> Option<String> {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let directory = std::env::temp_dir();
        let pcap = directory.join(format!(
            "siphon-rtp-dtls-{}-{label}.pcap",
            std::process::id()
        ));
        let mut dump = String::new();
        for packet in packets {
            dump.push_str(&packet_hex(packet));
            dump.push('\n');
        }
        let mut converter = Command::new("text2pcap")
            .args(["-i", "132", "-", pcap.to_str()?])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        converter.stdin.take()?.write_all(dump.as_bytes()).ok()?;
        if !converter.wait().ok()?.success() {
            return None;
        }
        let output = Command::new("tshark")
            .args(["-r", pcap.to_str()?, "-V"])
            .output()
            .ok()?;
        let _ = std::fs::remove_file(&pcap);
        Some(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    #[test]
    fn the_close_goes_out_as_an_rfc_6525_outgoing_ssn_reset_request_wireshark_reads() {
        let now = Instant::now();
        let (mut client, mut server) = pair_with_open_channel(now);
        client.open_channel(now, "second").expect("opens");
        settle(now, &mut client, &mut server);
        client.close_channel(now, 2).expect("closes");
        let mut packets = Vec::new();
        while let Some(packet) = client.poll_transmit(now) {
            packets.push(packet.to_vec());
        }
        let reset = packets
            .iter()
            .find_map(|packet| {
                sctp_chunks(packet)
                    .into_iter()
                    .filter(|(kind, _, _)| *kind == 130)
                    .find_map(|(_, _, body)| outgoing_reset_streams(&body))
            })
            .expect("a RE-CONFIG chunk with an Outgoing SSN Reset Request");
        assert_eq!(reset, vec![2], "the reset names exactly the closed stream");

        assert_wireshark_reads_reset("reconfig", &packets, 2);
    }

    fn assert_wireshark_reads_reset(label: &str, packets: &[Vec<u8>], stream_id: u16) {
        if let Some(text) = tshark_dissection(label, packets) {
            assert!(!text.contains("[Malformed"), "Wireshark: {text}");
            assert!(
                text.contains("Outgoing SSN reset request parameter"),
                "Wireshark names the RFC 6525 §4.1 parameter: {text}"
            );
            assert!(
                text.contains(&format!("Stream Identifier: {stream_id}")),
                "Wireshark reads stream {stream_id}: {text}"
            );
        }
    }

    fn hex_bytes(text: &str) -> Vec<u8> {
        text.split_whitespace()
            .map(|pair| u8::from_str_radix(pair, 16).expect("hex"))
            .collect()
    }

    /// A RE-CONFIG packet this encoder emitted for a close of stream 2, kept byte for byte: ports 5000,
    /// verification tag, CRC32c, then chunk 130 (length 22) carrying parameter 13 (length 18) of RFC 6525
    /// §4.1: request sequence number, response sequence number 0, sender's last TSN, stream 2, padding.
    /// Wireshark 4.6 reads it as "Outgoing SSN reset request parameter ... Stream Identifier: 2".
    const RECONFIG_FIXTURE: &str = "13 88 13 88 62 5f 74 7f ee fb d4 96 82 00 00 16 00 0d 00 12 2b 9f 05 c1 00 00 00 00 2b 9f 05 c2 00 02 00 00";

    /// The DATA chunk of a DATA_CHANNEL_OPEN for the label "chat" on stream 0 (RFC 8832 §5.1, PPID 50),
    /// byte for byte. Wireshark 4.6 reads it as DATA_CHANNEL_OPEN_REQUEST, reliable, label "chat".
    const DCEP_OPEN_FIXTURE: &str = "13 88 13 88 6a 36 79 92 eb 36 3d c9 00 03 00 20 5b d6 05 6e 00 00 00 00 00 00 00 32 03 00 01 00 00 00 00 00 00 04 00 00 63 68 61 74";

    #[test]
    fn the_kept_reconfig_fixture_decodes_as_an_rfc_6525_reset_of_stream_2() {
        let packet = hex_bytes(RECONFIG_FIXTURE);
        let chunks = sctp_chunks(&packet);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].0, 130, "RE-CONFIG chunk");
        assert_eq!(outgoing_reset_streams(&chunks[0].2), Some(vec![2]));
        assert_wireshark_reads_reset("reconfig-fixture", &[packet], 2);
    }

    #[test]
    fn the_kept_dcep_fixture_is_a_data_channel_open_for_chat_on_stream_0() {
        let packet = hex_bytes(DCEP_OPEN_FIXTURE);
        let chunks = sctp_chunks(&packet);
        assert_eq!(chunks[0].0, 0, "DATA chunk");
        assert_eq!(
            &chunks[0].2[12..],
            &[3, 0, 1, 0, 0, 0, 0, 0, 0, 4, 0, 0, b'c', b'h', b'a', b't']
        );
        if let Some(text) = tshark_dissection("dcep-fixture", &[packet]) {
            assert!(!text.contains("[Malformed"), "Wireshark: {text}");
            assert!(text.contains("DATA_CHANNEL_OPEN_REQUEST"), "{text}");
            assert!(text.contains("Label: chat"), "{text}");
        }
    }

    #[test]
    fn the_data_channel_open_goes_out_as_dcep_wireshark_reads() {
        let now = Instant::now();
        let (mut client, _server) = connected_pair(now);
        client.open_channel(now, "chat").expect("opens");
        let mut packets = Vec::new();
        while let Some(packet) = client.poll_transmit(now) {
            packets.push(packet.to_vec());
        }
        let data = packets
            .iter()
            .flat_map(|packet| sctp_chunks(packet))
            .find(|(kind, _, _)| *kind == 0)
            .expect("a DATA chunk");
        // RFC 9260 §3.3.1: TSN(4) stream id(2) SSN(2) PPID(4), then the user data.
        assert_eq!(u16::from_be_bytes([data.2[4], data.2[5]]), 0, "stream 0");
        assert_eq!(
            u32::from_be_bytes([data.2[8], data.2[9], data.2[10], data.2[11]]),
            50,
            "RFC 8832 §8.1: DCEP payload protocol identifier 50"
        );
        assert_eq!(data.2[12], 0x03, "DATA_CHANNEL_OPEN message type");
        assert_eq!(&data.2[24..28], b"chat", "the label");
        if let Some(text) = tshark_dissection("dcep", &packets) {
            assert!(!text.contains("[Malformed"), "Wireshark: {text}");
            assert!(text.contains("DATA_CHANNEL_OPEN_REQUEST"), "{text}");
            assert!(
                text.contains("Label: chat"),
                "Wireshark reads the label: {text}"
            );
        }
    }

    // ---- the reset handshake completes before an id is reused (RFC 6525, RFC 8831 §6.7) ----

    #[test]
    fn an_id_the_peer_reset_is_held_until_our_answering_reset_is_acknowledged() {
        let now = Instant::now();
        let (mut client, mut server) = pair_with_open_channel(now);
        server.close_channel(now, 0).expect("the server closes");
        // The reset reaches the client, whose answering reset is then lost on the wire.
        let (_, client_events) = transfer(now, &mut server, &mut client);
        assert_eq!(closed_events(&client_events).len(), 1);
        let mut delayed = Vec::new();
        while let Some(packet) = client.poll_transmit(now) {
            delayed.push(packet);
        }
        assert!(!delayed.is_empty(), "the client had an answer to send");
        // Our answer is unacknowledged: a retransmission of it could still reset a reused stream, so
        // the lowest id is not free yet.
        assert_eq!(
            client.open_channel(now, "early").expect("opens"),
            2,
            "stream 0 is held while our reset is in flight"
        );
        settle(now, &mut client, &mut server);
        assert_eq!(
            client.open_channel(now, "still-held").expect("opens"),
            4,
            "and it stays held for as long as the answer has not been acknowledged"
        );
        // The delayed answer finally reaches the server, which acknowledges it.
        for packet in delayed {
            server.handle_packet(now, &packet);
        }
        settle(now, &mut client, &mut server);
        assert_eq!(
            client.open_channel(now, "late").expect("opens"),
            0,
            "acknowledged: both directions are done"
        );
    }

    #[test]
    fn a_limit_close_with_more_messages_queued_still_completes_the_reset() {
        let now = Instant::now();
        let limits = DataChannelLimits {
            max_messages_per_second: 10,
            burst: 3,
            ..DataChannelLimits::default()
        };
        let (mut client, mut server) = limited_pair(now, limits);
        // Five messages reach the server in one packet burst: three pass, the fourth trips the
        // limit and the fifth is still queued unread when the channel closes.
        for index in 0..5u8 {
            client
                .send(now, 0, true, &Bytes::copy_from_slice(&[index]))
                .expect("sends");
        }
        let (client_events, _) = settle(now, &mut client, &mut server);
        assert_eq!(closed_events(&client_events).len(), 1);
        assert!(
            !server
                .association
                .as_mut()
                .expect("association")
                .stream_ids()
                .contains(&0),
            "the stack unregistered stream 0: the peer's answering reset was not deferred forever"
        );
        assert!(
            !server.channels.contains_key(&0),
            "no stranded Closing entry"
        );
        assert_eq!(client.open_channel(now, "again").expect("reuses"), 0);
        let (_, server_events) = settle(now, &mut client, &mut server);
        assert!(server_events.contains(&DataChannelEvent::ChannelOpened {
            stream_id: 0,
            label: "again".to_owned(),
            protocol: String::new()
        }));
    }
}
