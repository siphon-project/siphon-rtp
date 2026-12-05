//! MCPTT floor control (and MCVideo transmission control) over a WebRTC data channel, for a browser
//! seat.
//!
//! A browser cannot send RTCP APP, so the floor control of a browser seat runs over a data channel
//! instead. **3GPP TS 24.380 defines no WebRTC binding; this is siphon-rtp's own convention**, kept
//! as small as possible:
//!
//! * the channel is either negotiated in SDP (RFC 8864 `a=dcmap`, see [`crate::sdp::data_channel_map::offered_floor_channel`]:
//!   open once SCTP is up, no DATA_CHANNEL_OPEN, and `a=dcsa` carries the floor `a=fmtp`), or the
//!   browser opens a data channel labelled [`FLOOR_CHANNEL_LABEL`] (`"mcptt-floor"`, or the
//!   profile's `floor_channel_label`) on the SCTP
//!   association that rides the seat's DTLS association (RFC 8831, RFC 8261). The engine opens none
//!   itself and accepts the channel the browser opens whatever its ordering and reliability;
//! * one complete floor message is one **binary** message, encoded exactly as the RTCP APP packet
//!   (RFC 3550 §6.7) would be on the wire: the 12-byte header, then the data. So the engine reads it
//!   with the parser the UDP floor stream uses and raises the same `rtcp_app` event (`stream: floor`),
//!   and builds a `send_rtcp_app` with the same writer. A controller has one interface for both;
//! * a string message, or a binary one that is not an APP packet, is counted and dropped (a debug
//!   log, no event);
//! * every **other** label is a general data channel (RFC 8831) on a two-party call's leg: its open,
//!   its messages (in order, never dropped silently) and its close surface as the `data_channel_*`
//!   events of [`crate::data_events`], and the controller sends on it and opens more with
//!   `send_data_channel` / `open_data_channel`. A leg that is not a two-party call's (a forwarding
//!   room's seat) has no event queue for them, so its other channels are accepted at the DCEP
//!   level (RFC 8832) and their messages counted and ignored, as before.
//!
//! The data channel is not a new ingress: its bytes arrive only inside the seat's authenticated DTLS
//! association (docs/security-and-nat.md, "WebRTC data channel").
//!
//! The association is owned by the DTLS driver task of the seat's leg (`dtls_session`),
//! which already owns the DTLS session: one owner, no lock, no task per packet. The driver reaches
//! the controller through the [`FloorSink`] it was given and the engine reaches the driver through a
//! bounded mailbox behind a [`FloorChannelHandle`].

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use siphon_rtp_dtls::{
    ChannelCloseReason, DataChannelError, DataChannelEvent, DataChannelHost, DataChannelLimits,
    DtlsRole, DtlsSession, PeerSctp,
};
use siphon_rtp_proto::{
    encode_data_channel_payload, DataChannelCloseReason, Event, ProfileFlags, RtcpAppStream,
};

use crate::app_events::{surface_app_to_queue, AppEventQueue, AppScope};
use crate::data_channel_metrics::{DataChannelMetrics, MessageDirection};
use crate::data_events::DataEventQueue;

/// The default label of the data channel that carries the floor (this crate's convention, see the
/// module documentation); a profile's `floor_channel_label` replaces it.
pub const FLOOR_CHANNEL_LABEL: &str = "mcptt-floor";

/// The label of the floor data channel a profile asks for: its `floor_channel_label`, else
/// [`FLOOR_CHANNEL_LABEL`].
#[must_use]
pub fn channel_label(profile: &ProfileFlags) -> String {
    profile
        .floor_channel_label
        .clone()
        .unwrap_or_else(|| FLOOR_CHANNEL_LABEL.to_string())
}

/// Floor messages queued toward the driver before a send is refused. A floor message is a few dozen
/// octets and the controller sends them at human pace, so this is a backstop, not a buffer.
const WRITER_QUEUE_CAPACITY: usize = 64;

/// Why a floor message could not be handed to the channel.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FloorChannelError {
    /// The browser has not opened the `mcptt-floor` channel (yet, or any more).
    #[error("floor data channel not open yet")]
    NotOpen,
    /// The writer queue is full: the association is not draining.
    #[error("floor data channel congested")]
    Congested,
    /// The seat's DTLS driver is gone.
    #[error("floor data channel closed")]
    Gone,
    /// The message is over the association's size limit (RFC 8841 §5).
    #[error("message over the {limit} byte data channel limit")]
    TooLarge {
        /// The limit it broke.
        limit: usize,
    },
    /// The association or the datapath refused the message after it was queued.
    #[error("not sent: {0}")]
    Refused(String),
    /// The driver did not answer in time (or dropped the message with the channel).
    #[error("floor data channel did not confirm the send within {} ms", SEND_TIMEOUT.as_millis())]
    NoVerdict,
}

/// How long a send waits for the driver to put the message on the wire.
pub const SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// Why a queued send was not put on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendRefusal {
    /// No such open channel (it closed since the handle looked, or never opened).
    NotOpen,
    /// The message is over the association's size limit.
    TooLarge {
        /// The limit it broke.
        limit: usize,
    },
    /// The association or the datapath refused the message.
    Refused(String),
}

type SendReply = tokio::sync::oneshot::Sender<Result<(), SendRefusal>>;

/// Which channel a general data send names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelTarget {
    /// The open channel with this label (the lowest stream when several share it).
    Label(String),
    /// The open channel on this SCTP stream.
    Stream(u16),
}

/// One request queued for the driver, with the channel its verdict goes back on.
pub struct Outbound(OutboundRequest);

enum OutboundRequest {
    /// A floor message: one binary message on the floor channel.
    Floor { message: Bytes, reply: SendReply },
    /// A message on a general data channel.
    Data {
        target: ChannelTarget,
        binary: bool,
        payload: Bytes,
        reply: SendReply,
    },
    /// Close a general channel the controller's connection could not finish delivering to
    /// (RFC 8831 §6.7), reporting it closed with `overflow`.
    Close { stream_id: u16 },
    /// The peer's SCTP port or message size changed in a subsequent offer on a kept DTLS association
    /// (RFC 8841 §9.3).
    Peer(PeerSctp),
    /// Open a general data channel (RFC 8832 §5).
    Open {
        label: String,
        protocol: String,
        reply: tokio::sync::oneshot::Sender<Result<u16, SendRefusal>>,
    },
}

#[cfg(test)]
impl Outbound {
    /// The queued floor message, for room tests.
    pub(crate) fn message_for_test(&self) -> &Bytes {
        match &self.0 {
            OutboundRequest::Floor { message, .. } => message,
            _ => panic!("not a floor message"),
        }
    }
}

/// A send the driver has accepted into its mailbox; [`Self::wait`] returns once the message is on the
/// wire (the SCTP association took it and the DTLS records reached the datapath) or has failed.
pub struct PendingSend(tokio::sync::oneshot::Receiver<Result<(), SendRefusal>>);

impl PendingSend {
    /// Wait for the driver's verdict, at most [`SEND_TIMEOUT`].
    ///
    /// # Errors
    /// [`FloorChannelError::Refused`] with the reason, [`FloorChannelError::NotOpen`] or
    /// [`FloorChannelError::TooLarge`] for a general data send the driver refused, or
    /// [`FloorChannelError::NoVerdict`].
    pub async fn wait(self) -> Result<(), FloorChannelError> {
        match tokio::time::timeout(SEND_TIMEOUT, self.0).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(SendRefusal::NotOpen))) => Err(FloorChannelError::NotOpen),
            Ok(Ok(Err(SendRefusal::TooLarge { limit }))) => {
                Err(FloorChannelError::TooLarge { limit })
            }
            Ok(Ok(Err(SendRefusal::Refused(reason)))) => Err(FloorChannelError::Refused(reason)),
            Ok(Err(_)) | Err(_) => Err(FloorChannelError::NoVerdict),
        }
    }
}

/// An open the driver has accepted into its mailbox; [`Self::wait`] returns the stream identifier it
/// chose.
pub struct PendingOpen(tokio::sync::oneshot::Receiver<Result<u16, SendRefusal>>);

impl PendingOpen {
    /// Wait for the driver's verdict, at most [`SEND_TIMEOUT`].
    ///
    /// # Errors
    /// [`FloorChannelError::Refused`] with the reason, or [`FloorChannelError::NoVerdict`].
    pub async fn wait(self) -> Result<u16, FloorChannelError> {
        match tokio::time::timeout(SEND_TIMEOUT, self.0).await {
            Ok(Ok(Ok(stream_id))) => Ok(stream_id),
            Ok(Ok(Err(SendRefusal::NotOpen))) => Err(FloorChannelError::NotOpen),
            Ok(Ok(Err(SendRefusal::TooLarge { limit }))) => {
                Err(FloorChannelError::TooLarge { limit })
            }
            Ok(Ok(Err(SendRefusal::Refused(reason)))) => Err(FloorChannelError::Refused(reason)),
            Ok(Err(_)) | Err(_) => Err(FloorChannelError::NoVerdict),
        }
    }
}

/// Whose party the channel's events are for: a two-party call, or a forwarding room's seat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FloorScope {
    /// A two-party call, by call key.
    Call(String),
    /// A forwarding room, by room id.
    Room(String),
}

/// Where the channel's inbound floor messages go.
#[derive(Clone)]
pub struct FloorSink {
    /// The call or room the events name.
    pub scope: FloorScope,
    /// The leg or seat tag.
    pub tag: String,
    /// The `rtcp_app` queue of the controller that owns the party.
    pub events: Option<AppEventQueue>,
    /// The label of the channel that is the floor channel; any other label is a general data
    /// channel when [`Self::data_events`] is set, and ignored when it is not.
    pub label: String,
    /// The `data_channel_*` queue of the controller that owns a two-party call; `None` for a
    /// forwarding room's seat, which has none.
    pub data_events: Option<DataEventQueue>,
}

/// What the channel counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FloorChannelStats {
    /// APP packets read from binary messages, each raised as an event.
    pub app_events: u64,
    /// Binary messages that were not (all) readable APP packets.
    pub malformed: u64,
    /// String messages on the floor channel.
    pub text_messages: u64,
    /// Messages on channels that are not the floor channel.
    pub other_channel_messages: u64,
    /// Outbound floor messages the association refused.
    pub send_failures: u64,
    /// Messages on general data channels, each raised as a `data_channel_message`.
    pub data_messages: u64,
    /// General data channels closed because the controller's queue was full.
    pub data_overflows: u64,
}

#[derive(Default)]
struct Counters {
    app_events: AtomicU64,
    malformed: AtomicU64,
    text_messages: AtomicU64,
    other_channel_messages: AtomicU64,
    send_failures: AtomicU64,
    data_messages: AtomicU64,
    data_overflows: AtomicU64,
}

struct Shared {
    open: AtomicBool,
    counters: Counters,
}

/// The engine's end of a seat's floor channel: cheap to clone, shared by whoever sends floor control
/// to the seat.
#[derive(Clone)]
pub struct FloorChannelHandle {
    shared: Arc<Shared>,
    writer: flume::Sender<Outbound>,
}

impl FloorChannelHandle {
    /// Whether the browser has opened the `mcptt-floor` channel.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.shared.open.load(Ordering::Acquire)
    }

    /// Queue one floor message (a complete RTCP APP packet) for the channel. Await the returned
    /// [`PendingSend`] for the verdict.
    ///
    /// # Errors
    /// [`FloorChannelError`]: the channel is not open, the mailbox is full, or the driver is gone.
    pub fn submit(&self, message: Bytes) -> Result<PendingSend, FloorChannelError> {
        if !self.is_open() {
            return Err(FloorChannelError::NotOpen);
        }
        let (reply, verdict) = tokio::sync::oneshot::channel();
        self.enqueue(OutboundRequest::Floor { message, reply })?;
        Ok(PendingSend(verdict))
    }

    fn enqueue(&self, request: OutboundRequest) -> Result<(), FloorChannelError> {
        self.writer
            .try_send(Outbound(request))
            .map_err(|error| match error {
                flume::TrySendError::Full(_) => FloorChannelError::Congested,
                flume::TrySendError::Disconnected(_) => FloorChannelError::Gone,
            })
    }

    /// Queue one message for a general data channel (RFC 8831 §6.6): a string message when `binary`
    /// is false, a binary one when it is true. Await the returned [`PendingSend`] for the verdict;
    /// whether the channel is open is the driver's to say, since it owns the channel table.
    ///
    /// # Errors
    /// [`FloorChannelError::Congested`] when the mailbox is full, [`FloorChannelError::Gone`] when
    /// the leg's driver has ended.
    pub fn submit_data(
        &self,
        target: ChannelTarget,
        binary: bool,
        payload: Bytes,
    ) -> Result<PendingSend, FloorChannelError> {
        let (reply, verdict) = tokio::sync::oneshot::channel();
        self.enqueue(OutboundRequest::Data {
            target,
            binary,
            payload,
            reply,
        })?;
        Ok(PendingSend(verdict))
    }

    /// Tell the leg's driver what a subsequent offer signalled of the peer's SCTP end while the DTLS
    /// association is kept (RFC 8841 §9.3): a new port closes the SCTP association (every channel is
    /// reported `association_lost`) and starts another, a port of zero closes it for good, and a new
    /// message size applies to what is sent from now on. Never dropped: a full mailbox is waited on.
    pub fn set_peer(&self, peer: PeerSctp) {
        let request = Outbound(OutboundRequest::Peer(peer));
        match self.writer.try_send(request) {
            Ok(()) | Err(flume::TrySendError::Disconnected(_)) => {}
            Err(flume::TrySendError::Full(request)) => {
                let writer = self.writer.clone();
                tokio::spawn(async move {
                    let _ = writer.send_async(request).await;
                });
            }
        }
    }

    /// Ask the leg's driver to close the general channel on `stream_id` with `overflow`: events for
    /// it were taken off the controller's queue and not written (the connection ended or a write
    /// failed), so resuming it would leave a silent gap. Never drops the request: a full mailbox
    /// is waited on by a task.
    pub fn close_undelivered(&self, stream_id: u16) {
        let request = Outbound(OutboundRequest::Close { stream_id });
        match self.writer.try_send(request) {
            Ok(()) | Err(flume::TrySendError::Disconnected(_)) => {}
            Err(flume::TrySendError::Full(request)) => {
                let writer = self.writer.clone();
                match tokio::runtime::Handle::try_current() {
                    Ok(runtime) => {
                        runtime.spawn(async move {
                            let _ = writer.send_async(request).await;
                        });
                    }
                    Err(_) => tracing::error!(
                        target: "siphon_rtp::control", stream_id,
                        "data channel with undelivered events could not be closed: mailbox full"
                    ),
                }
            }
        }
    }

    /// Queue the opening of a general data channel labelled `label` (RFC 8832 §5.1, reliable and
    /// ordered). The channel is usable once the peer acknowledges it and the `data_channel_open`
    /// event is raised.
    ///
    /// # Errors
    /// As [`Self::submit_data`].
    pub fn open_data(&self, label: &str, protocol: &str) -> Result<PendingOpen, FloorChannelError> {
        let (reply, verdict) = tokio::sync::oneshot::channel();
        self.enqueue(OutboundRequest::Open {
            label: label.to_owned(),
            protocol: protocol.to_owned(),
            reply,
        })?;
        Ok(PendingOpen(verdict))
    }

    /// Mark the channel open as the browser's `ChannelOpened` would, for room tests that have no
    /// DTLS association.
    #[cfg(test)]
    pub(crate) fn open_for_test(&self) {
        self.shared.open.store(true, Ordering::Release);
    }

    /// What the channel counted so far.
    #[must_use]
    pub fn stats(&self) -> FloorChannelStats {
        let counters = &self.shared.counters;
        FloorChannelStats {
            app_events: counters.app_events.load(Ordering::Relaxed),
            malformed: counters.malformed.load(Ordering::Relaxed),
            text_messages: counters.text_messages.load(Ordering::Relaxed),
            other_channel_messages: counters.other_channel_messages.load(Ordering::Relaxed),
            send_failures: counters.send_failures.load(Ordering::Relaxed),
            data_messages: counters.data_messages.load(Ordering::Relaxed),
            data_overflows: counters.data_overflows.load(Ordering::Relaxed),
        }
    }
}

/// What a leg's data channels run under, chosen by whoever builds the channel: the operator's limits
/// ([`crate::data_channel_settings::DataChannelSettings`]) and the engine's counters. A required
/// argument of [`floor_channel`], so a leg cannot be built without deciding its limits.
#[derive(Clone, Default)]
pub struct ChannelConfig {
    /// What a peer may do to the leg's association (size, rate, burst).
    pub limits: DataChannelLimits,
    /// Where the leg counts channel closes and messages; `None` counts nothing (tests, benches).
    pub metrics: Option<Arc<DataChannelMetrics>>,
}

/// The driver's end of a seat's floor channel. Cloned into each driver the bridge spawns for the
/// seat's endpoint, so a re-registration keeps the channel.
#[derive(Clone)]
pub struct FloorChannelPlan {
    /// The limits the leg's SCTP association runs under and the counters it bumps.
    config: ChannelConfig,
    /// What the peer signalled of its SCTP end (RFC 8841): the default for a floor or audio leg, the
    /// peer's own values for a data-only one ([`crate::dtls_bridge::DtlsBridge::set_channel_peer`]).
    peer: PeerSctp,
    sink: FloorSink,
    shared: Arc<Shared>,
    writer: flume::Receiver<Outbound>,
    /// The SCTP stream the SDP negotiated for the floor channel (RFC 8864 `a=dcmap`), when it did.
    negotiated_stream: Option<u16>,
}

impl FloorChannelPlan {
    /// The floor channel is a stream the SDP negotiated (RFC 8864 §6.5): the driver opens it without
    /// DCEP when the association is up, and binds it as it binds a channel the browser opens.
    #[must_use]
    pub fn with_negotiated_stream(mut self, stream_id: u16) -> Self {
        self.negotiated_stream = Some(stream_id);
        self
    }
}

/// A new floor channel: the handle the engine sends through, and the plan the DTLS driver runs.
#[must_use]
pub fn floor_channel(
    sink: FloorSink,
    config: ChannelConfig,
) -> (FloorChannelHandle, FloorChannelPlan) {
    let shared = Arc::new(Shared {
        open: AtomicBool::new(false),
        counters: Counters::default(),
    });
    let (sender, receiver) = flume::bounded(WRITER_QUEUE_CAPACITY);
    (
        FloorChannelHandle {
            shared: shared.clone(),
            writer: sender,
        },
        FloorChannelPlan {
            config,
            peer: PeerSctp::default(),
            sink,
            shared,
            writer: receiver,
            negotiated_stream: None,
        },
    )
}

/// General data channels one leg carries at once (peer-opened, ours, and ours still awaiting the
/// ACK). A peer past it has the channel reset (RFC 8831 §6.7) unreported, so a hostile but
/// authenticated peer cannot grow the channel table or the controller's event queue by opening
/// channels without end.
pub const MAX_GENERAL_CHANNELS: usize = 64;

/// What a general channel's close is reported as.
fn close_reason(reason: ChannelCloseReason) -> DataChannelCloseReason {
    match reason {
        ChannelCloseReason::Local => DataChannelCloseReason::Local,
        ChannelCloseReason::Peer => DataChannelCloseReason::Peer,
        ChannelCloseReason::Overflow => DataChannelCloseReason::Overflow,
        ChannelCloseReason::Rate => DataChannelCloseReason::Rate,
        ChannelCloseReason::TooLarge => DataChannelCloseReason::TooLarge,
        // `ChannelCloseReason` is `#[non_exhaustive]`: a cause this build does not know ended the
        // channel without the peer or the controller choosing it, which is the association's doing.
        _ => DataChannelCloseReason::AssociationLost,
    }
}

/// The DTLS driver's data channel state: the SCTP association, which stream is the floor, and which
/// are general channels. Public so the per-message benchmark can drive it without sockets.
pub struct ChannelDriver {
    host: DataChannelHost,
    plan: FloorChannelPlan,
    /// The SCTP stream of the `mcptt-floor` channel once the browser opened it.
    floor_stream: Option<u16>,
    /// The general channels reported open to the controller, by stream, with their labels. Each
    /// holds a reserved close slot in the controller's queue until its `data_channel_closed` is
    /// queued ([`DataEventQueue::push_open`]).
    general: HashMap<u16, String>,
    /// Channels we opened that the peer has not acknowledged yet.
    opening: HashSet<u16>,
    writer: Option<flume::Receiver<Outbound>>,
    role: DtlsRole,
    /// The DTLS association is up, so an SCTP association may be started.
    established: bool,
    /// Sends written to the association whose verdict waits for the DTLS records to be sent.
    awaiting_wire: Vec<SendReply>,
}

impl ChannelDriver {
    /// The SCTP host of `plan`, with the floor stream registered when the SDP mapped it.
    fn new_host(role: DtlsRole, plan: &FloorChannelPlan) -> DataChannelHost {
        let mut host = DataChannelHost::with_peer(role, plan.config.limits, plan.peer);
        // RFC 8864 §6.5: a mapped channel is open once SCTP is up; its `ChannelOpened` binds it.
        if let Some(stream_id) = plan.negotiated_stream {
            host.negotiate_channel(stream_id, &plan.sink.label);
        }
        host
    }

    pub fn new(role: DtlsRole, plan: FloorChannelPlan) -> Self {
        Self {
            host: Self::new_host(role, &plan),
            role,
            established: false,
            writer: Some(plan.writer.clone()),
            awaiting_wire: Vec::new(),
            plan,
            floor_stream: None,
            general: HashMap::new(),
            opening: HashSet::new(),
        }
    }

    /// The limits the leg's SCTP host runs under, read from the host itself.
    #[cfg(test)]
    fn host_limits(&self) -> DataChannelLimits {
        self.host.limits()
    }

    /// Count one message through the association in `direction`, when the leg is counted.
    fn count_message(&self, direction: MessageDirection, bytes: usize) {
        if let Some(metrics) = &self.plan.config.metrics {
            metrics.record_message(direction, bytes);
        }
    }

    /// The mailbox the engine's floor sends arrive on, until it closes.
    pub fn writer(&self) -> Option<flume::Receiver<Outbound>> {
        self.writer.clone()
    }

    /// The writer mailbox closed (every handle was dropped): stop reading it.
    pub fn writer_closed(&mut self) {
        self.writer = None;
    }

    /// The DTLS handshake keyed the leg: send the SCTP INIT (RFC 8841 §6; the host breaks a tie with
    /// the peer's INIT by DTLS role).
    pub fn on_keyed(&mut self, now: Instant) {
        self.established = true;
        if let Err(error) = self.host.start(now) {
            tracing::warn!(
                target: "siphon_rtp::media", tag = %self.plan.sink.tag, %error,
                "SCTP association could not be started; the data channels stay closed"
            );
        }
    }

    /// An SCTP packet arrived as DTLS application data.
    pub fn on_packet(&mut self, now: Instant, packet: &[u8]) {
        let ignored = self.host.counters().open_on_negotiated_stream;
        let events = self.host.handle_packet(now, packet);
        if self.host.counters().open_on_negotiated_stream != ignored {
            tracing::warn!(
                target: "siphon_rtp::media", tag = %self.plan.sink.tag,
                "DATA_CHANNEL_OPEN on a stream the SDP negotiated (RFC 8864 §6.5); ignored"
            );
        }
        self.apply(now, &events);
    }

    /// A subsequent offer changed the peer's SCTP end on the kept DTLS association (RFC 8841 §9.3).
    fn set_peer(&mut self, now: Instant, peer: PeerSctp) {
        if peer.port == self.plan.peer.port {
            self.host.set_peer_max_message_size(peer.max_message_size);
            self.plan.peer = peer;
            return;
        }
        // The SCTP association is closed and another established; the DTLS one is untouched.
        self.plan.shared.open.store(false, Ordering::Release);
        let streams: Vec<u16> = self.general.keys().copied().collect();
        for stream in streams {
            self.report_closed(stream, DataChannelCloseReason::AssociationLost);
        }
        self.opening.clear();
        self.floor_stream = None;
        self.plan.peer = peer;
        self.host = Self::new_host(self.role, &self.plan);
        if self.established {
            self.on_keyed(now);
        }
    }

    /// The SCTP timer fired.
    pub fn on_timeout(&mut self, now: Instant) {
        let events = self.host.handle_timeout(now);
        self.apply(now, &events);
    }

    /// When the SCTP association next needs [`Self::on_timeout`].
    pub fn poll_timeout(&self) -> Option<Instant> {
        self.host.poll_timeout()
    }

    /// The controller queued a request toward the peer. A floor message is written as one binary
    /// message; a general message on its channel; an open starts a channel. The verdict of a send is
    /// held until [`Self::complete_sends`] says the DTLS records left; a request the association
    /// refuses is answered at once.
    pub fn on_outbound(&mut self, now: Instant, outbound: Outbound) {
        match outbound.0 {
            OutboundRequest::Floor { message, reply } => self.send_floor(now, &message, reply),
            OutboundRequest::Data {
                target,
                binary,
                payload,
                reply,
            } => self.send_general(now, &target, binary, &payload, reply),
            OutboundRequest::Close { stream_id } => self.close_undelivered(now, stream_id),
            OutboundRequest::Peer(peer) => self.set_peer(now, peer),
            OutboundRequest::Open {
                label,
                protocol,
                reply,
            } => {
                let _ = reply.send(self.open_general(now, &label, &protocol));
            }
        }
    }

    /// Close general channel `stream_id` because the controller's connection took events for it off
    /// its queue and never wrote them. The reset is RFC 8831 §6.7; the close is reported once.
    fn close_undelivered(&mut self, now: Instant, stream_id: u16) {
        if !self.general.contains_key(&stream_id) {
            return;
        }
        self.plan
            .shared
            .counters
            .data_overflows
            .fetch_add(1, Ordering::Relaxed);
        tracing::error!(
            target: "siphon_rtp::control", tag = %self.plan.sink.tag, stream = stream_id,
            "data channel closed: events for it were taken off the controller's queue and not delivered"
        );
        if let Err(error) =
            self.host
                .close_channel_because(now, stream_id, ChannelCloseReason::Overflow)
        {
            tracing::debug!(
                target: "siphon_rtp::media", tag = %self.plan.sink.tag, %error,
                "channel with undelivered events already gone"
            );
        }
        self.report_closed(stream_id, DataChannelCloseReason::Overflow);
    }

    fn send_floor(&mut self, now: Instant, message: &Bytes, reply: SendReply) {
        let counters = &self.plan.shared.counters;
        let Some(stream) = self.floor_stream else {
            // The channel closed between the handle's check and now.
            counters.send_failures.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(
                target: "siphon_rtp::media", tag = %self.plan.sink.tag,
                "floor message queued for a channel that closed; dropped"
            );
            let _ = reply.send(Err(SendRefusal::Refused(
                "floor data channel closed".to_owned(),
            )));
            return;
        };
        match self.host.send(now, stream, true, message) {
            Ok(()) => {
                self.count_message(MessageDirection::Out, message.len());
                self.awaiting_wire.push(reply);
            }
            Err(error) => {
                counters.send_failures.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    target: "siphon_rtp::media", tag = %self.plan.sink.tag, %error,
                    "floor message could not be written to the data channel"
                );
                let _ = reply.send(Err(SendRefusal::Refused(error.to_string())));
            }
        }
    }

    /// The stream a send names, if it is an open general channel. The floor channel is never one:
    /// it keeps its `rtcp_app` path.
    fn resolve(&self, target: &ChannelTarget) -> Option<u16> {
        match target {
            ChannelTarget::Stream(stream) => self.general.contains_key(stream).then_some(*stream),
            ChannelTarget::Label(label) => self
                .general
                .iter()
                .filter(|(_, candidate)| *candidate == label)
                .map(|(stream, _)| *stream)
                .min(),
        }
    }

    fn send_general(
        &mut self,
        now: Instant,
        target: &ChannelTarget,
        binary: bool,
        payload: &Bytes,
        reply: SendReply,
    ) {
        let counters = &self.plan.shared.counters;
        let Some(stream) = self.resolve(target) else {
            counters.send_failures.fetch_add(1, Ordering::Relaxed);
            let _ = reply.send(Err(SendRefusal::NotOpen));
            return;
        };
        // RFC 8831 §6.6 one SCTP user message; the host refuses one over its limit (RFC 8841 §5).
        match self.host.send(now, stream, binary, payload) {
            Ok(()) => {
                self.count_message(MessageDirection::Out, payload.len());
                self.awaiting_wire.push(reply);
            }
            Err(error) => {
                counters.send_failures.fetch_add(1, Ordering::Relaxed);
                let refusal = match error {
                    DataChannelError::TooLarge { limit, .. } => SendRefusal::TooLarge { limit },
                    DataChannelError::NotConnected | DataChannelError::UnknownChannel(_) => {
                        SendRefusal::NotOpen
                    }
                    DataChannelError::Sctp(reason) => SendRefusal::Refused(reason),
                };
                tracing::debug!(
                    target: "siphon_rtp::media", tag = %self.plan.sink.tag, stream, ?refusal,
                    "data channel message refused"
                );
                let _ = reply.send(Err(refusal));
            }
        }
    }

    /// RFC 8832 §5: start a channel. The stream identifier follows the DTLS role's parity (§6).
    fn open_general(
        &mut self,
        now: Instant,
        label: &str,
        protocol: &str,
    ) -> Result<u16, SendRefusal> {
        if self.plan.sink.data_events.is_none() {
            return Err(SendRefusal::Refused(
                "this leg has no controller queue for data channels".to_owned(),
            ));
        }
        if label == self.plan.sink.label {
            return Err(SendRefusal::Refused(format!(
                "label {label:?} is the floor channel's; floor control uses send_rtcp_app"
            )));
        }
        if self.general.len() + self.opening.len() >= MAX_GENERAL_CHANNELS {
            return Err(SendRefusal::Refused(format!(
                "the leg already carries {MAX_GENERAL_CHANNELS} data channels"
            )));
        }
        let stream = self
            .host
            .open_channel_with_protocol(now, label, protocol)
            .map_err(|error| match error {
                // RFC 9260 §5.1: nothing can be opened before the association is up.
                DataChannelError::NotConnected => SendRefusal::NotOpen,
                other => SendRefusal::Refused(other.to_string()),
            })?;
        self.opening.insert(stream);
        Ok(stream)
    }

    /// Answer every send written since the last call: `Ok` when its DTLS records were handed to the
    /// datapath, else the reason they were not.
    pub fn complete_sends(&mut self, result: &Result<(), String>) {
        for reply in self.awaiting_wire.drain(..) {
            if result.is_err() {
                self.plan
                    .shared
                    .counters
                    .send_failures
                    .fetch_add(1, Ordering::Relaxed);
            }
            let _ = reply.send(result.clone().map_err(SendRefusal::Refused));
        }
    }

    /// Hand every SCTP packet the association has queued to `send`.
    pub fn drain_with(&mut self, now: Instant, mut send: impl FnMut(Bytes)) {
        while let Some(packet) = self.host.poll_transmit(now) {
            send(packet);
        }
    }

    /// Write every SCTP packet the association has queued into the DTLS session.
    ///
    /// # Errors
    /// The first packet DTLS refused (the message is then not on the wire).
    pub fn drain(&mut self, now: Instant, session: &mut DtlsSession) -> Result<(), String> {
        let mut outcome = Ok(());
        while let Some(packet) = self.host.poll_transmit(now) {
            if let Err(error) = session.write_application_data(now, &packet) {
                tracing::debug!(
                    target: "siphon_rtp::media", tag = %self.plan.sink.tag, %error,
                    "SCTP packet could not be sent over DTLS; dropped"
                );
                if outcome.is_ok() {
                    outcome = Err(error.to_string());
                }
            }
        }
        outcome
    }

    /// The call key and leg tag the controller's events name.
    fn call_and_tag(&self) -> Option<(&str, &str)> {
        match &self.plan.sink.scope {
            FloorScope::Call(call) => Some((call.as_str(), self.plan.sink.tag.as_str())),
            FloorScope::Room(_) => None,
        }
    }

    fn apply(&mut self, now: Instant, events: &[DataChannelEvent]) {
        for event in events {
            match event {
                DataChannelEvent::ChannelOpened {
                    stream_id,
                    label,
                    protocol,
                } => self.on_opened(now, *stream_id, label, protocol),
                DataChannelEvent::Message {
                    stream_id,
                    binary,
                    data,
                } => self.on_message(now, *stream_id, *binary, data),
                DataChannelEvent::Lost => {
                    self.floor_stream = None;
                    self.plan.shared.open.store(false, Ordering::Release);
                    tracing::info!(
                        target: "siphon_rtp::media", tag = %self.plan.sink.tag,
                        "SCTP association lost; data channels closed"
                    );
                }
                DataChannelEvent::ChannelClosed {
                    stream_id, reason, ..
                } => {
                    // RFC 8831 §6.7: the channel is gone (peer reset, a limit, or the association).
                    if self.floor_stream == Some(*stream_id) {
                        self.floor_stream = None;
                        self.plan.shared.open.store(false, Ordering::Release);
                        tracing::info!(
                            target: "siphon_rtp::media", tag = %self.plan.sink.tag,
                            stream = stream_id, ?reason, "floor data channel closed"
                        );
                    } else {
                        self.opening.remove(stream_id);
                        self.report_closed(*stream_id, close_reason(*reason));
                    }
                }
                DataChannelEvent::Connected => {
                    tracing::debug!(
                        target: "siphon_rtp::media", tag = %self.plan.sink.tag,
                        "SCTP association established"
                    );
                }
                _ => {}
            }
        }
    }

    fn on_opened(&mut self, now: Instant, stream_id: u16, label: &str, protocol: &str) {
        let ours = self.opening.remove(&stream_id);
        if !ours && label == self.plan.sink.label && self.floor_stream.is_none() {
            self.floor_stream = Some(stream_id);
            self.plan.shared.open.store(true, Ordering::Release);
            tracing::info!(
                target: "siphon_rtp::media", tag = %self.plan.sink.tag,
                stream = stream_id, "floor data channel open"
            );
            return;
        }
        // The floor label is the floor's alone: a second channel carrying it is neither a general
        // channel nor the floor, and its messages are counted and ignored.
        if label == self.plan.sink.label {
            tracing::debug!(
                target: "siphon_rtp::media", tag = %self.plan.sink.tag,
                stream = stream_id, label = %label,
                "second channel with the floor label accepted; its messages are ignored"
            );
            return;
        }
        let Some(queue) = self.plan.sink.data_events.clone() else {
            tracing::debug!(
                target: "siphon_rtp::media", tag = %self.plan.sink.tag,
                stream = stream_id, label = %label,
                "data channel accepted but not the floor channel; its messages are ignored"
            );
            return;
        };
        let Some((call, tag)) = self.call_and_tag() else {
            return;
        };
        let open = Event::DataChannelOpen {
            call_id: call.to_owned(),
            from_tag: tag.to_owned(),
            label: label.to_owned(),
            stream_id,
            protocol: protocol.to_owned(),
        };
        let admitted = self.general.len() < MAX_GENERAL_CHANNELS && queue.push_open(open).is_ok();
        if admitted {
            self.general.insert(stream_id, label.to_owned());
            tracing::info!(
                target: "siphon_rtp::media", tag = %self.plan.sink.tag,
                stream = stream_id, label = %label, "data channel open"
            );
            return;
        }
        // RFC 8831 §6.7: reset it. It was never reported open, so no close is reported either, but
        // the refusal is loud and counted.
        self.plan
            .shared
            .counters
            .data_overflows
            .fetch_add(1, Ordering::Relaxed);
        tracing::error!(
            target: "siphon_rtp::control", tag = %self.plan.sink.tag, stream = stream_id,
            label = %label,
            "data channel refused: the leg is at its channel limit or the controller's data channel \
             queue is full; the channel was reset"
        );
        if let Err(error) =
            self.host
                .close_channel_because(now, stream_id, ChannelCloseReason::Overflow)
        {
            tracing::debug!(
                target: "siphon_rtp::media", tag = %self.plan.sink.tag, %error,
                "refused data channel already gone"
            );
        }
    }

    fn on_message(&mut self, now: Instant, stream_id: u16, binary: bool, data: &Bytes) {
        self.count_message(MessageDirection::In, data.len());
        if self.floor_stream == Some(stream_id) {
            self.on_floor_message(binary, data);
            return;
        }
        let counters = &self.plan.shared.counters;
        let Some(label) = self.general.get(&stream_id) else {
            counters
                .other_channel_messages
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        let (Some(queue), Some((call, tag))) =
            (self.plan.sink.data_events.as_ref(), self.call_and_tag())
        else {
            return;
        };
        let event = Event::DataChannelMessage {
            call_id: call.to_owned(),
            from_tag: tag.to_owned(),
            label: label.clone(),
            stream_id,
            binary,
            payload: encode_data_channel_payload(binary, data),
        };
        if queue.push_message(event).is_ok() {
            counters.data_messages.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // The controller is not keeping up. RFC 8831 §6.7: reset the stream rather than lose the
        // message silently, and report the close (its slot is reserved).
        counters.data_overflows.fetch_add(1, Ordering::Relaxed);
        tracing::error!(
            target: "siphon_rtp::control", tag = %self.plan.sink.tag, stream = stream_id,
            "data channel closed: the controller's data channel queue is full"
        );
        match self
            .host
            .close_channel_because(now, stream_id, ChannelCloseReason::Overflow)
        {
            Ok(_) => {}
            Err(error) => tracing::debug!(
                target: "siphon_rtp::media", tag = %self.plan.sink.tag, %error,
                "overflowing data channel already gone"
            ),
        }
        self.report_closed(stream_id, DataChannelCloseReason::Overflow);
    }

    /// Queue the `data_channel_closed` of a general channel that was reported open, once. A stream
    /// that was never reported (the floor, a refused channel, a second floor-label one) reports
    /// nothing.
    fn report_closed(&mut self, stream_id: u16, reason: DataChannelCloseReason) {
        let Some(label) = self.general.remove(&stream_id) else {
            return;
        };
        if let Some(metrics) = &self.plan.config.metrics {
            metrics.record_close(reason);
        }
        let (Some(queue), Some((call, tag))) =
            (self.plan.sink.data_events.as_ref(), self.call_and_tag())
        else {
            return;
        };
        queue.push_closed(Event::DataChannelClosed {
            call_id: call.to_owned(),
            from_tag: tag.to_owned(),
            label,
            stream_id,
            reason,
        });
    }

    fn on_floor_message(&self, binary: bool, data: &Bytes) {
        let counters = &self.plan.shared.counters;
        if !binary {
            counters.text_messages.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(
                target: "siphon_rtp::media", tag = %self.plan.sink.tag,
                "string message on the floor data channel; dropped (floor messages are binary)"
            );
            return;
        }
        let (mut raised, mut malformed) = (0u64, 0u64);
        let scope = match &self.plan.sink.scope {
            FloorScope::Call(call) => AppScope::Call(call),
            FloorScope::Room(room) => AppScope::Room(room),
        };
        surface_app_to_queue(
            scope,
            &self.plan.sink.tag,
            self.plan.sink.events.as_ref(),
            RtcpAppStream::Floor,
            data,
            &mut raised,
            &mut malformed,
        );
        counters.app_events.fetch_add(raised, Ordering::Relaxed);
        counters.malformed.fetch_add(malformed, Ordering::Relaxed);
    }
}

impl FloorChannelPlan {
    /// Replace the peer's SCTP end, returning what it was.
    pub(crate) fn replace_peer(&mut self, peer: PeerSctp) -> PeerSctp {
        std::mem::replace(&mut self.peer, peer)
    }
}

impl Drop for ChannelDriver {
    fn drop(&mut self) {
        // The association dies with the driver, so the channel is closed to every sender, and every
        // general channel still reported open is reported closed: exactly one close per channel, and
        // the slot it reserved in the controller's queue is used rather than leaked.
        self.plan.shared.open.store(false, Ordering::Release);
        let streams: Vec<u16> = self.general.keys().copied().collect();
        for stream in streams {
            self.report_closed(stream, DataChannelCloseReason::AssociationLost);
        }
    }
}

/// Why a floor message could not be framed for the channel.
#[derive(Debug, thiserror::Error)]
pub enum FloorFrameError {
    /// The request is not a valid RTCP APP packet.
    #[error("{0}")]
    Packet(#[from] siphon_rtp_media::rtcp::AppWriteError),
    /// The channel refused it.
    #[error("{0}")]
    Channel(#[from] FloorChannelError),
}

/// Build the RTCP APP packet of a floor `request` (RFC 3550 §6.7) and queue it as one binary message
/// on `channel`. `ssrc` is the packet's SSRC; the controller's, else the caller's default.
///
/// # Errors
/// [`FloorFrameError`] for an invalid packet or a channel that is not open.
pub fn submit_floor_message(
    channel: &FloorChannelHandle,
    ssrc: u32,
    name: [u8; 4],
    subtype: u8,
    payload: &[u8],
) -> Result<PendingSend, FloorFrameError> {
    let mut buffer = vec![0u8; crate::app_events::MAX_APP_DATAGRAM];
    let length = siphon_rtp_media::rtcp::write_app(subtype, ssrc, name, payload, &mut buffer)?;
    buffer.truncate(length);
    Ok(channel.submit(Bytes::from(buffer))?)
}

/// [`submit_floor_message`], then wait until the message is on the wire.
///
/// # Errors
/// [`FloorFrameError`] for an invalid packet, a channel that is not open, or a send that failed.
pub async fn send_floor_message(
    channel: &FloorChannelHandle,
    ssrc: u32,
    name: [u8; 4],
    subtype: u8,
    payload: &[u8],
) -> Result<(), FloorFrameError> {
    submit_floor_message(channel, ssrc, name, subtype, payload)?
        .wait()
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use siphon_rtp_proto::Event;

    use super::*;
    use crate::metrics::Metrics;

    /// RFC 3550 §6.7 APP packet: version 2, subtype 0, name "MCPT", data `00 02 05 00`.
    const FLOOR_REQUEST: [u8; 16] = [
        0x80, 0xCC, 0x00, 0x03, 0x11, 0x22, 0x33, 0x44, 0x4D, 0x43, 0x50, 0x54, 0x00, 0x02, 0x05,
        0x00,
    ];

    fn driver() -> (ChannelDriver, FloorChannelHandle, AppEventQueue) {
        let queue = AppEventQueue::new(16, Arc::new(Metrics::new()));
        let (handle, plan) = floor_channel(
            FloorSink {
                scope: FloorScope::Room("room".into()),
                tag: "seat".into(),
                events: Some(queue.clone()),
                label: FLOOR_CHANNEL_LABEL.into(),
                data_events: None,
            },
            ChannelConfig::default(),
        );
        (ChannelDriver::new(DtlsRole::Server, plan), handle, queue)
    }

    fn driver_with_label(label: &str) -> (ChannelDriver, FloorChannelHandle, AppEventQueue) {
        let queue = AppEventQueue::new(16, Arc::new(Metrics::new()));
        let (handle, plan) = floor_channel(
            FloorSink {
                scope: FloorScope::Room("room".into()),
                tag: "seat".into(),
                events: Some(queue.clone()),
                label: label.into(),
                data_events: None,
            },
            ChannelConfig::default(),
        );
        (ChannelDriver::new(DtlsRole::Server, plan), handle, queue)
    }

    fn open(driver: &mut ChannelDriver, stream_id: u16, label: &str) {
        driver.apply(
            Instant::now(),
            &[DataChannelEvent::ChannelOpened {
                stream_id,
                label: label.into(),
                protocol: String::new(),
            }],
        );
    }

    fn message(binary: bool, data: &[u8]) -> DataChannelEvent {
        DataChannelEvent::Message {
            stream_id: 0,
            binary,
            data: Bytes::copy_from_slice(data),
        }
    }

    #[test]
    fn a_binary_floor_message_raises_one_rtcp_app_event() {
        let (mut driver, handle, queue) = driver();
        open(&mut driver, 0, FLOOR_CHANNEL_LABEL);
        assert!(handle.is_open());
        driver.apply(Instant::now(), &[message(true, &FLOOR_REQUEST)]);
        let events: Vec<Event> = queue.receiver().try_iter().collect();
        assert_eq!(events.len(), 1);
        match &events[0] {
            Event::RtcpApp {
                conference_id,
                call_id,
                from_tag,
                stream,
                ssrc,
                name,
                subtype,
                payload,
            } => {
                assert_eq!(conference_id.as_deref(), Some("room"));
                assert_eq!(*call_id, None);
                assert_eq!(from_tag, "seat");
                assert_eq!(*stream, RtcpAppStream::Floor);
                assert_eq!(*ssrc, 0x1122_3344);
                assert_eq!(name, "MCPT");
                assert_eq!(*subtype, 0);
                assert_eq!(payload, &[0x00, 0x02, 0x05, 0x00]);
            }
            other => panic!("unexpected event {other:?}"),
        }
        assert_eq!(handle.stats().app_events, 1);
    }

    #[test]
    fn a_call_scope_names_the_call_not_a_room() {
        let queue = AppEventQueue::new(4, Arc::new(Metrics::new()));
        let (_handle, plan) = floor_channel(
            FloorSink {
                scope: FloorScope::Call("call-1".into()),
                tag: "leg".into(),
                events: Some(queue.clone()),
                label: FLOOR_CHANNEL_LABEL.into(),
                data_events: None,
            },
            ChannelConfig::default(),
        );
        let mut driver = ChannelDriver::new(DtlsRole::Server, plan);
        open(&mut driver, 0, FLOOR_CHANNEL_LABEL);
        driver.apply(Instant::now(), &[message(true, &FLOOR_REQUEST)]);
        match queue.receiver().try_recv() {
            Ok(Event::RtcpApp {
                call_id,
                conference_id,
                ..
            }) => {
                assert_eq!(call_id.as_deref(), Some("call-1"));
                assert_eq!(conference_id, None);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn a_string_message_is_counted_and_raises_nothing() {
        let (mut driver, handle, queue) = driver();
        open(&mut driver, 0, FLOOR_CHANNEL_LABEL);
        driver.apply(Instant::now(), &[message(false, b"hello")]);
        assert!(queue.is_empty());
        assert_eq!(handle.stats().text_messages, 1);
    }

    #[test]
    fn a_malformed_binary_message_is_counted_and_raises_nothing() {
        let (mut driver, handle, queue) = driver();
        open(&mut driver, 0, FLOOR_CHANNEL_LABEL);
        driver.apply(Instant::now(), &[message(true, &FLOOR_REQUEST[..9])]);
        assert!(queue.is_empty());
        assert_eq!(handle.stats().malformed, 1);
        assert_eq!(handle.stats().app_events, 0);
    }

    #[test]
    fn a_channel_with_another_label_is_accepted_but_its_messages_are_ignored() {
        let (mut driver, handle, queue) = driver();
        open(&mut driver, 0, "chat");
        assert!(!handle.is_open(), "only mcptt-floor opens the floor");
        driver.apply(Instant::now(), &[message(true, &FLOOR_REQUEST)]);
        assert!(queue.is_empty());
        assert_eq!(handle.stats().other_channel_messages, 1);
    }

    #[test]
    fn a_configured_label_opens_the_floor_and_carries_app_both_ways() {
        let (mut driver, handle, queue) = driver_with_label("mcvideo-transmission");
        open(&mut driver, 0, "mcvideo-transmission");
        assert!(handle.is_open());
        driver.apply(Instant::now(), &[message(true, &FLOOR_REQUEST)]);
        assert_eq!(queue.receiver().try_iter().count(), 1, "inbound APP raised");
        let _pending =
            submit_floor_message(&handle, 1, *b"MCV1", 3, &[0, 0, 0, 0]).expect("queued");
        let queued = driver
            .writer()
            .expect("mailbox")
            .try_recv()
            .expect("queued");
        assert_eq!(
            &queued.message_for_test()[8..12],
            b"MCV1",
            "outbound APP framed"
        );
    }

    #[test]
    fn the_default_label_does_not_open_the_floor_when_another_is_configured() {
        let (mut driver, handle, queue) = driver_with_label("mcvideo-transmission");
        open(&mut driver, 0, FLOOR_CHANNEL_LABEL);
        assert!(!handle.is_open());
        driver.apply(Instant::now(), &[message(true, &FLOOR_REQUEST)]);
        assert!(queue.is_empty());
        assert_eq!(handle.stats().other_channel_messages, 1);
    }

    #[test]
    fn the_label_comes_from_the_profile_with_mcptt_floor_as_the_default() {
        assert_eq!(channel_label(&ProfileFlags::default()), "mcptt-floor");
        let profile = ProfileFlags {
            floor_channel_label: Some("tc".into()),
            ..Default::default()
        };
        assert_eq!(channel_label(&profile), "tc");
    }

    /// Run a driver (the engine, DTLS server) and a raw peer host (the browser, DTLS client) to a
    /// settled state, moving every SCTP packet between them.
    fn settle(driver: &mut ChannelDriver, peer: &mut DataChannelHost, now: Instant) {
        for _ in 0..32 {
            let mut moved = 0;
            while let Some(packet) = peer.poll_transmit(now) {
                moved += 1;
                driver.on_packet(now, &packet);
            }
            let mut packets = Vec::new();
            driver.drain_with(now, |packet| packets.push(packet));
            for packet in packets {
                moved += 1;
                peer.handle_packet(now, &packet);
            }
            if moved == 0 {
                break;
            }
        }
    }

    #[test]
    fn a_negotiated_floor_stream_binds_without_a_data_channel_open_and_carries_app_both_ways() {
        // RFC 8864 §6.5: the client negotiated stream 0 in SDP; no DATA_CHANNEL_OPEN is sent.
        let queue = AppEventQueue::new(16, Arc::new(Metrics::new()));
        let (handle, plan) = floor_channel(
            FloorSink {
                scope: FloorScope::Room("room".into()),
                tag: "seat".into(),
                events: Some(queue.clone()),
                label: FLOOR_CHANNEL_LABEL.into(),
                data_events: None,
            },
            ChannelConfig::default(),
        );
        let mut driver = ChannelDriver::new(DtlsRole::Server, plan.with_negotiated_stream(0));
        let mut browser = DataChannelHost::new(DtlsRole::Client);
        browser.negotiate_channel(0, FLOOR_CHANNEL_LABEL);
        let now = Instant::now();
        browser.start(now).expect("starts");
        settle(&mut driver, &mut browser, now);
        assert!(handle.is_open(), "bound from the negotiated mapping");
        assert_eq!(driver.floor_stream, Some(0));

        browser
            .send(now, 0, true, &Bytes::from_static(&FLOOR_REQUEST))
            .expect("browser sends");
        settle(&mut driver, &mut browser, now);
        assert_eq!(
            queue.receiver().try_iter().count(),
            1,
            "Floor Request raised"
        );

        let _pending =
            submit_floor_message(&handle, 1, *b"MCPT", 1, &[0, 0, 0, 0]).expect("queued");
        let outbound = driver
            .writer()
            .expect("mailbox")
            .try_recv()
            .expect("queued");
        driver.on_outbound(now, outbound);
        let mut received = Vec::new();
        let mut packets = Vec::new();
        driver.drain_with(now, |packet| packets.push(packet));
        for packet in packets {
            received.extend(browser.handle_packet(now, &packet));
        }
        assert!(
            received.iter().any(|event| matches!(
                event,
                DataChannelEvent::Message {
                    stream_id: 0,
                    binary: true,
                    ..
                }
            )),
            "{received:?}"
        );
    }

    #[test]
    fn a_second_floor_channel_does_not_replace_the_first() {
        let (mut driver, _handle, _queue) = driver();
        open(&mut driver, 0, FLOOR_CHANNEL_LABEL);
        open(&mut driver, 2, FLOOR_CHANNEL_LABEL);
        assert_eq!(driver.floor_stream, Some(0));
    }

    #[test]
    fn sending_before_the_channel_opens_is_refused() {
        let (_driver, handle, _queue) = driver();
        assert!(matches!(
            handle.submit(Bytes::from_static(b"x")),
            Err(FloorChannelError::NotOpen)
        ));
    }

    #[test]
    fn a_full_writer_queue_refuses_rather_than_growing() {
        let (mut driver, handle, _queue) = driver();
        open(&mut driver, 0, FLOOR_CHANNEL_LABEL);
        for _ in 0..WRITER_QUEUE_CAPACITY {
            let _ = handle.submit(Bytes::from_static(b"x")).expect("room");
        }
        assert!(matches!(
            handle.submit(Bytes::from_static(b"x")),
            Err(FloorChannelError::Congested)
        ));
    }

    #[test]
    fn dropping_the_driver_closes_the_channel_to_every_sender() {
        let (mut driver, handle, _queue) = driver();
        open(&mut driver, 0, FLOOR_CHANNEL_LABEL);
        assert!(handle.is_open());
        drop(driver);
        assert!(matches!(
            handle.submit(Bytes::from_static(b"x")),
            Err(FloorChannelError::NotOpen)
        ));
    }

    #[test]
    fn losing_the_association_closes_the_channel() {
        let (mut driver, handle, _queue) = driver();
        open(&mut driver, 0, FLOOR_CHANNEL_LABEL);
        driver.apply(Instant::now(), &[DataChannelEvent::Lost]);
        assert!(!handle.is_open());
    }

    #[test]
    fn closing_the_floor_stream_closes_the_floor_channel_and_another_stream_does_not() {
        use siphon_rtp_dtls::ChannelCloseReason;
        let closed = |stream_id| DataChannelEvent::ChannelClosed {
            stream_id,
            label: String::new(),
            reason: ChannelCloseReason::Peer,
        };
        let (mut driver, handle, _queue) = driver();
        open(&mut driver, 0, FLOOR_CHANNEL_LABEL);
        open(&mut driver, 2, "chat");
        driver.apply(Instant::now(), &[closed(2)]);
        assert!(
            handle.is_open(),
            "a close of another channel leaves the floor alone"
        );
        driver.apply(Instant::now(), &[closed(0)]);
        assert!(
            !handle.is_open(),
            "the floor stream's reset closes the floor channel"
        );
    }

    #[test]
    fn a_floor_message_is_framed_as_the_rtcp_app_packet() {
        let (mut driver, handle, _queue) = driver();
        open(&mut driver, 0, FLOOR_CHANNEL_LABEL);
        let granted = [
            0x01, 0x02, 0x00, 0x1E, 0x0E, 0x06, 0x12, 0x34, 0x56, 0x78, 0x00, 0x00,
        ];
        let _pending =
            submit_floor_message(&handle, 0x1122_3344, *b"MCPT", 17, &granted).expect("queued");
        let writer = driver.writer().expect("mailbox");
        let queued = writer.try_recv().expect("queued");
        let queued = queued.message_for_test();
        // RFC 3550 §6.7: V=2, P=0, subtype 17, PT=204, length 5 words, SSRC, name, data.
        assert_eq!(
            &queued[..12],
            &[0x91, 0xCC, 0x00, 0x05, 0x11, 0x22, 0x33, 0x44, 0x4D, 0x43, 0x50, 0x54]
        );
        assert_eq!(&queued[12..], &granted);
    }

    #[test]
    fn an_invalid_floor_message_is_refused_before_the_channel() {
        let (mut driver, handle, _queue) = driver();
        open(&mut driver, 0, FLOOR_CHANNEL_LABEL);
        // RFC 3550 §6.7: the data is a multiple of 4 octets.
        assert!(matches!(
            submit_floor_message(&handle, 1, *b"MCPT", 0, &[1, 2, 3]),
            Err(FloorFrameError::Packet(_))
        ));
        assert!(driver.writer().expect("mailbox").try_recv().is_err());
    }

    #[tokio::test]
    async fn a_send_to_a_closed_channel_is_an_error() {
        let (mut driver, handle, _queue) = driver();
        open(&mut driver, 0, FLOOR_CHANNEL_LABEL);
        drop(driver);
        let result = send_floor_message(&handle, 1, *b"MCPT", 0, &[0, 0, 0, 0]).await;
        assert!(
            matches!(
                result,
                Err(FloorFrameError::Channel(FloorChannelError::NotOpen))
            ),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn a_send_the_association_cannot_take_is_answered_with_the_reason() {
        // The channel is marked open but the SCTP association never came up: the driver refuses the
        // message at once and the waiting sender hears why, rather than waiting for a timeout.
        let (mut driver, handle, _queue) = driver();
        open(&mut driver, 0, FLOOR_CHANNEL_LABEL);
        let pending = submit_floor_message(&handle, 1, *b"MCPT", 0, &[0, 0, 0, 0]).expect("queued");
        let outbound = driver
            .writer()
            .expect("mailbox")
            .try_recv()
            .expect("queued");
        driver.on_outbound(Instant::now(), outbound);
        let result = pending.wait().await;
        assert!(
            matches!(result, Err(FloorChannelError::Refused(_))),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn a_send_is_confirmed_only_when_the_driver_says_it_left() {
        let (mut driver, handle, _queue) = driver();
        open(&mut driver, 0, FLOOR_CHANNEL_LABEL);
        // Stand in for a connected association: record the reply the driver would hold.
        let (reply, verdict) = tokio::sync::oneshot::channel();
        driver.awaiting_wire.push(reply);
        let pending = PendingSend(verdict);
        driver.complete_sends(&Err("datapath send failed: closed".to_owned()));
        assert_eq!(
            pending.wait().await,
            Err(FloorChannelError::Refused(
                "datapath send failed: closed".into()
            ))
        );
        assert!(handle.is_open());
    }
    /// A call-scoped driver whose controller has a data channel queue of `capacity`.
    fn general_driver(
        capacity: usize,
    ) -> (
        ChannelDriver,
        FloorChannelHandle,
        crate::data_events::DataEventQueue,
    ) {
        let data = DataEventQueue::new(capacity);
        let (handle, plan) = floor_channel(
            FloorSink {
                scope: FloorScope::Call("call-1".into()),
                tag: "leg".into(),
                events: None,
                label: FLOOR_CHANNEL_LABEL.into(),
                data_events: Some(data.clone()),
            },
            ChannelConfig::default(),
        );
        (ChannelDriver::new(DtlsRole::Server, plan), handle, data)
    }

    fn open_with_protocol(driver: &mut ChannelDriver, stream_id: u16, label: &str, protocol: &str) {
        driver.apply(
            Instant::now(),
            &[DataChannelEvent::ChannelOpened {
                stream_id,
                label: label.into(),
                protocol: protocol.into(),
            }],
        );
    }

    fn closed_event(stream_id: u16, reason: ChannelCloseReason) -> DataChannelEvent {
        DataChannelEvent::ChannelClosed {
            stream_id,
            label: String::new(),
            reason,
        }
    }

    fn drained(data: &DataEventQueue) -> Vec<Event> {
        let receiver = data.receiver();
        std::iter::from_fn(|| receiver.try_recv()).collect()
    }

    fn data_message(stream_id: u16, binary: bool, data: &[u8]) -> DataChannelEvent {
        DataChannelEvent::Message {
            stream_id,
            binary,
            data: Bytes::copy_from_slice(data),
        }
    }

    #[test]
    fn another_label_is_a_general_channel_with_open_messages_and_close_events_in_order() {
        let (mut driver, handle, data) = general_driver(16);
        open_with_protocol(&mut driver, 2, "chat", "v1.example");
        driver.apply(Instant::now(), &[data_message(2, false, b"hello")]);
        driver.apply(Instant::now(), &[data_message(2, true, &[0, 1, 2, 255])]);
        driver.apply(Instant::now(), &[closed_event(2, ChannelCloseReason::Peer)]);
        let call_id = || "call-1".to_string();
        assert_eq!(
            drained(&data),
            vec![
                Event::DataChannelOpen {
                    call_id: call_id(),
                    from_tag: "leg".into(),
                    label: "chat".into(),
                    stream_id: 2,
                    protocol: "v1.example".into(),
                },
                Event::DataChannelMessage {
                    call_id: call_id(),
                    from_tag: "leg".into(),
                    label: "chat".into(),
                    stream_id: 2,
                    binary: false,
                    payload: "hello".into(),
                },
                Event::DataChannelMessage {
                    call_id: call_id(),
                    from_tag: "leg".into(),
                    label: "chat".into(),
                    stream_id: 2,
                    binary: true,
                    payload: "AAEC/w==".into(),
                },
                Event::DataChannelClosed {
                    call_id: call_id(),
                    from_tag: "leg".into(),
                    label: "chat".into(),
                    stream_id: 2,
                    reason: DataChannelCloseReason::Peer,
                },
            ]
        );
        assert_eq!(handle.stats().data_messages, 2);
        assert!(!handle.is_open(), "a general channel is not the floor");
    }

    fn counted_driver(
        limits: DataChannelLimits,
    ) -> (
        ChannelDriver,
        DataEventQueue,
        Arc<crate::data_channel_metrics::DataChannelMetrics>,
    ) {
        let data = DataEventQueue::new(16);
        let metrics = Arc::new(DataChannelMetrics::default());
        let (_handle, plan) = floor_channel(
            FloorSink {
                scope: FloorScope::Call("call-1".into()),
                tag: "leg".into(),
                events: None,
                label: FLOOR_CHANNEL_LABEL.into(),
                data_events: Some(data.clone()),
            },
            ChannelConfig {
                limits,
                metrics: Some(metrics.clone()),
            },
        );
        (ChannelDriver::new(DtlsRole::Server, plan), data, metrics)
    }

    /// The limits a leg is built with are the limits its SCTP host runs under, again after the host
    /// is rebuilt for a new SCTP port (RFC 8841 §9.3), and not the defaults.
    #[test]
    fn the_planned_limits_are_what_the_host_runs_under_before_and_after_a_rebuild() {
        let limits = DataChannelLimits {
            max_message_size: 4096,
            max_messages_per_second: 33,
            burst: 5,
        };
        assert_ne!(limits, DataChannelLimits::default());
        let (mut driver, _data, _metrics) = counted_driver(limits);
        assert_eq!(driver.host_limits(), limits);
        driver.set_peer(
            Instant::now(),
            PeerSctp {
                port: 0,
                max_message_size: Some(1024),
            },
        );
        assert_eq!(
            driver.host_limits(),
            limits,
            "a rebuilt host keeps the limits"
        );
    }

    /// Every channel reported closed is counted once under its reason, the association loss on drop
    /// included; the floor channel is not a controller-visible channel and is not counted as one.
    #[test]
    fn each_reported_close_is_counted_once_under_its_reason() {
        use siphon_rtp_proto::DataChannelCloseReason as Reason;
        let (mut driver, _data, metrics) = counted_driver(DataChannelLimits::default());
        open_with_protocol(&mut driver, 2, "chat", "");
        open_with_protocol(&mut driver, 4, "files", "");
        open_with_protocol(&mut driver, 6, "logs", "");
        driver.apply(Instant::now(), &[closed_event(2, ChannelCloseReason::Peer)]);
        driver.apply(
            Instant::now(),
            &[closed_event(4, ChannelCloseReason::TooLarge)],
        );
        // A close of a channel that was never reported (or that is already closed) counts nothing.
        driver.apply(Instant::now(), &[closed_event(2, ChannelCloseReason::Peer)]);
        driver.apply(Instant::now(), &[closed_event(8, ChannelCloseReason::Peer)]);
        assert_eq!(metrics.closes(Reason::Peer), 1);
        assert_eq!(metrics.closes(Reason::TooLarge), 1);
        assert_eq!(metrics.closes(Reason::AssociationLost), 0);
        drop(driver);
        assert_eq!(
            metrics.closes(Reason::AssociationLost),
            1,
            "the one channel still open is lost with the association"
        );
        assert_eq!(metrics.closes(Reason::Peer), 1);
    }

    /// Every message that arrives is counted with its length, on a general channel and on the floor
    /// channel alike.
    #[test]
    fn inbound_messages_and_bytes_are_counted_on_every_channel() {
        use crate::data_channel_metrics::MessageDirection;
        let (mut driver, _data, metrics) = counted_driver(DataChannelLimits::default());
        open_with_protocol(&mut driver, 2, "chat", "");
        open_with_protocol(&mut driver, 4, FLOOR_CHANNEL_LABEL, "");
        driver.apply(Instant::now(), &[data_message(2, false, b"hello")]);
        driver.apply(Instant::now(), &[data_message(2, true, &[0, 1, 2])]);
        driver.apply(Instant::now(), &[data_message(4, true, &FLOOR_REQUEST)]);
        assert_eq!(metrics.messages(MessageDirection::In), 3);
        assert_eq!(metrics.bytes(MessageDirection::In), 5 + 3 + 16);
        assert_eq!(metrics.messages(MessageDirection::Out), 0);
    }

    #[test]
    fn the_floor_label_never_raises_a_general_event_and_a_second_one_is_ignored() {
        let (mut driver, handle, data) = general_driver(16);
        open(&mut driver, 0, FLOOR_CHANNEL_LABEL);
        open(&mut driver, 2, FLOOR_CHANNEL_LABEL);
        driver.apply(Instant::now(), &[message(true, &FLOOR_REQUEST)]);
        driver.apply(Instant::now(), &[data_message(2, false, b"x")]);
        driver.apply(Instant::now(), &[closed_event(2, ChannelCloseReason::Peer)]);
        assert!(handle.is_open());
        assert!(drained(&data).is_empty());
        assert_eq!(handle.stats().other_channel_messages, 1);
    }

    #[test]
    fn a_seat_without_a_controller_queue_still_ignores_other_channels() {
        let (mut driver, handle, _queue) = driver();
        open(&mut driver, 2, "chat");
        driver.apply(Instant::now(), &[data_message(2, false, b"x")]);
        assert_eq!(handle.stats().other_channel_messages, 1);
        assert_eq!(handle.stats().data_messages, 0);
    }

    #[test]
    fn a_full_queue_closes_the_channel_with_overflow_and_keeps_what_came_before() {
        // 2 slots for the open and its reserved close, 2 for messages.
        let (mut driver, handle, data) = general_driver(4);
        open_with_protocol(&mut driver, 2, "chat", "");
        for text in ["a", "b", "c", "d"] {
            driver.apply(Instant::now(), &[data_message(2, false, text.as_bytes())]);
        }
        // "c" overflowed; "d" arrived after the close and is not delivered.
        let events = drained(&data);
        let payloads: Vec<&str> = events
            .iter()
            .filter_map(|event| match event {
                Event::DataChannelMessage { payload, .. } => Some(payload.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(payloads, ["a", "b"]);
        assert!(matches!(
            events.last(),
            Some(Event::DataChannelClosed {
                reason: DataChannelCloseReason::Overflow,
                stream_id: 2,
                ..
            })
        ));
        assert_eq!(handle.stats().data_overflows, 1);
        // The host's own close for the stream, which follows the reset, is not a second report.
        driver.apply(
            Instant::now(),
            &[closed_event(2, ChannelCloseReason::Overflow)],
        );
        assert!(drained(&data).is_empty());
    }

    #[test]
    fn a_channel_the_queue_cannot_hold_open_and_closed_is_refused_unreported() {
        let (mut driver, handle, data) = general_driver(3);
        open_with_protocol(&mut driver, 2, "first", "");
        open_with_protocol(&mut driver, 4, "second", "");
        driver.apply(Instant::now(), &[data_message(4, false, b"x")]);
        assert_eq!(drained(&data).len(), 1, "only the first open");
        assert_eq!(handle.stats().data_overflows, 1);
        driver.apply(Instant::now(), &[closed_event(4, ChannelCloseReason::Peer)]);
        assert!(
            drained(&data).is_empty(),
            "never reported open, never reported closed"
        );
    }

    #[test]
    fn losing_the_association_reports_each_channel_closed_once() {
        let (mut driver, _handle, data) = general_driver(16);
        open_with_protocol(&mut driver, 2, "chat", "");
        open_with_protocol(&mut driver, 4, "files", "");
        driver.apply(
            Instant::now(),
            &[
                closed_event(2, ChannelCloseReason::AssociationLost),
                closed_event(4, ChannelCloseReason::AssociationLost),
                DataChannelEvent::Lost,
            ],
        );
        drop(driver);
        let reasons: Vec<_> = drained(&data)
            .into_iter()
            .filter_map(|event| match event {
                Event::DataChannelClosed { label, reason, .. } => Some((label, reason)),
                _ => None,
            })
            .collect();
        assert_eq!(
            reasons,
            [
                ("chat".to_string(), DataChannelCloseReason::AssociationLost),
                ("files".to_string(), DataChannelCloseReason::AssociationLost),
            ],
            "one close each, and dropping the driver adds none"
        );
    }

    #[test]
    fn dropping_the_driver_reports_every_channel_still_open_as_association_lost() {
        let (mut driver, _handle, data) = general_driver(16);
        open_with_protocol(&mut driver, 2, "chat", "");
        drop(driver);
        assert!(matches!(
            drained(&data).last(),
            Some(Event::DataChannelClosed {
                reason: DataChannelCloseReason::AssociationLost,
                ..
            })
        ));
        // Its reserved slot was used, so the queue is whole again for the controller's next call.
        let receiver = data.receiver();
        assert!(receiver.is_empty());
        for stream in [2u16, 4] {
            data.push_open(Event::DataChannelOpen {
                call_id: "c".into(),
                from_tag: "f".into(),
                label: "x".into(),
                stream_id: stream,
                protocol: String::new(),
            })
            .expect("room");
        }
    }

    #[test]
    fn a_channel_closed_by_the_peer_before_its_ack_frees_the_open_slot() {
        let (mut driver, _handle, _data) = general_driver(16);
        for stream in 0..MAX_GENERAL_CHANNELS as u16 {
            driver.opening.insert(2 * stream);
        }
        for stream in 0..MAX_GENERAL_CHANNELS as u16 {
            driver.apply(
                Instant::now(),
                &[closed_event(2 * stream, ChannelCloseReason::Peer)],
            );
        }
        assert!(driver.opening.is_empty(), "no slot leaks");
    }

    #[test]
    fn close_reasons_map_one_to_one() {
        for (host, wire) in [
            (ChannelCloseReason::Local, DataChannelCloseReason::Local),
            (ChannelCloseReason::Peer, DataChannelCloseReason::Peer),
            (
                ChannelCloseReason::Overflow,
                DataChannelCloseReason::Overflow,
            ),
            (ChannelCloseReason::Rate, DataChannelCloseReason::Rate),
            (
                ChannelCloseReason::TooLarge,
                DataChannelCloseReason::TooLarge,
            ),
            (
                ChannelCloseReason::AssociationLost,
                DataChannelCloseReason::AssociationLost,
            ),
        ] {
            assert_eq!(close_reason(host), wire);
        }
    }

    #[test]
    fn a_general_send_to_nothing_open_is_not_open_and_a_full_mailbox_is_congested() {
        let (mut driver, handle, _data) = general_driver(16);
        let pending = handle
            .submit_data(
                ChannelTarget::Label("chat".into()),
                false,
                Bytes::from_static(b"x"),
            )
            .expect("queued");
        let outbound = driver
            .writer()
            .expect("mailbox")
            .try_recv()
            .expect("queued");
        driver.on_outbound(Instant::now(), outbound);
        assert!(matches!(
            futures_executor_block(pending.wait()),
            Err(FloorChannelError::NotOpen)
        ));
        for _ in 0..WRITER_QUEUE_CAPACITY {
            handle
                .submit_data(ChannelTarget::Stream(2), true, Bytes::from_static(b"x"))
                .expect("room");
        }
        assert!(matches!(
            handle.submit_data(ChannelTarget::Stream(2), true, Bytes::from_static(b"x")),
            Err(FloorChannelError::Congested)
        ));
        drop(driver);
        assert!(matches!(
            handle.submit_data(ChannelTarget::Stream(2), true, Bytes::from_static(b"x")),
            Err(FloorChannelError::Gone)
        ));
    }

    /// Run a future to completion on a throwaway runtime, for the sync tests above.
    fn futures_executor_block<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime")
            .block_on(future)
    }

    #[test]
    fn opening_the_floor_label_or_past_the_channel_limit_is_refused() {
        let (mut driver, handle, _data) = general_driver(1024);
        let refuse = |driver: &mut ChannelDriver, label: &str| {
            let pending = handle.open_data(label, "").expect("queued");
            let outbound = driver
                .writer()
                .expect("mailbox")
                .try_recv()
                .expect("queued");
            driver.on_outbound(Instant::now(), outbound);
            futures_executor_block(pending.wait())
        };
        let floor = refuse(&mut driver, FLOOR_CHANNEL_LABEL);
        assert!(
            matches!(&floor, Err(FloorChannelError::Refused(reason)) if reason.contains("floor")),
            "{floor:?}"
        );
        // No association here, so a real open reports the association is not up.
        let unconnected = refuse(&mut driver, "chat");
        assert!(
            matches!(unconnected, Err(FloorChannelError::NotOpen)),
            "{unconnected:?}"
        );
        for stream in 0..MAX_GENERAL_CHANNELS as u16 {
            open_with_protocol(&mut driver, 2 * stream + 2, &format!("c{stream}"), "");
        }
        let past = refuse(&mut driver, "one-more");
        assert!(
            matches!(&past, Err(FloorChannelError::Refused(reason)) if reason.contains("64")),
            "{past:?}"
        );
    }
}
