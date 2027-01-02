//! The session engine: maps control [`Command`]s onto datapath endpoints and relay flows.
//!
//! The port model mirrors rtpengine. A call owns two **legs**:
//! - `near` — the offerer (A) side;
//! - `far` — the answerer (B) side.
//!
//! Each leg owns an RTP endpoint and, unless the stream is `a=rtcp-mux`, a companion RTCP
//! endpoint. `offer` allocates the leg endpoints, records A's RTP/RTCP addresses, and returns SDP
//! advertising the `far` leg. `answer` records B's addresses, returns SDP advertising the `near`
//! leg, and installs the relay flows (RTP↔RTP and, when not muxed, RTCP↔RTCP). Each flow latches,
//! so once a party's packets are seen the relay replies to their observed source (symmetric RTP).
//! Under rtcp-mux the single endpoint relays RTP and RTCP alike — the datapath is payload-agnostic.
//!
//! The per-call **actor** (flume mailbox + owned media pipeline) arrives with the slow-path media
//! work; for plain relay the datapath's per-endpoint receive tasks are the data-plane workers.
//!
//! [`Command`]: siphon_rtp_proto::Command

mod admin;
mod answer;
mod answer_local;
mod association;
mod association_far;
mod association_liveness;
mod call_video;
mod call_video_dtls;
mod call_video_inject;
mod call_video_local;
mod call_video_secure;
mod capture_session;
mod configure;
mod dial_out;
mod dispatch;
mod early_ice;
mod event_delivery;
mod event_router;
mod latch_policy;
pub use capture_session::PcapGauges;
pub use event_router::ConnectionEvents;
mod fax;
mod fax_control;
mod fax_t38;
mod floor;
mod floor_keys;
mod fork;
mod forward;
mod forward_dial_out;
mod forward_video;
mod forward_webrtc;
mod gather;
mod inject;
mod install;
mod intercept;
mod intercept_seat;
mod intercept_single_leg;
mod key_mgmt;
mod leg;
mod local_call;
mod local_origin;
mod media_started;
mod negotiate;
mod ng_offer;

pub(crate) use media_started::MEDIA_STARTED_POLL_MS;
mod data_channel;
mod data_only;
mod data_only_offer;
mod data_only_reoffer;
mod join_leg;
mod multi_source;
mod near_dtls;
mod offer;
mod offer_far;
mod offer_local;
mod offer_local_formats;
mod offer_local_shape;
mod payload_type_map;
mod pipeline_kind;
mod play;
mod promote;
mod record;
mod record_call;
mod reoffer;
mod results;
mod room;
mod rtcp_app;
pub mod scope;
mod seat_call;
mod seat_transport;
mod snapshot;
mod snapshot_floor;
mod split;
mod srtcp_indices;
use near_dtls::NearDtls;
use pipeline_kind::PipelineKind;
use results::{ok_empty, ok_recording, ok_sdp, ok_stream};
/// Parse a `restore_srtcp_indices` blob (exposed for the fuzz target of that parser).
pub use srtcp_indices::decode as decode_srtcp_indices_blob;
mod sweep;
mod takeover;
mod teardown;
mod tee;
mod telemetry;
mod turn_gather;
mod turn_relay;
mod turn_stream;
mod turn_tag;
mod ws_dial;

pub use ws_dial::DEFAULT_WS_CONNECT_TIMEOUT;

#[cfg(test)]
pub(crate) use record::{BRIDGE_REQUEST_TIMEOUT, WRITER_CLOSE_TIMEOUT};
pub(crate) use telemetry::{validate_sip_call_id, validate_sip_call_id_value};

use dashmap::DashMap;
use siphon_rtp_codec::factory::CodecSpec;
use siphon_rtp_datapath::{AddressFamily, Datapath, Endpoint, EndpointId, FlowAction};
use siphon_rtp_dtls::{DtlsCertificate, DtlsRole};
use siphon_rtp_proto::{CmdResult, Event};
use siphon_rtp_srtp::sdes::CryptoAttribute;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::cluster::ClusterState;
use crate::conference::ConferenceRegistry;
use crate::ice::driver::{AgentSupervisor, ConsentSupervisor};
use crate::ice::IceCredentials;
use crate::interface::{Interface, InterfaceTable};
use crate::media_fetch::MediaFetchLimits;
use crate::media_pipeline::MediaRegistry;
use crate::metrics::Metrics;
use crate::sdp::{self, EngineMedia, ImageRewrite, TextRewrite};
use crate::srtp_bridge::SrtpBridge;
use crate::text_pipeline::TextRegistry;
use crate::udptl_pipeline::UdptlRegistry;
use crate::ws_bridge::WsRegistry;
use crate::x3::X3Config;

use fork::Subscription;
use gather::TurnAllocation;
use intercept::{X3Session, X3Sessions};
use play::PendingFetch;
use record::AudioRecording;
use snapshot::{
    codec_snapshot, crypto_snapshot, latch_snapshot, leg_snapshot, pipeline_snapshot,
    source_filter_snapshot,
};
use split::WsSplit;
use takeover::WsBridge;
use tee::WsTee;
use telemetry::HepExport;
pub use turn_relay::{TurnClientConfig, TurnCredentialSource, TurnServer, TurnTransport};

/// Where relayed ICE candidates are allocated from (RFC 5766), and the long-term credentials to do
/// it with. A coturn REST deployment supplies a timestamped username and its derived password here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TurnServerConfig {
    /// The TURN server's transport address.
    pub server: SocketAddr,
    /// Long-term-credential username (RFC 5766 §4).
    pub username: String,
    /// Long-term-credential password.
    pub password: String,
}

/// Identity of a control client. A call is owned by the client that created it via `offer`; only
/// that client may answer, query, or delete it (A3 — docs/security-and-nat.md §5).
///
/// A connection that presents no `controller_id` at `Authenticate` gets one of these per accepted
/// connection, so its identity dies with the socket. A connection that does present one resolves to
/// the `ClientId` already minted for that identity ([`Engine::attach_controller`]), so a reconnect
/// re-attaches to the calls, the event sink and the quota row it already owned. Without that, a TCP
/// blip strands every call that was live at the moment it happened: `delete` answers `unknown call`,
/// a re-offer cannot renegotiate, the call-id cannot be reused, and the `CallSummary` CDR is pushed
/// to a client that is gone.
///
/// Still one live connection per identity: a controller *pool* sharing one identity needs the event
/// sink to become a set, which this does not do (the second connection wins and the first is closed).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ClientId(pub u64);

/// Which registration of a [`ClientId`]'s event sink a control connection holds.
///
/// A reconnecting controller resolves to the *same* `ClientId` as the connection it replaces, so
/// without this the old connection's teardown would remove the new connection's sink — and the
/// engine would silently drop every event for that client, `CallSummary` included. Every release is
/// therefore conditional on the generation the releasing connection registered.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ClientGeneration(u64);

/// One control client's event channel, stamped with the registration that installed it.
///
/// The engine keeps **both** halves, and the channel belongs to the `ClientId` rather than to the
/// connection draining it: a reconnecting controller re-registers over the same entry and gets a
/// clone of the same receiver. That is what keeps a live call's events flowing across a control
/// blip — the slow-path actors (media pipeline, conference, recording, WS bridge/tee, X3) are
/// handed a *cloned sender* when their pipeline is installed and hold it for the pipeline's life,
/// so a channel replaced underneath them would leave them emitting into a socket that is gone.
///
/// Bounded, so an event pushed while no connection is attached is queued for the reconnect rather
/// than blocking the engine — and dropped once the queue fills, as it already is for a connection
/// that cannot keep up.
/// Where one leg's endpoints are bound and what the engine advertises for them: the two halves of
/// [`Engine::leg_binding`]. Carried to `alloc_endpoints` so the live-endpoint registry enters each
/// endpoint under its own interface's advertised address and no other.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct LegBind {
    /// The source IP to bind (`None`: the datapath's own address of the family).
    pub(super) bind: Option<std::net::IpAddr>,
    /// The IP the interface advertises (`None`: whatever the datapath bound).
    pub(super) advertised: Option<std::net::IpAddr>,
}

impl LegBind {
    pub(super) fn new(
        bind: Option<std::net::IpAddr>,
        advertised: Option<std::net::IpAddr>,
    ) -> Self {
        Self { bind, advertised }
    }
}

struct ClientSink {
    generation: ClientGeneration,
    /// The client's inbox: the sender every slow-path actor is handed a clone of. Its one consumer
    /// is [`Self::router`], which moves the events to the connection attached at that moment.
    sender: flume::Sender<Event>,
    router: std::sync::Arc<event_router::EventRouter>,
    /// The task pumping the inbox into the router, owned by the sink: it ends when the sink does
    /// (the identity is released), so no task outlives the client it serves.
    #[allow(dead_code, reason = "held for its Drop, which ends the pump task")]
    pump: event_router::EventPump,
    /// The client's `rtcp_app` events, which are never shed silently (see [`crate::app_events`]).
    app: crate::app_events::AppEventQueue,
    /// The client's data channel events, which are never shed (see [`crate::data_events`]).
    data: crate::data_events::DataEventQueue,
}

/// A stable controller identity and the connection currently attached to it.
struct ControllerIdentity {
    /// The `ClientId` every connection presenting this controller id resolves to. Minted from the
    /// ordinal of the first connection that presented it, and then fixed for the row's life.
    client: ClientId,
    /// The connection attached right now: the generation of the event sink it registered, and the
    /// trigger that closes it when a newer connection claims the same identity. `None` between
    /// connections, which is what lets [`Engine::release_client_call`] reap the row.
    attached: Option<(ClientGeneration, crate::shutdown::ShutdownTrigger)>,
}

/// What a control connection gets back when it claims a stable controller identity.
pub struct ControllerAttachment {
    /// The `ClientId` every verb on the connection is keyed by from now on.
    pub client: ClientId,
    /// The generation to hand [`Engine::deregister_client`] / [`Engine::detach_controller`] when
    /// the connection ends.
    pub generation: ClientGeneration,
    /// The event receiver, re-registered under [`Self::client`].
    pub events: ConnectionEvents,
    /// Trips when a newer connection claims the same identity, at which point this one must close.
    pub evicted: crate::shutdown::Shutdown,
}

/// Why a control connection's `controller_id` claim was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ControllerAttachError {
    /// An empty id is a provisioning mistake, not an identity.
    #[error("controller id must not be empty")]
    Empty,
    /// Longer than [`siphon_rtp_proto::MAX_CONTROLLER_ID_LEN`].
    #[error(
        "controller id must be at most {} bytes",
        siphon_rtp_proto::MAX_CONTROLLER_ID_LEN
    )]
    TooLong,
    /// The connection already created calls under its connection identity. Moving it to a stable
    /// identity now would strand exactly those calls — the failure this whole mechanism exists to
    /// prevent — so the claim is refused instead.
    #[error("controller id must be claimed before the connection creates a call")]
    CallsAlreadyOwned,
    /// A second, different id on a connection that already claimed one. The identity decides which
    /// calls the connection owns, so it is claimed once or not at all.
    #[error("controller id already claimed by this connection")]
    AlreadyClaimed,
}

/// Milliseconds since the Unix epoch by the wall clock, for reports that must line up with other
/// network records (RFC 6035 §4.6.2.2). Never for the media-timeout sweep, which runs on the
/// datapath's logical clock. `None` only for a clock set before 1970.
fn unix_time_ms() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
}

/// One side of a call: an RTP endpoint, an optional companion RTCP endpoint (absent under
/// rtcp-mux), and the remote addresses learned from that side's SDP.
#[derive(Debug, Clone, Copy)]
struct Leg {
    rtp: Endpoint,
    rtcp: Option<Endpoint>,
    remote_rtp: Option<std::net::SocketAddr>,
    remote_rtcp: Option<std::net::SocketAddr>,
    /// The IP advertised for this leg in rewritten SDP (`c=`/`o=`/ICE candidate) — the named
    /// interface's advertised address, or the bound `rtp.local_addr.ip()` when no interface overrides
    /// it. Presentation-only: it never feeds the source gate or latch (not an RTPbleed vector). Kept
    /// so `answer()` (which re-advertises the stored near leg, no re-allocation) uses the same IP the
    /// offer did, and so an HA checkpoint can carry it forward.
    advertised_ip: std::net::IpAddr,
    /// The engine's RTP endpoint for this leg's RFC 4103 Real-Time Text stream, when the call
    /// negotiated a plaintext `m=text` alongside the audio. `None` for an audio-only call (or a secure
    /// text stream, which is declined in PR 1). One port per leg — text RTCP is not separately
    /// endpointed here (single text port; text RTCP relay is a follow-up).
    text: Option<Endpoint>,
    /// This side's signalled text RTP address (the `m=text`/`c=` transport), when text was negotiated —
    /// the forward destination and source-gate anchor for the sibling leg's text relay (mirrors
    /// `remote_rtp`). `None` until known (the far leg's is filled at answer, like `remote_rtp`).
    text_remote_rtp: Option<std::net::SocketAddr>,
    /// The engine's UDPTL endpoint for this leg's T.38 fax stream, when the call negotiated an
    /// `m=image` section. `None` on a call carrying no fax. One port per leg: UDPTL has no RTCP
    /// companion, so there is nothing to pair it with.
    image: Option<Endpoint>,
    /// This side's signalled UDPTL address (the `m=image`/`c=` transport), when a fax stream was
    /// negotiated — the forward destination and source-gate anchor for the sibling leg's fax relay
    /// (mirrors `remote_rtp`). `None` until known.
    image_remote: Option<std::net::SocketAddr>,
    /// The engine's endpoint for this leg's MCPTT floor-control stream (`m=application … udp
    /// MCPTT`, 3GPP TS 24.380), when the party offered or answered one. The engine terminates the
    /// stream here rather than relaying it ([`crate::call_floor`]); it is a `Redirect` endpoint, so it
    /// works on a call whose audio rides the in-kernel relay.
    floor: Option<Endpoint>,
    /// This party's signalled floor address (the `m=application`/`c=` transport), the gate anchor
    /// and first destination of its floor leg. `None` until known (the far leg's arrives with its
    /// answer).
    floor_remote: Option<std::net::SocketAddr>,
    /// The control format of this leg's floor stream (`MCPTT` or `MCVideo`), which the answerer
    /// echoes (RFC 3264 §6). Meaningful only while `floor` is set.
    floor_format: siphon_rtp_proto::ControlFormat,
    /// This leg's anchored video stream (`video_relay: anchor`): its endpoints and the addresses
    /// its party signalled. `None` when the call carries no anchored video.
    video: Option<call_video::VideoLeg>,
    /// The leg's audio rides the transport of another call, a data-only one whose ICE session and
    /// DTLS association it borrows ([`association`]): `rtp` is that call's endpoint, which this leg
    /// neither binds nor frees, as a bundled [`call_video::VideoLeg`] owns none of its audio's.
    borrowed: bool,
}

impl Leg {
    /// This leg's RFC 4103 text stream anchored at its own text endpoint and advertised address —
    /// SDES-secured with the engine's `crypto` when the leg keys text (RFC 4568), plain otherwise.
    /// `None` when the leg has no text endpoint.
    fn text_anchor(&self, crypto: Option<CryptoAttribute>) -> Option<TextRewrite> {
        let engine = EngineMedia {
            rtp: self.text?.local_addr,
            rtcp: None,
            advertised_ip: self.advertised_ip,
        };
        Some(match crypto {
            Some(crypto) => TextRewrite::AnchorSecure { engine, crypto },
            None => TextRewrite::Anchor(engine),
        })
    }

    /// How this leg's T.38 fax stream is presented: anchored at the leg's own UDPTL endpoint when it
    /// has one, else declined if the SDP being rewritten carries an `m=image` section at all, else
    /// nothing to do. `rtcp: None` because UDPTL has none.
    ///
    /// The decline is the load-bearing case. Leaving an unanchored section alone would present the
    /// party a fax address belonging to the *other* party — its own, often private, one — so the fax
    /// would either bypass the engine or go nowhere. Saying no is honest; saying nothing is not.
    fn floor_rewrite<'a>(&'a self, fmtp: Option<&'a str>) -> sdp::FloorRewrite<'a> {
        match self.floor {
            Some(endpoint) => sdp::FloorRewrite::Anchor {
                engine: EngineMedia {
                    rtp: endpoint.local_addr,
                    rtcp: None,
                    advertised_ip: self.advertised_ip,
                },
                fmtp,
                // The leg's stream keeps the format it was set up with (RFC 3264 §6).
                accepted: std::slice::from_ref(&self.floor_format),
            },
            None => sdp::FloorRewrite::Decline,
        }
    }

    fn image_rewrite(&self, offered: bool) -> ImageRewrite {
        match self.image {
            Some(endpoint) => ImageRewrite::Anchor(EngineMedia {
                rtp: endpoint.local_addr,
                rtcp: None,
                advertised_ip: self.advertised_ip,
            }),
            None if offered => ImageRewrite::Decline,
            None => ImageRewrite::None,
        }
    }
}

/// One of a call's two parties, named by the leg that faces it: **near** is A, the offerer of the
/// call's `offer` (`from_tag`), and **far** is B, the answerer (`to_tag`). Fixed at offer for the life
/// of the dialog — a re-offer from B does not make B "the offerer" of the call, it is B's SDP recorded
/// on B's leg.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Party {
    /// A, facing the near leg.
    Near,
    /// B, facing the far leg.
    Far,
}

impl Party {
    fn label(self) -> &'static str {
        match self {
            Party::Near => "near",
            Party::Far => "far",
        }
    }
}

/// Which legs of a call never learn a source: `asymmetric` is per leg (rtpengine's flag, the side whose
/// profile carries it), so a call can hold one hop between two engines and a NATed caller or trunk on
/// its other leg. A leg that is `off` stays so for the life of the call, whatever its party's later
/// profiles carry (docs/security-and-nat.md §4 layer 3, "asymmetric").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct LegLatchOff {
    pub(super) near: bool,
    pub(super) far: bool,
}

impl LegLatchOff {
    pub(super) fn of(self, party: Party) -> bool {
        match party {
            Party::Near => self.near,
            Party::Far => self.far,
        }
    }

    /// `self` with `party`'s leg off when `off`; a leg already off stays off.
    pub(super) fn with(self, party: Party, off: bool) -> Self {
        match party {
            Party::Near => Self {
                near: self.near || off,
                ..self
            },
            Party::Far => Self {
                far: self.far || off,
                ..self
            },
        }
    }
}

/// Which leg the **caller's** media rides on a call with no far party. `offer` must allocate both legs
/// before it knows whether a B side will ever answer, and its rewritten SDP — the one a UAS puts in its
/// own 200 OK — advertises the far leg, so an offer-only IVR/echo call reaches the engine on `far`
/// while `near` holds the caller's signalled address. A WebSocket takeover on the same verb instead
/// bridges `near_rtp`. [`Engine::answer_local`], which knows from the start that no B leg is coming,
/// allocates one leg and is always [`CallerMediaLeg::Near`].
///
/// The single source of truth for "where the one stream is", consumed by
/// [`Engine::promote_to_processing`] (which reflects on that endpoint) and by [`Engine::finish_call`]
/// (which books the caller's counters against the caller's own leg record). Meaningless — and never
/// read — once a call is answered: a 2-leg call's parties each own their own leg.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CallerMediaLeg {
    /// The caller reaches the **near** socket: every [`Engine::answer_local`] call, and the `offer` +
    /// `ws_uri` WebSocket takeover, whose bridge redirects `near_rtp`.
    Near,
    /// The caller reaches the **far** socket — the offer-only UAS shape, where the controller answers
    /// the caller with the engine's rewritten *offer*, and that advertises the far leg.
    Far,
}

/// A single-leg anchor's SDES key material ([`Call::near_secure_key`]). A newtype so the call can stay
/// `Debug` without the key material ever being formatted.
#[derive(Clone)]
struct NearSecureKey(Arc<std::sync::Mutex<siphon_rtp_srtp::leg::SecureLeg>>);

impl std::fmt::Debug for NearSecureKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("NearSecureKey(..)")
    }
}

/// A negotiated (or half-negotiated) call: its owner and its leg(s).
#[derive(Debug)]
struct Call {
    /// The control client that created the call; only it may answer/query/delete it.
    owner: ClientId,
    /// Logical-clock tick at creation (offer), the media-timeout baseline before any media arrives.
    created_tick: u64,
    /// Whether this call was anchored **before anyone answered it**, so it may still be in setup and
    /// owes no media yet ([`super::Engine::reap_idle`] measures it against `--setup-timeout-secs`
    /// until its first packet arrives, rather than against `--media-timeout-secs`).
    ///
    /// `true` for `offer`: a controller builds the offer before it dials, so an unanswered call has no
    /// media by definition and a call that is still ringing must not be read as a dead path. `false`
    /// for `answer_local`, where the command *is* the answer — the caller is already in a live dialog
    /// and starts sending one round trip later, so media is due at once — and `false` for a call
    /// restored from an HA checkpoint, which was answered on the node that checkpointed it, so the
    /// standby adopts a live path whose silence is a dead path from the first tick.
    ///
    /// It records how the call arrived, so it is latched at construction and never written back:
    /// what actually ends the setup phase is the first accepted packet, which the sweep reads from the
    /// datapath (`Datapath::last_activity`, sticky once a packet lands). It deliberately does **not**
    /// clear on `answer`: an SDP answer arrives on a `183` as readily as on a `200`, so it says the
    /// far end has a media address, not that anyone picked up.
    anchored_before_answer: bool,
    /// Wall-clock creation time in milliseconds since the Unix epoch, for the `Timestamps` an RFC 6035
    /// report correlates with other records (§4.6.2.2). `None` on a call restored from an HA
    /// checkpoint, which does not carry the original.
    started_at_unix_ms: Option<u64>,
    /// When the near leg's first packet cleared the source gate ([`Event::MediaStarted`]), Unix ms.
    /// `None` until it does — which the call summary reports as a leg that never carried media.
    near_media_started_at_unix_ms: Option<u64>,
    /// The far leg's twin of [`Self::near_media_started_at_unix_ms`].
    far_media_started_at_unix_ms: Option<u64>,
    /// The engine's own ICE-lite credentials for this call (its identity as the ICE server), or
    /// `None` for a non-ICE call.
    ice: Option<IceCredentials>,
    /// The **near** (offerer, A) peer's ICE credentials, from its offer's `a=ice-ufrag`/`a=ice-pwd`.
    /// Kept because an outbound check is signed with the *peer's* password and addressed
    /// `<peer-ufrag>:<our-ufrag>` (RFC 8445 §7.1.2) — our own credentials are not enough to talk to
    /// it. `None` when A offered no ICE.
    near_remote_ice: Option<IceCredentials>,
    /// The **far** (answerer, B) peer's ICE credentials, from its answer. Same purpose as
    /// [`Self::near_remote_ice`], for the other leg; `None` until a B answer carrying ICE lands.
    far_remote_ice: Option<IceCredentials>,
    /// A's ICE candidates from its offer — the remote set the near leg's agent pairs against
    /// (RFC 8445 §6.1.2.2). Empty for a non-ICE offer.
    near_remote_candidates: Vec<siphon_rtp_ice::Candidate>,
    /// Whether A advertised `a=ice-lite`. A lite agent can never be controlling (RFC 8445 §6.1.1), so
    /// this decides our role on the near leg.
    near_peer_is_lite: bool,
    /// The candidates gathered for the **far** leg at offer time, kept because the far agent is only
    /// started at answer (when B's own set arrives) and re-gathering would change what we advertised.
    /// A re-offer from A presents these to B again, unchanged — the ports have not moved.
    far_local_candidates: Vec<siphon_rtp_ice::Candidate>,
    /// The candidates gathered for the **near** leg at answer time — what A was told. A re-offer from
    /// B presents these to A again, for the same reason [`Self::far_local_candidates`] exists. Empty
    /// before an answer, and for a non-ICE call.
    near_local_candidates: Vec<siphon_rtp_ice::Candidate>,
    /// Whether `ice: remove` took ICE off the **far** leg, at offer or on a re-offer from A since.
    /// B is then presented no ICE and its leg is never armed with it, whatever B's own SDP carries,
    /// while [`Self::ice`] may still hold the engine's credentials for an ICE offerer on the near leg
    /// (RFC 8839 §4.2.5 — A cannot use ICE unless its answer carries them). Kept because those
    /// credentials alone no longer say whether B's leg uses ICE.
    far_ice_removed: bool,
    from_tag: String,
    to_tag: Option<String>,
    near: Leg,
    /// The B-facing leg, or `None` when this call has no second party *and never will*: an
    /// [`Engine::answer_local`] call is a UAS answer the engine itself wrote (IVR / announcement /
    /// echo / voice-AI), so it allocates the caller's leg alone rather than binding a second socket
    /// pair that nothing is ever told about. `offer` still allocates both — a B side may yet answer —
    /// so an unanswered offer keeps a far leg it may never use.
    far: Option<Leg>,
    /// Which leg the caller's media rides while this call is single-leg (see [`CallerMediaLeg`]).
    /// Read only when [`Call::is_single_leg`] holds; a 2-leg call's parties own a leg each.
    caller_media_leg: CallerMediaLeg,
    /// When the far (answerer) leg is offered as secure (`RTP/SAVP`), the engine's own SDES key
    /// advertised to B — kept to key the SRTP bridge once B's answer brings its key. `None` for a
    /// plain relay. (Scenario 1: AVP near ↔ SAVP far; the reverse, a secure near, is a follow-up.)
    far_local_crypto: Option<CryptoAttribute>,
    /// The far (answerer) peer's SDES key from its `RTP/SAVP` answer — kept (alongside
    /// `far_local_crypto`) so an HA checkpoint can re-key the SRTP bridge on a standby. `None` until a
    /// secure answer lands (and `None` for a plain relay).
    far_remote_crypto: Option<CryptoAttribute>,
    /// Whether the far (answerer) leg is DTLS-SRTP (`UDP/TLS/RTP/SAVPF`, RFC 5764) — the engine offered
    /// its `a=fingerprint`/`a=setup` and, on the answer, keys the leg from the DTLS handshake rather
    /// than SDES. Mutually exclusive with `far_local_crypto`.
    far_dtls: bool,
    /// The engine's DTLS role on the far leg once B has answered (RFC 5763 §5: the complement of the
    /// answerer's `a=setup`). Kept so the engine, answering a re-offer *from* B, keeps the role in
    /// force rather than re-deciding it — a role change is a new association. `None` before an
    /// answer, and for a non-DTLS far leg.
    far_dtls_role: Option<DtlsRole>,
    /// Whether the offer forced the far leg to plaintext `RTP/AVP` (`dtls: off` on a `UDP/TLS`
    /// transport, stripping the offerer's DTLS keying). Kept because nothing else records it —
    /// `far_local_crypto` and `far_dtls` are both empty for it, exactly as for a far leg that simply
    /// passes the offerer's transport through — and a re-offer from A must present B the same.
    far_downgraded_to_plain: bool,
    /// Whether B's leg holds a fallback RTCP port offered beside `a=rtcp-mux` for a terminated
    /// DTLS-SRTP offerer (RFC 5761 §5.1.1), not yet settled by B's answer: kept if B declines
    /// multiplexing, released if B multiplexes. Cleared by the first answer either way.
    far_rtcp_fallback: bool,
    /// Whether the **offerer's own** `m=audio` was a secure profile (`RTP/SAVP[F]` or
    /// `UDP/TLS/RTP/SAVP[F]`), captured at offer. Distinct from `far_local_crypto`/`far_dtls`, which
    /// describe the leg the engine *offers* to B. Read by `answer` to refuse a WebSocket takeover
    /// arriving late on a secure offerer: the two-leg answer is rewritten from B's SDP and cannot
    /// carry the engine's own keying, so the takeover would terminate no SRTP.
    near_secure: bool,
    /// The engine's **own** SDES key advertised to A, minted at offer when A offered `RTP/SAVP`
    /// (RFC 4568). `Some` means the engine is A's cryptographic far side and terminates A's SRTP —
    /// the near-leg twin of `far_local_crypto`. `None` for a plaintext or DTLS offerer.
    near_local_crypto: Option<CryptoAttribute>,
    /// A's own SDES key, from its offer — what decrypts A's ingress. The near twin of
    /// `far_remote_crypto`.
    near_remote_crypto: Option<CryptoAttribute>,
    /// The last **real** media address A signalled before a re-offer replaced it with one that names
    /// no place (`c=0.0.0.0`, the old-style hold of RFC 3264 §8.4, or port 0). A's unhold is judged
    /// against it, because RFC 4568 §7.1.4 starts a fresh crypto context when the sender moved. Only
    /// read while `near.remote_rtp` is not real. Not checkpointed: a restored call re-learns it from
    /// its next re-offer, and a one-legged ws takeover call is not restorable at all.
    near_last_real_remote: Option<std::net::SocketAddr>,
    /// The same for A's separate RTCP address (RFC 3605): the last real one, which a join's relay
    /// keeps sending A's RTCP and its `BYE` to while a hold names no place for it.
    near_last_real_remote_rtcp: Option<std::net::SocketAddr>,
    /// A DTLS-SRTP offerer the engine terminates: `Some` means the engine is A's DTLS peer and answers
    /// A with its own fingerprint, the DTLS twin of `near_local_crypto`. `None` for any other offerer,
    /// including a DTLS one whose keying is passed through to B untouched.
    near_dtls: Option<NearDtls>,
    /// The near (offerer) leg's primary audio codec, captured at offer — paired with the answer's
    /// codec to decide whether the call transcodes (the media slow path). Replaced at answer by the
    /// codec B actually selected whenever that codec is one A offered (RFC 3264 §6.1 — see
    /// [`negotiated_near_codec`]), and on a transcoded call by the first codec A offered that the
    /// engine can transcode, so it always names the codec A is really sending.
    near_codec: Option<CodecSpec>,
    /// Every audio codec A offered, in offer order, captured at offer and refreshed on a re-offer.
    /// Read at answer to tell an answer A can simply be relayed (B picked one of these — a plain
    /// relay) from one that genuinely diverges (B picked a codec a codec policy put in the far offer,
    /// which A never offered — the transcoder). Empty for a call restored from an HA snapshot, which
    /// is already answered and never re-runs the decision.
    near_offered_codecs: Vec<CodecSpec>,
    /// Whether the profile's codec policy removed A's own primary codec from the offer B saw
    /// (`codec-mask-X` / `codec-consume-X`, or a `codec-offer` whitelist that omits it). That is the
    /// operator asking to hold A on that codec and transcode, so the answer-time adoption of B's
    /// selection is skipped for such a call — see [`negotiated_near_codec`].
    near_codec_withheld: bool,
    /// The far (answerer) leg's primary audio codec, captured at answer — the fork codec for a
    /// `subscribe_request` that forks leg B. `None` until the call is answered.
    far_codec: Option<CodecSpec>,
    /// The direction the **near** (offerer) party declared for itself (RFC 4566 §6 / RFC 8866 §6.7),
    /// captured at offer / `answer_local` and refreshed on each of that party's re-offers. Read only by
    /// the idle reaper, which must not judge a party's silence when the party told us it would be
    /// silent (RFC 3264 §8.4 — a held party may send nothing at all). `SendRecv` for a call restored
    /// from an HA snapshot, whose SDP the standby never saw; that is the conservative default, since it
    /// keeps the shorter dead-path ceiling rather than granting a restored call the held one.
    near_direction: sdp::MediaDirection,
    /// The direction the **far** (answerer) party declared for itself, captured at answer and refreshed
    /// on its re-offers. `SendRecv` until the call is answered — an unanswered call has no far party
    /// whose silence could be expected.
    far_direction: sdp::MediaDirection,
    /// The near leg's negotiated RFC 4733 telephone-event payload type, if any: of the ones A
    /// declared, the one at the clock rate of `near_codec` (RFC 4733 §2.1), with the rate A mapped it
    /// at, so the answer presents it as offered (RFC 3264 §6.1).
    near_telephone_event: Option<sdp::TelephoneEvent>,
    /// Every telephone-event payload type A declared, captured with `near_offered_codecs` so the
    /// answer can pick the one that goes with the codec A ends up on. Empty for a call restored
    /// from an HA snapshot, which keeps the one it had selected.
    near_offered_telephone_events: Vec<sdp::TelephoneEvent>,
    /// The RFC 3389 comfort-noise payload types A declared, with their clock rates, so the transcoder
    /// can tell A's pauses in discontinuous transmission from speech. Empty for a call restored from
    /// an HA snapshot, a single-leg call, or an offer with none: no comfort noise is negotiated then.
    near_offered_comfort_noise: Vec<(u32, u8)>,
    /// The far leg's negotiated RFC 4733 telephone-event payload type, captured at answer. Paired
    /// with `near_telephone_event` so `block DTMF` can gate the telephone-event PT of either leg even
    /// on a plain (untranscoded) relay. `None` until the call is answered / if the far leg has none.
    far_telephone_event: Option<u8>,
    /// The far leg's negotiated RFC 3389 comfort-noise payload type (the one at its codec's clock
    /// rate), captured at answer: with `near_offered_comfort_noise` it tells a party's pauses in
    /// discontinuous transmission from speech wherever the call is rebuilt on the decoding actor (a
    /// hold, a promotion). `None` for a call restored from an HA snapshot or one whose far party
    /// declared none.
    far_comfort_noise: Option<u8>,
    /// How this call's media is handled once answered (set in `answer`).
    pipeline: PipelineKind,
    /// Whether the controller pinned this call to opaque relay (`ProfileFlags.fax_passthrough`),
    /// captured at offer. It is an assertion about the payload, so it outlives the offer: a mid-call
    /// verb that would pull the relay into the processing pipeline is refused for as long as the call
    /// lives. Verbatim-relay promotions (pcap recording, DTMF block, X3) are unaffected — they never
    /// decode.
    fax_passthrough: bool,
    /// The SIP `Call-ID` of the offerer's dialog (`ProfileFlags::sip_call_id` on the offer), which
    /// correlates the near leg's HEP captures. `None` falls back to the engine `call_id`.
    near_sip_call_id: Option<String>,
    /// The answerer's twin of [`Self::near_sip_call_id`], from the answer.
    far_sip_call_id: Option<String>,
    /// For a passthrough relay, the forward actions installed at answer — kept so `block`/`unblock`
    /// can flip the endpoints to `Drop` and restore them. Empty for media/SRTP calls.
    relay_flows: Vec<(EndpointId, FlowAction)>,
    /// Runtime features that hold a *promoted* passthrough relay in the userspace media pipeline —
    /// recording and DTMF-block (SIPREC subscriptions are the fourth reason, tracked by their own
    /// `subscriptions` map). A plain relay is promoted off the in-kernel `Forward` fast path on the
    /// first reason and demoted back only when the last one clears. Always empty for a call set up as
    /// a transcoding/secure Media call — demotion is additionally gated on `is_relay_call`, so a
    /// genuine media call is never demoted even if a reason is recorded here.
    promotion_reasons: HashSet<PromotionReason>,
    /// The offer's rtpengine `received-from` — the real post-NAT source IP the proxy saw A's request
    /// arrive from (`ProfileFlags.received_from`). Stored at offer so the **near** (A) leg's ingress
    /// source gate can be tightened to A's public IP at answer time, when A's `c=` advertised an
    /// unusable private address (docs/security-and-nat.md §4 layer 2). `None` when the offer carried
    /// no `received-from`. Replaced by a re-offer from A that carries one (the app changed network),
    /// and kept when it carries none.
    offer_received_from: Option<std::net::IpAddr>,
    /// The source-gate posture the offerer's leg was set up with (`symmetric` / `subnet-source`),
    /// for the single-leg anchor, which is built later from the call and would otherwise gate on the
    /// exact signalled IP whatever the controller asked for.
    caller_source_posture: negotiate::SourcePosture,
    /// The legs that never learn a source: the party whose profile carried `asymmetric` (rtpengine's
    /// "send to the SDP address, do not learn it from media") is off for the rest of the call, so a
    /// re-offer or re-answer of that party that omits the flag cannot bring a learning latch back
    /// ([`Engine::settle_latch_policy`] re-adds the flag to that party's later profiles). The other
    /// leg keeps the posture its own profile gave it.
    latch_off: LegLatchOff,
    /// The SDES key material behind a single-leg anchor's secure caller, kept so the leg can be
    /// handed to a WebSocket takeover with its SRTP state intact (see `Engine::attach_to_anchor`).
    /// `None` on any other call. Shared with the media actor while it runs; unwrapped only after the
    /// actor has exited, so two owners never encrypt under one index.
    near_secure_key: Option<NearSecureKey>,
    /// The **far** (B) leg's `received-from`, from B's answer — the far-side twin of
    /// [`Self::offer_received_from`]. Stored so a later renegotiation can keep or refresh it: an answer
    /// or a re-offer from B that carries one replaces it, one that carries none keeps it. Without it an
    /// answer re-run with no hint would fall back to gating a NATed B on the private `c=` it signalled.
    far_received_from: Option<std::net::IpAddr>,
    /// B's re-offer SDP while it waits for A's answer (RFC 3264 §8). A re-offer from B is recorded on
    /// the far leg straight away, but the media path is only re-wired once A answers — and that answer
    /// arrives with the dialog's tags reversed, which [`Engine::answer`] accepts only while this holds
    /// a re-offer, so a stray reversed answer cannot rewrite a live call. Cleared by any answer and by
    /// a re-offer from A.
    pending_far_reoffer: Option<String>,
    /// The RFC 3389 comfort-noise payload type negotiated in a **single-leg** local answer
    /// (`answer_local`), when the caller offered CN at the chosen codec's clock rate. Carried so the
    /// promoted single-leg [`MediaCall`] emits real CN packets on it while idle instead of looping the
    /// caller's audio back (self-echo); `None` ⇒ audio-encoded low-level comfort noise. Unused by
    /// 2-leg calls.
    comfort_noise_payload_type: Option<u8>,
    /// The negotiated RFC 4103 T.140 payload type of a relayed text stream (from the offer's
    /// `a=rtpmap:<pt> t140/1000`), captured for observability and the follow-up RED/T.140 decode.
    /// `None` for an audio-only call or a declined/secure text stream.
    text_t140_payload_type: Option<u8>,
    /// The negotiated RFC 2198 redundancy payload type of a relayed text stream
    /// (`a=rtpmap:<pt> red/1000`), when the offer wrapped T.140 in RED. `None` otherwise.
    text_red_payload_type: Option<u8>,
    /// The two in-kernel text `Forward` flows installed at `answer()` (near text, then far text),
    /// mirroring `relay_flows` for the audio relay — kept so a text-observability feature can promote
    /// the text stream to the userspace [`crate::text_pipeline`] (reconstructing the exact gate/latch)
    /// and demote it back to these in-kernel flows when the last feature clears. Empty for a call with
    /// no plaintext text stream.
    text_relay_flows: Vec<(EndpointId, FlowAction)>,
    /// The anchored video stream's mode, per-party directions and installed flows.
    video: call_video::CallVideo,
    /// Runtime reasons the RFC 4103 text stream is promoted to the userspace text processor — parallel
    /// to `promotion_reasons`, which governs the *audio* relay. Text-only: promoting text never promotes
    /// audio (the maintainer's hard constraint). Empty ⇒ text stays on the PR-1 in-kernel `Forward`
    /// relay. Populated by `text_events` (at answer) and/or a runtime recording.
    text_promotion_reasons: HashSet<PromotionReason>,
    /// Whether the controller asked to observe this call's text at the control plane
    /// (`ProfileFlags.text_events`), captured at offer. When set (and a plaintext text stream is
    /// negotiated and the owner has an event sink), `answer()` promotes the text stream so it emits
    /// [`Event::Text`] for the call's life. `false` ⇒ no control-plane text events (recording can still
    /// promote text independently).
    text_events: bool,
    /// Whether the negotiated RFC 4103 text stream is **secure** (SDES-SRTP, `RTP/SAVP`). A secure text
    /// stream is anchored as a per-leg `SecureLeg` bridge and runs in the userspace text processor
    /// **from the start** (SRTP cannot relay on the in-kernel `Forward` fast path), so it has no
    /// `text_relay_flows` and is never demoted back to the kernel. `false` for a plaintext text stream
    /// or an audio-only call. Set at `answer()` once both legs' keys are known.
    text_secure: bool,
    /// The near (offerer, A) leg's SDES key from its secure `m=text` offer — the peer key the near text
    /// `SecureLeg` decrypts A's ingress with (RFC 4568). `None` for a plaintext / audio-only call.
    /// Captured at offer, consumed at answer to build the near text leg.
    near_text_remote_crypto: Option<CryptoAttribute>,
    /// The engine's own SDES key advertised to the far (answerer, B) leg in the secure `m=text` offer —
    /// the local key the far text `SecureLeg` encrypts egress toward B with (RFC 4568). `None` for a
    /// plaintext / audio-only call. Minted at offer, consumed at answer, and re-presented to B by a
    /// re-offer from A (a re-offer re-presents the existing key, it never mints a new one).
    far_text_local_crypto: Option<CryptoAttribute>,
    /// The engine's own SDES key advertised to the near (offerer, A) leg in the secure `m=text` **answer**
    /// — the local key the near text `SecureLeg` encrypts egress toward A with (RFC 4568), minted at
    /// `answer()`. Kept so a re-offer from B re-presents the SAME `a=crypto` to A, and A's answer to it
    /// is keyed against that one. It protects the engine's text toward A, so it is never shown to B.
    /// `None` for a plaintext / audio-only call. (HA follow-up: the HA `CallSnapshot` does not yet carry
    /// this — secure-text HA restore is deferred.)
    near_text_local_crypto: Option<CryptoAttribute>,
    /// What an `answer_local` call keeps so `offer_far` can grow a far leg on it and a `delete` with a
    /// `to_tag` can take it back (see [`offer_far`]). `None` on every other call.
    local_answer: Option<Box<offer_far::LocalAnswer>>,
    /// Set when a `join_leg` collapsed a two-leg call to the leg that stayed: whether that leg was
    /// the caller's. A warrant names its target by the call's original legs, so `attach_x3` maps
    /// `target_leg` through it (the released leg is not on the call), joined or not. `None` on every
    /// other call.
    collapsed_kept_is_caller: Option<bool>,
    /// Set once `conference_seat` has moved this call's one remaining leg into a conference room
    /// (see [`seat_call::CallSeat`]); `None` on every other call.
    seat: Option<seat_call::CallSeat>,
    /// A `conference_seat` is moving this call's leg right now. Held for the whole move so a second
    /// seat, or anything else that would rebuild the call's media path, cannot interleave with it.
    seating: bool,
    /// Set while a crypto-bridged call is held in the decoding media actor (see
    /// [`promote::secure_hold`]); `None` on every other call.
    secure_hold: Option<promote::secure_hold::SecureHold>,
    /// The engine's own offer of an [`Engine::offer_local`] call that its answer has not yet
    /// completed (see [`offer_local`]); `None` on every other call, and again once the answer lands.
    local_offer: Option<offer_local::LocalOfferState>,
    /// Why each takeover leg's ingress datagrams were dropped, by reason, kept on the call so the
    /// breakdown outlives the bridge's route: a detach, and an attach after it, count into the same
    /// one, and the CDR's breakdown sums to the leg's `packets_dropped`. Empty on every other call.
    ws_drops: Vec<(
        siphon_rtp_datapath::EndpointId,
        Arc<crate::ingress::DropReasons>,
    )>,
    /// The `o=` session id and version of the last description the engine wrote as the originator
    /// of this single-leg call, so the next one continues it (RFC 3264 §8). `None` on a call whose
    /// descriptions are the parties' own.
    local_origin: Option<local_origin::LocalOrigin>,
    /// The `o=` of the last description each party of a relayed call was handed (the other party's
    /// own, which a relay passes through), so a join that leaves one of them the call's only leg
    /// continues its session (RFC 3264 §8).
    relayed_origins: local_origin::RelayedOrigins,
    /// Where the two parties' payload-type numbers differ (RFC 3264 §8.3.2); empty when they agree.
    payload_type_map: payload_type_map::PayloadTypeMap,
    /// Which creation of this call-id this is, so a command that awaited knows it is still the one.
    instance: u64,
    /// The fax armed on the call (`fax_receive` or `fax_send`), and its terminal once the peer switched to T.38.
    fax: Option<fax_control::FaxArm>,
    /// The engine's own switch to T.38: the audio it hands back and an offer still out.
    fax_t38: fax_t38::T38Offering,
}

use turn_tag::next_call_instance;

/// A runtime reason a plain passthrough relay is held in the userspace media pipeline (promoted off
/// the in-kernel `Forward` fast path so a per-packet feature can attach). SIPREC subscriptions hold a
/// relay up too, but are tracked by the `subscriptions` map; these are the reasons with no other home.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum PromotionReason {
    /// A raw-RTP pcap recording is active (`start recording`).
    Recording,
    /// A **decoded-audio** recording is active (`start_recording` with `format: "wav"`). Distinct
    /// from `Recording` (a pcap, which never decodes) because this one needs the leg's audio
    /// decoded: on a plain relay a relay-only actor decodes a copy beside the verbatim forward, and
    /// on any other call the call's own decode feeds it. Sharing the variant would let stopping one
    /// demote the other's pipeline out from under it.
    AudioRecording,
    /// A per-leg RFC 4733 telephone-event (DTMF) relay block is active (`block DTMF`) — the relay is
    /// held in userspace so the actor can gate the telephone-event PT per direction.
    DtmfBlock,
    PayloadTypeMap, // the parties number a format differently (RFC 3264 §8.3.2); the kernel cannot retag
    /// Control-plane RFC 4103 text-event observability is on (`ProfileFlags.text_events`) — holds the
    /// **text** stream (never audio) in the userspace [`crate::text_pipeline`] so it emits
    /// [`Event::Text`]. Only ever appears in a call's `text_promotion_reasons`, never `promotion_reasons`.
    TextEvents,
    /// The RFC 4103 text stream is **secure** (SDES-SRTP) — it must terminate SRTP in the userspace
    /// text processor (SRTP cannot relay in-kernel), so it is held there for the call's whole life and
    /// never demoted. A permanent hold, inserted at `answer()` and never released (unlike `TextEvents` /
    /// `Recording`). Only ever appears in a call's `text_promotion_reasons`.
    Secure,
    /// Echo-test mode is on (`Command::Echo`) — the relay is held in a **processing** MediaCall so the
    /// actor can decode each party's ingress and re-emit it back to the sender (a relay-only promotion
    /// forwards opaque payloads to the peer and cannot loop them home).
    Echo,
    /// A WebSocket **tee** is streaming this call's audio (`attach_ws_tee`). A plain relay is held
    /// **relay-only**: it forwards every packet verbatim and decodes a copy for the tee beside the
    /// forward, so the tee never changes what the far party receives.
    WsTee,
    /// Lawful-interception content delivery is active on this call (`attach_x3`). The X3 tap sits in
    /// `Direction::handle` on the decrypted ingress, *before* the relay/transcode split, so a
    /// **relay-only** promotion is enough — an intercepted plain relay is not forced into a decode
    /// and re-encode it did not otherwise need.
    X3,
    /// A userspace media op (`play_media`) needs a **processing** MediaCall to synthesize egress
    /// audio on an offer-only single-leg IVR call (or a plain relay). Unlike `Echo`, this hold is
    /// never released on its own — once a prompt has played, the call is a media-processing call for
    /// the rest of its dialog and is torn down by `delete` (an IVR call does not fall back to a
    /// kernel relay). Harmless on an already-transcoding call (demotion is gated on `relay_flows`).
    MediaOp,
    /// A split bridge holds this call in the decoding actor so both of its legs can be taken to one
    /// stereo stream. Unlike the reasons above it reaches a **crypto bridge** (`Srtp*`, `Dtls*`) too,
    /// whose legs move into the actor with their keys and stream positions
    /// ([`promote::secure_hold`]).
    WsSplit,
    /// A WebSocket bot has taken one party of this call from inside the media actor
    /// (`attach_ws_bridge` on a call whose media runs there): the other party is parked, isolated and
    /// played silence. Holds the call exactly as [`Self::WsSplit`] does, crypto bridges included.
    WsTakeover,
    /// A WebSocket bot has joined (or whispers into) this call (`attach_ws_bridge` with `mode: join`
    /// or `whisper`): the call is held in the decoding actor so the bot can be summed into what a
    /// party hears. Nothing is isolated and nobody is parked. A crypto bridge is held exactly as
    /// [`Self::WsSplit`] holds it.
    WsJoin,
    /// A per-call media pcap capture is running (`start_capture`, or the offer's `capture` flag):
    /// the taps sit on the media actor's decrypted ingress, so a plain relay is held **relay-only**.
    Capture,
}

/// How [`Engine::hold_in_userspace`] promotes a plain passthrough relay into the userspace media
/// pipeline. A relay-only promotion forwards RTP verbatim to the peer (enough for recording / a raw
/// SIPREC tee / gating a telephone-event PT); a processing promotion decodes and re-encodes, which
/// echo needs to reflect audio back to the sender.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PromoteMode {
    /// Forward ingress RTP verbatim to the peer (recording / DTMF-block / SIPREC tee / WS tee / X3),
    /// decoding a copy beside the forward for any sink that wants PCM.
    RelayOnly,
    /// Decode ingress → re-encode (echo reflects each party's audio back to itself).
    Processing,
}

impl Call {
    /// Whether `client` may act on this call, registered under `key`.
    ///
    /// An unscoped call is private to the client that created it (A3, docs/security-and-nat.md
    /// section 5). A scoped call is reachable by every client that names its scope: two instances
    /// of one function share a scope precisely so that the offer one of them sent can be answered,
    /// re-offered or deleted by the other. The creating client still owns it for quota, for
    /// `list` and for its lifecycle events.
    fn admits(&self, client: ClientId, key: &str) -> bool {
        self.owner == client || scope::is_scoped(key)
    }
    /// Whether this call has **one** RTP party rather than two: no `answer` ever arrived, so there is
    /// no far peer and no `to_tag` (RFC 3264 — a dialog's answerer tag is what makes the second party
    /// real). True for `answer_local` (IVR / announcement / echo / voice-AI: the engine *is* the far
    /// side) and for an offer-only call the controller answered itself; false the moment `answer`
    /// records a `to_tag`. `to_tag` alone is sufficient — it is only ever set together with the far
    /// leg's `remote_rtp`, and never cleared.
    fn is_single_leg(&self) -> bool {
        self.to_tag.is_none()
    }

    /// The leg whose socket the caller actually reaches on a single-leg call — the one the engine
    /// advertised and the one the media rides (see [`CallerMediaLeg`]). Falls back to the near leg if
    /// a call somehow claims `Far` without owning one, which cannot happen: only `offer` records
    /// `Far`, and `offer` always allocates both legs. Meaningless on an answered call; guard with
    /// [`Call::is_single_leg`].
    fn caller_leg(&self) -> &Leg {
        match (self.caller_media_leg, self.far.as_ref()) {
            (CallerMediaLeg::Far, Some(far)) => far,
            _ => &self.near,
        }
    }

    /// Every audio endpoint this call owns, near leg first — the CDR counters, the media-timeout
    /// sweep, and teardown all walk this rather than assuming two legs exist.
    fn endpoint_ids(&self) -> impl Iterator<Item = EndpointId> + '_ {
        self.near
            .endpoint_ids()
            .chain(self.far.iter().flat_map(Leg::endpoint_ids))
    }

    /// As [`Call::endpoint_ids`], including each leg's RFC 4103 text endpoint — teardown and the
    /// call-id index, which must free text ports and let text activity keep the call alive.
    fn all_endpoint_ids(&self) -> impl Iterator<Item = EndpointId> + '_ {
        self.near
            .all_endpoint_ids()
            .chain(self.far.iter().flat_map(Leg::all_endpoint_ids))
    }

    /// The far leg of a call a test has already driven through `answer`, so it has one.
    #[cfg(test)]
    fn far_leg(&self) -> &Leg {
        self.far.as_ref().expect("an answered call has a far leg")
    }

    /// Whether the signalling has taken this call off two-way media — hold, park or queue — so that
    /// nobody owes us a packet and silence proves nothing about the path.
    ///
    /// RFC 3264 §8.4 is the whole basis: a party places a call on hold by offering `sendonly` (answered
    /// `recvonly`), or `inactive` when both ends hold it, and in **every** one of those shapes the spec
    /// permits the remaining direction to carry nothing at all — *"the party placing the call on hold
    /// MAY send media (e.g., music on hold) or MAY send nothing"*. So `sendonly` guarantees a packet no
    /// more than `recvonly` does, and a per-direction flow analysis would still reap the commonest hold
    /// of all (a handset that marks the stream `sendonly` and then simply stops transmitting).
    ///
    /// The test is therefore "has either party taken the stream off `sendrecv`". On a two-party call a
    /// direction attribute other than `sendrecv` exists precisely to suspend the two-way flow, and that
    /// is exactly the state whose silence must not be read as a dead path. On a single-leg call
    /// (`answer_local`: IVR, announcement, voicemail) there is no second party — `far_direction` stays
    /// at its `sendrecv` default and the caller's own attribute decides.
    fn is_held(&self) -> bool {
        self.near_direction != sdp::MediaDirection::SendRecv
            || self.far_direction != sdp::MediaDirection::SendRecv
    }

    /// The role of one of this call's four possible endpoints, or `None` if the id is not one of
    /// them. Used to snapshot flows by role (the node-independent stand-in for a datapath id).
    fn endpoint_role(&self, id: EndpointId) -> Option<crate::ha::EndpointRole> {
        use crate::ha::EndpointRole;
        if id == self.near.rtp.id {
            Some(EndpointRole::NearRtp)
        } else if self.near.rtcp.map(|endpoint| endpoint.id) == Some(id) {
            Some(EndpointRole::NearRtcp)
        } else if self.far.as_ref().is_some_and(|far| id == far.rtp.id) {
            Some(EndpointRole::FarRtp)
        } else if self
            .far
            .as_ref()
            .and_then(|far| far.rtcp)
            .map(|endpoint| endpoint.id)
            == Some(id)
        {
            Some(EndpointRole::FarRtcp)
        } else {
            self.video_endpoint_role(id)
        }
    }

    /// This call's `(endpoint id, role)` pairs, in a fixed order — so the checkpoint handler can map
    /// the SRTP bridge's flow ids back to roles and reach the shared secure leg.
    fn endpoint_roles(&self) -> Vec<(EndpointId, crate::ha::EndpointRole)> {
        use crate::ha::EndpointRole;
        let mut roles = vec![(self.near.rtp.id, EndpointRole::NearRtp)];
        if let Some(endpoint) = self.near.rtcp {
            roles.push((endpoint.id, EndpointRole::NearRtcp));
        }
        if let Some(far) = &self.far {
            roles.push((far.rtp.id, EndpointRole::FarRtp));
            if let Some(endpoint) = far.rtcp {
                roles.push((endpoint.id, EndpointRole::FarRtcp));
            }
        }
        roles
    }

    /// Capture this call's replicable negotiated state as a portable [`crate::ha::CallSnapshot`] for
    /// HA failover. Node-local handles (sockets, ids) and ephemeral media state are excluded; a secure
    /// call's live SRTP state (rollover + bridge flows) lives in the bridge, so the checkpoint handler
    /// folds it in afterwards (this method only sees the `Call`).
    ///
    /// `None` for a single-leg call: the snapshot format is a two-leg record, and a single-leg IVR /
    /// echo / voice-AI call has no far leg to fill it with. Refusing beats emitting a blob a standby
    /// would "restore" into a two-party relay that never existed — the caller is told plainly instead.
    fn to_snapshot(&self) -> Option<crate::ha::CallSnapshot> {
        use crate::ha;
        // A far leg `offer_far` offered is not a second party yet: the caller is still on the local
        // pipeline, which the two-leg record cannot describe.
        if self.far_offer_pending() {
            return None;
        }
        let far = self.far.as_ref()?;
        let flows = self
            .relay_flows
            .iter()
            .filter_map(|(endpoint, action)| {
                // Only `Forward` rules are portable; `Redirect`/`Drop` carry no reconstructable state.
                let FlowAction::Forward(rule) = action else {
                    return None;
                };
                Some(ha::FlowSnapshot {
                    installed_on: self.endpoint_role(*endpoint)?,
                    out: self.endpoint_role(rule.out_endpoint)?,
                    out_dst: rule.out_dst,
                    accepted_source: source_filter_snapshot(rule.accepted_source),
                    latch: latch_snapshot(rule.latch),
                    rtcp_to_userspace: rule.rtcp_to_userspace,
                })
            })
            .collect();
        let video = self.video_snapshot();
        Some(ha::CallSnapshot {
            version: ha::SNAPSHOT_VERSION,
            video,
            call_id: String::new(), // filled by the caller, which holds the registry key
            scope: None,            // likewise
            from_tag: self.from_tag.clone(),
            to_tag: self.to_tag.clone(),
            pipeline: pipeline_snapshot(self.pipeline),
            fax_passthrough: self.fax_passthrough,
            asymmetric_near: self.latch_off.near,
            asymmetric_far: self.latch_off.far,
            split_isolated: self.promotion_reasons.contains(&PromotionReason::WsSplit),
            ws_join: None,
            near_sip_call_id: self.near_sip_call_id.clone(),
            far_sip_call_id: self.far_sip_call_id.clone(),
            ice: self.ice.as_ref().map(|ice| ha::IceSnapshot {
                ufrag: ice.ufrag.clone(),
                pwd: ice.pwd.clone(),
            }),
            far_local_crypto: self.far_local_crypto.as_ref().map(crypto_snapshot),
            near_codec: self.near_codec.as_ref().map(codec_snapshot),
            far_codec: self.far_codec.as_ref().map(codec_snapshot),
            near_telephone_event: self.near_telephone_event.map(|event| event.payload_type),
            near_telephone_event_clock_rate_hz: self
                .near_telephone_event
                .map(|event| event.clock_rate_hz),
            payload_type_map: self.payload_type_map.snapshot(),
            near: leg_snapshot(&self.near),
            far: leg_snapshot(far),
            flows,
            // Populated by the checkpoint handler for a secure call (it has the SRTP bridge);
            // `to_snapshot` only sees the `Call`, which does not hold the live crypto state.
            secure: None,
        })
    }
}

/// The session engine, generic over a [`Datapath`] backend.
///
/// The backend must be `Clone + 'static` (already true of every backend): the media slow path
/// spawns a per-call actor that owns a datapath handle.
pub struct Engine<D: Datapath> {
    datapath: D,
    calls: DashMap<String, Box<Call>>,
    /// Maximum concurrent calls per control client; `usize::MAX` is unbounded.
    max_calls_per_client: usize,
    /// Live call count per client, for the per-client quota.
    client_calls: DashMap<ClientId, usize>,
    /// Per-client async event channels, registered by the control server as each connection
    /// arrives. Keyed by [`ClientId`], not by connection, so a reconnecting controller re-registers
    /// over the same channel — see [`ClientSink`].
    events: DashMap<ClientId, ClientSink>,
    /// Stamps each event-sink registration so a superseded connection cannot release its
    /// successor's sink. See [`ClientGeneration`].
    next_client_generation: std::sync::atomic::AtomicU64,
    /// Commands in flight per client: an identity with a command running is not reaped under it
    /// (see [`Engine::hold_identity`]).
    in_flight: DashMap<ClientId, usize>,
    /// Stable control-client identity: the `controller_id` a connection presents at `Authenticate`
    /// → the [`ClientId`] ownership, the quota and event delivery are keyed by. A row outlives the
    /// connection that created it, which is what makes a reconnect re-attach to its own calls.
    controllers: DashMap<Arc<str>, ControllerIdentity>,
    /// Reverse index of [`Self::controllers`], so releasing a client's last call can reap its
    /// identity row once no connection is attached to it.
    controller_ids: DashMap<ClientId, Arc<str>>,
    /// Reverse index endpoint → call-id, correlating observed RTCP back to its call (HEP telemetry).
    endpoint_calls: DashMap<EndpointId, String>,
    /// Every live media endpoint by bound address, the view the built-in TURN server checks per
    /// packet before it relays to a loopback or private peer. Entered by `alloc_endpoints` (and a
    /// snapshot restore), left through `release_endpoint`.
    media_endpoints: Arc<crate::media_endpoints::MediaEndpointRegistry>,
    /// The WebRTC data channel that carries the MCPTT floor of a two-party call's DTLS leg
    /// (`(call key, leg tag)`), where `send_rtcp_app` finds it. Drained with the call.
    call_floor_channels: DashMap<(String, String), floor::CallFloorChannel>,
    /// The phone calls riding the transport of a data-only call, and the audio sections they freed
    /// ([`association`]). Drained with the calls.
    associations: association::Associations,
    /// The legs joined by `join_leg` ([`join_leg`]). Drained with the calls.
    joins: join_leg::Joins,
    /// The gate, latch and destination of a leg an ended join hands back to its own pipeline, read by
    /// the promotion that builds that pipeline so they are in place before its first packet.
    join_carry: DashMap<String, join_leg::unjoin::CarriedIngress>,
    /// Test hook: the next join's retarget of the lent leg's DTLS flow fails.
    #[cfg(test)]
    join_retarget_fault: std::sync::atomic::AtomicBool,
    /// Test hook: holds a join or its end open at a named point (see `join_leg::JoinPause`).
    #[cfg(test)]
    join_pause: Arc<join_leg::JoinPause>,
    /// Test hook: the datapath refuses the redirect of this endpoint, so an install fails after it
    /// registered its owners.
    #[cfg(test)]
    redirect_fault: std::sync::Mutex<Option<EndpointId>>,
    /// Test hook: run once by the next DTLS media install, right after it registers its new actor
    /// and before it wires the associations, the window a retired handshake must not key in.
    #[cfg(test)]
    dtls_actor_registered: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Test hooks of a ring toward the app (`association_far`).
    #[cfg(test)]
    ring_gates: association_far::RingGates,
    /// Test hooks of a takeover's stages ([`takeover::TakeoverHooks`]).
    #[cfg(test)]
    takeover_hooks: takeover::TakeoverHooks,
    /// Test hook: the next offer that reserves a session parks until released
    /// (`reached`, `proceed`).
    #[cfg(test)]
    reservation_gate:
        std::sync::Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    /// The RTP endpoints whose first accepted packet has not been seen yet — what
    /// [`Engine::detect_media_started`] polls. Drained at teardown with `endpoint_calls`; the poll
    /// also drops any entry whose call is gone, as a backstop.
    awaiting_media: DashMap<EndpointId, ()>,
    /// The userspace SRTP bridge: the `Redirect`-path crypto for secure (`RTP/SAVP`) legs. Shared
    /// with the redirect dispatcher (see [`crate::srtp_bridge`]).
    bridge: Arc<SrtpBridge<D>>,
    /// The userspace media slow path: per-call transcode / record / DTMF actors. Shared with the
    /// redirect dispatcher, which routes media-owned endpoints' datagrams here (see
    /// [`crate::media_pipeline`]).
    media: Arc<MediaRegistry>,
    /// The WebSocket-bridge slow path: per-call WS bridges (mod_audio_stream / voice-AI). Shared with
    /// the redirect dispatcher, which routes WS-owned endpoints' datagrams here (see
    /// [`crate::ws_bridge`]).
    ws: Arc<WsRegistry>,
    /// The conference (MCU) slow path: per-room N-party mixers. Shared with the redirect dispatcher,
    /// which routes conference-owned participant endpoints' datagrams here (see [`crate::conference`]).
    conference: Arc<ConferenceRegistry>,
    /// Per conference seat, the task following its ICE-validated source into the room's egress. Only
    /// an ICE seat has one, and it is aborted wherever the seat is dropped (leave, ICE failure, idle
    /// reap), so it never outlives the participant.
    seat_ice_followers: DashMap<EndpointId, tokio::task::JoinHandle<()>>,
    /// Keyed legs on the ICE rule until their first key lands, and ticks waited (`sweep/ice_move.rs`).
    ice_awaiting_keys: DashMap<EndpointId, u32>,
    /// Per single-leg ice-lite endpoint, the turn its followers take their deliveries in: the number
    /// of the follower currently entitled to deliver (`answer_local/ice_lite.rs`).
    lite_follow_turns: DashMap<EndpointId, Arc<std::sync::Mutex<u64>>>,
    /// Conference seats the engine offered (`conference_offer`) and the participant has not yet
    /// answered, by room and from-tag. Each holds one endpoint until it is answered, left or expired.
    pending_seats: DashMap<(String, String), dial_out::PendingSeat>,
    /// The same for forwarding rooms (`forward_offer`), by room and from-tag.
    pending_forward_seats: DashMap<(String, String), forward_dial_out::PendingForwardSeat>,
    /// The RFC 4103 Real-Time Text observability slow path: per-call text processors that RED/T.140
    /// observe a promoted `m=text` stream (recording / `text_events`) then forward it verbatim. Shared
    /// with the redirect dispatcher, which routes text-owned endpoints' datagrams here (see
    /// [`crate::text_pipeline`]). Only the low-rate text stream is ever promoted here — audio is never
    /// promoted for text observability.
    text: Arc<TextRegistry>,
    /// The T.38 fax relay: per-call UDPTL forwarders for a negotiated `m=image` stream. Shared with
    /// the redirect dispatcher, which routes image-owned endpoints' datagrams here. Unlike the text
    /// stream this is never a `Forward` flow — UDPTL is not RTP, so it cannot ride the datapath's
    /// RTP-only fast path at all (see [`crate::udptl_pipeline`]).
    udptl: Arc<UdptlRegistry>,
    /// SIPREC / monitor media subscriptions, keyed by call-id (RFC 7866). Each entry's source leg is
    /// forked to a send-only subscriber endpoint; freed alongside the parent call on delete/reap.
    subscriptions: DashMap<String, Vec<Subscription>>,
    /// Operational counters (offers/answers/deletes/errors), incremented on the control path and
    /// rendered by the `/metrics` HTTP endpoint. Shared so the metrics server reads the same surface.
    metrics: Arc<Metrics>,
    /// Cluster identity, capacity, and drain flag — the state behind the `load` / `node_info` /
    /// `drain` / `undrain` control commands (see [`crate::cluster`]). Shared so the CPU sampler and
    /// the control path see one surface.
    cluster: Arc<ClusterState>,
    /// The engine's DTLS-SRTP certificate (self-signed; RFC 5763 §5), whose fingerprint is advertised
    /// in `a=fingerprint` on a DTLS leg. Generated once at startup and reused for every leg; `None`
    /// only if generation failed, in which case DTLS-SRTP offers are rejected.
    dtls_certificate: Option<DtlsCertificate>,
    /// TLS client configuration for `wss://` WebSocket-bridge dials (mod_audio_stream / voice-AI).
    /// Built lazily once on the first bridge dial (the ring/rustls provider — the project's zero-C
    /// TLS stack, never aws-lc-rs — with its trust store seeded from the webpki-roots Mozilla CA
    /// bundle) and reused for every leg. A `ws://` dial ignores it. Tests may pre-seed it to trust a
    /// self-signed server certificate.
    ws_tls_config: std::sync::OnceLock<Arc<rustls::ClientConfig>>,
    /// Named-interface policy (rtpengine-style): maps the control `direction` pair to each leg's bind
    /// and advertised address at SDP-rewrite time. The zero-config default is a single loopback
    /// interface (advertise whatever the datapath bound), so existing tests are behaviour-preserving;
    /// the daemon replaces it via [`Self::with_interfaces`] from config. Shared read-only (`Arc`).
    interfaces: Arc<InterfaceTable>,
    /// Monotonic source of `play_media` playback ids. Each accepted play draws the next value, echoed
    /// in the accept's `play_id` and in the matching [`Event::PlayFinished`], so a controller
    /// correlates a completion with the specific prompt it started (a leg may play several in sequence).
    play_id_counter: std::sync::atomic::AtomicU64,
    /// Bounds on a [`PlayMediaSource::Http`] fetch — connect / first-byte / overall timeouts, the
    /// body-size cap, the redirect cap and the optional host allow-list. Defaults are the ones
    /// documented on [`MediaFetchLimits`]; the daemon replaces them from config
    /// ([`Self::with_media_fetch_limits`]).
    media_fetch_limits: MediaFetchLimits,
    /// How long a WebSocket dial may take, from the TCP connect through TLS to the end of the
    /// RFC 6455 upgrade, before the command that asked for it fails
    /// ([`Self::with_ws_connect_timeout`]).
    ws_connect_timeout: std::time::Duration,
    /// Playbacks accepted from a URL whose fetch has not finished yet, keyed by `play_id`.
    ///
    /// A URL playback accepts before its bytes exist, so between the accept and the fetch there is a
    /// window in which the controller holds a `play_id` for something the media actor has never
    /// heard of. `stop_media` and call teardown consult this map so that window is still
    /// cancellable — otherwise a stopped playback would start playing a second later. Shared with
    /// the fetch tasks (`Arc`), which remove their own entry when they finish.
    pending_fetches: Arc<DashMap<u64, PendingFetch>>,
    /// RFC 7675 consent freshness, when the operator enabled it (`--ice-consent`). `None` ⇒ the
    /// engine only *answers* checks (the RFC 7675 §4 ICE-lite posture) and dead paths are caught by
    /// the media-timeout sweep alone. Shared with the sweeper task, which drives it once per tick.
    consent: Option<Arc<ConsentSupervisor>>,
    /// The data channel limits and liveness timeout every leg runs under.
    data_channel_settings: crate::data_channel_settings::DataChannelSettings,
    /// The full RFC 8445 agents, when the operator enabled `--ice full`. `None` ⇒ the ICE-lite
    /// responder posture. Shared with the driver task, which polls them on a sub-second clock.
    ice_agents: Option<Arc<AgentSupervisor>>,
    /// Answers the connectivity checks of an offered leg before its answer (RFC 8445 §7.3), under
    /// ICE-lite and the full agent alike. It is the same supervisor as `ice_agents` when that runs, so
    /// the handover to an agent is one structure's, not two.
    early_ice: Arc<AgentSupervisor>,
    /// STUN servers asked for a server-reflexive candidate during gathering (RFC 8445 §5.1.1.2).
    /// Empty (the default) ⇒ host-only gathering, which is correct for a directly-addressable engine
    /// and costs no network round trip at call setup.
    stun_servers: Vec<SocketAddr>,
    /// The TURN servers relayed candidates are allocated against (RFC 8656), raced (the first to allocate wins), with
    /// the source of their long-term credentials. `None` disables relayed gathering entirely, which
    /// is the right default for a directly-addressable engine — a relay adds a hop and no
    /// reachability there.
    turn_client: Option<TurnClientConfig>,
    /// Live TURN allocations, one per gathering endpoint that got one. Driven on the ICE tick:
    /// refreshed before they lapse, and given a permission + channel for every remote candidate the
    /// checklist may probe.
    ice_relays: Arc<DashMap<EndpointId, TurnAllocation>>,
    /// Live WebSocket **tees**, keyed by call-id — the send-only audio streams riding a relaying call
    /// (`attach_ws_tee` / `ProfileFlags::ws_tee`). A call carries up to `MAX_WS_TEES_PER_CALL`, one
    /// per slot: the slot is the caller's `stream_id`, or `None` for the default tee. Attaching a
    /// slot that exists replaces only that tee. An entry is never left empty, so `contains_key` is
    /// "this call carries a tee". Held here (not in the media actor) because the transport task, the
    /// WS socket and the dropped/forwarded counters outlive individual control ops and must be torn
    /// down on `delete`.
    ws_tees: DashMap<String, Vec<WsTee>>,
    /// Live split bridges, keyed by call-id: both legs of the call on one duplex stereo WebSocket
    /// (`attach_ws_split`). One per call; held here for the same reason `ws_tees` is.
    ws_splits: DashMap<String, WsSplit>,
    /// Live takeovers of one party of an actor-hosted call, keyed by call-id (`attach_ws_bridge` on a
    /// call whose media runs in the media actor). One per call; held here for the same reason
    /// `ws_splits` is: the transport task outlives control ops and is torn down on `delete`.
    ws_actor_takeovers: DashMap<String, takeover::actor::ActorTakeover>,
    /// Live joined (or whispering) bots, keyed by call-id (`attach_ws_bridge` with `mode: join` or
    /// `whisper`). One per call; held here for the same reason `ws_actor_takeovers` is: the
    /// transport task outlives control ops and is torn down on `delete`.
    ws_joins: DashMap<String, takeover::join::WsJoin>,
    /// The transports' reports that a joined bot's stream ended, for the daemon task that restores
    /// the call ([`Engine::drive_ended_joins`]). Bounded.
    join_ended: (
        flume::Sender<takeover::join::JoinEnded>,
        flume::Receiver<takeover::join::JoinEnded>,
    ),
    /// Numbers each join, so a report that outlived its join never ends a later join of the same id.
    next_join_id: std::sync::atomic::AtomicU64,
    /// Decoded host-file prompts, so a bed played to many callers is decoded once
    /// ([`crate::prompt_cache`]).
    prompts: Arc<crate::prompt_cache::PromptCache>,
    /// Live decoded-audio recordings, keyed by their `recording_id`. Several may run on one call (a
    /// per-leg pair, or an audit recording alongside a voicemail), so this is not keyed by call.
    recordings: DashMap<String, AudioRecording>,
    /// Monotonic source for `recording_id`, so two recordings on one call never collide.
    next_recording_id: std::sync::atomic::AtomicU64,
    /// Monotonic source for `fax_id` (`fax_receive`, `fax_send`).
    next_fax_id: std::sync::atomic::AtomicU64,
    /// How long, in milliseconds, a seat or hold waits for a DTLS leg's handshake
    /// (`DTLS_KEY_WAIT`); a field only so a test can shorten it.
    dtls_key_wait_millis: std::sync::atomic::AtomicU64,
    /// Numbers each tee attach, so a replacement tee's taps never share a label with the tee it
    /// replaces (see `WsTee::tap_tag`).
    next_tee_attach: std::sync::atomic::AtomicU64,
    /// One gate per call that is attaching a tee: the attach checks the bound and the slot, dials,
    /// and only then registers, so two attaches on one call must not interleave (see
    /// `tee::TeeAttachGate`). An entry lives only while an attach holds or awaits it.
    tee_attach_gates: Arc<DashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Tees about to tap a call's callee channel, by call-id, for a takeover to read (`tee::PendingTeeGuard`).
    pending_tees: Arc<DashMap<String, Vec<tee::PendingTee>>>,
    /// Recordings about to tap a call, for a takeover to read: `pending_tees`' twin.
    pending_recordings: Arc<DashMap<String, Vec<record::pending::PendingRecording>>>,
    /// Live WebSocket **takeover** bridges, keyed by call-id — the control-plane half of what the
    /// [`crate::ws_bridge::WsRegistry`] routes. One per call; attaching again re-points it. Held
    /// here for the same reason `ws_tees` is: the `ws_bridge_ended` event is emitted during teardown,
    /// after `delete` has removed the `Call` the tag and owner would have come from.
    ws_bridges: DashMap<String, WsBridge>,
    /// Operator configuration for lawful-interception content delivery (ETSI TS 103 221-2 X3), set
    /// by the daemon from the `x3_*` config keys.
    ///
    /// `None` — the default — means the node is not provisioned for interception, and `attach_x3`
    /// is **refused**. That refusal is deliberate: an intercept accepted onto a node with no
    /// delivery PKI would look wired and deliver nothing, which is the failure mode a compliance
    /// audit finds long after the warrant expired.
    x3_config: Option<Arc<X3Config>>,
    /// TLS client configuration for X3 delivery, built once from [`Self::x3_config`]. Separate from
    /// `ws_tls_config` because it needs a client certificate (the Mediation Function authenticates
    /// the network element) and a private CA (the Mozilla bundle will not contain it).
    x3_tls_config: std::sync::OnceLock<Arc<rustls::ClientConfig>>,
    /// Live interceptions, keyed by call-id: one per (xid, delivery); attaching the same pair again
    /// replaces only that one. Held here rather than in the media actor because the delivery task,
    /// its TLS connection and the delivered/dropped counters outlive individual control ops and must
    /// be torn down on `delete`.
    x3_sessions: X3Sessions,
    /// Per-call media pcap captures into the node's spool ([`capture_session`]).
    captures: capture_session::Captures,
    /// Live interceptions of conference seats that joined their room (no call behind them), keyed by
    /// `(conference_id, tag)`: [`intercept_seat`].
    x3_seat_sessions: DashMap<(String, String), Vec<X3Session>>,
    /// The HEP telemetry export (VoIPmonitor / Homer), when the daemon enabled it via
    /// `SIPHON_RTP_HEP_COLLECTOR`. Set once at startup (after the engine is `Arc`-wrapped, so interior
    /// mutability), then shared read-only by the [`Self::run_rtcp_export`] task (per-interval RTCP/QoS)
    /// **and** the `finish_call` teardown path (end-of-call RFC 4103 text content QoS). `None`/unset ⇒
    /// HEP export disabled. Held so both the live RTCP loop and the teardown path reach the one exporter.
    hep_export: std::sync::OnceLock<HepExport>,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Account for a call just inserted into the registry: count it against its client's quota, map
    /// every endpoint it owns back to it (RTCP correlation, and the release at teardown, which
    /// removes exactly `Call::all_endpoint_ids` again), and watch each leg's RTP endpoint for its
    /// first packet ([`Engine::detect_media_started`]). Shared by every verb that creates a call.
    fn index_new_call(&self, call_id: &str, client: ClientId) {
        *self.client_calls.entry(client).or_insert(0) += 1;
        let Some((endpoints, rtp)) = self.calls.get(call_id).map(|call| {
            let rtp: Vec<EndpointId> = std::iter::once(call.near.rtp.id)
                .chain(call.far.map(|far| far.rtp.id))
                .collect();
            (call.all_endpoint_ids().collect::<Vec<_>>(), rtp)
        }) else {
            return;
        };
        for endpoint in endpoints {
            self.endpoint_calls.insert(endpoint, call_id.to_string());
        }
        self.watch_for_media(rtp);
    }

    /// The engine's DTLS certificate fingerprint as advertised in `a=fingerprint` (RFC 8122), or `None`
    /// when the engine has no certificate. The same certificate backs every DTLS leg, so every SDP
    /// presenting one — offer, re-offer or answer — carries the same value (RFC 8842 §5.5: an unchanged
    /// fingerprint set is what keeps the existing association).
    fn engine_fingerprint(&self) -> Option<sdp::Fingerprint> {
        let fingerprint = self.dtls_certificate.as_ref()?.fingerprint();
        Some(sdp::Fingerprint {
            hash_function: fingerprint.hash_function,
            bytes: fingerprint.bytes,
        })
    }

    /// Allocate `count` endpoints of `family`, rolling back all of them if any allocation fails. The
    /// family is the address family of the call's signalled `c=` line (RFC 4566 §5.7), so a
    /// `c=IN IP6` call gets v6 engine endpoints and a `c=IN IP4` call gets v4.
    ///
    /// `bind` selects the local source IP (named-interface selection): `Some(ip)` binds/emits from that
    /// exact IP via [`Datapath::alloc_endpoint_on`]; `None` asks the datapath for its own address of
    /// that family ([`Datapath::alloc_endpoint_for`]). The caller resolves `bind` from the interface
    /// table, so a v6 leg on a v4-only interface is never bound to a wrong-family IP; when the
    /// datapath has no v6 address either, the allocation fails and the offer is refused.
    async fn alloc_endpoints(
        &self,
        count: usize,
        family: AddressFamily,
        leg: LegBind,
    ) -> Result<Vec<Endpoint>, String> {
        let bind = leg.bind;
        let mut endpoints = Vec::with_capacity(count);
        for _ in 0..count {
            let allocated = match bind {
                Some(ip) => self.datapath.alloc_endpoint_on(ip).await,
                None => self.datapath.alloc_endpoint_for(family).await,
            };
            match allocated {
                Ok(endpoint) => endpoints.push(endpoint),
                Err(error) => {
                    for allocated in &endpoints {
                        self.datapath.remove_endpoint(allocated.id).await;
                    }
                    return Err(format!("alloc endpoint: {error}"));
                }
            }
        }
        // Only a whole allocation is live: the rollback above never reached the registry.
        for endpoint in &endpoints {
            self.register_media_endpoint(*endpoint, leg.advertised);
        }
        Ok(endpoints)
    }

    /// Enter a bound endpoint in the live-endpoint registry under the address(es) a peer can name:
    /// its bound address (when it is not a wildcard) and the address its own interface advertises
    /// for it (the `c=` / ICE host candidate the engine hands out for this endpoint, which differs
    /// from the bound one behind NAT). Never another interface's address (RFC 8656 §21).
    pub(super) fn register_media_endpoint(
        &self,
        endpoint: Endpoint,
        advertised: Option<std::net::IpAddr>,
    ) {
        self.media_endpoints.register(endpoint, advertised);
    }

    /// Resolve a leg's `(bind, advertised)` addresses for the chosen interface + family. `bind =
    /// Some(ip)` asks the datapath to source the leg from that exact IP (a same-family interface
    /// address); `None` means "use the datapath's family default". `advertised = Some(ip)` overrides
    /// the SDP address; `None` means "advertise whatever the datapath bound". Both are `None` when the
    /// interface serves no address of the leg's family, preserving the pre-interface behaviour.
    fn leg_binding(
        interface: &Interface,
        family: AddressFamily,
    ) -> (Option<std::net::IpAddr>, Option<std::net::IpAddr>) {
        match interface.exact_address_for(family) {
            Some(address) => (Some(address.bind), Some(address.advertised)),
            None => (None, None),
        }
    }

    async fn free(&self, endpoints: &[Endpoint]) {
        for endpoint in endpoints {
            self.release_endpoint(endpoint.id).await;
        }
    }

    /// Hand each of `endpoints` to the userspace dispatcher (`FlowAction::Redirect`), refusing under
    /// `context` at the first one the datapath will not take.
    fn redirect_endpoints(
        &self,
        endpoints: impl IntoIterator<Item = EndpointId>,
        context: &str,
    ) -> Result<(), Box<CmdResult>> {
        for endpoint in endpoints {
            #[cfg(test)]
            if *self
                .redirect_fault
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                == Some(endpoint)
            {
                return Err(boxed_error_result(context, &"the datapath refused (test)"));
            }
            if let Err(error) = self.datapath.install_flow(endpoint, FlowAction::Redirect) {
                return Err(boxed_error_result(context, &error));
            }
        }
        Ok(())
    }

    /// [`Self::redirect_endpoints`] for endpoints whose owner is **already registered**: the first
    /// datagram reaches the dispatcher the instant a `Redirect` lands and one with no owner is dropped,
    /// so every install registers first and redirects last. `undo` takes the registration back when
    /// the datapath refuses the redirect, so nothing owns an endpoint that is not served.
    fn redirect_registered(
        &self,
        endpoints: impl IntoIterator<Item = EndpointId>,
        context: &str,
        undo: impl FnOnce(),
    ) -> Result<(), Box<CmdResult>> {
        self.redirect_endpoints(endpoints, context)
            .inspect_err(|_| undo())
    }

    /// Current live call count for `client`.
    fn client_call_count(&self, client: ClientId) -> usize {
        self.client_calls.get(&client).map_or(0, |count| *count)
    }

    /// Release one call from `client`'s quota, dropping the entry when it reaches zero so the map
    /// does not retain rows for disconnected clients.
    fn release_client_call(&self, client: ClientId) {
        let mut drained = false;
        if let Some(mut count) = self.client_calls.get_mut(&client) {
            *count = count.saturating_sub(1);
            drained = *count == 0;
        }
        if drained {
            self.client_calls.remove_if(&client, |_, &count| count == 0);
            // A controller identity outlives its connection only so the calls it owns stay
            // reachable. With the last one released there is nothing left to re-attach to, so the
            // row goes — otherwise a control plane reachable without a secret could be made to
            // retain one row per identity it is ever shown.
            self.reap_detached_controller(client);
        }
    }

    /// Run `f` against a call the client owns, or `None` if the call is unknown or owned by another
    /// client (A3 — a call is invisible to non-owners, docs §5).
    fn owned_call<T>(
        &self,
        client: ClientId,
        call_id: &str,
        f: impl FnOnce(&Call) -> T,
    ) -> Option<T> {
        let call = self.calls.get(call_id)?;
        call.admits(client, call_id).then(|| f(&call))
    }

    /// Run `f` against a call by id without an ownership check (an internal helper for promotion /
    /// demotion, which already validated ownership via the public verb). Returns `None` if unknown.
    fn owned_call_internal<T>(&self, call_id: &str, f: impl FnOnce(&Call) -> T) -> Option<T> {
        self.calls.get(call_id).map(|call| f(&call))
    }
}

fn unknown_call(call_id: &str) -> CmdResult {
    CmdResult::Error {
        reason: format!("unknown call: {}", scope::Key(call_id)),
    }
}

fn error_result(context: &str, error: &dyn std::fmt::Display) -> CmdResult {
    CmdResult::Error {
        reason: format!("{context}: {error}"),
    }
}

/// [`error_result`], boxed for the `Err` of an internal `Result`: a `CmdResult` is too large to
/// return by value on every success path.
fn boxed_error_result(context: &str, error: &dyn std::fmt::Display) -> Box<CmdResult> {
    Box::new(error_result(context, error))
}

#[cfg(test)]
mod tests;
