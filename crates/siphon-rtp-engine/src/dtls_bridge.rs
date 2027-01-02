//! The userspace DTLS-SRTP bridge — the `Redirect` slow path for a leg keyed by a DTLS handshake
//! (RFC 5764) rather than SDES. It bridges an insecure (`RTP/AVP`) leg to a DTLS-secured
//! (`UDP/TLS/RTP/SAVPF`) leg, e.g. a WebRTC browser bridged to a PSTN side.
//!
//! Structurally it is the [`crate::srtp_bridge::SrtpBridge`] with a handshake in front. On register,
//! one task per leg drives the association (the driver in `dtls_session.rs`) over the `Redirect`
//! path: inbound DTLS records (the ones the RFC 7983 demux classifies [`PacketClass::Dtls`]) are fed
//! to it and the records it wants sent go out via [`Datapath::send`]. Until the handshake completes
//! there is no [`SecureLeg`], so media is dropped; once it does, both directions relay exactly as the
//! SDES bridge — plain→secure `protect`s, secure→plain `unprotect`s. Because `Redirect` bypasses the
//! datapath's source gate, the bridge re-enforces it (RTPBleed defence) before any crypto.
//!
//! The driver outlives the handshake on purpose: a completed association must still answer a peer
//! that repeats its final flight (RFC 6347 §4.2.4), which the previous stack could not do because its
//! handshake task returned — and with it went the only thing that could have re-sent that flight.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use dashmap::DashMap;
#[cfg(doc)]
use siphon_rtp_datapath::PacketClass;
#[cfg(test)]
use siphon_rtp_datapath::RxPacket;
use siphon_rtp_datapath::{Datapath, EndpointId, SourceFilter};
use siphon_rtp_dtls::{DtlsCertificate, DtlsRole, Fingerprint};
use siphon_rtp_srtp::leg::{PacketKind, SecureLeg};
use tokio::task::JoinHandle;

pub use crate::dtls_session::AssociationKeying;
use crate::dtls_session::{
    announce, spawn_session, DriverPlan, KeySignal, KeyingState, SessionOutcome,
};
use crate::egress_track::EgressTrack;
use crate::floor_channel::FloorChannelPlan;
use crate::ingress::RefusalLog;
use crate::payload_type_retag::RetagTable;
use crate::plain_tap::{BridgeCaptureSender, PlainTapSender, PlainTaps};
use crate::seat_gate::rtcp_is_about_video;
use crate::srtp_bridge::ScratchPool;
use crate::x3::X3Taps;

mod both;
pub(crate) mod both_hold;
mod handle;
mod ice_probe;
pub(crate) use ice_probe::IceProbeKey;
pub(crate) mod hold;
mod latch;
mod pipeline;
mod pipeline_target;

use both::PeerLeg;
pub use pipeline_target::{KeyedParty, PipelineTarget};

/// How many inbound DTLS records a leg's driver will queue. Bounded so a stalled association cannot
/// grow an unbounded queue on a traffic spike; [`DtlsBridge::handle`] drops the newest when it is
/// full, which for a handshake simply triggers a DTLS retransmission.
const INBOUND_CAPACITY: usize = 64;

/// A shared secure leg that is `None` until the DTLS handshake installs it.
pub(crate) type SharedSecureLeg = Arc<Mutex<Option<SecureLeg>>>;

/// The SDES-SRTP leg of the plain peer on a transcrypted call (RFC 4568 keys it from the SDP, so it
/// exists from the start, unlike the DTLS leg). Shared by every flow of the association.
pub(crate) type SharedPlainLeg = Arc<Mutex<SecureLeg>>;

/// Where a DTLS leg's encrypted traffic goes, published so it can change under the tasks reading it.
///
/// `None` means **not yet decided**: on a full-ICE leg the destination is not known until ICE selects
/// a candidate pair, and the handshake must not start before then. On a non-ICE leg it is `Some` from
/// registration and never changes.
pub(crate) type SecureDestination = Arc<tokio::sync::watch::Sender<Option<SocketAddr>>>;

/// Which direction of the bridge a redirected endpoint carries.
#[derive(Clone)]
enum Direction {
    /// Plain ingress → encrypt (`SecureLeg::protect`) for the DTLS peer, once keyed.
    Encrypt,
    /// DTLS-peer ingress → feed DTLS records to the handshake, or `unprotect` SRTP media for the
    /// plain peer once keyed.
    Decrypt {
        /// Sends inbound DTLS records to the handshake task.
        dtls_in: flume::Sender<Bytes>,
    },
    /// DTLS-peer ingress on a leg whose media belongs to the **media pipeline**, not to a peer
    /// socket: the RFC 7983 demux still runs here (DTLS records drive the handshake), but a
    /// [`PacketClass::Media`] datagram is handed to the per-call actor *still encrypted*, and the
    /// pipeline's own `secure_ingress` decrypts it — the identical path SDES secure-transcode takes.
    ///
    /// Keeping the crypto in the actor rather than here is what makes a DTLS leg transcodable: one
    /// owner holds the `SecureLeg`, so its SRTP contexts, the decode/re-encode and the reverse
    /// direction's `protect` all sit behind the same single-owner mailbox with no shared crypto state
    /// straddling two tasks.
    Pipeline {
        /// Sends inbound DTLS records to the handshake task.
        dtls_in: flume::Sender<Bytes>,
        /// Where an accepted media datagram goes once the leg is keyed.
        target: PipelineTarget,
        /// Set once the handshake has keyed the pipeline. Media before that is dropped: the actor has
        /// no key yet, and handing it ciphertext it would treat as plaintext is exactly the bug the
        /// pipeline's own `secure_pending` gate exists to prevent. Published *after* the key is sent
        /// to the actor, so the mailbox already holds `AttachSecureLeg` ahead of any media.
        keyed: Arc<std::sync::atomic::AtomicBool>,
    },
}

/// The identity of a live DTLS association: the peer certificate it authenticated, the role the
/// engine took and the negotiated `a=tls-id` values. RFC 8842 §3.1 makes a change to any of them the
/// definition of a *new* association, so while all hold, a renegotiation keeps the one that is
/// already established rather than handshaking again; a peer that changes its `a=tls-id` (or is
/// answered a new one by the engine) has started a new handshake, and the old session's keys are
/// gone on its side (RFC 8842 §5.5).
struct Association {
    peer_fingerprint: Fingerprint,
    role: DtlsRole,
    tls_ids: SessionTlsIds,
}

impl Association {
    fn of(plan: &DtlsCallPlan) -> Self {
        Self {
            peer_fingerprint: Fingerprint::new(
                plan.peer_fingerprint.hash_function.clone(),
                plan.peer_fingerprint.bytes.clone(),
            ),
            role: plan.role,
            tls_ids: plan.tls_ids.clone(),
        }
    }

    /// Whether `plan` describes the association already running on this endpoint.
    fn matches(&self, plan: &DtlsCallPlan) -> bool {
        self.role == plan.role
            && self.peer_fingerprint.hash_function == plan.peer_fingerprint.hash_function
            && self.peer_fingerprint.bytes == plan.peer_fingerprint.bytes
            && self.tls_ids == plan.tls_ids
    }
}

/// The `a=tls-id` values negotiated for a DTLS association (RFC 8842 §4): the peer's and the
/// engine's own, each `None` where that side signalled none. Part of the association's identity
/// (RFC 8842 §3.1): either changing means a new association on that leg.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionTlsIds {
    /// The peer's `a=tls-id`.
    pub peer: Option<String>,
    /// The engine's own `a=tls-id` toward the peer.
    pub local: Option<String>,
}

/// One redirected endpoint's flow: how to gate it, which crypto direction, and where to forward.
struct Flow {
    direction: Direction,
    accepted_source: SourceFilter,
    out_endpoint: EndpointId,
    /// Fixed for the decrypt direction (the plain peer's address). For the encrypt direction it is
    /// `None` and [`Flow::secure_dst`] is consulted instead, because that destination follows ICE.
    out_dst: Option<SocketAddr>,
    /// The DTLS peer's current address, when this flow forwards toward it.
    secure_dst: Option<SecureDestination>,
    /// Shared with the call's other direction; `None` until the handshake completes.
    secure: SharedSecureLeg,
    /// The other side's own leg, when that side is keyed rather than plaintext. An SDES leg (a DTLS
    /// caller toward an SDES callee, `PipelineKind::DtlsOffererTranscrypt`) is set on the three flows
    /// that face it: the secure flow re-keys what it decrypts for it (DTLS unprotect, then SDES
    /// protect, RFC 3711) and the plain flows unprotect what it sends before the DTLS protect. A DTLS
    /// leg is the other association of a call whose both legs are DTLS (`PipelineKind::DtlsBoth`,
    /// `both.rs`), set on each secure flow. `None` on a plain peer, where the datagram is relayed as
    /// it is.
    plain_leg: Option<PeerLeg>,
    /// Lawful-interception content tap for this endpoint's ingress (ETSI TS 103 221-2 X3).
    ///
    /// Only the two *relaying* directions consult it. A [`Direction::Pipeline`] flow hands its
    /// still-encrypted media to the per-call media actor, which decrypts and taps on its own
    /// `Direction::handle` — tapping here as well would deliver every packet twice, once as
    /// ciphertext.
    x3: X3Taps,
    /// This endpoint is the plain peer's separate RTCP port, so only RTCP is relayed from it
    /// (classified by packet type, RFC 5761 §4).
    rtcp_only: bool,
    /// For the plain peer's separate RTCP port: the plain RTP endpoint whose stream its RTCP
    /// describes (RFC 3550 §11), so the RTCP is translated by what that flow does to the RTP
    /// (RFC 3550 §7.1). `None` on any other flow.
    rtcp_of: Option<EndpointId>,
    /// Where RTCP decrypted on this flow goes when the plain peer has a separate RTCP port: that
    /// endpoint and the peer's RTCP address. `None` sends RTCP wherever RTP goes.
    rtcp_out: Option<(EndpointId, SocketAddr)>,
    /// The taps on this endpoint's plaintext RTP ([`DtlsBridge::add_plain_tap`]). The bridge never
    /// decodes, so a tee or a decoded recording on a bridged call decodes its copy in its own task.
    plain_taps: PlainTaps,
    /// Which refusals of this flow's ingress have already been logged at `warn`.
    refusals: Arc<RefusalLog>,
    /// The video a bundled leg carries beside its audio (RFC 8843): on the secure endpoint's flow,
    /// where the decrypted media is told apart; on the video endpoint's flow, where the egress stream
    /// is learned. `None` for every flow of a leg without bundled video.
    video: Option<Arc<VideoRoute>>,
    /// RTP on this flow is dropped: the direction a video stream was negotiated closed (RFC 3264
    /// §6.1). RTCP still flows, as receiver feedback travels against the media.
    rtp_closed: bool,
    /// The RTP stream this flow forwards toward its peer, so a hold in the decoding actor and the
    /// release after it continue one stream (`crate::egress_track`).
    track: Arc<EgressTrack>,
    /// The payload types the receiver of what this flow relays expects, where they differ from the
    /// sender's (RFC 3264 §8.3.2). The taps and interception on the flow see the sender's numbering.
    payload_type_map: RetagTable,
    /// The reply latch of a relaying flow not managed by ICE (`latch.rs`); `None` on every other.
    latch: Option<Arc<latch::IngressLatch>>,
}

impl Flow {
    /// This flow re-keys for a second DTLS association (`PipelineKind::DtlsBoth`, `both.rs`).
    fn bridges_dtls(&self) -> bool {
        self.plain_leg.as_ref().is_some_and(PeerLeg::is_dtls)
    }
}

/// The two SSRCs a bundled video stream is told apart by in RTCP: the DTLS peer's own video sender
/// and the stream the engine sends it. Each is `(1 << 32) | ssrc` once learned, `0` before.
#[derive(Default)]
struct VideoSsrcs {
    peer: AtomicU64,
    egress: AtomicU64,
}

const SSRC_KNOWN: u64 = 1 << 32;

impl VideoSsrcs {
    fn learn(slot: &AtomicU64, rtp: &[u8]) {
        if let Some(bytes) = rtp.get(8..12) {
            let ssrc = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            slot.store(SSRC_KNOWN | u64::from(ssrc), Ordering::Relaxed);
        }
    }

    fn read(slot: &AtomicU64) -> Option<u32> {
        let value = slot.load(Ordering::Relaxed);
        // Truncation is the point: the low 32 bits are the SSRC.
        (value & SSRC_KNOWN != 0).then_some(value as u32)
    }
}

/// Where a bundled leg's video goes once it is told from the audio, and what tells it.
struct VideoRoute {
    /// Bit `n` set: payload type `n` is the video's (RFC 8843 §9.2 makes it unique in the bundle).
    payload_types: u128,
    /// The endpoint the video is relayed out of, and the address it goes to.
    out_endpoint: EndpointId,
    out_dst: SocketAddr,
    /// The video endpoint, whose flow is removed with the route.
    plain_endpoint: EndpointId,
    /// The DTLS peer's video RTP may be relayed.
    rtp_open: bool,
    ssrcs: Arc<VideoSsrcs>,
}

impl VideoRoute {
    /// Whether decrypted `plaintext` is this video stream's. RTP by payload type, which also learns
    /// the peer's video SSRC; RTCP by the streams it speaks of (RFC 3550 §6.4, RFC 4585 §6.1).
    fn claims(&self, kind: PacketKind, plaintext: &[u8]) -> bool {
        match kind {
            PacketKind::Rtp => {
                let Some(&second) = plaintext.get(1) else {
                    return false;
                };
                let claimed = self.payload_types >> (second & 0x7F) & 1 == 1;
                if claimed {
                    VideoSsrcs::learn(&self.ssrcs.peer, plaintext);
                }
                claimed
            }
            PacketKind::Rtcp => rtcp_is_about_video(
                plaintext,
                VideoSsrcs::read(&self.ssrcs.egress),
                VideoSsrcs::read(&self.ssrcs.peer),
            ),
        }
    }
}

/// Copy an ICE-gated leg's validated source into its DTLS destination for as long as the association
/// lives (RFC 8445 §12.1.1: no data before a valid pair, then data to that pair's remote candidate).
/// Ends when the datapath drops the publisher, because the endpoint's ICE credentials were cleared or
/// the endpoint was removed, or when the association is retired, which aborts it.
fn follow_ice_validation(
    mut validated: tokio::sync::watch::Receiver<Option<SocketAddr>>,
    destination: SecureDestination,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if let Some(source) = *validated.borrow_and_update() {
                destination.send_if_modified(|current| {
                    if *current == Some(source) {
                        return false;
                    }
                    *current = Some(source);
                    true
                });
            }
            if validated.changed().await.is_err() {
                return;
            }
        }
    })
}

/// Whether `flow` is the plain side of the association on `secure_endpoint`: an encrypting flow
/// toward it. A flow of another association (its own secure flow, or one relaying toward another
/// secure endpoint) is not this association's to re-point.
fn flow_serves(flow: &Flow, secure_endpoint: EndpointId) -> bool {
    matches!(flow.direction, Direction::Encrypt) && flow.out_endpoint == secure_endpoint
}

/// A whole call's DTLS-SRTP bridge plan: the two endpoint flows plus the handshake parameters.
pub struct DtlsCallPlan {
    /// The insecure endpoint (plaintext RTP in, SRTP out to the DTLS peer).
    pub plain_endpoint: EndpointId,
    /// Signalled-source gate for the insecure endpoint.
    pub plain_source: SourceFilter,
    /// The plain peer's address (decrypted media is forwarded here).
    pub plain_dst: SocketAddr,
    /// The DTLS-secured endpoint (DTLS + SRTP in, plaintext RTP out to the plain peer).
    pub secure_endpoint: EndpointId,
    /// Signalled-source gate for the secure endpoint.
    pub secure_source: SourceFilter,
    /// The DTLS peer's address (encrypted media + DTLS records are sent here).
    pub secure_dst: SocketAddr,
    /// The secure endpoint's own local address (for the DTLS transport's `local_addr`).
    pub secure_local: SocketAddr,
    /// The engine's DTLS certificate (shared across calls).
    pub certificate: DtlsCertificate,
    /// The engine's DTLS role (from `a=setup`) — normally [`DtlsRole::Server`].
    pub role: DtlsRole,
    /// The DTLS peer's certificate fingerprint (from its SDP `a=fingerprint`), verified per RFC 5763 §5.
    pub peer_fingerprint: Fingerprint,
    /// The negotiated `a=tls-id` values (RFC 8842 §4), part of the association's identity: a
    /// renegotiation that changes either is a new association (RFC 8842 §3.1).
    pub tls_ids: SessionTlsIds,
    /// Hold the handshake until ICE has chosen the peer's transport, and then use that address.
    ///
    /// `true` on an ICE-gated leg: under a full agent the handshake waits for the selected pair
    /// (RFC 8445 §12), and on an ice-lite leg for the first source a connectivity check validates
    /// (RFC 8445 §12.1.1, followed through `ice_validated`). Starting earlier means handshaking against
    /// the signalled address — which for a NATed or symmetric-NAT peer is not where it can be
    /// reached, so the handshake would burn its retransmissions and fail a call ICE could have
    /// completed. `false` keeps the non-ICE behaviour: start immediately at `secure_dst`.
    pub gate_on_ice: bool,
    /// The leg never learns its peer's source (`asymmetric`): no ingress latch is installed, so the
    /// reply goes to `secure_dst` and a stray from any port cannot move it. The source gate and the
    /// SRTP authentication still apply (docs/security-and-nat.md §4 layer 3, "asymmetric").
    pub latch_off: bool,
    /// The secure endpoint's ICE-validated source as the datapath publishes it
    /// ([`siphon_rtp_datapath::Datapath::watch_ice_validated`]), which the bridge follows for the life
    /// of the association: the first source releases a held handshake, and a later one re-points the
    /// records and media. `Some` exactly when the endpoint is ICE-gated on a backend that publishes it.
    /// A full agent's selection arrives here too, since `adopt_source` publishes it.
    pub ice_validated: Option<tokio::sync::watch::Receiver<Option<SocketAddr>>>,
    /// The plain peer's separate RTCP port, when it does not multiplex RTCP with RTP. `None` for a
    /// plain peer that does, whose RTCP rides `plain_endpoint`. Ignored by
    /// [`DtlsBridge::register_for_pipeline`], whose actor relays RTCP itself.
    pub plain_rtcp: Option<PlainRtcp>,
}

/// A plain peer's separate RTCP port (RFC 5761 §5.1.1: a peer that declines multiplexing sends and
/// receives RTCP on its own port).
///
/// There is no secure-side counterpart. The DTLS peer multiplexes: DTLS-SRTP keys each component
/// with its own association (RFC 5764 §4.1), and WebRTC, the reason this bridge exists, requires
/// multiplexing. So its SRTCP arrives on the secure endpoint beside its SRTP, and plain RTCP leaves
/// through the secure endpoint as SRTCP.
#[derive(Clone, Copy)]
pub struct PlainRtcp {
    /// The engine endpoint facing the plain peer's RTCP port.
    pub endpoint: EndpointId,
    /// Signalled-source gate for that endpoint.
    pub source: SourceFilter,
    /// The plain peer's RTCP address, where decrypted RTCP is forwarded.
    pub dst: SocketAddr,
}

/// The video a bundled leg carries beside its audio on one association (RFC 8843, RFC 5764).
#[derive(Debug, Clone)]
pub struct DtlsVideoPlan {
    /// The endpoint the leg's association runs on: the audio endpoint, which the video shares.
    pub secure_endpoint: EndpointId,
    /// The endpoint facing the other party's video.
    pub plain_endpoint: EndpointId,
    /// Signalled-source gate for the plain endpoint.
    pub plain_source: SourceFilter,
    /// The other party's video address, where decrypted video is forwarded.
    pub plain_dst: SocketAddr,
    /// The payload types of the video section, which tell its RTP from the audio's (RFC 8843 §9.2).
    pub payload_types: Vec<u8>,
    /// The other party's video RTP may be encrypted toward the DTLS peer.
    pub to_secure: bool,
    /// The DTLS peer's video RTP may be relayed to the other party.
    pub to_plain: bool,
}

/// The DTLS bridge registry: redirected endpoint → its `Flow`, plus the per-call handshake/drain
/// tasks keyed by the secure endpoint (aborted on deregister). Shared (`Arc`) between the control path
/// and the redirect dispatcher.
pub struct DtlsBridge<D: Datapath> {
    datapath: D,
    flows: DashMap<EndpointId, Flow>,
    /// Per secure endpoint, the single task driving its DTLS association (see `dtls_session.rs`).
    /// One task, not two: the sans-I/O session is fed and drained by the same loop, and it outlives
    /// the handshake so a repeated peer flight can still be answered.
    sessions: DashMap<EndpointId, JoinHandle<()>>,
    /// Per ICE-gated secure endpoint, the task that follows its validated source into its destination.
    /// Kept apart from the session so a renegotiation can start, replace or stop it while the
    /// association it re-points keeps running.
    followers: DashMap<EndpointId, JoinHandle<()>>,
    /// Per secure endpoint, the published DTLS destination — how ICE releases and re-points a leg.
    destinations: DashMap<EndpointId, SecureDestination>,
    /// Per secure endpoint, the identity of the association running on it, so a renegotiation can
    /// tell "same association, new addresses" from a genuinely new one (RFC 8842 §3.1).
    associations: DashMap<EndpointId, Association>,
    /// Per secure endpoint, the keyed leg a [`PipelineTarget::Call`] actor was handed — kept so a
    /// renegotiation, which rebuilds that actor, can re-key it with the same leg. Shared with the
    /// handshake task that fills it.
    pipeline_keys: Arc<DashMap<EndpointId, Arc<Mutex<SecureLeg>>>>,
    /// Per pipeline secure endpoint, whether its running session may still deliver its key
    /// (`SessionOutcome::Pipeline::live`). Cleared by [`Self::retire`].
    deliveries: DashMap<EndpointId, Arc<Mutex<bool>>>,
    /// Per data-only secure endpoint, how its handshake ended ([`Self::association_keying`]).
    keying: DashMap<EndpointId, Arc<KeyingState>>,
    /// Per secure endpoint, the WebRTC data channel (MCPTT floor) its association carries, when the
    /// leg negotiated one. Set before the leg is registered, handed to every driver spawned for the
    /// endpoint, and forgotten with the endpoint ([`Self::deregister`]).
    floor_channels: DashMap<EndpointId, FloorChannelPlan>,
    /// Buffers the crypto transforms write into, reused from one datagram to the next, so the steady
    /// state allocates nothing per packet.
    scratch: ScratchPool,
    /// One event per key that landed or leg that went away, for [`Self::wait_for_key`].
    key_signal: KeySignal,
    /// Per pipeline endpoint, why the bridge dropped datagrams it counted by reason, for the
    /// end-of-call CDR ([`Self::drop_reasons`]). Made when the leg is registered, never from a
    /// datagram, and forgotten with the endpoint. Not in the HA checkpoint: a restored call's record
    /// counts only what its new node dropped.
    drops: DashMap<EndpointId, Arc<crate::ingress::DropReasons>>,
}

/// How a wait for a leg's DTLS key ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyWait {
    /// The handshake has keyed the leg.
    Keyed,
    /// The leg is not on this bridge (any more): the call was torn down or never was DTLS.
    Gone,
    /// The bound elapsed with the leg still unkeyed.
    TimedOut,
}

/// Dropping the bridge aborts every session it still owns, as per-call teardown does through
/// `retire`. Dropping the `JoinHandle`s alone would only *detach* those drivers, leaving each one
/// awaiting records for an endpoint nobody can reach any more — and a driver that has keyed holds its
/// association open for the retention window on top of that, so a runtime shutting down, as the
/// engine's does, would wait on tasks that have no reason to end.
impl<D: Datapath> Drop for DtlsBridge<D> {
    fn drop(&mut self) {
        for session in &self.sessions {
            session.value().abort();
        }
        for follower in &self.followers {
            follower.value().abort();
        }
    }
}

impl<D: Datapath + Clone + 'static> DtlsBridge<D> {
    /// Create an empty bridge over `datapath` (a clone of the engine's datapath, used to transmit).
    #[must_use]
    pub fn new(datapath: D) -> Self {
        Self {
            datapath,
            flows: DashMap::new(),
            sessions: DashMap::new(),
            followers: DashMap::new(),
            destinations: DashMap::new(),
            associations: DashMap::new(),
            pipeline_keys: Arc::new(DashMap::new()),
            deliveries: DashMap::new(),
            keying: DashMap::new(),
            floor_channels: DashMap::new(),
            scratch: ScratchPool::default(),
            key_signal: Arc::new(tokio::sync::watch::Sender::new(0)),
            drops: DashMap::new(),
        }
    }

    /// The endpoints whose DTLS association has ended under their driver (the peer's `close_notify`,
    /// an alert or record the session could not read past, a handshake that gave up): every leg with
    /// a data channel whose driver task has finished and has not been retired. Read from the
    /// drivers themselves, so a loss is state and never an event that can be missed or arrive for an
    /// association that has since been replaced: a replacement is a new driver, which has not
    /// finished. A loss stays reported until its leg is retired, which ending the call does.
    pub fn take_lost_associations(&self) -> Vec<EndpointId> {
        self.sessions
            .iter()
            .filter(|entry| entry.value().is_finished())
            .map(|entry| *entry.key())
            .filter(|endpoint| self.floor_channels.contains_key(endpoint))
            .collect()
    }

    /// Give the leg whose DTLS association will run on `secure_endpoint` a WebRTC data channel for the
    /// MCPTT floor (RFC 8831 over RFC 8261). Call before registering the leg; the driver then runs an
    /// SCTP association on the same DTLS association and does not retire it after the handshake.
    pub fn attach_floor_channel(&self, secure_endpoint: EndpointId, plan: FloorChannelPlan) {
        self.floor_channels.insert(secure_endpoint, plan);
    }

    /// Record what the peer signalled of its SCTP end (RFC 8841 §5.1, §6) for the driver the next
    /// registration on `secure_endpoint` spawns. Returns the previous value, `None` when the
    /// endpoint has no channel plan. A running driver is told through its handle
    /// ([`crate::floor_channel::FloorChannelHandle::set_peer`]).
    pub fn set_channel_peer(
        &self,
        secure_endpoint: EndpointId,
        peer: siphon_rtp_dtls::PeerSctp,
    ) -> Option<siphon_rtp_dtls::PeerSctp> {
        self.floor_channels
            .get_mut(&secure_endpoint)
            .map(|mut plan| plan.replace_peer(peer))
    }

    /// Abort and forget the session currently owning `secure_endpoint` — the displaced half of a
    /// re-registration, and part of teardown. Dropping the [`JoinHandle`] alone only *detaches* the
    /// driver: it would keep pumping the old association against the same endpoint, unreachable and
    /// forever, and would still be answering retransmissions for a leg that no longer exists.
    fn retire(&self, secure_endpoint: EndpointId) {
        // First, so a handshake completing on another worker right now cannot key anything after
        // this returns: aborting its task does not stop a delivery already under way.
        if let Some((_, live)) = self.deliveries.remove(&secure_endpoint) {
            *live
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = false;
        }
        if let Some((_, task)) = self.sessions.remove(&secure_endpoint) {
            task.abort();
        }
        self.follow(secure_endpoint, None, None);
        self.associations.remove(&secure_endpoint);
        self.pipeline_keys.remove(&secure_endpoint);
        self.keying.remove(&secure_endpoint);
    }

    /// Follow `validated` into `secure_endpoint`'s DTLS destination, replacing whatever followed it
    /// before, or stop following when there is nothing to follow (RFC 8445 §12.1.1: data goes to the
    /// valid pair's remote candidate, and a later validated source moves it).
    fn follow(
        &self,
        secure_endpoint: EndpointId,
        validated: Option<tokio::sync::watch::Receiver<Option<SocketAddr>>>,
        destination: Option<SecureDestination>,
    ) {
        let previous = match validated.zip(destination) {
            Some((validated, destination)) => self.followers.insert(
                secure_endpoint,
                follow_ice_validation(validated, destination),
            ),
            None => self
                .followers
                .remove(&secure_endpoint)
                .map(|(_, previous)| previous),
        };
        if let Some(previous) = previous {
            previous.abort();
        }
    }

    /// The flow on a plain peer's separate RTCP port: RTCP only, encrypted as SRTCP on the shared leg
    /// toward the DTLS peer's current address.
    fn plain_rtcp_flow(
        rtcp: PlainRtcp,
        (plain_endpoint, secure_endpoint): (EndpointId, EndpointId),
        destination: SecureDestination,
        (secure, plain_leg): (SharedSecureLeg, Option<PeerLeg>),
    ) -> Flow {
        Flow {
            direction: Direction::Encrypt,
            accepted_source: rtcp.source,
            out_endpoint: secure_endpoint,
            out_dst: None,
            secure_dst: Some(destination),
            secure,
            plain_leg,
            // X3 content is the call's media, tapped on the RTP endpoints; RTCP is not content.
            x3: X3Taps::default(),
            plain_taps: PlainTaps::default(),
            rtcp_only: true,
            rtcp_of: Some(plain_endpoint),
            refusals: Arc::new(RefusalLog::default()),
            video: None,
            rtp_closed: false,
            rtcp_out: None,
            track: Arc::default(),
            payload_type_map: RetagTable::default(),
            latch: None,
        }
    }

    /// After a renegotiation, follow the plain peer's RTCP layout on the kept leg: drop the flow on
    /// a port it no longer uses, and re-gate or add the flow on the port it uses now. Whether a peer
    /// multiplexes is settled per offer/answer (RFC 5761 §5.1.1), so a re-offer can change it.
    fn follow_plain_rtcp(
        &self,
        plan: &DtlsCallPlan,
        previous: Option<EndpointId>,
        legs: (SharedSecureLeg, Option<PeerLeg>),
    ) {
        let current = plan.plain_rtcp.map(|rtcp| rtcp.endpoint);
        if let Some(previous) = previous.filter(|previous| Some(*previous) != current) {
            self.flows.remove(&previous);
        }
        let Some(rtcp) = plan.plain_rtcp else {
            return;
        };
        if let Some(mut flow) = self.flows.get_mut(&rtcp.endpoint) {
            flow.accepted_source = rtcp.source;
            return;
        }
        let Some(destination) = self
            .destinations
            .get(&plan.secure_endpoint)
            .map(|entry| entry.value().clone())
        else {
            return;
        };
        self.flows.insert(
            rtcp.endpoint,
            Self::plain_rtcp_flow(
                rtcp,
                (plan.plain_endpoint, plan.secure_endpoint),
                destination,
                legs,
            ),
        );
    }

    /// Keep the DTLS association already running on `plan`'s secure endpoint across a renegotiation,
    /// re-pointing it at the addresses and gates the new SDP settled on. Returns `false` when there is
    /// nothing to keep — no association on that endpoint, or the peer's fingerprint or the engine's
    /// role changed, which is what RFC 8842 §3.1 defines as a *new* association — and the caller then
    /// registers one.
    ///
    /// This is what stops a re-INVITE from silently killing a DTLS call. Re-registering drops the
    /// keyed leg and waits for a handshake that a peer keeping its own association (RFC 8842 §5.5,
    /// which is what an unchanged fingerprint tells it to do) has no reason to start, so media stops
    /// with every counter still reading healthy.
    pub fn renegotiate(&self, plan: &DtlsCallPlan) -> bool {
        if !self
            .associations
            .get(&plan.secure_endpoint)
            .is_some_and(|association| association.matches(plan))
        {
            return false;
        }
        // Each side's source gate, and — on whichever flow forwards to a fixed address — where the
        // plain peer now is. The encrypt direction's destination is not fixed: it follows the DTLS
        // peer's published address below.
        //
        // Only a flow of this association is touched. A pipeline association owns its secure
        // endpoint alone, and on a call with DTLS on both legs the plan's plain endpoint is the
        // **other** association's secure endpoint: rewriting that flow's gate with this plan's
        // signalled source would clobber the gate the other association (and its ICE) set
        // (docs/security-and-nat.md §4).
        if let Some(mut flow) = self
            .flows
            .get_mut(&plan.plain_endpoint)
            .filter(|flow| flow_serves(flow, plan.secure_endpoint))
        {
            flow.accepted_source = plan.plain_source;
            flow.out_dst = flow.out_dst.map(|_| plan.plain_dst);
        }
        let mut relayed_rtcp = None;
        if let Some(mut flow) = self.flows.get_mut(&plan.secure_endpoint) {
            flow.accepted_source = plan.secure_source;
            flow.out_dst = flow.out_dst.map(|_| plan.plain_dst);
            // Only a relaying leg toward a plain peer carries plain RTCP; a pipeline leg's actor relays
            // its own, and the peer of a second DTLS association multiplexes (RFC 5764 §4.1).
            if matches!(flow.direction, Direction::Decrypt { .. }) && !flow.bridges_dtls() {
                let previous = flow.rtcp_out.map(|(endpoint, _)| endpoint);
                flow.rtcp_out = plan.plain_rtcp.map(|rtcp| (rtcp.endpoint, rtcp.dst));
                relayed_rtcp = Some((previous, (flow.secure.clone(), flow.plain_leg.clone())));
            }
        }
        if let Some((previous, legs)) = relayed_rtcp {
            self.follow_plain_rtcp(plan, previous, legs);
        }
        // Where the DTLS peer is now. On an ICE leg the agent owns this and re-selects for itself, so
        // a signalled address must never clobber a selected pair (RFC 8445 §12).
        if !plan.gate_on_ice {
            if let Some(destination) = self.destinations.get(&plan.secure_endpoint) {
                destination.send_if_modified(|current| {
                    if *current == Some(plan.secure_dst) {
                        return false;
                    }
                    *current = Some(plan.secure_dst);
                    true
                });
            }
        }
        // A renegotiation can add ICE to a leg that had none, or restart it, and the kept association
        // runs no handshake that would re-point it: follow the validated source the new ICE session
        // publishes (RFC 8445 §12.1.1), or stop following once the leg has no ICE.
        let destination = self
            .destinations
            .get(&plan.secure_endpoint)
            .map(|entry| entry.value().clone());
        self.follow(
            plan.secure_endpoint,
            plan.ice_validated.clone(),
            destination,
        );
        self.relatch(plan);
        // A pipeline leg's actor is rebuilt by the renegotiation that got us here, and it starts
        // pending — hand it the key this association already produced.
        if let Some(flow) = self.flows.get(&plan.secure_endpoint) {
            if let Direction::Pipeline { target, keyed, .. } = &flow.direction {
                if let Some(leg) = self.pipeline_keys.get(&plan.secure_endpoint) {
                    let delivered = target.reattach(leg.clone());
                    keyed.store(delivered, std::sync::atomic::Ordering::SeqCst);
                }
            }
        }
        tracing::debug!(
            target: "siphon_rtp::media",
            "DTLS association kept across a renegotiation; no new handshake"
        );
        true
    }

    /// Retire the association on `plan`'s secure endpoint when `plan` no longer describes it (a
    /// changed fingerprint, role or `a=tls-id`, RFC 8842 §3.1), and leave a kept one alone. A media
    /// install calls it **before** it registers the actor that replaces the call's old one: a
    /// handshake of the retired association that completes afterwards delivers nothing, so it can
    /// never key the new actor with keys the peer has already left behind.
    pub fn retire_unless_kept(&self, plan: &DtlsCallPlan) {
        let replaced = self
            .associations
            .get(&plan.secure_endpoint)
            .is_some_and(|association| !association.matches(plan));
        if replaced {
            self.retire(plan.secure_endpoint);
        }
    }

    /// Every endpoint whose flow belongs to the association on `secure_endpoint`: the secure flow and
    /// the plain flows relaying toward it (the plain RTP endpoint and its separate RTCP port, when
    /// the plain peer keeps one). A failed install that kept the association leaves all of them, not
    /// only the secure one: [`Self::renegotiate`] re-points an existing plain flow but never rebuilds
    /// a missing one, so a plain flow removed under a kept association would stay gone.
    #[must_use]
    pub fn association_endpoints(&self, secure_endpoint: EndpointId) -> Vec<EndpointId> {
        let mut endpoints = vec![secure_endpoint];
        endpoints.extend(
            self.flows
                .iter()
                .filter(|entry| flow_serves(entry.value(), secure_endpoint))
                .map(|entry| *entry.key()),
        );
        endpoints
    }

    /// The `a=tls-id` values of the association running on `secure_endpoint`, if one does.
    #[must_use]
    pub fn association_tls_ids(&self, secure_endpoint: EndpointId) -> Option<SessionTlsIds> {
        self.associations
            .get(&secure_endpoint)
            .map(|association| association.tls_ids.clone())
    }

    /// The identity of the association running on `secure_endpoint`, if one does: the peer
    /// certificate it authenticated, the role the engine took and the negotiated `a=tls-id` values
    /// (RFC 8842 §3.1). A renegotiation that restates any of them asks for a new association.
    #[must_use]
    pub fn association_identity(
        &self,
        secure_endpoint: EndpointId,
    ) -> Option<(Fingerprint, DtlsRole, SessionTlsIds)> {
        self.associations.get(&secure_endpoint).map(|association| {
            (
                Fingerprint::new(
                    association.peer_fingerprint.hash_function.clone(),
                    association.peer_fingerprint.bytes.clone(),
                ),
                association.role,
                association.tls_ids.clone(),
            )
        })
    }

    /// Register a call's DTLS-SRTP bridge: install the two endpoint flows and spawn the handshake +
    /// outbound-record drain tasks. The caller installs `FlowAction::Redirect` on both endpoints and
    /// tears them down on delete via [`Self::deregister`].
    pub fn register(&self, plan: DtlsCallPlan) {
        // A re-registration replaces whatever association this endpoint had; retire it first.
        self.retire(plan.secure_endpoint);
        self.associations
            .insert(plan.secure_endpoint, Association::of(&plan));
        let secure: SharedSecureLeg = Arc::new(Mutex::new(None));
        // Undecided until ICE selects a pair on a gated leg; fixed from the start otherwise.
        let initial = (!plan.gate_on_ice).then_some(plan.secure_dst);
        // The reply latch of this registration, decided from the one it replaces (`latch.rs`).
        let secure_latch = self.latch_of_new_association(&plan);
        let destination: SecureDestination = Arc::new(tokio::sync::watch::Sender::new(initial));
        if let Some(latch) = &secure_latch {
            latch.bind(destination.clone());
        }
        // Bounded so a stalled association cannot grow an unbounded queue. `handle` drops the newest
        // on a full mailbox, which for a handshake just triggers a DTLS retransmission.
        let (dtls_in, inbound) = flume::bounded(INBOUND_CAPACITY);

        let session = spawn_session(DriverPlan {
            datapath: self.datapath.clone(),
            secure_endpoint: plan.secure_endpoint,
            destination: destination.clone(),
            inbound,
            certificate: plan.certificate,
            role: plan.role,
            peer_fingerprint: plan.peer_fingerprint,
            outcome: SessionOutcome::Relay {
                secure: secure.clone(),
                signal: self.key_signal.clone(),
            },
            floor_channel: self
                .floor_channels
                .get(&plan.secure_endpoint)
                .map(|channel| channel.clone()),
            keying: None,
        });

        // A new association can come with a different plain RTCP layout: drop the flow on a port the
        // plain peer no longer uses. Read first, so no map guard is held across the removal.
        let previous_rtcp = self
            .flows
            .get(&plan.secure_endpoint)
            .and_then(|flow| flow.rtcp_out.map(|(endpoint, _)| endpoint));
        if let Some(previous) = previous_rtcp
            .filter(|previous| Some(*previous) != plan.plain_rtcp.map(|rtcp| rtcp.endpoint))
        {
            self.flows.remove(&previous);
        }
        // A new association on a live call replaces its flows; a tee, a recording or a lawful
        // interception was attached to the call, not to one association, so its taps move to the
        // rebuilt flows. A flow that was handing its media to the pipeline carried none.
        let carried_taps = |endpoint: EndpointId| {
            self.flows
                .get(&endpoint)
                .map(|previous| (previous.x3.clone(), previous.plain_taps.clone()))
                .unwrap_or_default()
        };
        // The plain peer's SDES leg belongs to the call, not to one association (RFC 4568 keys it from
        // the SDP): a new association keeps it, so no datagram of the rebuilt flows is ever relayed
        // without the transform that keys the plain peer.
        let carried_leg = self
            .flows
            .get(&plan.secure_endpoint)
            .and_then(|previous| previous.plain_leg.as_ref().and_then(PeerLeg::sdes))
            .map(PeerLeg::Sdes);
        // The stream toward that SDES peer is the call's too: the new association's flow numbers what
        // the DTLS peer sends after the last packet the SDES leg sent, or the index it reuses is
        // refused (RFC 3711 §3.3.1).
        let carried_track = carried_leg.as_ref().and_then(|_| {
            self.flows
                .get(&plan.secure_endpoint)
                .map(|previous| previous.track.clone())
        });
        // The payload types the receivers expect belong to the call too (RFC 3264 §8.3.2).
        let carried_map = |endpoint: EndpointId| {
            self.flows
                .get(&endpoint)
                .map(|previous| previous.payload_type_map.clone())
                .unwrap_or_default()
        };
        let carried_plain_map = carried_map(plan.plain_endpoint);
        let carried_secure_map = carried_map(plan.secure_endpoint);
        let (plain_side_x3, plain_side_taps) = carried_taps(plan.plain_endpoint);
        let (secure_side_x3, secure_side_taps) = carried_taps(plan.secure_endpoint);
        self.flows.insert(
            plan.plain_endpoint,
            Flow {
                direction: Direction::Encrypt,
                accepted_source: plan.plain_source,
                out_endpoint: plan.secure_endpoint,
                // Toward the DTLS peer — follows ICE, so it is read from `secure_dst`.
                out_dst: None,
                secure_dst: Some(destination.clone()),
                secure: secure.clone(),
                plain_leg: carried_leg.clone(),
                x3: plain_side_x3,
                plain_taps: plain_side_taps,
                rtcp_only: false,
                rtcp_of: None,
                refusals: Arc::new(RefusalLog::default()),
                video: None,
                rtp_closed: false,
                rtcp_out: None,
                track: self.track_replacing(plan.plain_endpoint, EgressTrack::guarded()),
                payload_type_map: carried_plain_map,
                latch: None,
            },
        );
        // The plain peer's separate RTCP port, when it has one: RTCP only, as SRTCP on the same leg.
        if let Some(rtcp) = plan.plain_rtcp {
            self.flows.insert(
                rtcp.endpoint,
                Self::plain_rtcp_flow(
                    rtcp,
                    (plan.plain_endpoint, plan.secure_endpoint),
                    destination.clone(),
                    (secure.clone(), carried_leg.clone()),
                ),
            );
        }
        self.flows.insert(
            plan.secure_endpoint,
            Flow {
                direction: Direction::Decrypt { dtls_in },
                accepted_source: plan.secure_source,
                out_endpoint: plan.plain_endpoint,
                // Toward the plain peer — the signalled address, unaffected by the secure leg's ICE.
                out_dst: Some(plan.plain_dst),
                secure_dst: None,
                secure,
                plain_leg: carried_leg,
                x3: secure_side_x3,
                plain_taps: secure_side_taps,
                rtcp_only: false,
                rtcp_of: None,
                refusals: Arc::new(RefusalLog::default()),
                video: None,
                rtp_closed: false,
                // Decrypted RTCP goes to the plain peer's own RTCP port when it has one.
                rtcp_out: plan.plain_rtcp.map(|rtcp| (rtcp.endpoint, rtcp.dst)),
                track: carried_track.unwrap_or_else(|| {
                    self.track_replacing(plan.secure_endpoint, EgressTrack::default())
                }),
                payload_type_map: carried_secure_map,
                latch: secure_latch,
            },
        );
        self.sessions.insert(plan.secure_endpoint, session);
        self.follow(
            plan.secure_endpoint,
            plan.ice_validated,
            Some(destination.clone()),
        );
        self.destinations.insert(plan.secure_endpoint, destination);
    }

    /// Carry a video stream beside the audio on `plan.secure_endpoint`'s association (RFC 8843: one
    /// transport, so one handshake; RFC 5764 §4.2: one SRTP context per SSRC under its keys).
    ///
    /// The leg's own flow tells the video from the audio after it has decrypted a datagram, by payload
    /// type for RTP and by the streams spoken of for RTCP, and relays the video out of
    /// `plan.plain_endpoint`; the video endpoint's flow encrypts what the other party sends on the
    /// leg's own secure endpoint, toward the address the audio already goes to. Calling it again
    /// replaces the route and keeps what the stream had learned.
    ///
    /// Returns `false` when there is no association to carry it: none registered on that endpoint, one
    /// whose media belongs to a pipeline actor, which owns the crypto itself, or one bridged to a
    /// second DTLS association, whose other side is no plain video endpoint.
    pub fn attach_video(&self, plan: &DtlsVideoPlan) -> bool {
        let Some(destination) = self
            .destinations
            .get(&plan.secure_endpoint)
            .map(|entry| entry.value().clone())
        else {
            return false;
        };
        let Some(mut secure_flow) = self.flows.get_mut(&plan.secure_endpoint) else {
            return false;
        };
        if !matches!(secure_flow.direction, Direction::Decrypt { .. }) || secure_flow.bridges_dtls()
        {
            return false;
        }
        let ssrcs = secure_flow
            .video
            .as_ref()
            .map_or_else(Arc::default, |route| route.ssrcs.clone());
        let mut payload_types = 0u128;
        for payload_type in plan.payload_types.iter().filter(|number| **number < 128) {
            payload_types |= 1 << payload_type;
        }
        let route = Arc::new(VideoRoute {
            payload_types,
            out_endpoint: plan.plain_endpoint,
            out_dst: plan.plain_dst,
            plain_endpoint: plan.plain_endpoint,
            rtp_open: plan.to_plain,
            ssrcs,
        });
        secure_flow.video = Some(route.clone());
        let secure = secure_flow.secure.clone();
        // Release the guard before touching another entry of the map.
        drop(secure_flow);
        // The video's receiver reads it under the same SSRC through a re-attach (a new
        // association, a re-offer): the totals of the flow this one replaces go on with it.
        let track = self.track_replacing(plan.plain_endpoint, EgressTrack::guarded());
        let previous = self.flows.insert(
            plan.plain_endpoint,
            Flow {
                direction: Direction::Encrypt,
                accepted_source: plan.plain_source,
                out_endpoint: plan.secure_endpoint,
                out_dst: None,
                secure_dst: Some(destination),
                secure,
                plain_leg: None,
                // X3 content is audio for now (docs/security-and-nat.md), and a tee or recording
                // decodes audio: neither is offered the video.
                x3: X3Taps::default(),
                plain_taps: PlainTaps::default(),
                rtcp_only: false,
                rtcp_of: None,
                rtcp_out: None,
                refusals: Arc::new(RefusalLog::default()),
                video: Some(route),
                rtp_closed: !plan.to_secure,
                track,
                payload_type_map: RetagTable::default(),
                latch: None,
            },
        );
        drop(previous);
        true
    }

    /// Stop carrying video on `secure_endpoint`'s association: the route goes, and with it the flow
    /// of the video endpoint. Idempotent.
    pub fn detach_video(&self, secure_endpoint: EndpointId) {
        let route = self
            .flows
            .get_mut(&secure_endpoint)
            .and_then(|mut flow| flow.video.take());
        if let Some(route) = route {
            self.flows.remove(&route.plain_endpoint);
        }
    }

    /// Open or close the RTP directions of a registered leg's two flows, for a stream whose negotiated
    /// direction allows one way only (RFC 3264 §6.1): `to_secure` is the plain peer's media toward the
    /// DTLS peer, `to_plain` the DTLS peer's toward the plain peer. RTCP is not affected.
    pub fn set_rtp_directions(
        &self,
        secure_endpoint: EndpointId,
        plain_endpoint: EndpointId,
        (to_secure, to_plain): (bool, bool),
    ) {
        if let Some(mut flow) = self.flows.get_mut(&secure_endpoint) {
            flow.rtp_closed = !to_plain;
        }
        if let Some(mut flow) = self.flows.get_mut(&plain_endpoint) {
            flow.rtp_closed = !to_secure;
        }
    }

    /// Where the bridge sends toward `secure_endpoint`'s DTLS peer right now, for a test that reports
    /// it when media does not follow a validated source.
    #[cfg(test)]
    pub(crate) fn secure_destination(
        &self,
        secure_endpoint: EndpointId,
    ) -> Option<Option<SocketAddr>> {
        self.destinations
            .get(&secure_endpoint)
            .map(|destination| *destination.borrow())
    }

    /// Tell a gated DTLS leg which address ICE selected: releases its handshake and re-points every
    /// path toward the peer at the chosen pair (RFC 8445 §8.1.1 / §12).
    ///
    /// Idempotent, and a no-op for an endpoint with no DTLS leg — the engine calls it for every
    /// selection without needing to know which legs are secure.
    pub fn set_ice_selected(&self, secure_endpoint: EndpointId, selected: SocketAddr) {
        if let Some(destination) = self.destinations.get(&secure_endpoint) {
            // `send_if_modified` so an unchanged selection does not wake the watchers.
            destination.send_if_modified(|current| {
                if *current == Some(selected) {
                    return false;
                }
                *current = Some(selected);
                true
            });
        }
    }

    /// Drop the flows for `endpoints` and abort their handshake/drain tasks — the bridge half of call
    /// teardown.
    pub fn deregister(&self, endpoints: impl IntoIterator<Item = EndpointId>) {
        for endpoint in endpoints {
            self.flows.remove(&endpoint);
            self.destinations.remove(&endpoint);
            self.floor_channels.remove(&endpoint);
            self.drops.remove(&endpoint);
            self.retire(endpoint);
        }
        announce(&self.key_signal);
    }

    /// Count a datagram the bridge dropped on `endpoint` under `reason`, on top of the datapath's
    /// total it is also counted in.
    fn count_drop(&self, endpoint: EndpointId, reason: crate::ingress::DropReason) {
        self.datapath.note_dropped(endpoint);
        // A read, never an insert: a datagram handled after its endpoint was deregistered finds no
        // entry and cannot recreate one that nothing would remove.
        if let Some(drops) = self.drops.get(&endpoint) {
            drops.count(reason);
        }
    }

    /// Why `endpoint`'s datagrams were dropped by this bridge, by reason, for the drops it counts
    /// that way (today the media a pipeline leg receives before its handshake keys it). Read by the
    /// end-of-call CDR before the endpoint is deregistered.
    #[must_use]
    pub fn drop_reasons(&self, endpoint: EndpointId) -> Vec<(&'static str, u64)> {
        self.drops
            .get(&endpoint)
            .map(|drops| drops.snapshot())
            .unwrap_or_default()
    }

    /// Endpoints holding a drop breakdown; drains to zero with the legs, like
    /// [`Self::session_count`].
    #[must_use]
    pub fn drop_breakdown_count(&self) -> usize {
        self.drops.len()
    }

    /// DTLS driver tasks currently owned (one per live association): the leak soak reads it, and it
    /// must drain to zero with the legs.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// How the handshake of the data-only leg on `endpoint` ended, `None` for an endpoint that is not
    /// one. A leg that ended [`AssociationKeying::Unkeyed`] cannot have audio added to it
    /// (RFC 5764 §4.2); drains with the legs, like [`Self::session_count`].
    #[must_use]
    pub fn association_keying(&self, endpoint: EndpointId) -> Option<AssociationKeying> {
        self.keying.get(&endpoint).map(|state| state.get())
    }

    /// Legs holding a data channel plan; drains to zero with the legs, like [`Self::session_count`].
    #[must_use]
    pub fn floor_channel_count(&self) -> usize {
        self.floor_channels.len()
    }

    /// Whether this bridge owns `endpoint` — the dispatcher's routing predicate.
    #[must_use]
    pub fn owns(&self, endpoint: EndpointId) -> bool {
        self.flows.contains_key(&endpoint)
    }

    /// Whether `endpoint` is a DTLS leg that gets its key from a handshake: not the plain, encrypting
    /// side of a bridge, which never has one (RFC 5764 §4.2).
    #[must_use]
    pub fn awaits_handshake(&self, endpoint: EndpointId) -> bool {
        self.flows
            .get(&endpoint)
            .is_some_and(|flow| !matches!(flow.direction, Direction::Encrypt))
    }

    /// Whether `endpoint` is a pipeline flow whose handshake has keyed its owner.
    #[must_use]
    pub fn is_keyed(&self, endpoint: EndpointId) -> bool {
        self.flows.get(&endpoint).is_some_and(|flow| {
            matches!(&flow.direction, Direction::Pipeline { keyed, .. }
                if keyed.load(std::sync::atomic::Ordering::Acquire))
        })
    }

    /// Key the plain peer of `secure_endpoint`'s association with its own SDES-SRTP leg (RFC 4568): a
    /// DTLS-SRTP peer (RFC 5764) bridged to an SDES-SRTP one, which is
    /// `PipelineKind::DtlsOffererTranscrypt`. From now on what the DTLS peer sends is unprotected
    /// under the DTLS keys and protected under `leg` before it reaches the plain peer, and what the
    /// plain peer sends is unprotected under `leg` before it is protected for the DTLS peer (RFC 3711
    /// on both), so neither party's keying is ever shown to the other. The leg is shared by the
    /// secure flow, the plain RTP flow and the plain peer's separate RTCP flow.
    ///
    /// Call it after [`Self::register`] and before the endpoints are redirected: a datagram handled
    /// in between would be relayed without the transform. Returns `false`, changing nothing, when
    /// `secure_endpoint` has no relaying association toward a plain peer (none registered, one whose
    /// media belongs to a pipeline actor, which holds its own legs, or one bridged to a second DTLS
    /// association).
    pub fn set_plain_leg(&self, secure_endpoint: EndpointId, leg: SharedPlainLeg) -> bool {
        let relays = self.flows.get(&secure_endpoint).is_some_and(|flow| {
            matches!(flow.direction, Direction::Decrypt { .. }) && !flow.bridges_dtls()
        });
        if !relays {
            return false;
        }
        for mut flow in self.flows.iter_mut() {
            let faces_plain_peer = flow.out_endpoint == secure_endpoint
                && matches!(flow.direction, Direction::Encrypt)
                && flow.video.is_none();
            if faces_plain_peer || *flow.key() == secure_endpoint {
                flow.plain_leg = Some(PeerLeg::Sdes(leg.clone()));
            }
        }
        true
    }

    /// The plain peer's SDES leg on `secure_endpoint`'s association, when it has one, so a
    /// renegotiation can re-key it in place and keep what it sent (RFC 3711 §3.3.1).
    #[must_use]
    pub fn plain_leg(&self, secure_endpoint: EndpointId) -> Option<SharedPlainLeg> {
        self.flows
            .get(&secure_endpoint)
            .and_then(|flow| flow.plain_leg.as_ref().and_then(PeerLeg::sdes))
    }

    /// Take back the leg retained for a media-pipeline owner of `endpoint` (see
    /// `PipelineTarget::key`), so a caller about to hand the leg to another owner holds the only
    /// reference to it once that pipeline has stopped.
    pub fn take_retained(&self, endpoint: EndpointId) -> Option<Arc<Mutex<SecureLeg>>> {
        self.pipeline_keys.remove(&endpoint).map(|(_, leg)| leg)
    }

    /// Hand a **keyed** pipeline flow to another owner: its media goes to `target` from now on, and
    /// `leg` — the association's key, moved out of the previous owner — keys it. The association
    /// itself is untouched, so the peer sees nothing (no new handshake, RFC 8842 §5.5); only the
    /// single owner of the crypto changes. Used when a WebSocket takeover leg is handed to the
    /// engine's own pipeline and back.
    ///
    /// Refused while the handshake is still running: its session keys the owner it was registered
    /// with, so moving the flow then would key an owner that no longer receives the media and leave
    /// the new one pending forever. A [`PipelineTarget::Call`] owner is retained for renegotiation as
    /// `PipelineTarget::key` does; any other drops that copy, so the new owner's is the only one.
    pub fn retarget(
        &self,
        endpoint: EndpointId,
        target: PipelineTarget,
        leg: Option<Arc<Mutex<SecureLeg>>>,
    ) -> Result<(), &'static str> {
        {
            let Some(mut flow) = self.flows.get_mut(&endpoint) else {
                return Err("no DTLS flow on the endpoint");
            };
            let Direction::Pipeline {
                target: current,
                keyed,
                ..
            } = &mut flow.direction
            else {
                return Err("the DTLS flow does not feed a media owner");
            };
            if !keyed.load(std::sync::atomic::Ordering::Acquire) {
                return Err("the DTLS handshake has not completed");
            }
            *current = target.clone();
        }
        match (&target, leg) {
            (PipelineTarget::Call { .. }, Some(leg)) => {
                self.pipeline_keys.insert(endpoint, leg.clone());
                if target.reattach(leg) {
                    Ok(())
                } else {
                    Err("the media pipeline is gone")
                }
            }
            (PipelineTarget::Call { .. }, None) => Err("no key to hand the media pipeline"),
            _ => {
                self.pipeline_keys.remove(&endpoint);
                Ok(())
            }
        }
    }

    /// Name the owner of the media that arrives on `endpoint`'s association, without keying it: the
    /// owner a phone call's actor becomes while it rides a data-only association (and
    /// [`PipelineTarget::DataOnly`] again once it ends). The association, its SCTP channels and the
    /// key it retained are untouched, so the peer sees nothing (RFC 8842 §5.5). The new owner is
    /// keyed by the renegotiation that follows ([`Self::renegotiate`] hands it the retained key),
    /// and media that arrives before then is dropped by its own pending gate.
    ///
    /// `false` when `endpoint` is not a pipeline flow of this bridge.
    pub fn set_media_owner(&self, endpoint: EndpointId, target: PipelineTarget) -> bool {
        let Some(mut flow) = self.flows.get_mut(&endpoint) else {
            return false;
        };
        let Direction::Pipeline {
            target: current, ..
        } = &mut flow.direction
        else {
            return false;
        };
        *current = target;
        true
    }

    /// Whether the key `endpoint`'s association produced is held, ready for a media owner to be
    /// keyed with ([`Self::renegotiate`]).
    #[must_use]
    pub fn holds_key(&self, endpoint: EndpointId) -> bool {
        self.pipeline_keys.contains_key(&endpoint)
    }

    /// The signalled-source gate installed on `endpoint`'s flow.
    #[must_use]
    pub fn accepted_source(&self, endpoint: EndpointId) -> Option<SourceFilter> {
        self.flows.get(&endpoint).map(|flow| flow.accepted_source)
    }

    /// Whether `endpoint` is the DTLS-facing side of a flow whose handshake has keyed it, whichever
    /// owner holds the key — the check [`Self::hand_to_conference`] would make, without moving
    /// anything.
    #[must_use]
    pub fn has_key(&self, endpoint: EndpointId) -> bool {
        self.flows
            .get(&endpoint)
            .is_some_and(|flow| match &flow.direction {
                Direction::Pipeline { keyed, .. } => {
                    keyed.load(std::sync::atomic::Ordering::Acquire)
                }
                Direction::Decrypt { .. } => flow
                    .secure
                    .lock()
                    .map(|guard| guard.is_some())
                    .unwrap_or(false),
                Direction::Encrypt => false,
            })
    }

    /// Wait up to `bound` for `endpoint`'s handshake to key it (RFC 5764 §4.2: the SRTP keys exist
    /// only once the DTLS handshake completes). Awaits the bridge's key signal, which fires when a
    /// key lands or a leg is deregistered; holds no lock across the await. [`KeyWait::Gone`] when the
    /// leg is not on this bridge.
    pub async fn wait_for_key(&self, endpoint: EndpointId, bound: std::time::Duration) -> KeyWait {
        let mut events = self.key_signal.subscribe();
        let wait = async {
            loop {
                // Checked after subscribing, so a key landing in between is not missed.
                if self.has_key(endpoint) {
                    return KeyWait::Keyed;
                }
                if !self.owns(endpoint) {
                    return KeyWait::Gone;
                }
                if events.changed().await.is_err() {
                    return KeyWait::Gone;
                }
            }
        };
        tokio::time::timeout(bound, wait)
            .await
            .unwrap_or(KeyWait::TimedOut)
    }

    /// Hand a **keyed** DTLS leg's media to a conference seat (`conference_seat`), keeping its
    /// association: the peer sees no new handshake (RFC 8842 §5.5) and the session keeps answering
    /// its retransmitted flights (RFC 6347 §4.2.4).
    ///
    /// A relaying flow (the crypto bridge, `PipelineKind::Dtls` / `DtlsOfferer`) holds the key itself:
    /// it is moved out and returned, and the flow becomes a pipeline flow feeding `target` still
    /// encrypted, which the seat decrypts with the returned leg. A pipeline flow already feeding an
    /// owner is re-pointed at `target` and returns `None`; its key is wherever that owner left it
    /// (the retained copy [`Self::take_retained`] returns, or the call's own record).
    ///
    /// Refused, with nothing changed, while the handshake has not keyed the leg, for the plain side
    /// of a bridge (an encrypting flow) — that leg is not the DTLS one — and for a leg bridged to a
    /// second DTLS association, whose other party would be left relaying toward a key that left.
    pub fn hand_to_conference(
        &self,
        endpoint: EndpointId,
        target: PipelineTarget,
    ) -> Result<Option<SecureLeg>, &'static str> {
        let Some(mut flow) = self.flows.get_mut(&endpoint) else {
            return Err("no DTLS flow on the endpoint");
        };
        if let Some(reason) = Self::hand_over_flow_refusal(&flow) {
            return Err(reason);
        }
        match &mut flow.direction {
            Direction::Pipeline {
                target: current, ..
            } => {
                *current = target;
                drop(flow);
                self.pipeline_keys.remove(&endpoint);
                Ok(None)
            }
            Direction::Decrypt { dtls_in } => {
                let dtls_in = dtls_in.clone();
                let leg = match flow.secure.lock() {
                    Ok(mut guard) => guard.take(),
                    Err(_) => return Err("the DTLS leg's key is poisoned"),
                };
                let Some(leg) = leg else {
                    return Err("the DTLS handshake has not completed");
                };
                flow.direction = Direction::Pipeline {
                    dtls_in,
                    target,
                    keyed: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                };
                flow.out_dst = None;
                flow.rtcp_out = None;
                flow.rtcp_only = false;
                flow.x3 = X3Taps::default();
                flow.plain_taps = PlainTaps::default();
                // The SDES peer of a transcrypted call leaves with the seat (the room is the DTLS
                // party's only counterpart), so the leg that re-keyed toward it goes too.
                flow.plain_leg = None;
                Ok(Some(leg))
            }
            Direction::Encrypt => Err("the endpoint faces the plain party, not the DTLS one"),
        }
    }

    /// Why [`Self::hand_to_conference`] would refuse `endpoint` now, without moving anything: the
    /// check a `join_leg` makes before it surrenders the lender, since the host's hand-over runs
    /// after. `None` when the hand-over would go through.
    #[must_use]
    pub fn hand_over_refusal(&self, endpoint: EndpointId) -> Option<&'static str> {
        match self.flows.get(&endpoint) {
            Some(flow) => Self::hand_over_flow_refusal(&flow),
            None => Some("no DTLS flow on the endpoint"),
        }
    }

    /// The reasons a flow's key cannot be handed to a new owner, shared by the hand-over and by the
    /// check that precedes it.
    fn hand_over_flow_refusal(flow: &Flow) -> Option<&'static str> {
        if flow.bridges_dtls() {
            return Some("the DTLS leg is bridged to a second DTLS association");
        }
        match &flow.direction {
            Direction::Pipeline { keyed, .. } => (!keyed
                .load(std::sync::atomic::Ordering::Acquire))
            .then_some("the DTLS handshake has not completed"),
            Direction::Decrypt { .. } => match flow.secure.lock() {
                Ok(guard) => guard
                    .is_none()
                    .then_some("the DTLS handshake has not completed"),
                Err(_) => Some("the DTLS leg's key is poisoned"),
            },
            Direction::Encrypt => Some("the endpoint faces the plain party, not the DTLS one"),
        }
    }

    /// Install the lawful-interception content taps (one per delivery on the call) on one bridged
    /// endpoint's ingress, replacing any set already there. Returns whether this bridge owns the endpoint.
    ///
    /// A **pipeline** flow (one whose media belongs to the per-call media actor rather than to a
    /// peer socket) is left untapped on purpose: its media reaches that actor still encrypted and is
    /// tapped there, on plaintext. Installing one here would deliver each packet twice, and the copy
    /// from here would be ciphertext.
    pub fn set_x3_tap(&self, endpoint: EndpointId, taps: impl Into<X3Taps>) -> bool {
        let taps = taps.into();
        let Some(mut flow) = self.flows.get_mut(&endpoint) else {
            return false;
        };
        if matches!(flow.direction, Direction::Pipeline { .. }) {
            return false;
        }
        flow.x3 = taps;
        true
    }

    /// Feed the pcap capture from one relaying flow (see `SrtpBridge::set_capture`).
    #[must_use]
    pub fn set_capture(&self, endpoint: EndpointId, sender: Option<BridgeCaptureSender>) -> bool {
        let Some(mut flow) = self.flows.get_mut(&endpoint) else {
            return false;
        };
        flow.plain_taps.set_capture(sender);
        true
    }

    /// Add a plaintext tap labelled `tag` on one relaying flow (see `SrtpBridge::add_plain_tap`).
    /// A pipeline flow hands its media to an actor that decodes it anyway, so it takes none.
    /// Returns whether the flow took it.
    pub fn add_plain_tap(&self, endpoint: EndpointId, tag: &str, tap: PlainTapSender) -> bool {
        let Some(mut flow) = self.flows.get_mut(&endpoint) else {
            return false;
        };
        if matches!(flow.direction, Direction::Pipeline { .. }) {
            return false;
        }
        flow.plain_taps.add(tag, tap);
        true
    }

    /// Remove the plaintext tap labelled `tag` from one flow. Idempotent.
    pub fn remove_plain_tap(&self, endpoint: EndpointId, tag: &str) {
        if let Some(mut flow) = self.flows.get_mut(&endpoint) {
            flow.plain_taps.remove(tag);
        }
    }

    /// The tags of the plaintext taps one flow carries.
    #[cfg(test)]
    pub(crate) fn plain_tap_tags(&self, endpoint: EndpointId) -> Vec<String> {
        self.flows
            .get(&endpoint)
            .map(|flow| flow.plain_taps.tags())
            .unwrap_or_default()
    }

    /// Remove the lawful-interception tap from one bridged endpoint. Idempotent.
    pub fn clear_x3_tap(&self, endpoint: EndpointId) {
        if let Some(mut flow) = self.flows.get_mut(&endpoint) {
            flow.x3 = X3Taps::default();
        }
    }

    /// Set the payload types the receiver of one flow expects, as `(number the sender uses, number the
    /// receiver expects)`; empty clears it (RFC 3264 §8.3.2). A pipeline flow hands its media to the
    /// actor, which stamps its own numbers, so it takes none. Returns whether the flow took it.
    pub fn set_payload_type_map(&self, endpoint: EndpointId, entries: &[(u8, u8)]) -> bool {
        let Some(mut flow) = self.flows.get_mut(&endpoint) else {
            return false;
        };
        if matches!(flow.direction, Direction::Pipeline { .. }) {
            return false;
        }
        flow.payload_type_map = RetagTable::new(entries);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reply_latch::SymmetricLatch;

    /// A gated leg must publish nothing until ICE speaks, then exactly the selected address.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ice_gated_leg_holds_its_handshake_until_a_pair_is_selected() {
        // RFC 8445 §12 / RFC 8445 §8.1.1: the handshake keys the path ICE chose. Starting it against
        // the signalled address on a NATed peer would burn the DTLS retransmissions against an
        // address that cannot answer, failing a call ICE would have completed.
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let signalled: SocketAddr = "192.0.2.7:30000".parse().expect("addr");
        let selected: SocketAddr = "203.0.113.9:41000".parse().expect("addr");

        let bridge = DtlsBridge::new(datapath.clone());
        bridge.register(DtlsCallPlan {
            tls_ids: crate::dtls_bridge::SessionTlsIds::default(),
            plain_endpoint: plain.id,
            plain_source: SourceFilter::Any,
            plain_dst: "192.0.2.1:20000".parse().expect("addr"),
            secure_endpoint: secure.id,
            secure_source: SourceFilter::Any,
            secure_dst: signalled,
            secure_local: secure.local_addr,
            certificate: DtlsCertificate::generate().expect("cert"),
            role: DtlsRole::Server,
            peer_fingerprint: DtlsCertificate::generate().expect("cert").fingerprint(),
            gate_on_ice: true,
            latch_off: false,
            ice_validated: None,
            plain_rtcp: None,
        });

        // Nothing decided yet: the leg has no destination, so the handshake has not begun and the
        // encrypt direction has nowhere approved to send.
        let published = bridge
            .destinations
            .get(&secure.id)
            .map(|entry| *entry.borrow())
            .expect("the leg is registered");
        assert_eq!(published, None, "gated: no destination before ICE selects");

        // ICE selects a pair — note it is *not* the signalled address, which is the whole point.
        bridge.set_ice_selected(secure.id, selected);
        let published = bridge
            .destinations
            .get(&secure.id)
            .map(|entry| *entry.borrow())
            .expect("still registered");
        assert_eq!(
            published,
            Some(selected),
            "the leg keys and sends on the pair ICE chose, not the signalled address"
        );

        // Idempotent, and unrelated endpoints are untouched.
        bridge.set_ice_selected(secure.id, selected);
        bridge.set_ice_selected(plain.id, selected);
        assert_eq!(
            bridge
                .destinations
                .get(&secure.id)
                .map(|entry| *entry.borrow()),
            Some(Some(selected))
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ice_lite_leg_follows_the_source_the_datapath_publishes() {
        // RFC 8445 §12.1.1: an ice-lite leg sends nothing before a valid pair, then sends to that pair's
        // remote candidate. The datapath publishes the nominated source (RFC 8445 §7.3.1.5) and the
        // bridge follows whatever it publishes, with no selection event from an agent.
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let signalled: SocketAddr = "192.0.2.7:30000".parse().expect("addr");
        let validated: SocketAddr = "203.0.113.9:41000".parse().expect("addr");
        let moved: SocketAddr = "203.0.113.9:41002".parse().expect("addr");
        let publisher = tokio::sync::watch::Sender::new(None);

        let bridge = DtlsBridge::new(datapath.clone());
        bridge.register(DtlsCallPlan {
            tls_ids: crate::dtls_bridge::SessionTlsIds::default(),
            plain_endpoint: plain.id,
            plain_source: SourceFilter::Any,
            plain_dst: "192.0.2.1:20000".parse().expect("addr"),
            secure_endpoint: secure.id,
            secure_source: SourceFilter::Any,
            secure_dst: signalled,
            secure_local: secure.local_addr,
            certificate: DtlsCertificate::generate().expect("cert"),
            role: DtlsRole::Server,
            peer_fingerprint: DtlsCertificate::generate().expect("cert").fingerprint(),
            gate_on_ice: true,
            latch_off: false,
            ice_validated: Some(publisher.subscribe()),
            plain_rtcp: None,
        });
        let mut destination = bridge
            .destinations
            .get(&secure.id)
            .map(|entry| entry.subscribe())
            .expect("the leg is registered");
        assert_eq!(
            *destination.borrow_and_update(),
            None,
            "held: no destination before a check validates one"
        );

        publisher.send_replace(Some(validated));
        tokio::time::timeout(std::time::Duration::from_secs(1), destination.changed())
            .await
            .expect("followed")
            .expect("leg alive");
        assert_eq!(
            *destination.borrow_and_update(),
            Some(validated),
            "the leg keys and sends where the check came from, not the signalled address"
        );

        publisher.send_replace(Some(moved));
        tokio::time::timeout(std::time::Duration::from_secs(1), destination.changed())
            .await
            .expect("followed")
            .expect("leg alive");
        assert_eq!(
            *destination.borrow_and_update(),
            Some(moved),
            "a later published source re-points it"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ice_lite_leg_keys_dtls_toward_the_nominated_pair_not_the_last_check() {
        // The multi-interface case end to end through the real responder: a peer checks from every
        // local address and nominates one (USE-CANDIDATE). The handshake must target the nominated
        // pair (RFC 8445 §7.3.1.5), stay shut before any nomination, and ignore later plain checks
        // from other addresses.
        use siphon_rtp_datapath::IceConfig;
        use std::net::Ipv4Addr;
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        datapath.set_ice(
            secure.id,
            Some(IceConfig {
                local_ufrag: "ENG".into(),
                local_pwd: "engpass".into(),
            }),
        );
        let validated = datapath.watch_ice_validated(secure.id).expect("ice leg");

        let bridge = DtlsBridge::new(datapath.clone());
        bridge.register(DtlsCallPlan {
            tls_ids: crate::dtls_bridge::SessionTlsIds::default(),
            plain_endpoint: plain.id,
            plain_source: SourceFilter::Any,
            plain_dst: "192.0.2.1:20000".parse().expect("addr"),
            secure_endpoint: secure.id,
            secure_source: SourceFilter::Any,
            secure_dst: "192.0.2.7:30000".parse().expect("addr"),
            secure_local: secure.local_addr,
            certificate: DtlsCertificate::generate().expect("cert"),
            role: DtlsRole::Server,
            peer_fingerprint: DtlsCertificate::generate().expect("cert").fingerprint(),
            gate_on_ice: true,
            latch_off: false,
            ice_validated: Some(validated),
            plain_rtcp: None,
        });
        let mut destination = bridge
            .destinations
            .get(&secure.id)
            .map(|entry| entry.subscribe())
            .expect("the leg is registered");

        let check = |nominate: bool, transaction: u8| {
            siphon_rtp_stun::client::binding_request_ice(
                &[transaction; 12],
                "ENG:remote",
                b"engpass",
                100,
                siphon_rtp_stun::client::IceRole::Controlling(1),
                nominate,
            )
        };
        let mut sockets = Vec::new();
        for octet in [2u8, 3, 4] {
            let socket = tokio::net::UdpSocket::bind((Ipv4Addr::new(127, 0, 0, octet), 0))
                .await
                .expect("bind");
            sockets.push(socket);
        }
        let nominated = sockets[1].local_addr().expect("addr");
        let mut scratch = [0u8; 1500];

        sockets[0]
            .send_to(&check(false, 1), secure.local_addr)
            .await
            .expect("check");
        sockets[0].recv_from(&mut scratch).await.expect("answered");
        assert_eq!(
            *destination.borrow_and_update(),
            None,
            "the DTLS gate stays shut until a pair is nominated"
        );

        sockets[1]
            .send_to(&check(true, 2), secure.local_addr)
            .await
            .expect("nominate");
        sockets[1].recv_from(&mut scratch).await.expect("answered");
        tokio::time::timeout(std::time::Duration::from_secs(1), destination.changed())
            .await
            .expect("followed")
            .expect("leg alive");
        assert_eq!(*destination.borrow_and_update(), Some(nominated));

        sockets[2]
            .send_to(&check(false, 3), secure.local_addr)
            .await
            .expect("check");
        sockets[2].recv_from(&mut scratch).await.expect("answered");
        assert_eq!(
            *destination.borrow(),
            Some(nominated),
            "a later plain check from another address does not re-point the handshake"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_non_gated_leg_has_its_destination_from_registration() {
        // The pre-ICE behaviour is preserved exactly: without a full agent there is no selection
        // coming, and gating would hang a leg that works fine against its signalled address.
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let signalled: SocketAddr = "192.0.2.7:30000".parse().expect("addr");

        let bridge = DtlsBridge::new(datapath.clone());
        bridge.register(DtlsCallPlan {
            tls_ids: crate::dtls_bridge::SessionTlsIds::default(),
            plain_endpoint: plain.id,
            plain_source: SourceFilter::Any,
            plain_dst: "192.0.2.1:20000".parse().expect("addr"),
            secure_endpoint: secure.id,
            secure_source: SourceFilter::Any,
            secure_dst: signalled,
            secure_local: secure.local_addr,
            certificate: DtlsCertificate::generate().expect("cert"),
            role: DtlsRole::Server,
            peer_fingerprint: DtlsCertificate::generate().expect("cert").fingerprint(),
            gate_on_ice: false,
            latch_off: false,
            ice_validated: None,
            plain_rtcp: None,
        });
        assert_eq!(
            bridge
                .destinations
                .get(&secure.id)
                .map(|entry| *entry.borrow()),
            Some(Some(signalled)),
            "ungated legs start immediately at the signalled address"
        );
    }

    #[test]
    fn dropping_the_bridge_ends_a_pending_handshake() {
        // A passive handshake with no peer never finishes on its own. When the bridge that owns it is
        // dropped, the handshake's transport channels go with it, so every read the DTLS connection's
        // reader makes fails at once, and that reader retries any read error that is not a fatal alert.
        // A task the bridge merely detached keeps that loop running, and once such loops occupy every
        // worker a runtime shutting down waits on workers that never park. Dropping the bridge has to
        // end the handshakes instead. One pending handshake per worker reproduces it.
        const WORKERS: usize = 2;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(WORKERS)
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let datapath = UdpLoopbackDatapath::new();
            let bridge = DtlsBridge::new(datapath.clone());
            for _ in 0..WORKERS {
                let plain = datapath.alloc_endpoint().await.expect("alloc plain");
                let secure = datapath.alloc_endpoint().await.expect("alloc secure");
                bridge.register(DtlsCallPlan {
                    tls_ids: crate::dtls_bridge::SessionTlsIds::default(),
                    plain_endpoint: plain.id,
                    plain_source: SourceFilter::Any,
                    plain_dst: "192.0.2.1:20000".parse().expect("addr"),
                    secure_endpoint: secure.id,
                    secure_source: SourceFilter::Any,
                    secure_dst: "192.0.2.7:30000".parse().expect("addr"),
                    secure_local: secure.local_addr,
                    certificate: DtlsCertificate::generate().expect("cert"),
                    role: DtlsRole::Server,
                    peer_fingerprint: DtlsCertificate::generate().expect("cert").fingerprint(),
                    gate_on_ice: false,
                    latch_off: false,
                    ice_validated: None,
                    plain_rtcp: None,
                });
            }
            // Let the handshakes start and wait for a ClientHello that never comes.
            tokio::time::sleep(Duration::from_millis(200)).await;
            drop(bridge);
        });
        // Off the runtime, so a runtime whose workers are all stuck cannot stall the test itself: give
        // a handshake that outlived its bridge time to start retrying its closed transport.
        std::thread::sleep(Duration::from_millis(300));
        let shutdown_started = std::time::Instant::now();
        runtime.shutdown_timeout(Duration::from_secs(3));
        let shutdown = shutdown_started.elapsed();
        assert!(
            shutdown < Duration::from_secs(2),
            "a pending handshake outlived its bridge and held a worker for {shutdown:?}"
        );
    }

    use std::net::Ipv4Addr;
    use std::time::Duration;

    use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
    use siphon_rtp_datapath::{Endpoint, FlowAction};
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
    const RECV_TIMEOUT: Duration = Duration::from_secs(2);

    fn rtp(seq: u16, ssrc: u32) -> Vec<u8> {
        let mut packet = vec![0x80, 0x00];
        packet.extend_from_slice(&seq.to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0, 0]);
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend_from_slice(b"webrtc-media----");
        packet
    }

    /// Drive B's side of a handshake over its socket until it keys, and return its [`SecureLeg`].
    ///
    /// Sans-I/O, so this is one loop rather than a transport plus two pump tasks. B is the DTLS
    /// **client** in these tests, so it needs no post-key retention: the engine owns the last flight
    /// in that direction (RFC 6347 §4.2.4).
    async fn peer_handshake(
        socket: Arc<UdpSocket>,
        engine_secure: SocketAddr,
        peer_cert: &siphon_rtp_dtls::DtlsCertificate,
        engine_fingerprint: &Fingerprint,
    ) -> SecureLeg {
        use std::time::Instant;

        let mut session = siphon_rtp_dtls::DtlsSession::new(
            peer_cert,
            DtlsRole::Client,
            engine_fingerprint.clone(),
            Duration::from_millis(200),
        )
        .expect("peer session");
        session.start(Instant::now()).expect("peer first flight");
        while let Some(record) = session.poll_transmit() {
            socket
                .send_to(&record, engine_secure)
                .await
                .expect("peer send");
        }

        let mut buffer = [0u8; 2048];
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        while Instant::now() < deadline && !session.is_keyed() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let wait = session.poll_timeout().map_or(remaining, |at| {
                at.saturating_duration_since(Instant::now()).min(remaining)
            });
            match timeout(wait, socket.recv_from(&mut buffer)).await {
                Ok(Ok((len, _))) => {
                    session
                        .handle_datagram(Instant::now(), &buffer[..len])
                        .expect("peer accepts the record");
                }
                _ => session.handle_timeout(Instant::now()).expect("peer timer"),
            }
            while let Some(record) = session.poll_transmit() {
                socket
                    .send_to(&record, engine_secure)
                    .await
                    .expect("peer send");
            }
        }
        session
            .keying()
            .map(|keying| keying.to_secure_leg())
            .expect("the peer's DTLS handshake completed")
    }

    /// A video RTP packet (PT 96).
    fn video_rtp(seq: u16, ssrc: u32) -> Vec<u8> {
        let mut packet = vec![0x80, 96];
        packet.extend_from_slice(&seq.to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0, 0]);
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend_from_slice(b"h264-nal-unit---");
        packet
    }

    /// An RTCP receiver report from `sender` with one report block about `about` (RFC 3550 §6.4.2).
    fn report_about(sender: u32, about: u32) -> Vec<u8> {
        let mut packet = vec![0x81, 201, 0x00, 0x07];
        packet.extend_from_slice(&sender.to_be_bytes());
        packet.extend_from_slice(&about.to_be_bytes());
        packet.extend_from_slice(&[0u8; 20]);
        packet
    }

    /// A bundled DTLS leg: audio on `audio`, video on the same association toward `video_phone`.
    struct BundledCall {
        bridge: Arc<DtlsBridge<UdpLoopbackDatapath>>,
        plain_audio: Endpoint,
        audio: Endpoint,
        video: Endpoint,
        audio_phone: UdpSocket,
        video_phone: UdpSocket,
        peer: Arc<UdpSocket>,
        peer_leg: SecureLeg,
    }

    async fn bundled_call(to_secure: bool, to_plain: bool) -> BundledCall {
        let datapath = UdpLoopbackDatapath::new();
        let plain_audio = datapath.alloc_endpoint().await.expect("plain audio");
        let audio = datapath.alloc_endpoint().await.expect("secure audio");
        let video = datapath.alloc_endpoint().await.expect("plain video");
        for endpoint in [plain_audio.id, audio.id, video.id] {
            datapath
                .install_flow(endpoint, FlowAction::Redirect)
                .expect("redirect");
        }
        let audio_phone = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("bind audio phone");
        let video_phone = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("bind video phone");
        let peer = Arc::new(
            UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
                .await
                .expect("bind peer"),
        );
        let peer_addr = peer.local_addr().expect("peer addr");
        let engine_cert = DtlsCertificate::generate().expect("engine cert");
        let peer_cert = DtlsCertificate::generate().expect("peer cert");
        let bridge = Arc::new(DtlsBridge::new(datapath.clone()));
        bridge.register(DtlsCallPlan {
            tls_ids: crate::dtls_bridge::SessionTlsIds::default(),
            plain_endpoint: plain_audio.id,
            plain_source: SourceFilter::Exact(Ipv4Addr::new(127, 0, 0, 2).into()),
            plain_dst: audio_phone.local_addr().expect("addr"),
            secure_endpoint: audio.id,
            secure_source: SourceFilter::Exact(peer_addr.ip()),
            secure_dst: peer_addr,
            secure_local: audio.local_addr,
            certificate: engine_cert.clone(),
            role: DtlsRole::Server,
            peer_fingerprint: peer_cert.fingerprint(),
            gate_on_ice: false,
            latch_off: false,
            ice_validated: None,
            plain_rtcp: None,
        });
        assert!(
            bridge.attach_video(&DtlsVideoPlan {
                secure_endpoint: audio.id,
                plain_endpoint: video.id,
                plain_source: SourceFilter::Exact(Ipv4Addr::new(127, 0, 0, 2).into()),
                plain_dst: video_phone.local_addr().expect("addr"),
                payload_types: vec![96, 97],
                to_secure,
                to_plain,
            }),
            "the leg has an association to carry the video on"
        );
        let rx = datapath.rx();
        let dispatch = bridge.clone();
        tokio::spawn(async move {
            while let Ok(packet) = rx.recv_async().await {
                dispatch.handle(packet).await;
            }
        });
        let peer_leg = peer_handshake(
            peer.clone(),
            audio.local_addr,
            &peer_cert,
            &engine_cert.fingerprint(),
        )
        .await;
        BundledCall {
            bridge,
            plain_audio,
            audio,
            video,
            audio_phone,
            video_phone,
            peer,
            peer_leg,
        }
    }

    /// What `socket` receives within the window, or `None`.
    async fn within(socket: &UdpSocket, window: Duration) -> Option<Vec<u8>> {
        let mut buffer = [0u8; 2048];
        match timeout(window, socket.recv_from(&mut buffer)).await {
            Ok(Ok((len, _))) => Some(buffer[..len].to_vec()),
            _ => None,
        }
    }

    impl BundledCall {
        /// Seal `plain` as the DTLS peer and send it to the leg's one address, retrying across the
        /// window between the peer keying and the engine installing its leg.
        async fn peer_sends(&mut self, plain: &[u8], to_audio_phone: bool) -> Option<Vec<u8>> {
            // Sealed once: a real peer never sends one index twice (RFC 3711 §9.1), so the retry
            // resends the same datagram, which the engine drops until it is keyed.
            let mut sealed = Vec::new();
            self.peer_leg.protect(plain, &mut sealed).expect("protect");
            for _ in 0..25 {
                self.peer
                    .send_to(&sealed, self.audio.local_addr)
                    .await
                    .expect("send");
                let phone = if to_audio_phone {
                    &self.audio_phone
                } else {
                    &self.video_phone
                };
                if let Some(received) = within(phone, Duration::from_millis(150)).await {
                    return Some(received);
                }
            }
            None
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bundled_video_and_audio_share_one_association_and_are_told_apart_by_payload_type() {
        // RFC 8843 §9.2: one 5-tuple carries both, and a payload type is unique across the bundle.
        let mut call = bundled_call(true, true).await;
        let video = video_rtp(1, 0x5151_5151);
        let audio = rtp(1, 0x0A0A_0A0A);
        // Audio first, so the keyed leg is known good before the video is judged.
        assert_eq!(
            call.peer_sends(&audio, true).await.as_deref(),
            Some(audio.as_slice()),
            "audio reaches the audio phone"
        );
        let mut sealed = Vec::new();
        call.peer_leg.protect(&video, &mut sealed).expect("protect");
        call.peer
            .send_to(&sealed, call.audio.local_addr)
            .await
            .expect("send video");
        assert_eq!(
            within(&call.video_phone, RECV_TIMEOUT).await.as_deref(),
            Some(video.as_slice()),
            "video reaches the video phone, decrypted, on the one association"
        );
        assert!(
            within(&call.audio_phone, Duration::from_millis(200))
                .await
                .is_none(),
            "video never reaches the audio phone"
        );
        // The video phone's plaintext leaves the audio endpoint (the one 5-tuple) as SRTP.
        let reply = video_rtp(9, 0x6161_6161);
        call.video_phone
            .send_to(&reply, call.video.local_addr)
            .await
            .expect("video phone send");
        let mut buffer = [0u8; 2048];
        let (len, from) = timeout(RECV_TIMEOUT, call.peer.recv_from(&mut buffer))
            .await
            .expect("the peer hears the video")
            .expect("recv");
        assert_eq!(from, call.audio.local_addr, "from the leg's audio 5-tuple");
        let mut recovered = Vec::new();
        call.peer_leg
            .unprotect(&buffer[..len], &mut recovered)
            .expect("unprotect");
        assert_eq!(recovered, reply);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bundled_video_rtcp_is_told_apart_by_the_streams_it_speaks_of() {
        let mut call = bundled_call(true, true).await;
        // The engine's video egress SSRC becomes known when the video phone sends.
        let reply = video_rtp(1, 0x6161_6161);
        call.video_phone
            .send_to(&reply, call.video.local_addr)
            .await
            .expect("send");
        let mut buffer = [0u8; 2048];
        timeout(RECV_TIMEOUT, call.peer.recv_from(&mut buffer))
            .await
            .expect("heard")
            .expect("recv");
        // The peer's report about that stream is video RTCP.
        let about_video = report_about(0x9999_0001, 0x6161_6161);
        assert_eq!(
            call.peer_sends(&about_video, false).await.as_deref(),
            Some(about_video.as_slice()),
            "a report block about the video stream goes to the video phone"
        );
        // A report about anything else is the audio's.
        let about_audio = report_about(0x9999_0002, 0x0A0A_0A0A);
        assert_eq!(
            call.peer_sends(&about_audio, true).await.as_deref(),
            Some(about_audio.as_slice())
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stranger_cannot_inject_video_toward_the_dtls_peer_and_a_closed_direction_drops() {
        // The video endpoint is gated on the signalled address like every redirected endpoint.
        let call = bundled_call(true, false).await;
        let stranger = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 9), 0))
            .await
            .expect("bind stranger");
        stranger
            .send_to(&video_rtp(1, 0x6666_6666), call.video.local_addr)
            .await
            .expect("send");
        let mut buffer = [0u8; 2048];
        assert!(
            timeout(Duration::from_millis(300), call.peer.recv_from(&mut buffer))
                .await
                .is_err(),
            "a source the SDP never signalled is dropped"
        );
        // `to_plain` is closed: the peer's video is decrypted and dropped, not relayed.
        let mut call = call;
        let video = video_rtp(1, 0x5151_5151);
        let relayed = call.peer_sends(&video, false).await;
        assert!(relayed.is_none(), "{relayed:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn detaching_video_ends_the_route_and_the_video_endpoint_flow() {
        let mut call = bundled_call(true, true).await;
        let audio = rtp(1, 0x0A0A_0A0A);
        assert!(call.peer_sends(&audio, true).await.is_some(), "keyed");
        call.bridge.detach_video(call.audio.id);
        // The video endpoint no longer encrypts toward the peer.
        call.video_phone
            .send_to(&video_rtp(1, 0x6161_6161), call.video.local_addr)
            .await
            .expect("send");
        let mut buffer = [0u8; 2048];
        assert!(
            timeout(Duration::from_millis(300), call.peer.recv_from(&mut buffer))
                .await
                .is_err()
        );
        // And the peer's video is no longer told from the audio: it is not relayed to the video phone.
        let video = video_rtp(2, 0x5151_5151);
        assert!(call.peer_sends(&video, false).await.is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attaching_video_to_an_endpoint_with_no_association_is_refused() {
        let datapath = UdpLoopbackDatapath::new();
        let secure = datapath.alloc_endpoint().await.expect("secure");
        let plain = datapath.alloc_endpoint().await.expect("plain");
        let bridge = DtlsBridge::new(datapath);
        assert!(!bridge.attach_video(&DtlsVideoPlan {
            secure_endpoint: secure.id,
            plain_endpoint: plain.id,
            plain_source: SourceFilter::Any,
            plain_dst: "192.0.2.1:5000".parse().expect("addr"),
            payload_types: vec![96],
            to_secure: true,
            to_plain: true,
        }));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dtls_handshake_then_bidirectional_srtp_relay() {
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        datapath
            .install_flow(plain.id, FlowAction::Redirect)
            .expect("redirect plain");
        datapath
            .install_flow(secure.id, FlowAction::Redirect)
            .expect("redirect secure");

        // Phone A (plain) and the WebRTC peer B (DTLS).
        let phone_a = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("bind a");
        let addr_a = phone_a.local_addr().expect("addr a");
        let peer_b = Arc::new(
            UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
                .await
                .expect("bind b"),
        );
        let addr_b = peer_b.local_addr().expect("addr b");

        let engine_cert = DtlsCertificate::generate().expect("engine cert");
        let peer_cert = DtlsCertificate::generate().expect("peer cert");

        // Register the bridge: engine is the DTLS server; A↔B bridged through it.
        let bridge = Arc::new(DtlsBridge::new(datapath.clone()));
        bridge.register(DtlsCallPlan {
            tls_ids: crate::dtls_bridge::SessionTlsIds::default(),
            plain_endpoint: plain.id,
            plain_source: SourceFilter::Exact(addr_a.ip()),
            plain_dst: addr_a,
            secure_endpoint: secure.id,
            secure_source: SourceFilter::Exact(addr_b.ip()),
            secure_dst: addr_b,
            secure_local: secure.local_addr,
            certificate: engine_cert.clone(),
            role: DtlsRole::Server,
            peer_fingerprint: peer_cert.fingerprint(),
            gate_on_ice: false,
            latch_off: false,
            ice_validated: None,
            plain_rtcp: None,
        });

        // A tee and a recording tap the DTLS peer's leg at once, and a recording taps the plain one:
        // each is keyed by its own tag, so neither attach displaces the other.
        let (tee, tee_received) = flume::bounded(32);
        let (recording, recording_received) = flume::bounded(32);
        let (plain_tap, plain_received) = flume::bounded(32);
        assert!(bridge.add_plain_tap(secure.id, "tee-1", tee));
        assert!(bridge.add_plain_tap(secure.id, "rec-1", recording));
        assert!(bridge.add_plain_tap(plain.id, "rec-1", plain_tap));

        // Dispatch the datapath's redirect stream into the bridge.
        let rx = datapath.rx();
        let dispatch = bridge.clone();
        tokio::spawn(async move {
            while let Ok(packet) = rx.recv_async().await {
                dispatch.handle(packet).await;
            }
        });

        // Drive B's side of the DTLS handshake (client) over its socket.
        let mut peer_leg = peer_handshake(
            peer_b.clone(),
            secure.local_addr,
            &peer_cert,
            &engine_cert.fingerprint(),
        )
        .await;

        // B → engine: SRTP media, decrypted and relayed to phone A.
        // Retry to absorb the tiny window between B finishing and the engine installing its leg.
        let media = rtp(1000, 0x0B0B_0B0B);
        let mut sealed = Vec::new();
        let mut recovered_at_a = None;
        for _ in 0..25 {
            sealed.clear();
            peer_leg.protect(&media, &mut sealed).expect("peer protect");
            peer_b
                .send_to(&sealed, secure.local_addr)
                .await
                .expect("b send");
            let mut buffer = [0u8; 2048];
            if let Ok(Ok((len, _))) =
                timeout(Duration::from_millis(150), phone_a.recv_from(&mut buffer)).await
            {
                recovered_at_a = Some(buffer[..len].to_vec());
                break;
            }
        }
        assert_eq!(
            recovered_at_a.expect("phone A received the relayed media"),
            media,
            "B's SRTP is decrypted and relayed to A as plaintext"
        );
        for received in [&tee_received, &recording_received] {
            let copy = timeout(RECV_TIMEOUT, received.recv_async())
                .await
                .expect("a tap copy arrives")
                .expect("tap open");
            assert_eq!(
                copy.as_ref(),
                media.as_slice(),
                "each tap hears B decrypted"
            );
        }

        // A → engine: plaintext RTP, encrypted and relayed to B as SRTP.
        let media_ab = rtp(2000, 0x0A0A_0A0A);
        phone_a
            .send_to(&media_ab, plain.local_addr)
            .await
            .expect("a send");
        let mut buffer = [0u8; 2048];
        let (len, _) = timeout(RECV_TIMEOUT, peer_b.recv_from(&mut buffer))
            .await
            .expect("b received something")
            .expect("b recv");
        let mut recovered = Vec::new();
        peer_leg
            .unprotect(&buffer[..len], &mut recovered)
            .expect("peer unprotect");
        assert_eq!(
            recovered, media_ab,
            "A's plaintext is encrypted and relayed to B as SRTP"
        );
        let copy = timeout(RECV_TIMEOUT, plain_received.recv_async())
            .await
            .expect("the plain leg's tap copy arrives")
            .expect("tap open");
        assert_eq!(copy.as_ref(), media_ab.as_slice());

        // Removing one tag leaves the other tap on the same leg attached.
        bridge.remove_plain_tap(secure.id, "tee-1");
        while tee_received.try_recv().is_ok() {}
        while recording_received.try_recv().is_ok() {}
        let later = rtp(1001, 0x0B0B_0B0B);
        sealed.clear();
        peer_leg.protect(&later, &mut sealed).expect("peer protect");
        peer_b
            .send_to(&sealed, secure.local_addr)
            .await
            .expect("b send");
        let copy = timeout(RECV_TIMEOUT, recording_received.recv_async())
            .await
            .expect("the recording still hears B")
            .expect("tap open");
        assert_eq!(copy.as_ref(), later.as_slice());
        assert!(
            tee_received.try_recv().is_err(),
            "the removed tap was offered nothing more"
        );
    }

    /// Send one packet and one Sender Report of `ssrc` through `track`, as a flow that relays them.
    fn relay_a_counted_report(track: &crate::egress_track::EgressTrack, ssrc: u32) {
        let mut packet = vec![0x80, 0, 0, 10, 0, 0, 0x06, 0x40];
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend_from_slice(&[0xFF; 160]);
        let _ = track.admit(&packet);
        track.commit();
        let mut report = [0u8; 28];
        let length = siphon_rtp_media::rtcp::write_sender_report(
            ssrc,
            1 << 40,
            1_600,
            100,
            16_000,
            &[],
            &mut report,
        )
        .expect("fits");
        let mut scratch = Vec::new();
        let (_, commit) = crate::egress_track::translate_report(
            Some(track),
            None,
            &report[..length],
            &mut scratch,
        )
        .expect("relayed");
        track.commit_report(commit);
    }

    /// RFC 3550 §6.4.1: the counts of a Sender Report are totals for as long as the SSRC is sent.
    /// A new association (RFC 8842 §3.1) rebuilds the call's flows with new tracks, and each
    /// receiver still reads its stream under the same SSRC: the totals go on to the new tracks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_new_association_takes_over_the_sender_totals_of_the_flows_it_replaces() {
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let engine_cert = DtlsCertificate::generate().expect("engine cert");
        let plan = || DtlsCallPlan {
            tls_ids: crate::dtls_bridge::SessionTlsIds::default(),
            plain_endpoint: plain.id,
            plain_source: SourceFilter::Any,
            plain_dst: "192.0.2.9:4000".parse().expect("addr"),
            secure_endpoint: secure.id,
            secure_source: SourceFilter::Any,
            secure_dst: "192.0.2.1:4000".parse().expect("addr"),
            secure_local: secure.local_addr,
            certificate: engine_cert.clone(),
            role: DtlsRole::Server,
            peer_fingerprint: DtlsCertificate::generate()
                .expect("peer cert")
                .fingerprint(),
            gate_on_ice: false,
            latch_off: false,
            ice_validated: None,
            plain_rtcp: None,
        };
        let bridge = DtlsBridge::new(datapath.clone());
        bridge.register(plan());
        let track_of = |endpoint| bridge.flows.get(&endpoint).expect("flow").track.clone();
        // The plain party's stream toward the DTLS peer, and the DTLS peer's toward the plain
        // party, which carries on totals it took over at an earlier release.
        let toward_secure = track_of(plain.id);
        relay_a_counted_report(&toward_secure, 0x0A0A_0A0A);
        let earlier = crate::egress_track::EgressTrack::guarded();
        relay_a_counted_report(&earlier, 0x0B0B_0B0B);
        let toward_plain = track_of(secure.id);
        toward_plain.adopt_sender_totals(&earlier.sender_totals());
        bridge.register(plan());
        for (endpoint, replaced, ssrc) in [
            (plain.id, &toward_secure, 0x0A0A_0A0A),
            (secure.id, &toward_plain, 0x0B0B_0B0B),
        ] {
            let track = track_of(endpoint);
            assert!(!Arc::ptr_eq(&track, replaced), "a new track");
            assert_eq!(track.sender_totals().streams_named(), vec![ssrc]);
        }
    }

    /// The video a leg carries beside its audio is re-attached after a new association (RFC 8843:
    /// one transport), and its receiver reads it under the same SSRC: the totals of the flow the
    /// attach replaces go on to the new one (RFC 3550 §6.4.1).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_reattached_video_flow_takes_over_the_sender_totals_of_the_one_it_replaces() {
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let video = datapath.alloc_endpoint().await.expect("alloc video");
        let engine_cert = DtlsCertificate::generate().expect("engine cert");
        let plan = || DtlsCallPlan {
            tls_ids: crate::dtls_bridge::SessionTlsIds::default(),
            plain_endpoint: plain.id,
            plain_source: SourceFilter::Any,
            plain_dst: "192.0.2.9:4000".parse().expect("addr"),
            secure_endpoint: secure.id,
            secure_source: SourceFilter::Any,
            secure_dst: "192.0.2.1:4000".parse().expect("addr"),
            secure_local: secure.local_addr,
            certificate: engine_cert.clone(),
            role: DtlsRole::Server,
            peer_fingerprint: DtlsCertificate::generate()
                .expect("peer cert")
                .fingerprint(),
            gate_on_ice: false,
            latch_off: false,
            ice_validated: None,
            plain_rtcp: None,
        };
        let video_plan = DtlsVideoPlan {
            secure_endpoint: secure.id,
            plain_endpoint: video.id,
            plain_source: SourceFilter::Any,
            plain_dst: "192.0.2.9:4002".parse().expect("addr"),
            payload_types: vec![96],
            to_secure: true,
            to_plain: true,
        };
        let bridge = DtlsBridge::new(datapath.clone());
        bridge.register(plan());
        assert!(bridge.attach_video(&video_plan));
        let track_of = |endpoint| bridge.flows.get(&endpoint).expect("flow").track.clone();
        let replaced = track_of(video.id);
        relay_a_counted_report(&replaced, 0x0C0C_0C0C);
        bridge.register(plan());
        assert!(bridge.attach_video(&video_plan));
        let track = track_of(video.id);
        assert!(!Arc::ptr_eq(&track, &replaced), "a new track");
        assert_eq!(track.sender_totals().streams_named(), vec![0x0C0C_0C0C]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn taps_survive_a_new_association_on_the_same_call() {
        // A re-INVITE that changes the DTLS association re-registers the call's flows. A lawful
        // interception and a recording were attached to the call, so both must still be fed once
        // the new association has keyed.
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        for endpoint in [plain.id, secure.id] {
            datapath
                .install_flow(endpoint, FlowAction::Redirect)
                .expect("redirect");
        }
        let phone_a = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("bind a");
        let addr_a = phone_a.local_addr().expect("addr a");
        let peer_b = Arc::new(
            UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
                .await
                .expect("bind b"),
        );
        let addr_b = peer_b.local_addr().expect("addr b");
        let engine_cert = DtlsCertificate::generate().expect("engine cert");
        let peer_cert = DtlsCertificate::generate().expect("peer cert");
        let plan = || DtlsCallPlan {
            tls_ids: crate::dtls_bridge::SessionTlsIds::default(),
            plain_endpoint: plain.id,
            plain_source: SourceFilter::Exact(addr_a.ip()),
            plain_dst: addr_a,
            secure_endpoint: secure.id,
            secure_source: SourceFilter::Exact(addr_b.ip()),
            secure_dst: addr_b,
            secure_local: secure.local_addr,
            certificate: engine_cert.clone(),
            role: DtlsRole::Server,
            peer_fingerprint: peer_cert.fingerprint(),
            gate_on_ice: false,
            latch_off: false,
            ice_validated: None,
            plain_rtcp: None,
        };
        let bridge = Arc::new(DtlsBridge::new(datapath.clone()));
        bridge.register(plan());
        let (factory, delivery) = crate::x3::x3_channel(32);
        assert!(bridge.set_x3_tap(
            secure.id,
            factory.tap(
                secure.local_addr,
                siphon_rtp_li::PayloadDirection::FromTarget
            ),
        ));
        let (recording, recorded) = flume::bounded(32);
        assert!(bridge.add_plain_tap(secure.id, "rec-1", recording));

        // The call is renegotiated onto a new association before any media crosses.
        bridge.register(plan());

        let rx = datapath.rx();
        let dispatch = bridge.clone();
        tokio::spawn(async move {
            while let Ok(packet) = rx.recv_async().await {
                dispatch.handle(packet).await;
            }
        });
        let mut peer_leg = peer_handshake(
            peer_b.clone(),
            secure.local_addr,
            &peer_cert,
            &engine_cert.fingerprint(),
        )
        .await;
        let media = rtp(1000, 0x0B0B_0B0B);
        let mut relayed = false;
        for _ in 0..25 {
            let mut sealed = Vec::new();
            peer_leg.protect(&media, &mut sealed).expect("peer protect");
            peer_b
                .send_to(&sealed, secure.local_addr)
                .await
                .expect("b send");
            let mut buffer = [0u8; 2048];
            if timeout(Duration::from_millis(150), phone_a.recv_from(&mut buffer))
                .await
                .is_ok()
            {
                relayed = true;
                break;
            }
        }
        assert!(relayed, "the new association relays");
        let delivered = timeout(RECV_TIMEOUT, delivery.packets.recv_async())
            .await
            .expect("the interception outlives the new association")
            .expect("delivery open");
        assert_eq!(delivered.payload.as_slice(), media.as_slice());
        let copy = timeout(RECV_TIMEOUT, recorded.recv_async())
            .await
            .expect("the recording outlives the new association")
            .expect("tap open");
        assert_eq!(copy.as_ref(), media.as_slice());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn media_is_dropped_before_the_handshake_completes() {
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let phone_a = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("bind a");
        let addr_a = phone_a.local_addr().expect("addr a");
        let peer_b = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
            .await
            .expect("bind b");
        let addr_b = peer_b.local_addr().expect("addr b");

        let bridge = DtlsBridge::new(datapath.clone());
        bridge.register(DtlsCallPlan {
            tls_ids: crate::dtls_bridge::SessionTlsIds::default(),
            plain_endpoint: plain.id,
            plain_source: SourceFilter::Exact(addr_a.ip()),
            plain_dst: addr_a,
            secure_endpoint: secure.id,
            secure_source: SourceFilter::Exact(addr_b.ip()),
            secure_dst: addr_b,
            secure_local: secure.local_addr,
            certificate: DtlsCertificate::generate().expect("cert"),
            role: DtlsRole::Server,
            peer_fingerprint: DtlsCertificate::generate().expect("cert").fingerprint(),
            // The non-ICE path: the destination is known at registration.
            gate_on_ice: false,
            latch_off: false,
            ice_validated: None,
            plain_rtcp: None,
        });

        // An SRTP-shaped packet from the signalled secure source, but no handshake has happened → the
        // leg is unkeyed → it must be dropped, never forwarded to A.
        let packet = RxPacket {
            endpoint: secure.id,
            source: addr_b,
            arrival: 0,
            data: Bytes::from(rtp(1, 0x1234)),
        };
        bridge.handle(packet).await;
        let mut buffer = [0u8; 2048];
        assert!(
            timeout(Duration::from_millis(150), phone_a.recv_from(&mut buffer))
                .await
                .is_err(),
            "media before the handshake must be dropped"
        );

        // owns() reflects registration; deregister aborts the tasks and stops owning.
        assert!(bridge.owns(secure.id) && bridge.owns(plain.id));
        bridge.deregister([plain.id, secure.id]);
        assert!(!bridge.owns(secure.id) && !bridge.owns(plain.id));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pipeline_flow_is_retargeted_only_once_its_handshake_has_keyed_it() {
        // The session keys the owner it was registered with, so moving an unkeyed flow would key an
        // owner that no longer receives the media. Refused until then, and refused outright for a
        // flow that feeds a peer socket rather than a media owner.
        let datapath = UdpLoopbackDatapath::new();
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let bridge = DtlsBridge::new(datapath.clone());
        let media = Arc::new(crate::media_pipeline::MediaRegistry::default());
        let target = |call_id: &str| PipelineTarget::Call {
            media: media.clone(),
            call_id: call_id.to_string(),
            party: KeyedParty::SoleParty,
        };
        let peer = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 40000));
        bridge.register_for_pipeline(
            DtlsCallPlan {
                tls_ids: crate::dtls_bridge::SessionTlsIds::default(),
                plain_endpoint: plain.id,
                plain_source: SourceFilter::Any,
                plain_dst: peer,
                secure_endpoint: secure.id,
                secure_source: SourceFilter::Exact(peer.ip()),
                secure_dst: peer,
                secure_local: secure.local_addr,
                certificate: DtlsCertificate::generate().expect("cert"),
                role: DtlsRole::Server,
                peer_fingerprint: DtlsCertificate::generate().expect("cert").fingerprint(),
                gate_on_ice: false,
                latch_off: false,
                ice_validated: None,
                plain_rtcp: None,
            },
            target("first"),
        );
        assert!(!bridge.is_keyed(secure.id));
        assert_eq!(
            bridge.retarget(secure.id, target("second"), None),
            Err("the DTLS handshake has not completed")
        );
        assert_eq!(
            bridge.retarget(plain.id, target("second"), None),
            Err("no DTLS flow on the endpoint"),
            "a pipeline flow owns only the secure endpoint"
        );
        assert!(
            bridge.take_retained(secure.id).is_none(),
            "nothing keyed, nothing retained"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn renegotiating_one_of_two_pipeline_associations_leaves_the_others_gate_alone() {
        // DTLS on both legs: A's association on one endpoint, B's on the other, each plan naming the
        // other's secure endpoint as its plain side. Keeping A's association across a re-offer must
        // not rewrite B's source gate with the address A's plan signals for B.
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let bridge = DtlsBridge::new(datapath.clone());
        let media = Arc::new(crate::media_pipeline::MediaRegistry::default());
        let caller = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 40000));
        let callee = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 3), 40002));
        let certificate = DtlsCertificate::generate().expect("cert");
        let caller_fingerprint = DtlsCertificate::generate().expect("cert").fingerprint();
        let plan = |secure: &Endpoint, plain: &Endpoint, peer: SocketAddr, other: SocketAddr| {
            DtlsCallPlan {
                tls_ids: crate::dtls_bridge::SessionTlsIds::default(),
                plain_endpoint: plain.id,
                plain_source: SourceFilter::Exact(other.ip()),
                plain_dst: other,
                secure_endpoint: secure.id,
                secure_source: SourceFilter::Any,
                secure_dst: peer,
                secure_local: secure.local_addr,
                certificate: certificate.clone(),
                role: DtlsRole::Server,
                peer_fingerprint: Fingerprint::new(
                    caller_fingerprint.hash_function.clone(),
                    caller_fingerprint.bytes.clone(),
                ),
                gate_on_ice: false,
                latch_off: false,
                ice_validated: None,
                plain_rtcp: None,
            }
        };
        let target = |party| PipelineTarget::Call {
            media: media.clone(),
            call_id: "both".to_string(),
            party,
        };
        bridge.register_for_pipeline(
            plan(&near, &far, caller, callee),
            target(KeyedParty::Caller),
        );
        bridge.register_for_pipeline(
            plan(&far, &near, callee, caller),
            target(KeyedParty::Callee),
        );
        assert!(bridge.renegotiate(&plan(&near, &far, caller, callee)));
        assert_eq!(
            bridge.accepted_source(far.id),
            Some(SourceFilter::Any),
            "B's association keeps its own gate"
        );
        assert!(bridge.renegotiate(&plan(&far, &near, callee, caller)));
        assert_eq!(bridge.accepted_source(near.id), Some(SourceFilter::Any));
        assert_eq!(bridge.session_count(), 2, "both associations kept");
    }

    /// An empty RTCP receiver report (RFC 3550 §6.4.2): V=2, RC=0, PT=201, length 1, sender SSRC.
    fn rtcp_receiver_report(ssrc: u32) -> Vec<u8> {
        let mut packet = vec![0x80, 201, 0x00, 0x01];
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rtcp_crosses_between_a_separate_plain_port_and_the_muxed_dtls_leg() {
        // RFC 5761 §5.1.1: a plain peer that does not multiplex sends and receives RTCP on its own
        // port, while the DTLS peer multiplexes. SRTCP from the DTLS peer must reach that port as
        // plaintext, never the plain peer's RTP port, and plaintext RTCP from it must reach the DTLS
        // peer as SRTCP (RFC 3711 §3.4). RTP keeps its own ports.
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let plain_rtcp = datapath.alloc_endpoint().await.expect("alloc plain rtcp");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        for endpoint in [plain.id, plain_rtcp.id, secure.id] {
            datapath
                .install_flow(endpoint, FlowAction::Redirect)
                .expect("redirect");
        }

        let phone_a = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("bind a");
        let addr_a = phone_a.local_addr().expect("addr a");
        let phone_a_rtcp = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("bind a rtcp");
        let addr_a_rtcp = phone_a_rtcp.local_addr().expect("addr a rtcp");
        let peer_b = Arc::new(
            UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
                .await
                .expect("bind b"),
        );
        let addr_b = peer_b.local_addr().expect("addr b");

        let engine_cert = DtlsCertificate::generate().expect("engine cert");
        let peer_cert = DtlsCertificate::generate().expect("peer cert");
        let bridge = Arc::new(DtlsBridge::new(datapath.clone()));
        bridge.register(DtlsCallPlan {
            tls_ids: crate::dtls_bridge::SessionTlsIds::default(),
            plain_endpoint: plain.id,
            plain_source: SourceFilter::Exact(addr_a.ip()),
            plain_dst: addr_a,
            secure_endpoint: secure.id,
            secure_source: SourceFilter::Exact(addr_b.ip()),
            secure_dst: addr_b,
            secure_local: secure.local_addr,
            certificate: engine_cert.clone(),
            role: DtlsRole::Server,
            peer_fingerprint: peer_cert.fingerprint(),
            gate_on_ice: false,
            latch_off: false,
            ice_validated: None,
            plain_rtcp: Some(PlainRtcp {
                endpoint: plain_rtcp.id,
                source: SourceFilter::Exact(addr_a_rtcp.ip()),
                dst: addr_a_rtcp,
            }),
        });
        let rx = datapath.rx();
        let dispatch = bridge.clone();
        tokio::spawn(async move {
            while let Ok(packet) = rx.recv_async().await {
                dispatch.handle(packet).await;
            }
        });

        let mut peer_leg = peer_handshake(
            peer_b.clone(),
            secure.local_addr,
            &peer_cert,
            &engine_cert.fingerprint(),
        )
        .await;

        // B → engine: SRTCP, relayed onto A's RTCP port in the clear. Retry to absorb the window
        // between B finishing and the engine installing its leg.
        let report = rtcp_receiver_report(0x0B0B_0B0B);
        let mut buffer = [0u8; 2048];
        let mut at_a_rtcp = None;
        for _ in 0..25 {
            let mut sealed = Vec::new();
            peer_leg
                .protect(&report, &mut sealed)
                .expect("peer protect rtcp");
            peer_b
                .send_to(&sealed, secure.local_addr)
                .await
                .expect("b send rtcp");
            if let Ok(Ok((len, _))) = timeout(
                Duration::from_millis(150),
                phone_a_rtcp.recv_from(&mut buffer),
            )
            .await
            {
                at_a_rtcp = Some(buffer[..len].to_vec());
                break;
            }
        }
        assert_eq!(
            at_a_rtcp.expect("A's RTCP port received B's report"),
            report,
            "B's SRTCP is decrypted onto A's RTCP port"
        );
        assert!(
            timeout(Duration::from_millis(150), phone_a.recv_from(&mut buffer))
                .await
                .is_err(),
            "RTCP never lands on A's RTP port"
        );

        // B → engine: SRTP media still goes to A's RTP port.
        let media = rtp(3000, 0x0B0B_0B0B);
        let mut sealed = Vec::new();
        peer_leg
            .protect(&media, &mut sealed)
            .expect("peer protect rtp");
        peer_b
            .send_to(&sealed, secure.local_addr)
            .await
            .expect("b send rtp");
        let (len, _) = timeout(RECV_TIMEOUT, phone_a.recv_from(&mut buffer))
            .await
            .expect("A received the media")
            .expect("a recv");
        assert_eq!(&buffer[..len], media.as_slice(), "RTP keeps A's RTP port");

        // A's RTCP port → engine: plaintext RTCP, relayed to B as SRTCP on the muxed leg.
        let report_ab = rtcp_receiver_report(0x0A0A_0A0A);
        phone_a_rtcp
            .send_to(&report_ab, plain_rtcp.local_addr)
            .await
            .expect("a send rtcp");
        let (len, _) = timeout(RECV_TIMEOUT, peer_b.recv_from(&mut buffer))
            .await
            .expect("B received A's report")
            .expect("b recv");
        let mut recovered = Vec::new();
        peer_leg
            .unprotect(&buffer[..len], &mut recovered)
            .expect("peer unprotect rtcp");
        assert_eq!(recovered, report_ab, "A's RTCP reaches B as SRTCP");

        // An RTP packet sent to A's RTCP port is not RTCP, so it goes nowhere.
        phone_a_rtcp
            .send_to(&rtp(4000, 0x0A0A_0A0A), plain_rtcp.local_addr)
            .await
            .expect("a send stray rtp");
        assert!(
            timeout(Duration::from_millis(150), peer_b.recv_from(&mut buffer))
                .await
                .is_err(),
            "only RTCP crosses the RTCP port"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_renegotiation_adds_and_removes_the_plain_rtcp_flow() {
        // Whether the plain party multiplexes is settled per offer/answer (RFC 5761 §5.1.1), so a
        // re-offer can move it between a muxed and a separate RTCP port. The association is the
        // same one (RFC 8842 §3.1: same role, same fingerprint), so it is kept, and the RTCP flow
        // must follow the new layout without a handshake.
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let plain_rtcp = datapath.alloc_endpoint().await.expect("alloc plain rtcp");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let certificate = DtlsCertificate::generate().expect("cert");
        let peer = DtlsCertificate::generate()
            .expect("peer cert")
            .fingerprint();
        let plan = |rtcp: Option<PlainRtcp>| DtlsCallPlan {
            tls_ids: crate::dtls_bridge::SessionTlsIds::default(),
            plain_endpoint: plain.id,
            plain_source: SourceFilter::Any,
            plain_dst: "192.0.2.1:20000".parse().expect("addr"),
            secure_endpoint: secure.id,
            secure_source: SourceFilter::Any,
            secure_dst: "192.0.2.7:30000".parse().expect("addr"),
            secure_local: secure.local_addr,
            certificate: certificate.clone(),
            role: DtlsRole::Server,
            peer_fingerprint: Fingerprint::new(peer.hash_function.clone(), peer.bytes.clone()),
            gate_on_ice: false,
            latch_off: false,
            ice_validated: None,
            plain_rtcp: rtcp,
        };
        let separate = PlainRtcp {
            endpoint: plain_rtcp.id,
            source: SourceFilter::Any,
            dst: "192.0.2.1:20001".parse().expect("addr"),
        };

        let bridge = DtlsBridge::new(datapath.clone());
        bridge.register(plan(None));
        assert!(
            !bridge.owns(plain_rtcp.id),
            "a muxed plain peer has no RTCP flow"
        );

        assert!(
            bridge.renegotiate(&plan(Some(separate))),
            "association kept"
        );
        assert!(
            bridge.owns(plain_rtcp.id),
            "the separate RTCP port is bridged after the re-offer"
        );

        assert!(bridge.renegotiate(&plan(None)), "association kept");
        assert!(
            !bridge.owns(plain_rtcp.id),
            "and released when the plain peer multiplexes again"
        );
    }
    // ---- Holding a keyed leg in the decoding actor and taking it back (dtls_bridge/hold.rs) ----

    /// A registered DTLS bridge whose peer B has completed its handshake, with phone A beside it.
    struct KeyedBridge {
        _datapath: UdpLoopbackDatapath,
        bridge: Arc<DtlsBridge<UdpLoopbackDatapath>>,
        plain: Endpoint,
        secure: Endpoint,
        phone_a: UdpSocket,
        addr_a: SocketAddr,
        peer_b: Arc<UdpSocket>,
        peer_leg: SecureLeg,
        peer_cert: DtlsCertificate,
        engine_cert: DtlsCertificate,
        shape: KeyedPlan,
        /// Keeps an ICE-gated leg's validated pair alive.
        _publisher: tokio::sync::watch::Sender<Option<SocketAddr>>,
    }

    /// The endpoints and gate a [`KeyedBridge`] was registered with, to renegotiate with.
    #[derive(Clone, Copy)]
    struct KeyedPlan {
        plain: EndpointId,
        secure: EndpointId,
        secure_local: SocketAddr,
        addr_a: SocketAddr,
        addr_b: SocketAddr,
        symmetric: bool,
    }

    impl KeyedPlan {
        fn plan(
            &self,
            engine_cert: &DtlsCertificate,
            peer_cert: &DtlsCertificate,
            ice: Option<tokio::sync::watch::Receiver<Option<SocketAddr>>>,
        ) -> DtlsCallPlan {
            DtlsCallPlan {
                tls_ids: crate::dtls_bridge::SessionTlsIds::default(),
                plain_endpoint: self.plain,
                plain_source: SourceFilter::Exact(self.addr_a.ip()),
                plain_dst: self.addr_a,
                secure_endpoint: self.secure,
                secure_source: if self.symmetric {
                    SourceFilter::Any
                } else {
                    SourceFilter::Exact(self.addr_b.ip())
                },
                secure_dst: self.addr_b,
                secure_local: self.secure_local,
                certificate: engine_cert.clone(),
                role: DtlsRole::Server,
                peer_fingerprint: peer_cert.fingerprint(),
                gate_on_ice: ice.is_some(),
                latch_off: false,
                ice_validated: ice,
                plain_rtcp: None,
            }
        }
    }

    /// A registered bridge whose peer B has not started its handshake: nothing can be sealed toward
    /// it yet.
    struct UnkeyedBridge {
        datapath: UdpLoopbackDatapath,
        bridge: Arc<DtlsBridge<UdpLoopbackDatapath>>,
        plain: Endpoint,
        secure: Endpoint,
        phone_a: UdpSocket,
        addr_a: SocketAddr,
        peer_b: Arc<UdpSocket>,
        engine_cert: DtlsCertificate,
        peer_cert: DtlsCertificate,
        shape: KeyedPlan,
        publisher: tokio::sync::watch::Sender<Option<SocketAddr>>,
    }

    async fn unkeyed_bridge() -> UnkeyedBridge {
        unkeyed_bridge_with(false, false).await
    }

    /// `symmetric`: the DTLS peer is gated on any source and left to the reply latch. `ice`: the
    /// DTLS peer's leg is managed by ICE, its pair validated at the peer's address.
    async fn unkeyed_bridge_with(symmetric: bool, ice: bool) -> UnkeyedBridge {
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        for endpoint in [plain.id, secure.id] {
            datapath
                .install_flow(endpoint, FlowAction::Redirect)
                .expect("redirect");
        }
        let phone_a = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("bind a");
        let addr_a = phone_a.local_addr().expect("addr a");
        let peer_b = Arc::new(
            UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
                .await
                .expect("bind b"),
        );
        let addr_b = peer_b.local_addr().expect("addr b");
        let engine_cert = DtlsCertificate::generate().expect("engine cert");
        let peer_cert = DtlsCertificate::generate().expect("peer cert");
        let bridge = Arc::new(DtlsBridge::new(datapath.clone()));
        let publisher = tokio::sync::watch::Sender::new(ice.then_some(addr_b));
        let shape = KeyedPlan {
            plain: plain.id,
            secure: secure.id,
            secure_local: secure.local_addr,
            addr_a,
            addr_b,
            symmetric,
        };
        bridge.register(shape.plan(&engine_cert, &peer_cert, ice.then(|| publisher.subscribe())));
        let rx = datapath.rx();
        let dispatch = bridge.clone();
        tokio::spawn(async move {
            while let Ok(packet) = rx.recv_async().await {
                dispatch.handle(packet).await;
            }
        });
        UnkeyedBridge {
            datapath,
            bridge,
            plain,
            secure,
            phone_a,
            addr_a,
            peer_b,
            engine_cert,
            peer_cert,
            shape,
            publisher,
        }
    }

    async fn keyed_bridge() -> KeyedBridge {
        keyed_bridge_gated(false).await
    }

    /// `symmetric`: the DTLS peer is gated on any source and left to the reply latch.
    async fn keyed_bridge_gated(symmetric: bool) -> KeyedBridge {
        keyed_bridge_with(symmetric, false).await
    }

    /// `ice`: the DTLS peer's leg is managed by ICE, its pair validated at the peer's address.
    async fn keyed_bridge_with(symmetric: bool, ice: bool) -> KeyedBridge {
        let UnkeyedBridge {
            datapath,
            bridge,
            plain,
            secure,
            phone_a,
            addr_a,
            peer_b,
            engine_cert,
            peer_cert,
            shape,
            publisher,
        } = unkeyed_bridge_with(symmetric, ice).await;
        let peer_leg = peer_handshake(
            peer_b.clone(),
            secure.local_addr,
            &peer_cert,
            &engine_cert.fingerprint(),
        )
        .await;
        // The engine installs its half of the key a moment after the peer finishes.
        for _ in 0..100 {
            if bridge.has_key(secure.id) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        KeyedBridge {
            _datapath: datapath,
            bridge,
            plain,
            secure,
            phone_a,
            addr_a,
            peer_b,
            peer_leg,
            peer_cert,
            engine_cert,
            shape,
            _publisher: publisher,
        }
    }

    fn call_target() -> PipelineTarget {
        PipelineTarget::Call {
            media: Arc::new(crate::media_pipeline::MediaRegistry::default()),
            call_id: "held".to_string(),
            party: KeyedParty::Callee,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_leg_that_is_not_keyed_or_not_relaying_cannot_be_held() {
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let addr: SocketAddr = "127.0.0.2:5000".parse().expect("addr");
        let peer_cert = DtlsCertificate::generate().expect("cert");
        let bridge = DtlsBridge::new(datapath.clone());
        bridge.register(DtlsCallPlan {
            tls_ids: crate::dtls_bridge::SessionTlsIds::default(),
            plain_endpoint: plain.id,
            plain_source: SourceFilter::Any,
            plain_dst: addr,
            secure_endpoint: secure.id,
            secure_source: SourceFilter::Any,
            secure_dst: addr,
            secure_local: secure.local_addr,
            certificate: DtlsCertificate::generate().expect("engine cert"),
            role: DtlsRole::Server,
            peer_fingerprint: peer_cert.fingerprint(),
            gate_on_ice: false,
            latch_off: false,
            ice_validated: None,
            plain_rtcp: None,
        });
        assert_eq!(
            bridge.hold_view(secure.id, plain.id).err(),
            Some("the DTLS handshake has not completed")
        );
        assert_eq!(
            bridge.hold(secure.id, plain.id, call_target()).err(),
            Some("the DTLS handshake has not completed")
        );
        assert!(bridge.owns(plain.id), "a refused hold changes nothing");
        assert_eq!(
            bridge.hold_view(plain.id, secure.id).err(),
            Some("the DTLS leg is not relaying"),
            "the plain side of a bridge is not the DTLS leg"
        );
        assert_eq!(
            bridge.hold_view(EndpointId(9_999), plain.id).err(),
            Some("no DTLS flow on the endpoint")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_association_fingerprint_decides_whether_a_held_leg_can_be_kept() {
        let keyed = keyed_bridge().await;
        let fingerprint = keyed.peer_cert.fingerprint();
        assert!(!keyed.bridge.fingerprint_differs(
            keyed.secure.id,
            &fingerprint.hash_function,
            &fingerprint.bytes
        ));
        let other = DtlsCertificate::generate().expect("other").fingerprint();
        assert!(keyed.bridge.fingerprint_differs(
            keyed.secure.id,
            &other.hash_function,
            &other.bytes
        ));
        assert!(
            !keyed.bridge.fingerprint_differs(
                EndpointId(9_999),
                &other.hash_function,
                &other.bytes
            ),
            "no association, nothing to differ from"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_keyed_leg_is_held_and_released_around_the_same_key_and_stream() {
        use crate::egress_track::StreamPosition;
        let mut keyed = keyed_bridge().await;
        // Media crosses before the hold, so each flow has a position to hand over.
        let mut buffer = [0u8; 2048];
        for sequence in 10..13 {
            let mut sealed = Vec::new();
            keyed
                .peer_leg
                .protect(&rtp(sequence, 0x0B0B_0B0B), &mut sealed)
                .expect("protect");
            keyed
                .peer_b
                .send_to(&sealed, keyed.secure.local_addr)
                .await
                .expect("send");
            let _ = timeout(RECV_TIMEOUT, keyed.phone_a.recv_from(&mut buffer))
                .await
                .expect("A hears B")
                .expect("recv");
        }
        let view = keyed
            .bridge
            .hold_view(keyed.secure.id, keyed.plain.id)
            .expect("a keyed relaying leg");
        assert_eq!(view.plain_dst, keyed.addr_a);

        let held = keyed
            .bridge
            .hold(keyed.secure.id, keyed.plain.id, call_target())
            .expect("held");
        assert_eq!(
            held.toward_plain.expect("B was heard").position.sequence,
            12
        );
        assert!(held.toward_secure.is_none(), "A had sent nothing");
        assert!(
            !keyed.bridge.owns(keyed.plain.id),
            "the plain side is the actor's"
        );
        assert!(
            keyed.bridge.is_keyed(keyed.secure.id),
            "the DTLS leg now feeds a pipeline"
        );
        assert!(
            keyed.bridge.take_retained(keyed.secure.id).is_some(),
            "kept for a renegotiation"
        );

        // While held the bridge does not relay: the media goes to the (here empty) pipeline.
        let mut sealed = Vec::new();
        keyed
            .peer_leg
            .protect(&rtp(13, 0x0B0B_0B0B), &mut sealed)
            .expect("protect");
        keyed
            .peer_b
            .send_to(&sealed, keyed.secure.local_addr)
            .await
            .expect("send");
        assert!(
            timeout(
                Duration::from_millis(150),
                keyed.phone_a.recv_from(&mut buffer)
            )
            .await
            .is_err(),
            "a held leg is not relayed by the bridge"
        );

        // Released: the same key relays again, and the DTLS peer's next packet continues the stream the
        // actor left (next sequence 40), whatever number the peer itself used.
        let leg = Arc::try_unwrap(held.leg)
            .ok()
            .and_then(|leg| leg.into_inner().ok())
            .expect("the bridge's retained copy was taken, so the leg has one owner");
        keyed
            .bridge
            .release(
                keyed.secure.id,
                hold::DtlsGiveBack {
                    leg,
                    plain_endpoint: keyed.plain.id,
                    plain_gate: SourceFilter::Exact(keyed.addr_a.ip()),
                    plain_dst: keyed.addr_a,
                    plain_rtcp: None,
                    next_toward_plain: Some(StreamPosition {
                        ssrc: 0x0B0B_0B0B,
                        sequence: 40,
                        timestamp: 6_400,
                        cycles: 0,
                    }),
                    next_toward_secure: None,
                    positions_lost: false,
                    secure_taps: crate::media_pipeline::HeldTaps::default(),
                    plain_taps: crate::media_pipeline::HeldTaps::default(),
                    plain_leg: None,
                },
            )
            .expect("released");
        assert!(keyed.bridge.owns(keyed.plain.id));
        let mut sealed = Vec::new();
        keyed
            .peer_leg
            .protect(&rtp(14, 0x0B0B_0B0B), &mut sealed)
            .expect("protect");
        keyed
            .peer_b
            .send_to(&sealed, keyed.secure.local_addr)
            .await
            .expect("send");
        let (len, _) = timeout(RECV_TIMEOUT, keyed.phone_a.recv_from(&mut buffer))
            .await
            .expect("A hears B again")
            .expect("recv");
        assert_eq!(u16::from_be_bytes([buffer[2], buffer[3]]), 40);
        assert_eq!(len, rtp(14, 0).len());
        // And the plain side encrypts under the same key, which B's own context decrypts.
        keyed
            .phone_a
            .send_to(&rtp(900, 0x0A0A_0A0A), keyed.plain.local_addr)
            .await
            .expect("A sends");
        let (len, _) = timeout(RECV_TIMEOUT, keyed.peer_b.recv_from(&mut buffer))
            .await
            .expect("B hears A")
            .expect("recv");
        let mut clear = Vec::new();
        keyed
            .peer_leg
            .unprotect(&buffer[..len], &mut clear)
            .expect("B decrypts under the same association");
        assert_eq!(u16::from_be_bytes([clear[2], clear[3]]), 900);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_leg_hands_its_latch_to_the_actor_and_takes_it_back() {
        let mut keyed = keyed_bridge_gated(true).await;
        let mut buffer = [0u8; 2048];
        let mut sealed = Vec::new();
        keyed
            .peer_leg
            .protect(&rtp(10, 0x0B0B_0B0B), &mut sealed)
            .expect("protect");
        keyed
            .peer_b
            .send_to(&sealed, keyed.secure.local_addr)
            .await
            .expect("send");
        let _ = timeout(RECV_TIMEOUT, keyed.phone_a.recv_from(&mut buffer))
            .await
            .expect("A hears B")
            .expect("recv");
        assert_eq!(
            keyed.bridge.latched_source(keyed.secure.id),
            Some(keyed.peer_b.local_addr().expect("addr"))
        );

        let held = keyed
            .bridge
            .hold(keyed.secure.id, keyed.plain.id, call_target())
            .expect("held");
        assert_eq!(
            held.secure_taps.latch.ssrc(),
            Some(0x0B0B_0B0B),
            "the actor starts with the stream the bridge latched"
        );
        assert!(keyed.bridge.take_retained(keyed.secure.id).is_some());
        let leg = Arc::try_unwrap(held.leg)
            .ok()
            .and_then(|leg| leg.into_inner().ok())
            .expect("one owner");
        // The actor learned nothing more: the bridge keeps its own latch across the release.
        keyed
            .bridge
            .release(
                keyed.secure.id,
                hold::DtlsGiveBack {
                    leg,
                    plain_endpoint: keyed.plain.id,
                    plain_gate: SourceFilter::Exact(keyed.addr_a.ip()),
                    plain_dst: keyed.addr_a,
                    plain_rtcp: None,
                    next_toward_plain: None,
                    next_toward_secure: None,
                    positions_lost: true,
                    secure_taps: crate::media_pipeline::HeldTaps::default(),
                    plain_taps: crate::media_pipeline::HeldTaps::default(),
                    plain_leg: None,
                },
            )
            .expect("released");
        assert_eq!(
            keyed.bridge.latched_source(keyed.secure.id),
            Some(keyed.peer_b.local_addr().expect("addr"))
        );
        let intruder = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 4), 0))
            .await
            .expect("bind");
        sealed.clear();
        keyed
            .peer_leg
            .protect(&rtp(11, 0x0D0D_0001), &mut sealed)
            .expect("protect");
        intruder
            .send_to(&sealed, keyed.secure.local_addr)
            .await
            .expect("send");
        assert!(
            timeout(
                Duration::from_millis(200),
                keyed.phone_a.recv_from(&mut buffer)
            )
            .await
            .is_err(),
            "a stranger after the hand-back meets the established latch"
        );
    }

    /// Give a held leg back, the actor having learned `learned` while it held it.
    fn give_back(keyed: &KeyedBridge, held: hold::DtlsHeld, learned: SymmetricLatch) {
        let leg = Arc::try_unwrap(held.leg)
            .ok()
            .and_then(|leg| leg.into_inner().ok())
            .expect("one owner");
        give_back_leg(keyed, leg, learned);
    }

    /// Give back `leg`, the key the actor is to resume with.
    fn give_back_leg(keyed: &KeyedBridge, leg: SecureLeg, learned: SymmetricLatch) {
        keyed
            .bridge
            .release(
                keyed.secure.id,
                hold::DtlsGiveBack {
                    leg,
                    plain_endpoint: keyed.plain.id,
                    plain_gate: SourceFilter::Exact(keyed.addr_a.ip()),
                    plain_dst: keyed.addr_a,
                    plain_rtcp: None,
                    next_toward_plain: None,
                    next_toward_secure: None,
                    positions_lost: true,
                    secure_taps: crate::media_pipeline::HeldTaps {
                        latch: learned,
                        ..Default::default()
                    },
                    plain_taps: crate::media_pipeline::HeldTaps::default(),
                    plain_leg: None,
                },
            )
            .expect("released");
    }

    /// Hold `keyed`'s leg and give it back at once.
    fn hold_and_release(keyed: &KeyedBridge, learned: SymmetricLatch) {
        let held = keyed
            .bridge
            .hold(keyed.secure.id, keyed.plain.id, call_target())
            .expect("held");
        assert!(keyed.bridge.take_retained(keyed.secure.id).is_some());
        give_back(keyed, held, learned);
    }

    /// Send one authenticated RTP packet of `ssrc` from `from` to the leg, and whether phone A heard it.
    async fn peer_sends(
        keyed: &mut KeyedBridge,
        from: &UdpSocket,
        sequence: u16,
        ssrc: u32,
    ) -> bool {
        let mut sealed = Vec::new();
        keyed
            .peer_leg
            .protect(&rtp(sequence, ssrc), &mut sealed)
            .expect("protect");
        from.send_to(&sealed, keyed.secure.local_addr)
            .await
            .expect("send");
        let mut buffer = [0u8; 2048];
        timeout(
            Duration::from_millis(300),
            keyed.phone_a.recv_from(&mut buffer),
        )
        .await
        .is_ok()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stream_the_actor_learned_while_holding_is_the_latch_after_the_release() {
        // Held before any RTP reached the bridge: the actor learned the stream and a NAT rebind.
        let mut keyed = keyed_bridge_gated(true).await;
        let rebound: SocketAddr = "127.0.0.3:41000".parse().expect("addr");
        let mut learned = SymmetricLatch::default();
        learned.admit(rebound, Some(0x0B0B_0B0B), 0);
        hold_and_release(&keyed, learned);
        assert_eq!(
            keyed.bridge.latched_source(keyed.secure.id),
            Some(rebound),
            "the bridge resumes the source the actor adopted"
        );
        let destination = keyed
            .bridge
            .destinations
            .get(&keyed.secure.id)
            .map(|entry| entry.subscribe())
            .expect("registered");
        assert_eq!(
            *destination.borrow(),
            Some(rebound),
            "the reply, handshake records included, follows the rebind learned during the hold"
        );
        // A repeated answer before more RTP arrives keeps the stream.
        assert!(keyed.bridge.renegotiate(&keyed.shape.plan(
            &keyed.engine_cert,
            &keyed.peer_cert,
            None
        )));
        assert_eq!(keyed.bridge.latched_source(keyed.secure.id), Some(rebound));
        let stranger = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
            .await
            .expect("bind");
        assert!(
            !peer_sends(&mut keyed, &stranger, 20, 0x0D0D_0001).await,
            "another authenticated transport under a new SSRC does not take the latch"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_leg_that_leaves_ice_relays_latched_after_the_release() {
        // An ICE leg carries no latch; the renegotiation that drops ICE while keeping the
        // association happens while the actor holds the leg.
        let mut keyed = keyed_bridge_with(true, true).await;
        assert!(!keyed.bridge.has_latch(keyed.secure.id));
        let held = keyed
            .bridge
            .hold(keyed.secure.id, keyed.plain.id, call_target())
            .expect("held");
        assert!(keyed.bridge.renegotiate(&keyed.shape.plan(
            &keyed.engine_cert,
            &keyed.peer_cert,
            None
        )));
        assert!(
            keyed.bridge.has_latch(keyed.secure.id),
            "a leg that left ICE is latched by the time it relays again"
        );
        // Put the held leg back as `hold_and_release` would, the actor having learned the stream.
        let addr_b = keyed.shape.addr_b;
        let mut learned = SymmetricLatch::default();
        learned.admit(addr_b, Some(0x0B0B_0B0B), 0);
        assert!(keyed.bridge.take_retained(keyed.secure.id).is_some());
        give_back(&keyed, held, learned);
        assert_eq!(keyed.bridge.latched_source(keyed.secure.id), Some(addr_b));
        let stranger = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
            .await
            .expect("bind");
        assert!(
            !peer_sends(&mut keyed, &stranger, 21, 0x0D0D_0002).await,
            "a second stream from another port of the peer's address is refused"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rebind_that_lands_while_a_repeated_answer_publishes_is_not_overwritten() {
        let mut keyed = keyed_bridge_gated(true).await;
        let origin = keyed.peer_b.clone();
        assert!(peer_sends(&mut keyed, &origin, 30, 0x0B0B_0B0B).await);
        let adopted = origin.local_addr().expect("addr");
        assert_eq!(keyed.bridge.latched_source(keyed.secure.id), Some(adopted));

        // The repeated answer installs the new latch, which keeps the stream's source...
        let plan = keyed.shape.plan(&keyed.engine_cert, &keyed.peer_cert, None);
        let latch = keyed.bridge.install_latch(&plan).expect("relaying leg");
        assert_eq!(latch.adopted(), Some(adopted));
        // ...and before it publishes that, the same stream rebinds and the latch follows it.
        let rebound: SocketAddr = "127.0.0.3:41100".parse().expect("addr");
        assert_eq!(
            keyed
                .bridge
                .admit_to_latch(keyed.secure.id, &latch, rebound, Some(0x0B0B_0B0B), 0),
            latch::Admission::Moved(rebound)
        );
        // The publish of the repeated answer must not put the reply back on the old transport.
        let destination = keyed
            .bridge
            .destinations
            .get(&keyed.secure.id)
            .map(|entry| entry.value().clone())
            .expect("registered");
        latch.publish_adopted();
        assert_eq!(
            *destination.borrow(),
            Some(rebound),
            "the reply follows the latch, which adopted the rebound source"
        );
        assert_eq!(keyed.bridge.latched_source(keyed.secure.id), Some(rebound));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_leg_rekeyed_by_a_new_fingerprint_relays_latched_after_the_release() {
        let mut keyed = keyed_bridge_gated(true).await;
        let held = keyed
            .bridge
            .hold(keyed.secure.id, keyed.plain.id, call_target())
            .expect("held");
        // A new fingerprint is a new association (RFC 8842 §3.1): the actor's leg is registered afresh.
        let rekeyed = DtlsCertificate::generate().expect("cert");
        let plan = keyed.shape.plan(&keyed.engine_cert, &rekeyed, None);
        assert!(!keyed.bridge.renegotiate(&plan));
        keyed.bridge.register_for_pipeline(plan, call_target());
        assert!(
            keyed.bridge.has_latch(keyed.secure.id),
            "a held leg without ICE carries a latch for the release to resume into"
        );
        // The replacement association handshakes for real: the peer now holds the new certificate,
        // and the leg the actor gives back is the one that handshake produced.
        keyed.peer_leg = peer_handshake(
            keyed.peer_b.clone(),
            keyed.secure.local_addr,
            &rekeyed,
            &keyed.engine_cert.fingerprint(),
        )
        .await;
        let mut fresh = None;
        for _ in 0..100 {
            fresh = keyed.bridge.take_retained(keyed.secure.id);
            if fresh.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        drop(held);
        let fresh = Arc::try_unwrap(fresh.expect("the replacement handshake keyed the leg"))
            .ok()
            .and_then(|leg| leg.into_inner().ok())
            .expect("one owner");
        give_back_leg(&keyed, fresh, SymmetricLatch::default());
        let origin = keyed.peer_b.clone();
        assert!(peer_sends(&mut keyed, &origin, 40, 0x0B0B_0B0B).await);
        let stranger = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
            .await
            .expect("bind");
        assert!(
            !peer_sends(&mut keyed, &stranger, 41, 0x0D0D_0003).await,
            "a second stream from another port of the peer's address is refused"
        );
    }

    /// Never drop a teardown signal: a driver that has ended is found by looking at the drivers, so
    /// any number of losses inside one sweep interval is reported, far past what a queue could hold.
    #[tokio::test]
    async fn every_ended_driver_with_a_channel_is_found_however_many_there_are() {
        use crate::floor_channel::{floor_channel, ChannelConfig, FloorScope, FloorSink};
        let bridge = DtlsBridge::new(UdpLoopbackDatapath::new());
        let total = 1100u64;
        for id in 0..total {
            let (_handle, plan) = floor_channel(
                FloorSink {
                    scope: FloorScope::Call(format!("call-{id}")),
                    tag: "leg".into(),
                    events: None,
                    label: "mcptt-floor".into(),
                    data_events: None,
                },
                ChannelConfig::default(),
            );
            bridge.floor_channels.insert(EndpointId(id), plan);
            let ended = tokio::spawn(async {});
            while !ended.is_finished() {
                tokio::task::yield_now().await;
            }
            bridge.sessions.insert(EndpointId(id), ended);
        }
        // One live driver and one finished media leg (no channel) are not losses.
        bridge.sessions.insert(
            EndpointId(total),
            tokio::spawn(std::future::pending::<()>()),
        );
        let (_handle, live_plan) = floor_channel(
            FloorSink {
                scope: FloorScope::Call("live".into()),
                tag: "leg".into(),
                events: None,
                label: "mcptt-floor".into(),
                data_events: None,
            },
            ChannelConfig::default(),
        );
        bridge.floor_channels.insert(EndpointId(total), live_plan);
        let media = tokio::spawn(async {});
        while !media.is_finished() {
            tokio::task::yield_now().await;
        }
        bridge.sessions.insert(EndpointId(total + 1), media);

        let mut lost = bridge.take_lost_associations();
        lost.sort_by_key(|endpoint| endpoint.0);
        assert_eq!(lost, (0..total).map(EndpointId).collect::<Vec<_>>());
        // Until the engine ends them: a loss is state, not an event that can be missed.
        assert_eq!(bridge.take_lost_associations().len(), total as usize);
        bridge.deregister((0..total).map(EndpointId));
        assert!(bridge.take_lost_associations().is_empty());
        bridge
            .sessions
            .iter()
            .for_each(|entry| entry.value().abort());
    }

    fn hand_over_plan(secure: &Endpoint, plain: &Endpoint) -> DtlsCallPlan {
        let peer = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 40000));
        DtlsCallPlan {
            tls_ids: crate::dtls_bridge::SessionTlsIds::default(),
            plain_endpoint: plain.id,
            plain_source: SourceFilter::Any,
            plain_dst: peer,
            secure_endpoint: secure.id,
            secure_source: SourceFilter::Exact(peer.ip()),
            secure_dst: peer,
            secure_local: secure.local_addr,
            certificate: DtlsCertificate::generate().expect("cert"),
            role: DtlsRole::Server,
            peer_fingerprint: DtlsCertificate::generate().expect("cert").fingerprint(),
            gate_on_ice: false,
            latch_off: false,
            ice_validated: None,
            plain_rtcp: None,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pipeline_flow_hands_over_only_once_keyed() {
        // What a join_leg asks before it surrenders the lender: the answer is the one the hand-over
        // itself would give, so a host whose key is not there yet is refused up front.
        let datapath = UdpLoopbackDatapath::new();
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let bridge = DtlsBridge::new(datapath.clone());
        let media = Arc::new(crate::media_pipeline::MediaRegistry::default());
        bridge.register_for_pipeline(
            hand_over_plan(&secure, &plain),
            PipelineTarget::Call {
                media,
                call_id: "call".to_string(),
                party: KeyedParty::SoleParty,
            },
        );
        assert_eq!(
            bridge.hand_over_refusal(secure.id),
            Some("the DTLS handshake has not completed")
        );
        let keyed = match bridge
            .flows
            .get(&secure.id)
            .map(|flow| match &flow.direction {
                Direction::Pipeline { keyed, .. } => keyed.clone(),
                _ => panic!("a pipeline flow"),
            }) {
            Some(keyed) => keyed,
            None => panic!("the flow is registered"),
        };
        keyed.store(true, std::sync::atomic::Ordering::Release);
        assert_eq!(bridge.hand_over_refusal(secure.id), None, "keyed: it goes");
        assert_eq!(
            bridge.hand_over_refusal(plain.id),
            Some("no DTLS flow on the endpoint"),
            "a pipeline flow owns only the secure endpoint"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn media_before_a_pipeline_leg_is_keyed_is_counted_unkeyed_once_and_nothing_else_is() {
        let datapath = UdpLoopbackDatapath::new();
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let bridge = DtlsBridge::new(datapath.clone());
        let media = Arc::new(crate::media_pipeline::MediaRegistry::default());
        bridge.register_for_pipeline(
            hand_over_plan(&secure, &plain),
            PipelineTarget::Call {
                media,
                call_id: "call".to_string(),
                party: KeyedParty::SoleParty,
            },
        );
        let packet = |source: SocketAddr, sequence: u16| RxPacket {
            endpoint: secure.id,
            source,
            arrival: 0,
            data: Bytes::from(rtp(sequence, 0x1234)),
        };
        let peer = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 40000));
        let stranger = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 9), 40000));
        let dropped = || {
            datapath
                .stats(secure.id)
                .map_or(0, |stats| stats.packets_dropped)
        };

        // A stranger is refused by the source gate: dropped, but not for want of a key.
        bridge.handle(packet(stranger, 1)).await;
        assert_eq!(dropped(), 1);
        assert!(
            bridge.drop_reasons(secure.id).is_empty(),
            "the source gate has no reason here"
        );

        // The signalled peer's media before the key: dropped and counted as unkeyed, once.
        bridge.handle(packet(peer, 2)).await;
        assert_eq!(dropped(), 2, "still in the datapath's total");
        assert_eq!(bridge.drop_reasons(secure.id), vec![("unkeyed", 1)]);

        // Keyed: the same peer's media goes to the owner, and the count stands.
        if let Some(flow) = bridge.flows.get(&secure.id) {
            if let Direction::Pipeline { keyed, .. } = &flow.direction {
                keyed.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        bridge.handle(packet(peer, 3)).await;
        assert_eq!(bridge.drop_reasons(secure.id), vec![("unkeyed", 1)]);

        // The breakdown was made with the leg, and goes with the endpoint.
        assert_eq!(bridge.drop_breakdown_count(), 1);
        bridge.deregister([secure.id, plain.id]);
        assert_eq!(bridge.drop_breakdown_count(), 0);
        assert!(bridge.drop_reasons(secure.id).is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pre_key_media_racing_the_deregister_never_leaves_a_drop_breakdown_behind() {
        let datapath = UdpLoopbackDatapath::new();
        let bridge = Arc::new(DtlsBridge::new(datapath.clone()));
        let peer = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 40000));
        for round in 0..200u16 {
            let secure = datapath.alloc_endpoint().await.expect("alloc secure");
            let plain = datapath.alloc_endpoint().await.expect("alloc plain");
            bridge.register_for_pipeline(
                hand_over_plan(&secure, &plain),
                PipelineTarget::Call {
                    media: Arc::new(crate::media_pipeline::MediaRegistry::default()),
                    call_id: format!("call-{round}"),
                    party: KeyedParty::SoleParty,
                },
            );
            // The positive control: a drop before the deregister is counted.
            bridge
                .handle(RxPacket {
                    endpoint: secure.id,
                    source: peer,
                    arrival: 0,
                    data: Bytes::from(rtp(0, 0x1234)),
                })
                .await;
            assert_eq!(bridge.drop_reasons(secure.id), vec![("unkeyed", 1)]);
            // Then pre-key media on another worker while the endpoint is deregistered.
            let flood = {
                let bridge = Arc::clone(&bridge);
                tokio::spawn(async move {
                    for sequence in 1..=50u16 {
                        bridge
                            .handle(RxPacket {
                                endpoint: secure.id,
                                source: peer,
                                arrival: 0,
                                data: Bytes::from(rtp(sequence, 0x1234)),
                            })
                            .await;
                    }
                })
            };
            tokio::task::yield_now().await;
            bridge.deregister([secure.id, plain.id]);
            flood.await.expect("flood");
            datapath.remove_endpoint(secure.id).await;
            datapath.remove_endpoint(plain.id).await;
        }
        assert_eq!(
            bridge.drop_breakdown_count(),
            0,
            "every breakdown went with its endpoint"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_relaying_flow_hands_over_by_the_key_it_holds_and_the_plain_side_never() {
        let datapath = UdpLoopbackDatapath::new();
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let bridge = DtlsBridge::new(datapath.clone());
        bridge.register(hand_over_plan(&secure, &plain));
        assert_eq!(
            bridge.hand_over_refusal(secure.id),
            Some("the DTLS handshake has not completed"),
            "a decrypting flow with no key"
        );
        assert_eq!(
            bridge.hand_over_refusal(plain.id),
            Some("the endpoint faces the plain party, not the DTLS one"),
            "the encrypting direction"
        );
        assert_eq!(
            bridge.hand_over_refusal(EndpointId(u64::MAX)),
            Some("no DTLS flow on the endpoint")
        );
        if let Some(flow) = bridge.flows.get(&secure.id) {
            let key = || siphon_rtp_srtp::sdes::SrtpKeyMaterial::generate().expect("key");
            *flow.secure.lock().expect("lock") = Some(SecureLeg::new(&key(), &key()));
        }
        assert_eq!(bridge.hand_over_refusal(secure.id), None, "keyed: it goes");
    }

    /// What RTCP does across a bridge that renumbers its RTP (RFC 3550 §7.1).
    mod rtcp_tests;
}
