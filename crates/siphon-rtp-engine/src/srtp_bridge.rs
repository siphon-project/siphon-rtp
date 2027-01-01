//! The userspace SRTP bridge — the `Redirect` slow path that terminates SRTP/SRTCP on a secure
//! (`RTP/SAVP`) leg and relays plaintext on the insecure (`RTP/AVP`) leg (Scenario 1: an AMR-WB
//! `RTP/AVP` ↔ `RTP/SAVP` bridge, codec passthrough).
//!
//! Where the datapath `Forward` fast path re-emits a datagram untouched, a secure-bridge call sets
//! **every** leg endpoint to [`FlowAction::Redirect`](siphon_rtp_datapath::FlowAction::Redirect): the
//! redirect dispatcher routes each packet here by [`EndpointId`], and this bridge applies the
//! per-direction crypto and forwards via [`Datapath::send`]. Because `Redirect` bypasses the
//! datapath's signalled-source gate, the bridge re-enforces it (RTPBleed defence,
//! docs/security-and-nat.md §4 layer 2) before doing any crypto.
//!
//! A call carries up to two [`SecureLeg`]s — one per party that negotiated SRTP — and each flow says
//! which of them decrypts what arrives and which encrypts what leaves. A one-sided bridge names a
//! single leg and pays for one transform per datagram: the plain→secure flow `protect`s with it, the
//! secure→plain flow `unprotect`s with it. A **transcrypt** (RFC 4568 SDES on both legs, under two
//! different keys, which is what two SRTP-only desk phones negotiate) names both and runs
//! `unprotect` then `protect` — the payload is never decoded, so any codec crosses, including ones
//! the engine cannot decode. The plaintext in between is a stack buffer that never reaches a socket.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use dashmap::DashMap;
use siphon_rtp_datapath::{
    signalled_peer_moved, Datapath, EndpointId, ObservedRtcp, RxPacket, SourceFilter,
};
use siphon_rtp_srtp::leg::{SecureLeg, SecureLegRollover};

use crate::dtls_bridge::DtlsBridge;
use crate::egress_track::{continue_stream, EgressTrack};
use crate::ingress::{Refusal, RefusalContext, RefusalLog};
use crate::payload_type_retag::RetagTable;
use crate::plain_tap::{BridgeCaptureSender, BridgeHop, PlainTapSender, PlainTaps};
use crate::reply_latch::{ReplyLatch, SymmetricLatch};
use crate::video_injector::{Verdict, VideoInjector};
use crate::x3::X3Taps;

pub(crate) mod hold;

/// The SSRC of an RTP media datagram, or `None` for anything else (RTCP, STUN, DTLS). What the
/// symmetric latch keys a stream on (RFC 3550 §8), shared with the other `Redirect` consumers.
use siphon_rtp_datapath::rtp_media_ssrc;

/// Which of a call's two parties owns the SRTP/SRTCP contexts one side of a bridge flow reaches for.
///
/// A one-sided bridge has a single leg and could leave it implicit, which is what the crypto op used
/// to do. A **transcrypt** cannot: each of its two flows decrypts with one party's contexts and
/// re-encrypts with the *other's*, so "which key" is not derivable from "which direction". Naming the
/// leg per side makes all three shapes one mechanism rather than two ops plus a special case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeLeg {
    /// The near (A, offerer-facing) party's contexts.
    Near,
    /// The far (B, answerer-facing) party's contexts.
    Far,
}

/// One redirected endpoint's plan: how to gate it, which key decrypts what arrives and which
/// encrypts what leaves, and where to forward.
///
/// The three shapes this expresses, all as the same two fields:
/// - **plain → secure** (`Srtp` toward B): `ingress_leg: None`, `egress_leg: Some(Far)`;
/// - **secure → plain** (`SrtpOfferer`, A's endpoint): `ingress_leg: Some(Near)`, `egress_leg: None`;
/// - **transcrypt** (both parties SDES, A's endpoint): `ingress_leg: Some(Near)`,
///   `egress_leg: Some(Far)` — the plaintext exists only as an intermediate buffer inside
///   [`SrtpBridge::handle`] and never reaches a socket.
#[derive(Debug, Clone, Copy)]
pub struct BridgeFlowPlan {
    /// The redirected endpoint this flow handles ingress for.
    pub endpoint: EndpointId,
    /// Decrypt each accepted datagram with this party's leg; `None` when the ingress is plaintext.
    pub ingress_leg: Option<BridgeLeg>,
    /// Encrypt each forwarded datagram with this party's leg; `None` when the egress is plaintext.
    pub egress_leg: Option<BridgeLeg>,
    /// Signalled-source gate — only this source may drive the flow (RTPBleed defence).
    pub accepted_source: SourceFilter,
    /// Whether this endpoint's accepted ingress may re-point the reply at the source the peer's
    /// media actually arrives from (symmetric RTP, docs/security-and-nat.md §4 layer 3).
    ///
    /// `false` on a leg whose transport an RFC 8445 agent owns: there an authenticated connectivity
    /// check is the only thing that may move the destination (§4 layer 4), which is the same posture
    /// the datapath takes by installing `LatchPolicy::Off` on an ICE leg.
    pub latch: bool,
    /// The endpoint to transmit the transformed datagram from (the peer-facing socket).
    pub out_endpoint: EndpointId,
    /// Where to transmit it: the peer's *negotiated* address, used until its own flow latches and
    /// learns where its media really comes from.
    pub out_dst: SocketAddr,
    /// For a flow on a separate RTCP port: the RTP endpoint of the same direction, whose stream the
    /// RTCP describes (RFC 3550 §11). The RTCP is translated by what that flow does to the RTP
    /// (RFC 3550 §7.1), so the two share one record of it. `None` on an RTP endpoint, and on an
    /// endpoint that carries both (rtcp-mux, RFC 5761).
    pub rtcp_of: Option<EndpointId>,
}

/// A whole call's bridge plan: whichever parties are secure, and its 2 (muxed) or 4 endpoint flows.
///
/// At least one leg is always present — a bridge with neither is a plain relay, which belongs on the
/// datapath's `Forward` fast path, not here. Both are present exactly for a transcrypt.
pub struct BridgeCallPlan {
    /// The near (A) party's SRTP/SRTCP contexts, when A is the secure side.
    pub near_leg: Option<SecureLeg>,
    /// The far (B) party's contexts, when B is the secure side.
    pub far_leg: Option<SecureLeg>,
    /// One flow per redirected endpoint (near.rtp/far.rtp, plus the RTCP pair when not muxed).
    pub flows: Vec<BridgeFlowPlan>,
}

/// One side of an installed flow's key: which party owns it, and that party's shared contexts. The
/// party is kept beside the handle because the handle alone cannot say whose key it is, and the HA
/// export ([`SrtpBridge::flow_plans`]) has to reproduce the plan it was built from.
#[derive(Clone)]
struct FlowLeg {
    party: BridgeLeg,
    leg: Arc<Mutex<SecureLeg>>,
}

/// An installed bridge flow: a plan with its leg references resolved to the call's shared handles.
struct Flow {
    accepted_source: SourceFilter,
    /// This endpoint's symmetric-RTP latch, shared with [`crate::media_pipeline`] and the WS bridge
    /// through [`SymmetricLatch`] so the userspace `Redirect` paths cannot drift on what counts as a
    /// genuine NAT rebind and what counts as a hijack spray. `None` on an ICE-managed leg.
    latch: Option<Arc<Mutex<SymmetricLatch>>>,
    out_endpoint: EndpointId,
    out_dst: SocketAddr,
    /// The RTP endpoint this separate-port RTCP flow describes; see [`BridgeFlowPlan::rtcp_of`].
    rtcp_of: Option<EndpointId>,
    /// Decrypts this endpoint's ingress; `None` when it arrives in the clear.
    ingress_leg: Option<FlowLeg>,
    /// The identity of the key the ingress leg opened under when this flow was registered
    /// ([`SecureLeg::inbound_key_identity`]), which a later registration compares to tell a re-answer
    /// that re-keyed the peer from one that repeated its key.
    ingress_key: Option<u64>,
    /// Encrypts what is forwarded; `None` when it leaves in the clear.
    egress_leg: Option<FlowLeg>,
    /// Lawful-interception content tap for this endpoint's ingress (ETSI TS 103 221-2 X3).
    ///
    /// A crypto bridge never reaches the media pipeline, so without this a **same-codec WebRTC or
    /// SDES call would be silently uninterceptable** — and that is the ordinary app-client shape,
    /// not a corner case. The tap fires on the plaintext between the two transforms, which is also
    /// after the authentication decision: a failed `unprotect` returns before it. On a transcrypt
    /// that intermediate is the *only* plaintext there is, so the tap is what keeps a
    /// secure-to-secure call interceptable at all.
    x3: X3Taps,
    /// Which refusals this flow has already logged at `warn`, so the operator hears about each once
    /// per negotiation rather than 50 times a second. Every refused datagram is still counted in the
    /// endpoint's `packets_dropped`.
    refusals: Arc<RefusalLog>,
    /// The taps on this endpoint's plaintext RTP ([`SrtpBridge::add_plain_tap`]). The bridge never
    /// decodes, so a tee or a decoded recording on a bridged call decodes its copy in its own task.
    plain_taps: PlainTaps,
    /// The first-IDR injector of a far-to-caller video flow on an `answer_local` call
    /// ([`crate::video_injector`]), while it is armed. Plain/plain flows only.
    injector: Option<Arc<VideoInjector>>,
    /// What this flow forwards toward its peer last, so a hold in the decoding actor and the release
    /// that follows continue one RTP stream (`crate::egress_track`, RFC 3711 §3.3.1).
    track: Arc<EgressTrack>,
    /// The payload types this flow's receiver expects, where they differ from the sender's
    /// (RFC 3264 §8.3.2). Applied to the plaintext between the two transforms; the taps above see the
    /// sender's own numbering.
    payload_type_map: RetagTable,
}

/// The bridge registry: redirected endpoint → its `Flow`. Shared (`Arc`) between the control path
/// (which registers/deregisters per call) and the redirect dispatcher (which calls [`Self::handle`]).
///
/// It also owns the sibling [`DtlsBridge`] (the DTLS-SRTP `Redirect` path). Both terminate a secure
/// leg on the redirect stream, so the dispatcher routes through this one entry point: [`Self::owns`],
/// [`Self::handle`], and [`Self::deregister`] cover DTLS endpoints too, keeping the dispatcher (and its
/// many call sites) unchanged. Reach the DTLS bridge directly for registration via [`Self::dtls`].
pub struct SrtpBridge<D: Datapath> {
    datapath: D,
    flows: DashMap<EndpointId, Flow>,
    /// Where each redirected endpoint's peer actually sends from, learned from that endpoint's
    /// accepted, authenticated ingress.
    ///
    /// Read when forwarding *out of* an endpoint — the same indirection the datapath's `Forward`
    /// path uses (`udp.rs`: "prefer its latched source (symmetric RTP) over its configured
    /// destination"), so the bridge honours the contract `docs/cookbook/nat.md` states for every
    /// leg rather than only for the ones that never reach userspace.
    ///
    /// Keeping it here rather than on the `Flow` is what makes the cross-flow read trivial: a
    /// packet arriving at A is forwarded out of B, and the address wanted is the one *B's* flow
    /// learned. It is also stronger here than on the plain path: an entry is only written after the
    /// SRTP `unprotect` above it succeeded, so on a secure leg a source that cannot produce a packet
    /// authenticating under that party's key can never move it.
    latched: DashMap<EndpointId, SocketAddr>,
    /// The pair ICE validated on each endpoint an RFC 8445 agent or responder gates, read when
    /// forwarding *out of* that endpoint: the same seam the DTLS bridge follows
    /// ([`Datapath::watch_ice_validated`]). An endpoint listed here never latches to its media, and
    /// sends only to the pair a check validated (§12.1.1), never to the signalled address: while no
    /// pair is validated the datagram is dropped. Written by [`Self::register_shared`], dropped with
    /// the flow.
    ice_paths: DashMap<EndpointId, tokio::sync::watch::Receiver<Option<SocketAddr>>>,
    dtls: Arc<DtlsBridge<D>>,
    /// Buffers the crypto transforms write into, reused from one datagram to the next.
    scratch: ScratchPool,
}

/// The two buffers one datagram's transforms use: what the ingress side decrypts into and what the
/// egress side encrypts into.
#[derive(Default)]
pub(crate) struct Scratch {
    pub(crate) decrypted: Vec<u8>,
    pub(crate) sealed: Vec<u8>,
    /// The parameter-set packets a [`VideoInjector`] puts ahead of a datagram.
    pub(crate) injected: Vec<u8>,
    /// A datagram renumbered to continue a stream a hold interrupted ([`crate::egress_track`]).
    pub(crate) rewritten: Vec<u8>,
    /// A datagram carried on the payload type its receiver expects (RFC 3264 §8.3.2).
    pub(crate) retagged: Vec<u8>,
}

/// A few [`Scratch`]es, so a datagram takes one for its life and gives it back, whatever way it
/// leaves `handle`. A pool, not one shared buffer, because `handle` awaits its send while it holds
/// the plaintext, so datagrams of different flows can overlap.
#[derive(Default)]
pub(crate) struct ScratchPool(Mutex<Vec<Scratch>>);

/// A [`Scratch`] on loan from its pool; it returns, emptied, when dropped.
pub(crate) struct ScratchLoan<'a> {
    pool: &'a ScratchPool,
    scratch: Scratch,
}

impl ScratchPool {
    pub(crate) fn take(&self) -> ScratchLoan<'_> {
        let scratch = self.0.lock().ok().and_then(|mut pool| pool.pop());
        ScratchLoan {
            pool: self,
            scratch: scratch.unwrap_or_default(),
        }
    }
}

impl std::ops::Deref for ScratchLoan<'_> {
    type Target = Scratch;
    fn deref(&self) -> &Scratch {
        &self.scratch
    }
}

impl std::ops::DerefMut for ScratchLoan<'_> {
    fn deref_mut(&mut self) -> &mut Scratch {
        &mut self.scratch
    }
}

impl Drop for ScratchLoan<'_> {
    fn drop(&mut self) {
        let mut scratch = std::mem::take(&mut self.scratch);
        scratch.decrypted.clear();
        scratch.sealed.clear();
        scratch.injected.clear();
        scratch.rewritten.clear();
        if let Ok(mut pool) = self.pool.0.lock() {
            pool.push(scratch);
        }
    }
}

impl<D: Datapath + Clone + 'static> SrtpBridge<D> {
    /// Create an empty bridge over `datapath` (a clone of the engine's datapath, used to transmit).
    #[must_use]
    pub fn new(datapath: D) -> Self {
        Self {
            dtls: Arc::new(DtlsBridge::new(datapath.clone())),
            datapath,
            flows: DashMap::new(),
            latched: DashMap::new(),
            ice_paths: DashMap::new(),
            scratch: ScratchPool::default(),
        }
    }

    /// The sibling DTLS-SRTP bridge, for the control path to register/query DTLS legs.
    #[must_use]
    pub fn dtls(&self) -> Arc<DtlsBridge<D>> {
        self.dtls.clone()
    }

    /// Register a call's bridge flows over whichever of its two [`SecureLeg`]s the plan carries. The
    /// caller installs `FlowAction::Redirect` on each endpoint and tears them down on delete via
    /// [`Self::deregister`].
    ///
    /// A flow naming a leg the plan does not carry would be installed with that side unkeyed, which
    /// means forwarding a peer's ciphertext onward verbatim or putting the other party's plaintext on
    /// a wire that negotiated encryption. Rather than install it that way, the whole call is rejected
    /// with an `error!` and **no** flow is installed: the endpoints then belong to nobody, the
    /// dispatcher finds no owner and the datagrams are dropped. Fail closed, and loudly — a partially
    /// installed bridge is worse than an absent one.
    pub fn register(&self, plan: BridgeCallPlan) {
        self.register_shared(hold::SharedBridgePlan {
            near_leg: plan.near_leg.map(|leg| Arc::new(Mutex::new(leg))),
            far_leg: plan.far_leg.map(|leg| Arc::new(Mutex::new(leg))),
            flows: plan.flows,
            carried: Vec::new(),
        });
    }

    /// [`Self::register`] over legs that already exist as shared handles, which is how a call comes
    /// back from the decoding actor holding the very `SecureLeg`s it left with.
    pub(crate) fn register_shared(&self, plan: hold::SharedBridgePlan) {
        let (near, far) = (plan.near_leg, plan.far_leg);
        let resolve = |which: Option<BridgeLeg>| match which {
            None => Ok(None),
            Some(party) => {
                let handle = match party {
                    BridgeLeg::Near => near.clone(),
                    BridgeLeg::Far => far.clone(),
                };
                handle.map(|leg| Some(FlowLeg { party, leg })).ok_or(party)
            }
        };
        let mut resolved = Vec::with_capacity(plan.flows.len());
        for flow in plan.flows {
            let (Ok(ingress_leg), Ok(egress_leg)) =
                (resolve(flow.ingress_leg), resolve(flow.egress_leg))
            else {
                tracing::error!(
                    endpoint = ?flow.endpoint,
                    "bridge flow names a secure leg the call plan does not carry; \
                     refusing to install the call's flows"
                );
                return;
            };
            resolved.push((flow.endpoint, ingress_leg, egress_leg, flow));
        }
        // A re-registration that moves a peer (a re-answer from another transport) makes the source
        // that peer's endpoint latched stale: it would keep steering the reply to the replaced party
        // until the new one happened to send. Decided against the outgoing flows, applied once the
        // new ones are in place, by the same rules the datapath's `Forward` reinstall follows
        // (docs/security-and-nat.md §4 layer 3, "re-answer").
        let mut stale = Vec::new();
        // The transport each moved peer was latched on: its old socket can keep sending after the
        // move, so the endpoint's fresh latch is built refusing exactly that source until it latches
        // again or the bar's window has passed (docs/security-and-nat.md §4 layer 3, "superseded").
        let mut superseded = std::collections::HashMap::new();
        // Whether the key `endpoint`'s ingress opens under is the one it was registered with: the
        // transport a move barred authenticated under that key, so under a new key its stragglers
        // cannot authenticate, and what does is the party itself, from whatever address
        // (RFC 3711 §3.3). A bar is kept only while the key is.
        let key_kept = |endpoint: EndpointId, ingress: &Option<FlowLeg>| {
            self.flows.get(&endpoint).is_some_and(|previous| {
                previous.ingress_key == ingress.as_ref().map(Self::ingress_identity)
            })
        };
        // The moment those bars are set, from which their window runs (`SUPERSEDED_BAR_MICROS`).
        let barred_at = self.datapath.now_micros();
        for (endpoint, _, _, flow) in &resolved {
            if self
                .latched
                .get(endpoint)
                .is_some_and(|latched| !flow.accepted_source.accepts(latched.ip()))
            {
                stale.push(*endpoint);
            }
            let signalled_before = self.flows.get(endpoint).and_then(|previous| {
                (previous.out_endpoint == flow.out_endpoint
                    && signalled_peer_moved(Some(previous.out_dst), Some(flow.out_dst)))
                .then_some(previous.out_dst)
            });
            if let Some(signalled_before) = signalled_before {
                stale.push(flow.out_endpoint);
                let peer_key_kept = resolved
                    .iter()
                    .find(|(candidate, ..)| *candidate == flow.out_endpoint)
                    .is_none_or(|(candidate, ingress, ..)| key_kept(*candidate, ingress));
                // The latched source, else the bar an earlier move left (deadline kept), else the
                // destination signalled before: the replaced socket still authenticates under the
                // kept key and would take the empty latch (docs/security-and-nat.md §4 layer 3,
                // "superseded"; the rule of `siphon_rtp_datapath::superseded_transport`).
                let latched = self.latched.get(&flow.out_endpoint).map(|old| *old);
                let base = match latched {
                    Some(_) => SymmetricLatch::default(),
                    None => self
                        .flows
                        .get(&flow.out_endpoint)
                        .and_then(|previous| {
                            previous.latch.as_ref()?.lock().ok().map(|l| l.clone())
                        })
                        .unwrap_or_default(),
                };
                let fresh = base.after_move(
                    latched.or(Some(signalled_before)),
                    Some(flow.out_dst),
                    barred_at,
                );
                if peer_key_kept && fresh.superseded().is_some() {
                    superseded.insert(flow.out_endpoint, fresh);
                }
            }
        }
        // A second registration before the moved peer sent anything: the bar the first one built
        // is pending on the latch it installed, and a fresh latch would lose it. Carried until a
        // source latches, as `SymmetricLatch` lifts it, and lifted early only by the party moving
        // back to the barred address itself or by a new key (RFC 3550 §8; docs/security-and-nat.md
        // §4 layer 3, "superseded").
        // The stream a latch learned, carried into the fresh latch of a registration that neither moves
        // the peer, nor takes its source out of the gate, nor changes the key it authenticates under:
        // a fresh empty latch would adopt whoever sends first after a repeated answer, a stranger
        // included (RFC 3550 §8; docs/security-and-nat.md §4 layer 3). A new key opens nothing the
        // old transport sent, so what authenticates is the party, and it latches afresh.
        let mut learned = std::collections::HashMap::new();
        for (endpoint, ingress_leg, _, _) in &resolved {
            if stale.contains(endpoint) || superseded.contains_key(endpoint) {
                continue;
            }
            let previous = self.flows.get(endpoint).and_then(|previous| {
                let latch = previous.latch.as_ref()?.lock().ok()?.clone();
                latch.ssrc().is_some().then_some(latch)
            });
            if let Some(latch) = previous.filter(|_| key_kept(*endpoint, ingress_leg)) {
                learned.insert(*endpoint, latch);
            }
        }
        for (endpoint, ingress_leg, _, _) in &resolved {
            if superseded.contains_key(endpoint) {
                continue;
            }
            let peer_now = resolved
                .iter()
                .find(|(_, _, _, candidate)| candidate.out_endpoint == *endpoint)
                .map(|(_, _, _, candidate)| candidate.out_dst);
            // Carried with the deadline it was set with, so a repeated registration never re-arms
            // the window (`SymmetricLatch::after_move`).
            let pending = self.flows.get(endpoint).and_then(|previous| {
                let latch = previous.latch.as_ref()?.lock().ok()?;
                latch
                    .superseded()
                    .map(|_| latch.after_move(None, peer_now, barred_at))
            });
            if let Some(carried) = pending.filter(|carried| carried.superseded().is_some()) {
                if key_kept(*endpoint, ingress_leg) {
                    superseded.insert(*endpoint, carried);
                }
            }
        }
        // RFC 8445 §12.1.1, §8.1.1: an endpoint a check gates sends only to the pair it validated, and
        // the bridge never learns a source from its media there (docs/security-and-nat.md §4 layer 4).
        // Decided from the datapath at registration, so a flow rebuilt by a hold's release, a
        // renegotiation or a re-key follows the pair exactly as the first one did.
        for (endpoint, ..) in &resolved {
            match self.datapath.watch_ice_validated(*endpoint) {
                Some(validated) => {
                    self.ice_paths.insert(*endpoint, validated);
                    self.latched.remove(endpoint);
                }
                None => {
                    self.ice_paths.remove(endpoint);
                }
            }
        }
        for (endpoint, ingress_leg, egress_leg, flow) in resolved {
            // A renegotiation re-registers a live call's flows. Whatever is listening to the call
            // was attached to the call, not to one negotiation of it, so its taps move to the
            // rebuilt flow: a hold re-INVITE must not silently end a recording, and above all not a
            // lawful interception, which would go on reporting itself attached while delivering
            // nothing.
            let (x3, plain_taps) = self
                .flows
                .get(&endpoint)
                .map(|previous| (previous.x3.clone(), previous.plain_taps.clone()))
                .unwrap_or_default();
            // What a hold carried over, which is newer than anything a replaced flow still holds.
            let carried = plan
                .carried
                .iter()
                .find(|carried| carried.endpoint == endpoint);
            let (x3, plain_taps) = carried.map_or((x3, plain_taps), |carried| {
                (carried.taps.x3.clone(), carried.taps.plain.clone())
            });
            // The record of what the flow forwarded, and the offset a release left on it, belongs to
            // the stream under one key (RFC 3711 §3.3.1): a re-registration that keeps the key keeps
            // it, and a new key starts a new stream.
            let kept_track = self.flows.get(&endpoint).and_then(|previous| {
                let same_key = match (&previous.egress_leg, &egress_leg) {
                    (Some(old), Some(new)) => Arc::ptr_eq(&old.leg, &new.leg),
                    (None, None) => true,
                    _ => false,
                };
                same_key.then(|| previous.track.clone())
            });
            // RFC 3550 §6.4.1: the receiver reads one SSRC through a hold and through a new key, so
            // the totals its Sender Reports had shown go on to the track that starts here.
            let totals = match carried {
                Some(carried) => Some(carried.taps.sender_totals.clone()),
                None if kept_track.is_none() => self
                    .flows
                    .get(&endpoint)
                    .map(|previous| previous.track.sender_totals().before_a_restart()),
                None => None,
            };
            let track = match carried {
                Some(carried) if carried.awaiting => Arc::new(EgressTrack::awaiting()),
                Some(carried) => Arc::new(EgressTrack::continuing(carried.resume)),
                None => kept_track.unwrap_or_default(),
            };
            if let Some(totals) = &totals {
                track.adopt_sender_totals(totals);
            }
            // A flow that feeds an SRTP leg renumbers a stream whose sequence restarts or jumps.
            if egress_leg.is_some() {
                track.guard();
            }
            self.flows.insert(
                endpoint,
                Flow {
                    accepted_source: flow.accepted_source,
                    // A fresh latch per registration: a renegotiation re-points the leg, and
                    // carrying the old latch would keep replying to the pre-renegotiation source
                    // until the peer's next packet happened to re-latch it.
                    latch: (flow.latch && !self.ice_paths.contains_key(&endpoint)).then(|| {
                        Arc::new(Mutex::new(match carried {
                            Some(carried) => carried.taps.latch.clone(),
                            None => superseded.get(&endpoint).map_or_else(
                                || learned.get(&endpoint).cloned().unwrap_or_default(),
                                Clone::clone,
                            ),
                        }))
                    }),
                    out_endpoint: flow.out_endpoint,
                    out_dst: flow.out_dst,
                    ingress_key: ingress_leg.as_ref().map(Self::ingress_identity),
                    rtcp_of: flow.rtcp_of,
                    ingress_leg,
                    egress_leg,
                    x3,
                    refusals: Arc::new(RefusalLog::default()),
                    plain_taps,
                    injector: None,
                    track,
                    payload_type_map: RetagTable::default(),
                },
            );
        }
        for endpoint in stale {
            self.latched.remove(&endpoint);
        }
    }

    /// The key identity of a flow's ingress leg ([`SecureLeg::inbound_key_identity`]).
    fn ingress_identity(leg: &FlowLeg) -> u64 {
        leg.leg
            .lock()
            .map_or(0, |guard| guard.inbound_key_identity())
    }

    /// Put a first-IDR injector on `endpoint`'s registered flow, so everything the flow relays passes
    /// through it until it settles. Call it after [`Self::register`] and before the endpoint is
    /// redirected, so not one packet is relayed ahead of it. Returns whether the flow exists.
    pub fn attach_video_injector(
        &self,
        endpoint: EndpointId,
        injector: Arc<VideoInjector>,
    ) -> bool {
        let Some(mut flow) = self.flows.get_mut(&endpoint) else {
            return false;
        };
        flow.injector = Some(injector);
        true
    }

    /// Drop the flows for `endpoints` (a call's endpoints) — the bridge half of call teardown. Also
    /// deregisters any DTLS-bridge flows for the same endpoints (aborting their handshake tasks).
    pub fn deregister(&self, endpoints: impl IntoIterator<Item = EndpointId>) {
        let endpoints: Vec<EndpointId> = endpoints.into_iter().collect();
        for endpoint in &endpoints {
            self.flows.remove(endpoint);
            // The learned source outlives nothing: a re-used endpoint id must start from its own
            // signalled address, never from what the previous call's peer happened to send from.
            self.latched.remove(endpoint);
            self.ice_paths.remove(endpoint);
        }
        self.dtls.deregister(endpoints);
    }

    /// Where `endpoint`'s peer is actually sending from, once its symmetric-RTP latch has adopted a
    /// source. `None` before the first accepted packet, on an ICE-managed leg, and on a leg whose
    /// peer sends from exactly the address it signalled — in every one of those the signalled
    /// address is what the reply used, so a caller falls back to it.
    ///
    /// Exists for the call record: a leg reported at its signalled address while its media is
    /// crossing somewhere else is precisely what made the wrong-destination fault invisible from the
    /// engine's own output, and took a host capture to see.
    #[must_use]
    pub fn latched_source(&self, endpoint: EndpointId) -> Option<SocketAddr> {
        self.latched.get(&endpoint).map(|latched| *latched)
    }

    /// Endpoints with a registered bridge flow. A read-only leak probe: it drains to zero once every
    /// secure call has been deregistered, which the loadgen soak asserts after its drain.
    #[must_use]
    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    /// Endpoints with a latched source address. Drains with the flows, like [`Self::flow_count`].
    #[must_use]
    pub fn latched_count(&self) -> usize {
        self.latched.len()
    }

    /// `endpoint` no longer runs ICE: a flow drawn open for the pair a check validated is narrowed to
    /// the address its peer signalled (the out address of the flow that sends toward it), and stops
    /// following a pair. A later registration draws the gate afresh.
    pub(crate) fn ice_disarmed(&self, endpoint: EndpointId) {
        if self.ice_paths.remove(&endpoint).is_none() {
            return;
        }
        let signalled = self
            .flows
            .iter()
            .find(|flow| flow.out_endpoint == endpoint)
            .map(|flow| flow.out_dst);
        if let Some(mut flow) = self.flows.get_mut(&endpoint) {
            flow.accepted_source =
                signalled.map_or(SourceFilter::Closed, |addr| SourceFilter::Exact(addr.ip()));
        }
    }

    /// Endpoints whose egress follows a validated ICE pair. Drains with the flows, like
    /// [`Self::flow_count`].
    #[must_use]
    pub fn ice_path_count(&self) -> usize {
        self.ice_paths.len()
    }

    /// The shared SRTP contexts of `party` as `endpoint`'s flow holds them, on either side of it. What
    /// a caller handing that party's leg to another owner reads before it deregisters the flows, so
    /// the leg moves with its rollover and replay state rather than restarting (RFC 3711 §3.3.1).
    #[must_use]
    pub fn party_leg(
        &self,
        endpoint: EndpointId,
        party: BridgeLeg,
    ) -> Option<Arc<Mutex<SecureLeg>>> {
        let flow = self.flows.get(&endpoint)?;
        let leg = [flow.ingress_leg.as_ref(), flow.egress_leg.as_ref()]
            .into_iter()
            .flatten()
            .find(|side| side.party == party)
            .map(|side| side.leg.clone());
        leg
    }

    /// The signalled-source gate installed on `endpoint`'s flow.
    #[must_use]
    pub fn accepted_source(&self, endpoint: EndpointId) -> Option<SourceFilter> {
        self.flows.get(&endpoint).map(|flow| flow.accepted_source)
    }

    /// The SSRC of the stream `endpoint`'s symmetric latch adopted from its peer — the stream this
    /// bridge has been relaying out of the *other* endpoint. `None` before a packet latched, on an
    /// ICE-managed leg (no latch) and for a poisoned lock.
    #[must_use]
    pub fn latched_ssrc(&self, endpoint: EndpointId) -> Option<u32> {
        let flow = self.flows.get(&endpoint)?;
        let latch = flow.latch.as_ref()?;
        let guard = latch.lock().ok()?;
        guard.ssrc()
    }

    /// Whether this (or the sibling DTLS) bridge owns `endpoint` — the dispatcher's routing predicate.
    #[must_use]
    pub fn owns(&self, endpoint: EndpointId) -> bool {
        self.flows.contains_key(&endpoint) || self.dtls.owns(endpoint)
    }

    /// Export a **one-sided** bridge's single secure-leg rollover for an HA checkpoint, reached via
    /// any one of its endpoints: on such a call every flow references that one leg, from whichever
    /// side faces the secure peer, so taking the ingress leg or else the egress one always finds it.
    /// `None` if the endpoint is not bridged, carries no leg, or the mutex is poisoned.
    ///
    /// Deliberately *not* for a transcrypt, where the two sides are different parties and this would
    /// silently pick one. `checkpoint` refuses a transcrypt call before reaching here; a
    /// renegotiation wants both and uses [`Self::rollover_snapshots`].
    #[must_use]
    pub fn rollover_snapshot(&self, endpoint: EndpointId) -> Option<SecureLegRollover> {
        let flow = self.flows.get(&endpoint)?;
        let side = flow
            .ingress_leg
            .clone()
            .or_else(|| flow.egress_leg.clone())?;
        let guard = side.leg.lock().ok()?;
        Some(guard.rollover_snapshot())
    }

    /// Both of a call's secure-leg rollovers as `(near, far)`, reached through its **near** (A-facing)
    /// RTP endpoint — what a renegotiation seeds the rebuilt legs with so neither restarts its counter
    /// at 0 while the peer's keeps counting (RFC 3711 §3.3.1).
    ///
    /// That one flow names both parties whichever shape the call is, because it faces A on ingress and
    /// B on egress: its `ingress_leg` is A's contexts (`SrtpOfferer`, transcrypt) or absent (A plain),
    /// and its `egress_leg` is B's (`Srtp`, transcrypt) or absent (B plain). Either element is `None`
    /// for a party that is not secure, for an unbridged endpoint, or for a poisoned mutex — a caller
    /// seeds only what it gets back.
    #[must_use]
    pub fn rollover_snapshots(
        &self,
        near_endpoint: EndpointId,
    ) -> (Option<SecureLegRollover>, Option<SecureLegRollover>) {
        let Some(flow) = self.flows.get(&near_endpoint) else {
            return (None, None);
        };
        let snapshot = |side: Option<&FlowLeg>| Some(side?.leg.lock().ok()?.rollover_snapshot());
        (
            snapshot(flow.ingress_leg.as_ref()),
            snapshot(flow.egress_leg.as_ref()),
        )
    }

    /// Export the installed bridge flow plans for a call's `endpoints` (which side carries which
    /// party's key / source-gate / destination), so an HA restore can reinstall them verbatim.
    /// Entries follow `endpoints`; an endpoint the bridge does not own is skipped.
    #[must_use]
    pub fn flow_plans(&self, endpoints: &[EndpointId]) -> Vec<BridgeFlowPlan> {
        endpoints
            .iter()
            .filter_map(|endpoint| {
                self.flows.get(endpoint).map(|flow| BridgeFlowPlan {
                    endpoint: *endpoint,
                    ingress_leg: flow.ingress_leg.as_ref().map(|side| side.party),
                    egress_leg: flow.egress_leg.as_ref().map(|side| side.party),
                    accepted_source: flow.accepted_source,
                    latch: flow.latch.is_some(),
                    out_endpoint: flow.out_endpoint,
                    out_dst: flow.out_dst,
                    rtcp_of: flow.rtcp_of,
                })
            })
            .collect()
    }

    /// Install the lawful-interception content taps (one per delivery on the call) on one bridged
    /// endpoint's ingress, replacing any set already there. Returns whether the endpoint is bridged here; a DTLS endpoint is delegated
    /// to the sibling bridge.
    ///
    /// The caller decides which endpoint gets which tap, because only it knows which leg the warrant
    /// names — the direction on a PDU is target-relative, and the bridge's own keying says which
    /// sides are encrypted, not which party is the target.
    pub fn set_x3_tap(&self, endpoint: EndpointId, taps: impl Into<X3Taps>) -> bool {
        let taps = taps.into();
        if let Some(mut flow) = self.flows.get_mut(&endpoint) {
            flow.x3 = taps;
            return true;
        }
        self.dtls.set_x3_tap(endpoint, taps)
    }

    /// Remove the lawful-interception tap from one bridged endpoint. Idempotent.
    pub fn clear_x3_tap(&self, endpoint: EndpointId) {
        if let Some(mut flow) = self.flows.get_mut(&endpoint) {
            flow.x3 = X3Taps::default();
        }
        self.dtls.clear_x3_tap(endpoint);
    }

    /// Set the payload types one bridged endpoint's receiver expects, as `(number the sender uses,
    /// number the receiver expects)`; empty clears it (RFC 3264 §8.3.2). Whichever bridge, SDES or
    /// DTLS, owns the endpoint takes it. Returns whether one did.
    pub fn set_payload_type_map(&self, endpoint: EndpointId, entries: &[(u8, u8)]) -> bool {
        if let Some(mut flow) = self.flows.get_mut(&endpoint) {
            flow.payload_type_map = RetagTable::new(entries);
            return true;
        }
        self.dtls.set_payload_type_map(endpoint, entries)
    }

    /// Feed the pcap capture from one bridged endpoint's flow, or stop feeding it: every plaintext
    /// datagram the endpoint's peer sends (RTP and RTCP) and every one the flow sends on, with the
    /// address it really went to. Whichever bridge owns the endpoint takes it. Returns whether one did.
    pub fn set_capture(&self, endpoint: EndpointId, sender: Option<BridgeCaptureSender>) -> bool {
        if let Some(mut flow) = self.flows.get_mut(&endpoint) {
            flow.plain_taps.set_capture(sender);
            return true;
        }
        self.dtls.set_capture(endpoint, sender)
    }

    /// Add a tap labelled `tag` on one bridged endpoint: every plaintext RTP datagram the endpoint's
    /// peer sends, after its crypto, is offered to it. Whichever bridge — SDES or DTLS — owns the
    /// endpoint takes it. Returns whether one did.
    ///
    /// Taps are keyed by tag so that a tee and a recording on the same leg coexist, and each is
    /// removed by its own tag without touching the other.
    pub fn add_plain_tap(&self, endpoint: EndpointId, tag: &str, tap: PlainTapSender) -> bool {
        if let Some(mut flow) = self.flows.get_mut(&endpoint) {
            flow.plain_taps.add(tag, tap);
            return true;
        }
        self.dtls.add_plain_tap(endpoint, tag, tap)
    }

    /// Remove the tap labelled `tag` from one bridged endpoint. Idempotent.
    pub fn remove_plain_tap(&self, endpoint: EndpointId, tag: &str) {
        if let Some(mut flow) = self.flows.get_mut(&endpoint) {
            flow.plain_taps.remove(tag);
            return;
        }
        self.dtls.remove_plain_tap(endpoint, tag);
    }

    /// The tags of the plaintext taps one bridged endpoint carries, on whichever bridge owns it.
    #[cfg(test)]
    pub(crate) fn plain_tap_tags(&self, endpoint: EndpointId) -> Vec<String> {
        match self.flows.get(&endpoint) {
            Some(flow) => flow.plain_taps.tags(),
            None => self.dtls.plain_tap_tags(endpoint),
        }
    }

    /// The records of what a flow relaying RTCP does to RTP, for translating it (RFC 3550 §7.1): the
    /// one of the stream the RTCP's sender sends (`track`, or the RTP flow's when the RTCP has a port
    /// of its own) and the one of the stream going the other way, which it reports on.
    fn rtcp_tracks(
        &self,
        track: &Arc<EgressTrack>,
        rtcp_of: Option<EndpointId>,
        out_endpoint: EndpointId,
    ) -> (Arc<EgressTrack>, Option<Arc<EgressTrack>>) {
        let (forward, toward) = rtcp_of
            .and_then(|media| {
                self.flows
                    .get(&media)
                    .map(|flow| (flow.track.clone(), flow.out_endpoint))
            })
            .unwrap_or_else(|| (track.clone(), out_endpoint));
        let reverse = self.flows.get(&toward).map(|flow| flow.track.clone());
        (forward, reverse)
    }

    /// Handle one redirected datagram: gate the source, apply the flow's crypto, and forward it.
    /// Anything that fails to gate or transform is dropped (never forwarded into the void).
    pub async fn handle(&self, packet: RxPacket) {
        // A DTLS-bridge endpoint (handshake or DTLS-keyed SRTP) routes to the sibling bridge.
        if self.dtls.owns(packet.endpoint) {
            self.dtls.handle(packet).await;
            return;
        }
        // Snapshot the flow and release the map guard before any crypto or `.await`.
        let Some((
            accepted_source,
            latch,
            out_endpoint,
            out_dst,
            ingress_leg,
            egress_leg,
            x3,
            refusals,
            plain_taps,
            injector,
            (track, payload_type_map, rtcp_of),
        )) = self.flows.get(&packet.endpoint).map(|flow| {
            (
                flow.accepted_source,
                flow.latch.clone(),
                flow.out_endpoint,
                flow.out_dst,
                flow.ingress_leg.clone(),
                flow.egress_leg.clone(),
                flow.x3.clone(),
                flow.refusals.clone(),
                flow.plain_taps.clone(),
                flow.injector.clone(),
                (
                    flow.track.clone(),
                    flow.payload_type_map.clone(),
                    flow.rtcp_of,
                ),
            )
        })
        else {
            return; // not a bridge endpoint (dispatcher should have routed it elsewhere)
        };
        // The bridge keys flows by endpoint and holds no call id; the endpoint identifies the flow.
        let context = RefusalContext {
            component: "srtp-bridge",
            call_id: "",
            endpoint: packet.endpoint,
            source: packet.source,
            expected: accepted_source,
        };

        // RTPBleed gate: Redirect skips the datapath's source check, so re-enforce it here.
        if !accepted_source.accepts(packet.source.ip()) {
            refusals.log(Refusal::UnsignalledSource, context);
            self.datapath.note_dropped(packet.endpoint);
            return;
        }
        // RFC 8445 §12.1.1: toward an endpoint an ICE check gates, media goes to the validated pair
        // and nowhere else, so with no pair validated yet the datagram is dropped here, before any
        // crypto state is spent on it, rather than sent to the signalled address (which for a NATed
        // peer is nobody) or to whoever sends first.
        let ice_destination = self
            .ice_paths
            .get(&out_endpoint)
            .map(|validated| *validated.borrow());
        if ice_destination == Some(None) {
            refusals.log(Refusal::IcePending, context);
            self.datapath.note_dropped(packet.endpoint);
            return;
        }
        // A flow that forwards nothing yet (a hand-over in progress) learns nothing either: a source
        // that wins the first-packet race must not become the latch of a flow that then carries on.
        // Nor does the flow of a separate RTCP port while the RTP flow it reports on forwards
        // nothing: a Sender Report relayed then would be the stream's first to its receiver, ahead
        // of the totals the flow is about to be handed (RFC 3550 §6.4.1).
        let media_refusing = rtcp_of
            .and_then(|media| self.flows.get(&media).map(|flow| flow.track.refusing()))
            .unwrap_or(false);
        if track.refusing() || media_refusing {
            self.datapath.note_dropped(packet.endpoint);
            return;
        }

        // Decrypt what arrived (if this side faces a secure peer), then encrypt what leaves (if the
        // other side does). One sequence covers all three shapes: a one-sided bridge leaves one of
        // the two `None` and pays for a single transform, and a **transcrypt** runs both, under two
        // different parties' keys. The plaintext between them is a stack buffer that never reaches a
        // socket — on a transcrypt it is the only plaintext the call ever has.
        //
        // The two buffers are the bridge's own and come back to it when this datagram is done, so
        // the steady state allocates nothing per packet (they grow once, to the largest datagram).
        let mut scratch = self.scratch.take();
        let Scratch {
            decrypted,
            sealed,
            injected,
            rewritten,
            retagged,
        } = &mut *scratch;
        let plaintext: &[u8] = if let Some(side) = &ingress_leg {
            let transformed = {
                let Ok(mut leg) = side.leg.lock() else {
                    tracing::error!("bridge secure-leg mutex poisoned; dropping packet");
                    return;
                };
                leg.unprotect(&packet.data, decrypted)
            };
            if let Err(error) = transformed {
                let party = match side.party {
                    BridgeLeg::Near => "near",
                    BridgeLeg::Far => "far",
                };
                refusals.log_undecryptable(&error, &packet.data, party, context);
                self.datapath.note_dropped(packet.endpoint);
                return;
            }
            decrypted
        } else {
            &packet.data
        };

        // Symmetric RTP: adopt the source this leg's media actually arrives from, so the reply goes
        // to a NATed peer's binding rather than to the private address in its `c=` line — the
        // contract `docs/cookbook/nat.md` states and, until this landed, the one path that did not
        // keep it. Run on the *plaintext*, after the source gate and after the crypto, so a forged
        // packet cannot steer the reply: on a secure leg that means a source must be able to produce
        // a packet authenticating under the party's own key before it can move anything, which is a
        // stronger gate than the plain `Forward` path can apply.
        //
        // The adopted address is recorded against **this** endpoint; the peer's flow reads it when
        // forwarding out of here. Rejections are dropped rather than forwarded, exactly as the
        // datapath drops them (docs/security-and-nat.md §4 layer 3).
        if let Some(latch) = &latch {
            let adopted = {
                let Ok(mut latch) = latch.lock() else {
                    tracing::error!(
                        "bridge latch mutex poisoned; dropping the datagram rather than admitting \
                         it past a latch that can no longer decide"
                    );
                    return;
                };
                match latch.admit(packet.source, rtp_media_ssrc(plaintext), packet.arrival) {
                    ReplyLatch::Reject => {
                        refusals.log(Refusal::NewSource, context);
                        self.datapath.note_dropped(packet.endpoint);
                        return;
                    }
                    ReplyLatch::Accept(adopted) => adopted,
                }
            };
            if let Some(adopted) = adopted {
                // Only on a change, so the steady state does not write the map every packet.
                let previous = self.latched.insert(packet.endpoint, adopted);
                if previous != Some(adopted) {
                    tracing::info!(
                        target: "siphon_rtp::media",
                        endpoint = ?packet.endpoint,
                        ?previous,
                        %adopted,
                        "bridge latched its reply to the observed media source"
                    );
                }
            }
        }

        // The stream toward the peer, continued across a hold in the decoding actor (RFC 3711 §3.3.1,
        // `crate::egress_track`). After the latch, so a packet the latch rejects is never recorded as
        // sent; before the egress transform, so what is encrypted carries the continued numbering.
        let Some(forwarded) = continue_stream(&track, plaintext, rewritten, |ssrc| {
            // The sender's own record of the stream, asked only for one the flow is not following.
            let side = egress_leg.as_ref()?;
            let leg = side.leg.try_lock().ok()?;
            leg.highest_sent(ssrc)
        }) else {
            self.datapath.note_dropped(packet.endpoint);
            return;
        };
        // RTCP describes the stream this flow renumbers, so it is renumbered with it (RFC 3550 §7.1):
        // between the unprotect above and the protect below (RFC 3711 §3.4), on a copy so the taps
        // and the interception keep what the sender sent. A compound that cannot be translated is
        // not forwarded as if it had been.
        let translated_rtcp = siphon_rtp_srtp::leg::is_rtcp(forwarded);
        // What the compound's Sender Reports recorded moves only once it has been protected, so a
        // compound the leg refuses (or cannot seal yet) is not counted as shown to the receiver.
        let mut report_commit = None;
        let forwarded: &[u8] = if translated_rtcp {
            let (forward_track, reverse_track) = self.rtcp_tracks(&track, rtcp_of, out_endpoint);
            let Some((translated, commit)) = crate::egress_track::translate_report(
                Some(&forward_track),
                reverse_track.as_deref(),
                forwarded,
                retagged,
            ) else {
                self.datapath.note_dropped(packet.endpoint);
                return;
            };
            report_commit = Some((forward_track, commit));
            translated
        // What the receiver expects its formats numbered (RFC 3264 §8.3.2), on a copy so the taps and
        // the interception above keep the sender's numbering.
        } else if payload_type_map.moves(forwarded) {
            retagged.clear();
            retagged.extend_from_slice(forwarded);
            payload_type_map.apply(retagged);
            retagged
        } else {
            forwarded
        };
        let out: &[u8] = if let Some(side) = &egress_leg {
            let transformed = {
                let Ok(mut leg) = side.leg.lock() else {
                    tracing::error!("bridge secure-leg mutex poisoned; dropping packet");
                    return;
                };
                let result = leg.protect(forwarded, sealed);
                (result, leg.reuse_refusals())
            };
            if let (Err(error), refused) = transformed {
                crate::egress_track::log_protect_failure(&error, "srtp-bridge", refused);
                track.refused(&error, |ssrc| {
                    let side = egress_leg.as_ref()?;
                    let leg = side.leg.lock().ok()?;
                    leg.highest_sent(ssrc)
                });
                self.datapath.note_dropped(packet.endpoint);
                return;
            }
            sealed
        } else {
            forwarded
        };
        // Sent as far as the sender is concerned: only now does it become the flow's high-water mark.
        track.commit();

        // Accepted: past the source gate and past the crypto. Stamp the endpoint's liveness for the
        // engine's idle sweep (docs/security-and-nat.md §4 layer 6). The `Redirect` arm never touches
        // the datapath's `last_seen`, so a bridged call — whose legs are both `Redirect` and so has no
        // `Forward` rule stamping anywhere — would otherwise be reaped at the media timeout however
        // much audio was crossing it. Placed after the crypto so a forged or replayed packet, which
        // returns above, can never hold a dead call open.
        self.datapath.note_activity(packet.endpoint);

        // Lawful-interception content (ETSI TS 103 221-2 X3), taken from between the two transforms,
        // which is the one place the datagram is plaintext whichever shape the flow is: an `Encrypt`
        // flow was handed it, a `Decrypt` flow produced it, and a transcrypt holds it only here.
        // Reached only after the source gate above and after the crypto succeeded, so a forged or
        // replayed packet — which returns above — is never delivered.
        x3.deliver(packet.source, plaintext);
        // A tee's or a recording's copy, from the same place and for the same reason: the only
        // plaintext. Dropped rather than queued when a consumer falls behind.
        if !plain_taps.is_empty()
            && !siphon_rtp_srtp::leg::is_rtcp(plaintext)
            && plain_taps.offer(plaintext)
        {
            // A removed tap's consumer is gone; drop it from the flow (src/plain_tap.rs).
            if let Some(mut flow) = self.flows.get_mut(&packet.endpoint) {
                flow.plain_taps.prune_closed();
            }
        }

        // The pcap capture's copy of what the peer sent: the same plaintext, RTCP included.
        if plain_taps.capturing()
            && plain_taps.offer_capture(
                BridgeHop::Ingress,
                packet.endpoint,
                packet.source,
                plaintext,
            )
        {
            if let Some(mut flow) = self.flows.get_mut(&packet.endpoint) {
                flow.plain_taps.prune_closed();
            }
        }

        // The first-IDR injector (RFC 6184 §8.1, see `crate::video_injector`): past the source gate,
        // the latch and the liveness stamp, so a stranger can drive none of it and the call stays
        // alive while the far party is being held back for its IDR.
        let mut injection = None;
        if let Some(injector) = &injector {
            match injector.admit(out, injected) {
                Verdict::Drop => {
                    self.datapath.note_dropped(packet.endpoint);
                    return;
                }
                Verdict::Forward(found) => injection = Some(found),
            }
        }

        // Prefer where the peer's own flow saw its media come from over the address it signalled —
        // the same precedence the datapath's `Forward` path applies, and for the same reason. An
        // injected flow's far end is a leg the datapath still relays for, which learns its own
        // symmetric source (RFC 3550 §8) that this bridge never saw.
        let destination = ice_destination
            .flatten()
            .or_else(|| self.latched.get(&out_endpoint).map(|latched| *latched))
            .or_else(|| {
                injector
                    .as_ref()
                    .and_then(|_| self.datapath.latched_source(out_endpoint))
            })
            .unwrap_or(out_dst);
        // Telemetry: the plaintext RTCP either party sent. A bridged leg never passes the datapath's
        // relay tap, so this is the only place its reports can be exported from.
        if siphon_rtp_srtp::leg::is_rtcp(plaintext) {
            ObservedRtcp::offer(
                self.datapath.rtcp_tap().as_ref(),
                packet.endpoint,
                packet.source,
                destination,
                plaintext,
            );
        }
        if let Some(found) = injection {
            for sets in found.packets(injected) {
                if let Err(error) = self.datapath.send(out_endpoint, destination, sets).await {
                    // The caller would get the IDR without the sets it was promised: forward nothing
                    // of this picture, wait for the next IDR inside the timeout and have the far
                    // party asked for it (`VideoInjector::abandon_idr`).
                    tracing::warn!(
                        target: "siphon_rtp::media",
                        endpoint = ?packet.endpoint, %error,
                        "bridge could not send an injected parameter set; the IDR is held back"
                    );
                    if let Some(injector) = &injector {
                        injector.abandon_idr();
                    }
                    self.datapath.note_dropped(packet.endpoint);
                    return;
                }
            }
        }
        // The pcap capture's copy of what is sent: the plaintext after any renumbering and RTCP
        // translation, before the receiver's crypto, to the address it really goes to.
        if plain_taps.capturing()
            && plain_taps.offer_capture(BridgeHop::Egress, out_endpoint, destination, forwarded)
        {
            if let Some(mut flow) = self.flows.get_mut(&packet.endpoint) {
                flow.plain_taps.prune_closed();
            }
        }
        match self.datapath.send(out_endpoint, destination, out).await {
            // Only a compound that was sent counts as shown to the receiver.
            Ok(_) => {
                if let Some((forward_track, commit)) = report_commit {
                    forward_track.commit_report(commit);
                }
            }
            Err(error) => tracing::debug!(%error, "bridge forward send failed"),
        }
    }
}

/// Run the redirect dispatcher: drain the datapath's shared Redirect stream and route each datagram
/// by [`EndpointId`] — bridge-owned endpoints to the [`SrtpBridge`], media-owned endpoints to the
/// per-call media actor ([`crate::media_pipeline::MediaRegistry`]), WebSocket-bridged endpoints to
/// the [`crate::ws_bridge::WsRegistry`], conference-owned endpoints to the
/// [`crate::conference::ConferenceRegistry`], and everything else to the TURN relay sink (when TURN
/// is running). This is the single owner of `datapath.rx()` the datapath design calls for ("a single
/// dispatcher should own it and route each RxPacket to the owning subsystem by EndpointId"). Routing
/// order is bridge → media → text → ws → conference → turn. Runs until the redirect stream closes.
///
/// This convenience form routes neither the RFC 4103 text-observability slow path nor the T.38 fax
/// relay (it stands up empty registries for both); it exists so the test harnesses that predate
/// them keep compiling. Production ([`crate::daemon`]) uses [`run_redirect_dispatcher_with_text`]
/// with the engine's real text registry.
pub async fn run_redirect_dispatcher<D: Datapath + Clone + 'static>(
    redirect_rx: flume::Receiver<RxPacket>,
    bridge: Arc<SrtpBridge<D>>,
    media: Arc<crate::media_pipeline::MediaRegistry>,
    ws: Arc<crate::ws_bridge::WsRegistry>,
    conference: Arc<crate::conference::ConferenceRegistry>,
    turn_relay: Option<flume::Sender<RxPacket>>,
) {
    run_redirect_dispatcher_with_text(
        redirect_rx,
        bridge,
        media,
        Arc::new(crate::text_pipeline::TextRegistry::default()),
        Arc::new(crate::udptl_pipeline::UdptlRegistry::default()),
        ws,
        conference,
        turn_relay,
    )
    .await;
}

/// The full redirect dispatcher, routing bridge → media → **text** → **udptl** → ws → conference
/// → turn. The text
/// slow path ([`crate::text_pipeline::TextRegistry`]) carries a promoted RFC 4103 `m=text` stream's
/// datagrams to its per-call observer. Runs until the redirect stream closes.
#[allow(clippy::too_many_arguments)]
pub async fn run_redirect_dispatcher_with_text<D: Datapath + Clone + 'static>(
    redirect_rx: flume::Receiver<RxPacket>,
    bridge: Arc<SrtpBridge<D>>,
    media: Arc<crate::media_pipeline::MediaRegistry>,
    text: Arc<crate::text_pipeline::TextRegistry>,
    udptl: Arc<crate::udptl_pipeline::UdptlRegistry>,
    ws: Arc<crate::ws_bridge::WsRegistry>,
    conference: Arc<crate::conference::ConferenceRegistry>,
    turn_relay: Option<flume::Sender<RxPacket>>,
) {
    while let Ok(packet) = redirect_rx.recv_async().await {
        if bridge.owns(packet.endpoint) {
            bridge.handle(packet).await;
        } else if media.owns(packet.endpoint) {
            media.dispatch(packet);
        } else if text.owns(packet.endpoint) {
            text.dispatch(packet);
        } else if udptl.owns(packet.endpoint) {
            udptl.dispatch(packet);
        } else if ws.owns(packet.endpoint) {
            ws.dispatch(packet);
        } else if conference.owns(packet.endpoint) {
            conference.dispatch(packet);
        } else if let Some(turn) = &turn_relay {
            // Drop-newest on a full TURN mailbox — late media is worthless.
            if turn.try_send(packet).is_err() {
                tracing::trace!("TURN relay sink full or closed; dropping redirected datagram");
            }
        } else {
            tracing::debug!(
                endpoint = ?packet.endpoint,
                "redirected datagram with no consumer; dropped"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
    use siphon_rtp_datapath::FlowAction;
    use siphon_rtp_srtp::sdes::SrtpKeyMaterial;

    use crate::reply_latch::SUPERSEDED_BAR_MICROS;
    use siphon_rtp_srtp::SrtpContext;
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    const SHORT: Duration = Duration::from_secs(1);
    const NEGATIVE: Duration = Duration::from_millis(150);

    fn key(seed: u8) -> SrtpKeyMaterial {
        SrtpKeyMaterial::from_inline_bytes(&[seed; 30]).expect("30 bytes")
    }

    fn rtp(seq: u16, ssrc: u32) -> Vec<u8> {
        let mut packet = vec![0x80, 0x00];
        packet.extend_from_slice(&seq.to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0, 0]);
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend_from_slice(b"amr-wb-frame----");
        packet
    }

    async fn phone(ip: Ipv4Addr) -> (UdpSocket, SocketAddr) {
        let socket = UdpSocket::bind((ip, 0)).await.expect("bind phone");
        let addr = socket.local_addr().expect("addr");
        (socket, addr)
    }

    async fn recv(socket: &UdpSocket) -> Vec<u8> {
        let mut buffer = [0u8; 2048];
        let (len, _) = timeout(SHORT, socket.recv_from(&mut buffer))
            .await
            .expect("no timeout")
            .expect("recv");
        buffer[..len].to_vec()
    }

    /// A live bridge over a loopback datapath: plain (AVP) endpoint facing phone A, secure (SAVP)
    /// endpoint facing phone B, with a dispatcher draining the redirect stream into the bridge.
    struct Harness {
        // Kept alive: dropping the datapath aborts the endpoint receive tasks.
        _datapath: UdpLoopbackDatapath,
        bridge: Arc<SrtpBridge<UdpLoopbackDatapath>>,
        /// Engine's plain endpoint — phone A sends RTP here.
        plain_addr: SocketAddr,
        /// Engine's secure endpoint — phone B sends SRTP here.
        secure_addr: SocketAddr,
        /// The two redirected endpoint ids, so a test can install a lawful-interception tap on the
        /// same flows the dispatcher drives.
        plain_endpoint: EndpointId,
        secure_endpoint: EndpointId,
        /// Engine's offered key (the secure peer decrypts engine→peer media with it).
        local: SrtpKeyMaterial,
        /// Secure peer's answered key (the peer encrypts peer→engine media with it).
        remote: SrtpKeyMaterial,
    }

    /// Build the full live bridge with the two phones wired in, returning everything a test drives.
    async fn live_bridge() -> (Harness, (UdpSocket, SocketAddr), (UdpSocket, SocketAddr)) {
        live_bridge_toward_b(false).await
    }

    /// [`live_bridge`], with the secure peer's destination port 0 when `unreachable`, so every
    /// datagram toward it fails to send.
    async fn live_bridge_toward_b(
        unreachable: bool,
    ) -> (Harness, (UdpSocket, SocketAddr), (UdpSocket, SocketAddr)) {
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let (phone_a, addr_a) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (phone_b, addr_b) = phone(Ipv4Addr::new(127, 0, 0, 3)).await;

        datapath
            .install_flow(plain.id, FlowAction::Redirect)
            .expect("redirect plain");
        datapath
            .install_flow(secure.id, FlowAction::Redirect)
            .expect("redirect secure");

        let local = key(0xAA);
        let remote = key(0xBB);
        let bridge = Arc::new(SrtpBridge::new(datapath.clone()));
        bridge.register(BridgeCallPlan {
            near_leg: None,
            far_leg: Some(SecureLeg::new(&local, &remote)),
            flows: vec![
                BridgeFlowPlan {
                    endpoint: plain.id,
                    ingress_leg: None,
                    egress_leg: Some(BridgeLeg::Far),
                    accepted_source: SourceFilter::Exact(addr_a.ip()),
                    latch: true,
                    out_endpoint: secure.id,
                    out_dst: if unreachable {
                        SocketAddr::new(addr_b.ip(), 0)
                    } else {
                        addr_b
                    },
                    rtcp_of: None,
                },
                BridgeFlowPlan {
                    endpoint: secure.id,
                    ingress_leg: Some(BridgeLeg::Far),
                    egress_leg: None,
                    accepted_source: SourceFilter::Exact(addr_b.ip()),
                    latch: true,
                    out_endpoint: plain.id,
                    out_dst: addr_a,
                    rtcp_of: None,
                },
            ],
        });

        let rx = datapath.rx();
        let dispatch = bridge.clone();
        tokio::spawn(async move {
            while let Ok(packet) = rx.recv_async().await {
                dispatch.handle(packet).await;
            }
        });

        let harness = Harness {
            plain_addr: plain.local_addr,
            secure_addr: secure.local_addr,
            plain_endpoint: plain.id,
            secure_endpoint: secure.id,
            local,
            remote,
            _datapath: datapath,
            bridge,
        };
        (harness, (phone_a, addr_a), (phone_b, addr_b))
    }

    /// A live **transcrypt** bridge: both phones negotiated SDES-SRTP, under key pairs that have
    /// nothing to do with each other, and the engine is the cryptographic far side of each.
    struct Transcrypt {
        _datapath: UdpLoopbackDatapath,
        bridge: Arc<SrtpBridge<UdpLoopbackDatapath>>,
        a_addr: SocketAddr,
        b_addr: SocketAddr,
        a_endpoint: EndpointId,
        b_endpoint: EndpointId,
        /// Engine's key toward A — A decrypts engine→A media with it.
        a_local: SrtpKeyMaterial,
        /// A's own answered key — A encrypts A→engine media with it.
        a_remote: SrtpKeyMaterial,
        /// Engine's key toward B.
        b_local: SrtpKeyMaterial,
        /// B's own answered key.
        b_remote: SrtpKeyMaterial,
    }

    async fn live_transcrypt() -> (Transcrypt, (UdpSocket, SocketAddr), (UdpSocket, SocketAddr)) {
        let datapath = UdpLoopbackDatapath::new();
        let near = datapath.alloc_endpoint().await.expect("alloc near");
        let far = datapath.alloc_endpoint().await.expect("alloc far");
        let (phone_a, addr_a) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (phone_b, addr_b) = phone(Ipv4Addr::new(127, 0, 0, 3)).await;
        for endpoint in [near.id, far.id] {
            datapath
                .install_flow(endpoint, FlowAction::Redirect)
                .expect("redirect");
        }

        // Four distinct keys: the engine offered its own to each party and each answered its own.
        let (a_local, a_remote) = (key(0xA1), key(0xA2));
        let (b_local, b_remote) = (key(0xB1), key(0xB2));
        let bridge = Arc::new(SrtpBridge::new(datapath.clone()));
        bridge.register(BridgeCallPlan {
            near_leg: Some(SecureLeg::new(&a_local, &a_remote)),
            far_leg: Some(SecureLeg::new(&b_local, &b_remote)),
            flows: vec![
                BridgeFlowPlan {
                    endpoint: near.id,
                    ingress_leg: Some(BridgeLeg::Near),
                    egress_leg: Some(BridgeLeg::Far),
                    accepted_source: SourceFilter::Exact(addr_a.ip()),
                    latch: true,
                    out_endpoint: far.id,
                    out_dst: addr_b,
                    rtcp_of: None,
                },
                BridgeFlowPlan {
                    endpoint: far.id,
                    ingress_leg: Some(BridgeLeg::Far),
                    egress_leg: Some(BridgeLeg::Near),
                    accepted_source: SourceFilter::Exact(addr_b.ip()),
                    latch: true,
                    out_endpoint: near.id,
                    out_dst: addr_a,
                    rtcp_of: None,
                },
            ],
        });

        let rx = datapath.rx();
        let dispatch = bridge.clone();
        tokio::spawn(async move {
            while let Ok(packet) = rx.recv_async().await {
                dispatch.handle(packet).await;
            }
        });

        let harness = Transcrypt {
            a_addr: near.local_addr,
            b_addr: far.local_addr,
            a_endpoint: near.id,
            b_endpoint: far.id,
            a_local,
            a_remote,
            b_local,
            b_remote,
            _datapath: datapath,
            bridge,
        };
        (harness, (phone_a, addr_a), (phone_b, addr_b))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn transcrypt_re_encrypts_each_direction_under_the_other_partys_key() {
        let (harness, (phone_a, _), (phone_b, _)) = live_transcrypt().await;

        // A → B. A seals under its own key; B must receive something it can open with the key the
        // engine advertised to *B*, which is a different key entirely.
        let from_a = rtp(1000, 0x1111_1111);
        let mut a_out = SrtpContext::from_key_material(&harness.a_remote);
        let mut a_sealed = Vec::new();
        a_out.protect(&from_a, &mut a_sealed).expect("A encrypts");
        phone_a
            .send_to(&a_sealed, harness.a_addr)
            .await
            .expect("send a");

        let at_b = recv(&phone_b).await;
        assert_ne!(at_b, from_a, "B receives ciphertext, never the plaintext");
        // The load-bearing assertion: the bridge did not pass A's datagram through. If it had, B
        // would be holding bytes sealed under A's key, which it has no way to open.
        assert_ne!(
            at_b, a_sealed,
            "B receives a re-encrypted datagram, not A's own ciphertext relayed verbatim"
        );
        let mut b_in = SrtpContext::from_key_material(&harness.b_local);
        let mut recovered = Vec::new();
        b_in.unprotect(&at_b, &mut recovered)
            .expect("B authenticates under the key the engine advertised to B");
        assert_eq!(recovered, from_a, "and it is exactly what A sent");

        // B → A, the mirror.
        let from_b = rtp(2000, 0x2222_2222);
        let mut b_out = SrtpContext::from_key_material(&harness.b_remote);
        let mut b_sealed = Vec::new();
        b_out.protect(&from_b, &mut b_sealed).expect("B encrypts");
        phone_b
            .send_to(&b_sealed, harness.b_addr)
            .await
            .expect("send b");

        let at_a = recv(&phone_a).await;
        assert_ne!(at_a, from_b);
        assert_ne!(at_a, b_sealed, "re-encrypted, not relayed verbatim");
        let mut a_in = SrtpContext::from_key_material(&harness.a_local);
        let mut recovered = Vec::new();
        a_in.unprotect(&at_a, &mut recovered)
            .expect("A authenticates under the key the engine advertised to A");
        assert_eq!(recovered, from_b);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn transcrypt_drops_a_frame_that_fails_the_ingress_key() {
        let (harness, (phone_a, _), (phone_b, _)) = live_transcrypt().await;
        // Sealed under B's key but sent to A's endpoint: authentic SRTP, wrong party. It must fail
        // the ingress decrypt and be dropped — never re-encrypted onward, which would launder an
        // attacker's frame into something B's key opens.
        let forged = rtp(1, 0x3333_3333);
        let mut wrong = SrtpContext::from_key_material(&harness.b_remote);
        let mut sealed = Vec::new();
        wrong.protect(&forged, &mut sealed).expect("seal");
        phone_a
            .send_to(&sealed, harness.a_addr)
            .await
            .expect("send");

        let mut buffer = [0u8; 2048];
        assert!(
            timeout(NEGATIVE, phone_b.recv_from(&mut buffer))
                .await
                .is_err(),
            "a frame that fails A's key never reaches B under B's"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn transcrypt_x3_delivers_the_only_plaintext_the_call_has() {
        // Both sides of the wire are ciphertext under different keys, so the intermediate between
        // the two transforms is the only plaintext that exists anywhere. Without the tap there, a
        // secure-to-secure call would be silently uninterceptable.
        let (harness, (phone_a, addr_a), (phone_b, _)) = live_transcrypt().await;
        let (factory, delivery) = crate::x3::x3_channel(64);
        let (from_target, to_target) = crate::x3::ingress_directions(true);
        assert!(harness
            .bridge
            .set_x3_tap(harness.a_endpoint, factory.tap(harness.a_addr, from_target)));
        assert!(harness
            .bridge
            .set_x3_tap(harness.b_endpoint, factory.tap(harness.b_addr, to_target)));

        let from_a = rtp(7, 0x4444_4444);
        let mut a_out = SrtpContext::from_key_material(&harness.a_remote);
        let mut sealed = Vec::new();
        a_out.protect(&from_a, &mut sealed).expect("A encrypts");
        phone_a
            .send_to(&sealed, harness.a_addr)
            .await
            .expect("send");
        let on_wire = recv(&phone_b).await;
        assert_ne!(on_wire, from_a, "B really did receive ciphertext");

        let delivered = timeout(SHORT, delivery.packets.recv_async())
            .await
            .expect("no timeout")
            .expect("delivered");
        assert_eq!(
            delivered.payload, from_a,
            "X3 delivers the plaintext between the two transforms"
        );
        assert_eq!(delivered.direction, from_target);
        assert_eq!(delivered.source, addr_a);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_flow_naming_an_absent_leg_installs_nothing_rather_than_an_unkeyed_side() {
        // A plan whose flow reaches for a leg the plan does not carry would install that side
        // unkeyed — forwarding a peer's ciphertext onward verbatim, or putting the other party's
        // plaintext on a wire that negotiated encryption. The whole call is refused instead, so the
        // endpoints belong to nobody and the datagrams are dropped.
        let datapath = UdpLoopbackDatapath::new();
        let endpoint = datapath.alloc_endpoint().await.expect("alloc");
        let bridge = SrtpBridge::new(datapath);
        bridge.register(BridgeCallPlan {
            near_leg: None,
            far_leg: Some(SecureLeg::new(&key(1), &key(2))),
            flows: vec![BridgeFlowPlan {
                endpoint: endpoint.id,
                // Names the near party, which this plan has no leg for.
                ingress_leg: Some(BridgeLeg::Near),
                egress_leg: Some(BridgeLeg::Far),
                accepted_source: SourceFilter::Any,
                latch: true,
                out_endpoint: endpoint.id,
                out_dst: endpoint.local_addr,
                rtcp_of: None,
            }],
        });
        assert!(
            !bridge.owns(endpoint.id),
            "no flow is installed, so nothing forwards"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn plain_to_secure_is_encrypted_for_the_peer() {
        let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
        let plaintext = rtp(1000, 0x1111_1111);

        // Phone A (plain) → engine plain endpoint → bridge encrypts → secure endpoint → phone B.
        phone_a
            .send_to(&plaintext, harness.plain_addr)
            .await
            .expect("send a");
        let srtp = recv(&phone_b).await;
        assert_ne!(srtp, plaintext, "phone B receives SRTP, not plaintext");

        // Phone B holds the engine's offered (local) key and decrypts it back to the original.
        let mut decrypt = SrtpContext::from_key_material(&harness.local);
        let mut recovered = Vec::new();
        decrypt
            .unprotect(&srtp, &mut recovered)
            .expect("peer decrypt");
        assert_eq!(recovered, plaintext);
    }

    /// Wait for `endpoint`'s `packets_dropped` to reach `expected`: the bridge counts on the
    /// dispatcher's task, after the datagram the test sent has crossed the loopback socket.
    async fn wait_for_dropped(
        datapath: &UdpLoopbackDatapath,
        endpoint: EndpointId,
        expected: u64,
    ) -> u64 {
        let counted = || {
            datapath
                .stats(endpoint)
                .map_or(0, |stats| stats.packets_dropped)
        };
        let _ = timeout(SHORT, async {
            while counted() < expected {
                tokio::task::yield_now().await;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        counted()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_datagram_the_bridge_refuses_is_counted_as_dropped() {
        // The one-way-audio fault: a secure peer's packets arrived (`packets_in` climbed) and none
        // left, with `packets_dropped` at zero, because the bridge refused them in userspace and
        // counted nothing. Each refusal is now a drop on the endpoint it arrived at.
        let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
        let mut wrong_key = SrtpContext::from_key_material(&key(0xCC));
        for sequence in 0..3u16 {
            let mut sealed = Vec::new();
            wrong_key
                .protect(&rtp(3000 + sequence, 0x3333_3333), &mut sealed)
                .expect("protect");
            phone_b
                .send_to(&sealed, harness.secure_addr)
                .await
                .expect("send b");
        }
        assert_eq!(
            wait_for_dropped(&harness._datapath, harness.secure_endpoint, 3).await,
            3,
            "every packet that fails authentication is a drop"
        );
        let mut buffer = [0u8; 2048];
        if let Ok(arrived) = timeout(NEGATIVE, phone_a.recv_from(&mut buffer)).await {
            // Name what arrived: a datagram from the engine's plain endpoint was forwarded by this
            // bridge, and one from anywhere else was never this bridge's to refuse.
            let described = arrived.map(|(len, source)| (source, buffer[..len].to_vec()));
            panic!(
                "none of them may be forwarded, but the phone received {described:02x?} \
                 (the engine's plain endpoint is {})",
                harness.plain_addr
            );
        }

        let (stranger, _) = phone(Ipv4Addr::new(127, 0, 0, 9)).await;
        stranger
            .send_to(&rtp(1, 0x5555_5555), harness.plain_addr)
            .await
            .expect("send stranger");
        assert_eq!(
            wait_for_dropped(&harness._datapath, harness.plain_endpoint, 1).await,
            1,
            "a source the gate refuses is a drop too"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn secure_to_plain_is_decrypted_for_the_peer() {
        let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
        let plaintext = rtp(2000, 0x2222_2222);

        // Phone B encrypts with its answered (remote) key and sends SRTP to the secure endpoint.
        let mut encrypt = SrtpContext::from_key_material(&harness.remote);
        let mut srtp = Vec::new();
        encrypt
            .protect(&plaintext, &mut srtp)
            .expect("peer encrypt");
        phone_b
            .send_to(&srtp, harness.secure_addr)
            .await
            .expect("send b");

        // Bridge decrypts → plain endpoint → phone A receives the original plaintext.
        let recovered = recv(&phone_a).await;
        assert_eq!(recovered, plaintext);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_bridge_replies_to_where_a_natted_peer_actually_sends_from() {
        // The regression test for one-way audio on every externally bridged NATed call. A phone
        // behind NAT signals its LAN address in `c=`, so the flow's `out_dst` is unroutable; its
        // media arrives from its NAT binding instead. `docs/cookbook/nat.md` promises the reply
        // follows the peer's accepted packets, and the bridge was the one egress path that did not
        // keep that promise — it sent to the signalled address for the life of the call, while its
        // own CDR reported the call healthy because a send to nowhere still counts as a send.
        //
        // Here the plain leg's `out_dst` is a port nothing listens on, standing in for the address
        // the phone advertised, while phone A really sends from its own socket.
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let (phone_a, addr_a) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (phone_b, addr_b) = phone(Ipv4Addr::new(127, 0, 0, 3)).await;
        let signalled_a = SocketAddr::new(addr_a.ip(), addr_a.port().wrapping_add(1) | 1);
        assert_ne!(signalled_a, addr_a);

        datapath
            .install_flow(plain.id, FlowAction::Redirect)
            .expect("redirect plain");
        datapath
            .install_flow(secure.id, FlowAction::Redirect)
            .expect("redirect secure");

        let local = key(0xAA);
        let remote = key(0xBB);
        let bridge = Arc::new(SrtpBridge::new(datapath.clone()));
        bridge.register(BridgeCallPlan {
            near_leg: None,
            far_leg: Some(SecureLeg::new(&local, &remote)),
            flows: vec![
                BridgeFlowPlan {
                    endpoint: plain.id,
                    ingress_leg: None,
                    egress_leg: Some(BridgeLeg::Far),
                    accepted_source: SourceFilter::Exact(addr_a.ip()),
                    latch: true,
                    out_endpoint: secure.id,
                    out_dst: addr_b,
                    rtcp_of: None,
                },
                BridgeFlowPlan {
                    endpoint: secure.id,
                    ingress_leg: Some(BridgeLeg::Far),
                    egress_leg: None,
                    accepted_source: SourceFilter::Exact(addr_b.ip()),
                    latch: true,
                    out_endpoint: plain.id,
                    // What the phone signalled — not where it is.
                    out_dst: signalled_a,
                    rtcp_of: None,
                },
            ],
        });
        let rx = datapath.rx();
        let dispatch = bridge.clone();
        tokio::spawn(async move {
            while let Ok(packet) = rx.recv_async().await {
                dispatch.handle(packet).await;
            }
        });

        // A's first packet is what teaches the bridge where A really is.
        phone_a
            .send_to(&rtp(1, 0x4444_4444), plain.local_addr)
            .await
            .expect("send a");
        let _ = recv(&phone_b).await;
        assert_eq!(
            bridge.latched_source(plain.id),
            Some(addr_a),
            "the bridge adopted the source A's media actually arrives from"
        );

        // B replies. Without the latch this goes to `signalled_a` and A hears nothing for the whole
        // call — the fault as observed, with a CDR that looks perfect.
        let plaintext = rtp(2000, 0x5555_5555);
        let mut encrypt = SrtpContext::from_key_material(&harness_key(&remote));
        let mut srtp = Vec::new();
        encrypt
            .protect(&plaintext, &mut srtp)
            .expect("peer encrypt");
        phone_b
            .send_to(&srtp, secure.local_addr)
            .await
            .expect("send b");
        assert_eq!(
            recv(&phone_a).await,
            plaintext,
            "the reply reaches the phone at its real source, not the address it signalled"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_re_registration_that_moves_the_peer_forgets_its_stale_latch() {
        // Early media from one transport latches the plain leg; the final answer re-registers the
        // call with the plain peer on another address. Until the new peer sends, the reply must go
        // to where it was signalled, not to the source the replaced peer latched; an unchanged
        // re-registration (hold, refresh) must keep the learned source.
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let (early_peer, addr_early) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (answer_peer, addr_answer) = phone(Ipv4Addr::new(127, 0, 0, 4)).await;
        let (_phone_b, addr_b) = phone(Ipv4Addr::new(127, 0, 0, 3)).await;
        let local = key(0xAA);
        let remote = key(0xBB);
        let bridge = SrtpBridge::new(datapath.clone());
        let register = |plain_peer: SocketAddr| {
            bridge.register(BridgeCallPlan {
                near_leg: None,
                far_leg: Some(SecureLeg::new(&local, &remote)),
                flows: vec![
                    BridgeFlowPlan {
                        endpoint: plain.id,
                        ingress_leg: None,
                        egress_leg: Some(BridgeLeg::Far),
                        accepted_source: SourceFilter::Exact(plain_peer.ip()),
                        latch: true,
                        out_endpoint: secure.id,
                        out_dst: addr_b,
                        rtcp_of: None,
                    },
                    BridgeFlowPlan {
                        endpoint: secure.id,
                        ingress_leg: Some(BridgeLeg::Far),
                        egress_leg: None,
                        accepted_source: SourceFilter::Exact(addr_b.ip()),
                        latch: true,
                        out_endpoint: plain.id,
                        out_dst: plain_peer,
                        rtcp_of: None,
                    },
                ],
            });
        };
        let from_plain = |source: SocketAddr, sequence: u16| RxPacket {
            endpoint: plain.id,
            source,
            arrival: 0,
            data: bytes::Bytes::from(rtp(sequence, 0x4444_4444)),
        };

        register(addr_early);
        bridge.handle(from_plain(addr_early, 1)).await;
        assert_eq!(bridge.latched_source(plain.id), Some(addr_early));

        register(addr_answer);
        assert_eq!(
            bridge.latched_source(plain.id),
            None,
            "the re-registration replaced the peer that latch belongs to"
        );

        // B's reply goes to the new peer's signalled address, not the stale latched source.
        let plaintext = rtp(2000, 0x5555_5555);
        let mut encrypt = SrtpContext::from_key_material(&remote);
        let mut srtp = Vec::new();
        encrypt
            .protect(&plaintext, &mut srtp)
            .expect("peer encrypt");
        bridge
            .handle(RxPacket {
                endpoint: secure.id,
                source: addr_b,
                arrival: 0,
                data: bytes::Bytes::from(srtp),
            })
            .await;
        assert_eq!(recv(&answer_peer).await, plaintext);
        let mut scratch = [0u8; 2048];
        assert!(
            timeout(NEGATIVE, early_peer.recv_from(&mut scratch))
                .await
                .is_err(),
            "the reply must not go to the peer the re-registration replaced"
        );

        // The replaced peer is gated out and cannot re-latch.
        bridge.handle(from_plain(addr_early, 2)).await;
        assert_eq!(bridge.latched_source(plain.id), None);

        // The new peer latches; an unchanged re-registration keeps it.
        bridge.handle(from_plain(addr_answer, 3)).await;
        assert_eq!(bridge.latched_source(plain.id), Some(addr_answer));
        register(addr_answer);
        assert_eq!(bridge.latched_source(plain.id), Some(addr_answer));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_straggler_from_the_superseded_port_cannot_take_the_bridge_latch_back() {
        // The plain peer moves to another port on the same address, and its old socket keeps sending
        // the old stream after the re-registration. It passes the address gate; it must not latch
        // the fresh latch first, or the new port's stream is refused by SSRC for the rest of the call.
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let (_old_port, addr_old) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_new_port, addr_new) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_phone_b, addr_b) = phone(Ipv4Addr::new(127, 0, 0, 3)).await;
        let local = key(0xAA);
        let remote = key(0xBB);
        let bridge = SrtpBridge::new(datapath.clone());
        let register = |plain_peer: SocketAddr| {
            bridge.register(BridgeCallPlan {
                near_leg: None,
                far_leg: Some(SecureLeg::new(&local, &remote)),
                flows: vec![
                    BridgeFlowPlan {
                        endpoint: plain.id,
                        ingress_leg: None,
                        egress_leg: Some(BridgeLeg::Far),
                        accepted_source: SourceFilter::Exact(plain_peer.ip()),
                        latch: true,
                        out_endpoint: secure.id,
                        out_dst: addr_b,
                        rtcp_of: None,
                    },
                    BridgeFlowPlan {
                        endpoint: secure.id,
                        ingress_leg: Some(BridgeLeg::Far),
                        egress_leg: None,
                        accepted_source: SourceFilter::Exact(addr_b.ip()),
                        latch: true,
                        out_endpoint: plain.id,
                        out_dst: plain_peer,
                        rtcp_of: None,
                    },
                ],
            });
        };
        let from_plain = |source: SocketAddr, sequence: u16, ssrc: u32| RxPacket {
            endpoint: plain.id,
            source,
            arrival: 0,
            data: bytes::Bytes::from(rtp(sequence, ssrc)),
        };

        register(addr_old);
        bridge.handle(from_plain(addr_old, 1, 0x01D0_0001)).await;
        assert_eq!(bridge.latched_source(plain.id), Some(addr_old));

        register(addr_new);
        for sequence in 2..5 {
            bridge
                .handle(from_plain(addr_old, sequence, 0x01D0_0001))
                .await;
        }
        assert_eq!(
            bridge.latched_source(plain.id),
            None,
            "the superseded port's stragglers do not latch"
        );

        bridge.handle(from_plain(addr_new, 1, 0x0E30_0002)).await;
        assert_eq!(
            bridge.latched_source(plain.id),
            Some(addr_new),
            "the new port's stream latches"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_move_before_the_first_packet_bars_the_previously_signalled_port() {
        // The plain peer is registered at one port and moved to another before anything latched.
        // Its old socket keeps sending the old stream: it must not take the empty latch, or the new
        // port's stream is refused by SSRC for the rest of the call.
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let (_old_port, addr_old) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_new_port, addr_new) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_phone_b, addr_b) = phone(Ipv4Addr::new(127, 0, 0, 3)).await;
        let local = key(0xAA);
        let remote = key(0xBB);
        let bridge = SrtpBridge::new(datapath.clone());
        let register = |plain_peer: SocketAddr| {
            bridge.register(BridgeCallPlan {
                near_leg: None,
                far_leg: Some(SecureLeg::new(&local, &remote)),
                flows: vec![
                    BridgeFlowPlan {
                        endpoint: plain.id,
                        ingress_leg: None,
                        egress_leg: Some(BridgeLeg::Far),
                        accepted_source: SourceFilter::Exact(plain_peer.ip()),
                        latch: true,
                        out_endpoint: secure.id,
                        out_dst: addr_b,
                        rtcp_of: None,
                    },
                    BridgeFlowPlan {
                        endpoint: secure.id,
                        ingress_leg: Some(BridgeLeg::Far),
                        egress_leg: None,
                        accepted_source: SourceFilter::Exact(addr_b.ip()),
                        latch: true,
                        out_endpoint: plain.id,
                        out_dst: plain_peer,
                        rtcp_of: None,
                    },
                ],
            });
        };
        let from_plain = |source: SocketAddr, sequence: u16, ssrc: u32| RxPacket {
            endpoint: plain.id,
            source,
            arrival: 0,
            data: bytes::Bytes::from(rtp(sequence, ssrc)),
        };

        register(addr_old);
        register(addr_new);
        for sequence in 1..4 {
            bridge
                .handle(from_plain(addr_old, sequence, 0x01D0_0001))
                .await;
        }
        assert_eq!(
            bridge.latched_source(plain.id),
            None,
            "the previously signalled port's stragglers do not latch"
        );
        bridge.handle(from_plain(addr_new, 1, 0x0E30_0002)).await;
        assert_eq!(
            bridge.latched_source(plain.id),
            Some(addr_new),
            "the new port's stream latches"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn successive_moves_keep_the_first_superseded_bar() {
        // A latched, then A -> B -> C before anything latched: A's straggler stays barred and C latches.
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let (_port_a, addr_a) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_port_b, addr_b) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_port_c, addr_c) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_phone_far, addr_far) = phone(Ipv4Addr::new(127, 0, 0, 3)).await;
        let local = key(0xAA);
        let remote = key(0xBB);
        let bridge = SrtpBridge::new(datapath.clone());
        let register = |plain_peer: SocketAddr| {
            bridge.register(BridgeCallPlan {
                near_leg: None,
                far_leg: Some(SecureLeg::new(&local, &remote)),
                flows: vec![
                    BridgeFlowPlan {
                        endpoint: plain.id,
                        ingress_leg: None,
                        egress_leg: Some(BridgeLeg::Far),
                        accepted_source: SourceFilter::Exact(plain_peer.ip()),
                        latch: true,
                        out_endpoint: secure.id,
                        out_dst: addr_far,
                        rtcp_of: None,
                    },
                    BridgeFlowPlan {
                        endpoint: secure.id,
                        ingress_leg: Some(BridgeLeg::Far),
                        egress_leg: None,
                        accepted_source: SourceFilter::Exact(addr_far.ip()),
                        latch: true,
                        out_endpoint: plain.id,
                        out_dst: plain_peer,
                        rtcp_of: None,
                    },
                ],
            });
        };
        let from_plain = |source: SocketAddr, sequence: u16, ssrc: u32| RxPacket {
            endpoint: plain.id,
            source,
            arrival: 0,
            data: bytes::Bytes::from(rtp(sequence, ssrc)),
        };
        register(addr_a);
        bridge.handle(from_plain(addr_a, 1, 0x01D0_0001)).await;
        assert_eq!(bridge.latched_source(plain.id), Some(addr_a));
        register(addr_b);
        register(addr_c);
        bridge.handle(from_plain(addr_a, 2, 0x01D0_0001)).await;
        assert_eq!(bridge.latched_source(plain.id), None, "A stays barred");
        bridge.handle(from_plain(addr_c, 1, 0x0E30_0002)).await;
        assert_eq!(bridge.latched_source(plain.id), Some(addr_c));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_expired_bar_is_not_carried_into_a_further_move() {
        // A latched, A -> B, the window runs out, then B -> C before anything latched: A's bar is gone and B, the socket just replaced, is barred instead.
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let (_port_a, addr_a) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_port_b, addr_b) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_port_c, addr_c) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_phone_far, addr_far) = phone(Ipv4Addr::new(127, 0, 0, 3)).await;
        let local = key(0xAA);
        let remote = key(0xBB);
        let bridge = SrtpBridge::new(datapath.clone());
        let register = |plain_peer: SocketAddr| {
            bridge.register(BridgeCallPlan {
                near_leg: None,
                far_leg: Some(SecureLeg::new(&local, &remote)),
                flows: vec![
                    BridgeFlowPlan {
                        endpoint: plain.id,
                        ingress_leg: None,
                        egress_leg: Some(BridgeLeg::Far),
                        accepted_source: SourceFilter::Exact(plain_peer.ip()),
                        latch: true,
                        out_endpoint: secure.id,
                        out_dst: addr_far,
                        rtcp_of: None,
                    },
                    BridgeFlowPlan {
                        endpoint: secure.id,
                        ingress_leg: Some(BridgeLeg::Far),
                        egress_leg: None,
                        accepted_source: SourceFilter::Exact(addr_far.ip()),
                        latch: true,
                        out_endpoint: plain.id,
                        out_dst: plain_peer,
                        rtcp_of: None,
                    },
                ],
            });
        };
        let from_plain = |source: SocketAddr, sequence: u16, ssrc: u32| RxPacket {
            endpoint: plain.id,
            source,
            arrival: 0,
            data: bytes::Bytes::from(rtp(sequence, ssrc)),
        };
        register(addr_a);
        bridge.handle(from_plain(addr_a, 1, 0x01D0_0001)).await;
        assert_eq!(bridge.latched_source(plain.id), Some(addr_a));
        register(addr_b);
        datapath.advance_clock(crate::reply_latch::SUPERSEDED_BAR_MICROS / 20_000 + 1);
        register(addr_c);
        bridge.handle(from_plain(addr_b, 2, 0x01D0_0002)).await;
        assert_eq!(bridge.latched_source(plain.id), None, "B is barred");
        bridge.handle(from_plain(addr_c, 1, 0x0E30_0002)).await;
        assert_eq!(bridge.latched_source(plain.id), Some(addr_c));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn moving_back_onto_the_barred_port_bars_nothing() {
        // A latched, then A -> B -> A before anything latched: A is the peer again and latches.
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let (_port_a, addr_a) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_port_b, addr_b) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_port_c, _addr_c) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_phone_far, addr_far) = phone(Ipv4Addr::new(127, 0, 0, 3)).await;
        let local = key(0xAA);
        let remote = key(0xBB);
        let bridge = SrtpBridge::new(datapath.clone());
        let register = |plain_peer: SocketAddr| {
            bridge.register(BridgeCallPlan {
                near_leg: None,
                far_leg: Some(SecureLeg::new(&local, &remote)),
                flows: vec![
                    BridgeFlowPlan {
                        endpoint: plain.id,
                        ingress_leg: None,
                        egress_leg: Some(BridgeLeg::Far),
                        accepted_source: SourceFilter::Exact(plain_peer.ip()),
                        latch: true,
                        out_endpoint: secure.id,
                        out_dst: addr_far,
                        rtcp_of: None,
                    },
                    BridgeFlowPlan {
                        endpoint: secure.id,
                        ingress_leg: Some(BridgeLeg::Far),
                        egress_leg: None,
                        accepted_source: SourceFilter::Exact(addr_far.ip()),
                        latch: true,
                        out_endpoint: plain.id,
                        out_dst: plain_peer,
                        rtcp_of: None,
                    },
                ],
            });
        };
        let from_plain = |source: SocketAddr, sequence: u16, ssrc: u32| RxPacket {
            endpoint: plain.id,
            source,
            arrival: 0,
            data: bytes::Bytes::from(rtp(sequence, ssrc)),
        };
        register(addr_a);
        bridge.handle(from_plain(addr_a, 1, 0x01D0_0001)).await;
        assert_eq!(bridge.latched_source(plain.id), Some(addr_a));
        register(addr_b);
        register(addr_a);
        bridge.handle(from_plain(addr_a, 2, 0x01D0_0001)).await;
        assert_eq!(bridge.latched_source(plain.id), Some(addr_a));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_repeated_registration_before_the_new_port_sends_keeps_the_superseded_bar() {
        // The plain peer moves to another port on the same address, and its old socket keeps sending
        // the old stream after the re-registration. It passes the address gate; it must not latch
        // the fresh latch first, or the new port's stream is refused by SSRC for the rest of the call.
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let (_old_port, addr_old) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_new_port, addr_new) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_phone_b, addr_b) = phone(Ipv4Addr::new(127, 0, 0, 3)).await;
        let local = key(0xAA);
        let remote = key(0xBB);
        let bridge = SrtpBridge::new(datapath.clone());
        let register = |plain_peer: SocketAddr| {
            bridge.register(BridgeCallPlan {
                near_leg: None,
                far_leg: Some(SecureLeg::new(&local, &remote)),
                flows: vec![
                    BridgeFlowPlan {
                        endpoint: plain.id,
                        ingress_leg: None,
                        egress_leg: Some(BridgeLeg::Far),
                        accepted_source: SourceFilter::Exact(plain_peer.ip()),
                        latch: true,
                        out_endpoint: secure.id,
                        out_dst: addr_b,
                        rtcp_of: None,
                    },
                    BridgeFlowPlan {
                        endpoint: secure.id,
                        ingress_leg: Some(BridgeLeg::Far),
                        egress_leg: None,
                        accepted_source: SourceFilter::Exact(addr_b.ip()),
                        latch: true,
                        out_endpoint: plain.id,
                        out_dst: plain_peer,
                        rtcp_of: None,
                    },
                ],
            });
        };
        let from_plain = |source: SocketAddr, sequence: u16, ssrc: u32| RxPacket {
            endpoint: plain.id,
            source,
            arrival: 0,
            data: bytes::Bytes::from(rtp(sequence, ssrc)),
        };

        register(addr_old);
        bridge.handle(from_plain(addr_old, 1, 0x01D0_0001)).await;
        assert_eq!(bridge.latched_source(plain.id), Some(addr_old));

        register(addr_new);
        // The same answer again (a refresh, or a retried install) before the new port has sent.
        register(addr_new);
        for sequence in 2..5 {
            bridge
                .handle(from_plain(addr_old, sequence, 0x01D0_0001))
                .await;
        }
        assert_eq!(
            bridge.latched_source(plain.id),
            None,
            "the superseded port's stragglers do not latch"
        );

        bridge.handle(from_plain(addr_new, 1, 0x0E30_0002)).await;
        assert_eq!(
            bridge.latched_source(plain.id),
            Some(addr_new),
            "the new port's stream latches"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_moved_sdes_peers_bar_is_kept_with_its_key_and_lifted_with_a_new_one() {
        // The plain peer is keyed by SDES and moves to another port of its address. Its old socket
        // keeps sending: under the key the bridge still opens with, that is a straggler to bar; under
        // a new key it is the party itself (nothing of the old stream authenticates), heard and latched.
        for rekeyed in [false, true] {
            let datapath = UdpLoopbackDatapath::new();
            let plain = datapath.alloc_endpoint().await.expect("alloc plain");
            let secure = datapath.alloc_endpoint().await.expect("alloc secure");
            let (_old_port, addr_old) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
            let (_new_port, addr_new) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
            let (_phone_b, addr_b) = phone(Ipv4Addr::new(127, 0, 0, 3)).await;
            let bridge = SrtpBridge::new(datapath.clone());
            // What the engine sends the peer under, and what the peer sends under; the second answer
            // repeats them or replaces the peer's.
            let toward_peer = key(0xAA);
            let peer_first = key(0xBB);
            let peer_second = if rekeyed { key(0xCC) } else { key(0xBB) };
            let register = |plain_peer: SocketAddr, peer_key: &SrtpKeyMaterial| {
                bridge.register(BridgeCallPlan {
                    near_leg: Some(SecureLeg::new(&toward_peer, peer_key)),
                    far_leg: Some(SecureLeg::new(&key(0xDD), &key(0xEE))),
                    flows: vec![
                        BridgeFlowPlan {
                            endpoint: plain.id,
                            ingress_leg: Some(BridgeLeg::Near),
                            egress_leg: Some(BridgeLeg::Far),
                            accepted_source: SourceFilter::Exact(plain_peer.ip()),
                            latch: true,
                            out_endpoint: secure.id,
                            out_dst: addr_b,
                            rtcp_of: None,
                        },
                        BridgeFlowPlan {
                            endpoint: secure.id,
                            ingress_leg: Some(BridgeLeg::Far),
                            egress_leg: Some(BridgeLeg::Near),
                            accepted_source: SourceFilter::Exact(addr_b.ip()),
                            latch: true,
                            out_endpoint: plain.id,
                            out_dst: plain_peer,
                            rtcp_of: None,
                        },
                    ],
                });
            };
            let mut sender_first = SecureLeg::new(&peer_first, &toward_peer);
            let mut sender_second = SecureLeg::new(&peer_second, &toward_peer);
            let sealed = |leg: &mut SecureLeg, sequence: u16, ssrc: u32| {
                let mut out = Vec::new();
                leg.protect(&rtp(sequence, ssrc), &mut out).expect("seal");
                RxPacket {
                    endpoint: plain.id,
                    source: addr_old,
                    arrival: 0,
                    data: bytes::Bytes::from(out),
                }
            };
            register(addr_old, &peer_first);
            bridge
                .handle(RxPacket {
                    source: addr_old,
                    ..sealed(&mut sender_first, 1, 0x01D0_0001)
                })
                .await;
            assert_eq!(bridge.latched_source(plain.id), Some(addr_old));

            register(addr_new, &peer_second);
            register(addr_new, &peer_second);
            bridge
                .handle(sealed(&mut sender_second, 2, 0x01D0_0001))
                .await;
            let expected = if rekeyed { Some(addr_old) } else { None };
            assert_eq!(
                bridge.latched_source(plain.id),
                expected,
                "rekeyed: {rekeyed}: the old port's stream"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_repeated_registration_keeps_the_learned_stream_while_the_key_holds() {
        // The same peer answers again. A stranger that sends first afterwards must meet the latch the
        // peer taught, not an empty one that adopts it; under a new key the party itself latches afresh.
        for rekeyed in [false, true] {
            let datapath = UdpLoopbackDatapath::new();
            let plain = datapath.alloc_endpoint().await.expect("alloc plain");
            let secure = datapath.alloc_endpoint().await.expect("alloc secure");
            let (_peer, addr_peer) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
            let (_other, addr_other) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
            let (_phone_b, addr_b) = phone(Ipv4Addr::new(127, 0, 0, 3)).await;
            let bridge = SrtpBridge::new(datapath.clone());
            let toward_peer = key(0xAA);
            let peer_first = key(0xBB);
            let peer_second = if rekeyed { key(0xCC) } else { key(0xBB) };
            let register = |peer_key: &SrtpKeyMaterial| {
                bridge.register(BridgeCallPlan {
                    near_leg: Some(SecureLeg::new(&toward_peer, peer_key)),
                    far_leg: Some(SecureLeg::new(&key(0xDD), &key(0xEE))),
                    flows: vec![
                        BridgeFlowPlan {
                            endpoint: plain.id,
                            ingress_leg: Some(BridgeLeg::Near),
                            egress_leg: Some(BridgeLeg::Far),
                            accepted_source: SourceFilter::Exact(addr_peer.ip()),
                            latch: true,
                            out_endpoint: secure.id,
                            out_dst: addr_b,
                            rtcp_of: None,
                        },
                        BridgeFlowPlan {
                            endpoint: secure.id,
                            ingress_leg: Some(BridgeLeg::Far),
                            egress_leg: Some(BridgeLeg::Near),
                            accepted_source: SourceFilter::Exact(addr_b.ip()),
                            latch: true,
                            out_endpoint: plain.id,
                            out_dst: addr_peer,
                            rtcp_of: None,
                        },
                    ],
                });
            };
            let mut sender_first = SecureLeg::new(&peer_first, &toward_peer);
            let mut sender_second = SecureLeg::new(&peer_second, &toward_peer);
            let sealed = |leg: &mut SecureLeg, source: SocketAddr, sequence: u16, ssrc: u32| {
                let mut out = Vec::new();
                leg.protect(&rtp(sequence, ssrc), &mut out).expect("seal");
                RxPacket {
                    endpoint: plain.id,
                    source,
                    arrival: 0,
                    data: bytes::Bytes::from(out),
                }
            };
            register(&peer_first);
            bridge
                .handle(sealed(&mut sender_first, addr_peer, 1, 0x01D0_0001))
                .await;
            assert_eq!(bridge.latched_source(plain.id), Some(addr_peer));

            register(&peer_second);
            // A second stream under a new SSRC from another port of the address, sealed under the
            // key the bridge opens with now.
            bridge
                .handle(sealed(&mut sender_second, addr_other, 1, 0x0D0D_0002))
                .await;
            let expected = if rekeyed { addr_other } else { addr_peer };
            assert_eq!(
                bridge.latched_source(plain.id),
                Some(expected),
                "rekeyed: {rekeyed}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_peer_that_stays_on_its_superseded_port_latches_once_the_bar_has_run_out() {
        // The plain peer re-answers from another port on the same address but goes on sending only
        // from the old one. Inside the bar's window that is a straggler and refused; once the window
        // has passed it is the peer's own stream, and the old port latches like any source
        // (docs/security-and-nat.md §4 layer 3, "superseded").
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let (_old_port, addr_old) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_new_port, addr_new) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_phone_b, addr_b) = phone(Ipv4Addr::new(127, 0, 0, 3)).await;
        let local = key(0xAA);
        let remote = key(0xBB);
        let bridge = SrtpBridge::new(datapath.clone());
        let register = |plain_peer: SocketAddr| {
            bridge.register(BridgeCallPlan {
                near_leg: None,
                far_leg: Some(SecureLeg::new(&local, &remote)),
                flows: vec![
                    BridgeFlowPlan {
                        endpoint: plain.id,
                        ingress_leg: None,
                        egress_leg: Some(BridgeLeg::Far),
                        accepted_source: SourceFilter::Exact(plain_peer.ip()),
                        latch: true,
                        out_endpoint: secure.id,
                        out_dst: addr_b,
                        rtcp_of: None,
                    },
                    BridgeFlowPlan {
                        endpoint: secure.id,
                        ingress_leg: Some(BridgeLeg::Far),
                        egress_leg: None,
                        accepted_source: SourceFilter::Exact(addr_b.ip()),
                        latch: true,
                        out_endpoint: plain.id,
                        out_dst: plain_peer,
                        rtcp_of: None,
                    },
                ],
            });
        };
        let from_plain = |sequence: u16, arrival: u64| RxPacket {
            endpoint: plain.id,
            source: addr_old,
            arrival,
            data: bytes::Bytes::from(rtp(sequence, 0x01D0_0001)),
        };

        register(addr_old);
        bridge.handle(from_plain(1, datapath.now_micros())).await;
        assert_eq!(bridge.latched_source(plain.id), Some(addr_old));

        let barred_at = datapath.now_micros();
        register(addr_new);
        bridge.handle(from_plain(2, barred_at)).await;
        bridge
            .handle(from_plain(3, barred_at + SUPERSEDED_BAR_MICROS - 1))
            .await;
        assert_eq!(
            bridge.latched_source(plain.id),
            None,
            "inside the window the old port is a straggler"
        );

        bridge
            .handle(from_plain(4, barred_at + SUPERSEDED_BAR_MICROS))
            .await;
        assert_eq!(
            bridge.latched_source(plain.id),
            Some(addr_old),
            "after it, a peer that stayed on its old port is heard"
        );
    }

    /// The peer's answered key, by value — `SrtpContext::from_key_material` takes a reference and the
    /// test above holds its own copy.
    fn harness_key(material: &SrtpKeyMaterial) -> SrtpKeyMaterial {
        *material
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ice_managed_bridge_leg_is_never_steered_by_media() {
        // On an ICE leg an authenticated connectivity check is the only thing that may move the
        // destination (docs/security-and-nat.md §4 layer 4), which is why the plan can switch the
        // latch off. Media from a source the agent never validated must not re-point the reply.
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let (phone_a, addr_a) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (_phone_b, addr_b) = phone(Ipv4Addr::new(127, 0, 0, 3)).await;
        datapath
            .install_flow(plain.id, FlowAction::Redirect)
            .expect("redirect plain");
        let bridge = SrtpBridge::new(datapath.clone());
        bridge.register(BridgeCallPlan {
            near_leg: None,
            far_leg: Some(SecureLeg::new(&key(0xAA), &key(0xBB))),
            flows: vec![BridgeFlowPlan {
                endpoint: plain.id,
                ingress_leg: None,
                egress_leg: Some(BridgeLeg::Far),
                accepted_source: SourceFilter::Exact(addr_a.ip()),
                latch: false,
                out_endpoint: secure.id,
                out_dst: addr_b,
                rtcp_of: None,
            }],
        });
        bridge
            .handle(RxPacket {
                endpoint: plain.id,
                source: addr_a,
                arrival: 0,
                data: bytes::Bytes::from(rtp(1, 0x6666_6666)),
            })
            .await;
        assert_eq!(
            bridge.latched_source(plain.id),
            None,
            "an ICE-managed leg learns nothing from media"
        );
        drop(phone_a);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn off_source_packet_is_gated_out() {
        let (harness, _phone_a, (phone_b, _)) = live_bridge().await;
        // An attacker on a different IP sprays the plain endpoint — the bridge's source gate drops
        // it before any crypto/forward (RTPBleed defence on the Redirect path).
        let (attacker, _) = phone(Ipv4Addr::new(127, 0, 0, 9)).await;
        attacker
            .send_to(&rtp(1, 0xDEAD), harness.plain_addr)
            .await
            .expect("attacker send");
        let mut scratch = [0u8; 2048];
        assert!(
            timeout(NEGATIVE, phone_b.recv_from(&mut scratch))
                .await
                .is_err(),
            "an off-source packet must never reach the peer"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn garbage_on_the_secure_leg_fails_auth_and_is_dropped() {
        let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
        // A forged/unauthenticated datagram from the signalled secure peer fails SRTP auth → dropped.
        phone_b
            .send_to(&rtp(1, 0x3333), harness.secure_addr)
            .await
            .expect("send garbage");
        let mut scratch = [0u8; 2048];
        assert!(
            timeout(NEGATIVE, phone_a.recv_from(&mut scratch))
                .await
                .is_err(),
            "an unauthenticated SRTP packet must not be forwarded to the plain leg"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dispatcher_routes_owned_to_bridge_and_rest_to_turn() {
        let datapath = UdpLoopbackDatapath::new();
        let owned = datapath.alloc_endpoint().await.expect("alloc");
        let bridge = Arc::new(SrtpBridge::new(datapath));
        bridge.register(BridgeCallPlan {
            near_leg: None,
            far_leg: Some(SecureLeg::new(&key(1), &key(2))),
            flows: vec![BridgeFlowPlan {
                endpoint: owned.id,
                ingress_leg: Some(BridgeLeg::Far),
                egress_leg: None,
                accepted_source: SourceFilter::Any,
                latch: true,
                out_endpoint: owned.id,
                out_dst: owned.local_addr,
                rtcp_of: None,
            }],
        });

        let (feed, redirect_rx) = flume::unbounded();
        let (turn_tx, turn_rx) = flume::bounded(16);
        let media = Arc::new(crate::media_pipeline::MediaRegistry::default());
        let ws = Arc::new(crate::ws_bridge::WsRegistry::default());
        let conference = Arc::new(crate::conference::ConferenceRegistry::default());
        tokio::spawn(run_redirect_dispatcher(
            redirect_rx,
            bridge.clone(),
            media,
            ws,
            conference,
            Some(turn_tx),
        ));

        // A datagram for an endpoint the bridge does not own is routed to the TURN sink.
        let other = EndpointId(987_654);
        feed.send(RxPacket {
            endpoint: other,
            source: "127.0.0.1:5000".parse().expect("addr"),
            arrival: 0,
            data: Bytes::from_static(b"turn-relay-data"),
        })
        .expect("feed");
        let routed = timeout(SHORT, turn_rx.recv_async())
            .await
            .expect("no timeout")
            .expect("packet");
        assert_eq!(routed.endpoint, other);

        // A datagram for a bridge-owned endpoint is consumed by the bridge (it fails crypto and is
        // dropped here, but it must never be misrouted to TURN).
        feed.send(RxPacket {
            endpoint: owned.id,
            source: "127.0.0.1:5001".parse().expect("addr"),
            arrival: 0,
            data: Bytes::from_static(b"not-a-valid-srtp-packet"),
        })
        .expect("feed");
        assert!(
            timeout(NEGATIVE, turn_rx.recv_async()).await.is_err(),
            "a bridge-owned datagram must not be routed to TURN"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deregister_stops_owning_the_endpoints() {
        let (harness, (_phone_a, _), _phone_b) = live_bridge().await;
        let _ = &harness;
        // owns() reflects registration; after deregister the dispatcher routes elsewhere.
        // (Exercised via the public predicate on a fresh bridge to avoid racing the live dispatcher.)
        let datapath = UdpLoopbackDatapath::new();
        let endpoint = datapath.alloc_endpoint().await.expect("alloc");
        let bridge = SrtpBridge::new(datapath);
        bridge.register(BridgeCallPlan {
            near_leg: None,
            far_leg: Some(SecureLeg::new(&key(1), &key(2))),
            flows: vec![BridgeFlowPlan {
                endpoint: endpoint.id,
                ingress_leg: Some(BridgeLeg::Far),
                egress_leg: None,
                accepted_source: SourceFilter::Any,
                latch: true,
                out_endpoint: endpoint.id,
                out_dst: endpoint.local_addr,
                rtcp_of: None,
            }],
        });
        assert!(bridge.owns(endpoint.id));
        assert_eq!(bridge.flow_count(), 1, "one registered flow");
        bridge.deregister([endpoint.id]);
        assert!(!bridge.owns(endpoint.id));
        assert_eq!(bridge.flow_count(), 0, "the flow drains with the endpoint");
        assert_eq!(bridge.latched_count(), 0, "nothing was ever latched");
    }

    // --- Lawful-interception content delivery (ETSI TS 103 221-2 X3) --------------------------
    //
    // A crypto bridge relays without ever reaching the media pipeline, so a same-codec SDES or
    // WebRTC call — the ordinary app-client shape — has no pipeline tap to fire. These pin that the
    // bridge itself delivers, on plaintext, and only for packets it accepted.

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn x3_on_a_bridged_call_delivers_plaintext_in_both_directions() {
        let (harness, (phone_a, addr_a), (phone_b, addr_b)) = live_bridge().await;
        let (factory, delivery) = crate::x3::x3_channel(64);
        // Target on the plain leg: its own ingress is "from the target", the secure peer's is
        // "to the target".
        let (from_target, to_target) = crate::x3::ingress_directions(true);
        assert!(harness.bridge.set_x3_tap(
            harness.plain_endpoint,
            factory.tap(harness.plain_addr, from_target)
        ));
        assert!(harness.bridge.set_x3_tap(
            harness.secure_endpoint,
            factory.tap(harness.secure_addr, to_target)
        ));

        // Plain leg → secure peer. The bridge encrypts, but the intercepted copy is the plaintext
        // ingress, not the ciphertext it emitted.
        let plain = rtp(1, 0x1111_1111);
        phone_a
            .send_to(&plain, harness.plain_addr)
            .await
            .expect("send plain");
        let on_wire = recv(&phone_b).await;
        assert_ne!(on_wire, plain, "the peer really did receive ciphertext");

        let delivered = timeout(SHORT, delivery.packets.recv_async())
            .await
            .expect("no timeout")
            .expect("delivered");
        assert_eq!(
            delivered.payload, plain,
            "X3 delivers the plaintext ingress"
        );
        assert_eq!(delivered.direction, from_target);
        assert_eq!(delivered.source, addr_a);
        assert_eq!(delivered.destination, harness.plain_addr);

        // Secure peer → plain leg. Here the ciphertext is the ingress, so the intercepted copy must
        // be what the bridge *decrypted*.
        // Phone B encrypts with its answered (remote) key, as the peer does on the wire.
        let mut peer = SrtpContext::from_key_material(&harness.remote);
        let peer_plain = rtp(2, 0x2222_2222);
        let mut sealed = Vec::new();
        peer.protect(&peer_plain, &mut sealed)
            .expect("peer encrypt");
        assert_ne!(sealed, peer_plain);
        phone_b
            .send_to(&sealed, harness.secure_addr)
            .await
            .expect("send secure");
        let _ = recv(&phone_a).await;

        let delivered = timeout(SHORT, delivery.packets.recv_async())
            .await
            .expect("no timeout")
            .expect("delivered");
        assert_eq!(
            delivered.payload, peer_plain,
            "X3 delivers the decrypted RTP, never the wire ciphertext"
        );
        assert_eq!(delivered.direction, to_target);
        assert_eq!(delivered.source, addr_b);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn x3_on_a_bridged_call_delivers_nothing_for_a_packet_that_fails_authentication() {
        let (harness, _phone_a, (phone_b, _)) = live_bridge().await;
        let (factory, delivery) = crate::x3::x3_channel(64);
        harness.bridge.set_x3_tap(
            harness.secure_endpoint,
            factory.tap(
                harness.secure_addr,
                siphon_rtp_li::PayloadDirection::FromTarget,
            ),
        );

        // Never SRTP-protected, so `unprotect` fails and the bridge drops it before the tap.
        phone_b
            .send_to(&rtp(1, 0x3333_3333), harness.secure_addr)
            .await
            .expect("send forged");

        assert!(
            timeout(NEGATIVE, delivery.packets.recv_async())
                .await
                .is_err(),
            "a packet failing SRTP authentication must never be delivered as target content"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn x3_on_a_bridged_call_delivers_nothing_from_an_unsignalled_source() {
        let (harness, _phone_a, _phone_b) = live_bridge().await;
        let (factory, delivery) = crate::x3::x3_channel(64);
        harness.bridge.set_x3_tap(
            harness.plain_endpoint,
            factory.tap(
                harness.plain_addr,
                siphon_rtp_li::PayloadDirection::FromTarget,
            ),
        );

        // The bridge's RTPBleed gate runs before the tap, so an injected stream is not attributed
        // to the target.
        let (attacker, _) = phone(Ipv4Addr::new(127, 0, 0, 9)).await;
        attacker
            .send_to(&rtp(1, 0x4444_4444), harness.plain_addr)
            .await
            .expect("send");

        assert!(
            timeout(NEGATIVE, delivery.packets.recv_async())
                .await
                .is_err(),
            "a packet from an unsignalled source must not be delivered"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn clearing_the_x3_tap_stops_bridged_delivery() {
        let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
        let (factory, delivery) = crate::x3::x3_channel(64);
        harness.bridge.set_x3_tap(
            harness.plain_endpoint,
            factory.tap(
                harness.plain_addr,
                siphon_rtp_li::PayloadDirection::FromTarget,
            ),
        );

        phone_a
            .send_to(&rtp(1, 0x5555_5555), harness.plain_addr)
            .await
            .expect("send");
        let _ = recv(&phone_b).await;
        assert!(timeout(SHORT, delivery.packets.recv_async()).await.is_ok());

        harness.bridge.clear_x3_tap(harness.plain_endpoint);
        harness.bridge.clear_x3_tap(harness.plain_endpoint); // idempotent

        phone_a
            .send_to(&rtp(2, 0x5555_5555), harness.plain_addr)
            .await
            .expect("send");
        let _ = recv(&phone_b).await; // the call keeps relaying
        assert!(
            timeout(NEGATIVE, delivery.packets.recv_async())
                .await
                .is_err(),
            "no content is delivered after the interception is detached"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tapping_an_endpoint_this_bridge_does_not_own_reports_failure() {
        // The engine unwinds on this rather than reporting an interception that taps nothing.
        let (harness, _phone_a, _phone_b) = live_bridge().await;
        let (factory, _delivery) = crate::x3::x3_channel(4);
        assert!(!harness.bridge.set_x3_tap(
            EndpointId(9_999),
            factory.tap(
                harness.plain_addr,
                siphon_rtp_li::PayloadDirection::FromTarget
            ),
        ));
    }

    /// Seal `plaintext` as the secure peer does and send it to the bridge's secure endpoint.
    async fn send_from_secure_peer(
        harness: &Harness,
        phone_b: &UdpSocket,
        peer: &mut SrtpContext,
        plaintext: &[u8],
    ) {
        let mut sealed = Vec::new();
        peer.protect(plaintext, &mut sealed).expect("peer encrypt");
        phone_b
            .send_to(&sealed, harness.secure_addr)
            .await
            .expect("send secure");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_plain_taps_on_one_endpoint_each_receive_the_decrypted_media() {
        // A tee and a recording on the same bridged leg. One tap slot would have the second
        // attach silence the first; each is keyed by its own tag and removed by it.
        let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
        let (tee, tee_received) = flume::bounded(8);
        let (recording, recording_received) = flume::bounded(8);
        assert!(harness
            .bridge
            .add_plain_tap(harness.secure_endpoint, "tee-1", tee));
        assert!(harness
            .bridge
            .add_plain_tap(harness.secure_endpoint, "rec-1", recording));

        let mut peer = SrtpContext::from_key_material(&harness.remote);
        let first = rtp(1, 0x2222_2222);
        send_from_secure_peer(&harness, &phone_b, &mut peer, &first).await;
        assert_eq!(recv(&phone_a).await, first, "the relay is untouched");
        for received in [&tee_received, &recording_received] {
            let copy = timeout(SHORT, received.recv_async())
                .await
                .expect("a tap copy arrives")
                .expect("tap open");
            assert_eq!(copy.as_ref(), first.as_slice(), "decrypted, not ciphertext");
        }

        harness
            .bridge
            .remove_plain_tap(harness.secure_endpoint, "tee-1");
        let second = rtp(2, 0x2222_2222);
        send_from_secure_peer(&harness, &phone_b, &mut peer, &second).await;
        let copy = timeout(SHORT, recording_received.recv_async())
            .await
            .expect("the recording still hears the leg")
            .expect("tap open");
        assert_eq!(copy.as_ref(), second.as_slice());
        assert!(
            matches!(timeout(SHORT, tee_received.recv_async()).await, Ok(Err(_))),
            "the removed tap is closed and was offered nothing more"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_plain_tap_survives_the_calls_flows_being_re_registered() {
        // A renegotiation (a hold re-INVITE) re-registers a live call's flows. Whatever taps the
        // call must keep hearing it afterwards.
        let (harness, (_phone_a, addr_a), (phone_b, addr_b)) = live_bridge().await;
        let (recording, received) = flume::bounded(8);
        assert!(harness
            .bridge
            .add_plain_tap(harness.secure_endpoint, "rec-1", recording));

        harness.bridge.register(BridgeCallPlan {
            near_leg: None,
            far_leg: Some(SecureLeg::new(&harness.local, &harness.remote)),
            flows: vec![
                BridgeFlowPlan {
                    endpoint: harness.plain_endpoint,
                    ingress_leg: None,
                    egress_leg: Some(BridgeLeg::Far),
                    accepted_source: SourceFilter::Exact(addr_a.ip()),
                    latch: true,
                    out_endpoint: harness.secure_endpoint,
                    out_dst: addr_b,
                    rtcp_of: None,
                },
                BridgeFlowPlan {
                    endpoint: harness.secure_endpoint,
                    ingress_leg: Some(BridgeLeg::Far),
                    egress_leg: None,
                    accepted_source: SourceFilter::Exact(addr_b.ip()),
                    latch: true,
                    out_endpoint: harness.plain_endpoint,
                    out_dst: addr_a,
                    rtcp_of: None,
                },
            ],
        });

        let mut peer = SrtpContext::from_key_material(&harness.remote);
        let plaintext = rtp(7, 0x2222_2222);
        send_from_secure_peer(&harness, &phone_b, &mut peer, &plaintext).await;
        let copy = timeout(SHORT, received.recv_async())
            .await
            .expect("the tap outlives the re-registration")
            .expect("tap open");
        assert_eq!(copy.as_ref(), plaintext.as_slice());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_interception_survives_the_calls_flows_being_re_registered() {
        // A warrant is served on the call, not on one negotiation of it. A re-INVITE re-registers
        // the bridge's flows, and a flow rebuilt without its tap would end the delivery silently:
        // the call keeps relaying, the interception still reports itself attached, and the agency
        // receives nothing from the hold onwards.
        let (harness, (phone_a, addr_a), (phone_b, addr_b)) = live_bridge().await;
        let (factory, delivery) = crate::x3::x3_channel(8);
        assert!(harness.bridge.set_x3_tap(
            harness.secure_endpoint,
            factory.tap(
                harness.secure_addr,
                siphon_rtp_li::PayloadDirection::FromTarget
            ),
        ));

        harness.bridge.register(BridgeCallPlan {
            near_leg: None,
            far_leg: Some(SecureLeg::new(&harness.local, &harness.remote)),
            flows: vec![
                BridgeFlowPlan {
                    endpoint: harness.plain_endpoint,
                    ingress_leg: None,
                    egress_leg: Some(BridgeLeg::Far),
                    accepted_source: SourceFilter::Exact(addr_a.ip()),
                    latch: true,
                    out_endpoint: harness.secure_endpoint,
                    out_dst: addr_b,
                    rtcp_of: None,
                },
                BridgeFlowPlan {
                    endpoint: harness.secure_endpoint,
                    ingress_leg: Some(BridgeLeg::Far),
                    egress_leg: None,
                    accepted_source: SourceFilter::Exact(addr_b.ip()),
                    latch: true,
                    out_endpoint: harness.plain_endpoint,
                    out_dst: addr_a,
                    rtcp_of: None,
                },
            ],
        });

        let mut peer = SrtpContext::from_key_material(&harness.remote);
        let plaintext = rtp(7, 0x2222_2222);
        send_from_secure_peer(&harness, &phone_b, &mut peer, &plaintext).await;
        assert_eq!(recv(&phone_a).await, plaintext, "the call keeps relaying");
        let delivered = timeout(SHORT, delivery.packets.recv_async())
            .await
            .expect("the interception outlives the re-registration")
            .expect("delivery open");
        assert_eq!(delivered.payload.as_slice(), plaintext.as_slice());

        // Detaching still ends it, on the rebuilt flow as on the original.
        harness.bridge.clear_x3_tap(harness.secure_endpoint);
        send_from_secure_peer(&harness, &phone_b, &mut peer, &rtp(8, 0x2222_2222)).await;
        let _ = recv(&phone_a).await;
        assert!(timeout(NEGATIVE, delivery.packets.recv_async())
            .await
            .is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_plain_tap_on_an_endpoint_this_bridge_does_not_own_reports_failure() {
        // The engine unwinds on this rather than reporting a recording that taps nothing.
        let (harness, _phone_a, _phone_b) = live_bridge().await;
        let (tap, _received) = flume::bounded(1);
        assert!(!harness
            .bridge
            .add_plain_tap(EndpointId(9_999), "rec-1", tap));
        harness.bridge.remove_plain_tap(EndpointId(9_999), "rec-1"); // idempotent
    }
    // ---- Holding the flows in the decoding actor and taking them back (srtp_bridge/hold.rs) ----

    /// What a held call hands the next owner, read from the live harness.
    fn endpoints(harness: &Harness) -> [EndpointId; 2] {
        [harness.plain_endpoint, harness.secure_endpoint]
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hold_view_reads_the_flows_and_the_leg_without_changing_the_bridge() {
        let (harness, (phone_a, _), (_phone_b, addr_b)) = live_bridge().await;
        phone_a
            .send_to(&rtp(1, 0x1111_1111), harness.plain_addr)
            .await
            .expect("send");
        let view = harness
            .bridge
            .hold_view(&endpoints(&harness))
            .expect("a bridged call");
        assert_eq!(view.plans.len(), 2);
        let toward_b = view
            .plans
            .iter()
            .find(|plan| plan.endpoint == harness.plain_endpoint)
            .expect("the plain flow");
        assert_eq!(toward_b.out_dst, addr_b);
        assert_eq!(toward_b.egress_leg, Some(BridgeLeg::Far));
        assert!(view.far_leg.is_some() && view.near_leg.is_none());
        assert!(harness.bridge.owns(harness.plain_endpoint), "nothing moved");
        assert!(
            harness.bridge.hold_view(&[EndpointId(9_999)]).is_none(),
            "an endpoint the bridge does not own is not a call to hold"
        );
        assert!(harness.bridge.hold_view(&[]).is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn holding_seals_the_flows_at_the_last_packet_they_forwarded() {
        let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
        for sequence in 40..43 {
            phone_a
                .send_to(&rtp(sequence, 0x1111_1111), harness.plain_addr)
                .await
                .expect("send");
            let _ = recv(&phone_b).await;
        }
        let held = harness.bridge.hold(&endpoints(&harness));
        assert_eq!(held.len(), 2);
        let plain = held
            .iter()
            .find(|flow| flow.endpoint == harness.plain_endpoint)
            .expect("the plain flow");
        let last = plain.last.expect("it forwarded");
        assert_eq!(last.position.ssrc, 0x1111_1111);
        assert_eq!(last.position.sequence, 42);
        assert!(!harness.bridge.owns(harness.plain_endpoint));
        assert!(!harness.bridge.owns(harness.secure_endpoint));

        // Whatever still reaches the dispatcher is nobody's: it is not forwarded.
        phone_a
            .send_to(&rtp(43, 0x1111_1111), harness.plain_addr)
            .await
            .expect("send");
        assert!(
            timeout(NEGATIVE, phone_b.recv_from(&mut [0u8; 2048]))
                .await
                .is_err(),
            "a released flow forwards nothing"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rebuilt_flow_continues_the_stream_the_actor_left_over_the_same_leg() {
        use crate::egress_track::StreamPosition;
        let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
        let mut at_b = SrtpContext::from_key_material(&harness.local);
        phone_a
            .send_to(&rtp(40, 0x1111_1111), harness.plain_addr)
            .await
            .expect("send");
        let mut plain = Vec::new();
        at_b.unprotect(&recv(&phone_b).await, &mut plain)
            .expect("B decrypts");

        let view = harness
            .bridge
            .hold_view(&endpoints(&harness))
            .expect("view");
        let held = harness.bridge.hold(&endpoints(&harness));
        // The actor sent sequences 41..=60 under the same SSRC, so its next one is 61.
        harness.bridge.register_shared(hold::SharedBridgePlan {
            near_leg: view.near_leg,
            far_leg: view.far_leg,
            flows: view.plans,
            carried: held
                .into_iter()
                .map(|flow| hold::CarriedFlow {
                    awaiting: false,
                    endpoint: flow.endpoint,
                    resume: (flow.endpoint == harness.plain_endpoint).then_some(StreamPosition {
                        ssrc: 0x1111_1111,
                        sequence: 61,
                        timestamp: 9_760,
                        cycles: 0,
                    }),
                    taps: flow.taps,
                })
                .collect(),
        });

        // The peer's own numbering is unrelated; B must still see 61, 62 under the same SSRC, and
        // its independent context decrypts both (same key, same ROC bookkeeping).
        for (peer_sequence, expected) in [(7u16, 61u16), (8, 62)] {
            phone_a
                .send_to(&rtp(peer_sequence, 0x1111_1111), harness.plain_addr)
                .await
                .expect("send");
            let mut clear = Vec::new();
            at_b.unprotect(&recv(&phone_b).await, &mut clear)
                .expect("B decrypts the continued stream");
            assert_eq!(u16::from_be_bytes([clear[2], clear[3]]), expected);
            assert_eq!(&clear[8..12], &0x1111_1111u32.to_be_bytes());
        }
        // A different SSRC is a new stream and is not renumbered.
        phone_a
            .send_to(&rtp(500, 0x2222_2222), harness.plain_addr)
            .await
            .expect("send");
        let mut clear = Vec::new();
        at_b.unprotect(&recv(&phone_b).await, &mut clear)
            .expect("decrypts");
        assert_eq!(u16::from_be_bytes([clear[2], clear[3]]), 500);
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_bridge_never_sends_the_same_srtp_index_twice() {
        // RFC 3711 §9.1: one keystream per (key, SSRC, index). The send window of the leg refuses a
        // packet it has already sent, whoever relays it.
        let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
        let mut at_b = SrtpContext::from_key_material(&harness.local);
        for _ in 0..2 {
            phone_a
                .send_to(&rtp(5, 0x1111_1111), harness.plain_addr)
                .await
                .expect("send");
        }
        let mut clear = Vec::new();
        at_b.unprotect(&recv(&phone_b).await, &mut clear)
            .expect("the first goes out");
        assert!(
            timeout(NEGATIVE, phone_b.recv_from(&mut [0u8; 2048]))
                .await
                .is_err(),
            "its duplicate is refused at the sender"
        );
        // A reordered packet whose index was never sent still goes.
        for sequence in [8u16, 7] {
            phone_a
                .send_to(&rtp(sequence, 0x1111_1111), harness.plain_addr)
                .await
                .expect("send");
            at_b.unprotect(&recv(&phone_b).await, &mut clear)
                .expect("reordered but unsent");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_re_registration_that_keeps_the_key_keeps_the_continued_numbering() {
        use crate::egress_track::StreamPosition;
        let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
        let mut at_b = SrtpContext::from_key_material(&harness.local);
        phone_a
            .send_to(&rtp(40, 0x1111_1111), harness.plain_addr)
            .await
            .expect("send");
        let mut clear = Vec::new();
        at_b.unprotect(&recv(&phone_b).await, &mut clear)
            .expect("B decrypts");

        let view = harness
            .bridge
            .hold_view(&endpoints(&harness))
            .expect("view");
        let held = harness.bridge.hold(&endpoints(&harness));
        let plan = |view: &hold::BridgeView, held: Vec<hold::HeldFlow>| hold::SharedBridgePlan {
            near_leg: view.near_leg.clone(),
            far_leg: view.far_leg.clone(),
            flows: view.plans.clone(),
            carried: held
                .into_iter()
                .map(|flow| hold::CarriedFlow {
                    awaiting: false,
                    endpoint: flow.endpoint,
                    resume: (flow.endpoint == harness.plain_endpoint).then_some(StreamPosition {
                        ssrc: 0x1111_1111,
                        sequence: 61,
                        timestamp: 9_760,
                        cycles: 0,
                    }),
                    taps: flow.taps,
                })
                .collect(),
        };
        harness.bridge.register_shared(plan(&view, held));
        phone_a
            .send_to(&rtp(7, 0x1111_1111), harness.plain_addr)
            .await
            .expect("send");
        at_b.unprotect(&recv(&phone_b).await, &mut clear)
            .expect("61");
        assert_eq!(u16::from_be_bytes([clear[2], clear[3]]), 61);

        // The same call is registered again over the same leg (an unchanged-key re-offer).
        harness.bridge.register_shared(hold::SharedBridgePlan {
            near_leg: view.near_leg.clone(),
            far_leg: view.far_leg.clone(),
            flows: view.plans.clone(),
            carried: Vec::new(),
        });
        phone_a
            .send_to(&rtp(8, 0x1111_1111), harness.plain_addr)
            .await
            .expect("send");
        at_b.unprotect(&recv(&phone_b).await, &mut clear)
            .expect("62");
        assert_eq!(
            u16::from_be_bytes([clear[2], clear[3]]),
            62,
            "the offset a release left survives a re-registration under the same key"
        );
    }

    /// A bridge whose secure endpoint runs ICE (credentials armed, no pair validated yet), signalled
    /// toward a TEST-NET-1 address nothing answers on: the plain peer's RTP goes out of the secure
    /// endpoint, so the egress is the ICE one.
    async fn ice_egress_bridge() -> (
        Arc<SrtpBridge<UdpLoopbackDatapath>>,
        UdpLoopbackDatapath,
        (EndpointId, EndpointId),
        (UdpSocket, SocketAddr),
        (UdpSocket, SocketAddr),
    ) {
        use siphon_rtp_datapath::IceConfig;
        let datapath = UdpLoopbackDatapath::new();
        let plain = datapath.alloc_endpoint().await.expect("alloc plain");
        let secure = datapath.alloc_endpoint().await.expect("alloc secure");
        let (phone_a, addr_a) = phone(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (phone_b, addr_b) = phone(Ipv4Addr::new(127, 0, 0, 3)).await;
        for endpoint in [plain.id, secure.id] {
            datapath
                .install_flow(endpoint, FlowAction::Redirect)
                .expect("redirect");
        }
        datapath.set_ice(
            secure.id,
            Some(IceConfig {
                local_ufrag: "AAAAAA".to_owned(),
                local_pwd: "apasswordapasswordapas".to_owned(),
            }),
        );
        let signalled: SocketAddr = "192.0.2.77:4000".parse().expect("signalled");
        let bridge = Arc::new(SrtpBridge::new(datapath.clone()));
        bridge.register(BridgeCallPlan {
            near_leg: None,
            far_leg: Some(SecureLeg::new(&key(0xAA), &key(0xBB))),
            flows: vec![
                BridgeFlowPlan {
                    endpoint: plain.id,
                    ingress_leg: None,
                    egress_leg: Some(BridgeLeg::Far),
                    accepted_source: SourceFilter::Exact(addr_a.ip()),
                    latch: true,
                    out_endpoint: secure.id,
                    out_dst: signalled,
                    rtcp_of: None,
                },
                BridgeFlowPlan {
                    endpoint: secure.id,
                    ingress_leg: Some(BridgeLeg::Far),
                    egress_leg: None,
                    accepted_source: SourceFilter::Any,
                    latch: true,
                    out_endpoint: plain.id,
                    out_dst: addr_a,
                    rtcp_of: None,
                },
            ],
        });
        let rx = datapath.rx();
        let dispatch = bridge.clone();
        tokio::spawn(async move {
            while let Ok(packet) = rx.recv_async().await {
                dispatch.handle(packet).await;
            }
        });
        (
            bridge,
            datapath,
            (plain.id, secure.id),
            (phone_a, plain.local_addr),
            (phone_b, addr_b),
        )
    }

    /// Toward an endpoint that runs ICE and has no validated pair, a datagram is dropped and counted
    /// (never sent to the signalled address, RFC 8445 §12.1.1); once a pair is validated the same
    /// stream goes to that pair, not to the signalled address. The drop is asserted on the datapath's
    /// own counter, so it is red if the bridge sends toward the signalled address instead.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ice_egress_drops_and_counts_until_a_pair_is_validated_then_sends_to_it() {
        let (bridge, datapath, (plain, secure), (phone_a, plain_addr), (phone_b, addr_b)) =
            ice_egress_bridge().await;
        assert_eq!(
            bridge.ice_path_count(),
            1,
            "the secure endpoint is followed"
        );
        let before = datapath.stats(plain).expect("stats").packets_dropped;
        for sequence in 0..3 {
            phone_a
                .send_to(&rtp(sequence, 0x1111_1111), plain_addr)
                .await
                .expect("send");
        }
        let mut buffer = [0u8; 2048];
        assert!(
            timeout(NEGATIVE, phone_b.recv_from(&mut buffer))
                .await
                .is_err(),
            "nothing is sent before a pair is validated"
        );
        let counted = datapath.stats(plain).expect("stats").packets_dropped - before;
        assert!(
            counted >= 3,
            "each datagram toward a pair-less ICE endpoint is counted as dropped, counted {counted}"
        );
        // A check validates B's pair.
        datapath.adopt_source(secure, addr_b);
        phone_a
            .send_to(&rtp(10, 0x1111_1111), plain_addr)
            .await
            .expect("send");
        let sent = recv(&phone_b).await;
        assert!(sent.len() > 12, "the stream reaches the validated pair");
    }

    /// `ice_disarmed` narrows an ICE endpoint's open gate to the address its peer signalled and stops
    /// the bridge following a pair, so a re-answer that disarms the leg never leaves an open gate on
    /// a datapath that no longer gates it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_disarmed_ice_endpoint_is_gated_on_the_signalled_address() {
        let (bridge, _datapath, (_, secure), _, _) = ice_egress_bridge().await;
        assert_eq!(bridge.accepted_source(secure), Some(SourceFilter::Any));
        bridge.ice_disarmed(secure);
        assert_eq!(bridge.ice_path_count(), 0);
        assert_eq!(
            bridge.accepted_source(secure),
            Some(SourceFilter::Exact("192.0.2.77".parse().expect("ip"))),
            "the gate is the signalled peer, not open"
        );
        // Disarming an endpoint that is not followed changes nothing.
        bridge.ice_disarmed(secure);
        assert_eq!(
            bridge.accepted_source(secure),
            Some(SourceFilter::Exact("192.0.2.77".parse().expect("ip")))
        );
    }

    /// What RTCP does across a bridge that renumbers its RTP (RFC 3550 §7.1).
    mod rtcp_tests;
}
