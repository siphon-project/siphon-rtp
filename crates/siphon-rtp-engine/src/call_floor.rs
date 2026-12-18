//! The MCPTT floor-control stream of a two-party call (3GPP TS 24.380 §8; SDP per TS 24.379).
//!
//! A call whose party offers or answers `m=application <port> udp MCPTT` gets that stream
//! **terminated** on one engine endpoint per party: unlike audio it is not relayed to the other
//! party, because the floor is the controller's to arbitrate. Every RTCP APP packet arriving on it
//! becomes an [`siphon_rtp_proto::Event::RtcpApp`] for the controller that owns the call, and `send_rtcp_app` sends one
//! to a party.
//!
//! One actor owns the state of every call's floor legs (single-owner state, no lock over a leg): the
//! floor is low-rate, so a task per leg would cost more than the work. It is started on first use.
//! The synchronous core, [`CallFloors`], has no sockets and no tasks, so it is unit-tested directly.
//!
//! The gate is the one the forwarding room's floor stream runs (docs/security-and-nat.md §4 layer
//! 5h): the signalled source (layer 2), then the learn-once latch (`OpaqueLatch`) because the
//! stream has no SSRC to prove a rebind with.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use dashmap::DashMap;
use siphon_rtp_datapath::{Datapath, EndpointId, RxPacket, SourceFilter};
use siphon_rtp_media::rtcp::{self, AppWriteError};
use siphon_rtp_proto::{ControlFormat, RtcpAppStream};
use siphon_rtp_srtp::srtcp_gcm::FloorMasterKey;

use crate::app_events::{surface_app_to_queue, AppEventQueue, AppScope};
use crate::floor_srtcp::{self, FloorDrop, FloorProtection};
use crate::forward::AppRequest;
use crate::ingress::{Ingress, Refusal, RefusalContext, RefusalLog};
use crate::reply_latch::OpaqueLatch;
use crate::srtcp_ledger::SrtcpLedger;

/// Datagrams and control operations the actor's mailbox holds before it sheds datagrams.
const MAILBOX_CAPACITY: usize = 4096;

/// How long `send_rtcp_app` waits for the actor to put the packet on the wire.
const SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The largest packet the core builds: one Ethernet MTU.
const MAX_DATAGRAM: usize = 1500;

/// One party's floor stream, as the engine resolves it when the call is answered.
pub struct CallFloorLeg {
    /// The call's key (scope-composed, as every other event names the call).
    pub call_id: String,
    /// The party's leg tag: the call's from-tag for the offerer, its to-tag for the answerer.
    pub tag: String,
    /// The engine socket the party's floor stream arrives on and is sent from.
    pub endpoint: EndpointId,
    /// Where floor control is sent until the first gated datagram latches the source: the party's
    /// signalled floor address (or the `received_from` hint with its port).
    pub destination: SocketAddr,
    /// Layer 2: the sources the stream may come from.
    pub accepted_source: SourceFilter,
    /// The SSRC this stream carries when the controller names none: the engine's own toward this
    /// party, minted once per leg (RFC 3550 §8.1: random), so it stays the same for the call's life.
    pub ssrc: u32,
    /// Where the party's APP events go: the queue of the controller that owns the call.
    pub events: Option<AppEventQueue>,
    /// The leg's SRTCP master keys (3GPP TS 33.180 §9.4): each party's own, from its own profile.
    /// Empty leaves the stream in the clear. The last protects what is sent, the newest two are
    /// accepted.
    pub keys: Vec<FloorMasterKey>,
    /// The `a=fmtp:<token>` parameters the controller supplied for the stream, kept so a re-offer that
    /// names none, and a standby restored from a checkpoint, present the same line.
    pub fmtp: Option<String>,
    /// The format the stream was set up with (`MCPTT` or `MCVideo`), kept beside the fmtp so a
    /// re-offer, and a standby restored from a checkpoint, keep it (RFC 3264 §6: an answer echoes the
    /// offered format).
    pub format: ControlFormat,
    /// What a standby resumes from a checkpoint; `None` for a leg that starts fresh.
    pub restore: Option<FloorRestore>,
    /// Whether the leg learns its party's source. `false` for an `asymmetric` call: floor control
    /// goes to the signalled address and no datagram can move it (docs/security-and-nat.md §4 layer 3).
    pub learns: bool,
}

/// The live state of a floor leg that a standby resumes (HA, [`CallFloors::leg_state`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorRestore {
    /// The source the learn-once latch had pinned, if any. It is pinned again as it was: the
    /// standby never reopens learning to whoever sends first.
    pub latched: Option<SocketAddr>,
    /// The next outgoing SRTCP index to use, already moved past anything the primary may have sent
    /// (RFC 7714 §9.4). Meaningful only for a keyed leg.
    pub send_index: u32,
    /// The highest SRTCP index that authenticated per `(mki, index)`; those are refused again.
    pub received: Vec<(u32, u32)>,
}

/// What a leg holds that an HA checkpoint carries, read from the owning actor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorLegState {
    /// Where floor control is sent: the signalled address, or the latched source once learned.
    pub destination: SocketAddr,
    /// Layer 2: the sources the stream may come from.
    pub accepted_source: SourceFilter,
    /// The source the learn-once latch pinned, if any.
    pub latched: Option<SocketAddr>,
    /// The SSRC the engine's floor packets carry toward this party.
    pub ssrc: u32,
    /// The key set in force, oldest first (empty for a leg in the clear).
    pub keys: Vec<FloorMasterKey>,
    /// The next outgoing SRTCP index (0 for a leg in the clear).
    pub send_index: u32,
    /// The highest index received per key.
    pub received: Vec<(u32, u32)>,
}

struct Leg {
    config: CallFloorLeg,
    latch: OpaqueLatch,
    refusals: RefusalLog,
    raised: u64,
    malformed: u64,
    /// Datagrams a keyed leg's SRTCP refused (plaintext, unknown MKI, failed tag, replay).
    refused: u64,
    /// `Some` once the leg is keyed: every datagram in and out is AEAD_AES_128_GCM SRTCP.
    protection: Option<FloorProtection>,
}

/// Why a floor send was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CallFloorError {
    /// The call has no floor stream on this leg.
    #[error("call {call_id} has no floor stream for {tag}")]
    UnknownLeg {
        /// The call.
        call_id: String,
        /// The leg tag.
        tag: String,
    },
    /// The packet is not a valid RTCP APP packet.
    #[error("{0}")]
    Packet(#[from] AppWriteError),
    /// No destination is known yet for the leg; never sent into the void.
    #[error("no floor destination known yet for {0}")]
    NoDestination(String),
    /// The datapath refused the datagram.
    #[error("floor send to {tag} failed: {reason}")]
    Send {
        /// The leg tag.
        tag: String,
        /// The datapath's reason.
        reason: String,
    },
    /// The floor actor is gone, or did not answer in time.
    #[error("the floor stream did not answer within {} ms", SEND_TIMEOUT.as_millis())]
    NoVerdict,
    /// The floor keys were refused (invalid set, or the protection could not be applied).
    #[error("floor keys: {0}")]
    Keys(String),
}

/// The synchronous core: every call's floor legs, ingress and the packet builder. No sockets.
#[derive(Default)]
pub struct CallFloors {
    /// The send-index counters of the keys the legs send SRTCP under, shared engine-wide.
    ledger: Arc<SrtcpLedger>,
    legs: HashMap<EndpointId, Leg>,
    scratch: Vec<u8>,
    /// The protected form of the packet just built for a keyed leg.
    protected: Vec<u8>,
}

impl CallFloors {
    /// A core whose legs draw their SRTCP send indices from `ledger` (RFC 7714 §8).
    #[must_use]
    pub fn with_ledger(ledger: Arc<SrtcpLedger>) -> Self {
        Self {
            ledger,
            ..Self::default()
        }
    }

    /// Add a leg. A second registration for the endpoint replaces the first.
    pub fn register(&mut self, mut config: CallFloorLeg) {
        let mut protection = FloorProtection::new(&config.keys, &self.ledger);
        let restore = config.restore.take();
        let latch = match restore {
            Some(FloorRestore {
                latched,
                send_index,
                received,
            }) => {
                if let Some(protection) = protection.as_mut() {
                    protection.resume(send_index, &received);
                }
                latched.map_or_else(OpaqueLatch::default, OpaqueLatch::pinned)
            }
            None => OpaqueLatch::default(),
        };
        self.legs.insert(
            config.endpoint,
            Leg {
                config,
                latch,
                refusals: RefusalLog::default(),
                raised: 0,
                malformed: 0,
                refused: 0,
                protection,
            },
        );
    }

    /// Replace the SRTCP keys of the leg `tag` of `call_id` (the newest two are kept, outbound uses
    /// the last). An unkeyed leg becomes protected; an empty set removes the protection.
    ///
    /// # Errors
    /// [`CallFloorError::UnknownLeg`], or [`CallFloorError::Keys`] when the set is refused.
    pub fn set_keys(
        &mut self,
        call_id: &str,
        tag: &str,
        keys: &[FloorMasterKey],
    ) -> Result<(), CallFloorError> {
        let leg = self
            .legs
            .values_mut()
            .find(|leg| leg.config.call_id == call_id && leg.config.tag == tag)
            .ok_or_else(|| CallFloorError::UnknownLeg {
                call_id: call_id.to_string(),
                tag: tag.to_string(),
            })?;
        if keys.is_empty() {
            leg.protection = None;
            return Ok(());
        }
        match leg.protection.as_mut() {
            Some(protection) => protection
                .replace_keys(keys)
                .map_err(|error| CallFloorError::Keys(error.to_string())),
            None => {
                leg.protection =
                    Some(FloorProtection::new(keys, &self.ledger).ok_or_else(|| {
                        CallFloorError::Keys("the key set could not be applied".to_string())
                    })?);
                Ok(())
            }
        }
    }

    /// The SRTCP state of a leg for an HA snapshot: the key set in force (oldest first) and the
    /// next outgoing index. `None` for an unkeyed or unknown leg.
    #[must_use]
    pub fn key_state(&self, call_id: &str, tag: &str) -> Option<(Vec<FloorMasterKey>, u32)> {
        let leg = self
            .legs
            .values()
            .find(|leg| leg.config.call_id == call_id && leg.config.tag == tag)?;
        let protection = leg.protection.as_ref()?;
        Some((protection.keys().to_vec(), protection.send_index()))
    }

    /// Everything an HA checkpoint reads of the leg `tag` of `call_id`. `None` for an unknown leg.
    #[must_use]
    pub fn leg_state(&self, call_id: &str, tag: &str) -> Option<FloorLegState> {
        let leg = self
            .legs
            .values()
            .find(|leg| leg.config.call_id == call_id && leg.config.tag == tag)?;
        let (keys, send_index, received) = match leg.protection.as_ref() {
            Some(protection) => (
                protection.keys().to_vec(),
                protection.send_index(),
                protection.received_indices(),
            ),
            None => (Vec::new(), 0, Vec::new()),
        };
        Some(FloorLegState {
            destination: leg.config.destination,
            accepted_source: leg.config.accepted_source,
            latched: leg.latch.latched(),
            ssrc: leg.config.ssrc,
            keys,
            send_index,
            received,
        })
    }

    /// Datagrams the keyed leg on `endpoint` refused at its SRTCP gate.
    #[must_use]
    pub fn refused(&self, endpoint: EndpointId) -> Option<u64> {
        self.legs.get(&endpoint).map(|leg| leg.refused)
    }

    /// Forget every leg of `call_id`.
    pub fn deregister_call(&mut self, call_id: &str) {
        self.legs.retain(|_, leg| leg.config.call_id != call_id);
    }

    /// Live legs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.legs.len()
    }

    /// Whether no leg is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.legs.is_empty()
    }

    /// APP packets read from, and malformed datagrams dropped from, the leg on `endpoint`.
    #[must_use]
    pub fn counters(&self, endpoint: EndpointId) -> Option<(u64, u64)> {
        self.legs
            .get(&endpoint)
            .map(|leg| (leg.raised, leg.malformed))
    }

    /// Ingress one datagram that arrived on a floor endpoint: layer 2, the learn-once latch, then one
    /// event per APP packet. Anything admitted counts as the leg being alive.
    pub fn ingest(&mut self, packet: &RxPacket) -> Ingress {
        let Some(leg) = self.legs.get_mut(&packet.endpoint) else {
            return Ingress::Refused;
        };
        let context = RefusalContext {
            component: "call-floor",
            call_id: &leg.config.call_id,
            endpoint: packet.endpoint,
            source: packet.source,
            expected: leg.config.accepted_source,
        };
        // Layer 2 (docs/security-and-nat.md §4): an unsignalled source never reaches the controller.
        if !leg.config.accepted_source.accepts(packet.source.ip()) {
            leg.refusals.log(Refusal::UnsignalledSource, context);
            return Ingress::Refused;
        }
        // Layer 5h: learn the reply address once, never move it. A keyed leg authenticates first
        // (TS 33.180 §9.4.1), so only a verified packet can latch. An `asymmetric` leg runs the same
        // admission against a latch that is thrown away, so nothing it sees is ever remembered.
        let mut unlearned = OpaqueLatch::default();
        let latch = if leg.config.learns {
            &mut leg.latch
        } else {
            &mut unlearned
        };
        let data =
            match floor_srtcp::admit(&mut leg.protection, latch, &leg.refusals, context, packet) {
                Ok((data, learned)) => {
                    if let Some(destination) = learned.filter(|_| leg.config.learns) {
                        leg.config.destination = destination;
                    }
                    data
                }
                Err(FloorDrop::Latch) => return Ingress::Refused,
                Err(FloorDrop::Unauthenticated) => {
                    leg.refused += 1;
                    return Ingress::Refused;
                }
            };
        surface_app_to_queue(
            AppScope::Call(&leg.config.call_id),
            &leg.config.tag,
            leg.config.events.as_ref(),
            RtcpAppStream::Floor,
            data,
            &mut leg.raised,
            &mut leg.malformed,
        );
        Ingress::Accepted
    }

    /// Build `request` for the leg of `call_id` named `tag`: its endpoint, destination and the bytes,
    /// borrowed from the core's scratch. The SSRC is the request's, else the leg's own.
    ///
    /// # Errors
    /// [`CallFloorError`] for an unknown leg, an invalid packet, or a leg with no destination.
    pub fn build(
        &mut self,
        call_id: &str,
        tag: &str,
        request: &AppRequest,
    ) -> Result<(EndpointId, SocketAddr, &[u8]), CallFloorError> {
        let leg = self
            .legs
            .values_mut()
            .find(|leg| leg.config.call_id == call_id && leg.config.tag == tag)
            .ok_or_else(|| CallFloorError::UnknownLeg {
                call_id: call_id.to_string(),
                tag: tag.to_string(),
            })?;
        let (endpoint, destination, ssrc) = (
            leg.config.endpoint,
            leg.config.destination,
            request.ssrc.unwrap_or(leg.config.ssrc),
        );
        if self.scratch.len() < MAX_DATAGRAM {
            self.scratch.resize(MAX_DATAGRAM, 0);
        }
        // Validated before the destination so a bad request is always the packet's fault.
        let length = rtcp::write_app(
            request.subtype,
            ssrc,
            request.name,
            &request.payload,
            &mut self.scratch,
        )?;
        if destination.ip().is_unspecified() || destination.port() == 0 {
            return Err(CallFloorError::NoDestination(tag.to_string()));
        }
        // TS 33.180 §9.4.1: floor RTCP to a keyed leg is always protected (RFC 7714 §9.2, E=1).
        if let Some(protection) = leg.protection.as_mut() {
            protection
                .seal(&self.scratch[..length], &mut self.protected)
                .map_err(|error| CallFloorError::Keys(error.to_string()))?;
            return Ok((endpoint, destination, &self.protected));
        }
        Ok((endpoint, destination, &self.scratch[..length]))
    }
}

enum Input {
    Packet(RxPacket),
    Register(Box<CallFloorLeg>),
    Deregister(String),
    State {
        call_id: String,
        tag: String,
        reply: tokio::sync::oneshot::Sender<Option<FloorLegState>>,
    },
    SetKeys {
        call_id: String,
        tag: String,
        keys: Vec<FloorMasterKey>,
        reply: tokio::sync::oneshot::Sender<Result<(), CallFloorError>>,
    },
    Send {
        call_id: String,
        tag: String,
        request: Box<AppRequest>,
        reply: tokio::sync::oneshot::Sender<Result<(), CallFloorError>>,
    },
}

/// The registry of two-party calls' floor streams: the redirect dispatcher's routing table and the
/// handle on the actor that owns the legs.
#[derive(Default)]
pub struct CallFloorRegistry {
    routes: DashMap<EndpointId, ()>,
    /// (call, leg tag) to the leg's endpoint, for a send to name its target without a round trip.
    by_leg: DashMap<(String, String), (EndpointId, Option<String>, ControlFormat)>,
    /// The offerer's floor keys between its offer and the answer that registers its leg (the leg is
    /// registered only once the far party answers). Dropped with the call.
    offer_keys: DashMap<String, Vec<FloorMasterKey>>,
    mailbox: OnceLock<flume::Sender<Input>>,
    /// The engine-wide SRTCP send-index ledger the actor's legs draw from.
    ledger: Arc<SrtcpLedger>,
}

impl CallFloorRegistry {
    /// A registry whose legs draw their SRTCP send indices from `ledger`.
    #[must_use]
    pub fn with_ledger(ledger: Arc<SrtcpLedger>) -> Self {
        Self {
            ledger,
            ..Self::default()
        }
    }

    /// Whether `endpoint` is a call's floor endpoint (the dispatcher's predicate).
    #[must_use]
    pub fn owns(&self, endpoint: EndpointId) -> bool {
        self.routes.contains_key(&endpoint)
    }

    /// Route a redirected datagram to the actor (dropped when its mailbox is full or not started).
    pub fn dispatch(&self, packet: RxPacket) {
        if let Some(mailbox) = self.mailbox.get() {
            if mailbox.try_send(Input::Packet(packet)).is_err() {
                tracing::trace!("call floor mailbox full or closed; dropping datagram");
            }
        }
    }

    /// Live floor legs across all calls.
    #[must_use]
    pub fn leg_count(&self) -> usize {
        self.by_leg.len()
    }

    /// The mailbox, starting the actor on first use.
    fn mailbox<D: Datapath + Clone + Send + 'static>(&self, datapath: &D) -> &flume::Sender<Input> {
        self.mailbox.get_or_init(|| {
            let (mailbox, inbox) = flume::bounded(MAILBOX_CAPACITY);
            tokio::spawn(run_call_floors(
                inbox,
                datapath.clone(),
                Arc::clone(&self.ledger),
            ));
            mailbox
        })
    }

    /// Add a leg and open its route. Datagrams for the endpoint are queued behind the registration,
    /// so none is seen by an actor that has not heard of the leg.
    pub fn register<D: Datapath + Clone + Send + 'static>(&self, datapath: &D, leg: CallFloorLeg) {
        let (endpoint, key, fmtp, format) = (
            leg.endpoint,
            (leg.call_id.clone(), leg.tag.clone()),
            leg.fmtp.clone(),
            leg.format,
        );
        if self
            .mailbox(datapath)
            .try_send(Input::Register(Box::new(leg)))
            .is_err()
        {
            tracing::error!(
                target: "siphon_rtp::media", ?endpoint,
                "call floor actor is not accepting registrations; the floor stream is not served"
            );
            return;
        }
        self.by_leg.insert(key, (endpoint, fmtp, format));
        self.routes.insert(endpoint, ());
    }

    /// Hold the offerer's floor keys until its leg is registered by the answer.
    pub fn hold_offer_keys(&self, call_id: &str, keys: Vec<FloorMasterKey>) {
        if !keys.is_empty() {
            self.offer_keys.insert(call_id.to_string(), keys);
        }
    }

    /// Take the offerer's floor keys held by [`Self::hold_offer_keys`] (empty when it had none).
    #[must_use]
    pub fn take_offer_keys(&self, call_id: &str) -> Vec<FloorMasterKey> {
        self.offer_keys
            .remove(call_id)
            .map(|(_, keys)| keys)
            .unwrap_or_default()
    }

    /// Forget every floor leg of `call_id`.
    pub fn deregister_call(&self, call_id: &str) {
        self.offer_keys.remove(call_id);
        self.by_leg.retain(|(call, _), (endpoint, _, _)| {
            let keep = call != call_id;
            if !keep {
                self.routes.remove(endpoint);
            }
            keep
        });
        if let Some(mailbox) = self.mailbox.get() {
            let _ = mailbox.try_send(Input::Deregister(call_id.to_string()));
        }
    }

    /// Whether the leg `tag` of `call_id` has a floor stream.
    #[must_use]
    pub fn has_leg(&self, call_id: &str, tag: &str) -> bool {
        self.by_leg
            .contains_key(&(call_id.to_string(), tag.to_string()))
    }

    /// The control format the leg `tag` of `call_id` was set up with.
    #[must_use]
    pub fn format(&self, call_id: &str, tag: &str) -> Option<ControlFormat> {
        self.by_leg
            .get(&(call_id.to_string(), tag.to_string()))
            .map(|entry| entry.2)
    }

    /// The `a=fmtp:<token>` parameters the controller supplied for the leg `tag` of `call_id`.
    #[must_use]
    pub fn fmtp(&self, call_id: &str, tag: &str) -> Option<String> {
        self.by_leg
            .get(&(call_id.to_string(), tag.to_string()))
            .and_then(|entry| entry.1.clone())
    }

    /// The state of the leg `tag` of `call_id` as its actor holds it, for an HA checkpoint. The
    /// actor answers over a oneshot: its state is never shared. `None` for an unknown leg or an
    /// actor that did not answer in time.
    pub async fn leg_state(&self, call_id: &str, tag: &str) -> Option<FloorLegState> {
        if !self.has_leg(call_id, tag) {
            return None;
        }
        let mailbox = self.mailbox.get()?;
        let (reply, verdict) = tokio::sync::oneshot::channel();
        mailbox
            .try_send(Input::State {
                call_id: call_id.to_string(),
                tag: tag.to_string(),
                reply,
            })
            .ok()?;
        tokio::time::timeout(SEND_TIMEOUT, verdict)
            .await
            .ok()?
            .ok()?
    }

    /// Replace the SRTCP keys of the leg `tag` of `call_id`, answering once the actor applied them.
    ///
    /// # Errors
    /// [`CallFloorError`].
    pub async fn set_keys(
        &self,
        call_id: &str,
        tag: &str,
        keys: Vec<FloorMasterKey>,
    ) -> Result<(), CallFloorError> {
        let unknown = || CallFloorError::UnknownLeg {
            call_id: call_id.to_string(),
            tag: tag.to_string(),
        };
        if !self.has_leg(call_id, tag) {
            return Err(unknown());
        }
        let mailbox = self.mailbox.get().ok_or_else(unknown)?;
        let (reply, verdict) = tokio::sync::oneshot::channel();
        mailbox
            .try_send(Input::SetKeys {
                call_id: call_id.to_string(),
                tag: tag.to_string(),
                keys,
                reply,
            })
            .map_err(|_| CallFloorError::NoVerdict)?;
        match tokio::time::timeout(SEND_TIMEOUT, verdict).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) | Err(_) => Err(CallFloorError::NoVerdict),
        }
    }

    /// Send an APP packet on the floor stream of the leg `tag` of `call_id`, answering once the
    /// datapath has taken the datagram.
    ///
    /// # Errors
    /// [`CallFloorError`].
    pub async fn send(
        &self,
        call_id: &str,
        tag: &str,
        request: AppRequest,
    ) -> Result<(), CallFloorError> {
        let unknown = || CallFloorError::UnknownLeg {
            call_id: call_id.to_string(),
            tag: tag.to_string(),
        };
        if !self.has_leg(call_id, tag) {
            return Err(unknown());
        }
        let mailbox = self.mailbox.get().ok_or_else(unknown)?;
        let (reply, verdict) = tokio::sync::oneshot::channel();
        mailbox
            .try_send(Input::Send {
                call_id: call_id.to_string(),
                tag: tag.to_string(),
                request: Box::new(request),
                reply,
            })
            .map_err(|_| CallFloorError::NoVerdict)?;
        match tokio::time::timeout(SEND_TIMEOUT, verdict).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) | Err(_) => Err(CallFloorError::NoVerdict),
        }
    }
}

async fn run_call_floors<D: Datapath>(
    inbox: flume::Receiver<Input>,
    datapath: D,
    ledger: Arc<SrtcpLedger>,
) {
    let mut floors = CallFloors::with_ledger(ledger);
    while let Ok(input) = inbox.recv_async().await {
        match input {
            Input::Packet(packet) => {
                floors.ingest(&packet).record(&datapath, packet.endpoint);
            }
            Input::Register(leg) => floors.register(*leg),
            Input::Deregister(call_id) => floors.deregister_call(&call_id),
            Input::State {
                call_id,
                tag,
                reply,
            } => {
                let _ = reply.send(floors.leg_state(&call_id, &tag));
            }
            Input::SetKeys {
                call_id,
                tag,
                keys,
                reply,
            } => {
                let _ = reply.send(floors.set_keys(&call_id, &tag, &keys));
            }
            Input::Send {
                call_id,
                tag,
                request,
                reply,
            } => {
                let outcome = match floors.build(&call_id, &tag, &request) {
                    Ok((endpoint, destination, data)) => datapath
                        .send(endpoint, destination, data)
                        .await
                        .map(drop)
                        .map_err(|error| CallFloorError::Send {
                            tag: tag.clone(),
                            reason: error.to_string(),
                        }),
                    Err(error) => Err(error),
                };
                let _ = reply.send(outcome);
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;
    use bytes::Bytes;
    use siphon_rtp_proto::Event;
    use siphon_rtp_srtp::srtcp_gcm::SrtcpGcmContext;

    fn address(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn queue() -> AppEventQueue {
        AppEventQueue::new(16, std::sync::Arc::new(crate::metrics::Metrics::new()))
    }

    fn leg(endpoint: u64, tag: &str, events: &AppEventQueue) -> CallFloorLeg {
        CallFloorLeg {
            call_id: "call-1".into(),
            tag: tag.into(),
            endpoint: EndpointId(endpoint),
            destination: address("192.0.2.1:4100"),
            accepted_source: SourceFilter::Exact(address("192.0.2.1:4100").ip()),
            ssrc: 0xE000_0001,
            events: Some(events.clone()),
            keys: Vec::new(),
            fmtp: None,
            format: ControlFormat::Mcptt,
            restore: None,
            learns: true,
        }
    }

    fn rx(endpoint: u64, source: &str, data: &[u8]) -> RxPacket {
        RxPacket {
            endpoint: EndpointId(endpoint),
            source: address(source),
            arrival: 0,
            data: Bytes::copy_from_slice(data),
        }
    }

    /// TS 24.380 §8.2.4 Floor Request.
    const FLOOR_REQUEST: [u8; 16] = [
        0x80, 0xCC, 0x00, 0x03, 0x11, 0x22, 0x33, 0x44, 0x4D, 0x43, 0x50, 0x54, 0x00, 0x02, 0x05,
        0x00,
    ];

    fn granted() -> AppRequest {
        AppRequest {
            stream: RtcpAppStream::Floor,
            ssrc: None,
            name: *b"MCPT",
            subtype: 17,
            payload: vec![0, 1, 2, 3],
        }
    }

    #[test]
    fn a_floor_request_is_an_event_naming_the_call_and_the_leg() {
        let events = queue();
        let mut floors = CallFloors::default();
        floors.register(leg(7, "tag-a", &events));
        assert_eq!(
            floors.ingest(&rx(7, "192.0.2.1:4100", &FLOOR_REQUEST)),
            Ingress::Accepted
        );
        let heard: Vec<Event> = events.receiver().try_iter().collect();
        assert_eq!(
            heard,
            vec![Event::RtcpApp {
                call_id: Some("call-1".into()),
                conference_id: None,
                from_tag: "tag-a".into(),
                stream: RtcpAppStream::Floor,
                ssrc: 0x1122_3344,
                name: "MCPT".into(),
                subtype: 0,
                payload: vec![0, 2, 5, 0],
            }]
        );
        assert_eq!(floors.counters(EndpointId(7)), Some((1, 0)));
    }

    #[test]
    fn an_unsignalled_source_or_a_second_source_never_reports() {
        let events = queue();
        let mut floors = CallFloors::default();
        floors.register(leg(7, "tag-a", &events));
        assert_eq!(
            floors.ingest(&rx(7, "198.51.100.9:4100", &FLOOR_REQUEST)),
            Ingress::Refused
        );
        assert_eq!(
            floors.ingest(&rx(7, "192.0.2.1:5000", &FLOOR_REQUEST)),
            Ingress::Accepted,
            "the first gated source is learned"
        );
        assert_eq!(
            floors.ingest(&rx(7, "192.0.2.1:5002", &FLOOR_REQUEST)),
            Ingress::Refused,
            "and never moved"
        );
        assert_eq!(events.len(), 1);
        let (_, destination, _) = floors.build("call-1", "tag-a", &granted()).unwrap();
        assert_eq!(destination, address("192.0.2.1:5000"));
    }

    #[test]
    fn a_malformed_datagram_is_counted_and_raises_nothing() {
        let events = queue();
        let mut floors = CallFloors::default();
        floors.register(leg(7, "tag-a", &events));
        floors.ingest(&rx(7, "192.0.2.1:4100", &FLOOR_REQUEST[..12]));
        assert!(events.is_empty());
        assert_eq!(floors.counters(EndpointId(7)), Some((0, 1)));
    }

    #[test]
    fn a_datagram_on_an_unknown_endpoint_is_refused() {
        let mut floors = CallFloors::default();
        assert_eq!(
            floors.ingest(&rx(1, "192.0.2.1:4100", &FLOOR_REQUEST)),
            Ingress::Refused
        );
    }

    #[test]
    fn a_floor_granted_is_built_byte_exact_under_the_legs_ssrc() {
        let events = queue();
        let mut floors = CallFloors::default();
        floors.register(leg(7, "tag-a", &events));
        let (endpoint, destination, data) = floors.build("call-1", "tag-a", &granted()).unwrap();
        assert_eq!(endpoint, EndpointId(7));
        assert_eq!(destination, address("192.0.2.1:4100"));
        assert_eq!(
            data,
            [0x91, 0xCC, 0x00, 0x03, 0xE0, 0x00, 0x00, 0x01, 0x4D, 0x43, 0x50, 0x54, 0, 1, 2, 3]
        );
        let mut request = granted();
        request.ssrc = Some(0x0A0B_0C0D);
        let (_, _, data) = floors.build("call-1", "tag-a", &request).unwrap();
        assert_eq!(&data[4..8], &[0x0A, 0x0B, 0x0C, 0x0D]);
    }

    #[test]
    fn build_refuses_an_unknown_leg_a_bad_packet_and_a_void_destination() {
        let events = queue();
        let mut floors = CallFloors::default();
        floors.register(leg(7, "tag-a", &events));
        assert!(matches!(
            floors.build("call-1", "nobody", &granted()),
            Err(CallFloorError::UnknownLeg { .. })
        ));
        assert!(matches!(
            floors.build("other", "tag-a", &granted()),
            Err(CallFloorError::UnknownLeg { .. })
        ));
        let mut odd = granted();
        odd.payload.push(9);
        assert!(matches!(
            floors.build("call-1", "tag-a", &odd),
            Err(CallFloorError::Packet(AppWriteError::Unaligned(5)))
        ));
        let mut void = leg(8, "tag-b", &events);
        void.destination = address("0.0.0.0:0");
        floors.register(void);
        assert_eq!(
            floors.build("call-1", "tag-b", &granted()).unwrap_err(),
            CallFloorError::NoDestination("tag-b".into())
        );
    }

    fn floor_key(mki: u32) -> FloorMasterKey {
        FloorMasterKey::from_salt_96(mki, [0x11 ^ mki as u8; 16], &[0x22; 12])
    }

    #[test]
    fn a_keyed_leg_counts_what_it_refuses_and_reports_only_what_authenticates() {
        let events = queue();
        let mut floors = CallFloors::default();
        let mut keyed = leg(7, "tag-a", &events);
        keyed.keys = vec![floor_key(5)];
        floors.register(keyed);
        // Plaintext, and the right MKI under a key that does not match.
        assert_eq!(
            floors.ingest(&rx(7, "192.0.2.1:4100", &FLOOR_REQUEST)),
            Ingress::Refused
        );
        let mut stranger =
            SrtcpGcmContext::new(&[FloorMasterKey::from_salt_96(5, [0x99; 16], &[0x22; 12])])
                .unwrap();
        let mut wire = Vec::new();
        stranger.protect(&FLOOR_REQUEST, true, &mut wire).unwrap();
        assert_eq!(
            floors.ingest(&rx(7, "192.0.2.1:4100", &wire)),
            Ingress::Refused
        );
        assert!(events.is_empty());
        assert_eq!(floors.refused(EndpointId(7)), Some(2));
        // The refused packets did not latch a source: the genuine peer, on another port, is learned.
        let mut phone = SrtcpGcmContext::new(&[floor_key(5)]).unwrap();
        phone.protect(&FLOOR_REQUEST, true, &mut wire).unwrap();
        assert_eq!(
            floors.ingest(&rx(7, "192.0.2.1:5000", &wire)),
            Ingress::Accepted
        );
        assert_eq!(events.len(), 1);
        let (_, destination, _) = floors.build("call-1", "tag-a", &granted()).unwrap();
        assert_eq!(destination, address("192.0.2.1:5000"));
    }

    #[test]
    fn a_keyed_leg_builds_a_protected_packet_the_phone_opens_and_keys_replace() {
        let events = queue();
        let mut floors = CallFloors::default();
        let mut keyed = leg(7, "tag-a", &events);
        keyed.keys = vec![floor_key(5)];
        floors.register(keyed);
        let (_, _, wire) = floors.build("call-1", "tag-a", &granted()).unwrap();
        let wire = wire.to_vec();
        let mut phone = SrtcpGcmContext::new(&[floor_key(5)]).unwrap();
        let mut plain = Vec::new();
        phone.unprotect(&wire, &mut plain).unwrap();
        assert_eq!(plain[8..12], *b"MCPT");
        assert_eq!(floors.key_state("call-1", "tag-a").unwrap().1, 1);

        floors
            .set_keys("call-1", "tag-a", &[floor_key(5), floor_key(6)])
            .unwrap();
        let (_, _, wire) = floors.build("call-1", "tag-a", &granted()).unwrap();
        assert_eq!(wire[wire.len() - 4..], 6u32.to_be_bytes());
        // The newest key is another key: its index space is its own (RFC 7714 §8), so it counts from 0.
        assert_eq!(floors.key_state("call-1", "tag-a").unwrap().1, 1);
        assert!(matches!(
            floors.set_keys("call-1", "nobody", &[floor_key(1)]),
            Err(CallFloorError::UnknownLeg { .. })
        ));
        // An unkeyed leg becomes protected; an empty set removes the protection again.
        let mut plain_leg = leg(8, "tag-b", &events);
        plain_leg.destination = address("192.0.2.2:4100");
        floors.register(plain_leg);
        assert!(floors.key_state("call-1", "tag-b").is_none());
        floors.set_keys("call-1", "tag-b", &[floor_key(9)]).unwrap();
        assert!(floors.key_state("call-1", "tag-b").is_some());
        floors.set_keys("call-1", "tag-b", &[]).unwrap();
        assert!(floors.key_state("call-1", "tag-b").is_none());
    }

    #[test]
    fn a_restored_leg_keeps_its_latch_index_and_refuses_what_was_seen() {
        let events = queue();
        let mut primary = CallFloors::default();
        let mut keyed = leg(1, "tag-a", &events);
        keyed.keys = vec![floor_key(7)];
        keyed.fmtp = Some("mc_granted".into());
        primary.register(keyed);
        let mut phone = SrtcpGcmContext::new(&[floor_key(7)]).unwrap();
        let mut wire = Vec::new();
        let app = [
            0x80, 0xCC, 0x00, 0x03, 0x11, 0x22, 0x33, 0x44, 0x4D, 0x43, 0x50, 0x54, 0, 0, 0, 0,
        ];
        phone.protect(&app, true, &mut wire).unwrap();
        let first = wire.clone();
        assert_eq!(
            primary.ingest(&rx(1, "192.0.2.1:4100", &first)),
            Ingress::Accepted
        );
        let state = primary.leg_state("call-1", "tag-a").unwrap();
        assert_eq!(state.latched, Some(address("192.0.2.1:4100")));
        assert_eq!(state.received, vec![(7, 0)]);
        assert_eq!(state.keys.len(), 1);
        assert_eq!(state.ssrc, 0xE000_0001);

        let mut standby = CallFloors::default();
        let mut resumed = leg(2, "tag-a", &events);
        resumed.keys = state.keys.clone();
        resumed.restore = Some(FloorRestore {
            latched: state.latched,
            send_index: state.send_index + 1000,
            received: state.received.clone(),
        });
        standby.register(resumed);
        // The packet the primary consumed is a replay; a newer one from the pinned source is not.
        assert_eq!(
            standby.ingest(&rx(2, "192.0.2.1:4100", &first)),
            Ingress::Refused
        );
        phone.protect(&app, true, &mut wire).unwrap();
        let second = wire.clone();
        // A newer packet from another host on the signalled address is refused: no re-learn.
        assert_eq!(
            standby.ingest(&rx(2, "192.0.2.1:4999", &second)),
            Ingress::Refused
        );
        assert_eq!(
            standby.ingest(&rx(2, "192.0.2.1:4100", &second)),
            Ingress::Accepted
        );
        assert_eq!(
            standby.key_state("call-1", "tag-a").unwrap().1,
            1000,
            "the standby resumes the outgoing index past the checkpoint"
        );
    }

    #[test]
    fn deregistering_a_call_forgets_its_legs_only() {
        let events = queue();
        let mut floors = CallFloors::default();
        floors.register(leg(7, "tag-a", &events));
        let mut other = leg(8, "tag-x", &events);
        other.call_id = "call-2".into();
        floors.register(other);
        floors.deregister_call("call-1");
        assert_eq!(floors.len(), 1);
        assert_eq!(
            floors.ingest(&rx(7, "192.0.2.1:4100", &FLOOR_REQUEST)),
            Ingress::Refused
        );
    }

    /// The index of a sealed datagram, and the SSRC in its clear header.
    fn ssrc_and_index(datagram: &[u8]) -> (u32, u32) {
        let word = u32::from_be_bytes(
            datagram[datagram.len() - 8..datagram.len() - 4]
                .try_into()
                .unwrap(),
        );
        (
            u32::from_be_bytes(datagram[4..8].try_into().unwrap()),
            word & 0x7FFF_FFFF,
        )
    }

    fn sealed_for(floors: &mut CallFloors, tag: &str) -> (u32, u32) {
        let (_, _, datagram) = floors.build("call-1", tag, &granted()).unwrap();
        ssrc_and_index(datagram)
    }

    #[test]
    fn two_legs_under_one_key_and_one_ssrc_never_repeat_an_index() {
        // The controller gives both parties of a call the same key and names the same SSRC: the legs
        // are two senders under one key (RFC 7714 §8).
        let events = queue();
        let mut floors = CallFloors::default();
        for (endpoint, tag) in [(7, "tag-a"), (8, "tag-b")] {
            let mut keyed = leg(endpoint, tag, &events);
            keyed.keys = vec![floor_key(5)];
            floors.register(keyed);
        }
        let mut seen = std::collections::HashSet::new();
        for _ in 0..3 {
            for tag in ["tag-a", "tag-b"] {
                assert!(seen.insert(sealed_for(&mut floors, tag)), "{seen:?}");
            }
        }
    }

    #[test]
    fn a_leg_registered_again_or_unkeyed_and_keyed_again_continues_the_index() {
        let events = queue();
        let mut floors = CallFloors::default();
        let keyed = |events: &AppEventQueue| {
            let mut keyed = leg(7, "tag-a", events);
            keyed.keys = vec![floor_key(5)];
            keyed
        };
        floors.register(keyed(&events));
        let mut seen = std::collections::HashSet::new();
        for _ in 0..2 {
            assert!(seen.insert(sealed_for(&mut floors, "tag-a")));
        }
        // A second registration for the endpoint replaces the first.
        floors.register(keyed(&events));
        for _ in 0..2 {
            assert!(seen.insert(sealed_for(&mut floors, "tag-a")), "{seen:?}");
        }
        floors.set_keys("call-1", "tag-a", &[]).unwrap();
        floors.set_keys("call-1", "tag-a", &[floor_key(5)]).unwrap();
        for _ in 0..2 {
            assert!(seen.insert(sealed_for(&mut floors, "tag-a")), "{seen:?}");
        }
    }

    #[test]
    fn a_restored_leg_raises_the_shared_counter_for_every_other_leg_of_the_key() {
        let events = queue();
        let ledger: Arc<SrtcpLedger> = Arc::default();
        let mut floors = CallFloors::with_ledger(ledger.clone());
        let mut restored = leg(7, "tag-a", &events);
        restored.keys = vec![floor_key(5)];
        restored.restore = Some(FloorRestore {
            latched: None,
            send_index: 1000,
            received: Vec::new(),
        });
        floors.register(restored);
        let mut other = leg(8, "tag-b", &events);
        other.keys = vec![floor_key(5)];
        floors.register(other);
        assert_eq!(sealed_for(&mut floors, "tag-b").1, 1000);
        assert_eq!(ledger.counter_for(&floor_key(5)).next(), 1001);
    }
}
