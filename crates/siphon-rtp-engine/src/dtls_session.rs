//! The per-leg DTLS driver: one task that owns a [`DtlsSession`] and pumps it.
//!
//! `rtc-dtls` is sans-I/O — it owns no socket, reads no clock and spawns nothing — so a leg needs
//! exactly one task to feed it inbound records, drain the records it wants sent, and fire its
//! retransmission timer. That replaces the two detached tasks the old `webrtc-dtls` bridge ran per
//! leg (a handshake task plus an outbound drain), and it is what makes the association's lifetime
//! ours: the session stays alive after the handshake completes, which is what lets a lost last flight
//! be retransmitted (RFC 6347 §4.2.4).
//!
//! The state machine **queues** records rather than sending them, so every arm of the loop is
//! followed by draining [`DtlsSession::poll_transmit`] and recomputing the deadline.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use dashmap::DashMap;
use siphon_rtp_datapath::{Datapath, EndpointId};
use siphon_rtp_dtls::{
    DtlsCertificate, DtlsEvent, DtlsRole, DtlsSession, Fingerprint, KeyingPolicy,
};
use siphon_rtp_srtp::leg::SecureLeg;
use tokio::task::JoinHandle;

use crate::dtls_bridge::{PipelineTarget, SecureDestination, SharedSecureLeg};
use crate::floor_channel::{ChannelDriver, FloorChannelPlan, Outbound};

/// The initial RFC 6347 §4.2.4 retransmission timeout. One second is the DTLS default and what the
/// previous stack used; the state machine backs off from here.
const RETRANSMIT_INTERVAL: Duration = Duration::from_secs(1);

/// How long a completed association stays alive to answer a peer that repeats its final flight
/// (RFC 6347 §4.2.4). Restarted on every flight we answer, so a peer still retransmitting keeps the
/// window open. Long enough to cover a full retransmission ladder, bounded so a leg cannot hold a
/// task and an `Endpoint` for the life of a long call.
const LAST_FLIGHT_RETENTION: Duration = Duration::from_secs(60);

/// At most one retransmitted flight answered per leg per this interval.
///
/// Not an anti-amplification measure — the source is already gated twice (the datapath's ICE
/// check-validated gate, then the bridge's own `accepted_source`), and our last flight is *smaller*
/// than the certificate-bearing flight that triggers it, so the factor is below one. It is a CPU and
/// bandwidth guard, and it sits on the **response** side on purpose: throttling intake instead would
/// starve the very retransmission we owe the peer.
const RESPONSE_MIN_INTERVAL: Duration = Duration::from_millis(200);

/// Published by the bridge each time a leg's key lands (and when a leg is deregistered), so a command
/// that needs a keyed leg awaits it instead of polling. The value only counts events; a waiter checks
/// the bridge's state after each change.
pub(crate) type KeySignal = Arc<tokio::sync::watch::Sender<u64>>;

/// Announce one key-landed (or leg-gone) event on `signal`.
pub(crate) fn announce(signal: &KeySignal) {
    signal.send_modify(|events| *events = events.wrapping_add(1));
}

/// How a data-only leg's handshake ended, which a later "add audio" must know (RFC 5764 §4.2: SRTP
/// keys come from the handshake's exporter, so audio can join this association only if the handshake
/// negotiated `use_srtp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssociationKeying {
    /// The handshake has not completed.
    Pending,
    /// It completed and negotiated `use_srtp`: the keys are held.
    Keyed,
    /// It completed without `use_srtp` (RFC 5764 §4.1.1 makes it optional): the association carries
    /// data channels and nothing else, and audio cannot join it.
    Unkeyed,
}

/// The shared record of how one leg's handshake ended.
#[derive(Debug, Default)]
pub(crate) struct KeyingState(std::sync::atomic::AtomicU8);

impl KeyingState {
    fn set(&self, keying: AssociationKeying) {
        self.0.store(
            match keying {
                AssociationKeying::Pending => 0,
                AssociationKeying::Keyed => 1,
                AssociationKeying::Unkeyed => 2,
            },
            std::sync::atomic::Ordering::Release,
        );
    }

    pub(crate) fn get(&self) -> AssociationKeying {
        match self.0.load(std::sync::atomic::Ordering::Acquire) {
            1 => AssociationKeying::Keyed,
            2 => AssociationKeying::Unkeyed,
            _ => AssociationKeying::Pending,
        }
    }
}

/// What to do with the keyed leg once the handshake completes. The two registration paths differ only
/// here, so they share one driver.
pub(crate) enum SessionOutcome {
    /// A relaying bridge: publish the leg for both directions of the flow to use.
    Relay {
        secure: SharedSecureLeg,
        signal: KeySignal,
    },
    /// A slow-path owner (2-party media actor, conference seat, WS takeover leg) that holds the leg
    /// itself and decrypts on its own ingress.
    Pipeline {
        target: PipelineTarget,
        keyed: Arc<std::sync::atomic::AtomicBool>,
        retained: Arc<DashMap<EndpointId, Arc<Mutex<SecureLeg>>>>,
        secure_endpoint: EndpointId,
        signal: KeySignal,
        /// `true` while this session's association is the one on its endpoint. Retiring the
        /// association clears it under the same lock the key is delivered under, so a handshake that
        /// completes after its association was replaced keys nothing (RFC 8842 §3.1: its keys belong to
        /// an association the peer has left), even when it finishes on another worker mid-retire.
        live: Arc<Mutex<bool>>,
    },
}

impl SessionOutcome {
    /// Install the keyed leg. Returns whether it reached an owner: `false` means the owner went away
    /// mid-handshake, so the leg stays unkeyed and its media keeps being dropped rather than reaching
    /// a consumer that never got the key.
    fn apply(&self, leg: SecureLeg) -> bool {
        match self {
            Self::Relay { secure, signal } => match secure.lock() {
                Ok(mut guard) => {
                    *guard = Some(leg);
                    drop(guard);
                    announce(signal);
                    true
                }
                Err(_) => false,
            },
            Self::Pipeline {
                target,
                keyed,
                retained,
                secure_endpoint,
                signal,
                live,
            } => {
                // Held across the delivery: a retire either waits for it (and then retires what it
                // delivered) or has already cleared the flag, and the key goes nowhere.
                let live = live
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !*live {
                    return false;
                }
                // Key the actor before publishing `keyed`, so its mailbox holds the key ahead of any
                // media the bridge then releases.
                if target.key(leg, retained, *secure_endpoint) {
                    keyed.store(true, std::sync::atomic::Ordering::SeqCst);
                    announce(signal);
                    true
                } else {
                    false
                }
            }
        }
    }
}

/// Block until the leg's destination is decided. `Err` when the leg is torn down first (every sender
/// dropped), so the driver exits instead of waiting forever.
pub(crate) async fn wait_for_destination(
    mut gate: tokio::sync::watch::Receiver<Option<SocketAddr>>,
) -> Result<SocketAddr, tokio::sync::watch::error::RecvError> {
    loop {
        if let Some(destination) = *gate.borrow_and_update() {
            return Ok(destination);
        }
        gate.changed().await?;
    }
}

/// Everything one driver needs. A struct because the parameter list is otherwise unreadable, and
/// because the two call sites differ only in [`SessionOutcome`].
pub(crate) struct DriverPlan<D: Datapath> {
    pub(crate) datapath: D,
    pub(crate) secure_endpoint: EndpointId,
    pub(crate) destination: SecureDestination,
    pub(crate) inbound: flume::Receiver<Bytes>,
    pub(crate) certificate: DtlsCertificate,
    pub(crate) role: DtlsRole,
    pub(crate) peer_fingerprint: Fingerprint,
    pub(crate) outcome: SessionOutcome,
    /// The leg negotiated a WebRTC data channel (RFC 8841): SCTP rides this DTLS association and
    /// carries the MCPTT floor ([`crate::floor_channel`]). The association then lives for the leg,
    /// not for the last-flight retention window.
    pub(crate) floor_channel: Option<FloorChannelPlan>,
    /// Set on a **data-only** leg, which may complete its handshake with no SRTP keys
    /// ([`KeyingPolicy::Optional`]) and records here which way it ended. `None` is a media leg,
    /// which refuses a handshake that negotiated no `use_srtp`.
    pub(crate) keying: Option<Arc<KeyingState>>,
}

/// How a leg's DTLS association ended under the driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// The peer sent `close_notify` (RFC 5246 §7.2.1); the reply is queued and is sent before the
    /// driver stops.
    PeerClosed,
    /// The session could not read on: a fatal alert from the peer, or a record that makes DTLS give
    /// up (RFC 6347 §4.1.2.7 allows silently discarding a damaged record, not reading past a fatal
    /// one).
    Failed,
}

/// Spawn the driver for one leg. The handle is stored by the bridge and aborted on retire/teardown,
/// so the task dies with the leg; it also returns on its own when the inbound channel closes or the
/// retention window expires.
pub(crate) fn spawn_session<D: Datapath + Clone + Send + Sync + 'static>(
    plan: DriverPlan<D>,
) -> JoinHandle<()> {
    tokio::spawn(async move { run(plan).await })
}

async fn run<D: Datapath + Clone + Send + Sync + 'static>(plan: DriverPlan<D>) {
    let DriverPlan {
        datapath,
        secure_endpoint,
        destination,
        inbound,
        certificate,
        role,
        peer_fingerprint,
        outcome,
        floor_channel,
        keying,
    } = plan;

    // RFC 8445 §12: key the path ICE chose, not the signalled one. Records that arrive before that
    // sit in the bounded inbound channel; nothing is sent.
    if let Err(error) = wait_for_destination(destination.subscribe()).await {
        tracing::debug!(%error, "DTLS leg torn down before ICE selected a pair");
        return;
    }

    let policy = if keying.is_some() {
        KeyingPolicy::Optional
    } else {
        KeyingPolicy::Required
    };
    let mut session = match DtlsSession::with_keying_policy(
        &certificate,
        role,
        peer_fingerprint,
        RETRANSMIT_INTERVAL,
        policy,
    ) {
        Ok(session) => session,
        Err(error) => {
            tracing::warn!(%error, "DTLS session could not be built; media stays dropped");
            return;
        }
    };
    if let Err(error) = session.start(Instant::now()) {
        tracing::warn!(%error, "DTLS handshake could not be started; media stays dropped");
        return;
    }
    let mut last_response = None;
    transmit(
        &datapath,
        secure_endpoint,
        &destination,
        &mut session,
        &mut last_response,
        true,
    )
    .await
    .ok();

    let mut changed = destination.subscribe();
    let mut keyed_at: Option<Instant> = None;
    let mut channel = floor_channel.map(|plan| ChannelDriver::new(role, plan));

    loop {
        let retransmit_at = session.poll_timeout();
        // A leg with a data channel keeps its association for as long as the leg lives: SCTP has
        // no retention window, it ends when the flow is dropped or the driver is aborted.
        let retire_at = keyed_at
            .filter(|_| channel.is_none())
            .map(|at| at + LAST_FLIGHT_RETENTION);
        let sctp_at = channel.as_ref().and_then(ChannelDriver::poll_timeout);
        let writer = channel.as_ref().and_then(ChannelDriver::writer);

        tokio::select! {
            // Cancellation-safe: `recv_async`, `sleep_until` and `changed` all are, and the sends
            // happen after the select rather than inside an arm, so nothing queued can be lost.
            record = inbound.recv_async() => {
                let Ok(record) = record else {
                    return; // the flow was dropped: the leg is gone
                };
                match handle_record(
                    &mut session,
                    &record,
                    (&outcome, keying.as_deref()),
                    &mut keyed_at,
                    channel.as_mut(),
                ) {
                    Ok(()) => {}
                    Err(ended) => {
                        // RFC 5246 §7.2.1: answer the peer's close_notify before stopping, then
                        // The engine finds the ended driver itself; the channels are reported lost
                        // as `channel` drops.
                        if ended == Ended::PeerClosed {
                            let _ = transmit(
                                &datapath,
                                secure_endpoint,
                                &destination,
                                &mut session,
                                &mut last_response,
                                false,
                            )
                            .await;
                        }
                        return;
                    }
                }
            }
            () = sleep_until(sctp_at) => {
                if let Some(channel) = channel.as_mut() {
                    channel.on_timeout(Instant::now());
                }
            }
            message = recv_or_pending(writer) => {
                match (message, channel.as_mut()) {
                    (Ok(outbound), Some(channel)) => channel.on_outbound(Instant::now(), outbound),
                    (Err(_), Some(channel)) => channel.writer_closed(),
                    (_, None) => {}
                }
            }
            () = sleep_until(retransmit_at) => {
                if let Err(error) = session.handle_timeout(Instant::now()) {
                    tracing::debug!(%error, "DTLS retransmission failed; leg stays as it is");
                    return;
                }
            }
            () = sleep_until(retire_at) => {
                tracing::debug!(
                    "DTLS last-flight retention elapsed; association closed"
                );
                return;
            }
            result = changed.changed() => {
                if result.is_err() {
                    return; // the destination publisher is gone with the leg
                }
                // Nothing to drive: the new address is read per record when transmitting.
            }
        }

        let queued = match channel.as_mut() {
            Some(channel) => channel.drain(Instant::now(), &mut session),
            None => Ok(()),
        };
        let sent = transmit(
            &datapath,
            secure_endpoint,
            &destination,
            &mut session,
            &mut last_response,
            channel.is_none(),
        )
        .await;
        // The controller's floor sends are answered only now: the association took them and the DTLS
        // records they became have been handed to the datapath (or the reason they were not).
        if let Some(channel) = channel.as_mut() {
            channel.complete_sends(&queued.and(sent));
        }
    }
}

/// Wait for the next floor message, or forever when the leg has no data channel or its mailbox has
/// closed — the "nothing to write" arm of the select. Cancellation-safe: `recv_async` is.
async fn recv_or_pending(
    writer: Option<flume::Receiver<Outbound>>,
) -> Result<Outbound, flume::RecvError> {
    match writer {
        Some(writer) => writer.recv_async().await,
        None => std::future::pending().await,
    }
}

/// Feed one inbound record and apply whatever it produced. `Err` says how the session died, and the
/// driver should stop.
fn handle_record(
    session: &mut DtlsSession,
    record: &[u8],
    (outcome, keying): (&SessionOutcome, Option<&KeyingState>),
    keyed_at: &mut Option<Instant>,
    mut channel: Option<&mut ChannelDriver>,
) -> Result<(), Ended> {
    let events = match session.handle_datagram(Instant::now(), record) {
        Ok(events) => events,
        Err(error) => {
            tracing::warn!(%error, "DTLS record rejected; media stays dropped");
            return Err(Ended::Failed);
        }
    };
    for event in events {
        match event {
            DtlsEvent::Keyed => {
                // Borrow the keying rather than consuming the session: it has to stay alive to answer
                // a peer that repeats its final flight (RFC 6347 §4.2.4), which is the whole point of
                // the retention window below.
                let Some(leg) = session.keying().map(|keying| keying.to_secure_leg()) else {
                    tracing::warn!(
                        "DTLS reported Keyed without keying material; media stays dropped"
                    );
                    return Err(Ended::Failed);
                };
                if outcome.apply(leg) {
                    if let Some(keying) = keying {
                        keying.set(AssociationKeying::Keyed);
                    }
                    *keyed_at = Some(Instant::now());
                    if let Some(channel) = channel.as_deref_mut() {
                        channel.on_keyed(Instant::now());
                    }
                    tracing::info!(
                        target: "siphon_rtp::media",
                        "DTLS-SRTP handshake complete; leg keyed"
                    );
                } else {
                    tracing::warn!(
                        target: "siphon_rtp::media",
                        "DTLS-SRTP handshake completed but its owner is gone; media stays dropped"
                    );
                }
            }
            DtlsEvent::ApplicationData(data) => match channel.as_deref_mut() {
                // RFC 8261 §5: SCTP packets are carried as DTLS application data.
                Some(channel) => channel.on_packet(Instant::now(), &data),
                None => tracing::debug!(
                    bytes = data.len(),
                    "DTLS application data on a DTLS-SRTP leg with no data channel; dropped"
                ),
            },
            // RFC 5764 §4.1.1: the peer negotiated no SRTP profile. A media leg has nothing to run on
            // without keys, and a session built with `new` refuses this outcome before it gets
            // here; the arm keeps that refusal if a session were ever built to allow it.
            DtlsEvent::EstablishedUnkeyed => {
                // A data-only leg lives on without keys: SCTP needs only the association
                // (RFC 8261 §5), and audio is refused if it is ever added (RFC 5764 §4.2).
                let Some(keying) = keying else {
                    tracing::warn!(
                        "DTLS handshake negotiated no SRTP profile; media stays dropped"
                    );
                    return Err(Ended::Failed);
                };
                keying.set(AssociationKeying::Unkeyed);
                *keyed_at = Some(Instant::now());
                if let Some(channel) = channel.as_deref_mut() {
                    channel.on_keyed(Instant::now());
                }
                tracing::info!(
                    target: "siphon_rtp::media",
                    "dtls-association-unkeyed: the peer negotiated no use_srtp; the association \
                     carries data channels only and audio cannot be added to it"
                );
            }
            // RFC 5246 §7.2.1: the peer closed the association. On a leg with a data channel that
            // ends everything on it; a media leg's SRTP keys do not depend on the association, so it
            // is left to run as it always did (its driver ends when its flow does).
            DtlsEvent::PeerClosed => {
                tracing::info!(
                    target: "siphon_rtp::media",
                    "the peer closed its DTLS association (close_notify)"
                );
                if channel.is_some() {
                    return Err(Ended::PeerClosed);
                }
            }
            // `DtlsEvent` is deliberately `#[non_exhaustive]`, so a future variant must not silently
            // change this leg's behaviour. A DTLS-SRTP leg expects `Keyed` and nothing else.
            other => {
                tracing::debug!(?other, "unhandled DTLS session event; ignored");
            }
        }
    }
    Ok(())
}

/// Drain everything the session wants sent to the peer's current address.
///
/// The destination is read **per record**, so a record produced after ICE re-points the leg goes to
/// the newly selected pair. The address is copied out before the `.await`: a `watch::Ref` is not
/// `Send` and holding it across the send would both break the future and hold a lock across an await.
async fn transmit<D: Datapath + Clone + Send + Sync + 'static>(
    datapath: &D,
    secure_endpoint: EndpointId,
    destination: &SecureDestination,
    session: &mut DtlsSession,
    last_response: &mut Option<Instant>,
    throttle_after_keying: bool,
) -> Result<(), String> {
    let mut outcome = Ok(());
    // A leg with a data channel sends application data (SCTP) after keying, which is not a
    // retransmitted flight and is not throttled.
    let keyed = session.is_keyed() && throttle_after_keying;
    while let Some(record) = session.poll_transmit() {
        // Post-handshake output is a retransmitted last flight; rate-limit the answer.
        if keyed {
            let now = Instant::now();
            if last_response.is_some_and(|last| now.duration_since(last) < RESPONSE_MIN_INTERVAL) {
                continue;
            }
            *last_response = Some(now);
        }
        let Some(address) = *destination.borrow() else {
            // No pair yet: a record with nowhere ICE has approved is dropped, never guessed at.
            if outcome.is_ok() {
                outcome = Err("no destination selected yet".to_owned());
            }
            continue;
        };
        if let Err(error) = datapath.send(secure_endpoint, address, &record).await {
            tracing::debug!(%error, "DTLS record send failed");
            if outcome.is_ok() {
                outcome = Err(format!("datapath send failed: {error}"));
            }
        }
    }
    outcome
}

/// Sleep until `deadline`, or forever when there is none — the "no timer pending" arm of the select.
async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::floor_channel::{floor_channel, ChannelConfig, FloorScope, FloorSink};
    use siphon_rtp_dtls::DtlsCertificate;

    fn relay() -> SessionOutcome {
        SessionOutcome::Relay {
            secure: Arc::new(Mutex::new(None)),
            signal: Arc::new(tokio::sync::watch::Sender::new(0)),
        }
    }

    /// A handshaken client/server pair, the server being the session under test.
    fn established() -> (DtlsSession, DtlsSession) {
        let now = Instant::now();
        let client_certificate = DtlsCertificate::generate().expect("client certificate");
        let server_certificate = DtlsCertificate::generate().expect("server certificate");
        let mut client = DtlsSession::new(
            &client_certificate,
            DtlsRole::Client,
            server_certificate.fingerprint(),
            RETRANSMIT_INTERVAL,
        )
        .expect("client");
        let mut server = DtlsSession::new(
            &server_certificate,
            DtlsRole::Server,
            client_certificate.fingerprint(),
            RETRANSMIT_INTERVAL,
        )
        .expect("server");
        client.start(now).expect("first flight");
        for _ in 0..32 {
            while let Some(record) = client.poll_transmit() {
                server.handle_datagram(now, &record).expect("server reads");
            }
            while let Some(record) = server.poll_transmit() {
                client.handle_datagram(now, &record).expect("client reads");
            }
            if client.is_keyed() && server.is_keyed() {
                return (client, server);
            }
        }
        panic!("the handshake did not complete");
    }

    fn channel_driver() -> ChannelDriver {
        let (_handle, plan) = floor_channel(
            FloorSink {
                scope: FloorScope::Call("call".into()),
                tag: "leg".into(),
                events: None,
                label: "mcptt-floor".into(),
                data_events: None,
            },
            ChannelConfig::default(),
        );
        ChannelDriver::new(DtlsRole::Server, plan)
    }

    /// RFC 6347 §4.1: a session that can read no further ends the driver as failed, whatever arrives.
    #[test]
    fn a_session_that_cannot_read_on_ends_the_driver_as_failed() {
        let (_client, mut server) = established();
        server.close(Instant::now()).expect("close");
        let mut keyed_at = None;
        let outcome = relay();
        let ended = handle_record(
            &mut server,
            &[0x17, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0],
            (&outcome, None),
            &mut keyed_at,
            None,
        );
        assert_eq!(ended, Err(Ended::Failed));
    }

    /// RFC 5246 §7.2.1: the peer's `close_notify` ends a leg that carries a data channel, with the
    /// reply queued for the driver to send, and does not end a media leg, whose keys do not depend on
    /// the association.
    #[test]
    fn a_close_notify_ends_a_channel_leg_and_leaves_a_media_leg_running() {
        for (with_channel, expected) in [(true, Err(Ended::PeerClosed)), (false, Ok(()))] {
            let now = Instant::now();
            let (mut client, mut server) = established();
            client.close(now).expect("the peer closes");
            let record = client.poll_transmit().expect("the close_notify");
            let mut driver = with_channel.then(channel_driver);
            let mut keyed_at = None;
            let outcome = relay();
            let ended = handle_record(
                &mut server,
                &record,
                (&outcome, None),
                &mut keyed_at,
                driver.as_mut(),
            );
            assert_eq!(ended, expected, "channel leg: {with_channel}");
            assert!(
                server.poll_transmit().is_some(),
                "the reply close_notify is queued for the driver to send"
            );
        }
    }
}
