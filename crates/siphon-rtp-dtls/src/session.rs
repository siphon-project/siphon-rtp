//! One DTLS-SRTP association, driven by the caller.
//!
//! [`DtlsSession`] wraps a sans-I/O [`Endpoint`]: it owns no socket, reads no clock and spawns no
//! task. The caller feeds inbound datagrams to [`DtlsSession::handle_datagram`], drains
//! [`DtlsSession::poll_transmit`] to the peer, and arms a timer from [`DtlsSession::poll_timeout`],
//! calling [`DtlsSession::handle_timeout`] when it fires. After **every** one of those three calls the
//! caller drains `poll_transmit` again and recomputes the deadline: the state machine queues records
//! rather than sending them.
//!
//! # One association, one fixed key
//!
//! An [`Endpoint`] indexes associations by remote address and, as a server, spawns a fresh one for
//! every unseen address. A session therefore addresses its association by a **fixed synthetic key**
//! and passes that key for every operation, whatever address the datagram actually came from. Two
//! consequences, both deliberate:
//!
//! - An ICE re-point (RFC 8445 §12.1.1 moves where we *send*) cannot start a second handshake, and
//!   the association survives the move. Where bytes go is the caller's business, not the session's.
//! - The session can no longer tell sources apart, so **the caller must gate the source and demux
//!   before calling in** (see the crate-level caller contract). The fingerprint check still stops an
//!   impersonator from completing a handshake, but not from making us do the work.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use rtc_dtls::config::{ClientAuthType, ConfigBuilder, HandshakeConfig};
use rtc_dtls::endpoint::{Endpoint, EndpointEvent};
use rtc_dtls::extension::extension_use_srtp::SrtpProtectionProfile;
use rtc_shared::TransportProtocol;
use siphon_rtp_srtp::leg::SecureLeg;

use crate::handshake::{derive_keying, verify_peer, DtlsRole, SrtpKeying};
use crate::{DtlsCertificate, DtlsError, Fingerprint};

/// The association's fixed identity. RFC 5737 documentation addresses, never routed and never
/// compared against anything real — the caller owns addressing. The port is non-zero because
/// `Endpoint::connect` rejects port 0.
const ASSOCIATION_LOCAL: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 1);
const ASSOCIATION_REMOTE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 1);

/// What a session reports to its caller.
#[non_exhaustive]
#[derive(Debug)]
pub enum DtlsEvent {
    /// The handshake completed, the peer's certificate matched the signalled fingerprint (RFC 5763
    /// §5) and the SRTP keying material has been derived. Read it with [`DtlsSession::keying`] or
    /// [`DtlsSession::into_secure_leg`] — the event carries no secret.
    Keyed,
    /// Decrypted DTLS application data. Media rides SRTP beside the association (RFC 5764), so on an
    /// audio-only leg there is none and the engine drops it; on a leg that negotiated a WebRTC data
    /// channel it is the SCTP packets of RFC 8261 (see [`crate::DataChannelHost`]).
    ApplicationData(Bytes),
    /// The handshake completed and the peer's certificate matched the signalled fingerprint, but the
    /// peers negotiated **no** SRTP profile (RFC 5764 §4.1.1: `use_srtp` is optional), so there is no
    /// keying material. Only a session built with [`KeyingPolicy::Optional`] reports this; the
    /// association carries application data (SCTP, RFC 8261) and nothing else.
    EstablishedUnkeyed,
    /// The peer ended the association with a `close_notify` alert (RFC 5246 §7.2.1, RFC 6347 §4.1).
    /// The matching `close_notify` is queued for [`DtlsSession::poll_transmit`] and the session is
    /// closed: it carries nothing further, so whatever rode the association (SCTP, RFC 8261) is over.
    PeerClosed,
}

/// What a session does when its handshake negotiates no SRTP profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyingPolicy {
    /// A media leg: SRTP keys are the point of the handshake, so a keyless outcome is refused with
    /// [`DtlsError::UnsupportedProfile`]. What [`DtlsSession::new`] uses.
    Required,
    /// A data-only leg may run on an association with no SRTP keys; the session reports
    /// [`DtlsEvent::EstablishedUnkeyed`] and [`DtlsSession::is_keyed`] stays `false`, which is how a
    /// later "add audio" is refused (the SRTP keys can only come from this handshake's exporter,
    /// RFC 5764 §4.2).
    Optional,
}

/// One DTLS-SRTP association.
pub struct DtlsSession {
    endpoint: Endpoint,
    role: DtlsRole,
    expected_peer_fingerprint: Fingerprint,
    config: Arc<HandshakeConfig>,
    keying: Option<SrtpKeying>,
    policy: KeyingPolicy,
    /// The handshake completed and the peer was verified (keyed or, under
    /// [`KeyingPolicy::Optional`], keyless).
    established: bool,
    started: bool,
    failed: bool,
}

impl DtlsSession {
    /// Build a session for `role`, authenticating the peer against `expected_peer_fingerprint`.
    ///
    /// `retransmit_interval` is the initial RFC 6347 §4.2.4 retransmission timeout the state machine
    /// arms; the caller drives it through [`Self::poll_timeout`].
    pub fn new(
        certificate: &DtlsCertificate,
        role: DtlsRole,
        expected_peer_fingerprint: Fingerprint,
        retransmit_interval: Duration,
    ) -> Result<Self, DtlsError> {
        Self::with_keying_policy(
            certificate,
            role,
            expected_peer_fingerprint,
            retransmit_interval,
            KeyingPolicy::Required,
        )
    }

    /// As [`Self::new`], choosing what happens when the peers negotiate no SRTP profile. We always
    /// offer `use_srtp` (RFC 5764 §4.1.1), so a keyless outcome means the *peer* did not.
    pub fn with_keying_policy(
        certificate: &DtlsCertificate,
        role: DtlsRole,
        expected_peer_fingerprint: Fingerprint,
        retransmit_interval: Duration,
        policy: KeyingPolicy,
    ) -> Result<Self, DtlsError> {
        Self::with_profiles(
            certificate,
            role,
            expected_peer_fingerprint,
            retransmit_interval,
            &[SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80],
            policy,
        )
    }

    /// A peer that offers **no** `use_srtp` (RFC 5764 §4.1.1 makes the extension optional) and so
    /// negotiates a keyless association, as an endpoint that carries only data channels may. The
    /// engine itself always offers `use_srtp`; this is the other side of that, so a data-only leg
    /// can be proven against a peer that does not.
    pub fn without_srtp(
        certificate: &DtlsCertificate,
        role: DtlsRole,
        expected_peer_fingerprint: Fingerprint,
        retransmit_interval: Duration,
    ) -> Result<Self, DtlsError> {
        Self::with_profiles(
            certificate,
            role,
            expected_peer_fingerprint,
            retransmit_interval,
            &[],
            KeyingPolicy::Optional,
        )
    }

    /// The constructor behind both, taking the `use_srtp` profiles to offer; empty offers none.
    fn with_profiles(
        certificate: &DtlsCertificate,
        role: DtlsRole,
        expected_peer_fingerprint: Fingerprint,
        retransmit_interval: Duration,
        profiles: &[SrtpProtectionProfile],
        policy: KeyingPolicy,
    ) -> Result<Self, DtlsError> {
        let config = build_handshake_config(certificate, role, retransmit_interval, profiles)?;
        // A server needs its config up front (it answers an inbound ClientHello); a client passes
        // the config to `connect` instead.
        let server_config = (role == DtlsRole::Server).then(|| config.clone());
        Ok(Self {
            endpoint: Endpoint::new(ASSOCIATION_LOCAL, TransportProtocol::UDP, server_config),
            role,
            expected_peer_fingerprint,
            config,
            keying: None,
            policy,
            established: false,
            started: false,
            failed: false,
        })
    }

    /// As DTLS **client**, emit the first flight; drain [`Self::poll_transmit`] afterwards. A server
    /// session is driven entirely by [`Self::handle_datagram`], so this is a no-op for it.
    /// Idempotent: calling it again never starts a second handshake.
    pub fn start(&mut self, now: Instant) -> Result<(), DtlsError> {
        if self.failed {
            return Err(DtlsError::Closed);
        }
        if self.started || self.role == DtlsRole::Server {
            return Ok(());
        }
        self.started = true;
        self.endpoint
            .connect(now, ASSOCIATION_REMOTE, self.config.clone(), None)
            .map_err(|error| self.fail(&error.to_string()))
    }

    /// Feed one inbound DTLS datagram. The caller must have gated its source and confirmed it is a
    /// DTLS record (RFC 7983 §7) first.
    pub fn handle_datagram(
        &mut self,
        now: Instant,
        datagram: &[u8],
    ) -> Result<Vec<DtlsEvent>, DtlsError> {
        if self.failed {
            return Err(DtlsError::Closed);
        }
        self.started = true;
        let raw = self
            .endpoint
            .read(now, ASSOCIATION_REMOTE, None, BytesMut::from(datagram))
            .map_err(|error| self.fail(&error.to_string()))?;

        let mut events = Vec::with_capacity(raw.len());
        for event in raw {
            match event {
                EndpointEvent::HandshakeComplete => {
                    if let Some(keyed) = self.on_handshake_complete()? {
                        events.push(keyed);
                    }
                }
                EndpointEvent::ApplicationData(data) => {
                    events.push(DtlsEvent::ApplicationData(data.freeze()));
                }
                // RFC 5246 §7.2.1: the peer closed. Its reply is already queued; nothing more is
                // read or written on this association.
                EndpointEvent::PeerClosed => {
                    self.failed = true;
                    events.push(DtlsEvent::PeerClosed);
                }
                _ => {}
            }
        }
        Ok(events)
    }

    /// The next datagram to send to the peer, if any. Drain to `None` after every call that advances
    /// the session.
    pub fn poll_transmit(&mut self) -> Option<Bytes> {
        self.endpoint
            .poll_transmit()
            .map(|transmit| transmit.message.freeze())
    }

    /// When the association next needs [`Self::handle_timeout`], or `None` when no timer is pending.
    #[must_use]
    pub fn poll_timeout(&self) -> Option<Instant> {
        self.endpoint.poll_timeout(&ASSOCIATION_REMOTE)
    }

    /// Fire the retransmission timer. Drain [`Self::poll_transmit`] afterwards.
    pub fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsError> {
        if self.failed {
            return Err(DtlsError::Closed);
        }
        self.endpoint
            .handle_timeout(ASSOCIATION_REMOTE, now)
            .map_err(|error| self.fail(&error.to_string()))
    }

    /// Send `data` to the peer as DTLS application data (RFC 6347 §4.1.1), for SCTP over DTLS
    /// (RFC 8261 §5). Only after the handshake has completed and the peer was verified: before that
    /// there is no association to protect it with, and a plaintext fallback does not exist. Drain
    /// [`Self::poll_transmit`] afterwards.
    pub fn write_application_data(&mut self, now: Instant, data: &[u8]) -> Result<(), DtlsError> {
        if self.failed {
            return Err(DtlsError::Closed);
        }
        if !self.established {
            return Err(DtlsError::NotEstablished);
        }
        self.endpoint
            .write(now, ASSOCIATION_REMOTE, data)
            .map_err(|error| self.fail(&error.to_string()))
    }

    /// Close the association from our side: queue a `close_notify` alert for the peer (RFC 5246
    /// §7.2.1, RFC 6347 §4.1) and refuse everything after it. Drain [`Self::poll_transmit`]
    /// afterwards. Idempotent: closing a closed session queues nothing.
    ///
    /// # Errors
    /// None today; the result keeps the call shaped like its siblings.
    pub fn close(&mut self, now: Instant) -> Result<(), DtlsError> {
        if self.failed {
            return Ok(());
        }
        self.failed = true;
        let _ = self.endpoint.stop(now, ASSOCIATION_REMOTE);
        Ok(())
    }

    /// The derived SRTP keying material, once the handshake has completed and the peer verified.
    #[must_use]
    pub fn keying(&self) -> Option<&SrtpKeying> {
        self.keying.as_ref()
    }

    /// Whether this session has keyed: the handshake negotiated an SRTP profile and the keys were
    /// derived. A keyless association ([`KeyingPolicy::Optional`], no `use_srtp` from the peer) is
    /// established but never keyed, and can never grow SRTP media (RFC 5764 §4.2: the keys come from
    /// this handshake's exporter).
    #[must_use]
    pub fn is_keyed(&self) -> bool {
        self.keying.is_some()
    }

    /// Whether the handshake completed and the peer was verified against its fingerprint, keyed or
    /// not. Application data flows from this point.
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.established
    }

    /// Consume the session for its keyed [`SecureLeg`].
    #[must_use]
    pub fn into_secure_leg(self) -> Option<SecureLeg> {
        self.keying.map(SrtpKeying::into_secure_leg)
    }

    /// Verify the peer and derive keying on completion. Returns `None` when the session has already
    /// keyed: a *second* completion is possible once we answer a retransmitted last flight
    /// (RFC 6347 §4.2.4), and re-keying would reset the SRTP contexts and their rollover counters
    /// mid-call (RFC 3711 §3.3.1).
    fn on_handshake_complete(&mut self) -> Result<Option<DtlsEvent>, DtlsError> {
        if self.established {
            return Ok(None);
        }
        let state = self
            .endpoint
            .get_connection_state(ASSOCIATION_REMOTE)
            .ok_or_else(|| DtlsError::Handshake("association vanished on completion".to_owned()))?;
        verify_peer(state, &self.expected_peer_fingerprint)?;
        match derive_keying(state, self.role)? {
            Some(keying) => {
                self.keying = Some(keying);
                self.established = true;
                Ok(Some(DtlsEvent::Keyed))
            }
            // RFC 5764 §4.1.1: the peer sent no use_srtp. A media leg has nothing to run on, so it is
            // refused exactly as an unsupported profile always was; a data-only leg carries on.
            None if self.policy == KeyingPolicy::Required => Err(DtlsError::UnsupportedProfile),
            None => {
                self.established = true;
                Ok(Some(DtlsEvent::EstablishedUnkeyed))
            }
        }
    }

    /// Mark the session dead so later calls report [`DtlsError::Closed`] rather than re-entering a
    /// state machine that has already errored, and return the error to report for *this* call.
    fn fail(&mut self, reason: &str) -> DtlsError {
        self.failed = true;
        DtlsError::Handshake(reason.to_owned())
    }
}

/// Build the handshake config for `role`. DTLS-SRTP's trust anchor is the SDP fingerprint, so chain
/// verification is skipped here and the fingerprint is checked on completion (RFC 5763 §5).
fn build_handshake_config(
    certificate: &DtlsCertificate,
    role: DtlsRole,
    retransmit_interval: Duration,
    profiles: &[SrtpProtectionProfile],
) -> Result<Arc<HandshakeConfig>, DtlsError> {
    let is_client = role == DtlsRole::Client;
    let mut builder = ConfigBuilder::default()
        // The same provider that imported this certificate's private key, or the key it signs with
        // and the one it was parsed by disagree.
        .with_crypto_provider(certificate.provider())
        .with_certificates(vec![certificate.inner()])
        .with_srtp_protection_profiles(profiles.to_vec())
        .with_insecure_skip_verify(true)
        // Otherwise the builder derives a server name from the remote address, which would put the
        // synthetic association key into the ClientHello SNI.
        .with_server_name("siphon-rtp".to_owned())
        .with_flight_interval(retransmit_interval);
    if !is_client {
        // As the DTLS server we MUST request the peer's certificate or there is nothing to check the
        // fingerprint against (the default is `NoClientCert`). It is not chain-verified — the
        // fingerprint is the authenticator — so `RequireAnyClientCert`, which also stays below the
        // threshold at which the builder demands a rustls verifier.
        builder = builder.with_client_auth(ClientAuthType::RequireAnyClientCert);
    }
    builder
        .build(is_client, None)
        .map(Arc::new)
        .map_err(|error| DtlsError::Certificate(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The RFC 6347 §4.2.4 initial retransmission timeout these tests arm. Short and explicit so a
    /// test can step past it with an offset rather than sleeping.
    const RETRANSMIT: Duration = Duration::from_millis(100);

    /// A client/server pair that trust each other's fingerprints.
    fn pair() -> (DtlsSession, DtlsSession) {
        let client_certificate = DtlsCertificate::generate().expect("client certificate");
        let server_certificate = DtlsCertificate::generate().expect("server certificate");
        let client = DtlsSession::new(
            &client_certificate,
            DtlsRole::Client,
            server_certificate.fingerprint(),
            RETRANSMIT,
        )
        .expect("client session");
        let server = DtlsSession::new(
            &server_certificate,
            DtlsRole::Server,
            client_certificate.fingerprint(),
            RETRANSMIT,
        )
        .expect("server session");
        (client, server)
    }

    /// Move every queued datagram from `source` to `destination`, returning what it reported.
    fn transfer(
        now: Instant,
        source: &mut DtlsSession,
        destination: &mut DtlsSession,
    ) -> Vec<DtlsEvent> {
        let mut events = Vec::new();
        while let Some(record) = source.poll_transmit() {
            events.extend(
                destination
                    .handle_datagram(now, &record)
                    .expect("peer accepts the record"),
            );
        }
        events
    }

    /// Drive both sides to completion, or panic. Returns nothing: the sessions carry the keying.
    fn complete(now: Instant, client: &mut DtlsSession, server: &mut DtlsSession) {
        client.start(now).expect("client first flight");
        for _ in 0..32 {
            transfer(now, client, server);
            transfer(now, server, client);
            if client.is_keyed() && server.is_keyed() {
                return;
            }
        }
        panic!("the handshake did not complete");
    }

    #[test]
    fn application_data_is_refused_before_the_handshake_and_delivered_after_it() {
        let now = Instant::now();
        let (mut client, mut server) = pair();
        assert!(matches!(
            client.write_application_data(now, b"too early"),
            Err(DtlsError::NotEstablished)
        ));
        complete(now, &mut client, &mut server);

        client
            .write_application_data(now, b"sctp packet")
            .expect("keyed session writes");
        let events = transfer(now, &mut client, &mut server);
        let delivered: Vec<&[u8]> = events
            .iter()
            .filter_map(|event| match event {
                DtlsEvent::ApplicationData(data) => Some(&data[..]),
                _ => None,
            })
            .collect();
        assert_eq!(delivered, vec![&b"sctp packet"[..]]);
    }

    #[test]
    fn a_loopback_handshake_keys_both_sides_interoperably() {
        let now = Instant::now();
        let (mut client, mut server) = pair();
        complete(now, &mut client, &mut server);

        // Each side encrypts with its own write key and decrypts with the peer's, so a packet
        // protected by one unprotects on the other (RFC 5764 §4.2).
        let mut client_leg = client.into_secure_leg().expect("client keyed");
        let mut server_leg = server.into_secure_leg().expect("server keyed");
        let packet = rtp(7, 0x0A0A_0A0A);

        let mut sealed = Vec::new();
        client_leg
            .protect(&packet, &mut sealed)
            .expect("client protects");
        let mut opened = Vec::new();
        server_leg
            .unprotect(&sealed, &mut opened)
            .expect("server unprotects what the client sealed");
        assert_eq!(opened, packet);

        let mut sealed = Vec::new();
        server_leg
            .protect(&packet, &mut sealed)
            .expect("server protects");
        let mut opened = Vec::new();
        client_leg
            .unprotect(&sealed, &mut opened)
            .expect("client unprotects what the server sealed");
        assert_eq!(opened, packet);
    }

    #[test]
    fn a_wrong_peer_fingerprint_aborts_the_handshake() {
        // RFC 5763 §5: the fingerprint is the trust anchor, so a peer whose certificate does not
        // hash to the signalled value is rejected even though the DTLS handshake itself succeeds.
        let now = Instant::now();
        let client_certificate = DtlsCertificate::generate().expect("client certificate");
        let server_certificate = DtlsCertificate::generate().expect("server certificate");
        let impostor = DtlsCertificate::generate().expect("impostor certificate");

        let mut client = DtlsSession::new(
            &client_certificate,
            DtlsRole::Client,
            // The client is told to expect somebody else's certificate.
            impostor.fingerprint(),
            RETRANSMIT,
        )
        .expect("client session");
        let mut server = DtlsSession::new(
            &server_certificate,
            DtlsRole::Server,
            client_certificate.fingerprint(),
            RETRANSMIT,
        )
        .expect("server session");

        client.start(now).expect("client first flight");
        let mut rejected = false;
        for _ in 0..32 {
            while let Some(record) = client.poll_transmit() {
                let _ = server.handle_datagram(now, &record);
            }
            while let Some(record) = server.poll_transmit() {
                match client.handle_datagram(now, &record) {
                    Err(DtlsError::FingerprintMismatch) => rejected = true,
                    Err(other) => panic!("unexpected error: {other}"),
                    Ok(_) => {}
                }
            }
            if rejected {
                break;
            }
        }
        assert!(
            rejected,
            "the client rejects a certificate it did not expect"
        );
        assert!(!client.is_keyed(), "and derives no keys from it");
    }

    #[test]
    fn a_completed_server_retransmits_its_last_flight_when_the_client_repeats_its_own() {
        // RFC 6347 §4.2.4: the last-flight sender cannot know its flight arrived, so when the peer
        // repeats its own final flight, ours must be sent again. Losing flight 6 without this leaves
        // the peer retransmitting until it gives up while we believe the leg is keyed — a call that
        // is up and silent. Passes only against the patched rtc-dtls (webrtc-rs/rtc#243).
        let now = Instant::now();
        let (mut client, mut server) = pair();
        client.start(now).expect("client first flight");

        // Drive until the server keys; its last flight is queued at that point, not yet taken.
        let mut server_keyed = false;
        for _ in 0..32 {
            for event in transfer(now, &mut client, &mut server) {
                server_keyed |= matches!(event, DtlsEvent::Keyed);
            }
            if server_keyed {
                break;
            }
            transfer(now, &mut server, &mut client);
        }
        assert!(server_keyed, "the server never keyed");

        // Lose it: drain the server's queued flight and deliver none of it.
        let mut lost = 0usize;
        while server.poll_transmit().is_some() {
            lost += 1;
        }
        assert!(lost > 0, "the server had a last flight to lose");
        assert!(!client.is_keyed(), "so the client cannot have completed");

        // The client is waiting for that flight with its retransmit timer armed.
        let deadline = client
            .poll_timeout()
            .expect("a client waiting for the last flight arms a retransmit timer");
        client.handle_timeout(deadline).expect("client retransmits");

        // Its repeated flight reaches the server, which owes it a fresh last flight.
        let mut retransmitted = 0usize;
        while let Some(record) = client.poll_transmit() {
            retransmitted += 1;
            server
                .handle_datagram(deadline, &record)
                .expect("server accepts the repeat");
        }
        assert!(retransmitted > 0, "the client repeated its own flight");

        // Capture the whole flight rather than testing for one record and dropping it: flight 6 is
        // ChangeCipherSpec *and* Finished, so consuming the first to prove it exists would hand the
        // client half a flight and it could never complete.
        let mut resent = Vec::new();
        while let Some(record) = server.poll_transmit() {
            resent.push(record);
        }
        assert!(
            !resent.is_empty(),
            "a completed server must retransmit its last flight when the peer repeats its own"
        );

        // And delivering it recovers the call: the client completes.
        for record in resent {
            client
                .handle_datagram(deadline, &record)
                .expect("client accepts the retransmitted flight");
        }
        assert!(
            client.is_keyed(),
            "the client completes on the retransmission"
        );
    }

    #[test]
    fn a_second_completion_never_re_keys() {
        // Answering a retransmitted last flight can report completion twice. Re-deriving would reset
        // the SRTP contexts and their rollover counters mid-call (RFC 3711 §3.3.1), so the session
        // keys exactly once.
        let now = Instant::now();
        let (mut client, mut server) = pair();
        complete(now, &mut client, &mut server);

        assert!(server.is_keyed(), "the server keyed once");
        // Replay the client's whole flight at the completed server. The keying material itself is
        // deliberately neither cloneable nor comparable — it is a secret, not a test fixture — so the
        // observable guarantee is that no second `Keyed` is reported and the session stays keyed.
        client.handle_timeout(now).ok();
        while let Some(record) = client.poll_transmit() {
            let events = server
                .handle_datagram(now, &record)
                .expect("server accepts the repeat");
            assert!(
                !events.iter().any(|event| matches!(event, DtlsEvent::Keyed)),
                "a completed session never reports a second Keyed"
            );
        }
        assert!(server.is_keyed(), "and stays keyed");
    }

    /// A pair whose client offers `client_profiles` and whose server offers `server_profiles`, with
    /// the server's keying policy set to `policy`.
    fn pair_with_profiles(
        client_profiles: &[SrtpProtectionProfile],
        server_profiles: &[SrtpProtectionProfile],
        policy: KeyingPolicy,
    ) -> (DtlsSession, DtlsSession) {
        let client_certificate = DtlsCertificate::generate().expect("client certificate");
        let server_certificate = DtlsCertificate::generate().expect("server certificate");
        let client = DtlsSession::with_profiles(
            &client_certificate,
            DtlsRole::Client,
            server_certificate.fingerprint(),
            RETRANSMIT,
            client_profiles,
            KeyingPolicy::Optional,
        )
        .expect("client session");
        let server = DtlsSession::with_profiles(
            &server_certificate,
            DtlsRole::Server,
            client_certificate.fingerprint(),
            RETRANSMIT,
            server_profiles,
            policy,
        )
        .expect("server session");
        (client, server)
    }

    const SHA1_80: SrtpProtectionProfile = SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80;

    /// Drive until `done` or panic; returns every event each side reported.
    fn run_to(
        now: Instant,
        client: &mut DtlsSession,
        server: &mut DtlsSession,
        done: impl Fn(&DtlsSession, &DtlsSession) -> bool,
    ) -> (Vec<DtlsEvent>, Vec<DtlsEvent>) {
        client.start(now).expect("first flight");
        let (mut client_events, mut server_events) = (Vec::new(), Vec::new());
        for _ in 0..32 {
            server_events.extend(transfer(now, client, server));
            client_events.extend(transfer(now, server, client));
            if done(client, server) {
                return (client_events, server_events);
            }
        }
        panic!("the handshake did not settle");
    }

    #[test]
    fn a_handshake_that_negotiates_use_srtp_is_keyed() {
        let now = Instant::now();
        let (mut client, mut server) =
            pair_with_profiles(&[SHA1_80], &[SHA1_80], KeyingPolicy::Optional);
        let (_, server_events) = run_to(now, &mut client, &mut server, |a, b| {
            a.is_keyed() && b.is_keyed()
        });
        assert!(server_events
            .iter()
            .any(|event| matches!(event, DtlsEvent::Keyed)));
        assert!(server.is_established() && server.is_keyed());
        assert!(server.keying().is_some());
    }

    #[test]
    fn a_handshake_without_use_srtp_is_a_keyless_association_when_allowed() {
        let now = Instant::now();
        let (mut client, mut server) = pair_with_profiles(&[], &[SHA1_80], KeyingPolicy::Optional);
        let (_, server_events) = run_to(now, &mut client, &mut server, |a, b| {
            a.is_established() && b.is_established()
        });
        assert!(server_events
            .iter()
            .any(|event| matches!(event, DtlsEvent::EstablishedUnkeyed)));
        assert!(
            !server_events
                .iter()
                .any(|event| matches!(event, DtlsEvent::Keyed)),
            "no keys were negotiated"
        );
        assert!(server.is_established());
        assert!(!server.is_keyed(), "so the association says it is unkeyed");
        assert!(server.keying().is_none());
        assert!(server.into_secure_leg().is_none());
    }

    #[test]
    fn a_keyless_association_still_carries_application_data() {
        // The SCTP of a data-only leg rides this association with no SRTP keys at all.
        let now = Instant::now();
        let (mut client, mut server) = pair_with_profiles(&[], &[SHA1_80], KeyingPolicy::Optional);
        run_to(now, &mut client, &mut server, |a, b| {
            a.is_established() && b.is_established()
        });
        client
            .write_application_data(now, b"sctp over a keyless association")
            .expect("an established session writes");
        let events = transfer(now, &mut client, &mut server);
        assert!(events.iter().any(|event| matches!(
            event,
            DtlsEvent::ApplicationData(data) if &data[..] == b"sctp over a keyless association"
        )));
    }

    #[test]
    fn a_media_leg_whose_handshake_comes_back_keyless_is_refused_as_before() {
        // The default policy is the one every existing media leg runs: a handshake that negotiated
        // no SRTP profile is an UnsupportedProfile error out of handle_datagram, exactly as when
        // key derivation was unconditional, and the session never becomes established.
        let now = Instant::now();
        let (mut client, mut server) = pair_with_profiles(&[], &[SHA1_80], KeyingPolicy::Required);
        client.start(now).expect("first flight");
        let mut refused = false;
        for _ in 0..32 {
            while let Some(record) = client.poll_transmit() {
                match server.handle_datagram(now, &record) {
                    Err(DtlsError::UnsupportedProfile) => refused = true,
                    Err(other) => panic!("unexpected error: {other}"),
                    Ok(_) => {}
                }
            }
            while let Some(record) = server.poll_transmit() {
                let _ = client.handle_datagram(now, &record);
            }
            if refused {
                break;
            }
        }
        assert!(refused, "a keyless media leg is refused");
        assert!(!server.is_established() && !server.is_keyed());
        assert!(matches!(
            server.write_application_data(now, b"x"),
            Err(DtlsError::NotEstablished)
        ));
    }

    #[test]
    fn a_negotiated_profile_this_engine_cannot_use_is_an_error_even_when_keyless_is_allowed() {
        let now = Instant::now();
        let gcm = SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm;
        let (mut client, mut server) = pair_with_profiles(&[gcm], &[gcm], KeyingPolicy::Optional);
        client.start(now).expect("first flight");
        let mut refused = false;
        for _ in 0..32 {
            while let Some(record) = client.poll_transmit() {
                if let Err(DtlsError::UnsupportedProfile) = server.handle_datagram(now, &record) {
                    refused = true;
                }
            }
            while let Some(record) = server.poll_transmit() {
                let _ = client.handle_datagram(now, &record);
            }
        }
        assert!(refused);
        assert!(!server.is_established());
    }

    /// A minimal G.711 RTP packet (V2, PT0, given seq/ssrc, 16-byte payload).
    fn rtp(sequence: u16, ssrc: u32) -> Vec<u8> {
        let mut packet = vec![0x80, 0x00];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&0u32.to_be_bytes());
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend_from_slice(&[0xFF; 16]);
        packet
    }

    /// RFC 5246 §7.2.1: a peer's `close_notify` ends the association, and the session says so rather
    /// than swallowing it, so the owner can end everything that rode the association.
    #[test]
    fn a_peers_close_notify_is_reported_and_the_session_is_then_closed() {
        let now = Instant::now();
        let (mut client, mut server) = pair();
        complete(now, &mut client, &mut server);
        client.close(now).expect("the client closes");
        let events = transfer(now, &mut client, &mut server);
        assert!(
            events
                .iter()
                .any(|event| matches!(event, DtlsEvent::PeerClosed)),
            "the server must report the peer's close_notify, got {events:?}"
        );
        assert!(
            matches!(
                server.write_application_data(now, b"late"),
                Err(DtlsError::Closed)
            ),
            "a closed association carries nothing more"
        );
        assert!(matches!(
            server.handle_datagram(now, &[0x17, 0xfe, 0xfd]),
            Err(DtlsError::Closed)
        ));
    }

    /// Closing is idempotent and a closed session refuses to be driven (RFC 5246 §7.2.1).
    #[test]
    fn closing_twice_is_harmless_and_a_closed_session_refuses_application_data() {
        let now = Instant::now();
        let (mut client, mut server) = pair();
        complete(now, &mut client, &mut server);
        client.close(now).expect("first close");
        client.close(now).expect("second close is a no-op");
        assert!(matches!(
            client.write_application_data(now, b"after close"),
            Err(DtlsError::Closed)
        ));
    }
}
