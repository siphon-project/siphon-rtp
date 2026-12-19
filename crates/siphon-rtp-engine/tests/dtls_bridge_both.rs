//! Two DTLS-SRTP associations under one call (`PipelineKind::DtlsBoth`): a WebRTC caller and a WebRTC
//! callee, each terminated by the engine with its own handshake (RFC 5764 §4), and every datagram
//! unprotected under the sender's association and protected under the receiver's (RFC 3711 on both).
//! The payload is never decoded.
//!
//! Each peer runs a real handshake against the engine certificate, over the datapath, through the
//! redirect dispatcher, so neither shares a code path with the bridge's own crypto.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
use siphon_rtp_datapath::{Datapath, Endpoint, FlowAction, SourceFilter};
use siphon_rtp_dtls::{DtlsCertificate, DtlsRole, DtlsSession, Fingerprint};
use siphon_rtp_engine::dtls_bridge::{
    DtlsBridge, DtlsCallPlan, DtlsVideoPlan, KeyWait, PipelineTarget, SessionTlsIds,
};
use siphon_rtp_srtp::leg::SecureLeg;
use tokio::net::UdpSocket;

fn rtp(sequence: u16, ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 111];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&(u32::from(sequence) * 960).to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.resize(92, 0xAB);
    packet
}

fn receiver_report(ssrc: u32) -> Vec<u8> {
    let mut report = vec![0x80, 201, 0x00, 0x01];
    report.extend_from_slice(&ssrc.to_be_bytes());
    report
}

/// Drive one WebRTC peer's side of its handshake with the engine until it keys. A client opens with
/// its own flight; a server waits for the engine's (RFC 6347 §4.2).
async fn peer_handshake(
    socket: Arc<UdpSocket>,
    engine: SocketAddr,
    cert: &DtlsCertificate,
    fingerprint: &Fingerprint,
    role: DtlsRole,
) -> SecureLeg {
    try_peer_handshake(
        socket,
        engine,
        cert,
        fingerprint,
        role,
        Duration::from_secs(5),
    )
    .await
    .expect("keyed")
}

/// [`peer_handshake`], giving up after `bound`: `None` when the peer never keyed.
async fn try_peer_handshake(
    socket: Arc<UdpSocket>,
    engine: SocketAddr,
    cert: &DtlsCertificate,
    fingerprint: &Fingerprint,
    role: DtlsRole,
    bound: Duration,
) -> Option<SecureLeg> {
    let mut session = DtlsSession::new(cert, role, fingerprint.clone(), Duration::from_millis(200))
        .expect("session");
    session.start(Instant::now()).expect("flight");
    while let Some(record) = session.poll_transmit() {
        socket.send_to(&record, engine).await.expect("send");
    }
    let mut buffer = [0u8; 2048];
    let deadline = Instant::now() + bound;
    while Instant::now() < deadline && !session.is_keyed() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let wait = session.poll_timeout().map_or(remaining, |at| {
            at.saturating_duration_since(Instant::now()).min(remaining)
        });
        match tokio::time::timeout(wait, socket.recv_from(&mut buffer)).await {
            Ok(Ok((len, _))) => {
                // RFC 7983: only DTLS records (first byte 20..=63) belong to the handshake.
                if (20..=63).contains(&buffer[0]) {
                    session
                        .handle_datagram(Instant::now(), &buffer[..len])
                        .expect("record");
                }
            }
            _ => session.handle_timeout(Instant::now()).expect("timer"),
        }
        while let Some(record) = session.poll_transmit() {
            socket.send_to(&record, engine).await.expect("send");
        }
    }
    session.keying().map(|keying| keying.to_secure_leg())
}

/// One WebRTC party: its socket, its own certificate, and the engine endpoint facing it.
struct Party {
    socket: Arc<UdpSocket>,
    address: SocketAddr,
    cert: DtlsCertificate,
    /// The `a=tls-id` values of this party's association (RFC 8842 §4).
    tls_ids: SessionTlsIds,
    endpoint: Endpoint,
    /// The leg is signalled `symmetric` (behind a NAT, its source unknown): gated on any address and
    /// left to the symmetric latch (docs/security-and-nat.md §4 layer 3).
    symmetric: bool,
}

impl Party {
    async fn at(datapath: &UdpLoopbackDatapath, octet: u8) -> Self {
        let endpoint = datapath.alloc_endpoint().await.expect("endpoint");
        datapath
            .install_flow(endpoint.id, FlowAction::Redirect)
            .expect("redirect");
        let socket = Arc::new(
            UdpSocket::bind((Ipv4Addr::new(127, 0, 0, octet), 0))
                .await
                .expect("bind"),
        );
        Self {
            address: socket.local_addr().expect("addr"),
            socket,
            cert: DtlsCertificate::generate().expect("cert"),
            tls_ids: SessionTlsIds::default(),
            endpoint,
            symmetric: false,
        }
    }

    /// The plan of this party's association, as `offerer_dtls_call_plan` / `dtls_call_plan` build it:
    /// the secure side is this party, the other side is `other`.
    fn plan(&self, other: &Self, engine: &DtlsCertificate, role: DtlsRole) -> DtlsCallPlan {
        DtlsCallPlan {
            tls_ids: self.tls_ids.clone(),
            plain_endpoint: other.endpoint.id,
            plain_source: SourceFilter::Exact(other.address.ip()),
            plain_dst: other.address,
            secure_endpoint: self.endpoint.id,
            secure_source: if self.symmetric {
                SourceFilter::Any
            } else {
                SourceFilter::Exact(self.address.ip())
            },
            secure_dst: self.address,
            secure_local: self.endpoint.local_addr,
            certificate: engine.clone(),
            role,
            peer_fingerprint: self.cert.fingerprint(),
            gate_on_ice: false,
            latch_off: false,
            ice_validated: None,
            plain_rtcp: None,
        }
    }

    async fn handshake(&self, engine: &DtlsCertificate, role: DtlsRole) -> SecureLeg {
        peer_handshake(
            self.socket.clone(),
            self.endpoint.local_addr,
            &self.cert,
            &engine.fingerprint(),
            role,
        )
        .await
    }

    /// Seal `plaintext` under this party's own association and send it to the engine.
    async fn send(&self, leg: &mut SecureLeg, plaintext: &[u8]) {
        let mut sealed = Vec::new();
        leg.protect(plaintext, &mut sealed).expect("seal");
        assert_ne!(sealed, plaintext, "sealed on the wire");
        self.socket
            .send_to(&sealed, self.endpoint.local_addr)
            .await
            .expect("send");
    }

    /// The next datagram that is not a DTLS record, opened under this party's own association.
    async fn receive(&self, leg: &mut SecureLeg) -> Option<Vec<u8>> {
        receive_on(&self.socket, leg).await
    }
}

/// The next datagram on `socket` that is not a DTLS record, opened under `leg`.
async fn receive_on(socket: &UdpSocket, leg: &mut SecureLeg) -> Option<Vec<u8>> {
    let mut buffer = [0u8; 2048];
    loop {
        let (len, _) =
            tokio::time::timeout(Duration::from_millis(400), socket.recv_from(&mut buffer))
                .await
                .ok()?
                .expect("recv");
        if (20..=63).contains(&buffer[0]) {
            continue;
        }
        let mut opened = Vec::new();
        leg.unprotect(&buffer[..len], &mut opened)
            .expect("the party opens it under its own association");
        return Some(opened);
    }
}

/// Seal `plaintext` under `leg` and send it from `socket` to `endpoint`: a party's own keys used from
/// a transport the call may not know.
async fn send_from(socket: &UdpSocket, endpoint: &Endpoint, leg: &mut SecureLeg, plaintext: &[u8]) {
    let mut sealed = Vec::new();
    leg.protect(plaintext, &mut sealed).expect("seal");
    socket
        .send_to(&sealed, endpoint.local_addr)
        .await
        .expect("send");
}

/// Nothing at all arrives on `socket` for a while.
async fn silent(socket: &UdpSocket) -> bool {
    let mut buffer = [0u8; 2048];
    tokio::time::timeout(Duration::from_millis(300), socket.recv_from(&mut buffer))
        .await
        .is_err()
}

struct Call {
    bridge: Arc<DtlsBridge<UdpLoopbackDatapath>>,
    datapath: UdpLoopbackDatapath,
    engine: DtlsCertificate,
    alice: Party,
    bob: Party,
}

impl Call {
    /// Alice (the caller, on the near endpoint) and Bob (the callee, on the far one), each on its own
    /// association with the engine; the engine takes `near_role` toward Alice and `far_role` toward Bob.
    async fn new(near_role: DtlsRole, far_role: DtlsRole) -> Self {
        Self::build(near_role, far_role, false).await
    }

    /// Both legs signalled `symmetric`: each gated on any source, its reply left to the latch.
    async fn symmetric(near_role: DtlsRole, far_role: DtlsRole) -> Self {
        Self::build(near_role, far_role, true).await
    }

    async fn build(near_role: DtlsRole, far_role: DtlsRole, symmetric: bool) -> Self {
        let datapath = UdpLoopbackDatapath::new();
        let mut alice = Party::at(&datapath, 2).await;
        let mut bob = Party::at(&datapath, 3).await;
        alice.symmetric = symmetric;
        bob.symmetric = symmetric;
        let engine = DtlsCertificate::generate().expect("cert");
        let bridge = Arc::new(DtlsBridge::new(datapath.clone()));
        bridge.register_both(
            alice.plan(&bob, &engine, near_role),
            bob.plan(&alice, &engine, far_role),
        );
        let rx = datapath.rx();
        let dispatch = bridge.clone();
        tokio::spawn(async move {
            while let Ok(received) = rx.recv_async().await {
                dispatch.handle(received).await;
            }
        });
        Self {
            bridge,
            datapath,
            engine,
            alice,
            bob,
        }
    }

    fn dropped(&self, party: &Party) -> u64 {
        self.datapath
            .stats(party.endpoint.id)
            .expect("endpoint")
            .packets_dropped
    }

    /// Both peers handshake at once, as two browsers answering the same call do.
    async fn both_handshakes(
        &self,
        alice_role: DtlsRole,
        bob_role: DtlsRole,
    ) -> (SecureLeg, SecureLeg) {
        let legs = tokio::join!(
            self.alice.handshake(&self.engine, alice_role),
            self.bob.handshake(&self.engine, bob_role)
        );
        for party in [&self.alice, &self.bob] {
            assert_eq!(
                self.bridge
                    .wait_for_key(party.endpoint.id, Duration::from_secs(2))
                    .await,
                KeyWait::Keyed
            );
        }
        legs
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn media_crosses_two_dtls_associations_in_both_directions_with_rtcp() {
    let call = Call::new(DtlsRole::Server, DtlsRole::Server).await;
    let (mut alice_leg, mut bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;

    for sequence in 1..=3u16 {
        call.alice
            .send(&mut alice_leg, &rtp(sequence, 0x0A0A_0A0A))
            .await;
        assert_eq!(
            call.bob.receive(&mut bob_leg).await.as_deref(),
            Some(rtp(sequence, 0x0A0A_0A0A).as_slice()),
            "Bob opens what Alice sent under his own association"
        );
        call.bob
            .send(&mut bob_leg, &rtp(sequence, 0x0B0B_0B0B))
            .await;
        assert_eq!(
            call.alice.receive(&mut alice_leg).await.as_deref(),
            Some(rtp(sequence, 0x0B0B_0B0B).as_slice()),
            "and Alice what Bob sent under hers"
        );
    }
    // SRTCP on the multiplexed ports (RFC 5761, RFC 5764 §4.1), both ways.
    call.alice
        .send(&mut alice_leg, &receiver_report(0x0A0A_0A0A))
        .await;
    assert_eq!(
        call.bob.receive(&mut bob_leg).await,
        Some(receiver_report(0x0A0A_0A0A))
    );
    call.bob
        .send(&mut bob_leg, &receiver_report(0x0B0B_0B0B))
        .await;
    assert_eq!(
        call.alice.receive(&mut alice_leg).await,
        Some(receiver_report(0x0B0B_0B0B))
    );
    // The handshakes went to their sessions and every datagram crossed: nothing counted as dropped.
    assert_eq!(call.dropped(&call.alice), 0, "no drop on Alice's leg");
    assert_eq!(call.dropped(&call.bob), 0, "no drop on Bob's leg");
    assert_eq!(call.bridge.session_count(), 2, "one association per leg");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_leg_keeps_its_own_setup_role() {
    // RFC 5763 §5 / RFC 8842: the engine is passive toward the actpass caller (it answered active)
    // and active toward a callee that answered passive. Two roles, two handshakes, one call.
    let call = Call::new(DtlsRole::Server, DtlsRole::Client).await;
    let (mut alice_leg, mut bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Server)
        .await;
    call.alice.send(&mut alice_leg, &rtp(1, 0x0A0A_0A0A)).await;
    assert_eq!(
        call.bob.receive(&mut bob_leg).await,
        Some(rtp(1, 0x0A0A_0A0A))
    );
    call.bob.send(&mut bob_leg, &rtp(1, 0x0B0B_0B0B)).await;
    assert_eq!(
        call.alice.receive(&mut alice_leg).await,
        Some(rtp(1, 0x0B0B_0B0B))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_crosses_while_one_association_is_unkeyed() {
    let call = Call::new(DtlsRole::Server, DtlsRole::Server).await;
    // Only Alice handshakes. Her media has nowhere keyed to go: it must reach Bob neither in the clear,
    // nor as her own ciphertext, nor sealed under a key that does not exist.
    let mut alice_leg = call.alice.handshake(&call.engine, DtlsRole::Client).await;
    assert_eq!(
        call.bridge
            .wait_for_key(call.alice.endpoint.id, Duration::from_secs(2))
            .await,
        KeyWait::Keyed
    );
    assert!(call.bridge.has_key(call.alice.endpoint.id));
    assert!(!call.bridge.has_key(call.bob.endpoint.id));
    let mut held_back = Vec::new();
    for sequence in 1..=5u16 {
        let mut sealed = Vec::new();
        alice_leg
            .protect(&rtp(sequence, 0x0A0A_0A0A), &mut sealed)
            .expect("seal");
        call.alice
            .socket
            .send_to(&sealed, call.alice.endpoint.local_addr)
            .await
            .expect("send");
        held_back.push(sealed);
    }
    // Bob, unkeyed, sends plaintext RTP: it must not be taken for media.
    for sequence in 1..=5u16 {
        call.bob
            .socket
            .send_to(&rtp(sequence, 0x0B0B_0B0B), call.bob.endpoint.local_addr)
            .await
            .expect("send");
    }
    let mut buffer = [0u8; 2048];
    assert!(
        tokio::time::timeout(
            Duration::from_millis(300),
            call.bob.socket.recv_from(&mut buffer)
        )
        .await
        .is_err(),
        "nothing reaches the unkeyed callee"
    );
    assert!(
        tokio::time::timeout(
            Duration::from_millis(300),
            call.alice.socket.recv_from(&mut buffer)
        )
        .await
        .is_err(),
        "and nothing reaches the keyed caller"
    );
    assert_eq!(
        call.dropped(&call.alice),
        5,
        "pre-key drops on the keyed leg"
    );
    assert_eq!(call.dropped(&call.bob), 5, "and on the unkeyed one");

    // Bob keys: the same stream flows, and the packets held back never advanced Alice's replay window.
    let mut bob_leg = call.bob.handshake(&call.engine, DtlsRole::Client).await;
    assert_eq!(
        call.bridge
            .wait_for_key(call.bob.endpoint.id, Duration::from_secs(2))
            .await,
        KeyWait::Keyed
    );
    // Alice's network repeats the datagrams that were held back: they were dropped before her own
    // association opened them, so they are not replays to it (RFC 3711 §3.3.2) and now cross.
    for (sealed, sequence) in held_back.iter().zip(1u16..) {
        call.alice
            .socket
            .send_to(sealed, call.alice.endpoint.local_addr)
            .await
            .expect("send");
        assert_eq!(
            call.bob.receive(&mut bob_leg).await,
            Some(rtp(sequence, 0x0A0A_0A0A))
        );
    }
    call.alice.send(&mut alice_leg, &rtp(6, 0x0A0A_0A0A)).await;
    assert_eq!(
        call.bob.receive(&mut bob_leg).await,
        Some(rtp(6, 0x0A0A_0A0A))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stranger_is_dropped_on_either_leg() {
    let call = Call::new(DtlsRole::Server, DtlsRole::Server).await;
    let (mut alice_leg, mut bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    // Valid SRTP under Alice's association, from an address nobody signalled (RTPBleed): dropped.
    let stranger = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 9), 0))
        .await
        .expect("bind");
    let mut sealed = Vec::new();
    alice_leg
        .protect(&rtp(1, 0x0A0A_0A0A), &mut sealed)
        .expect("seal");
    stranger
        .send_to(&sealed, call.alice.endpoint.local_addr)
        .await
        .expect("send");
    let mut sealed = Vec::new();
    bob_leg
        .protect(&rtp(1, 0x0B0B_0B0B), &mut sealed)
        .expect("seal");
    stranger
        .send_to(&sealed, call.bob.endpoint.local_addr)
        .await
        .expect("send");
    assert_eq!(call.bob.receive(&mut bob_leg).await, None);
    assert_eq!(call.alice.receive(&mut alice_leg).await, None);
    assert_eq!(call.dropped(&call.alice), 1);
    assert_eq!(call.dropped(&call.bob), 1);
    // Genuine media still flows: the stranger advanced nobody's replay window.
    call.alice.send(&mut alice_leg, &rtp(2, 0x0A0A_0A0A)).await;
    assert_eq!(
        call.bob.receive(&mut bob_leg).await,
        Some(rtp(2, 0x0A0A_0A0A))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn re_registration_keeps_both_associations() {
    let call = Call::new(DtlsRole::Server, DtlsRole::Server).await;
    let (mut alice_leg, mut bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    call.alice.send(&mut alice_leg, &rtp(1, 0x0A0A_0A0A)).await;
    assert!(call.bob.receive(&mut bob_leg).await.is_some());

    // A re-offer with both fingerprints and roles unchanged is the same two associations (RFC 8842
    // §3.1, §5.5): no peer starts a new handshake, so the kept keys must carry on.
    let (tap, taken) = flume::bounded(8);
    assert!(call
        .bridge
        .add_plain_tap(call.alice.endpoint.id, "rec", tap));
    call.bridge.register_both(
        call.alice.plan(&call.bob, &call.engine, DtlsRole::Server),
        call.bob.plan(&call.alice, &call.engine, DtlsRole::Server),
    );
    assert_eq!(call.bridge.session_count(), 2);
    assert!(call.bridge.has_key(call.alice.endpoint.id));
    assert!(call.bridge.has_key(call.bob.endpoint.id));
    call.alice.send(&mut alice_leg, &rtp(2, 0x0A0A_0A0A)).await;
    assert_eq!(
        call.bob.receive(&mut bob_leg).await,
        Some(rtp(2, 0x0A0A_0A0A))
    );
    call.bob.send(&mut bob_leg, &rtp(2, 0x0B0B_0B0B)).await;
    assert_eq!(
        call.alice.receive(&mut alice_leg).await,
        Some(rtp(2, 0x0B0B_0B0B))
    );
    assert_eq!(
        taken
            .try_recv()
            .expect("the tap outlives the re-registration")
            .as_ref(),
        rtp(2, 0x0A0A_0A0A).as_slice()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_association_on_one_leg_keeps_the_other() {
    let mut call = Call::new(DtlsRole::Server, DtlsRole::Server).await;
    let (mut alice_leg, mut bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    call.alice.send(&mut alice_leg, &rtp(1, 0x0A0A_0A0A)).await;
    assert!(call.bob.receive(&mut bob_leg).await.is_some());

    // Bob re-offers with a new certificate: a new association on his leg only (RFC 8842 §3.1).
    call.bob.cert = DtlsCertificate::generate().expect("cert");
    let kept = call.bridge.register_both(
        call.alice.plan(&call.bob, &call.engine, DtlsRole::Server),
        call.bob.plan(&call.alice, &call.engine, DtlsRole::Server),
    );
    assert_eq!(
        kept,
        vec![call.alice.endpoint.id],
        "only Alice's is reported kept"
    );
    assert!(
        call.bridge.has_key(call.alice.endpoint.id),
        "Alice's is kept"
    );
    assert!(!call.bridge.has_key(call.bob.endpoint.id), "Bob's is new");
    // Until Bob keys again, Alice's media goes nowhere.
    call.alice.send(&mut alice_leg, &rtp(2, 0x0A0A_0A0A)).await;
    let mut buffer = [0u8; 2048];
    assert!(tokio::time::timeout(
        Duration::from_millis(300),
        call.bob.socket.recv_from(&mut buffer)
    )
    .await
    .is_err());
    let mut bob_leg = call.bob.handshake(&call.engine, DtlsRole::Client).await;
    assert_eq!(
        call.bridge
            .wait_for_key(call.bob.endpoint.id, Duration::from_secs(2))
            .await,
        KeyWait::Keyed
    );
    // Alice never handshook again: her association carries on, toward Bob's new one.
    call.alice.send(&mut alice_leg, &rtp(3, 0x0A0A_0A0A)).await;
    assert_eq!(
        call.bob.receive(&mut bob_leg).await,
        Some(rtp(3, 0x0A0A_0A0A))
    );
    call.bob.send(&mut bob_leg, &rtp(1, 0x0B0B_0B0B)).await;
    assert_eq!(
        call.alice.receive(&mut alice_leg).await,
        Some(rtp(1, 0x0B0B_0B0B))
    );
    assert_eq!(call.bridge.session_count(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_tls_id_on_one_leg_restarts_that_leg_only() {
    // RFC 8842 §3.1 / §5.5: a changed `a=tls-id` is a new association even under the same
    // certificate and roles, so Bob's leg handshakes again while Alice's keys carry on.
    let mut call = Call::new(DtlsRole::Server, DtlsRole::Server).await;
    let (mut alice_leg, _) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    call.bob.tls_ids = SessionTlsIds {
        peer: Some("0123456789abcdefghij".into()),
        local: Some("klmnopqrstuvwxyz0123".into()),
    };
    call.bridge.register_both(
        call.alice.plan(&call.bob, &call.engine, DtlsRole::Server),
        call.bob.plan(&call.alice, &call.engine, DtlsRole::Server),
    );
    assert!(
        call.bridge.has_key(call.alice.endpoint.id),
        "Alice's is kept"
    );
    assert!(
        !call.bridge.has_key(call.bob.endpoint.id),
        "Bob's tls-id changed: a new association"
    );
    let mut bob_leg = call.bob.handshake(&call.engine, DtlsRole::Client).await;
    assert_eq!(
        call.bridge
            .wait_for_key(call.bob.endpoint.id, Duration::from_secs(2))
            .await,
        KeyWait::Keyed
    );
    call.alice.send(&mut alice_leg, &rtp(2, 0x0A0A_0A0A)).await;
    assert_eq!(
        call.bob.receive(&mut bob_leg).await,
        Some(rtp(2, 0x0A0A_0A0A))
    );
    call.bob.send(&mut bob_leg, &rtp(1, 0x0B0B_0B0B)).await;
    assert_eq!(
        call.alice.receive(&mut alice_leg).await,
        Some(rtp(1, 0x0B0B_0B0B))
    );
    // The same tls-ids again keep both.
    let kept = call.bridge.register_both(
        call.alice.plan(&call.bob, &call.engine, DtlsRole::Server),
        call.bob.plan(&call.alice, &call.engine, DtlsRole::Server),
    );
    assert_eq!(kept, vec![call.alice.endpoint.id, call.bob.endpoint.id]);
    assert!(call.bridge.has_key(call.alice.endpoint.id));
    assert!(call.bridge.has_key(call.bob.endpoint.id));
    assert_eq!(call.bridge.session_count(), 2);
}

/// One party re-keys (a new tls-id: a new association on its leg only) and restarts its stream at
/// sequence 1 under the same SSRC, as a browser that rebuilt its transport does. The other party's
/// association is kept, and its context already sent those indices: the restarted stream must be
/// renumbered past them (RFC 3550 §7.1), or the kept context refuses every packet as a reused index
/// (RFC 3711 §3.3.1) and the re-keyed party is mute until its numbering catches up.
///
/// `sent_before` packets go out before the re-key: 64 puts the restart inside the reorder tolerance
/// of the old numbering, where only knowing the association changed tells a restart from a late
/// packet; 100 puts it beyond.
async fn a_rekeyed_party_restarting_its_stream_is_still_heard(
    rekeyed_is_alice: bool,
    sent_before: u16,
) {
    const SSRC: u32 = 0x0C0C_0C0C;
    let mut call = Call::new(DtlsRole::Server, DtlsRole::Server).await;
    let (alice_leg, bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    let (mut rekeyed_leg, mut kept_leg) = if rekeyed_is_alice {
        (alice_leg, bob_leg)
    } else {
        (bob_leg, alice_leg)
    };
    for sequence in 1..=sent_before {
        let (sender, receiver) = if rekeyed_is_alice {
            (&call.alice, &call.bob)
        } else {
            (&call.bob, &call.alice)
        };
        sender.send(&mut rekeyed_leg, &rtp(sequence, SSRC)).await;
        assert_eq!(
            receiver.receive(&mut kept_leg).await,
            Some(rtp(sequence, SSRC))
        );
    }
    let tls_ids = SessionTlsIds {
        peer: Some("0123456789abcdefghij".into()),
        local: None,
    };
    if rekeyed_is_alice {
        call.alice.tls_ids = tls_ids;
    } else {
        call.bob.tls_ids = tls_ids;
    }
    call.bridge.register_both(
        call.alice.plan(&call.bob, &call.engine, DtlsRole::Server),
        call.bob.plan(&call.alice, &call.engine, DtlsRole::Server),
    );
    let (sender, receiver) = if rekeyed_is_alice {
        (&call.alice, &call.bob)
    } else {
        (&call.bob, &call.alice)
    };
    assert!(
        !call.bridge.has_key(sender.endpoint.id),
        "a new association"
    );
    assert!(
        call.bridge.has_key(receiver.endpoint.id),
        "the other is kept"
    );
    let mut rekeyed_leg = sender.handshake(&call.engine, DtlsRole::Client).await;
    assert_eq!(
        call.bridge
            .wait_for_key(sender.endpoint.id, Duration::from_secs(2))
            .await,
        KeyWait::Keyed
    );
    let dropped = call.dropped(sender);
    for sequence in 1..=20u16 {
        sender.send(&mut rekeyed_leg, &rtp(sequence, SSRC)).await;
        let heard = receiver
            .receive(&mut kept_leg)
            .await
            .expect("the restarted stream reaches the kept association");
        assert_eq!(
            u16::from_be_bytes([heard[2], heard[3]]),
            sent_before + sequence,
            "carried on past what the kept context sent"
        );
        assert_eq!(&heard[8..12], &SSRC.to_be_bytes(), "the same source");
        assert_eq!(&heard[12..], &rtp(sequence, SSRC)[12..], "the same payload");
    }
    assert_eq!(call.dropped(sender), dropped, "nothing was refused");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rekeyed_caller_restarting_its_stream_is_still_heard_by_the_kept_callee() {
    a_rekeyed_party_restarting_its_stream_is_still_heard(true, 100).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rekeyed_caller_restarting_within_the_reorder_window_is_still_heard() {
    a_rekeyed_party_restarting_its_stream_is_still_heard(true, 64).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rekeyed_callee_restarting_within_the_reorder_window_is_still_heard() {
    a_rekeyed_party_restarting_its_stream_is_still_heard(false, 64).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rekeyed_callee_restarting_its_stream_is_still_heard_by_the_kept_caller() {
    a_rekeyed_party_restarting_its_stream_is_still_heard(false, 100).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn taps_and_interception_read_the_plaintext_between_the_two_transforms() {
    let call = Call::new(DtlsRole::Server, DtlsRole::Server).await;
    let (mut alice_leg, mut bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    let (factory, delivery) = siphon_rtp_engine::x3::x3_channel(32);
    assert!(call.bridge.set_x3_tap(
        call.alice.endpoint.id,
        factory.tap(
            call.alice.endpoint.local_addr,
            siphon_rtp_li::PayloadDirection::FromTarget
        ),
    ));
    assert!(call.bridge.set_x3_tap(
        call.bob.endpoint.id,
        factory.tap(
            call.bob.endpoint.local_addr,
            siphon_rtp_li::PayloadDirection::ToTarget
        ),
    ));
    let (bob_tap, bob_taken) = flume::bounded(8);
    assert!(call
        .bridge
        .add_plain_tap(call.bob.endpoint.id, "rec", bob_tap));

    call.alice.send(&mut alice_leg, &rtp(1, 0x0A0A_0A0A)).await;
    assert!(call.bob.receive(&mut bob_leg).await.is_some());
    call.bob.send(&mut bob_leg, &rtp(1, 0x0B0B_0B0B)).await;
    assert!(call.alice.receive(&mut alice_leg).await.is_some());

    let first = delivery.packets.recv_async().await.expect("delivered");
    let second = delivery.packets.recv_async().await.expect("delivered");
    assert_eq!(first.payload.as_slice(), rtp(1, 0x0A0A_0A0A).as_slice());
    assert_eq!(second.payload.as_slice(), rtp(1, 0x0B0B_0B0B).as_slice());
    assert_eq!(
        bob_taken.try_recv().expect("a copy").as_ref(),
        rtp(1, 0x0B0B_0B0B).as_slice(),
        "a tap reads RTP in the clear, not SRTP of either association"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_closed_direction_drops_its_rtp_and_keeps_its_rtcp() {
    let call = Call::new(DtlsRole::Server, DtlsRole::Server).await;
    let (mut alice_leg, mut bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    // Alice holds (sendonly, RFC 3264 §6.1): her media still goes to Bob, Bob's RTP no longer comes back.
    call.bridge
        .set_rtp_directions(call.alice.endpoint.id, call.bob.endpoint.id, (false, true));
    call.alice.send(&mut alice_leg, &rtp(1, 0x0A0A_0A0A)).await;
    assert_eq!(
        call.bob.receive(&mut bob_leg).await,
        Some(rtp(1, 0x0A0A_0A0A))
    );
    call.bob.send(&mut bob_leg, &rtp(1, 0x0B0B_0B0B)).await;
    assert_eq!(call.alice.receive(&mut alice_leg).await, None);
    call.bob
        .send(&mut bob_leg, &receiver_report(0x0B0B_0B0B))
        .await;
    assert_eq!(
        call.alice.receive(&mut alice_leg).await,
        Some(receiver_report(0x0B0B_0B0B)),
        "receiver feedback still flows against the media"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bridged_dtls_leg_refuses_what_only_a_plain_peer_can_take_and_deregisters_whole() {
    let call = Call::new(DtlsRole::Server, DtlsRole::Server).await;
    let _legs = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    let sdes = Arc::new(std::sync::Mutex::new(SecureLeg::new(
        &siphon_rtp_srtp::sdes::SrtpKeyMaterial::generate().expect("key"),
        &siphon_rtp_srtp::sdes::SrtpKeyMaterial::generate().expect("key"),
    )));
    assert!(
        !call.bridge.set_plain_leg(call.alice.endpoint.id, sdes),
        "the other side is a DTLS association, not an SDES peer"
    );
    assert!(call.bridge.plain_leg(call.alice.endpoint.id).is_none());
    assert!(!call.bridge.attach_video(&DtlsVideoPlan {
        secure_endpoint: call.alice.endpoint.id,
        plain_endpoint: call.bob.endpoint.id,
        plain_source: SourceFilter::Any,
        plain_dst: call.bob.address,
        payload_types: vec![96],
        to_secure: true,
        to_plain: true,
    }));
    assert!(call
        .bridge
        .hand_to_conference(call.alice.endpoint.id, PipelineTarget::DataOnly)
        .is_err());
    assert!(call.bridge.has_key(call.alice.endpoint.id));

    call.bridge
        .deregister([call.alice.endpoint.id, call.bob.endpoint.id]);
    assert_eq!(call.bridge.session_count(), 0);
    assert!(!call.bridge.owns(call.alice.endpoint.id));
    assert!(!call.bridge.owns(call.bob.endpoint.id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_leg_keys_while_the_other_waits_for_its_ice_pair() {
    // Bob's leg is ICE-gated and no pair has been selected (RFC 8445 §12): there is nowhere to send
    // toward him yet. Alice's handshake records must still reach her own session (RFC 7983), so her
    // leg keys now rather than after Bob's ICE completes; only media toward Bob waits.
    let datapath = UdpLoopbackDatapath::new();
    let alice = Party::at(&datapath, 2).await;
    let bob = Party::at(&datapath, 3).await;
    let engine = DtlsCertificate::generate().expect("cert");
    let bridge = Arc::new(DtlsBridge::new(datapath.clone()));
    let mut bob_plan = bob.plan(&alice, &engine, DtlsRole::Server);
    bob_plan.gate_on_ice = true;
    bridge.register_both(alice.plan(&bob, &engine, DtlsRole::Server), bob_plan);
    let rx = datapath.rx();
    let dispatch = bridge.clone();
    tokio::spawn(async move {
        while let Ok(received) = rx.recv_async().await {
            dispatch.handle(received).await;
        }
    });
    let mut alice_leg = alice.handshake(&engine, DtlsRole::Client).await;
    assert_eq!(
        bridge
            .wait_for_key(alice.endpoint.id, Duration::from_secs(2))
            .await,
        KeyWait::Keyed
    );
    let dropped_before = datapath
        .stats(alice.endpoint.id)
        .expect("endpoint")
        .packets_dropped;
    assert_eq!(dropped_before, 0, "handshake records are not drops");
    alice.send(&mut alice_leg, &rtp(1, 0x0A0A_0A0A)).await;
    let mut buffer = [0u8; 2048];
    assert!(
        tokio::time::timeout(
            Duration::from_millis(300),
            bob.socket.recv_from(&mut buffer)
        )
        .await
        .is_err(),
        "nothing goes to a leg ICE has not approved"
    );
    assert_eq!(
        datapath
            .stats(alice.endpoint.id)
            .expect("endpoint")
            .packets_dropped,
        1
    );
}

const ALICE_SSRC: u32 = 0x0A0A_0A0A;
const BOB_SSRC: u32 = 0x0B0B_0B0B;

/// Latch both legs of a symmetric call on their parties' first RTP, each way.
async fn latch_both(
    call: &Call,
    alice_leg: &mut SecureLeg,
    bob_leg: &mut SecureLeg,
    sequence: u16,
) {
    call.alice.send(alice_leg, &rtp(sequence, ALICE_SSRC)).await;
    assert_eq!(
        call.bob.receive(bob_leg).await,
        Some(rtp(sequence, ALICE_SSRC))
    );
    call.bob.send(bob_leg, &rtp(sequence, BOB_SSRC)).await;
    assert_eq!(
        call.alice.receive(alice_leg).await,
        Some(rtp(sequence, BOB_SSRC))
    );
}

/// From a second transport, a stream under a new SSRC that authenticates under each party's own
/// association is dropped on both endpoints, and neither reply moves to it (RFC 3550 §8, RFC 4961;
/// docs/security-and-nat.md §4 layer 3). Returns once both parties were heard again at their own
/// transports.
async fn a_second_source_is_dropped_on_both_legs(
    call: &Call,
    alice_leg: &mut SecureLeg,
    bob_leg: &mut SecureLeg,
    sequence: u16,
) {
    let intruder = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 4), 0))
        .await
        .expect("bind");
    let (alice_dropped, bob_dropped) = (call.dropped(&call.alice), call.dropped(&call.bob));
    send_from(
        &intruder,
        &call.alice.endpoint,
        alice_leg,
        &rtp(1, 0x0D0D_0001),
    )
    .await;
    send_from(&intruder, &call.bob.endpoint, bob_leg, &rtp(1, 0x0D0D_0002)).await;
    assert_eq!(call.bob.receive(bob_leg).await, None, "nothing reaches Bob");
    assert_eq!(call.alice.receive(alice_leg).await, None, "nor Alice");
    assert_eq!(call.dropped(&call.alice), alice_dropped + 1);
    assert_eq!(call.dropped(&call.bob), bob_dropped + 1);
    // Both replies stay with the latched parties.
    call.bob.send(bob_leg, &rtp(sequence, BOB_SSRC)).await;
    assert_eq!(
        call.alice.receive(alice_leg).await,
        Some(rtp(sequence, BOB_SSRC))
    );
    call.alice.send(alice_leg, &rtp(sequence, ALICE_SSRC)).await;
    assert_eq!(
        call.bob.receive(bob_leg).await,
        Some(rtp(sequence, ALICE_SSRC))
    );
    assert!(silent(&intruder).await, "the intruder is never replied to");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_symmetric_leg_drops_a_second_authenticated_source_and_keeps_its_reply() {
    let call = Call::symmetric(DtlsRole::Server, DtlsRole::Server).await;
    let (mut alice_leg, mut bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    latch_both(&call, &mut alice_leg, &mut bob_leg, 1).await;
    assert_eq!(
        call.bridge.latched_source(call.alice.endpoint.id),
        Some(call.alice.address)
    );
    assert_eq!(
        call.bridge.latched_source(call.bob.endpoint.id),
        Some(call.bob.address)
    );
    a_second_source_is_dropped_on_both_legs(&call, &mut alice_leg, &mut bob_leg, 2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_symmetric_leg_follows_its_own_stream_across_a_nat_rebind() {
    let call = Call::symmetric(DtlsRole::Server, DtlsRole::Server).await;
    let (mut alice_leg, mut bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    latch_both(&call, &mut alice_leg, &mut bob_leg, 1).await;
    // Alice's NAT rebinds: her stream, under its own SSRC and keys, from a new transport.
    let rebound = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 5), 0))
        .await
        .expect("bind");
    send_from(
        &rebound,
        &call.alice.endpoint,
        &mut alice_leg,
        &rtp(2, ALICE_SSRC),
    )
    .await;
    assert_eq!(
        call.bob.receive(&mut bob_leg).await,
        Some(rtp(2, ALICE_SSRC))
    );
    assert_eq!(
        call.bridge.latched_source(call.alice.endpoint.id),
        Some(rebound.local_addr().expect("addr"))
    );
    // Bob's reply follows her there.
    call.bob.send(&mut bob_leg, &rtp(2, BOB_SSRC)).await;
    assert_eq!(
        receive_on(&rebound, &mut alice_leg).await,
        Some(rtp(2, BOB_SSRC))
    );
    assert!(silent(&call.alice.socket).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_symmetric_leg_drops_a_second_source_after_the_other_leg_re_keys() {
    let mut call = Call::symmetric(DtlsRole::Server, DtlsRole::Server).await;
    let (mut alice_leg, mut bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    latch_both(&call, &mut alice_leg, &mut bob_leg, 1).await;
    // Bob re-offers with a new certificate: a new association on his leg (RFC 8842 §3.1).
    call.bob.cert = DtlsCertificate::generate().expect("cert");
    call.bridge.register_both(
        call.alice.plan(&call.bob, &call.engine, DtlsRole::Server),
        call.bob.plan(&call.alice, &call.engine, DtlsRole::Server),
    );
    let mut bob_leg = call.bob.handshake(&call.engine, DtlsRole::Client).await;
    assert_eq!(
        call.bridge
            .wait_for_key(call.bob.endpoint.id, Duration::from_secs(2))
            .await,
        KeyWait::Keyed
    );
    latch_both(&call, &mut alice_leg, &mut bob_leg, 2).await;
    a_second_source_is_dropped_on_both_legs(&call, &mut alice_leg, &mut bob_leg, 3).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moved_party_s_old_transport_cannot_take_the_fresh_latch() {
    let mut call = Call::symmetric(DtlsRole::Server, DtlsRole::Server).await;
    let (mut alice_leg, mut bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    latch_both(&call, &mut alice_leg, &mut bob_leg, 1).await;
    // A re-answer moves Alice to a new transport; her association is kept (same fingerprint and
    // roles, RFC 8842 §5.5). Her old socket can keep sending her old stream after the move.
    let old = call.alice.socket.clone();
    call.alice.socket = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 6), 0))
            .await
            .expect("bind"),
    );
    call.alice.address = call.alice.socket.local_addr().expect("addr");
    let kept = call.bridge.register_both(
        call.alice.plan(&call.bob, &call.engine, DtlsRole::Server),
        call.bob.plan(&call.alice, &call.engine, DtlsRole::Server),
    );
    assert_eq!(kept.len(), 2, "both associations are kept");
    send_from(
        &old,
        &call.alice.endpoint,
        &mut alice_leg,
        &rtp(2, ALICE_SSRC),
    )
    .await;
    assert_eq!(
        call.bob.receive(&mut bob_leg).await,
        None,
        "the superseded transport does not re-latch"
    );
    assert_eq!(call.bridge.latched_source(call.alice.endpoint.id), None);
    // The new transport latches, and the reply goes there.
    call.alice.send(&mut alice_leg, &rtp(3, ALICE_SSRC)).await;
    assert_eq!(
        call.bob.receive(&mut bob_leg).await,
        Some(rtp(3, ALICE_SSRC))
    );
    call.bob.send(&mut bob_leg, &rtp(2, BOB_SSRC)).await;
    assert_eq!(
        call.alice.receive(&mut alice_leg).await,
        Some(rtp(2, BOB_SSRC))
    );
    assert!(silent(&old).await, "nothing goes back to the old transport");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exactly_gated_leg_latches_the_port_as_well() {
    // An exact gate checks the address, not the port (docs/security-and-nat.md §4 layer 2).
    let call = Call::new(DtlsRole::Server, DtlsRole::Server).await;
    let (mut alice_leg, mut bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    latch_both(&call, &mut alice_leg, &mut bob_leg, 1).await;
    // A second stream from another port of each party's own address authenticates and is dropped.
    let beside_alice = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
        .await
        .expect("bind");
    let beside_bob = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
        .await
        .expect("bind");
    send_from(
        &beside_alice,
        &call.alice.endpoint,
        &mut alice_leg,
        &rtp(1, 0x0D0D_0001),
    )
    .await;
    send_from(
        &beside_bob,
        &call.bob.endpoint,
        &mut bob_leg,
        &rtp(1, 0x0D0D_0002),
    )
    .await;
    assert_eq!(call.bob.receive(&mut bob_leg).await, None);
    assert_eq!(call.alice.receive(&mut alice_leg).await, None);
    assert_eq!(call.dropped(&call.alice), 1);
    assert_eq!(call.dropped(&call.bob), 1);
    // Alice's NAT rebinds to that port, her own stream under its own SSRC: the reply follows.
    send_from(
        &beside_alice,
        &call.alice.endpoint,
        &mut alice_leg,
        &rtp(2, ALICE_SSRC),
    )
    .await;
    assert_eq!(
        call.bob.receive(&mut bob_leg).await,
        Some(rtp(2, ALICE_SSRC))
    );
    call.bob.send(&mut bob_leg, &rtp(2, BOB_SSRC)).await;
    assert_eq!(
        receive_on(&beside_alice, &mut alice_leg).await,
        Some(rtp(2, BOB_SSRC))
    );
    assert!(
        silent(&beside_bob).await,
        "nothing goes to the second stream"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_answer_before_the_moved_party_sends_keeps_its_old_transport_out() {
    let mut call = Call::symmetric(DtlsRole::Server, DtlsRole::Server).await;
    let (mut alice_leg, mut bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    latch_both(&call, &mut alice_leg, &mut bob_leg, 1).await;
    let old = call.alice.socket.clone();
    call.alice.socket = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 6), 0))
            .await
            .expect("bind"),
    );
    call.alice.address = call.alice.socket.local_addr().expect("addr");
    // The re-answer that moves Alice, then the same answer again before she sends from the new one.
    for _ in 0..2 {
        call.bridge.register_both(
            call.alice.plan(&call.bob, &call.engine, DtlsRole::Server),
            call.bob.plan(&call.alice, &call.engine, DtlsRole::Server),
        );
    }
    send_from(
        &old,
        &call.alice.endpoint,
        &mut alice_leg,
        &rtp(2, ALICE_SSRC),
    )
    .await;
    assert_eq!(
        call.bob.receive(&mut bob_leg).await,
        None,
        "the superseded transport still cannot latch"
    );
    call.alice.send(&mut alice_leg, &rtp(3, ALICE_SSRC)).await;
    assert_eq!(
        call.bob.receive(&mut bob_leg).await,
        Some(rtp(3, ALICE_SSRC))
    );
    call.bob.send(&mut bob_leg, &rtp(2, BOB_SSRC)).await;
    assert_eq!(
        call.alice.receive(&mut alice_leg).await,
        Some(rtp(2, BOB_SSRC))
    );
    assert!(silent(&old).await);
}

/// Move Alice's advertised transport to a new socket at `octet`, returning her old one.
async fn move_alice(call: &mut Call, octet: u8) -> Arc<UdpSocket> {
    let old = call.alice.socket.clone();
    call.alice.socket = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, octet), 0))
            .await
            .expect("bind"),
    );
    call.alice.address = call.alice.socket.local_addr().expect("addr");
    old
}

/// Register the call again as both parties now stand.
fn re_register(call: &Call) {
    call.bridge.register_both(
        call.alice.plan(&call.bob, &call.engine, DtlsRole::Server),
        call.bob.plan(&call.alice, &call.engine, DtlsRole::Server),
    );
}

/// Alice handshakes a new association on her advertised socket and the engine keys it.
async fn re_key_alice(call: &Call) -> SecureLeg {
    let leg = call.alice.handshake(&call.engine, DtlsRole::Client).await;
    assert_eq!(
        call.bridge
            .wait_for_key(call.alice.endpoint.id, Duration::from_secs(2))
            .await,
        KeyWait::Keyed
    );
    leg
}

/// Media Alice sends from `from` under `alice_leg` reaches Bob, and Bob's reply comes back there.
async fn alice_is_heard_from(
    call: &Call,
    from: &UdpSocket,
    alice_leg: &mut SecureLeg,
    bob_leg: &mut SecureLeg,
    sequence: u16,
) {
    send_from(
        from,
        &call.alice.endpoint,
        alice_leg,
        &rtp(sequence, ALICE_SSRC),
    )
    .await;
    assert_eq!(
        call.bob.receive(bob_leg).await,
        Some(rtp(sequence, ALICE_SSRC)),
        "Alice's new association is heard from the transport she sends on"
    );
    assert_eq!(
        call.bridge.latched_source(call.alice.endpoint.id),
        Some(from.local_addr().expect("addr"))
    );
    call.bob.send(bob_leg, &rtp(sequence, BOB_SSRC)).await;
    assert_eq!(
        receive_on(from, alice_leg).await,
        Some(rtp(sequence, BOB_SSRC)),
        "and the reply is latched there"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_re_keyed_party_that_moved_its_advertised_address_is_heard_from_its_old_port() {
    let mut call = Call::symmetric(DtlsRole::Server, DtlsRole::Server).await;
    let (mut alice_leg, mut bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    latch_both(&call, &mut alice_leg, &mut bob_leg, 1).await;
    // A re-answer with a new certificate and a new advertised address: a new association
    // (RFC 8842 §3.1). Alice keeps sending her media from the old port.
    let old = move_alice(&mut call, 6).await;
    call.alice.cert = DtlsCertificate::generate().expect("cert");
    re_register(&call);
    let mut alice_leg = re_key_alice(&call).await;
    alice_is_heard_from(&call, &old, &mut alice_leg, &mut bob_leg, 2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_re_key_after_a_move_lifts_the_bar_on_the_old_transport() {
    let mut call = Call::symmetric(DtlsRole::Server, DtlsRole::Server).await;
    let (mut alice_leg, mut bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    latch_both(&call, &mut alice_leg, &mut bob_leg, 1).await;
    // A kept-association move bars the old transport...
    let old = move_alice(&mut call, 6).await;
    re_register(&call);
    send_from(
        &old,
        &call.alice.endpoint,
        &mut alice_leg,
        &rtp(2, ALICE_SSRC),
    )
    .await;
    assert_eq!(
        call.bob.receive(&mut bob_leg).await,
        None,
        "barred while kept"
    );
    // ...until Alice re-keys at the same advertised address, then her NAT rebinds back to the old
    // transport before anything latched: only she holds the new keys.
    call.alice.cert = DtlsCertificate::generate().expect("cert");
    re_register(&call);
    let mut alice_leg = re_key_alice(&call).await;
    alice_is_heard_from(&call, &old, &mut alice_leg, &mut bob_leg, 3).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_answer_keeps_the_latched_stream_against_a_second_source_that_sends_first() {
    let call = Call::symmetric(DtlsRole::Server, DtlsRole::Server).await;
    let (mut alice_leg, mut bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    latch_both(&call, &mut alice_leg, &mut bob_leg, 1).await;
    // The same answer again: both associations and both addresses are kept (RFC 8842 §5.5).
    re_register(&call);
    // A second stream under a new SSRC sends before either party does: still the latched streams'.
    a_second_source_is_dropped_on_both_legs(&call, &mut alice_leg, &mut bob_leg, 2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_party_re_keying_at_its_advertised_transport_after_a_media_rebind_completes_its_handshake(
) {
    let call = Call::symmetric(DtlsRole::Server, DtlsRole::Server).await;
    let (mut alice_leg, mut bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    latch_both(&call, &mut alice_leg, &mut bob_leg, 1).await;
    // Alice's media rebinds to another port, and the reply follows it there.
    let rebound = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 5), 0))
        .await
        .expect("bind");
    alice_is_heard_from(&call, &rebound, &mut alice_leg, &mut bob_leg, 2).await;
    // Alice re-keys (a new certificate, RFC 8842 §3.1) at her unchanged advertised transport. The
    // new association's handshake goes to the signalled address, not to where the replaced
    // association's media was latched.
    let mut call = call;
    call.alice.cert = DtlsCertificate::generate().expect("cert");
    re_register(&call);
    assert_eq!(call.bridge.latched_source(call.alice.endpoint.id), None);
    let mut alice_leg = re_key_alice(&call).await;
    let advertised = call.alice.socket.clone();
    alice_is_heard_from(&call, &advertised, &mut alice_leg, &mut bob_leg, 3).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_party_re_keying_from_an_unsignalled_port_is_not_answered() {
    // Known gap, documented (docs/security-and-nat.md, layer 5): without ICE the bridge answers a
    // DTLS handshake only at the signalled address. It does not follow the source of an
    // unauthenticated DTLS record; a NATed WebRTC party is carried by ICE.
    let mut call = Call::symmetric(DtlsRole::Server, DtlsRole::Server).await;
    let (mut alice_leg, mut bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    latch_both(&call, &mut alice_leg, &mut bob_leg, 1).await;
    let rebound = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 5), 0))
            .await
            .expect("bind"),
    );
    alice_is_heard_from(&call, &rebound, &mut alice_leg, &mut bob_leg, 2).await;
    call.alice.cert = DtlsCertificate::generate().expect("cert");
    re_register(&call);
    let keyed = try_peer_handshake(
        rebound.clone(),
        call.alice.endpoint.local_addr,
        &call.alice.cert,
        &call.engine.fingerprint(),
        DtlsRole::Client,
        Duration::from_millis(800),
    )
    .await;
    assert!(
        keyed.is_none(),
        "the handshake is answered at the signalled address only"
    );
    assert_eq!(
        call.bridge
            .wait_for_key(call.alice.endpoint.id, Duration::from_millis(100))
            .await,
        KeyWait::TimedOut
    );
}

/// RTCP across two associations follows the RTP renumbering the re-key of one of them caused
/// (RFC 3550 §7.1): the kept party gets sender reports on the clock of the RTP it receives, and the
/// re-keyed party gets report blocks and feedback in the numbering it sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtcp_follows_the_renumbering_a_rekey_of_one_association_caused() {
    use siphon_rtp_media::rtcp::{
        parse_compound, write_nack, write_receiver_report, write_sender_report, ReceptionReport,
        RtcpPacket,
    };
    const SSRC: u32 = 0x0C0C_0C0C;
    const BOB_SSRC: u32 = 0x0B0B_0B0B;
    let mut call = Call::new(DtlsRole::Server, DtlsRole::Server).await;
    let (mut alice_leg, mut bob_leg) = call
        .both_handshakes(DtlsRole::Client, DtlsRole::Client)
        .await;
    for sequence in 1..=100u16 {
        call.alice.send(&mut alice_leg, &rtp(sequence, SSRC)).await;
        assert!(call.bob.receive(&mut bob_leg).await.is_some());
    }
    call.alice.tls_ids = SessionTlsIds {
        peer: Some("0123456789abcdefghij".into()),
        local: None,
    };
    call.bridge.register_both(
        call.alice.plan(&call.bob, &call.engine, DtlsRole::Server),
        call.bob.plan(&call.alice, &call.engine, DtlsRole::Server),
    );
    let mut alice_leg = call.alice.handshake(&call.engine, DtlsRole::Client).await;
    assert_eq!(
        call.bridge
            .wait_for_key(call.alice.endpoint.id, Duration::from_secs(2))
            .await,
        KeyWait::Keyed
    );
    // Alice restarts at 1 (timestamp 960); the kept association carries on at 101.
    call.alice.send(&mut alice_leg, &rtp(1, SSRC)).await;
    let heard = call.bob.receive(&mut bob_leg).await.expect("heard");
    assert_eq!(u16::from_be_bytes([heard[2], heard[3]]), 101);
    let out_timestamp = u32::from_be_bytes([heard[4], heard[5], heard[6], heard[7]]);
    let timestamp_offset = out_timestamp.wrapping_sub(960);

    // Alice's sender report for her packet 5 (timestamp 4800): Bob's clock for the same instant.
    let mut buffer = [0u8; 64];
    let length = write_sender_report(SSRC, 0xE000_0000_8000_0000, 4_800, 5, 400, &[], &mut buffer)
        .expect("fits");
    call.alice.send(&mut alice_leg, &buffer[..length]).await;
    let relayed = call.bob.receive(&mut bob_leg).await.expect("sr");
    let Ok(packets) = parse_compound(&relayed) else {
        panic!("a valid compound");
    };
    let Some(RtcpPacket::SenderReport(report)) = packets.first() else {
        panic!("a sender report");
    };
    assert_eq!(report.ssrc, SSRC);
    assert_eq!(
        report.rtp_timestamp,
        4_800u32.wrapping_add(timestamp_offset)
    );

    // Bob reports having received up to 105 and asks for 103 again: Alice sent them as 5 and 3.
    let block = ReceptionReport {
        ssrc: SSRC,
        extended_highest_seq: 105,
        ..ReceptionReport::default()
    };
    let length = write_receiver_report(BOB_SSRC, &[block], &mut buffer).expect("fits");
    call.bob.send(&mut bob_leg, &buffer[..length]).await;
    let relayed = call.alice.receive(&mut alice_leg).await.expect("rr");
    let Ok(packets) = parse_compound(&relayed) else {
        panic!("a valid compound");
    };
    let Some(RtcpPacket::ReceiverReport(report)) = packets.first() else {
        panic!("a receiver report");
    };
    assert_eq!(report.reports[0].ssrc, SSRC);
    assert_eq!(report.reports[0].highest_sequence, 5);
    let length = write_nack(BOB_SSRC, SSRC, 103, 0, &mut buffer).expect("fits");
    call.bob.send(&mut bob_leg, &buffer[..length]).await;
    let relayed = call.alice.receive(&mut alice_leg).await.expect("nack");
    assert_eq!(u16::from_be_bytes([relayed[12], relayed[13]]), 3);
    assert_eq!(relayed[8..12], SSRC.to_be_bytes());
}
