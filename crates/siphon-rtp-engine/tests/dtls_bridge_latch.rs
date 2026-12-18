//! The secure leg of a one-association DTLS relay (`PipelineKind::Dtls`, `DtlsOfferer`,
//! `DtlsTranscrypt`, `DtlsOffererTranscrypt`) is latched like an SDES leg is: a datagram that
//! authenticates under the DTLS peer's association (RFC 3711 §3.3, RFC 5764) is still dropped when it
//! comes from a second transport under a new SSRC, and the reply follows a genuine NAT rebind of the
//! peer's own stream (RFC 3550 §8, RFC 4961; docs/security-and-nat.md §4 layer 3).
//!
//! The four kinds install through the same bridge registration; they differ only in whether the plain
//! side is plaintext or an SDES leg, so each test runs both.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
use siphon_rtp_datapath::{Datapath, Endpoint, FlowAction, SourceFilter};
use siphon_rtp_dtls::{DtlsCertificate, DtlsRole, DtlsSession, Fingerprint};
use siphon_rtp_engine::dtls_bridge::{DtlsBridge, DtlsCallPlan, KeyWait};
use siphon_rtp_srtp::leg::SecureLeg;
use siphon_rtp_srtp::sdes::SrtpKeyMaterial;
use tokio::net::UdpSocket;

const PEER_SSRC: u32 = 0x0B0B_0B0B;
const DESK_SSRC: u32 = 0x0A0A_0A0A;

fn rtp(sequence: u16, ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 0x00];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&(u32::from(sequence) * 160).to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.resize(172, 0xAB);
    packet
}

async fn peer_handshake(
    socket: Arc<UdpSocket>,
    engine: SocketAddr,
    cert: &DtlsCertificate,
    fingerprint: &Fingerprint,
) -> SecureLeg {
    let mut session = DtlsSession::new(
        cert,
        DtlsRole::Client,
        fingerprint.clone(),
        Duration::from_millis(200),
    )
    .expect("session");
    session.start(Instant::now()).expect("flight");
    while let Some(record) = session.poll_transmit() {
        socket.send_to(&record, engine).await.expect("send");
    }
    let mut buffer = [0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !session.is_keyed() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let wait = session.poll_timeout().map_or(remaining, |at| {
            at.saturating_duration_since(Instant::now()).min(remaining)
        });
        match tokio::time::timeout(wait, socket.recv_from(&mut buffer)).await {
            Ok(Ok((len, _))) => {
                session
                    .handle_datagram(Instant::now(), &buffer[..len])
                    .expect("record");
            }
            _ => session.handle_timeout(Instant::now()).expect("timer"),
        }
        while let Some(record) = session.poll_transmit() {
            socket.send_to(&record, engine).await.expect("send");
        }
    }
    session
        .keying()
        .map(|keying| keying.to_secure_leg())
        .expect("keyed")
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
            .expect("the party opens it under its own keys");
        return Some(opened);
    }
}

async fn send_from(socket: &UdpSocket, to: SocketAddr, leg: &mut SecureLeg, plaintext: &[u8]) {
    let mut sealed = Vec::new();
    leg.protect(plaintext, &mut sealed).expect("seal");
    socket.send_to(&sealed, to).await.expect("send");
}

async fn silent(socket: &UdpSocket) -> bool {
    let mut buffer = [0u8; 2048];
    tokio::time::timeout(Duration::from_millis(300), socket.recv_from(&mut buffer))
        .await
        .is_err()
}

/// The plain peer: plaintext, or keyed by SDES (RFC 4568) with contexts of its own.
struct Desk {
    socket: UdpSocket,
    leg: Option<SecureLeg>,
}

impl Desk {
    async fn send(&mut self, to: SocketAddr, plaintext: &[u8]) {
        match &mut self.leg {
            Some(leg) => send_from(&self.socket, to, leg, plaintext).await,
            None => {
                self.socket.send_to(plaintext, to).await.expect("send");
            }
        }
    }

    async fn receive(&mut self) -> Option<Vec<u8>> {
        match &mut self.leg {
            Some(leg) => receive_on(&self.socket, leg).await,
            None => {
                let mut buffer = [0u8; 2048];
                let (len, _) = tokio::time::timeout(
                    Duration::from_millis(400),
                    self.socket.recv_from(&mut buffer),
                )
                .await
                .ok()?
                .expect("recv");
                Some(buffer[..len].to_vec())
            }
        }
    }
}

struct Call {
    bridge: Arc<DtlsBridge<UdpLoopbackDatapath>>,
    datapath: UdpLoopbackDatapath,
    secure: Endpoint,
    plain: Endpoint,
    engine: DtlsCertificate,
    peer_cert: DtlsCertificate,
    /// The DTLS peer's transport the call was signalled with.
    peer_socket: Arc<UdpSocket>,
    peer_address: SocketAddr,
    desk: Desk,
    desk_address: SocketAddr,
    peer_leg: SecureLeg,
    /// The DTLS peer is gated on its signalled address rather than on any source: a second
    /// transport is then another port of the same address.
    exact: bool,
}

impl Call {
    fn plan(&self, source: SourceFilter, peer_address: SocketAddr, ice: bool) -> DtlsCallPlan {
        DtlsCallPlan {
            tls_ids: siphon_rtp_engine::dtls_bridge::SessionTlsIds::default(),
            plain_endpoint: self.plain.id,
            plain_source: SourceFilter::Exact(self.desk_address.ip()),
            plain_dst: self.desk_address,
            secure_endpoint: self.secure.id,
            secure_source: source,
            secure_dst: peer_address,
            secure_local: self.secure.local_addr,
            certificate: self.engine.clone(),
            role: DtlsRole::Server,
            peer_fingerprint: self.peer_cert.fingerprint(),
            gate_on_ice: ice,
            latch_off: false,
            ice_validated: None,
            plain_rtcp: None,
        }
    }

    /// A call whose DTLS peer is signalled `symmetric` (gated on any source), keyed and with its
    /// first stream latched both ways.
    async fn latched(sdes: bool, exact: bool) -> Self {
        let datapath = UdpLoopbackDatapath::new();
        let secure = datapath.alloc_endpoint().await.expect("secure");
        let plain = datapath.alloc_endpoint().await.expect("plain");
        for endpoint in [&secure, &plain] {
            datapath
                .install_flow(endpoint.id, FlowAction::Redirect)
                .expect("redirect");
        }
        let desk_socket = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("bind");
        let desk_address = desk_socket.local_addr().expect("addr");
        let peer_socket = Arc::new(
            UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
                .await
                .expect("bind"),
        );
        let peer_address = peer_socket.local_addr().expect("addr");
        let engine = DtlsCertificate::generate().expect("cert");
        let peer_cert = DtlsCertificate::generate().expect("cert");
        let bridge = Arc::new(DtlsBridge::new(datapath.clone()));
        let mut call = Self {
            bridge: bridge.clone(),
            datapath: datapath.clone(),
            secure,
            plain,
            engine: engine.clone(),
            peer_cert: peer_cert.clone(),
            peer_socket: peer_socket.clone(),
            peer_address,
            desk: Desk {
                socket: desk_socket,
                leg: None,
            },
            desk_address,
            peer_leg: SecureLeg::new(
                &SrtpKeyMaterial::generate().expect("key"),
                &SrtpKeyMaterial::generate().expect("key"),
            ),
            exact,
        };
        bridge.register(call.plan(call.gate(), peer_address, false));
        if sdes {
            let toward_desk = SrtpKeyMaterial::generate().expect("key");
            let from_desk = SrtpKeyMaterial::generate().expect("key");
            let engine_leg = Arc::new(Mutex::new(SecureLeg::new(&toward_desk, &from_desk)));
            assert!(bridge.set_plain_leg(secure.id, engine_leg));
            call.desk.leg = Some(SecureLeg::new(&from_desk, &toward_desk));
        }
        let rx = datapath.rx();
        let dispatch = bridge.clone();
        tokio::spawn(async move {
            while let Ok(received) = rx.recv_async().await {
                dispatch.handle(received).await;
            }
        });
        call.peer_leg = peer_handshake(
            peer_socket,
            secure.local_addr,
            &peer_cert,
            &engine.fingerprint(),
        )
        .await;
        assert_eq!(
            bridge.wait_for_key(secure.id, Duration::from_secs(2)).await,
            KeyWait::Keyed
        );
        // Each party's first stream latches its direction.
        send_from(
            &call.peer_socket,
            secure.local_addr,
            &mut call.peer_leg,
            &rtp(1, PEER_SSRC),
        )
        .await;
        assert_eq!(call.desk.receive().await, Some(rtp(1, PEER_SSRC)));
        call.desk
            .send(call.plain.local_addr, &rtp(1, DESK_SSRC))
            .await;
        assert_eq!(
            receive_on(&call.peer_socket, &mut call.peer_leg).await,
            Some(rtp(1, DESK_SSRC))
        );
        call
    }

    fn gate(&self) -> SourceFilter {
        if self.exact {
            SourceFilter::Exact(self.peer_address.ip())
        } else {
            SourceFilter::Any
        }
    }

    /// A second transport of the DTLS peer's side: another port of its address when the leg is
    /// gated on that address, another host otherwise.
    async fn other_transport(&self, host: u8) -> UdpSocket {
        let octet = if self.exact { 3 } else { host };
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, octet), 0))
            .await
            .expect("bind")
    }

    fn dropped(&self) -> u64 {
        self.datapath
            .stats(self.secure.id)
            .expect("endpoint")
            .packets_dropped
    }

    /// The desk's reply is heard at `socket` and nowhere else.
    async fn reply_reaches(&mut self, socket: &UdpSocket, sequence: u16) {
        self.desk
            .send(self.plain.local_addr, &rtp(sequence, DESK_SSRC))
            .await;
        assert_eq!(
            receive_on(socket, &mut self.peer_leg).await,
            Some(rtp(sequence, DESK_SSRC)),
            "the reply goes to the latched transport"
        );
    }
}

async fn a_second_authenticated_source_is_dropped(sdes: bool, exact: bool) {
    let mut call = Call::latched(sdes, exact).await;
    assert_eq!(
        call.bridge.latched_source(call.secure.id),
        Some(call.peer_address)
    );
    let intruder = call.other_transport(4).await;
    let dropped = call.dropped();
    // The same keys (it is the peer's own association), a transport and an SSRC the latch never saw.
    send_from(
        &intruder,
        call.secure.local_addr,
        &mut call.peer_leg,
        &rtp(2, 0x0D0D_0001),
    )
    .await;
    assert_eq!(
        call.desk.receive().await,
        None,
        "the plain peer hears nothing"
    );
    assert_eq!(call.dropped(), dropped + 1, "counted as a drop");
    let peer = call.peer_socket.clone();
    call.reply_reaches(&peer, 2).await;
    assert!(silent(&intruder).await, "the intruder is never replied to");
    assert_eq!(
        call.bridge.latched_source(call.secure.id),
        Some(call.peer_address)
    );
}

async fn a_nat_rebind_of_the_peers_stream_is_followed(sdes: bool, exact: bool) {
    let mut call = Call::latched(sdes, exact).await;
    let rebound = call.other_transport(5).await;
    send_from(
        &rebound,
        call.secure.local_addr,
        &mut call.peer_leg,
        &rtp(2, PEER_SSRC),
    )
    .await;
    assert_eq!(call.desk.receive().await, Some(rtp(2, PEER_SSRC)));
    assert_eq!(
        call.bridge.latched_source(call.secure.id),
        Some(rebound.local_addr().expect("addr"))
    );
    call.reply_reaches(&rebound, 2).await;
    assert!(silent(&call.peer_socket).await, "nothing to the old port");
}

async fn a_moved_peers_old_transport_cannot_take_the_fresh_latch(sdes: bool, exact: bool) {
    let mut call = Call::latched(sdes, exact).await;
    let old = call.peer_socket.clone();
    let moved = Arc::new(call.other_transport(6).await);
    let moved_address = moved.local_addr().expect("addr");
    // A re-answer moves the peer; the association is kept (RFC 8842 §5.5).
    assert!(call
        .bridge
        .renegotiate(&call.plan(call.gate(), moved_address, false)));
    assert_eq!(call.bridge.latched_source(call.secure.id), None);
    send_from(
        &old,
        call.secure.local_addr,
        &mut call.peer_leg,
        &rtp(2, PEER_SSRC),
    )
    .await;
    assert_eq!(
        call.desk.receive().await,
        None,
        "the superseded transport does not re-latch"
    );
    assert_eq!(call.bridge.latched_source(call.secure.id), None);
    send_from(
        &moved,
        call.secure.local_addr,
        &mut call.peer_leg,
        &rtp(3, PEER_SSRC),
    )
    .await;
    assert_eq!(call.desk.receive().await, Some(rtp(3, PEER_SSRC)));
    call.reply_reaches(&moved, 2).await;
    assert!(silent(&old).await, "nothing goes back to the old transport");
}

async fn a_renegotiation_that_keeps_the_peer_keeps_its_latch(sdes: bool, exact: bool) {
    let mut call = Call::latched(sdes, exact).await;
    let rebound = call.other_transport(5).await;
    send_from(
        &rebound,
        call.secure.local_addr,
        &mut call.peer_leg,
        &rtp(2, PEER_SSRC),
    )
    .await;
    assert_eq!(call.desk.receive().await, Some(rtp(2, PEER_SSRC)));
    // The same answer again: the reply stays where the latch steered it, and the latch still refuses
    // a second stream.
    assert!(call
        .bridge
        .renegotiate(&call.plan(call.gate(), call.peer_address, false)));
    assert_eq!(
        call.bridge.latched_source(call.secure.id),
        Some(rebound.local_addr().expect("addr"))
    );
    call.reply_reaches(&rebound, 2).await;
    let intruder = call.other_transport(4).await;
    send_from(
        &intruder,
        call.secure.local_addr,
        &mut call.peer_leg,
        &rtp(3, 0x0D0D_0001),
    )
    .await;
    assert_eq!(call.desk.receive().await, None);
}

/// A re-answer that moves the peer and replaces its association (RFC 8842 §3.1): nothing the old
/// transport sent can authenticate under the new keys, so the party that does is heard and latched
/// from its old port too, where a kept association would bar it.
async fn a_new_association_lifts_the_bar_on_the_old_transport(sdes: bool) {
    let mut call = Call::latched(sdes, false).await;
    let old = call.peer_socket.clone();
    let old_address = call.peer_address;
    let moved = Arc::new(call.other_transport(6).await);
    let moved_address = moved.local_addr().expect("addr");
    call.peer_cert = DtlsCertificate::generate().expect("cert");
    call.bridge
        .register(call.plan(SourceFilter::Any, moved_address, false));
    call.peer_leg = peer_handshake(
        moved.clone(),
        call.secure.local_addr,
        &call.peer_cert,
        &call.engine.fingerprint(),
    )
    .await;
    assert_eq!(
        call.bridge
            .wait_for_key(call.secure.id, Duration::from_secs(2))
            .await,
        KeyWait::Keyed
    );
    // The party's own stream under the new keys, from its old port.
    send_from(
        &old,
        call.secure.local_addr,
        &mut call.peer_leg,
        &rtp(2, PEER_SSRC),
    )
    .await;
    assert_eq!(call.desk.receive().await, Some(rtp(2, PEER_SSRC)));
    assert_eq!(
        call.bridge.latched_source(call.secure.id),
        Some(old_address)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_peers_new_association_hears_the_party_on_its_old_port() {
    a_new_association_lifts_the_bar_on_the_old_transport(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sdes_peers_new_association_hears_the_party_on_its_old_port() {
    a_new_association_lifts_the_bar_on_the_old_transport(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_peers_dtls_leg_drops_a_second_authenticated_source() {
    a_second_authenticated_source_is_dropped(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_peers_dtls_leg_drops_a_second_authenticated_source_on_an_exactly_gated_leg() {
    a_second_authenticated_source_is_dropped(false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sdes_peers_dtls_leg_drops_a_second_authenticated_source() {
    a_second_authenticated_source_is_dropped(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sdes_peers_dtls_leg_drops_a_second_authenticated_source_on_an_exactly_gated_leg() {
    a_second_authenticated_source_is_dropped(true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_peers_dtls_leg_follows_a_nat_rebind() {
    a_nat_rebind_of_the_peers_stream_is_followed(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_peers_dtls_leg_follows_a_nat_rebind_on_an_exactly_gated_leg() {
    a_nat_rebind_of_the_peers_stream_is_followed(false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sdes_peers_dtls_leg_follows_a_nat_rebind() {
    a_nat_rebind_of_the_peers_stream_is_followed(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sdes_peers_dtls_leg_follows_a_nat_rebind_on_an_exactly_gated_leg() {
    a_nat_rebind_of_the_peers_stream_is_followed(true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_peers_moved_dtls_peer_cannot_be_displaced_by_its_old_transport() {
    a_moved_peers_old_transport_cannot_take_the_fresh_latch(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_peers_moved_dtls_peer_cannot_be_displaced_by_its_old_transport_on_an_exactly_gated_leg(
) {
    a_moved_peers_old_transport_cannot_take_the_fresh_latch(false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sdes_peers_moved_dtls_peer_cannot_be_displaced_by_its_old_transport() {
    a_moved_peers_old_transport_cannot_take_the_fresh_latch(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sdes_peers_moved_dtls_peer_cannot_be_displaced_by_its_old_transport_on_an_exactly_gated_leg(
) {
    a_moved_peers_old_transport_cannot_take_the_fresh_latch(true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_peers_kept_dtls_leg_keeps_its_latch_across_the_same_answer() {
    a_renegotiation_that_keeps_the_peer_keeps_its_latch(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_peers_kept_dtls_leg_keeps_its_latch_across_the_same_answer_on_an_exactly_gated_leg(
) {
    a_renegotiation_that_keeps_the_peer_keeps_its_latch(false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sdes_peers_kept_dtls_leg_keeps_its_latch_across_the_same_answer() {
    a_renegotiation_that_keeps_the_peer_keeps_its_latch(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sdes_peers_kept_dtls_leg_keeps_its_latch_across_the_same_answer_on_an_exactly_gated_leg(
) {
    a_renegotiation_that_keeps_the_peer_keeps_its_latch(true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ice_gated_dtls_leg_carries_no_latch() {
    // An ICE-managed leg moves only on an authenticated check (RFC 8445 §7.3, §4 layer 4).
    let datapath = UdpLoopbackDatapath::new();
    let secure = datapath.alloc_endpoint().await.expect("secure");
    let plain = datapath.alloc_endpoint().await.expect("plain");
    let bridge = DtlsBridge::new(datapath.clone());
    let address: SocketAddr = "192.0.2.1:4000".parse().expect("addr");
    bridge.register(DtlsCallPlan {
        tls_ids: siphon_rtp_engine::dtls_bridge::SessionTlsIds::default(),
        plain_endpoint: plain.id,
        plain_source: SourceFilter::Any,
        plain_dst: "192.0.2.9:4000".parse().expect("addr"),
        secure_endpoint: secure.id,
        secure_source: SourceFilter::Any,
        secure_dst: address,
        secure_local: secure.local_addr,
        certificate: DtlsCertificate::generate().expect("cert"),
        role: DtlsRole::Server,
        peer_fingerprint: DtlsCertificate::generate().expect("cert").fingerprint(),
        gate_on_ice: true,
        latch_off: false,
        ice_validated: None,
        plain_rtcp: None,
    });
    assert!(bridge.owns(secure.id));
    assert_eq!(bridge.latched_source(secure.id), None);
    assert!(!bridge.has_latch(secure.id));
}
