//! TURN over TCP and TLS behind a TLS-terminating proxy: the PROXY protocol header a trusted proxy
//! writes in front of each connection (HAProxy PROXY protocol v1 and v2) carries the client address,
//! and nothing else is allowed to.
//!
//! Every header here is a hand-written byte string, not the output of our own parser, and the TURN
//! messages are framed over a real TCP connection (RFC 6062 / RFC 8656 §3.1 stream framing).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
use siphon_rtp_stun::{self as stun, turn};
use siphon_rtp_turn::{
    FixedUnixClock, PeerIpPolicy, ProxyNetworks, RefusalReason, Turn, TurnConfig,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const REALM: &str = "siphon.test";
const SECRET: &[u8] = b"static-auth-secret";
const USER: &str = "2000000000:webrtc";
const SHORT: Duration = Duration::from_secs(2);
const NEGATIVE: Duration = Duration::from_millis(400);

/// PROXY protocol v2, PROXY command, TCP over IPv4: 192.0.2.1:51000 to 198.51.100.2:443.
const V2_CLIENT_ONE: [u8; 28] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x21, 0x11, 0x00, 0x0C,
    0xC0, 0x00, 0x02, 0x01, 0xC6, 0x33, 0x64, 0x02, 0xC7, 0x38, 0x01, 0xBB,
];
/// The same, for 192.0.2.9:40000 (a second client behind the same proxy).
const V2_CLIENT_TWO: [u8; 28] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x21, 0x11, 0x00, 0x0C,
    0xC0, 0x00, 0x02, 0x09, 0xC6, 0x33, 0x64, 0x02, 0x9C, 0x40, 0x01, 0xBB,
];
/// PROXY protocol v2, LOCAL command, no address block.
/// 192.0.2.1:51000 again, but to 198.51.100.3:443: another frontend address of the same proxy.
const V2_CLIENT_ONE_OTHER_FRONTEND: [u8; 28] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x21, 0x11, 0x00, 0x0C,
    0xC0, 0x00, 0x02, 0x01, 0xC6, 0x33, 0x64, 0x03, 0xC7, 0x38, 0x01, 0xBB,
];
const V2_LOCAL: [u8; 16] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x20, 0x00, 0x00, 0x00,
];
/// PROXY protocol v2, PROXY command, family UNSPEC.
const V2_UNSPEC: [u8; 16] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x21, 0x00, 0x00, 0x00,
];
const V1_CLIENT_ONE: &[u8] = b"PROXY TCP4 192.0.2.1 198.51.100.2 51000 443\r\n";

fn client_one() -> SocketAddr {
    "192.0.2.1:51000".parse().unwrap()
}

fn client_two() -> SocketAddr {
    "192.0.2.9:40000".parse().unwrap()
}

fn rest_key() -> [u8; 16] {
    let password = turn::base64_encode(&stun::hmac_sha1(SECRET, USER.as_bytes()));
    turn::long_term_key(USER, REALM, &password)
}

struct Server {
    _datapath: UdpLoopbackDatapath,
    turn: Turn,
    address: SocketAddr,
}

impl Server {
    fn refused_for_proxy_protocol(&self) -> u64 {
        self.turn
            .metrics()
            .snapshot()
            .refused(RefusalReason::ProxyProtocol)
    }

    async fn wait_for_refusals(&self, expected: u64) -> u64 {
        for _ in 0..100 {
            if self.refused_for_proxy_protocol() == expected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.refused_for_proxy_protocol()
    }
}

fn config(trusted: &[&str]) -> TurnConfig {
    let mut config = TurnConfig::new(REALM, SECRET);
    config.denied_peers = PeerIpPolicy::permissive();
    config.proxy_protocol_from = ProxyNetworks::parse(trusted.iter().copied()).unwrap();
    config
}

/// A TCP listener, with the loopback range trusted as a proxy or not.
async fn tcp_server(trusted: &[&str]) -> Server {
    tcp_server_with(config(trusted)).await
}

async fn tcp_server_with(config: TurnConfig) -> Server {
    let datapath = UdpLoopbackDatapath::new();
    let clock = Arc::new(FixedUnixClock::new(1_000));
    let turn = Turn::spawn(Arc::new(datapath.clone()), config, clock).expect("spawn");
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let serving = turn.clone();
    tokio::spawn(async move {
        let _ = serving.serve_tcp(listener).await;
    });
    Server {
        _datapath: datapath,
        turn,
        address,
    }
}

async fn tls_server(trusted: &[&str], acceptor: TlsAcceptor) -> Server {
    let datapath = UdpLoopbackDatapath::new();
    let clock = Arc::new(FixedUnixClock::new(1_000));
    let turn = Turn::spawn(Arc::new(datapath.clone()), config(trusted), clock).expect("spawn");
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let serving = turn.clone();
    tokio::spawn(async move {
        let _ = serving.serve_tls(listener, acceptor).await;
    });
    Server {
        _datapath: datapath,
        turn,
        address,
    }
}

// --- stream framing client ---------------------------------------------------------------------

fn frame_len(buffer: &[u8]) -> Option<usize> {
    let first = *buffer.first()?;
    if first & 0xC0 == 0x40 {
        if buffer.len() < 4 {
            return None;
        }
        let length = u16::from_be_bytes([buffer[2], buffer[3]]) as usize;
        let total = (4 + length).div_ceil(4) * 4;
        (buffer.len() >= total).then_some(total)
    } else {
        if buffer.len() < 20 {
            return None;
        }
        let length = u16::from_be_bytes([buffer[2], buffer[3]]) as usize;
        let total = 20 + length;
        (buffer.len() >= total).then_some(total)
    }
}

/// The next whole message, or `None` when the peer closed first.
async fn next_frame<S>(stream: &mut S) -> Option<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(len) = frame_len(&buffer) {
            return Some(buffer[..len].to_vec());
        }
        match timeout(SHORT, stream.read(&mut chunk)).await {
            Ok(Ok(read)) if read > 0 => buffer.extend_from_slice(&chunk[..read]),
            Ok(_) => return None,
            Err(_) => panic!("no frame in time"),
        }
    }
}

async fn request<S>(stream: &mut S, bytes: &[u8]) -> stun::StunMessage
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(bytes).await.expect("write request");
    let frame = next_frame(stream).await.expect("a response, not a close");
    stun::parse(&frame).expect("parse response")
}

fn binding_request() -> Vec<u8> {
    stun::MessageBuilder::new(stun::BINDING_REQUEST, &[9u8; 12]).finish(None, false)
}

fn allocate_unauthenticated() -> Vec<u8> {
    stun::MessageBuilder::new(
        turn::message_type(turn::METHOD_ALLOCATE, turn::CLASS_REQUEST),
        &[0u8; 12],
    )
    .attribute(
        turn::ATTR_REQUESTED_TRANSPORT,
        &turn::requested_transport_value(turn::TRANSPORT_UDP),
    )
    .finish(None, true)
}

fn allocate_authenticated(nonce: &[u8], transaction: u8) -> Vec<u8> {
    let key = rest_key();
    stun::MessageBuilder::new(
        turn::message_type(turn::METHOD_ALLOCATE, turn::CLASS_REQUEST),
        &[transaction; 12],
    )
    .attribute(turn::ATTR_USERNAME, USER.as_bytes())
    .attribute(turn::ATTR_REALM, REALM.as_bytes())
    .attribute(turn::ATTR_NONCE, nonce)
    .attribute(
        turn::ATTR_REQUESTED_TRANSPORT,
        &turn::requested_transport_value(turn::TRANSPORT_UDP),
    )
    .finish(Some(&key[..]), true)
}

/// The two-step long-term-credential Allocate; the success response.
async fn allocate<S>(stream: &mut S, transaction: u8) -> stun::StunMessage
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let challenge = request(stream, &allocate_unauthenticated()).await;
    assert_eq!(turn::error_code(&challenge), Some(turn::ERROR_UNAUTHORIZED));
    let nonce = turn::nonce(&challenge).expect("nonce").to_vec();
    request(stream, &allocate_authenticated(&nonce, transaction)).await
}

async fn connect_with(server: &Server, header: &[u8]) -> TcpStream {
    let mut stream = TcpStream::connect(server.address).await.expect("connect");
    stream.write_all(header).await.expect("write header");
    stream
}

/// Whether the server closes the connection without sending anything.
async fn closes_silently(stream: &mut TcpStream) -> bool {
    let mut chunk = [0u8; 64];
    matches!(
        timeout(SHORT, stream.read(&mut chunk)).await,
        Ok(Ok(0)) | Ok(Err(_))
    )
}

/// Whether nothing arrives for a while, or the connection closes without a byte.
async fn silent(stream: &mut TcpStream) -> bool {
    let mut chunk = [0u8; 64];
    match timeout(NEGATIVE, stream.read(&mut chunk)).await {
        Err(_) => true,
        Ok(Ok(0)) | Ok(Err(_)) => true,
        Ok(Ok(_)) => false,
    }
}

// --- trusted proxy ------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_v2_header_from_a_trusted_proxy_sets_the_client_address() {
    let server = tcp_server(&["127.0.0.0/8"]).await;
    let mut stream = connect_with(&server, &V2_CLIENT_ONE).await;
    let response = request(&mut stream, &binding_request()).await;
    assert_eq!(response.message_type, stun::BINDING_SUCCESS);
    assert_eq!(response.xor_mapped_address(), Some(client_one()));
    assert_eq!(server.refused_for_proxy_protocol(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_allocation_through_a_trusted_proxy_is_keyed_on_the_carried_address() {
    let server = tcp_server(&["127.0.0.0/8"]).await;
    let mut stream = connect_with(&server, &V2_CLIENT_ONE).await;
    let response = allocate(&mut stream, 1).await;
    assert_eq!(turn::class_of(response.message_type), turn::CLASS_SUCCESS);
    assert_eq!(
        response.xor_mapped_address(),
        Some(client_one()),
        "XOR-MAPPED-ADDRESS (RFC 8656 §7.3) is the carried address, not the proxy's"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_v1_header_from_a_trusted_proxy_sets_the_client_address() {
    let server = tcp_server(&["127.0.0.0/8"]).await;
    let mut stream = connect_with(&server, V1_CLIENT_ONE).await;
    let response = request(&mut stream, &binding_request()).await;
    assert_eq!(response.xor_mapped_address(), Some(client_one()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_header_and_the_first_request_may_arrive_in_one_segment() {
    let server = tcp_server(&["127.0.0.0/8"]).await;
    let mut stream = TcpStream::connect(server.address).await.expect("connect");
    let mut both = V2_CLIENT_ONE.to_vec();
    both.extend_from_slice(&binding_request());
    let response = request(&mut stream, &both).await;
    assert_eq!(response.xor_mapped_address(), Some(client_one()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_command_keeps_the_real_connection_address() {
    let server = tcp_server(&["127.0.0.0/8"]).await;
    let mut stream = connect_with(&server, &V2_LOCAL).await;
    let real = stream.local_addr().expect("local addr");
    let response = request(&mut stream, &binding_request()).await;
    assert_eq!(response.xor_mapped_address(), Some(real));
    // A health check that sends nothing more just closes: nothing is refused or counted.
    let mut check = connect_with(&server, &V2_LOCAL).await;
    check.shutdown().await.expect("shutdown");
    assert!(closes_silently(&mut check).await);
    assert_eq!(server.refused_for_proxy_protocol(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trusted_source_without_a_header_is_closed_and_counted() {
    let server = tcp_server(&["127.0.0.0/8"]).await;
    let mut stream = TcpStream::connect(server.address).await.expect("connect");
    // A perfectly good Binding request, but no header first: a trusted proxy always sends one.
    stream
        .write_all(&binding_request())
        .await
        .expect("write request");
    assert!(closes_silently(&mut stream).await, "closed, no TURN answer");
    assert_eq!(server.wait_for_refusals(1).await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_or_truncated_header_is_closed_and_counted() {
    let server = tcp_server(&["127.0.0.0/8"]).await;
    // Wrong version nibble.
    let mut wrong_version = V2_CLIENT_ONE;
    wrong_version[12] = 0x11;
    let mut stream = connect_with(&server, &wrong_version).await;
    assert!(closes_silently(&mut stream).await);
    // Cut short, then the connection ends.
    let mut stream = connect_with(&server, &V2_CLIENT_ONE[..20]).await;
    stream.shutdown().await.expect("shutdown");
    assert!(closes_silently(&mut stream).await);
    // An address family that is not TCP over IP.
    let mut stream = connect_with(&server, &V2_UNSPEC).await;
    assert!(closes_silently(&mut stream).await);
    assert_eq!(server.wait_for_refusals(3).await, 3);
}

// --- untrusted source -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_untrusted_source_is_never_given_a_header_and_works_as_before() {
    let server = tcp_server(&["192.0.2.0/24"]).await;
    let mut stream = TcpStream::connect(server.address).await.expect("connect");
    let real = stream.local_addr().expect("local addr");
    let response = request(&mut stream, &binding_request()).await;
    assert_eq!(response.xor_mapped_address(), Some(real));
    let allocation = allocate(&mut stream, 1).await;
    assert_eq!(turn::class_of(allocation.message_type), turn::CLASS_SUCCESS);
    assert_eq!(server.refused_for_proxy_protocol(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_header_from_an_untrusted_source_is_not_honoured() {
    let server = tcp_server(&["192.0.2.0/24"]).await;
    let mut stream = connect_with(&server, &V2_CLIENT_ONE).await;
    stream
        .write_all(&binding_request())
        .await
        .expect("write request");
    // The header is just bytes that are not a TURN message: no answer carrying the spoofed address
    // (or any answer) comes back, and nothing is counted as a proxy refusal.
    assert!(
        silent(&mut stream).await,
        "the spoofed address was honoured"
    );
    assert_eq!(server.refused_for_proxy_protocol(), 0);
    assert_eq!(server.turn.allocation_count().await, 0);
}

// --- accounting -----------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_clients_behind_one_proxy_address_are_two_allocations() {
    let server = tcp_server(&["127.0.0.0/8"]).await;
    let mut first = connect_with(&server, &V2_CLIENT_ONE).await;
    let mut second = connect_with(&server, &V2_CLIENT_TWO).await;
    let one = allocate(&mut first, 1).await;
    let two = allocate(&mut second, 1).await;
    assert_eq!(turn::class_of(one.message_type), turn::CLASS_SUCCESS);
    assert_eq!(turn::class_of(two.message_type), turn::CLASS_SUCCESS);
    assert_eq!(one.xor_mapped_address(), Some(client_one()));
    assert_eq!(two.xor_mapped_address(), Some(client_two()));
    assert_eq!(server.turn.allocation_count().await, 2);
}

// --- TLS ------------------------------------------------------------------------------------------

fn tls_pair() -> (TlsAcceptor, TlsConnector) {
    siphon_rtp_turn::tls::install_crypto_provider();
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    let cert_der = CertificateDer::from(certified.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let server_config = rustls::ServerConfig::builder_with_provider(
        siphon_rtp_turn::tls::installed_crypto_provider().expect("crypto provider"),
    )
    .with_safe_default_protocol_versions()
    .expect("protocol versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert_der.clone()], key_der)
    .expect("server config");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add root");
    let client_config = rustls::ClientConfig::builder_with_provider(
        siphon_rtp_turn::tls::installed_crypto_provider().expect("crypto provider"),
    )
    .with_safe_default_protocol_versions()
    .expect("protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    (
        TlsAcceptor::from(Arc::new(server_config)),
        TlsConnector::from(Arc::new(client_config)),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_header_comes_before_the_tls_handshake() {
    let (acceptor, connector) = tls_pair();
    let server = tls_server(&["127.0.0.0/8"], acceptor).await;
    let mut tcp = TcpStream::connect(server.address).await.expect("connect");
    tcp.write_all(&V2_CLIENT_ONE).await.expect("header");
    let domain = ServerName::try_from("localhost").expect("name");
    let mut tls = connector.connect(domain, tcp).await.expect("handshake");
    let response = request(&mut tls, &binding_request()).await;
    assert_eq!(response.xor_mapped_address(), Some(client_one()));
    let allocation = allocate(&mut tls, 1).await;
    assert_eq!(turn::class_of(allocation.message_type), turn::CLASS_SUCCESS);
    assert_eq!(allocation.xor_mapped_address(), Some(client_one()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trusted_tls_connection_without_a_header_is_closed_and_counted() {
    let (acceptor, connector) = tls_pair();
    let server = tls_server(&["127.0.0.0/8"], acceptor).await;
    let tcp = TcpStream::connect(server.address).await.expect("connect");
    let domain = ServerName::try_from("localhost").expect("name");
    // The handshake's first bytes are read as the header and refused; it cannot complete.
    assert!(connector.connect(domain, tcp).await.is_err());
    assert_eq!(server.wait_for_refusals(1).await, 1);
}

// --- one connection, one transport -----------------------------------------------------------------

async fn udp_peer() -> (tokio::net::UdpSocket, SocketAddr) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0))
        .await
        .expect("bind");
    let address = socket.local_addr().expect("addr");
    (socket, address)
}

/// Allocate on `stream`, permit `peer` and bind channel 0x4001 to it.
async fn allocate_and_bind(stream: &mut TcpStream, peer: SocketAddr) {
    let response = allocate(stream, 1).await;
    assert_eq!(turn::class_of(response.message_type), turn::CLASS_SUCCESS);
    let nonce = {
        let challenge = request(stream, &allocate_unauthenticated()).await;
        turn::nonce(&challenge).expect("nonce").to_vec()
    };
    let key = rest_key();
    for (method, transaction) in [
        (turn::METHOD_CREATE_PERMISSION, 2u8),
        (turn::METHOD_CHANNEL_BIND, 3u8),
    ] {
        let mut builder = stun::MessageBuilder::new(
            turn::message_type(method, turn::CLASS_REQUEST),
            &[transaction; 12],
        )
        .attribute(turn::ATTR_USERNAME, USER.as_bytes())
        .attribute(turn::ATTR_REALM, REALM.as_bytes())
        .attribute(turn::ATTR_NONCE, &nonce);
        if method == turn::METHOD_CHANNEL_BIND {
            builder = builder.attribute(
                turn::ATTR_CHANNEL_NUMBER,
                &turn::channel_number_value(0x4001),
            );
        }
        let message = builder
            .attribute(
                turn::ATTR_XOR_PEER_ADDRESS,
                &turn::xor_address_value(peer, &[transaction; 12]),
            )
            .finish(Some(&key[..]), true);
        let reply = request(stream, &message).await;
        assert_eq!(turn::class_of(reply.message_type), turn::CLASS_SUCCESS);
    }
}

async fn nothing_arrives(peer: &tokio::net::UdpSocket) -> bool {
    let mut buffer = [0u8; 64];
    timeout(NEGATIVE, peer.recv_from(&mut buffer))
        .await
        .is_err()
}

/// Connection two has the carried source of connection one and (a) another frontend address or
/// (b) the very same one, as a buggy or hostile proxy could send. Either way they are two
/// transports: two allocations, and ChannelData on one never rides the other's channel.
async fn two_connections_never_share_an_allocation(second_header: &[u8]) {
    let server = tcp_server(&["127.0.0.0/8"]).await;
    let (peer, peer_address) = udp_peer().await;
    let mut first = connect_with(&server, &V2_CLIENT_ONE).await;
    allocate_and_bind(&mut first, peer_address).await;
    first
        .write_all(&turn::encode_channel_data(0x4001, b"first", true))
        .await
        .expect("channel data");
    let mut buffer = [0u8; 64];
    let (length, _) = timeout(SHORT, peer.recv_from(&mut buffer))
        .await
        .expect("the owner's data arrives")
        .expect("recv");
    assert_eq!(&buffer[..length], b"first");

    // The second connection sends ChannelData with no allocation of its own: dropped.
    let mut second = connect_with(&server, second_header).await;
    second
        .write_all(&turn::encode_channel_data(0x4001, b"stolen", true))
        .await
        .expect("channel data");
    assert!(
        nothing_arrives(&peer).await,
        "ChannelData rode another connection's allocation"
    );

    // And it can allocate for itself: the first connection's 5-tuple is not its own.
    let response = allocate(&mut second, 9).await;
    assert_eq!(turn::class_of(response.message_type), turn::CLASS_SUCCESS);
    assert_eq!(server.turn.allocation_count().await, 2);
    // Its own allocation has no channel 0x4001, so the same bytes still go nowhere.
    second
        .write_all(&turn::encode_channel_data(0x4001, b"still-stolen", true))
        .await
        .expect("channel data");
    assert!(nothing_arrives(&peer).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_carried_source_with_another_frontend_is_a_separate_transport() {
    two_connections_never_share_an_allocation(&V2_CLIENT_ONE_OTHER_FRONTEND).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_carried_source_and_destination_is_still_a_separate_transport() {
    two_connections_never_share_an_allocation(&V2_CLIENT_ONE).await;
}

// --- connections waiting for their header ----------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connections_waiting_for_a_header_are_bounded_and_the_overflow_is_closed_and_counted() {
    let mut limited = config(&["127.0.0.0/8"]);
    limited.max_pending_proxy_headers = 2;
    let server = tcp_server_with(limited).await;
    // Two connections that never send their header fill the allowance.
    let held_one = TcpStream::connect(server.address).await.expect("connect");
    let held_two = TcpStream::connect(server.address).await.expect("connect");
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The third is closed at once, without waiting for the 5 s header timeout.
    let mut third = connect_with(&server, &V2_CLIENT_ONE).await;
    assert!(closes_silently(&mut third).await);
    assert_eq!(server.wait_for_refusals(1).await, 1);
    // Letting the waiting connections go frees their places: a proper one is served again.
    drop(held_one);
    drop(held_two);
    let mut served = None;
    for _ in 0..100 {
        let mut stream = connect_with(&server, &V2_CLIENT_ONE).await;
        stream.write_all(&binding_request()).await.expect("write");
        let mut chunk = [0u8; 64];
        if matches!(timeout(Duration::from_millis(200), stream.read(&mut chunk)).await, Ok(Ok(n)) if n > 0)
        {
            served = Some(chunk);
            break;
        }
    }
    assert!(served.is_some(), "the places were never freed");
}

// --- a captured request cannot be replayed on another connection --------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_authenticated_allocate_replayed_on_another_connection_is_challenged_and_allocates_nothing(
) {
    let server = tcp_server(&["127.0.0.0/8"]).await;
    let mut victim = connect_with(&server, &V2_CLIENT_ONE).await;
    let challenge = request(&mut victim, &allocate_unauthenticated()).await;
    let nonce = turn::nonce(&challenge).expect("nonce").to_vec();
    // The authenticated request, as an eavesdropper on the proxy-to-server hop would capture it.
    let captured = allocate_authenticated(&nonce, 1);
    let response = request(&mut victim, &captured).await;
    assert_eq!(turn::class_of(response.message_type), turn::CLASS_SUCCESS);
    assert_eq!(server.turn.allocation_count().await, 1);

    // The same bytes on a connection from the same source address: a fresh nonce is demanded
    // (401 or 438, RFC 8656 §7.2) and no allocation, so no quota, is spent.
    for header in [&V2_CLIENT_ONE[..], &V2_CLIENT_TWO[..]] {
        let mut thief = connect_with(&server, header).await;
        let replay = request(&mut thief, &captured).await;
        let code = turn::error_code(&replay);
        assert!(
            code == Some(turn::ERROR_UNAUTHORIZED) || code == Some(turn::ERROR_STALE_NONCE),
            "replay answered {code:?}"
        );
        assert!(turn::nonce(&replay).is_some(), "a fresh nonce is offered");
    }
    assert_eq!(server.turn.allocation_count().await, 1);

    // The original connection still works, and so does a proper exchange on another one.
    let alive = request(&mut victim, &binding_request()).await;
    assert_eq!(alive.message_type, stun::BINDING_SUCCESS);
    let mut honest = connect_with(&server, &V2_CLIENT_TWO).await;
    assert_eq!(
        turn::class_of(allocate(&mut honest, 1).await.message_type),
        turn::CLASS_SUCCESS
    );
    assert_eq!(server.turn.allocation_count().await, 2);
}

// --- limits behind a proxy -------------------------------------------------------------------------

/// Wait until the server holds `expected` allocations, or give up and report what it holds.
async fn wait_for_allocations(server: &Server, expected: usize) -> usize {
    for _ in 0..100 {
        if server.turn.allocation_count().await == expected {
            return expected;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    server.turn.allocation_count().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_one_connection_deletes_only_its_own_allocation_even_with_the_same_carried_address()
{
    // RFC 8656 §5: an allocation belongs to its 5-tuple. Two connections behind one proxy may carry
    // the very same client address; the close of one must not take the other's allocation with it.
    let server = tcp_server(&["127.0.0.0/8"]).await;
    let mut closing = connect_with(&server, &V2_CLIENT_ONE).await;
    let mut surviving = connect_with(&server, &V2_CLIENT_ONE).await;
    for (stream, transaction) in [(&mut closing, 1), (&mut surviving, 2)] {
        let response = allocate(stream, transaction).await;
        assert_eq!(turn::class_of(response.message_type), turn::CLASS_SUCCESS);
        assert_eq!(response.xor_mapped_address(), Some(client_one()));
    }
    assert_eq!(server.turn.allocation_count().await, 2);

    drop(closing);
    assert_eq!(
        wait_for_allocations(&server, 1).await,
        1,
        "the closed connection's allocation is deleted"
    );
    // Give a wrongly keyed delete time to take the other one too, then check it is still served.
    tokio::time::sleep(NEGATIVE).await;
    assert_eq!(server.turn.allocation_count().await, 1);
    let alive = request(&mut surviving, &binding_request()).await;
    assert_eq!(alive.message_type, stun::BINDING_SUCCESS);

    drop(surviving);
    assert_eq!(wait_for_allocations(&server, 0).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_per_client_limit_counts_the_carried_address_and_not_the_proxy() {
    // RFC 8656 §7.2: 486 Allocation Quota Reached. Behind one proxy every connection has the proxy's
    // address; the limit must count the client address the allocation actually uses.
    let mut limited = config(&["127.0.0.0/8"]);
    limited.max_allocations_per_client = Some(1);
    let server = tcp_server_with(limited).await;

    let mut first = connect_with(&server, &V2_CLIENT_ONE).await;
    let mut other = connect_with(&server, &V2_CLIENT_TWO).await;
    for (stream, transaction) in [(&mut first, 1), (&mut other, 1)] {
        let response = allocate(stream, transaction).await;
        assert_eq!(
            turn::class_of(response.message_type),
            turn::CLASS_SUCCESS,
            "a second browser behind the same proxy is not the same client"
        );
    }

    // The same carried address again: over its limit.
    let mut again = connect_with(&server, &V2_CLIENT_ONE).await;
    let refused = allocate(&mut again, 2).await;
    assert_eq!(
        turn::error_code(&refused),
        Some(turn::ERROR_ALLOCATION_QUOTA_REACHED)
    );
    assert_eq!(
        server
            .turn
            .metrics()
            .snapshot()
            .refused(RefusalReason::Quota),
        1
    );
    assert_eq!(server.turn.allocation_count().await, 2);

    // Closing the first one's connection frees its slot for the same address.
    drop(first);
    assert_eq!(wait_for_allocations(&server, 1).await, 1);
    let mut retry = connect_with(&server, &V2_CLIENT_ONE).await;
    assert_eq!(
        turn::class_of(allocate(&mut retry, 3).await.message_type),
        turn::CLASS_SUCCESS
    );
}
