//! The production TURN posture end to end: a client reaches the engine over TCP (optionally behind a
//! trusted proxy's PROXY protocol v2 header), the server relays to the engine over UDP (RFC 8656 §2,
//! no RFC 6062 peer connections), and the default `own-media` peer policy decides who may be reached.
//!
//! The engine and the TURN server share one UDP-loopback datapath, as in the daemon. The client is
//! an independent raw TURN-over-TCP client: it allocates, permits and binds a channel toward the
//! near-leg endpoint of a real call, sends an ICE connectivity check and RTP through the relay to
//! that endpoint, and receives the engine's replies back over the same TCP connection. Everything
//! reachable here is reachable only because the engine owns the endpoint (RFC 8656 §21).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
use siphon_rtp_engine::{sdp, ClientId, Engine};
use siphon_rtp_proto::{CmdResult, Command};
use siphon_rtp_stun::{self as stun, turn};
use siphon_rtp_turn::{FixedUnixClock, PeerMode, ProxyNetworks, Turn, TurnConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

const REALM: &str = "siphon.test";
const SECRET: &[u8] = b"static-auth-secret";
const USER: &str = "2000000000:browser";
const CLIENT: ClientId = ClientId(1);
const SHORT: Duration = Duration::from_secs(2);
const NEGATIVE: Duration = Duration::from_millis(400);
const CHANNEL: u16 = 0x4001;
const CLIENT_UFRAG: &str = "CLIENTUF";
const CLIENT_PWD: &str = "clientpasswordclientpw";

/// PROXY protocol v2, PROXY command, TCP over IPv4: 192.0.2.1:51000 to 198.51.100.2:443.
const V2_CLIENT: [u8; 28] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x21, 0x11, 0x00, 0x0C,
    0xC0, 0x00, 0x02, 0x01, 0xC6, 0x33, 0x64, 0x02, 0xC7, 0x38, 0x01, 0xBB,
];

struct Rig {
    engine: Arc<Engine<UdpLoopbackDatapath>>,
    turn: Turn,
    turn_address: SocketAddr,
}

/// An engine and a TURN server over one datapath with the daemon's default peer mode, own-media,
/// serving TCP; `trusted` are the proxy networks.
async fn rig(trusted: &[&str]) -> Rig {
    let datapath = UdpLoopbackDatapath::new();
    let engine = Arc::new(Engine::new(datapath.clone()));
    let mut config = TurnConfig::new(REALM, SECRET);
    config.peer_mode = PeerMode::OwnMedia;
    config.own_media_endpoints = Some(engine.own_media_endpoints());
    config.proxy_protocol_from = ProxyNetworks::parse(trusted.iter().copied()).unwrap();
    let turn = Turn::spawn(
        Arc::new(datapath),
        config,
        Arc::new(FixedUnixClock::new(1_000)),
    )
    .expect("spawn turn");
    engine.metrics().attach_turn(turn.metrics());
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("listener");
    let turn_address = listener.local_addr().expect("address");
    let serving = turn.clone();
    tokio::spawn(async move {
        let _ = serving.serve_tcp(listener).await;
    });
    Rig {
        engine,
        turn,
        turn_address,
    }
}

fn sample(engine: &Engine<UdpLoopbackDatapath>, series: &str) -> u64 {
    let body = engine.metrics().render(Default::default(), 0);
    let line = body
        .lines()
        .find(|line| line.starts_with(series))
        .unwrap_or_else(|| panic!("no {series} in:\n{body}"));
    line.rsplit(' ')
        .next()
        .expect("value")
        .parse()
        .expect("number")
}

fn frame_len(buffer: &[u8]) -> Option<usize> {
    let first = *buffer.first()?;
    if first & 0xC0 == 0x40 {
        if buffer.len() < 4 {
            return None;
        }
        let length = usize::from(u16::from_be_bytes([buffer[2], buffer[3]]));
        let total = (4 + length).div_ceil(4) * 4;
        (buffer.len() >= total).then_some(total)
    } else {
        if buffer.len() < 20 {
            return None;
        }
        let length = usize::from(u16::from_be_bytes([buffer[2], buffer[3]]));
        (buffer.len() >= 20 + length).then_some(20 + length)
    }
}

/// A raw TURN-over-TCP client (RFC 8656 §3.1 and §12.5 stream framing, long-term credentials with a
/// coturn REST username).
struct Browser {
    stream: TcpStream,
    buffer: Vec<u8>,
    nonce: Vec<u8>,
    key: [u8; 16],
    transaction: u8,
    relay: SocketAddr,
    mapped: SocketAddr,
}

impl Browser {
    /// Connect (writing `header` first when given), then run the two-step Allocate.
    async fn allocate(server: SocketAddr, header: Option<&[u8]>) -> Self {
        let mut stream = TcpStream::connect(server).await.expect("connect");
        stream.set_nodelay(true).expect("nodelay");
        if let Some(header) = header {
            stream.write_all(header).await.expect("header");
        }
        let password = turn::base64_encode(&stun::hmac_sha1(SECRET, USER.as_bytes()));
        let mut browser = Self {
            stream,
            buffer: Vec::new(),
            nonce: Vec::new(),
            key: turn::long_term_key(USER, REALM, &password),
            transaction: 1,
            relay: server,
            mapped: server,
        };
        let first = stun::MessageBuilder::new(
            turn::message_type(turn::METHOD_ALLOCATE, turn::CLASS_REQUEST),
            &[0u8; 12],
        )
        .attribute(
            turn::ATTR_REQUESTED_TRANSPORT,
            &turn::requested_transport_value(turn::TRANSPORT_UDP),
        )
        .finish(None, true);
        browser.stream.write_all(&first).await.expect("write");
        let challenge = stun::parse(&browser.next_frame().await).expect("challenge");
        browser.nonce = turn::nonce(&challenge).expect("nonce").to_vec();
        let response = browser
            .request(
                turn::METHOD_ALLOCATE,
                &[(
                    turn::ATTR_REQUESTED_TRANSPORT,
                    turn::requested_transport_value(turn::TRANSPORT_UDP).to_vec(),
                )],
            )
            .await;
        assert_eq!(turn::class_of(response.message_type), turn::CLASS_SUCCESS);
        browser.relay = turn::xor_relayed_address(&response).expect("relayed address");
        browser.mapped = response.xor_mapped_address().expect("mapped address");
        browser
    }

    /// The next whole message (a STUN message or a padded ChannelData frame).
    async fn next_frame(&mut self) -> Vec<u8> {
        let mut chunk = [0u8; 2048];
        loop {
            if let Some(len) = frame_len(&self.buffer) {
                return self.buffer.drain(..len).collect();
            }
            let read = timeout(SHORT, self.stream.read(&mut chunk))
                .await
                .expect("frame in time")
                .expect("read");
            assert!(read > 0, "the server closed the TCP connection");
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }

    async fn request(&mut self, method: u16, attributes: &[(u16, Vec<u8>)]) -> stun::StunMessage {
        let transaction = [self.transaction; 12];
        self.transaction += 1;
        let mut builder = stun::MessageBuilder::new(
            turn::message_type(method, turn::CLASS_REQUEST),
            &transaction,
        )
        .attribute(turn::ATTR_USERNAME, USER.as_bytes())
        .attribute(turn::ATTR_REALM, REALM.as_bytes())
        .attribute(turn::ATTR_NONCE, &self.nonce);
        for (kind, value) in attributes {
            builder = builder.attribute(*kind, value);
        }
        let message = builder.finish(Some(&self.key[..]), true);
        self.stream.write_all(&message).await.expect("write");
        stun::parse(&self.next_frame().await).expect("response")
    }

    async fn permit(&mut self, peer: SocketAddr) -> stun::StunMessage {
        let transaction = [self.transaction; 12];
        self.request(
            turn::METHOD_CREATE_PERMISSION,
            &[(
                turn::ATTR_XOR_PEER_ADDRESS,
                turn::xor_address_value(peer, &transaction).to_vec(),
            )],
        )
        .await
    }

    async fn bind(&mut self, channel: u16, peer: SocketAddr) -> stun::StunMessage {
        let transaction = [self.transaction; 12];
        self.request(
            turn::METHOD_CHANNEL_BIND,
            &[
                (
                    turn::ATTR_CHANNEL_NUMBER,
                    turn::channel_number_value(channel).to_vec(),
                ),
                (
                    turn::ATTR_XOR_PEER_ADDRESS,
                    turn::xor_address_value(peer, &transaction).to_vec(),
                ),
            ],
        )
        .await
    }

    async fn send_indication(&mut self, peer: SocketAddr, payload: &[u8]) {
        let transaction = [0x55u8; 12];
        let indication = stun::MessageBuilder::new(
            turn::message_type(turn::METHOD_SEND, turn::CLASS_INDICATION),
            &transaction,
        )
        .attribute(
            turn::ATTR_XOR_PEER_ADDRESS,
            &turn::xor_address_value(peer, &transaction),
        )
        .attribute(turn::ATTR_DATA, payload)
        .finish(None, false);
        self.stream.write_all(&indication).await.expect("write");
    }

    async fn send_channel_data(&mut self, payload: &[u8]) {
        let frame = turn::encode_channel_data(CHANNEL, payload, true);
        self.stream.write_all(&frame).await.expect("write");
    }

    /// The next Data indication: the peer it came from and its payload.
    async fn next_data(&mut self) -> (SocketAddr, Vec<u8>) {
        let frame = self.next_frame().await;
        let indication = stun::parse(&frame).expect("data indication");
        (
            turn::xor_peer_address(&indication).expect("peer"),
            turn::data(&indication).expect("data").to_vec(),
        )
    }

    /// The next ChannelData frame's payload.
    async fn next_channel_data(&mut self) -> Vec<u8> {
        let frame = self.next_frame().await;
        let data = turn::parse_channel_data(&frame).expect("channel data");
        assert_eq!(data.channel, CHANNEL);
        data.data.to_vec()
    }

    /// Whether the connection stays quiet for a while.
    async fn quiet(&mut self) -> bool {
        let mut chunk = [0u8; 64];
        timeout(NEGATIVE, self.stream.read(&mut chunk))
            .await
            .is_err()
    }
}

async fn udp() -> (UdpSocket, SocketAddr) {
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("bind");
    let address = socket.local_addr().expect("address");
    (socket, address)
}

async fn silent(socket: &UdpSocket) -> bool {
    let mut buffer = [0u8; 2048];
    timeout(NEGATIVE, socket.recv_from(&mut buffer))
        .await
        .is_err()
}

async fn received(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buffer = [0u8; 2048];
    let (length, from) = timeout(SHORT, socket.recv_from(&mut buffer))
        .await
        .expect("datagram in time")
        .expect("recv");
    (buffer[..length].to_vec(), from)
}

fn rtp(ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 0x00, 0x00, 0x01, 0, 0, 0, 0];
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(b"voice");
    packet
}

fn ok_sdp(result: &CmdResult) -> String {
    match result {
        CmdResult::Ok {
            sdp: Some(text), ..
        } => text.clone(),
        other => panic!("expected Ok with sdp, got {other:?}"),
    }
}

/// An offer from a near party that signals `near_media` (its relayed address) with ICE credentials.
fn ice_offer(near_media: SocketAddr) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         a=ice-ufrag:{CLIENT_UFRAG}\r\na=ice-pwd:{CLIENT_PWD}\r\n\
         m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
        ip = near_media.ip(),
        port = near_media.port()
    )
}

fn plain_answer(far_media: SocketAddr) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
        ip = far_media.ip(),
        port = far_media.port()
    )
}

/// What a call set up for the browser gives the test.
struct Call {
    near_leg: SocketAddr,
    far_leg: SocketAddr,
    engine_ufrag: String,
    engine_pwd: String,
}

async fn call(rig: &Rig, call_id: &str, near_media: SocketAddr, far_media: SocketAddr) -> Call {
    let offer = rig
        .engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: call_id.into(),
                from_tag: "a".into(),
                sdp: ice_offer(near_media),
                profile: Default::default(),
                association: None,
            },
        )
        .await;
    let offered = sdp::parse(&ok_sdp(&offer)).expect("engine offer");
    let answer = rig
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: call_id.into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: plain_answer(far_media),
                profile: Default::default(),
                association: None,
            },
        )
        .await;
    let answered = sdp::parse(&ok_sdp(&answer)).expect("engine answer");
    Call {
        near_leg: answered.remote_rtp,
        far_leg: offered.remote_rtp,
        engine_ufrag: offered.ice_ufrag.expect("engine ufrag"),
        engine_pwd: offered.ice_pwd.expect("engine pwd"),
    }
}

/// The whole scenario over one TCP connection: `header` in front of it or not, and the address the
/// server must report for the client.
async fn scenario(rig: &Rig, header: Option<&[u8]>, expected_client: Option<SocketAddr>) {
    let mut browser = Browser::allocate(rig.turn_address, header).await;
    if let Some(expected) = expected_client {
        assert_eq!(browser.mapped, expected, "XOR-MAPPED-ADDRESS");
    } else {
        let local = browser.stream.local_addr().expect("local address");
        assert_eq!(
            browser.mapped, local,
            "no header: the connection's own address"
        );
    }
    let (far_phone, far_address) = udp().await;
    let call = call(rig, "turn-tcp", browser.relay, far_address).await;
    assert_eq!(call.near_leg.ip(), browser.relay.ip(), "one host");

    // A peer that is not the engine's: refused with 403 whatever its address (RFC 8656 §9.2).
    let elsewhere: SocketAddr = "192.0.2.50:4000".parse().unwrap();
    let refused = browser.permit(elsewhere).await;
    assert_eq!(turn::error_code(&refused), Some(turn::ERROR_FORBIDDEN));

    // CreatePermission toward the engine's live near leg.
    let permitted = browser.permit(call.near_leg).await;
    assert_eq!(turn::class_of(permitted.message_type), turn::CLASS_SUCCESS);

    // An ICE-style connectivity check through a Send indication: the engine's own credentials, the
    // response (signed with the engine's password, mapped to the relayed address) comes back over
    // the TCP connection as a Data indication.
    let username = format!("{}:{CLIENT_UFRAG}", call.engine_ufrag);
    // It nominates its pair (USE-CANDIDATE, RFC 8445 §7.1.1): the only check an ICE-lite leg selects
    // its media path from (§7.3.1.5), so RTP below flows only because this one came through.
    let check = stun::client::binding_request_ice(
        &[7u8; 12],
        &username,
        call.engine_pwd.as_bytes(),
        0x7E00_00FF,
        stun::client::IceRole::Controlling(1),
        true,
    );
    browser.send_indication(call.near_leg, &check).await;
    let (peer, data) = browser.next_data().await;
    assert_eq!(peer, call.near_leg);
    let response = stun::parse(&data).expect("binding response");
    assert_eq!(response.message_type, stun::BINDING_SUCCESS);
    assert!(stun::verify_message_integrity(
        &data,
        call.engine_pwd.as_bytes()
    ));
    assert_eq!(response.xor_mapped_address(), Some(browser.relay));

    // ChannelBind to the near leg, then RTP out and back through the channel.
    let bound = browser.bind(CHANNEL, call.near_leg).await;
    assert_eq!(turn::class_of(bound.message_type), turn::CLASS_SUCCESS);
    browser.send_channel_data(&rtp(0x0A0A_0A0A)).await;
    let (data, from) = received(&far_phone).await;
    assert_eq!(data, rtp(0x0A0A_0A0A));
    assert_eq!(from, call.far_leg);
    far_phone
        .send_to(&rtp(0x0B0B_0B0B), call.far_leg)
        .await
        .expect("send");
    assert_eq!(browser.next_channel_data().await, rtp(0x0B0B_0B0B));

    // Own-media still holds: a port of the engine's host that is not a live endpoint, and the far
    // party's own socket, get nothing.
    let (bystander, bystander_address) = udp().await;
    browser.send_indication(bystander_address, &rtp(1)).await;
    browser.send_indication(far_address, &rtp(2)).await;
    assert!(silent(&bystander).await, "a bystander port was reached");
    assert!(
        silent(&far_phone).await,
        "the far party's socket was reached"
    );
    assert!(browser.quiet().await);
    assert!(
        sample(
            &rig.engine,
            "siphon_rtp_turn_refused_total{reason=\"peer_denied\"}"
        ) >= 3,
        "the 403 and both dropped packets are counted"
    );
    assert_eq!(rig.turn.allocation_count().await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_behind_a_trusted_proxy_reaches_the_engine_media_over_tcp() {
    let rig = rig(&["127.0.0.0/8"]).await;
    scenario(
        &rig,
        Some(&V2_CLIENT),
        Some("192.0.2.1:51000".parse().unwrap()),
    )
    .await;
    assert_eq!(
        sample(
            &rig.engine,
            "siphon_rtp_turn_refused_total{reason=\"proxy_protocol\"}"
        ),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_from_an_untrusted_source_reaches_the_engine_media_over_tcp_without_a_header() {
    let rig = rig(&["192.0.2.0/24"]).await;
    scenario(&rig, None, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_header_sent_by_an_untrusted_source_does_not_choose_the_client_address() {
    let rig = rig(&["192.0.2.0/24"]).await;
    let mut stream = TcpStream::connect(rig.turn_address).await.expect("connect");
    stream.write_all(&V2_CLIENT).await.expect("header");
    let request = stun::MessageBuilder::new(stun::BINDING_REQUEST, &[3u8; 12]).finish(None, false);
    stream.write_all(&request).await.expect("request");
    let mut chunk = [0u8; 64];
    let outcome = timeout(NEGATIVE, stream.read(&mut chunk)).await;
    assert!(
        matches!(outcome, Err(_) | Ok(Ok(0)) | Ok(Err(_))),
        "an answer came back: {outcome:?}"
    );
    assert_eq!(rig.turn.allocation_count().await, 0);
}
