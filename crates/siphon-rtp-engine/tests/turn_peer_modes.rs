//! The TURN peer mode (`--turn-peers`, RFC 8656 §21, docs/security-and-nat.md §11): `own-media`
//! relays only to this node's live media endpoints and refuses every other peer with 403 Forbidden
//! (RFC 8656 §9.2, §11.2); `denylist` keeps the anti-SSRF denylist.
//!
//! The client here is independent of the server under test: every STUN message is framed and parsed
//! by hand from RFC 8489 §5 and RFC 8656 §18 (header, attribute padding, XOR-PEER-ADDRESS, ERROR-CODE,
//! ChannelData), sharing only the MD5 / HMAC-SHA1 primitives, so a framing bug in the server's own
//! helpers cannot hide behind the same bug in the test.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
use siphon_rtp_engine::interface::InterfaceTable;
use siphon_rtp_engine::{sdp, ClientId, Engine};
use siphon_rtp_proto::{CmdResult, Command};
use siphon_rtp_stun::{hmac_sha1, turn};
use siphon_rtp_turn::{ClusterPeerSpec, FixedUnixClock, PeerIpPolicy, PeerMode, Turn, TurnConfig};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const REALM: &str = "siphon.test";
const SECRET: &[u8] = b"static-auth-secret";
const USER: &str = "2000000000:browser";
const CLIENT: ClientId = ClientId(1);
const SHORT: Duration = Duration::from_secs(2);
const NEGATIVE: Duration = Duration::from_millis(300);
const COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

// Message types (RFC 8489 §5, RFC 8656 §18): method bits interleaved with the class bits.
const ALLOCATE_REQUEST: u16 = 0x0003;
const ALLOCATE_SUCCESS: u16 = 0x0103;
const ALLOCATE_ERROR: u16 = 0x0113;
const CREATE_PERMISSION_REQUEST: u16 = 0x0008;
const CREATE_PERMISSION_SUCCESS: u16 = 0x0108;
const CREATE_PERMISSION_ERROR: u16 = 0x0118;
const CHANNEL_BIND_REQUEST: u16 = 0x0009;
const CHANNEL_BIND_SUCCESS: u16 = 0x0109;
const CHANNEL_BIND_ERROR: u16 = 0x0119;
const SEND_INDICATION: u16 = 0x0016;
const DATA_INDICATION: u16 = 0x0017;

// Attribute types (RFC 8489 §14, RFC 8656 §18).
const USERNAME: u16 = 0x0006;
const MESSAGE_INTEGRITY: u16 = 0x0008;
const ERROR_CODE: u16 = 0x0009;
const CHANNEL_NUMBER: u16 = 0x000C;
const XOR_PEER_ADDRESS: u16 = 0x0012;
const DATA: u16 = 0x0013;
const REALM_ATTRIBUTE: u16 = 0x0014;
const NONCE: u16 = 0x0015;
const XOR_RELAYED_ADDRESS: u16 = 0x0016;
const REQUESTED_TRANSPORT: u16 = 0x0019;

/// One attribute as it sits on the wire.
type Attribute = (u16, Vec<u8>);

/// A message parsed by hand: its type and its attributes.
struct Parsed {
    message_type: u16,
    transaction: [u8; 12],
    attributes: Vec<Attribute>,
}

impl Parsed {
    fn attribute(&self, kind: u16) -> Option<&[u8]> {
        self.attributes
            .iter()
            .find(|(candidate, _)| *candidate == kind)
            .map(|(_, value)| value.as_slice())
    }

    /// The numeric code of an ERROR-CODE attribute: class digit then number (RFC 8489 §14.8).
    fn error_code(&self) -> Option<u16> {
        let value = self.attribute(ERROR_CODE)?;
        Some(u16::from(value[2] & 0x07) * 100 + u16::from(value[3]))
    }

    fn xor_address(&self, kind: u16) -> Option<SocketAddr> {
        decode_xor_address(self.attribute(kind)?, &self.transaction)
    }
}

fn pad(length: usize) -> usize {
    (4 - length % 4) % 4
}

/// Frame a STUN message, signing it with MESSAGE-INTEGRITY when `key` is given (RFC 8489 §14.5: the
/// header length counts the integrity attribute, the HMAC covers everything before it).
fn encode(
    message_type: u16,
    transaction: [u8; 12],
    attributes: &[Attribute],
    key: Option<&[u8; 16]>,
) -> Vec<u8> {
    let mut body = Vec::new();
    for (kind, value) in attributes {
        body.extend_from_slice(&kind.to_be_bytes());
        body.extend_from_slice(&(value.len() as u16).to_be_bytes());
        body.extend_from_slice(value);
        body.extend(std::iter::repeat_n(0u8, pad(value.len())));
    }
    let signed_length = body.len() + if key.is_some() { 24 } else { 0 };
    let mut message = Vec::new();
    message.extend_from_slice(&message_type.to_be_bytes());
    message.extend_from_slice(&(signed_length as u16).to_be_bytes());
    message.extend_from_slice(&COOKIE);
    message.extend_from_slice(&transaction);
    message.extend_from_slice(&body);
    if let Some(key) = key {
        let digest = hmac_sha1(key, &message);
        message.extend_from_slice(&MESSAGE_INTEGRITY.to_be_bytes());
        message.extend_from_slice(&20u16.to_be_bytes());
        message.extend_from_slice(&digest);
    }
    message
}

fn parse(datagram: &[u8]) -> Parsed {
    assert!(datagram.len() >= 20, "shorter than a STUN header");
    assert_eq!(&datagram[4..8], &COOKIE, "magic cookie");
    let length = usize::from(u16::from_be_bytes([datagram[2], datagram[3]]));
    assert_eq!(
        datagram.len(),
        20 + length,
        "header length matches the datagram"
    );
    let mut attributes = Vec::new();
    let mut offset = 20;
    while offset < datagram.len() {
        let kind = u16::from_be_bytes([datagram[offset], datagram[offset + 1]]);
        let value_length = usize::from(u16::from_be_bytes([
            datagram[offset + 2],
            datagram[offset + 3],
        ]));
        let start = offset + 4;
        attributes.push((kind, datagram[start..start + value_length].to_vec()));
        offset = start + value_length + pad(value_length);
    }
    Parsed {
        message_type: u16::from_be_bytes([datagram[0], datagram[1]]),
        transaction: datagram[8..20].try_into().expect("transaction id"),
        attributes,
    }
}

/// XOR-PEER-ADDRESS / XOR-RELAYED-ADDRESS value (RFC 8489 §14.2).
fn encode_xor_address(address: SocketAddr, transaction: &[u8; 12]) -> Vec<u8> {
    let port = address.port() ^ 0x2112;
    let mut value = vec![0u8];
    match address.ip() {
        IpAddr::V4(ip) => {
            value.push(0x01);
            value.extend_from_slice(&port.to_be_bytes());
            value.extend(
                ip.octets()
                    .iter()
                    .zip(COOKIE)
                    .map(|(byte, mask)| byte ^ mask),
            );
        }
        IpAddr::V6(ip) => {
            value.push(0x02);
            value.extend_from_slice(&port.to_be_bytes());
            let mask: Vec<u8> = COOKIE.iter().chain(transaction.iter()).copied().collect();
            value.extend(ip.octets().iter().zip(mask).map(|(byte, mask)| byte ^ mask));
        }
    }
    value
}

fn decode_xor_address(value: &[u8], transaction: &[u8; 12]) -> Option<SocketAddr> {
    let port = u16::from_be_bytes([value[2], value[3]]) ^ 0x2112;
    match value[1] {
        0x01 => {
            let octets: [u8; 4] = std::array::from_fn(|index| value[4 + index] ^ COOKIE[index]);
            Some(SocketAddr::new(IpAddr::from(octets), port))
        }
        0x02 => {
            let mask: Vec<u8> = COOKIE.iter().chain(transaction.iter()).copied().collect();
            let octets: [u8; 16] = std::array::from_fn(|index| value[4 + index] ^ mask[index]);
            Some(SocketAddr::new(IpAddr::from(octets), port))
        }
        _ => None,
    }
}

fn channel_data(channel: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = channel.to_be_bytes().to_vec();
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

struct Rig {
    engine: Arc<Engine<UdpLoopbackDatapath>>,
    turn_address: SocketAddr,
}

/// An engine and a TURN server in `mode` over one datapath, with `policy` as the denylist.
async fn rig(mode: PeerMode, policy: PeerIpPolicy) -> Rig {
    let datapath = UdpLoopbackDatapath::new();
    let engine = Arc::new(Engine::new(datapath.clone()));
    rig_over(engine, datapath, mode, policy).await
}

/// As [`rig`], over a given engine and the datapath it runs on.
async fn rig_over(
    engine: Arc<Engine<UdpLoopbackDatapath>>,
    datapath: UdpLoopbackDatapath,
    mode: PeerMode,
    policy: PeerIpPolicy,
) -> Rig {
    rig_with_cluster(engine, datapath, mode, policy, &[]).await
}

/// As [`rig_over`], with `cluster` entries (`<IP or CIDR>[:ports]`, no media range to fall back to).
async fn rig_with_cluster(
    engine: Arc<Engine<UdpLoopbackDatapath>>,
    datapath: UdpLoopbackDatapath,
    mode: PeerMode,
    policy: PeerIpPolicy,
    cluster: &[String],
) -> Rig {
    let mut config = TurnConfig::new(REALM, SECRET);
    config.peer_mode = mode;
    config.denied_peers = policy;
    config.cluster_peers = cluster
        .iter()
        .map(|entry| {
            ClusterPeerSpec::parse(entry)
                .expect("entry")
                .resolve(None)
                .expect("ports")
        })
        .collect();
    config.own_media_endpoints = Some(engine.own_media_endpoints());
    let turn = Turn::spawn(
        Arc::new(datapath),
        config,
        Arc::new(FixedUnixClock::new(1_000)),
    )
    .expect("spawn turn");
    engine.metrics().attach_turn(turn.metrics());
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("listener");
    let turn_address = socket.local_addr().expect("address");
    tokio::spawn(async move {
        let _ = turn.serve_udp(socket).await;
    });
    Rig {
        engine,
        turn_address,
    }
}

fn peer_denied(engine: &Engine<UdpLoopbackDatapath>) -> u64 {
    let body = engine.metrics().render(Default::default(), 0);
    let series = "siphon_rtp_turn_refused_total{reason=\"peer_denied\"}";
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

/// Wait for the refusal counter to reach `expected` (a dropped datagram is counted by the actor).
async fn counted(engine: &Engine<UdpLoopbackDatapath>, expected: u64) -> u64 {
    for _ in 0..100 {
        if peer_denied(engine) == expected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    peer_denied(engine)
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

async fn received(socket: &UdpSocket) -> Vec<u8> {
    let mut buffer = [0u8; 2048];
    let (length, _) = timeout(SHORT, socket.recv_from(&mut buffer))
        .await
        .expect("datagram in time")
        .expect("recv");
    buffer[..length].to_vec()
}

/// A TURN client over UDP that frames everything itself.
struct Browser {
    socket: UdpSocket,
    server: SocketAddr,
    relay: SocketAddr,
    user: String,
    nonce: Vec<u8>,
    key: [u8; 16],
    counter: u8,
}

impl Browser {
    async fn allocate(server: SocketAddr) -> Self {
        Self::allocate_as(server, USER).await
    }

    /// An allocation made with the REST username `user` (whose id may name a call, RFC 8656 §21).
    async fn allocate_as(server: SocketAddr, user: &str) -> Self {
        let (socket, _) = udp().await;
        let password = turn::base64_encode(&hmac_sha1(SECRET, user.as_bytes()));
        let key = turn::long_term_key(user, REALM, &password);
        let mut browser = Self {
            socket,
            server,
            relay: server,
            user: user.to_string(),
            nonce: Vec::new(),
            key,
            counter: 1,
        };
        let transport = vec![(REQUESTED_TRANSPORT, vec![17, 0, 0, 0])];
        let challenge = browser
            .exchange(&encode(ALLOCATE_REQUEST, [0; 12], &transport, None))
            .await;
        assert_eq!(challenge.message_type, ALLOCATE_ERROR);
        assert_eq!(challenge.error_code(), Some(401));
        browser.nonce = challenge.attribute(NONCE).expect("nonce").to_vec();
        let response = browser.request(ALLOCATE_REQUEST, transport).await;
        assert_eq!(response.message_type, ALLOCATE_SUCCESS);
        browser.relay = response
            .xor_address(XOR_RELAYED_ADDRESS)
            .expect("relayed address");
        browser
    }

    async fn exchange(&self, request: &[u8]) -> Parsed {
        self.socket
            .send_to(request, self.server)
            .await
            .expect("send");
        parse(&received(&self.socket).await)
    }

    async fn request(&mut self, method: u16, mut attributes: Vec<Attribute>) -> Parsed {
        let transaction = [self.counter; 12];
        self.counter += 1;
        let mut all = vec![
            (USERNAME, self.user.as_bytes().to_vec()),
            (REALM_ATTRIBUTE, REALM.as_bytes().to_vec()),
            (NONCE, self.nonce.clone()),
        ];
        all.append(&mut attributes);
        self.exchange(&encode(method, transaction, &all, Some(&self.key)))
            .await
    }

    /// CreatePermission toward `peer` (RFC 8656 §9). The XOR-PEER-ADDRESS needs this request's
    /// transaction id, which is the one `request` is about to use.
    async fn permit(&mut self, peer: SocketAddr) -> Parsed {
        let transaction = [self.counter; 12];
        self.request(
            CREATE_PERMISSION_REQUEST,
            vec![(XOR_PEER_ADDRESS, encode_xor_address(peer, &transaction))],
        )
        .await
    }

    /// ChannelBind `channel` to `peer` (RFC 8656 §12).
    async fn bind(&mut self, channel: u16, peer: SocketAddr) -> Parsed {
        let transaction = [self.counter; 12];
        let mut number = channel.to_be_bytes().to_vec();
        number.extend_from_slice(&[0, 0]);
        self.request(
            CHANNEL_BIND_REQUEST,
            vec![
                (CHANNEL_NUMBER, number),
                (XOR_PEER_ADDRESS, encode_xor_address(peer, &transaction)),
            ],
        )
        .await
    }

    async fn send_indication(&self, peer: SocketAddr, payload: &[u8]) {
        let transaction = [0x55u8; 12];
        let message = encode(
            SEND_INDICATION,
            transaction,
            &[
                (XOR_PEER_ADDRESS, encode_xor_address(peer, &transaction)),
                (DATA, payload.to_vec()),
            ],
            None,
        );
        self.socket
            .send_to(&message, self.server)
            .await
            .expect("send indication");
    }

    async fn send_channel_data(&self, channel: u16, payload: &[u8]) {
        self.socket
            .send_to(&channel_data(channel, payload), self.server)
            .await
            .expect("send channel data");
    }
}

fn audio_sdp(address: SocketAddr) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
        ip = address.ip(),
        port = address.port()
    )
}

fn media_address(result: &CmdResult) -> SocketAddr {
    match result {
        CmdResult::Ok {
            sdp: Some(text), ..
        } => sdp::parse(text).expect("sdp").remote_rtp,
        other => panic!("expected Ok with sdp, got {other:?}"),
    }
}

/// A call whose near party signals `near_media` (the browser's relayed address) and whose far party
/// is `far_media`. Returns the engine's `(near_leg, far_leg)` endpoints.
async fn call(
    rig: &Rig,
    call_id: &str,
    near_media: SocketAddr,
    far_media: SocketAddr,
) -> (SocketAddr, SocketAddr) {
    call_on(rig, call_id, near_media, far_media, &[]).await
}

/// As [`call`], with the offer's `direction` pair selecting the interfaces.
async fn call_on(
    rig: &Rig,
    call_id: &str,
    near_media: SocketAddr,
    far_media: SocketAddr,
    direction: &[&str],
) -> (SocketAddr, SocketAddr) {
    call_tagged(rig, call_id, near_media, far_media, direction, None).await
}

/// As [`call_on`], bound to the TURN tag `tag` (`turn_tag` on the offer and the answer).
async fn call_tagged(
    rig: &Rig,
    call_id: &str,
    near_media: SocketAddr,
    far_media: SocketAddr,
    direction: &[&str],
    tag: Option<&str>,
) -> (SocketAddr, SocketAddr) {
    let profile = || siphon_rtp_proto::ProfileFlags {
        direction: direction.iter().map(|name| name.to_string()).collect(),
        turn_tag: tag.map(str::to_string),
        ..Default::default()
    };

    let offer = rig
        .engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: call_id.into(),
                from_tag: "a".into(),
                sdp: audio_sdp(near_media),
                association: None,
                profile: profile(),
            },
        )
        .await;
    let far_leg = media_address(&offer);
    let answer = rig
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: call_id.into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: audio_sdp(far_media),
                association: None,
                profile: profile(),
            },
        )
        .await;
    (media_address(&answer), far_leg)
}

fn rtp(ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 0x00, 0x00, 0x01, 0, 0, 0, 0];
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(b"voice");
    packet
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_media_refuses_a_public_peer_with_403_and_counts_it() {
    let rig = rig(PeerMode::OwnMedia, PeerIpPolicy::default()).await;
    let mut browser = Browser::allocate(rig.turn_address).await;
    let public: SocketAddr = "203.0.113.9:40000".parse().expect("address");

    let permission = browser.permit(public).await;
    assert_eq!(permission.message_type, CREATE_PERMISSION_ERROR);
    assert_eq!(permission.error_code(), Some(403));
    let reason = permission.attribute(ERROR_CODE).expect("error code")[4..].to_vec();
    assert_eq!(reason, b"Forbidden");
    assert_eq!(peer_denied(&rig.engine), 1);

    let binding = browser.bind(0x4001, public).await;
    assert_eq!(binding.message_type, CHANNEL_BIND_ERROR);
    assert_eq!(binding.error_code(), Some(403));
    assert_eq!(peer_denied(&rig.engine), 2);

    // The mapped spelling is the same address, and a private address nobody here serves is refused too.
    let mapped: SocketAddr = "[::ffff:203.0.113.9]:40000".parse().expect("address");
    assert_eq!(browser.permit(mapped).await.error_code(), Some(403));
    let private: SocketAddr = "10.1.2.3:40000".parse().expect("address");
    assert_eq!(browser.permit(private).await.error_code(), Some(403));
    assert_eq!(peer_denied(&rig.engine), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_media_relays_both_ways_to_a_live_endpoint_over_indications_and_a_channel() {
    let rig = rig(PeerMode::OwnMedia, PeerIpPolicy::default()).await;
    let mut browser = Browser::allocate(rig.turn_address).await;
    let (far_phone, far_address) = udp().await;
    let (near_leg, far_leg) = call(&rig, "own-media-live", browser.relay, far_address).await;

    // Permission and a Send indication toward the engine's near leg.
    assert_eq!(
        browser.permit(near_leg).await.message_type,
        CREATE_PERMISSION_SUCCESS
    );
    browser.send_indication(near_leg, &rtp(0x0A0A_0A0A)).await;
    assert_eq!(received(&far_phone).await, rtp(0x0A0A_0A0A));
    far_phone
        .send_to(&rtp(0x0B0B_0B0B), far_leg)
        .await
        .expect("send");
    let data = parse(&received(&browser.socket).await);
    assert_eq!(data.message_type, DATA_INDICATION);
    assert_eq!(data.xor_address(XOR_PEER_ADDRESS), Some(near_leg));
    assert_eq!(data.attribute(DATA), Some(&rtp(0x0B0B_0B0B)[..]));

    // The same over a bound channel.
    assert_eq!(
        browser.bind(0x4002, near_leg).await.message_type,
        CHANNEL_BIND_SUCCESS
    );
    browser.send_channel_data(0x4002, &rtp(0x0C0C_0C0C)).await;
    assert_eq!(received(&far_phone).await, rtp(0x0C0C_0C0C));
    far_phone
        .send_to(&rtp(0x0D0D_0D0D), far_leg)
        .await
        .expect("send");
    assert_eq!(
        received(&browser.socket).await,
        channel_data(0x4002, &rtp(0x0D0D_0D0D))
    );
    assert_eq!(
        peer_denied(&rig.engine),
        0,
        "nothing relayed here is a refusal"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_media_drops_a_datagram_to_a_port_of_the_engine_host_that_is_not_a_live_endpoint() {
    let rig = rig(PeerMode::OwnMedia, PeerIpPolicy::default()).await;
    let mut browser = Browser::allocate(rig.turn_address).await;
    let (far_phone, far_address) = udp().await;
    let (near_leg, _) = call(&rig, "own-media-dead-port", browser.relay, far_address).await;
    let (bystander, bystander_address) = udp().await;

    // The IP carries the engine's media, so the permission is granted (it names an IP only).
    assert_eq!(
        browser.permit(near_leg).await.message_type,
        CREATE_PERMISSION_SUCCESS
    );
    browser.send_indication(bystander_address, &rtp(1)).await;
    browser.send_indication(far_address, &rtp(2)).await;
    assert!(silent(&bystander).await, "Send indication to a dead port");
    assert!(
        silent(&far_phone).await,
        "the far party's own socket is no engine endpoint"
    );
    assert_eq!(counted(&rig.engine, 2).await, 2);

    // Nor does the bystander reach the client through the relay.
    bystander
        .send_to(&rtp(3), browser.relay)
        .await
        .expect("send");
    assert!(
        silent(&browser.socket).await,
        "peer to client from a dead port"
    );
    assert_eq!(counted(&rig.engine, 3).await, 3);

    // A bound channel toward the dead port is not an escape either: ChannelBind is refused only by
    // IP, the per-packet check drops the ChannelData.
    assert_eq!(
        browser.bind(0x4003, bystander_address).await.message_type,
        CHANNEL_BIND_SUCCESS
    );
    browser.send_channel_data(0x4003, &rtp(4)).await;
    assert!(silent(&bystander).await, "ChannelData to a dead port");
    assert_eq!(counted(&rig.engine, 4).await, 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn denylist_mode_keeps_its_behaviour() {
    // Default denylist: a loopback peer nobody serves is refused, the engine's own endpoint is not.
    let strict = rig(PeerMode::Denylist, PeerIpPolicy::default()).await;
    let mut browser = Browser::allocate(strict.turn_address).await;
    let (far_phone, far_address) = udp().await;
    let (near_leg, far_leg) = call(&strict, "denylist-own", browser.relay, far_address).await;
    let elsewhere: SocketAddr = "127.0.0.2:30000".parse().expect("address");
    assert_eq!(browser.permit(elsewhere).await.error_code(), Some(403));
    assert_eq!(
        browser.permit(near_leg).await.message_type,
        CREATE_PERMISSION_SUCCESS
    );
    browser.send_indication(near_leg, &rtp(5)).await;
    assert_eq!(received(&far_phone).await, rtp(5));
    far_phone.send_to(&rtp(6), far_leg).await.expect("send");
    assert_eq!(
        parse(&received(&browser.socket).await).message_type,
        DATA_INDICATION
    );

    // A permissive denylist stands in for the public internet on loopback: a peer that is none of
    // the engine's endpoints is reached on any port, which own-media would refuse.
    let open = rig(PeerMode::Denylist, PeerIpPolicy::permissive()).await;
    let mut browser = Browser::allocate(open.turn_address).await;
    let (stranger, stranger_address) = udp().await;
    assert_eq!(
        browser.permit(stranger_address).await.message_type,
        CREATE_PERMISSION_SUCCESS
    );
    browser.send_indication(stranger_address, &rtp(7)).await;
    assert_eq!(received(&stranger).await, rtp(7));
    assert_eq!(peer_denied(&open.engine), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_stranger_is_refused_in_own_media_mode() {
    let rig = rig(PeerMode::OwnMedia, PeerIpPolicy::permissive()).await;
    let mut browser = Browser::allocate(rig.turn_address).await;
    let (_far_phone, far_address) = udp().await;
    call(&rig, "own-media-stranger", browser.relay, far_address).await;
    let (stranger, stranger_address) = udp().await;
    // The stranger shares the engine host's IP, so the permission is granted; the per-packet check on
    // its port is what refuses.
    assert_eq!(
        browser.permit(stranger_address).await.message_type,
        CREATE_PERMISSION_SUCCESS
    );
    browser.send_indication(stranger_address, &rtp(8)).await;
    assert!(silent(&stranger).await);
    assert_eq!(counted(&rig.engine, 1).await, 1);
}

/// An engine whose media sockets bind the wildcard address and advertise loopback (the shape of a
/// deployment that binds `0.0.0.0` and tells peers its public address), with TURN in own-media mode.
async fn wildcard_rig() -> Rig {
    let datapath = UdpLoopbackDatapath::with_bind_ip(IpAddr::from([0, 0, 0, 0]));
    let engine = Arc::new(
        Engine::new(datapath.clone()).with_interfaces(InterfaceTable::single(
            IpAddr::from([0, 0, 0, 0]),
            Some(IpAddr::from([127, 0, 0, 1])),
        )),
    );
    rig_over(
        engine,
        datapath,
        PeerMode::OwnMedia,
        PeerIpPolicy::default(),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_media_relays_to_a_wildcard_bound_endpoint_on_its_advertised_address() {
    let rig = wildcard_rig().await;
    let mut browser = Browser::allocate(rig.turn_address).await;
    let (far_phone, far_address) = udp().await;
    // The relay socket binds the wildcard too; the browser's packets reach the engine from loopback.
    let relayed_from = SocketAddr::from(([127, 0, 0, 1], browser.relay.port()));
    let (near_leg, far_leg) = call(&rig, "own-media-wildcard", relayed_from, far_address).await;
    assert_eq!(
        near_leg.ip(),
        IpAddr::from([127, 0, 0, 1]),
        "the engine advertises the configured address, not the wildcard"
    );

    // The advertised address is the engine's own media: permitted and relayed both ways.
    assert_eq!(
        browser.permit(near_leg).await.message_type,
        CREATE_PERMISSION_SUCCESS
    );
    browser.send_indication(near_leg, &rtp(0x0E0E_0E0E)).await;
    assert_eq!(received(&far_phone).await, rtp(0x0E0E_0E0E));
    far_phone
        .send_to(&rtp(0x0F0F_0F0F), far_leg)
        .await
        .expect("send");
    let data = parse(&received(&browser.socket).await);
    assert_eq!(data.message_type, DATA_INDICATION);
    assert_eq!(data.attribute(DATA), Some(&rtp(0x0F0F_0F0F)[..]));

    // A port on that address that is no live endpoint is dropped and counted.
    let (bystander, bystander_address) = udp().await;
    browser.send_indication(bystander_address, &rtp(1)).await;
    assert!(
        silent(&bystander).await,
        "a dead port on the advertised address"
    );
    assert_eq!(counted(&rig.engine, 1).await, 1);

    // A public peer is still refused.
    let public: SocketAddr = "203.0.113.9:40000".parse().expect("address");
    assert_eq!(browser.permit(public).await.error_code(), Some(403));
    assert_eq!(counted(&rig.engine, 2).await, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_endpoint_is_own_media_only_on_its_own_interfaces_advertised_address() {
    use siphon_rtp_engine::interface::InterfaceEntry;
    // Two interfaces share the wildcard bind and advertise different addresses (as two hosts behind
    // one NAT address with port forwarding would). A call on `a` makes only a's address own media.
    let wildcard = IpAddr::from([0, 0, 0, 0]);
    let table = InterfaceTable::from_entries(
        vec![
            InterfaceEntry::new("a", wildcard, Some(IpAddr::from([127, 0, 0, 1]))),
            InterfaceEntry::new("b", wildcard, Some(IpAddr::from([127, 0, 0, 2]))),
        ],
        Some("a"),
    )
    .expect("table");
    let datapath = UdpLoopbackDatapath::with_bind_ip(wildcard);
    let engine = Arc::new(Engine::new(datapath.clone()).with_interfaces(table));
    let rig = rig_over(
        engine,
        datapath,
        PeerMode::OwnMedia,
        PeerIpPolicy::default(),
    )
    .await;
    let mut browser = Browser::allocate(rig.turn_address).await;
    let (_far_phone, far_address) = udp().await;
    let relayed_from = SocketAddr::from(([127, 0, 0, 1], browser.relay.port()));
    let (near_leg, _) = call_on(
        &rig,
        "own-interface",
        relayed_from,
        far_address,
        &["a", "a"],
    )
    .await;
    assert_eq!(near_leg.ip(), IpAddr::from([127, 0, 0, 1]));

    assert_eq!(
        browser.permit(near_leg).await.message_type,
        CREATE_PERMISSION_SUCCESS
    );
    let other_interface = SocketAddr::new(IpAddr::from([127, 0, 0, 2]), near_leg.port());
    assert_eq!(
        browser.permit(other_interface).await.error_code(),
        Some(403)
    );
    assert_eq!(peer_denied(&rig.engine), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_concrete_bind_behind_nat_is_own_media_on_its_advertised_address_too() {
    let bound = IpAddr::from([127, 0, 0, 1]);
    let datapath = UdpLoopbackDatapath::with_bind_ip(bound);
    let engine = Arc::new(
        Engine::new(datapath.clone()).with_interfaces(InterfaceTable::single(
            bound,
            Some(IpAddr::from([127, 0, 0, 2])),
        )),
    );
    let rig = rig_over(
        engine,
        datapath,
        PeerMode::OwnMedia,
        PeerIpPolicy::default(),
    )
    .await;
    let mut browser = Browser::allocate(rig.turn_address).await;
    let (_far_phone, far_address) = udp().await;
    let (advertised_leg, _) = call(&rig, "behind-nat", browser.relay, far_address).await;
    assert_eq!(advertised_leg.ip(), IpAddr::from([127, 0, 0, 2]));
    let bound_leg = SocketAddr::new(bound, advertised_leg.port());
    for peer in [advertised_leg, bound_leg] {
        assert_eq!(
            browser.permit(peer).await.message_type,
            CREATE_PERMISSION_SUCCESS,
            "{peer}"
        );
    }
    let public: SocketAddr = "203.0.113.9:40000".parse().expect("address");
    assert_eq!(browser.permit(public).await.error_code(), Some(403));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wildcard_bind_with_no_advertised_address_offers_the_wildcard_and_is_not_own_media() {
    // With no advertised address the engine hands out the bound address itself, and for a wildcard
    // bind that is 0.0.0.0, which no peer can send to. There is no concrete address for the
    // registry to hold, so no peer is permitted toward it (RFC 8656 §21).
    let datapath = UdpLoopbackDatapath::with_bind_ip(IpAddr::from([0, 0, 0, 0]));
    let engine = Arc::new(
        Engine::new(datapath.clone())
            .with_interfaces(InterfaceTable::single(IpAddr::from([0, 0, 0, 0]), None)),
    );
    let rig = rig_over(
        engine,
        datapath,
        PeerMode::OwnMedia,
        PeerIpPolicy::default(),
    )
    .await;
    let mut browser = Browser::allocate(rig.turn_address).await;
    let (_far_phone, far_address) = udp().await;
    let relayed_from = SocketAddr::from(([127, 0, 0, 1], browser.relay.port()));
    let (near_leg, _) = call(&rig, "wildcard-unadvertised", relayed_from, far_address).await;
    assert!(near_leg.ip().is_unspecified(), "advertised: {near_leg}");
    let loopback = SocketAddr::new(IpAddr::from([127, 0, 0, 1]), near_leg.port());
    assert_eq!(browser.permit(loopback).await.error_code(), Some(403));
    assert_eq!(browser.permit(near_leg).await.error_code(), Some(403));
}

/// The value of the unlabelled-by-test series `series` (a full `name{labels}` prefix).
fn series_value(engine: &Engine<UdpLoopbackDatapath>, series: &str) -> u64 {
    let body = engine.metrics().render(Default::default(), 0);
    body.lines()
        .find(|line| line.starts_with(series))
        .unwrap_or_else(|| panic!("no {series} in:\n{body}"))
        .rsplit(' ')
        .next()
        .expect("value")
        .parse()
        .expect("number")
}

/// `series` once it reaches `expected`, or its value after about a second. The relay counts a
/// packet only after its send succeeded, so the receiver can hold the packet before the count lands.
async fn settled_series(engine: &Engine<UdpLoopbackDatapath>, series: &str, expected: u64) -> u64 {
    for _ in 0..100 {
        if series_value(engine, series) == expected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    series_value(engine, series)
}

/// A UDP socket on `127.0.0.2`, the stand-in for another cluster node's media.
async fn cluster_node() -> (UdpSocket, SocketAddr) {
    let socket = UdpSocket::bind(("127.0.0.2", 0)).await.expect("bind");
    let address = socket.local_addr().expect("address");
    (socket, address)
}

async fn cluster_rig(entries: &[String]) -> Rig {
    let datapath = UdpLoopbackDatapath::new();
    let engine = Arc::new(Engine::new(datapath.clone()));
    rig_with_cluster(
        engine,
        datapath,
        PeerMode::OwnMedia,
        PeerIpPolicy::default(),
        entries,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cluster_peer_in_range_is_reached_both_ways_over_indications_and_a_channel() {
    let (node, node_address) = cluster_node().await;
    let entry = format!("127.0.0.2:{port}-{port}", port = node_address.port());
    let rig = cluster_rig(&[entry]).await;
    let mut browser = Browser::allocate(rig.turn_address).await;

    let permission = browser.permit(node_address).await;
    assert_eq!(permission.message_type, CREATE_PERMISSION_SUCCESS);
    browser.send_indication(node_address, &rtp(0x11)).await;
    assert_eq!(received(&node).await, rtp(0x11));
    node.send_to(&rtp(0x12), browser.relay).await.expect("send");
    let data = parse(&received(&browser.socket).await);
    assert_eq!(data.message_type, DATA_INDICATION);
    assert_eq!(data.xor_address(XOR_PEER_ADDRESS), Some(node_address));
    assert_eq!(data.attribute(DATA), Some(&rtp(0x12)[..]));

    assert_eq!(
        browser.bind(0x4010, node_address).await.message_type,
        CHANNEL_BIND_SUCCESS
    );
    browser.send_channel_data(0x4010, &rtp(0x13)).await;
    assert_eq!(received(&node).await, rtp(0x13));
    node.send_to(&rtp(0x14), browser.relay).await.expect("send");
    assert_eq!(
        received(&browser.socket).await,
        channel_data(0x4010, &rtp(0x14))
    );
    assert_eq!(peer_denied(&rig.engine), 0);
    assert_eq!(
        settled_series(
            &rig.engine,
            "siphon_rtp_turn_cluster_relayed_packets_total{direction=\"to_peer\"}",
            2
        )
        .await,
        2
    );
    assert_eq!(
        settled_series(
            &rig.engine,
            "siphon_rtp_turn_cluster_relayed_packets_total{direction=\"to_client\"}",
            2
        )
        .await,
        2
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cluster_ip_on_a_port_outside_its_range_is_dropped_and_counted() {
    let (node, node_address) = cluster_node().await;
    let (stray, stray_address) = cluster_node().await;
    assert_ne!(node_address.port(), stray_address.port());
    let entry = format!("127.0.0.2:{port}-{port}", port = node_address.port());
    let rig = cluster_rig(&[entry]).await;
    let mut browser = Browser::allocate(rig.turn_address).await;

    // The permission is IP-only, so it is granted; the per-packet range check refuses the port.
    assert_eq!(
        browser.permit(stray_address).await.message_type,
        CREATE_PERMISSION_SUCCESS
    );
    browser.send_indication(stray_address, &rtp(0x21)).await;
    assert!(silent(&stray).await, "Send indication out of range");
    assert_eq!(counted(&rig.engine, 1).await, 1);
    stray
        .send_to(&rtp(0x22), browser.relay)
        .await
        .expect("send");
    assert!(silent(&browser.socket).await, "peer to client out of range");
    assert_eq!(counted(&rig.engine, 2).await, 2);
    assert_eq!(
        browser.bind(0x4011, stray_address).await.message_type,
        CHANNEL_BIND_SUCCESS
    );
    browser.send_channel_data(0x4011, &rtp(0x23)).await;
    assert!(silent(&stray).await, "ChannelData out of range");
    assert_eq!(counted(&rig.engine, 3).await, 3);
    // The in-range port of the same host still works, and nothing was counted as cluster traffic.
    browser.send_indication(node_address, &rtp(0x24)).await;
    assert_eq!(received(&node).await, rtp(0x24));
    assert_eq!(
        series_value(
            &rig.engine,
            "siphon_rtp_turn_cluster_relayed_packets_total{direction=\"to_client\"}"
        ),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_in_no_cluster_entry_still_gets_403() {
    let (_node, node_address) = cluster_node().await;
    let entry = format!("127.0.0.2:{port}-{port}", port = node_address.port());
    let rig = cluster_rig(&[entry]).await;
    let mut browser = Browser::allocate(rig.turn_address).await;
    let unlisted: SocketAddr = "127.0.0.3:40000".parse().expect("address");
    let public: SocketAddr = "203.0.113.9:40000".parse().expect("address");
    assert_eq!(browser.permit(unlisted).await.error_code(), Some(403));
    assert_eq!(browser.permit(public).await.error_code(), Some(403));
    assert_eq!(browser.bind(0x4012, unlisted).await.error_code(), Some(403));
    assert_eq!(peer_denied(&rig.engine), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_own_live_endpoint_still_works_beside_a_cluster_list() {
    let (_node, node_address) = cluster_node().await;
    let entry = format!("127.0.0.2:{port}-{port}", port = node_address.port());
    let rig = cluster_rig(&[entry]).await;
    let mut browser = Browser::allocate(rig.turn_address).await;
    let (far_phone, far_address) = udp().await;
    let (near_leg, _) = call(&rig, "cluster-own", browser.relay, far_address).await;
    assert_eq!(
        browser.permit(near_leg).await.message_type,
        CREATE_PERMISSION_SUCCESS
    );
    browser.send_indication(near_leg, &rtp(0x31)).await;
    assert_eq!(received(&far_phone).await, rtp(0x31));
    assert_eq!(
        series_value(
            &rig.engine,
            "siphon_rtp_turn_cluster_relayed_packets_total{direction=\"to_peer\"}"
        ),
        0,
        "own media is not cluster traffic"
    );
}

// ---------------------------------------------------------------------------------------------
// A credential bound to one call (`turn_tag`, RFC 8656 §21, docs/security-and-nat.md §11).
// ---------------------------------------------------------------------------------------------

/// The REST username a controller mints for the call tagged `tag`: `<expiry>:tag.<tag>`.
fn tagged_user(tag: &str) -> String {
    format!("2000000000:tag.{tag}")
}

/// Two interfaces on loopback (`a` is 127.0.0.1, `b` is 127.0.0.2), as a node with two media
/// addresses, with TURN in own-media mode.
async fn two_interface_rig() -> Rig {
    use siphon_rtp_engine::interface::InterfaceEntry;
    let wildcard = IpAddr::from([0, 0, 0, 0]);
    let table = InterfaceTable::from_entries(
        vec![
            InterfaceEntry::new("a", wildcard, Some(IpAddr::from([127, 0, 0, 1]))),
            InterfaceEntry::new("b", wildcard, Some(IpAddr::from([127, 0, 0, 2]))),
        ],
        Some("a"),
    )
    .expect("table");
    let datapath = UdpLoopbackDatapath::with_bind_ip(wildcard);
    // A retired tag stays taken for 30 logical seconds, short enough for a test to run it out.
    let engine = Arc::new(
        Engine::new(datapath.clone())
            .with_interfaces(table)
            .with_turn_tag_retention_secs(30),
    );
    rig_over(
        engine,
        datapath,
        PeerMode::OwnMedia,
        PeerIpPolicy::default(),
    )
    .await
}

/// Three calls on one engine, each with its own TURN tag: `call-a` and `call-b` on interface `a`
/// (one IP), `call-c` on interface `b` (another IP). A credential is bound to a call only when its
/// tag is registered at Allocate, so the calls come first and the browser allocates after them;
/// [`Calls::point_at`] then makes the browser's relay the near party of a call.
struct Calls {
    _near_phones: Vec<UdpSocket>,
    near_a: SocketAddr,
    far_a_leg: SocketAddr,
    far_a_phone: UdpSocket,
    far_a: SocketAddr,
    near_b: SocketAddr,
    far_b_leg: SocketAddr,
    far_b_phone: UdpSocket,
    far_b: SocketAddr,
    near_c: SocketAddr,
    far_c_phone: UdpSocket,
}

async fn three_calls(rig: &Rig) -> Calls {
    let (near_a_phone, near_a_phone_address) = udp().await;
    let (far_a_phone, far_a) = udp().await;
    let (near_a, far_a_leg) = call_tagged(
        rig,
        "call-a-id",
        near_a_phone_address,
        far_a,
        &["a", "a"],
        Some("call-a"),
    )
    .await;
    let (near_b_phone, near_b_phone_address) = udp().await;
    let (far_b_phone, far_b) = udp().await;
    let (near_b, far_b_leg) = call_tagged(
        rig,
        "call-b-id",
        near_b_phone_address,
        far_b,
        &["a", "a"],
        Some("call-b"),
    )
    .await;
    let (near_c_phone, near_c_phone_address) = udp().await;
    let (far_c_phone, far_c) = udp().await;
    let (near_c, _) = call_tagged(
        rig,
        "call-c-id",
        near_c_phone_address,
        far_c,
        &["b", "b"],
        Some("call-c"),
    )
    .await;
    assert_eq!(near_a.ip(), IpAddr::from([127, 0, 0, 1]));
    assert_eq!(near_b.ip(), IpAddr::from([127, 0, 0, 1]));
    assert_eq!(near_c.ip(), IpAddr::from([127, 0, 0, 2]));
    Calls {
        _near_phones: vec![near_a_phone, near_b_phone, near_c_phone],
        near_a,
        far_a_leg,
        far_a_phone,
        far_a,
        near_b,
        far_b_leg,
        far_b_phone,
        far_b,
        near_c,
        far_c_phone,
    }
}

impl Calls {
    /// Re-offer `call_id` with `relay` (a browser's relayed address) as its near party, on the ports
    /// the call already has, and complete the exchange with the far party's answer (which is what
    /// re-wires the media path, RFC 3264 §8). The tag rides both, as a controller would send it.
    async fn point_at(rig: &Rig, call_id: &str, tag: &str, relay: SocketAddr, far: SocketAddr) {
        let relayed_from = SocketAddr::from(([127, 0, 0, 1], relay.port()));
        let profile = || siphon_rtp_proto::ProfileFlags {
            direction: vec!["a".into(), "a".into()],
            turn_tag: Some(tag.to_string()),
            ..Default::default()
        };
        let reoffered = rig
            .engine
            .handle(
                CLIENT,
                Command::Reoffer {
                    call_id: call_id.into(),
                    from_tag: "a".into(),
                    sdp: audio_sdp(relayed_from),
                    profile: profile(),
                },
            )
            .await;
        assert!(matches!(reoffered, CmdResult::Ok { .. }), "{reoffered:?}");
        let answered = rig
            .engine
            .handle(
                CLIENT,
                Command::Answer {
                    call_id: call_id.into(),
                    from_tag: "a".into(),
                    to_tag: "b".into(),
                    sdp: audio_sdp(far),
                    association: None,
                    profile: profile(),
                },
            )
            .await;
        assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_credential_tagged_for_one_call_reaches_that_calls_endpoints_and_no_other() {
    let rig = two_interface_rig().await;
    let calls = three_calls(&rig).await;
    let mut browser = Browser::allocate_as(rig.turn_address, &tagged_user("call-a")).await;
    // Call A sends toward the browser's relay. The re-offer keeps the call's ports and its tag.
    Calls::point_at(&rig, "call-a-id", "call-a", browser.relay, calls.far_a).await;

    // Call A: permission, a Send indication and a channel, both ways.
    assert_eq!(
        browser.permit(calls.near_a).await.message_type,
        CREATE_PERMISSION_SUCCESS
    );
    browser.send_indication(calls.near_a, &rtp(0xA1)).await;
    assert_eq!(received(&calls.far_a_phone).await, rtp(0xA1));
    calls
        .far_a_phone
        .send_to(&rtp(0xA2), calls.far_a_leg)
        .await
        .expect("send");
    let data = parse(&received(&browser.socket).await);
    assert_eq!(data.message_type, DATA_INDICATION);
    assert_eq!(data.xor_address(XOR_PEER_ADDRESS), Some(calls.near_a));
    assert_eq!(data.attribute(DATA), Some(&rtp(0xA2)[..]));
    assert_eq!(
        browser.bind(0x4010, calls.near_a).await.message_type,
        CHANNEL_BIND_SUCCESS
    );
    browser.send_channel_data(0x4010, &rtp(0xA3)).await;
    assert_eq!(received(&calls.far_a_phone).await, rtp(0xA3));
    assert_eq!(peer_denied(&rig.engine), 0);

    // Call C is on an IP that hosts none of call A's media: 403 at CreatePermission and ChannelBind
    // (RFC 8656 §9.2, §11.2), where a node-wide credential would have been let through.
    let permission = browser.permit(calls.near_c).await;
    assert_eq!(permission.message_type, CREATE_PERMISSION_ERROR);
    assert_eq!(permission.error_code(), Some(403));
    assert_eq!(peer_denied(&rig.engine), 1);
    let binding = browser.bind(0x4011, calls.near_c).await;
    assert_eq!(binding.message_type, CHANNEL_BIND_ERROR);
    assert_eq!(binding.error_code(), Some(403));
    assert_eq!(peer_denied(&rig.engine), 2);
    assert!(silent(&calls.far_c_phone).await);

    // Call B shares call A's IP, so the permission (IP only, RFC 8656 §9) is granted; its port is
    // what the per-packet check refuses, in both directions.
    assert_eq!(
        browser.permit(calls.near_b).await.message_type,
        CREATE_PERMISSION_SUCCESS
    );
    browser.send_indication(calls.near_b, &rtp(0xB1)).await;
    assert!(
        silent(&calls.far_b_phone).await,
        "Send indication toward call B"
    );
    assert_eq!(counted(&rig.engine, 3).await, 3);
    assert_eq!(
        browser.bind(0x4012, calls.near_b).await.message_type,
        CHANNEL_BIND_SUCCESS
    );
    browser.send_channel_data(0x4012, &rtp(0xB2)).await;
    assert!(
        silent(&calls.far_b_phone).await,
        "ChannelData toward call B"
    );
    assert_eq!(counted(&rig.engine, 4).await, 4);
    // Call B's media, arriving at a call-A client's relay from B's own port, is dropped. A second
    // allocation made with the same credential is that relay; B is pointed at it.
    let mut second = Browser::allocate_as(rig.turn_address, &tagged_user("call-a")).await;
    assert_eq!(
        second.permit(calls.near_b).await.message_type,
        CREATE_PERMISSION_SUCCESS
    );
    Calls::point_at(&rig, "call-b-id", "call-b", second.relay, calls.far_b).await;
    calls
        .far_b_phone
        .send_to(&rtp(0xB3), calls.far_b_leg)
        .await
        .expect("send");
    assert!(
        silent(&second.socket).await,
        "call B toward a call A client"
    );
    assert_eq!(counted(&rig.engine, 5).await, 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn once_its_call_is_deleted_a_tagged_allocation_relays_nothing() {
    let rig = two_interface_rig().await;
    let calls = three_calls(&rig).await;
    let mut browser = Browser::allocate_as(rig.turn_address, &tagged_user("call-a")).await;
    assert_eq!(
        browser.permit(calls.near_a).await.message_type,
        CREATE_PERMISSION_SUCCESS
    );
    assert_eq!(
        browser.bind(0x4020, calls.near_a).await.message_type,
        CHANNEL_BIND_SUCCESS
    );
    browser.send_indication(calls.near_a, &rtp(1)).await;
    assert_eq!(received(&calls.far_a_phone).await, rtp(1));

    let deleted = rig
        .engine
        .handle(
            CLIENT,
            Command::Delete {
                call_id: "call-a-id".into(),
                from_tag: "a".into(),
                to_tag: None,
            },
        )
        .await;
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");

    // Nothing in either direction, and no fall-back to the node's other calls: the permission it
    // already holds names an IP that still hosts call B, and call B's port is still refused.
    browser.send_indication(calls.near_a, &rtp(2)).await;
    browser.send_channel_data(0x4020, &rtp(3)).await;
    browser.send_indication(calls.near_b, &rtp(4)).await;
    assert!(silent(&calls.far_a_phone).await);
    assert!(silent(&calls.far_b_phone).await);
    assert_eq!(counted(&rig.engine, 3).await, 3);
    assert_eq!(
        browser.permit(calls.near_b).await.error_code(),
        Some(403),
        "an ended call's tag is bound to the empty set, never node-wide"
    );
    assert_eq!(counted(&rig.engine, 4).await, 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_untagged_credential_still_reaches_every_call_on_the_node() {
    let rig = two_interface_rig().await;
    // `USER` carries the id `browser`, which names no call: the compatibility path.
    let calls = three_calls(&rig).await;
    let mut browser = Browser::allocate(rig.turn_address).await;
    for near in [calls.near_a, calls.near_b, calls.near_c] {
        assert_eq!(
            browser.permit(near).await.message_type,
            CREATE_PERMISSION_SUCCESS,
            "{near}"
        );
    }
    browser.send_indication(calls.near_a, &rtp(0xA1)).await;
    assert_eq!(received(&calls.far_a_phone).await, rtp(0xA1));
    browser.send_indication(calls.near_b, &rtp(0xB1)).await;
    assert_eq!(received(&calls.far_b_phone).await, rtp(0xB1));
    browser.send_indication(calls.near_c, &rtp(0xC1)).await;
    assert_eq!(received(&calls.far_c_phone).await, rtp(0xC1));
    assert_eq!(peer_denied(&rig.engine), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tagged_allocation_made_before_the_call_exists_reaches_only_that_call_once_it_registers()
{
    let rig = two_interface_rig().await;
    // The browser gathers before it offers: its credential allocates while the tag is unregistered.
    let mut early = Browser::allocate_as(rig.turn_address, &tagged_user("call-a")).await;
    let calls = three_calls(&rig).await;
    // The calls registered their tags after the Allocate; the allocation is bound all the same.
    assert_eq!(
        early.permit(calls.near_a).await.message_type,
        CREATE_PERMISSION_SUCCESS
    );
    early.send_indication(calls.near_a, &rtp(0xA1)).await;
    assert_eq!(received(&calls.far_a_phone).await, rtp(0xA1));
    assert_eq!(early.permit(calls.near_c).await.error_code(), Some(403));
    early.send_indication(calls.near_b, &rtp(0xB1)).await;
    assert!(silent(&calls.far_b_phone).await);
    assert_eq!(counted(&rig.engine, 2).await, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tagged_allocation_for_an_unregistered_tag_is_refused_403_not_node_wide() {
    let rig = two_interface_rig().await;
    let mut early = Browser::allocate_as(rig.turn_address, &tagged_user("call-a")).await;
    let (_far_phone, far_address) = udp().await;
    let (_near_phone, near_address) = udp().await;
    // A call that exists, but under another tag.
    let (near, _) = call_tagged(
        &rig,
        "other-id",
        near_address,
        far_address,
        &["a", "a"],
        Some("other"),
    )
    .await;
    assert_eq!(early.permit(near).await.error_code(), Some(403));
    assert_eq!(early.bind(0x4030, near).await.error_code(), Some(403));
    assert_eq!(peer_denied(&rig.engine), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allocations_are_counted_by_binding_in_the_metrics() {
    let rig = two_interface_rig().await;
    let _early = Browser::allocate_as(rig.turn_address, &tagged_user("call-a")).await;
    let _calls = three_calls(&rig).await;
    let _bound = Browser::allocate_as(rig.turn_address, &tagged_user("call-a")).await;
    let _node = Browser::allocate(rig.turn_address).await;
    // Both tagged allocations are call-bound, the one made before the calls existed included.
    assert_eq!(
        series_value(
            &rig.engine,
            "siphon_rtp_turn_allocations_total{binding=\"call\"}"
        ),
        2
    );
    assert_eq!(
        series_value(
            &rig.engine,
            "siphon_rtp_turn_allocations_total{binding=\"node\"}"
        ),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tag_reused_by_another_call_is_refused_and_no_credential_of_the_first_call_reaches_it() {
    let rig = two_interface_rig().await;
    let calls = three_calls(&rig).await;
    // Call A's credential allocates and uses the call (which pins its generation).
    let mut old = Browser::allocate_as(rig.turn_address, &tagged_user("call-a")).await;
    assert_eq!(
        old.permit(calls.near_a).await.message_type,
        CREATE_PERMISSION_SUCCESS
    );
    let deleted = rig
        .engine
        .handle(
            CLIENT,
            Command::Delete {
                call_id: "call-a-id".into(),
                from_tag: "a".into(),
                to_tag: None,
            },
        )
        .await;
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");

    // Another call tries to take the tag inside the window: refused, and not created.
    let (_d_near, d_near_address) = udp().await;
    let (_d_far, d_far_address) = udp().await;
    let reuse = |tag: &str| Command::Offer {
        call_id: "call-d-id".into(),
        from_tag: "a".into(),
        sdp: audio_sdp(d_near_address),
        association: None,
        profile: siphon_rtp_proto::ProfileFlags {
            direction: vec!["a".into(), "a".into()],
            turn_tag: Some(tag.to_string()),
            ..Default::default()
        },
    };
    match rig.engine.handle(CLIENT, reuse("call-a")).await {
        CmdResult::Error { reason } => assert!(reason.contains("turn-tag-in-use"), "{reason}"),
        other => panic!("expected turn-tag-in-use, got {other:?}"),
    }
    // A fresh allocation from A's credential reaches nothing of any call, B and C included.
    let mut fresh = Browser::allocate_as(rig.turn_address, &tagged_user("call-a")).await;
    for near in [calls.near_b, calls.near_c] {
        assert_eq!(fresh.permit(near).await.error_code(), Some(403), "{near}");
    }

    // The window runs out on the logical clock: the tag is free, and the new call takes it.
    rig.engine.datapath().advance_clock(31);
    rig.engine.prune_turn_tags();
    let (near_d, _) = call_tagged(
        &rig,
        "call-d-id",
        d_near_address,
        d_far_address,
        &["a", "a"],
        Some("call-a"),
    )
    .await;
    // The allocation that used call A is pinned to call A: it reaches nothing of call D.
    assert_eq!(old.permit(near_d).await.error_code(), Some(403));
    old.send_indication(near_d, &rtp(0xD1)).await;
    assert!(silent(&_d_far).await);
}
