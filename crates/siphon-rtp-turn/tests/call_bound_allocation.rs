//! A TURN allocation bound to one call (RFC 8656 §21, docs/security-and-nat.md §11): a credential
//! whose REST username id names a live call reaches that call's media endpoints and no other, and a
//! credential that names no call keeps the node-wide own-media behaviour.
//!
//! The binding is decided once, at Allocate, and stored on the allocation; every CreatePermission,
//! ChannelBind and relayed packet is then judged against the call's endpoints as the host reports
//! them at that moment.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
use siphon_rtp_stun::{self as stun, turn};
use siphon_rtp_turn::{
    AllocationBinding, ClusterPeerSpec, FixedUnixClock, OwnMediaEndpoints, PeerMode, RefusalReason,
    Turn, TurnConfig, TurnMetrics,
};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const REALM: &str = "siphon.test";
const SECRET: &[u8] = b"static-auth-secret";
const SHORT: Duration = Duration::from_secs(2);
const NEGATIVE: Duration = Duration::from_millis(250);

/// A host with live endpoints and calls that own some of them; a test edits both while the server runs.
#[derive(Default)]
struct FakeHost {
    live: Mutex<HashSet<SocketAddr>>,
    /// tag -> (generation, the call's endpoints)
    calls: Mutex<HashMap<String, (u64, HashSet<SocketAddr>)>>,
}

impl FakeHost {
    fn set_live(&self, endpoint: SocketAddr) {
        self.live.lock().expect("lock").insert(endpoint);
    }

    fn bind_call(&self, tag: &str, generation: u64, endpoints: &[SocketAddr]) {
        self.calls.lock().expect("lock").insert(
            tag.to_string(),
            (generation, endpoints.iter().copied().collect()),
        );
    }

    /// The call ended but the tag is still registered, with nothing left in it.
    fn empty_call(&self, tag: &str) {
        if let Some((_, endpoints)) = self.calls.lock().expect("lock").get_mut(tag) {
            endpoints.clear();
        }
    }

    fn remove_call(&self, tag: &str) {
        self.calls.lock().expect("lock").remove(tag);
    }
}

impl OwnMediaEndpoints for FakeHost {
    fn hosts_media_on(&self, ip: IpAddr) -> bool {
        self.live
            .lock()
            .expect("lock")
            .iter()
            .any(|endpoint| endpoint.ip() == ip)
    }

    fn is_live_media_endpoint(&self, endpoint: SocketAddr) -> bool {
        self.live.lock().expect("lock").contains(&endpoint)
    }

    fn call_binding(&self, tag: &str) -> Option<u64> {
        self.calls
            .lock()
            .expect("lock")
            .get(tag)
            .map(|(generation, _)| *generation)
    }

    fn call_hosts_media_on(&self, tag: &str, generation: u64, ip: IpAddr) -> bool {
        self.calls
            .lock()
            .expect("lock")
            .get(tag)
            .is_some_and(|(current, endpoints)| {
                *current == generation && endpoints.iter().any(|endpoint| endpoint.ip() == ip)
            })
    }

    fn is_call_media_endpoint(&self, tag: &str, generation: u64, endpoint: SocketAddr) -> bool {
        self.calls
            .lock()
            .expect("lock")
            .get(tag)
            .is_some_and(|(current, endpoints)| {
                *current == generation && endpoints.contains(&endpoint)
            })
    }
}

struct Server {
    addr: SocketAddr,
    host: Arc<FakeHost>,
    metrics: Arc<TurnMetrics>,
}

async fn start(mutate: impl FnOnce(&mut TurnConfig)) -> Server {
    let host = Arc::new(FakeHost::default());
    let mut config = TurnConfig::new(REALM, SECRET);
    config.peer_mode = PeerMode::OwnMedia;
    config.own_media_endpoints = Some(host.clone());
    mutate(&mut config);
    let turn = Turn::spawn(
        Arc::new(UdpLoopbackDatapath::new()),
        config,
        Arc::new(FixedUnixClock::new(1_000)),
    )
    .expect("spawn turn");
    let metrics = turn.metrics();
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("listener");
    let addr = socket.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = turn.serve_udp(socket).await;
    });
    Server {
        addr,
        host,
        metrics,
    }
}

async fn udp_on(ip: &str) -> (UdpSocket, SocketAddr) {
    let socket = UdpSocket::bind((ip, 0)).await.expect("bind");
    let addr = socket.local_addr().expect("addr");
    (socket, addr)
}

async fn exchange(socket: &UdpSocket, server: SocketAddr, request: &[u8]) -> stun::StunMessage {
    socket.send_to(request, server).await.expect("send");
    let mut buffer = [0u8; 2048];
    let (len, _) = timeout(SHORT, socket.recv_from(&mut buffer))
        .await
        .expect("response")
        .expect("recv");
    stun::parse(&buffer[..len]).expect("parse")
}

async fn silent(socket: &UdpSocket) -> bool {
    let mut buffer = [0u8; 2048];
    timeout(NEGATIVE, socket.recv_from(&mut buffer))
        .await
        .is_err()
}

async fn received(socket: &UdpSocket) -> Vec<u8> {
    let mut buffer = [0u8; 2048];
    let (len, _) = timeout(SHORT, socket.recv_from(&mut buffer))
        .await
        .expect("datagram")
        .expect("recv");
    buffer[..len].to_vec()
}

struct Session {
    client: UdpSocket,
    server: SocketAddr,
    relay: SocketAddr,
    user: String,
    nonce: Vec<u8>,
    key: [u8; 16],
    next_txid: u8,
}

impl Session {
    /// An allocation made with the REST username `2000000000:<id>` (no id when `id` is `None`).
    async fn open(server: SocketAddr, id: Option<&str>) -> Self {
        let user = match id {
            Some(id) => format!("2000000000:{id}"),
            None => "2000000000".to_string(),
        };
        let (client, _) = udp_on("127.0.0.1").await;
        let challenge = exchange(
            &client,
            server,
            &stun::MessageBuilder::new(
                turn::message_type(turn::METHOD_ALLOCATE, turn::CLASS_REQUEST),
                &[0u8; 12],
            )
            .attribute(
                turn::ATTR_REQUESTED_TRANSPORT,
                &turn::requested_transport_value(turn::TRANSPORT_UDP),
            )
            .finish(None, true),
        )
        .await;
        let nonce = turn::nonce(&challenge).expect("nonce").to_vec();
        let password = turn::base64_encode(&stun::hmac_sha1(SECRET, user.as_bytes()));
        let key = turn::long_term_key(&user, REALM, &password);
        let mut session = Self {
            client,
            server,
            relay: server,
            user,
            nonce,
            key,
            next_txid: 1,
        };
        let response = session
            .request(
                turn::METHOD_ALLOCATE,
                &[(
                    turn::ATTR_REQUESTED_TRANSPORT,
                    turn::requested_transport_value(turn::TRANSPORT_UDP).to_vec(),
                )],
            )
            .await;
        assert_eq!(turn::class_of(response.message_type), turn::CLASS_SUCCESS);
        session.relay = turn::xor_relayed_address(&response).expect("relayed address");
        session
    }

    async fn request(&mut self, method: u16, attributes: &[(u16, Vec<u8>)]) -> stun::StunMessage {
        let txid = [self.next_txid; 12];
        self.next_txid += 1;
        let mut builder =
            stun::MessageBuilder::new(turn::message_type(method, turn::CLASS_REQUEST), &txid)
                .attribute(turn::ATTR_USERNAME, self.user.as_bytes())
                .attribute(turn::ATTR_REALM, REALM.as_bytes())
                .attribute(turn::ATTR_NONCE, &self.nonce);
        for (kind, value) in attributes {
            builder = builder.attribute(*kind, value);
        }
        exchange(
            &self.client,
            self.server,
            &builder.finish(Some(&self.key[..]), true),
        )
        .await
    }

    async fn permit(&mut self, peer: SocketAddr) -> stun::StunMessage {
        let txid = [self.next_txid; 12];
        self.request(
            turn::METHOD_CREATE_PERMISSION,
            &[(
                turn::ATTR_XOR_PEER_ADDRESS,
                turn::xor_address_value(peer, &txid).to_vec(),
            )],
        )
        .await
    }

    async fn bind(&mut self, channel: u16, peer: SocketAddr) -> stun::StunMessage {
        let txid = [self.next_txid; 12];
        self.request(
            turn::METHOD_CHANNEL_BIND,
            &[
                (
                    turn::ATTR_CHANNEL_NUMBER,
                    turn::channel_number_value(channel).to_vec(),
                ),
                (
                    turn::ATTR_XOR_PEER_ADDRESS,
                    turn::xor_address_value(peer, &txid).to_vec(),
                ),
            ],
        )
        .await
    }

    async fn send_indication(&self, peer: SocketAddr, payload: &[u8]) {
        let txid = [0x77u8; 12];
        let message = stun::MessageBuilder::new(
            turn::message_type(turn::METHOD_SEND, turn::CLASS_INDICATION),
            &txid,
        )
        .attribute(
            turn::ATTR_XOR_PEER_ADDRESS,
            &turn::xor_address_value(peer, &txid),
        )
        .attribute(turn::ATTR_DATA, payload)
        .finish(None, false);
        self.client
            .send_to(&message, self.server)
            .await
            .expect("send indication");
    }

    async fn send_channel_data(&self, channel: u16, payload: &[u8]) {
        self.client
            .send_to(
                &turn::encode_channel_data(channel, payload, false),
                self.server,
            )
            .await
            .expect("send channel data");
    }
}

fn is_success(response: &stun::StunMessage) -> bool {
    turn::class_of(response.message_type) == turn::CLASS_SUCCESS
}

fn is_forbidden(response: &stun::StunMessage) -> bool {
    turn::class_of(response.message_type) == turn::CLASS_ERROR
        && turn::error_code(response) == Some(turn::ERROR_FORBIDDEN)
}

async fn peer_denied(metrics: &TurnMetrics, expected: u64) -> u64 {
    for _ in 0..100 {
        if metrics.snapshot().refused(RefusalReason::PeerDenied) == expected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    metrics.snapshot().refused(RefusalReason::PeerDenied)
}

/// Two calls on one host: call A's endpoint on `127.0.0.1`, call B's on `127.0.0.2`, plus a second
/// endpoint of B on `127.0.0.1` (a shared IP, another port).
struct Calls {
    a_phone: UdpSocket,
    a_endpoint: SocketAddr,
    b_phone: UdpSocket,
    b_endpoint: SocketAddr,
    b_shared_phone: UdpSocket,
    b_shared_endpoint: SocketAddr,
}

async fn two_calls(server: &Server) -> Calls {
    let (a_phone, a_endpoint) = udp_on("127.0.0.1").await;
    let (b_phone, b_endpoint) = udp_on("127.0.0.2").await;
    let (b_shared_phone, b_shared_endpoint) = udp_on("127.0.0.1").await;
    for endpoint in [a_endpoint, b_endpoint, b_shared_endpoint] {
        server.host.set_live(endpoint);
    }
    server.host.bind_call("call-a", 1, &[a_endpoint]);
    server
        .host
        .bind_call("call-b", 1, &[b_endpoint, b_shared_endpoint]);
    Calls {
        a_phone,
        a_endpoint,
        b_phone,
        b_endpoint,
        b_shared_phone,
        b_shared_endpoint,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_credential_tagged_for_a_call_relays_both_ways_to_that_calls_endpoint() {
    let server = start(|_| {}).await;
    let calls = two_calls(&server).await;
    let mut session = Session::open(server.addr, Some("tag.call-a")).await;

    assert!(is_success(&session.permit(calls.a_endpoint).await));
    session.send_indication(calls.a_endpoint, b"to-a").await;
    assert_eq!(received(&calls.a_phone).await, b"to-a");
    calls
        .a_phone
        .send_to(b"from-a", session.relay)
        .await
        .expect("send to relay");
    let indication = stun::parse(&received(&session.client).await).expect("data indication");
    assert_eq!(turn::xor_peer_address(&indication), Some(calls.a_endpoint));
    assert_eq!(turn::data(&indication), Some(&b"from-a"[..]));

    assert!(is_success(&session.bind(0x4001, calls.a_endpoint).await));
    session.send_channel_data(0x4001, b"channel-a").await;
    assert_eq!(received(&calls.a_phone).await, b"channel-a");
    calls
        .a_phone
        .send_to(b"back-a", session.relay)
        .await
        .expect("send to relay");
    let back = received(&session.client).await;
    let channel_data = turn::parse_channel_data(&back).expect("channel data");
    assert_eq!(channel_data.channel, 0x4001);
    assert_eq!(channel_data.data, b"back-a");
    assert_eq!(peer_denied(&server.metrics, 0).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tagged_credential_is_refused_403_toward_an_ip_that_hosts_only_another_call() {
    let server = start(|_| {}).await;
    let calls = two_calls(&server).await;
    let mut session = Session::open(server.addr, Some("tag.call-a")).await;

    // 127.0.0.2 hosts only call B's media: the node-wide allocation would have been allowed here.
    let permission = session.permit(calls.b_endpoint).await;
    assert!(is_forbidden(&permission), "CreatePermission toward call B");
    assert_eq!(peer_denied(&server.metrics, 1).await, 1);
    let binding = session.bind(0x4002, calls.b_endpoint).await;
    assert!(is_forbidden(&binding), "ChannelBind toward call B");
    assert_eq!(peer_denied(&server.metrics, 2).await, 2);
    assert!(silent(&calls.b_phone).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tagged_credential_cannot_reach_another_calls_port_on_a_shared_ip() {
    let server = start(|_| {}).await;
    let calls = two_calls(&server).await;
    let mut session = Session::open(server.addr, Some("tag.call-a")).await;

    // The IP carries call A's media too, so the permission (IP only, RFC 8656 §9) is granted...
    assert!(is_success(&session.permit(calls.b_shared_endpoint).await));
    // ...and the per-packet check on the full (IP, port) is what refuses.
    session
        .send_indication(calls.b_shared_endpoint, b"into-b")
        .await;
    assert!(silent(&calls.b_shared_phone).await, "Send indication");
    assert_eq!(peer_denied(&server.metrics, 1).await, 1);

    assert!(is_success(
        &session.bind(0x4003, calls.b_shared_endpoint).await
    ));
    session.send_channel_data(0x4003, b"channel-b").await;
    assert!(silent(&calls.b_shared_phone).await, "ChannelData");
    assert_eq!(peer_denied(&server.metrics, 2).await, 2);

    // Nor does call B's port reach the client through the relay.
    calls
        .b_shared_phone
        .send_to(b"from-b", session.relay)
        .await
        .expect("send to relay");
    assert!(silent(&session.client).await, "peer to client from call B");
    assert_eq!(peer_denied(&server.metrics, 3).await, 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn once_the_call_ends_a_bound_allocation_relays_nothing_and_never_goes_node_wide() {
    let server = start(|_| {}).await;
    let calls = two_calls(&server).await;
    let mut session = Session::open(server.addr, Some("tag.call-a")).await;
    assert!(is_success(&session.permit(calls.a_endpoint).await));
    assert!(is_success(&session.bind(0x4004, calls.a_endpoint).await));
    session.send_indication(calls.a_endpoint, b"live").await;
    assert_eq!(received(&calls.a_phone).await, b"live");

    // The call's endpoints are gone but its tag is still registered: bound to the empty set.
    server.host.empty_call("call-a");
    session.send_indication(calls.a_endpoint, b"ended").await;
    session.send_channel_data(0x4004, b"ended").await;
    assert!(silent(&calls.a_phone).await);
    calls
        .a_phone
        .send_to(b"late", session.relay)
        .await
        .expect("send to relay");
    assert!(silent(&session.client).await);
    assert_eq!(peer_denied(&server.metrics, 3).await, 3);

    // The tag itself is deleted: the allocation must not fall back to node-wide.
    server.host.remove_call("call-a");
    let permission = session.permit(calls.b_endpoint).await;
    assert!(is_forbidden(&permission), "a deleted tag is not node-wide");
    session.send_indication(calls.a_endpoint, b"deleted").await;
    assert!(silent(&calls.a_phone).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_call_claiming_the_same_tag_does_not_inherit_the_old_allocation() {
    let server = start(|_| {}).await;
    let calls = two_calls(&server).await;
    let mut session = Session::open(server.addr, Some("tag.call-a")).await;
    assert!(is_success(&session.permit(calls.a_endpoint).await));

    // call-a ends and a different call is registered under the same tag (a new generation).
    server.host.remove_call("call-a");
    server
        .host
        .bind_call("call-a", 2, &[calls.b_shared_endpoint]);
    session
        .send_indication(calls.b_shared_endpoint, b"inherit")
        .await;
    session.send_indication(calls.a_endpoint, b"old").await;
    assert!(silent(&calls.b_shared_phone).await);
    assert!(silent(&calls.a_phone).await);
    // A fresh allocation with the same credential is bound to the new call.
    let mut fresh = Session::open(server.addr, Some("tag.call-a")).await;
    assert!(is_success(&fresh.permit(calls.b_shared_endpoint).await));
    fresh.send_indication(calls.b_shared_endpoint, b"new").await;
    assert_eq!(received(&calls.b_shared_phone).await, b"new");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_credential_that_names_no_call_keeps_the_node_wide_behaviour() {
    let server = start(|_| {}).await;
    let calls = two_calls(&server).await;
    for id in [None, Some("node-a"), Some("not-a-registered-tag")] {
        let mut session = Session::open(server.addr, id).await;
        assert!(
            is_success(&session.permit(calls.a_endpoint).await),
            "{id:?}"
        );
        assert!(
            is_success(&session.permit(calls.b_endpoint).await),
            "{id:?}"
        );
        session.send_indication(calls.a_endpoint, b"to-a").await;
        assert_eq!(received(&calls.a_phone).await, b"to-a");
        session.send_indication(calls.b_endpoint, b"to-b").await;
        assert_eq!(received(&calls.b_phone).await, b"to-b");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tagged_allocation_made_before_its_call_exists_reaches_nothing_until_the_tag_registers() {
    let server = start(|_| {}).await;
    let (phone, endpoint) = udp_on("127.0.0.1").await;
    let (_other_phone, other_endpoint) = udp_on("127.0.0.1").await;
    server.host.set_live(endpoint);
    server.host.set_live(other_endpoint);
    // A browser gathers (allocates) before it offers: the tag is not registered yet.
    let mut session = Session::open(server.addr, Some("tag.late-call")).await;
    assert!(
        is_forbidden(&session.permit(endpoint).await),
        "403 before the call exists"
    );
    session.send_indication(endpoint, b"too-early").await;
    assert!(silent(&phone).await);
    assert_eq!(peer_denied(&server.metrics, 2).await, 2);

    // The call registers the tag; the same allocation now reaches that call, and only that call.
    server.host.bind_call("late-call", 1, &[endpoint]);
    assert!(is_success(&session.permit(endpoint).await));
    session.send_indication(endpoint, b"on-time").await;
    assert_eq!(received(&phone).await, b"on-time");
    session.send_indication(other_endpoint, b"not-mine").await;
    assert_eq!(peer_denied(&server.metrics, 3).await, 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tagged_credential_for_a_tag_never_registered_relays_nothing() {
    let server = start(|_| {}).await;
    let calls = two_calls(&server).await;
    let mut session = Session::open(server.addr, Some("tag.never-registered")).await;
    for endpoint in [calls.a_endpoint, calls.b_endpoint, calls.b_shared_endpoint] {
        assert!(is_forbidden(&session.permit(endpoint).await));
        assert!(is_forbidden(&session.bind(0x4006, endpoint).await));
    }
    session.send_indication(calls.a_endpoint, b"nope").await;
    assert!(silent(&calls.a_phone).await);
    calls
        .a_phone
        .send_to(b"nope", session.relay)
        .await
        .expect("send to relay");
    assert!(silent(&session.client).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_id_without_the_tag_prefix_is_node_wide_even_when_it_spells_a_registered_tag() {
    let server = start(|_| {}).await;
    let calls = two_calls(&server).await;
    // `call-a` is registered, but only `tag.call-a` binds.
    let mut session = Session::open(server.addr, Some("call-a")).await;
    assert!(is_success(&session.permit(calls.a_endpoint).await));
    assert!(is_success(&session.permit(calls.b_endpoint).await));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cluster_peers_do_not_widen_a_call_bound_allocation() {
    let server = start(|config| {
        config.cluster_peers = vec![ClusterPeerSpec::parse("127.0.0.3:20000-20999")
            .expect("entry")
            .resolve(None)
            .expect("ports")];
    })
    .await;
    let calls = two_calls(&server).await;
    let cluster_media: SocketAddr = "127.0.0.3:20500".parse().expect("address");

    let mut node_wide = Session::open(server.addr, Some("node-a")).await;
    assert!(is_success(&node_wide.permit(cluster_media).await));

    let mut bound = Session::open(server.addr, Some("tag.call-a")).await;
    assert!(is_forbidden(&bound.permit(cluster_media).await));
    assert!(is_forbidden(&bound.bind(0x4005, cluster_media).await));
    assert!(is_success(&bound.permit(calls.a_endpoint).await));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_binding_applies_in_denylist_mode_too() {
    let server = start(|config| config.peer_mode = PeerMode::Denylist).await;
    let calls = two_calls(&server).await;
    let mut session = Session::open(server.addr, Some("tag.call-a")).await;
    assert!(is_success(&session.permit(calls.a_endpoint).await));
    assert!(is_forbidden(&session.permit(calls.b_endpoint).await));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allocations_are_counted_by_binding() {
    let server = start(|_| {}).await;
    let _calls = two_calls(&server).await;
    let _bound = Session::open(server.addr, Some("tag.call-a")).await;
    let _bound_again = Session::open(server.addr, Some("tag.call-b")).await;
    let _node = Session::open(server.addr, Some("node-a")).await;
    let _plain = Session::open(server.addr, None).await;
    let snapshot = server.metrics.snapshot();
    assert_eq!(snapshot.allocations_total(AllocationBinding::Call), 2);
    assert_eq!(snapshot.allocations_total(AllocationBinding::Node), 2);
}
