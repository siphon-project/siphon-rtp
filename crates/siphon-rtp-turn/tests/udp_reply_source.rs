//! RFC 8489 §6.3: a response is sent from the transport address the request was received on.
//!
//! A wildcard-bound UDP listener that answers with a plain `send_to` lets the kernel pick the source
//! address by routing, which is wrong whenever the request's destination is not the route's preferred
//! source (loopback, VIPs, secondary addresses, multi-homed hosts): the client discards a response
//! that does not come from the address it asked. These tests bind the listener to the wildcard and
//! send to a second loopback address (127.0.0.0/8 is all on `lo`), then require the response to come
//! from exactly that address.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
use siphon_rtp_stun::{self as stun, turn};
use siphon_rtp_turn::{FixedUnixClock, Turn, TurnConfig};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const SHORT: Duration = Duration::from_secs(2);

/// An unauthenticated Allocate: the server answers it with a 401 challenge, which is all a test of
/// the response's source address needs.
fn allocate_unauthenticated() -> Vec<u8> {
    stun::MessageBuilder::new(
        turn::message_type(turn::METHOD_ALLOCATE, turn::CLASS_REQUEST),
        &[7u8; 12],
    )
    .attribute(
        turn::ATTR_REQUESTED_TRANSPORT,
        &turn::requested_transport_value(turn::TRANSPORT_UDP),
    )
    .finish(None, true)
}

/// Start a TURN UDP listener on `bind`; returns its port.
async fn start_listener(bind: SocketAddr) -> u16 {
    let datapath = UdpLoopbackDatapath::new();
    let clock = Arc::new(FixedUnixClock::new(1_000));
    let turn = Turn::spawn(
        Arc::new(datapath),
        TurnConfig::new("siphon.test", b"static-auth-secret"),
        clock,
    )
    .expect("spawn turn");
    let socket = UdpSocket::bind(bind).await.expect("bind listener");
    let port = socket.local_addr().expect("listener addr").port();
    tokio::spawn(async move {
        let _ = turn.serve_udp(socket).await;
    });
    port
}

/// Send an Allocate from `client_bind` to `destination` and return the address the 401 came from.
async fn response_source(client_bind: SocketAddr, destination: SocketAddr) -> SocketAddr {
    let client = UdpSocket::bind(client_bind).await.expect("bind client");
    client
        .send_to(&allocate_unauthenticated(), destination)
        .await
        .expect("send request");
    let mut buffer = [0u8; 2048];
    let (length, from) = timeout(SHORT, client.recv_from(&mut buffer))
        .await
        .expect("response did not time out")
        .expect("recv response");
    let response = stun::parse(&buffer[..length]).expect("a STUN response");
    assert_eq!(
        response.message_type,
        turn::message_type(turn::METHOD_ALLOCATE, turn::CLASS_ERROR),
        "the unauthenticated Allocate is challenged"
    );
    from
}

#[tokio::test]
async fn wildcard_listener_answers_from_the_address_the_request_reached() {
    let port = start_listener(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)).await;
    let second = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), port);
    let from = response_source(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0), second).await;
    assert_eq!(
        from, second,
        "RFC 8489 §6.3: reply from the request's destination"
    );
}

#[tokio::test]
async fn wildcard_listener_still_answers_the_primary_address() {
    let port = start_listener(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)).await;
    let first = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
    let from = response_source(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0), first).await;
    assert_eq!(from, first);
}

#[tokio::test]
async fn specifically_bound_listener_is_unchanged() {
    let port = start_listener(SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), 0)).await;
    let second = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), port);
    let from = response_source(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0), second).await;
    assert_eq!(from, second);
}

#[tokio::test]
async fn dual_stack_wildcard_listener_answers_v4_requests_from_their_destination() {
    let bind = SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0);
    if UdpSocket::bind(bind).await.is_err() {
        return; // no IPv6 on this host
    }
    let port = start_listener(bind).await;
    let second = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), port);
    let from = response_source(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0), second).await;
    // A dual-stack socket reports the IPv4 peer as an IPv4-mapped address; compare as IPv4.
    let from_ip = match from.ip() {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    };
    assert_eq!(from_ip, second.ip());
}

#[tokio::test]
async fn ipv6_wildcard_listener_answers_from_the_address_the_request_reached() {
    let bind = SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0);
    let loopback = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 0);
    if UdpSocket::bind(loopback).await.is_err() {
        return; // no IPv6 loopback on this host
    }
    let port = start_listener(bind).await;
    let destination = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port);
    let from = response_source(loopback, destination).await;
    assert_eq!(from, destination);
}
