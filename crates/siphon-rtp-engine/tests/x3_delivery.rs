//! End-to-end proof of lawful-interception content delivery (ETSI TS 103 221-2 X3): stand up a stub
//! Mediation Function behind mutual TLS, run the real delivery task against it, and assert that what
//! arrives is well-formed X3 PDUs carrying the intercepted RTP.
//!
//! This is the test that stops the delivery path being a plausible-looking pipe that never puts
//! anything on the wire. Everything else about X3 is unit-tested — the framing against an
//! independent decoder, the taps against the media pipeline and the crypto bridges — but only this
//! exercises the PKI, the handshake, the framing and the socket together.
//!
//! NIC-free: a loopback TCP listener, and certificates generated in-process.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use siphon_rtp_engine::x3::{
    ingress_directions, run_x3_delivery, x3_channel, x3_channel_with_clock,
};
use siphon_rtp_li::attributes::attribute_type;
use siphon_rtp_li::inbound::InboundHeader;
use siphon_rtp_li::{PayloadDirection, PduType};
use siphon_rtp_proto::Xid;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::time::timeout;

mod common;
use common::x3_mdf::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delivers_framed_x3_pdus_to_a_mediation_function_over_mutual_tls() {
    let pki = pki();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mdf");
    let address = listener.local_addr().expect("mdf addr");
    let acceptor = acceptor(&pki);

    // Interception time is driven by hand: 2026-08-31T12:00:00Z plus 20 ms per packet.
    let clock = Arc::new(ManualClock::at(1_788_177_600 * 1_000_000_000));
    let (factory, delivery) = x3_channel_with_clock(pki.config.buffer_packets, clock.clone());
    // Target on the caller leg, so its ingress is "sent from the target".
    let (direction_a, direction_b) = ingress_directions(true);
    let local_a: SocketAddr = "127.0.0.1:20000".parse().expect("local a");
    let local_b: SocketAddr = "127.0.0.1:20002".parse().expect("local b");
    let tap_a = factory.tap(local_a, direction_a);
    let tap_b = factory.tap(local_b, direction_b);

    let task = delivery_task(&pki, address, delivery);
    let delivery_handle = tokio::spawn(async move { run_x3_delivery(task, |_, _| {}).await });

    // Intercepted media: two packets from the target, one toward it.
    let source_a: SocketAddr = "203.0.113.9:16384".parse().expect("source a");
    let source_b: SocketAddr = "198.51.100.4:16386".parse().expect("source b");
    tap_a.deliver(source_a, &rtp(1));
    clock.advance_millis(20);
    tap_b.deliver(source_b, &rtp(500));
    clock.advance_millis(20);
    tap_a.deliver(source_a, &rtp(2));

    let (stream, _) = timeout(SHORT, listener.accept())
        .await
        .expect("no timeout")
        .expect("accept");
    let mut tls = timeout(SHORT, acceptor.accept(stream))
        .await
        .expect("no timeout")
        .expect("mutual TLS handshake — the engine must present a client certificate");

    let pdus = read_pdus(&mut tls, 3).await;

    // Every PDU is a well-formed X3 carrying the task's identifiers.
    for pdu in &pdus {
        assert_eq!(pdu.header.pdu_type, PduType::X3.to_u16());
        assert!(
            pdu.header.version_matches(),
            "version {}.{} is not the PDU format version",
            pdu.header.version_major,
            pdu.header.version_minor
        );
        assert_eq!(pdu.header.payload_format, 8, "8 = RTP packet");
        assert_eq!(pdu.header.correlation_id, CORRELATION_ID);
        assert_eq!(
            Xid::from_bytes(pdu.header.xid).to_string(),
            XID_TEXT,
            "the X1 task identifier is carried through unchanged"
        );
    }

    // The payloads are the intercepted RTP, verbatim and in arrival order.
    assert_eq!(pdus[0].payload, rtp(1));
    assert_eq!(pdus[1].payload, rtp(500));
    assert_eq!(pdus[2].payload, rtp(2));

    // Direction is target-relative: leg A is the target, leg B is the far end.
    assert_eq!(
        pdus[0].header.payload_direction,
        PayloadDirection::FromTarget.to_u16()
    );
    assert_eq!(
        pdus[1].header.payload_direction,
        PayloadDirection::ToTarget.to_u16()
    );
    assert_eq!(
        pdus[2].header.payload_direction,
        PayloadDirection::FromTarget.to_u16()
    );

    // The conditional attributes describe the intercepted 5-tuple and carry the node identity.
    let first = &pdus[0].attributes;
    assert_eq!(
        attribute(first, attribute_type::NETWORK_FUNCTION_ID).as_deref(),
        Some(b"siphon-rtp-sbc-01".as_slice())
    );
    assert_eq!(
        attribute(first, attribute_type::INTERCEPTION_POINT_ID).as_deref(),
        Some(b"media-relay-a".as_slice())
    );
    assert_eq!(
        attribute(first, attribute_type::SOURCE_IPV4).as_deref(),
        Some([203, 0, 113, 9].as_slice())
    );
    assert_eq!(
        attribute(first, attribute_type::SOURCE_PORT).as_deref(),
        Some(16384u16.to_be_bytes().as_slice())
    );
    assert_eq!(
        attribute(first, attribute_type::DESTINATION_PORT).as_deref(),
        Some(20000u16.to_be_bytes().as_slice())
    );
    assert_eq!(
        attribute(first, attribute_type::IP_PROTOCOL).as_deref(),
        Some([17u8].as_slice()),
        "relayed RTP always rides UDP"
    );

    // The per-connection sequence number counts up from zero across both legs' packets.
    let sequences: Vec<u32> = pdus
        .iter()
        .map(|pdu| {
            let value =
                attribute(&pdu.attributes, attribute_type::SEQUENCE_NUMBER).expect("sequence");
            u32::from_be_bytes([value[0], value[1], value[2], value[3]])
        })
        .collect();
    assert_eq!(sequences, vec![0, 1, 2]);

    // TS 103 221-2 §5.3: the Timestamp is the time the content was intercepted, as absolute Unix
    // time. The first packet carries exactly the interception clock's reading...
    let timestamp = attribute(first, attribute_type::TIMESTAMP).expect("timestamp");
    let seconds = u32::from_be_bytes([timestamp[0], timestamp[1], timestamp[2], timestamp[3]]);
    let nanoseconds = u32::from_be_bytes([timestamp[4], timestamp[5], timestamp[6], timestamp[7]]);
    assert_eq!((seconds, nanoseconds), (1_788_177_600, 0));

    // ...and the packet 40 ms of interception time later is stamped exactly 40 ms later.
    let later = attribute(&pdus[2].attributes, attribute_type::TIMESTAMP).expect("timestamp");
    let later_seconds = u32::from_be_bytes([later[0], later[1], later[2], later[3]]);
    let later_nanoseconds = u32::from_be_bytes([later[4], later[5], later[6], later[7]]);
    let elapsed_nanos = (u64::from(later_seconds) * 1_000_000_000 + u64::from(later_nanoseconds))
        .saturating_sub(u64::from(seconds) * 1_000_000_000 + u64::from(nanoseconds));
    assert_eq!(
        elapsed_nanos, 40_000_000,
        "40 ms of interception time must be 40 ms of delivered timestamp"
    );

    delivery_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn buffers_across_a_mediation_outage_and_delivers_late_rather_than_discarding() {
    // The loss policy that separates X3 from the pcap recorder: warranted content buffered while the
    // Mediation Function is unreachable must be delivered when it comes back, not discarded through
    // the outage. The listener exists (so the port is reserved) but nothing accepts until after the
    // packets have been handed to the tap.
    let pki = pki();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mdf");
    let address = listener.local_addr().expect("mdf addr");
    let acceptor = acceptor(&pki);

    let (factory, delivery) = x3_channel(pki.config.buffer_packets);
    let tap = factory.tap(
        "127.0.0.1:20000".parse().expect("local"),
        PayloadDirection::FromTarget,
    );
    let counters = factory.counters().clone();

    let task = delivery_task(&pki, address, delivery);
    let delivery_handle = tokio::spawn(async move { run_x3_delivery(task, |_, _| {}).await });

    let source: SocketAddr = "203.0.113.9:16384".parse().expect("source");
    for sequence in 1..=5u16 {
        tap.deliver(source, &rtp(sequence));
    }
    // Nothing has been delivered — no handshake has completed — and nothing has been dropped either.
    assert_eq!(counters.delivered(), 0);
    assert_eq!(
        counters.dropped(),
        0,
        "a reachable-but-unaccepted MDF is not loss"
    );

    // The Mediation Function comes back.
    let (stream, _) = timeout(SHORT, listener.accept())
        .await
        .expect("no timeout")
        .expect("accept");
    let mut tls = timeout(SHORT, acceptor.accept(stream))
        .await
        .expect("no timeout")
        .expect("tls handshake");

    let pdus = read_pdus(&mut tls, 5).await;
    let payloads: Vec<Vec<u8>> = pdus.into_iter().map(|pdu| pdu.payload).collect();
    assert_eq!(
        payloads,
        (1..=5u16).map(rtp).collect::<Vec<_>>(),
        "everything buffered during the outage is delivered, in order"
    );
    assert_eq!(counters.dropped(), 0);

    delivery_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_buffer_reports_loss_and_keeps_a_contiguous_prefix() {
    // When the outage outlasts the buffer, content is lost — and that must be loud. The delivered
    // stream stays a contiguous prefix so the gap is one reportable range.
    let pki = pki();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mdf");
    let address = listener.local_addr().expect("mdf addr");
    let acceptor = acceptor(&pki);

    let mut config = pki.config.clone();
    config.buffer_packets = 4;
    let (factory, delivery) = x3_channel(config.buffer_packets);
    let tap = factory.tap(
        "127.0.0.1:20000".parse().expect("local"),
        PayloadDirection::FromTarget,
    );
    let counters = factory.counters().clone();

    let (loss_tx, loss_rx) = flume::unbounded::<(u64, u64)>();
    let task = delivery_task(&pki, address, delivery);
    let delivery_handle = tokio::spawn(async move {
        run_x3_delivery(task, move |dropped, delivered| {
            let _ = loss_tx.send((dropped, delivered));
        })
        .await
    });

    let source: SocketAddr = "203.0.113.9:16384".parse().expect("source");
    for sequence in 1..=10u16 {
        tap.deliver(source, &rtp(sequence));
    }
    assert!(
        counters.dropped() > 0,
        "an over-cap outage must drop and count"
    );

    let (stream, _) = timeout(SHORT, listener.accept())
        .await
        .expect("no timeout")
        .expect("accept");
    let mut tls = timeout(SHORT, acceptor.accept(stream))
        .await
        .expect("no timeout")
        .expect("tls handshake");

    // What survived is the oldest packets, contiguously — the newest were discarded on arrival.
    let pdus = read_pdus(&mut tls, 4).await;
    let payloads: Vec<Vec<u8>> = pdus.into_iter().map(|pdu| pdu.payload).collect();
    assert_eq!(
        payloads,
        (1..=4u16).map(rtp).collect::<Vec<_>>(),
        "the delivered stream is a contiguous prefix, not the most recent packets"
    );

    // …and the loss is reported to the controller, which owes a destination-level report — as the
    // connection that ends the outage comes up, not a report interval later.
    let (dropped, _delivered) = timeout(Duration::from_secs(1), loss_rx.recv_async())
        .await
        .expect("a loss report must be raised")
        .expect("loss report");
    assert_eq!(dropped, 6);

    delivery_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mediation_function_that_rejects_our_certificate_delivers_nothing() {
    // Fail-closed: if the Mediation Function will not authenticate this engine, content must stay
    // buffered rather than be sent in the clear or dropped on the floor.
    // A server that trusts a *different* CA, so our client certificate is rejected.
    let unrelated = pki();
    let pki = pki();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mdf");
    let address = listener.local_addr().expect("mdf addr");
    let acceptor = acceptor(&unrelated);

    let (factory, delivery) = x3_channel(64);
    let tap = factory.tap(
        "127.0.0.1:20000".parse().expect("local"),
        PayloadDirection::FromTarget,
    );
    let counters = factory.counters().clone();

    let task = delivery_task(&pki, address, delivery);
    let delivery_handle = tokio::spawn(async move { run_x3_delivery(task, |_, _| {}).await });

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            // The handshake fails; keep accepting so the client keeps retrying.
            let _ = acceptor.accept(stream).await;
        }
    });

    tap.deliver("203.0.113.9:16384".parse().expect("source"), &rtp(1));
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert_eq!(
        counters.delivered(),
        0,
        "nothing may be delivered to a peer that would not authenticate us"
    );

    delivery_handle.abort();
}

/// Reading a PDU header off the wire is the framing a stream reader depends on; a plain TCP peer
/// that is not the configured Mediation Function must not be able to reach it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delivery_never_speaks_plaintext_to_a_non_tls_peer() {
    let pki = pki();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mdf");
    let address = listener.local_addr().expect("mdf addr");

    let (factory, delivery) = x3_channel(64);
    let tap = factory.tap(
        "127.0.0.1:20000".parse().expect("local"),
        PayloadDirection::FromTarget,
    );

    let task = delivery_task(&pki, address, delivery);
    let delivery_handle = tokio::spawn(async move { run_x3_delivery(task, |_, _| {}).await });

    tap.deliver("203.0.113.9:16384".parse().expect("source"), &rtp(1));

    // Accept the TCP connection but never complete a TLS handshake. Whatever the engine sends must
    // be a ClientHello, never an X3 PDU: a Mediation Function that cannot terminate TLS gets no
    // intercepted media.
    let (mut stream, _) = timeout(SHORT, listener.accept())
        .await
        .expect("no timeout")
        .expect("accept");
    let mut buffer = [0u8; 1024];
    let read = timeout(Duration::from_millis(500), stream.read(&mut buffer))
        .await
        .expect("no timeout")
        .expect("read");
    assert!(read > 0, "the engine must at least start a handshake");
    assert_eq!(
        buffer[0], 0x16,
        "the first byte on the wire must be a TLS handshake record, not a PDU"
    );
    // Stronger than the first-byte check: nothing on this connection may parse as an X3 PDU.
    if let Ok(header) = InboundHeader::parse(&buffer[..read]) {
        assert_ne!(
            header.pdu_type,
            PduType::X3.to_u16(),
            "no X3 PDU may appear before the TLS handshake completes"
        );
    }

    delivery_handle.abort();
}

/// A terminated DTLS-SRTP offerer's crypto bridge faces the caller with its *secure* endpoint and
/// the callee with its plain one, the reverse of a DTLS callee. So drive `attach_x3` on such a call
/// through the engine's own command path, against the stub Mediation Function, and pin that each
/// party's content arrives as plaintext RTP labelled from the target's side, with that party's own
/// source address and the engine port it sent to.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attach_x3_on_a_terminated_dtls_offerer_delivers_both_parties_in_the_clear() {
    use siphon_rtp_datapath::Datapath as _;
    use siphon_rtp_dtls::{DtlsCertificate, DtlsRole, DtlsSession, Fingerprint};
    use siphon_rtp_engine::srtp_bridge::run_redirect_dispatcher;
    use siphon_rtp_proto::{CmdResult, Command, ProfileFlags, X3TargetLeg};
    use tokio::net::UdpSocket;

    const CALL: &str = "x3-dtls-offerer";
    let pki = pki();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mdf");
    let mediation = listener.local_addr().expect("mdf addr");
    let acceptor = acceptor(&pki);

    let engine =
        siphon_rtp_engine::Engine::new(siphon_rtp_datapath::udp::UdpLoopbackDatapath::new())
            .with_x3(pki.config.clone());
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let client = siphon_rtp_engine::ClientId(1);

    let caller_socket = Arc::new(UdpSocket::bind("127.0.0.2:0").await.expect("bind caller"));
    let caller = caller_socket.local_addr().expect("caller addr");
    let callee_socket = UdpSocket::bind("127.0.0.3:0").await.expect("bind callee");
    let callee = callee_socket.local_addr().expect("callee addr");
    let certificate = DtlsCertificate::generate().expect("caller cert");
    let fingerprint = certificate.fingerprint();
    let hex = fingerprint
        .bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let engine_sdp = |result: &CmdResult| match result {
        CmdResult::Ok {
            sdp: Some(text), ..
        } => siphon_rtp_engine::sdp::parse(text).expect("parse the engine's sdp"),
        other => panic!("expected Ok with sdp, got {other:?}"),
    };

    // A WebRTC-shaped caller asking for a plain callee, so the engine terminates its DTLS and answers
    // `active` to its `actpass` (RFC 5763 §5): the caller is the DTLS server.
    let offered = engine_sdp(
        &engine
            .handle(
                client,
                Command::Offer {
                    call_id: CALL.into(),
                    from_tag: "tag-a".into(),
                    sdp: format!(
                        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
                         m=audio {port} UDP/TLS/RTP/SAVPF 0\r\na=rtpmap:0 PCMU/8000\r\n\
                         a=rtcp-mux\r\na=setup:actpass\r\na=fingerprint:{hash} {hex}\r\n",
                        ip = caller.ip(),
                        port = caller.port(),
                        hash = fingerprint.hash_function,
                    ),
                    profile: ProfileFlags {
                        transport_protocol: Some("RTP/AVP".into()),
                        ..Default::default()
                    },
                    association: None,
                },
            )
            .await,
    );
    let answered = engine_sdp(
        &engine
            .handle(
                client,
                Command::Answer {
                    call_id: CALL.into(),
                    from_tag: "tag-a".into(),
                    to_tag: "tag-b".into(),
                    sdp: format!(
                        "v=0\r\no=- 2 2 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
                         m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=rtcp-mux\r\n",
                        ip = callee.ip(),
                        port = callee.port(),
                    ),
                    profile: ProfileFlags::default(),
                    association: None,
                },
            )
            .await,
    );
    let engine_toward_caller = answered.remote_rtp;
    let engine_toward_callee = offered.remote_rtp;
    let engine_fingerprint = answered
        .fingerprint
        .expect("the engine's fingerprint in the caller's answer");

    let attached = engine
        .handle(
            client,
            Command::AttachX3 {
                call_id: CALL.into(),
                from_tag: "tag-a".into(),
                delivery: mediation.to_string(),
                xid: XID_TEXT.parse::<Xid>().expect("xid"),
                correlation_id: CORRELATION_ID,
                target_leg: X3TargetLeg::Caller,
            },
        )
        .await;
    assert!(
        matches!(attached, CmdResult::Ok { .. }),
        "attach_x3 on a terminated DTLS offerer, got {attached:?}"
    );

    // The caller's half of the handshake, over its own socket. Sans-I/O, so this is one loop rather
    // than a transport plus two pump tasks: read a datagram, feed it in, send back whatever the
    // session queued. The caller is the DTLS **server** here, and its last flight (RFC 6347 §4.2.4)
    // is drained below before this returns.
    let expected = Fingerprint::new(
        engine_fingerprint.hash_function.clone(),
        engine_fingerprint.bytes.clone(),
    );
    let mut session = DtlsSession::new(
        &certificate,
        DtlsRole::Server,
        expected,
        Duration::from_millis(200),
    )
    .expect("caller session");
    let mut handshake_buffer = [0u8; 2048];
    let handshake_deadline = std::time::Instant::now() + SHORT;
    while std::time::Instant::now() < handshake_deadline && !session.is_keyed() {
        let now = std::time::Instant::now();
        let remaining = handshake_deadline.saturating_duration_since(now);
        let wait = session.poll_timeout().map_or(remaining, |at| {
            at.saturating_duration_since(now).min(remaining)
        });
        match timeout(wait, caller_socket.recv_from(&mut handshake_buffer)).await {
            Ok(Ok((len, _))) => {
                session
                    .handle_datagram(std::time::Instant::now(), &handshake_buffer[..len])
                    .expect("the caller accepts the record");
            }
            _ => session
                .handle_timeout(std::time::Instant::now())
                .expect("caller timer"),
        }
        while let Some(record) = session.poll_transmit() {
            caller_socket
                .send_to(&record, engine_toward_caller)
                .await
                .expect("caller send");
        }
    }
    let mut caller_leg = session
        .keying()
        .map(|keying| keying.to_secure_leg())
        .expect("the caller's DTLS handshake completed");

    // Caller → callee: SRTP in, RTP out. Retry across the window between the caller finishing its
    // handshake and the engine installing the key, then collect whatever the retries still delivered.
    // X3 content is taken only after the bridge decrypted a packet, so it must be exactly these.
    let mut buffer = [0u8; 2048];
    let mut at_callee = Vec::new();
    let mut sequence = 1u16;
    while at_callee.is_empty() && sequence <= 25 {
        let mut sealed = Vec::new();
        caller_leg
            .protect(&rtp(sequence), &mut sealed)
            .expect("caller protect");
        caller_socket
            .send_to(&sealed, engine_toward_caller)
            .await
            .expect("caller send");
        sequence += 1;
        if let Ok(Ok((len, _))) = timeout(
            Duration::from_millis(150),
            callee_socket.recv_from(&mut buffer),
        )
        .await
        {
            at_callee.push(buffer[..len].to_vec());
        }
    }
    while let Ok(Ok((len, _))) = timeout(
        Duration::from_millis(200),
        callee_socket.recv_from(&mut buffer),
    )
    .await
    {
        at_callee.push(buffer[..len].to_vec());
    }
    assert!(
        !at_callee.is_empty(),
        "the callee received the caller's media"
    );

    // Callee → caller: RTP in, SRTP out.
    let reply = rtp(500);
    callee_socket
        .send_to(&reply, engine_toward_callee)
        .await
        .expect("callee send");
    let (len, _) = timeout(SHORT, caller_socket.recv_from(&mut buffer))
        .await
        .expect("the caller received the callee's media")
        .expect("caller recv");
    let mut recovered = Vec::new();
    caller_leg
        .unprotect(&buffer[..len], &mut recovered)
        .expect("caller unprotect");
    assert_eq!(
        recovered, reply,
        "the callee's RTP reaches the caller as SRTP"
    );

    // The delivery connection buffered all of that; now let it through.
    let (stream, _) = timeout(SHORT, listener.accept())
        .await
        .expect("no timeout")
        .expect("accept");
    let mut tls = timeout(SHORT, acceptor.accept(stream))
        .await
        .expect("no timeout")
        .expect("mutual TLS handshake");
    let pdus = read_pdus(&mut tls, at_callee.len() + 1).await;
    let (from_caller, from_callee) = pdus.split_at(at_callee.len());

    for (pdu, relayed) in from_caller.iter().zip(&at_callee) {
        assert_eq!(
            &pdu.payload, relayed,
            "the caller's content is the RTP the bridge decrypted, never the SRTP it received"
        );
        assert_eq!(
            pdu.header.payload_direction,
            PayloadDirection::FromTarget.to_u16(),
            "the caller is the target, so its own media is sent from the target"
        );
        assert_eq!(
            attribute(&pdu.attributes, attribute_type::SOURCE_IPV4).as_deref(),
            Some([127, 0, 0, 2].as_slice()),
            "stamped with the caller's source"
        );
        assert_eq!(
            attribute(&pdu.attributes, attribute_type::DESTINATION_PORT).as_deref(),
            Some(engine_toward_caller.port().to_be_bytes().as_slice()),
            "and the engine port facing the caller"
        );
    }
    let from_callee = &from_callee[0];
    assert_eq!(
        from_callee.payload, reply,
        "the callee's content is the RTP it sent, not the SRTP the bridge emitted"
    );
    assert_eq!(
        from_callee.header.payload_direction,
        PayloadDirection::ToTarget.to_u16()
    );
    assert_eq!(
        attribute(&from_callee.attributes, attribute_type::SOURCE_IPV4).as_deref(),
        Some([127, 0, 0, 3].as_slice()),
        "stamped with the callee's source"
    );
    assert_eq!(
        attribute(&from_callee.attributes, attribute_type::DESTINATION_PORT).as_deref(),
        Some(engine_toward_callee.port().to_be_bytes().as_slice()),
        "and the engine port facing the callee"
    );
}

/// A Mediation Function that accepts the TCP connection and never starts the TLS handshake: a
/// stuck process behind a live socket. The connect attempt has to give up and be retried, as a
/// refused one is, or delivery would wait on that one connection for as long as it stays open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mediation_function_that_never_answers_is_given_up_on_and_retried() {
    let pki = pki();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mdf");
    let address = listener.local_addr().expect("mdf addr");
    let (accepted_tx, accepted) = flume::unbounded();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream); // never read, never written, never closed
            let _ = accepted_tx.send(());
        }
    });

    let (_factory, delivery) = x3_channel(64);
    let mut task = delivery_task(&pki, address, delivery);
    task.connect_timeout = Duration::from_millis(300);
    let transport = tokio::spawn(run_x3_delivery(task, |_, _| {}));

    // The first attempt is abandoned at its bound and a second connection is opened.
    for attempt in 1..=2 {
        timeout(Duration::from_secs(3), accepted.recv_async())
            .await
            .unwrap_or_else(|_| panic!("connection attempt {attempt} never came"))
            .expect("accept");
    }
    transport.abort();
    let _ = transport.await;
}

/// TS 103 221-2 §5.2.7: a keepalive is for an *idle* connection. A connection that is carrying
/// intercepted media sends none (so a Mediation Function never meets a nil-CID PDU in a stream of
/// content), and one that goes quiet sends one within the period.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_busy_delivery_connection_sends_no_keepalive_and_an_idle_one_does() {
    let pki = pki();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mdf");
    let address = listener.local_addr().expect("mdf addr");
    let acceptor = acceptor(&pki);
    let (factory, delivery) = x3_channel(pki.config.buffer_packets);
    let tap = factory.tap(
        "127.0.0.1:20000".parse().expect("local"),
        PayloadDirection::FromTarget,
    );
    let mut task = delivery_task(&pki, address, delivery);
    task.keepalive = Duration::from_millis(300);
    let transport = tokio::spawn(run_x3_delivery(task, |_, _| {}));

    let (stream, _) = timeout(SHORT, listener.accept())
        .await
        .expect("no timeout")
        .expect("accept");
    let tls = timeout(SHORT, acceptor.accept(stream))
        .await
        .expect("no timeout")
        .expect("tls handshake");
    let mut stream = PduStream::new(tls);

    // Media every 50 ms for two keepalive periods: nothing but content on the wire.
    let source: SocketAddr = "203.0.113.9:16384".parse().expect("source");
    let sender = tokio::spawn(async move {
        for sequence in 1..=14u16 {
            tap.deliver(source, &rtp(sequence));
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let mut media = 0;
    while media < 14 {
        let pdu = stream.next().await;
        assert_eq!(
            pdu.header.pdu_type,
            PduType::X3.to_u16(),
            "no keepalive while media flows"
        );
        media += 1;
    }
    sender.await.expect("sender");

    // Then silence: a keepalive follows within the period.
    let idle = stream
        .next_within(Duration::from_secs(2))
        .await
        .expect("a keepalive on the idle connection");
    assert_eq!(idle.header.pdu_type, PduType::Keepalive.to_u16());
    transport.abort();
    let _ = transport.await;
}
