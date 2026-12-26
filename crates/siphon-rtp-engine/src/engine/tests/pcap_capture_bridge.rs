//! Per-call pcap capture of calls the crypto bridge carries (SDES-SRTP and DTLS-SRTP), driven with
//! real SRTP between test peers. The peers are the independent party: the file must hold the
//! plaintext both ways, the address pair each datagram really crossed (read off the peers' own
//! sockets, behind a NAT-style source change), and never the ciphertext that was on the wire.

use super::dtls_both_hold::{dtls_both_on, Twin};
use super::pcap_capture::{
    finished_files, next_finalized, read_pcap, request, stop_party, Record, NODE,
};
use super::secure_hold::*;
use super::*;
use crate::pcap_spool::SpoolConfig;
use siphon_rtp_proto::{CaptureCoverage, CapturePayload, CapturePayloadPolicy, CaptureRequest};
use std::path::Path;

/// An engine with a spool that lets full audio through, the redirect dispatcher running.
fn spool_engine(spool: &Path) -> Engine<UdpLoopbackDatapath> {
    let mut config = SpoolConfig::new(spool);
    config.layout = "%Y-%m-%d/%H".into();
    config.audio_max = CapturePayload::Full;
    engine_with_dispatcher_of(
        Engine::new(UdpLoopbackDatapath::new())
            .with_cluster(Arc::new(crate::cluster::ClusterState::new(
                NODE.into(),
                0,
                Vec::new(),
            )))
            .with_pcap_spool(config),
    )
}

fn full_request(name: &str) -> CaptureRequest {
    CaptureRequest {
        payload: CapturePayloadPolicy {
            audio: CapturePayload::Full,
            ..CapturePayloadPolicy::default()
        },
        ..request(name)
    }
}

/// What one phone received: the datagram as it crossed the wire, where it came from, and its
/// plaintext (the phone's own decryption, when its leg is secure).
async fn receive(phone: &mut Phone) -> (Vec<u8>, SocketAddr, Vec<u8>) {
    let mut buffer = [0u8; 2048];
    let (length, source) = timeout(Duration::from_secs(1), phone.socket.recv_from(&mut buffer))
        .await
        .expect("a datagram arrives")
        .expect("recv");
    let wire = buffer[..length].to_vec();
    let plain = match phone.leg.as_mut() {
        Some(leg) => {
            let mut plain = Vec::new();
            leg.unprotect(&wire, &mut plain)
                .expect("the phone opens it");
            plain
        }
        None => wire.clone(),
    };
    (wire, source, plain)
}

/// The record of `records` going from `source_port` to `destination_port`, and only one.
fn hop(records: &[Record], source_port: u16, destination_port: u16, rtcp: bool) -> &Record {
    let found: Vec<&Record> = records
        .iter()
        .filter(|record| {
            record.udp_source_port() == source_port
                && record.udp_destination_port() == destination_port
                && (record.payload()[1] & 0x7f >= 64 && record.payload()[1] & 0x7f <= 95) == rtcp
        })
        .collect();
    assert_eq!(
        found.len(),
        1,
        "exactly one {} record {source_port} -> {destination_port}: {records:?}",
        if rtcp { "RTCP" } else { "RTP" }
    );
    found[0]
}

/// Drive one frame and one report each way through `rig`, with A sending from `a_sender` (a NATed
/// socket other than the one A signalled) and check the file against what the peers saw.
async fn assert_both_hops_true(
    mut rig: Rig,
    mut events: crate::engine::event_router::ConnectionEvents,
    spool: &Path,
    a_nat_port: u16,
    ciphertext_sides: (bool, bool),
) {
    let engine_toward_a = rig.a.engine;
    let engine_toward_b = rig.b.engine;
    let b_port = rig.b.socket.local_addr().expect("b").port();
    let started = start_leg_of(&rig, full_request("bridged")).await;
    assert!(matches!(started, CmdResult::Ok { .. }), "{started:?}");

    rig.a.send_frame(LOUD, 0).await;
    let a_sent_wire = rig.a.last_sent.clone();
    rig.b.send_frame(LOUD, 0).await;
    let b_sent_wire = rig.b.last_sent.clone();
    rig.a.send_report().await;
    rig.b.send_report().await;

    let mut at_a = Vec::new();
    for _ in 0..2 {
        at_a.push(receive(&mut rig.a).await);
    }
    let mut at_b = Vec::new();
    for _ in 0..2 {
        at_b.push(receive(&mut rig.b).await);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let stopped = stop_party(&rig.engine, rig.call_id, "a", CaptureCoverage::Call).await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let report = next_finalized(&mut events).await;
    let records = read_pcap(Path::new(&report.path));
    assert_eq!(finished_files(spool).len(), 1);
    assert_eq!(
        records.len(),
        8,
        "RTP and RTCP, both hops, both ways: {records:?}"
    );

    // Ingress from each phone: the plaintext it meant to send, from where it really sent.
    let a_source = a_nat_port;
    for (sender_port, engine_address, sent_wire, secure) in [
        (a_source, engine_toward_a, &a_sent_wire, ciphertext_sides.0),
        (b_port, engine_toward_b, &b_sent_wire, ciphertext_sides.1),
    ] {
        let record = hop(&records, sender_port, engine_address.port(), false);
        assert_eq!(record.payload().len(), 172, "a whole frame, not a header");
        if secure {
            assert_ne!(record.payload(), &sent_wire[..], "plaintext, not SRTP");
        } else {
            assert_eq!(record.payload(), &sent_wire[..]);
        }
    }
    // Egress to each phone: what it received (decrypted by its own context), from where the engine
    // sent it and to where it arrived.
    let to_a = &at_a;
    let to_b = &at_b;
    for (received, engine_address, port, secure) in [
        (to_a, engine_toward_a, a_source, ciphertext_sides.0),
        (to_b, engine_toward_b, b_port, ciphertext_sides.1),
    ] {
        for (wire, source, plain) in received {
            assert_eq!(
                source.port(),
                engine_address.port(),
                "sent from the engine endpoint"
            );
            let rtcp = plain[1] & 0x7f >= 64 && plain[1] & 0x7f <= 95;
            let record = hop(&records, engine_address.port(), port, rtcp);
            assert_eq!(
                record.payload(),
                &plain[..],
                "the plaintext the phone opened"
            );
            if secure {
                assert_ne!(record.payload(), &wire[..], "never the ciphertext");
            }
        }
    }
    // No record holds a datagram that was on a secure wire, in either direction.
    let secure_wires: Vec<&Vec<u8>> = [
        (ciphertext_sides.0, &a_sent_wire, &at_a),
        (ciphertext_sides.1, &b_sent_wire, &at_b),
    ]
    .into_iter()
    .filter(|(secure, ..)| *secure)
    .flat_map(|(_, sent, received)| {
        std::iter::once(sent).chain(received.iter().map(|(wire, ..)| wire))
    })
    .collect();
    for record in &records {
        assert!(
            !secure_wires
                .iter()
                .any(|wire| wire.as_slice() == record.payload()),
            "ciphertext in the file: {record:?}"
        );
    }
}

async fn start_leg_of(rig: &Rig, capture: CaptureRequest) -> CmdResult {
    super::pcap_capture::start_leg(&rig.engine, rig.call_id, "a", capture).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_bridged_call_is_captured_as_plaintext_both_hops_behind_a_nat() {
    let spool = tempfile::tempdir().expect("spool");
    let engine = spool_engine(spool.path());
    let events = engine.register_client(CLIENT);
    let mut rig = srtp_rig_on(engine, &["symmetric"]).await;
    // A's phone sends from a socket other than the one it signalled: a NAT binding.
    let natted = Arc::new(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind natted"),
    );
    let natted_port = natted.local_addr().expect("natted").port();
    rig.a.socket = natted;
    // Latch the NAT binding before the capture starts, as a call in progress would have.
    // In this order, not both sends first: B hearing A's frame proves the engine has latched A's
    // binding, and only then is B's frame sent. Sent together, B's frame can be handled before the
    // latch and go to the address A signalled (RFC 4961 §4), which this socket never reads.
    rig.a.send_frame(LOUD, 0).await;
    let _ = receive(&mut rig.b).await;
    rig.b.send_frame(LOUD, 0).await;
    let _ = receive(&mut rig.a).await;
    assert_both_hops_true(rig, events, spool.path(), natted_port, (false, true)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_bridged_call_is_captured_as_plaintext_both_hops_to_the_address_it_really_goes_to() {
    let spool = tempfile::tempdir().expect("spool");
    let both = dtls_both_on(
        spool_engine(spool.path()),
        "dtls-capture",
        Twin::Bridge,
        None,
    )
    .await;
    let super::dtls_both_hold::DtlsBoth {
        mut rig, events, ..
    } = both;
    // A's media arrives from a socket other than the one its handshake ran on: a NAT binding. The
    // bridge latches its reply to it with the first packet that authenticates.
    let natted = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("bind natted"),
    );
    let natted_port = natted.local_addr().expect("natted").port();
    rig.a.socket = natted;
    rig.warm_up().await;
    assert_both_hops_true(rig, events, spool.path(), natted_port, (true, true)).await;
}

/// A secure answer for `addr` with its RTCP on the next port (no `rtcp-mux`).
fn savp_split_answer(addr: SocketAddr, crypto: &CryptoAttribute) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/SAVP 0\r\na=rtpmap:0 PCMU/8000\r\na={crypto}\r\n",
        ip = addr.ip(),
        port = addr.port(),
        crypto = crypto.to_attribute_value(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_bridged_call_with_separate_rtcp_ports_captures_the_reports_of_both_hops() {
    let spool = tempfile::tempdir().expect("spool");
    let engine = spool_engine(spool.path());
    let mut events = engine.register_client(CLIENT);
    let (a_rtp, a_addr, a_rtcp) = super::call_video::phone_with_rtcp().await;
    let (b_rtp, b_addr, b_rtcp) = super::call_video::phone_with_rtcp().await;
    let offered = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: "split-rtcp".into(),
                from_tag: "a".into(),
                sdp: sdp_for(a_addr, false),
                profile: ProfileFlags {
                    transport_protocol: Some("RTP/SAVP".into()),
                    ..Default::default()
                },
                association: None,
            },
        )
        .await;
    let offered = sdp::parse(&ok_sdp_text(&offered)).expect("offer");
    let engine_key = *offered.crypto.first().expect("engine key toward B");
    let key_b = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
    let answered = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "split-rtcp".into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: savp_split_answer(b_addr, &key_b),
                profile: ProfileFlags::default(),
                association: None,
            },
        )
        .await;
    let answered = sdp::parse(&ok_sdp_text(&answered)).expect("answer");
    assert_ne!(
        answered.remote_rtcp.port(),
        answered.remote_rtp.port(),
        "the engine gave A a port of its own for RTCP"
    );
    let mut leg_b = SecureLeg::new(&key_b.key, &engine_key.key);
    let started =
        super::pcap_capture::start_leg(&engine, "split-rtcp", "a", full_request("split")).await;
    assert!(matches!(started, CmdResult::Ok { .. }), "{started:?}");

    // A's sender report from its RTCP port; B's, sealed, from its RTCP port.
    let report = {
        let mut report = vec![0x80, 200, 0x00, 0x06];
        report.extend_from_slice(&0x0A0A_0A0Au32.to_be_bytes());
        report.extend_from_slice(&sender_info());
        report
    };
    a_rtcp
        .send_to(&report, answered.remote_rtcp)
        .await
        .expect("A reports");
    let mut sealed = Vec::new();
    leg_b
        .protect(
            &{
                let mut r = vec![0x80, 200, 0x00, 0x06];
                r.extend_from_slice(&0x0B0B_0B0Bu32.to_be_bytes());
                r.extend_from_slice(&sender_info());
                r
            },
            &mut sealed,
        )
        .expect("B seals");
    b_rtcp
        .send_to(&sealed, offered.remote_rtcp)
        .await
        .expect("B reports");
    let mut buffer = [0u8; 2048];
    let (length, from_engine_to_a) = timeout(Duration::from_secs(1), a_rtcp.recv_from(&mut buffer))
        .await
        .expect("A receives B's report")
        .expect("recv");
    let at_a = buffer[..length].to_vec();
    let (length, from_engine_to_b) = timeout(Duration::from_secs(1), b_rtcp.recv_from(&mut buffer))
        .await
        .expect("B receives A's report")
        .expect("recv");
    let mut at_b = Vec::new();
    leg_b
        .unprotect(&buffer[..length], &mut at_b)
        .expect("B opens it");
    let _ = (a_rtp, b_rtp);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let stopped = stop_party(&engine, "split-rtcp", "a", CaptureCoverage::Call).await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let finished = next_finalized(&mut events).await;
    let records = read_pcap(Path::new(&finished.path));
    assert_eq!(records.len(), 4, "{records:?}");
    let a_rtcp_port = a_rtcp.local_addr().expect("a rtcp").port();
    let b_rtcp_port = b_rtcp.local_addr().expect("b rtcp").port();
    // In: what each phone sent, plaintext, to the engine's RTCP port of that leg.
    assert_eq!(
        hop(&records, a_rtcp_port, answered.remote_rtcp.port(), true).payload(),
        &report[..]
    );
    let ingress_b = hop(&records, b_rtcp_port, offered.remote_rtcp.port(), true);
    assert_ne!(ingress_b.payload(), &sealed[..], "plaintext, not SRTCP");
    // Out: what each phone received, from the engine port it came from, to the phone's RTCP port.
    assert_eq!(from_engine_to_a.port(), answered.remote_rtcp.port());
    assert_eq!(
        hop(&records, from_engine_to_a.port(), a_rtcp_port, true).payload(),
        &at_a[..]
    );
    assert_eq!(from_engine_to_b.port(), offered.remote_rtcp.port());
    assert_eq!(
        hop(&records, from_engine_to_b.port(), b_rtcp_port, true).payload(),
        &at_b[..]
    );
}

/// What a hold costs a bridge capture whose RTCP rides ports of its own (no rtcp-mux): the capture
/// keeps the report sent before the hold, on both hops, and loses the ones sent while the call is in
/// the actor and after the bridge has it back. Pinned so the gap is stated, not assumed away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_capture_with_separate_rtcp_ports_loses_its_reports_from_the_first_hold_on() {
    let spool = tempfile::tempdir().expect("spool");
    let engine = spool_engine(spool.path());
    let mut events = engine.register_client(CLIENT);
    let (a_rtp, a_addr, a_rtcp) = super::call_video::phone_with_rtcp().await;
    let (b_rtp, b_addr, b_rtcp) = super::call_video::phone_with_rtcp().await;
    let offered = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: "split-rtcp-hold".into(),
                from_tag: "a".into(),
                sdp: sdp_for(a_addr, false),
                profile: ProfileFlags {
                    transport_protocol: Some("RTP/SAVP".into()),
                    ..Default::default()
                },
                association: None,
            },
        )
        .await;
    let offered = sdp::parse(&ok_sdp_text(&offered)).expect("offer");
    let engine_key = *offered.crypto.first().expect("engine key toward B");
    let key_b = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
    let answered = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "split-rtcp-hold".into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: savp_split_answer(b_addr, &key_b),
                profile: ProfileFlags::default(),
                association: None,
            },
        )
        .await;
    let answered = sdp::parse(&ok_sdp_text(&answered)).expect("answer");
    let _ = engine_key;
    let started =
        super::pcap_capture::start_leg(&engine, "split-rtcp-hold", "a", full_request("split"))
            .await;
    assert!(matches!(started, CmdResult::Ok { .. }), "{started:?}");
    let report_a = {
        let mut report = vec![0x80, 200, 0x00, 0x06];
        report.extend_from_slice(&0x0A0A_0A0Au32.to_be_bytes());
        report.extend_from_slice(&sender_info());
        report
    };
    // A's report to the engine, per round.
    let send_round = |label: &'static str| {
        let report_a = report_a.clone();
        let a_rtcp = &a_rtcp;
        let to = answered.remote_rtcp;
        async move {
            a_rtcp.send_to(&report_a, to).await.expect(label);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let in_actor = || engine.media.is_media_call("split-rtcp-hold");
    assert!(!in_actor(), "before the hold the bridge relays the call");
    send_round("before").await;
    let held = engine
        .hold_in_userspace(
            "split-rtcp-hold",
            super::PromotionReason::WsTakeover,
            super::PromoteMode::Processing,
        )
        .await;
    assert!(held.is_ok(), "{held:?}");
    assert!(
        in_actor(),
        "during the hold the call is in the actor, which is what this test is about"
    );
    send_round("during").await;
    engine
        .release_userspace_hold("split-rtcp-hold", super::PromotionReason::WsTakeover)
        .await;
    assert!(!in_actor(), "the bridge has the call back");
    send_round("after").await;
    let _ = (&a_rtp, &b_rtp);
    let stopped = stop_party(&engine, "split-rtcp-hold", "a", CaptureCoverage::Call).await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let finished = next_finalized(&mut events).await;
    let records = read_pcap(Path::new(&finished.path));
    // What the capture keeps: the report sent before the hold, on both hops. The one sent while the
    // call is in the actor is lost, and so is the one after the bridge has the call back: the
    // bridge's capture feed of its separate RTCP flow is not carried onto the actor, nor re-armed on
    // return. With rtcp-mux the report rides the RTP flow, which is carried.
    let to_engine = answered.remote_rtcp.port();
    let to_b = b_rtcp.local_addr().expect("b rtcp").port();
    assert_eq!(
        records
            .iter()
            .map(|record| record.udp_destination_port())
            .collect::<Vec<_>>(),
        vec![to_engine, to_b],
        "the pre-hold report as the engine received it and as B was sent it, and nothing after"
    );
}
