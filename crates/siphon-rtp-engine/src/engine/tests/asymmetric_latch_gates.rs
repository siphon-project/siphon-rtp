//! An `asymmetric` leg is gated to its own signalled source whatever the other party's profile says:
//! a `symmetric` answer opens the answerer's gate, never the offerer's (RTPbleed class), on the SDES
//! bridge, the fax relay and a WebSocket takeover that arrives with the answer.

use super::*;
use siphon_rtp_datapath::SourceFilter;

fn asymmetric() -> ProfileFlags {
    ProfileFlags {
        flags: vec!["asymmetric".into()],
        ..Default::default()
    }
}

/// An `asymmetric` leg is gated to its own signalled source whatever the other party's profile says:
/// a `symmetric` answer opens B's gate, never A's (RTPbleed class).
fn stranger_rtp() -> Vec<u8> {
    rtp_packet(3, 0x0C0C_0C0C)
}

/// A plaintext offerer behind an `asymmetric` flag, an SDES-secured answerer on a `symmetric`
/// profile. Returns whether a stranger's plaintext packet on the offerer's leg crossed the bridge
/// toward B, and whether the real offerer's did (the control).
async fn stranger_crosses_sdes_bridge() -> (bool, bool) {
    use crate::srtp_bridge::run_redirect_dispatcher;
    let engine = Engine::new(UdpLoopbackDatapath::new());
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let (stranger, _) = phone_at(Ipv4Addr::new(127, 0, 0, 9)).await;
    let mut offer_profile = asymmetric();
    offer_profile.transport_protocol = Some("RTP/SAVP".into());
    offer_from_a(&engine, "p1-sdes", sdp_for(addr_a, false), offer_profile).await;
    let b_key = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("gen");
    let answer = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "p1-sdes".into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: savp_answer_sdp(addr_b, &b_key),
                profile: ProfileFlags {
                    flags: vec!["symmetric".into()],
                    ..Default::default()
                },
                association: None,
            },
        )
        .await;
    let engine_near = sdp::parse(&ok_sdp_text(&answer))
        .expect("answer reply")
        .remote_rtp;
    let mut scratch = [0u8; 2048];
    stranger
        .send_to(&stranger_rtp(), engine_near)
        .await
        .expect("stranger send");
    let stranger_crossed = timeout(Duration::from_millis(500), phone_b.recv_from(&mut scratch))
        .await
        .is_ok();
    phone_a
        .send_to(&rtp_packet(4, 0x0A0A_0A0A), engine_near)
        .await
        .expect("a send");
    let offerer_crossed = timeout(Duration::from_millis(500), phone_b.recv_from(&mut scratch))
        .await
        .is_ok();
    (stranger_crossed, offerer_crossed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stranger_cannot_inject_on_an_asymmetric_plaintext_leg_of_an_sdes_bridge_whatever_the_answerer_says(
) {
    let (stranger, offerer) = stranger_crosses_sdes_bridge().await;
    assert!(offerer, "the signalled offerer still crosses the bridge");
    assert!(!stranger, "a stranger's packet on the Off leg is dropped");
}

/// The same for the plain relay with a transcoder (the answerer asks for a codec the offerer lacks).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stranger_cannot_inject_on_an_asymmetric_leg_of_a_transcoded_call_whatever_the_answerer_says(
) {
    use crate::srtp_bridge::run_redirect_dispatcher;
    let engine = Engine::new(UdpLoopbackDatapath::new());
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let (_phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let (stranger, _) = phone_at(Ipv4Addr::new(127, 0, 0, 9)).await;
    offer_from_a(&engine, "p1-xcode", sdp_for(addr_a, false), asymmetric()).await;
    let answer = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "p1-xcode".into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: sdp_for(addr_b, false),
                profile: ProfileFlags {
                    flags: vec!["symmetric".into(), "codec-transcode-PCMA".into()],
                    ..Default::default()
                },
                association: None,
            },
        )
        .await;
    let engine_near = sdp::parse(&ok_sdp_text(&answer))
        .expect("answer reply")
        .remote_rtp;
    stranger
        .send_to(&stranger_rtp(), engine_near)
        .await
        .expect("stranger send");
    let mut scratch = [0u8; 2048];
    assert!(
        timeout(Duration::from_millis(500), phone_b.recv_from(&mut scratch))
            .await
            .is_err(),
        "a stranger's packet on the Off leg is dropped"
    );
}

/// The gate builder itself: an Off leg is never opened to any source by a `symmetric` posture, and a
/// learning leg still is.
#[test]
fn an_asymmetric_leg_gate_is_never_any_source() {
    use crate::engine::negotiate::bridge_source_filter;
    let address: SocketAddr = "192.0.2.10:4000".parse().expect("address");
    let symmetric = ProfileFlags {
        flags: vec!["symmetric".into()],
        ..Default::default()
    };
    assert_eq!(
        bridge_source_filter(&symmetric, address, true),
        SourceFilter::Exact(address.ip())
    );
    assert_eq!(
        bridge_source_filter(&symmetric, address, false),
        SourceFilter::Any
    );
    let subnet = ProfileFlags {
        flags: vec!["symmetric".into(), "subnet-source".into()],
        ..Default::default()
    };
    assert_eq!(
        bridge_source_filter(&subnet, address, true),
        SourceFilter::Subnet(address.ip(), 24)
    );
}

/// The T.38 relay's gates follow each leg's own bit as well: with an `asymmetric` offerer and a
/// `symmetric` answerer, a stranger's datagram on the offerer's fax port is dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stranger_cannot_inject_on_an_asymmetric_fax_leg_whatever_the_answerer_says() {
    use crate::srtp_bridge::run_redirect_dispatcher_with_text;
    let engine = Engine::new(UdpLoopbackDatapath::new());
    tokio::spawn(run_redirect_dispatcher_with_text(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.text(),
        engine.udptl(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let image_sdp = |audio: SocketAddr, image: SocketAddr| {
        format!(
            "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
             m=audio {aport} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n\
             m=image {iport} udptl t38\r\n\
             a=T38FaxVersion:0\r\na=T38MaxBitRate:14400\r\n\
             a=T38FaxRateManagement:transferredTCF\r\na=T38FaxUdpEC:t38UDPRedundancy\r\n",
            ip = audio.ip(),
            aport = audio.port(),
            iport = image.port(),
        )
    };
    let (_a_audio, a_audio) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (_a_image, a_image) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (_b_audio, b_audio) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let (b_image_socket, b_image) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let (stranger, _) = phone_at(Ipv4Addr::new(127, 0, 0, 9)).await;
    offer_from_a(&engine, "p1-fax", image_sdp(a_audio, a_image), asymmetric()).await;
    let answer = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "p1-fax".into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: image_sdp(b_audio, b_image),
                profile: ProfileFlags {
                    flags: vec!["symmetric".into()],
                    ..Default::default()
                },
                association: None,
            },
        )
        .await;
    let engine_image = sdp::parse(&ok_sdp_text(&answer))
        .expect("answer reply")
        .image
        .expect("the answer carries the fax stream")
        .remote;
    stranger
        .send_to(b"\x00\x01\x02\x03\x04\x05", engine_image)
        .await
        .expect("stranger send");
    let mut scratch = [0u8; 2048];
    assert!(
        timeout(
            Duration::from_millis(500),
            b_image_socket.recv_from(&mut scratch)
        )
        .await
        .is_err(),
        "a stranger's datagram on the Off fax leg is dropped"
    );
}

/// A WebSocket takeover that arrives with the answer gates the offerer's uplink by the offerer's own
/// leg: with an `asymmetric` offerer and a `symmetric` answer carrying the `ws_uri`, a stranger's
/// datagram never reaches the WebSocket, and the signalled offerer's does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stranger_cannot_feed_the_ws_uplink_of_an_asymmetric_offerer_answered_symmetric() {
    use crate::srtp_bridge::run_redirect_dispatcher;
    use tokio_tungstenite::tungstenite::Message;
    let engine = Engine::new(UdpLoopbackDatapath::new());
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (_phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let (stranger, _) = phone_at(Ipv4Addr::new(127, 0, 0, 9)).await;
    let (ws_uri, frames, _downlink) = takeover_ws_server().await;
    offer_from_a(&engine, "p1-ws", sdp_for(addr_a, false), asymmetric()).await;
    let answer = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "p1-ws".into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: sdp_for(addr_b, false),
                profile: ProfileFlags {
                    flags: vec!["symmetric".into()],
                    ws_uri: Some(ws_uri),
                    ..Default::default()
                },
                association: None,
            },
        )
        .await;
    assert!(matches!(answer, CmdResult::Ok { .. }), "{answer:?}");
    let engine_near = sdp::parse(&ok_sdp_text(&answer))
        .expect("answer reply")
        .remote_rtp;
    let _ = expect_bridge_start(&frames).await;
    for sequence in 0..5 {
        stranger
            .send_to(&rtp(0x0C0C_0C00 + sequence), engine_near)
            .await
            .expect("stranger send");
    }
    let mut stranger_frames = 0;
    while let Ok(Ok(message)) = timeout(Duration::from_millis(500), frames.recv_async()).await {
        if matches!(message, Message::Binary(_)) {
            stranger_frames += 1;
        }
    }
    assert_eq!(
        stranger_frames, 0,
        "a stranger's audio never reaches the WebSocket"
    );
    for _ in 0..5 {
        phone_a
            .send_to(&rtp(0x0A0A_0A0A), engine_near)
            .await
            .expect("a send");
    }
    let _ = expect_bridge_uplink(&frames).await;
}
