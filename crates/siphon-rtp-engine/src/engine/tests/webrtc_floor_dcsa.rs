//! The floor channel negotiated in SDP (RFC 8864 `a=dcmap` / `a=dcsa`), end to end on the
//! UDP-loopback datapath: the in-process browser of `webrtc_floor_channel` maps the floor channel in
//! its offer (or answer), the engine answers (or offers) the mapping with the controller's floor
//! parameters, and floor control runs on the stream with no DATA_CHANNEL_OPEN (RFC 8832) at all.

use super::forward_offer_webrtc::{
    answer_browser, browser_answering, offer_browser, webrtc_profile, FLOOR_FMTP,
};
use super::webrtc_floor_channel::{
    browser_offer, engine_with_dispatcher, join_with, next_app, send_floor, Browser,
    BrowserOptions, Order, FLOOR_REQUEST, ROOM,
};
use super::*;
use siphon_rtp_dtls::{DataChannelEvent, DtlsCertificate, DtlsRole};
use siphon_rtp_proto::{ControlFormat, ForwardMedia, RtcpAppStream};

const MAPPING: &str = "a=dcmap:0 label=\"mcptt-floor\";subprotocol=\"MCPTT\";ordered=true\r\n\
                       a=dcsa:0 fmtp:MCPTT mc_queueing;mc_priority=8;mc_implicit_request\r\n";

fn floor_profile(fmtp: &str) -> ProfileFlags {
    ProfileFlags {
        floor_fmtp: Some(fmtp.to_string()),
        ..Default::default()
    }
}

/// A browser's join offer with `extra` attribute lines on its data channel section (the last).
async fn join_offer(extra: &str) -> (Arc<UdpSocket>, DtlsCertificate, String) {
    let socket = Arc::new(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind"),
    );
    let certificate = DtlsCertificate::generate().expect("browser certificate");
    let mut offer = browser_offer(
        socket.local_addr().expect("addr"),
        &certificate,
        "active",
        true,
    );
    offer.push_str(extra);
    (socket, certificate, offer)
}

fn data_channel_lines(sdp: &str) -> Vec<&str> {
    let lines: Vec<&str> = sdp.split("\r\n").collect();
    let start = lines
        .iter()
        .position(|line| line.starts_with("m=application"))
        .expect("a data channel section");
    lines[start..]
        .iter()
        .copied()
        .filter(|line| !line.is_empty())
        .collect()
}

#[tokio::test]
async fn a_join_answer_echoes_the_floor_mapping_and_carries_the_engines_floor_fmtp() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let (_socket, _certificate, offer) = join_offer(MAPPING).await;
    let answer = ok_sdp_text(&join_with(&engine, "a", offer, floor_profile(FLOOR_FMTP)).await);
    let section = data_channel_lines(&answer);
    // RFC 8864 §6.4: the same stream id, label, subprotocol and ordering; §5.2.1 the dcsa.
    assert_eq!(
        section[section.len() - 2..],
        [
            "a=dcmap:0 label=\"mcptt-floor\";subprotocol=\"MCPTT\";ordered=true",
            "a=dcsa:0 fmtp:MCPTT mc_queueing;mc_priority=5;mc_granted",
        ],
        "{answer}"
    );
    assert!(!answer.contains("mc_implicit_request"), "{answer}");
    assert_eq!(answer.matches("a=dcmap:").count(), 1, "{answer}");
}

#[tokio::test]
async fn a_join_without_a_dcmap_is_answered_with_none() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let (_socket, _certificate, offer) = join_offer("").await;
    let answer = ok_sdp_text(&join_with(&engine, "a", offer, floor_profile(FLOOR_FMTP)).await);
    assert!(
        !answer.contains("a=dcmap:") && !answer.contains("a=dcsa:"),
        "{answer}"
    );
}

#[tokio::test]
async fn without_a_floor_fmtp_the_mapping_is_not_answered() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let (_socket, _certificate, offer) = join_offer(MAPPING).await;
    let answer = ok_sdp_text(&join_with(&engine, "a", offer, ProfileFlags::default()).await);
    assert!(!answer.contains("a=dcmap:"), "{answer}");
}

#[tokio::test]
async fn an_unrelated_mapping_is_left_out_of_the_answer_and_the_floor_one_is_kept() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let extra = format!("{MAPPING}a=dcmap:2 label=\"chat\"\r\na=dcsa:2 fmtp:x y\r\n");
    let (_socket, _certificate, offer) = join_offer(&extra).await;
    let answer = ok_sdp_text(&join_with(&engine, "a", offer, floor_profile("mc_queueing")).await);
    assert_eq!(answer.matches("a=dcmap:").count(), 1, "{answer}");
    assert!(
        answer.contains("a=dcmap:0 ") && answer.contains("a=dcsa:0 fmtp:MCPTT mc_queueing\r\n"),
        "{answer}"
    );
    assert!(
        !answer.contains("chat") && !answer.contains("fmtp:x"),
        "{answer}"
    );
}

#[tokio::test]
async fn a_floor_mapping_with_max_retr_is_not_answered() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let mapping = "a=dcmap:0 label=\"mcptt-floor\";subprotocol=\"MCPTT\";max-retr=3\r\n";
    let (_socket, _certificate, offer) = join_offer(mapping).await;
    let answer = ok_sdp_text(&join_with(&engine, "a", offer, floor_profile("mc_queueing")).await);
    assert!(
        !answer.contains("a=dcmap:") && !answer.contains("a=dcsa:"),
        "{answer}"
    );
    // The data channel itself is still answered: the browser opens the floor channel by DCEP.
    assert!(
        answer.contains("UDP/DTLS/SCTP webrtc-datachannel") && !answer.contains("m=application 0"),
        "{answer}"
    );
}

#[tokio::test]
async fn a_floor_fmtp_with_a_line_break_refuses_a_join_that_maps_the_floor() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let (_socket, _certificate, offer) = join_offer(MAPPING).await;
    let refused = join_with(
        &engine,
        "a",
        offer,
        floor_profile("mc_granted\r\na=sendrecv"),
    )
    .await;
    let CmdResult::Error { reason } = refused else {
        panic!("expected a refusal, got {refused:?}");
    };
    assert!(reason.contains("line break"), "{reason}");
    assert_eq!(engine.conference().forward().seat_count(), 0);
}

#[tokio::test]
async fn the_mcvideo_variant_answers_with_its_label_and_token() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let mapping = "a=dcmap:0 label=\"mcvideo-tx\";subprotocol=\"MCVideo\";ordered=true\r\n";
    let (_socket, _certificate, offer) = join_offer(mapping).await;
    let profile = ProfileFlags {
        floor_fmtp: Some("mc_queueing".into()),
        transmission_control_formats: vec![ControlFormat::Mcvideo],
        floor_channel_label: Some("mcvideo-tx".into()),
        ..Default::default()
    };
    let answer = ok_sdp_text(&join_with(&engine, "a", offer, profile).await);
    let section = data_channel_lines(&answer);
    assert_eq!(
        section[section.len() - 2..],
        [
            "a=dcmap:0 label=\"mcvideo-tx\";subprotocol=\"MCVideo\";ordered=true",
            "a=dcsa:0 fmtp:MCVideo mc_queueing",
        ],
        "{answer}"
    );
}

/// The `forward_join` seat whose offer maps the floor channel on `stream`: the browser opens it with
/// no DCEP, so a Floor Request arrives and a Floor Granted goes back.
async fn negotiated_join_round_trip(stream: u16, role: DtlsRole, setup: &str) {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let app_events = engine.app_event_receiver(CLIENT).expect("queue");
    let socket = Arc::new(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind"),
    );
    let certificate = DtlsCertificate::generate().expect("browser certificate");
    let mut offer = browser_offer(
        socket.local_addr().expect("addr"),
        &certificate,
        setup,
        true,
    );
    offer.push_str(&format!(
        "a=dcmap:{stream} label=\"mcptt-floor\";subprotocol=\"MCPTT\";ordered=true\r\n"
    ));
    let answer = ok_sdp_text(&join_with(&engine, "a", offer, floor_profile(FLOOR_FMTP)).await);
    assert!(
        answer.contains(&format!("a=dcmap:{stream} label=\"mcptt-floor\"")),
        "{answer}"
    );
    let parsed = sdp::parse(&answer).expect("answer");
    let fingerprint = parsed.fingerprint.clone().expect("engine fingerprint");
    let browser = Browser::start_with(
        socket,
        parsed.remote_rtp,
        (certificate, &fingerprint, role),
        BrowserOptions {
            negotiated: Some((stream, "mcptt-floor")),
            ..BrowserOptions::default()
        },
    );
    browser
        .expect(|event| matches!(event, DataChannelEvent::Connected))
        .await;
    // No Order::Open: the floor request is the first thing on the stream.
    browser.order(Order::Binary(FLOOR_REQUEST.to_vec()));
    let Event::RtcpApp {
        conference_id,
        from_tag,
        stream: app_stream,
        subtype,
        ..
    } = next_app(&app_events).await
    else {
        panic!("an rtcp_app event");
    };
    assert_eq!(
        (
            conference_id.as_deref(),
            from_tag.as_str(),
            app_stream,
            subtype
        ),
        (Some(ROOM), "a", RtcpAppStream::Floor, 0)
    );
    assert!(matches!(
        send_floor(&engine, "a", Some(0x5566_7788)).await,
        CmdResult::Ok { .. }
    ));
    let DataChannelEvent::Message {
        stream_id,
        binary,
        data,
    } = browser
        .expect(|event| matches!(event, DataChannelEvent::Message { .. }))
        .await
    else {
        panic!("a message");
    };
    assert!(binary);
    assert_eq!(stream_id, stream);
    assert_eq!(&data[8..12], b"MCPT", "the Floor Granted APP packet");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_negotiated_floor_channel_carries_floor_control_with_no_dcep() {
    negotiated_join_round_trip(0, DtlsRole::Client, "active").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_negotiated_stream_is_whatever_id_the_offer_mapped() {
    negotiated_join_round_trip(2, DtlsRole::Client, "active").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_negotiated_floor_channel_works_when_the_engine_is_the_dtls_client() {
    negotiated_join_round_trip(1, DtlsRole::Server, "actpass").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_that_maps_nothing_still_opens_the_floor_by_dcep() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let app_events = engine.app_event_receiver(CLIENT).expect("queue");
    let (socket, certificate, offer) = join_offer("").await;
    let answer = ok_sdp_text(&join_with(&engine, "a", offer, floor_profile(FLOOR_FMTP)).await);
    let parsed = sdp::parse(&answer).expect("answer");
    let fingerprint = parsed.fingerprint.clone().expect("engine fingerprint");
    let browser = Browser::start(
        socket,
        parsed.remote_rtp,
        certificate,
        &fingerprint,
        DtlsRole::Client,
    );
    browser
        .expect(|event| matches!(event, DataChannelEvent::Connected))
        .await;
    let early = send_floor(&engine, "a", None).await;
    assert!(matches!(early, CmdResult::Error { .. }), "{early:?}");
    browser.order(Order::Open("mcptt-floor"));
    browser
        .expect(|event| matches!(event, DataChannelEvent::ChannelOpened { .. }))
        .await;
    browser.order(Order::Binary(FLOOR_REQUEST.to_vec()));
    assert!(matches!(next_app(&app_events).await, Event::RtcpApp { .. }));
}

#[tokio::test]
async fn a_forward_offer_maps_the_floor_channel_on_the_odd_stream_with_its_fmtp() {
    let engine = engine_with_dispatcher();
    let offer = ok_sdp_text(
        &offer_browser(&engine, "a", webrtc_profile(true), ForwardMedia::Translate).await,
    );
    let section = data_channel_lines(&offer);
    // RFC 8864 §6.1: the engine offers actpass, so it is the DTLS server when the answer is active:
    // the server's stream ids are odd.
    assert_eq!(
        section[section.len() - 2..],
        [
            "a=dcmap:1 label=\"mcptt-floor\";subprotocol=\"MCPTT\";ordered=true",
            "a=dcsa:1 fmtp:MCPTT mc_queueing;mc_priority=5;mc_granted",
        ],
        "{offer}"
    );
}

#[tokio::test]
async fn a_forward_offer_without_a_floor_fmtp_maps_nothing() {
    let engine = engine_with_dispatcher();
    let offer = ok_sdp_text(
        &offer_browser(&engine, "a", webrtc_profile(false), ForwardMedia::Translate).await,
    );
    assert!(
        !offer.contains("a=dcmap:") && !offer.contains("a=dcsa:"),
        "{offer}"
    );
}

#[tokio::test]
async fn an_mcvideo_forward_offer_maps_its_label_and_token() {
    let engine = engine_with_dispatcher();
    let profile = ProfileFlags {
        transmission_control_formats: vec![ControlFormat::Mcvideo],
        floor_channel_label: Some("mcvideo-tx".into()),
        floor_fmtp: Some("mc_queueing".into()),
        ..webrtc_profile(true)
    };
    let offer = ok_sdp_text(&offer_browser(&engine, "a", profile, ForwardMedia::Translate).await);
    assert!(
        offer.contains(
            "a=dcmap:1 label=\"mcvideo-tx\";subprotocol=\"MCVideo\";ordered=true\r\n\
             a=dcsa:1 fmtp:MCVideo mc_queueing\r\n"
        ),
        "{offer}"
    );
}

#[tokio::test]
async fn a_forward_offer_with_a_line_break_in_the_fmtp_is_refused() {
    let engine = engine_with_dispatcher();
    let mut profile = webrtc_profile(true);
    profile.floor_fmtp = Some("mc_granted\r\na=sendrecv".into());
    let refused = offer_browser(&engine, "a", profile, ForwardMedia::Translate).await;
    assert!(matches!(refused, CmdResult::Error { .. }), "{refused:?}");
}

/// The answer to a `forward_offer`, with `mapping` on its data channel section, and the browser
/// started on its negotiated stream (`None`: it opens by DCEP).
async fn answered_floor(
    engine: &Engine<UdpLoopbackDatapath>,
    mapping: &str,
    negotiated: Option<(u16, &'static str)>,
) -> Browser {
    let mut answering = browser_answering(engine, "a", "active", true).await;
    answering.answer.push_str(mapping);
    let answer = answering.answer.clone();
    let browser = Browser::start_with(
        answering.socket,
        answering.engine,
        (
            answering.certificate,
            &answering.fingerprint,
            DtlsRole::Client,
        ),
        BrowserOptions {
            negotiated,
            ..BrowserOptions::default()
        },
    );
    let answered = answer_browser(engine, "a", answer).await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    browser
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_repeats_the_mapping_negotiates_the_floor_channel_with_no_dcep() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let app_events = engine.app_event_receiver(CLIENT).expect("queue");
    let mapping = "a=dcmap:1 label=\"mcptt-floor\";subprotocol=\"MCPTT\";ordered=true\r\n\
                   a=dcsa:1 fmtp:MCPTT mc_queueing\r\n";
    let browser = answered_floor(&engine, mapping, Some((1, "mcptt-floor"))).await;
    browser
        .expect(|event| matches!(event, DataChannelEvent::Connected))
        .await;
    browser.order(Order::Binary(FLOOR_REQUEST.to_vec()));
    assert!(matches!(next_app(&app_events).await, Event::RtcpApp { .. }));
    assert!(matches!(
        send_floor(&engine, "a", Some(0x5566_7788)).await,
        CmdResult::Ok { .. }
    ));
    let DataChannelEvent::Message { stream_id, .. } = browser
        .expect(|event| matches!(event, DataChannelEvent::Message { .. }))
        .await
    else {
        panic!("a message");
    };
    assert_eq!(stream_id, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_without_the_mapping_leaves_the_floor_to_dcep() {
    // RFC 8864 §6.5: no dcmap in the answer is a declined mapping; the browser may still open by DCEP.
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let app_events = engine.app_event_receiver(CLIENT).expect("queue");
    let browser = answered_floor(&engine, "", None).await;
    browser
        .expect(|event| matches!(event, DataChannelEvent::Connected))
        .await;
    assert!(matches!(
        send_floor(&engine, "a", None).await,
        CmdResult::Error { .. }
    ));
    browser.order(Order::Open("mcptt-floor"));
    browser
        .expect(|event| matches!(event, DataChannelEvent::ChannelOpened { .. }))
        .await;
    browser.order(Order::Binary(FLOOR_REQUEST.to_vec()));
    assert!(matches!(next_app(&app_events).await, Event::RtcpApp { .. }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_maps_the_floor_on_another_stream_is_not_negotiated() {
    // RFC 8864 §6.4: an answer repeats the offered stream id; another id is not an acceptance.
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let mapping = "a=dcmap:3 label=\"mcptt-floor\";subprotocol=\"MCPTT\";ordered=true\r\n";
    let browser = answered_floor(&engine, mapping, None).await;
    browser
        .expect(|event| matches!(event, DataChannelEvent::Connected))
        .await;
    assert!(matches!(
        send_floor(&engine, "a", None).await,
        CmdResult::Error { .. }
    ));
}
