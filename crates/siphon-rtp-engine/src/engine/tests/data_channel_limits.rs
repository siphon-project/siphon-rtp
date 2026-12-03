#![cfg(test)]

//! The data channel limits the operator configures are the ones every leg runs under, end to end:
//! the `a=max-message-size` each SDP the engine writes advertises (RFC 8841 §6.1), what the SCTP host
//! accepts, and what the metrics count. The peer is the in-process browser of the other data channel
//! tests; everything on the engine's side is the production path.

use super::data_only::{
    answer_local, answer_text, bound, data_only_offer, engine_fingerprint, nominate, PEER_PWD,
    PEER_UFRAG,
};
use super::webrtc_data_channels::{connected, next_data, opened, CALL, LEG};
use super::webrtc_floor_channel::{browser_offer, Browser, Order, ROOM};
use super::*;
use crate::data_channel_metrics::MessageDirection;
use crate::data_channel_settings::DataChannelSettings;
use crate::srtp_bridge::run_redirect_dispatcher;
use siphon_rtp_dtls::{DataChannelLimits, DtlsCertificate, DtlsRole};
use siphon_rtp_proto::{DataChannelCloseReason, Event as ControlEvent, ForwardMedia};

/// Limits no default shares: 4 KiB messages, 3 per burst, 1 a second.
const SMALL_SIZE: usize = 4096;

fn settings(limits: DataChannelLimits) -> DataChannelSettings {
    DataChannelSettings {
        limits,
        ..DataChannelSettings::default()
    }
}

fn small_size() -> DataChannelSettings {
    settings(DataChannelLimits {
        max_message_size: SMALL_SIZE,
        ..DataChannelLimits::default()
    })
}

pub(super) fn engine_with(settings: DataChannelSettings) -> Engine<UdpLoopbackDatapath> {
    let engine = Engine::new(UdpLoopbackDatapath::new()).with_data_channel_settings(settings);
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    engine
}

/// A data-only leg behind ICE, nominated, with a browser connected on its association.
async fn connected_leg(engine: &Engine<UdpLoopbackDatapath>) -> (Browser, String) {
    let (_signalled, signalled_address) = bound().await;
    let (socket, _) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    let offer = data_only_offer(
        signalled_address,
        &certificate,
        "actpass",
        Some((PEER_UFRAG, PEER_PWD)),
    );
    let answer_sdp = answer_text(engine, offer).await;
    let answer = sdp::parse_data_only(&answer_sdp).expect("a data-only answer");
    assert!(nominate(&socket, &answer.info, PEER_UFRAG, 100, 1).await);
    let browser = Browser::start(
        socket,
        answer.info.remote_rtp,
        certificate,
        &engine_fingerprint(&answer),
        DtlsRole::Server,
    );
    connected(&browser).await;
    (browser, answer_sdp)
}

fn lines(text: &str) -> Vec<&str> {
    text.split("\r\n").collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_data_only_answer_offer_and_reoffer_advertise_the_configured_size() {
    let engine = engine_with(small_size());
    let _events = engine.register_client(CLIENT);
    let (_signalled, address) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");

    // answer_local
    let answer = answer_text(
        &engine,
        data_only_offer(address, &certificate, "actpass", None),
    )
    .await;
    assert!(
        lines(&answer).contains(&"a=max-message-size:4096"),
        "{answer}"
    );
    assert!(!answer.contains("a=max-message-size:65536"), "{answer}");

    // a session re-offer of the same call
    let reoffered = ok_sdp_text(
        &engine
            .handle(
                CLIENT,
                Command::Reoffer {
                    call_id: CALL.into(),
                    from_tag: LEG.into(),
                    sdp: data_only_offer(address, &certificate, "actpass", None),
                    profile: ProfileFlags::default(),
                },
            )
            .await,
    );
    assert!(
        lines(&reoffered).contains(&"a=max-message-size:4096"),
        "{reoffered}"
    );

    // offer_local
    let offered = ok_sdp_text(
        &engine
            .handle(
                CLIENT,
                Command::OfferLocal {
                    call_id: "offered-call".into(),
                    from_tag: LEG.into(),
                    profile: ProfileFlags {
                        transport_protocol: Some("UDP/DTLS/SCTP".into()),
                        ..Default::default()
                    },
                },
            )
            .await,
    );
    assert!(
        lines(&offered).contains(&"a=max-message-size:4096"),
        "{offered}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_bundled_data_channel_sections_advertise_the_configured_size_too() {
    // A browser offer with audio and a data channel, answered locally (the floor's shape).
    let engine = engine_with(small_size());
    let _events = engine.register_client(CLIENT);
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let certificate = DtlsCertificate::generate().expect("certificate");
    let offer = browser_offer(
        socket.local_addr().expect("address"),
        &certificate,
        "actpass",
        true,
    );
    let answer = ok_sdp_text(
        &engine
            .handle(
                CLIENT,
                Command::AnswerLocal {
                    call_id: CALL.into(),
                    from_tag: LEG.into(),
                    sdp: offer,
                    profile: ProfileFlags::default(),
                },
            )
            .await,
    );
    assert!(
        lines(&answer).contains(&"a=max-message-size:4096"),
        "{answer}"
    );
    assert!(!answer.contains("a=max-message-size:65536"), "{answer}");

    // The offer to a browser seat of a forwarding room.
    let offer = ok_sdp_text(
        &engine
            .handle(
                CLIENT,
                Command::ForwardOffer {
                    media: ForwardMedia::Translate,
                    conference_id: ROOM.into(),
                    from_tag: "seat".into(),
                    profile: ProfileFlags {
                        transport_protocol: Some("UDP/TLS/RTP/SAVPF".into()),
                        floor_fmtp: Some("mcptt-floor".into()),
                        ..Default::default()
                    },
                },
            )
            .await,
    );
    assert!(
        lines(&offer).contains(&"a=max-message-size:4096"),
        "{offer}"
    );
    assert!(!offer.contains("a=max-message-size:65536"), "{offer}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_host_refuses_a_message_over_the_configured_size_and_the_close_is_counted() {
    let engine = engine_with(small_size());
    let _events = engine.register_client(CLIENT);
    let inbox = engine.data_event_receiver(CLIENT).expect("data queue");
    let (browser, _answer) = connected_leg(&engine).await;
    opened(&browser, "chat").await;
    let metrics = engine.metrics().data_channel().clone();

    // Within the limit: delivered, and counted with its length.
    browser.order(Order::Binary(vec![7; 3000]));
    loop {
        match next_data(&inbox).await {
            ControlEvent::DataChannelMessage { payload, .. } => {
                assert!(!payload.is_empty());
                break;
            }
            ControlEvent::DataChannelOpen { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(metrics.messages(MessageDirection::In), 1);
    assert_eq!(metrics.bytes(MessageDirection::In), 3000);

    // Over it: the channel closes with `too_large` and nothing is delivered.
    browser.order(Order::Binary(vec![9; SMALL_SIZE + 1]));
    match next_data(&inbox).await {
        ControlEvent::DataChannelClosed { reason, .. } => {
            assert_eq!(reason, DataChannelCloseReason::TooLarge);
        }
        ControlEvent::DataChannelMessage { .. } => panic!("the oversize message was delivered"),
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(metrics.closes(DataChannelCloseReason::TooLarge), 1);
    assert_eq!(
        metrics.messages(MessageDirection::In),
        1,
        "never delivered, never counted"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_host_refuses_a_burst_over_the_configured_rate_and_the_close_is_counted() {
    let engine = engine_with(settings(DataChannelLimits {
        max_messages_per_second: 1,
        burst: 3,
        ..DataChannelLimits::default()
    }));
    let _events = engine.register_client(CLIENT);
    let inbox = engine.data_event_receiver(CLIENT).expect("data queue");
    let (browser, _answer) = connected_leg(&engine).await;
    opened(&browser, "chat").await;
    browser.order(Order::Numbered(40));
    let mut delivered = 0;
    loop {
        match next_data(&inbox).await {
            ControlEvent::DataChannelMessage { .. } => delivered += 1,
            ControlEvent::DataChannelClosed { reason, .. } => {
                assert_eq!(reason, DataChannelCloseReason::Rate);
                break;
            }
            ControlEvent::DataChannelOpen { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(
        (3..=5).contains(&delivered),
        "a burst of 3 at 1 per second lets about 3 through, got {delivered}"
    );
    assert_eq!(
        engine
            .metrics()
            .data_channel()
            .closes(DataChannelCloseReason::Rate),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_engine_sends_is_counted_outbound() {
    let engine = engine_with(DataChannelSettings::default());
    let _events = engine.register_client(CLIENT);
    let inbox = engine.data_event_receiver(CLIENT).expect("data queue");
    let (browser, _answer) = connected_leg(&engine).await;
    opened(&browser, "chat").await;
    // The channel is reported open before the engine may send on it.
    assert!(matches!(
        next_data(&inbox).await,
        ControlEvent::DataChannelOpen { .. }
    ));
    let sent = engine
        .handle(
            CLIENT,
            super::webrtc_data_channels::send(Some("chat"), None, false, "twelve bytes"),
        )
        .await;
    assert!(matches!(sent, CmdResult::Ok { .. }), "{sent:?}");
    let metrics = engine.metrics().data_channel().clone();
    assert_eq!(metrics.messages(MessageDirection::Out), 1);
    assert_eq!(metrics.bytes(MessageDirection::Out), 12);
    // The unused import guard for the helper that builds a data-only answer.
    let _ = answer_local;
}
