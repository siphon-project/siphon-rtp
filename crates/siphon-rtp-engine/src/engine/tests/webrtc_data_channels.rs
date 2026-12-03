//! General WebRTC data channels (RFC 8831) on a DTLS leg, end to end on the UDP-loopback datapath:
//! the `data_channel_*` events, `send_data_channel` and `open_data_channel`. The browser is the same
//! in-process peer the floor channel tests use (a DTLS session with an SCTP association and DCEP on
//! top); the engine's DTLS driver, SCTP association, channel router and event queue are the production
//! ones.

use super::webrtc_floor_channel::{
    browser_offer, engine_with_dispatcher, next_app, Browser, Order, FLOOR_REQUEST, NEGATIVE, SHORT,
};
use super::*;
use crate::data_events::{DataEventReceiver, DATA_EVENT_QUEUE_CAPACITY};
use siphon_rtp_dtls::{DataChannelEvent, DtlsCertificate, DtlsRole};
use siphon_rtp_proto::{DataChannelCloseReason, RtcpAppStream};

pub(super) const CALL: &str = "chat-call";
pub(super) const LEG: &str = "caller";

/// A single-leg `answer_local` of a browser offer, with the browser started against the answer.
async fn local_leg(
    engine: &Engine<UdpLoopbackDatapath>,
    setup: &str,
    role: DtlsRole,
) -> (Browser, String) {
    let socket = Arc::new(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind"),
    );
    let address = socket.local_addr().expect("addr");
    let certificate = DtlsCertificate::generate().expect("browser certificate");
    let offer = browser_offer(address, &certificate, setup, true);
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
    let parsed = sdp::parse(&answer).expect("answer");
    let fingerprint = parsed.fingerprint.clone().expect("fingerprint");
    let browser = Browser::start(socket, parsed.remote_rtp, certificate, &fingerprint, role);
    (browser, answer)
}

pub(super) async fn next_data(events: &DataEventReceiver) -> Event {
    tokio::time::timeout(SHORT, events.recv())
        .await
        .expect("a data channel event in time")
}

pub(super) async fn connected(browser: &Browser) {
    browser
        .expect(|event| matches!(event, DataChannelEvent::Connected))
        .await;
}

pub(super) async fn opened(browser: &Browser, label: &'static str) {
    browser.order(Order::Open(label));
    browser
        .expect(|event| matches!(event, DataChannelEvent::ChannelOpened { .. }))
        .await;
}

pub(super) fn send(
    label: Option<&str>,
    stream_id: Option<u16>,
    binary: bool,
    payload: &str,
) -> Command {
    Command::SendDataChannel {
        call_id: CALL.into(),
        from_tag: LEG.into(),
        label: label.map(Into::into),
        stream_id,
        binary,
        payload: payload.into(),
    }
}

pub(super) fn error_reason(result: &CmdResult) -> &str {
    match result {
        CmdResult::Error { reason } => reason,
        other => panic!("expected an error, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_opened_chat_channel_carries_text_and_binary_in_order_both_ways_and_closes() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let inbox = engine.data_event_receiver(CLIENT).expect("data queue");
    let (browser, _answer) = local_leg(&engine, "active", DtlsRole::Client).await;
    connected(&browser).await;
    opened(&browser, "chat").await;

    assert_eq!(
        next_data(&inbox).await,
        Event::DataChannelOpen {
            call_id: CALL.into(),
            from_tag: LEG.into(),
            label: "chat".into(),
            stream_id: 0,
            protocol: String::new(),
        }
    );

    // Inbound: text, binary, text, in order, with the right flags and encodings (RFC 8831 §8).
    browser.order(Order::Text("hello"));
    browser.order(Order::Binary(vec![0x00, 0x01, 0x02, 0xFF]));
    browser.order(Order::Text("last"));
    let expected = [(false, "hello"), (true, "AAEC/w=="), (false, "last")];
    for (binary, payload) in expected {
        assert_eq!(
            next_data(&inbox).await,
            Event::DataChannelMessage {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                label: "chat".into(),
                stream_id: 0,
                binary,
                payload: payload.into(),
            }
        );
    }

    // Outbound by label (text) and by stream (binary).
    let sent = engine
        .handle(CLIENT, send(Some("chat"), None, false, "from the engine"))
        .await;
    assert!(matches!(sent, CmdResult::Ok { .. }), "{sent:?}");
    let DataChannelEvent::Message { binary, data, .. } = browser
        .expect(|event| matches!(event, DataChannelEvent::Message { .. }))
        .await
    else {
        panic!("a message");
    };
    assert!(!binary, "a string message reaches the peer as a string");
    assert_eq!(&data[..], b"from the engine");
    let sent = engine
        .handle(CLIENT, send(None, Some(0), true, "AAEC/w=="))
        .await;
    assert!(matches!(sent, CmdResult::Ok { .. }), "{sent:?}");
    let DataChannelEvent::Message { binary, data, .. } = browser
        .expect(|event| matches!(event, DataChannelEvent::Message { .. }))
        .await
    else {
        panic!("a message");
    };
    assert!(binary, "a binary message reaches the peer as binary");
    assert_eq!(&data[..], &[0x00, 0x01, 0x02, 0xFF]);

    // The peer closes it.
    browser.order(Order::Close);
    assert_eq!(
        next_data(&inbox).await,
        Event::DataChannelClosed {
            call_id: CALL.into(),
            from_tag: LEG.into(),
            label: "chat".into(),
            stream_id: 0,
            reason: DataChannelCloseReason::Peer,
        }
    );
    let refused = engine
        .handle(CLIENT, send(Some("chat"), None, false, "too late"))
        .await;
    assert_eq!(error_reason(&refused), "not_open");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_floor_label_keeps_rtcp_app_and_never_becomes_a_generic_event() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let app_events = engine.app_event_receiver(CLIENT).expect("app queue");
    let data = engine.data_event_receiver(CLIENT).expect("data queue");
    let (browser, _answer) = local_leg(&engine, "active", DtlsRole::Client).await;
    connected(&browser).await;
    opened(&browser, "mcptt-floor").await;
    browser.order(Order::Binary(FLOOR_REQUEST.to_vec()));
    let Event::RtcpApp {
        stream, subtype, ..
    } = next_app(&app_events).await
    else {
        panic!("rtcp_app");
    };
    assert_eq!((stream, subtype), (RtcpAppStream::Floor, 0));
    assert!(
        tokio::time::timeout(NEGATIVE, data.recv()).await.is_err(),
        "the floor channel raises no data channel event"
    );
    // It is not reachable through the generic verbs either.
    let by_label = engine
        .handle(CLIENT, send(Some("mcptt-floor"), None, true, "AAAA"))
        .await;
    assert_eq!(error_reason(&by_label), "not_open");
    let by_stream = engine
        .handle(CLIENT, send(None, Some(0), true, "AAAA"))
        .await;
    assert_eq!(error_reason(&by_stream), "not_open");
    let opened = engine
        .handle(
            CLIENT,
            Command::OpenDataChannel {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                label: "mcptt-floor".into(),
                protocol: None,
            },
        )
        .await;
    assert!(error_reason(&opened).contains("floor"), "{opened:?}");
}

async fn open_from_the_engine(
    engine: &Engine<UdpLoopbackDatapath>,
    setup: &str,
    role: DtlsRole,
    first_stream: u16,
) {
    let data = engine.data_event_receiver(CLIENT).expect("data queue");
    let (browser, _answer) = local_leg(engine, setup, role).await;
    connected(&browser).await;
    // Before the SCTP association is up an open is `not_open` (the browser connecting says nothing
    // about the engine's side), so retry until it is.
    let deadline = tokio::time::Instant::now() + SHORT;
    let result = loop {
        let result = engine
            .handle(
                CLIENT,
                Command::OpenDataChannel {
                    call_id: CALL.into(),
                    from_tag: LEG.into(),
                    label: "signalling".into(),
                    protocol: Some("v1.example".into()),
                },
            )
            .await;
        if !matches!(&result, CmdResult::Error { reason } if reason == "not_open")
            || tokio::time::Instant::now() > deadline
        {
            break result;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let CmdResult::Ok {
        stream_id: Some(stream_id),
        ..
    } = result
    else {
        panic!("expected a stream id, got {result:?}");
    };
    // RFC 8832 §6: the DTLS client uses even stream identifiers, the server odd.
    assert_eq!(stream_id, first_stream);
    let DataChannelEvent::ChannelOpened {
        label, protocol, ..
    } = browser
        .expect(|event| matches!(event, DataChannelEvent::ChannelOpened { .. }))
        .await
    else {
        panic!("opened");
    };
    assert_eq!(
        (label.as_str(), protocol.as_str()),
        ("signalling", "v1.example")
    );
    // The event follows the peer's ACK.
    assert_eq!(
        next_data(&data).await,
        Event::DataChannelOpen {
            call_id: CALL.into(),
            from_tag: LEG.into(),
            label: "signalling".into(),
            stream_id,
            protocol: "v1.example".into(),
        }
    );
    // And the channel carries traffic both ways.
    browser.order(Order::Text("ping"));
    assert!(matches!(
        next_data(&data).await,
        Event::DataChannelMessage { payload, .. } if payload == "ping"
    ));
    let sent = engine
        .handle(CLIENT, send(None, Some(stream_id), false, "pong"))
        .await;
    assert!(matches!(sent, CmdResult::Ok { .. }), "{sent:?}");
    browser
        .expect(|event| matches!(event, DataChannelEvent::Message { .. }))
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_engine_opened_channel_takes_an_odd_stream_when_the_engine_is_the_dtls_server() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    open_from_the_engine(&engine, "active", DtlsRole::Client, 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_engine_opened_channel_takes_an_even_stream_when_the_engine_is_the_dtls_client() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    open_from_the_engine(&engine, "actpass", DtlsRole::Server, 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_that_does_not_drain_has_the_channel_closed_with_overflow_and_loses_nothing_before_it(
) {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let data = engine.data_event_receiver(CLIENT).expect("data queue");
    let (browser, _answer) = local_leg(&engine, "active", DtlsRole::Client).await;
    connected(&browser).await;
    opened(&browser, "chat").await;
    // Far more than the queue holds, while nothing drains it.
    browser.order(Order::Numbered(DATA_EVENT_QUEUE_CAPACITY + 64));
    // The engine resets the stream, which the peer sees as the channel closing.
    browser
        .expect(|event| matches!(event, DataChannelEvent::ChannelClosed { .. }))
        .await;

    let mut heard = Vec::new();
    while let Ok(event) = tokio::time::timeout(NEGATIVE, data.recv()).await {
        heard.push(event);
    }
    assert!(
        matches!(heard.first(), Some(Event::DataChannelOpen { .. })),
        "{:?}",
        heard.first()
    );
    let (closed, delivered) = heard[1..].split_last().expect("a close");
    assert_eq!(
        closed,
        &Event::DataChannelClosed {
            call_id: CALL.into(),
            from_tag: LEG.into(),
            label: "chat".into(),
            stream_id: 0,
            reason: DataChannelCloseReason::Overflow,
        }
    );
    // The queue holds its bound: the open, the close that was reserved for it, and the rest messages.
    assert_eq!(delivered.len(), DATA_EVENT_QUEUE_CAPACITY - 2);
    // Every message before the close arrived, in order, none skipped.
    for (index, event) in delivered.iter().enumerate() {
        match event {
            Event::DataChannelMessage { payload, .. } => {
                assert_eq!(payload, &index.to_string(), "message {index} out of order");
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sends_say_not_open_too_large_and_refuse_a_party_that_does_not_own_the_call() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let _other = engine.register_client(ClientId(2));
    let (browser, _answer) = local_leg(&engine, "active", DtlsRole::Client).await;
    connected(&browser).await;

    // Nothing is open yet.
    let early = engine
        .handle(CLIENT, send(Some("chat"), None, false, "x"))
        .await;
    assert_eq!(error_reason(&early), "not_open");

    opened(&browser, "chat").await;
    let oversize = "a".repeat(64 * 1024 + 1);
    let large = engine
        .handle(CLIENT, send(Some("chat"), None, false, &oversize))
        .await;
    assert_eq!(error_reason(&large), "too_large");
    // The limit itself is fine, and the channel is still usable after a refusal.
    let at_limit = "a".repeat(64 * 1024);
    let sent = engine
        .handle(CLIENT, send(Some("chat"), None, false, &at_limit))
        .await;
    assert!(matches!(sent, CmdResult::Ok { .. }), "{sent:?}");

    // Another stream that was never opened.
    let unknown_stream = engine.handle(CLIENT, send(None, Some(8), false, "x")).await;
    assert_eq!(error_reason(&unknown_stream), "not_open");

    // Not base64, both selectors, neither selector: refused before any channel is touched.
    let bad_payload = engine
        .handle(CLIENT, send(Some("chat"), None, true, "not base64!"))
        .await;
    assert!(
        error_reason(&bad_payload).contains("base64"),
        "{bad_payload:?}"
    );
    let both = engine
        .handle(CLIENT, send(Some("chat"), Some(0), false, "x"))
        .await;
    assert!(error_reason(&both).contains("exactly one"), "{both:?}");
    let neither = engine.handle(CLIENT, send(None, None, false, "x")).await;
    assert!(
        error_reason(&neither).contains("exactly one"),
        "{neither:?}"
    );

    // Owner-only: another controller sees no such call, and opens nothing on it either.
    let stranger = engine
        .handle(ClientId(2), send(Some("chat"), None, false, "x"))
        .await;
    assert!(
        error_reason(&stranger).contains("unknown call"),
        "{stranger:?}"
    );
    let stranger_open = engine
        .handle(
            ClientId(2),
            Command::OpenDataChannel {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                label: "mine".into(),
                protocol: None,
            },
        )
        .await;
    assert!(
        error_reason(&stranger_open).contains("unknown call"),
        "{stranger_open:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_the_call_reports_every_open_channel_closed_once_with_association_lost() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let data = engine.data_event_receiver(CLIENT).expect("data queue");
    let (browser, _answer) = local_leg(&engine, "active", DtlsRole::Client).await;
    connected(&browser).await;
    opened(&browser, "chat").await;
    opened(&browser, "files").await;
    for _ in 0..2 {
        assert!(matches!(
            next_data(&data).await,
            Event::DataChannelOpen { .. }
        ));
    }
    let deleted = engine
        .handle(
            CLIENT,
            Command::Delete {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                to_tag: None,
            },
        )
        .await;
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
    let mut labels = Vec::new();
    for _ in 0..2 {
        match next_data(&data).await {
            Event::DataChannelClosed { label, reason, .. } => {
                assert_eq!(reason, DataChannelCloseReason::AssociationLost);
                labels.push(label);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    labels.sort();
    assert_eq!(labels, ["chat", "files"]);
    assert!(
        tokio::time::timeout(NEGATIVE, data.recv()).await.is_err(),
        "exactly one close per channel"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_channel_with_undelivered_events_is_closed_with_overflow_and_not_resumed() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let inbox = engine.data_event_receiver(CLIENT).expect("data queue");
    let (browser, _answer) = local_leg(&engine, "active", DtlsRole::Client).await;
    connected(&browser).await;
    opened(&browser, "chat").await;
    assert!(matches!(
        next_data(&inbox).await,
        Event::DataChannelOpen { .. }
    ));
    browser.order(Order::Text("one"));
    assert!(matches!(
        next_data(&inbox).await,
        Event::DataChannelMessage { .. }
    ));
    // The control connection took that message off the queue and died before writing it.
    engine.close_undelivered_data_channel(CALL, LEG, 0);
    assert_eq!(
        next_data(&inbox).await,
        Event::DataChannelClosed {
            call_id: CALL.into(),
            from_tag: LEG.into(),
            label: "chat".into(),
            stream_id: 0,
            reason: DataChannelCloseReason::Overflow,
        }
    );
    // The peer sees the stream reset, and nothing it sends afterwards is delivered as if the channel
    // had carried on.
    browser
        .expect(|event| matches!(event, DataChannelEvent::ChannelClosed { .. }))
        .await;
    assert!(
        tokio::time::timeout(NEGATIVE, inbox.recv()).await.is_err(),
        "no resumed channel, no second close"
    );
    let refused = engine
        .handle(CLIENT, send(Some("chat"), None, false, "x"))
        .await;
    assert_eq!(error_reason(&refused), "not_open");
}

#[tokio::test]
async fn node_info_advertises_data_channels() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let CmdResult::NodeInfo { node } = engine.handle(CLIENT, Command::NodeInfo).await else {
        panic!("node_info answers a node");
    };
    assert!(node.features.iter().any(|name| name == "data_channels"));
}
