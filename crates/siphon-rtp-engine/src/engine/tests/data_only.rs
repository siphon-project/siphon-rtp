#![cfg(test)]

//! A call whose only section is a WebRTC data channel (RFC 8841), end to end on the UDP-loopback
//! datapath. The peer is the in-process browser of the floor channel tests: a DTLS session with an
//! SCTP association and DCEP on top, over a real socket, here optionally keyless (no `use_srtp`) and
//! behind ICE checks of its own. The engine's DTLS driver, ICE responder or agent, SCTP association,
//! channel router and event queue are the production ones.
//!
//! Offers are built from the shapes a browser-based app sends (a data-only `m=application`, BUNDLE
//! of its one mid, `actpass`, `renomination` in the ice-options), with credentials, fingerprints and
//! addresses generated for the test.

use super::webrtc_data_channels::{connected, error_reason, next_data, opened, send, CALL, LEG};
use super::webrtc_floor_channel::{
    engine_with_dispatcher, fingerprint_line, Browser, BrowserOptions, Order,
};
use super::*;
use crate::dtls_bridge::AssociationKeying;
use siphon_rtp_dtls::{DataChannelEvent, DtlsCertificate, DtlsRole};
use siphon_rtp_proto::{DataChannelCloseReason, Event as ControlEvent};

pub(super) const PEER_UFRAG: &str = "pEer";
pub(super) const PEER_PWD: &str = "peerpasswordpeerpassword1";
pub(super) const RESTARTED_UFRAG: &str = "pEr2";
pub(super) const RESTARTED_PWD: &str = "peerpasswordpeerpassword2";
pub(super) const QUIET: Duration = Duration::from_millis(400);

/// The offer of a data-only app: one `m=application` section with its own ICE and DTLS.
pub(super) fn data_only_offer(
    address: SocketAddr,
    certificate: &DtlsCertificate,
    setup: &str,
    ice: Option<(&str, &str)>,
) -> String {
    let mut text = format!(
        "v=0\r\no=- 4611731400430051337 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n\
         a=group:BUNDLE 0\r\nm=application {port} UDP/DTLS/SCTP webrtc-datachannel\r\n\
         c=IN IP4 {ip}\r\n",
        ip = address.ip(),
        port = address.port(),
    );
    if let Some((ufrag, pwd)) = ice {
        text.push_str(&format!(
            "a=candidate:1 1 udp 2113937151 {ip} {port} typ host generation 0\r\n\
             a=ice-ufrag:{ufrag}\r\na=ice-pwd:{pwd}\r\na=ice-options:trickle renomination\r\n",
            ip = address.ip(),
            port = address.port(),
        ));
    }
    text.push_str(&format!(
        "{fingerprint}a=setup:{setup}\r\na=mid:0\r\na=sctp-port:5000\r\n\
         a=max-message-size:262144\r\n",
        fingerprint = fingerprint_line(certificate),
    ));
    text
}

pub(super) async fn bound() -> (Arc<UdpSocket>, SocketAddr) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let address = socket.local_addr().expect("address");
    (Arc::new(socket), address)
}

async fn answer_local_with(
    engine: &Engine<UdpLoopbackDatapath>,
    offer: String,
    profile: ProfileFlags,
) -> CmdResult {
    engine
        .handle(
            CLIENT,
            Command::AnswerLocal {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                sdp: offer,
                profile,
            },
        )
        .await
}

pub(super) async fn answer_text(engine: &Engine<UdpLoopbackDatapath>, offer: String) -> String {
    ok_sdp_text(&answer_local_with(engine, offer, ProfileFlags::default()).await)
}

pub(super) async fn answer_local(
    engine: &Engine<UdpLoopbackDatapath>,
    offer: String,
) -> sdp::DataOnlyOffer {
    sdp::parse_data_only(&answer_text(engine, offer).await)
        .expect("the answer is a data-only description")
}

pub(super) fn engine_fingerprint(answer: &sdp::DataOnlyOffer) -> sdp::Fingerprint {
    answer.info.fingerprint.clone().expect("engine fingerprint")
}

pub(super) fn near_endpoint(engine: &Engine<UdpLoopbackDatapath>) -> EndpointId {
    engine.calls.get(CALL).expect("the call").near.rtp.id
}

/// The datapath-level ICE check a peer sends under `ufrag`, nominating with USE-CANDIDATE.
pub(super) fn check_for(
    answer: &sdp::MediaInfo,
    ufrag: &str,
    priority: u32,
    transaction: u8,
) -> Vec<u8> {
    let username = format!(
        "{}:{ufrag}",
        answer.ice_ufrag.as_deref().expect("engine ufrag")
    );
    siphon_rtp_stun::client::binding_request_ice(
        &[transaction; 12],
        &username,
        answer.ice_pwd.as_deref().expect("engine pwd").as_bytes(),
        priority,
        siphon_rtp_stun::client::IceRole::Controlling(1),
        true,
    )
}

/// [`nominate`] over the socket a running [`Browser`] reads, which would otherwise take the engine's
/// answer: the check leaves through the browser and the answer comes back on its STUN channel.
pub(super) async fn nominate_via(
    browser: &Browser,
    stun: &flume::Receiver<(SocketAddr, Vec<u8>)>,
    answer: &sdp::MediaInfo,
    ufrag: &str,
    (priority, transaction): (u32, u8),
) -> bool {
    browser.order(Order::Raw(
        check_for(answer, ufrag, priority, transaction),
        answer.remote_rtp,
    ));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while let Ok(Ok((_, datagram))) = tokio::time::timeout_at(deadline, stun.recv_async()).await {
        if siphon_rtp_stun::parse(&datagram)
            .is_ok_and(|message| message.message_type == siphon_rtp_stun::BINDING_SUCCESS)
        {
            return true;
        }
    }
    false
}

pub(super) async fn nominate(
    socket: &UdpSocket,
    answer: &sdp::MediaInfo,
    ufrag: &str,
    priority: u32,
    transaction: u8,
) -> bool {
    let check = check_for(answer, ufrag, priority, transaction);
    socket
        .send_to(&check, answer.remote_rtp)
        .await
        .expect("check");
    let mut buffer = [0u8; 2048];
    for _ in 0..20 {
        let Ok(Ok((length, _))) =
            timeout(Duration::from_millis(50), socket.recv_from(&mut buffer)).await
        else {
            continue;
        };
        if siphon_rtp_stun::parse(&buffer[..length])
            .is_ok_and(|message| message.message_type == siphon_rtp_stun::BINDING_SUCCESS)
        {
            return true;
        }
    }
    false
}

async fn datagrams_within(socket: &UdpSocket, window: Duration) -> Vec<u8> {
    let deadline = tokio::time::Instant::now() + window;
    let mut buffer = [0u8; 2048];
    let mut first_bytes = Vec::new();
    while let Ok(Ok((length, _))) =
        tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await
    {
        if length > 0 {
            first_bytes.push(buffer[0]);
        }
    }
    first_bytes
}

/// Both directions of the `chat` channel the peer opens: what the engine receives is an event, what
/// it sends is a verb.
pub(super) async fn chat_both_ways(
    engine: &Engine<UdpLoopbackDatapath>,
    browser: &Browser,
    inbox: &crate::data_events::DataEventReceiver,
    text: &'static str,
) {
    browser.order(Order::Text(text));
    loop {
        match next_data(inbox).await {
            ControlEvent::DataChannelMessage {
                label,
                binary,
                payload,
                ..
            } => {
                assert_eq!(
                    (label.as_str(), binary, payload.as_str()),
                    ("chat", false, text)
                );
                break;
            }
            ControlEvent::DataChannelOpen { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    let sent = engine
        .handle(CLIENT, send(Some("chat"), None, false, text))
        .await;
    assert!(matches!(sent, CmdResult::Ok { .. }), "{sent:?}");
    let DataChannelEvent::Message { data, .. } = browser
        .expect(|event| matches!(event, DataChannelEvent::Message { .. }))
        .await
    else {
        panic!("a message");
    };
    assert_eq!(&data[..], text.as_bytes());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_answer_to_a_data_only_offer_is_written_line_by_line() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let (_socket, address) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    let offer = data_only_offer(
        address,
        &certificate,
        "actpass",
        Some((PEER_UFRAG, PEER_PWD)),
    );
    let text = answer_text(&engine, offer).await;
    let answer = sdp::parse_data_only(&text).expect("answer");
    let lines: Vec<&str> = text.split("\r\n").collect();
    let port = answer.info.remote_rtp.port();
    let ufrag = answer.info.ice_ufrag.clone().expect("ufrag");
    let pwd = answer.info.ice_pwd.clone().expect("pwd");
    let fingerprint = engine
        .engine_fingerprint()
        .expect("fingerprint")
        .to_attribute_value();
    let expected = [
        "v=0".to_string(),
        format!(
            "o=- {} 1 IN IP4 127.0.0.1",
            lines[1].split(' ').nth(1).expect("session id")
        ),
        "s=-".to_string(),
        "t=0 0".to_string(),
        "a=ice-lite".to_string(),
        "a=group:BUNDLE 0".to_string(),
        format!("m=application {port} UDP/DTLS/SCTP webrtc-datachannel"),
        "c=IN IP4 127.0.0.1".to_string(),
        "a=mid:0".to_string(),
        format!("a=ice-ufrag:{ufrag}"),
        format!("a=ice-pwd:{pwd}"),
        "a=ice-options:ice2".to_string(),
        lines[12].to_string(),
        "a=end-of-candidates".to_string(),
        format!("a={fingerprint}"),
        // RFC 8842 §5.3: the answerer of an `actpass` offer picks `active`.
        "a=setup:active".to_string(),
        "a=sctp-port:5000".to_string(),
        "a=max-message-size:65536".to_string(),
        String::new(),
    ];
    assert_eq!(
        lines,
        expected.iter().map(String::as_str).collect::<Vec<_>>()
    );
    assert!(!text.contains("m=audio"), "no audio is offered: {text}");
    assert!(
        lines[12].starts_with("a=candidate:")
            && lines[12].ends_with(&format!(" 1 UDP 2130706431 127.0.0.1 {port} typ host")),
        "the host candidate is the engine's own endpoint: {}",
        lines[12]
    );
    assert_ne!(
        ufrag, PEER_UFRAG,
        "the engine's credentials, not the peer's echoed back"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_keyless_handshake_carries_chat_both_ways_and_is_recorded_as_unkeyed() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let inbox = engine.data_event_receiver(CLIENT).expect("data queue");
    let (socket, address) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    // `active`: the peer is the DTLS client, the engine the server.
    let answer = answer_local(
        &engine,
        data_only_offer(address, &certificate, "active", None),
    )
    .await;
    assert_eq!(answer.info.setup, Some(sdp::Setup::Passive));
    let fingerprint = engine_fingerprint(&answer);
    let browser = Browser::start_with(
        socket,
        answer.info.remote_rtp,
        (certificate, &fingerprint, DtlsRole::Client),
        BrowserOptions {
            keyless: true,
            ..Default::default()
        },
    );
    connected(&browser).await;
    opened(&browser, "chat").await;
    chat_both_ways(&engine, &browser, &inbox, "no keys needed").await;

    let endpoint = near_endpoint(&engine);
    assert_eq!(
        engine.dtls_bridge().association_keying(endpoint),
        Some(AssociationKeying::Unkeyed),
        "the handshake negotiated no use_srtp, and that is recorded"
    );
    assert!(!engine.dtls_bridge().is_keyed(endpoint));
    assert_eq!(
        engine.calls.get(CALL).map(|call| call.pipeline),
        Some(PipelineKind::DataOnly)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_keyed_handshake_keeps_its_keys_and_the_engine_can_open_a_channel() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let inbox = engine.data_event_receiver(CLIENT).expect("data queue");
    let (socket, address) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    // `actpass`: the engine answers `active` and is the DTLS client, the peer the server.
    let answer = answer_local(
        &engine,
        data_only_offer(address, &certificate, "actpass", None),
    )
    .await;
    assert_eq!(answer.info.setup, Some(sdp::Setup::Active));
    let fingerprint = engine_fingerprint(&answer);
    let browser = Browser::start(
        socket,
        answer.info.remote_rtp,
        certificate,
        &fingerprint,
        DtlsRole::Server,
    );
    connected(&browser).await;
    opened(&browser, "chat").await;
    chat_both_ways(&engine, &browser, &inbox, "keyed").await;

    let endpoint = near_endpoint(&engine);
    assert_eq!(
        engine.dtls_bridge().association_keying(endpoint),
        Some(AssociationKeying::Keyed)
    );
    assert!(engine.dtls_bridge().is_keyed(endpoint));
    // The engine opens a channel of its own: it is the DTLS client here, so an even stream id
    // (RFC 8832 §6).
    let opened_by_engine = engine
        .handle(
            CLIENT,
            Command::OpenDataChannel {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                label: "signalling".into(),
                protocol: None,
            },
        )
        .await;
    let CmdResult::Ok {
        stream_id: Some(stream_id),
        ..
    } = opened_by_engine
    else {
        panic!("a stream id: {opened_by_engine:?}");
    };
    assert_eq!(stream_id % 2, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ice_lite_leg_holds_its_handshake_until_a_check_validates_a_source() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let inbox = engine.data_event_receiver(CLIENT).expect("data queue");
    // The offer signals one address; the peer's checks and DTLS come from another.
    let (signalled, signalled_address) = bound().await;
    let (socket, _) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    let answer = answer_local(
        &engine,
        data_only_offer(
            signalled_address,
            &certificate,
            "actpass",
            Some((PEER_UFRAG, PEER_PWD)),
        ),
    )
    .await;
    assert!(answer.info.is_ice());
    // RFC 8445 §12: nothing is sent anywhere before a pair is validated, least of all the signalled
    // address.
    assert!(
        datagrams_within(&signalled, QUIET).await.is_empty(),
        "no DTLS before a check validated a source"
    );
    assert!(
        nominate(&socket, &answer.info, PEER_UFRAG, 100, 1).await,
        "the responder answers the check"
    );
    let fingerprint = engine_fingerprint(&answer);
    let browser = Browser::start(
        socket,
        answer.info.remote_rtp,
        certificate,
        &fingerprint,
        DtlsRole::Server,
    );
    connected(&browser).await;
    opened(&browser, "chat").await;
    chat_both_ways(&engine, &browser, &inbox, "behind ice").await;
    assert!(
        datagrams_within(&signalled, QUIET).await.is_empty(),
        "the leg never spoke to the signalled address"
    );
}

/// A data-only association follows a later nomination on the ICE rule alone (docs/security-and-nat.md
/// §4 layer 4): its media is DTLS records, which the engine cannot authenticate without receiving
/// them. A fresh nominating check of equal or higher priority moves the path at once; a lower one or a
/// replayed one does not, and the association works on whichever pair it is on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_later_nomination_of_a_data_only_association_follows_the_ice_rule() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let inbox = engine.data_event_receiver(CLIENT).expect("data queue");
    let (signalled, signalled_address) = bound().await;
    let (socket, _) = bound().await;
    let (moved, _) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    let answer = answer_local(
        &engine,
        data_only_offer(
            signalled_address,
            &certificate,
            "actpass",
            Some((PEER_UFRAG, PEER_PWD)),
        ),
    )
    .await;
    assert!(nominate(&socket, &answer.info, PEER_UFRAG, 100, 1).await);
    let fingerprint = engine_fingerprint(&answer);
    let (stun_sink, stun) = flume::unbounded();
    let browser = Browser::start_with(
        socket.clone(),
        answer.info.remote_rtp,
        (certificate, &fingerprint, DtlsRole::Server),
        BrowserOptions {
            stun: Some(stun_sink),
            ..Default::default()
        },
    );
    connected(&browser).await;
    opened(&browser, "chat").await;
    chat_both_ways(&engine, &browser, &inbox, "first pair").await;
    let endpoint = near_endpoint(&engine);
    let first = engine.datapath().ice_validated_source(endpoint);
    assert_eq!(first, Some(socket.local_addr().expect("address")));
    assert_eq!(engine.datapath().ice_move_counters(endpoint).refusals, 0);

    // The app renominates another of its candidates (the `renomination` ice-option, RFC 8445
    // §8.1.1): below the selected priority first, which is not followed and is counted.
    let moved_address = moved.local_addr().expect("address");
    assert!(nominate(&moved, &answer.info, PEER_UFRAG, 50, 2).await);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(engine.datapath().ice_validated_source(endpoint), first);
    assert_eq!(
        engine.datapath().ice_move_counters(endpoint).refusals,
        1,
        "the lower nomination is counted"
    );
    // Then above it: the path moves on the check, before any record from there.
    assert!(nominate(&moved, &answer.info, PEER_UFRAG, 200, 3).await);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        engine.datapath().ice_validated_source(endpoint),
        Some(moved_address),
        "the association follows the higher nomination"
    );
    // A replay of the first pair's check moves nothing back; a fresh one of higher priority does,
    // and the association works on it again.
    assert!(nominate_via(&browser, &stun, &answer.info, PEER_UFRAG, (300, 1)).await);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        engine.datapath().ice_validated_source(endpoint),
        Some(moved_address),
        "a replayed check moves nothing"
    );
    // Inside the 5 s hold-down of the last move even a fresh one is refused, and counted.
    assert!(nominate_via(&browser, &stun, &answer.info, PEER_UFRAG, (300, 4)).await);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        engine.datapath().ice_validated_source(endpoint),
        Some(moved_address),
        "inside the hold-down"
    );
    assert_eq!(engine.datapath().ice_move_counters(endpoint).refusals, 2);
    engine
        .datapath()
        .advance_clock(siphon_rtp_datapath::ICE_MOVE_HOLD_DOWN_MICROS / 20_000 + 1);
    assert!(nominate_via(&browser, &stun, &answer.info, PEER_UFRAG, (300, 5)).await);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(engine.datapath().ice_validated_source(endpoint), first);
    chat_both_ways(&engine, &browser, &inbox, "back on the first pair").await;
    drop(signalled);
}

pub(super) fn reoffer_with(
    address: SocketAddr,
    certificate: &DtlsCertificate,
    ice: Option<(&str, &str)>,
) -> Command {
    Command::Reoffer {
        call_id: CALL.into(),
        from_tag: LEG.into(),
        sdp: data_only_offer(address, certificate, "actpass", ice),
        profile: ProfileFlags::default(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ice_restart_on_the_lite_responder_keeps_the_association_and_its_channels() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let inbox = engine.data_event_receiver(CLIENT).expect("data queue");
    let (_signalled, signalled_address) = bound().await;
    let (socket, _) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    let answer = answer_local(
        &engine,
        data_only_offer(
            signalled_address,
            &certificate,
            "actpass",
            Some((PEER_UFRAG, PEER_PWD)),
        ),
    )
    .await;
    assert!(nominate(&socket, &answer.info, PEER_UFRAG, 100, 1).await);
    let fingerprint = engine_fingerprint(&answer);
    let (stun_sink, stun) = flume::unbounded();
    let browser = Browser::start_with(
        socket.clone(),
        answer.info.remote_rtp,
        (certificate.clone(), &fingerprint, DtlsRole::Server),
        BrowserOptions {
            stun: Some(stun_sink),
            ..Default::default()
        },
    );
    connected(&browser).await;
    opened(&browser, "chat").await;
    chat_both_ways(&engine, &browser, &inbox, "before the restart").await;

    // RFC 8445 §9: new credentials, everything else as it was.
    let restarted = ok_sdp_text(
        &engine
            .handle(
                CLIENT,
                reoffer_with(
                    signalled_address,
                    &certificate,
                    Some((RESTARTED_UFRAG, RESTARTED_PWD)),
                ),
            )
            .await,
    );
    let restarted = sdp::parse_data_only(&restarted).expect("answer to the re-offer");
    assert_ne!(
        restarted.info.ice_ufrag, answer.info.ice_ufrag,
        "a restart is answered with fresh local credentials (RFC 8445 §9.1.1.1)"
    );
    assert_ne!(restarted.info.ice_pwd, answer.info.ice_pwd);
    assert!(
        !restarted.info.candidates.is_empty() && restarted.info.end_of_candidates,
        "with the candidates again, complete"
    );
    assert_eq!(
        restarted.info.fingerprint, answer.info.fingerprint,
        "the engine's identity is unchanged"
    );
    assert_eq!(
        restarted.info.setup, answer.info.setup,
        "and so is its role"
    );
    assert_eq!(
        restarted.info.remote_rtp, answer.info.remote_rtp,
        "the port did not move, so media keeps flowing"
    );
    // The old credentials no longer authenticate the peer's checks; the new ones do.
    assert!(
        !nominate_via(&browser, &stun, &answer.info, PEER_UFRAG, (300, 2)).await,
        "a check signed with the previous session's password is refused"
    );
    assert!(nominate_via(&browser, &stun, &restarted.info, RESTARTED_UFRAG, (300, 3)).await);
    // The association carried on: the same peer session, no second handshake, the channel open.
    chat_both_ways(&engine, &browser, &inbox, "after the restart").await;
    assert_eq!(engine.dtls_bridge().session_count(), 1);
    assert_eq!(
        engine
            .dtls_bridge()
            .association_keying(near_endpoint(&engine)),
        Some(AssociationKeying::Keyed)
    );
    assert!(
        tokio::time::timeout(QUIET, inbox.recv()).await.is_err(),
        "no channel closed across the restart"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_fingerprint_is_a_new_association_and_closes_the_channels() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let inbox = engine.data_event_receiver(CLIENT).expect("data queue");
    let (socket, address) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    let answer = answer_local(
        &engine,
        data_only_offer(address, &certificate, "actpass", None),
    )
    .await;
    let fingerprint = engine_fingerprint(&answer);
    let browser = Browser::start(
        socket,
        answer.info.remote_rtp,
        certificate,
        &fingerprint,
        DtlsRole::Server,
    );
    connected(&browser).await;
    opened(&browser, "chat").await;
    chat_both_ways(&engine, &browser, &inbox, "old association").await;

    // The app reconnects its transport under a new certificate (RFC 8842 §3.1).
    let (new_socket, new_address) = bound().await;
    let new_certificate = DtlsCertificate::generate().expect("certificate");
    let reanswered = ok_sdp_text(
        &engine
            .handle(CLIENT, reoffer_with(new_address, &new_certificate, None))
            .await,
    );
    let reanswered = sdp::parse_data_only(&reanswered).expect("answer");
    match next_data(&inbox).await {
        ControlEvent::DataChannelClosed { label, reason, .. } => {
            assert_eq!(label, "chat");
            assert_eq!(reason, DataChannelCloseReason::AssociationLost);
        }
        other => panic!("expected the channel to close, got {other:?}"),
    }
    let refused = engine
        .handle(CLIENT, send(Some("chat"), None, false, "too late"))
        .await;
    assert_eq!(error_reason(&refused), "not_open");
    // The new association comes up in its place.
    let new_browser = Browser::start(
        new_socket,
        reanswered.info.remote_rtp,
        new_certificate,
        &engine_fingerprint(&reanswered),
        DtlsRole::Server,
    );
    connected(&new_browser).await;
    opened(&new_browser, "chat").await;
    chat_both_ways(&engine, &new_browser, &inbox, "new association").await;
    assert_eq!(
        engine.dtls_bridge().session_count(),
        1,
        "the old driver is gone"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offer_local_offers_a_data_channel_and_the_peers_answer_completes_it() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let inbox = engine.data_event_receiver(CLIENT).expect("data queue");
    let profile = ProfileFlags {
        transport_protocol: Some("UDP/DTLS/SCTP".into()),
        ..Default::default()
    };
    let offered = engine
        .handle(
            CLIENT,
            Command::OfferLocal {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                profile,
            },
        )
        .await;
    let offer = ok_sdp_text(&offered);
    let parsed = sdp::parse_data_only(&offer).expect("a data-only offer");
    let lines: Vec<&str> = offer.split("\r\n").collect();
    let port = parsed.info.remote_rtp.port();
    let tls_id = parsed
        .info
        .tls_id
        .clone()
        .expect("an a=tls-id (RFC 8842 §5.1)");
    let fingerprint = engine
        .engine_fingerprint()
        .expect("fingerprint")
        .to_attribute_value();
    let expected = [
        "v=0".to_string(),
        lines[1].to_string(),
        "s=-".to_string(),
        "t=0 0".to_string(),
        "a=group:BUNDLE 0".to_string(),
        format!("m=application {port} UDP/DTLS/SCTP webrtc-datachannel"),
        "c=IN IP4 127.0.0.1".to_string(),
        "a=mid:0".to_string(),
        format!("a={fingerprint}"),
        // RFC 8842 §5.1: the offerer leaves the role to the answerer.
        "a=setup:actpass".to_string(),
        format!("a=tls-id:{tls_id}"),
        "a=sctp-port:5000".to_string(),
        "a=max-message-size:65536".to_string(),
        String::new(),
    ];
    assert_eq!(
        lines,
        expected.iter().map(String::as_str).collect::<Vec<_>>()
    );
    assert!(
        lines[1].starts_with("o=- ") && lines[1].ends_with(" 1 IN IP4 127.0.0.1"),
        "the engine's own origin, version 1: {}",
        lines[1]
    );

    // Until the answer the call is pending: nothing but `answer`, `delete` and `query` act on it.
    let pending = engine
        .handle(CLIENT, send(Some("chat"), None, false, "early"))
        .await;
    assert!(
        error_reason(&pending).contains("offer-local-pending"),
        "{pending:?}"
    );

    // The peer answers `active`: it is the DTLS client, the engine the server.
    let (socket, address) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    let peer_answer = data_only_offer(address, &certificate, "active", None);
    // An answer that is not a data-only session is refused by name and leaves the call pending.
    let audio = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                to_tag: "app-answer".into(),
                sdp: "v=0\r\nm=audio 4000 RTP/AVP 0\r\nc=IN IP4 127.0.0.1\r\n".into(),
                profile: ProfileFlags::default(),
                association: None,
            },
        )
        .await;
    assert!(
        error_reason(&audio).contains("answer-sdp-invalid"),
        "{audio:?}"
    );
    let wrong_role = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                to_tag: "app-answer".into(),
                sdp: data_only_offer(address, &certificate, "actpass", None),
                profile: ProfileFlags::default(),
                association: None,
            },
        )
        .await;
    assert!(
        error_reason(&wrong_role).contains("dtls-setup-invalid"),
        "{wrong_role:?}"
    );
    let completed = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                to_tag: "app-answer".into(),
                sdp: peer_answer,
                profile: ProfileFlags::default(),
                association: None,
            },
        )
        .await;
    let CmdResult::Ok {
        sdp: Some(returned),
        to_tag: Some(to_tag),
        ..
    } = completed
    else {
        panic!("the answer completes the call: {completed:?}");
    };
    assert_eq!(returned, offer, "the engine's own offer, unchanged");
    assert_eq!(to_tag, "app-answer");

    let browser = Browser::start(
        socket,
        parsed.info.remote_rtp,
        certificate,
        &engine_fingerprint(&parsed),
        DtlsRole::Client,
    );
    connected(&browser).await;
    opened(&browser, "chat").await;
    chat_both_ways(&engine, &browser, &inbox, "offered by the engine").await;
    assert_eq!(
        engine
            .dtls_bridge()
            .association_keying(near_endpoint(&engine)),
        Some(AssociationKeying::Keyed),
        "the engine offers use_srtp, so a later audio add has keys"
    );
    // The engine is the DTLS server here: it opens odd streams.
    let opened_by_engine = engine
        .handle(
            CLIENT,
            Command::OpenDataChannel {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                label: "signalling".into(),
                protocol: None,
            },
        )
        .await;
    let CmdResult::Ok {
        stream_id: Some(stream_id),
        ..
    } = opened_by_engine
    else {
        panic!("a stream id: {opened_by_engine:?}");
    };
    assert_eq!(stream_id % 2, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_data_only_offer_to_a_relay_verb_is_refused_by_name_and_allocates_nothing() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let (_socket, address) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    let offer = data_only_offer(address, &certificate, "actpass", None);
    let refused = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: "relay".into(),
                from_tag: "a".into(),
                sdp: offer.clone(),
                profile: ProfileFlags::default(),
                association: None,
            },
        )
        .await;
    assert!(
        error_reason(&refused).contains("data-only-offer-not-relayable"),
        "{refused:?}"
    );
    assert!(engine.calls.is_empty(), "no call was created");
    assert!(engine.endpoint_calls.is_empty());
    // And the same SDP re-offered to a call that relays audio.
    let plain = format!(
        "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
        ip = address.ip(),
        port = address.port()
    );
    let created = engine
        .handle(
            CLIENT,
            Command::AnswerLocal {
                call_id: "audio".into(),
                from_tag: "a".into(),
                sdp: plain,
                profile: ProfileFlags::default(),
            },
        )
        .await;
    assert!(matches!(created, CmdResult::Ok { .. }), "{created:?}");
    let reoffered = engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: "audio".into(),
                from_tag: "a".into(),
                sdp: offer,
                profile: ProfileFlags::default(),
            },
        )
        .await;
    assert!(
        error_reason(&reoffered).contains("data-only-offer-not-relayable"),
        "{reoffered:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bare_reoffer_adding_audio_to_a_data_only_call_is_refused_by_name() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let (_socket, address) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    answer_local(
        &engine,
        data_only_offer(address, &certificate, "actpass", None),
    )
    .await;
    let with_audio = format!(
        "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0 1\r\n\
         m=application {port} UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 {ip}\r\na=mid:0\r\n\
         m=audio {port} UDP/TLS/RTP/SAVPF 0\r\nc=IN IP4 {ip}\r\na=mid:1\r\na=rtpmap:0 PCMU/8000\r\n",
        ip = address.ip(),
        port = address.port()
    );
    let refused = engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                sdp: with_audio,
                profile: ProfileFlags::default(),
            },
        )
        .await;
    assert!(
        error_reason(&refused).contains("data-only-audio-needs-association"),
        "{refused:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verbs_that_need_media_are_refused_on_a_data_only_call() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let (_socket, address) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    answer_local(
        &engine,
        data_only_offer(address, &certificate, "actpass", None),
    )
    .await;
    for command in [
        Command::SilenceMedia {
            call_id: CALL.into(),
            from_tag: LEG.into(),
        },
        Command::StopRecording {
            call_id: CALL.into(),
            from_tag: LEG.into(),
            recording_id: None,
        },
    ] {
        let refused = engine.handle(CLIENT, command).await;
        assert!(
            error_reason(&refused).contains("data-only-call"),
            "{refused:?}"
        );
    }
    let checkpoint = engine
        .handle(
            CLIENT,
            Command::Checkpoint {
                call_id: CALL.into(),
                from_tag: LEG.into(),
            },
        )
        .await;
    assert!(
        error_reason(&checkpoint).contains("data-only call"),
        "{checkpoint:?}"
    );
    // A data-only SDP asks for no media from a profile either.
    let with_ws = engine
        .handle(
            CLIENT,
            Command::OfferLocal {
                call_id: "ws".into(),
                from_tag: LEG.into(),
                profile: ProfileFlags {
                    transport_protocol: Some("UDP/DTLS/SCTP".into()),
                    ws_uri: Some("ws://192.0.2.9:9/".into()),
                    ..Default::default()
                },
            },
        )
        .await;
    assert!(
        error_reason(&with_ws).contains("data-only-no-media"),
        "{with_ws:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_the_call_drains_every_registry_and_closes_the_channels() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let inbox = engine.data_event_receiver(CLIENT).expect("data queue");
    let (_signalled, signalled_address) = bound().await;
    let (socket, _) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    let answer = answer_local(
        &engine,
        data_only_offer(
            signalled_address,
            &certificate,
            "actpass",
            Some((PEER_UFRAG, PEER_PWD)),
        ),
    )
    .await;
    assert!(nominate(&socket, &answer.info, PEER_UFRAG, 100, 1).await);
    let browser = Browser::start(
        socket,
        answer.info.remote_rtp,
        certificate,
        &engine_fingerprint(&answer),
        DtlsRole::Server,
    );
    connected(&browser).await;
    opened(&browser, "chat").await;
    chat_both_ways(&engine, &browser, &inbox, "about to end").await;
    assert_eq!(engine.dtls_bridge().session_count(), 1);
    assert_eq!(engine.dtls_bridge().floor_channel_count(), 1);
    let endpoint = near_endpoint(&engine);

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
    loop {
        if let ControlEvent::DataChannelClosed { reason, .. } = next_data(&inbox).await {
            assert_eq!(reason, DataChannelCloseReason::AssociationLost);
            break;
        }
    }
    assert!(engine.calls.is_empty(), "the call is gone");
    assert!(engine.endpoint_calls.is_empty(), "so are its endpoints");
    assert_eq!(
        engine.dtls_bridge().session_count(),
        0,
        "the DTLS driver ended"
    );
    assert_eq!(
        engine.dtls_bridge().floor_channel_count(),
        0,
        "so did its channel plan"
    );
    assert!(
        engine.call_floor_channels.is_empty(),
        "and the handle the verbs use"
    );
    assert_eq!(engine.dtls_bridge().association_keying(endpoint), None);
    assert_eq!(engine.client_call_count(CLIENT), 0, "and the quota slot");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_agent_restart_keeps_the_association_and_its_channels() {
    use super::full_ice_roles::browser_agent;
    let engine = Arc::new(Engine::new(UdpLoopbackDatapath::new()).with_full_ice());
    tokio::spawn(crate::srtp_bridge::run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let _events = engine.register_client(CLIENT);
    let inbox = engine.data_event_receiver(CLIENT).expect("data queue");
    let (socket, address) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    let answer_sdp = answer_text(
        &engine,
        data_only_offer(
            address,
            &certificate,
            "actpass",
            Some((PEER_UFRAG, PEER_PWD)),
        ),
    )
    .await;
    assert!(
        !answer_sdp.contains("a=ice-lite"),
        "a full agent never advertises lite (RFC 8445 §5.1.1): {answer_sdp}"
    );
    let answer = sdp::parse_data_only(&answer_sdp).expect("answer");
    let endpoint = near_endpoint(&engine);
    let fingerprint = engine_fingerprint(&answer);
    let (stun_sink, stun) = flume::unbounded();
    let browser = Browser::start_with(
        socket.clone(),
        answer.info.remote_rtp,
        (certificate.clone(), &fingerprint, DtlsRole::Server),
        BrowserOptions {
            stun: Some(stun_sink),
            ..Default::default()
        },
    );
    let mut agent = browser_agent(&answer.info, address, (PEER_UFRAG, PEER_PWD), true);
    assert!(
        run_over_browser(&engine, &mut agent, &browser, &stun, address, endpoint).await,
        "both agents select a pair"
    );
    connected(&browser).await;
    opened(&browser, "chat").await;
    chat_both_ways(&engine, &browser, &inbox, "before the restart").await;

    let restarted_sdp = ok_sdp_text(
        &engine
            .handle(
                CLIENT,
                reoffer_with(
                    address,
                    &certificate,
                    Some((RESTARTED_UFRAG, RESTARTED_PWD)),
                ),
            )
            .await,
    );
    let restarted = sdp::parse_data_only(&restarted_sdp).expect("answer");
    assert_ne!(restarted.info.ice_ufrag, answer.info.ice_ufrag);
    assert!(!restarted_sdp.contains("a=ice-lite"));
    let mut agent = browser_agent(
        &restarted.info,
        address,
        (RESTARTED_UFRAG, RESTARTED_PWD),
        true,
    );
    assert!(
        run_over_browser(&engine, &mut agent, &browser, &stun, address, endpoint).await,
        "the new session selects a pair"
    );
    chat_both_ways(&engine, &browser, &inbox, "after the restart").await;
    assert_eq!(engine.dtls_bridge().session_count(), 1);
    assert!(
        tokio::time::timeout(QUIET, inbox.recv()).await.is_err(),
        "no channel closed across the restart"
    );
}

/// Run `agent` (the peer's RFC 8445 agent) through the browser's own socket until both agents have
/// selected a pair, the engine's being driven here as the daemon does.
pub(super) async fn run_over_browser(
    engine: &Engine<UdpLoopbackDatapath>,
    agent: &mut siphon_rtp_ice::IceAgent,
    browser: &Browser,
    stun: &flume::Receiver<(SocketAddr, Vec<u8>)>,
    address: SocketAddr,
    endpoint: EndpointId,
) -> bool {
    use siphon_rtp_ice::{AgentAction, IceState};
    let mut now = 0u64;
    while now < 6_000
        && (engine.datapath().ice_validated_source(endpoint) != Some(address)
            || agent.state() != IceState::Completed)
    {
        for action in agent.poll(now) {
            if let AgentAction::Send { to, datagram, .. } = action {
                browser.order(Order::Raw(datagram.to_vec(), to));
            }
        }
        engine.drive_ice_agents(now).await;
        while let Ok((from, datagram)) = stun.try_recv() {
            for action in agent.on_datagram(address, from, &datagram, now) {
                if let AgentAction::Send { to, datagram, .. } = action {
                    browser.order(Order::Raw(datagram.to_vec(), to));
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        now += 20;
    }
    engine.datapath().ice_validated_source(endpoint) == Some(address)
        && agent.state() == IceState::Completed
}

/// A full-agent engine with its redirect dispatcher running.
pub(super) fn full_agent_engine() -> Arc<Engine<UdpLoopbackDatapath>> {
    let engine = Arc::new(Engine::new(UdpLoopbackDatapath::new()).with_full_ice());
    tokio::spawn(crate::srtp_bridge::run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    engine
}

/// Finding 1: under `--ice-full` the agent reports its selection once. A re-offer that replaces the
/// association (a new fingerprint) while keeping the ICE credentials must not leave the replacement
/// driver waiting for a selection that never comes again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_association_on_a_full_agent_leg_starts_from_the_pair_already_selected() {
    use super::full_ice_roles::browser_agent;
    let engine = full_agent_engine();
    let _events = engine.register_client(CLIENT);
    let inbox = engine.data_event_receiver(CLIENT).expect("data queue");
    let (socket, address) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    let answer = answer_local(
        &engine,
        data_only_offer(
            address,
            &certificate,
            "actpass",
            Some((PEER_UFRAG, PEER_PWD)),
        ),
    )
    .await;
    let endpoint = near_endpoint(&engine);
    let (stun_sink, stun) = flume::unbounded();
    let browser = Browser::start_with(
        socket.clone(),
        answer.info.remote_rtp,
        (certificate, &engine_fingerprint(&answer), DtlsRole::Server),
        BrowserOptions {
            stun: Some(stun_sink),
            ..Default::default()
        },
    );
    let mut agent = browser_agent(&answer.info, address, (PEER_UFRAG, PEER_PWD), true);
    assert!(run_over_browser(&engine, &mut agent, &browser, &stun, address, endpoint).await);
    connected(&browser).await;
    opened(&browser, "chat").await;
    chat_both_ways(&engine, &browser, &inbox, "old association").await;
    drop(browser);

    // The same ICE session and transport, a new certificate: only the association is replaced.
    let new_certificate = DtlsCertificate::generate().expect("certificate");
    let reanswered = ok_sdp_text(
        &engine
            .handle(
                CLIENT,
                reoffer_with(address, &new_certificate, Some((PEER_UFRAG, PEER_PWD))),
            )
            .await,
    );
    let reanswered = sdp::parse_data_only(&reanswered).expect("answer");
    assert_eq!(
        reanswered.info.ice_ufrag, answer.info.ice_ufrag,
        "no restart"
    );
    match next_data(&inbox).await {
        ControlEvent::DataChannelClosed { reason, .. } => {
            assert_eq!(reason, DataChannelCloseReason::AssociationLost);
        }
        other => panic!("expected the old channel to close, got {other:?}"),
    }
    let new_browser = Browser::start(
        socket,
        reanswered.info.remote_rtp,
        new_certificate,
        &engine_fingerprint(&reanswered),
        DtlsRole::Server,
    );
    connected(&new_browser).await;
    opened(&new_browser, "chat").await;
    chat_both_ways(&engine, &new_browser, &inbox, "new association").await;
}

async fn kept_leg(
    engine: &Engine<UdpLoopbackDatapath>,
    offer: impl FnOnce(String) -> String,
) -> (Browser, DtlsCertificate, SocketAddr) {
    let (socket, address) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    let answer = answer_local(
        engine,
        offer(data_only_offer(address, &certificate, "active", None)),
    )
    .await;
    let browser = Browser::start(
        socket,
        answer.info.remote_rtp,
        certificate.clone(),
        &engine_fingerprint(&answer),
        DtlsRole::Client,
    );
    connected(&browser).await;
    (browser, certificate, address)
}

/// Finding 2: RFC 8841 §5.1 an offer without `a=sctp-port` is invalid, and a peer on a port the SCTP
/// stack cannot be sent an INIT on is refused by name instead of accepted and misdelivered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sctp_port_the_engine_cannot_serve_is_refused_by_name_and_allocates_nothing() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let (_socket, address) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    let offer = data_only_offer(address, &certificate, "actpass", None);
    let missing = answer_local_with(
        &engine,
        offer.replace("a=sctp-port:5000\r\n", ""),
        ProfileFlags::default(),
    )
    .await;
    assert!(
        error_reason(&missing).contains("data-only-sctp-port-missing"),
        "{missing:?}"
    );
    let other = answer_local_with(
        &engine,
        offer.replace("a=sctp-port:5000", "a=sctp-port:6000"),
        ProfileFlags::default(),
    )
    .await;
    assert!(
        error_reason(&other).contains("data-only-sctp-port-unsupported"),
        "{other:?}"
    );
    assert!(engine.calls.is_empty() && engine.endpoint_calls.is_empty());
}

/// Finding 2: RFC 8841 §9.3 a subsequent offer with `a=sctp-port:0` closes the SCTP association and
/// leaves the DTLS one alone; a later one with a port opens another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sctp_port_of_zero_closes_the_sctp_association_and_keeps_the_dtls_one() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let inbox = engine.data_event_receiver(CLIENT).expect("data queue");
    let (browser, certificate, address) = kept_leg(&engine, |offer| offer).await;
    opened(&browser, "chat").await;
    chat_both_ways(&engine, &browser, &inbox, "before").await;
    let endpoint = near_endpoint(&engine);

    let closing = data_only_offer(address, &certificate, "active", None)
        .replace("a=sctp-port:5000", "a=sctp-port:0");
    let answered = ok_sdp_text(
        &engine
            .handle(
                CLIENT,
                Command::Reoffer {
                    call_id: CALL.into(),
                    from_tag: LEG.into(),
                    sdp: closing,
                    profile: ProfileFlags::default(),
                },
            )
            .await,
    );
    assert!(
        answered.contains("a=sctp-port:0\r\n"),
        "RFC 8841 §10.3: a closed association is answered with port zero: {answered}"
    );
    match next_data(&inbox).await {
        ControlEvent::DataChannelClosed { reason, .. } => {
            assert_eq!(reason, DataChannelCloseReason::AssociationLost);
        }
        other => panic!("expected the channel to close, got {other:?}"),
    }
    let refused = engine
        .handle(CLIENT, send(Some("chat"), None, false, "too late"))
        .await;
    assert_eq!(error_reason(&refused), "not_open");
    assert_eq!(
        engine.dtls_bridge().session_count(),
        1,
        "the DTLS driver carries on"
    );
    assert_eq!(
        engine.dtls_bridge().association_keying(endpoint),
        Some(AssociationKeying::Keyed),
        "and so does its association"
    );

    // Another SCTP association on the same DTLS one.
    let reopened = engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                sdp: data_only_offer(address, &certificate, "active", None),
                profile: ProfileFlags::default(),
            },
        )
        .await;
    assert!(matches!(reopened, CmdResult::Ok { .. }), "{reopened:?}");
    browser.order(Order::ResetSctp);
    browser
        .expect(|event| matches!(event, DataChannelEvent::Connected))
        .await;
    opened(&browser, "chat").await;
    chat_both_ways(&engine, &browser, &inbox, "after").await;
}

/// Finding 3: RFC 8841 §6.1 a message larger than the peer's `a=max-message-size` is never sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_send_over_the_peers_max_message_size_answers_too_large_and_a_reoffer_changes_it() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let inbox = engine.data_event_receiver(CLIENT).expect("data queue");
    let (browser, certificate, address) = kept_leg(&engine, |offer| {
        offer.replace("a=max-message-size:262144", "a=max-message-size:1024")
    })
    .await;
    opened(&browser, "chat").await;
    chat_both_ways(&engine, &browser, &inbox, "small").await;
    let over = "x".repeat(2000);
    let refused = engine
        .handle(CLIENT, send(Some("chat"), None, false, &over))
        .await;
    assert_eq!(error_reason(&refused), "too_large");
    let fits = engine
        .handle(CLIENT, send(Some("chat"), None, false, &"y".repeat(1000)))
        .await;
    assert!(matches!(fits, CmdResult::Ok { .. }), "{fits:?}");

    // The peer raises it in a subsequent offer on the kept association (RFC 8841 §9.3).
    let raised = data_only_offer(address, &certificate, "active", None)
        .replace("a=max-message-size:262144", "a=max-message-size:4096");
    let reoffered = engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                sdp: raised,
                profile: ProfileFlags::default(),
            },
        )
        .await;
    assert!(matches!(reoffered, CmdResult::Ok { .. }), "{reoffered:?}");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let sent = loop {
        let sent = engine
            .handle(CLIENT, send(Some("chat"), None, false, &over))
            .await;
        if matches!(sent, CmdResult::Ok { .. }) || tokio::time::Instant::now() > deadline {
            break sent;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(matches!(sent, CmdResult::Ok { .. }), "{sent:?}");
}

/// Finding 4: RFC 8843 §7.3 an answer bundles only what the offer bundled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offer_that_did_not_bundle_its_section_is_answered_without_a_bundle_group() {
    let engine = engine_with_dispatcher();
    let _events = engine.register_client(CLIENT);
    let (_socket, address) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    let offer =
        data_only_offer(address, &certificate, "actpass", None).replace("a=group:BUNDLE 0\r\n", "");
    let text = answer_text(&engine, offer).await;
    assert!(!text.contains("BUNDLE"), "{text}");
    assert!(
        text.contains("a=mid:0\r\n"),
        "the mid is still echoed: {text}"
    );
    let bundled = answer_text(
        &engine,
        data_only_offer(address, &certificate, "actpass", None),
    )
    .await;
    assert!(bundled.contains("a=group:BUNDLE 0\r\n"), "{bundled}");
}
