#![cfg(test)]

//! A data channel association whose peer has gone: every channel closes once with
//! `association_lost`, a phone call riding it ends, and everything drains (RFC 7675 §5.1 consent
//! freshness; RFC 5246 §7.2.1 `close_notify`; RFC 6347 §4.1 alerts).
//!
//! The peer is the in-process browser of the data channel tests, with its own socket for the checks
//! it sends. The clock is the datapath's logical one, advanced by the test: nothing here sleeps for
//! a consent interval.

use super::association::{connect, media_both_ways, plain_engine, Session, PHONE};
use super::data_channel_limits::engine_with;
use super::data_only::{bound, check_for, near_endpoint, nominate_via, PEER_UFRAG};
use super::webrtc_data_channels::{opened, CALL};
use super::webrtc_floor_channel::Order;
use super::*;
use crate::data_channel_settings::DataChannelSettings;
use siphon_rtp_proto::{DataChannelCloseReason, Event as ControlEvent};

/// The consent a browser sends: a check on the validated pair, answered by the responder.
async fn consent(session: &Session) -> bool {
    nominate_via(
        &session.browser,
        &session.stun,
        &session.answer.info,
        PEER_UFRAG,
        (100, 7),
    )
    .await
}

/// Everything the control events said about calls ending, in order.
#[derive(Debug, Default)]
struct Ended {
    /// `(call, reason)` of each `call_summary`.
    summaries: Vec<(String, String)>,
    /// The calls named by a `media_timeout`.
    media_timeouts: Vec<String>,
}

fn ended(events: &mut ConnectionEvents) -> Ended {
    let mut ended = Ended::default();
    while let Ok(event) = events.try_recv() {
        match event {
            ControlEvent::CallSummary {
                call_id, reason, ..
            } => ended.summaries.push((call_id, reason)),
            ControlEvent::MediaTimeout { call_id, .. } => ended.media_timeouts.push(call_id),
            _ => {}
        }
    }
    ended
}

/// The reasons of every `data_channel_closed` that arrives until the queue goes quiet.
async fn channel_closes(session: &Session) -> Vec<(String, DataChannelCloseReason)> {
    let mut closes = Vec::new();
    while let Ok(event) =
        tokio::time::timeout(Duration::from_millis(500), session.inbox.recv()).await
    {
        if let ControlEvent::DataChannelClosed { label, reason, .. } = event {
            closes.push((label, reason));
        }
    }
    closes
}

/// Everything the lost association must have freed.
fn assert_drained(session: &Session, endpoint: EndpointId) {
    let engine = &session.engine;
    assert!(engine.calls.is_empty(), "both calls are gone");
    assert!(engine.endpoint_calls.is_empty());
    assert!(!engine.media().owns(endpoint));
    assert_eq!(engine.dtls_bridge().session_count(), 0);
    assert_eq!(engine.dtls_bridge().floor_channel_count(), 0);
    assert!(engine.call_floor_channels.is_empty());
    assert!(engine.association_registries_are_empty());
    assert_eq!(engine.client_call_count(CLIENT), 0);
}

/// An app with two channels and a phone call on its association.
async fn busy_session(engine: Arc<Engine<UdpLoopbackDatapath>>) -> (Session, UdpSocket) {
    let session = connect(engine, true).await;
    opened(&session.browser, "files").await;
    let (desk, desk_address) = phone().await;
    let (_, engine_far) = session.call_out(PHONE, desk_address).await;
    media_both_ways(&session, &desk, engine_far, 0xA11C).await;
    (session, desk)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consent_checks_keep_an_ice_lite_leg_up_well_past_the_timeout() {
    let session = connect(plain_engine(), true).await;
    for round in 0..14 {
        // A browser checks about every 5 s; 14 rounds is 70 logical seconds, over twice the 30 s.
        session.engine.datapath().advance_clock(5);
        assert!(
            consent(&session).await,
            "round {round}: the responder answers"
        );
        assert!(
            session.engine.drive_association_liveness().await.is_empty(),
            "round {round}: consent is fresh"
        );
    }
    assert_eq!(session.engine.calls.len(), 1, "the call is still up");
    assert!(
        channel_closes(&session).await.is_empty(),
        "no channel closed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silence_for_the_timeout_ends_the_association_its_channels_and_its_phone_call_once() {
    let (mut session, _desk) = busy_session(plain_engine()).await;
    let endpoint = near_endpoint(&session.engine);
    // Drain what the setup raised (the opens, the first call events).
    let _ = ended(&mut session.events);
    assert!(consent(&session).await);
    let engine = &session.engine;

    // 29 logical seconds since the last consent check: still alive. The 30th ends it.
    engine.datapath().advance_clock(29);
    assert!(engine.drive_association_liveness().await.is_empty());
    assert_eq!(engine.calls.len(), 2);
    engine.datapath().advance_clock(1);
    assert_eq!(
        engine.drive_association_liveness().await,
        vec![CALL.to_string()]
    );
    // A second sweep finds nothing more to end: exactly once.
    engine.datapath().advance_clock(60);
    assert!(engine.drive_association_liveness().await.is_empty());

    // Every channel closes exactly once, with association_lost.
    let mut closes = channel_closes(&session).await;
    closes.sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(
        closes,
        vec![
            ("chat".to_string(), DataChannelCloseReason::AssociationLost),
            ("files".to_string(), DataChannelCloseReason::AssociationLost),
        ]
    );
    // The phone call ended with association_lost and the controller was told of both calls.
    let told = ended(&mut session.events);
    assert!(
        told.summaries
            .contains(&(PHONE.to_string(), "association_lost".to_string())),
        "{told:?}"
    );
    assert!(
        told.summaries.iter().any(|(call, _)| call == CALL),
        "{told:?}"
    );
    for call in [CALL, PHONE] {
        assert_eq!(
            told.media_timeouts.iter().filter(|id| *id == call).count(),
            1,
            "{call} is reported ended once: {told:?}"
        );
    }
    assert_drained(&session, endpoint);
    assert_eq!(
        engine
            .metrics()
            .data_channel()
            .closes(DataChannelCloseReason::AssociationLost),
        2
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_strangers_valid_checks_do_not_keep_the_association_alive() {
    let session = connect(plain_engine(), true).await;
    let engine = &session.engine;
    engine.datapath().advance_clock(20);
    // Somebody else, from another port, holding the credentials (they are in the SDP). Its check is
    // valid and answered; its PRIORITY is below the pair the peer nominated (RFC 8445 §8.1.1), so it
    // moves nothing, and it is not the validated source, so it is no consent.
    let (stranger, _) = bound().await;
    let check = check_for(&session.answer.info, PEER_UFRAG, 50, 9);
    stranger
        .send_to(&check, session.answer.info.remote_rtp)
        .await
        .expect("send");
    let mut buffer = [0u8; 2048];
    timeout(Duration::from_secs(1), stranger.recv_from(&mut buffer))
        .await
        .expect("the responder answers a valid check")
        .expect("receive");
    engine.datapath().advance_clock(15);
    assert_eq!(
        engine.drive_association_liveness().await,
        vec![CALL.to_string()],
        "35 s after the peer's last check, whatever the stranger sent"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_timeout_is_the_configured_one() {
    let settings = DataChannelSettings {
        liveness_timeout_secs: 12,
        ..DataChannelSettings::default()
    };
    let session = connect(Arc::new(engine_with(settings)), true).await;
    let engine = &session.engine;
    engine.datapath().advance_clock(11);
    assert!(engine.drive_association_liveness().await.is_empty());
    engine.datapath().advance_clock(1);
    assert_eq!(
        engine.drive_association_liveness().await,
        vec![CALL.to_string()]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leg_that_never_ran_ice_is_not_judged_by_consent() {
    // No ICE offered, so there is no consent to wait for: the leg lives or dies by DTLS.
    let session = connect(plain_engine(), false).await;
    session.engine.datapath().advance_clock(600);
    assert!(session.engine.drive_association_liveness().await.is_empty());
    assert_eq!(session.engine.calls.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peers_close_notify_ends_the_association_and_its_phone_call_without_waiting() {
    let (mut session, _desk) = busy_session(plain_engine()).await;
    let endpoint = near_endpoint(&session.engine);
    let _ = ended(&mut session.events);
    session.browser.order(Order::CloseDtls);

    // The driver sees the alert at once; the next sweep ends the calls, with no clock advanced.
    let mut ended_calls = Vec::new();
    for _ in 0..50 {
        ended_calls = session.engine.drive_association_liveness().await;
        if !ended_calls.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(ended_calls, vec![CALL.to_string()]);
    let mut closes = channel_closes(&session).await;
    closes.sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(
        closes,
        vec![
            ("chat".to_string(), DataChannelCloseReason::AssociationLost),
            ("files".to_string(), DataChannelCloseReason::AssociationLost),
        ]
    );
    let told = ended(&mut session.events);
    assert!(
        told.summaries
            .contains(&(PHONE.to_string(), "association_lost".to_string())),
        "{told:?}"
    );
    assert!(told.media_timeouts.contains(&PHONE.to_string()), "{told:?}");
    assert_drained(&session, endpoint);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_record_the_association_cannot_read_ends_it_like_a_fatal_alert() {
    let session = connect(plain_engine(), true).await;
    let endpoint = near_endpoint(&session.engine);
    // A handshake record whose length field runs past the datagram: RFC 6347 §4.1 gives an endpoint
    // no way to read on after it.
    let mut broken = vec![22u8, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 9, 0xff, 0xff];
    broken.extend_from_slice(&[0u8; 4]);
    session
        .browser
        .order(Order::Raw(broken, session.answer.info.remote_rtp));
    let mut ended_calls = Vec::new();
    for _ in 0..40 {
        ended_calls = session.engine.drive_association_liveness().await;
        if !ended_calls.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(ended_calls, vec![CALL.to_string()]);
    assert_eq!(
        channel_closes(&session).await,
        vec![("chat".to_string(), DataChannelCloseReason::AssociationLost)]
    );
    assert_drained(&session, endpoint);
}

/// One RFC 7675 consent check from the browser's agent, sent through its own socket to the engine's
/// agent, which the ICE driver (here, the test) then answers at `now_ms`.
async fn consent_to_the_agent(session: &Session, now_ms: u64, transaction: u8) {
    session.browser.order(Order::Raw(
        check_for(&session.answer.info, PEER_UFRAG, 100, transaction),
        session.answer.info.remote_rtp,
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    session.engine.drive_ice_agents(now_ms).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_full_agent_ends_the_association_when_its_peers_consent_stops() {
    use super::association::connect_full;
    let mut session = connect_full().await;
    let engine = &session.engine;
    let endpoint = near_endpoint(engine);
    let _ = ended(&mut session.events);
    // The agents run on the ICE driver's millisecond clock. The peer's last consent check lands at
    // 10 s; 30 s later with nothing more from it the association is lost, and not a moment before.
    consent_to_the_agent(&session, 10_000, 3).await;
    assert!(engine.drive_ice_agents(39_999).await.is_empty());
    assert_eq!(engine.calls.len(), 1);
    assert_eq!(
        engine.drive_ice_agents(40_000).await,
        vec![CALL.to_string()]
    );
    assert!(engine.drive_ice_agents(90_000).await.is_empty(), "once");
    assert_eq!(
        channel_closes(&session).await,
        vec![("chat".to_string(), DataChannelCloseReason::AssociationLost)]
    );
    assert!(ended(&mut session.events)
        .media_timeouts
        .contains(&CALL.to_string()));
    assert_drained(&session, endpoint);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_full_agent_stays_up_while_its_peers_consent_checks_arrive() {
    use super::association::connect_full;
    let session = connect_full().await;
    let engine = &session.engine;
    // 14 checks, 5 s apart: 70 s of logical time, over twice the 30 s expiry.
    for round in 1..=14u64 {
        consent_to_the_agent(&session, 10_000 + round * 5_000, round as u8).await;
        assert!(
            engine
                .drive_ice_agents(10_000 + round * 5_000 + 1)
                .await
                .is_empty(),
            "round {round}"
        );
    }
    assert_eq!(engine.calls.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ice_failure_on_a_data_only_leg_ends_its_phone_call_too() {
    // The agent reports every pair failed (RFC 8445 §8.1.2): the same loss, through the dead-path
    // reaper the consent and idle paths share, so the phone call riding the association is told.
    let (mut session, _desk) = busy_session(plain_engine()).await;
    let endpoint = near_endpoint(&session.engine);
    let _ = ended(&mut session.events);
    assert!(
        session
            .engine
            .reap_call(CALL, "ice_failed", MediaTimeoutReason::NoMedia)
            .await,
        "the call was live"
    );
    let told = ended(&mut session.events);
    assert!(
        told.summaries
            .contains(&(PHONE.to_string(), "association_lost".to_string())),
        "{told:?}"
    );
    assert!(told.media_timeouts.contains(&PHONE.to_string()), "{told:?}");
    assert!(told.media_timeouts.contains(&CALL.to_string()), "{told:?}");
    assert_drained(&session, endpoint);
}

/// A loss the sweep has not seen yet describes the association that was lost. If a re-offer has
/// replaced that association by then (RFC 8842 §3.1), the replacement is not lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_loss_noticed_before_a_replacement_association_does_not_end_the_replacement() {
    use super::data_only::{engine_fingerprint, reoffer_with};
    use super::webrtc_data_channels::next_data;
    use super::webrtc_floor_channel::Browser;
    use siphon_rtp_dtls::{DtlsCertificate, DtlsRole};
    let session = connect(plain_engine(), false).await;
    let engine = &session.engine;
    session.browser.order(Order::CloseDtls);
    // The driver has seen the close_notify and ended once its channel is reported lost.
    loop {
        if let ControlEvent::DataChannelClosed { reason, .. } = next_data(&session.inbox).await {
            assert_eq!(reason, DataChannelCloseReason::AssociationLost);
            break;
        }
    }
    // The app reconnects under a new certificate before the next sweep.
    let (new_socket, new_address) = bound().await;
    let new_certificate = DtlsCertificate::generate().expect("certificate");
    let reanswered = ok_sdp_text(
        &engine
            .handle(CLIENT, reoffer_with(new_address, &new_certificate, None))
            .await,
    );
    let reanswered = sdp::parse_data_only(&reanswered).expect("answer");
    assert!(
        engine.drive_association_liveness().await.is_empty(),
        "the stale report must not end the call that replaced the association"
    );
    assert_eq!(engine.calls.len(), 1);
    let browser = Browser::start(
        new_socket,
        reanswered.info.remote_rtp,
        new_certificate,
        &engine_fingerprint(&reanswered),
        DtlsRole::Server,
    );
    super::webrtc_data_channels::connected(&browser).await;
    assert!(engine.drive_association_liveness().await.is_empty());
}
