#![cfg(test)]

//! The media of a phone call on a data-only call's association is counted on the phone call's own
//! leg: the end-of-call CDR, `query` and `media_started` of the leg that borrows the data-only call's
//! endpoint read what that leg carried, on both sides of the association.
//!
//! The app is the in-process browser of the data channel tests and the desk a plain RTP socket, as in
//! `association.rs`; the engine's actor, datapath counters and event queues are the production ones.

use super::association::{connect, plain_engine, rtp_packet, Session, DESK, PAYLOAD_TYPE, PHONE};
use super::data_only::near_endpoint;
use super::webrtc_data_channels::{CALL, LEG};
use super::webrtc_floor_channel::Order;
use super::*;
use siphon_rtp_proto::{Event as ControlEvent, LegSide, LegSummary, SessionStats};

/// The tag of the app, the borrowing party of the phone call on either side.
const APP: &str = "app";
/// Packets each party sends.
const COUNT: usize = 12;
const APP_SSRC: u32 = 0xA11C;
const DESK_SSRC: u32 = 0xDE5C;
/// The RTP packet of [`rtp_packet`]: a 12 byte header and 160 bytes of G.711.
const CLEAR_LENGTH: usize = 12 + 160;

/// The bytes SRTP adds to a packet under this session's keys, read off the app's own context.
fn srtp_overhead(session: &Session) -> usize {
    let wire = session
        .browser
        .protect_rtp(&rtp_packet(0x5EED, 0, PAYLOAD_TYPE, 0))
        .expect("the app's SRTP context");
    wire.len() - CLEAR_LENGTH
}

/// `COUNT` packets each way: the app's reach the desk (which counts them), the desk's reach the app.
/// `engine_desk` is where the desk's media goes.
async fn exchange(session: &Session, desk: &UdpSocket, engine_desk: SocketAddr) {
    exchange_as(session, desk, engine_desk, (APP_SSRC, DESK_SSRC)).await;
}

/// [`exchange`] with the two parties' SSRCs: a second call on one association keeps the app's SRTP
/// keys, so its stream needs an identity of its own or its first packets read as replays.
async fn exchange_as(
    session: &Session,
    desk: &UdpSocket,
    engine_desk: SocketAddr,
    (app_ssrc, desk_ssrc): (u32, u32),
) {
    let mut buffer = [0u8; 2048];
    for sequence in 0..COUNT as u16 {
        session.browser.order(Order::Media(rtp_packet(
            app_ssrc,
            sequence,
            PAYLOAD_TYPE,
            0x55,
        )));
        let (length, _) = timeout(Duration::from_secs(2), desk.recv_from(&mut buffer))
            .await
            .expect("the app's packet reaches the desk")
            .expect("desk receive");
        assert_eq!(length, CLEAR_LENGTH);
    }
    for sequence in 0..COUNT as u16 {
        desk.send_to(
            &rtp_packet(desk_ssrc, sequence, PAYLOAD_TYPE, 0x33),
            engine_desk,
        )
        .await
        .expect("desk send");
        let packet = session
            .browser
            .receive_media(Duration::from_secs(2))
            .await
            .expect("the desk's packet reaches the app");
        assert_eq!(packet.len(), CLEAR_LENGTH);
    }
}

fn leg_of<'a>(legs: &'a [LegSummary], tag: &str) -> &'a LegSummary {
    legs.iter()
        .find(|leg| leg.tag == tag)
        .unwrap_or_else(|| panic!("a leg tagged {tag} in {legs:?}"))
}

/// The CDR of `call_id` among `events`: its reason and legs.
fn summary_of(events: &[ControlEvent], call_id: &str) -> (String, Vec<LegSummary>) {
    events
        .iter()
        .find_map(|event| match event {
            ControlEvent::CallSummary {
                call_id: id,
                reason,
                legs,
                ..
            } if id == call_id => Some((reason.clone(), legs.clone())),
            _ => None,
        })
        .unwrap_or_else(|| panic!("a CallSummary for {call_id}"))
}

fn media_started_legs(events: &[ControlEvent], call_id: &str) -> Vec<LegSide> {
    events
        .iter()
        .filter_map(|event| match event {
            ControlEvent::MediaStarted {
                call_id: id, leg, ..
            } if id == call_id => Some(*leg),
            _ => None,
        })
        .collect()
}

async fn query(session: &Session, call_id: &str) -> SessionStats {
    let result = session
        .engine
        .handle(
            CLIENT,
            Command::Query {
                call_id: call_id.into(),
                from_tag: APP.into(),
                to_tag: None,
            },
        )
        .await;
    match result {
        CmdResult::Ok {
            stats: Some(stats), ..
        } => stats,
        other => panic!("a query result with stats: {other:?}"),
    }
}

async fn delete_data_only(session: &Session) {
    let deleted = session
        .engine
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
}

/// What the app's leg must read after `exchange`: `COUNT` packets each way, as the app's own
/// SRTP-protected datagrams.
fn assert_app_leg(leg: &LegSummary, overhead: usize) {
    let wire = (CLEAR_LENGTH + overhead) as u64;
    assert_eq!(leg.packets_in, COUNT as u64, "{leg:?}");
    assert_eq!(leg.packets_out, COUNT as u64, "{leg:?}");
    assert_eq!(leg.bytes_in, COUNT as u64 * wire, "{leg:?}");
    assert_eq!(leg.bytes_out, COUNT as u64 * wire, "{leg:?}");
}

fn assert_desk_leg(leg: &LegSummary) {
    let wire = CLEAR_LENGTH as u64;
    assert_eq!(leg.packets_in, COUNT as u64, "{leg:?}");
    assert_eq!(leg.packets_out, COUNT as u64, "{leg:?}");
    assert_eq!(leg.bytes_in, COUNT as u64 * wire, "{leg:?}");
    assert_eq!(leg.bytes_out, COUNT as u64 * wire, "{leg:?}");
}

/// Waits until the mid-call `query` of `call_id` reads the whole `exchange`, under one deadline.
///
/// The engine counts an outbound datagram only after the send returns (what the kernel accepted),
/// so the receiving test phone can hold the last datagram before the count lands, and a query, or
/// an end of call, right then reads one short. Polling here, before anything reads the counts,
/// removes that race without a fixed sleep; a call that never reaches the totals panics with the
/// last stats it read.
async fn settle(session: &Session, call_id: &str, overhead: usize) -> SessionStats {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let stats = query(session, call_id).await;
        if query_is_complete(&stats, overhead) {
            return stats;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the counts never reached the exchange: {stats:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn query_is_complete(stats: &SessionStats, overhead: usize) -> bool {
    let app = (CLEAR_LENGTH + overhead) as u64;
    let desk = CLEAR_LENGTH as u64;
    let count = COUNT as u64;
    stats.packets_in == 2 * count
        && stats.packets_out == 2 * count
        && stats.bytes_in == count * (app + desk)
        && stats.bytes_out == count * (app + desk)
}

/// The mid-call `query` sums the legs of the phone call: both parties' traffic.
fn assert_query(stats: &SessionStats, overhead: usize) {
    let app = (CLEAR_LENGTH + overhead) as u64;
    let desk = CLEAR_LENGTH as u64;
    let count = COUNT as u64;
    assert_eq!(stats.packets_in, 2 * count, "{stats:?}");
    assert_eq!(stats.packets_out, 2 * count, "{stats:?}");
    assert_eq!(stats.bytes_in, count * (app + desk), "{stats:?}");
    assert_eq!(stats.bytes_out, count * (app + desk), "{stats:?}");
}

/// A first packet on each leg, once each, however often the daemon polls.
fn poll_media_started(session: &Session) {
    for _ in 0..5 {
        session.engine.detect_media_started();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_call_the_app_places_counts_its_media_on_the_borrowing_near_leg() {
    let mut session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let overhead = srtp_overhead(&session);
    let (_, engine_desk) = session.call_out(PHONE, desk_address).await;
    exchange(&session, &desk, engine_desk).await;
    poll_media_started(&session);

    assert_query(&settle(&session, PHONE, overhead).await, overhead);

    session.delete_phone(PHONE).await;
    let events: Vec<ControlEvent> = session.events.try_iter().collect();
    let (reason, legs) = summary_of(&events, PHONE);
    assert_eq!(reason, "delete");
    assert_app_leg(leg_of(&legs, APP), overhead);
    assert_desk_leg(leg_of(&legs, DESK));
    let mut started = media_started_legs(&events, PHONE);
    started.sort_by_key(|leg| *leg == LegSide::Far);
    assert_eq!(
        started,
        [LegSide::Near, LegSide::Far],
        "media started once on each leg"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_call_that_rings_the_app_counts_its_media_on_the_borrowing_far_leg() {
    let mut session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let overhead = srtp_overhead(&session);
    let (_, _, engine_desk) = session.ring_through(PHONE, desk_address).await;
    exchange(&session, &desk, engine_desk).await;
    poll_media_started(&session);

    assert_query(&settle(&session, PHONE, overhead).await, overhead);

    session.delete_phone(PHONE).await;
    let events: Vec<ControlEvent> = session.events.try_iter().collect();
    let (reason, legs) = summary_of(&events, PHONE);
    assert_eq!(reason, "delete");
    assert_app_leg(leg_of(&legs, APP), overhead);
    assert_desk_leg(leg_of(&legs, DESK));
    let mut started = media_started_legs(&events, PHONE);
    started.sort_by_key(|leg| *leg == LegSide::Far);
    assert_eq!(
        started,
        [LegSide::Near, LegSide::Far],
        "media started once on each leg"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_data_only_call_reports_the_whole_transport_phone_media_included() {
    let mut session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let overhead = srtp_overhead(&session);
    let (_, engine_desk) = session.call_out(PHONE, desk_address).await;
    exchange(&session, &desk, engine_desk).await;
    settle(&session, PHONE, overhead).await;
    session.delete_phone(PHONE).await;
    delete_data_only(&session).await;

    let events: Vec<ControlEvent> = session.events.try_iter().collect();
    let (_, legs) = summary_of(&events, CALL);
    let transport = &legs[0];
    let media = (COUNT * (CLEAR_LENGTH + overhead)) as u64;
    // The endpoint's counters are the association's: the handshake and the channels' SCTP, and the
    // phone call's media in both directions, which the phone call's own CDR reports as well.
    assert!(transport.packets_in > COUNT as u64, "{transport:?}");
    assert!(transport.packets_out > COUNT as u64, "{transport:?}");
    assert!(transport.bytes_in >= media, "{transport:?}");
    assert!(transport.bytes_out >= media, "{transport:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_call_ended_by_a_lost_association_keeps_the_counts_it_had() {
    let mut session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let overhead = srtp_overhead(&session);
    let (_, engine_desk) = session.call_out(PHONE, desk_address).await;
    exchange(&session, &desk, engine_desk).await;
    settle(&session, PHONE, overhead).await;
    delete_data_only(&session).await;

    let events: Vec<ControlEvent> = session.events.try_iter().collect();
    let (reason, legs) = summary_of(&events, PHONE);
    assert_eq!(reason, "association_lost");
    assert_app_leg(leg_of(&legs, APP), overhead);
    assert_desk_leg(leg_of(&legs, DESK));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_next_phone_call_on_the_association_starts_from_zero() {
    let mut session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let overhead = srtp_overhead(&session);
    let (_, engine_desk) = session.call_out(PHONE, desk_address).await;
    exchange(&session, &desk, engine_desk).await;
    settle(&session, PHONE, overhead).await;
    session.delete_phone(PHONE).await;
    let _ = session.events.try_iter().count();

    let (_, engine_desk) = session.call_out("phone-two", desk_address).await;
    exchange_as(&session, &desk, engine_desk, (0xA22C, 0xDE6C)).await;
    settle(&session, "phone-two", overhead).await;
    session.delete_phone("phone-two").await;
    let events: Vec<ControlEvent> = session.events.try_iter().collect();
    let (_, legs) = summary_of(&events, "phone-two");
    assert_app_leg(leg_of(&legs, APP), overhead);
}

/// The datapath refuses the redirect of the endpoint the phone call borrows, after the install
/// registered its owners: the cleanup must not tear down the data-only call's association.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_redirect_of_the_borrowed_endpoint_leaves_the_data_only_call_whole() {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let endpoint = near_endpoint(&session.engine);
    let offered = session.phone_offer(PHONE, "sendrecv").await;
    assert!(matches!(offered, CmdResult::Ok { .. }), "{offered:?}");
    *session.engine.redirect_fault.lock().expect("hook") = Some(endpoint);
    let failed = session.desk_answer(PHONE, desk_address).await;
    *session.engine.redirect_fault.lock().expect("hook") = None;
    assert!(matches!(failed, CmdResult::Error { .. }), "{failed:?}");

    assert_eq!(session.engine.dtls_bridge().session_count(), 1);
    assert_eq!(
        session.engine.dtls_bridge().association_keying(endpoint),
        Some(crate::dtls_bridge::AssociationKeying::Keyed)
    );
    assert!(session.engine.dtls_bridge().holds_key(endpoint));
    super::data_only::chat_both_ways(
        &session.engine,
        &session.browser,
        &session.inbox,
        "after the failure",
    )
    .await;
    session.delete_phone(PHONE).await;
    let (_, engine_desk) = session.call_out("phone-two", desk_address).await;
    exchange_as(&session, &desk, engine_desk, (0xA22C, 0xDE6C)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_redirect_of_the_borrowed_far_endpoint_leaves_the_data_only_call_whole() {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let endpoint = near_endpoint(&session.engine);
    let offer = ok_sdp_text(&session.ring(PHONE, sdp_for(desk_address, true)).await);
    *session.engine.redirect_fault.lock().expect("hook") = Some(endpoint);
    let failed = session
        .app_answers(PHONE, session.answer_text(&offer, "sendrecv"))
        .await;
    *session.engine.redirect_fault.lock().expect("hook") = None;
    assert!(matches!(failed, CmdResult::Error { .. }), "{failed:?}");

    assert_eq!(session.engine.dtls_bridge().session_count(), 1);
    assert_eq!(
        session.engine.dtls_bridge().association_keying(endpoint),
        Some(crate::dtls_bridge::AssociationKeying::Keyed)
    );
    assert!(session.engine.dtls_bridge().holds_key(endpoint));
    super::data_only::chat_both_ways(
        &session.engine,
        &session.browser,
        &session.inbox,
        "after the failure",
    )
    .await;
    session.delete_ring(PHONE).await;
    let (_, _, engine_desk) = session.ring_through("phone-two", desk_address).await;
    exchange_as(&session, &desk, engine_desk, (0xA22C, 0xDE6C)).await;
}
