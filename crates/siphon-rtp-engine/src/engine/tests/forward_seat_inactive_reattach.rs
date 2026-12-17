#![cfg(test)]

//! A forwarding seat already reported quiet is reported again, once, to a connection that claims the
//! identity that seated it.

use super::*;
use siphon_rtp_proto::ForwardMedia;

const ROOM: &str = "group-1";
const IDLE_TICKS: u64 = 30;

fn amr_wb_offer(rtp: SocketAddr) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 96\r\na=rtpmap:96 AMR-WB/16000\r\n\
         a=fmtp:96 octet-align=1\r\na=rtcp-mux\r\n",
        ip = rtp.ip(),
        port = rtp.port()
    )
}

async fn join(engine: &Engine<UdpLoopbackDatapath>, client: ClientId, tag: &str) -> UdpSocket {
    let (phone, address) = phone().await;
    let result = engine
        .handle(
            client,
            Command::ForwardJoin {
                media: ForwardMedia::Translate,
                conference_id: ROOM.into(),
                from_tag: tag.into(),
                sdp: amr_wb_offer(address),
                profile: ProfileFlags::default(),
            },
        )
        .await;
    assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
    phone
}

fn disconnect(engine: &Engine<UdpLoopbackDatapath>, attachment: &ControllerAttachment) {
    engine.deregister_client(attachment.client, attachment.generation);
    engine.detach_controller("sbc-1", attachment.generation);
}

#[tokio::test]
async fn node_info_advertises_the_reattach_feature() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let CmdResult::NodeInfo { node } = engine.handle(CLIENT, Command::NodeInfo).await else {
        panic!("node_info answers a node");
    };
    assert!(node
        .features
        .iter()
        .any(|name| name == "forward_seat_inactive_reattach"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_seat_reported_quiet_is_reported_again_once_to_the_reconnected_controller() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let mut first = engine
        .attach_controller("sbc-1", ClientId(1))
        .expect("attach");
    let _a = join(&engine, first.client, "a").await;
    engine.datapath().advance_clock(40);
    assert_eq!(engine.scan_inactive_forward_seats(IDLE_TICKS), 1);
    assert!(matches!(
        first.events.try_recv(),
        Ok(Event::ForwardSeatInactive { .. })
    ));
    assert_eq!(engine.scan_inactive_forward_seats(IDLE_TICKS), 0, "once");

    disconnect(&engine, &first);
    let mut second = engine
        .attach_controller("sbc-1", ClientId(2))
        .expect("reattach");
    assert_eq!(
        engine.scan_inactive_forward_seats(IDLE_TICKS),
        1,
        "re-armed by the re-attach"
    );
    assert!(matches!(
        second.events.try_recv(),
        Ok(Event::ForwardSeatInactive { from_tag, .. }) if from_tag == "a"
    ));
    assert_eq!(
        engine.scan_inactive_forward_seats(IDLE_TICKS),
        0,
        "and only once"
    );
}

/// An event that is not a quiet-seat report, told apart by its call id.
fn marker(name: &str) -> Event {
    Event::MediaTimeout {
        call_id: name.into(),
        from_tag: "t".into(),
        conference_id: None,
        reason: siphon_rtp_proto::MediaTimeoutReason::NoMedia,
    }
}

fn names(events: impl IntoIterator<Item = Event>) -> Vec<String> {
    events
        .into_iter()
        .filter_map(|event| match event {
            Event::MediaTimeout { call_id, .. } => Some(call_id),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stuck_old_connection_does_not_hold_back_the_re_report() {
    // The old connection never reads again and never ends. Its queue is its own, so the report goes
    // to the connection that replaced it at once.
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let mut old = engine
        .attach_controller("sbc-1", ClientId(1))
        .expect("attach");
    let _a = join(&engine, old.client, "a").await;
    engine.datapath().advance_clock(40);
    assert_eq!(engine.scan_inactive_forward_seats(IDLE_TICKS), 1);
    assert!(matches!(
        old.events.try_recv(),
        Ok(Event::ForwardSeatInactive { .. })
    ));

    let mut new = engine
        .attach_controller("sbc-1", ClientId(2))
        .expect("supersede");
    assert!(
        old.evicted.is_cancelled(),
        "the old connection is told to close"
    );
    assert_eq!(
        engine.scan_inactive_forward_seats(IDLE_TICKS),
        1,
        "the old connection was told, the new one was not: reported once more"
    );
    assert!(matches!(
        new.events.try_recv(),
        Ok(Event::ForwardSeatInactive { from_tag, .. }) if from_tag == "a"
    ));
    assert!(
        old.events.try_recv().is_err(),
        "the old queue is not fed again"
    );
    assert_eq!(engine.scan_inactive_forward_seats(IDLE_TICKS), 0, "once");
    // Only now does the old connection end, and it changes nothing for the new one.
    disconnect(&engine, &old);
    assert_eq!(engine.scan_inactive_forward_seats(IDLE_TICKS), 0);
    assert!(new.events.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_report_the_old_connection_had_not_read_is_not_duplicated_for_the_new_one() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let mut old = engine
        .attach_controller("sbc-1", ClientId(1))
        .expect("attach");
    let _a = join(&engine, old.client, "a").await;
    engine.datapath().advance_clock(40);
    assert_eq!(engine.scan_inactive_forward_seats(IDLE_TICKS), 1);
    // The report sits unread in the old connection's queue when the replacement attaches.
    let mut new = engine
        .attach_controller("sbc-1", ClientId(2))
        .expect("supersede");
    assert_eq!(
        engine.scan_inactive_forward_seats(IDLE_TICKS),
        0,
        "the report is already on its way to the new connection"
    );
    assert!(matches!(
        new.events.try_recv(),
        Ok(Event::ForwardSeatInactive { from_tag, .. }) if from_tag == "a"
    ));
    assert!(new.events.try_recv().is_err(), "exactly one");
    assert!(old.events.try_recv().is_err(), "none for the old one");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_straddling_a_supersede_arrive_in_order_on_the_new_connection_only() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let mut old = engine
        .attach_controller("sbc-1", ClientId(1))
        .expect("attach");
    let sink = engine.event_sink(old.client).expect("sink");
    sink.send(marker("a")).expect("a");
    sink.send(marker("b")).expect("b");
    engine.pump_client_events(old.client);

    let mut new = engine
        .attach_controller("sbc-1", ClientId(2))
        .expect("supersede");
    sink.send(marker("c")).expect("c");
    engine.pump_client_events(new.client);

    assert_eq!(names(new.events.try_iter()), ["a", "b", "c"]);
    assert!(
        old.events.try_recv().is_err(),
        "nothing for the old connection"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_detached_buffer_drops_the_oldest_report_and_the_seat_is_reported_again() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let first = engine
        .attach_controller("sbc-1", ClientId(1))
        .expect("attach");
    let _a = join(&engine, first.client, "a").await;
    let sink = engine.event_sink(first.client).expect("sink");
    disconnect(&engine, &first);

    // The report waits for the next connection, oldest in the buffer.
    engine.datapath().advance_clock(40);
    assert_eq!(engine.scan_inactive_forward_seats(IDLE_TICKS), 1);

    // A producer fills the buffer past its bound while the controller is away.
    let producer = {
        let sink = sink.clone();
        tokio::spawn(async move {
            for index in 0..200 {
                while sink.try_send(marker(&format!("m{index}"))).is_err() {
                    tokio::task::yield_now().await;
                }
            }
        })
    };
    producer.await.expect("producer");
    engine.pump_all_events();

    // The report was the oldest, so it was dropped, and dropping it re-armed the seat.
    assert_eq!(
        engine.scan_inactive_forward_seats(IDLE_TICKS),
        1,
        "a report dropped for room is raised again, never lost silently"
    );
    let mut second = engine
        .attach_controller("sbc-1", ClientId(2))
        .expect("reattach");
    let received: Vec<Event> = second.events.try_iter().collect();
    let reports = received
        .iter()
        .filter(|event| matches!(event, Event::ForwardSeatInactive { .. }))
        .count();
    assert_eq!(reports, 1, "exactly one report for the quiet period");
    assert!(received.len() <= 64, "the buffer is bounded");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_connection_queue_drops_the_oldest_event_and_the_seat_is_reported_again() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let mut first = engine
        .attach_controller("sbc-1", ClientId(1))
        .expect("attach");
    let _a = join(&engine, first.client, "a").await;
    let sink = engine.event_sink(first.client).expect("sink");

    // The report is queued for the connection, which has not read it.
    engine.datapath().advance_clock(40);
    assert_eq!(engine.scan_inactive_forward_seats(IDLE_TICKS), 1);

    // Sixty-four more arrive behind it: the queue is full, and the oldest event is the one to go.
    for index in 0..64 {
        sink.try_send(marker(&format!("m{index}"))).expect("room");
    }
    engine.pump_all_events();

    let received: Vec<Event> = first.events.try_iter().collect();
    assert!(
        !received
            .iter()
            .any(|event| matches!(event, Event::ForwardSeatInactive { .. })),
        "the oldest event, the report, was dropped for room"
    );
    let markers = names(received);
    assert_eq!(markers.len(), 64);
    assert_eq!(
        markers.last().map(String::as_str),
        Some("m63"),
        "the newest event survived"
    );
    assert_eq!(
        engine.scan_inactive_forward_seats(IDLE_TICKS),
        1,
        "a report dropped for room is raised again, never lost silently"
    );
}
