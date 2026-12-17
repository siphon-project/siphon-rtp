#![cfg(test)]

//! The owner of a forwarding-room seat, answered or still pending, is the control client's identity.
//! A controller identity with no connection is kept while it owns one, so the seat's events still
//! reach the controller that comes back, and is released once the last one has gone.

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

async fn offer(engine: &Engine<UdpLoopbackDatapath>, client: ClientId, tag: &str) {
    let result = engine
        .handle(
            client,
            Command::ForwardOffer {
                media: ForwardMedia::Translate,
                conference_id: ROOM.into(),
                from_tag: tag.into(),
                profile: ProfileFlags::default(),
            },
        )
        .await;
    assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
}

fn disconnect(engine: &Engine<UdpLoopbackDatapath>, attachment: &ControllerAttachment) {
    engine.deregister_client(attachment.client, attachment.generation);
    engine.detach_controller("sbc-1", attachment.generation);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_controller_holding_only_a_forwarding_seat_keeps_its_identity_across_a_disconnect() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let first = engine
        .attach_controller("sbc-1", ClientId(1))
        .expect("attach");
    let _phone = join(&engine, first.client, "a").await;

    disconnect(&engine, &first);
    let second = engine
        .attach_controller("sbc-1", ClientId(2))
        .expect("reattach");
    assert_eq!(
        second.client, first.client,
        "the identity was not reaped while it owned a forwarding seat"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_inactive_report_raised_while_detached_reaches_the_reconnected_controller_once() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let first = engine
        .attach_controller("sbc-1", ClientId(1))
        .expect("attach");
    let _phone = join(&engine, first.client, "a").await;

    // No connection is attached while the seat goes quiet: the report is queued on the identity's
    // channel, which the seat holds a sender into.
    disconnect(&engine, &first);
    engine.datapath().advance_clock(40);
    assert_eq!(engine.scan_inactive_forward_seats(IDLE_TICKS), 1);

    let mut second = engine
        .attach_controller("sbc-1", ClientId(2))
        .expect("reattach");
    assert!(
        matches!(
            second.events.try_recv(),
            Ok(Event::ForwardSeatInactive { conference_id, from_tag })
                if conference_id == ROOM && from_tag == "a"
        ),
        "the report queued while detached reaches the connection that claimed the identity again"
    );
    assert_eq!(
        engine.scan_inactive_forward_seats(IDLE_TICKS),
        0,
        "the re-attach does not report the same quiet period a second time"
    );
    assert!(second.events.try_recv().is_err(), "exactly one report");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_controller_holding_only_a_pending_forwarding_seat_keeps_its_identity() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let first = engine
        .attach_controller("sbc-1", ClientId(1))
        .expect("attach");
    offer(&engine, first.client, "d").await;

    disconnect(&engine, &first);
    assert_eq!(
        engine
            .attach_controller("sbc-1", ClientId(2))
            .expect("reattach")
            .client,
        first.client,
        "an offered seat awaiting its answer holds the identity too"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_identity_is_released_once_its_last_forwarding_seat_has_left() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let first = engine
        .attach_controller("sbc-1", ClientId(1))
        .expect("attach");
    let _phone = join(&engine, first.client, "a").await;
    offer(&engine, first.client, "d").await;
    disconnect(&engine, &first);
    assert!(!engine.controllers.is_empty(), "kept while the seats live");

    assert!(engine.release_forward_seat(ROOM, "a").await);
    assert!(
        !engine.controllers.is_empty(),
        "kept while the pending seat lives"
    );
    assert!(engine.drop_pending_forward_seat(ROOM, "d").await);
    assert!(
        engine.controllers.is_empty(),
        "the last seat ended with no connection attached: the identity is released"
    );
    assert!(engine.controller_ids.is_empty());
    assert!(engine.events.is_empty(), "and its channel with it");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_identity_is_released_when_the_idle_reaper_frees_its_room() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let first = engine
        .attach_controller("sbc-1", ClientId(1))
        .expect("attach");
    let _phone = join(&engine, first.client, "a").await;
    disconnect(&engine, &first);

    engine.datapath().advance_clock(40);
    assert_eq!(engine.reap_idle_forward_rooms(IDLE_TICKS).await, 1);
    assert!(
        engine.controllers.is_empty(),
        "the room is gone, so is the identity"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_identity_is_released_when_an_unanswered_offer_expires() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let first = engine
        .attach_controller("sbc-1", ClientId(1))
        .expect("attach");
    offer(&engine, first.client, "d").await;
    disconnect(&engine, &first);

    engine.datapath().advance_clock(40);
    assert_eq!(
        engine
            .reap_pending_forward_seats(engine.datapath().now_ticks(), 30)
            .await,
        1
    );
    assert!(engine.controllers.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_identity_is_released_when_a_refused_answer_consumes_its_last_offer() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let first = engine
        .attach_controller("sbc-1", ClientId(1))
        .expect("attach");
    offer(&engine, first.client, "d").await;
    disconnect(&engine, &first);
    assert!(!engine.controllers.is_empty(), "kept while the offer lives");

    // Another connection answers with something that is not an answer: the offer is consumed.
    let refused = engine
        .handle(
            ClientId(9),
            Command::ForwardAnswer {
                conference_id: ROOM.into(),
                from_tag: "d".into(),
                sdp: "not sdp".into(),
                received_from: None,
            },
        )
        .await;
    assert!(matches!(refused, CmdResult::Error { .. }), "{refused:?}");
    assert!(!engine.has_pending_forward_seat(ROOM, "d"));
    assert!(
        engine.controllers.is_empty(),
        "the offer is gone, so is the identity that only it held"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_identity_with_a_command_in_flight_is_not_reaped_until_the_command_ends() {
    // `forward_answer` takes its offer off the list before its seat exists. A connection of the
    // offering controller ending in that window must not release the identity.
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let first = engine
        .attach_controller("sbc-1", ClientId(1))
        .expect("attach");
    let hold = engine.hold_identity(first.client);
    disconnect(&engine, &first);
    assert!(
        !engine.controllers.is_empty(),
        "held while a command for it is running"
    );
    drop(hold);
    assert!(
        engine.controllers.is_empty(),
        "released when the last command ends, nothing else holding it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reaped_identity_leaves_no_pump_task_behind() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let first = engine
        .attach_controller("sbc-1", ClientId(1))
        .expect("attach");
    let router = std::sync::Arc::downgrade(
        &engine
            .events
            .get(&first.client)
            .expect("sink")
            .router
            .clone(),
    );
    disconnect(&engine, &first);
    assert!(engine.controllers.is_empty());
    assert!(engine.events.is_empty());
    tokio::time::timeout(Duration::from_secs(5), async {
        while router.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the pump task ended with the identity");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hold_taken_after_the_identity_was_reaped_is_refused() {
    // The identity is gone: a command that would run for it has nothing to run under, and says so
    // rather than creating calls or seats under a `ClientId` nothing can present again.
    let engine = Arc::new(Engine::new(UdpLoopbackDatapath::new()));
    let first = engine
        .attach_controller("sbc-1", ClientId(1))
        .expect("attach");
    let held = engine.try_hold_identity(first.client);
    assert!(held.is_some(), "an identity that exists can be held");
    drop(held);
    disconnect(&engine, &first);
    assert!(engine.controllers.is_empty(), "reaped");
    assert!(
        engine.try_hold_identity(first.client).is_none(),
        "a reaped identity cannot be held"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hold_racing_the_last_detach_is_either_seen_by_the_reap_or_refused() {
    // The reap decides under the lock the hold is taken on: whichever comes second finds the
    // other's result. A hold that was given must still have its identity when the detach is done.
    for round in 0..400u64 {
        let engine = Arc::new(Engine::new(UdpLoopbackDatapath::new()));
        let first = engine
            .attach_controller("sbc-1", ClientId(round + 1))
            .expect("attach");
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let holder = {
            let (engine, barrier) = (engine.clone(), barrier.clone());
            std::thread::spawn(move || {
                barrier.wait();
                engine.try_hold_identity(first.client)
            })
        };
        barrier.wait();
        engine.deregister_client(first.client, first.generation);
        engine.detach_controller("sbc-1", first.generation);
        let hold = holder.join().expect("holder");
        match hold {
            Some(hold) => {
                assert!(
                    !engine.controllers.is_empty(),
                    "round {round}: a hold that was given kept its identity"
                );
                drop(hold);
                assert!(
                    engine.controllers.is_empty(),
                    "round {round}: and the last release reaps it"
                );
            }
            None => assert!(engine.controllers.is_empty(), "round {round}"),
        }
    }
}
