#![cfg(test)]

//! `forward_list` answers the calling controller identity's own forwarding-room seats, and a seat
//! already reported quiet is reported again to a connection that claims its owner's identity again.

use super::*;
use siphon_rtp_proto::{ForwardListRoom, ForwardListSeat, ForwardMedia};

const ROOM: &str = "group-1";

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

/// The (room, tag, pending, idle) rows `client` is answered, sorted.
async fn listed(
    engine: &Engine<UdpLoopbackDatapath>,
    client: ClientId,
) -> Vec<(String, String, bool, u64)> {
    let CmdResult::ForwardList { rooms } = engine.handle(client, Command::ForwardList).await else {
        panic!("forward_list answers a forward_list");
    };
    let mut rows: Vec<_> = rooms
        .into_iter()
        .flat_map(
            |ForwardListRoom {
                 conference_id,
                 seats,
             }| {
                seats.into_iter().map(move |seat: ForwardListSeat| {
                    (
                        conference_id.clone(),
                        seat.from_tag,
                        seat.pending,
                        seat.idle_secs,
                    )
                })
            },
        )
        .collect();
    rows.sort();
    rows
}

fn disconnect(engine: &Engine<UdpLoopbackDatapath>, attachment: &ControllerAttachment) {
    engine.deregister_client(attachment.client, attachment.generation);
    engine.detach_controller("sbc-1", attachment.generation);
}

#[tokio::test]
async fn node_info_advertises_the_forward_list_features() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let CmdResult::NodeInfo { node } = engine.handle(CLIENT, Command::NodeInfo).await else {
        panic!("node_info answers a node");
    };
    assert!(
        node.features.iter().any(|name| name == "forward_list"),
        "forward_list is advertised"
    );
}

#[tokio::test]
async fn a_fresh_client_lists_no_rooms() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    assert_eq!(
        engine.handle(CLIENT, Command::ForwardList).await,
        CmdResult::ForwardList { rooms: Vec::new() }
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_client_lists_only_the_seats_it_seated_in_a_shared_room() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (first, second, third) = (ClientId(1), ClientId(2), ClientId(3));
    let _a = join(&engine, first, "a").await;
    let _b = join(&engine, second, "b").await;
    let _c = join(&engine, first, "c").await;

    let tags = |rows: Vec<(String, String, bool, u64)>| -> Vec<String> {
        rows.into_iter().map(|row| row.1).collect()
    };
    assert_eq!(tags(listed(&engine, first).await), ["a", "c"]);
    assert_eq!(tags(listed(&engine, second).await), ["b"]);
    assert!(listed(&engine, third).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_secs_follows_the_datapath_clock_and_a_pending_seat_is_listed_pending() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let _a = join(&engine, CLIENT, "a").await;
    offer(&engine, CLIENT, "d").await;
    assert_eq!(
        listed(&engine, CLIENT).await,
        [
            (ROOM.to_string(), "a".to_string(), false, 0),
            (ROOM.to_string(), "d".to_string(), true, 0),
        ]
    );

    engine.datapath().advance_clock(40);
    assert_eq!(
        listed(&engine, CLIENT).await,
        [
            (ROOM.to_string(), "a".to_string(), false, 40),
            (ROOM.to_string(), "d".to_string(), true, 40),
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_list_survives_a_reconnect_under_the_same_identity_only() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let first = engine
        .attach_controller("sbc-1", ClientId(1))
        .expect("attach");
    let _a = join(&engine, first.client, "a").await;
    let before = listed(&engine, first.client).await;
    assert_eq!(before.len(), 1);

    disconnect(&engine, &first);
    let second = engine
        .attach_controller("sbc-1", ClientId(2))
        .expect("reattach");
    assert_eq!(listed(&engine, second.client).await, before);

    let stranger = engine
        .attach_controller("sbc-2", ClientId(3))
        .expect("other identity");
    assert!(listed(&engine, stranger.client).await.is_empty());
}
