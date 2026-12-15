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
    let first = engine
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
    let second = engine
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_re_report_waits_until_the_superseded_connection_has_let_go() {
    // Both connections share one event channel, so a re-report raised while the old connection
    // still holds its receiver could be taken by it, and written into a socket that is closing.
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let old = engine
        .attach_controller("sbc-1", ClientId(1))
        .expect("attach");
    let _a = join(&engine, old.client, "a").await;
    engine.datapath().advance_clock(40);
    assert_eq!(engine.scan_inactive_forward_seats(IDLE_TICKS), 1);
    assert!(matches!(
        old.events.try_recv(),
        Ok(Event::ForwardSeatInactive { .. })
    ));

    // A newer connection claims the identity while the old one is still open.
    let new = engine
        .attach_controller("sbc-1", ClientId(2))
        .expect("supersede");
    assert!(
        old.evicted.is_cancelled(),
        "the old connection is told to close"
    );
    assert_eq!(
        engine.scan_inactive_forward_seats(IDLE_TICKS),
        0,
        "nothing is re-reported while the old connection still holds the receiver"
    );
    assert!(old.events.try_recv().is_err() && new.events.try_recv().is_err());

    // The old connection ends: only now is the seat re-armed, and the report reaches the new one.
    disconnect(&engine, &old);
    assert_eq!(engine.scan_inactive_forward_seats(IDLE_TICKS), 1);
    assert!(matches!(
        new.events.try_recv(),
        Ok(Event::ForwardSeatInactive { from_tag, .. }) if from_tag == "a"
    ));
    assert_eq!(engine.scan_inactive_forward_seats(IDLE_TICKS), 0, "once");
}
