//! SIPREC fork, one stream per tapped leg (RFC 7866 §7.1.1, RFC 7865): `subscribe_request` with
//! several `from_tags` offers one `m=` line per tag, in order, each from its own send-only endpoint,
//! and `subscribe_answer` tees leg i toward the recorder's address for `m=` i.
//!
//! The media is real RTP over the loopback datapath; the SDP is read line by line.

use super::*;

const CALL: &str = "siprec-leg";

/// A running two-party transcoding call (A: PCMU, B: PCMA) plus the sockets around it.
struct Rig {
    engine: Engine<UdpLoopbackDatapath>,
    phone_a: UdpSocket,
    phone_b: UdpSocket,
    /// The engine endpoint facing A / facing B.
    near: SocketAddr,
    far: SocketAddr,
    /// Two recorder sockets, one per recorded stream.
    srs: [UdpSocket; 2],
    srs_addr: [SocketAddr; 2],
}

const SSRC_A: u32 = 0x0A0A_0A0A;
const SSRC_B: u32 = 0x0B0B_0B0B;

async fn rig() -> Rig {
    use crate::srtp_bridge::run_redirect_dispatcher;
    let engine = Engine::new(UdpLoopbackDatapath::new());
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let (phone_a, addr_a) = phone().await;
    let (phone_b, addr_b) = phone().await;
    let (srs0, srs_addr0) = phone().await;
    let (srs1, srs_addr1) = phone().await;
    let offered = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: CALL.into(),
                from_tag: "tag-a".into(),
                sdp: sdp_single_codec(addr_a, 0, "PCMU"),
                profile: Default::default(),
                association: None,
            },
        )
        .await;
    let far = sdp::parse(&ok_sdp_text(&offered))
        .expect("offer reply")
        .remote_rtp;
    let answered = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: CALL.into(),
                from_tag: "tag-a".into(),
                to_tag: "tag-b".into(),
                sdp: sdp_single_codec(addr_b, 8, "PCMA"),
                profile: Default::default(),
                association: None,
            },
        )
        .await;
    let near = sdp::parse(&ok_sdp_text(&answered))
        .expect("answer reply")
        .remote_rtp;
    Rig {
        engine,
        phone_a,
        phone_b,
        near,
        far,
        srs: [srs0, srs1],
        srs_addr: [srs_addr0, srs_addr1],
    }
}

impl Rig {
    async fn subscribe(&self, from_tags: &[&str]) -> (String, String) {
        let result = self
            .engine
            .handle(
                CLIENT,
                Command::SubscribeRequest {
                    call_id: CALL.into(),
                    from_tags: from_tags.iter().map(|tag| (*tag).into()).collect(),
                    sdp: None,
                    profile: Default::default(),
                },
            )
            .await;
        match result {
            CmdResult::Ok {
                sdp: Some(sdp),
                to_tag: Some(to_tag),
                ..
            } => (sdp, to_tag),
            other => panic!("expected an offer and a to_tag, got {other:?}"),
        }
    }

    async fn answer(&self, to_tag: &str, sdp: String) -> CmdResult {
        self.engine
            .handle(
                CLIENT,
                Command::SubscribeAnswer {
                    call_id: CALL.into(),
                    from_tag: "tag-a".into(),
                    to_tag: to_tag.into(),
                    sdp,
                    profile: Default::default(),
                },
            )
            .await
    }

    async fn unsubscribe(&self, to_tag: &str) -> CmdResult {
        self.engine
            .handle(
                CLIENT,
                Command::Unsubscribe {
                    call_id: CALL.into(),
                    from_tag: "tag-a".into(),
                    to_tag: to_tag.into(),
                },
            )
            .await
    }

    /// The recorder's two-stream answer; a `None` port declines that stream (RFC 3264 §6).
    fn srs_answer(&self, ports: [Option<u16>; 2]) -> String {
        let port = |index: usize| ports[index].map_or(0, |_| self.srs_addr[index].port());
        format!(
            concat!(
                "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n",
                "m=audio {p0} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=recvonly\r\n",
                "m=audio {p1} RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=recvonly\r\n",
            ),
            p0 = port(0),
            p1 = port(1),
        )
    }

    /// One packet from each party through the engine.
    async fn speak(&self, sequence: u16) -> (Vec<u8>, Vec<u8>) {
        let from_a = g711_rtp(0, sequence, SSRC_A, 0xFF);
        let from_b = g711_rtp(8, sequence, SSRC_B, 0xD5);
        self.phone_a
            .send_to(&from_a, self.near)
            .await
            .expect("a send");
        self.phone_b
            .send_to(&from_b, self.far)
            .await
            .expect("b send");
        (from_a, from_b)
    }

    /// Drain the transcoded legs so their sockets never back up.
    async fn drain_parties(&self) {
        let _ = recv(&self.phone_a).await;
        let _ = recv(&self.phone_b).await;
    }
}

/// The `(port, payload type)` of every `m=audio` line, in order.
fn offered_streams(sdp: &str) -> Vec<(u16, u8)> {
    sdp.lines()
        .filter_map(|line| line.strip_prefix("m=audio "))
        .map(|rest| {
            let mut fields = rest.split_whitespace();
            let port = fields.next().expect("port").parse().expect("numeric port");
            let payload_type = fields.nth(1).expect("payload").parse().expect("numeric pt");
            (port, payload_type)
        })
        .collect()
}

fn ssrc_of(packet: &[u8]) -> u32 {
    u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]])
}

async fn silent(socket: &UdpSocket) -> bool {
    let mut scratch = [0u8; 2048];
    timeout(Duration::from_millis(200), socket.recv_from(&mut scratch))
        .await
        .is_err()
}

#[tokio::test]
async fn the_offer_has_one_stream_per_from_tag_in_order_with_each_legs_codec() {
    let rig = rig().await;
    let (offer, _) = rig.subscribe(&["tag-a", "tag-b"]).await;
    let streams = offered_streams(&offer);
    assert_eq!(streams.len(), 2, "one m= per from_tag: {offer}");
    assert_ne!(streams[0].0, streams[1].0, "each stream has its own port");
    assert_eq!(streams[0].1, 0, "stream 0 is leg A, PCMU");
    assert_eq!(streams[1].1, 8, "stream 1 is leg B, PCMA");
    assert_eq!(
        offer.matches("a=sendonly").count(),
        2,
        "every stream is send-only (RFC 3264 §5.1)"
    );
}

#[tokio::test]
async fn from_tag_order_decides_stream_order() {
    let rig = rig().await;
    let (offer, _) = rig.subscribe(&["tag-b", "tag-a"]).await;
    let streams = offered_streams(&offer);
    assert_eq!(
        streams.iter().map(|stream| stream.1).collect::<Vec<_>>(),
        vec![8, 0],
        "leg B first when tag-b is listed first"
    );
}

#[tokio::test]
async fn each_leg_leaves_its_own_endpoint_toward_its_own_recorder_port() {
    let rig = rig().await;
    let (offer, to_tag) = rig.subscribe(&["tag-a", "tag-b"]).await;
    let streams = offered_streams(&offer);
    let answered = rig
        .answer(&to_tag, rig.srs_answer([Some(1), Some(1)]))
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");

    let (from_a, from_b) = rig.speak(100).await;
    rig.drain_parties().await;

    let (tee_a, source_a) = recv(&rig.srs[0]).await;
    let (tee_b, source_b) = recv(&rig.srs[1]).await;
    assert_eq!(tee_a, from_a, "recorder port 0 gets leg A byte for byte");
    assert_eq!(tee_b, from_b, "recorder port 1 gets leg B byte for byte");
    assert_eq!(ssrc_of(&tee_a), SSRC_A);
    assert_eq!(ssrc_of(&tee_b), SSRC_B);
    assert_eq!(source_a.port(), streams[0].0, "A leaves endpoint 0");
    assert_eq!(source_b.port(), streams[1].0, "B leaves endpoint 1");
    assert!(silent(&rig.srs[0]).await, "nothing of B reaches port 0");
    assert!(silent(&rig.srs[1]).await, "nothing of A reaches port 1");
}

#[tokio::test]
async fn a_declined_stream_is_not_teed_and_the_other_is() {
    let rig = rig().await;
    let (_, to_tag) = rig.subscribe(&["tag-a", "tag-b"]).await;
    let answered = rig.answer(&to_tag, rig.srs_answer([None, Some(1)])).await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");

    let (_, from_b) = rig.speak(100).await;
    rig.drain_parties().await;
    let (tee_b, _) = recv(&rig.srs[1]).await;
    assert_eq!(tee_b, from_b, "the accepted stream still carries leg B");
    assert!(silent(&rig.srs[0]).await, "the declined leg is not teed");
}

#[tokio::test]
async fn a_stream_count_mismatch_is_an_error_and_installs_nothing() {
    let rig = rig().await;
    let (_, to_tag) = rig.subscribe(&["tag-a", "tag-b"]).await;
    let one_stream = sdp_single_codec(rig.srs_addr[0], 0, "PCMU");
    let refused = rig.answer(&to_tag, one_stream).await;
    assert!(matches!(refused, CmdResult::Error { .. }), "{refused:?}");

    let (_, _) = rig.speak(100).await;
    rig.drain_parties().await;
    assert!(silent(&rig.srs[0]).await, "no tee installed on a mismatch");
    assert!(silent(&rig.srs[1]).await, "no tee installed on a mismatch");

    // The subscription is still answerable, correctly.
    let answered = rig
        .answer(&to_tag, rig.srs_answer([Some(1), Some(1)]))
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    let (from_a, from_b) = rig.speak(101).await;
    rig.drain_parties().await;
    assert_eq!(recv(&rig.srs[0]).await.0, from_a);
    assert_eq!(recv(&rig.srs[1]).await.0, from_b);
}

#[tokio::test]
async fn an_answer_that_finds_the_media_gone_leaves_no_subscription_to_retry() {
    // The failed answer frees every subscriber endpoint. A record left behind would let a retry
    // "succeed" by teeing out of endpoints that no longer exist, and the recorder would get nothing.
    let rig = rig().await;
    let (_, to_tag) = rig.subscribe(&["tag-a", "tag-b"]).await;
    rig.engine.media().stop(CALL).await;
    let failed = rig
        .answer(&to_tag, rig.srs_answer([Some(1), Some(1)]))
        .await;
    assert!(matches!(failed, CmdResult::Error { .. }), "{failed:?}");
    let retried = rig
        .answer(&to_tag, rig.srs_answer([Some(1), Some(1)]))
        .await;
    assert!(
        matches!(retried, CmdResult::Error { .. }),
        "a retry must not succeed on freed endpoints: {retried:?}"
    );
    assert!(
        rig.engine
            .subscriptions
            .get(CALL)
            .is_none_or(|subscriptions| subscriptions.is_empty()),
        "the failed subscription must be gone"
    );
}

#[tokio::test]
async fn unsubscribe_releases_every_endpoint_and_stops_every_tee() {
    let rig = rig().await;
    let baseline = rig.engine.media_endpoints.len();
    let (_, to_tag) = rig.subscribe(&["tag-a", "tag-b"]).await;
    assert_eq!(
        rig.engine.media_endpoints.len(),
        baseline + 2,
        "one endpoint per stream"
    );
    rig.answer(&to_tag, rig.srs_answer([Some(1), Some(1)]))
        .await;
    let unsubscribed = rig.unsubscribe(&to_tag).await;
    assert!(matches!(unsubscribed, CmdResult::Ok { .. }));
    assert_eq!(
        rig.engine.media_endpoints.len(),
        baseline,
        "the endpoint store drains to baseline"
    );
    assert!(rig.engine.subscriptions.is_empty());

    let (_, _) = rig.speak(100).await;
    rig.drain_parties().await;
    assert!(silent(&rig.srs[0]).await);
    assert!(silent(&rig.srs[1]).await);
}

#[tokio::test]
async fn deleting_the_call_releases_every_endpoint() {
    let rig = rig().await;
    let before_subscription = rig.engine.media_endpoints.len();
    let (_, to_tag) = rig.subscribe(&["tag-a", "tag-b"]).await;
    rig.answer(&to_tag, rig.srs_answer([Some(1), Some(1)]))
        .await;
    let deleted = rig
        .engine
        .handle(
            CLIENT,
            Command::Delete {
                call_id: CALL.into(),
                from_tag: "tag-a".into(),
                to_tag: None,
            },
        )
        .await;
    assert!(matches!(deleted, CmdResult::Ok { .. }));
    assert!(
        rig.engine.media_endpoints.len() < before_subscription,
        "the subscription's endpoints went with the call"
    );
    assert!(rig.engine.subscriptions.is_empty());
}

#[tokio::test]
async fn the_same_answer_twice_is_a_no_op_and_a_different_one_is_refused() {
    let rig = rig().await;
    let (_, to_tag) = rig.subscribe(&["tag-a", "tag-b"]).await;
    let answer = rig.srs_answer([Some(1), Some(1)]);
    assert!(matches!(
        rig.answer(&to_tag, answer.clone()).await,
        CmdResult::Ok { .. }
    ));
    let again = rig.answer(&to_tag, answer).await;
    assert!(matches!(again, CmdResult::Ok { .. }), "{again:?}");

    let (from_a, from_b) = rig.speak(100).await;
    rig.drain_parties().await;
    assert_eq!(recv(&rig.srs[0]).await.0, from_a);
    assert_eq!(recv(&rig.srs[1]).await.0, from_b);
    assert!(
        silent(&rig.srs[0]).await,
        "no duplicate packet from a second tee"
    );
    assert!(
        silent(&rig.srs[1]).await,
        "no duplicate packet from a second tee"
    );

    let different = rig.answer(&to_tag, rig.srs_answer([None, Some(1)])).await;
    match different {
        CmdResult::Error { reason } => {
            assert!(reason.contains("different"), "unhelpful reason: {reason}");
        }
        other => panic!("a different answer must be refused, got {other:?}"),
    }
}

#[tokio::test]
async fn a_single_leg_subscription_still_offers_and_tees_one_stream() {
    let rig = rig().await;
    let (offer, to_tag) = rig.subscribe(&["tag-a"]).await;
    assert_eq!(offered_streams(&offer).len(), 1);
    let one_stream = sdp_single_codec(rig.srs_addr[0], 0, "PCMU");
    let answered = rig.answer(&to_tag, one_stream).await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    let (from_a, _) = rig.speak(100).await;
    rig.drain_parties().await;
    assert_eq!(recv(&rig.srs[0]).await.0, from_a);
    assert!(silent(&rig.srs[1]).await);
}
