//! The comfort-noise payload types A declared are kept on the call (the transcoder tells A's pauses in
//! discontinuous transmission from speech by them), and an answer A gives to a re-offer from B
//! refreshes them whether or not it also declares a telephone-event.

use super::*;

/// An audio SDP at `rtp` offering PCMU and the comfort-noise payload type `cn` (RFC 3389), and no
/// telephone-event.
fn sdp_with_comfort_noise(rtp: SocketAddr, cn: u8) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0 {cn}\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:{cn} CN/8000\r\n",
        ip = rtp.ip(),
        port = rtp.port()
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_to_a_reoffer_without_a_telephone_event_refreshes_the_comfort_noise_type() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (_phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let profile = ProfileFlags::default;
    offer_from_a(&engine, "cn", sdp_with_comfort_noise(addr_a, 98), profile()).await;
    answer_from_b(&engine, "cn", sdp_with_comfort_noise(addr_b, 98), profile()).await;
    assert_eq!(
        engine
            .calls
            .get("cn")
            .expect("call")
            .near_offered_comfort_noise,
        [(8_000, 98)]
    );
    // B re-offers, and A answers with another comfort-noise type and no telephone-event.
    let reoffer = reoffer_from(
        &engine,
        "cn",
        "b",
        sdp_with_comfort_noise(addr_b, 98),
        profile(),
    )
    .await;
    assert!(matches!(reoffer, CmdResult::Ok { .. }), "{reoffer:?}");
    let answer = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "cn".into(),
                from_tag: "b".into(),
                to_tag: "a".into(),
                sdp: sdp_with_comfort_noise(addr_a, 99),
                profile: profile(),
                association: None,
            },
        )
        .await;
    assert!(matches!(answer, CmdResult::Ok { .. }), "{answer:?}");
    assert_eq!(
        engine
            .calls
            .get("cn")
            .expect("call")
            .near_offered_comfort_noise,
        [(8_000, 99)],
        "A's answer names the comfort-noise type A sends"
    );
}
