#![cfg(test)]

//! A controlling browser that moves its media to another pair after the first selection.
//!
//! A browser gathers a host candidate per interface and, as the controlling agent, ranks pairs by
//! its own measure (network cost, RTT), not by candidate priority alone. Seen on the wire: it
//! nominated its loopback pair first, then nominated its other interface's pair, which carries the
//! lower PRIORITY, and sent every later packet from there. The engine's agent follows the new
//! nomination (RFC 8445 §7.3.1.5); the engine has to follow it too, or it keeps its gate on the old
//! address and drops the media from the one the browser now uses. RFC 8445 §12.2: an agent must be
//! prepared to receive media on any candidate of the peer's latest exchange.

use super::full_ice_roles::run_ice;
use super::*;
use siphon_rtp_ice::agent::{AgentConfig, Credentials};
use siphon_rtp_ice::{Candidate, CandidateKind, IceAgent};

/// A browser's offer with two host candidates: `first` at the higher priority, `second` lower.
fn offer_with_two_hosts(first: SocketAddr, second: SocketAddr) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 host.invalid\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         a=ice-ufrag:{A_UFRAG}\r\na=ice-pwd:{A_PWD}\r\n\
         m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n\
         a=candidate:first 1 UDP 2130706431 {ip} {port} typ host\r\n\
         a=candidate:second 1 UDP 2130705919 {ip2} {port2} typ host\r\n\
         a=end-of-candidates\r\n",
        ip = first.ip(),
        port = first.port(),
        ip2 = second.ip(),
        port2 = second.port(),
    )
}

/// The browser's controlling agent on one of its interfaces, `local` at `local_preference`.
fn browser_on(engine_sdp: &sdp::MediaInfo, local: SocketAddr, local_preference: u16) -> IceAgent {
    let candidate = Candidate::new(
        format!("host-{}", local.port()),
        1,
        local,
        CandidateKind::Host,
        local_preference,
    );
    IceAgent::new(
        AgentConfig::new(
            Credentials::new(A_UFRAG, A_PWD),
            Credentials::new(
                engine_sdp.ice_ufrag.clone().expect("engine ufrag"),
                engine_sdp.ice_pwd.clone().expect("engine pwd"),
            ),
            true,
            0xFFFF_0000_FFFF_0000,
        )
        .with_candidates(
            vec![candidate],
            engine_sdp
                .candidates
                .iter()
                .filter(|candidate| candidate.component == 1)
                .cloned()
                .collect(),
        ),
        0,
    )
}

/// Send `ssrc`'s packet from `from` to `engine` until `to` receives it (bounded): the move is
/// committed by the engine's driver tick, so the first packets may still race it.
async fn heard_through(
    from: &UdpSocket,
    engine: SocketAddr,
    to: &UdpSocket,
    ssrc: u32,
) -> Option<Vec<u8>> {
    let mut buffer = [0u8; 2048];
    for _ in 0..20 {
        from.send_to(&rtp(ssrc), engine).await.expect("send media");
        if let Ok(Ok((len, _))) =
            timeout(Duration::from_millis(50), to.recv_from(&mut buffer)).await
        {
            return Some(buffer[..len].to_vec());
        }
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_browser_that_nominates_a_lower_priority_pair_after_the_first_is_followed() {
    let engine = Engine::new(UdpLoopbackDatapath::new()).with_full_ice();
    let (loopback, addr_loopback) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (interface, addr_interface) = phone_at(Ipv4Addr::new(127, 0, 0, 5)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let offered = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: "renominate".into(),
                from_tag: "a".into(),
                sdp: offer_with_two_hosts(addr_loopback, addr_interface),
                profile: Default::default(),
                association: None,
            },
        )
        .await;
    let answer = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "renominate".into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: sdp_for(addr_b, false),
                profile: Default::default(),
                association: None,
            },
        )
        .await;
    let near = sdp::parse(&ok_sdp_text(&answer)).expect("parse answer");
    let engine_near = near.remote_rtp;
    let near_rtp = engine
        .calls
        .get("renominate")
        .map(|call| call.near.rtp.id)
        .expect("call");

    // The first nomination: the loopback pair, at the higher priority. Media flows from it.
    let mut first = browser_on(&near, addr_loopback, 65535);
    assert!(
        run_ice(&engine, &mut first, &loopback, addr_loopback, near_rtp).await,
        "the first pair is selected"
    );
    assert_eq!(
        heard_through(&loopback, engine_near, &phone_b, 0x0A0A_0A0A).await,
        Some(rtp(0x0A0A_0A0A)),
        "media from the first selected pair reaches B"
    );

    // The browser now nominates its other interface's pair, at a lower PRIORITY, and moves there.
    let mut moved = browser_on(&near, addr_interface, 32767);
    assert!(
        run_ice(&engine, &mut moved, &interface, addr_interface, near_rtp).await,
        "the engine follows the browser's later nomination to {addr_interface}, still on {:?}",
        engine.datapath().ice_validated_source(near_rtp)
    );
    assert_eq!(
        heard_through(&interface, engine_near, &phone_b, 0x0A0A_0A0B).await,
        Some(rtp(0x0A0A_0A0B)),
        "media from the pair the browser moved to reaches B"
    );

    // And B's media goes to where the browser now is, not to the pair it left.
    let engine_far = sdp::parse(&ok_sdp_text(&offered))
        .expect("parse offer")
        .remote_rtp;
    assert_eq!(
        heard_through(&phone_b, engine_far, &interface, 0x0B0B_0B0B).await,
        Some(rtp(0x0B0B_0B0B)),
        "B's media follows the browser to its new pair"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_source_that_never_passed_a_check_is_still_refused_after_a_move() {
    // The positive control is the test above: a source the browser checked and nominated is
    // followed. A source that never checked must not be, before or after a move.
    let engine = Engine::new(UdpLoopbackDatapath::new()).with_full_ice();
    let (loopback, addr_loopback) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (_interface, addr_interface) = phone_at(Ipv4Addr::new(127, 0, 0, 5)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: "renominate-stranger".into(),
                from_tag: "a".into(),
                sdp: offer_with_two_hosts(addr_loopback, addr_interface),
                profile: Default::default(),
                association: None,
            },
        )
        .await;
    let answer = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "renominate-stranger".into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: sdp_for(addr_b, false),
                profile: Default::default(),
                association: None,
            },
        )
        .await;
    let near = sdp::parse(&ok_sdp_text(&answer)).expect("parse answer");
    let engine_near = near.remote_rtp;
    let near_rtp = engine
        .calls
        .get("renominate-stranger")
        .map(|call| call.near.rtp.id)
        .expect("call");
    let mut first = browser_on(&near, addr_loopback, 65535);
    assert!(run_ice(&engine, &mut first, &loopback, addr_loopback, near_rtp).await);

    let stranger = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 4), 0))
        .await
        .expect("bind stranger");
    assert_eq!(
        heard_through(&stranger, engine_near, &phone_b, 0x5555_5555).await,
        None,
        "media from a source that never passed a check does not reach B"
    );
    assert_eq!(
        engine.datapath().ice_validated_source(near_rtp),
        Some(addr_loopback),
        "the selection stays on the pair the browser nominated"
    );
}
