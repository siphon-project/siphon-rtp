#![cfg(test)]

//! An ice-lite engine carrying a NATed ICE party on a **decoding** (media-actor) kind.
//!
//! The party signals an address nothing answers on (its `c=` and srflx candidate, TEST-NET-1, RFC
//! 5737) and sends its checks, DTLS records and media from its host candidate, the shape ICE exists
//! for (RFC 8445 §7.3.1.3). The lite responder validates the nominating check from the real source
//! (§7.3.1.5), and the media actor that owns the leg has to follow it: accept that source, and send
//! to it (§12.1.1). The bridge kinds already did; every `*Media` kind dropped the party's media as
//! an unsignalled source and sent its own into the void.

use super::secure_hold::{engine_with_dispatcher, sdes_key, Heard, Phone, Rig, LOUD};
use super::*;
use siphon_rtp_dtls::DtlsCertificate;

const SIGNALLED: &str = "192.0.2.10:40000";
const B_UFRAG: &str = "BBBBBB";
const B_PWD: &str = "bpasswordbpasswordbpas";

/// A profile that needs the decoded audio, so the call resolves to its media-actor kind.
fn decoding() -> ProfileFlags {
    ProfileFlags {
        noise_suppression: true,
        ..Default::default()
    }
}

/// `base` (an SDP whose `c=` is the signalled address) as a NATed ICE agent presents it: its
/// credentials, its host candidate `real` and the signalled address as its srflx candidate.
fn natted(base: &str, ufrag: &str, pwd: &str, signalled: SocketAddr, real: SocketAddr) -> String {
    base.replacen(
        "t=0 0\r\n",
        &format!("t=0 0\r\na=ice-ufrag:{ufrag}\r\na=ice-pwd:{pwd}\r\n"),
        1,
    ) + &format!(
        "a=candidate:host 1 UDP 2130706431 {r_ip} {r_port} typ host\r\n\
         a=candidate:default 1 UDP 1694498815 {s_ip} {s_port} typ srflx raddr {r_ip} rport {r_port}\r\n\
         a=end-of-candidates\r\n",
        r_ip = real.ip(),
        r_port = real.port(),
        s_ip = signalled.ip(),
        s_port = signalled.port(),
    )
}

/// A nominating check (USE-CANDIDATE, RFC 8445 §7.1.1) at `priority`, from `socket` to `engine`.
async fn nominate(
    socket: &UdpSocket,
    engine: SocketAddr,
    username: &str,
    pwd: &str,
    priority: u32,
    transaction: u8,
) {
    let check = siphon_rtp_stun::client::binding_request_ice(
        &[transaction; 12],
        username,
        pwd.as_bytes(),
        priority,
        siphon_rtp_stun::client::IceRole::Controlling(1),
        true,
    );
    socket.send_to(&check, engine).await.expect("check");
}

/// Exchange `frames` frames each way after the call has warmed up, asserting both parties heard
/// nearly all of them. Bounded, so a regression fails with the counts rather than hanging.
async fn assert_heard_both_ways(rig: &mut Rig, what: &str) -> (Heard, Heard) {
    for _ in 0..40 {
        let (heard_a, heard_b) = rig.exchange(LOUD, 0).await;
        if !heard_a.media.is_empty() && !heard_b.media.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let (at_a, at_b) = rig.run(30, LOUD, None).await;
    assert!(
        at_a.media.len() >= 25 && at_b.media.len() >= 25,
        "{what}: both parties hear the call through the media actor, A heard {} and B heard {} of 30",
        at_a.media.len(),
        at_b.media.len(),
    );
    (at_a, at_b)
}

/// A NATed ICE caller's media sent from a source no check validated never reaches the callee.
async fn assert_stranger_dropped(rig: &mut Rig, near: SocketAddr, sealed: bool) {
    // Quiet the call first so nothing still in flight is mistaken for the stranger's.
    let _ = rig.b.listen(Duration::from_millis(150)).await;
    let stranger = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 4), 0))
        .await
        .expect("bind stranger");
    for sequence in 0..5u16 {
        let packet = g711_rtp(0, 40_000 + sequence, 0x5555_5555, LOUD);
        let datagram = if sealed { rig.a.seal(&packet) } else { packet };
        stranger.send_to(&datagram, near).await.expect("stranger");
    }
    let heard = rig.b.listen(Duration::from_millis(300)).await;
    assert!(
        heard.media.is_empty(),
        "media from a source no check validated never reaches B (RTPbleed), B heard {}",
        heard.media.len()
    );
}

/// A plain ICE caller behind a NAT toward a plain callee, decoded (`PipelineKind::Media`).
async fn plain_media_rig(call_id: &'static str) -> (Rig, SocketAddr, String) {
    plain_rig_with(call_id, decoding()).await
}

/// The plain NATed ICE call with `profile` at the answer.
async fn plain_rig_with(call_id: &'static str, profile: ProfileFlags) -> (Rig, SocketAddr, String) {
    let engine = engine_with_dispatcher();
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let signalled: SocketAddr = SIGNALLED.parse().expect("signalled");
    let offer_sdp = natted(&sdp_for(signalled, true), A_UFRAG, A_PWD, signalled, addr_a);
    let offered = offer_from_a(&engine, call_id, offer_sdp.clone(), Default::default()).await;
    let answered = answer_from_b(&engine, call_id, sdp_for(addr_b, true), profile).await;
    let ufrag = answered.ice_ufrag.clone().expect("engine ufrag");
    let pwd = answered.ice_pwd.clone().expect("engine pwd");
    nominate(
        &phone_a,
        answered.remote_rtp,
        &format!("{ufrag}:{A_UFRAG}"),
        &pwd,
        0x7E00_00FF,
        7,
    )
    .await;
    let rig = Rig {
        engine,
        call_id,
        a: Phone::new(Arc::new(phone_a), answered.remote_rtp, None, 0x0A0A_0A0A),
        b: Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B),
        original: PipelineKind::Media,
        held: PipelineKind::Media,
        reoffer: None,
    };
    (rig, answered.remote_rtp, offer_sdp)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_natted_ice_caller_is_heard_through_the_media_actor() {
    let (mut rig, near, _) = plain_media_rig("nat-media").await;
    assert_eq!(rig.kind(), PipelineKind::Media);
    assert_heard_both_ways(&mut rig, "plain media").await;
    assert_stranger_dropped(&mut rig, near, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_natted_ice_relay_promoted_to_the_media_actor_is_still_heard() {
    // The in-datapath relay follows the validated source by itself; the actor a hold promotes it to
    // is built from the relay's rules, whose destination is the signalled `c=`, and must follow too.
    let (mut rig, near, _) = plain_rig_with("nat-relay-promoted", ProfileFlags::default()).await;
    assert_eq!(rig.kind(), PipelineKind::Passthrough);
    assert_heard_both_ways(&mut rig, "on the relay").await;
    rig.hold().await.expect("held");
    assert_eq!(rig.kind(), PipelineKind::Media);
    assert_heard_both_ways(&mut rig, "promoted").await;
    assert_stranger_dropped(&mut rig, near, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rebuilt_media_actor_is_seeded_with_the_validated_source() {
    // A re-offer rebuilds the actor from the SDP, whose `c=` is still the srflx; the rebuilt actor
    // must start from the source ICE validated, not from the connection address.
    let (mut rig, _, offer_sdp) = plain_media_rig("nat-media-reoffer").await;
    assert_heard_both_ways(&mut rig, "before the re-offer").await;
    let result = reoffer_from(
        &rig.engine,
        rig.call_id,
        "a",
        offer_sdp.replace("o=- 1 1", "o=- 1 2"),
        Default::default(),
    )
    .await;
    assert!(
        matches!(result, CmdResult::Ok { .. }),
        "re-offer: {result:?}"
    );
    let addr_b = rig.b.socket.local_addr().expect("addr b");
    answer_from_b(&rig.engine, rig.call_id, sdp_for(addr_b, true), decoding()).await;
    assert_eq!(rig.kind(), PipelineKind::Media);
    assert_heard_both_ways(&mut rig, "after the re-offer").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_natted_sdes_ice_caller_is_heard_through_the_media_actor() {
    let engine = engine_with_dispatcher();
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let signalled: SocketAddr = SIGNALLED.parse().expect("signalled");
    let key_a = sdes_key();
    let call_id = "nat-sdes-media";
    let offered = offer_from_a(
        &engine,
        call_id,
        natted(
            &sdes_offerer_sdp(signalled, &key_a),
            A_UFRAG,
            A_PWD,
            signalled,
            addr_a,
        ),
        plain_far_leg(),
    )
    .await;
    let answered = answer_from_b(&engine, call_id, sdp_for(addr_b, true), decoding()).await;
    let engine_key = *answered.crypto.first().expect("engine key toward A");
    nominate(
        &phone_a,
        answered.remote_rtp,
        &format!(
            "{}:{A_UFRAG}",
            answered.ice_ufrag.clone().expect("engine ufrag")
        ),
        &answered.ice_pwd.clone().expect("engine pwd"),
        0x7E00_00FF,
        7,
    )
    .await;
    let mut a = Phone::new(
        Arc::new(phone_a),
        answered.remote_rtp,
        Some(SecureLeg::new(&key_a.key, &engine_key.key)),
        0x0A0A_0A0A,
    );
    a.sdes_suite = true;
    let mut rig = Rig {
        engine,
        call_id,
        a,
        b: Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B),
        original: PipelineKind::SrtpOffererMedia,
        held: PipelineKind::SrtpOffererMedia,
        reoffer: None,
    };
    assert_eq!(rig.kind(), PipelineKind::SrtpOffererMedia);
    assert_heard_both_ways(&mut rig, "SDES media").await;
    assert_stranger_dropped(&mut rig, answered.remote_rtp, true).await;
}

/// A NATed DTLS-SRTP caller with ICE toward a plain callee, with `profile` at the answer: decoded
/// (`DtlsOffererMedia`) or bridged (`DtlsOfferer`). Returns the rig, A's engine address and the
/// credentials A's checks are signed with.
async fn dtls_offerer_rig(
    call_id: &'static str,
    profile: ProfileFlags,
) -> (Rig, SocketAddr, (String, String)) {
    let engine = engine_with_dispatcher();
    let socket_a = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("bind a"),
    );
    let addr_a = socket_a.local_addr().expect("addr a");
    let signalled: SocketAddr = SIGNALLED.parse().expect("signalled");
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let caller = DtlsCertificate::generate().expect("caller cert");
    let offered = offer_from_a(
        &engine,
        call_id,
        nated_ice_dtls_offerer_sdp(signalled, addr_a, &caller.fingerprint()),
        plain_far_leg(),
    )
    .await;
    let answered = answer_from_b(&engine, call_id, sdp_for(addr_b, true), profile).await;
    let engine_near = answered.remote_rtp;
    let engine_fingerprint = answered.fingerprint.clone().expect("engine fingerprint");
    let username = format!(
        "{}:{A_UFRAG}",
        answered.ice_ufrag.clone().expect("engine ufrag")
    );
    let pwd = answered.ice_pwd.clone().expect("engine pwd");
    nominate(&socket_a, engine_near, &username, &pwd, 0x7E00_00FF, 7).await;
    let leg = peer_dtls_handshake_server(
        socket_a.clone(),
        addr_a,
        engine_near,
        &caller,
        &engine_fingerprint,
    )
    .await;
    let rig = Rig {
        engine,
        call_id,
        a: Phone::new(socket_a, engine_near, Some(leg), 0x0A0A_0A0A),
        b: Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B),
        original: PipelineKind::DtlsOfferer,
        held: PipelineKind::DtlsOffererMedia,
        reoffer: None,
    };
    (rig, engine_near, (username, pwd))
}

/// Signal `moved` as one more of A's candidates, as a browser with a second interface would have in
/// its offer: a later nomination moves the path only to a signalled candidate (docs/security-and-nat.md
/// §4 layer 4, "a later nomination").
fn signal_second_interface(rig: &Rig, moved: SocketAddr) {
    let near = rig
        .engine
        .calls
        .get(rig.call_id)
        .map(|call| call.near.rtp.id)
        .expect("the call");
    let signalled: SocketAddr = SIGNALLED.parse().expect("signalled");
    let current = rig
        .engine
        .datapath()
        .ice_validated_source(near)
        .expect("a validated source");
    rig.engine
        .datapath()
        .set_ice_remote_candidates(near, vec![current, signalled, moved]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_natted_dtls_caller_is_heard_through_the_media_actor_and_followed_when_it_moves() {
    let (mut rig, near, (username, pwd)) = dtls_offerer_rig("nat-dtls-media", decoding()).await;
    assert_eq!(rig.kind(), PipelineKind::DtlsOffererMedia);
    assert_heard_both_ways(&mut rig, "DTLS offerer media").await;
    assert_stranger_dropped(&mut rig, near, true).await;

    // A nominates its other signalled pair and sends from there: the actor moves with it.
    let moved = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 5), 0))
            .await
            .expect("bind moved"),
    );
    signal_second_interface(&rig, moved.local_addr().expect("moved address"));
    nominate(&moved, near, &username, &pwd, 0x7F00_00FF, 9).await;
    let _ = rig.a.listen(Duration::from_millis(100)).await;
    rig.a.socket = moved;
    assert_heard_both_ways(&mut rig, "after a later nomination").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_dtls_caller_follows_a_later_nomination() {
    // The bridge kind holds the call in the decoding actor; a nomination made while it is held moves
    // the actor's source and destination too, not only the bridge's.
    let (mut rig, near, (username, pwd)) =
        dtls_offerer_rig("nat-dtls-held", ProfileFlags::default()).await;
    assert_eq!(rig.kind(), PipelineKind::DtlsOfferer);
    assert_heard_both_ways(&mut rig, "on the bridge").await;
    rig.hold().await.expect("held");
    assert_eq!(rig.kind(), PipelineKind::DtlsOffererMedia);
    assert_heard_both_ways(&mut rig, "held").await;

    let moved = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 5), 0))
            .await
            .expect("bind moved"),
    );
    signal_second_interface(&rig, moved.local_addr().expect("moved address"));
    nominate(&moved, near, &username, &pwd, 0x7F00_00FF, 9).await;
    let _ = rig.a.listen(Duration::from_millis(100)).await;
    rig.a.socket = moved;
    assert_heard_both_ways(&mut rig, "held, after a later nomination").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_natted_dtls_callee_is_heard_through_the_media_actor() {
    let engine = engine_with_dispatcher();
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let peer_b = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
            .await
            .expect("bind b"),
    );
    let addr_b = peer_b.local_addr().expect("addr b");
    let signalled: SocketAddr = SIGNALLED.parse().expect("signalled");
    let call_id = "nat-dtls-callee-media";
    let offered = offer_from_a(
        &engine,
        call_id,
        sdp_for(addr_a, true),
        ProfileFlags {
            transport_protocol: Some("UDP/TLS/RTP/SAVPF".into()),
            ice: Some("force".into()),
            ..Default::default()
        },
    )
    .await;
    let engine_far = offered.remote_rtp;
    let engine_fingerprint = offered.fingerprint.clone().expect("engine fingerprint");
    let peer_cert = DtlsCertificate::generate().expect("peer cert");
    let answer_sdp = natted(
        &dtls_answer_sdp(signalled, 0, "PCMU", &peer_cert, sdp::Setup::Active),
        B_UFRAG,
        B_PWD,
        signalled,
        addr_b,
    );
    let answered = answer_from_b(&engine, call_id, answer_sdp, decoding()).await;
    nominate(
        &peer_b,
        engine_far,
        &format!(
            "{}:{B_UFRAG}",
            offered.ice_ufrag.clone().expect("engine ufrag")
        ),
        &offered.ice_pwd.clone().expect("engine pwd"),
        0x7E00_00FF,
        9,
    )
    .await;
    let leg = drive_peer_dtls(
        peer_b.clone(),
        engine_far,
        &peer_cert,
        &engine_fingerprint,
        siphon_rtp_dtls::DtlsRole::Client,
    )
    .await;
    let mut rig = Rig {
        engine,
        call_id,
        a: Phone::new(Arc::new(phone_a), answered.remote_rtp, None, 0x0A0A_0A0A),
        b: Phone::new(peer_b, engine_far, Some(leg), 0x0B0B_0B0B),
        original: PipelineKind::DtlsMedia,
        held: PipelineKind::DtlsMedia,
        reoffer: None,
    };
    assert_eq!(rig.kind(), PipelineKind::DtlsMedia);
    assert_heard_both_ways(&mut rig, "DTLS callee media").await;
}

// ---- a lite peer of a lite engine ------------------------------------------------------------

/// `base` as a lite ICE agent presents it (RFC 8445 §2.5): `a=ice-lite`, its credentials and its one
/// host candidate, the address its `c=` already names.
fn lite(base: &str, ufrag: &str, pwd: &str, host: SocketAddr) -> String {
    base.replacen(
        "t=0 0\r\n",
        &format!("t=0 0\r\na=ice-lite\r\na=ice-ufrag:{ufrag}\r\na=ice-pwd:{pwd}\r\n"),
        1,
    ) + &format!(
        "a=candidate:host 1 UDP 2130706431 {} {} typ host\r\n",
        host.ip(),
        host.port()
    )
}

fn forced(profile: ProfileFlags) -> ProfileFlags {
    ProfileFlags {
        ice: Some("force".into()),
        ..profile
    }
}

/// Media sent to `engine` from a source nobody signalled never reaches the other party.
async fn assert_stranger_toward_far_dropped(rig: &mut Rig, engine: SocketAddr) {
    let _ = rig.a.listen(Duration::from_millis(150)).await;
    let stranger = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 4), 0))
        .await
        .expect("bind stranger");
    for sequence in 0..5u16 {
        let packet = g711_rtp(0, 40_000 + sequence, 0x5555_5555, LOUD);
        stranger.send_to(&packet, engine).await.expect("stranger");
    }
    let heard = rig.a.listen(Duration::from_millis(300)).await;
    assert!(
        heard.media.is_empty(),
        "media from an unsignalled source never reaches A (RTPbleed), A heard {}",
        heard.media.len()
    );
}

/// A plain caller toward a lite callee under `ice: force`, with `profile` at the answer. Neither the
/// engine (no `--ice-full`) nor the callee runs checks, so ICE selects nothing on that leg.
async fn lite_callee_rig(call_id: &'static str, profile: ProfileFlags) -> (Rig, SocketAddr) {
    let engine = engine_with_dispatcher();
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let offered = offer_from_a(
        &engine,
        call_id,
        sdp_for(addr_a, true),
        forced(ProfileFlags::default()),
    )
    .await;
    assert!(offered.ice_ufrag.is_some(), "B is offered ICE");
    let answered = answer_from_b(
        &engine,
        call_id,
        lite(&sdp_for(addr_b, true), B_UFRAG, B_PWD, addr_b),
        forced(profile),
    )
    .await;
    let rig = Rig {
        engine,
        call_id,
        a: Phone::new(Arc::new(phone_a), answered.remote_rtp, None, 0x0A0A_0A0A),
        b: Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B),
        original: PipelineKind::Media,
        held: PipelineKind::Media,
        reoffer: None,
    };
    (rig, offered.remote_rtp)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lite_callee_of_a_lite_engine_is_heard_through_the_media_actor() {
    // RFC 8445 §8.2.2: when both agents are lite no checks run, and each sends to the peer's
    // candidate, which for a lite agent is its host candidate, the address its `c=` names (§2.5).
    let (mut rig, far) = lite_callee_rig("lite-callee-media", decoding()).await;
    assert_eq!(rig.kind(), PipelineKind::Media);
    assert_heard_both_ways(&mut rig, "lite callee, media actor").await;
    assert_stranger_toward_far_dropped(&mut rig, far).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lite_callee_of_a_lite_engine_is_heard_through_the_relay() {
    let (mut rig, far) = lite_callee_rig("lite-callee-relay", ProfileFlags::default()).await;
    assert_eq!(rig.kind(), PipelineKind::Passthrough);
    assert_heard_both_ways(&mut rig, "lite callee, relay").await;
    assert_stranger_toward_far_dropped(&mut rig, far).await;
}

/// A lite peer of a lite engine is not an ICE leg, so the superseded-port bar of a renegotiation
/// covers it like any plain leg (docs/security-and-nat.md §4 layer 3, "superseded"): the lite callee
/// re-offers on a new port, its old port keeps sending, and that straggler must not take the latch
/// back. An ICE leg never gets the bar: there only a check moves the path (layer 4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lite_callee_that_moves_port_is_not_relatched_by_its_old_port() {
    let engine = engine_with_dispatcher();
    let call_id = "lite-callee-moves";
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_b_before, addr_b_before) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let offered = offer_from_a(
        &engine,
        call_id,
        sdp_for(addr_a, false),
        forced(Default::default()),
    )
    .await;
    let lite_b = |at: SocketAddr| lite(&sdp_for(at, false), B_UFRAG, B_PWD, at);
    let answered = answer_from_b(
        &engine,
        call_id,
        lite_b(addr_b_before),
        forced(Default::default()),
    )
    .await;
    phone_b_before
        .send_to(&rtp(0x0B0B_0B0B), offered.remote_rtp)
        .await
        .expect("send from B's first port");
    assert_eq!(
        recv(&phone_a).await.0,
        rtp(0x0B0B_0B0B),
        "A hears B before the move"
    );

    let reoffer = reoffer_from(
        &engine,
        call_id,
        "b",
        lite_b(addr_b),
        forced(Default::default()),
    )
    .await;
    assert!(matches!(reoffer, CmdResult::Ok { .. }), "{reoffer:?}");
    let answer = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: call_id.into(),
                from_tag: "b".into(),
                to_tag: "a".into(),
                sdp: sdp_for(addr_a, false),
                profile: forced(Default::default()),
                association: None,
            },
        )
        .await;
    assert!(matches!(answer, CmdResult::Ok { .. }), "{answer:?}");

    for _ in 0..5 {
        phone_b_before
            .send_to(&rtp(0x0B0B_0B0B), offered.remote_rtp)
            .await
            .expect("straggler from B's old port");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut scratch = [0u8; 2048];
    while timeout(Duration::from_millis(50), phone_a.recv_from(&mut scratch))
        .await
        .is_ok()
    {}

    phone_b
        .send_to(&rtp(0x0C0C_0C0C), offered.remote_rtp)
        .await
        .expect("send from B's new port");
    let heard = timeout(Duration::from_millis(500), phone_a.recv_from(&mut scratch)).await;
    assert!(
        matches!(heard, Ok(Ok((len, _))) if scratch[..len] == rtp(0x0C0C_0C0C)[..]),
        "A hears the new port's stream: {heard:?}"
    );
    phone_a
        .send_to(&rtp(0x0A0A_0A0A), answered.remote_rtp)
        .await
        .expect("send from A");
    let replied = timeout(Duration::from_millis(500), phone_b.recv_from(&mut scratch)).await;
    assert!(
        matches!(replied, Ok(Ok((len, _))) if scratch[..len] == rtp(0x0A0A_0A0A)[..]),
        "A's reply reaches the new port: {replied:?}"
    );
    assert_silent(&phone_b_before, "nothing is sent to the old port").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lite_caller_of_a_lite_engine_is_heard_through_the_media_actor() {
    let engine = engine_with_dispatcher();
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let call_id = "lite-caller-media";
    let offered = offer_from_a(
        &engine,
        call_id,
        lite(&sdp_for(addr_a, true), A_UFRAG, A_PWD, addr_a),
        Default::default(),
    )
    .await;
    let answered = answer_from_b(&engine, call_id, sdp_for(addr_b, true), decoding()).await;
    assert!(answered.ice_ufrag.is_some(), "A is answered with ICE");
    let mut rig = Rig {
        engine,
        call_id,
        a: Phone::new(Arc::new(phone_a), answered.remote_rtp, None, 0x0A0A_0A0A),
        b: Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B),
        original: PipelineKind::Media,
        held: PipelineKind::Media,
        reoffer: None,
    };
    assert_eq!(rig.kind(), PipelineKind::Media);
    assert_heard_both_ways(&mut rig, "lite caller, media actor").await;
    assert_stranger_dropped(&mut rig, answered.remote_rtp, false).await;
}

// ---- a promoted relay between two NATed ICE parties -------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_between_two_natted_ice_parties_promoted_to_the_processing_actor_is_heard() {
    assert_promoted_between_natted_parties("nat-both-processing", PromoteMode::Processing).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_between_two_natted_ice_parties_promoted_to_the_relay_actor_is_heard() {
    assert_promoted_between_natted_parties("nat-both-relay", PromoteMode::RelayOnly).await;
}

/// Neither leg latches on media (layer 4 owns an ICE leg's source), so the actor the relay is promoted
/// into has no latch to find either party's real transport with: it has to follow what ICE validated.
async fn assert_promoted_between_natted_parties(call_id: &'static str, mode: PromoteMode) {
    let engine = engine_with_dispatcher();
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let signalled_a: SocketAddr = SIGNALLED.parse().expect("signalled a");
    let signalled_b: SocketAddr = "192.0.2.11:40002".parse().expect("signalled b");
    let offered = offer_from_a(
        &engine,
        call_id,
        natted(
            &sdp_for(signalled_a, true),
            A_UFRAG,
            A_PWD,
            signalled_a,
            addr_a,
        ),
        Default::default(),
    )
    .await;
    let answered = answer_from_b(
        &engine,
        call_id,
        natted(
            &sdp_for(signalled_b, true),
            B_UFRAG,
            B_PWD,
            signalled_b,
            addr_b,
        ),
        Default::default(),
    )
    .await;
    let engine_ufrag = answered.ice_ufrag.clone().expect("engine ufrag");
    let engine_pwd = answered.ice_pwd.clone().expect("engine pwd");
    nominate(
        &phone_a,
        answered.remote_rtp,
        &format!("{engine_ufrag}:{A_UFRAG}"),
        &engine_pwd,
        0x7E00_00FF,
        7,
    )
    .await;
    nominate(
        &phone_b,
        offered.remote_rtp,
        &format!(
            "{}:{B_UFRAG}",
            offered.ice_ufrag.clone().expect("engine ufrag toward B")
        ),
        &offered.ice_pwd.clone().expect("engine pwd toward B"),
        0x7E00_00FF,
        8,
    )
    .await;
    let mut rig = Rig {
        engine,
        call_id,
        a: Phone::new(Arc::new(phone_a), answered.remote_rtp, None, 0x0A0A_0A0A),
        b: Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B),
        original: PipelineKind::Passthrough,
        held: PipelineKind::Media,
        reoffer: None,
    };
    assert_eq!(rig.kind(), PipelineKind::Passthrough);
    assert_heard_both_ways(&mut rig, "on the relay").await;
    let reason = match mode {
        PromoteMode::Processing => PromotionReason::WsSplit,
        PromoteMode::RelayOnly => PromotionReason::DtmfBlock,
    };
    rig.engine
        .hold_in_userspace(call_id, reason, mode)
        .await
        .expect("promoted");
    assert_eq!(rig.kind(), PipelineKind::Media);
    assert_heard_both_ways(&mut rig, "promoted").await;
    assert_stranger_dropped(&mut rig, answered.remote_rtp, false).await;
}

// ---- a rebuilt actor under --ice-full -----------------------------------------------------------

/// Run A's agent against the engine's until the engine has selected A's real transport, then a while
/// longer, so the sweep has reported the selection to whatever owns the leg.
async fn select_with_full_agents(
    engine: &Engine<UdpLoopbackDatapath>,
    socket: &UdpSocket,
    local: SocketAddr,
    engine_sdp: &sdp::MediaInfo,
    endpoint: EndpointId,
) {
    let mut peer = peer_agent(engine_sdp, local);
    let mut buffer = [0u8; 2048];
    let mut now = 0u64;
    let mut after = 0;
    while now < 4_000 && after < 10 {
        if engine.datapath().ice_validated_source(endpoint).is_some() {
            after += 1;
        }
        for action in peer.poll(now) {
            if let siphon_rtp_ice::AgentAction::Send { to, datagram, .. } = action {
                socket.send_to(&datagram, to).await.expect("peer send");
            }
        }
        engine.drive_ice_agents(now).await;
        while let Ok(Ok((len, from))) =
            timeout(Duration::from_millis(20), socket.recv_from(&mut buffer)).await
        {
            if siphon_rtp_stun::parse(&buffer[..len]).is_err() {
                continue;
            }
            for action in peer.on_datagram(local, from, &buffer[..len], now) {
                if let siphon_rtp_ice::AgentAction::Send { to, datagram, .. } = action {
                    socket.send_to(&datagram, to).await.expect("peer send");
                }
            }
            engine.drive_ice_agents(now).await;
        }
        now += 20;
    }
    assert_eq!(
        engine.datapath().ice_validated_source(endpoint),
        Some(local),
        "ICE selected A's real transport, not its connection address"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_media_actor_rebuilt_by_a_reanswer_keeps_the_full_agents_selected_pair() {
    // A re-answer with the same credentials keeps the running agent and its selection (RFC 8445 §9),
    // so the sweep reports nothing new: the rebuilt actor has to be told the pair it already has.
    let engine = Engine::new(UdpLoopbackDatapath::new()).with_full_ice();
    tokio::spawn(crate::srtp_bridge::run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let signalled: SocketAddr = SIGNALLED.parse().expect("signalled");
    let call_id = "full-ice-media-rebuilt";
    let offer_sdp = natted(&sdp_for(signalled, true), A_UFRAG, A_PWD, signalled, addr_a);
    let offered = offer_from_a(&engine, call_id, offer_sdp.clone(), Default::default()).await;
    let answered = answer_from_b(&engine, call_id, sdp_for(addr_b, true), decoding()).await;
    let near_rtp = engine
        .calls
        .get(call_id)
        .map(|call| call.near.rtp.id)
        .expect("call");
    select_with_full_agents(&engine, &phone_a, addr_a, &answered, near_rtp).await;
    let mut rig = Rig {
        engine,
        call_id,
        a: Phone::new(Arc::new(phone_a), answered.remote_rtp, None, 0x0A0A_0A0A),
        b: Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B),
        original: PipelineKind::Media,
        held: PipelineKind::Media,
        reoffer: None,
    };
    assert_eq!(rig.kind(), PipelineKind::Media);
    assert_heard_both_ways(&mut rig, "before the re-answer").await;

    let result = reoffer_from(
        &rig.engine,
        rig.call_id,
        "a",
        offer_sdp.replace("o=- 1 1", "o=- 1 2"),
        Default::default(),
    )
    .await;
    assert!(
        matches!(result, CmdResult::Ok { .. }),
        "re-offer: {result:?}"
    );
    answer_from_b(&rig.engine, rig.call_id, sdp_for(addr_b, true), decoding()).await;
    assert_eq!(rig.kind(), PipelineKind::Media);
    assert_heard_both_ways(&mut rig, "after the re-answer").await;
    assert_stranger_dropped(&mut rig, answered.remote_rtp, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_selection_that_lands_while_a_rebuilt_actor_is_seeded_is_the_one_kept() {
    // A re-answer rebuilds the actor and seeds it with the full agent's pair, while the agent selects
    // another (an ICE restart nominating its new pair, RFC 8445 §9) and the sweep reports it. That
    // report is made once; the seed must not land on top of it and put the actor back on the old pair.
    use siphon_rtp_datapath::Datapath as _;
    let engine = Engine::new(UdpLoopbackDatapath::new()).with_full_ice();
    tokio::spawn(crate::srtp_bridge::run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let (_old_a, old_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (new_a, new_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 5)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let signalled: SocketAddr = SIGNALLED.parse().expect("signalled");
    let call_id = "full-ice-seed-race";
    let offer_sdp = natted(
        &sdp_for(signalled, true),
        A_UFRAG,
        A_PWD,
        signalled,
        old_addr,
    );
    let offered = offer_from_a(&engine, call_id, offer_sdp.clone(), Default::default()).await;
    let answered = answer_from_b(&engine, call_id, sdp_for(addr_b, true), decoding()).await;
    let near_rtp = engine
        .calls
        .get(call_id)
        .map(|call| call.near.rtp.id)
        .expect("call");
    // The pair the agent selected first, as the sweep adopts it.
    engine.datapath().adopt_source(near_rtp, old_addr);
    engine.media().ice_selected(near_rtp, old_addr);

    // Between the seed being decided and delivered, the agent selects the new pair and the sweep
    // adopts it and reports it to the actor, as `drive_ice_agents` does.
    let datapath = engine.datapath().clone();
    let media = engine.media();
    let hook: Arc<dyn Fn(EndpointId) + Send + Sync> = Arc::new(move |endpoint| {
        if endpoint == near_rtp {
            datapath.adopt_source(near_rtp, new_addr);
            media.ice_selected(near_rtp, new_addr);
        }
    });
    super::super::install::lite_ice::ICE_SEED_HOOK
        .scope(hook, async {
            let result = reoffer_from(
                &engine,
                call_id,
                "a",
                offer_sdp.replace("o=- 1 1", "o=- 1 2"),
                Default::default(),
            )
            .await;
            assert!(
                matches!(result, CmdResult::Ok { .. }),
                "re-offer: {result:?}"
            );
            answer_from_b(&engine, call_id, sdp_for(addr_b, true), decoding()).await;
        })
        .await;
    assert_eq!(
        engine.datapath().ice_validated_source(near_rtp),
        Some(new_addr)
    );

    let mut rig = Rig {
        engine,
        call_id,
        a: Phone::new(Arc::new(new_a), answered.remote_rtp, None, 0x0A0A_0A0A),
        b: Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B),
        original: PipelineKind::Media,
        held: PipelineKind::Media,
        reoffer: None,
    };
    assert_eq!(rig.kind(), PipelineKind::Media);
    assert_heard_both_ways(&mut rig, "on the newer pair").await;
}
