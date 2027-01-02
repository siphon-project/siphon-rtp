#![cfg(test)]

//! An ice-lite engine carrying a NATed ICE party on a **decoding** (media-actor) kind.
//!
//! The party signals an address nothing answers on (its `c=` and srflx candidate, TEST-NET-1, RFC
//! 5737) and sends its checks, DTLS records and media from its host candidate, the shape ICE exists
//! for (RFC 8445 §7.3.1.3). The lite responder validates the nominating check from the real source
//! (§7.3.1.5), and the media actor that owns the leg has to follow it: accept that source, and send
//! to it (§12.1.1). Every `*Media` kind used to drop the party's media as an unsignalled source and
//! send its own into the void; the SDES bridge (`PipelineKind::SrtpOfferer`) did the same until it
//! gated on and sent to the validated pair, as the DTLS bridge does (the tests at the end of this
//! file).

use super::secure_hold::{
    engine_with_dispatcher, sdes_key, srtp_offerer_rig, Heard, Phone, Rig, LOUD,
};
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
pub(super) fn natted(
    base: &str,
    ufrag: &str,
    pwd: &str,
    signalled: SocketAddr,
    real: SocketAddr,
) -> String {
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
pub(super) async fn nominate(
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
        "{what}: both parties hear the call, A heard {} and B heard {} of 30",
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
    // A fresh run of sequence numbers each call: a sealed stranger reusing a number would be refused by
    // the phone's own SRTP context (RFC 3711 §3.3.1), not by the engine.
    static NEXT_RUN: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(40_000);
    let first = NEXT_RUN.fetch_add(10, std::sync::atomic::Ordering::Relaxed);
    for sequence in first..first + 5 {
        let packet = g711_rtp(0, sequence, 0x5555_5555, LOUD);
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

/// A NATed SDES-SRTP caller with ICE toward a plain callee, with `profile` at the answer: decoded
/// (`SrtpOffererMedia`) or bridged (`SrtpOfferer`). Returns the rig, A's engine address and the
/// credentials A's checks are signed with.
async fn sdes_offerer_rig(
    call_id: &'static str,
    profile: ProfileFlags,
) -> (Rig, SocketAddr, (String, String)) {
    sdes_offerer_rig_validating(call_id, profile, true).await
}

/// [`sdes_offerer_rig`] that nominates A's pair only when `validated`: without it no check has reached
/// the engine, so no pair is validated and A's media has nowhere it may come from.
async fn sdes_offerer_rig_validating(
    call_id: &'static str,
    profile: ProfileFlags,
    validated: bool,
) -> (Rig, SocketAddr, (String, String)) {
    let (rig, near, credentials, _) =
        sdes_offerer_rig_with(call_id, profile, validated, false).await;
    (rig, near, credentials)
}

/// The far (plain) party's engine address and credentials, when it runs ICE.
type FarIce = Option<(SocketAddr, (String, String))>;

/// [`sdes_offerer_rig_validating`] whose callee, when `far_ice`, is a NATed ICE party too (its
/// signalled address is a TEST-NET-1 one, its real one a loopback host) that has nominated its pair.
async fn sdes_offerer_rig_with(
    call_id: &'static str,
    profile: ProfileFlags,
    validated: bool,
    far_ice: bool,
) -> (Rig, SocketAddr, (String, String), FarIce) {
    let engine = engine_with_dispatcher();
    let (phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let signalled: SocketAddr = SIGNALLED.parse().expect("signalled");
    let key_a = sdes_key();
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
        ProfileFlags {
            ice: far_ice.then(|| "force".to_owned()),
            ..plain_far_leg()
        },
    )
    .await;
    let far_signalled: SocketAddr = "192.0.2.11:40002".parse().expect("far signalled");
    let answer_sdp = if far_ice {
        natted(
            &sdp_for(far_signalled, true),
            B_UFRAG,
            B_PWD,
            far_signalled,
            addr_b,
        )
    } else {
        sdp_for(addr_b, true)
    };
    let answered = answer_from_b(&engine, call_id, answer_sdp, profile).await;
    let far = if far_ice {
        let username = format!(
            "{}:{B_UFRAG}",
            offered.ice_ufrag.clone().expect("engine ufrag toward B")
        );
        let pwd = offered.ice_pwd.clone().expect("engine pwd toward B");
        nominate(
            &phone_b,
            offered.remote_rtp,
            &username,
            &pwd,
            0x7E00_00FF,
            8,
        )
        .await;
        Some((offered.remote_rtp, (username, pwd)))
    } else {
        None
    };
    let engine_key = *answered.crypto.first().expect("engine key toward A");
    let username = format!(
        "{}:{A_UFRAG}",
        answered.ice_ufrag.clone().expect("engine ufrag")
    );
    let pwd = answered.ice_pwd.clone().expect("engine pwd");
    if validated {
        nominate(
            &phone_a,
            answered.remote_rtp,
            &username,
            &pwd,
            0x7E00_00FF,
            7,
        )
        .await;
    }
    let mut a = Phone::new(
        Arc::new(phone_a),
        answered.remote_rtp,
        Some(SecureLeg::new(&key_a.key, &engine_key.key)),
        0x0A0A_0A0A,
    );
    a.sdes_suite = true;
    let rig = Rig {
        engine,
        call_id,
        a,
        b: Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B),
        original: PipelineKind::SrtpOfferer,
        held: PipelineKind::SrtpOffererMedia,
        reoffer: None,
    };
    // One ICE tick, as the driver runs every 20 ms: a keyed leg found keyed moves onto the probe.
    settle(&rig).await;
    (rig, answered.remote_rtp, (username, pwd), far)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_natted_sdes_ice_caller_is_heard_through_the_media_actor() {
    let (mut rig, near, _) = sdes_offerer_rig("nat-sdes-media", decoding()).await;
    assert_eq!(rig.kind(), PipelineKind::SrtpOffererMedia);
    assert_heard_both_ways(&mut rig, "SDES media").await;
    assert_stranger_dropped(&mut rig, near, true).await;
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
    // One ICE tick, as the driver runs every 20 ms: the leg keyed, it moves onto the probe.
    settle(&rig).await;
    (rig, engine_near, (username, pwd))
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
    nominate(&moved, near, &username, &pwd, 0x7F00_00FF, 9).await;
    let _ = rig.a.listen(Duration::from_millis(100)).await;
    rig.a.socket = moved;
    assert_moved_only_once_settled(&mut rig, "the actor's key").await;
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
    nominate(&moved, near, &username, &pwd, 0x7F00_00FF, 9).await;
    let _ = rig.a.listen(Duration::from_millis(100)).await;
    rig.a.socket = moved;
    assert_moved_only_once_settled(&mut rig, "the held leg's key").await;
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

/// A's engine-side RTP endpoint and the source its path is on now.
fn near_path(rig: &Rig) -> (EndpointId, Option<SocketAddr>) {
    let near = rig
        .engine
        .calls
        .get(rig.call_id)
        .map(|call| call.near.rtp.id)
        .expect("the call");
    (near, rig.engine.datapath().ice_validated_source(near))
}

/// One tick of the ICE driver, which verifies every probe the datapath copied with its leg's key and
/// settles it.
async fn settle(rig: &Rig) {
    tokio::time::sleep(Duration::from_millis(30)).await;
    rig.engine.drive_ice_agents(0).await;
}

/// A, having nominated a pair from its new socket, sends a frame from it: until the engine verifies
/// it, the datapath delivers none of it (B hears nothing, the path stays, the actor learns nothing),
/// and once the driver settles it with A's key the path moves to the new socket.
async fn assert_moved_only_once_settled(rig: &mut Rig, key: &str) {
    let (endpoint, before) = near_path(rig);
    let moved = rig.a.socket.local_addr().expect("moved address");
    assert_ne!(before, Some(moved));
    let _ = rig.b.listen(Duration::from_millis(150)).await;
    rig.a.send_frame(LOUD, 0).await;
    let heard = rig.b.listen(Duration::from_millis(200)).await;
    assert!(
        heard.media.is_empty(),
        "a probe is never delivered before the engine confirms it, B heard {}",
        heard.media.len()
    );
    assert_eq!(near_path(rig).1, before, "the path waits for the engine");
    settle(rig).await;
    assert_eq!(
        near_path(rig).1,
        Some(moved),
        "a probe {key} authenticates moves the path"
    );
    let counters = rig.engine.datapath().ice_move_counters(endpoint);
    assert_eq!((counters.refusals, counters.probes_capped), (0, 0));
}

/// `datagrams` from A's new socket, each settled by the engine: none of them moves the path or reaches B.
async fn assert_not_moved_by(rig: &mut Rig, moved: &UdpSocket, datagrams: &[Vec<u8>], what: &str) {
    let (_, before) = near_path(rig);
    let _ = rig.b.listen(Duration::from_millis(150)).await;
    for datagram in datagrams {
        moved.send_to(datagram, rig.a.engine).await.expect("send");
        settle(rig).await;
    }
    let heard = rig.b.listen(Duration::from_millis(200)).await;
    assert!(
        heard.media.is_empty(),
        "{what} reached B: {}",
        heard.media.len()
    );
    assert_eq!(near_path(rig).1, before, "{what} moved the path");
}

/// A frame of A's sealed as A seals it, with its tag broken: the SSRC, the sequence and the length of
/// A's own media, which is all a forger on the path can copy.
fn forged(rig: &mut Rig) -> Vec<u8> {
    let packet = g711_rtp(0, rig.a.next_sequence, rig.a.ssrc, LOUD);
    // Its own index, as a forger copying A's next frame would use: A's own next frame is sealed fresh.
    rig.a.next_sequence = rig.a.next_sequence.wrapping_add(1);
    let mut sealed = rig.a.seal(&packet);
    let last = sealed.len() - 1;
    sealed[last] ^= 0xFF;
    sealed
}

/// A keyed caller nominates a pair from a new socket. A forged frame and a frame A already sent on its
/// old path, replayed from the new socket, are both settled without moving it (the replay fails the
/// leg's replay check, RFC 3711 §3.3.2); A's next genuine frame moves it.
async fn assert_moves_only_on_an_authenticated_probe(
    mut rig: Rig,
    near: SocketAddr,
    (username, pwd): (String, String),
    key: &str,
) {
    assert_heard_both_ways(&mut rig, key).await;
    let replay = rig.a.last_sent.clone();
    let moved = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 5), 0))
            .await
            .expect("bind moved"),
    );
    nominate(&moved, near, &username, &pwd, 0x7F00_00FF, 11).await;
    let _ = rig.a.listen(Duration::from_millis(100)).await;
    let forgery = forged(&mut rig);
    let mut plain = g711_rtp(0, rig.a.next_sequence, rig.a.ssrc, LOUD);
    rig.a.next_sequence = rig.a.next_sequence.wrapping_add(1);
    plain.extend_from_slice(&[0; 10]);
    assert_not_moved_by(&mut rig, &moved, &[forgery, plain], "a forged frame").await;
    assert_not_moved_by(&mut rig, &moved, &[replay], "a replayed frame").await;
    rig.a.socket = moved;
    assert_moved_only_once_settled(&mut rig, key).await;
    assert_heard_both_ways(&mut rig, "after the move").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_caller_on_the_bridge_moves_only_on_a_probe_its_association_authenticates() {
    let (rig, near, credentials) =
        dtls_offerer_rig("move-dtls-bridge", ProfileFlags::default()).await;
    assert_eq!(rig.kind(), PipelineKind::DtlsOfferer);
    assert_moves_only_on_an_authenticated_probe(rig, near, credentials, "the association's key")
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_caller_on_the_media_actor_moves_only_on_a_probe_its_key_authenticates() {
    let (rig, near, credentials) = dtls_offerer_rig("move-dtls-actor", decoding()).await;
    assert_eq!(rig.kind(), PipelineKind::DtlsOffererMedia);
    assert_moves_only_on_an_authenticated_probe(rig, near, credentials, "the actor's key").await;
}

/// A later nomination of an SDES bridge party moves its path once its next genuine frame from the
/// nominated socket has been authenticated as a probe, and the bridge's reply follows it: what A
/// sends from the moved socket reaches B, and the path is the moved one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_caller_on_the_bridge_follows_a_later_nomination_once_its_frame_authenticates() {
    let profile = ProfileFlags {
        flags: vec!["symmetric".to_owned()],
        ..ProfileFlags::default()
    };
    let (mut rig, near, (username, pwd)) = sdes_offerer_rig("move-sdes-bridge", profile).await;
    assert_eq!(rig.kind(), PipelineKind::SrtpOfferer);
    // The bridge selects A's pair on A's first frame.
    rig.a.send_frame(LOUD, 0).await;
    settle(&rig).await;
    let (endpoint, before) = near_path(&rig);
    assert!(before.is_some(), "A's pair is selected");
    let moved = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 5), 0))
            .await
            .expect("bind moved"),
    );
    let moved_addr = moved.local_addr().expect("moved address");
    nominate(&moved, near, &username, &pwd, 0x7F00_00FF, 12).await;
    let _ = rig.a.listen(Duration::from_millis(100)).await;
    // Drained, so only what A sends from the moved socket is counted.
    let _ = rig.b.listen(Duration::from_millis(150)).await;
    rig.a.socket = moved.clone();
    let mut heard_from_moved = 0;
    for _ in 0..10 {
        rig.a.send_frame(LOUD, 0).await;
        settle(&rig).await;
        heard_from_moved += rig.b.listen(Duration::from_millis(20)).await.media.len();
    }
    assert!(
        heard_from_moved >= 8,
        "the caller's frames from the moved socket reach B, {heard_from_moved} of 10"
    );
    assert_eq!(
        near_path(&rig).1,
        Some(moved_addr),
        "the path follows the authenticated probe"
    );
    assert_eq!(
        rig.engine.datapath().ice_move_counters(endpoint).refusals,
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_caller_on_the_media_actor_moves_only_on_a_probe_its_key_authenticates() {
    let (rig, near, credentials) = sdes_offerer_rig("move-sdes-actor", decoding()).await;
    assert_eq!(rig.kind(), PipelineKind::SrtpOffererMedia);
    assert_moves_only_on_an_authenticated_probe(rig, near, credentials, "the actor's key").await;
}

/// A probe taken under a leg's keys never commits once the keys changed hands (the call held in the
/// actor between the copy and the engine's check): the hold sets the leg's pipeline, which starts a
/// new authority epoch and drops the proposal. A nomination made after it moves the path as usual.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_probe_taken_before_the_leg_changes_hands_never_moves_it() {
    let (mut rig, near, (username, pwd)) =
        dtls_offerer_rig("move-rekey", ProfileFlags::default()).await;
    assert_eq!(rig.kind(), PipelineKind::DtlsOfferer);
    assert_heard_both_ways(&mut rig, "on the bridge").await;
    let moved = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 5), 0))
            .await
            .expect("bind moved"),
    );
    nominate(&moved, near, &username, &pwd, 0x7F00_00FF, 13).await;
    let _ = rig.a.listen(Duration::from_millis(100)).await;
    let (_, before) = near_path(&rig);
    // A genuine frame from the new socket, copied as a probe and not yet checked by the engine.
    rig.a.socket = moved.clone();
    rig.a.send_frame(LOUD, 0).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    rig.hold().await.expect("held");
    assert_eq!(rig.kind(), PipelineKind::DtlsOffererMedia);
    settle(&rig).await;
    assert_eq!(
        near_path(&rig).1,
        before,
        "a probe taken under the keys of before never commits"
    );
    // The peer nominates again under the held leg's authority, and its next frame moves the path.
    nominate(&moved, near, &username, &pwd, 0x7F00_00FF, 14).await;
    let _ = rig.a.listen(Duration::from_millis(100)).await;
    assert_moved_only_once_settled(&mut rig, "the held leg's key").await;
}

/// A browser's DTLS peer as the network sees it across a pair switch: the session has one transport,
/// this shim, which hands it every DTLS record the engine sends to either of the browser's pairs and
/// sends what the session writes from the pair `sends_from`. Returns the session's socket, the
/// address it takes for the engine, and the relay tasks, to be aborted once the handshake is done.
async fn dtls_across_pairs(
    pairs: [Arc<UdpSocket>; 2],
    sends_from: usize,
    engine: SocketAddr,
    hold_final_flight: Option<Arc<tokio::sync::Notify>>,
) -> (Arc<UdpSocket>, SocketAddr, Vec<tokio::task::JoinHandle<()>>) {
    let session = Arc::new(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind session"),
    );
    let relay = Arc::new(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind relay"),
    );
    let session_addr = session.local_addr().expect("session addr");
    let relay_addr = relay.local_addr().expect("relay addr");
    let mut tasks = Vec::new();
    let (out_relay, sender) = (relay.clone(), pairs[sends_from].clone());
    tasks.push(tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        while let Ok((length, from)) = out_relay.recv_from(&mut buffer).await {
            if from != session_addr {
                continue;
            }
            // The caller's final flight opens with its ChangeCipherSpec (content type 20, RFC 6347
            // §4.2.4); held, it is forwarded only once released, as a starved forwarder would.
            if buffer[0] == 20 {
                if let Some(release) = &hold_final_flight {
                    release.notified().await;
                }
            }
            let _ = sender.send_to(&buffer[..length], engine).await;
        }
    }));
    for pair in pairs {
        let back = relay.clone();
        tasks.push(tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            while let Ok((length, from)) = pair.recv_from(&mut buffer).await {
                // DTLS records only (RFC 7983 §7: first byte 20..=63); STUN answers stay behind.
                if from == engine && (20..=63).contains(&buffer[0]) {
                    let _ = back.send_to(&buffer[..length], session_addr).await;
                }
            }
        }));
    }
    (session, relay_addr, tasks)
}

/// Why [`dtls_caller_switching_before_its_handshake`] returned no rig.
#[derive(Debug)]
enum DtlsShimFailure {
    /// The caller's own side of the handshake did not key within 5 s.
    CallerHandshakeTimedOut,
    /// The caller keyed but the engine did not: `TimedOut` after 5 s, or `Gone` when the leg left
    /// the bridge.
    EngineUnkeyed(crate::dtls_bridge::KeyWait),
}

impl std::fmt::Display for DtlsShimFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CallerHandshakeTimedOut => {
                formatter.write_str("the caller's side of the handshake did not key within 5 s")
            }
            Self::EngineUnkeyed(wait) => {
                write!(
                    formatter,
                    "the caller keyed but the engine did not ({wait:?})"
                )
            }
        }
    }
}

/// A NATed DTLS-SRTP caller nominates its first pair, then (with `switch`) nominates a second one of
/// higher priority before its handshake, and runs the whole handshake from the pair it is on, as a
/// browser does. Returns the call's rig once the **engine** is keyed, or why not. With
/// `hold_final_flight` the shim forwards the caller's final flight only after the caller side has
/// finished, the order a loaded runner produces.
async fn dtls_caller_switching_before_its_handshake(
    call_id: &'static str,
    switch: bool,
    hold_final_flight: bool,
) -> Result<Rig, DtlsShimFailure> {
    let engine = engine_with_dispatcher();
    let bind = |octet| async move {
        Arc::new(
            UdpSocket::bind((Ipv4Addr::new(127, 0, 0, octet), 0))
                .await
                .expect("bind pair"),
        )
    };
    let (first, second) = (bind(2).await, bind(5).await);
    let signalled: SocketAddr = SIGNALLED.parse().expect("signalled");
    let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let caller = DtlsCertificate::generate().expect("caller cert");
    let first_addr = first.local_addr().expect("first addr");
    let offered = offer_from_a(
        &engine,
        call_id,
        nated_ice_dtls_offerer_sdp(signalled, first_addr, &caller.fingerprint()),
        plain_far_leg(),
    )
    .await;
    let answered = answer_from_b(
        &engine,
        call_id,
        sdp_for(addr_b, true),
        ProfileFlags::default(),
    )
    .await;
    let engine_near = answered.remote_rtp;
    let engine_fingerprint = answered.fingerprint.clone().expect("engine fingerprint");
    let username = format!(
        "{}:{A_UFRAG}",
        answered.ice_ufrag.clone().expect("engine ufrag")
    );
    let pwd = answered.ice_pwd.clone().expect("engine pwd");
    let near = engine
        .calls
        .get(call_id)
        .map(|call| call.near.rtp.id)
        .expect("the call");
    nominate(&first, engine_near, &username, &pwd, 0x7E00_00FF, 7).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        engine.datapath().ice_validated_source(near),
        Some(first_addr)
    );
    let sends_from = usize::from(switch);
    if switch {
        nominate(&second, engine_near, &username, &pwd, 0x7F00_00FF, 9).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let sending = [first.clone(), second.clone()][sends_from].clone();
    let release = hold_final_flight.then(|| Arc::new(tokio::sync::Notify::new()));
    let (session, relay, tasks) =
        dtls_across_pairs([first, second], sends_from, engine_near, release.clone()).await;
    let handshake = tokio::time::timeout(
        Duration::from_secs(5),
        peer_dtls_handshake_server(session, relay, relay, &caller, &engine_fingerprint),
    )
    .await;
    if let Some(release) = release {
        release.notify_one();
    }
    // The caller is the DTLS server: it is keyed on the engine's Finished, one flight before the
    // engine, and its own final flight may still sit in the shim's relay socket. The shim stays up
    // until the engine holds its key, or that flight is lost with the aborted forwarder and the
    // engine never keys (it waits for the caller's Finished, as it must). A caller that never keyed
    // has no flight to wait for.
    let keyed = match handshake {
        Ok(leg) => match engine
            .bridge()
            .dtls()
            .wait_for_key(near, Duration::from_secs(5))
            .await
        {
            crate::dtls_bridge::KeyWait::Keyed => Ok(leg),
            other => Err(DtlsShimFailure::EngineUnkeyed(other)),
        },
        Err(_) => Err(DtlsShimFailure::CallerHandshakeTimedOut),
    };
    for task in tasks {
        task.abort();
    }
    let leg = keyed?;
    Ok(Rig {
        engine,
        call_id,
        a: Phone::new(sending, engine_near, Some(leg), 0x0A0A_0A0A),
        b: Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B),
        original: PipelineKind::DtlsOfferer,
        held: PipelineKind::DtlsOffererMedia,
        reoffer: None,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_caller_that_stays_on_its_pair_keys_through_the_shim() {
    // Control for the switch below: the same rig and shim, no switch.
    let mut rig = dtls_caller_switching_before_its_handshake("dtls-no-switch", false, false)
        .await
        .unwrap_or_else(|failure| {
            panic!("the handshake keys on the pair the caller nominated: {failure}")
        });
    assert_eq!(rig.kind(), PipelineKind::DtlsOfferer);
    assert_heard_both_ways(&mut rig, "no switch").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_caller_whose_final_flight_reaches_the_engine_after_its_own_keying_still_keys_it() {
    // The order that made the two tests above flake under load: the caller (DTLS server) is keyed
    // and done before its final flight has left the shim. Forced here by holding that flight until
    // the caller's handshake has returned; the engine must still key, on the pair switched to.
    let mut rig = dtls_caller_switching_before_its_handshake("dtls-late-flight", true, true)
        .await
        .unwrap_or_else(|failure| {
            panic!("the engine keys once the caller's final flight reaches it: {failure}")
        });
    let near = near_path(&rig).0;
    assert!(
        rig.engine.bridge().dtls().has_key(near),
        "the engine holds its key"
    );
    let moved = rig.a.socket.local_addr().expect("moved addr");
    assert_eq!(near_path(&rig).1, Some(moved));
    assert_heard_both_ways(&mut rig, "after a late final flight").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_keyed_leg_waiting_for_its_key_is_not_classified_again_every_tick() {
    // Setting the authority starts a new epoch and drops what the leg proposed: a leg whose key has
    // not landed is left as it is until it does (the test above shows the tick that finds the key
    // does classify it).
    let datapath = LatchLearningDatapath::new();
    let engine = Engine::new(datapath.clone());
    let signalled: SocketAddr = SIGNALLED.parse().expect("signalled");
    let (_phone_a, first_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (_phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let caller = DtlsCertificate::generate().expect("caller cert");
    offer_from_a(
        &engine,
        "awaiting-key",
        nated_ice_dtls_offerer_sdp(signalled, first_addr, &caller.fingerprint()),
        plain_far_leg(),
    )
    .await;
    answer_from_b(
        &engine,
        "awaiting-key",
        sdp_for(addr_b, true),
        ProfileFlags::default(),
    )
    .await;
    let near = engine
        .calls
        .get("awaiting-key")
        .map(|call| call.near.rtp.id)
        .expect("the call");
    assert!(
        engine.ice_awaiting_keys.contains_key(&near),
        "the DTLS leg waits for the key its handshake has not made"
    );
    let sets = datapath.authority_sets(near);
    assert!(sets > 0, "the leg was classified");
    for _ in 0..10 {
        engine.settle_ice_move_probes();
    }
    assert_eq!(datapath.authority_sets(near), sets);
    assert_eq!(
        engine.ice_awaiting_keys.get(&near).map(|waited| *waited),
        Some(10)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_caller_that_switches_pair_before_its_handshake_keys_on_the_new_pair() {
    // Before the leg is keyed there is nothing to authenticate a probe with, so the move follows the
    // ICE rule at once; the handshake's flights from the new pair are then not refused as probes, and
    // DTLS checks the caller's certificate against the signalled fingerprint on the moved path.
    let mut rig = dtls_caller_switching_before_its_handshake("dtls-switch", true, false)
        .await
        .unwrap_or_else(|failure| {
            panic!("the handshake keys on the pair the caller switched to: {failure}")
        });
    let moved = rig.a.socket.local_addr().expect("moved addr");
    assert_eq!(near_path(&rig).1, Some(moved));
    assert_heard_both_ways(&mut rig, "after the switch").await;
    // Keyed now: the next tick puts the leg on the probe.
    settle(&rig).await;
    let near = near_path(&rig).0;
    assert!(rig.engine.ice_awaiting_keys.is_empty());
    assert_eq!(rig.engine.datapath().ice_move_counters(near).refusals, 0);
}

// ---- The SDES bridge on a NATed ICE caller (`PipelineKind::SrtpOfferer`) ----

/// A's engine-side RTP endpoint on the call.
fn near_endpoint(rig: &Rig) -> EndpointId {
    rig.engine
        .calls
        .get(rig.call_id)
        .map(|call| call.near.rtp.id)
        .expect("the call")
}

/// The caller sends its checks, and its SRTP, from a host candidate that is not the address its SDP
/// signalled, on the default profile (neither `symmetric` nor `subnet-source`): the bridge admits the
/// pair the check validated (RFC 8445 §7.3.1.5, §12) and answers it there, so both parties hear.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_natted_sdes_ice_caller_is_heard_on_the_bridge_both_ways() {
    let (mut rig, _, _) = sdes_offerer_rig("nat-sdes-bridge", ProfileFlags::default()).await;
    assert_eq!(rig.kind(), PipelineKind::SrtpOfferer);
    assert_heard_both_ways(&mut rig, "SDES bridge").await;
    let near = near_endpoint(&rig);
    assert_eq!(
        rig.engine.bridge.accepted_source(near),
        Some(siphon_rtp_datapath::SourceFilter::Any),
        "an ICE leg's source is the validated pair, which the datapath's layer-4 gate enforces"
    );
    assert_eq!(
        rig.engine.bridge.latched_source(near),
        None,
        "an ICE leg is never latched by its media"
    );
}

/// Until a connectivity check has validated a pair, nothing is admitted from the caller, nothing is
/// forwarded and nothing is sent toward it (RFC 8445 §12.1.1); once it has, the call carries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_bridge_carries_nothing_until_a_pair_is_validated() {
    let (mut rig, near, (username, pwd)) = sdes_offerer_rig_validating(
        "nat-sdes-bridge-unvalidated",
        ProfileFlags::default(),
        false,
    )
    .await;
    assert_eq!(rig.kind(), PipelineKind::SrtpOfferer);
    let (at_a, at_b) = rig.run(10, LOUD, None).await;
    assert!(
        at_a.media.is_empty() && at_b.media.is_empty(),
        "before validation A heard {} and B heard {}",
        at_a.media.len(),
        at_b.media.len()
    );
    assert_eq!(rig.engine.bridge.latched_source(near_endpoint(&rig)), None);
    // The check validates the pair, and the same streams now cross.
    nominate(&rig.a.socket, near, &username, &pwd, 0x7E00_00FF, 7).await;
    settle(&rig).await;
    assert_heard_both_ways(&mut rig, "after the check validated the pair").await;
}

/// A stranger that holds A's key (the strongest one) and sends from a source no check validated is
/// dropped before and after validation, and nothing the callee sends is ever aimed at it (RTPbleed).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_bridge_never_admits_or_answers_a_source_no_check_validated() {
    let (mut rig, near, (username, pwd)) =
        sdes_offerer_rig_validating("nat-sdes-bridge-stranger", ProfileFlags::default(), false)
            .await;
    let stranger = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 4), 0))
        .await
        .expect("bind stranger");
    // Before any pair is validated.
    assert_stranger_dropped(&mut rig, near, true).await;
    nominate(&rig.a.socket, near, &username, &pwd, 0x7E00_00FF, 7).await;
    settle(&rig).await;
    assert_heard_both_ways(&mut rig, "after validation").await;
    // After it: the stranger sends A's own sealed frames, and the callee keeps talking.
    let _ = rig.b.listen(Duration::from_millis(150)).await;
    for _ in 0..10 {
        let packet = g711_rtp(0, rig.a.next_sequence, rig.a.ssrc, LOUD);
        rig.a.next_sequence = rig.a.next_sequence.wrapping_add(1);
        stranger
            .send_to(&rig.a.seal(&packet), near)
            .await
            .expect("stranger");
        rig.b.send_frame(LOUD, 0).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut buffer = [0u8; 2048];
    let reply =
        tokio::time::timeout(Duration::from_millis(200), stranger.recv_from(&mut buffer)).await;
    assert!(
        reply.is_err(),
        "nothing is ever sent to a source no check validated"
    );
    let heard_at_b = rig.b.listen(Duration::from_millis(200)).await;
    assert!(
        heard_at_b.media.is_empty(),
        "a source no check validated never reaches B after validation either, B heard {}",
        heard_at_b.media.len()
    );
    assert_eq!(rig.engine.bridge.latched_source(near_endpoint(&rig)), None);
    let heard = rig.a.listen(Duration::from_millis(100)).await;
    assert!(
        !heard.media.is_empty(),
        "the validated caller still hears B"
    );
}

/// A later nomination of an SDES bridge party moves its ingress and its egress only on a frame its own
/// key authenticates: a forged frame and a replay of one the path already carried move nothing, and
/// A's next genuine frame does (`Authenticated`, docs/security-and-nat.md §4 layer 4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_caller_on_the_bridge_moves_only_on_a_probe_its_key_authenticates() {
    let (rig, near, credentials) =
        sdes_offerer_rig("move-sdes-bridge-probe", ProfileFlags::default()).await;
    assert_eq!(rig.kind(), PipelineKind::SrtpOfferer);
    assert_moves_only_on_an_authenticated_probe(rig, near, credentials, "the bridge's key").await;
}

/// The nomination that moved a bridge party, replayed from another source, moves nothing, and the
/// new source's frames are dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayed_check_does_not_move_an_sdes_bridge_party() {
    let (mut rig, near, (username, pwd)) =
        sdes_offerer_rig("move-sdes-bridge-replay", ProfileFlags::default()).await;
    assert_heard_both_ways(&mut rig, "before the move").await;
    let moved = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 5), 0))
            .await
            .expect("bind moved"),
    );
    nominate(&moved, near, &username, &pwd, 0x7F00_00FF, 11).await;
    let _ = rig.a.listen(Duration::from_millis(100)).await;
    rig.a.socket = moved.clone();
    assert_moved_only_once_settled(&mut rig, "the bridge's key").await;
    let (_, on_path) = near_path(&rig);
    let replayer = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 6), 0))
        .await
        .expect("bind replayer");
    nominate(&replayer, near, &username, &pwd, 0x7F00_00FF, 11).await;
    let mut frames = Vec::new();
    for _ in 0..3 {
        let packet = g711_rtp(0, rig.a.next_sequence, rig.a.ssrc, LOUD);
        rig.a.next_sequence = rig.a.next_sequence.wrapping_add(1);
        frames.push(rig.a.seal(&packet));
    }
    assert_not_moved_by(&mut rig, &replayer, &frames, "a replayed nomination").await;
    assert_eq!(near_path(&rig).1, on_path);
    assert_heard_both_ways(&mut rig, "on the moved pair").await;
}

/// A caller that runs no ICE keeps the exact signalled-source gate and its latch: the fix changes
/// nothing for a leg no check gates.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_non_ice_sdes_caller_keeps_the_exact_source_gate() {
    let mut rig = srtp_offerer_rig().await;
    assert_eq!(rig.kind(), PipelineKind::SrtpOfferer);
    let near = near_endpoint(&rig);
    let signalled = rig.a.socket.local_addr().expect("A's address").ip();
    assert_eq!(
        rig.engine.bridge.accepted_source(near),
        Some(siphon_rtp_datapath::SourceFilter::Exact(signalled))
    );
    rig.warm_up().await;
    let engine = rig.a.engine;
    assert_stranger_dropped(&mut rig, engine, true).await;
}

// ---- Hold, renegotiation and a far ICE party on the SDES bridge ----

/// A second nomination's hold-down (`ICE_MOVE_HOLD_DOWN_MICROS`) in the loopback datapath's 20 ms ticks.
fn past_the_hold_down(rig: &Rig) {
    rig.engine
        .datapath()
        .advance_clock(siphon_rtp_datapath::ICE_MOVE_HOLD_DOWN_MICROS / 20_000 + 1);
}

/// A socket bound at a loopback address no party of the call uses.
async fn moved_socket(last_octet: u8) -> Arc<UdpSocket> {
    Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, last_octet), 0))
            .await
            .expect("bind moved"),
    )
}

/// Holding an SDES bridge call in the userspace actor (a WS split) keeps both legs on the pair their
/// check validated, a nomination made while held moves the held leg under the same rule as on the
/// bridge, and the release puts the flows back on the pair. Both parties run ICE, so a hold that
/// installed the actor's gate as signalled would leave the NATed parties unheard.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_sdes_bridge_follows_the_validated_pair_and_a_later_nomination() {
    let (mut rig, near, (username, pwd), far) =
        sdes_offerer_rig_with("nat-sdes-held", ProfileFlags::default(), true, true).await;
    assert_eq!(rig.kind(), PipelineKind::SrtpOfferer);
    assert!(far.is_some(), "the callee runs ICE too");
    assert_heard_both_ways(&mut rig, "on the bridge").await;

    rig.hold().await.expect("held");
    assert_eq!(rig.kind(), PipelineKind::SrtpOffererMedia);
    assert_heard_both_ways(&mut rig, "held, on the validated pairs").await;
    assert_stranger_dropped(&mut rig, near, true).await;

    let moved = moved_socket(5).await;
    nominate(&moved, near, &username, &pwd, 0x7F00_00FF, 12).await;
    let _ = rig.a.listen(Duration::from_millis(100)).await;
    rig.a.socket = moved;
    assert_moved_only_once_settled(&mut rig, "the held leg's key").await;
    assert_heard_both_ways(&mut rig, "held, after a later nomination").await;

    rig.release().await;
    assert_eq!(rig.kind(), PipelineKind::SrtpOfferer);
    assert_heard_both_ways(&mut rig, "released, on the pair it was moved to").await;
    assert_stranger_dropped(&mut rig, near, true).await;
    assert_eq!(
        rig.engine.bridge.latched_source(near_endpoint(&rig)),
        None,
        "a release never latches an ICE leg"
    );
    // The bridge follows the next nomination again.
    past_the_hold_down(&rig);
    let moved_again = moved_socket(6).await;
    nominate(&moved_again, near, &username, &pwd, 0x7F00_01FF, 13).await;
    let _ = rig.a.listen(Duration::from_millis(100)).await;
    rig.a.socket = moved_again;
    assert_moved_only_once_settled(&mut rig, "the released bridge's key").await;
    assert_heard_both_ways(&mut rig, "released, after a later nomination").await;
}

/// The callee of an SDES bridge runs ICE too: the plain party of a crypto bridge moves on the ICE rule
/// (a fresh nominating check), and what the caller sends reaches it where it moved to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_natted_ice_callee_of_an_sdes_bridge_is_heard_and_followed_when_it_moves() {
    let (mut rig, _, _, far) =
        sdes_offerer_rig_with("nat-sdes-far-ice", ProfileFlags::default(), true, true).await;
    let (far_engine, (username, pwd)) = far.expect("the callee runs ICE");
    assert_heard_both_ways(&mut rig, "both parties on ICE").await;
    let moved = moved_socket(6).await;
    nominate(&moved, far_engine, &username, &pwd, 0x7F00_00FF, 14).await;
    let _ = rig.b.listen(Duration::from_millis(100)).await;
    rig.b.socket = moved;
    settle(&rig).await;
    // The bridge's reply and B's own media both follow the nominated pair.
    assert_heard_both_ways(&mut rig, "after the callee moved").await;
}

/// Answering the call again (the far party re-sends its answer) rebuilds the bridge's flows: the NATed
/// caller is still followed, a stranger is still dropped and a later nomination is still taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reanswered_sdes_bridge_keeps_following_its_ice_caller() {
    let (mut rig, near, credentials) =
        sdes_offerer_rig("nat-sdes-reanswer", ProfileFlags::default()).await;
    assert_heard_both_ways(&mut rig, "before the re-answer").await;
    let addr_b = rig.b.socket.local_addr().expect("B's address");
    answer_from_b(
        &rig.engine,
        rig.call_id,
        sdp_for(addr_b, true),
        ProfileFlags::default(),
    )
    .await;
    assert_eq!(rig.kind(), PipelineKind::SrtpOfferer);
    assert_heard_both_ways(&mut rig, "after the re-answer").await;
    assert_stranger_dropped(&mut rig, near, true).await;
    assert_moves_only_on_an_authenticated_probe(rig, near, credentials, "the bridge's key").await;
}

/// A re-offer that re-keys the caller (a new SDES key, the same ICE session) and is answered again:
/// the flows are rebuilt under the new keys and still follow the validated pair, drop a stranger and
/// take a later nomination.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rekeyed_sdes_bridge_keeps_following_its_ice_caller() {
    let (mut rig, near, credentials) =
        sdes_offerer_rig("nat-sdes-rekey", ProfileFlags::default()).await;
    assert_heard_both_ways(&mut rig, "before the re-key").await;
    let signalled: SocketAddr = SIGNALLED.parse().expect("signalled");
    let addr_a = rig.a.socket.local_addr().expect("A's address");
    let addr_b = rig.b.socket.local_addr().expect("B's address");
    let new_key = sdes_key();
    let result = reoffer_from(
        &rig.engine,
        rig.call_id,
        "a",
        natted(
            &sdes_offerer_sdp(signalled, &new_key),
            A_UFRAG,
            A_PWD,
            signalled,
            addr_a,
        ),
        plain_far_leg(),
    )
    .await;
    assert!(
        matches!(result, CmdResult::Ok { .. }),
        "re-offer: {result:?}"
    );
    let answered = answer_from_b(
        &rig.engine,
        rig.call_id,
        sdp_for(addr_b, true),
        ProfileFlags::default(),
    )
    .await;
    let engine_key = *answered.crypto.first().expect("engine key toward A");
    rig.a.leg = Some(SecureLeg::new(&new_key.key, &engine_key.key));
    assert_eq!(rig.kind(), PipelineKind::SrtpOfferer);
    assert_heard_both_ways(&mut rig, "after the re-key").await;
    assert_stranger_dropped(&mut rig, near, true).await;
    assert_moves_only_on_an_authenticated_probe(rig, near, credentials, "the new key").await;
}

/// An ICE restart (new credentials in a re-offer, RFC 8445 §9): the pair the old session validated keeps
/// carrying the call until the new session nominates one, nothing opens for a stranger in between, and
/// the new session's nomination then moves the party as a later nomination does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ice_restart_on_the_sdes_bridge_keeps_the_old_pair_until_the_new_session_nominates() {
    let (mut rig, near, _) = sdes_offerer_rig("nat-sdes-restart", ProfileFlags::default()).await;
    assert_heard_both_ways(&mut rig, "before the restart").await;
    let signalled: SocketAddr = SIGNALLED.parse().expect("signalled");
    let addr_a = rig.a.socket.local_addr().expect("A's address");
    let addr_b = rig.b.socket.local_addr().expect("B's address");
    // The restart keeps A's SDES key: only its ICE credentials change.
    let key_a = sdes_key();
    let restarted = "CCCCCC";
    let restarted_pwd = "cpasswordcpasswordcpas";
    let result = reoffer_from(
        &rig.engine,
        rig.call_id,
        "a",
        natted(
            &sdes_offerer_sdp(signalled, &key_a),
            restarted,
            restarted_pwd,
            signalled,
            addr_a,
        ),
        plain_far_leg(),
    )
    .await;
    assert!(
        matches!(result, CmdResult::Ok { .. }),
        "re-offer: {result:?}"
    );
    let answered = answer_from_b(
        &rig.engine,
        rig.call_id,
        sdp_for(addr_b, true),
        ProfileFlags::default(),
    )
    .await;
    let engine_key = *answered.crypto.first().expect("engine key toward A");
    rig.a.leg = Some(SecureLeg::new(&key_a.key, &engine_key.key));
    // Until the new session nominates, the old pair carries both ways and a stranger gets nothing.
    assert_heard_both_ways(&mut rig, "during the restart, on the old pair").await;
    assert_stranger_dropped(&mut rig, near, true).await;
    // The new session's nomination from a new socket moves the party.
    let username = format!(
        "{}:{restarted}",
        answered.ice_ufrag.clone().expect("engine ufrag")
    );
    let pwd = answered.ice_pwd.clone().expect("engine pwd");
    // A fresh session's first nomination is taken as the session's pair (nothing of it to replay), so
    // the path is the new socket once the check is answered.
    let moved = moved_socket(5).await;
    let moved_addr = moved.local_addr().expect("moved address");
    nominate(&moved, near, &username, &pwd, 0x7F00_00FF, 21).await;
    let _ = rig.a.listen(Duration::from_millis(100)).await;
    rig.a.socket = moved;
    settle(&rig).await;
    assert_eq!(near_path(&rig).1, Some(moved_addr));
    assert_heard_both_ways(&mut rig, "after the new session nominated").await;
    assert_stranger_dropped(&mut rig, near, true).await;
}

// ---- ICE taken off a held SDES bridge call ----

/// Taking ICE off a leg of a held call (a re-answer that clears it) narrows the parked bridge flows to
/// the signalled address and remembers it, so a release that finds the actor gone rebuilds them closed.
/// State-level: the hold record is what the release registers again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disarming_ice_on_a_held_sdes_bridge_narrows_its_parked_flows() {
    let (rig, _, _) = sdes_offerer_rig("nat-sdes-held-disarm", ProfileFlags::default()).await;
    rig.hold().await.expect("held");
    let near = near_endpoint(&rig);
    let open = |rig: &Rig| {
        rig.engine
            .calls
            .get(rig.call_id)
            .and_then(|call| {
                call.secure_hold.as_ref().map(|hold| {
                    hold.plans
                        .iter()
                        .find(|plan| plan.endpoint == near)
                        .map(|plan| plan.accepted_source)
                })
            })
            .flatten()
    };
    assert_eq!(open(&rig), Some(siphon_rtp_datapath::SourceFilter::Any));
    rig.engine.disarm_ice(rig.call_id, near);
    let signalled: SocketAddr = SIGNALLED.parse().expect("signalled");
    assert_eq!(
        open(&rig),
        Some(siphon_rtp_datapath::SourceFilter::Exact(signalled.ip())),
        "the parked plan is gated on the signalled address"
    );
    let remembered = rig
        .engine
        .calls
        .get(rig.call_id)
        .and_then(|call| call.secure_hold.as_ref().map(|hold| hold.narrowed.clone()))
        .expect("hold");
    assert_eq!(remembered.len(), 1);
}

/// A held call whose answer failed gets its actor back (`restore_held_actor`) with the gate it had; an
/// ICE leg of it that was disarmed meanwhile starts on the narrowed one, so a stranger holding A's key
/// is refused by the actor and not relayed to B. Red when the rebuilt actor keeps the open gate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_actor_rebuilt_after_a_failed_answer_does_not_keep_an_open_ice_gate() {
    // No check has validated a pair, so the actor has not narrowed its gate to one: its ICE gate is open.
    let (mut rig, near, _) =
        sdes_offerer_rig_validating("nat-sdes-held-rebuild", ProfileFlags::default(), false).await;
    rig.hold().await.expect("held");
    // The answer stops the actor, then its install fails: ICE was taken off the near leg on the way.
    rig.engine.carry_held_actor(rig.call_id).await;
    rig.engine.disarm_ice(rig.call_id, near_endpoint(&rig));
    rig.engine
        .rebuild_held_actor(rig.call_id)
        .await
        .expect("the held actor is rebuilt");
    for _ in 0..40 {
        if rig.engine.media.is_media_call(rig.call_id) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        rig.engine.media.is_media_call(rig.call_id),
        "the held call has an actor again"
    );
    assert_stranger_dropped(&mut rig, near, true).await;
}

/// ICE put back on an endpoint of a held call that a re-answer had taken it off (the answer is stood in
/// for by `disarm_ice` and `set_ice`, which is what it does to the datapath): the narrowing the disarm
/// wrote is no longer the gate, the datapath's layer-4 gate is. After the release the NATed caller is
/// heard on the pair its new check validated and a stranger is still dropped.
fn rearm(rig: &Rig, endpoint: EndpointId, username: &str, pwd: &str) {
    let local_ufrag = username.split(':').next().unwrap_or_default().to_owned();
    rig.engine.datapath().set_ice(
        endpoint,
        Some(siphon_rtp_datapath::IceConfig {
            local_ufrag,
            local_pwd: pwd.to_owned(),
        }),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_sdes_bridge_whose_ice_was_taken_off_and_put_back_releases_open_to_its_pair() {
    let (mut rig, near, (username, pwd)) =
        sdes_offerer_rig("nat-sdes-held-rearm", ProfileFlags::default()).await;
    assert_heard_both_ways(&mut rig, "on the bridge").await;
    rig.hold().await.expect("held");
    let endpoint = near_endpoint(&rig);
    rig.engine.disarm_ice(rig.call_id, endpoint);
    rearm(&rig, endpoint, &username, &pwd);
    nominate(&rig.a.socket, near, &username, &pwd, 0x7E00_00FF, 30).await;
    settle(&rig).await;
    rig.release().await;
    assert_eq!(rig.kind(), PipelineKind::SrtpOfferer);
    assert_heard_both_ways(&mut rig, "released, ICE back on").await;
    assert_stranger_dropped(&mut rig, near, true).await;
}

/// The rebuild variant: the held actor rebuilt after a failed answer keeps the gate it had when ICE is on
/// its endpoint again, so the caller whose check validated a pair is not refused by a narrowed gate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_actor_rebuilt_with_ice_back_on_its_leg_admits_the_validated_pair() {
    let (mut rig, near, (username, pwd)) = sdes_offerer_rig_validating(
        "nat-sdes-held-rebuild-rearm",
        ProfileFlags::default(),
        false,
    )
    .await;
    rig.hold().await.expect("held");
    rig.engine.carry_held_actor(rig.call_id).await;
    let endpoint = near_endpoint(&rig);
    rig.engine.disarm_ice(rig.call_id, endpoint);
    rearm(&rig, endpoint, &username, &pwd);
    nominate(&rig.a.socket, near, &username, &pwd, 0x7E00_00FF, 31).await;
    settle(&rig).await;
    rig.engine
        .rebuild_held_actor(rig.call_id)
        .await
        .expect("the held actor is rebuilt");
    let _ = rig.b.listen(Duration::from_millis(100)).await;
    let mut heard = 0;
    for _ in 0..20 {
        rig.a.send_frame(LOUD, 0).await;
        heard += rig.b.listen(Duration::from_millis(20)).await.media.len();
    }
    assert!(heard >= 10, "the validated caller reaches B, {heard} of 20");
    assert_stranger_dropped(&mut rig, near, true).await;
}
