#![cfg(test)]

//! A call keyed by DTLS-SRTP on both legs, held and released through the per-party model: two
//! associations, one per leg, each judged against its own peer's certificate (RFC 8842 §3.1) and
//! each keying the actor for its own party (RFC 5764 §4.2).
//!
//! [`dtls_both_rig`] brings such a call (`PipelineKind::DtlsBothMedia`) up with two real DTLS peers on
//! G.711, in the shape the hold and split suites drive: A a DTLS caller (the DTLS server, its
//! `actpass` answered active), B a DTLS callee (the client). Each peer holds its own SRTP context
//! from its own handshake, never the engine's objects, so a hand-over that disturbed a key, a
//! rollover counter or a replay window shows as a datagram that does not decrypt.

use super::secure_hold::*;
use super::ws_split::{
    assert_delete_while_split_drains, assert_reoffer_while_split, assert_split_cycle,
    attach_command, bot, detach_command, talk,
};
use super::*;
use crate::engine::promote::party_keying::{Keying, PartyKeying};
use siphon_rtp_dtls::DtlsCertificate;

fn presented(certificate: &DtlsCertificate) -> sdp::Fingerprint {
    let fingerprint = certificate.fingerprint();
    sdp::Fingerprint {
        hash_function: fingerprint.hash_function.clone(),
        bytes: fingerprint.bytes.clone(),
    }
}

/// A plain caller toward a DTLS callee on `engine` (`PipelineKind::Dtls`), keyed to `certificate`:
/// one association, on the callee's leg. Returns that leg's endpoint.
async fn dtls_callee_association(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    certificate: &DtlsCertificate,
) -> EndpointId {
    let (_phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (_phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    offer_from_a(
        engine,
        call_id,
        sdp_for(addr_a, true),
        ProfileFlags {
            transport_protocol: Some("UDP/TLS/RTP/SAVPF".into()),
            ..Default::default()
        },
    )
    .await;
    answer_from_b(
        engine,
        call_id,
        dtls_answer_sdp(addr_b, 0, "PCMU", certificate, sdp::Setup::Active),
        Default::default(),
    )
    .await;
    let call = engine.calls.get(call_id).expect("call");
    assert_eq!(call.pipeline, PipelineKind::Dtls);
    call.far.expect("answered").rtp.id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_dtls_party_is_judged_against_its_own_association_for_a_rehandshake() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (caller, callee) = (
        DtlsCertificate::generate().expect("caller cert"),
        DtlsCertificate::generate().expect("callee cert"),
    );
    // Two associations on one engine, each on its own leg and with its own peer: the near party's on
    // the first, the far party's on the second.
    let near = dtls_callee_association(&engine, "both-rekey-near", &caller).await;
    let far = dtls_callee_association(&engine, "both-rekey-far", &callee).await;
    let both = PartyKeying {
        near: Keying::Dtls,
        far: Keying::Dtls,
    };
    let (from_a, from_b) = (presented(&caller), presented(&callee));

    assert!(
        !engine.dtls_rekeyed(both, (near, far), (Some(&from_b), Some(&from_a))),
        "each party presents the certificate its own association authenticated"
    );
    assert!(
        engine.dtls_rekeyed(both, (near, far), (Some(&from_a), Some(&from_a))),
        "B presenting another certificate is a new association on B's leg"
    );
    assert!(
        engine.dtls_rekeyed(both, (near, far), (Some(&from_b), Some(&from_b))),
        "A presenting another certificate is a new association on A's leg"
    );
    assert!(
        !engine.dtls_rekeyed(both, (near, far), (None, None)),
        "an answer that presents nothing changes no association"
    );
    // One association: only its own party is judged.
    let callee_only = PartyKeying {
        near: Keying::Plain,
        far: Keying::Dtls,
    };
    assert!(!engine.dtls_rekeyed(callee_only, (near, far), (Some(&from_b), Some(&from_b))));
}

/// A call with DTLS-SRTP terminated on both legs, keyed both ways, and what its parties re-offer.
pub(super) struct DtlsBoth {
    pub(super) rig: Rig,
    pub(super) caller: DtlsCertificate,
    pub(super) callee: DtlsCertificate,
    pub(super) addr_a: SocketAddr,
    pub(super) addr_b: SocketAddr,
}

impl DtlsBoth {
    /// A's offer of its transport: `caller`'s certificate, `actpass`, `direction`.
    pub(super) fn caller_sdp(&self, caller: &DtlsCertificate, direction: &str) -> String {
        let sdp = dtls_offerer_sdp(self.addr_a, &caller.fingerprint(), "actpass");
        if direction == "sendrecv" {
            return sdp;
        }
        sdp.replace(
            "a=rtcp-mux\r\n",
            &format!("a=rtcp-mux\r\na={direction}\r\n"),
        )
    }

    /// B's answer of its transport under `callee`'s certificate, `direction`.
    pub(super) fn callee_sdp(&self, callee: &DtlsCertificate, direction: &str) -> String {
        let sdp = dtls_answer_sdp(self.addr_b, 0, "PCMU", callee, sdp::Setup::Active);
        if direction == "sendrecv" {
            return sdp;
        }
        format!("{sdp}a={direction}\r\n")
    }
}

/// Bring up a call terminated by DTLS-SRTP on both legs with no transport directive (the default for
/// a DTLS caller), both handshakes run by real peers.
pub(super) async fn dtls_both(call_id: &'static str) -> DtlsBoth {
    let engine = engine_with_dispatcher();
    let socket_a = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("bind a"),
    );
    let addr_a = socket_a.local_addr().expect("addr a");
    let socket_b = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
            .await
            .expect("bind b"),
    );
    let addr_b = socket_b.local_addr().expect("addr b");
    let (caller, callee) = (
        DtlsCertificate::generate().expect("caller cert"),
        DtlsCertificate::generate().expect("callee cert"),
    );
    let offered = offer_from_a(
        &engine,
        call_id,
        dtls_offerer_sdp(addr_a, &caller.fingerprint(), "actpass"),
        ProfileFlags::default(),
    )
    .await;
    let toward_b = offered
        .fingerprint
        .clone()
        .expect("B is offered a fingerprint");
    let answered = answer_from_b(
        &engine,
        call_id,
        dtls_answer_sdp(addr_b, 0, "PCMU", &callee, sdp::Setup::Active),
        Default::default(),
    )
    .await;
    assert_eq!(
        engine.calls.get(call_id).expect("call").pipeline,
        PipelineKind::DtlsBothMedia
    );
    let toward_a = answered
        .fingerprint
        .clone()
        .expect("A is answered a fingerprint");
    let engine_near = answered.remote_rtp;
    // A answers the engine's handshake as the DTLS server (the engine answered its `actpass`
    // active); B opens its own as the client.
    let (leg_a, leg_b) = tokio::join!(
        peer_dtls_handshake_server(socket_a.clone(), addr_a, engine_near, &caller, &toward_a),
        peer_dtls_handshake(
            socket_b.clone(),
            addr_b,
            offered.remote_rtp,
            &callee,
            &toward_b
        ),
    );
    let mut both = DtlsBoth {
        rig: Rig {
            engine,
            call_id,
            a: Phone::new(socket_a, engine_near, Some(leg_a), 0x0A0A_0A0A),
            b: Phone::new(socket_b, offered.remote_rtp, Some(leg_b), 0x0B0B_0B0B),
            original: PipelineKind::DtlsBothMedia,
            held: PipelineKind::DtlsBothMedia,
            reoffer: None,
        },
        caller,
        callee,
        addr_a,
        addr_b,
    };
    both.rig.reoffer = Some(Reoffer {
        sdp: both.caller_sdp(&both.caller, "sendrecv"),
        profile: ProfileFlags::default(),
        answer: both.callee_sdp(&both.callee, "sendrecv"),
        far_addr: addr_b,
    });
    both
}

/// The rig of [`dtls_both`], for the shared hold and split suites.
pub(super) async fn dtls_both_rig(call_id: &'static str) -> Rig {
    dtls_both(call_id).await.rig
}

// ---- the split ---------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_with_dtls_on_both_legs_is_split_and_restored() {
    // The actor holds both parties' legs from the start, so the split takes the call where it is and
    // each party keeps its own association throughout.
    assert_split_cycle(dtls_both_rig("dtls-both-split").await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_while_a_call_with_dtls_on_both_legs_is_split_keeps_both_associations() {
    let rig = dtls_both_rig("dtls-both-split-reoffer").await;
    let (near, far) = {
        let call = rig.engine.calls.get(rig.call_id).expect("call");
        (call.near.rtp.id, call.far.expect("answered").rtp.id)
    };
    let engine = rig.engine.dtls_bridge();
    assert_reoffer_while_split(rig).await;
    assert!(engine.has_key(near) && engine.has_key(far));
    assert_eq!(engine.session_count(), 2, "no association was replaced");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_split_call_with_dtls_on_both_legs_drains_both_associations() {
    let rig = dtls_both_rig("dtls-both-split-delete").await;
    let dtls = rig.engine.dtls_bridge();
    assert_delete_while_split_drains(rig).await;
    assert_eq!(dtls.session_count(), 0, "both associations are gone");
}

/// Attach a split to `both`, talk through it, re-offer with `caller_direction` from A and
/// `callee_direction` from B, and check that the split, the kind and both associations stay, and that
/// both parties still hear their own channel and decrypt everything.
async fn assert_directional_reoffer_while_split(
    both: &mut DtlsBoth,
    (caller_direction, callee_direction): (&str, &str),
) {
    let (caller_sdp, callee_sdp) = (
        both.caller_sdp(&both.caller, caller_direction),
        both.callee_sdp(&both.callee, callee_direction),
    );
    let rig = &mut both.rig;
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    let reoffer = reoffer_from(
        &rig.engine,
        rig.call_id,
        "a",
        caller_sdp,
        ProfileFlags::default(),
    )
    .await;
    assert!(matches!(reoffer, CmdResult::Ok { .. }), "{reoffer:?}");
    answer_from_b(
        &rig.engine,
        rig.call_id,
        callee_sdp,
        ProfileFlags::default(),
    )
    .await;
    assert_eq!(rig.kind(), PipelineKind::DtlsBothMedia);
    assert_eq!(rig.engine.ws_split_count(), 1, "the split stays");
    assert_eq!(rig.engine.dtls_bridge().session_count(), 2);
    talk(rig, &mut frame, 30, &mut log).await;
    assert_eq!(
        log.0.rejected + log.1.rejected,
        0,
        "every datagram decrypts under the kept associations"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sendonly_reoffer_while_split_keeps_both_associations() {
    let mut both = dtls_both("dtls-both-split-sendonly").await;
    both.rig.warm_up().await;
    let bot = bot().await;
    let attached = both
        .rig
        .engine
        .handle(CLIENT, attach_command(&both.rig, &bot, None))
        .await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    // A puts B on hold (RFC 3264 §8.4) and takes it back; neither certificate changes, so both
    // associations are kept (RFC 8842 §5.5).
    assert_directional_reoffer_while_split(&mut both, ("sendonly", "recvonly")).await;
    assert_directional_reoffer_while_split(&mut both, ("sendrecv", "sendrecv")).await;
    let detached = both
        .rig
        .engine
        .handle(CLIENT, detach_command(&both.rig))
        .await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    let (after_a, after_b) = talk(&mut both.rig, &mut frame, 30, &mut log).await;
    assert!(
        !after_a.media.is_empty() && !after_b.media.is_empty(),
        "both parties hear each other again after the detach"
    );
    assert_eq!(after_a.rejected + after_b.rejected, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rehandshake_of_either_party_while_split_is_refused_and_both_associations_stay() {
    for party in ["a", "b"] {
        let mut both = dtls_both(if party == "a" {
            "dtls-both-split-rekey-a"
        } else {
            "dtls-both-split-rekey-b"
        })
        .await;
        both.rig.warm_up().await;
        let bot = bot().await;
        let attached = both
            .rig
            .engine
            .handle(CLIENT, attach_command(&both.rig, &bot, None))
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        // One party presents a certificate its association never saw (RFC 8842 §3.1: a new
        // association): judged on its own leg, against its own peer.
        let other = DtlsCertificate::generate().expect("another certificate");
        let (caller, callee) = if party == "a" {
            (&other, &both.callee)
        } else {
            (&both.caller, &other)
        };
        let reoffer = reoffer_from(
            &both.rig.engine,
            both.rig.call_id,
            "a",
            both.caller_sdp(caller, "sendrecv"),
            ProfileFlags::default(),
        )
        .await;
        assert!(matches!(reoffer, CmdResult::Ok { .. }), "{reoffer:?}");
        let answer = both
            .rig
            .engine
            .handle(
                CLIENT,
                Command::Answer {
                    call_id: both.rig.call_id.into(),
                    from_tag: "a".into(),
                    to_tag: "b".into(),
                    sdp: both.callee_sdp(callee, "sendrecv"),
                    profile: ProfileFlags::default(),
                    association: None,
                },
            )
            .await;
        match answer {
            CmdResult::Error { reason } => assert!(
                reason.contains("ws-split-renegotiation"),
                "party {party}: {reason}"
            ),
            other => panic!("party {party}: expected the split to refuse, got {other:?}"),
        }
        assert_eq!(both.rig.engine.ws_split_count(), 1);
        assert_eq!(both.rig.engine.dtls_bridge().session_count(), 2);
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        talk(&mut both.rig, &mut frame, 20, &mut log).await;
        assert_eq!(
            log.0.rejected + log.1.rejected,
            0,
            "party {party}: both parties stay on their old associations"
        );
    }
}

// ---- a seat ------------------------------------------------------------------------------------

/// Whether any packet in `heard` carries loud µ-law audio.
fn loud(heard: &Heard) -> bool {
    use siphon_rtp_codec::Decoder as _;
    heard.media.iter().any(|packet| {
        let mut decoder = siphon_rtp_codec::g711::G711::ulaw();
        let mut pcm = vec![0i16; 320];
        let samples = decoder.decode(&packet.payload, &mut pcm).unwrap_or(0);
        siphon_rtp_dsp::EnergyVad::energy(&pcm[..samples]) > 1_000_000
    })
}

/// Seat `tag`'s party of a call with DTLS on both legs in a room with a plain joiner: the seated
/// party keeps its own association on the port it already uses and hears the joiner, the joiner
/// hears it, and the other party's association leaves with its leg.
async fn assert_party_seated(call_id: &'static str, tag: &str) {
    let DtlsBoth { mut rig, .. } = dtls_both(call_id).await;
    rig.warm_up().await;
    let seated = rig
        .engine
        .handle(
            CLIENT,
            Command::ConferenceSeat {
                call_id: call_id.into(),
                from_tag: tag.into(),
                conference_id: "room-both".into(),
                role: siphon_rtp_proto::ConferenceRole::Talker,
                dtmf: siphon_rtp_proto::ConferenceDtmf::Events,
            },
        )
        .await;
    assert!(
        matches!(seated, CmdResult::Ok { .. }),
        "seat {tag}: {seated:?}"
    );
    assert_eq!(rig.kind(), PipelineKind::Seated);
    assert_eq!(
        rig.engine.dtls_bridge().session_count(),
        1,
        "the seated party's association stays, the released party's leaves"
    );
    let (joiner, joiner_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 4)).await;
    let joined = rig
        .engine
        .handle(
            CLIENT,
            Command::ConferenceJoin {
                conference_id: "room-both".into(),
                from_tag: "joiner".into(),
                sdp: sdp_for(joiner_addr, true),
                role: siphon_rtp_proto::ConferenceRole::Talker,
                profile: ProfileFlags::default(),
                dtmf: siphon_rtp_proto::ConferenceDtmf::Events,
            },
        )
        .await;
    let engine_joiner = sdp::parse(&ok_sdp_text(&joined))
        .expect("join answer")
        .remote_rtp;
    let mut joiner_phone = Phone::new(Arc::new(joiner), engine_joiner, None, 0x0C0C_0C0C);
    let seated_phone = if tag == "a" { &mut rig.a } else { &mut rig.b };
    let (mut heard_seated, mut heard_joiner) = (Heard::default(), Heard::default());
    for _ in 0..60 {
        seated_phone.send_frame(LOUD, 0).await;
        joiner_phone.send_frame(LOUD, 0).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        heard_seated.absorb(seated_phone.listen(Duration::from_millis(1)).await);
        heard_joiner.absorb(joiner_phone.listen(Duration::from_millis(1)).await);
        if loud(&heard_seated) && loud(&heard_joiner) {
            break;
        }
    }
    assert!(
        loud(&heard_joiner),
        "the room decrypts {tag} under its own association"
    );
    assert!(
        loud(&heard_seated),
        "{tag} decrypts the mix under its own association"
    );
    assert_eq!(
        heard_seated.rejected,
        0,
        "{tag}: {}",
        heard_seated.describe_rejections()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_caller_of_a_call_with_dtls_on_both_legs_is_seated_with_its_association() {
    assert_party_seated("dtls-both-seat-a", "a").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_callee_of_a_call_with_dtls_on_both_legs_is_seated_with_its_association() {
    assert_party_seated("dtls-both-seat-b", "b").await;
}
