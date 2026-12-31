#![cfg(test)]

//! A call keyed by DTLS-SRTP on both legs, held and released through the per-party model: two
//! associations, one per leg, each judged against its own peer's certificate (RFC 8842 §3.1) and
//! each keying the actor for its own party (RFC 5764 §4.2).
//!
//! [`dtls_both_rig`] brings such a call up with two real DTLS peers on G.711, as either kind
//! ([`Twin`]: the `DtlsBoth` bridge or the `DtlsBothMedia` actor), in the shape the hold and split
//! suites drive: A a DTLS caller (the DTLS server, its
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
    /// A's ICE credentials when A runs ICE: its offer then carries them and its host candidate.
    pub(super) caller_ice: Option<CallerIce>,
    /// The control client's events, registered before the offer as a real client is.
    pub(super) events: ConnectionEvents,
    /// What B answers with, every time: what keeps the call on the kind it was answered as.
    pub(super) answer_profile: ProfileFlags,
}

/// Which of the two kinds a call with DTLS on both legs runs as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Twin {
    /// The crypto bridge between the two associations (`PipelineKind::DtlsBoth`): nothing on the
    /// answer needs the decoded audio.
    Bridge,
    /// The media actor (`PipelineKind::DtlsBothMedia`): every answer asks for beep detection, which
    /// needs the decoded audio and leaves it as it is.
    Media,
}

impl Twin {
    fn kind(self) -> PipelineKind {
        match self {
            Self::Bridge => PipelineKind::DtlsBoth,
            Self::Media => PipelineKind::DtlsBothMedia,
        }
    }

    fn answer_profile(self) -> ProfileFlags {
        ProfileFlags {
            beep_detection: self == Self::Media,
            ..Default::default()
        }
    }
}

/// An ICE caller's own credentials (RFC 8445 §5.3), what it offers and signs its checks with.
#[derive(Clone, Copy)]
pub(super) struct CallerIce {
    pub(super) ufrag: &'static str,
    pub(super) pwd: &'static str,
}

impl DtlsBoth {
    /// A's offer of its transport: `caller`'s certificate, `actpass`, `direction`.
    pub(super) fn caller_sdp(&self, caller: &DtlsCertificate, direction: &str) -> String {
        let mut sdp = dtls_offerer_sdp(self.addr_a, &caller.fingerprint(), "actpass");
        if let Some(ice) = self.caller_ice {
            sdp.push_str(&ice_lines(ice, self.addr_a));
        }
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

/// A caller's ICE attributes: its credentials and its one host candidate, its real transport, so
/// the `c=` line and the candidate agree (no NAT in between).
fn ice_lines(ice: CallerIce, host: SocketAddr) -> String {
    format!(
        "a=ice-ufrag:{}\r\na=ice-pwd:{}\r\n\
         a=candidate:host 1 UDP 2130706431 {} {} typ host\r\na=end-of-candidates\r\n",
        ice.ufrag,
        ice.pwd,
        host.ip(),
        host.port(),
    )
}

/// A nominating check from `socket` to the engine at `to`, signed with the credentials the engine
/// presented in `engine` (RFC 8445 §7.3.1.5), retried until the engine answers it.
async fn nominate(
    socket: &UdpSocket,
    to: SocketAddr,
    engine: &sdp::MediaInfo,
    own: CallerIce,
    transaction: u8,
) {
    let username = format!(
        "{}:{}",
        engine.ice_ufrag.clone().expect("the engine's ice-ufrag"),
        own.ufrag
    );
    let pwd = engine.ice_pwd.clone().expect("the engine's ice-pwd");
    let check = nominating_binding_request(&[transaction; 12], &username, pwd.as_bytes());
    let mut buffer = [0u8; 2048];
    for _ in 0..20 {
        socket.send_to(&check, to).await.expect("send check");
        let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
        while let Ok(Ok((len, _))) =
            tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await
        {
            if siphon_rtp_stun::parse(&buffer[..len])
                .is_ok_and(|response| response.message_type == siphon_rtp_stun::BINDING_SUCCESS)
            {
                return;
            }
        }
    }
    panic!("the engine never answered the connectivity check");
}

/// Bring up a call terminated by DTLS-SRTP on both legs with no transport directive (the default for
/// a DTLS caller), as `twin`, both handshakes run by real peers.
pub(super) async fn dtls_both(call_id: &'static str, twin: Twin) -> DtlsBoth {
    dtls_both_with(call_id, twin, None).await
}

/// [`dtls_both`], with A running ICE under `caller_ice` when given: A's check is answered before
/// either handshake starts.
pub(super) async fn dtls_both_with(
    call_id: &'static str,
    twin: Twin,
    caller_ice: Option<CallerIce>,
) -> DtlsBoth {
    dtls_both_on(engine_with_dispatcher(), call_id, twin, caller_ice).await
}

/// [`dtls_both_with`] on an engine already running the redirect dispatcher
/// ([`engine_with_dispatcher_of`]).
pub(super) async fn dtls_both_on(
    engine: Engine<UdpLoopbackDatapath>,
    call_id: &'static str,
    twin: Twin,
    caller_ice: Option<CallerIce>,
) -> DtlsBoth {
    dtls_both_on_keyed(engine, call_id, twin, caller_ice, true)
        .await
        .0
}

/// The handshake B has not run yet, from a call built with [`dtls_both_on_keyed`] and `key_b` false.
pub(super) struct PendingKey {
    engine_far: SocketAddr,
    toward_b: sdp::Fingerprint,
}

impl DtlsBoth {
    /// Run B's handshake now: the browser that connected late. B's phone is keyed afterwards.
    pub(super) async fn key_b(&mut self, pending: PendingKey) {
        let leg = peer_dtls_handshake(
            self.rig.b.socket.clone(),
            self.addr_b,
            pending.engine_far,
            &self.callee,
            &pending.toward_b,
        )
        .await;
        self.rig.b.leg = Some(leg);
    }
}

/// [`dtls_both_on`], with B's handshake left to [`DtlsBoth::key_b`] when `key_b` is false: B has
/// not connected yet (the engine waits for its ClientHello as the DTLS server).
pub(super) async fn dtls_both_on_keyed(
    engine: Engine<UdpLoopbackDatapath>,
    call_id: &'static str,
    twin: Twin,
    caller_ice: Option<CallerIce>,
    key_b: bool,
) -> (DtlsBoth, PendingKey) {
    let events = engine.register_client(CLIENT);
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
    let mut offer = dtls_offerer_sdp(addr_a, &caller.fingerprint(), "actpass");
    if let Some(ice) = caller_ice {
        offer.push_str(&ice_lines(ice, addr_a));
    }
    let offered = offer_from_a(&engine, call_id, offer, ProfileFlags::default()).await;
    let toward_b = offered
        .fingerprint
        .clone()
        .expect("B is offered a fingerprint");
    let answered = answer_from_b(
        &engine,
        call_id,
        dtls_answer_sdp(addr_b, 0, "PCMU", &callee, sdp::Setup::Active),
        twin.answer_profile(),
    )
    .await;
    assert_eq!(
        engine.calls.get(call_id).expect("call").pipeline,
        twin.kind()
    );
    let toward_a = answered
        .fingerprint
        .clone()
        .expect("A is answered a fingerprint");
    let engine_near = answered.remote_rtp;
    if let Some(ice) = caller_ice {
        nominate(&socket_a, engine_near, &answered, ice, 1).await;
    }
    // A answers the engine's handshake as the DTLS server (the engine answered its `actpass`
    // active); B opens its own as the client.
    let (leg_a, leg_b) = {
        let handshake_a =
            peer_dtls_handshake_server(socket_a.clone(), addr_a, engine_near, &caller, &toward_a);
        let handshake_b = peer_dtls_handshake(
            socket_b.clone(),
            addr_b,
            offered.remote_rtp,
            &callee,
            &toward_b,
        );
        if key_b {
            let (leg_a, leg_b) = tokio::join!(handshake_a, handshake_b);
            (leg_a, Some(leg_b))
        } else {
            (handshake_a.await, None)
        }
    };
    let mut both = DtlsBoth {
        rig: Rig {
            engine,
            call_id,
            a: Phone::new(socket_a, engine_near, Some(leg_a), 0x0A0A_0A0A),
            b: Phone::new(socket_b, offered.remote_rtp, leg_b, 0x0B0B_0B0B),
            original: twin.kind(),
            held: PipelineKind::DtlsBothMedia,
            reoffer: None,
        },
        caller,
        callee,
        addr_a,
        addr_b,
        caller_ice,
        events,
        answer_profile: twin.answer_profile(),
    };
    both.rig.reoffer = Some(Reoffer {
        sdp: both.caller_sdp(&both.caller, "sendrecv"),
        profile: ProfileFlags::default(),
        answer: both.callee_sdp(&both.callee, "sendrecv"),
        far_addr: addr_b,
        answer_profile: twin.answer_profile(),
    });
    let pending = PendingKey {
        engine_far: offered.remote_rtp,
        toward_b,
    };
    (both, pending)
}

/// The rig of [`dtls_both`], for the shared hold and split suites.
pub(super) async fn dtls_both_rig(call_id: &'static str, twin: Twin) -> Rig {
    dtls_both(call_id, twin).await.rig
}

// ---- the split ---------------------------------------------------------------------------------

async fn a_call_with_dtls_on_both_legs_is_split_and_restored(twin: Twin) {
    // The actor holds both parties' legs from the start, so the split takes the call where it is and
    // each party keeps its own association throughout.
    assert_split_cycle(dtls_both_rig("dtls-both-split", twin).await).await;
}

async fn a_reoffer_while_a_call_with_dtls_on_both_legs_is_split_keeps_both_associations(
    twin: Twin,
) {
    let rig = dtls_both_rig("dtls-both-split-reoffer", twin).await;
    let (near, far) = {
        let call = rig.engine.calls.get(rig.call_id).expect("call");
        (call.near.rtp.id, call.far.expect("answered").rtp.id)
    };
    let engine = rig.engine.dtls_bridge();
    assert_reoffer_while_split(rig).await;
    assert!(engine.has_key(near) && engine.has_key(far));
    assert_eq!(engine.session_count(), 2, "no association was replaced");
}

async fn deleting_a_split_call_with_dtls_on_both_legs_drains_both_associations(twin: Twin) {
    let rig = dtls_both_rig("dtls-both-split-delete", twin).await;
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
    let answer_profile = both.answer_profile.clone();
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
    answer_from_b(&rig.engine, rig.call_id, callee_sdp, answer_profile).await;
    // A split holds the call on the actor, whichever kind it started as.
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

async fn a_sendonly_reoffer_while_split_keeps_both_associations(twin: Twin) {
    let mut both = dtls_both("dtls-both-split-sendonly", twin).await;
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

async fn a_rehandshake_of_either_party_while_split_is_refused_and_both_associations_stay(
    twin: Twin,
) {
    for party in ["a", "b"] {
        let mut both = dtls_both(
            if party == "a" {
                "dtls-both-split-rekey-a"
            } else {
                "dtls-both-split-rekey-b"
            },
            twin,
        )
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
                    profile: both.answer_profile.clone(),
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

async fn an_ice_restart_on_the_callers_leg_while_split_keeps_both_associations(twin: Twin) {
    // A restarts ICE on its re-offer (RFC 8445 §9: a new ufrag and pwd) while the call is split. The
    // DTLS associations are not tied to the ICE session (RFC 8842 §5.5), so both are kept, the split
    // stays, and A's checks against the engine's new credentials are answered.
    let mut both = dtls_both_with(
        "dtls-both-split-ice-restart",
        twin,
        Some(CallerIce {
            ufrag: "AAAA",
            pwd: "aaaaaaaaaaaaaaaaaaaaaaaa",
        }),
    )
    .await;
    both.rig.warm_up().await;
    let (near, far) = {
        let call = both.rig.engine.calls.get(both.rig.call_id).expect("call");
        (call.near.rtp.id, call.far.expect("answered").rtp.id)
    };
    let before = both
        .rig
        .engine
        .calls
        .get(both.rig.call_id)
        .and_then(|call| call.ice.clone())
        .expect("the engine runs ICE toward A");
    let bot = bot().await;
    let attached = both
        .rig
        .engine
        .handle(CLIENT, attach_command(&both.rig, &bot, None))
        .await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");

    let restarted = CallerIce {
        ufrag: "CCCC",
        pwd: "cccccccccccccccccccccccc",
    };
    both.caller_ice = Some(restarted);
    let reoffer = reoffer_from(
        &both.rig.engine,
        both.rig.call_id,
        "a",
        both.caller_sdp(&both.caller, "sendrecv"),
        ProfileFlags::default(),
    )
    .await;
    assert!(matches!(reoffer, CmdResult::Ok { .. }), "{reoffer:?}");
    let answered = answer_from_b(
        &both.rig.engine,
        both.rig.call_id,
        both.callee_sdp(&both.callee, "sendrecv"),
        both.answer_profile.clone(),
    )
    .await;
    assert_ne!(
        answered.ice_ufrag.as_deref(),
        Some(before.ufrag.as_str()),
        "the engine answers the restart with new credentials"
    );
    assert_eq!(both.rig.kind(), PipelineKind::DtlsBothMedia);
    assert_eq!(both.rig.engine.ws_split_count(), 1, "the split stays");
    let dtls = both.rig.engine.dtls_bridge();
    assert_eq!(dtls.session_count(), 2, "no association was replaced");
    assert!(dtls.has_key(near) && dtls.has_key(far));
    nominate(
        &both.rig.a.socket,
        answered.remote_rtp,
        &answered,
        restarted,
        3,
    )
    .await;

    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    let (split_a, split_b) = talk(&mut both.rig, &mut frame, 30, &mut log).await;
    assert!(
        !split_a.media.is_empty() && !split_b.media.is_empty(),
        "both parties hear the split after the restart"
    );
    let detached = both
        .rig
        .engine
        .handle(CLIENT, detach_command(&both.rig))
        .await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    let (after_a, after_b) = talk(&mut both.rig, &mut frame, 30, &mut log).await;
    assert!(
        !after_a.media.is_empty() && !after_b.media.is_empty(),
        "both parties hear each other again after the detach"
    );
    assert_eq!(
        log.0.rejected + log.1.rejected,
        0,
        "every datagram decrypts under the kept associations"
    );
}

// ---- a prompt while held -----------------------------------------------------------------------

/// A prompt played toward `target` while a call with DTLS on both legs is held reaches that party
/// alone, under its own association: the other party keeps hearing only the target's voice, and
/// each hears one stream (one SSRC, contiguous sequence) before, during and after it.
async fn assert_prompt_reaches_only(target: &str, call_id: &'static str, twin: Twin) {
    let DtlsBoth {
        mut rig,
        mut events,
        ..
    } = dtls_both(call_id, twin).await;
    rig.warm_up().await;
    let (mut at_a, mut at_b) = rig.run(6, LOUD, None).await;
    rig.hold().await.expect("held");
    let (held_a, held_b) = rig.run(4, LOUD, None).await;
    at_a.absorb(held_a);
    at_b.absorb(held_b);
    let played = rig
        .engine
        .handle(
            CLIENT,
            Command::PlayMedia {
                call_id: rig.call_id.into(),
                from_tag: target.into(),
                source: siphon_rtp_proto::PlayMediaSource::Tone {
                    tone: "ringback_eu".into(),
                },
                repeat_times: None,
                start_pos_ms: None,
                duration_ms: Some(400),
                overlay: false,
                gain_decibels: None,
                to_tag: None,
            },
        )
        .await;
    assert!(
        matches!(played, CmdResult::Ok { .. }),
        "a prompt starts on a held call: {played:?}"
    );
    let (prompt_a, prompt_b) = rig.run(30, LOUD, None).await;
    let (to_target, to_other) = if target == "a" {
        (&prompt_a, &prompt_b)
    } else {
        (&prompt_b, &prompt_a)
    };
    let prompted = |heard: &Heard| {
        heard
            .media
            .iter()
            .any(|packet| packet.payload.iter().any(|byte| *byte != LOUD))
    };
    assert!(prompted(to_target), "{target} hears the prompt");
    assert!(
        !to_other.media.is_empty(),
        "the other party is still served"
    );
    assert!(
        !prompted(to_other),
        "the prompt toward {target} does not reach the other party"
    );
    at_a.absorb(prompt_a);
    at_b.absorb(prompt_b);
    let mut finished = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while let Ok(Ok(event)) = tokio::time::timeout_at(deadline, events.recv_async()).await {
        if matches!(event, Event::PlayFinished { .. }) {
            finished = true;
            break;
        }
    }
    assert!(finished, "the prompt reports it finished");
    rig.release().await;
    let (after_a, after_b) = rig.run(10, LOUD, None).await;
    at_a.absorb(after_a);
    at_b.absorb(after_b);
    // The actor decodes from the start and sends under its own SSRC (RFC 3550 §8.1), not the other
    // party's: one unbroken stream under whichever SSRC each party first heard.
    let first = |heard: &Heard| heard.media.first().expect("heard media").ssrc;
    assert_one_stream(&at_a, first(&at_a), "A hears one stream through the prompt");
    assert_one_stream(&at_b, first(&at_b), "B hears one stream through the prompt");
}

async fn a_prompt_plays_to_the_caller_alone_of_a_held_call_with_dtls_on_both_legs(twin: Twin) {
    assert_prompt_reaches_only("a", "dtls-both-prompt-a", twin).await;
}

async fn a_prompt_plays_to_the_callee_alone_of_a_held_call_with_dtls_on_both_legs(twin: Twin) {
    assert_prompt_reaches_only("b", "dtls-both-prompt-b", twin).await;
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
async fn assert_party_seated(call_id: &'static str, tag: &str, twin: Twin) {
    let DtlsBoth { mut rig, .. } = dtls_both(call_id, twin).await;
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

async fn the_caller_of_a_call_with_dtls_on_both_legs_is_seated_with_its_association(twin: Twin) {
    assert_party_seated("dtls-both-seat-a", "a", twin).await;
}

async fn the_callee_of_a_call_with_dtls_on_both_legs_is_seated_with_its_association(twin: Twin) {
    assert_party_seated("dtls-both-seat-b", "b", twin).await;
}

// ---- a hold of the bridge ----------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_between_two_dtls_associations_is_held_and_released_on_one_stream_under_its_own_keys(
) {
    // Both legs move into the actor whole and back: each party keeps one stream (same SSRC, a
    // contiguous sequence) and every datagram decrypts under its own handshake's context, so no
    // rollover counter slipped and no index was sent twice (RFC 3711 §3.3.1).
    assert_hold_cycle(dtls_both_rig("dtls-both-hold", Twin::Bridge).await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_while_a_bridge_between_two_dtls_associations_is_held_keeps_both_associations() {
    let rig = dtls_both_rig("dtls-both-hold-reoffer", Twin::Bridge).await;
    let dtls = rig.engine.dtls_bridge();
    assert_reoffer_while_held(rig).await;
    assert_eq!(dtls.session_count(), 2, "no association was replaced");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_held_bridge_between_two_dtls_associations_drains_both() {
    assert_delete_while_held_drains(dtls_both_rig("dtls-both-hold-delete", Twin::Bridge).await)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hold_and_release_is_no_switch_between_the_bridge_and_the_media_twin() {
    // A hold puts the call on the media twin by the hold, not by a renegotiation: a re-offer after
    // the release is answered on the bridge again, with both associations kept (RFC 8842 §5.5), and
    // is not refused as a switch between the two (secure-dtls-both-renegotiation-unsupported).
    let mut rig = dtls_both_rig("dtls-both-hold-no-switch", Twin::Bridge).await;
    rig.warm_up().await;
    rig.hold().await.expect("held");
    assert_eq!(rig.kind(), PipelineKind::DtlsBothMedia);
    rig.run(4, LOUD, None).await;
    rig.release().await;
    assert_eq!(rig.kind(), PipelineKind::DtlsBoth);
    rig.reoffer().await;
    assert_eq!(
        rig.kind(),
        PipelineKind::DtlsBoth,
        "the re-offer stays on the bridge"
    );
    assert_eq!(rig.engine.dtls_bridge().session_count(), 2);
    let (heard_a, heard_b) = rig.run(10, LOUD, None).await;
    assert!(!heard_a.media.is_empty() && !heard_b.media.is_empty());
    assert_eq!(heard_a.rejected + heard_b.rejected, 0);
}

// ---- every scenario on both kinds ------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_with_dtls_on_both_legs_is_split_and_restored_on_the_bridge() {
    a_call_with_dtls_on_both_legs_is_split_and_restored(Twin::Bridge).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_with_dtls_on_both_legs_is_split_and_restored_on_the_media_twin() {
    a_call_with_dtls_on_both_legs_is_split_and_restored(Twin::Media).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_while_a_call_with_dtls_on_both_legs_is_split_keeps_both_associations_on_the_bridge(
) {
    a_reoffer_while_a_call_with_dtls_on_both_legs_is_split_keeps_both_associations(Twin::Bridge)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_while_a_call_with_dtls_on_both_legs_is_split_keeps_both_associations_on_the_media_twin(
) {
    a_reoffer_while_a_call_with_dtls_on_both_legs_is_split_keeps_both_associations(Twin::Media)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_split_call_with_dtls_on_both_legs_drains_both_associations_on_the_bridge() {
    deleting_a_split_call_with_dtls_on_both_legs_drains_both_associations(Twin::Bridge).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_split_call_with_dtls_on_both_legs_drains_both_associations_on_the_media_twin() {
    deleting_a_split_call_with_dtls_on_both_legs_drains_both_associations(Twin::Media).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sendonly_reoffer_while_split_keeps_both_associations_on_the_bridge() {
    a_sendonly_reoffer_while_split_keeps_both_associations(Twin::Bridge).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sendonly_reoffer_while_split_keeps_both_associations_on_the_media_twin() {
    a_sendonly_reoffer_while_split_keeps_both_associations(Twin::Media).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rehandshake_of_either_party_while_split_is_refused_and_both_associations_stay_on_the_bridge(
) {
    a_rehandshake_of_either_party_while_split_is_refused_and_both_associations_stay(Twin::Bridge)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rehandshake_of_either_party_while_split_is_refused_and_both_associations_stay_on_the_media_twin(
) {
    a_rehandshake_of_either_party_while_split_is_refused_and_both_associations_stay(Twin::Media)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ice_restart_on_the_callers_leg_while_split_keeps_both_associations_on_the_bridge() {
    an_ice_restart_on_the_callers_leg_while_split_keeps_both_associations(Twin::Bridge).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ice_restart_on_the_callers_leg_while_split_keeps_both_associations_on_the_media_twin() {
    an_ice_restart_on_the_callers_leg_while_split_keeps_both_associations(Twin::Media).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prompt_plays_to_the_caller_alone_of_a_held_call_with_dtls_on_both_legs_on_the_bridge() {
    a_prompt_plays_to_the_caller_alone_of_a_held_call_with_dtls_on_both_legs(Twin::Bridge).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prompt_plays_to_the_caller_alone_of_a_held_call_with_dtls_on_both_legs_on_the_media_twin(
) {
    a_prompt_plays_to_the_caller_alone_of_a_held_call_with_dtls_on_both_legs(Twin::Media).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prompt_plays_to_the_callee_alone_of_a_held_call_with_dtls_on_both_legs_on_the_bridge() {
    a_prompt_plays_to_the_callee_alone_of_a_held_call_with_dtls_on_both_legs(Twin::Bridge).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prompt_plays_to_the_callee_alone_of_a_held_call_with_dtls_on_both_legs_on_the_media_twin(
) {
    a_prompt_plays_to_the_callee_alone_of_a_held_call_with_dtls_on_both_legs(Twin::Media).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_caller_of_a_call_with_dtls_on_both_legs_is_seated_with_its_association_on_the_bridge()
{
    the_caller_of_a_call_with_dtls_on_both_legs_is_seated_with_its_association(Twin::Bridge).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_caller_of_a_call_with_dtls_on_both_legs_is_seated_with_its_association_on_the_media_twin(
) {
    the_caller_of_a_call_with_dtls_on_both_legs_is_seated_with_its_association(Twin::Media).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_callee_of_a_call_with_dtls_on_both_legs_is_seated_with_its_association_on_the_bridge()
{
    the_callee_of_a_call_with_dtls_on_both_legs_is_seated_with_its_association(Twin::Bridge).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_callee_of_a_call_with_dtls_on_both_legs_is_seated_with_its_association_on_the_media_twin(
) {
    the_callee_of_a_call_with_dtls_on_both_legs_is_seated_with_its_association(Twin::Media).await;
}
