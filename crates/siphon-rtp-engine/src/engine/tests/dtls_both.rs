#![cfg(test)]

//! Two WebRTC endpoints (libwebrtc-shaped: `UDP/TLS/RTP/SAVPF`, `a=rtcp-mux`, one Opus m-line in a
//! BUNDLE group, `actpass` offer) calling each other through the engine: DTLS-SRTP terminated on
//! **both** legs, on the crypto bridge between the two associations (`PipelineKind::DtlsBoth`) and on
//! its transcode twin (`PipelineKind::DtlsBothMedia`), each test run on both. The engine is the DTLS
//! peer of each party, under
//! its own certificate (RFC 8842 allows one certificate on both legs), authenticates each handshake
//! against that party's own fingerprint (RFC 5763 §5) and re-encrypts media between the two
//! associations (RFC 3711); neither party's fingerprint is ever presented to the other.
//!
//! Both parties are real, independent DTLS peers: each runs its own handshake against the engine
//! and keys its own `SecureLeg` from it, so a packet only crosses when the engine keyed each leg
//! the way its SDP said.

use super::dtls_sdes_transcrypt::on_big_stack;
use super::x3_hand_over::inject_session;
use super::*;
use crate::srtp_bridge::run_redirect_dispatcher;
use siphon_rtp_codec::factory::encoder_for;
use siphon_rtp_dtls::{DtlsCertificate, DtlsRole};
use siphon_rtp_li::PayloadDirection;
use std::net::Ipv6Addr;

mod identity;
mod nat;

const OPUS: u8 = 111;
const CALLER_SSRC: u32 = 0x0A0A_0A0A;
const CALLEE_SSRC: u32 = 0x0B0B_0B0B;

fn opus() -> CodecSpec {
    CodecSpec::new(OPUS, "opus", 48_000, 2, 20)
}

/// A party's ICE credentials, when it runs ICE.
#[derive(Clone, Copy)]
struct Ice {
    ufrag: &'static str,
    pwd: &'static str,
}

const CALLER_ICE: Ice = Ice {
    ufrag: "AAAA",
    pwd: "aaaaaaaaaaaaaaaaaaaaaaaa",
};
const CALLEE_ICE: Ice = Ice {
    ufrag: "BBBB",
    pwd: "bbbbbbbbbbbbbbbbbbbbbbbb",
};

/// What a libwebrtc endpoint offers or answers for an audio-only call: one Opus m-line in a BUNDLE
/// group, multiplexed RTCP, its own certificate fingerprint and `a=setup`, and its ICE credentials
/// and host candidate when it runs ICE.
fn webrtc_sdp(
    address: SocketAddr,
    certificate: &DtlsCertificate,
    setup: &str,
    ice: Option<Ice>,
    direction: &str,
) -> String {
    let family = if address.is_ipv6() { "IP6" } else { "IP4" };
    let fingerprint = certificate.fingerprint();
    let hex = fingerprint
        .bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let ice_lines = ice.map_or_else(String::new, |ice| {
        format!(
            "a=ice-ufrag:{}\r\na=ice-pwd:{}\r\na=ice-options:trickle\r\n\
             a=candidate:1 1 udp 2122260223 {} {} typ host\r\n",
            ice.ufrag,
            ice.pwd,
            address.ip(),
            address.port(),
        )
    });
    format!(
        "v=0\r\no=- 4611731400430051336 2 IN {family} {ip}\r\ns=-\r\nt=0 0\r\n\
         a=group:BUNDLE 0\r\na=extmap-allow-mixed\r\na=msid-semantic: WMS\r\n\
         m=audio {port} UDP/TLS/RTP/SAVPF {OPUS}\r\nc=IN {family} {ip}\r\n\
         a=rtcp:9 IN IP4 0.0.0.0\r\n{ice_lines}a=fingerprint:{hash} {hex}\r\n{setup_line}\
         a=mid:0\r\na={direction}\r\na=rtcp-mux\r\na=rtpmap:{OPUS} opus/48000/2\r\n\
         a=rtcp-fb:{OPUS} transport-cc\r\na=fmtp:{OPUS} minptime=10;useinbandfec=1\r\n",
        ip = address.ip(),
        port = address.port(),
        hash = fingerprint.hash_function,
        // `none` leaves `a=setup` out, for the RFC 4145 §4.1 default.
        setup_line = if setup == "none" {
            String::new()
        } else {
            format!("a=setup:{setup}\r\n")
        },
    )
}

/// One WebRTC endpoint: its socket, certificate and, once it has handshaken, its own keyed leg.
struct Party {
    socket: Arc<UdpSocket>,
    address: SocketAddr,
    certificate: DtlsCertificate,
    leg: Option<SecureLeg>,
    /// The next RTP sequence number this party sends: one stream for the whole call, as an SRTP
    /// sender never reuses an index under one key (RFC 3711 §3.3.1).
    sequence: u16,
}

impl Party {
    async fn bind(ip: IpAddr) -> Self {
        let socket = Arc::new(UdpSocket::bind((ip, 0)).await.expect("bind a party"));
        let address = socket.local_addr().expect("party address");
        Self {
            socket,
            address,
            certificate: DtlsCertificate::generate().expect("party certificate"),
            leg: None,
            sequence: 0,
        }
    }

    /// The next Opus packet of this party's stream, sealed under its own keys: `(plain, sealed)`.
    fn next_sealed(
        &mut self,
        encoder: &mut Box<dyn siphon_rtp_codec::Encoder>,
        ssrc: u32,
    ) -> (Vec<u8>, Vec<u8>) {
        let packet = opus_packet(encoder, self.sequence, ssrc);
        self.sequence = self.sequence.wrapping_add(1);
        let mut sealed = Vec::new();
        self.leg
            .as_mut()
            .expect("the sender handshook")
            .protect(&packet, &mut sealed)
            .expect("the sender seals");
        (packet, sealed)
    }

    fn fingerprint(&self) -> sdp::Fingerprint {
        let own = self.certificate.fingerprint();
        sdp::Fingerprint {
            hash_function: own.hash_function,
            bytes: own.bytes,
        }
    }
}

/// How the call is built.
#[derive(Clone)]
struct Shape {
    call_id: &'static str,
    caller_ip: IpAddr,
    callee_ip: IpAddr,
    /// What the callee answers the engine's `actpass` with: `active`, `passive`, or `none` for no
    /// `a=setup` at all (passive by the RFC 4145 §4.1 default).
    callee_setup: &'static str,
    /// Both parties run ICE, and the offer asks for ICE (`ice: force`) toward the callee.
    ice: bool,
    /// Each ICE party sits behind a NAT: its SDP names an address nothing answers on (`c=` and a
    /// srflx candidate, RFC 5737), while its checks, records and media come from its host candidate.
    nat: bool,
    answer_profile: ProfileFlags,
    twin: Twin,
}

/// Which of the two kinds carries the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Twin {
    /// The crypto bridge between the two associations (`PipelineKind::DtlsBoth`): nothing on the
    /// answer needs the decoded audio.
    Bridge,
    /// The media actor (`PipelineKind::DtlsBothMedia`): every answer asks for noise suppression,
    /// which needs the decoded audio.
    Media,
}

impl Twin {
    fn kind(self) -> PipelineKind {
        match self {
            Self::Bridge => PipelineKind::DtlsBoth,
            Self::Media => PipelineKind::DtlsBothMedia,
        }
    }
}

impl Shape {
    fn new(call_id: &'static str, twin: Twin) -> Self {
        Self {
            call_id,
            caller_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            callee_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)),
            callee_setup: "active",
            ice: false,
            nat: false,
            answer_profile: ProfileFlags::default(),
            twin,
        }
    }

    /// The profile of every answer on the call, so a renegotiation stays on the same twin.
    fn answer_profile(&self) -> ProfileFlags {
        ProfileFlags {
            noise_suppression: self.twin == Twin::Media || self.answer_profile.noise_suppression,
            ..self.answer_profile.clone()
        }
    }
}

struct Rig {
    engine: Engine<UdpLoopbackDatapath>,
    /// The control client's events, registered before the call exists.
    events: flume::Receiver<Event>,
    shape: Shape,
    caller: Party,
    callee: Party,
    offered_to_b: sdp::MediaInfo,
    answered_to_a: sdp::MediaInfo,
}

/// The offer profile: nothing about the far leg's transport or DTLS (the terminate-by-default case),
/// plus the callee's family when it differs from the caller's and ICE when the shape runs it.
fn offer_profile(shape: &Shape) -> ProfileFlags {
    ProfileFlags {
        address_family: (shape.caller_ip.is_ipv6() != shape.callee_ip.is_ipv6()).then(|| {
            if shape.callee_ip.is_ipv6() {
                "IP6".to_string()
            } else {
                "IP4".to_string()
            }
        }),
        ice: shape.ice.then(|| "force".to_string()),
        ..Default::default()
    }
}

/// What `party` signals for the call: its own address, or behind a NAT the `signalled` one.
fn party_sdp(
    shape: &Shape,
    party: &Party,
    signalled: &str,
    setup: &str,
    ice: Option<Ice>,
) -> String {
    if shape.nat {
        nat::natted_webrtc_sdp(party, signalled, setup, ice)
    } else {
        webrtc_sdp(party.address, &party.certificate, setup, ice, "sendrecv")
    }
}

/// Offer and answer the call, without running either handshake.
async fn rig(shape: Shape) -> Rig {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let events = engine.register_client(CLIENT);
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let caller = Party::bind(shape.caller_ip).await;
    let callee = Party::bind(shape.callee_ip).await;
    let offered_to_b = offer_from_a(
        &engine,
        shape.call_id,
        party_sdp(
            &shape,
            &caller,
            nat::CALLER_SIGNALLED,
            "actpass",
            shape.ice.then_some(CALLER_ICE),
        ),
        offer_profile(&shape),
    )
    .await;
    let answered_to_a = answer_from_b(
        &engine,
        shape.call_id,
        party_sdp(
            &shape,
            &callee,
            nat::CALLEE_SIGNALLED,
            shape.callee_setup,
            shape.ice.then_some(CALLEE_ICE),
        ),
        shape.answer_profile(),
    )
    .await;
    Rig {
        engine,
        events,
        shape,
        caller,
        callee,
        offered_to_b,
        answered_to_a,
    }
}

/// A nominating connectivity check from `socket` to the engine address `to`, signed with the
/// engine's advertised credentials (RFC 8445 §7.3.1.5): what an ICE peer sends before the engine
/// (ICE-lite) releases anything toward it.
async fn nominate(
    socket: &UdpSocket,
    to: SocketAddr,
    engine: &sdp::MediaInfo,
    own_ufrag: &str,
    transaction: u8,
) {
    let username = format!(
        "{}:{own_ufrag}",
        engine.ice_ufrag.clone().expect("the engine's ice-ufrag")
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
            if let Ok(response) = siphon_rtp_stun::parse(&buffer[..len]) {
                if response.message_type == siphon_rtp_stun::BINDING_SUCCESS {
                    return;
                }
            }
        }
    }
    panic!("the engine never answered the connectivity check");
}

/// What `socket` receives that is RTP (not RTCP, a DTLS record or a STUN message), within `wait`.
async fn receive_media(socket: &UdpSocket, wait: Duration) -> Option<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + wait;
    let mut buffer = [0u8; 2048];
    loop {
        let (len, _) = tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer))
            .await
            .ok()?
            .ok()?;
        // RFC 7983 §7: 128..=191 is RTP/RTCP; RFC 5761 §4: RTCP packet types 192..=223.
        if (128..=191).contains(&buffer[0]) && len > 1 && !(192..=223).contains(&buffer[1]) {
            return Some(buffer[..len].to_vec());
        }
    }
}

/// An Opus RTP packet: one 20 ms frame of a 440 Hz tone, sequence `sequence`, sender `ssrc`.
fn opus_packet(
    encoder: &mut Box<dyn siphon_rtp_codec::Encoder>,
    sequence: u16,
    ssrc: u32,
) -> Vec<u8> {
    let frame = encoder.frame_samples();
    let tone: Vec<i16> = (0..frame)
        .map(|index| {
            let time = (usize::from(sequence) * frame + index) as f64 / 48_000.0;
            (8000.0 * (2.0 * std::f64::consts::PI * 440.0 * time).sin()) as i16
        })
        .collect();
    let mut payload = [0u8; 512];
    let written = encoder.encode(&tone, &mut payload).expect("encode opus");
    let mut packet = vec![0x80, OPUS];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&(u32::from(sequence) * 960).to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(&payload[..written]);
    packet
}

/// `from` sends Opus toward the engine at `toward`, sealed under its own handshake's keys; the first
/// packet `to` receives, opened under `to`'s own keys. Paced like a live stream, so the actor's
/// playout has frames to emit. `None` when nothing reached `to` within `frames` frames.
async fn opus_across(
    from: &mut Party,
    toward: SocketAddr,
    to: &mut Party,
    ssrc: u32,
    frames: u16,
) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    let mut encoder = encoder_for(&opus()).expect("opus encoder");
    let mut sent = Vec::new();
    for _ in 0..frames {
        let (packet, sealed) = from.next_sealed(&mut encoder, ssrc);
        from.socket
            .send_to(&sealed, toward)
            .await
            .expect("send media");
        sent.push(packet.clone());
        if let Some(datagram) = receive_media(&to.socket, Duration::from_millis(30)).await {
            assert!(
                !sent.contains(&datagram),
                "the receiver is never handed plaintext"
            );
            assert_ne!(datagram, sealed, "nor the sender's own ciphertext");
            let mut opened = Vec::new();
            to.leg
                .as_mut()
                .expect("the receiver handshook")
                .unprotect(&datagram, &mut opened)
                .expect("the receiver opens it under its own handshake's keys");
            return Some((opened, sent));
        }
    }
    None
}

impl Rig {
    fn call_id(&self) -> &'static str {
        self.shape.call_id
    }

    /// The kind the call should be on.
    fn expected(&self) -> PipelineKind {
        self.shape.twin.kind()
    }

    fn kind(&self) -> PipelineKind {
        self.engine
            .calls
            .get(self.call_id())
            .expect("call")
            .pipeline
    }

    fn endpoints(&self) -> (EndpointId, EndpointId) {
        let call = self.engine.calls.get(self.call_id()).expect("call");
        (call.near.rtp.id, call.far.expect("far").rtp.id)
    }

    /// The engine's address toward A (A's answer) and toward B (B's offer).
    fn engine_near(&self) -> SocketAddr {
        self.answered_to_a.remote_rtp
    }

    fn engine_far(&self) -> SocketAddr {
        self.offered_to_b.remote_rtp
    }

    async fn wait_keyed(&self, endpoint: EndpointId) {
        for _ in 0..500 {
            if self.engine.dtls_bridge().has_key(endpoint) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the engine never keyed its side of the handshake");
    }

    /// The caller's handshake. The engine answered A's `actpass` with `active` (RFC 5763 §5), so A
    /// is the DTLS server.
    async fn handshake_caller(&mut self) {
        if self.shape.ice {
            nominate(
                &self.caller.socket,
                self.engine_near(),
                &self.answered_to_a,
                CALLER_ICE.ufrag,
                1,
            )
            .await;
        }
        let engine_fingerprint = self
            .answered_to_a
            .fingerprint
            .clone()
            .expect("the engine's fingerprint toward A");
        let leg = drive_peer_dtls(
            self.caller.socket.clone(),
            self.engine_near(),
            &self.caller.certificate,
            &engine_fingerprint,
            DtlsRole::Server,
            true,
        )
        .await;
        self.caller.leg = Some(leg);
        let (near, _) = self.endpoints();
        self.wait_keyed(near).await;
    }

    /// The callee's handshake, in the role its own `a=setup` answer took.
    async fn handshake_callee(&mut self) {
        if self.shape.ice {
            nominate(
                &self.callee.socket,
                self.engine_far(),
                &self.offered_to_b,
                CALLEE_ICE.ufrag,
                2,
            )
            .await;
        }
        let engine_fingerprint = self
            .offered_to_b
            .fingerprint
            .clone()
            .expect("the engine's fingerprint toward B");
        let role = if self.shape.callee_setup == "active" {
            DtlsRole::Client
        } else {
            DtlsRole::Server
        };
        let leg = drive_peer_dtls(
            self.callee.socket.clone(),
            self.engine_far(),
            &self.callee.certificate,
            &engine_fingerprint,
            role,
            true,
        )
        .await;
        self.callee.leg = Some(leg);
        let (_, far) = self.endpoints();
        self.wait_keyed(far).await;
    }

    async fn caller_to_callee(&mut self, frames: u16) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
        let toward = self.engine_near();
        opus_across(
            &mut self.caller,
            toward,
            &mut self.callee,
            CALLER_SSRC,
            frames,
        )
        .await
    }

    async fn callee_to_caller(&mut self, frames: u16) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
        let toward = self.engine_far();
        opus_across(
            &mut self.callee,
            toward,
            &mut self.caller,
            CALLEE_SSRC,
            frames,
        )
        .await
    }

    /// Opus crosses both ways, each opened by its receiver under its own keys.
    async fn assert_opus_both_ways(&mut self) {
        let (at_b, _) = self
            .caller_to_callee(150)
            .await
            .expect("the callee hears the caller");
        assert_eq!(at_b[1] & 0x7f, OPUS, "Opus reaches the callee");
        let (at_a, _) = self
            .callee_to_caller(150)
            .await
            .expect("the caller hears the callee");
        assert_eq!(at_a[1] & 0x7f, OPUS, "Opus reaches the caller");
    }

    fn stats(&self, endpoint: EndpointId) -> siphon_rtp_datapath::EndpointStats {
        self.engine.datapath().stats(endpoint).expect("stats")
    }
}

fn hex_of(fingerprint: &sdp::Fingerprint) -> Vec<u8> {
    fingerprint.bytes.clone()
}

async fn presents_the_engines_own_fingerprint(twin: Twin) {
    let rig = rig(Shape::new("dtls-both-sdp", twin)).await;
    let engine_fingerprint = rig.engine.engine_fingerprint().expect("engine certificate");
    assert_eq!(rig.kind(), rig.expected());

    // Toward B: DTLS-SRTP under the engine's fingerprint, offered `actpass` as any DTLS offer is.
    assert!(rig.offered_to_b.dtls, "B is offered UDP/TLS/RTP/SAVPF");
    let toward_b = rig
        .offered_to_b
        .fingerprint
        .clone()
        .expect("fingerprint to B");
    assert_eq!(hex_of(&toward_b), hex_of(&engine_fingerprint));
    assert_ne!(
        hex_of(&toward_b),
        hex_of(&rig.caller.fingerprint()),
        "A's fingerprint never reaches B"
    );
    assert_eq!(rig.offered_to_b.setup, Some(sdp::Setup::Actpass));
    assert!(rig.offered_to_b.rtcp_mux, "B is offered a=rtcp-mux");

    // Toward A: the engine's fingerprint again, `active` against A's `actpass` (RFC 5763 §5).
    assert!(rig.answered_to_a.dtls, "A is answered UDP/TLS/RTP/SAVPF");
    let toward_a = rig
        .answered_to_a
        .fingerprint
        .clone()
        .expect("fingerprint to A");
    assert_eq!(hex_of(&toward_a), hex_of(&engine_fingerprint));
    assert_ne!(
        hex_of(&toward_a),
        hex_of(&rig.callee.fingerprint()),
        "B's fingerprint never reaches A"
    );
    assert_eq!(rig.answered_to_a.setup, Some(sdp::Setup::Active));
    assert!(rig.answered_to_a.rtcp_mux, "A is answered a=rtcp-mux");
    assert_eq!(
        rig.engine.dtls_bridge().session_count(),
        2,
        "one association per leg"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_leg_is_presented_the_engines_own_fingerprint_never_the_other_partys() {
    presents_the_engines_own_fingerprint(Twin::Bridge).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_leg_of_the_media_twin_is_presented_the_engines_own_fingerprint() {
    presents_the_engines_own_fingerprint(Twin::Media).await;
}

/// Both handshakes, Opus both ways, the legs' counters, for a callee answering `setup`.
async fn carries_opus_both_ways(call_id: &'static str, setup: &'static str, twin: Twin) {
    let mut rig = rig(Shape {
        callee_setup: setup,
        ..Shape::new(call_id, twin)
    })
    .await;
    assert_eq!(rig.kind(), rig.expected());
    rig.handshake_caller().await;
    rig.handshake_callee().await;
    rig.assert_opus_both_ways().await;
    let (near, far) = rig.endpoints();
    let (near_stats, far_stats) = (rig.stats(near), rig.stats(far));
    assert!(near_stats.packets_in > 0, "{near_stats:?}");
    assert!(far_stats.packets_in > 0, "{far_stats:?}");
    assert_eq!(
        near_stats.packets_dropped, 0,
        "the caller's handshake records are not drops: {near_stats:?}"
    );
    assert_eq!(
        far_stats.packets_dropped, 0,
        "the callee's handshake records are not drops: {far_stats:?}"
    );
}

#[test]
fn opus_crosses_both_ways_when_the_callee_answers_active() {
    on_big_stack(carries_opus_both_ways(
        "dtls-both-active",
        "active",
        Twin::Bridge,
    ));
}

#[test]
fn opus_crosses_both_ways_when_the_callee_answers_passive() {
    on_big_stack(carries_opus_both_ways(
        "dtls-both-passive",
        "passive",
        Twin::Bridge,
    ));
}

#[test]
fn opus_crosses_the_media_twin_both_ways_when_the_callee_answers_active() {
    on_big_stack(carries_opus_both_ways(
        "dtls-both-active",
        "active",
        Twin::Media,
    ));
}

#[test]
fn opus_crosses_the_media_twin_both_ways_when_the_callee_answers_passive() {
    on_big_stack(carries_opus_both_ways(
        "dtls-both-passive",
        "passive",
        Twin::Media,
    ));
}

async fn only_the_caller_keyed(twin: Twin) {
    let mut rig = rig(Shape::new("dtls-both-caller-only", twin)).await;
    rig.handshake_caller().await;
    // The callee has no keys yet, so it cannot open anything; what matters is that nothing at
    // all reaches it, in the clear or sealed under any key.
    let mut encoder = encoder_for(&opus()).expect("opus encoder");
    for _ in 0..20u16 {
        let (_, sealed) = rig.caller.next_sealed(&mut encoder, CALLER_SSRC);
        rig.caller
            .socket
            .send_to(&sealed, rig.engine_near())
            .await
            .expect("send");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        receive_media(&rig.callee.socket, Duration::from_millis(400))
            .await
            .is_none(),
        "nothing reaches a callee whose leg is not keyed"
    );
    // Once the callee is keyed, the call opens.
    rig.handshake_callee().await;
    rig.assert_opus_both_ways().await;
}

#[test]
fn opus_crosses_both_ways_when_the_callee_answers_without_a_setup() {
    // RFC 4145 §4.1: an answer without `a=setup` is `passive`, so the engine is the DTLS client.
    on_big_stack(carries_opus_both_ways(
        "dtls-both-no-setup",
        "none",
        Twin::Bridge,
    ));
}

#[test]
fn opus_crosses_the_media_twin_both_ways_when_the_callee_answers_without_a_setup() {
    on_big_stack(carries_opus_both_ways(
        "dtls-both-no-setup",
        "none",
        Twin::Media,
    ));
}

#[test]
fn nothing_crosses_while_only_the_caller_is_keyed() {
    on_big_stack(only_the_caller_keyed(Twin::Bridge));
}

#[test]
fn nothing_crosses_the_media_twin_while_only_the_caller_is_keyed() {
    on_big_stack(only_the_caller_keyed(Twin::Media));
}

async fn only_the_callee_keyed(twin: Twin) {
    let mut rig = rig(Shape::new("dtls-both-callee-only", twin)).await;
    rig.handshake_callee().await;
    let mut encoder = encoder_for(&opus()).expect("opus encoder");
    for _ in 0..20u16 {
        let (_, sealed) = rig.callee.next_sealed(&mut encoder, CALLEE_SSRC);
        rig.callee
            .socket
            .send_to(&sealed, rig.engine_far())
            .await
            .expect("send");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        receive_media(&rig.caller.socket, Duration::from_millis(400))
            .await
            .is_none(),
        "nothing reaches a caller whose leg is not keyed"
    );
    rig.handshake_caller().await;
    rig.assert_opus_both_ways().await;
}

#[test]
fn nothing_crosses_while_only_the_callee_is_keyed() {
    on_big_stack(only_the_callee_keyed(Twin::Bridge));
}

#[test]
fn nothing_crosses_the_media_twin_while_only_the_callee_is_keyed() {
    on_big_stack(only_the_callee_keyed(Twin::Media));
}

async fn stranger_dropped(twin: Twin) {
    // RTPbleed (docs/security-and-nat.md §4): a source neither party signalled injects nothing, on
    // either of the engine's endpoints, and the call goes on for the real parties.
    let mut rig = rig(Shape::new("dtls-both-stranger", twin)).await;
    rig.handshake_caller().await;
    rig.handshake_callee().await;
    rig.assert_opus_both_ways().await;
    let (stranger, _) = phone_at(Ipv4Addr::new(127, 0, 0, 9)).await;
    let mut encoder = encoder_for(&opus()).expect("opus encoder");
    // Sealed under the caller's own keys: even a stranger holding them is not the caller.
    for _ in 0..10u16 {
        let (_, sealed) = rig.caller.next_sealed(&mut encoder, 0x0BAD_0BAD);
        stranger
            .send_to(&sealed, rig.engine_near())
            .await
            .expect("send");
        stranger
            .send_to(&sealed, rig.engine_far())
            .await
            .expect("send");
    }
    assert!(
        receive_media(&rig.callee.socket, Duration::from_millis(300))
            .await
            .is_none(),
        "the stranger's media is not relayed to the callee"
    );
    assert!(
        receive_media(&rig.caller.socket, Duration::from_millis(300))
            .await
            .is_none(),
        "nor to the caller"
    );
    rig.assert_opus_both_ways().await;
}

#[test]
fn a_stranger_is_dropped_on_either_leg() {
    on_big_stack(stranger_dropped(Twin::Bridge));
}

#[test]
fn a_stranger_is_dropped_on_either_leg_of_the_media_twin() {
    on_big_stack(stranger_dropped(Twin::Media));
}

async fn interception_both_ways(twin: Twin) {
    let mut rig = rig(Shape::new("dtls-both-x3", twin)).await;
    rig.handshake_caller().await;
    rig.handshake_callee().await;
    let delivery = inject_session(&rig.engine, rig.call_id());
    let sources = rig.engine.x3_tap_sources(rig.call_id());
    rig.engine
        .install_x3_taps(rig.call_id(), &sources)
        .await
        .expect("X3 attaches to the call");
    let (_, from_a) = rig.caller_to_callee(150).await.expect("A reaches B");
    let (_, from_b) = rig.callee_to_caller(150).await.expect("B reaches A");
    let mut seen_a = false;
    let mut seen_b = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !(seen_a && seen_b) {
        let Ok(Ok(delivered)) =
            tokio::time::timeout_at(deadline, delivery.packets.recv_async()).await
        else {
            break;
        };
        match delivered.direction {
            PayloadDirection::FromTarget => {
                assert!(
                    from_a.contains(&delivered.payload.to_vec()),
                    "the caller's plaintext, as it sent it"
                );
                seen_a = true;
            }
            PayloadDirection::ToTarget => {
                assert!(
                    from_b.contains(&delivered.payload.to_vec()),
                    "the callee's plaintext, as it sent it"
                );
                seen_b = true;
            }
            _ => {}
        }
    }
    assert!(seen_a, "X3 carries what the caller sends, in the clear");
    assert!(seen_b, "X3 carries what the callee sends, in the clear");
}

#[test]
fn lawful_interception_carries_plaintext_both_ways() {
    on_big_stack(interception_both_ways(Twin::Bridge));
}

#[test]
fn lawful_interception_on_the_media_twin_carries_plaintext_both_ways() {
    on_big_stack(interception_both_ways(Twin::Media));
}

#[test]
fn record_call_writes_both_parties() {
    on_big_stack(async {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut shape = Shape::new("dtls-both-record", Twin::Bridge);
        shape.answer_profile = ProfileFlags {
            record_call: true,
            record_path: Some(directory.path().to_string_lossy().into_owned()),
            ..Default::default()
        };
        let mut rig = rig(shape).await;
        assert_eq!(rig.kind(), PipelineKind::DtlsBothMedia);
        rig.handshake_caller().await;
        rig.handshake_callee().await;
        rig.assert_opus_both_ways().await;
        rig.engine
            .handle(
                CLIENT,
                Command::Delete {
                    call_id: rig.call_id().into(),
                    from_tag: "a".into(),
                    to_tag: None,
                },
            )
            .await;
        let mut finished = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while let Ok(Ok(event)) = tokio::time::timeout_at(deadline, rig.events.recv_async()).await {
            if let Event::RecordingFinished {
                recording_id,
                duration_ms,
                ..
            } = event
            {
                finished.push((recording_id, duration_ms));
            }
        }
        finished.sort();
        assert_eq!(finished.len(), 2, "one recording per party: {finished:?}");
        for ((recording_id, duration_ms), expected) in finished
            .iter()
            .zip(["dtls-both-record-a", "dtls-both-record-b"])
        {
            assert_eq!(recording_id, expected);
            assert!(*duration_ms > 0, "{recording_id} carries the party's audio");
        }
    });
}

async fn sendonly_reoffer(twin: Twin) {
    // A puts B on hold (RFC 3264 §8.4: sendonly) and takes it back. Both parties keep their
    // association (RFC 8842 §5.5: the fingerprints did not change), so no handshake runs again and the
    // legs the parties already hold go on working.
    let mut rig = rig(Shape::new("dtls-both-hold", twin)).await;
    rig.handshake_caller().await;
    rig.handshake_callee().await;
    rig.assert_opus_both_ways().await;
    for (caller_direction, callee_direction) in [("sendonly", "recvonly"), ("sendrecv", "sendrecv")]
    {
        let reoffer = reoffer_from(
            &rig.engine,
            rig.call_id(),
            "a",
            webrtc_sdp(
                rig.caller.address,
                &rig.caller.certificate,
                "actpass",
                None,
                caller_direction,
            ),
            ProfileFlags::default(),
        )
        .await;
        let toward_b = sdp::parse(&ok_sdp_text(&reoffer)).expect("re-offer toward B");
        assert!(toward_b.dtls, "B is re-offered DTLS-SRTP");
        assert_eq!(
            toward_b.fingerprint.as_ref().map(hex_of),
            rig.engine.engine_fingerprint().as_ref().map(hex_of),
            "under the engine's own fingerprint"
        );
        let answered = answer_from_b(
            &rig.engine,
            rig.call_id(),
            webrtc_sdp(
                rig.callee.address,
                &rig.callee.certificate,
                rig.shape.callee_setup,
                None,
                callee_direction,
            ),
            rig.shape.answer_profile(),
        )
        .await;
        assert_eq!(
            answered.fingerprint.as_ref().map(hex_of),
            rig.engine.engine_fingerprint().as_ref().map(hex_of)
        );
        assert_eq!(rig.kind(), rig.expected());
        assert_eq!(rig.engine.dtls_bridge().session_count(), 2);
        let (at_b, _) = rig
            .caller_to_callee(150)
            .await
            .expect("A's media still reaches B under the kept associations");
        assert_eq!(at_b[1] & 0x7f, OPUS);
    }
    rig.assert_opus_both_ways().await;
}

#[test]
fn a_sendonly_reoffer_keeps_both_associations() {
    on_big_stack(sendonly_reoffer(Twin::Bridge));
}

#[test]
fn a_sendonly_reoffer_on_the_media_twin_keeps_both_associations() {
    on_big_stack(sendonly_reoffer(Twin::Media));
}

async fn ice_restart_on_one_leg(twin: Twin) {
    // A restarts ICE (RFC 8445 §9: new ufrag and pwd) on its re-offer. The DTLS associations are
    // not tied to the ICE session (RFC 8842 §5.5), so both are kept: A checks the engine's new
    // credentials and the legs both parties hold carry media again without a new handshake.
    let mut rig = rig(Shape {
        ice: true,
        ..Shape::new("dtls-both-ice-restart", twin)
    })
    .await;
    rig.handshake_caller().await;
    rig.handshake_callee().await;
    rig.assert_opus_both_ways().await;
    let restarted = Ice {
        ufrag: "CCCC",
        pwd: "cccccccccccccccccccccccc",
    };
    let reoffer = reoffer_from(
        &rig.engine,
        rig.call_id(),
        "a",
        webrtc_sdp(
            rig.caller.address,
            &rig.caller.certificate,
            "actpass",
            Some(restarted),
            "sendrecv",
        ),
        ProfileFlags {
            ice: Some("force".into()),
            ..Default::default()
        },
    )
    .await;
    let toward_b = sdp::parse(&ok_sdp_text(&reoffer)).expect("re-offer toward B");
    let answered = answer_from_b(
        &rig.engine,
        rig.call_id(),
        webrtc_sdp(
            rig.callee.address,
            &rig.callee.certificate,
            rig.shape.callee_setup,
            Some(CALLEE_ICE),
            "sendrecv",
        ),
        rig.shape.answer_profile(),
    )
    .await;
    assert_eq!(rig.kind(), rig.expected());
    assert_eq!(rig.engine.dtls_bridge().session_count(), 2);
    // Each party checks whatever credentials the engine now presents it.
    nominate(
        &rig.caller.socket,
        answered.remote_rtp,
        &answered,
        restarted.ufrag,
        3,
    )
    .await;
    nominate(
        &rig.callee.socket,
        toward_b.remote_rtp,
        &toward_b,
        CALLEE_ICE.ufrag,
        4,
    )
    .await;
    rig.answered_to_a = answered;
    rig.offered_to_b = toward_b;
    let (near, far) = rig.endpoints();
    assert!(rig.engine.dtls_bridge().has_key(near));
    assert!(rig.engine.dtls_bridge().has_key(far));
    rig.assert_opus_both_ways().await;
}

#[test]
fn an_ice_restart_on_one_leg_keeps_both_associations() {
    on_big_stack(ice_restart_on_one_leg(Twin::Bridge));
}

#[test]
fn an_ice_restart_on_one_leg_of_the_media_twin_keeps_both_associations() {
    on_big_stack(ice_restart_on_one_leg(Twin::Media));
}

/// Every candidate in `info` is in the family of `ip`.
fn assert_candidates_in_family(info: &sdp::MediaInfo, ip: IpAddr, leg: &str) {
    assert!(
        !info.candidates.is_empty(),
        "{leg} is presented a candidate"
    );
    for candidate in &info.candidates {
        assert_eq!(
            candidate.address.is_ipv6(),
            ip.is_ipv6(),
            "{leg}'s host candidate {} is in its own family",
            candidate.address
        );
    }
    assert_eq!(info.remote_rtp.is_ipv6(), ip.is_ipv6(), "{leg}'s c= family");
}

async fn cross_family(call_id: &'static str, (caller_ip, callee_ip): (IpAddr, IpAddr), twin: Twin) {
    let mut rig = rig(Shape {
        caller_ip,
        callee_ip,
        ice: true,
        ..Shape::new(call_id, twin)
    })
    .await;
    assert_eq!(rig.kind(), rig.expected());
    assert_candidates_in_family(&rig.answered_to_a, caller_ip, "the caller");
    assert_candidates_in_family(&rig.offered_to_b, callee_ip, "the callee");
    rig.handshake_caller().await;
    rig.handshake_callee().await;
    rig.assert_opus_both_ways().await;
    let (near, far) = rig.endpoints();
    assert!(rig.stats(near).packets_in > 0);
    assert!(rig.stats(far).packets_in > 0);
}

const V4_TO_V6: (IpAddr, IpAddr) = (
    IpAddr::V4(Ipv4Addr::LOCALHOST),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
);
const V6_TO_V4: (IpAddr, IpAddr) = (
    IpAddr::V6(Ipv6Addr::LOCALHOST),
    IpAddr::V4(Ipv4Addr::LOCALHOST),
);

#[test]
fn a_v4_caller_reaches_a_v6_callee_with_dtls_on_both_legs() {
    on_big_stack(cross_family("dtls-both-v4-v6", V4_TO_V6, Twin::Bridge));
}

#[test]
fn a_v6_caller_reaches_a_v4_callee_with_dtls_on_both_legs() {
    on_big_stack(cross_family("dtls-both-v6-v4", V6_TO_V4, Twin::Bridge));
}

#[test]
fn a_v4_caller_reaches_a_v6_callee_on_the_media_twin() {
    on_big_stack(cross_family("dtls-both-v4-v6", V4_TO_V6, Twin::Media));
}

#[test]
fn a_v6_caller_reaches_a_v4_callee_on_the_media_twin() {
    on_big_stack(cross_family("dtls-both-v6-v4", V6_TO_V4, Twin::Media));
}

async fn split_and_seat_refused(twin: Twin) {
    let rig = rig(Shape::new("dtls-both-refusals", twin)).await;
    let seat = rig
        .engine
        .handle(
            CLIENT,
            Command::ConferenceSeat {
                call_id: rig.call_id().into(),
                from_tag: "a".into(),
                conference_id: "room".into(),
                role: siphon_rtp_proto::ConferenceRole::Talker,
                dtmf: siphon_rtp_proto::ConferenceDtmf::Events,
            },
        )
        .await;
    match seat {
        CmdResult::Error { reason } => assert!(
            reason.contains("secure-dtls-both-seat-unsupported"),
            "{reason}"
        ),
        other => panic!("expected a refusal by name, got {other:?}"),
    }
    let refused = rig
        .engine
        .ws_split_refusal(rig.call_id())
        .expect_err("a split is refused");
    assert!(
        refused.contains("secure-dtls-both-split-unsupported"),
        "{refused}"
    );
    assert_eq!(rig.kind(), rig.expected(), "the call is untouched");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_and_seat_of_a_call_with_dtls_on_both_legs_are_refused_by_name() {
    split_and_seat_refused(Twin::Bridge).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_media_twin_admits_a_split() {
    // Splitting and seating the decoding twin are carried (tests/dtls_both_hold.rs drives them end to
    // end); only the bridge still refuses them by name.
    let rig = rig(Shape::new("dtls-both-split-admitted", Twin::Media)).await;
    assert_eq!(rig.engine.ws_split_refusal(rig.call_id()), Ok(()));
    assert_eq!(rig.kind(), PipelineKind::DtlsBothMedia);
}

async fn delete_drains(twin: Twin) {
    let rig = rig(Shape::new("dtls-both-delete", twin)).await;
    let (near, far) = rig.endpoints();
    assert_eq!(rig.engine.dtls_bridge().session_count(), 2);
    rig.engine
        .handle(
            CLIENT,
            Command::Delete {
                call_id: rig.call_id().into(),
                from_tag: "a".into(),
                to_tag: None,
            },
        )
        .await;
    assert_eq!(rig.engine.session_count(), 0);
    assert_eq!(rig.engine.dtls_bridge().session_count(), 0);
    assert!(!rig.engine.dtls_bridge().owns(near));
    assert!(!rig.engine.dtls_bridge().owns(far));
    assert!(!rig.engine.media().is_media_call(rig.call_id()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deleting_the_call_drains_both_associations() {
    delete_drains(Twin::Bridge).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deleting_a_media_twin_call_drains_both_associations() {
    delete_drains(Twin::Media).await;
}

#[test]
fn the_bridge_runs_no_media_actor() {
    // The relay twin decodes nothing: the payload crosses as it came, re-keyed, with no actor
    // registered for the call.
    on_big_stack(async {
        let mut rig = rig(Shape::new("dtls-both-no-actor", Twin::Bridge)).await;
        assert!(!rig.engine.media().is_media_call(rig.call_id()));
        rig.handshake_caller().await;
        rig.handshake_callee().await;
        let (at_b, sent) = rig.caller_to_callee(50).await.expect("A reaches B");
        assert!(
            sent.contains(&at_b),
            "the callee opens exactly a packet the caller sent: never decoded or re-encoded"
        );
        assert!(!rig.engine.media().is_media_call(rig.call_id()));
    });
}

/// A re-offer whose answer would move the call between the bridge and its twin: refused by name, and
/// the call carries on, on the kind and the associations it had (RFC 8842 §5.5: no party starts a
/// new handshake for a renegotiation that kept its fingerprint).
async fn switch_refused(twin: Twin) {
    let mut rig = rig(Shape::new("dtls-both-switch", twin)).await;
    rig.handshake_caller().await;
    rig.handshake_callee().await;
    rig.assert_opus_both_ways().await;
    let reoffer = reoffer_from(
        &rig.engine,
        rig.call_id(),
        "a",
        webrtc_sdp(
            rig.caller.address,
            &rig.caller.certificate,
            "actpass",
            None,
            "sendrecv",
        ),
        ProfileFlags::default(),
    )
    .await;
    assert!(
        matches!(reoffer, CmdResult::Ok { .. }),
        "the re-offer itself goes through: {reoffer:?}"
    );
    // The other twin's answer profile: decoding asked for on the bridge, dropped on the twin.
    let switched = ProfileFlags {
        noise_suppression: twin == Twin::Bridge,
        ..ProfileFlags::default()
    };
    let answer = rig
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: rig.call_id().into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: webrtc_sdp(
                    rig.callee.address,
                    &rig.callee.certificate,
                    rig.shape.callee_setup,
                    None,
                    "sendrecv",
                ),
                profile: switched,
                association: None,
            },
        )
        .await;
    match answer {
        CmdResult::Error { reason } => assert!(
            reason.contains("secure-dtls-both-renegotiation-unsupported"),
            "{reason}"
        ),
        other => panic!("expected a refusal by name, got {other:?}"),
    }
    assert_eq!(rig.kind(), rig.expected(), "the call stays on its kind");
    assert_eq!(rig.engine.dtls_bridge().session_count(), 2);
    rig.assert_opus_both_ways().await;
}

#[test]
fn a_reanswer_that_would_move_the_bridge_to_the_media_twin_is_refused() {
    on_big_stack(switch_refused(Twin::Bridge));
}

#[test]
fn a_reanswer_that_would_move_the_media_twin_to_the_bridge_is_refused() {
    on_big_stack(switch_refused(Twin::Media));
}

#[test]
fn a_recording_started_on_the_bridge_taps_both_parties_without_moving_the_call() {
    // `start_recording` on the relay twin: the bridge holds each party's plaintext between its two
    // transforms, so the recording decodes a copy of that (`add_plain_tap`) and the call stays on
    // the bridge, its associations untouched.
    on_big_stack(async {
        use siphon_rtp_proto::{RecordingChannels, RecordingDirection, RecordingFormat};
        let directory = tempfile::tempdir().expect("tempdir");
        let mut rig = rig(Shape::new("dtls-both-wav", Twin::Bridge)).await;
        rig.handshake_caller().await;
        rig.handshake_callee().await;
        rig.assert_opus_both_ways().await;
        let started = rig
            .engine
            .handle(
                CLIENT,
                Command::StartRecording {
                    call_id: rig.call_id().into(),
                    from_tag: "a".into(),
                    recording_dir: Some(directory.path().to_string_lossy().into_owned()),
                    format: Some(RecordingFormat::Wav),
                    direction: Some(RecordingDirection::Ingress),
                    channels: Some(RecordingChannels::Stereo),
                    max_duration_ms: None,
                    silence_ms: None,
                    path: None,
                    bitrate_bps: None,
                    additional_sources: Vec::new(),
                },
            )
            .await;
        let recording_id = match started {
            CmdResult::Ok {
                recording_id: Some(id),
                ..
            } => id,
            other => panic!("the bridge takes a recording, got {other:?}"),
        };
        assert_eq!(rig.kind(), PipelineKind::DtlsBoth, "the call stays bridged");
        rig.assert_opus_both_ways().await;
        let stopped = rig
            .engine
            .handle(
                CLIENT,
                Command::StopRecording {
                    call_id: rig.call_id().into(),
                    from_tag: "a".into(),
                    recording_id: Some(recording_id.clone()),
                },
            )
            .await;
        assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut finished = None;
        while let Ok(Ok(event)) = tokio::time::timeout_at(deadline, rig.events.recv_async()).await {
            if let Event::RecordingFinished {
                recording_id: id,
                duration_ms,
                ..
            } = event
            {
                if id == recording_id {
                    finished = Some(duration_ms);
                    break;
                }
            }
        }
        let duration_ms = finished.expect("the recording finishes");
        assert!(duration_ms > 0, "the parties' audio was recorded");
        assert_eq!(rig.engine.dtls_bridge().session_count(), 2);
    });
}

#[test]
fn a_stopped_recording_leaves_the_bridge_and_is_not_handed_back_by_a_re_offer() {
    on_big_stack(async {
        use siphon_rtp_proto::{RecordingChannels, RecordingDirection, RecordingEndReason};
        let directory = tempfile::tempdir().expect("tempdir");
        let mut rig = rig(Shape::new("dtls-both-stop-record", Twin::Bridge)).await;
        rig.handshake_caller().await;
        rig.handshake_callee().await;
        rig.assert_opus_both_ways().await;
        let started = rig
            .engine
            .handle(
                CLIENT,
                Command::StartRecording {
                    call_id: rig.call_id().into(),
                    from_tag: "a".into(),
                    recording_dir: Some(directory.path().to_string_lossy().into_owned()),
                    format: Some(siphon_rtp_proto::RecordingFormat::OggOpus),
                    direction: Some(RecordingDirection::Both),
                    channels: Some(RecordingChannels::Stereo),
                    max_duration_ms: None,
                    silence_ms: None,
                    path: None,
                    bitrate_bps: None,
                    additional_sources: Vec::new(),
                },
            )
            .await;
        let CmdResult::Ok {
            recording_id: Some(recording_id),
            ..
        } = started
        else {
            panic!("the recording starts on the bridge: {started:?}");
        };
        assert_eq!(rig.kind(), PipelineKind::DtlsBoth, "the call stays bridged");
        let (near, far) = rig.endpoints();
        let tapped = |rig: &Rig| {
            [near, far]
                .into_iter()
                .filter(|endpoint| {
                    rig.engine
                        .bridge
                        .plain_tap_tags(*endpoint)
                        .contains(&recording_id)
                })
                .count()
        };
        assert_eq!(tapped(&rig), 2, "both parties' plaintext is tapped");
        rig.assert_opus_both_ways().await;

        let stopped = tokio::time::timeout(
            Duration::from_secs(5),
            rig.engine.handle(
                CLIENT,
                Command::StopRecording {
                    call_id: rig.call_id().into(),
                    from_tag: "a".into(),
                    recording_id: Some(recording_id.clone()),
                },
            ),
        )
        .await
        .expect("stop_recording answers");
        assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
        assert_eq!(
            tapped(&rig),
            0,
            "stop_recording takes the taps off the bridge"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut reason = None;
        while let Ok(Ok(event)) = tokio::time::timeout_at(deadline, rig.events.recv_async()).await {
            if let Event::RecordingFinished {
                recording_id: finished,
                reason: ended,
                ..
            } = event
            {
                if finished == recording_id {
                    reason = Some(ended);
                    break;
                }
            }
        }
        assert_eq!(reason, Some(RecordingEndReason::Stopped));

        // A re-offer rebuilds both bridge flows from the ones in place: the stopped recording's taps
        // are not among what they take over.
        reoffer_from(
            &rig.engine,
            rig.call_id(),
            "a",
            webrtc_sdp(
                rig.caller.address,
                &rig.caller.certificate,
                "actpass",
                None,
                "sendrecv",
            ),
            ProfileFlags::default(),
        )
        .await;
        answer_from_b(
            &rig.engine,
            rig.call_id(),
            webrtc_sdp(
                rig.callee.address,
                &rig.callee.certificate,
                rig.shape.callee_setup,
                None,
                "sendrecv",
            ),
            rig.shape.answer_profile(),
        )
        .await;
        assert_eq!(rig.kind(), PipelineKind::DtlsBoth);
        assert_eq!(tapped(&rig), 0, "the re-offer hands no stopped tap back");
        rig.assert_opus_both_ways().await;
    });
}
