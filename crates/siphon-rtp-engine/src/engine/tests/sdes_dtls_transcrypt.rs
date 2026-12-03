//! An SDES-SRTP caller (a desk phone, RFC 4568) toward a DTLS-SRTP callee (a browser, RFC 5764): the
//! engine answers the phone's key with its own and terminates the browser's association, in the crypto
//! bridge (`PipelineKind::DtlsTranscrypt`) and in the transcode twin
//! (`PipelineKind::DtlsTranscryptMedia`). The mirror of `dtls_sdes_transcrypt`.
//!
//! Both parties are independent peers: the browser runs a real DTLS handshake against the engine and
//! keys its own `SecureLeg` from it, and the desk phone builds its own SRTP/SRTCP contexts from the
//! two keys, so neither shares a code path with the engine's bridge.

use super::dtls_sdes_transcrypt::{on_big_stack, receiver_report, record_of, DeskPhone};
use super::*;

mod renegotiation;
use crate::srtp_bridge::run_redirect_dispatcher;
use siphon_rtp_dtls::DtlsCertificate;

/// Whether this build transcodes Opus both ways. Probed on a thread of its own: building an Opus
/// codec takes more stack than a test thread has in a debug build.
fn opus_available() -> bool {
    std::thread::Builder::new()
        .stack_size(super::dtls_sdes_transcrypt::OPUS_TEST_STACK)
        .spawn(opus_is_transcodable)
        .ok()
        .and_then(|probe| probe.join().ok())
        .unwrap_or(false)
}

#[derive(Clone)]
struct Shape {
    call_id: &'static str,
    caller_codec: (u8, &'static str),
    callee_codec: (u8, &'static str),
    flags: Vec<String>,
    caller_muxes_rtcp: bool,
    /// Whether the callee answers `a=rtcp-mux`. `rig` sets it from what the engine offered: a callee
    /// answers only what it was offered (RFC 5761 §5.1.1).
    callee_muxes_rtcp: bool,
    record: bool,
}

impl Shape {
    fn same_codec(call_id: &'static str) -> Self {
        Self {
            call_id,
            caller_codec: (0, "PCMU/8000"),
            callee_codec: (0, "PCMU/8000"),
            flags: Vec::new(),
            caller_muxes_rtcp: true,
            callee_muxes_rtcp: true,
            record: false,
        }
    }

    /// The desk phone speaks PCMA and the browser Opus.
    fn transcoded(call_id: &'static str) -> Self {
        Self {
            caller_codec: (8, "PCMA/8000"),
            callee_codec: (111, "opus/48000/2"),
            flags: vec!["codec-transcode-opus".into()],
            ..Self::same_codec(call_id)
        }
    }
}

struct Rig {
    engine: Engine<UdpLoopbackDatapath>,
    call_id: &'static str,
    desk: UdpSocket,
    addr_a: SocketAddr,
    desk_rtcp: Option<(UdpSocket, SocketAddr)>,
    browser: Arc<UdpSocket>,
    addr_b: SocketAddr,
    certificate_b: DtlsCertificate,
    phone: DeskPhone,
    caller_key: CryptoAttribute,
    engine_near: SocketAddr,
    engine_near_rtcp: SocketAddr,
    engine_far: SocketAddr,
    engine_fingerprint: sdp::Fingerprint,
    browser_leg: Option<SecureLeg>,
    offered_to_b: sdp::MediaInfo,
    answered_to_a: sdp::MediaInfo,
    shape: Shape,
}

fn caller_sdp(
    addr: SocketAddr,
    rtcp: Option<SocketAddr>,
    shape: &Shape,
    key: &CryptoAttribute,
) -> String {
    let (payload_type, rtpmap) = shape.caller_codec;
    let rtcp_line = match rtcp {
        None => "a=rtcp-mux\r\n".to_string(),
        Some(rtcp) => format!("a=rtcp:{}\r\n", rtcp.port()),
    };
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/SAVP {payload_type}\r\na=rtpmap:{payload_type} {rtpmap}\r\n\
         {rtcp_line}a={crypto}\r\n",
        ip = addr.ip(),
        port = addr.port(),
        crypto = key.to_attribute_value(),
    )
}

fn callee_sdp(
    addr: SocketAddr,
    shape: &Shape,
    fingerprint: &siphon_rtp_dtls::Fingerprint,
    setup: &str,
) -> String {
    let (payload_type, rtpmap) = shape.callee_codec;
    let rtcp_mux = if shape.callee_muxes_rtcp {
        "a=rtcp-mux\r\n"
    } else {
        ""
    };
    let hex = fingerprint
        .bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} UDP/TLS/RTP/SAVPF {payload_type}\r\na=rtpmap:{payload_type} {rtpmap}\r\n\
         {rtcp_mux}a=setup:{setup}\r\na=fingerprint:{hash} {hex}\r\n",
        ip = addr.ip(),
        port = addr.port(),
        hash = fingerprint.hash_function,
    )
}

fn far_profile(shape: &Shape) -> ProfileFlags {
    ProfileFlags {
        transport_protocol: Some("UDP/TLS/RTP/SAVPF".into()),
        flags: shape.flags.clone(),
        ..Default::default()
    }
}

async fn rig(mut shape: Shape) -> Rig {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let (desk, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let desk_rtcp = if shape.caller_muxes_rtcp {
        None
    } else {
        Some(phone_at(Ipv4Addr::new(127, 0, 0, 3)).await)
    };
    let browser = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("bind b"),
    );
    let addr_b = browser.local_addr().expect("addr b");
    let certificate_b = DtlsCertificate::generate().expect("callee cert");
    let caller_key =
        CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("caller key");

    let offered_to_b = offer_from_a(
        &engine,
        shape.call_id,
        caller_sdp(
            addr_a,
            desk_rtcp.as_ref().map(|(_, address)| *address),
            &shape,
            &caller_key,
        ),
        far_profile(&shape),
    )
    .await;
    // B answers what it was offered: multiplexed RTCP only if the engine offered it.
    shape.callee_muxes_rtcp = offered_to_b.rtcp_mux;
    // The browser answers `active`, so the engine is the DTLS server and waits to be spoken to.
    let answered_to_a = answer_from_b(
        &engine,
        shape.call_id,
        callee_sdp(addr_b, &shape, &certificate_b.fingerprint(), "active"),
        ProfileFlags {
            record_call: shape.record,
            ..Default::default()
        },
    )
    .await;
    let key_toward_a = *answered_to_a
        .crypto
        .first()
        .expect("the engine's key toward A");
    Rig {
        engine_near: answered_to_a.remote_rtp,
        engine_near_rtcp: engine
            .calls
            .get(shape.call_id)
            .map(|call| call.near)
            .and_then(|near| near.rtcp)
            .map_or(answered_to_a.remote_rtcp, |endpoint| endpoint.local_addr),
        engine_far: offered_to_b.remote_rtp,
        engine_fingerprint: offered_to_b
            .fingerprint
            .clone()
            .expect("the engine's fingerprint in B's offer"),
        phone: DeskPhone::new(&caller_key, &key_toward_a),
        engine,
        call_id: shape.call_id,
        desk,
        addr_a,
        desk_rtcp,
        browser,
        addr_b,
        certificate_b,
        caller_key,
        browser_leg: None,
        offered_to_b,
        answered_to_a,
        shape,
    }
}

impl Rig {
    /// The browser's DTLS handshake, as the DTLS client toward the engine.
    async fn handshake(&mut self) {
        self.browser_leg = Some(
            peer_dtls_handshake(
                self.browser.clone(),
                self.addr_b,
                self.engine_far,
                &self.certificate_b,
                &self.engine_fingerprint,
            )
            .await,
        );
    }

    fn leg(&mut self) -> &mut SecureLeg {
        self.browser_leg.as_mut().expect("the browser handshook")
    }

    fn kind(&self) -> PipelineKind {
        self.engine.calls.get(self.call_id).expect("call").pipeline
    }

    async fn desk_receive(socket: &UdpSocket, wait: Duration) -> Option<Vec<u8>> {
        let mut buffer = [0u8; 2048];
        let (len, _) = timeout(wait, socket.recv_from(&mut buffer))
            .await
            .ok()?
            .ok()?;
        Some(buffer[..len].to_vec())
    }

    /// What the browser receives that is media (not a DTLS record), within the wait.
    async fn browser_receive(&self, wait: Duration) -> Option<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + wait;
        let mut buffer = [0u8; 2048];
        loop {
            let remaining = deadline.checked_duration_since(tokio::time::Instant::now())?;
            let (len, _) = timeout(remaining, self.browser.recv_from(&mut buffer))
                .await
                .ok()?
                .ok()?;
            if (128..=191).contains(&buffer[0]) {
                return Some(buffer[..len].to_vec());
            }
        }
    }

    /// The desk phone sends `plain`; what the browser receives of it, opened with its own DTLS keys.
    /// Sealed once and resent across the window between the handshake finishing and the engine
    /// keying its side.
    async fn desk_to_browser(&mut self, plain: &[u8]) -> Vec<u8> {
        let sealed = self.phone.seal(plain);
        for _ in 0..40 {
            self.desk
                .send_to(&sealed, self.engine_near)
                .await
                .expect("a send");
            if let Some(datagram) = self.browser_receive(Duration::from_millis(150)).await {
                assert_ne!(datagram, plain, "the browser is never handed plaintext");
                assert_ne!(datagram, sealed, "nor the phone's own ciphertext");
                let mut opened = Vec::new();
                self.leg()
                    .unprotect(&datagram, &mut opened)
                    .expect("the browser opens it under the handshake's keys");
                return opened;
            }
        }
        panic!("the browser never received the desk phone's media");
    }

    /// The browser sends `plain`; what the desk phone receives of it, opened under the key the engine
    /// answered it with.
    async fn browser_to_desk(&mut self, plain: &[u8]) -> Vec<u8> {
        let mut sealed = Vec::new();
        self.leg()
            .protect(plain, &mut sealed)
            .expect("browser seals");
        for _ in 0..40 {
            self.browser
                .send_to(&sealed, self.engine_far)
                .await
                .expect("b send");
            if let Some(datagram) = Self::desk_receive(&self.desk, Duration::from_millis(150)).await
            {
                assert_ne!(datagram, plain, "the desk phone is never handed plaintext");
                assert_ne!(datagram, sealed, "nor the browser's own ciphertext");
                return self
                    .phone
                    .open(&datagram)
                    .expect("the desk phone opens it under the key the engine answered it with");
            }
        }
        panic!("the desk phone never received the browser's media");
    }

    /// The desk phone sends the RTCP `report` as SRTCP (from its RTCP port when it keeps one); whether
    /// the browser receives it, opened under the handshake's keys. `rewritten`: the pipeline
    /// re-originates the stream, so only the header and length are compared (RFC 3550 §6.4.1).
    async fn desk_rtcp_to_browser(&mut self, report: &[u8], rewritten: bool) -> bool {
        let mut sealed = Vec::new();
        self.phone
            .sends_rtcp
            .protect(report, &mut sealed)
            .expect("desk seals SRTCP");
        for _ in 0..20 {
            match &self.desk_rtcp {
                Some((socket, _)) => socket.send_to(&sealed, self.engine_near_rtcp).await,
                None => self.desk.send_to(&sealed, self.engine_near).await,
            }
            .expect("send");
            while let Some(datagram) = self.browser_receive(Duration::from_millis(150)).await {
                let mut opened = Vec::new();
                if self.leg().unprotect(&datagram, &mut opened).is_ok()
                    && opened.len() == report.len()
                    && opened[..4] == report[..4]
                    && (rewritten || opened == report)
                {
                    return true;
                }
            }
        }
        false
    }

    /// The browser sends the RTCP `report` as SRTCP; whether the desk phone receives it, opened under
    /// the key the engine answered it with, on its RTCP port when it keeps one.
    async fn browser_rtcp_to_desk(&mut self, report: &[u8], rewritten: bool) -> bool {
        let mut sealed = Vec::new();
        self.leg()
            .protect(report, &mut sealed)
            .expect("browser seals SRTCP");
        for _ in 0..20 {
            self.browser
                .send_to(&sealed, self.engine_far)
                .await
                .expect("send");
            let socket = self
                .desk_rtcp
                .as_ref()
                .map_or(&self.desk, |(socket, _)| socket);
            while let Some(datagram) = Self::desk_receive(socket, Duration::from_millis(150)).await
            {
                let mut opened = Vec::new();
                if self
                    .phone
                    .receives_rtcp
                    .unprotect(&datagram, &mut opened)
                    .is_ok()
                    && opened.len() == report.len()
                    && opened[..4] == report[..4]
                    && (rewritten || opened == report)
                {
                    return true;
                }
            }
        }
        false
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sdes_caller_is_bridged_to_a_dtls_callee_under_each_partys_own_keying() {
    let mut rig = rig(Shape::same_codec("sdes-dtls-relay")).await;
    assert_eq!(rig.kind(), PipelineKind::DtlsTranscrypt);

    // Neither party sees the other's keying: B is offered DTLS-SRTP with the engine's fingerprint and
    // none of A's key; A is answered SDES with the engine's own key, not A's echoed.
    assert!(
        rig.offered_to_b.dtls
            && rig.offered_to_b.fingerprint.is_some()
            && rig.offered_to_b.crypto.is_empty(),
        "B is offered DTLS-SRTP, not A's SDES"
    );
    assert!(
        rig.answered_to_a.secure && !rig.answered_to_a.dtls && rig.answered_to_a.crypto.len() == 1,
        "A is answered SDES-SRTP"
    );
    assert_ne!(
        rig.answered_to_a.crypto[0].key.master_key, rig.caller_key.key.master_key,
        "the engine answers its own key, never A's echoed"
    );

    rig.handshake().await;

    let from_a = g711_rtp(0, 7, 0x0A0A_0A0A, 0x20);
    assert_eq!(rig.desk_to_browser(&from_a).await, from_a);
    let from_b = g711_rtp(0, 11, 0x0B0B_0B0B, 0x40);
    assert_eq!(rig.browser_to_desk(&from_b).await, from_b);

    // RTCP both ways (A multiplexes it onto its RTP port).
    assert!(
        rig.desk_rtcp_to_browser(&receiver_report(0x0A0A_0A0A), false)
            .await,
        "A's SRTCP reaches B under the handshake's keys"
    );
    assert!(
        rig.browser_rtcp_to_desk(&receiver_report(0x0B0B_0B0B), false)
            .await,
        "B's SRTCP reaches A under the key the engine answered it with"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_desk_phones_separate_rtcp_port_is_carried_both_ways_by_the_bridge() {
    let mut shape = Shape::same_codec("sdes-dtls-relay-rtcp");
    shape.caller_muxes_rtcp = false;
    let mut rig = rig(shape).await;
    assert_eq!(rig.kind(), PipelineKind::DtlsTranscrypt);
    // RFC 5764 §3 / RFC 5761: the DTLS callee runs one association on its RTP port, so it is offered
    // multiplexed RTCP whatever A's layout, and A's own RTCP port stays on A's side.
    assert!(
        rig.offered_to_b.rtcp_mux,
        "B is offered a=rtcp-mux although A keeps a separate RTCP port"
    );
    assert!(
        rig.engine
            .calls
            .get(rig.call_id)
            .is_some_and(
                |call| call.far.is_some_and(|far| far.rtcp.is_none()) && call.near.rtcp.is_some()
            ),
        "B's leg has no RTCP port of its own, A's keeps one"
    );
    rig.handshake().await;
    let probe = g711_rtp(0, 1, 0x0A0A_0A0A, 0x20);
    rig.desk_to_browser(&probe).await;

    assert!(
        rig.desk_rtcp_to_browser(&receiver_report(0x0A0A_0A0A), false)
            .await,
        "A's RTCP from its own port reaches B"
    );
    assert!(
        rig.browser_rtcp_to_desk(&receiver_report(0x0B0B_0B0B), false)
            .await,
        "B's RTCP reaches A's RTCP port"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sdes_caller_toward_a_dtls_callee_leaks_nothing_to_a_stranger_or_before_the_handshake() {
    let mut rig = rig(Shape::same_codec("sdes-dtls-bleed")).await;

    // Before the handshake keys B: the desk phone's media must not reach B in any form.
    for sequence in 0..5u16 {
        let sealed = rig.phone.seal(&g711_rtp(0, sequence, 0x0A0A_0A0A, 0x20));
        rig.desk
            .send_to(&sealed, rig.engine_near)
            .await
            .expect("a send");
    }
    assert!(
        rig.browser_receive(Duration::from_millis(400))
            .await
            .is_none(),
        "no media reaches an unkeyed DTLS callee"
    );
    rig.handshake().await;
    rig.desk_to_browser(&g711_rtp(0, 100, 0x0A0A_0A0A, 0x20))
        .await;
    rig.browser_to_desk(&g711_rtp(0, 1, 0x0B0B_0B0B, 0x40))
        .await;

    // A stranger with the desk phone's valid SRTP, from an address A never signalled, toward B.
    let stranger = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 9), 0))
        .await
        .expect("bind stranger");
    for sequence in 200..205u16 {
        let sealed = rig.phone.seal(&g711_rtp(0, sequence, 0x0A0A_0A0A, 0x20));
        stranger
            .send_to(&sealed, rig.engine_near)
            .await
            .expect("stranger send");
    }
    assert!(
        rig.browser_receive(Duration::from_millis(400))
            .await
            .is_none(),
        "a source A never signalled steals no stream toward B"
    );

    // A stranger replaying the browser's valid SRTP from another address toward A.
    let mut sealed = Vec::new();
    rig.leg()
        .protect(&g711_rtp(0, 30, 0x0B0B_0B0B, 0x40), &mut sealed)
        .expect("browser seals");
    stranger
        .send_to(&sealed, rig.engine_far)
        .await
        .expect("stranger send");
    assert!(
        Rig::desk_receive(&rig.desk, Duration::from_millis(400))
            .await
            .is_none(),
        "a source B never signalled injects nothing toward A"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reoffer_keeps_the_dtls_association_and_the_callers_sdes_rollover() {
    let mut rig = rig(Shape::same_codec("sdes-dtls-reoffer")).await;
    rig.handshake().await;
    // Walk A's stream up to the sequence wrap: the engine's SDES leg for A must continue its own
    // inbound rollover counter (RFC 3711 §3.3.1) across the re-offer, or A's packets stop
    // authenticating at the wrap.
    for sequence in 65_530..=65_535u16 {
        let packet = g711_rtp(0, sequence, 0x0A0A_0A0A, 0x20);
        assert_eq!(rig.desk_to_browser(&packet).await, packet);
    }
    let same = rig.shape.clone();
    let reoffer = reoffer_from(
        &rig.engine,
        rig.call_id,
        "a",
        caller_sdp(rig.addr_a, None, &same, &rig.caller_key),
        far_profile(&same),
    )
    .await;
    let toward_b = sdp::parse(&ok_sdp_text(&reoffer)).expect("re-offer to B");
    assert!(toward_b.dtls, "B is re-offered DTLS-SRTP");
    let answered = answer_from_b(
        &rig.engine,
        rig.call_id,
        callee_sdp(
            rig.addr_b,
            &same,
            &rig.certificate_b.fingerprint(),
            "active",
        ),
        ProfileFlags::default(),
    )
    .await;
    assert!(
        answered.secure && !answered.dtls,
        "A is still answered SDES"
    );
    assert_eq!(rig.kind(), PipelineKind::DtlsTranscrypt);

    for sequence in 0..=5u16 {
        let packet = g711_rtp(0, sequence, 0x0A0A_0A0A, 0x21);
        assert_eq!(
            rig.desk_to_browser(&packet).await,
            packet,
            "sequence {sequence} past the wrap authenticates"
        );
    }
    let reply = g711_rtp(0, 40, 0x0B0B_0B0B, 0x41);
    assert_eq!(
        rig.browser_to_desk(&reply).await,
        reply,
        "B's media still reaches A on the kept association"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_fingerprint_on_an_sdes_to_dtls_call_runs_a_new_handshake_and_keeps_the_sdes_leg()
{
    let mut rig = rig(Shape::same_codec("sdes-dtls-newcert")).await;
    rig.handshake().await;
    let packet = g711_rtp(0, 100, 0x0A0A_0A0A, 0x20);
    assert_eq!(rig.desk_to_browser(&packet).await, packet);

    let renewed = DtlsCertificate::generate().expect("new cert");
    let same = rig.shape.clone();
    ok_sdp_text(
        &reoffer_from(
            &rig.engine,
            rig.call_id,
            "a",
            caller_sdp(rig.addr_a, None, &same, &rig.caller_key),
            far_profile(&same),
        )
        .await,
    );
    answer_from_b(
        &rig.engine,
        rig.call_id,
        callee_sdp(rig.addr_b, &same, &renewed.fingerprint(), "active"),
        ProfileFlags::default(),
    )
    .await;
    rig.certificate_b = renewed;
    rig.handshake().await;

    // A's SDES stream is the same stream: continuing it needs the leg's state, and A never re-keyed.
    let packet = g711_rtp(0, 101, 0x0A0A_0A0A, 0x22);
    assert_eq!(rig.desk_to_browser(&packet).await, packet);
    let reply = g711_rtp(0, 50, 0x0B0B_0B0B, 0x42);
    assert_eq!(rig.browser_to_desk(&reply).await, reply);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deleting_an_sdes_to_dtls_call_drains_the_bridge_and_its_endpoints() {
    let mut rig = rig(Shape::same_codec("sdes-dtls-delete")).await;
    rig.handshake().await;
    rig.desk_to_browser(&g711_rtp(0, 1, 0x0A0A_0A0A, 0x20))
        .await;
    let near = rig
        .engine
        .calls
        .get(rig.call_id)
        .map(|call| call.near)
        .expect("near");
    let far = rig
        .engine
        .calls
        .get(rig.call_id)
        .and_then(|call| call.far)
        .expect("far");
    assert!(rig.engine.dtls_bridge().owns(near.rtp.id));
    assert!(rig.engine.dtls_bridge().owns(far.rtp.id));
    rig.engine
        .handle(
            CLIENT,
            Command::Delete {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                to_tag: None,
            },
        )
        .await;
    assert_eq!(rig.engine.session_count(), 0, "the call is gone");
    assert_eq!(rig.engine.dtls_bridge().session_count(), 0);
    assert!(!rig.engine.dtls_bridge().owns(near.rtp.id));
    assert!(!rig.engine.dtls_bridge().owns(far.rtp.id));
}

#[test]
fn an_sdes_pcma_caller_is_transcoded_toward_an_opus_browser() {
    on_big_stack(async {
        use siphon_rtp_codec::factory::{decoder_for, encoder_for};
        if !opus_available() {
            return;
        }
        let opus = CodecSpec::new(111, "opus", 48_000, 2, 20);
        let mut rig = rig(Shape::transcoded("sdes-dtls-transcode")).await;
        assert_eq!(rig.kind(), PipelineKind::DtlsTranscryptMedia);
        assert!(rig.engine.media().is_media_call(rig.call_id));

        // Unkeyed browser: A's audio must not reach B, in the clear or sealed.
        for sequence in 0..5u16 {
            let sealed = rig.phone.seal(&g711_rtp(8, sequence, 0x0A0A_0A0A, 0xD5));
            rig.desk
                .send_to(&sealed, rig.engine_near)
                .await
                .expect("a send");
        }
        assert!(
            rig.browser_receive(Duration::from_millis(400))
                .await
                .is_none(),
            "nothing reaches the unkeyed DTLS callee"
        );
        rig.handshake().await;

        // A → B: SRTP PCMA in under A's key, SRTP Opus out under the handshake's keys.
        let mut decoder = decoder_for(&opus).expect("opus decoder");
        let mut heard = false;
        for sequence in 100..220u16 {
            let sealed = rig.phone.seal(&g711_rtp(8, sequence, 0x0A0A_0A0A, 0xD5));
            rig.desk
                .send_to(&sealed, rig.engine_near)
                .await
                .expect("a send");
            if let Some(datagram) = rig.browser_receive(Duration::from_millis(30)).await {
                let mut plain = Vec::new();
                if rig.leg().unprotect(&datagram, &mut plain).is_ok() {
                    assert_eq!(plain[1] & 0x7f, 111, "A's PCMA arrives at B as Opus");
                    let mut pcm = vec![0i16; 5760];
                    decoder
                        .decode(&plain[12..], &mut pcm)
                        .expect("the browser decodes it");
                    heard = true;
                    break;
                }
            }
        }
        assert!(heard, "the browser hears the desk phone");

        // B → A: Opus in under the handshake's keys, PCMA out under the key the engine answered A with.
        let mut encoder = encoder_for(&opus).expect("opus encoder");
        let frame = encoder.frame_samples();
        let mut at_a = None;
        for sequence in 0..120u16 {
            let tone: Vec<i16> = (0..frame)
                .map(|index| {
                    let time = (usize::from(sequence) * frame + index) as f64 / 48_000.0;
                    (8000.0 * (2.0 * std::f64::consts::PI * 440.0 * time).sin()) as i16
                })
                .collect();
            let mut payload = [0u8; 512];
            let written = encoder.encode(&tone, &mut payload).expect("encode");
            let mut packet = vec![0x80, 111];
            packet.extend_from_slice(&sequence.to_be_bytes());
            packet.extend_from_slice(&(u32::from(sequence) * 960).to_be_bytes());
            packet.extend_from_slice(&0x0B0B_0B0Bu32.to_be_bytes());
            packet.extend_from_slice(&payload[..written]);
            let mut sealed = Vec::new();
            rig.leg().protect(&packet, &mut sealed).expect("B protects");
            rig.browser
                .send_to(&sealed, rig.engine_far)
                .await
                .expect("b send");
            if let Some(datagram) = Rig::desk_receive(&rig.desk, Duration::from_millis(30)).await {
                at_a = rig.phone.open(&datagram);
                if at_a.is_some() {
                    break;
                }
            }
        }
        assert_eq!(
            at_a.expect("A receives the browser's Opus, transcoded")[1] & 0x7f,
            8,
            "B's Opus arrives at A as PCMA"
        );
    });
}

#[test]
fn a_g722_desk_phone_is_transcoded_toward_an_opus_browser() {
    on_big_stack(async {
        if !opus_available() {
            return;
        }
        let mut shape = Shape::transcoded("sdes-dtls-g722");
        shape.caller_codec = (9, "G722/8000");
        let mut rig = rig(shape).await;
        assert_eq!(rig.kind(), PipelineKind::DtlsTranscryptMedia);
        rig.handshake().await;
        let mut got = None;
        for sequence in 100..220u16 {
            let sealed = rig.phone.seal(&g711_rtp(9, sequence, 0x0A0A_0A0A, 0x55));
            rig.desk
                .send_to(&sealed, rig.engine_near)
                .await
                .expect("a send");
            if let Some(datagram) = rig.browser_receive(Duration::from_millis(30)).await {
                let mut plain = Vec::new();
                if rig.leg().unprotect(&datagram, &mut plain).is_ok() {
                    got = Some(plain);
                    break;
                }
            }
        }
        assert_eq!(
            got.expect("the browser receives the desk phone's G.722, transcoded")[1] & 0x7f,
            111,
            "G.722 arrives at the browser as Opus"
        );
    });
}

#[test]
fn the_transcoded_twin_carries_the_desk_phones_separate_rtcp_port_both_ways() {
    on_big_stack(async {
        if !opus_available() {
            return;
        }
        let mut shape = Shape::transcoded("sdes-dtls-transcode-rtcp");
        shape.caller_muxes_rtcp = false;
        let mut rig = rig(shape).await;
        assert_eq!(rig.kind(), PipelineKind::DtlsTranscryptMedia);
        assert!(
            rig.offered_to_b.rtcp_mux,
            "B is offered a=rtcp-mux although A keeps a separate RTCP port"
        );
        rig.handshake().await;
        // Key the actor's legs with one packet through.
        let mut warmed = false;
        for sequence in 100..160u16 {
            let sealed = rig.phone.seal(&g711_rtp(8, sequence, 0x0A0A_0A0A, 0xD5));
            rig.desk
                .send_to(&sealed, rig.engine_near)
                .await
                .expect("a send");
            if rig
                .browser_receive(Duration::from_millis(100))
                .await
                .is_some()
            {
                warmed = true;
                break;
            }
        }
        assert!(warmed, "the pipeline is keyed");
        assert!(
            rig.desk_rtcp_to_browser(&receiver_report(0x0A0A_0A0A), false)
                .await,
            "A's RTCP from its own port reaches B"
        );
        assert!(
            rig.browser_rtcp_to_desk(&receiver_report(0x0B0B_0B0B), true)
                .await,
            "B's multiplexed RTCP reaches A's RTCP port"
        );
    });
}

#[test]
fn a_transcrypted_sdes_to_dtls_call_is_split_and_seated_not_refused_by_name() {
    on_big_stack(async {
        for shape in [
            Shape::same_codec("sdes-dtls-split-relay"),
            Shape::transcoded("sdes-dtls-split-twin"),
        ] {
            let call_id = shape.call_id;
            if shape.callee_codec.0 == 111 && !opus_available() {
                continue;
            }
            let rig = rig(shape).await;
            // A split dials its bot first: the one named here is unreachable, so it fails at the dial
            // with the call untouched, not by a token about the call's keying.
            let split = rig
                .engine
                .handle(
                    CLIENT,
                    Command::AttachWsSplit(siphon_rtp_proto::WsSplitAttach {
                        call_id: call_id.into(),
                        from_tag: "a".into(),
                        ws_uri: "ws://127.0.0.1:9/bot".into(),
                        sample_rate: None,
                        offerer_profile: None,
                        answerer_profile: None,
                    }),
                )
                .await;
            match split {
                CmdResult::Error { reason } => assert!(
                    !reason.contains("secure-transcrypt"),
                    "{call_id}: no longer refused for its keying: {reason}"
                ),
                other => panic!("{call_id}: an unreachable bot fails the split, got {other:?}"),
            }
            let seat = rig
                .engine
                .handle(
                    CLIENT,
                    Command::ConferenceSeat {
                        call_id: call_id.into(),
                        from_tag: "a".into(),
                        conference_id: "room".into(),
                        role: siphon_rtp_proto::ConferenceRole::Talker,
                        dtmf: siphon_rtp_proto::ConferenceDtmf::Events,
                    },
                )
                .await;
            assert!(
                matches!(seat, CmdResult::Ok { .. }),
                "{call_id}: the desk phone's leg is seated: {seat:?}"
            );
            assert_eq!(rig.kind(), PipelineKind::Seated, "{call_id}");
        }
    });
}

/// Re-offer from A on an unchanged association; returns the call record as the re-offer left it and
/// the result of B's answer.
async fn renegotiate(
    rig: &Rig,
    answer: String,
    answer_profile: ProfileFlags,
) -> (String, CmdResult) {
    ok_sdp_text(
        &reoffer_from(
            &rig.engine,
            rig.call_id,
            "a",
            caller_sdp(rig.addr_a, None, &rig.shape, &rig.caller_key),
            far_profile(&rig.shape),
        )
        .await,
    );
    let before = record_of(&rig.engine, rig.call_id);
    let result = rig
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: answer,
                profile: answer_profile,
                association: None,
            },
        )
        .await;
    (before, result)
}

fn assert_switch_refused(result: CmdResult) {
    match result {
        CmdResult::Error { reason } => assert!(
            reason.contains("secure-transcrypt-renegotiation-unsupported"),
            "{reason}"
        ),
        other => panic!("the switch must be refused, not answered ok: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_re_answered_into_the_twin_is_refused_by_name_and_the_call_goes_on_untouched() {
    let mut rig = rig(Shape::same_codec("sdes-dtls-to-twin")).await;
    rig.handshake().await;
    let packet = g711_rtp(0, 1, 0x0A0A_0A0A, 0x20);
    assert_eq!(rig.desk_to_browser(&packet).await, packet);
    let (before, answer) = renegotiate(
        &rig,
        callee_sdp(
            rig.addr_b,
            &rig.shape,
            &rig.certificate_b.fingerprint(),
            "active",
        ),
        ProfileFlags {
            noise_suppression: true,
            ..Default::default()
        },
    )
    .await;
    assert_switch_refused(answer);
    assert_eq!(rig.kind(), PipelineKind::DtlsTranscrypt);
    assert_eq!(
        before,
        record_of(&rig.engine, rig.call_id),
        "the record is untouched"
    );
    let next = g711_rtp(0, 2, 0x0A0A_0A0A, 0x21);
    assert_eq!(rig.desk_to_browser(&next).await, next);
    let reply = g711_rtp(0, 3, 0x0B0B_0B0B, 0x41);
    assert_eq!(rig.browser_to_desk(&reply).await, reply);
}

#[test]
fn a_twin_re_answered_into_the_relay_is_refused_by_name_and_keeps_its_association() {
    on_big_stack(async {
        if !opus_available() {
            return;
        }
        // Boxed: this test's future is large in a debug build, and the test thread's stack is not.
        let mut rig = Box::pin(rig(Shape::transcoded("sdes-dtls-to-relay"))).await;
        rig.handshake().await;
        let mut warmed = false;
        for sequence in 100..160u16 {
            let sealed = rig.phone.seal(&g711_rtp(8, sequence, 0x0A0A_0A0A, 0xD5));
            rig.desk
                .send_to(&sealed, rig.engine_near)
                .await
                .expect("a send");
            if rig
                .browser_receive(Duration::from_millis(100))
                .await
                .is_some()
            {
                warmed = true;
                break;
            }
        }
        assert!(warmed, "the twin is keyed");
        // B now answers the codec A speaks and nothing needs the audio: the answer resolves to the relay.
        let mut as_pcma = rig.shape.clone();
        as_pcma.callee_codec = (8, "PCMA/8000");
        let (before, answer) = Box::pin(renegotiate(
            &rig,
            callee_sdp(
                rig.addr_b,
                &as_pcma,
                &rig.certificate_b.fingerprint(),
                "active",
            ),
            ProfileFlags::default(),
        ))
        .await;
        assert_switch_refused(answer);
        assert_eq!(rig.kind(), PipelineKind::DtlsTranscryptMedia);
        assert_eq!(
            before,
            record_of(&rig.engine, rig.call_id),
            "the record is untouched"
        );
        assert_eq!(
            rig.engine.dtls_bridge().session_count(),
            1,
            "the live association is not torn down by the refusal"
        );
        // Still transcoding both ways afterwards.
        let sealed = rig.phone.seal(&g711_rtp(8, 500, 0x0A0A_0A0A, 0xD5));
        let mut heard = false;
        for _ in 0..40 {
            rig.desk
                .send_to(&sealed, rig.engine_near)
                .await
                .expect("send");
            if rig
                .browser_receive(Duration::from_millis(100))
                .await
                .is_some()
            {
                heard = true;
                break;
            }
        }
        assert!(heard, "A still reaches B");
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_switch_is_refused_before_anything_changes_when_the_desk_phone_answers_the_browsers_re_offer(
) {
    let mut rig = rig(Shape::same_codec("sdes-dtls-reversed")).await;
    rig.handshake().await;
    let packet = g711_rtp(0, 1, 0x0A0A_0A0A, 0x20);
    assert_eq!(rig.desk_to_browser(&packet).await, packet);
    ok_sdp_text(
        &reoffer_from(
            &rig.engine,
            rig.call_id,
            "b",
            callee_sdp(
                rig.addr_b,
                &rig.shape,
                &rig.certificate_b.fingerprint(),
                "active",
            ),
            ProfileFlags::default(),
        )
        .await,
    );
    let before = record_of(&rig.engine, rig.call_id);
    let moved = SocketAddr::new(rig.addr_a.ip(), rig.addr_a.port().wrapping_add(2));
    let a_answer = caller_sdp(moved, None, &rig.shape, &rig.caller_key).replace(
        "a=rtcp-mux\r\n",
        "a=rtcp-mux\r\na=sendonly\r\na=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuv\r\n",
    );
    let answer = rig
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: rig.call_id.into(),
                from_tag: "b".into(),
                to_tag: "a".into(),
                sdp: a_answer,
                profile: ProfileFlags {
                    noise_suppression: true,
                    ..Default::default()
                },
                association: None,
            },
        )
        .await;
    assert_switch_refused(answer);
    assert_eq!(
        before,
        record_of(&rig.engine, rig.call_id),
        "A's answer was not written to the call"
    );
    let next = g711_rtp(0, 2, 0x0A0A_0A0A, 0x21);
    assert_eq!(rig.desk_to_browser(&next).await, next);
    let reply = g711_rtp(0, 3, 0x0B0B_0B0B, 0x41);
    assert_eq!(rig.browser_to_desk(&reply).await, reply);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_re_answer_with_the_same_sdes_key_under_a_new_tag_keeps_the_callers_replay_window() {
    // RFC 3711 §3.4: the SRTCP replay state belongs to the key, not to the `a=crypto` tag. A re-offer
    // from A that repeats its key under another tag must keep the leg, or a replayed SRTCP packet
    // authenticates again and is sealed anew for B (its outbound index is fresh).
    let mut rig = rig(Shape::same_codec("sdes-dtls-retag")).await;
    rig.handshake().await;
    rig.desk_to_browser(&g711_rtp(0, 300, 0x0A0A_0A0A, 0x40))
        .await;
    let mut first = Vec::new();
    rig.phone
        .sends_rtcp
        .protect(&receiver_report(0x0A0A_0A0A), &mut first)
        .expect("seal");
    let mut second = Vec::new();
    rig.phone
        .sends_rtcp
        .protect(&receiver_report(0x0A0A_0A0A), &mut second)
        .expect("seal");
    for datagram in [&first, &second] {
        rig.desk
            .send_to(datagram, rig.engine_near)
            .await
            .expect("send");
        assert!(
            rig.browser_receive(Duration::from_millis(400))
                .await
                .is_some(),
            "the report reaches B"
        );
    }
    let mut retagged = rig.caller_key;
    retagged.tag = 2;
    let same = rig.shape.clone();
    ok_sdp_text(
        &reoffer_from(
            &rig.engine,
            rig.call_id,
            "a",
            caller_sdp(rig.addr_a, None, &same, &retagged),
            far_profile(&same),
        )
        .await,
    );
    answer_from_b(
        &rig.engine,
        rig.call_id,
        callee_sdp(
            rig.addr_b,
            &same,
            &rig.certificate_b.fingerprint(),
            "active",
        ),
        ProfileFlags::default(),
    )
    .await;
    rig.desk
        .send_to(&first, rig.engine_near)
        .await
        .expect("replay");
    assert!(
        rig.browser_receive(Duration::from_millis(400))
            .await
            .is_none(),
        "a replayed SRTCP packet is still dropped after the tag changed"
    );
}

#[tokio::test]
async fn an_sdes_caller_toward_a_dtls_callee_is_offered_by_the_negotiated_posture() {
    // The offer is accepted (it used to be refused as `secure-offerer-unsupported`).
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_phone, addr_a) = phone().await;
    let key = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
    let shape = Shape::same_codec("posture");
    let offer = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: "sdes-dtls-posture".into(),
                from_tag: "a".into(),
                sdp: caller_sdp(addr_a, None, &shape, &key),
                profile: far_profile(&shape),
                association: None,
            },
        )
        .await;
    let text = ok_sdp_text(&offer);
    let toward_b = sdp::parse(&text).expect("far offer");
    assert!(toward_b.dtls && toward_b.fingerprint.is_some(), "{text}");
    assert!(toward_b.crypto.is_empty(), "A's key is not B's: {text}");
    assert!(!text.contains("a=crypto"), "{text}");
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
    socket.send_to(&check, to).await.expect("send check");
    let mut buffer = [0u8; 2048];
    let (len, _) = timeout(Duration::from_secs(1), socket.recv_from(&mut buffer))
        .await
        .expect("the engine answers the check")
        .expect("recv");
    let response = siphon_rtp_stun::parse(&buffer[..len]).expect("parse response");
    assert_eq!(response.message_type, siphon_rtp_stun::BINDING_SUCCESS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sdes_caller_is_bridged_to_a_dtls_callee_behind_ice_lite() {
    // The usual WebRTC callee: ICE (the engine answers as ICE-lite) in front of the DTLS handshake.
    // RFC 8445 §12.1.1: nothing is sent toward B before one of its checks validates a source, and
    // the handshake then runs against that source.
    let engine = Engine::new(UdpLoopbackDatapath::new());
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let (desk, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let browser = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("bind b"),
    );
    let addr_b = browser.local_addr().expect("addr b");
    let certificate = DtlsCertificate::generate().expect("cert");
    let key = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
    let shape = Shape::same_codec("sdes-dtls-ice");
    let offered = offer_from_a(
        &engine,
        shape.call_id,
        caller_sdp(addr_a, None, &shape, &key),
        ProfileFlags {
            ice: Some("force".into()),
            ..far_profile(&shape)
        },
    )
    .await;
    assert!(
        offered.is_ice() && offered.ice_lite,
        "B is offered ICE-lite"
    );
    let fingerprint = offered.fingerprint.clone().expect("fingerprint");
    let b_sdp = format!(
        "{}a=ice-ufrag:BBBB\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbbbb\r\n",
        callee_sdp(addr_b, &shape, &certificate.fingerprint(), "active")
    );
    let answered = answer_from_b(&engine, shape.call_id, b_sdp, ProfileFlags::default()).await;
    assert_eq!(
        engine.calls.get(shape.call_id).expect("call").pipeline,
        PipelineKind::DtlsTranscrypt
    );
    // B's check validates its source and releases the handshake; B (`active`) is the DTLS client.
    nominate(&browser, offered.remote_rtp, &offered, "BBBB", 5).await;
    let mut leg = drive_peer_dtls(
        browser.clone(),
        offered.remote_rtp,
        &certificate,
        &fingerprint,
        siphon_rtp_dtls::DtlsRole::Client,
        true,
    )
    .await;
    // A's media, once A's own source is validated when the engine gave it ICE as well.
    if answered.is_ice() {
        nominate(&desk, answered.remote_rtp, &answered, "AAAA", 6).await;
    }
    let key_toward_a = *answered.crypto.first().expect("the engine's key toward A");
    let mut phone = DeskPhone::new(&key, &key_toward_a);
    let sealed = phone.seal(&g711_rtp(0, 9, 0x0A0A_0A0A, 0x20));
    let mut buffer = [0u8; 2048];
    let mut opened = None;
    for _ in 0..40 {
        desk.send_to(&sealed, answered.remote_rtp)
            .await
            .expect("send");
        if let Ok(Ok((len, _))) =
            timeout(Duration::from_millis(150), browser.recv_from(&mut buffer)).await
        {
            let mut plain = Vec::new();
            if (128..=191).contains(&buffer[0]) && leg.unprotect(&buffer[..len], &mut plain).is_ok()
            {
                opened = Some(plain);
                break;
            }
        }
    }
    assert_eq!(
        opened.expect("the browser receives the desk phone's audio"),
        g711_rtp(0, 9, 0x0A0A_0A0A, 0x20)
    );
}

#[tokio::test]
async fn an_sdes_callers_video_toward_a_dtls_callee_is_declined_while_its_audio_is_carried() {
    // The audio is transcrypted by the DTLS bridge. The video is not: it would need the same
    // re-keying on the video endpoints, so it is declined with the reason rather than relayed under
    // either keying alone.
    use super::call_video::anchor;
    use super::call_video_secure::{call_sdp, key};
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_a, a_addr) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (audio_key, video_key) = (key(1), key(2));
    let offered = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: "sdes-dtls-video".into(),
                from_tag: "a".into(),
                sdp: call_sdp((a_addr, Some(&audio_key)), (a_addr, Some(&video_key)), true),
                profile: ProfileFlags {
                    transport_protocol: Some("UDP/TLS/RTP/SAVPF".to_string()),
                    ..anchor()
                },
                association: None,
            },
        )
        .await;
    let CmdResult::Ok {
        video_declined,
        sdp: Some(toward_b),
        ..
    } = offered
    else {
        panic!("{offered:?}");
    };
    let reason = video_declined.expect("the video is declined");
    assert!(reason.contains("transcrypt"), "{reason}");
    assert!(
        !toward_b.contains("m=video") || toward_b.contains("m=video 0 "),
        "B is offered no live video: {toward_b}"
    );
}
