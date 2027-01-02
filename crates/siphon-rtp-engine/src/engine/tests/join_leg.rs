#![cfg(test)]

//! `join_leg`: a browser's keyed DTLS-SRTP leg (the lender) joined with a plain RTP or SDES caller's
//! leg (the host) in one relay, with no new handshake, no re-latch and no re-opened gate.

use super::dtls_both::{opus, opus_packet};
use super::dtls_sdes_transcrypt::on_big_stack;
use super::ice_lite_local::{
    bound_on, datagrams_within, lite_answer, lite_engine, nominate, Browser,
};
use super::*;
use siphon_rtp_codec::factory::{decoder_for, encoder_for};
use siphon_rtp_proto::JoinedLeg;

pub(super) const BROWSER_CALL: &str = "browser-call";
pub(super) const BROWSER_TAG: &str = "browser-tag";
pub(super) const CALLER_CALL: &str = "caller-call";
pub(super) const CALLER_TAG: &str = "caller-tag";
pub(super) const CALLEE_TAG: &str = "callee-tag";
pub(super) const BROWSER_SSRC: u32 = 0x0B0B_0B0B;
pub(super) const CALLER_SSRC: u32 = 0x0C0C_0C0C;
const LOUD: i16 = 9000;

/// How the caller (the host) is keyed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum HostKeying {
    Plain,
    Sdes,
    /// A browser of its own on a keyed DTLS-SRTP Opus leg (`DtlsBothMedia`-shaped once joined).
    Dtls,
}

/// A DTLS host's browser: its sockets, its keyed leg and the stream it sends.
pub(super) struct HostBrowser {
    pub(super) browser: Browser,
    pub(super) leg: SecureLeg,
    /// The browser's `a=fingerprint` value, as it signalled it.
    pub(super) fingerprint: String,
}

/// The host keyings a carried feature is proven on: the plain RTP caller of the first join, and a
/// DTLS-SRTP browser (both legs DTLS).
pub(super) const PLAIN_AND_DTLS: [HostKeying; 2] = [HostKeying::Plain, HostKeying::Dtls];

pub(super) const HOST_BROWSER_SSRC: u32 = 0x0D0D_0D0D;

/// A browser with a keyed DTLS-SRTP Opus leg, and a caller on plain or SDES PCMU, each on a call
/// of its own.
pub(super) struct Rig {
    pub(super) engine: Engine<UdpLoopbackDatapath>,
    pub(super) events: ConnectionEvents,
    pub(super) browser: Browser,
    pub(super) browser_leg: SecureLeg,
    pub(super) browser_media: SocketAddr,
    /// The host's socket: a plain or SDES caller's own, a DTLS host's browser's selected one.
    pub(super) caller: Arc<UdpSocket>,
    pub(super) caller_leg: Option<SecureLeg>,
    pub(super) caller_media: SocketAddr,
    /// A two-leg host's far party: its socket and the engine address it sends to.
    pub(super) callee: Option<(UdpSocket, SocketAddr)>,
    /// The host's call id (`CALLER_CALL` unless the rig was built to collide).
    pub(super) caller_call: String,
    /// The browser's `a=fingerprint` value (hash function and hex), as it signalled it.
    pub(super) browser_fingerprint: String,
    /// What the engine answered each party the first time.
    pub(super) browser_answer: String,
    pub(super) caller_answer: String,
    /// What the callee of a two-leg host was offered (the last description it received).
    pub(super) callee_offer: Option<String>,
    /// The host's own browser, when the host is keyed by DTLS-SRTP (`HostKeying::Dtls`).
    pub(super) host_browser: Option<HostBrowser>,
    /// The caller's separate RTCP port (RFC 3605 `a=rtcp`), when the rig was built with one.
    pub(super) caller_rtcp: Option<RtcpPort>,
    /// A two-leg host's callee's separate RTCP port, when the rig was built with one.
    pub(super) callee_rtcp: Option<RtcpPort>,
}

/// A party's RTCP port that is not its RTP port: its socket, and the engine address its RTCP is sent to.
pub(super) struct RtcpPort {
    pub(super) socket: UdpSocket,
    pub(super) engine: SocketAddr,
}

/// `text` with its `a=rtcp-mux` line replaced by an explicit RTCP port (RFC 3605).
fn with_rtcp_port(text: &str, port: u16) -> String {
    text.replace("a=rtcp-mux\r\n", &format!("a=rtcp:{port}\r\n"))
}

/// How a plain or SDES host presents itself to the engine, beyond its keying.
#[derive(Clone, Copy, Default)]
pub(super) struct HostShape {
    /// RTCP on a port of its own (RFC 3605 `a=rtcp`), on the caller's and, for a two-leg host, the
    /// callee's address.
    pub(super) separate_rtcp: bool,
    /// The `symmetric` profile flag: an open source gate, the latch following the first stream.
    pub(super) symmetric: bool,
    /// The caller signals a private address (RFC 5737 TEST-NET-1) it does not send from.
    pub(super) nat: bool,
    /// The `asymmetric` profile flag: the leg replies to its signalled address only, learning nothing.
    pub(super) asymmetric: bool,
}

pub(super) async fn separate_rtcp_rig(keying: HostKeying, two_leg: bool) -> Rig {
    shaped_rig(
        keying,
        two_leg,
        HostShape {
            separate_rtcp: true,
            ..HostShape::default()
        },
    )
    .await
}

pub(super) async fn shaped_rig(keying: HostKeying, two_leg: bool, shape: HostShape) -> Rig {
    build_rig(keying, two_leg, false, false, None, shape).await
}

/// The profile the host's answered or offered call is made with.
fn host_profile(shape: HostShape) -> ProfileFlags {
    let mut flags = Vec::new();
    if shape.symmetric {
        flags.push("symmetric".to_string());
    }
    if shape.asymmetric {
        flags.push("asymmetric".to_string());
    }
    ProfileFlags {
        flags,
        ..ProfileFlags::default()
    }
}

pub(super) fn join_command() -> Command {
    Command::JoinLeg {
        call_id: CALLER_CALL.into(),
        from_tag: CALLER_TAG.into(),
        leg: JoinedLeg {
            call_id: BROWSER_CALL.into(),
            from_tag: BROWSER_TAG.into(),
        },
    }
}

pub(super) fn unjoin_command() -> Command {
    Command::UnjoinLeg {
        call_id: CALLER_CALL.into(),
        from_tag: CALLER_TAG.into(),
    }
}

/// An `unjoin_leg` of `from_tag`, the kept leg of host call `call_id`.
pub(super) fn unjoin_command_of(call_id: &str, from_tag: &str) -> Command {
    Command::UnjoinLeg {
        call_id: call_id.into(),
        from_tag: from_tag.into(),
    }
}

pub(super) async fn rig(keying: HostKeying) -> Rig {
    build_rig(keying, false, false, false, None, HostShape::default()).await
}

/// [`rig`] on an engine with a pcap spool in `spool`, or [`two_leg_rig`] when `two_leg`.
pub(super) async fn spool_rig(keying: HostKeying, two_leg: bool, spool: &std::path::Path) -> Rig {
    build_rig(
        keying,
        two_leg,
        false,
        false,
        Some(spool),
        HostShape::default(),
    )
    .await
}

/// The host's call id lands in the call table's shard of the browser's.
pub(super) async fn colliding_rig() -> Rig {
    build_rig(
        HostKeying::Plain,
        false,
        true,
        false,
        None,
        HostShape::default(),
    )
    .await
}

/// The host is a relayed two-leg call (caller to callee, plain PCMU), not an answered one.
pub(super) async fn two_leg_rig() -> Rig {
    build_rig(
        HostKeying::Plain,
        true,
        false,
        false,
        None,
        HostShape::default(),
    )
    .await
}

/// [`two_leg_rig`] whose caller and callee both negotiate `telephone-event` (RFC 4733) as payload
/// type 101, so a DTMF block has events to hold back.
pub(super) async fn two_leg_rig_with_events() -> Rig {
    build_rig(
        HostKeying::Plain,
        true,
        false,
        true,
        None,
        HostShape::default(),
    )
    .await
}

/// A party's description, with the telephone-event payload type when `events`.
fn host_sdp(address: SocketAddr, events: bool) -> String {
    let base = sdp_for(address, true);
    if events {
        let with_type = base.replacen("RTP/AVP 0 8", "RTP/AVP 0 8 101", 1);
        format!("{with_type}a=rtpmap:101 telephone-event/8000\r\n")
    } else {
        base
    }
}

/// [`two_leg_rig`] with the caller on SDES-SRTP: a relayed pair of calls the engine bridges without
/// decoding.
pub(super) async fn two_leg_sdes_rig() -> Rig {
    build_rig(
        HostKeying::Sdes,
        true,
        false,
        false,
        None,
        HostShape::default(),
    )
    .await
}

/// A browser on a keyed DTLS-SRTP Opus leg of an `answer_local` call (ICE-lite, nominated, the
/// browser the DTLS server): the browser, its leg, the engine address it sends to, the engine's
/// answer and the browser's own fingerprint as signalled.
pub(super) async fn dtls_browser(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    tag: &str,
) -> (Browser, SecureLeg, SocketAddr, String, String) {
    dtls_browser_offered(engine, call_id, tag).await.key().await
}

/// A browser whose offer the engine has answered and whose handshake has not run: the engine waits
/// for its ICE check and its DTLS flights, as for a browser that connects late.
pub(super) struct PendingBrowser {
    browser: Browser,
    certificate: siphon_rtp_dtls::DtlsCertificate,
    answer: sdp::MediaInfo,
    answer_text: String,
    fingerprint: String,
}

impl PendingBrowser {
    /// The browser's connectivity check alone (RFC 8445 §7.3.1.5): the leg is validated, its DTLS
    /// handshake has not run.
    pub(super) async fn validate_ice(&self) {
        nominate(&self.browser.reflexive, &self.answer, 100, 1).await;
    }

    /// Connect now (ICE nomination, then the DTLS handshake), as [`dtls_browser`] returns it.
    pub(super) async fn key(self) -> (Browser, SecureLeg, SocketAddr, String, String) {
        let media = self.answer.remote_rtp;
        let engine_fingerprint = self.answer.fingerprint.clone().expect("engine fingerprint");
        nominate(&self.browser.reflexive, &self.answer, 100, 1).await;
        let leg = peer_dtls_handshake_server(
            self.browser.reflexive.clone(),
            self.browser.reflexive_address,
            media,
            &self.certificate,
            &engine_fingerprint,
        )
        .await;
        (self.browser, leg, media, self.answer_text, self.fingerprint)
    }
}

/// [`dtls_browser`] up to the engine's answer: the browser has not connected.
pub(super) async fn dtls_browser_offered(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    tag: &str,
) -> PendingBrowser {
    let browser = Browser::new().await;
    let certificate = siphon_rtp_dtls::DtlsCertificate::generate().expect("browser certificate");
    let fingerprint = certificate.fingerprint();
    let hex = fingerprint
        .bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let offer = browser.offer(&format!(
        "m=audio {} UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\n\
         a=fmtp:111 minptime=10;useinbandfec=1\r\na=rtcp-mux\r\na=setup:passive\r\n\
         a=fingerprint:{} {hex}\r\n",
        browser.signalled_address.port(),
        fingerprint.hash_function,
    ));
    let result = engine
        .handle(
            CLIENT,
            Command::AnswerLocal {
                call_id: call_id.into(),
                from_tag: tag.into(),
                sdp: offer,
                profile: Default::default(),
            },
        )
        .await;
    PendingBrowser {
        answer_text: ok_sdp_text(&result),
        answer: lite_answer(&result),
        fingerprint: format!("{} {hex}", fingerprint.hash_function),
        browser,
        certificate,
    }
}

async fn build_rig(
    keying: HostKeying,
    two_leg: bool,
    collide: bool,
    with_events: bool,
    spool: Option<&std::path::Path>,
    shape: HostShape,
) -> Rig {
    let engine = match spool {
        Some(spool) => super::ice_lite_local::lite_spool_engine(spool),
        None => lite_engine(),
    };
    let events = engine.register_client(CLIENT);
    let (browser, browser_leg, browser_media, browser_answer, browser_fingerprint) =
        dtls_browser(&engine, BROWSER_CALL, BROWSER_TAG).await;

    // With `collide`, the caller's call id is one the engine's call table stores in the same shard as
    // the browser's, so a guard held on one call blocks a lookup of the other.
    let caller_id = if collide {
        (0..100_000)
            .map(|n| format!("caller-call-{n}"))
            .find(|candidate| {
                let _held = engine.calls.get_mut(BROWSER_CALL);
                matches!(
                    engine.calls.try_get(candidate.as_str()),
                    dashmap::try_result::TryResult::Locked
                )
            })
            .expect("a colliding call id")
    } else {
        CALLER_CALL.to_string()
    };
    let (caller, caller_addr) = bound_on(5).await;
    let caller = Arc::new(caller);
    if keying == HostKeying::Dtls {
        assert!(!two_leg, "a two-leg DTLS host is built by its own rig");
        let (host, leg, media, answer, fingerprint) =
            dtls_browser(&engine, &caller_id, CALLER_TAG).await;
        return Rig {
            engine,
            events,
            browser,
            browser_leg,
            browser_media,
            caller: host.reflexive.clone(),
            caller_leg: None,
            caller_media: media,
            callee: None,
            caller_call: caller_id,
            browser_fingerprint,
            browser_answer,
            caller_answer: answer.clone(),
            callee_offer: None,
            host_browser: Some(HostBrowser {
                browser: host,
                leg,
                fingerprint,
            }),
            caller_rtcp: None,
            callee_rtcp: None,
        };
    }
    // A separate RTCP port of the caller's (RFC 3605), on the same address as its RTP port.
    let caller_rtcp_socket = if shape.separate_rtcp {
        Some(bound_on(5).await)
    } else {
        None
    };
    let (offer, caller_key) = match keying {
        HostKeying::Plain | HostKeying::Dtls => (host_sdp(caller_addr, with_events), None),
        HostKeying::Sdes => {
            let key = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
            (savp_answer_sdp(caller_addr, &key), Some(key))
        }
    };
    let offer = match &caller_rtcp_socket {
        Some((_, address)) => with_rtcp_port(&offer, address.port()),
        None => offer,
    };
    // A NATed caller signals an address it does not send from.
    let offer = if shape.nat {
        offer.replace(&caller_addr.ip().to_string(), "192.0.2.50")
    } else {
        offer
    };
    let mut callee = None;
    let mut callee_offer = None;
    let mut callee_rtcp = None;
    let result = if two_leg {
        let (callee_socket, callee_addr) = bound_on(6).await;
        let callee_rtcp_socket = if shape.separate_rtcp {
            Some(bound_on(6).await)
        } else {
            None
        };
        let offered = engine
            .handle(
                CLIENT,
                Command::Offer {
                    call_id: caller_id.clone(),
                    from_tag: CALLER_TAG.into(),
                    sdp: offer,
                    profile: host_profile(shape),
                    association: None,
                },
            )
            .await;
        let toward_callee = sdp::parse(&ok_sdp_text(&offered))
            .expect("offer")
            .remote_rtp;
        callee = Some((callee_socket, toward_callee));
        callee_offer = Some(ok_sdp_text(&offered));
        let callee_description = host_sdp(callee_addr, with_events);
        let callee_description = match &callee_rtcp_socket {
            Some((_, address)) => with_rtcp_port(&callee_description, address.port()),
            None => callee_description,
        };
        let answered = engine
            .handle(
                CLIENT,
                Command::Answer {
                    call_id: caller_id.clone(),
                    from_tag: CALLER_TAG.into(),
                    to_tag: CALLEE_TAG.into(),
                    sdp: callee_description,
                    profile: Default::default(),
                    association: None,
                },
            )
            .await;
        if let Some((socket, _)) = callee_rtcp_socket {
            let engine_rtcp = sdp::parse(&ok_sdp_text(&offered))
                .expect("offer")
                .remote_rtcp;
            callee_rtcp = Some(RtcpPort {
                socket,
                engine: engine_rtcp,
            });
        }
        answered
    } else {
        engine
            .handle(
                CLIENT,
                Command::AnswerLocal {
                    call_id: caller_id.clone(),
                    from_tag: CALLER_TAG.into(),
                    sdp: offer,
                    profile: host_profile(shape),
                },
            )
            .await
    };
    let answered = sdp::parse(&ok_sdp_text(&result)).expect("caller answer");
    let caller_leg = caller_key.map(|key| SecureLeg::new(&key.key, &answered.crypto[0].key));
    let caller_rtcp = caller_rtcp_socket.map(|(socket, _)| RtcpPort {
        socket,
        engine: answered.remote_rtcp,
    });
    Rig {
        engine,
        events,
        browser,
        browser_leg,
        browser_media,
        caller,
        caller_leg,
        caller_media: answered.remote_rtp,
        callee,
        caller_call: caller_id,
        browser_fingerprint,
        browser_answer,
        caller_answer: ok_sdp_text(&result),
        callee_offer,
        host_browser: None,
        caller_rtcp,
        callee_rtcp,
    }
}

/// One 20 ms Opus RTP packet (payload type 111) of `ssrc`: its tone, or `loud` false its silence.
pub(super) fn opus_frame(
    encoder: &mut Box<dyn siphon_rtp_codec::Encoder>,
    sequence: u16,
    ssrc: u32,
    loud: bool,
) -> Vec<u8> {
    if loud {
        return opus_packet(encoder, sequence, ssrc);
    }
    let mut payload = [0u8; 512];
    let silence = vec![0i16; encoder.frame_samples()];
    let written = encoder.encode(&silence, &mut payload).expect("encode opus");
    let mut packet = vec![0x80, 111];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&(u32::from(sequence) * 960).to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(&payload[..written]);
    packet
}

/// The first Opus frame `leg` opens within `window` on `socket`, decoded; whether it is loud. `None`
/// when none arrived. Counts the DTLS records seen (RFC 7983 §7: first byte 20..=63) in `dtls_records`.
pub(super) async fn opus_loud_within(
    socket: &UdpSocket,
    leg: &mut SecureLeg,
    window: Duration,
    dtls_records: &mut usize,
) -> Option<bool> {
    let deadline = tokio::time::Instant::now() + window;
    let mut buffer = [0u8; 2048];
    let mut decoder = decoder_for(&opus()).expect("opus decoder");
    let mut heard = None;
    while let Ok(Ok((length, _))) =
        tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await
    {
        if (20..=63).contains(&buffer[0]) {
            *dtls_records += 1;
            continue;
        }
        if !(128..=191).contains(&buffer[0]) || (192..=223).contains(&buffer[1]) {
            continue;
        }
        let mut clear = Vec::new();
        if leg.unprotect(&buffer[..length], &mut clear).is_err() {
            continue;
        }
        if clear.len() > 12 && (clear[1] & 0x7F) == 111 {
            let mut pcm = vec![0i16; 5760];
            if let Ok(count) = decoder.decode(&clear[12..], &mut pcm) {
                let energy: i64 = pcm[..count].iter().map(|&s| i64::from(s).abs()).sum();
                let loud = count > 0 && energy / (count as i64) > 1500;
                heard = Some(heard.unwrap_or(false) || loud);
                if loud {
                    return heard;
                }
            }
        }
    }
    heard
}

impl Rig {
    pub(super) fn join_cmd(&self) -> Command {
        Command::JoinLeg {
            call_id: self.caller_call.clone(),
            from_tag: CALLER_TAG.into(),
            leg: JoinedLeg {
                call_id: BROWSER_CALL.into(),
                from_tag: BROWSER_TAG.into(),
            },
        }
    }

    pub(super) async fn join(&self) -> CmdResult {
        self.engine.handle(CLIENT, self.join_cmd()).await
    }

    pub(super) async fn join_ok(&self) {
        let joined = self.join().await;
        assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
    }

    /// The browser sends `count` 20 ms Opus frames from `first` on, sealed under its own keys, to the
    /// engine endpoint of its call.
    pub(super) async fn browser_sends(&mut self, first: u16, count: u16) {
        let from = self.browser.reflexive.clone();
        self.browser_sends_from(&from, first, count).await;
    }

    /// [`Rig::browser_sends`] from the browser's socket `from`.
    pub(super) async fn browser_sends_from(&mut self, from: &UdpSocket, first: u16, count: u16) {
        let mut encoder = encoder_for(&opus()).expect("opus encoder");
        for sequence in first..first + count {
            self.send_browser_frame(from, &mut encoder, sequence, true)
                .await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// One 20 ms Opus frame of the browser: its tone, or `loud` false its silence.
    async fn send_browser_frame(
        &mut self,
        from: &UdpSocket,
        encoder: &mut Box<dyn siphon_rtp_codec::Encoder>,
        sequence: u16,
        loud: bool,
    ) {
        let packet = opus_frame(encoder, sequence, BROWSER_SSRC, loud);
        let mut sealed = Vec::new();
        self.browser_leg
            .protect(&packet, &mut sealed)
            .expect("browser SRTP");
        from.send_to(&sealed, self.browser_media)
            .await
            .expect("browser send");
    }

    /// The caller sends `count` loud 20 ms PCMU frames from `first` on.
    pub(super) async fn caller_sends(&mut self, first: u16, count: u16) {
        for sequence in first..first + count {
            self.send_caller_frame(sequence, true).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// One 20 ms PCMU frame of the caller: a loud square wave, or `loud` false silence.
    async fn send_caller_frame(&mut self, sequence: u16, loud: bool) {
        if let Some(host) = self.host_browser.as_mut() {
            let mut encoder = encoder_for(&opus()).expect("opus encoder");
            let packet = opus_frame(&mut encoder, sequence, HOST_BROWSER_SSRC, loud);
            let mut sealed = Vec::new();
            host.leg.protect(&packet, &mut sealed).expect("host SRTP");
            host.browser
                .reflexive
                .send_to(&sealed, self.caller_media)
                .await
                .expect("host browser send");
            return;
        }
        // A 500 Hz square wave: Opus high-passes a constant level away.
        let level = if loud { LOUD } else { 0 };
        let (high, low) = (ulaw_byte(level), ulaw_byte(-level));
        let mut packet = ulaw_rtp_packet(sequence, CALLER_SSRC, high);
        for (index, byte) in packet[12..].iter_mut().enumerate() {
            *byte = if (index / 8) % 2 == 0 { high } else { low };
        }
        let wire = match self.caller_leg.as_mut() {
            Some(leg) => {
                let mut sealed = Vec::new();
                leg.protect(&packet, &mut sealed).expect("caller SRTP");
                sealed
            }
            None => packet,
        };
        self.caller
            .send_to(&wire, self.caller_media)
            .await
            .expect("caller send");
    }

    /// Both parties send in the same 20 ms ticks, as live parties do, `count` ticks: a frame from the
    /// caller (sequence from `caller_first`) and one from the browser (from `browser_first`), each
    /// the party's tone when it is `speaks` and silence when not.
    pub(super) async fn both_send(
        &mut self,
        (caller_first, browser_first): (u16, u16),
        count: u16,
        speaks: (bool, bool),
    ) {
        let from = self.browser.reflexive.clone();
        let mut encoder = encoder_for(&opus()).expect("opus encoder");
        for tick in 0..count {
            self.send_caller_frame(caller_first + tick, speaks.0).await;
            self.send_browser_frame(&from, &mut encoder, browser_first + tick, speaks.1)
                .await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Whether a PCMU packet with loud audio reaches the caller within `window`: the browser's Opus
    /// transcoded (comfort noise is quiet).
    pub(super) async fn caller_hears_loud(&mut self, window: Duration) -> bool {
        let mut records = 0;
        self.caller_hears_loud_counting(window, &mut records).await
    }

    /// [`Rig::caller_hears_loud`], counting the DTLS records a DTLS host's socket is sent.
    pub(super) async fn caller_hears_loud_counting(
        &mut self,
        window: Duration,
        records: &mut usize,
    ) -> bool {
        if let Some(host) = self.host_browser.as_mut() {
            return opus_loud_within(&host.browser.reflexive, &mut host.leg, window, records).await
                == Some(true);
        }
        let deadline = tokio::time::Instant::now() + window;
        let mut buffer = [0u8; 2048];
        while let Ok(Ok((length, from))) =
            tokio::time::timeout_at(deadline, self.caller.recv_from(&mut buffer)).await
        {
            if from != self.caller_media || !(128..=191).contains(&buffer[0]) {
                continue;
            }
            let mut clear = Vec::new();
            let rtp: &[u8] = match self.caller_leg.as_mut() {
                Some(leg) => {
                    if leg.unprotect(&buffer[..length], &mut clear).is_err() {
                        continue;
                    }
                    &clear
                }
                None => &buffer[..length],
            };
            if rtp.len() > 12
                && (rtp[1] & 0x7F) == 0
                && rtp[12..].iter().any(|&byte| ((!byte >> 4) & 7) >= 4)
            {
                return true;
            }
        }
        false
    }

    /// The first Opus frame the browser decrypts within `window`, decoded; whether it is loud.
    /// `None` when none arrived. Records every datagram class seen in `dtls_records`.
    pub(super) async fn browser_hears_loud(
        &mut self,
        window: Duration,
        dtls_records: &mut usize,
    ) -> Option<bool> {
        let socket = self.browser.reflexive.clone();
        self.browser_hears_loud_on(&socket, window, dtls_records)
            .await
    }

    /// [`Rig::browser_hears_loud`] on the browser's socket `socket`.
    pub(super) async fn browser_hears_loud_on(
        &mut self,
        socket: &UdpSocket,
        window: Duration,
        dtls_records: &mut usize,
    ) -> Option<bool> {
        opus_loud_within(socket, &mut self.browser_leg, window, dtls_records).await
    }

    /// A lender of the same ids as the one that ended: a new browser with its own association, on a
    /// call of its own, which the host can join as the first did.
    pub(super) async fn replace_lender(&mut self) {
        let (browser, leg, media, answer, fingerprint) =
            dtls_browser(&self.engine, BROWSER_CALL, BROWSER_TAG).await;
        self.browser = browser;
        self.browser_leg = leg;
        self.browser_media = media;
        self.browser_answer = answer;
        self.browser_fingerprint = fingerprint;
    }

    /// A host of the same ids as the one that ended, keyed as `keying` says (plain or DTLS): a new
    /// caller on a call of its own, which can join the lender.
    pub(super) async fn replace_host(&mut self, keying: HostKeying) {
        self.caller_call = CALLER_CALL.to_string();
        if keying == HostKeying::Dtls {
            let (host, leg, media, answer, fingerprint) =
                dtls_browser(&self.engine, CALLER_CALL, CALLER_TAG).await;
            self.caller = host.reflexive.clone();
            self.caller_media = media;
            self.caller_answer = answer;
            self.host_browser = Some(HostBrowser {
                browser: host,
                leg,
                fingerprint,
            });
            return;
        }
        assert_eq!(keying, HostKeying::Plain, "a plain or DTLS host");
        let (caller, address) = bound_on(5).await;
        let result = self
            .engine
            .handle(
                CLIENT,
                Command::AnswerLocal {
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLER_TAG.into(),
                    sdp: host_sdp(address, false),
                    profile: Default::default(),
                },
            )
            .await;
        let answered = sdp::parse(&ok_sdp_text(&result)).expect("caller answer");
        self.caller = Arc::new(caller);
        self.caller_media = answered.remote_rtp;
        self.caller_answer = ok_sdp_text(&result);
        self.host_browser = None;
    }

    pub(super) fn kinds(&self) -> (PipelineKind, PipelineKind) {
        let kind = |id: &str| self.engine.calls.get(id).expect("call").pipeline;
        (kind(&self.caller_call), kind(BROWSER_CALL))
    }

    pub(super) fn events_of(&mut self) -> Vec<Event> {
        self.events.try_iter().collect()
    }
}

// ----------------------------------------------------------------------------------------------
// P30: the red-on-main tests.

/// The characterization of P30: a fresh call built for a browser that already holds a keyed
/// association never keys (the browser does not handshake again, RFC 8842 §5.5), so nothing the
/// caller sends reaches it.
#[test]
fn a_fresh_call_for_a_keyed_browser_never_keys() {
    on_big_stack(fresh_call_never_keys());
}

async fn fresh_call_never_keys() {
    let rig = rig(HostKeying::Plain).await;
    rig.engine.set_dtls_key_wait(Duration::from_millis(600));
    // The same browser, offered again under a call id of its own: the browser keeps its old
    // association and does not answer the new endpoint.
    let certificate = siphon_rtp_dtls::DtlsCertificate::generate().expect("certificate");
    let fingerprint = certificate.fingerprint();
    let hex = fingerprint
        .bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let offer = rig.browser.offer(&format!(
        "m=audio {} UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\na=rtcp-mux\r\n\
         a=setup:passive\r\na=fingerprint:{} {hex}\r\n",
        rig.browser.signalled_address.port(),
        fingerprint.hash_function,
    ));
    let result = rig
        .engine
        .handle(
            CLIENT,
            Command::AnswerLocal {
                call_id: "fresh-call".into(),
                from_tag: "fresh-tag".into(),
                sdp: offer,
                profile: Default::default(),
            },
        )
        .await;
    let fresh = sdp::parse(&ok_sdp_text(&result))
        .expect("answer")
        .remote_rtp;
    let endpoint = rig
        .engine
        .calls
        .get("fresh-call")
        .map(|call| call.near.rtp.id)
        .expect("fresh call");
    assert_ne!(
        fresh, rig.browser_media,
        "a new endpoint, as the bridge builds today"
    );
    let waited = timeout(Duration::from_secs(10), rig.engine.await_dtls_key(endpoint))
        .await
        .expect("the wait is bounded");
    assert_ne!(
        waited,
        crate::dtls_bridge::KeyWait::Keyed,
        "the browser never handshakes with the fresh endpoint"
    );
}

#[test]
fn join_leg_answers_ok_with_no_sdp_and_the_kinds_follow() {
    on_big_stack(answers_ok_and_kinds_follow());
}

async fn answers_ok_and_kinds_follow() {
    let rig = rig(HostKeying::Plain).await;
    let joined = rig.join().await;
    match joined {
        CmdResult::Ok { sdp, to_tag, .. } => {
            assert!(sdp.is_none() && to_tag.is_none(), "nothing is signalled");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
    assert!(rig.engine.media().is_media_call(CALLER_CALL));
    assert!(
        !rig.engine.media().is_media_call(BROWSER_CALL),
        "the lent call has no actor of its own"
    );
}

async fn opus_to_pcmu_and_back(keying: HostKeying) {
    let mut rig = rig(keying).await;
    rig.join_ok().await;
    let mut dtls_records = 0;
    // Browser to caller: Opus SRTP in, PCMU out.
    rig.browser_sends(100, 40).await;
    let mut heard_by_caller = false;
    for round in 0..3u16 {
        rig.browser_sends(200 + round * 20, 20).await;
        if rig.caller_hears_loud(Duration::from_millis(300)).await {
            heard_by_caller = true;
            break;
        }
    }
    assert!(
        heard_by_caller,
        "the browser's Opus reaches the caller as PCMU"
    );
    // Caller to browser: PCMU in, Opus SRTP out, under the keys the browser already holds.
    let mut heard_by_browser = false;
    for round in 0..3u16 {
        rig.caller_sends(300 + round * 20, 20).await;
        if rig
            .browser_hears_loud(Duration::from_millis(400), &mut dtls_records)
            .await
            == Some(true)
        {
            heard_by_browser = true;
            break;
        }
    }
    assert!(
        heard_by_browser,
        "the caller's PCMU reaches the browser as Opus SRTP"
    );
    assert_eq!(
        dtls_records, 0,
        "no new DTLS record crossed the browser's socket (RFC 8842 §5.5)"
    );
}

#[test]
fn a_plain_caller_and_a_keyed_browser_talk_through_the_join_without_a_new_handshake() {
    on_big_stack(opus_to_pcmu_and_back(HostKeying::Plain));
}

#[test]
fn an_sdes_caller_and_a_keyed_browser_talk_through_the_join() {
    on_big_stack(opus_to_pcmu_and_back(HostKeying::Sdes));
}

/// The browser's SRTP replay window and rollover continue across the join: a datagram the browser
/// sent before it is still a replay after it (a re-keyed context would accept it again).
#[test]
fn the_browsers_replay_window_continues_across_the_join() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        // One loud packet before the join, kept as it went out.
        let mut encoder = encoder_for(&opus()).expect("encoder");
        let packet = opus_packet(&mut encoder, 50, BROWSER_SSRC);
        let mut sealed = Vec::new();
        rig.browser_leg.protect(&packet, &mut sealed).expect("seal");
        rig.browser
            .reflexive
            .send_to(&sealed, rig.browser_media)
            .await
            .expect("send");
        tokio::time::sleep(Duration::from_millis(100)).await;
        rig.join_ok().await;
        // Drain whatever the caller has been sent so far, then replay.
        let _ = datagrams_within(&rig.caller, Duration::from_millis(100)).await;
        for _ in 0..15 {
            rig.browser
                .reflexive
                .send_to(&sealed, rig.browser_media)
                .await
                .expect("replay");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !rig.caller_hears_loud(Duration::from_millis(300)).await,
            "a replayed datagram is refused after the join, as before it"
        );
        rig.browser_sends(60, 30).await;
        assert!(
            rig.caller_hears_loud(Duration::from_millis(400)).await,
            "fresh audio still flows"
        );
    });
}

/// Aborts the process if a test is still running after `seconds`: a join that deadlocks on a std lock
/// blocks its thread, which no async timeout can interrupt.
pub(super) struct Watchdog(Arc<std::sync::atomic::AtomicBool>);

pub(super) fn watchdog(seconds: u64) -> Watchdog {
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = done.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(seconds));
        if !seen.load(std::sync::atomic::Ordering::SeqCst) {
            eprintln!("WATCHDOG: the test deadlocked");
            std::process::abort();
        }
    });
    Watchdog(done)
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}
