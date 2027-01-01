#![cfg(test)]

//! A browser on a single-leg call served by the ICE-lite responder, with no `--ice-full`.
//!
//! The browser is modelled by what matters here: it signals one address in its SDP, but its
//! connectivity checks and media come from another (a peer-reflexive transport, RFC 8445 §7.3.1.3),
//! so any egress that follows the signalled `c=` is visible. The engine's egress is withheld until a
//! nominated check validates a source (RFC 8445 §12) and then follows it, on a local leg (the media
//! actor) and on a takeover leg (the WebSocket bridge) alike.

use super::*;
use crate::srtp_bridge::run_redirect_dispatcher;

pub(super) const BROWSER_UFRAG: &str = "BRWSRU";
pub(super) const BROWSER_PWD: &str = "browserpasswordbrowser";
const QUIET: Duration = Duration::from_millis(400);

/// A browser behind NAT: the address it signals, the address it really sends from, and a second
/// transport it can move to.
pub(super) struct Browser {
    pub(super) signalled: UdpSocket,
    pub(super) signalled_address: SocketAddr,
    pub(super) reflexive: Arc<UdpSocket>,
    pub(super) reflexive_address: SocketAddr,
    /// A second interface of the browser's, signalled as a candidate of its own: the pair a later
    /// nomination may move to (docs/security-and-nat.md §4 layer 4, "a later nomination").
    pub(super) moved: Arc<UdpSocket>,
    pub(super) moved_address: SocketAddr,
}

pub(super) async fn bound_on(octet: u8) -> (UdpSocket, SocketAddr) {
    let socket = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, octet), 0))
        .await
        .expect("bind");
    let address = socket.local_addr().expect("address");
    (socket, address)
}

impl Browser {
    pub(super) async fn new() -> Self {
        let (signalled, signalled_address) = bound_on(1).await;
        let (reflexive, reflexive_address) = bound_on(2).await;
        let (moved, moved_address) = bound_on(3).await;
        Self {
            signalled,
            signalled_address,
            reflexive: Arc::new(reflexive),
            reflexive_address,
            moved: Arc::new(moved),
            moved_address,
        }
    }

    /// The browser's offer: ICE credentials and the candidates it signals (its signalled address and
    /// its second interface), plus `media` (the `m=` section and its attributes).
    pub(super) fn offer(&self, media: &str) -> String {
        self.offer_with(BROWSER_UFRAG, BROWSER_PWD, media)
    }

    /// As [`Browser::offer`], under credentials of the caller's choosing (an ICE restart carries
    /// new ones).
    pub(super) fn offer_with(&self, ufrag: &str, pwd: &str, media: &str) -> String {
        format!(
            "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
             a=ice-ufrag:{ufrag}\r\na=ice-pwd:{pwd}\r\n\
             {media}\
             a=candidate:1 1 udp 2130706431 {ip} {port} typ host\r\n\
             a=candidate:2 1 udp 2130706175 {moved_ip} {moved_port} typ host\r\n",
            ip = self.signalled_address.ip(),
            port = self.signalled_address.port(),
            moved_ip = self.moved_address.ip(),
            moved_port = self.moved_address.port(),
        )
    }

    pub(super) fn plain_offer(&self) -> String {
        self.offer(&format!(
            "m=audio {} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=rtcp-mux\r\n",
            self.signalled_address.port()
        ))
    }

    pub(super) fn dtls_offer(
        &self,
        fingerprint: &siphon_rtp_dtls::Fingerprint,
        setup: &str,
    ) -> String {
        let hex = fingerprint
            .bytes
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        self.offer(&format!(
            "m=audio {} UDP/TLS/RTP/SAVPF 0\r\na=rtpmap:0 PCMU/8000\r\na=rtcp-mux\r\n\
             a=setup:{setup}\r\na=fingerprint:{} {hex}\r\n",
            self.signalled_address.port(),
            fingerprint.hash_function,
        ))
    }
}

pub(super) fn lite_engine() -> Engine<UdpLoopbackDatapath> {
    let engine = Engine::new(UdpLoopbackDatapath::new()); // no `--ice-full`
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    engine
}

/// [`lite_engine`] with a pcap spool in `spool` (a capture can be started on its calls).
pub(super) fn lite_spool_engine(spool: &std::path::Path) -> Engine<UdpLoopbackDatapath> {
    let engine = super::pcap_capture::engine_with_spool(spool);
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    engine
}

/// The engine's answer, checked to be an ICE-lite one with credentials of its own.
pub(super) fn lite_answer(result: &CmdResult) -> sdp::MediaInfo {
    let text = ok_sdp_text(result);
    assert!(
        text.contains("a=ice-lite"),
        "the answer says the engine is an ICE-lite agent (RFC 8445 §5.1.1): {text}"
    );
    let answer = sdp::parse(&text).expect("answer sdp");
    assert!(answer.is_ice(), "the answer keeps ICE for the browser");
    assert_ne!(
        answer.ice_ufrag.as_deref(),
        Some(BROWSER_UFRAG),
        "the engine's own credentials, not the browser's echoed back"
    );
    assert!(
        !answer.candidates.is_empty(),
        "the answer carries the engine's host candidates"
    );
    answer
}

/// Send a nominating check (USE-CANDIDATE) from `socket` and wait for the engine's Binding success.
/// Anything else the engine sends the socket in the meantime is skipped.
pub(super) async fn nominate(
    socket: &UdpSocket,
    answer: &sdp::MediaInfo,
    priority: u32,
    transaction: u8,
) {
    assert!(
        try_nominate(socket, answer, BROWSER_UFRAG, priority, transaction).await,
        "the engine did not answer the check"
    );
}

/// Send a nominating check naming the browser's own `ufrag`, and report whether the engine answered
/// it within a short wait.
pub(super) async fn try_nominate(
    socket: &UdpSocket,
    answer: &sdp::MediaInfo,
    browser_ufrag: &str,
    priority: u32,
    transaction: u8,
) -> bool {
    let username = format!(
        "{}:{browser_ufrag}",
        answer.ice_ufrag.as_deref().expect("engine ufrag")
    );
    let check = siphon_rtp_stun::client::binding_request_ice(
        &[transaction; 12],
        &username,
        answer.ice_pwd.as_deref().expect("engine pwd").as_bytes(),
        priority,
        siphon_rtp_stun::client::IceRole::Controlling(1),
        true,
    );
    socket
        .send_to(&check, answer.remote_rtp)
        .await
        .expect("check");
    let mut buffer = [0u8; 2048];
    for _ in 0..10 {
        let Ok(Ok((length, _))) =
            timeout(Duration::from_millis(50), socket.recv_from(&mut buffer)).await
        else {
            continue;
        };
        if siphon_rtp_stun::parse(&buffer[..length])
            .is_ok_and(|message| message.message_type == siphon_rtp_stun::BINDING_SUCCESS)
        {
            return true;
        }
    }
    false
}

/// How many datagrams of any kind reach `socket` within `window`.
pub(super) async fn datagrams_within(socket: &UdpSocket, window: Duration) -> usize {
    let deadline = tokio::time::Instant::now() + window;
    let mut buffer = [0u8; 2048];
    let mut count = 0;
    while let Ok(Ok(_)) = tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await {
        count += 1;
    }
    count
}

/// Wait for one RTP packet from `engine_media` on `socket`; the packet's bytes.
pub(super) async fn rtp_from(
    socket: &UdpSocket,
    engine_media: SocketAddr,
    window: Duration,
) -> Option<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + window;
    let mut buffer = [0u8; 2048];
    while let Ok(Ok((length, from))) =
        tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await
    {
        let rtp = buffer
            .first()
            .is_some_and(|first| (128..=191).contains(first))
            && !matches!(buffer[1] & 0x7F, 72..=76);
        if rtp {
            assert_eq!(from, engine_media, "media leaves the leg's own socket");
            return Some(buffer[..length].to_vec());
        }
    }
    None
}

/// A two second constant-level prompt, as a blob.
fn prompt() -> PlayMediaSource {
    use siphon_rtp_media::fanout::MediaSink as _;
    let mut recorder = siphon_rtp_media::wav::WavRecorder::new(8000, 1);
    recorder.write_pcm(&[6000i16; 16_000]);
    PlayMediaSource::Blob {
        data: recorder.into_wav(),
    }
}

pub(super) async fn play_prompt(engine: &Engine<UdpLoopbackDatapath>, call_id: &str) {
    let played = engine
        .handle(
            CLIENT,
            Command::PlayMedia {
                call_id: call_id.into(),
                from_tag: "tag-a".into(),
                source: prompt(),
                repeat_times: None,
                start_pos_ms: None,
                duration_ms: None,
                overlay: false,
                gain_decibels: None,
                to_tag: None,
            },
        )
        .await;
    assert!(
        matches!(played, CmdResult::Ok { .. }),
        "the prompt starts: {played:?}"
    );
}

pub(super) async fn answer_local_plain(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    offer: String,
) -> sdp::MediaInfo {
    let result = engine
        .handle(
            CLIENT,
            Command::AnswerLocal {
                call_id: call_id.into(),
                from_tag: "tag-a".into(),
                sdp: offer,
                profile: Default::default(),
            },
        )
        .await;
    lite_answer(&result)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_local_leg_sends_its_prompt_to_the_source_the_browsers_check_validated() {
    let engine = lite_engine();
    let _events = engine.register_client(CLIENT);
    let browser = Browser::new().await;
    let answer = answer_local_plain(&engine, "lite-local", browser.plain_offer()).await;
    let engine_media = answer.remote_rtp;
    play_prompt(&engine, "lite-local").await;

    // RFC 8445 §12: no valid pair yet, so the prompt (and the comfort noise behind it) goes nowhere
    // at all, least of all to the signalled `c=`.
    let (to_signalled, to_reflexive) = tokio::join!(
        datagrams_within(&browser.signalled, QUIET),
        datagrams_within(&browser.reflexive, QUIET)
    );
    assert_eq!(to_signalled, 0, "nothing is sent to the signalled address");
    assert_eq!(to_reflexive, 0, "nothing is sent before a check validates");

    // Validated: the prompt reaches the browser's real transport, and still not the `c=`.
    nominate(&browser.reflexive, &answer, 100, 1).await;
    let prompt_byte = ulaw_byte(6000);
    let mut heard_prompt = false;
    for _ in 0..100 {
        let Some(packet) =
            rtp_from(&browser.reflexive, engine_media, Duration::from_millis(100)).await
        else {
            continue;
        };
        if packet[12..].contains(&prompt_byte) {
            heard_prompt = true;
            break;
        }
    }
    assert!(heard_prompt, "the prompt reaches the validated source");
    assert_eq!(
        datagrams_within(&browser.signalled, QUIET).await,
        0,
        "the signalled address never gets media"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_local_leg_hears_only_the_validated_source() {
    let engine = lite_engine();
    let mut events = engine.register_client(CLIENT);
    let browser = Browser::new().await;
    let answer = answer_local_plain(&engine, "lite-ingress", browser.plain_offer()).await;
    let engine_media = answer.remote_rtp;

    // A stranger, and then the browser, speak to the leg while the caller is recorded: only the
    // validated source's audio (a positive sample) may be heard, never the stranger's (negative).
    nominate(&browser.reflexive, &answer, 100, 1).await;
    let (stranger, _) = bound_on(4).await;
    let validated = browser.reflexive.clone();
    let samples = record_caller_while(&engine, &mut events, "lite-ingress", async move {
        for sequence in 0..10u16 {
            stranger
                .send_to(&ulaw_rtp_packet(sequence, 0x0505_0505, 0x20), engine_media)
                .await
                .expect("stranger send");
            validated
                .send_to(
                    &ulaw_rtp_packet(100 + sequence, 0x0A0A_0A0A, 0xA0),
                    engine_media,
                )
                .await
                .expect("browser send");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        samples.iter().any(|&sample| sample > 1000),
        "the validated source is heard"
    );
    assert!(
        samples.iter().all(|&sample| sample > -1000),
        "a stranger's audio never reaches the leg"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_local_leg_follows_a_later_nomination_to_the_new_source() {
    let engine = lite_engine();
    let _events = engine.register_client(CLIENT);
    let browser = Browser::new().await;
    let answer = answer_local_plain(&engine, "lite-move", browser.plain_offer()).await;
    let engine_media = answer.remote_rtp;
    play_prompt(&engine, "lite-move").await;

    nominate(&browser.reflexive, &answer, 100, 1).await;
    assert!(
        rtp_from(&browser.reflexive, engine_media, Duration::from_secs(3))
            .await
            .is_some(),
        "egress goes to the first validated source"
    );

    // The browser moves (a later nomination of its other signalled pair, sending from there):
    // egress follows.
    nominate(&browser.moved, &answer, 200, 2).await;
    browser
        .moved
        .send_to(&ulaw_rtp_packet(1, 0x0A0A_0A0A, 0xA0), engine_media)
        .await
        .expect("browser media from the new pair");
    // Whatever was already in flight toward the old source is drained first.
    let _ = datagrams_within(&browser.reflexive, Duration::from_millis(200)).await;
    assert!(
        rtp_from(&browser.moved, engine_media, Duration::from_secs(3))
            .await
            .is_some(),
        "egress follows the new nomination"
    );
    assert_eq!(
        datagrams_within(&browser.reflexive, QUIET).await,
        0,
        "the old source is no longer sent to"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_takeover_leg_bridges_a_browser_through_the_validated_source() {
    let (ws_uri, frames, downlink) = takeover_ws_server().await;
    let engine = lite_engine();
    let browser = Browser::new().await;
    let result = engine
        .handle(
            CLIENT,
            Command::AnswerLocal {
                call_id: "lite-takeover".into(),
                from_tag: "tag-a".into(),
                sdp: browser.plain_offer(),
                profile: ProfileFlags {
                    ws_uri: Some(ws_uri),
                    ..Default::default()
                },
            },
        )
        .await;
    let answer = lite_answer(&result);
    let engine_media = answer.remote_rtp;
    assert!(engine.ws().is_ws_call("lite-takeover"));
    expect_ws_start(&frames).await;

    // Before a check validates a source: nothing is sent, and no audio is taken from anyone.
    let (stranger, _) = bound_on(4).await;
    for sequence in 0..5u16 {
        stranger
            .send_to(&ulaw_rtp_packet(sequence, 0x0505_0505, 0xFF), engine_media)
            .await
            .expect("stranger send");
        browser
            .reflexive
            .send_to(&ulaw_rtp_packet(sequence, 0x0A0A_0A0A, 0xFF), engine_media)
            .await
            .expect("early send");
    }
    let (to_signalled, to_reflexive) = tokio::join!(
        datagrams_within(&browser.signalled, QUIET),
        datagrams_within(&browser.reflexive, QUIET)
    );
    assert_eq!(to_signalled, 0, "nothing is sent to the signalled address");
    assert_eq!(to_reflexive, 0, "nothing is sent before a check validates");
    assert!(
        timeout(Duration::from_millis(100), frames.recv_async())
            .await
            .is_err(),
        "no audio reaches the WS server before a source is validated"
    );

    nominate(&browser.reflexive, &answer, 100, 1).await;

    // The stranger is still dropped; the browser's audio reaches the bot.
    stranger
        .send_to(&ulaw_rtp_packet(50, 0x0505_0505, 0xFF), engine_media)
        .await
        .expect("stranger send");
    assert!(
        timeout(Duration::from_millis(300), frames.recv_async())
            .await
            .is_err(),
        "a stranger's audio never reaches the WS server"
    );
    browser
        .reflexive
        .send_to(&ulaw_rtp_packet(60, 0x0A0A_0A0A, 0xFF), engine_media)
        .await
        .expect("browser send");
    assert_eq!(
        next_uplink_frame(&frames)
            .await
            .expect("the browser's audio reaches the bot")
            .len(),
        320,
        "8k/20ms L16 uplink"
    );

    // The bot's audio goes to the validated source, never to the signalled `c=`.
    use siphon_rtp_media::bridge::pcm_to_l16_le;
    let mut l16 = [0u8; 320];
    pcm_to_l16_le(&[2000i16; 160], &mut l16);
    let mut heard = None;
    for _ in 0..40 {
        downlink.send(l16.to_vec()).expect("queue downlink");
        heard = rtp_from(&browser.reflexive, engine_media, Duration::from_millis(100)).await;
        if heard.is_some() {
            break;
        }
    }
    assert!(
        heard.is_some(),
        "the bot's audio reaches the validated source"
    );
    assert_eq!(
        datagrams_within(&browser.signalled, QUIET).await,
        0,
        "the signalled address never gets media"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_srtp_browser_handshakes_toward_the_validated_source_on_a_local_leg() {
    let engine = lite_engine();
    let mut events = engine.register_client(CLIENT);
    let browser = Browser::new().await;
    let certificate = siphon_rtp_dtls::DtlsCertificate::generate().expect("browser certificate");
    // `passive`: the engine is the DTLS client and opens the handshake itself, so where its first
    // flight goes is where it believes the browser is.
    let answer = answer_local_plain(
        &engine,
        "lite-dtls",
        browser.dtls_offer(&certificate.fingerprint(), "passive"),
    )
    .await;
    let engine_media = answer.remote_rtp;
    let engine_fingerprint = answer
        .fingerprint
        .clone()
        .expect("the engine's fingerprint");

    let (to_signalled, to_reflexive) = tokio::join!(
        datagrams_within(&browser.signalled, QUIET),
        datagrams_within(&browser.reflexive, QUIET)
    );
    assert_eq!(
        to_signalled, 0,
        "no handshake toward the signalled address (RFC 8445 §12)"
    );
    assert_eq!(
        to_reflexive, 0,
        "the handshake is held until a check validates"
    );

    nominate(&browser.reflexive, &answer, 100, 1).await;
    let mut leg = peer_dtls_handshake_server(
        browser.reflexive.clone(),
        browser.reflexive_address,
        engine_media,
        &certificate,
        &engine_fingerprint,
    )
    .await;
    assert_eq!(
        datagrams_within(&browser.signalled, QUIET).await,
        0,
        "the handshake never went to the signalled address"
    );

    // Keyed: the prompt arrives encrypted at the validated source, and the browser's own SRTP is
    // decoded on the way in.
    let mut buffer = [0u8; 2048];
    let mut heard = false;
    for _ in 0..40 {
        let Ok(Ok((length, _))) = timeout(
            Duration::from_millis(100),
            browser.reflexive.recv_from(&mut buffer),
        )
        .await
        else {
            continue;
        };
        let mut clear = Vec::new();
        if leg.unprotect(&buffer[..length], &mut clear).is_ok() {
            heard = true;
            break;
        }
    }
    assert!(
        heard,
        "the browser decrypts the prompt at its validated source"
    );

    let speaker = Arc::new(Mutex::new(leg));
    let sender = browser.reflexive.clone();
    let samples = record_caller_while(&engine, &mut events, "lite-dtls", async move {
        for sequence in 20..30u16 {
            let mut sealed = Vec::new();
            speaker
                .lock()
                .expect("leg")
                .protect(&ulaw_rtp_packet(sequence, 0x0C0C_0C0C, 0xA0), &mut sealed)
                .expect("browser SRTP");
            sender
                .send_to(&sealed, engine_media)
                .await
                .expect("browser send");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        samples.iter().any(|&sample| sample > 1000),
        "the browser is heard through the keyed leg"
    );
}

async fn attach_bridge(engine: &Engine<UdpLoopbackDatapath>, call_id: &str, ws_uri: &str) {
    let attached = engine
        .handle(
            CLIENT,
            Command::AttachWsBridge(siphon_rtp_proto::WsBridgeAttach::new(
                call_id.into(),
                "tag-a".into(),
                ws_uri.into(),
            )),
        )
        .await;
    assert!(
        matches!(attached, CmdResult::Ok { .. }),
        "attach: {attached:?}"
    );
}

async fn detach_bridge(engine: &Engine<UdpLoopbackDatapath>, call_id: &str) {
    let detached = engine
        .handle(
            CLIENT,
            Command::DetachWsBridge {
                call_id: call_id.into(),
                from_tag: "tag-a".into(),
            },
        )
        .await;
    assert!(
        matches!(detached, CmdResult::Ok { .. }),
        "detach: {detached:?}"
    );
}

/// Nothing at all reaches either of the browser's addresses for a while.
async fn assert_silent(browser: &Browser, what: &str) {
    let (to_signalled, to_reflexive) = tokio::join!(
        datagrams_within(&browser.signalled, QUIET),
        datagrams_within(&browser.reflexive, QUIET)
    );
    assert_eq!(to_signalled, 0, "{what}: nothing to the signalled address");
    assert_eq!(to_reflexive, 0, "{what}: nothing before a check validates");
}

async fn takeover_lite(
    engine: &Engine<UdpLoopbackDatapath>,
    browser: &Browser,
    call_id: &str,
    ws_uri: String,
) -> sdp::MediaInfo {
    let result = engine
        .handle(
            CLIENT,
            Command::AnswerLocal {
                call_id: call_id.into(),
                from_tag: "tag-a".into(),
                sdp: browser.plain_offer(),
                profile: ProfileFlags {
                    ws_uri: Some(ws_uri),
                    ..Default::default()
                },
            },
        )
        .await;
    lite_answer(&result)
}

/// Queue bot audio until it reaches `socket` from `engine_media`.
async fn downlink_reaches(
    socket: &UdpSocket,
    engine_media: SocketAddr,
    downlink: &flume::Sender<Vec<u8>>,
) -> bool {
    use siphon_rtp_media::bridge::pcm_to_l16_le;
    let mut l16 = [0u8; 320];
    pcm_to_l16_le(&[2000i16; 160], &mut l16);
    for _ in 0..40 {
        downlink.send(l16.to_vec()).expect("queue downlink");
        if rtp_from(socket, engine_media, Duration::from_millis(100))
            .await
            .is_some()
        {
            return true;
        }
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_attached_to_a_local_lite_leg_before_nomination_holds_its_downlink() {
    let (ws_uri, frames, downlink) = takeover_ws_server().await;
    let engine = lite_engine();
    let _events = engine.register_client(CLIENT);
    let browser = Browser::new().await;
    let answer = answer_local_plain(&engine, "lite-attach", browser.plain_offer()).await;
    let engine_media = answer.remote_rtp;

    attach_bridge(&engine, "lite-attach", &ws_uri).await;
    expect_ws_start(&frames).await;
    // The bot speaks at once: with no validated source the downlink goes nowhere (RFC 8445 §12).
    use siphon_rtp_media::bridge::pcm_to_l16_le;
    let mut l16 = [0u8; 320];
    pcm_to_l16_le(&[2000i16; 160], &mut l16);
    for _ in 0..5 {
        downlink.send(l16.to_vec()).expect("queue downlink");
    }
    assert_silent(&browser, "an attached bridge").await;

    nominate(&browser.reflexive, &answer, 100, 1).await;
    assert!(
        downlink_reaches(&browser.reflexive, engine_media, &downlink).await,
        "the downlink reaches the validated source"
    );
    assert_eq!(datagrams_within(&browser.signalled, QUIET).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_attached_after_nomination_sends_to_the_validated_source() {
    let (ws_uri, frames, downlink) = takeover_ws_server().await;
    let engine = lite_engine();
    let _events = engine.register_client(CLIENT);
    let browser = Browser::new().await;
    let answer = answer_local_plain(&engine, "lite-attach-after", browser.plain_offer()).await;
    let engine_media = answer.remote_rtp;
    nominate(&browser.reflexive, &answer, 100, 1).await;

    attach_bridge(&engine, "lite-attach-after", &ws_uri).await;
    expect_ws_start(&frames).await;
    assert!(
        downlink_reaches(&browser.reflexive, engine_media, &downlink).await,
        "the downlink goes to the validated source, not the signalled address"
    );
    assert_eq!(datagrams_within(&browser.signalled, QUIET).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_takeover_detached_before_nomination_leaves_the_pipeline_withheld() {
    let (ws_uri, frames, _downlink) = takeover_ws_server().await;
    let engine = lite_engine();
    let _events = engine.register_client(CLIENT);
    let browser = Browser::new().await;
    let answer = takeover_lite(&engine, &browser, "lite-detach", ws_uri).await;
    let engine_media = answer.remote_rtp;
    expect_ws_start(&frames).await;

    detach_bridge(&engine, "lite-detach").await;
    play_prompt(&engine, "lite-detach").await;
    // The replacement pipeline starts withheld: no comfort noise, no prompt, to the `c=` or anywhere.
    assert_silent(&browser, "a detached takeover").await;

    nominate(&browser.reflexive, &answer, 100, 1).await;
    assert!(
        rtp_from(&browser.reflexive, engine_media, Duration::from_secs(3))
            .await
            .is_some(),
        "the pipeline sends to the validated source once there is one"
    );
    assert_eq!(datagrams_within(&browser.signalled, QUIET).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_takeover_detached_after_nomination_follows_the_validated_source() {
    let (ws_uri, frames, _downlink) = takeover_ws_server().await;
    let engine = lite_engine();
    let _events = engine.register_client(CLIENT);
    let browser = Browser::new().await;
    let answer = takeover_lite(&engine, &browser, "lite-detach-after", ws_uri).await;
    let engine_media = answer.remote_rtp;
    expect_ws_start(&frames).await;
    nominate(&browser.reflexive, &answer, 100, 1).await;

    detach_bridge(&engine, "lite-detach-after").await;
    play_prompt(&engine, "lite-detach-after").await;
    assert!(
        rtp_from(&browser.reflexive, engine_media, Duration::from_secs(3))
            .await
            .is_some(),
        "the new pipeline is seeded with the validated source"
    );
    assert_eq!(
        datagrams_within(&browser.signalled, QUIET).await,
        0,
        "never the signalled address"
    );

    // And it keeps following: a later nomination, with the browser's media behind it, moves it.
    nominate(&browser.moved, &answer, 200, 2).await;
    browser
        .moved
        .send_to(&ulaw_rtp_packet(1, 0x0A0A_0A0A, 0xA0), engine_media)
        .await
        .expect("browser media from the new pair");
    let _ = datagrams_within(&browser.reflexive, Duration::from_millis(200)).await;
    assert!(
        rtp_from(&browser.moved, engine_media, Duration::from_secs(3))
            .await
            .is_some(),
        "a nomination after the hand-over still reaches the pipeline"
    );
}

async fn reoffer(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    sdp: String,
) -> sdp::MediaInfo {
    let result = engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: call_id.into(),
                from_tag: "tag-a".into(),
                sdp,
                profile: Default::default(),
            },
        )
        .await;
    sdp::parse(&ok_sdp_text(&result)).expect("re-offer answer")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_with_unchanged_credentials_is_not_an_ice_restart() {
    let engine = lite_engine();
    let _events = engine.register_client(CLIENT);
    let browser = Browser::new().await;
    let answer = answer_local_plain(&engine, "lite-same", browser.plain_offer()).await;
    let engine_media = answer.remote_rtp;
    play_prompt(&engine, "lite-same").await;
    nominate(&browser.reflexive, &answer, 500, 1).await;

    let again = reoffer(&engine, "lite-same", browser.plain_offer()).await;
    assert_eq!(
        again.ice_ufrag, answer.ice_ufrag,
        "the engine keeps its credentials (RFC 8445 §9.1.1.1: only a restart changes them)"
    );
    assert_eq!(again.ice_pwd, answer.ice_pwd);
    // The nomination of the first session still orders the second check: a lower priority from
    // another source does not take the path.
    nominate(&browser.moved, &answer, 100, 2).await;
    let _ = datagrams_within(&browser.reflexive, Duration::from_millis(200)).await;
    assert!(
        rtp_from(&browser.reflexive, engine_media, Duration::from_secs(3))
            .await
            .is_some(),
        "egress stays on the nominated source"
    );
    assert_eq!(datagrams_within(&browser.moved, QUIET).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_with_new_credentials_restarts_the_responder() {
    let engine = lite_engine();
    let _events = engine.register_client(CLIENT);
    let browser = Browser::new().await;
    let answer = answer_local_plain(&engine, "lite-restart", browser.plain_offer()).await;
    let engine_media = answer.remote_rtp;
    play_prompt(&engine, "lite-restart").await;
    nominate(&browser.reflexive, &answer, 500, 1).await;

    let restarted = reoffer(
        &engine,
        "lite-restart",
        browser.offer_with(
            "BRWSR2",
            "browserpasswordbrowse2",
            &format!(
                "m=audio {} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=rtcp-mux\r\n",
                browser.signalled_address.port()
            ),
        ),
    )
    .await;
    assert_ne!(
        restarted.ice_ufrag, answer.ice_ufrag,
        "a restart answers with fresh credentials (RFC 8445 §9.1.1.1)"
    );
    assert_eq!(restarted.remote_rtp, engine_media, "on the same port");

    // The old session's credentials no longer validate anything: a holder of them is not answered.
    assert!(
        !try_nominate(&browser.moved, &answer, BROWSER_UFRAG, 900, 2).await,
        "the old credentials are dead"
    );
    // The new ones do, and the restarted session starts with no nomination, so even a lower
    // priority than the old session's selects (§9.1.1.1).
    assert!(
        try_nominate(&browser.moved, &restarted, "BRWSR2", 100, 3).await,
        "the new credentials are served"
    );
    let _ = datagrams_within(&browser.reflexive, Duration::from_millis(200)).await;
    assert!(
        rtp_from(&browser.moved, engine_media, Duration::from_secs(3))
            .await
            .is_some(),
        "egress follows the restarted session's nomination"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_cannot_add_ice_to_a_leg_that_runs_without_it() {
    let engine = lite_engine();
    let _events = engine.register_client(CLIENT);
    let (phone_a, addr_a) = phone().await;
    let result = engine
        .handle(
            CLIENT,
            Command::AnswerLocal {
                call_id: "plain-then-ice".into(),
                from_tag: "tag-a".into(),
                sdp: nated_offer_sdp(&addr_a.ip().to_string(), addr_a.port()),
                profile: Default::default(),
            },
        )
        .await;
    let engine_media = sdp::parse(&ok_sdp_text(&result))
        .expect("answer")
        .remote_rtp;
    let endpoint = engine
        .calls
        .get("plain-then-ice")
        .map(|call| call.near.rtp.id)
        .expect("call");
    let browser = Browser::new().await;
    // The re-offer carries floor keys, which the verb reserves in the SRTCP ledger the moment it is
    // admitted: a refusal must come first, and leave the ledger as it was.
    let keys = vec![siphon_rtp_proto::FloorKey {
        mki: 7,
        key: vec![0x11; 16],
        salt: vec![0x4B; 12],
    }];
    let ledger_before = engine.conference().srtcp_ledger().len();
    let refused = engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: "plain-then-ice".into(),
                from_tag: "tag-a".into(),
                sdp: browser.plain_offer(),
                profile: ProfileFlags {
                    floor_keys: keys.clone(),
                    ..Default::default()
                },
            },
        )
        .await;
    assert_eq!(
        engine.conference().srtcp_ledger().len(),
        ledger_before,
        "a refused re-offer reserved no floor key"
    );
    // The control: the ledger does see a reservation when one is made.
    crate::floor_srtcp::master_keys_reserved(engine.conference().srtcp_ledger(), &keys)
        .expect("reserve");
    assert_eq!(engine.conference().srtcp_ledger().len(), ledger_before + 1);
    match refused {
        CmdResult::Error { reason } => assert!(
            reason.contains("reoffer-ice-added"),
            "named refusal, got: {reason}"
        ),
        other => panic!("expected a refusal, got {other:?}"),
    }
    // Nothing changed: no responder was armed, so the plain peer's media is not dropped by a gate.
    assert!(
        engine.datapath().watch_ice_validated(endpoint).is_none(),
        "no ICE responder was armed on the leg"
    );
    assert!(engine
        .calls
        .get("plain-then-ice")
        .is_some_and(|call| call.ice.is_none()));
    phone_a
        .send_to(&ulaw_rtp_packet(1, 0x0A0A_0A0A, 0xFF), engine_media)
        .await
        .expect("send");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_cannot_take_ice_off_a_leg_that_runs_it() {
    let engine = lite_engine();
    let _events = engine.register_client(CLIENT);
    let browser = Browser::new().await;
    let answer = answer_local_plain(&engine, "ice-then-plain", browser.plain_offer()).await;
    let engine_media = answer.remote_rtp;
    play_prompt(&engine, "ice-then-plain").await;
    nominate(&browser.reflexive, &answer, 100, 1).await;

    let refused = engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: "ice-then-plain".into(),
                from_tag: "tag-a".into(),
                sdp: nated_offer_sdp(
                    &browser.signalled_address.ip().to_string(),
                    browser.signalled_address.port(),
                ),
                profile: Default::default(),
            },
        )
        .await;
    match refused {
        CmdResult::Error { reason } => assert!(
            reason.contains("reoffer-ice-removed"),
            "named refusal, got: {reason}"
        ),
        other => panic!("expected a refusal, got {other:?}"),
    }
    // The leg is as it was: still served, still sending to the validated source.
    assert!(
        rtp_from(&browser.reflexive, engine_media, Duration::from_secs(3))
            .await
            .is_some(),
        "egress continues to the validated source"
    );
}
