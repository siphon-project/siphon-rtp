#![cfg(test)]

//! A WebSocket takeover of one party from inside the media actor, end to end: the offerer of a live
//! two-party call is taken by a loopback bot while every leg stays in the call's actor, on real
//! sockets with the redirect dispatcher live.
//!
//! Every shape runs the same cycle: audio crosses directly, the takeover is attached, the taken party
//! and the bot hear each other and nothing of the other party, the parked party hears digital silence
//! on the stream it already had, a source nobody signalled is still dropped, the bot hangs up (the
//! parties stay isolated), and a detach brings the direct path back on the same streams. The parties
//! are told apart by **frequency** (a Goertzel filter over what each phone decodes), and each phone
//! holds its own SRTP context built from the key material, so a hand-over that disturbed a key, a
//! rollover counter or a stream position shows as a datagram that does not decrypt or a sequence
//! number that jumps (RFC 3711 §3.3.1, RFC 3550 §5.1).

use super::secure_hold::*;
use super::ws_split::{
    assert_hears, assert_silent_audio, decode, power, talk, wait_for, A_TONE, B_TONE, TO_A_TONE,
};
use super::*;
use futures_util::{SinkExt, StreamExt};
use siphon_rtp_proto::WsBridgeEndReason;
use std::sync::Mutex as StdMutex;
use tokio_tungstenite::tungstenite::Message;

/// The rate the bot speaks at, so the shell converts at both ends.
pub(super) const BOT_RATE: u32 = 16_000;

// ---- the bot --------------------------------------------------------------------------------------

#[derive(Default)]
pub(super) struct MonoSeen {
    pub(super) start: Option<serde_json::Value>,
    /// What the bot received, mono at its rate.
    pub(super) uplink: Vec<i16>,
    /// Control frames other than `start`, as parsed.
    pub(super) controls: Vec<serde_json::Value>,
}

#[derive(Default)]
pub(super) struct MonoControl {
    tone: Option<f32>,
    close: bool,
    /// Frames to send at once on the next tick, as a bot that answers faster than real time does.
    burst: usize,
}

pub(super) struct MonoBot {
    pub(super) uri: String,
    pub(super) seen: Arc<StdMutex<MonoSeen>>,
    pub(super) control: Arc<StdMutex<MonoControl>>,
    /// Set when the bot's connection is over, however it ended.
    pub(super) ended: Arc<std::sync::atomic::AtomicBool>,
    /// Set when the engine closed the socket with a WebSocket Close frame (RFC 6455 §5.5.1), not by
    /// dropping the connection.
    pub(super) closed_politely: Arc<std::sync::atomic::AtomicBool>,
}

impl MonoBot {
    pub(super) fn uplink(&self) -> Vec<i16> {
        self.seen.lock().expect("seen").uplink.clone()
    }

    pub(super) fn take_uplink(&self) {
        self.seen.lock().expect("seen").uplink.clear();
    }

    /// Send `frames` more frames at once on the next tick.
    pub(super) fn burst(&self, frames: usize) {
        self.control.lock().expect("control").burst = frames;
    }

    /// Speak `tone` from the next tick on (`None` is silence).
    pub(super) fn say(&self, tone: Option<f32>) {
        self.control.lock().expect("control").tone = tone;
    }

    pub(super) fn close(&self) {
        self.control.lock().expect("control").close = true;
    }

    pub(super) fn start(&self) -> serde_json::Value {
        self.seen
            .lock()
            .expect("seen")
            .start
            .clone()
            .expect("a start frame")
    }
}

/// A bot on a loopback socket: it records `start` and the mono uplink, and says `TO_A_TONE` in real
/// time, one 20 ms frame per 20 ms, until told to close.
pub(super) async fn mono_bot() -> MonoBot {
    mono_bot_after(None).await
}

/// [`mono_bot`] whose WebSocket handshake waits for `release`, so the attach that dials it stays in
/// flight for as long as a test wants.
/// A bot that completes the WebSocket upgrade and then reads and discards whatever comes, never
/// parsing a frame: it sends nothing and never answers a Close, as a wedged peer does.
pub(super) async fn silent_mono_bot() -> MonoBot {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind bot");
    let uri = format!("ws://{}/takeover", listener.local_addr().expect("addr"));
    let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let task_ended = ended.clone();
    let closed_politely = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let task_closed = closed_politely.clone();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut chunk).await.expect("read upgrade");
            if read == 0 {
                return;
            }
            request.extend_from_slice(&chunk[..read]);
        }
        let text = String::from_utf8_lossy(&request).into_owned();
        let key = text
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| value.trim().to_string())
            })
            .expect("a key");
        let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream
            .write_all(response.as_bytes())
            .await
            .expect("upgrade");
        // Frames are scanned only to see whether a Close (opcode 8) comes: a client frame is masked
        // (RFC 6455 section 5.3), its length 7 bits, or 16 or 64 behind a marker.
        let mut pending: Vec<u8> = Vec::new();
        while let Ok(read) = stream.read(&mut chunk).await {
            if read == 0 {
                break;
            }
            pending.extend_from_slice(&chunk[..read]);
            while let Some(&[first, second]) = pending.first_chunk::<2>() {
                let (header, length) = match second & 0x7f {
                    126 if pending.len() >= 4 => {
                        (4, usize::from(u16::from_be_bytes([pending[2], pending[3]])))
                    }
                    127 if pending.len() >= 10 => {
                        let mut bytes = [0u8; 8];
                        bytes.copy_from_slice(&pending[2..10]);
                        (
                            10,
                            usize::try_from(u64::from_be_bytes(bytes)).unwrap_or(usize::MAX),
                        )
                    }
                    126 | 127 => break,
                    short => (2, usize::from(short)),
                };
                let total = header + 4 + length;
                if pending.len() < total {
                    break;
                }
                if first & 0x0f == 8 {
                    task_closed.store(true, std::sync::atomic::Ordering::Release);
                }
                pending.drain(..total);
            }
        }
        task_ended.store(true, std::sync::atomic::Ordering::Release);
    });
    MonoBot {
        uri,
        seen: Arc::new(StdMutex::new(MonoSeen::default())),
        control: Arc::new(StdMutex::new(MonoControl {
            tone: None,
            close: false,
            burst: 0,
        })),
        ended,
        closed_politely,
    }
}

pub(super) async fn mono_bot_after(release: Option<Arc<tokio::sync::Notify>>) -> MonoBot {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind bot");
    let uri = format!("ws://{}/takeover", listener.local_addr().expect("addr"));
    let seen = Arc::new(StdMutex::new(MonoSeen::default()));
    let control = Arc::new(StdMutex::new(MonoControl {
        tone: Some(TO_A_TONE),
        close: false,
        burst: 0,
    }));
    let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let closed_politely = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (task_seen, task_control, task_ended) = (seen.clone(), control.clone(), ended.clone());
    let task_closed = closed_politely.clone();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        if let Some(release) = release {
            release.notified().await;
        }
        let socket = tokio_tungstenite::accept_async(stream)
            .await
            .expect("handshake");
        let (mut sink, mut source) = socket.split();
        let mut ticker = tokio::time::interval(Duration::from_millis(20));
        let mut sent = 0usize;
        // A write that fails (the engine closed first) ends the ticking, not the reading: the Close
        // the engine sent is still to be read, and `closed_politely` records it.
        let mut writable = true;
        loop {
            tokio::select! {
                incoming = source.next() => match incoming {
                    Some(Ok(Message::Text(text))) => {
                        let value: serde_json::Value =
                            serde_json::from_str(text.as_str()).expect("json");
                        let mut seen = task_seen.lock().expect("seen");
                        if seen.start.is_none() {
                            seen.start = Some(value);
                        } else {
                            seen.controls.push(value);
                        }
                    }
                    Some(Ok(Message::Binary(bytes))) => {
                        let mut seen = task_seen.lock().expect("seen");
                        for pair in bytes.as_chunks::<2>().0 {
                            seen.uplink.push(i16::from_le_bytes([pair[0], pair[1]]));
                        }
                    }
                    Some(Ok(Message::Close(_))) => {
                        task_closed.store(true, std::sync::atomic::Ordering::Release);
                    }
                    Some(Ok(_)) => {}
                    _ => break,
                },
                _ = ticker.tick(), if writable => {
                    let (tone, close, burst) = {
                        let mut control = task_control.lock().expect("control");
                        (control.tone, control.close, std::mem::take(&mut control.burst))
                    };
                    if close {
                        let _ = sink.send(Message::Close(None)).await;
                        break;
                    }
                    let frame = BOT_RATE as usize / 50;
                    for _ in 0..=burst {
                        let mut bytes = Vec::with_capacity(frame * 2);
                        for index in 0..frame {
                            let sample = tone.map_or(0, |frequency| {
                                let at = (sent * frame + index) as f32;
                                ((at * frequency * std::f32::consts::TAU / BOT_RATE as f32).sin()
                                    * 8_000.0) as i16
                            });
                            bytes.extend_from_slice(&sample.to_le_bytes());
                        }
                        sent += 1;
                        if sink.send(Message::binary(bytes)).await.is_err() {
                            writable = false;
                            break;
                        }
                    }
                }
            }
        }
        task_ended.store(true, std::sync::atomic::Ordering::Release);
    });
    MonoBot {
        uri,
        seen,
        control,
        ended,
        closed_politely,
    }
}

pub(super) fn attach_command(rig: &Rig, bot: &MonoBot) -> Command {
    Command::AttachWsBridge(
        siphon_rtp_proto::WsBridgeAttach::new(rig.call_id.into(), "a".into(), bot.uri.clone())
            .with_profile(ProfileFlags {
                ws_sample_rate: Some(BOT_RATE),
                ..Default::default()
            }),
    )
}

pub(super) fn detach_command(rig: &Rig) -> Command {
    Command::DetachWsBridge {
        call_id: rig.call_id.into(),
        from_tag: "a".into(),
    }
}

/// The bridge events seen so far, in order: `true` for a start, or the end's reason.
pub(super) fn bridge_events(events: &mut ConnectionEvents) -> Vec<Result<(), WsBridgeEndReason>> {
    events
        .try_iter()
        .filter_map(|event| match event {
            Event::WsBridgeStarted { .. } => Some(Ok(())),
            Event::WsBridgeEnded { reason, .. } => Some(Err(reason)),
            _ => None,
        })
        .collect()
}

#[track_caller]
pub(super) fn refusal(result: CmdResult) -> String {
    match result {
        CmdResult::Error { reason } => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// One SSRC, and a sequence number that rises by one on every packet it heard.
#[track_caller]
pub(super) fn assert_stream_continuity(heard: &Heard, ssrc: u32, who: &str) {
    assert!(
        heard.media.len() > 100,
        "{who}: heard {} packets",
        heard.media.len()
    );
    for pair in heard.media.windows(2) {
        assert_eq!(pair[1].ssrc, ssrc, "{who}: one SSRC throughout");
        assert_eq!(
            pair[1].sequence,
            pair[0].sequence.wrapping_add(1),
            "{who}: the sequence never jumps: {pair:?}"
        );
    }
}

/// A refusal leaves the call as it was: on its own kind, nothing registered, no mark, no hold.
#[track_caller]
pub(super) fn assert_untouched(rig: &Rig) {
    assert_eq!(rig.kind(), rig.original, "still on its own kind");
    assert_eq!(rig.engine.ws_actor_takeover_count(), 0);
    assert!(!rig.engine.media.is_split_marked(rig.call_id));
    assert!(!rig
        .engine
        .calls
        .get(rig.call_id)
        .expect("call")
        .promotion_reasons
        .contains(&PromotionReason::WsTakeover));
}

// ---- the cycle on every shape ---------------------------------------------------------------------

pub(super) async fn assert_takeover_cycle(rig: Rig) {
    assert_takeover_cycle_on(rig, true).await;
}

/// [`assert_takeover_cycle`], where `continuous_stream` says whether the call's streams carry on
/// through the takeover (false for a plain relay, which the takeover promotes into the actor: the
/// engine's own stream starts then, with a new SSRC, RFC 3550 §8.2).
pub(super) async fn assert_takeover_cycle_on(mut rig: Rig, continuous_stream: bool) {
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());

    // ---- before: the parties hear each other ---------------------------------------------------
    let (at_a, at_b) = talk(&mut rig, &mut frame, 25, &mut log).await;
    assert_hears(&decode(&at_b), 8_000.0, A_TONE, "B before the takeover");
    assert_hears(&decode(&at_a), 8_000.0, B_TONE, "A before the takeover");

    // ---- attach: no re-INVITE, the legs stay in the actor ---------------------------------------
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(
        matches!(attached, CmdResult::Ok { .. }),
        "attach: {attached:?}"
    );
    assert_eq!(rig.kind(), rig.held, "carried by the decoding actor");
    assert!(rig.engine.media.is_media_call(rig.call_id));
    assert!(rig.engine.media.is_split_marked(rig.call_id));
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1);
    assert_eq!(
        bridge_events(&mut events),
        vec![Ok(())],
        "one started event first"
    );

    // Settle, then listen: A hears the bot and nothing of B, B hears silence, the bot hears A only.
    talk(&mut rig, &mut frame, 15, &mut log).await;
    bot.take_uplink();
    let (during_a, during_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
    assert_hears(&decode(&during_a), 8_000.0, TO_A_TONE, "A hears the bot");
    assert_silent_audio(&decode(&during_b), 8_000.0, "B parked");
    assert!(
        during_a.media.len() >= 30 && during_b.media.len() >= 30,
        "the playout clock sends a packet per tick to each party, the parked one included"
    );
    assert_eq!(during_a.rejected + during_b.rejected, 0);
    assert_hears(
        &bot.uplink(),
        BOT_RATE as f32,
        A_TONE,
        "the bot hears A only",
    );
    let start = bot.start();
    assert_eq!(start["type"], "start");
    assert_eq!(start["data"]["direction"], "duplex");
    assert_eq!(start["data"]["media"]["channels"], 1);
    assert_eq!(start["data"]["media"]["sampleRate"], BOT_RATE);
    assert!(start["data"]["streamId"]
        .as_str()
        .expect("id")
        .starts_with("ws-"));

    // ---- a stranger is still dropped -------------------------------------------------------------
    let stranger = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 9), 0))
        .await
        .expect("bind stranger");
    let mut intruder = [0u8; 160];
    {
        use siphon_rtp_codec::Encoder;
        let pcm: Vec<i16> = (0..160)
            .map(|index| {
                ((index as f32 * 2_500.0 * std::f32::consts::TAU / 8_000.0).sin() * 8_000.0) as i16
            })
            .collect();
        siphon_rtp_codec::g711::G711::ulaw()
            .encode(&pcm, &mut intruder)
            .expect("encode");
    }
    bot.take_uplink();
    for round in 0..6u16 {
        let mut packet = g711_rtp(0, 50_000 + round, 0xBAD0_BAD0, 0);
        packet[12..].copy_from_slice(&intruder);
        let sealed = rig.a.seal(&packet);
        stranger
            .send_to(&sealed, rig.a.engine)
            .await
            .expect("stranger sends");
        talk(&mut rig, &mut frame, 2, &mut log).await;
    }
    assert!(
        power(&bot.uplink(), BOT_RATE as f32, 2_500.0) < 25.0,
        "a source nobody signalled never reaches the bot"
    );

    // ---- the bot hangs up: one end event, the parties stay isolated --------------------------------
    bot.close();
    wait_for("the end event", || {
        events
            .try_iter()
            .any(|event| matches!(&event, Event::WsBridgeEnded { reason, .. } if *reason == WsBridgeEndReason::ServerClosed))
    })
    .await;
    talk(&mut rig, &mut frame, 8, &mut log).await;
    let (silent_a, silent_b) = talk(&mut rig, &mut frame, 30, &mut log).await;
    assert_silent_audio(&decode(&silent_a), 8_000.0, "A after the bot left");
    assert_silent_audio(&decode(&silent_b), 8_000.0, "B after the bot left");
    assert!(
        silent_a.media.len() >= 20 && silent_b.media.len() >= 20,
        "still clocked"
    );
    assert!(
        refusal(rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await)
            .contains("ws-takeover-already-bridged"),
        "the call is still the takeover's until it is detached"
    );
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1);

    // ---- detach: the direct path comes back, once, on the same streams ---------------------------------
    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(
        matches!(detached, CmdResult::Ok { .. }),
        "detach: {detached:?}"
    );
    assert_eq!(rig.kind(), rig.original, "back on its own kind");
    assert!(!rig.engine.media.is_split_marked(rig.call_id));
    assert_eq!(rig.engine.ws_actor_takeover_count(), 0);
    assert!(
        bridge_events(&mut events).is_empty(),
        "the end was reported once, when the bot hung up"
    );
    talk(&mut rig, &mut frame, 12, &mut log).await;
    let (after_a, after_b) = talk(&mut rig, &mut frame, 30, &mut log).await;
    assert_hears(&decode(&after_b), 8_000.0, A_TONE, "B after the detach");
    assert_hears(&decode(&after_a), 8_000.0, B_TONE, "A after the detach");
    assert_eq!(after_a.rejected + after_b.rejected, 0);

    // A crypto bridge keeps one SSRC and one contiguous sequence through attach, the parked silence
    // and detach, and the keys carry on (every datagram decrypts under the phones' own contexts). A
    // call that was on a decoding actor from the start originates its own stream, which the takeover
    // keeps.
    let (at_a, at_b) = log;
    if !continuous_stream {
        // A plain relay promoted into the actor starts the engine's own stream toward each party (a
        // new SSRC, RFC 3550 §8.2): there is no stream of the relay's to continue.
        assert_eq!(at_a.rejected + at_b.rejected, 0);
    } else if rig.original.is_crypto_bridge() {
        assert_stream_continuity(&at_b, rig.a.ssrc, "B hears A");
        assert_stream_continuity(&at_a, rig.b.ssrc, "A hears B");
    } else {
        let first = |heard: &Heard| heard.media.first().expect("heard media").ssrc;
        assert_stream_continuity(&at_b, first(&at_b), "B hears the actor's stream");
        assert_stream_continuity(&at_a, first(&at_a), "A hears the actor's stream");
    }
    assert_eq!(at_a.rejected + at_b.rejected, 0, "every datagram decrypts");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_bridge_with_a_plain_offerer_is_taken_over_and_restored_under_its_own_keys() {
    assert_takeover_cycle(srtp_rig().await).await;
}

/// The taken party is itself SDES: the bot hears it decrypted and it hears the bot sealed under the
/// leg's own context, with no new key and no re-INVITE.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_offerer_is_taken_over_and_restored_under_its_own_keys() {
    assert_takeover_cycle(srtp_offerer_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_to_sdes_call_is_taken_over_and_restored_under_its_own_keys() {
    assert_takeover_cycle(srtp_transcrypt_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_offerer_with_a_dtls_answerer_is_taken_over_without_a_new_handshake() {
    assert_takeover_cycle(dtls_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_offerer_with_a_dtls_answerer_behind_ice_is_taken_over() {
    assert_takeover_cycle(dtls_ice_rig().await).await;
}

/// RFC 8445 §8.1.1: the taken party is a WebRTC leg behind ICE whose selected pair is not the address
/// it signalled; the bot's audio is sent to the pair, and the DTLS association is the one it had.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_offerer_behind_ice_is_taken_over_on_its_selected_pair_and_association() {
    let rig = dtls_offerer_rig().await;
    assert!(
        rig.engine.dtls_bridge().session_count() >= 1,
        "the handshake had produced an association before the takeover"
    );
    assert_takeover_cycle(rig).await;
}

/// The association is the one the handshake built: attaching and detaching starts no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_takeover_of_a_dtls_leg_starts_no_new_handshake() {
    let mut rig = dtls_offerer_rig().await;
    rig.warm_up().await;
    let before = rig.engine.dtls_bridge().session_count();
    let bot = mono_bot().await;
    assert!(matches!(
        rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await,
        CmdResult::Ok { .. }
    ));
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 20, &mut log).await;
    assert_eq!(rig.engine.dtls_bridge().session_count(), before);
    assert_eq!(
        log.0.rejected + log.1.rejected,
        0,
        "no datagram was refused"
    );
    assert!(matches!(
        rig.engine.handle(CLIENT, detach_command(&rig)).await,
        CmdResult::Ok { .. }
    ));
    assert_eq!(rig.engine.dtls_bridge().session_count(), before);
}

// ---- a transcoding call ---------------------------------------------------------------------------

/// A µ-law offerer against an A-law answerer: the call is on the decoding actor from the start, so
/// the takeover promotes nothing, the bot hears the decoded µ-law, and the parked party's A-law
/// silence is one stream with contiguous numbering.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transcoding_call_is_taken_over_on_the_decoding_actor() {
    let engine = engine_with_dispatcher();
    let (phone_a, addr_a) = phone().await;
    let (phone_b, addr_b) = phone().await;
    let offered = offer_from_a(
        &engine,
        "takeover-transcode",
        sdp_single_codec(addr_a, 0, "PCMU"),
        Default::default(),
    )
    .await;
    let answered = answer_from_b(
        &engine,
        "takeover-transcode",
        sdp_single_codec(addr_b, 8, "PCMA"),
        Default::default(),
    )
    .await;
    let mut a = Phone::new(Arc::new(phone_a), answered.remote_rtp, None, 0x0A0A_0A0A);
    let mut b = Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B);
    let mut events = engine.register_client(CLIENT);
    assert_eq!(
        engine
            .calls
            .get("takeover-transcode")
            .expect("call")
            .pipeline,
        PipelineKind::Media
    );
    let bot = mono_bot().await;
    let attached = engine
        .handle(
            CLIENT,
            Command::AttachWsBridge(
                siphon_rtp_proto::WsBridgeAttach::new(
                    "takeover-transcode".into(),
                    "a".into(),
                    bot.uri.clone(),
                )
                .with_profile(ProfileFlags {
                    ws_sample_rate: Some(BOT_RATE),
                    ..Default::default()
                }),
            ),
        )
        .await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    assert_eq!(bridge_events(&mut events), vec![Ok(())]);

    // A speaks µ-law tone; B sends A-law silence (PT 8); each listens.
    let (mut heard_a, mut heard_b) = (Heard::default(), Heard::default());
    for index in 0..60usize {
        let pcm: Vec<i16> = (0..160)
            .map(|at| {
                (((index * 160 + at) as f32 * A_TONE * std::f32::consts::TAU / 8_000.0).sin()
                    * 8_000.0) as i16
            })
            .collect();
        let mut payload = [0u8; 160];
        {
            use siphon_rtp_codec::Encoder;
            siphon_rtp_codec::g711::G711::ulaw()
                .encode(&pcm, &mut payload)
                .expect("encode");
        }
        let mut packet = g711_rtp(0, a.next_sequence, a.ssrc, 0);
        packet[12..].copy_from_slice(&payload);
        a.next_sequence = a.next_sequence.wrapping_add(1);
        a.socket.send_to(&packet, a.engine).await.expect("a sends");
        let mut silence = g711_rtp(8, b.next_sequence, b.ssrc, 0xD5);
        silence[1] = 8;
        b.next_sequence = b.next_sequence.wrapping_add(1);
        b.socket.send_to(&silence, b.engine).await.expect("b sends");
        tokio::time::sleep(Duration::from_millis(12)).await;
        heard_a.absorb(a.listen(Duration::from_millis(8)).await);
        heard_b.absorb(b.listen(Duration::from_millis(8)).await);
    }
    assert_hears(
        &bot.uplink()[bot.uplink().len() / 2..],
        BOT_RATE as f32,
        A_TONE,
        "the bot",
    );
    let heard_by_a = decode(&heard_a);
    assert!(
        power(&heard_by_a[heard_by_a.len() / 2..], 8_000.0, TO_A_TONE) > 1_000.0,
        "A hears the bot"
    );
    // B's stream: A-law silence on one SSRC, sequence contiguous, every payload the A-law zero.
    assert!(heard_b.media.len() > 40, "parked, but clocked");
    for pair in heard_b.media.windows(2) {
        assert_eq!(pair[1].ssrc, pair[0].ssrc, "one SSRC");
        assert_eq!(
            pair[1].sequence,
            pair[0].sequence.wrapping_add(1),
            "contiguous"
        );
    }
    assert!(
        heard_b.media.iter().all(|packet| packet
            .payload
            .iter()
            .all(|byte| *byte == 0xD5 || *byte == 0x55)),
        "A-law digital silence"
    );
    assert!(matches!(
        engine
            .handle(
                CLIENT,
                Command::DetachWsBridge {
                    call_id: "takeover-transcode".into(),
                    from_tag: "a".into(),
                },
            )
            .await,
        CmdResult::Ok { .. }
    ));
    assert_eq!(
        engine
            .calls
            .get("takeover-transcode")
            .expect("call")
            .pipeline,
        PipelineKind::Media,
        "a transcoding call is on the actor before and after"
    );
    assert_eq!(engine.ws_actor_takeover_count(), 0);
}

// ---- refusals ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bot_that_cannot_be_dialled_leaves_the_call_exactly_as_it_was() {
    for rig in [srtp_rig().await, dtls_rig().await] {
        let mut rig = rig;
        rig.warm_up().await;
        // A port nobody listens on.
        let dead = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let uri = format!("ws://{}/gone", dead.local_addr().expect("addr"));
        drop(dead);
        let bot = MonoBot {
            uri,
            seen: Default::default(),
            control: Default::default(),
            ended: Default::default(),
            closed_politely: Default::default(),
        };
        let reason = refusal(rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await);
        assert!(reason.contains("dial"), "{reason}");
        assert_untouched(&rig);
        assert!(!rig.engine.media.is_media_call(rig.call_id));
        // And it still relays directly.
        let (heard_a, heard_b) = rig.run(8, LOUD, None).await;
        assert!(!heard_a.media.is_empty() && !heard_b.media.is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_that_cannot_be_taken_over_is_refused_with_its_token_before_the_bot_is_dialled() {
    let bot = mono_bot().await;

    // Seated in a conference room.
    let rig = srtp_rig().await;
    rig.engine
        .calls
        .get_mut(rig.call_id)
        .expect("call")
        .pipeline = PipelineKind::Seated;
    let reason = refusal(rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await);
    assert!(reason.contains("ws-takeover-seated"), "{reason}");

    // Separate or bundled video.
    let rig = srtp_rig().await;
    rig.engine
        .calls
        .get_mut(rig.call_id)
        .expect("call")
        .video
        .flows
        .push((
            siphon_rtp_datapath::EndpointId(9_999),
            siphon_rtp_datapath::FlowAction::Drop,
        ));
    let reason = refusal(rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await);
    assert!(reason.contains("ws-takeover-bundled-video"), "{reason}");
    assert_untouched(&rig);

    // A call in echo-test mode: it reflects each party to itself, which no takeover view can give.
    let rig = plain_rig().await;
    let echoing = rig
        .engine
        .handle(
            CLIENT,
            Command::Echo {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                to_tag: None,
                enabled: true,
            },
        )
        .await;
    assert!(matches!(echoing, CmdResult::Ok { .. }), "{echoing:?}");
    let reason = refusal(rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await);
    assert!(reason.contains("ws-takeover-echo"), "{reason}");

    // The same call twice: the second attach finds it bridged.
    let rig = srtp_rig().await;
    let first = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(first, CmdResult::Ok { .. }), "{first:?}");
    let second = mono_bot().await;
    let reason = refusal(
        rig.engine
            .handle(CLIENT, attach_command(&rig, &second))
            .await,
    );
    assert!(reason.contains("ws-takeover-already-bridged"), "{reason}");
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1);
    assert!(
        second.seen.lock().expect("seen").start.is_none(),
        "the second bot was never dialled into a start"
    );
}

/// A secure offerer whose call was never answered has no far party: it is `ws-takeover-not-answered`,
/// not a secure-offerer refusal (an answered secure call is taken over).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unanswered_secure_offer_is_refused_as_not_answered() {
    let engine = engine_with_dispatcher();
    let (_phone_a, addr_a) = phone().await;
    let key = sdes_key();
    offer_from_a(
        &engine,
        "takeover-unanswered",
        sdes_offerer_sdp(addr_a, &key),
        Default::default(),
    )
    .await;
    let bot = mono_bot().await;
    let reason = refusal(
        engine
            .handle(
                CLIENT,
                Command::AttachWsBridge(siphon_rtp_proto::WsBridgeAttach::new(
                    "takeover-unanswered".into(),
                    "a".into(),
                    bot.uri.clone(),
                )),
            )
            .await,
    );
    assert!(reason.contains("ws-takeover-not-answered"), "{reason}");
    assert_eq!(engine.ws_actor_takeover_count(), 0);
}

// ---- a re-offer while taken over ----------------------------------------------------------------------

/// The call is re-offered and answered while taken over at the same rate: the bot keeps its stream, A
/// keeps hearing it, B stays parked, the keys carry on, and the detach restores the bridge.
async fn assert_reoffer_while_taken(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    talk(&mut rig, &mut frame, 20, &mut log).await;

    rig.reoffer().await;
    assert_eq!(
        rig.kind(),
        rig.held,
        "the re-offer keeps the call on the actor's kind"
    );
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1);
    assert!(rig.engine.media.is_split_marked(rig.call_id));

    // Over the re-offer, and after it: the same isolation, the same bot, on the same sink and queue.
    talk(&mut rig, &mut frame, 15, &mut log).await;
    bot.take_uplink();
    let (after_a, after_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
    assert_hears(
        &decode(&after_a),
        8_000.0,
        TO_A_TONE,
        "A after the re-offer",
    );
    assert_silent_audio(&decode(&after_b), 8_000.0, "B after the re-offer");
    assert_hears(
        &bot.uplink(),
        BOT_RATE as f32,
        A_TONE,
        "the bot after the re-offer",
    );
    assert_eq!(log.0.rejected + log.1.rejected, 0);
    assert_eq!(
        bridge_events(&mut events),
        vec![Ok(())],
        "a re-offer is not the end of the takeover"
    );

    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    assert_eq!(rig.kind(), rig.original);
    let (back_a, back_b) = talk(&mut rig, &mut frame, 30, &mut log).await;
    assert_hears(&decode(&back_b), 8_000.0, A_TONE, "B after the detach");
    assert_hears(&decode(&back_a), 8_000.0, B_TONE, "A after the detach");
    assert_eq!(log.0.rejected + log.1.rejected, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_while_an_sdes_call_is_taken_over_keeps_the_bot_and_the_keys() {
    assert_reoffer_while_taken(srtp_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_while_a_dtls_call_is_taken_over_keeps_the_bot_and_the_association() {
    assert_reoffer_while_taken(dtls_rig().await).await;
}

/// RFC 8842 §3.1: a DTLS re-handshake while a takeover holds the call is refused with its own token,
/// the parties stay isolated on their association and nothing is reported ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_rehandshake_while_taken_over_is_refused_and_the_call_stays_isolated() {
    let mut rig = dtls_rig().await;
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let bot = mono_bot().await;
    assert!(matches!(
        rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await,
        CmdResult::Ok { .. }
    ));
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 10, &mut log).await;
    let _ = bridge_events(&mut events);

    let other = DtlsCertificate::generate().expect("second certificate");
    let (sdp, profile, far_addr) = {
        let reoffer = rig.reoffer.as_ref().expect("re-offer");
        (
            reoffer.sdp.clone(),
            reoffer.profile.clone(),
            reoffer.far_addr,
        )
    };
    let result = reoffer_from(&rig.engine, rig.call_id, "a", sdp, profile).await;
    assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
    let answered = rig
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: dtls_answer_sdp(far_addr, 0, "PCMU", &other, sdp::Setup::Active),
                profile: ProfileFlags::default(),
                association: None,
            },
        )
        .await;
    let reason = refusal(answered);
    assert!(reason.contains("ws-takeover-renegotiation"), "{reason}");
    assert!(
        bridge_events(&mut events).is_empty(),
        "the takeover did not end"
    );
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1);
    assert!(
        rig.engine.is_secure_held(rig.call_id),
        "still held on its association"
    );
    let (during_a, during_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
    assert_silent_audio(
        &decode(&during_b),
        8_000.0,
        "B parked after the refused re-handshake",
    );
    assert!(
        power(&decode(&during_a), 8_000.0, B_TONE) < 25.0,
        "A never hears B"
    );

    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    assert_eq!(rig.kind(), PipelineKind::Dtls, "back on its DTLS bridge");
}

// ---- delete -----------------------------------------------------------------------------------------

async fn assert_delete_while_taken_drains(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let bot = mono_bot().await;
    assert!(matches!(
        rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await,
        CmdResult::Ok { .. }
    ));
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 10, &mut log).await;
    let _ = bridge_events(&mut events);
    let deleted = rig
        .engine
        .handle(
            CLIENT,
            Command::Delete {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
                to_tag: None,
            },
        )
        .await;
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(rig.engine.calls.get(rig.call_id).is_none());
    assert_eq!(
        rig.engine.ws_actor_takeover_count(),
        0,
        "the registry is drained"
    );
    assert!(!rig.engine.media.is_split_marked(rig.call_id));
    assert!(
        !rig.engine.media.is_media_call(rig.call_id),
        "the actor is gone"
    );
    assert_eq!(
        bridge_events(&mut events),
        vec![Err(WsBridgeEndReason::CallEnded)],
        "one end, reported as the call's"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_taken_over_sdes_call_drains_everything() {
    assert_delete_while_taken_drains(srtp_rig().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_taken_over_dtls_call_drains_everything() {
    let rig = dtls_rig().await;
    let engine_sessions = rig.engine.dtls_bridge().session_count();
    assert!(engine_sessions >= 1);
    assert_delete_while_taken_drains(rig).await;
}

// ---- HA --------------------------------------------------------------------------------------------

/// A takeover's bot connection is not replicable, so a standby restoring the call would reconnect the
/// parties the takeover keeps apart: the checkpoint is refused while it lasts, and works again after.
async fn checkpoint(rig: &Rig) -> CmdResult {
    rig.engine
        .handle(
            CLIENT,
            Command::Checkpoint {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
            },
        )
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_held_by_a_takeover_cannot_be_checkpointed_until_it_is_detached() {
    let mut rig = srtp_rig().await;
    rig.warm_up().await;
    assert!(matches!(
        checkpoint(&rig).await,
        CmdResult::Checkpoint { .. }
    ));
    let bot = mono_bot().await;
    assert!(matches!(
        rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await,
        CmdResult::Ok { .. }
    ));
    let reason = refusal(checkpoint(&rig).await);
    assert!(reason.contains("takeover"), "{reason}");
    assert!(matches!(
        rig.engine.handle(CLIENT, detach_command(&rig)).await,
        CmdResult::Ok { .. }
    ));
    assert!(matches!(
        checkpoint(&rig).await,
        CmdResult::Checkpoint { .. }
    ));
}
