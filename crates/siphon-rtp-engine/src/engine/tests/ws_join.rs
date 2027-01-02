#![cfg(test)]

//! A bot that joins (or whispers into) a running call, end to end: a loopback bot on a real
//! WebSocket, real phones on real sockets, the redirect dispatcher live.
//!
//! Every shape runs the same cycle: audio crosses directly, the bot joins, **both** parties still
//! hear each other and the bot on top, the bot hears a mono mix of both, the bot is detached, and
//! audio crosses directly again on the path the call had. The voices are told apart by frequency (a
//! Goertzel filter over what each phone decodes), and each phone holds its own SRTP context built from
//! the key material, so a hand-over that disturbed a key, a rollover counter or a stream position
//! shows as a datagram that does not decrypt or a sequence number that jumps (RFC 3711 §3.3.1,
//! RFC 3550 §5.1).

use super::secure_hold::*;
use super::ws_split::{decode, power, talk, wait_for, A_TONE, B_TONE, TO_A_TONE};
use super::ws_takeover_actor::{
    assert_stream_continuity, attach_command, mono_bot, refusal, MonoBot, BOT_RATE,
};
use super::x3_split::intercept;
use super::*;
use siphon_rtp_proto::{TakeoverParty, WsBridgeEndReason, WsBridgeMode};

pub(super) const TEST_BOUND: Duration = Duration::from_secs(180);

/// One `ws_bridge_started` or `ws_bridge_ended`, as a test reads it.
#[derive(Debug, PartialEq)]
pub(super) enum Seen {
    Started {
        mode: Option<WsBridgeMode>,
        whisper_to: Option<TakeoverParty>,
        stream_id: String,
    },
    Ended {
        reason: WsBridgeEndReason,
        mode: Option<WsBridgeMode>,
        whisper_to: Option<TakeoverParty>,
    },
}

pub(super) fn bridge_events(events: &mut ConnectionEvents) -> Vec<Seen> {
    events
        .try_iter()
        .filter_map(|event| match event {
            Event::WsBridgeStarted {
                mode,
                whisper_to,
                stream_id,
                ..
            } => Some(Seen::Started {
                mode,
                whisper_to,
                stream_id,
            }),
            Event::WsBridgeEnded {
                reason,
                mode,
                whisper_to,
                ..
            } => Some(Seen::Ended {
                reason,
                mode,
                whisper_to,
            }),
            _ => None,
        })
        .collect()
}

pub(super) fn join_command(
    rig: &Rig,
    bot: &MonoBot,
    mode: WsBridgeMode,
    whisper_to: Option<TakeoverParty>,
) -> Command {
    let Command::AttachWsBridge(attach) = attach_command(rig, bot) else {
        unreachable!("attach_command builds an attach_ws_bridge");
    };
    let attach = attach.with_mode(mode);
    Command::AttachWsBridge(match whisper_to {
        Some(party) => attach.with_whisper_to(party),
        None => attach,
    })
}

/// What the daemon does each second and on each report: the sweep hands finished transports to the
/// reports' channel, and the task that listens to it restores each join.
pub(super) async fn restore_reported_joins(engine: &Engine<UdpLoopbackDatapath>) {
    engine.sweep_ended_joins().await;
    let reports = engine.join_ended_reports();
    while let Ok(report) = reports.try_recv() {
        engine.finish_ended_join(&report).await;
    }
}

/// Restore ended joins until none is left. The bot's socket ending is seen by the bot first: the
/// engine's transport task may still be closing its side, and `sweep_ended_joins` only reports a
/// join whose task has finished, so a single sweep right after the bot closes can find nothing.
pub(super) async fn restore_until_no_joins(engine: &Engine<UdpLoopbackDatapath>, what: &str) {
    for _ in 0..200 {
        restore_reported_joins(engine).await;
        if engine.ws_join_count() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{what}: the join never ended");
}

pub(super) fn detach_command(rig: &Rig) -> Command {
    Command::DetachWsBridge {
        call_id: rig.call_id.into(),
        from_tag: "a".into(),
    }
}

#[track_caller]
pub(super) fn assert_has_tone(samples: &[i16], rate: f32, tone: f32, who: &str) {
    assert!(
        samples.len() >= 1_600,
        "{who}: heard {} samples",
        samples.len()
    );
    let heard = power(samples, rate, tone);
    assert!(heard > 1_000.0, "{who}: no {tone} Hz ({heard})");
}

#[track_caller]
pub(super) fn assert_lacks_tone(samples: &[i16], rate: f32, tone: f32, who: &str) {
    assert!(
        samples.len() >= 1_600,
        "{who}: heard {} samples",
        samples.len()
    );
    // Absent means two orders of magnitude under the loudest voice the call carries.
    let loudest = [A_TONE, B_TONE, TO_A_TONE]
        .into_iter()
        .map(|voice| power(samples, rate, voice))
        .fold(0.0, f64::max);
    let heard = power(samples, rate, tone);
    assert!(
        heard * 100.0 < loudest.max(1_000.0),
        "{who}: {tone} Hz at {heard} against {loudest}, expected none"
    );
}

/// The second half of what a phone decoded: past the settling of the first frames.
pub(super) fn steady(samples: &[i16]) -> &[i16] {
    &samples[samples.len() / 2..]
}

// ---- the cycle on every shape -----------------------------------------------------------------------

/// Join, listen, detach, listen, on one rig. `continuous_stream` says whether the call's streams carry
/// on through the join (false for a plain relay, which the join promotes into the actor: the engine's
/// own stream starts then, with a new SSRC, RFC 3550 §8.2).
pub(super) async fn assert_join_cycle(mut rig: Rig, continuous_stream: bool) {
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());

    // ---- before: the parties hear each other -------------------------------------------------------
    let (at_a, at_b) = talk(&mut rig, &mut frame, 25, &mut log).await;
    assert_hears_party(&at_b, A_TONE, "B before the join");
    assert_hears_party(&at_a, B_TONE, "A before the join");

    // ---- attach: no re-INVITE, nothing isolated ------------------------------------------------------
    let bot = mono_bot().await;
    let Command::AttachWsBridge(attach) = join_command(&rig, &bot, WsBridgeMode::Join, None) else {
        unreachable!();
    };
    let attached = rig
        .engine
        .handle(
            CLIENT,
            Command::AttachWsBridge(attach.with_metadata(serde_json::json!({"reason": "coach"}))),
        )
        .await;
    assert!(
        matches!(attached, CmdResult::Ok { .. }),
        "attach: {attached:?}"
    );
    assert_eq!(rig.kind(), rig.held, "carried by the decoding actor");
    assert!(rig.engine.media.is_media_call(rig.call_id));
    assert!(
        !rig.engine.media.is_split_marked(rig.call_id),
        "a join isolates nothing"
    );
    assert_eq!(rig.engine.ws_join_count(), 1);
    assert_eq!(rig.engine.ws_actor_takeover_count(), 0);
    let started = bridge_events(&mut events);
    assert!(
        matches!(started.as_slice(), [Seen::Started { mode: Some(WsBridgeMode::Join), whisper_to: None, stream_id }]
            if stream_id.starts_with("ws-")),
        "one started event first, stamped with the mode: {started:?}"
    );

    // Settle, then listen: each party hears the other and the bot; the bot hears a mix of both.
    talk(&mut rig, &mut frame, 15, &mut log).await;
    bot.take_uplink();
    let (during_a, during_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
    let (heard_a, heard_b) = (decode(&during_a), decode(&during_b));
    assert_has_tone(steady(&heard_a), 8_000.0, B_TONE, "A hears B");
    assert_has_tone(steady(&heard_a), 8_000.0, TO_A_TONE, "A hears the bot");
    assert_lacks_tone(steady(&heard_a), 8_000.0, A_TONE, "A never hears itself");
    assert_has_tone(steady(&heard_b), 8_000.0, A_TONE, "B hears A");
    assert_has_tone(steady(&heard_b), 8_000.0, TO_A_TONE, "B hears the bot");
    assert_lacks_tone(steady(&heard_b), 8_000.0, B_TONE, "B never hears itself");
    assert!(
        during_a.media.len() >= 30 && during_b.media.len() >= 30,
        "both parties keep their stream"
    );
    assert_eq!(during_a.rejected + during_b.rejected, 0);
    let uplink = bot.uplink();
    assert_has_tone(steady(&uplink), BOT_RATE as f32, A_TONE, "the bot hears A");
    assert_has_tone(steady(&uplink), BOT_RATE as f32, B_TONE, "the bot hears B");
    assert_lacks_tone(
        steady(&uplink),
        BOT_RATE as f32,
        TO_A_TONE,
        "the bot never hears itself",
    );
    let start = bot.start();
    assert_eq!(start["type"], "start");
    assert_eq!(start["data"]["direction"], "duplex");
    assert_eq!(start["data"]["media"]["channels"], 1);
    assert_eq!(start["data"]["media"]["sampleRate"], BOT_RATE);
    assert_eq!(
        start["data"]["metadata"],
        serde_json::json!({"reason": "coach"}),
        "the start frame carries the attach's metadata"
    );
    assert!(start["data"]["streamId"]
        .as_str()
        .expect("id")
        .starts_with("ws-"));

    // ---- a stranger is still dropped: the gate and the latch are the call's own ---------------------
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

    // ---- detach: the call is the call it was, once ---------------------------------------------------
    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(
        matches!(detached, CmdResult::Ok { .. }),
        "detach: {detached:?}"
    );
    assert_eq!(rig.kind(), rig.original, "back on its own kind");
    assert_eq!(rig.engine.ws_join_count(), 0);
    assert_eq!(
        bridge_events(&mut events),
        vec![Seen::Ended {
            reason: WsBridgeEndReason::Detached,
            mode: Some(WsBridgeMode::Join),
            whisper_to: None
        }],
        "one end, with the mode"
    );
    talk(&mut rig, &mut frame, 12, &mut log).await;
    let (after_a, after_b) = talk(&mut rig, &mut frame, 30, &mut log).await;
    assert_hears_party(&after_b, A_TONE, "B after the detach");
    assert_hears_party(&after_a, B_TONE, "A after the detach");
    assert_eq!(after_a.rejected + after_b.rejected, 0);
    let again = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(
        matches!(again, CmdResult::Ok { .. }),
        "a second detach is an ok no-op: {again:?}"
    );
    assert!(bridge_events(&mut events).is_empty());

    let (at_a, at_b) = log;
    assert_eq!(at_a.rejected + at_b.rejected, 0, "every datagram decrypts");
    if continuous_stream && rig.original.is_crypto_bridge() {
        assert_stream_continuity(&at_b, rig.a.ssrc, "B hears A");
        assert_stream_continuity(&at_a, rig.b.ssrc, "A hears B");
    }
}

/// `heard` carries `wanted` and none of the bot's tone.
#[track_caller]
fn assert_hears_party(heard: &Heard, wanted: f32, who: &str) {
    let samples = decode(heard);
    assert_has_tone(&samples, 8_000.0, wanted, who);
    assert_lacks_tone(&samples, 8_000.0, TO_A_TONE, who);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bot_joins_a_plain_relay_and_the_detach_gives_the_relay_back() {
    tokio::time::timeout(TEST_BOUND, async {
        let rig = plain_rig().await;
        assert_eq!(rig.kind(), PipelineKind::Passthrough);
        assert_join_cycle(rig, false).await;
    })
    .await
    .expect("within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_relay_is_back_on_the_kernel_path_after_the_detach() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        let bot = mono_bot().await;
        let attached = rig
            .engine
            .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        assert!(rig.engine.media.is_media_call(rig.call_id));
        let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
        assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
        assert!(
            !rig.engine.media.is_media_call(rig.call_id),
            "no actor carries the relay any more"
        );
        assert!(!rig
            .engine
            .calls
            .get(rig.call_id)
            .expect("call")
            .promotion_reasons
            .contains(&PromotionReason::WsJoin));
        let (heard_a, heard_b) = rig.run(10, LOUD, None).await;
        assert!(
            !heard_a.media.is_empty() && !heard_b.media.is_empty(),
            "packets flow on the relay again"
        );
    })
    .await
    .expect("within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bot_joins_an_sdes_call_under_its_own_keys() {
    tokio::time::timeout(TEST_BOUND, async {
        assert_join_cycle(srtp_rig().await, true).await;
    })
    .await
    .expect("within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bot_joins_a_dtls_call_without_a_new_handshake() {
    tokio::time::timeout(TEST_BOUND, async {
        let rig = dtls_rig().await;
        let sessions = rig.engine.dtls_bridge().session_count();
        let keys = rig.engine.dtls_bridge().session_count();
        assert_join_cycle_keeping(rig, sessions, keys).await;
    })
    .await
    .expect("within the bound");
}

/// [`assert_join_cycle`] on a DTLS call, proving the association is the one it had: no session was
/// added or dropped by the attach or the detach.
async fn assert_join_cycle_keeping(rig: Rig, sessions: usize, _keys: usize) {
    let engine_sessions = |rig: &Rig| rig.engine.dtls_bridge().session_count();
    assert_eq!(engine_sessions(&rig), sessions);
    let before = engine_sessions(&rig);
    // The cycle consumes the rig; read the count through a probe the rig lends before it goes.
    let probe = rig.engine.dtls_bridge().clone();
    assert_join_cycle(rig, true).await;
    assert_eq!(
        probe.session_count(),
        before,
        "a join starts no new DTLS association"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bot_joins_a_transcoding_call_at_its_own_rate() {
    tokio::time::timeout(TEST_BOUND, async {
        let engine = engine_with_dispatcher();
        let (phone_a, addr_a) = phone().await;
        let (phone_b, addr_b) = phone().await;
        let call_id = "join-transcode";
        let offered = offer_from_a(
            &engine,
            call_id,
            sdp_single_codec(addr_a, 0, "PCMU"),
            Default::default(),
        )
        .await;
        let answered = answer_from_b(
            &engine,
            call_id,
            sdp_single_codec(addr_b, 8, "PCMA"),
            Default::default(),
        )
        .await;
        let mut a = Phone::new(Arc::new(phone_a), answered.remote_rtp, None, 0x0A0A_0A0A);
        let mut b = Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B);
        let mut events = engine.register_client(CLIENT);
        assert_eq!(
            engine.calls.get(call_id).expect("call").pipeline,
            PipelineKind::Media
        );
        let bot = mono_bot().await;
        let attached = engine
            .handle(
                CLIENT,
                Command::AttachWsBridge(
                    siphon_rtp_proto::WsBridgeAttach::new(
                        call_id.into(),
                        "a".into(),
                        bot.uri.clone(),
                    )
                    .with_mode(WsBridgeMode::Join)
                    .with_profile(ProfileFlags {
                        ws_sample_rate: Some(BOT_RATE),
                        ..Default::default()
                    }),
                ),
            )
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        assert_eq!(bridge_events(&mut events).len(), 1);

        // A speaks µ-law, B speaks A-law (PT 8); each listens in its own codec.
        let (mut heard_a, mut heard_b) = (Heard::default(), Heard::default());
        for index in 0..60usize {
            for (phone, payload_type, tone, alaw) in
                [(&mut a, 0u8, A_TONE, false), (&mut b, 8u8, B_TONE, true)]
            {
                let pcm: Vec<i16> = (0..160)
                    .map(|at| {
                        (((index * 160 + at) as f32 * tone * std::f32::consts::TAU / 8_000.0).sin()
                            * 8_000.0) as i16
                    })
                    .collect();
                let mut payload = [0u8; 160];
                {
                    use siphon_rtp_codec::Encoder;
                    let mut encoder = if alaw {
                        siphon_rtp_codec::g711::G711::alaw()
                    } else {
                        siphon_rtp_codec::g711::G711::ulaw()
                    };
                    encoder.encode(&pcm, &mut payload).expect("encode");
                }
                let mut packet = g711_rtp(payload_type, phone.next_sequence, phone.ssrc, 0);
                packet[12..].copy_from_slice(&payload);
                phone.next_sequence = phone.next_sequence.wrapping_add(1);
                phone
                    .socket
                    .send_to(&packet, phone.engine)
                    .await
                    .expect("phone sends");
            }
            tokio::time::sleep(Duration::from_millis(12)).await;
            heard_a.absorb(a.listen(Duration::from_millis(8)).await);
            heard_b.absorb(b.listen(Duration::from_millis(8)).await);
        }
        let uplink = bot.uplink();
        assert_has_tone(steady(&uplink), BOT_RATE as f32, A_TONE, "the bot hears A");
        assert_has_tone(steady(&uplink), BOT_RATE as f32, B_TONE, "the bot hears B");
        let at_a = decode(&heard_a);
        assert_has_tone(steady(&at_a), 8_000.0, B_TONE, "A hears B");
        assert_has_tone(steady(&at_a), 8_000.0, TO_A_TONE, "A hears the bot");
        // B's leg is A-law.
        let mut decoder = siphon_rtp_codec::g711::G711::alaw();
        let mut at_b = Vec::new();
        let mut frame = [0i16; 1024];
        for packet in &heard_b.media {
            use siphon_rtp_codec::Decoder;
            let count = decoder.decode(&packet.payload, &mut frame).expect("decode");
            at_b.extend_from_slice(&frame[..count]);
        }
        assert_has_tone(steady(&at_b), 8_000.0, A_TONE, "B hears A");
        assert_has_tone(steady(&at_b), 8_000.0, TO_A_TONE, "B hears the bot");
        assert!(matches!(
            engine
                .handle(
                    CLIENT,
                    Command::DetachWsBridge {
                        call_id: call_id.into(),
                        from_tag: "a".into(),
                    },
                )
                .await,
            CmdResult::Ok { .. }
        ));
        assert_eq!(
            engine.calls.get(call_id).expect("call").pipeline,
            PipelineKind::Media,
            "a transcoding call is on the actor before and after"
        );
        assert_eq!(engine.ws_join_count(), 0);
    })
    .await
    .expect("within the bound");
}

// ---- a whisper ----------------------------------------------------------------------------------------

/// The PCM frames `talk` sends for `tone`, as the speaker's own codec decodes them.
fn tone_frames(tone: f32, frames: usize) -> Vec<Vec<i16>> {
    use siphon_rtp_codec::{Decoder, Encoder};
    (0..frames)
        .map(|frame| {
            let pcm: Vec<i16> = (0..160)
                .map(|index| {
                    (((frame * 160 + index) as f32 * tone * std::f32::consts::TAU / 8_000.0).sin()
                        * 8_000.0) as i16
                })
                .collect();
            let mut payload = [0u8; 160];
            siphon_rtp_codec::g711::G711::ulaw()
                .encode(&pcm, &mut payload)
                .expect("encode");
            let mut decoded = [0i16; 160];
            siphon_rtp_codec::g711::G711::ulaw()
                .decode(&payload, &mut decoded)
                .expect("decode");
            decoded.to_vec()
        })
        .collect()
}

async fn assert_whisper_to(mut rig: Rig, hearer: TakeoverParty) {
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 20, &mut log).await;
    let bot = mono_bot().await;
    let attached = rig
        .engine
        .handle(
            CLIENT,
            join_command(&rig, &bot, WsBridgeMode::Whisper, Some(hearer)),
        )
        .await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    assert_eq!(
        bridge_events(&mut events).len(),
        1,
        "one start, stamped with the mode and the hearer"
    );
    talk(&mut rig, &mut frame, 15, &mut log).await;
    bot.take_uplink();
    let (during_a, during_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
    let (heard_a, heard_b) = (decode(&during_a), decode(&during_b));
    let (listener, other) = match hearer {
        TakeoverParty::Answerer => ((&during_b, &heard_b), (&during_a, &heard_a)),
        TakeoverParty::Offerer => ((&during_a, &heard_a), (&during_b, &heard_b)),
    };
    assert_has_tone(
        steady(listener.1),
        8_000.0,
        TO_A_TONE,
        "the hearer hears the bot",
    );
    assert_lacks_tone(
        steady(other.1),
        8_000.0,
        TO_A_TONE,
        "the other party hears nothing of it",
    );
    assert!(
        other.0.media.len() >= 30,
        "the other party keeps its stream: {}",
        other.0.media.len()
    );
    // The party the bot is not whispering to receives what the other party sent, frame for frame: the
    // payloads decode to the speaker's own frames (within a µ-law step at a zero crossing, where the
    // actor's re-encode may pick the other of two equal codes), and nothing else is on its stream.
    let sent_by_the_speaker: Vec<Vec<i16>> = match hearer {
        TakeoverParty::Answerer => tone_frames(B_TONE, frame + 1),
        TakeoverParty::Offerer => tone_frames(A_TONE, frame + 1),
    };
    let mut decoder = siphon_rtp_codec::g711::G711::ulaw();
    let mut unexpected = 0usize;
    for packet in &other.0.media {
        use siphon_rtp_codec::Decoder;
        let mut pcm = [0i16; 1024];
        let count = decoder.decode(&packet.payload, &mut pcm).expect("decode");
        let received = &pcm[..count];
        let quiet = received.iter().all(|sample| sample.abs() < 64);
        let matched = sent_by_the_speaker.iter().any(|sent| {
            sent.len() == received.len()
                && sent
                    .iter()
                    .zip(received)
                    .all(|(want, got)| (i32::from(*want) - i32::from(*got)).abs() <= 400)
        });
        if !quiet && !matched {
            unexpected += 1;
        }
    }
    assert_eq!(
        unexpected, 0,
        "every frame the other party received is one the speaker sent"
    );
    let uplink = bot.uplink();
    assert_has_tone(steady(&uplink), BOT_RATE as f32, A_TONE, "the bot hears A");
    assert_has_tone(steady(&uplink), BOT_RATE as f32, B_TONE, "the bot hears B");

    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    assert_eq!(
        bridge_events(&mut events),
        vec![Seen::Ended {
            reason: WsBridgeEndReason::Detached,
            mode: Some(WsBridgeMode::Whisper),
            whisper_to: Some(hearer)
        }]
    );
    assert_eq!(log.0.rejected + log.1.rejected, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_whisper_to_the_answerer_is_heard_by_the_answerer_alone() {
    tokio::time::timeout(TEST_BOUND, async {
        assert_whisper_to(plain_rig().await, TakeoverParty::Answerer).await;
    })
    .await
    .expect("within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_whisper_to_the_offerer_is_heard_by_the_offerer_alone() {
    tokio::time::timeout(TEST_BOUND, async {
        assert_whisper_to(srtp_rig().await, TakeoverParty::Offerer).await;
    })
    .await
    .expect("within the bound");
}

// ---- the bot goes away --------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bot_that_closes_gets_the_relay_restored_and_one_ended_event() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        rig.warm_up().await;
        let bot = mono_bot().await;
        let attached = rig
            .engine
            .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        talk(&mut rig, &mut frame, 10, &mut log).await;
        let reports = rig.engine.join_ended_reports();
        bot.close();
        // The transport reports on the bounded channel; the daemon task does what this does.
        let report = tokio::time::timeout(Duration::from_secs(20), reports.recv_async())
            .await
            .expect("the transport reports its end")
            .expect("the channel is open");
        assert_eq!(report.call_id, rig.call_id);
        rig.engine.finish_ended_join(&report).await;
        assert_eq!(rig.engine.ws_join_count(), 0, "the join is gone");
        assert_eq!(rig.kind(), rig.original, "the relay is back");
        assert!(!rig.engine.media.is_media_call(rig.call_id));
        assert_eq!(
            bridge_events(&mut events),
            vec![
                Seen::Started {
                    mode: Some(WsBridgeMode::Join),
                    whisper_to: None,
                    stream_id: format!("ws-{}", rig.call_id)
                },
                Seen::Ended {
                    reason: WsBridgeEndReason::ServerClosed,
                    mode: Some(WsBridgeMode::Join),
                    whisper_to: None
                }
            ],
            "exactly one ended event, carrying the close reason and the mode"
        );
        // The safety net and a late report find nothing left to end.
        rig.engine.sweep_ended_joins().await;
        rig.engine.finish_ended_join(&report).await;
        assert!(bridge_events(&mut events).is_empty());
        // A detach after the restore is an ok no-op.
        let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
        assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
        assert!(bridge_events(&mut events).is_empty());
        // And the parties hear each other as before.
        talk(&mut rig, &mut frame, 12, &mut log).await;
        let (after_a, after_b) = talk(&mut rig, &mut frame, 30, &mut log).await;
        assert_hears_party(&after_b, A_TONE, "B after the bot left");
        assert_hears_party(&after_a, B_TONE, "A after the bot left");
    })
    .await
    .expect("within the bound");
}

/// The 1 s sweep is the safety net: a transport that finished without anyone hearing its report is
/// found there, and a detach racing it answers `ok` whichever of the two did the work.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sweep_restores_a_join_whose_report_was_never_heard() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = srtp_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        rig.warm_up().await;
        let bot = mono_bot().await;
        let attached = rig
            .engine
            .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        let _ = bridge_events(&mut events);
        bot.close();
        let mut restored = false;
        for _ in 0..200 {
            restore_reported_joins(&rig.engine).await;
            if rig.engine.ws_join_count() == 0 {
                restored = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(restored, "the sweep finds the finished transport");
        let ended = bridge_events(&mut events);
        assert_eq!(
            ended,
            vec![Seen::Ended {
                reason: WsBridgeEndReason::ServerClosed,
                mode: Some(WsBridgeMode::Join),
                whisper_to: None
            }]
        );
        assert_eq!(rig.kind(), rig.original);
        // Racing explicit detaches and sweeps on a fresh join: one teardown, one event.
        let bot = mono_bot().await;
        let attached = rig
            .engine
            .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        let _ = bridge_events(&mut events);
        bot.close();
        let engine = &rig.engine;
        let (first, second, ()) = tokio::join!(
            engine.handle(CLIENT, detach_command(&rig)),
            engine.handle(CLIENT, detach_command(&rig)),
            restore_reported_joins(engine),
        );
        assert!(matches!(first, CmdResult::Ok { .. }), "{first:?}");
        assert!(matches!(second, CmdResult::Ok { .. }), "{second:?}");
        let ended = bridge_events(&mut events);
        assert_eq!(ended.len(), 1, "exactly one ended event: {ended:?}");
        assert_eq!(rig.engine.ws_join_count(), 0);
        assert_eq!(rig.kind(), rig.original);
    })
    .await
    .expect("within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_joined_call_drains_everything() {
    tokio::time::timeout(TEST_BOUND, async {
        for mut rig in [plain_rig().await, srtp_rig().await] {
            let mut events = rig.engine.register_client(CLIENT);
            rig.warm_up().await;
            let bot = mono_bot().await;
            assert!(matches!(
                rig.engine
                    .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
                    .await,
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
            assert_eq!(rig.engine.ws_join_count(), 0, "the registry is drained");
            assert!(!rig.engine.media.is_media_call(rig.call_id));
            assert_eq!(
                bridge_events(&mut events),
                vec![Seen::Ended {
                    reason: WsBridgeEndReason::CallEnded,
                    mode: Some(WsBridgeMode::Join),
                    whisper_to: None
                }],
                "one end, reported as the call's"
            );
            wait_for("the bot's socket to close", || {
                bot.ended.load(std::sync::atomic::Ordering::Acquire)
            })
            .await;
        }
    })
    .await
    .expect("within the bound");
}

// ---- a re-offer while joined ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_at_the_same_rate_keeps_the_bot_on_the_call() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        rig.warm_up().await;
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        let bot = mono_bot().await;
        assert!(matches!(
            rig.engine
                .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
                .await,
            CmdResult::Ok { .. }
        ));
        talk(&mut rig, &mut frame, 20, &mut log).await;
        rig.reoffer().await;
        assert_eq!(rig.engine.ws_join_count(), 1);
        talk(&mut rig, &mut frame, 20, &mut log).await;
        bot.take_uplink();
        let (after_a, after_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
        assert_has_tone(
            steady(&decode(&after_a)),
            8_000.0,
            TO_A_TONE,
            "A after the re-offer",
        );
        assert_has_tone(
            steady(&decode(&after_b)),
            8_000.0,
            TO_A_TONE,
            "B after the re-offer",
        );
        assert_has_tone(
            steady(&bot.uplink()),
            BOT_RATE as f32,
            A_TONE,
            "the bot hears A",
        );
        assert_has_tone(
            steady(&bot.uplink()),
            BOT_RATE as f32,
            B_TONE,
            "the bot hears B",
        );
        assert_eq!(
            bridge_events(&mut events).len(),
            1,
            "a re-offer is not the end of the join"
        );
        let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
        assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
        assert_eq!(rig.kind(), rig.original);
    })
    .await
    .expect("within the bound");
}

/// A re-offer that changes a rate the bot's stream was built for cannot be followed: the join ends
/// as a transport error and the call is restored, exactly as for a bot that closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rate_changing_reoffer_ends_the_join_and_restores_the_call() {
    tokio::time::timeout(TEST_BOUND, async {
        let engine = engine_with_dispatcher();
        let (_phone_a, addr_a) = phone().await;
        let (_phone_b, addr_b) = phone().await;
        let call_id = "join-rate-change";
        offer_from_a(
            &engine,
            call_id,
            sdp_single_codec(addr_a, 0, "PCMU"),
            Default::default(),
        )
        .await;
        answer_from_b(
            &engine,
            call_id,
            sdp_single_codec(addr_b, 8, "PCMA"),
            Default::default(),
        )
        .await;
        let mut events = engine.register_client(CLIENT);
        let bot = mono_bot().await;
        let attached = engine
            .handle(
                CLIENT,
                Command::AttachWsBridge(
                    siphon_rtp_proto::WsBridgeAttach::new(
                        call_id.into(),
                        "a".into(),
                        bot.uri.clone(),
                    )
                    .with_mode(WsBridgeMode::Join),
                ),
            )
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        let _ = bridge_events(&mut events);
        // A re-offers G.722 (16 kHz) next to PCMU, which a re-offer may not drop, and B follows.
        let reoffer = reoffer_from(
            &engine,
            call_id,
            "a",
            format!(
                "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
                 m=audio {port} RTP/AVP 9 0\r\na=rtpmap:9 G722/8000\r\na=rtpmap:0 PCMU/8000\r\n\
                 a=rtcp-mux\r\n",
                ip = addr_a.ip(),
                port = addr_a.port()
            ),
            Default::default(),
        )
        .await;
        assert!(matches!(reoffer, CmdResult::Ok { .. }), "{reoffer:?}");
        answer_from_b(
            &engine,
            call_id,
            sdp_single_codec(addr_b, 9, "G722"),
            Default::default(),
        )
        .await;
        let mut restored = false;
        for _ in 0..200 {
            restore_reported_joins(&engine).await;
            if engine.ws_join_count() == 0 {
                restored = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(restored, "the join ends when its stream cannot follow");
        assert_eq!(
            bridge_events(&mut events),
            vec![Seen::Ended {
                reason: WsBridgeEndReason::TransportError,
                mode: Some(WsBridgeMode::Join),
                whisper_to: None
            }],
            "ended as a transport error, not the orderly detach"
        );
        assert!(!engine
            .calls
            .get(call_id)
            .expect("call")
            .promotion_reasons
            .contains(&PromotionReason::WsJoin));
    })
    .await
    .expect("within the bound");
}

// ---- a key press --------------------------------------------------------------------------------------

/// RFC 4733: a digit a party presses reaches the bot as a `dtmf` control frame on that party's track.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_press_of_a_party_reaches_the_joined_bot_as_a_dtmf_frame() {
    tokio::time::timeout(TEST_BOUND, async {
        let engine = engine_with_dispatcher();
        let (phone_a, addr_a) = phone().await;
        let (_phone_b, addr_b) = phone().await;
        let call_id = "join-dtmf";
        offer_from_a(
            &engine,
            call_id,
            sdp_single_codec_nomux(addr_a, 0, "PCMU"),
            Default::default(),
        )
        .await;
        let answered = answer_from_b(
            &engine,
            call_id,
            sdp_single_codec_nomux(addr_b, 8, "PCMA"),
            Default::default(),
        )
        .await;
        let bot = mono_bot().await;
        assert!(matches!(
            engine
                .handle(
                    CLIENT,
                    Command::AttachWsBridge(
                        siphon_rtp_proto::WsBridgeAttach::new(
                            call_id.into(),
                            "a".into(),
                            bot.uri.clone()
                        )
                        .with_mode(WsBridgeMode::Join)
                    ),
                )
                .await,
            CmdResult::Ok { .. }
        ));
        // RFC 4733 §2.3: the start (marker), one update and three end packets of one event.
        let event = |sequence: u16, marker: bool, end: bool, duration: u16| {
            let mut packet = vec![0x80, if marker { 0x80 | 101 } else { 101 }];
            packet.extend_from_slice(&sequence.to_be_bytes());
            packet.extend_from_slice(&16_000u32.to_be_bytes());
            packet.extend_from_slice(&0x0A0A_0A0Au32.to_be_bytes());
            packet.push(1); // the digit 1
            packet.push(if end { 0x80 | 10 } else { 10 });
            packet.extend_from_slice(&duration.to_be_bytes());
            packet
        };
        for packet in [
            event(500, true, false, 160),
            event(501, false, false, 320),
            event(502, false, true, 480),
            event(503, false, true, 480),
            event(504, false, true, 480),
        ] {
            phone_a
                .send_to(&packet, answered.remote_rtp)
                .await
                .expect("press");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        wait_for("the dtmf frame", || {
            bot.seen
                .lock()
                .expect("seen")
                .controls
                .iter()
                .any(|frame| frame["type"] == "dtmf" && frame["data"]["digit"] == "1")
        })
        .await;
        let seen = bot.seen.lock().expect("seen");
        let presses: Vec<_> = seen
            .controls
            .iter()
            .filter(|frame| frame["type"] == "dtmf")
            .collect();
        assert_eq!(presses.len(), 1, "one press, one frame");
        assert_eq!(
            presses[0]["data"]["track"], "inbound",
            "the offerer's track"
        );
    })
    .await
    .expect("within the bound");
}

// ---- a party in discontinuous transmission ---------------------------------------------------------------

/// An SDP offering PCMU and the comfort-noise payload type 13 (RFC 3389, RFC 3551 §6).
fn sdp_with_comfort_noise(rtp: SocketAddr) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0 13\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:13 CN/8000\r\n\
         a=rtcp-mux\r\n",
        ip = rtp.ip(),
        port = rtp.port()
    )
}

/// One RFC 3389 comfort-noise packet (payload type 13) from `phone`: a party in DTX.
async fn send_comfort_noise(phone: &mut Phone) {
    let mut packet = vec![0x80, 13];
    packet.extend_from_slice(&phone.next_sequence.to_be_bytes());
    packet.extend_from_slice(
        &u32::from(phone.next_sequence)
            .wrapping_mul(160)
            .to_be_bytes(),
    );
    packet.extend_from_slice(&phone.ssrc.to_be_bytes());
    packet.push(0x28); // RFC 3389 §3: a noise level of -40 dBov
    phone.next_sequence = phone.next_sequence.wrapping_add(1);
    phone
        .socket
        .send_to(&packet, phone.engine)
        .await
        .expect("comfort noise");
}

/// RFC 3389 §2: a G.711 party that negotiated comfort noise and is in DTX sends descriptors on
/// payload type 13, not speech, so the bot stays audible to the other party: the comfort-noise types
/// of both parties are carried onto the actor the join promotes the relay into.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_party_in_dtx_on_a_negotiated_comfort_noise_type_leaves_the_bot_audible() {
    tokio::time::timeout(TEST_BOUND, async {
        let engine = engine_with_dispatcher();
        let (phone_a, addr_a) = phone().await;
        let (phone_b, addr_b) = phone().await;
        let call_id = "join-comfort-noise";
        let offered = offer_from_a(
            &engine,
            call_id,
            sdp_with_comfort_noise(addr_a),
            Default::default(),
        )
        .await;
        let answered = answer_from_b(
            &engine,
            call_id,
            sdp_with_comfort_noise(addr_b),
            Default::default(),
        )
        .await;
        let mut a = Phone::new(Arc::new(phone_a), answered.remote_rtp, None, 0x0A0A_0A0A);
        let mut b = Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B);
        assert_eq!(
            engine.calls.get(call_id).expect("call").pipeline,
            PipelineKind::Passthrough
        );
        let bot = mono_bot().await;
        let attached = engine
            .handle(
                CLIENT,
                Command::AttachWsBridge(
                    siphon_rtp_proto::WsBridgeAttach::new(
                        call_id.into(),
                        "a".into(),
                        bot.uri.clone(),
                    )
                    .with_mode(WsBridgeMode::Join)
                    .with_profile(ProfileFlags {
                        ws_sample_rate: Some(BOT_RATE),
                        ..Default::default()
                    }),
                ),
            )
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        // Both parties are silent by design: a descriptor each 20 ms, no speech.
        let (mut heard_a, mut heard_b) = (Heard::default(), Heard::default());
        for round in 0..80usize {
            send_comfort_noise(&mut a).await;
            send_comfort_noise(&mut b).await;
            tokio::time::sleep(Duration::from_millis(12)).await;
            let at_a = a.listen(Duration::from_millis(8)).await;
            let at_b = b.listen(Duration::from_millis(8)).await;
            if round >= 30 {
                heard_a.absorb(at_a);
                heard_b.absorb(at_b);
            }
        }
        for (heard, who) in [(&heard_a, "A"), (&heard_b, "B")] {
            let samples = decode(heard);
            assert_has_tone(
                &samples,
                8_000.0,
                TO_A_TONE,
                &format!("{who} hears the bot over the other party's DTX"),
            );
            assert!(
                heard.media.len() >= 35,
                "{who}: the bot is a continuous stream, not a trickle: {} packets",
                heard.media.len()
            );
        }
    })
    .await
    .expect("within the bound");
}

// ---- refusals ----------------------------------------------------------------------------------------------

/// A refused attach never dials the bot, and leaves the call as it was.
#[track_caller]
fn assert_untouched_by_join(rig: &Rig, bot: &MonoBot) {
    assert!(
        bot.seen.lock().expect("seen").start.is_none(),
        "a refused attach never dials the bot"
    );
    assert_eq!(rig.engine.ws_join_count(), 0);
    assert!(!rig
        .engine
        .calls
        .get(rig.call_id)
        .expect("call")
        .promotion_reasons
        .contains(&PromotionReason::WsJoin));
}

async fn refused_join(rig: &Rig, mode: WsBridgeMode, whisper_to: Option<TakeoverParty>) -> String {
    let bot = mono_bot().await;
    let reason = refusal(
        rig.engine
            .handle(CLIENT, join_command(rig, &bot, mode, whisper_to))
            .await,
    );
    assert_untouched_by_join(rig, &bot);
    reason
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_party_with_a_join_or_a_whisper_is_refused() {
    tokio::time::timeout(TEST_BOUND, async {
        let rig = srtp_rig().await;
        let bot = mono_bot().await;
        for (mode, whisper_to) in [
            (WsBridgeMode::Join, None),
            (WsBridgeMode::Whisper, Some(TakeoverParty::Offerer)),
        ] {
            let Command::AttachWsBridge(attach) = join_command(&rig, &bot, mode, whisper_to) else {
                unreachable!();
            };
            let reason = refusal(
                rig.engine
                    .handle(
                        CLIENT,
                        Command::AttachWsBridge(attach.with_party(TakeoverParty::Answerer)),
                    )
                    .await,
            );
            assert!(reason.contains("ws-takeover-join-party"), "{reason}");
        }
        assert_untouched_by_join(&rig, &bot);
    })
    .await
    .expect("within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_profile_that_asks_for_more_than_a_join_runs_is_refused() {
    tokio::time::timeout(TEST_BOUND, async {
        let rig = srtp_rig().await;
        let bot = mono_bot().await;
        for profile in [
            ProfileFlags {
                echo_cancellation: true,
                ..Default::default()
            },
            ProfileFlags {
                ws_vad: true,
                ..Default::default()
            },
            ProfileFlags {
                ws_barge_in: true,
                ..Default::default()
            },
            ProfileFlags {
                noise_suppression: true,
                ..Default::default()
            },
        ] {
            let Command::AttachWsBridge(attach) =
                join_command(&rig, &bot, WsBridgeMode::Join, None)
            else {
                unreachable!();
            };
            let reason = refusal(
                rig.engine
                    .handle(
                        CLIENT,
                        Command::AttachWsBridge(attach.with_profile(profile)),
                    )
                    .await,
            );
            assert!(reason.contains("ws-takeover-join-profile"), "{reason}");
        }
        assert_untouched_by_join(&rig, &bot);
    })
    .await
    .expect("within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_that_cannot_be_joined_is_refused_with_the_takeovers_tokens_before_the_bot_is_dialled(
) {
    tokio::time::timeout(TEST_BOUND, async {
        // Seated in a conference room.
        let rig = srtp_rig().await;
        rig.engine
            .calls
            .get_mut(rig.call_id)
            .expect("call")
            .pipeline = PipelineKind::Seated;
        let reason = refused_join(&rig, WsBridgeMode::Join, None).await;
        assert!(reason.contains("ws-takeover-seated"), "{reason}");

        // The engine answered the call itself.
        let rig = srtp_rig().await;
        rig.engine
            .calls
            .get_mut(rig.call_id)
            .expect("call")
            .keep_local_answer("offer", "answer");
        let reason = refused_join(&rig, WsBridgeMode::Join, None).await;
        assert!(reason.contains("ws-takeover-answer-local"), "{reason}");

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
        let reason = refused_join(&rig, WsBridgeMode::Whisper, Some(TakeoverParty::Offerer)).await;
        assert!(reason.contains("ws-takeover-bundled-video"), "{reason}");

        // A call pinned to opaque relay cannot be decoded for a bot.
        let rig = plain_rig().await;
        rig.engine
            .calls
            .get_mut(rig.call_id)
            .expect("call")
            .fax_passthrough = true;
        let reason = refused_join(&rig, WsBridgeMode::Join, None).await;
        assert!(reason.contains("ws-takeover-fax-passthrough"), "{reason}");

        // Echo-test mode.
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
        let reason = refused_join(&rig, WsBridgeMode::Join, None).await;
        assert!(reason.contains("ws-takeover-echo"), "{reason}");
    })
    .await
    .expect("within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unanswered_call_and_a_dtls_leg_without_a_key_are_refused_before_anything_changes() {
    tokio::time::timeout(TEST_BOUND, async {
        let engine = engine_with_dispatcher();
        let (_phone_a, addr_a) = phone().await;
        offer_from_a(
            &engine,
            "join-unanswered",
            sdes_offerer_sdp(addr_a, &sdes_key()),
            Default::default(),
        )
        .await;
        let bot = mono_bot().await;
        let reason = refusal(
            engine
                .handle(
                    CLIENT,
                    Command::AttachWsBridge(
                        siphon_rtp_proto::WsBridgeAttach::new(
                            "join-unanswered".into(),
                            "a".into(),
                            bot.uri.clone(),
                        )
                        .with_mode(WsBridgeMode::Join),
                    ),
                )
                .await,
        );
        assert!(reason.contains("ws-takeover-not-answered"), "{reason}");
        assert_eq!(engine.ws_join_count(), 0);
        assert!(bot.seen.lock().expect("seen").start.is_none());
    })
    .await
    .expect("within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_attach_on_a_joined_call_is_already_bridged_and_a_different_mode_is_a_mismatch() {
    tokio::time::timeout(TEST_BOUND, async {
        let rig = srtp_rig().await;
        let bot = mono_bot().await;
        let first = rig
            .engine
            .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
            .await;
        assert!(matches!(first, CmdResult::Ok { .. }), "{first:?}");

        let again = mono_bot().await;
        let reason = refusal(
            rig.engine
                .handle(CLIENT, join_command(&rig, &again, WsBridgeMode::Join, None))
                .await,
        );
        assert!(reason.contains("ws-takeover-already-bridged"), "{reason}");

        for (mode, whisper_to) in [
            (WsBridgeMode::Whisper, Some(TakeoverParty::Offerer)),
            (WsBridgeMode::Takeover, None),
        ] {
            let reason = refusal(
                rig.engine
                    .handle(CLIENT, join_command(&rig, &again, mode, whisper_to))
                    .await,
            );
            assert!(reason.contains("ws-takeover-mode-mismatch"), "{reason}");
        }
        assert!(
            again.seen.lock().expect("seen").start.is_none(),
            "no second bot was dialled"
        );
        assert_eq!(rig.engine.ws_join_count(), 1);

        // A split of a joined call is refused by the split's own token.
        let split = refusal(
            rig.engine
                .handle(
                    CLIENT,
                    Command::AttachWsSplit(siphon_rtp_proto::WsSplitAttach {
                        call_id: rig.call_id.into(),
                        from_tag: "a".into(),
                        ws_uri: again.uri.clone(),
                        sample_rate: None,
                        offerer_profile: None,
                        answerer_profile: None,
                    }),
                )
                .await,
        );
        assert!(split.contains("ws-split-already-bridged"), "{split}");
        assert!(rig.engine.media.is_split_marked(rig.call_id).not());
    })
    .await
    .expect("within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_takeover_or_a_split_call_refuses_a_join() {
    tokio::time::timeout(TEST_BOUND, async {
        let rig = srtp_rig().await;
        let taken = mono_bot().await;
        let first = rig
            .engine
            .handle(CLIENT, attach_command(&rig, &taken))
            .await;
        assert!(matches!(first, CmdResult::Ok { .. }), "{first:?}");
        let reason = refused_join(&rig, WsBridgeMode::Join, None).await;
        assert!(reason.contains("ws-takeover-mode-mismatch"), "{reason}");
        let reason = refused_join(&rig, WsBridgeMode::Whisper, Some(TakeoverParty::Answerer)).await;
        assert!(reason.contains("ws-takeover-mode-mismatch"), "{reason}");

        let rig = srtp_rig().await;
        let bot = super::ws_split::bot().await;
        let split = rig
            .engine
            .handle(
                CLIENT,
                Command::AttachWsSplit(siphon_rtp_proto::WsSplitAttach {
                    call_id: rig.call_id.into(),
                    from_tag: "a".into(),
                    ws_uri: bot.uri.clone(),
                    sample_rate: None,
                    offerer_profile: None,
                    answerer_profile: None,
                }),
            )
            .await;
        assert!(matches!(split, CmdResult::Ok { .. }), "{split:?}");
        let probe = mono_bot().await;
        let reason = refusal(
            rig.engine
                .handle(CLIENT, join_command(&rig, &probe, WsBridgeMode::Join, None))
                .await,
        );
        assert!(reason.contains("ws-takeover-already-bridged"), "{reason}");
        assert!(probe.seen.lock().expect("seen").start.is_none());
        assert_eq!(rig.engine.ws_join_count(), 0);
    })
    .await
    .expect("within the bound");
}

// ---- lawful interception never changes the outcome -----------------------------------------------------------

/// ETSI TS 103 221-2 §5.2: an interception follows the wires. The same call with a warrant on it takes
/// the same path (the decoding actor) and is accepted, and refused, the same way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_takes_the_same_path_and_the_same_refusals_with_and_without_an_interception() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut outcomes = Vec::new();
        for intercepted in [false, true] {
            let mut rig = plain_rig().await;
            let _delivery = if intercepted {
                Some(intercept(&rig, 0x41, true).await)
            } else {
                None
            };
            rig.warm_up().await;
            let bot = mono_bot().await;
            let attached = rig
                .engine
                .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
                .await;
            assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
            let on_actor = rig.engine.media.is_media_call(rig.call_id);
            let relay_only = rig.engine.media.is_relay_call(rig.call_id);
            let kind = rig.kind();
            let second = refusal(
                rig.engine
                    .handle(
                        CLIENT,
                        join_command(&rig, &mono_bot().await, WsBridgeMode::Join, None),
                    )
                    .await,
            );
            let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
            assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
            outcomes.push((on_actor, relay_only, kind, second));
        }
        assert_eq!(outcomes[0], outcomes[1], "a warrant changes nothing");
        assert!(
            outcomes[0].0 && !outcomes[0].1,
            "both on the decoding actor"
        );

        // The same refusal, with the same token, on a call a warrant is on.
        let mut tokens = Vec::new();
        for intercepted in [false, true] {
            let rig = plain_rig().await;
            let _delivery = if intercepted {
                Some(intercept(&rig, 0x42, true).await)
            } else {
                None
            };
            rig.engine
                .calls
                .get_mut(rig.call_id)
                .expect("call")
                .video
                .flows
                .push((
                    siphon_rtp_datapath::EndpointId(9_998),
                    siphon_rtp_datapath::FlowAction::Drop,
                ));
            tokens.push(refused_join(&rig, WsBridgeMode::Join, None).await);
        }
        assert_eq!(tokens[0], tokens[1], "the same refusal, word for word");
    })
    .await
    .expect("within the bound");
}

trait Not {
    fn not(self) -> bool;
}

impl Not for bool {
    fn not(self) -> bool {
        !self
    }
}
