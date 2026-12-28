#![cfg(test)]

//! A WebSocket takeover of the **answerer** (`party: answerer`): the bot stands where leg B is, and
//! the offerer is the parked party. Every test here mirrors one of the offerer's in
//! `ws_takeover_actor.rs` and `ws_takeover_held.rs` with X and Y swapped: the bot hears the
//! answerer, the answerer hears the bot, the offerer hears digital silence on the stream it already
//! had, and a detach brings the direct path back contiguously (RFC 3550 §5.1, RFC 3711 §3.3.1).
//!
//! A tee's or a recording's channels stay on the leg they are taken from (first = leg A, second =
//! leg B); the channel that carried the other party's voice, which the taken party would have heard,
//! carries the bot instead. For the answerer that is the first channel.

use super::secure_hold::*;
use super::ws_split::send_tone;
use super::ws_split::{
    assert_hears, assert_silent_audio, decode, power, talk, wait_for, A_TONE, B_TONE, TO_A_TONE,
};
use super::ws_takeover_actor::{
    assert_stream_continuity, attach_command, detach_command, mono_bot, refusal, MonoBot, BOT_RATE,
};
use super::ws_takeover_held::{
    collect_datagrams, finished_path, frames_since, pcap_through_a_takeover, plain_rig_with_spool,
    read_stereo_wav, record_command, recording_id, recordings_finished, scratch_directory,
    stop_recording_command, streams_of, tee_command, tee_server, tone_runs, tone_runs_of,
    ALL_TONES, PARKED_TONE,
};
use super::*;
use siphon_rtp_proto::{TakeoverParty, WsBridgeEndReason};

/// The whole of a test, bounded: a hung wait fails instead of hanging CI.
const TEST_BOUND: Duration = Duration::from_secs(240);

/// [`attach_command`] naming `party`.
fn attach_party(rig: &Rig, bot: &MonoBot, party: Option<TakeoverParty>) -> Command {
    let Command::AttachWsBridge(siphon_rtp_proto::WsBridgeAttach {
        call_id,
        from_tag,
        ws_uri,
        profile,
        metadata,
        ..
    }) = attach_command(rig, bot)
    else {
        unreachable!("attach_command builds an attach_ws_bridge");
    };
    Command::AttachWsBridge({
        let mut attach = siphon_rtp_proto::WsBridgeAttach::new(call_id, from_tag, ws_uri);
        attach.profile = profile;
        attach.metadata = metadata;
        attach.party = party;
        attach
    })
}

pub(super) fn answerer(rig: &Rig, bot: &MonoBot) -> Command {
    attach_party(rig, bot, Some(TakeoverParty::Answerer))
}

/// The bridge events seen so far with their party: `Ok(party)` for a start, `Err((reason, party))`
/// for an end.
type PartyEvent = Result<Option<TakeoverParty>, (WsBridgeEndReason, Option<TakeoverParty>)>;

fn party_events(events: &mut ConnectionEvents) -> Vec<PartyEvent> {
    events
        .try_iter()
        .filter_map(|event| match event {
            Event::WsBridgeStarted { party, .. } => Some(Ok(party)),
            Event::WsBridgeEnded { reason, party, .. } => Some(Err((reason, party))),
            _ => None,
        })
        .collect()
}

#[track_caller]
fn assert_parked_stream(heard: &Heard, who: &str) {
    assert!(
        heard.media.len() >= 20,
        "{who}: clocked, {} packets",
        heard.media.len()
    );
    for pair in heard.media.windows(2) {
        assert_eq!(pair[1].ssrc, pair[0].ssrc, "{who}: one SSRC");
        assert_eq!(
            pair[1].sequence,
            pair[0].sequence.wrapping_add(1),
            "{who}: contiguous numbering"
        );
    }
}

// ---- the cycle on every shape -----------------------------------------------------------------------

async fn answerer_cycle(rig: Rig) {
    answerer_cycle_on(rig, true).await;
}

/// The offerer's cycle with the answerer taken: audio crosses directly, the takeover is attached, B
/// and the bot hear each other and nothing of A, A hears digital silence on the stream it had, a
/// stranger is dropped, the bot hangs up (both stay isolated), and a detach brings the direct path
/// back on the same streams.
async fn answerer_cycle_on(mut rig: Rig, continuous_stream: bool) {
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());

    let (at_a, at_b) = talk(&mut rig, &mut frame, 25, &mut log).await;
    assert_hears(&decode(&at_b), 8_000.0, A_TONE, "B before the takeover");
    assert_hears(&decode(&at_a), 8_000.0, B_TONE, "A before the takeover");

    // ---- attach: no re-INVITE, the legs stay in the actor ---------------------------------------
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, answerer(&rig, &bot)).await;
    assert!(
        matches!(attached, CmdResult::Ok { .. }),
        "attach: {attached:?}"
    );
    assert_eq!(rig.kind(), rig.held, "carried by the decoding actor");
    assert!(rig.engine.media.is_media_call(rig.call_id));
    assert!(rig.engine.media.is_split_marked(rig.call_id));
    assert_eq!(
        rig.engine.media.takeover_is_of_offerer(rig.call_id),
        Some(false),
        "the takeover is of the answerer"
    );
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1);
    assert_eq!(
        party_events(&mut events),
        vec![Ok(Some(TakeoverParty::Answerer))],
        "one started event first, naming the party"
    );

    // Settle, then listen: B hears the bot and nothing of A, A hears silence, the bot hears B only.
    talk(&mut rig, &mut frame, 15, &mut log).await;
    bot.take_uplink();
    let (during_a, during_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
    assert_hears(&decode(&during_b), 8_000.0, TO_A_TONE, "B hears the bot");
    assert_silent_audio(&decode(&during_a), 8_000.0, "A parked");
    assert!(
        during_a.media.len() >= 30 && during_b.media.len() >= 30,
        "the playout clock sends a packet per tick to each party, the parked one included"
    );
    assert_eq!(during_a.rejected + during_b.rejected, 0);
    assert_parked_stream(&during_a, "the parked offerer");
    assert_hears(
        &bot.uplink(),
        BOT_RATE as f32,
        B_TONE,
        "the bot hears B only",
    );
    assert_eq!(bot.start()["type"], "start");

    // ---- a stranger toward the taken party's leg is still dropped ------------------------------------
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
        let sealed = rig.b.seal(&packet);
        stranger
            .send_to(&sealed, rig.b.engine)
            .await
            .expect("stranger sends");
        talk(&mut rig, &mut frame, 2, &mut log).await;
    }
    assert!(
        power(&bot.uplink(), BOT_RATE as f32, 2_500.0) < 25.0,
        "a source nobody signalled never reaches the bot"
    );

    // ---- the bot hangs up: one end event, both parties stay isolated -------------------------------
    bot.close();
    wait_for("the end event", || {
        events.try_iter().any(|event| {
            matches!(&event, Event::WsBridgeEnded { reason, party, .. }
                if *reason == WsBridgeEndReason::ServerClosed
                    && *party == Some(TakeoverParty::Answerer))
        })
    })
    .await;
    talk(&mut rig, &mut frame, 8, &mut log).await;
    let (silent_a, silent_b) = talk(&mut rig, &mut frame, 30, &mut log).await;
    assert_silent_audio(&decode(&silent_a), 8_000.0, "A after the bot left");
    assert_silent_audio(&decode(&silent_b), 8_000.0, "B after the bot left");
    let reason = refusal(rig.engine.handle(CLIENT, answerer(&rig, &bot)).await);
    assert!(
        reason.contains("ws-takeover-already-bridged"),
        "the call is still the takeover's until it is detached: {reason}"
    );

    // ---- detach: the direct path comes back, on the same streams ---------------------------------------
    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(
        matches!(detached, CmdResult::Ok { .. }),
        "detach: {detached:?}"
    );
    assert_eq!(rig.kind(), rig.original, "back on its own kind");
    assert!(!rig.engine.media.is_split_marked(rig.call_id));
    assert_eq!(rig.engine.media.takeover_is_of_offerer(rig.call_id), None);
    assert_eq!(rig.engine.ws_actor_takeover_count(), 0);
    assert!(
        party_events(&mut events).is_empty(),
        "the end was reported once, when the bot hung up"
    );
    talk(&mut rig, &mut frame, 12, &mut log).await;
    let (after_a, after_b) = talk(&mut rig, &mut frame, 30, &mut log).await;
    assert_hears(&decode(&after_b), 8_000.0, A_TONE, "B after the detach");
    assert_hears(&decode(&after_a), 8_000.0, B_TONE, "A after the detach");

    let (at_a, at_b) = log;
    if !continuous_stream {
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

async fn bounded(test: impl std::future::Future<Output = ()>) {
    timeout(TEST_BOUND, test)
        .await
        .expect("the test finished within its bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_answerer_of_a_plain_relay_is_taken_over_on_the_actor_and_restored() {
    // A plain unheld relay naming the answerer never takes the registry path (which moves leg A).
    bounded(answerer_cycle_on(plain_rig().await, false)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_answerer_is_taken_over_and_restored_under_its_own_keys() {
    bounded(answerer_cycle(srtp_rig().await)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_call_with_an_sdes_offerer_has_its_answerer_taken_over_and_restored() {
    bounded(answerer_cycle(srtp_offerer_rig().await)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_to_sdes_answerer_is_taken_over_and_restored_under_its_own_keys() {
    bounded(answerer_cycle(srtp_transcrypt_rig().await)).await;
}

// On a larger stack: this test's frames sit within a few KiB of a test thread's default 2 MiB, so any
// growth of a debug frame on its path (new match arms elsewhere in the engine) would abort the run.
#[test]
fn a_dtls_answerer_is_taken_over_and_restored() {
    super::dtls_sdes_transcrypt::on_big_stack(async {
        bounded(answerer_cycle(dtls_rig().await)).await;
    });
}

/// The association is the one the handshake built: attaching and detaching starts no other, and no
/// datagram of the taken party's leg is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn taking_over_a_dtls_answerer_starts_no_new_handshake() {
    bounded(async {
        let mut rig = dtls_rig().await;
        rig.warm_up().await;
        let before = rig.engine.dtls_bridge().session_count();
        assert!(before >= 1);
        let bot = mono_bot().await;
        assert!(matches!(
            rig.engine.handle(CLIENT, answerer(&rig, &bot)).await,
            CmdResult::Ok { .. }
        ));
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        talk(&mut rig, &mut frame, 20, &mut log).await;
        assert_eq!(rig.engine.dtls_bridge().session_count(), before);
        assert_eq!(log.0.rejected + log.1.rejected, 0);
        assert!(matches!(
            rig.engine.handle(CLIENT, detach_command(&rig)).await,
            CmdResult::Ok { .. }
        ));
        assert_eq!(rig.engine.dtls_bridge().session_count(), before);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_answerer_behind_ice_is_taken_over() {
    bounded(answerer_cycle(dtls_ice_rig().await)).await;
}

/// RFC 8445 §8.1.1: the offerer is a WebRTC leg behind ICE and is the parked party; the answerer's
/// own selected pair carries the bot, and the offerer's association is the one it had.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_call_behind_ice_with_a_parked_dtls_offerer_has_its_answerer_taken_over() {
    bounded(answerer_cycle(dtls_offerer_rig().await)).await;
}

// ---- a transcoding call ---------------------------------------------------------------------------

/// A µ-law offerer against an A-law answerer: the bot takes the A-law answerer (which hears the bot
/// encoded A-law), and the parked µ-law offerer hears one stream of µ-law digital silence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transcoding_calls_answerer_is_taken_over_on_the_decoding_actor() {
    bounded(async {
        let engine = engine_with_dispatcher();
        let (phone_a, addr_a) = phone().await;
        let (phone_b, addr_b) = phone().await;
        let offered = offer_from_a(
            &engine,
            "takeover-transcode-answerer",
            sdp_single_codec(addr_a, 0, "PCMU"),
            Default::default(),
        )
        .await;
        let answered = answer_from_b(
            &engine,
            "takeover-transcode-answerer",
            sdp_single_codec(addr_b, 8, "PCMA"),
            Default::default(),
        )
        .await;
        let mut a = Phone::new(Arc::new(phone_a), answered.remote_rtp, None, 0x0A0A_0A0A);
        let mut b = Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B);
        let mut events = engine.register_client(CLIENT);
        let bot = mono_bot().await;
        let attached = engine
            .handle(
                CLIENT,
                Command::AttachWsBridge(
                    siphon_rtp_proto::WsBridgeAttach::new(
                        "takeover-transcode-answerer".into(),
                        "a".into(),
                        bot.uri.clone(),
                    )
                    .with_profile(ProfileFlags {
                        ws_sample_rate: Some(BOT_RATE),
                        ..Default::default()
                    })
                    .with_party(TakeoverParty::Answerer),
                ),
            )
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        assert_eq!(
            party_events(&mut events),
            vec![Ok(Some(TakeoverParty::Answerer))]
        );

        // B speaks an A-law tone; A sends µ-law silence; each listens.
        let (mut heard_a, mut heard_b) = (Heard::default(), Heard::default());
        for index in 0..60usize {
            let pcm: Vec<i16> = (0..160)
                .map(|at| {
                    (((index * 160 + at) as f32 * B_TONE * std::f32::consts::TAU / 8_000.0).sin()
                        * 8_000.0) as i16
                })
                .collect();
            let mut payload = [0u8; 160];
            {
                use siphon_rtp_codec::Encoder;
                siphon_rtp_codec::g711::G711::alaw()
                    .encode(&pcm, &mut payload)
                    .expect("encode");
            }
            let mut packet = g711_rtp(8, b.next_sequence, b.ssrc, 0);
            packet[1] = 8;
            packet[12..].copy_from_slice(&payload);
            b.next_sequence = b.next_sequence.wrapping_add(1);
            b.socket.send_to(&packet, b.engine).await.expect("b sends");
            let mut silence = g711_rtp(0, a.next_sequence, a.ssrc, 0xFF);
            silence[1] = 0;
            a.next_sequence = a.next_sequence.wrapping_add(1);
            a.socket.send_to(&silence, a.engine).await.expect("a sends");
            tokio::time::sleep(Duration::from_millis(12)).await;
            heard_a.absorb(a.listen(Duration::from_millis(8)).await);
            heard_b.absorb(b.listen(Duration::from_millis(8)).await);
        }
        assert_hears(
            &bot.uplink()[bot.uplink().len() / 2..],
            BOT_RATE as f32,
            B_TONE,
            "the bot hears the decoded A-law answerer",
        );
        let heard_by_b = decode(&heard_b);
        assert!(
            power(&heard_by_b[heard_by_b.len() / 2..], 8_000.0, TO_A_TONE) > 1_000.0,
            "B hears the bot"
        );
        assert_parked_stream(&heard_a, "the parked µ-law offerer");
        assert!(
            heard_a.media.iter().all(|packet| packet
                .payload
                .iter()
                .all(|byte| *byte == 0xFF || *byte == 0x7F)),
            "µ-law digital silence"
        );
        assert!(matches!(
            engine
                .handle(
                    CLIENT,
                    Command::DetachWsBridge {
                        call_id: "takeover-transcode-answerer".into(),
                        from_tag: "a".into(),
                    },
                )
                .await,
            CmdResult::Ok { .. }
        ));
        assert_eq!(engine.ws_actor_takeover_count(), 0);
    })
    .await;
}

// ---- events and refusals ----------------------------------------------------------------------------

/// An attach with no `party` is the offerer's takeover, and its events say so: the field is always
/// sent, so a controller never has to guess which party an event is about.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attach_without_a_party_takes_the_offerer_and_its_events_name_it() {
    bounded(async {
        let rig = srtp_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        let bot = mono_bot().await;
        let attached = rig
            .engine
            .handle(CLIENT, attach_party(&rig, &bot, None))
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        assert_eq!(
            rig.engine.media.takeover_is_of_offerer(rig.call_id),
            Some(true)
        );
        assert_eq!(
            party_events(&mut events),
            vec![Ok(Some(TakeoverParty::Offerer))]
        );
        assert!(matches!(
            rig.engine.handle(CLIENT, detach_command(&rig)).await,
            CmdResult::Ok { .. }
        ));
        wait_for("the end event", || {
            let ended = party_events(&mut events);
            ended
                == vec![Err((
                    WsBridgeEndReason::Detached,
                    Some(TakeoverParty::Offerer),
                ))]
        })
        .await;
    })
    .await;
}

/// A request naming the other party than the running takeover's is refused by name and changes
/// nothing, whichever party runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_naming_another_party_than_the_running_takeover_is_a_party_mismatch() {
    bounded(async {
        // The offerer is taken, the answerer is asked for.
        let rig = srtp_rig().await;
        let bot = mono_bot().await;
        assert!(matches!(
            rig.engine
                .handle(CLIENT, attach_party(&rig, &bot, None))
                .await,
            CmdResult::Ok { .. }
        ));
        let second = mono_bot().await;
        let reason = refusal(rig.engine.handle(CLIENT, answerer(&rig, &second)).await);
        assert!(reason.contains("ws-takeover-party-mismatch"), "{reason}");
        assert!(
            second.seen.lock().expect("seen").start.is_none(),
            "the second bot was never dialled into a start"
        );
        assert_eq!(rig.engine.ws_actor_takeover_count(), 1);

        // The answerer is taken, the offerer is asked for (named or by default).
        let rig = srtp_rig().await;
        let bot = mono_bot().await;
        assert!(matches!(
            rig.engine.handle(CLIENT, answerer(&rig, &bot)).await,
            CmdResult::Ok { .. }
        ));
        for named in [None, Some(TakeoverParty::Offerer)] {
            let second = mono_bot().await;
            let reason = refusal(
                rig.engine
                    .handle(CLIENT, attach_party(&rig, &second, named))
                    .await,
            );
            assert!(reason.contains("ws-takeover-party-mismatch"), "{reason}");
        }
        // The same party again is the ordinary already-bridged refusal.
        let again = mono_bot().await;
        let reason = refusal(rig.engine.handle(CLIENT, answerer(&rig, &again)).await);
        assert!(reason.contains("ws-takeover-already-bridged"), "{reason}");
        assert_eq!(rig.engine.ws_actor_takeover_count(), 1);
        assert_eq!(
            rig.engine.media.takeover_is_of_offerer(rig.call_id),
            Some(false)
        );
    })
    .await;
}

/// A registry-path relay bridge (a plain relay taken at negotiation) is of the offerer: naming the
/// answerer on it is a mismatch, and never a silent re-point of leg A.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_negotiated_bridge_is_of_the_offerer_and_naming_the_answerer_is_a_mismatch() {
    bounded(async {
        let engine = engine_with_dispatcher();
        let (_phone_a, addr_a) = phone().await;
        let bot = mono_bot().await;
        offer_from_a(
            &engine,
            "party-anchored",
            sdp_for(addr_a, true),
            ProfileFlags {
                ws_uri: Some(bot.uri.clone()),
                ..Default::default()
            },
        )
        .await;
        let other = mono_bot().await;
        let reason = refusal(
            engine
                .handle(
                    CLIENT,
                    Command::AttachWsBridge(
                        siphon_rtp_proto::WsBridgeAttach::new(
                            "party-anchored".into(),
                            "a".into(),
                            other.uri.clone(),
                        )
                        .with_party(TakeoverParty::Answerer),
                    ),
                )
                .await,
        );
        // The call is single-leg (a bot is its far side), so there is no answerer to name.
        assert!(reason.contains("ws-takeover-no-answerer"), "{reason}");
        assert!(
            other.seen.lock().expect("seen").start.is_none(),
            "never dialled"
        );
    })
    .await;
}

/// An unanswered call, and a single-leg one, have no answerer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn naming_the_answerer_of_an_unanswered_call_is_refused_as_no_answerer() {
    bounded(async {
        let engine = engine_with_dispatcher();
        let (_phone_a, addr_a) = phone().await;
        offer_from_a(
            &engine,
            "party-unanswered",
            sdp_for(addr_a, true),
            Default::default(),
        )
        .await;
        let bot = mono_bot().await;
        let attach = |party| {
            Command::AttachWsBridge({
                let mut attach = siphon_rtp_proto::WsBridgeAttach::new(
                    "party-unanswered".into(),
                    "a".into(),
                    bot.uri.clone(),
                );
                attach.party = party;
                attach
            })
        };
        let reason = refusal(
            engine
                .handle(CLIENT, attach(Some(TakeoverParty::Answerer)))
                .await,
        );
        assert!(reason.contains("ws-takeover-no-answerer"), "{reason}");
        // The offerer of the same call keeps its own token.
        let reason = refusal(engine.handle(CLIENT, attach(None)).await);
        assert!(reason.contains("ws-takeover-not-answered"), "{reason}");
        assert_eq!(engine.ws_actor_takeover_count(), 0);
        assert!(
            bot.seen.lock().expect("seen").start.is_none(),
            "the bot was never dialled"
        );
    })
    .await;
}

// ---- a re-offer, a delete --------------------------------------------------------------------------

async fn answerer_reoffer(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, answerer(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    talk(&mut rig, &mut frame, 20, &mut log).await;

    rig.reoffer().await;
    assert_eq!(rig.kind(), rig.held);
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1);
    assert!(rig.engine.media.is_split_marked(rig.call_id));
    assert_eq!(
        rig.engine.media.takeover_is_of_offerer(rig.call_id),
        Some(false),
        "the takeover is still of the answerer"
    );

    talk(&mut rig, &mut frame, 15, &mut log).await;
    bot.take_uplink();
    let (after_a, after_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
    assert_hears(
        &decode(&after_b),
        8_000.0,
        TO_A_TONE,
        "B after the re-offer",
    );
    assert_silent_audio(&decode(&after_a), 8_000.0, "A after the re-offer");
    assert_hears(
        &bot.uplink(),
        BOT_RATE as f32,
        B_TONE,
        "the bot after the re-offer",
    );
    assert_eq!(log.0.rejected + log.1.rejected, 0);
    assert_eq!(
        party_events(&mut events),
        vec![Ok(Some(TakeoverParty::Answerer))],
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
async fn a_reoffer_while_an_sdes_answerer_is_taken_over_keeps_the_bot_and_the_keys() {
    bounded(answerer_reoffer(srtp_rig().await)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_while_a_dtls_answerer_is_taken_over_keeps_the_bot_and_the_association() {
    bounded(answerer_reoffer(dtls_rig().await)).await;
}

async fn answerer_delete_drains(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let bot = mono_bot().await;
    assert!(matches!(
        rig.engine.handle(CLIENT, answerer(&rig, &bot)).await,
        CmdResult::Ok { .. }
    ));
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 10, &mut log).await;
    let _ = party_events(&mut events);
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
    assert_eq!(rig.engine.ws_actor_takeover_count(), 0);
    assert!(!rig.engine.media.is_split_marked(rig.call_id));
    assert_eq!(rig.engine.media.takeover_is_of_offerer(rig.call_id), None);
    assert!(!rig.engine.media.is_media_call(rig.call_id));
    assert_eq!(
        party_events(&mut events),
        vec![Err((
            WsBridgeEndReason::CallEnded,
            Some(TakeoverParty::Answerer)
        ))],
        "one end, reported as the call's, naming the party"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_call_with_a_taken_over_sdes_answerer_drains_everything() {
    bounded(answerer_delete_drains(srtp_rig().await)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_call_with_a_taken_over_dtls_answerer_drains_everything() {
    bounded(answerer_delete_drains(dtls_rig().await)).await;
}

// ---- the taps that follow the call -------------------------------------------------------------------

/// A tee and a decoded recording on a call whose answerer is taken: the tee's and the recording's
/// channels stay on the leg they are taken from (first = A, second = B), and the first, which
/// carried the offerer's voice (what the answerer would have heard), carries the bot while the
/// answerer is taken. The second is the taken party's own voice, always. Neither tap notices the
/// attach or the detach: one stream, one file.
async fn answerer_held_cycle(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let directory = scratch_directory(rig.call_id);
    let mut finished = Vec::new();
    let server = tee_server().await;
    let teed = rig
        .engine
        .handle(CLIENT, tee_command(&rig, &server, None))
        .await;
    assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
    let recording = recording_id(
        rig.engine
            .handle(CLIENT, record_command(&rig, &directory))
            .await,
    );
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 30, &mut log).await;
    let tee_before = server.frame_count();
    assert!(tee_before >= 20, "the tee streams: {tee_before} frames");

    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, answerer(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1);
    talk(&mut rig, &mut frame, 15, &mut log).await;
    let (during_a, during_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
    assert_hears(&decode(&during_b), 8_000.0, TO_A_TONE, "B hears the bot");
    assert!(
        power(&decode(&during_a), 8_000.0, B_TONE) < 25.0,
        "A never hears B while B is taken over"
    );
    assert!(server.frame_count() > tee_before, "the tee kept streaming");

    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    assert_eq!(rig.engine.ws_actor_takeover_count(), 0);
    talk(&mut rig, &mut frame, 15, &mut log).await;
    let (after_a, after_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
    assert_hears(&decode(&after_b), 8_000.0, A_TONE, "B after the detach");
    assert_hears(&decode(&after_a), 8_000.0, B_TONE, "A after the detach");

    assert_eq!(server.controls("start"), 1, "no second start");
    assert_eq!(server.controls("stop"), 0, "no stop while it runs");
    let first = server.channel(0, 10);
    let second = server.channel(1, 10);
    assert!(first.len() >= 16_000 && second.len() >= 16_000);
    assert_eq!(
        tone_runs(&first).0,
        vec![A_TONE, TO_A_TONE, A_TONE],
        "the first channel: the offerer, the bot while the answerer is taken, the offerer"
    );
    assert_eq!(
        tone_runs(&second).0,
        vec![B_TONE],
        "the second channel: the taken party's own voice, always"
    );

    recordings_finished(&mut events, &mut finished);
    assert!(finished.is_empty(), "the recording ran on: {finished:?}");
    let stopped = rig
        .engine
        .handle(CLIENT, stop_recording_command(&rig, &recording))
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let (path, _) = finished_path(&mut events, &mut finished, &recording).await;
    assert_eq!(finished.len(), 1, "one recording, finished once");
    let [first, second] = read_stereo_wav(&path);
    assert_eq!(
        tone_runs(&first).0,
        vec![A_TONE, TO_A_TONE, A_TONE],
        "the recording's first channel follows the call the same way"
    );
    assert_eq!(
        tone_runs(&second).0,
        vec![B_TONE],
        "the taken party's own voice throughout, never silence"
    );
    let _ = std::fs::remove_dir_all(&directory);
    assert_eq!(
        log.0.rejected + log.1.rejected,
        0,
        "every datagram decrypts"
    );
    let ended = rig
        .engine
        .handle(
            CLIENT,
            super::ws_takeover_held::detach_tee_command(&rig, None),
        )
        .await;
    assert!(matches!(ended, CmdResult::Ok { .. }), "{ended:?}");
    assert_eq!(rig.kind(), rig.original, "nothing holds the call any more");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_relay_with_a_tee_and_a_recording_has_its_answerer_taken_without_either_noticing() {
    bounded(answerer_held_cycle(plain_rig().await)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_call_with_a_tee_and_a_recording_has_its_answerer_taken_without_either_noticing() {
    bounded(answerer_held_cycle(srtp_rig().await)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_call_with_a_tee_and_a_recording_has_its_answerer_taken_without_either_noticing() {
    bounded(answerer_held_cycle(dtls_rig().await)).await;
}

/// A recording that starts while the answerer is taken carries the bot on its first channel from the
/// first frame, then the offerer once it is detached; the second is the taken party's voice.
async fn answerer_recording_started_while_taken(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let directory = scratch_directory(rig.call_id);
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, answerer(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    talk(&mut rig, &mut frame, 15, &mut log).await;
    let recording = recording_id(
        rig.engine
            .handle(CLIENT, record_command(&rig, &directory))
            .await,
    );
    talk(&mut rig, &mut frame, 30, &mut log).await;
    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    talk(&mut rig, &mut frame, 40, &mut log).await;
    let stopped = rig
        .engine
        .handle(CLIENT, stop_recording_command(&rig, &recording))
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let mut finished = Vec::new();
    let (path, _) = finished_path(&mut events, &mut finished, &recording).await;
    let [first, second] = read_stereo_wav(&path);
    assert_eq!(
        tone_runs(&first).0,
        vec![TO_A_TONE, A_TONE],
        "what the taken party was sent: the bot while it lasted, then the offerer"
    );
    assert_eq!(
        tone_runs(&second).0,
        vec![B_TONE],
        "the taken party's voice"
    );
    assert_eq!(
        rig.kind(),
        rig.original,
        "nothing holds the call afterwards"
    );
    let _ = std::fs::remove_dir_all(&directory);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recording_started_while_an_sdes_answerer_is_taken_records_the_bot_then_the_offerer() {
    bounded(answerer_recording_started_while_taken(srtp_rig().await)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recording_started_while_a_dtls_answerer_is_taken_records_the_bot_then_the_offerer() {
    bounded(answerer_recording_started_while_taken(dtls_rig().await)).await;
}

// ---- SIPREC ------------------------------------------------------------------------------------------

/// A SIPREC subscription records each party's own ingress, byte for byte, whichever party is taken:
/// one SSRC and one numbering per party through the attach and the detach.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_siprec_recorder_sees_each_partys_own_stream_while_the_answerer_is_taken() {
    bounded(async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        let (srs_a, srs_a_addr) = phone().await;
        let (srs_b, srs_b_addr) = phone().await;
        let result = rig
            .engine
            .handle(
                CLIENT,
                Command::SubscribeRequest {
                    call_id: rig.call_id.into(),
                    from_tags: vec!["a".into(), "b".into()],
                    sdp: None,
                    profile: Default::default(),
                },
            )
            .await;
        let CmdResult::Ok {
            to_tag: Some(to_tag),
            ..
        } = result
        else {
            panic!("the subscription is offered, got {result:?}");
        };
        let answer = format!(
            concat!(
                "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n",
                "m=audio {a} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=recvonly\r\n",
                "m=audio {b} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=recvonly\r\n",
            ),
            a = srs_a_addr.port(),
            b = srs_b_addr.port(),
        );
        let answered = rig
            .engine
            .handle(
                CLIENT,
                Command::SubscribeAnswer {
                    call_id: rig.call_id.into(),
                    from_tag: "a".into(),
                    to_tag: to_tag.clone(),
                    sdp: answer,
                    profile: Default::default(),
                },
            )
            .await;
        assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
        let (first, second) = (collect_datagrams(srs_a), collect_datagrams(srs_b));
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        talk(&mut rig, &mut frame, 25, &mut log).await;
        let bot = mono_bot().await;
        let attached = rig.engine.handle(CLIENT, answerer(&rig, &bot)).await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        talk(&mut rig, &mut frame, 40, &mut log).await;
        let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
        assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
        talk(&mut rig, &mut frame, 25, &mut log).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        for (seen, ssrc, who) in [(&first, rig.a.ssrc, "A"), (&second, rig.b.ssrc, "B")] {
            let streams = streams_of(seen);
            assert!(
                streams.len() + 3 >= frame,
                "{who}: every packet the party sent reached the recorder: {} of {frame}",
                streams.len()
            );
            for pair in streams.windows(2) {
                assert_eq!(pair[1].0, ssrc, "{who}: only the party's own stream");
                assert_eq!(
                    pair[1].1,
                    pair[0].1.wrapping_add(1),
                    "{who}: the party's own numbering, no seam: {pair:?}"
                );
            }
        }
        let ended = rig
            .engine
            .handle(
                CLIENT,
                Command::Unsubscribe {
                    call_id: rig.call_id.into(),
                    from_tag: "a".into(),
                    to_tag,
                },
            )
            .await;
        assert!(matches!(ended, CmdResult::Ok { .. }), "{ended:?}");
        assert_eq!(
            rig.kind(),
            rig.original,
            "the subscription was what held it"
        );
    })
    .await;
}

/// The answerer's view is kept for a marked call only, names the answerer, and a tee given it that
/// the actor does not adopt (the actor was never isolated under the mark) is refused, like the
/// offerer's: the tee's caller channel would stay on the other party's voice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tee_whose_answerer_takeover_view_the_actor_does_not_adopt_is_refused() {
    bounded(async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        rig.engine.media.ensure_takeover_view("never-marked", false);
        assert_eq!(
            rig.engine.media.takeover_is_of_offerer("never-marked"),
            None
        );
        let holding = tee_server().await;
        let held = Box::pin(
            rig.engine
                .handle(CLIENT, tee_command(&rig, &holding, Some("holding"))),
        )
        .await;
        assert!(matches!(held, CmdResult::Ok { .. }), "{held:?}");
        rig.engine.media.mark_split(rig.call_id);
        rig.engine.media.ensure_takeover_view(rig.call_id, false);
        assert_eq!(
            rig.engine.media.takeover_is_of_offerer(rig.call_id),
            Some(false)
        );
        let server = tee_server().await;
        match Box::pin(
            rig.engine
                .handle(CLIENT, tee_command(&rig, &server, Some("second"))),
        )
        .await
        {
            CmdResult::Error { reason } => {
                assert!(reason.contains("the takeover is not current"), "{reason}");
            }
            other => panic!("an unadopted view refuses the tee, got {other:?}"),
        }
        assert_eq!(rig.engine.ws_tee_count(), 1, "only the holding tee");
        assert!(rig.engine.pending_tees.is_empty());
        rig.engine.media.unmark_split(rig.call_id);
    })
    .await;
}

/// ETSI TS 103 221-2 §5.2: an interception never changes what a party receives. An intercepted plain
/// relay whose answerer is taken and detached goes back to a relay-only actor (verbatim forward,
/// the peer's own SSRC), as the same call without the warrant goes back to the kernel relay, and the
/// delivery carries on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_intercepted_plain_relay_is_back_on_a_relay_only_actor_after_the_answerer_is_detached() {
    bounded(async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        let delivery = super::x3_split::intercept(&rig, 0x41, true).await;
        assert!(
            rig.engine.media.is_relay_call(rig.call_id),
            "relay-only at the start"
        );
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        talk(&mut rig, &mut frame, 20, &mut log).await;
        let bot = mono_bot().await;
        let attached = rig.engine.handle(CLIENT, answerer(&rig, &bot)).await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        assert!(
            !rig.engine.media.is_relay_call(rig.call_id),
            "a takeover runs on the processing actor"
        );
        talk(&mut rig, &mut frame, 30, &mut log).await;
        let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
        assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
        assert!(
            rig.engine.media.is_relay_call(rig.call_id),
            "only the interception holds the call: it is relay-only again"
        );
        assert!(
            rig.engine.media.is_media_call(rig.call_id),
            "still tapped in userspace"
        );
        let _ = delivery.packets.try_iter().count();
        talk(&mut rig, &mut frame, 12, &mut log).await;
        let (after_a, after_b) = talk(&mut rig, &mut frame, 30, &mut log).await;
        assert_hears(&decode(&after_b), 8_000.0, A_TONE, "B after the detach");
        assert_hears(&decode(&after_a), 8_000.0, B_TONE, "A after the detach");
        assert!(
            after_a.media.iter().all(|packet| packet.ssrc == rig.b.ssrc),
            "a verbatim relay carries the peer's SSRC end to end"
        );
        assert!(
            delivery.packets.try_iter().count() > 20,
            "the interception still delivers"
        );
    })
    .await;
}

/// [`talk`] with the offerer speaking `a_tone`.
async fn talk_a_with(
    rig: &mut Rig,
    frame: &mut usize,
    frames: usize,
    log: &mut (Heard, Heard),
    a_tone: f32,
) -> (Heard, Heard) {
    let (mut at_a, mut at_b) = (Heard::default(), Heard::default());
    for _ in 0..frames {
        send_tone(&mut rig.a, a_tone, *frame).await;
        send_tone(&mut rig.b, B_TONE, *frame).await;
        *frame += 1;
        tokio::time::sleep(Duration::from_millis(12)).await;
        at_a.absorb(rig.a.listen(Duration::from_millis(8)).await);
        at_b.absorb(rig.b.listen(Duration::from_millis(8)).await);
    }
    log.0.absorb(at_a.clone());
    log.1.absorb(at_b.clone());
    (at_a, at_b)
}

/// A re-offer answered while the answerer is taken, with a tee and a decoded recording: the first
/// channel of both carries the bot throughout, never the parked offerer, who speaks a tone nothing
/// else uses so a leak shows (the answerer's twin of the offerer's re-offer test). A crypto bridge's
/// recording sinks are carried by the bridge itself, so only the plain variant exercises the
/// engine's re-tap of a recording after the answer (it fails without the `retap_recording` filter).
async fn answerer_reoffer_with_taps(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let directory = scratch_directory(rig.call_id);
    let mut finished = Vec::new();
    let server = tee_server().await;
    let teed = rig
        .engine
        .handle(CLIENT, tee_command(&rig, &server, None))
        .await;
    assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
    let recording = recording_id(
        rig.engine
            .handle(CLIENT, record_command(&rig, &directory))
            .await,
    );
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 20, &mut log).await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, answerer(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    talk_a_with(&mut rig, &mut frame, 20, &mut log, PARKED_TONE).await;

    rig.reoffer().await;
    assert_eq!(rig.kind(), rig.held, "the re-offer keeps the actor's kind");
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1);
    assert_eq!(rig.engine.ws_tee_count(), 1, "the tee follows the re-offer");
    assert_eq!(rig.engine.recording_count(), 1, "so does the recording");
    let before = server.frame_count();
    let (after_a, after_b) = talk_a_with(&mut rig, &mut frame, 40, &mut log, PARKED_TONE).await;
    assert_hears(&decode(&after_b), 8_000.0, TO_A_TONE, "B hears the bot");
    assert!(
        power(&decode(&after_a), 8_000.0, B_TONE) < 25.0,
        "A stays parked"
    );
    assert!(
        frames_since(&server, before) >= 30,
        "the tee streams across the re-offer"
    );

    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    let (back_a, back_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
    assert_hears(&decode(&back_b), 8_000.0, A_TONE, "B after the detach");
    assert_hears(&decode(&back_a), 8_000.0, B_TONE, "A after the detach");
    assert_eq!(
        server.controls("start"),
        1,
        "one stream across the re-offer"
    );
    assert_eq!(server.controls("stop"), 0);
    let stopped = rig
        .engine
        .handle(CLIENT, stop_recording_command(&rig, &recording))
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let (path, _) = finished_path(&mut events, &mut finished, &recording).await;
    assert_eq!(finished.len(), 1, "one file");
    let [first, second] = read_stereo_wav(&path);
    assert_eq!(
        tone_runs_of(&first, &ALL_TONES).0,
        vec![A_TONE, TO_A_TONE, A_TONE],
        "the recording's first channel across the re-offer: the bot, never the parked offerer"
    );
    assert_eq!(
        tone_runs(&second).0,
        vec![B_TONE],
        "the taken party throughout"
    );
    assert_eq!(
        tone_runs_of(&server.channel(0, 8), &ALL_TONES).0,
        vec![A_TONE, TO_A_TONE, A_TONE],
        "the tee's first channel across the re-offer"
    );
    let _ = std::fs::remove_dir_all(&directory);
    assert_eq!(log.0.rejected + log.1.rejected, 0);
}

/// The taken answerer re-offers (a refresh, and on SDES a new key of its own, RFC 4568 §6): the
/// engine takes `reoffer` naming the call's `to_tag`, the offerer answers it, and the takeover, the
/// tee and the recording carry on exactly as for the offerer's re-offer. The offerer stays parked.
async fn answerer_side_reoffer_with_taps(mut rig: Rig, rekey: bool) {
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let directory = scratch_directory(rig.call_id);
    let mut finished = Vec::new();
    let server = tee_server().await;
    let teed = rig
        .engine
        .handle(CLIENT, tee_command(&rig, &server, None))
        .await;
    assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
    let recording = recording_id(
        rig.engine
            .handle(CLIENT, record_command(&rig, &directory))
            .await,
    );
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 20, &mut log).await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, answerer(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    talk_a_with(&mut rig, &mut frame, 20, &mut log, PARKED_TONE).await;

    // B's own SDP again at a new session version (RFC 3264 §8), under a new key when it re-keys.
    let (mut offer, answer_a) = {
        let reoffer = rig.reoffer.as_ref().expect("a rig with a re-offer");
        let address_a = rig.a.socket.local_addr().expect("a address");
        (
            reoffer.answer.replacen("o=- 1 1 ", "o=- 1 2 ", 1),
            sdp_for(address_a, true).replacen("o=- 1 1 ", "o=- 1 2 ", 1),
        )
    };
    let new_key = rekey.then(sdes_key);
    if let Some(key) = &new_key {
        let line = offer
            .lines()
            .find(|line| line.starts_with("a=crypto:"))
            .expect("B's SDP carries a crypto line")
            .to_string();
        offer = offer.replacen(&line, &format!("a={}", key.to_attribute_value()), 1);
    }
    let reoffered = reoffer_from(
        &rig.engine,
        rig.call_id,
        "b",
        offer,
        ProfileFlags::default(),
    )
    .await;
    assert!(matches!(reoffered, CmdResult::Ok { .. }), "{reoffered:?}");
    let answered = rig
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: rig.call_id.into(),
                from_tag: "b".into(),
                to_tag: "a".into(),
                sdp: answer_a,
                profile: ProfileFlags::default(),
                association: None,
            },
        )
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    if let Some(key) = &new_key {
        // B sends under its new key from now on; the engine restates the key it already holds.
        let reply = sdp::parse(&ok_sdp_text(&answered)).expect("the answer B receives");
        let engine_key = reply.crypto.first().expect("the engine's key toward B");
        rig.b.leg = Some(SecureLeg::new(&key.key, &engine_key.key));
    }
    assert_eq!(rig.kind(), rig.held, "the re-offer keeps the actor's kind");
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1);
    assert_eq!(rig.engine.ws_tee_count(), 1, "the tee follows the re-offer");
    assert_eq!(rig.engine.recording_count(), 1, "so does the recording");
    let before = server.frame_count();
    let (after_a, after_b) = talk_a_with(&mut rig, &mut frame, 40, &mut log, PARKED_TONE).await;
    assert_hears(&decode(&after_b), 8_000.0, TO_A_TONE, "B hears the bot");
    assert!(
        power(&decode(&after_a), 8_000.0, B_TONE) < 25.0
            && power(&decode(&after_a), 8_000.0, TO_A_TONE) < 25.0,
        "A stays parked"
    );
    assert!(
        frames_since(&server, before) >= 30,
        "the tee streams across the re-offer"
    );

    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    let (back_a, back_b) = talk(&mut rig, &mut frame, 40, &mut log).await;
    assert_hears(&decode(&back_b), 8_000.0, A_TONE, "B after the detach");
    assert_hears(&decode(&back_a), 8_000.0, B_TONE, "A after the detach");
    assert_eq!(
        server.controls("start"),
        1,
        "one stream across the re-offer"
    );
    assert_eq!(server.controls("stop"), 0);
    let stopped = rig
        .engine
        .handle(CLIENT, stop_recording_command(&rig, &recording))
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let (path, _) = finished_path(&mut events, &mut finished, &recording).await;
    let [first, second] = read_stereo_wav(&path);
    assert_eq!(
        tone_runs_of(&first, &ALL_TONES).0,
        vec![A_TONE, TO_A_TONE, A_TONE],
        "the recording's first channel across B's re-offer: the bot, never the parked offerer"
    );
    assert_eq!(
        tone_runs(&second).0,
        vec![B_TONE],
        "the taken party throughout"
    );
    assert_eq!(
        tone_runs_of(&server.channel(0, 8), &ALL_TONES).0,
        vec![A_TONE, TO_A_TONE, A_TONE],
        "the tee's first channel across B's re-offer"
    );
    let _ = std::fs::remove_dir_all(&directory);
    assert_eq!(log.0.rejected + log.1.rejected, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_from_a_taken_plain_answerer_keeps_the_takeover_and_the_taps() {
    bounded(answerer_side_reoffer_with_taps(plain_rig().await, false)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rekeying_reoffer_from_a_taken_sdes_answerer_keeps_the_takeover_and_the_taps() {
    bounded(answerer_side_reoffer_with_taps(srtp_rig().await, true)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_from_a_taken_dtls_answerer_keeps_the_takeover_and_the_taps() {
    bounded(answerer_side_reoffer_with_taps(dtls_rig().await, false)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_while_a_plain_answerer_is_taken_keeps_the_bot_on_the_taps_first_channel() {
    bounded(answerer_reoffer_with_taps(plain_rig().await)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_while_an_sdes_answerer_is_taken_keeps_the_bot_on_the_taps_first_channel() {
    bounded(answerer_reoffer_with_taps(srtp_rig().await)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_while_a_dtls_answerer_is_taken_keeps_the_bot_on_the_taps_first_channel() {
    bounded(answerer_reoffer_with_taps(dtls_rig().await)).await;
}

fn answerer_attach(rig: &Rig, bot: &MonoBot) -> Command {
    answerer(rig, bot)
}

/// The pcap capture is the wire: toward the parked offerer its own stream's silence between the
/// answerer's voice; toward the taken answerer the offerer, the bot, the offerer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_relay_a_pcap_capture_holds_is_taken_at_the_answerer_and_the_capture_records_the_wire(
) {
    let spool = tempfile::tempdir().expect("spool");
    let rig = plain_rig_with_spool(spool.path()).await;
    pcap_through_a_takeover(rig, answerer_attach, true, ("b.b", "axa")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_call_a_pcap_capture_taps_is_taken_at_the_answerer_and_the_capture_records_the_wire(
) {
    let spool = tempfile::tempdir().expect("spool");
    let engine = engine_with_dispatcher_of(super::ws_takeover_held::engine_with_full_audio_spool(
        spool.path(),
    ));
    let rig = srtp_rig_on(engine, &[]).await;
    pcap_through_a_takeover(rig, answerer_attach, true, ("b.b", "axa")).await;
}

/// RFC 4733: a digit the taken answerer presses reaches the bot as a `dtmf` control frame, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_press_of_the_taken_answerer_reaches_the_bot_as_a_dtmf_frame() {
    let engine = engine_with_dispatcher();
    let (phone_a, addr_a) = phone().await;
    let (phone_b, addr_b) = phone().await;
    let call_id = "takeover-answerer-dtmf";
    let offered = offer_from_a(
        &engine,
        call_id,
        sdp_single_codec_nomux(addr_a, 0, "PCMU"),
        Default::default(),
    )
    .await;
    let _ = answer_from_b(
        &engine,
        call_id,
        sdp_single_codec_nomux(addr_b, 8, "PCMA"),
        Default::default(),
    )
    .await;
    let bot = mono_bot().await;
    let attached = engine
        .handle(
            CLIENT,
            Command::AttachWsBridge(
                siphon_rtp_proto::WsBridgeAttach::new(call_id.into(), "a".into(), bot.uri.clone())
                    .with_party(TakeoverParty::Answerer),
            ),
        )
        .await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    // RFC 4733 §2.3: the start (marker), one update and three end packets of one event.
    let event = |sequence: u16, marker: bool, end: bool, duration: u16| {
        let mut packet = vec![0x80, if marker { 0x80 | 101 } else { 101 }];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&16_000u32.to_be_bytes());
        packet.extend_from_slice(&0x0B0B_0B0Bu32.to_be_bytes());
        packet.push(1); // the digit 1
        packet.push(if end { 0x80 | 10 } else { 10 });
        packet.extend_from_slice(&duration.to_be_bytes());
        packet
    };
    let presses = [
        event(500, true, false, 160),
        event(501, false, false, 320),
        event(502, false, true, 480),
        event(503, false, true, 480),
        event(504, false, true, 480),
    ];
    for packet in &presses {
        phone_b
            .send_to(packet, offered.remote_rtp)
            .await
            .expect("press");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let digits = |bot: &MonoBot| {
        bot.seen
            .lock()
            .expect("seen")
            .controls
            .iter()
            .filter(|frame| frame["type"] == "dtmf" && frame["data"]["digit"] == "1")
            .count()
    };
    wait_for("the dtmf frame", || digits(&bot) > 0).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(digits(&bot), 1, "one press, one frame");
    drop(phone_a);
}

// ---- an interception on a crypto-bridged call returns to the bridge after the detach -------------------

/// A crypto-bridged call with an interception, taken over and detached: the call is back on its
/// bridge (not left on the decoding actor the takeover held it on), the interception still delivers,
/// and the parties receive the bridge's relay, each the peer's own SSRC (ETSI TS 103 221-2 §5.2: an
/// interception never changes what a party receives). `before`: the warrant is installed before the
/// takeover and the call is re-offered during it (the carry reinstalls it on the held actor); else
/// the warrant is attached while the takeover is on.
async fn intercepted_bridge_returns_after_the_detach(
    mut rig: Rig,
    attach: fn(&Rig, &MonoBot) -> Command,
    before: bool,
) {
    rig.warm_up().await;
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    let mut delivery = None;
    if before {
        delivery = Some(super::x3_split::intercept(&rig, 0x41, true).await);
    }
    talk(&mut rig, &mut frame, 20, &mut log).await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach(&rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    talk(&mut rig, &mut frame, 15, &mut log).await;
    if before {
        rig.reoffer().await;
    } else {
        delivery = Some(super::x3_split::intercept(&rig, 0x41, true).await);
    }
    assert_eq!(rig.kind(), rig.held, "held while the bot has the call");
    talk(&mut rig, &mut frame, 20, &mut log).await;
    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    assert_eq!(
        rig.kind(),
        rig.original,
        "the interception does not keep the call on the decoding actor"
    );
    assert!(!rig.engine.is_secure_held(rig.call_id));
    let delivery = delivery.expect("an interception");
    let _ = delivery.packets.try_iter().count();
    talk(&mut rig, &mut frame, 12, &mut log).await;
    let (after_a, after_b) = talk(&mut rig, &mut frame, 30, &mut log).await;
    assert_hears(&decode(&after_b), 8_000.0, A_TONE, "B after the detach");
    assert_hears(&decode(&after_a), 8_000.0, B_TONE, "A after the detach");
    assert!(
        after_a.media.iter().all(|packet| packet.ssrc == rig.b.ssrc)
            && after_b.media.iter().all(|packet| packet.ssrc == rig.a.ssrc),
        "the bridge carries each peer's own SSRC"
    );
    // 12 + 30 frames each way went through the bridge since the drain: each reaches the delivery
    // once, a packet per direction. A double delivery (the held actor's tap and the bridge's both
    // live) would double the count.
    let sent = 12 + 30;
    let delivered = delivery.packets.try_iter().count();
    assert!(
        (sent..=2 * sent + 4).contains(&delivered),
        "the interception delivers each packet once from the bridge: {delivered} for {sent} frames each way"
    );
}

macro_rules! intercepted_bridge_tests {
    ($($name:ident: $rig:expr, $attach:expr, $before:expr;)*) => {$(
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $name() {
            bounded(intercepted_bridge_returns_after_the_detach($rig.await, $attach, $before)).await;
        }
    )*};
}

fn offerer_attach(rig: &Rig, bot: &MonoBot) -> Command {
    attach_command(rig, bot)
}

intercepted_bridge_tests! {
    an_sdes_call_intercepted_during_an_offerer_takeover_returns_to_its_bridge: srtp_rig(), offerer_attach, false;
    an_sdes_call_intercepted_during_an_answerer_takeover_returns_to_its_bridge: srtp_rig(), answerer_attach, false;
    an_sdes_call_intercepted_then_reoffered_in_an_offerer_takeover_returns_to_its_bridge: srtp_rig(), offerer_attach, true;
    an_sdes_call_intercepted_then_reoffered_in_an_answerer_takeover_returns_to_its_bridge: srtp_rig(), answerer_attach, true;
    a_dtls_call_intercepted_during_an_offerer_takeover_returns_to_its_bridge: dtls_rig(), offerer_attach, false;
    a_dtls_call_intercepted_during_an_answerer_takeover_returns_to_its_bridge: dtls_rig(), answerer_attach, false;
    a_dtls_call_intercepted_then_reoffered_in_an_offerer_takeover_returns_to_its_bridge: dtls_rig(), offerer_attach, true;
    a_dtls_call_intercepted_then_reoffered_in_an_answerer_takeover_returns_to_its_bridge: dtls_rig(), answerer_attach, true;
}
