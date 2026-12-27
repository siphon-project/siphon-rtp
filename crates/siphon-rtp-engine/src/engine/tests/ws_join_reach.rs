#![cfg(test)]

//! A joined bot where the call is harder to reach: behind ICE, on hold, across a checkpoint.

use super::secure_hold::*;
use super::ws_join::{assert_join_cycle, TEST_BOUND};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bot_joins_an_sdes_call_behind_ice() {
    tokio::time::timeout(TEST_BOUND, assert_join_cycle(srtp_ice_rig().await, true))
        .await
        .expect("within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bot_joins_a_dtls_call_behind_ice() {
    tokio::time::timeout(TEST_BOUND, assert_join_cycle(dtls_ice_rig().await, true))
        .await
        .expect("within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bot_joins_a_dtls_offerer_behind_ice() {
    tokio::time::timeout(
        TEST_BOUND,
        assert_join_cycle(dtls_offerer_rig().await, true),
    )
    .await
    .expect("within the bound");
}

// ---- ICE: consent and restart on a joined call -------------------------------------------------

use super::ws_join::{bridge_events, Seen};
use super::ws_takeover_actor::mono_bot;
use super::*;
use siphon_rtp_proto::{WsBridgeEndReason, WsBridgeMode};

/// A's side of an ICE call that is validated and joined, with consent on a short clock.
struct IceJoin {
    engine: Engine<UdpLoopbackDatapath>,
    phone_a: UdpSocket,
    addr_a: SocketAddr,
    addr_b: SocketAddr,
    engine_near: SocketAddr,
    events: ConnectionEvents,
    _phone_b: UdpSocket,
    bot: super::ws_takeover_actor::MonoBot,
}

const CALL: &str = "join-ice";

async fn joined_ice_call() -> IceJoin {
    let engine = Engine::new(UdpLoopbackDatapath::new()).with_consent(test_consent());
    let mut events = engine.register_client(CLIENT);
    let (phone_a, addr_a) = phone().await;
    let (phone_b, addr_b) = phone().await;
    let engine_near = ice_call_with_validated_a(
        &engine,
        CLIENT,
        CALL,
        &phone_a,
        ice_offer_from(addr_a),
        addr_b,
    )
    .await;
    let bot = mono_bot().await;
    let attached = engine
        .handle(
            CLIENT,
            Command::AttachWsBridge(
                siphon_rtp_proto::WsBridgeAttach::new(CALL.into(), "a".into(), bot.uri.clone())
                    .with_mode(WsBridgeMode::Join),
            ),
        )
        .await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    assert_eq!(engine.ws_join_count(), 1);
    let _ = bridge_events(&mut events);
    IceJoin {
        engine,
        phone_a,
        addr_a,
        addr_b,
        engine_near,
        events,
        _phone_b: phone_b,
        bot,
    }
}

impl IceJoin {
    /// The bot's connection is still up, and its audio still reaches A (RTP, not a STUN check).
    async fn assert_bot_still_heard(&self, after: &str) {
        assert!(
            !self.bot.ended.load(std::sync::atomic::Ordering::Acquire),
            "the bot's connection is still up after {after}"
        );
        let mut media = 0;
        let mut buffer = [0u8; 2048];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while media < 10 && tokio::time::Instant::now() < deadline {
            if let Ok(Ok((len, _))) = timeout(
                Duration::from_millis(100),
                self.phone_a.recv_from(&mut buffer),
            )
            .await
            {
                // RTP is version 2 (RFC 3550 section 5.1); a STUN message starts with two zero bits.
                if len > 12 && buffer[0] >> 6 == 2 {
                    media += 1;
                }
            }
        }
        assert!(
            media >= 10,
            "the bot is still heard after {after}: {media} packets"
        );
    }
}

/// RFC 7675 §5: the engine keeps probing the validated pair and A keeps answering, as a real agent
/// does, for as long as the bot is on the call; the join and the call both outlive the timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consent_keeps_a_joined_call_up_while_the_peer_answers() {
    tokio::time::timeout(TEST_BOUND, async {
        let joined = joined_ice_call().await;
        for tick in 0..20 {
            joined.engine.datapath().advance_clock(1);
            assert!(
                joined.engine.drive_consent().await.is_empty(),
                "consent holds while the peer answers (tick {tick})"
            );
            let mut buffer = [0u8; 2048];
            if let Ok(Ok((len, _))) = timeout(
                Duration::from_millis(200),
                joined.phone_a.recv_from(&mut buffer),
            )
            .await
            {
                // The bot's audio reaches A on the same socket: only a STUN check is answered.
                let check = siphon_rtp_stun::parse(&buffer[..len]);
                if let Some(check) = check.ok().filter(|check| check.is_binding_request()) {
                    let response = siphon_rtp_stun::binding_success_response(
                        &check.transaction_id,
                        joined.addr_a,
                        Some(A_PWD.as_bytes()),
                    );
                    joined
                        .phone_a
                        .send_to(&response, joined.engine_near)
                        .await
                        .expect("answer the check");
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
        assert_eq!(joined.engine.session_count(), 1, "the call is still up");
        assert_eq!(joined.engine.ws_join_count(), 1, "and the bot is on it");
        joined.assert_bot_still_heard("consent checks").await;
        let detached = joined.engine.handle(CLIENT, detach_command_for(CALL)).await;
        assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    })
    .await
    .expect("within the bound");
}

fn detach_command_for(call_id: &str) -> Command {
    Command::DetachWsBridge {
        call_id: call_id.into(),
        from_tag: "a".into(),
    }
}

/// RFC 7675 §5.1: a peer that stops answering ends the call even with a bot on it, and the bot is
/// told the call ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consent_that_expires_ends_a_joined_call_and_its_bot() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut joined = joined_ice_call().await;
        let mut failed = Vec::new();
        for _ in 0..12 {
            joined.engine.datapath().advance_clock(1);
            failed = joined.engine.drive_consent().await;
            if !failed.is_empty() {
                break;
            }
        }
        assert_eq!(failed, vec![CALL.to_string()], "consent expired");
        assert_eq!(joined.engine.ws_join_count(), 0, "the join went with it");
        let seen = bridge_events(&mut joined.events);
        assert_eq!(
            seen,
            vec![Seen::Ended {
                reason: WsBridgeEndReason::CallEnded,
                mode: Some(WsBridgeMode::Join),
                whisper_to: None
            }]
        );
    })
    .await
    .expect("within the bound");
}

/// RFC 8445 §9.1.1.1: a re-offer with new credentials is an ICE restart. The bot stays on the call,
/// the old credentials stop validating and the new ones nominate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ice_restart_keeps_the_bot_on_the_call() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut joined = joined_ice_call().await;
        let old_ufrag = engine_ufrag_of(&joined.engine, CALL);
        let restarted = joined
            .engine
            .handle(
                CLIENT,
                Command::Reoffer {
                    call_id: CALL.into(),
                    from_tag: "a".into(),
                    sdp: ice_offer_from(joined.addr_a)
                        .replace(A_UFRAG, "AAAAA2")
                        .replace(A_PWD, "apasswordapasswordaps2"),
                    profile: Default::default(),
                },
            )
            .await;
        let restarted = sdp::parse(&ok_sdp_text(&restarted)).expect("parse");
        answer_from_b(
            &joined.engine,
            CALL,
            sdp_for(joined.addr_b, false),
            Default::default(),
        )
        .await;
        let new_ufrag = restarted.ice_ufrag.clone().expect("fresh ufrag");
        assert_ne!(
            new_ufrag, old_ufrag,
            "a restart answers with fresh credentials"
        );
        assert_eq!(
            joined.engine.ws_join_count(),
            1,
            "the bot is still on the call"
        );
        assert!(
            bridge_events(&mut joined.events).is_empty(),
            "a restart is not the end of the join"
        );
        let check = nominating_binding_request(
            &[8u8; 12],
            &format!("{new_ufrag}:AAAAA2"),
            restarted.ice_pwd.clone().expect("pwd").as_bytes(),
        );
        joined
            .phone_a
            .send_to(&check, joined.engine_near)
            .await
            .expect("send");
        let mut buffer = [0u8; 2048];
        let (len, _) = timeout(
            Duration::from_secs(2),
            joined.phone_a.recv_from(&mut buffer),
        )
        .await
        .expect("the new credentials are answered")
        .expect("recv");
        assert_eq!(
            siphon_rtp_stun::parse(&buffer[..len])
                .expect("parse")
                .message_type,
            siphon_rtp_stun::BINDING_SUCCESS
        );
        joined.assert_bot_still_heard("the restart").await;
        let detached = joined.engine.handle(CLIENT, detach_command_for(CALL)).await;
        assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    })
    .await
    .expect("within the bound");
}

// ---- hold: a party that does not receive is sent no bot -----------------------------------------

use super::ws_join::{assert_has_tone, assert_lacks_tone, join_command, steady};
use super::ws_split::{decode, send_tone, A_TONE, B_TONE, TO_A_TONE};
use super::ws_takeover_actor::BOT_RATE;

/// `sdp` with `direction` as the audio section's own attribute (RFC 3264 §5.1) and a new session
/// version (§8), as a re-offer or its answer carries it.
fn with_direction(sdp: &str, version: u32, direction: &str) -> String {
    format!(
        "{}a={direction}\r\n",
        sdp.replacen("o=- 1 1 ", &format!("o=- 1 {version} "), 1)
    )
}

/// One re-offer from A and B's answer, each in the direction named.
async fn renegotiate(rig: &Rig, version: u32, a: &str, b: &str) {
    let addr_a = rig.a.socket.local_addr().expect("a");
    let addr_b = rig.b.socket.local_addr().expect("b");
    let result = reoffer_from(
        &rig.engine,
        rig.call_id,
        "a",
        with_direction(&sdp_for(addr_a, true), version, a),
        Default::default(),
    )
    .await;
    assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
    answer_from_b(
        &rig.engine,
        rig.call_id,
        with_direction(&sdp_for(addr_b, true), version, b),
        Default::default(),
    )
    .await;
}

/// What A hears while only A talks (a party on hold sends nothing).
async fn listen_to_a_alone(rig: &mut Rig, frame: &mut usize, frames: usize) -> (Heard, Heard) {
    let (mut at_a, mut at_b) = (Heard::default(), Heard::default());
    for _ in 0..frames {
        send_tone(&mut rig.a, A_TONE, *frame).await;
        *frame += 1;
        tokio::time::sleep(Duration::from_millis(12)).await;
        at_a.absorb(rig.a.listen(Duration::from_millis(8)).await);
        at_b.absorb(rig.b.listen(Duration::from_millis(8)).await);
    }
    (at_a, at_b)
}

/// RFC 3264 §8.4: A puts the call on hold (`sendonly`, answered `recvonly`) while the bot is on it.
/// A is sent nothing, bot included; B still hears A and the bot; the join survives and A hears the
/// bot again once the call resumes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_party_on_hold_is_sent_no_bot_and_hears_it_again_on_resume() {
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
        let _ = bridge_events(&mut events);
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        super::ws_split::talk(&mut rig, &mut frame, 20, &mut log).await;

        renegotiate(&rig, 2, "sendonly", "recvonly").await;
        assert_eq!(rig.engine.ws_join_count(), 1, "a hold keeps the join");
        // Settle past what was already in flight, then listen.
        listen_to_a_alone(&mut rig, &mut frame, 15).await;
        bot.take_uplink();
        let (at_a, at_b) = listen_to_a_alone(&mut rig, &mut frame, 40).await;
        assert!(
            at_a.media.is_empty(),
            "a party that does not receive is sent no media, the bot's included: {} packets",
            at_a.media.len()
        );
        let heard_b = decode(&at_b);
        assert_has_tone(steady(&heard_b), 8_000.0, A_TONE, "B hears A on hold");
        assert_has_tone(steady(&heard_b), 8_000.0, TO_A_TONE, "B hears the bot");
        assert_has_tone(
            steady(&bot.uplink()),
            BOT_RATE as f32,
            A_TONE,
            "the bot hears A",
        );

        renegotiate(&rig, 3, "sendrecv", "sendrecv").await;
        assert_eq!(rig.engine.ws_join_count(), 1);
        super::ws_split::talk(&mut rig, &mut frame, 20, &mut log).await;
        let (after_a, _) = super::ws_split::talk(&mut rig, &mut frame, 40, &mut log).await;
        let heard_a = decode(&after_a);
        assert_has_tone(
            steady(&heard_a),
            8_000.0,
            B_TONE,
            "A hears B after the resume",
        );
        assert_has_tone(
            steady(&heard_a),
            8_000.0,
            TO_A_TONE,
            "A hears the bot again",
        );
        assert_lacks_tone(steady(&heard_a), 8_000.0, A_TONE, "never itself");
        assert!(
            bridge_events(&mut events).is_empty(),
            "a hold and a resume are not the end of the join"
        );
        let detached = rig
            .engine
            .handle(CLIENT, super::ws_join::detach_command(&rig))
            .await;
        assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    })
    .await
    .expect("within the bound");
}

/// What the bot says while A is held is dropped, not queued: A hears nothing of it on resume and the
/// bot's audio is current (within a frame), not a second behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_bot_says_during_a_hold_is_not_played_on_resume() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        let bot = mono_bot().await;
        let attached = rig
            .engine
            .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        super::ws_split::talk(&mut rig, &mut frame, 20, &mut log).await;

        renegotiate(&rig, 2, "sendonly", "recvonly").await;
        // The bot speaks a marker only while A is held: a second of it, the length of the queue.
        bot.say(Some(super::ws_split::TO_B_TONE));
        listen_to_a_alone(&mut rig, &mut frame, 70).await;
        bot.say(Some(TO_A_TONE));

        renegotiate(&rig, 3, "sendrecv", "sendrecv").await;
        let (after_a, _) = super::ws_split::talk(&mut rig, &mut frame, 40, &mut log).await;
        let heard_a = decode(&after_a);
        assert_has_tone(steady(&heard_a), 8_000.0, TO_A_TONE, "A hears the bot now");
        let stale = super::ws_split::power(&heard_a, 8_000.0, super::ws_split::TO_B_TONE);
        let current = super::ws_split::power(&heard_a, 8_000.0, TO_A_TONE);
        assert!(
            stale * 20.0 < current,
            "hold-time bot audio reached A on resume: marker {stale}, current {current}"
        );
    })
    .await
    .expect("within the bound");
}

// ---- hold with a tap on the call ----------------------------------------------------------------------------

use super::ws_join_taps::{chunks_with, window};
use super::ws_takeover_held::{
    detach_tee_command, finished_path, read_stereo_wav, record_command, recording_id,
    scratch_directory, stop_recording_command, tee_command, tee_server,
};

fn ended_for(events: &mut ConnectionEvents) -> Vec<Seen> {
    bridge_events(events)
        .into_iter()
        .filter(|seen| matches!(seen, Seen::Ended { .. }))
        .collect()
}

/// A hold by the party that hears the bot, on a call a tee taps on both legs, keeps the join; the
/// tee follows what the party that is still listening hears (the answerer, for a held offerer) and
/// goes back to the offerer on resume.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hold_by_the_hearer_keeps_the_join_and_its_tee() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        rig.warm_up().await;
        let server = tee_server().await;
        let bot = mono_bot().await;
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        let tapped = rig
            .engine
            .handle(CLIENT, tee_command(&rig, &server, None))
            .await;
        assert!(matches!(tapped, CmdResult::Ok { .. }), "{tapped:?}");
        let attached = rig
            .engine
            .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        super::ws_split::talk(&mut rig, &mut frame, 20, &mut log).await;

        renegotiate(&rig, 2, "sendonly", "recvonly").await;
        assert_eq!(rig.engine.ws_join_count(), 1, "a hold keeps the join");
        listen_to_a_alone(&mut rig, &mut frame, 15).await;
        let from = server.frame_count();
        listen_to_a_alone(&mut rig, &mut frame, 50).await;
        let to = server.frame_count();
        assert_eq!(rig.engine.ws_join_count(), 1, "and the tap does not end it");
        assert!(
            chunks_with(&window(&server, 0, from, to), TO_A_TONE) >= 20,
            "the tee mirrors what the answerer hears: the bot, on its heard channel"
        );

        renegotiate(&rig, 3, "sendrecv", "sendrecv").await;
        super::ws_split::talk(&mut rig, &mut frame, 20, &mut log).await;
        let from = server.frame_count();
        super::ws_split::talk(&mut rig, &mut frame, 50, &mut log).await;
        let to = server.frame_count();
        assert!(
            chunks_with(&window(&server, 1, from, to), TO_A_TONE) >= 20,
            "after the resume the bot is on what the offerer hears again"
        );
        assert_eq!(rig.engine.ws_join_count(), 1);
        assert!(ended_for(&mut events).is_empty(), "no end of the join");
        assert_eq!(server.controls("start"), 1, "one stream throughout");
        let detached = rig
            .engine
            .handle(CLIENT, super::ws_join::detach_command(&rig))
            .await;
        assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
        let _ = rig
            .engine
            .handle(CLIENT, detach_tee_command(&rig, None))
            .await;
    })
    .await
    .expect("within the bound");
}

/// A whisper to the answerer, held, on a call an actor recording swaps a channel of: the
/// whisper has nobody to be heard by, and neither the join nor the recording ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_whisper_to_a_held_answerer_keeps_the_join_and_a_swapped_recording() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        rig.warm_up().await;
        let directory = scratch_directory("whisper-held");
        let recording = recording_id(
            rig.engine
                .handle(CLIENT, record_command(&rig, &directory))
                .await,
        );
        let bot = mono_bot().await;
        let attached = rig
            .engine
            .handle(
                CLIENT,
                join_command(
                    &rig,
                    &bot,
                    WsBridgeMode::Whisper,
                    Some(siphon_rtp_proto::TakeoverParty::Answerer),
                ),
            )
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        super::ws_split::talk(&mut rig, &mut frame, 20, &mut log).await;
        renegotiate(&rig, 2, "sendrecv", "sendonly").await;
        assert_eq!(rig.engine.ws_join_count(), 1, "the held answerer keeps it");
        super::ws_split::talk(&mut rig, &mut frame, 30, &mut log).await;
        assert_eq!(rig.engine.ws_join_count(), 1);
        assert!(ended_for(&mut events).is_empty(), "no end of the join");
        renegotiate(&rig, 3, "sendrecv", "sendrecv").await;
        super::ws_split::talk(&mut rig, &mut frame, 40, &mut log).await;
        let stopped = rig
            .engine
            .handle(CLIENT, stop_recording_command(&rig, &recording))
            .await;
        assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
        let mut finished = Vec::new();
        let (path, _) = finished_path(&mut events, &mut finished, &recording).await;
        let channels = read_stereo_wav(&path);
        let _ = std::fs::remove_dir_all(&directory);
        assert!(
            chunks_with(&channels[0], TO_A_TONE) >= 20,
            "after the resume the whisper is on the answerer's heard channel again"
        );
    })
    .await
    .expect("within the bound");
}

/// A bot attached to a call that is already on hold, with a tap on it, is not refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_attach_on_a_held_call_with_a_tap_is_accepted() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        let server = tee_server().await;
        let bot = mono_bot().await;
        let mut frame = 0usize;
        let tapped = rig
            .engine
            .handle(CLIENT, tee_command(&rig, &server, None))
            .await;
        assert!(matches!(tapped, CmdResult::Ok { .. }), "{tapped:?}");
        renegotiate(&rig, 2, "sendonly", "recvonly").await;
        listen_to_a_alone(&mut rig, &mut frame, 10).await;
        let attached = rig
            .engine
            .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        let from = server.frame_count();
        listen_to_a_alone(&mut rig, &mut frame, 50).await;
        let to = server.frame_count();
        assert_eq!(rig.engine.ws_join_count(), 1);
        assert!(
            chunks_with(&window(&server, 0, from, to), TO_A_TONE) >= 20,
            "B hears the bot, and so does the tee"
        );
    })
    .await
    .expect("within the bound");
}

/// A re-offer that changes no direction (a session refresh) keeps the bot's queued speech: what the bot
/// said just before it is still played after it, not dropped with the old actor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refresh_that_changes_no_direction_keeps_the_queued_bot_audio() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        let bot = mono_bot().await;
        let attached = rig
            .engine
            .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        super::ws_split::talk(&mut rig, &mut frame, 20, &mut log).await;
        // Nearly a second of a marker, sent at once: it waits in the queue and plays out in real time.
        bot.say(Some(super::ws_split::TO_B_TONE));
        bot.burst(45);
        tokio::time::sleep(Duration::from_millis(60)).await;
        bot.say(Some(TO_A_TONE));
        renegotiate(&rig, 2, "sendrecv", "sendrecv").await;
        let (after_a, _) = super::ws_split::talk(&mut rig, &mut frame, 45, &mut log).await;
        let marker = chunks_with(&decode(&after_a), super::ws_split::TO_B_TONE);
        assert!(
            marker >= 15,
            "the queued marker is still heard: {marker} chunks"
        );
    })
    .await
    .expect("within the bound");
}

/// A controller's detach whose end failed is finished by the sweep as the detach it was: the end
/// event and the bot's stop name `detached`, not a transport error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_detach_the_sweep_has_to_finish_is_still_reported_as_detached() {
    use super::super::takeover::join::end_hook;
    use super::ws_join::restore_reported_joins;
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
        let _ = bridge_events(&mut events);
        let hook = end_hook::key(&rig.engine);
        end_hook::arm(hook, end_hook::Step::Start);
        let detached = rig
            .engine
            .handle(CLIENT, super::ws_join::detach_command(&rig))
            .await;
        assert!(matches!(detached, CmdResult::Error { .. }), "{detached:?}");
        end_hook::disarm(hook);
        let mut rounds = 0;
        while rig.engine.ws_join_count() > 0 {
            rounds += 1;
            assert!(rounds < 200, "the sweep never finished the end");
            tokio::time::sleep(Duration::from_millis(25)).await;
            restore_reported_joins(&rig.engine).await;
        }
        let ended = ended_for(&mut events);
        assert!(
            matches!(
                ended.as_slice(),
                [Seen::Ended {
                    reason: WsBridgeEndReason::Detached,
                    ..
                }]
            ),
            "{ended:?}"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let told = bot
                .seen
                .lock()
                .expect("seen")
                .controls
                .iter()
                .any(|frame| frame["type"] == "stop" && frame["data"]["reason"] == "detached");
            if told {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the bot is told `detached`"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("within the bound");
}

/// The forced end releases the hold only for the join it is ending: a stale id (the call was deleted
/// and a new join attached while it waited on a wedged actor) leaves the new join's hold alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn releasing_the_hold_of_a_join_that_is_gone_leaves_the_call_held() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        let bot = mono_bot().await;
        let attached = rig
            .engine
            .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        assert_ne!(rig.kind(), rig.original, "the join holds the call");
        rig.engine.release_hold_of_join(rig.call_id, u64::MAX).await;
        assert_ne!(rig.kind(), rig.original, "a stale join does not release it");
        assert_eq!(rig.engine.ws_join_count(), 1);
        let detached = rig
            .engine
            .handle(CLIENT, super::ws_join::detach_command(&rig))
            .await;
        assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
        assert_eq!(rig.kind(), rig.original, "the real end releases it");
    })
    .await
    .expect("within the bound");
}

/// RFC 3264 §8.4: an `inactive` call is sent nothing in either direction, and the bot, which only
/// ever speaks to the parties, stays quiet with it; the join itself is not a media stream and stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_inactive_call_is_sent_no_bot_in_either_direction() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        let bot = mono_bot().await;
        let attached = rig
            .engine
            .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        let mut frame = 0usize;
        renegotiate(&rig, 2, "inactive", "inactive").await;
        listen_to_a_alone(&mut rig, &mut frame, 15).await;
        let (at_a, at_b) = listen_to_a_alone(&mut rig, &mut frame, 40).await;
        assert!(at_a.media.is_empty(), "A: {} packets", at_a.media.len());
        let heard_b = decode(&at_b);
        assert_lacks_tone(
            &heard_b,
            8_000.0,
            TO_A_TONE,
            "B is sent no bot while the call is inactive",
        );
        assert_eq!(rig.engine.ws_join_count(), 1);
    })
    .await
    .expect("within the bound");
}

// ---- HA: a joined call is checkpointed as the plain two-party call ------------------------------

use siphon_rtp_proto::TakeoverParty;

async fn checkpoint_of(rig: &Rig) -> String {
    let CmdResult::Checkpoint { snapshot } = rig
        .engine
        .handle(
            CLIENT,
            Command::Checkpoint {
                call_id: rig.call_id.into(),
                from_tag: "a".into(),
            },
        )
        .await
    else {
        panic!("a joined call checkpoints");
    };
    snapshot
}

/// The checkpoint is taken, the active node goes away, a standby restores it.
async fn fail_over(rig: &Rig, snapshot: String) -> CmdResult {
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
    rig.engine
        .handle(CLIENT, Command::Restore { snapshot })
        .await
}

/// A joined call checkpoints (nothing about the bot is refused), the active side's bot is untouched
/// by it, and the standby restores the two parties with no bot, reporting `ws_bridge_ended`
/// (`restored`) once, stamped with the mode.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_call_is_restored_without_its_bot_and_the_standby_says_so_once() {
    for (mode, whisper_to) in [
        (WsBridgeMode::Join, None),
        (WsBridgeMode::Whisper, Some(TakeoverParty::Answerer)),
    ] {
        tokio::time::timeout(TEST_BOUND, async {
            let mut rig = plain_rig().await;
            let mut events = rig.engine.register_client(CLIENT);
            rig.warm_up().await;
            let bot = mono_bot().await;
            let attached = rig
                .engine
                .handle(CLIENT, join_command(&rig, &bot, mode, whisper_to))
                .await;
            assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
            let mut frame = 0usize;
            let mut log = (Heard::default(), Heard::default());
            super::ws_split::talk(&mut rig, &mut frame, 15, &mut log).await;
            let _ = bridge_events(&mut events);

            let snapshot = checkpoint_of(&rig).await;
            assert!(snapshot.contains("\"ws_join\""), "{snapshot}");
            assert!(!snapshot.contains("split_isolated"), "{snapshot}");
            // The checkpoint changed nothing on the active side: the bot is still on the call.
            assert_eq!(rig.engine.ws_join_count(), 1);
            assert!(bridge_events(&mut events).is_empty());

            let restored = fail_over(&rig, snapshot.clone()).await;
            assert!(matches!(restored, CmdResult::Ok { .. }), "{restored:?}");
            let seen = bridge_events(&mut events);
            assert_eq!(
                seen.iter().rfind(|seen| matches!(seen, Seen::Ended { .. })),
                Some(&Seen::Ended {
                    reason: WsBridgeEndReason::Restored,
                    mode: Some(mode),
                    whisper_to,
                }),
                "{seen:?}"
            );
            assert_eq!(
                seen.iter()
                    .filter(|seen| matches!(
                        seen,
                        Seen::Ended {
                            reason: WsBridgeEndReason::Restored,
                            ..
                        }
                    ))
                    .count(),
                1,
                "once: {seen:?}"
            );
            assert_eq!(
                rig.engine.ws_join_count(),
                0,
                "no bot is on the restored call"
            );
            // The parties hear each other and no bot.
            super::ws_split::talk(&mut rig, &mut frame, 15, &mut log).await;
            let (at_a, at_b) = super::ws_split::talk(&mut rig, &mut frame, 30, &mut log).await;
            assert_has_tone(
                &decode(&at_b),
                8_000.0,
                A_TONE,
                "B hears A after the failover",
            );
            assert_has_tone(
                &decode(&at_a),
                8_000.0,
                B_TONE,
                "A hears B after the failover",
            );
            assert_lacks_tone(&decode(&at_a), 8_000.0, TO_A_TONE, "no bot at A");
            assert_lacks_tone(&decode(&at_b), 8_000.0, TO_A_TONE, "no bot at B");
            // A bot detach on the restored call finds none and is an ok no-op.
            let detached = rig
                .engine
                .handle(CLIENT, super::ws_join::detach_command(&rig))
                .await;
            assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
            assert!(bridge_events(&mut events).is_empty());
        })
        .await
        .expect("within the bound");
    }
}

/// A snapshot written before the marker existed (or of a call with no bot) restores silently, as
/// it always did.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checkpoint_without_a_marker_restores_without_an_event() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        rig.warm_up().await;
        let snapshot = checkpoint_of(&rig).await;
        assert!(!snapshot.contains("ws_join"), "{snapshot}");
        let restored = fail_over(&rig, snapshot).await;
        assert!(matches!(restored, CmdResult::Ok { .. }), "{restored:?}");
        assert!(bridge_events(&mut events).is_empty());
    })
    .await
    .expect("within the bound");
}

/// A joined SDES call is held as the secure transcoding kind, which checkpoints and restores like
/// any other call of that kind: the record carries its keys, the marker is one more field.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_sdes_call_checkpoints_and_restores_with_the_marker() {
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
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        super::ws_split::talk(&mut rig, &mut frame, 10, &mut log).await;
        let _ = bridge_events(&mut events);
        let snapshot = checkpoint_of(&rig).await;
        assert!(
            snapshot.contains(r#""ws_join":{"mode":"join"}"#),
            "{snapshot}"
        );
        let restored = fail_over(&rig, snapshot).await;
        assert!(matches!(restored, CmdResult::Ok { .. }), "{restored:?}");
        assert!(bridge_events(&mut events).contains(&Seen::Ended {
            reason: WsBridgeEndReason::Restored,
            mode: Some(WsBridgeMode::Join),
            whisper_to: None
        }));
    })
    .await
    .expect("within the bound");
}

// ---- advertised ----------------------------------------------------------------------------------

/// A controller gates sending `mode` other than `takeover` on the feature: an engine without it
/// would ignore the field and take over the offerer, the wrong thing to do to a live call.
#[tokio::test]
async fn node_info_advertises_ws_bridge_join() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let CmdResult::NodeInfo { node } = engine.handle(CLIENT, Command::NodeInfo).await else {
        panic!("node_info answers a node");
    };
    assert!(
        node.features.iter().any(|name| name == "ws_bridge_join"),
        "{:?}",
        node.features
    );
}

// ---- the daemon task that restores ended joins survives a panic ----------------------------------

/// A restore that panics is logged and costs that report alone: the next call's join is still
/// restored by the same task.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panic_in_one_restore_does_not_stop_the_task_that_restores_the_next() {
    use super::takeover::join::JoinEnded;
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let restored = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let record = restored.clone();
    let driver = engine.drive_join_reports(move |ended: JoinEnded| {
        let record = record.clone();
        async move {
            assert_ne!(ended.call_id, "boom", "injected panic");
            record.lock().expect("record").push(ended.call_id);
        }
    });
    let reports = engine.join_ended.0.clone();
    let drive = async move {
        for call_id in ["boom", "after-one", "after-two"] {
            reports
                .send(JoinEnded {
                    call_id: call_id.to_string(),
                    join_id: 1,
                })
                .expect("queue");
        }
        for _ in 0..200 {
            if restored.lock().expect("record").len() == 2 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the driver stopped after a panic: {:?}", restored.lock());
    };
    tokio::select! {
        () = driver => panic!("the driver ended"),
        () = drive => {}
    }
}

// ---- a stale teardown ----------------------------------------------------------------------------

/// The reap of an earlier call with the same id, arriving late through the real teardown (not the
/// join's own drop): the call that replaced it keeps its call, its actor, its join and its bot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_call_teardown_leaves_the_call_that_replaced_it_with_its_join() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        let old_instance = rig.engine.calls.get(rig.call_id).expect("call").instance;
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
        let (phone_a, addr_a) = phone().await;
        let (phone_b, addr_b) = phone().await;
        let offered = offer_from_a(
            &rig.engine,
            rig.call_id,
            sdp_for(addr_a, true),
            Default::default(),
        )
        .await;
        let answered = answer_from_b(
            &rig.engine,
            rig.call_id,
            sdp_for(addr_b, true),
            Default::default(),
        )
        .await;
        rig.a = Phone::new(Arc::new(phone_a), answered.remote_rtp, None, 0x0A0A_0A0A);
        rig.b = Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B);
        rig.warm_up().await;
        let bot = mono_bot().await;
        let mut events = rig.engine.register_client(CLIENT);
        let attached = rig
            .engine
            .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        let _ = bridge_events(&mut events);

        rig.engine
            .teardown_call_instance(rig.call_id, Some(old_instance))
            .await;

        assert!(
            rig.engine.calls.contains_key(rig.call_id),
            "the new call stays"
        );
        assert_eq!(rig.engine.ws_join_count(), 1, "and so does its bot");
        assert!(rig.engine.media.is_media_call(rig.call_id));
        assert!(!bot.ended.load(std::sync::atomic::Ordering::Acquire));
        assert!(bridge_events(&mut events).is_empty(), "no end announced");
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        super::ws_split::talk(&mut rig, &mut frame, 15, &mut log).await;
        let (at_a, _) = super::ws_split::talk(&mut rig, &mut frame, 30, &mut log).await;
        assert_has_tone(
            steady(&decode(&at_a)),
            8_000.0,
            TO_A_TONE,
            "the bot is still heard",
        );
        // The current instance's teardown does end it, as the call's end.
        let instance = rig.engine.calls.get(rig.call_id).expect("call").instance;
        rig.engine
            .teardown_call_instance(rig.call_id, Some(instance))
            .await;
        assert_eq!(rig.engine.ws_join_count(), 0);
        assert_eq!(
            bridge_events(&mut events),
            vec![Seen::Ended {
                reason: WsBridgeEndReason::CallEnded,
                mode: Some(WsBridgeMode::Join),
                whisper_to: None
            }]
        );
    })
    .await
    .expect("within the bound");
}

// ---- the actor that wakes after a forced end ------------------------------------------------------

/// One 20 ms frame each of A's µ-law tone and B's A-law tone.
async fn speak_transcoding(a: &mut Phone, b: &mut Phone, index: usize) {
    use siphon_rtp_codec::Encoder;
    for (phone, payload_type, tone, alaw) in
        [(&mut *a, 0u8, A_TONE, false), (&mut *b, 8u8, B_TONE, true)]
    {
        let pcm: Vec<i16> = (0..160)
            .map(|at| {
                (((index * 160 + at) as f32 * tone * std::f32::consts::TAU / 8_000.0).sin()
                    * 8_000.0) as i16
            })
            .collect();
        let mut payload = [0u8; 160];
        let mut encoder = if alaw {
            siphon_rtp_codec::g711::G711::alaw()
        } else {
            siphon_rtp_codec::g711::G711::ulaw()
        };
        encoder.encode(&pcm, &mut payload).expect("encode");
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
}

/// A media actor that does not answer three detaches ends the join from the engine's side. When it
/// wakes and works through what was queued for it (the stale detaches, the bed that was never taken
/// off), the call goes on as the two parties' call and nothing of the bot is heard on it: the bed
/// finds its writer gone, and the queues the bot filled were flushed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_woken_actor_of_a_forced_end_on_a_transcoding_call_plays_no_bot() {
    tokio::time::timeout(TEST_BOUND, async {
        let engine = engine_with_dispatcher();
        let (phone_a, addr_a) = phone().await;
        let (phone_b, addr_b) = phone().await;
        let call_id = "join-forced-transcode";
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
        let _ = bridge_events(&mut events);
        let mut index = 0usize;
        let mut heard = (Heard::default(), Heard::default());
        for _ in 0..60 {
            speak_transcoding(&mut a, &mut b, index).await;
            index += 1;
            heard.0.absorb(a.listen(Duration::from_millis(8)).await);
            heard.1.absorb(b.listen(Duration::from_millis(8)).await);
        }
        assert_has_tone(
            steady(&decode(&heard.0)),
            8_000.0,
            TO_A_TONE,
            "the bot is heard",
        );

        let (mailbox, unread) = engine
            .media
            .wedge_mailbox_unbounded(call_id)
            .expect("an actor to wedge");
        let detach = || Command::DetachWsBridge {
            call_id: call_id.into(),
            from_tag: "a".into(),
        };
        for _ in 0..2 {
            assert!(matches!(
                engine.handle(CLIENT, detach()).await,
                CmdResult::Error { .. }
            ));
        }
        assert!(matches!(
            engine.handle(CLIENT, detach()).await,
            CmdResult::Ok { .. }
        ));
        assert_eq!(engine.ws_join_count(), 0);
        let _ = bridge_events(&mut events);

        // The actor wakes: the real mailbox is back, and everything queued meanwhile reaches it.
        engine.media.unwedge_mailbox(call_id, mailbox.clone());
        for input in unread.try_iter() {
            mailbox
                .send(input)
                .expect("the actor takes what was queued");
        }
        for _ in 0..15 {
            speak_transcoding(&mut a, &mut b, index).await;
            index += 1;
            let _ = a.listen(Duration::from_millis(8)).await;
            let _ = b.listen(Duration::from_millis(8)).await;
        }
        let mut after = (Heard::default(), Heard::default());
        for _ in 0..30 {
            speak_transcoding(&mut a, &mut b, index).await;
            index += 1;
            after.0.absorb(a.listen(Duration::from_millis(8)).await);
            after.1.absorb(b.listen(Duration::from_millis(8)).await);
        }
        let at_a = decode(&after.0);
        assert_has_tone(steady(&at_a), 8_000.0, B_TONE, "A hears B");
        assert_lacks_tone(
            steady(&at_a),
            8_000.0,
            TO_A_TONE,
            "A hears no bot after the wake",
        );
        assert!(
            bridge_events(&mut events).is_empty(),
            "nothing is announced twice"
        );
    })
    .await
    .expect("within the bound");
}

// ---- an end that panics is retried, and bounded ---------------------------------------------------------

/// A step of a join's end that panics (injected inside the end itself) leaves the join `Live` with its
/// transport gone; the sweep finds it again and tries, a bounded number of times, and then ends it
/// without the failing step: one `ws_bridge_ended`, the relay restored, the call free for a new bot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_that_keeps_panicking_is_retried_by_the_sweep_then_forced_once() {
    use super::super::takeover::join::end_hook;
    use super::ws_join::restore_reported_joins;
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
        let _ = bridge_events(&mut events);
        let hook = end_hook::key(&rig.engine);
        end_hook::arm(hook, end_hook::Step::View);
        bot.close();
        let mut rounds = 0;
        while rig.engine.ws_join_count() > 0 {
            rounds += 1;
            assert!(rounds < 200, "the join is never ended");
            tokio::time::sleep(Duration::from_millis(25)).await;
            restore_reported_joins(&rig.engine).await;
        }
        let hits = end_hook::disarm(hook);
        assert_eq!(
            hits, 4,
            "three retries, then the forced end, whose own step panics too"
        );
        let ended = ended_for(&mut events);
        assert_eq!(ended.len(), 1, "exactly one ws_bridge_ended: {ended:?}");
        assert_eq!(
            rig.kind(),
            rig.original,
            "the hold is released and the relay restored although a step of the forced end panicked"
        );
        let again = mono_bot().await;
        let attached = rig
            .engine
            .handle(CLIENT, join_command(&rig, &again, WsBridgeMode::Join, None))
            .await;
        assert!(
            matches!(attached, CmdResult::Ok { .. }),
            "a new bot can join: {attached:?}"
        );
        assert_eq!(rig.engine.ws_join_count(), 1);
    })
    .await
    .expect("within the bound");
}

/// A panic before the transport is stopped leaves a join whose bot is still connected: the sweep retries
/// it all the same (it has failed ends), and ends it once the retries are spent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_that_panics_before_the_transport_stops_is_retried_by_the_sweep() {
    use super::super::takeover::join::end_hook;
    use super::ws_join::restore_reported_joins;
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
        let _ = bridge_events(&mut events);
        let hook = end_hook::key(&rig.engine);
        end_hook::arm(hook, end_hook::Step::Start);
        let detached = rig
            .engine
            .handle(CLIENT, super::ws_join::detach_command(&rig))
            .await;
        assert!(matches!(detached, CmdResult::Error { .. }), "{detached:?}");
        assert!(
            !bot.ended.load(std::sync::atomic::Ordering::Acquire),
            "the bot is still connected"
        );
        let mut rounds = 0;
        while rig.engine.ws_join_count() > 0 {
            rounds += 1;
            assert!(rounds < 200, "the sweep never retried the join");
            tokio::time::sleep(Duration::from_millis(25)).await;
            restore_reported_joins(&rig.engine).await;
        }
        assert_eq!(end_hook::disarm(hook), 3, "the detach and two retries");
        assert_eq!(ended_for(&mut events).len(), 1);
        assert_eq!(rig.kind(), rig.original);
    })
    .await
    .expect("within the bound");
}

// ---- the end of a stream never waits for the bot -----------------------------------------------------------

use super::ws_takeover_actor::silent_mono_bot;

/// Long enough for a loaded machine, and well under the 1 s a bot that never answers a Close is given.
const PROMPT: Duration = Duration::from_millis(500);

async fn delete(engine: &Engine<UdpLoopbackDatapath>, call_id: &str) {
    let deleted = engine
        .handle(
            CLIENT,
            Command::Delete {
                call_id: call_id.into(),
                from_tag: "a".into(),
                to_tag: None,
            },
        )
        .await;
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
}

/// A takeover's detach and its delete answer at once on a bot that never answers the Close.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_takeover_detach_and_delete_do_not_wait_for_a_silent_bot() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        for end in ["detach", "delete"] {
            let bot = silent_mono_bot().await;
            // The answerer is taken inside the media actor (the shell); the offerer of a plain relay
            // goes through the registry's bridge. Both are ended by the engine.
            let Command::AttachWsBridge(attach) =
                super::ws_takeover_actor::attach_command(&rig, &bot)
            else {
                unreachable!("an attach_ws_bridge");
            };
            let attached = rig
                .engine
                .handle(
                    CLIENT,
                    Command::AttachWsBridge(attach.with_party(TakeoverParty::Answerer)),
                )
                .await;
            assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
            let started = std::time::Instant::now();
            if end == "detach" {
                let detached = rig
                    .engine
                    .handle(CLIENT, super::ws_takeover_actor::detach_command(&rig))
                    .await;
                assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
            } else {
                delete(&rig.engine, rig.call_id).await;
            }
            assert!(
                started.elapsed() < PROMPT,
                "{end} waited {:?} on a silent bot",
                started.elapsed()
            );
            wait_for_close(end, || {
                bot.closed_politely
                    .load(std::sync::atomic::Ordering::Acquire)
            })
            .await;
        }
    })
    .await
    .expect("within the bound");
}

/// Deleting several calls that each have a silent bot joined takes no longer than deleting them with
/// none: the reap and consent sweeps, which delete serially, are not held up by the bots.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_calls_with_silent_joined_bots_is_not_stalled_by_them() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rigs = Vec::new();
        for _ in 0..3 {
            let mut rig = plain_rig().await;
            rig.warm_up().await;
            let bot = silent_mono_bot().await;
            let attached = rig
                .engine
                .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
                .await;
            assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
            rigs.push(rig);
        }
        let started = std::time::Instant::now();
        for rig in &rigs {
            delete(&rig.engine, rig.call_id).await;
            assert_eq!(rig.engine.ws_join_count(), 0);
        }
        assert!(
            started.elapsed() < PROMPT,
            "three deletes waited {:?} on silent bots",
            started.elapsed()
        );
    })
    .await
    .expect("within the bound");
}

/// A join's detach answers at once on a silent bot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_detach_does_not_wait_for_a_silent_bot() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        let bot = silent_mono_bot().await;
        let attached = rig
            .engine
            .handle(CLIENT, join_command(&rig, &bot, WsBridgeMode::Join, None))
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        let started = std::time::Instant::now();
        let detached = rig
            .engine
            .handle(CLIENT, super::ws_join::detach_command(&rig))
            .await;
        assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
        assert!(started.elapsed() < PROMPT, "{:?}", started.elapsed());
        assert_eq!(rig.engine.ws_join_count(), 0);
    })
    .await
    .expect("within the bound");
}

/// Wait (bounded) until `closed` says the peer was sent a Close.
async fn wait_for_close(what: &str, mut closed: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !closed() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{what}: the peer was never sent a Close"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// An engine-initiated end of a split sends the bot a Close (RFC 6455 section 7.1.1), not a reset.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_split_detach_sends_the_bot_a_close() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        let bot = super::ws_split::bot().await;
        let attached = rig
            .engine
            .handle(CLIENT, super::ws_split::attach_command(&rig, &bot, None))
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        let detached = rig
            .engine
            .handle(CLIENT, super::ws_split::detach_command(&rig))
            .await;
        assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
        wait_for_close("split", || bot.seen.lock().expect("seen").closed_by_engine).await;
    })
    .await
    .expect("within the bound");
}

/// The same for a tee.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tee_detach_sends_the_server_a_close() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        let server = tee_server().await;
        let tapped = rig
            .engine
            .handle(CLIENT, tee_command(&rig, &server, None))
            .await;
        assert!(matches!(tapped, CmdResult::Ok { .. }), "{tapped:?}");
        let detached = rig
            .engine
            .handle(CLIENT, detach_tee_command(&rig, None))
            .await;
        assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
        wait_for_close("tee", || server.closed()).await;
    })
    .await
    .expect("within the bound");
}

/// And for the standalone bridge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_detach_sends_the_bot_a_close() {
    use futures_util::StreamExt;
    tokio::time::timeout(TEST_BOUND, async {
        let (engine, _a, _b) = two_party_relay("bridge-close").await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let uri = format!("ws://{}/bridge", listener.local_addr().expect("addr"));
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = closed.clone();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let socket = tokio_tungstenite::accept_async(stream)
                .await
                .expect("handshake");
            let (_sink, mut source) = socket.split();
            while let Some(Ok(message)) = source.next().await {
                if matches!(message, tokio_tungstenite::tungstenite::Message::Close(_)) {
                    seen.store(true, std::sync::atomic::Ordering::Release);
                }
            }
        });
        let attached = engine
            .handle(
                CLIENT,
                Command::AttachWsBridge(siphon_rtp_proto::WsBridgeAttach::new(
                    "bridge-close".into(),
                    "tag-a".into(),
                    uri,
                )),
            )
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        let detached = engine
            .handle(
                CLIENT,
                Command::DetachWsBridge {
                    call_id: "bridge-close".into(),
                    from_tag: "tag-a".into(),
                },
            )
            .await;
        assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
        wait_for_close("bridge", || {
            closed.load(std::sync::atomic::Ordering::Acquire)
        })
        .await;
    })
    .await
    .expect("within the bound");
}
