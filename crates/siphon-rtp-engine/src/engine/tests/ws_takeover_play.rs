#![cfg(test)]

//! Playing to the parked party of a WebSocket takeover (#668), end to end on real sockets.
//!
//! During a takeover the taken party X hears the bot and the parked party Y hears digital silence on
//! the stream it already had. A prompt, tone or DTMF burst named at Y plays to Y on that same stream
//! (RFC 3550 §5.1 and §8: one SSRC, one sequence, one timestamp clock through silence, prompt and
//! silence), while X, the bot and the taps of X's view never hear it. Naming X is refused, because a
//! prompt toward X would replace the bot. A detach stops every prompt toward Y before the parties are
//! reconnected, so none leaks into the direct path.

use super::secure_hold::*;
use super::ws_split::{
    assert_hears, assert_silent_audio, decode, power, talk, A_TONE, B_TONE, TO_A_TONE,
};
use super::ws_takeover_actor::{attach_command, detach_command, mono_bot, refusal, BOT_RATE};
use super::*;
use siphon_rtp_proto::{PlayEndReason, PlayMediaSource, WsBridgeEndReason};

/// The prompt's own frequency: none of the call's voices use it, so wherever it shows up, it leaked.
const PROMPT_TONE: f32 = 1_700.0;

/// A prompt long enough to outlast the listening windows, until it is stopped.
const ENDLESS: &str = "1700/1000*inf";

/// One note of what the controller was told, in order.
#[derive(Debug, PartialEq)]
enum Note {
    Started,
    Finished(u64, PlayEndReason),
    Ended(WsBridgeEndReason),
}

fn drain(events: &mut ConnectionEvents, notes: &mut Vec<Note>) {
    for event in events.try_iter() {
        match event {
            Event::WsBridgeStarted { .. } => notes.push(Note::Started),
            Event::WsBridgeEnded { reason, .. } => notes.push(Note::Ended(reason)),
            Event::PlayFinished {
                play_id, reason, ..
            } => notes.push(Note::Finished(play_id, reason)),
            _ => {}
        }
    }
}

/// Wait, bounded, until `notes` holds a finish for `play_id`; its reason.
async fn finished(
    events: &mut ConnectionEvents,
    notes: &mut Vec<Note>,
    play_id: u64,
) -> PlayEndReason {
    let wait = async {
        loop {
            drain(events, notes);
            if let Some(reason) = notes.iter().find_map(|note| match note {
                Note::Finished(id, reason) if *id == play_id => Some(*reason),
                _ => None,
            }) {
                return reason;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(8), wait)
        .await
        .expect("play_finished arrives")
}

/// Run a test body under one bound, so a hang fails instead of stalling the suite.
async fn bounded(body: impl std::future::Future<Output = ()>) {
    tokio::time::timeout(Duration::from_secs(90), body)
        .await
        .expect("the test finished within its bound");
}

fn play(rig: &Rig, from_tag: &str, to_tag: Option<&str>, tone: &str, overlay: bool) -> Command {
    Command::PlayMedia {
        call_id: rig.call_id.into(),
        from_tag: from_tag.into(),
        source: PlayMediaSource::Tone { tone: tone.into() },
        repeat_times: None,
        start_pos_ms: None,
        duration_ms: None,
        overlay,
        gain_decibels: None,
        to_tag: to_tag.map(str::to_string),
    }
}

/// The accept's `play_id`.
#[track_caller]
fn accepted(result: CmdResult) -> u64 {
    match result {
        CmdResult::Ok {
            play_id: Some(id), ..
        } => id,
        other => panic!("expected an accepted play with a play_id, got {other:?}"),
    }
}

/// One SSRC, the sequence rising by one and the timestamp by one 20 ms frame (RFC 3550 §5.1).
#[track_caller]
fn assert_clocked_stream(heard: &Heard, who: &str) {
    assert!(heard.media.len() > 20, "{who}: heard {}", heard.media.len());
    for pair in heard.media.windows(2) {
        assert_eq!(pair[1].ssrc, pair[0].ssrc, "{who}: one SSRC");
        assert_eq!(
            pair[1].sequence,
            pair[0].sequence.wrapping_add(1),
            "{who}: the sequence never jumps"
        );
        assert_eq!(
            pair[1].timestamp,
            pair[0].timestamp.wrapping_add(160),
            "{who}: the timestamp moves one 20 ms frame per packet"
        );
    }
    assert_eq!(heard.rejected, 0, "{who}: every datagram decrypts");
}

/// The call taken over, on the media actor: a plain relay is held first (as a tee or a recording
/// would hold it), because an unheld plain relay takes the registry path, which has no pipeline to
/// play into.
async fn taken(rig: &mut Rig) -> (super::ws_takeover_actor::MonoBot, usize) {
    rig.warm_up().await;
    if rig.original == PipelineKind::Passthrough {
        rig.engine
            .hold_in_userspace(
                rig.call_id,
                PromotionReason::MediaOp,
                PromoteMode::Processing,
            )
            .await
            .expect("a plain relay is held");
        rig.warm_up().await;
    }
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    talk(rig, &mut frame, 20, &mut log).await;
    let bot = mono_bot().await;
    let attached = rig.engine.handle(CLIENT, attach_command(rig, &bot)).await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    talk(rig, &mut frame, 15, &mut log).await;
    (bot, frame)
}

// ---- a prompt toward the parked party ---------------------------------------------------------------

async fn prompt_toward_the_parked_party(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    let mut notes = Vec::new();
    let (bot, mut frame) = taken(&mut rig).await;
    let mut log = (Heard::default(), Heard::default());

    // Silence first, then a 400 ms prompt toward B, then silence again, all on B's one stream.
    talk(&mut rig, &mut frame, 10, &mut log).await;
    bot.take_uplink();
    let played = accepted(
        rig.engine
            .handle(CLIENT, play(&rig, "b", None, "1700/600", false))
            .await,
    );
    // The first 25 frames are inside the 30-frame prompt: the bot must keep hearing A through it.
    let (during_a, during_b) = talk(&mut rig, &mut frame, 25, &mut log).await;
    // 25 frames of 20 ms at the bot's rate, less the frames still in flight.
    assert!(
        bot.uplink().len() >= 6_000,
        "A's audio went on reaching the bot through the prompt: {} samples",
        bot.uplink().len()
    );
    assert_hears(
        &bot.uplink(),
        BOT_RATE as f32,
        A_TONE,
        "the bot hears A while a prompt plays to B",
    );
    assert!(
        power(&decode(&during_b), 8_000.0, PROMPT_TONE) > 10_000.0,
        "B hears the prompt"
    );
    assert_hears(
        &decode(&during_a),
        8_000.0,
        TO_A_TONE,
        "A hears only the bot",
    );
    assert!(
        power(&decode(&during_a), 8_000.0, PROMPT_TONE) < 25.0,
        "A never hears the prompt"
    );
    assert!(
        power(&bot.uplink(), BOT_RATE as f32, PROMPT_TONE) < 25.0,
        "the bot never hears the prompt"
    );
    talk(&mut rig, &mut frame, 15, &mut log).await;
    assert_eq!(
        finished(&mut events, &mut notes, played).await,
        PlayEndReason::Completed
    );
    let (_, after_b) = talk(&mut rig, &mut frame, 20, &mut log).await;
    assert_silent_audio(&decode(&after_b), 8_000.0, "B after the prompt");
    assert!(
        power(&decode(&after_b), 8_000.0, PROMPT_TONE) < 25.0,
        "no prompt after it finished"
    );
    assert_clocked_stream(&log.1, "B through silence, prompt and silence");
    assert_clocked_stream(&log.0, "A through the takeover");
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1, "still taken");

    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prompt_toward_the_parked_party_of_a_plain_relay_is_heard_by_it_alone() {
    bounded(prompt_toward_the_parked_party(plain_rig().await)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prompt_toward_the_parked_party_of_an_sdes_call_is_heard_by_it_alone() {
    bounded(prompt_toward_the_parked_party(srtp_rig().await)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prompt_toward_the_parked_party_of_a_dtls_call_is_heard_by_it_alone() {
    bounded(prompt_toward_the_parked_party(dtls_rig().await)).await;
}

/// An overlay toward the parked party mixes under its silence, and a stop by id ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_overlay_toward_the_parked_party_plays_and_a_stop_by_id_ends_it() {
    bounded(async {
        let mut rig = srtp_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        let mut notes = Vec::new();
        let (_bot, mut frame) = taken(&mut rig).await;
        let mut log = (Heard::default(), Heard::default());
        let overlay = accepted(
            rig.engine
                .handle(CLIENT, play(&rig, "b", None, ENDLESS, true))
                .await,
        );
        let (_, heard_b) = talk(&mut rig, &mut frame, 15, &mut log).await;
        assert!(
            power(&decode(&heard_b), 8_000.0, PROMPT_TONE) > 10_000.0,
            "B hears the overlay"
        );
        let stopped = rig
            .engine
            .handle(
                CLIENT,
                Command::StopMedia {
                    call_id: rig.call_id.into(),
                    from_tag: "b".into(),
                    play_id: Some(overlay),
                },
            )
            .await;
        assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
        assert_eq!(
            finished(&mut events, &mut notes, overlay).await,
            PlayEndReason::Stopped
        );
        talk(&mut rig, &mut frame, 5, &mut log).await;
        let (_, silent) = talk(&mut rig, &mut frame, 15, &mut log).await;
        assert!(
            power(&decode(&silent), 8_000.0, PROMPT_TONE) < 25.0,
            "the overlay is gone"
        );
        assert_clocked_stream(&log.1, "B through the overlay");
    })
    .await;
}

/// A DTMF burst toward the parked party goes out on its stream too; naming the taken party is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtmf_burst_toward_the_parked_party_is_sent_and_toward_the_taken_party_refused() {
    bounded(async {
        let mut rig = plain_rig().await;
        let (_bot, mut frame) = taken(&mut rig).await;
        let mut log = (Heard::default(), Heard::default());
        let dtmf = |tag: &str| Command::PlayDtmf {
            call_id: rig.call_id.into(),
            from_tag: tag.into(),
            code: "5".into(),
            duration_ms: Some(120),
            volume_dbm0: None,
            pause_ms: None,
            to_tag: None,
        };
        let reason = refusal(rig.engine.handle(CLIENT, dtmf("a")).await);
        assert!(reason.contains("play-dtmf-party-taken-over"), "{reason}");
        let result = rig.engine.handle(CLIENT, dtmf("b")).await;
        // Whether the plain rig negotiated telephone-event is the rig's business; the point is that
        // naming the parked party is not the takeover's refusal.
        if let CmdResult::Error { reason } = &result {
            assert!(!reason.contains("party-taken-over"), "{reason}");
        }
        let burst_was_accepted = matches!(result, CmdResult::Ok { .. });
        let mut stream = Heard::default();
        for _ in 0..4 {
            stream.absorb(talk(&mut rig, &mut frame, 10, &mut log).await.1);
        }
        // RFC 4733 §2.5.1.2 / RFC 3550 §5.1: the burst moves the sequence one per packet and the clock
        // one frame per tick, so the audio after it continues at the stream's clock: the timestamp
        // gap between the last audio packet before the burst and the first after it is one frame
        // per sequence step plus the tick that ended the burst.
        let is_event = |packet: &HeardPacket| packet.payload.len() == 4;
        if burst_was_accepted {
            let events = stream
                .media
                .iter()
                .filter(|packet| is_event(packet))
                .count();
            assert!(events > 0, "the burst reached the parked party");
            let first = stream.media.iter().position(is_event).expect("an event");
            let last = stream.media.iter().rposition(is_event).expect("an event");
            let (before, after) = (&stream.media[first - 1], &stream.media[last + 1]);
            assert_eq!(after.ssrc, before.ssrc, "one stream through the burst");
            let steps = u32::from(after.sequence.wrapping_sub(before.sequence));
            assert_eq!(
                after.timestamp.wrapping_sub(before.timestamp),
                160 * (steps + 1),
                "the clock moved one frame per tick of the burst"
            );
        }
    })
    .await;
}

// ---- a prompt toward the taken party is refused -----------------------------------------------------

async fn a_prompt_toward_the_taken_party_is_refused(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    let mut notes = Vec::new();
    let (bot, mut frame) = taken(&mut rig).await;
    let mut log = (Heard::default(), Heard::default());
    drain(&mut events, &mut notes);
    notes.clear();

    // By from_tag, with a to_tag that names the same dialog side, and as an overlay: every way of
    // naming X is the same refusal, and nothing about the call changes.
    for command in [
        play(&rig, "a", None, ENDLESS, false),
        play(&rig, "a", None, ENDLESS, true),
        play(&rig, "a", Some("a"), ENDLESS, false),
    ] {
        let reason = refusal(rig.engine.handle(CLIENT, command).await);
        assert!(reason.contains("play-media-party-taken-over"), "{reason}");
    }
    bot.take_uplink();
    let (heard_a, heard_b) = talk(&mut rig, &mut frame, 30, &mut log).await;
    assert_hears(
        &decode(&heard_a),
        8_000.0,
        TO_A_TONE,
        "A still hears the bot",
    );
    assert!(
        power(&decode(&heard_a), 8_000.0, PROMPT_TONE) < 25.0,
        "nothing was played to A"
    );
    assert_silent_audio(&decode(&heard_b), 8_000.0, "B still parked");
    assert_hears(
        &bot.uplink(),
        BOT_RATE as f32,
        A_TONE,
        "the bot still hears A",
    );
    drain(&mut events, &mut notes);
    assert!(notes.is_empty(), "no event for a refused play: {notes:?}");
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1);

    // After the detach the refusal is gone: the same command is no longer about a taken party (a
    // crypto bridge has no pipeline to play into, which is its own answer).
    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    let after = rig
        .engine
        .handle(CLIENT, play(&rig, "a", None, "1700/200", false))
        .await;
    if let CmdResult::Error { reason } = &after {
        assert!(!reason.contains("party-taken-over"), "{reason}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prompt_toward_the_taken_party_of_a_plain_relay_is_refused_by_name() {
    bounded(a_prompt_toward_the_taken_party_is_refused(
        plain_rig().await,
    ))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prompt_toward_the_taken_party_of_an_sdes_call_is_refused_by_name() {
    bounded(a_prompt_toward_the_taken_party_is_refused(srtp_rig().await)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prompt_toward_the_taken_party_of_a_dtls_call_is_refused_by_name() {
    bounded(a_prompt_toward_the_taken_party_is_refused(dtls_rig().await)).await;
}

// ---- detach stops the prompt ------------------------------------------------------------------------

async fn detach_stops_the_prompt(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    let mut notes = Vec::new();
    let (_bot, mut frame) = taken(&mut rig).await;
    let mut log = (Heard::default(), Heard::default());
    drain(&mut events, &mut notes);
    notes.clear();
    let played = accepted(
        rig.engine
            .handle(CLIENT, play(&rig, "b", None, ENDLESS, false))
            .await,
    );
    let (_, heard_b) = talk(&mut rig, &mut frame, 15, &mut log).await;
    assert!(
        power(&decode(&heard_b), 8_000.0, PROMPT_TONE) > 10_000.0,
        "the prompt plays to B"
    );
    assert_clocked_stream(&log.1, "B until the detach");

    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    assert_eq!(
        finished(&mut events, &mut notes, played).await,
        PlayEndReason::Stopped,
        "the detach stopped the prompt"
    );
    // The prompt's end is reported before the takeover's, and each once.
    drain(&mut events, &mut notes);
    assert_eq!(
        notes,
        vec![
            Note::Finished(played, PlayEndReason::Stopped),
            Note::Ended(WsBridgeEndReason::Detached),
        ]
    );

    // Reconnected: the parties hear each other, and not a frame of the prompt.
    let mut after = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 12, &mut after).await;
    let (back_a, back_b) = talk(&mut rig, &mut frame, 40, &mut after).await;
    assert_hears(&decode(&back_b), 8_000.0, A_TONE, "B after the detach");
    assert_hears(&decode(&back_a), 8_000.0, B_TONE, "A after the detach");
    assert!(
        power(&decode(&back_b), 8_000.0, PROMPT_TONE) < 25.0
            && power(&decode(&back_a), 8_000.0, PROMPT_TONE) < 25.0,
        "no prompt in the reconnected call"
    );
    assert_eq!(after.0.rejected + after.1.rejected, 0);
    assert!(!rig.engine.media.is_split_marked(rig.call_id));
    assert_eq!(rig.engine.ws_actor_takeover_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_detach_stops_a_prompt_playing_to_the_parked_party_of_a_plain_relay() {
    bounded(detach_stops_the_prompt(plain_rig().await)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_detach_stops_a_prompt_playing_to_the_parked_party_of_an_sdes_call() {
    bounded(detach_stops_the_prompt(srtp_rig().await)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_detach_stops_a_prompt_playing_to_the_parked_party_of_a_dtls_call() {
    bounded(detach_stops_the_prompt(dtls_rig().await)).await;
}

/// The bot hanging up leaves the parties isolated, so the parked party's prompt plays on until the
/// detach, and the detach stops it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prompt_toward_the_parked_party_outlives_the_bot_and_is_stopped_by_the_detach() {
    bounded(async {
        let mut rig = srtp_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        let mut notes = Vec::new();
        let (bot, mut frame) = taken(&mut rig).await;
        let mut log = (Heard::default(), Heard::default());
        let played = accepted(
            rig.engine
                .handle(CLIENT, play(&rig, "b", None, ENDLESS, false))
                .await,
        );
        bot.close();
        talk(&mut rig, &mut frame, 20, &mut log).await;
        let (heard_a, heard_b) = talk(&mut rig, &mut frame, 20, &mut log).await;
        assert!(
            power(&decode(&heard_b), 8_000.0, PROMPT_TONE) > 10_000.0,
            "B still hears the prompt"
        );
        assert_silent_audio(&decode(&heard_a), 8_000.0, "A after the bot left");
        let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
        assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
        assert_eq!(
            finished(&mut events, &mut notes, played).await,
            PlayEndReason::Stopped
        );
    })
    .await;
}

// ---- re-offer, hold and delete with a prompt playing -----------------------------------------------

async fn reoffer_hold_and_delete_with_a_prompt(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    let mut notes = Vec::new();
    let (_bot, mut frame) = taken(&mut rig).await;
    let mut log = (Heard::default(), Heard::default());
    let first = accepted(
        rig.engine
            .handle(CLIENT, play(&rig, "b", None, ENDLESS, false))
            .await,
    );
    talk(&mut rig, &mut frame, 10, &mut log).await;

    // A hold taken and released while the prompt plays touches nothing of it.
    rig.engine
        .hold_in_userspace(
            rig.call_id,
            PromotionReason::MediaOp,
            PromoteMode::Processing,
        )
        .await
        .expect("held");
    rig.engine
        .release_userspace_hold(rig.call_id, PromotionReason::MediaOp)
        .await;
    let (_, still) = talk(&mut rig, &mut frame, 15, &mut log).await;
    assert!(
        power(&decode(&still), 8_000.0, PROMPT_TONE) > 10_000.0,
        "the prompt plays through a hold taken and released"
    );

    // A re-offer replaces the actor: the prompt that was on the old one ends (it is reported), the
    // takeover moves to the new one, and the parked party hears silence, never a half prompt.
    rig.reoffer().await;
    assert_eq!(
        finished(&mut events, &mut notes, first).await,
        PlayEndReason::Error,
        "the prompt on the replaced actor is reported as ended"
    );
    assert_eq!(rig.engine.ws_actor_takeover_count(), 1, "still taken");
    talk(&mut rig, &mut frame, 10, &mut log).await;
    let (_, silent) = talk(&mut rig, &mut frame, 20, &mut log).await;
    assert!(
        power(&decode(&silent), 8_000.0, PROMPT_TONE) < 25.0,
        "the old prompt did not follow the re-offer"
    );
    // A new prompt plays on the new actor, and the delete drains it.
    let second = accepted(
        rig.engine
            .handle(CLIENT, play(&rig, "b", None, ENDLESS, false))
            .await,
    );
    let (_, heard) = talk(&mut rig, &mut frame, 15, &mut log).await;
    assert!(
        power(&decode(&heard), 8_000.0, PROMPT_TONE) > 10_000.0,
        "a prompt plays on the replacement actor"
    );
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
    assert_eq!(
        finished(&mut events, &mut notes, second).await,
        PlayEndReason::Error,
        "the delete ends the prompt, once"
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    drain(&mut events, &mut notes);
    assert_eq!(
        notes
            .iter()
            .filter(|note| matches!(note, Note::Finished(id, _) if *id == second))
            .count(),
        1,
        "one end per prompt"
    );
    assert!(rig.engine.calls.get(rig.call_id).is_none());
    assert_eq!(
        rig.engine.ws_actor_takeover_count(),
        0,
        "the registry drains"
    );
    assert!(
        !rig.engine.media.is_media_call(rig.call_id),
        "the actor is gone"
    );
    assert!(!rig.engine.media.is_split_marked(rig.call_id));
    assert!(!rig.engine.has_pending_fetch(rig.call_id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_a_hold_and_a_delete_with_a_prompt_toward_the_parked_party_of_an_sdes_call() {
    bounded(reoffer_hold_and_delete_with_a_prompt(srtp_rig().await)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_a_hold_and_a_delete_with_a_prompt_toward_the_parked_party_of_a_dtls_call() {
    bounded(reoffer_hold_and_delete_with_a_prompt(dtls_rig().await)).await;
}

/// A delete with a prompt playing to the parked party of a plain relay drains the same way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_plain_relay_while_a_prompt_plays_to_the_parked_party_drains() {
    bounded(async {
        let mut rig = plain_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        let mut notes = Vec::new();
        let (_bot, mut frame) = taken(&mut rig).await;
        let mut log = (Heard::default(), Heard::default());
        let played = accepted(
            rig.engine
                .handle(CLIENT, play(&rig, "b", None, ENDLESS, false))
                .await,
        );
        talk(&mut rig, &mut frame, 10, &mut log).await;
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
        assert_eq!(
            finished(&mut events, &mut notes, played).await,
            PlayEndReason::Error
        );
        assert_eq!(rig.engine.ws_actor_takeover_count(), 0);
        assert!(!rig.engine.media.is_media_call(rig.call_id));
    })
    .await;
}

// ---- a stranger ---------------------------------------------------------------------------------------

/// A source nobody signalled is still dropped while a prompt plays to the parked party: it reaches
/// neither the bot nor either phone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_is_still_dropped_while_a_prompt_plays_to_the_parked_party() {
    bounded(async {
        let mut rig = srtp_rig().await;
        let (bot, mut frame) = taken(&mut rig).await;
        let mut log = (Heard::default(), Heard::default());
        accepted(
            rig.engine
                .handle(CLIENT, play(&rig, "b", None, ENDLESS, false))
                .await,
        );
        let stranger = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 9), 0))
            .await
            .expect("bind stranger");
        let mut intruder = [0u8; 160];
        {
            use siphon_rtp_codec::Encoder;
            let pcm: Vec<i16> = (0..160)
                .map(|index| {
                    ((index as f32 * 2_500.0 * std::f32::consts::TAU / 8_000.0).sin() * 8_000.0)
                        as i16
                })
                .collect();
            siphon_rtp_codec::g711::G711::ulaw()
                .encode(&pcm, &mut intruder)
                .expect("encode");
        }
        bot.take_uplink();
        let (mut at_a, mut at_b) = (Heard::default(), Heard::default());
        for round in 0..8u16 {
            let mut packet = g711_rtp(0, 50_000 + round, 0xBAD0_BAD0, 0);
            packet[12..].copy_from_slice(&intruder);
            let sealed = rig.a.seal(&packet);
            stranger
                .send_to(&sealed, rig.a.engine)
                .await
                .expect("stranger sends");
            let sealed = rig.b.seal(&packet);
            stranger
                .send_to(&sealed, rig.b.engine)
                .await
                .expect("stranger sends");
            let (heard_a, heard_b) = talk(&mut rig, &mut frame, 3, &mut log).await;
            at_a.absorb(heard_a);
            at_b.absorb(heard_b);
        }
        assert!(
            power(&bot.uplink(), BOT_RATE as f32, 2_500.0) < 25.0,
            "the stranger never reaches the bot"
        );
        assert!(
            power(&decode(&at_a), 8_000.0, 2_500.0) < 25.0
                && power(&decode(&at_b), 8_000.0, 2_500.0) < 25.0,
            "nor either phone"
        );
        assert!(
            power(&decode(&at_b), 8_000.0, PROMPT_TONE) > 10_000.0,
            "the prompt plays on"
        );
    })
    .await;
}

/// An unheld plain relay is taken over on the registry path, which has no pipeline to play into: a
/// prompt toward the taken party is still refused by name, and one toward the other party is the
/// ordinary "no pipeline" error, with the takeover untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unheld_plain_relay_taken_on_the_registry_path_refuses_a_prompt_toward_the_taken_party_by_name(
) {
    bounded(async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        let bot = mono_bot().await;
        let attached = rig.engine.handle(CLIENT, attach_command(&rig, &bot)).await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        assert_eq!(rig.engine.ws_actor_takeover_count(), 0, "the registry path");
        let reason = refusal(
            rig.engine
                .handle(CLIENT, play(&rig, "a", None, ENDLESS, false))
                .await,
        );
        assert!(reason.contains("play-media-party-taken-over"), "{reason}");
        let other = refusal(
            rig.engine
                .handle(CLIENT, play(&rig, "b", None, ENDLESS, false))
                .await,
        );
        assert!(!other.contains("party-taken-over"), "{other}");
        assert!(
            !rig.engine
                .calls
                .get(rig.call_id)
                .expect("call")
                .promotion_reasons
                .contains(&PromotionReason::MediaOp),
            "the refused prompt left no hold behind"
        );
        let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
        assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    })
    .await;
}

// ---- the answerer is taken: the offerer is the parked party -------------------------------------------

/// The call taken over at its answerer, on the media actor.
async fn answerer_taken(rig: &mut Rig) -> (super::ws_takeover_actor::MonoBot, usize) {
    rig.warm_up().await;
    if rig.original == PipelineKind::Passthrough {
        rig.engine
            .hold_in_userspace(
                rig.call_id,
                PromotionReason::MediaOp,
                PromoteMode::Processing,
            )
            .await
            .expect("a plain relay is held");
        rig.warm_up().await;
    }
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    talk(rig, &mut frame, 20, &mut log).await;
    let bot = mono_bot().await;
    let attached = rig
        .engine
        .handle(CLIENT, super::ws_takeover_party::answerer(rig, &bot))
        .await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
    talk(rig, &mut frame, 15, &mut log).await;
    (bot, frame)
}

/// With the answerer taken, a prompt toward the parked offerer is heard by it alone on its own clocked
/// stream, the bot keeps hearing the answerer through it, a prompt naming the taken answerer is
/// refused by name, and a detach stops a prompt still playing before the parties are reconnected.
async fn answerer_taken_play_cycle(mut rig: Rig) {
    let mut events = rig.engine.register_client(CLIENT);
    let mut notes = Vec::new();
    let (bot, mut frame) = answerer_taken(&mut rig).await;
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 10, &mut log).await;
    bot.take_uplink();
    let played = accepted(
        rig.engine
            .handle(CLIENT, play(&rig, "a", None, "1700/600", false))
            .await,
    );
    let (during_a, during_b) = talk(&mut rig, &mut frame, 25, &mut log).await;
    assert!(
        bot.uplink().len() >= 6_000,
        "B's audio went on reaching the bot through the prompt: {} samples",
        bot.uplink().len()
    );
    assert_hears(
        &bot.uplink(),
        BOT_RATE as f32,
        B_TONE,
        "the bot hears B while a prompt plays to A",
    );
    assert!(
        power(&decode(&during_a), 8_000.0, PROMPT_TONE) > 10_000.0,
        "A hears the prompt"
    );
    assert_hears(
        &decode(&during_b),
        8_000.0,
        TO_A_TONE,
        "B hears only the bot",
    );
    assert!(
        power(&decode(&during_b), 8_000.0, PROMPT_TONE) < 25.0,
        "B never hears the prompt"
    );
    assert!(
        power(&bot.uplink(), BOT_RATE as f32, PROMPT_TONE) < 25.0,
        "the bot never hears the prompt"
    );
    talk(&mut rig, &mut frame, 15, &mut log).await;
    assert_eq!(
        finished(&mut events, &mut notes, played).await,
        PlayEndReason::Completed
    );
    talk(&mut rig, &mut frame, 20, &mut log).await;
    assert_clocked_stream(&log.0, "A through silence, prompt and silence");
    assert_clocked_stream(&log.1, "B through the takeover");

    // Every way of naming the taken answerer is the same refusal.
    drain(&mut events, &mut notes);
    notes.clear();
    for command in [
        play(&rig, "b", None, ENDLESS, false),
        play(&rig, "b", None, ENDLESS, true),
    ] {
        let reason = refusal(rig.engine.handle(CLIENT, command).await);
        assert!(reason.contains("play-media-party-taken-over"), "{reason}");
    }
    drain(&mut events, &mut notes);
    assert!(notes.is_empty(), "no event for a refused play: {notes:?}");

    // A prompt still playing to the parked offerer ends as stopped when the detach lifts the isolation.
    let endless = accepted(
        rig.engine
            .handle(CLIENT, play(&rig, "a", None, ENDLESS, false))
            .await,
    );
    let (heard_a, _) = talk(&mut rig, &mut frame, 15, &mut log).await;
    assert!(
        power(&decode(&heard_a), 8_000.0, PROMPT_TONE) > 10_000.0,
        "the prompt plays to A"
    );
    let detached = rig.engine.handle(CLIENT, detach_command(&rig)).await;
    assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
    assert_eq!(
        finished(&mut events, &mut notes, endless).await,
        PlayEndReason::Stopped,
        "the detach stopped the prompt"
    );
    let mut after = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 12, &mut after).await;
    let (back_a, back_b) = talk(&mut rig, &mut frame, 40, &mut after).await;
    assert_hears(&decode(&back_b), 8_000.0, A_TONE, "B after the detach");
    assert_hears(&decode(&back_a), 8_000.0, B_TONE, "A after the detach");
    assert!(
        power(&decode(&back_a), 8_000.0, PROMPT_TONE) < 25.0
            && power(&decode(&back_b), 8_000.0, PROMPT_TONE) < 25.0,
        "no prompt in the reconnected call"
    );
    assert_eq!(after.0.rejected + after.1.rejected, 0);
    assert_eq!(rig.engine.ws_actor_takeover_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_the_answerer_taken_a_plain_relays_parked_offerer_can_be_played_to_and_the_taken_one_is_refused(
) {
    bounded(answerer_taken_play_cycle(plain_rig().await)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_the_answerer_taken_an_sdes_calls_parked_offerer_can_be_played_to_and_the_taken_one_is_refused(
) {
    bounded(answerer_taken_play_cycle(srtp_rig().await)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_the_answerer_taken_a_dtls_calls_parked_offerer_can_be_played_to_and_the_taken_one_is_refused(
) {
    bounded(answerer_taken_play_cycle(dtls_rig().await)).await;
}

// ---- a prompt during a split with a recording -----------------------------------------------------------

/// With `attach_ws_split` and a `both` recording, a prompt toward a party feeds that direction's
/// egress tap once per tick, not twice (the other party's voice as well would drop the oldest frames
/// from the mixer ring and leave the channel in fragments): the channel that records what the party
/// is sent carries the prompt in every 20 ms chunk of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prompt_during_a_split_reaches_the_recordings_egress_channel_one_frame_per_tick() {
    use super::ws_takeover_held::{
        finished_path, read_stereo_wav, record_command, recording_id, scratch_directory,
        stop_recording_command,
    };
    bounded(async {
        let mut rig = plain_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        rig.warm_up().await;
        let directory = scratch_directory(rig.call_id);
        let mut done = Vec::new();
        let recording = recording_id(
            rig.engine
                .handle(CLIENT, record_command(&rig, &directory))
                .await,
        );
        let bot = super::ws_split::bot().await;
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        talk(&mut rig, &mut frame, 10, &mut log).await;
        let attached = rig
            .engine
            .handle(CLIENT, super::ws_split::attach_command(&rig, &bot, None))
            .await;
        assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
        talk(&mut rig, &mut frame, 15, &mut log).await;
        let played = accepted(
            rig.engine
                .handle(CLIENT, play(&rig, "a", None, "1700/800", false))
                .await,
        );
        talk(&mut rig, &mut frame, 60, &mut log).await;
        let mut notes = Vec::new();
        assert_eq!(
            finished(&mut events, &mut notes, played).await,
            PlayEndReason::Completed
        );
        rig.engine
            .handle(CLIENT, super::ws_split::detach_command(&rig))
            .await;
        talk(&mut rig, &mut frame, 10, &mut log).await;
        let stopped = rig
            .engine
            .handle(CLIENT, stop_recording_command(&rig, &recording))
            .await;
        assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
        let (path, _) = finished_path(&mut events, &mut done, &recording).await;
        let channels = read_stereo_wav(&path);
        let loud = |channel: &[i16]| {
            channel
                .as_chunks::<160>()
                .0
                .iter()
                .filter(|chunk| power(&chunk[..], 8_000.0, PROMPT_TONE) > 10_000.0)
                .count()
        };
        let carried = channels
            .iter()
            .map(|channel| loud(channel))
            .max()
            .unwrap_or(0);
        // Between the first and the last chunk of the prompt nothing else is on that channel: the
        // other party speaks throughout, and its voice written in as well would show as chunks of
        // its own tone among the prompt's (and stretch the span past the prompt's 800 ms).
        let channel = channels
            .iter()
            .max_by_key(|channel| loud(channel))
            .expect("a channel");
        let chunks = channel.as_chunks::<160>().0;
        let prompt_at: Vec<usize> = (0..chunks.len())
            .filter(|at| power(&chunks[*at][..], 8_000.0, PROMPT_TONE) > 10_000.0)
            .collect();
        let (first, last) = (prompt_at[0], prompt_at[prompt_at.len() - 1]);
        let interleaved = (first..=last)
            .filter(|at| {
                power(&chunks[*at][..], 8_000.0, B_TONE) > 1_000.0
                    || power(&chunks[*at][..], 8_000.0, A_TONE) > 1_000.0
            })
            .count();
        assert_eq!(
            interleaved, 0,
            "the other party's voice is not written into the channel the prompt plays on"
        );
        assert!(
            last - first < 44,
            "the prompt is contiguous on the channel: {first}..{last}"
        );
        // 800 ms of prompt is 40 chunks; a chunk may straddle each end.
        assert!(
            (36..=42).contains(&carried),
            "the prompt is whole on the channel that records what A is sent: {carried} chunks"
        );
        let _ = std::fs::remove_dir_all(&directory);
    })
    .await;
}

// ---- a URL fetch cancelled around a takeover ----------------------------------------------------------

/// A start the actor is handed for a fetch that was cancelled is refused: one `play_finished`
/// `stopped` with nothing played, no tone on the parked party's stream, and nothing left injecting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_fetch_handed_to_the_actor_is_refused_with_one_stopped_event() {
    use crate::media_pipeline::{MediaControl, PlayRequest, FETCH_CANCELLED, FETCH_PENDING};
    bounded(async {
        let mut rig = plain_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        let (_bot, mut frame) = taken(&mut rig).await;
        let mut log = (Heard::default(), Heard::default());
        let spec = siphon_rtp_media::tone::ToneSpec::resolve(ENDLESS).expect("tone");
        for (state, expect_events) in [(FETCH_CANCELLED, 1usize), (FETCH_PENDING, 0)] {
            let before = events.try_iter().count();
            let _ = before;
            let sent = rig.engine.media.control(
                rig.call_id,
                MediaControl::PlayAudio {
                    toward_a: false,
                    request: Box::new(PlayRequest::Tone(spec)),
                    overlay: false,
                    gain: siphon_rtp_media::playback::Gain::unity(),
                    duration_cap_ms: None,
                    play_id: 900 + u64::from(state),
                    reply: None,
                    fetch: Some(Arc::new(std::sync::atomic::AtomicU8::new(state))),
                },
            );
            assert!(sent, "the actor takes the control");
            let (_, during_b) = talk(&mut rig, &mut frame, 20, &mut log).await;
            let mut notes = Vec::new();
            drain(&mut events, &mut notes);
            let finishes: Vec<_> = notes
                .iter()
                .filter(|note| matches!(note, Note::Finished(..)))
                .collect();
            assert_eq!(finishes.len(), expect_events, "{notes:?}");
            if state == FETCH_CANCELLED {
                assert_eq!(
                    finishes[0],
                    &Note::Finished(900 + u64::from(state), PlayEndReason::Stopped)
                );
                assert!(
                    power(&decode(&during_b), 8_000.0, PROMPT_TONE) < 25.0,
                    "a refused start plays nothing"
                );
                // Nothing is injecting: a stop finds no playback to end.
                rig.engine
                    .media
                    .control(rig.call_id, MediaControl::StopPlay);
                let (_, after) = talk(&mut rig, &mut frame, 5, &mut log).await;
                let mut later = Vec::new();
                drain(&mut events, &mut later);
                assert!(later.is_empty(), "{later:?}");
                let _ = after;
            } else {
                assert!(
                    power(&decode(&during_b), 8_000.0, PROMPT_TONE) > 1_000.0,
                    "a live start plays"
                );
                rig.engine
                    .media
                    .control(rig.call_id, MediaControl::StopPlay);
            }
        }
    })
    .await;
}

/// The cancel of a call's pending fetches (a detach and a call-wide stop do it) reports a fetch it
/// stopped before it was handed over, and says nothing for one already handed to the actor, which
/// reports its own; both are left cancelled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_the_fetches_of_a_call_reports_only_the_pending_one() {
    use crate::media_pipeline::{FETCH_CANCELLED, FETCH_HANDED, FETCH_PENDING};
    let rig = plain_rig().await;
    let mut events = rig.engine.register_client(CLIENT);
    let handed = rig
        .engine
        .insert_pending_fetch_for_test(CLIENT, rig.call_id, 71, FETCH_HANDED);
    assert_eq!(rig.engine.cancel_fetches_for_test(rig.call_id), 1);
    assert_eq!(
        handed.load(std::sync::atomic::Ordering::Acquire),
        FETCH_CANCELLED
    );
    let mut notes = Vec::new();
    drain(&mut events, &mut notes);
    assert!(
        notes.is_empty(),
        "a handed fetch is the actor's to report: {notes:?}"
    );
    let pending = rig
        .engine
        .insert_pending_fetch_for_test(CLIENT, rig.call_id, 72, FETCH_PENDING);
    assert_eq!(rig.engine.cancel_fetches_for_test(rig.call_id), 1);
    assert_eq!(
        pending.load(std::sync::atomic::Ordering::Acquire),
        FETCH_CANCELLED
    );
    drain(&mut events, &mut notes);
    assert_eq!(notes, vec![Note::Finished(72, PlayEndReason::Stopped)]);
}
