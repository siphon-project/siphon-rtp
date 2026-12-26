#![cfg(test)]

//! The attach contract's `mode` and `whisper_to` before the engine can join a call: every mode but
//! the takeover is refused by name, and a refused attach changes nothing (no party is parked, no
//! bot is dialled).

use super::secure_hold::*;
use super::ws_takeover_actor::{attach_command, mono_bot, refusal, MonoBot};
use super::*;
use siphon_rtp_proto::{TakeoverParty, WsBridgeMode};

const TEST_BOUND: Duration = Duration::from_secs(120);

/// [`attach_command`] with `mode` and `whisper_to` set as given.
fn attach_with(
    rig: &Rig,
    bot: &MonoBot,
    mode: Option<WsBridgeMode>,
    whisper_to: Option<TakeoverParty>,
) -> Command {
    let Command::AttachWsBridge(mut attach) = attach_command(rig, bot) else {
        unreachable!("attach_command builds an attach_ws_bridge");
    };
    attach.mode = mode;
    attach.whisper_to = whisper_to;
    Command::AttachWsBridge(attach)
}

async fn assert_refused(
    mode: Option<WsBridgeMode>,
    whisper_to: Option<TakeoverParty>,
    token: &str,
) {
    let rig = srtp_rig().await;
    let bot = mono_bot().await;
    let reason = refusal(
        rig.engine
            .handle(CLIENT, attach_with(&rig, &bot, mode, whisper_to))
            .await,
    );
    assert!(reason.contains(token), "{mode:?}/{whisper_to:?}: {reason}");
    assert!(
        bot.seen.lock().expect("seen").start.is_none(),
        "a refused attach never dials the bot"
    );
    assert_eq!(rig.engine.ws_actor_takeover_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_and_whisper_are_refused_until_the_engine_can_join() {
    tokio::time::timeout(TEST_BOUND, async {
        assert_refused(
            Some(WsBridgeMode::Join),
            None,
            "ws-takeover-join-unavailable",
        )
        .await;
        assert_refused(
            Some(WsBridgeMode::Whisper),
            Some(TakeoverParty::Offerer),
            "ws-takeover-join-unavailable",
        )
        .await;
    })
    .await
    .expect("within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whisper_without_a_target_and_a_target_without_whisper_are_refused() {
    tokio::time::timeout(TEST_BOUND, async {
        assert_refused(
            Some(WsBridgeMode::Whisper),
            None,
            "ws-takeover-whisper-to-missing",
        )
        .await;
        for mode in [None, Some(WsBridgeMode::Takeover), Some(WsBridgeMode::Join)] {
            assert_refused(
                mode,
                Some(TakeoverParty::Answerer),
                "ws-takeover-whisper-to-unexpected",
            )
            .await;
        }
    })
    .await
    .expect("within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_explicit_takeover_mode_still_takes_over() {
    tokio::time::timeout(TEST_BOUND, async {
        let rig = srtp_rig().await;
        let bot = mono_bot().await;
        let result = rig
            .engine
            .handle(
                CLIENT,
                attach_with(&rig, &bot, Some(WsBridgeMode::Takeover), None),
            )
            .await;
        assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
        assert_eq!(rig.engine.ws_actor_takeover_count(), 1);
    })
    .await
    .expect("within the bound");
}
