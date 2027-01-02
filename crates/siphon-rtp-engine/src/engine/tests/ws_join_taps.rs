#![cfg(test)]

//! What the taps of a call carry while a bot is joined (`attach_ws_bridge` with `mode: join | whisper`).
//!
//! Recordings and interceptions mirror what each party heard, and the bot is recorded exactly once,
//! on the heard channel of its hearer: the offerer for a join and for a whisper to the offerer, the
//! answerer for a whisper to the answerer. The bot says [`TO_A_TONE`], the offerer [`A_TONE`] and the
//! answerer [`B_TONE`], so every channel is read for the voices it carries.
//!
//! * recording and tee, started before the join, or during it (also while the bot is still being
//!   dialled), on a plain relay and on an SDES bridge;
//! * every end of the join (detach, the bot closing, a wedged actor) gives the channels back: no tap
//!   stays muted;
//! * SIPREC is each party's own stream, a pcap capture is the wire, an interception is what the
//!   target hears: none of them is changed by the view.

use super::secure_hold::*;
use super::ws_join::{
    assert_has_tone, assert_lacks_tone, detach_command, join_command, restore_until_no_joins,
    steady, TEST_BOUND,
};
use super::ws_join_followups::{take_x3, transcoding_rig, x3_pcm};
use super::ws_split::{power, talk, wait_for, A_TONE, B_TONE, TO_A_TONE};
use super::ws_takeover_actor::{mono_bot, mono_bot_after, MonoBot};
use super::ws_takeover_held::{
    collect_datagrams, detach_tee_command, finished_path, pump_phones, read_stereo_wav,
    record_command, recording_id, recordings_finished, scratch_directory, stop_recording_command,
    streams_of, tee_command, tee_server, TeeServer,
};
use super::*;
use siphon_rtp_proto::{TakeoverParty, WsBridgeMode};

fn assert_ok(result: &CmdResult) {
    assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
}

/// A chunk of 20 ms at 8 kHz that carries `tone`: a tone at the level the test voices speak at is
/// two orders of magnitude over the leak of another tone into the window.
fn carries(chunk: &[i16], tone: f32) -> bool {
    power(chunk, 8_000.0, tone) > 1_000_000.0
}

/// How many 20 ms chunks of `samples` carry `tone`.
pub(super) fn chunks_with(samples: &[i16], tone: f32) -> usize {
    samples
        .as_chunks::<160>()
        .0
        .iter()
        .filter(|chunk| carries(&chunk[..], tone))
        .count()
}

/// The last `chunks` chunks of `samples`.
fn tail(samples: &[i16], chunks: usize) -> &[i16] {
    &samples[samples.len().saturating_sub(chunks * 160)..]
}

async fn join_with(rig: &Rig, mode: WsBridgeMode, whisper_to: Option<TakeoverParty>) -> MonoBot {
    let bot = mono_bot().await;
    let attached = rig
        .engine
        .handle(CLIENT, join_command(rig, &bot, mode, whisper_to))
        .await;
    assert_ok(&attached);
    bot
}

/// Which file channel carries the hearer's side of the call: channel 0 is the offerer's, 1 the
/// answerer's heard side. A recording or tee has the offerer's voice on 0 and what the offerer hears
/// on 1; the bot is on the channel of the party that hears it, swapped for the answerer.
fn bot_channel(hearer: TakeoverParty) -> usize {
    match hearer {
        TakeoverParty::Offerer => 1,
        TakeoverParty::Answerer => 0,
    }
}

// ---- a recording started before the join -------------------------------------------------------------------

/// Record the call (both parties, stereo), run a bot through it and return the file's channels.
async fn recorded_bot_call(
    mut rig: Rig,
    mode: WsBridgeMode,
    whisper_to: Option<TakeoverParty>,
) -> [Vec<i16>; 2] {
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let directory = scratch_directory(rig.call_id);
    let recording = recording_id(
        rig.engine
            .handle(CLIENT, record_command(&rig, &directory))
            .await,
    );
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    talk(&mut rig, &mut frame, 15, &mut log).await;
    let bot = join_with(&rig, mode, whisper_to).await;
    talk(&mut rig, &mut frame, 70, &mut log).await;
    assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
    drop(bot);
    talk(&mut rig, &mut frame, 30, &mut log).await;
    let stopped = rig
        .engine
        .handle(CLIENT, stop_recording_command(&rig, &recording))
        .await;
    assert_ok(&stopped);
    let mut finished = Vec::new();
    let (path, _) = finished_path(&mut events, &mut finished, &recording).await;
    let channels = read_stereo_wav(&path);
    let _ = std::fs::remove_dir_all(&directory);
    assert_eq!(rig.kind(), rig.original, "nothing holds the call after");
    assert_eq!(log.0.rejected + log.1.rejected, 0);
    channels
}

/// The offerer's own voice never carries the bot, and what the offerer hears does, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_join_bot_on_offerer_heard_channel() {
    tokio::time::timeout(TEST_BOUND, async {
        let [ingress, heard] = recorded_bot_call(plain_rig().await, WsBridgeMode::Join, None).await;
        assert!(
            chunks_with(&heard, TO_A_TONE) >= 30,
            "what the offerer hears carries the bot: {} chunks",
            chunks_with(&heard, TO_A_TONE)
        );
        assert_eq!(
            chunks_with(&ingress, TO_A_TONE),
            0,
            "the bot is recorded once: the offerer's own channel has none of it"
        );
        assert!(
            chunks_with(&ingress, A_TONE) >= 60,
            "the offerer's voice throughout: {}",
            chunks_with(&ingress, A_TONE)
        );
        assert!(
            chunks_with(&heard, B_TONE) >= 60,
            "the other party is on what the offerer hears throughout"
        );
        assert_eq!(
            chunks_with(tail(&heard, 8), TO_A_TONE),
            0,
            "and the bot is off it after the detach"
        );
    })
    .await
    .expect("within the bound");
}

/// The bot is on the answerer's heard channel, which the offerer's ingress would otherwise fill, and
/// never on the offerer's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_whisper_answerer_bot_on_the_answerers_heard_channel_only() {
    tokio::time::timeout(TEST_BOUND, async {
        let [answerer_heard, offerer_heard] = recorded_bot_call(
            plain_rig().await,
            WsBridgeMode::Whisper,
            Some(TakeoverParty::Answerer),
        )
        .await;
        assert!(
            chunks_with(&answerer_heard, TO_A_TONE) >= 30,
            "the answerer's heard channel carries the bot: {}",
            chunks_with(&answerer_heard, TO_A_TONE)
        );
        assert!(
            chunks_with(&answerer_heard, A_TONE) >= 60,
            "with the offerer's voice the answerer hears, before, during and after"
        );
        assert_eq!(
            chunks_with(&offerer_heard, TO_A_TONE),
            0,
            "the offerer does not hear the whisper, so its channel has no bot"
        );
        assert!(chunks_with(&offerer_heard, B_TONE) >= 60);
        assert_eq!(
            chunks_with(tail(&answerer_heard, 8), TO_A_TONE),
            0,
            "the channel is the offerer's voice again after the detach"
        );
        assert!(
            chunks_with(tail(&answerer_heard, 8), A_TONE) >= 6,
            "not muted: the offerer is on it again"
        );
    })
    .await
    .expect("within the bound");
}

/// A whisper to the offerer is on what the offerer hears and nowhere on the answerer's channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whisper_to_offerer_the_answerers_channel_has_no_bot() {
    tokio::time::timeout(TEST_BOUND, async {
        let [answerers_channel, offerer_heard] = recorded_bot_call(
            plain_rig().await,
            WsBridgeMode::Whisper,
            Some(TakeoverParty::Offerer),
        )
        .await;
        assert_eq!(
            chunks_with(&answerers_channel, TO_A_TONE),
            0,
            "channel 0 is what the answerer hears: no bot"
        );
        assert!(chunks_with(&answerers_channel, A_TONE) >= 60);
        assert!(
            chunks_with(&offerer_heard, TO_A_TONE) >= 30,
            "the offerer hears the whisper, and so does its recorded channel"
        );
    })
    .await
    .expect("within the bound");
}

/// A recording of an SDES bridge carries the other party's plaintext as the heard channel: the join
/// swaps it for the egress toward the hearer, and the swap is the same one for a whisper.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recording_of_an_sdes_bridge_carries_the_bot_on_its_hearers_channel_once() {
    tokio::time::timeout(TEST_BOUND, async {
        for (mode, whisper_to, hearer) in [
            (WsBridgeMode::Join, None, TakeoverParty::Offerer),
            (
                WsBridgeMode::Whisper,
                Some(TakeoverParty::Answerer),
                TakeoverParty::Answerer,
            ),
        ] {
            let channels = recorded_bot_call(srtp_rig().await, mode, whisper_to).await;
            let with_bot = bot_channel(hearer);
            assert!(
                chunks_with(&channels[with_bot], TO_A_TONE) >= 30,
                "{mode:?}: the hearer's channel carries the bot: {}",
                chunks_with(&channels[with_bot], TO_A_TONE)
            );
            assert_eq!(
                chunks_with(&channels[1 - with_bot], TO_A_TONE),
                0,
                "{mode:?}: and the other channel none"
            );
            assert_eq!(
                chunks_with(tail(&channels[with_bot], 8), TO_A_TONE),
                0,
                "{mode:?}: the bot is off after the detach"
            );
            let voice = if hearer == TakeoverParty::Offerer {
                B_TONE
            } else {
                A_TONE
            };
            assert!(
                chunks_with(tail(&channels[with_bot], 8), voice) >= 6,
                "{mode:?}: the other party is on the hearer's channel again, not muted"
            );
        }
    })
    .await
    .expect("within the bound");
}

// ---- a tee ------------------------------------------------------------------------------------------------

/// The samples of channel `channel` of a tee's stream between audio frames `from` and `to`.
pub(super) fn window(server: &TeeServer, channel: usize, from: usize, to: usize) -> Vec<i16> {
    server
        .audio()
        .into_iter()
        .skip(from)
        .take(to.saturating_sub(from))
        .flat_map(|(_, samples)| samples.into_iter().skip(channel).step_by(2))
        .collect()
}

/// Where in a tee's stream each stretch of a join cycle ended.
struct Marks {
    during: (usize, usize),
    after: (usize, usize),
}

/// Run a bot through a call a tee taps: the tee starts `before` the join or during it.
async fn tee_through_a_join(
    mut rig: Rig,
    (mode, whisper_to): (WsBridgeMode, Option<TakeoverParty>),
    tee_starts_before: bool,
) -> (TeeServer, Marks) {
    rig.warm_up().await;
    let server = tee_server().await;
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    if tee_starts_before {
        assert_ok(
            &rig.engine
                .handle(CLIENT, tee_command(&rig, &server, None))
                .await,
        );
        talk(&mut rig, &mut frame, 10, &mut log).await;
    }
    let _bot = join_with(&rig, mode, whisper_to).await;
    if !tee_starts_before {
        assert_ok(
            &rig.engine
                .handle(CLIENT, tee_command(&rig, &server, None))
                .await,
        );
    }
    talk(&mut rig, &mut frame, 15, &mut log).await;
    let during_from = server.frame_count();
    talk(&mut rig, &mut frame, 50, &mut log).await;
    let during_to = server.frame_count();
    assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
    talk(&mut rig, &mut frame, 15, &mut log).await;
    let after_from = server.frame_count();
    talk(&mut rig, &mut frame, 40, &mut log).await;
    let after_to = server.frame_count();
    assert_eq!(server.controls("start"), 1, "one stream, no second start");
    assert_eq!(server.controls("stop"), 0, "never stopped while it ran");
    assert_eq!(log.0.rejected + log.1.rejected, 0);
    assert_ok(
        &rig.engine
            .handle(CLIENT, detach_tee_command(&rig, None))
            .await,
    );
    assert_eq!(rig.kind(), rig.original, "nothing holds the call after");
    (
        server,
        Marks {
            during: (during_from, during_to),
            after: (after_from, after_to),
        },
    )
}

/// The bot is on the hearer's channel while it lasts and on neither after it.
fn assert_tee_view(server: &TeeServer, marks: &Marks, hearer: TakeoverParty, what: &str) {
    let heard = bot_channel(hearer);
    // The voice of the party the hearer hears besides the bot.
    let voice = match hearer {
        TakeoverParty::Offerer => B_TONE,
        TakeoverParty::Answerer => A_TONE,
    };
    let during = window(server, heard, marks.during.0, marks.during.1);
    let other = window(server, 1 - heard, marks.during.0, marks.during.1);
    assert!(
        chunks_with(&during, TO_A_TONE) >= 25,
        "{what}: the hearer's channel carries the bot: {}",
        chunks_with(&during, TO_A_TONE)
    );
    assert!(
        chunks_with(&during, voice) >= 25,
        "{what}: with the other party the hearer hears"
    );
    assert_eq!(
        chunks_with(&other, TO_A_TONE),
        0,
        "{what}: the other channel never carries the bot"
    );
    for channel in 0..2 {
        let after = window(server, channel, marks.after.0, marks.after.1);
        assert_eq!(
            chunks_with(&after, TO_A_TONE),
            0,
            "{what}: no bot on channel {channel} after the detach"
        );
    }
    let after = window(server, heard, marks.after.0, marks.after.1);
    assert!(
        chunks_with(&after, voice) >= 25,
        "{what}: the hearer's channel carries the other party again after the detach, not muted: {}",
        chunks_with(&after, voice)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tee_attached_mid_join_gets_the_view_of_the_offerer() {
    tokio::time::timeout(TEST_BOUND, async {
        let (server, marks) =
            tee_through_a_join(plain_rig().await, (WsBridgeMode::Join, None), false).await;
        assert_tee_view(&server, &marks, TakeoverParty::Offerer, "mid-join, plain");
    })
    .await
    .expect("within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tee_attached_mid_whisper_to_the_answerer_gets_the_answerers_view() {
    tokio::time::timeout(TEST_BOUND, async {
        let (server, marks) = tee_through_a_join(
            plain_rig().await,
            (WsBridgeMode::Whisper, Some(TakeoverParty::Answerer)),
            false,
        )
        .await;
        assert_tee_view(
            &server,
            &marks,
            TakeoverParty::Answerer,
            "mid-whisper, plain",
        );
    })
    .await
    .expect("within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tee_attached_before_the_join_is_given_the_view_and_gives_it_back() {
    tokio::time::timeout(TEST_BOUND, async {
        for (rig, what) in [(plain_rig().await, "plain"), (srtp_rig().await, "sdes")] {
            let (server, marks) = tee_through_a_join(
                rig,
                (WsBridgeMode::Whisper, Some(TakeoverParty::Answerer)),
                true,
            )
            .await;
            assert_tee_view(&server, &marks, TakeoverParty::Answerer, what);
        }
        let (server, marks) =
            tee_through_a_join(srtp_rig().await, (WsBridgeMode::Join, None), true).await;
        assert_tee_view(&server, &marks, TakeoverParty::Offerer, "sdes join");
    })
    .await
    .expect("within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tee_attached_mid_join_on_an_sdes_call_gets_the_view() {
    tokio::time::timeout(TEST_BOUND, async {
        let (server, marks) =
            tee_through_a_join(srtp_rig().await, (WsBridgeMode::Join, None), false).await;
        assert_tee_view(&server, &marks, TakeoverParty::Offerer, "mid-join, sdes");
    })
    .await
    .expect("within the bound");
}

// ---- a recording started during the join --------------------------------------------------------------------

/// A recording that starts while the bot is joined (to the answerer) has the bot on its answerer
/// channel from its first frame, and the offerer again after the detach.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recording_attached_mid_join_gets_the_view() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        rig.warm_up().await;
        let directory = scratch_directory(rig.call_id);
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        talk(&mut rig, &mut frame, 10, &mut log).await;
        let _bot = join_with(&rig, WsBridgeMode::Whisper, Some(TakeoverParty::Answerer)).await;
        talk(&mut rig, &mut frame, 10, &mut log).await;
        let recording = recording_id(
            rig.engine
                .handle(CLIENT, record_command(&rig, &directory))
                .await,
        );
        talk(&mut rig, &mut frame, 50, &mut log).await;
        assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
        talk(&mut rig, &mut frame, 30, &mut log).await;
        assert_ok(
            &rig.engine
                .handle(CLIENT, stop_recording_command(&rig, &recording))
                .await,
        );
        let mut finished = Vec::new();
        let (path, _) = finished_path(&mut events, &mut finished, &recording).await;
        let [answerer_heard, offerer_heard] = read_stereo_wav(&path);
        assert!(
            chunks_with(&answerer_heard, TO_A_TONE) >= 25,
            "the answerer's channel carries the bot from the recording's start: {}",
            chunks_with(&answerer_heard, TO_A_TONE)
        );
        assert_eq!(chunks_with(&offerer_heard, TO_A_TONE), 0);
        assert!(chunks_with(&answerer_heard, A_TONE) >= 60);
        assert_eq!(chunks_with(tail(&answerer_heard, 8), TO_A_TONE), 0);
        assert!(
            chunks_with(tail(&answerer_heard, 8), A_TONE) >= 6,
            "not muted"
        );
        assert_eq!(rig.kind(), rig.original);
        let _ = std::fs::remove_dir_all(&directory);
    })
    .await
    .expect("within the bound");
}

/// A recording that starts while the bot is still being dialled (the join is attaching) is pending
/// when the join reads the call's taps, then waits for the join and gets the same view: the bot is
/// on its answerer channel, and the file is one file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recording_pending_while_the_bot_joins_gets_the_view() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        rig.warm_up().await;
        let directory = scratch_directory(rig.call_id);
        let release = Arc::new(tokio::sync::Notify::new());
        let bot = mono_bot_after(Some(release.clone())).await;
        let attach = join_command(
            &rig,
            &bot,
            WsBridgeMode::Whisper,
            Some(TakeoverParty::Answerer),
        );
        let record = record_command(&rig, &directory);
        let stop = std::sync::atomic::AtomicBool::new(false);
        let mut frame = 0usize;
        let engine = &rig.engine;
        let (a, b) = (&mut rig.a, &mut rig.b);
        let scenario = async {
            let joining = Box::pin(engine.handle(CLIENT, attach));
            let recording = async {
                // While the join is dialling: the recording starts and waits for it.
                tokio::time::sleep(Duration::from_millis(200)).await;
                let started = Box::pin(engine.handle(CLIENT, record)).await;
                tokio::time::sleep(Duration::from_millis(1_200)).await;
                started
            };
            let releasing = async {
                tokio::time::sleep(Duration::from_millis(700)).await;
                release.notify_one();
            };
            let (joined, started, ()) = tokio::join!(joining, recording, releasing);
            stop.store(true, std::sync::atomic::Ordering::Release);
            (joined, started)
        };
        let scenario = async {
            tokio::time::timeout(Duration::from_secs(60), scenario)
                .await
                .expect("the scenario finished")
        };
        let (_, (joined, started)) = tokio::join!(pump_phones(a, b, &stop, &mut frame), scenario);
        assert_ok(&joined);
        let recording = recording_id(started);
        assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
        assert_ok(
            &rig.engine
                .handle(CLIENT, stop_recording_command(&rig, &recording))
                .await,
        );
        let mut finished = Vec::new();
        let (path, _) = finished_path(&mut events, &mut finished, &recording).await;
        let [answerer_heard, offerer_heard] = read_stereo_wav(&path);
        assert!(
            chunks_with(&answerer_heard, TO_A_TONE) >= 15,
            "the pending recording got the bot on the answerer's channel: {}",
            chunks_with(&answerer_heard, TO_A_TONE)
        );
        assert_eq!(chunks_with(&offerer_heard, TO_A_TONE), 0);
        let _ = std::fs::remove_dir_all(&directory);
    })
    .await
    .expect("within the bound");
}

// ---- every end of the join gives the channels back ----------------------------------------------------------

/// A tee on a whisper to the answerer: after `end` the caller channel is the offerer's voice again
/// and carries no bot, whichever way the join ended.
async fn channels_after_an_end(end: &str) {
    let mut rig = plain_rig().await;
    let mut events = rig.engine.register_client(CLIENT);
    rig.warm_up().await;
    let server = tee_server().await;
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    assert_ok(
        &rig.engine
            .handle(CLIENT, tee_command(&rig, &server, None))
            .await,
    );
    let directory = scratch_directory(rig.call_id);
    let recording = recording_id(
        rig.engine
            .handle(CLIENT, record_command(&rig, &directory))
            .await,
    );
    let bot = join_with(&rig, WsBridgeMode::Whisper, Some(TakeoverParty::Answerer)).await;
    talk(&mut rig, &mut frame, 40, &mut log).await;
    let carried = window(&server, 0, 0, server.frame_count());
    assert!(
        chunks_with(&carried, TO_A_TONE) >= 15,
        "{end}: the bot is on the caller channel while it lasts"
    );
    let wedged = match end {
        "detach" => {
            assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
            None
        }
        "the bot closing" => {
            bot.close();
            wait_for("the bot's socket to end", || {
                bot.ended.load(std::sync::atomic::Ordering::Acquire)
            })
            .await;
            restore_until_no_joins(&rig.engine, end).await;
            None
        }
        "a wedged actor" => {
            let (mailbox, unread) = rig
                .engine
                .media
                .wedge_mailbox(rig.call_id)
                .expect("an actor to wedge");
            for _ in 0..2 {
                let failed = rig.engine.handle(CLIENT, detach_command(&rig)).await;
                assert!(matches!(failed, CmdResult::Error { .. }), "{failed:?}");
            }
            assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
            Some((mailbox, unread))
        }
        other => panic!("unknown end {other}"),
    };
    assert_eq!(rig.engine.ws_join_count(), 0, "{end}: the join is gone");
    if let Some((mailbox, _unread)) = wedged {
        rig.engine.media.unwedge_mailbox(rig.call_id, mailbox);
    }
    talk(&mut rig, &mut frame, 15, &mut log).await;
    let from = server.frame_count();
    talk(&mut rig, &mut frame, 40, &mut log).await;
    let to = server.frame_count();
    for channel in 0..2 {
        let after = window(&server, channel, from, to);
        assert_eq!(
            chunks_with(&after, TO_A_TONE),
            0,
            "{end}: channel {channel} carries no bot after the end"
        );
    }
    let caller = window(&server, 0, from, to);
    assert!(
        chunks_with(&caller, A_TONE) >= 25,
        "{end}: the caller channel carries the offerer again, not muted: {}",
        chunks_with(&caller, A_TONE)
    );
    // The recording's sink on the bot's side went with the join: stopping it finishes the file, which
    // a sink left behind on any actor would hold open, and its answerer channel is the offerer again.
    assert_ok(
        &rig.engine
            .handle(CLIENT, detach_tee_command(&rig, None))
            .await,
    );
    assert_ok(
        &rig.engine
            .handle(CLIENT, stop_recording_command(&rig, &recording))
            .await,
    );
    let mut finished = Vec::new();
    let (path, _) = finished_path(&mut events, &mut finished, &recording).await;
    let [answerer_heard, _] = read_stereo_wav(&path);
    assert_eq!(
        chunks_with(tail(&answerer_heard, 20), TO_A_TONE),
        0,
        "{end}: the recording's answerer channel carries no bot after the end"
    );
    assert!(
        chunks_with(tail(&answerer_heard, 20), A_TONE) >= 15,
        "{end}: and the offerer again, not muted"
    );
    let _ = std::fs::remove_dir_all(&directory);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_detach_gives_a_tees_channels_back() {
    tokio::time::timeout(TEST_BOUND, channels_after_an_end("detach"))
        .await
        .expect("within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_auto_restore_gives_a_tees_channels_back() {
    tokio::time::timeout(TEST_BOUND, channels_after_an_end("the bot closing"))
        .await
        .expect("within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forced_end_gives_a_tees_channels_back() {
    tokio::time::timeout(TEST_BOUND, channels_after_an_end("a wedged actor"))
        .await
        .expect("within the bound");
}

/// Deleting the call ends the join, the recording and the tee together and leaves nothing behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_joined_call_with_a_tee_and_a_recording_drains_everything() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        rig.warm_up().await;
        let directory = scratch_directory(rig.call_id);
        let server = tee_server().await;
        assert_ok(
            &rig.engine
                .handle(CLIENT, tee_command(&rig, &server, None))
                .await,
        );
        let recording = recording_id(
            rig.engine
                .handle(CLIENT, record_command(&rig, &directory))
                .await,
        );
        let _bot = join_with(&rig, WsBridgeMode::Whisper, Some(TakeoverParty::Answerer)).await;
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        talk(&mut rig, &mut frame, 20, &mut log).await;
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
        assert_ok(&deleted);
        let mut finished = Vec::new();
        let _ = finished_path(&mut events, &mut finished, &recording).await;
        assert_eq!(rig.engine.ws_join_count(), 0);
        assert_eq!(rig.engine.ws_tee_count(), 0);
        assert_eq!(rig.engine.recording_count(), 0);
        let _ = std::fs::remove_dir_all(&directory);
    })
    .await
    .expect("within the bound");
}

// ---- a recording that stops, a re-offer -----------------------------------------------------------------------

/// A recording that stops during the join takes its sink off the call: the join ends cleanly after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recording_stopped_during_the_join_leaves_no_sink_behind() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        rig.warm_up().await;
        let directory = scratch_directory(rig.call_id);
        let recording = recording_id(
            rig.engine
                .handle(CLIENT, record_command(&rig, &directory))
                .await,
        );
        let _bot = join_with(&rig, WsBridgeMode::Whisper, Some(TakeoverParty::Answerer)).await;
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        talk(&mut rig, &mut frame, 20, &mut log).await;
        let listed = |engine: &Engine<UdpLoopbackDatapath>| {
            engine
                .ws_joins
                .get(rig.call_id)
                .map(|join| join.heard.contains(&recording))
        };
        assert_eq!(
            listed(&rig.engine),
            Some(true),
            "the join feeds the recording its view"
        );
        assert_ok(
            &rig.engine
                .handle(CLIENT, stop_recording_command(&rig, &recording))
                .await,
        );
        let mut finished = Vec::new();
        let _ = finished_path(&mut events, &mut finished, &recording).await;
        recordings_finished(&mut events, &mut finished);
        // The sink is taken off at the stop, with the join still on.
        assert_eq!(
            listed(&rig.engine),
            Some(false),
            "the stopped recording has no sink left"
        );
        talk(&mut rig, &mut frame, 20, &mut log).await;
        assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
        assert_eq!(rig.kind(), rig.original, "nothing holds the call after");
        let _ = std::fs::remove_dir_all(&directory);
    })
    .await
    .expect("within the bound");
}

/// A re-offer at the same rate moves the join to the actor the answer installed, and the tee has
/// its view there too: the bot is still on the hearer's channel only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_during_a_join_gives_the_new_actor_the_view() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        let server = tee_server().await;
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        assert_ok(
            &rig.engine
                .handle(CLIENT, tee_command(&rig, &server, None))
                .await,
        );
        let _bot = join_with(&rig, WsBridgeMode::Whisper, Some(TakeoverParty::Answerer)).await;
        talk(&mut rig, &mut frame, 15, &mut log).await;
        rig.reoffer().await;
        assert_eq!(rig.engine.ws_join_count(), 1, "the join followed the call");
        talk(&mut rig, &mut frame, 20, &mut log).await;
        let from = server.frame_count();
        talk(&mut rig, &mut frame, 45, &mut log).await;
        let to = server.frame_count();
        let caller = window(&server, 0, from, to);
        let callee = window(&server, 1, from, to);
        assert!(
            chunks_with(&caller, TO_A_TONE) >= 20,
            "the answerer's channel carries the bot on the new actor: {}",
            chunks_with(&caller, TO_A_TONE)
        );
        assert_eq!(chunks_with(&callee, TO_A_TONE), 0, "and the offerer's none");
        assert!(
            chunks_with(&caller, A_TONE) >= 20,
            "the offerer's voice is on it too"
        );
        assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
        assert_ok(
            &rig.engine
                .handle(CLIENT, detach_tee_command(&rig, None))
                .await,
        );
    })
    .await
    .expect("within the bound");
}

// ---- SIPREC, pcap, interception -----------------------------------------------------------------------------------

/// RFC 7866 §6: a SIPREC session forks each party's own media as it arrives, so during a join (the
/// bot is heard by both) neither stream carries it: the recorder is told what each party said.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn siprec_streams_carry_only_each_partys_own_voice_during_a_join() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        let (srs_a, srs_a_addr) = phone().await;
        let (srs_b, srs_b_addr) = phone().await;
        let subscribed = rig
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
        } = subscribed
        else {
            panic!("the subscription is offered, got {subscribed:?}");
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
        assert_ok(&answered);
        let (first, second) = (collect_datagrams(srs_a), collect_datagrams(srs_b));
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        talk(&mut rig, &mut frame, 20, &mut log).await;
        let _bot = join_with(&rig, WsBridgeMode::Join, None).await;
        talk(&mut rig, &mut frame, 60, &mut log).await;
        assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
        talk(&mut rig, &mut frame, 20, &mut log).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        for (seen, ssrc, voice, who) in [
            (&first, rig.a.ssrc, A_TONE, "A"),
            (&second, rig.b.ssrc, B_TONE, "B"),
        ] {
            let streams = streams_of(seen);
            assert!(
                streams.len() + 3 >= frame,
                "{who}: every packet the party sent reached the recorder: {} of {frame}",
                streams.len()
            );
            assert!(
                streams.iter().all(|(stream, _)| *stream == ssrc),
                "{who}: only the party's own stream"
            );
            let mut decoder = siphon_rtp_codec::g711::G711::ulaw();
            let mut samples = Vec::new();
            for datagram in seen.lock().expect("seen").iter() {
                if datagram.len() > 12 && !(64..=95).contains(&(datagram[1] & 0x7f)) {
                    let mut pcm = [0i16; 1024];
                    let count =
                        siphon_rtp_codec::Decoder::decode(&mut decoder, &datagram[12..], &mut pcm)
                            .expect("decode");
                    samples.extend_from_slice(&pcm[..count]);
                }
            }
            assert!(chunks_with(&samples, voice) >= 80, "{who}: its own voice");
            assert_eq!(
                chunks_with(&samples, TO_A_TONE),
                0,
                "{who}: the bot is not in the recorder's stream"
            );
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
        assert_ok(&ended);
    })
    .await
    .expect("within the bound");
}

/// The 8 kHz µ-law audio a capture carried toward `port`.
fn capture_samples(records: &[super::pcap_capture::Record], port: u16) -> Vec<i16> {
    let mut decoder = siphon_rtp_codec::g711::G711::ulaw();
    let mut samples = Vec::new();
    for record in records
        .iter()
        .filter(|record| record.udp_destination_port() == port)
    {
        let payload = record.payload();
        if payload.len() < 172 || (payload[1] & 0x7f) != 0 {
            continue;
        }
        let mut frame = [0i16; 1024];
        let count = siphon_rtp_codec::Decoder::decode(&mut decoder, &payload[12..], &mut frame)
            .expect("decode");
        samples.extend_from_slice(&frame[..count]);
    }
    samples
}

/// A capture is the wire: during a join both parties are sent the mix, during a whisper only the
/// hearer is, and the bot is on no wire it is not heard on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pcap_capture_carries_the_mix_toward_each_hearer() {
    use siphon_rtp_proto::{
        CaptureCoverage, CaptureEndReason, CapturePayload, CapturePayloadPolicy, CaptureRequest,
        CaptureStart, CaptureStop,
    };
    tokio::time::timeout(TEST_BOUND, async {
        for (mode, whisper_to, toward_a_has_bot, toward_b_has_bot) in [
            (WsBridgeMode::Join, None, true, true),
            (
                WsBridgeMode::Whisper,
                Some(TakeoverParty::Answerer),
                false,
                true,
            ),
        ] {
            let spool = tempfile::tempdir().expect("spool");
            let mut rig = super::ws_takeover_held::plain_rig_with_spool(spool.path()).await;
            let mut events = rig.engine.register_client(CLIENT);
            rig.warm_up().await;
            let started = rig
                .engine
                .handle(
                    CLIENT,
                    Command::StartCapture(CaptureStart {
                        call_id: rig.call_id.into(),
                        from_tag: "a".into(),
                        capture: CaptureRequest {
                            name: "held".into(),
                            payload: CapturePayloadPolicy {
                                audio: CapturePayload::Full,
                                ..CapturePayloadPolicy::default()
                            },
                            coverage: CaptureCoverage::Call,
                        },
                    }),
                )
                .await;
            assert_ok(&started);
            let mut frame = 0usize;
            let mut log = (Heard::default(), Heard::default());
            talk(&mut rig, &mut frame, 15, &mut log).await;
            let _bot = join_with(&rig, mode, whisper_to).await;
            talk(&mut rig, &mut frame, 60, &mut log).await;
            assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
            talk(&mut rig, &mut frame, 15, &mut log).await;
            let stopped = rig
                .engine
                .handle(
                    CLIENT,
                    Command::StopCapture(CaptureStop {
                        call_id: rig.call_id.into(),
                        from_tag: "a".into(),
                        coverage: CaptureCoverage::Call,
                    }),
                )
                .await;
            assert_ok(&stopped);
            let report = super::pcap_capture::next_finalized(&mut events).await;
            assert_eq!(report.reason, CaptureEndReason::Stopped);
            let records = super::pcap_capture::read_pcap(std::path::Path::new(&report.path));
            let a_port = rig.a.socket.local_addr().expect("a").port();
            let b_port = rig.b.socket.local_addr().expect("b").port();
            let toward_a = capture_samples(&records, a_port);
            let toward_b = capture_samples(&records, b_port);
            for (samples, has_bot, voice, who) in [
                (&toward_a, toward_a_has_bot, B_TONE, "toward A"),
                (&toward_b, toward_b_has_bot, A_TONE, "toward B"),
            ] {
                assert!(
                    chunks_with(samples, voice) >= 60,
                    "{mode:?} {who}: the other party's voice on the wire"
                );
                if has_bot {
                    assert!(
                        chunks_with(samples, TO_A_TONE) >= 25,
                        "{mode:?} {who}: the wire carries the mix: {}",
                        chunks_with(samples, TO_A_TONE)
                    );
                } else {
                    assert_eq!(
                        chunks_with(samples, TO_A_TONE),
                        0,
                        "{mode:?} {who}: the wire carries no bot"
                    );
                }
            }
        }
    })
    .await
    .expect("within the bound");
}

/// An interception is what the target hears, whatever else taps the call: a whisper to the answerer
/// with a recording and a tee on it delivers the bot to the answerer's target, once and on the
/// answerer's side only, and nothing of it to the offerer's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_view_of_the_taps_does_not_change_what_an_interception_delivers() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        let on_b = super::x3_split::intercept(&rig, 0x71, false).await;
        let on_a = super::x3_split::intercept(&rig, 0x72, true).await;
        let mut events = rig.engine.register_client(CLIENT);
        rig.warm_up().await;
        let directory = scratch_directory(rig.call_id);
        let server = tee_server().await;
        assert_ok(
            &rig.engine
                .handle(CLIENT, tee_command(&rig, &server, None))
                .await,
        );
        let recording = recording_id(
            rig.engine
                .handle(CLIENT, record_command(&rig, &directory))
                .await,
        );
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        talk(&mut rig, &mut frame, 15, &mut log).await;
        let _bot = join_with(&rig, WsBridgeMode::Whisper, Some(TakeoverParty::Answerer)).await;
        talk(&mut rig, &mut frame, 15, &mut log).await;
        let _ = (take_x3(&on_b), take_x3(&on_a));
        talk(&mut rig, &mut frame, 50, &mut log).await;
        let (to_b, _) = take_x3(&on_b);
        let (to_a, _) = take_x3(&on_a);
        assert!(to_b.len() >= 30 && to_a.len() >= 30);
        assert_has_tone(
            steady(&x3_pcm(&to_b)),
            8_000.0,
            TO_A_TONE,
            "the answerer's target is delivered the bot it hears",
        );
        assert_has_tone(steady(&x3_pcm(&to_b)), 8_000.0, A_TONE, "and the offerer");
        assert_lacks_tone(
            steady(&x3_pcm(&to_a)),
            8_000.0,
            TO_A_TONE,
            "the offerer's target is delivered no bot: the offerer does not hear it",
        );
        assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
        assert_ok(
            &rig.engine
                .handle(CLIENT, detach_tee_command(&rig, None))
                .await,
        );
        assert_ok(
            &rig.engine
                .handle(CLIENT, stop_recording_command(&rig, &recording))
                .await,
        );
        let mut finished = Vec::new();
        let _ = finished_path(&mut events, &mut finished, &recording).await;
        let _ = std::fs::remove_dir_all(&directory);
    })
    .await
    .expect("within the bound");
}

// ---- a call whose actor outlives the join ---------------------------------------------------------------------------

/// One 20 ms frame each way on a transcoding call: the offerer speaks µ-law, the answerer A-law.
async fn talk_transcoding(rig: &mut Rig, frame: &mut usize, frames: usize) {
    for _ in 0..frames {
        for (phone, payload_type, tone, alaw) in [
            (&mut rig.a, 0u8, A_TONE, false),
            (&mut rig.b, 8u8, B_TONE, true),
        ] {
            let pcm: Vec<i16> = (0..160)
                .map(|at| {
                    (((*frame * 160 + at) as f32 * tone * std::f32::consts::TAU / 8_000.0).sin()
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
        *frame += 1;
        tokio::time::sleep(Duration::from_millis(12)).await;
        let _ = rig.a.listen(Duration::from_millis(8)).await;
        let _ = rig.b.listen(Duration::from_millis(8)).await;
    }
}

/// A transcoding call stays on its actor through the join and after it, so nothing rebuilds the
/// actor to forget the view: the join's own end has to take the heard sink and its mute off. The
/// recording is the witness: a sink left on the actor keeps its file open, and its answerer channel
/// would stay the egress toward the answerer, not the offerer's voice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recording_on_a_call_that_stays_on_its_actor_gets_its_channel_back_when_the_join_ends() {
    tokio::time::timeout(TEST_BOUND, async {
        for end in ["detach", "the bot closing"] {
            let mut rig = transcoding_rig().await;
            let mut events = rig.engine.register_client(CLIENT);
            let directory = scratch_directory(rig.call_id);
            let recording = recording_id(
                rig.engine
                    .handle(CLIENT, record_command(&rig, &directory))
                    .await,
            );
            let mut frame = 0usize;
            talk_transcoding(&mut rig, &mut frame, 10).await;
            let bot = join_with(&rig, WsBridgeMode::Whisper, Some(TakeoverParty::Answerer)).await;
            talk_transcoding(&mut rig, &mut frame, 50).await;
            if end == "detach" {
                assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
            } else {
                bot.close();
                wait_for("the bot's socket to end", || {
                    bot.ended.load(std::sync::atomic::Ordering::Acquire)
                })
                .await;
                restore_until_no_joins(&rig.engine, end).await;
            }
            assert_eq!(rig.engine.ws_join_count(), 0, "{end}");
            assert_eq!(rig.kind(), rig.original, "{end}: still on its actor");
            talk_transcoding(&mut rig, &mut frame, 40).await;
            assert_ok(
                &rig.engine
                    .handle(CLIENT, stop_recording_command(&rig, &recording))
                    .await,
            );
            let mut finished = Vec::new();
            let (path, _) = finished_path(&mut events, &mut finished, &recording).await;
            let [answerer_heard, offerer_heard] = read_stereo_wav(&path);
            assert!(
                chunks_with(&answerer_heard, TO_A_TONE) >= 25,
                "{end}: the bot was on the answerer's channel while it lasted"
            );
            assert_eq!(chunks_with(&offerer_heard, TO_A_TONE), 0, "{end}");
            assert_eq!(
                chunks_with(tail(&answerer_heard, 20), TO_A_TONE),
                0,
                "{end}: no bot after the end"
            );
            assert!(
                chunks_with(tail(&answerer_heard, 20), A_TONE) >= 15,
                "{end}: and the offerer's own voice again"
            );
            let _ = std::fs::remove_dir_all(&directory);
        }
    })
    .await
    .expect("within the bound");
}

// ---- the view rides with the bed, the wait, the sinks of a stopped tap -------------------------------------------

/// The taps' view is sent in the same batch as the bed, right behind it: with an actor that reads
/// nothing, the controls the attach queued are the forks, the bed and then the view, then the barrier,
/// so no tap carries a source without the bot while the hearer already hears it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_heard_view_is_queued_right_behind_the_bed_in_the_same_batch() {
    use crate::media_pipeline::{MediaControl, MediaInput};
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = transcoding_rig().await;
        let mut frame = 0usize;
        talk_transcoding(&mut rig, &mut frame, 10).await;
        let directory = scratch_directory(rig.call_id);
        let _recording = recording_id(
            rig.engine
                .handle(CLIENT, record_command(&rig, &directory))
                .await,
        );
        let (mailbox, unread) = rig
            .engine
            .media
            .wedge_mailbox_unbounded(rig.call_id)
            .expect("an actor to wedge");
        let bot = mono_bot().await;
        let refused = rig
            .engine
            .handle(
                CLIENT,
                join_command(
                    &rig,
                    &bot,
                    WsBridgeMode::Whisper,
                    Some(TakeoverParty::Answerer),
                ),
            )
            .await;
        assert!(matches!(refused, CmdResult::Error { .. }), "{refused:?}");
        let kinds: Vec<&str> = unread
            .try_iter()
            .map(|input| match input {
                MediaInput::Control(MediaControl::JoinAttach(_)) => "bed",
                MediaInput::Control(MediaControl::AddHeard { .. }) => "view",
                MediaInput::Control(MediaControl::Barrier { .. }) => "barrier",
                _ => "other",
            })
            .collect();
        let bed = kinds.iter().position(|kind| *kind == "bed").expect("a bed");
        assert_eq!(
            kinds[bed + 1],
            "view",
            "the view is right behind the bed: {kinds:?}"
        );
        assert_eq!(
            kinds[bed + 2],
            "barrier",
            "and before the confirmation: {kinds:?}"
        );
        rig.engine.media.unwedge_mailbox(rig.call_id, mailbox);
        let _ = std::fs::remove_dir_all(&directory);
    })
    .await
    .expect("within the bound");
}

/// A tap that attaches while an unconfirmed detach has the join ending waits, and when the join
/// reopens (its generation moved on) it reads the join again and gets the view.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tee_attached_while_a_detach_is_unconfirmed_gets_the_view_when_the_join_reopens() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        let _bot = join_with(&rig, WsBridgeMode::Whisper, Some(TakeoverParty::Answerer)).await;
        let server = tee_server().await;
        let (mailbox, _unread) = rig
            .engine
            .media
            .wedge_mailbox(rig.call_id)
            .expect("an actor to wedge");
        let stop = std::sync::atomic::AtomicBool::new(false);
        let mut frame = 0usize;
        let engine = &rig.engine;
        let tee = tee_command(&rig, &server, None);
        let detach = detach_command(&rig);
        let call_id = rig.call_id;
        let (a, b) = (&mut rig.a, &mut rig.b);
        let scenario = async {
            let detaching = Box::pin(engine.handle(CLIENT, detach));
            let teeing = async {
                tokio::time::sleep(Duration::from_millis(700)).await;
                Box::pin(engine.handle(CLIENT, tee)).await
            };
            let unwedging = async {
                tokio::time::sleep(Duration::from_millis(1_000)).await;
                engine.media.unwedge_mailbox(call_id, mailbox);
            };
            let (detached, teed, ()) = tokio::join!(detaching, teeing, unwedging);
            tokio::time::sleep(Duration::from_millis(1_200)).await;
            stop.store(true, std::sync::atomic::Ordering::Release);
            (detached, teed)
        };
        let scenario = async {
            tokio::time::timeout(Duration::from_secs(60), scenario)
                .await
                .expect("the scenario finished")
        };
        let (_, (detached, teed)) = tokio::join!(pump_phones(a, b, &stop, &mut frame), scenario);
        assert!(
            super::ws_takeover_actor::refusal(detached).contains("send detach_ws_bridge again"),
            "the detach was not confirmed and the join is live again"
        );
        assert_ok(&teed);
        assert_eq!(rig.engine.ws_join_count(), 1);
        let caller = window(&server, 0, 0, server.frame_count());
        assert!(
            chunks_with(&caller, TO_A_TONE) >= 15,
            "the tee that waited for the join got the answerer's view: {}",
            chunks_with(&caller, TO_A_TONE)
        );
        assert_eq!(
            chunks_with(&window(&server, 1, 0, server.frame_count()), TO_A_TONE),
            0
        );
        assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
        assert_ok(
            &rig.engine
                .handle(CLIENT, detach_tee_command(&rig, None))
                .await,
        );
    })
    .await
    .expect("within the bound");
}

/// A recording waits for a join that is still being attached, so it must not hold the control
/// connection's loop: it runs as a task that holds its call's lane.
#[test]
fn a_recording_that_may_wait_for_a_join_runs_off_the_control_loop() {
    let started = Command::StartRecording {
        call_id: "call".into(),
        from_tag: "a".into(),
        recording_dir: None,
        format: None,
        direction: None,
        channels: None,
        max_duration_ms: None,
        silence_ms: None,
        path: None,
        bitrate_bps: None,
        additional_sources: Vec::new(),
    };
    assert!(Engine::<UdpLoopbackDatapath>::command_runs_off_loop(
        &started
    ));
}

/// A recording stopped while the bot is still joined takes its heard sink off at once, so the file
/// finishes without waiting for the join to end: no sink, and no mixer, outlives the recording.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recording_stopped_during_the_join_finishes_with_the_join_still_on() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        let mut events = rig.engine.register_client(CLIENT);
        rig.warm_up().await;
        let directory = scratch_directory(rig.call_id);
        let release = Arc::new(tokio::sync::Notify::new());
        let bot = mono_bot_after(Some(release.clone())).await;
        let attach = join_command(
            &rig,
            &bot,
            WsBridgeMode::Whisper,
            Some(TakeoverParty::Answerer),
        );
        let record = record_command(&rig, &directory);
        let stop = std::sync::atomic::AtomicBool::new(false);
        let mut frame = 0usize;
        let engine = &rig.engine;
        let (a, b) = (&mut rig.a, &mut rig.b);
        let scenario = async {
            let joining = Box::pin(engine.handle(CLIENT, attach));
            let recording = async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                Box::pin(engine.handle(CLIENT, record)).await
            };
            let releasing = async {
                tokio::time::sleep(Duration::from_millis(700)).await;
                release.notify_one();
            };
            let (joined, started, ()) = tokio::join!(joining, recording, releasing);
            tokio::time::sleep(Duration::from_millis(600)).await;
            stop.store(true, std::sync::atomic::Ordering::Release);
            (joined, started)
        };
        let (_, (joined, started)) = tokio::join!(pump_phones(a, b, &stop, &mut frame), async {
            tokio::time::timeout(Duration::from_secs(60), scenario)
                .await
                .expect("the scenario finished")
        });
        assert_ok(&joined);
        let recording = recording_id(started);
        assert_ok(
            &rig.engine
                .handle(CLIENT, stop_recording_command(&rig, &recording))
                .await,
        );
        let mut finished = Vec::new();
        let _ = finished_path(&mut events, &mut finished, &recording).await;
        assert_eq!(rig.engine.ws_join_count(), 1, "the join is still on");
        assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
        let _ = std::fs::remove_dir_all(&directory);
    })
    .await
    .expect("within the bound");
}

// ---- mono and one-direction tees, and a tee stopped during the join ---------------------------------------

/// Every sample of a mono tee stream between audio frames `from` and `to`.
fn mono_window(server: &TeeServer, from: usize, to: usize) -> Vec<i16> {
    server
        .audio()
        .into_iter()
        .skip(from)
        .take(to.saturating_sub(from))
        .flat_map(|(_, samples)| samples)
        .collect()
}

fn shaped_tee(rig: &Rig, server: &TeeServer, direction: WsTeeDirection, channels: u8) -> Command {
    Command::AttachWsTee {
        stream_id: None,
        call_id: rig.call_id.into(),
        from_tag: "a".into(),
        ws_uri: server.uri.clone(),
        direction,
        channels: Some(channels),
        sample_rate: Some(8_000),
        additional_sources: Vec::new(),
    }
}

/// Tap a whisper to the answerer with a tee of this shape, and return what it carried while the
/// bot was on, and after the detach, as `(during, after)` samples.
async fn shaped_tee_through_a_whisper(
    direction: WsTeeDirection,
    channels: u8,
) -> (Vec<i16>, Vec<i16>) {
    let mut rig = plain_rig().await;
    rig.warm_up().await;
    let server = tee_server().await;
    let mut frame = 0usize;
    let mut log = (Heard::default(), Heard::default());
    let _bot = join_with(&rig, WsBridgeMode::Whisper, Some(TakeoverParty::Answerer)).await;
    assert_ok(
        &rig.engine
            .handle(CLIENT, shaped_tee(&rig, &server, direction, channels))
            .await,
    );
    talk(&mut rig, &mut frame, 15, &mut log).await;
    let during_from = server.frame_count();
    talk(&mut rig, &mut frame, 50, &mut log).await;
    let during_to = server.frame_count();
    assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
    talk(&mut rig, &mut frame, 15, &mut log).await;
    let after_from = server.frame_count();
    talk(&mut rig, &mut frame, 40, &mut log).await;
    let after_to = server.frame_count();
    assert_ok(
        &rig.engine
            .handle(CLIENT, detach_tee_command(&rig, None))
            .await,
    );
    let (during, after) = if channels == 1 {
        (
            mono_window(&server, during_from, during_to),
            mono_window(&server, after_from, after_to),
        )
    } else {
        (
            window(&server, 0, during_from, during_to),
            window(&server, 0, after_from, after_to),
        )
    };
    (during, after)
}

/// A mono tee of both directions mixes the two channels, so it carries the bot the answerer hears.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mono_tee_carries_the_bot_during_a_whisper_and_not_after() {
    tokio::time::timeout(TEST_BOUND, async {
        let (during, after) = shaped_tee_through_a_whisper(WsTeeDirection::Both, 1).await;
        assert!(
            chunks_with(&during, TO_A_TONE) >= 25,
            "{}",
            chunks_with(&during, TO_A_TONE)
        );
        assert!(chunks_with(&during, A_TONE) >= 25);
        assert_eq!(chunks_with(&after, TO_A_TONE), 0, "no bot after the detach");
        assert!(
            chunks_with(&after, A_TONE) >= 25,
            "the call itself still tapped"
        );
    })
    .await
    .expect("within the bound");
}

/// A caller-only tee carries the offerer plus the bot during a whisper to the answerer, and the
/// offerer alone afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_only_tee_carries_the_offerer_plus_the_bot_during_a_whisper_to_the_answerer() {
    tokio::time::timeout(TEST_BOUND, async {
        let (during, after) = shaped_tee_through_a_whisper(WsTeeDirection::Caller, 1).await;
        assert!(chunks_with(&during, A_TONE) >= 25);
        assert!(
            chunks_with(&during, TO_A_TONE) >= 25,
            "{}",
            chunks_with(&during, TO_A_TONE)
        );
        assert_eq!(
            chunks_with(&during, B_TONE),
            0,
            "the answerer is not in a caller-only tee"
        );
        assert_eq!(chunks_with(&after, TO_A_TONE), 0);
        assert!(chunks_with(&after, A_TONE) >= 25);
    })
    .await
    .expect("within the bound");
}

/// A callee-only tee is the answerer's own voice: the bot a whisper plays to the answerer is not in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_callee_only_tee_carries_the_answerer_voice_alone_during_a_whisper_to_the_answerer() {
    tokio::time::timeout(TEST_BOUND, async {
        let (during, after) = shaped_tee_through_a_whisper(WsTeeDirection::Callee, 1).await;
        assert!(chunks_with(&during, B_TONE) >= 25);
        assert_eq!(
            chunks_with(&during, TO_A_TONE),
            0,
            "{}",
            chunks_with(&during, TO_A_TONE)
        );
        assert_eq!(chunks_with(&after, TO_A_TONE), 0);
        assert!(chunks_with(&after, B_TONE) >= 25);
    })
    .await
    .expect("within the bound");
}

/// A tee stopped while the bot is joined leaves no sink behind: the join keeps working and ends cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tee_stopped_during_the_join_leaves_the_join_working_and_ending_cleanly() {
    tokio::time::timeout(TEST_BOUND, async {
        let mut rig = plain_rig().await;
        rig.warm_up().await;
        let server = tee_server().await;
        let mut frame = 0usize;
        let mut log = (Heard::default(), Heard::default());
        let _bot = join_with(&rig, WsBridgeMode::Join, None).await;
        assert_ok(
            &rig.engine
                .handle(CLIENT, tee_command(&rig, &server, None))
                .await,
        );
        talk(&mut rig, &mut frame, 20, &mut log).await;
        assert_ok(
            &rig.engine
                .handle(CLIENT, detach_tee_command(&rig, None))
                .await,
        );
        let stopped_at = server.frame_count();
        talk(&mut rig, &mut frame, 30, &mut log).await;
        assert_eq!(
            server.frame_count(),
            stopped_at,
            "a stopped tee gets no more audio"
        );
        assert_eq!(rig.engine.ws_join_count(), 1, "the join is still on");
        assert_ok(&rig.engine.handle(CLIENT, detach_command(&rig)).await);
        assert_eq!(rig.engine.ws_join_count(), 0);
        assert_eq!(rig.kind(), rig.original, "nothing holds the call after");
    })
    .await
    .expect("within the bound");
}
