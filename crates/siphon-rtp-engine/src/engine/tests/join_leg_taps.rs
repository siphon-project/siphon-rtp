#![cfg(test)]

//! What streams a call's audio outward rides a join: a WebSocket tee goes on over the same
//! connection and a SIPREC subscription goes on to the same recorder, on the host and on the lender,
//! through the join, while joined and after the unjoin, and both can be started and ended while
//! joined. A two-party host's recording and tee keep one leg across the join with the layout rule
//! documented in `join_leg/taps.rs`. Every test looks at the stream itself (frames on the
//! connection, datagrams at the recorder), never at an answer.

use super::join_leg::{
    join_command, rig, two_leg_rig, HostKeying, Rig, BROWSER_CALL, BROWSER_TAG, CALLEE_TAG,
    CALLER_CALL, CALLER_TAG,
};
use super::join_leg_carry::{
    assert_voice, file_windows, start_wav, started, stopped_file, unjoin_ok, AFTER, BEFORE, SOLO,
    TOLERANCE,
};
use super::ws_takeover_held::{tee_server, TeeServer};
use super::*;
use crate::engine::join_leg::JoinPoint;
use siphon_rtp_proto::WsTeeDirection;
use std::sync::Mutex as StdMutex;

use super::dtls_sdes_transcrypt::on_big_stack;
use super::ice_lite_local::bound_on;

// ---- a tee's frames --------------------------------------------------------------------------------

fn tee_command(call_id: &str, tag: &str, server: &TeeServer, stereo: bool) -> Command {
    Command::AttachWsTee {
        stream_id: None,
        call_id: call_id.into(),
        from_tag: tag.into(),
        ws_uri: server.uri.clone(),
        direction: if stereo {
            WsTeeDirection::Both
        } else {
            WsTeeDirection::Caller
        },
        channels: Some(if stereo { 2 } else { 1 }),
        sample_rate: Some(8_000),
        additional_sources: Vec::new(),
    }
}

fn detach_command(call_id: &str, tag: &str) -> Command {
    Command::DetachWsTee {
        stream_id: None,
        call_id: call_id.into(),
        from_tag: tag.into(),
    }
}

async fn tee_on(rig: &Rig, call_id: &str, tag: &str, stereo: bool) -> TeeServer {
    let server = tee_server().await;
    let teed = rig
        .engine
        .handle(CLIENT, tee_command(call_id, tag, &server, stereo))
        .await;
    assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
    server
}

/// Per frame of the stream, whether `channel` of `channels` holds loud audio (20 ms frames).
fn loud_frames(server: &TeeServer, channels: usize, channel: usize) -> Vec<bool> {
    server
        .audio()
        .into_iter()
        .map(|(_, samples)| {
            let own: Vec<i64> = samples
                .iter()
                .skip(channel)
                .step_by(channels)
                .map(|sample| i64::from(*sample).abs())
                .collect();
            !own.is_empty() && own.iter().sum::<i64>() / (own.len() as i64) > 1500
        })
        .collect()
}

fn loud_runs(frames: &[bool]) -> Vec<(bool, usize)> {
    let mut runs: Vec<(bool, usize)> = Vec::new();
    for frame in frames {
        match runs.last_mut() {
            Some((last, length)) if last == frame => *length += 1,
            _ => runs.push((*frame, 1)),
        }
    }
    runs
}

/// The frames of `channel` are `expected` runs (loud or quiet), each within [`TOLERANCE`] frames.
fn assert_runs(server: &TeeServer, channels: usize, channel: usize, expected: &[(bool, usize)]) {
    let found = loud_runs(&loud_frames(server, channels, channel));
    assert!(
        found.len() == expected.len()
            && found
                .iter()
                .zip(expected)
                .all(|(f, w)| f.0 == w.0 && f.1.abs_diff(w.1) <= TOLERANCE),
        "the stream is {found:?}, expected {expected:?}"
    );
}

/// The stream is one connection: one `start`, no `stop`, no Close.
fn assert_one_connection(server: &TeeServer, name: &str) {
    assert_eq!(server.controls("start"), 1, "{name}: one start frame");
    assert_eq!(server.controls("stop"), 0, "{name}: no stop frame");
    assert!(!server.closed(), "{name}: the connection was not closed");
}

/// Both parties talk in every phase, so every call's own tee has frames to show who was heard:
/// before the join both speak, then (joined) the host alone, the browser alone, both, then after the
/// unjoin both again.
pub(super) async fn conversation(rig: &mut Rig) {
    rig.both_send((0, 0), BEFORE, (true, true)).await;
    rig.join_ok().await;
    rig.events_of();
    rig.both_send((1000, 1000), SOLO, (true, false)).await;
    rig.both_send((2000, 2000), SOLO, (false, true)).await;
    rig.both_send((3000, 3000), SOLO, (true, true)).await;
    unjoin_ok(rig).await;
    rig.both_send((5000, 5000), AFTER, (true, true)).await;
}

fn n(count: u16) -> usize {
    usize::from(count)
}

/// What the host's own party is heard doing on the host's tee: loud while it speaks, quiet while
/// only the browser does, through join and unjoin alike.
fn host_runs() -> Vec<(bool, usize)> {
    vec![
        (true, n(BEFORE) + n(SOLO)),
        (false, n(SOLO)),
        (true, n(SOLO) + n(AFTER)),
    ]
}

fn browser_runs() -> Vec<(bool, usize)> {
    vec![
        (true, n(BEFORE)),
        (false, n(SOLO)),
        (true, n(SOLO) * 2 + n(AFTER)),
    ]
}

/// A tee of the host streams its own party on one connection through the join and the unjoin, and
/// never carries what only the lender said.
#[test]
fn a_ws_tee_of_the_host_streams_its_party_on_one_connection_through_the_join() {
    on_big_stack(async {
        for keying in super::join_leg::PLAIN_AND_DTLS {
            let mut rig = rig(keying).await;
            let server = tee_on(&rig, CALLER_CALL, CALLER_TAG, false).await;
            conversation(&mut rig).await;
            assert_runs(&server, 1, 0, &host_runs());
            assert_one_connection(&server, "the host's tee");
            assert!(rig.engine.ws_tees.contains_key(CALLER_CALL));
        }
    });
}

/// The same for the lender's tee: its own party, the browser's, on its connection.
#[test]
fn a_ws_tee_of_the_lender_streams_its_party_on_one_connection_through_the_join() {
    on_big_stack(async {
        for keying in super::join_leg::PLAIN_AND_DTLS {
            let mut rig = rig(keying).await;
            let server = tee_on(&rig, BROWSER_CALL, BROWSER_TAG, false).await;
            conversation(&mut rig).await;
            assert_runs(&server, 1, 0, &browser_runs());
            assert_one_connection(&server, "the lender's tee");
        }
    });
}

/// Both calls teed: each stream carries its own party, and neither takes the other's voice.
#[test]
fn tees_on_both_calls_each_carry_their_own_party_through_the_join() {
    on_big_stack(async {
        for keying in super::join_leg::PLAIN_AND_DTLS {
            let mut rig = rig(keying).await;
            let host = tee_on(&rig, CALLER_CALL, CALLER_TAG, false).await;
            let lender = tee_on(&rig, BROWSER_CALL, BROWSER_TAG, false).await;
            conversation(&mut rig).await;
            assert_runs(&host, 1, 0, &host_runs());
            assert_runs(&lender, 1, 0, &browser_runs());
            assert_one_connection(&host, "host");
            assert_one_connection(&lender, "lender");
        }
    });
}

/// A tee started while joined is fed by the relay and goes on after the unjoin, on its one
/// connection; ended while joined, it stops and takes its sink off the relay.
#[test]
fn a_tee_started_while_joined_goes_on_after_the_unjoin_and_one_detached_stops() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let lender = tee_on(&rig, BROWSER_CALL, BROWSER_TAG, false).await;
        let host = tee_on(&rig, CALLER_CALL, CALLER_TAG, false).await;
        rig.both_send((0, 0), 30, (true, true)).await;
        unjoin_ok(&rig).await;
        rig.both_send((100, 100), 30, (true, true)).await;
        assert_runs(&lender, 1, 0, &[(true, 60)]);
        assert_runs(&host, 1, 0, &[(true, 60)]);
        assert_one_connection(&lender, "lender");
        // Ended while joined: it stops, and the relay carries no sink of it.
        rig.join_ok().await;
        rig.events_of();
        let detached = rig
            .engine
            .handle(CLIENT, detach_command(BROWSER_CALL, BROWSER_TAG))
            .await;
        assert!(matches!(detached, CmdResult::Ok { .. }), "{detached:?}");
        let frames = lender.frame_count();
        let host_frames = host.frame_count();
        rig.both_send((200, 200), 20, (true, true)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(lender.frame_count(), frames, "no frame after the detach");
        assert!(lender.closed(), "the detach closed the stream");
        assert!(!rig.engine.ws_tees.contains_key(BROWSER_CALL));
        assert!(
            rig.events_of().iter().any(|event| matches!(event,
                Event::WsTeeEnded { call_id, reason, .. }
                    if call_id == BROWSER_CALL && *reason == WsTeeEndReason::Detached)),
            "the controller is told once"
        );
        // The host's tee goes on untouched.
        assert!(
            host.frame_count() >= host_frames + 15 && !host.closed(),
            "the host's tee streamed the whole time"
        );
    });
}

use siphon_rtp_proto::WsTeeEndReason;

/// A join that is refused, and one that fails after its commit point, leave the tees streaming on the
/// connections they had.
#[test]
fn a_refused_or_failed_join_leaves_the_tees_streaming_on_their_connections() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        let host = tee_on(&rig, CALLER_CALL, CALLER_TAG, false).await;
        let lender = tee_on(&rig, BROWSER_CALL, BROWSER_TAG, false).await;
        rig.both_send((0, 0), 20, (true, true)).await;
        // Refused before anything is touched (a lender tag that is not the call's leg).
        let refused = rig
            .engine
            .handle(
                CLIENT,
                Command::JoinLeg {
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLER_TAG.into(),
                    leg: siphon_rtp_proto::JoinedLeg {
                        call_id: BROWSER_CALL.into(),
                        from_tag: "not-the-leg".into(),
                    },
                },
            )
            .await;
        assert!(
            matches!(&refused, CmdResult::Error { reason } if reason.contains("join-leg-leg-unknown")),
            "{refused:?}"
        );
        rig.both_send((100, 100), 20, (true, true)).await;
        // Failing after the commit point: both calls are rebuilt, and the tees are on them.
        rig.engine
            .join_retarget_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let failed = rig.engine.handle(CLIENT, join_command()).await;
        assert!(
            matches!(&failed, CmdResult::Error { reason } if reason.contains("retargeted (injected)")),
            "the join failed at the injected retarget, past the commit point: {failed:?}"
        );
        assert!(
            !rig.engine
                .join_retarget_fault
                .load(std::sync::atomic::Ordering::SeqCst),
            "the injected fault was consumed"
        );
        assert!(rig.engine.joins.is_empty());
        rig.both_send((200, 200), 20, (true, true)).await;
        for (name, server) in [("host", &host), ("lender", &lender)] {
            assert_runs(server, 1, 0, &[(true, 60)]);
            assert_one_connection(server, name);
        }
    });
}

/// Deleting a call ends the tees of that call and no others: the survivor's tee goes on, fed by its
/// own pipeline again.
#[test]
fn deleting_either_call_ends_exactly_its_own_tees() {
    on_big_stack(async {
        for delete_host in [false, true] {
            let mut rig = rig(HostKeying::Plain).await;
            let host = tee_on(&rig, CALLER_CALL, CALLER_TAG, false).await;
            let lender = tee_on(&rig, BROWSER_CALL, BROWSER_TAG, false).await;
            rig.join_ok().await;
            rig.both_send((0, 0), 20, (true, true)).await;
            rig.events_of();
            let (gone, kept, gone_id, tag) = if delete_host {
                (&host, &lender, CALLER_CALL, CALLER_TAG)
            } else {
                (&lender, &host, BROWSER_CALL, BROWSER_TAG)
            };
            let deleted = rig
                .engine
                .handle(
                    CLIENT,
                    Command::Delete {
                        call_id: gone_id.into(),
                        from_tag: tag.into(),
                        to_tag: None,
                    },
                )
                .await;
            assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
            tokio::time::sleep(Duration::from_millis(150)).await;
            let ended: Vec<String> = rig
                .events_of()
                .into_iter()
                .filter_map(|event| match event {
                    Event::WsTeeEnded { call_id, .. } => Some(call_id),
                    _ => None,
                })
                .collect();
            assert_eq!(
                ended,
                vec![gone_id.to_string()],
                "delete_host={delete_host}"
            );
            assert!(gone.closed(), "the deleted call's stream is closed");
            // The survivor's stream goes on, on the same connection.
            let before = kept.frame_count();
            if delete_host {
                rig.browser_sends(500, 20).await;
            } else {
                rig.caller_sends(500, 20).await;
            }
            assert!(
                kept.frame_count() >= before + 15,
                "the survivor's tee still streams (delete_host={delete_host})"
            );
            assert_one_connection(kept, "survivor");
        }
    });
}

// ---- a two-party host --------------------------------------------------------------------------------

/// One loud PCMU frame from the callee of a two-leg host.
async fn callee_frame(rig: &Rig, sequence: u16, loud: bool) {
    let (socket, toward) = rig.callee.as_ref().expect("a two-leg host");
    let level = if loud { 9000 } else { 0 };
    let mut packet = ulaw_rtp_packet(sequence, 0x0D0D_0D0D, ulaw_byte(level));
    for (index, byte) in packet[12..].iter_mut().enumerate() {
        *byte = if (index / 8) % 2 == 0 {
            ulaw_byte(level)
        } else {
            ulaw_byte(-level)
        };
    }
    socket.send_to(&packet, *toward).await.expect("callee send");
}

/// The caller and the callee of a two-leg host talk at once for `count` frames.
async fn both_talk(rig: &mut Rig, first: u16, count: u16) {
    for sequence in first..first + count {
        callee_frame(rig, sequence, true).await;
        rig.caller_sends(sequence, 1).await;
    }
}

/// The callee of a two-leg host sends `count` loud PCMU frames.
async fn callee_sends(rig: &Rig, first: u16, count: u16) {
    for sequence in first..first + count {
        callee_frame(rig, sequence, true).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The layout rule for a two-party host's stereo recording, kept leg the caller: the caller's voice
/// stays on the left, and the right channel (what the caller heard) is the callee before the join,
/// the lender while joined, and nothing after: one file.
#[test]
fn a_two_party_hosts_recording_keeps_the_caller_on_its_channel_and_the_lender_takes_the_callee() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let directory = tempfile::tempdir().expect("tempdir");
        let id = started(
            &rig,
            start_wav(
                CALLER_CALL,
                CALLER_TAG,
                directory.path(),
                RecordingFormat::Wav,
            ),
        )
        .await;
        both_talk(&mut rig, 0, 20).await;

        rig.join_ok().await;
        rig.events_of();
        rig.both_send((1000, 1000), SOLO, (true, false)).await;
        rig.both_send((2000, 2000), SOLO, (false, true)).await;
        rig.both_send((3000, 3000), SOLO, (true, true)).await;
        unjoin_ok(&rig).await;
        rig.caller_sends(5000, AFTER).await;
        let path = stopped_file(&mut rig, CALLER_CALL, CALLER_TAG, &id).await;
        assert_voice(
            &file_windows(&path),
            &[
                ('B', 20),
                ('L', n(SOLO)),
                ('R', n(SOLO)),
                ('B', n(SOLO)),
                ('L', n(AFTER)),
            ],
            "the caller kept, the lender in the callee's place",
        );
    });
}

/// Kept leg the callee: the callee's voice (what the caller heard) stays on the right through the
/// join and after it, and the caller's channel carries the lender while joined.
#[test]
fn a_two_party_hosts_recording_keeps_the_callee_on_its_channel_when_the_callee_stays() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let directory = tempfile::tempdir().expect("tempdir");
        let id = started(
            &rig,
            start_wav(
                CALLER_CALL,
                CALLER_TAG,
                directory.path(),
                RecordingFormat::Wav,
            ),
        )
        .await;
        both_talk(&mut rig, 0, 20).await;

        // The callee's leg is the host's kept leg.
        let joined = rig
            .engine
            .handle(
                CLIENT,
                Command::JoinLeg {
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLEE_TAG.into(),
                    leg: siphon_rtp_proto::JoinedLeg {
                        call_id: BROWSER_CALL.into(),
                        from_tag: BROWSER_TAG.into(),
                    },
                },
            )
            .await;
        assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
        rig.events_of();
        // The lender alone (left), then the callee alone (right), a quiet stretch between them wider
        // than the few frames the two channels' taps lag each other by.
        for (speaks, first, ticks) in [
            ((false, true), 2000, SOLO),
            ((false, false), 0, 12),
            ((true, false), 1000, SOLO),
            ((false, false), 0, 12),
        ] {
            for tick in 0..ticks {
                callee_frame(&rig, first + tick, speaks.0).await;
                if speaks.1 {
                    rig.browser_sends(first + tick, 1).await;
                } else {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
        let unjoined = rig
            .engine
            .handle(
                CLIENT,
                Command::UnjoinLeg {
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLEE_TAG.into(),
                },
            )
            .await;
        assert!(matches!(unjoined, CmdResult::Ok { .. }), "{unjoined:?}");
        callee_sends(&rig, 6000, AFTER).await;
        let path = stopped_file(&mut rig, CALLER_CALL, CALLER_TAG, &id).await;
        let windows = file_windows(&path);
        // The voices before the join are the caller's (left) and the callee's (right); while joined
        // the left is the lender and the right the callee; after the unjoin the callee alone, right.
        assert_voice(
            &windows,
            &[('B', 20), ('L', n(SOLO)), ('R', n(SOLO) + n(AFTER))],
            "the callee kept, the lender in the caller's place",
        );
    });
}

/// A two-party host's recording, join failed after the commit: the host goes back to relaying
/// caller to callee with the recording on the same file.
#[test]
fn a_two_party_hosts_recording_tee_and_subscription_survive_a_failed_join() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let directory = tempfile::tempdir().expect("tempdir");
        let id = started(
            &rig,
            start_wav(
                CALLER_CALL,
                CALLER_TAG,
                directory.path(),
                RecordingFormat::Wav,
            ),
        )
        .await;
        let tee = tee_on(&rig, CALLER_CALL, CALLER_TAG, true).await;
        let (srs, srs_address) = bound_on(31).await;
        let collected = collect(srs);
        subscribe_and_answer(&rig, CALLER_CALL, CALLER_TAG, srs_address).await;
        both_talk(&mut rig, 0, 20).await;

        rig.engine
            .join_retarget_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let failed = rig.engine.handle(CLIENT, join_command()).await;
        let CmdResult::Error { reason } = &failed else {
            panic!("the join fails: {failed:?}");
        };
        assert!(
            reason.contains("retargeted (injected)"),
            "the join failed at the injected retarget, past the commit point: {reason}"
        );
        assert!(
            !rig.engine
                .join_retarget_fault
                .load(std::sync::atomic::Ordering::SeqCst),
            "the injected fault was consumed"
        );
        assert!(
            !reason.contains("stopped") && !reason.contains("delete call"),
            "the host is restored: {reason}"
        );
        assert!(rig.engine.joins.is_empty());
        let (frames_before, raw_before) = (tee.frame_count(), collected.lock().expect("srs").len());
        both_talk(&mut rig, 100, 20).await;
        assert!(
            tee.frame_count() >= frames_before + 15,
            "the tee still streams on its connection"
        );
        assert_one_connection(&tee, "restored host");
        assert!(
            collected.lock().expect("srs").len() >= raw_before + 15,
            "the recorder still receives the caller's media"
        );
        let path = stopped_file(&mut rig, CALLER_CALL, CALLER_TAG, &id).await;
        // One file: the caller and the callee before the failed join, and again after it.
        assert_voice(
            &file_windows(&path),
            &[('B', 40)],
            "a failed join leaves the host recording as it was",
        );
    });
}

// ---- SIPREC ----------------------------------------------------------------------------------------

/// What a recorder socket received: payload type and SSRC of each RTP packet.
type Collected = Arc<StdMutex<Vec<(u8, u32)>>>;

fn collect(socket: UdpSocket) -> Collected {
    let seen: Collected = Arc::default();
    let sink = seen.clone();
    tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        while let Ok((length, _)) = socket.recv_from(&mut buffer).await {
            if length >= 12 && (128..=191).contains(&buffer[0]) {
                let ssrc = u32::from_be_bytes([buffer[8], buffer[9], buffer[10], buffer[11]]);
                if let Ok(mut seen) = sink.lock() {
                    seen.push((buffer[1] & 0x7F, ssrc));
                }
            }
        }
    });
    seen
}

async fn subscribe(rig: &Rig, call_id: &str, tag: &str, tags: &[&str]) -> (String, String) {
    let _ = (rig, tag);
    let result = rig
        .engine
        .handle(
            CLIENT,
            Command::SubscribeRequest {
                call_id: call_id.into(),
                from_tags: tags.iter().map(|tag| (*tag).into()).collect(),
                sdp: None,
                profile: Default::default(),
            },
        )
        .await;
    match result {
        CmdResult::Ok {
            sdp: Some(sdp),
            to_tag: Some(to_tag),
            ..
        } => (sdp, to_tag),
        other => panic!("expected an offer and a to_tag, got {other:?}"),
    }
}

fn srs_answer(addresses: &[SocketAddr]) -> String {
    let mut text = String::from("v=0\r\no=- 1 1 IN IP4 127.0.0.31\r\ns=-\r\nt=0 0\r\n");
    for address in addresses {
        text.push_str(&format!(
            "m=audio {} RTP/AVP 0\r\nc=IN IP4 {}\r\na=recvonly\r\n",
            address.port(),
            address.ip()
        ));
    }
    text
}

async fn answer_subscription(
    rig: &Rig,
    call_id: &str,
    tag: &str,
    to_tag: &str,
    ports: &[SocketAddr],
) {
    let answered = rig
        .engine
        .handle(
            CLIENT,
            Command::SubscribeAnswer {
                call_id: call_id.into(),
                from_tag: tag.into(),
                to_tag: to_tag.into(),
                sdp: srs_answer(ports),
                profile: Default::default(),
            },
        )
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
}

async fn subscribe_and_answer(rig: &Rig, call_id: &str, tag: &str, srs: SocketAddr) -> String {
    let (_, to_tag) = subscribe(rig, call_id, tag, &[tag]).await;
    answer_subscription(rig, call_id, tag, &to_tag, &[srs]).await;
    to_tag
}

/// Packets the recorder received, as `(payload type, ssrc)` counted by stream.
fn count_of(collected: &Collected, payload_type: u8, ssrc: u32) -> usize {
    collected
        .lock()
        .expect("recorder")
        .iter()
        .filter(|packet| **packet == (payload_type, ssrc))
        .count()
}

/// The raw tee of each call's subscription goes on to the same recorder through the join, while
/// joined and after the unjoin: every packet its party sent is copied, byte-for-byte codec and SSRC
/// of that party's own stream, so neither recorder gets the other call's media.
#[test]
fn a_siprec_subscription_on_each_call_keeps_copying_its_own_party_through_the_join() {
    on_big_stack(async {
        for keying in super::join_leg::PLAIN_AND_DTLS {
            // The payload type and SSRC the host sends: PCMU from a plain caller, Opus from a browser.
            let host_stream = if keying == HostKeying::Dtls {
                (111, super::join_leg::HOST_BROWSER_SSRC)
            } else {
                (0, 0x0C0C_0C0C)
            };
            let mut rig = rig(keying).await;
            let (host_srs, host_address) = bound_on(31).await;
            let (lender_srs, lender_address) = bound_on(32).await;
            let (host_seen, lender_seen) = (collect(host_srs), collect(lender_srs));
            subscribe_and_answer(&rig, CALLER_CALL, CALLER_TAG, host_address).await;
            subscribe_and_answer(&rig, BROWSER_CALL, BROWSER_TAG, lender_address).await;
            conversation(&mut rig).await;
            tokio::time::sleep(Duration::from_millis(150)).await;
            let sent = n(BEFORE) * 2 + n(SOLO) * 3;
            let (host_count, lender_count) = (
                count_of(&host_seen, host_stream.0, host_stream.1),
                count_of(&lender_seen, 111, super::join_leg::BROWSER_SSRC),
            );
            assert!(
            host_count.abs_diff(sent) <= 3 && lender_count.abs_diff(sent) <= 3,
            "every packet is copied: {host_count} and {lender_count} of {sent}; lender saw {:?}",
            lender_seen
                .lock()
                .expect("recorder")
                .iter()
                .take(3)
                .collect::<Vec<_>>()
        );
            for seen in [&host_seen, &lender_seen] {
                assert_eq!(
                    seen.lock().expect("recorder").len(),
                    if Arc::ptr_eq(seen, &host_seen) {
                        host_count
                    } else {
                        lender_count
                    },
                    "nothing but the call's own stream reaches its recorder"
                );
            }
        }
    });
}

/// A subscription asked for, answered and ended while joined works on the relay, and a stream that is
/// ended stops.
#[test]
fn a_siprec_subscription_is_started_and_ended_while_joined() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let (srs, address) = bound_on(33).await;
        let seen = collect(srs);
        let to_tag = subscribe_and_answer(&rig, BROWSER_CALL, BROWSER_TAG, address).await;
        rig.both_send((0, 0), 20, (true, true)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(count_of(&seen, 111, super::join_leg::BROWSER_SSRC) >= 18);
        let unsubscribed = rig
            .engine
            .handle(
                CLIENT,
                Command::Unsubscribe {
                    call_id: BROWSER_CALL.into(),
                    from_tag: BROWSER_TAG.into(),
                    to_tag,
                },
            )
            .await;
        assert!(
            matches!(unsubscribed, CmdResult::Ok { .. }),
            "{unsubscribed:?}"
        );
        let before = seen.lock().expect("recorder").len();
        rig.both_send((100, 100), 20, (true, true)).await;
        unjoin_ok(&rig).await;
        rig.both_send((200, 200), 20, (true, true)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(seen.lock().expect("recorder").len(), before, "it stopped");
        assert!(rig.engine.subscriptions.get(BROWSER_CALL).is_none());
        // One started while joined and kept goes on after the unjoin.
        rig.join_ok().await;
        let kept = subscribe_and_answer(&rig, CALLER_CALL, CALLER_TAG, address).await;
        let _ = kept;
        rig.both_send((300, 300), 10, (true, true)).await;
        unjoin_ok(&rig).await;
        rig.both_send((400, 400), 10, (true, true)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            count_of(&seen, 0, 0x0C0C_0C0C) >= 18,
            "the host's stream goes on after the unjoin"
        );
    });
}

/// A two-party host's subscription of both legs: the stream of the kept leg goes on through the join
/// and after it, and the stream of the released leg is not fed.
#[test]
fn a_two_party_hosts_subscription_follows_the_kept_leg_and_the_released_stream_stops() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let (kept_srs, kept_address) = bound_on(34).await;
        let (released_srs, released_address) = bound_on(35).await;
        let (kept_seen, released_seen) = (collect(kept_srs), collect(released_srs));
        let (_, to_tag) = subscribe(&rig, CALLER_CALL, CALLER_TAG, &[CALLER_TAG, CALLEE_TAG]).await;
        answer_subscription(
            &rig,
            CALLER_CALL,
            CALLER_TAG,
            &to_tag,
            &[kept_address, released_address],
        )
        .await;
        rig.caller_sends(0, 10).await;
        callee_sends(&rig, 0, 10).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(count_of(&kept_seen, 0, 0x0C0C_0C0C) >= 9);
        assert!(count_of(&released_seen, 0, 0x0D0D_0D0D) >= 9);
        rig.join_ok().await;
        let released_before = released_seen.lock().expect("released").len();
        rig.both_send((1000, 1000), 20, (true, true)).await;
        unjoin_ok(&rig).await;
        rig.caller_sends(2000, 20).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            count_of(&kept_seen, 0, 0x0C0C_0C0C) >= 9 + 38,
            "the kept leg's stream goes on through the join and after it"
        );
        assert_eq!(
            released_seen.lock().expect("released").len(),
            released_before,
            "the released leg's stream is not fed, and never takes the lender's media"
        );
        // The subscription ends cleanly, both streams' endpoints freed.
        let unsubscribed = rig
            .engine
            .handle(
                CLIENT,
                Command::Unsubscribe {
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLER_TAG.into(),
                    to_tag,
                },
            )
            .await;
        assert!(matches!(unsubscribed, CmdResult::Ok { .. }));
        assert!(rig.engine.subscriptions.get(CALLER_CALL).is_none());
    });
}

/// A two-party host's stereo tee: the caller's voice stays on the left through the join, the lender
/// is on the right in the callee's place, and after the unjoin the right is quiet. One connection.
#[test]
fn a_two_party_hosts_tee_keeps_the_caller_on_the_left_and_the_lender_in_the_callees_place() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let server = tee_on(&rig, CALLER_CALL, CALLER_TAG, true).await;
        both_talk(&mut rig, 0, 20).await;

        rig.join_ok().await;
        rig.both_send((1000, 1000), SOLO, (true, false)).await;
        rig.both_send((2000, 2000), SOLO, (false, true)).await;
        unjoin_ok(&rig).await;
        rig.caller_sends(5000, 30).await;
        let left = loud_frames(&server, 2, 0);
        let right = loud_frames(&server, 2, 1);
        assert!(
            left.iter().filter(|loud| **loud).count() >= 20 + n(SOLO) + 25,
            "the caller's voice is on the left throughout"
        );
        // The lender (browser alone) is heard on the right while joined, and nothing after.
        let right_loud = right.iter().filter(|loud| **loud).count();
        assert!(
            right_loud >= 20 + n(SOLO) - 4 && right_loud <= 20 + n(SOLO) + 4,
            "right: the callee before the join, the lender while joined, nothing after: {right_loud}"
        );
        assert!(
            right.iter().rev().take(20).all(|loud| !*loud),
            "the right channel is quiet after the unjoin"
        );
        assert_one_connection(&server, "two-party host");
    });
}

/// A tee on a secure bridge sits on the bridge the join replaces: refused by name, untouched. A tee
/// with extra sources is not a joined call's and is refused `call-joined` while joined.
#[test]
fn a_tee_on_a_secure_bridge_and_a_multi_source_tee_are_still_refused_by_name() {
    on_big_stack(async {
        // A tee that streams through a crypto bridge.
        let rig = super::join_leg::two_leg_sdes_rig().await;
        let server = tee_on(&rig, CALLER_CALL, CALLER_TAG, false).await;
        let refused = rig.engine.handle(CLIENT, join_command()).await;
        assert!(
            matches!(&refused, CmdResult::Error { reason }
                if reason.contains("join-leg-attachment") && reason.contains("secure bridge")),
            "{refused:?}"
        );
        assert!(rig.engine.ws_tees.contains_key(CALLER_CALL));
        assert!(!server.closed());
        // A multi-source tee is not a joined call's.
        let rig = self::super::join_leg::rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let multi = rig
            .engine
            .handle(
                CLIENT,
                Command::AttachWsTee {
                    stream_id: None,
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLER_TAG.into(),
                    ws_uri: "ws://127.0.0.1:1/never".into(),
                    direction: WsTeeDirection::Caller,
                    channels: Some(2),
                    sample_rate: None,
                    additional_sources: vec![siphon_rtp_proto::RecordingSource {
                        call_id: BROWSER_CALL.into(),
                        from_tag: BROWSER_TAG.into(),
                    }],
                },
            )
            .await;
        assert!(
            matches!(&multi, CmdResult::Error { reason } if reason.contains("call-joined")),
            "{multi:?}"
        );
    });
}

// ---- a host that keeps the callee ----------------------------------------------------------------------

async fn join_keeping(rig: &Rig, tag: &str) {
    let joined = rig
        .engine
        .handle(
            CLIENT,
            Command::JoinLeg {
                call_id: CALLER_CALL.into(),
                from_tag: tag.into(),
                leg: siphon_rtp_proto::JoinedLeg {
                    call_id: BROWSER_CALL.into(),
                    from_tag: BROWSER_TAG.into(),
                },
            },
        )
        .await;
    assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
}

async fn unjoin_keeping(rig: &Rig, tag: &str) {
    let unjoined = rig
        .engine
        .handle(
            CLIENT,
            Command::UnjoinLeg {
                call_id: CALLER_CALL.into(),
                from_tag: tag.into(),
            },
        )
        .await;
    assert!(matches!(unjoined, CmdResult::Ok { .. }), "{unjoined:?}");
}

/// The callee sends `count` frames, loud or silent, one every 20 ms.
async fn callee_runs(rig: &Rig, first: u16, count: u16, loud: bool) {
    for sequence in first..first + count {
        callee_frame(rig, sequence, loud).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn tee_command_for(server: &TeeServer, direction: WsTeeDirection, channels: u8) -> Command {
    Command::AttachWsTee {
        stream_id: None,
        call_id: CALLER_CALL.into(),
        from_tag: CALLER_TAG.into(),
        ws_uri: server.uri.clone(),
        direction,
        channels: Some(channels),
        sample_rate: Some(8_000),
        additional_sources: Vec::new(),
    }
}

/// How many audio frames the stream holds so far: where a phase starts.
fn mark(server: &TeeServer, channels: usize) -> usize {
    loud_frames(server, channels, 0).len()
}

/// Loud frames of `channel` among those that arrived after `from` (a [`mark`]).
fn loud_after(server: &TeeServer, channels: usize, channel: usize, from: usize) -> usize {
    loud_frames(server, channels, channel)
        .iter()
        .skip(from)
        .filter(|loud| **loud)
        .count()
}

/// A stereo tee of a host that keeps the callee: the callee stays on the right channel through the
/// join, after the unjoin and through a second join, and the left channel carries the lender while
/// joined and nothing after. (A tee rebuilt for the collapsed call put the callee on the left.)
#[test]
fn a_stereo_tee_of_a_host_that_keeps_the_callee_keeps_it_on_the_right_channel() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let server = tee_of_host(&rig, WsTeeDirection::Both, 2).await;
        both_talk(&mut rig, 0, 20).await;
        join_keeping(&rig, CALLEE_TAG).await;
        // Joined: the lender speaks (left), the callee stays quiet.
        for tick in 0..25u16 {
            callee_frame(&rig, 100 + tick, false).await;
            rig.browser_sends(2000 + tick, 1).await;
        }
        let left_joined = loud_frames(&server, 2, 0)
            .iter()
            .filter(|loud| **loud)
            .count();
        assert!(
            left_joined >= 20 + 18,
            "the lender is on the left while joined: {left_joined}"
        );
        unjoin_keeping(&rig, CALLEE_TAG).await;
        let after = mark(&server, 2);
        callee_runs(&rig, 200, 40, true).await;
        assert!(
            loud_after(&server, 2, 1, after) >= 30,
            "after the unjoin the callee is still on the right"
        );
        assert_eq!(
            loud_after(&server, 2, 0, after),
            0,
            "and nothing is on the left, where the released caller was"
        );
        // A re-tap (what a re-offer's answer does) keeps it there too.
        rig.engine.retap_ws_tee(CALLER_CALL).await;
        let retapped = mark(&server, 2);
        callee_runs(&rig, 250, 30, true).await;
        assert!(
            loud_after(&server, 2, 1, retapped) >= 22,
            "a re-tap keeps the callee right"
        );
        assert_eq!(loud_after(&server, 2, 0, retapped), 0, "and the left quiet");
        // A second join of the collapsed host: its one leg is the callee, still on the right.
        join_keeping(&rig, CALLEE_TAG).await;
        let second = mark(&server, 2);
        callee_runs(&rig, 300, 40, true).await;
        assert!(
            loud_after(&server, 2, 1, second) >= 30,
            "the callee stays right in a second join"
        );
        assert_eq!(
            loud_after(&server, 2, 0, second),
            0,
            "nothing on the left in a second join"
        );
        assert_one_connection(&server, "kept-callee stereo tee");
    });
}

/// A callee-only mono tee follows the callee through the join, the unjoin and a second join: the
/// stream never goes quiet while the callee talks (a sink on the caller's channel is dropped by a
/// callee-only assembler).
#[test]
fn a_callee_only_tee_of_a_host_that_keeps_the_callee_streams_through_unjoin_and_a_second_join() {
    on_big_stack(async {
        let rig = two_leg_rig().await;
        let server = tee_of_host(&rig, WsTeeDirection::Callee, 1).await;
        callee_runs(&rig, 0, 20, true).await;
        join_keeping(&rig, CALLEE_TAG).await;
        callee_runs(&rig, 100, 25, true).await;
        let joined = loud_frames(&server, 1, 0)
            .iter()
            .filter(|loud| **loud)
            .count();
        assert!(joined >= 40, "the callee streams while joined: {joined}");
        unjoin_keeping(&rig, CALLEE_TAG).await;
        let after = mark(&server, 1);
        callee_runs(&rig, 200, 40, true).await;
        assert!(
            loud_after(&server, 1, 0, after) >= 30,
            "the callee streams after the unjoin"
        );
        join_keeping(&rig, CALLEE_TAG).await;
        let second = mark(&server, 1);
        callee_runs(&rig, 300, 40, true).await;
        assert!(
            loud_after(&server, 1, 0, second) >= 30,
            "and in a second join"
        );
        assert_one_connection(&server, "kept-callee mono tee");
    });
}

async fn tee_of_host(rig: &Rig, direction: WsTeeDirection, channels: u8) -> TeeServer {
    let server = tee_server().await;
    let teed = rig
        .engine
        .handle(CLIENT, tee_command_for(&server, direction, channels))
        .await;
    assert!(matches!(teed, CmdResult::Ok { .. }), "{teed:?}");
    server
}

/// A join refused after it looked at the calls' attachments (and released what it must, past its
/// first read) changes nothing: a tee, a subscription and a recording on the host and a tee and a
/// subscription on the lender go on, on the same connection, recorder and file. No fault is injected:
/// the refusal is the lender call being created again while the join waited for the lock.
#[test]
fn a_join_refused_at_its_second_read_leaves_every_attachment_running() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let directory = tempfile::tempdir().expect("tempdir");
        let id = started(
            &rig,
            start_wav(
                CALLER_CALL,
                CALLER_TAG,
                directory.path(),
                RecordingFormat::Wav,
            ),
        )
        .await;
        let host_tee = tee_on(&rig, CALLER_CALL, CALLER_TAG, true).await;
        let lender_tee = tee_on(&rig, BROWSER_CALL, BROWSER_TAG, false).await;
        let (host_srs, host_address) = bound_on(41).await;
        let (lender_srs, lender_address) = bound_on(42).await;
        let (host_seen, lender_seen) = (collect(host_srs), collect(lender_srs));
        subscribe_and_answer(&rig, CALLER_CALL, CALLER_TAG, host_address).await;
        subscribe_and_answer(&rig, BROWSER_CALL, BROWSER_TAG, lender_address).await;
        both_talk(&mut rig, 0, 20).await;
        let refused = super::join_leg_commit::join_at(&rig, JoinPoint::AfterLock, async {
            if let Some(mut call) = rig.engine.calls.get_mut(BROWSER_CALL) {
                call.instance += 1;
            }
        })
        .await;
        assert!(
            matches!(&refused, CmdResult::Error { reason } if reason.contains("call-replaced")),
            "refused at the second read, after the first mutation point: {refused:?}"
        );
        assert!(rig.engine.joins.is_empty());
        let marks = (mark(&host_tee, 2), mark(&lender_tee, 1));
        let raw = (
            host_seen.lock().expect("host").len(),
            lender_seen.lock().expect("lender").len(),
        );
        both_talk(&mut rig, 100, 20).await;
        rig.browser_sends(300, 20).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            loud_after(&host_tee, 2, 0, marks.0) >= 15,
            "the host's tee streams"
        );
        assert!(
            loud_after(&lender_tee, 1, 0, marks.1) >= 15,
            "the lender's tee streams"
        );
        assert_one_connection(&host_tee, "host");
        assert_one_connection(&lender_tee, "lender");
        assert!(
            host_seen.lock().expect("host").len() >= raw.0 + 15,
            "the host's recorder"
        );
        assert!(
            lender_seen.lock().expect("lender").len() >= raw.1 + 15,
            "the lender's recorder"
        );
        let path = stopped_file(&mut rig, CALLER_CALL, CALLER_TAG, &id).await;
        assert_voice(
            &file_windows(&path),
            &[('B', 40)],
            "one file, before and after the refused join",
        );
    });
}

/// A recording whose only source is the leg the join releases (made so by taking the caller's sink
/// off a stereo recording of both). Observed and pinned: while joined it records the lender on the
/// released party's channel, and at the unjoin, with nothing of the released party left to tap, it
/// ends once as `call_ended` with its file complete.
#[test]
fn a_recording_of_only_the_released_leg_records_the_lender_then_ends_call_ended_at_the_unjoin() {
    on_big_stack(async {
        let mut rig = two_leg_rig().await;
        let directory = tempfile::tempdir().expect("tempdir");
        let mut command = start_wav(
            CALLER_CALL,
            CALLER_TAG,
            directory.path(),
            RecordingFormat::Wav,
        );
        if let Command::StartRecording { direction, .. } = &mut command {
            *direction = Some(siphon_rtp_proto::RecordingDirection::Ingress);
        }
        let id = started(&rig, command).await;
        // Leave the callee's ingress as the recording's only source.
        rig.engine.media.control(
            CALLER_CALL,
            crate::media_pipeline::MediaControl::RemoveForkTagged {
                source_a: true,
                tag: id.clone(),
            },
        );
        {
            let mut recording = rig.engine.recordings.get_mut(&id).expect("recording");
            recording.ingress_legs = vec![false];
            recording.egress_legs = Vec::new();
            let taps = recording.taps.as_mut().expect("taps");
            taps.layout.retain(|(source, _)| {
                matches!(
                    source,
                    crate::engine::record::TapSource::Ingress { source_a: false }
                )
            });
            assert_eq!(taps.layout.len(), 1, "the callee's ingress alone");
        }
        both_talk(&mut rig, 0, 20).await;
        rig.join_ok().await;
        rig.events_of();
        rig.browser_sends(1000, 25).await;
        unjoin_ok(&rig).await;
        // The writer finalizes on its own task: wait for its event with a bounded deadline rather
        // than a fixed sleep, then give a second event a moment to show up before counting.
        let mut ended = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while ended.is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
            ended.extend(super::join_leg_carry::finished(&mut rig));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        ended.extend(super::join_leg_carry::finished(&mut rig));
        assert_eq!(ended.len(), 1, "it ends once, at the unjoin: {ended:?}");
        assert_eq!(ended[0].1, id);
        assert_eq!(ended[0].3, siphon_rtp_proto::RecordingEndReason::CallEnded);
        let path = ended[0].2.clone().expect("the file is complete and named");
        assert_voice(
            &file_windows(&path),
            &[('R', 20 + 25)],
            "the callee, then the lender, on the released party's channel",
        );
    });
}

/// A subscription naming the leg a join released is refused by name while that leg is gone, never
/// quietly mapped onto the kept leg (an unknown tag reads as leg A); the kept leg's own tag works.
#[test]
fn a_subscription_naming_the_released_leg_is_refused_while_the_leg_is_gone() {
    on_big_stack(async {
        let rig = two_leg_rig().await;
        rig.join_ok().await;
        for released_tag in [CALLEE_TAG, "no-such-tag"] {
            let refused = rig
                .engine
                .handle(
                    CLIENT,
                    Command::SubscribeRequest {
                        call_id: CALLER_CALL.into(),
                        from_tags: vec![released_tag.into()],
                        sdp: None,
                        profile: Default::default(),
                    },
                )
                .await;
            assert!(
                matches!(&refused, CmdResult::Error { reason }
                    if reason.contains("not on this call")),
                "{released_tag}: {refused:?}"
            );
        }
        assert!(rig.engine.subscriptions.get(CALLER_CALL).is_none());
        let (_, to_tag) = subscribe(&rig, CALLER_CALL, CALLER_TAG, &[CALLER_TAG]).await;
        assert!(!to_tag.is_empty(), "the kept leg's own tag is accepted");
    });
}

/// A tee asked for on a joined call dials while holding the join's claim; the end of the host call
/// forces the join to end under it. The tee is then refused (`call-joined`, retry) and its
/// connection dropped, never put on a pipeline the claim did not cover.
#[test]
fn a_tee_whose_join_ends_while_it_dials_is_refused_and_leaves_nothing_behind() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        // A tee server that holds the handshake until told.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let uri = format!("ws://{}/tee", listener.local_addr().expect("address"));
        let release = Arc::new(tokio::sync::Notify::new());
        let waiting = release.clone();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                waiting.notified().await;
                if let Ok(socket) = tokio_tungstenite::accept_async(stream).await {
                    drop(socket);
                }
            }
        });
        let attach = rig.engine.handle(
            CLIENT,
            Command::AttachWsTee {
                stream_id: None,
                call_id: BROWSER_CALL.into(),
                from_tag: BROWSER_TAG.into(),
                ws_uri: uri,
                direction: WsTeeDirection::Caller,
                channels: Some(1),
                sample_rate: Some(8_000),
                additional_sources: Vec::new(),
            },
        );
        let end_the_join = async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let deleted = rig
                .engine
                .handle(
                    CLIENT,
                    Command::Delete {
                        call_id: CALLER_CALL.into(),
                        from_tag: CALLER_TAG.into(),
                        to_tag: None,
                    },
                )
                .await;
            release.notify_one();
            deleted
        };
        let (attached, deleted) = tokio::join!(attach, end_the_join);
        assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
        assert!(
            matches!(&attached, CmdResult::Error { reason }
                if reason.contains("the join ended while the tee was being started")),
            "{attached:?}"
        );
        assert!(!rig.engine.ws_tees.contains_key(BROWSER_CALL));
        assert!(rig.engine.joins.is_empty());
    });
}
