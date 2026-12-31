#![cfg(test)]

//! `join_leg` with DTLS-SRTP on both sides: two browsers, each keyed by an association of its own,
//! joined in one relay. Neither association is touched (no handshake, no re-key, RFC 8842 §5.5): each
//! flow is retargeted at the relay as its own party, and goes back to its own call keyed when the
//! join ends or fails. The calls' own ICE credentials, `a=tls-id`s and fingerprints are never mixed
//! (RFC 5764, RFC 8842 §3.1).

use super::dtls_both_hold::{dtls_both_on, Twin};
use super::dtls_sdes_transcrypt::on_big_stack;
use super::ice_lite_local::{bound_on, datagrams_within};
use super::join_leg::dtls_browser;
use super::join_leg::{
    rig, two_leg_rig, two_leg_sdes_rig, unjoin_command, HostKeying, Rig, BROWSER_CALL,
    BROWSER_SSRC, BROWSER_TAG, CALLER_CALL, CALLER_TAG, HOST_BROWSER_SSRC,
};
use super::*;
use siphon_rtp_codec::factory::encoder_for;
use siphon_rtp_proto::JoinEndReason;
use std::net::Ipv4Addr;

fn delete(call_id: &str, tag: &str) -> Command {
    Command::Delete {
        call_id: call_id.into(),
        from_tag: tag.into(),
        to_tag: None,
    }
}

fn reason_of(result: &CmdResult) -> String {
    match result {
        CmdResult::Error { reason } => reason.clone(),
        other => panic!("expected an error, got {other:?}"),
    }
}

/// Both calls are back on an actor of their own, joined with nothing.
fn on_own_pipelines(rig: &Rig) {
    for id in [CALLER_CALL, BROWSER_CALL] {
        let call = rig.engine.calls.get(id).expect("call");
        assert_eq!(call.pipeline, PipelineKind::Media, "{id}");
        assert!(rig.engine.media().is_media_call(id), "{id}");
    }
    assert!(rig.engine.joins.is_empty(), "the registry drains");
}

/// The first datagram a DTLS record on either browser's socket within `window`: how many there were.
async fn dtls_records_on(rig: &Rig, window: Duration) -> usize {
    let host = rig.host_browser.as_ref().expect("a DTLS host");
    let mut count = 0;
    let mut buffer = [0u8; 2048];
    for socket in [&host.browser.reflexive, &rig.browser.reflexive] {
        let deadline = tokio::time::Instant::now() + window;
        while let Ok(Ok(_)) = tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await
        {
            if (20..=63).contains(&buffer[0]) {
                count += 1;
            }
        }
    }
    count
}

/// Each party sends `ticks` frames; then each is read by the other. `true` when both are heard, with
/// every DTLS record that crossed either socket counted in `records`.
pub(super) async fn talk(
    rig: &mut Rig,
    (host_first, browser_first): (u16, u16),
    records: &mut usize,
) -> bool {
    let mut heard = (false, false);
    for round in 0..3u16 {
        rig.browser_sends(browser_first + round * 20, 20).await;
        heard.0 = heard.0
            || rig
                .caller_hears_loud_counting(Duration::from_millis(300), records)
                .await;
        rig.caller_sends(host_first + round * 20, 20).await;
        heard.1 = heard.1
            || rig
                .browser_hears_loud(Duration::from_millis(300), records)
                .await
                == Some(true);
        if heard == (true, true) {
            break;
        }
    }
    heard == (true, true)
}

/// The summary legs of each call in `events`, by call id.
fn summaries(
    events: Vec<Event>,
) -> std::collections::HashMap<String, Vec<siphon_rtp_proto::LegSummary>> {
    events
        .into_iter()
        .filter_map(|event| match event {
            Event::CallSummary { call_id, legs, .. } => Some((call_id, legs)),
            _ => None,
        })
        .collect()
}

/// A host leg keyed by its own DTLS association, joined with a lent one: the relay carries audio both
/// ways under each association's keys, and no DTLS record crosses either socket.
#[test]
fn two_keyed_dtls_peers_talk_through_the_join_without_a_new_handshake() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Dtls).await;
        assert_eq!(rig.kinds(), (PipelineKind::Media, PipelineKind::Media));
        rig.join_ok().await;
        assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
        assert!(rig.engine.media().is_media_call(CALLER_CALL));
        let mut records = 0;
        assert!(
            talk(&mut rig, (100, 300), &mut records).await,
            "audio crosses both ways under each association's own keys"
        );
        assert_eq!(
            records + dtls_records_on(&rig, Duration::from_millis(300)).await,
            0,
            "no DTLS record crossed either socket (RFC 8842 §5.5)"
        );
        // Each call reports its own leg, counted at the relay.
        rig.events_of();
        rig.engine
            .handle(CLIENT, delete(CALLER_CALL, CALLER_TAG))
            .await;
        rig.engine
            .handle(CLIENT, delete(BROWSER_CALL, BROWSER_TAG))
            .await;
        let ended = summaries(rig.events_of());
        for id in [CALLER_CALL, BROWSER_CALL] {
            let legs = ended.get(id).expect("a summary");
            assert_eq!(legs.len(), 1, "{id}: one party");
            assert!(legs[0].packets_in > 0 && legs[0].packets_out > 0, "{id}");
        }
    });
}

/// Each peer's SRTP replay window and rollover counter continue across the join. Each peer sends up
/// to the end of its 16-bit sequence space before the join and past it (the rollover counter turns,
/// RFC 3711 §3.3.1) after it: a re-keyed context at the relay would take the first packet past the wrap
/// for a new stream under the wrong index and fail to open it. A datagram a peer sent before the join
/// is still a replay after it.
#[test]
fn each_peers_replay_window_and_rollover_counter_continue_across_the_join() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Dtls).await;
        let mut encoder = encoder_for(&opus_spec()).expect("encoder");
        let host_socket = rig
            .host_browser
            .as_ref()
            .expect("host")
            .browser
            .reflexive
            .clone();
        let mut early = Vec::new();
        for sequence in 65_530..=u16::MAX {
            for host in [true, false] {
                let ssrc = if host {
                    HOST_BROWSER_SSRC
                } else {
                    BROWSER_SSRC
                };
                let packet = super::dtls_both::opus_packet(&mut encoder, sequence, ssrc);
                let mut sealed = Vec::new();
                if host {
                    let leg = &mut rig.host_browser.as_mut().expect("host").leg;
                    leg.protect(&packet, &mut sealed).expect("seal");
                    host_socket
                        .send_to(&sealed, rig.caller_media)
                        .await
                        .expect("send");
                } else {
                    rig.browser_leg.protect(&packet, &mut sealed).expect("seal");
                    rig.browser
                        .reflexive
                        .send_to(&sealed, rig.browser_media)
                        .await
                        .expect("send");
                }
                early.push((host, sealed));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        rig.join_ok().await;
        let _ = datagrams_within(&host_socket, Duration::from_millis(100)).await;
        let _ = datagrams_within(&rig.browser.reflexive, Duration::from_millis(100)).await;
        // The last datagram each peer sent before the join is a replay.
        let mut records = 0;
        for (host, sealed) in early.iter().rev().take(2) {
            for _ in 0..15 {
                if *host {
                    host_socket
                        .send_to(sealed, rig.caller_media)
                        .await
                        .expect("replay");
                } else {
                    rig.browser
                        .reflexive
                        .send_to(sealed, rig.browser_media)
                        .await
                        .expect("replay");
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        assert!(
            rig.browser_hears_loud(Duration::from_millis(300), &mut records)
                .await
                != Some(true),
            "the host's replayed datagram never reaches the browser"
        );
        assert!(
            !rig.caller_hears_loud(Duration::from_millis(300)).await,
            "the browser's replayed datagram never reaches the host"
        );
        // Past the wrap, under the rolled-over index: both are heard through the relay.
        assert!(
            talk(&mut rig, (0, 0), &mut records).await,
            "audio past the sequence wrap still flows both ways"
        );
    });
}

fn opus_spec() -> siphon_rtp_codec::factory::CodecSpec {
    super::dtls_both::opus()
}

/// An unjoin hands each association back to its own call, keyed: each peer is carried by its own
/// call's pipeline again with no handshake, and the same two calls join again.
#[test]
fn an_unjoin_returns_each_dtls_peer_to_its_own_call_and_they_can_join_again() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Dtls).await;
        rig.join_ok().await;
        rig.events_of();
        let unjoined = rig.engine.handle(CLIENT, unjoin_command()).await;
        assert!(matches!(unjoined, CmdResult::Ok { .. }), "{unjoined:?}");
        on_own_pipelines(&rig);
        // Each peer's frames now land on its own call, counted there and nowhere else.
        let _ = dtls_records_on(&rig, Duration::from_millis(200)).await;
        rig.browser_sends(100, 20).await;
        rig.caller_sends(300, 20).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            dtls_records_on(&rig, Duration::from_millis(200)).await,
            0,
            "no handshake on the way back"
        );
        for id in [CALLER_CALL, BROWSER_CALL] {
            let packets = rig
                .engine
                .media()
                .final_quality(id, Duration::from_millis(500))
                .await;
            assert!(packets.is_some(), "{id} has an actor of its own again");
        }
        // The associations are alive: the same two calls join again and audio flows.
        rig.join_ok().await;
        let mut records = 0;
        assert!(talk(&mut rig, (500, 700), &mut records).await);
        assert_eq!(records, 0);
    });
}

/// A join that fails after the commit puts both associations back on their own calls, keyed, and
/// media works on each call afterwards. Each injection is consumed once and named in the answer.
#[test]
fn a_failed_join_leaves_both_associations_keyed_and_both_calls_carrying_media() {
    on_big_stack(async {
        for host_fault in [false, true] {
            let mut rig = rig(HostKeying::Dtls).await;
            if host_fault {
                rig.engine.join_pause.fail_host_retarget();
            } else {
                rig.engine
                    .join_retarget_fault
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            let joined = rig.join().await;
            let reason = reason_of(&joined);
            assert!(
                reason.contains("injected")
                    && reason.contains(if host_fault { "host leg" } else { "lent leg" })
                    && reason.contains("back on their own pipelines"),
                "{reason}"
            );
            assert!(
                !rig.engine.join_pause.take_host_retarget_fault()
                    && !rig
                        .engine
                        .join_retarget_fault
                        .load(std::sync::atomic::Ordering::SeqCst),
                "the injected fault was consumed"
            );
            on_own_pipelines(&rig);
            assert!(rig
                .events_of()
                .iter()
                .all(|event| !matches!(event, Event::JoinEnded { .. })));
            // Both associations are keyed on their own calls: the same two calls join again and
            // audio crosses both ways under each association's own keys, with no handshake.
            let _ = dtls_records_on(&rig, Duration::from_millis(100)).await;
            rig.join_ok().await;
            let mut records = 0;
            assert!(
                talk(&mut rig, (100, 300), &mut records).await,
                "host_fault {host_fault}: audio crosses both ways after the failed join"
            );
            assert_eq!(records, 0, "host_fault {host_fault}: no handshake");
        }
    });
}

/// A join refused before the commit changes nothing: both associations stay keyed on their own calls.
#[test]
fn a_refused_dtls_join_changes_nothing() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Dtls).await;
        // The lender is a call that is not the host's: a name the engine does not know.
        let result = rig
            .engine
            .handle(
                CLIENT,
                Command::JoinLeg {
                    call_id: CALLER_CALL.into(),
                    from_tag: "wrong-tag".into(),
                    leg: siphon_rtp_proto::JoinedLeg {
                        call_id: BROWSER_CALL.into(),
                        from_tag: BROWSER_TAG.into(),
                    },
                },
            )
            .await;
        assert!(
            reason_of(&result).contains("join-leg-leg-unknown"),
            "{result:?}"
        );
        on_own_pipelines(&rig);
        let mut records = 0;
        rig.join_ok().await;
        assert!(talk(&mut rig, (100, 300), &mut records).await);
    });
}

/// A stranger spraying both endpoints through the join is relayed nowhere: each leg keeps the gate
/// and latch it had, and the legitimate peers keep talking.
#[test]
fn a_stranger_spraying_both_dtls_endpoints_is_dropped_before_and_after_the_join() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Dtls).await;
        let (stranger, _) = bound_on(77).await;
        let stranger = Arc::new(stranger);
        let (host_media, browser_media) = (rig.caller_media, rig.browser_media);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flood = {
            let (stranger, stop) = (stranger.clone(), stop.clone());
            tokio::spawn(async move {
                let mut sequence = 0u16;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    // Something shaped like Opus SRTP, under a key neither association negotiated.
                    let mut forged = vec![0x80, 111];
                    forged.extend_from_slice(&sequence.to_be_bytes());
                    forged.extend_from_slice(&[0, 0, 0, 1, 0x5E, 0xAD, 0xBE, 0xEF]);
                    forged.extend_from_slice(&[0xAB; 40]);
                    let _ = stranger.send_to(&forged, host_media).await;
                    let _ = stranger.send_to(&forged, browser_media).await;
                    sequence = sequence.wrapping_add(1);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        rig.join_ok().await;
        let mut records = 0;
        assert!(
            talk(&mut rig, (100, 300), &mut records).await,
            "the peers talk through the flood"
        );
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = flood.await;
        let mut buffer = [0u8; 2048];
        assert!(
            tokio::time::timeout(Duration::from_millis(300), stranger.recv_from(&mut buffer))
                .await
                .is_err(),
            "nothing was ever sent toward the stranger"
        );
    });
}

/// Consent failing on the lender while joined ends the join as any end of the lender does: the host
/// goes back to its own call keyed and keeps talking to its own peer's pipeline.
#[test]
fn consent_failure_on_the_lender_ends_the_join_and_the_host_stays() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Dtls).await;
        rig.join_ok().await;
        rig.events_of();
        assert!(
            rig.engine
                .reap_call(
                    BROWSER_CALL,
                    "consent_failed",
                    siphon_rtp_proto::MediaTimeoutReason::NoMedia
                )
                .await
        );
        assert!(rig.engine.calls.get(BROWSER_CALL).is_none());
        let host = rig.engine.calls.get(CALLER_CALL).expect("host stays");
        assert_eq!(host.pipeline, PipelineKind::Media);
        drop(host);
        assert!(rig.engine.joins.is_empty());
        let ended: Vec<_> = rig
            .events_of()
            .into_iter()
            .filter_map(|event| match event {
                Event::JoinEnded {
                    call_id, reason, ..
                } => Some((call_id, reason)),
                _ => None,
            })
            .collect();
        assert_eq!(
            ended,
            vec![(CALLER_CALL.to_string(), JoinEndReason::PeerMediaTimeout)]
        );
        // The host's association is keyed on its own call: it joins a new browser and they talk.
        rig.replace_lender().await;
        rig.join_ok().await;
        let mut records = 0;
        assert!(
            talk(&mut rig, (100, 300), &mut records).await,
            "the surviving host carries media both ways with a new lender"
        );
        assert_eq!(records, 0, "no handshake");
    });
}

// ----------------------------------------------------------------------------------------------
// A re-offer of either DTLS party while joined.

/// The host browser's re-offer: its own association restated (or `fingerprint`/`setup` changed).
pub(super) fn host_reoffer(rig: &Rig, direction: &str, fingerprint: &str, setup: &str) -> Command {
    let host = rig.host_browser.as_ref().expect("a DTLS host");
    Command::Reoffer {
        call_id: CALLER_CALL.into(),
        from_tag: CALLER_TAG.into(),
        sdp: host.browser.offer(&format!(
            "m=audio {} UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\n\
             a=fmtp:111 minptime=10;useinbandfec=1\r\na=rtcp-mux\r\na={direction}\r\n\
             a=setup:{setup}\r\na=fingerprint:{fingerprint}\r\n",
            host.browser.signalled_address.port(),
        )),
        profile: Default::default(),
    }
}

fn browser_reoffer(rig: &Rig, direction: &str, fingerprint: &str, setup: &str) -> Command {
    Command::Reoffer {
        call_id: BROWSER_CALL.into(),
        from_tag: BROWSER_TAG.into(),
        sdp: rig.browser.offer(&format!(
            "m=audio {} UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\n\
             a=fmtp:111 minptime=10;useinbandfec=1\r\na=rtcp-mux\r\na={direction}\r\n\
             a=setup:{setup}\r\na=fingerprint:{fingerprint}\r\n",
            rig.browser.signalled_address.port(),
        )),
        profile: Default::default(),
    }
}

/// The attribute `name`'s value in a description (the first one).
fn attribute(description: &str, name: &str) -> Option<String> {
    description.lines().find_map(|line| {
        line.trim()
            .strip_prefix(&format!("a={name}:"))
            .map(str::to_string)
    })
}

/// A re-offer of either party restating its association is answered for its own party with the
/// engine's fingerprint and the role the association runs, and the join stands; one that changes the
/// association is refused by name, with the join, both calls and the relay as they were.
#[test]
fn a_reoffer_of_either_dtls_party_keeps_its_association_and_a_changed_one_is_refused() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Dtls).await;
        rig.join_ok().await;
        let host_fingerprint = rig.host_browser.as_ref().expect("host").fingerprint.clone();
        let browser_fingerprint = rig.browser_fingerprint.clone();
        let first_host = attribute(&rig.caller_answer, "fingerprint");
        let first_browser = attribute(&rig.browser_answer, "fingerprint");
        for (command, first, party) in [
            (
                host_reoffer(&rig, "sendrecv", &host_fingerprint, "passive"),
                first_host,
                "host",
            ),
            (
                browser_reoffer(&rig, "sendrecv", &browser_fingerprint, "passive"),
                first_browser,
                "lender",
            ),
        ] {
            let answered = rig.engine.handle(CLIENT, command).await;
            let text = ok_sdp_text(&answered);
            assert_eq!(
                attribute(&text, "fingerprint"),
                first,
                "{party}: the engine's own fingerprint, as its first answer"
            );
            assert_eq!(
                attribute(&text, "setup").as_deref(),
                Some("active"),
                "{party}: the role the association runs (RFC 5763 §5)"
            );
        }
        assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
        // A changed association (another fingerprint) is a new one (RFC 8842 §3.1): refused by name.
        let other = siphon_rtp_dtls::DtlsCertificate::generate().expect("certificate");
        let hex = other
            .fingerprint()
            .bytes
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        let changed = format!("sha-256 {hex}");
        for command in [
            host_reoffer(&rig, "sendrecv", &changed, "passive"),
            browser_reoffer(&rig, "sendrecv", &changed, "passive"),
        ] {
            let refused = rig.engine.handle(CLIENT, command).await;
            assert!(
                reason_of(&refused).contains("join-leg-dtls-changed"),
                "{refused:?}"
            );
        }
        assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
        let mut records = 0;
        assert!(
            talk(&mut rig, (100, 300), &mut records).await,
            "the join stands after the refusals"
        );
        assert_eq!(records, 0);
    });
}

/// `command`'s re-offer with the attribute line `line` (CRLF added) appended to its description.
fn with_line(command: Command, line: &str) -> Command {
    match command {
        Command::Reoffer {
            call_id,
            from_tag,
            sdp,
            profile,
        } => Command::Reoffer {
            call_id,
            from_tag,
            sdp: format!("{sdp}{line}\r\n"),
            profile,
        },
        other => panic!("not a re-offer: {other:?}"),
    }
}

/// A DTLS host that re-offers without DTLS (plain RTP), under another `a=tls-id`, or swapping the
/// DTLS roles is refused by name, each leaving the join, both associations and the relay as they
/// were: the keying of a stream is part of what a re-offer restates (RFC 3264 §8.3), and an existing
/// association keeps its identity (RFC 8842 §3.1) and its roles (RFC 5763 §5).
#[test]
fn a_dtls_host_that_drops_dtls_changes_its_tls_id_or_swaps_roles_is_refused_by_name() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Dtls).await;
        rig.join_ok().await;
        let fingerprint = rig.host_browser.as_ref().expect("host").fingerprint.clone();
        let plain = {
            let host = rig.host_browser.as_ref().expect("host");
            Command::Reoffer {
                call_id: CALLER_CALL.into(),
                from_tag: CALLER_TAG.into(),
                sdp: host.browser.offer(&format!(
                    "m=audio {} RTP/AVP 111\r\na=rtpmap:111 opus/48000/2\r\na=rtcp-mux\r\n\
                     a=sendrecv\r\n",
                    host.browser.signalled_address.port(),
                )),
                profile: Default::default(),
            }
        };
        for (command, token, said) in [
            (plain, "join-leg-keying-changed", "keyed"),
            (
                with_line(
                    host_reoffer(&rig, "sendrecv", &fingerprint, "passive"),
                    "a=tls-id:another-association",
                ),
                "join-leg-dtls-changed",
                "tls-id",
            ),
            (
                host_reoffer(&rig, "sendrecv", &fingerprint, "active"),
                "join-leg-dtls-changed",
                "roles",
            ),
        ] {
            let refused = rig.engine.handle(CLIENT, command).await;
            let reason = reason_of(&refused);
            assert!(
                reason.contains(token) && reason.contains(said),
                "{token}: {reason}"
            );
            assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
        }
        let mut records = 0;
        assert!(
            talk(&mut rig, (100, 300), &mut records).await,
            "the join stands after the refusals"
        );
        assert_eq!(records, 0);
    });
}

/// Two joins of the same pair issued the opposite way round at once (X hosting Y, Y hosting X), each
/// its own task and the order they are issued in alternating: one is made, the other is refused
/// `join-leg-busy`, and the pair is joined one way, never both. Over the iterations each way round
/// (X hosting, Y hosting) is the one that is made.
#[test]
fn crossed_joins_of_two_dtls_calls_make_one_join_and_refuse_the_other_busy() {
    on_big_stack(async {
        let mut made = std::collections::HashSet::new();
        for iteration in 0..6 {
            let rig = rig(HostKeying::Dtls).await;
            let engine = Arc::new(rig.engine);
            let join_of = |host: (&str, &str), lender: (&str, &str)| Command::JoinLeg {
                call_id: host.0.into(),
                from_tag: host.1.into(),
                leg: siphon_rtp_proto::JoinedLeg {
                    call_id: lender.0.into(),
                    from_tag: lender.1.into(),
                },
            };
            let caller_hosts = join_of((CALLER_CALL, CALLER_TAG), (BROWSER_CALL, BROWSER_TAG));
            let browser_hosts = join_of((BROWSER_CALL, BROWSER_TAG), (CALLER_CALL, CALLER_TAG));
            let spawn = |command: Command| {
                let engine = engine.clone();
                tokio::spawn(async move { engine.handle(CLIENT, command).await })
            };
            let (caller_result, browser_result) = if iteration % 2 == 0 {
                let first = spawn(caller_hosts);
                let second = spawn(browser_hosts);
                (first.await.expect("task"), second.await.expect("task"))
            } else {
                let first = spawn(browser_hosts);
                let second = spawn(caller_hosts);
                let (browser_result, caller_result) =
                    (first.await.expect("task"), second.await.expect("task"));
                (caller_result, browser_result)
            };
            let results = [&caller_result, &browser_result];
            let oks = results
                .into_iter()
                .filter(|result| matches!(result, CmdResult::Ok { .. }))
                .count();
            assert_eq!(
                oks, 1,
                "exactly one join is made: {caller_result:?} / {browser_result:?}"
            );
            let refused = if matches!(caller_result, CmdResult::Ok { .. }) {
                &browser_result
            } else {
                &caller_result
            };
            assert!(reason_of(refused).contains("join-leg-busy"), "{refused:?}");
            let kinds = (
                engine.calls.get(CALLER_CALL).expect("call").pipeline,
                engine.calls.get(BROWSER_CALL).expect("call").pipeline,
            );
            assert!(
                kinds == (PipelineKind::Joined, PipelineKind::Lent)
                    || kinds == (PipelineKind::Lent, PipelineKind::Joined),
                "{kinds:?}"
            );
            made.insert(kinds.0 == PipelineKind::Joined);
        }
        assert_eq!(
            made.len(),
            2,
            "both (Joined, Lent) and (Lent, Joined) occur"
        );
    });
}

// ----------------------------------------------------------------------------------------------
// A two-leg host whose kept leg is DTLS-SRTP.

/// A phone (PCMU, or Opus when `phone_opus`, under its own DTLS context) and a lent browser (Opus)
/// each send for up to 120 ticks of 20 ms, the browser's sequence from `first_sequence`: whether each
/// heard the other's audio decrypted and decoded, and how many DTLS records reached the browser's
/// socket.
pub(super) async fn phone_and_browser_talk(
    phone: &mut super::secure_hold::Phone,
    phone_opus: bool,
    lender: &super::ice_lite_local::Browser,
    lender_leg: &mut siphon_rtp_srtp::leg::SecureLeg,
    lender_media: std::net::SocketAddr,
    first_sequence: u16,
) -> (bool, bool, usize) {
    let mut encoder = encoder_for(&opus_spec()).expect("encoder");
    let (mut at_phone, mut at_browser, mut records) = (false, false, 0);
    for tick in 0..120u16 {
        send_party_frame(phone, phone_opus).await;
        let packet =
            super::join_leg::opus_frame(&mut encoder, first_sequence + tick, BROWSER_SSRC, true);
        let mut sealed = Vec::new();
        lender_leg.protect(&packet, &mut sealed).expect("seal");
        lender
            .reflexive
            .send_to(&sealed, lender_media)
            .await
            .expect("send");
        tokio::time::sleep(Duration::from_millis(20)).await;
        at_phone |= party_hears_loud(phone, phone_opus, Duration::from_millis(1)).await;
        at_browser |= super::join_leg::opus_loud_within(
            &lender.reflexive,
            lender_leg,
            Duration::from_millis(1),
            &mut records,
        )
        .await
            == Some(true);
        if at_phone && at_browser {
            break;
        }
    }
    (at_phone, at_browser, records)
}

/// A loud G.711 packet: a 500 Hz square wave. A constant level is high-passed away by the Opus
/// encoder it is transcoded for, so only the first frame of a constant tone is ever loud.
pub(super) fn square_wave_g711(sequence: u16, ssrc: u32) -> Vec<u8> {
    let (high, low) = (ulaw_byte(9000), ulaw_byte(-9000));
    let mut packet = ulaw_rtp_packet(sequence, ssrc, high);
    for (index, byte) in packet[12..].iter_mut().enumerate() {
        *byte = if (index / 8) % 2 == 0 { high } else { low };
    }
    packet
}

/// One loud 20 ms frame from `phone`: G.711 µ-law, or Opus when `opus` (sealed under its own
/// context either way), on the phone's next sequence number.
pub(super) async fn send_party_frame(phone: &mut super::secure_hold::Phone, opus: bool) {
    let sequence = phone.next_sequence;
    phone.next_sequence = sequence.wrapping_add(1);
    let packet = if opus {
        let mut encoder = encoder_for(&opus_spec()).expect("encoder");
        super::join_leg::opus_frame(&mut encoder, sequence, phone.ssrc, true)
    } else {
        square_wave_g711(sequence, phone.ssrc)
    };
    let sealed = phone.seal(&packet);
    phone
        .socket
        .send_to(&sealed, phone.engine)
        .await
        .expect("phone sends");
}

/// Whether `phone` is sent loud audio within `window`: µ-law payload bytes of a loud level, or an
/// Opus frame that decodes loud.
pub(super) async fn party_hears_loud(
    phone: &mut super::secure_hold::Phone,
    opus: bool,
    window: Duration,
) -> bool {
    let heard = phone.listen(window).await;
    if !opus {
        return heard
            .media
            .iter()
            .any(|packet| packet.payload.iter().any(|&byte| ((!byte >> 4) & 7) >= 4));
    }
    let mut decoder = siphon_rtp_codec::factory::decoder_for(&opus_spec()).expect("decoder");
    heard.media.iter().any(|packet| {
        let mut pcm = vec![0i16; 5760];
        decoder
            .decode(&packet.payload, &mut pcm)
            .is_ok_and(|count| {
                count > 0
                    && pcm[..count]
                        .iter()
                        .map(|&s| i64::from(s).abs())
                        .sum::<i64>()
                        / (count as i64)
                        > 1500
            })
    })
}

/// A call with DTLS on both its legs (`twin`) whose leg `kept` stays when a browser's leg is joined
/// with it: the other leg is released (its association freed) only once the join is in. Audio crosses
/// both ways, the kept association never handshakes again, and unjoining puts the kept party back on
/// its own call, keyed.
async fn a_two_leg_dtls_host_keeps_its_association(twin: Twin, kept: &'static str) {
    let engine = super::ice_lite_local::lite_engine();
    let mut both = dtls_both_on(engine, "two-leg-dtls-host", twin, None).await;
    let events = both.events;
    let (lender, mut lender_leg, lender_media, _, _) =
        dtls_browser(&both.rig.engine, BROWSER_CALL, BROWSER_TAG).await;
    let joined = both
        .rig
        .engine
        .handle(
            CLIENT,
            Command::JoinLeg {
                call_id: "two-leg-dtls-host".into(),
                from_tag: kept.into(),
                leg: siphon_rtp_proto::JoinedLeg {
                    call_id: BROWSER_CALL.into(),
                    from_tag: BROWSER_TAG.into(),
                },
            },
        )
        .await;
    assert!(
        matches!(joined, CmdResult::Ok { .. }),
        "{twin:?} {kept}: {joined:?}"
    );
    {
        let host = both
            .rig
            .engine
            .calls
            .get("two-leg-dtls-host")
            .expect("host");
        assert_eq!(host.pipeline, PipelineKind::Joined);
        assert!(host.far.is_none(), "the released leg is gone from the host");
    }
    let phone = if kept == "a" {
        &mut both.rig.a
    } else {
        &mut both.rig.b
    };
    let (at_phone, at_browser, records) =
        phone_and_browser_talk(phone, false, &lender, &mut lender_leg, lender_media, 100).await;
    assert!(
        at_phone && at_browser,
        "{twin:?} {kept}: audio crosses both ways ({at_phone}, {at_browser})"
    );
    assert_eq!(records, 0, "no DTLS record reached the lent browser");
    // The host's own party is carried by its own call again once unjoined, keyed.
    let unjoined = both
        .rig
        .engine
        .handle(
            CLIENT,
            Command::UnjoinLeg {
                call_id: "two-leg-dtls-host".into(),
                from_tag: kept.into(),
            },
        )
        .await;
    assert!(matches!(unjoined, CmdResult::Ok { .. }), "{unjoined:?}");
    let host = both
        .rig
        .engine
        .calls
        .get("two-leg-dtls-host")
        .expect("host");
    assert_eq!(host.pipeline, PipelineKind::Media);
    drop(host);
    assert!(both.rig.engine.media().is_media_call("two-leg-dtls-host"));
    // The kept party's association is keyed on its own call again: the same two calls join again
    // and audio crosses both ways.
    let rejoined = both
        .rig
        .engine
        .handle(
            CLIENT,
            Command::JoinLeg {
                call_id: "two-leg-dtls-host".into(),
                from_tag: kept.into(),
                leg: siphon_rtp_proto::JoinedLeg {
                    call_id: BROWSER_CALL.into(),
                    from_tag: BROWSER_TAG.into(),
                },
            },
        )
        .await;
    assert!(matches!(rejoined, CmdResult::Ok { .. }), "{rejoined:?}");
    let (at_phone, at_browser, _) =
        phone_and_browser_talk(phone, false, &lender, &mut lender_leg, lender_media, 1000).await;
    assert!(
        at_phone && at_browser,
        "{twin:?} {kept}: audio crosses both ways after the unjoin ({at_phone}, {at_browser})"
    );
    drop(events);
}

#[test]
fn a_two_leg_dtls_host_joins_keeping_either_party_on_the_bridge_and_the_actor() {
    on_big_stack(async {
        for twin in [Twin::Bridge, Twin::Media] {
            for kept in ["a", "b"] {
                a_two_leg_dtls_host_keeps_its_association(twin, kept).await;
            }
        }
    });
}

/// A DTLS caller toward a plain callee runs on the crypto bridge (`PipelineKind::DtlsOfferer`), no
/// actor: joined with a browser, its key moves out of the bridge flow to the relay, which the join
/// keys under the same association (RFC 5764 §4.2), and the plain callee is released.
#[test]
fn a_dtls_caller_on_the_bridge_joins_keeping_its_association_and_the_callee_is_released() {
    on_big_stack(async {
        let engine = super::ice_lite_local::lite_engine();
        let _events = engine.register_client(CLIENT);
        let socket = Arc::new(
            UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
                .await
                .expect("bind"),
        );
        let address = socket.local_addr().expect("address");
        let (_callee, callee_address) = bound_on(3).await;
        let certificate = siphon_rtp_dtls::DtlsCertificate::generate().expect("certificate");
        let call_id = "dtls-caller-host";
        offer_from_a(
            &engine,
            call_id,
            dtls_offerer_sdp(address, &certificate.fingerprint(), "actpass"),
            ProfileFlags {
                dtls: Some("off".into()),
                ..Default::default()
            },
        )
        .await;
        let answered = answer_from_b(
            &engine,
            call_id,
            sdp_for(callee_address, true),
            Default::default(),
        )
        .await;
        assert_eq!(
            engine.calls.get(call_id).expect("call").pipeline,
            PipelineKind::DtlsOfferer
        );
        let engine_fingerprint = answered.fingerprint.clone().expect("fingerprint");
        let leg = peer_dtls_handshake_server(
            socket.clone(),
            address,
            answered.remote_rtp,
            &certificate,
            &engine_fingerprint,
        )
        .await;
        let mut phone =
            super::secure_hold::Phone::new(socket, answered.remote_rtp, Some(leg), 0x0A0A_0A0A);
        let (lender, mut lender_leg, lender_media, _, _) =
            dtls_browser(&engine, BROWSER_CALL, BROWSER_TAG).await;
        let joined = engine
            .handle(
                CLIENT,
                Command::JoinLeg {
                    call_id: call_id.into(),
                    from_tag: "a".into(),
                    leg: siphon_rtp_proto::JoinedLeg {
                        call_id: BROWSER_CALL.into(),
                        from_tag: BROWSER_TAG.into(),
                    },
                },
            )
            .await;
        assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
        let (at_phone, at_browser, records) = phone_and_browser_talk(
            &mut phone,
            false,
            &lender,
            &mut lender_leg,
            lender_media,
            100,
        )
        .await;
        assert!(
            at_phone && at_browser,
            "audio crosses both ways ({at_phone}, {at_browser})"
        );
        assert_eq!(records, 0, "no DTLS record reached the browser");
        assert!(engine.calls.get(call_id).expect("host").far.is_none());
    });
}

// ----------------------------------------------------------------------------------------------
// The keying matrix: host {plain, SDES, DTLS} x lender {plain, SDES, DTLS}.
//
// A lender must be a keyed DTLS-SRTP leg (a browser's, RFC 5764): a plain or SDES lender is refused
// `join-leg-lender-not-dtls` before anything changes. A DTLS lender joins every host keying, on a
// single-leg host and on a two-leg host (kept leg plain, SDES or DTLS).

/// A single-leg call the engine answered on plain RTP or on SDES-SRTP, to offer as a lender.
async fn non_dtls_lender(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    sdes: bool,
    octet: u8,
) -> UdpSocket {
    let (socket, address) = bound_on(octet).await;
    let offer = if sdes {
        let key = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
        savp_answer_sdp(address, &key)
    } else {
        sdp_for(address, true)
    };
    let answered = engine
        .handle(
            CLIENT,
            Command::AnswerLocal {
                call_id: call_id.into(),
                from_tag: format!("{call_id}-tag"),
                sdp: offer,
                profile: Default::default(),
            },
        )
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    socket
}

/// One host row of the matrix: every non-DTLS lender is refused by its token with both calls as they
/// were, and the DTLS lender joins, talks both ways, drops a stranger on both legs, and talks again
/// after the unjoin.
async fn matrix_row(mut rig: Rig, row: &str) {
    for (sdes, octet) in [(false, 7), (true, 9)] {
        let lender = format!("third-{sdes}");
        let _socket = non_dtls_lender(&rig.engine, &lender, sdes, octet).await;
        let before = rig.kinds();
        let refused = rig
            .engine
            .handle(
                CLIENT,
                Command::JoinLeg {
                    call_id: rig.caller_call.clone(),
                    from_tag: CALLER_TAG.into(),
                    leg: siphon_rtp_proto::JoinedLeg {
                        call_id: lender.clone(),
                        from_tag: format!("{lender}-tag"),
                    },
                },
            )
            .await;
        assert!(
            reason_of(&refused).starts_with("join_leg: join-leg-lender-not-dtls:"),
            "{row}: {refused:?}"
        );
        assert_eq!(rig.kinds(), before, "{row}: a refused join changes nothing");
        assert!(rig.engine.joins.is_empty(), "{row}");
    }
    rig.join_ok().await;
    let mut records = 0;
    assert!(
        talk(&mut rig, (100, 300), &mut records).await,
        "{row}: audio both ways after the join"
    );
    assert_eq!(records, 0, "{row}: no DTLS record after the join");
    // A stranger sprays both endpoints; neither party hears it. What the parties' own talk left in
    // flight is read and dropped first.
    let _ = datagrams_within(&rig.caller, Duration::from_millis(500)).await;
    let _ = datagrams_within(&rig.browser.reflexive, Duration::from_millis(500)).await;
    let (stranger, _) = bound_on(77).await;
    for sequence in 0..30u16 {
        let mut forged = vec![0x80, 111];
        forged.extend_from_slice(&sequence.to_be_bytes());
        forged.extend_from_slice(&[0, 0, 0, 1, 0x5E, 0xAD, 0xBE, 0xEF]);
        forged.extend_from_slice(&[0xAB; 40]);
        let _ = stranger.send_to(&forged, rig.caller_media).await;
        let _ = stranger.send_to(&forged, rig.browser_media).await;
        let pcmu = ulaw_rtp_packet(sequence, 0x5EAD_BEEF, ulaw_byte(9000));
        let _ = stranger.send_to(&pcmu, rig.caller_media).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        !rig.caller_hears_loud(Duration::from_millis(300)).await,
        "{row}: the stranger never reaches the host"
    );
    assert_ne!(
        rig.browser_hears_loud(Duration::from_millis(300), &mut records)
            .await,
        Some(true),
        "{row}: the stranger never reaches the lender"
    );
    // The unjoin hands each call back to its own pipeline; the same two join again and talk.
    let unjoined = rig.engine.handle(CLIENT, unjoin_command()).await;
    assert!(
        matches!(unjoined, CmdResult::Ok { .. }),
        "{row}: {unjoined:?}"
    );
    for id in [CALLER_CALL, BROWSER_CALL] {
        assert!(
            rig.engine.media().is_media_call(id),
            "{row}: {id} has its own actor again"
        );
    }
    rig.join_ok().await;
    assert!(
        talk(&mut rig, (500, 700), &mut records).await,
        "{row}: audio both ways after the unjoin and a second join"
    );
}

#[test]
fn every_host_keying_joins_a_dtls_lender_and_every_other_lender_is_refused() {
    on_big_stack(async {
        matrix_row(rig(HostKeying::Plain).await, "single plain").await;
        matrix_row(rig(HostKeying::Sdes).await, "single sdes").await;
        matrix_row(rig(HostKeying::Dtls).await, "single dtls").await;
        matrix_row(two_leg_rig().await, "two-leg plain").await;
        matrix_row(two_leg_sdes_rig().await, "two-leg sdes").await;
    });
}
