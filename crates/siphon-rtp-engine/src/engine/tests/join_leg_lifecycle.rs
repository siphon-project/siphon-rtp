#![cfg(test)]

//! The life of a join: `unjoin_leg`, the end of either call, per-call summaries and an interception
//! that follows each leg.

use super::dtls_sdes_transcrypt::on_big_stack;
use super::join_leg::{
    rig, unjoin_command, HostKeying, Rig, BROWSER_CALL, BROWSER_TAG, CALLER_CALL, CALLER_TAG,
};
use super::x3_hand_over::inject_session;
use super::*;
use siphon_rtp_proto::JoinEndReason;

fn join_ends(rig: &mut Rig) -> Vec<(String, String, JoinEndReason)> {
    let mut ended: Vec<_> = rig
        .events_of()
        .into_iter()
        .filter_map(|event| match event {
            Event::JoinEnded {
                call_id,
                peer_call_id,
                reason,
                ..
            } => Some((call_id, peer_call_id, reason)),
            _ => None,
        })
        .collect();
    ended.sort_by(|a, b| a.0.cmp(&b.0));
    ended
}

fn delete(call_id: &str, tag: &str) -> Command {
    Command::Delete {
        call_id: call_id.into(),
        from_tag: tag.into(),
        to_tag: None,
    }
}

fn not_joined(rig: &Rig) {
    let (host, lender) = rig.kinds();
    assert_ne!(host, PipelineKind::Joined);
    assert_ne!(lender, PipelineKind::Lent);
    assert!(rig.engine.joins.is_empty(), "the registry drains");
}

#[test]
fn unjoin_leg_puts_both_calls_back_and_tells_each_owner() {
    on_big_stack(async {
        for keying in super::join_leg::PLAIN_AND_DTLS {
            let mut rig = rig(keying).await;
            rig.join_ok().await;
            rig.events_of();
            let unjoined = rig.engine.handle(CLIENT, unjoin_command()).await;
            assert!(matches!(unjoined, CmdResult::Ok { .. }), "{unjoined:?}");
            not_joined(&rig);
            assert_eq!(
                join_ends(&mut rig),
                vec![
                    (
                        BROWSER_CALL.into(),
                        CALLER_CALL.into(),
                        JoinEndReason::Unjoined
                    ),
                    (
                        CALLER_CALL.into(),
                        BROWSER_CALL.into(),
                        JoinEndReason::Unjoined
                    ),
                ]
            );
            // A second unjoin is refused by name, and the pair can join again: nothing was lost.
            let again = rig.engine.handle(CLIENT, unjoin_command()).await;
            assert!(
                matches!(&again, CmdResult::Error { reason } if reason.contains("join-leg-not-joined")),
                "{again:?}"
            );
            rig.join_ok().await;
            rig.browser_sends(700, 40).await;
            assert!(rig.caller_hears_loud(Duration::from_millis(500)).await);
        }
    });
}

#[test]
fn deleting_the_host_puts_the_lender_back_and_reports_peer_deleted() {
    on_big_stack(async {
        for keying in super::join_leg::PLAIN_AND_DTLS {
            let mut rig = rig(keying).await;
            rig.join_ok().await;
            rig.events_of();
            rig.engine
                .handle(CLIENT, delete(CALLER_CALL, CALLER_TAG))
                .await;
            assert!(rig.engine.calls.get(CALLER_CALL).is_none());
            assert_eq!(
                rig.engine
                    .calls
                    .get(BROWSER_CALL)
                    .expect("survivor")
                    .pipeline,
                PipelineKind::Media
            );
            assert!(rig.engine.joins.is_empty());
            assert_eq!(
                join_ends(&mut rig),
                vec![(
                    BROWSER_CALL.into(),
                    CALLER_CALL.into(),
                    JoinEndReason::PeerDeleted
                )],
                "the survivor is told; the deleted call is not"
            );
            // The survivor is a working call: its association still keys media (no new handshake),
            // so a new host joins it and audio crosses both ways.
            assert!(rig.engine.media().is_media_call(BROWSER_CALL));
            rig.replace_host(keying).await;
            rig.join_ok().await;
            let mut records = 0;
            assert!(
                super::join_leg_dtls_both::talk(&mut rig, (100, 300), &mut records).await,
                "{keying:?}: the surviving lender carries media both ways"
            );
            assert_eq!(records, 0, "{keying:?}: no handshake");
        }
    });
}

#[test]
fn deleting_the_lender_puts_the_host_back_and_reports_peer_deleted() {
    on_big_stack(async {
        for keying in super::join_leg::PLAIN_AND_DTLS {
            let mut rig = rig(keying).await;
            rig.join_ok().await;
            rig.events_of();
            rig.engine
                .handle(CLIENT, delete(BROWSER_CALL, BROWSER_TAG))
                .await;
            assert!(rig.engine.calls.get(BROWSER_CALL).is_none());
            assert_eq!(
                rig.engine
                    .calls
                    .get(CALLER_CALL)
                    .expect("survivor")
                    .pipeline,
                PipelineKind::Media
            );
            assert!(rig.engine.joins.is_empty());
            assert_eq!(
                join_ends(&mut rig),
                vec![(
                    CALLER_CALL.into(),
                    BROWSER_CALL.into(),
                    JoinEndReason::PeerDeleted
                )]
            );
            assert!(rig.engine.media().is_media_call(CALLER_CALL));
            // The surviving host's association (or plain leg) carries media: a new browser joins it
            // and audio crosses both ways.
            rig.replace_lender().await;
            rig.join_ok().await;
            let mut records = 0;
            assert!(
                super::join_leg_dtls_both::talk(&mut rig, (100, 300), &mut records).await,
                "{keying:?}: the surviving host carries media both ways"
            );
            assert_eq!(records, 0, "{keying:?}: no handshake");
        }
    });
}

/// Each call reports its own leg: the lender's summary carries the browser's tag and traffic, the
/// host's its caller's, though one actor relayed both.
#[test]
fn each_call_summarises_its_own_leg() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        rig.browser_sends(100, 40).await;
        rig.caller_sends(200, 40).await;
        rig.events_of();
        rig.engine
            .handle(CLIENT, delete(BROWSER_CALL, BROWSER_TAG))
            .await;
        rig.engine
            .handle(CLIENT, delete(CALLER_CALL, CALLER_TAG))
            .await;
        let summaries: Vec<_> = rig
            .events_of()
            .into_iter()
            .filter_map(|event| match event {
                Event::CallSummary { call_id, legs, .. } => Some((call_id, legs)),
                _ => None,
            })
            .collect();
        assert_eq!(summaries.len(), 2, "one summary per call: {summaries:?}");
        // The first call to end reads the relay's measurement of its own party; the survivor goes
        // back to a pipeline of its own, whose quality starts at the join.
        let (_, legs) = summaries
            .iter()
            .find(|(id, _)| id == BROWSER_CALL)
            .expect("a summary");
        assert_eq!(legs.len(), 1, "one party");
        assert_eq!(legs[0].tag, BROWSER_TAG, "its own leg");
        assert_eq!(legs[0].ssrc, Some(0x0B0B_0B0B), "its own stream's quality");
        assert!(
            legs[0].packets_in > 0 && legs[0].packets_out > 0,
            "its own counters"
        );
        let (_, legs) = summaries
            .iter()
            .find(|(id, _)| id == CALLER_CALL)
            .expect("a summary");
        assert_eq!(legs.len(), 1, "one party");
        assert_eq!(legs[0].tag, CALLER_TAG, "its own leg");
        assert!(
            legs[0].packets_in > 0 && legs[0].packets_out > 0,
            "its own counters"
        );
    });
}

/// A lawful interception on either call follows its leg into the join and is delivered both ways;
/// the join is never refused for it.
#[test]
fn an_interception_on_either_call_follows_its_leg_through_the_join() {
    on_big_stack(async {
        for keying in super::join_leg::PLAIN_AND_DTLS {
            let mut rig = rig(keying).await;
            let on_caller = inject_session(&rig.engine, CALLER_CALL);
            let on_browser = inject_session(&rig.engine, BROWSER_CALL);
            rig.join_ok().await;
            let drain = |delivery: &crate::x3::X3Delivery| -> Vec<crate::x3::X3Packet> {
                delivery.packets.try_iter().collect()
            };
            let directions =
                |packets: &[crate::x3::X3Packet]| -> Vec<siphon_rtp_li::PayloadDirection> {
                    packets.iter().map(|packet| packet.direction).collect()
                };
            // What a DTLS party sends, as the plaintext RTP the tap must deliver: an interception
            // sees the packet after it is opened (ETSI TS 103 221-2), never its SRTP.
            let sent_by_browser = |first: u16, count: u16| -> Vec<Vec<u8>> {
                let mut encoder = siphon_rtp_codec::factory::encoder_for(&super::dtls_both::opus())
                    .expect("encoder");
                (first..first + count)
                    .map(|sequence| {
                        super::join_leg::opus_frame(
                            &mut encoder,
                            sequence,
                            super::join_leg::BROWSER_SSRC,
                            true,
                        )
                    })
                    .collect()
            };
            let sent_by_host = |first: u16, count: u16| -> Vec<Vec<u8>> {
                (first..first + count)
                    .map(|sequence| {
                        let mut encoder =
                            siphon_rtp_codec::factory::encoder_for(&super::dtls_both::opus())
                                .expect("encoder");
                        super::join_leg::opus_frame(
                            &mut encoder,
                            sequence,
                            super::join_leg::HOST_BROWSER_SSRC,
                            true,
                        )
                    })
                    .collect()
            };
            let plaintext_of = |packets: &[crate::x3::X3Packet], sent: &[Vec<u8>], who: &str| {
                if keying != HostKeying::Dtls {
                    return;
                }
                for packet in packets {
                    assert!(
                        sent.contains(&packet.payload),
                        "{who}: a delivered packet is not the plaintext RTP its sender sent \
                         ({} bytes)",
                        packet.payload.len()
                    );
                }
            };
            // What the browser sends: the caller's warrant sees it going to its target, the browser's
            // own warrant sees it coming from its target.
            rig.browser_sends(100, 5).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            let (caller_saw, browser_saw) = (drain(&on_caller), drain(&on_browser));
            plaintext_of(&caller_saw, &sent_by_browser(100, 5), "caller's warrant");
            plaintext_of(&browser_saw, &sent_by_browser(100, 5), "browser's warrant");
            let (caller_saw, browser_saw) = (directions(&caller_saw), directions(&browser_saw));
            assert!(
                !caller_saw.is_empty()
                    && caller_saw
                        .iter()
                        .all(|direction| *direction == siphon_rtp_li::PayloadDirection::ToTarget),
                "{caller_saw:?}"
            );
            assert!(
                !browser_saw.is_empty()
                    && browser_saw
                        .iter()
                        .all(|direction| *direction == siphon_rtp_li::PayloadDirection::FromTarget),
                "{browser_saw:?}"
            );
            // What the caller sends, the other way round.
            rig.caller_sends(300, 5).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            let (caller_saw, browser_saw) = (drain(&on_caller), drain(&on_browser));
            plaintext_of(&caller_saw, &sent_by_host(300, 5), "caller's warrant");
            plaintext_of(&browser_saw, &sent_by_host(300, 5), "browser's warrant");
            let (caller_saw, browser_saw) = (directions(&caller_saw), directions(&browser_saw));
            assert!(
                !caller_saw.is_empty()
                    && caller_saw
                        .iter()
                        .all(|direction| *direction == siphon_rtp_li::PayloadDirection::FromTarget),
                "{caller_saw:?}"
            );
            assert!(
                !browser_saw.is_empty()
                    && browser_saw
                        .iter()
                        .all(|direction| *direction == siphon_rtp_li::PayloadDirection::ToTarget),
                "{browser_saw:?}"
            );
            // Unjoined, both are still delivered from the calls' own pipelines.
            rig.engine.handle(CLIENT, unjoin_command()).await;
            assert!(rig.engine.x3_sessions.contains_key(CALLER_CALL));
            assert!(rig.engine.x3_sessions.contains_key(BROWSER_CALL));
        }
    });
}

/// A dead path ends a join as a delete does: the survivor goes back to its own pipeline and is told
/// the peer's media timed out (consent failure, ICE failure or idle silence).
#[test]
fn a_reaped_call_ends_the_join_with_peer_media_timeout() {
    on_big_stack(async {
        for keying in super::join_leg::PLAIN_AND_DTLS {
            for (reaped, survivor) in [(BROWSER_CALL, CALLER_CALL), (CALLER_CALL, BROWSER_CALL)] {
                let mut rig = rig(keying).await;
                rig.join_ok().await;
                rig.events_of();
                assert!(
                    rig.engine
                        .reap_call(
                            reaped,
                            "consent_failed",
                            siphon_rtp_proto::MediaTimeoutReason::NoMedia
                        )
                        .await
                );
                assert!(rig.engine.calls.get(reaped).is_none());
                assert_eq!(
                    rig.engine.calls.get(survivor).expect("survivor").pipeline,
                    PipelineKind::Media
                );
                assert!(rig.engine.joins.is_empty());
                assert_eq!(
                    join_ends(&mut rig),
                    vec![(
                        survivor.into(),
                        reaped.into(),
                        JoinEndReason::PeerMediaTimeout
                    )]
                );
            }
        }
    });
}

/// A joined or lent call is never checkpointed: the snapshot record cannot describe the relay.
#[test]
fn a_joined_or_lent_call_refuses_a_checkpoint_by_name() {
    on_big_stack(async {
        for keying in super::join_leg::PLAIN_AND_DTLS {
            let rig = rig(keying).await;
            rig.join_ok().await;
            for (call_id, tag, token) in [
                (CALLER_CALL, CALLER_TAG, "call-joined"),
                (BROWSER_CALL, BROWSER_TAG, "call-leg-lent"),
            ] {
                let result = rig
                    .engine
                    .handle(
                        CLIENT,
                        Command::Checkpoint {
                            call_id: call_id.into(),
                            from_tag: tag.into(),
                        },
                    )
                    .await;
                assert!(
                    matches!(&result, CmdResult::Error { reason } if reason.contains(token)),
                    "{call_id}: {result:?}"
                );
            }
        }
    });
}
