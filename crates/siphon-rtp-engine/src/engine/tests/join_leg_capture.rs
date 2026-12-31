#![cfg(test)]

//! A pcap capture (`start_capture`, the node's spool) rides a join: each call's file goes on
//! unbroken through the join, while joined and after the unjoin, holding only its own call's
//! packets, on the host and on the lender, and the verbs work while joined. Every test reads the
//! file itself (the packets, never an answer), and the files are also read by Wireshark.

use super::dtls_sdes_transcrypt::on_big_stack;
use super::join_leg::{
    join_command, spool_rig, HostKeying, Rig, BROWSER_CALL, BROWSER_TAG, CALLEE_TAG, CALLER_CALL,
    CALLER_TAG,
};
use super::join_leg_carry::{unjoin_ok, AFTER, BEFORE, SOLO};
use super::join_leg_commit::{join_at, join_at_within};
use super::join_leg_taps::conversation;
use super::pcap_capture::{read_pcap, request, start_leg, stop_party};
use super::*;
use crate::engine::join_leg::JoinPoint;
use siphon_rtp_proto::{CaptureCoverage, CaptureEndReason, PcapFinalized};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

const CALLER_SSRC: u32 = 0x0C0C_0C0C;

/// One record of a capture file: the addresses it is stamped with and, for an RTP packet, its
/// sequence number and SSRC (RFC 3550 section 5.1).
#[derive(Debug, Clone, Copy)]
struct Packet {
    source: SocketAddr,
    destination: SocketAddr,
    rtp: Option<(u16, u32)>,
    /// When the record was stamped, in microseconds since the epoch.
    micros: u64,
}

fn packets(path: &str) -> Vec<Packet> {
    read_pcap(std::path::Path::new(path))
        .into_iter()
        .map(|record| {
            let frame = &record.frame;
            let address = |at: usize, port: usize| {
                SocketAddr::from((
                    Ipv4Addr::new(frame[at], frame[at + 1], frame[at + 2], frame[at + 3]),
                    u16::from_be_bytes([frame[port], frame[port + 1]]),
                ))
            };
            let payload = record.payload();
            // RTCP (RFC 3550 section 12.1) is 200..=204 in the second octet.
            let rtp =
                (payload.len() >= 12 && payload[0] >> 6 == 2 && !(200..=204).contains(&payload[1]))
                    .then(|| {
                        (
                            u16::from_be_bytes([payload[2], payload[3]]),
                            u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]),
                        )
                    });
            Packet {
                source: address(26, 34),
                destination: address(30, 36),
                rtp,
                micros: u64::from(record.seconds) * 1_000_000 + u64::from(record.microseconds),
            }
        })
        .collect()
}

/// Now, as the files stamp their records.
fn now_micros() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_micros()).unwrap_or(0))
}

/// The records stamped after `micros`.
fn after(file: &[Packet], micros: u64) -> Vec<Packet> {
    file.iter()
        .filter(|packet| packet.micros > micros)
        .copied()
        .collect()
}

/// A call's party and the engine endpoint that faces it.
#[derive(Clone, Copy)]
struct Ends {
    party: SocketAddr,
    engine: SocketAddr,
}

fn caller_ends(rig: &Rig) -> Ends {
    Ends {
        party: rig.caller.local_addr().expect("caller address"),
        engine: rig.caller_media,
    }
}

fn browser_ends(rig: &Rig) -> Ends {
    Ends {
        party: rig.browser.reflexive_address,
        engine: rig.browser_media,
    }
}

impl Ends {
    fn ingress(self, packet: &Packet) -> bool {
        packet.source == self.party && packet.destination == self.engine
    }

    fn egress(self, packet: &Packet) -> bool {
        packet.source == self.engine && packet.destination == self.party
    }

    /// The file holds this leg's packets and nothing else: every record is one way or the other
    /// between the party and the engine endpoint that faces it, and no RTP packet is in it twice (a
    /// tap installed twice would write each one twice).
    fn assert_only(self, file: &[Packet], name: &str) {
        for packet in file {
            assert!(
                self.ingress(packet) || self.egress(packet),
                "{name}: a record that is not this call's leg: {packet:?}"
            );
        }
        for (direction, ingress) in [("ingress", true), ("egress", false)] {
            let mut seen = BTreeSet::new();
            for packet in file.iter().filter(|packet| {
                if ingress {
                    self.ingress(packet)
                } else {
                    self.egress(packet)
                }
            }) {
                if let Some(identity) = packet.rtp {
                    assert!(
                        seen.insert(identity),
                        "{name}: the {direction} RTP packet (sequence, ssrc) {identity:?} is in the file twice"
                    );
                }
            }
        }
    }

    /// The RTP sequence numbers this leg's party sent, per SSRC given.
    fn sent_by_party(self, file: &[Packet], ssrc: u32) -> BTreeSet<u16> {
        file.iter()
            .filter(|packet| self.ingress(packet))
            .filter_map(|packet| packet.rtp.filter(|(_, found)| *found == ssrc))
            .map(|(sequence, _)| sequence)
            .collect()
    }

    /// The SSRCs the engine sent toward this leg's party.
    fn ssrcs_sent_to_party(self, file: &[Packet]) -> BTreeSet<u32> {
        file.iter()
            .filter(|packet| self.egress(packet))
            .filter_map(|packet| packet.rtp.map(|(_, ssrc)| ssrc))
            .collect()
    }
}

/// `count` sequence numbers from `first` were sent; the file holds all but at most `slack` of them.
fn assert_sent(found: &BTreeSet<u16>, first: u16, count: u16, slack: usize, what: &str) {
    let seen = (first..first + count)
        .filter(|sequence| found.contains(sequence))
        .count();
    assert!(
        seen + slack >= usize::from(count),
        "{what}: {seen} of the {count} packets from {first} are in the file ({found:?})"
    );
}

async fn start(rig: &Rig, call_id: &str, tag: &str, name: &str) {
    let started = start_leg(&rig.engine, call_id, tag, request(name)).await;
    assert!(matches!(started, CmdResult::Ok { .. }), "{started:?}");
}

async fn stop(rig: &Rig, call_id: &str, tag: &str) -> CmdResult {
    stop_party(&rig.engine, call_id, tag, CaptureCoverage::Call).await
}

/// The next `count` finished captures, in the order they were reported.
async fn finalized(rig: &mut Rig, count: usize) -> Vec<PcapFinalized> {
    let mut found = Vec::new();
    for _ in 0..100 {
        if found.len() == count {
            break;
        }
        match tokio::time::timeout(Duration::from_millis(200), rig.events.recv_async()).await {
            Ok(Ok(Event::PcapFinalized(report))) => found.push(report),
            Ok(Ok(_)) | Err(_) => continue,
            Ok(Err(_)) => break,
        }
    }
    assert_eq!(found.len(), count, "{found:?}");
    found
}

fn report_of<'a>(reports: &'a [PcapFinalized], call_id: &str) -> &'a PcapFinalized {
    reports
        .iter()
        .find(|report| report.call_id == call_id)
        .unwrap_or_else(|| panic!("a finished capture of {call_id}: {reports:?}"))
}

/// Whether `tshark` is installed (Wireshark is the independent decoder).
fn tshark_installed() -> bool {
    std::process::Command::new("tshark")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

/// Wireshark reads `path` back: no record malformed, and the RTP packets of `ports` as `seq ssrc`.
fn wireshark_rtp(path: &str, ports: [u16; 2]) -> Vec<(u16, u32)> {
    let tshark = |extra: &[&str]| -> String {
        let output = std::process::Command::new("tshark")
            .args(["-r", path])
            .args(["-d", &format!("udp.port=={},rtp", ports[0])])
            .args(["-d", &format!("udp.port=={},rtp", ports[1])])
            .args(extra)
            .output()
            .expect("run tshark");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    assert_eq!(
        tshark(&["-Y", "_ws.malformed"]).trim(),
        "",
        "Wireshark reads no record as malformed"
    );
    tshark(&[
        "-Y", "rtp", "-T", "fields", "-e", "rtp.seq", "-e", "rtp.ssrc",
    ])
    .lines()
    .map(|line| {
        let mut columns = line.split('\t');
        let sequence = columns.next().expect("rtp.seq").parse().expect("sequence");
        let ssrc = columns.next().expect("rtp.ssrc");
        (
            sequence,
            u32::from_str_radix(ssrc.trim_start_matches("0x"), 16).expect("ssrc"),
        )
    })
    .collect()
}

// ---- the files through the whole conversation ----------------------------------------------------------

/// A capture on each call: one file each, the packets before, during and after the join in the same
/// file, each file only its own call's, and Wireshark reads both.
#[test]
fn each_call_keeps_one_file_with_only_its_own_packets_through_join_and_unjoin() {
    on_big_stack(async {
        for keying in super::join_leg::PLAIN_AND_DTLS {
            let host_ssrc = if keying == HostKeying::Dtls {
                super::join_leg::HOST_BROWSER_SSRC
            } else {
                CALLER_SSRC
            };
            let spool = tempfile::tempdir().expect("spool");
            let mut rig = spool_rig(keying, false, spool.path()).await;
            start(&rig, CALLER_CALL, CALLER_TAG, "host").await;
            start(&rig, BROWSER_CALL, BROWSER_TAG, "lent").await;
            conversation(&mut rig).await;
            // Still writing the files they started with, nothing was finished by the join.
            assert_eq!(rig.engine.capture_file_count(CALLER_CALL), 1);
            assert_eq!(rig.engine.capture_file_count(BROWSER_CALL), 1);
            assert!(stop(&rig, CALLER_CALL, CALLER_TAG).await.is_ok_result());
            assert!(stop(&rig, BROWSER_CALL, BROWSER_TAG).await.is_ok_result());
            let reports = finalized(&mut rig, 2).await;
            for report in &reports {
                assert_eq!(report.reason, CaptureEndReason::Stopped);
                assert_eq!(report.dropped, 0);
            }

            let (caller, browser) = (caller_ends(&rig), browser_ends(&rig));
            let host_report = report_of(&reports, CALLER_CALL);
            let lent_report = report_of(&reports, BROWSER_CALL);
            let host = packets(&host_report.path);
            let lent = packets(&lent_report.path);
            caller.assert_only(&host, "host file");
            browser.assert_only(&lent, "lender file");
            assert_eq!(host.len() as u64, host_report.packets);
            assert_eq!(lent.len() as u64, lent_report.packets);

            // What each party sent is in its own file in every phase: before the join, in each of the
            // three stretches of it, and after the unjoin.
            let slack = 3;
            let host_sent = caller.sent_by_party(&host, host_ssrc);
            for (first, count) in [
                (0, BEFORE),
                (1000, SOLO),
                (2000, SOLO),
                (3000, SOLO),
                (5000, AFTER),
            ] {
                assert_sent(&host_sent, first, count, slack, "the host's file");
            }
            let lent_sent = browser.sent_by_party(&lent, super::join_leg::BROWSER_SSRC);
            for (first, count) in [
                (0, BEFORE),
                (1000, SOLO),
                (2000, SOLO),
                (3000, SOLO),
                (5000, AFTER),
            ] {
                assert_sent(&lent_sent, first, count, slack, "the lender's file");
            }

            // Neither file holds the other call's stream.
            assert!(!lent
                .iter()
                .any(|packet| packet.rtp.is_some_and(|(_, ssrc)| ssrc == host_ssrc)));
            assert!(!host.iter().any(|packet| packet
                .rtp
                .is_some_and(|(_, ssrc)| ssrc == super::join_leg::BROWSER_SSRC)));

            // What the engine sent each party is in its file too, from the streams of the three
            // stretches (the call's own, the relay's, the call's own again): more than one SSRC.
            assert!(
                caller.ssrcs_sent_to_party(&host).len() >= 2,
                "{:?}",
                caller.ssrcs_sent_to_party(&host)
            );
            assert!(
                browser.ssrcs_sent_to_party(&lent).len() >= 2,
                "{:?}",
                browser.ssrcs_sent_to_party(&lent)
            );
        }
    });
}

trait OkResult {
    fn is_ok_result(&self) -> bool;
}

impl OkResult for CmdResult {
    fn is_ok_result(&self) -> bool {
        matches!(self, CmdResult::Ok { .. })
    }
}

/// Wireshark, which shares none of our code, reads both files of a joined conversation: every
/// record decodes, and the packets it reads are the ones the parties sent.
#[test]
fn wireshark_reads_both_files_of_a_joined_conversation() {
    if !tshark_installed() {
        eprintln!("skipped: tshark not installed (the Wireshark read of the files was not run)");
        return;
    }
    on_big_stack(async {
        let spool = tempfile::tempdir().expect("spool");
        let mut rig = spool_rig(HostKeying::Plain, false, spool.path()).await;
        start(&rig, CALLER_CALL, CALLER_TAG, "host").await;
        start(&rig, BROWSER_CALL, BROWSER_TAG, "lent").await;
        conversation(&mut rig).await;
        stop(&rig, CALLER_CALL, CALLER_TAG).await;
        stop(&rig, BROWSER_CALL, BROWSER_TAG).await;
        let reports = finalized(&mut rig, 2).await;
        let (caller, browser) = (caller_ends(&rig), browser_ends(&rig));
        let host = wireshark_rtp(
            &report_of(&reports, CALLER_CALL).path,
            [caller.party.port(), caller.engine.port()],
        );
        let lent = wireshark_rtp(
            &report_of(&reports, BROWSER_CALL).path,
            [browser.party.port(), browser.engine.port()],
        );
        let from_party = |read: &[(u16, u32)], ssrc: u32| -> BTreeSet<u16> {
            read.iter()
                .filter(|(_, found)| *found == ssrc)
                .map(|(sequence, _)| *sequence)
                .collect()
        };
        let host_sent = from_party(&host, CALLER_SSRC);
        let lent_sent = from_party(&lent, super::join_leg::BROWSER_SSRC);
        for (first, count) in [(0, BEFORE), (3000, SOLO), (5000, AFTER)] {
            assert_sent(&host_sent, first, count, 3, "Wireshark, the host's file");
            assert_sent(&lent_sent, first, count, 3, "Wireshark, the lender's file");
        }
        assert!(!lent.iter().any(|(_, ssrc)| *ssrc == CALLER_SSRC));
    });
}

/// A capture on the host only, and one on the lender only: the other call has no file and the
/// capture's own call is still captured.
#[test]
fn a_capture_on_one_call_alone_follows_its_leg() {
    on_big_stack(async {
        for host_is_captured in [true, false] {
            let spool = tempfile::tempdir().expect("spool");
            let mut rig = spool_rig(HostKeying::Plain, false, spool.path()).await;
            let (call, tag, other) = if host_is_captured {
                (CALLER_CALL, CALLER_TAG, BROWSER_CALL)
            } else {
                (BROWSER_CALL, BROWSER_TAG, CALLER_CALL)
            };
            start(&rig, call, tag, "only").await;
            conversation(&mut rig).await;
            assert!(!rig.engine.is_capturing(other));
            stop(&rig, call, tag).await;
            let reports = finalized(&mut rig, 1).await;
            let ends = if host_is_captured {
                caller_ends(&rig)
            } else {
                browser_ends(&rig)
            };
            let file = packets(&reports[0].path);
            ends.assert_only(&file, "the one file");
            let sent = ends.sent_by_party(
                &file,
                if host_is_captured {
                    CALLER_SSRC
                } else {
                    super::join_leg::BROWSER_SSRC
                },
            );
            for (first, count) in [(0, BEFORE), (1000, SOLO), (3000, SOLO), (5000, AFTER)] {
                assert_sent(&sent, first, count, 3, "the file");
            }
        }
    });
}

// ---- the verbs while joined -----------------------------------------------------------------------

/// A capture started while joined, on either call, goes on after the unjoin in the same file; one
/// stopped while joined ends exactly that capture (the lender's, or the host's) and the other goes on.
#[test]
fn a_capture_started_while_joined_goes_on_and_a_stop_ends_exactly_that_capture() {
    on_big_stack(async {
        for stop_lender in [true, false] {
            let spool = tempfile::tempdir().expect("spool");
            let mut rig = spool_rig(HostKeying::Plain, false, spool.path()).await;
            rig.join_ok().await;
            rig.events_of();
            start(&rig, CALLER_CALL, CALLER_TAG, "host").await;
            start(&rig, BROWSER_CALL, BROWSER_TAG, "lent").await;
            rig.both_send((0, 0), SOLO, (true, true)).await;
            // One call's capture stops while joined: its file is final, the other's still runs.
            let (stopped, stopped_ends, stopped_ssrc, kept, kept_ends, kept_ssrc) = if stop_lender {
                (
                    (BROWSER_CALL, BROWSER_TAG),
                    browser_ends(&rig),
                    super::join_leg::BROWSER_SSRC,
                    (CALLER_CALL, CALLER_TAG),
                    caller_ends(&rig),
                    CALLER_SSRC,
                )
            } else {
                (
                    (CALLER_CALL, CALLER_TAG),
                    caller_ends(&rig),
                    CALLER_SSRC,
                    (BROWSER_CALL, BROWSER_TAG),
                    browser_ends(&rig),
                    super::join_leg::BROWSER_SSRC,
                )
            };
            assert!(stop(&rig, stopped.0, stopped.1).await.is_ok_result());
            let ended = finalized(&mut rig, 1).await.remove(0);
            assert_eq!(ended.call_id, stopped.0);
            assert!(rig.engine.is_capturing(kept.0), "stop_lender={stop_lender}");
            assert!(
                !rig.engine.is_capturing(stopped.0),
                "stop_lender={stop_lender}"
            );
            rig.both_send((1000, 1000), SOLO, (true, true)).await;
            unjoin_ok(&rig).await;
            rig.both_send((2000, 2000), AFTER, (true, true)).await;
            assert!(stop(&rig, kept.0, kept.1).await.is_ok_result());
            let survivor = finalized(&mut rig, 1).await.remove(0);
            assert_eq!(survivor.call_id, kept.0);

            let stopped_file = packets(&ended.path);
            stopped_ends.assert_only(&stopped_file, "the stopped file");
            let sent = stopped_ends.sent_by_party(&stopped_file, stopped_ssrc);
            assert_sent(&sent, 0, SOLO, 3, "the stopped file while joined");
            assert!(
                sent.range(1000..).next().is_none(),
                "nothing after its stop (stop_lender={stop_lender}): {sent:?}"
            );
            let kept_file = packets(&survivor.path);
            kept_ends.assert_only(&kept_file, "the surviving file");
            let sent = kept_ends.sent_by_party(&kept_file, kept_ssrc);
            for (first, count) in [(0, SOLO), (1000, SOLO), (2000, AFTER)] {
                assert_sent(&sent, first, count, 3, "the surviving file");
            }
        }
    });
}

/// A capture started on a call that is joined and then carried onto its own actor by the unjoin: the
/// file goes on through the end of the call, and deleting a call ends exactly its own capture.
#[test]
fn deleting_either_call_ends_exactly_its_own_capture() {
    on_big_stack(async {
        for delete_host in [false, true] {
            let spool = tempfile::tempdir().expect("spool");
            let mut rig = spool_rig(HostKeying::Plain, false, spool.path()).await;
            start(&rig, CALLER_CALL, CALLER_TAG, "host").await;
            start(&rig, BROWSER_CALL, BROWSER_TAG, "lent").await;
            rig.join_ok().await;
            rig.both_send((0, 0), SOLO, (true, true)).await;
            rig.events_of();
            let (gone, kept, tag) = if delete_host {
                (CALLER_CALL, BROWSER_CALL, CALLER_TAG)
            } else {
                (BROWSER_CALL, CALLER_CALL, BROWSER_TAG)
            };
            let deleted = rig
                .engine
                .handle(
                    CLIENT,
                    Command::Delete {
                        call_id: gone.into(),
                        from_tag: tag.into(),
                        to_tag: None,
                    },
                )
                .await;
            assert!(deleted.is_ok_result(), "{deleted:?}");
            let report = finalized(&mut rig, 1).await.remove(0);
            assert_eq!(report.call_id, gone);
            assert_eq!(report.reason, CaptureEndReason::CallDeleted);
            assert!(!rig.engine.is_capturing(gone));
            assert!(rig.engine.is_capturing(kept), "the survivor's capture runs");
            // The survivor is back on its own actor and its file takes what it sends.
            let (kept_tag, ends, ssrc) = if delete_host {
                (
                    BROWSER_TAG,
                    browser_ends(&rig),
                    super::join_leg::BROWSER_SSRC,
                )
            } else {
                (CALLER_TAG, caller_ends(&rig), CALLER_SSRC)
            };
            if delete_host {
                rig.browser_sends(500, SOLO).await;
            } else {
                rig.caller_sends(500, SOLO).await;
            }
            assert!(stop(&rig, kept, kept_tag).await.is_ok_result());
            let survivor = finalized(&mut rig, 1).await.remove(0);
            assert_eq!(survivor.call_id, kept);
            assert_eq!(survivor.reason, CaptureEndReason::Stopped);
            let file = packets(&survivor.path);
            ends.assert_only(&file, "the survivor's file");
            assert_sent(
                &ends.sent_by_party(&file, ssrc),
                500,
                SOLO,
                3,
                "after the peer's end",
            );
        }
    });
}

// ---- a join that does not happen -------------------------------------------------------------------

/// A join refused at its second read (after it looked at the attachments) and one that fails after
/// the commit point (an injected retarget failure) leave both captures writing the files they had.
#[test]
fn a_refused_and_a_failed_join_leave_the_captures_writing_the_same_files() {
    on_big_stack(async {
        let spool = tempfile::tempdir().expect("spool");
        let mut rig = spool_rig(HostKeying::Plain, false, spool.path()).await;
        start(&rig, CALLER_CALL, CALLER_TAG, "host").await;
        start(&rig, BROWSER_CALL, BROWSER_TAG, "lent").await;
        rig.both_send((0, 0), BEFORE, (true, true)).await;
        let refused = join_at(&rig, JoinPoint::AfterLock, async {
            if let Some(mut call) = rig.engine.calls.get_mut(BROWSER_CALL) {
                call.instance += 1;
            }
        })
        .await;
        assert!(
            matches!(&refused, CmdResult::Error { reason } if reason.contains("call-replaced")),
            "refused at the second read: {refused:?}"
        );
        assert!(rig.engine.joins.is_empty());
        rig.both_send((100, 100), SOLO, (true, true)).await;
        rig.engine
            .join_retarget_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let failed = rig.engine.handle(CLIENT, join_command()).await;
        assert!(
            matches!(&failed, CmdResult::Error { reason } if reason.contains("retargeted (injected)")),
            "failed past the commit point: {failed:?}"
        );
        assert!(
            !rig.engine
                .join_retarget_fault
                .load(std::sync::atomic::Ordering::SeqCst),
            "the injected fault was consumed"
        );
        assert!(rig.engine.joins.is_empty());
        rig.both_send((200, 200), SOLO, (true, true)).await;
        stop(&rig, CALLER_CALL, CALLER_TAG).await;
        stop(&rig, BROWSER_CALL, BROWSER_TAG).await;
        let reports = finalized(&mut rig, 2).await;
        let (caller, browser) = (caller_ends(&rig), browser_ends(&rig));
        for (call_id, ends, ssrc) in [
            (CALLER_CALL, caller, CALLER_SSRC),
            (BROWSER_CALL, browser, super::join_leg::BROWSER_SSRC),
        ] {
            let report = report_of(&reports, call_id);
            assert_eq!(report.reason, CaptureEndReason::Stopped);
            let file = packets(&report.path);
            ends.assert_only(&file, call_id);
            let sent = ends.sent_by_party(&file, ssrc);
            for (first, count) in [(0, BEFORE), (100, SOLO), (200, SOLO)] {
                assert_sent(&sent, first, count, 3, call_id);
            }
        }
    });
}

/// The lender's media owner does not answer its surrender: the host was never touched, and its
/// capture goes on writing the file it had (no finish, no reinstall that the join's hold would
/// refuse), and so does the lent call's, which is left for its controller to delete.
#[test]
fn a_failed_surrender_leaves_both_captures_writing_the_same_files() {
    on_big_stack(async {
        let spool = tempfile::tempdir().expect("spool");
        let mut rig = spool_rig(HostKeying::Plain, false, spool.path()).await;
        start(&rig, CALLER_CALL, CALLER_TAG, "host").await;
        start(&rig, BROWSER_CALL, BROWSER_TAG, "lent").await;
        rig.both_send((0, 0), BEFORE, (true, true)).await;
        rig.events_of();
        rig.engine.join_pause.fail_surrender_of(BROWSER_CALL);
        let failed = rig.join().await;
        assert!(
            matches!(&failed, CmdResult::Error { reason }
                if reason.contains("the media owner did not answer (injected)")),
            "the injected failure: {failed:?}"
        );
        assert!(
            !rig.engine.join_pause.take_surrender_fault(BROWSER_CALL),
            "the injected fault was consumed"
        );
        assert!(rig.engine.joins.is_empty());
        let reported = rig.events_of();
        assert!(
            !reported
                .iter()
                .any(|event| matches!(event, Event::PcapFinalized(_))),
            "no capture was finished: {reported:?}"
        );
        assert_eq!(rig.engine.capture_file_count(CALLER_CALL), 1);
        assert_eq!(rig.engine.capture_file_count(BROWSER_CALL), 1);
        // The host's actor still has its capture: what it carries after the failure is in the file.
        rig.caller_sends(100, SOLO).await;
        assert!(stop(&rig, CALLER_CALL, CALLER_TAG).await.is_ok_result());
        let host = finalized(&mut rig, 1).await.remove(0);
        assert_eq!(host.reason, CaptureEndReason::Stopped);
        let file = packets(&host.path);
        let caller = caller_ends(&rig);
        caller.assert_only(&file, "the host's file");
        let sent = caller.sent_by_party(&file, CALLER_SSRC);
        for (first, count) in [(0, BEFORE), (100, SOLO)] {
            assert_sent(&sent, first, count, 3, "the host's file across the failure");
        }
        // The lent call's file is still open for its controller to end with the call.
        assert!(rig.engine.is_capturing(BROWSER_CALL));
    });
}

/// A driver that waits for a join to reach a point it never reaches (the join is refused before the
/// lock) fails with a message, it does not hang.
#[test]
#[should_panic(expected = "the join never reached AfterLock")]
fn a_join_refused_before_the_point_fails_the_driver_instead_of_hanging() {
    on_big_stack(async {
        let spool = tempfile::tempdir().expect("spool");
        let rig = spool_rig(HostKeying::Plain, false, spool.path()).await;
        rig.engine.calls.remove(BROWSER_CALL);
        join_at_within(
            &rig,
            JoinPoint::AfterLock,
            async {},
            Duration::from_millis(500),
        )
        .await;
    });
}

// ---- a two-party host ------------------------------------------------------------------------------

const CALLEE_SSRC: u32 = 0x0D0D_0D0D;

/// The two-party host's callee sends `count` PCMU frames from `first` on.
async fn callee_sends(rig: &Rig, first: u16, count: u16) {
    let (socket, toward) = rig.callee.as_ref().expect("a two-leg rig has a callee");
    for sequence in first..first + count {
        let packet = ulaw_rtp_packet(sequence, CALLEE_SSRC, 0x7f);
        socket.send_to(&packet, *toward).await.expect("callee send");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn callee_ends(rig: &Rig) -> Ends {
    let (socket, toward) = rig.callee.as_ref().expect("a two-leg rig has a callee");
    Ends {
        party: socket.local_addr().expect("callee address"),
        engine: *toward,
    }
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
    assert!(unjoined.is_ok_result(), "{unjoined:?}");
}

fn join_keeping(tag: &str) -> Command {
    Command::JoinLeg {
        call_id: CALLER_CALL.into(),
        from_tag: tag.into(),
        leg: siphon_rtp_proto::JoinedLeg {
            call_id: BROWSER_CALL.into(),
            from_tag: BROWSER_TAG.into(),
        },
    }
}

/// A two-party host's whole-call capture keeps the leg the join keeps, in its one file: that party's
/// packets before, during and after the join, and nothing of the released leg once it is released.
#[test]
fn a_two_party_hosts_whole_call_capture_follows_the_leg_it_keeps() {
    on_big_stack(async {
        for keep_callee in [false, true] {
            let spool = tempfile::tempdir().expect("spool");
            let mut rig = spool_rig(HostKeying::Plain, true, spool.path()).await;
            start(&rig, CALLER_CALL, CALLER_TAG, "host").await;
            rig.caller_sends(0, BEFORE).await;
            callee_sends(&rig, 0, BEFORE).await;
            let kept_tag = if keep_callee { CALLEE_TAG } else { CALLER_TAG };
            let joined = rig.engine.handle(CLIENT, join_keeping(kept_tag)).await;
            assert!(joined.is_ok_result(), "{joined:?}");
            rig.events_of();
            if keep_callee {
                callee_sends(&rig, 1000, SOLO).await;
            } else {
                rig.both_send((1000, 1000), SOLO, (true, true)).await;
            }
            // The released leg has no endpoint any more: what it sends is in no file.
            if keep_callee {
                rig.caller_sends(1500, 5).await;
            } else {
                callee_sends(&rig, 1500, 5).await;
            }
            unjoin_keeping(&rig, kept_tag).await;
            if keep_callee {
                callee_sends(&rig, 2000, AFTER).await;
            } else {
                rig.caller_sends(2000, AFTER).await;
            }
            assert!(stop(&rig, CALLER_CALL, kept_tag).await.is_ok_result());
            let report = finalized(&mut rig, 1).await.remove(0);
            assert_eq!(report.reason, CaptureEndReason::Stopped);
            let file = packets(&report.path);
            let (kept, kept_ssrc, released, released_ssrc) = if keep_callee {
                (
                    callee_ends(&rig),
                    CALLEE_SSRC,
                    caller_ends(&rig),
                    CALLER_SSRC,
                )
            } else {
                (
                    caller_ends(&rig),
                    CALLER_SSRC,
                    callee_ends(&rig),
                    CALLEE_SSRC,
                )
            };
            // The lender (the browser) took part in the join and sent while it ran: none of its
            // packets is in the host's file, by SSRC or by address.
            let browser = browser_ends(&rig);
            assert!(
                !file.iter().any(|packet| browser.ingress(packet)
                    || browser.egress(packet)
                    || packet
                        .rtp
                        .is_some_and(|(_, ssrc)| ssrc == super::join_leg::BROWSER_SSRC)),
                "the lender's packets are in the host's file: {file:?}"
            );
            let sent = kept.sent_by_party(&file, kept_ssrc);
            for (first, count) in [(0, BEFORE), (1000, SOLO), (2000, AFTER)] {
                assert_sent(&sent, first, count, 3, "the kept leg");
            }
            // Both legs were captured while the call relayed them, and only the kept one after.
            let released_sent = released.sent_by_party(&file, released_ssrc);
            assert_sent(
                &released_sent,
                0,
                BEFORE,
                3,
                "the released leg before the join",
            );
            assert!(
                released_sent.range(1000..).next().is_none(),
                "nothing of the released leg after the join: {released_sent:?}"
            );
        }
    });
}

/// A two-second constant-level prompt, as a blob: what the engine itself sends a party.
fn prompt() -> siphon_rtp_proto::PlayMediaSource {
    use siphon_rtp_media::fanout::MediaSink as _;
    let mut recorder = siphon_rtp_media::wav::WavRecorder::new(8000, 1);
    recorder.write_pcm(&[6000i16; 16_000]);
    siphon_rtp_proto::PlayMediaSource::Blob {
        data: recorder.into_wav(),
    }
}

async fn play_prompt(rig: &Rig, call_id: &str, tag: &str) {
    let played = rig
        .engine
        .handle(
            CLIENT,
            Command::PlayMedia {
                call_id: call_id.into(),
                from_tag: tag.into(),
                source: prompt(),
                repeat_times: None,
                start_pos_ms: None,
                duration_ms: None,
                overlay: false,
                gain_decibels: None,
                to_tag: None,
            },
        )
        .await;
    assert!(played.is_ok_result(), "the prompt starts: {played:?}");
}

/// A two-party host's capture of each party is a file each; the join keeps one leg, whose file goes
/// on (and is stopped by that leg's tag while joined). The released leg's file is finalized at the
/// join, as if that leg's call had ended: complete, readable, nothing written after.
#[test]
fn a_two_party_hosts_per_leg_captures_follow_their_own_legs() {
    on_big_stack(async {
        let spool = tempfile::tempdir().expect("spool");
        let mut rig = spool_rig(HostKeying::Plain, true, spool.path()).await;
        let started = start_leg(
            &rig.engine,
            CALLER_CALL,
            CALLER_TAG,
            super::pcap_capture::leg_request("caller-leg"),
        )
        .await;
        assert!(started.is_ok_result(), "{started:?}");
        let started = start_leg(
            &rig.engine,
            CALLER_CALL,
            CALLEE_TAG,
            super::pcap_capture::leg_request("callee-leg"),
        )
        .await;
        assert!(started.is_ok_result(), "{started:?}");
        assert_eq!(rig.engine.capture_file_count(CALLER_CALL), 2);
        rig.caller_sends(0, BEFORE).await;
        callee_sends(&rig, 0, BEFORE).await;
        let joined = rig.engine.handle(CLIENT, join_keeping(CALLEE_TAG)).await;
        assert!(joined.is_ok_result(), "{joined:?}");
        let released_at = now_micros();
        // The released leg's file is finalized by the join itself, for the reason a call end gives.
        let released = finalized(&mut rig, 1).await.remove(0);
        assert_eq!(released.name, "caller-leg");
        assert_eq!(released.reason, CaptureEndReason::CallDeleted);
        assert_eq!(
            rig.engine.capture_file_count(CALLER_CALL),
            1,
            "only the kept leg's file is left"
        );
        rig.events_of();
        callee_sends(&rig, 1000, SOLO).await;
        // The kept leg is the call's one leg now, and its tag stops its file.
        let stopped = stop_party(&rig.engine, CALLER_CALL, CALLEE_TAG, CaptureCoverage::Leg).await;
        assert!(stopped.is_ok_result(), "{stopped:?}");
        let kept = finalized(&mut rig, 1).await.remove(0);
        assert_eq!(kept.name, "callee-leg");
        assert!(!rig.engine.is_capturing(CALLER_CALL));
        unjoin_keeping(&rig, CALLEE_TAG).await;
        let callee_file = packets(&kept.path);
        callee_ends(&rig).assert_only(&callee_file, "the kept leg's file");
        let sent = callee_ends(&rig).sent_by_party(&callee_file, CALLEE_SSRC);
        assert_sent(&sent, 0, BEFORE, 3, "before the join");
        assert_sent(&sent, 1000, SOLO, 3, "while joined");
        let caller_file = packets(&released.path);
        caller_ends(&rig).assert_only(&caller_file, "the released leg's file");
        let sent = caller_ends(&rig).sent_by_party(&caller_file, CALLER_SSRC);
        assert_sent(&sent, 0, BEFORE, 3, "before the join");
        assert!(sent.range(1000..).next().is_none(), "{sent:?}");
        assert!(
            after(&caller_file, released_at).is_empty(),
            "the released leg's file took records after its release: {:?}",
            after(&caller_file, released_at)
        );
    });
}

/// A capture of the leg a join releases, alone: the join finalizes it (the event, a complete file),
/// the call no longer counts as capturing and holds nothing for it, and a whole-call capture can be
/// started on the collapsed call at once. Either leg released.
#[test]
fn a_released_legs_lone_capture_is_finalized_at_the_join_and_frees_the_call() {
    on_big_stack(async {
        for keep_callee in [true, false] {
            let spool = tempfile::tempdir().expect("spool");
            let mut rig = spool_rig(HostKeying::Plain, true, spool.path()).await;
            let (kept_tag, released_tag) = if keep_callee {
                (CALLEE_TAG, CALLER_TAG)
            } else {
                (CALLER_TAG, CALLEE_TAG)
            };
            let started = start_leg(
                &rig.engine,
                CALLER_CALL,
                released_tag,
                super::pcap_capture::leg_request("released-leg"),
            )
            .await;
            assert!(started.is_ok_result(), "{started:?}");
            rig.caller_sends(0, BEFORE).await;
            callee_sends(&rig, 0, BEFORE).await;
            let joined = rig.engine.handle(CLIENT, join_keeping(kept_tag)).await;
            assert!(joined.is_ok_result(), "{joined:?}");
            let released_at = now_micros();
            let released = finalized(&mut rig, 1).await.remove(0);
            assert_eq!(released.name, "released-leg");
            assert_eq!(released.reason, CaptureEndReason::CallDeleted);
            assert!(
                !rig.engine.is_capturing(CALLER_CALL),
                "keep_callee={keep_callee}: the call still counts as capturing"
            );
            assert_eq!(rig.engine.capture_state_count(), 0);
            assert!(
                !rig.engine
                    .calls
                    .get(CALLER_CALL)
                    .expect("call")
                    .promotion_reasons
                    .contains(&PromotionReason::Capture),
                "keep_callee={keep_callee}: a capture hold is left from the released file"
            );
            // The released leg's capture does not block a whole-call capture of the collapsed call.
            start(&rig, CALLER_CALL, kept_tag, "whole").await;
            assert_eq!(rig.engine.capture_file_count(CALLER_CALL), 1);
            if keep_callee {
                callee_sends(&rig, 1000, SOLO).await;
            } else {
                rig.caller_sends(1000, SOLO).await;
            }
            assert!(stop(&rig, CALLER_CALL, kept_tag).await.is_ok_result());
            let whole = finalized(&mut rig, 1).await.remove(0);
            assert_eq!(whole.name, "whole");
            let released_file = packets(&released.path);
            assert!(!released_file.is_empty(), "the released file is readable");
            assert!(
                after(&released_file, released_at).is_empty(),
                "keep_callee={keep_callee}: records after the release: {:?}",
                after(&released_file, released_at)
            );
            let kept_ends = if keep_callee {
                callee_ends(&rig)
            } else {
                caller_ends(&rig)
            };
            let kept_ssrc = if keep_callee {
                CALLEE_SSRC
            } else {
                CALLER_SSRC
            };
            let sent = kept_ends.sent_by_party(&packets(&whole.path), kept_ssrc);
            assert_sent(
                &sent,
                1000,
                SOLO,
                3,
                "the whole-call capture after the join",
            );
        }
    });
}

/// After the join released one leg of a two-party host and the unjoin put the kept leg on a media
/// path of its own, the engine's own packets toward the kept party (a prompt) and what the party
/// sends go in the KEPT leg's file, in both directions; the released leg's file, finalized at the join,
/// takes nothing after the release (its leg is gone), in particular none of the engine's packets to the
/// kept party. Either leg kept.
#[test]
fn after_the_unjoin_a_released_legs_file_takes_nothing_and_the_kept_legs_file_takes_both_directions(
) {
    on_big_stack(async {
        for keep_callee in [true, false] {
            let spool = tempfile::tempdir().expect("spool");
            let mut rig = spool_rig(HostKeying::Plain, true, spool.path()).await;
            for (tag, name) in [(CALLER_TAG, "caller-leg"), (CALLEE_TAG, "callee-leg")] {
                let started = start_leg(
                    &rig.engine,
                    CALLER_CALL,
                    tag,
                    super::pcap_capture::leg_request(name),
                )
                .await;
                assert!(started.is_ok_result(), "{started:?}");
            }
            rig.caller_sends(0, BEFORE).await;
            callee_sends(&rig, 0, BEFORE).await;
            let kept_tag = if keep_callee { CALLEE_TAG } else { CALLER_TAG };
            let joined = rig.engine.handle(CLIENT, join_keeping(kept_tag)).await;
            assert!(joined.is_ok_result(), "{joined:?}");
            let released_at = now_micros();
            // The released leg's file is finalized at the join: the event, a complete file.
            let released_report = finalized(&mut rig, 1).await.remove(0);
            assert_eq!(released_report.reason, CaptureEndReason::CallDeleted);
            rig.events_of();
            if keep_callee {
                callee_sends(&rig, 1000, SOLO).await;
                rig.caller_sends(1500, 5).await;
            } else {
                rig.caller_sends(1000, SOLO).await;
                callee_sends(&rig, 1500, 5).await;
            }
            unjoin_keeping(&rig, kept_tag).await;
            let unjoined_at = now_micros();
            play_prompt(&rig, CALLER_CALL, kept_tag).await;
            if keep_callee {
                callee_sends(&rig, 2000, AFTER).await;
                rig.caller_sends(2500, 5).await;
            } else {
                rig.caller_sends(2000, AFTER).await;
                callee_sends(&rig, 2500, 5).await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            // Only the kept leg's file is open: the released one ended at the join.
            assert_eq!(rig.engine.capture_file_count(CALLER_CALL), 1);
            assert!(stop(&rig, CALLER_CALL, kept_tag).await.is_ok_result());
            let mut reports = finalized(&mut rig, 1).await;
            reports.push(released_report);
            let (kept_name, released_name) = if keep_callee {
                ("callee-leg", "caller-leg")
            } else {
                ("caller-leg", "callee-leg")
            };
            let named = |name: &str| {
                reports
                    .iter()
                    .find(|report| report.name == name)
                    .unwrap_or_else(|| panic!("a finished capture {name}: {reports:?}"))
            };
            let (kept_ends, kept_ssrc, released_ends) = if keep_callee {
                (callee_ends(&rig), CALLEE_SSRC, caller_ends(&rig))
            } else {
                (caller_ends(&rig), CALLER_SSRC, callee_ends(&rig))
            };

            let released_file = packets(&named(released_name).path);
            released_ends.assert_only(&released_file, "the released leg's file");
            assert!(
                after(&released_file, released_at).is_empty(),
                "keep_callee={keep_callee}: the released leg's file took records after its release: {:?}",
                after(&released_file, released_at)
            );

            let kept_file = packets(&named(kept_name).path);
            kept_ends.assert_only(&kept_file, "the kept leg's file");
            let sent = kept_ends.sent_by_party(&kept_file, kept_ssrc);
            for (first, count) in [(0, BEFORE), (1000, SOLO), (2000, AFTER)] {
                assert_sent(
                    &sent,
                    first,
                    count,
                    3,
                    "the kept leg's file, the party's packets",
                );
            }
            // The engine's own packets toward the party after the unjoin: a prompt's frames.
            let engine_sent = after(&kept_file, unjoined_at)
                .into_iter()
                .filter(|packet| kept_ends.egress(packet))
                .count();
            assert!(
                engine_sent >= 5,
                "keep_callee={keep_callee}: {engine_sent} of the engine's packets to the kept party after the unjoin are in its file"
            );
        }
    });
}

/// The two-party host's caller sends one PCMU frame, from its own socket, without borrowing the rig
/// mutably (a join is being driven).
async fn caller_frame(rig: &Rig, sequence: u16) {
    let packet = ulaw_rtp_packet(sequence, CALLER_SSRC, 0x7f);
    rig.caller
        .send_to(&packet, rig.caller_media)
        .await
        .expect("caller send");
}

/// A two-party host with a capture, held in userspace by the capture alone or by a DTMF block too,
/// whose join fails after the commit point goes back to relaying caller to callee with its capture on
/// the relay that takes it back: nothing is relayed around the capture, and the file goes on.
#[test]
fn a_two_party_host_with_a_capture_is_restored_by_a_failed_join_and_its_file_goes_on() {
    on_big_stack(async {
        for blocked in [false, true] {
            let spool = tempfile::tempdir().expect("spool");
            let mut rig = spool_rig(HostKeying::Plain, true, spool.path()).await;
            start(&rig, CALLER_CALL, CALLER_TAG, "host").await;
            if blocked {
                let blocked = rig
                    .engine
                    .handle(
                        CLIENT,
                        Command::BlockDtmf {
                            call_id: CALLER_CALL.into(),
                            from_tag: CALLER_TAG.into(),
                            to_tag: None,
                        },
                    )
                    .await;
                assert!(blocked.is_ok_result(), "{blocked:?}");
            }
            rig.caller_sends(0, BEFORE).await;
            callee_sends(&rig, 0, BEFORE).await;
            // The lender is deleted while the join moves (a failure after the commit point): the host
            // is taken back. The hold the restore ends in is armed once the lender is gone.
            let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::BeforeRecord);
            let driver = async {
                let wait = Duration::from_secs(30);
                let arrived = tokio::time::timeout(wait, reached.notified()).await.is_ok();
                assert!(arrived, "blocked={blocked}: the join reached its record");
                rig.engine.calls.remove(BROWSER_CALL);
                let (reached, resume_hold) = rig.engine.join_pause.arm(JoinPoint::InHold);
                resume.notify_one();
                let arrived = tokio::time::timeout(wait, reached.notified()).await.is_ok();
                assert!(arrived, "blocked={blocked}: the restore reached its hold");
                // The relay-only actor that takes the host back is up and the join has not answered:
                // what the caller sends now reaches the callee through it, and so through its capture.
                let (callee, _) = rig.callee.as_ref().expect("callee");
                let mut buffer = [0u8; 2048];
                while callee.try_recv_from(&mut buffer).is_ok() {}
                for sequence in 60..65 {
                    caller_frame(&rig, sequence).await;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                let relayed =
                    tokio::time::timeout(Duration::from_millis(500), callee.recv_from(&mut buffer))
                        .await
                        .is_ok();
                resume_hold.notify_one();
                relayed
            };
            let (failed, relayed_in_the_window) = tokio::join!(rig.join(), driver);
            let CmdResult::Error { reason } = &failed else {
                panic!("blocked={blocked}: the join fails: {failed:?}");
            };
            assert!(
                !reason.contains("stopped") && !reason.contains("delete call caller-call"),
                "blocked={blocked}: the host is restored: {reason}"
            );
            assert!(rig.engine.joins.is_empty());
            assert!(
                relayed_in_the_window,
                "blocked={blocked}: caller to callee relays while the host is taken back"
            );
            assert!(rig.engine.is_capturing(CALLER_CALL));
            assert_eq!(rig.engine.capture_file_count(CALLER_CALL), 1);
            assert!(
                rig.engine
                    .calls
                    .get(CALLER_CALL)
                    .expect("host")
                    .far
                    .is_some(),
                "still two legs"
            );
            rig.caller_sends(200, 5).await;
            callee_sends(&rig, 200, 5).await;
            assert!(stop(&rig, CALLER_CALL, CALLER_TAG).await.is_ok_result());
            let report = finalized(&mut rig, 1).await.remove(0);
            assert_eq!(report.reason, CaptureEndReason::Stopped);
            let file = packets(&report.path);
            let (caller, callee) = (caller_ends(&rig), callee_ends(&rig));
            let from_caller = caller.sent_by_party(&file, CALLER_SSRC);
            let from_callee = callee.sent_by_party(&file, CALLEE_SSRC);
            for (first, count) in [(0, BEFORE), (60, 5), (200, 5)] {
                assert_sent(&from_caller, first, count, 1, "the caller's packets");
            }
            for (first, count) in [(0, BEFORE), (200, 5)] {
                assert_sent(&from_callee, first, count, 1, "the callee's packets");
            }
            // What was relayed to the callee through the window and after is in the file too.
            let to_callee = file.iter().filter(|packet| callee.egress(packet)).count();
            assert!(
                to_callee >= usize::from(BEFORE) + 8,
                "blocked={blocked}: {to_callee} packets to the callee in the file"
            );
        }
    });
}

/// The capture of a two-party host cannot be put back on the actor that takes the host back: every
/// flow of the host drops (nothing is relayed around a capture that cannot come back) and the call
/// reports its media path stopped, never a half-restored relay.
#[test]
fn a_two_party_host_whose_capture_cannot_come_back_drops_everything_and_reports_stopped() {
    on_big_stack(async {
        let spool = tempfile::tempdir().expect("spool");
        let rig = spool_rig(HostKeying::Plain, true, spool.path()).await;
        start(&rig, CALLER_CALL, CALLER_TAG, "host").await;
        rig.engine.join_pause.fail_capture_restore();
        rig.engine
            .join_retarget_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let failed = rig.join().await;
        let CmdResult::Error { reason } = &failed else {
            panic!("the join fails: {failed:?}");
        };
        assert!(reason.contains("stopped"), "{reason}");
        assert!(
            reason.contains(CALLER_CALL),
            "the refusal names the host call: {reason}"
        );
        assert!(
            !rig.engine.join_pause.take_capture_restore_fault(),
            "the injected fault was consumed"
        );
        caller_frame(&rig, 300).await;
        let (callee, _) = rig.callee.as_ref().expect("callee");
        let mut buffer = [0u8; 2048];
        assert!(
            tokio::time::timeout(Duration::from_millis(300), callee.recv_from(&mut buffer))
                .await
                .is_err(),
            "nothing is relayed by a call reported stopped"
        );
    });
}

/// A two-party host with a capture on each leg, whose join fails after the collapse would have been
/// planned but before it is recorded (the lender deleted at the record, or the retarget refused): the
/// leg the join would have released is NOT finalized (no event, its file stays open), and both files
/// keep taking packets once the host is back.
#[test]
fn a_failed_join_finalizes_neither_leg_file_and_both_keep_writing() {
    on_big_stack(async {
        for lender_deleted in [true, false] {
            let spool = tempfile::tempdir().expect("spool");
            let mut rig = spool_rig(HostKeying::Plain, true, spool.path()).await;
            for (tag, name) in [(CALLER_TAG, "caller-leg"), (CALLEE_TAG, "callee-leg")] {
                let started = start_leg(
                    &rig.engine,
                    CALLER_CALL,
                    tag,
                    super::pcap_capture::leg_request(name),
                )
                .await;
                assert!(started.is_ok_result(), "{started:?}");
            }
            rig.caller_sends(0, BEFORE).await;
            callee_sends(&rig, 0, BEFORE).await;
            let failed = if lender_deleted {
                let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::BeforeRecord);
                let driver = async {
                    let wait = Duration::from_secs(30);
                    let arrived = tokio::time::timeout(wait, reached.notified()).await.is_ok();
                    assert!(arrived, "the join reached its record");
                    rig.engine.calls.remove(BROWSER_CALL);
                    resume.notify_one();
                };
                let (failed, ()) =
                    tokio::join!(rig.engine.handle(CLIENT, join_keeping(CALLEE_TAG)), driver);
                failed
            } else {
                rig.engine
                    .join_retarget_fault
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                rig.engine.handle(CLIENT, join_keeping(CALLEE_TAG)).await
            };
            assert!(
                matches!(failed, CmdResult::Error { .. }),
                "lender_deleted={lender_deleted}: the join fails: {failed:?}"
            );
            assert!(rig.engine.joins.is_empty());
            let events = rig.events_of();
            assert!(
                !events
                    .iter()
                    .any(|event| matches!(event, Event::PcapFinalized(_))),
                "lender_deleted={lender_deleted}: a file was finalized by a join that failed: {events:?}"
            );
            assert_eq!(
                rig.engine.capture_file_count(CALLER_CALL),
                2,
                "lender_deleted={lender_deleted}: both files are still open"
            );
            let restored_at = now_micros();
            rig.caller_sends(300, SOLO).await;
            callee_sends(&rig, 300, SOLO).await;
            for tag in [CALLER_TAG, CALLEE_TAG] {
                let stopped = stop_party(&rig.engine, CALLER_CALL, tag, CaptureCoverage::Leg).await;
                assert!(stopped.is_ok_result(), "{stopped:?}");
            }
            let reports = finalized(&mut rig, 2).await;
            for report in &reports {
                assert_eq!(report.reason, CaptureEndReason::Stopped);
            }
            for (name, ends, ssrc) in [
                ("caller-leg", caller_ends(&rig), CALLER_SSRC),
                ("callee-leg", callee_ends(&rig), CALLEE_SSRC),
            ] {
                let report = reports
                    .iter()
                    .find(|report| report.name == name)
                    .unwrap_or_else(|| panic!("a finished capture {name}: {reports:?}"));
                let file = packets(&report.path);
                let sent = ends.sent_by_party(&file, ssrc);
                assert_sent(&sent, 0, BEFORE, 3, "before the failed join");
                assert_sent(&sent, 300, SOLO, 3, "after the host is restored");
                assert!(
                    !after(&file, restored_at).is_empty(),
                    "lender_deleted={lender_deleted}: {name} took nothing after the restore"
                );
            }
        }
    });
}

/// A collapsed host whose unjoin could not put its kept leg back on a media path of its own is
/// stopped: a capture asked of it is refused as having no media path, and no file is created.
#[test]
fn a_capture_on_a_collapsed_host_whose_restore_failed_is_refused_and_creates_no_file() {
    on_big_stack(async {
        let spool = tempfile::tempdir().expect("spool");
        let rig = spool_rig(HostKeying::Plain, true, spool.path()).await;
        let joined = rig.engine.handle(CLIENT, join_keeping(CALLER_TAG)).await;
        assert!(joined.is_ok_result(), "{joined:?}");
        let endpoint = rig.engine.calls.get(CALLER_CALL).expect("host").near.rtp.id;
        *rig.engine.redirect_fault.lock().expect("hook") = Some(endpoint);
        let unjoined = rig
            .engine
            .handle(
                CLIENT,
                Command::UnjoinLeg {
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLER_TAG.into(),
                },
            )
            .await;
        *rig.engine.redirect_fault.lock().expect("hook") = None;
        eprintln!("unjoin under the fault: {unjoined:?}");
        let refused = start_leg(
            &rig.engine,
            CALLER_CALL,
            CALLER_TAG,
            super::pcap_capture::leg_request("late"),
        )
        .await;
        let CmdResult::Error { reason } = &refused else {
            panic!("a capture on a stopped call is refused: {refused:?}");
        };
        assert!(reason.contains("no media path"), "{reason}");
        let mut files = Vec::new();
        let mut folders = vec![spool.path().to_path_buf()];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(&folder).expect("spool folder").flatten() {
                if entry.path().is_dir() {
                    folders.push(entry.path());
                } else {
                    files.push(entry.path());
                }
            }
        }
        assert!(files.is_empty(), "a file was created: {files:?}");
    });
}

// ---- what still refuses ----------------------------------------------------------------------------

/// A capture on a call a crypto bridge carries taps the bridge, which the join replaces: refused by
/// name, with the capture still writing.
#[test]
fn a_capture_on_a_secure_bridge_is_refused_at_the_join_by_name() {
    on_big_stack(async {
        let spool = tempfile::tempdir().expect("spool");
        let mut rig = spool_rig(HostKeying::Sdes, true, spool.path()).await;
        start(&rig, CALLER_CALL, CALLER_TAG, "bridge").await;
        let refused = rig.engine.handle(CLIENT, rig.join_cmd()).await;
        assert!(
            matches!(&refused, CmdResult::Error { reason }
                if reason.contains("join-leg-attachment") && reason.contains("pcap capture on a secure bridge")),
            "{refused:?}"
        );
        assert!(rig.engine.joins.is_empty());
        assert!(rig.engine.is_capturing(CALLER_CALL));
        assert!(stop(&rig, CALLER_CALL, CALLER_TAG).await.is_ok_result());
        let report = finalized(&mut rig, 1).await.remove(0);
        assert_eq!(report.reason, CaptureEndReason::Stopped);
    });
}

/// `node_info` lists `join_leg` once what a call carries follows its leg.
#[tokio::test]
async fn node_info_lists_join_leg() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let CmdResult::NodeInfo { node } = engine.handle(CLIENT, Command::NodeInfo).await else {
        panic!("node_info answers a node");
    };
    let features = node.features;
    assert!(
        features.iter().any(|feature| feature == "join_leg"),
        "{features:?}"
    );
}

/// What the relay still cannot carry stays refused by name at the join, with both calls untouched:
/// a text stream's hold (`text_events`, secure text) on either call.
#[test]
fn a_text_stream_hold_is_still_refused_at_the_join_by_name() {
    on_big_stack(async {
        for reason in [PromotionReason::TextEvents, PromotionReason::Secure] {
            for call_id in [CALLER_CALL, BROWSER_CALL] {
                let spool = tempfile::tempdir().expect("spool");
                let mut rig = spool_rig(HostKeying::Plain, false, spool.path()).await;
                start(
                    &rig,
                    call_id,
                    if call_id == CALLER_CALL {
                        CALLER_TAG
                    } else {
                        BROWSER_TAG
                    },
                    "held",
                )
                .await;
                rig.engine
                    .calls
                    .get_mut(call_id)
                    .expect("call")
                    .promotion_reasons
                    .insert(reason);
                let refused = rig.engine.handle(CLIENT, rig.join_cmd()).await;
                assert!(
                    matches!(&refused, CmdResult::Error { reason } if reason.contains("join-leg-attachment")),
                    "{reason:?} on {call_id}: {refused:?}"
                );
                assert!(rig.engine.joins.is_empty());
                assert!(rig.engine.is_capturing(call_id), "the capture still runs");
                let _ = &mut rig;
            }
        }
    });
}
