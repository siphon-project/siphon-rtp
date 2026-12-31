#![cfg(test)]

//! `join_leg` with a host whose kept leg keeps its RTCP on a port of its own (RFC 3605 `a=rtcp`, no
//! `a=rtcp-mux`): a desk phone or trunk caller joined with a browser. The join's relay is an RTP
//! translator (RFC 3550 §7): the host's RTCP is carried to the browser as SRTCP and the browser's to
//! the host's RTCP port, the host's source gate holds on that port, and the lender stays refused when
//! it keeps a separate RTCP port (RFC 8834 §5.1.1, RFC 5761).

use super::dtls_sdes_transcrypt::{on_big_stack, receiver_report};
use super::ice_lite_local::{bound_on, datagrams_within};
use super::join_leg::{
    join_command, separate_rtcp_rig, unjoin_command, HostKeying, Rig, BROWSER_CALL, BROWSER_SSRC,
    CALLER_CALL, CALLER_TAG,
};
use super::*;

const HOST_REPORT_SSRC: u32 = 0x0A0A_0A0A;
const STRANGER_REPORT_SSRC: u32 = 0x0BAD_0BAD;

/// RFC 3550 §6: RTCP packet types 200..=204 sit in the second octet.
fn is_rtcp(datagram: &[u8]) -> bool {
    datagram.len() >= 8 && (192..=223).contains(&datagram[1])
}

impl Rig {
    /// The host sends the RTCP `report` from its own RTCP port to the engine's, sealed as SRTCP when
    /// it is keyed by SDES.
    async fn host_sends_rtcp(&mut self, report: &[u8]) {
        let wire = match self.caller_leg.as_mut() {
            Some(leg) => {
                let mut sealed = Vec::new();
                leg.protect(report, &mut sealed).expect("host seals SRTCP");
                sealed
            }
            None => report.to_vec(),
        };
        let port = self.caller_rtcp.as_ref().expect("a separate RTCP port");
        port.socket
            .send_to(&wire, port.engine)
            .await
            .expect("host RTCP send");
    }

    /// Whether the browser opens, within `window`, an SRTCP datagram that is the `report` as it was
    /// sent. The datagram on the wire is never the plaintext report.
    async fn browser_receives_rtcp(&mut self, report: &[u8], window: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + window;
        let mut buffer = [0u8; 2048];
        while let Ok(Ok((length, _))) =
            tokio::time::timeout_at(deadline, self.browser.reflexive.recv_from(&mut buffer)).await
        {
            let datagram = &buffer[..length];
            if !is_rtcp(datagram) {
                continue;
            }
            assert_ne!(
                datagram, report,
                "the browser is never handed plaintext RTCP"
            );
            let mut opened = Vec::new();
            if self.browser_leg.unprotect(datagram, &mut opened).is_ok() && opened == report {
                return true;
            }
        }
        false
    }

    /// Whether the host's RTCP port receives, within `window`, an RTCP datagram of the same type and
    /// length as `report` (its sender SSRC is the relay's own, RFC 3550 §6.4.1), opened under the
    /// host's key when it is keyed by SDES.
    async fn host_receives_rtcp(&mut self, report: &[u8], window: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + window;
        let mut buffer = [0u8; 2048];
        loop {
            let port = self.caller_rtcp.as_ref().expect("a separate RTCP port");
            let Ok(Ok((length, _))) =
                tokio::time::timeout_at(deadline, port.socket.recv_from(&mut buffer)).await
            else {
                return false;
            };
            let mut opened = Vec::new();
            let plain: &[u8] = match self.caller_leg.as_mut() {
                Some(leg) => {
                    if leg.unprotect(&buffer[..length], &mut opened).is_err() {
                        continue;
                    }
                    &opened
                }
                None => &buffer[..length],
            };
            if plain.len() == report.len() && plain[..4] == report[..4] {
                return true;
            }
        }
    }

    /// The browser sends `report` as SRTCP on its multiplexed port.
    async fn browser_sends_rtcp(&mut self, report: &[u8]) {
        let mut sealed = Vec::new();
        self.browser_leg
            .protect(report, &mut sealed)
            .expect("browser seals SRTCP");
        self.browser
            .reflexive
            .send_to(&sealed, self.browser_media)
            .await
            .expect("browser RTCP send");
    }

    /// Whether the host's report reaches the browser, trying again while the relay's keys land.
    async fn host_report_reaches_browser(&mut self, report: &[u8]) -> bool {
        for _ in 0..20 {
            self.host_sends_rtcp(report).await;
            if self
                .browser_receives_rtcp(report, Duration::from_millis(150))
                .await
            {
                return true;
            }
        }
        false
    }

    /// Whether the browser's report reaches the host's RTCP port, trying again likewise.
    async fn browser_report_reaches_host(&mut self, report: &[u8]) -> bool {
        for _ in 0..20 {
            self.browser_sends_rtcp(report).await;
            if self
                .host_receives_rtcp(report, Duration::from_millis(150))
                .await
            {
                return true;
            }
        }
        false
    }
}

/// Both parties' audio crosses the join, so the relay is live before RTCP is looked at.
async fn audio_both_ways(rig: &mut Rig) {
    let mut dtls_records = 0;
    let mut heard_by_caller = false;
    for round in 0..3u16 {
        rig.browser_sends(200 + round * 20, 20).await;
        if rig.caller_hears_loud(Duration::from_millis(300)).await {
            heard_by_caller = true;
            break;
        }
    }
    assert!(heard_by_caller, "the browser's audio reaches the host");
    let mut heard_by_browser = false;
    for round in 0..3u16 {
        rig.caller_sends(300 + round * 20, 20).await;
        if rig
            .browser_hears_loud(Duration::from_millis(400), &mut dtls_records)
            .await
            == Some(true)
        {
            heard_by_browser = true;
            break;
        }
    }
    assert!(heard_by_browser, "the host's audio reaches the browser");
}

async fn host_rtcp_crosses_the_join(keying: HostKeying, two_leg: bool) {
    let mut rig = separate_rtcp_rig(keying, two_leg).await;
    rig.join_ok().await;
    audio_both_ways(&mut rig).await;

    // RFC 3550 §7.1: the translator carries each side's reports to the other. The host's go to the
    // browser as SRTCP under the browser's own key; the browser's to the host's RTCP port, never to
    // its RTP port.
    let report = receiver_report(HOST_REPORT_SSRC);
    assert!(
        rig.host_report_reaches_browser(&report).await,
        "the host's RTCP reaches the browser as SRTCP"
    );
    let report = receiver_report(BROWSER_SSRC);
    assert!(
        rig.browser_report_reaches_host(&report).await,
        "the browser's RTCP reaches the host's RTCP port"
    );
    let mut on_rtp_port = [0u8; 2048];
    while let Ok(Ok((length, _))) = tokio::time::timeout(
        Duration::from_millis(100),
        rig.caller.recv_from(&mut on_rtp_port),
    )
    .await
    {
        assert!(
            !is_rtcp(&on_rtp_port[..length]),
            "RTCP is never sent to a host's RTP port that does not multiplex (RFC 5761 §5.1.1)"
        );
    }

    // RTPbleed (docs/security-and-nat.md §4): a source the leg did not signal is dropped on the
    // RTCP port exactly as on the RTP port, even carrying the host's own key.
    let (stranger, _) = bound_on(9).await;
    let report = receiver_report(STRANGER_REPORT_SSRC);
    let wire = match rig.caller_leg.as_mut() {
        Some(leg) => {
            let mut sealed = Vec::new();
            leg.protect(&report, &mut sealed).expect("seal");
            sealed
        }
        None => report.clone(),
    };
    let engine_rtcp = rig.caller_rtcp.as_ref().expect("port").engine;
    for _ in 0..5 {
        stranger
            .send_to(&wire, engine_rtcp)
            .await
            .expect("stranger send");
    }
    assert!(
        !rig.browser_receives_rtcp(&report, Duration::from_millis(400))
            .await,
        "a stranger's RTCP on the host's RTCP port is dropped"
    );

    if let Some(callee) = rig.callee_rtcp.as_ref() {
        // The released peer is nobody's: nothing the join relays reaches its RTCP port.
        assert_eq!(
            datagrams_within(&callee.socket, Duration::from_millis(200)).await,
            0,
            "the released leg's RTCP port receives nothing"
        );
    }
}

#[test]
fn a_plain_host_with_a_separate_rtcp_port_joins_and_its_rtcp_crosses_the_relay() {
    on_big_stack(host_rtcp_crosses_the_join(HostKeying::Plain, false));
}

#[test]
fn an_sdes_host_with_a_separate_rtcp_port_joins_and_its_rtcp_crosses_the_relay() {
    on_big_stack(host_rtcp_crosses_the_join(HostKeying::Sdes, false));
}

#[test]
fn a_two_leg_host_with_separate_rtcp_ports_joins_and_releases_its_peers_rtcp_port() {
    on_big_stack(host_rtcp_crosses_the_join(HostKeying::Plain, true));
}

/// A failed commit puts a two-party host back as the join found it, its RTCP relayed between the
/// parties again (the kernel's own rules, reinstalled), and the same join then goes through.
#[test]
fn a_failed_join_gives_a_two_party_host_its_rtcp_relay_back() {
    on_big_stack(async {
        let rig = separate_rtcp_rig(HostKeying::Plain, true).await;
        rig.engine
            .join_retarget_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let result = rig.engine.handle(CLIENT, join_command()).await;
        assert!(
            matches!(&result, CmdResult::Error { reason } if reason.contains("injected")),
            "{result:?}"
        );
        let report = receiver_report(HOST_REPORT_SSRC);
        let callee = rig.callee_rtcp.as_ref().expect("callee RTCP port");
        let toward_callee = rig.caller_rtcp.as_ref().expect("port").engine;
        let mut relayed = false;
        for _ in 0..10 {
            rig.caller_rtcp
                .as_ref()
                .expect("port")
                .socket
                .send_to(&report, toward_callee)
                .await
                .expect("send");
            if datagrams_within(&callee.socket, Duration::from_millis(100)).await > 0 {
                relayed = true;
                break;
            }
        }
        assert!(
            relayed,
            "the restored two-party call relays the host's RTCP to the callee's RTCP port"
        );
        rig.join_ok().await;
    });
}

/// Ending the join frees the host's RTCP port from the relay: nothing the host sends there reaches
/// the browser, and a join of the same host again carries it once more.
#[test]
fn unjoining_a_host_stops_its_rtcp_reaching_the_lender_and_a_second_join_carries_it_again() {
    on_big_stack(async {
        let mut rig = separate_rtcp_rig(HostKeying::Plain, false).await;
        rig.join_ok().await;
        let report = receiver_report(HOST_REPORT_SSRC);
        assert!(rig.host_report_reaches_browser(&report).await);
        let ended = rig.engine.handle(CLIENT, unjoin_command()).await;
        assert!(matches!(ended, CmdResult::Ok { .. }), "{ended:?}");
        let _ = datagrams_within(&rig.browser.reflexive, Duration::from_millis(200)).await;
        let report = receiver_report(STRANGER_REPORT_SSRC);
        for _ in 0..5 {
            rig.host_sends_rtcp(&report).await;
        }
        assert!(
            !rig.browser_receives_rtcp(&report, Duration::from_millis(400))
                .await,
            "an unjoined host's RTCP no longer reaches the browser"
        );
        rig.replace_lender().await;
        rig.join_ok().await;
        let report = receiver_report(HOST_REPORT_SSRC);
        assert!(
            rig.host_report_reaches_browser(&report).await,
            "a second join carries the host's RTCP again"
        );
        assert_eq!(rig.caller_call, CALLER_CALL);
        let _ = (CALLER_TAG, BROWSER_CALL);
    });
}

/// RFC 8834 §5.1.1 and RFC 5761: a lent browser multiplexes RTCP, so a lender that is found with a
/// separate RTCP port is refused with `rtcp-not-muxed`, which only the lender can be. (No DTLS leg is
/// answered without `a=rtcp-mux`, so the state is put on the lender's call by hand.)
#[test]
fn a_lender_with_a_separate_rtcp_port_is_still_refused_with_rtcp_not_muxed() {
    on_big_stack(async {
        let rig = separate_rtcp_rig(HostKeying::Plain, false).await;
        let separate = rig
            .engine
            .calls
            .get(CALLER_CALL)
            .and_then(|call| call.near.rtcp);
        let separate = separate.expect("the host keeps a separate RTCP port");
        rig.engine
            .calls
            .get_mut(BROWSER_CALL)
            .expect("lender call")
            .near
            .rtcp = Some(separate);
        let before = rig.kinds();
        let result = rig.join().await;
        let CmdResult::Error { reason } = result else {
            panic!("expected a refusal, got {result:?}");
        };
        assert!(
            reason.starts_with("join_leg: join-leg-rtcp-not-muxed:"),
            "{reason}"
        );
        assert_eq!(rig.kinds(), before, "a refused join changes nothing");
        assert!(rig.engine.joins.is_empty());
    });
}
