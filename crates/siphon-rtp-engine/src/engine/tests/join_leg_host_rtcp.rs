#![cfg(test)]

//! `join_leg` with a host whose kept leg keeps its RTCP on a port of its own (RFC 3605 `a=rtcp`, no
//! `a=rtcp-mux`): a desk phone or trunk caller joined with a browser. The join's relay is an RTP
//! translator (RFC 3550 §7): the host's RTCP is carried to the browser as SRTCP under the relay's
//! own SSRC and the browser's to the host's RTCP port, the host's source gate holds on that port
//! (an open gate admits RTCP only from the IP its RTP has locked to), the port follows where the
//! host's RTCP comes from (RFC 4961), and the lender stays refused when it keeps a separate RTCP
//! port (RFC 8834 §5.1.1, RFC 5761).

use super::dtls_sdes_transcrypt::{on_big_stack, receiver_report};
use super::ice_lite_local::{bound_on, datagrams_within};
use super::join_leg::{
    join_command, separate_rtcp_rig, shaped_rig, unjoin_command, HostKeying, HostShape, Rig,
    BROWSER_CALL, BROWSER_SSRC, CALLER_CALL, CALLER_SSRC, CALLER_TAG,
};
use super::join_leg_commit::join_at;
use super::*;
use crate::engine::join_leg::JoinPoint;
use siphon_rtp_datapath::FlowAction;

/// The SSRC of the host's own stream, which its RTCP carries (RFC 3550 §6.4.1).
const HOST_REPORT_SSRC: u32 = CALLER_SSRC;
const STRANGER_REPORT_SSRC: u32 = 0x0BAD_0BAD;
/// RFC 3550 §12.1: the RTCP packet type of a `BYE`.
const BYE: u8 = 203;

thread_local! {
    static SEQUENCE: std::cell::Cell<u16> = const { std::cell::Cell::new(1000) };
}

/// The first of `count` RTP sequence numbers not used before on this test's thread: a party that
/// sends again after a rejoin must not repeat an SRTP index (RFC 3711 §3.3.2).
fn next_sequences(count: u16) -> u16 {
    SEQUENCE.with(|next| {
        let first = next.get();
        next.set(first.wrapping_add(count));
        first
    })
}

/// RFC 3550 §12.1: RTCP packet types 200..=204 sit in the second octet.
fn is_rtcp(datagram: &[u8]) -> bool {
    datagram.len() >= 8 && (192..=223).contains(&datagram[1])
}

fn sender_of(report: &[u8]) -> u32 {
    u32::from_be_bytes([report[4], report[5], report[6], report[7]])
}

impl Rig {
    /// The host sends the RTCP `report` from its own RTCP port to the engine's, sealed as SRTCP when
    /// it is keyed by SDES.
    async fn host_sends_rtcp(&mut self, report: &[u8]) {
        let wire = self.sealed_for_host_port(report);
        let port = self.caller_rtcp.as_ref().expect("a separate RTCP port");
        port.socket
            .send_to(&wire, port.engine)
            .await
            .expect("host RTCP send");
    }

    /// `report` as the host puts it on the wire.
    fn sealed_for_host_port(&mut self, report: &[u8]) -> Vec<u8> {
        match self.caller_leg.as_mut() {
            Some(leg) => {
                let mut sealed = Vec::new();
                leg.protect(report, &mut sealed).expect("host seals SRTCP");
                sealed
            }
            None => report.to_vec(),
        }
    }

    /// The SSRC of the stream the engine sends the browser for the host: read off the first RTP
    /// packet the browser opens while the host talks.
    async fn browser_stream_ssrc(&mut self) -> u32 {
        for _ in 0..10 {
            self.caller_sends(next_sequences(5), 5).await;
            let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
            let mut buffer = [0u8; 2048];
            while let Ok(Ok((length, _))) =
                tokio::time::timeout_at(deadline, self.browser.reflexive.recv_from(&mut buffer))
                    .await
            {
                let datagram = &buffer[..length];
                if !(128..=191).contains(&datagram[0]) || is_rtcp(datagram) {
                    continue;
                }
                let mut opened = Vec::new();
                if self.browser_leg.unprotect(datagram, &mut opened).is_ok() && opened.len() > 12 {
                    return u32::from_be_bytes([opened[8], opened[9], opened[10], opened[11]]);
                }
            }
        }
        panic!("the browser never received the host's stream");
    }

    /// Whether the browser opens, within `window`, an SRTCP datagram of the host's `report` as the
    /// relay re-originates it: the same compound under `sender`, the SSRC the stream is read by
    /// (RFC 3550 §6.4.1). The datagram on the wire is never the plaintext report.
    async fn browser_receives_rtcp(
        &mut self,
        report: &[u8],
        sender: u32,
        window: Duration,
    ) -> bool {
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
            if self.browser_leg.unprotect(datagram, &mut opened).is_ok()
                && opened.len() == report.len()
                && opened[..4] == report[..4]
                && sender_of(&opened) == sender
            {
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

    /// Whether the host's report reaches the browser under `sender`, trying again while the relay's
    /// keys land.
    async fn host_report_reaches_browser(&mut self, report: &[u8], sender: u32) -> bool {
        for _ in 0..20 {
            self.host_sends_rtcp(report).await;
            if self
                .browser_receives_rtcp(report, sender, Duration::from_millis(150))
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

    /// Whether the browser opens any RTCP the host's port was made to send within `window`.
    async fn browser_hears_no_rtcp_from_host(&mut self, window: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + window;
        let mut buffer = [0u8; 2048];
        while let Ok(Ok((length, _))) =
            tokio::time::timeout_at(deadline, self.browser.reflexive.recv_from(&mut buffer)).await
        {
            let mut opened = Vec::new();
            if is_rtcp(&buffer[..length])
                && self
                    .browser_leg
                    .unprotect(&buffer[..length], &mut opened)
                    .is_ok()
                && matches!(sender_of(&opened), HOST_REPORT_SSRC | STRANGER_REPORT_SSRC)
                    | (opened.len() == 8 && opened[1] == 201)
            {
                return false;
            }
        }
        true
    }

    /// The host's RTCP endpoint, and the flow the datapath has on it.
    fn host_rtcp_flow(&self) -> Option<FlowAction> {
        let endpoint = self
            .engine
            .calls
            .get(&self.caller_call)
            .and_then(|call| call.near.rtcp)
            .expect("the host keeps an RTCP endpoint");
        self.engine.datapath().flow_action(endpoint.id)
    }

    /// The flow on the RTCP port of each party of the two-party host: the caller's, then the callee's.
    fn two_party_rtcp_flows(&self) -> (Option<FlowAction>, Option<FlowAction>) {
        let call = self.engine.calls.get(&self.caller_call).expect("host call");
        let flow = |endpoint: Option<&Endpoint>| {
            endpoint.and_then(|endpoint| self.engine.datapath().flow_action(endpoint.id))
        };
        (
            flow(call.near.rtcp.as_ref()),
            flow(call.far.as_ref().and_then(|far| far.rtcp.as_ref())),
        )
    }

    /// Where the host's own RTCP port is, as a stranger would address a datagram from.
    fn host_rtcp_engine(&self) -> SocketAddr {
        self.caller_rtcp.as_ref().expect("port").engine
    }
}

/// Both parties' audio crosses the join, so the relay is live before RTCP is looked at.
async fn audio_both_ways(rig: &mut Rig) {
    // The host speaks first: a symmetric host's address is learned from its packets (RFC 4961), and
    // the browser's audio is sent where the host was heard.
    let mut dtls_records = 0;
    let mut heard_by_browser = false;
    for _ in 0..3 {
        rig.caller_sends(next_sequences(20), 20).await;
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
    let mut heard_by_caller = false;
    for _ in 0..3 {
        rig.browser_sends(next_sequences(20), 20).await;
        if rig.caller_hears_loud(Duration::from_millis(300)).await {
            heard_by_caller = true;
            break;
        }
    }
    assert!(heard_by_caller, "the browser's audio reaches the host");
}

async fn host_rtcp_crosses_the_join(keying: HostKeying, two_leg: bool) {
    let mut rig = separate_rtcp_rig(keying, two_leg).await;
    rig.join_ok().await;
    audio_both_ways(&mut rig).await;
    let stream = rig.browser_stream_ssrc().await;
    assert_ne!(stream, HOST_REPORT_SSRC);

    // RFC 3550 §7.1: the translator carries each side's reports to the other. The host's go to the
    // browser as SRTCP under the browser's own key and the SSRC the relay's stream is read by
    // (§6.4.1); the browser's to the host's RTCP port, never to its RTP port.
    let report = receiver_report(HOST_REPORT_SSRC);
    assert!(
        rig.host_report_reaches_browser(&report, stream).await,
        "the host's RTCP reaches the browser as SRTCP under the relay's SSRC"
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
    let wire = rig.sealed_for_host_port(&report);
    for _ in 0..5 {
        stranger
            .send_to(&wire, rig.host_rtcp_engine())
            .await
            .expect("stranger send");
    }
    assert!(
        !rig.browser_receives_rtcp(&report, stream, Duration::from_millis(400))
            .await,
        "a stranger's RTCP on the host's RTCP port is dropped"
    );

    if let Some(callee) = rig.callee_rtcp.as_ref() {
        // The released peer is nobody's: the host's reports, sent above, do not reach its RTCP port
        // (the kernel's own rule forwarded them there before the join).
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

#[test]
fn a_two_leg_sdes_host_with_separate_rtcp_ports_joins_and_its_rtcp_crosses_the_relay() {
    on_big_stack(host_rtcp_crosses_the_join(HostKeying::Sdes, true));
}

/// RFC 3550 §8, docs/security-and-nat.md §4: a `symmetric` host has an open gate, and RTCP never
/// latches a source of its own. It is admitted only from the IP the host's RTP has locked to, and
/// from nowhere before that: a stranger spraying the port beside the media is never sealed to the
/// browser.
#[test]
fn a_symmetric_hosts_rtcp_is_admitted_only_from_where_its_rtp_locked() {
    on_big_stack(async {
        let mut rig = shaped_rig(
            HostKeying::Plain,
            false,
            HostShape {
                separate_rtcp: true,
                symmetric: true,
                ..HostShape::default()
            },
        )
        .await;
        rig.join_ok().await;
        let (stranger, _) = bound_on(9).await;
        let spray = receiver_report(STRANGER_REPORT_SSRC);
        let report = receiver_report(HOST_REPORT_SSRC);
        // Nothing has locked: neither the stranger nor the host itself is relayed.
        for _ in 0..5 {
            stranger
                .send_to(&spray, rig.host_rtcp_engine())
                .await
                .expect("spray");
            rig.host_sends_rtcp(&report).await;
        }
        assert!(
            rig.browser_hears_no_rtcp_from_host(Duration::from_millis(400))
                .await,
            "RTCP before any RTP has locked is dropped"
        );
        // The host's RTP locks; the stranger is still dropped and the host's own is relayed.
        audio_both_ways(&mut rig).await;
        let stream = rig.browser_stream_ssrc().await;
        for _ in 0..5 {
            stranger
                .send_to(&spray, rig.host_rtcp_engine())
                .await
                .expect("spray");
        }
        assert!(
            !rig.browser_receives_rtcp(&spray, stream, Duration::from_millis(400))
                .await,
            "a stranger's RTCP beside the locked stream is dropped"
        );
        assert!(
            rig.host_report_reaches_browser(&report, stream).await,
            "the host's own RTCP is relayed once its RTP has locked"
        );
    });
}

/// RFC 4961: a NATed host signals an address it does not send from. Its RTCP port is where its own
/// RTCP comes from, not the private one it signalled, and the browser's RTCP is sent there, after an
/// unjoin and a second join as before them.
#[test]
fn a_natted_hosts_rtcp_port_is_where_its_rtcp_comes_from_not_where_it_signalled() {
    on_big_stack(async {
        let mut rig = shaped_rig(
            HostKeying::Plain,
            false,
            HostShape {
                separate_rtcp: true,
                symmetric: true,
                nat: true,
                ..HostShape::default()
            },
        )
        .await;
        rig.join_ok().await;
        audio_both_ways(&mut rig).await;
        let stream = rig.browser_stream_ssrc().await;
        let host = receiver_report(CALLER_SSRC);
        assert!(rig.host_report_reaches_browser(&host, stream).await);
        let browser = receiver_report(BROWSER_SSRC);
        assert!(
            rig.browser_report_reaches_host(&browser).await,
            "the browser's RTCP reaches the host's actual RTCP source"
        );
        // A second join of the same host: the port is learned again from its own RTCP.
        let ended = rig.engine.handle(CLIENT, unjoin_command()).await;
        assert!(matches!(ended, CmdResult::Ok { .. }), "{ended:?}");
        rig.replace_lender().await;
        rig.join_ok().await;
        audio_both_ways(&mut rig).await;
        let stream = rig.browser_stream_ssrc().await;
        assert!(rig.host_report_reaches_browser(&host, stream).await);
        assert!(
            rig.browser_report_reaches_host(&browser).await,
            "after a second join the browser's RTCP reaches the host's actual RTCP source"
        );
    });
}

/// A re-offer of a joined host that moves only its RTCP address is refused as an RTP move is: the
/// relay keeps aiming at the address the join was made with (RFC 3264 §8.3).
#[test]
fn a_host_reoffer_that_moves_only_its_rtcp_address_is_refused() {
    on_big_stack(async {
        let rig = separate_rtcp_rig(HostKeying::Plain, false).await;
        rig.join_ok().await;
        let own = rig.caller.local_addr().expect("address");
        let rtcp = rig.caller_rtcp.as_ref().expect("port").socket.local_addr();
        let rtcp = rtcp.expect("address");
        let same = format!("{}a=rtcp:{}\r\n", sdp_for(own, false), rtcp.port());
        let accepted = rig
            .engine
            .handle(CLIENT, reoffer_of(&rig.caller_call, same))
            .await;
        assert!(
            matches!(accepted, CmdResult::Ok { .. }),
            "a re-offer that restates both ports is taken: {accepted:?}"
        );
        let (elsewhere, elsewhere_address) = bound_on(9).await;
        let moved = format!(
            "{}a=rtcp:{}\r\n",
            sdp_for(own, false),
            elsewhere_address.port()
        );
        let result = rig
            .engine
            .handle(CLIENT, reoffer_of(&rig.caller_call, moved))
            .await;
        let CmdResult::Error { reason } = result else {
            panic!("expected a refusal, got {result:?}");
        };
        assert!(
            reason.starts_with("reoffer: join-leg-address-changed:"),
            "{reason}"
        );
        drop(elsewhere);
    });
}

fn reoffer_of(call_id: &str, sdp: String) -> Command {
    Command::Reoffer {
        call_id: call_id.into(),
        from_tag: CALLER_TAG.into(),
        sdp,
        profile: Default::default(),
    }
}

/// The host's description on hold the old way (`c=0.0.0.0`, RFC 3264 §8.4), its two ports named.
fn held_description(rig: &Rig) -> String {
    let own = rig.caller.local_addr().expect("address");
    let rtcp = rig
        .caller_rtcp
        .as_ref()
        .expect("port")
        .socket
        .local_addr()
        .expect("address");
    format!(
        "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\n\
         m=audio {} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=rtcp:{}\r\n",
        own.port(),
        rtcp.port()
    )
}

/// A hold names no place for the host's RTCP (`0.0.0.0`): the relay keeps sending its RTCP to the
/// last real address, and so does the `BYE` the end of the join sends.
#[test]
fn a_hold_in_the_join_never_aims_the_hosts_rtcp_or_its_bye_at_zero() {
    on_big_stack(async {
        let mut rig = separate_rtcp_rig(HostKeying::Plain, false).await;
        rig.join_ok().await;
        audio_both_ways(&mut rig).await;
        let held = held_description(&rig);
        let result = rig
            .engine
            .handle(CLIENT, reoffer_of(&rig.caller_call, held))
            .await;
        assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
        let report = receiver_report(BROWSER_SSRC);
        assert!(
            rig.browser_report_reaches_host(&report).await,
            "the browser's RTCP still reaches the host's RTCP port during its hold"
        );
        let port = rig.caller_rtcp.as_ref().expect("port");
        let _ = datagrams_within(&port.socket, Duration::from_millis(100)).await;
        let ended = rig.engine.handle(CLIENT, unjoin_command()).await;
        assert!(matches!(ended, CmdResult::Ok { .. }), "{ended:?}");
        let port = rig.caller_rtcp.as_ref().expect("port");
        let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        let mut buffer = [0u8; 2048];
        let mut goodbye = false;
        while let Ok(Ok((length, _))) =
            tokio::time::timeout_at(deadline, port.socket.recv_from(&mut buffer)).await
        {
            // RFC 3550 §6.1: the compound opens with an empty report, the BYE follows it.
            goodbye |= length >= 16 && buffer[9] == BYE;
        }
        assert!(
            goodbye,
            "the BYE for the relay's stream reaches the host's real RTCP port"
        );
    });
}

/// A hold taken before the join leaves the host's last real RTCP address to the relay, which sends
/// the browser's RTCP there before the host has sent any.
#[test]
fn a_hold_before_the_join_leaves_the_last_real_rtcp_address_to_the_relay() {
    on_big_stack(async {
        let mut rig = separate_rtcp_rig(HostKeying::Plain, false).await;
        let held = held_description(&rig);
        let result = rig
            .engine
            .handle(CLIENT, reoffer_of(&rig.caller_call, held))
            .await;
        assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
        rig.join_ok().await;
        let report = receiver_report(BROWSER_SSRC);
        assert!(
            rig.browser_report_reaches_host(&report).await,
            "the relay aims the browser's RTCP at the last real address"
        );
    });
}

/// A failed commit puts a two-party host back as the join found it, its RTCP relayed between the
/// parties again, both ways (the kernel's own rules, reinstalled), and the same join then goes through.
#[test]
fn a_failed_join_gives_a_two_party_host_its_rtcp_relay_back_both_ways() {
    on_big_stack(async {
        let mut rig = separate_rtcp_rig(HostKeying::Plain, true).await;
        let before = rig.two_party_rtcp_flows();
        assert!(before.0.is_some() && before.1.is_some(), "{before:?}");
        assert_two_party_rtcp_relayed(&mut rig).await;
        rig.engine
            .join_retarget_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let result = rig.engine.handle(CLIENT, join_command()).await;
        assert!(
            matches!(&result, CmdResult::Error { reason } if reason.contains("injected")),
            "{result:?}"
        );
        assert_eq!(
            rig.two_party_rtcp_flows(),
            before,
            "both RTCP ports are routed as the join found them"
        );
        assert_two_party_rtcp_relayed(&mut rig).await;
        rig.join_ok().await;
    });
}

/// A two-leg SDES host is a bridge between two actors: a failed join cannot rebuild it (its bridge
/// flows are gone), so the failure says so, names the host to delete, and no RTCP crosses it any more.
/// A control before the join shows RTCP does cross it in the callee-to-host direction, so the zero
/// after is meaningful there; the host's own SRTCP does not cross this rig before the join either, so
/// the error text is the carrier for that direction.
#[test]
fn a_failed_join_stops_a_bridged_two_leg_sdes_host_and_names_it() {
    on_big_stack(async {
        let mut rig = separate_rtcp_rig(HostKeying::Sdes, true).await;
        let callee = rig.callee_rtcp.take().expect("callee RTCP port");
        let toward_host = receiver_report(BROWSER_SSRC);
        // Positive control: before the join the callee's RTCP reaches the host's RTCP port (the
        // host's own SRTCP does not cross in this rig whichever way it is sent, so that direction
        // carries no control and only the callee's is asserted after).
        let mut crossed = false;
        for _ in 0..10 {
            callee
                .socket
                .send_to(&toward_host, callee.engine)
                .await
                .expect("send");
            let port = rig.caller_rtcp.as_ref().expect("port");
            if datagrams_within(&port.socket, Duration::from_millis(100)).await > 0 {
                crossed = true;
                break;
            }
        }
        assert!(
            crossed,
            "the callee's RTCP reaches the host before the join"
        );
        rig.engine
            .join_retarget_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let result = rig.engine.handle(CLIENT, join_command()).await;
        let CmdResult::Error { reason } = result else {
            panic!("expected a failure, got {result:?}");
        };
        assert!(
            reason.contains("injected")
                && reason.contains(&format!(
                    "the host call's media path is stopped, delete call {CALLER_CALL}"
                )),
            "{reason}"
        );
        // Nothing crosses the stopped host any more, in either direction.
        for _ in 0..5 {
            callee
                .socket
                .send_to(&toward_host, callee.engine)
                .await
                .expect("send");
        }
        let port = rig.caller_rtcp.as_ref().expect("port");
        assert_eq!(
            datagrams_within(&port.socket, Duration::from_millis(300)).await,
            0,
            "a stopped host relays no RTCP to the host"
        );
        let report = receiver_report(HOST_REPORT_SSRC);
        for _ in 0..5 {
            let wire = rig.sealed_for_host_port(&report);
            let port = rig.caller_rtcp.as_ref().expect("port");
            port.socket.send_to(&wire, port.engine).await.expect("send");
        }
        assert_eq!(
            datagrams_within(&callee.socket, Duration::from_millis(300)).await,
            0,
            "and none to the callee"
        );
    });
}

/// The same when the failure is the redirect of the host's RTCP port itself.
#[test]
fn a_failed_redirect_of_the_hosts_rtcp_port_gives_the_host_its_rtcp_back() {
    on_big_stack(async {
        for two_leg in [true, false] {
            let mut rig = separate_rtcp_rig(HostKeying::Plain, two_leg).await;
            rig.engine.join_pause.fail_host_rtcp_redirect();
            let result = rig.engine.handle(CLIENT, join_command()).await;
            assert!(
                matches!(&result, CmdResult::Error { reason } if reason.contains("internal")),
                "{result:?}"
            );
            if two_leg {
                assert_two_party_rtcp_relayed(&mut rig).await;
            }
            rig.join_ok().await;
            audio_both_ways(&mut rig).await;
        }
    });
}

/// A call that ends in the window before the join is recorded puts the surviving two-party host back
/// with its RTCP relayed again.
#[test]
fn a_lender_gone_before_the_join_is_recorded_gives_the_host_its_rtcp_back() {
    on_big_stack(async {
        let mut rig = separate_rtcp_rig(HostKeying::Plain, true).await;
        let joined = join_at(&rig, JoinPoint::BeforeRecord, async {
            rig.engine.calls.remove(BROWSER_CALL);
        })
        .await;
        assert!(matches!(joined, CmdResult::Error { .. }), "{joined:?}");
        assert_two_party_rtcp_relayed(&mut rig).await;
    });
}

/// The restored two-party call relays the host's RTCP to the callee's RTCP port and the callee's to
/// the host's.
async fn assert_two_party_rtcp_relayed(rig: &mut Rig) {
    let report = receiver_report(HOST_REPORT_SSRC);
    let host_to = rig.host_rtcp_engine();
    let callee_engine = rig.callee_rtcp.as_ref().expect("callee RTCP port").engine;
    let mut relayed = false;
    for _ in 0..10 {
        rig.caller_rtcp
            .as_ref()
            .expect("port")
            .socket
            .send_to(&report, host_to)
            .await
            .expect("send");
        if datagrams_within(
            &rig.callee_rtcp.as_ref().expect("callee port").socket,
            Duration::from_millis(100),
        )
        .await
            > 0
        {
            relayed = true;
            break;
        }
    }
    assert!(
        relayed,
        "the host's RTCP reaches the callee's RTCP port again"
    );
    let report = receiver_report(BROWSER_SSRC);
    let mut back = false;
    for _ in 0..10 {
        rig.callee_rtcp
            .as_ref()
            .expect("callee port")
            .socket
            .send_to(&report, callee_engine)
            .await
            .expect("send");
        if datagrams_within(
            &rig.caller_rtcp.as_ref().expect("port").socket,
            Duration::from_millis(100),
        )
        .await
            > 0
        {
            back = true;
            break;
        }
    }
    assert!(back, "and the callee's reaches the host's RTCP port");
}

/// Ending the join parks the host's RTCP port (`Drop`, as a seat does): never a `Redirect` to the
/// relay that is gone. A second join takes it again, and the host's RTCP is carried once more.
#[test]
fn unjoining_a_host_parks_its_rtcp_port_and_a_second_join_carries_it_again() {
    on_big_stack(async {
        let mut rig = separate_rtcp_rig(HostKeying::Plain, false).await;
        assert_ne!(rig.host_rtcp_flow(), Some(FlowAction::Redirect));
        rig.join_ok().await;
        assert_eq!(
            rig.host_rtcp_flow(),
            Some(FlowAction::Redirect),
            "the relay's actor owns the port while joined"
        );
        audio_both_ways(&mut rig).await;
        let report = receiver_report(HOST_REPORT_SSRC);
        let stream = rig.browser_stream_ssrc().await;
        assert!(rig.host_report_reaches_browser(&report, stream).await);
        let ended = rig.engine.handle(CLIENT, unjoin_command()).await;
        assert!(matches!(ended, CmdResult::Ok { .. }), "{ended:?}");
        assert_eq!(
            rig.host_rtcp_flow(),
            Some(FlowAction::Drop),
            "the port is parked, not left routed to the actor that is gone"
        );
        let _ = datagrams_within(&rig.browser.reflexive, Duration::from_millis(200)).await;
        let report = receiver_report(STRANGER_REPORT_SSRC);
        for _ in 0..5 {
            rig.host_sends_rtcp(&report).await;
        }
        assert!(
            !rig.browser_receives_rtcp(&report, stream, Duration::from_millis(400))
                .await,
            "an unjoined host's RTCP no longer reaches the browser"
        );
        rig.replace_lender().await;
        rig.join_ok().await;
        audio_both_ways(&mut rig).await;
        let report = receiver_report(HOST_REPORT_SSRC);
        let stream = rig.browser_stream_ssrc().await;
        assert!(
            rig.host_report_reaches_browser(&report, stream).await,
            "a second join carries the host's RTCP again"
        );
    });
}

/// An SDES host unjoined and joined again: its SRTCP still opens under the key it holds, and what the
/// engine sends it still opens, so no SRTCP index was used twice (RFC 3711 §3.3.2: the replay window
/// of the host's own context would refuse a repeat).
#[test]
fn an_sdes_host_rejoined_still_opens_srtcp_both_ways_without_index_reuse() {
    on_big_stack(async {
        let mut rig = separate_rtcp_rig(HostKeying::Sdes, false).await;
        rig.join_ok().await;
        audio_both_ways(&mut rig).await;
        let stream = rig.browser_stream_ssrc().await;
        let host = receiver_report(HOST_REPORT_SSRC);
        let browser = receiver_report(BROWSER_SSRC);
        assert!(rig.host_report_reaches_browser(&host, stream).await);
        assert!(rig.browser_report_reaches_host(&browser).await);
        let ended = rig.engine.handle(CLIENT, unjoin_command()).await;
        assert!(matches!(ended, CmdResult::Ok { .. }), "{ended:?}");
        rig.replace_lender().await;
        rig.join_ok().await;
        audio_both_ways(&mut rig).await;
        let stream = rig.browser_stream_ssrc().await;
        assert!(
            rig.host_report_reaches_browser(&host, stream).await,
            "the host's SRTCP still opens at the relay and the browser opens what it sends on"
        );
        assert!(
            rig.browser_report_reaches_host(&browser).await,
            "the host still opens the SRTCP the engine seals for it"
        );
    });
}

/// RFC 5764 / RFC 8842: a DTLS-SRTP host keeps one association with RTCP multiplexed on it, so one
/// found with a separate RTCP port (no leg is answered so) is refused by name, and the lender is
/// refused `rtcp-not-muxed` as before. The states are put on the calls by hand.
#[test]
fn a_dtls_host_with_a_separate_rtcp_port_is_refused_by_name() {
    on_big_stack(async {
        let rig = separate_rtcp_rig(HostKeying::Plain, false).await;
        let separate = rig
            .engine
            .calls
            .get(CALLER_CALL)
            .and_then(|call| call.near.rtcp)
            .expect("the host keeps a separate RTCP port");
        // A DTLS host of its own, on a call of its own, found with that port.
        let (_host_browser, _leg, _media, _answer, _fingerprint) =
            super::join_leg::dtls_browser(&rig.engine, "dtls-host", "dtls-host-tag").await;
        rig.engine
            .calls
            .get_mut("dtls-host")
            .expect("dtls host call")
            .near
            .rtcp = Some(separate);
        let result = rig
            .engine
            .handle(
                CLIENT,
                Command::JoinLeg {
                    call_id: "dtls-host".into(),
                    from_tag: "dtls-host-tag".into(),
                    leg: siphon_rtp_proto::JoinedLeg {
                        call_id: BROWSER_CALL.into(),
                        from_tag: super::join_leg::BROWSER_TAG.into(),
                    },
                },
            )
            .await;
        let CmdResult::Error { reason } = result else {
            panic!("expected a refusal, got {result:?}");
        };
        assert!(
            reason.starts_with("join_leg: join-leg-dtls-rtcp-not-muxed:"),
            "{reason}"
        );
        assert!(rig.engine.joins.is_empty());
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

/// RFC 5761 §4, RFC 7983: the host's RTCP port carries RTCP only. An RTP-shaped datagram sent to it
/// from the host's own address is dropped, never sealed as SRTP under the browser's key with a
/// source-chosen SSRC, payload type and payload (which would step round the RTP latch and every tap).
#[test]
fn rtp_sent_to_the_hosts_rtcp_port_never_reaches_the_browser() {
    on_big_stack(async {
        for keying in [HostKeying::Plain, HostKeying::Sdes] {
            let mut rig = separate_rtcp_rig(keying, false).await;
            rig.join_ok().await;
            audio_both_ways(&mut rig).await;
            let smuggled = 0x0DEA_D001;
            let port = rig.caller_rtcp.as_ref().expect("port");
            for sequence in 0..10u16 {
                let packet = ulaw_rtp_packet(sequence, smuggled, 0x20);
                let wire = match rig.caller_leg.as_mut() {
                    Some(leg) => {
                        let mut sealed = Vec::new();
                        leg.protect(&packet, &mut sealed).expect("seal");
                        sealed
                    }
                    None => packet,
                };
                port.socket.send_to(&wire, port.engine).await.expect("send");
            }
            let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
            let mut buffer = [0u8; 2048];
            while let Ok(Ok((length, _))) =
                tokio::time::timeout_at(deadline, rig.browser.reflexive.recv_from(&mut buffer))
                    .await
            {
                let mut opened = Vec::new();
                if !is_rtcp(&buffer[..length])
                    && rig
                        .browser_leg
                        .unprotect(&buffer[..length], &mut opened)
                        .is_ok()
                    && opened.len() >= 12
                {
                    let ssrc = u32::from_be_bytes([opened[8], opened[9], opened[10], opened[11]]);
                    assert_ne!(
                        ssrc, smuggled,
                        "RTP on the RTCP port was sealed to the browser"
                    );
                }
            }
        }
    });
}

/// Where the browser's report lands: the index of the socket that receives it, trying again while the
/// relay's keys land. Every socket is drained first and after, so one report is counted once.
async fn browser_report_lands_on(rig: &mut Rig, sockets: &[&UdpSocket]) -> Option<usize> {
    let report = receiver_report(BROWSER_SSRC);
    for _ in 0..20 {
        rig.browser_sends_rtcp(&report).await;
        for (index, socket) in sockets.iter().enumerate() {
            let mut buffer = [0u8; 2048];
            if let Ok(Ok(_)) =
                tokio::time::timeout(Duration::from_millis(100), socket.recv_from(&mut buffer))
                    .await
            {
                for other in sockets {
                    let _ = datagrams_within(other, Duration::from_millis(100)).await;
                }
                return Some(index);
            }
        }
    }
    None
}

/// RFC 4961, RFC 3550 §6.4.1: a symmetric host's RTCP port is learned once, from an RTCP datagram
/// whose first report carries the SSRC the host's RTP latched on. Another port on the same IP with
/// another SSRC teaches nothing, a matching one is followed, and a second source moves nothing.
#[test]
fn a_symmetric_hosts_rtcp_port_is_learned_once_and_only_on_its_own_ssrc() {
    on_big_stack(async {
        let mut rig = shaped_rig(
            HostKeying::Plain,
            false,
            HostShape {
                separate_rtcp: true,
                symmetric: true,
                ..HostShape::default()
            },
        )
        .await;
        rig.join_ok().await;
        audio_both_ways(&mut rig).await;
        let (second, _) = bound_on(5).await;
        let (third, _) = bound_on(5).await;
        let engine = rig.host_rtcp_engine();
        let signalled = rig.caller_rtcp.take().expect("port");
        // Another SSRC from another port of the host's IP: nothing is learned from it.
        second
            .send_to(&receiver_report(STRANGER_REPORT_SSRC), engine)
            .await
            .expect("send");
        assert_eq!(
            browser_report_lands_on(&mut rig, &[&signalled.socket, &second]).await,
            Some(0),
            "the signalled port still gets the browser's RTCP"
        );
        // The SSRC the host's RTP latched on: followed.
        second
            .send_to(&receiver_report(CALLER_SSRC), engine)
            .await
            .expect("send");
        assert_eq!(
            browser_report_lands_on(&mut rig, &[&signalled.socket, &second, &third]).await,
            Some(1),
            "the browser's RTCP follows the port the host's own RTCP came from"
        );
        // A third port, same SSRC and IP, after the latch: nothing moves.
        third
            .send_to(&receiver_report(CALLER_SSRC), engine)
            .await
            .expect("send");
        assert_eq!(
            browser_report_lands_on(&mut rig, &[&signalled.socket, &second, &third]).await,
            Some(1),
            "a later source does not take the port"
        );
    });
}

/// An `asymmetric` host learns nothing: its RTCP, and the `BYE` the end of the join sends, stay on
/// the port it signalled, whatever another port of its IP sends (RFC 4961 is what the flag turns off).
#[test]
fn an_asymmetric_hosts_rtcp_and_bye_stay_on_its_signalled_port() {
    on_big_stack(async {
        let mut rig = shaped_rig(
            HostKeying::Plain,
            false,
            HostShape {
                separate_rtcp: true,
                asymmetric: true,
                ..HostShape::default()
            },
        )
        .await;
        rig.join_ok().await;
        audio_both_ways(&mut rig).await;
        let (second, _) = bound_on(5).await;
        second
            .send_to(&receiver_report(CALLER_SSRC), rig.host_rtcp_engine())
            .await
            .expect("send");
        let signalled = rig.caller_rtcp.take().expect("port");
        assert_eq!(
            browser_report_lands_on(&mut rig, &[&signalled.socket, &second]).await,
            Some(0),
            "the browser's RTCP stays on the signalled port"
        );
        let ended = rig.engine.handle(CLIENT, unjoin_command()).await;
        assert!(matches!(ended, CmdResult::Ok { .. }), "{ended:?}");
        let mut buffer = [0u8; 2048];
        let mut goodbye = false;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        while let Ok(Ok((length, _))) =
            tokio::time::timeout_at(deadline, signalled.socket.recv_from(&mut buffer)).await
        {
            goodbye |= length >= 16 && buffer[9] == BYE;
        }
        assert!(goodbye, "the BYE goes to the signalled RTCP port");
        assert_eq!(
            datagrams_within(&second, Duration::from_millis(200)).await,
            0,
            "nothing is sent to the port that merely spoke"
        );
    });
}

/// A host that drops its separate RTCP port for `a=rtcp-mux` moves its RTCP address onto the RTP
/// port: the relay keeps sending to the old one, so the re-offer is refused like any address move.
#[test]
fn a_host_reoffer_that_switches_to_rtcp_mux_is_refused() {
    on_big_stack(async {
        let rig = separate_rtcp_rig(HostKeying::Plain, false).await;
        rig.join_ok().await;
        let own = rig.caller.local_addr().expect("address");
        let result = rig
            .engine
            .handle(CLIENT, reoffer_of(&rig.caller_call, sdp_for(own, true)))
            .await;
        let CmdResult::Error { reason } = result else {
            panic!("expected a refusal, got {result:?}");
        };
        assert!(
            reason.starts_with("reoffer: join-leg-address-changed:"),
            "{reason}"
        );
    });
}

/// A forged report from another port of the host's IP is not the host's: before the port is learned
/// it needs the SSRC the host's RTP latched on, and after it only the learned port is heard, so a
/// sender report or receiver report of a forger never reaches the browser under the relay's SSRC.
#[test]
fn a_forged_report_from_another_port_of_the_hosts_ip_never_reaches_the_browser() {
    on_big_stack(async {
        let mut rig = shaped_rig(
            HostKeying::Plain,
            false,
            HostShape {
                separate_rtcp: true,
                symmetric: true,
                ..HostShape::default()
            },
        )
        .await;
        rig.join_ok().await;
        audio_both_ways(&mut rig).await;
        let stream = rig.browser_stream_ssrc().await;
        let (forger, _) = bound_on(5).await;
        let engine = rig.host_rtcp_engine();
        let forged = receiver_report(STRANGER_REPORT_SSRC);
        for _ in 0..5 {
            forger.send_to(&forged, engine).await.expect("send");
        }
        assert!(
            !rig.browser_receives_rtcp(&forged, stream, Duration::from_millis(400))
                .await,
            "before the port is learned, another SSRC from another port is dropped"
        );
        let own = receiver_report(HOST_REPORT_SSRC);
        assert!(rig.host_report_reaches_browser(&own, stream).await);
        // What the retries left queued is not what the forger sends.
        let _ = datagrams_within(&rig.browser.reflexive, Duration::from_millis(300)).await;
        for _ in 0..5 {
            forger
                .send_to(&receiver_report(CALLER_SSRC), engine)
                .await
                .expect("send");
            forger.send_to(&forged, engine).await.expect("send");
        }
        assert!(
            !rig.browser_receives_rtcp(&own, stream, Duration::from_millis(400))
                .await,
            "after it, another port is dropped even with the right SSRC"
        );
    });
}
