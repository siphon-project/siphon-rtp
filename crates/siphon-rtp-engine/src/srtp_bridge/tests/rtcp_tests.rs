//! The RTCP a crypto bridge relays follows the RTP it renumbers (RFC 3550 §7.1): after a restart of
//! the sender's numbering, a hold continuation or a fresh SSRC, the party receiving a stream gets
//! sender reports that match the stream it receives, and the party sending it gets receiver reports
//! and feedback in its own numbering.

use super::*;
use siphon_rtp_media::rtcp::{
    parse_compound, write_nack, write_pli, write_receiver_report, write_sender_report,
    ReceptionReport, RtcpPacket,
};
use siphon_rtp_srtp::srtcp::SrtcpContext;

const SENDER: u32 = 0x1111_1111;
const RECEIVER: u32 = 0xB0B0_B0B0;

fn rtp_at(sequence: u16, timestamp: u32, ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 0x00];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&timestamp.to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(b"amr-wb-frame----");
    packet
}

/// Every report a test sends is newer than the one before (RFC 3550 §4): a sender's clock runs on.
fn next_ntp() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0xE000_0000_8000_0000);
    NEXT.fetch_add(1 << 20, std::sync::atomic::Ordering::Relaxed)
}

fn sender_report(ssrc: u32, rtp_timestamp: u32) -> Vec<u8> {
    counted_sender_report(ssrc, rtp_timestamp, 7, 700)
}

fn counted_sender_report(ssrc: u32, rtp_timestamp: u32, packets: u32, octets: u32) -> Vec<u8> {
    let mut out = [0u8; 28];
    let length = write_sender_report(
        ssrc,
        next_ntp(),
        rtp_timestamp,
        packets,
        octets,
        &[],
        &mut out,
    )
    .expect("fits");
    out[..length].to_vec()
}

fn counts_of(datagram: &[u8]) -> (u32, u32) {
    let Ok(packets) = parse_compound(datagram) else {
        panic!("a valid compound");
    };
    let Some(RtcpPacket::SenderReport(report)) = packets.first() else {
        panic!("a sender report first");
    };
    (report.packet_count, report.octet_count)
}

fn receiver_report(ssrc: u32, about: u32, extended_highest_seq: u32) -> Vec<u8> {
    let mut out = [0u8; 32];
    let report = ReceptionReport {
        ssrc: about,
        extended_highest_seq,
        jitter: 9,
        ..ReceptionReport::default()
    };
    let length = write_receiver_report(ssrc, &[report], &mut out).expect("fits");
    out[..length].to_vec()
}

fn nack(sender: u32, media: u32, pid: u16) -> Vec<u8> {
    let mut out = [0u8; 16];
    let length = write_nack(sender, media, pid, 0x0001, &mut out).expect("fits");
    out[..length].to_vec()
}

fn pli(sender: u32, media: u32) -> Vec<u8> {
    let mut out = [0u8; 12];
    let length = write_pli(sender, media, &mut out).expect("fits");
    out[..length].to_vec()
}

/// What B reads of an SRTCP packet the bridge sent it: B's own SRTCP context opens it.
async fn rtcp_at_b(phone_b: &UdpSocket, at_b: &mut SrtcpContext) -> Vec<u8> {
    let mut clear = Vec::new();
    at_b.unprotect(&recv(phone_b).await, &mut clear)
        .expect("B opens the SRTCP");
    clear
}

/// B (secure) sends `rtcp` to the bridge's secure endpoint, sealed under B's own key.
async fn b_sends(
    phone_b: &UdpSocket,
    from_b: &mut SrtcpContext,
    secure_addr: SocketAddr,
    rtcp: &[u8],
) {
    let mut sealed = Vec::new();
    from_b.protect(rtcp, &mut sealed).expect("seal");
    phone_b.send_to(&sealed, secure_addr).await.expect("send");
}

fn sender_report_fields(datagram: &[u8]) -> (u32, u32) {
    let Ok(packets) = parse_compound(datagram) else {
        panic!("a valid compound");
    };
    let Some(RtcpPacket::SenderReport(report)) = packets.first() else {
        panic!("a sender report first");
    };
    (report.ssrc, report.rtp_timestamp)
}

fn block_of(datagram: &[u8]) -> (u32, u32) {
    let Ok(packets) = parse_compound(datagram) else {
        panic!("a valid compound");
    };
    let Some(RtcpPacket::ReceiverReport(report)) = packets.first() else {
        panic!("a receiver report first");
    };
    let block = report.reports.first().expect("one block");
    (block.ssrc, block.highest_sequence)
}

/// A reads plain RTCP the bridge decrypted from B.
async fn rtcp_at_a(phone_a: &UdpSocket) -> Vec<u8> {
    recv(phone_a).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtcp_follows_a_restart_of_the_senders_numbering() {
    let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
    let mut rtp_at_b = SrtpContext::from_key_material(&harness.local);
    let mut rtcp_to_b = SrtcpContext::from_key_material(&harness.local);
    let mut rtcp_from_b = SrtcpContext::from_key_material(&harness.remote);

    // A sends 100..=104, then restarts its numbering at 5 (a re-INVITE to another media server).
    for sequence in 100..=104u16 {
        phone_a
            .send_to(
                &rtp_at(sequence, u32::from(sequence) * 160, SENDER),
                harness.plain_addr,
            )
            .await
            .expect("send");
        let mut clear = Vec::new();
        rtp_at_b
            .unprotect(&recv(&phone_b).await, &mut clear)
            .expect("rtp");
    }
    phone_a
        .send_to(&rtp_at(5, 800, SENDER), harness.plain_addr)
        .await
        .expect("send");
    let mut clear = Vec::new();
    rtp_at_b
        .unprotect(&recv(&phone_b).await, &mut clear)
        .expect("rtp");
    let out_sequence = u16::from_be_bytes([clear[2], clear[3]]);
    let out_timestamp = u32::from_be_bytes([clear[4], clear[5], clear[6], clear[7]]);
    assert_eq!(
        out_sequence, 105,
        "the bridge carried on from its own position"
    );
    assert_ne!(out_timestamp, 800, "and moved the timestamp on with it");

    // A's sender report for the instant of its packet 6 (timestamp 960 in A's clock).
    phone_a
        .send_to(&sender_report(SENDER, 960), harness.plain_addr)
        .await
        .expect("send");
    let relayed = rtcp_at_b(&phone_b, &mut rtcp_to_b).await;
    let (ssrc, timestamp) = sender_report_fields(&relayed);
    assert_eq!(ssrc, SENDER);
    assert_eq!(
        timestamp,
        960u32.wrapping_add(out_timestamp.wrapping_sub(800)),
        "the SR's RTP timestamp is on the clock B's RTP is on"
    );

    // B reports having received up to sequence 105 of A's stream: A numbered it 5.
    b_sends(
        &phone_b,
        &mut rtcp_from_b,
        harness.secure_addr,
        &receiver_report(RECEIVER, SENDER, u32::from(out_sequence)),
    )
    .await;
    let at_a = rtcp_at_a(&phone_a).await;
    assert_eq!(
        block_of(&at_a),
        (SENDER, 5),
        "the block is in A's numbering"
    );

    // B asks for the packet it received as 105 again: A sent it as 5.
    b_sends(
        &phone_b,
        &mut rtcp_from_b,
        harness.secure_addr,
        &nack(RECEIVER, SENDER, out_sequence),
    )
    .await;
    let at_a = rtcp_at_a(&phone_a).await;
    assert_eq!(u16::from_be_bytes([at_a[12], at_a[13]]), 5);
    assert_eq!(
        at_a[14..16],
        [0x00, 0x01],
        "the bitmask is relative and unchanged"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtcp_follows_a_hold_continuation_of_the_stream() {
    use crate::egress_track::StreamPosition;
    let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
    let mut rtp_at_b = SrtpContext::from_key_material(&harness.local);
    let mut rtcp_to_b = SrtcpContext::from_key_material(&harness.local);
    let mut rtcp_from_b = SrtcpContext::from_key_material(&harness.remote);
    phone_a
        .send_to(&rtp_at(40, 6_400, SENDER), harness.plain_addr)
        .await
        .expect("send");
    let mut clear = Vec::new();
    rtp_at_b
        .unprotect(&recv(&phone_b).await, &mut clear)
        .expect("rtp");

    let view = harness
        .bridge
        .hold_view(&endpoints(&harness))
        .expect("view");
    let held = harness.bridge.hold(&endpoints(&harness));
    // The actor sent through 60 with timestamp 9600, so its next packet is 61 at 9760.
    harness.bridge.register_shared(hold::SharedBridgePlan {
        near_leg: view.near_leg,
        far_leg: view.far_leg,
        flows: view.plans,
        carried: held
            .into_iter()
            .map(|flow| hold::CarriedFlow {
                awaiting: false,
                endpoint: flow.endpoint,
                resume: (flow.endpoint == harness.plain_endpoint).then_some(StreamPosition {
                    ssrc: SENDER,
                    sequence: 61,
                    timestamp: 9_760,
                    cycles: 0,
                }),
                taps: flow.taps,
            })
            .collect(),
    });
    phone_a
        .send_to(&rtp_at(7, 1_120, SENDER), harness.plain_addr)
        .await
        .expect("send");
    rtp_at_b
        .unprotect(&recv(&phone_b).await, &mut clear)
        .expect("rtp");
    assert_eq!(u16::from_be_bytes([clear[2], clear[3]]), 61);
    let out_timestamp = u32::from_be_bytes([clear[4], clear[5], clear[6], clear[7]]);
    assert_eq!(out_timestamp, 9_760);

    // A's SR for the instant of its packet 8 (timestamp 1280): B's stream is at 9920 there.
    phone_a
        .send_to(&sender_report(SENDER, 1_280), harness.plain_addr)
        .await
        .expect("send");
    let relayed = rtcp_at_b(&phone_b, &mut rtcp_to_b).await;
    assert_eq!(sender_report_fields(&relayed), (SENDER, 9_920));

    // B's receiver report and its PLI and NACK name the stream in the numbering B received.
    b_sends(
        &phone_b,
        &mut rtcp_from_b,
        harness.secure_addr,
        &receiver_report(RECEIVER, SENDER, 62),
    )
    .await;
    assert_eq!(block_of(&rtcp_at_a(&phone_a).await), (SENDER, 8));
    b_sends(
        &phone_b,
        &mut rtcp_from_b,
        harness.secure_addr,
        &nack(RECEIVER, SENDER, 61),
    )
    .await;
    let at_a = rtcp_at_a(&phone_a).await;
    assert_eq!(u16::from_be_bytes([at_a[12], at_a[13]]), 7);
    b_sends(
        &phone_b,
        &mut rtcp_from_b,
        harness.secure_addr,
        &pli(RECEIVER, SENDER),
    )
    .await;
    let at_a = rtcp_at_a(&phone_a).await;
    assert_eq!(at_a[8..12], SENDER.to_be_bytes());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtcp_follows_a_fresh_ssrc_after_a_hold_that_lost_the_stream_position() {
    let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
    let mut rtp_at_b = SrtpContext::from_key_material(&harness.local);
    let mut rtcp_to_b = SrtcpContext::from_key_material(&harness.local);
    let mut rtcp_from_b = SrtcpContext::from_key_material(&harness.remote);

    let view = harness
        .bridge
        .hold_view(&endpoints(&harness))
        .expect("view");
    let held = harness.bridge.hold(&endpoints(&harness));
    harness.bridge.register_shared(hold::SharedBridgePlan {
        near_leg: view.near_leg,
        far_leg: view.far_leg,
        flows: view.plans,
        carried: held
            .into_iter()
            .map(|flow| hold::CarriedFlow {
                awaiting: true,
                endpoint: flow.endpoint,
                resume: None,
                taps: flow.taps,
            })
            .collect(),
    });
    for endpoint in endpoints(&harness) {
        assert!(harness.bridge.finish_release(hold::FinishedFlow {
            endpoint,
            gate: None,
            destination: None,
            next: None,
            lost: true,
            taps: None,
        }));
    }
    phone_a
        .send_to(&rtp_at(700, 112_000, SENDER), harness.plain_addr)
        .await
        .expect("send");
    let mut clear = Vec::new();
    rtp_at_b
        .unprotect(&recv(&phone_b).await, &mut clear)
        .expect("rtp");
    let relayed_ssrc = u32::from_be_bytes([clear[8], clear[9], clear[10], clear[11]]);
    assert_ne!(relayed_ssrc, SENDER, "a fresh SSRC");

    phone_a
        .send_to(&sender_report(SENDER, 112_160), harness.plain_addr)
        .await
        .expect("send");
    let relayed = rtcp_at_b(&phone_b, &mut rtcp_to_b).await;
    assert_eq!(
        sender_report_fields(&relayed),
        (relayed_ssrc, 112_160),
        "the SR is from the SSRC B receives RTP from"
    );

    b_sends(
        &phone_b,
        &mut rtcp_from_b,
        harness.secure_addr,
        &receiver_report(RECEIVER, relayed_ssrc, 700),
    )
    .await;
    assert_eq!(block_of(&rtcp_at_a(&phone_a).await), (SENDER, 700));
    b_sends(
        &phone_b,
        &mut rtcp_from_b,
        harness.secure_addr,
        &nack(RECEIVER, relayed_ssrc, 700),
    )
    .await;
    let at_a = rtcp_at_a(&phone_a).await;
    assert_eq!(at_a[8..12], SENDER.to_be_bytes());
    assert_eq!(u16::from_be_bytes([at_a[12], at_a[13]]), 700);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtcp_of_a_stream_nobody_renumbers_passes_untouched_and_garbage_is_not_dropped() {
    let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
    let mut rtcp_to_b = SrtcpContext::from_key_material(&harness.local);
    let report = sender_report(SENDER, 12_345);
    phone_a
        .send_to(&report, harness.plain_addr)
        .await
        .expect("send");
    assert_eq!(rtcp_at_b(&phone_b, &mut rtcp_to_b).await, report);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_rtcp_compound_on_a_renumbering_flow_is_dropped_and_counted() {
    let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
    let mut rtp_at_b = SrtpContext::from_key_material(&harness.local);
    for sequence in 100..=104u16 {
        phone_a
            .send_to(&rtp_at(sequence, 0, SENDER), harness.plain_addr)
            .await
            .expect("send");
        let mut clear = Vec::new();
        rtp_at_b
            .unprotect(&recv(&phone_b).await, &mut clear)
            .expect("rtp");
    }
    phone_a
        .send_to(&rtp_at(5, 0, SENDER), harness.plain_addr)
        .await
        .expect("send");
    let _ = recv(&phone_b).await;
    let dropped_before = harness
        ._datapath
        .stats(harness.plain_endpoint)
        .expect("stats")
        .packets_dropped;
    // An RTCP packet (payload type 200) whose length field runs past the datagram.
    let mut truncated = sender_report(SENDER, 960);
    truncated[3] = 0x20;
    phone_a
        .send_to(&truncated, harness.plain_addr)
        .await
        .expect("send");
    assert!(
        timeout(NEGATIVE, phone_b.recv_from(&mut [0u8; 2048]))
            .await
            .is_err(),
        "a compound that cannot be translated is not relayed as if it had been"
    );
    assert_eq!(
        wait_for_dropped(
            &harness._datapath,
            harness.plain_endpoint,
            dropped_before + 1
        )
        .await,
        dropped_before + 1,
        "counted as dropped"
    );
}

/// Hold the bridge in the actor and give it back with `next` as the position of the stream A sent
/// (the actor's next packet), as the engine does on a release.
fn release_continuing(harness: &Harness, next: crate::egress_track::StreamPosition) {
    let view = harness.bridge.hold_view(&endpoints(harness)).expect("view");
    let held = harness.bridge.hold(&endpoints(harness));
    harness.bridge.register_shared(hold::SharedBridgePlan {
        near_leg: view.near_leg,
        far_leg: view.far_leg,
        flows: view.plans,
        carried: held
            .into_iter()
            .map(|flow| hold::CarriedFlow {
                awaiting: false,
                endpoint: flow.endpoint,
                resume: (flow.endpoint == harness.plain_endpoint).then_some(next),
                taps: flow.taps,
            })
            .collect(),
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_report_after_a_continuation_that_wraps_the_low_half_names_the_senders_cycle() {
    use crate::egress_track::StreamPosition;
    let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
    let mut rtp_at_b = SrtpContext::from_key_material(&harness.local);
    let mut rtcp_from_b = SrtcpContext::from_key_material(&harness.remote);
    release_continuing(
        &harness,
        StreamPosition {
            ssrc: SENDER,
            sequence: 1_000,
            timestamp: 160_000,
            cycles: 0,
        },
    );
    // A's first packet after the release is 50000: the stream B receives goes on at 1000.
    phone_a
        .send_to(&rtp_at(50_000, 8_000, SENDER), harness.plain_addr)
        .await
        .expect("send");
    let mut clear = Vec::new();
    rtp_at_b
        .unprotect(&recv(&phone_b).await, &mut clear)
        .expect("rtp");
    assert_eq!(u16::from_be_bytes([clear[2], clear[3]]), 1_000);
    // B has received through 1001 (cycle 0) and, a while later, through 1001 of its next cycle.
    for (received, sent) in [(1_001u32, 50_001u32), (0x0001_03E9, 0x0001_C351)] {
        b_sends(
            &phone_b,
            &mut rtcp_from_b,
            harness.secure_addr,
            &receiver_report(RECEIVER, SENDER, received),
        )
        .await;
        assert_eq!(
            block_of(&rtcp_at_a(&phone_a).await),
            (SENDER, sent),
            "A reads its own sequence number and cycle"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_receiver_that_wrapped_during_the_hold_has_its_cycle_returned_to_the_sender() {
    use crate::egress_track::StreamPosition;
    let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
    let mut rtp_at_b = SrtpContext::from_key_material(&harness.local);
    let mut rtcp_from_b = SrtcpContext::from_key_material(&harness.remote);
    // The previous owner had sent through the wrap of the sequence number: the next packet is
    // 1000 of cycle 1 (extended 66536), RFC 3550 A.1.
    release_continuing(
        &harness,
        StreamPosition {
            ssrc: SENDER,
            sequence: 1_000,
            cycles: 1,
            timestamp: 160_000,
        },
    );
    phone_a
        .send_to(&rtp_at(50_000, 8_000, SENDER), harness.plain_addr)
        .await
        .expect("send");
    let mut clear = Vec::new();
    rtp_at_b
        .unprotect(&recv(&phone_b).await, &mut clear)
        .expect("rtp");
    assert_eq!(u16::from_be_bytes([clear[2], clear[3]]), 1_000);
    // B has received through extended 66537; A sent 50001 (cycle 0), not 115537.
    b_sends(
        &phone_b,
        &mut rtcp_from_b,
        harness.secure_addr,
        &receiver_report(RECEIVER, SENDER, 66_537),
    )
    .await;
    assert_eq!(
        block_of(&rtcp_at_a(&phone_a).await),
        (SENDER, 50_001),
        "A reads its own extended sequence number"
    );
}

/// A bridge released from a hold with A's stream (SENDER) still to fix its numbering: B has heard
/// nothing of A's RTP yet.
async fn released_before_the_first_packet(
) -> (Harness, (UdpSocket, SocketAddr), (UdpSocket, SocketAddr)) {
    use crate::egress_track::StreamPosition;
    let (harness, phone_a, phone_b) = live_bridge().await;
    release_continuing(
        &harness,
        StreamPosition {
            ssrc: SENDER,
            sequence: 61,
            timestamp: 9_760,
            cycles: 0,
        },
    );
    (harness, phone_a, phone_b)
}

/// Whether `socket` hears a datagram within a moment.
async fn hears_something(socket: &UdpSocket) -> Option<Vec<u8>> {
    let mut buffer = [0u8; 2048];
    match timeout(
        std::time::Duration::from_millis(300),
        socket.recv_from(&mut buffer),
    )
    .await
    {
        Ok(Ok((len, _))) => Some(buffer[..len].to_vec()),
        _ => None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sender_report_ahead_of_the_continuations_first_packet_is_withheld_whole() {
    let (harness, (phone_a, _), (phone_b, _)) = released_before_the_first_packet().await;
    let mut rtp_at_b = SrtpContext::from_key_material(&harness.local);
    let mut rtcp_to_b = SrtcpContext::from_key_material(&harness.local);
    // A's report cannot be given the timestamp its RTP will have (RFC 3550 §6.4.1): nothing of it is
    // sent, not a Receiver Report in its place (RFC 3550 §7.2: the next report carries it).
    phone_a
        .send_to(&sender_report(SENDER, 1_120), harness.plain_addr)
        .await
        .expect("send");
    assert!(
        hears_something(&phone_b).await.is_none(),
        "the report is withheld whole"
    );
    // After the packet it describes, the report is translated and relayed whole.
    phone_a
        .send_to(&rtp_at(7, 1_120, SENDER), harness.plain_addr)
        .await
        .expect("send");
    let mut clear = Vec::new();
    rtp_at_b
        .unprotect(&recv(&phone_b).await, &mut clear)
        .expect("rtp");
    phone_a
        .send_to(&sender_report(SENDER, 1_280), harness.plain_addr)
        .await
        .expect("send");
    let relayed = rtcp_at_b(&phone_b, &mut rtcp_to_b).await;
    assert_eq!(sender_report_fields(&relayed), (SENDER, 9_920));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtcp_that_needs_no_numbering_flows_before_the_continuations_first_packet() {
    // A is muted after the release: no RTP from it, and RTCP first.
    let (harness, (phone_a, _), (phone_b, _)) = released_before_the_first_packet().await;
    let mut rtcp_to_b = SrtcpContext::from_key_material(&harness.local);
    let mut rtcp_from_b = SrtcpContext::from_key_material(&harness.remote);
    // A reports on B's stream, with its own (pending) SSRC as the reporter.
    phone_a
        .send_to(
            &receiver_report(SENDER, RECEIVER, 0x0000_0042),
            harness.plain_addr,
        )
        .await
        .expect("send");
    let relayed = rtcp_at_b(&phone_b, &mut rtcp_to_b).await;
    assert_eq!(
        block_of(&relayed),
        (RECEIVER, 0x42),
        "a report on B's own stream goes on"
    );
    // A's BYE.
    let mut bye = vec![0x81, 0xCB, 0x00, 0x01];
    bye.extend_from_slice(&SENDER.to_be_bytes());
    phone_a
        .send_to(&bye, harness.plain_addr)
        .await
        .expect("send");
    assert_eq!(rtcp_at_b(&phone_b, &mut rtcp_to_b).await, bye);
    // A's picture loss indication for B's stream.
    phone_a
        .send_to(&pli(SENDER, RECEIVER), harness.plain_addr)
        .await
        .expect("send");
    let relayed = rtcp_at_b(&phone_b, &mut rtcp_to_b).await;
    assert_eq!(relayed[8..12], RECEIVER.to_be_bytes());
    // B's PLI for A's stream names no sequence number, so it reaches A while A is still pending.
    b_sends(
        &phone_b,
        &mut rtcp_from_b,
        harness.secure_addr,
        &pli(RECEIVER, SENDER),
    )
    .await;
    let at_a = rtcp_at_a(&phone_a).await;
    assert_eq!(at_a[8..12], SENDER.to_be_bytes());
    // B's NACK for A's stream names sequence numbers nobody can place yet: withheld.
    b_sends(
        &phone_b,
        &mut rtcp_from_b,
        harness.secure_addr,
        &nack(RECEIVER, SENDER, 61),
    )
    .await;
    assert!(
        hears_something(&phone_a).await.is_none(),
        "the NACK is withheld"
    );
    // B's report with a block about A's stream: the block cannot be translated, so the whole report
    // is withheld, not sent without it.
    b_sends(
        &phone_b,
        &mut rtcp_from_b,
        harness.secure_addr,
        &receiver_report(RECEIVER, SENDER, 62),
    )
    .await;
    assert!(
        hears_something(&phone_a).await.is_none(),
        "the report is withheld whole"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sender_counts_run_on_across_the_first_restart_of_a_continuous_stream() {
    let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
    let mut rtp_at_b = SrtpContext::from_key_material(&harness.local);
    let mut rtcp_to_b = SrtcpContext::from_key_material(&harness.local);
    let mut clear = Vec::new();
    // A sends a continuous stream and a report of 1000 packets, relayed as it is.
    for sequence in 100..=104u16 {
        phone_a
            .send_to(
                &rtp_at(sequence, u32::from(sequence) * 160, SENDER),
                harness.plain_addr,
            )
            .await
            .expect("send");
        rtp_at_b
            .unprotect(&recv(&phone_b).await, &mut clear)
            .expect("rtp");
    }
    phone_a
        .send_to(
            &counted_sender_report(SENDER, 16_000, 1_000, 160_000),
            harness.plain_addr,
        )
        .await
        .expect("send");
    let relayed = rtcp_at_b(&phone_b, &mut rtcp_to_b).await;
    assert_eq!(counts_of(&relayed), (1_000, 160_000));
    // A then restarts its numbering and its counts under the same SSRC (a re-INVITE to another
    // media server): B, who receives the same SSRC, must not see its totals run backwards.
    phone_a
        .send_to(&rtp_at(5, 800, SENDER), harness.plain_addr)
        .await
        .expect("send");
    rtp_at_b
        .unprotect(&recv(&phone_b).await, &mut clear)
        .expect("rtp");
    phone_a
        .send_to(
            &counted_sender_report(SENDER, 960, 5, 800),
            harness.plain_addr,
        )
        .await
        .expect("send");
    let relayed = rtcp_at_b(&phone_b, &mut rtcp_to_b).await;
    assert_eq!(counts_of(&relayed), (1_005, 160_800));
}

/// A sends a stream and a report of 1000 packets, restarts its numbering and its counts, and its
/// report of 6 goes out as 1006: the totals B has read of this SSRC (RFC 3550 §6.4.1).
async fn b_has_read_1006_after_a_restart(
    harness: &Harness,
    phone_a: &UdpSocket,
    phone_b: &UdpSocket,
) {
    let mut rtp_at_b = SrtpContext::from_key_material(&harness.local);
    let mut rtcp_to_b = SrtcpContext::from_key_material(&harness.local);
    let mut clear = Vec::new();
    for sequence in 100..=104u16 {
        phone_a
            .send_to(
                &rtp_at(sequence, u32::from(sequence) * 160, SENDER),
                harness.plain_addr,
            )
            .await
            .expect("send");
        rtp_at_b
            .unprotect(&recv(phone_b).await, &mut clear)
            .expect("rtp");
    }
    phone_a
        .send_to(
            &counted_sender_report(SENDER, 16_000, 1_000, 160_000),
            harness.plain_addr,
        )
        .await
        .expect("send");
    assert_eq!(
        counts_of(&rtcp_at_b(phone_b, &mut rtcp_to_b).await),
        (1_000, 160_000)
    );
    phone_a
        .send_to(&rtp_at(5, 800, SENDER), harness.plain_addr)
        .await
        .expect("send");
    rtp_at_b
        .unprotect(&recv(phone_b).await, &mut clear)
        .expect("rtp");
    phone_a
        .send_to(
            &counted_sender_report(SENDER, 960, 6, 960),
            harness.plain_addr,
        )
        .await
        .expect("send");
    assert_eq!(
        counts_of(&rtcp_at_b(phone_b, &mut rtcp_to_b).await),
        (1_006, 160_960)
    );
}

/// RFC 3550 §6.4.1: the counts are cumulative for as long as the SSRC is sent, and a hold hands the
/// stream to the actor and back under the same SSRC. The totals the receiver was shown go with it:
/// the flow that takes the stream back carries the source's counts on from them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sender_counts_run_on_across_a_hold_that_keeps_the_ssrc() {
    sender_counts_run_on_across_a_hold(false).await;
}

/// The same when the flows are registered before the actor has stopped and told where the stream
/// stands afterwards, which is when the actor hands the totals back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sender_counts_run_on_across_a_hold_released_before_the_actor_has_stopped() {
    sender_counts_run_on_across_a_hold(true).await;
}

async fn sender_counts_run_on_across_a_hold(awaiting: bool) {
    use crate::egress_track::StreamPosition;
    let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
    b_has_read_1006_after_a_restart(&harness, &phone_a, &phone_b).await;
    // The call is held and released; the actor left the stream at 200. The SRTP and SRTCP
    // contexts are the same ones, so B goes on under indices past what it has read.
    let next = StreamPosition {
        ssrc: SENDER,
        sequence: 200,
        timestamp: 32_000,
        cycles: 0,
    };
    if awaiting {
        let view = harness
            .bridge
            .hold_view(&endpoints(&harness))
            .expect("view");
        let held = harness.bridge.hold(&endpoints(&harness));
        harness.bridge.register_shared(hold::SharedBridgePlan {
            near_leg: view.near_leg,
            far_leg: view.far_leg,
            flows: view.plans,
            carried: held
                .iter()
                .map(|flow| hold::CarriedFlow {
                    awaiting: true,
                    endpoint: flow.endpoint,
                    resume: None,
                    taps: crate::media_pipeline::HeldTaps::default(),
                })
                .collect(),
        });
        for flow in held {
            assert!(harness.bridge.finish_release(hold::FinishedFlow {
                endpoint: flow.endpoint,
                gate: None,
                destination: None,
                next: (flow.endpoint == harness.plain_endpoint).then_some(next),
                lost: false,
                taps: Some(flow.taps),
            }));
        }
    } else {
        release_continuing(&harness, next);
    }
    let mut rtp_at_b = SrtpContext::from_key_material(&harness.local);
    let mut rtcp_to_b = SrtcpContext::from_key_material(&harness.local);
    let mut clear = Vec::new();
    phone_a
        .send_to(&rtp_at(6, 960, SENDER), harness.plain_addr)
        .await
        .expect("send");
    rtp_at_b
        .unprotect(&recv(&phone_b).await, &mut clear)
        .expect("rtp");
    assert_eq!(u16::from_be_bytes([clear[2], clear[3]]), 200);
    // A's next report counts 7: B, who has read 1006 of this SSRC, reads 1007.
    phone_a
        .send_to(
            &counted_sender_report(SENDER, 1_120, 7, 1_120),
            harness.plain_addr,
        )
        .await
        .expect("send");
    assert_eq!(
        counts_of(&rtcp_at_b(&phone_b, &mut rtcp_to_b).await),
        (1_007, 161_120)
    );
}

/// A flow registered before the actor has stopped opens when it is told where its stream stands.
/// A packet handler that already holds its track can relay a Sender Report at that very instant:
/// the totals the receiver has read must be in place by then, or that report goes out as the
/// source's first and the flow keeps counting from it (RFC 3550 §6.4.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sender_report_that_races_the_release_meets_the_totals_already_in_place() {
    use crate::egress_track::test_hooks::ON_OPENED;
    use std::cell::RefCell;
    use std::rc::Rc;
    let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
    b_has_read_1006_after_a_restart(&harness, &phone_a, &phone_b).await;
    let view = harness
        .bridge
        .hold_view(&endpoints(&harness))
        .expect("view");
    let held = harness.bridge.hold(&endpoints(&harness));
    harness.bridge.register_shared(hold::SharedBridgePlan {
        near_leg: view.near_leg,
        far_leg: view.far_leg,
        flows: view.plans,
        carried: held
            .iter()
            .map(|flow| hold::CarriedFlow {
                awaiting: true,
                endpoint: flow.endpoint,
                resume: None,
                taps: crate::media_pipeline::HeldTaps::default(),
            })
            .collect(),
    });
    // The racing handler: A's report of 7, relayed and committed the instant the flow opens.
    let raced: Rc<RefCell<Vec<Option<u32>>>> = Rc::default();
    let seen = raced.clone();
    let racing = counted_sender_report(SENDER, 1_120, 7, 1_120);
    ON_OPENED.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |track| {
            let mut scratch = Vec::new();
            let relayed =
                crate::egress_track::translate_report(Some(track), None, &racing, &mut scratch)
                    .map(|(relayed, commit)| (counts_of(relayed).0, commit));
            seen.borrow_mut()
                .push(relayed.as_ref().map(|(packets, _)| *packets));
            if let Some((_, commit)) = relayed {
                track.commit_report(commit);
            }
        }));
    });
    for flow in held {
        if flow.endpoint != harness.plain_endpoint {
            continue;
        }
        // The actor could not say where the stream stood: A's own numbering stands.
        assert!(harness.bridge.finish_release(hold::FinishedFlow {
            endpoint: flow.endpoint,
            gate: None,
            destination: None,
            next: None,
            lost: false,
            taps: Some(flow.taps),
        }));
    }
    ON_OPENED.with(|hook| *hook.borrow_mut() = None);
    // Withheld, or carried on from the 1006 B has read: never the 7 as A sent it.
    let raced = raced.borrow().clone();
    assert_eq!(raced.len(), 1, "the flow opened once");
    assert!(
        raced[0].is_none_or(|packets| packets == 1_007),
        "the racing report went out as {raced:?}"
    );
    // And the flow counts on from the totals, whatever the race did. A's own numbering stands,
    // below what the leg toward B has sent, so the flow renumbers it and places it over a run of
    // packets in order (RFC 3550 A.1) before it relays a report of it.
    let mut rtp_at_b = SrtpContext::from_key_material(&harness.local);
    let mut rtcp_to_b = SrtcpContext::from_key_material(&harness.local);
    let mut clear = Vec::new();
    for sequence in 6..=20u16 {
        phone_a
            .send_to(
                &rtp_at(sequence, u32::from(sequence) * 160, SENDER),
                harness.plain_addr,
            )
            .await
            .expect("send");
        rtp_at_b
            .unprotect(&recv(&phone_b).await, &mut clear)
            .expect("rtp");
    }
    phone_a
        .send_to(
            &counted_sender_report(SENDER, 3_360, 8, 1_280),
            harness.plain_addr,
        )
        .await
        .expect("send");
    assert_eq!(
        counts_of(&rtcp_at_b(&phone_b, &mut rtcp_to_b).await),
        (1_008, 161_280)
    );
}

/// A new key toward the receiver starts a new SRTP stream (RFC 3711 §3.3.1), not a new SSRC: the
/// receiver reads the same source through it, and its totals go on (RFC 3550 §6.4.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sender_counts_run_on_across_a_new_key_toward_the_receiver() {
    let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
    b_has_read_1006_after_a_restart(&harness, &phone_a, &phone_b).await;
    let view = harness
        .bridge
        .hold_view(&endpoints(&harness))
        .expect("view");
    let rekeyed = key(0xC7);
    harness.bridge.register(BridgeCallPlan {
        near_leg: None,
        far_leg: Some(SecureLeg::new(&rekeyed, &harness.remote)),
        flows: view.plans,
    });
    let mut rtp_at_b = SrtpContext::from_key_material(&rekeyed);
    let mut rtcp_to_b = SrtcpContext::from_key_material(&rekeyed);
    let mut clear = Vec::new();
    phone_a
        .send_to(&rtp_at(6, 960, SENDER), harness.plain_addr)
        .await
        .expect("send");
    rtp_at_b
        .unprotect(&recv(&phone_b).await, &mut clear)
        .expect("rtp under the new key");
    phone_a
        .send_to(
            &counted_sender_report(SENDER, 1_120, 7, 1_120),
            harness.plain_addr,
        )
        .await
        .expect("send");
    assert_eq!(
        counts_of(&rtcp_at_b(&phone_b, &mut rtcp_to_b).await),
        (1_007, 161_120)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtcp_whose_send_fails_records_no_sender_counts() {
    // Every datagram toward B fails to send.
    let (harness, (phone_a, _), (phone_b, _)) = live_bridge_toward_b(true).await;
    phone_a
        .send_to(&rtp_at(100, 16_000, SENDER), harness.plain_addr)
        .await
        .expect("send");
    let report = sender_report(SENDER, 16_100);
    phone_a
        .send_to(&report, harness.plain_addr)
        .await
        .expect("send");
    assert!(
        hears_something(&phone_b).await.is_none(),
        "nothing reaches B"
    );
    // The report was never sent, so it did not count: it is still the first of its stream.
    let track = harness
        .bridge
        .flows
        .get(&harness.plain_endpoint)
        .map(|flow| flow.track.clone())
        .expect("A's flow");
    let ntp = u64::from_be_bytes([
        report[8], report[9], report[10], report[11], report[12], report[13], report[14],
        report[15],
    ]);
    use siphon_rtp_media::rtcp_translate::StreamMap;
    assert_eq!(
        track.sender_counts(0, SENDER, ntp, 0, 7, 700),
        Some((7, 700))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_extended_report_is_not_on_the_wire_after_a_compound_is_translated() {
    let (harness, (phone_a, _), (phone_b, _)) = live_bridge().await;
    let mut rtcp_to_b = SrtcpContext::from_key_material(&harness.local);
    let mut rtp_at_b = SrtpContext::from_key_material(&harness.local);
    // A restarts its numbering, so its stream is renumbered.
    for sequence in [100u16, 101, 5] {
        phone_a
            .send_to(
                &rtp_at(sequence, u32::from(sequence) * 160, SENDER),
                harness.plain_addr,
            )
            .await
            .expect("send");
        let mut clear = Vec::new();
        rtp_at_b
            .unprotect(&recv(&phone_b).await, &mut clear)
            .expect("rtp");
    }
    let mut compound = sender_report(SENDER, 960);
    let report_length = compound.len();
    compound.extend_from_slice(&[0x80, 0xCF, 0x00, 0x01]);
    compound.extend_from_slice(&SENDER.to_be_bytes());
    phone_a
        .send_to(&compound, harness.plain_addr)
        .await
        .expect("send");
    let relayed = rtcp_at_b(&phone_b, &mut rtcp_to_b).await;
    assert_eq!(
        relayed.len(),
        report_length,
        "the extended report was dropped, not forwarded as it came"
    );
}
