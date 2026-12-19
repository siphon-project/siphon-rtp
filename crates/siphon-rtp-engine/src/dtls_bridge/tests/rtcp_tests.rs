//! The RTCP a DTLS bridge relays follows the RTP it renumbers (RFC 3550 §7.1): after a hold
//! continuation or a fresh SSRC in either direction, on the muxed port and on a separate RTCP port,
//! the receiving party gets sender reports that match the stream it receives, and the sending party
//! gets receiver reports and feedback in its own numbering.

use super::*;
use siphon_rtp_media::rtcp::{
    parse_compound, write_nack, write_receiver_report, write_sender_report, ReceptionReport,
    RtcpPacket,
};

const B_SSRC: u32 = 0x0B0B_0B0B;
const A_SSRC: u32 = 0x0A0A_0A0A;

fn rtp_at(sequence: u16, timestamp: u32, ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 0x00];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&timestamp.to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(b"webrtc-media----");
    packet
}

/// Every report a test sends is newer than the one before (RFC 3550 §4): a sender's clock runs on.
fn next_ntp() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0xE000_0000_8000_0000);
    NEXT.fetch_add(1 << 20, std::sync::atomic::Ordering::Relaxed)
}

fn sender_report(ssrc: u32, rtp_timestamp: u32) -> Vec<u8> {
    let mut out = [0u8; 28];
    let length =
        write_sender_report(ssrc, next_ntp(), rtp_timestamp, 7, 700, &[], &mut out).expect("fits");
    out[..length].to_vec()
}

fn receiver_report(reporter: u32, about: u32, extended_highest_seq: u32) -> Vec<u8> {
    let mut out = [0u8; 32];
    let report = ReceptionReport {
        ssrc: about,
        extended_highest_seq,
        jitter: 9,
        ..ReceptionReport::default()
    };
    let length = write_receiver_report(reporter, &[report], &mut out).expect("fits");
    out[..length].to_vec()
}

fn nack(sender: u32, media: u32, pid: u16) -> Vec<u8> {
    let mut out = [0u8; 16];
    let length = write_nack(sender, media, pid, 0x0001, &mut out).expect("fits");
    out[..length].to_vec()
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

fn pid_of(feedback: &[u8]) -> u16 {
    u16::from_be_bytes([feedback[12], feedback[13]])
}

impl KeyedBridge {
    /// B seals `plaintext` under its association and sends it to the engine.
    async fn b_sends(&mut self, plaintext: &[u8]) {
        let mut sealed = Vec::new();
        self.peer_leg.protect(plaintext, &mut sealed).expect("seal");
        self.peer_b
            .send_to(&sealed, self.secure.local_addr)
            .await
            .expect("send");
    }

    /// What B opens of the next datagram the engine sends it.
    async fn at_b(&mut self) -> Vec<u8> {
        let mut buffer = [0u8; 2048];
        let (len, _) = timeout(RECV_TIMEOUT, self.peer_b.recv_from(&mut buffer))
            .await
            .expect("B hears the engine")
            .expect("recv");
        let mut clear = Vec::new();
        self.peer_leg
            .unprotect(&buffer[..len], &mut clear)
            .expect("B opens it under its association");
        clear
    }

    /// What `phone` (A's RTP or RTCP port) receives next.
    async fn at(phone: &UdpSocket) -> Vec<u8> {
        let mut buffer = [0u8; 2048];
        let (len, _) = timeout(RECV_TIMEOUT, phone.recv_from(&mut buffer))
            .await
            .expect("A hears the engine")
            .expect("recv");
        buffer[..len].to_vec()
    }

    /// Hold the leg in the actor and release it, with the positions the actor reports.
    fn hold_and_release(
        &self,
        next_toward_plain: Option<crate::egress_track::StreamPosition>,
        next_toward_secure: Option<crate::egress_track::StreamPosition>,
        positions_lost: bool,
        plain_rtcp: Option<PlainRtcp>,
    ) {
        let held = self
            .bridge
            .hold(self.secure.id, self.plain.id, call_target())
            .expect("held");
        assert!(self.bridge.take_retained(self.secure.id).is_some());
        let leg = Arc::try_unwrap(held.leg)
            .ok()
            .and_then(|leg| leg.into_inner().ok())
            .expect("one owner");
        self.bridge
            .release(
                self.secure.id,
                hold::DtlsGiveBack {
                    leg,
                    plain_endpoint: self.plain.id,
                    plain_gate: SourceFilter::Exact(self.addr_a.ip()),
                    plain_dst: self.addr_a,
                    plain_rtcp,
                    next_toward_plain,
                    next_toward_secure,
                    positions_lost,
                    // What the hold gave the actor, as the engine hands it back.
                    secure_taps: held.secure_taps,
                    plain_taps: held.plain_taps,
                    plain_leg: None,
                },
            )
            .expect("released");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtcp_follows_a_hold_continuation_toward_the_plain_peer() {
    use crate::egress_track::StreamPosition;
    let mut keyed = keyed_bridge().await;
    keyed.b_sends(&rtp_at(10, 1_600, B_SSRC)).await;
    let _ = KeyedBridge::at(&keyed.phone_a).await;
    // The actor sent B's stream on through 39 at timestamp 6240, so its next packet is 40 at 6400.
    keyed.hold_and_release(
        Some(StreamPosition {
            ssrc: B_SSRC,
            sequence: 40,
            timestamp: 6_400,
            cycles: 0,
        }),
        None,
        false,
        None,
    );
    keyed.b_sends(&rtp_at(14, 2_240, B_SSRC)).await;
    let media = KeyedBridge::at(&keyed.phone_a).await;
    assert_eq!(u16::from_be_bytes([media[2], media[3]]), 40);

    // B's sender report for the instant of its packet 15 (timestamp 2400): A's clock reads 6560.
    keyed.b_sends(&sender_report(B_SSRC, 2_400)).await;
    let relayed = KeyedBridge::at(&keyed.phone_a).await;
    assert_eq!(sender_report_fields(&relayed), (B_SSRC, 6_560));

    // A reports having received B's stream up to 41 and asks for 40 again: B sent them as 15 and 14.
    keyed
        .phone_a
        .send_to(&receiver_report(A_SSRC, B_SSRC, 41), keyed.plain.local_addr)
        .await
        .expect("A sends");
    assert_eq!(block_of(&keyed.at_b().await), (B_SSRC, 15));
    keyed
        .phone_a
        .send_to(&nack(A_SSRC, B_SSRC, 40), keyed.plain.local_addr)
        .await
        .expect("A sends");
    assert_eq!(pid_of(&keyed.at_b().await), 14);
}

/// RFC 3550 §6.4.1: the counts are cumulative for as long as the SSRC is sent. The plain peer
/// restarted its numbering and its counts before a hold; the flow that takes its stream back
/// carries its counts on from the totals the DTLS peer has read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sender_counts_run_on_across_a_hold_that_keeps_the_ssrc() {
    use crate::egress_track::StreamPosition;
    let counted = |rtp_timestamp: u32, packets: u32, octets: u32| {
        let mut out = [0u8; 28];
        let length = write_sender_report(
            A_SSRC,
            next_ntp(),
            rtp_timestamp,
            packets,
            octets,
            &[],
            &mut out,
        )
        .expect("fits");
        out[..length].to_vec()
    };
    let counts_of = |datagram: &[u8]| {
        let word = |at: usize| {
            u32::from_be_bytes([
                datagram[at],
                datagram[at + 1],
                datagram[at + 2],
                datagram[at + 3],
            ])
        };
        (word(20), word(24))
    };
    let mut keyed = keyed_bridge().await;
    let to_engine = keyed.plain.local_addr;
    for sequence in 100..=104u16 {
        let packet = rtp_at(sequence, u32::from(sequence) * 160, A_SSRC);
        keyed
            .phone_a
            .send_to(&packet, to_engine)
            .await
            .expect("send");
        let _ = keyed.at_b().await;
    }
    let report = counted(16_000, 1_000, 160_000);
    keyed
        .phone_a
        .send_to(&report, to_engine)
        .await
        .expect("send");
    assert_eq!(counts_of(&keyed.at_b().await), (1_000, 160_000));
    // A restarts its numbering and its counts: its 6 goes out as 1006.
    let packet = rtp_at(5, 800, A_SSRC);
    keyed
        .phone_a
        .send_to(&packet, to_engine)
        .await
        .expect("send");
    let _ = keyed.at_b().await;
    let report = counted(960, 6, 960);
    keyed
        .phone_a
        .send_to(&report, to_engine)
        .await
        .expect("send");
    assert_eq!(counts_of(&keyed.at_b().await), (1_006, 160_960));
    // Held and released; the actor left A's stream at 200.
    keyed.hold_and_release(
        None,
        Some(StreamPosition {
            ssrc: A_SSRC,
            sequence: 200,
            timestamp: 32_000,
            cycles: 0,
        }),
        false,
        None,
    );
    let packet = rtp_at(6, 960, A_SSRC);
    keyed
        .phone_a
        .send_to(&packet, to_engine)
        .await
        .expect("send");
    let media = keyed.at_b().await;
    assert_eq!(u16::from_be_bytes([media[2], media[3]]), 200);
    let report = counted(1_120, 7, 1_120);
    keyed
        .phone_a
        .send_to(&report, to_engine)
        .await
        .expect("send");
    assert_eq!(counts_of(&keyed.at_b().await), (1_007, 161_120));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtcp_follows_a_hold_continuation_toward_the_dtls_peer() {
    use crate::egress_track::StreamPosition;
    let mut keyed = keyed_bridge().await;
    keyed.hold_and_release(
        None,
        Some(StreamPosition {
            ssrc: A_SSRC,
            sequence: 500,
            timestamp: 80_000,
            cycles: 0,
        }),
        false,
        None,
    );
    // A's numbering is unrelated to what the actor sent B.
    keyed
        .phone_a
        .send_to(&rtp_at(7, 1_120, A_SSRC), keyed.plain.local_addr)
        .await
        .expect("A sends");
    let media = keyed.at_b().await;
    assert_eq!(u16::from_be_bytes([media[2], media[3]]), 500);

    keyed
        .phone_a
        .send_to(&sender_report(A_SSRC, 1_280), keyed.plain.local_addr)
        .await
        .expect("A sends");
    // A's packet 8 is B's 501 at 80_160.
    assert_eq!(sender_report_fields(&keyed.at_b().await), (A_SSRC, 80_160));

    keyed.b_sends(&receiver_report(B_SSRC, A_SSRC, 501)).await;
    assert_eq!(
        block_of(&KeyedBridge::at(&keyed.phone_a).await),
        (A_SSRC, 8)
    );
    keyed.b_sends(&nack(B_SSRC, A_SSRC, 500)).await;
    assert_eq!(pid_of(&KeyedBridge::at(&keyed.phone_a).await), 7);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtcp_follows_the_fresh_ssrcs_of_a_hold_that_lost_both_positions() {
    let mut keyed = keyed_bridge().await;
    keyed.hold_and_release(None, None, true, None);
    keyed.b_sends(&rtp_at(30, 4_800, B_SSRC)).await;
    let media = KeyedBridge::at(&keyed.phone_a).await;
    let to_a_ssrc = u32::from_be_bytes([media[8], media[9], media[10], media[11]]);
    assert_ne!(to_a_ssrc, B_SSRC);
    keyed
        .phone_a
        .send_to(&rtp_at(900, 144_000, A_SSRC), keyed.plain.local_addr)
        .await
        .expect("A sends");
    let media = keyed.at_b().await;
    let to_b_ssrc = u32::from_be_bytes([media[8], media[9], media[10], media[11]]);
    assert_ne!(to_b_ssrc, A_SSRC);

    // Each sender report is from the SSRC its receiver gets the RTP under.
    keyed.b_sends(&sender_report(B_SSRC, 4_960)).await;
    assert_eq!(
        sender_report_fields(&KeyedBridge::at(&keyed.phone_a).await),
        (to_a_ssrc, 4_960)
    );
    keyed
        .phone_a
        .send_to(&sender_report(A_SSRC, 144_160), keyed.plain.local_addr)
        .await
        .expect("A sends");
    assert_eq!(
        sender_report_fields(&keyed.at_b().await),
        (to_b_ssrc, 144_160)
    );

    // Each report block and feedback names the stream in its own sender's SSRC again.
    keyed
        .phone_a
        .send_to(
            &receiver_report(A_SSRC, to_a_ssrc, 30),
            keyed.plain.local_addr,
        )
        .await
        .expect("A sends");
    assert_eq!(block_of(&keyed.at_b().await), (B_SSRC, 30));
    keyed.b_sends(&nack(B_SSRC, to_b_ssrc, 900)).await;
    let at_a = KeyedBridge::at(&keyed.phone_a).await;
    assert_eq!(at_a[8..12], A_SSRC.to_be_bytes());
    assert_eq!(pid_of(&at_a), 900);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtcp_on_a_separate_port_follows_the_rtp_of_its_own_stream() {
    use crate::egress_track::StreamPosition;
    let mut keyed = keyed_bridge().await;
    let plain_rtcp = keyed
        ._datapath
        .alloc_endpoint()
        .await
        .expect("alloc plain rtcp");
    keyed
        ._datapath
        .install_flow(plain_rtcp.id, FlowAction::Redirect)
        .expect("redirect");
    let phone_a_rtcp = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
        .await
        .expect("bind a rtcp");
    let addr_a_rtcp = phone_a_rtcp.local_addr().expect("addr");
    keyed.hold_and_release(
        Some(StreamPosition {
            ssrc: B_SSRC,
            sequence: 40,
            timestamp: 6_400,
            cycles: 0,
        }),
        Some(StreamPosition {
            ssrc: A_SSRC,
            sequence: 500,
            timestamp: 80_000,
            cycles: 0,
        }),
        false,
        Some(PlainRtcp {
            endpoint: plain_rtcp.id,
            source: SourceFilter::Exact(addr_a_rtcp.ip()),
            dst: addr_a_rtcp,
        }),
    );
    keyed.b_sends(&rtp_at(14, 2_240, B_SSRC)).await;
    let _ = KeyedBridge::at(&keyed.phone_a).await;
    keyed
        .phone_a
        .send_to(&rtp_at(7, 1_120, A_SSRC), keyed.plain.local_addr)
        .await
        .expect("A sends");
    let _ = keyed.at_b().await;

    // B's SR reaches A's RTCP port on A's clock for B's stream.
    keyed.b_sends(&sender_report(B_SSRC, 2_400)).await;
    assert_eq!(
        sender_report_fields(&KeyedBridge::at(&phone_a_rtcp).await),
        (B_SSRC, 6_560)
    );
    // A's RTCP port: its report block names B's stream in the numbering A received, and the packet
    // is translated by the flow of A's own RTP, which is the stream it describes.
    phone_a_rtcp
        .send_to(&sender_report(A_SSRC, 1_280), plain_rtcp.local_addr)
        .await
        .expect("A sends");
    assert_eq!(sender_report_fields(&keyed.at_b().await), (A_SSRC, 80_160));
    phone_a_rtcp
        .send_to(&nack(A_SSRC, B_SSRC, 40), plain_rtcp.local_addr)
        .await
        .expect("A sends");
    assert_eq!(pid_of(&keyed.at_b().await), 14);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bundled_video_reports_and_feedback_name_the_sequence_the_video_phone_sent() {
    const VIDEO_SSRC: u32 = 0x6161_6161;
    let mut call = bundled_call(true, true).await;
    // The video phone's numbering restarts: the video endpoint's flow carries on from its own position.
    let mut buffer = [0u8; 2048];
    let mut sent_as = 0u16;
    for sequence in [5_000u16, 5_001, 10] {
        call.video_phone
            .send_to(
                &super::video_rtp(sequence, VIDEO_SSRC),
                call.video.local_addr,
            )
            .await
            .expect("send");
        let (len, _) = timeout(RECV_TIMEOUT, call.peer.recv_from(&mut buffer))
            .await
            .expect("the peer hears the video")
            .expect("recv");
        let mut clear = Vec::new();
        call.peer_leg
            .unprotect(&buffer[..len], &mut clear)
            .expect("opened");
        sent_as = u16::from_be_bytes([clear[2], clear[3]]);
    }
    assert_eq!(
        sent_as, 5_002,
        "the video flow carried on past what it sent"
    );

    // The peer's report block and NACK name the stream as it received it; the video phone reads them
    // in the numbering it sent.
    let report = receiver_report(0x9999_0001, VIDEO_SSRC, u32::from(sent_as));
    let at_phone = call
        .peer_sends(&report, false)
        .await
        .expect("a report about the video goes to the video phone");
    assert_eq!(block_of(&at_phone), (VIDEO_SSRC, 10));
    let feedback = nack(0x9999_0001, VIDEO_SSRC, sent_as);
    let at_phone = call
        .peer_sends(&feedback, false)
        .await
        .expect("feedback about the video goes to the video phone");
    assert_eq!(pid_of(&at_phone), 10);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_compound_reporting_on_audio_and_video_maps_each_stream_by_its_own_flow() {
    const VIDEO_SSRC: u32 = 0x6161_6161;
    let mut call = bundled_call(true, true).await;
    let mut buffer = [0u8; 2048];
    // Both phones restart their numbering, so each flow carries on from its own position: the audio
    // phone's 5 goes out as 102, the video phone's 10 as 5002.
    let mut audio_out = 0u16;
    for sequence in [100u16, 101, 5] {
        call.audio_phone
            .send_to(&super::rtp(sequence, A_SSRC), call.plain_audio.local_addr)
            .await
            .expect("send");
        let (len, _) = timeout(RECV_TIMEOUT, call.peer.recv_from(&mut buffer))
            .await
            .expect("the peer hears the audio")
            .expect("recv");
        let mut clear = Vec::new();
        call.peer_leg
            .unprotect(&buffer[..len], &mut clear)
            .expect("opened");
        audio_out = u16::from_be_bytes([clear[2], clear[3]]);
    }
    assert_eq!(
        audio_out, 102,
        "the audio flow carried on past what it sent"
    );
    let mut video_out = 0u16;
    for sequence in [5_000u16, 5_001, 10] {
        call.video_phone
            .send_to(
                &super::video_rtp(sequence, VIDEO_SSRC),
                call.video.local_addr,
            )
            .await
            .expect("send");
        let (len, _) = timeout(RECV_TIMEOUT, call.peer.recv_from(&mut buffer))
            .await
            .expect("the peer hears the video")
            .expect("recv");
        let mut clear = Vec::new();
        call.peer_leg
            .unprotect(&buffer[..len], &mut clear)
            .expect("opened");
        video_out = u16::from_be_bytes([clear[2], clear[3]]);
    }
    assert_eq!(video_out, 5_002);

    // One report of the peer's about both streams, as bundled legs send it: it reaches the video
    // phone (it speaks of video), and its audio block must still be in the audio phone's numbering.
    let mut out = [0u8; 8 + 48];
    let report = |ssrc: u32, extended: u32| ReceptionReport {
        ssrc,
        extended_highest_seq: extended,
        ..ReceptionReport::default()
    };
    let length = write_receiver_report(
        0x9999_0001,
        &[
            report(A_SSRC, u32::from(audio_out)),
            report(VIDEO_SSRC, u32::from(video_out)),
        ],
        &mut out,
    )
    .expect("fits");
    let at_phone = call
        .peer_sends(&out[..length], false)
        .await
        .expect("the report reaches the video phone");
    let Ok(packets) = parse_compound(&at_phone) else {
        panic!("a valid compound");
    };
    let Some(RtcpPacket::ReceiverReport(relayed)) = packets.first() else {
        panic!("a receiver report");
    };
    let blocks: Vec<(u32, u32)> = relayed
        .reports
        .iter()
        .map(|block| (block.ssrc, block.highest_sequence))
        .collect();
    assert_eq!(blocks, [(A_SSRC, 5), (VIDEO_SSRC, 10)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtcp_naming_no_sequence_number_flows_and_the_rest_is_withheld_whole_before_the_first_packet(
) {
    use crate::egress_track::StreamPosition;
    let mut keyed = keyed_bridge().await;
    keyed.b_sends(&rtp_at(10, 1_600, B_SSRC)).await;
    let _ = KeyedBridge::at(&keyed.phone_a).await;
    keyed.hold_and_release(
        Some(StreamPosition {
            ssrc: B_SSRC,
            sequence: 40,
            timestamp: 6_400,
            cycles: 0,
        }),
        None,
        false,
        None,
    );
    // B is muted after the release, and its RTCP comes first. A report on A's stream names no
    // sequence number of B's, so it goes on.
    keyed.b_sends(&receiver_report(B_SSRC, A_SSRC, 0x42)).await;
    assert_eq!(
        block_of(&KeyedBridge::at(&keyed.phone_a).await),
        (A_SSRC, 0x42)
    );
    // B's BYE goes on.
    let mut bye = vec![0x81, 0xCB, 0x00, 0x01];
    bye.extend_from_slice(&B_SSRC.to_be_bytes());
    keyed.b_sends(&bye).await;
    assert_eq!(KeyedBridge::at(&keyed.phone_a).await, bye);
    // B's sender report cannot be given its timestamp yet: withheld whole, not turned into a
    // Receiver Report.
    keyed.b_sends(&sender_report(B_SSRC, 2_400)).await;
    let mut buffer = [0u8; 2048];
    assert!(
        timeout(
            Duration::from_millis(300),
            keyed.phone_a.recv_from(&mut buffer)
        )
        .await
        .is_err(),
        "the report is withheld whole"
    );
    // A's report with a block about the pending stream is withheld whole too.
    keyed
        .phone_a
        .send_to(&receiver_report(A_SSRC, B_SSRC, 41), keyed.plain.local_addr)
        .await
        .expect("A sends");
    assert!(
        timeout(
            Duration::from_millis(300),
            keyed.peer_b.recv_from(&mut buffer)
        )
        .await
        .is_err(),
        "the report is withheld whole"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtcp_dropped_for_want_of_a_key_records_no_sender_counts() {
    let unkeyed = unkeyed_bridge().await;
    // A's media and then its sender report reach a bridge whose DTLS peer has no key yet: the
    // report is translated, then dropped for want of a key, so the receiver never saw it.
    unkeyed
        .phone_a
        .send_to(&rtp_at(10, 1_600, A_SSRC), unkeyed.plain.local_addr)
        .await
        .expect("A sends");
    let report = sender_report(A_SSRC, 1_700);
    unkeyed
        .phone_a
        .send_to(&report, unkeyed.plain.local_addr)
        .await
        .expect("A sends");
    let mut buffer = [0u8; 2048];
    assert!(
        timeout(
            Duration::from_millis(300),
            unkeyed.peer_b.recv_from(&mut buffer)
        )
        .await
        .is_err(),
        "nothing can be sealed toward an unkeyed peer"
    );
    // What the report said did not count: the same report is still the first of its stream.
    let track = unkeyed
        .bridge
        .flows
        .get(&unkeyed.plain.id)
        .map(|flow| flow.track.clone())
        .expect("the plain peer's flow");
    let ntp = u64::from_be_bytes([
        report[8], report[9], report[10], report[11], report[12], report[13], report[14],
        report[15],
    ]);
    use siphon_rtp_media::rtcp_translate::StreamMap;
    assert_eq!(
        track.sender_counts(0, A_SSRC, ntp, 0, 7, 700),
        Some((7, 700))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_extended_report_is_not_on_the_wire_after_a_dtls_peers_compound_is_translated() {
    use crate::egress_track::StreamPosition;
    let mut keyed = keyed_bridge().await;
    keyed.b_sends(&rtp_at(10, 1_600, B_SSRC)).await;
    let _ = KeyedBridge::at(&keyed.phone_a).await;
    keyed.hold_and_release(
        Some(StreamPosition {
            ssrc: B_SSRC,
            sequence: 40,
            timestamp: 6_400,
            cycles: 0,
        }),
        None,
        false,
        None,
    );
    keyed.b_sends(&rtp_at(14, 2_240, B_SSRC)).await;
    let _ = KeyedBridge::at(&keyed.phone_a).await;
    // B's receiver report with an extended report (RFC 3611) behind it.
    let mut compound = receiver_report(B_SSRC, A_SSRC, 0x42);
    let report_length = compound.len();
    compound.extend_from_slice(&[0x80, 0xCF, 0x00, 0x01]);
    compound.extend_from_slice(&B_SSRC.to_be_bytes());
    keyed.b_sends(&compound).await;
    let relayed = KeyedBridge::at(&keyed.phone_a).await;
    assert_eq!(
        relayed.len(),
        report_length,
        "the extended report was dropped, not forwarded as it came"
    );
    assert_eq!(block_of(&relayed), (A_SSRC, 0x42));
}
