//! Per-call media pcap capture into the spool, over real UDP sockets: what the file holds, when it
//! is a `.part` and when it is final, what is reported, and what the call looks like afterwards.

use super::*;
use siphon_rtp_proto::{
    CaptureEndReason, CapturePayload, CapturePayloadPolicy, CaptureRequest, CaptureStart,
    CaptureStop,
};

use crate::pcap_spool::SpoolConfig;
use std::path::{Path, PathBuf};

const NODE: &str = "node-1";

/// A call between a caller and a phone, both on real loopback sockets.
pub(super) struct Live {
    pub(super) caller: UdpSocket,
    pub(super) phone: UdpSocket,
    /// Where the caller sends (the engine's A-facing RTP endpoint).
    pub(super) near: SocketAddr,
    /// Where the phone sends (the engine's B-facing RTP endpoint).
    pub(super) far: SocketAddr,
    pub(super) near_rtcp: SocketAddr,
    pub(super) phone_addr: SocketAddr,
}

fn sdp_with_event(rtp: SocketAddr, mux: bool) -> String {
    let mux_line = if mux { "a=rtcp-mux\r\n" } else { "" };
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0 101\r\na=rtpmap:0 PCMU/8000\r\n\
         a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\n{mux_line}",
        ip = rtp.ip(),
        port = rtp.port(),
    )
}

pub(super) fn engine_with_spool(spool: &Path) -> Engine<UdpLoopbackDatapath> {
    let mut config = SpoolConfig::new(spool);
    config.layout = "%Y-%m-%d/%H".into();
    Engine::new(UdpLoopbackDatapath::new())
        .with_cluster(Arc::new(crate::cluster::ClusterState::new(
            NODE.into(),
            0,
            Vec::new(),
        )))
        .with_pcap_spool(config)
}

fn spawn_dispatcher(engine: &Engine<UdpLoopbackDatapath>) {
    use crate::srtp_bridge::run_redirect_dispatcher;
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
}

pub(super) fn request(name: &str) -> CaptureRequest {
    CaptureRequest {
        name: name.into(),
        payload: CapturePayloadPolicy::default(),
    }
}

impl Live {
    /// The phone's RTCP address: the RTP port plus one (RFC 3550 §11).
    fn phone_addr_rtcp(&self) -> SocketAddr {
        SocketAddr::new(self.phone_addr.ip(), self.phone_addr.port() + 1)
    }
}

/// Offer and answer a call; `capture` rides the offer's profile.
pub(super) async fn live(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    mux: bool,
    capture: Option<CaptureRequest>,
) -> Live {
    spawn_dispatcher(engine);
    let (caller, caller_addr) = phone().await;
    let (phone, phone_addr) = phone().await;
    let offered = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: call_id.into(),
                from_tag: "a".into(),
                sdp: sdp_with_event(caller_addr, mux),
                profile: ProfileFlags {
                    capture,
                    ..ProfileFlags::default()
                },
                association: None,
            },
        )
        .await;
    let far_media = sdp::parse(&ok_sdp_text(&offered)).expect("far side");
    let answered = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: call_id.into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: sdp_with_event(phone_addr, mux),
                profile: ProfileFlags::default(),
                association: None,
            },
        )
        .await;
    let near_media = sdp::parse(&ok_sdp_text(&answered)).expect("near side");
    Live {
        caller,
        phone,
        near: near_media.remote_rtp,
        far: far_media.remote_rtp,
        near_rtcp: near_media.remote_rtcp,
        phone_addr,
    }
}

pub(super) fn audio_packet(sequence: u16, ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 0x00];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&(u32::from(sequence) * 160).to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(&[0x7f; 160]);
    packet
}

pub(super) fn event_packet(sequence: u16, ssrc: u32, digit: u8) -> Vec<u8> {
    let mut packet = vec![0x80, 101];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 0x10, 0]);
    packet.extend_from_slice(&ssrc.to_be_bytes());
    // RFC 4733 §2.3: event, E/R/volume, duration.
    packet.extend_from_slice(&[digit, 0x8a, 0, 160]);
    packet
}

/// An RTCP sender report from `ssrc` with no reception blocks (RFC 3550 §6.4.1).
pub(super) fn sender_report(ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 200, 0, 6];
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(&[0xe7, 0x00, 0x00, 0x00, 0, 0, 0, 0]); // NTP
    packet.extend_from_slice(&[0, 0, 0, 160]); // RTP timestamp
    packet.extend_from_slice(&[0, 0, 0, 5, 0, 0, 3, 0x20]); // packet and octet counts
    packet
}

/// One record of a classic pcap file: wall-clock seconds, included and original length, the frame.
#[derive(Debug)]
pub(super) struct Record {
    pub(super) seconds: u32,
    pub(super) included: usize,
    pub(super) original: usize,
    pub(super) frame: Vec<u8>,
}

impl Record {
    /// The UDP payload kept in the record (a frame is Ethernet 14 + IPv4 20 + UDP 8).
    pub(super) fn payload(&self) -> &[u8] {
        &self.frame[42..]
    }

    pub(super) fn udp_destination_port(&self) -> u16 {
        u16::from_be_bytes([self.frame[36], self.frame[37]])
    }
}

pub(super) fn read_pcap(path: &Path) -> Vec<Record> {
    let bytes = std::fs::read(path).expect("pcap file");
    assert_eq!(&bytes[..4], &[0xd4, 0xc3, 0xb2, 0xa1], "libpcap magic");
    let mut records = Vec::new();
    let mut offset = 24;
    while offset < bytes.len() {
        let field = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let included = field(offset + 8) as usize;
        records.push(Record {
            seconds: field(offset),
            included,
            original: field(offset + 12) as usize,
            frame: bytes[offset + 16..offset + 16 + included].to_vec(),
        });
        offset += 16 + included;
    }
    records
}

async fn next_finalized(
    events: &mut crate::engine::event_router::ConnectionEvents,
) -> siphon_rtp_proto::PcapFinalized {
    for _ in 0..50 {
        match timeout(Duration::from_millis(200), events.recv_async()).await {
            Ok(Ok(Event::PcapFinalized(report))) => return report,
            Ok(Ok(_)) => continue,
            _ => break,
        }
    }
    panic!("a pcap_finalized event arrives");
}

async fn send_all(socket: &UdpSocket, to: SocketAddr, packets: &[Vec<u8>]) {
    for packet in packets {
        socket.send_to(packet, to).await.expect("send");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn finished_files(spool: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![spool.to_path_buf()];
    while let Some(folder) = stack.pop() {
        for entry in std::fs::read_dir(&folder).expect("read_dir").flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_offers_flag_captures_both_directions_and_the_file_is_final_only_when_reported() {
    let spool = tempfile::tempdir().expect("spool");
    let engine = engine_with_spool(spool.path());
    let mut events = engine.register_client(CLIENT);
    let call = live(&engine, "c1", true, Some(request("c1"))).await;
    assert!(engine.is_capturing("c1"), "the answer started the capture");

    send_all(
        &call.caller,
        call.near,
        &[
            audio_packet(1, 0x1111_1111),
            audio_packet(2, 0x1111_1111),
            event_packet(3, 0x1111_1111, 5),
            sender_report(0x1111_1111),
        ],
    )
    .await;
    send_all(&call.phone, call.far, &[audio_packet(1, 0x2222_2222)]).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let open = finished_files(spool.path());
    assert_eq!(open.len(), 1, "{open:?}");
    assert!(
        open[0].to_string_lossy().ends_with(".media.pcap.part"),
        "a running capture is a .part: {open:?}"
    );

    let stopped = engine
        .handle(
            CLIENT,
            Command::StopCapture(CaptureStop {
                call_id: "c1".into(),
                from_tag: "a".into(),
            }),
        )
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let report = next_finalized(&mut events).await;
    assert_eq!(report.reason, CaptureEndReason::Stopped);
    assert_eq!(report.name, "c1");
    assert_eq!(report.dropped, 0);
    assert!(
        report.path.ends_with("/c1.node-1.media.pcap"),
        "{}",
        report.path
    );
    assert_eq!(
        finished_files(spool.path()),
        vec![PathBuf::from(&report.path)]
    );

    let records = read_pcap(Path::new(&report.path));
    assert_eq!(records.len() as u64, report.packets);
    assert_eq!(records.len(), 5, "{records:?}");
    // Header-only audio keeps 12 bytes and the full wire length; telephone events and RTCP are whole.
    let kinds: Vec<(usize, usize)> = records
        .iter()
        .map(|r| (r.included - 42, r.original - 42))
        .collect();
    let mut audio = 0;
    let mut event = 0;
    let mut report_seen = 0;
    for (included, original) in kinds {
        match (included, original) {
            (12, 172) => audio += 1,
            (16, 16) => event += 1,
            (28, 28) => report_seen += 1,
            other => panic!("unexpected record lengths {other:?}"),
        }
    }
    assert_eq!((audio, event, report_seen), (3, 1, 1));
    // Wall-clock dates, not a since-boot clock.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("epoch")
        .as_secs() as u32;
    assert!(records.iter().all(|r| r.seconds.abs_diff(now) < 60));
    // A stopped call is still a call: the relay went back to the kernel path and the call is up.
    assert!(!engine.is_capturing("c1"));
    assert_eq!(engine.capture_state_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_deleted_while_captured_closes_the_file_and_says_so() {
    let spool = tempfile::tempdir().expect("spool");
    let engine = engine_with_spool(spool.path());
    let mut events = engine.register_client(CLIENT);
    let call = live(&engine, "c2", true, Some(request("c2"))).await;
    send_all(&call.caller, call.near, &[audio_packet(1, 0x1111_1111)]).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let deleted = engine
        .handle(
            CLIENT,
            Command::Delete {
                call_id: "c2".into(),
                from_tag: "a".into(),
                to_tag: None,
            },
        )
        .await;
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
    let report = next_finalized(&mut events).await;
    assert_eq!(report.reason, CaptureEndReason::CallDeleted);
    assert_eq!(report.packets, 1);
    assert_eq!(engine.capture_state_count(), 0);
    assert_eq!(engine.media().call_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_capture_started_mid_call_covers_the_rest_of_it_and_stop_is_idempotent() {
    let spool = tempfile::tempdir().expect("spool");
    let engine = engine_with_spool(spool.path());
    let mut events = engine.register_client(CLIENT);
    let call = live(&engine, "c3", true, None).await;
    assert!(!engine.is_capturing("c3"));
    send_all(&call.caller, call.near, &[audio_packet(1, 0x1111_1111)]).await;

    let started = engine
        .handle(
            CLIENT,
            Command::StartCapture(CaptureStart {
                call_id: "c3".into(),
                from_tag: "a".into(),
                capture: CaptureRequest {
                    name: "late".into(),
                    payload: CapturePayloadPolicy {
                        audio: CapturePayload::HeaderOnly,
                        dtmf: CapturePayload::HeaderOnly,
                        text: CapturePayload::Full,
                    },
                },
            }),
        )
        .await;
    assert!(matches!(started, CmdResult::Ok { .. }), "{started:?}");
    assert!(engine.is_capturing("c3"));
    // The same name again is the same capture; another name is refused.
    let again = engine
        .handle(
            CLIENT,
            Command::StartCapture(CaptureStart {
                call_id: "c3".into(),
                from_tag: "a".into(),
                capture: request("late"),
            }),
        )
        .await;
    assert!(matches!(again, CmdResult::Ok { .. }), "{again:?}");
    let other = engine
        .handle(
            CLIENT,
            Command::StartCapture(CaptureStart {
                call_id: "c3".into(),
                from_tag: "a".into(),
                capture: request("other"),
            }),
        )
        .await;
    assert!(matches!(other, CmdResult::Error { .. }), "{other:?}");

    send_all(
        &call.caller,
        call.near,
        &[
            audio_packet(2, 0x1111_1111),
            event_packet(3, 0x1111_1111, 9),
        ],
    )
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    for _ in 0..2 {
        let stopped = engine
            .handle(
                CLIENT,
                Command::StopCapture(CaptureStop {
                    call_id: "c3".into(),
                    from_tag: "a".into(),
                }),
            )
            .await;
        assert!(
            matches!(stopped, CmdResult::Ok { .. }),
            "idempotent: {stopped:?}"
        );
    }
    let report = next_finalized(&mut events).await;
    assert_eq!(report.name, "late");
    let records = read_pcap(Path::new(&report.path));
    // The packet before the start is not in it; the audio is header-only and the event too.
    assert_eq!(records.len(), 2, "{records:?}");
    assert!(records.iter().all(|record| record.included - 42 == 12));
    assert!(events.try_recv().is_err(), "exactly one report per capture");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_without_a_spool_refuses_a_capture_and_a_ceiling_refuses_full_audio() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_phone, audio) = phone().await;
    let refused = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: "n1".into(),
                from_tag: "a".into(),
                sdp: sdp_for(audio, false),
                profile: ProfileFlags {
                    capture: Some(request("n1")),
                    ..ProfileFlags::default()
                },
                association: None,
            },
        )
        .await;
    let CmdResult::Error { reason } = refused else {
        panic!("refused");
    };
    assert!(reason.contains("no pcap spool"), "{reason}");
    assert_eq!(engine.session_count(), 0, "nothing allocated");

    let spool = tempfile::tempdir().expect("spool");
    let engine = engine_with_spool(spool.path());
    let full_audio = CaptureRequest {
        name: "n2".into(),
        payload: CapturePayloadPolicy {
            audio: CapturePayload::Full,
            ..CapturePayloadPolicy::default()
        },
    };
    let refused = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: "n2".into(),
                from_tag: "a".into(),
                sdp: sdp_for(audio, false),
                profile: ProfileFlags {
                    capture: Some(full_audio),
                    ..ProfileFlags::default()
                },
                association: None,
            },
        )
        .await;
    let CmdResult::Error { reason } = refused else {
        panic!("refused");
    };
    assert!(reason.contains("pcap_audio_max"), "{reason}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_report_on_a_separate_rtcp_port_is_captured_and_still_reaches_the_other_party() {
    let spool = tempfile::tempdir().expect("spool");
    let engine = engine_with_spool(spool.path());
    let mut events = engine.register_client(CLIENT);
    let call = live(&engine, "c4", false, Some(request("c4"))).await;
    assert_ne!(call.near_rtcp, call.near, "the call has its own RTCP port");
    let phone_rtcp = UdpSocket::bind(call.phone_addr_rtcp())
        .await
        .expect("the phone's RTCP port");

    send_all(&call.caller, call.near, &[audio_packet(1, 0x1111_1111)]).await;
    let report_bytes = sender_report(0x1111_1111);
    call.caller
        .send_to(&report_bytes, call.near_rtcp)
        .await
        .expect("send report");
    let mut buffer = [0u8; 256];
    let (length, _) = timeout(Duration::from_secs(2), phone_rtcp.recv_from(&mut buffer))
        .await
        .expect("the report is relayed while captured")
        .expect("recv");
    assert_eq!(&buffer[..length], &report_bytes[..]);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let stopped = engine
        .handle(
            CLIENT,
            Command::StopCapture(CaptureStop {
                call_id: "c4".into(),
                from_tag: "a".into(),
            }),
        )
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let report = next_finalized(&mut events).await;
    let records = read_pcap(Path::new(&report.path));
    let reports: Vec<&Record> = records
        .iter()
        .filter(|record| record.payload().get(1) == Some(&200))
        .collect();
    assert_eq!(reports.len(), 1, "{records:?}");
    assert_eq!(reports[0].payload(), &report_bytes[..], "kept whole");
    assert_eq!(reports[0].udp_destination_port(), call.near_rtcp.port());
}

/// Whatever way a capture ends, nothing is left behind: no session, no pending flag, no companion
/// route, no promotion, no media actor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn completed_stopped_and_deleted_captures_leave_no_state_behind() {
    let spool = tempfile::tempdir().expect("spool");
    let engine = engine_with_spool(spool.path());
    let mut events = engine.register_client(CLIENT);
    let baseline_routes = engine.media().route_count();
    for round in 0..4 {
        let call_id = format!("leak-{round}");
        let call = live(&engine, &call_id, round % 2 == 0, Some(request(&call_id))).await;
        send_all(&call.caller, call.near, &[audio_packet(1, 0x1111_1111)]).await;
        if round % 2 == 0 {
            let stopped = engine
                .handle(
                    CLIENT,
                    Command::StopCapture(CaptureStop {
                        call_id: call_id.clone(),
                        from_tag: "a".into(),
                    }),
                )
                .await;
            assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
        }
        let deleted = engine
            .handle(
                CLIENT,
                Command::Delete {
                    call_id: call_id.clone(),
                    from_tag: "a".into(),
                    to_tag: None,
                },
            )
            .await;
        assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
        let report = next_finalized(&mut events).await;
        assert!(
            matches!(
                report.reason,
                CaptureEndReason::Stopped | CaptureEndReason::CallDeleted
            ),
            "{report:?}"
        );
        assert_eq!(engine.capture_state_count(), 0, "round {round}");
        assert_eq!(engine.media().call_count(), 0, "round {round}");
        assert_eq!(
            engine.media().route_count(),
            baseline_routes,
            "round {round}"
        );
        assert_eq!(engine.session_count(), 0, "round {round}");
    }
    let names = finished_files(spool.path());
    assert_eq!(names.len(), 4, "{names:?}");
    assert!(names
        .iter()
        .all(|path| path.to_string_lossy().ends_with(".media.pcap")));
    assert_eq!(engine.pcap_gauges().active, 0);
    assert_eq!(engine.pcap_gauges().files_finalized, 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_capture_flag_on_a_far_offer_is_refused_by_name() {
    let spool = tempfile::tempdir().expect("spool");
    let engine = engine_with_spool(spool.path());
    let _call = live(&engine, "c5", true, None).await;
    let flagged = ProfileFlags {
        capture: Some(request("c5")),
        ..ProfileFlags::default()
    };
    let far = engine
        .handle(
            CLIENT,
            Command::OfferFar {
                call_id: "c5".into(),
                from_tag: "a".into(),
                profile: flagged,
            },
        )
        .await;
    match far {
        CmdResult::Error { reason } => assert!(reason.contains("capture"), "{reason}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// Wireshark, a decoder that shares none of our code, reads the spool file back: every RTP field we
/// meant to write, the telephone events, the RTCP sender report, the original lengths of the
/// header-only records, and a wall-clock timestamp. Skips when `tshark` is not installed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wireshark_reads_the_spool_file_back_field_for_field() {
    use std::process::Command as Process;
    if !Process::new("tshark")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
    {
        eprintln!("skipping: tshark is not installed");
        return;
    }
    let spool = tempfile::tempdir().expect("spool");
    let engine = engine_with_spool(spool.path());
    let mut events = engine.register_client(CLIENT);
    let call = live(&engine, "w1", false, Some(request("w1"))).await;
    send_all(
        &call.caller,
        call.near,
        &[
            audio_packet(10, 0x1111_1111),
            audio_packet(11, 0x1111_1111),
            event_packet(12, 0x1111_1111, 7),
        ],
    )
    .await;
    call.caller
        .send_to(&sender_report(0x1111_1111), call.near_rtcp)
        .await
        .expect("report");
    send_all(&call.phone, call.far, &[audio_packet(20, 0x2222_2222)]).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let stopped = engine
        .handle(
            CLIENT,
            Command::StopCapture(CaptureStop {
                call_id: "w1".into(),
                from_tag: "a".into(),
            }),
        )
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let report = next_finalized(&mut events).await;

    let tshark = |extra: &[&str]| -> String {
        let output = Process::new("tshark")
            .args(["-r", &report.path])
            .args(["-d", &format!("udp.port=={},rtp", call.near.port())])
            .args(["-d", &format!("udp.port=={},rtp", call.far.port())])
            .args(["-d", &format!("udp.port=={},rtcp", call.near_rtcp.port())])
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
        "no record is malformed, header-only ones included"
    );
    let fields = tshark(&[
        "-Y",
        "rtp",
        "-T",
        "fields",
        "-e",
        "rtp.seq",
        "-e",
        "rtp.ssrc",
        "-e",
        "rtp.p_type",
        "-e",
        "rtpevent.event_id",
        "-e",
        "udp.length",
        "-e",
        "frame.len",
        "-e",
        "frame.cap_len",
    ]);
    let mut rows: Vec<Vec<&str>> = fields
        .lines()
        .map(|line| line.split('\t').collect())
        .collect();
    rows.sort();
    assert_eq!(rows.len(), 4, "{fields}");
    // seq, ssrc, payload type, event id, UDP length, frame length, captured length
    assert_eq!(rows[0][..3], ["10", "0x11111111", "0"]);
    assert_eq!(
        (rows[0][4], rows[0][5], rows[0][6]),
        ("180", "214", "54"),
        "header-only audio"
    );
    assert_eq!(rows[1][..3], ["11", "0x11111111", "0"]);
    assert_eq!(
        rows[2][..4],
        ["12", "0x11111111", "101", "7"],
        "the event, whole"
    );
    assert_eq!(rows[3][..3], ["20", "0x22222222", "0"]);

    let rtcp = tshark(&[
        "-Y",
        "rtcp",
        "-T",
        "fields",
        "-e",
        "rtcp.pt",
        "-e",
        "rtcp.senderssrc",
    ]);
    assert_eq!(rtcp.trim(), "200\t0x11111111", "the sender report, decoded");

    let times = tshark(&["-T", "fields", "-e", "frame.time_epoch"]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("epoch")
        .as_secs_f64();
    for line in times.lines() {
        let stamp: f64 = line.parse().expect("epoch seconds");
        assert!(
            (now - stamp).abs() < 60.0,
            "wall-clock stamp {stamp} vs now {now}"
        );
    }
}

/// The RFC 4103 text stream of a captured call is in the file whole (text is kept in full by
/// default), and still reaches the far party.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_text_stream_of_a_captured_call_is_in_the_file_and_still_relayed() {
    use crate::srtp_bridge::run_redirect_dispatcher_with_text;
    let spool = tempfile::tempdir().expect("spool");
    let engine = engine_with_spool(spool.path());
    let mut events = engine.register_client(CLIENT);
    tokio::spawn(run_redirect_dispatcher_with_text(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.text(),
        engine.udptl(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let (caller_audio, caller_audio_addr) = phone().await;
    let (caller_text, caller_text_addr) = phone().await;
    let (callee_audio, callee_audio_addr) = phone().await;
    let (callee_text, callee_text_addr) = phone().await;
    let _ = (&caller_audio, &callee_audio);
    let audio_text_sdp = |audio: SocketAddr, text: SocketAddr| {
        format!(
            "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
             m=audio {aport} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n\
             m=text {tport} RTP/AVP 98 99\r\na=rtpmap:98 red/1000\r\na=rtpmap:99 t140/1000\r\n",
            ip = audio.ip(),
            aport = audio.port(),
            tport = text.port(),
        )
    };
    let offered = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: "t1".into(),
                from_tag: "a".into(),
                sdp: audio_text_sdp(caller_audio_addr, caller_text_addr),
                profile: ProfileFlags {
                    capture: Some(request("t1")),
                    ..ProfileFlags::default()
                },
                association: None,
            },
        )
        .await;
    let far_text = sdp::parse(&ok_sdp_text(&offered))
        .expect("far side")
        .text
        .expect("text anchored")
        .remote_rtp;
    let answered = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "t1".into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: audio_text_sdp(callee_audio_addr, callee_text_addr),
                profile: ProfileFlags::default(),
                association: None,
            },
        )
        .await;
    let near_text = sdp::parse(&ok_sdp_text(&answered))
        .expect("near side")
        .text
        .expect("text anchored")
        .remote_rtp;
    assert!(engine.is_capturing("t1"));

    let mut text = vec![0x80, 98, 0, 1, 0, 0, 0, 0];
    text.extend_from_slice(&0x0a0a_7e77_u32.to_be_bytes());
    text.extend_from_slice(&[0x63, b'h', b'i']);
    caller_text
        .send_to(&text, near_text)
        .await
        .expect("send text");
    let mut buffer = [0u8; 256];
    let (length, _) = timeout(Duration::from_secs(2), callee_text.recv_from(&mut buffer))
        .await
        .expect("the text is relayed while captured")
        .expect("recv");
    assert_eq!(&buffer[..length], &text[..]);
    let _ = far_text;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let stopped = engine
        .handle(
            CLIENT,
            Command::StopCapture(CaptureStop {
                call_id: "t1".into(),
                from_tag: "a".into(),
            }),
        )
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    let report = next_finalized(&mut events).await;
    let records = read_pcap(Path::new(&report.path));
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].payload(), &text[..], "text is kept whole");
    assert_eq!(records[0].udp_destination_port(), near_text.port());
    assert_eq!(engine.capture_state_count(), 0);
}

/// Make every write of the capture named `name` fail, as a full disk would.
fn fail_writes_of(name: &str) {
    crate::pcap_spool::writer::FAILING_PATHS
        .lock()
        .expect("markers")
        .push(format!("/{name}."));
}

async fn stop_capture(engine: &Engine<UdpLoopbackDatapath>, call_id: &str) {
    let stopped = engine
        .handle(
            CLIENT,
            Command::StopCapture(CaptureStop {
                call_id: call_id.into(),
                from_tag: "a".into(),
            }),
        )
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
}

/// How a capture ends, for the tests that check the call goes back to the kernel path.
#[derive(Clone, Copy, Debug)]
enum Ending {
    Stop,
    WriteError,
}

async fn end_capture_of(
    engine: &Engine<UdpLoopbackDatapath>,
    events: &mut crate::engine::event_router::ConnectionEvents,
    call: &Live,
    call_id: &str,
    name: &str,
    ending: Ending,
) {
    match ending {
        Ending::Stop => {
            stop_capture(engine, call_id).await;
            let report = next_finalized(events).await;
            assert_eq!(report.reason, CaptureEndReason::Stopped);
        }
        Ending::WriteError => {
            fail_writes_of(name);
            send_all(&call.caller, call.near, &[audio_packet(1, 0x1111_1111)]).await;
            let report = next_finalized(events).await;
            assert_eq!(report.reason, CaptureEndReason::WriteError);
            // The writer ended on its own; the engine's sweep ends the call's side of the capture.
            assert!(engine.is_capturing(call_id), "not reaped yet");
            engine.reap_failed_captures().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_capture_that_ends_gives_the_call_back_to_the_kernel_path_when_it_was_the_only_hold() {
    for (round, ending) in [Ending::Stop, Ending::WriteError].into_iter().enumerate() {
        let spool = tempfile::tempdir().expect("spool");
        let engine = engine_with_spool(spool.path());
        let mut events = engine.register_client(CLIENT);
        let call_id = format!("only-{round}");
        let call = live(&engine, &call_id, round == 0, Some(request(&call_id))).await;
        assert!(
            engine.media().is_media_call(&call_id),
            "{ending:?}: a captured call runs in userspace"
        );
        let routes_while_captured = engine.media().route_count();
        end_capture_of(&engine, &mut events, &call, &call_id, &call_id, ending).await;
        assert!(!engine.is_capturing(&call_id), "{ending:?}");
        assert!(
            !engine.media().is_media_call(&call_id),
            "{ending:?}: back on the kernel path"
        );
        assert!(
            engine.media().route_count() < routes_while_captured || routes_while_captured == 0,
            "{ending:?}: the companion RTCP routes went with the capture"
        );
        assert_eq!(engine.capture_state_count(), 0, "{ending:?}");
        // The call itself is untouched: media still relays.
        let probe = audio_packet(9, 0x1111_1111);
        call.caller.send_to(&probe, call.near).await.expect("send");
        let mut buffer = [0u8; 256];
        loop {
            // Packets sent before the capture ended may still be queued ahead of the probe.
            let (length, _) = timeout(Duration::from_secs(2), call.phone.recv_from(&mut buffer))
                .await
                .unwrap_or_else(|_| panic!("{ending:?}: the call still relays"))
                .expect("recv");
            if buffer[..length] == probe[..] {
                break;
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_capture_that_ends_leaves_the_call_in_userspace_while_another_hold_remains() {
    for (round, ending) in [Ending::Stop, Ending::WriteError].into_iter().enumerate() {
        let spool = tempfile::tempdir().expect("spool");
        let engine = engine_with_spool(spool.path());
        let mut events = engine.register_client(CLIENT);
        let call_id = format!("other-{round}");
        let call = live(&engine, &call_id, true, Some(request(&call_id))).await;
        engine
            .hold_in_userspace(&call_id, PromotionReason::DtmfBlock, PromoteMode::RelayOnly)
            .await
            .expect("another hold");
        end_capture_of(&engine, &mut events, &call, &call_id, &call_id, ending).await;
        assert!(
            engine.media().is_media_call(&call_id),
            "{ending:?}: the other hold keeps the call in userspace"
        );
        assert_eq!(engine.capture_state_count(), 0, "{ending:?}");
        // Releasing the last hold then demotes it: the capture left nothing behind.
        engine
            .release_userspace_hold(&call_id, PromotionReason::DtmfBlock)
            .await;
        assert!(
            !engine.media().is_media_call(&call_id),
            "{ending:?}: nothing holds it any more"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_error_close_leaves_no_state_behind_in_a_run_of_calls() {
    let spool = tempfile::tempdir().expect("spool");
    let engine = engine_with_spool(spool.path());
    let mut events = engine.register_client(CLIENT);
    let baseline_routes = engine.media().route_count();
    for round in 0..3 {
        let call_id = format!("werr-{round}");
        let call = live(&engine, &call_id, round % 2 == 0, Some(request(&call_id))).await;
        end_capture_of(
            &engine,
            &mut events,
            &call,
            &call_id,
            &call_id,
            Ending::WriteError,
        )
        .await;
        let deleted = engine
            .handle(
                CLIENT,
                Command::Delete {
                    call_id: call_id.clone(),
                    from_tag: "a".into(),
                    to_tag: None,
                },
            )
            .await;
        assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
        assert_eq!(engine.capture_state_count(), 0, "round {round}");
        assert_eq!(engine.media().call_count(), 0, "round {round}");
        assert_eq!(
            engine.media().route_count(),
            baseline_routes,
            "round {round}"
        );
        assert_eq!(engine.session_count(), 0, "round {round}");
        let reports = events
            .try_iter()
            .filter(|event| matches!(event, Event::PcapFinalized(_)))
            .count();
        assert_eq!(reports, 0, "exactly one report per capture, round {round}");
    }
    assert_eq!(engine.pcap_gauges().active, 0);
}

async fn advertised_features(engine: &Engine<UdpLoopbackDatapath>) -> Vec<String> {
    let CmdResult::NodeInfo { node } = engine.handle(CLIENT, Command::NodeInfo).await else {
        panic!("node_info answers a node");
    };
    node.features
}

#[tokio::test]
async fn node_info_advertises_capture_only_where_a_spool_is_configured() {
    let without = advertised_features(&Engine::new(UdpLoopbackDatapath::new())).await;
    assert!(
        !without.iter().any(|name| name.starts_with("pcap_capture")),
        "a node without a spool refuses every capture, so it advertises none: {without:?}"
    );

    let spool = tempfile::tempdir().expect("spool dir");
    let header_only = advertised_features(&engine_with_spool(spool.path())).await;
    assert!(header_only.iter().any(|name| name == "pcap_capture"));
    assert!(
        !header_only
            .iter()
            .any(|name| name == "pcap_capture_audio_full"),
        "the default ceiling refuses full audio, so it is not advertised"
    );

    let mut config = SpoolConfig::new(spool.path());
    config.audio_max = CapturePayload::Full;
    let full =
        advertised_features(&Engine::new(UdpLoopbackDatapath::new()).with_pcap_spool(config)).await;
    assert!(full.iter().any(|name| name == "pcap_capture"));
    assert!(full.iter().any(|name| name == "pcap_capture_audio_full"));
}
