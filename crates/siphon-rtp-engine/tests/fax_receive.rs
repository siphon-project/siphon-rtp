//! `fax_receive` on an engine-answered single-leg call, over the UDP-loopback datapath.
//!
//! The caller is a live T.38 fax sender (the fax crate's sending terminal, run in real time on its
//! own UDP socket): it answers the engine's T.38 answer the way a gateway would, and the engine's
//! receiving terminal is checked against it end to end: the switch from audio keeps the call, the
//! events arrive in order, and the TIFF Class F file written to disk carries the sent rows. Whether
//! the terminals interoperate with another implementation is the fax crate's own test, against
//! spandsp's sessions.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use siphon_rtp_datapath::Datapath as _;
use siphon_rtp_engine::srtp_bridge::run_redirect_dispatcher_with_text;
use siphon_rtp_engine::{ClientId, Engine};
use siphon_rtp_fax::t30::{Coding, TransmitterConfig};
use siphon_rtp_fax::t4::{EncoderConfig, PageDecoder, PageEncoder};
use siphon_rtp_fax::terminal::{LinkConfig, SendingConfig, SendingEvent, SendingTerminal};
use siphon_rtp_fax::tiff::{Document, FaxQuality, PagePreparer, TiffWriter, WrittenPage};
use siphon_rtp_proto::{
    CmdResult, Command, Event, FaxCompression, FaxFailReason, FaxPageResult, FaxTransport,
    PlayMediaSource, ProfileFlags,
};
use tokio::net::UdpSocket;
use tokio::time::{timeout, Instant};

type Datapath = siphon_rtp_datapath::udp::UdpLoopbackDatapath;

const CLIENT: ClientId = ClientId(1);
const CALL: &str = "fax-call";
const FROM_TAG: &str = "caller";
/// The SIP `Call-ID` a controller hands `fax_receive` (RFC 3261 §20.8 example form).
const SIP_CALL_ID: &str = "a84b4c76e66710@pc33.example.com";
const WIDTH: u16 = 1728;
const LINES: u32 = 120;

struct Rig {
    engine: Engine<Datapath>,
    events: siphon_rtp_engine::engine::ConnectionEvents,
    directory: PathBuf,
}

impl Rig {
    async fn new(name: &str) -> Self {
        let engine = Engine::new(Datapath::new());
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
        let (_generation, events) = engine.register_client_generation(CLIENT);
        let directory =
            std::env::temp_dir().join(format!("siphon-rtp-fax-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        Self {
            engine,
            events,
            directory,
        }
    }

    async fn send(&self, command: Command) -> CmdResult {
        self.engine.handle(CLIENT, command).await
    }

    async fn answer_local(&self, sdp: String) -> CmdResult {
        self.answer_local_with(sdp, ProfileFlags::default()).await
    }

    async fn answer_local_with(&self, sdp: String, profile: ProfileFlags) -> CmdResult {
        self.send(Command::AnswerLocal {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            sdp,
            profile,
        })
        .await
    }

    /// An answered call whose audio comes from a socket of its own.
    async fn answered_call(&self) -> UdpSocket {
        let audio = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let result = self
            .answer_local(audio_sdp(audio.local_addr().unwrap()))
            .await;
        assert!(
            matches!(result, CmdResult::Ok { sdp: Some(_), .. }),
            "{result:?}"
        );
        audio
    }

    /// Arm with the verb's own `sip_call_id` ([`SIP_CALL_ID`]).
    async fn arm(&self, path: &Path) -> String {
        self.arm_with(path, Some(SIP_CALL_ID)).await
    }

    async fn arm_with(&self, path: &Path, sip_call_id: Option<&str>) -> String {
        match self
            .send(Command::FaxReceive {
                call_id: CALL.into(),
                from_tag: FROM_TAG.into(),
                path: path.display().to_string(),
                local_station_id: Some("0002".into()),
                ecm: None,
                max_rate_bps: None,
                sip_call_id: sip_call_id.map(str::to_string),
            })
            .await
        {
            CmdResult::Ok {
                fax_id: Some(fax_id),
                ..
            } => fax_id,
            other => panic!("fax_receive refused: {other:?}"),
        }
    }

    async fn next_event(&mut self) -> Event {
        timeout(Duration::from_secs(60), self.events.recv_async())
            .await
            .expect("an event in time")
            .expect("the event channel is open")
    }

    /// The next fax event, skipping the call's others (media started and the like).
    async fn next_fax_event(&mut self) -> Event {
        loop {
            let event = self.next_event().await;
            if matches!(
                event,
                Event::FaxTransportChanged { .. }
                    | Event::FaxPage { .. }
                    | Event::FaxCompleted { .. }
                    | Event::FaxFailed { .. }
            ) {
                return event;
            }
        }
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn audio_sdp(address: SocketAddr) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=rtcp-mux\r\na=sendrecv\r\n",
        ip = address.ip(),
        port = address.port(),
    )
}

/// The re-offer a gateway sends when it hears CNG or V.21: the audio replaced by T.38.
fn t38_sdp(address: SocketAddr) -> String {
    format!(
        "v=0\r\no=- 1 2 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=image {port} udptl t38\r\na=T38FaxVersion:2\r\na=T38MaxBitRate:14400\r\n\
         a=T38FaxRateManagement:transferredTCF\r\na=T38FaxMaxBuffer:1800\r\n\
         a=T38FaxMaxDatagram:400\r\na=T38FaxUdpEC:t38UDPRedundancy\r\n",
        ip = address.ip(),
        port = address.port(),
    )
}

/// The engine's image address in its T.38 answer, and the answer's T.38 attributes.
fn image_answer(result: &CmdResult) -> (SocketAddr, Vec<String>) {
    let CmdResult::Ok {
        sdp: Some(answer), ..
    } = result
    else {
        panic!("expected an answer, got {result:?}");
    };
    let parsed = match siphon_rtp_engine::sdp::parse_session(answer).unwrap() {
        siphon_rtp_engine::sdp::ParsedSdp::ImageOnly(image) => image,
        siphon_rtp_engine::sdp::ParsedSdp::Audio(_) => panic!("an image-only answer: {answer}"),
    };
    let attributes = answer
        .lines()
        .filter(|line| line.starts_with("a=T38"))
        .map(str::to_string)
        .collect();
    (parsed.remote, attributes)
}

/// A page of `LINES` fine lines with a diagonal band, as packed rows.
fn source_rows() -> Vec<Vec<u8>> {
    (0..LINES)
        .map(|line| {
            let mut row = vec![0u8; usize::from(WIDTH / 8)];
            let start = (line as usize * 9) % 1600;
            for pel in start..start + 64 {
                row[pel / 8] |= 0x80 >> (pel % 8);
            }
            row
        })
        .collect()
}

/// The source document: the rows coded MMR in a one-page TIFF Class F file.
fn source_document(rows: &[Vec<u8>]) -> Vec<u8> {
    let mut encoder = PageEncoder::new(EncoderConfig {
        coding: Coding::Mmr,
        width: WIDTH,
        one_dimensional_interval: 4,
        minimum_line_bits: 0,
    })
    .unwrap();
    let mut data = Vec::new();
    for row in rows {
        encoder.encode_row(row, &mut data).unwrap();
    }
    encoder.finish_page(&mut data);
    let mut file = Vec::new();
    let mut writer = TiffWriter::new(&mut file);
    writer
        .add_page(
            &mut file,
            &WrittenPage {
                coding: Coding::Mmr,
                fine: true,
                width: WIDTH,
                lines: LINES,
                data: &data,
                quality: FaxQuality::default(),
            },
        )
        .unwrap();
    file
}

/// Every row of the file's first page.
fn decoded_rows(file: &[u8]) -> Vec<Vec<u8>> {
    let document = Document::parse(file).unwrap();
    let page = &document.pages()[0];
    let mut decoder = PageDecoder::new(page.coding, page.width).unwrap();
    let mut rows = Vec::new();
    decoder
        .push(document.strip(page), &mut |row| rows.push(row.to_vec()))
        .unwrap();
    decoder.finish(&mut |row| rows.push(row.to_vec())).unwrap();
    rows
}

/// Run the sending fax machine on `socket` against `engine` until it is done.
async fn send_fax(socket: &UdpSocket, engine: SocketAddr, file: &[u8], ecm: bool) {
    let document = Document::parse(file).unwrap();
    let mut terminal = SendingTerminal::new(SendingConfig {
        link: LinkConfig {
            version: 2,
            redundancy: 2,
            max_datagram: 400,
        },
        transmitter: TransmitterConfig {
            local_ident: "0001".into(),
            pages: 1,
            ecm,
            ..TransmitterConfig::default()
        },
    })
    .unwrap();
    let mut preparer = PagePreparer::new().unwrap();
    let mut page = Vec::new();
    let mut out = Vec::new();
    let mut buffer = vec![0u8; 2048];
    let start = Instant::now();
    let now = || u64::try_from(start.elapsed().as_millis()).unwrap();
    terminal.start(now());
    while !terminal.is_done() {
        loop {
            out.clear();
            if !terminal.poll_transmit(now(), &mut out).unwrap() {
                break;
            }
            socket.send_to(&out, engine).await.unwrap();
        }
        while let Some(event) = terminal.poll_event() {
            if let SendingEvent::PageWanted(number) = event {
                let negotiated = terminal.negotiated().unwrap().clone();
                let source = &document.pages()[usize::try_from(number - 1).unwrap()];
                preparer
                    .prepare(&document, source, &negotiated, &mut page)
                    .unwrap();
                assert!(terminal.supply_page(number, &page, now()));
            }
        }
        let wait = terminal
            .next_deadline()
            .map_or(Duration::from_millis(100), |at| {
                Duration::from_millis(at.saturating_sub(now()))
            });
        tokio::select! {
            received = socket.recv_from(&mut buffer) => {
                let (length, _) = received.unwrap();
                terminal.receive(&buffer[..length], now()).unwrap();
            }
            () = tokio::time::sleep(wait) => terminal.tick(now()),
        }
        assert!(
            start.elapsed() < Duration::from_secs(90),
            "the session ran too long"
        );
    }
}

async fn receive_over_t38(ecm: bool) {
    let mut rig = Rig::new(if ecm { "ecm" } else { "no-ecm" }).await;
    let _audio = rig.answered_call().await;
    let path = rig.directory.join("received.tif");
    let fax_id = rig.arm(&path).await;
    let fax = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let switched = rig.answer_local(t38_sdp(fax.local_addr().unwrap())).await;
    let (engine_image, attributes) = image_answer(&switched);
    // The engine states its own parameters (T.38 Annex D §D.2.3.5), not the offer's.
    assert_eq!(
        attributes,
        [
            "a=T38FaxVersion:2",
            "a=T38MaxBitRate:14400",
            "a=T38FaxRateManagement:transferredTCF",
            "a=T38FaxMaxBuffer:1800",
            "a=T38FaxMaxDatagram:400",
            "a=T38FaxUdpEC:t38UDPRedundancy",
        ]
    );
    match rig.next_fax_event().await {
        Event::FaxTransportChanged {
            fax_id: id,
            sip_call_id,
            transport,
            ..
        } => {
            assert_eq!(id, fax_id);
            assert_eq!(sip_call_id.as_deref(), Some(SIP_CALL_ID));
            assert_eq!(transport, FaxTransport::T38);
        }
        other => panic!("expected the switch, got {other:?}"),
    }
    let rows = source_rows();
    send_fax(&fax, engine_image, &source_document(&rows), ecm).await;
    let page = match rig.next_fax_event().await {
        Event::FaxPage {
            page, sip_call_id, ..
        } => {
            assert_eq!(sip_call_id.as_deref(), Some(SIP_CALL_ID));
            page
        }
        other => panic!("expected the page, got {other:?}"),
    };
    assert_eq!(page.page, 1);
    assert_eq!(page.lines, LINES);
    assert_eq!(page.bad_lines, 0);
    assert_eq!(page.result, FaxPageResult::Confirmed);
    assert_eq!(page.y_resolution, 196);
    let expected = if ecm {
        FaxCompression::Mmr
    } else {
        FaxCompression::Mr
    };
    assert_eq!(page.compression, expected);
    match rig.next_fax_event().await {
        Event::FaxCompleted {
            fax_id: id,
            path: written,
            pages,
            remote_station_id,
            transport,
            rate_bps,
            ecm: ran_ecm,
            sip_call_id,
            ..
        } => {
            assert_eq!(id, fax_id);
            assert_eq!(sip_call_id.as_deref(), Some(SIP_CALL_ID));
            assert_eq!(written, path.display().to_string());
            assert_eq!(pages, [page]);
            assert_eq!(remote_station_id.as_deref(), Some("0001"));
            assert_eq!(transport, FaxTransport::T38);
            assert_eq!(rate_bps, 14_400);
            assert_eq!(ran_ecm, ecm);
        }
        other => panic!("expected completion, got {other:?}"),
    }
    // The file is in place, whole, and carries the rows sent; the temporary one is gone.
    let file = std::fs::read(&path).unwrap();
    assert_eq!(decoded_rows(&file), rows);
    // For a check by other TIFF readers (libtiff, Pillow) outside CI.
    if let Some(keep) = std::env::var_os("SIPHON_RTP_FAX_KEEP") {
        let name = if ecm {
            "engine-ecm.tif"
        } else {
            "engine-no-ecm.tif"
        };
        std::fs::copy(&path, Path::new(&keep).join(name)).unwrap();
    }
    assert!(!rig.directory.join("received.tif.partial").exists());
    // The call was switched, never replaced: it is the same call, and its fax is over.
    match rig
        .send(Command::Query {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            to_tag: None,
        })
        .await
    {
        CmdResult::Ok { fax, .. } => assert_eq!(fax, None),
        other => panic!("query: {other:?}"),
    }
    assert!(rig.engine.udptl().terminals().len() <= 1);
    let deleted = rig
        .send(Command::Delete {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            to_tag: None,
        })
        .await;
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
    assert!(rig.engine.udptl().terminals().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fax_sent_with_ecm_after_a_switch_to_t38_is_written_to_the_file() {
    receive_over_t38(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fax_sent_without_ecm_after_a_switch_to_t38_is_written_to_the_file() {
    receive_over_t38(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_image_only_re_offer_on_an_unarmed_call_is_refused() {
    let rig = Rig::new("unarmed").await;
    let _audio = rig.answered_call().await;
    let result = rig
        .answer_local(t38_sdp("127.0.0.1:40000".parse().unwrap()))
        .await;
    let CmdResult::Error { reason } = result else {
        panic!("refused, got {result:?}");
    };
    assert!(
        reason.starts_with("answer_local: fax-not-armed:"),
        "{reason}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_path_or_rate_is_refused_and_a_second_arm_too() {
    let rig = Rig::new("refusals").await;
    let _audio = rig.answered_call().await;
    let refusal = |result: CmdResult| match result {
        CmdResult::Error { reason } => reason,
        other => panic!("refused, got {other:?}"),
    };
    let receive = |path: String, max_rate_bps: Option<u32>| Command::FaxReceive {
        call_id: CALL.into(),
        from_tag: FROM_TAG.into(),
        path,
        local_station_id: None,
        ecm: None,
        max_rate_bps,
        sip_call_id: None,
    };
    let reason = refusal(rig.send(receive("relative.tif".into(), None)).await);
    assert!(reason.starts_with("fax_receive: fax-bad-path:"), "{reason}");
    let missing = rig.directory.join("missing").join("in.tif");
    let reason = refusal(rig.send(receive(missing.display().to_string(), None)).await);
    assert!(reason.starts_with("fax_receive: fax-bad-path:"), "{reason}");
    let path = rig.directory.join("in.tif").display().to_string();
    let reason = refusal(rig.send(receive(path.clone(), Some(2_399))).await);
    assert!(reason.starts_with("fax_receive: fax-bad-rate:"), "{reason}");
    for bad in [String::new(), "has space".into(), "x".repeat(257)] {
        let mut command = receive(path.clone(), None);
        if let Command::FaxReceive { sip_call_id, .. } = &mut command {
            *sip_call_id = Some(bad);
        }
        let reason = refusal(rig.send(command).await);
        assert!(
            reason.starts_with("fax_receive: fax-bad-sip-call-id:"),
            "{reason}"
        );
    }
    let _ = rig.arm(Path::new(&path)).await;
    let reason = refusal(rig.send(receive(path, None)).await);
    assert!(
        reason.starts_with("fax_receive: fax-already-armed:"),
        "{reason}"
    );
    // Nothing talks over an armed fax.
    let reason = refusal(
        rig.send(Command::PlayMedia {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            to_tag: None,
            source: PlayMediaSource::Tone {
                tone: "440/100".into(),
            },
            repeat_times: None,
            start_pos_ms: None,
            duration_ms: None,
            overlay: false,
            gain_decibels: None,
        })
        .await,
    );
    assert!(reason.starts_with("play_media: fax-active:"), "{reason}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_or_a_delete_before_the_switch_fails_the_fax_and_leaves_no_file() {
    let mut rig = Rig::new("stop").await;
    let _audio = rig.answered_call().await;
    let path = rig.directory.join("stopped.tif");
    let fax_id = rig.arm(&path).await;
    assert!(rig.directory.join("stopped.tif.partial").exists());
    let wrong = rig
        .send(Command::FaxStop {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            fax_id: "fax-unknown".into(),
        })
        .await;
    assert!(
        matches!(&wrong, CmdResult::Error { reason } if reason.starts_with("fax_stop: fax-unknown-id:")),
        "{wrong:?}"
    );
    let stopped = rig
        .send(Command::FaxStop {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            fax_id: fax_id.clone(),
        })
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    match rig.next_fax_event().await {
        Event::FaxFailed {
            fax_id: id,
            reason,
            pages_transferred,
            partial_path,
            ..
        } => {
            assert_eq!(id, fax_id);
            assert_eq!(reason, FaxFailReason::Stopped);
            assert_eq!(pages_transferred, 0);
            assert_eq!(partial_path, None);
        }
        other => panic!("expected the failure, got {other:?}"),
    }
    assert!(!rig.directory.join("stopped.tif.partial").exists());
    // Armed again, then the call ends.
    let fax_id = rig.arm(&path).await;
    let deleted = rig
        .send(Command::Delete {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            to_tag: None,
        })
        .await;
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
    match rig.next_fax_event().await {
        Event::FaxFailed {
            fax_id: id, reason, ..
        } => {
            assert_eq!(id, fax_id);
            assert_eq!(reason, FaxFailReason::CallEnded);
        }
        other => panic!("expected the failure, got {other:?}"),
    }
    assert!(!rig.directory.join("stopped.tif.partial").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_mid_fax_stops_the_terminal_and_reports_call_ended() {
    let mut rig = Rig::new("delete-mid").await;
    let _audio = rig.answered_call().await;
    let path = rig.directory.join("cut.tif");
    let fax_id = rig.arm(&path).await;
    let fax = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let switched = rig.answer_local(t38_sdp(fax.local_addr().unwrap())).await;
    let (engine_image, _) = image_answer(&switched);
    assert!(matches!(
        rig.next_fax_event().await,
        Event::FaxTransportChanged { .. }
    ));
    // The engine answers on its own: CED, then its DIS arrives on the caller's socket.
    let mut buffer = [0u8; 2048];
    let (_, from) = timeout(Duration::from_secs(10), fax.recv_from(&mut buffer))
        .await
        .expect("the engine's terminal answers")
        .unwrap();
    assert_eq!(from, engine_image);
    match rig
        .send(Command::Query {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            to_tag: None,
        })
        .await
    {
        CmdResult::Ok { fax: Some(fax), .. } => {
            assert_eq!(fax.fax_id, fax_id);
            assert_eq!(fax.transport, Some(FaxTransport::T38));
            assert_eq!(fax.pages, 0);
        }
        other => panic!("query: {other:?}"),
    }
    let deleted = rig
        .send(Command::Delete {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            to_tag: None,
        })
        .await;
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
    match rig.next_fax_event().await {
        Event::FaxFailed {
            fax_id: id,
            reason,
            partial_path,
            ..
        } => {
            assert_eq!(id, fax_id);
            assert_eq!(reason, FaxFailReason::CallEnded);
            assert_eq!(partial_path, None);
        }
        other => panic!("expected the failure, got {other:?}"),
    }
    assert!(rig.engine.udptl().terminals().is_empty());
    assert!(!path.exists());
    assert!(!rig.directory.join("cut.tif.partial").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_controller_that_re_offers_switches_the_armed_call_the_same_way() {
    let mut rig = Rig::new("reoffer").await;
    let _audio = rig.answered_call().await;
    let reoffer = |sdp: String| Command::Reoffer {
        call_id: CALL.into(),
        from_tag: FROM_TAG.into(),
        sdp,
        profile: ProfileFlags::default(),
    };
    let fax = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let unarmed = rig.send(reoffer(t38_sdp(fax.local_addr().unwrap()))).await;
    assert!(
        matches!(&unarmed, CmdResult::Error { reason } if reason.starts_with("re-offer: fax-not-armed:")),
        "{unarmed:?}"
    );
    let fax_id = rig.arm(&rig.directory.join("reoffered.tif")).await;
    let switched = rig.send(reoffer(t38_sdp(fax.local_addr().unwrap()))).await;
    let (engine_image, _) = image_answer(&switched);
    match rig.next_fax_event().await {
        Event::FaxTransportChanged { fax_id: id, .. } => assert_eq!(id, fax_id),
        other => panic!("expected the switch, got {other:?}"),
    }
    // A refresh of the switched session is answered on the same endpoint.
    let refreshed = rig.send(reoffer(t38_sdp(fax.local_addr().unwrap()))).await;
    assert_eq!(image_answer(&refreshed).0, engine_image);
    assert_eq!(rig.engine.udptl().terminals().len(), 1);
    // One that moves the running session elsewhere is not a refresh, and the terminal could not
    // follow it: refused, and the session stays where it is.
    let moved = rig
        .send(reoffer(t38_sdp("127.0.0.1:40002".parse().unwrap())))
        .await;
    assert!(
        matches!(&moved, CmdResult::Error { reason } if reason.starts_with("re-offer: fax-t38-unsupported:")),
        "{moved:?}"
    );
    let refreshed = rig.send(reoffer(t38_sdp(fax.local_addr().unwrap()))).await;
    assert_eq!(image_answer(&refreshed).0, engine_image);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fax_armed_without_a_sip_call_id_reports_the_calls_own() {
    let mut rig = Rig::new("call-id").await;
    let audio = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let profile = ProfileFlags {
        sip_call_id: Some("f81d4fae7dec11d0@pc33.example.com".into()),
        ..ProfileFlags::default()
    };
    let answered = rig
        .answer_local_with(audio_sdp(audio.local_addr().unwrap()), profile)
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    let fax_id = rig.arm_with(&rig.directory.join("own.tif"), None).await;
    let stopped = rig
        .send(Command::FaxStop {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            fax_id,
        })
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    match rig.next_fax_event().await {
        Event::FaxFailed { sip_call_id, .. } => assert_eq!(
            sip_call_id.as_deref(),
            Some("f81d4fae7dec11d0@pc33.example.com")
        ),
        other => panic!("expected the failure, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fax_with_no_sip_call_id_anywhere_reports_none() {
    let mut rig = Rig::new("no-call-id").await;
    let _audio = rig.answered_call().await;
    let fax_id = rig.arm_with(&rig.directory.join("none.tif"), None).await;
    let stopped = rig
        .send(Command::FaxStop {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            fax_id,
        })
        .await;
    assert!(matches!(stopped, CmdResult::Ok { .. }), "{stopped:?}");
    match rig.next_fax_event().await {
        Event::FaxFailed { sip_call_id, .. } => assert_eq!(sip_call_id, None),
        other => panic!("expected the failure, got {other:?}"),
    }
}
