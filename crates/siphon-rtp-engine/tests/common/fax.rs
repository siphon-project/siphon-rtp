//! The rig and fixtures the fax tests share: an engine on the UDP-loopback datapath with its
//! redirect dispatcher, an answered single-leg call, the SDP a gateway switches with, and a one-page
//! document with known rows.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "shared by the fax tests, each of which uses a part; a panic reports failure"
)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use siphon_rtp_datapath::Datapath as _;
use siphon_rtp_engine::srtp_bridge::run_redirect_dispatcher_with_text;
use siphon_rtp_engine::{ClientId, Engine};
use siphon_rtp_fax::t30::Coding;
use siphon_rtp_fax::t4::{EncoderConfig, PageDecoder, PageEncoder};
use siphon_rtp_fax::tiff::{Document, FaxQuality, TiffWriter, WrittenPage};
use siphon_rtp_proto::{CmdResult, Command, Event, ProfileFlags};
use tokio::net::UdpSocket;
use tokio::time::timeout;

pub type Datapath = siphon_rtp_datapath::udp::UdpLoopbackDatapath;

pub const CLIENT: ClientId = ClientId(1);
pub const CALL: &str = "fax-call";
pub const FROM_TAG: &str = "caller";
/// The SIP `Call-ID` a controller hands `fax_receive` (RFC 3261 §20.8 example form).
pub const SIP_CALL_ID: &str = "a84b4c76e66710@pc33.example.com";
pub const WIDTH: u16 = 1728;
pub const LINES: u32 = 120;

pub struct Rig {
    pub engine: Engine<Datapath>,
    pub events: siphon_rtp_engine::engine::ConnectionEvents,
    pub directory: PathBuf,
}

impl Rig {
    pub async fn new(name: &str) -> Self {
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

    pub async fn send(&self, command: Command) -> CmdResult {
        self.engine.handle(CLIENT, command).await
    }

    pub async fn answer_local(&self, sdp: String) -> CmdResult {
        self.answer_local_with(sdp, ProfileFlags::default()).await
    }

    pub async fn answer_local_with(&self, sdp: String, profile: ProfileFlags) -> CmdResult {
        self.send(Command::AnswerLocal {
            call_id: CALL.into(),
            from_tag: FROM_TAG.into(),
            sdp,
            profile,
        })
        .await
    }

    /// An answered call whose audio comes from a socket of its own.
    pub async fn answered_call(&self) -> UdpSocket {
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
    pub async fn arm(&self, path: &Path) -> String {
        self.arm_with(path, Some(SIP_CALL_ID)).await
    }

    pub async fn arm_with(&self, path: &Path, sip_call_id: Option<&str>) -> String {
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

    pub async fn next_event(&mut self) -> Event {
        timeout(Duration::from_secs(60), self.events.recv_async())
            .await
            .expect("an event in time")
            .expect("the event channel is open")
    }

    /// The next fax event, skipping the call's others (media started and the like).
    pub async fn next_fax_event(&mut self) -> Event {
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

pub fn audio_sdp(address: SocketAddr) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=rtcp-mux\r\na=sendrecv\r\n",
        ip = address.ip(),
        port = address.port(),
    )
}

/// The re-offer a gateway sends when it hears CNG or V.21: the audio replaced by T.38.
pub fn t38_sdp(address: SocketAddr) -> String {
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
pub fn image_answer(result: &CmdResult) -> (SocketAddr, Vec<String>) {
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
pub fn source_rows() -> Vec<Vec<u8>> {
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
pub fn source_document(rows: &[Vec<u8>]) -> Vec<u8> {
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
pub fn decoded_rows(file: &[u8]) -> Vec<Vec<u8>> {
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
