//! The depacketizer against Wireshark's EVS dissector, an independent reader of TS 26.445 Annex A.
//!
//! Test payloads are written as hex dumps, turned into a pcap with `text2pcap -u`, and dissected by
//! `tshark` as RTP with the dynamic payload type decoded as EVS. For each one the dissector's
//! account of the payload (compact or header-full, whether there is a CMR octet and what it says,
//! every table-of-contents entry's `F` bit, EVS-mode bit, `Q` bit and frame type) must be the one
//! the fixture was written to mean, and ours. A payload the dissector shows as malformed is a
//! mistake in the fixture or in our understanding of the format.
//!
//! Skips when `tshark` or `text2pcap` is not installed; `SIPHON_RTP_REQUIRE_WIRESHARK=1` makes that a
//! failure.
#![cfg(feature = "evs")]
#![allow(clippy::expect_used, reason = "test harness: a panic reports failure")]

use std::collections::BTreeMap;
use std::io::Write;
use std::process::Command;

use siphon_rtp_codec::evs::rtp::{Cmr, FrameType, Packet, PayloadFormat};

const UDP_PORT: u16 = 40000;
const DYNAMIC_PAYLOAD_TYPE: u8 = 96;

fn required() -> bool {
    std::env::var("SIPHON_RTP_REQUIRE_WIRESHARK").is_ok_and(|value| value == "1")
}

fn scratch(name: &str) -> std::path::PathBuf {
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let serial = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "siphon-rtp-evs-{name}-{}-{serial}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("scratch directory");
    dir
}

/// One `frame number -> field -> values` table from `tshark -T fields`.
type Fields = BTreeMap<usize, BTreeMap<String, Vec<String>>>;

/// Dissect `payloads` (one RTP packet each) and return the values of `fields` per packet, or
/// `None` when Wireshark is not installed.
fn dissect(payloads: &[Vec<u8>], fields: &[&str]) -> Option<Fields> {
    dissect_as(payloads, fields, false)
}

/// [`dissect`] with the dissector told whether the stream negotiated `hf-only=1` (its
/// `evs.hf_only` preference, the SDP parameter it cannot see).
fn dissect_as(payloads: &[Vec<u8>], fields: &[&str], header_full_only: bool) -> Option<Fields> {
    let dir = scratch("ws");
    let mut dump = String::new();
    for payload in payloads {
        let mut packet = vec![
            0x80,
            DYNAMIC_PAYLOAD_TYPE,
            0,
            1,
            0,
            0,
            0,
            160,
            0x11,
            0x22,
            0x33,
            0x44,
        ];
        packet.extend_from_slice(payload);
        for (line, chunk) in packet.chunks(16).enumerate() {
            dump.push_str(&format!("{:04x}", line * 16));
            for octet in chunk {
                dump.push_str(&format!(" {octet:02x}"));
            }
            dump.push('\n');
        }
        dump.push('\n');
    }
    let text = dir.join("in.txt");
    std::fs::File::create(&text)
        .ok()?
        .write_all(dump.as_bytes())
        .ok()?;
    let pcap = dir.join("out.pcap");
    let converted = Command::new("text2pcap")
        .env("HOME", &dir)
        .args(["-q", "-u", &format!("{UDP_PORT},{UDP_PORT}")])
        .arg(&text)
        .arg(&pcap)
        .output()
        .ok()?;
    assert!(converted.status.success(), "text2pcap: {converted:?}");
    let mut command = Command::new("tshark");
    command
        .env("HOME", &dir)
        .arg("-r")
        .arg(&pcap)
        .args(["-d", &format!("udp.port=={UDP_PORT},rtp")])
        .args(["-d", &format!("rtp.pt=={DYNAMIC_PAYLOAD_TYPE},evs")])
        .args([
            "-o",
            &format!(
                "evs.hf_only:{}",
                if header_full_only { "TRUE" } else { "FALSE" }
            ),
        ])
        .args([
            "-T",
            "fields",
            "-E",
            "separator=|",
            "-E",
            "occurrence=a",
            "-E",
            "aggregator=,",
        ])
        .args(["-e", "frame.number"]);
    for field in fields {
        command.args(["-e", field]);
    }
    let output = command.output().ok()?;
    assert!(output.status.success(), "tshark: {output:?}");
    let mut table = Fields::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let mut columns = line.split('|');
        let number: usize = columns.next()?.parse().ok()?;
        let row = table.entry(number).or_default();
        for (field, value) in fields.iter().zip(columns) {
            row.insert(
                (*field).to_string(),
                value
                    .split(',')
                    .filter(|v| !v.is_empty())
                    .map(str::to_string)
                    .collect(),
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    Some(table)
}

fn wireshark_present() -> bool {
    let present = ["tshark", "text2pcap"].iter().all(|tool| {
        Command::new(tool)
            .arg("--version")
            .env("HOME", std::env::temp_dir())
            .output()
            .is_ok_and(|output| output.status.success())
    });
    if !present {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_WIRESHARK=1 but tshark or text2pcap is not installed"
        );
        eprintln!("skipping: tshark and text2pcap are not installed");
    }
    present
}

/// A header-full payload from its parts: an optional CMR octet, the table-of-contents octets
/// (the last one's `F` bit is set here, the others clear), and each frame's octets.
fn header_full(cmr: Option<u8>, entries: &[(u8, usize)], padding: usize) -> Vec<u8> {
    let mut payload: Vec<u8> = cmr.into_iter().collect();
    for (index, (toc, _)) in entries.iter().enumerate() {
        let more = index + 1 < entries.len();
        payload.push((toc & !0x40) | if more { 0x40 } else { 0 });
    }
    for (index, (_, octets)) in entries.iter().enumerate() {
        payload.extend((0..*octets).map(|offset| (index * 31 + offset * 7 + 1) as u8 & 0x7F));
    }
    payload.resize(payload.len() + padding, 0);
    payload
}

/// Frame type index and octets of each table-of-contents octet used below.
const TOC_PRIMARY_13200: (u8, usize) = (0x04, 33);
const TOC_PRIMARY_SID: (u8, usize) = (0x0C, 6);
const TOC_PRIMARY_2800: (u8, usize) = (0x00, 7);
const TOC_IO_885: (u8, usize) = (0x31, 23);
const TOC_IO_885_DAMAGED: (u8, usize) = (0x21, 23);
const TOC_IO_2385: (u8, usize) = (0x38, 60);
const TOC_IO_SID: (u8, usize) = (0x39, 5);
const TOC_NO_DATA: (u8, usize) = (0x0F, 0);
const TOC_IO_NO_DATA: (u8, usize) = (0x3F, 0);
const TOC_LOST: (u8, usize) = (0x0E, 0);

const FIELDS: &[&str] = &[
    "evs.h_bit",
    "evs.f_bit",
    "evs.mode_bit",
    "evs.amr_wb_q_bit",
    "evs.bit_rate_mode_0",
    "evs.bit_rate_mode_1",
    "evs.cmr_t",
    "evs.packet_length",
    "_ws.malformed",
];

fn bools(values: &[String]) -> Vec<bool> {
    values
        .iter()
        .map(|value| value == "True" || value == "1")
        .collect()
}

fn numbers(values: &[String]) -> Vec<u32> {
    values
        .iter()
        .map(|value| value.parse().expect("number"))
        .collect()
}

#[test]
fn header_full_payloads_read_as_the_dissector_reads_them() {
    if !wireshark_present() {
        return;
    }
    let payloads = vec![
        header_full(None, &[TOC_PRIMARY_13200], 0),
        header_full(Some(0xFF), &[TOC_PRIMARY_13200], 0),
        header_full(Some(0x84), &[TOC_PRIMARY_SID], 0),
        header_full(Some(0xA4), &[TOC_PRIMARY_13200, TOC_PRIMARY_13200], 0),
        header_full(
            Some(0x93),
            &[TOC_IO_885, TOC_IO_885_DAMAGED, TOC_NO_DATA],
            2,
        ),
        header_full(Some(0xFF), &[TOC_IO_SID], 0),
        header_full(Some(0xD5), &[TOC_IO_2385], 3),
        header_full(
            None,
            &[TOC_NO_DATA, TOC_NO_DATA, TOC_IO_NO_DATA, TOC_LOST],
            0,
        ),
        header_full(
            Some(0xC9),
            &[TOC_PRIMARY_13200, TOC_IO_885, TOC_PRIMARY_SID],
            1,
        ),
        header_full(Some(0xFF), &[TOC_PRIMARY_2800], 0),
    ];
    let table = dissect(&payloads, FIELDS).expect("dissect");
    for (index, payload) in payloads.iter().enumerate() {
        let row = &table[&(index + 1)];
        assert!(
            row["_ws.malformed"].is_empty(),
            "payload {index}: {payload:02x?} is malformed"
        );
        assert!(
            row["evs.packet_length"].is_empty(),
            "payload {index} is header-full, not compact"
        );

        let packet =
            Packet::parse(payload, true).unwrap_or_else(|error| panic!("{payload:02x?}: {error}"));
        assert_eq!(packet.format(), PayloadFormat::HeaderFull);
        let frames: Vec<_> = packet.frames().collect();

        // H bits: a leading CMR octet, then one 0 per table-of-contents entry
        let h_bits = bools(&row["evs.h_bit"]);
        assert_eq!(
            h_bits.len(),
            frames.len() + usize::from(packet.cmr().is_some()),
            "payload {index}"
        );
        assert_eq!(
            h_bits.first().copied(),
            Some(packet.cmr().is_some()),
            "payload {index}"
        );

        // F: every entry but the last
        let more: Vec<bool> = (0..frames.len())
            .map(|position| position + 1 < frames.len())
            .collect();
        assert_eq!(bools(&row["evs.f_bit"]), more, "payload {index}: F bits");

        // E and Q
        let modes: Vec<bool> = frames
            .iter()
            .map(|frame| frame.frame_type.is_amr_wb_io())
            .collect();
        assert_eq!(
            bools(&row["evs.mode_bit"]),
            modes,
            "payload {index}: EVS-mode bits"
        );
        let q_bits: Vec<bool> = frames
            .iter()
            .filter(|frame| frame.frame_type.is_amr_wb_io())
            .map(|frame| frame.quality_ok)
            .collect();
        assert_eq!(
            bools(&row["evs.amr_wb_q_bit"]),
            q_bits,
            "payload {index}: Q bits"
        );

        // frame types, primary entries and AMR-WB IO entries in their own fields
        let primary: Vec<u32> = frames
            .iter()
            .filter(|frame| !frame.frame_type.is_amr_wb_io())
            .map(|frame| u32::from(frame.frame_type.frame_type_index()))
            .collect();
        let io: Vec<u32> = frames
            .iter()
            .filter(|frame| frame.frame_type.is_amr_wb_io())
            .map(|frame| u32::from(frame.frame_type.frame_type_index()))
            .collect();
        assert_eq!(
            numbers(&row["evs.bit_rate_mode_0"]),
            primary,
            "payload {index}: primary types"
        );
        assert_eq!(
            numbers(&row["evs.bit_rate_mode_1"]),
            io,
            "payload {index}: AMR-WB IO types"
        );

        // the CMR request type
        match (payload[0] & 0x80 != 0, numbers(&row["evs.cmr_t"]).first()) {
            (true, Some(&selector)) => {
                assert_eq!(
                    selector,
                    u32::from((payload[0] >> 4) & 7),
                    "payload {index}"
                );
                assert!(packet.cmr().is_some());
            }
            (false, None) => assert!(packet.cmr().is_none()),
            other => panic!("payload {index}: CMR disagreement {other:?}"),
        }
    }
}

#[test]
fn every_payload_size_is_compact_or_header_full_as_the_dissector_says() {
    if !wireshark_present() {
        return;
    }
    // zeros of every length up to the largest compact size (the first bit of the 56-bit one is 0)
    let payloads: Vec<Vec<u8>> = (1..=330).map(|octets| vec![0u8; octets]).collect();
    let table = dissect(&payloads, FIELDS).expect("dissect");
    let mut compact_sizes = Vec::new();
    for (index, payload) in payloads.iter().enumerate() {
        let row = &table[&(index + 1)];
        let dissector_compact = !row["evs.packet_length"].is_empty();
        let ours = Packet::parse(payload, false);
        let our_compact = ours
            .as_ref()
            .is_ok_and(|packet| packet.format() == PayloadFormat::Compact);
        assert_eq!(our_compact, dissector_compact, "{} octets", payload.len());
        if dissector_compact {
            let bits: u32 = row["evs.packet_length"][0].parse().expect("bits");
            assert_eq!(bits as usize, payload.len() * 8);
            compact_sizes.push(bits);
        }
    }
    assert_eq!(
        compact_sizes,
        [
            48, 56, 136, 144, 160, 184, 192, 256, 264, 288, 320, 328, 368, 400, 464, 480, 488, 640,
            960, 1280, 1920, 2560
        ],
        "the dissector's 22 compact sizes"
    );
}

#[test]
fn a_56_bit_payload_is_the_2k8_frame_or_an_io_sid_behind_a_cmr_octet() {
    if !wireshark_present() {
        return;
    }
    let primary = vec![0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE];
    let io_sid = header_full(Some(0xFF), &[TOC_IO_SID], 0);
    assert_eq!(primary.len(), 7);
    assert_eq!(io_sid.len(), 7);
    let table = dissect(&[primary.clone(), io_sid.clone()], FIELDS).expect("dissect");
    // the first bit decides (A.2.1.3): the dissector agrees with us on both
    assert!(
        !table[&1]["evs.packet_length"].is_empty(),
        "first bit 0 is the compact 2.8 kbit/s frame"
    );
    assert!(
        table[&2]["evs.packet_length"].is_empty(),
        "first bit 1 is header-full"
    );
    assert!(table[&2]["_ws.malformed"].is_empty());
    let compact = Packet::parse(&primary, false).expect("compact");
    assert_eq!(compact.format(), PayloadFormat::Compact);
    assert!(matches!(
        compact.frames().next().expect("frame").frame_type,
        FrameType::Primary(_)
    ));
    let sid = Packet::parse(&io_sid, false).expect("header-full");
    assert_eq!(sid.format(), PayloadFormat::HeaderFull);
    assert_eq!(
        sid.frames().next().expect("frame").frame_type,
        FrameType::AmrWbIoSid
    );
}

#[test]
fn every_cmr_octet_is_labelled_as_we_read_it() {
    if !wireshark_present() {
        return;
    }
    let octets: Vec<u8> = (0x80..=0xFFu8).collect();
    let payloads: Vec<Vec<u8>> = octets
        .iter()
        .map(|&cmr| header_full(Some(cmr), &[TOC_NO_DATA], 0))
        .collect();
    let table = dissect(&payloads, &["evs.cmr_t", "_ws.malformed"]).expect("dissect");
    for (index, &octet) in octets.iter().enumerate() {
        assert!(
            table[&(index + 1)]["_ws.malformed"].is_empty(),
            "{octet:#04x}"
        );
        assert_eq!(
            numbers(&table[&(index + 1)]["evs.cmr_t"]),
            [u32::from((octet >> 4) & 7)]
        );
        assert!(!matches!(Cmr::from_octet(octet), Cmr::AmrWbIoCompact(_)));
    }
}

// ---- what the encoder writes ------------------------------------------------------------------

use siphon_rtp_codec::evs::codec::EvsRtpEncoder;
use siphon_rtp_codec::evs::frame::{AmrWbIoMode, PrimaryRate};
use siphon_rtp_codec::evs::rtp::cmr::RequestedRate;
use siphon_rtp_codec::evs_fmtp::EvsBandwidth;
use siphon_rtp_codec::factory::EvsParams;
use siphon_rtp_codec::Encoder;

/// The compact payload sizes in bits, as the dissector lists them (the test above pins them).
const COMPACT_SIZES: [usize; 22] = [
    48, 56, 136, 144, 160, 184, 192, 256, 264, 288, 320, 328, 368, 400, 464, 480, 488, 640, 960,
    1280, 1920, 2560,
];

/// Speech-like frames, then digital silence (SID and NO_DATA under DTX), then speech again.
fn speech_and_silence(khz: usize) -> Vec<i16> {
    let frame = khz * 20;
    let (mut first, mut second) = (0.0f64, 0.0f64);
    let mut pcm = Vec::new();
    let mut voiced = |frames: usize, pcm: &mut Vec<i16>| {
        for index in 0..frames * frame {
            let pulse = if index % (100 * khz / 16) == 0 {
                6000.0
            } else {
                0.0
            };
            let value = pulse + 1.6 * first - 0.8 * second;
            second = first;
            first = value;
            pcm.push((value * 0.5).clamp(-20_000.0, 20_000.0) as i16);
        }
    };
    voiced(30, &mut pcm);
    pcm.extend(std::iter::repeat_n(0i16, 90 * frame));
    voiced(30, &mut pcm);
    pcm
}

struct Stream {
    fmtp: &'static str,
    khz: usize,
    frames_per_packet: usize,
    /// The CMR octet this side asks the peer for, if any.
    outgoing: Option<Cmr>,
    /// The frame type indices a speech frame and a SID of this stream may have, primary then IO.
    primary_types: &'static [u32],
    io_types: &'static [u32],
}

#[test]
fn what_the_encoder_writes_reads_as_the_dissector_reads_it() {
    if !wireshark_present() {
        return;
    }
    let wideband_24k4 = Cmr::Primary {
        bandwidth: EvsBandwidth::Wideband,
        rate: RequestedRate::Fixed(PrimaryRate::Rate24400),
    };
    let io_mode_3 = Cmr::AmrWbIo(AmrWbIoMode::from_index(3).expect("mode"));
    let streams = [
        // 13.2 kbit/s: type 4, the SID is 12
        Stream {
            fmtp: "br=13.2;bw=nb-wb",
            khz: 16,
            frames_per_packet: 1,
            outgoing: None,
            primary_types: &[4, 12],
            io_types: &[],
        },
        Stream {
            fmtp: "br=13.2;bw=nb-wb;hf-only=1",
            khz: 16,
            frames_per_packet: 1,
            outgoing: None,
            primary_types: &[4, 12],
            io_types: &[],
        },
        Stream {
            fmtp: "br=13.2;bw=nb-wb",
            khz: 16,
            frames_per_packet: 3,
            outgoing: None,
            primary_types: &[4, 12, 15],
            io_types: &[],
        },
        Stream {
            fmtp: "br=13.2;bw=nb-wb",
            khz: 16,
            frames_per_packet: 1,
            outgoing: Some(wideband_24k4),
            primary_types: &[4, 12],
            io_types: &[],
        },
        Stream {
            fmtp: "br=13.2;bw=nb-wb;cmr=1",
            khz: 16,
            frames_per_packet: 1,
            outgoing: None,
            primary_types: &[4, 12],
            io_types: &[],
        },
        // channel-aware: the 13.2 kbit/s frame type
        Stream {
            fmtp: "br=13.2;bw=nb-swb;ch-aw-recv=5",
            khz: 32,
            frames_per_packet: 1,
            outgoing: None,
            primary_types: &[4, 12],
            io_types: &[],
        },
        // 5.9 kbit/s SC-VBR: 2.8 kbit/s frames (0), 7.2 (1) and the SID
        Stream {
            fmtp: "br=5.9;bw=nb-wb",
            khz: 16,
            frames_per_packet: 1,
            outgoing: None,
            primary_types: &[0, 1, 12],
            io_types: &[],
        },
        Stream {
            fmtp: "br=64;bw=nb-fb",
            khz: 48,
            frames_per_packet: 1,
            outgoing: None,
            primary_types: &[9, 12],
            io_types: &[],
        },
        // AMR-WB IO 12.65 kbit/s (mode 2), the IO SID is type 9, always behind a CMR octet
        Stream {
            fmtp: "evs-mode-switch=1;mode-set=2;bw=nb-wb",
            khz: 16,
            frames_per_packet: 1,
            outgoing: None,
            primary_types: &[],
            io_types: &[2, 9],
        },
        Stream {
            fmtp: "evs-mode-switch=1;mode-set=2;bw=nb-wb;hf-only=1",
            khz: 16,
            frames_per_packet: 1,
            outgoing: None,
            primary_types: &[],
            io_types: &[2, 9],
        },
        Stream {
            fmtp: "evs-mode-switch=1;mode-set=2;bw=nb-wb",
            khz: 16,
            frames_per_packet: 1,
            outgoing: Some(io_mode_3),
            primary_types: &[],
            io_types: &[2, 9],
        },
        Stream {
            fmtp: "evs-mode-switch=1;mode-set=0;bw=nb-wb",
            khz: 16,
            frames_per_packet: 2,
            outgoing: None,
            primary_types: &[],
            io_types: &[0, 9, 15],
        },
    ];
    let mut checked = 0;
    let mut compact_seen = 0;
    let mut header_full_seen = 0;
    let mut cmr_seen = 0;
    for stream in &streams {
        let hf_only = stream.fmtp.contains("hf-only=1");
        let params = EvsParams::parse(stream.fmtp).expect("fmtp");
        let mut encoder = EvsRtpEncoder::negotiated(&params, (20 * stream.frames_per_packet) as u8)
            .expect("encoder");
        if let Some(request) = stream.outgoing {
            assert!(encoder.set_outgoing_request(Some(request)));
        }
        let samples = encoder.frame_samples();
        let payloads = encode_all(&mut encoder, samples, &speech_and_silence(stream.khz));
        let expected_cmr = match stream.outgoing {
            Some(request) => request.to_octet(),
            None => stream.fmtp.contains("cmr=1").then_some(0xFF),
        };
        let tally = check_stream(stream, hf_only, &payloads, expected_cmr);
        checked += payloads.len();
        compact_seen += tally.0;
        header_full_seen += tally.1;
        cmr_seen += tally.2;
    }
    assert!(checked > 500, "{checked} payloads dissected");
    // every shape was among them
    assert!(compact_seen > 100 && header_full_seen > 100 && cmr_seen > 20);
}

fn encode_all(encoder: &mut EvsRtpEncoder, samples: usize, pcm: &[i16]) -> Vec<Vec<u8>> {
    let mut out = vec![0u8; 4096];
    let mut payloads = Vec::new();
    for chunk in pcm.chunks_exact(samples) {
        let written = encoder.encode(chunk, &mut out).expect("encode");
        if written > 0 {
            payloads.push(out[..written].to_vec());
        }
    }
    payloads
}

/// Returns (compact payloads, header-full payloads, payloads with a CMR octet).
fn check_stream(
    stream: &Stream,
    hf_only: bool,
    payloads: &[Vec<u8>],
    expected_cmr: Option<u8>,
) -> (usize, usize, usize) {
    let table = dissect_as(payloads, FIELDS, hf_only).expect("dissect");
    let (mut compact, mut header_full, mut with_cmr) = (0, 0, 0);
    for (index, payload) in payloads.iter().enumerate() {
        let row = &table[&(index + 1)];
        let name = format!("{} packet {index} {payload:02x?}", stream.fmtp);
        assert!(row["_ws.malformed"].is_empty(), "{name}: malformed");
        let dissector_compact = !row["evs.packet_length"].is_empty();
        // a payload is compact when it is a compact size and not `hf-only`, and only the 56-bit
        // one with a first bit of 1 is the exception (A.2.1.3)
        let size = payload.len() * 8;
        let by_size =
            !hf_only && COMPACT_SIZES.contains(&size) && !(size == 56 && payload[0] & 0x80 != 0);
        assert_eq!(dissector_compact, by_size, "{name}: compact or header-full");
        if dissector_compact {
            compact += 1;
            assert_eq!(row["evs.packet_length"][0], size.to_string(), "{name}");
            assert_eq!(stream.frames_per_packet, 1, "{name}: compact is one frame");
            continue;
        }
        header_full += 1;
        let has_cmr = payload[0] & 0x80 != 0;
        let h_bits = bools(&row["evs.h_bit"]);
        let entries = h_bits.len() - usize::from(has_cmr);
        assert_eq!(h_bits.first().copied(), Some(has_cmr), "{name}");
        assert_eq!(
            entries, stream.frames_per_packet,
            "{name}: table of contents"
        );
        // F set on every entry but the last
        let more: Vec<bool> = (0..entries).map(|at| at + 1 < entries).collect();
        assert_eq!(bools(&row["evs.f_bit"]), more, "{name}: F bits");
        // E: the mode of the stream, and Q set on every IO entry
        let io_stream = !stream.io_types.is_empty();
        assert_eq!(
            bools(&row["evs.mode_bit"]),
            vec![io_stream; entries],
            "{name}: EVS-mode bits"
        );
        if io_stream {
            assert!(
                bools(&row["evs.amr_wb_q_bit"]).iter().all(|q| *q),
                "{name}: Q"
            );
        }
        let primary = numbers(&row["evs.bit_rate_mode_0"]);
        let io = numbers(&row["evs.bit_rate_mode_1"]);
        assert!(
            primary.iter().all(|ft| stream.primary_types.contains(ft)),
            "{name}: primary types {primary:?}"
        );
        assert!(
            io.iter().all(|ft| stream.io_types.contains(ft)),
            "{name}: IO types {io:?}"
        );
        assert_eq!(primary.len() + io.len(), entries, "{name}");
        // the CMR octet: present exactly when this side asked for one (or `cmr=1`), and what it
        // says is what was asked
        if let Some(octet) = expected_cmr {
            assert!(has_cmr, "{name}: no CMR octet");
            assert_eq!(payload[0], octet, "{name}");
            assert_eq!(
                numbers(&row["evs.cmr_t"]),
                [u32::from((octet >> 4) & 7)],
                "{name}: CMR type"
            );
            with_cmr += 1;
        } else if has_cmr {
            // the only CMR octet the encoder writes unasked is the 0xFF of a payload with an IO SID
            assert_eq!(payload[0], 0xFF, "{name}");
            assert!(
                io.contains(&9),
                "{name}: only an IO SID is sent behind a CMR octet"
            );
            with_cmr += 1;
        }
    }
    (compact, header_full, with_cmr)
}
