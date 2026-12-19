//! Validate the RTCP translator against an **independent** dissector.
//!
//! The unit tests read the translated bytes back with the same offsets the translator wrote them at,
//! so a shared misreading of the packet layout passes them. Here the translated packets are handed to
//! Wireshark (`text2pcap` then `tshark`), which reads the fields by its own reading of RFC 3550 §6 and
//! RFC 4585 §6.1, and the assertions are on what it decodes.
//!
//! Skips (rather than fails) when `tshark` or `text2pcap` is absent.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use std::path::PathBuf;
use std::process::Command;

use siphon_rtp_media::rtcp_translate::{translate_compound, StreamMap, StreamMapping};

/// Translate a compound nothing is cut from or withheld of: all of `buffer` is what was translated,
/// and what the dissector is handed. `None` when the compound is refused.
fn translate(
    buffer: &mut [u8],
    forward: &impl StreamMap,
    reverse: &impl StreamMap,
) -> Option<usize> {
    let translation = translate_compound(buffer, forward, reverse).ok()?;
    assert_eq!(translation.length, buffer.len(), "the whole compound");
    Some(translation.changed)
}

/// One renumbered stream.
struct Stream(StreamMapping);

impl StreamMap for Stream {
    fn by_source(&self, ssrc: u32) -> Option<StreamMapping> {
        (ssrc == self.0.source_ssrc).then_some(self.0)
    }

    fn by_relayed(&self, ssrc: u32) -> Option<StreamMapping> {
        (ssrc == self.0.relayed_ssrc).then_some(self.0)
    }
}

/// The sender's stream 0x11111111 relayed as 0x22222222, sequence + 0x0100, timestamp + 1000.
const SENDER_STREAM: StreamMapping = StreamMapping {
    source_ssrc: 0x1111_1111,
    relayed_ssrc: 0x2222_2222,
    sequence_offset: 0x0100,
    extended_sequence_offset: 0x0100,
    timestamp_offset: 1000,
};

/// The receiver's stream 0x33333333 relayed as 0x44444444, sequence + 5.
const RECEIVER_STREAM: StreamMapping = StreamMapping {
    source_ssrc: 0x3333_3333,
    relayed_ssrc: 0x4444_4444,
    sequence_offset: 5,
    extended_sequence_offset: 5,
    timestamp_offset: 77,
};

fn tools() -> bool {
    ["tshark", "text2pcap"].iter().all(|tool| {
        Command::new(tool)
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
    })
}

/// What `tshark` decodes of `datagram` as RTCP, one line per occurrence of each of `fields`.
fn dissect(name: &str, datagram: &[u8], fields: &[&str]) -> Vec<Vec<String>> {
    let directory = std::env::temp_dir().join(format!(
        "rtcp-translate-wireshark-{}-{name}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let text: PathBuf = directory.join("dump.txt");
    let capture: PathBuf = directory.join("dump.pcap");
    let mut dump = String::new();
    for (row, chunk) in datagram.chunks(16).enumerate() {
        dump.push_str(&format!("{:04x} ", row * 16));
        for byte in chunk {
            dump.push_str(&format!(" {byte:02x}"));
        }
        dump.push('\n');
    }
    std::fs::write(&text, dump).unwrap();
    let converted = Command::new("text2pcap")
        .args(["-u", "5005,5005"])
        .arg(&text)
        .arg(&capture)
        .output()
        .unwrap();
    assert!(converted.status.success(), "text2pcap failed");
    let mut command = Command::new("tshark");
    // A private configuration directory keeps the run independent of the user's profile.
    command
        .env("XDG_CONFIG_HOME", &directory)
        .env("HOME", &directory)
        .arg("-r")
        .arg(&capture)
        .args([
            "-d",
            "udp.port==5005,rtcp",
            "-T",
            "fields",
            "-E",
            "separator=/t",
        ]);
    for field in fields {
        command.args(["-e", field]);
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "tshark failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let _ = std::fs::remove_dir_all(&directory);
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| line.split('\t').map(str::to_owned).collect())
        .collect()
}

/// The value of one field of the first (only) datagram, `tshark` printing repeated fields comma
/// separated.
fn field(rows: &[Vec<String>], index: usize) -> &str {
    rows.first()
        .and_then(|row| row.get(index))
        .map_or("", String::as_str)
}

#[test]
fn wireshark_reads_the_translated_sender_report() {
    if !tools() {
        eprintln!("skipping: tshark/text2pcap not available");
        return;
    }
    let mut packet = [
        0x81, 0xC8, 0x00, 0x0C, 0x11, 0x11, 0x11, 0x11, 0xE0, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x3E, 0x80, 0x44, 0x44,
        0x44, 0x44, 0x05, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x2A, 0x00, 0x00, 0x00, 0x09, 0x12,
        0x34, 0x56, 0x78, 0x00, 0x01, 0x00, 0x00,
    ];
    translate(
        &mut packet,
        &Stream(SENDER_STREAM),
        &Stream(RECEIVER_STREAM),
    )
    .unwrap();
    let rows = dissect(
        "sr",
        &packet,
        &[
            "rtcp.senderssrc",
            "rtcp.timestamp.rtp",
            "rtcp.sender.packetcount",
            "rtcp.ssrc.identifier",
            "rtcp.ssrc.high_cycles",
            "rtcp.ssrc.high_seq",
            "rtcp.ssrc.jitter",
            "rtcp.ssrc.lsr",
        ],
    );
    assert_eq!(field(&rows, 0), "0x22222222", "sender SSRC");
    assert_eq!(field(&rows, 1), "66536", "RTP timestamp 0x10000 + 1000");
    assert_eq!(field(&rows, 2), "100");
    assert_eq!(field(&rows, 3), "0x33333333", "SSRC_n");
    assert_eq!(field(&rows, 4), "1");
    assert_eq!(field(&rows, 5), "37", "0x2A - 5");
    assert_eq!(field(&rows, 6), "9");
    assert_eq!(field(&rows, 7), "305419896");
}

#[test]
fn wireshark_reads_the_translated_receiver_report_with_two_blocks() {
    if !tools() {
        eprintln!("skipping: tshark/text2pcap not available");
        return;
    }
    let mut packet = [
        0x82, 0xC9, 0x00, 0x0D, 0x33, 0x33, 0x33, 0x33, // reporter
        0x22, 0x22, 0x22, 0x22, 0x10, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x05, 0x00, 0x00, 0x00,
        0x07, 0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x00, 0x80, 0x00, // block 1
        0x99, 0x99, 0x99, 0x99, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x34, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // block 2
    ];
    translate(
        &mut packet,
        &Stream(RECEIVER_STREAM),
        &Stream(SENDER_STREAM),
    )
    .unwrap();
    let rows = dissect(
        "rr",
        &packet,
        &[
            "rtcp.senderssrc",
            "rtcp.ssrc.identifier",
            "rtcp.ssrc.high_cycles",
            "rtcp.ssrc.high_seq",
            "rtcp.ssrc.fraction",
        ],
    );
    assert_eq!(field(&rows, 0), "0x44444444", "reporter");
    assert_eq!(
        field(&rows, 1),
        "0x11111111,0x99999999",
        "block SSRC_n 0x11111111 and the untouched 0x99999999"
    );
    assert_eq!(field(&rows, 2), "0,0", "cycle borrowed by 0x1_0005 - 0x100");
    assert_eq!(
        field(&rows, 3),
        "65285,4660",
        "0xFF05 and the untouched 0x1234"
    );
    assert_eq!(field(&rows, 4), "16,0");
}

#[test]
fn wireshark_reads_the_translated_sr_sdes_bye_compound() {
    if !tools() {
        eprintln!("skipping: tshark/text2pcap not available");
        return;
    }
    let mut packet = [
        0x80, 0xC8, 0x00, 0x06, 0x11, 0x11, 0x11, 0x11, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x01, 0x20, // SR
        0x81, 0xCA, 0x00, 0x04, 0x11, 0x11, 0x11, 0x11, 0x01, 0x07, b'a', b'@', b'b', b'.', b'c',
        b'd', b'e', 0x00, 0x00, 0x00, // SDES
        0x81, 0xCB, 0x00, 0x01, 0x11, 0x11, 0x11, 0x11, // BYE
    ];
    translate(&mut packet, &Stream(SENDER_STREAM), &()).unwrap();
    let rows = dissect(
        "compound",
        &packet,
        &[
            "rtcp.senderssrc",
            "rtcp.timestamp.rtp",
            "rtcp.sdes.text",
            "rtcp.ssrc.identifier",
        ],
    );
    assert_eq!(field(&rows, 0), "0x22222222");
    assert_eq!(field(&rows, 1), "5096");
    assert_eq!(field(&rows, 2), "a@b.cde");
    // Wireshark lists the SDES chunk SSRC and the BYE source as identifiers.
    let identifiers = field(&rows, 3);
    assert!(
        identifiers.split(',').all(|value| value == "0x22222222"),
        "every SSRC in the compound is the relayed one, got {identifiers}"
    );
    assert!(
        identifiers.split(',').count() >= 2,
        "SDES and BYE: {identifiers}"
    );
}

#[test]
fn wireshark_reads_the_translated_nack_across_the_sequence_wrap() {
    if !tools() {
        eprintln!("skipping: tshark/text2pcap not available");
        return;
    }
    let mut packet = [
        0x81, 0xCD, 0x00, 0x04, 0x33, 0x33, 0x33, 0x33, 0x22, 0x22, 0x22, 0x22, 0x00, 0x03, 0x80,
        0x05, 0x01, 0x10, 0x00, 0x00,
    ];
    translate(
        &mut packet,
        &Stream(RECEIVER_STREAM),
        &Stream(SENDER_STREAM),
    )
    .unwrap();
    let rows = dissect(
        "nack",
        &packet,
        &[
            "rtcp.senderssrc",
            "rtcp.mediassrc",
            "rtcp.rtpfb.nack_pid",
            "rtcp.rtpfb.nack_blp",
        ],
    );
    assert_eq!(field(&rows, 0), "0x44444444");
    assert_eq!(field(&rows, 1), "0x11111111");
    assert_eq!(
        field(&rows, 2),
        "65283,65284,65286,65299,16",
        "0x0003 - 0x100 wraps to 0xFF03; Wireshark expands the bitmask"
    );
    assert_eq!(
        field(&rows, 3),
        "0x8005,0x0000",
        "the bitmask is relative and untouched"
    );
}

#[test]
fn wireshark_reads_the_translated_pli_and_fir() {
    if !tools() {
        eprintln!("skipping: tshark/text2pcap not available");
        return;
    }
    let mut pli = [
        0x81, 0xCE, 0x00, 0x02, 0x33, 0x33, 0x33, 0x33, 0x22, 0x22, 0x22, 0x22,
    ];
    translate(&mut pli, &Stream(RECEIVER_STREAM), &Stream(SENDER_STREAM)).unwrap();
    let rows = dissect("pli", &pli, &["rtcp.senderssrc", "rtcp.mediassrc"]);
    assert_eq!(field(&rows, 0), "0x44444444");
    assert_eq!(field(&rows, 1), "0x11111111");

    let mut fir = [
        0x84, 0xCE, 0x00, 0x04, 0x33, 0x33, 0x33, 0x33, 0x00, 0x00, 0x00, 0x00, 0x22, 0x22, 0x22,
        0x22, 0x07, 0x00, 0x00, 0x00,
    ];
    translate(&mut fir, &Stream(RECEIVER_STREAM), &Stream(SENDER_STREAM)).unwrap();
    let rows = dissect(
        "fir",
        &fir,
        &[
            "rtcp.senderssrc",
            "rtcp.psfb.fir.fci.ssrc",
            "rtcp.psfb.fir.fci.csn",
        ],
    );
    assert_eq!(field(&rows, 0), "0x44444444");
    assert_eq!(
        field(&rows, 1),
        "0x11111111",
        "the FCI names the sender's own SSRC"
    );
    assert_eq!(field(&rows, 2), "7");
}
