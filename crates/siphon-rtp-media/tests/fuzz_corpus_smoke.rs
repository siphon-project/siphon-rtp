//! `cargo test`-buildable smoke harness for the RTP/RTCP parsers — the stable-toolchain stand-in
//! for `fuzz/fuzz_targets/rtp_parser_fuzz.rs` (which needs nightly + `cargo-fuzz`). Feeds
//! crafted-malformed datagrams and the seed corpus through the RTP header parser (RFC 3550 §5.1),
//! the compound RTCP parser (§6), and the rtcp-mux classifier (RFC 5761), asserting none panics,
//! reads out of bounds, or spins.
//!
//! House rule: a hostile datagram off the network must decode-or-error, never crash.
//! (The crates' inline `parse_never_panics` proptests fuzz the same property structurally; this
//! file additionally exercises the persisted seed corpus and a battery of hand-picked attacks.)

use std::path::PathBuf;

use siphon_rtp_media::rtcp;
use siphon_rtp_media::rtp::RtpPacket;

fn corpus_seeds() -> Vec<Vec<u8>> {
    let mut dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    dir.push("../../fuzz/corpus/rtp_parser_fuzz");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter(|entry| entry.path().is_file())
        .filter_map(|entry| std::fs::read(entry.path()).ok())
        .collect()
}

fn drive(bytes: &[u8]) {
    let _ = RtpPacket::parse(bytes);
    let _ = rtcp::parse_compound(bytes);
    let _ = rtcp::demux(bytes);
    for app in rtcp::app_packets(bytes) {
        let _ = app;
    }
    for feedback in rtcp::feedback_packets(bytes) {
        if let Ok(rtcp::Feedback::Fir { entries, .. }) = feedback {
            for entry in entries {
                let _ = entry;
            }
        }
    }
    let _ = siphon_rtp_media::h264::scan(bytes);
    translate_hostile(bytes);
}

/// One stream mapped from the datagram's own SSRC, so every field the RTCP translator moves is hit.
struct Hit(siphon_rtp_media::rtcp_translate::StreamMapping);

impl siphon_rtp_media::rtcp_translate::StreamMap for Hit {
    fn by_source(&self, ssrc: u32) -> Option<siphon_rtp_media::rtcp_translate::StreamMapping> {
        Some(siphon_rtp_media::rtcp_translate::StreamMapping {
            source_ssrc: ssrc,
            ..self.0
        })
    }

    fn by_relayed(&self, ssrc: u32) -> Option<siphon_rtp_media::rtcp_translate::StreamMapping> {
        Some(siphon_rtp_media::rtcp_translate::StreamMapping {
            relayed_ssrc: ssrc,
            ..self.0
        })
    }
}

/// The RTCP translator (RFC 3550 §7.1) on hostile bytes: translate or refuse, a refused datagram
/// is left as it arrived, and what is left to send of a translated one is a compound of its own.
fn translate_hostile(bytes: &[u8]) {
    let hit = Hit(siphon_rtp_media::rtcp_translate::StreamMapping {
        source_ssrc: 0,
        relayed_ssrc: 0x5A5A_5A5A,
        sequence_offset: 0x0102,
        extended_sequence_offset: 0x0102,
        timestamp_offset: 0x0304_0506,
    });
    let mut datagram = bytes.to_vec();
    match siphon_rtp_media::rtcp_translate::translate_compound(&mut datagram, &hit, &hit) {
        Ok(translation) => {
            assert!(translation.length <= bytes.len());
            if translation.length > 0 {
                assert_eq!(
                    siphon_rtp_media::rtcp_translate::validate(&datagram[..translation.length]),
                    Ok(())
                );
            }
        }
        Err(_) => assert_eq!(datagram, bytes, "a refused datagram is left as it arrived"),
    }
}

#[test]
fn crafted_malformed_datagrams_never_panic() {
    let samples: &[&[u8]] = &[
        &[0xFF; 16],                                 // every bit set
        &[0x8F, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], // CC=15, no CSRCs present
        // X=1, extension word count = 0xFFFF (claims a giant extension):
        &[
            0x90, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xBE, 0xDE, 0xFF, 0xFF,
        ],
        &[0xA0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF], // P=1, pad byte 255 > payload
        &[0x80, 200, 0xFF, 0xFF, 0, 0, 0, 0],           // SR claiming 0xFFFF length words
        &[0x80, 201, 0x00, 0x00],                       // RR length-words=0 (packet_len=4)
        &[0x81, 202, 0x00, 0x01, 0, 0, 0, 0],           // SDES (Other)
        &[0x80, 204, 0x00, 0x01, 0, 0, 0, 0],           // APP with no room for its name
        &[0x81, 206, 0x00, 0x01, 0, 0, 0, 1],           // PLI that stops after the sender
        &[0x84, 206, 0x00, 0x03, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2], // FIR with half an entry
        &[0x81, 205, 0x00, 0x04, 0, 0, 0, 1, 0, 0, 0, 2, 0, 1], // NACK with half an FCI entry
        &[0x81, 202, 0x00, 0x02, 0, 0, 0, 1, 1, 0xFF, 0, 0], // SDES item longer than its packet
        &[0x8F, 203, 0x00, 0x01, 0, 0, 0, 1],           // BYE claiming 15 sources
        &[
            0x9F, 200, 0x00, 0x06, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ], // SR claiming 31 blocks
        &[0x78, 0xFF, 0xFF, 0x65, 0x88],                // STAP-A with a size that overruns
        &[0xA0, 204, 0x00, 0x02, 0, 0, 0, 0, b'M', b'C', b'P', 0xFF], // APP, pad count > data
        &[
            0x80, 204, 0x00, 0x02, 0, 0, 0, 0, b'M', b'C', b'P', b'T', 0x80, 204, 0xFF, 0xFF,
        ], // APP then an overrun
    ];
    for sample in samples {
        for end in 0..=sample.len() {
            drive(&sample[..end]);
        }
    }
}

// The seed corpus (`fuzz/corpus/rtp_parser_fuzz/`) is fuzzer-generated and gitignored, so a clean
// checkout (CI) has nothing to replay — the no-panic guarantee there rests on
// `crafted_malformed_datagrams_never_panic` above and the crates' inline `parse_never_panics`
// proptests. When a developer has run the fuzzer locally, this additionally replays every retained
// seed; none may panic, read out of bounds, or spin.
#[test]
fn corpus_seeds_never_panic() {
    for seed in corpus_seeds() {
        drive(&seed);
    }
}
