#![no_main]
//! Fuzz the RTCP translator (RFC 3550 §7.1) that a renumbering bridge runs on every compound packet
//! it relays, with the same hostile bytes a peer can send after SRTCP authentication.
//!
//! The first 14 bytes pick a stream mapping (SSRCs, sequence and timestamp offsets) for each
//! direction; the rest is the datagram. House rule: translate-or-refuse, never panic, never read or
//! write out of bounds, never spin, a refused datagram is left byte for byte as it arrived, and what
//! is left to send of a translated one is a compound of its own, no longer than what came.

use libfuzzer_sys::fuzz_target;
use siphon_rtp_media::rtcp_translate::{translate_compound, validate, StreamMap, StreamMapping};

struct Stream(StreamMapping);

impl StreamMap for Stream {
    fn by_source(&self, ssrc: u32) -> Option<StreamMapping> {
        (ssrc == self.0.source_ssrc).then_some(self.0)
    }

    fn by_relayed(&self, ssrc: u32) -> Option<StreamMapping> {
        (ssrc == self.0.relayed_ssrc).then_some(self.0)
    }
}

fn mapping(bytes: &[u8]) -> StreamMapping {
    StreamMapping {
        source_ssrc: u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        relayed_ssrc: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        sequence_offset: u16::from_be_bytes([bytes[10], bytes[11]]),
        extended_sequence_offset: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        timestamp_offset: u32::from_be_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]),
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 28 {
        return;
    }
    let forward = Stream(mapping(&data[..14]));
    let reverse = Stream(mapping(&data[14..28]));
    let original = data[28..].to_vec();
    let mut datagram = original.clone();
    match translate_compound(&mut datagram, &forward, &reverse) {
        // Packets the translator cannot translate are cut out: what is left to send is the first
        // `length` octets, and it is a compound of its own (RFC 3550 §6.1).
        Ok(translation) => {
            assert!(translation.length <= original.len());
            if translation.length > 0 {
                assert!(validate(&datagram[..translation.length]).is_ok());
            }
        }
        Err(_) => assert_eq!(
            datagram, original,
            "a refused datagram is left as it arrived"
        ),
    }
    // The same mappings with the datagram's own SSRCs: a hit on every field the translator moves.
    if let Some(ssrc) = original.get(4..8) {
        let own = u32::from_be_bytes([ssrc[0], ssrc[1], ssrc[2], ssrc[3]]);
        let hit = Stream(StreamMapping {
            source_ssrc: own,
            relayed_ssrc: own ^ 0x5A5A_5A5A,
            sequence_offset: 0x0102,
            extended_sequence_offset: 0x0102,
            timestamp_offset: 0x0304_0506,
        });
        let mut datagram = original.clone();
        if let Ok(translation) = translate_compound(&mut datagram, &hit, &hit) {
            assert!(translation.length <= original.len());
        }
    }
});
