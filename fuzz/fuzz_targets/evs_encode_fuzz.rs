#![no_main]
//! Fuzz the EVS send path with the two inputs an encoder takes off the network, the peer's `a=fmtp`
//! and its codec mode request octets (3GPP TS 26.445 Annex A.2.2.1.1, A.3.1), and arbitrary PCM.
//!
//! House rule: hostile input must be accepted or refused, never panic, never read out of bounds,
//! never spin. The first part of the input is read as an `a=fmtp` parameter list (up to a `\n`),
//! then the stream is a sequence of one-octet commands: the next 20 ms of PCM from the following
//! bytes, a raw CMR octet to `request_mode`, a CMR octet read as the request this side makes, or a
//! DTX hangover of silence. The encoder is kept across all of it, so a mode switch lands on whatever
//! the frames before it left in the state.

use libfuzzer_sys::fuzz_target;
use siphon_rtp_codec::evs::codec::EvsRtpEncoder;
use siphon_rtp_codec::evs::rtp::Cmr;
use siphon_rtp_codec::evs_fmtp::EvsParams;
use siphon_rtp_codec::Encoder;

/// A frame count a stream may run, so one input stays short.
const MAX_FRAMES: usize = 40;

fuzz_target!(|data: &[u8]| {
    let split = data.iter().position(|&octet| octet == b'\n').unwrap_or(0);
    let (text, commands) = data.split_at(split);
    let Ok(text) = std::str::from_utf8(text) else {
        return;
    };
    let Ok(params) = EvsParams::parse(text) else {
        return;
    };
    let Some((&selector, mut rest)) = commands.get(1..).and_then(<[u8]>::split_first) else {
        return;
    };
    // 20 ms to 60 ms a packet
    let ptime = 20 * (1 + selector % 3);
    let Ok(mut encoder) = EvsRtpEncoder::negotiated(&params, ptime) else {
        return;
    };
    let samples = encoder.frame_samples();
    let mut out = vec![0u8; 4096];
    let mut pcm = vec![0i16; samples];
    let mut frames = 0;
    while let Some((&command, tail)) = rest.split_first() {
        rest = tail;
        match command % 4 {
            0 => {
                // the next PCM, two octets a sample, zero where the input ends
                for sample in &mut pcm {
                    let (low, high) = (
                        rest.first().copied().unwrap_or(0),
                        rest.get(1).copied().unwrap_or(0),
                    );
                    *sample = i16::from_le_bytes([low, high]);
                    rest = rest.get(2..).unwrap_or(&[]);
                }
                let _ = encoder.encode(&pcm, &mut out);
                frames += 1;
            }
            1 => {
                if let Some((&octet, tail)) = rest.split_first() {
                    rest = tail;
                    encoder.request_mode(octet);
                }
            }
            2 => {
                if let Some((&octet, tail)) = rest.split_first() {
                    rest = tail;
                    let _ = encoder.set_outgoing_request(Some(Cmr::from_octet(octet)));
                    let _ = encoder.request_cmr(Cmr::from_octet(octet));
                }
            }
            _ => {
                pcm.fill(0);
                for _ in 0..3 {
                    let _ = encoder.encode(&pcm, &mut out);
                    frames += 1;
                }
            }
        }
        if frames >= MAX_FRAMES {
            break;
        }
    }
});
