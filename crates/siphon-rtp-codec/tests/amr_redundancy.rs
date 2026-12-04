//! A frame an AMR / AMR-WB peer sends again in a later packet (RFC 4867 §4.3.2: redundancy, bounded
//! by `max-red`, §8.1) is decoded once, through [`Decoder::decode_at`].
//!
//! The packets are framed here from the RFC 4867 §4.3 / §4.4 layouts, not with the crate's own
//! depacketiser, and the audio is compared against a second decoder that was only ever given each
//! frame once, so a repeat that advanced the decoder state shows up as different PCM.
//!
//! `cargo test -p siphon-rtp-codec --features amr --test amr_redundancy`
#![cfg(feature = "amr")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]

use siphon_rtp_codec::factory::{decoder_for, AmrParams, CodecSpec};

/// One stream flavour: the variant and its payload format.
#[derive(Clone, Copy)]
struct Flavour {
    wideband: bool,
    octet_aligned: bool,
}

impl Flavour {
    /// RTP timestamp ticks of one 20 ms frame: RFC 4867 §4.1, 8000 Hz clock for AMR, 16000 Hz for
    /// AMR-WB.
    fn ticks(self) -> u32 {
        if self.wideband {
            320
        } else {
            160
        }
    }

    fn samples(self) -> usize {
        self.ticks() as usize
    }

    /// Speech bits of mode 0: 3GPP TS 26.101 Table 1a (95), TS 26.201 Table 1a (132).
    fn mode0_bits(self) -> usize {
        if self.wideband {
            132
        } else {
            95
        }
    }

    fn spec(self) -> CodecSpec {
        let (payload_type, name, rate) = if self.wideband {
            (96, "AMR-WB", 16000)
        } else {
            (97, "AMR", 8000)
        };
        CodecSpec::new(payload_type, name, rate, 1, 20).with_amr_params(Some(AmrParams {
            octet_align: Some(self.octet_aligned),
            max_red: Some(40),
            ..AmrParams::default()
        }))
    }

    /// A payload of mode-0 speech frames, `frames` being each frame's bits left-aligned in octets.
    /// RFC 4867 §4.4: octet-aligned is CMR + 4 reserved bits, one octet `F FT(4) Q 0 0` per frame,
    /// each frame padded to the octet. §4.3: bandwidth-efficient is CMR, then `F FT(4) Q` per
    /// frame, then the bits packed, padded to the octet at the end.
    fn payload(self, frames: &[Vec<u8>]) -> Vec<u8> {
        let mut bits: Vec<bool> = Vec::new();
        let push = |value: u32, width: usize, bits: &mut Vec<bool>| {
            for shift in (0..width).rev() {
                bits.push(value >> shift & 1 != 0);
            }
        };
        push(15, 4, &mut bits); // CMR 15: no request
        if self.octet_aligned {
            push(0, 4, &mut bits);
        }
        for index in 0..frames.len() {
            let follows = u32::from(index + 1 < frames.len());
            push(follows << 5 | 1, 6, &mut bits); // F, FT = 0, Q = 1 (FT 0 is the mode-0 type)
            if self.octet_aligned {
                push(0, 2, &mut bits);
            }
        }
        for frame in frames {
            for index in 0..self.mode0_bits() {
                bits.push(frame[index / 8] >> (7 - index % 8) & 1 != 0);
            }
            if self.octet_aligned {
                while !bits.len().is_multiple_of(8) {
                    bits.push(false);
                }
            }
        }
        while !bits.len().is_multiple_of(8) {
            bits.push(false);
        }
        bits.chunks(8)
            .map(|octet| {
                octet
                    .iter()
                    .fold(0u8, |value, &bit| value << 1 | u8::from(bit))
            })
            .collect()
    }
}

/// Three distinct mode-0 frame bodies of explicit octets (enough for either variant).
fn frames() -> [Vec<u8>; 3] {
    [
        vec![
            0x5A, 0xC3, 0x17, 0x88, 0x2E, 0xF1, 0x40, 0x9B, 0x66, 0x0D, 0xE2, 0x3C, 0x71, 0xA8,
            0x14, 0xFB, 0x52,
        ],
        vec![
            0xA1, 0x0F, 0x93, 0x6C, 0xD4, 0x28, 0xBE, 0x07, 0x59, 0xE6, 0x3A, 0x8D, 0x12, 0xC7,
            0x60, 0xF4, 0x9E,
        ],
        vec![
            0x33, 0xB8, 0x4D, 0xE1, 0x76, 0x0A, 0xCF, 0x95, 0x28, 0x6B, 0xD0, 0x1E, 0x87, 0x42,
            0xFA, 0x5C, 0xB3,
        ],
    ]
}

const FLAVOURS: [Flavour; 4] = [
    Flavour {
        wideband: true,
        octet_aligned: true,
    },
    Flavour {
        wideband: true,
        octet_aligned: false,
    },
    Flavour {
        wideband: false,
        octet_aligned: true,
    },
    Flavour {
        wideband: false,
        octet_aligned: false,
    },
];

/// Packet 1 carries frame 0 at timestamp `base`; packet 2 repeats frame 0 ahead of the new frame 1,
/// at the timestamp of its first frame, `base` (RFC 4867 §4.3.2 / RFC 3550 §5.1); packet 3 repeats
/// frame 1 ahead of frame 2. Each frame is decoded once and the audio is that of the stream that
/// never repeated one.
#[test]
fn a_frame_sent_again_in_a_later_packet_is_decoded_once() {
    for flavour in FLAVOURS {
        let [f0, f1, f2] = frames();
        let base = 48_000;
        let ticks = flavour.ticks();
        let mut redundant = decoder_for(&flavour.spec()).expect("decoder");
        let mut plain = decoder_for(&flavour.spec()).expect("decoder");
        let mut out = vec![0i16; flavour.samples() * 4];
        let mut reference = vec![0i16; flavour.samples() * 4];

        let first = flavour.payload(std::slice::from_ref(&f0));
        assert_eq!(
            redundant.decode_at(base, &first, &mut out),
            Ok(flavour.samples())
        );
        assert_eq!(redundant.last_skipped_ticks(), 0);
        assert_eq!(plain.decode(&first, &mut reference), Ok(flavour.samples()));
        assert_eq!(out[..flavour.samples()], reference[..flavour.samples()]);

        let second = flavour.payload(&[f0.clone(), f1.clone()]);
        assert_eq!(
            redundant.decode_at(base, &second, &mut out),
            Ok(flavour.samples()),
            "{}: only the new frame is decoded",
            flavour.wideband
        );
        assert_eq!(
            redundant.last_skipped_ticks(),
            ticks,
            "and it starts a frame in"
        );
        let only_new = flavour.payload(std::slice::from_ref(&f1));
        assert_eq!(
            plain.decode(&only_new, &mut reference),
            Ok(flavour.samples())
        );
        assert_eq!(
            out[..flavour.samples()],
            reference[..flavour.samples()],
            "the repeat did not advance the decoder state"
        );

        let third = flavour.payload(&[f1.clone(), f2.clone()]);
        assert_eq!(
            redundant.decode_at(base + ticks, &third, &mut out),
            Ok(flavour.samples())
        );
        assert_eq!(redundant.last_skipped_ticks(), ticks);
        let only_new = flavour.payload(std::slice::from_ref(&f2));
        assert_eq!(
            plain.decode(&only_new, &mut reference),
            Ok(flavour.samples())
        );
        assert_eq!(out[..flavour.samples()], reference[..flavour.samples()]);
    }
}

#[test]
fn a_packet_whose_frames_were_all_decoded_gives_no_audio() {
    for flavour in FLAVOURS {
        let [f0, f1, _] = frames();
        let mut decoder = decoder_for(&flavour.spec()).expect("decoder");
        let mut out = vec![0i16; flavour.samples() * 4];
        let both = flavour.payload(&[f0, f1.clone()]);
        assert_eq!(
            decoder.decode_at(1000, &both, &mut out),
            Ok(flavour.samples() * 2)
        );
        // the same packet again (a duplicate), and the second frame alone again
        assert_eq!(decoder.decode_at(1000, &both, &mut out), Ok(0));
        assert_eq!(decoder.last_skipped_ticks(), flavour.ticks() * 2);
        let only_second = flavour.payload(&[f1]);
        assert_eq!(
            decoder.decode_at(1000 + flavour.ticks(), &only_second, &mut out),
            Ok(0)
        );
    }
}

#[test]
fn a_frame_ahead_of_the_decoded_stream_or_far_behind_it_is_new() {
    for flavour in FLAVOURS {
        let [f0, f1, _] = frames();
        let mut decoder = decoder_for(&flavour.spec()).expect("decoder");
        let mut out = vec![0i16; flavour.samples() * 4];
        let packet = flavour.payload(&[f0, f1]);
        let samples = flavour.samples() * 2;
        assert_eq!(decoder.decode_at(0, &packet, &mut out), Ok(samples));
        // a gap (lost packets, DTX): nothing is skipped
        assert_eq!(decoder.decode_at(64_000, &packet, &mut out), Ok(samples));
        assert_eq!(decoder.last_skipped_ticks(), 0);
        // the 32-bit timestamp wrapped: a continuation, not a repeat
        assert_eq!(
            decoder.decode_at(u32::MAX - 100, &packet, &mut out),
            Ok(samples)
        );
        let after_wrap = (u32::MAX - 100).wrapping_add(flavour.ticks() * 2);
        assert_eq!(
            decoder.decode_at(after_wrap, &packet, &mut out),
            Ok(samples)
        );
        // far behind: a restarted stream on the same decoder
        assert_eq!(decoder.decode_at(1_000_000, &packet, &mut out), Ok(samples));
        assert_eq!(decoder.decode_at(0, &packet, &mut out), Ok(samples));
    }
}

/// RFC 4867 §4.3.1: the CMR in the header of each payload is the sender's current request, whether
/// or not the speech in the packet is a repeat, so a packet with nothing new still updates it.
#[test]
fn a_packet_with_nothing_new_still_carries_the_current_codec_mode_request() {
    for flavour in FLAVOURS {
        let [f0, ..] = frames();
        let mut decoder = decoder_for(&flavour.spec()).expect("decoder");
        let mut out = vec![0i16; flavour.samples() * 4];
        let mut with_request = flavour.payload(&[f0]);
        // CMR is the high nibble of the first octet (RFC 4867 §4.3.1): request mode 2
        with_request[0] = with_request[0] & 0x0F | 0x20;
        assert_eq!(
            decoder.decode_at(7000, &with_request, &mut out),
            Ok(flavour.samples())
        );
        assert_eq!(decoder.last_mode_request(), Some(2));
        // the same frame again with CMR 5: nothing to decode, the request is 5 now
        with_request[0] = with_request[0] & 0x0F | 0x50;
        assert_eq!(decoder.decode_at(7000, &with_request, &mut out), Ok(0));
        assert_eq!(decoder.last_mode_request(), Some(5));
        // and CMR 15 withdraws it
        with_request[0] |= 0xF0;
        assert_eq!(decoder.decode_at(7000, &with_request, &mut out), Ok(0));
        assert_eq!(decoder.last_mode_request(), None);
    }
}

#[test]
fn a_concealed_lost_packet_moves_the_decoded_stream_on() {
    for flavour in FLAVOURS {
        let [f0, f1, _] = frames();
        let mut decoder = decoder_for(&flavour.spec()).expect("decoder");
        let mut out = vec![0i16; flavour.samples() * 4];
        assert_eq!(
            decoder.decode_at(0, &flavour.payload(&[f0]), &mut out),
            Ok(flavour.samples())
        );
        assert_eq!(decoder.conceal(&mut out), Ok(flavour.samples()));
        // the concealed frame's time is passed: a late copy of it is skipped, the next one decodes
        assert_eq!(
            decoder.decode_at(
                flavour.ticks(),
                &flavour.payload(std::slice::from_ref(&f1)),
                &mut out
            ),
            Ok(0)
        );
        assert_eq!(
            decoder.decode_at(flavour.ticks() * 2, &flavour.payload(&[f1]), &mut out),
            Ok(flavour.samples())
        );
    }
}

#[test]
fn a_decoder_without_timestamps_decodes_every_payload_as_before() {
    for flavour in FLAVOURS {
        let [f0, ..] = frames();
        let mut decoder = decoder_for(&flavour.spec()).expect("decoder");
        let mut out = vec![0i16; flavour.samples() * 4];
        let packet = flavour.payload(&[f0]);
        assert_eq!(decoder.decode(&packet, &mut out), Ok(flavour.samples()));
        assert_eq!(decoder.decode(&packet, &mut out), Ok(flavour.samples()));
        assert_eq!(decoder.last_skipped_ticks(), 0);
    }
}
