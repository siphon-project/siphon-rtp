//! The EVS RTP encoder against the reference, on a synthetic signal.
//!
//! For each configuration the reference encoder (`EVS_cod -mime`) writes the TS 26.445 A.2.6 storage
//! format, which is one header-full frame after another. The Rust encoder is built from the `a=fmtp`
//! that says the same and run over the same PCM, and its payloads are held to the reference three
//! ways:
//!
//! 1. with `hf-only=1` and one frame to a packet, a payload **is** the storage frame, byte for byte
//!    (a frame DTX does not send is no payload at all);
//! 2. in the default format, every payload goes through the reference's own depacketizer
//!    (`evsPayload_unpackFrame`, built as `fn_enc_rtp_unpack`), which must read back the frame type,
//!    the `Q` bit and the frame's octets the reference encoder wrote;
//! 3. the same with three frames to a packet, which the depacketizer walks entry by entry.
//!
//! Then the codec mode request: a bit rate, bandwidth and mode schedule is given to the reference
//! as its own switching files and to the Rust encoder as the CMRs that ask for the same, and the
//! two streams must be byte-identical.
//!
//! Skips when the reference binaries are not built (`sh reference/evs/oracle/build.sh`);
//! `SIPHON_RTP_REQUIRE_ORACLE=1` makes that a failure.
#![cfg(feature = "evs")]
#![allow(clippy::expect_used, reason = "test harness: a panic reports failure")]

// The sequence readers of the module are for the conformance tests.
#[allow(dead_code)]
mod evs_cases;

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use evs_cases::oracle;
use siphon_rtp_codec::evs::frame::{AmrWbIoMode, PrimaryRate};
use siphon_rtp_codec::evs::rtp::cmr::RequestedRate;
use siphon_rtp_codec::evs::rtp::Cmr;
use siphon_rtp_codec::evs_fmtp::EvsBandwidth;
use siphon_rtp_codec::factory::{encoder_for, CodecSpec, EvsParams};

/// Speech-like bursts, digital silence (SID_FIRST / SID update / NO_DATA under DTX), low noise, a
/// second burst and a tone, at `khz` kHz: 3.25 s, 162 whole frames.
fn signal(khz: usize) -> Vec<i16> {
    let per_second = khz * 1000;
    let mut state = 12_345u32;
    let mut noise = move || {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        f64::from((state >> 16) & 0xFFFF) / 65_536.0 - 0.5
    };
    let (mut first, mut second) = (0.0f64, 0.0f64);
    let mut pcm = Vec::new();
    let mut voiced = |count: usize, pitch: usize, pcm: &mut Vec<i16>| {
        for index in 0..count {
            let pulse = if index % pitch == 0 { 6000.0 } else { 0.0 };
            let value = pulse + noise() * 600.0 + 1.6 * first - 0.8 * second;
            second = first;
            first = value;
            pcm.push((value * 0.5).clamp(-20_000.0, 20_000.0) as i16);
        }
    };
    voiced(per_second, 100 * khz / 16, &mut pcm);
    pcm.extend(std::iter::repeat_n(0i16, per_second));
    voiced(per_second / 2, 130 * khz / 16, &mut pcm);
    pcm.extend((0..per_second / 4).map(|index| {
        (8000.0 * (2.0 * std::f64::consts::PI * 1000.0 * index as f64 / per_second as f64).sin())
            as i16
    }));
    pcm.extend(std::iter::repeat_n(0i16, per_second / 4));
    assert_eq!(pcm.len() % (khz * 20), 0);
    pcm
}

fn pcm_bytes(pcm: &[i16]) -> Vec<u8> {
    pcm.iter().flat_map(|sample| sample.to_le_bytes()).collect()
}

/// One frame of the storage format: its table-of-contents octet and its octets.
#[derive(Clone, Debug)]
struct Stored {
    toc: u8,
    octets: Vec<u8>,
}

impl Stored {
    fn no_data(&self) -> bool {
        self.toc & 0x0F == 15
    }

    /// What the reference depacketizer must say for this frame: `(amr_wb_io, frame type, Q, bits,
    /// octets)`.
    fn expected(&self) -> (bool, u8, bool, usize, Vec<u8>) {
        let io = self.toc & 0x20 != 0;
        let index = usize::from(self.toc & 0x0F);
        let bits = if io {
            [132, 177, 253, 285, 317, 365, 397, 461, 477, 35]
                .get(index)
                .copied()
                .unwrap_or(0)
        } else {
            [
                56, 144, 160, 192, 264, 328, 488, 640, 960, 1280, 1920, 2560, 48,
            ]
            .get(index)
            .copied()
            .unwrap_or(0)
        };
        (
            io,
            self.toc & 0x0F,
            !io || self.toc & 0x10 != 0,
            bits,
            self.octets.clone(),
        )
    }
}

fn storage_frames(file: &[u8]) -> Vec<Stored> {
    assert!(file.starts_with(b"#!EVS_MC1.0\n\0\0\0\x01"));
    let mut frames = Vec::new();
    let mut at = 16;
    while at < file.len() {
        let toc = file[at];
        let (_, _, _, bits, _) = Stored {
            toc,
            octets: Vec::new(),
        }
        .expected();
        // an AMR-WB IO SID carries its STI bit and CMI after the 35 bits
        let stored = if toc & 0x20 != 0 && toc & 0x0F == 9 {
            40
        } else {
            bits
        };
        let end = at + 1 + stored.div_ceil(8);
        frames.push(Stored {
            toc,
            octets: file[at + 1..end].to_vec(),
        });
        at = end;
    }
    frames
}

/// Run the reference encoder (storage format, no delay compensation) on `pcm`.
fn reference(
    encoder: &Path,
    dir: &Path,
    arguments: &[&str],
    khz: usize,
    pcm: &[i16],
) -> Vec<Stored> {
    let input = dir.join("input.pcm");
    let coded = dir.join("coded.mime");
    std::fs::write(&input, pcm_bytes(pcm)).expect("write input");
    let output = Command::new(encoder)
        .args(["-q", "-mime", "-no_delay_cmp"])
        .args(arguments)
        .arg(khz.to_string())
        .arg(&input)
        .arg(&coded)
        .output()
        .expect("run EVS_cod");
    assert!(output.status.success(), "{arguments:?}: EVS_cod {output:?}");
    let frames = storage_frames(&std::fs::read(&coded).expect("coded file"));
    assert_eq!(frames.len(), pcm.len() / (khz * 20), "{arguments:?}");
    frames
}

/// The Rust encoder over `pcm`, one entry per packet (empty for a packet DTX does not send).
/// `requests` are codec mode requests handed over before the packet that starts at that frame.
fn encode(
    fmtp: &str,
    frames_per_packet: usize,
    pcm: &[i16],
    requests: &[(usize, Cmr)],
) -> Vec<Vec<u8>> {
    let params = EvsParams::parse(fmtp).expect("fmtp");
    let spec = CodecSpec::new(96, "EVS", 16_000, 1, (20 * frames_per_packet) as u8)
        .with_evs_params(Some(params));
    let mut encoder = encoder_for(&spec).unwrap_or_else(|error| panic!("{fmtp}: {error}"));
    let samples = encoder.frame_samples();
    assert_eq!(samples, pcm.len() / (pcm.len() / samples));
    let mut packets = Vec::new();
    let mut out = vec![0u8; 4096];
    for (index, chunk) in pcm.chunks(samples).enumerate() {
        for (at, request) in requests {
            if *at == index * frames_per_packet {
                let octet = request.to_octet().expect("a request with an octet");
                encoder.request_mode(octet);
            }
        }
        let written = encoder.encode(chunk, &mut out).expect("encode");
        packets.push(out[..written].to_vec());
    }
    packets
}

/// Hand `payloads` to the reference depacketizer: per payload, its frames as
/// `(index, amr_wb_io, frame type, Q, bits, octets)`.
type Unpacked = Vec<(usize, bool, u8, bool, usize, Vec<u8>)>;

fn unpack(
    unpacker: &Path,
    header_full_only: bool,
    payloads: &[Vec<u8>],
) -> Vec<Result<Unpacked, ()>> {
    let mut child = Command::new(unpacker)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("run the unpacker");
    let mut input = String::new();
    for payload in payloads {
        input.push_str(if header_full_only { "1 " } else { "0 " });
        for octet in payload {
            input.push_str(&format!("{octet:02x}"));
        }
        input.push('\n');
    }
    let mut stdin = child.stdin.take().expect("stdin");
    let writer = std::thread::spawn(move || {
        stdin.write_all(input.as_bytes()).expect("write payloads");
    });
    let output = child.wait_with_output().expect("unpacker output");
    writer.join().expect("writer");
    assert!(
        output.status.success(),
        "the reference depacketizer died: {output:?}"
    );
    let text = String::from_utf8(output.stdout).expect("utf8");
    let mut results = Vec::new();
    let mut current = Vec::new();
    for line in text.lines() {
        match line {
            "END" => results.push(Ok(std::mem::take(&mut current))),
            "ERR" => {
                current.clear();
                results.push(Err(()));
            }
            _ => {
                let fields: Vec<&str> = line.split(' ').collect();
                assert_eq!(fields[0], "F", "{line}");
                let number = |at: usize| fields[at].parse::<usize>().expect("number");
                let octets = fields
                    .get(6)
                    .map(|hex| {
                        (0..hex.len())
                            .step_by(2)
                            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hex"))
                            .collect()
                    })
                    .unwrap_or_default();
                current.push((
                    number(1),
                    number(2) == 1,
                    number(3) as u8,
                    number(4) == 1,
                    number(5),
                    octets,
                ));
            }
        }
    }
    assert_eq!(results.len(), payloads.len(), "one answer per payload");
    results
}

/// `(name, reference arguments, input kHz, a=fmtp)`; the fmtp says what the arguments say.
type Configuration = (&'static str, &'static [&'static str], usize, &'static str);

const CONFIGURATIONS: &[Configuration] = &[
    ("evs 7.2 nb", &["7200"], 8, "br=7.2;bw=nb;dtx=0"),
    ("evs 7.2 nb dtx", &["-dtx", "7200"], 8, "br=7.2;bw=nb"),
    ("evs 9.6 wb", &["9600"], 16, "br=9.6;bw=nb-wb;dtx=0"),
    (
        "evs 13.2 wb dtx",
        &["-dtx", "13200"],
        16,
        "br=13.2;bw=nb-wb",
    ),
    ("evs 13.2 wb", &["13200"], 16, "br=13.2;bw=nb-wb;dtx=0"),
    (
        "evs 24.4 wb dtx",
        &["-dtx", "24400"],
        16,
        "br=24.4;bw=nb-wb;dtx=1",
    ),
    (
        "evs 13.2 swb channel-aware offset 5",
        &["-rf", "HI", "5", "13200"],
        32,
        "br=13.2;bw=nb-swb;ch-aw-recv=5;dtx=0",
    ),
    (
        "evs 13.2 wb channel-aware offset 3 dtx",
        &["-dtx", "-rf", "HI", "3", "13200"],
        16,
        "br=13.2;bw=nb-wb;ch-aw-recv=3",
    ),
    (
        "evs 16.4 swb",
        &["-max_band", "SWB", "16400"],
        32,
        "br=16.4;bw=nb-swb;dtx=0",
    ),
    (
        "evs 32 swb dtx",
        &["-dtx", "-max_band", "SWB", "32000"],
        32,
        "br=32;bw=nb-swb",
    ),
    (
        "evs 64 fb",
        &["-max_band", "FB", "64000"],
        48,
        "br=64;bw=nb-fb;dtx=0",
    ),
    (
        "evs 128 fb dtx",
        &["-dtx", "-max_band", "FB", "128000"],
        48,
        "br=128;bw=nb-fb",
    ),
    (
        "evs 5.9 vbr wb dtx",
        &["-dtx", "5900"],
        16,
        "br=5.9;bw=nb-wb",
    ),
    (
        "io 6.6 dtx",
        &["-dtx", "6600"],
        16,
        "evs-mode-switch=1;mode-set=0;bw=nb-wb",
    ),
    (
        "io 8.85",
        &["8850"],
        16,
        "evs-mode-switch=1;mode-set=1;bw=nb-wb;dtx=0",
    ),
    (
        "io 12.65 dtx",
        &["-dtx", "12650"],
        16,
        "evs-mode-switch=1;mode-set=2;bw=nb-wb",
    ),
    (
        "io 23.85 dtx",
        &["-dtx", "23850"],
        16,
        "evs-mode-switch=1;mode-set=8;bw=nb-wb",
    ),
    (
        "io 12.65 at 32 kHz",
        &["-dtx", "12650"],
        32,
        "evs-mode-switch=1;mode-set=2;bw=nb-swb",
    ),
];

/// Everything a reference run and an encoder run are compared on.
fn compare(
    name: &str,
    stored: &[Stored],
    fmtp: &str,
    pcm: &[i16],
    unpacker: &Path,
    covered: &mut usize,
) {
    // 1. hf-only, one frame a packet: the payload is the storage frame
    let hf_fmtp = format!("{fmtp};hf-only=1");
    let payloads = encode(&hf_fmtp, 1, pcm, &[]);
    assert_eq!(payloads.len(), stored.len(), "{name}");
    for (index, (payload, frame)) in payloads.iter().zip(stored).enumerate() {
        if frame.no_data() {
            assert!(
                payload.is_empty(),
                "{name} frame {index}: NO_DATA is not sent"
            );
        } else {
            let mut expected = vec![frame.toc];
            expected.extend_from_slice(&frame.octets);
            assert_eq!(payload, &expected, "{name} frame {index}: hf-only payload");
            *covered += 1;
        }
    }

    // 2 and 3. the default format, and three frames a packet, through the reference depacketizer
    for (per_packet, hf_only) in [(1, false), (3, false), (3, true)] {
        let fmtp = if hf_only { hf_fmtp.as_str() } else { fmtp };
        let packets = encode(fmtp, per_packet, pcm, &[]);
        let sent: Vec<Vec<u8>> = packets.iter().filter(|p| !p.is_empty()).cloned().collect();
        let answers = unpack(unpacker, hf_only, &sent);
        let mut answers = answers.into_iter();
        for (index, packet) in packets.iter().enumerate() {
            let frames = &stored[index * per_packet..(index + 1) * per_packet];
            if packet.is_empty() {
                assert!(
                    frames.iter().all(Stored::no_data),
                    "{name} x{per_packet}: packet {index} dropped with speech in it"
                );
                continue;
            }
            let answer = answers.next().expect("an answer").unwrap_or_else(|()| {
                panic!("{name} x{per_packet}: the reference refused packet {index}")
            });
            assert_eq!(
                answer.len(),
                per_packet,
                "{name} x{per_packet} packet {index}"
            );
            for (position, (got, frame)) in answer.iter().zip(frames).enumerate() {
                let (io, frame_type, quality, bits, octets) = frame.expected();
                assert_eq!(
                    (got.1, got.2, got.3, got.4),
                    (io, frame_type, quality, bits),
                    "{name} x{per_packet} packet {index} frame {position}"
                );
                assert_eq!(
                    got.5, octets,
                    "{name} x{per_packet} packet {index} frame {position}: octets"
                );
                *covered += 1;
            }
        }
    }
}

#[test]
fn every_configuration_writes_what_the_reference_encoder_and_depacketizer_say() {
    let (Some(encoder), Some(unpacker)) = (oracle::encoder(), oracle::unpacker()) else {
        assert!(
            !oracle::required(),
            "SIPHON_RTP_REQUIRE_ORACLE=1 but EVS_cod and fn_enc_rtp_unpack are not built"
        );
        eprintln!("skipping: the reference encoder and depacketizer are not built");
        return;
    };
    let dir = oracle::scratch("encode");
    let mut covered = 0;
    let mut sid_and_no_data = 0;
    for &(name, arguments, khz, fmtp) in CONFIGURATIONS {
        let pcm = signal(khz);
        let stored = reference(&encoder, &dir, arguments, khz, &pcm);
        sid_and_no_data += stored
            .iter()
            .filter(|frame| matches!(frame.toc & 0x0F, 9 | 12 | 15))
            .count();
        compare(name, &stored, fmtp, &pcm, &unpacker, &mut covered);
    }
    let _ = std::fs::remove_dir_all(&dir);
    // the DTX configurations exercise SID and NO_DATA frames, and every frame was compared
    assert!(sid_and_no_data > 0, "no SID or NO_DATA frame in any run");
    assert!(covered > 5_000, "{covered} frames compared");
}

/// A schedule: from `frame`, the rate in bit/s the reference runs at and the request that asks the
/// Rust encoder for it.
fn primary(bandwidth: EvsBandwidth, rate: PrimaryRate) -> Cmr {
    Cmr::Primary {
        bandwidth,
        rate: RequestedRate::Fixed(rate),
    }
}

#[test]
fn codec_mode_requests_steer_the_encoder_as_the_reference_switching_files_do() {
    let (Some(encoder), Some(_unpacker)) = (oracle::encoder(), oracle::unpacker()) else {
        assert!(
            !oracle::required(),
            "SIPHON_RTP_REQUIRE_ORACLE=1 but EVS_cod and fn_enc_rtp_unpack are not built"
        );
        eprintln!("skipping: the reference encoder and depacketizer are not built");
        return;
    };
    let dir = oracle::scratch("cmr");
    let khz = 32;
    let pcm = signal(khz);
    let frames = pcm.len() / (khz * 20);
    // (first frame, rate, request)
    let steps: &[(usize, i32, Cmr)] = &[
        (
            0,
            13_200,
            primary(EvsBandwidth::SuperWideband, PrimaryRate::Rate13200),
        ),
        (
            20,
            24_400,
            primary(EvsBandwidth::SuperWideband, PrimaryRate::Rate24400),
        ),
        (
            45,
            9_600,
            primary(EvsBandwidth::SuperWideband, PrimaryRate::Rate9600),
        ),
        (
            70,
            32_000,
            primary(EvsBandwidth::SuperWideband, PrimaryRate::Rate32000),
        ),
        (
            95,
            16_400,
            primary(EvsBandwidth::SuperWideband, PrimaryRate::Rate16400),
        ),
        (
            120,
            48_000,
            primary(EvsBandwidth::SuperWideband, PrimaryRate::Rate48000),
        ),
        (
            140,
            13_200,
            primary(EvsBandwidth::SuperWideband, PrimaryRate::Rate13200),
        ),
    ];
    let mut rates = Vec::new();
    for frame in 0..frames {
        let step = steps
            .iter()
            .rfind(|(first, _, _)| *first <= frame)
            .expect("a step");
        rates.extend_from_slice(&step.1.to_le_bytes());
    }
    std::fs::write(dir.join("rates.bin"), &rates).expect("write the rate schedule");
    let stored = reference(
        &encoder,
        &dir,
        &[
            "-max_band",
            "SWB",
            dir.join("rates.bin").to_str().expect("path"),
        ],
        khz,
        &pcm,
    );
    let requests: Vec<(usize, Cmr)> = steps[1..]
        .iter()
        .map(|(frame, _, request)| (*frame, *request))
        .collect();
    let payloads = encode("br=5.9-128;bw=nb-swb;dtx=0;hf-only=1", 1, &pcm, &requests);
    assert_eq!(payloads.len(), stored.len());
    let mut compared = 0;
    for (index, (payload, frame)) in payloads.iter().zip(&stored).enumerate() {
        let mut expected = vec![frame.toc];
        expected.extend_from_slice(&frame.octets);
        assert_eq!(payload, &expected, "frame {index}");
        compared += 1;
    }
    assert_eq!(compared, frames);
    // the frame types follow the schedule: a request changed the rate of the next frame
    let types: Vec<u8> = payloads.iter().map(|payload| payload[0] & 0x0F).collect();
    assert_eq!(types[0], 4);
    assert_eq!(types[30], 6);
    assert_eq!(types[50], 3);
    assert_eq!(types[80], 7);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_mode_switch_between_the_primary_and_the_amr_wb_io_modes_follows_the_reference() {
    let (Some(encoder), Some(_unpacker)) = (oracle::encoder(), oracle::unpacker()) else {
        assert!(
            !oracle::required(),
            "SIPHON_RTP_REQUIRE_ORACLE=1 but EVS_cod and fn_enc_rtp_unpack are not built"
        );
        eprintln!("skipping: the reference encoder and depacketizer are not built");
        return;
    };
    let dir = oracle::scratch("switch");
    let khz = 16;
    let pcm = signal(khz);
    let frames = pcm.len() / (khz * 20);
    let io = |mode: u8| Cmr::AmrWbIo(AmrWbIoMode::from_index(mode).expect("mode"));
    // (first frame, bit rate, request); 12650, 8850 and 23850 are AMR-WB IO rates. The stream
    // starts in the IO mode, as `evs-mode-switch=1` says, at its start mode 12.65 kbit/s.
    let steps: &[(usize, i32, Cmr)] = &[
        (0, 12_650, io(2)),
        (
            30,
            13_200,
            primary(EvsBandwidth::Wideband, PrimaryRate::Rate13200),
        ),
        (60, 8_850, io(1)),
        (
            80,
            24_400,
            primary(EvsBandwidth::Wideband, PrimaryRate::Rate24400),
        ),
        (110, 23_850, io(8)),
        (
            140,
            13_200,
            primary(EvsBandwidth::Wideband, PrimaryRate::Rate13200),
        ),
    ];
    let mut rates = Vec::new();
    for frame in 0..frames {
        let step = steps
            .iter()
            .rfind(|(first, _, _)| *first <= frame)
            .expect("a step");
        rates.extend_from_slice(&step.1.to_le_bytes());
    }
    std::fs::write(dir.join("rates.bin"), &rates).expect("write the rate schedule");
    let stored = reference(
        &encoder,
        &dir,
        &[
            "-max_band",
            "WB",
            dir.join("rates.bin").to_str().expect("path"),
        ],
        khz,
        &pcm,
    );
    let requests: Vec<(usize, Cmr)> = steps[1..]
        .iter()
        .map(|(frame, _, request)| (*frame, *request))
        .collect();
    let payloads = encode(
        "br=5.9-128;bw=nb-wb;dtx=0;hf-only=1;evs-mode-switch=1",
        1,
        &pcm,
        &requests,
    );
    assert_eq!(payloads.len(), stored.len());
    for (index, (payload, frame)) in payloads.iter().zip(&stored).enumerate() {
        let mut expected = vec![frame.toc];
        expected.extend_from_slice(&frame.octets);
        assert_eq!(payload, &expected, "frame {index}");
    }
    let io_frames = stored.iter().filter(|frame| frame.toc & 0x20 != 0).count();
    assert!(
        io_frames > 40 && io_frames < frames,
        "{io_frames} IO frames"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_bandwidth_request_limits_the_coded_bandwidth_as_the_reference_schedule_does() {
    let (Some(encoder), Some(_unpacker)) = (oracle::encoder(), oracle::unpacker()) else {
        assert!(
            !oracle::required(),
            "SIPHON_RTP_REQUIRE_ORACLE=1 but EVS_cod and fn_enc_rtp_unpack are not built"
        );
        eprintln!("skipping: the reference encoder and depacketizer are not built");
        return;
    };
    let dir = oracle::scratch("bandwidth");
    let khz = 48;
    let pcm = signal(khz);
    let frames = pcm.len() / (khz * 20);
    // (frames, bandwidth name, bandwidth) at 32 kbit/s, which every bandwidth from WB carries
    let bandwidth_steps: &[(usize, &str, EvsBandwidth)] = &[
        (40, "FB", EvsBandwidth::Fullband),
        (40, "WB", EvsBandwidth::Wideband),
        (40, "SWB", EvsBandwidth::SuperWideband),
        (frames - 120, "FB", EvsBandwidth::Fullband),
    ];
    let mut text = String::new();
    let mut requests = Vec::new();
    let mut at = 0;
    for (count, name, bandwidth) in bandwidth_steps {
        text.push_str(&format!("{count} {name}\n"));
        requests.push((at, primary(*bandwidth, PrimaryRate::Rate32000)));
        at += count;
    }
    std::fs::write(dir.join("bandwidth.txt"), text).expect("write the bandwidth schedule");
    let stored = reference(
        &encoder,
        &dir,
        &[
            "-max_band",
            dir.join("bandwidth.txt").to_str().expect("path"),
            "32000",
        ],
        khz,
        &pcm,
    );
    let payloads = encode("br=32;bw=nb-fb;dtx=0;hf-only=1", 1, &pcm, &requests[1..]);
    assert_eq!(payloads.len(), stored.len());
    for (index, (payload, frame)) in payloads.iter().zip(&stored).enumerate() {
        let mut expected = vec![frame.toc];
        expected.extend_from_slice(&frame.octets);
        assert_eq!(payload, &expected, "frame {index}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
