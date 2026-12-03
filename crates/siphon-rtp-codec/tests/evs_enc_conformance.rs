//! Conformance of the EVS encoder against the 3GPP TS 26.444 fixed-point sequences.
//!
//! TS 26.444 §7.1: for an implementation of the fixed-point reference, encoding each `*.INP` must
//! reproduce its `*.COD` bit-exactly. The cases are upstream's own, from `Readme_AMRWB_IO_enc.txt`
//! (parsed as `io_ini_enc_fx` does, `tests/evs_enc_cases/`), run through the frame loop of
//! `encoder.c`.
//!
//! The AMR-WB IO gate covers the 477 sequences that stay inside AMR-WB IO mode: every rate, with
//! and without DTX, and the rate switching between the AMR-WB IO rates (`sw_amrwb.bin`). The 53
//! that switch to and from EVS primary modes (`sw_amrwb_evs.bin`) are pinned in
//! [`AMR_WB_EVS_SWITCHING_IDENTICAL`]. The number byte-identical per (bit rate, input kHz) is pinned
//! in [`AMR_WB_IO_IDENTICAL`], like the decoder's gate.
//!
//! The sequences are copyrighted and gitignored, so this skips when they are absent and
//! `SIPHON_RTP_REQUIRE_VECTORS=1` turns that skip into a failure.
//! `SIPHON_RTP_ENC_FILTER=<text>` restricts the run to the cases whose output name contains it
//! (and skips the pinned counts).

#![cfg(feature = "evs")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod evs_enc_cases;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use evs_enc_cases::{
    cases, frames, required, vectors_dir, BitstreamFormat, EncCase, FrameDriver, SCRIPTS,
};
use siphon_rtp_codec::evs::com::bitstream::{indices_to_serial, write_indices};
use siphon_rtp_codec::evs::enc::amr_wb_enc::amr_wb_enc;
use siphon_rtp_codec::evs::enc::evs_enc::{evs_enc, EvsEncWorkspace};
use siphon_rtp_codec::evs::enc::init_enc::init_encoder;
use siphon_rtp_codec::evs::enc::state::EncoderState;

/// Cases in `Readme_AMRWB_IO_enc.txt`.
const AMR_WB_IO_CASES: usize = 530;
/// Cases that switch between AMR-WB IO and EVS primary modes (`sw_amrwb_evs.bin`).
const EVS_SWITCHING_CASES: usize = 53;
/// EVS cases that switch the bit rate or the bandwidth while running.
const EVS_RATE_BANDWIDTH_CASES: usize = 60;

/// Sequences byte-identical to their `.COD`, per (bit rate in bit/s or `0` for a switching
/// schedule, input kHz). Exact counts, so a case that gains, loses or moves between buckets is
/// caught as well.
const AMR_WB_IO_IDENTICAL: &[((i32, i32), usize)] = &[
    ((0, 16), 53),
    ((6600, 16), 53),
    ((8850, 16), 53),
    ((12650, 16), 53),
    ((14250, 16), 53),
    ((15850, 16), 53),
    ((19850, 16), 53),
    ((23050, 16), 53),
    ((23850, 16), 53),
];

/// Whether the sequence runs inside AMR-WB IO mode (the AMR-WB IO encoder is the one that runs it).
fn is_amr_wb_io_only(case: &EncCase) -> bool {
    case.config.opt_amr_wb
        && !case
            .config
            .rate_schedule
            .as_deref()
            .is_some_and(|schedule| schedule.ends_with("sw_amrwb_evs.bin"))
}

/// Whether the sequence switches between AMR-WB IO and the EVS primary modes (`sw_amrwb_evs.bin`).
fn is_amr_wb_evs_switching(case: &EncCase) -> bool {
    case.config
        .rate_schedule
        .as_deref()
        .is_some_and(|schedule| schedule.ends_with("sw_amrwb_evs.bin"))
}

/// The bucket of `case` in [`AMR_WB_IO_IDENTICAL`].
fn bucket(case: &EncCase) -> (i32, i32) {
    let rate = if case.config.rate_schedule.is_some() {
        0
    } else {
        case.config.total_brate
    };
    (rate, case.config.input_fs / 1000)
}

/// Encode one sequence the way `encoder.c` does and return the bitstream.
fn encode(case: &EncCase, root: &Path) -> Result<Vec<u8>, String> {
    let inputs = case.inputs(root)?;
    let pcm = inputs.pcm.clone();
    let mut st = Box::new(EncoderState::zeroed());
    case.config.apply(&mut st);
    let _ = init_encoder(&mut st);
    let frames = frames(
        &pcm,
        case.config.input_fs,
        case.config.input_frame,
        case.config.no_delay_cmp,
    );
    let mut driver = FrameDriver::new(&case.config, inputs, frames.len(), &st);

    let mut out = Vec::new();
    let mut serial = [0u8; 2048];
    let mut workspace = EvsEncWorkspace::new();
    for (index, frame) in frames.iter().enumerate() {
        driver.prepare(&case.config, &mut st);
        if st.opt_amr_wb == 0 {
            evs_enc(&mut st, &mut workspace, frame, frame.len() as i16)
                .map_err(|error| format!("frame {index}: {error}"))?;
        } else {
            amr_wb_enc(&mut st, frame, frame.len() as i16).map_err(|error| error.to_string())?;
        }
        let mut size = 0i16;
        if case.config.bitstream_format == BitstreamFormat::Mime {
            indices_to_serial(&st, &mut serial, &mut size);
        }
        write_indices(&mut st, &mut out, &serial, size).map_err(|error| error.to_string())?;
    }
    Ok(out)
}

/// `None` when the sequence is byte-identical to the reference, the first difference otherwise.
fn outcome(case: &EncCase, root: &Path) -> Option<String> {
    let reference = match std::fs::read(root.join(&case.reference)) {
        Ok(reference) => reference,
        Err(error) => return Some(format!("reference: {error}")),
    };
    let bitstream = match encode(case, root) {
        Ok(bitstream) => bitstream,
        Err(reason) => return Some(reason),
    };
    if bitstream == reference {
        return None;
    }
    let at = bitstream
        .iter()
        .zip(&reference)
        .position(|(ours, theirs)| ours != theirs)
        .unwrap_or(bitstream.len().min(reference.len()));
    Some(format!(
        "first difference at byte {at} ({} bytes against {})",
        bitstream.len(),
        reference.len()
    ))
}

#[test]
fn every_amr_wb_io_encoder_sequence_is_byte_identical() {
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but reference/evs/testvec is absent"
        );
        eprintln!("skipping: EVS conformance sequences not installed (sh reference/evs/fetch.sh)");
        return;
    };
    let all = cases(&root, SCRIPTS[1]).expect("the AMR-WB IO encoder cases parse");
    assert_eq!(
        all.len(),
        AMR_WB_IO_CASES,
        "the script changed its case count"
    );
    let (runnable, switching): (Vec<EncCase>, Vec<EncCase>) =
        all.into_iter().partition(is_amr_wb_io_only);
    assert_eq!(switching.len(), EVS_SWITCHING_CASES);
    assert_eq!(runnable.len(), AMR_WB_IO_CASES - EVS_SWITCHING_CASES);

    let filter = std::env::var("SIPHON_RTP_ENC_FILTER").ok();
    let selected: Vec<&EncCase> = runnable
        .iter()
        .filter(|case| {
            filter
                .as_deref()
                .is_none_or(|text| case.reference.contains(text))
        })
        .collect();

    let next = AtomicUsize::new(0);
    let results = Mutex::new(Vec::new());
    let workers = std::thread::available_parallelism()
        .map_or(4, usize::from)
        .min(8);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(case) = selected.get(index) else {
                    break;
                };
                let failure = outcome(case, &root);
                results
                    .lock()
                    .unwrap()
                    .push((bucket(case), case.reference.clone(), failure));
            });
        }
    });

    let mut identical: BTreeMap<(i32, i32), usize> = BTreeMap::new();
    let mut failures = Vec::new();
    for (bucket, name, failure) in results.into_inner().unwrap() {
        match failure {
            None => *identical.entry(bucket).or_default() += 1,
            Some(reason) => failures.push(format!("{name}: {reason}")),
        }
    }
    failures.sort();
    eprintln!(
        "{} sequences byte-identical, {} failed",
        identical.values().sum::<usize>(),
        failures.len()
    );
    for failure in &failures {
        eprintln!("FAIL {failure}");
    }
    assert!(failures.is_empty(), "{} sequences failed", failures.len());
    if filter.is_none() {
        let expected: BTreeMap<(i32, i32), usize> = AMR_WB_IO_IDENTICAL.iter().copied().collect();
        assert_eq!(
            identical, expected,
            "byte-identical sequences per (bit rate, input kHz) changed"
        );
    }
}

/// The EVS 7.2 and 8.0 kbit/s ACELP sequences (NB and WB input, no DTX): the first phase of the
/// EVS primary encoder, `Readme_EVS_enc.txt` cases 2, 4, 16, 17, 31, 32, 45, 48, 75, 76, 104, 105.
const EVS_ACELP_SEQUENCES: &[&str] = &[
    "stv8c_7200_8kHz",
    "stv8c_8000_8kHz",
    "stv8n1_7200_8kHz",
    "stv8n1_8000_8kHz",
    "stv8n2_7200_8kHz",
    "stv8n2_8000_8kHz",
    "stv16c_7200_16kHz",
    "stv16c_8000_16kHz",
    "stv16n1_7200_16kHz",
    "stv16n1_8000_16kHz",
    "stv16n2_7200_16kHz",
    "stv16n2_8000_16kHz",
];

/// Sequences of [`EVS_ACELP_SEQUENCES`] byte-identical to their `.COD`, per (bit rate, input kHz).
const EVS_ACELP_IDENTICAL: &[((i32, i32), usize)] = &[
    ((7200, 8), 3),
    ((7200, 16), 3),
    ((8000, 8), 3),
    ((8000, 16), 3),
];

fn check_evs_sequences(sequences: &[&str], pinned: &[((i32, i32), usize)]) {
    check_evs_sequences_by(sequences, pinned, bucket);
}

/// [`check_evs_sequences`] with the sequences counted by `key` instead of (bit rate, input kHz).
fn check_evs_sequences_by<K: Ord + Copy + std::fmt::Debug + Send>(
    sequences: &[&str],
    pinned: &[(K, usize)],
    key: fn(&EncCase) -> K,
) {
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but reference/evs/testvec is absent"
        );
        eprintln!("skipping: EVS conformance sequences not installed (sh reference/evs/fetch.sh)");
        return;
    };
    let all = cases(&root, SCRIPTS[0]).expect("the EVS encoder cases parse");
    let selected: Vec<&EncCase> = all
        .iter()
        .filter(|case| {
            sequences.iter().any(|name| {
                case.reference
                    .rsplit('/')
                    .next()
                    .is_some_and(|file| file == format!("{name}.COD"))
            })
        })
        .collect();
    assert_eq!(selected.len(), sequences.len());

    let next = AtomicUsize::new(0);
    let results = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..6 {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(case) = selected.get(index) else {
                    break;
                };
                let failure = outcome(case, &root);
                results
                    .lock()
                    .unwrap()
                    .push((key(case), case.reference.clone(), failure));
            });
        }
    });

    let mut identical: BTreeMap<K, usize> = BTreeMap::new();
    let mut failures = Vec::new();
    for (bucket, name, failure) in results.into_inner().unwrap() {
        match failure {
            None => *identical.entry(bucket).or_default() += 1,
            Some(reason) => failures.push(format!("{name}: {reason}")),
        }
    }
    failures.sort();
    for failure in &failures {
        eprintln!("FAIL {failure}");
    }
    assert!(failures.is_empty(), "{} sequences failed", failures.len());
    let expected: BTreeMap<K, usize> = pinned.iter().copied().collect();
    assert_eq!(
        identical, expected,
        "byte-identical sequences per (bit rate, input kHz) changed"
    );
}

#[test]
fn every_evs_acelp_encoder_sequence_is_byte_identical() {
    check_evs_sequences(EVS_ACELP_SEQUENCES, EVS_ACELP_IDENTICAL);
}

/// The EVS 13.2 kbit/s sequences (NB, WB and SWB input, no DTX): MODE1 with the ACELP / TCX20
/// switch and the HQ core, `Readme_EVS_enc.txt` cases 3, 19, 34, 50, 78, 107, 138, 167, 197.
const EVS_13K2_SEQUENCES: &[&str] = &[
    "stv8c_13200_8kHz",
    "stv8n1_13200_8kHz",
    "stv8n2_13200_8kHz",
    "stv16c_13200_16kHz",
    "stv16n1_13200_16kHz",
    "stv16n2_13200_16kHz",
    "stv32c_13200_32kHz",
    "stv32n1_13200_32kHz",
    "stv32n2_13200_32kHz",
];

/// Sequences of [`EVS_13K2_SEQUENCES`] byte-identical to their `.COD`, per (bit rate, input kHz).
const EVS_13K2_IDENTICAL: &[((i32, i32), usize)] =
    &[((13200, 8), 3), ((13200, 16), 3), ((13200, 32), 3)];

#[test]
fn every_evs_13k2_encoder_sequence_is_byte_identical() {
    check_evs_sequences(EVS_13K2_SEQUENCES, EVS_13K2_IDENTICAL);
}

/// The EVS MODE2 sequences (9.6, 16.4, 24.4, 48, 96 and 128 kbit/s; NB, WB and SWB input, no
/// DTX), `Readme_EVS_enc.txt` phase "c" of the encoder plan.
const EVS_MODE2_SEQUENCES: &[&str] = &[
    "stv8c_9600_8kHz",
    "stv8n1_9600_8kHz",
    "stv8n2_9600_8kHz",
    "stv16c_9600_16kHz",
    "stv16n1_9600_16kHz",
    "stv16n2_9600_16kHz",
    "stv32c_9600_32kHz",
    "stv32n1_9600_32kHz",
    "stv32n2_9600_32kHz",
    "stv8c_16400_8kHz",
    "stv8n1_16400_8kHz",
    "stv8n2_16400_8kHz",
    "stv16c_16400_16kHz",
    "stv16n1_16400_16kHz",
    "stv16n2_16400_16kHz",
    "stv32c_16400_32kHz",
    "stv32n1_16400_32kHz",
    "stv32n2_16400_32kHz",
    "stv8c_24400_8kHz",
    "stv8n1_24400_8kHz",
    "stv8n2_24400_8kHz",
    "stv16c_24400_16kHz",
    "stv16n1_24400_16kHz",
    "stv16n2_24400_16kHz",
    "stv32c_24400_32kHz",
    "stv32n1_24400_32kHz",
    "stv32n2_24400_32kHz",
    "stv16c_48000_16kHz",
    "stv16n1_48000_16kHz",
    "stv16n2_48000_16kHz",
    "stv32c_48000_32kHz",
    "stv32n1_48000_32kHz",
    "stv32n2_48000_32kHz",
    "stv16c_96000_16kHz",
    "stv16n1_96000_16kHz",
    "stv16n2_96000_16kHz",
    "stv32c_96000_32kHz",
    "stv32n1_96000_32kHz",
    "stv32n2_96000_32kHz",
    "stv16c_128000_16kHz",
    "stv16n1_128000_16kHz",
    "stv16n2_128000_16kHz",
    "stv32c_128000_32kHz",
    "stv32n1_128000_32kHz",
    "stv32n2_128000_32kHz",
];

/// Sequences of [`EVS_MODE2_SEQUENCES`] byte-identical to their `.COD`, per (bit rate, input kHz).
const EVS_MODE2_IDENTICAL: &[((i32, i32), usize)] = &[
    ((9600, 8), 3),
    ((9600, 16), 3),
    ((9600, 32), 3),
    ((16400, 8), 3),
    ((16400, 16), 3),
    ((16400, 32), 3),
    ((24400, 8), 3),
    ((24400, 16), 3),
    ((24400, 32), 3),
    ((48000, 16), 3),
    ((48000, 32), 3),
    ((96000, 16), 3),
    ((96000, 32), 3),
    ((128000, 16), 3),
    ((128000, 32), 3),
];

#[test]
fn every_evs_mode2_encoder_sequence_is_byte_identical() {
    check_evs_sequences(EVS_MODE2_SEQUENCES, EVS_MODE2_IDENTICAL);
}

/// The EVS sequences of phases "d", "e" and "f" of the encoder plan: HQ/MDCT at 32 and 64 kbit/s
/// (12), `-max_band FB` (21) and `-dtx` with LP-CNG and FD-CNG, NB to FB (99).
const EVS_HQ_FB_DTX_SEQUENCES: &[&str] = &[
    "stv16c_32000_16kHz",
    "stv16c_64000_16kHz",
    "stv16n1_32000_16kHz",
    "stv16n1_64000_16kHz",
    "stv16n2_32000_16kHz",
    "stv16n2_64000_16kHz",
    "stv32c_32000_32kHz",
    "stv32c_64000_32kHz",
    "stv32n1_32000_32kHz",
    "stv32n1_64000_32kHz",
    "stv32n2_32000_32kHz",
    "stv32n2_64000_32kHz",
    "stv48c_48000_48kHz",
    "stv48c_16400_48kHz",
    "stv48c_32000_48kHz",
    "stv48c_24400_48kHz",
    "stv48c_64000_48kHz",
    "stv48c_96000_48kHz",
    "stv48c_128000_48kHz",
    "stv48n1_16400_48kHz",
    "stv48n1_24400_48kHz",
    "stv48n1_32000_48kHz",
    "stv48n1_48000_48kHz",
    "stv48n1_64000_48kHz",
    "stv48n1_96000_48kHz",
    "stv48n1_128000_48kHz",
    "stv48n2_16400_48kHz",
    "stv48n2_24400_48kHz",
    "stv48n2_32000_48kHz",
    "stv48n2_48000_48kHz",
    "stv48n2_64000_48kHz",
    "stv48n2_96000_48kHz",
    "stv48n2_128000_48kHz",
    "stv8c_dtx_7200_8kHz",
    "stv8c_dtx_8000_8kHz",
    "stv8c_dtx_9600_8kHz",
    "stv8c_dtx_13200_8kHz",
    "stv8c_dtx_16400_8kHz",
    "stv8c_dtx_24400_8kHz",
    "stv8n1_dtx_7200_8kHz",
    "stv8n1_dtx_8000_8kHz",
    "stv8n1_dtx_9600_8kHz",
    "stv8n1_dtx_13200_8kHz",
    "stv8n1_dtx_16400_8kHz",
    "stv8n1_dtx_24400_8kHz",
    "stv8n2_dtx_7200_8kHz",
    "stv8n2_dtx_8000_8kHz",
    "stv8n2_dtx_9600_8kHz",
    "stv8n2_dtx_13200_8kHz",
    "stv8n2_dtx_16400_8kHz",
    "stv8n2_dtx_24400_8kHz",
    "stv16c_dtx_7200_16kHz",
    "stv16c_dtx_8000_16kHz",
    "stv16c_dtx_9600_16kHz",
    "stv16c_dtx_13200_16kHz",
    "stv16c_dtx_16400_16kHz",
    "stv16c_dtx_24400_16kHz",
    "stv16c_dtx_32000_16kHz",
    "stv16c_dtx_48000_16kHz",
    "stv16c_dtx_64000_16kHz",
    "stv16c_dtx_96000_16kHz",
    "stv16c_dtx_128000_16kHz",
    "stv16n1_dtx_7200_16kHz",
    "stv16n1_dtx_8000_16kHz",
    "stv16n1_dtx_9600_16kHz",
    "stv16n1_dtx_13200_16kHz",
    "stv16n1_dtx_16400_16kHz",
    "stv16n1_dtx_24400_16kHz",
    "stv16n1_dtx_32000_16kHz",
    "stv16n1_dtx_48000_16kHz",
    "stv16n1_dtx_64000_16kHz",
    "stv16n1_dtx_96000_16kHz",
    "stv16n1_dtx_128000_16kHz",
    "stv16n2_dtx_7200_16kHz",
    "stv16n2_dtx_8000_16kHz",
    "stv16n2_dtx_9600_16kHz",
    "stv16n2_dtx_13200_16kHz",
    "stv16n2_dtx_16400_16kHz",
    "stv16n2_dtx_24400_16kHz",
    "stv16n2_dtx_32000_16kHz",
    "stv16n2_dtx_48000_16kHz",
    "stv16n2_dtx_64000_16kHz",
    "stv16n2_dtx_96000_16kHz",
    "stv16n2_dtx_128000_16kHz",
    "stv32c_dtx_9600_32kHz",
    "stv32c_dtx_13200_32kHz",
    "stv32c_dtx_16400_32kHz",
    "stv32c_dtx_24400_32kHz",
    "stv32c_dtx_32000_32kHz",
    "stv32c_dtx_48000_32kHz",
    "stv32c_dtx_64000_32kHz",
    "stv32c_dtx_96000_32kHz",
    "stv32c_dtx_128000_32kHz",
    "stv32n1_dtx_9600_32kHz",
    "stv32n1_dtx_13200_32kHz",
    "stv32n1_dtx_16400_32kHz",
    "stv32n1_dtx_24400_32kHz",
    "stv32n1_dtx_32000_32kHz",
    "stv32n1_dtx_48000_32kHz",
    "stv32n1_dtx_64000_32kHz",
    "stv32n1_dtx_96000_32kHz",
    "stv32n1_dtx_128000_32kHz",
    "stv32n2_dtx_9600_32kHz",
    "stv32n2_dtx_13200_32kHz",
    "stv32n2_dtx_16400_32kHz",
    "stv32n2_dtx_24400_32kHz",
    "stv32n2_dtx_32000_32kHz",
    "stv32n2_dtx_48000_32kHz",
    "stv32n2_dtx_64000_32kHz",
    "stv32n2_dtx_96000_32kHz",
    "stv32n2_dtx_128000_32kHz",
    "stv48c_dtx_16400_48kHz",
    "stv48c_dtx_24400_48kHz",
    "stv48c_dtx_32000_48kHz",
    "stv48c_dtx_48000_48kHz",
    "stv48c_dtx_64000_48kHz",
    "stv48c_dtx_96000_48kHz",
    "stv48c_dtx_128000_48kHz",
    "stv48n1_dtx_16400_48kHz",
    "stv48n1_dtx_24400_48kHz",
    "stv48n1_dtx_32000_48kHz",
    "stv48n1_dtx_48000_48kHz",
    "stv48n1_dtx_64000_48kHz",
    "stv48n1_dtx_96000_48kHz",
    "stv48n1_dtx_128000_48kHz",
    "stv48n2_dtx_16400_48kHz",
    "stv48n2_dtx_24400_48kHz",
    "stv48n2_dtx_32000_48kHz",
    "stv48n2_dtx_48000_48kHz",
    "stv48n2_dtx_64000_48kHz",
    "stv48n2_dtx_96000_48kHz",
    "stv48n2_dtx_128000_48kHz",
];

/// Whether the sequence runs with DTX on.
fn bucket_with_dtx(case: &EncCase) -> (i32, i32, bool) {
    let (rate, kilohertz) = bucket(case);
    (rate, kilohertz, case.config.opt_dtx_on)
}

/// Sequences of [`EVS_HQ_FB_DTX_SEQUENCES`] byte-identical to their `.COD`, per (bit rate, input
/// kHz, DTX on). A 48 kHz input is the full band.
const EVS_HQ_FB_DTX_IDENTICAL: &[((i32, i32, bool), usize)] = &[
    ((32000, 16, false), 3),
    ((64000, 16, false), 3),
    ((32000, 32, false), 3),
    ((64000, 32, false), 3),
    ((16400, 48, false), 3),
    ((24400, 48, false), 3),
    ((32000, 48, false), 3),
    ((48000, 48, false), 3),
    ((64000, 48, false), 3),
    ((96000, 48, false), 3),
    ((128000, 48, false), 3),
    ((7200, 8, true), 3),
    ((8000, 8, true), 3),
    ((9600, 8, true), 3),
    ((13200, 8, true), 3),
    ((16400, 8, true), 3),
    ((24400, 8, true), 3),
    ((7200, 16, true), 3),
    ((8000, 16, true), 3),
    ((9600, 16, true), 3),
    ((13200, 16, true), 3),
    ((16400, 16, true), 3),
    ((24400, 16, true), 3),
    ((32000, 16, true), 3),
    ((48000, 16, true), 3),
    ((64000, 16, true), 3),
    ((96000, 16, true), 3),
    ((128000, 16, true), 3),
    ((9600, 32, true), 3),
    ((13200, 32, true), 3),
    ((16400, 32, true), 3),
    ((24400, 32, true), 3),
    ((32000, 32, true), 3),
    ((48000, 32, true), 3),
    ((64000, 32, true), 3),
    ((96000, 32, true), 3),
    ((128000, 32, true), 3),
    ((16400, 48, true), 3),
    ((24400, 48, true), 3),
    ((32000, 48, true), 3),
    ((48000, 48, true), 3),
    ((64000, 48, true), 3),
    ((96000, 48, true), 3),
    ((128000, 48, true), 3),
];

#[test]
fn every_evs_hq_fb_and_dtx_encoder_sequence_is_byte_identical() {
    assert_eq!(EVS_HQ_FB_DTX_SEQUENCES.len(), 132);
    check_evs_sequences_by(
        EVS_HQ_FB_DTX_SEQUENCES,
        EVS_HQ_FB_DTX_IDENTICAL,
        bucket_with_dtx,
    );
}

/// The EVS 5.9 kbit/s SC-VBR sequences (`-dtx 5900`, NB and WB input), phase "j" of the encoder
/// plan: NELP and quarter-rate PPP frames, with the PPP frames that cannot be coded bumped up to
/// CELP.
const EVS_SC_VBR_SEQUENCES: &[&str] = &[
    "stv8c_dtx_5900_8kHz",
    "stv8n1_dtx_5900_8kHz",
    "stv8n2_dtx_5900_8kHz",
    "stv16c_dtx_5900_16kHz",
    "stv16n1_dtx_5900_16kHz",
    "stv16n2_dtx_5900_16kHz",
];

/// Sequences of [`EVS_SC_VBR_SEQUENCES`] byte-identical to their `.COD`, per (bit rate, input kHz,
/// DTX on). The encoder runs 5.9 kbit/s SC-VBR as 7.2 kbit/s with the SC-VBR option on (what
/// `read_next_brate_fx` rewrites it to).
const EVS_SC_VBR_IDENTICAL: &[((i32, i32, bool), usize)] =
    &[((7200, 8, true), 3), ((7200, 16, true), 3)];

#[test]
fn every_evs_sc_vbr_encoder_sequence_is_byte_identical() {
    check_evs_sequences_by(EVS_SC_VBR_SEQUENCES, EVS_SC_VBR_IDENTICAL, bucket_with_dtx);
}

/// The EVS channel-aware (`-rf`) sequences of phase "g" of the encoder plan: 13.2 kbit/s, WB and SWB
/// input, with and without DTX, the fixed `HI 3` configuration and the `rf_config.cfg` schedule.
const EVS_RF_SEQUENCES: &[&str] = &[
    "stv16c_rfHI3_13200_16kHz",
    "stv16c_rfrf_config.cfg_13200_16kHz",
    "stv16c_dtx_rfHI3_13200_16kHz",
    "stv16c_dtx_rfrf_config.cfg_13200_16kHz",
    "stv16n1_rfHI3_13200_16kHz",
    "stv16n1_rfrf_config.cfg_13200_16kHz",
    "stv16n1_dtx_rfHI3_13200_16kHz",
    "stv16n1_dtx_rfrf_config.cfg_13200_16kHz",
    "stv16n2_rfHI3_13200_16kHz",
    "stv16n2_rfrf_config.cfg_13200_16kHz",
    "stv16n2_dtx_rfHI3_13200_16kHz",
    "stv16n2_dtx_rfrf_config.cfg_13200_16kHz",
    "stv32c_rfHI3_13200_32kHz",
    "stv32c_rfrf_config.cfg_13200_32kHz",
    "stv32c_dtx_rfHI3_13200_32kHz",
    "stv32c_dtx_rfrf_config.cfg_13200_32kHz",
    "stv32n1_rfHI3_13200_32kHz",
    "stv32n1_rfrf_config.cfg_13200_32kHz",
    "stv32n1_dtx_rfHI3_13200_32kHz",
    "stv32n1_dtx_rfrf_config.cfg_13200_32kHz",
    "stv32n2_rfHI3_13200_32kHz",
    "stv32n2_rfrf_config.cfg_13200_32kHz",
    "stv32n2_dtx_rfHI3_13200_32kHz",
    "stv32n2_dtx_rfrf_config.cfg_13200_32kHz",
];

/// Sequences of [`EVS_RF_SEQUENCES`] byte-identical to their `.COD`, per (bit rate, input kHz, DTX
/// on): the `HI 3` and the `rf_config.cfg` variant of each of the three sequences.
const EVS_RF_IDENTICAL: &[((i32, i32, bool), usize)] = &[
    ((13200, 16, false), 6),
    ((13200, 32, false), 6),
    ((13200, 16, true), 6),
    ((13200, 32, true), 6),
];

#[test]
fn every_evs_channel_aware_encoder_sequence_is_byte_identical() {
    assert_eq!(EVS_RF_SEQUENCES.len(), 24);
    check_evs_sequences_by(EVS_RF_SEQUENCES, EVS_RF_IDENTICAL, bucket_with_dtx);
}

/// Run `selected` on six workers; `(case name, None if byte-identical)` per case, sorted.
fn run_cases(selected: &[&EncCase], root: &Path) -> Vec<(String, Option<String>)> {
    let next = AtomicUsize::new(0);
    let results = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..6 {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(case) = selected.get(index) else {
                    break;
                };
                let failure = outcome(case, root);
                results
                    .lock()
                    .unwrap()
                    .push((case.reference.clone(), failure));
            });
        }
    });
    let mut results = results.into_inner().unwrap();
    results.sort();
    results
}

/// The EVS sequences that switch the bit rate or the bandwidth while running (`sw_*.bin`,
/// `-max_band <schedule>`), phase "h" of the encoder plan.
fn is_evs_switching(case: &EncCase) -> bool {
    case.config.rate_schedule.is_some() || case.config.bandwidth_schedule.is_some()
}

/// Sequences of the phase "h" set byte-identical to their `.COD`, per (bit rate or `0` for a
/// switching schedule, input kHz, DTX on).
const EVS_SWITCHING_IDENTICAL: &[((i32, i32, bool), usize)] = &[
    ((0, 8, false), 3),
    ((0, 8, true), 3),
    ((0, 16, false), 3),
    ((0, 16, true), 3),
    ((0, 32, false), 12),
    ((0, 32, true), 12),
    ((0, 48, false), 12),
    ((0, 48, true), 12),
];

#[test]
fn every_evs_rate_and_bandwidth_switching_encoder_sequence_is_byte_identical() {
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but reference/evs/testvec is absent"
        );
        eprintln!("skipping: EVS conformance sequences not installed (sh reference/evs/fetch.sh)");
        return;
    };
    let all = cases(&root, SCRIPTS[0]).expect("the EVS encoder cases parse");
    let selected: Vec<&EncCase> = all.iter().filter(|case| is_evs_switching(case)).collect();
    assert_eq!(selected.len(), EVS_RATE_BANDWIDTH_CASES);
    check_run(&selected, &root, EVS_SWITCHING_IDENTICAL, bucket_with_dtx);
}

/// The AMR-WB IO sequences that switch to and from EVS primary modes (`sw_amrwb_evs.bin`), phase
/// "W4b": the 53 that [`every_amr_wb_io_encoder_sequence_is_byte_identical`] leaves out.
const AMR_WB_EVS_SWITCHING_IDENTICAL: &[((i32, i32), usize)] = &[((0, 16), 53)];

#[test]
fn every_amr_wb_io_evs_switching_encoder_sequence_is_byte_identical() {
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but reference/evs/testvec is absent"
        );
        eprintln!("skipping: EVS conformance sequences not installed (sh reference/evs/fetch.sh)");
        return;
    };
    let all = cases(&root, SCRIPTS[1]).expect("the AMR-WB IO encoder cases parse");
    let selected: Vec<&EncCase> = all
        .iter()
        .filter(|case| is_amr_wb_evs_switching(case))
        .collect();
    assert_eq!(selected.len(), EVS_SWITCHING_CASES);
    check_run(&selected, &root, AMR_WB_EVS_SWITCHING_IDENTICAL, bucket);
}

/// Run `selected`, require every one byte-identical and the exact count per `key` bucket.
fn check_run<K: Ord + Copy + std::fmt::Debug>(
    selected: &[&EncCase],
    root: &Path,
    pinned: &[(K, usize)],
    key: fn(&EncCase) -> K,
) {
    let mut identical: BTreeMap<K, usize> = BTreeMap::new();
    let mut failures = Vec::new();
    for ((name, failure), case) in run_cases(selected, root).into_iter().zip(sorted(selected)) {
        debug_assert_eq!(name, case.reference);
        match failure {
            None => *identical.entry(key(case)).or_default() += 1,
            Some(reason) => failures.push(format!("{name}: {reason}")),
        }
    }
    for failure in &failures {
        eprintln!("FAIL {failure}");
    }
    assert!(failures.is_empty(), "{} sequences failed", failures.len());
    let expected: BTreeMap<K, usize> = pinned.iter().copied().collect();
    assert_eq!(
        identical, expected,
        "byte-identical sequences per bucket changed"
    );
}

/// `selected` ordered by reference name, the order [`run_cases`] returns.
fn sorted<'a>(selected: &[&'a EncCase]) -> Vec<&'a EncCase> {
    let mut sorted = selected.to_vec();
    sorted.sort_by(|a, b| a.reference.cmp(&b.reference));
    sorted
}
