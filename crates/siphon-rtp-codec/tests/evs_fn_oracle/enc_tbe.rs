//! The TBE encoders and the SWB pre-processing against the reference encoder running on the
//! conformance inputs (`fn_enc_tbe_capture`, link-time wraps around the reference's own calls of
//! `wb_tbe_enc_fx`, `swb_tbe_enc_fx` and `swb_pre_proc_fx`, so every input and every state is what
//! the encoder really produces):
//!
//! * `wb_tbe_enc_fx` (with `EstimateSHBGainShape_fx`, `EstimateSHBFrameGain_fx`,
//!   `QuantizeSHBsubgains_fx`, `QuantizeSHBframegain_fx`, `closest_centroid_fx` and the helpers they
//!   call, `find_max_mem_wb_enc`, `rescale_genWB_mem_enc`, `pow_off_pk_fx`, `lpc2lsp_fx`,
//!   `lsp_weights_fx`) on the 16 kHz inputs;
//! * `swb_tbe_enc_fx` (with `gainFrSmooth_En_fx`, `Quant_BWE_LSF_fx` and its helpers,
//!   `Quant_shb_ener_sf_fx`, `Quant_shb_res_gshape_fx`, `find_max_mem_enc`,
//!   `rescale_genSHB_mem_enc` and the gain functions above) on the 32 and 48 kHz inputs, at every
//!   SWB / FB TBE rate;
//! * `swb_pre_proc_fx` (with `decimate_2_over_3_allpass_fx`) on the 32 and 48 kHz inputs.
//!
//! Each record holds the whole encoder state before (`in.`) and after (`st.`) the call and every
//! buffer the call reads or writes; the Rust state is loaded from the first, the call replayed, and
//! the whole state and every output buffer compared with the second (`enc_state_dump.rs`). The
//! output buffers the reference may leave unwritten are filled with 0x5a5a before the call on both
//! sides.

use std::collections::BTreeSet;
use std::path::PathBuf;

use siphon_rtp_codec::evs::dec::state::CldfbScaleFactor;
use siphon_rtp_codec::evs::enc::subband_fft::CldfbSlots;
use siphon_rtp_codec::evs::enc::swb_pre_proc::swb_pre_proc;
use siphon_rtp_codec::evs::enc::swb_tbe_enc::{swb_tbe_enc, wb_tbe_enc};

use crate::common::oracle_binary;
use crate::enc_acelp_modes::{capture, check, check_state, context, par_map, state_before, Tally};
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};

/// What the reference leaves in an output buffer the call did not write.
const SENTINEL: i16 = 0x5a5a;

struct Setup {
    binary: PathBuf,
    root: PathBuf,
    cases: Vec<EncCase>,
}

fn setup() -> Option<Setup> {
    let binary = oracle_binary("enc_tbe_capture")?;
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return None;
    };
    let cases = all_cases(&root).expect("the 818 encoder cases parse");
    Some(Setup {
        binary,
        root,
        cases,
    })
}

/// The TBE rates of the primary mode and the rates around them, without AMR-WB IO or SC-VBR.
fn tbe_rates(rate: i32) -> bool {
    matches!(rate, 9600 | 13200 | 16400 | 24400 | 32000)
}

/// The cases a function is replayed on: every input of the plain 13.2 kbit/s vectors (phase "b"),
/// and one input of every other distinct configuration (other rates, channel-aware and DTX
/// frames, rate and bandwidth switching) at 16 kHz and above.
fn selected(setup: &Setup, fs_ok: impl Fn(i32) -> bool) -> Vec<&EncCase> {
    let mut seen = BTreeSet::new();
    setup
        .cases
        .iter()
        .filter(|case| {
            let config = &case.config;
            !config.opt_amr_wb
                && !config.opt_sc_vbr
                && fs_ok(config.input_fs)
                && (tbe_rates(config.total_brate)
                    || config.rate_schedule.is_some()
                    || config.bandwidth_schedule.is_some())
        })
        .filter(|case| {
            let config = &case.config;
            let plain_13k2 = config.total_brate == 13200
                && !config.opt_dtx_on
                && !config.opt_rf_on
                && config.rate_schedule.is_none()
                && config.bandwidth_schedule.is_none();
            plain_13k2 || seen.insert(case.args[..case.args.len() - 2].join(" "))
        })
        .collect()
}

/// Replay the calls of `wb_tbe_enc_fx` `mode` (`wb`, or `wb_tight` for the frames with LSPs close
/// together) records on `cases`.
fn replay_wb(setup: &Setup, cases: &[&EncCase], mode: &str, stride: u32, max: u32) -> Vec<usize> {
    let results = par_map(cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, mode, stride, max, case)
            .iter()
            .enumerate()
        {
            let mut st = state_before(case, record);
            let coder_type = record.i16("coder_type");
            wb_tbe_enc(
                &mut st,
                coder_type,
                &record.i16s("hb_speech"),
                &record.i32s("bwe_exc_extended"),
                record.i16("q_new"),
                &record.i16s("voice_factors"),
                &record.i16s("pitch_buf"),
                &record.i16s("voicing"),
            );
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(st.extl_brate == 350));
            tally.add(2, usize::from(st.extl_brate == 1050));
            tally.add(3, usize::from(st.rf_mode != 0));
            tally.add(4, usize::from(st.igf != 0));
            tally.add(5, usize::from(coder_type == 2));
            tally.add(6, usize::from(st.l_frame == 320));
        }
        tally
    });
    Tally::sum(results)
}

#[test]
fn wb_tbe_enc_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup, |fs| fs >= 16000);
    let total = replay_wb(&setup, &cases, "wb", 11, 12);
    eprintln!(
        "wb_tbe_enc: {} records, {} at 0.35 kbit/s, {} at 1.05 kbit/s, {} channel-aware, {} IGF, {} VOICED, {} 16 kHz core",
        total[0], total[1], total[2], total[3], total[4], total[5], total[6]
    );
    assert!(total[0] > 30, "{total:?}");
}

/// Frames the sampled records of `wb_tbe_enc_fx` rarely hit: the unquantised LSPs closer than 328
/// apart, where the frame gain is reduced.
#[test]
fn wb_tbe_enc_matches_the_reference_on_frames_with_close_lsps() {
    let Some(setup) = setup() else {
        return;
    };
    let cases: Vec<&EncCase> = selected(&setup, |fs| fs == 16000)
        .into_iter()
        .filter(|case| {
            case.config.rate_schedule.is_none()
                && case.config.bandwidth_schedule.is_none()
                && !case.config.opt_dtx_on
        })
        .collect();
    let total = replay_wb(&setup, &cases, "wb_tight", 1, 8);
    eprintln!(
        "wb_tbe_enc close LSPs: {} records",
        total.first().copied().unwrap_or(0)
    );
    assert!(total.first().copied().unwrap_or(0) > 10, "{total:?}");
}

/// Replay the calls of `swb_tbe_enc_fx` `mode` (`swb`, or `swb_atten` for the frames with an
/// attenuated frame gain) records on `cases`.
fn replay_swb(setup: &Setup, cases: &[&EncCase], mode: &str, stride: u32, max: u32) -> Vec<usize> {
    let results = par_map(cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, mode, stride, max, case)
            .iter()
            .enumerate()
        {
            let mut st = state_before(case, record);
            let mut white = vec![SENTINEL; 320];
            let mut q_white_exc = SENTINEL;
            let coder_type = record.i16("coder_type");
            swb_tbe_enc(
                &mut st,
                coder_type,
                &record.i16s("shb_speech"),
                &record.i32s("bwe_exc_extended"),
                &record.i16s("voice_factors"),
                &mut white,
                &mut q_white_exc,
                record.i16("q_new"),
                record.i16("q_shb"),
                &record.i16s("voicing"),
                &record.i16s("pitch_buf"),
            );
            check(
                record,
                "white_exc16k",
                &white,
                &record.out_i16s("white_exc16k"),
            );
            check(
                record,
                "q_white_exc",
                &q_white_exc,
                &record.out_i16("q_white_exc"),
            );
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(st.total_brate == 9600));
            tally.add(2, usize::from(st.total_brate == 13200));
            tally.add(3, usize::from(st.total_brate == 16400));
            tally.add(
                4,
                usize::from(st.total_brate == 24400 || st.total_brate == 32000),
            );
            tally.add(5, usize::from(st.extl == 11));
            tally.add(6, usize::from(st.rf_mode != 0));
            tally.add(7, usize::from(st.l_frame == 320));
            tally.add(8, usize::from(st.prev_fr_gain_atten == 1));
            tally.add(9, usize::from(st.codec_mode == 2));
        }
        tally
    });
    Tally::sum(results)
}

#[test]
fn swb_tbe_enc_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup, |fs| fs >= 32000);
    let total = replay_swb(&setup, &cases, "swb", 11, 12);
    eprintln!(
        "swb_tbe_enc: {} records, {} at 9.6, {} at 13.2, {} at 16.4, {} at 24.4/32 kbit/s, {} FB TBE, {} channel-aware, {} 16 kHz core, {} attenuated, {} MODE2",
        total[0], total[1], total[2], total[3], total[4], total[5], total[6], total[7], total[8], total[9]
    );
    assert!(total[0] > 60, "{total:?}");
    assert!(total[2] > 10, "{total:?}");
}

/// The frames with an attenuated frame gain (a tight LSP pair in the tonal high band): the filtered
/// target, the gain smoothing and the attenuation.
#[test]
fn swb_tbe_enc_matches_the_reference_on_frames_with_an_attenuated_gain() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup, |fs| fs >= 32000);
    let total = replay_swb(&setup, &cases, "swb_atten", 1, 8);
    eprintln!(
        "swb_tbe_enc attenuated: {} records",
        total.first().copied().unwrap_or(0)
    );
    assert!(total.first().copied().unwrap_or(0) > 1, "{total:?}");
}

/// A CLDFB buffer as the oracle printed it, row by row.
fn slots_of(values: &[i32]) -> CldfbSlots {
    let mut slots: CldfbSlots = [[0; 60]; 16];
    for (row, chunk) in slots.iter_mut().zip(values.chunks(60)) {
        row.copy_from_slice(chunk);
    }
    slots
}

/// Replay the calls of `swb_pre_proc_fx` `mode` (`pre`, or `pre_resume` for the frames that restart
/// after one without extension layer) records on `cases`.
fn replay_pre(setup: &Setup, cases: &[&EncCase], mode: &str, stride: u32, max: u32) -> Vec<usize> {
    let results = par_map(cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, mode, stride, max, case)
            .iter()
            .enumerate()
        {
            let mut st = state_before(case, record);
            let mut new_swb_speech = vec![SENTINEL; 960];
            let mut shb_speech = vec![SENTINEL; 320];
            let mut q_shb_spch = SENTINEL;
            let mut scale = CldfbScaleFactor::zeroed();
            scale.lb_scale = record.i16("lb_scale");
            scale.lb_scale16 = record.i16("lb_scale16");
            scale.ov_lb_scale = record.i16("ov_lb_scale");
            scale.hb_scale = record.i16("hb_scale");
            scale.ov_hb_scale = record.i16("ov_hb_scale");
            swb_pre_proc(
                &mut st,
                &record.i16s("input"),
                &mut new_swb_speech,
                &mut shb_speech,
                &mut q_shb_spch,
                &slots_of(&record.i32s("real")),
                &slots_of(&record.i32s("imag")),
                &scale,
            );
            check(
                record,
                "new_swb_speech",
                &new_swb_speech,
                &record.out_i16s("new_swb_speech"),
            );
            check(
                record,
                "shb_speech",
                &shb_speech,
                &record.out_i16s("shb_speech"),
            );
            check(
                record,
                "q_shb_spch",
                &q_shb_spch,
                &record.out_i16("q_shb_spch"),
            );
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(st.input_fs == 48000));
            tally.add(2, usize::from(q_shb_spch == 0 && st.core == 0));
            tally.add(3, usize::from(st.l_frame == 320));
            tally.add(4, usize::from(st.bwidth == 3));
            tally.add(5, usize::from(shb_speech.iter().all(|&sample| sample == 0)));
        }
        tally
    });
    Tally::sum(results)
}

#[test]
fn swb_pre_proc_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup, |fs| fs >= 32000);
    let total = replay_pre(&setup, &cases, "pre", 13, 12);
    eprintln!(
        "swb_pre_proc: {} records, {} at 48 kHz, {} through the CLDFB, {} 16 kHz core, {} FB, {} silent",
        total[0], total[1], total[2], total[3], total[4], total[5]
    );
    assert!(total[0] > 60, "{total:?}");
}

/// The frames after one without extension layer (`last_extl == -1`) with a non-silent target, where
/// the start of the target is cross-faded.
#[test]
fn swb_pre_proc_matches_the_reference_on_frames_that_restart_the_extension() {
    let Some(setup) = setup() else {
        return;
    };
    let cases: Vec<&EncCase> = selected(&setup, |fs| fs >= 32000)
        .into_iter()
        .filter(|case| {
            case.config.rate_schedule.is_some() || case.config.bandwidth_schedule.is_some()
        })
        .collect();
    let total = replay_pre(&setup, &cases, "pre_resume", 1, 6);
    eprintln!(
        "swb_pre_proc restarts: {} records",
        total.first().copied().unwrap_or(0)
    );
    assert!(total.first().copied().unwrap_or(0) > 5, "{total:?}");
}

#[test]
fn the_selection_covers_the_phase_b_vectors() {
    let Some(setup) = setup() else {
        return;
    };
    let found: BTreeSet<String> = selected(&setup, |fs| fs >= 16000)
        .iter()
        .filter(|case| case.config.total_brate == 13200)
        .map(|case| case.input.clone())
        .collect();
    assert!(
        ["stv16c", "stv16n1", "stv16n2", "stv32c", "stv32n1", "stv32n2"]
            .iter()
            .all(|name| found.iter().any(|input| input.contains(name))),
        "{found:?}"
    );
}
