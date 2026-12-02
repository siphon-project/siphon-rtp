//! The SWB bandwidth extension encoders and the HQ low rate encoder (SWB frames at 13.2 and
//! 16.4 kbit/s) against the reference encoder running on the conformance inputs
//! (`fn_enc_swb_bwe_capture`, link-time wraps around the reference's own calls of `swb_bwe_enc_fx`,
//! `swb_bwe_enc_lr_fx`, `hq_lr_enc_fx` and `peak_avrg_ratio_fx`, so every input and every state is
//! what the encoder really produces):
//!
//! * `swb_bwe_enc_fx` (with `SWB_BWE_encoding_fx`, `delay_input_signal_fx`, `freq_weights_fx`,
//!   `vqWithCand_w_fx`, `vqSimple_w_fx`, `MSVQ_Interpol_Tran_fx`, `msvq_interpol_fx`,
//!   `FD_BWE_class_fx`, `energy_control_fx`);
//! * `swb_bwe_enc_lr_fx` (with `EncodeSWBSubbands_fx`, `GetSWBIndices_fx`,
//!   `GetSubbandCorrIndex2_pulsestep_fx`, `getswbindices_har_fx`, `GetSubbandCorrIndex2_har_fx`,
//!   `gethar_noisegn_fx`);
//! * `hq_lr_enc_fx` on the SWB frames (with `peak_avrg_ratio_fx`, `spt_shorten_domain_set_fx`);
//! * `peak_avrg_ratio_fx`.
//!
//! Each record holds the whole encoder state before (`in.`) and after (`st.`) the call and every
//! buffer the call reads or writes; the Rust state is loaded from the first, the call replayed, and
//! the whole state and every output buffer compared with the second (`enc_state_dump.rs`).

use std::path::PathBuf;

use siphon_rtp_codec::evs::cnst::SWB;
use siphon_rtp_codec::evs::enc::hq_classifier_enc::peak_avrg_ratio;
use siphon_rtp_codec::evs::enc::hq_lr_enc::hq_lr_enc;
use siphon_rtp_codec::evs::enc::swb_bwe_enc::swb_bwe_enc;
use siphon_rtp_codec::evs::enc::swb_bwe_enc_lr::{swb_bwe_enc_lr, SwbBweLrInput};

use crate::common::oracle_binary;
use crate::enc_acelp_modes::{capture, check, check_state, context, par_map, state_before, Tally};
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};

struct Setup {
    binary: PathBuf,
    root: PathBuf,
    cases: Vec<EncCase>,
}

fn setup() -> Option<Setup> {
    let binary = oracle_binary("enc_swb_bwe_capture")?;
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

/// The cases of the 32 kHz and 48 kHz inputs at the rates the extension is used at, without
/// AMR-WB IO or SC-VBR: every input of the plain 13.2 kbit/s vectors (phase "b") and one input of
/// every other distinct configuration.
fn selected(setup: &Setup, rate_ok: impl Fn(i32) -> bool) -> Vec<&EncCase> {
    let mut seen = std::collections::BTreeSet::new();
    setup
        .cases
        .iter()
        .filter(|case| {
            let config = &case.config;
            !config.opt_amr_wb
                && !config.opt_sc_vbr
                && config.input_fs >= 32000
                && (rate_ok(config.total_brate)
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

fn replay_bwe(setup: &Setup, cases: &[&EncCase], mode: &str, stride: u32, max: u32) -> Vec<usize> {
    let results = par_map(cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, mode, stride, max, case)
            .iter()
            .enumerate()
        {
            let mut st = state_before(case, record);
            let mut old_input_12k8 = record.i16s("old_input_12k8");
            let mut old_input_16k = record.i16s("old_input_16k");
            swb_bwe_enc(
                &mut st,
                &mut old_input_12k8,
                &mut old_input_16k,
                &record.i16s("old_syn"),
                &record.i16s("new_swb_speech"),
                &record.i16s("shb_speech"),
                record.i16("coder_type"),
                record.i16("q_shb_speech"),
                record.i16("q_slb_speech"),
            );
            check(
                record,
                "old_input_12k8",
                &old_input_12k8,
                &record.out_i16s("old_input_12k8"),
            );
            check(
                record,
                "old_input_16k",
                &old_input_16k,
                &record.out_i16s("old_input_16k"),
            );
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(st.prev_mode == 1));
            tally.add(2, usize::from(st.extl == 12));
            tally.add(3, usize::from(st.l_frame == 320));
            tally.add(4, usize::from(st.total_brate == 13200));
            tally.add(5, usize::from(st.prev_mode == 2 || st.prev_mode == 3));
        }
        tally
    });
    Tally::sum(results)
}

#[test]
fn swb_bwe_enc_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup, |rate| matches!(rate, 9600 | 13200 | 16400));
    let total = replay_bwe(&setup, &cases, "bwe", 7, 12);
    eprintln!(
        "swb_bwe_enc: {total:?} (records, transient, FB, 16 kHz core, 13.2 kbit/s, harmonic or noise)"
    );
    assert!(total.first().copied().unwrap_or(0) > 0, "{total:?}");
}

fn replay_lr(setup: &Setup, cases: &[&EncCase], mode: &str, stride: u32, max: u32) -> Vec<usize> {
    let results = par_map(cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, mode, stride, max, case)
            .iter()
            .enumerate()
        {
            let mut st = state_before(case, record);
            let mut l_m = record.i32s("l_m");
            let mut ni_seed = record.i16("ni_seed");
            let hqswb_clas = record.i16("hqswb_clas");
            let input = SwbBweLrInput {
                qsl: record.i16("qsl"),
                l_total_brate: record.i32("l_total_brate"),
                bands: record.i16("bands"),
                band_start: &record.i16s("band_start"),
                band_end: &record.i16s("band_end"),
                qbe: record.i16("qbe"),
                p2a_flags: &record.i16s("p2a_flags"),
                hqswb_clas,
                lowlength: record.i16("lowlength"),
                highlength: record.i16("highlength"),
                har_bands: record.i16("har_bands"),
                band_width: &record.i16s("band_width"),
            };
            swb_bwe_enc_lr(
                &mut st,
                &record.i32s("l_m_core"),
                &record.i32s("l_m_orig"),
                &mut l_m,
                &input,
                &record.i32s("l_band_energy"),
                &record.i32s("l_y2_ni"),
                &mut ni_seed,
            );
            check(record, "l_m", &l_m, &record.out_i32s("l_m"));
            check(record, "ni_seed", &ni_seed, &record.out_i16("ni_seed"));
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(hqswb_clas == 2));
            tally.add(2, usize::from(hqswb_clas == 0));
            tally.add(3, usize::from(st.total_brate == 13200));
            tally.add(4, usize::from(st.total_brate == 16400));
        }
        tally
    });
    Tally::sum(results)
}

#[test]
fn swb_bwe_enc_lr_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup, |rate| matches!(rate, 13200 | 16400));
    let total = replay_lr(&setup, &cases, "lr", 3, 16);
    eprintln!("swb_bwe_enc_lr: {total:?} (records, harmonic, normal, 13.2 kbit/s, 16.4 kbit/s)");
    assert!(total.first().copied().unwrap_or(0) > 0, "{total:?}");
}

fn replay_hq(setup: &Setup, cases: &[&EncCase], mode: &str, stride: u32, max: u32) -> Vec<usize> {
    let results = par_map(cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, mode, stride, max, case)
            .iter()
            .enumerate()
        {
            let mut st = state_before(case, record);
            let inner_frame = record.i16("inner_frame");
            let mut l_t_audio = vec![0i32; 960];
            let input = record.i32s("l_t_audio");
            l_t_audio[..input.len()].copy_from_slice(&input);
            let mut num_bits = record.i16("num_bits");
            hq_lr_enc(
                &mut st,
                &mut l_t_audio,
                inner_frame,
                &mut num_bits,
                record.i16("is_transient"),
            )
            .expect("a frame the low rate core codes");
            check(
                record,
                "l_t_audio",
                &l_t_audio[..inner_frame as usize].to_vec(),
                &record.out_i32s("l_t_audio"),
            );
            check(record, "num_bits", &num_bits, &record.out_i16("num_bits"));
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(st.prev_hqswb_clas == 2));
            tally.add(
                2,
                usize::from(st.prev_hqswb_clas == 0 && record.i16("is_transient") == 0),
            );
            tally.add(3, usize::from(record.i16("is_transient") != 0));
            tally.add(4, usize::from(st.total_brate == 13200));
            tally.add(5, usize::from(st.total_brate == 16400));
            tally.add(6, usize::from(st.bwidth == SWB));
        }
        tally
    });
    Tally::sum(results)
}

#[test]
fn hq_lr_enc_matches_the_reference_on_the_swb_frames() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup, |rate| matches!(rate, 13200 | 16400));
    let total = replay_hq(&setup, &cases, "hq_swb", 3, 16);
    eprintln!(
        "hq_lr_enc: {total:?} (records, harmonic, normal, transient, 13.2 kbit/s, 16.4 kbit/s, SWB)"
    );
    assert!(total.first().copied().unwrap_or(0) > 0, "{total:?}");
}

#[test]
fn peak_avrg_ratio_matches_the_reference() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup, |rate| matches!(rate, 13200 | 16400));
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for record in &capture(&setup.binary, &setup.root, "pavg", 1, 40, case) {
            let (mut mode_count, mut mode_count1) =
                (record.i16("mode_count"), record.i16("mode_count1"));
            let class = peak_avrg_ratio(
                record.i32("total_brate"),
                &record.i32s("input"),
                record.i16("length"),
                &mut mode_count,
                &mut mode_count1,
                record.i16("q_coeff"),
            );
            check(record, "result", &class, &record.out_i16("result"));
            check(
                record,
                "mode_count",
                &mode_count,
                &record.out_i16("mode_count"),
            );
            check(
                record,
                "mode_count1",
                &mode_count1,
                &record.out_i16("mode_count1"),
            );
            tally.add(0, 1);
            tally.add(1, usize::from(class == 2));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!("peak_avrg_ratio: {total:?} (records, harmonic)");
    assert!(total.first().copied().unwrap_or(0) > 0, "{total:?}");
}

/// The frames the transient branch of `SWB_BWE_encoding_fx` codes (the four transient energies,
/// the temporal envelope and `MSVQ_Interpol_Tran_fx`).
#[test]
fn swb_bwe_enc_matches_the_reference_on_transient_frames() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup, |rate| matches!(rate, 9600 | 13200 | 16400));
    let total = replay_bwe(&setup, &cases, "bwe_transient", 1, 6);
    eprintln!("swb_bwe_enc transient: {total:?}");
    assert!(total.first().copied().unwrap_or(0) > 2, "{total:?}");
    assert_eq!(total[0], total[1], "{total:?}");
}

/// The frames of the FB extension (48 kHz inner frame, the FB frame gain).
#[test]
fn swb_bwe_enc_matches_the_reference_on_fb_frames() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup, |rate| matches!(rate, 9600 | 13200 | 16400));
    let total = replay_bwe(&setup, &cases, "bwe_fb", 1, 6);
    eprintln!("swb_bwe_enc FB: {total:?}");
    assert!(total.first().copied().unwrap_or(0) > 2, "{total:?}");
    assert_eq!(total[0], total[2], "{total:?}");
}

#[test]
fn swb_bwe_enc_lr_matches_the_reference_in_both_classes() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup, |rate| matches!(rate, 13200 | 16400));
    let harmonic = replay_lr(&setup, &cases, "lr_harmonic", 1, 12);
    let normal = replay_lr(&setup, &cases, "lr_normal", 5, 12);
    eprintln!("swb_bwe_enc_lr harmonic {harmonic:?}, normal {normal:?}");
    assert!(harmonic.first().copied().unwrap_or(0) > 10, "{harmonic:?}");
    assert_eq!(harmonic[0], harmonic[1], "{harmonic:?}");
    assert!(normal.first().copied().unwrap_or(0) > 10, "{normal:?}");
    assert_eq!(normal[0], normal[2], "{normal:?}");
}

#[test]
fn hq_lr_enc_matches_the_reference_in_every_class() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup, |rate| matches!(rate, 13200 | 16400));
    let harmonic = replay_hq(&setup, &cases, "hq_harmonic", 1, 12);
    let normal = replay_hq(&setup, &cases, "hq_normal", 5, 12);
    let transient = replay_hq(&setup, &cases, "hq_transient", 1, 12);
    eprintln!("hq_lr_enc harmonic {harmonic:?}, normal {normal:?}, transient {transient:?}");
    assert!(harmonic.first().copied().unwrap_or(0) > 10, "{harmonic:?}");
    assert_eq!(harmonic[0], harmonic[1], "{harmonic:?}");
    assert!(normal.first().copied().unwrap_or(0) > 10, "{normal:?}");
    assert!(transient.first().copied().unwrap_or(0) > 5, "{transient:?}");
    assert_eq!(transient[0], transient[3], "{transient:?}");
}
