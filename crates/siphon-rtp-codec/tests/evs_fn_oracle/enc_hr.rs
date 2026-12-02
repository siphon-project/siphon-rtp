//! The ACELP path above 24.4 kbit/s and the high rate SWB / FB bandwidth extension of the encoder
//! against the reference encoder running on the conformance inputs (`fn_enc_hr_capture`, link-time
//! wraps around the reference's own calls, so every input and every state is what the encoder really
//! produces):
//!
//! * `transf_cdbk_enc_fx` (with `find_cn_fx` on the INACTIVE frames, and both the time-domain and
//!   the DCT-domain AVQ of the 24.4 to 32 kbit/s rates);
//! * `gain_enc_SQ_fx`, also with each pitch gain clipping flag;
//! * `AVQ_cod_fx`, `AVQ_encmux_fx` (also on the calls that cleared a subvector for lack of bits)
//!   and `updt_tar_HR_fx`;
//! * `swb_bwe_enc_hr_fx` on the whole encoder state before and after (`enc_state_dump.rs`), SWB
//!   frames and, from the 48 kHz inputs at 64 kbit/s, FB frames, stationary and transient.
//!
//! The functions that take the encoder state only through the list of indices are compared on its
//! occupied slots and on the state fields they own.

use std::path::PathBuf;

use siphon_rtp_codec::evs::cnst::{FB_BWE_HIGHRATE, INACTIVE, IND_HR_IS_TRANSIENT};
use siphon_rtp_codec::evs::enc::avq_cod::{avq_cod, avq_encmux};
use siphon_rtp_codec::evs::enc::enc_higher_acelp::transf_cdbk_enc;
use siphon_rtp_codec::evs::enc::gain_enc::gain_enc_sq;
use siphon_rtp_codec::evs::enc::swb_bwe_enc_hr::swb_bwe_enc_hr;
use siphon_rtp_codec::evs::enc::updt_tar::{updt_tar_hr, updt_tar_hr_in_place};

use crate::common::oracle_binary;
use crate::enc_acelp_modes::{
    capture, check, check_indices, check_state, context, indices_before, par_map, state_before,
    Tally,
};
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};

struct Setup {
    binary: PathBuf,
    root: PathBuf,
    cases: Vec<EncCase>,
}

fn setup() -> Option<Setup> {
    let binary = oracle_binary("enc_hr_capture")?;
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

/// The cases without options at one fixed rate and one bandwidth.
fn plain(case: &EncCase) -> bool {
    let config = &case.config;
    !config.opt_amr_wb
        && !config.opt_rf_on
        && !config.opt_dtx_on
        && !config.opt_sc_vbr
        && config.rate_schedule.is_none()
        && config.bandwidth_schedule.is_none()
        && config.rf_file.is_none()
}

/// Phase "d": the WB and SWB inputs at 32 and 64 kbit/s (twelve vectors).
fn phase_d(setup: &Setup) -> Vec<&EncCase> {
    setup
        .cases
        .iter()
        .filter(|case| {
            plain(case)
                && case.args.len() == 4
                && matches!(case.config.total_brate, 32000 | 64000)
                && matches!(case.config.input_fs, 16000 | 32000)
        })
        .collect()
}

/// The 48 kHz inputs at 64 kbit/s with the FB band: the high rate FB bandwidth extension (at
/// 32 kbit/s the FB frames use the low rate extension, above 64 kbit/s the HQ core).
fn fb_64k(setup: &Setup) -> Vec<&EncCase> {
    setup
        .cases
        .iter()
        .filter(|case| {
            plain(case)
                && case.config.total_brate == 64000
                && case.config.input_fs == 48000
                && case.args.iter().any(|argument| argument == "FB")
        })
        .collect()
}

/// The ACELP rates the transform-domain contribution runs at that the twelve vectors do not
/// cover: 48 and 96 kbit/s WB and SWB (the inputs of the other plain vectors, one each).
fn higher_acelp(setup: &Setup) -> Vec<&EncCase> {
    let mut seen = std::collections::BTreeSet::new();
    setup
        .cases
        .iter()
        .filter(|case| {
            plain(case)
                && case.args.len() == 4
                && matches!(case.config.total_brate, 48000 | 96000 | 128000)
                && matches!(case.config.input_fs, 16000 | 32000)
        })
        .filter(|case| seen.insert((case.config.total_brate, case.config.input_fs)))
        .collect()
}

fn replay_transf(
    setup: &Setup,
    cases: &[&EncCase],
    mode: &str,
    stride: u32,
    max: u32,
) -> Vec<usize> {
    let results = par_map(cases, |case| {
        let mut tally = Tally::default();
        for record in &capture(&setup.binary, &setup.root, mode, stride, max, case) {
            let mut st = indices_before(record);
            st.last_nq_pre_q = record.i16("last_nq_pre_q");
            st.use_acelp_preq = record.i16("use_acelp_preq");
            let i_subfr = record.i16("i_subfr");
            let coder_type = record.i16("coder_type");
            let mut cn = record.i16s("cn");
            let mut exc = vec![0i16; usize::try_from(i_subfr).expect("subframe")];
            exc.extend(record.i16s("exc"));
            let mut xn = record.i16s("xn");
            let mut xn2 = vec![0i16; 64];
            let y1 = record.i16s("y1");
            let mut gain_pit = record.i16("gain_pit");
            let mut g_corr = [0i16; 10];
            let mut mem_deemp = record.i16("mem_deemp");
            let mut mem_preemp = record.i16("mem_preemp");
            let mut gain_pre_q = 0i16;
            let mut code_pre_q = vec![0i16; 64];
            let mut unbits = record.i16("unbits");
            transf_cdbk_enc(
                &mut st,
                record.i32("brate"),
                record.i16("extl"),
                coder_type,
                record.i16("harm_flag"),
                i_subfr,
                record.i16("tc_subfr"),
                &mut cn,
                &exc,
                0,
                &record.i16s("p_aq"),
                &record.i16s("ap"),
                &record.i16s("h1"),
                &mut xn,
                &mut xn2,
                &y1,
                &record.i16s("y2"),
                record.i16("es_pred"),
                &mut gain_pit,
                record.i32("gain_code"),
                &mut g_corr,
                record.i16("clip_gain"),
                &mut mem_deemp,
                &mut mem_preemp,
                &mut gain_pre_q,
                &mut code_pre_q,
                &mut unbits,
                record.i16("q_new"),
                record.i16("shift"),
            );
            check(record, "cn", &cn, &record.out_i16s("cn"));
            check(record, "xn", &xn, &record.out_i16s("xn"));
            check(record, "y1", &y1, &record.out_i16s("y1"));
            if coder_type != INACTIVE {
                check(record, "xn2", &xn2, &record.out_i16s("xn2"));
                check(
                    record,
                    "g_corr",
                    &g_corr[..4].to_vec(),
                    &record.out_i16s("g_corr"),
                );
            }
            check(record, "gain_pit", &gain_pit, &record.out_i16("gain_pit"));
            check(
                record,
                "mem_deemp",
                &mem_deemp,
                &record.out_i16("mem_deemp"),
            );
            check(
                record,
                "mem_preemp",
                &mem_preemp,
                &record.out_i16("mem_preemp"),
            );
            check(
                record,
                "gain_pre_q",
                &gain_pre_q,
                &record.out_i16("gain_pre_q"),
            );
            check(
                record,
                "code_pre_q",
                &code_pre_q,
                &record.out_i16s("code_pre_q"),
            );
            check(record, "unbits", &unbits, &record.out_i16("unbits"));
            check(
                record,
                "last_nq_pre_q",
                &st.last_nq_pre_q,
                &record.out_i16("last_nq_pre_q"),
            );
            check(
                record,
                "use_acelp_preq",
                &st.use_acelp_preq,
                &record.out_i16("use_acelp_preq"),
            );
            check_indices(record, &st);
            tally.add(0, 1);
            tally.add(1, usize::from(coder_type == INACTIVE));
            tally.add(2, usize::from(record.i32("brate") == 32000));
            tally.add(3, usize::from(record.i32("brate") == 64000));
            tally.add(4, usize::from(unbits > 0));
            tally.add(5, usize::from(record.i16("i_subfr") == 256));
            tally.add(6, usize::from(code_pre_q.iter().any(|&sample| sample != 0)));
            tally.add(7, usize::from(record.i16("last_nq_pre_q") > 7));
        }
        tally
    });
    Tally::sum(results)
}

#[test]
fn transf_cdbk_enc_matches_the_reference() {
    let Some(setup) = setup() else {
        return;
    };
    let mut cases = phase_d(&setup);
    cases.extend(higher_acelp(&setup));
    let total = replay_transf(&setup, &cases, "transf", 3, 400);
    eprintln!(
        "transf_cdbk_enc: {total:?} (records, inactive, 32k, 64k, unused bits, last subframe, prequantiser not silent, last nq above 7)"
    );
    assert!(total.first().copied().unwrap_or(0) > 0, "{total:?}");
}

#[test]
fn transf_cdbk_enc_matches_the_reference_after_a_strong_onset() {
    let Some(setup) = setup() else {
        return;
    };
    let mut cases = phase_d(&setup);
    cases.extend(higher_acelp(&setup));
    let total = replay_transf(&setup, &cases, "transf_nq", 3, 400);
    eprintln!("transf_cdbk_enc (strong onset): {total:?} (records, inactive, 32k, 64k, unused bits, last subframe, prequantiser not silent, last nq above 7)");
    assert!(total.first().copied().unwrap_or(0) > 0, "{total:?}");
}

#[test]
fn transf_cdbk_enc_matches_the_reference_on_the_inactive_frames() {
    let Some(setup) = setup() else {
        return;
    };
    let mut cases = phase_d(&setup);
    cases.extend(higher_acelp(&setup));
    let total = replay_transf(&setup, &cases, "transf_inactive", 1, 400);
    eprintln!("transf_cdbk_enc (find_cn_fx): {total:?} (records, inactive)");
    assert!(total.first().copied().unwrap_or(0) > 0, "{total:?}");
}

#[test]
fn transf_cdbk_enc_matches_the_reference_in_the_time_domain_rates() {
    let Some(setup) = setup() else {
        return;
    };
    let cases: Vec<&EncCase> = phase_d(&setup)
        .into_iter()
        .filter(|case| case.config.total_brate == 32000)
        .collect();
    let total = replay_transf(&setup, &cases, "transf_time", 2, 400);
    eprintln!("transf_cdbk_enc (time domain AVQ): {total:?} (records, inactive, 32k)");
    assert!(total.first().copied().unwrap_or(0) > 0, "{total:?}");
}

#[test]
fn transf_cdbk_enc_matches_the_reference_in_the_dct_domain() {
    let Some(setup) = setup() else {
        return;
    };
    let mut cases = phase_d(&setup);
    cases.extend(higher_acelp(&setup));
    let total = replay_transf(&setup, &cases, "transf_dct", 3, 400);
    eprintln!("transf_cdbk_enc (DCT AVQ): {total:?} (records, inactive, 32k, 64k)");
    assert!(total.first().copied().unwrap_or(0) > 0, "{total:?}");
}

fn replay_gain_sq(setup: &Setup, cases: &[&EncCase], modes: &[&str]) -> Vec<usize> {
    let results = par_map(cases, |case| {
        let mut tally = Tally::default();
        let records: Vec<_> = modes
            .iter()
            .flat_map(|mode| capture(&setup.binary, &setup.root, mode, 1, 300, case))
            .collect();
        for record in records {
            let mut st = indices_before(&record);
            let (mut gain_pit, mut gain_code, mut gain_inov, mut norm_gain_code) =
                (0i16, 0i32, 0i16, 0i32);
            gain_enc_sq(
                &mut st,
                record.i32("brate"),
                record.i16("coder_type"),
                record.i16("i_subfr"),
                record.i16("tc_subfr"),
                &record.i16s("xn"),
                &record.i16s("y1"),
                &record.i16s("y2"),
                &record.i16s("code"),
                record.i16("es_pred"),
                &mut gain_pit,
                &mut gain_code,
                &mut gain_inov,
                &mut norm_gain_code,
                &record.i16s("g_corr"),
                record.i16("clip"),
                record.i16("q_xn"),
            );
            check(&record, "gain_pit", &gain_pit, &record.out_i16("gain_pit"));
            check(
                &record,
                "gain_code",
                &gain_code,
                &record.out_i32("gain_code"),
            );
            check(
                &record,
                "gain_inov",
                &gain_inov,
                &record.out_i16("gain_inov"),
            );
            check(
                &record,
                "norm_gain_code",
                &norm_gain_code,
                &record.out_i32("norm_gain_code"),
            );
            check_indices(&record, &st);
            tally.add(0, 1);
            tally.add(1, usize::from(record.i16("clip") != 0));
            tally.add(2, usize::from(record.i32("brate") == 32000));
            tally.add(3, usize::from(record.i32("brate") == 64000));
        }
        tally
    });
    Tally::sum(results)
}

#[test]
fn gain_enc_sq_matches_the_reference() {
    let Some(setup) = setup() else {
        return;
    };
    let mut cases = phase_d(&setup);
    cases.extend(higher_acelp(&setup));
    let total = replay_gain_sq(&setup, &cases, &["gain_sq", "gain_sq_clip"]);
    eprintln!("gain_enc_sq: {total:?} (records, clipped, 32k, 64k)");
    assert!(total.first().copied().unwrap_or(0) > 0, "{total:?}");
}

#[test]
fn avq_cod_matches_the_reference() {
    let Some(setup) = setup() else {
        return;
    };
    let mut cases = phase_d(&setup);
    cases.extend(fb_64k(&setup));
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for record in &capture(&setup.binary, &setup.root, "avq_cod", 11, 200, case) {
            let nsv = record.i16("nsv");
            let mut xriq = vec![0i16; 34 * 9];
            avq_cod(
                &record.i16s("xri"),
                &mut xriq,
                record.i16("nb_bits"),
                nsv,
                record.i16("q_in"),
            );
            check(
                record,
                "xriq",
                &xriq[..nsv as usize * 9].to_vec(),
                &record.out_i16s("xriq"),
            );
            tally.add(0, 1);
            tally.add(1, usize::from(nsv == 8));
            tally.add(2, usize::from(nsv > 8));
            tally.add(3, usize::from(record.i16("q_in") != 0));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!("avq_cod: {total:?} (records, 8 subvectors, more, scaled input)");
    assert!(total.first().copied().unwrap_or(0) > 0, "{total:?}");
}

fn replay_encmux(
    setup: &Setup,
    cases: &[&EncCase],
    mode: &str,
    stride: u32,
    max: u32,
) -> Vec<usize> {
    let results = par_map(cases, |case| {
        let mut tally = Tally::default();
        for record in &capture(&setup.binary, &setup.root, mode, stride, max, case) {
            let mut st = indices_before(record);
            let nsv = record.i16("nsv");
            let mut xriq = record.i16s("xriq");
            let mut nb_bits = record.i16("nb_bits");
            let mut nq = vec![0i16; 34];
            avq_encmux(
                &mut st,
                record.i16("extl"),
                &mut xriq,
                &mut nb_bits,
                nsv,
                &mut nq,
            );
            check(record, "xriq", &xriq, &record.out_i16s("xriq"));
            check(record, "nb_bits", &nb_bits, &record.out_i16("nb_bits"));
            check(
                record,
                "nq",
                &nq[..nsv as usize].to_vec(),
                &record.out_i16s("nq"),
            );
            check_indices(record, &st);
            tally.add(0, 1);
            tally.add(1, usize::from(nq.iter().any(|&value| value > 4)));
            tally.add(
                2,
                usize::from(record.i16("extl") == 10 || record.i16("extl") == 13),
            );
            tally.add(3, usize::from(nb_bits < 0));
        }
        tally
    });
    Tally::sum(results)
}

#[test]
fn avq_encmux_matches_the_reference() {
    let Some(setup) = setup() else {
        return;
    };
    let mut cases = phase_d(&setup);
    cases.extend(fb_64k(&setup));
    let total = replay_encmux(&setup, &cases, "avq_encmux", 11, 200);
    eprintln!("avq_encmux: {total:?} (records, Voronoi extension, high rate BWE, negative budget)");
    assert!(total.first().copied().unwrap_or(0) > 0, "{total:?}");
}

#[test]
fn avq_encmux_matches_the_reference_when_the_budget_overflows() {
    let Some(setup) = setup() else {
        return;
    };
    let mut cases = phase_d(&setup);
    cases.extend(higher_acelp(&setup));
    cases.extend(fb_64k(&setup));
    let total = replay_encmux(&setup, &cases, "avq_encmux_overflow", 1, 60);
    eprintln!("avq_encmux (overflow): {total:?} (records, Voronoi extension, high rate BWE)");
    assert!(total.first().copied().unwrap_or(0) > 0, "{total:?}");
}

#[test]
fn updt_tar_hr_matches_the_reference() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = phase_d(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for record in &capture(&setup.binary, &setup.root, "updt_hr", 7, 200, case) {
            let x = record.i16s("x");
            let l = record.i16("l");
            let (gain, qx) = (record.i16("gain"), record.i16("qx"));
            let mut x2 = vec![0i16; x.len()];
            if record.i16("in_place") != 0 {
                x2.copy_from_slice(&x);
                updt_tar_hr_in_place(&mut x2, &record.i16s("y"), gain, qx, l);
            } else {
                updt_tar_hr(&x, &mut x2, &record.i16s("y"), gain, qx, l);
            }
            check(record, "x2", &x2, &record.out_i16s("x2"));
            tally.add(0, 1);
            tally.add(1, usize::from(record.i16("in_place") != 0));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!("updt_tar_hr: {total:?} (records, in place)");
    assert!(total.first().copied().unwrap_or(0) > 0, "{total:?}");
}

fn replay_swb_hr(
    setup: &Setup,
    cases: &[&EncCase],
    mode: &str,
    stride: u32,
    max: u32,
) -> Vec<usize> {
    let results = par_map(cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, mode, stride, max, case)
            .iter()
            .enumerate()
        {
            let mut st = state_before(case, record);
            swb_bwe_enc_hr(
                &mut st,
                usize::try_from(record.i32("new_input_at")).expect("input position"),
                record.i16("new_input_exp"),
                record.i16("input_frame"),
                record.i16("coder_type"),
                record.i16("unbits"),
            );
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(
                1,
                usize::from(st.ind_list[IND_HR_IS_TRANSIENT as usize].value == 1),
            );
            tally.add(2, usize::from(st.extl == FB_BWE_HIGHRATE));
            tally.add(3, usize::from(record.i16("unbits") > 0));
            tally.add(4, usize::from(record.i16("input_frame") == 640));
            tally.add(5, usize::from(record.i16("input_frame") == 960));
        }
        tally
    });
    Tally::sum(results)
}

#[test]
fn swb_bwe_enc_hr_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = phase_d(&setup);
    let total = replay_swb_hr(&setup, &cases, "swb_hr", 5, 30);
    eprintln!(
        "swb_bwe_enc_hr: {total:?} (records, transient, FB, unused core bits, 32 kHz, 48 kHz)"
    );
    assert!(total.first().copied().unwrap_or(0) > 0, "{total:?}");
}

#[test]
fn swb_bwe_enc_hr_matches_the_reference_with_more_unused_core_bits() {
    let Some(setup) = setup() else {
        return;
    };
    // 40 to 160 bits more than the core leaves unused: the budget above NBITS_THRESH_BWE_HR (the
    // whole spectrum is coded) and the second stage coding of the stationary frames
    let mut cases = phase_d(&setup);
    cases.extend(fb_64k(&setup));
    let total = replay_swb_hr(&setup, &cases, "swb_hr_boost", 1, 40);
    eprintln!("swb_bwe_enc_hr (boosted): {total:?} (records, transient, FB, unused core bits, 32 kHz, 48 kHz)");
    assert!(total.first().copied().unwrap_or(0) > 0, "{total:?}");
}

#[test]
fn swb_bwe_enc_hr_matches_the_reference_on_the_transient_frames() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = phase_d(&setup);
    let total = replay_swb_hr(&setup, &cases, "swb_hr_transient", 1, 60);
    eprintln!("swb_bwe_enc_hr (transient): {total:?} (records, transient, FB, unused core bits, 32 kHz, 48 kHz)");
    assert!(total.first().copied().unwrap_or(0) > 0, "{total:?}");
}

#[test]
fn swb_bwe_enc_hr_matches_the_reference_on_the_fb_frames() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = fb_64k(&setup);
    let total = replay_swb_hr(&setup, &cases, "swb_hr_fb", 5, 30);
    eprintln!(
        "swb_bwe_enc_hr (FB): {total:?} (records, transient, FB, unused core bits, 32 kHz, 48 kHz)"
    );
    assert!(total.first().copied().unwrap_or(0) > 0, "{total:?}");
    let transient = replay_swb_hr(&setup, &cases, "swb_hr_transient", 1, 60);
    eprintln!("swb_bwe_enc_hr (FB transient): {transient:?}");
}
