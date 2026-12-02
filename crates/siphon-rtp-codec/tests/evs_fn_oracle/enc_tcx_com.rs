//! The lib_com functions of the TCX encoder bundle against `fn_enc_tcx_com`: `divide3216`,
//! `normalize16`, `tcx_get_gain`, `predict_signal` and the guided PLC helpers
//! (`getLookAheadResSig`, `updateLSFForConcealment`, `getConcealedLSF`, `getConcealedLP`).

use siphon_rtp_codec::evs::com::basop_util::{divide3216, normalize16};
use siphon_rtp_codec::evs::com::guided_plc_util::{
    get_concealed_lp, get_concealed_lsf, get_look_ahead_res_sig, update_lsf_for_concealment,
};
use siphon_rtp_codec::evs::com::tcx_ltp::predict_signal;
use siphon_rtp_codec::evs::com::tcx_utils::tcx_get_gain;
use siphon_rtp_codec::evs::enc::state::PlcEncEvs;

use crate::common::{corpus_sized, mismatch, Case};

const CASES: usize = 4000;

fn same<T: PartialEq + std::fmt::Debug>(case: &Case, name: &str, rust: &T, reference: &T) {
    if let Some(message) = mismatch(case, name, rust, reference) {
        panic!("{message}");
    }
}

#[test]
fn divide3216_and_normalize16_match_the_reference() {
    let Some(cases) = corpus_sized("enc_tcx_com", "divide3216", CASES) else {
        return;
    };
    for case in &cases {
        same(
            case,
            "z",
            &divide3216(case.i32("x"), case.i16("y")),
            &case.out_i16("z"),
        );
    }
    let Some(cases) = corpus_sized("enc_tcx_com", "normalize16", CASES) else {
        return;
    };
    for case in &cases {
        let mut exponent = case.i16("exponent");
        let z = normalize16(case.i16("mantissa"), &mut exponent);
        same(case, "z", &z, &case.out_i16("z"));
        same(case, "exponent", &exponent, &case.out_i16("exponent"));
    }
}

#[test]
fn tcx_get_gain_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_tcx_com", "tcx_get_gain", CASES) else {
        return;
    };
    for case in &cases {
        let (mut gain, mut gain_e, mut en_y, mut en_y_e) = (-1i16, -1i16, -1i32, -1i16);
        let want_energy = case.i16("want_energy") != 0;
        tcx_get_gain(
            &case.i32s("x"),
            case.i16("x_e"),
            &case.i32s("y"),
            case.i16("y_e"),
            case.i16("n"),
            &mut gain,
            &mut gain_e,
            want_energy.then_some(&mut en_y),
            want_energy.then_some(&mut en_y_e),
        );
        same(case, "gain", &gain, &case.out_i16("gain"));
        same(case, "gain_e", &gain_e, &case.out_i16("gain_e"));
        same(case, "en_y", &en_y, &case.out_i32("en_y"));
        same(case, "en_y_e", &en_y_e, &case.out_i16("en_y_e"));
    }
}

#[test]
fn predict_signal_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_tcx_com", "predict_signal", CASES) else {
        return;
    };
    for case in &cases {
        let l_subfr = case.i16("l_subfr");
        let mut out = vec![0i16; 256];
        predict_signal(
            &case.i16s("exc"),
            400,
            &mut out,
            case.i16("t0"),
            case.i16("frac"),
            case.i16("frac_max"),
            l_subfr,
        );
        out.truncate(l_subfr as usize);
        same(case, "out", &out, &case.out_i16s("out"));
    }
}

#[test]
fn look_ahead_residual_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_tcx_com", "look_ahead_res_sig", CASES) else {
        return;
    };
    for case in &cases {
        let num = case.i16("num");
        let mut res = vec![0i16; 5 * 64];
        get_look_ahead_res_sig(
            &case.i16s("speech"),
            16,
            &case.i16s("a"),
            &mut res,
            case.i16("l_frame"),
            num,
        );
        res.truncate(num as usize * 64);
        same(case, "res", &res, &case.out_i16s("res"));
    }
}

fn plc_before(case: &Case) -> PlcEncEvs {
    let mut plc = PlcEncEvs::zeroed();
    plc.lsf_con.copy_from_slice(&case.i16s("lsf_con"));
    plc.mem_ma_14_q1.copy_from_slice(&case.i16s("mem_ma"));
    plc.mem_ar.copy_from_slice(&case.i16s("mem_ar"));
    plc.lsf_adaptive_mean_14_q1
        .copy_from_slice(&case.i16s("lsf_adaptive_mean"));
    plc.lsfoldbfi0_14_q1
        .copy_from_slice(&case.i16s("lsfoldbfi0"));
    plc.lsfoldbfi1_14_q1
        .copy_from_slice(&case.i16s("lsfoldbfi1"));
    plc.lsfold_14_q1.copy_from_slice(&case.i16s("lsfold"));
    plc.lspold_q15.copy_from_slice(&case.i16s("lspold"));
    plc.stab_fac_q15 = case.i16("stab_fac");
    plc
}

fn check_plc(case: &Case, plc: &PlcEncEvs) {
    same(
        case,
        "lsf_con",
        &plc.lsf_con.to_vec(),
        &case.out_i16s("lsf_con"),
    );
    same(
        case,
        "mem_ma",
        &plc.mem_ma_14_q1.to_vec(),
        &case.out_i16s("mem_ma"),
    );
    same(
        case,
        "mem_ar",
        &plc.mem_ar.to_vec(),
        &case.out_i16s("mem_ar"),
    );
    same(
        case,
        "lsf_adaptive_mean",
        &plc.lsf_adaptive_mean_14_q1.to_vec(),
        &case.out_i16s("lsf_adaptive_mean"),
    );
    same(
        case,
        "lsfoldbfi0",
        &plc.lsfoldbfi0_14_q1.to_vec(),
        &case.out_i16s("lsfoldbfi0"),
    );
    same(
        case,
        "lsfoldbfi1",
        &plc.lsfoldbfi1_14_q1.to_vec(),
        &case.out_i16s("lsfoldbfi1"),
    );
    same(
        case,
        "stab_fac",
        &plc.stab_fac_q15,
        &case.out_i16("stab_fac"),
    );
}

#[test]
fn guided_plc_lsf_helpers_match_the_reference() {
    let Some(cases) = corpus_sized("enc_tcx_com", "update_lsf", CASES) else {
        return;
    };
    for case in &cases {
        let mut plc = plc_before(case);
        update_lsf_for_concealment(&mut plc, &case.i16s("lsf"), 16);
        check_plc(case, &plc);
    }
    let Some(cases) = corpus_sized("enc_tcx_com", "concealed_lsf", CASES) else {
        return;
    };
    for case in &cases {
        let mut plc = plc_before(case);
        get_concealed_lsf(
            &mut plc,
            &case.i16s("lsf_base"),
            case.i16("last_good"),
            case.i16("l_frame"),
        );
        check_plc(case, &plc);
    }
    let Some(cases) = corpus_sized("enc_tcx_com", "concealed_lp", CASES) else {
        return;
    };
    for case in &cases {
        let mut plc = plc_before(case);
        let mut aq = vec![0i16; 5 * 17];
        let l_frame = case.i16("l_frame");
        get_concealed_lp(
            &mut plc,
            &mut aq,
            &case.i16s("lsf_base"),
            case.i16("last_good"),
            l_frame,
        );
        check_plc(case, &plc);
        aq.truncate((l_frame as usize / 64) * 17);
        same(case, "aq", &aq, &case.out_i16s("aq"));
    }
}
