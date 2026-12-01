//! The small shared functions the AMR-WB IO encoder first runs, against `fn_enc_hfdtx_tools`:
//! `Deemph2`, `divide1616`, `copyWord8`, `Mean32`, `conv_fx`, `dotp_fx`, `getRestrictedMode` and
//! `resetTecEnc_Fx`.

use siphon_rtp_codec::evs::com::basop_util::{copy_word8, divide1616};
use siphon_rtp_codec::evs::com::core_com_config::get_restricted_mode;
use siphon_rtp_codec::evs::com::deemph::deemph2;
use siphon_rtp_codec::evs::com::tec_com::reset_tec_enc;
use siphon_rtp_codec::evs::com::tools::{conv, dotp, mean32};
use siphon_rtp_codec::evs::enc::state::TemporalEnvelopeCodingEncoderFx;

use crate::common::{corpus, mismatch, Case};

fn check<T: PartialEq + std::fmt::Debug>(case: &Case, name: &str, rust: &T, reference: &T) {
    if let Some(message) = mismatch(case, name, rust, reference) {
        panic!("{message}");
    }
}

#[test]
fn deemph2_matches_the_reference() {
    let Some(cases) = corpus("enc_hfdtx_tools", "deemph2") else {
        return;
    };
    for case in &cases {
        let mut x = case.i16s("x");
        let mut mem = case.i16("mem");
        deemph2(&mut x, case.i16("mu"), case.i16("l"), &mut mem);
        check(case, "x", &x, &case.out_i16s("x"));
        check(case, "mem", &mem, &case.out_i16("mem"));
    }
}

#[test]
fn divide1616_matches_the_reference() {
    let Some(cases) = corpus("enc_hfdtx_tools", "divide1616") else {
        return;
    };
    for case in &cases {
        let z = divide1616(case.i16("x"), case.i16("y"));
        check(case, "z", &z, &case.out_i16("z"));
    }
}

#[test]
fn copy_word8_matches_the_reference() {
    let Some(cases) = corpus("enc_hfdtx_tools", "copy_word8") else {
        return;
    };
    for case in &cases {
        let src: Vec<i8> = case.i16s("src").into_iter().map(|v| v as i8).collect();
        let mut dst: Vec<i8> = case.i16s("dst").into_iter().map(|v| v as i8).collect();
        copy_word8(&src, &mut dst, case.i32("n"));
        let reference: Vec<i8> = case.out_i16s("dst").into_iter().map(|v| v as i8).collect();
        check(case, "dst", &dst, &reference);
    }
}

#[test]
fn mean32_matches_the_reference() {
    let Some(cases) = corpus("enc_hfdtx_tools", "mean32") else {
        return;
    };
    for case in &cases {
        let mean = mean32(&case.i32s("in"), case.i16("l"));
        check(case, "mean", &mean, &case.out_i32("mean"));
    }
}

#[test]
fn conv_matches_the_reference() {
    let Some(cases) = corpus("enc_hfdtx_tools", "conv") else {
        return;
    };
    for case in &cases {
        let l = case.i16("l");
        let mut y = vec![0; l as usize];
        conv(&case.i16s("x"), &case.i16s("h"), &mut y, l);
        check(case, "y", &y, &case.out_i16s("y"));
    }
}

#[test]
fn dotp_matches_the_reference() {
    let Some(cases) = corpus("enc_hfdtx_tools", "dotp") else {
        return;
    };
    for case in &cases {
        let mut exp = 0;
        let sum = dotp(&case.i16s("x"), &case.i16s("y"), case.i16("n"), &mut exp);
        check(case, "sum", &sum, &case.out_i32("sum"));
        check(case, "exp", &exp, &case.out_i16("exp"));
    }
}

#[test]
fn get_restricted_mode_matches_the_reference() {
    let Some(cases) = corpus("enc_hfdtx_tools", "restricted_mode") else {
        return;
    };
    for case in &cases {
        let mode = get_restricted_mode(case.i32("rate"), case.i16("opt"));
        check(
            case,
            "mode",
            &i64::from(mode),
            &i64::from(case.out_i16("mode")),
        );
    }
}

#[test]
fn reset_tec_enc_matches_the_reference() {
    let Some(cases) = corpus("enc_hfdtx_tools", "reset_tec_enc") else {
        return;
    };
    for case in &cases {
        let mut tec = TemporalEnvelopeCodingEncoderFx::zeroed();
        tec.lo_buffer.copy_from_slice(&case.i16s("lo_buffer"));
        tec.lo_temp_env.copy_from_slice(&case.i16s("lo_temp_env"));
        tec.lo_temp_env_ns
            .copy_from_slice(&case.i16s("lo_temp_env_ns"));
        tec.hi_temp_env.copy_from_slice(&case.i16s("hi_temp_env"));
        tec.tran_flag = case.i16("tran_flag");
        tec.corr_flag = case.i16("corr_flag");
        reset_tec_enc(&mut tec, case.i16("flag"));
        check(
            case,
            "lo_buffer",
            &tec.lo_buffer.to_vec(),
            &case.out_i16s("lo_buffer"),
        );
        check(
            case,
            "lo_temp_env",
            &tec.lo_temp_env.to_vec(),
            &case.out_i16s("lo_temp_env"),
        );
        check(
            case,
            "lo_temp_env_ns",
            &tec.lo_temp_env_ns.to_vec(),
            &case.out_i16s("lo_temp_env_ns"),
        );
        check(
            case,
            "hi_temp_env",
            &tec.hi_temp_env.to_vec(),
            &case.out_i16s("hi_temp_env"),
        );
        check(
            case,
            "tran_flag",
            &tec.tran_flag,
            &case.out_i16("tran_flag"),
        );
        check(
            case,
            "corr_flag",
            &tec.corr_flag,
            &case.out_i16("corr_flag"),
        );
    }
}
