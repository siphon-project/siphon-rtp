//! `lib_enc/vad_basop.c`, `ffr_getSfWord32` (`subband_fft.c`) and the `basop_util.c` helpers the
//! CLDFB-domain VAD needs (`BASOP_Util_Cmp_Mant32Exp`, `limitScale16`) against the reference.

use siphon_rtp_codec::evs::com::basop_util::{basop_util_cmp_mant32_exp, limit_scale16};
use siphon_rtp_codec::evs::enc::state::TVadExp;
use siphon_rtp_codec::evs::enc::subband_fft::ffr_get_sf_word32;
use siphon_rtp_codec::evs::enc::vad_basop::{
    fft_vad_sqrt_l, fix_sqrt, vad_add_exp, vad_l_add, vad_l_cmp, vad_l_div, vad_log2, vad_pow,
    vad_pow2, vad_sqrt_l,
};

use crate::common::{corpus_sized, mismatch, Case};

const CASES: usize = 20_000;

fn each(function: &str, mut body: impl FnMut(&Case)) {
    let Some(cases) = corpus_sized("enc_vad2_basop", function, CASES) else {
        return;
    };
    for case in &cases {
        body(case);
    }
}

fn check<T: PartialEq + std::fmt::Debug>(case: &Case, name: &str, rust: &T, reference: &T) {
    if let Some(message) = mismatch(case, name, rust, reference) {
        panic!("{message}");
    }
}

#[test]
fn vad_sqrt_l_matches_the_reference() {
    each("vad_sqrt_l", |case| {
        let mut q = case.i16("q");
        let r = vad_sqrt_l(case.i32("v"), &mut q);
        check(case, "r", &r, &case.out_i32("r"));
        check(case, "q", &q, &case.out_i16("q"));
    });
}

#[test]
fn fft_vad_sqrt_l_matches_the_reference() {
    each("fft_vad_sqrt_l", |case| {
        let mut q = 0;
        let r = fft_vad_sqrt_l(case.i32("v"), case.i16("q"), &mut q);
        check(case, "r", &r, &case.out_i32("r"));
        check(case, "q", &q, &case.out_i16("q"));
    });
}

#[test]
fn vad_l_div_matches_the_reference() {
    each("vad_l_div", |case| {
        let mut q = 0;
        let r = vad_l_div(
            case.i32("a"),
            case.i32("b"),
            case.i16("qa"),
            case.i16("qb"),
            &mut q,
        );
        check(case, "r", &r, &case.out_i32("r"));
        check(case, "q", &q, &case.out_i16("q"));
    });
}

#[test]
fn vad_log2_matches_the_reference() {
    each("vad_log2", |case| {
        check(
            case,
            "r",
            &vad_log2(case.i32("v"), case.i16("q")),
            &case.out_i32("r"),
        );
    });
}

#[test]
fn vad_add_exp_matches_the_reference() {
    each("vad_add_exp", |case| {
        let a = TVadExp {
            s16_exp: case.i16("a_exp"),
            s32_mantissa: case.i32("a_man"),
        };
        let b = TVadExp {
            s16_exp: case.i16("b_exp"),
            s32_mantissa: case.i32("b_man"),
        };
        let r = vad_add_exp(&a, &b);
        check(case, "exp", &r.s16_exp, &case.out_i16("exp"));
        check(case, "man", &r.s32_mantissa, &case.out_i32("man"));
    });
}

#[test]
fn vad_l_add_matches_the_reference() {
    each("vad_l_add", |case| {
        let mut q = 0;
        let r = vad_l_add(
            case.i32("a"),
            case.i16("qa"),
            case.i32("b"),
            case.i16("qb"),
            &mut q,
        );
        check(case, "r", &r, &case.out_i32("r"));
        check(case, "q", &q, &case.out_i16("q"));
    });
}

#[test]
fn vad_l_cmp_matches_the_reference() {
    each("vad_l_cmp", |case| {
        let r = vad_l_cmp(case.i32("a"), case.i16("qa"), case.i32("b"), case.i16("qb"));
        check(case, "r", &r, &case.out_i16("r"));
    });
}

#[test]
fn fix_sqrt_matches_the_reference() {
    each("fix_sqrt", |case| {
        let mut q = case.i16("q");
        let r = fix_sqrt(case.i32("v"), &mut q);
        check(case, "r", &r, &case.out_i16("r"));
        check(case, "q", &q, &case.out_i16("q"));
    });
}

#[test]
fn vad_pow_matches_the_reference() {
    each("vad_pow", |case| {
        let mut q = 0;
        let r = vad_pow(case.i32("base"), case.i32("exp"), 0, 31, &mut q);
        check(case, "r", &r, &case.out_i32("r"));
        check(case, "q", &q, &case.out_i16("q"));
    });
}

#[test]
fn vad_pow2_matches_the_reference() {
    each("vad_pow2", |case| {
        let mut q = 0;
        let r = vad_pow2(case.i32("x"), 16, &mut q);
        check(case, "r", &r, &case.out_i32("r"));
        check(case, "q", &q, &case.out_i16("q"));
    });
}

#[test]
fn cmp_mant32_exp_matches_the_reference() {
    each("cmp_mant32_exp", |case| {
        let r =
            basop_util_cmp_mant32_exp(case.i32("a"), case.i16("ea"), case.i32("b"), case.i16("eb"));
        check(case, "r", &r, &case.out_i16("r"));
    });
}

#[test]
fn limit_scale16_matches_the_reference() {
    each("limit_scale16", |case| {
        check(case, "r", &limit_scale16(case.i16("s")), &case.out_i16("r"));
    });
}

#[test]
fn ffr_get_sf_word32_matches_the_reference() {
    each("ffr_get_sf_word32", |case| {
        check(
            case,
            "r",
            &ffr_get_sf_word32(&case.i32s("v"), case.i16("len")),
            &case.out_i16("r"),
        );
    });
}
