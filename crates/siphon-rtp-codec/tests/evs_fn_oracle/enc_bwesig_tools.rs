//! Encoder-side `lib_com/tools_fx.c` functions against `fn_enc_bwesig_tools`.

use siphon_rtp_codec::evs::com::basop_util::{
    basop_util_cmp_mant32_exp, basop_util_norm_l_dim2_cplx,
};
use siphon_rtp_codec::evs::com::tools::*;

use crate::common::{corpus, mismatch, Case};

fn check<T: PartialEq + std::fmt::Debug>(case: &Case, name: &str, rust: &T, reference: &T) {
    if let Some(message) = mismatch(case, name, rust, reference) {
        panic!("{message}");
    }
}

fn each(function: &str, mut body: impl FnMut(&Case)) {
    let Some(cases) = corpus("enc_bwesig_tools", function) else {
        return;
    };
    for case in &cases {
        body(case);
    }
}

#[test]
fn sort_32_matches_the_reference() {
    each("sort_32", |case| {
        let mut r = case.i32s("r");
        sort_32(&mut r, case.i16("lo"), case.i16("up"));
        check(case, "r", &r, &case.out_i32s("r"));
    });
}

#[test]
fn minimum_32_matches_the_reference() {
    each("minimum_32", |case| {
        let mut min = 0;
        let idx = minimum_32(&case.i32s("vec"), case.i16("lvec"), &mut min);
        check(
            case,
            "min",
            &(idx, min),
            &(case.out_i16("idx"), case.out_i32("min")),
        );
    });
}

#[test]
fn var_and_var_32_match_the_reference() {
    each("var", |case| {
        let x = case.i16s("x");
        let (qx, len) = (case.i16("qx"), case.i16("len"));
        check(
            case,
            "v",
            &(var(&x, qx, len), var_32(&x, qx, len)),
            &(case.out_i16("v"), case.out_i32("v32")),
        );
    });
}

#[test]
fn std_matches_the_reference() {
    each("std", |case| {
        check(
            case,
            "v",
            &std(&case.i16s("x"), case.i16("len")),
            &case.out_i16("v"),
        );
    });
}

#[test]
fn dot_product_mat_matches_the_reference() {
    each("dot_product_mat", |case| {
        let s = dot_product_mat(&case.i16s("x"), &case.i32s("a"), case.i16("m"));
        check(case, "s", &s, &case.out_i32("s"));
    });
}

#[test]
fn vquant_matches_the_reference() {
    each("vquant", |case| {
        let mut x = case.i16s("x");
        let mean = case.i16s("mean");
        let mut xq = vec![0i16; x.len()];
        let idx = vquant(
            &mut x,
            (case.i16("use_mean") != 0).then_some(mean.as_slice()),
            (case.i16("use_xq") != 0).then_some(xq.as_mut_slice()),
            &case.i16s("cb"),
            case.i16("dim"),
            case.i16("cbsize"),
        );
        check(
            case,
            "vquant",
            &(idx, x, xq),
            &(case.out_i16("idx"), case.out_i16s("x"), case.out_i16s("xq")),
        );
    });
}

#[test]
fn cmp_mant32_exp_matches_the_reference() {
    each("cmp_mant32_exp", |case| {
        let r = basop_util_cmp_mant32_exp(
            case.i32("a_m"),
            case.i16("a_e"),
            case.i32("b_m"),
            case.i16("b_e"),
        );
        check(case, "r", &r, &case.out_i16("r"));
    });
}

#[test]
fn norm_l_dim2_cplx_matches_the_reference() {
    each("norm_l_dim2_cplx", |case| {
        let rows = |name: &str| -> Vec<Vec<i32>> {
            case.i32s(name).chunks(16).map(<[i32]>::to_vec).collect()
        };
        let r = basop_util_norm_l_dim2_cplx(
            &rows("re"),
            &rows("im"),
            case.i16("start_band"),
            case.i16("stop_band"),
            case.i16("start_slot"),
            case.i16("stop_slot"),
        );
        check(case, "r", &r, &case.out_i16("r"));
    });
}
