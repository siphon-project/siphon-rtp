//! `lib_enc/tfa_enc.c` (`tfaEnc_TBE_fx`) and the encoder side of `lib_com/tec_com.c`
//! (`tecEnc_TBE_fx`, `set_TEC_TFA_code_fx`) against `fn_enc_tbehr_tfa`.

use siphon_rtp_codec::evs::com::tec_com::{set_tec_tfa_code, tec_enc_tbe};
use siphon_rtp_codec::evs::enc::tfa_enc::tfa_enc_tbe;

use crate::common::{corpus, mismatch, Case};

const MODULE: &str = "enc_tbehr_tfa";

fn check<T: PartialEq + std::fmt::Debug>(case: &Case, name: &str, rust: T, reference: T) {
    if let Some(message) = mismatch(case, name, &rust, &reference) {
        panic!("{message}");
    }
}

fn each(function: &str, mut body: impl FnMut(&Case)) -> usize {
    let Some(cases) = corpus(MODULE, function) else {
        return 0;
    };
    for case in &cases {
        body(case);
    }
    cases.len()
}

#[test]
fn tfa_enc_tbe_matches_the_reference() {
    let mut set = 0usize;
    let total = each("tfa_enc_tbe", |case| {
        let flag = tfa_enc_tbe(
            &case.i32s("enr"),
            case.i16("last_core"),
            &case.i16s("voicing"),
            &case.i16s("pitch_buf"),
            case.i16("q_enr"),
        );
        check(case, "flag", flag, case.out_i16("flag"));
        set += usize::from(flag != 0);
    });
    // both outcomes must be exercised or the comparison proves nothing
    if total > 0 {
        assert!(
            set > total / 50 && set < total - total / 50,
            "{set} of {total}"
        );
    }
}

#[test]
fn tec_enc_tbe_matches_the_reference() {
    each("tec_enc_tbe", |case| {
        let mut corr_flag = case.i16("corr_flag");
        tec_enc_tbe(
            &mut corr_flag,
            &case.i16s("voicing"),
            case.i16("coder_type"),
        );
        check(case, "corr_flag", corr_flag, case.out_i16("corr_flag"));
    });
}

#[test]
fn set_tec_tfa_code_matches_the_reference() {
    each("set_tec_tfa_code", |case| {
        let mut tec_flag = case.i16("tec_flag");
        let mut tfa_flag = case.i16("tfa_flag");
        set_tec_tfa_code(case.i16("corr_flag"), &mut tec_flag, &mut tfa_flag);
        check(case, "tec_flag", tec_flag, case.out_i16("tec_flag"));
        check(case, "tfa_flag", tfa_flag, case.out_i16("tfa_flag"));
    });
}
