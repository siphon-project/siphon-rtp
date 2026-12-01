//! The helpers of `lib_enc/vad_fx.c` and `lib_enc/nois_est_fx.c` against the reference (the
//! `static` ones reached by including the source in the oracle): `vad_snr_log_fx`,
//! `sign_thr_snr_acc_fx`, `noise_est_AR1_Qx`, `noise_est_ln_q8_fx` and `eps_quota_fx`. The functions
//! that call them are proven on the encoder's own inputs by `enc_vad_trace`.

use siphon_rtp_codec::evs::enc::nois_est::{eps_quota, noise_est_ar1_qx, noise_est_ln_q8};
use siphon_rtp_codec::evs::enc::vad::{sign_thr_snr_acc, vad_snr_log};

use crate::common::{corpus_sized, mismatch};

const CASES: usize = 20_000;

#[test]
fn vad_snr_log_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_vad_helpers", "vad_snr_log", CASES) else {
        return;
    };
    for case in &cases {
        let rust = vad_snr_log(case.i32("l_snr"), case.i16("scale"));
        assert_eq!(mismatch(case, "ret", &rust, &case.out_i16("ret")), None);
    }
}

#[test]
fn sign_thr_snr_acc_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_vad_helpers", "sign_thr_snr_acc", CASES) else {
        return;
    };
    for case in &cases {
        let mut sum = case.i32("sum");
        sign_thr_snr_acc(
            &mut sum,
            case.i32("l_snr"),
            case.i16("sign_thr"),
            case.i16("min_snr"),
        );
        assert_eq!(mismatch(case, "sum", &sum, &case.out_i32("sum")), None);
    }
}

#[test]
fn noise_est_ar1_qx_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_vad_helpers", "noise_est_ar1_qx", CASES) else {
        return;
    };
    for case in &cases {
        let rust = noise_est_ar1_qx(case.i16("x"), case.i16("y"), case.i16("alpha"));
        assert_eq!(mismatch(case, "ret", &rust, &case.out_i16("ret")), None);
    }
}

#[test]
fn noise_est_ln_q8_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_vad_helpers", "noise_est_ln_q8", CASES) else {
        return;
    };
    for case in &cases {
        let rust = noise_est_ln_q8(case.i32("l_enr"), case.i16("flag"), case.i16("q"));
        assert_eq!(mismatch(case, "ret", &rust, &case.out_i16("ret")), None);
    }
}

#[test]
fn eps_quota_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_vad_helpers", "eps_quota", CASES) else {
        return;
    };
    for case in &cases {
        let rust = eps_quota(
            case.i16("num_h"),
            case.i16("num_l"),
            case.i16("den_h"),
            case.i16("den_l"),
            case.i16("q_out"),
        );
        assert_eq!(mismatch(case, "ret", &rust, &case.out_i32("ret")), None);
    }
}
