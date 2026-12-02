//! The helpers of the encoder's ACELP frame-mode coders against `fn_enc_acelp_modes`
//! (`reference/evs/oracle/fn/enc_acelp_modes.c`), on inputs drawn from the ranges the encoder feeds
//! them: the real-run captures of `enc_acelp_modes.rs` reach only part of what these can be given
//! (no TC frame at the highest rates the conformance cases use, no `no_ltp` energy prediction, ...).

use siphon_rtp_codec::evs::enc::enc_higher_acelp::gain_quant;
use siphon_rtp_codec::evs::enc::gain_enc::{es_pred_enc, gain_enc_gaus};
use siphon_rtp_codec::evs::enc::gaus_enc::cod_2pos;
use siphon_rtp_codec::evs::enc::set_impulse::{convolve_tc, convolve_tc2, correlate_tc};
use siphon_rtp_codec::evs::enc::transition_enc::gain_trans_enc;

use crate::common::{corpus_sized, mismatch};

const MODULE: &str = "enc_acelp_modes";
const CASES: usize = 20_000;

fn fail(message: Option<String>) {
    if let Some(message) = message {
        panic!("{message}");
    }
}

#[test]
fn es_pred_enc_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "es_pred", CASES) else {
        return;
    };
    let mut no_ltp = 0;
    for case in &cases {
        let (mut es_pred, mut indice) = (0i16, 0i16);
        es_pred_enc(
            &mut es_pred,
            &mut indice,
            case.i16("l_frame"),
            &case.i16s("res"),
            &case.i16s("voicing"),
            case.i16("nb_bits"),
            case.i16("no_ltp"),
            case.i16("q_new"),
        );
        fail(mismatch(
            case,
            "es_pred",
            &es_pred,
            &case.out_i16("es_pred"),
        ));
        fail(mismatch(case, "indice", &indice, &case.out_i16("indice")));
        no_ltp += usize::from(case.i16("no_ltp") == 1);
    }
    assert!(no_ltp > 1000, "{no_ltp} no_ltp cases");
}

#[test]
fn gain_quant_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "gain_quant", CASES) else {
        return;
    };
    for case in &cases {
        let (mut gain16, mut expg) = (0i16, 0i16);
        let index = gain_quant(
            case.i32("gain"),
            &mut gain16,
            case.i16("c_min"),
            case.i16("c_max"),
            case.i16("bits"),
            &mut expg,
        );
        fail(mismatch(case, "index", &index, &case.out_i16("index")));
        fail(mismatch(case, "gain16", &gain16, &case.out_i16("gain16")));
        fail(mismatch(case, "expg", &expg, &case.out_i16("expg")));
    }
}

#[test]
fn gain_enc_gaus_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "gain_enc_gaus", CASES) else {
        return;
    };
    for case in &cases {
        let mut gain = case.i32("gain");
        let index = gain_enc_gaus(&mut gain, case.i16("bits"), -7680, 28160, 19065);
        fail(mismatch(case, "index", &index, &case.out_i16("index")));
        fail(mismatch(case, "gain", &gain, &case.out_i32("gain")));
    }
}

#[test]
fn cod_2pos_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "cod_2pos", CASES) else {
        return;
    };
    for case in &cases {
        let index = cod_2pos(
            case.i16("ind1"),
            case.i16("ind2"),
            case.i16("sign1"),
            case.i16("sign2"),
            case.i16("n"),
        );
        fail(mismatch(case, "index", &index, &case.out_i16("index")));
    }
}

#[test]
fn gain_trans_enc_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "gain_trans_enc", CASES) else {
        return;
    };
    let mut coarse = 0;
    for case in &cases {
        let mut exc = case.i16s("exc");
        let (mut index, mut sign) = (0i16, 0i16);
        gain_trans_enc(
            case.i32("gain"),
            &mut exc,
            &mut index,
            &mut sign,
            case.i16("q_new"),
        );
        fail(mismatch(case, "exc", &exc, &case.out_i16s("exc")));
        fail(mismatch(case, "index", &index, &case.out_i16("index")));
        fail(mismatch(case, "sign", &sign, &case.out_i16("sign")));
        coarse += usize::from(index >= 4);
    }
    assert!(
        coarse > 1000,
        "{coarse} gains on the coarse part of the table"
    );
}

#[test]
fn convolve_tc_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "convolve_tc", CASES) else {
        return;
    };
    for case in &cases {
        let mut y = vec![0x5a5ai16; 64];
        convolve_tc(
            &case.i16s("g"),
            &case.i16s("h"),
            &mut y,
            case.i16("l1"),
            case.i16("l2"),
        );
        fail(mismatch(case, "y", &y, &case.out_i16s("y")));
    }
}

#[test]
fn convolve_tc2_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "convolve_tc2", CASES) else {
        return;
    };
    for case in &cases {
        let mut y = vec![0x5a5ai16; 64];
        convolve_tc2(&case.i16s("g"), &case.i16s("h"), &mut y, case.i16("pos"));
        fail(mismatch(case, "y", &y, &case.out_i16s("y")));
    }
}

#[test]
fn correlate_tc_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "correlate_tc", CASES) else {
        return;
    };
    for case in &cases {
        let mut y = vec![0x5a5ai16; 64];
        correlate_tc(
            &case.i16s("x"),
            &mut y,
            &case.i16s("h"),
            case.i16("start"),
            64,
            case.i16("l2"),
        );
        fail(mismatch(case, "y", &y, &case.out_i16s("y")));
    }
}
