//! `lpc2lsp_fx`, `lsp_weights_fx`, `polynomial_eval_fx`, `root_search_fx` and `calc_weight`
//! against `fn_enc_lpc_mode2_lsp`: LPC vectors built from random ordered LSP frequencies (orders 6
//! and 10), a share of them perturbed so the lost-root fallback runs.

use siphon_rtp_codec::evs::com::lsf_tools::{
    calc_weight, lpc2lsp, lsp_weights, polynomial_eval, root_search,
};

use crate::common::{corpus_sized, mismatch};

const CASES: usize = 4000;

fn panic_on(message: Option<String>) {
    if let Some(message) = message {
        panic!("{message}");
    }
}

#[test]
fn lpc2lsp_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lpc_mode2_lsp", "lpc2lsp", CASES) else {
        return;
    };
    let (mut found, mut lost) = (0usize, 0usize);
    for case in &cases {
        let order = case.i16("order");
        let mut freq = [0x5555i16; 16];
        let flag = lpc2lsp(&case.i32s("a"), &mut freq, &case.i16s("old_freq"), order);
        if flag == 1 {
            found += 1;
        } else {
            lost += 1;
        }
        panic_on(mismatch(case, "flag", &flag, &case.out_i16("flag")));
        panic_on(mismatch(
            case,
            "freq",
            &freq[..order as usize].to_vec(),
            &case.out_i16s("freq"),
        ));
    }
    assert!(found > 500 && lost > 500, "found {found} lost {lost}");
}

#[test]
fn lsp_weights_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lpc_mode2_lsp", "lsp_weights", CASES) else {
        return;
    };
    for case in &cases {
        let order = case.i16("order");
        let mut w = [0x5555i16; 20];
        let mut q_out = 0x5555;
        lsp_weights(&case.i16s("lsp"), &mut w, order, &mut q_out);
        panic_on(mismatch(case, "q_out", &q_out, &case.out_i16("q_out")));
        panic_on(mismatch(
            case,
            "w",
            &w[..order as usize].to_vec(),
            &case.out_i16s("w"),
        ));
    }
}

#[test]
fn polynomial_eval_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lpc_mode2_lsp", "polynomial_eval", CASES) else {
        return;
    };
    for case in &cases {
        let value = polynomial_eval(case.i16("f"), &case.i32s("coef"), case.i16("order"));
        panic_on(mismatch(case, "value", &value, &case.out_i32("value")));
    }
}

#[test]
fn root_search_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lpc_mode2_lsp", "root_search", CASES) else {
        return;
    };
    let mut roots = 0usize;
    for case in &cases {
        let mut v_low = case.i32("v_low");
        let root = root_search(
            case.i16("low"),
            case.i16("high"),
            &mut v_low,
            &case.i32s("coef"),
            case.i16("order"),
        );
        if root >= 0 {
            roots += 1;
        }
        panic_on(mismatch(case, "root", &root, &case.out_i16("root")));
        panic_on(mismatch(case, "v_low", &v_low, &case.out_i32("v_low_out")));
    }
    assert!(roots > 100, "only {roots} intervals held a root");
}

#[test]
fn calc_weight_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lpc_mode2_lsp", "calc_weight", CASES) else {
        return;
    };
    for case in &cases {
        let mut n1 = 0;
        let weight = calc_weight(case.i16("delta1"), case.i16("delta2"), &mut n1);
        panic_on(mismatch(case, "weight", &weight, &case.out_i32("weight")));
        panic_on(mismatch(case, "n1", &n1, &case.out_i16("n1")));
    }
}
