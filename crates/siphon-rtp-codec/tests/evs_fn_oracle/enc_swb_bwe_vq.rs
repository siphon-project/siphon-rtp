//! The envelope quantisers and the input delay of `lib_enc/swb_bwe_enc_fx.c` against
//! `fn_enc_swb_bwe_vq` (the reference file included, so its static functions are called):
//! `delay_input_signal_fx`, `freq_weights_fx`, `vqWithCand_w_fx`, `vqSimple_w_fx`,
//! `MSVQ_Interpol_Tran_fx` and `msvq_interpol_fx`.

use siphon_rtp_codec::evs::cnst::{
    DIM11, DIM1ST, DIM2ND, DIM3RD, DIM4TH, DIM_TR1, DIM_TR2, N_CAND, N_CAND_TR, N_CB11, N_CB1ST,
    N_CB2ND, N_CB3RD, N_CB4TH, N_CB_TR1, N_CB_TR2,
};
use siphon_rtp_codec::evs::enc::swb_bwe_enc::{
    delay_input_signal, freq_weights, msvq_interpol, msvq_interpol_tran, vq_simple_w,
    vq_with_cand_w,
};
use siphon_rtp_codec::evs::rom::{
    ENVCDBK11_FX, ENVCDBK1ST_FX, ENVCDBK2ND_FX, ENVCDBK3RD_FX, ENVCDBK4TH_FX, ENV_TR_CDBK1_FX,
    ENV_TR_CDBK2_FX, W_NOR_FX,
};

use crate::common::{corpus_sized, mismatch};

const CASES: usize = 4000;

#[test]
fn input_delay_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_swb_bwe_vq", "delay", CASES) else {
        return;
    };
    for case in &cases {
        let (m1, m2) = (case.i16("m1"), case.i16("m2"));
        let mut old_sig = case.i16s("old_sig");
        let mut new_sig = case.i16s("new_sig");
        let mut cur_sig = vec![0i16; m2 as usize];
        let (mut q_old, mut q_new) = (case.i16("q_old"), case.i16("q_new"));
        delay_input_signal(
            &mut old_sig,
            &mut cur_sig,
            &mut new_sig,
            m1,
            m2,
            &mut q_old,
            &mut q_new,
        );
        for (name, got, want) in [
            ("old_out", &old_sig, case.out_i16s("old_out")),
            ("cur_out", &cur_sig, case.out_i16s("cur_out")),
            ("new_out", &new_sig, case.out_i16s("new_out")),
        ] {
            if let Some(message) = mismatch(case, name, got, &want) {
                panic!("{message}");
            }
        }
        for (name, got, want) in [
            ("q_old_out", q_old, case.out_i16("q_old_out")),
            ("q_new_out", q_new, case.out_i16("q_new_out")),
        ] {
            if let Some(message) = mismatch(case, name, &got, &want) {
                panic!("{message}");
            }
        }
    }
}

#[test]
fn frequency_weights_match_the_reference() {
    let Some(cases) = corpus_sized("enc_swb_bwe_vq", "weights", CASES) else {
        return;
    };
    for case in &cases {
        let mut w_env = vec![0i16; 14];
        freq_weights(&case.i16s("energies"), &W_NOR_FX, &mut w_env, 14);
        if let Some(message) = mismatch(case, "w_env", &w_env, &case.out_i16s("w_env")) {
            panic!("{message}");
        }
    }
}

#[test]
fn candidate_search_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_swb_bwe_vq", "cand", CASES) else {
        return;
    };
    let mut tally = [0usize; 3];
    for case in &cases {
        let table = case.i16("table");
        tally[table as usize] += 1;
        let (book, dim, size, surv): (&[i16], i16, i16, i16) = if table == 0 {
            (&ENVCDBK11_FX, DIM11, N_CB11, N_CAND)
        } else {
            (&ENV_TR_CDBK1_FX, DIM_TR1, N_CB_TR1, N_CAND_TR)
        };
        let mut index = vec![0i16; surv as usize];
        let mut dist = vec![0i32; surv as usize];
        vq_with_cand_w(
            &case.i16s("x"),
            book,
            dim,
            size,
            &mut index,
            surv,
            &mut dist,
            &case.i16s("w"),
            table != 1,
        );
        if let Some(message) = mismatch(case, "index", &index, &case.out_i16s("index")) {
            panic!("{message}");
        }
        if let Some(message) = mismatch(case, "dist", &dist, &case.out_i32s("dist")) {
            panic!("{message}");
        }
    }
    assert!(tally.iter().all(|&count| count > 100), "{tally:?}");
}

#[test]
fn simple_search_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_swb_bwe_vq", "simple", CASES) else {
        return;
    };
    let books: [(&[i16], i16, i16, bool); 5] = [
        (&ENVCDBK1ST_FX, DIM1ST, N_CB1ST, true),
        (&ENVCDBK2ND_FX, DIM2ND, N_CB2ND, true),
        (&ENVCDBK3RD_FX, DIM3RD, N_CB3RD, true),
        (&ENVCDBK4TH_FX, DIM4TH, N_CB4TH, true),
        (&ENV_TR_CDBK2_FX, DIM_TR2, N_CB_TR2, false),
    ];
    for case in &cases {
        let (book, dim, size, weighted) = books[case.i16("which") as usize];
        let mut xy = case.i16s("x");
        let index = vq_simple_w(&mut xy, book, &case.i16s("w"), dim, size, weighted);
        if let Some(message) = mismatch(case, "index", &index, &case.out_i16("index")) {
            panic!("{message}");
        }
        if let Some(message) =
            mismatch(case, "y", &xy[..dim as usize].to_vec(), &case.out_i16s("y"))
        {
            panic!("{message}");
        }
    }
}

#[test]
fn transient_envelope_quantiser_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_swb_bwe_vq", "tran", CASES) else {
        return;
    };
    for case in &cases {
        let mut indice = vec![0i16; 2];
        msvq_interpol_tran(&case.i16s("energies"), &mut indice);
        if let Some(message) = mismatch(case, "indice", &indice, &case.out_i16s("indice")) {
            panic!("{message}");
        }
    }
}

#[test]
fn envelope_quantiser_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_swb_bwe_vq", "msvq", CASES) else {
        return;
    };
    for case in &cases {
        let mut energies = case.i16s("energies");
        let mut indice = vec![0i16; 5];
        msvq_interpol(&mut energies, &case.i16s("w_env"), &mut indice);
        if let Some(message) = mismatch(case, "indice", &indice, &case.out_i16s("indice")) {
            panic!("{message}");
        }
        if let Some(message) = mismatch(case, "energies", &energies, &case.out_i16s("out_energies"))
        {
            panic!("{message}");
        }
    }
}
