//! The HQ encoder's range coder and PVQ coding against `fn_enc_hq_coding`: `range_enc_fx.c`,
//! `pvq_encode_fx.c`, `pvq_core_enc_fx.c`, `mpvq_encode_vec_fx` and `fine_gain_quant_fx`. Every case
//! compares the indices the function pushed (value and width of each slot, in order), the counters
//! and, where it has one, the range coder state.

use siphon_rtp_codec::evs::com::bitstream::reset_indices_enc;
use siphon_rtp_codec::evs::com::index_pvq_opt::mpvq_encode_vec;
use siphon_rtp_codec::evs::com::pvq_com::fine_gain_quant;
use siphon_rtp_codec::evs::enc::pvq_core_enc::pvq_core_enc;
use siphon_rtp_codec::evs::enc::pvq_encode::pvq_encode;
use siphon_rtp_codec::evs::enc::range_enc::{
    rc_enc_bits, rc_enc_finish, rc_enc_init, rc_enc_uniform, rc_encode,
};
use siphon_rtp_codec::evs::enc::state::EncoderState;

use crate::common::{corpus_sized, mismatch, Case};

const CASES: usize = 3000;

fn fresh() -> Box<EncoderState> {
    let mut st = Box::new(EncoderState::zeroed());
    reset_indices_enc(&mut st);
    st
}

fn out(case: &Case, name: &str) -> Vec<i64> {
    case.outputs[name].clone()
}

fn inp(case: &Case, name: &str) -> Vec<i64> {
    case.inputs[name].clone()
}

/// The pushed indices, the counters and the range coder state against the oracle's.
fn check_state(case: &Case, st: &EncoderState, with_rc: bool) {
    let used: Vec<_> = st.ind_list.iter().filter(|i| i.nb_bits != -1).collect();
    let values: Vec<i64> = used.iter().map(|i| i64::from(i.value)).collect();
    let widths: Vec<i64> = used.iter().map(|i| i64::from(i.nb_bits)).collect();
    for (name, got, want) in [
        ("ind_value", values, out(case, "ind_value")),
        ("ind_bits", widths, out(case, "ind_bits")),
        (
            "counters",
            vec![
                i64::from(st.next_ind),
                i64::from(st.last_ind),
                i64::from(st.nb_bits_tot),
            ],
            vec![
                out(case, "next_ind")[0],
                out(case, "last_ind")[0],
                out(case, "nb_bits_tot")[0],
            ],
        ),
    ] {
        if let Some(message) = mismatch(case, name, &got, &want) {
            panic!("{message}");
        }
    }
    if with_rc {
        let got = vec![
            i64::from(st.rc_low),
            i64::from(st.rc_range),
            i64::from(st.rc_cache),
            i64::from(st.rc_carry),
            i64::from(st.rc_carry_count),
            i64::from(st.rc_num_bits),
            i64::from(st.rc_tot_bits),
            i64::from(st.rc_offset),
        ];
        let want: Vec<i64> = [
            "rc_low",
            "rc_range",
            "rc_cache",
            "rc_carry",
            "rc_carry_count",
            "rc_num_bits",
            "rc_tot_bits",
            "rc_offset",
        ]
        .iter()
        .map(|name| out(case, name)[0])
        .collect();
        if let Some(message) = mismatch(case, "range coder state", &got, &want) {
            panic!("{message}");
        }
    }
}

#[test]
fn the_range_encoder_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hq_coding", "range", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = fresh();
        rc_enc_init(&mut st, case.i16("tot_bits"));
        let (kind, a, b, c) = (
            inp(case, "kind"),
            inp(case, "a"),
            inp(case, "b"),
            inp(case, "c"),
        );
        for i in 0..kind.len() {
            match kind[i] {
                0 => rc_encode(&mut st, a[i] as u32, b[i] as u32, c[i] as u32),
                1 => rc_enc_bits(&mut st, a[i] as u32, b[i] as i16),
                _ => rc_enc_uniform(&mut st, a[i] as u32, c[i] as u32),
            }
        }
        rc_enc_finish(&mut st);
        check_state(case, &st, true);
    }
}

#[test]
fn mpvq_encoding_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hq_coding", "mpvq", CASES) else {
        return;
    };
    for case in &cases {
        let y = case.i16s("y");
        let entry = mpvq_encode_vec(&y, case.i16("dim"), case.i16("k"));
        let got = vec![
            i64::from(entry.lead_sign_ind),
            i64::from(entry.index),
            i64::from(entry.size),
            i64::from(entry.dim),
            i64::from(entry.k_val),
        ];
        let want: Vec<i64> = ["lead_sign_ind", "index", "size", "out_dim", "out_k"]
            .iter()
            .map(|name| out(case, name)[0])
            .collect();
        if let Some(message) = mismatch(case, "entry", &got, &want) {
            panic!("{message}");
        }
    }
}

#[test]
fn pvq_encoding_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hq_coding", "pvq_encode", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = fresh();
        rc_enc_init(&mut st, 2000);
        let dim = case.i16("dim");
        let (mut y, mut xq, mut l_xq) = ([0i16; 64], [0i16; 64], [0i32; 64]);
        pvq_encode(
            &mut st,
            &case.i16s("x"),
            &mut y,
            &mut xq,
            &mut l_xq,
            case.i16("pulses"),
            dim,
            case.i16("neg_gain"),
        );
        let n = dim as usize;
        for (name, got, want) in [
            ("y", y[..n].to_vec(), case.out_i16s("y")),
            ("xq", xq[..n].to_vec(), case.out_i16s("xq")),
        ] {
            if let Some(message) = mismatch(case, name, &got, &want) {
                panic!("{message}");
            }
        }
        if let Some(message) = mismatch(case, "l_xq", &l_xq[..n].to_vec(), &case.out_i32s("l_xq")) {
            panic!("{message}");
        }
        check_state(case, &st, true);
    }
}

#[test]
fn pvq_core_encoding_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hq_coding", "pvq_core", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = fresh();
        rc_enc_init(&mut st, 0);
        let nb_sfm = case.i16("nb_sfm");
        let n = nb_sfm as usize;
        let coefs_norm = case.i16s("coefs_norm");
        let mut coefs_quant = vec![0i16; 960];
        let mut q_coefs = case.i16("q_coefs");
        let mut r = case.i16s("r");
        let mut rs = r.clone();
        let (mut npulses, mut maxpulse) = (vec![0i16; n], vec![0i16; n]);
        let mut norm = vec![0i16; 960];
        norm[..coefs_norm.len()].copy_from_slice(&coefs_norm);
        let bits = pvq_core_enc(
            &mut st,
            &norm,
            &mut coefs_quant,
            &mut q_coefs,
            case.i16("bits_tot"),
            nb_sfm,
            &case.i16s("sfm_start"),
            &case.i16s("sfm_end"),
            &case.i16s("sfmsize"),
            &mut r,
            Some(&mut rs),
            &mut npulses,
            &mut maxpulse,
            case.i16("core"),
        );
        let total = coefs_norm.len();
        for (name, got, want) in [
            ("bits", vec![bits], vec![case.out_i16("bits")]),
            ("q_coefs", vec![q_coefs], vec![case.out_i16("out_q_coefs")]),
            ("r", r, case.out_i16s("out_r")),
            ("rs", rs, case.out_i16s("rs")),
            ("npulses", npulses, case.out_i16s("npulses")),
            ("maxpulse", maxpulse, case.out_i16s("maxpulse")),
            (
                "coefs_quant",
                coefs_quant[..total].to_vec(),
                case.out_i16s("coefs_quant"),
            ),
        ] {
            if let Some(message) = mismatch(case, name, &got, &want) {
                panic!("{message}");
            }
        }
        check_state(case, &st, true);
    }
}

#[test]
fn fine_gain_quantisation_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hq_coding", "fine_gain", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = fresh();
        let mut fg_pred = case.i16s("fg_pred");
        fine_gain_quant(
            &mut st,
            &case.i16s("ord"),
            case.i16("num"),
            &case.i16s("gain_bits"),
            &mut fg_pred,
            &case.i16s("gopt"),
        );
        if let Some(message) = mismatch(case, "fg_pred", &fg_pred, &case.out_i16s("out_fg_pred")) {
            panic!("{message}");
        }
        check_state(case, &st, false);
    }
}
