//! `lib_enc/mslvq_enc_fx.c` and `multiply32_32_64_fx` against `fn_enc_lsf_mslvq`.
//!
//! `mslvq` / `mslvq_cng` are followed by `index_lvq` on their own output, so one case proves the
//! quantiser, the lattice search and the indexing (`encode_comb`, `encode_sign_pc1`,
//! `index_leaders`, `take_out_val`, `find_pos`, `c2idx`) together; the offset and scale-count
//! tables come from the already-proven `init_lvq`.

use siphon_rtp_codec::evs::cnst::START_CNG;
use siphon_rtp_codec::evs::com::mslvq_com::{init_lvq, multiply32_32_64};
use siphon_rtp_codec::evs::enc::mslvq_enc::{c2idx, find_pos, index_lvq, mslvq, mslvq_cng};

use crate::common::{corpus_sized, mismatch, Case};

const CASES: usize = 20_000;
const SCALES: usize = 4;

struct Tables {
    offset_scale1: Vec<[i32; SCALES]>,
    offset_scale2: Vec<[i32; SCALES]>,
    offset_scale1_p: Vec<[i32; SCALES]>,
    offset_scale2_p: Vec<[i32; SCALES]>,
    no_scales: Vec<[i16; 2]>,
    no_scales_p: Vec<[i16; 2]>,
}

fn tables() -> Tables {
    let mut tables = Tables {
        offset_scale1: vec![[0; SCALES]; 128],
        offset_scale2: vec![[0; SCALES]; 128],
        offset_scale1_p: vec![[0; SCALES]; 146],
        offset_scale2_p: vec![[0; SCALES]; 146],
        no_scales: vec![[0; 2]; 128],
        no_scales_p: vec![[0; 2]; 146],
    };
    init_lvq(
        &mut tables.offset_scale1,
        &mut tables.offset_scale2,
        &mut tables.offset_scale1_p,
        &mut tables.offset_scale2_p,
        &mut tables.no_scales,
        &mut tables.no_scales_p,
    );
    tables
}

fn flat<T: Copy, const N: usize>(rows: &[[T; N]]) -> Vec<T> {
    rows.iter().flatten().copied().collect()
}

fn check_outputs(
    case: &Case,
    dist: i32,
    quant: &[i16],
    cv: &[i16],
    lead: &[i16],
    scale: &[i16],
    index: &[i16],
) {
    let checks = [
        mismatch(case, "dist", &dist, &case.out_i32("dist")),
        mismatch(case, "quant", &quant.to_vec(), &case.out_i16s("quant")),
        mismatch(case, "cv", &cv.to_vec(), &case.out_i16s("cv")),
        mismatch(case, "lead", &lead.to_vec(), &case.out_i16s("lead")),
        mismatch(case, "scale", &scale.to_vec(), &case.out_i16s("scale")),
        mismatch(case, "index", &index.to_vec(), &case.out_i16s("index")),
    ];
    if let Some(message) = checks.into_iter().flatten().next() {
        panic!("{message}");
    }
}

#[test]
fn mslvq_and_index_lvq_match_the_reference() {
    let Some(cases) = corpus_sized("enc_lsf_mslvq", "mslvq", CASES) else {
        return;
    };
    let tables = tables();
    let (no_scales, no_scales_p) = (flat(&tables.no_scales), flat(&tables.no_scales_p));
    let mut coded = 0;
    for case in &cases {
        let (mode, mode_glb, pred_flag) = (
            case.i16("mode"),
            case.i16("mode_glb"),
            case.i16("pred_flag"),
        );
        let (mut quant, mut cv) = ([0i16; 16], [0i16; 16]);
        let (mut lead, mut scale, mut index) = ([0i16; 2], [0i16; 2], [0i16; 3]);
        let predictive = pred_flag != 0;
        let dist = mslvq(
            &case.i16s("data"),
            &mut quant,
            &mut cv,
            &mut lead,
            &mut scale,
            &case.i16s("w"),
            mode,
            mode_glb,
            pred_flag,
            if predictive { &no_scales_p } else { &no_scales },
        );
        let (first, second) = if predictive {
            (flat(&tables.offset_scale1_p), flat(&tables.offset_scale2_p))
        } else {
            (flat(&tables.offset_scale1), flat(&tables.offset_scale2))
        };
        index_lvq(
            &cv,
            &lead,
            &scale,
            mode_glb,
            &mut index,
            &first,
            &second,
            if predictive { &no_scales_p } else { &no_scales },
        );
        check_outputs(case, dist, &quant, &cv, &lead, &scale, &index);
        coded += usize::from(scale[0] >= 0 && scale[1] >= 0);
    }
    assert!(coded > CASES / 4, "too few fully coded cases ({coded})");
}

#[test]
fn mslvq_cng_and_index_lvq_match_the_reference() {
    let Some(cases) = corpus_sized("enc_lsf_mslvq", "mslvq_cng", CASES) else {
        return;
    };
    let tables = tables();
    let (no_scales, first, second) = (
        flat(&tables.no_scales),
        flat(&tables.offset_scale1),
        flat(&tables.offset_scale2),
    );
    for case in &cases {
        let idx_cv = case.i16("idx_cv");
        let (mut quant, mut cv) = ([0i16; 16], [0i16; 16]);
        let (mut lead, mut scale, mut index) = ([0i16; 2], [0i16; 2], [0i16; 3]);
        let dist = mslvq_cng(
            idx_cv,
            &case.i16s("data"),
            &mut quant,
            &mut cv,
            &mut lead,
            &mut scale,
            &case.i16s("w"),
            &no_scales,
        );
        index_lvq(
            &cv,
            &lead,
            &scale,
            START_CNG + idx_cv,
            &mut index,
            &first,
            &second,
            &no_scales,
        );
        check_outputs(case, dist, &quant, &cv, &lead, &scale, &index);
    }
}

#[test]
fn c2idx_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lsf_mslvq", "c2idx", CASES) else {
        return;
    };
    for case in &cases {
        let mut p = case.i16s("p");
        let index = c2idx(case.i16("n"), &mut p, case.i16("k"));
        if let Some(message) = [
            mismatch(case, "index", &index, &case.out_i16("index")),
            mismatch(case, "p_out", &p, &case.out_i16s("p_out")),
        ]
        .into_iter()
        .flatten()
        .next()
        {
            panic!("{message}");
        }
    }
}

#[test]
fn find_pos_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lsf_mslvq", "find_pos", CASES) else {
        return;
    };
    for case in &cases {
        let mut p = [0i16; 8];
        let count = find_pos(&case.i16s("c"), case.i16("len"), case.i16("arg"), &mut p);
        if let Some(message) = [
            mismatch(case, "count", &count, &case.out_i16("count")),
            mismatch(case, "p", &p.to_vec(), &case.out_i16s("p")),
        ]
        .into_iter()
        .flatten()
        .next()
        {
            panic!("{message}");
        }
    }
}

#[test]
fn multiply32_32_64_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lsf_mslvq", "multiply32_32_64", CASES) else {
        return;
    };
    for case in &cases {
        let mut res = [0i32; 2];
        multiply32_32_64(case.i32("x"), case.i32("y"), &mut res);
        if let Some(message) = mismatch(case, "res", &res.to_vec(), &case.out_i32s("res")) {
            panic!("{message}");
        }
    }
}
