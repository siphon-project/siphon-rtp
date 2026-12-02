//! `decision_matrix_enc_fx.c`, `enc_prm_rf` and `wb_bwe_enc_fx` against `fn_enc_bwesig_state`.
//!
//! Each case sets the state fields the function reads, runs it and compares the fields it may
//! change and the indice list it pushed (the first 48 slots, the counters).

use siphon_rtp_codec::evs::com::bitstream::reset_indices_enc;
use siphon_rtp_codec::evs::enc::decision_matrix_enc::{
    decision_matrix_enc, signalling_enc, signalling_enc_rf, signalling_mode1_tcx20_enc,
};
use siphon_rtp_codec::evs::enc::enc_prm::enc_prm_rf;
use siphon_rtp_codec::evs::enc::state::EncoderState;
use siphon_rtp_codec::evs::enc::swb_bwe_enc::{
    calculate_tonality, energy_control, fd_bwe_class, wb_bwe_enc, wb_bwe_fenv_q,
};
use siphon_rtp_codec::evs::rom::F_2_5_FX;

use crate::common::{corpus, mismatch, Case};

const LIST_SLOTS: usize = 48;

fn fresh() -> Box<EncoderState> {
    let mut st = Box::new(EncoderState::zeroed());
    reset_indices_enc(&mut st);
    st
}

fn check<T: PartialEq + std::fmt::Debug>(case: &Case, name: &str, rust: &T, reference: &T) {
    if let Some(message) = mismatch(case, name, rust, reference) {
        panic!("{message}");
    }
}

fn each(function: &str, mut body: impl FnMut(&Case)) {
    let Some(cases) = corpus("enc_bwesig_state", function) else {
        return;
    };
    for case in &cases {
        body(case);
    }
}

/// The pushed list: values, widths and the three counters, as the oracle prints them.
fn list_of(st: &EncoderState) -> (Vec<u16>, Vec<i16>, [i16; 3]) {
    (
        st.ind_list[..LIST_SLOTS].iter().map(|i| i.value).collect(),
        st.ind_list[..LIST_SLOTS]
            .iter()
            .map(|i| i.nb_bits)
            .collect(),
        [st.next_ind, st.last_ind, st.nb_bits_tot],
    )
}

fn check_list(case: &Case, st: &EncoderState) {
    let want_values: Vec<u16> = case.outputs["value"].iter().map(|&v| v as u16).collect();
    let want_widths: Vec<i16> = case.out_i16s("nb_bits");
    let want_counters = [
        case.out_i16("next_ind"),
        case.out_i16("last_ind"),
        case.out_i16("nb_bits_tot"),
    ];
    check(
        case,
        "list",
        &list_of(st),
        &(want_values, want_widths, want_counters),
    );
}

#[test]
fn decision_matrix_enc_matches_the_reference() {
    each("decision_matrix", |case| {
        let mut st = fresh();
        st.opt_dtx_on = case.i16("opt_dtx_on");
        st.core_brate = case.i32("core_brate");
        st.input_fs = case.i32("input_fs");
        st.bwidth = case.i16("bwidth");
        st.opt_sc_vbr = case.i16("opt_sc_vbr");
        st.ppp_mode = case.i16("ppp_mode");
        st.nelp_mode = case.i16("nelp_mode");
        st.last_bwidth = case.i16("last_bwidth");
        st.last_opt_sc_vbr = case.i16("last_opt_sc_vbr");
        st.last_core = case.i16("last_core");
        st.gsc_noisy_speech = case.i16("gsc_noisy");
        st.ini_frame = case.i16("ini_frame");
        st.rf_mode = case.i16("rf_mode");
        st.total_brate = case.i32("total_brate");
        let hq_core_type = decision_matrix_enc(
            &mut st,
            case.i16("sp1"),
            case.i16("sp2"),
            case.i16("coder_type"),
            case.i16("vad_flag"),
        );
        let got = (
            st.core,
            st.extl,
            st.extl_brate,
            st.igf,
            st.core_brate,
            st.total_brate,
            st.nelp_mode,
            st.rf_mode,
            st.last_core,
            st.last_core_brate,
            st.last_extl,
            hq_core_type,
        );
        let want = (
            case.out_i16("core"),
            case.out_i16("extl"),
            case.out_i32("extl_brate"),
            case.out_i16("igf"),
            case.out_i32("core_brate"),
            case.out_i32("total_brate"),
            case.out_i16("nelp_mode"),
            case.out_i16("rf_mode"),
            case.out_i16("last_core"),
            case.out_i32("last_core_brate"),
            case.out_i16("last_extl"),
            case.out_i16("hq_core_type"),
        );
        check(case, "state", &got, &want);
    });
}

#[test]
fn signalling_enc_matches_the_reference() {
    each("signalling", |case| {
        let mut st = fresh();
        st.mdct_sw = case.i16("mdct_sw");
        st.total_brate = case.i32("total_brate");
        st.core_brate = case.i32("core_brate");
        st.bwidth = case.i16("bwidth");
        st.core = case.i16("core");
        st.ppp_mode = case.i16("ppp_mode");
        st.nelp_mode = case.i16("nelp_mode");
        st.extl = case.i16("extl");
        st.extl_brate = case.i32("extl_brate");
        st.last_core = case.i16("last_core");
        st.last_l_frame = case.i16("last_l_frame");
        st.rf_mode = case.i16("rf_mode");
        signalling_enc(&mut st, case.i16("coder_type"), case.i16("sharp"))
            .unwrap_or_else(|error| panic!("{error}: {}", case.line));
        check_list(case, &st);
    });
}

#[test]
fn signalling_mode1_tcx20_enc_matches_the_reference() {
    each("tcx20", |case| {
        let mut st = fresh();
        st.total_brate = case.i32("total_brate");
        st.core_brate = case.i32("core_brate");
        st.bwidth = case.i16("bwidth");
        let bits = signalling_mode1_tcx20_enc(&mut st, case.i16("push") != 0)
            .unwrap_or_else(|error| panic!("{error}: {}", case.line));
        check(case, "bits", &bits, &case.out_i16("bits"));
        check_list(case, &st);
    });
}

fn load_rf_inputs(case: &Case, st: &mut EncoderState) {
    st.nb_subfr = case.i16("nb_subfr");
    st.tcxltp = case.i16("tcxltp") as i8;
    let lsf = case.i16s("lsf");
    for (i, row) in st.rf_indx_lsf.iter_mut().enumerate() {
        row.copy_from_slice(&lsf[i * 3..i * 3 + 3]);
    }
    let load = |name: &str, rows: &mut [[i16; 5]; 9]| {
        let flat = case.i16s(name);
        for (i, row) in rows.iter_mut().enumerate() {
            row.copy_from_slice(&flat[i * 5..i * 5 + 5]);
        }
    };
    load("pitch", &mut st.rf_indx_pitch);
    load("fcb", &mut st.rf_indx_fcb);
    load("gain", &mut st.rf_indx_gain);
    load("ltf", &mut st.rf_indx_ltf_mode);
    st.rf_indx_es_pred.copy_from_slice(&case.i16s("espred"));
    st.rf_indx_nelp_fid.copy_from_slice(&case.i16s("nelp_fid"));
    st.rf_indx_nelp_i_g1.copy_from_slice(&case.i16s("nelp_g1"));
    let g2 = case.i16s("nelp_g2");
    for (i, row) in st.rf_indx_nelp_i_g2.iter_mut().enumerate() {
        row.copy_from_slice(&g2[i * 2..i * 2 + 2]);
    }
    st.rf_indx_tbe_gain_fr.copy_from_slice(&case.i16s("tbe"));
    st.rf_clas.copy_from_slice(&case.i16s("clas"));
    st.rf_gain_tcx.copy_from_slice(&case.i16s("gain_tcx"));
    st.rf_tcxltp_param
        .copy_from_slice(&case.i16s("tcxltp_param"));
}

#[test]
fn enc_prm_rf_matches_the_reference() {
    each("enc_prm_rf", |case| {
        let mut st = fresh();
        load_rf_inputs(case, &mut st);
        enc_prm_rf(&mut st, case.i16("rf_frame_type"), case.i16("fec_offset"))
            .unwrap_or_else(|error| panic!("{error}: {}", case.line));
        check_list(case, &st);
    });
}

fn flat5(rows: &[[i16; 5]; 9]) -> Vec<i16> {
    rows.iter().flatten().copied().collect()
}

/// The RF fields `signalling_enc_rf` shifts, in the order the oracle prints them.
fn rf_fields(st: &EncoderState) -> Vec<Vec<i16>> {
    vec![
        st.rf_targetbits_buff.to_vec(),
        st.rf_indx_frametype.to_vec(),
        st.rf_indx_lsf.iter().flatten().copied().collect(),
        flat5(&st.rf_indx_pitch),
        flat5(&st.rf_indx_fcb),
        flat5(&st.rf_indx_gain),
        flat5(&st.rf_indx_ltf_mode),
        st.rf_indx_es_pred.to_vec(),
        st.rf_indx_nelp_fid.to_vec(),
        st.rf_indx_nelp_i_g1.to_vec(),
        st.rf_indx_nelp_i_g2.iter().flatten().copied().collect(),
        st.rf_indx_tbe_gain_fr.to_vec(),
        st.rf_clas.to_vec(),
        st.rf_gain_tcx.to_vec(),
        st.rf_tcxltp_param.to_vec(),
    ]
}

const RF_NAMES: [&str; 15] = [
    "targetbits",
    "frametype",
    "lsf",
    "pitch",
    "fcb",
    "gain",
    "ltf",
    "espred",
    "nelp_fid",
    "nelp_g1",
    "nelp_g2",
    "tbe",
    "clas",
    "gain_tcx",
    "tcxltp_param",
];

#[test]
fn signalling_enc_rf_matches_the_reference() {
    each("signalling_rf", |case| {
        let mut st = fresh();
        load_rf_inputs(case, &mut st);
        st.rf_targetbits_buff
            .copy_from_slice(&case.i16s("targetbits"));
        st.rf_indx_frametype
            .copy_from_slice(&case.i16s("frametype"));
        st.rf_mode = case.i16("rf_mode");
        st.rf_fec_offset = case.i16("fec_offset");
        st.rf_bwe_gain_fr_ind = case.i16("bwe_gain");
        signalling_enc_rf(&mut st).unwrap_or_else(|error| panic!("{error}: {}", case.line));
        let want: Vec<Vec<i16>> = RF_NAMES.iter().map(|name| case.out_i16s(name)).collect();
        check(case, "rf state", &rf_fields(&st), &want);
        check_list(case, &st);
    });
}

#[test]
fn wb_bwe_enc_matches_the_reference() {
    each("wb_bwe", |case| {
        let mut st = fresh();
        st.total_brate = case.i32("total_brate");
        st.extl = siphon_rtp_codec::evs::cnst::WB_BWE;
        st.last_extl = case.i16("last_extl");
        st.prev_mode = case.i16("prev_mode");
        st.modeCount = case.i16("mode_count");
        st.prev_l_swb_norm1 = case.i16("prev_norm");
        st.q_old_wtda = case.i16("q_old_wtda");
        st.old_input_wb.copy_from_slice(&case.i16s("old_input"));
        st.l_old_wtda_swb.copy_from_slice(&case.i16s("old_wtda"));
        let speech = case.i16s("speech");
        for frame in speech.chunks(320) {
            wb_bwe_enc(&mut st, frame, case.i16("coder_type"));
        }
        let got = (
            st.prev_mode,
            st.modeCount,
            st.prev_l_swb_norm1,
            st.q_old_wtda,
            st.old_input_wb.to_vec(),
            st.l_old_wtda_swb.to_vec(),
        );
        let want = (
            case.out_i16("prev_mode"),
            case.out_i16("mode_count"),
            case.out_i16("prev_norm"),
            case.out_i16("q_old_wtda"),
            case.out_i16s("old_input"),
            case.out_i16s("old_wtda"),
        );
        check(case, "state", &got, &want);
        check_list(case, &st);
    });
}

fn each_bwe(function: &str, mut body: impl FnMut(&Case)) {
    let Some(cases) = corpus("enc_bwesig_bwe", function) else {
        return;
    };
    for case in &cases {
        body(case);
    }
}

#[test]
fn wb_bwe_fenv_q_matches_the_reference() {
    each_bwe("fenv_q", |case| {
        let mut x = case.i16s("x");
        let index = wb_bwe_fenv_q(&mut x, &F_2_5_FX, 32, 2);
        check(
            case,
            "fenv_q",
            &(index, x),
            &(case.out_i16("index"), case.out_i16s("x")),
        );
    });
}

#[test]
fn fd_bwe_class_matches_the_reference() {
    each_bwe("fd_bwe_class", |case| {
        let mut st = fresh();
        st.extl = case.i16("extl");
        st.last_extl = case.i16("last_extl");
        st.prev_global_gain = case.i32("prev_gain");
        st.prev_q_shb = case.i16("prev_q_shb");
        st.prev_mode = case.i16("prev_mode");
        st.modeCount = case.i16("mode_count");
        let mode = fd_bwe_class(
            &case.i16s("spectrum"),
            case.i32("gain"),
            case.i16("tilt"),
            case.i16("q_syn"),
            case.i16("q_shb"),
            &mut st,
        );
        check(
            case,
            "fd_bwe_class",
            &(mode, st.modeCount),
            &(case.out_i16("mode"), case.out_i16("mode_count")),
        );
    });
}

#[test]
fn calculate_tonality_matches_the_reference() {
    each_bwe("tonality", |case| {
        let got = calculate_tonality(&case.i16s("org"), &case.i16s("gen"), case.i16("length"));
        check(
            case,
            "tonality",
            &got,
            &(case.out_i16("sfm_org"), case.out_i16("sfm_gen")),
        );
    });
}

#[test]
fn energy_control_matches_the_reference() {
    each_bwe("energy_control", |case| {
        let mut st = fresh();
        st.extl = case.i16("extl");
        st.total_brate = case.i32("total_brate");
        st.prev_l_swb_norm1 = case.i16("prev_norm");
        let mut factor = [0x1234i16; 14];
        energy_control(
            &mut st,
            case.i16("core"),
            case.i16("mode"),
            case.i16("coder_type"),
            &case.i16s("spectrum"),
            case.i16("offset"),
            &mut factor,
            case.i16("q"),
        );
        check(
            case,
            "energy_control",
            &(factor.to_vec(), st.prev_l_swb_norm1),
            &(case.out_i16s("factor"), case.out_i16("prev_norm")),
        );
    });
}
