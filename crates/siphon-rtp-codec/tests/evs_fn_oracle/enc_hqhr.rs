//! The HQ high rate encoder against `fn_enc_hqhr`: the high rate coder `hq_hr_enc_fx` and the HQ
//! core around it, the class selector, the harmonic VQ and its peak coder, the HQ generic envelope
//! coder and the smaller functions they use. Every case compares each output the reference prints,
//! the indices pushed (value and width of each slot, in order), the counters and, where the coder
//! has one, the range coder state. The inputs are spectra drawn the way the encoder produces them
//! (a noise floor and, for the harmonic styles, regularly spaced peaks), so every class is reached
//! (checked below for the classifier and the high rate coder).

use siphon_rtp_codec::evs::com::bitstream::reset_indices_enc;
use siphon_rtp_codec::evs::com::hq_conf::hq_configure;
use siphon_rtp_codec::evs::com::hq_tools::calc_nor_delta_hf;
use siphon_rtp_codec::evs::com::swb_bwe_com::calc_norm_envelop_32;
use siphon_rtp_codec::evs::com::tools::w_vquant;
use siphon_rtp_codec::evs::enc::diffcod::diffcod;
use siphon_rtp_codec::evs::enc::hq_classifier_enc::{hq_classifier_enc, hvq_classifier};
use siphon_rtp_codec::evs::enc::hq_core_enc::hq_core_enc;
use siphon_rtp_codec::evs::enc::hq_env_enc::diff_envelope_coding;
use siphon_rtp_codec::evs::enc::hq_hr_enc::hq_hr_enc;
use siphon_rtp_codec::evs::enc::hvq_enc::{hvq_enc, quant_lc};
use siphon_rtp_codec::evs::enc::noise_adjust::noise_adjust;
use siphon_rtp_codec::evs::enc::normalizecoefs::normalizecoefs;
use siphon_rtp_codec::evs::enc::peak_vq_enc::{
    hvq_code_pos, peak_vq_enc, quant_peaks, sparse_code_pos,
};
use siphon_rtp_codec::evs::enc::reordernorm::reordernorm;
use siphon_rtp_codec::evs::enc::state::EncoderState;
use siphon_rtp_codec::evs::enc::swb_bwe_enc::{
    calculate_tonality_32, decision_hq_generic_class_32, energy_control_32, get_normalize_spec_32,
    hq_generic_encoding, msvq_interpol_2,
};
use siphon_rtp_codec::evs::rom::{HVQ_CLASS_C_FX, HVQ_PEAK_CB_FX};

use crate::common::{corpus_sized, mismatch, stream_cases, Case, SEED};

const CASES: usize = 2000;
const HQ_CORE_CASES: usize = 1200;

fn fresh() -> Box<EncoderState> {
    let mut st = Box::new(EncoderState::zeroed());
    reset_indices_enc(&mut st);
    st
}

fn wide<T: Copy + Into<i64>>(values: &[T]) -> Vec<i64> {
    values.iter().map(|&v| v.into()).collect()
}

/// An output of the oracle against the Rust value.
fn check(case: &Case, name: &str, got: Vec<i64>) {
    let want = case.outputs[name].clone();
    if let Some(message) = mismatch(case, name, &got, &want) {
        panic!("{message}");
    }
}

/// The indices pushed, the counters and (when the case prints them) the range coder state.
fn check_indices(case: &Case, st: &EncoderState) {
    let used: Vec<_> = st.ind_list.iter().filter(|i| i.nb_bits != -1).collect();
    check(
        case,
        "ind_value",
        used.iter().map(|i| i64::from(i.value)).collect(),
    );
    check(
        case,
        "ind_bits",
        used.iter().map(|i| i64::from(i.nb_bits)).collect(),
    );
    check(case, "next_ind", vec![i64::from(st.next_ind)]);
    check(case, "last_ind", vec![i64::from(st.last_ind)]);
    check(case, "nb_bits_tot", vec![i64::from(st.nb_bits_tot)]);
}

fn check_rc(case: &Case, st: &EncoderState) {
    for (name, value) in [
        ("rc_low", i64::from(st.rc_low)),
        ("rc_range", i64::from(st.rc_range)),
        ("rc_cache", i64::from(st.rc_cache)),
        ("rc_carry", i64::from(st.rc_carry)),
        ("rc_carry_count", i64::from(st.rc_carry_count)),
        ("rc_num_bits", i64::from(st.rc_num_bits)),
        ("rc_tot_bits", i64::from(st.rc_tot_bits)),
        ("rc_offset", i64::from(st.rc_offset)),
    ] {
        check(case, name, vec![value]);
    }
}

/// The state the HQ coders read, as the oracle's `put_class_state_in` prints it.
fn load_state(case: &Case, st: &mut EncoderState) {
    st.core_brate = case.i32("rate");
    st.total_brate = case.i32("total_rate");
    st.bwidth = case.i16("bwidth");
    st.last_bwidth = case.i16("last_bwidth");
    st.last_core = case.i16("last_core");
    st.hq_generic_speech_class = case.i16("speech_class");
    st.extl = case.i16("extl");
    st.mode_count = case.i16("mode_count");
    st.mode_count1 = case.i16("mode_count1");
    st.prev_npeaks = case.i16("prev_npeaks");
    st.prev_peaks.copy_from_slice(&case.i16s("prev_peaks"));
    st.hvq_hangover = case.i16("hvq_hangover");
    st.prev_hqswb_clas = case.i16("prev_hqswb_clas");
    st.prev_frm_hfe2 = case.i16("prev_frm_hfe2");
    st.prev_stab_hfe2 = case.i16("prev_stab_hfe2");
    st.prev_l_swb_norm1 = case.i16("prev_l_swb_norm1");
}

fn check_state(case: &Case, st: &EncoderState) {
    check(case, "mode_count", vec![i64::from(st.mode_count)]);
    check(case, "mode_count1", vec![i64::from(st.mode_count1)]);
    check(case, "prev_npeaks", vec![i64::from(st.prev_npeaks)]);
    check(case, "prev_peaks", wide(&st.prev_peaks));
    check(case, "hvq_hangover", vec![i64::from(st.hvq_hangover)]);
    check(case, "prev_hqswb_clas", vec![i64::from(st.prev_hqswb_clas)]);
    check(case, "prev_frm_hfe2", vec![i64::from(st.prev_frm_hfe2)]);
    check(case, "prev_stab_hfe2", vec![i64::from(st.prev_stab_hfe2)]);
    check(
        case,
        "prev_l_swb_norm1",
        vec![i64::from(st.prev_l_swb_norm1)],
    );
}

#[test]
fn diffcod_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "diffcod", CASES) else {
        return;
    };
    for case in &cases {
        let n = case.i16("n");
        let mut y = case.i16s("y");
        let mut difidx = vec![0i16; 44];
        diffcod(n, &mut y, &mut difidx);
        check(case, "out_y", wide(&y));
        check(
            case,
            "difidx",
            wide(&difidx[..(n as usize).saturating_sub(1)]),
        );
    }
}

#[test]
fn diff_envelope_coding_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "diff_env", CASES) else {
        return;
    };
    let mut transient_cases = 0;
    for case in &cases {
        let num_env = case.i16("num_env_bands");
        transient_cases += usize::from(case.i16("transient") != 0);
        let mut ynrm = case.i16s("ynrm");
        let mut normqlg2 = case.i16s("normqlg2");
        let mut difidx = vec![0i16; 44];
        diff_envelope_coding(
            case.i16("transient"),
            num_env,
            case.i16("start_norm"),
            &mut ynrm,
            &mut normqlg2,
            &mut difidx,
        );
        check(case, "out_ynrm", wide(&ynrm));
        check(case, "out_normqlg2", wide(&normqlg2));
        check(case, "difidx", wide(&difidx[..num_env as usize]));
    }
    assert!(transient_cases > 100, "transient frames: {transient_cases}");
}

#[test]
fn reordernorm_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "reorder", CASES) else {
        return;
    };
    for case in &cases {
        let nb_sfm = case.i16("nb_sfm");
        let (mut idxbuf, mut normbuf) = (vec![0i16; 44], vec![0i16; 44]);
        reordernorm(
            &case.i16s("ynrm"),
            &case.i16s("normqlg2"),
            &mut idxbuf,
            &mut normbuf,
            nb_sfm,
        );
        check(case, "idxbuf", wide(&idxbuf[..nb_sfm as usize]));
        check(case, "normbuf", wide(&normbuf[..nb_sfm as usize]));
    }
}

#[test]
fn normalizecoefs_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "normalize", CASES) else {
        return;
    };
    for case in &cases {
        let mut coefs = case.i32s("coefs");
        let n = coefs.len();
        let mut out = vec![0i16; 640];
        normalizecoefs(
            &mut coefs,
            &case.i16s("ynrm"),
            case.i16("bands"),
            &case.i16s("start"),
            &case.i16s("end"),
            &mut out,
        );
        check(case, "out_coefs", wide(&coefs));
        check(case, "out", wide(&out[..n]));
    }
}

#[test]
fn noise_adjust_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "noise_adjust", CASES) else {
        return;
    };
    let mut seen = [0usize; 4];
    for case in &cases {
        let index = noise_adjust(
            &case.i16s("coefs"),
            case.i16("qx"),
            &case.i16s("bitalloc"),
            &case.i16s("start"),
            &case.i16s("end"),
            case.i16("core_sfm"),
        );
        seen[index as usize] += 1;
        check(case, "index", vec![i64::from(index)]);
    }
    assert!(
        seen.iter().all(|&count| count > 0),
        "indices seen: {seen:?}"
    );
}

#[test]
fn w_vquant_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "w_vquant", CASES) else {
        return;
    };
    for case in &cases {
        let codebook: &[i16] = if case.i16("which") == 0 {
            &HVQ_CLASS_C_FX
        } else {
            &HVQ_PEAK_CB_FX
        };
        let mut xq = [0i16; 4];
        let index = w_vquant(
            &case.i16s("x"),
            case.i16("qx"),
            &case.i16s("weights"),
            (case.i16("want_xq") != 0).then_some(&mut xq[..]),
            codebook,
            case.i16("cbsize"),
            case.i16("rev"),
        );
        check(case, "index", vec![i64::from(index)]);
        check(case, "xq", wide(&xq));
    }
}

#[test]
fn calc_nor_delta_hf_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "delta_hf", CASES) else {
        return;
    };
    let mut coded = 0;
    for case in &cases {
        let mut st = fresh();
        let length = case.i16("length");
        let class = if case.i16("fb") != 0 { 5 } else { 4 };
        let (mut num_sfm, mut nb_sfm, mut start_norm, mut num_env, mut numnrmibits, mut offset) =
            (0, 0, 0, 0, 0, 0);
        let (mut sfmsize, mut sfm_start, mut sfm_end): (&[i16], &[i16], &[i16]) = (&[], &[], &[]);
        hq_configure(
            length,
            class,
            case.i32("rate"),
            &mut num_sfm,
            &mut nb_sfm,
            &mut start_norm,
            &mut num_env,
            &mut numnrmibits,
            &mut offset,
            &mut sfmsize,
            &mut sfm_start,
            &mut sfm_end,
        );
        let mut ynrm = case.i16s("ynrm");
        let mut rsub = case.i16s("rsub");
        let ret = calc_nor_delta_hf(
            &mut st,
            &case.i32s("t_audio"),
            &mut ynrm,
            &mut rsub,
            num_env,
            nb_sfm,
            sfmsize,
            sfm_start,
            case.i16("core_sfm"),
        );
        coded += usize::from(ret != 0);
        check(case, "ret", vec![i64::from(ret)]);
        check(case, "out_ynrm", wide(&ynrm));
        check(case, "out_rsub", wide(&rsub));
        check_indices(case, &st);
    }
    assert!(coded > 100, "frames with delta coding: {coded}");
}

#[test]
fn calc_norm_envelop_32_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "norm_envelop", CASES) else {
        return;
    };
    for case in &cases {
        let mut envelope = vec![0i32; 640];
        let flength = case.i16("frq_end") - case.i16("offset");
        calc_norm_envelop_32(
            &case.i32s("signal"),
            &mut envelope,
            case.i16("l_swb_norm"),
            flength,
            case.i16("offset"),
        );
        check(case, "envelope", wide(&envelope));
    }
}

#[test]
fn the_class_selector_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "classifier", CASES) else {
        return;
    };
    let mut classes = [0usize; 6];
    for case in &cases {
        let mut st = fresh();
        load_state(case, &mut st);
        let (mut npeaks, mut class) = (0i16, 0i16);
        let mut peaks = [0i16; 24];
        let (mut pe_gains, mut nf_gains) = ([0i32; 2], [0i32; 2]);
        let bits = hq_classifier_enc(
            &mut st,
            case.i16("length"),
            &case.i32s("coefs"),
            case.i16("transient"),
            &mut npeaks,
            &mut peaks,
            &mut pe_gains,
            &mut nf_gains,
            &mut class,
        );
        classes[class as usize] += 1;
        check(case, "bits", vec![i64::from(bits)]);
        check(case, "class", vec![i64::from(class)]);
        check(case, "npeaks", vec![i64::from(npeaks)]);
        check(case, "peaks", wide(&peaks));
        check(case, "pe_gains", wide(&pe_gains));
        check(case, "nf_gains", wide(&nf_gains));
        check_state(case, &st);
        check_indices(case, &st);
    }
    assert!(
        classes.iter().all(|&count| count > 0),
        "classes seen: {classes:?}"
    );
}

#[test]
fn the_harmonic_vq_classifier_matches_the_reference() {
    // a long corpus: a threshold that is off by a rounding term decides few peaks
    let mut hvq = 0;
    let Some(_) = stream_cases("enc_hqhr", "hvq_classifier", 30 * CASES, SEED, |case| {
        let mut prev_npeaks = case.i16("prev_npeaks");
        let mut prev_peaks = case.i16s("prev_peaks");
        let mut class = case.i16("class");
        let mut hangover = case.i16("hangover");
        let mut npeaks = 0i16;
        let mut peaks = [0i16; 24];
        let (mut pe_gains, mut nf_gains) = ([0i32; 2], [0i32; 2]);
        hvq_classifier(
            &case.i32s("coefs"),
            &mut prev_npeaks,
            &mut prev_peaks,
            &mut class,
            &mut npeaks,
            &mut peaks,
            case.i32("rate"),
            case.i16("last_core"),
            &mut nf_gains,
            &mut hangover,
            &mut pe_gains,
        );
        hvq += usize::from(class == 3);
        check(case, "out_prev_npeaks", vec![i64::from(prev_npeaks)]);
        check(case, "out_prev_peaks", wide(&prev_peaks));
        check(case, "out_hangover", vec![i64::from(hangover)]);
        check(case, "out_class", vec![i64::from(class)]);
        check(case, "npeaks", vec![i64::from(npeaks)]);
        check(case, "peaks", wide(&peaks));
        check(case, "pe_gains", wide(&pe_gains));
        check(case, "nf_gains", wide(&nf_gains));
    }) else {
        return;
    };
    assert!(hvq > 1000, "frames classified harmonic VQ: {hvq}");
}

#[test]
fn the_noise_level_quantiser_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "quant_lc", CASES) else {
        return;
    };
    for case in &cases {
        let mut qx = -1i16;
        let index = quant_lc(case.i16("x"), &mut qx);
        check(case, "index", vec![i64::from(index)]);
        check(case, "qx", vec![i64::from(qx)]);
    }
}

#[test]
fn the_sparse_position_code_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "sparse_pos", CASES) else {
        return;
    };
    for case in &cases {
        let mut result = [0i16; 256];
        let bits = sparse_code_pos(&case.i16s("inp"), case.i16("length"), &mut result);
        check(case, "bits", vec![i64::from(bits)]);
        check(case, "result", wide(&result[..bits as usize]));
    }
}

#[test]
fn the_peak_position_code_matches_the_reference() {
    // the Huffman and the sparse code tie in few frames: a larger corpus reaches them
    let Some(cases) = corpus_sized("enc_hqhr", "code_pos", 20 * CASES) else {
        return;
    };
    let (mut sparse, mut delta) = (0, 0);
    for case in &cases {
        let mut st = fresh();
        let bits = hvq_code_pos(
            &mut st,
            &case.i16s("inp"),
            case.i16("length"),
            case.i16("num_peaks"),
        );
        // the first index is the mode flag: 1 sparse, 0 delta
        let first = st
            .ind_list
            .iter()
            .find(|i| i.nb_bits != -1)
            .map(|i| i.value);
        sparse += usize::from(first == Some(1));
        delta += usize::from(first == Some(0));
        check(case, "bits", vec![i64::from(bits)]);
        check_indices(case, &st);
    }
    assert!(sparse > 50 && delta > 50, "sparse {sparse}, delta {delta}");
}

#[test]
fn the_peak_shape_quantiser_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "quant_peaks", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = fresh();
        let vect_in = case.i32s("vect_in");
        let mut vect_out = case.i32s("vect_out");
        let peak_gain = case.i32s("peak_gain");
        let mut vq_idx = 0i16;
        quant_peaks(
            &mut st,
            &vect_in,
            &mut vect_out,
            &peak_gain,
            case.i16("pg") as usize,
            &mut vq_idx,
            case.i16("overlap"),
            case.i32("rate"),
            case.i16("npeaks"),
        );
        check(case, "vq_idx", vec![i64::from(vq_idx)]);
        check(case, "out_vect_out", wide(&vect_out));
        check_indices(case, &st);
    }
}

#[test]
fn the_peak_coder_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "peak_vq", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = fresh();
        st.bwidth = case.i16("bwidth");
        let mut peaks = case.i16s("peaks");
        let mut nf_gains = case.i32s("nf_gains");
        let mut r = case.i16s("r");
        let mut coefs_out = vec![0i32; 960];
        let bits = peak_vq_enc(
            &mut st,
            &case.i32s("coefs"),
            &mut coefs_out,
            case.i32("rate"),
            case.i16("num_bits"),
            case.i16("npeaks"),
            &case.i16s("ynrm"),
            &mut r,
            &mut peaks,
            &mut nf_gains,
        );
        check(case, "bits", vec![i64::from(bits)]);
        check(case, "out_peaks", wide(&peaks));
        check(case, "out_nf_gains", wide(&nf_gains));
        check(case, "out_r", wide(&r));
        check(case, "coefs_out", wide(&coefs_out));
        check_indices(case, &st);
        check_rc(case, &st);
    }
}

#[test]
fn the_harmonic_vq_encoder_matches_the_reference() {
    // a long corpus: the limit on the low band noise level moves the gains by less than a step
    let Some(_) = stream_cases("enc_hqhr", "hvq_enc", 4 * CASES, SEED, |case| {
        let mut st = fresh();
        st.bwidth = case.i16("bwidth");
        let mut peaks = case.i16s("peaks");
        let mut nf_gains = case.i32s("nf_gains");
        let mut r = case.i16s("r");
        let mut noise_level = [0i16; 2];
        let mut coefs_out = vec![0i32; 960];
        let bits = hvq_enc(
            &mut st,
            case.i32("rate"),
            case.i16("num_bits"),
            case.i16("npeaks"),
            &case.i16s("ynrm"),
            &mut r,
            &mut peaks,
            &mut nf_gains,
            &mut noise_level,
            &case.i32s("pe_gains"),
            &case.i32s("coefs"),
            &mut coefs_out,
        );
        check(case, "bits", vec![i64::from(bits)]);
        check(case, "out_peaks", wide(&peaks));
        check(case, "out_nf_gains", wide(&nf_gains));
        check(case, "out_r", wide(&r));
        check(case, "noise_level", wide(&noise_level));
        check(case, "coefs_out", wide(&coefs_out));
        check_indices(case, &st);
        check_rc(case, &st);
    }) else {
        return;
    };
}

#[test]
fn get_normalize_spec_32_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "norm_spec", CASES) else {
        return;
    };
    for case in &cases {
        let mut signal = vec![0i32; 640];
        let mut prev = case.i16("prev");
        get_normalize_spec_32(
            case.i16("core"),
            case.i16("extl"),
            case.i16("mode"),
            case.i16("core_type"),
            &case.i32s("org"),
            &mut signal,
            &mut prev,
            case.i16("offset"),
        );
        check(case, "signal", wide(&signal));
        check(case, "out_prev", vec![i64::from(prev)]);
    }
}

#[test]
fn calculate_tonality_32_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "tonality", CASES) else {
        return;
    };
    for case in &cases {
        let (sfm_org, sfm_gen) =
            calculate_tonality_32(&case.i32s("org"), &case.i32s("gen"), case.i16("length"));
        check(case, "sfm_org", vec![i64::from(sfm_org)]);
        check(case, "sfm_gen", vec![i64::from(sfm_gen)]);
    }
}

#[test]
fn energy_control_32_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "energy_control", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = fresh();
        st.extl = case.i16("extl");
        st.total_brate = case.i32("total_rate");
        st.prev_l_swb_norm1 = case.i16("prev");
        let mut factor = [0i16; 14];
        let core = if case.i16("hq") != 0 { 3 } else { 0 };
        energy_control_32(
            &mut st,
            core,
            case.i16("mode"),
            case.i16("coder_type"),
            &case.i32s("org"),
            case.i16("offset"),
            &mut factor,
        );
        check(case, "factor", wide(&factor));
        check(case, "out_prev", vec![i64::from(st.prev_l_swb_norm1)]);
    }
}

#[test]
fn decision_hq_generic_class_32_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "hq_class", CASES) else {
        return;
    };
    let mut seen = [0usize; 2];
    for case in &cases {
        let class = decision_hq_generic_class_32(&case.i32s("coefs"), case.i16("offset"));
        seen[class as usize] += 1;
        check(case, "class", vec![i64::from(class)]);
    }
    assert!(
        seen.iter().all(|&count| count > 0),
        "classes seen: {seen:?}"
    );
}

#[test]
fn msvq_interpol_2_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "msvq2", CASES) else {
        return;
    };
    for case in &cases {
        let mut fenv = case.i16s("fenv");
        let mut indice = [0i16; 6];
        msvq_interpol_2(&mut fenv, &case.i16s("w_env"), &mut indice, 12);
        check(case, "out_fenv", wide(&fenv[..12]));
        check(case, "indice", wide(&indice[..5]));
    }
}

#[test]
fn hq_generic_encoding_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "generic", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = fresh();
        st.bwidth = case.i16("bwidth");
        st.hq_generic_speech_class = case.i16("speech_class");
        st.prev_l_swb_norm1 = case.i16("prev");
        let mut fenv = [0i16; 17];
        let mut exc = 0i16;
        hq_generic_encoding(
            &case.i32s("coefs"),
            &mut fenv,
            case.i16("offset"),
            &mut st,
            &mut exc,
        );
        check(case, "fenv", wide(&fenv));
        check(case, "exc", vec![i64::from(exc)]);
        check(case, "out_prev", vec![i64::from(st.prev_l_swb_norm1)]);
        check_indices(case, &st);
    }
}

#[test]
fn the_high_rate_coder_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "hr", CASES) else {
        return;
    };
    let mut classes = [0usize; 6];
    for case in &cases {
        let mut st = fresh();
        load_state(case, &mut st);
        let mut t_audio = case.i32s("t_audio");
        let mut num_bits = case.i16("num_bits");
        hq_hr_enc(
            &mut st,
            &mut t_audio,
            case.i16("length"),
            &mut num_bits,
            case.i16("transient"),
        );
        classes[st.prev_hqswb_clas as usize] += 1;
        check(case, "out_num_bits", vec![i64::from(num_bits)]);
        check(case, "out_t_audio", wide(&t_audio));
        check_state(case, &st);
        check_indices(case, &st);
        check_rc(case, &st);
    }
    assert!(
        classes.iter().all(|&count| count > 0),
        "classes seen: {classes:?}"
    );
}

#[test]
fn the_high_rate_hq_core_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hqhr", "core", HQ_CORE_CASES) else {
        return;
    };
    let mut classes = [0usize; 6];
    for case in &cases {
        let mut st = fresh();
        load_state(case, &mut st);
        st.old_input_signal = 0;
        let history = case.i16s("history");
        st.input_buff[..history.len()].copy_from_slice(&history);
        st.tcx_cfg.tcx_curr_overlap_mode = case.i16("curr_overlap");
        st.nb_bits_tot = case.i16("nb_bits_tot");
        let audio = case.i16s("audio");
        hq_core_enc(&mut st, &audio, case.i16("input_frame"), 0, 0).expect("the high rate core");
        classes[st.prev_hqswb_clas as usize] += 1;
        check(case, "out_nb_acelp", vec![i64::from(st.nb_acelp_frames)]);
        check(
            case,
            "out_last_overlap",
            vec![i64::from(st.tcx_cfg.tcx_last_overlap_mode)],
        );
        check(
            case,
            "out_curr_overlap",
            vec![i64::from(st.tcx_cfg.tcx_curr_overlap_mode)],
        );
        check_state(case, &st);
        check_indices(case, &st);
    }
    // the transient class needs the real detector to fire, which the oracle's frames rarely do
    for class in [0, 2, 3, 4, 5] {
        assert!(classes[class] > 0, "classes seen: {classes:?}");
    }
}
