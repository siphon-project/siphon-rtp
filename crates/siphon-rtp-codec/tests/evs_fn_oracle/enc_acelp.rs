//! The encoder's algebraic codebook search against `fn_enc_acelp_search`
//! (`reference/evs/oracle/fn/enc_acelp_search.c`): `lib_enc/acelp_enc_util.c`, `cod2t32_fx.c`,
//! `cod4t64_fx.c`, `enc_acelp.c`, `enc_acelpx.c`, `inov_enc_fx.c`, `gain_enc_fx.c`
//! (`gain_enc_amr_wb_fx`) and `lib_com/interpol_fx.c` (`Interpol_4`).
//!
//! Functions that push indices are compared on the occupied slots of the list of indices and its
//! counters, and on the STL `Carry` the arithmetic coding of the tracks leaves behind. The
//! reference's static helpers (`quant_*`, `E_ACELP_2pulse_search`, `E_ACELP_update_cor`, ...) are
//! proven through the searches and `acelp_4t64_fx` that call them with every codebook width.

use siphon_rtp_codec::evs::com::bitstream::reset_indices_enc;
use siphon_rtp_codec::evs::com::interpol::interpol_4;
use siphon_rtp_codec::evs::enc::acelp_enc_util::{
    e_acelp_build_code, e_acelp_conv, e_acelp_setup_pulse_search_pos, e_acelp_toeplitz_mul,
    e_acelp_weighted_code,
};
use siphon_rtp_codec::evs::enc::cod2t32::{acelp_1t64, acelp_2t32};
use siphon_rtp_codec::evs::enc::cod4t64::{acelp_4t64, e_acelp_code43bit};
use siphon_rtp_codec::evs::enc::enc_acelp::{
    e_acelp_4tsearch, e_acelp_codearithp, e_acelp_findcandidates, e_acelp_hh_corr,
    e_acelp_indexing, e_acelp_pulsesign,
};
use siphon_rtp_codec::evs::enc::enc_acelpx::e_acelp_4tsearchx;
use siphon_rtp_codec::evs::enc::gain_enc::gain_enc_amr_wb;
use siphon_rtp_codec::evs::enc::inov_enc::inov_encode;
use siphon_rtp_codec::evs::enc::state::EncoderState;
use siphon_rtp_codec::evs::rom::PULSECONFTABLE;

use crate::common::{corpus_sized, mismatch, oracle_binary, parse_line, Case};
use crate::enc_init::distinct_configurations;
use crate::evs_enc_cases::{all_cases, required, vectors_dir};

const MODULE: &str = "enc_acelp_search";
const CASES: usize = 3000;

fn array64(values: Vec<i16>) -> [i16; 64] {
    let mut out = [0i16; 64];
    out.copy_from_slice(&values);
    out
}

fn fail(message: Option<String>) {
    if let Some(message) = message {
        panic!("{message}");
    }
}

/// The list of indices as it stood before the call, from the `in_*` inputs.
fn state_from_inputs(case: &Case) -> Box<EncoderState> {
    let mut st = Box::new(EncoderState::zeroed());
    reset_indices_enc(&mut st);
    let slots = &case.inputs["in_slot"];
    let values = &case.inputs["in_value"];
    let bits = &case.inputs["in_bits"];
    for ((&slot, &value), &width) in slots.iter().zip(values).zip(bits) {
        st.ind_list[slot as usize].value = value as u16;
        st.ind_list[slot as usize].nb_bits = width as i16;
    }
    st.next_ind = case.i16("in_next");
    st.last_ind = case.i16("in_last");
    st.nb_bits_tot = case.i16("in_total");
    st
}

/// The list of indices and its counters after the call against the reference's.
fn compare_indices(case: &Case, st: &EncoderState) -> Option<String> {
    let mut slots = Vec::new();
    let mut values = Vec::new();
    let mut bits = Vec::new();
    for (slot, indice) in st.ind_list.iter().enumerate() {
        if indice.nb_bits != -1 {
            slots.push(slot as i64);
            values.push(i64::from(indice.value));
            bits.push(i64::from(indice.nb_bits));
        }
    }
    mismatch(case, "slots", &slots, &case.outputs["slot"])
        .or_else(|| mismatch(case, "values", &values, &case.outputs["value"]))
        .or_else(|| mismatch(case, "bits", &bits, &case.outputs["bits"]))
        .or_else(|| mismatch(case, "next_ind", &st.next_ind, &case.out_i16("next")))
        .or_else(|| mismatch(case, "last_ind", &st.last_ind, &case.out_i16("last")))
        .or_else(|| mismatch(case, "nb_bits_tot", &st.nb_bits_tot, &case.out_i16("total")))
}

fn config(case: &Case) -> siphon_rtp_codec::evs::rom::types::PulseConfig {
    PULSECONFTABLE[case.i16("index") as usize]
}

#[test]
fn toeplitz_product_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "util_toeplitz", CASES) else {
        return;
    };
    for case in &cases {
        let mut d = [0i16; 64];
        let ret = e_acelp_toeplitz_mul(
            &case.i16s("r"),
            &case.i16s("c"),
            &mut d,
            64,
            case.i16("highrate"),
        );
        fail(mismatch(case, "d", &d.to_vec(), &case.out_i16s("d")));
        fail(mismatch(case, "ret", &ret, &case.out_i16("ret")));
    }
}

#[test]
fn weighted_code_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "util_weighted", CASES) else {
        return;
    };
    for case in &cases {
        let mut y = [0x5a5ai16; 64];
        e_acelp_weighted_code(&case.i16s("code"), &case.i16s("h"), 12, &mut y);
        fail(mismatch(case, "y", &y.to_vec(), &case.out_i16s("y")));
    }
}

#[test]
fn target_convolution_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "util_conv", CASES) else {
        return;
    };
    for case in &cases {
        let mut out = [0i16; 64];
        e_acelp_conv(&case.i16s("xn2"), &case.i16s("h2"), &mut out);
        fail(mismatch(case, "cn2", &out.to_vec(), &case.out_i16s("cn2")));
    }
}

#[test]
fn code_builder_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "util_build_code", CASES) else {
        return;
    };
    for case in &cases {
        let mut code = [0i16; 64];
        let mut ind = [0i16; 40];
        e_acelp_build_code(
            case.i16("nb_pulse"),
            &case.i16s("codvec"),
            &case.i16s("sign"),
            &mut code,
            &mut ind,
        );
        fail(mismatch(
            case,
            "code",
            &code.to_vec(),
            &case.out_i16s("code"),
        ));
        fail(mismatch(
            case,
            "ind",
            &ind[..36].to_vec(),
            &case.out_i16s("ind"),
        ));
    }
}

#[test]
fn pulse_search_order_matches_the_reference_for_every_configuration() {
    let Some(cases) = corpus_sized(MODULE, "util_setup_pos", CASES) else {
        return;
    };
    let mut seen = std::collections::BTreeSet::new();
    for case in &cases {
        let config = config(case);
        let mut ipos = [0xeeu8; 37];
        e_acelp_setup_pulse_search_pos(&config, case.i16("k"), &mut ipos);
        let got: Vec<i16> = ipos[..config.nb_pulse as usize + 1]
            .iter()
            .map(|&v| i16::from(v))
            .collect();
        fail(mismatch(case, "ipos", &got, &case.out_i16s("ipos")));
        seen.insert(case.i16("index"));
    }
    assert!(seen.len() > 30, "{} configurations seen", seen.len());
}

#[test]
fn pulse_signs_match_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "pulsesign", CASES) else {
        return;
    };
    for case in &cases {
        let mut dn = array64(case.i16s("dn"));
        let (mut dn2, mut sign, mut vec) = ([0i16; 64], [0i16; 64], [0i16; 64]);
        e_acelp_pulsesign(
            &case.i16s("cn"),
            &mut dn,
            &mut dn2,
            &mut sign,
            &mut vec,
            case.i16("alp"),
            case.i16("sign_val"),
            64,
        );
        fail(mismatch(case, "dn", &dn.to_vec(), &case.out_i16s("dn")));
        fail(mismatch(case, "dn2", &dn2.to_vec(), &case.out_i16s("dn2")));
        fail(mismatch(
            case,
            "sign",
            &sign.to_vec(),
            &case.out_i16s("sign"),
        ));
        fail(mismatch(case, "vec", &vec.to_vec(), &case.out_i16s("vec")));
    }
}

#[test]
fn candidate_positions_match_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "findcandidates", CASES) else {
        return;
    };
    for case in &cases {
        let mut dn2 = array64(case.i16s("dn2"));
        let (mut dn2_pos, mut pos_max) = ([0i16; 32], [0i16; 4]);
        e_acelp_findcandidates(&mut dn2, &mut dn2_pos, &mut pos_max);
        fail(mismatch(case, "dn2", &dn2.to_vec(), &case.out_i16s("dn2")));
        fail(mismatch(
            case,
            "dn2_pos",
            &dn2_pos.to_vec(),
            &case.out_i16s("dn2_pos"),
        ));
        fail(mismatch(
            case,
            "pos_max",
            &pos_max.to_vec(),
            &case.out_i16s("pos_max"),
        ));
    }
}

#[test]
fn impulse_response_autocorrelation_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "hh_corr", CASES) else {
        return;
    };
    for case in &cases {
        let mut y = [0i16; 64];
        let ret = e_acelp_hh_corr(&case.i16s("x"), &mut y, 64, case.i16("bits"));
        fail(mismatch(case, "y", &y.to_vec(), &case.out_i16s("y")));
        fail(mismatch(case, "ret", &ret, &case.out_i16("ret")));
    }
}

#[test]
fn covariance_search_matches_the_reference_for_every_pulse_configuration() {
    let Some(cases) = corpus_sized(MODULE, "search4", CASES) else {
        return;
    };
    let mut seen = std::collections::BTreeSet::new();
    for case in &cases {
        let mut dn = array64(case.i16s("dn"));
        let (mut code, mut y) = ([0i16; 64], [0i16; 64]);
        let mut ind = [0i16; 68];
        e_acelp_4tsearch(
            &mut dn,
            &case.i16s("cn"),
            &case.i16s("h"),
            &mut code,
            &config(case),
            &mut ind,
            &mut y,
        );
        fail(mismatch(case, "dn", &dn.to_vec(), &case.out_i16s("dn")));
        fail(mismatch(
            case,
            "code",
            &code.to_vec(),
            &case.out_i16s("code"),
        ));
        fail(mismatch(
            case,
            "ind",
            &ind[..36].to_vec(),
            &case.out_i16s("ind"),
        ));
        fail(mismatch(case, "y", &y.to_vec(), &case.out_i16s("y")));
        seen.insert(case.i16("index"));
    }
    assert!(seen.len() > 30, "{} configurations seen", seen.len());
}

#[test]
fn autocorrelation_search_matches_the_reference_for_every_pulse_configuration() {
    let Some(cases) = corpus_sized(MODULE, "searchx4", CASES) else {
        return;
    };
    let mut seen = std::collections::BTreeSet::new();
    for case in &cases {
        let mut dn = array64(case.i16s("dn"));
        let mut code = [0i16; 64];
        let mut ind = [0i16; 68];
        e_acelp_4tsearchx(
            &mut dn,
            &case.i16s("cn"),
            &case.i16s("rw"),
            &mut code,
            &config(case),
            &mut ind,
        );
        fail(mismatch(case, "dn", &dn.to_vec(), &case.out_i16s("dn")));
        fail(mismatch(
            case,
            "code",
            &code.to_vec(),
            &case.out_i16s("code"),
        ));
        fail(mismatch(
            case,
            "ind",
            &ind[..36].to_vec(),
            &case.out_i16s("ind"),
        ));
        seen.insert(case.i16("index"));
    }
    assert!(seen.len() > 30, "{} configurations seen", seen.len());
}

#[test]
fn pulse_indexing_matches_the_reference_for_every_pulse_configuration() {
    let Some(cases) = corpus_sized(MODULE, "indexing", CASES) else {
        return;
    };
    let mut seen = std::collections::BTreeSet::new();
    for case in &cases {
        let config = config(case);
        let mut st = EncoderState::zeroed();
        st.stl.carry = case.i16("carry") != 0;
        let mut prm = [0u16; 10];
        let saved = e_acelp_indexing(&case.i16s("code"), &config, 4, &mut prm, &mut st.stl);
        let words = ((config.bits + 15) >> 4) as usize;
        let got: Vec<i16> = prm[..words].iter().map(|&v| v as i16).collect();
        fail(mismatch(case, "prm", &got, &case.out_i16s("prm")));
        fail(mismatch(case, "ret", &saved, &case.out_i16("ret")));
        fail(mismatch(
            case,
            "carry",
            &i16::from(st.stl.carry),
            &case.out_i16("carry"),
        ));
        seen.insert(case.i16("index"));
    }
    assert!(seen.len() > 30, "{} configurations seen", seen.len());
}

#[test]
fn track_arithmetic_coding_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "codearithp", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = EncoderState::zeroed();
        st.stl.carry = case.i16("carry") != 0;
        let code = case.i16s("code");
        let (mut n, mut ps, mut p) = (0u32, 0u32, 0i16);
        e_acelp_codearithp(
            &code[case.i16("track") as usize..],
            &mut n,
            &mut ps,
            &mut p,
            &mut st.stl,
        );
        fail(mismatch(case, "n", &i64::from(n), &case.outputs["n"][0]));
        fail(mismatch(case, "ps", &i64::from(ps), &case.outputs["ps"][0]));
        fail(mismatch(case, "p", &p, &case.out_i16("p")));
        fail(mismatch(
            case,
            "carry",
            &i16::from(st.stl.carry),
            &case.out_i16("carry"),
        ));
    }
}

#[test]
fn joint_43_bit_pulse_coding_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "code43bit", CASES) else {
        return;
    };
    for case in &cases {
        let (mut ps, mut p, mut idxs) = ([0u32; 4], [0i16; 4], [0u16; 3]);
        let saved = e_acelp_code43bit(&case.i16s("code"), &mut ps, &mut p, &mut idxs);
        let got: Vec<i64> = ps.iter().map(|&v| i64::from(v)).collect();
        let want: Vec<i64> = (0..4).map(|i| case.outputs[&format!("ps{i}")][0]).collect();
        fail(mismatch(case, "ps", &got, &want));
        fail(mismatch(case, "p", &p.to_vec(), &case.out_i16s("p")));
        let got: Vec<i64> = idxs.iter().map(|&v| i64::from(v)).collect();
        fail(mismatch(case, "idxs", &got, &case.outputs["idxs"]));
        fail(mismatch(case, "ret", &saved, &case.out_i16("ret")));
    }
}

#[test]
fn four_track_codebook_matches_the_reference_in_both_modes_at_every_width() {
    let Some(cases) = corpus_sized(MODULE, "acelp_4t64", CASES) else {
        return;
    };
    let mut widths = std::collections::BTreeSet::new();
    for case in &cases {
        let mut st = state_from_inputs(case);
        st.stl.carry = case.i16("carry") != 0;
        let mut dn = array64(case.i16s("dn"));
        let (mut code, mut y) = ([0i16; 64], [0i16; 64]);
        let ret = acelp_4t64(
            &mut st,
            &mut dn,
            &case.i16s("cn"),
            &case.i16s("h"),
            &case.i16s("r"),
            case.i16("autoc"),
            &mut code,
            &mut y,
            case.i16("nbbits"),
            case.i16("cmpl"),
            case.i16("amr"),
        );
        fail(mismatch(case, "dn", &dn.to_vec(), &case.out_i16s("dn")));
        fail(mismatch(
            case,
            "code",
            &code.to_vec(),
            &case.out_i16s("code"),
        ));
        fail(mismatch(case, "y", &y.to_vec(), &case.out_i16s("y")));
        fail(mismatch(case, "ret", &ret, &case.out_i16("ret")));
        fail(mismatch(
            case,
            "carry",
            &i16::from(st.stl.carry),
            &case.out_i16("carry"),
        ));
        fail(compare_indices(case, &st));
        widths.insert((case.i16("amr"), case.i16("nbbits"), case.i16("autoc")));
    }
    assert!(
        widths.len() >= 20,
        "{} (mode, width, method) cases",
        widths.len()
    );
}

#[test]
fn two_track_codebook_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "acelp_2t32", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = state_from_inputs(case);
        let (mut code, mut y) = ([0i16; 64], [0i16; 64]);
        acelp_2t32(
            &mut st,
            &case.i16s("dn"),
            &case.i16s("h"),
            &mut code,
            &mut y,
        );
        fail(mismatch(
            case,
            "code",
            &code.to_vec(),
            &case.out_i16s("code"),
        ));
        fail(mismatch(case, "y", &y.to_vec(), &case.out_i16s("y")));
        fail(compare_indices(case, &st));
    }
}

#[test]
fn one_track_codebook_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "acelp_1t64", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = state_from_inputs(case);
        let (mut code, mut y) = ([0i16; 64], [0i16; 64]);
        acelp_1t64(
            &mut st,
            &case.i16s("dn"),
            &case.i16s("h"),
            &mut code,
            &mut y,
        );
        fail(mismatch(
            case,
            "code",
            &code.to_vec(),
            &case.out_i16s("code"),
        ));
        fail(mismatch(case, "y", &y.to_vec(), &case.out_i16s("y")));
        fail(compare_indices(case, &st));
    }
}

/// One call of `inov_encode_fx` against the reference's outputs.
fn check_inov(case: &Case) {
    let mut st = state_from_inputs(case);
    st.stl.carry = case.i16("carry") != 0;
    let i_subfr = case.i16("i_subfr");
    let mut exc = [0i16; 384];
    exc[i_subfr as usize..i_subfr as usize + 64].copy_from_slice(&case.i16s("exc"));
    let mut cn = array64(case.i16s("cn"));
    let mut h2 = array64(case.i16s("h2"));
    let (mut code, mut y2) = ([0i16; 64], [0i16; 64]);
    let mut unbits = case.i16("unbits");
    let ret = inov_encode(
        &mut st,
        case.i32("brate"),
        case.i16("amr"),
        case.i16("l_frame"),
        case.i16("last_l_frame"),
        case.i16("coder_type"),
        case.i16("bwidth"),
        case.i16("sharp"),
        i_subfr,
        case.i16("tc_subfr"),
        &case.i16s("p_aq"),
        case.i16("gain_pit"),
        &mut cn,
        &exc,
        &mut h2,
        case.i16("tilt"),
        case.i16("pitch"),
        &case.i16s("xn2"),
        &mut code,
        &mut y2,
        &mut unbits,
        case.i16("shift"),
    );
    fail(mismatch(case, "cn", &cn.to_vec(), &case.out_i16s("cn")));
    fail(mismatch(case, "h2", &h2.to_vec(), &case.out_i16s("h2")));
    fail(mismatch(
        case,
        "code",
        &code.to_vec(),
        &case.out_i16s("code"),
    ));
    fail(mismatch(case, "y2", &y2.to_vec(), &case.out_i16s("y2")));
    fail(mismatch(case, "unbits", &unbits, &case.out_i16("unbits")));
    fail(mismatch(case, "ret", &ret, &case.out_i16("ret")));
    fail(mismatch(
        case,
        "carry",
        &i16::from(st.stl.carry),
        &case.out_i16("carry"),
    ));
    fail(compare_indices(case, &st));
}

#[test]
fn innovation_encoding_matches_the_reference_for_amr_wb_io_and_evs_primary() {
    let Some(cases) = corpus_sized(MODULE, "inov_encode", CASES) else {
        return;
    };
    let (mut amr, mut evs, mut autocorrelation) = (0, 0, 0);
    for case in &cases {
        check_inov(case);
        if case.i16("amr") != 0 {
            amr += 1;
        } else {
            evs += 1;
            autocorrelation += i32::from(case.i32("brate") > 13200);
        }
    }
    assert!(
        amr > 500 && evs > 500 && autocorrelation > 100,
        "{amr} AMR-WB IO, {evs} EVS ({autocorrelation} by autocorrelation)"
    );
}

#[test]
fn quarter_sample_interpolation_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "interpol4", CASES) else {
        return;
    };
    for case in &cases {
        let got = interpol_4(&case.i16s("x"), case.i16("at") as usize, case.i16("frac"));
        fail(mismatch(case, "ret", &got, &case.out_i16("ret")));
    }
}

/// One call of `gain_enc_amr_wb_fx` against the reference's outputs.
fn check_gain(case: &Case) {
    let mut st = state_from_inputs(case);
    st.past_qua_en.copy_from_slice(&case.i16s("past"));
    let mut gain_pit = case.i16("gain_pit");
    let (mut gain_code, mut gain_inov, mut norm_gain_code) = (0i32, 0i16, 0i32);
    gain_enc_amr_wb(
        &mut st,
        &case.i16s("xn"),
        case.i16("q_xn"),
        &case.i16s("yy1"),
        &case.i16s("y2"),
        &case.i16s("code"),
        case.i32("brate"),
        &mut gain_pit,
        &mut gain_code,
        &mut gain_inov,
        &mut norm_gain_code,
        &case.i16s("g_corr"),
        case.i16("clip"),
    );
    fail(mismatch(
        case,
        "gain_pit",
        &gain_pit,
        &case.out_i16("gain_pit"),
    ));
    fail(mismatch(
        case,
        "gain_code",
        &gain_code,
        &case.out_i32("gain_code"),
    ));
    fail(mismatch(
        case,
        "gain_inov",
        &gain_inov,
        &case.out_i16("gain_inov"),
    ));
    fail(mismatch(
        case,
        "norm_gain_code",
        &norm_gain_code,
        &case.out_i32("norm_gain_code"),
    ));
    fail(mismatch(
        case,
        "past",
        &st.past_qua_en.to_vec(),
        &case.out_i16s("past"),
    ));
    fail(compare_indices(case, &st));
}

#[test]
fn amr_wb_gain_quantisation_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "gain_amr_wb", CASES) else {
        return;
    };
    let (mut seven, mut six) = (0, 0);
    for case in &cases {
        check_gain(case);
        if case.i32("brate") >= 12650 {
            seven += 1;
        } else {
            six += 1;
        }
    }
    assert!(seven > 500 && six > 500, "{seven} 7-bit, {six} 6-bit");
}

/// The calls of a real run of the reference encoder (`fn_enc_acelp_capture`) on the first frames of
/// every distinct configuration of the 818 conformance cases: the innovation encoder (AMR-WB IO and
/// EVS primary, every codebook width the inputs reach), the AMR-WB gain quantiser and `Interpol_4`.
#[test]
fn calls_of_a_real_encoder_run_match_the_reference() {
    let Some(binary) = oracle_binary("enc_acelp_capture") else {
        return;
    };
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return;
    };
    let cases = all_cases(&root).expect("the 818 encoder cases parse");
    let (mut amr_inov, mut evs_inov, mut gains, mut interpolations) = (0, 0, 0, 0);
    let mut widths = std::collections::BTreeSet::new();
    for case in distinct_configurations(&cases) {
        let mut args = case.args.clone();
        *args.last_mut().expect("output argument") = "/dev/null".to_owned();
        let output = std::process::Command::new(&binary)
            .current_dir(&root)
            .args(["run", "5"])
            .args(&args)
            .stderr(std::process::Stdio::null())
            .output()
            .expect("run fn_enc_acelp_capture");
        assert!(output.status.success(), "{:?}: capture failed", case.args);
        for line in String::from_utf8(output.stdout).expect("ASCII").lines() {
            let call = parse_line(line);
            match call.i16("call") {
                1 => {
                    check_inov(&call);
                    if call.i16("amr") != 0 {
                        amr_inov += 1;
                    } else {
                        evs_inov += 1;
                    }
                    widths.insert((call.i16("amr"), call.i32("brate")));
                }
                2 => {
                    check_gain(&call);
                    gains += 1;
                }
                _ => {
                    let got = interpol_4(&call.i16s("window"), 3, call.i16("frac"));
                    fail(mismatch(&call, "ret", &got, &call.out_i16("ret")));
                    interpolations += 1;
                }
            }
        }
    }
    assert!(
        amr_inov > 300 && evs_inov > 300 && gains > 300 && interpolations > 1000,
        "{amr_inov} AMR-WB IO and {evs_inov} EVS innovations, {gains} gains, {interpolations} interpolations ({} rates)",
        widths.len()
    );
}
