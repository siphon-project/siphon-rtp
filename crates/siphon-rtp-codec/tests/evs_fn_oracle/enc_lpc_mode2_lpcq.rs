//! `lpc_quantization` (qlpc_stoch.c) and `midlsf_enc`, `lsf_msvq_ma_encprm`, `lsf_bctcvq_encprm`,
//! `enc_lsf_tcxlpc` (lsf_msvq_ma_enc.c) against `fn_enc_lpc_mode2_lpcq`.
//!
//! `lpc_quantization` runs on a state whose quantiser structures come from `init_lvq`; the oracle
//! proves that the reference changes no field but the ones it prints, and the test proves the same
//! for the Rust function by comparing a whole-state dump before and after the call.

use siphon_rtp_codec::evs::com::bitstream::reset_indices_enc;
use siphon_rtp_codec::evs::com::mslvq_com::init_lvq;
use siphon_rtp_codec::evs::enc::lsf_enc::MODE2_PARAMETERS;
use siphon_rtp_codec::evs::enc::lsf_msvq_ma_enc::{
    enc_lsf_tcxlpc, lsf_bctcvq_encprm, lsf_msvq_ma_encprm, midlsf_enc,
};
use siphon_rtp_codec::evs::enc::qlpc_stoch::lpc_quantization;
use siphon_rtp_codec::evs::enc::state::EncoderState;

use crate::common::{corpus_sized, mismatch, Case};
use crate::enc_state_dump;

const CASES: usize = 4000;
const LIST_SLOTS: usize = 24;

fn panic_on(message: Option<String>) {
    if let Some(message) = message {
        panic!("{message}");
    }
}

fn fresh() -> Box<EncoderState> {
    let mut st = Box::new(EncoderState::zeroed());
    reset_indices_enc(&mut st);
    st
}

/// The pushed list: values, widths and the counters, as the oracle prints them.
fn check_list(case: &Case, st: &EncoderState) {
    let values: Vec<i64> = st.ind_list[..LIST_SLOTS]
        .iter()
        .map(|i| i64::from(i.value))
        .collect();
    let widths: Vec<i16> = st.ind_list[..LIST_SLOTS]
        .iter()
        .map(|i| i.nb_bits)
        .collect();
    let want_values: Vec<i64> = case.outputs["value"].clone();
    panic_on(mismatch(case, "list values", &values, &want_values));
    panic_on(mismatch(
        case,
        "list widths",
        &widths,
        &case.out_i16s("nb_bits"),
    ));
    panic_on(mismatch(
        case,
        "counters",
        &[st.next_ind, st.nb_bits_tot],
        &[case.out_i16("next_ind"), case.out_i16("nb_bits_tot")],
    ));
}

/// The fields `lpc_quantization` may change: everything else must come out of the whole-state dump
/// unchanged.
const CHANGED: [&str; 10] = [
    "st.clip_var_fx",
    "st.next_force_safety_net_fx",
    "st.mem_AR_fx",
    "st.mem_MA_fx",
    "st.streaklimit_fx",
    "st.pstreaklen_fx",
    "st.seed_acelp",
    "st.ind_list_fx",
    "st.next_ind_fx",
    "st.last_ind_fx",
];

#[test]
fn lpc_quantization_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lpc_mode2_lpcq", "lpc_quantization", CASES) else {
        return;
    };
    let (mut with_mid, mut forced, mut wide) = (0usize, 0usize, 0usize);
    for case in &cases {
        let mut st = fresh();
        init_lvq(
            &mut st.offset_scale1,
            &mut st.offset_scale2,
            &mut st.offset_scale1_p,
            &mut st.offset_scale2_p,
            &mut st.no_scales,
            &mut st.no_scales_p,
        );
        st.sr_core = case.i32("sr_core");
        st.l_frame = case.i16("l_frame");
        st.tc_cnt = case.i16("tc_cnt");
        st.last_core_brate = case.i32("last_core_brate");
        st.next_force_safety_net = case.i16("next_force_sf");
        st.opt_rf_on = case.i16("opt_rf_on");
        st.rate_switching_reset = case.i16("rate_switching_reset");
        st.bwidth = case.i16("bwidth");
        st.core_brate = case.i32("core_brate");
        st.total_brate = case.i32("total_brate");
        st.streaklimit = case.i16("streaklimit");
        st.pstreaklen = case.i16("pstreaklen");
        st.mem_ar.copy_from_slice(&case.i16s("mem_ar"));
        st.mem_ma.copy_from_slice(&case.i16s("mem_ma"));
        st.bin_e.copy_from_slice(&case.i32s("bin_e"));
        st.bin_e_old.copy_from_slice(&case.i32s("bin_e_old"));
        st.lsf_old.copy_from_slice(&case.i16s("lsf_old"));
        st.clip_var.copy_from_slice(&case.i16s("clip_var"));
        st.seed_acelp = case.i16("seed_acelp");
        st.clas = case.i16("clas");
        st.last_coder_type = case.i16("last_coder_type");
        st.stab_fac = case.i16("stab_fac");
        st.lsf_adaptive_mean
            .copy_from_slice(&case.i16s("lsf_adaptive_mean"));
        let mid_lpc = case.i16("mid_lpc") as i8;
        let with_ind = case.i16("with_ind") != 0;
        wide += usize::from(st.sr_core == 16000);
        with_mid += usize::from(mid_lpc != 0 && st.rate_switching_reset == 0);
        forced += usize::from(case.out_i16("out_next_force_sf") != st.next_force_safety_net);

        let before = enc_state_dump::dump(&mut st);

        let (mut lsp_q, mut lsf_q, mut lspmid_q, mut lspq_ind) = (
            [0x5555i16; 16],
            [0x5555i16; 16],
            [0x5555i16; 16],
            [0x5555i16; 16],
        );
        let mut param_lpc = [0x5555i16; MODE2_PARAMETERS];
        let mut bits_param_lpc = [0x5555i16; MODE2_PARAMETERS];
        let (mut nbits_lpc, mut no_param_lpc) = (0x5555i16, 0x5555i16);
        lpc_quantization(
            &mut st,
            case.i16("core"),
            1,
            &case.i16s("lsp"),
            &case.i16s("lspmid"),
            &mut lsp_q,
            &mut lsf_q,
            &mut lspmid_q,
            with_ind.then_some(&mut lspq_ind[..]),
            case.i16("narrow") as i8,
            case.i16("coder_type"),
            mid_lpc,
            &mut param_lpc,
            &mut nbits_lpc,
            &mut bits_param_lpc,
            &mut no_param_lpc,
            case.i16("q_ener"),
        )
        .unwrap_or_else(|error| panic!("{error}: {}", case.line));

        for (name, got, want) in [
            ("lsf_q", &lsf_q[..], "lsf_q"),
            ("lsp_q", &lsp_q[..], "lsp_q"),
            ("lspmid_q", &lspmid_q[..], "lspmid_q"),
            ("lspq_ind", &lspq_ind[..], "lspq_ind"),
            ("param_lpc", &param_lpc[..], "param_lpc"),
            ("bits_param_lpc", &bits_param_lpc[..], "bits_param_lpc"),
            ("clip_var", &st.clip_var[..], "out_clip_var"),
            ("mem_ar", &st.mem_ar[..], "out_mem_ar"),
            ("mem_ma", &st.mem_ma[..], "out_mem_ma"),
        ] {
            panic_on(mismatch(case, name, &got.to_vec(), &case.out_i16s(want)));
        }
        for (name, got, want) in [
            ("nbits_lpc", nbits_lpc, "nbits_lpc"),
            ("no_param_lpc", no_param_lpc, "no_param_lpc"),
            (
                "next_force_sf",
                st.next_force_safety_net,
                "out_next_force_sf",
            ),
            ("streaklimit", st.streaklimit, "out_streaklimit"),
            ("pstreaklen", st.pstreaklen, "out_pstreaklen"),
            ("seed_acelp", st.seed_acelp, "out_seed_acelp"),
        ] {
            panic_on(mismatch(case, name, &got, &case.out_i16(want)));
        }
        check_list(case, &st);

        // Nothing else of the whole state moved.
        let after = enc_state_dump::dump(&mut st);
        for ((key, was), (_, now)) in before.iter().zip(&after) {
            assert!(
                was == now || CHANGED.iter().any(|field| key.starts_with(field)),
                "{key} changed: {}",
                case.line
            );
        }
    }
    assert!(
        wide > 1000 && with_mid > 1000 && forced > 100,
        "{wide} {with_mid} {forced}"
    );
}

#[test]
fn the_variable_rate_quantiser_is_refused_before_anything_is_touched() {
    let mut st = fresh();
    st.mem_ar[0] = 77;
    let (mut lsp_q, mut lsf_q, mut lspmid_q) = ([0i16; 16], [0i16; 16], [0i16; 16]);
    let (mut param_lpc, mut bits) = ([0i16; MODE2_PARAMETERS], [0i16; MODE2_PARAMETERS]);
    let (mut nbits_lpc, mut no_param_lpc) = (0i16, 0i16);
    let result = lpc_quantization(
        &mut st,
        2,
        0,
        &[0; 16],
        &[0; 16],
        &mut lsp_q,
        &mut lsf_q,
        &mut lspmid_q,
        None,
        0,
        3,
        0,
        &mut param_lpc,
        &mut nbits_lpc,
        &mut bits,
        &mut no_param_lpc,
        8,
    );
    assert!(
        matches!(result, Err(siphon_rtp_codec::CodecError::Unsupported(name)) if name.contains("qlpc_avq"))
    );
    assert_eq!(st.mem_ar[0], 77);
}

#[test]
fn midlsf_enc_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lpc_mode2_lpcq", "midlsf_enc", CASES) else {
        return;
    };
    let mut indices = [0usize; 32];
    for case in &cases {
        let mut idx = 0x5555;
        midlsf_enc(
            &case.i16s("qlsf0"),
            &case.i16s("qlsf1"),
            &case.i16s("lsf"),
            &mut idx,
            16,
            &case.i32s("bins"),
            case.i16("q_ener"),
            case.i16("narrow") as i8,
            case.i32("sr_core"),
            case.i16("coder_type"),
        );
        indices[idx as usize] += 1;
        panic_on(mismatch(case, "idx", &idx, &case.out_i16("idx")));
    }
    assert!(
        indices.iter().filter(|&&count| count > 0).count() > 8,
        "{indices:?}"
    );
}

#[test]
fn lsf_msvq_ma_encprm_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lpc_mode2_lpcq", "lsf_msvq_ma_encprm", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = fresh();
        let nbits = lsf_msvq_ma_encprm(
            &mut st,
            &case.i16s("param"),
            case.i16("core"),
            case.i16("acelp_mode"),
            case.i16("mid_lpc"),
            &case.i16s("bits"),
            case.i16("no_indices"),
        );
        panic_on(mismatch(case, "nbits", &nbits, &case.out_i16("nbits")));
        check_list(case, &st);
    }
}

#[test]
fn lsf_bctcvq_encprm_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lpc_mode2_lpcq", "lsf_bctcvq_encprm", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = fresh();
        let nbits = lsf_bctcvq_encprm(
            &mut st,
            &case.i16s("param"),
            &case.i16s("bits"),
            case.i16("no_indices"),
        );
        panic_on(mismatch(case, "nbits", &nbits, &case.out_i16("nbits")));
        check_list(case, &st);
    }
}

#[test]
fn enc_lsf_tcxlpc_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lpc_mode2_lpcq", "enc_lsf_tcxlpc", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = fresh();
        let indices = case.i16s("indices");
        let mut cursor: &[i16] = &indices;
        let nbits = enc_lsf_tcxlpc(&mut cursor, &mut st);
        panic_on(mismatch(case, "nbits", &nbits, &case.out_i16("nbits")));
        panic_on(mismatch(
            case,
            "consumed",
            &(indices.len() - cursor.len()),
            &(case.out_i16("consumed") as usize),
        ));
        check_list(case, &st);
    }
}
