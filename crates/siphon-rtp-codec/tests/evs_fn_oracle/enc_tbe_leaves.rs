//! The functions of `swb_tbe_enc_fx.c` the captured calls (`enc_tbe.rs`) do not reach on every
//! branch, `tfaCalcEnv_fx`, and the LSP search of `lsf_tools_fx.c`, against `fn_enc_tbe_leaves`:
//! inputs drawn from the domain the encoder produces plus the corners the conformance inputs never
//! reach (saturating energies, zero gains, tight LSPs, unstable LPCs).

use siphon_rtp_codec::evs::com::bitstream::reset_indices_enc;
use siphon_rtp_codec::evs::com::lsf_tools::{
    calc_weight, lpc2lsp, lsp_weights, polynomial_eval, root_search,
};
use siphon_rtp_codec::evs::enc::state::EncoderState;
use siphon_rtp_codec::evs::enc::swb_tbe_enc::gain::{
    estimate_shb_frame_gain, estimate_shb_gain_shape, pow_off_pk, SHB_OVERLAP_LEN,
};
use siphon_rtp_codec::evs::enc::swb_tbe_enc::memory::{
    find_max_mem_enc, find_max_mem_wb_enc, rescale_gen_shb_mem_enc, rescale_gen_wb_mem_enc,
};
use siphon_rtp_codec::evs::enc::swb_tbe_enc::quant_gain::{
    closest_centroid, closest_centroid_lc, determine_gain_weights, quant_shb_ener_sf,
    quant_shb_res_gshape, quantize_shb_framegain, quantize_shb_subgains, return_m_least_gain_frame,
    singlevectortest_gain,
};
use siphon_rtp_codec::evs::enc::swb_tbe_enc::quant_lsf::{gain_fr_smooth_en, quant_bwe_lsf};
use siphon_rtp_codec::evs::enc::swb_tbe_enc::tbe_write_bitstream;
use siphon_rtp_codec::evs::enc::tfa_enc::tfa_calc_env;
use siphon_rtp_codec::evs::rom::{SUBWIN_SHB_FX, SUBWIN_WB_FX, WINDOW_SHB_FX, WINDOW_WB_FX};

use crate::common::{corpus, mismatch, Case};

const MODULE: &str = "enc_tbe_leaves";

fn check<T: PartialEq + std::fmt::Debug>(case: &Case, name: &str, rust: T, reference: T) {
    if let Some(message) = mismatch(case, name, &rust, &reference) {
        panic!("{message}");
    }
}

fn each(function: &str, mut body: impl FnMut(&Case)) -> usize {
    let Some(cases) = corpus(MODULE, function) else {
        return 0;
    };
    for case in &cases {
        body(case);
    }
    cases.len()
}

fn fresh(case: &Case) -> Box<EncoderState> {
    let mut st = Box::new(EncoderState::zeroed());
    reset_indices_enc(&mut st);
    if case.inputs.contains_key("codec_mode") {
        st.codec_mode = case.i16("codec_mode");
    }
    st
}

/// The list of indices as the oracle prints it: the occupied slots and the counters.
fn check_list(case: &Case, st: &EncoderState) {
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
    check(case, "slots", slots, case.outputs["slot"].clone());
    check(case, "values", values, case.outputs["value"].clone());
    check(case, "bits", bits, case.outputs["bits"].clone());
    check(case, "next_ind", st.next_ind, case.out_i16("next"));
    check(case, "last_ind", st.last_ind, case.out_i16("last"));
    check(case, "nb_bits_tot", st.nb_bits_tot, case.out_i16("total"));
}

#[test]
fn closest_centroid_matches_the_reference() {
    each("closest_centroid", |case| {
        let index = closest_centroid(
            &case.i16s("data"),
            &case.i16s("weights"),
            &case.i16s("quantizer"),
            case.i16("centroids"),
            case.i16("length"),
        );
        check(case, "idx", index, case.out_i16("idx"));
    });
}

#[test]
fn closest_centroid_lc_matches_the_reference() {
    each("closest_centroid_lc", |case| {
        let index = closest_centroid_lc(
            &case.i16s("data"),
            &case.i16s("quantizer"),
            case.i16("centroids"),
        );
        check(case, "idx", index, case.out_i16("idx"));
    });
}

#[test]
fn determine_gain_weights_matches_the_reference() {
    each("determine_gain_weights", |case| {
        let mut weights = [0i16; 4];
        determine_gain_weights(&case.i32s("gain"), &mut weights, case.i16("dims"));
        let dims = case.i16("dims") as usize;
        check(
            case,
            "weights",
            weights[..dims].to_vec(),
            case.out_i16s("weights"),
        );
    });
}

#[test]
fn return_m_least_gain_frame_matches_the_reference() {
    each("return_m_least", |case| {
        let mut least = [-1i16; 4];
        return_m_least_gain_frame(
            case.i32("inp"),
            &case.i32s("codebook"),
            case.i16("num_grp"),
            4,
            &mut least,
        );
        check(case, "least", least.to_vec(), case.out_i16s("least"));
    });
}

#[test]
fn singlevectortest_gain_matches_the_reference() {
    each("singlevectortest_gain", |case| {
        let mut index = -1i16;
        let mut recon = [0x5a5a_5a5ai32];
        singlevectortest_gain(
            &[case.i32("inp")],
            1,
            case.i16("num_grp"),
            &mut index,
            &mut recon,
            &case.i32s("codebook"),
        );
        check(case, "index", index, case.out_i16("index"));
        check(case, "recon", recon[0], case.out_i32("recon"));
    });
}

#[test]
fn quantize_shb_subgains_matches_the_reference() {
    let count = each("quantize_subgains", |case| {
        let mut st = fresh(case);
        let mut subgains = [0x5a5ai16; 16];
        subgains[..4].copy_from_slice(&case.i16s("subgains"));
        quantize_shb_subgains(&mut st, &mut subgains, case.i16("extl"));
        check(
            case,
            "subgains",
            subgains.to_vec(),
            case.out_i16s("subgains"),
        );
        if case.i16("extl") != 5 {
            check(case, "idx", st.idx_sub_gains, case.out_i16("idx"));
        }
        check_list(case, &st);
    });
    assert!(count == 0 || count > 500);
}

#[test]
fn quantize_shb_framegain_matches_the_reference() {
    each("quantize_framegain", |case| {
        let mut st = fresh(case);
        st.rf_mode = case.i16("rf_mode");
        st.rf_frame_type = case.i16("rf_frame_type");
        let mut gain = case.i32("gain");
        let mut rf_ind = 0x5a5a;
        quantize_shb_framegain(
            &mut st,
            &mut gain,
            case.i16("extl"),
            case.i32("extl_brate"),
            &mut rf_ind,
        );
        check(case, "gain", gain, case.out_i32("gain"));
        check(case, "rf_ind", rf_ind, case.out_i16("rf_ind"));
        check(
            case,
            "g_frame_wb",
            st.g_frame_wb,
            case.out_i16("g_frame_wb"),
        );
        check(
            case,
            "idx_frame_gain",
            st.idx_frame_gain,
            case.out_i16("idx_frame_gain"),
        );
        check_list(case, &st);
    });
}

#[test]
fn quant_shb_ener_sf_matches_the_reference() {
    each("quant_ener_sf", |case| {
        let mut st = fresh(case);
        let mut energy = case.i32("ener");
        quant_shb_ener_sf(&mut st, &mut energy, case.i16("q_ener"));
        check(case, "ener", energy, case.out_i32("ener"));
        check(case, "idx", st.idx_shb_fr_gain, case.out_i16("idx"));
        check_list(case, &st);
    });
}

#[test]
fn quant_shb_res_gshape_matches_the_reference() {
    each("quant_res_gshape", |case| {
        let mut st = fresh(case);
        let mut shapes = case.i16s("shapes");
        quant_shb_res_gshape(&mut st, &mut shapes);
        check(case, "shapes", shapes, case.out_i16s("shapes"));
        check(case, "idx", st.idx_res_gs.to_vec(), case.out_i16s("idx"));
        check_list(case, &st);
    });
}

#[test]
fn quant_bwe_lsf_matches_the_reference() {
    each("quant_bwe_lsf", |case| {
        let mut st = fresh(case);
        let mut quantised = [0i16; 10];
        quant_bwe_lsf(&mut st, &case.i16s("lsf"), &mut quantised);
        check(case, "q", quantised.to_vec(), case.out_i16s("q"));
        check(
            case,
            "lsf_idx",
            st.lsf_idx.to_vec(),
            case.out_i16s("lsf_idx"),
        );
        check(case, "m_idx", st.m_idx, case.out_i16("m_idx"));
        check(case, "grid_idx", st.grid_idx, case.out_i16("grid_idx"));
        check_list(case, &st);
    });
}

#[test]
fn estimate_shb_gain_shape_matches_the_reference() {
    each("estimate_gain_shape", |case| {
        let wb = case.i16("wb") != 0;
        let mut subgain = [0x5a5ai16; 16];
        let mut saturated = 0i16;
        if wb {
            estimate_shb_gain_shape(
                SHB_OVERLAP_LEN / 2,
                &case.i16s("ori"),
                case.i16("q_ori"),
                &case.i16s("syn"),
                case.i16("q_syn"),
                &mut subgain,
                &SUBWIN_WB_FX,
                None,
            );
        } else {
            estimate_shb_gain_shape(
                SHB_OVERLAP_LEN,
                &case.i16s("ori"),
                case.i16("q_ori"),
                &case.i16s("syn"),
                case.i16("q_syn"),
                &mut subgain,
                &SUBWIN_SHB_FX,
                Some(&mut saturated),
            );
        }
        check(
            case,
            "subgain",
            subgain[..4].to_vec(),
            case.out_i16s("subgain"),
        );
        check(case, "sat", saturated, case.out_i16("sat"));
    });
}

#[test]
fn estimate_shb_frame_gain_matches_the_reference() {
    each("estimate_frame_gain", |case| {
        let wb = case.i16("wb") != 0;
        let mut gain = 0x5a5a_5a5a;
        let (length, window, subwindow): (i16, &[i16], &[i16]) = if wb {
            (SHB_OVERLAP_LEN / 2, &WINDOW_WB_FX, &SUBWIN_WB_FX)
        } else {
            (SHB_OVERLAP_LEN, &WINDOW_SHB_FX, &SUBWIN_SHB_FX)
        };
        estimate_shb_frame_gain(
            length,
            &case.i16s("ori"),
            case.i16("q_ori"),
            &case.i16s("syn"),
            case.i16("q_syn"),
            &case.i16s("subgain"),
            &mut gain,
            window,
            subwindow,
            if wb { 0 } else { case.i16("sat") },
        );
        check(case, "gain", gain, case.out_i32("gain"));
    });
}

#[test]
fn pow_off_pk_matches_the_reference() {
    each("pow_off_pk", |case| {
        let value = pow_off_pk(&case.i16s("a"), case.i16("len"), case.i16("step"));
        check(case, "r", value, case.out_i32("r"));
    });
}

fn load_memories(case: &Case, st: &mut EncoderState) {
    st.old_bwe_exc_extended
        .copy_from_slice(&case.i16s("old_bwe_exc_extended"));
    st.mem_gen_sh_bexc_filt_down_shb
        .copy_from_slice(&case.i16s("down_shb"));
    st.mem_gen_sh_bexc_filt_down_wb2
        .copy_from_slice(&case.i16s("down_wb2"));
    st.mem_gen_sh_bexc_filt_down_wb3
        .copy_from_slice(&case.i16s("down_wb3"));
    st.state_lpc_syn
        .copy_from_slice(&case.i16s("state_lpc_syn"));
    st.state_syn_shbexc
        .copy_from_slice(&case.i16s("state_syn_shbexc"));
    st.mem_stp_swb.copy_from_slice(&case.i16s("mem_stp_swb"));
    st.fb_state_lpc_syn
        .copy_from_slice(&case.i16s("fb_state_lpc_syn"));
    st.tbe_demph = case.i16("tbe_demph");
    st.tbe_premph = case.i16("tbe_premph");
    st.fb_tbe_demph = case.i16("fb_tbe_demph");
    st.mem_csfilt.copy_from_slice(&case.i32s("mem_csfilt"));
    st.total_brate = case.i32("total_brate");
    st.extl = case.i16("extl");
}

#[test]
fn find_max_mem_matches_the_reference() {
    each("find_max_mem", |case| {
        let mut st = fresh(case);
        load_memories(case, &mut st);
        let (mut n_mem, mut n_mem2) = (0x5a5ai16, 0i16);
        if case.i16("wb") != 0 {
            find_max_mem_wb_enc(&st, &mut n_mem);
        } else {
            find_max_mem_enc(&st, &mut n_mem, &mut n_mem2);
        }
        check(case, "n_mem", n_mem, case.out_i16("n_mem"));
        check(case, "n_mem2", n_mem2, case.out_i16("n_mem2"));
    });
}

#[test]
fn rescale_gen_mem_matches_the_reference() {
    each("rescale_mem", |case| {
        let mut st = fresh(case);
        load_memories(case, &mut st);
        if case.i16("wb") != 0 {
            rescale_gen_wb_mem_enc(&mut st, case.i16("sf"));
        } else {
            rescale_gen_shb_mem_enc(&mut st, case.i16("sf"));
        }
        check(
            case,
            "old_bwe_exc_extended",
            st.old_bwe_exc_extended.to_vec(),
            case.out_i16s("old_bwe_exc_extended"),
        );
        check(
            case,
            "down_shb",
            st.mem_gen_sh_bexc_filt_down_shb.to_vec(),
            case.out_i16s("down_shb"),
        );
        check(
            case,
            "down_wb2",
            st.mem_gen_sh_bexc_filt_down_wb2.to_vec(),
            case.out_i16s("down_wb2"),
        );
        check(
            case,
            "down_wb3",
            st.mem_gen_sh_bexc_filt_down_wb3.to_vec(),
            case.out_i16s("down_wb3"),
        );
        check(
            case,
            "state_lpc_syn",
            st.state_lpc_syn.to_vec(),
            case.out_i16s("state_lpc_syn"),
        );
        check(
            case,
            "state_syn_shbexc",
            st.state_syn_shbexc.to_vec(),
            case.out_i16s("state_syn_shbexc"),
        );
        check(
            case,
            "mem_stp_swb",
            st.mem_stp_swb.to_vec(),
            case.out_i16s("mem_stp_swb"),
        );
        check(case, "tbe_demph", st.tbe_demph, case.out_i16("tbe_demph"));
        check(
            case,
            "tbe_premph",
            st.tbe_premph,
            case.out_i16("tbe_premph"),
        );
        check(
            case,
            "mem_csfilt",
            st.mem_csfilt.to_vec(),
            case.out_i32s("mem_csfilt"),
        );
    });
}

#[test]
fn gain_fr_smooth_en_matches_the_reference() {
    let mut attenuated = 0usize;
    let mut smoothed = 0usize;
    each("gain_fr_smooth", |case| {
        let mut st = fresh(case);
        st.last_extl = case.i16("last_extl");
        st.prev_fr_gain_atten = case.i16("prev_atten");
        st.total_brate = case.i32("total_brate");
        st.lsp_shb_slow_interpl.copy_from_slice(&case.i16s("slow"));
        st.lsp_shb_fast_interpl.copy_from_slice(&case.i16s("fast"));
        st.lsp_shb_spacing.copy_from_slice(&case.i16s("spacing"));
        st.shb_inv_filt_mem.copy_from_slice(&case.i16s("inv_mem"));
        let mut frame = case.i16s("frame");
        frame.splice(0..0, [0i16; 4]);
        let (mut ma, mut attenuate, mut smooth) = (0x5a5a, 0x5a5a, 0x5a5a);
        gain_fr_smooth_en(
            &mut st,
            &mut frame,
            4,
            &case.i16s("lpc"),
            &case.i16s("lsp"),
            &mut ma,
            &mut attenuate,
            &mut smooth,
        );
        check(case, "frame", frame[4..].to_vec(), case.out_i16s("frame"));
        check(case, "ma", ma, case.out_i16("ma"));
        check(case, "attenuate", attenuate, case.out_i16("attenuate"));
        check(case, "smooth", smooth, case.out_i16("smooth"));
        check(
            case,
            "slow",
            st.lsp_shb_slow_interpl.to_vec(),
            case.out_i16s("slow"),
        );
        check(
            case,
            "fast",
            st.lsp_shb_fast_interpl.to_vec(),
            case.out_i16s("fast"),
        );
        check(
            case,
            "spacing",
            st.lsp_shb_spacing.to_vec(),
            case.out_i16s("spacing"),
        );
        check(
            case,
            "inv_mem",
            st.shb_inv_filt_mem.to_vec(),
            case.out_i16s("inv_mem"),
        );
        check(
            case,
            "prev_atten",
            st.prev_fr_gain_atten,
            case.out_i16("prev_atten"),
        );
        attenuated += usize::from(attenuate == 1);
        smoothed += usize::from(smooth == 1);
    });
    assert!(
        attenuated == 0 || (attenuated > 50 && smoothed > 10),
        "{attenuated} {smoothed}"
    );
}

#[test]
fn tbe_write_bitstream_matches_the_reference() {
    each("write_bitstream", |case| {
        let mut st = fresh(case);
        st.total_brate = case.i32("total_brate");
        st.rf_mode = case.i16("rf_mode");
        st.bwidth = case.i16("bwidth");
        st.lsf_wb = case.i16("lsf_wb");
        st.g_frame_wb = case.i16("g_frame_wb");
        st.lsf_idx.copy_from_slice(&case.i16s("lsf_idx"));
        st.m_idx = case.i16("m_idx");
        st.grid_idx = case.i16("grid_idx");
        st.idx_sub_gains = case.i16("sub_gains");
        st.idx_frame_gain = case.i16("frame_gain");
        st.idx_shb_fr_gain = case.i16("shb_fr_gain");
        st.idx_res_gs.copy_from_slice(&case.i16s("res_gs"));
        st.idx_mix_fac = case.i16("mix_fac");
        st.tec_tfa = case.i16("tec_tfa");
        st.tec_flag = case.i16("tec_flag");
        st.tfa_flag = case.i16("tfa_flag");
        st.idx_gain = case.i16("idx_gain");
        tbe_write_bitstream(&mut st);
        check_list(case, &st);
    });
}

#[test]
fn tfa_calc_env_matches_the_reference() {
    each("tfa_calc_env", |case| {
        let mut enr = [0x5a5a_5a5ai32; 16];
        tfa_calc_env(&case.i16s("speech"), &mut enr);
        check(case, "enr", enr.to_vec(), case.out_i32s("enr"));
    });
}

#[test]
fn lpc2lsp_matches_the_reference() {
    let mut found = 0usize;
    let mut lost = 0usize;
    each("lpc2lsp", |case| {
        let order = case.i16("order");
        let mut freq = [0x5a5ai16; 10];
        let flag = lpc2lsp(&case.i32s("a"), &mut freq, &case.i16s("old"), order);
        check(case, "flag", flag, case.out_i16("flag"));
        check(
            case,
            "freq",
            freq[..order as usize].to_vec(),
            case.out_i16s("freq"),
        );
        found += usize::from(flag == 1);
        lost += usize::from(flag == 0);
    });
    assert!(found == 0 || (found > 500 && lost > 50), "{found} {lost}");
}

#[test]
fn lsp_weights_matches_the_reference() {
    each("lsp_weights", |case| {
        let order = case.i16("order");
        let mut w = [0i16; 10];
        let mut q_out = 0;
        lsp_weights(&case.i16s("lsp"), &mut w, order, &mut q_out);
        check(case, "w", w[..order as usize].to_vec(), case.out_i16s("w"));
        check(case, "q_out", q_out, case.out_i16("q_out"));
    });
}

#[test]
fn calc_weight_matches_the_reference() {
    each("calc_weight", |case| {
        let mut n1 = 0;
        let value = calc_weight(case.i16("d1"), case.i16("d2"), &mut n1);
        check(case, "r", value, case.out_i32("r"));
        check(case, "n1", n1, case.out_i16("n1"));
    });
}

#[test]
fn polynomial_eval_matches_the_reference() {
    each("polynomial_eval", |case| {
        let value = polynomial_eval(case.i16("f"), &case.i32s("coef"), case.i16("order"));
        check(case, "r", value, case.out_i32("r"));
    });
}

#[test]
fn root_search_matches_the_reference() {
    each("root_search", |case| {
        let mut v_low = case.i32("v_low");
        let root = root_search(
            case.i16("low"),
            case.i16("high"),
            &mut v_low,
            &case.i32s("coef"),
            case.i16("order"),
        );
        check(case, "r", root, case.out_i16("r"));
        check(case, "v_low", v_low, case.out_i32("v_low"));
    });
}
