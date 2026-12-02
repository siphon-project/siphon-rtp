//! TS 26.442 `lib_enc/swb_tbe_enc_fx.c`: the quantisers of the SHB gains (`QuantizeSHBsubgains_fx`,
//! `QuantizeSHBframegain_fx`, `Quant_shb_ener_sf_fx`, `Quant_shb_res_gshape_fx`) and the vector
//! search helpers behind them.
//!
//! `Overflow` and `Carry`: nothing in these functions reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::basop::{l_extract_lc, madd_32_16, mult_32_16, mult_32_32};
use crate::evs::cnst::{
    NUM_BITS_SHB_FrameGain, IND_SHB_ENER_SF, IND_SHB_FRAMEGAIN, IND_SHB_RES_GS1, IND_SHB_SUBGAIN,
    MODE2, NB_SUBFR16K, NUM_BITS_SHB_ENER_SF, NUM_BITS_SHB_FRAMEGAIN,
    NUM_BITS_SHB_FRAMEGAIN_LBR_WB, NUM_BITS_SHB_RES_GS, NUM_BITS_SHB_SUBGAINS, NUM_SHB_SUBFR,
    NUM_SHB_SUBGAINS, SHB_GAIN_QDELTA_FX_15, SHB_GAIN_QDELTA_FX_16, SHB_GAIN_QLOW_FX_16, WB_TBE,
    WB_TBE_0K35,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::math_op::pow2;
use crate::evs::com::tools::{copy32, sum32, usquant, vquant};
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{
    HBCB_SUBGAIN5BIT_FX, SHBCB_FRAMEGAIN16_FX, SHBCB_FRAMEGAIN64_FX, SHBCB_SUBGAIN5BIT_12_FX,
};
use crate::itu::basic_ops::{
    add, div_s, extract_l, l_abs, l_add, l_deposit_h, l_mac, l_mult, l_shl, l_shr, l_sub, norm_l,
    norm_s, round_word, shl, sub,
};
use crate::itu::oper_32b::mpy_32_16;
use crate::itu::stl2009::l_mac0;

const MAX_32: i32 = i32::MAX;

/// `RF_NELP` = `ACELP_MODE_MAX + 3`.
const RF_NELP: i16 = 4 + 3;

/// `closest_centroid_fx`: the index of the centroid of `quantizer` (`centroids` vectors of `length`
/// values) nearest to `data` under the weights `weights` (the first on a tie).
#[must_use]
pub fn closest_centroid(
    data: &[i16],
    weights: &[i16],
    quantizer: &[i16],
    centroids: i16,
    length: i16,
) -> i16 {
    let mut index: i16 = 0;
    let mut best_werr = l_add(MAX_32, 0);
    for i in 0..centroids {
        let mut werr: i32 = 0;
        let offset = (i32::from(i) * i32::from(length)) as usize;
        for j in 0..length as usize {
            let tmp = sub(data[j], quantizer[offset + j]);
            let l_tmp = l_mult(tmp, tmp);
            werr = madd_32_16(werr, l_tmp, weights[j]);
        }
        if l_sub(werr, best_werr) < 0 {
            index = i;
        }
        best_werr = best_werr.min(werr);
    }
    index
}

/// `closest_centroid_lc_fx`: [`closest_centroid`] for the four-dimensional gain shape without
/// weights.
#[must_use]
pub fn closest_centroid_lc(data: &[i16], quantizer: &[i16], centroids: i16) -> i16 {
    let mut index: i16 = 0;
    let mut best_werr = MAX_32;
    for i in 0..centroids {
        // gain shape dimension 4
        let at = shl(i, 2) as usize;
        let mut tmp = sub(data[0], quantizer[at]);
        let mut werr = l_mult(tmp, tmp);
        for k in 1..4 {
            tmp = sub(data[k], quantizer[at + k]);
            werr = l_mac(werr, tmp, tmp);
        }
        if l_sub(werr, best_werr) < 0 {
            index = i;
        }
        best_werr = best_werr.min(werr);
    }
    index
}

/// `Quant_shb_ener_sf_fx`: quantise the SHB sub-frame energy `shb_ener_sf_q31` (Q`q_ener`) on a
/// 6-bit uniform log scale; the quantised value replaces it.
pub fn quant_shb_ener_sf(st: &mut EncoderState, shb_ener_sf_q31: &mut i32, q_ener: i16) {
    let mut temp_shb_ener_sf: i16 = 0;
    // shb_ener_sf[0] = log10(0.003125 * shb_ener_sf[0:319])
    let sum = *shb_ener_sf_q31; // Q_ener = 2 * Q_shb + 1
    let mut exp = norm_l(sum);
    let mut frac = log2_norm_lc(l_shl(sum, exp));
    exp = sub(30, add(exp, q_ener));
    let l_tmp1 = mpy_32_16(exp, frac, 617); // 2466 = log10(2) in Q11, so Q12
    let tmp = round_word(l_shl(l_tmp1, 30 - 14)); // Q12
    let idx_sub_ener = usquant(
        tmp,
        &mut temp_shb_ener_sf,
        0,
        86,
        shl(1, NUM_BITS_SHB_ENER_SF),
    ); // 86 = 0.042 in Q11
       // shb_ener_sf[0] = pow(10.0, temp_shb_ener_sf) = pow(2, 3.321928 * temp_shb_ener_sf)
    let mut l_tmp = l_mult(temp_shb_ener_sf, 27213); // 3.321928 in Q13 -> Q26
    l_tmp = l_shl(l_tmp, -10); // Q26 to Q16
    (exp, frac) = l_extract_lc(l_tmp);
    l_tmp = pow2(14, frac);
    *shb_ener_sf_q31 = l_shl(l_tmp, exp - 14 + q_ener); // in Q_ener
    st.idx_shb_fr_gain = idx_sub_ener;
    if sub(st.codec_mode, MODE2) != 0 {
        push_indice(
            st,
            IND_SHB_ENER_SF,
            idx_sub_ener as u16,
            NUM_BITS_SHB_ENER_SF,
        );
    }
}

/// `Quant_shb_res_gshape_fx`: quantise the five residual-domain gain shapes (Q14) on a 3-bit
/// uniform scale; the quantised values replace them.
pub fn quant_shb_res_gshape(st: &mut EncoderState, shb_res_gshape: &mut [i16]) {
    for i in 0..NB_SUBFR16K as usize {
        let mut quantised: i16 = 0;
        let idx_sub_gain = usquant(
            shb_res_gshape[i],
            &mut quantised,
            2048, // 0.125 in Q14
            1024, // 0.125 in Q13
            shl(1, NUM_BITS_SHB_RES_GS),
        );
        shb_res_gshape[i] = quantised;
        st.idx_res_gs[i] = idx_sub_gain;
        if sub(st.codec_mode, MODE2) != 0 {
            push_indice(
                st,
                IND_SHB_RES_GS1 + i as i16,
                idx_sub_gain as u16,
                NUM_BITS_SHB_RES_GS,
            );
        }
    }
}

/// `QuantizeSHBsubgains_fx`: quantise the SHB temporal gains `subgains` (Q15; the first
/// `NUM_SHB_SUBGAINS`, or four plus four scratch for WB TBE) by a vector quantiser and expand them
/// to the 16 (WB: 8) sub-frame gains.
pub fn quantize_shb_subgains(st: &mut EncoderState, subgains: &mut [i16], extl: i16) {
    if sub(extl, WB_TBE) == 0 {
        let quarter = (NUM_SHB_SUBFR / 4) as usize;
        for i in 0..quarter {
            if subgains[i] == 0 {
                subgains[i + quarter] = -18432; // -72 in Q8
            } else {
                let mut l_tmp = l_deposit_h(subgains[i]); // Q31
                let mut exp = norm_l(l_tmp);
                let frac = log2_norm_lc(l_shl(l_tmp, exp));
                exp = sub(-1, exp);
                l_tmp = mpy_32_16(exp, frac, 24660); // 20.0 * log10(2) in Q12, Q13
                subgains[i + quarter] = round_word(l_shl(l_tmp, 11)); // Q8
            }
        }
        let idx_sub_gain = closest_centroid_lc(
            &subgains[quarter..],
            &HBCB_SUBGAIN5BIT_FX,
            1 << NUM_BITS_SHB_SUBGAINS,
        );
        let at = idx_sub_gain as usize * quarter;
        subgains[..quarter].copy_from_slice(&HBCB_SUBGAIN5BIT_FX[at..at + quarter]);
        push_indice(
            st,
            IND_SHB_SUBGAIN,
            idx_sub_gain as u16,
            NUM_BITS_SHB_SUBGAINS,
        );
        for i in 0..quarter {
            let mut l_tmp = l_mult(subgains[i], 21771); // 0.166096 in Q17 -> Q26
            l_tmp = l_shr(l_tmp, 10); // Q26 to Q16
            let (exp, frac) = l_extract_lc(l_tmp);
            // 14 as the exponent so that 16384 < Pow2() <= 32767
            subgains[i] = extract_l(pow2(14, frac));
            subgains[i] = shl(subgains[i], exp.wrapping_add(1)); // Q15
        }
        for i in (0..(NUM_SHB_SUBFR / 2) as usize).rev() {
            subgains[i] = subgains[i / 2];
        }
    } else {
        for i in 0..NUM_SHB_SUBGAINS as usize {
            if subgains[i] == 0 {
                subgains[i] = -12288; // -3 in Q12
            } else {
                let mut l_tmp = l_deposit_h(subgains[i]); // Q31
                let mut exp = norm_l(l_tmp);
                let frac = log2_norm_lc(l_shl(l_tmp, exp));
                exp = sub(-1, exp);
                l_tmp = mpy_32_16(exp, frac, 9864); // log10(2) in Q15, Q16
                subgains[i] = round_word(l_shl(l_tmp, 12)); // Q12
            }
        }
        let idx_sub_gain = vquant(
            subgains,
            None,
            &SHBCB_SUBGAIN5BIT_12_FX,
            NUM_SHB_SUBGAINS,
            1 << NUM_BITS_SHB_SUBGAINS,
        );
        for i in 0..NUM_SHB_SUBGAINS as usize {
            let mut l_tmp = l_mult(subgains[i], 27213); // 3.321928 in Q13 -> Q26
            l_tmp = l_shr(l_tmp, 10); // Q26 to Q16
            let (exp, frac) = l_extract_lc(l_tmp);
            // 14 as the exponent so that 16384 < Pow2() <= 32767
            subgains[i] = extract_l(pow2(14, frac));
            subgains[i] = shl(subgains[i], exp.wrapping_add(1)); // Q15
        }
        for i in (0..NUM_SHB_SUBFR as usize).rev() {
            subgains[i] = subgains[i * NUM_SHB_SUBGAINS as usize / NUM_SHB_SUBFR as usize];
        }
        st.idx_sub_gains = idx_sub_gain;
        if sub(st.codec_mode, MODE2) != 0 {
            push_indice(
                st,
                IND_SHB_SUBGAIN,
                idx_sub_gain as u16,
                NUM_BITS_SHB_SUBGAINS,
            );
        }
    }
}

/// `determine_gain_weights_fx`: the quantisation weights `|gain|^-0.9` of `dims` gains (Q18) as
/// `weights` (Q12; Q6 for a tiny gain).
pub fn determine_gain_weights(gain: &[i32], weights: &mut [i16], dims: i16) {
    for j in 0..dims as usize {
        if l_sub(gain[j], 8) > 0 {
            // weights[j] = pow(fabs(gain[j]), -0.9) = pow(2, -0.9 * log2(gain[j]))
            let exp1 = norm_l(gain[j]);
            let frac = log2_norm_lc(l_shl(gain[j], exp1));
            let exp = 30 - exp1 - 18;
            let l_tmp = mpy_32_16(exp, frac, -29491); // Q16
            let (exp, frac) = l_extract_lc(l_tmp);
            let tmp = extract_l(pow2(14, frac)); // Q14
            let mut exp2 = sub(exp, 8);
            if sub(exp1, 21) <= 0 {
                exp2 = sub(exp, 2);
            }
            weights[j] = shl(tmp, exp2); // Q12
        } else {
            weights[j] = 32076; // 501.187233628 in Q6
        }
    }
}

/// `return_M_Least_fx_GainFrame`: the indices `least[0..inter_num]` of the `inter_num` codebook
/// entries nearest to the gain `inp` (Q18), nearest first.
pub fn return_m_least_gain_frame(
    inp: i32,
    codebook: &[i32],
    num_grp: i16,
    inter_num: i16,
    least: &mut [i16],
) {
    let mut distance = [0i32; 1024];
    let mut diff = [0i32; 1024];
    let num = num_grp as usize;

    let mut mindist = l_add(MAX_32, 0);
    diff[0] = l_sub(inp, codebook[0]);
    let mut max_diff = l_abs(diff[0]);
    for i in 1..num {
        diff[i] = l_sub(inp, codebook[i]);
        max_diff = max_diff.max(l_abs(diff[i]));
    }
    let mut n: i16 = 31;
    if max_diff != 0 {
        n = norm_l(max_diff);
    }
    for value in &mut diff[..num] {
        *value = l_shl(*value, n);
    }
    for i in 0..num {
        distance[i] = mult_32_32(diff[i], diff[i]);
        if l_sub(distance[i], mindist) < 0 {
            least[0] = i as i16;
        }
        mindist = mindist.min(distance[i]);
    }
    distance[least[0] as usize] = MAX_32;
    for k in 1..inter_num as usize {
        mindist = l_add(MAX_32, 0);
        for i in 0..num {
            if l_sub(distance[i], mindist) < 0 {
                least[k] = i as i16;
            }
            mindist = mindist.min(distance[i]);
        }
        distance[least[k] as usize] = MAX_32;
    }
}

/// `singlevectortest_gain_fx`: quantise the gain vector `inp` (`dimen` values, Q18) against
/// `codebook`: the nearest four entries are searched for the first whose mean does not exceed
/// 1.1 times the input's. Writes the index and the reconstruction (Q18).
pub fn singlevectortest_gain(
    inp: &[i32],
    dimen: i16,
    cb_size: i16,
    index: &mut i16,
    recon: &mut [i32],
    codebook: &[i32],
) {
    let mut least = [0i16; 4];
    let inter_num: i16 = 4;
    return_m_least_gain_frame(inp[0], codebook, cb_size, inter_num, &mut least);
    let mean_u = sum32(inp, dimen); // Q18
    let dim = dimen as usize;
    copy32(&codebook[dim * least[0] as usize..], recon, dimen);
    let l_tmp = l_shl(mult_32_16(mean_u, 18022), 1); // Q18
    *index = least[0];
    let mut flag = false;
    for &candidate in &least[..inter_num as usize] {
        if !flag {
            let mean_q = sum32(&codebook[dim * candidate as usize..], dimen); // Q18
            if l_sub(mean_q, l_tmp) <= 0 {
                flag = true;
                copy32(&codebook[dim * candidate as usize..], recon, dimen);
                *index = candidate;
            }
        }
    }
}

/// `QuantizeSHBframegain_fx`: quantise the SHB frame gain `gain_frame` (Q18; the quantised value
/// replaces it) and push its index. WB TBE uses a 4 (0.35 kbit/s) or 5 bit codebook, the others a
/// 5 bit uniform log scale. `rf_gain_frame_ind` receives the index (the 2 bit class for the
/// channel-aware RF frames other than NELP).
pub fn quantize_shb_framegain(
    st: &mut EncoderState,
    gain_frame: &mut i32,
    extl: i16,
    extl_brate: i32,
    rf_gain_frame_ind: &mut i16,
) {
    let mut idx_frame_gain: i16;
    let mut q_gain_frame: i32;

    if sub(extl, WB_TBE) == 0 {
        let mut unit_weights1: i16 = 1;
        determine_gain_weights(
            std::slice::from_ref(gain_frame),
            std::slice::from_mut(&mut unit_weights1),
            1,
        );
        idx_frame_gain = 0;
        q_gain_frame = 0;
        if extl_brate == i32::from(WB_TBE_0K35) {
            singlevectortest_gain(
                std::slice::from_ref(gain_frame),
                1,
                1 << NUM_BITS_SHB_FRAMEGAIN_LBR_WB,
                &mut idx_frame_gain,
                std::slice::from_mut(&mut q_gain_frame),
                &SHBCB_FRAMEGAIN16_FX,
            );
            if l_sub(q_gain_frame, l_shl(mult_32_16(*gain_frame, 17367), 1)) > 0
                && idx_frame_gain > 0
            {
                // 1.06 = +0.5 dB
                idx_frame_gain -= 1;
                q_gain_frame = l_add(SHBCB_FRAMEGAIN16_FX[idx_frame_gain as usize], 0);
                // Q18
            }
            st.g_frame_wb = idx_frame_gain;
            *rf_gain_frame_ind = idx_frame_gain;
        } else {
            singlevectortest_gain(
                std::slice::from_ref(gain_frame),
                1,
                1 << NUM_BITS_SHB_FrameGain,
                &mut idx_frame_gain,
                std::slice::from_mut(&mut q_gain_frame),
                &SHBCB_FRAMEGAIN64_FX,
            );
            push_indice(
                st,
                IND_SHB_FRAMEGAIN,
                idx_frame_gain as u16,
                NUM_BITS_SHB_FrameGain,
            );
            *rf_gain_frame_ind = idx_frame_gain; // Q18
        }
    } else {
        let gain_frame_log: i32;
        if *gain_frame == 0 {
            gain_frame_log = -196608;
        } else {
            let mut exp = norm_l(*gain_frame);
            let frac = log2_norm_lc(l_shl(*gain_frame, exp));
            exp = 30 - exp - 18;
            gain_frame_log = mpy_32_16(exp, frac, 9864);
        }
        let exp = norm_s(SHB_GAIN_QDELTA_FX_15);
        let tmp = div_s(shl(1, sub(14, exp)), SHB_GAIN_QDELTA_FX_15);
        let mut l_tmp = mult_32_16(l_sub(gain_frame_log, SHB_GAIN_QLOW_FX_16), tmp);
        idx_frame_gain = extract_l(l_shr(
            l_add(l_tmp, i32::from(shl(1, sub(14, exp)))),
            sub(15, exp),
        )); // Q0
        if sub(idx_frame_gain, (1 << NUM_BITS_SHB_FRAMEGAIN) - 1) > 0 {
            idx_frame_gain = sub(1 << NUM_BITS_SHB_FRAMEGAIN, 1);
        } else if idx_frame_gain < 0 {
            idx_frame_gain = 0;
        }
        l_tmp = SHB_GAIN_QLOW_FX_16;
        q_gain_frame = l_mac(l_tmp, idx_frame_gain, SHB_GAIN_QDELTA_FX_15);
        while l_sub(q_gain_frame, l_add(gain_frame_log, 4866)) > 0 && idx_frame_gain != 0 {
            idx_frame_gain = sub(idx_frame_gain, 1);
            q_gain_frame = l_mac0(SHB_GAIN_QLOW_FX_16, idx_frame_gain, SHB_GAIN_QDELTA_FX_16);
        }
        // Q_GainFrame = pow(10.0, Q_GainFrame); Q_GainFrame in Q16
        l_tmp = mult_32_16(q_gain_frame, 27213); // 3.321928 in Q13 -> Q25
        l_tmp = l_shr(l_tmp, -2); // Q26 to Q16
        let (exp, frac) = l_extract_lc(l_tmp);
        q_gain_frame = pow2(30, frac);
        let exp = sub(exp, 30);
        q_gain_frame = l_shl(q_gain_frame, exp + 18); // Q18
        st.idx_frame_gain = idx_frame_gain;
        if sub(st.codec_mode, MODE2) != 0 {
            push_indice(
                st,
                IND_SHB_FRAMEGAIN,
                idx_frame_gain as u16,
                NUM_BITS_SHB_FRAMEGAIN,
            );
        }
        *rf_gain_frame_ind = idx_frame_gain;
    }

    if sub(st.rf_mode, 1) == 0 {
        // currently intended for SWB only
        if sub(st.rf_frame_type, RF_NELP) == 0 {
            *rf_gain_frame_ind = idx_frame_gain; // NELP frames use the full 5 bits
        } else if *gain_frame <= 327680 {
            // RF_ALLPRED, RF_GENPRED, RF_NOPRED: [0 to 1.25] -> 0.5
            *rf_gain_frame_ind = 0;
        } else if *gain_frame <= 786432 {
            // (1.25 to 3] -> 2
            *rf_gain_frame_ind = 1;
        } else if *gain_frame <= 1572864 {
            // (3 to 6] -> 4
            *rf_gain_frame_ind = 2;
        } else {
            // (6 to inf) -> 8
            *rf_gain_frame_ind = 3;
        }
    }
    *gain_frame = q_gain_frame; // Q18
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        crate::evs::com::bitstream::reset_indices_enc(&mut st);
        st
    }

    #[test]
    fn the_closest_centroid_is_the_exact_match() {
        let quantizer = [0i16, 0, 100, 100, 200, 200];
        let weights = [32767i16, 32767];
        assert_eq!(closest_centroid(&[200, 200], &weights, &quantizer, 3, 2), 2);
        assert_eq!(closest_centroid(&[1, 1], &weights, &quantizer, 3, 2), 0);
        assert_eq!(closest_centroid_lc(&[100, 100, 100, 100], &[0; 4], 1), 0);
    }

    #[test]
    fn a_zero_frame_gain_quantises_to_the_lowest_index() {
        let mut st = fresh();
        st.codec_mode = 1;
        let mut gain = 0i32;
        let mut ind = 0i16;
        quantize_shb_framegain(&mut st, &mut gain, 8, 0, &mut ind);
        assert_eq!(st.idx_frame_gain, 0);
        assert_eq!(ind, 0);
        assert!(gain > 0);
        assert_eq!(st.ind_list[IND_SHB_FRAMEGAIN as usize].nb_bits, 5);
    }

    #[test]
    fn the_rf_class_follows_the_frame_gain_thresholds() {
        let mut st = fresh();
        st.codec_mode = 2;
        st.rf_mode = 1;
        st.rf_frame_type = 4;
        for (gain, class) in [(300_000, 0), (500_000, 1), (1_000_000, 2), (2_000_000, 3)] {
            let mut gain_frame = gain;
            let mut ind = -1i16;
            quantize_shb_framegain(&mut st, &mut gain_frame, 8, 0, &mut ind);
            assert_eq!(ind, class, "gain {gain}");
        }
    }

    #[test]
    fn small_gains_get_the_tiny_weight() {
        let mut weights = [0i16; 2];
        determine_gain_weights(&[8, 1 << 18], &mut weights, 2);
        assert_eq!(weights[0], 32076);
        assert!(weights[1] > 0 && weights[1] < 32076);
    }

    #[test]
    fn the_nearest_gain_codebook_entry_is_chosen() {
        let codebook: Vec<i32> = (0..16).map(|i| 1000 * i).collect();
        let mut index = 0;
        let mut recon = [0i32; 1];
        singlevectortest_gain(&[7000], 1, 16, &mut index, &mut recon, &codebook);
        assert!(index == 7 || index == 6);
        assert_eq!(recon[0], codebook[index as usize]);
    }

    #[test]
    fn the_wb_subgains_are_duplicated_to_eight() {
        let mut st = fresh();
        st.codec_mode = 1;
        let mut gains = [8000i16; 16];
        quantize_shb_subgains(&mut st, &mut gains, WB_TBE);
        assert_eq!(gains[0], gains[1]);
        assert_eq!(gains[6], gains[7]);
        assert_eq!(st.ind_list[IND_SHB_SUBGAIN as usize].nb_bits, 5);
    }

    #[test]
    fn the_swb_subgains_are_expanded_to_sixteen_and_recorded() {
        let mut st = fresh();
        st.codec_mode = 1;
        let mut gains = [0i16; 16];
        gains[..4].copy_from_slice(&[10000, 12000, 9000, 0]);
        quantize_shb_subgains(&mut st, &mut gains, 8);
        assert_eq!(gains[0], gains[3]);
        assert_eq!(gains[12], gains[15]);
        assert_eq!(st.ind_list[IND_SHB_SUBGAIN as usize].nb_bits, 5);
        assert!(gains.iter().all(|&gain| gain > 0));
    }

    #[test]
    fn the_residual_gain_shapes_and_the_energy_are_quantised_in_the_list() {
        let mut st = fresh();
        st.codec_mode = 1;
        let mut shapes = [16384i16; 5];
        quant_shb_res_gshape(&mut st, &mut shapes);
        assert!(shapes.iter().all(|&shape| shape == shapes[0]));
        assert_eq!(st.ind_list[IND_SHB_RES_GS1 as usize].nb_bits, 3);
        let mut energy = 1 << 20;
        quant_shb_ener_sf(&mut st, &mut energy, 21);
        assert!(energy > 0);
        assert_eq!(st.ind_list[IND_SHB_ENER_SF as usize].nb_bits, 6);
    }
}
