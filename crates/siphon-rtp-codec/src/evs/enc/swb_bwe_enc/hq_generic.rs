//! TS 26.442 `lib_enc/swb_bwe_enc_fx.c`, HQ generic side: the encoder of the HQ generic high band
//! extension of the HQ core (TS 26.445 §5.3.4.2.4), working on the 32-bit spectrum (Q12) of the HQ
//! core. `hq_generic_encoding_fx` and what it calls: the band energy envelope, its excitation class
//! and its vector quantisation.
//!
//! `Overflow` / `Carry`: nothing here reads them.

#![allow(clippy::needless_range_loop)]

use super::{freq_weights, msvq_interpol, vq_simple_w, vq_with_cand_w};
use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{
    ACELP_8K00, ACELP_CORE, AUDIO, DIM11, DIM12, DIM1ST, DIM2ND, DIM3RD, DIM_FB, FB, FB_BWE,
    HARMONIC, HQ_CORE, HQ_GENERIC_END_FREQ, HQ_GENERIC_EXC0, HQ_GENERIC_EXC1,
    HQ_GENERIC_FOFFSET_24K4, HQ_GENERIC_FOFFSET_32K, HQ_GENERIC_HIGH0, HQ_GENERIC_HIGH1,
    HQ_GENERIC_HIGH2, HQ_GENERIC_LEN0, HQ_GENERIC_LOW0, HQ_GENERIC_NVQIDX, HQ_GENERIC_OFFSET,
    HQ_GENERIC_SP_EXC, IND_FB_FENV_HQ, IND_HQ_SWB_EXC_CLAS, IND_HQ_SWB_EXC_SP_CLAS,
    IND_SWB_FENV_HQ, L_FRAME16K, L_FRAME32K, MAX_32, N_CAND, N_CB11, N_CB1ST, N_CB2ND, N_CB3RD,
    N_CB_FB, SWB_BWE, SWB_FENV, WB_BWE,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::math_op::{i_mult2, pow2};
use crate::evs::com::swb_bwe_com::{calc_norm_envelop_32, calc_normal_length_32};
use crate::evs::com::tools::set32;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{
    ENVCDBK11_FX, ENVCDBK1ST_FX, ENVCDBK2ND_FX, ENVCDBK3RD_FX, ENVCDBKFB_FX, FB_BWE_SUBBAND,
    FB_INV_BWE_SUBBAND_WIDTH_FX, MEAN_ENV_FB_FX, MEAN_ENV_FX, SWB_BWE_SUBBAND_FX,
    SWB_INV_BWE_SUBBAND_WIDTH_FX, W_NOR_FX,
};
use crate::itu::basic_ops::{
    add, div_s, extract_h, extract_l, l_abs, l_add, l_deposit_h, l_deposit_l, l_mult, l_shl, l_shr,
    l_sub, norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::oper_32b::{l_extract, mpy_32_16};
use crate::itu::stl2009::l_mult0;

const SWB_FENV_LEN: usize = SWB_FENV as usize;

/// `get_normalize_spec_fx_32`: the spectrum of the extension band folded from the core spectrum
/// `org` (Q12) and normalised by its envelope (Q20) into `swb_signal`.
#[allow(clippy::too_many_arguments)]
pub fn get_normalize_spec_32(
    core: i16,
    extl: i16,
    mode: i16,
    core_type: i16,
    org: &[i32],
    swb_signal: &mut [i32],
    prev_l_swb_norm: &mut i16,
    offset: i16,
) {
    let mut l_swb_norm: i16 = 0;
    let mut envelope = [0i32; L_FRAME32K as usize];
    let offset_at = offset as usize;

    set32(swb_signal, 0, add(HQ_GENERIC_HIGH0, offset));
    calc_normal_length_32(core, org, mode, extl, &mut l_swb_norm, prev_l_swb_norm);
    let frq_end = if sub(extl, SWB_BWE) == 0 || sub(extl, FB_BWE) == 0 {
        if sub(mode, HARMONIC) == 0 {
            swb_signal[240 + offset_at..480 + offset_at].copy_from_slice(&org[..240]);
            swb_signal[480 + offset_at..560 + offset_at].copy_from_slice(&org[128..208]);
        } else {
            swb_signal[240 + offset_at..368 + offset_at].copy_from_slice(&org[112..240]);
            swb_signal[368 + offset_at..496 + offset_at].copy_from_slice(&org[112..240]);
            swb_signal[496 + offset_at..560 + offset_at].copy_from_slice(&org[176..240]);
        }
        add(560, offset)
    } else if sub(extl, WB_BWE) == 0 {
        if core_type == 0 {
            swb_signal[240..320].copy_from_slice(&org[160..240]);
        } else {
            swb_signal[240..320].copy_from_slice(&org[80..160]);
        }
        L_FRAME16K
    } else {
        let len0 = HQ_GENERIC_LEN0 as usize;
        let from = HQ_GENERIC_OFFSET as usize;
        let high0 = add(HQ_GENERIC_HIGH0, offset) as usize;
        let high1 = add(HQ_GENERIC_HIGH1, offset) as usize;
        swb_signal[high0..high0 + len0].copy_from_slice(&org[from..from + len0]);
        swb_signal[high1..high1 + len0].copy_from_slice(&org[from..from + len0]);
        if sub(offset, HQ_GENERIC_FOFFSET_24K4) == 0 {
            let high2 = add(HQ_GENERIC_HIGH2, offset) as usize;
            let len = sub(HQ_GENERIC_END_FREQ, HQ_GENERIC_HIGH2) as usize;
            let low0 = HQ_GENERIC_LOW0 as usize;
            swb_signal[high2..high2 + len].copy_from_slice(&org[low0..low0 + len]);
        }
        L_FRAME32K
    };

    // calculate envelope
    calc_norm_envelop_32(
        swb_signal,
        &mut envelope,
        l_swb_norm,
        sub(frq_end, offset),
        offset,
    );

    // Normalize with envelope
    for n_freq in add(SWB_BWE_SUBBAND_FX[0], offset)..frq_end {
        let n = n_freq as usize;
        if envelope[n] != 0 {
            let exp1 = norm_l(envelope[n]);
            let exp2 = norm_l(swb_signal[n]);
            let mut tmp = extract_h(l_shl(envelope[n], exp1)); // 12 + exp1 - 16
            tmp = div_s(16384, tmp); // 15 + 14 - (12 + exp1 - 16)
                                     // exp2 + 12 + (15 + 14 - (12 + exp1 - 16)) - 15
            let l_tmp = mult_32_16(l_shl(swb_signal[n], exp2), tmp);
            swb_signal[n] = l_shr(l_tmp, sub(10, sub(exp1, exp2))); // 20
        } else {
            swb_signal[n] = 0; // 20
        }
    }
}

/// The logarithmic mean term of `calculate_tonality_fx_32`: `10 log10` of the arithmetic mean of
/// `l_am` minus the geometric mean of `log_gm_sum` (Q16 sum of log2 of `length` values), Q14,
/// limited to 0 .. 6 (`98189`).
fn spectral_flatness_32(l_am: i32, log_gm_sum: i32, inv_len: i16) -> i32 {
    let l_tmp1 = if l_am != 0 {
        let exp1 = norm_l(l_am);
        let l_tmp1 = mult_32_16(l_shl(l_am, exp1), inv_len); // 12 + exp1 + 15 - 15
        let exp2 = norm_l(l_tmp1); // 12 + exp1 + exp2
        let tmp = log2_norm_lc(l_shl(l_tmp1, exp2));
        let exp1 = sub(30, add(add(exp1, exp2), 12));
        mpy_32_16(exp1, tmp, 24660) // 15 + 1 + 13 - 15
    } else {
        0
    };

    let exp = norm_l(log_gm_sum);
    let mut l_tmp2 = mult_32_16(l_shl(log_gm_sum, exp), 24660); // 16 + exp + 13 - 15
    l_tmp2 = mult_32_16(l_tmp2, inv_len); // 14 + exp + 15 - 15
    l_tmp2 = l_shr(l_tmp2, exp); // 14
    let l_tmp = l_sub(l_tmp1, l_tmp2); // 14

    l_tmp.min(98189).max(0)
}

/// `log2` of a nonzero magnitude `value` (Q12) as the Q16 term `calculate_tonality_fx_32` sums.
fn log2_term_32(value: i32) -> i32 {
    let mut exp = norm_l(value);
    let tmp = log2_norm_lc(l_shl(value, exp)); // 15
    exp = sub(30, add(exp, 12));
    l_add(l_shl(i32::from(exp), 16), l_shr(l_deposit_h(tmp), 15)) // 16
}

/// `calculate_tonality_fx_32`: the spectral flatness (Q14, 0 to 6) of the `length` coefficients of
/// the original `org` and the generated `gen` spectrum (Q12). Returns `(SFM_org, SFM_gen)`.
pub fn calculate_tonality_32(org: &[i32], gen: &[i32], length: i16) -> (i32, i32) {
    let len = length.max(0) as usize;
    let mut org_spec = [0i32; 80];
    let mut gen_spec = [0i32; 80];

    // to reduce dynamic range of original spectrum. (The reference also tracks the maximum of
    // each spectrum, which nothing reads.)
    for n in 0..len {
        org_spec[n] = l_abs(org[n]);
    }
    for n in 0..len {
        gen_spec[n] = l_abs(gen[n]);
    }

    let exp = norm_s(length);
    let inv_len = div_s(shl(1, exp), shl(length, exp)); // 15

    let mut am_org: i32 = 0;
    let mut am_gen: i32 = 0;
    let mut log_gm_org_sum: i32 = 0;
    let mut log_gm_gen_sum: i32 = 0;

    for n in 0..len {
        am_org = l_add(am_org, org_spec[n]);
        am_gen = l_add(am_gen, gen_spec[n]);

        if org_spec[n] != 0 {
            log_gm_org_sum = l_add(log_gm_org_sum, log2_term_32(org_spec[n])); // Q16
        }
        if gen_spec[n] != 0 {
            log_gm_gen_sum = l_add(log_gm_gen_sum, log2_term_32(gen_spec[n])); // 16
        }
    }

    (
        spectral_flatness_32(am_org, log_gm_org_sum, inv_len),
        spectral_flatness_32(am_gen, log_gm_gen_sum, inv_len),
    )
}

/// `energy_control_fx_32`: the energy factor (Q15) of each band of the extension, from the ratio of
/// the generated to the original spectral flatness of the 32-bit spectrum `org` (Q12).
pub fn energy_control_32(
    st: &mut EncoderState,
    core: i16,
    mode: i16,
    coder_type: i16,
    org: &[i32],
    offset: i16,
    energy_factor: &mut [i16],
) {
    let mut swb_signal = [0i32; L_FRAME32K as usize];
    let mut sfm_org = [0i32; SWB_FENV_LEN];
    let mut sfm_gen = [0i32; SWB_FENV_LEN];
    let mut max_band = SWB_FENV;
    let mut band_step: i16 = 1;
    let gamma: i16;

    if core == ACELP_CORE {
        gamma = 11468;
        let core_type =
            if sub(coder_type, AUDIO) != 0 && l_sub(st.total_brate, i32::from(ACELP_8K00)) <= 0 {
                0
            } else {
                1
            };

        get_normalize_spec_32(
            core,
            st.extl,
            mode,
            core_type,
            org,
            &mut swb_signal,
            &mut st.prev_l_swb_norm1,
            offset,
        );

        if sub(st.extl, WB_BWE) == 0 {
            max_band = 4;
            band_step = 2;
        }
    } else {
        // HQ core
        gamma = 18021;
        get_normalize_spec_32(
            core,
            -1,
            mode,
            -1,
            org,
            &mut swb_signal,
            &mut st.prev_l_swb_norm1,
            offset,
        );

        if sub(offset, HQ_GENERIC_FOFFSET_32K) == 0 {
            max_band = 12;
        }
    }

    let mut n_band: i16 = 0;
    while n_band < max_band {
        let band = n_band as usize;
        let from = add(SWB_BWE_SUBBAND_FX[band], offset) as usize;
        let length = SWB_BWE_SUBBAND_FX[add(n_band, band_step) as usize] - SWB_BWE_SUBBAND_FX[band];
        let (sfm_o, sfm_g) = calculate_tonality_32(&org[from..], &swb_signal[from..], length);
        sfm_org[band] = sfm_o;
        sfm_gen[band] = sfm_g;

        let l_temp1 = l_shl(sfm_gen[band], 2);
        let l_temp2 = l_add(sfm_org[band], l_shl(sfm_org[band], 1));
        if l_temp1 < l_temp2 {
            let exp1 = sub(norm_l(sfm_gen[band]), 1);
            let exp2 = norm_l(sfm_org[band]);
            let tmp1 = extract_h(l_shl(sfm_gen[band], exp1));
            let tmp2 = extract_h(l_shl(sfm_org[band], exp2));
            let tmp = div_s(tmp1, tmp2); // 15 + (14 + exp1 ) - (14 + exp2)
            energy_factor[band] = shl(tmp, sub(exp2, exp1)); // 15

            if sub(energy_factor[band], gamma) < 0 {
                energy_factor[band] = gamma;
            }
        } else {
            energy_factor[band] = 32767; // 15
        }
        n_band = add(n_band, band_step);
    }
}

/// `decision_hq_generic_class_fx_32`: the excitation class (`HQ_GENERIC_EXC0` or `HQ_GENERIC_EXC1`)
/// of the HQ generic extension from the peak to average ratio of the bands of `coefs` (Q12) above
/// the core.
pub fn decision_hq_generic_class_32(coefs: &[i32], hq_generic_offset: i16) -> i16 {
    let (nband, inv_band): (i16, i16) = if sub(hq_generic_offset, HQ_GENERIC_FOFFSET_24K4) == 0 {
        (10, 3277) // 15
    } else {
        (8, 4096) // 15
    };

    let mut avgp2a = l_deposit_l(0);
    for k in 0..nband {
        let band = k as usize;
        let mut a = l_deposit_l(0);
        let mut p = l_deposit_l(0);
        let tmp2 = add(SWB_BWE_SUBBAND_FX[band + 1], hq_generic_offset);
        for i in add(SWB_BWE_SUBBAND_FX[band], hq_generic_offset)..tmp2 {
            let exp = norm_l(coefs[i as usize]);
            let tmp = extract_h(l_shl(coefs[i as usize], exp)); // 12 + exp - 16
            let mut l_tmp = l_mult0(tmp, tmp); // 2 * exp - 8
            l_tmp = l_shl(l_tmp, sub(14, shl(exp, 1))); // 6
            if l_sub(l_tmp, p) > 0 {
                p = l_add(l_tmp, 0); // 6
            }
            a = l_add(a, l_tmp); // 6
        }

        if a > 0 {
            a = mult_32_16(a, SWB_INV_BWE_SUBBAND_WIDTH_FX[band]); // 6

            let mut exp = norm_l(p);
            let mut tmp = log2_norm_lc(l_shl(p, exp)); // 15
            exp = sub(30, add(exp, 6));
            let l_tmp1 = l_add(l_deposit_h(exp), l_shr(l_deposit_h(tmp), 15)); // 16

            exp = norm_l(a);
            tmp = log2_norm_lc(l_shl(a, exp));
            exp = sub(30, add(exp, 6));
            let l_tmp2 = l_add(l_deposit_h(exp), l_shr(l_deposit_h(tmp), 15)); // 16

            let p2a = l_sub(l_tmp1, l_tmp2); // 16
            avgp2a = l_add(avgp2a, p2a); // 16
        }
    }
    avgp2a = mult_32_16(avgp2a, inv_band); // 16 + 15 - 15
    if l_sub(avgp2a, 187227) > 0 {
        // 8.6 / 10log10(2), Q16
        HQ_GENERIC_EXC1
    } else {
        HQ_GENERIC_EXC0
    }
}

/// `msvq_interpol_2_fx`: [`msvq_interpol`] for the `SWB_FENV - 2` envelope energies (Q8, weights
/// `w_env` Q13) of the HQ generic extension above 32 kbit/s. `hq_generic_fenv` is replaced by the
/// quantised energies (`nenv` of them); `indice` gets the five indices.
pub fn msvq_interpol_2(hq_generic_fenv: &mut [i16], w_env: &[i16], indice: &mut [i16], nenv: i16) {
    let mut cand_ind = [0i16; N_CAND as usize];
    let mut ind_tmp = [0i16; 4];
    let mut env_temp11 = [0i16; SWB_FENV_LEN / 2];
    let mut env_temp12 = [0i16; SWB_FENV_LEN / 2];
    let mut quant_tmp = [0i16; SWB_FENV_LEN];
    let mut quant_tmp1 = [0i16; SWB_FENV_LEN];
    let mut quant_tmp2 = [0i16; SWB_FENV_LEN];
    let mut quant_select = [0i16; SWB_FENV_LEN];
    let mut w_env11 = [0i16; SWB_FENV_LEN / 2];
    let mut w_env12 = [0i16; SWB_FENV_LEN / 2];
    let mut dist_cand = [0i32; N_CAND as usize];
    let mut synth_energy = [0i16; SWB_FENV_LEN];
    let dim11 = DIM11 as usize;
    let dim12 = DIM12 as usize;

    // Extract target vector
    for n_band in 0..dim11 - 1 {
        let n_band2 = shl(n_band as i16, 1) as usize;
        env_temp11[n_band] = hq_generic_fenv[n_band2]; // Q8
        w_env11[n_band] = w_env[n_band2]; // Q13
    }
    env_temp11[dim11 - 1] = hq_generic_fenv[2 * (dim11 - 2) + 1]; // Q8
    w_env11[dim11 - 1] = w_env[2 * (dim11 - 2) + 1]; // Q13

    env_temp12[0] = hq_generic_fenv[0]; // Q8
    w_env12[0] = w_env[0]; // Q13
    for n_band in 1..dim11 - 1 {
        let n_band2 = sub(shl(n_band as i16, 1), 1) as usize;
        env_temp12[n_band] = hq_generic_fenv[n_band2]; // Q8, 2*n_band-1
        w_env12[n_band] = w_env[n_band2]; // Q13, 2*n_band-1
    }

    vq_with_cand_w(
        &env_temp11,
        &ENVCDBK11_FX,
        DIM11,
        N_CB11,
        &mut cand_ind,
        N_CAND,
        &mut dist_cand,
        &w_env11,
        true,
    );

    let mut l_min_dist = l_add(MAX_32, 0); // FLT_MAX
    for k in 0..N_CAND as usize {
        for n_band in 0..dim11 {
            quant_tmp1[n_band] =
                ENVCDBK11_FX[add(i_mult2(cand_ind[k], DIM11), n_band as i16) as usize]; // Q8
            quant_tmp2[n_band] = sub(env_temp11[n_band], quant_tmp1[n_band]); // Q8
        }

        let (first, second) = quant_tmp2.split_at_mut(DIM1ST as usize);
        ind_tmp[0] = vq_simple_w(first, &ENVCDBK1ST_FX, &w_env11, DIM1ST, N_CB1ST, true);
        ind_tmp[1] = vq_simple_w(
            second,
            &ENVCDBK2ND_FX,
            &w_env11[DIM1ST as usize..],
            DIM2ND,
            N_CB2ND,
            true,
        );

        // Extract vector for odd position
        for n_band in 0..dim11 {
            quant_tmp[n_band] = add(quant_tmp1[n_band], quant_tmp2[n_band]);
        }

        quant_tmp2[0] = sub(env_temp12[0], quant_tmp[0]); // Q8
        for n_band in 1..dim12 - 1 {
            let mut tmp_q = add(quant_tmp[n_band - 1], quant_tmp[n_band]);
            tmp_q = shr(tmp_q, 1);
            quant_tmp2[n_band] = sub(env_temp12[n_band], tmp_q);
        }

        let (first, second) = quant_tmp2.split_at_mut(DIM3RD as usize);
        ind_tmp[2] = vq_simple_w(first, &ENVCDBK3RD_FX, &w_env12, DIM3RD, N_CB3RD, true);
        ind_tmp[3] = vq_simple_w(
            second,
            &ENVCDBK3RD_FX,
            &w_env12[DIM3RD as usize..],
            DIM3RD,
            N_CB3RD,
            true,
        );

        for n_band in 0..dim12 - 1 {
            quant_select[n_band * 2] = quant_tmp[n_band]; // Q8
        }
        quant_select[11] = quant_tmp[dim12 - 1]; // Q8

        quant_select[0] = add(quant_select[0], quant_tmp2[0]); // Q8
        for n_band in 1..dim12 - 1 {
            let mut tmp_q = add(quant_tmp[n_band - 1], quant_tmp[n_band]);
            tmp_q = shr(tmp_q, 1);
            quant_select[(n_band << 1) - 1] = add(quant_tmp2[n_band], tmp_q);
        }

        let mut l_dist = l_deposit_l(0);
        for n_band in 0..SWB_FENV_LEN - 2 {
            let tmp_q = sub(hq_generic_fenv[n_band], quant_select[n_band]); // Q8
            let mut l_tmp = l_mult(tmp_q, tmp_q); // Q17
            l_tmp = mult_32_16(l_tmp, w_env[n_band]); // Q15
            l_dist = l_add(l_dist, l_shr(l_tmp, 10));
        }

        // Check optimal candidate
        if l_dist < l_min_dist {
            l_min_dist = l_add(l_dist, 0);
            synth_energy[..SWB_FENV_LEN - 2].copy_from_slice(&quant_select[..SWB_FENV_LEN - 2]);
            synth_energy[SWB_FENV_LEN - 2] = 0;
            synth_energy[SWB_FENV_LEN - 1] = 0;

            indice[0] = cand_ind[k];
            indice[1] = ind_tmp[0];
            indice[2] = ind_tmp[1];
            indice[3] = ind_tmp[2];
            indice[4] = ind_tmp[3];
        }
    }

    hq_generic_fenv[..nenv.max(0) as usize].copy_from_slice(&synth_energy[..nenv.max(0) as usize]);
}

/// The Q8 band energy (`10 log10` of the mean power) of the coefficients `from..to` of `coefs`
/// (Q12), scaled by `factor` (Q15, or `None` for 1) and `inv_width` (Q15): `hq_generic_encoding_fx`
/// takes it for every band of the extension.
fn band_energy_db(coefs: &[i32], from: i16, to: i16, factor: Option<i16>, inv_width: i16) -> i16 {
    let mut energy = l_deposit_l(0);
    let mut max_coefs = l_deposit_l(0);
    for n_coeff in from..to {
        if l_sub(max_coefs, l_abs(coefs[n_coeff as usize])) < 0 {
            max_coefs = l_abs(coefs[n_coeff as usize]);
        }
    }
    let cs = norm_l(max_coefs);
    for n_coeff in from..to {
        let tmp = extract_h(l_shl(coefs[n_coeff as usize], cs)); // 12 + cs - 16
        let l_tmp = l_mult0(tmp, tmp); // 2*cs - 8
        energy = l_add(energy, l_shr(l_tmp, 5));
    }

    if energy != 0 {
        let mut l_tmp = energy;
        if let Some(factor) = factor {
            l_tmp = mult_32_16(l_tmp, factor); // 2*cs - 13
        }
        l_tmp = mult_32_16(l_tmp, inv_width); // 2*cs - 13 + 15 - 15
        let mut exp = norm_l(l_tmp);
        let tmp = log2_norm_lc(l_shl(l_tmp, exp));
        exp = sub(30, add(exp, 2 * cs - 13));

        let l_tmp = mpy_32_16(exp, tmp, 24660); // Q14, 10log10(2) in Q13
        round_word(l_shl(l_tmp, 10)) // Q8
    } else {
        -24576
    }
}

/// `hq_generic_encoding_fx`: encode the HQ generic extension above the core: the excitation class
/// (`IND_HQ_SWB_EXC_SP_CLAS`, `IND_HQ_SWB_EXC_CLAS`), the band energies of the extension (and of
/// the full band extension for `FB`) by the vector quantisation (`IND_SWB_FENV_HQ`,
/// `IND_FB_FENV_HQ`). `coefs` is the 32-bit MDCT spectrum (Q12); `hq_generic_fenv` receives the
/// quantised envelope (Q1).
pub fn hq_generic_encoding(
    coefs: &[i32],
    hq_generic_fenv: &mut [i16],
    hq_generic_offset: i16,
    st: &mut EncoderState,
    hq_generic_exc_clas: &mut i16,
) {
    let mut indice = [0i16; HQ_GENERIC_NVQIDX as usize];
    let mut energy_factor = [0i16; SWB_FENV_LEN];
    let mut w_env = [0i16; SWB_FENV_LEN];

    let nenv = if sub(hq_generic_offset, HQ_GENERIC_FOFFSET_24K4) <= 0 {
        SWB_FENV
    } else {
        SWB_FENV - 2
    };

    energy_control_32(
        st,
        HQ_CORE,
        -1,
        -1,
        coefs,
        hq_generic_offset,
        &mut energy_factor,
    );

    if sub(st.hq_generic_speech_class, 1) == 0 {
        push_indice(st, IND_HQ_SWB_EXC_SP_CLAS, 1, 1);
        *hq_generic_exc_clas = HQ_GENERIC_SP_EXC;
    } else {
        *hq_generic_exc_clas = decision_hq_generic_class_32(coefs, hq_generic_offset);
        push_indice(st, IND_HQ_SWB_EXC_SP_CLAS, 0, 1);
        push_indice(st, IND_HQ_SWB_EXC_CLAS, *hq_generic_exc_clas as u16, 1);
    }

    for n_band in 0..nenv as usize {
        hq_generic_fenv[n_band] = band_energy_db(
            coefs,
            add(SWB_BWE_SUBBAND_FX[n_band], hq_generic_offset),
            add(SWB_BWE_SUBBAND_FX[n_band + 1], hq_generic_offset),
            Some(energy_factor[n_band]),
            SWB_INV_BWE_SUBBAND_WIDTH_FX[n_band],
        ); // Q8
    }

    if sub(st.bwidth, FB) == 0 {
        for n_band in 0..DIM_FB as usize {
            hq_generic_fenv[n_band + nenv as usize] = band_energy_db(
                coefs,
                FB_BWE_SUBBAND[n_band],
                FB_BWE_SUBBAND[n_band + 1],
                None,
                FB_INV_BWE_SUBBAND_WIDTH_FX[n_band],
            ); // Q8
        }
    }

    freq_weights(hq_generic_fenv, &W_NOR_FX, &mut w_env, nenv);

    for n_band in 0..nenv as usize {
        hq_generic_fenv[n_band] = sub(hq_generic_fenv[n_band], MEAN_ENV_FX[n_band]);
    }

    if st.bwidth == FB {
        for n_band in 0..DIM_FB as usize {
            let at = n_band + nenv as usize;
            hq_generic_fenv[at] = sub(shr(hq_generic_fenv[at], 1), MEAN_ENV_FB_FX[n_band]);
        }
    }

    // Energy VQ
    if sub(hq_generic_offset, HQ_GENERIC_FOFFSET_24K4) <= 0 {
        msvq_interpol(hq_generic_fenv, &w_env, &mut indice);
    } else {
        msvq_interpol_2(hq_generic_fenv, &w_env, &mut indice, nenv);
    }

    if sub(st.bwidth, FB) == 0 {
        indice[5] = vq_simple_w(
            &mut hq_generic_fenv[nenv as usize..],
            &ENVCDBKFB_FX,
            &[],
            DIM_FB,
            N_CB_FB,
            false,
        );
    }

    push_indice(st, IND_SWB_FENV_HQ, indice[0] as u16, 5);
    push_indice(st, IND_SWB_FENV_HQ, indice[1] as u16, 7);
    push_indice(st, IND_SWB_FENV_HQ, indice[2] as u16, 6);
    push_indice(st, IND_SWB_FENV_HQ, indice[3] as u16, 5);

    if sub(hq_generic_offset, HQ_GENERIC_FOFFSET_24K4) <= 0 {
        push_indice(st, IND_SWB_FENV_HQ, indice[4] as u16, 6);
    } else {
        push_indice(st, IND_SWB_FENV_HQ, indice[4] as u16, 5);
    }

    if sub(st.bwidth, FB) == 0 {
        push_indice(st, IND_FB_FENV_HQ, indice[5] as u16, 5);
    }

    for n_band in 0..nenv as usize {
        let mut tmp = add(hq_generic_fenv[n_band], MEAN_ENV_FX[n_band]); // 8
        let mut l_tmp = l_mult(tmp, 21771); // 26
        l_tmp = l_shr(l_tmp, 10); // 16
        let (mut exp, lo) = l_extract(l_tmp);
        tmp = extract_l(pow2(13, lo));
        exp = sub(exp, 13);
        hq_generic_fenv[n_band] = shl(tmp, add(exp, 1)); // 1
    }

    if sub(st.bwidth, FB) == 0 {
        for n_band in 0..DIM_FB as usize {
            let at = n_band + nenv as usize;
            let mut tmp = add(hq_generic_fenv[at], MEAN_ENV_FB_FX[n_band]); // 7
            let mut l_tmp = l_mult(tmp, 21771); // 25
            l_tmp = l_shr(l_tmp, 9); // 16
            let (mut exp, lo) = l_extract(l_tmp);
            tmp = extract_l(pow2(13, lo));
            exp = sub(exp, 13);
            hq_generic_fenv[at] = shl(tmp, add(exp, 1)); // 2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flat_spectrum_has_no_flatness_gap_and_a_peaky_one_has() {
        let flat = [4096i32; 16];
        let mut peaky = [4096i32; 16];
        peaky[3] = 16 * 4096;
        let (org, gen) = calculate_tonality_32(&flat, &peaky, 16);
        assert_eq!(org, 0, "flat");
        // 10 log10 of the mean over the geometric mean, about 2.1 dB, in Q14
        assert!((30000..40000).contains(&gen), "peaky: {gen}");
    }

    #[test]
    fn the_flatness_is_limited_to_the_range() {
        let silent = [0i32; 8];
        assert_eq!(calculate_tonality_32(&silent, &silent, 8), (0, 0));
        let mut peaky = [1i32; 80];
        peaky[0] = 1 << 28;
        let (value, _) = calculate_tonality_32(&peaky, &peaky, 80);
        assert!(value <= 98189);
    }

    #[test]
    fn a_flat_high_band_gets_the_first_excitation_class_and_a_peaky_one_the_second() {
        let mut coefs = vec![4096i32; 640];
        assert_eq!(
            decision_hq_generic_class_32(&coefs, HQ_GENERIC_FOFFSET_24K4),
            HQ_GENERIC_EXC0
        );
        for band in 0..10 {
            let start = SWB_BWE_SUBBAND_FX[band] as usize + HQ_GENERIC_FOFFSET_24K4 as usize;
            coefs[start] = 4096 * 200;
        }
        assert_eq!(
            decision_hq_generic_class_32(&coefs, HQ_GENERIC_FOFFSET_24K4),
            HQ_GENERIC_EXC1
        );
    }

    #[test]
    fn a_silent_band_energy_is_the_floor_value() {
        let silent = [0i32; 64];
        assert_eq!(band_energy_db(&silent, 0, 16, None, 2048), -24576);
    }
}
