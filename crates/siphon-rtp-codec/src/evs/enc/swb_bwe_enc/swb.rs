//! TS 26.442 `lib_enc/swb_bwe_enc_fx.c`: the super wideband bandwidth extension encoder
//! (`swb_bwe_enc_fx`, `SWB_BWE_encoding_fx`) and the envelope vector quantisers it uses.

#![allow(clippy::needless_range_loop)]

use super::{energy_control, fd_bwe_class};
use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{
    ACELP_CORE, ACELP_LOOK_NS, ALDO_WINDOW, DELAY_CLDFB_NS, DELAY_FD_BWE_ENC_12K8_NS,
    DELAY_FD_BWE_ENC_16K_NS, DELAY_FIR_RESAMPL_NS, DIM11, DIM12, DIM1ST, DIM2ND, DIM3RD, DIM4TH,
    DIM_TR1, DIM_TR2, FB_BAND_BEGIN, FB_BAND_END, FB_BAND_WIDTH, FB_BWE, INACTIVE, IND_FB_SLOPE,
    IND_SWB_CLASS, IND_SWB_FENV, IND_SWB_TENV, INV_L_SUBFR16K_FX, L_FRAME, L_FRAME16K, L_FRAME32K,
    L_FRAME48K, L_INP_MEM, L_SUBFR, L_SUBFR16K, MAX_32, NUM_BITS_FB_FRAMEGAIN, N_CAND, N_CAND_TR,
    N_CB11, N_CB1ST, N_CB2ND, N_CB3RD, N_CB4TH, N_CB_TR1, N_CB_TR2, SWB_BWE, SWB_FENV,
    SWB_FENV_TRANS, SWB_TENV,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::math_op::{i_mult2, isqrt_lc};
use crate::evs::com::swb_bwe_com::calc_tilt_bwe;
use crate::evs::com::tools::{
    copy_scale_sig, copy_scale_sig32_16, find_max_norm32, set32, usquant,
};
use crate::evs::com::trans_direct::direct_transform;
use crate::evs::com::wtda::wtda;
use crate::evs::enc::detect_transient::detect_transient;
use crate::evs::enc::state::EncoderState;
use crate::evs::macros::ns2sa;
use crate::evs::rom::{
    ENVCDBK11_FX, ENVCDBK1ST_FX, ENVCDBK2ND_FX, ENVCDBK3RD_FX, ENVCDBK4TH_FX, ENV_TR_CDBK1_FX,
    ENV_TR_CDBK2_FX, MEAN_ENV_FX, MEAN_ENV_TR_FX, SWB_BWE_SUBBAND_FX, SWB_BWE_TRANS_SUBBAND_FX,
    SWB_BWE_TRANS_SUBBAND_WIDTH_FX, SWB_INV_BWE_SUBBAND_WIDTH_FX, W_NOR_FX,
};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, l_add, l_deposit_h, l_deposit_l, l_mac, l_mult, l_shl, l_shr,
    l_sub, mult_r, norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::oper_32b::mpy_32_16;
use crate::itu::stl2009::l_mult0;

const SWB_FENV_LEN: usize = SWB_FENV as usize;
const SWB_TENV_LEN: usize = SWB_TENV as usize;
const FENV_TRANS_LEN: usize = SWB_FENV_TRANS as usize;
/// `NS2SA(48000, DELAY_FD_BWE_ENC_NS + DELAY_FIR_RESAMPL_NS)`: the longest delay line.
const DELAY_LINE_48K: usize = 153;

/// `delay_input_signal_fx`: rescale the previous (`old_sig`, `m1` samples, Q`q_old`) and the new
/// (`new_sig`, `m2` samples, Q`q_new`) signal to the same Q with the most headroom, return the
/// concatenation of the old and the first `m2 - m1` new samples in `cur_sig` and keep the last
/// `m1` new samples in `old_sig` for the next frame. `new_sig` is rescaled in place.
pub fn delay_input_signal(
    old_sig: &mut [i16],
    cur_sig: &mut [i16],
    new_sig: &mut [i16],
    m1: i16,
    m2: i16,
    q_old: &mut i16,
    q_new: &mut i16,
) {
    let (n1, n2) = (m1 as usize, m2 as usize);
    let mut max = abs_s(old_sig[0]);
    for &value in &old_sig[1..n1] {
        max = max.max(abs_s(value));
    }
    let max1_exp = if max == 0 { 15 } else { norm_s(max) };

    max = abs_s(new_sig[0]);
    for &value in &new_sig[1..n2] {
        max = max.max(abs_s(value));
    }
    let max2_exp = if max == 0 { 15 } else { norm_s(max) };

    let mut scratch = [0i16; L_FRAME16K as usize];
    let (new_exp, old_exp);
    if sub(add(max1_exp, *q_old), add(max2_exp, *q_new)) > 0 {
        new_exp = max2_exp;
        old_exp = sub(add(max2_exp, *q_new), *q_old);
        *q_new = add(max2_exp, *q_new);
    } else if sub(add(max1_exp, *q_old), add(max2_exp, *q_new)) < 0 {
        new_exp = sub(add(max1_exp, *q_old), *q_new);
        old_exp = max1_exp;
        *q_new = add(max1_exp, *q_old);
    } else {
        new_exp = max2_exp;
        old_exp = max1_exp;
        *q_new = add(max1_exp, *q_old);
    }
    // Copy_Scale_sig(x, x, ...) in place
    scratch[..n2].copy_from_slice(&new_sig[..n2]);
    copy_scale_sig(&scratch[..n2], new_sig, m2, new_exp);
    scratch[..n1].copy_from_slice(&old_sig[..n1]);
    copy_scale_sig(&scratch[..n1], old_sig, m1, old_exp);
    *q_old = *q_new;
    cur_sig[..n1].copy_from_slice(&old_sig[..n1]);
    cur_sig[n1..n2].copy_from_slice(&new_sig[..n2 - n1]);
    old_sig[..n1].copy_from_slice(&new_sig[n2 - n1..n2]);
}

/// `freq_weights_fx`: the frequency weighting (Q13) of each of `nbands` envelope bands from the
/// band energies (Q8) and the fixed weighting `f_weighting` (Q15).
pub fn freq_weights(band_ener: &[i16], f_weighting: &[i16], w_env: &mut [i16], nbands: i16) {
    let n = nbands as usize;
    let mut min_b = band_ener[0];
    let mut max_b = band_ener[0];
    for &value in &band_ener[1..n] {
        if sub(value, min_b) < 0 {
            min_b = value; // Q8
        }
        if sub(value, max_b) > 0 {
            max_b = value; // Q8
        }
    }

    // Find weighting function
    let mut tmp = sub(max_b, min_b); // Q8
    if tmp != 0 {
        let exp = norm_s(tmp);
        tmp = div_s(shl(1, sub(14, exp)), tmp); // (21-exp)
        tmp = shl(tmp, sub(exp, 6)); // Q15
    } else {
        tmp = 32767;
    }

    for i in 0..n {
        let tmp1 = sub(band_ener[i], min_b);
        let mut l_tmp = l_mult(tmp1, tmp); // Q24
        l_tmp = l_add(l_tmp, 16777216); // Q24
        l_tmp = l_shl(l_tmp, 5); // Q29
        let w1 = round_word(l_tmp); // Q13
        let w2 = f_weighting[i]; // Q15, 1~0.75
        w_env[i] = mult_r(w1, w2); // Q13
    }
}

/// `vqWithCand_w_fx`: the `surv` nearest codevectors (indices `index`, distortions `dist_min`, Q5)
/// of the `e_rom_dico_size` x `dim` codebook (Q8) to `x`, sorted by distortion. `flag` selects
/// the weighted metric with `w` (Q13); without it `w` is not read.
pub fn vq_with_cand_w(
    x: &[i16],
    e_rom_dico: &[i16],
    dim: i16,
    e_rom_dico_size: i16,
    index: &mut [i16],
    surv: i16,
    dist_min: &mut [i32],
    w: &[i16],
    flag: bool,
) {
    set32(dist_min, MAX_32, surv); // FLT_MAX
    for i in 0..surv {
        index[i as usize] = i;
    }

    let mut at = 0usize;
    for i in 0..e_rom_dico_size {
        let mut dist = sub(x[0], e_rom_dico[at]); // Q8
        at += 1;
        let mut l_dist;
        if flag {
            l_dist = l_mult(dist, w[0]); // Q22
            l_dist = mult_32_16(l_dist, dist); // Q15
            l_dist = l_shr(l_dist, 10); // Q5
        } else {
            l_dist = l_mult(dist, dist); // Q17
            l_dist = l_shr(l_dist, 12); // Q5
        }

        for j in 1..dim as usize {
            dist = sub(x[j], e_rom_dico[at]);
            at += 1;
            if flag {
                let mut l_tmp = l_mult(dist, w[j]); // Q22
                l_tmp = mult_32_16(l_tmp, dist); // Q15
                l_dist = l_add(l_dist, l_shr(l_tmp, 10)); // Q5
            } else {
                let l_tmp = l_mult(dist, dist); // Q17
                l_dist = l_add(l_dist, l_shr(l_tmp, 12)); // Q5
            }
        }

        for k in 0..surv as usize {
            if l_sub(l_dist, dist_min[k]) < 0 {
                for l in ((k + 1)..surv as usize).rev() {
                    dist_min[l] = dist_min[l - 1];
                    index[l] = index[l - 1];
                }
                dist_min[k] = l_dist;
                index[k] = i;
                break;
            }
        }
    }
}

/// `vqSimple_w_fx`: index of the nearest of the `l` codevectors (`dim` wide, Q8) of `cb` to `xy`
/// (Q8); the winner replaces `xy` (the reference is always called with the same buffer as input
/// and output). `flag` selects the weighted metric with `w` (Q13).
pub fn vq_simple_w(xy: &mut [i16], cb: &[i16], w: &[i16], dim: i16, l: i16, flag: bool) -> i16 {
    let mut index: i16 = 0;
    let mut l_dist_min = l_add(MAX_32, 0); // FLT_MAX
    let mut at = 0usize;
    for i in 0..l {
        let mut dist = sub(xy[0], cb[at]); // Q8
        at += 1;
        let mut l_dist;
        if flag {
            l_dist = l_mult(dist, w[0]); // Q22
            l_dist = mult_32_16(l_dist, dist); // Q15
            l_dist = l_shr(l_dist, 10); // Q5
        } else {
            l_dist = l_mult(dist, dist); // Q17
            l_dist = l_shr(l_dist, 12);
        }
        for j in 1..dim as usize {
            dist = sub(xy[j], cb[at]);
            at += 1;
            if flag {
                let mut l_tmp = l_mult(dist, w[j]); // Q22
                l_tmp = mult_32_16(l_tmp, dist); // Q15
                l_dist = l_add(l_dist, l_shr(l_tmp, 10)); // Q5
            } else {
                let l_tmp = l_mult(dist, dist); // Q17
                l_dist = l_add(l_dist, l_shr(l_tmp, 12)); // Q5
            }
        }
        if l_sub(l_dist, l_dist_min) < 0 {
            l_dist_min = l_add(l_dist, 0); // Q5
            index = i;
        }
    }

    // Reading the selected vector
    let base = (index as usize) * (dim as usize);
    xy[..dim as usize].copy_from_slice(&cb[base..base + dim as usize]);
    index
}

/// `MSVQ_Interpol_Tran_fx`: quantise the four transient envelope energies (Q8, replaced by the
/// quantised values' target only through `indice`) with the two stage transient codebooks.
pub fn msvq_interpol_tran(swb_env_energy: &[i16], indice: &mut [i16]) {
    let mut cand_ind = [0i16; N_CAND_TR as usize];
    let mut env_temp11 = [0i16; FENV_TRANS_LEN / 2];
    let mut env_temp12 = [0i16; FENV_TRANS_LEN / 2];
    let mut quant_tmp = [0i16; FENV_TRANS_LEN];
    let mut quant_tmp2 = [0i16; FENV_TRANS_LEN];
    let mut quant_select = [0i16; FENV_TRANS_LEN];
    let mut dist_cand = [0i32; N_CAND_TR as usize];

    // Extract target vector
    for n_band in 0..DIM_TR1 as usize {
        env_temp11[n_band] = swb_env_energy[2 * n_band]; // Q8
        env_temp12[n_band] = swb_env_energy[2 * n_band + 1]; // Q8
    }

    vq_with_cand_w(
        &env_temp11,
        &ENV_TR_CDBK1_FX,
        DIM_TR1,
        N_CB_TR1,
        &mut cand_ind,
        N_CAND_TR,
        &mut dist_cand,
        &[],
        false,
    );

    let mut l_min_dist = l_add(MAX_32, 0); // FLT_MAX
    for k in 0..N_CAND_TR as usize {
        for n_band in 0..DIM_TR1 as usize {
            quant_tmp[n_band] = ENV_TR_CDBK1_FX[add(shl(cand_ind[k], 1), n_band as i16) as usize];
            // DIM_TR1 == 2
        }

        let mut n_band = 0usize;
        while n_band < (DIM_TR2 - 1) as usize {
            let mut tmp = add(quant_tmp[n_band], quant_tmp[n_band + 1]); // Q8
            tmp = shr(tmp, 1);
            quant_tmp2[n_band] = sub(env_temp12[n_band], tmp); // Q8
            n_band += 1;
        }
        quant_tmp2[n_band] = sub(env_temp12[n_band], quant_tmp[n_band]); // Q8
        let ind_tmp0 = vq_simple_w(
            &mut quant_tmp2,
            &ENV_TR_CDBK2_FX,
            &[],
            DIM_TR2,
            N_CB_TR2,
            false,
        );

        for n_band in 0..DIM_TR1 as usize {
            quant_select[n_band * 2] = quant_tmp[n_band];
        }

        let mut n_band = 0usize;
        while n_band < (DIM_TR2 - 1) as usize {
            let mut tmp = add(quant_tmp[n_band], quant_tmp[n_band + 1]); // Q8
            tmp = shr(tmp, 1);
            quant_select[n_band * 2 + 1] = add(tmp, quant_tmp2[n_band]); // Q8
            n_band += 1;
        }
        quant_select[n_band * 2 + 1] = add(quant_tmp[n_band], quant_tmp2[n_band]); // Q8

        let mut l_dist = l_deposit_l(0);
        for n_band in 0..FENV_TRANS_LEN {
            let tmp_q = sub(swb_env_energy[n_band], quant_select[n_band]);
            let l_tmp = l_mult(tmp_q, tmp_q); // Q17
            l_dist = l_add(l_dist, l_shr(l_tmp, 12)); // Q5
        }

        // Check optimal candidate
        if l_sub(l_dist, l_min_dist) < 0 {
            l_min_dist = l_add(l_dist, 0);
            indice[0] = cand_ind[k];
            indice[1] = ind_tmp0;
        }
    }
}

/// `msvq_interpol_fx`: quantise the `SWB_FENV` envelope energies (Q8, weights `w_env` Q13) with
/// the two stage interpolating codebooks. `swb_env_energy` is replaced by the quantised
/// energies; `indice` gets the five indices.
pub fn msvq_interpol(swb_env_energy: &mut [i16], w_env: &[i16], indice: &mut [i16]) {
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
    for n_band in 0..dim11 {
        let n_band2 = n_band << 1;
        let n_band2p1 = n_band2 + 1;
        env_temp11[n_band] = swb_env_energy[n_band2]; // Q8
        env_temp12[n_band] = swb_env_energy[n_band2p1]; // Q8
        w_env11[n_band] = w_env[n_band2]; // Q13
        w_env12[n_band] = w_env[n_band2p1]; // Q13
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

        let mut n_band = 0usize;
        while n_band < dim12 - 1 {
            let mut tmp = add(quant_tmp[n_band], quant_tmp[n_band + 1]); // Q8
            tmp = shr(tmp, 1);
            quant_tmp2[n_band] = sub(env_temp12[n_band], tmp); // Q8
            n_band += 1;
        }
        quant_tmp2[n_band] = sub(env_temp12[n_band], quant_tmp[n_band]); // Q8

        let (first, second) = quant_tmp2.split_at_mut(DIM3RD as usize);
        ind_tmp[2] = vq_simple_w(first, &ENVCDBK3RD_FX, &w_env12, DIM3RD, N_CB3RD, true);
        ind_tmp[3] = vq_simple_w(
            second,
            &ENVCDBK4TH_FX,
            &w_env12[DIM3RD as usize..],
            DIM4TH,
            N_CB4TH,
            true,
        );

        for n_band in 0..dim11 {
            quant_select[n_band * 2] = quant_tmp[n_band]; // Q8
        }

        let mut n_band = 0usize;
        while n_band < dim12 - 1 {
            let mut tmp = add(quant_tmp[n_band], quant_tmp[n_band + 1]);
            tmp = shr(tmp, 1);
            quant_select[(n_band << 1) + 1] = add(tmp, quant_tmp2[n_band]); // Q8
            n_band += 1;
        }
        quant_select[(n_band << 1) + 1] = add(quant_tmp[n_band], quant_tmp2[n_band]); // Q8

        let mut l_dist = l_deposit_l(0);
        for n_band in 0..SWB_FENV_LEN {
            let tmp_q = sub(swb_env_energy[n_band], quant_select[n_band]); // Q8
            let mut l_tmp = l_mult(tmp_q, tmp_q); // Q17
            l_tmp = mult_32_16(l_tmp, w_env[n_band]); // Q15
            l_dist = l_add(l_dist, l_shr(l_tmp, 10));
        }

        // Check optimal candidate
        if l_sub(l_dist, l_min_dist) < 0 {
            l_min_dist = l_add(l_dist, 0);
            synth_energy.copy_from_slice(&quant_select);
            indice[0] = cand_ind[k];
            indice[1] = ind_tmp[0];
            indice[2] = ind_tmp[1];
            indice[3] = ind_tmp[2];
            indice[4] = ind_tmp[3];
        }
    }

    swb_env_energy[..SWB_FENV_LEN].copy_from_slice(&synth_energy);
}

/// What `SWB_BWE_encoding_fx` reads besides the encoder state.
pub struct SwbBweInput<'a> {
    /// `insig_fx`: delayed original input signal at 32 kHz
    pub insig: &'a [i16],
    /// `insig_lp_fx`: delayed original low band input signal
    pub insig_lp: &'a [i16],
    /// `insig_hp_fx`: delayed original high band input signal
    pub insig_hp: &'a [i16],
    /// `synth_fx`: delayed ACELP core synthesis
    pub synth: &'a [i16],
    /// `yos_fx`: MDCT coefficients of the windowed original input signal at 32 kHz
    pub yos: &'a [i16],
    /// `tilt_nb_fx`: SWB tilt
    pub tilt_nb: i16,
    /// `st_offset`: start frequency offset for the BWE envelope
    pub st_offset: i16,
    /// `coder_type`
    pub coder_type: i16,
    /// `Q_insig_lp`
    pub q_insig_lp: i16,
    /// `Q_shb`
    pub q_shb: i16,
    /// `Q_synth`
    pub q_synth: i16,
    /// `Q_synth_lf`
    pub q_synth_lf: i16,
}

/// The transient branch of `SWB_BWE_encoding_fx`: the four transient energies and the temporal
/// envelope, written as `IND_SWB_TENV` and `IND_SWB_FENV`.
fn swb_bwe_encoding_transient(
    st: &mut EncoderState,
    input: &SwbBweInput,
    swb_fenv: &mut [i16],
    is_transient_lf: bool,
    l: i16,
) -> i32 {
    let SwbBweInput {
        insig_lp,
        insig_hp,
        synth,
        yos,
        st_offset,
        coder_type,
        q_insig_lp,
        q_shb,
        q_synth,
        ..
    } = *input;
    let mut l_swb_fenv = [0i32; FENV_TRANS_LEN];
    let mut swb_tenv = [0i16; SWB_TENV_LEN];
    let mut indice = [0i16; 6];

    // Energy for the different bands and global energies
    let mut global_gain = l_deposit_l(0);
    for n_band in 0..FENV_TRANS_LEN {
        let mut energy = l_deposit_l(0);
        let from = (SWB_BWE_TRANS_SUBBAND_FX[n_band] + st_offset) as usize;
        let to = (SWB_BWE_TRANS_SUBBAND_FX[n_band + 1] + st_offset) as usize;
        for &coefficient in &yos[from..to] {
            let l_tmp = l_shr(l_mult0(coefficient, coefficient), 7); // 2*Q_synth-7
            energy = l_add(l_tmp, energy); // 2*Q_synth-7
        }
        global_gain = l_add(
            global_gain,
            l_shr(energy, sub(sub(shl(q_synth, 1), 7), shl(q_shb, 1))),
        ); // 2*Q_shb
        l_swb_fenv[n_band] = energy;
    }
    global_gain = l_shr(global_gain, 1); // 2*Q_shb

    for n_band in 0..FENV_TRANS_LEN {
        let expd = norm_s(SWB_BWE_TRANS_SUBBAND_WIDTH_FX[n_band]);
        let mut tmp = div_s(
            shl(1, sub(14, expd)),
            SWB_BWE_TRANS_SUBBAND_WIDTH_FX[n_band],
        ); // Q(29-expd)
        let mut l_tmp = mult_32_16(l_swb_fenv[n_band], tmp); // 2*Q_synth-7+29-expd - 15
        let mut exp = norm_l(l_tmp);
        tmp = log2_norm_lc(l_shl(l_tmp, exp));
        exp = sub(sub(30, exp), sub(add(shl(q_synth, 1), 7), expd));
        l_tmp = mpy_32_16(exp, tmp, 24660); // Q14, 10log10(2) in Q13
        tmp = round_word(l_shl(l_tmp, 10)); // Q8
        swb_fenv[n_band] = sub(tmp, MEAN_ENV_TR_FX[n_band]); // Q8
    }

    let mut wb_tenv_orig = l_deposit_l(0);
    let mut wb_tenv_syn = l_deposit_l(1);
    for n_band in 0..SWB_TENV_LEN {
        let offset_hp = n_band * L_SUBFR16K as usize;
        let mut l_swb_tenv = l_deposit_l(0);
        for i in 0..L_SUBFR16K as usize {
            l_swb_tenv = l_add(
                l_swb_tenv,
                l_mult0(insig_hp[i + offset_hp], insig_hp[i + offset_hp]),
            ); // 2*Q_shb
        }

        let offset = n_band * l as usize;
        for i in 0..l as usize {
            wb_tenv_syn = l_add(
                wb_tenv_syn,
                l_shr(l_mult0(synth[i + offset], synth[i + offset]), 7),
            ); // 2*Q_syn2 - 7
            wb_tenv_orig = l_add(
                wb_tenv_orig,
                l_shr(l_mult0(insig_lp[i + offset], insig_lp[i + offset]), 7),
            ); // 2*Q_insig_lp - 7
        }

        let mut l_tmp = mult_32_16(l_swb_tenv, INV_L_SUBFR16K_FX); // 2*Q_shb
        swb_tenv[n_band] = 0;
        if l_tmp != 0 {
            let mut exp = norm_l(l_tmp);
            let mut tmp = extract_h(l_shl(l_tmp, exp));
            exp = sub(exp, sub(30, 2 * q_shb));
            tmp = div_s(16384, tmp);
            l_tmp = l_deposit_h(tmp);
            l_tmp = isqrt_lc(l_tmp, &mut exp); // Q(31-exp)
            swb_tenv[n_band] = round_word(l_shl(l_tmp, sub(exp, 12))); // Q3
        }
    }

    let mut rat_tenv: i16;
    if wb_tenv_orig != 0 {
        let mut expn = norm_l(wb_tenv_orig);
        let mut num = extract_h(l_shl(wb_tenv_orig, expn));
        expn = sub(sub(30, expn), sub(shl(q_insig_lp, 1), 7));

        let mut expd = norm_l(wb_tenv_syn);
        let den = round_word(l_shl(wb_tenv_syn, expd));
        expd = sub(sub(30, expd), sub(shl(st.q_syn2, 1), 7));

        let scale = shr(sub(den, num), 15);
        num = shl(num, scale);
        expn = sub(expn, scale);

        let tmp = div_s(num, den);
        expn = sub(expn, expd);

        let mut l_tmp = l_deposit_h(tmp);
        l_tmp = isqrt_lc(l_tmp, &mut expn); // 31-expn

        rat_tenv = round_word(l_shl(l_tmp, sub(expn, 1))); // Q14
    } else {
        rat_tenv = 16384;
    }

    if sub(rat_tenv, 8192) < 0 {
        let l_tmp = l_mult(rat_tenv, 19661); // Q29
        rat_tenv = round_word(l_shl(l_tmp, 2)); // Q15
    } else if sub(rat_tenv, 16384) > 0 {
        rat_tenv = 32767;
    }

    for value in &mut swb_tenv {
        *value = mult_r(*value, rat_tenv); // Q3
    }

    let mut max = swb_tenv[0];
    let mut pos = 0usize;
    for n_band in 1..SWB_TENV_LEN {
        if sub(swb_tenv[n_band], max) > 0 {
            max = swb_tenv[n_band];
            pos = n_band;
        }
    }

    let mut n_band = 1usize;
    while n_band < SWB_TENV_LEN {
        let tmp = sub(mult_r(swb_tenv[n_band], 6554), swb_tenv[n_band - 1]);
        if tmp > 0 {
            break;
        }
        n_band += 1;
    }

    if n_band < SWB_TENV_LEN {
        let mut energy = l_deposit_l(0);
        for &value in &swb_tenv[pos + 1..] {
            energy = l_add(energy, i32::from(value)); // Q3
        }

        if pos == SWB_TENV_LEN - 1 {
            energy = l_deposit_l(0);
        } else {
            let mut tmp = sub(SWB_TENV, (pos + 1) as i16);
            tmp = div_s(1, tmp); // Q15
            energy = mult_32_16(energy, tmp); // Q3
        }

        for value in &mut swb_tenv[..pos] {
            *value = mult_r(*value, 16384);
        }

        swb_tenv[pos] = round_word(l_mac(l_mult(swb_tenv[pos], 32767), swb_tenv[pos], 164)); // Q3

        if l_sub(energy, i32::from(swb_tenv[pos])) < 0 {
            for value in &mut swb_tenv[pos + 1..] {
                *value = mult_r(*value, 29491); // Q3
            }
        }
    } else {
        for n_band in 1..SWB_TENV_LEN {
            if sub(swb_tenv[n_band - 1], swb_tenv[n_band]) > 0 {
                swb_tenv[n_band - 1] = round_word(l_mac(
                    l_mult(swb_tenv[n_band - 1], 16384),
                    swb_tenv[n_band],
                    16384,
                )); // Q3
            } else {
                swb_tenv[n_band] = round_word(l_mac(
                    l_mult(swb_tenv[n_band - 1], 16384),
                    swb_tenv[n_band],
                    16384,
                )); // Q3
            }
        }
        for value in &mut swb_tenv {
            *value = mult_r(*value, 29491); // Q3
        }
    }

    if !is_transient_lf && sub(coder_type, INACTIVE) == 0 && sub(st.transient_hang_over, 1) == 0 {
        for value in &mut swb_tenv {
            *value = mult_r(*value, 16384);
        }
        for value in &mut swb_fenv[..FENV_TRANS_LEN] {
            *value = mult_r(*value, 1638);
        }
    } else {
        swb_fenv[2] = mult_r(swb_fenv[2], 3277);
        swb_fenv[3] = mult_r(swb_fenv[3], 1638);
    }

    for n_band in 0..SWB_TENV_LEN {
        let swb_tenv_tmp: i16 = if swb_tenv[n_band] == 0 {
            -32768 // -16 in Q11
        } else {
            let mut l_tmp = l_deposit_h(swb_tenv[n_band]); // Q19
            let mut expn = norm_l(l_tmp);
            let tmp = log2_norm_lc(l_shl(l_tmp, expn));
            expn = sub(sub(30, expn), 19);
            l_tmp = mpy_32_16(expn, tmp, 32767); // Q16, 1 in Q15
            round_word(l_shl(l_tmp, 11)) // Q11
        };

        let index: i16 = if sub(swb_tenv_tmp, 30720) > 0 {
            15
        } else if swb_tenv_tmp < 0 {
            0
        } else {
            shr(add(swb_tenv_tmp, 1024), 11)
        };
        push_indice(st, IND_SWB_TENV, index as u16, 4);
    }

    msvq_interpol_tran(swb_fenv, &mut indice);
    push_indice(st, IND_SWB_FENV, indice[0] as u16, 7);
    push_indice(st, IND_SWB_FENV, indice[1] as u16, 6);
    global_gain
}

/// `SWB_BWE_encoding_fx`: classify the extension band, quantise its envelope and write the SWB
/// BWE parameters. `swb_fenv` (14) gets the quantised envelope. Returns the class (the transient
/// class 1 or one of NORMAL / HARMONIC / NOISE).
pub fn swb_bwe_encoding(st: &mut EncoderState, input: &SwbBweInput, swb_fenv: &mut [i16]) -> i16 {
    let SwbBweInput {
        insig,
        insig_lp,
        insig_hp,
        yos,
        tilt_nb,
        st_offset,
        coder_type,
        q_shb,
        q_synth,
        q_synth_lf,
        ..
    } = *input;
    let l: i16 = if sub(st.l_frame, L_FRAME) == 0 {
        L_SUBFR
    } else {
        L_SUBFR16K
    };

    // HF transient detect
    let mut is_transient = detect_transient(insig_hp, L_FRAME16K, coder_type, q_shb, st);
    st.energy_lt_fx_exp = shl(q_shb, 1);

    // LF transient detect
    let mut is_transient_lf = false;
    for n_band in 0..4i16 {
        let tmp = i_mult2(n_band, l) as usize;
        let mut energy = l_deposit_l(0);
        for i in 0..l as usize {
            energy = l_add(
                energy,
                l_shr(l_mult0(insig_lp[i + tmp], insig_lp[i + tmp]), 7),
            ); // 2*Q_slb_speech - 7
        }
        if l_sub(mult_32_16(energy, 5958), st.energy_lf) > 0 {
            is_transient_lf = true;
        }
        st.energy_lf = energy;
    }

    // tilt returned in Q24 go to Q11
    let tilt = round_word(l_shl(calc_tilt_bwe(insig, 0, L_FRAME32K), 3));

    if sub(is_transient, 1) == 0 && (sub(tilt, 16384) > 0 || sub(st.clas, 1) > 0) {
        is_transient = 0;
        st.transient_hang_over = 0;
    }

    let mode: i16;
    let global_gain: i32;
    if sub(is_transient, 1) == 0 {
        mode = is_transient;
        push_indice(st, IND_SWB_CLASS, mode as u16, 2);
        global_gain = swb_bwe_encoding_transient(st, input, swb_fenv, is_transient_lf, l);
    } else {
        let mut l_swb_fenv = [0i32; SWB_FENV_LEN];
        let mut energy_factor = [0i16; SWB_FENV_LEN];
        let mut w_env = [0i16; SWB_FENV_LEN];
        let mut indice = [0i16; 6];

        // Energy for the different bands and global energies
        let mut gain = l_deposit_l(0);
        for n_band in 0..SWB_FENV_LEN {
            let mut energy = l_deposit_l(0);
            let from = (SWB_BWE_SUBBAND_FX[n_band] + st_offset) as usize;
            let to = (SWB_BWE_SUBBAND_FX[n_band + 1] + st_offset) as usize;
            for &coefficient in &yos[from..to] {
                let l_tmp = l_shr(l_mult0(coefficient, coefficient), 5); // 2*Q_synth-5
                energy = l_add(l_tmp, energy); // 2*Q_synth-5
            }
            if sub(n_band as i16, sub(SWB_FENV, 2)) < 0 {
                gain = l_add(gain, l_shr(energy, sub(2 * q_synth - 5, 2 * q_shb)));
                // 2*Q_shb
            }
            l_swb_fenv[n_band] = energy;
        }

        global_gain = l_shr(gain, 1); // 2*Q_shb
        mode = fd_bwe_class(yos, global_gain, tilt_nb, q_synth, q_shb, st);
        push_indice(st, IND_SWB_CLASS, mode as u16, 2);

        energy_control(
            st,
            ACELP_CORE,
            mode,
            -1,
            yos,
            st_offset,
            &mut energy_factor,
            q_synth_lf,
        );

        for n_band in 0..SWB_FENV_LEN {
            let mut l_tmp = mult_32_16(l_swb_fenv[n_band], energy_factor[n_band]); // 2*Q_synth-5
            l_tmp = mult_32_16(l_tmp, SWB_INV_BWE_SUBBAND_WIDTH_FX[n_band]); // 2*Q_synth-5

            if l_tmp != 0 {
                let mut expn = norm_l(l_tmp);
                let tmp = log2_norm_lc(l_shl(l_tmp, expn));
                expn = sub(30, add(expn, sub(shl(q_synth, 1), 5)));
                l_tmp = mpy_32_16(expn, tmp, 24660); // Q14, 10log10(2) in Q13
                swb_fenv[n_band] = round_word(l_shl(l_tmp, 10)); // Q8
            } else {
                swb_fenv[n_band] = -24576;
            }
        }
        freq_weights(swb_fenv, &W_NOR_FX, &mut w_env, SWB_FENV);

        for n_band in 0..SWB_FENV_LEN {
            swb_fenv[n_band] = sub(swb_fenv[n_band], MEAN_ENV_FX[n_band]);
        }

        // Energy VQ
        msvq_interpol(swb_fenv, &w_env, &mut indice);

        push_indice(st, IND_SWB_FENV, indice[0] as u16, 5);
        push_indice(st, IND_SWB_FENV, indice[1] as u16, 7);
        push_indice(st, IND_SWB_FENV, indice[2] as u16, 6);
        push_indice(st, IND_SWB_FENV, indice[3] as u16, 5);
        push_indice(st, IND_SWB_FENV, indice[4] as u16, 6);
    }
    st.prev_mode = mode;
    st.prev_global_gain = global_gain;
    st.prev_q_shb = q_shb;
    mode
}

/// `swb_bwe_enc_fx`: the SWB (and FB) BWE encoder. `old_input_12k8` / `old_input_16k` are the
/// input signals at 12.8 / 16 kHz (the part from `L_INP_MEM` on is rescaled in place),
/// `old_syn_12k8_16k` the ACELP core synthesis, `new_swb_speech` the original input at 32 (48)
/// kHz and `shb_speech` the SHB target at 16 kHz.
pub fn swb_bwe_enc(
    st: &mut EncoderState,
    old_input_12k8: &mut [i16],
    old_input_16k: &mut [i16],
    old_syn_12k8_16k: &[i16],
    new_swb_speech: &[i16],
    shb_speech: &[i16],
    coder_type: i16,
    q_shb_speech: i16,
    mut q_slb_speech: i16,
) {
    let mut old_input_lp = [0i16; L_FRAME16K as usize];
    let mut new_input_hp = [0i16; L_FRAME16K as usize];
    let mut old_input = [0i16; DELAY_LINE_48K + L_FRAME48K as usize];
    let mut l_old_input = [0i32; 2 * L_FRAME48K as usize];
    let mut yorig_32 = [0i32; L_FRAME48K as usize];
    let mut yorig = [0i16; L_FRAME48K as usize];
    let mut swb_fenv = [0i16; SWB_FENV_LEN];
    let mut idx_gain: i16 = 0;
    let l_inp_mem = L_INP_MEM as usize;

    // Delay the original input signal to be synchronized with ACELP core synthesis
    let (inner_frame, inner_fs): (i16, i32) = if sub(st.extl, FB_BWE) == 0 {
        (L_FRAME48K, 48000)
    } else {
        (L_FRAME32K, 32000)
    };
    let frame = inner_frame as usize;

    let sample_delay_swb_bwe: usize;
    let sample_delay_hp: usize;
    if sub(st.l_frame, L_FRAME) == 0 {
        sample_delay_swb_bwe =
            ns2sa(inner_fs, DELAY_FD_BWE_ENC_12K8_NS + DELAY_FIR_RESAMPL_NS) as usize;
        sample_delay_hp = ns2sa(
            16000,
            ACELP_LOOK_NS + DELAY_FD_BWE_ENC_12K8_NS + DELAY_FIR_RESAMPL_NS - DELAY_CLDFB_NS,
        ) as usize;
        let sample_delay_lp = ns2sa(12800, ACELP_LOOK_NS + DELAY_FD_BWE_ENC_12K8_NS);
        delay_input_signal(
            &mut st.old_input_lp,
            &mut old_input_lp,
            &mut old_input_12k8[l_inp_mem..],
            sample_delay_lp,
            L_FRAME,
            &mut st.prev_q_input_lp,
            &mut q_slb_speech,
        );
    } else {
        sample_delay_swb_bwe =
            ns2sa(inner_fs, DELAY_FD_BWE_ENC_16K_NS + DELAY_FIR_RESAMPL_NS) as usize;
        sample_delay_hp = ns2sa(
            16000,
            ACELP_LOOK_NS + DELAY_FD_BWE_ENC_16K_NS + DELAY_FIR_RESAMPL_NS - DELAY_CLDFB_NS,
        ) as usize;
        let sample_delay_lp = ns2sa(16000, ACELP_LOOK_NS + DELAY_FD_BWE_ENC_16K_NS);
        delay_input_signal(
            &mut st.old_input_lp,
            &mut old_input_lp,
            &mut old_input_16k[l_inp_mem..],
            sample_delay_lp,
            L_FRAME16K,
            &mut st.prev_q_input_lp,
            &mut q_slb_speech,
        );
    }

    let frame16k = L_FRAME16K as usize;
    new_input_hp[..sample_delay_hp].copy_from_slice(&st.new_input_hp[..sample_delay_hp]);
    new_input_hp[sample_delay_hp..frame16k]
        .copy_from_slice(&shb_speech[..frame16k - sample_delay_hp]);
    st.new_input_hp[..sample_delay_hp]
        .copy_from_slice(&shb_speech[frame16k - sample_delay_hp..frame16k]);
    old_input[..sample_delay_swb_bwe].copy_from_slice(&st.old_input[..sample_delay_swb_bwe]);
    old_input[sample_delay_swb_bwe..sample_delay_swb_bwe + frame]
        .copy_from_slice(&new_swb_speech[..frame]);
    st.old_input[..sample_delay_swb_bwe]
        .copy_from_slice(&old_input[frame..frame + sample_delay_swb_bwe]);

    // Calculate tilt of the input signal and the ACELP core synthesis; tilt returned in Q24 goto Q11
    let tilt_nb = round_word(l_shl(
        calc_tilt_bwe(&old_input_lp, q_slb_speech, st.l_frame),
        3,
    ));

    // SWB BWE encoding / FB BWE encoding: MDCT of the core synthesis signal
    let mut new_input_exp: i16 = 0;
    wtda(
        &mut old_input,
        0,
        &mut new_input_exp,
        &mut l_old_input,
        Some(&mut st.l_old_wtda_swb),
        &mut st.q_old_wtda,
        ALDO_WINDOW,
        ALDO_WINDOW,
        inner_frame,
    );

    // DCT of the ACELP core synthesis
    direct_transform(
        &l_old_input,
        &mut yorig_32,
        0,
        inner_frame,
        &mut new_input_exp,
    );

    // Convert to 16 Bits (calc shift required to stay within MAX_Q_NEW_INPUT)
    let mut scl = sub(16 + 8, new_input_exp);
    // Possible to upscale?
    if scl > 0 {
        // calc room to upscale
        let room = find_max_norm32(&yorig_32, inner_frame);
        // stay within MAX_Q_NEW_INPUT
        scl = scl.min(room);
    }
    copy_scale_sig32_16(&yorig_32, &mut yorig, inner_frame, scl);
    let q_synth = add(sub(new_input_exp, 16), scl);

    let mut max: i16 = 0;
    scl = if sub(st.l_frame, L_FRAME16K) == 0 {
        300
    } else {
        240
    };
    for &value in &yorig[scl as usize..frame] {
        max = max.max(abs_s(value));
    }

    let mut exp = if max == 0 { 15 } else { norm_s(max) };

    let mut scratch = [0i16; L_FRAME48K as usize];
    let tail = frame - scl as usize;
    scratch[..tail].copy_from_slice(&yorig[scl as usize..frame]);
    copy_scale_sig(
        &scratch[..tail],
        &mut yorig[scl as usize..],
        sub(inner_frame, scl),
        exp,
    );
    let q_synth_hf = add(exp, q_synth);
    let q_shb: i16;
    if sub(st.last_extl, SWB_BWE) == 0 || sub(st.last_extl, FB_BWE) == 0 {
        exp = norm_l(st.energy_lt);
        if add(st.energy_lt_fx_exp, exp) > shl(sub(q_synth_hf, 4), 1) {
            q_shb = sub(q_synth_hf, 4);
            st.energy_lt = l_shr(st.energy_lt, sub(st.energy_lt_fx_exp, shl(q_shb, 1)));
        } else {
            q_shb = shr(add(st.energy_lt_fx_exp, exp), 1);
            if exp & 0x0001 == 1 {
                exp = sub(exp, 1);
            }
            st.energy_lt = l_shl(st.energy_lt, exp);
        }
    } else {
        q_shb = sub(q_synth_hf, 4);
    }
    scratch[..frame16k].copy_from_slice(&new_input_hp);
    copy_scale_sig(
        &scratch[..frame16k],
        &mut new_input_hp,
        L_FRAME16K,
        sub(q_shb, q_shb_speech),
    );

    // SWB BWE encoding
    let offset = if sub(st.l_frame, L_FRAME16K) == 0 {
        80
    } else {
        6
    };
    let input = SwbBweInput {
        insig: &old_input,
        insig_lp: &old_input_lp,
        insig_hp: &new_input_hp,
        synth: old_syn_12k8_16k,
        yos: &yorig,
        tilt_nb,
        st_offset: offset,
        coder_type,
        q_insig_lp: q_slb_speech,
        q_shb,
        q_synth: q_synth_hf,
        q_synth_lf: q_synth,
    };
    swb_bwe_encoding(st, &input, &mut swb_fenv);

    // FB BWE encoding
    if sub(st.extl, FB_BWE) == 0 {
        let mut energy_fbe_fb = l_deposit_l(0);
        for i in FB_BAND_BEGIN..FB_BAND_END {
            let tmp = shr(yorig[i as usize], 4);
            energy_fbe_fb = crate::itu::stl2009::l_mac0(energy_fbe_fb, tmp, tmp);
            // 2*(Q_synth_hf-4)
        }
        let mut ener_low = 0i32;
        for i in FB_BAND_BEGIN - FB_BAND_WIDTH..FB_BAND_BEGIN {
            let tmp = shr(yorig[i as usize], 4);
            ener_low = crate::itu::stl2009::l_mac0(ener_low, tmp, tmp); // 2*(Q_synth_hf-4)
        }

        let mut fb_ener_adjust: i16;
        if energy_fbe_fb != 0 {
            let mut exp = norm_l(energy_fbe_fb);
            let frac = extract_h(l_shl(energy_fbe_fb, exp));
            let tmp = div_s(16384, frac); // 45-(exp+2*(Q_synth_hf-4))
            let mut l_tmp = mult_32_16(ener_low, tmp); // 30-exp
            let exp1 = norm_l(l_tmp);
            l_tmp = l_shl(l_tmp, exp1);
            exp = 31 - exp1 - (30 - exp);
            l_tmp = isqrt_lc(l_tmp, &mut exp); // 31-exp
            fb_ener_adjust = round_word(l_shl(l_tmp, exp)); // Q15
        } else {
            fb_ener_adjust = 0;
        }

        fb_ener_adjust = fb_ener_adjust.min(16384); // Q15
        let mut ener_adjust_quan: i16 = 0;
        idx_gain = usquant(
            fb_ener_adjust,
            &mut ener_adjust_quan,
            0,
            512,
            shl(1, NUM_BITS_FB_FRAMEGAIN),
        );
    }

    // write FB BWE frame gain to the bitstream
    if sub(st.extl, FB_BWE) == 0 {
        push_indice(st, IND_FB_SLOPE, idx_gain as u16, NUM_BITS_FB_FRAMEGAIN);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delayed_input_is_the_old_samples_followed_by_the_head_of_the_new() {
        let mut old_sig = [0i16; 140];
        let mut new_sig = [0i16; 256];
        for (i, value) in old_sig.iter_mut().enumerate() {
            *value = i as i16 + 1;
        }
        for (i, value) in new_sig.iter_mut().enumerate() {
            *value = 1000 + i as i16;
        }
        let mut cur_sig = [0i16; 256];
        let (mut q_old, mut q_new) = (3i16, 3i16);
        delay_input_signal(
            &mut old_sig,
            &mut cur_sig,
            &mut new_sig,
            140,
            256,
            &mut q_old,
            &mut q_new,
        );
        // both signals are scaled by the same power of two (the new one peaks higher)
        assert_eq!(q_old, q_new);
        let shift = q_new - 3;
        assert!(shift > 0);
        assert_eq!(cur_sig[0], 1 << shift);
        assert_eq!(cur_sig[140], 1000 << shift);
        // the last 140 new samples are kept for the next frame
        assert_eq!(old_sig[0], new_sig[256 - 140]);
        assert_eq!(old_sig[139], new_sig[255]);
    }

    #[test]
    fn silence_is_scaled_by_the_full_headroom_without_overflow() {
        let mut old_sig = [0i16; 140];
        let mut new_sig = [0i16; 256];
        let mut cur_sig = [0i16; 256];
        let (mut q_old, mut q_new) = (0i16, 0i16);
        delay_input_signal(
            &mut old_sig,
            &mut cur_sig,
            &mut new_sig,
            140,
            256,
            &mut q_old,
            &mut q_new,
        );
        assert_eq!((q_old, q_new), (15, 15));
        assert!(cur_sig.iter().all(|&value| value == 0));
    }

    #[test]
    fn flat_band_energies_give_the_fixed_weights() {
        let energies = [1234i16; 14];
        let mut w_env = [0i16; 14];
        freq_weights(&energies, &W_NOR_FX, &mut w_env, 14);
        // max == min: tmp = 1.0 (Q15), w1 = 1.0 in Q13 (8192 rounded) times the fixed weight
        for (weight, fixed) in w_env.iter().zip(W_NOR_FX.iter()) {
            assert_eq!(*weight, mult_r(8192, *fixed));
        }
    }

    #[test]
    fn candidate_search_sorts_the_survivors_by_distortion() {
        let codebook: [i16; 8] = [0, 0, 10000, 10000, 1000, 1000, -500, 500];
        let mut index = [0i16; 3];
        let mut dist = [0i32; 3];
        vq_with_cand_w(
            &[1200, 1200],
            &codebook,
            2,
            4,
            &mut index,
            3,
            &mut dist,
            &[],
            false,
        );
        assert_eq!(index, [2, 0, 3]);
        assert!(dist[0] < dist[1] && dist[1] < dist[2]);
    }

    #[test]
    fn simple_search_replaces_its_input_by_the_winner_and_a_tie_keeps_the_first() {
        let codebook: [i16; 6] = [0, 0, 100, 100, 100, 100];
        let mut xy = [90i16, 95];
        assert_eq!(vq_simple_w(&mut xy, &codebook, &[], 2, 3, false), 1);
        assert_eq!(xy, [100, 100]);
    }

    #[test]
    fn weighted_search_prefers_the_heavily_weighted_dimension() {
        let codebook: [i16; 4] = [100, 0, 0, 100];
        // the same distance to both vectors, but only the first coordinate is weighted
        let mut xy = [50i16, 50];
        assert_eq!(vq_simple_w(&mut xy, &codebook, &[16384, 1], 2, 2, true), 0);
        assert_eq!(xy, [100, 0]);
    }
}
