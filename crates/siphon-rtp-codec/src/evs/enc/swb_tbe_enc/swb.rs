//! TS 26.442 `lib_enc/swb_tbe_enc_fx.c`: the SWB (and FB) TBE encoder (`swb_tbe_enc_fx`;
//! TS 26.445 §5.2.3.1). The reference function is split at its natural seams: the LPC analysis and
//! quantisation, the LSP interpolation and voice factor adjustment, the side information of the
//! 24.4 and 32 kbit/s modes, and the excitation, gain and frame-gain stages.
//!
//! `Overflow` and `Carry`: nothing in this function reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use super::gain::{estimate_shb_frame_gain, estimate_shb_gain_shape, pow_off_pk, SHB_OVERLAP_LEN};
use super::memory::{find_max_mem_enc, rescale_gen_shb_mem_enc};
use super::quant_gain::{
    closest_centroid, quant_shb_ener_sf, quant_shb_res_gshape, quantize_shb_framegain,
    quantize_shb_subgains,
};
use super::quant_lsf::{gain_fr_smooth_en, quant_bwe_lsf};
use crate::evs::basop::{l_extract_lc, mult_32_16, mult_32_32};
use crate::evs::cnst::{
    ACELP_16K40, ACELP_24K40, ACELP_32K, ACELP_9K60, FB_TBE, IND_SHB_VF, LPC_SHB_ORDER, L_FRAME,
    L_FRAME16K, L_LOOK_16K, L_SHB_LAHEAD, L_SUBFR16K, M, MODE2, NB_SUBFR16K, NL_BUFF_OFFSET,
    NUM_BITS_SHB_VF, NUM_Q_LSF, NUM_SHB_SUBFR, NUM_SHB_SUBGAINS, SWB_TBE, TRANSITION, VOICED,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::enr_1_az::enr_1_az;
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::lpc_tools::{autocorr, e_lpc_lev_dur};
use crate::evs::com::lsf_tools::{
    a2rc, e_lpc_a_lsp_conversion, e_lpc_f_lsp_a_conversion, e_lpc_lsf_lsp_conversion,
    e_lpc_lsp_lsf_conversion, lsp_weights, space_lsfs,
};
use crate::evs::com::math_op::{i_mult2, pow2};
use crate::evs::com::residu::residu3_10;
use crate::evs::com::swb_tbe_com::{gen_shaped_shb_excitation, post_short_term, swb_formant_fac};
use crate::evs::com::tools::{maximum_32, root_a, root_a_over_b, scale_sig, set16, sum2};
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::tfa_enc::tfa_calc_env;
use crate::evs::rom::{
    INTERPOL_FRAC_SHB, LPC_WEIGHTS_FX, SUBWIN_SHB_FX, SWB_TBE_LSFVQ_CBOOK_8B, WAC_SWB_H, WAC_SWB_L,
    WINDOW_SHB_FX, WIN_LPC_SHB_FX,
};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, l_abs, l_add, l_mac, l_msu, l_mult, l_shl, l_shr, l_sub, mult,
    mult_r, norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::oper_32b::{l_extract, mpy_32, mpy_32_16};
use crate::itu::stl2009::{i_mult, l_mac0, mac_r};

/// `L_LOOK_16k + L_SUBFR16k`: the past SHB speech kept between frames.
const PAST: usize = (L_LOOK_16K + L_SUBFR16K) as usize;
/// `L_LOOK_16k + L_SUBFR16k + L_FRAME16k`: the SHB speech buffer.
const BUFFER: usize = PAST + L_FRAME16K as usize;
/// `L_SUBFR16k + ana_align_delay[0]` with `ana_align_delay = -L_SHB_LAHEAD - NL_BUFF_OFFSET / 2`:
/// where the frame the gains are measured on starts in the buffer.
const FRAME_AT: usize = 54;
/// `L_FRAME16k + L_SHB_LAHEAD`
const SHAPED: usize = (L_FRAME16K + L_SHB_LAHEAD) as usize;
const ORDER: usize = LPC_SHB_ORDER as usize;
/// `LPC_SHB_ORDER + 1`
const LPC_LENGTH: usize = ORDER + 1;

/// What the LPC stage hands to the later ones.
struct ShbLpc {
    lpc_shb: [i16; LPC_LENGTH],
    lsf_shb: [i16; ORDER],
    lsf_shb_orig: [i16; ORDER],
    ma_lsp_shb_spacing: i16,
    fr_gain_attenuate: i16,
    fr_gain_smooth_en: i16,
}

/// The LPC analysis of the SHB target (10th order, 2nd when the LP gain is high), its LSP and LSF
/// conversion, the tonal-sound handling of the target (`gainFrSmooth_En_fx`) and the LSF
/// quantisation (an 8-bit vector at 9.6 kbit/s and in the RF frames, 21 bits otherwise).
fn swb_tbe_enc_lpc(st: &mut EncoderState, shb_old_speech: &mut [i16; BUFFER]) -> ShbLpc {
    let mut out = ShbLpc {
        lpc_shb: [0; LPC_LENGTH],
        lsf_shb: [0; ORDER],
        lsf_shb_orig: [0; ORDER],
        ma_lsp_shb_spacing: 0,
        fr_gain_attenuate: 0,
        fr_gain_smooth_en: 0,
    };
    let mut r_h = [0i16; ORDER + 2];
    let mut r_l = [0i16; ORDER + 2];
    let mut q_r: i16 = 0;
    let mut leps_p = [0i32; LPC_LENGTH];
    let mut lsp_shb = [0i16; ORDER];
    let mut weights_lsp = [0i16; ORDER];
    let mut q_out: i16 = 0;
    let low_rate = st.rf_mode != 0 || l_sub(st.total_brate, i32::from(ACELP_9K60)) == 0;

    // autocorrelation of the SHB speech for the 10th order LP analysis
    autocorr(
        shb_old_speech,
        LPC_SHB_ORDER + 1,
        &mut r_h,
        &mut r_l,
        &mut q_r,
        crate::evs::macros::ns2sa(16000, crate::evs::cnst::ACELP_LOOK_NS) + L_SUBFR16K + L_FRAME16K,
        &WIN_LPC_SHB_FX,
        0,
        1,
    );

    // spectral smoothing of the autocorrelation coefficients
    if low_rate {
        for i in 1..=ORDER {
            let l_tmp = mpy_32(r_h[i], r_l[i], WAC_SWB_H[i - 1], WAC_SWB_L[i - 1]);
            (r_h[i], r_l[i]) = l_extract(l_tmp);
        }
    }
    // the autocorrelation at 0 is made non-negative
    r_l[0] = r_l[0].max(1);
    e_lpc_lev_dur(
        &r_h,
        &r_l,
        &mut out.lpc_shb,
        Some(&mut leps_p),
        LPC_SHB_ORDER,
        None,
    ); // Q14
    {
        let mut lpc_shb1 = [0i16; M as usize + 1];
        // extend the LPC to the 16th order gain calculation
        lpc_shb1[..LPC_LENGTH].copy_from_slice(&out.lpc_shb);
        // estimate the LP gain
        let ener_g = enr_1_az(&lpc_shb1, 2 * crate::evs::cnst::L_SUBFR); // Q3
                                                                         // a high LP gain falls back to a second order analysis to avoid saturation
        if sub(ener_g, 256) > 0 {
            set16(&mut out.lpc_shb, 0, LPC_SHB_ORDER + 1);
            e_lpc_lev_dur(&r_h, &r_l, &mut out.lpc_shb, Some(&mut leps_p), 2, None);
        }
    }
    // E_LPC_lev_dur outputs Q14
    let shift = sub(norm_s(out.lpc_shb[0]), 2);
    scale_sig(&mut out.lpc_shb, LPC_SHB_ORDER + 1, shift);
    // expand the bandwidth of the LP coefficients
    if low_rate {
        for i in 1..=ORDER {
            out.lpc_shb[i] = mult_r(out.lpc_shb[i], LPC_WEIGHTS_FX[i]);
        }
    }

    // LPC (Q12) to LSP (Q15) to LSF (Q15)
    e_lpc_a_lsp_conversion(&out.lpc_shb, &mut lsp_shb, &st.prev_lsp_shb, LPC_SHB_ORDER);
    e_lpc_lsp_lsf_conversion(&lsp_shb, &mut out.lsf_shb, LPC_SHB_ORDER);

    // input signal filtering for tonal sounds in the high band, gain frame smoothing and
    // attenuation control
    let lpc_shb = out.lpc_shb;
    let lsf_shb = out.lsf_shb;
    gain_fr_smooth_en(
        st,
        shb_old_speech,
        FRAME_AT,
        &lpc_shb,
        &lsf_shb,
        &mut out.ma_lsp_shb_spacing,
        &mut out.fr_gain_attenuate,
        &mut out.fr_gain_smooth_en,
    );
    st.prev_lsp_shb = lsp_shb;
    out.lsf_shb_orig = out.lsf_shb;

    if low_rate {
        lsp_weights(&out.lsf_shb, &mut weights_lsp, LPC_SHB_ORDER, &mut q_out);
        // to compensate for the 1.1 weighting done inside lsp_weights
        weights_lsp[3] = mult_r(weights_lsp[3], 29789);
        weights_lsp[4] = mult_r(weights_lsp[4], 29789);
        // 8-bit VQ, 10 dimensions
        let index = closest_centroid(
            &out.lsf_shb,
            &weights_lsp,
            &SWB_TBE_LSFVQ_CBOOK_8B,
            256,
            LPC_SHB_ORDER,
        );
        let at = index as usize * ORDER;
        out.lsf_shb
            .copy_from_slice(&SWB_TBE_LSFVQ_CBOOK_8B[at..at + ORDER]);
        set16(&mut st.lsf_idx, 0, NUM_Q_LSF);
        st.lsf_idx[0] = index;
    } else {
        // LSF quantisation (21 bits); the reference passes the same array as input and output
        let unquantised = out.lsf_shb;
        quant_bwe_lsf(st, &unquantised, &mut out.lsf_shb);
    }
    // space the LSFs to assert a minimum distance
    space_lsfs(&mut out.lsf_shb, LPC_SHB_ORDER);
    out
}

/// What the LSP interpolation stage hands to the later ones.
struct ShbInterpolation {
    lsp_shb_1: [i16; ORDER],
    lsp_shb_2: [i16; ORDER],
    lsp_temp: [i16; ORDER],
    vf_modified: [i16; NB_SUBFR16K as usize],
    sd_uq_q: i16,
}

/// The distance of the quantised from the unquantised LSFs, the voice factor adjustment and the
/// LSP interpolation of the 13.2 and 16.4 kbit/s modes (weighted by the LSF spacing against the
/// previous frame's, unless the spectral tilt changed).
fn swb_tbe_enc_interpolation(
    st: &mut EncoderState,
    coder_type: i16,
    voice_factors: &[i16],
    lpc: &ShbLpc,
) -> ShbInterpolation {
    let lsf_shb = &lpc.lsf_shb;
    let mut out = ShbInterpolation {
        lsp_shb_1: [0; ORDER],
        lsp_shb_2: [0; ORDER],
        lsp_temp: [0; ORDER],
        vf_modified: [0; NB_SUBFR16K as usize],
        sd_uq_q: 0,
    };
    let mut lsf_diff = [0i16; ORDER];
    let mut w = [0i16; ORDER];
    let mut refl = [0i16; M as usize];

    // the voice factor adjustment and the gain frame attenuation factor
    let mut tmp = sub(lsf_shb[0], lpc.lsf_shb_orig[0]);
    let mut l_tmp = l_mult(tmp, tmp);
    for i in 1..ORDER {
        // the distance in LSFs between the unquantised and the quantised
        tmp = sub(lsf_shb[i], lpc.lsf_shb_orig[i]);
        l_tmp = l_mac(l_tmp, tmp, tmp);
    }
    out.sd_uq_q = round_word(l_tmp); // Q15

    // the voice factor modification limits spurious jumps in the middle of voiced sub-frames
    l_tmp = l_mult(voice_factors[0], 8192);
    l_tmp = l_mac(l_tmp, voice_factors[1], 8192);
    l_tmp = l_mac(l_tmp, voice_factors[2], 8192);
    let mean_vf = mac_r(l_tmp, voice_factors[3], 8192);
    out.vf_modified
        .copy_from_slice(&voice_factors[..NB_SUBFR16K as usize]);
    if sub(coder_type, VOICED) == 0 || sub(mean_vf, 13107) > 0 {
        for i in 1..crate::evs::cnst::NB_SUBFR as usize {
            l_tmp = l_mult(voice_factors[i], 26214);
            out.vf_modified[i] = mac_r(l_tmp, voice_factors[i - 1], 6554);
        }
        if sub(st.l_frame, L_FRAME) != 0 {
            l_tmp = l_mult(voice_factors[4], 26214);
            out.vf_modified[4] = mac_r(l_tmp, voice_factors[3], 6554);
        }
    }

    // the quantised LSFs to LSPs for the interpolation
    e_lpc_lsf_lsp_conversion(lsf_shb, &mut out.lsp_shb_2, LPC_SHB_ORDER);
    if sub(st.last_extl, SWB_TBE) == 0 || sub(st.last_extl, FB_TBE) == 0 {
        // the SHB LSPs of the previous frame for the interpolation
        out.lsp_shb_1 = st.swb_lsp_prev_interp;
    } else {
        // the current frame's LSPs: no interpolation
        out.lsp_shb_1 = out.lsp_shb_2;
    }
    lsf_diff[0] = 16384; // Q15
    lsf_diff[ORDER - 1] = 16384;
    for i in 1..ORDER - 1 {
        lsf_diff[i] = sub(lsf_shb[i], lsf_shb[i - 1]);
    }
    a2rc(&st.cur_sub_aq, 1, &mut refl, M);

    // LSP interpolation for 13.2 and 16.4 kbit/s:
    // tilt_para = 6.6956 * (1 + refl[0])^2 - 3.8714 * (1 + refl[0]) + 1.3041
    tmp = add(16384, shr(refl[0], 1)); // Q14
    let mut tmp1 = mult(27425, tmp); // Q11
    tmp1 = mult(tmp1, tmp);
    let tmp2 = shr(mult(31715, tmp), 2); // Q11
    let tilt_para = add(sub(tmp1, tmp2), 1335); // Q10

    if sub(st.last_extl, SWB_TBE) != 0 {
        for i in 1..ORDER - 1 {
            st.prev_lsf_diff[i - 1] = mult(lsf_diff[i], 16384); // Q15
        }
    }
    if l_sub(st.total_brate, i32::from(ACELP_16K40)) <= 0 {
        if !(sub(st.prev_tilt_para, 5120) > 0
            && (sub(coder_type, TRANSITION) == 0 || sub(tilt_para, 1024) < 0))
            && !((sub(st.prev_tilt_para, 3072) < 0 && sub(st.prev_coder_type, VOICED) >= 0)
                && sub(tilt_para, 5120) > 0)
        {
            for i in 1..ORDER - 1 {
                if sub(lsf_diff[i], st.prev_lsf_diff[i - 1]) < 0 {
                    tmp = mult(26214, lsf_diff[i]);
                    tmp = div_s(tmp, st.prev_lsf_diff[i - 1]);
                } else {
                    tmp = mult(26214, st.prev_lsf_diff[i - 1]);
                    tmp = div_s(tmp, lsf_diff[i]);
                }
                // s_min(tmp, 32767) of a Word16 is the identity
                w[i] = tmp.max(16384);
            }
            w[0] = w[1];
            w[ORDER - 1] = w[ORDER - 2];
            for i in 0..ORDER {
                tmp1 = mult(out.lsp_shb_1[i], sub(32767, w[i]));
                let tmp2 = mult(out.lsp_shb_2[i], w[i]);
                out.lsp_temp[i] = add(tmp1, tmp2);
            }
        } else {
            out.lsp_temp = out.lsp_shb_2;
        }
    }
    st.prev_lsf_diff[..ORDER - 2].copy_from_slice(&lsf_diff[1..ORDER - 1]);
    st.prev_tilt_para = tilt_para;
    out
}

/// What the 24.4 / 32 kbit/s side information stage hands to the excitation stage.
struct ShbSideInfo {
    /// The interpolated LSPs of the last sub-frame, which the reference leaves in `lsp_temp`.
    lsp_temp: [i16; ORDER],
    lpc_shb_sf: [i16; 4 * LPC_LENGTH],
    shb_ener_sf_q31: i32,
    shb_res: [i16; L_FRAME16K as usize],
    shb_res_gshape: [i16; NB_SUBFR16K as usize],
}

/// The side information of the 24.4 and 32 kbit/s modes: the four sub-frame LPCs of the
/// interpolated LSPs, the quantised energy of the target and the quantised gain shapes of the
/// residual in the four-LPC domain.
fn swb_tbe_enc_side_info(
    st: &mut EncoderState,
    shb_old_speech: &[i16; BUFFER],
    q_shb: i16,
    lsp_shb_2: &[i16; ORDER],
    lsp_shb_1: &[i16; ORDER],
) -> ShbSideInfo {
    let mut out = ShbSideInfo {
        lsp_temp: [0; ORDER],
        lpc_shb_sf: [0; 4 * LPC_LENGTH],
        shb_ener_sf_q31: 0,
        shb_res: [0; L_FRAME16K as usize],
        shb_res_gshape: [0; NB_SUBFR16K as usize],
    };
    let mut shb_res_gshape_32 = [0i32; NB_SUBFR16K as usize];

    // SHB LSP interpolation
    let mut at = 0usize;
    for j in 0..4usize {
        for i in 0..ORDER {
            let l_tmp = l_mult(lsp_shb_1[i], INTERPOL_FRAC_SHB[at]);
            out.lsp_temp[i] = mac_r(l_tmp, lsp_shb_2[i], INTERPOL_FRAC_SHB[at + 1]);
        }
        at += 2;
        let tmp = i_mult2(j as i16, LPC_SHB_ORDER + 1) as usize;
        // the LSPs to LPC coefficients for the SHB synthesis
        e_lpc_f_lsp_a_conversion(&out.lsp_temp, &mut out.lpc_shb_sf[tmp..], LPC_SHB_ORDER);
        // the LPCs to Q12
        let shift = sub(norm_s(out.lpc_shb_sf[tmp]), 2);
        scale_sig(&mut out.lpc_shb_sf[tmp..], LPC_SHB_ORDER + 1, shift);
    }

    // the SHB energy: 0.003125 * sum2_f(shb_frame + L_SHB_LAHEAD, 320)
    for i in L_SHB_LAHEAD as usize..SHAPED {
        let sample = shb_old_speech[FRAME_AT + i];
        out.shb_ener_sf_q31 = l_mac0(out.shb_ener_sf_q31, sample, sample); // 2 * Q_shb
    }
    out.shb_ener_sf_q31 = mult_32_16(out.shb_ener_sf_q31, 102); // 0.003125 in Q15
    out.shb_ener_sf_q31 = l_add(1, out.shb_ener_sf_q31);
    quant_shb_ener_sf(st, &mut out.shb_ener_sf_q31, 2 * q_shb);

    // the residual through the four sub-frame LPCs
    let frame = FRAME_AT + L_SHB_LAHEAD as usize;
    for k in 0..4usize {
        residu3_10(
            &out.lpc_shb_sf[k * LPC_LENGTH..],
            shb_old_speech,
            frame + 80 * k,
            &mut out.shb_res[80 * k..],
            80,
            0,
        );
    }
    // the gain shapes of the residual; shb_res in Q_shb
    for i in 0..NB_SUBFR16K as usize {
        shb_res_gshape_32[i] = sum2(&out.shb_res[i * 64..], 64); // 2 * Q_shb + 1
    }
    let mut l_max_gain: i32 = 0;
    let _ = maximum_32(&shb_res_gshape_32, NB_SUBFR16K, &mut l_max_gain);
    // 1 / L_tmp, with L_tmp in 2 * Q_shb + 1; a zero denominator gives 0
    let mut recip: i16 = 0;
    let mut q_recip: i16 = 0;
    if l_max_gain != 0 {
        let exp = norm_l(l_max_gain);
        let tmp = extract_h(l_shl(l_max_gain, exp));
        recip = div_s(16384, tmp);
        q_recip = 31 - (exp - 14);
    }
    for i in 0..NB_SUBFR16K as usize {
        let l_tmp1 = mult_32_16(shb_res_gshape_32[i], recip); // Q_recip + 1 - 16
        let mut exp: i16 = 0;
        let l_tmp = root_a(l_tmp1, q_recip + 1 - 16, &mut exp);
        out.shb_res_gshape[i] = round_word(l_shl(l_tmp, exp - 1)); // Q14
    }
    quant_shb_res_gshape(st, &mut out.shb_res_gshape);
    out
}

/// The log ratio `ln(gain / previous_gain)` (Q10) of two SHB gains, 0 when either is zero.
fn swb_log_gain_ratio(gain: i16, previous: i16) -> i16 {
    if gain != 0 && previous != 0 {
        let exp = norm_s(previous);
        let tmp = div_s(shl(1, sub(14, exp)), previous);
        let l_tmp = l_mult(gain, tmp); // Q(30 - exp)
        let exp1 = norm_l(l_tmp);
        let frac = log2_norm_lc(l_shl(l_tmp, exp1));
        let exp1 = sub(exp, exp1);
        let l_tmp = mpy_32_16(exp1, frac, 22713);
        round_word(l_shl(l_tmp, 10))
    } else {
        0
    }
}

/// `feedback = 0.4 / (1 + 0.5 * sum of the squared log gain ratios)` (Q15).
fn swb_feedback(gain_shape: &[i16], prev_gain_shape: i16) -> i16 {
    let mut temp_swb_fac = swb_log_gain_ratio(gain_shape[0], prev_gain_shape);
    let mut l_feedback = crate::itu::stl2009::l_mult0(temp_swb_fac, temp_swb_fac);
    for i in 1..NUM_SHB_SUBGAINS as usize {
        temp_swb_fac = swb_log_gain_ratio(gain_shape[i], gain_shape[i - 1]);
        l_feedback = l_mac(l_feedback, temp_swb_fac, temp_swb_fac);
    }
    let l_tmp = l_add(l_shr(l_feedback, 1), l_shl(1, 21)); // Q21
    if l_tmp != 0 {
        let mut exp = norm_l(l_tmp);
        let tmp = extract_h(l_shl(l_tmp, exp));
        exp = sub(sub(30, exp), 21);
        let tmp = div_s(16384, tmp); // Q(15 + exp)
        round_word(l_shr(l_mult(13107, tmp), exp)) // Q15
    } else {
        8738 // Q15
    }
}

/// `swb_tbe_enc_fx`: the SWB (and FB) TBE encoder. From the 6 to 14 kHz target `shb_speech` (320
/// samples at 16 kHz, Q`q_shb`) and the extended excitation `bwe_exc_extended` (640 samples,
/// Q`2 * q_new`) it codes the LSFs, the sub-frame gains and the frame gain of the high band into
/// the list of indices, keeping the synthesis state in `st`. `voice_factors` has five entries,
/// `voicing` three (Q15), `pitch_buf` four (Q6). `white_exc16k` receives the shaped white
/// excitation for the FB TBE at `q_white_exc`.
pub fn swb_tbe_enc(
    st: &mut EncoderState,
    coder_type: i16,
    shb_speech: &[i16],
    bwe_exc_extended: &[i32],
    voice_factors: &[i16],
    white_exc16k: &mut [i16],
    q_white_exc: &mut i16,
    q_new: i16,
    q_shb: i16,
    voicing: &[i16],
    pitch_buf: &[i16],
) {
    let mut shb_old_speech = [0i16; BUFFER];
    let mut bwe_exc_extended_16 = [0i16; 640 + NL_BUFF_OFFSET as usize];
    let mut shaped_shb_excitation = [0i16; SHAPED];
    let mut shaped_shb_excitation_temp = [0i16; L_FRAME16K as usize];
    let mut gain_shape = [0i16; NUM_SHB_SUBFR as usize];

    // the speech buffers for the TBE processing
    shb_old_speech[..PAST].copy_from_slice(&st.old_speech_shb);
    shb_old_speech[PAST..].copy_from_slice(&shb_speech[..L_FRAME16K as usize]);
    st.old_speech_shb
        .copy_from_slice(&shb_old_speech[L_FRAME16K as usize..L_FRAME16K as usize + PAST]);

    let lpc = swb_tbe_enc_lpc(st, &mut shb_old_speech);
    let interpolation = swb_tbe_enc_interpolation(st, coder_type, voice_factors, &lpc);
    let ShbLpc {
        mut lpc_shb,
        ma_lsp_shb_spacing,
        fr_gain_attenuate,
        fr_gain_smooth_en,
        ..
    } = lpc;
    let ShbInterpolation {
        lsp_shb_1,
        lsp_shb_2,
        mut lsp_temp,
        mut vf_modified,
        sd_uq_q,
    } = interpolation;

    let mut side = ShbSideInfo {
        lsp_temp: [0; ORDER],
        lpc_shb_sf: [0; 4 * LPC_LENGTH],
        shb_ener_sf_q31: 0,
        shb_res: [0; L_FRAME16K as usize],
        shb_res_gshape: [0; NB_SUBFR16K as usize],
    };
    if l_sub(st.total_brate, i32::from(ACELP_24K40)) == 0
        || l_sub(st.total_brate, i32::from(ACELP_32K)) == 0
    {
        side = swb_tbe_enc_side_info(st, &shb_old_speech, q_shb, &lsp_shb_2, &lsp_shb_1);
        lsp_temp = side.lsp_temp;
    }

    // for 13.2 and 16.4 kbit/s
    e_lpc_f_lsp_a_conversion(&lsp_temp, &mut lpc_shb, LPC_SHB_ORDER);
    let shift = sub(norm_s(lpc_shb[0]), 2);
    scale_sig(&mut lpc_shb, LPC_SHB_ORDER + 1, shift); // Q12
                                                       // save the SWB LSPs of the current frame for the interpolation
    st.swb_lsp_prev_interp = lsp_shb_2;

    // memory rescaling: the optimum Q_bwe_exc
    let mut l_max_exc: i32 = 0;
    for &value in &bwe_exc_extended[..640] {
        l_max_exc = l_max_exc.max(l_abs(value));
    }
    let mut q_bwe_exc = norm_l(l_max_exc);
    if l_max_exc == 0 {
        q_bwe_exc = 31;
    }
    q_bwe_exc = add(q_bwe_exc, add(q_new, q_new));
    // outliers in the memories of the previous frame bound the rescaling to avoid saturation
    let (mut n_mem, mut n_mem2) = (0i16, 0i16);
    find_max_mem_enc(st, &mut n_mem, &mut n_mem2);
    let limit = add(st.prev_q_bwe_exc, n_mem);
    if sub(q_bwe_exc, limit) > 0 {
        q_bwe_exc = limit;
    }
    // rescale the memories if Q_bwe_exc differs from the previous frame's
    let mut sc = sub(q_bwe_exc, st.prev_q_bwe_exc);
    if sc != 0 {
        rescale_gen_shb_mem_enc(st, sc);
    }
    // the extended excitation to 16 bits with the dynamic norm
    bwe_exc_extended_16[..NL_BUFF_OFFSET as usize].copy_from_slice(&st.old_bwe_exc_extended);
    sc = sub(q_bwe_exc, add(q_new, q_new));
    for i in 0..640 {
        bwe_exc_extended_16[i + NL_BUFF_OFFSET as usize] =
            round_word(l_shl(bwe_exc_extended[i], sc));
    }
    st.old_bwe_exc_extended
        .copy_from_slice(&bwe_exc_extended_16[640..640 + NL_BUFF_OFFSET as usize]);
    // state_syn_shbexc is kept at prev_Q_bwe_syn for 24.4 / 32 kbit/s, at Q_bwe_exc otherwise
    shaped_shb_excitation[..L_SHB_LAHEAD as usize].copy_from_slice(&st.state_syn_shbexc);
    st.prev_q_bwe_exc = q_bwe_exc;
    // Q_bwe_exc reflecting the single precision dynamic norm-ed buffers from here
    q_bwe_exc = sub(q_bwe_exc, 16);

    let mut q_bwe_exc_fb = st.prev_q_bwe_exc_fb;
    // the post-filter's formant strength
    let formant_fac = swb_formant_fac(lpc_shb[1], &mut st.tilt_mem);
    // the 6 to 14 kHz SHB excitation from the ACELP core excitation
    let mut vf_ind: i16 = 20;
    gen_shaped_shb_excitation(
        &mut shaped_shb_excitation,
        L_SHB_LAHEAD as usize,
        &lpc_shb,
        white_exc16k,
        &mut st.mem_csfilt,
        &mut st.mem_gen_sh_bexc_filt_down_shb,
        &mut st.state_lpc_syn,
        coder_type,
        &bwe_exc_extended_16,
        &mut st.bwe_seed,
        &mut vf_modified,
        st.extl,
        &mut st.tbe_demph,
        &mut st.tbe_premph,
        &side.lpc_shb_sf,
        side.shb_ener_sf_q31,
        &side.shb_res_gshape,
        &side.shb_res,
        &mut vf_ind,
        formant_fac,
        &mut st.fb_state_lpc_syn,
        &mut st.fb_tbe_demph,
        &mut q_bwe_exc,
        &mut q_bwe_exc_fb,
        q_shb,
        n_mem2,
        st.prev_q_bwe_syn,
        st.total_brate,
        0,
    );
    *q_white_exc = q_bwe_exc_fb;
    if sub(st.extl, FB_TBE) == 0 {
        st.prev_q_bwe_exc_fb = q_bwe_exc_fb;
    } else {
        // indirectly a reset of the FB memories for the next frame: rescaling them would give 0
        // for such a high previous Q (31 + the 20 of the shift before the de-emphasis)
        st.prev_q_bwe_exc_fb = 51;
    }
    if l_sub(st.total_brate, i32::from(ACELP_24K40)) == 0
        || l_sub(st.total_brate, i32::from(ACELP_32K)) == 0
    {
        if sub(st.codec_mode, MODE2) == 0 {
            st.idx_mix_fac = vf_ind;
        } else {
            push_indice(st, IND_SHB_VF, vf_ind as u16, NUM_BITS_SHB_VF);
        }
    }

    for i in 0..ORDER {
        st.mem_stp_swb[i] = shl(st.mem_stp_swb[i], sub(q_bwe_exc, st.prev_q_bwe_syn));
    }
    let mut i = 0usize;
    while i < L_FRAME16K as usize {
        post_short_term(
            &shaped_shb_excitation,
            L_SHB_LAHEAD as usize + i,
            &lpc_shb,
            &mut shaped_shb_excitation_temp[i..],
            &mut st.mem_stp_swb,
            st.ptr_mem_stp_swb,
            &mut st.gain_prec_swb,
            &mut st.mem_zero_swb,
            formant_fac,
        );
        i += L_SUBFR16K as usize;
    }
    shaped_shb_excitation[L_SHB_LAHEAD as usize..L_SHB_LAHEAD as usize + L_FRAME16K as usize]
        .copy_from_slice(&shaped_shb_excitation_temp);

    swb_tbe_enc_excitation_continuity(&mut shaped_shb_excitation, q_bwe_exc, voice_factors[0]);

    // update the SHB excitation
    st.state_syn_shbexc.copy_from_slice(
        &shaped_shb_excitation[L_FRAME16K as usize..L_FRAME16K as usize + L_SHB_LAHEAD as usize],
    );

    // estimate the gain shape parameter
    let mut n_subfr_saturation: i16 = 0;
    estimate_shb_gain_shape(
        SHB_OVERLAP_LEN,
        &shb_old_speech[FRAME_AT..],
        q_shb,
        &shaped_shb_excitation,
        q_bwe_exc,
        &mut gain_shape,
        &SUBWIN_SHB_FX,
        Some(&mut n_subfr_saturation),
    );

    // gain shape bandwidth switching / high band low energy fix
    if sub(st.cldfb_hblt, 8192) < 0 {
        // not much high band past 10 kHz: the temporal resolution is coarse, so the dynamic range
        // is reduced: GainShape = 0.315 + 0.1 * GainShape
        for value in &mut gain_shape[..NUM_SHB_SUBGAINS as usize] {
            *value = mac_r(676457349, 3277, *value);
        }
    }

    // gain frame adjustment factor
    let feedback = swb_feedback(&gain_shape, st.prev_swb_gain_shape);

    // the voicing in Q15
    let mut l_tmp = l_mult(voicing[0], 8192);
    l_tmp = l_mac(l_tmp, voicing[1], 8192);
    l_tmp = l_mac(l_tmp, voicing[2], 8192);
    let sum1 = round_word(l_tmp); // Q13
    let tmp = add(sum1, 1); // to ensure the change is bit-exact
                            // voice_factors in Q15
    l_tmp = l_mult(voice_factors[0], 8192);
    l_tmp = l_mac(l_tmp, voice_factors[1], 8192);
    l_tmp = l_mac(l_tmp, voice_factors[2], 8192);
    l_tmp = l_mac(l_tmp, voice_factors[3], 8192);
    let sum2_vf = round_word(l_tmp); // Q13
    let tmp1 = sum2_vf;
    if sub(fr_gain_attenuate, 1) == 0 || (sub(tmp, 19661) > 0 && sub(tmp1, 6554) > 0) {
        let mut temp_swb_fac = st.prev_swb_gain_shape;
        for i in 0..NUM_SHB_SUBGAINS as usize {
            // GainShape = (1 - feedback) * GainShape + feedback * temp_swb_fac
            gain_shape[i] = round_word(l_mac(
                l_mult(sub(32767, feedback), gain_shape[i]),
                feedback,
                temp_swb_fac,
            ));
            temp_swb_fac = gain_shape[i];
        }
    }
    st.prev_swb_gain_shape = gain_shape[3];

    // the power of the gains away from the peak gain prior to quantisation
    let p2m_in = pow_off_pk(&gain_shape, NUM_SHB_SUBGAINS, 1);
    // quantisation of the gain shape parameter
    let extl = st.extl;
    quantize_shb_subgains(st, &mut gain_shape, extl);
    // the power of the gains away from the peak gain after quantisation
    let p2m_out = pow_off_pk(&gain_shape, NUM_SHB_SUBFR, 4);

    // estimate the gain parameter
    let mut gain_frame: i32 = 0;
    estimate_shb_frame_gain(
        SHB_OVERLAP_LEN,
        &shb_old_speech[FRAME_AT..],
        q_shb,
        &shaped_shb_excitation,
        q_bwe_exc,
        &gain_shape,
        &mut gain_frame,
        &WINDOW_SHB_FX,
        &SUBWIN_SHB_FX,
        n_subfr_saturation,
    );
    if sub(st.tec_tfa, 1) == 0 {
        tfa_calc_env(&shb_old_speech[FRAME_AT..], &mut st.tfa_enr);
    }

    // a big difference in the power of the gains away from the peak gain due to poor quantisation
    // suppresses the energy of the high band
    if l_sub(p2m_out, l_shl(p2m_in, 1)) > 0 {
        let mut exp_out: i16 = 0;
        let l_tmp = root_a_over_b(p2m_in, 28, p2m_out, 29, &mut exp_out);
        gain_frame = l_shl(mult_32_32(gain_frame, l_tmp), exp_out); // Q18
    }
    swb_tbe_enc_frame_gain_control(
        st,
        &mut gain_frame,
        fr_gain_attenuate,
        fr_gain_smooth_en,
        ma_lsp_shb_spacing,
        feedback,
    );

    // gain attenuation when the SWB LSF quantisation error exceeds a threshold
    let mut tmp = mult_r(25600, sd_uq_q); // Q6
    let tmp1 = if sub(st.l_frame, L_FRAME) == 0 {
        mult_r(6554, tmp) // 0.2
    } else {
        mult_r(3277, tmp) // 0.1
    };
    let mut l_sd = l_msu(8192, tmp1, tmp); // 1.0 in Q13
                                           // sd_uq_q = max(min(sd_uq_q, 1.0), 0.5)
    l_sd = l_sd.min(8192);
    l_sd = l_sd.max(4096); // Q13

    // pitBufAvg = 0.0025 * sum_f(pitch_buf, 4); pitch_buf: Q6
    let mut pit_buf_avg = mult_r(pitch_buf[0], 1311);
    pit_buf_avg = add(pit_buf_avg, mult_r(pitch_buf[1], 1311));
    pit_buf_avg = add(pit_buf_avg, mult_r(pitch_buf[2], 1311));
    pit_buf_avg = add(pit_buf_avg, mult_r(pitch_buf[3], 1311)); // Q10
                                                                // voicingBufAvg = (sum_f(voice_factors, 4) > 0.6) ? 0.333 : 0.1667
    let mut tmp2: i16 = 5462; // 0.1667 in Q15
    if sub(sum2_vf, 4915) > 0 {
        tmp2 = 10912; // 0.333 in Q15
    }
    let voicing_buf_avg = shl(mult(tmp2, sum1), 2); // Q15
                                                    // max(min(sd_uq_q * pitBufAvg / voicingBufAvg, 1.0), 0.6)
    tmp = 32767;
    if voicing_buf_avg > 0 {
        let exp = norm_s(voicing_buf_avg);
        tmp = div_s(shl(1, sub(14, exp)), voicing_buf_avg); // (14 - exp)
        l_sd = mult_32_16(l_sd, pit_buf_avg); // Q8
        l_sd = mult_32_16(l_sd, tmp); // Q(7 - exp)
        tmp = round_word(l_shl(l_sd, 31 - (7 - exp))); // Q15
    }
    // s_min(tmp, 1.0) of a Word16 is the identity
    tmp = tmp.max(19661);
    gain_frame = mult_32_16(gain_frame, tmp); // Q18
    if sub(st.l_frame, L_FRAME16K) == 0 || sub(st.rf_mode, 1) == 0 {
        // compensate for the energy increase mismatch due to memory-less synthesis
        gain_frame = mult_32_16(gain_frame, 27853); // 0.85 in Q15
    }

    // quantisation of the frame gain parameter
    let mut rf_gain_frame_ind = st.rf_bwe_gain_fr_ind;
    quantize_shb_framegain(st, &mut gain_frame, extl, 0, &mut rf_gain_frame_ind);
    st.rf_bwe_gain_fr_ind = rf_gain_frame_ind;

    // scale the excitation for the FB TBE
    if sub(st.extl, FB_TBE) == 0 {
        swb_tbe_enc_fb_white_excitation(gain_frame, &gain_shape, white_exc16k, q_white_exc);
    }
    st.prev_q_bwe_syn = q_bwe_exc;
}

/// The continuity of the post-filtered excitation across the frame start: the first
/// `L_SHB_LAHEAD` samples are scaled so that their energy matches the following 30, then the next
/// ten are cross-faded into the filtered signal's gain.
fn swb_tbe_enc_excitation_continuity(
    shaped_shb_excitation: &mut [i16; SHAPED],
    q_bwe_exc: i16,
    voice_factor0: i16,
) {
    let la = L_SHB_LAHEAD as usize;
    let tmp = sub(shl(q_bwe_exc, 1), 31);
    let mut prev_pow = l_shl(21475, tmp); // 2 * Q_bwe_exc
    let mut curr_pow = l_shl(21475, tmp);
    for i in 0..la + 10 {
        prev_pow = l_mac0(prev_pow, shaped_shb_excitation[i], shaped_shb_excitation[i]);
        curr_pow = l_mac0(
            curr_pow,
            shaped_shb_excitation[i + la + 10],
            shaped_shb_excitation[i + la + 10],
        );
    }
    if sub(voice_factor0, 24576) > 0 {
        curr_pow = l_shr(curr_pow, 2); // scale by 0.25
    }
    let mut exp: i16 = 0;
    let mut l_scale = root_a_over_b(
        curr_pow,
        shl(q_bwe_exc, 1),
        prev_pow,
        shl(q_bwe_exc, 1),
        &mut exp,
    );
    for sample in shaped_shb_excitation[..la].iter_mut() {
        let l_tmp = mult_32_16(l_scale, *sample); // Q(16 - exp + Q_bwe_exc)
        *sample = round_word(l_shl(l_tmp, exp)); // Q_bwe_exc
    }
    if exp < 0 {
        l_scale = l_shl(l_scale, exp);
        exp = 0;
    }
    for i in la..la + 10 {
        let mut tmp = i_mult(sub(i as i16, 19), 3277); // Q15
        let l_tmp1 = mult_32_16(l_shl(1, sub(31, exp)), tmp); // Q(31 - exp)
        tmp = sub(32767, tmp);
        l_scale = l_add(mult_32_16(l_scale, tmp), l_tmp1);
        let l_tmp = mult_32_16(l_scale, shaped_shb_excitation[i]);
        shaped_shb_excitation[i] = round_word(l_shl(l_tmp, exp)); // Q_bwe_exc
    }
}

/// The frame gain smoothing and attenuation controls: smoothing towards the previous frame's gain,
/// the attenuation for a tight LSP spacing and the release after an attenuated frame.
fn swb_tbe_enc_frame_gain_control(
    st: &mut EncoderState,
    gain_frame: &mut i32,
    fr_gain_attenuate: i16,
    fr_gain_smooth_en: i16,
    ma_lsp_shb_spacing: i16,
    feedback: i16,
) {
    if sub(fr_gain_smooth_en, 1) == 0 && l_sub(st.prev_gain_fr_shb, *gain_frame) < 0 {
        *gain_frame = l_add(l_shr(st.prev_gain_fr_shb, 1), l_shr(*gain_frame, 1));
        // Q18
    }
    if sub(fr_gain_attenuate, 1) == 0 && sub(ma_lsp_shb_spacing, 79) <= 0 {
        let exp1 = norm_l(*gain_frame);
        let mut frac = log2_norm_lc(l_shl(*gain_frame, exp1));
        let mut exp = sub(30, add(exp1, 21));
        let l_tmp = mpy_32_16(exp, frac, 26214); // Q16
        (exp, frac) = l_extract_lc(l_tmp);
        *gain_frame = pow2(30, frac);
        exp = sub(exp, 30);
        *gain_frame = l_shl(*gain_frame, exp + 18); // Q18
    } else if sub(st.prev_fr_gain_atten, 1) == 0
        && l_sub(mult_32_16(*gain_frame, 10923), st.prev_gain_fr_shb) > 0
    {
        // GainFrame *= (0.8 + 0.5 * feedback)
        let tmp = add(26214, mult_r(feedback, 16384));
        *gain_frame = mult_32_16(*gain_frame, tmp); // Q18
    }
    st.prev_fr_gain_atten = fr_gain_attenuate;
    st.prev_gain_fr_shb = *gain_frame; // Q18
}

/// The FB TBE's white excitation: scaled by the frame and sub-frame gains and normalised to its
/// own headroom; `q_white_exc` follows.
fn swb_tbe_enc_fb_white_excitation(
    gain_frame: i32,
    gain_shape: &[i16],
    white_exc16k: &mut [i16],
    q_white_exc: &mut i16,
) {
    let mut tmp = norm_l(gain_frame);
    if gain_frame == 0 {
        tmp = 31;
    }
    let l_tmp = l_shl(gain_frame, tmp); // 18 + tmp
    let mut tmp1: i16 = 0;
    for i in 0..L_FRAME16K as usize {
        let l_tmp1 = mult_32_16(
            l_tmp,
            gain_shape[(NUM_SHB_SUBFR as usize * i) / L_FRAME16K as usize],
        ); // 18 + tmp + 15 - 15
           // 18 + tmp + Q_white_exc - 15 - 16
        white_exc16k[i] = round_word(mult_32_16(l_tmp1, white_exc16k[i]));
        tmp1 = tmp1.max(abs_s(white_exc16k[i]));
    }
    *q_white_exc = sub(add(*q_white_exc, tmp), 13); // Q_white_exc + 18 + tmp - 15 - 16
    let mut tmp = norm_s(tmp1);
    if tmp1 == 0 {
        tmp = 15;
    }
    for sample in &mut white_exc16k[..L_FRAME16K as usize] {
        *sample = shl(*sample, sub(tmp, 1));
    }
    *q_white_exc = sub(add(*q_white_exc, tmp), 1);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh(total_brate: i32) -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        crate::evs::com::bitstream::reset_indices_enc(&mut st);
        st.codec_mode = 1;
        st.l_frame = 256;
        st.extl = SWB_TBE;
        st.total_brate = total_brate;
        st.cur_sub_aq[0] = 4096;
        st.cldfb_hblt = 8192;
        crate::evs::enc::swb_tbe_enc::init_swb_enc_buffer(&mut st);
        crate::evs::enc::swb_tbe_enc::reset_shb_buffer_enc(&mut st);
        st
    }

    fn signal(length: usize, seed: i32, amplitude: i32) -> Vec<i16> {
        (0..length)
            .map(|i| {
                ((((i as i32) * 7919 + seed * 104_729) % 4001 - 2000) * amplitude / 2000) as i16
            })
            .collect()
    }

    #[test]
    fn a_13k2_frame_pushes_the_lsf_gain_shape_and_frame_gain_indices() {
        let mut st = fresh(13200);
        let excitation: Vec<i32> = (0..640).map(|i| ((i * 331) % 20001 - 10000) * 64).collect();
        let mut white = [0i16; 320];
        let mut q_white = 0;
        swb_tbe_enc(
            &mut st,
            1,
            &signal(320, 3, 3000),
            &excitation,
            &[16384; 5],
            &mut white,
            &mut q_white,
            0,
            0,
            &[20000; 3],
            &[64 * 80; 4],
        );
        assert_eq!(
            st.ind_list[crate::evs::cnst::IND_SHB_LSF as usize].nb_bits,
            4
        );
        assert_eq!(
            st.ind_list[crate::evs::cnst::IND_SHB_SUBGAIN as usize].nb_bits,
            5
        );
        assert_eq!(
            st.ind_list[crate::evs::cnst::IND_SHB_FRAMEGAIN as usize].nb_bits,
            5
        );
        assert_eq!(st.prev_q_bwe_exc_fb, 51);
        assert!(st.prev_swb_gain_shape > 0);
        assert!(st.prev_gain_fr_shb > 0);
    }

    #[test]
    fn the_24k4_mode_adds_the_energy_residual_gains_and_mixing_factor_indices() {
        let mut st = fresh(24400);
        let excitation: Vec<i32> = (0..640).map(|i| ((i * 211) % 10001 - 5000) * 128).collect();
        let mut white = [0i16; 320];
        let mut q_white = 0;
        swb_tbe_enc(
            &mut st,
            1,
            &signal(320, 5, 3000),
            &excitation,
            &[16384; 5],
            &mut white,
            &mut q_white,
            0,
            0,
            &[20000; 3],
            &[64 * 80; 4],
        );
        assert_eq!(
            st.ind_list[crate::evs::cnst::IND_SHB_ENER_SF as usize].nb_bits,
            6
        );
        assert_eq!(
            st.ind_list[crate::evs::cnst::IND_SHB_RES_GS1 as usize].nb_bits,
            3
        );
        assert_eq!(st.ind_list[IND_SHB_VF as usize].nb_bits, 3);
    }

    #[test]
    fn the_9k6_mode_uses_the_8_bit_lsf_vector_kept_in_the_state() {
        let mut st = fresh(9600);
        let excitation: Vec<i32> = (0..640).map(|i| ((i * 97) % 10001 - 5000) * 128).collect();
        let mut white = [0i16; 320];
        let mut q_white = 0;
        swb_tbe_enc(
            &mut st,
            1,
            &signal(320, 9, 3000),
            &excitation,
            &[16384; 5],
            &mut white,
            &mut q_white,
            0,
            0,
            &[20000; 3],
            &[64 * 80; 4],
        );
        assert!(st.lsf_idx[0] >= 0 && st.lsf_idx[0] < 256);
        assert_eq!(&st.lsf_idx[1..], &[0; 4]);
        assert_eq!(
            st.ind_list[crate::evs::cnst::IND_SHB_LSF as usize].nb_bits,
            -1
        );
    }
}
