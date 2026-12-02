//! TS 26.442 `lib_enc/enc_higher_acelp_fx.c`: `transf_cdbk_enc_fx`, the transform-domain
//! contribution of the ACELP rates above 24.4 kbit/s (TS 26.445 §5.2.3.1: DCT, AVQ prequantiser
//! and its gain), its helper `find_cn_fx`, and `gain_quant_fx`, the logarithmic scalar quantiser
//! of the codebook gains (also used by the TC frames and the high rate SWB BWE).

#![allow(clippy::needless_range_loop)]

use crate::evs::basop::{l_extract_lc, mult_32_16};
use crate::evs::cnst::{
    ACELP_24K40, ACELP_32K, ACELP_48K, ACELP_64K, FAC_PRE_AVQ_FX, FB_BWE_HIGHRATE, G_AVQ_BITS,
    G_AVQ_DELTA_INACT_48K_Q12, G_AVQ_DELTA_INACT_64K_Q12, G_AVQ_DELTA_INACT_Q12,
    G_AVQ_MIN_INACT_48K_Q12, G_AVQ_MIN_INACT_64K_Q12, G_AVQ_MIN_INACT_Q12, INACTIVE, IND_AVQ_GAIN,
    IND_UNUSED, LG10_G_AVQ_MAX_Q13, LG10_G_AVQ_MIN_32KBPS_Q14, LG10_G_AVQ_MIN_Q14, L_SUBFR, M,
    PREEMPH_FAC_16K, Q_AVQ_OUT, Q_AVQ_OUT_DEC, SWB_BWE_HIGHRATE, WIDTH_BAND,
};
use crate::evs::com::bitstream::{bit_alloc_idx_16khz, push_indice, tc_subfr2idx_16khz};
use crate::evs::com::deemph::deemph2;
use crate::evs::com::fft_fx::edct2;
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::math_op::pow2;
use crate::evs::com::preemph::preemph_copy_in_place;
use crate::evs::com::residu::residu3_lc;
use crate::evs::com::syn_filt::syn_filt_s_lc_in_place;
use crate::evs::com::tools::{conv, copy_scale_sig, copy_scale_sig_32_16, usquant};
use crate::evs::enc::avq_cod::{avq_cod, avq_encmux};
use crate::evs::enc::lp_exc_e::corr_xy1;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::updt_tar::{updt_tar, updt_tar_hr_in_place};
use crate::evs::rom::{AVQ_BITS_16KHZ_TBL, IP_EDCT2_64_FX, W_EDCT2_64_FX};
use crate::itu::basic_ops::{
    add, div_s, extract_h, extract_l, l_add, l_deposit_h, l_mac, l_msu, l_mult, l_negate, l_shl,
    l_shr, l_sub, negate, norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::oper_32b::mpy_32_16;
use crate::itu::stl2009::{l_mac0, msu_r};

/// `Q_MINUS`: the headroom of the DCT output.
const Q_MINUS: i16 = 4;

/// `transf_cdbk_enc_fx` as every caller in the reference makes the call: the memories of the
/// pre-quantiser are the state's own `mem_deemp_preQ_fx` / `mem_preemp_preQ_fx`, which Rust cannot
/// borrow next to `st` itself, so they are moved into locals for the call and stored back after
/// it (the function touches nothing else of the two).
#[allow(clippy::too_many_arguments)]
pub fn transf_cdbk_enc_with_state_memories(
    st: &mut EncoderState,
    core_brate: i32,
    extl: i16,
    coder_type: i16,
    harm_flag_acelp: i16,
    i_subfr: i16,
    tc_subfr: i16,
    cn: &mut [i16],
    exc: &[i16],
    exc_at: usize,
    p_aq: &[i16],
    ap: &[i16],
    h1: &[i16],
    xn: &mut [i16],
    xn2: &mut [i16],
    y1: &[i16],
    y2: &[i16],
    es_pred: i16,
    gain_pit: &mut i16,
    gain_code: i32,
    g_corr: &mut [i16],
    clip_gain: i16,
    gain_pre_q: &mut i16,
    code_pre_q: &mut [i16],
    unbits: &mut i16,
    q_new: i16,
    shift: i16,
) {
    let mut mem_deemp = st.mem_deemp_pre_q;
    let mut mem_preemp = st.mem_preemp_pre_q;
    transf_cdbk_enc(
        st,
        core_brate,
        extl,
        coder_type,
        harm_flag_acelp,
        i_subfr,
        tc_subfr,
        cn,
        exc,
        exc_at,
        p_aq,
        ap,
        h1,
        xn,
        xn2,
        y1,
        y2,
        es_pred,
        gain_pit,
        gain_code,
        g_corr,
        clip_gain,
        &mut mem_deemp,
        &mut mem_preemp,
        gain_pre_q,
        code_pre_q,
        unbits,
        q_new,
        shift,
    );
    st.mem_deemp_pre_q = mem_deemp;
    st.mem_preemp_pre_q = mem_preemp;
}

/// `transf_cdbk_enc_fx`: the transform-domain contribution of a subframe.
///
/// The target (`cn`, or for INACTIVE frames the target found in the residual domain) is de-emphasised,
/// transformed by a DCT-II (not at 24.4 to 32 kbit/s without harmonics: there the AVQ works in the
/// time domain), quantised by the AVQ, and its gain `gain_pre_q` is quantised; the prequantiser
/// excitation `code_pre_q` is rebuilt, pre-emphasised and subtracted from the targets `cn`, `xn`
/// (`xn[L_SUBFR - 1]` only for INACTIVE frames), and `xn2` and `gain_pit` are recomputed.
///
/// `exc` is the excitation buffer and `exc_at` the index of the frame in it (the C pointer);
/// `unbits` carries the unused AVQ bits from one subframe to the next. `g_corr` receives the ACELP
/// correlation values.
#[allow(clippy::too_many_arguments)]
pub fn transf_cdbk_enc(
    st: &mut EncoderState,
    core_brate: i32,
    extl: i16,
    coder_type: i16,
    harm_flag_acelp: i16,
    i_subfr: i16,
    tc_subfr: i16,
    cn: &mut [i16],
    exc: &[i16],
    exc_at: usize,
    p_aq: &[i16],
    ap: &[i16],
    h1: &[i16],
    xn: &mut [i16],
    xn2: &mut [i16],
    y1: &[i16],
    y2: &[i16],
    es_pred: i16,
    gain_pit: &mut i16,
    gain_code: i32,
    g_corr: &mut [i16],
    clip_gain: i16,
    mem_deemp: &mut i16,
    mem_preemp: &mut i16,
    gain_pre_q: &mut i16,
    code_pre_q: &mut [i16],
    unbits: &mut i16,
    q_new: i16,
    shift: i16,
) {
    let subframe = L_SUBFR as usize;
    let mut x_in = [0i16; L_SUBFR as usize];
    let mut x_tran = [0i16; L_SUBFR as usize];
    let mut x_norm = [0i16; L_SUBFR as usize + L_SUBFR as usize / WIDTH_BAND as usize];
    let mut nq = [0i16; L_SUBFR as usize / WIDTH_BAND as usize];
    let mut out32 = [0i32; L_SUBFR as usize];

    // Set bit-allocation
    let nsv: i16 = 8;
    let table_row = bit_alloc_idx_16khz(
        core_brate,
        coder_type,
        i_subfr,
        tc_subfr2idx_16khz(tc_subfr),
    );
    let mut n_bits = usize::try_from(table_row)
        .ok()
        .and_then(|row| AVQ_BITS_16KHZ_TBL.get(row))
        .copied()
        .unwrap_or(0);

    // increase # of AVQ allocated bits by unused bits from the previous subframe
    n_bits = add(n_bits, *unbits);

    // Compute/Update target. For inactive frame, find target in residual domain. Deemphasis
    if sub(coder_type, INACTIVE) == 0 {
        let gcode16 = round_word(l_shl(gain_code, q_new));
        for i in 0..subframe {
            // x_tran[i] = xn[i] - *gain_pit * y1[i] - gain_code * y2[i];
            let mut l_tmp = l_mult(gcode16, y2[i]);
            l_tmp = l_shl(l_tmp, add(5, shift));
            l_tmp = l_negate(l_tmp);
            l_tmp = l_mac(l_tmp, xn[i], 16384);
            l_tmp = l_msu(l_tmp, y1[i], *gain_pit);
            l_tmp = l_shl(l_tmp, sub(1, shift));
            x_tran[i] = round_word(l_tmp); // Q_new-1
        }
        find_cn(&x_tran, ap, p_aq, &mut x_in);
    } else {
        updt_tar(
            cn,
            &mut x_in,
            &exc[exc_at + usize::try_from(i_subfr).unwrap_or(0)..],
            *gain_pit,
            L_SUBFR,
        );
    }
    deemph2(&mut x_in, FAC_PRE_AVQ_FX, L_SUBFR, mem_deemp);

    // DCT-II
    let time_domain_avq = sub(coder_type, INACTIVE) != 0
        && core_brate <= i32::from(ACELP_32K)
        && core_brate > i32::from(ACELP_24K40)
        && harm_flag_acelp == 0;
    let mut qdct: i16;
    if time_domain_avq {
        copy_scale_sig(&x_in, &mut x_tran, L_SUBFR, -Q_MINUS + 1); // Q_new-1 -> Q_new-4
        qdct = sub(q_new, Q_MINUS);
    } else {
        qdct = 0;
        edct2(
            L_SUBFR,
            -1,
            &x_in,
            &mut out32,
            &mut qdct,
            &IP_EDCT2_64_FX,
            &W_EDCT2_64_FX,
        );
        qdct = negate(qdct);
        copy_scale_sig_32_16(&out32, &mut x_tran, L_SUBFR, sub(qdct, Q_MINUS - 1)); // Q_new-4
        qdct = sub(q_new, Q_MINUS);
    }

    // Split algebraic vector quantizer based on RE8 lattice
    avq_cod(&x_tran, &mut x_norm, n_bits, nsv, 0);

    // Find prequantizer excitation gain. Quantize the gain
    let mut l_corr: i32 = 0;
    let mut l_ener: i32 = 0;
    for i in 0..(nsv as usize) * 8 {
        // fcorr += fx_tran[i]*(float)ix_norm[i];  fener += (float)ix_norm[i]*(float)ix_norm[i];
        let stmp = shl(x_norm[i], Q_AVQ_OUT);
        l_corr = l_mac(l_corr, x_tran[i], stmp);
        l_ener = l_mac(l_ener, stmp, stmp);
    }
    l_ener = l_ener.max(1);
    // No negative gains allowed in the quantizer
    l_corr = l_corr.max(0);

    let mut e_corr = norm_l(l_corr);
    let mut m_corr = extract_h(l_shl(l_corr, e_corr));
    e_corr = sub(30, add(e_corr, sub(qdct, Q_AVQ_OUT)));
    let mut e_ener = norm_l(l_ener);
    let m_ener = extract_h(l_shl(l_ener, e_ener));
    e_ener = sub(30, e_ener);

    if sub(m_corr, m_ener) > 0 {
        m_corr = shr(m_corr, 1);
        e_corr = add(e_corr, 1);
    }
    m_corr = div_s(m_corr, m_ener);
    e_corr = sub(e_corr, e_ener);

    let mut l_tmp = l_shl(i32::from(m_corr), add(e_corr, 1).min(31)); // Lgain in Q16
    let mut stmp: i16;
    let index: i16;
    if sub(coder_type, INACTIVE) == 0 {
        let l_tmp1 = gain_code.max(1);
        let e_den = norm_l(l_tmp1);
        let m_den = extract_h(l_shl(l_tmp1, e_den));

        // ensure m_corr < m_den
        if m_corr > 0 && m_den > 0 {
            m_corr = div_s(16384, m_den);
            e_corr = sub(14 + 4, e_den);
            l_tmp = l_shr(mult_32_16(l_tmp, m_corr), e_corr); // Q12
            stmp = round_word(l_shl(l_tmp, 16));
        } else {
            stmp = 0;
        }

        let unquantised = stmp;
        index = if core_brate == ACELP_64K {
            usquant(
                unquantised,
                &mut stmp,
                G_AVQ_MIN_INACT_64K_Q12,
                G_AVQ_DELTA_INACT_64K_Q12 >> 1,
                1 << G_AVQ_BITS,
            )
        } else if core_brate == ACELP_48K {
            usquant(
                unquantised,
                &mut stmp,
                G_AVQ_MIN_INACT_48K_Q12,
                G_AVQ_DELTA_INACT_48K_Q12 >> 1,
                1 << G_AVQ_BITS,
            )
        } else {
            usquant(
                unquantised,
                &mut stmp,
                G_AVQ_MIN_INACT_Q12,
                G_AVQ_DELTA_INACT_Q12 >> 1,
                1 << G_AVQ_BITS,
            )
        };

        l_tmp = mult_32_16(gain_code, stmp); // Q16 * Q12 - 15 -> Q13
        l_tmp = l_shl(l_tmp, 5); // Q13 -> Q18
        *gain_pre_q = round_word(l_tmp); // Q2
    } else {
        let es_pred_loc = if es_pred < 0 {
            shr(negate(es_pred), 2)
        } else {
            es_pred
        };
        let mut e_den = norm_s(es_pred_loc);
        let m_den = shl(es_pred_loc, e_den);

        // ensure m_corr < m_den
        if m_corr > 0 && m_den > 0 {
            m_corr = div_s(16384, m_den);
            e_corr = sub(14 - 8, e_den);
            l_tmp = l_shr(mult_32_16(l_tmp, m_corr), e_corr);
        } else {
            l_tmp = 0;
        }

        stmp = 0;
        index = if core_brate <= i32::from(ACELP_32K) && core_brate > i32::from(ACELP_24K40) {
            gain_quant(
                l_tmp,
                &mut stmp,
                LG10_G_AVQ_MIN_32KBPS_Q14,
                LG10_G_AVQ_MAX_Q13,
                G_AVQ_BITS,
                &mut e_den,
            )
        } else {
            gain_quant(
                l_tmp,
                &mut stmp,
                LG10_G_AVQ_MIN_Q14,
                LG10_G_AVQ_MAX_Q13,
                G_AVQ_BITS,
                &mut e_den,
            )
        };

        l_tmp = l_mult(stmp, es_pred_loc); // Q0*Q8 -> Q9
        l_tmp = l_shl(l_tmp, add(e_den, 9)); // Q18
        *gain_pre_q = round_word(l_tmp); // Q2
    }

    push_indice(st, IND_AVQ_GAIN, index as u16, G_AVQ_BITS);

    // Encode and multiplex subvectors into bit-stream
    avq_encmux(st, -1, &mut x_norm, &mut n_bits, nsv, &mut nq);

    // save # of AVQ unused bits for next subframe
    *unbits = n_bits;

    // at the last subframe, write AVQ unused bits
    if sub(i_subfr, 4 * L_SUBFR) == 0 && extl != SWB_BWE_HIGHRATE && extl != FB_BWE_HIGHRATE {
        while *unbits > 0 {
            let i = (*unbits).min(16);
            push_indice(st, IND_UNUSED, 0, i);
            *unbits -= i;
        }
    }

    // DCT transform
    for i in 0..(nsv as usize) * (WIDTH_BAND as usize) {
        x_tran[i] = shl(x_norm[i], Q_AVQ_OUT_DEC);
    }
    x_tran[(nsv as usize) * (WIDTH_BAND as usize)..].fill(0);
    if time_domain_avq {
        code_pre_q[..subframe].copy_from_slice(&x_tran);
    } else {
        qdct = 0;
        edct2(
            L_SUBFR,
            1,
            &x_tran,
            &mut out32,
            &mut qdct,
            &IP_EDCT2_64_FX,
            &W_EDCT2_64_FX,
        );
        qdct = negate(qdct);
        copy_scale_sig_32_16(&out32, code_pre_q, L_SUBFR, qdct); // Q_AVQ_OUT_DEC
    }

    // Preemphasise: in extreme cases at subframe boundaries, lower the preemphasis memory to avoid
    // a saturation
    if nq[7] != 0 && sub(sub(st.last_nq_pre_q, nq[0]), 7) > 0 {
        // *mem_preemp /= 16;
        *mem_preemp = shr(*mem_preemp, 4);
    }
    st.last_nq_pre_q = nq[7];
    preemph_copy_in_place(code_pre_q, FAC_PRE_AVQ_FX, L_SUBFR, mem_preemp);

    if sub(coder_type, INACTIVE) == 0 {
        // For inactive segments: update xn[L_subfr-1] for updating the memory of the weighting
        // filter
        // ftemp = fcode_preQ[0] *fh1[L_SUBFR-1];
        let mut l_tmp = l_mult(code_pre_q[0], h1[subframe - 1]); // 1+14+shift + Q_AVQ_OUT
        for i in 1..subframe {
            // ftemp += fcode_preQ[i] * fh1[L_SUBFR-1-i];
            l_tmp = l_mac(l_tmp, code_pre_q[i], h1[subframe - 1 - i]);
        }
        // fxn[L_SUBFR-1] -= *fgain_preQ * ftemp;
        // (2 + 1 + 14 +shift+Q_AVQ_OUT)-(Q_AVQ_OUT+2-Q_new) = 15 + Q_new + shift
        l_tmp = l_shr(
            mult_32_16(l_tmp, *gain_pre_q),
            sub(add(Q_AVQ_OUT_DEC, 2), q_new),
        );
        xn[subframe - 1] = round_word(l_sub(l_mult(xn[subframe - 1], 32767), l_tmp));
    // Q_new + shift -1
    } else {
        // For active segments: zero-memory filtered pre-filter excitation, update of targets and
        // gain_pit
        conv(code_pre_q, h1, &mut x_tran, L_SUBFR);
        let q_target = sub(q_new, add(-15 + 2, Q_AVQ_OUT_DEC));
        updt_tar_hr_in_place(cn, code_pre_q, *gain_pre_q, q_target, L_SUBFR);
        updt_tar_hr_in_place(xn, &x_tran, *gain_pre_q, q_target, L_SUBFR);
        *gain_pit = corr_xy1(xn, y1, g_corr, L_SUBFR, false);

        // clip gain if necessary to avoid problems at decoder
        if sub(clip_gain, 1) == 0 && sub(*gain_pit, 15565) > 0 {
            *gain_pit = 15565;
        }
        updt_tar(xn, xn2, y1, *gain_pit, L_SUBFR);
    }

    st.use_acelp_preq = 1;
}

/// `find_cn_fx`: the target `cn` in the residual domain: the target `xn` pre-emphasised
/// (`PREEMPH_FAC_16k`), synthesised through the weighted filter `ap` from a zero state, and run
/// through the LP residual filter `p_aq`.
pub fn find_cn(xn: &[i16], ap: &[i16], p_aq: &[i16], cn: &mut [i16]) {
    let mut tmp_fl = [0i16; L_SUBFR as usize];
    tmp_fl.copy_from_slice(&xn[..L_SUBFR as usize]);
    let mut tmp: i16 = 0;
    preemph_copy_in_place(&mut tmp_fl, PREEMPH_FAC_16K, L_SUBFR, &mut tmp);
    syn_filt_s_lc_in_place(0, ap, &mut tmp_fl, L_SUBFR);
    // the reference's 16 leading zeros are the zero history `residu3_lc` assumes
    residu3_lc(p_aq, M, &tmp_fl, cn, L_SUBFR, 1);
}

/// `gain_quant_fx`: quantise `gain` (Q16, at least 20 is taken) on `bits` bits on a log10 scale
/// between `c_min` (Q14) and `c_max` (Q13). Returns the index; `gain16` is the quantised gain
/// (14-bit exponent form, 16384..32767) with the exponent in `expg`.
pub fn gain_quant(
    gain: i32,
    gain16: &mut i16,
    c_min: i16,
    c_max: i16,
    bits: i16,
    expg: &mut i16,
) -> i16 {
    let levels = shl(1, bits);

    // Prevent gain to be smaller than 0.0003: the log10 would give a high negative value in Q13
    // that overflows (the resulting `index` is not affected).
    let mut l_tmp = gain.max(20);

    // c_min = log10(min); c_mult = (levels-1)/(log10(max)-c_min);
    // tmp = c_mult * (log10(gain) - c_min)
    let mut e_tmp = norm_l(l_tmp);
    let f_tmp = log2_norm_lc(l_shl(l_tmp, e_tmp));
    e_tmp = sub(30 - 16, e_tmp); // Q(min)=16
    l_tmp = mpy_32_16(e_tmp, f_tmp, 9864); // Q16, log10(2) in Q15
    let c_gain = round_word(l_shl(l_tmp, 13)); // Q13

    let tmp1 = msu_r(l_deposit_h(c_max), c_min, 16384); // Q13
    let tmp2 = msu_r(l_deposit_h(c_gain), c_min, 16384); // Q13

    let mut index = if tmp1 != 0 {
        let exp = norm_s(tmp1);
        let frac = div_s(shl(1, sub(14, exp)), tmp1); // Q(15-exp)
        l_tmp = l_mult(tmp2, frac); // Q(30-exp)
        l_tmp = mult_32_16(l_tmp, sub(levels, 1)); // Q(15-exp)
        extract_l(l_shr(
            l_add(l_tmp, i32::from(shr(1 << 14, exp))),
            sub(15, exp),
        ))
    } else {
        l_tmp = l_mult(tmp2, sub(levels, 1)); // Q15
        extract_l(l_shr(l_add(l_tmp, 1 << 14), 15))
    };
    index = index.max(0);
    index = index.min(sub(levels, 1));

    // gain = 10^(index/c_mult + c_min), i.e. with z = index/(levels-1):
    // y = z*log10(max) + (1-z)*log10(min)
    let tmp = div_s(index, sub(levels, 1)); // Q15
    l_tmp = l_mult(tmp, c_max); // Q29
    l_tmp = l_mac0(l_tmp, sub(32767, tmp), c_min); // Q29
    l_tmp = mult_32_16(l_tmp, 27213); // Q27, 3.321928 in Q13
    l_tmp = l_shr(l_tmp, 11); // Q27->Q16
    let (exponent, frac) = l_extract_lc(l_tmp); // exponent, then fraction
    *expg = exponent;
    // 14 as the exponent so that the output of Pow2() is 16384 < Pow2() <= 32767
    *gain16 = extract_l(pow2(14, frac));
    *expg = sub(*expg, 14);
    index
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::cnst::ACELP_32K;
    use crate::evs::com::bitstream::reset_indices_enc;

    fn state() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        reset_indices_enc(&mut st);
        st
    }

    #[test]
    fn find_cn_of_silence_is_silence() {
        let mut cn = [0x5555i16; 64];
        find_cn(&[0; 64], &[4096; 17], &[4096; 17], &mut cn);
        assert_eq!(cn, [0; 64]);
    }

    #[test]
    fn find_cn_follows_the_residual_of_the_pre_emphasised_target() {
        // a unit filter (a[0] = 4096 in Q12, nothing else) leaves the pre-emphasised target
        // unchanged through the synthesis and the residual; the pre-emphasis is x[i] - 0.72 x[i-1]
        // (23593 in Q15), the first sample from a zero memory; the residual doubles it
        let mut unit = [0i16; 17];
        unit[0] = 4096;
        let mut xn = [0i16; 64];
        xn[0] = 1000;
        xn[1] = 1000;
        let mut cn = [0i16; 64];
        find_cn(&xn, &unit, &unit, &mut cn);
        assert_eq!(cn[..4], [2000, 560, -1440, 0]);
        assert!(cn[3..].iter().all(|&value| value == 0));
    }

    #[test]
    fn the_prequantiser_of_a_silent_active_subframe_pushes_its_gain_and_the_unused_bits() {
        // Silent target: the AVQ codes only Q0 subvectors, so the subframe's whole AVQ budget but
        // the stop bits is unused and carried to the next subframe; the gain index is pushed.
        let mut st = state();
        let mut unbits: i16 = 0;
        let exc = [0i16; 320];
        let mut cn = [0i16; 64];
        let mut xn = [0i16; 64];
        let mut xn2 = [0i16; 64];
        let mut gain_pit: i16 = 0;
        let mut g_corr = [0i16; 10];
        let (mut mem_deemp, mut mem_preemp, mut gain_pre_q) = (0i16, 0i16, 0i16);
        let mut code_pre_q = [0i16; 64];
        let mut unit = [0i16; 17];
        unit[0] = 4096;
        transf_cdbk_enc(
            &mut st,
            i32::from(ACELP_32K),
            0,
            1,
            0,
            0,
            -1,
            &mut cn,
            &exc,
            0,
            &unit,
            &unit,
            &[0; 64],
            &mut xn,
            &mut xn2,
            &[0; 64],
            &[0; 64],
            0,
            &mut gain_pit,
            0,
            &mut g_corr,
            0,
            &mut mem_deemp,
            &mut mem_preemp,
            &mut gain_pre_q,
            &mut code_pre_q,
            &mut unbits,
            0,
            0,
        );
        assert_eq!(st.use_acelp_preq, 1);
        assert_eq!(st.last_nq_pre_q, 0);
        assert!(st.ind_list[usize::try_from(IND_AVQ_GAIN).unwrap_or(0)].nb_bits == G_AVQ_BITS);
        assert!(unbits > 0, "the budget is not used: {unbits}");
        assert_eq!(code_pre_q, [0; 64]);
    }

    #[test]
    fn the_extreme_gains_map_to_the_first_and_last_index() {
        let (mut gain16, mut expg) = (0, 0);
        let low = gain_quant(0, &mut gain16, -3635, 13212, 5, &mut expg);
        assert_eq!(low, 0);
        let high = gain_quant(i32::MAX, &mut gain16, -3635, 13212, 5, &mut expg);
        assert_eq!(high, 31);
    }
}
