//! TS 26.442 `lib_enc/nelp_enc_fx.c`: the NELP encoder of SC-VBR (TS 26.445 §5.2.3.5): the ten
//! sub-frame gains of the unvoiced residual, their smoothing, quantisation by the two-stage
//! codebook ([`quantize_uvg`]), the sparse excitation the decoder will generate from them and the
//! spectral shaping of that excitation (WB and SWB).

use crate::evs::basop::{l_extract_lc, mult_32_16, mult_32_32};
use crate::evs::cnst::{
    BP1_COEF_NB_QF_ORDER7, IND_IG1, IND_IG2A, IND_IG2B, IND_NELP_FID, L_FRAME, NB, SWB, WB,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::math_op::{isqrt_lc, pow2};
use crate::evs::com::nelp::{dequantize_uvg, generate_nelp_excitation};
use crate::evs::com::tools::{pz_filter_dp, pz_filter_sp, scale_sig, scale_sig32, set16, set32};
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{
    BP1_DEN_COEF_NB_FX_ORDER7, BP1_DEN_COEF_WB_FX, BP1_NUM_COEF_NB_FX_ORDER7, BP1_NUM_COEF_WB_FX,
    SHAPE1_DEN_COEF_FX, SHAPE1_NUM_COEF_FX, SHAPE2_DEN_COEF_FX, SHAPE2_NUM_COEF_FX,
    SHAPE3_DEN_COEF_FX, SHAPE3_NUM_COEF_FX, TXHPF1_DEN_COEF_FX, TXHPF1_NUM_COEF_FX,
    TXLPF1_DEN_COEF_FX, TXLPF1_NUM_COEF_FX, UVG1CB_NB_FX, UVG1CB_WB_FX, UVG2CB1_NB_FX,
    UVG2CB1_WB_FX, UVG2CB2_NB_FX, UVG2CB2_WB_FX,
};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, extract_l, l_add, l_deposit_h, l_deposit_l, l_mac, l_shl, l_shr,
    l_shr_r, l_sub, mult, norm_l, norm_s, round_word, shl, shr, shr_r, sub,
};
use crate::itu::oper_32b::mpy_32_16;
use crate::itu::stl2009::{l_mac0, l_mult0};

/// The ten gains of a NELP frame.
const NUM_NELP_GAINS: usize = 10;
/// The length of the first nine gain segments, `lag` of the reference.
const SEGMENT: i16 = 25;

/// `quantize_uvg_fx`: the quantised gain vector `quant_g` (Q0) and the table indices (`ig1`: the
/// two-dimensional log gain codebook, `ig2`: the two five-dimensional shape codebooks) for the
/// unquantised gains `g` (Q0). The codebooks exist for NB and WB/SWB only; for any other
/// `bwidth` the reference dereferences a null table, and here nothing is written.
pub fn quantize_uvg(g: &[i16], ig1: &mut i16, ig2: &mut [i16], quant_g: &mut [i16], bwidth: i16) {
    let (uvg1cb, uvg2cb1, uvg2cb2) = if sub(bwidth, NB) == 0 {
        (&UVG1CB_NB_FX, &UVG2CB1_NB_FX, &UVG2CB2_NB_FX) // Q13, Q12, Q12
    } else if sub(bwidth, WB) == 0 || sub(bwidth, SWB) == 0 {
        (&UVG1CB_WB_FX, &UVG2CB1_WB_FX, &UVG2CB2_WB_FX)
    } else {
        return;
    };
    let mut g1 = [0_i16; 2];
    let mut g2 = [0_i16; NUM_NELP_GAINS];
    let mut lexp = [0_i32; 2];

    for (i, g1_i) in g1.iter_mut().enumerate() {
        let mut lacc = l_deposit_l(0);
        for j in 0..5_usize {
            let ind = i * 5 + j;
            lacc = l_mac0(lacc, g[ind], g[ind]); // Q0
        }

        if lacc == 0 {
            lacc = l_deposit_l(1); // to avoid log10(0)
        }

        // G1[i] = (float) log10(sqrt(G1[i]/5));
        let mut l_tmp = mult_32_16(lacc, 13108);
        if l_tmp != 0 {
            let mut exp = norm_l(l_tmp);
            let frac = log2_norm_lc(l_shl(l_tmp, exp));
            exp = 30 - exp - 1; // (+1)=/2 in log
            l_tmp = mpy_32_16(exp, frac, 4932); // Q16 ;  0.5*log10(2) in Q15
            *g1_i = round_word(l_shl(l_tmp, 13)); // Q13
        } else {
            *g1_i = 0;
        }
    }

    let mut mmse = l_add(i32::MAX, 0);
    *ig1 = 0;
    for (i, entry) in uvg1cb.iter().enumerate() {
        let l16 = shr(sub(g1[0], entry[0]), 1); // Q12
        let l16_1 = shr(sub(g1[1], entry[1]), 1); // Q12
        let mut lacc = 0;
        lacc = l_mac0(lacc, l16, l16); // Q24
        lacc = l_mac0(lacc, l16_1, l16_1); // Q24

        if l_sub(lacc, mmse) < 0 {
            *ig1 = i as i16;
            mmse = lacc;
        }
    }

    let selected = &uvg1cb[(*ig1).clamp(0, 31) as usize];
    for (value, gain) in lexp.iter_mut().zip(selected) {
        let mut l_tmp = l_mult0(*gain, 27213); // Q26
        l_tmp = l_shr(l_tmp, 10); // From Q26 to Q16
        let (exp, frac) = l_extract_lc(l_tmp); // Extract exponent of L_tmp
        l_tmp = pow2(30, frac);
        let exp = exp.wrapping_sub(30);
        *value = l_shl(l_tmp, exp.wrapping_add(15));
    }

    for i in 0..2_usize {
        for j in 0..5_usize {
            let mut exp = norm_l(lexp[i]);
            let mut tmp = extract_h(l_shl(lexp[i], exp));
            exp = sub(sub(30, exp), 15);
            tmp = div_s(16384, tmp); // Q(15+exp)
            let l_tmp = l_shr(l_mult0(g[i * 5 + j], tmp), exp.wrapping_add(3)); // Q12
            g2[i * 5 + j] = extract_l(l_tmp); // Q12
        }
    }

    for i in 0..2_usize {
        mmse = i32::MAX;
        ig2[i] = 0;
        for j in 0..uvg2cb1.len() {
            let mut lacc = l_deposit_l(0);
            for k in 0..5_usize {
                let code = if i == 0 { uvg2cb1[j][k] } else { uvg2cb2[j][k] };
                let temp = sub(g2[i * 5 + k], code);
                lacc = l_mac0(lacc, temp, temp); // Q24
            }

            if l_sub(lacc, mmse) < 0 {
                mmse = lacc;
                ig2[i] = j as i16;
            }
        }
    }

    dequantize_uvg(*ig1, ig2, quant_g, bwidth, 0);
}

/// `normalize_arr` (static in the reference): scale `arr` left by the headroom of its largest
/// magnitude less `hdr`, saturating, and return that shift (the Q gained).
pub fn normalize_arr(arr: &mut [i16], size: usize, hdr: i16) -> i16 {
    let mut max_s: i16 = 0;
    for &value in &arr[..size] {
        max_s = max_s.max(abs_s(value));
    }

    let mut qf = norm_s(max_s);
    if qf == 0 && max_s == 0 {
        qf = 15;
    }

    qf = qf.wrapping_sub(hdr);

    for value in &mut arr[..size] {
        *value = shl(*value, qf); // saturation can occur here
    }
    qf
}

/// The log-ratio term `10 log10` of `nelp_encoder_fx`'s gain variation: `Mpy_32_16(exp2, frac,
/// 9864)` of the gain `gain` (at least 1) in Q`q_gain`.
fn gain_log(gain: i32, q_gain: i16) -> i32 {
    let mut l_tmp = gain;
    l_tmp = l_tmp.max(1);
    let mut exp2 = norm_l(l_tmp);
    l_tmp = l_shl(l_tmp, exp2); // 15+qEL1-qEL2-exp1+exp2
    exp2 = 30_i16.wrapping_sub(exp2).wrapping_sub(q_gain);
    let tmp1 = log2_norm_lc(l_tmp);
    mpy_32_16(exp2, tmp1, 9864) // log(2) in Q13 format = Q0 format
}

/// The squared 20 dB-scaled difference of two gains (`Mult_32_32` of the Q23 value with itself).
fn gain_variation(ltemp: i32, ltemp1: i32) -> i32 {
    let ltemp1 = l_sub(ltemp, ltemp1); // Q16
    let ltemp = mult_32_16(ltemp1, 20480); // Q11 (20 in Q10)
    let l_tmp = l_shl(ltemp, 12); // Q23
    mult_32_32(l_tmp, l_tmp) // Q15
}

/// The ten gains of the segments of the residual `in_fx` (Q`q_in`), as the square root of the
/// mean energy of each segment, in Q3 (`Gains_fx`).
fn nelp_segment_gains(in_fx: &[i16], q_in: i16) -> [i16; NUM_NELP_GAINS] {
    let sqrt_inv_lag: i16 = 6554; // sqrt(1/lag) in Q15
    let sqrt_inv_lframe_lag: i16 = 5885; // sqrt(1/(L_FRAME-lag*9))
    let q_gain = q_in.wrapping_mul(2);
    let mut gains = [0_i16; NUM_NELP_GAINS];

    for (i, gain) in gains.iter_mut().enumerate() {
        let first = i as i16 * SEGMENT;
        let end = if i < 9 {
            (i as i16 + 1) * SEGMENT
        } else {
            L_FRAME
        };
        let mut ltemp = l_deposit_l(0);
        for &sample in &in_fx[first as usize..end as usize] {
            ltemp = l_mac0(ltemp, sample, sample); // Q(2*qGain)
        }

        // Gains[i] = (float) sqrt(Gains[i]/lag);
        if ltemp != 0 {
            let mut exp1 = norm_l(ltemp);
            let mut tmp1 = extract_h(l_shl(ltemp, exp1)); // 2*qGain+exp1-16
            exp1 = sub(exp1, 30_i16.wrapping_sub(q_gain));

            tmp1 = div_s(16384, tmp1); // 14-2*qGain-exp1+16
            let mut l_tmp = l_deposit_h(tmp1);
            l_tmp = isqrt_lc(l_tmp, &mut exp1);
            l_tmp = mult_32_16(
                l_tmp,
                if i < 9 {
                    sqrt_inv_lag
                } else {
                    sqrt_inv_lframe_lag
                },
            );
            ltemp = l_shl(l_tmp, sub(exp1, 12)); // Q3
        }
        *gain = round_word(ltemp);
    }
    gains
}

/// The energies of the residual and of its low and high band (`E1`, `EL1`, `EH1` and their Q) of a
/// WB or SWB frame.
struct NelpInputEnergies {
    e1: i32,
    qe1: i16,
    el1: i32,
    qel1: i16,
    eh1: i32,
    qeh1: i16,
}

/// The first part of the WB / SWB processing of `nelp_encoder_fx`: the energy of the residual in
/// total and in the low band and high band of the transmit filters.
fn nelp_input_energies(st: &mut EncoderState, in_fx: &[i16], q_in: i16) -> NelpInputEnergies {
    let mut filt_res = [0_i16; L_FRAME as usize];

    let mut e1 = l_deposit_l(0);
    for &sample in &in_fx[..L_FRAME as usize] {
        e1 = l_mac0(e1, sample, sample); // Q(qE1+qE1)
    }
    let qe1 = shl(q_in, 1);

    let qf = q_in;
    scale_sig(&mut st.txlpf1_filt1_mem, 10, qf.wrapping_sub(st.qprev_in));
    pz_filter_sp(
        &TXLPF1_NUM_COEF_FX,
        &TXLPF1_DEN_COEF_FX,
        in_fx,
        &mut filt_res,
        &mut st.txlpf1_filt1_mem,
        10,
        10,
        L_FRAME,
        3,
    ); // 1 = (16-qformat of shape1 cofficient)

    let qel1 = shl(qf, 1);
    let mut el1 = l_deposit_l(0);
    for &sample in &filt_res {
        el1 = l_mac0(el1, sample, sample); // Q(2*qIn)
    }

    let qf = q_in;
    scale_sig(&mut st.txhpf1_filt1_mem, 10, qf.wrapping_sub(st.qprev_in));
    pz_filter_sp(
        &TXHPF1_NUM_COEF_FX,
        &TXHPF1_DEN_COEF_FX,
        in_fx,
        &mut filt_res,
        &mut st.txhpf1_filt1_mem,
        10,
        10,
        L_FRAME,
        3,
    ); // 1 = (16-qformat of shape1 cofficient)
    st.qprev_in = qf;

    let mut eh1 = l_deposit_l(0);
    for &sample in &filt_res {
        eh1 = l_mac0(eh1, sample, sample); // Q(2*qEH1)
    }
    NelpInputEnergies {
        e1,
        qe1,
        el1,
        qel1,
        eh1,
        qeh1: qf.wrapping_mul(2),
    }
}

/// The resetting of the filter memories of the first NELP frame after a non-NELP frame.
fn nelp_reset_memories(st: &mut EncoderState) {
    if sub(st.bwidth, NB) == 0 {
        if st.last_nelp_mode != 1 {
            set32(&mut st.bp1_filt_mem_nb, 0, 7 * 2);
            st.qprev_gain = 0;
        }
    } else if (sub(st.bwidth, WB) == 0 || sub(st.bwidth, SWB) == 0) && st.last_nelp_mode != 1 {
        set16(&mut st.bp1_filt_mem_wb, 0, 4 * 2);
    }

    if st.last_nelp_mode != 1 && (st.bwidth == WB || sub(st.bwidth, SWB) == 0) {
        set16(&mut st.shape1_filt_mem, 0, 10);
        set16(&mut st.shape2_filt_mem, 0, 10);
        set16(&mut st.shape3_filt_mem, 0, 10);
        set16(&mut st.txlpf1_filt1_mem, 0, 10);
        set16(&mut st.txlpf1_filt2_mem, 0, 10);
        set16(&mut st.txhpf1_filt1_mem, 0, 10);
        set16(&mut st.txhpf1_filt2_mem, 0, 10);
        st.qprev_in = 0;
        st.qprev_gain = 0;
    }
}

/// The smoothing factor of the gains (`fdbck`, Q14 with `exp1` its scale) from the variation of
/// the gains `var_db_fx` (Q15): returns `(fdbck, exp1)`.
fn nelp_feedback(var_db_fx: i32) -> (i16, i16) {
    let mut l_tmp = l_sub(var_db_fx, 655_360); // 20 in Q15
    let ltemp = l_shr_r(l_tmp, 2); // Q15
                                   // exp  = pow(2, x*log2(e))
    l_tmp = mult_32_16(ltemp, 23637); // 15 + 14 -15 ->Q14
    l_tmp = l_shl(l_tmp, 2); // Q16
    let (mut e_noise, f_noise) = l_extract_lc(l_tmp); // Q16
    let etmp = extract_l(pow2(14, f_noise)); // Put 14 as exponent
    e_noise = sub(e_noise, 14); // Retreive exponent of etmp

    let (fdbck, exp1) = if e_noise > 0 {
        l_tmp = l_shl(i32::from(etmp), e_noise); // Result in Q30
        l_tmp = l_add(1, l_tmp);

        let e = norm_l(l_tmp);
        let tmp1 = extract_h(l_shl(l_tmp, e)); // exp1-16
        let tmp1 = div_s(16384, tmp1); // 14-(exp1-16)-> 30+15-exp1
        let f = mult(26870, tmp1); // 45-exp1+15-15=>45-exp1
        (shr_r(f, 14), sub(31, e))
    } else {
        l_tmp = l_shl(i32::from(etmp), add(e_noise, 14)); // Result in Q30
        l_tmp = l_add(16384, l_tmp);

        let e = norm_l(l_tmp);
        let tmp1 = extract_h(l_shl(l_tmp, e)); // 14+exp1-16
        let tmp1 = div_s(16384, tmp1); // 14-(14+exp1-16)-> 16+15-exp1
                                       // 31-exp1+15-15=>31-exp1
        (mult(26870, tmp1), sub(31, e))
    };
    (fdbck, exp1)
}

/// The first half of `nelp_encoder_fx` after the memory resets: the gains of the segments, their
/// variation, smoothing and quantisation (pushing the indices, or storing them for a partial
/// copy), the quantised gains in `gains` (Q0). `q_in` is the Q of the residual.
fn nelp_quantise_gains(
    st: &mut EncoderState,
    in_fx: &[i16],
    q_in: i16,
    reduce_gains: i16,
    rf_flag: i16,
) -> [i16; NUM_NELP_GAINS] {
    let mut gains = nelp_segment_gains(in_fx, q_in);

    if sub(reduce_gains, 1) == 0 {
        for gain in &mut gains {
            *gain = mult(*gain, 19661);
        }
    }

    let mut q_gain: i16 = 3;
    let mut q_nelp_gain: i16 = 0;
    if st.last_nelp_mode != 1 {
        // if prev frame was not NELP then init mem
        st.nelp_gain_mem = gains[0];
        q_nelp_gain = q_gain;
    }

    // tmp = (float) (20.0 * (log10 (Gains[0]) - log10 (st->nelp_gain_mem) ) );
    // var_dB = tmp * tmp;
    let ltemp = gain_log(i32::from(gains[0]), q_gain);
    let ltemp1 = gain_log(i32::from(st.nelp_gain_mem), q_nelp_gain);
    let mut var_db_fx = gain_variation(ltemp, ltemp1);

    for i in 1..NUM_NELP_GAINS {
        let ltemp = gain_log(i32::from(gains[i]), q_gain);
        let ltemp1 = gain_log(i32::from(gains[i - 1]), q_gain);
        let l_tmp = gain_variation(ltemp, ltemp1); // Q15
        var_db_fx = l_add(l_tmp, var_db_fx); // Q15
    }

    if st.last_nelp_mode != 1 {
        // var_dB *= 0.111f;
        var_db_fx = mult_32_16(var_db_fx, 3637); // 0.111 in Q15
    } else {
        // var_dB *= 0.1f;
        var_db_fx = mult_32_16(var_db_fx, 3277); // 0.1 in Q15
    }

    let mut max1: i16 = 0;
    for &gain in &gains {
        max1 = max1.max(abs_s(gain));
    }

    let mut qf = norm_s(max1);
    if qf == 0 && max1 == 0 {
        qf = 15;
    }
    qf = sub(qf, 1);
    q_gain = add(q_gain, qf);

    scale_sig(&mut gains, NUM_NELP_GAINS as i16, qf);

    let (fdbck_fx, exp1) = nelp_feedback(var_db_fx);

    let l_const_1 = if exp1 == 31 {
        0x7fff_ffff
    } else {
        l_shl(1, exp1)
    };

    let mut l_nelp_gain_mem = l_deposit_l(st.nelp_gain_mem);
    if sub(q_nelp_gain, q_gain) != 0 {
        l_nelp_gain_mem = l_shl(l_nelp_gain_mem, sub(q_gain, q_nelp_gain));
    }

    for gain in &mut gains {
        // Gains[i] = (float)((1.0f - fdbck) * Gains[i] + fdbck * st->nelp_gain_mem);
        let mut l_tmp = l_sub(l_const_1, l_deposit_l(fdbck_fx)); // 31-exp1
        l_tmp = mult_32_16(l_tmp, *gain); // exp1+qGain-15=>exp1-15+qGain
        let ltemp1 = mult_32_16(l_nelp_gain_mem, fdbck_fx); // exp1+qGain-15
        l_tmp = l_add(l_tmp, ltemp1);
        l_tmp = l_shr_r(l_tmp, exp1.wrapping_sub(15));
        *gain = round_word(l_shl(l_tmp, 16));
        l_nelp_gain_mem = l_tmp;
    }

    st.nelp_gain_mem = round_word(l_shl(l_nelp_gain_mem, 16));

    scale_sig(
        std::slice::from_mut(&mut st.nelp_gain_mem),
        1,
        q_gain.wrapping_neg(),
    );
    scale_sig(&mut gains, NUM_NELP_GAINS as i16, q_gain.wrapping_neg());

    let mut ig1: i16 = 0;
    let mut ig2 = [0_i16; 2];
    let unquantised = gains;
    quantize_uvg(&unquantised, &mut ig1, &mut ig2, &mut gains, st.bwidth);

    if sub(rf_flag, 1) == 0 {
        st.rf_indx_nelp_i_g1[0] = ig1;
        st.rf_indx_nelp_i_g2[0][0] = ig2[0];
        st.rf_indx_nelp_i_g2[0][1] = ig2[1];
    } else {
        push_indice(st, IND_IG1, ig1 as u16, 5);
        push_indice(st, IND_IG2A, ig2[0] as u16, 6);
        push_indice(st, IND_IG2B, ig2[1] as u16, 6);
    }
    gains
}

/// The ratio `R` (Q15 mantissa) and the scale `exp1` the NELP excitation is normalised by, to
/// the energy of the reference signal: `sqrt(E_ref / E_out)` for `e_ref` (Q`q_ref`) and `e_out`
/// (Q`q_out`). `exp1` is left as it was when `e_ref` is 0 (then `R` is 0).
fn nelp_energy_ratio(e_ref: i32, q_ref: i16, e_out: i32, q_out: i16, mut exp1: i16) -> (i16, i16) {
    if e_ref == 0 {
        return (0, exp1);
    }
    if e_out == 0 {
        exp1 = norm_l(e_ref);
        let mut tmp1 = extract_h(l_shl(e_ref, exp1)); // qE1+exp1-16
        tmp1 = div_s(16384, tmp1); // 14-(qE1+exp1-16)-> 30-qE1-exp1
        exp1 = sub(exp1, 30_i16.wrapping_sub(q_ref));

        let l_tmp = l_deposit_h(tmp1);
        let l_tmp = isqrt_lc(l_tmp, &mut exp1);
        let ltemp = l_shl(l_tmp, sub(exp1, 12));
        return (round_word(ltemp), exp1);
    }
    exp1 = norm_l(e_ref);
    let mut tmp1 = extract_h(l_shl(e_ref, exp1)); // qE1+exp1-16
    tmp1 = div_s(16384, tmp1); // 14-(qE1+exp1-16)-> 30-qE1-exp1
    let mut l_tmp = mult_32_16(e_out, tmp1); // qE2+30-qE1-exp1-15=>15+qE2-qE1-exp1

    let mut exp2 = norm_l(l_tmp);
    l_tmp = l_shl(l_tmp, exp2); // 15+qE2-qE1-exp1+exp2
    exp2 = 30_i16.wrapping_sub(
        15_i16
            .wrapping_add(q_out)
            .wrapping_sub(q_ref)
            .wrapping_sub(exp1)
            .wrapping_add(exp2),
    );
    l_tmp = isqrt_lc(l_tmp, &mut exp2); // Q(31+exp2)
    let r = round_word(l_tmp);
    (
        r,
        31_i16.wrapping_sub(exp2).wrapping_sub(16).wrapping_sub(7),
    )
}

/// `10 log10(e_num / e_den)` in Q12 times 10 (`RL_fx` / `RH_fx`), the ratio of two band energies
/// of the shaped excitation. For `e_den == 0` the reference takes the logarithm of `zero_energy`
/// (Q`zero_q`) instead: `EL1` for the low band and the zero `EH2` itself for the high band.
fn nelp_band_ratio_db(
    e_num: i32,
    q_num: i16,
    e_den: i32,
    q_den: i16,
    zero_energy: (i32, i16),
) -> i32 {
    if e_den == 0 {
        let (zero_energy, zero_q) = zero_energy;
        let mut exp2 = norm_l(zero_energy);
        let l_tmp = l_shl(zero_energy, exp2);
        exp2 = 30_i16.wrapping_sub(exp2).wrapping_sub(zero_q);
        let tmp1 = log2_norm_lc(l_tmp);
        let ltemp = mpy_32_16(exp2, tmp1, 9864); // 10*log(2) in Q15 format = Q0 format
        let tmp1 = round_word(l_shl(ltemp, 12)); // Q12
        return l_mult0(tmp1, 10);
    }
    let exp1 = norm_l(e_den);
    let mut tmp1 = extract_h(l_shl(e_den, exp1)); // qEL2+exp1-16
    tmp1 = div_s(16384, tmp1); // 14-(qEL2+exp1-16)-> 30-qEL2-exp1
    let mut l_tmp = mult_32_16(e_num, tmp1); // qEL1+30-qEL2-exp1-15=>15+qE1-qEL2-exp1

    let mut exp2 = norm_l(l_tmp);
    l_tmp = l_shl(l_tmp, exp2); // 15+qEL1-qEL2-exp1+exp2
    exp2 = 30_i16.wrapping_sub(
        30_i16
            .wrapping_add(q_num)
            .wrapping_sub(q_den)
            .wrapping_sub(exp1)
            .wrapping_add(exp2),
    );
    let tmp1 = log2_norm_lc(l_tmp);
    let ltemp = mpy_32_16(exp2, tmp1, 9864); // 10*log(2) in Q15 format = Q0 format
    let tmp1 = round_word(l_shl(ltemp, 12)); // Q12
    l_mult0(tmp1, 10)
}

/// `Scale_sig(mem, 10, qGain - qprevGain)` and the pole-zero filter of the shaping filters
/// (Q1 coefficients) of `nelp_encoder_fx`: `ptr` (`L_FRAME` samples) through `num` / `den` into
/// `out`.
fn nelp_shape_filter(
    mem: &mut [i16],
    q_gain: i16,
    qprev_gain: i16,
    num: &[i16],
    den: &[i16],
    ptr: &[i16],
    out: &mut [i16],
) {
    scale_sig(mem, 10, q_gain.wrapping_sub(qprev_gain));
    pz_filter_sp(num, den, ptr, out, mem, 10, 10, L_FRAME, 1); // 1 = (16-qformat of shape1 cofficient)
}

/// `nelp_encoder_fx`: encode the unvoiced residual `in_fx` (Q`*q_in1`) of a SC-VBR NELP frame:
/// quantise its ten gains, write them (or store them for a partial copy of the channel-aware
/// mode), and generate into `exc_fx` the NELP excitation the decoder will, shaped by the
/// band-pass filters, with the Q of `exc_fx` returned in `*q_in1`.
pub fn nelp_encoder(
    st: &mut EncoderState,
    in_fx: &[i16],
    exc_fx: &mut [i16],
    q_in1: &mut i16,
    reduce_gains: i16,
) {
    let mut ptr_tmp = [0_i16; L_FRAME as usize];
    let rf_flag = st.rf_mode;

    if sub(st.last_nelp_mode, 1) == 0 && sub(st.bwidth, st.last_bwidth) != 0 {
        st.last_nelp_mode = 0;
    }

    let q_in = *q_in1;
    nelp_reset_memories(st);

    // Start Unvoiced/NELP Processing
    let wide = sub(st.bwidth, WB) == 0 || sub(st.bwidth, SWB) == 0;
    let energies = if wide {
        nelp_input_energies(st, in_fx, q_in)
    } else {
        NelpInputEnergies {
            e1: 0,
            qe1: 0,
            el1: 0,
            qel1: 0,
            eh1: 0,
            qeh1: 0,
        }
    };

    let gains = nelp_quantise_gains(st, in_fx, q_in, reduce_gains, rf_flag);

    let gain_fac_fx: i16 = if wide { 19005 } else { 22446 }; // 1.16f / 1.37f in Q14

    // Normalize Gains_fx[10] with headroom 4
    // This fills up qGain with some new value
    let mut gains = gains;
    let q_gain = normalize_arr(&mut gains, NUM_NELP_GAINS, 4);

    generate_nelp_excitation(&mut st.nelp_enc_seed, &gains, exc_fx, gain_fac_fx);
    if wide {
        scale_sig(
            &mut st.bp1_filt_mem_wb,
            4 * 2,
            q_gain.wrapping_sub(st.qprev_gain),
        ); // qf-qAdj
        pz_filter_sp(
            &BP1_NUM_COEF_WB_FX,
            &BP1_DEN_COEF_WB_FX,
            exc_fx,
            &mut ptr_tmp,
            &mut st.bp1_filt_mem_wb,
            4,
            4,
            L_FRAME,
            2,
        );
        exc_fx[..L_FRAME as usize].copy_from_slice(&ptr_tmp);
    } else if sub(st.bwidth, NB) == 0 {
        scale_sig32(
            &mut st.bp1_filt_mem_nb,
            7 * 2,
            q_gain.wrapping_sub(st.qprev_gain),
        );
        pz_filter_dp(
            &BP1_NUM_COEF_NB_FX_ORDER7,
            &BP1_DEN_COEF_NB_FX_ORDER7,
            exc_fx,
            &mut ptr_tmp,
            &mut st.bp1_filt_mem_nb,
            7,
            7,
            L_FRAME,
            sub(16, BP1_COEF_NB_QF_ORDER7),
        );
        exc_fx[..L_FRAME as usize].copy_from_slice(&ptr_tmp);

        scale_sig(exc_fx, L_FRAME, -1); // bring exc to qgain-1
        *q_in1 = q_gain.wrapping_sub(1); // use this temp only in the parent
    }

    let mut e3_fx = l_deposit_l(0);
    for &sample in &exc_fx[..L_FRAME as usize] {
        e3_fx = l_mac(e3_fx, sample, sample); // Q1
    }
    let qe3 = q_gain.wrapping_mul(2).wrapping_add(1);

    if wide {
        nelp_shape_excitation(st, exc_fx, q_gain, &energies, e3_fx, qe3, q_in1, rf_flag);
    }

    st.qprev_gain = q_gain;
}

/// The WB / SWB part of `nelp_encoder_fx` after the band-pass filter: shape the excitation `ptr`
/// (Q`q_gain`) by the shaping filter the band ratios of the filtered excitation select (`fid`,
/// written as `IND_NELP_FID`, or stored for a partial copy) and scale it to the energy of the
/// residual.
#[allow(clippy::too_many_arguments)]
fn nelp_shape_excitation(
    st: &mut EncoderState,
    ptr: &mut [i16],
    q_gain: i16,
    energies: &NelpInputEnergies,
    e3_fx: i32,
    qe3: i16,
    q_in1: &mut i16,
    rf_flag: i16,
) {
    let mut ptr_tmp = [0_i16; L_FRAME as usize];
    let mut filt_res = [0_i16; L_FRAME as usize];

    nelp_shape_filter(
        &mut st.shape1_filt_mem,
        q_gain,
        st.qprev_gain,
        &SHAPE1_NUM_COEF_FX,
        &SHAPE1_DEN_COEF_FX,
        ptr,
        &mut ptr_tmp,
    );
    ptr[..L_FRAME as usize].copy_from_slice(&ptr_tmp);

    let mut e2_fx = l_deposit_l(0);
    for &sample in &ptr[..L_FRAME as usize] {
        let ltemp = l_mult0(sample, sample); // Q(2*qE2+1)
        let ltemp = l_shr_r(ltemp, 4);
        e2_fx = l_add(e2_fx, ltemp);
    }
    let qe2 = q_gain.wrapping_mul(2).wrapping_sub(4);

    let (r_fx, exp1) = nelp_energy_ratio(energies.e1, energies.qe1, e2_fx, qe2, 0);

    let scaled = |ptr: &[i16], filt_res: &mut [i16; L_FRAME as usize]| {
        for (out, &sample) in filt_res.iter_mut().zip(&ptr[..L_FRAME as usize]) {
            let ltemp = l_mult0(r_fx, sample);
            let ltemp = l_shr_r(ltemp, exp1);
            *out = round_word(l_shl(ltemp, 16));
        }
    };

    scaled(ptr, &mut filt_res);

    let qf1 = q_gain;
    scale_sig(
        &mut st.txlpf1_filt2_mem,
        10,
        qf1.wrapping_sub(st.qprev_gain),
    );

    pz_filter_sp(
        &TXLPF1_NUM_COEF_FX,
        &TXLPF1_DEN_COEF_FX,
        &filt_res,
        &mut ptr_tmp,
        &mut st.txlpf1_filt2_mem,
        10,
        10,
        L_FRAME,
        3,
    ); // 1 = (16-qformat of shape1 cofficient)
    filt_res = ptr_tmp;

    let qel2 = qf1;
    let mut el2_fx = l_deposit_l(0);
    for &sample in &filt_res {
        el2_fx = l_mac0(el2_fx, sample, sample); // Q(2*qEL2)
    }
    let qel2 = qel2.wrapping_mul(2);

    scaled(ptr, &mut filt_res);

    let qf = q_gain;
    scale_sig(&mut st.txhpf1_filt2_mem, 10, qf.wrapping_sub(st.qprev_gain));
    pz_filter_sp(
        &TXHPF1_NUM_COEF_FX,
        &TXHPF1_DEN_COEF_FX,
        &filt_res,
        &mut ptr_tmp,
        &mut st.txhpf1_filt2_mem,
        10,
        10,
        L_FRAME,
        3,
    ); // 1 = (16-qformat of shape1 cofficient)

    filt_res = ptr_tmp;

    let qeh2 = qf;
    let mut eh2_fx = l_deposit_l(0);
    for &sample in &filt_res {
        eh2_fx = l_mac0(eh2_fx, sample, sample); // Q(2*qEH2)
    }
    let qeh2 = qeh2.wrapping_mul(2);

    // `IF(EL2_fx==0)` measures EL1 against 0 (sic), `IF(EH2_fx==0)` EH2 itself
    let rl_fx = nelp_band_ratio_db(
        energies.el1,
        energies.qel1,
        el2_fx,
        qel2,
        (energies.el1, energies.qel1),
    );
    let rh_fx = nelp_band_ratio_db(energies.eh1, energies.qeh1, eh2_fx, qeh2, (eh2_fx, qeh2));

    let mut fid: i16 = 0;
    if l_sub(rl_fx, -12288) < 0 {
        // -3 in Q12
        fid = 1;
    } else if l_sub(rh_fx, -12288) < 0 {
        // -3 in Q12
        fid = 2;
    }

    if rf_flag == 0 {
        let qprev_gain = st.qprev_gain;
        match fid {
            1 => {
                // Update other filter memory
                nelp_shape_filter(
                    &mut st.shape3_filt_mem,
                    q_gain,
                    qprev_gain,
                    &SHAPE3_NUM_COEF_FX,
                    &SHAPE3_DEN_COEF_FX,
                    ptr,
                    &mut filt_res,
                );

                // filter the residual to desired shape
                nelp_shape_filter(
                    &mut st.shape2_filt_mem,
                    q_gain,
                    qprev_gain,
                    &SHAPE2_NUM_COEF_FX,
                    &SHAPE2_DEN_COEF_FX,
                    ptr,
                    &mut ptr_tmp,
                );
                ptr[..L_FRAME as usize].copy_from_slice(&ptr_tmp);
            }
            2 => {
                // Update other filter memory
                nelp_shape_filter(
                    &mut st.shape2_filt_mem,
                    q_gain,
                    qprev_gain,
                    &SHAPE2_NUM_COEF_FX,
                    &SHAPE2_DEN_COEF_FX,
                    ptr,
                    &mut filt_res,
                );

                // filter the residual to desired shape
                nelp_shape_filter(
                    &mut st.shape3_filt_mem,
                    q_gain,
                    qprev_gain,
                    &SHAPE3_NUM_COEF_FX,
                    &SHAPE3_DEN_COEF_FX,
                    ptr,
                    &mut ptr_tmp,
                );

                ptr[..L_FRAME as usize].copy_from_slice(&ptr_tmp);
            }
            _ => {
                nelp_shape_filter(
                    &mut st.shape2_filt_mem,
                    q_gain,
                    qprev_gain,
                    &SHAPE2_NUM_COEF_FX,
                    &SHAPE2_DEN_COEF_FX,
                    ptr,
                    &mut filt_res,
                );

                nelp_shape_filter(
                    &mut st.shape3_filt_mem,
                    q_gain,
                    qprev_gain,
                    &SHAPE3_NUM_COEF_FX,
                    &SHAPE3_DEN_COEF_FX,
                    ptr,
                    &mut filt_res,
                );
            }
        }

        let mut e2_fx = l_deposit_l(0);
        for &sample in &ptr[..L_FRAME as usize] {
            let ltemp = l_mult0(sample, sample); // Q(2*qE2+1)
            let ltemp = l_shr_r(ltemp, 4);
            e2_fx = l_add(e2_fx, ltemp);
        }
        let qe2 = q_gain.wrapping_mul(2).wrapping_sub(4);
        let (r_fx, exp1) = nelp_energy_ratio(e3_fx, qe3, e2_fx, qe2, exp1);

        for value in &mut ptr[..L_FRAME as usize] {
            let l_tmp = l_mult0(r_fx, *value);
            let l_tmp = l_shr_r(l_tmp, exp1.wrapping_add(1));
            *value = round_word(l_shl(l_tmp, 16));
        }
        *q_in1 = q_gain.wrapping_sub(1);
    }

    if sub(rf_flag, 1) == 0 {
        st.rf_indx_nelp_fid[0] = fid;
    } else {
        push_indice(st, IND_NELP_FID, fid as u16, 2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_arr_gives_headroom_and_saturates_nothing_in_range() {
        let mut values = [100_i16, -200, 50, 0, 0, 0, 0, 0, 0, 0];
        let qf = normalize_arr(&mut values, 10, 4);
        // 200 has 7 spare bits of 15; four are kept as headroom
        assert_eq!(qf, 3);
        assert_eq!(&values[..3], &[800, -1600, 400]);
    }

    #[test]
    fn normalize_arr_of_silence_is_fifteen_minus_headroom() {
        let mut values = [0_i16; 10];
        assert_eq!(normalize_arr(&mut values, 10, 4), 11);
        assert!(values.iter().all(|&value| value == 0));
    }

    #[test]
    fn a_band_other_than_nb_wb_swb_has_no_codebook_and_writes_nothing() {
        let (mut ig1, mut ig2, mut quant) = (-1_i16, [-1_i16; 2], [7_i16; 10]);
        quantize_uvg(&[100; 10], &mut ig1, &mut ig2, &mut quant, 99);
        assert_eq!((ig1, ig2, quant), (-1, [-1, -1], [7; 10]));
    }

    #[test]
    fn quantised_gains_follow_the_input_gains_in_a_nb_frame() {
        let gains = [800_i16, 820, 790, 810, 805, 1500, 1480, 1510, 1490, 1500];
        let (mut ig1, mut ig2, mut quant) = (0_i16, [0_i16; 2], [0_i16; 10]);
        quantize_uvg(&gains, &mut ig1, &mut ig2, &mut quant, NB);
        assert!((0..32).contains(&ig1));
        assert!(ig2.iter().all(|index| (0..64).contains(index)));
        // the second half is louder than the first one
        assert!(quant[5..].iter().sum::<i16>() > quant[..5].iter().sum::<i16>());
    }
}
