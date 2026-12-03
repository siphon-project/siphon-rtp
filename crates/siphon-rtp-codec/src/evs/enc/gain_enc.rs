//! Quantisation of the pitch and codebook gains (TS 26.442 `lib_enc/gain_enc_fx.c`): the AMR-WB IO
//! one, `gain_enc_amr_wb_fx`. The other quantisers of the file belong to the EVS ACELP modes.

use crate::evs::basop::{l_extract_lc, mult_32_16};
use crate::evs::cnst::{
    ACELP_12K65, G_PITCH_MAX_MINUS_MIN_TC192_Q13, G_PITCH_MAX_Q13, G_PITCH_MAX_Q14,
    G_PITCH_MAX_TC192_Q14, G_PITCH_MIN_Q14, G_PITCH_MIN_TC192_Q14, IND_GAIN, IND_GAIN_CODE,
    IND_GAIN_PIT, LG10, LG10_G_CODE_MAX_Q13, LG10_G_CODE_MAX_TC192_Q13, LG10_G_CODE_MAX_TC_Q13,
    LG10_G_CODE_MIN_Q14, LG10_G_CODE_MIN_TC192_Q14, LG10_G_CODE_MIN_TC_Q14, L_FRAME, L_FRAME16K,
    L_SUBFR, MAX_16, MAX_32, MEAN_ENER, NB_QUA_GAIN7B, N_GAIN_CODE_TC, TRANSITION,
};
use crate::evs::com::bitstream::{
    bit_alloc_idx, bit_alloc_idx_16khz, push_indice, tc_subfr2idx, tc_subfr2idx_16khz,
};
use crate::evs::com::log2::{log2_lc, log2_norm_lc};
use crate::evs::com::math_op::{dot_product12, i_mult2, isqrt_lc, pow2};
use crate::evs::com::tools::{dot_product, usquant};
use crate::evs::enc::enc_higher_acelp::gain_quant;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{
    B_1SFR_FX, B_2SFR_FX, B_3SFR_FX, B_4SFR_FX, ES_PRED_QUA_3B_FX, ES_PRED_QUA_4B_FX,
    ES_PRED_QUA_4B_NO_LTP_FX, ES_PRED_QUA_5B_FX, GAIN_BITS_16KHZ_TBL, GAIN_BITS_TBL,
    GAIN_QUA_MLESS_5B_FX, GAIN_QUA_MLESS_6B_FX, GAIN_QUA_MLESS_7B_FX, GP_GAMMA_1SFR_6B_FX,
    GP_GAMMA_1SFR_7B_FX, GP_GAMMA_1SFR_8B_FX, GP_GAMMA_2SFR_6B_FX, GP_GAMMA_2SFR_7B_FX,
    GP_GAMMA_3SFR_6B_FX, GP_GAMMA_4SFR_6B_FX, POW2, POW2_FX, PRED_GAIN_FX, TBL_GAIN_CODE_TC_FX,
    TBL_GAIN_CODE_TC_QUANT_MEAN, T_QUA_GAIN6B_FX, T_QUA_GAIN7B_FX,
};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, extract_l, l_add, l_deposit_h, l_deposit_l, l_mac, l_msu, l_mult,
    l_negate, l_shl, l_shr, l_sub, mult_r, negate, norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::oper_32b::{l_extract, mpy_32_16};
use crate::itu::stl2009::l_mac0;

/// `RANGE` of `gain_enc_fx.c`: the number of table entries searched around the initial index.
const RANGE: i16 = 64;

/// `gain_enc_amr_wb_fx`: quantisation of the pitch and codebook gains (used by the AMR-WB IO mode
/// as well as by the EVS modes that share its tables).
///
/// MA prediction is performed on the innovation energy (in dB, mean removed). An initial predicted
/// gain `gcode0` is determined and the correction factor `alpha = g_code / gcode0` is quantised;
/// the pitch gain and the correction factor are vector quantised with the mean-squared weighted
/// error criterion.
///
/// The reference's `past_qua_en` argument is always `st->past_qua_en_fx` (the gain quantisation
/// memory, 4 words) and is read from `st` here. `g_coeff` holds `<y1,y1>`, its exponent,
/// `-2<xn,y1>` and its exponent. Writes `gain_pit` (the quantised pitch gain, Q14), `gain_code`
/// (Q16), `gain_inov` (the gain of the innovation, Q12) and `norm_gain_code`.
pub fn gain_enc_amr_wb(
    st: &mut EncoderState,
    xn: &[i16],
    q_xn: i16,
    yy1: &[i16],
    y2: &[i16],
    code: &[i16],
    core_brate: i32,
    gain_pit: &mut i16,
    gain_code: &mut i32,
    gain_inov: &mut i16,
    norm_gain_code: &mut i32,
    g_coeff: &[i16],
    clip_gain: i16,
) {
    let mut coeff = [0i16; 5];
    let mut coeff_lo = [0i16; 5];
    let mut exp_coeff = [0i16; 5];
    let mut exp_max = [0i16; 5];
    let mut exp = 0i16;

    let t_qua_gain: &[i16];
    let min_ind: i16;
    let size: i16;
    let n_bits: i16;

    // Find the initial quantization pitch index. Set gains search range.
    if core_brate >= i32::from(ACELP_12K65) {
        t_qua_gain = &T_QUA_GAIN7B_FX;
        // pt at 1/4th of table
        let mut p = RANGE as usize;

        let mut j = NB_QUA_GAIN7B - RANGE;

        if sub(clip_gain, 1) == 0 {
            j = sub(j, 27); // limit gain pitch to 1.0
        }
        let mut min = 0i16;
        let g_pitch = *gain_pit;

        for _ in 0..j {
            if sub(g_pitch, t_qua_gain[p]) > 0 {
                min = add(min, 1);
            }
            p += 2;
        }
        min_ind = min;
        size = RANGE;
        n_bits = 7;
    } else {
        t_qua_gain = &T_QUA_GAIN6B_FX;
        min_ind = 0;
        let mut s = RANGE;
        if sub(clip_gain, 1) == 0 {
            s = sub(s, 16); // limit gain pitch to 1.0
        }
        size = s;
        n_bits = 6;
    }

    // Compute coefficients needed for the quantization.
    //
    //  coeff[0] =    yy1 yy1
    //  coeff[1] = -2 xn yy1
    //  coeff[2] =    y2 y2
    //  coeff[3] = -2 xn y2
    //  coeff[4] =  2 yy1 y2
    //
    // Product <yy1 yy1> and <xn yy1> have been computed in Adpt_enr() and are in vector g_coeff[].
    coeff[0] = g_coeff[0];
    exp_coeff[0] = g_coeff[1];
    coeff[1] = negate(g_coeff[2]); // coeff[1] = -2 xn yy1
    exp_coeff[1] = add(g_coeff[3], 1);

    // Compute scalar product <y2[],y2[]>
    coeff[2] = extract_h(dot_product12(y2, y2, L_SUBFR, &mut exp));
    exp_coeff[2] = add(sub(exp, 18), shl(q_xn, 1)); // -18 (y2 Q9)

    // Compute scalar product -2*<xn[],y2[]>
    coeff[3] = extract_h(l_negate(dot_product12(xn, y2, L_SUBFR, &mut exp)));
    exp_coeff[3] = add(sub(exp, 9 - 1), q_xn); // -9 (y2 Q9), +1 (2 xn y2)

    // Compute scalar product 2*<yy1[],y2[]>
    coeff[4] = extract_h(dot_product12(yy1, y2, L_SUBFR, &mut exp));
    exp_coeff[4] = add(sub(exp, 9 - 1), q_xn); // -9 (y2 Q9), +1 (2 yy1 y2)

    // Find energy of code and compute:
    //   L_tmp = MEAN_ENER - 10log10(energy of code / L_subfr)
    //         = MEAN_ENER - 3.0103*log2(energy of code / L_subfr)
    let mut exp_code = 0i16;
    let mut l_tmp = dot_product12(code, code, L_SUBFR, &mut exp_code);
    let mut l_inov = l_add(l_tmp, 0);
    // exp_code: -18 (code in Q9), -6 (/L_subfr), -31 (L_tmp Q31->Q0); output gain_inov
    let mut exp_inov = sub(exp_code, 18 + 6);
    l_inov = isqrt_lc(l_inov, &mut exp_inov);
    *gain_inov = extract_h(l_shl(l_inov, sub(exp_inov, 3))); // gain_inov in Q12

    exp_code = sub(exp_code, 18 + 6 + 31);
    let mut frac = log2_lc(l_tmp, &mut exp);
    exp = add(exp, exp_code);
    l_tmp = mpy_32_16(exp, frac, -24660); // x -3.0103 (Q13) -> Q14

    l_tmp = l_mac(l_tmp, MEAN_ENER, 8192); // + MEAN_ENER in Q14

    // predicted codebook gain
    l_tmp = l_shl(l_tmp, 10); // From Q14 to Q24
    for (n, &weight) in PRED_GAIN_FX.iter().enumerate() {
        l_tmp = l_mac0(l_tmp, weight, st.past_qua_en[n]); // Q14*Q10 -> Q24
    }

    let gcode0 = extract_h(l_tmp); // From Q24 to Q8

    // gcode0 = pow(10.0, gcode0/20) = pow(2, 3.321928*gcode0/20) = pow(2, 0.166096*gcode0)
    l_tmp = l_mult(gcode0, 5443); // *0.166096 in Q15 -> Q24
    l_tmp = l_shr(l_tmp, 8); // From Q24 to Q16
    let (mut exp_gcode0, frac_gcode0) = l_extract(l_tmp); // Extract exponent of gcode0
    frac = frac_gcode0;

    // Put 14 as exponent so that the output of Pow2() will be: 16384 < Pow2() <= 32767
    let gcode0 = extract_l(pow2(14, frac));
    exp_gcode0 = sub(exp_gcode0, 14);

    // Find the best quantizer. Before doing the computation the exponents of coeff[] are aligned
    // to be sure to have the maximum precision.
    //
    // In the table the pitch gains are in Q14, the code gains are in Q11 and are multiplied by
    // gcode0 which has been multiplied by 2^exp_gcode0. Also when g_pitch*g_pitch, g_code*g_code
    // and g_pitch*g_code are computed they are divided by 2^15. With all the scaling:
    //
    //   exp_code = exp_gcode0-11+15 = exp_gcode0+4
    //
    //   g_pitch*g_pitch  = -14-14+15
    //   g_pitch          = -14
    //   g_code*g_code    = (2*exp_code)+15
    //   g_code           = exp_code
    //   g_pitch*g_code   = -14 + exp_code +15
    //
    //   g_pitch*g_pitch * coeff[0]  ;exp_max0 = exp_coeff[0] - 13
    //   g_pitch         * coeff[1]  ;exp_max1 = exp_coeff[1] - 14
    //   g_code*g_code   * coeff[2]  ;exp_max2 = exp_coeff[2] +15+(2*exp_code)
    //   g_code          * coeff[3]  ;exp_max3 = exp_coeff[3] + exp_code
    //   g_pitch*g_code  * coeff[4]  ;exp_max4 = exp_coeff[4] + 1 + exp_code
    exp_code = add(exp_gcode0, 4);

    exp_max[0] = sub(exp_coeff[0], 13);
    exp_max[1] = sub(exp_coeff[1], 14);
    exp_max[2] = add(exp_coeff[2], add(15, shl(exp_code, 1)));
    exp_max[3] = add(exp_coeff[3], exp_code);
    exp_max[4] = add(exp_coeff[4], add(1, exp_code));

    // Find maximum exponent
    let mut e_max = exp_max[0];
    for &value in &exp_max[1..] {
        e_max = e_max.max(value);
    }

    // align coeff[] and save in special 32 bit double precision
    for i in 0..5 {
        let j = add(sub(e_max, exp_max[i]), 2); // /4 to avoid overflow
        let l_tmp = l_shr(l_deposit_h(coeff[i]), j);
        let (hi, lo) = l_extract(l_tmp);
        coeff[i] = hi;
        coeff_lo[i] = shr(lo, 3); // lo >> 3
    }

    // Codebook search
    let mut dist_min = l_add(MAX_32, 0);
    let mut p = (shl(min_ind, 1)) as usize;

    let mut index = 0i16;
    for i in 0..size {
        let g_pitch = t_qua_gain[p];
        p += 1;
        let mut g_code = t_qua_gain[p];
        p += 1;

        g_code = mult_r(g_code, gcode0);
        let g2_pitch = mult_r(g_pitch, g_pitch);
        let g_pit_cod = mult_r(g_code, g_pitch);
        let l_tmp = l_mult(g_code, g_code);
        let (g2_code, g2_code_lo) = l_extract(l_tmp);

        let mut l_tmp = l_mult(coeff[2], g2_code_lo);
        l_tmp = l_shr(l_tmp, 3);
        l_tmp = l_mac(l_tmp, coeff_lo[0], g2_pitch);
        l_tmp = l_mac(l_tmp, coeff_lo[1], g_pitch);
        l_tmp = l_mac(l_tmp, coeff_lo[2], g2_code);
        l_tmp = l_mac(l_tmp, coeff_lo[3], g_code);
        l_tmp = l_mac(l_tmp, coeff_lo[4], g_pit_cod);
        l_tmp = l_shr(l_tmp, 12);
        l_tmp = l_mac(l_tmp, coeff[0], g2_pitch);
        l_tmp = l_mac(l_tmp, coeff[1], g_pitch);
        l_tmp = l_mac(l_tmp, coeff[2], g2_code);
        l_tmp = l_mac(l_tmp, coeff[3], g_code);
        l_tmp = l_mac(l_tmp, coeff[4], g_pit_cod);

        let l_tmp1 = l_sub(l_tmp, dist_min);
        if l_tmp1 < 0 {
            dist_min = l_add(l_tmp, 0);
            index = i;
        }
    }
    // Read the quantized gains
    index = add(index, min_ind);

    let p = (add(index, index)) as usize;
    *gain_pit = t_qua_gain[p]; // selected pitch gain in Q14
    let g_code = t_qua_gain[p + 1]; // selected code gain in Q11

    l_tmp = l_mult(g_code, gcode0); // Q11*Q0 -> Q12
    l_tmp = l_shl(l_tmp, add(exp_gcode0, 4)); // Q12 -> Q16

    *gain_code = l_tmp; // gain of code in Q16

    // qua_ener = 20*log10(g_code) = 6.0206*log2(g_code) = 6.0206*(log2(g_codeQ11) - 11)
    l_tmp = l_deposit_l(g_code);
    frac = log2_lc(l_tmp, &mut exp);
    exp = sub(exp, 11);
    l_tmp = mpy_32_16(exp, frac, 24660); // x 6.0206 in Q12

    let qua_ener = extract_l(l_shr(l_tmp, 3)); // result in Q10

    // update table of past quantized energies
    st.past_qua_en[3] = st.past_qua_en[2];
    st.past_qua_en[2] = st.past_qua_en[1];
    st.past_qua_en[1] = st.past_qua_en[0];
    st.past_qua_en[0] = qua_ener;

    exp = sub(norm_s(*gain_inov), 1);
    exp = exp.max(0);

    let tmp = div_s(shr(8192, exp), *gain_inov);
    *norm_gain_code = l_shr(mult_32_16(*gain_code, tmp), sub(1, exp));

    push_indice(st, IND_GAIN, index as u16, n_bits);
}

/// `table[index]` for a table row the bit allocation selects; 0 past the table, where the
/// reference would read out of bounds (no valid configuration does).
fn at(table: &[i16], index: i32) -> i16 {
    usize::try_from(index)
        .ok()
        .and_then(|index| table.get(index))
        .copied()
        .unwrap_or(0)
}

/// The gain-bit count of a subframe: `gain_bits_tbl` at 12.8 kHz, `gain_bits_16kHz_tbl` at 16 kHz.
fn gain_bits(core_brate: i32, l_frame: i16, coder_type: i16, i_subfr: i16, tc_subfr: i16) -> i16 {
    if sub(l_frame, L_FRAME) == 0 {
        at(
            &GAIN_BITS_TBL,
            bit_alloc_idx(core_brate, coder_type, i_subfr, tc_subfr2idx(tc_subfr)),
        )
    } else {
        // L_frame == L_FRAME16k
        at(
            &GAIN_BITS_16KHZ_TBL,
            bit_alloc_idx_16khz(
                core_brate,
                coder_type,
                i_subfr,
                tc_subfr2idx_16khz(tc_subfr),
            ),
        )
    }
}

/// `Es_pred_enc_fx`: the predicted scaled innovation energy of the frame (`es_pred`, Q8) from the
/// energy of the residual `res` (Q`q_new`) and the open-loop correlations `voicing`, and its index
/// `indice` in the `nb_bits` table (`no_ltp` selects the table for frames without LTP).
#[allow(clippy::too_many_arguments)]
pub fn es_pred_enc(
    es_pred: &mut i16,
    indice: &mut i16,
    l_frame: i16,
    res: &[i16],
    voicing: &[i16],
    nb_bits: i16,
    no_ltp: i16,
    q_new: i16,
) {
    let mut l_mean_ener_code = l_deposit_l(0);
    let q_res = sub(shl(q_new, 1), 3);

    let weight: i16 = if sub(l_frame, L_FRAME) == 0 {
        8192
    } else {
        6554
    };

    // calculate the average residual signal energy in four subframes
    let mut i_subfr = 0usize;
    while (i_subfr as i16) < l_frame {
        // calculate the energy of residual signal
        let mut tmp16 = mult_r(res[i_subfr], 8192); // remove 2bits
        let mut ener_fx = l_mult(tmp16, tmp16);
        for i in 1..L_SUBFR as usize {
            tmp16 = mult_r(res[i_subfr + i], 8192); // remove 2bits
            ener_fx = l_mac(ener_fx, tmp16, tmp16);
        }

        // ener = 10 * log10(ener / L_SUBFR)
        let mut s1 = 0;
        let mut s0 = norm_l(ener_fx);
        if ener_fx != 0 {
            // Log2_norm_lc doesn't support input <= 0
            s1 = log2_norm_lc(l_shl(ener_fx, s0));
            s0 = sub(30, s0);
        }
        s0 = sub(s0, add(q_res, 6));
        let l_tmp = mpy_32_16(s0, s1, LG10);
        let mut ener_db = extract_l(l_shr(l_tmp, 14 - 8)); // Q8 energy in log10
        if ener_db < 0 && no_ltp == 0 {
            ener_db = 0;
        }

        // update the average energy of residual signal
        l_mean_ener_code = l_mac(l_mean_ener_code, ener_db, weight); // Q24
        i_subfr += L_SUBFR as usize;
    }

    let mean_ener_code16;
    let qua_table: &[i16];
    if no_ltp == 0 {
        // subtract an estimate of adaptive codebook contribution:
        // mean_ener_code -= 10 * (0.5 * voicing[0] + 0.5 * voicing[1])
        l_mean_ener_code = l_msu(l_mean_ener_code, voicing[0], 1280); // Q24
        l_mean_ener_code = l_msu(l_mean_ener_code, voicing[1], 1280); // Q24
        mean_ener_code16 = extract_h(l_mean_ener_code); // Q8

        // quantize the average predicted innovation energy
        qua_table = match nb_bits {
            4 => &ES_PRED_QUA_4B_FX,
            3 => &ES_PRED_QUA_3B_FX,
            _ => &ES_PRED_QUA_5B_FX, // 5 and the reference's default
        };
    } else {
        mean_ener_code16 = extract_h(l_mean_ener_code); // Q8
        qua_table = &ES_PRED_QUA_4B_NO_LTP_FX;
    }

    // maximum number of bit is 6
    let size = extract_l(POW2_FX[nb_bits.clamp(0, 20) as usize]) as usize;

    // find the nearest neighbour (codevector)
    *es_pred = qua_table[0];
    let mut tmp16 = abs_s(sub(mean_ener_code16, qua_table[0]));
    *indice = 0;
    for (i, &entry) in qua_table.iter().enumerate().take(size).skip(1) {
        let tmp16_2 = abs_s(sub(mean_ener_code16, entry));
        if sub(tmp16_2, tmp16) < 0 {
            tmp16 = tmp16_2;
            *indice = i as i16;
            *es_pred = entry;
        }
    }
}

/// `Find_Opt_gainQ_fx`: the entry of the pitch / codebook gain table `cdbk` (`size` pairs of Q14
/// pitch gain and Q9 code-gain correction) that minimises the weighted error for the correlations
/// `coeff` / `exp_coeff` (aligned in place to one exponent) and the predicted code gain `gcode0`
/// (`exp_gcode0`). Writes the chosen pitch gain and the code gain (Q16) and returns the index.
pub fn find_opt_gain_q(
    coeff: &mut [i16; 5],
    exp_coeff: &[i16; 5],
    gain_pit: &mut i16,
    gain_code: &mut i32,
    gcode0: i16,
    exp_gcode0: i16,
    cdbk: &[i16],
    size: i16,
) -> i16 {
    let mut coeff_lo = [0i16; 5];
    let mut exp_max = [0i16; 5];

    // Before the computation the exponents of coeff[] are aligned to keep the maximum precision.
    // In the table the pitch gains are in Q14, the code gains are in Q9 and are multiplied by
    // gcode0, which has been multiplied by 2^exp_gcode0. Also when g_pitch*g_pitch, g_code*g_code
    // and g_pitch*g_code are computed the result is divided by 2^15.
    //   exp_code = exp_gcode0-9+15 = exp_gcode0+6
    let exp_code = add(exp_gcode0, 6);
    exp_max[0] = sub(exp_coeff[0], 13);
    exp_max[1] = sub(exp_coeff[1], 14);
    exp_max[2] = add(exp_coeff[2], add(15, shl(exp_code, 1)));
    exp_max[3] = add(exp_coeff[3], exp_code);
    exp_max[4] = add(exp_coeff[4], add(1, exp_code));

    let mut e_max = exp_max[0];
    for &exp in &exp_max[1..] {
        e_max = e_max.max(exp);
    }

    for i in 0..5 {
        let j = add(sub(e_max, exp_max[i]), 2); // /4 to avoid overflow
        let mut l_tmp = l_deposit_h(coeff[i]);
        l_tmp = l_shr(l_tmp, j);
        let (hi, lo) = l_extract(l_tmp);
        coeff[i] = hi;
        coeff_lo[i] = shr(lo, 3); // lo >> 3
    }

    let mut dist_min = l_deposit_h(MAX_16);
    let mut index: i16 = 0;
    // The reference reads `size` pairs; a table shorter than that is a caller error, so the
    // search stops at the end of the table instead of reading past it.
    let pairs = (size.max(0) as usize).min(cdbk.len() / 2);
    for i in 0..pairs {
        let g_pitch = cdbk[2 * i];
        let mut g_code = cdbk[2 * i + 1];
        g_code = mult_r(g_code, gcode0);
        let g2_pitch = mult_r(g_pitch, g_pitch);
        let g_pit_cod = mult_r(g_code, g_pitch);

        let l_tmp = l_mult(g_code, g_code);
        let (g2_code, g2_code_lo) = l_extract_lc(l_tmp);

        let mut l_tmp = l_mult(coeff[2], g2_code_lo);
        l_tmp = l_shr(l_tmp, 3);
        l_tmp = l_mac(l_tmp, coeff_lo[0], g2_pitch);
        l_tmp = l_mac(l_tmp, coeff_lo[1], g_pitch);
        l_tmp = l_mac(l_tmp, coeff_lo[2], g2_code);
        l_tmp = l_mac(l_tmp, coeff_lo[3], g_code);
        l_tmp = l_mac(l_tmp, coeff_lo[4], g_pit_cod);
        l_tmp = l_shr(l_tmp, 12);
        l_tmp = l_mac(l_tmp, coeff[0], g2_pitch);
        l_tmp = l_mac(l_tmp, coeff[1], g_pitch);
        l_tmp = l_mac(l_tmp, coeff[2], g2_code);
        l_tmp = l_mac(l_tmp, coeff[3], g_code);
        l_tmp = l_mac(l_tmp, coeff[4], g_pit_cod);

        let l_tmp1 = l_sub(l_tmp, dist_min);
        if l_tmp1 < 0 {
            index = i as i16;
        }
        dist_min = l_tmp.min(dist_min);
    }

    let at_index = 2 * (index as usize);
    *gain_pit = cdbk.get(at_index).copied().unwrap_or(0); // selected pitch gain in Q14
    let g_code = cdbk.get(at_index + 1).copied().unwrap_or(0); // selected code gain in Q9
    let mut l_tmp = l_mult(g_code, gcode0); // Q9*Q0 -> Q10
    l_tmp = l_shl(l_tmp, add(exp_gcode0, 6)); // Q10 -> Q16
    *gain_code = l_tmp; // gain of code in Q16
    index
}

/// The three correlations the memory-less quantisers compute besides the two they are given:
/// `coeff` / `exp_coeff` of `<y1,y1>`, `-2<xn,y1>`, `<y2,y2>`, `-2<xn,y2>` and `2<y1,y2>`.
fn gain_correlations(
    g_corr: &[i16],
    xn: &[i16],
    y1: &[i16],
    y2: &[i16],
    q_xn: i16,
) -> ([i16; 5], [i16; 5]) {
    let mut coeff = [0i16; 5];
    let mut exp_coeff = [0i16; 5];
    let mut exp = 0i16;
    coeff[0] = g_corr[0];
    exp_coeff[0] = g_corr[1];
    coeff[1] = negate(g_corr[2]);
    exp_coeff[1] = add(g_corr[3], 1);

    coeff[2] = extract_h(dot_product12(y2, y2, L_SUBFR, &mut exp));
    exp_coeff[2] = add(sub(exp, 18), shl(q_xn, 1)); // -18 (y2 Q9)
    coeff[3] = extract_h(l_negate(dot_product12(xn, y2, L_SUBFR, &mut exp)));
    exp_coeff[3] = add(sub(exp, 9 - 1), q_xn); // -9 (y2 Q9), +1 (2 xn y2)
    coeff[4] = extract_h(dot_product12(y1, y2, L_SUBFR, &mut exp));
    exp_coeff[4] = add(sub(exp, 9 - 1), q_xn); // -9 (y2 Q9), +1 (2 yy1 y2)
    (coeff, exp_coeff)
}

/// `gcode0 = pow(10, x/20)` of a Q8 `gcode0` in dB: the mantissa (exponent 14) and its exponent.
fn gcode0_from_db(gcode0_db: i16) -> (i16, i16) {
    // gcode0 = pow(10.0, gcode0/20) = pow(2, 3.321928*gcode0/20) = pow(2, 0.166096*gcode0)
    let mut l_tmp = l_mult(gcode0_db, 21771); // *0.166096 in Q17 -> Q26
    l_tmp = l_shr(l_tmp, 10); // From Q26 to Q16
    let (exp_gcode0, frac) = l_extract_lc(l_tmp); // exponent of gcode0
    let gcode0 = extract_l(pow2(14, frac)); // 14 as the exponent so Pow2() is in 16384..32767
    (gcode0, sub(exp_gcode0, 14))
}

/// `gcode0 = pow(10, dotp(b, aux, n_pred))` of the `lbr` quantiser: the mantissa and exponent.
fn gcode0_from_prediction(b: &[i16], aux: &[i16], n_pred: i16) -> (i16, i16) {
    // gcode0 = pow(10.0, dotp(b, aux, n_pred)) = pow(2, 3.321928*dotp(b, aux, n_pred))
    let mut l_tmp = dot_product(b, aux, n_pred); // Q25
    l_tmp = mult_32_16(l_tmp, 27213); // *3.321928 in Q13 -> Q23
    l_tmp = l_shr(l_tmp, 7); // From Q23 to Q16
    let (exp_gcode0, frac) = l_extract_lc(l_tmp);
    let gcode0 = extract_l(pow2(14, frac));
    (gcode0, sub(exp_gcode0, 14))
}

/// `norm_gain_code` from `gain_code` and `gain_inov`, the last step of the gain quantisers.
fn normalised_gain_code(gain_code: i32, gain_inov: i16) -> i32 {
    let exp = sub(norm_s(gain_inov), 1).max(0);
    let tmp = div_s(shr(8192, exp), gain_inov);
    l_shr(mult_32_16(gain_code, tmp), sub(1, exp))
}

/// One term `log10(gc_mem[k])` (Q12) of the `lbr` prediction.
fn log10_gain_code(gc: i32) -> i16 {
    let mut exp = norm_l(gc);
    let frac = log2_norm_lc(l_shl(gc, exp));
    exp = sub(sub(30, exp), 16); // Q_format(gc_mem)=16
    let l_tmp1 = mpy_32_16(exp, frac, 9864);
    round_word(l_shl(l_tmp1, 12)) // Q12
}

/// `gain_enc_mless_fx`: quantisation of the pitch and codebook gains without prediction
/// (memory-less). An initial predicted gain `gcode0` is determined from the predicted innovation
/// energy `es_pred`, then the pitch gain and the correction factor `g_code / gcode0` are vector
/// quantised with the mean-squared weighted error criterion. In the fourth subframe of a
/// transition frame the gains are scalar quantised instead.
#[allow(clippy::too_many_arguments)]
pub fn gain_enc_mless(
    st: &mut EncoderState,
    core_brate: i32,
    l_frame: i16,
    coder_type: i16,
    i_subfr: i16,
    tc_subfr: i16,
    xn: &[i16],
    y1: &[i16],
    q_xn: i16,
    y2: &[i16],
    code: &[i16],
    es_pred: i16,
    gain_pit: &mut i16,
    gain_code: &mut i32,
    gain_inov: &mut i16,
    norm_gain_code: &mut i32,
    g_corr: &[i16],
    clip_gain: i16,
) {
    // the rest of the correlation coefficients: c2 = <y2,y2>, c3 = -2<xn,y2>, c4 = 2<y1,y2>
    let (mut coeff, exp_coeff) = gain_correlations(g_corr, xn, y1, y2, q_xn);

    // the unscaled innovation energy
    let mut exp_code = 0i16;
    let mut l_tmp = dot_product12(code, code, L_SUBFR, &mut exp_code);
    let mut exp_inov = sub(exp_code, 18 + 6);
    exp_code = sub(exp_code, 30);

    // the predicted gain code
    let mut tmp = norm_l(l_tmp);
    let frac = log2_norm_lc(l_shl(l_tmp, tmp));
    tmp = add(30 - 18 - 6 - 1, sub(exp_code, tmp)); // exp: -18 (code in Q9), -6 (/L_SUBFR)
    let l_tmp1 = mpy_32_16(tmp, frac, 12330); // Q13
    let ei = round_word(l_shl(l_tmp1, 11)); // Q8
    let gcode0_db = sub(es_pred, ei); // Q8

    // decode the codebook gain and the adaptive excitation low-pass filtering factor
    l_tmp = isqrt_lc(l_tmp, &mut exp_inov);
    *gain_inov = extract_h(l_shl(l_tmp, sub(exp_inov, 3))); // gain_inov in Q12

    let (gcode0, exp_gcode0) = gcode0_from_db(gcode0_db);

    // select the codebook, size and number of bits; set the gains searching range
    let mut n_bits = gain_bits(core_brate, l_frame, coder_type, i_subfr, tc_subfr);

    let transition_third = (sub(tc_subfr, 3 * L_SUBFR) == 0
        && sub(i_subfr, 3 * L_SUBFR) == 0
        && sub(l_frame, L_FRAME) == 0)
        || (sub(tc_subfr, 4 * L_SUBFR) == 0
            && sub(i_subfr, 4 * L_SUBFR) == 0
            && sub(l_frame, L_FRAME16K) == 0);
    if transition_third {
        // *gain_pit  = (0.25*g_corr[3]*g_corr[4] - 0.5*g_corr[1]*g_corr[2]) / tmp1;
        // *gain_code = (0.25*g_corr[1]*g_corr[4] - 0.5*g_corr[0]*g_corr[3]) / tmp1;
        let mut l_tmp1 = l_mult(coeff[0], coeff[2]); // Q31
        let mut exp1 = add(exp_coeff[0], exp_coeff[2]);
        let mut l_tmp2 = l_shr(l_mult(coeff[4], coeff[4]), 2); // Q31
        let mut exp2 = add(exp_coeff[4], exp_coeff[4]);
        let exp_den;
        if sub(exp1, exp2) > 0 {
            l_tmp2 = l_shr(l_tmp2, sub(exp1, exp2)); // Q31
            exp_den = exp1;
        } else {
            l_tmp1 = l_shr(l_tmp1, sub(exp2, exp1)); // Q31
            exp_den = exp2;
        }
        let mut l_frac_den = l_sub(l_tmp1, l_tmp2); // Q31
        let mut frac_den = extract_h(l_frac_den);
        frac_den = frac_den.max(1);
        l_frac_den = l_frac_den.max(1);
        let exp = norm_l(l_frac_den);
        let tmp = div_s(shl(1, sub(14, exp)), frac_den); // Q(14-exp)

        l_tmp1 = l_shr(l_mult(coeff[3], coeff[4]), 2); // Q31
        exp1 = add(exp_coeff[3], exp_coeff[4]);
        l_tmp2 = l_shr(l_mult(coeff[1], coeff[2]), 1); // Q31
        exp2 = add(exp_coeff[1], exp_coeff[2]);
        let exp_num;
        if sub(exp1, exp2) > 0 {
            l_tmp2 = l_shr(l_tmp2, sub(exp1, exp2)); // Q31
            exp_num = exp1;
        } else {
            l_tmp1 = l_shr(l_tmp1, sub(exp2, exp1)); // Q31
            exp_num = exp2;
        }
        let l_frac_num = l_sub(l_tmp1, l_tmp2); // Q31
        let l_div = mult_32_16(l_frac_num, tmp); // Q(30-exp)
        let exp_div = sub(exp_num, exp_den);
        *gain_pit = round_word(l_shl(l_div, add(exp, exp_div))); // Q14

        l_tmp1 = l_shr(l_mult(coeff[1], coeff[4]), 2); // Q31
        exp1 = add(exp_coeff[1], exp_coeff[4]);
        l_tmp2 = l_shr(l_mult(coeff[0], coeff[3]), 1); // Q31
        exp2 = add(exp_coeff[0], exp_coeff[3]);
        let exp_num;
        if sub(exp1, exp2) > 0 {
            l_tmp2 = l_shr(l_tmp2, sub(exp1, exp2)); // Q31
            exp_num = exp1;
        } else {
            l_tmp1 = l_shr(l_tmp1, sub(exp2, exp1)); // Q31
            exp_num = exp2;
        }
        let l_frac_num = l_sub(l_tmp1, l_tmp2); // Q31
        let l_div = mult_32_16(l_frac_num, tmp); // Q(30-exp)
        let exp_div = sub(exp_num, exp_den);
        *gain_code = l_shl(l_div, sub(add(exp, exp_div), 14));

        *gain_pit = (*gain_pit).clamp(G_PITCH_MIN_TC192_Q14, G_PITCH_MAX_TC192_Q14);

        let n_bits2 = shr(add(n_bits, 1), 1);
        n_bits = shr(n_bits, 1);

        // set the quantization step
        let tmp1 = mult_r(
            G_PITCH_MAX_MINUS_MIN_TC192_Q13,
            div_s(1, sub(shl(1, n_bits), 1)),
        ); // Q13
        let pitch = *gain_pit;
        let index = usquant(pitch, gain_pit, G_PITCH_MIN_TC192_Q14, tmp1, shl(1, n_bits));
        push_indice(st, IND_GAIN_PIT, index as u16, n_bits);

        if gcode0 != 0 {
            let tmp = div_s(16384, gcode0); // Q15
            let l_tmp = mult_32_16(*gain_code, tmp); // Q16
            *gain_code = l_shr(l_tmp, add(14, exp_gcode0)); // Q16
        }

        let (mut gain_code16, mut expg) = (0i16, 0i16);
        let index = gain_quant(
            *gain_code,
            &mut gain_code16,
            LG10_G_CODE_MIN_TC192_Q14,
            LG10_G_CODE_MAX_TC192_Q13,
            n_bits2,
            &mut expg,
        );
        push_indice(st, IND_GAIN_CODE, index as u16, n_bits2);

        let l_tmp = l_mult(gain_code16, gcode0); // Q0*Q0 -> Q1
        *gain_code = l_shl(l_tmp, add(add(expg, exp_gcode0), 15)); // Q16
    } else {
        let mut size = extract_l(POW2[n_bits.clamp(0, 20) as usize]);
        let qua_table: &[i16] = match n_bits {
            7 => {
                if sub(clip_gain, 1) == 0 {
                    size = sub(size, 30);
                }
                &GAIN_QUA_MLESS_7B_FX
            }
            5 => {
                if sub(clip_gain, 1) == 0 {
                    size = sub(size, 6);
                }
                &GAIN_QUA_MLESS_5B_FX
            }
            _ => {
                // 6 and the reference's default
                if sub(clip_gain, 1) == 0 {
                    size = sub(size, 14);
                }
                &GAIN_QUA_MLESS_6B_FX
            }
        };

        if sub(clip_gain, 2) == 0 && sub(n_bits, 6) == 0 {
            size = sub(size, 36);
            n_bits = sub(n_bits, 1);
        }

        // search for the best quantizer
        let index = find_opt_gain_q(
            &mut coeff, &exp_coeff, gain_pit, gain_code, gcode0, exp_gcode0, qua_table, size,
        );
        push_indice(st, IND_GAIN, index as u16, n_bits);
    }

    *norm_gain_code = normalised_gain_code(*gain_code, *gain_inov);
}

/// `gain_enc_SQ_fx`: scalar quantisation of the pitch and codebook gains without prediction (the
/// higher ACELP rates, 16 kHz tables). An initial predicted gain `gcode0` is determined from the
/// predicted innovation energy `es_pred`; the correction factor `g_code / gcode0` is then
/// quantised on a logarithmic scale and `gain_pit` on a uniform one, `n_bits` split between the two.
/// `g_corr` holds `<y1,y1>`, its exponent, `<xn,y1>` and its exponent (the reference declares it
/// in/out but never writes it).
#[allow(clippy::too_many_arguments)]
pub fn gain_enc_sq(
    st: &mut EncoderState,
    core_brate: i32,
    coder_type: i16,
    i_subfr: i16,
    tc_subfr: i16,
    xn: &[i16],
    yy1: &[i16],
    y2: &[i16],
    code: &[i16],
    es_pred: i16,
    gain_pit: &mut i16,
    gain_code: &mut i32,
    gain_inov: &mut i16,
    norm_gain_code: &mut i32,
    g_corr: &[i16],
    clip_gain: i16,
    q_xn: i16,
) {
    let mut coeff = [0i16; 5];
    let mut exp_coeff = [0i16; 5];
    let mut exp = 0i16;

    // the rest of the correlation coefficients: c2 = <y2,y2>, c3 = -2<xn,y2>, c4 = 2<y1,y2>
    coeff[0] = g_corr[0];
    exp_coeff[0] = g_corr[1];
    coeff[1] = g_corr[2]; // coeff[1] = xn yy1
    exp_coeff[1] = g_corr[3];

    // <y2[],y2[]>
    coeff[2] = extract_h(dot_product12(y2, y2, L_SUBFR, &mut exp));
    exp_coeff[2] = add(sub(exp, 18), shl(q_xn, 1)); // -18 (y2 Q9)
                                                    // <xn[],y2[]>
    coeff[3] = extract_h(dot_product12(xn, y2, L_SUBFR, &mut exp));
    exp_coeff[3] = add(sub(exp, 9), q_xn); // -9 (y2 Q9), (xn y2)
                                           // <y1[],y2[]>
    coeff[4] = extract_h(dot_product12(yy1, y2, L_SUBFR, &mut exp));
    exp_coeff[4] = add(sub(exp, 9), q_xn); // -9 (y2 Q9), (y1 y2)

    // the unscaled innovation energy: Ecode = (dotp(code, code) + 0.01) / L_SUBFR;
    let mut exp_code = 0i16;
    let mut l_tmp = dot_product12(code, code, L_SUBFR, &mut exp_code);
    let mut exp_inov = sub(exp_code, 18 + 6);
    exp_code = sub(exp_code, 30);

    // the predicted gain code: Ei = 10 * log10((dot_product(code, code) + 0.01) / L_SUBFR)
    let mut tmp = norm_l(l_tmp);
    let frac = log2_norm_lc(l_shl(l_tmp, tmp));
    tmp = add(30 - 18 - 6 - 1, sub(exp_code, tmp)); // exp: -18 (code in Q9), -6 (/L_SUBFR)
    let l_tmp1 = mpy_32_16(tmp, frac, 12330); // Q13
    let ei = round_word(l_shl(l_tmp1, 11)); // Q8
    let gcode0_db = sub(es_pred, ei); // Q8

    // gain_inov = 1.0f / sqrt((dot_product(code, code) + 0.01) / L_SUBFR)
    l_tmp = isqrt_lc(l_tmp, &mut exp_inov);
    *gain_inov = extract_h(l_shl(l_tmp, sub(exp_inov, 3))); // gain_inov in Q12

    // gcode0 = pow(10.0, gcode0/20) = pow(2, 0.166096*gcode0)
    let (gcode0, exp_gcode0) = gcode0_from_db(gcode0_db);

    // the optimal gains:
    //   den = c0*c2 - c4*c4
    //   gain_pit  = (c1*c2 - c3*c4) / den
    //   gain_code = (c3*c0 - c1*c4) / den
    let mut l_tmp1 = l_mult(coeff[0], coeff[2]); // Q31
    let mut exp1 = add(exp_coeff[0], exp_coeff[2]);
    let mut l_tmp2 = l_mult(coeff[4], coeff[4]); // Q31
    let mut exp2 = add(exp_coeff[4], exp_coeff[4]);
    let exp_den;
    if sub(exp1, exp2) > 0 {
        l_tmp2 = l_shr(l_tmp2, sub(exp1, exp2)); // Q31
        exp_den = exp1;
    } else {
        l_tmp1 = l_shr(l_tmp1, sub(exp2, exp1)); // Q31
        exp_den = exp2;
    }
    let mut l_frac_den = l_sub(l_tmp1, l_tmp2); // Q31
    let mut frac_den = extract_h(l_frac_den);
    frac_den = frac_den.max(1);
    l_frac_den = l_frac_den.max(1);
    let exp = norm_l(l_frac_den);
    let tmp = div_s(shl(1, sub(14, exp)), frac_den); // Q(14-exp)

    l_tmp1 = l_mult(coeff[3], coeff[4]); // Q31
    exp1 = add(exp_coeff[3], exp_coeff[4]);
    l_tmp2 = l_mult(coeff[1], coeff[2]); // Q31
    exp2 = add(exp_coeff[1], exp_coeff[2]);
    let mut exp_num;
    if sub(exp1, exp2) > 0 {
        l_tmp2 = l_shr(l_tmp2, sub(exp1, exp2)); // Q31
        exp_num = exp1;
    } else {
        l_tmp1 = l_shr(l_tmp1, sub(exp2, exp1)); // Q31
        exp_num = exp2;
    }
    let mut l_frac_num = l_sub(l_tmp2, l_tmp1); // Q31
    let mut l_div = mult_32_16(l_frac_num, tmp); // Q(30-exp)
    let mut exp_div = sub(exp_num, exp_den);
    *gain_pit = round_word(l_shl(l_div, add(exp, exp_div))); // Q14

    l_tmp1 = l_mult(coeff[1], coeff[4]); // Q31
    exp1 = add(exp_coeff[1], exp_coeff[4]);
    l_tmp2 = l_mult(coeff[0], coeff[3]); // Q31
    exp2 = add(exp_coeff[0], exp_coeff[3]);
    if sub(exp1, exp2) > 0 {
        l_tmp2 = l_shr(l_tmp2, sub(exp1, exp2)); // Q31
        exp_num = exp1;
    } else {
        l_tmp1 = l_shr(l_tmp1, sub(exp2, exp1)); // Q31
        exp_num = exp2;
    }
    l_frac_num = l_sub(l_tmp2, l_tmp1); // Q31
    l_div = mult_32_16(l_frac_num, tmp); // Q(30-exp)
    exp_div = sub(exp_num, exp_den);
    *gain_code = l_shl(l_div, (-31i16).max(sub(add(exp, exp_div), 14))); // Q16

    *gain_pit = G_PITCH_MIN_Q14.max((*gain_pit).min(G_PITCH_MAX_Q14));

    // limit the pitch gain searching range (if indicated by clip_gain)
    if sub(clip_gain, 1) == 0 && sub(*gain_pit, 15565) > 0 {
        *gain_pit = 15565;
    } else if sub(clip_gain, 2) == 0 && sub(*gain_pit, 10650) > 0 {
        *gain_pit = 10650;
    }

    // search for the best quantized values
    let mut n_bits_pitch = at(
        &GAIN_BITS_16KHZ_TBL,
        bit_alloc_idx_16khz(
            core_brate,
            coder_type,
            i_subfr,
            tc_subfr2idx_16khz(tc_subfr),
        ),
    );

    // set number of bits for two SQs
    let n_bits_code = shr(add(n_bits_pitch, 1), 1);
    n_bits_pitch = shr(n_bits_pitch, 1);

    // gain_pit Q: set quantization step (G_PITCH_MAX - G_PITCH_MIN) / ((1 << nBits_pitch) - 1)
    let step = mult_r(G_PITCH_MAX_Q13, div_s(1, sub(shl(1, n_bits_pitch), 1))); // Q13
    let unquantised = *gain_pit;
    let index = usquant(
        unquantised,
        gain_pit,
        G_PITCH_MIN_Q14,
        step,
        shl(1, n_bits_pitch),
    );
    push_indice(st, IND_GAIN_PIT, index as u16, n_bits_pitch);

    // gain_code Q: *gain_code /= gcode0;
    if gcode0 != 0 {
        let tmp = div_s(16384, gcode0); // Q15
        let l_tmp = mult_32_16(*gain_code, tmp); // Q16
        *gain_code = l_shr(l_tmp, add(14, exp_gcode0)); // Q16
    }
    let mut gain_code16 = 0i16;
    let mut expg = 0i16;
    let index = gain_quant(
        *gain_code,
        &mut gain_code16,
        LG10_G_CODE_MIN_Q14,
        LG10_G_CODE_MAX_Q13,
        n_bits_code,
        &mut expg,
    );
    push_indice(st, IND_GAIN_CODE, index as u16, n_bits_code);

    let l_tmp = l_mult(gain_code16, gcode0); // Q0*Q0 -> Q1
    *gain_code = l_shl(l_tmp, add(add(expg, exp_gcode0), 15)); // Q16

    // *norm_gain_code = *gain_code / *gain_inov;
    *norm_gain_code = normalised_gain_code(*gain_code, *gain_inov);
}

/// `gain_enc_gaus_fx`: quantisation of the gain of the Gaussian codebook: `gain` (Q16, in/out: the
/// quantised gain) on `bits` bits by a uniform quantiser of its level in dB between `low_bound`
/// (Q8) and `low_bound + step_size`-steps (`step_size` Q14, `inv_step_size` Q15). Returns the index.
pub fn gain_enc_gaus(
    gain: &mut i32,
    bits: i16,
    low_bound: i16,
    step_size: i16,
    inv_step_size: i16,
) -> i16 {
    // enr = 20.0 * log10(*gain + 0.001), the codebook gain in dB
    let mut exp_gain = norm_l(*gain);
    let mut frac_gain = log2_norm_lc(l_shl(*gain, exp_gain));
    exp_gain = sub(30 - 16, exp_gain);
    let enr = mpy_32_16(exp_gain, frac_gain, LG10); // Output in Q13
    let wenr = extract_h(l_shl(enr, 8 + 3));

    // Quantize linearly the log E
    let wtmp = sub(wenr, low_bound); // Q8
    let mut index = extract_l(l_shr(l_mac(8_388_608, wtmp, inv_step_size), 16 + 8));

    // index [0 (1<<bits)-1]
    index = index.min(sub(shl(1, bits), 1));
    index = index.max(0);

    let l_tmp = l_mac(l_shl(i32::from(low_bound), 7), index, step_size);
    let enr_q = round_word(l_shl(l_tmp, 16 - 7)); // enr_q Q8

    // gain = pow(10.0, enr/20.0), the quantized codebook gain
    let mut enr = l_mult(enr_q, 21772); // 0.166096 in Q17 -> Q26
    enr = l_shr(enr, 10); // Q26->Q16
    let (exp, frac) = l_extract_lc(enr);
    frac_gain = frac;
    let l_tmp = pow2(14, frac_gain); // Put 14 as exponent
    exp_gain = sub(exp, 14);
    *gain = l_shl(l_tmp, add(16, exp_gain));
    index
}

/// `gain_enc_tc_fx`: gain quantisation of a transition-mode subframe, which carries no adaptive
/// excitation: the pitch gain is 0 and the codebook gain is quantised relative to the predicted
/// gain `gcode0`, on 4 or more bits by `gain_quant_fx`, on 2 or 3 bits by a table.
#[allow(clippy::too_many_arguments)]
pub fn gain_enc_tc(
    st: &mut EncoderState,
    core_brate: i32,
    l_frame: i16,
    i_subfr: i16,
    tc_subfr: i16,
    xn: &[i16],
    y2: &[i16],
    code: &[i16],
    es_pred: i16,
    gain_pit: &mut i16,
    gain_code: &mut i32,
    gain_inov: &mut i16,
    norm_gain_code: &mut i32,
    q_xn: i16,
) {
    *gain_pit = 0;

    // get number of bits for gain quantization
    let n_bits = gain_bits(core_brate, l_frame, TRANSITION, i_subfr, tc_subfr);

    // find the code pitch (for current subframe)
    let mut l_tmp = dot_product(y2, y2, L_SUBFR); // -18 (y2 Q9)
    let mut exp_den = norm_l(l_tmp);
    let den = extract_h(l_shl(l_tmp, exp_den));
    exp_den = sub(add(exp_den, 18), shl(q_xn, 1));

    let l_tmp1 = dot_product(xn, y2, L_SUBFR); // -9 (y2 Q9)
    let mut exp_num = sub(norm_l(l_tmp1), 1);
    let mut num = extract_h(l_shl(l_tmp1, exp_num));
    exp_num = sub(add(exp_num, 8), q_xn);

    let sign = shr(num, 16) | 1; // extract sign: -1 if num < 0, else 1
    num = abs_s(num);

    // compute gain = xy/yy
    let mut g_code = div_s(num, den);
    let shift = sub(exp_num, exp_den); // Gain_trans in Q7
    g_code = i_mult2(g_code, sign); // apply sign
    *gain_code = l_shr(l_deposit_l(g_code), shift);

    // calculate the predicted gain code: Ecode = (dotp(code, code) + 0.01) / L_SUBFR;
    // gain_inov = 1.0 / sqrt(Ecode)
    let mut expg = 0i16;
    l_tmp = dot_product12(code, code, L_SUBFR, &mut expg);
    expg = sub(expg, 18 + 6); // exp: -18 (code in Q9), -6 (/L_SUBFR)
    let expg2 = expg;
    let l_tmp1 = l_add(0, l_tmp);
    l_tmp = isqrt_lc(l_tmp, &mut expg);
    *gain_inov = extract_h(l_shl(l_tmp, sub(expg, 3)));

    let mut e_tmp = norm_l(l_tmp1);
    let f_tmp = log2_norm_lc(l_shl(l_tmp1, e_tmp));
    e_tmp = sub(expg2, add(1, e_tmp));
    let l_tmp1 = mpy_32_16(e_tmp, f_tmp, 12330); // Q13, 10*log10(2) in Q12
    let ei = round_word(l_shl(l_tmp1, 11)); // Q8
    let gcode0_db = sub(es_pred, ei); // Q8

    let (gcode0, exp_gcode0) = gcode0_from_db(gcode0_db);

    if sub(n_bits, 3) > 0 {
        if gcode0 != 0 {
            let tmp16 = div_s(16384, gcode0); // Q15
            let l_tmp = mult_32_16(*gain_code, tmp16); // Q16
            *gain_code = l_shr(l_tmp, add(14, exp_gcode0)); // Q16
        } else {
            *gain_code = MAX_32;
        }
        let mut gain_code16 = 0i16;
        let index = gain_quant(
            *gain_code,
            &mut gain_code16,
            LG10_G_CODE_MIN_TC_Q14,
            LG10_G_CODE_MAX_TC_Q13,
            n_bits,
            &mut expg,
        );
        let l_tmp = l_mult(gain_code16, gcode0); // Q0*Q0 -> Q1
        *gain_code = l_shl(l_tmp, add(add(expg, exp_gcode0), 15)); // Q16
        push_indice(st, IND_GAIN_CODE, index as u16, n_bits);
    } else {
        let mut index = N_GAIN_CODE_TC - 1;
        for (i, &mean) in TBL_GAIN_CODE_TC_QUANT_MEAN.iter().enumerate() {
            let l_tmp = l_mult(mean, gcode0); // Q13*Q0 -> Q14
            let l_tmp = l_shl(l_tmp, add(exp_gcode0, 2)); // Q14 -> Q16
            if l_sub(*gain_code, l_tmp) < 0 {
                index = i as i16;
                break;
            }
        }

        // 3-bit -> 2-bit encoding
        if sub(n_bits, 2) == 0 {
            index = shr(index, 1);
            let wgain_code = TBL_GAIN_CODE_TC_FX[shl(index, 1) as usize & 7];
            let l_tmp = l_mult(wgain_code, gcode0); // Q13*Q0 -> Q14
            *gain_code = l_shl(l_tmp, add(exp_gcode0, 2));
        } else {
            // n_bits == 3
            let wgain_code = TBL_GAIN_CODE_TC_FX[index as usize & 7];
            let l_tmp = l_mult(wgain_code, gcode0); // Q13*Q0 -> Q14
            *gain_code = l_shl(l_tmp, add(exp_gcode0, 2));
        }
        push_indice(st, IND_GAIN_CODE, index as u16, n_bits);
    }

    // decode normalized codebook gain
    *norm_gain_code = normalised_gain_code(*gain_code, *gain_inov);
}

/// `gain_enc_lbr_fx`: memory-less quantisation of the pitch and codebook gains of ACELP at 6.6 and
/// 7.5 kbit/s (here also 7.2 and 8.0): the gain codebooks and the gain estimation constants are
/// different in each subframe, the estimated gain `gcode0` comes from the classification and the
/// previous quantised gains (`gc_mem` / `gp_mem`, kept by the caller over the frame's subframes),
/// and the correction factor is vector quantised with the pitch gain.
#[allow(clippy::too_many_arguments)]
pub fn gain_enc_lbr(
    st: &mut EncoderState,
    core_brate: i32,
    coder_type: i16,
    i_subfr: i16,
    xn: &[i16],
    y1: &[i16],
    q_xn: i16,
    y2: &[i16],
    code: &[i16],
    gain_pit: &mut i16,
    gain_code: &mut i32,
    gain_inov: &mut i16,
    norm_gain_code: &mut i32,
    g_corr: &[i16],
    gc_mem: &mut [i32],
    gp_mem: &mut [i16],
    clip_gain: i16,
) {
    let mut aux = [0i16; 10];

    // c2 = <y2,y2>, c3 = -2<xn,y2>, c4 = 2<y1,y2>
    let (mut coeff, exp_coeff) = gain_correlations(g_corr, xn, y1, y2, q_xn);

    // Ecode = (dotp(code, code) + 0.01) / L_SUBFR; gain_inov = 1.0 / sqrt(Ecode)
    let mut exp_code = 0i16;
    let l_tmp = dot_product12(code, code, L_SUBFR, &mut exp_code);
    let mut l_inov = l_add(0, l_tmp);
    let mut exp_inov = sub(exp_code, 18 + 6);
    l_inov = isqrt_lc(l_inov, &mut exp_inov);
    *gain_inov = extract_h(l_shl(l_inov, sub(exp_inov, 3))); // gain_inov in Q12

    // select the codebook, size and number of bits; set the gains searching range
    let n_bits = at(
        &GAIN_BITS_TBL,
        bit_alloc_idx(core_brate, coder_type, i_subfr, 0),
    );
    let mut size = extract_l(POW2[n_bits.clamp(0, 20) as usize]);
    let ctype = shl(sub(coder_type, 1), 1);
    let clipped = sub(clip_gain, 1) == 0;

    // calculate prediction of gcode, search for the best codeword
    let index;
    if i_subfr == 0 {
        let cdbk: &[i16] = match n_bits {
            8 => {
                if clipped {
                    size = sub(size, 60);
                }
                &GP_GAMMA_1SFR_8B_FX
            }
            7 => {
                if clipped {
                    size = sub(size, 27);
                }
                &GP_GAMMA_1SFR_7B_FX
            }
            6 => {
                if clipped {
                    size = sub(size, 10);
                }
                &GP_GAMMA_1SFR_6B_FX
            }
            // The reference leaves the codebook unset for any other bit count, which the bit
            // allocation of this subframe never selects.
            _ => &[],
        };
        aux[0] = 4096;
        aux[1] = shl(ctype, 12);

        // gcode0 = pow(10, dotp(b, aux, n_pred) - 0.5 * log10(Ecode))
        exp_code = sub(exp_code, 18 + 6 + 1);
        let mut exp = norm_l(l_tmp);
        let frac = log2_norm_lc(l_shl(l_tmp, exp));
        exp = sub(exp_code, exp);
        let l_tmp1 = mpy_32_16(exp, frac, 24660); // Q14, 10*log10(2) in Q13
        let mut l_tmp = dot_product(&B_1SFR_FX, &aux, 2); // Q25
        l_tmp = mult_32_16(l_tmp, 320); // Q14, 20 in Q4
        l_tmp = l_sub(l_tmp, l_tmp1); // Q14
        let gcode0_db = round_word(l_shl(l_tmp, 10)); // Q8

        let (gcode0, exp_gcode0) = gcode0_from_db(gcode0_db);
        index = find_opt_gain_q(
            &mut coeff, &exp_coeff, gain_pit, gain_code, gcode0, exp_gcode0, cdbk, size,
        );
        gc_mem[0] = *gain_code;
        gp_mem[0] = *gain_pit;
    } else if sub(i_subfr, L_SUBFR) == 0 {
        let cdbk: &[i16] = match n_bits {
            7 => {
                if clipped {
                    size = sub(size, 30);
                }
                &GP_GAMMA_2SFR_7B_FX
            }
            6 => {
                if clipped {
                    size = sub(size, 12);
                }
                &GP_GAMMA_2SFR_6B_FX
            }
            _ => &[],
        };
        aux[0] = 4096;
        aux[1] = shl(ctype, 12);
        aux[2] = log10_gain_code(gc_mem[0]); // log10(gc_mem[0])
        aux[3] = shr(gp_mem[0], 2);

        let (gcode0, exp_gcode0) = gcode0_from_prediction(&B_2SFR_FX, &aux, 4);
        index = find_opt_gain_q(
            &mut coeff, &exp_coeff, gain_pit, gain_code, gcode0, exp_gcode0, cdbk, size,
        );
        gc_mem[1] = *gain_code;
        gp_mem[1] = *gain_pit;
    } else if sub(i_subfr, 2 * L_SUBFR) == 0 {
        if clipped {
            size = sub(size, 11);
        }
        aux[0] = 4096;
        aux[1] = shl(ctype, 12);
        aux[2] = log10_gain_code(gc_mem[0]);
        aux[3] = log10_gain_code(gc_mem[1]);
        aux[4] = shr(gp_mem[0], 2);
        aux[5] = shr(gp_mem[1], 2);

        let (gcode0, exp_gcode0) = gcode0_from_prediction(&B_3SFR_FX, &aux, 6);
        index = find_opt_gain_q(
            &mut coeff,
            &exp_coeff,
            gain_pit,
            gain_code,
            gcode0,
            exp_gcode0,
            &GP_GAMMA_3SFR_6B_FX,
            size,
        );
        gc_mem[2] = *gain_code;
        gp_mem[2] = *gain_pit;
    } else if sub(i_subfr, 3 * L_SUBFR) == 0 {
        if clipped {
            size = sub(size, 11);
        }
        aux[0] = 4096;
        aux[1] = shl(ctype, 12);
        aux[2] = log10_gain_code(gc_mem[0]);
        aux[3] = log10_gain_code(gc_mem[1]);
        aux[4] = log10_gain_code(gc_mem[2]);
        aux[5] = shr(gp_mem[0], 2);
        aux[6] = shr(gp_mem[1], 2);
        aux[7] = shr(gp_mem[2], 2);

        let (gcode0, exp_gcode0) = gcode0_from_prediction(&B_4SFR_FX, &aux, 8);
        index = find_opt_gain_q(
            &mut coeff,
            &exp_coeff,
            gain_pit,
            gain_code,
            gcode0,
            exp_gcode0,
            &GP_GAMMA_4SFR_6B_FX,
            size,
        );
    } else {
        // The reference leaves `index` at 0 and the gains as the caller passed them for any other
        // subframe start, which a 12.8 kHz frame never has.
        index = 0;
    }

    *norm_gain_code = normalised_gain_code(*gain_code, *gain_inov);
    push_indice(st, IND_GAIN, index as u16, n_bits);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        crate::evs::com::bitstream::reset_indices_enc(&mut st);
        st
    }

    /// The inputs of the known answers of `gain_enc_SQ_fx` below: a silent target and the same
    /// correlations as the first one.
    fn sq_inputs() -> ([i16; 64], [i16; 64]) {
        let mut y2 = [0i16; 64];
        let mut code = [0i16; 64];
        for index in 0..64usize {
            y2[index] = ((index * 29) % 100) as i16 - 50 + if index < 8 { 300 } else { 0 };
            code[index] = if index % 9 == 0 {
                512
            } else if index % 13 == 0 {
                -512
            } else {
                0
            };
        }
        (y2, code)
    }

    fn sq_pushed(st: &EncoderState) -> Vec<(u16, i16)> {
        st.ind_list
            .iter()
            .filter(|indice| indice.nb_bits != -1)
            .map(|indice| (indice.value, indice.nb_bits))
            .collect()
    }

    #[test]
    fn the_scalar_quantiser_clips_the_pitch_gain_as_the_flag_says() {
        // Known answers of the reference (`gain_enc_SQ_fx`, 64 kbit/s, 6 + 6 bits), without the
        // pitch gain clipping and with each of the two clipping flags (15565 and 10650 in Q14).
        let (y2, code) = sq_inputs();
        for (clip, expected_gain_pit, expected_index) in
            [(0, 16536, 52), (1, 15582, 49), (2, 10494, 33)]
        {
            let mut st = state();
            let (mut gain_pit, mut gain_code, mut gain_inov, mut norm_gain_code) =
                (0i16, 0i32, 0i16, 0i32);
            gain_enc_sq(
                &mut st,
                64000,
                0,
                0,
                -1,
                &[0; 64],
                &[0; 64],
                &y2,
                &code,
                -525,
                &mut gain_pit,
                &mut gain_code,
                &mut gain_inov,
                &mut norm_gain_code,
                &[16384, 0, 16384, 0],
                clip,
                9,
            );
            assert_eq!(
                (gain_pit, gain_code, gain_inov, norm_gain_code),
                (expected_gain_pit, 2390, 9459, 1034),
                "clip {clip}"
            );
            assert_eq!(sq_pushed(&st), [(expected_index, 6), (0, 6)], "clip {clip}");
        }
    }

    #[test]
    fn the_scalar_quantiser_matches_the_reference_on_a_silent_target_with_a_clipped_gain() {
        // Known answer of the reference (`gain_enc_SQ_fx`, 64 kbit/s, clip flag 2): the pitch gain
        // clips to 10650 and is quantised on 6 bits, the codebook gain on 6 bits.
        let mut st = state();
        let y2 = [
            256, 444, 322, 240, 181, 131, 89, 62, 47, 33, 25, 19, 14, 7, 2, 4, 9, 8, 6, 6, 5, 3, 2,
            2, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 218, 378,
            274, 204, 153, 111, 76, 53, 40, 28, 21, 16, 12, 5, 1,
        ];
        let mut code = [0i16; 64];
        code[0] = 512;
        code[1] = 512;
        code[49] = 435;
        code[50] = 435;
        let (mut gain_pit, mut gain_code, mut gain_inov, mut norm_gain_code) =
            (0i16, 0i32, 0i16, 0i32);
        gain_enc_sq(
            &mut st,
            64000,
            0,
            0,
            -1,
            &[0; 64],
            &[0; 64],
            &y2,
            &code,
            -525,
            &mut gain_pit,
            &mut gain_code,
            &mut gain_inov,
            &mut norm_gain_code,
            &[16384, 0, 16384, 0],
            2,
            9,
        );
        assert_eq!(
            (gain_pit, gain_code, gain_inov, norm_gain_code),
            (10494, 4463, 17658, 1035)
        );
        let pushed: Vec<(u16, i16)> = st
            .ind_list
            .iter()
            .filter(|indice| indice.nb_bits != -1)
            .map(|indice| (indice.value, indice.nb_bits))
            .collect();
        assert_eq!(pushed, [(33, 6), (0, 6)]);
    }

    /// A subframe with a unit-energy-ish code, a target close to the filtered adaptive excitation.
    fn inputs() -> ([i16; 64], [i16; 64], [i16; 64], [i16; 64]) {
        let mut xn = [0i16; 64];
        let mut yy1 = [0i16; 64];
        let mut y2 = [0i16; 64];
        let mut code = [0i16; 64];
        for i in 0..64 {
            xn[i] = ((i as i16 * 37) % 200) - 100;
            yy1[i] = xn[i] / 2;
            y2[i] = ((i as i16 * 53) % 120) - 60;
        }
        for i in (0..64).step_by(9) {
            code[i] = if i % 2 == 0 { 512 } else { -512 };
        }
        (xn, yy1, y2, code)
    }

    #[test]
    fn quantises_to_a_table_entry_and_pushes_the_index() {
        let mut st = state();
        let (xn, yy1, y2, code) = inputs();
        // <yy1,yy1> and -2<xn,yy1> as the adaptive codebook search leaves them
        let g_coeff = [3000i16, 10, 2500, 10];
        let (mut gain_pit, mut gain_code, mut gain_inov, mut norm) = (9000i16, 0i32, 0i16, 0i32);
        gain_enc_amr_wb(
            &mut st,
            &xn,
            3,
            &yy1,
            &y2,
            &code,
            23850,
            &mut gain_pit,
            &mut gain_code,
            &mut gain_inov,
            &mut norm,
            &g_coeff,
            0,
        );
        let entry = &st.ind_list[IND_GAIN as usize];
        assert_eq!(entry.nb_bits, 7);
        let index = entry.value as usize;
        assert!(index < 128);
        // the quantised pitch gain is the table's
        assert_eq!(gain_pit, T_QUA_GAIN7B_FX[2 * index]);
        assert!(gain_inov > 0);
        // the memory of past energies moved on by one
        assert_ne!(st.past_qua_en[0], 0);
    }

    #[test]
    fn low_rates_use_the_6_bit_table_and_clipping_limits_the_pitch_gain_range() {
        let mut st = state();
        let (xn, yy1, y2, code) = inputs();
        let g_coeff = [3000i16, 10, 2500, 10];
        let (mut gain_pit, mut gain_code, mut gain_inov, mut norm) = (9000i16, 0i32, 0i16, 0i32);
        gain_enc_amr_wb(
            &mut st,
            &xn,
            3,
            &yy1,
            &y2,
            &code,
            8850,
            &mut gain_pit,
            &mut gain_code,
            &mut gain_inov,
            &mut norm,
            &g_coeff,
            1,
        );
        let entry = &st.ind_list[IND_GAIN as usize];
        assert_eq!(entry.nb_bits, 6);
        // with clipping only the first 48 entries are searched
        assert!(entry.value < 48);
        assert_eq!(gain_pit, T_QUA_GAIN6B_FX[2 * entry.value as usize]);
    }
}
