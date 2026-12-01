//! Quantisation of the pitch and codebook gains (TS 26.442 `lib_enc/gain_enc_fx.c`): the AMR-WB IO
//! one, `gain_enc_amr_wb_fx`. The other quantisers of the file belong to the EVS ACELP modes.

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{ACELP_12K65, L_SUBFR, MAX_32, MEAN_ENER, NB_QUA_GAIN7B};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::log2::log2_lc;
use crate::evs::com::math_op::{dot_product12, isqrt_lc, pow2};
use crate::evs::enc::acelp_enc_util::IND_ACELP_SUBFR_LOOP_START;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{PRED_GAIN_FX, T_QUA_GAIN6B_FX, T_QUA_GAIN7B_FX};
use crate::itu::basic_ops::{
    add, div_s, extract_h, extract_l, l_add, l_deposit_h, l_deposit_l, l_mac, l_mult, l_negate,
    l_shl, l_shr, l_sub, mult_r, negate, norm_s, shl, shr, sub,
};
use crate::itu::oper_32b::{l_extract, mpy_32_16};
use crate::itu::stl2009::l_mac0;

/// `IND_GAIN`: a slot of the subframe loop of the list of indices.
const IND_GAIN: i16 = IND_ACELP_SUBFR_LOOP_START;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        crate::evs::com::bitstream::reset_indices_enc(&mut st);
        st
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
