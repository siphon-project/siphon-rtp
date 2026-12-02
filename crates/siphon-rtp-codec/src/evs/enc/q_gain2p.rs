//! TS 26.442 `lib_enc/q_gain2p.c`: the quantisation of the pitch and codebook gains of the LPD
//! (MODE2) ACELP encoder (TS 26.445 §5.3.3.1.7). The gains are quantised jointly by a
//! memory-less vector quantiser whose codebook search minimises the weighted squared error, or,
//! for the unvoiced subframes, by a scalar quantiser of the codebook gain (with a second,
//! Gaussian excitation when the noise gain mode is on).
//!
//! `Overflow` and `Carry`: nothing here reads them.

use crate::evs::basop::{mpy_32_16_1, mpy_32_32};
use crate::evs::cnst::{MAX_16, NB_QUA_GAIN5B, NB_QUA_GAIN6B, NB_QUA_GAIN7B};
use crate::evs::com::basop_util::{
    basop_util_add_mant_exp, basop_util_divide1616_scale, basop_util_divide3216_scale,
    basop_util_inv_log2, basop_util_lin2db,
};
use crate::evs::com::gain_inov::calc_gain_inov;
use crate::evs::com::math_op::pow2;
use crate::evs::enc::enc_acelp::AcelpCbkCorr;
use crate::evs::rom::{E_ROM_QUA_GAIN5B_CONST, E_ROM_QUA_GAIN6B_CONST, E_ROM_QUA_GAIN7B_CONST};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_l, l_add, l_deposit_h, l_mac, l_mult, l_shl, l_shr, l_sub, mult_r,
    negate, norm_l, norm_s, round_word, shl, sub,
};
use crate::itu::stl2009::{l_lshl, l_mult0};

/// `FUNC_GAIN_ENC_MLESS`: memory-less gain coding.
const FUNC_GAIN_ENC_MLESS: i16 = 0;
/// `FUNC_GAIN_ENC_UV`: UV gains quantizer (5 bits/subframe).
const FUNC_GAIN_ENC_UV: i16 = 2;
/// `FUNC_GAIN_ENC_GACELP_UV`: UV GACELP gain quantizer (7 = 5 - 2 bits/subframe).
const FUNC_GAIN_ENC_GACELP_UV: i16 = 3;

/// `encode_acelp_gains`: quantise the gains of the subframe and write the index at `prm[prm_at]`
/// (which advances). `gains_mode` 1..=3 is the memory-less quantiser of [`gain_enc`], 6 the
/// unvoiced scalar quantiser and 7 the unvoiced one with Gaussian excitation ([`gain_enc_uv`]).
///
/// The reference asserts `gains_mode` is one of those (4 and 5, the AMR-WB gain quantiser, are
/// "to be removed", and no other value is configured); outside them it carries on with the
/// memory-less quantiser and the unchanged mode, which is what this does.
#[allow(clippy::too_many_arguments)]
pub fn encode_acelp_gains(
    code: &[i16],
    gains_mode: i16,
    mean_ener_code: i16,
    clip_gain: i16,
    g_corr: &AcelpCbkCorr,
    gain_pit: &mut i16,
    gain_code: &mut i32,
    prm: &mut [i16],
    prm_at: &mut usize,
    past_gcode: &mut i32,
    gain_inov: &mut i16,
    l_subfr: i16,
    code2: &[i16],
    gain_code2: &mut i32,
    noisy_speech_flag: i8,
) {
    let mut gains_mode = gains_mode;
    let mut func_type = FUNC_GAIN_ENC_MLESS;

    match gains_mode {
        1..=3 => {
            // Memory-less gain coding
            gains_mode = sub(gains_mode, 1);
            func_type = FUNC_GAIN_ENC_MLESS;
        }
        6 => {
            // UV gains quantizer (6 bits/subfr)
            gains_mode = sub(gains_mode, 6);
            func_type = FUNC_GAIN_ENC_UV;
        }
        7 => {
            gains_mode = sub(gains_mode, 7);
            func_type = FUNC_GAIN_ENC_GACELP_UV;
        }
        _ => {}
    }

    let index = if func_type == FUNC_GAIN_ENC_MLESS {
        gain_enc(
            code,
            l_subfr,
            gain_pit,
            gain_code,
            g_corr,
            mean_ener_code,
            clip_gain,
            past_gcode,
            gain_inov,
            gains_mode,
            func_type,
        )
    } else {
        gain_enc_uv(
            code,
            code2,
            l_subfr,
            gain_pit,
            gain_code,
            gain_code2,
            noisy_speech_flag,
            g_corr,
            mean_ener_code,
            past_gcode,
            gain_inov,
            func_type,
        )
    };

    prm[*prm_at] = index;
    *prm_at += 1;
}

/// `gain_enc`: quantisation of the pitch and codebook gains. An initial predicted gain, `gcode0`,
/// is determined from the predicted scaled innovation energy `mean_ener`; the correction factor
/// `g_code / gcode0` is vector quantised along with the pitch gain, searching the codebook that
/// `coder_type` (0, 1, 2) selects for the least weighted squared error. Returns the index;
/// `gain_pit` (Q14) and `gain_code` (Q16) are the quantised gains, `past_gcode` (Q16) the gain
/// of the code divided by the innovation gain and `gain_inov` (Q12) the innovation gain.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn gain_enc(
    code: &[i16],
    lcode: i16,
    gain_pit: &mut i16,
    gain_code: &mut i32,
    g_coeff: &AcelpCbkCorr,
    mean_ener: i16,
    clip_gain: i16,
    past_gcode: &mut i32,
    gain_inov: &mut i16,
    coder_type: i16,
    func_type: i16,
) -> i16 {
    let mut exp_l_tmp1: i16 = 0;
    let mut l_tmp1: i32 = 0;

    // Debug test value (not instrumented)
    let mut gcode0: i16 = -3000;

    // The unscaled innovation energy and the predicted gain code.
    // gain_inov = 1.0f / sqrt((dot_product(code, code, L_SUBFR) + 0.01) / L_SUBFR)
    let mut l_tmp = calc_gain_inov(code, lcode, Some(&mut l_tmp1), Some(&mut exp_l_tmp1));
    *gain_inov = round_word(l_shl(l_tmp, 15 - 3)); // gain_inov in Q12

    // calculate the predicted gain code
    if func_type == FUNC_GAIN_ENC_MLESS {
        // j = 10 * log10((dot_product(code, code, lcode) + 0.01) / lcode)
        let j = basop_util_lin2db(l_tmp1, exp_l_tmp1, 1); // Q8

        // predicted codebook gain
        gcode0 = sub(mean_ener, j); // Q8
    }

    // Compute coefficients needed for the quantization.
    //
    //  coeff[0] =    yy1 yy1
    //  coeff[1] = -2 xn yy1
    //  coeff[2] =    y2 y2
    //  coeff[3] = -2 xn y2
    //  coeff[4] =  2 yy1 y2
    let mut coeff0 = g_coeff.y1y1;
    let mut exp_coeff0 = g_coeff.y1y1_e;
    let mut coeff2 = g_coeff.y2y2;
    let mut exp_coeff2 = g_coeff.y2y2_e;

    let mut coeff1 = g_coeff.xy1;
    let mut exp_coeff1 = add(g_coeff.xy1_e, 1);
    let mut coeff3 = g_coeff.xy2;
    let mut exp_coeff3 = add(g_coeff.xy2_e, 1);
    let mut coeff4 = g_coeff.y1y2;
    let mut exp_coeff4 = add(g_coeff.y1y2_e, 1);

    // Decode codebook gain and the adaptive excitation low-pass filtering factor (finalize
    // computation): gcode0 = pow(10, 0.05 * (Es_pred - Ei)) = pow(2, 0.166096*gcode0), gcode in Q8
    l_tmp = l_mult(gcode0, 5443); // 0.166096f Q15
    let mut exp_gcode0 = add(1, extract_l(l_shr(l_tmp, 24)));
    l_tmp = l_lshl(l_tmp, 7);
    l_tmp &= 0x7FFF_FFFF;

    l_tmp = pow2(30, round_word(l_tmp));
    gcode0 = round_word(l_tmp);
    // exponent of gcode0 = exp_gcode0

    // Find the best quantizer
    //
    // Before doing the computation the exponents of coeff[] are aligned to keep the maximum
    // precision. In the table the pitch gains are in Q14, the code gains are in Q11 and are
    // multiplied by gcode0 which has been multiplied by 2^exp_gcode0. Also when g_pitch*g_pitch,
    // g_code*g_code and g_pitch*g_code are computed they are divided by 2^15:
    //
    //   exp_code = exp_gcode0 + 4
    //
    //   g_pitch*g_pitch  = +1+1
    //   g_pitch          = +1
    //   g_code*g_code    = (2*exp_code)
    //   g_code           = exp_code
    //   g_pitch*g_code   = + 1 + exp_code
    let exp_code = add(exp_gcode0, 4);

    exp_coeff0 = add(exp_coeff0, 2);
    exp_coeff1 = add(exp_coeff1, 1);
    exp_coeff2 = add(exp_coeff2, shl(exp_code, 1));
    exp_coeff3 = add(exp_coeff3, exp_code);
    exp_coeff4 = add(exp_coeff4, add(1, exp_code));

    // Find maximum exponent
    let mut exp_sum = exp_coeff1.max(exp_coeff0);
    exp_sum = exp_coeff2.max(exp_sum);
    exp_sum = exp_coeff3.max(exp_sum);
    exp_sum = exp_coeff4.max(exp_sum);
    exp_sum = add(exp_sum, 2);

    // Align exponents of summands in the loop below.
    let shr_coeff0 = sub(exp_sum, exp_coeff0);
    let shr_coeff1 = sub(exp_sum, exp_coeff1);
    let shr_coeff2 = sub(exp_sum, exp_coeff2);
    let shr_coeff3 = sub(exp_sum, exp_coeff3);
    let shr_coeff4 = sub(exp_sum, exp_coeff4);

    // Codebook search
    let mut dist_min = l_deposit_h(MAX_16);

    let (t_qua_gain, size_clip, mut size): (&[i16], i16, i16) = if coder_type == 0 {
        (&E_ROM_QUA_GAIN5B_CONST, 9, NB_QUA_GAIN5B)
    } else if coder_type == 1 {
        // searching range of the gain quantizer
        (&E_ROM_QUA_GAIN6B_CONST, 6, NB_QUA_GAIN6B)
    } else {
        (&E_ROM_QUA_GAIN7B_CONST, 21, NB_QUA_GAIN7B)
    };

    if sub(clip_gain, 1) == 0 {
        size = sub(size, size_clip); // limit pitch gain  to 1.0
    }
    let gcode0_gi = gcode0;

    let mut index: i16 = 0;

    // divide all coeff1,2,3,4 by coeff0 in order to skip multiplication with coeff0 in the loop
    coeff0 = div_s(0x4000, coeff0);
    coeff1 = mult_r(coeff1, coeff0);
    coeff2 = mult_r(coeff2, coeff0);
    coeff3 = mult_r(coeff3, coeff0);
    coeff4 = mult_r(coeff4, coeff0);

    for i in 0..size {
        // Note: gcode0_gi: either gcode0 or gcode0*gain_inov
        //   g_pitch = *p++;
        //   g_code = gcode0_gi * *p++;
        //
        //   dist = g_pitch*g_pitch * coeff.y1y1
        //   + g_pitch        * coeff.xy1 (negated)
        //   + g_code*g_code  * coeff.y2y2
        //   + g_code         * coeff.xy2 (negated)
        //   + g_pitch*g_code * coeff.y1y2;
        let pitch_entry = t_qua_gain[2 * usize::try_from(i).unwrap_or(0)];
        let code_entry = t_qua_gain[2 * usize::try_from(i).unwrap_or(0) + 1];

        // Since g_code has a significant dynamic, this 16-bit value is normalised
        let g_code_shl = norm_s(code_entry);
        let mut g_code = shl(code_entry, g_code_shl);
        g_code = mult_r(g_code, gcode0_gi);
        l_tmp = l_shr(mpy_32_16_1(l_mult(g_code, g_code), coeff2), shr_coeff2);
        if g_code_shl != 0 {
            l_tmp = l_shr(l_tmp, g_code_shl);
        }
        l_tmp = l_sub(l_tmp, l_shr(l_mult(g_code, coeff3), shr_coeff3));
        l_tmp = l_add(
            l_tmp,
            l_shr(mpy_32_16_1(l_mult(g_code, pitch_entry), coeff4), shr_coeff4),
        );
        if g_code_shl != 0 {
            l_tmp = l_shr(l_tmp, g_code_shl);
        }
        // Here, l_mult0 compensates the factor 0.5 applied to coeff[1..4] before
        l_tmp = l_add(l_tmp, l_shr(l_mult0(pitch_entry, pitch_entry), shr_coeff0));
        l_tmp = l_sub(l_tmp, l_shr(l_mult(pitch_entry, coeff1), shr_coeff1));
        let l_dist = l_sub(l_tmp, dist_min);
        if l_dist < 0 {
            index = i;
        }
        if l_dist < 0 {
            dist_min = l_tmp.min(dist_min);
        }
    }
    let index_entry = 2 * usize::try_from(index).unwrap_or(0);
    *gain_pit = t_qua_gain[index_entry];
    let g_code = t_qua_gain[index_entry + 1];

    l_tmp = l_mult(g_code, gcode0); // Q11*Q15 -> Q27
    exp_gcode0 = add(exp_gcode0, -11);
    l_tmp = l_shl(l_tmp, exp_gcode0); // Q27 -> Q16

    *gain_code = l_tmp;
    // Q16/Q12 => Q5
    let mut scale: i16 = 0;
    l_tmp = l_deposit_h(basop_util_divide3216_scale(l_tmp, *gain_inov, &mut scale));
    *past_gcode = l_shl(l_tmp, sub(scale, 15 - 12));

    index
}

/// `gain_enc_uv`: the quantisation of the codebook gain of an unvoiced subframe (`func_type` 2,
/// 5 bits) or of its GACELP form (`func_type` 3, 7 bits: 5 for the gain and 2 for the Gaussian
/// excitation gain, the pitch gain is zero). Returns the index.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn gain_enc_uv(
    code: &[i16],
    code2: &[i16],
    lcode: i16,
    gain_pit: &mut i16,
    gain_code: &mut i32,
    gain_code2: &mut i32,
    noisy_speech_flag: i8,
    g_coeff: &AcelpCbkCorr,
    mean_ener: i16,
    past_gcode: &mut i32,
    gain_inov: &mut i16,
    func_type: i16,
) -> i16 {
    const LOG2_SCALE: i16 = 16;
    let mut i: i16 = 0;
    let mut pred_nrg_frame: i32 = 0; // to suppress compilation warnings
    let mut g_code2: i16 = 0;
    let mut exp_gcode2: i16 = 0;
    let g_code: i16;
    let exp_gcode: i16;

    let gacelp_uv = func_type == FUNC_GAIN_ENC_GACELP_UV;

    // The unscaled innovation energy and the predicted gain code.
    // gain_inov = 1.0f / sqrt((dot_product(code, code, L_SUBFR) + 0.01) / L_SUBFR)
    let mut l_tmp = calc_gain_inov(code, lcode, None, None);
    *gain_inov = round_word(l_shl(l_tmp, 15 - 3)); // gain_inov in Q12

    // calculate the predicted gain code
    if gacelp_uv {
        // pred_nrg_frame = (float)pow(10.0,mean_ener/20.0);
        l_tmp = l_mult(mean_ener, 10885); // 0.166096f * 2 Q15 -> 6Q25
        pred_nrg_frame = basop_util_inv_log2(l_sub(l_tmp, 503_316_480)); // 15.f Q25 -> 15Q16

        // gcode = pred_nrg_frame * (*gain_inov);
        l_tmp = mpy_32_16_1(pred_nrg_frame, *gain_inov); // 18Q13
        i = norm_l(l_tmp);
        g_code = round_word(l_shl(l_tmp, i));
        exp_gcode = sub(18, i);

        // norm_code2 = 1.0f / sqrt((dot_product(code2, code2, lcode) + 0.01f) / lcode);
        l_tmp = calc_gain_inov(code2, lcode, None, None);
        let norm_code2 = round_word(l_shl(l_tmp, 15 - 3)); // Q12

        // g_code2 = pred_nrg_frame * norm_code2;
        l_tmp = mpy_32_16_1(pred_nrg_frame, norm_code2); // 18Q13
        i = norm_l(l_tmp);
        g_code2 = round_word(l_shl(l_tmp, i));
        exp_gcode2 = sub(18, i);
    } else {
        g_code = *gain_inov;
        exp_gcode = 3;
    }

    // Correlation based
    let tmp = basop_util_divide1616_scale(g_coeff.xy2, mult_r(g_coeff.y2y2, g_code), &mut i);
    l_tmp = l_shl(
        l_deposit_h(tmp),
        add(
            i,
            sub(
                g_coeff.xy2_e,
                add(g_coeff.y2y2_e, add(exp_gcode, LOG2_SCALE)),
            ),
        ),
    );
    // exponent of l_tmp is 16, accounted below by adding log2(2^16)

    let mut index: i16 = 0;

    if l_tmp > 0 {
        // index = (int)(((20.f*log10(g_code)+30.f)/1.9f)+0.5f)));
        // Since ((20*log10(x)+30)/1.9)+0.5 = 63 (max index) implies x is between 2^15 and 2^16,
        // l_tmp might saturate at 65535 and above. That is why log2_scale is 16.
        let tmp = basop_util_lin2db(l_tmp, 16, 0); // Q8

        if gacelp_uv {
            l_tmp = l_mult(add(tmp, 5120), 26214); // 20.0f Q8, 1.0f/1.25f Q15
        } else {
            l_tmp = l_mult(add(tmp, 7680), 17246); // 30.0f Q8, 1.0f/1.9f Q15
        }

        index = round_word(l_shr(l_tmp, 8));
        index = 0.max(63.min(index));
        if gacelp_uv {
            index = 31.min(index);
        }
    }

    // *gain_code= (float) pow(10.f,(((index*1.9f)-30.f)/20.f));
    //
    // gcode0 = pow(10.0, gcode0/20) = pow(2, 3.321928*gcode0/20) = pow(2, 0.166096*gcode0)
    if gacelp_uv {
        l_tmp = l_mac(-111_465_139, shl(index, 16 - 7), 6803); // -0.166096*20.0f Q25, 0.166096f*1.25f Q15
    } else {
        l_tmp = l_mac(-167_197_708, shl(index, 16 - 7), 10341); // -0.166096*30.0f Q25, 0.166096f*1.9f Q15
    }
    i = add(1, extract_l(l_shr(l_tmp, 25)));
    l_tmp = l_lshl(l_tmp, 6);
    l_tmp &= 0x7FFF_FFFF;

    l_tmp = pow2(30, round_word(l_tmp));
    l_tmp = l_shl(l_tmp, i - (31 - 16)); // Q16

    if gacelp_uv {
        // *past_gcode = L_tmp * pred_nrg_frame;
        i = norm_l(l_tmp);
        let mut l_tmp1 = l_shl(l_tmp, i);
        let mut exp_l_tmp1 = sub(15, i);

        i = norm_l(pred_nrg_frame);
        l_tmp1 = mpy_32_32(l_tmp1, l_shl(pred_nrg_frame, i));
        exp_l_tmp1 = add(exp_l_tmp1, sub(15, i));

        *past_gcode = l_shl(l_tmp1, sub(exp_l_tmp1, 15)); // Q16
    } else {
        *past_gcode = l_tmp; // unscaled gain
    }

    *gain_code = l_shl(mpy_32_16_1(*past_gcode, *gain_inov), 3);

    *gain_pit = 0;

    if gacelp_uv {
        let mut s: i16 = 0;
        // c_first = 0.8f*g_coeff->xx - (*gain_code) * (*gain_code) * g_coeff->y2y2;
        // c_first = g_coeff->xx - (*gain_code) * (*gain_code) * g_coeff->y2y2;
        let mut tmp = g_coeff.xx;
        if noisy_speech_flag != 0 {
            tmp = mult_r(26214, tmp); // 0.8f Q15
        }

        let mut s1 = norm_l(*gain_code);
        let mut tmp1 = round_word(l_shl(*gain_code, s1));
        s1 = sub(15, s1);
        tmp1 = mult_r(mult_r(tmp1, tmp1), g_coeff.y2y2);

        let mut c_first: i16 = 0;
        let c_first_e = basop_util_add_mant_exp(
            tmp,
            g_coeff.xx_e,
            negate(tmp1),
            add(g_coeff.y2y2_e, shl(s1, 1)),
            &mut c_first,
        );

        l_tmp = mpy_32_16_1(
            *gain_code,
            basop_util_divide1616_scale(g_code2, g_code, &mut s),
        );
        l_tmp = l_shl(l_tmp, sub(sub(add(s, exp_gcode2), exp_gcode), 2)); // Q16
        let mut l_tmp1 = l_add(l_tmp, 0);

        s1 = norm_l(*gain_code);
        tmp1 = round_word(l_shl(*gain_code, s1));
        s1 = sub(15, s1);

        let mut c_index2: i16 = 0x7FFF;
        let mut c_index2_e: i16 = 127;
        let mut index2: i16 = -3000; // debug check value: every run of the loop below sets it
        for k in 0..4 {
            // c = c_first - L_tmp1 * (L_tmp1 * g_coeff->y1y1 + 2 * (*gain_code) * g_coeff->y1y2);
            s = norm_l(l_tmp1);
            tmp = round_word(l_shl(l_tmp1, s));
            s = sub(15, s);

            let mut c: i16 = 0;
            let mut c_e = basop_util_add_mant_exp(
                mult_r(tmp, g_coeff.y1y1),
                add(s, g_coeff.y1y1_e),
                mult_r(tmp1, g_coeff.y1y2),
                add(add(s1, g_coeff.y1y2_e), 1),
                &mut c,
            );
            c = mult_r(c, tmp);
            c_e = add(c_e, s);
            let product = c;
            c_e = basop_util_add_mant_exp(c_first, c_first_e, negate(product), c_e, &mut c);

            let mut better = 0;
            if sub(c_e, c_index2_e) < 0 {
                better = 1;
            }
            if sub(c_e, c_index2_e) == 0 && sub(abs_s(c), abs_s(c_index2)) < 0 {
                better = 1;
            }

            if better != 0 {
                index2 = k;
                c_index2 = c;
                c_index2_e = c_e;
                *gain_code2 = l_tmp1;
            }

            l_tmp1 = l_add(l_tmp1, l_tmp);
        }

        // check if value was uninitialized
        index = add(index, shl(index2, 5));
    }

    index
}

#[cfg(test)]
mod tests {
    use super::*;

    fn correlations() -> AcelpCbkCorr {
        AcelpCbkCorr {
            xx: 20000,
            y1y1: 18000,
            y2y2: 16000,
            xy1: 12000,
            xy2: 9000,
            y1y2: 5000,
            xx_e: 4,
            y1y1_e: 3,
            y2y2_e: 2,
            xy1_e: 3,
            xy2_e: 2,
            y1y2_e: 2,
        }
    }

    #[test]
    fn the_memory_less_search_returns_an_index_inside_its_codebook() {
        let mut code = [0i16; 64];
        for (i, value) in code.iter_mut().enumerate() {
            *value = ((i as i16 * 37) % 400) - 200;
        }
        for (coder_type, size) in [(0i16, 32i16), (1, 64), (2, 128)] {
            let (mut gain_pit, mut gain_code, mut past, mut inov) = (0i16, 0i32, 0i32, 0i16);
            let index = gain_enc(
                &code,
                64,
                &mut gain_pit,
                &mut gain_code,
                &correlations(),
                1200,
                0,
                &mut past,
                &mut inov,
                coder_type,
                FUNC_GAIN_ENC_MLESS,
            );
            assert!((0..size).contains(&index), "{coder_type}: {index}");
            assert!(inov > 0 && gain_code > 0 && past > 0);
        }
    }

    #[test]
    fn clipping_the_pitch_gain_shrinks_the_search_range() {
        let code = [100i16; 64];
        let run = |clip| {
            let (mut gain_pit, mut gain_code, mut past, mut inov) = (0i16, 0i32, 0i32, 0i16);
            gain_enc(
                &code,
                64,
                &mut gain_pit,
                &mut gain_code,
                &correlations(),
                1200,
                clip,
                &mut past,
                &mut inov,
                1,
                FUNC_GAIN_ENC_MLESS,
            )
        };
        // with clip_gain the last 6 of 64 entries are not searched
        assert!(run(1) < 64 - 6);
    }

    #[test]
    fn the_unvoiced_quantiser_is_a_scalar_index_with_a_zero_pitch_gain() {
        let code = [100i16; 64];
        let code2 = [50i16; 64];
        let (mut gain_pit, mut gain_code, mut gain_code2, mut past, mut inov) =
            (7i16, 0i32, 0i32, 0i32, 0i16);
        let index = gain_enc_uv(
            &code,
            &code2,
            64,
            &mut gain_pit,
            &mut gain_code,
            &mut gain_code2,
            0,
            &correlations(),
            1200,
            &mut past,
            &mut inov,
            FUNC_GAIN_ENC_UV,
        );
        assert_eq!(gain_pit, 0);
        assert!((0..64).contains(&index));
    }

    #[test]
    fn the_gacelp_quantiser_adds_two_bits_of_gaussian_gain_index() {
        let code = [100i16; 64];
        let code2 = [50i16; 64];
        let (mut gain_pit, mut gain_code, mut gain_code2, mut past, mut inov) =
            (7i16, 0i32, 0i32, 0i32, 0i16);
        let index = gain_enc_uv(
            &code,
            &code2,
            64,
            &mut gain_pit,
            &mut gain_code,
            &mut gain_code2,
            1,
            &correlations(),
            1200,
            &mut past,
            &mut inov,
            FUNC_GAIN_ENC_GACELP_UV,
        );
        assert_eq!(gain_pit, 0);
        assert!((0..128).contains(&index), "{index}");
    }

    #[test]
    fn encode_acelp_gains_writes_one_index_and_advances() {
        let code = [100i16; 64];
        let (mut gain_pit, mut gain_code, mut past, mut inov, mut gain_code2) =
            (0i16, 0i32, 0i32, 0i16, 0i32);
        let mut prm = [-1i16; 4];
        let mut at = 1usize;
        encode_acelp_gains(
            &code,
            2,
            1200,
            0,
            &correlations(),
            &mut gain_pit,
            &mut gain_code,
            &mut prm,
            &mut at,
            &mut past,
            &mut inov,
            64,
            &[0; 64],
            &mut gain_code2,
            0,
        );
        assert_eq!(at, 2);
        assert_eq!(prm[0], -1);
        assert!((0..64).contains(&prm[1]));
        assert_eq!(prm[2], -1);
    }
}
