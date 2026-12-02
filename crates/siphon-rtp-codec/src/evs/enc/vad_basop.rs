//! TS 26.442 `lib_enc/vad_basop.c`: the mantissa/exponent helpers of the CLDFB-domain VAD. Every
//! function wraps a `basop_util` routine with the VAD's Q-format convention (`Q = 31 - exponent`).

use crate::evs::cnst::LD_DATA_SCALE;
use crate::evs::com::basop_util::{
    basop_util_add_mant32_exp, basop_util_cmp_mant32_exp, basop_util_divide3232_scale,
    basop_util_f_pow, basop_util_log2, basop_util_pow2, sqrt32,
};
use crate::evs::enc::state::TVadExp;
use crate::itu::basic_ops::{
    add, l_add, l_deposit_h, l_deposit_l, l_shl, l_shr, norm_l, round_word, sub,
};

/// `vad_Sqrt_l`: square root of a Q`io_s16_q` value; `io_s16_q` becomes the output's Q.
pub fn vad_sqrt_l(i_s32_val: i32, io_s16_q: &mut i16) -> i32 {
    let mut exp = sub(31, *io_s16_q);
    let result = sqrt32(i_s32_val, &mut exp);
    *io_s16_q = sub(31, exp);
    result
}

/// `fft_vad_Sqrt_l`: square root of a Q`i_s16_q` value; the output's Q goes to `o_s16_q`.
pub fn fft_vad_sqrt_l(i_s32_val: i32, i_s16_q: i16, o_s16_q: &mut i16) -> i32 {
    let mut exp = sub(31, i_s16_q);
    let result = sqrt32(i_s32_val, &mut exp);
    *o_s16_q = sub(31, exp);
    result
}

/// `VAD_L_div`: `l_var1 / l_var2` (Q`q_l_var1`, Q`q_l_var2`) as a Q31-normalised value; the
/// result's Q goes to `q_out`.
pub fn vad_l_div(l_var1: i32, l_var2: i32, q_l_var1: i16, q_l_var2: i16, q_out: &mut i16) -> i32 {
    let result = l_deposit_h(basop_util_divide3232_scale(l_var1, l_var2, q_out));
    *q_out = add(sub(sub(31, *q_out), q_l_var2), q_l_var1);
    result
}

/// `VAD_Log2`: `log2(value) / 64` of a Q`i_s16_q` value, in Q25 (`LD_DATA_SCALE` = 6).
pub fn vad_log2(i_s32_val: i32, i_s16_q: i16) -> i32 {
    // log10(x) = log2(x) * 1.0/log2(10), exponent LD_DATA_SCALE - 1
    let result = basop_util_log2(i_s32_val);
    l_add(
        result,
        l_shl(l_deposit_l(sub(31, i_s16_q)), 31 - LD_DATA_SCALE),
    )
}

/// `VAD_AddExp`: sum of two mantissa/exponent pairs, normalised; a zero operand returns the other.
#[must_use]
pub fn vad_add_exp(i_t_exp1: &TVadExp, i_t_exp2: &TVadExp) -> TVadExp {
    if i_t_exp1.s32_mantissa == 0 {
        return i_t_exp2.clone();
    }
    if i_t_exp2.s32_mantissa == 0 {
        return i_t_exp1.clone();
    }
    let mut s16_shift = sub(i_t_exp1.s16_exp.min(i_t_exp2.s16_exp), 1);
    let mut t_rtn_val = TVadExp {
        s32_mantissa: l_add(
            l_shr(i_t_exp2.s32_mantissa, sub(i_t_exp2.s16_exp, s16_shift)),
            l_shr(i_t_exp1.s32_mantissa, sub(i_t_exp1.s16_exp, s16_shift)),
        ),
        s16_exp: s16_shift,
    };

    s16_shift = norm_l(t_rtn_val.s32_mantissa);
    t_rtn_val.s32_mantissa = l_shl(t_rtn_val.s32_mantissa, s16_shift);
    t_rtn_val.s16_exp = add(t_rtn_val.s16_exp, s16_shift);
    t_rtn_val
}

/// `VAD_L_ADD`: sum of two Q-format values; the sum's Q goes to `s16_exp`.
pub fn vad_l_add(
    s32_mantissa1: i32,
    i_t_exp1: i16,
    s32_mantissa2: i32,
    i_t_exp2: i16,
    s16_exp: &mut i16,
) -> i32 {
    let result = basop_util_add_mant32_exp(
        s32_mantissa1,
        sub(31, i_t_exp1),
        s32_mantissa2,
        sub(31, i_t_exp2),
        s16_exp,
    );
    *s16_exp = sub(31, *s16_exp);
    result
}

/// `VAD_L_CMP`: compare two Q-format values, -1 / 0 / 1.
#[must_use]
pub fn vad_l_cmp(s32_mantissa1: i32, i_t_exp1: i16, s32_mantissa2: i32, i_t_exp2: i16) -> i16 {
    basop_util_cmp_mant32_exp(
        s32_mantissa1,
        sub(31, i_t_exp1),
        s32_mantissa2,
        sub(31, i_t_exp2),
    )
}

/// `FixSqrt`: square root of a Q`io_s16_q` value rounded to 16 bits; `io_s16_q` becomes its Q.
pub fn fix_sqrt(i_s32_val: i32, io_s16_q: &mut i16) -> i16 {
    let mut exp = sub(31, *io_s16_q);
    let result = round_word(sqrt32(i_s32_val, &mut exp));
    *io_s16_q = sub(15, exp);
    result
}

/// `VAD_Pow`: `base ^ exp` of Q-format operands; the result's Q goes to `o_p_ou_q`.
pub fn vad_pow(
    i_s32_base: i32,
    i_s32_exp: i32,
    i_s16_base_q: i16,
    i_s16_exp_q: i16,
    o_p_ou_q: &mut i16,
) -> i32 {
    let result = basop_util_f_pow(
        i_s32_base,
        sub(31, i_s16_base_q),
        i_s32_exp,
        sub(31, i_s16_exp_q),
        o_p_ou_q,
    );
    *o_p_ou_q = sub(31, *o_p_ou_q);
    result
}

/// `VAD_Pow2`: `2 ^ x` of a Q`i_s16_q` exponent; the result's Q goes to `o_p_ou_q`.
pub fn vad_pow2(i_s32_x: i32, i_s16_q: i16, o_p_ou_q: &mut i16) -> i32 {
    let result = basop_util_pow2(i_s32_x, sub(31, i_s16_q), o_p_ou_q);
    *o_p_ou_q = sub(31, *o_p_ou_q);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_exp_returns_the_other_operand_for_a_zero_mantissa() {
        let zero = TVadExp {
            s16_exp: 5,
            s32_mantissa: 0,
        };
        let value = TVadExp {
            s16_exp: 7,
            s32_mantissa: 1 << 30,
        };
        assert_eq!(vad_add_exp(&zero, &value).s32_mantissa, 1 << 30);
        assert_eq!(vad_add_exp(&value, &zero).s16_exp, 7);
    }

    #[test]
    fn add_exp_of_two_equal_values_doubles_the_value() {
        let value = TVadExp {
            s16_exp: 10,
            s32_mantissa: 1 << 30,
        };
        let sum = vad_add_exp(&value, &value);
        // 2^30 * 2^-10 twice, headroom of one bit: mantissa 2^30 at exponent 9
        assert_eq!(sum.s32_mantissa, 1 << 30);
        assert_eq!(sum.s16_exp, 9);
    }

    #[test]
    fn l_cmp_orders_values_across_exponents() {
        assert_eq!(vad_l_cmp(1 << 30, 20, 1 << 30, 21), 1);
        assert_eq!(vad_l_cmp(1 << 30, 21, 1 << 30, 20), -1);
        assert_eq!(vad_l_cmp(1 << 29, 21, 1 << 30, 22), 0);
    }

    #[test]
    fn log2_of_one_in_q0_is_zero_after_the_scaling_offset() {
        // 2^30 in Q30 is 1.0: log2 = 0
        // the log2 polynomial is not exact: within 2^-9 of zero in Q25 (reference: 46548)
        assert!(vad_log2(1 << 30, 30).abs() < 1 << 16);
    }
}
