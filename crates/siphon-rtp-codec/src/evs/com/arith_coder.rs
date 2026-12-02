//! Envelope shaping of the TCX arithmetic coder (TS 26.442 `lib_com/arith_coder.c`; TS 26.445
//! §6.2.2.2.4), and `powfp_odd2`, the odd power the encoder's coder and its rate loop use for the
//! symbol probabilities.
//!
//! The reference passes the scaled envelope as a `Word16` view of the same memory as the 32-bit
//! envelope (`envelope = (Word16*)env`); [`env_half`] and [`set_env_half`] are that view, on the
//! little-endian layout of the reference platform.
//!
//! `Overflow` and `Carry`: nothing in this file reads them.

pub mod envelope;
use crate::evs::basop::mpy_32_16_1;
use crate::itu::basic_ops::{
    add, extract_l, l_deposit_h, l_deposit_l, l_shl, l_shr, mult, mult_r, negate, norm_s,
    round_word, shl, shr, sub,
};
use crate::itu::stl2009::l_mac0;

/// `((Word16 *)env)[k]`: half-word `k` of the 32-bit array `env`, low half first.
#[must_use]
pub fn env_half(env: &[i32], k: usize) -> i16 {
    (env[k / 2] >> (16 * (k % 2))) as i16
}

/// `((Word16 *)env)[k] = value`: store half-word `k` of the 32-bit array `env`.
pub fn set_env_half(env: &mut [i32], k: usize, value: i16) {
    let shift = 16 * (k % 2);
    let word = &mut env[k / 2];
    *word = (*word & !(0xFFFF_i32 << shift)) | (i32::from(value as u16) << shift);
}

/// `expfp`: `exp(-x)` in Q31 for `x = x_mantissa * 2^(-x_e)` (a positive `x`, fixed point).
#[must_use]
pub fn expfp(x: i16, x_e: i16) -> i32 {
    // The reference asserts x > 0.
    let l_tmp = l_shl(l_deposit_h(x), x_e);

    // split into integer and fractional parts
    let xi = round_word(l_tmp);
    let xf = negate(extract_l(l_tmp));

    // Fractional part
    // y = 65536 + xf + ((xf*xf) / (2*65536)) + ...
    let mut y = l_mac0(65536, xf, 1);
    let mut tmp = shr(mult(xf, xf), 2);
    y = l_mac0(y, tmp, 1);
    tmp = shr(mult(shr(mult(tmp, xf), 1), (65536 / 3) as i16), 1);
    y = l_mac0(y, tmp, 1);
    tmp = shr(mult(tmp, xf), 3);
    y = l_mac0(y, tmp, 1);

    // Integer part
    let b0 = xi & 1;
    let b1 = xi & 2;
    let b2 = xi & 4;
    let b3 = xi & 8;

    if b0 != 0 {
        y = mpy_32_16_1(y, 24109); // exp(-1) in -1Q16
    }
    if b1 != 0 {
        y = mpy_32_16_1(y, 17739); // exp(-2) in -2Q17
    }
    if b2 != 0 {
        y = mpy_32_16_1(y, 19205); // exp(-4) in -5Q20
    }
    if b3 != 0 {
        y = mpy_32_16_1(y, 22513); // exp(-8) in -11Q26
    }

    // scaling: -1*b0 - 2*b1 -5*b2 -11*b3
    y = l_shr(y, add(add(xi, shr(xi, 2)), shr(b3, 3)));

    // zero for xi >= 16
    if shr(xi, 4) > 0 {
        y = l_deposit_l(0);
    }

    l_shl(y, 15)
}

/// `powfp_odd2`: the powers `(base / 65536)^(2 * exp - 1)` and `(base / 65536)^(2 * exp + 1)`
/// (Q15) of a Q15 `base` for a small non-negative `exp`, returned as `(pout1, pout2)`.
///
/// The multiplication starts from the largest power of two, so that the rounding errors fall at
/// the places the decoder's `ari_decode_14bits_pow` (and the encoder's arithmetic coder) puts
/// them. The reference asserts `exp >= 0` and `15 - norm_s(exp) < 12`; an `exp` outside that
/// (which no frame reaches: the quantised magnitudes are below 2^11) is computed on a larger
/// table instead of reading out of bounds.
#[must_use]
pub fn powfp_odd2(base: i16, exp: i16) -> (i16, i16) {
    // powers of two exponents
    let mut pows = [0i16; 16];
    let mut out = base;
    let mut out2: i16 = 0x7FFF;

    if exp != 0 {
        let exp2 = sub(exp, 1);
        let maxk = sub(15, norm_s(exp)).clamp(0, 15);

        pows[0] = base;
        let mut k: i16 = 0;
        while k < maxk {
            pows[k as usize + 1] = mult_r(pows[k as usize], pows[k as usize]);
            k = add(k, 1);
        }
        k = sub(k, 1);
        let mut h = shl(1, k); // highest bit of exp2
        out2 = base;
        // we already know that "exp" has the highest bit set to one since we calculated the
        // effective length of "exp" earlier on, thus we omit the branch for out2
        out = mult_r(out, pows[(k + 1) as usize]);
        if exp2 & h != 0 {
            out2 = mult_r(out2, pows[(k + 1) as usize]);
        }

        h = shr(h, 1);
        k = sub(k, 1);
        while k >= 0 {
            if exp & h != 0 {
                out = mult_r(out, pows[(k + 1) as usize]);
            }
            if exp2 & h != 0 {
                out2 = mult_r(out2, pows[(k + 1) as usize]);
            }
            h = shr(h, 1);
            k = sub(k, 1);
        }
    }

    (out2, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_halves_alias_the_32_bit_words() {
        let mut env = [0x1234_5678_i32, -1, 0];
        assert_eq!(env_half(&env, 0), 0x5678);
        assert_eq!(env_half(&env, 1), 0x1234);
        set_env_half(&mut env, 1, -2);
        set_env_half(&mut env, 4, 0x7ABC);
        assert_eq!(env[0], 0xFFFE_5678_u32 as i32);
        assert_eq!(env[2], 0x7ABC);
        assert_eq!(env[1], -1);
    }

    #[test]
    fn expfp_of_a_small_argument_is_just_under_one() {
        // x = 4 / 65536: exp(-x) = 1 - x to the first order, y = 65536 - 4 (Q16), shifted to Q31.
        assert_eq!(expfp(1, -14), 65532 << 15);
    }

    #[test]
    fn powfp_odd2_of_zero_is_one_and_the_base() {
        assert_eq!(powfp_odd2(12345, 0), (0x7FFF, 12345));
    }

    #[test]
    fn powfp_odd2_one_is_base_and_base_cubed() {
        // exp = 1: base^1 and base^3 (Q15, rounded per multiplication)
        let (lower, upper) = powfp_odd2(16384, 1);
        assert_eq!(lower, 16384);
        assert_eq!(upper, 4096);
    }

    #[test]
    fn expfp_vanishes_for_large_arguments() {
        // x = 16.0 (Q0 mantissa 16, exponent 0): exp(-16) is below Q31 resolution after scaling.
        assert_eq!(expfp(16, 0), 0);
    }
}
