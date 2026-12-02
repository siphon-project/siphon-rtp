//! Mantissa/exponent arithmetic, logarithms, divisions and scaling helpers of the BASOP framework
//! (TS 26.442 `lib_com/basop_util.c`).
//!
//! Only the functions the decoder executes are ported. The reference `assert`s its preconditions;
//! where a violated one would index a table out of range the Rust clamps the index instead, which
//! changes nothing for an input the reference accepts.

use crate::evs::basop::{mpy_32_16_1, mpy_32_32, mult_32_16};
use crate::evs::cnst::{LD_DATA_SCALE, WORD16_BITS};
use crate::evs::com::math_op::isqrt_lc;
use crate::evs::rom::{
    BASOP_UTIL_NORMRECIPROCAL, EXP2W_TAB_LONG, EXP2X_TAB_LONG, EXP2_TAB_LONG, F_ATAN_EXPAND_RANGE,
    INVDIFFTABLE, INVTABLE, ISQRTDIFFTABLE, ISQRTTABLE, LDCOEFF, SINETABLE512, SQRTDIFFTABLE,
    SQRTTABLE,
};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, extract_l, l_abs, l_add, l_deposit_h, l_deposit_l, l_mac, l_msu,
    l_mult, l_shl, l_shr, l_sub, mult, mult_r, negate, norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::stl2009::{
    div_l, l_add_c, l_lshl, l_lshr, l_mac0, l_mac_ns, l_msu0, l_msu_ns, l_mult0, lshr, mac_r,
    mpy_32_16_ss, msu_r, StlFlags,
};

/// `LD`: log2 of the sine table's quarter-wave length (`SINETAB` = `SineTable512`).
const LD: i16 = 9;

/// `BASOP_Util_Log2`: `log2(x) / 64` in Q31 (`LD_DATA_SCALE` = 6) for `x >= 0` in Q31;
/// `MIN_32` for zero.
#[must_use]
pub fn basop_util_log2(x: i32) -> i32 {
    if x == 0 {
        return i32::MIN;
    }
    // normalize input, calculate integer part
    let exp_e = norm_l(x);
    let x = l_shl(x, exp_e);
    let mut exp = l_deposit_l(exp_e);

    // calculate (1-normalized_input)
    let n_in = extract_h(l_sub(i32::MAX, x));

    // approximate ln() for the fractional part (nIn*c0 + nIn^2*c1 + ... )
    let mut accu_res = l_mult(n_in, LDCOEFF[0]);
    let mut accu_sqr = mult(n_in, n_in);
    for &coefficient in &LDCOEFF[1..6] {
        accu_res = l_mac(accu_res, accu_sqr, coefficient);
        accu_sqr = mult(accu_sqr, n_in);
    }
    accu_res = l_mac(accu_res, accu_sqr, LDCOEFF[6]);

    // ld(fractional part) = ln(fractional part)/ln(2), 1/ln(2) = (1 + 0.44269504)
    accu_res = l_mac0(l_shr(accu_res, 1), extract_h(accu_res), 14506);

    accu_res = l_shr(accu_res, LD_DATA_SCALE - 1); // fractional part/LD_DATA_SCALE
    exp = l_shl(exp, 31 - LD_DATA_SCALE); // integer part/LD_DATA_SCALE
    l_sub(accu_res, exp)
}

/// `BASOP_Util_InvLog2`: `2^(64·x)` for `x` in Q31 (scaled by `LD_DATA_SCALE`), as an integer
/// mantissa; 0 below -31/64, `MAX_32` at or above 31/64 and for zero.
#[must_use]
pub fn basop_util_inv_log2(x: i32) -> i32 {
    if x < -1_040_187_392 {
        return 0;
    }
    if l_sub(x, 1_040_187_392) >= 0 || x == 0 {
        return 0x7FFF_FFFF;
    }

    let frac = extract_l(x & 0x3FF);

    let index3 = (l_shr(x, 10) & 0x1F) as usize;
    let index2 = (l_shr(x, 15) & 0x1F) as usize;
    let index1 = (l_shr(x, 20) & 0x1F) as usize;

    let mut exp = extract_l(l_shr(x, 25));
    if x > 0 {
        exp = sub(31, exp);
    }
    if x < 0 {
        exp = negate(exp);
    }

    // The tables are UWord32; the reference hands them to Word32 operators unchanged.
    let lookup3f = l_add(
        EXP2X_TAB_LONG[index3] as i32,
        l_shr(mpy_32_16_1(0x0016_302F, frac), 1),
    );
    let lookup12 = mpy_32_32(EXP2_TAB_LONG[index1] as i32, EXP2W_TAB_LONG[index2] as i32);
    let lookup = mpy_32_32(lookup12, lookup3f);

    l_shr(lookup, sub(exp, 3))
}

/// `BASOP_Util_Divide_MantExp`: `a / b` on 16-bit mantissa/exponent pairs (`b_m != 0`), by a
/// table-interpolated reciprocal of `b`.
pub fn basop_util_divide_mant_exp(
    a_m: i16,
    a_e: i16,
    b_m: i16,
    b_e: i16,
    ptr_result_m: &mut i16,
    ptr_result_e: &mut i16,
) {
    // normalize b
    let pre_shift = norm_s(b_m);
    let mut m = shl(b_m, pre_shift);

    // make b positive
    if m < 0 {
        m = negate(m);
    }

    // get table index (upper 6 bits minus 32): index = (m >> 9) - 32
    let index = mac_r(-32768 - (32 << 16), m, 1 << 6);
    // b_m == 0 (excluded by the reference's assert) would index -32
    let index = index.clamp(0, 31) as usize;

    // get fractional part for interpolation (lower 9 bits)
    let frac = shl(m & 0x1FF, 1); // Q10

    // interpolate 1/b
    m = msu_r(INVTABLE[index], INVDIFFTABLE[index], frac);

    // restore sign
    if b_m < 0 {
        m = negate(m);
    }

    // multiply with a
    let m32 = l_mult(a_m, m);

    // normalize result
    let post_shift = norm_l(m32);
    m = round_word(l_shl(m32, post_shift));

    *ptr_result_e = sub(add(add(a_e, sub(1, b_e)), pre_shift), post_shift);
    *ptr_result_m = m;
}

/// `Sqrt32_common`: the square-root mantissa of a normalised `m` (`m >= 2^30` or zero) with
/// exponent `e`, by table interpolation; an odd exponent multiplies by `sqrt(1/2)`.
#[must_use]
pub fn sqrt32_common(m: i32, e: i16) -> i32 {
    let mut m = m;
    let m16 = round_word(m);

    // get table index (upper 6 bits minus 32): index = (m16 >> 9) - 32
    let index = mac_r(-32768 - (32 << 16), m16, 1 << 6);

    // get fractional part for interpolation (lower 9 bits)
    let frac = m16 & 0x1FF; // Q9

    // interpolate (the table is not read for m == 0, whose index is -32)
    if m != 0 {
        let index = index.clamp(0, 31) as usize;
        m = l_mac(SQRTTABLE[index], SQRTDIFFTABLE[index], frac);
    }

    // handle odd exponents
    if e & 1 != 0 {
        m = mpy_32_16_1(m, 0x5a82);
    }
    m
}

/// `Sqrt32`: square root of `mantissa · 2^exponent` (`mantissa >= 0`); the result's exponent is
/// written back to `exponent`.
pub fn sqrt32(mantissa: i32, exponent: &mut i16) -> i32 {
    // normalize
    let pre_shift = norm_l(mantissa);
    let e = sub(*exponent, pre_shift);
    let mantissa = l_shl(mantissa, pre_shift);

    // calc mantissa
    let mantissa = sqrt32_common(mantissa, e);

    // e = (e + 1) >> 1
    *exponent = mult_r(e, 1 << 14);
    mantissa
}

/// `Sqrt16_common`: the 16-bit square-root mantissa of a normalised `m` (`m >= 2^14` or zero) with
/// exponent `e`, by table interpolation; an odd exponent multiplies by `sqrt(1/2)`.
#[must_use]
pub fn sqrt16_common(m: i16, e: i16) -> i16 {
    let mut m = m;

    // get table index (upper 6 bits minus 32): index = (m >> 9) - 32
    let index = mac_r(-32768 - (32 << 16), m, 1 << 6);

    // get fractional part for interpolation (lower 9 bits)
    let frac = m & 0x1FF; // Q9

    // interpolate (the table is not read for m == 0, whose index is -32)
    if m != 0 {
        let index = index.clamp(0, 31) as usize;
        m = mac_r(SQRTTABLE[index], SQRTDIFFTABLE[index], frac);
    }

    // handle odd exponents
    if e & 1 != 0 {
        m = mult_r(m, 0x5a82);
    }
    m
}

/// `Sqrt16`: square root of `mantissa · 2^exponent` (`mantissa >= 0`); the result's exponent is
/// written back to `exponent`.
pub fn sqrt16(mantissa: i16, exponent: &mut i16) -> i16 {
    // normalize
    let pre_shift = norm_s(mantissa);
    let e = sub(*exponent, pre_shift);
    let mantissa = shl(mantissa, pre_shift);

    // calc mantissa
    let mantissa = sqrt16_common(mantissa, e);

    // e = (e + 1) >> 1
    *exponent = mult_r(e, 1 << 14);
    mantissa
}

/// `Sqrt16norm`: [`sqrt16`] for an already normalised `mantissa` (`>= 2^14` or zero), with the
/// result's exponent written back to `exponent`.
pub fn sqrt16norm(mantissa: i16, exponent: &mut i16) -> i16 {
    // calc mantissa
    let mantissa = sqrt16_common(mantissa, *exponent);

    // e = (e + 1) >> 1
    *exponent = mult_r(*exponent, 1 << 14);
    mantissa
}

/// `getScaleFactor16`: headroom of `x[0..len_x]` in `[0, 15]`, 0 if all values are zero.
#[must_use]
pub fn get_scale_factor16(x: &[i16], len_x: i16) -> i16 {
    let mut x_max: i16 = 0;
    let mut x_min: i16 = 0;
    for &value in &x[..len_x.max(0) as usize] {
        if value >= 0 {
            x_max = x_max.max(value);
        }
        if value < 0 {
            x_min = x_min.min(value);
        }
    }
    let mut i_max = 0x10;
    let mut i_min = 0x10;
    if x_max != 0 {
        i_max = norm_s(x_max);
    }
    if x_min != 0 {
        i_min = norm_s(x_min);
    }
    i_max.min(i_min) & 0xF
}

/// `getScaleFactor32`: headroom of `x[0..len_x]` in `[0, 31]`, 0 if all values are zero.
#[must_use]
pub fn get_scale_factor32(x: &[i32], len_x: i16) -> i16 {
    let mut x_max: i32 = 0;
    let mut x_min: i32 = 0;
    for &value in &x[..len_x.max(0) as usize] {
        if value >= 0 {
            x_max = x_max.max(value);
        }
        if value < 0 {
            x_min = x_min.min(value);
        }
    }
    let mut i_max = 0x20;
    let mut i_min = 0x20;
    if x_max != 0 {
        i_max = norm_l(x_max);
    }
    if x_min != 0 {
        i_min = norm_l(x_min);
    }
    i_max.min(i_min) & 0x1F
}

/// `BASOP_Util_Divide3232_uu_1616_Scale`: `x / y` for `x >= 0`, `y > 0` on their 16 most
/// significant bits; the result is `z · 2^s`.
pub fn basop_util_divide3232_uu_1616_scale(x: i32, y: i32, s: &mut i16) -> i16 {
    if x == 0 {
        *s = 0;
        return 0;
    }
    let mut sx = norm_l(x);
    let sy = norm_l(y);

    let mut x16 = extract_h(l_shl(x, sx));
    let y16 = extract_h(l_shl(y, sy));

    if sub(x16, y16) > 0 {
        sx = sub(sx, 1);
    }
    if sub(y16, x16) < 0 {
        x16 = mult_r(x16, 0x4000);
    }

    let z = div_s(x16, y16);
    *s = sub(sy, sx);
    z
}

/// `divide1616`: signed `x / y` in Q15 for `|x| < |y|` (`0x7fff`, negated by the sign, otherwise).
#[must_use]
pub fn divide1616(x: i16, y: i16) -> i16 {
    let num = abs_s(x);
    let den = abs_s(y);

    let sign = (x ^ y) & -32768;

    let mut z = 0x7fff;
    if sub(num, den) < 0 {
        z = div_s(num, den);
    }

    if sign != 0 {
        z = negate(z);
    }
    z
}

/// `findIndexOfMinWord32`: the index of the first minimum of `x[0..len]`.
#[must_use]
pub fn find_index_of_min_word32(x: &[i32], len: i16) -> i16 {
    let mut indx: i16 = 0;
    for i in 1..len.max(0) {
        if l_sub(x[i as usize], x[indx as usize]) < 0 {
            indx = i;
        }
    }
    indx
}

/// `divide3232`: signed `L_num / L_denom` in Q15 for `|L_num| < |L_denom|`, the denominator
/// rounded to 16 bits after both are normalised by the smaller headroom.
#[must_use]
pub fn divide3232(l_num: i32, l_denom: i32) -> i16 {
    let sign = (l_num ^ l_denom) as u32 & 0x8000_0000;

    let l_num = l_abs(l_num);
    let l_denom = l_abs(l_denom);

    // limit the range of denominator to Word16
    let z = norm_l(l_num).min(norm_l(l_denom));
    let l_num = l_shl(l_num, z);
    let l_denom = l_shl(l_denom, z);

    // round_fx instead of extract_h improves spectral distortion in E_UTIL_lev_dur (schur version).
    let mut z = div_l(l_num, round_word(l_denom));
    if sign != 0 {
        z = negate(z);
    }
    z
}

/// `BASOP_Util_Divide3232_Scale`: `x / y` with the denominator reduced to 16 bits; the result is
/// `z · 2^s`.
pub fn basop_util_divide3232_scale(x: i32, y: i32, s: &mut i16) -> i16 {
    let mut sy = norm_l(y);
    if sy > 0 {
        sy = sub(sy, 1);
    }
    let y = l_shl(y, sy);
    let z = basop_util_divide3216_scale(x, extract_h(y), s);
    *s = add(*s, sy);
    z
}

/// `BASOP_Util_Divide3216_Scale`: signed `x / y`, not normalised; the result is `z · 2^s`, and
/// `s = 0` for `x == 0`. `y` must be non-zero.
pub fn basop_util_divide3216_scale(x: i32, y: i16, s: &mut i16) -> i16 {
    // check, if numerator equals zero, return zero then
    if x == 0 {
        *s = 0;
        return 0;
    }
    let sign = extract_h(x) ^ y; // just to exor the sign bits
    let mut x = l_abs(x);
    let mut y = abs_s(y);
    let sx = sub(norm_l(x), 1);
    x = l_shl(x, sx);
    let sy = norm_s(y);
    y = shl(y, sy);
    *s = sub(sy, sx);

    let mut z = div_s(round_word(x), y);
    if sign < 0 {
        // if sign bits differ, negate the result
        z = negate(z);
    }
    z
}

/// `BASOP_Util_Divide1616_Scale`: signed `x / y` for 16-bit operands, not normalised; the result
/// is `z · 2^s`, and `s = 0` for `x == 0`. `y` must be non-zero.
pub fn basop_util_divide1616_scale(x: i16, y: i16, s: &mut i16) -> i16 {
    let (mut x, mut y) = (x, y);
    let mut sign: i16 = 0;
    if x < 0 {
        x = negate(x);
        sign ^= 1;
    }
    if y < 0 {
        y = negate(y);
        sign ^= 1;
    }
    if x == 0 {
        *s = 0;
        return 0;
    }
    let sx = norm_s(x);
    x = shl(x, sx);
    x = shr(x, 1);
    *s = sub(1, sx);

    let sy = norm_s(y);
    y = shl(y, sy);
    *s = add(*s, sy);

    // y == 0 is excluded by the reference's assert; div_s answers it saturated, never panics
    let mut z = div_s(x, y);
    if sign != 0 {
        z = negate(z);
    }
    z
}

/// `BASOP_Util_Add_MantExp`: `a_m·2^a_e + b_m·2^b_e` for 16-bit mantissas; the normalised sum's
/// mantissa into `ptr_sum_m`, its exponent returned. The exponent difference is limited to ±15.
pub fn basop_util_add_mant_exp(a_m: i16, a_e: i16, b_m: i16, b_e: i16, ptr_sum_m: &mut i16) -> i16 {
    let mut shift = sub(a_e, b_e);
    if shift >= 0 {
        shift = shift.min(15);
    }
    if shift < 0 {
        shift = shift.max(-15);
    }
    let mut a_e = a_e.max(b_e);
    // mantissa belonging to the higher exponent, and the one belonging to the lower exponent
    let mut l_hm = l_deposit_l(a_m);
    let mut l_lm = l_deposit_l(a_m);
    if shift >= 0 {
        l_lm = l_deposit_l(b_m);
    }
    if shift < 0 {
        l_hm = l_deposit_l(b_m);
    }
    if shift > 0 {
        shift = negate(shift);
    }
    l_hm = l_shr(l_hm, shift); // shift left due to negative shift parameter
    a_e = add(a_e, shift);
    l_hm = l_add(l_hm, l_lm);
    let shift = norm_l(l_hm);
    l_hm = l_shl(l_hm, shift);
    *ptr_sum_m = extract_h(l_hm);

    a_e = sub(a_e, shift);
    if l_hm != 0 {
        a_e = add(a_e, 16);
    }
    a_e
}

/// `Inv16`: `1 / (mantissa · 2^exponent)` by a table-interpolated reciprocal; the result's
/// mantissa returned (Q15), its exponent written back into `exponent`. `mantissa` must be
/// non-zero.
pub fn inv16(mantissa: i16, exponent: &mut i16) -> i16 {
    // absolute
    let mut m = abs_s(mantissa);

    // normalize
    let pre_shift = norm_s(m);
    let e = sub(*exponent, pre_shift);
    m = shl(m, pre_shift);

    // get table index (upper 6 bits minus 32): index = (m >> 9) - 32
    let index = mac_r(-32768 - (32 << 16), m, 1 << 6);
    // mantissa == 0 (excluded by the reference's assert) would index -32
    let index = index.clamp(0, 31) as usize;

    // get fractional part for interpolation (lower 9 bits)
    let frac = shl(m & 0x1FF, 1); // Q10

    // interpolate
    m = msu_r(INVTABLE[index], INVDIFFTABLE[index], frac);

    // restore sign
    if mantissa < 0 {
        m = negate(m);
    }

    // e = 1 - e
    *exponent = sub(1, e);
    m
}

/// `set_zero_Word8`: `x[0..n] = 0`.
pub fn set_zero_word8(x: &mut [i8], n: i32) {
    x[..n.max(0) as usize].fill(0);
}

/// `copyWord8`: `dst[0..n] = src[0..n]`.
pub fn copy_word8(src: &[i8], dst: &mut [i8], n: i32) {
    let n = n.max(0) as usize;
    dst[..n].copy_from_slice(&src[..n]);
}

/// `fixp_sin_cos_residual_16`: split the angle `x` (`flag_radix2 == 0`: radians, Q(15-2-scale)
/// scaled by 1/pi first; otherwise already in units of pi) into a sine-table point, written to
/// `sine` / `cosine`, and the residual angle it returns (Q15, radians).
pub fn fixp_sin_cos_residual_16(
    x: i16,
    scale: i16,
    sine: &mut i16,
    cosine: &mut i16,
    flag_radix2: i8,
) -> i16 {
    let shift = 15 - LD - 1 - scale;
    let mut x = x;
    if flag_radix2 == 0 {
        x = mult_r(x, 10430); // 1.0/EVS_PI Q15
    }
    let mut s = shr(x, shift);

    let mut residual = x & ((1 << shift) - 1);
    // We assume "2+scale" is a constant
    residual = shl(residual, 2 + scale);
    residual = mult_r(residual, 25736); // EVS_PI/4.0 Q15

    // Sine sign symmetry
    let ssign = s & ((1 << LD) << 1);
    // Cosine sign symmetry
    let csign = add(s, 1 << LD) & ((1 << LD) << 1);
    // Modulo PI
    s &= (2 << LD) - 1;
    // PI/2 symmetry
    s = s.min(sub(2 << LD, s));

    let tmp = sub(1 << LD, s).min(s);
    s = sub(tmp, s);
    let entry = SINETABLE512[tmp.clamp(0, 256) as usize].v;
    let (mut sl, mut cl) = if s == 0 {
        (entry.im, entry.re)
    } else {
        (entry.re, entry.im)
    };
    if ssign != 0 {
        sl = negate(sl);
    }
    if csign != 0 {
        cl = negate(cl);
    }
    *sine = sl;
    *cosine = cl;
    residual
}

/// `getCosWord16R2`: `cos(pi · theta)` for `theta` in Q15 units of pi, result Q15.
#[must_use]
pub fn get_cos_word16_r2(theta: i16) -> i16 {
    let (mut sine, mut cosine) = (0, 0);
    let residual = fixp_sin_cos_residual_16(theta, 1, &mut sine, &mut cosine, 1);
    // This negation prevents the subsequent addition from overflow
    sine = negate(sine);
    msu_r(l_mult(sine, residual), cosine, -32768)
}

/// `imult1616`: `x · y` as an integer, low 16 bits (the reference asserts it fits).
#[must_use]
pub fn imult1616(x: i16, y: i16) -> i16 {
    extract_l(l_mult0(x, y))
}

/// `idiv1616`: integer division `x / y` truncated toward zero, `y != 0`.
#[must_use]
pub fn idiv1616(x: i16, y: i16) -> i16 {
    let num = abs_s(x);
    let mut den = abs_s(y);
    let sign = (x ^ y) & i16::MIN;

    // make num > den
    let mut s = add(sub(norm_s(den), norm_s(num)), 1);
    s = s.max(0);
    den = shl(den, s);

    // divide and shift
    let mut y = shr(div_s(num, den), sub(15, s));
    if sign != 0 {
        y = negate(y);
    }
    y
}

/// `idiv1616U`: integer division `x / y` of non-negative `x`, positive `y`, truncated.
#[must_use]
pub fn idiv1616_u(x: i16, y: i16) -> i16 {
    // make y > x to meet the requirements for div_s parameters
    let mut sx = norm_s(x);
    let sy = norm_s(y);
    let mut x = shl(x, sx);
    let y = shl(y, sy);
    if x >= y {
        x = shr(x, 1);
        sx = sub(sx, 1);
    }
    // divide and shift
    shr(div_s(x, y), sub(15, sub(sy, sx)))
}

/// `norm_llQ31`: normalise the 64-bit accumulator `(l_c, l_sum)` (`l_c` the upper bits Q-1,
/// `l_sum` the lower bits, unsigned Q31) to a Q31 mantissa with exponent `exp` in `[-32, 31]`.
///
/// Clears `Carry` on entry and leaves it as its two `L_add_c` calls set it.
pub fn norm_ll_q31(l_c: i32, l_sum: i32, exp: &mut i16, flags: &mut StlFlags) -> i32 {
    // Move MSBit of L_sum into L_c
    flags.carry = false;
    let l_tmp = l_add_c(l_sum, l_sum, flags); // L_tmp = L_sum << 1
    let mut l_c = l_add_c(l_c, l_c, flags);
    let mut l_sum = l_sum;
    let i;
    if l_c != 0 && l_c != -1 {
        let shift = norm_l(l_c);
        l_c = l_shl(l_c, shift);
        i = sub(31, shift); // positive exponent
        l_sum = l_lshr(l_tmp, 1); // L_sum with MSBit=0
        l_sum = l_lshr(l_sum, i);
        l_sum = l_add(l_c, l_sum);
    } else {
        let mut exponent = -32; // default exponent, if total sum=0
        if l_sum != 0 {
            exponent = norm_l(l_sum);
            l_sum = l_shl(l_sum, exponent);
            exponent = negate(exponent); // negative or zero exponent
        }
        i = exponent;
    }
    *exp = i;
    l_sum
}

/// `Dot_productSq16HQ`: `L_off + Σ 2·x[i]²` accumulated to 64 bits through the carry operators,
/// normalised by [`norm_ll_q31`] to a Q31 mantissa with exponent `exp`.
pub fn dot_product_sq16_hq(
    l_off: i32,
    x: &[i16],
    lg: i16,
    exp: &mut i16,
    flags: &mut StlFlags,
) -> i32 {
    // Clear carry flag and init sum
    flags.carry = false;
    let mut l_c: i32 = 0;
    let mut l_sum = l_mac_ns(l_off, 0, 0, flags);
    if l_sum > 0 {
        l_c = l_mac_ns(l_c, 0, 0, flags);
    }
    if l_sum < 0 {
        l_c = l_msu_ns(l_c, 0, 0, flags);
    }
    for &value in &x[..lg.max(0) as usize] {
        flags.carry = false;
        l_sum = l_mac_ns(l_sum, value, value, flags);
        flags.overflow = false; // the reference clears the warning L_mult raises for -32768²
        l_c = l_mac_ns(l_c, 0, 0, flags);
    }
    norm_ll_q31(l_c, l_sum, exp, flags)
}

/// `limitScale32` (`basop_util.h`, a static inline there): clamp a shift computed just before to
/// a valid 32-bit shift, `[-31, 31]`.
#[must_use]
pub fn limit_scale32(s: i16) -> i16 {
    let mut s = s;
    if s >= 0 {
        s = s.min(31);
    }
    if s < 0 {
        s = s.max(1 - 32);
    }
    s
}

/// `Dot_product16HQ`: `L_off + Σ 2·x[i]·y[i]` accumulated to 64 bits through the carry
/// operators, normalised by [`norm_ll_q31`] to a Q31 mantissa with exponent `exp`.
pub fn dot_product16_hq(
    l_off: i32,
    x: &[i16],
    y: &[i16],
    lg: i16,
    exp: &mut i16,
    flags: &mut StlFlags,
) -> i32 {
    // Clear carry flag and init sum
    flags.carry = false;
    let mut l_c: i32 = 0;
    let mut l_sum = l_mac_ns(l_off, 0, 0, flags);
    if l_sum > 0 {
        l_c = l_mac_ns(l_c, 0, 0, flags);
    }
    if l_sum < 0 {
        l_c = l_msu_ns(l_c, 0, 0, flags);
    }
    for (&a, &b) in x.iter().zip(y).take(lg.max(0) as usize) {
        // the sign of the product decides the carry word's extension; -32768² saturates
        let l_test = l_mult(a, b);
        flags.carry = false;
        l_sum = l_mac_ns(l_sum, a, b, flags);
        flags.overflow = false; // the reference clears the warning L_mult raises
        if l_test >= 0 {
            l_c = l_mac_ns(l_c, 0, 0, flags);
        }
        if l_test < 0 {
            l_c = l_msu_ns(l_c, 0, 0, flags);
        }
    }
    norm_ll_q31(l_c, l_sum, exp, flags)
}

/// `dotp_s_fx`: `Σ x[i]·y[i]`, each pair of products shifted right by `s - 1` before it is
/// accumulated (saturating).
#[must_use]
pub fn dotp_s(x: &[i16], y: &[i16], n: i16, s: i16) -> i32 {
    let mut l_sum: i32 = 0;
    let n2 = shr(n, 1) as usize;
    let s = sub(s, 1);
    for i in 0..n2 {
        let mut l_tmp = l_mult0(x[2 * i], y[2 * i]);
        l_tmp = l_mac0(l_tmp, x[2 * i + 1], y[2 * i + 1]);
        l_sum = l_add(l_sum, l_shr(l_tmp, s));
    }
    if n & 1 != 0 {
        let last = n as usize - 1;
        let l_tmp = l_mult0(x[last], y[last]);
        l_sum = l_add(l_sum, l_shr(l_tmp, s));
    }
    l_sum
}

/// `getNormReciprocalWord16`: `1/x` in Q15 for `x` in `[1, 160]` (0 for `x == 0`).
#[must_use]
pub fn get_norm_reciprocal_word16(x: i16) -> i16 {
    // The reference asserts x is a table index.
    let index = (x.max(0) as usize).min(BASOP_UTIL_NORMRECIPROCAL.len() - 1);
    extract_h(BASOP_UTIL_NORMRECIPROCAL[index])
}

/// `BASOP_Util_Add_Mant32Exp`: `a_m·2^a_e + b_m·2^b_e` as a normalised 32-bit mantissa; the
/// exponent into `ptr_e` (0 for a zero result).
pub fn basop_util_add_mant32_exp(a_m: i32, a_e: i16, b_m: i32, b_e: i16, ptr_e: &mut i16) -> i32 {
    let (mut a_m, mut a_e, mut b_m, mut b_e) = (a_m, a_e, b_m, b_e);
    if a_m == 0 {
        a_e = b_e;
    }
    if b_m == 0 {
        b_e = a_e;
    }
    let mut shift = sub(a_e, b_e);
    shift = shift.max(-31);
    shift = shift.min(31);
    if shift < 0 {
        // exponent of b is greater than exponent of a, shr a_m
        a_m = l_shl(a_m, shift);
    }
    if shift > 0 {
        // exponent of a is greater than exponent of b
        b_m = l_shr(b_m, shift);
    }
    a_e = add(a_e.max(b_e), 1);
    let mut l_tmp = l_add(l_shr(a_m, 1), l_shr(b_m, 1));
    let shift = norm_l(l_tmp);
    if shift != 0 {
        l_tmp = l_shl(l_tmp, shift);
    }
    if l_tmp == 0 {
        a_e = 0;
    }
    if l_tmp != 0 {
        a_e = sub(a_e, shift);
    }
    *ptr_e = a_e;
    l_tmp
}

/// `dotWord32_16_Mant32Exp`: `Σ bufX32[i]·bufY16[i]` as a normalised mantissa; the exponent into
/// `exp` (0 for a zero result). `bufY16` must leave headroom for `len` accumulations.
pub fn dot_word32_16_mant32_exp(
    buf_x32: &[i32],
    buf_x32_exp: i16,
    buf_y16: &[i16],
    buf_y16_exp: i16,
    len: i16,
    exp: &mut i16,
) -> i32 {
    let mut shift = get_scale_factor32(buf_x32, len); // current available headroom
    shift = sub(shift, sub(14, norm_s(len))); // reduced required headroom
    let mut l_sum: i32 = 0;
    for i in 0..len.max(0) as usize {
        l_sum = l_mac0(l_sum, round_word(l_shl(buf_x32[i], shift)), buf_y16[i]);
    }
    let shift1 = norm_l(l_sum);
    l_sum = l_shl(l_sum, shift1); // return value

    shift = sub(add(buf_x32_exp, buf_y16_exp), add(shift, shift1));
    shift = add(shift, 1); // compensate for factor of 2 introduced by L_mac0
                           // In case of NULL result, we want to have a 0 exponent too
    if l_sum == 0 {
        shift = 0;
    }
    *exp = shift;
    l_sum
}

/// `getSqrtWord32`: `floor(sqrt(val))` for a non-negative `val`, as an integer.
///
/// An `Isqrt_lc` estimate of `1/sqrt(val)` times `val`, rounded, then walked down by up to seven and
/// up by one with exact integer comparisons, ported step for step.
#[must_use]
pub fn get_sqrt_word32(val: i32) -> i16 {
    let exp2 = norm_l(val);
    let l_temp2 = l_shl(val, exp2);
    let mut exp = sub(31 - 32, exp2);
    let l_temp = isqrt_lc(l_temp2, &mut exp);
    let mut temp = round_word(l_temp);
    let l_temp = l_shl(mult_32_16(l_temp2, temp), sub(exp, exp2));
    temp = round_word(l_temp);
    for step in [2, 2, 2, 1] {
        if l_msu0(val, temp, temp) < 0 {
            temp = sub(temp, step);
        }
    }
    let temp2 = add(temp, 1);
    if l_msu0(val, temp2, temp2) >= 0 {
        temp = temp2;
    }
    temp
}

/// `ISqrt16_common`: the 16-bit inverse square-root mantissa of a normalised `m` (`m >= 2^14`)
/// with exponent `e`, by table interpolation; an even exponent multiplies by `sqrt(1/2)`.
fn isqrt16_common(m: i16, e: i16) -> i16 {
    // get table index (upper 6 bits minus 32): index = (m >> 9) - 32
    let index = mac_r(-32768 - (32 << 16), m, 1 << 6);

    // get fractional part for interpolation (lower 9 bits)
    let frac = m & 0x1FF; // Q9

    // interpolate (the reference asserts m >= 0x4000, which keeps the index in the table)
    let index = index.clamp(0, 31) as usize;
    let mut m = msu_r(ISQRTTABLE[index], ISQRTDIFFTABLE[index], frac);

    // handle even exponents
    if e & 1 == 0 {
        m = mult_r(m, 0x5a82);
    }
    m
}

/// `ISqrt16`: `1 / sqrt(mantissa · 2^exponent)` for `mantissa > 0`; the result's exponent is
/// written back to `exponent`.
pub fn isqrt16(mantissa: i16, exponent: &mut i16) -> i16 {
    // normalize
    let pre_shift = norm_s(mantissa);
    let e = sub(*exponent, pre_shift);
    let mantissa = shl(mantissa, pre_shift);

    // calc mantissa
    let mantissa = isqrt16_common(mantissa, e);

    // e = (2 - e) >> 1
    *exponent = msu_r(1 << 15, e, 1 << 14);
    mantissa
}

/// `BASOP_Util_Sqrt_InvSqrt_MantExp`: `sqrt` and `1 / sqrt` of `mantissa · 2^exponent` in one
/// pass (`mantissa > 0`, asserted by the reference), each with its own exponent.
pub fn basop_util_sqrt_inv_sqrt_mant_exp(
    mantissa: i16,
    exponent: i16,
    sqrt_mant: &mut i16,
    sqrt_exp: &mut i16,
    isqrt_mant: &mut i16,
    isqrt_exp: &mut i16,
) {
    // normalize
    let pre_shift = norm_s(mantissa);

    let exponent = sub(exponent, pre_shift);
    let mantissa = shl(mantissa, pre_shift);

    // get table index (upper 6 bits minus 32): index = (m >> 9) - 32
    let index = mac_r(-32768 - (32 << 16), mantissa, 1 << 6);

    // get fractional part for interpolation (lower 9 bits)
    let frac = mantissa & 0x1FF; // Q9

    // interpolate (the reference asserts mantissa > 0, which keeps the index in the table)
    let index = index.clamp(0, 31) as usize;
    let mut m = mac_r(SQRTTABLE[index], SQRTDIFFTABLE[index], frac);
    let mut mi = msu_r(ISQRTTABLE[index], ISQRTDIFFTABLE[index], frac);

    // handle even/odd exponents
    let e_odd = exponent & 1;
    if e_odd != 0 {
        m = mult_r(m, 0x5a82);
    }
    if e_odd == 0 {
        mi = mult_r(mi, 0x5a82);
    }

    // e = (e + 1) >> 1
    *sqrt_exp = mult_r(exponent, 1 << 14);

    // e = (2 - e) >> 1
    *isqrt_exp = msu_r(1 << 15, exponent, 1 << 14);

    // Write result
    *sqrt_mant = m;
    *isqrt_mant = mi;
}

/// `Norm32Norm`: the sum of squares of `x[0..length]` after a left shift by `headroom` (reduced
/// by one whenever the running sum reaches `0x40000000`), as a Q-normalised mantissa; the result's
/// exponent `1 - 2 · shift` is written to `result_e`.
pub fn norm32_norm(x: &[i32], headroom: i16, length: i16, result_e: &mut i16) -> i32 {
    let mut shift = headroom;
    let mut l_tmp: i32 = 0;

    for &value in &x[..length.max(0) as usize] {
        let l_tmp2 = l_sub(l_tmp, 0x40000000);
        if l_tmp2 >= 0 {
            shift = sub(shift, 1);
        }
        if l_tmp2 >= 0 {
            l_tmp = l_shr(l_tmp, 2);
        }

        let tmp = round_word(l_shl(value, shift));
        l_tmp = l_mac0(l_tmp, tmp, tmp); // exponent = (1-shift*2), Q(30+shift*2)
    }

    *result_e = sub(1, shl(shift, 1));
    l_tmp
}

/// `compMantExp16Unorm`: the sign of `m1 · 2^e1 - m2 · 2^e2` for two normalised mantissas
/// (`>= 0x4000`, asserted by the reference), as a number that is negative, zero or positive.
#[must_use]
pub fn comp_mant_exp16_unorm(m1: i16, e1: i16, m2: i16, e2: i16) -> i16 {
    let mut tmp = sub(e1, e2);
    if tmp == 0 {
        tmp = sub(m1, m2);
    }
    tmp
}

/// `BASOP_util_norm_l_dim2_cplx`: the headroom (`norm_l` of the largest magnitude, at least 1) of
/// the complex values `re[slot][band]` / `im[slot][band]` for the slots `start_slot..stop_slot` and
/// bands `start_band..stop_band`.
#[must_use]
pub fn basop_util_norm_l_dim2_cplx<R: AsRef<[i32]>, I: AsRef<[i32]>>(
    re: &[R],
    im: &[I],
    start_band: i16,
    stop_band: i16,
    start_slot: i16,
    stop_slot: i16,
) -> i16 {
    let mut max_val = l_deposit_l(1);
    for col in start_slot..stop_slot {
        for band in start_band..stop_band {
            max_val = max_val.max(l_abs(re[col as usize].as_ref()[band as usize]));
            max_val = max_val.max(l_abs(im[col as usize].as_ref()[band as usize]));
        }
    }
    norm_l(max_val)
}

/// `BASOP_Util_Cmp_Mant32Exp`: compare `a_m * 2^-a_e` with `b_m * 2^-b_e`; 0 when equal, 1 when `a`
/// is the greater and -1 when it is the smaller.
#[must_use]
pub fn basop_util_cmp_mant32_exp(a_m: i32, a_e: i16, b_m: i32, b_e: i16) -> i16 {
    // Check, if both mantissa and exponents are identical, when normalized: return 0
    let shift = norm_l(a_m);
    let (a_m, a_e) = if shift != 0 {
        (l_shl(a_m, shift), sub(a_e, shift))
    } else {
        (a_m, a_e)
    };
    let shift = norm_l(b_m);
    let (b_m, mut b_e) = if shift != 0 {
        (l_shl(b_m, shift), sub(b_e, shift))
    } else {
        (b_m, b_e)
    };

    // align exponent, if any mantissa is zero
    let mut a_e = a_e;
    if a_m == 0 {
        a_e = add(b_e, 0);
    }
    if b_m == 0 {
        b_e = add(a_e, 0);
    }

    let diff_m = l_sub(a_m, b_m);
    let diff_e = sub(a_e, b_e);

    if diff_m == 0 && diff_e == 0 {
        return 0;
    }

    // Check sign, exponent and mantissa to identify, whether a is greater b or not
    let mut result = sub(0, 1);
    if a_m >= 0 {
        // a is positive
        if b_m < 0 {
            result = add(1, 0);
        }
        if b_m >= 0 && (diff_e > 0 || (diff_e == 0 && diff_m > 0)) {
            result = add(1, 0);
        }
    } else if b_m < 0 && (diff_e < 0 || (diff_e == 0 && diff_m > 0)) {
        // a is negative
        result = add(1, 0);
    }
    result
}

/// `getCosWord16`: `cos(theta)` for `theta` in Q(15-2) radians, result Q15.
#[must_use]
pub fn get_cos_word16(theta: i16) -> i16 {
    let (mut sine, mut cosine) = (0, 0);
    let residual = fixp_sin_cos_residual_16(theta, 2, &mut sine, &mut cosine, 0);
    // This negation prevents the subsequent addition from overflow
    // The negation cannot overflow, sine is in range [0x0..0x7FFF]
    sine = negate(sine);
    mac_r(l_mult0(sine, residual), cosine, 16384)
}

/// `ISqrt32_common`: the inverse square-root mantissa of a normalised `m` (`m >= 2^30`) with
/// exponent `e`, by table interpolation; an even exponent multiplies by `sqrt(1/2)`.
fn isqrt32_common(m: i32, e: i16) -> i32 {
    let m16 = round_word(m);

    // get table index (upper 6 bits minus 32): index = (m16 >> 25) - 32
    let index = mac_r(-32768 - (32 << 16), m16, 1 << 6);

    // get fractional part for interpolation (lower 9 bits)
    let frac = m16 & 0x1FF; // Q9

    // interpolate (the reference asserts m > 0, which keeps the index in the table)
    let index = index.clamp(0, 31) as usize;
    let mut m = l_msu(ISQRTTABLE[index], ISQRTDIFFTABLE[index], frac);

    // handle even exponents
    if e & 1 == 0 {
        m = mpy_32_16_1(m, 0x5a82);
    }
    m
}

/// `ISqrt32`: `1 / sqrt(mantissa · 2^exponent)` for `mantissa > 0`; the result's exponent is
/// written back to `exponent`.
pub fn isqrt32(mantissa: i32, exponent: &mut i16) -> i32 {
    // normalize
    let pre_shift = norm_l(mantissa);
    let e = sub(*exponent, pre_shift);
    let mantissa = l_shl(mantissa, pre_shift);

    // calc mantissa
    let mantissa = isqrt32_common(mantissa, e);

    // e = (2 - e) >> 1
    *exponent = msu_r(1 << 15, e, 1 << 14);
    mantissa
}

/// `BASOP_util_norm_s_bands2shift`: the shift `15 - norm_s(-x)` that normalises a band count `x`
/// for `getNormReciprocalWord16`.
#[must_use]
pub fn basop_util_norm_s_bands2shift(x: i16) -> i16 {
    sub(16 - 1, norm_s(negate(x)))
}

/// `BASOP_util_Pow2`: `2^(exp_m · 2^exp_e)` (`exp_m` Q31) as a mantissa with the exponent written
/// to `result_e`, by a Taylor polynomial around the fractional part (brought into ±0.5).
pub fn basop_util_pow2(exp_m: i32, exp_e: i16, result_e: &mut i16) -> i32 {
    const POW2_COEFF: [i16; 8] = [
        22713, // ln(2)^1 /1!
        7872,  // ln(2)^2 /2!
        1819,  // ln(2)^3 /3!
        315,   // ln(2)^4 /4!
        44,    // ln(2)^5 /5!
        5,     // ln(2)^6 /6!
        0,     // ln(2)^7 /7!
        0,     // ln(2)^8 /8!
    ];

    let mut int_part: i16 = 0;
    let mut frac_part: i32 = 0;

    if exp_e > 0 {
        // "+ 1" compensates L_shr(,1) of the polynomial evaluation at the loop end.
        int_part = add(1, extract_l(l_shr(exp_m, sub(31, exp_e))));
        frac_part = l_lshl(exp_m, exp_e);
        frac_part &= 0x7FFF_FFFF;
    }
    if exp_e <= 0 {
        frac_part = l_shl(exp_m, exp_e);
        int_part = 1;
    }

    // Best accuracy is around 0, so try to get there with the fractional part.
    let tmp_frac = l_sub(frac_part, 1_073_741_824);
    if tmp_frac >= 0 {
        int_part = add(int_part, 1);
        frac_part = l_sub(tmp_frac, 1_073_741_824);
    } else {
        let tmp_frac = l_add(frac_part, 1_073_741_824);
        if tmp_frac < 0 {
            int_part = sub(int_part, 1);
            frac_part = l_add(tmp_frac, 1_073_741_824);
        }
    }

    // Evaluate taylor polynomial which approximates 2^x
    // First taylor series coefficient a_0 = 1.0, scaled by 0.5 due to L_shr(,1).
    let mut result_m = l_add(
        1_073_741_824,
        l_shr(mpy_32_16_1(frac_part, POW2_COEFF[0]), 1),
    );
    let mut p = mpy_32_32(frac_part, frac_part);
    for &coeff in &POW2_COEFF[1..7] {
        // next taylor series term: a_i * x^i, x=0
        result_m = l_add(result_m, l_shr(mpy_32_16_1(p, coeff), 1));
        p = mpy_32_32(p, frac_part);
    }
    result_m = l_add(result_m, l_shr(mpy_32_16_1(p, POW2_COEFF[7]), 1));

    *result_e = int_part;
    result_m
}

/// `Sqrt32norm`: as [`sqrt32`] for an already normalised mantissa (`>= 0x40000000` or zero).
pub fn sqrt32norm(mantissa: i32, exponent: &mut i16) -> i32 {
    // calc mantissa
    let mantissa = sqrt32_common(mantissa, *exponent);

    // e = (e + 1) >> 1
    *exponent = mult_r(*exponent, 1 << 14);
    mantissa
}

/// `ISqrt32norm`: as [`isqrt32`] for an already normalised mantissa (`>= 0x40000000`).
pub fn isqrt32norm(mantissa: i32, exponent: &mut i16) -> i32 {
    // calc mantissa
    let mantissa = isqrt32_common(mantissa, *exponent);

    // e = (2 - e) >> 1
    *exponent = msu_r(1 << 15, *exponent, 1 << 14);
    mantissa
}

/// `imult3216`: `x · y` as an integer, from the 48-bit fractional product of `Mpy_32_16_ss`.
#[must_use]
pub fn imult3216(x: i32, y: i16) -> i32 {
    let (mut mh, ml) = mpy_32_16_ss(x, y);

    mh = l_shl(mh, 15);
    // `ml` is a UWord16 handed to `lshr(Word16, Word16)` and stored back as a UWord16
    let ml = lshr(ml as i16, 1) as u16;

    mh | l_deposit_l(ml as i16)
}

/// `getNormReciprocalWord16Scale`: `1/x` as `BASOP_util_normReciprocal[x]` shifted left by `s`
/// and rounded to 16 bits.
#[must_use]
pub fn get_norm_reciprocal_word16_scale(x: i16, s: i16) -> i16 {
    // The reference asserts x is a table index.
    let index = (x.max(0) as usize).min(BASOP_UTIL_NORMRECIPROCAL.len() - 1);
    round_word(l_shl(BASOP_UTIL_NORMRECIPROCAL[index], s))
}

/// `BASOP_Util_fPow`: `base ^ exp` for mantissa/exponent pairs, as a mantissa with the exponent
/// written to `result_e`; 0 for a zero base with a non-zero exponent.
pub fn basop_util_f_pow(
    base_m: i32,
    base_e: i16,
    exp_m: i32,
    exp_e: i16,
    result_e: &mut i16,
) -> i32 {
    if base_m == 0 && exp_m != 0 {
        *result_e = 0;
        return 0;
    }
    // Calc log2 of base
    let mut shift = norm_l(base_m);
    let base_m = l_shl(base_m, shift);
    let base_e = sub(base_e, shift);
    let base_lg2_m = basop_util_log2(base_m);

    // shift: max left shift such that neither base_e or base_lg2_m saturate.
    shift = sub(norm_s(base_e).min(WORD16_BITS - 1 - LD_DATA_SCALE), 1);
    // Compensate shift into exponent of result.
    let base_lg2_e = sub(WORD16_BITS - 1, shift);
    let base_lg2_m = l_add(
        l_shr(base_lg2_m, sub(WORD16_BITS - 1 - LD_DATA_SCALE, shift)),
        l_deposit_h(shl(base_e, shift)),
    );

    // Prepare exp
    shift = norm_l(exp_m);
    let exp_m = l_shl(exp_m, shift);
    let exp_e = sub(exp_e, shift);

    // Calc base pow exp
    let ans_lg2_m = mpy_32_32(base_lg2_m, exp_m);
    let ans_lg2_e = add(exp_e, base_lg2_e);

    // Calc antilog
    basop_util_pow2(ans_lg2_m, ans_lg2_e, result_e)
}

/// `Dot_product12_offs`: `L_off + Σ x[i]·y[i]` over 12-bit data, normalised to Q31 with the
/// exponent (0..30) written to `exp`. Without `exp` the sum is returned unnormalised.
pub fn dot_product12_offs(x: &[i16], y: &[i16], lg: i16, exp: Option<&mut i16>, l_off: i32) -> i32 {
    let mut l_sum = l_mac0(l_off, x[0], y[0]);
    for i in 1..lg.max(1) as usize {
        l_sum = l_mac0(l_sum, x[i], y[i]);
    }
    // Normalize acc in Q31
    let mut sft = norm_l(l_sum);
    if exp.is_some() {
        l_sum = l_shl(l_sum, sft);
    }

    // exponent = 0..30, when L_sum != 0
    if l_sum != 0 {
        sft = sub(31, sft);
    }

    if let Some(exp) = exp {
        *exp = sft;
    }
    l_sum
}

/// `Dot_product15_offs`: `L_off + Σ x[i]·y[i]` over 15-bit data (with headroom for `lg`
/// accumulations), normalised to Q31 with the exponent written to `exp`.
pub fn dot_product15_offs(x: &[i16], y: &[i16], lg: i16, exp: &mut i16, l_off: i32) -> i32 {
    let ld = sub(14, norm_s(lg));
    let fac = shr(-32768, ld);
    let mut l_sum = l_shr(l_off, ld);

    for i in 0..lg.max(0) as usize {
        l_sum = l_add(l_sum, mpy_32_16_1(l_msu(0, y[i], fac), x[i]));
    }

    // Avoid returning 0
    if l_sum == 0 {
        l_sum = l_add(l_sum, 1);
    }

    // Normalize acc in Q31
    let mut sft = norm_l(l_sum);
    l_sum = l_shl(l_sum, sft);

    // exponent = 0..30, when L_sum != 0
    if l_sum != 0 {
        sft = add(ld, sub(30, sft));
    }

    *exp = sft;
    l_sum
}

/// `bufferCopyFx`: copy `src[0..length]` to `dest`, re-scaling from the format `(Qf_src, Q_src)`
/// to `(Qf_dest, Q_dest)`: a right shift is a rounding multiplication, a left shift a plain shift.
pub fn buffer_copy_fx(
    src: &[i16],
    dest: &mut [i16],
    length: i16,
    qf_src: i16,
    qf_dest: i16,
    q_src: i16,
    q_dest: i16,
) {
    let len = length.max(0) as usize;
    let mut tmp_16 = sub(sub(qf_src, qf_dest), sub(q_src, q_dest));
    if tmp_16 > 0 {
        // if value will be shifted right, do a multiplication with rounding: preserves more
        // accuracy
        tmp_16 = shl(1, sub(15, tmp_16));
        for i in 0..len {
            dest[i] = mult_r(src[i], tmp_16);
        }
    } else if tmp_16 < 0 {
        // leftshift - no accuracy preservation needed
        for i in 0..len {
            dest[i] = shr(src[i], tmp_16);
        }
    } else {
        // no shift, simply copy
        dest[..len].copy_from_slice(&src[..len]);
    }
}

/// `Q_ATANINP`: `BASOP_util_atan` input Q format.
const Q_ATANINP: i16 = 25;
/// `Q_ATANOUT`: `BASOP_util_atan` output Q format.
const Q_ATANOUT: i16 = 14;
/// `ATI_SF`: input scale level of `BASOP_util_atan` (`(32-1) - Q_ATANINP`).
const ATI_SF: i16 = (32 - 1) - Q_ATANINP;
/// `ATO_SF`: output scale level of `BASOP_util_atan` (`(16-1) - Q_ATANOUT`).
const ATO_SF: i16 = (16 - 1) - Q_ATANOUT;
/// `Q_ATAN2OUT`: `BASOP_util_atan2` output Q format.
const Q_ATAN2OUT: i16 = 13;
/// `AT2O_SF`: output scale level of `BASOP_util_atan2` (`(16-1) - Q_ATAN2OUT`).
const AT2O_SF: i16 = (16 - 1) - Q_ATAN2OUT;
/// `MAXSFTAB` (rom_basop_util.h): the last scale level `f_atan_expand_range` covers.
const MAXSFTAB: i16 = 25;

/// `BASOP_util_atan2`: `atan2(y, x)` in `[-pi, pi]` as Q13, for mantissas `y`, `x` whose
/// exponents differ by `e` (`exp_y - exp_x`).
#[must_use]
pub fn basop_util_atan2(y: i32, x: i32, e: i16) -> i16 {
    if (y | x) == 0 {
        return 0;
    }

    if x == 0 {
        let ret: i16 = 12868; // +EVS_PI/2 Q13
        return if y < 0 { negate(ret) } else { ret };
    }

    // division
    let l_sign = (x ^ y) & i32::MIN;

    let mut sf: i16 = 0;
    let mut q = basop_util_divide3232_uu_1616_scale(l_abs(y), l_abs(x), &mut sf);

    if l_sign < 0 {
        q = negate(q);
    }

    let mut sfo = add(sf, e);

    // atan()
    if sub(sfo, ATI_SF) > 0 {
        // could not calc fixp_atan() here because of input data out of range: give back boundary
        // values
        sfo = sfo.min(MAXSFTAB);

        let boundary = F_ATAN_EXPAND_RANGE[(sub(sfo, ATI_SF) - 1) as usize];
        if q > 0 {
            q = boundary;
        }
        if q < 0 {
            q = -boundary;
        }
    } else {
        // calc of fixp_atan() is possible; input data within range: set q on fixed scale level
        // as desired from fixp_atan()
        let stf = sub(sfo, ATI_SF);

        let mut at = l_deposit_h(q);
        if stf < 0 {
            at = l_shl(at, stf);
        }

        q = basop_util_atan(at); // ATO_SF
    }

    // atan2()
    let mut ret = shr(q, AT2O_SF - ATO_SF); // now AT2O_SF for atan2
    if x < 0 {
        if y >= 0 {
            ret = add(ret, 25736); // EVS_PI Q13
        }
        if y < 0 {
            ret = sub(ret, 25736); // EVS_PI Q13
        }
    }
    ret
}

/// `BASOP_util_atan`: `atan(x)` in `]-pi/2, pi/2[` as Q14 for `x` in `(-64, 64)` as Q25, by a
/// piecewise approximation (56 dB SNR).
#[must_use]
pub fn basop_util_atan(x: i32) -> i16 {
    const P281: i32 = 0x0002_6000; // 0.281 in q19
    const ONEP571: i16 = 0x6487; // 1.571 in q14

    let sign = x < 0;
    let x = l_abs(x);

    // calc of arctan
    let mut result: i16;
    if l_sub(x, 1_509_950) < 0 {
        // 0.045/64.0 Q31
        result = round_word(l_shl(x, 5)); // Q14
    } else if l_sub(x, (1_i32 << Q_ATANINP) - 8_482_560) < 0 {
        let mut xx = round_word(l_shl(x, 6));
        let mut tmp = mult_r(xx, xx); // q15 * q15 - (16-1) = q15
        tmp = mult_r(tmp, 0x1340); // 15 * (ONEBY3P56) q14 - (16-1) = q14
        tmp = add(tmp, 0x4000); // L_shl(1,14) = 524288 : q14 + q14 = q14
        let mut res_e = Q_ATANOUT - 15 + 14 - 16 + 1;
        if sub(xx, tmp) > 0 {
            res_e = add(res_e, 1);
        }
        if sub(xx, tmp) > 0 {
            xx = shr(xx, 1);
        }
        result = div_s(xx, tmp);
        result = msu_r(0, result, shl(-32768, res_e));
    } else if l_sub(x, 42_949_673) < 0 {
        // 1.28/64.0 Q31
        let pi_by_4: i32 = 1_686_629_684 / 2; // pi/4 in q30

        let delta_fix = round_word(l_shl(l_sub(x, 33_554_432), 5)); // 1.0/64.0 Q31 -> q30
        result = round_word(l_sub(
            l_add(pi_by_4, l_msu(0, delta_fix, -16384)),
            l_mult0(delta_fix, delta_fix),
        ));
    } else {
        let exp = sub(norm_l(x), 1);
        let xx = round_word(l_shl(x, exp));
        // q25+exp * q25+exp - (16-1) = q19+2*exp
        let tmp = mac_r(l_shl(P281, shl(exp, 1)), xx, xx); // q19+2*exp + q19+2*exp = q19+2*exp
        let res_e = norm_s(tmp);
        result = div_s(xx, shl(tmp, res_e));
        result = shl(
            result,
            add(add(Q_ATANOUT - Q_ATANINP + 19 - 16 + 1, res_e), exp),
        );
        result = sub(ONEP571, result); // q14 + q14 = q14
    }

    if sign {
        result = negate(result);
    }
    result
}

/// `limitScale16` (`basop_util.h`, a static inline there): clamp a shift computed just before to
/// a valid 16-bit shift, `[-15, 15]`.
#[must_use]
pub fn limit_scale16(s: i16) -> i16 {
    let mut s = s;
    if s >= 0 {
        s = s.min(WORD16_BITS - 1);
    }
    if s < 0 {
        s = s.max(1 - WORD16_BITS);
    }
    s
}

/// `normalize16`: shift `mantissa` up to full scale and lower `exponent` by the shift.
#[must_use]
pub fn normalize16(mantissa: i16, exponent: &mut i16) -> i16 {
    let tmp = norm_s(mantissa);
    let mantissa = shl(mantissa, tmp);
    *exponent = sub(*exponent, tmp);
    mantissa
}

/// `divide3216`: signed `x / y` in Q15 for `|x|` below `|y|` scaled by 2^16 (`div_l` of the
/// magnitudes, negated when the sign of `x` and `y` differ); `0x7fff` for a zero divisor.
#[must_use]
pub fn divide3216(x: i32, y: i16) -> i16 {
    let mut z = 0;
    if y == 0 {
        return 0x7fff;
    }
    if x != 0 {
        let num = l_abs(x);
        let den = abs_s(y);
        let sign = (extract_h(x) ^ y) & -32768;
        z = div_l(num, den);
        if sign != 0 {
            z = negate(z);
        }
    }
    z
}

/// `BASOP_Util_lin2dB`: `20 * log10(x * 2^x_e)` (`10 * log10` for an energy, `f_energy != 0`) of
/// the non-negative Q31 mantissa `x`, as 7Q8.
#[must_use]
pub fn basop_util_lin2db(x: i32, x_e: i16, f_energy: i16) -> i16 {
    // log2
    let mut x = l_shr(basop_util_log2(x), 25 - 16); // Q16

    // add exponent
    x = l_msu(x, x_e, -32768);

    // convert log2 to 20*log10
    x = mpy_32_16_1(x, 24660); // 6.0206f Q12 -> Q13

    // if energy divide by 2 (->10*log10)
    if f_energy != 0 {
        x = l_shr(x, 1);
    }

    // return dB as 7Q8
    round_word(l_shl(x, 8 - 13 + 16)) // Q8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn divide1616_is_a_signed_q15_ratio_saturating_at_one() {
        assert_eq!(divide1616(1, 2), 16384);
        assert_eq!(divide1616(-1, 2), -16384);
        assert_eq!(divide1616(1, -2), -16384);
        assert_eq!(divide1616(-1, -2), 16384);
        // |x| >= |y| saturates to +1.0 before the sign is applied
        assert_eq!(divide1616(5, 3), 0x7fff);
        assert_eq!(divide1616(-5, 3), -0x7fff);
        assert_eq!(divide1616(0, 7), 0);
    }

    #[test]
    fn set_zero_word8_clears_only_the_prefix() {
        let mut x = [3i8; 4];
        set_zero_word8(&mut x, 3);
        assert_eq!(x, [0, 0, 0, 3]);
    }

    #[test]
    fn copy_word8_copies_only_the_prefix() {
        let mut dst = [9i8; 4];
        copy_word8(&[1, -2, 3, 4], &mut dst, 3);
        assert_eq!(dst, [1, -2, 3, 9]);
        copy_word8(&[5, 5, 5, 5], &mut dst, -1);
        assert_eq!(dst, [1, -2, 3, 9]);
    }

    #[test]
    fn divide1616_saturates_when_the_numerator_is_not_smaller() {
        assert_eq!(divide1616(100, 100), 0x7fff);
        assert_eq!(divide1616(-200, 100), -0x7fff);
        assert_eq!(divide1616(i16::MIN, 5), -0x7fff);
        // 1/2 in Q15 and the sign handling
        assert_eq!(divide1616(1, 2), 16384);
        assert_eq!(divide1616(-1, 2), -16384);
        assert_eq!(divide1616(-1, -2), 16384);
        assert_eq!(divide1616(0, 7), 0);
    }

    #[test]
    fn idiv1616_truncates_toward_zero() {
        assert_eq!(idiv1616(7, 2), 3);
        assert_eq!(idiv1616(-7, 2), -3);
        assert_eq!(imult1616(-12, 11), -132);
    }
}

#[cfg(test)]
mod find_index_of_min_tests {
    use super::*;

    #[test]
    fn the_first_of_equal_minima_wins() {
        assert_eq!(find_index_of_min_word32(&[5, 3, 9, 3, 7], 5), 1);
        assert_eq!(find_index_of_min_word32(&[5, 3, 9, 3, 7], 1), 0);
        assert_eq!(find_index_of_min_word32(&[i32::MAX, i32::MIN, 0], 3), 1);
    }
}
