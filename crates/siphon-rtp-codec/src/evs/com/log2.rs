//! Normalised base-2 and base-10 logarithms by table interpolation (TS 26.442
//! `basic_math/log2.c`).

use crate::evs::rom::{LOG2_TAB, L_TABLE_LOG2_NORM_LC, TABLE_DIFF_LOG2_NORM_LC};
use crate::itu::basic_ops::{
    add, extract_h, extract_l, l_add, l_deposit_h, l_msu, l_mult, l_shl, l_shr, l_sub, norm_l, sub,
};
use crate::itu::stl2009::{l_mult0, lshr, mac_r};

/// `Log2_norm_lc`: the fractional part of `log2(L_x)` (Q15) for a normalised `L_x`
/// (`0x40000000 <= L_x`); a non-positive input is treated as `0x40000000`, whose fraction is 0.
#[must_use]
pub fn log2_norm_lc(l_x: i32) -> i16 {
    let mut l_x = l_x;
    if l_x <= 0 {
        l_x = l_deposit_h(0x4000);
    }
    l_x = l_shr(l_x, 9);
    let a = lshr(extract_l(l_x), 1);
    // i = bits 25..30 of the input, minus 32: the table index of the normalised mantissa.
    let i = mac_r(l_x, -32 * 2 - 1, 16384);
    // A normalised input keeps `i` in 0..32; anything else is the caller's contract broken, and
    // the reference would read outside the table.
    let i = i.clamp(0, 31) as usize;
    mac_r(L_TABLE_LOG2_NORM_LC[i], TABLE_DIFF_LOG2_NORM_LC[i], a)
}

/// `Log2_lc`: `log2(L_x)` split into the integer part `*exponent` (0..=30) and the fractional part
/// (Q15, the return value); a non-positive input is taken as 1.
#[must_use]
pub fn log2_lc(l_x: i32, exponent: &mut i16) -> i16 {
    let l_x = if l_x <= 0 { 1 } else { l_x };
    let exp = norm_l(l_x);
    *exponent = sub(30, exp);
    log2_norm_lc(l_shl(l_x, exp))
}

/// `pow_10`: `10^x` for `x` in Q26 (a base-10 exponent, positive or negative), as a Q`*q` mantissa
/// returned with the Q factor the result ended up with.
///
/// The reference clears `Overflow`, runs `L_shl` and reads whether it saturated, once per
/// iteration of its rescale loop; the same is decided here by doing the shift wide.
#[must_use]
pub fn pow_10(x: i32, q: &mut i16) -> i32 {
    let xl = extract_l(x);
    let xh = extract_h(x);
    let mut ltemp1: i32 = if xl < 0 {
        let l_tmp = l_add(65536, i32::from(xl));
        0x6a4d_i32.wrapping_mul(l_tmp)
    } else {
        l_mult0(0x6a4d, xl)
    };
    ltemp1 = l_add(l_shr(ltemp1, 16), l_shr(l_mult(xh, 0x6a4d), 1));
    let lacc = l_sub(-1, ltemp1); // 1's complement
    let t1 = extract_l(l_shr(lacc, 7));
    ltemp1 = l_shr(ltemp1, 7);
    let n1 = extract_h(ltemp1);
    let n = sub(n1, 14);
    *q = 14;
    let t2 = if t1 < 0 {
        let l_tmp = l_add(65536, i32::from(t1));
        extract_h(l_tmp.wrapping_mul(l_tmp))
    } else {
        extract_h(l_mult0(t1, t1))
    };
    let mut lacc = l_deposit_h(0x1FEF);
    if t2 < 0 {
        let l_tmp = l_add(65536, i32::from(t2));
        lacc = l_add(lacc, l_tmp.wrapping_mul(0x057C));
    } else {
        lacc = l_add(lacc, l_mult0(t2, 0x057C));
    }
    if t1 < 0 {
        let l_tmp = l_add(65536, i32::from(t1));
        lacc = l_sub(lacc, l_tmp.wrapping_mul(0x155C));
    } else {
        lacc = l_sub(lacc, l_mult0(t1, 0x155C));
    }
    let mut l_tmp = lacc;
    let mut count: i16 = 0;
    for i in 1..=n {
        // `Overflow = 0; L_tmp = L_shl(L_tmp, i); if (Overflow) count++`
        let wide = i128::from(l_tmp) << i.clamp(0, 100);
        if wide < i128::from(i32::MIN) || wide > i128::from(i32::MAX) {
            count = add(count, 1);
        }
        l_tmp = l_shl(l_tmp, i);
    }
    *q = sub(*q, count);
    l_shl(lacc, sub(n, count))
}

/// `LW_MIN`: what [`log10`] returns for a non-positive input.
const LW_MIN: i32 = i32::MIN;

/// `log10_fx`: `10·log10(Linput)` in Q23 (the PPP coder's gains), from the 33-entry `log2_tab`
/// interpolated on the normalised mantissa; `LW_MIN` for a non-positive input.
#[must_use]
pub fn log10(linput: i32) -> i32 {
    if linput <= 0 {
        return LW_MIN;
    }
    let mut n1 = norm_l(linput);
    let mut ltemp1 = l_shl(linput, n1);

    let mut ltemp2 = l_mult(extract_h(ltemp1), 0x40);
    let frac = extract_l(ltemp2);

    // the normalised mantissa puts extract_h(Ltemp2) in 0x20..=0x3f
    let p1 = LOG2_TAB[(sub(extract_h(ltemp2), 0x20).clamp(0, 31)) as usize];
    let p2 = LOG2_TAB[(sub(extract_h(ltemp2), 0x1F).clamp(1, 32)) as usize];
    ltemp2 = l_mult(n1, 0x200);
    n1 = extract_l(ltemp2);

    ltemp1 = l_add(l_deposit_h(p1), 0x8000); // Add rounding bit

    if frac >= 0 {
        ltemp1 = l_sub(ltemp1, l_mult0(p1, frac));
        ltemp1 = l_add(ltemp1, l_mult0(p2, frac));
    } else {
        // plain C products of a 17-bit unsigned fraction and a table entry (never past 32 bits)
        let mut l_tmp = l_add(65536, i32::from(frac));
        l_tmp = l_tmp.wrapping_mul(i32::from(p1));
        ltemp1 = l_sub(ltemp1, l_tmp);

        l_tmp = l_add(65536, i32::from(frac));
        l_tmp = l_tmp.wrapping_mul(i32::from(p2));
        ltemp1 = l_add(ltemp1, l_tmp);
    }
    let q1 = extract_h(ltemp1);
    ltemp1 = l_mult(q1, 0x6054);
    ltemp1 = l_msu(ltemp1, 0x6054, n1);
    l_shr(ltemp1, 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_power_of_two_has_no_fraction() {
        assert_eq!(log2_norm_lc(0x4000_0000), 0);
        assert_eq!(log2_norm_lc(0), 0);
        assert_eq!(log2_norm_lc(-5), 0);
    }
}
