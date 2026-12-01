//! STL operators that also report the reference's `Overflow` flag.
//!
//! The reference's operators write the process-wide `Overflow` as a side effect and a few functions
//! read it back (`WHILE(Overflow)`, `IF(Overflow)`). Where a port has to reproduce such a read, it
//! keeps an `overflow: &mut bool` and calls these in place of the pure operators; each raises the
//! flag exactly when the STL operator would have saturated. They never clear it: the caller sets
//! it to `false` where the C writes `Overflow = 0`.

use crate::itu::basic_ops::{add, l_add, l_mult, l_shl, l_sub, norm_l, round_word, shl, sub};

/// `L_mult`, raising the STL `Overflow` flag when the operator saturates (`-32768 * -32768`).
pub fn l_mult_flagged(a: i16, b: i16, overflow: &mut bool) -> i32 {
    if a == i16::MIN && b == i16::MIN {
        *overflow = true;
    }
    l_mult(a, b)
}

/// `L_mac(acc, a, b)`, raising `Overflow` where the multiply or the accumulate saturates.
pub fn l_mac_flagged(acc: i32, a: i16, b: i16, overflow: &mut bool) -> i32 {
    let product = l_mult_flagged(a, b, overflow);
    let result = l_add(acc, product);
    if i64::from(acc) + i64::from(product) != i64::from(result) {
        *overflow = true;
    }
    result
}

/// `L_msu(acc, a, b)`, raising `Overflow` where the multiply or the subtraction saturates.
pub fn l_msu_flagged(acc: i32, a: i16, b: i16, overflow: &mut bool) -> i32 {
    let product = l_mult_flagged(a, b, overflow);
    let result = l_sub(acc, product);
    if i64::from(acc) - i64::from(product) != i64::from(result) {
        *overflow = true;
    }
    result
}

/// `L_shl(x, n)` for `n >= 0`, raising `Overflow` where the shift saturates (it clamps, and
/// raises the flag, as soon as the value no longer fits in 32 bits).
pub fn l_shl_flagged(x: i32, n: i16, overflow: &mut bool) -> i32 {
    let result = l_shl(x, n);
    if n > 0 {
        let exact = if n >= 64 {
            if x == 0 {
                0
            } else {
                i128::MAX
            }
        } else {
            i128::from(x) << n
        };
        if exact != i128::from(result) {
            *overflow = true;
        }
    }
    result
}

/// `round_fx(x)`: `L_add(x, 0x8000)` saturates for `x > 0x7FFF7FFF`.
pub fn round_flagged(x: i32, overflow: &mut bool) -> i16 {
    if x > 0x7FFF_7FFF {
        *overflow = true;
    }
    round_word(x)
}

/// `L_mac0(acc, a, b)`, raising `Overflow` where the accumulate saturates (`L_mult0` cannot).
pub fn l_mac0_flagged(acc: i32, a: i16, b: i16, overflow: &mut bool) -> i32 {
    let product = i32::from(a) * i32::from(b);
    let result = l_add(acc, product);
    if i64::from(acc) + i64::from(product) != i64::from(result) {
        *overflow = true;
    }
    result
}

/// `add(a, b)`, raising `Overflow` where the 16-bit sum saturates.
pub fn add_flagged(a: i16, b: i16, overflow: &mut bool) -> i16 {
    let result = add(a, b);
    if i32::from(a) + i32::from(b) != i32::from(result) {
        *overflow = true;
    }
    result
}

/// `shl(a, n)`, raising `Overflow` where a left shift saturates (a right shift never does).
pub fn shl_flagged(a: i16, n: i16, overflow: &mut bool) -> i16 {
    let result = shl(a, n);
    if n > 0 && a != 0 && (n >= 16 || (i32::from(a) << n) != i32::from(result)) {
        *overflow = true;
    }
    result
}

/// `Dot_product12` ([`super::math_op::dot_product12`]) that also reports `Overflow`: whether any
/// `L_mac` of the accumulation saturated (the normalising `L_shl` cannot).
pub fn dot_product12_flagged(
    x: &[i16],
    y: &[i16],
    lg: i16,
    exp: &mut i16,
    overflow: &mut bool,
) -> i32 {
    let mut l_sum = l_mac_flagged(1, x[0], y[0], overflow);
    for i in 1..lg as usize {
        l_sum = l_mac_flagged(l_sum, x[i], y[i], overflow);
    }
    let sft = norm_l(l_sum);
    l_sum = l_shl(l_sum, sft);
    *exp = sub(30, sft);
    l_sum
}

/// `Dot_product12_offs` ([`super::basop_util::dot_product12_offs`], with the exponent output) that
/// also reports `Overflow`: whether any `L_mac0` accumulation saturated.
pub fn dot_product12_offs_flagged(
    x: &[i16],
    y: &[i16],
    lg: i16,
    exp: &mut i16,
    l_off: i32,
    overflow: &mut bool,
) -> i32 {
    let mut l_sum = l_mac0_flagged(l_off, x[0], y[0], overflow);
    for i in 1..lg.max(1) as usize {
        l_sum = l_mac0_flagged(l_sum, x[i], y[i], overflow);
    }
    // Normalize acc in Q31
    let mut sft = norm_l(l_sum);
    l_sum = l_shl(l_sum, sft);
    // exponent = 0..30, when L_sum != 0
    if l_sum != 0 {
        sft = sub(31, sft);
    }
    *exp = sft;
    l_sum
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturating_operators_raise_the_flag_and_exact_ones_do_not() {
        let mut flag = false;
        assert_eq!(l_mac_flagged(i32::MAX, 1, 1, &mut flag), i32::MAX);
        assert!(flag);
        flag = false;
        assert_eq!(l_mac_flagged(10, 2, 3, &mut flag), 22);
        assert!(!flag);
        assert_eq!(l_mult_flagged(i16::MIN, i16::MIN, &mut flag), i32::MAX);
        assert!(flag);
        flag = false;
        assert_eq!(l_mac0_flagged(i32::MAX, 1, 1, &mut flag), i32::MAX);
        assert!(flag);
        flag = false;
        assert_eq!(shl_flagged(0x4000, 2, &mut flag), i16::MAX);
        assert!(flag);
        flag = false;
        assert_eq!(shl_flagged(-4, -1, &mut flag), -2);
        assert_eq!(shl_flagged(3, 2, &mut flag), 12);
        assert_eq!(add_flagged(1, 2, &mut flag), 3);
        assert!(!flag);
        assert_eq!(add_flagged(i16::MAX, 1, &mut flag), i16::MAX);
        assert!(flag);
        flag = false;
        assert_eq!(round_flagged(0x7FFF_8000, &mut flag), i16::MAX);
        assert!(flag);
    }
}
