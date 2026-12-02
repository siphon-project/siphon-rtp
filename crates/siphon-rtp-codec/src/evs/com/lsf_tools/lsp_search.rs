//! The LPC to LSP root search and the LSP weights (TS 26.442 `lib_com/lsf_tools_fx.c`:
//! `lpc2lsp_fx`, `root_search_fx`, `polynomial_eval_fx`, `calc_weight`, `lsp_weights_fx`), used by
//! the TBE encoder.
//!
//! `Overflow` and `Carry`: nothing here reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::LPC_SHB_ORDER_WB;
use crate::evs::com::math_op::isqrt_lc;
use crate::evs::rom::COS_TABLE;
use crate::itu::basic_ops::{
    add, div_s, extract_h, extract_l, l_add, l_deposit_h, l_mult, l_negate, l_shl, l_shr, l_sub,
    norm_l, round_word, shl, shr, sub,
};
use crate::itu::stl2009::l_mult0;

/// `polynomial_eval_fx`: the P or Q polynomial `coef[0..=order / 2]` (Q26) at the frequency index
/// `f` (Q9, the position in the 512-entry cosine table), as a Q25 value.
///
/// `P(w) = cos(Kw) + p[1] cos((K-1)w) + ... + p[K-1] cos(w) + p[K] / 2` with `K = order / 2`.
#[must_use]
pub fn polynomial_eval(f: i16, coef: &[i32], order: i16) -> i32 {
    let half = (order / 2) as usize;
    let mut idx = f;
    let mut dh = extract_h(coef[half]); // Q10
    let mut dl = extract_l(coef[half]); // Q16
    let mut coslut: i16 = 0x4000; // 0.5 in Q15
    let mut ltemp = l_mult0(coslut, dh); // MSW, coef[K] / 2 in Q25
    let mut lacc = l_mult0(coslut, dl); // LSW in Q41
    lacc = l_shr(lacc, 1); // Q30

    for i in (1..half).rev() {
        coslut = cos_table(idx); // cos((K - i) f), Q15
        dh = extract_h(coef[i]); // Q10
        dl = extract_l(coef[i]); // Q16
        ltemp = l_add(ltemp, l_mult0(dh, coslut)); // Q25
        if dl < 0 {
            let l_tmp1 = l_shl(l_add(65536, i32::from(dl)), 14);
            let l_tmp = mult_32_16(l_tmp1, coslut);
            lacc = l_add(lacc, l_tmp);
        } else {
            lacc = l_add(lacc, l_shr(l_mult0(coslut, dl), 1)); // Q30
        }
        idx = idx.wrapping_add(f);
        if sub(idx, 512) >= 0 {
            idx = sub(idx, 512); // modulo 512
        }
    }
    coslut = cos_table(idx); // cos(K f), Q15
    ltemp = l_add(ltemp, l_mult0(0x400, coslut)); // coef[0] = 1.0, Q25
    l_add(ltemp, l_shr(lacc, 15)) // Q25
}

/// `cos_table[index]`. The reference indexes without a check; the frequency indices its callers
/// produce stay below 512 after the modulo, so the clamp only guards a hostile argument.
fn cos_table(index: i16) -> i16 {
    COS_TABLE[usize::try_from(index).unwrap_or(0).min(COS_TABLE.len() - 1)]
}

/// `root_search_fx`: the root of the polynomial `coef` in the interval `(low, high]` (Q9 grid
/// indices), as a Q15 value, or -1 when there is none. `v_low` is the polynomial's value at `low`
/// (Q25) and is updated to its value at `high` for the next call.
pub fn root_search(low: i16, high: i16, v_low: &mut i32, coef: &[i32], order: i16) -> i16 {
    let mut low = low;
    let mut high = high;
    let v_high = polynomial_eval(high, coef, order); // the value at the high index
    if v_high != 0 {
        // no exact root found
        if (v_high ^ *v_low) >= 0 {
            // no root in this interval (low, high]
            *v_low = v_high;
            return -1;
        }
        // there is a root in this interval: binary search for it
        let mut vh = v_high;
        while sub(sub(high, low), 2) >= 0 {
            let f = shr(add(high, low), 1);
            let ltemp = polynomial_eval(f, coef, order);
            if ltemp == 0 {
                *v_low = v_high; // the low value for the next root search call
                return shl(f, 6);
            }
            if (ltemp ^ *v_low) < 0 {
                // root between f and low
                high = f;
                vh = l_add(0, ltemp);
            } else {
                *v_low = ltemp;
                low = f;
            }
        }
        // interpolation for the root between high and low
        let mut l_tmp = l_sub(*v_low, vh);
        if l_sub(*v_low, vh) < 0 {
            l_tmp = l_negate(l_tmp);
        }
        let mut exp1 = norm_l(l_tmp);
        let l_tmp1 = l_shl(l_tmp, exp1);
        let mut tmp = extract_h(l_tmp1);
        exp1 = sub(30 - 25, exp1);
        tmp = div_s(16384, tmp); // 15 + exp1
        let ltmp = mult_32_16(*v_low, tmp); // 15 + exp1 + 25 - 15
        let mut ltemp = l_shl(ltmp, 6 - exp1); // Q31
        if l_sub(*v_low, vh) < 0 {
            ltemp = l_negate(ltemp);
        }
        ltemp = l_shr(ltemp, 9); // the quotient in Q31
        *v_low = v_high;
        return add(round_word(ltemp), shl(low, 6));
    }
    // the exact root at `high`
    *v_low = v_high;
    shl(high, 6) // Q15
}

/// `lpc2lsp_fx`: the LSPs `freq[0..order]` (Q15) of the LPC `a[0..order]` (Q27, without the leading
/// 1), or `old_freq` when a root is lost. Returns 1 when all roots were found, 0 otherwise.
pub fn lpc2lsp(a: &[i32], freq: &mut [i16], old_freq: &[i16], order: i16) -> i16 {
    let order_u = order as usize;
    let half = order_u / 2;
    let mut p = [0i32; 11]; // Q26
    let mut q = [0i32; 11]; // Q26
    let mut tfreq = [0i16; 21];

    // p[0] = q[0] = 1; p[i] = -a[i-1] - a[order-i] - p[i-1]; q[i] = -a[i-1] + a[order-i] + q[i-1]
    let ltemp = l_deposit_h(0x400); // 1.0 in Q26
    p[0] = ltemp;
    q[0] = ltemp;
    for i in 1..half + 1 {
        let mut lacc = a[order_u - i]; // Q27
        lacc = l_sub(lacc, a[i - 1]);
        q[i] = l_add(l_shr(lacc, 1), q[i - 1]); // Q26
        lacc = l_add(lacc, l_shl(a[i - 1], 1));
        p[i] = l_sub(l_negate(l_shr(lacc, 1)), p[i - 1]); // Q26
    }

    // search the roots of the P polynomial
    let mut v_low = polynomial_eval(0, &p, order); // Q25
    let mut low: i16 = 0;
    let mut high: i16 = 8;
    let mut prev_rt: i16 = 0;
    let mut rc: i16 = 0; // root counter
    for _ in 0..32 {
        let rt = root_search(low, high, &mut v_low, &p, order);
        low = high;
        high = add(high, 8);
        if sub(rt, prev_rt) >= 0 {
            // The reference's `tfreq` has 21 entries and a signal that stays in the encoder's
            // domain finds at most `order / 2` roots of P; a spurious extra one is dropped.
            if let Some(slot) = tfreq.get_mut(rc as usize) {
                *slot = rt;
            }
            rc = add(rc, 2);
        }
        prev_rt = add(rt, 6);
    }
    // a high enough value as fake root for the Q search
    if let Some(slot) = tfreq.get_mut(rc as usize) {
        *slot = 0x3f80;
    }
    if sub(rc, order) < 0 {
        // lost P root: copy from the previous LSP and return
        freq[..order_u].copy_from_slice(&old_freq[..order_u]);
        return 0;
    }

    // search for the Q roots between the P roots
    v_low = l_deposit_h(0x800); // a positive value for v_low
    rc = 1;
    for _ in 0..half {
        low = shr(tfreq[rc as usize - 1], 6);
        high = add(shr(tfreq[rc as usize + 1], 6), 1);
        let rt = root_search(low, high, &mut v_low, &q, order);
        if rt < 0 {
            // no Q root in this interval: copy from the previous LSP and return
            freq[..order_u].copy_from_slice(&old_freq[..order_u]);
            return 0;
        }
        tfreq[rc as usize] = rt;
        rc = add(rc, 2);
    }
    freq[..order_u].copy_from_slice(&tfreq[..order_u]);
    1
}

/// `calc_weight`: the weight `alpha / sqrt(delta1 * delta2)` of two LSP gaps (Q15) as a Q(26 - n1)
/// value, `n1` its exponent.
#[must_use]
pub fn calc_weight(delta1: i16, delta2: i16, n1: &mut i16) -> i32 {
    let alpha: i16 = 0x4F94; // 0.5 * 250 / (2 pi) in Q10
    let mut l_tmp = l_mult0(delta1, delta2); // Q30
    let mut n = norm_l(l_tmp);
    l_tmp = l_shl(l_tmp, n);
    n = sub(1, n);
    l_tmp = isqrt_lc(l_tmp, &mut n); // Q(31 - n)
    l_tmp = mult_32_16(l_tmp, alpha); // Q(26 - n)
    *n1 = n;
    l_tmp
}

/// `lsp_weights_fx`: the quantisation weights `w[0..order]` (Q(9 - n_max), with `*q_out` that Q)
/// of the LSPs `lsp_nq`.
pub fn lsp_weights(lsp_nq: &[i16], w: &mut [i16], order: i16, q_out: &mut i16) {
    let lpc_order = order as usize;
    let mut norm = [0i16; 20];
    let mut lsum1 = [0i32; 20];
    let mut n1: i16 = 0;
    let mut n_max: i16 = -32768;
    let mut temp: i16 = 0;
    let tmp_loop = sub(order, 1) as usize;

    for i in 0..tmp_loop {
        let delta1 = sub(lsp_nq[i], temp);
        let delta2 = sub(lsp_nq[i + 1], lsp_nq[i]);
        lsum1[i] = calc_weight(delta1, delta2, &mut n1); // Q(26 - n1)
        norm[i] = n1;
        if sub(norm[i], n_max) > 0 {
            n_max = norm[i];
        }
        temp = lsp_nq[i];
    }
    let i = tmp_loop;
    let delta1 = sub(lsp_nq[i], temp);
    let delta2 = sub(16384, lsp_nq[i]);
    lsum1[i] = calc_weight(delta1, delta2, &mut n1); // Q(26 - n1)
    norm[i] = n1;
    if sub(norm[i], n_max) > 0 {
        n_max = norm[i];
    }

    for i in 0..lpc_order {
        w[i] = round_word(l_shl(lsum1[i], sub(norm[i], n_max + 1))); // Q(9 - n_max)
    }
    if order != LPC_SHB_ORDER_WB {
        w[3] = round_word(l_shl(l_mult(w[3], 18022), 1)); // Q(9 - n_max)
        w[4] = round_word(l_shl(l_mult(w[4], 18022), 1)); // Q(9 - n_max)
    }
    *q_out = 9 - n_max;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polynomial_eval_of_the_trivial_polynomial_is_its_cosine_term() {
        // order 2: P(w) = cos(w) + coef[1] / 2 with coef[0] unused (the leading 1 is implicit)
        let coef = [0x0400_0000, 0, 0];
        let at_zero = polynomial_eval(0, &coef, 2);
        // cos(0) = 1.0 in Q25 plus the zero constant term
        assert_eq!(at_zero, 0x400 * i32::from(COS_TABLE[0]));
    }

    #[test]
    fn lpc2lsp_of_a_flat_filter_finds_every_root_or_returns_the_previous_set() {
        let a = [0i32; 10];
        let old = [1000i16; 10];
        let mut freq = [0i16; 10];
        let found = lpc2lsp(&a, &mut freq, &old, 10);
        if found == 0 {
            assert_eq!(freq, old);
        } else {
            assert!(freq.windows(2).all(|pair| pair[0] < pair[1]));
        }
    }

    #[test]
    fn lsp_weights_of_an_evenly_spaced_set_are_nearly_equal() {
        let lsp: Vec<i16> = (1..=6).map(|i| (i * 2340) as i16).collect();
        let mut w = [0i16; 6];
        let mut q_out = 0;
        lsp_weights(&lsp, &mut w, 6, &mut q_out);
        let max = *w.iter().max().unwrap();
        let min = *w.iter().min().unwrap();
        assert!(max > 0 && min > 0 && i32::from(max) <= 4 * i32::from(min));
    }
}
