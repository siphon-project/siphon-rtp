//! LPC to LSP conversion by root search of the P and Q polynomials, and the LSP weights
//! (TS 26.442 `lib_com/lsf_tools_fx.c`: `lpc2lsp_fx`, `root_search_fx`, `polynomial_eval_fx`,
//! `calc_weight`, `lsp_weights_fx`). The encoder's SHB TBE LPC quantiser calls them.

use crate::evs::basop::mult_32_16;
use crate::evs::com::math_op::isqrt_lc;
use crate::evs::rom::COS_TABLE;
use crate::itu::basic_ops::{
    add, div_s, extract_h, extract_l, l_add, l_deposit_h, l_mult, l_negate, l_shl, l_shr, l_sub,
    norm_l, round_word, shl, shr, sub,
};
use crate::itu::stl2009::l_mult0;

/// `polynomial_eval_fx`: the P or Q polynomial (`coef`, Q26, `order / 2 + 1` coefficients) at the
/// frequency `f` (Q9 index into the 512 point cosine table), as a Q25 value.
#[must_use]
pub fn polynomial_eval(f: i16, coef: &[i32], order: i16) -> i32 {
    let half = (order / 2) as usize;
    let mut idx = f;
    let mut dh = extract_h(coef[half]); // Q10
    let mut dl = extract_l(coef[half]); // Q16

    let mut coslut: i16 = 0x4000; // coslut = 0.5 in Q15
    let mut ltemp = l_mult0(coslut, dh); // MSW, coef[5] / 2 in Q25

    let mut lacc = l_mult0(coslut, dl); // LSW, coef[5] / 2 in Q41
    lacc = l_shr(lacc, 1); // Q30
    for i in (1..half).rev() {
        // An index outside the table needs a frequency outside 0..512 (the search never passes one).
        coslut = COS_TABLE.get(idx as usize).copied().unwrap_or(0); // cos(((order / 2) - i) f), Q15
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
            idx = sub(idx, 512); // modulo of 512
        }
    }

    coslut = COS_TABLE.get(idx as usize).copied().unwrap_or(0); // cos(5 f), Q15
    ltemp = l_add(ltemp, l_mult0(0x400, coslut)); // coef[0] = 1.0, Q25

    l_add(ltemp, l_shr(lacc, 15)) // Q25
}

/// `root_search_fx`: the root of the polynomial `coef` (Q26) in the interval `(low, high]` (Q9
/// indices) by binary search and one interpolation, as a Q15 frequency, or -1 when there is none.
/// `v_low` is the polynomial value at `low` (Q25) on entry and at `high` on return.
pub fn root_search(low: i16, high: i16, v_low: &mut i32, coef: &[i32], order: i16) -> i16 {
    let (mut low, mut high) = (low, high);
    let v_high = polynomial_eval(high, coef, order); // the value at the high index

    if v_high != 0 {
        // No exact root found
        if (v_high ^ *v_low) >= 0 {
            // No root in this interval (low high]
            *v_low = v_high;
            return -1;
        }
        // there is a root in this interval: do binary search for it
        let mut vh = v_high;

        while sub(sub(high, low), 2) >= 0 {
            // high - low >= 2
            let f = shr(add(high, low), 1); // f = (high + low) / 2
            let l_temp = polynomial_eval(f, coef, order);
            if l_temp == 0 {
                *v_low = v_high; // Set low value for next root search call
                return shl(f, 6);
            }
            if (l_temp ^ *v_low) < 0 {
                // root between f and low
                high = f;
                vh = l_add(0, l_temp);
            } else {
                *v_low = l_temp;
                low = f;
            }
        }

        // do interpolation for root in between high and low
        let mut l_tmp = l_sub(*v_low, vh);
        if l_sub(*v_low, vh) < 0 {
            l_tmp = l_negate(l_tmp);
        }

        let mut exp1 = norm_l(l_tmp);
        let l_tmp1 = l_shl(l_tmp, exp1);
        let mut tmp = extract_h(l_tmp1);
        exp1 = sub(30 - 25, exp1);
        tmp = div_s(16384, tmp); // 15 + exp1
        let l_tmp = mult_32_16(*v_low, tmp); // 15 + exp1 + 25 - 15
        let mut l_temp = l_shl(l_tmp, 6 - exp1); // Q31
        if l_sub(*v_low, vh) < 0 {
            l_temp = l_negate(l_temp);
        }
        l_temp = l_shr(l_temp, 9); // quotient * 1.0 in Q31

        *v_low = v_high;
        return add(round_word(l_temp), shl(low, 6));
    }

    // find the exact root
    *v_low = v_high; // Set low value for next root search call
    shl(high, 6) // exact root at high in Q15
}

/// `lpc2lsp_fx`: the LSPs `freq` (Q15, `order` of them) of the LPC coefficients `a` (Q27) by root
/// search of the P and Q polynomials. When a root is lost `freq` is `old_freq` and the result 0,
/// otherwise 1.
///
/// The reference stores the P roots in a 21 entry array; a frame with more than ten of them (it
/// takes a polynomial that is not a valid LSP polynomial) would write past it, here the extra
/// roots are dropped.
pub fn lpc2lsp(a: &[i32], freq: &mut [i16], old_freq: &[i16], order: i16) -> i16 {
    let mut p = [0i32; 11]; // Q26
    let mut q = [0i32; 11];
    let mut tfreq = [0i16; 21];
    let order_len = order.max(0) as usize;

    // First construct the P,Q polynomial
    // p[0] = q[0] = 1
    // p[i] = -lpcCoeff[i] - lpcCoeff[11-i] - p[i-1] ( 1<=i<=5)
    // q[i] = -lpcCoeff[i] + lpcCoeff[11-i] + q[i-1] ( 1<=i<=5)
    let l_temp = l_deposit_h(0x400); // 1.0 in Q26
    p[0] = l_temp;
    q[0] = l_temp;

    for i in 1..(order_len / 2) + 1 {
        let mut l_acc = a[order_len - i]; // Q27
        l_acc = l_sub(l_acc, a[i - 1]); // -lpcCoeff[i-1] + lpcCoeff[order-i]
        q[i] = l_add(l_shr(l_acc, 1), q[i - 1]); // Q26

        l_acc = l_add(l_acc, l_shl(a[i - 1], 1)); // lpcCoeff[i-1] + lpcCoeff[order-i]

        p[i] = l_sub(l_negate(l_shr(l_acc, 1)), p[i - 1]); // Q26
    }

    // Search roots of the P and Q polynomials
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
            if let Some(slot) = tfreq.get_mut(rc as usize) {
                *slot = rt;
            }
            rc = add(rc, 2);
        }
        prev_rt = add(rt, 6);
    } // End for P roots

    if let Some(slot) = tfreq.get_mut(rc as usize) {
        *slot = 0x3f80; // a high enough value as fake root for the Q search
    }

    if sub(rc, order) < 0 {
        // lost P root: copy from previous LSP and return
        freq[..order_len].copy_from_slice(&old_freq[..order_len]);
        return 0;
    }

    // Search for Q roots between P roots
    v_low = l_deposit_h(0x800); // a positive value for v_low
    rc = 1;
    for _ in 0..order_len / 2 {
        low = shr(tfreq.get((rc - 1) as usize).copied().unwrap_or(0), 6);
        high = add(
            shr(tfreq.get((rc + 1) as usize).copied().unwrap_or(0), 6),
            1,
        );
        let rt = root_search(low, high, &mut v_low, &q, order);

        if rt < 0 {
            // No Q root in this interval: copy from previous LSP and return
            freq[..order_len].copy_from_slice(&old_freq[..order_len]);
            return 0;
        }
        if let Some(slot) = tfreq.get_mut(rc as usize) {
            *slot = rt;
        }
        rc = add(rc, 2);
    }

    freq[..order_len].copy_from_slice(&tfreq[..order_len]);
    1
}

/// `calc_weight`: the weight `alpha / sqrt(delta1 · delta2)` of two LSP gaps (Q15) as a mantissa
/// (Q(31 - n1) with `n1` returned in `n1`).
#[must_use]
pub fn calc_weight(delta1: i16, delta2: i16, n1: &mut i16) -> i32 {
    let alpha: i16 = 0x4F94; // (0.5 * 250 / (2 * pi)) in Q10

    let mut l_tmp = l_mult0(delta1, delta2); // Q30
    let mut n = norm_l(l_tmp);
    l_tmp = l_shl(l_tmp, n);
    n = sub(1, n);
    l_tmp = isqrt_lc(l_tmp, &mut n); // Q(31 - n)

    l_tmp = mult_32_16(l_tmp, alpha); // Q(26 - n)

    *n1 = n;
    l_tmp
}

/// `lsp_weights_fx`: the weights `w` (Q(9 - n_max), `order` of them) of the unquantised LSP vector
/// `lsp_nq`; `q_out` is their Q format, `9 - n_max`. For an order other than 6 the third and
/// fourth weights are scaled by 1.1 (18022 in Q14, after the shift); the reference writes both
/// unconditionally, so `w` needs at least five entries.
pub fn lsp_weights(lsp_nq: &[i16], w: &mut [i16], order: i16, q_out: &mut i16) {
    let lpc_order = order.max(0) as usize;
    let mut norm = [0i16; 20];
    let mut lsum1 = [0i32; 20];
    let mut n_max: i16 = -32768;
    let mut n1: i16 = 0;
    let mut temp: i16 = 0;

    let tmp_loop = lpc_order.saturating_sub(1);
    let mut i = 0;
    while i < tmp_loop {
        let delta1 = sub(lsp_nq[i], temp);
        let delta2 = sub(lsp_nq[i + 1], lsp_nq[i]);
        lsum1[i] = calc_weight(delta1, delta2, &mut n1); // Q(26 - n1)
        norm[i] = n1;

        if sub(norm[i], n_max) > 0 {
            n_max = norm[i];
        }
        temp = lsp_nq[i];
        i += 1;
    }
    let delta1 = sub(lsp_nq[i], temp);
    let delta2 = sub(16384, lsp_nq[i]);

    lsum1[i] = calc_weight(delta1, delta2, &mut n1); // Q(26 - n1)
    norm[i] = n1;

    if sub(norm[i], n_max) > 0 {
        n_max = norm[i];
    }
    for i in 0..lpc_order {
        // Q(9 - n_max)
        w[i] = round_word(l_shl(lsum1[i], sub(norm[i], (i32::from(n_max) + 1) as i16)));
    }
    if lpc_order != 6 {
        w[3] = round_word(l_shl(l_mult(w[3], 18022), 1));
        w[4] = round_word(l_shl(l_mult(w[4], 18022), 1));
    }
    *q_out = (9 - i32::from(n_max)) as i16;
}

#[cfg(test)]
mod tests {
    use super::*;

    // Known answers from the reference build (`fn_enc_lpc_mode2_lsp` proves the rest).
    #[test]
    fn polynomial_eval_at_zero_frequency_matches_the_reference() {
        let coef = [1 << 26, 0, 0];
        assert_eq!(polynomial_eval(0, &coef, 4), 33_553_408);
    }

    #[test]
    fn root_search_reports_no_root_for_a_same_sign_interval() {
        let coef = [1 << 26, 0, 0];
        let mut v_low = polynomial_eval(0, &coef, 4);
        assert_eq!(root_search(0, 8, &mut v_low, &coef, 4), -1);
    }

    #[test]
    fn a_flat_spectrum_has_evenly_spaced_lsps() {
        let a = [0i32; 10];
        let old: [i16; 10] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let mut freq = [0i16; 10];
        assert_eq!(lpc2lsp(&a, &mut freq, &old, 10), 1);
        assert_eq!(
            freq,
            [1489, 2979, 4468, 5958, 7447, 8937, 10426, 11916, 13405, 14895]
        );
    }

    #[test]
    fn a_lost_root_returns_the_previous_lsps() {
        // A coefficient far outside the LSP polynomial's range leaves no sign change.
        let mut a = [0i32; 10];
        a[0] = 1 << 30;
        let old: [i16; 10] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let mut freq = [0i16; 10];
        assert_eq!(lpc2lsp(&a, &mut freq, &old, 10), 0);
        assert_eq!(freq, old);
    }

    #[test]
    fn weights_of_evenly_spaced_lsps_match_the_reference() {
        let lsp: [i16; 6] = [2000, 4000, 6000, 8000, 10000, 12000];
        let mut w = [0i16; 6];
        let mut q_out = 0;
        lsp_weights(&lsp, &mut w, 6, &mut q_out);
        assert_eq!(w, [5215, 5215, 5215, 5215, 5215, 3523]);
        assert_eq!(q_out, 4);
    }

    #[test]
    fn calc_weight_of_equal_gaps_is_positive() {
        let mut n1 = 0;
        let weight = calc_weight(1000, 1000, &mut n1);
        assert!(weight > 0);
    }
}
