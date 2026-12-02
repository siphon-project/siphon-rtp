//! `E_UTIL_f_convolve` and `w_vquant_fx` (TS 26.442 `lib_com/tools_fx.c`).

use crate::itu::basic_ops::{l_deposit_l, l_mac, l_mult, l_sub, mult_r, shl, shr, sub};
use crate::itu::stl2009::{l_mac0, mac_r};

/// `E_UTIL_f_convolve`: the first `size` samples of the convolution of `x` with the impulse
/// response `h` (`y[n] = sum_{i=0..=n} x[i] * h[n - i]`, rounded to 16 bits).
pub fn e_util_f_convolve(x: &[i16], h: &[i16], y: &mut [i16], size: i16) {
    y[0] = mult_r(x[0], h[0]);
    for n in 1..size.max(0) as usize {
        let mut l_sum = l_mult(x[0], h[n]);
        for i in 1..n {
            l_sum = l_mac(l_sum, x[i], h[n - i]);
        }
        y[n] = mac_r(l_sum, x[n], h[0]);
    }
}

/// `w_vquant_fx`: the index of the nearest codevector (Euclidean distance over the elements with a
/// nonzero weight) of the `cbsize` four-element vectors of the codebook `cb` (Q15, shifted down by
/// `15 - qx` to the Q`qx` of `x`), the first of equal ones. With `rev_vect` the codevectors are read in
/// reverse element order. When `xq` is given the winner is written to it (Q15, element order of the
/// codebook, reversed likewise).
pub fn w_vquant(
    x: &[i16],
    qx: i16,
    weights: &[i16],
    xq: Option<&mut [i16]>,
    cb: &[i16],
    cbsize: i16,
    rev_vect: i16,
) -> i16 {
    let mut idx: i16 = 0;
    let mut min_dist: i32 = 0x7fff_ffff;
    let qx = sub(15, qx);
    let mut j = 0usize;

    for c in 0..cbsize {
        let mut dist = l_deposit_l(0);
        for element in 0..4usize {
            // the reversed codevectors pair x[3] with the first value of the vector
            let at = if rev_vect != 0 { 3 - element } else { element };
            let tmp = sub(x[at], shr(cb[j], qx));
            j += 1;
            if weights[at] != 0 {
                dist = l_mac0(dist, tmp, tmp);
            }
        }

        if l_sub(dist, min_dist) < 0 {
            idx = c;
        }
        min_dist = min_dist.min(dist);
    }

    if let Some(xq) = xq {
        let base = shl(idx, 2) as usize;
        for element in 0..4usize {
            let at = if rev_vect != 0 { 3 - element } else { element };
            xq[at] = cb[base + element]; // in Q15
        }
    }

    idx
}
