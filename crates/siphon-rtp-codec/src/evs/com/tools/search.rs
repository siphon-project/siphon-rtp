//! `E_UTIL_f_convolve` and `w_vquant_fx` (TS 26.442 `lib_com/tools_fx.c`).

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::EVS_LW_MAX;
use crate::itu::basic_ops::{
    add, extract_h, extract_l, l_add, l_deposit_l, l_mac, l_mult, l_shl, l_shr, l_sub, mult_r, shl,
    shr, sub,
};
use crate::itu::stl2009::{l_mac0, l_mult0, mac_r};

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

/// `erb_diff_search_fx`: the index (0 to `cb_size - 1`) of the entry of the differential ERB
/// codebook `cb_fx` (`cb_dim` values per entry, Q13) closest to the differential `dif_erb`,
/// weighted by the LPC power spectrum `pow_spec` (Q7), over the `cb_dim` ERB bands from
/// `offset`; -1 when no entry has a finite distance. An entry that would make the previous
/// amplitude negative is measured against the current amplitude itself, and an entry below the
/// differential is weighted by 0.9. A codebook shorter than `cb_size * cb_dim` (never one the
/// encoder passes) reads 0 past its end.
#[must_use]
pub fn erb_diff_search(
    prev_erb: &[i16],
    curr_erb: &[i16],
    dif_erb: &[i16],
    pow_spec: &[i16],
    cb_fx: &[i16],
    cb_size: i16,
    cb_dim: i16,
    offset: i16,
) -> i16 {
    let mut mmse = EVS_LW_MAX;
    let mut mmseindex: i16 = -1;
    for j in 0..cb_size {
        let mut lacc = l_deposit_l(0);
        for i in 0..cb_dim {
            let code = cb_fx
                .get(usize::try_from(i32::from(j) * i32::from(cb_dim) + i32::from(i)).unwrap_or(0))
                .copied()
                .unwrap_or(0);
            let at = usize::try_from(i32::from(i) + i32::from(offset)).unwrap_or(0);
            let pow = pow_spec[at];
            let mut ltemp1;
            if add(code, prev_erb[at]) < 0 {
                ltemp1 = l_mult(curr_erb[at], curr_erb[at]); // Q27
                let dh = extract_h(ltemp1);
                let dl = extract_l(ltemp1);
                if dl < 0 {
                    ltemp1 = l_shl(l_add(65536, i32::from(dl)), 14);
                    ltemp1 = mult_32_16(ltemp1, pow);
                    ltemp1 = l_shl(ltemp1, 1);
                } else {
                    ltemp1 = l_mult0(pow, dl);
                }
                ltemp1 = l_add(l_shr(ltemp1, 15), l_mult(pow, dh));
            } else {
                let mut dh = sub(dif_erb[at], code); // Q13
                ltemp1 = l_mult(dh, dh); // Q27
                dh = extract_h(ltemp1);
                let dl = extract_l(ltemp1);

                if dl < 0 {
                    ltemp1 = l_shl(l_add(65536, i32::from(dl)), 14);
                    ltemp1 = mult_32_16(ltemp1, pow);
                    ltemp1 = l_shl(ltemp1, 1);
                } else {
                    ltemp1 = l_mult0(pow, dl); // Q33
                }

                ltemp1 = l_add(l_shr(ltemp1, 15), l_mult(pow, dh)); // Q18
            }

            if sub(code, dif_erb[at]) < 0 {
                let dh = extract_h(ltemp1);
                let dl = extract_l(ltemp1);
                if dl < 0 {
                    ltemp1 = l_shl(l_add(65536, i32::from(dl)), 14);
                    ltemp1 = mult_32_16(ltemp1, 29491);
                    ltemp1 = l_shl(ltemp1, 1);
                } else {
                    ltemp1 = l_mult0(29491, dl); // 29491=0.9 in Q15
                }
                ltemp1 = l_add(l_shr(ltemp1, 15), l_mult(dh, 29491));
            }
            lacc = l_add(lacc, ltemp1); // Q18
        }

        if l_sub(lacc, mmse) < 0 {
            mmse = l_add(lacc, 0);
            mmseindex = j;
        }
    }

    mmseindex
}
