//! TS 26.442 `lib_enc/set_impulse_fx.c`: the glottal impulse search of the transition (TC) mode
//! (TS 26.445 §5.2.3.1.3): the position and shape of the glottal impulse that, filtered by the
//! weighted synthesis filter, best matches the target.

use crate::evs::cnst::{L_IMPULSE, L_IMPULSE2, L_SUBFR, NUM_IMPULSE};
use crate::evs::com::math_op::i_mult2;
use crate::evs::com::tools::{dot_product, set16};
use crate::evs::rom::GLOTTAL_CDBK_FX;
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, extract_l, l_deposit_h, l_deposit_l, l_mac, l_mult, l_shl, l_shr,
    mult_r, norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::stl2009::{l_mac0, mac_r};

/// `INPOL`: +- range in samples for impulse position searching.
const INPOL: i16 = 4;

/// `set_impulse_fx`: build the glottal codebook contribution of a transition frame subframe. The
/// criterion `<xn,y1>^2 / <y1,y1>` is maximised over the `NUM_IMPULSE` impulse shapes and the
/// positions within `INPOL` samples of the incoming `imp_pos`; `exc` is the adaptive codebook
/// excitation built from the found shape and position, `yy1` its filtered form and `gain_trans`
/// the transition gain (Q7). `imp_shape` and `imp_pos` are the shape index and the position of the
/// impulse centre (`imp_pos` is the starting point of the search on entry).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn set_impulse(
    xn: &[i16],
    h_orig: &[i16],
    exc: &mut [i16],
    yy1: &mut [i16],
    imp_shape: &mut i16,
    imp_pos: &mut i16,
    gain_trans: &mut i32,
    q_new: i16,
) {
    let subframe = L_SUBFR as usize;
    // The reference leaves `rr` and `dd` unset outside the range it fills; the criterion below
    // only reads inside it.
    let mut rr = [0i32; L_SUBFR as usize];
    let mut dd = [0i16; L_SUBFR as usize];
    let mut gh = [0i16; L_SUBFR as usize];
    let mut krit_max: i16 = -32768;

    for m in 0..NUM_IMPULSE {
        let cdbk_at = (m * L_IMPULSE) as usize;
        let end1 = if sub(*imp_pos, L_SUBFR - INPOL) < 0 {
            add(*imp_pos, INPOL)
        } else {
            L_SUBFR
        };
        let start1 = if sub(*imp_pos, INPOL) > 0 {
            sub(*imp_pos, INPOL)
        } else {
            0
        };
        let start2 = if sub(start1, L_IMPULSE2) > 0 {
            start1
        } else {
            L_IMPULSE2
        };

        // nominator & denominator, gh = convolve(g, h)
        if sub(start1, L_IMPULSE2) < 0 {
            let mut l_rr = l_deposit_l(0);
            let mut l_dd = l_deposit_l(0);
            convolve_tc(
                &GLOTTAL_CDBK_FX[cdbk_at + (L_IMPULSE2 - start1) as usize..],
                h_orig,
                &mut gh,
                add(L_IMPULSE - L_IMPULSE2, start1),
                L_SUBFR,
            );
            for i in 0..subframe {
                l_rr = l_mac(l_rr, gh[i], gh[i]);
                l_dd = l_mac(l_dd, gh[i], xn[i]);
            }
            rr[start1 as usize] = l_rr;
            dd[start1 as usize] = round_word(l_dd);
            rr[start1 as usize] = rr[start1 as usize].max(1);

            for i in add(start1, 1)..L_IMPULSE2 {
                l_rr = l_deposit_l(0);
                l_dd = l_deposit_l(0);
                let g = GLOTTAL_CDBK_FX[cdbk_at + (L_IMPULSE2 - i) as usize];
                for j in (1..subframe).rev() {
                    gh[j] = mac_r(l_deposit_h(gh[j - 1]), g, h_orig[j]);
                    l_rr = l_mac(l_rr, gh[j], gh[j]);
                    l_dd = l_mac(l_dd, gh[j], xn[j]);
                }
                gh[0] = mult_r(g, h_orig[0]);
                l_rr = l_mac(l_rr, gh[0], gh[0]);
                l_dd = l_mac(l_dd, gh[0], xn[0]);
                dd[i as usize] = round_word(l_dd);
                rr[i as usize] = l_rr.max(1);
            }
            for j in (1..subframe).rev() {
                gh[j] = mac_r(l_deposit_h(gh[j - 1]), GLOTTAL_CDBK_FX[cdbk_at], h_orig[j]);
            }
        } else {
            convolve_tc(
                &GLOTTAL_CDBK_FX[cdbk_at..],
                h_orig,
                &mut gh,
                L_IMPULSE,
                L_SUBFR,
            );
        }

        if sub(end1, start2) >= 0 {
            let mut l_rr = l_mult(gh[0], gh[0]);
            for &value in &gh[1..=L_IMPULSE2 as usize] {
                l_rr = l_mac(l_rr, value, value);
            }
            rr[subframe - 1] = l_rr;
            let mut i = L_SUBFR - 2;
            while i >= start2 {
                let k = (L_SUBFR + L_IMPULSE2 - 1 - i) as usize;
                rr[i as usize] = l_mac(rr[i as usize + 1], gh[k], gh[k]);
                i -= 1;
            }
            correlate_tc(
                xn,
                &mut dd[L_IMPULSE2 as usize..],
                &gh,
                sub(start2, L_IMPULSE2),
                L_SUBFR,
                sub(end1, L_IMPULSE2),
            );
        }

        // maximise the criterion
        for i in start1..end1 {
            let iu = i as usize;
            let exp_num = sub(norm_s(dd[iu]), 1);
            let mut num = shl(dd[iu], exp_num);
            num = mult_r(num, num);
            let exp_den = norm_l(rr[iu]);
            let den = extract_h(l_shl(rr[iu], exp_den));
            num = div_s(num, den);
            let krit = shr(num, sub(sub(shl(exp_num, 1), exp_den), 2)); // Q18
            if sub(krit, krit_max) > 0 {
                krit_max = krit;
                *imp_pos = i;
                *imp_shape = m;
            }
        }
    }

    // Build the excitation using the found codeword
    set16(exc, 0, L_SUBFR);
    set16(yy1, 0, L_SUBFR);
    let tmp16 = sub(
        extract_l(l_mac0(i32::from(L_IMPULSE2), *imp_shape, L_IMPULSE)),
        *imp_pos,
    );
    let j = add(*imp_pos, L_IMPULSE2);
    let mut i = sub(*imp_pos, L_IMPULSE2);
    while i <= j {
        if i >= 0 && sub(i, L_SUBFR) < 0 {
            exc[i as usize] = GLOTTAL_CDBK_FX[(tmp16 + i) as usize];
        }
        i += 1;
    }

    // Form filtered excitation, find gain_trans
    convolve_tc2(exc, h_orig, yy1, *imp_pos);
    let l_tmp = dot_product(yy1, yy1, L_SUBFR);
    let exp_den = norm_l(l_tmp);
    let den = extract_h(l_shl(l_tmp, exp_den));
    let l_tmp1 = dot_product(xn, yy1, L_SUBFR);
    let exp_num = sub(norm_l(l_tmp1), 1);
    let mut num = extract_h(l_shl(l_tmp1, exp_num));
    let sign = shr(num, 16) | 1; // -1 if num < 0, else 1
    num = abs_s(num);
    let mut gain16 = div_s(num, den);
    let shift = sub(add(exp_num, sub(q_new, 1 + 1 + 3)), exp_den); // Gain_trans in Q7
    gain16 = i_mult2(gain16, sign); // apply sign
    *gain_trans = l_shr(l_deposit_l(gain16), shift);
}

/// `convolve_tc_fx`: convolution for different vector lengths: `y[n]`, `n < l_2`, from the first
/// `l_1` samples of `g` and `h`.
pub fn convolve_tc(g: &[i16], h: &[i16], y: &mut [i16], l_1: i16, l_2: i16) {
    for n in 0..l_2.max(0) as usize {
        let len = add(n as i16, 1).min(l_1) as usize;
        let mut l_sum = l_mult(g[0], h[n]);
        for i in 1..len {
            l_sum = l_mac(l_sum, g[i], h[n - i]);
        }
        y[n] = round_word(l_sum); // Q12
    }
}

/// `convolve_tc2_fx`: convolution for one vector with only `L_IMPULSE` nonzero coefficients, around
/// the artificial impulse position `pos_max`.
pub fn convolve_tc2(g: &[i16], h: &[i16], y: &mut [i16], pos_max: i16) {
    let i_start = sub(pos_max, L_IMPULSE2).max(0);
    let i_end = add(pos_max, L_IMPULSE).min(L_SUBFR);
    for n in i_start..L_SUBFR {
        let mut temp = l_mult(g[0], h[n as usize]);
        let i_end2 = add(n, 1).min(i_end);
        for i in 1..i_end2 {
            temp = l_mac(temp, g[i as usize], h[(n - i) as usize]);
        }
        y[n as usize] = round_word(temp);
    }
}

/// `correlate_tc_fx`: correlation of `x` with `h` for the lags `start..l_2` (a vector of `l_1`
/// samples), into `y[start..l_2]`.
pub fn correlate_tc(x: &[i16], y: &mut [i16], h: &[i16], start: i16, l_1: i16, l_2: i16) {
    for i in start..l_2 {
        let mut s = l_deposit_l(0);
        for j in i..l_1 {
            s = l_mac(s, x[j as usize], h[(j - i) as usize]);
        }
        y[i as usize] = round_word(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn convolving_with_a_unit_impulse_returns_the_response() {
        let mut g = [0i16; 17];
        g[0] = 32767;
        let h: Vec<i16> = (0..64).map(|n| (n * 100) as i16).collect();
        let mut y = [0i16; 64];
        convolve_tc(&g, &h, &mut y, 17, 64);
        for n in 0..64 {
            assert!((i32::from(y[n]) - i32::from(h[n])).abs() <= 1, "{n}");
        }
    }
}
