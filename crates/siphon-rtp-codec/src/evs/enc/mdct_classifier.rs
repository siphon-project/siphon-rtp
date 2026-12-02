//! The MDCT signal classifier (TS 26.442 `lib_enc/mdct_classifier_fx.c`): decides between the
//! TCX and the HQ core of the MDCT codec from the spectral peakiness and the CLDFB energies.
//!
//! `Overflow` and `Carry`: nothing here reads them.

use crate::evs::basop::{mult_32_16, mult_32_32};
use crate::evs::cnst::{HQ_24K40, HQ_32K, HQ_CORE, MODE2, TCX_20_CORE};
use crate::evs::com::tools::floating_point_add;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{
    add, l_add, l_deposit_l, l_msu, l_mult, l_negate, l_shl, l_shr, l_sub, norm_l, shl, sub,
};
use crate::itu::stl2009::{l_mac0, l_mult0, mac_r, mpy_32_16_ss, mpy_32_32_ss};

/// `MDCT_CLASSIFER_SMOOTH_FILT_COEFF`: 0.8 in Q15.
const MDCT_CLASSIFER_SMOOTH_FILT_COEFF: i16 = 26214;
/// `MDCT_CLASSIFER_THRESH_UP`: 1.6 in Q13.
const MDCT_CLASSIFER_THRESH_UP: i16 = 13107;
/// `MDCT_CLASSIFER_THRESH_DOWN`: 1.1 in Q13.
const MDCT_CLASSIFER_THRESH_DOWN: i16 = 9011;
/// `MDCT_CLASSIFER_HQ_LOCAL`: Q13, local so the filtering stays robust if the class numbers
/// change.
const MDCT_CLASSIFER_HQ_LOCAL: i16 = 3 << 13;
/// `MDCT_CLASSIFER_TCX_LOCAL`: Q13.
const MDCT_CLASSIFER_TCX_LOCAL: i16 = 1 << 13;

/// `dft_mag_square_fx`: the squared magnitude spectrum of the packed FFT output `x`
/// (`re[0], re[1], ..., re[n/2], im[n/2 - 1], im[n/2 - 2], ..., im[1]`), `n / 2 + 1` values.
fn dft_mag_square(x: &[i16], mag_sq: &mut [i32], n: i16) {
    let n = n as usize;
    // Magnitude square at 0.
    mag_sq[0] = l_mult0(x[0], x[0]);

    // From 1 to (N/2 - 1).
    let l = n / 2 - 1; // N/2 - 1.
    for i in 0..l {
        let re = x[1 + i];
        let im = x[n - 1 - i];
        mag_sq[1 + i] = l_mac0(l_mult0(re, re), im, im);
    }

    // The magnitude square at N/2
    mag_sq[l + 1] = l_mult0(x[l + 1], x[l + 1]);
}

/// The scaled comparison `a * b` against `c * d` that `mdct_classifier_fx` repeats: the
/// products of the operands each shifted up by its own `norm_l`.
fn scaled_product(a: i32, exp_a: i16, b: i32, exp_b: i16) -> i32 {
    mult_32_32(l_shl(a, exp_a), l_shl(b, exp_b))
}

/// `norm_l` of the larger of `a` and `b`.
fn norm_of_larger(a: i32, b: i32) -> i16 {
    if l_sub(a, b) > 0 {
        norm_l(a)
    } else {
        norm_l(b)
    }
}

/// `mdct_classifier_fx`: classify the frame whose packed FFT spectrum is `y` (256 values) as
/// the TCX core (`TCX_20_CORE`) or the HQ core, smoothed over frames with hysteresis. The
/// CLDFB energies `cldfb_buf_ener` have the exponent `ener_buffer_exp`.
pub fn mdct_classifier(
    y: &[i16],
    st: &mut EncoderState,
    vadflag: i16,
    cldfb_buf_ener: &[i32],
    ener_buffer_exp: i16,
) -> i16 {
    let mut mag_sq = [0i32; 129];

    dft_mag_square(y, &mut mag_sq, 256);

    let mut nf = l_add(mag_sq[0], 0);
    let mut pe = l_add(mag_sq[0], 0);
    let mut np: i16 = 0;
    let mut max_cand: i32 = l_negate(1);
    let mut max_i: i16 = 0;
    let mut p_energy_man = l_deposit_l(0);
    let mut n_energy_man = l_deposit_l(0);
    let mut p_energy_exp: i16 = 32;
    let mut n_energy_exp: i16 = 32;
    let mut d_acc: i16 = 0;
    let mut pos_last: i16 = -1;

    for k in 0..128i16 {
        let cur = mag_sq[k as usize + 1];
        // NB: a*f + b*(1 - f) needs two multiplies = (a - b)*f + b saves one multiply
        let mut factor: i16 = if l_sub(cur, nf) > 0 {
            31385 // 0.9578 in Q15
        } else {
            21207 // 0.6472 in Q15
        };
        let mut acc = l_sub(nf, cur);
        acc = mpy_32_16_ss(acc, factor).0;
        nf = l_add(acc, cur);
        factor = if l_sub(cur, pe) > 0 {
            13840 // 0.42237 in Q15
        } else {
            26308 // 0.80285 in Q15
        };
        acc = l_sub(pe, cur);
        acc = mpy_32_16_ss(acc, factor).0;
        pe = l_add(acc, cur);
        acc = mpy_32_16_ss(pe, 20972).0; // 0.64 in Q15
        if l_sub(cur, acc) > 0 {
            if l_sub(cur, max_cand) > 0 {
                max_cand = l_add(cur, 0);
                max_i = add(2, k);
            }
        } else {
            if max_i > 0 {
                if sub(np, 0) > 0 {
                    d_acc = sub(add(d_acc, max_i), pos_last);
                }
                np = add(np, 1);
                pos_last = max_i;
            }

            max_cand = l_negate(1);
            max_i = 0;
        }

        if pe != 0 {
            let mut expo = norm_l(pe);
            let mut man = l_shl(pe, expo);
            man = mpy_32_32_ss(man, man).0; // pe square
            expo = shl(expo, 1); // Multiply by 2 due to squaring.
            floating_point_add(&mut p_energy_man, &mut p_energy_exp, man, expo);
        }
        if nf != 0 {
            let mut expo = norm_l(nf);
            let mut man = l_shl(nf, expo);
            man = mpy_32_32_ss(man, man).0; // nf square
            expo = shl(expo, 1); // Multiply by 2 due to squaring.
            floating_point_add(&mut n_energy_man, &mut n_energy_exp, man, expo);
        }
    }

    let mut gain1 = l_deposit_l(0);
    let mut gain2 = l_deposit_l(0);
    let mut gain3 = l_deposit_l(0);
    for k in 0..8 {
        gain1 = l_add(gain1, l_shr(cldfb_buf_ener[k], 3));
        gain2 = l_add(gain2, l_shr(cldfb_buf_ener[k + 8], 3));
        gain3 = l_add(gain3, l_shr(cldfb_buf_ener[k + 16], 3));
    }

    // gain11 = 8*(gain1 - cldfbBuf_Ener[0]/8)/7;
    let mut acc = l_shr(cldfb_buf_ener[0], 3);
    acc = l_sub(gain1, acc);
    acc = mult_32_16(acc, 4681);
    let gain11 = l_shl(acc, 3);
    let mut gain4 = l_deposit_l(0);
    for k in 0..12 {
        gain4 = l_add(gain4, mult_32_16(cldfb_buf_ener[k + 12], 2731));
    }

    let mut peak_h1 = l_add(cldfb_buf_ener[25], 0);
    let mut avrg_h1 = mpy_32_16_ss(cldfb_buf_ener[25], 6554).0;
    for k in 1..5 {
        if l_sub(cldfb_buf_ener[k + 25], peak_h1) > 0 {
            peak_h1 = l_add(cldfb_buf_ener[k + 25], 0);
        }
        avrg_h1 = l_add(avrg_h1, mult_32_16(cldfb_buf_ener[k + 25], 6554));
    }

    let mut peak_h2 = l_add(cldfb_buf_ener[20], 0);
    let mut avrg_h2 = mpy_32_16_ss(cldfb_buf_ener[20], 6554).0;
    for k in 1..5 {
        if l_sub(cldfb_buf_ener[k + 20], peak_h2) > 0 {
            peak_h2 = l_add(cldfb_buf_ener[k + 20], 0);
        }
        avrg_h2 = l_add(avrg_h2, mult_32_16(cldfb_buf_ener[k + 20], 6554));
    }

    let mut peak_l = l_deposit_l(0);
    let mut avrg_l = l_deposit_l(0);
    let mut peak_h = l_deposit_l(0);
    let mut avrg_h = l_deposit_l(0);
    for k in 0..32 {
        avrg_l = l_add(avrg_l, l_shr(mag_sq[k + 20], 5));
        avrg_h = l_add(avrg_h, l_shr(mag_sq[k + 96], 5));
        if l_sub(mag_sq[k + 20], peak_l) > 0 {
            peak_l = l_add(mag_sq[k + 20], 0);
        }
        if l_sub(mag_sq[k + 96], peak_h) > 0 {
            peak_h = l_add(mag_sq[k + 96], 0);
        }
    }

    // Compute: d_acc - 12*(np -1).
    let acc = l_deposit_l(d_acc);
    // 12/2 is to compensate the fractional mode multiply
    let condition1: i16 = i16::from(l_msu(acc, 12 / 2, sub(np, 1)) > 0); // d_acc/(np - 1) > 12

    // Compute: p_energy - 147.87276*n_energy.
    let acc = if n_energy_man != 0 {
        let mut acc = mpy_32_16_ss(n_energy_man, 18928).0; // 147.87276 in Q7
        let mut expo = sub(n_energy_exp, 15 - 7); // Due to 18928 in Q7
        acc = l_negate(acc); // To facilitate the following floating_point_add() to subtract.
        floating_point_add(&mut acc, &mut expo, p_energy_man, p_energy_exp);
        acc
    } else {
        l_deposit_l(0)
    };
    let condition2: i16 = i16::from(acc > 0); // p_energy / n_energy > 147.87276

    let mut condition3: i16 = 0;
    let mut condition4: i16 = 0;

    let mut l_tmp = mult_32_16(peak_h, 12603);
    let mut exp = norm_of_larger(peak_l, l_tmp);
    let exp1 = norm_of_larger(avrg_h, avrg_l);

    let mut l_tmp1 = mult_32_16(peak_l, 12603);
    let mut exp2 = norm_of_larger(peak_h, l_tmp1);

    if l_sub(mult_32_16(gain3, 27307), gain2) > 0
        || (l_sub(gain3, mult_32_16(gain2, 26214)) >= 0 && l_sub(peak_h1, l_shl(avrg_h1, 1)) > 0)
        || (l_sub(
            scaled_product(peak_l, exp, avrg_h, exp1),
            scaled_product(l_tmp, exp, avrg_l, exp1),
        ) < 0
            || l_sub(
                scaled_product(l_tmp1, exp2, avrg_h, exp1),
                scaled_product(peak_h, exp2, avrg_l, exp1),
            ) > 0)
    {
        condition3 = 1;
    }

    l_tmp = mult_32_16(peak_h, 12800);
    exp = norm_of_larger(peak_l, l_tmp);

    l_tmp1 = mult_32_16(peak_l, 6400);
    exp2 = norm_of_larger(peak_h, l_tmp1);

    let exp3 = if l_sub(peak_h, l_shl(l_tmp1, 1)) > 0 {
        norm_l(peak_h)
    } else {
        sub(norm_l(l_tmp1), 1)
    };

    if (l_sub(gain4, mult_32_16(gain11, 26214)) > 0
        && l_sub(
            scaled_product(peak_l, exp, avrg_h, exp1),
            scaled_product(mult_32_16(peak_h, 12800), exp, avrg_l, exp1),
        ) > 0
        && l_sub(
            scaled_product(mult_32_16(peak_l, 6400), exp2, avrg_h, exp1),
            scaled_product(peak_h, exp2, avrg_l, exp1),
        ) < 0)
        || (l_sub(gain4, mult_32_16(gain11, 9830)) > 0
            && l_sub(mult_32_16(peak_h, 21845), avrg_h) < 0
            && l_sub(mult_32_16(peak_h2, 21845), avrg_h2) < 0)
        || (l_sub(
            scaled_product(peak_l, exp, avrg_h, exp1),
            scaled_product(mult_32_16(peak_h, 12800), exp, avrg_l, exp1),
        ) < 0
            && l_sub(mult_32_16(peak_h, 21845), avrg_h) > 0)
        || (l_sub(
            scaled_product(mult_32_16(peak_l, 12800), exp3, avrg_h, exp1),
            scaled_product(peak_h, exp3, avrg_l, exp1),
        ) > 0
            && l_sub(mult_32_16(peak_h, 21845), avrg_h) < 0)
    {
        condition4 = 1;
    }

    let c: i16 = if (st.total_brate == i32::from(HQ_32K)
        && ((condition1 ^ condition2) != 0 || condition3 != 0))
        || (st.total_brate == i32::from(HQ_24K40) && condition4 != 0)
    {
        MDCT_CLASSIFER_HQ_LOCAL // Q13
    } else {
        MDCT_CLASSIFER_TCX_LOCAL // Q13
    };

    // Smooth decision from instantaneous decision
    let acc = l_mult(st.clas_sec_old, MDCT_CLASSIFER_SMOOTH_FILT_COEFF); // clas_sec_old in Q13
    let clas_sec = mac_r(acc, c, 0x7fff - MDCT_CLASSIFER_SMOOTH_FILT_COEFF); // Q13
                                                                             // Do thresholding with hysteresis
    let (gain1_tmp, gain2_tmp);
    if sub(st.last_ener_buffer_exp, ener_buffer_exp) > 0 {
        gain1_tmp = l_shr(gain1, sub(st.last_ener_buffer_exp, ener_buffer_exp));
        gain2_tmp = l_shr(gain2, sub(st.last_ener_buffer_exp, ener_buffer_exp));
    } else {
        st.last_gain1 = l_shr(st.last_gain1, sub(ener_buffer_exp, st.last_ener_buffer_exp));
        st.last_gain2 = l_shr(st.last_gain2, sub(ener_buffer_exp, st.last_ener_buffer_exp));
        gain1_tmp = gain1;
        gain2_tmp = gain2;
    }

    let mut clas_final;
    if (sub(st.clas_final_old, HQ_CORE) == 0 || sub(st.clas_final_old, TCX_20_CORE) == 0)
        && ((l_sub(st.last_gain1, l_shr(gain1_tmp, 1)) > 0
            && l_sub(st.last_gain1, l_shl(gain1_tmp, 1)) < 0)
            && (l_sub(st.last_gain2, l_shr(gain2_tmp, 1)) > 0
                && l_sub(st.last_gain2, l_shl(gain2_tmp, 1)) < 0))
    {
        clas_final = st.clas_final_old;
    } else if sub(clas_sec, st.clas_sec_old) > 0 && sub(clas_sec, MDCT_CLASSIFER_THRESH_UP) > 0 {
        // Going up?
        clas_final = HQ_CORE; // Q0
    } else if sub(clas_sec, MDCT_CLASSIFER_THRESH_DOWN) < 0 {
        // Going down
        clas_final = TCX_20_CORE;
    } else {
        clas_final = st.clas_final_old;
    }

    // Prevent the usage of MDCTA on noisy-speech or inactive
    if sub(st.mdct_sw_enable, MODE2) == 0
        && (sub(i16::from(st.flag_noisy_speech_snr), 1) == 0 || vadflag == 0)
        && sub(clas_final, HQ_CORE) == 0
    {
        clas_final = TCX_20_CORE;
    }

    // Memory update
    st.clas_sec_old = clas_sec; // Q13
    st.clas_final_old = clas_final; // Q0
    st.last_gain1 = gain1;
    st.last_gain2 = gain2;
    st.last_ener_buffer_exp = ener_buffer_exp;

    clas_final // Q0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_magnitude_square_follows_the_packed_layout() {
        // re[0..=4] = 1..5, im[3], im[2], im[1] = 7, 6, 5 for n = 8
        let x = [1i16, 2, 3, 4, 5, 7, 6, 5];
        let mut mag = [0i32; 5];
        dft_mag_square(&x, &mut mag, 8);
        assert_eq!(mag, [1, 4 + 25, 9 + 36, 16 + 49, 25]);
    }
}
