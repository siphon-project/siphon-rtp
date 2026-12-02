//! TS 26.442 `lib_enc/pvq_encode_fx.c`: the pyramid vector quantiser search (TS 26.445
//! §5.3.4.2.7) and the coding of its codeword with the range coder.
//!
//! `PVQ MIXED_SEARCH_LOOP`: a low precision 16/32 bit search plus an energy selective high
//! precision 32/64 bit search, active for 128 pulses or more once the accumulated energy is high
//! enough.
//!
//! `Overflow` / `Carry`: nothing here reads them.

use crate::evs::cnst::{PVQ_MAX_BAND_SIZE, PYR_OFFSET};
use crate::evs::com::index_pvq_opt::mpvq_encode_vec;
use crate::evs::com::math_op::isqrt;
use crate::evs::enc::range_enc::{rc_enc_bits, rc_enc_uniform};
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{
    abs_s, add, extract_h, extract_l, l_add, l_deposit_h, l_deposit_l, l_mac, l_msu, l_mult,
    l_negate, l_shl, l_shr, mult, negate, norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::stl2009::{
    div_l, l_mac0, l_mult0, mpy_32_16_ss, mpy_32_32_ss, ul_deposit_l, ul_sub_ns,
};

/// `max_val_fx`: the largest of `vec[0..lvec]`.
fn max_val(vec: &[i16], lvec: i16) -> i16 {
    let mut tmp = vec[0];
    for &value in &vec[1..lvec.max(1) as usize] {
        tmp = value.max(tmp);
    }
    tmp
}

/// `pyramidSearchProjInit_fx`: whether `ptot` pulses over `l` positions are dense enough to start
/// the search from a projection of the input.
#[must_use]
pub fn pyramid_search_proj_init(l: i16, ptot: i16) -> bool {
    sub(ptot, extract_l(l_shr(l_mult0(8223, l), 14))) > 0
}

/// `one_pulse_search`: add the one unit pulse that maximises the normalised correlation
/// (`L_xy` squared over `L_yy`) to `y`, starting from `pulse_tot` pulses. `high_prec_active`
/// selects the 32/64 bit comparison. Returns the position of the new pulse.
///
/// The position is always found: the first candidate wins any comparison against the initial
/// maximum, so the reference's `imax = -1` start (an out of bounds access) is never used.
pub fn one_pulse_search(
    dim: i16,
    x_abs: &[i16],
    y: &mut [i16],
    pulse_tot: &mut i16,
    l_xy: &mut i32,
    l_yy: &mut i32,
    high_prec_active: i16,
    _en_dn_shift: i16,
    max_xabs: i16,
) -> i16 {
    // maximize correlation precision, prior to every unit pulse addition in the vector
    let corr_up_shift = norm_l(l_mac(*l_xy, 1, max_xabs));
    let mut imax: i16 = -1;
    let dim_us = dim.max(0) as usize;

    if high_prec_active == 0 {
        let mut en_max_den: i16 = 0;
        let mut cmax_num: i16 = -1; // req. to force a 1st update for n==0

        for i in 0..dim_us {
            let l_tmp_corr = l_shl(l_mac(*l_xy, 1, x_abs[i]), corr_up_shift);
            let corr_tmp = round_word(l_tmp_corr);
            let corr_sq_tmp = mult(corr_tmp, corr_tmp);

            let l_tmp_en_lc = l_mac(*l_yy, 1, y[i]);
            // energy is guaranteed to stay in the lower word
            let en_tmp = extract_l(l_tmp_en_lc);

            // 16/32 bit comparison
            if l_msu(l_mult(corr_sq_tmp, en_max_den), cmax_num, en_tmp) > 0 {
                cmax_num = corr_sq_tmp;
                en_max_den = en_tmp;
                imax = i as i16;
            }
        }
    } else {
        // High resolution section activated when vector energy is becoming high
        let mut l_en_max_den = l_deposit_l(0);
        let mut l_corr_sq_max = l_deposit_l(-1); // req. to force a 1st update

        for i in 0..dim_us {
            let l_tmp_corr = l_shl(l_mac(*l_xy, 1, x_abs[i]), corr_up_shift);
            let (l_tmp_corr_sq, _) = mpy_32_32_ss(l_tmp_corr, l_tmp_corr); // CorrSq 32 bits

            let l_tmp_en = l_mac(*l_yy, 1, y[i]); // Q1

            // (L_tmp_corr_sq * L_en_max_den) > (L_corr_sq_max * L_tmp_en), as 64 bit products
            let (l_left_h, ul_left_l) = mpy_32_32_ss(l_en_max_den, l_tmp_corr_sq);
            let (l_right_h, ul_right_l) = mpy_32_32_ss(l_tmp_en, l_corr_sq_max);

            let mut l_tmp = crate::itu::basic_ops::l_sub(l_left_h, l_right_h);
            let mut u_sgn = false;
            if l_tmp == 0 {
                // only the sign of the low word check is needed; note the left/right order
                u_sgn = ul_sub_ns(ul_right_l, ul_left_l).1;
            }
            if u_sgn {
                l_tmp = l_add(l_tmp, 1);
            }
            if l_tmp > 0 {
                l_corr_sq_max = l_add(l_tmp_corr_sq, 0);
                l_en_max_den = l_add(l_tmp_en, 0);
                imax = i as i16;
            }
        }
    }

    // finally add found unit pulse contribution to past L_xy, Lyy, for next pulse loop
    let at = imax.max(0) as usize;
    *l_xy = l_mac(*l_xy, x_abs[at], 1); // Q12+1
    *l_yy = l_mac(*l_yy, 1, y[at]);

    y[at] = add(y[at], 1); // Q0 added pulse
    *pulse_tot = add(*pulse_tot, 1); // increment total pulse sum

    imax
}

/// `pvq_encode_fx`: quantise `x` (Q12) to `pulses` unit pulses in `y`, scale it to the quantised
/// vector `xq` (Q15, `L_xq` Q31) with the gain `neg_gain` (negative, Q15, 0 for none), and write
/// the codeword with the range coder.
pub fn pvq_encode(
    st: &mut EncoderState,
    x: &[i16],
    y: &mut [i16],
    xq: &mut [i16],
    l_xq: &mut [i32],
    pulses: i16,
    dim: i16,
    neg_gain: i16,
) {
    let dim_us = dim.max(0) as usize;
    let mut xabs = [0i16; PVQ_MAX_BAND_SIZE as usize];
    let mut l_proj_fac: i32 = 4096;
    let mut l_xsum = l_deposit_h(0);
    let mut max_xabs: i16 = -1;

    for i in 0..dim_us {
        xabs[i] = abs_s(x[i]); // Q12
        max_xabs = max_xabs.max(xabs[i]); // for efficient search correlation scaling
        l_xsum = l_mac0(l_xsum, 1, xabs[i]); // stay in Q12
        y[i] = 0; // init, later only non-zero values need to be normalized
    }

    let mut pulse_tot: i16;
    let mut l_yy: i32;
    if l_xsum == 0 || neg_gain == 0 {
        pulse_tot = pulses;
        let dim_m1 = sub(dim, 1) as usize;
        y[dim_m1] = 0;
        y[0] = shr(pulses, 1);
        y[dim_m1] = add(y[dim_m1], sub(pulses, y[0]));
        l_yy = l_mult(y[0], y[0]); // L_yy needed for normalization
        if dim_m1 != 0 {
            l_yy = l_mac(l_yy, y[dim_m1], y[dim_m1]);
        }
    } else {
        let num = sub(pulses, PYR_OFFSET);
        let high_pulse_density_flag = pyramid_search_proj_init(dim, pulses);

        if num > 0 && high_pulse_density_flag {
            let shift_den = norm_l(l_xsum); // x_sum input Q12
            let den = extract_h(l_shl(l_xsum, shift_den)); // now in Q12+shift_den

            let l_num = l_deposit_l(num);
            let shift_num = sub(norm_l(l_num), 1);
            let l_num = l_shl(l_num, shift_num); // now in Q0 +shift_num -1
            let proj_fac = div_l(l_num, den); // L_num always has to be less than den<<16

            let shift_delta = sub(shift_num, shift_den);
            l_proj_fac = l_shl(l_deposit_l(proj_fac), sub(9, shift_delta)); // bring to a fixed Q12
        }

        pulse_tot = 0;
        l_yy = l_deposit_l(0);
        let mut l_xy = l_deposit_l(0);
        if num > 0 && high_pulse_density_flag {
            for i in 0..dim_us {
                let (l_tmp, _) = mpy_32_16_ss(l_proj_fac, xabs[i]); // Q12 *Q12 +1
                y[i] = extract_l(l_shr(l_tmp, 12 + 12 - 16 + 1)); // Q12 *Q12 -> Q0

                pulse_tot = add(pulse_tot, y[i]); // Q0
                l_yy = l_mac(l_yy, y[i], y[i]); // Energy, result will scale up by 2 by L_mac
                l_xy = l_mac(l_xy, xabs[i], y[i]); // Corr, Q0*Q12 +1 --> Q13
            }
        }

        l_yy = l_shr(l_yy, 1);
        if sub(pulses, 127) <= 0 {
            // LC inner loop, enters here always for dimensions 6 and higher, and also sometimes
            // for dimensions 1 .. 5
            let mut k = pulse_tot;
            while k < pulses {
                l_yy = l_add(l_yy, 1);
                one_pulse_search(
                    dim,
                    &xabs,
                    y,
                    &mut pulse_tot,
                    &mut l_xy,
                    &mut l_yy,
                    0,
                    0,
                    max_xabs,
                );
                k = k.wrapping_add(1);
            }
        } else {
            // HC or LC+HC inner loops
            let mut max_amp_y = max_val(y, dim); // max_amp_y from projected y is needed when
                                                 // pulses_sum exceeds 127

            // First section with 32 bit energy inactive, max_amp_y kept updated though
            let mut k = pulse_tot;
            while k < 128 {
                l_yy = l_add(l_yy, 1);
                let imax = one_pulse_search(
                    dim,
                    &xabs,
                    y,
                    &mut pulse_tot,
                    &mut l_xy,
                    &mut l_yy,
                    0,
                    0,
                    max_xabs,
                );
                max_amp_y = max_amp_y.max(y[imax.max(0) as usize]);
                k = k.wrapping_add(1);
            }

            // Second section with higher number of pulses, 32 bit energy precision adaptively
            // selected, max_amp_y kept updated
            let mut k = pulse_tot;
            while k < pulses {
                l_yy = l_add(l_yy, 1);
                let en_margin = norm_l(l_mac(l_yy, 1, max_amp_y)); // find max current energy margin
                let en_dn_shift = sub(16, en_margin); // shift to lower byte for fixed use of extract_l

                // only use 32 bit energy if actually needed
                let high_prec_active = i16::from(en_dn_shift > 0);
                let imax = one_pulse_search(
                    dim,
                    &xabs,
                    y,
                    &mut pulse_tot,
                    &mut l_xy,
                    &mut l_yy,
                    high_prec_active,
                    en_dn_shift,
                    max_xabs,
                );
                max_amp_y = max_amp_y.max(y[imax.max(0) as usize]);
                k = k.wrapping_add(1);
            }
        }
        // compensate search loop analysis energy downshift by 1, to make energy right for
        // unit/inverse gain calculation
        l_yy = l_shl(l_yy, 1);
    }

    // Apply unit energy normalization scaling, always at least one pulse so no div-by-zero check
    let mut l_isqrt = l_deposit_l(0);
    if neg_gain != 0 {
        l_isqrt = isqrt(l_shr(l_yy, 1)); // one single gain factor as not computed
    }

    let shift_num = norm_s(pulse_tot); // account for max possible pulse amplitude in y
    let shift_den = norm_s(neg_gain); // account for gain downscaling shift
    let neg_gain_norm = shl(neg_gain, shift_den); // up to 10 dB loss without this norm
    let shift_tot = sub(add(shift_num, shift_den), 15);

    l_isqrt = l_negate(l_isqrt);
    for i in 0..dim_us {
        let mut tmp = shl(y[i], shift_num); // upshifted abs(y[i]) used in scaling
        if x[i] < 0 {
            tmp = negate(tmp); // apply sign
        }

        if y[i] != 0 {
            y[i] = shr(tmp, shift_num); // updates sign of y[i]
        }
        let (l_tmp, _) = mpy_32_16_ss(l_isqrt, tmp); // Q31*Q(0+x) +1
        let (l_tmp, _) = mpy_32_16_ss(l_tmp, neg_gain_norm); // Q31*Q(0+x) *Q15 +1
        let l_tmp = l_shr(l_tmp, shift_tot); // Q31+x
        xq[i] = round_word(l_tmp); // Q15
        l_xq[i] = l_tmp; // Q31 currently unused
    }

    // index the found PVQ vector into short codewords
    let entry = mpvq_encode_vec(y, dim, pulses);

    // send the short codeword(s) to the range encoder
    rc_enc_bits(st, ul_deposit_l(entry.lead_sign_ind as u16), 1); // 0 or 1
    if sub(dim, 1) != 0 {
        rc_enc_uniform(st, entry.index, entry.size);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projection_starts_only_for_dense_pulse_counts() {
        // 8223 / 2^14 per position: 16 positions give 8
        assert!(pyramid_search_proj_init(16, 9));
        assert!(!pyramid_search_proj_init(16, 8));
        assert!(!pyramid_search_proj_init(16, 0));
    }

    #[test]
    fn the_max_of_a_vector_is_found() {
        assert_eq!(max_val(&[1, -5, 7, 3], 4), 7);
        assert_eq!(max_val(&[-4, -5], 2), -4);
    }

    #[test]
    fn a_unit_pulse_goes_to_the_largest_input_position() {
        let x_abs = [10i16, 400, 30, 5];
        let mut y = [0i16; 4];
        let (mut total, mut l_xy, mut l_yy) = (0i16, 0i32, 1i32);
        let imax = one_pulse_search(
            4, &x_abs, &mut y, &mut total, &mut l_xy, &mut l_yy, 0, 0, 400,
        );
        assert_eq!((imax, total, y), (1, 1, [0, 1, 0, 0]));
    }

    #[test]
    fn a_zero_input_spreads_the_pulses_over_the_two_ends() {
        let mut st = Box::new(EncoderState::zeroed());
        crate::evs::com::bitstream::reset_indices_enc(&mut st);
        crate::evs::enc::range_enc::rc_enc_init(&mut st, 100);
        let (mut y, mut xq, mut l_xq) = ([0i16; 8], [0i16; 8], [0i32; 8]);
        pvq_encode(&mut st, &[0; 8], &mut y, &mut xq, &mut l_xq, 5, 8, -16384);
        assert_eq!(y, [2, 0, 0, 0, 0, 0, 0, 3]);
    }
}
