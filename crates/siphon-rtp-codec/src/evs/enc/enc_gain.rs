//! TS 26.442 `lib_enc/enc_gain.c`: the closed-loop pitch search of the LPD (MODE2) encoder, a
//! normalised correlation search of the target against the filtered past excitation with a
//! fractional-lag refinement (TS 26.445 §5.3.3.1.4).
//!
//! The reference reads the excitation and the correlation vector through pointers that point into
//! the middle of their buffers (`exc[-t_min]`, `x[-3]`), so those take the whole buffer plus the
//! index the C pointer points at (`exc_at`, `x_at`).
//!
//! `Overflow` and `Carry`: nothing here reads them.

use crate::evs::cnst::L_INTERPOL1;
use crate::evs::com::basop_util::{dot_product12_offs, isqrt32};
use crate::evs::com::tools::{e_util_f_convolve, set16};
use crate::evs::rom::{E_ROM_INTER4_1, E_ROM_INTER6_1};
use crate::itu::basic_ops::{
    add, extract_h, l_add, l_mac, l_mult, l_shl, mult_r, negate, norm_l, round_word, shl, shr, sub,
};

/// The largest `L_subfr` the reference's buffers hold (`L_SUBFR`).
const SUBFR: usize = crate::evs::cnst::L_SUBFR as usize;

/// `E_GAIN_norm_corr`: the normalised correlation `corr_norm[t - t_min]` (scaled `Q15 + (Q_new +
/// shift - 1) + scale`) of the target `xn` with the past excitation `exc[-t..]` filtered by the impulse
/// response `h`, for every lag `t_min..=t_max`. `exc_at` is the index the reference's `exc`
/// pointer points at (the excitation of the lags before it is read).
pub fn e_gain_norm_corr(
    exc: &[i16],
    exc_at: usize,
    xn: &[i16],
    h: &[i16],
    t_min: i16,
    t_max: i16,
    corr_norm: &mut [i16],
    l_subfr: i16,
) {
    let mut excf = [0i16; SUBFR]; // filtered past excitation (Q_new+shift-1)
    let mut exp_ps: i16 = 0;
    let mut scale: i16 = 0;

    let mut k = negate(t_min);
    let l_subfr2 = shr(l_subfr, 1);
    let length = usize::try_from(l_subfr).unwrap_or(0);
    let half = usize::try_from(l_subfr2).unwrap_or(0);
    let exc_index = |k: i16| (exc_at as isize + isize::from(k)) as usize;

    // compute the filtered excitation for the first delay t_min
    e_util_f_convolve(&exc[exc_index(k)..], h, &mut excf, l_subfr);

    // Compute rounded down 1/sqrt(energy of xn[])
    dot_product12_offs(xn, xn, l_subfr, Some(&mut scale), 1);

    scale = add(scale, 2 + 1); // energy of xn[] x 2 + rounded up
    scale = negate(shr(scale, 1)); // (1<<scale) < 1/sqrt(energy rounded)

    // loop for every possible period
    for t in t_min..t_max {
        corr_norm[usize::try_from(t - t_min).unwrap_or(0)] = e_gain_norm_corr_lag(
            xn,
            &excf,
            length,
            half,
            l_subfr,
            l_subfr2,
            scale,
            &mut exp_ps,
        );

        // update the filtered excitation excf[] for the next iteration
        k = sub(k, 1);

        let sample = exc[exc_index(k)];
        for j in (1..length).rev() {
            // saturation can occur in add()
            excf[j] = add(mult_r(sample, h[j]), excf[j - 1]);
        }
        excf[0] = mult_r(sample, h[0]);
    }
    // Last reduced iteration for t=t_max
    corr_norm[usize::try_from(t_max - t_min).unwrap_or(0)] = e_gain_norm_corr_lag(
        xn,
        &excf,
        length,
        half,
        l_subfr,
        l_subfr2,
        scale,
        &mut exp_ps,
    );
}

/// One lag of `E_GAIN_norm_corr`: `<xn, excf> / sqrt(<excf, excf>)` as a 16-bit value scaled by
/// `scale` (the reference repeats this code for the last lag).
fn e_gain_norm_corr_lag(
    xn: &[i16],
    excf: &[i16; SUBFR],
    length: usize,
    half: usize,
    l_subfr: i16,
    l_subfr2: i16,
    scale: i16,
    exp_ps: &mut i16,
) -> i16 {
    // Compute correlation between xn[] and excf[]
    let l_tmp = dot_product12_offs(xn, excf, l_subfr, Some(exp_ps), 1);
    let ps = extract_h(l_tmp); // Scaling of ps = 15 + 2x(Q_new+shift-1) - exp_ps

    // Compute 1/sqrt(energy of excf[])
    let l_tmp = dot_product12_offs(excf, excf, l_subfr2, None, 1);
    let l_tmp2 = dot_product12_offs(&excf[half..], &excf[half..], l_subfr2, None, 1);
    let _ = length;
    let mut exp_alp = sub(norm_l(l_tmp).min(norm_l(l_tmp2)), 1);
    let l_tmp = l_add(l_shl(l_tmp, exp_alp), l_shl(l_tmp2, exp_alp));
    exp_alp = sub(31 + 1, exp_alp);

    // norm = 1.0 / sqrt(alp)
    let l_tmp = isqrt32(l_tmp, &mut exp_alp);
    let norm = extract_h(l_tmp); // Scaling of norm = 15 - (Q_new+shift-1) - exp_alp

    // Normalize correlation = correlation * (1/sqrt(energy))
    let l_tmp = l_mult(ps, norm);
    let l_tmp = l_shl(l_tmp, add(add(*exp_ps, exp_alp), scale));

    round_word(l_tmp) // Scaling of corr_norm = 15 + (Q_new+shift-1) + scale
}

/// `E_GAIN_norm_corr_interpolate`: the normalised correlation interpolated by 4 at `frac`
/// (-4..+3) from `x[x_at - 4..x_at + 4]`.
fn e_gain_norm_corr_interpolate(x: &[i16], x_at: usize, frac: i16) -> i16 {
    e_gain_interpolate(x, x_at, frac, 4, &E_ROM_INTER4_1)
}

/// `E_GAIN_norm_corr_interpolate6`: as [`e_gain_norm_corr_interpolate`], interpolated by 6.
fn e_gain_norm_corr_interpolate6(x: &[i16], x_at: usize, frac: i16) -> i16 {
    e_gain_interpolate(x, x_at, frac, 6, &E_ROM_INTER6_1)
}

/// The body both interpolators share: the reference's two functions differ only in the table and
/// the phase count (`4` or `6`).
fn e_gain_interpolate(x: &[i16], x_at: usize, mut frac: i16, phases: i16, table: &[i16]) -> i16 {
    let mut x1 = x_at as isize;
    if frac < 0 {
        frac = add(frac, phases);
        x1 -= 1;
    }
    let x1_start = x1;
    let mut c1 = usize::try_from(frac).unwrap_or(0);
    let mut c2 = usize::try_from(phases - frac).unwrap_or(0);
    let step = usize::try_from(phases).unwrap_or(0);

    let mut s = 0i32;
    for offset in 0..4 {
        s = l_mac(s, x[(x1_start - offset) as usize], table[c1]);
        s = l_mac(s, x[(x1_start + 1 + offset) as usize], table[c2]);
        c1 += step;
        c2 += step;
    }

    round_word(l_shl(s, 1))
}

/// The pitch lag `E_GAIN_closed_loop_search` chose, with its fraction and resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClosedLoopPitch {
    /// Integer lag.
    pub t0: i16,
    /// Fraction of the lag.
    pub frac: i16,
    /// Resolution of the fraction.
    pub res: i16,
}

/// `E_GAIN_closed_loop_search`: the closed-loop pitch lag with 1/4 (or 1/6) sample resolution in
/// `t0_min + t0_min_frac/res ..= t0_max + t0_max_frac/res`: the integer lag maximising the
/// normalised correlation, then the fraction maximising its interpolation. `pit_frac` and
/// `pit_res` are the outputs of the reference's pointers, the return value its chosen integer lag.
/// `exc_at` is the index of the reference's `exc` pointer (`&exc[i_subfr]`).
pub fn e_gain_closed_loop_search(
    exc: &[i16],
    exc_at: usize,
    xn: &[i16],
    h: &[i16],
    mut t0_min: i16,
    mut t0_min_frac: i16,
    t0_max: i16,
    mut t0_max_frac: i16,
    t0_min_max_res: i16,
    pit_frac: &mut i16,
    pit_res: &mut i16,
    pit_res_max: i16,
    i_subfr: i16,
    pit_min: i16,
    pit_fr2: i16,
    pit_fr1: i16,
    l_subfr: i16,
) -> i16 {
    let mut corr_v = [0i16; 32 + 2 * L_INTERPOL1 as usize + 1];
    set16(&mut corr_v, 0, 32 + 2 * L_INTERPOL1 + 1);
    // Find interval to compute normalized correlation
    if t0_min_frac > 0 {
        t0_min = add(t0_min, 1);
    }
    let t_min = sub(t0_min, L_INTERPOL1);
    let t_max = add(t0_max, L_INTERPOL1);

    // The reference's `corr = &corr_v[-t_min]` points before the array: `corr[t]` is
    // `corr_v[t - t_min]`.
    let corr_at = |t: i16| usize::try_from(i32::from(t) - i32::from(t_min)).unwrap_or(0);

    // Compute normalized correlation between target and filtered excitation
    e_gain_norm_corr(exc, exc_at, xn, h, t_min, t_max, &mut corr_v, l_subfr);

    // find integer pitch
    let mut max = corr_v[corr_at(t0_min)];
    let mut t0 = t0_min;

    let mut i = add(t0_min, 1);
    while i <= t0_max {
        let value = corr_v[corr_at(i)];
        if sub(value, max) >= 0 {
            t0 = i;
        }
        max = max.max(value);
        i += 1;
    }

    // If first subframe and t0 >= pit_fr1, do not search fractionnal pitch
    if i_subfr == 0 && sub(t0, pit_fr1) >= 0 {
        *pit_frac = 0;
        *pit_res = 1;
        return t0;
    }

    // Search fractionnal pitch
    // Test the fractions around t0 and choose the one which maximizes the interpolated normalized
    // correlation.
    if sub(t0_min_max_res, shr(pit_res_max, 1)) == 0 {
        t0_min_frac = shl(t0_min_frac, 1);
        t0_max_frac = shl(t0_max_frac, 1);
    }

    let mut step: i16 = 1;
    let mut frac1 = sub(1, pit_res_max);
    let mut frac2 = sub(pit_res_max, 1);

    if (i_subfr == 0 && sub(t0, pit_fr2) >= 0) || sub(pit_fr2, pit_min) <= 0 {
        step = 2;
        frac1 = sub(2, pit_res_max);
        frac2 = sub(pit_res_max, 2);
    }
    if sub(t0, t0_min) == 0 && t0_min_frac == 0 {
        frac1 = t0_min_frac;
    } else if sub(t0, t0_min) == 0 && sub(add(frac1, pit_res_max), t0_min_frac) < 0 {
        frac1 = sub(t0_min_frac, pit_res_max);
    }

    if sub(t0, t0_max) == 0 {
        frac2 = t0_max_frac;
    }

    let interpolate = if sub(pit_res_max, 6) == 0 {
        e_gain_norm_corr_interpolate6
    } else {
        e_gain_norm_corr_interpolate
    };
    let centre = corr_at(t0);
    let mut cor_max = interpolate(&corr_v, centre, frac1);
    let mut fraction = frac1;

    let mut i = frac1 + step;
    while i <= frac2 {
        let temp = interpolate(&corr_v, centre, i);
        if sub(temp, cor_max) > 0 {
            cor_max = temp;
            fraction = i;
        }
        i += step;
    }

    // limit the fraction value
    if fraction < 0 {
        fraction = add(fraction, pit_res_max);
        t0 = sub(t0, 1);
    }
    if (i_subfr == 0 && sub(t0, pit_fr2) >= 0) || sub(pit_fr2, pit_min) <= 0 {
        *pit_res = shr(pit_res_max, 1);
        *pit_frac = shr(fraction, 1);
    } else {
        *pit_res = pit_res_max;
        *pit_frac = fraction;
    }
    t0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The 4 taps either side of the centre applied to a constant signal sum to the table's
    /// DC gain, whatever the phase: computed here in wide integers, independent of the port.
    fn dc_gain(table: &[i16], phases: usize, frac: usize, value: i64) -> i64 {
        let mut sum = 0i64;
        for i in 0..4 {
            sum +=
                i64::from(table[frac + phases * i]) + i64::from(table[phases - frac + phases * i]);
        }
        // l_mac adds 2*x*c, l_shl(.., 1) doubles, round_word drops 16 bits with rounding
        ((value * sum * 4) + 0x8000) >> 16
    }

    #[test]
    fn interpolating_a_constant_signal_gives_the_dc_gain_of_the_phase() {
        let x = [1000i16; 16];
        for frac in 0..4usize {
            assert_eq!(
                i64::from(e_gain_norm_corr_interpolate(&x, 8, frac as i16)),
                dc_gain(&E_ROM_INTER4_1, 4, frac, 1000)
            );
        }
        for frac in 0..6usize {
            assert_eq!(
                i64::from(e_gain_norm_corr_interpolate6(&x, 8, frac as i16)),
                dc_gain(&E_ROM_INTER6_1, 6, frac, 1000)
            );
        }
    }

    #[test]
    fn a_negative_fraction_is_the_previous_sample_with_the_phase_wrapped() {
        let x: Vec<i16> = (0..16).map(|v| v * 100).collect();
        assert_eq!(
            e_gain_norm_corr_interpolate(&x, 8, -1),
            e_gain_norm_corr_interpolate(&x, 7, 3)
        );
        assert_eq!(
            e_gain_norm_corr_interpolate6(&x, 8, -5),
            e_gain_norm_corr_interpolate6(&x, 7, 1)
        );
    }
}
