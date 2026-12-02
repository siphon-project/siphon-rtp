//! TS 26.442 `lib_enc/spec_flatness.c`: three smoothed spectral flatness measures (geometric
//! over arithmetic mean) of the CLDFB spectral amplitude, over 15, 20 and 25 bins.

// Index loops mirror the reference's `for (i = ...)` over several arrays at once.
#![allow(clippy::needless_range_loop)]

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{CNT0P1, MAX_AMP_ID, MIN_AMP_ID, SFM_Q, SPEC_AMP_Q};
use crate::evs::enc::vad_basop::{vad_pow, vad_pow2};
use crate::itu::basic_ops::{add, extract_h, l_add, l_mult, l_shl, l_shr, mult, norm_l, shr, sub};
use crate::itu::stl2009::div_l;

/// The geometric/arithmetic mean ratio of `smooth_spec_amp32[bins]`, smoothed into `previous`.
/// The three flatness measures of the reference are this one computation with different bin
/// ranges and constants: `prods_q_offset` (the bias subtracted from the product's Q),
/// `exp_scale` (Q-scaling of the root's exponent, `L_mult(prods_Q, exp_scale)`), `pow_exponent`
/// (`1/n` in Q31, the root) and `sums_scale` (`1/n` in Q15, the arithmetic mean).
fn spec_flatness_measure(
    smooth_spec_amp32: &[i32],
    bins: core::ops::Range<usize>,
    prods_q_offset: i16,
    exp_scale: i16,
    pow_exponent: i32,
    sums_scale: i16,
    previous: i16,
) -> i16 {
    let mut sums = 0i32;
    let mut prods = 1i32;
    let mut prods_q: i16 = 0;

    for i in bins {
        sums = l_add(sums, smooth_spec_amp32[i]);
        let leadingzero_spec_amp = norm_l(smooth_spec_amp32[i]);
        let smooth_spec_amp16 = extract_h(l_shl(smooth_spec_amp32[i], leadingzero_spec_amp));
        let leadingzero_prod = norm_l(prods);
        prods = l_shl(prods, leadingzero_prod);
        let prods_s = extract_h(prods);
        prods = l_mult(prods_s, smooth_spec_amp16);
        prods_q = add(add(prods_q, leadingzero_spec_amp), leadingzero_prod);
    }
    prods_q = sub(prods_q, prods_q_offset);

    let prods_q_last = prods_q;
    let prods_exp_m = l_mult(prods_q_last, exp_scale);

    let mut prods_exp_q = 0i16;
    prods = vad_pow(prods, pow_exponent, 0, 31, &mut prods_q);
    let prods_exp = vad_pow2(prods_exp_m, 16, &mut prods_exp_q);

    let prods_leadingzero = norm_l(prods);
    let prods_expleadingzero = norm_l(prods_exp);
    let prods_s = extract_h(l_shl(prods, prods_leadingzero));
    let prods_exps = extract_h(l_shl(prods_exp, prods_expleadingzero));

    prods = l_mult(prods_s, prods_exps);
    prods_q = add(prods_q, prods_leadingzero);
    prods_q = add(prods_q, prods_exp_q);
    prods_q = add(prods_q, prods_expleadingzero);
    prods_q = sub(prods_q, 31);

    prods = prods.max(0);

    if prods <= 0 {
        prods_q = 34;
    }
    sums = mpy_32_16_1(sums, sums_scale);

    // +0.1
    let mut zerop1;
    if sub(prods_q, 34) >= 0 {
        prods = l_shr(prods, sub(prods_q, 33));
        zerop1 = l_shr(CNT0P1, 1);
        prods_q = 33;
    } else {
        prods_q = sub(prods_q, 1);
        prods = l_shr(prods, 1);
        zerop1 = l_shr(CNT0P1, sub(34, prods_q));
    }
    prods = l_add(prods, zerop1);

    zerop1 = l_shr(CNT0P1, 20);
    sums = l_add(sums, zerop1);

    // div
    let qnorm_prods = sub(norm_l(prods), 1);
    let qnorm_sums = norm_l(sums);
    prods = l_shl(prods, qnorm_prods);
    sums = l_shl(sums, qnorm_sums);

    let sfm = div_l(prods, extract_h(sums));

    let mut sfm_qtmp = add(prods_q, qnorm_prods);
    sfm_qtmp = sub(sfm_qtmp, qnorm_sums);
    sfm_qtmp = add(sfm_qtmp, 15);
    sfm_qtmp = sub(sfm_qtmp, SPEC_AMP_Q);
    sfm_qtmp = sub(sfm_qtmp, SFM_Q);

    add(mult(previous, 0x6ccc), shr(mult(sfm, 0x1333), sfm_qtmp))
}

/// `spec_flatness`: smooth the spectral amplitude `spec_amp[5..=64]` into `smooth_spec_amp` and
/// update the three flatness rates `s_sfm[0..3]` (bins 5..20, 20..40 and 40..=64).
pub fn spec_flatness(spec_amp: &[i32], smooth_spec_amp: &mut [i32], s_sfm: &mut [i16]) {
    for i in MIN_AMP_ID..=MAX_AMP_ID {
        let (i, j) = (i as usize, (i - MIN_AMP_ID) as usize);
        smooth_spec_amp[j] = l_add(
            mpy_32_16_1(smooth_spec_amp[j], 0x5999),
            mpy_32_16_1(spec_amp[i], 0x2666),
        );
    }
    let first = |id: i16| (id - MIN_AMP_ID) as usize;

    // sSFM1
    s_sfm[0] = spec_flatness_measure(
        smooth_spec_amp,
        first(5)..first(20),
        255,
        -2184,
        0x0888_8888,
        0x0888,
        s_sfm[0],
    );
    // sSFM2
    s_sfm[1] = spec_flatness_measure(
        smooth_spec_amp,
        first(20)..first(40),
        340,
        -1638,
        0x0666_6666,
        0x0666,
        s_sfm[1],
    );
    // sSFM3
    s_sfm[2] = spec_flatness_measure(
        smooth_spec_amp,
        first(40)..first(MAX_AMP_ID) + 1,
        425,
        -1310,
        0x051e_b851,
        0x051e,
        s_sfm[2],
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silence_decays_the_flatness_towards_the_regularised_ratio() {
        let spec_amp = [0i32; 120];
        let mut smooth = [0i32; 60];
        let mut s_sfm = [28835i16, 30146, 30146];
        spec_flatness(&spec_amp, &mut smooth, &mut s_sfm);
        assert!(smooth.iter().all(|value| *value == 0));
        // three measures moved off their starting values by the 0.7 decay
        assert_ne!(s_sfm, [28835, 30146, 30146]);
    }

    #[test]
    fn the_smoothing_is_a_first_order_recursion() {
        let mut spec_amp = [0i32; 120];
        spec_amp[5] = 1 << 30;
        let mut smooth = [0i32; 60];
        let mut s_sfm = [0i16; 3];
        spec_flatness(&spec_amp, &mut smooth, &mut s_sfm);
        // 0.3 (0x2666 Q15) of the input
        assert_eq!(smooth[0], mpy_32_16_1(1 << 30, 0x2666));
    }
}
