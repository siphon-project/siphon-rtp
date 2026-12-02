//! The encoder side of the TCX harmonic model of the arithmetic coder (TS 26.442
//! `lib_enc/ari_hm_enc.c`; TS 26.445 §5.3.3.2.4): the search for the periodicity index and the
//! harmonic model's gain.
//!
//! `Overflow` and `Carry`: nothing in this file reads them.

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{
    GENERIC, KLTPHMFLAG, KLTPHMFRACTIONALRESOLUTION, KLTPHMGAINTHR,
    KSMALLERLAGSTARGETBITSTHRESHOLD, KTCXHMNUMGAINBITS, KTCXHMPARABOLAHALFWIDTH, MAX_LENGTH,
    N_MAX_ARI, VOICED,
};
use crate::evs::com::ari_hm::envelope::tcx_hm_modify_envelope;
use crate::evs::com::ari_hm::{count_index_bits, tcx_hm_render, unmap_index};
use crate::evs::com::basop_util::{get_scale_factor16, get_scale_factor32};
use crate::evs::com::bitstream::push_next_indice;
use crate::evs::com::tools::find_max_norm32;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{KLOWPERIODICITYTHR, NUMRATIOBITS, QGAINS, RATIOS, WEIGHT};
use crate::itu::basic_ops::{
    add, div_s, extract_h, l_abs, l_add, l_deposit_l, l_mac, l_mult, l_shl, l_shr, l_sub, mult,
    mult_r, norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::stl2009::{l_mac0, l_mult0};

/// `GET_ADJ2(T, L, F)`: `(L << F) - T`.
const fn get_adj2(t: i16, l: i16, f: i16) -> i16 {
    (l << f) - t
}

/// `EncodeIndex`: push the periodicity index to the bitstream; returns its bits.
pub fn encode_index(bandwidth: i16, periodicity_index: i16, st: &mut EncoderState) -> i16 {
    if (periodicity_index & KLTPHMFLAG) != 0 {
        let ltp_pitch_index = shr(periodicity_index, 9);
        // The reference asserts 0 <= LtpPitchIndex <= 16.
        let periodicity_index = sub(periodicity_index, 1);
        let num_ratio_bits_bw_ltp_indx = NUMRATIOBITS[bandwidth as usize][ltp_pitch_index as usize];

        push_next_indice(
            st,
            (periodicity_index & 0xff) as u16,
            num_ratio_bits_bw_ltp_indx,
        );
        num_ratio_bits_bw_ltp_indx
    } else {
        push_next_indice(st, periodicity_index as u16, 8);
        8
    }
}

/// `SearchPeriodicityIndex_Single`: the score of the lag `lag` (`fractional_resolution` bits of
/// fraction) over the smoothed absolute spectrum `abs_mdct3`.
fn search_periodicity_index_single(
    abs_mdct3: &[i16],
    num_to_consider: i16,
    lag: i32,
    fractional_resolution: i16,
) -> i16 {
    let mut limit = l_deposit_l(sub(num_to_consider, 1));
    limit = l_shl(limit, fractional_resolution);
    let mut abs_mean_current3 = l_deposit_l(0);
    let mut highest_multiplier: i16 = 0;

    let mut i = lag;
    while i < limit {
        let old_index = l_shr(i, fractional_resolution);
        let tmp1 = WEIGHT[highest_multiplier.min(85) as usize];
        abs_mean_current3 = l_add(
            abs_mean_current3,
            l_shr(l_mult(abs_mdct3[old_index as usize], tmp1), 7),
        );
        highest_multiplier = add(highest_multiplier, 1);
        i += lag;
    }

    let tmp1 = sub(norm_l(abs_mean_current3), 1);
    let mut tmp2 = norm_s(highest_multiplier);
    let mut result = div_s(
        round_word(l_shl(abs_mean_current3, tmp1)),
        shl(highest_multiplier, tmp2).max(0x4000),
    );
    if highest_multiplier == 0 {
        tmp2 = 14 + 16;
    }
    result = shr(result, 15.min(sub(sub(tmp1, tmp2), 7 - 15)));

    result
}

/// `SearchPeriodicityIndex_Range`: search `lo..hi` in steps of `spacing`, then refine around the
/// best index; updates `periodicity_index` and `score` when the range holds a better one.
fn search_periodicity_index_range(
    abs_mdct3: &[i16],
    num_to_consider: i16,
    lo: i16,
    hi: i16,
    fractional_resolution: i16,
    adj: i16,
    spacing: i16,
    periodicity_index: &mut i16,
    score: &mut i16,
) {
    let mut best_score: i16 = -1;
    let mut best_index: i16 = 0;

    let mut index = lo;
    while index < hi {
        let current_score = search_periodicity_index_single(
            abs_mdct3,
            num_to_consider,
            i32::from(add(index, adj)),
            fractional_resolution,
        );

        if sub(current_score, best_score) > 0 {
            best_index = index;
        }
        best_score = best_score.max(current_score);
        index += spacing;
    }

    if sub(best_score, *score) > 0 {
        *periodicity_index = best_index;
    }
    best_score = best_score.max(*score);

    let mut b = sub(best_index, shr(spacing, 1));
    b = lo.max(b);

    index = b;
    while index < best_index {
        let current_score = search_periodicity_index_single(
            abs_mdct3,
            num_to_consider,
            i32::from(add(index, adj)),
            fractional_resolution,
        );

        if sub(current_score, best_score) > 0 {
            *periodicity_index = index;
        }
        best_score = best_score.max(current_score);
        index += 1;
    }

    b = add(best_index, shr(spacing, 1));

    index = add(best_index, 1);
    while index <= b {
        let current_score = search_periodicity_index_single(
            abs_mdct3,
            num_to_consider,
            i32::from(add(index, adj)),
            fractional_resolution,
        );

        if sub(current_score, best_score) > 0 {
            *periodicity_index = index;
        }
        best_score = best_score.max(current_score);
        index += 1;
    }

    *score = best_score;
}

/// `SearchPeriodicityIndex`: the periodicity index of the harmonic model for `mdct` (and the
/// unfiltered `unfiltered_mdct`, when given) and its energy concentration `relative_score`
/// (2Q13).
pub fn search_periodicity_index(
    mdct: &[i32],
    unfiltered_mdct: Option<&[i32]>,
    num_to_consider: i16,
    target_bits: i16,
    ltp_pitch_lag: i16,
    ltp_gain: i16,
    relative_score: &mut i16,
) -> i16 {
    let mut num_to_consider = num_to_consider;
    let mut abs_mdct3 = [0i16; MAX_LENGTH as usize];
    let mut c: i32 = -3000; // debug init in the reference

    let mut periodicity_index: i16 = 0;
    let mut score: i16 = -1;

    let s = sub(find_max_norm32(mdct, num_to_consider), 2);

    let mut a = l_shl(l_abs(mdct[0]), s);
    let mut b = l_shl(l_abs(mdct[1]), s);

    let tmp = sub(num_to_consider, 3);
    let mut i: i16 = 1;
    while i < tmp {
        let iu = i as usize;
        c = l_shl(l_abs(mdct[iu + 1]), s);
        abs_mdct3[iu] = round_word(l_add(l_add(a, b), c));

        a = l_shl(l_abs(mdct[iu + 2]), s);
        abs_mdct3[iu + 1] = round_word(l_add(l_add(a, b), c));

        b = l_shl(l_abs(mdct[iu + 3]), s);
        abs_mdct3[iu + 2] = round_word(l_add(l_add(a, b), c));
        i += 3;
    }

    if sub(i, sub(num_to_consider, 1)) < 0 {
        c = l_shl(l_abs(mdct[i as usize + 1]), s);
        abs_mdct3[i as usize] = round_word(l_add(l_add(a, b), c));
    }

    if sub(i, sub(num_to_consider, 2)) < 0 {
        a = l_shl(l_abs(mdct[i as usize + 2]), s);
        // The reference asserts C != -3000 here.
        abs_mdct3[i as usize + 1] = round_word(l_add(l_add(a, b), c));
    }

    let mut abs_total = l_deposit_l(0);
    if let Some(unfiltered_mdct) = unfiltered_mdct {
        for &value in &unfiltered_mdct[..num_to_consider.max(0) as usize] {
            abs_total = l_add(abs_total, l_shr(l_abs(value), 16));
        }
        // balance difference between filtered and unfiltered mdct samples
        abs_total = l_shr(abs_total, sub(4, s));
    } else {
        let tmp = sub(num_to_consider, 1);
        let mut i: i16 = 1;
        while i < tmp {
            abs_total = l_mac0(abs_total, abs_mdct3[i as usize], 1);
            i += 3;
        }
    }

    if ltp_pitch_lag > 0 && sub(ltp_gain, KLTPHMGAINTHR) > 0 {
        let mut bandwidth = 0usize;
        if sub(num_to_consider, 256) >= 0 {
            bandwidth = 1;
        }

        let ltp_pitch_index = sub(
            mult_r(ltp_pitch_lag, 1 << (15 - KLTPHMFRACTIONALRESOLUTION)),
            2,
        ) as usize;

        let tmp32 = l_shl(
            l_deposit_l(sub(num_to_consider, 2)),
            KLTPHMFRACTIONALRESOLUTION,
        );
        let tmp = shl(1, NUMRATIOBITS[bandwidth][ltp_pitch_index]);
        let mut multiplier: i16 = 1;
        while multiplier <= tmp {
            let lag = l_shr(
                l_mult0(
                    ltp_pitch_lag,
                    RATIOS[bandwidth][ltp_pitch_index][(multiplier - 1) as usize],
                ),
                8,
            );

            if l_sub(lag, 4 << KLTPHMFRACTIONALRESOLUTION) >= 0 && l_sub(lag, tmp32) <= 0 {
                let current_score = search_periodicity_index_single(
                    &abs_mdct3,
                    num_to_consider,
                    lag,
                    KLTPHMFRACTIONALRESOLUTION,
                );

                if sub(current_score, score) > 0 {
                    periodicity_index = multiplier | KLTPHMFLAG;
                }
                score = score.max(current_score);
            }
            multiplier += 1;
        }
        periodicity_index |= shl(ltp_pitch_index as i16, 9);
    } else {
        if let Some(unfiltered_mdct) = unfiltered_mdct {
            let _ = unfiltered_mdct;
            let mut max_at: i16 = 1;
            let mut a = l_shr(i32::from(abs_mdct3[1]), 6);

            let mut i: i16 = 4;
            while i < num_to_consider - 1 {
                if l_sub(
                    i32::from(abs_mdct3[i as usize]),
                    i32::from(abs_mdct3[max_at as usize]),
                ) > 0
                {
                    max_at = i;
                }
                a = l_add(a, l_shr(i32::from(abs_mdct3[i as usize]), 6));
                i += 3;
            }

            if l_sub(
                l_shr(i32::from(abs_mdct3[max_at as usize]), 6),
                mpy_32_16_1(a, 22938), /* 0.7 Q15 */
            ) > 0
            {
                num_to_consider = num_to_consider.min(add(max_at, 4));
            }
        }

        search_periodicity_index_range(
            &abs_mdct3,
            num_to_consider,
            0,
            16,
            3,
            get_adj2(0, 6, 3),
            4,
            &mut periodicity_index,
            &mut score,
        );

        search_periodicity_index_range(
            &abs_mdct3,
            num_to_consider,
            16,
            80,
            4,
            get_adj2(16, 8, 4),
            4,
            &mut periodicity_index,
            &mut score,
        );

        search_periodicity_index_range(
            &abs_mdct3,
            num_to_consider,
            80,
            208,
            3,
            get_adj2(80, 12, 3),
            4,
            &mut periodicity_index,
            &mut score,
        );

        if sub(num_to_consider, 128) <= 0 {
            // no long lags for band-limited MDCTs
            search_periodicity_index_range(
                &abs_mdct3,
                num_to_consider,
                208,
                add(88, num_to_consider),
                0,
                get_adj2(224, 188, 0),
                1,
                &mut periodicity_index,
                &mut score,
            );
        } else if sub(target_bits, KSMALLERLAGSTARGETBITSTHRESHOLD) > 0
            && sub(num_to_consider, 256) >= 0
        {
            search_periodicity_index_range(
                &abs_mdct3,
                num_to_consider,
                208,
                224,
                1,
                get_adj2(208, 28, 1),
                1,
                &mut periodicity_index,
                &mut score,
            );
            search_periodicity_index_range(
                &abs_mdct3,
                num_to_consider,
                224,
                256,
                0,
                get_adj2(224, 188, 0),
                1,
                &mut periodicity_index,
                &mut score,
            );
        } else {
            search_periodicity_index_range(
                &abs_mdct3,
                num_to_consider,
                208,
                256,
                1,
                get_adj2(208, 28, 1),
                1,
                &mut periodicity_index,
                &mut score,
            );
        }
    }

    if abs_total > 0 {
        let tmp32 = l_mult0(score, num_to_consider); // -> 16Q15
        let tmp = sub(norm_l(tmp32), 1);
        let tmp2 = norm_l(abs_total);
        let tmp3 = div_s(
            round_word(l_shl(tmp32, tmp)),
            round_word(l_shl(abs_total, tmp2)),
        );
        *relative_score = shr(tmp3, add(sub(tmp, tmp2), 2)); // -> 2Q13
    } else {
        *relative_score = 0;
    }

    periodicity_index
}

/// `PeakFilter`: keep the peaks of the absolute spectrum `x` (`l_frame` lines) in `y`, which
/// must not alias `x`.
fn peak_filter(x: &[i32], y: &mut [i32], l_frame: i16) {
    let flen = shr(l_frame, 4);
    // m = kPeakElevationThreshold / (float)(2*flen + 1), the threshold being 1.0 (Q3: 8)
    let m = shr(div_s(8, add(shl(flen, 1), 1)), 3);

    let mut a = l_deposit_l(0);
    let mut i: i16 = 0;
    while i < flen {
        a = l_add(a, l_shr(x[i as usize], 4));
        i += 1;
    }

    i = 0;
    while i < flen {
        let iu = i as usize;
        y[iu] = 0.max(l_sub(l_shr(x[iu], 4), mpy_32_16_1(a, m)));
        a = l_add(a, l_shr(x[iu + flen as usize], 4));
        i += 1;
    }
    while i < l_frame - flen {
        let iu = i as usize;
        y[iu] = 0.max(l_sub(l_shr(x[iu], 4), mpy_32_16_1(a, m)));
        a = l_sub(a, l_shr(x[iu - flen as usize], 4));
        a = l_add(a, l_shr(x[iu + flen as usize], 4));
        i += 1;
    }
    while i < l_frame {
        let iu = i as usize;
        y[iu] = 0.max(l_sub(l_shr(x[iu], 4), mpy_32_16_1(a, m)));
        a = l_sub(a, l_shr(x[iu - flen as usize], 4));
        i += 1;
    }
}

/// `tcx_hm_get_re`: the relative error of the harmonic model with gain `gain` (Q11) against the
/// absolute spectrum `x`.
fn tcx_hm_get_re(
    x: &[i16],
    gain: i16,
    lag: i32,
    fract_res: i16,
    p: &[i16],
    env: &[i32],
    l_frame: i16,
) -> i32 {
    let n = l_frame.max(0) as usize;
    let mut ne = [0i32; N_MAX_ARI as usize];
    // The reference views the first half of `ne` as `x_ne`; each store lands in a word already
    // consumed, so a separate array behaves the same.
    let mut x_ne = [0i16; N_MAX_ARI as usize];

    // Calculate new envelope with "gain" harmonic gain
    ne[..n].copy_from_slice(&env[..n]);

    tcx_hm_modify_envelope(gain, lag, fract_res, p, &mut ne, l_frame);

    // Normalize
    let s_ne = get_scale_factor32(&ne, l_frame);

    let mut g = l_deposit_l(0);
    for i in 0..n {
        x_ne[i] = mult(x[i], extract_h(l_shl(ne[i], s_ne))); // exp: x_e+15-s_ne
        g = l_mac0(g, x_ne[i], 1); // exp: x_e + 31 - s_ne
    }
    let s = norm_l(g);
    let inv_g = div_s(0x4000, extract_h(l_shl(g, s))); // exp: 1 - (x_e + 31 - s_ne - s)

    // Calculate error
    let s_x_ne = sub(get_scale_factor16(&x_ne, l_frame), 2);
    let mut e = l_deposit_l(0);
    for &value in &x_ne[..n] {
        let mut tmp = shl(value, s_x_ne); // exp: x_e + 15 - s_ne - s_x_ne
        tmp = mult(tmp, tmp); // exp: 2 * (x_e + 15 - s_ne - s_x_ne)
        e = l_mac(e, tmp, tmp); // exp: 4 * (x_e + 15 - s_ne - s_x_ne)
    }

    e = mpy_32_16_1(e, inv_g);
    e = mpy_32_16_1(e, inv_g);
    e = mpy_32_16_1(e, inv_g);
    e = mpy_32_16_1(e, inv_g); // exp: 4 * (s - s_x_ne - 15)

    l_shl(e, shl(sub(sub(s, s_x_ne), 15), 2)) // Q31
}

/// `tcx_hm_quantize_gain`: the harmonic model gain `gain` (Q11) and its index `gain_idx`; zero
/// gain when the periodicity is too low.
fn tcx_hm_quantize_gain(
    x: &[i32],
    env: &[i32],
    lag: i32,
    fract_res: i16,
    p: &[i16],
    l_frame: i16,
    coder_type: i16,
    relative_score: i16,
    gain_idx: &mut i16,
    gain: &mut i16,
) {
    // The reference asserts coder_type is VOICED or GENERIC.
    let mut s = 0usize;
    if sub(coder_type, VOICED) == 0 {
        s = 1;
    }

    *gain = 0;

    // Disable the harmonic model if periodicity is very low
    if sub(relative_score, KLOWPERIODICITYTHR[s]) < 0 {
        return;
    }

    let mut x16 = [0i16; N_MAX_ARI as usize];
    let s_x = get_scale_factor32(x, l_frame);
    for i in 0..l_frame.max(0) as usize {
        x16[i] = extract_h(l_shl(x[i], s_x));
    }

    let mut be = tcx_hm_get_re(&x16, *gain, lag, fract_res, p, env, l_frame);

    if sub(coder_type, GENERIC) == 0 {
        let e = tcx_hm_get_re(&x16, QGAINS[s][0], lag, fract_res, p, env, l_frame);

        let pe: i16 = 17203; // 1.05 Q14

        // pe is Q14
        if l_sub(l_shl(mpy_32_16_1(e, pe), 1), be) < 0 {
            *gain_idx = 0;
            *gain = QGAINS[s][0];
        }
    } else {
        // Iterate over all possible gain values
        for g in 0..(1i16 << KTCXHMNUMGAINBITS) {
            let e = tcx_hm_get_re(&x16, QGAINS[s][g as usize], lag, fract_res, p, env, l_frame);

            // Add bit penalty
            let mut pe: i16 = 16384; // 1.0 Q14
            if *gain == 0 {
                pe = 17203; // 1.05 Q14
            }

            // Minimum selection, pe is Q14
            if l_sub(l_shl(mpy_32_16_1(e, pe), 1), be) < 0 {
                be = l_add(e, 0);
                *gain_idx = g;
                *gain = QGAINS[s][g as usize];
            }
        }
    }
}

/// `tcx_hm_search`: filter the peaks out of `abs_spectrum` and search the periodicity index.
fn tcx_hm_search(
    abs_spectrum: &[i32],
    l_frame: i16,
    target_bits: i16,
    ltp_pitch_lag: i16,
    ltp_gain: i16,
    relative_score: &mut i16,
) -> i16 {
    let mut fspec = [0i32; N_MAX_ARI as usize];

    // Filter out noise and keep the peaks
    peak_filter(abs_spectrum, &mut fspec, l_frame);

    // Get the best lag index
    search_periodicity_index(
        &fspec,
        Some(abs_spectrum),
        l_frame,
        target_bits,
        ltp_pitch_lag,
        ltp_gain,
        relative_score,
    )
}

/// `tcx_hm_analyse`: decide the harmonic model of a frame. Fills `prm_hm` (flag, periodicity
/// index, gain index), modifies `env` when the model is on and returns its side-information
/// bits in `hm_bits_out`.
pub fn tcx_hm_analyse(
    abs_spectrum: &[i32],
    l_frame: i16,
    env: &mut [i32],
    target_bits: i16,
    coder_type: i16,
    prm_hm: &mut [i16],
    ltp_pitch_lag: i16,
    ltp_gain: i16,
    hm_bits_out: &mut i16,
) {
    // Disable HM for non-GENERC, VOICED modes
    if sub(coder_type, VOICED) < 0 {
        *hm_bits_out = 0;
        prm_hm[0] = 0;
        return;
    }

    let mut bw_flag: i16 = 0;
    if sub(l_frame, 256) >= 0 {
        bw_flag = 1;
    }

    // Bit consumption for the HM off case: 1 bit flag
    let mut hm_bits: i16 = 1;
    let mut relative_score: i16 = 0;
    prm_hm[1] = tcx_hm_search(
        abs_spectrum,
        l_frame,
        sub(target_bits, hm_bits),
        ltp_pitch_lag,
        ltp_gain,
        &mut relative_score,
    );

    // Convert the index to lag
    let mut fract_res: i16 = 0;
    let mut lag: i32 = 0;
    unmap_index(
        prm_hm[1],
        bw_flag as i8,
        ltp_pitch_lag,
        i8::from(
            sub(sub(target_bits, hm_bits), KSMALLERLAGSTARGETBITSTHRESHOLD) <= 0 || bw_flag == 0,
        ),
        &mut fract_res,
        &mut lag,
    );

    // Render harmonic model
    let mut p = [0i16; 2 * KTCXHMPARABOLAHALFWIDTH as usize + 1];
    let _ = tcx_hm_render(lag, fract_res, &mut p);

    // Calculate and quantize gain
    let mut gain: i16 = 0;

    let mut gain_idx = prm_hm[2];
    tcx_hm_quantize_gain(
        abs_spectrum,
        env,
        lag,
        fract_res,
        &p,
        l_frame,
        coder_type,
        relative_score,
        &mut gain_idx,
        &mut gain,
    );
    prm_hm[2] = gain_idx;

    // Decision
    if gain > 0 {
        prm_hm[0] = 1; // flag: on

        hm_bits = add(hm_bits, count_index_bits(bw_flag, prm_hm[1]));

        if sub(coder_type, VOICED) == 0 {
            hm_bits = add(hm_bits, KTCXHMNUMGAINBITS);
        }

        tcx_hm_modify_envelope(gain, lag, fract_res, &p, env, l_frame);
    } else {
        prm_hm[0] = 0; // flag: off
        prm_hm[1] = -1; // pitch index
        prm_hm[2] = 0; // gain index
    }

    *hm_bits_out = hm_bits;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_range_search_keeps_the_best_index_of_a_flat_spectrum() {
        // A flat smoothed spectrum scores every lag the same: the first index wins the range and
        // the score becomes that of the lag.
        let abs_mdct3 = [1000i16; 64];
        let (mut index, mut score) = (0i16, -1i16);
        search_periodicity_index_range(
            &abs_mdct3,
            60,
            0,
            16,
            3,
            get_adj2(0, 6, 3),
            4,
            &mut index,
            &mut score,
        );
        assert!(score > 0);
        assert!((0..16).contains(&index));
    }

    #[test]
    fn a_low_coder_type_disables_the_harmonic_model() {
        let mut prm = [9i16; 3];
        let mut bits = -1;
        let mut env = [0i32; 4];
        tcx_hm_analyse(&[0; 4], 4, &mut env, 100, 1, &mut prm, -1, 0, &mut bits);
        assert_eq!((bits, prm[0]), (0, 0));
    }

    #[test]
    fn get_adj2_shifts_then_subtracts() {
        assert_eq!(get_adj2(16, 8, 4), 112);
    }
}
