//! TS 26.442 `lib_enc/pitch_ol2_fx.c`: the open-loop pitch refinement at 1/4 sample resolution
//! (`pitch_ol2_fx`) and the detection of a stable very short pitch (`StableHighPitchDetect_fx`).
//!
//! `Overflow` and `Carry`: nothing in this file reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::basop::mult_32_16;
use crate::evs::basop::mult_32_32;
use crate::evs::cnst::{
    L_FFT, L_INTERPOL1, L_SUBFR, PIT_MAX, PIT_MIN, PIT_MIN_DOUBLEEXTEND, PIT_UP_SAMP,
};
use crate::evs::com::interpol::interpol_4;
use crate::evs::com::math_op::{dot_product12, isqrt_lc};
use crate::evs::com::pred_lt4::pred_lt4_to;
use crate::evs::com::tools::{dot_product, maximum};
use crate::evs::rom::PITCH_INTER4_1;
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, l_abs, l_add, l_deposit_l, l_mac, l_mult, l_negate, l_shl, l_shr,
    l_sub, mult_r, norm_l, norm_s, round_word, shl, sub,
};
use crate::itu::stl2009::l_mult0;

/// `MAX_DELTA`: half-length of the delta search
const MAX_DELTA: usize = 16;
/// `COR_BUF_LEN`
const COR_BUF_LEN: usize = L_INTERPOL1 as usize * 2 + MAX_DELTA * 2 + 1;

/// `pitch_ol2_fx`: refine the open-loop pitch `pitch_ol` to 1/4 sample resolution in the interval
/// `[pitch_ol - delta, pitch_ol + delta)` (the value `pitch_ol + delta` is not a part of it).
/// `pitch_fr` is the adjusted fractional pitch (Q7) and `voicing_fr` the correlation (Q15) at
/// position `pos` of the weighted speech `wsp[wsp_at ..]` of the frame and look-ahead.
pub fn pitch_ol2(
    pit_min: i16,
    pitch_ol: i16,
    pitch_fr: &mut i16,
    voicing_fr: &mut i16,
    pos: i16,
    wsp: &[i16],
    wsp_at: usize,
    delta: i16,
) {
    let mut wsp_fr = [0i16; L_SUBFR as usize];
    let mut cor = [0i16; COR_BUF_LEN];
    let mut cor_32 = [0i32; COR_BUF_LEN];

    // initialization
    let pit_max = PIT_MAX;
    let mut t0_min = sub(pitch_ol, delta);
    let mut t0_max = add(pitch_ol, sub(delta, 1));
    t0_min = t0_min.max(pit_min);
    let t_min = sub(t0_min, L_INTERPOL1);
    t0_max = t0_max.min(pit_max);
    let t_max = add(t0_max, L_INTERPOL1);

    let pt_wsp = wsp_at + pos as usize;

    let mut t1 = l_deposit_l(0);
    let mut n = 0usize;
    for t in t_min..=t_max {
        let t0 = dot_product(&wsp[pt_wsp..], &wsp[pt_wsp - t as usize..], L_SUBFR);
        cor_32[n] = t0;
        n += 1;
        t1 = t1.max(l_abs(t0));
    }

    let exp3 = norm_l(t1);

    n = 0;
    for _ in t_min..=t_max {
        let t0 = l_shl(cor_32[n], exp3);
        cor[n] = round_word(t0);
        n += 1;
    }

    let mut pt_cor = L_INTERPOL1 as usize;
    let mut cor_max = cor[pt_cor];
    pt_cor += 1;
    let mut t1s = t0_min;
    for t in add(t0_min, 1)..=t0_max {
        if sub(cor[pt_cor], cor_max) > 0 {
            t1s = t;
        }
        cor_max = cor_max.max(cor[pt_cor]);
        pt_cor += 1;
    }

    // Search fractional pitch with 1/4 subsample resolution: search the fractions around t0 and
    // choose the one which maximizes the interpolated normalized correlation.
    let pt_cor_at = (sub(L_INTERPOL1, t0_min)) as isize;
    let at = |t: i16| (pt_cor_at + t as isize) as usize;
    let mut t0s = t1s;
    let step: i16 = 1;
    let mut fraction: i16 = 1;
    if sub(t0s, t0_min) != 0 {
        // Process negative fractions
        t0s = sub(t0s, 1);
        cor_max = interpol_4(&cor, at(t0s), fraction);
        let mut i = add(fraction, step);
        while i <= 3 {
            let temp = interpol_4(&cor, at(t0s), i);
            if sub(temp, cor_max) > 0 {
                fraction = i;
            }
            cor_max = temp.max(cor_max);
            i += step;
        }
    } else {
        // Limit case
        fraction = 0;
        cor_max = interpol_4(&cor, at(t0s), fraction);
    }

    // Process positive fractions
    let mut i = 0;
    while i <= 3 {
        let temp = interpol_4(&cor, at(t1s), i);
        if sub(temp, cor_max) > 0 {
            cor_max = temp;
            fraction = i;
            t0s = t1s;
        }
        i += step;
    }

    *pitch_fr = shl(add(shl(t0s, 2), fraction), 4);

    // Compute the correlation of the refined pitch
    if l_sub(t1, 1) != 0 {
        pred_lt4_to(
            wsp,
            pt_wsp,
            &mut wsp_fr,
            t0s,
            fraction,
            L_SUBFR,
            &PITCH_INTER4_1,
            4,
            PIT_UP_SAMP,
        );

        let r0 = cor_max;
        let mut r1 = l_mult(wsp[pt_wsp], wsp[pt_wsp]);
        let mut r2 = l_mult(wsp_fr[0], wsp_fr[0]);
        for j in 1..L_SUBFR as usize {
            r1 = l_mac(r1, wsp[pt_wsp + j], wsp[pt_wsp + j]);
            r2 = l_mac(r2, wsp_fr[j], wsp_fr[j]);
        }

        // *voicing_fr = cor_max * inv_sqrt(enr_wsp * enr_old) = R0 * inv_sqrt(R1 * R2)
        let mut exp_r0 = norm_s(r0);
        let r0 = shl(r0, exp_r0);
        let mut exp_r1 = norm_l(r1);
        r1 = l_shl(r1, exp_r1);
        let exp_r2 = norm_l(r2);
        r2 = l_shl(r2, exp_r2);

        r1 = l_mult(round_word(r1), round_word(r2));
        let i = norm_l(r1);
        r1 = l_shl(r1, i);

        exp_r1 = add(exp_r1, exp_r2);
        exp_r1 = add(exp_r1, i);
        exp_r1 = sub(62, exp_r1);

        r1 = isqrt_lc(r1, &mut exp_r1);
        r1 = l_mult(r0, round_word(r1));

        exp_r0 = sub(31, exp_r0);
        exp_r0 = sub(add(exp_r0, exp_r1), exp3);
        *voicing_fr = round_word(l_shl(r1, exp_r0)); // Q15
    } else {
        *voicing_fr = 0;
    }
}

/// `StableHighPitchDetect_fx`: detect a stable very short pitch. `pitch[0..3]` is replaced by the
/// short pitch when one is found (`flag_spitch`); the smoothed state is updated. `wsp[wsp_at ..]`
/// is the weighted speech of the current frame (the reference's `wsp`), `espec_db` the log energy
/// spectrum (`lgBin_E_fx`).
#[allow(clippy::too_many_arguments)]
pub fn stable_high_pitch_detect(
    flag_spitch: &mut i16,
    pitch: &mut [i16],
    voicing: &[i16],
    wsp: &[i16],
    wsp_at: usize,
    local_vad: i16,
    voicing_sm: &mut i16,
    voicing0_sm: &mut i16,
    lf_energy_ratio_sm: &mut i16,
    predecision_flag: &mut i16,
    diff_sm: &mut i32,
    energy_sm: &mut i32,
    q_new: i16,
    espec_db: &[i16],
) {
    // voicing = (voicing[0] + voicing[1] + voicing[2]) / 3
    let mut l_tmp = l_mult(voicing[0], 10923);
    l_tmp = l_mac(l_tmp, voicing[1], 10923);
    l_tmp = l_mac(l_tmp, voicing[2], 10923);
    let voicing_m = round_word(l_tmp);

    // *voicing_sm = 0.75 * (*voicing_sm) + 0.25 * voicing
    *voicing_sm = round_word(l_mac(l_mult(*voicing_sm, 24576), voicing_m, 8192));

    // pitch_freq_point = (short)(L_FFT / (mult_fact * T_op[1]) + 0.5)
    let top = pitch[1];
    let mut exp = norm_s(top);
    let mut tmp = div_s(shl(1, sub(14, exp)), top); // Q(29 - exp)
    l_tmp = l_mult0(tmp, L_FFT); // Q(29 - exp)
    let pitch_freq_point = extract_h(l_add(l_shl(l_tmp, sub(exp, 13)), 32768)); // Q0

    let mut diff = l_deposit_l(0);
    let mut sum_energy = l_deposit_l(0);
    for i in 1..2 * pitch_freq_point {
        diff = l_add(
            diff,
            i32::from(sub(
                espec_db[pitch_freq_point as usize],
                espec_db[i as usize],
            )),
        );
        sum_energy = l_add(sum_energy, i32::from(espec_db[i as usize]));
    }
    // sum_energy /= (2 * pitch_freq_point - 1)
    tmp = sub(shl(pitch_freq_point, 1), 1);
    exp = norm_s(tmp);
    let tmp1 = div_s(shl(1, sub(14, exp)), tmp); // Q(29 - exp)
    l_tmp = mult_32_16(sum_energy, tmp1);
    sum_energy = l_shl(l_tmp, sub(exp, 14));

    // *diff_sm = 0.2 * diff + 0.8 * *diff_sm
    *diff_sm = l_add(mult_32_16(diff, 6554), mult_32_16(*diff_sm, 26214));
    // *energy_sm = 0.2 * sum_energy + 0.8 * *energy_sm
    *energy_sm = l_add(mult_32_16(sum_energy, 6554), mult_32_16(*energy_sm, 26214));

    // diff /= sum_energy
    let diff16: i16;
    if sum_energy != 0 {
        exp = norm_l(sum_energy);
        tmp = extract_h(l_shl(sum_energy, exp));
        exp = sub(sub(30, exp), 7);
        if tmp < 0 {
            tmp = abs_s(tmp);
            tmp = div_s(16384, tmp); // Q(15 + exp)
            diff = l_negate(l_shr(mult_32_16(diff, tmp), sub(exp + 7, 31)));
            diff16 = round_word(diff);
        } else {
            tmp = div_s(16384, tmp); // Q(15 + exp)
            diff = l_shr(mult_32_16(diff, tmp), sub(exp + 7, 31));
            diff16 = round_word(diff);
        }
    } else {
        diff16 = round_word(l_shl(diff, 25));
    }

    if l_sub(*diff_sm, -1280) < 0 && l_sub(*energy_sm, 4928) < 0 && sub(diff16, -26214) < 0 {
        *predecision_flag = 1;
    }
    if l_sub(*diff_sm, 1280) > 0 && l_sub(*energy_sm, 10624) > 0 && sub(diff16, 16384) > 0 {
        *predecision_flag = 0;
    }

    // short pitch possibility pre-decision
    let mut energy0_16 = 0;
    let mut energy1_16 = 0;
    maximum(espec_db, 7, &mut energy0_16);
    maximum(&espec_db[8..], 7, &mut energy1_16);
    let mut ratio = sub(energy1_16, energy0_16).max(0); // Q7

    // ratio *= max(voicing, 0)
    tmp = voicing_m.max(0);
    ratio = mult_r(ratio, tmp); // Q7

    // *LF_EnergyRatio_sm = (15 * (*LF_EnergyRatio_sm) + ratio) / 16
    l_tmp = l_mult(ratio, 2048);
    l_tmp = l_mac(l_tmp, *lf_energy_ratio_sm, 30720);
    *lf_energy_ratio_sm = round_word(l_tmp);

    if sub(*lf_energy_ratio_sm, 4480) > 0 || sub(ratio, 6400) > 0 {
        *predecision_flag = 1;
    }
    if sub(*lf_energy_ratio_sm, 2048) < 0 {
        *predecision_flag = 0;
    }

    // short pitch candidate detection
    let mut tp = pitch[1];
    let mut cor_max = 0;
    let pt_wsp = wsp_at + 3 * L_SUBFR as usize;
    let pit_min = PIT_MIN_DOUBLEEXTEND;
    let pit_min_up = PIT_MIN;
    for t in pit_min..=pit_min_up {
        let energy1 = dot_product(&wsp[pt_wsp..], &wsp[pt_wsp - t as usize..], L_SUBFR);
        if l_sub(energy1, cor_max) > 0 || sub(t, pit_min) == 0 {
            cor_max = l_add(energy1, 0);
            tp = t;
        }
    }

    let mut exp1 = 0;
    let energy0 = dot_product12(&wsp[pt_wsp..], &wsp[pt_wsp..], L_SUBFR, &mut exp1);
    exp1 = sub(exp1, shl(q_new, 1));
    let mut exp2 = 0;
    let energy1 = dot_product12(
        &wsp[pt_wsp - tp as usize..],
        &wsp[pt_wsp - tp as usize..],
        L_SUBFR,
        &mut exp2,
    );
    exp2 = sub(exp2, shl(q_new, 1));

    // cor_max *= inv_sqrt(energy0 * energy1)
    let l_tmp = mult_32_32(energy0, energy1);
    exp = norm_l(l_tmp);
    let mut l_tmp1 = l_shl(l_tmp, exp);
    exp = 31 - exp - (31 - exp1 - exp2);
    l_tmp1 = isqrt_lc(l_tmp1, &mut exp); // Q(31 - exp)
    cor_max = mult_32_32(cor_max, l_tmp1);
    exp = 31 - (shl(q_new, 1) + 1) - (31 - exp) + 31;
    let cor_max16 = round_word(l_shl(cor_max, exp)); // Q15

    // *voicing0_sm = 0.75 * *voicing0_sm + 0.25 * cor_max16
    *voicing0_sm = round_word(l_mac(l_mult(24576, *voicing0_sm), 8192, cor_max16));

    // final short pitch detection
    *flag_spitch = 0;
    if sub(local_vad, 1) == 0
        && sub(*predecision_flag, 1) == 0
        && sub(*voicing0_sm, 16384) > 0
        && sub(*voicing0_sm, mult_r(*voicing_sm, 21299)) > 0
    {
        *flag_spitch = 1;
        pitch[0] = tp;
        pitch[1] = tp;
        pitch[2] = tp;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A zero-mean periodic signal (two harmonics) of the given period in samples.
    fn tone(len: usize, period: usize) -> Vec<i16> {
        (0..len)
            .map(|n| {
                let phase = 2.0 * std::f64::consts::PI * n as f64 / period as f64;
                (600.0 * phase.sin() + 300.0 * (2.0 * phase).sin()) as i16
            })
            .collect()
    }

    #[test]
    fn a_periodic_signal_refines_the_pitch_to_its_period() {
        let wsp = tone(640, 32);
        let mut pitch_fr = 0;
        let mut voicing_fr = 0;
        // the 64 sample window holds two whole periods, so the shifted windows have equal energy
        pitch_ol2(
            PIT_MIN_DOUBLEEXTEND,
            32,
            &mut pitch_fr,
            &mut voicing_fr,
            0,
            &wsp,
            320,
            7,
        );
        // Q6 (1/4 sample resolution): 32 samples = 32 << 6
        assert_eq!(pitch_fr, 32 << 6);
        assert!(voicing_fr > 30000, "{voicing_fr}");
    }

    #[test]
    fn a_silent_signal_has_no_voicing() {
        let wsp = vec![0i16; 640];
        let mut pitch_fr = 0;
        let mut voicing_fr = 123;
        pitch_ol2(
            PIT_MIN_DOUBLEEXTEND,
            80,
            &mut pitch_fr,
            &mut voicing_fr,
            0,
            &wsp,
            320,
            7,
        );
        assert_eq!(voicing_fr, 0);
    }

    #[test]
    fn a_silent_frame_is_not_a_stable_short_pitch() {
        let wsp = vec![0i16; 640];
        let espec = [0i16; 128];
        let mut pitch = [40i16; 3];
        let (mut flag, mut vsm, mut v0sm, mut lf, mut pre) = (1, 0, 0, 0, 0);
        let (mut diff_sm, mut energy_sm) = (0, 0);
        stable_high_pitch_detect(
            &mut flag,
            &mut pitch,
            &[0; 3],
            &wsp,
            320,
            1,
            &mut vsm,
            &mut v0sm,
            &mut lf,
            &mut pre,
            &mut diff_sm,
            &mut energy_sm,
            0,
            &espec,
        );
        assert_eq!(flag, 0);
        assert_eq!(pitch, [40; 3]);
    }
}
