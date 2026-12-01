//! TS 26.442 `lib_enc/multi_harm_fx.c`: multi-harmonic analysis of the log-energy spectrum, whose
//! decision serves the unvoiced classifier and the VAD.

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{ACELP_16K40, ACELP_9K60, L_FFT, M_ALPHA_FX, NB, ONE_MINUS_M_ALPHA};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, extract_l, l_add, l_deposit_l, l_mac, l_mult, l_shl, l_sub, mult,
    mult_r, norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::stl2009::{l_mac0, l_msu0, mac_r};

/// `THR_CORR_FX`: `56 << 15`, starting threshold of the multi-harmonic correlation (Q15).
const THR_CORR_FX: i32 = 56 << 15;
/// `THR_CORR_MAX_FX`: 60 in Q9, upper threshold of the multi-harmonic correlation.
const THR_CORR_MAX_FX: i16 = 30720;
/// `THR_CORR_MIN_FX`: 49 in Q9, lower threshold of the multi-harmonic correlation.
const THR_CORR_MIN_FX: i16 = 25088;
/// `THR_CORR_STEP_FX`: 0.2 in Q9, step of the threshold.
const THR_CORR_STEP_FX: i16 = 102;

/// Length of the spectrum in bins, `L_FFT / 2`.
const HALF_FFT: usize = L_FFT as usize / 2;

/// `multi_harm_fx`: frame multi-harmonicity (1 harmonic, 0 not) from the log-energy spectrum
/// `bin_e` (Q7, at least 128 bins, 76 of them used for NB input).
///
/// `old_s` is the previous spectrum with the floor subtracted (Q7), `cor_map_lt` the long-term
/// correlation map (Q15), `multi_harm_limit` the adaptive threshold (Q9), `cor_strong_limit` the
/// high-frequency correlation indicator, `st_mean_avr_dyn` and `st_last_sw_dyn` the long-term
/// average and the last switch dynamic (Q7). `cor_map_sum` (Q8) and `sp_floor` (noise floor, Q7)
/// are outputs.
pub fn multi_harm(
    bin_e: &[i16],
    old_s: &mut [i16],
    cor_map_lt: &mut [i16],
    multi_harm_limit: &mut i16,
    total_brate: i32,
    bwidth: i16,
    cor_strong_limit: &mut i16,
    st_mean_avr_dyn: &mut i16,
    st_last_sw_dyn: &mut i16,
    cor_map_sum: &mut i16,
    sp_floor: &mut i16,
) -> i16 {
    // Initialization: length of the useful part of the spectrum (up to 6.4kHz)
    let mut l: usize = HALF_FFT;
    if sub(bwidth, NB) == 0 {
        // length of the useful part of the spectrum (up to 3.6kHz)
        l = 76;
    }

    let mut s = [0i16; HALF_FFT];
    s[..l].copy_from_slice(&bin_e[..l]);

    // searching of spectral maxima and minima
    // The spectrum has at most one minimum per two bins, so 65 slots cannot overflow.
    let mut ind_mins = [0i16; HALF_FFT / 2 + 2];
    let mut count = 0usize;

    // index of the first minimum
    if sub(bin_e[0], bin_e[1]) < 0 {
        ind_mins[count] = 0;
        count += 1;
    }

    for i in 1..l - 1 {
        // minimum found
        if sub(bin_e[i], bin_e[i - 1]) < 0 && sub(bin_e[i], bin_e[i + 1]) < 0 {
            ind_mins[count] = i as i16;
            count += 1;
        }
    }

    // index of the last minimum
    if sub(bin_e[l - 1], bin_e[l - 2]) < 0 {
        ind_mins[count] = (l - 1) as i16;
        count += 1;
    }

    // total number of minimas found
    let n_mins = count as i16 - 1;

    // calculation of the spectral floor, subtraction of the spectral floor
    s[..l].fill(0);

    if n_mins > 0 {
        let n = n_mins as usize;
        let mut l_acc = 0;
        for &index in &ind_mins[..n] {
            l_acc = l_mac0(l_acc, bin_e[index as usize], 1);
        }
        *sp_floor = extract_l(mult_32_16(l_acc, div_s(1, n_mins)));

        s[..ind_mins[0] as usize].fill(0);
        let last = ind_mins[n] as usize;
        s[last..HALF_FFT].fill(0); // set16_fx(&S[ind_mins[N_mins]], 0, shr(L_FFT,1) - ind_mins[N_mins])

        let mut pt_mins = 0usize;
        let mut flor: i16 = 0;
        let mut step: i16 = 0;

        for i in ind_mins[0]..ind_mins[n] {
            // we are at the end of the next minimum
            if sub(i, ind_mins[pt_mins]) == 0 {
                pt_mins += 1;
                flor = bin_e[i as usize]; // Q7
                                          // calculate the new step
                                          // step = (Bin_E[*pt_mins] - Bin_E[i]) / (*pt_mins-i);
                let mut tmp16 = sub(ind_mins[pt_mins], i);
                let mut tmp_db = sub(bin_e[ind_mins[pt_mins] as usize], bin_e[i as usize]);
                let sign_fx = shr(tmp_db, 15); // 0 if positive else -1
                let exp_db = sub(norm_s(tmp_db), 1);
                tmp_db = abs_s(shl(tmp_db, exp_db));
                let exp_ind = norm_s(tmp16);
                tmp16 = shl(tmp16, exp_ind);
                tmp16 = div_s(tmp_db, tmp16);
                tmp16 = sub(tmp16 ^ sign_fx, sign_fx);
                step = shr(tmp16, add(sub(exp_db, exp_ind), 15)); // Q7
            }

            // subtract the floor
            s[i as usize] = sub(bin_e[i as usize], flor).max(0);

            // update the floor
            flor = add(flor, step); // Q7
        }
    }

    // Calculate the maximum dynamic per band
    // since we are processing 40 bins we will use 1/40 in Q15 to find the mean
    // mean_dyn = mean(&S[L-40], 40);
    let mut l_acc = 0;
    for &value in &s[l - 40..l] {
        l_acc = l_mac(l_acc, value, 819);
    }
    let mut mean_dyn = round_word(l_acc); // Q7

    // mean_dyn = 0.6f * *st_mean_avr_dyn + 0.4f * mean_dyn;
    l_acc = l_mult(13107 /* 0.4f */, mean_dyn); // Q23
    l_acc = l_mac(l_acc, 19661 /* 0.6f */, *st_mean_avr_dyn); // Q23
    mean_dyn = round_word(l_acc); // Q7

    if sub(mean_dyn, 1229 /* 9.6f */) < 0 && *cor_strong_limit != 0 {
        *cor_strong_limit = 0;
        *st_last_sw_dyn = mean_dyn;
    } else if sub(sub(mean_dyn, *st_last_sw_dyn), 576 /* 4.5f */) > 0 {
        *cor_strong_limit = 1;
    }
    if l_sub(total_brate, i32::from(ACELP_9K60)) < 0
        || l_sub(total_brate, i32::from(ACELP_16K40)) > 0
    {
        *cor_strong_limit = 1;
    }

    *st_mean_avr_dyn = mean_dyn;

    // calculation of the correlation map
    let mut cor_map = [0i16; HALF_FFT];
    if n_mins > 0 {
        let n = n_mins as usize;
        let mut lcorx2 = 0;
        let mut lcorxy = 0;
        let stemp = ind_mins[0];
        let mut lcory2 = l_mult(old_s[stemp as usize], old_s[stemp as usize]);
        let mut k = 1usize;

        for i in add(stemp, 1)..=ind_mins[n] {
            if sub(i, ind_mins[k]) == 0 {
                // include the last peak point (new minimum) to the corr. sum
                lcory2 = l_mac(lcory2, old_s[i as usize], old_s[i as usize]);

                // calculation of the norm. peak correlation
                let cor = if lcorx2 != 0 && lcory2 != 0 {
                    // corxy * corxy
                    let mut tmp16 = sub(norm_l(lcorxy), 1);
                    let mut corxy = extract_h(l_shl(lcorxy, tmp16));
                    corxy = mult_r(corxy, corxy);
                    // (corx2 * cory2)
                    let mut expx2 = norm_l(lcorx2);
                    let expy2 = norm_l(lcory2);
                    let mut corx2 = extract_h(l_shl(lcorx2, expx2));
                    let cory2 = extract_h(l_shl(lcory2, expy2));
                    corx2 = mult_r(corx2, cory2);
                    expx2 = add(expy2, expx2);
                    // Validate num < den
                    let mut c = sub(corx2, corxy);
                    c = shr(c, 15);
                    // Add 1 to tmp16 & shr by 2 if corxy > corx2
                    tmp16 = sub(tmp16, c);
                    corxy = shl(corxy, c);
                    corxy = shl(corxy, c);
                    // cor = corxy * corxy / (corx2 * cory2)
                    corxy = div_s(corxy, corx2);
                    shr(corxy, sub(shl(tmp16, 1), expx2)) // Q15
                } else {
                    0
                };

                // save the norm. peak correlation in the correlation map
                for j in ind_mins[k - 1]..ind_mins[k] {
                    let j = j as usize;
                    old_s[j] = s[j];
                    s[j] = shr(cor, 8);
                    cor_map[j] = cor;
                }

                lcorx2 = 0;
                lcory2 = 0;
                lcorxy = 0;

                k += 1;
            }

            let i = i as usize;
            lcorx2 = l_mac(lcorx2, s[i], s[i]);
            lcory2 = l_mac(lcory2, old_s[i], old_s[i]);
            lcorxy = l_mac(lcorxy, s[i], old_s[i]);
        }

        let first = ind_mins[0] as usize;
        let last = ind_mins[n] as usize;
        old_s[..first].copy_from_slice(&s[..first]);
        old_s[last..l].copy_from_slice(&s[last..l]);
    } else {
        *sp_floor = bin_e[0];
    }
    *sp_floor = mult(*sp_floor, 14231); // Convert to log10()

    // updating of the long-term correlation map, summation of the long-term correlation map
    let mut lcor_map_lt_sum = 0;
    let mut tmp2: i16 = 0;
    let mut cor_strong: i16 = 0;
    for i in 0..l {
        // tmp2 += S[i];
        tmp2 = add(tmp2, shl(s[i], 1)); // tmp2 in Q8; max value is 128)

        // *pt1 = M_ALPHA_FX * *pt1 + (1-M_ALPHA_FX) * *pt2++
        cor_map_lt[i] = mac_r(
            l_mult(ONE_MINUS_M_ALPHA, cor_map[i]),
            M_ALPHA_FX,
            cor_map_lt[i],
        );

        // cor_map_LT_sum += *pt1
        lcor_map_lt_sum = l_add(lcor_map_lt_sum, l_deposit_l(cor_map_lt[i])); // cor_map_LT_sum in Q15; max value is 128)

        if sub(cor_map_lt[i], 31130 /* 0.95f */) > 0 {
            cor_strong = 1;
        }
    }

    if sub(bwidth, NB) == 0 {
        // cor_map_LT_sum *= 1.53f;
        // tmp2 *= 1.53f;
        lcor_map_lt_sum = l_shl(mult_32_16(lcor_map_lt_sum, 25068), 1);
        tmp2 = round_word(l_mac(l_mult(tmp2, 32767), tmp2, 17367));
    }
    *cor_map_sum = tmp2;

    // final decision about multi-harmonicity
    let mut harm = 0;
    if l_msu0(lcor_map_lt_sum, *multi_harm_limit, 64) > 0 || cor_strong != 0 {
        harm = 1;
    }

    // updating of the decision threshold
    let mut stemp = add(*multi_harm_limit, THR_CORR_STEP_FX);
    if l_sub(lcor_map_lt_sum, THR_CORR_FX) > 0 {
        // Q15
        // *multi_harm_limit -= THR_CORR_STEP_FX
        stemp = sub(*multi_harm_limit, THR_CORR_STEP_FX);
    }

    stemp = stemp.min(THR_CORR_MAX_FX);
    *multi_harm_limit = stemp.max(THR_CORR_MIN_FX);

    if n_mins <= 0 {
        old_s[..l].fill(0);
    }

    harm
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flat_spectrum_has_no_harmonics_and_loosens_the_threshold() {
        let bin_e = [1000i16; 128];
        let (mut old_s, mut cor_map_lt) = ([5i16; 128], [0i16; 128]);
        let (mut limit, mut strong, mut mean_dyn, mut last_sw) = (28000, 0, 0, 0);
        let (mut cor_map_sum, mut sp_floor) = (0, 0);
        let harm = multi_harm(
            &bin_e,
            &mut old_s,
            &mut cor_map_lt,
            &mut limit,
            13200,
            1,
            &mut strong,
            &mut mean_dyn,
            &mut last_sw,
            &mut cor_map_sum,
            &mut sp_floor,
        );
        assert_eq!(harm, 0);
        assert_eq!(limit, 28000 + THR_CORR_STEP_FX);
        assert_eq!(sp_floor, mult(1000, 14231)); // the log10 conversion of the lone spectral value
        assert!(old_s.iter().all(|&v| v == 0)); // no minima: the memory is cleared
        assert_eq!(cor_map_sum, 0);
    }

    #[test]
    fn a_comb_spectrum_has_minima_and_a_floor_below_its_peaks() {
        // a triangular wave of period 8 bins: strict minima every eighth bin
        let mut bin_e = [0i16; 128];
        for (i, value) in bin_e.iter_mut().enumerate() {
            *value = 1000 + 500 * (4 - ((i % 8) as i16 - 4).abs());
        }
        let (mut old_s, mut cor_map_lt) = ([0i16; 128], [0i16; 128]);
        let (mut limit, mut strong, mut mean_dyn, mut last_sw) = (28000, 0, 0, 0);
        let (mut cor_map_sum, mut sp_floor) = (0, 0);
        for _ in 0..3 {
            multi_harm(
                &bin_e,
                &mut old_s,
                &mut cor_map_lt,
                &mut limit,
                13200,
                1,
                &mut strong,
                &mut mean_dyn,
                &mut last_sw,
                &mut cor_map_sum,
                &mut sp_floor,
            );
        }
        assert!(cor_map_sum > 0);
        assert!(
            old_s.iter().any(|&v| v > 0),
            "the peaks are kept as the previous spectrum"
        );
        assert!(sp_floor > 0);
    }
}
