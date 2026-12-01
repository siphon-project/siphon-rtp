//! The peak-to-average tonality flags and the fine gain of `lib_enc/hq_lr_enc_fx.c`
//! (TS 26.445 §5.3.4.2.2.3 and §5.3.4.2.2.6).
//!
//! `Overflow` / `Carry`: nothing here reads them.

use crate::evs::basop::l_extract_lc;
use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{IND_HQ2_P2A_FLAGS, IND_HQ2_SUBBAND_GAIN, MAX_GQLEVS};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::math_op::pow2;
use crate::evs::com::tools::set16;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{
    abs_s, add, extract_l, l_abs, l_add, l_deposit_h, l_deposit_l, l_mac, l_mult, l_negate, l_shl,
    l_shr, l_sub, norm_l, norm_s, round_word, shl, sub,
};
use crate::itu::oper_32b::l_comp;
use crate::itu::stl2009::div_l;

/// `p2a_threshold_quant_fx`: flag (and write) for each of the last `p2a_bands` bands whether its
/// peak-to-average power ratio (dB, Q11) exceeds `p2a_th`. The bands before them are flagged tonal.
/// Returns the number of flags written.
pub fn p2a_threshold_quant(
    st: &mut EncoderState,
    l_t_audio: &[i32],
    band_start: &[i16],
    band_end: &[i16],
    band_width: &[i16],
    bands: i16,
    p2a_bands: i16,
    p2a_th: i16,
    p2a_flags: &mut [i16],
) -> i16 {
    let exp_safe: i16 = 4; // never happen overflow.

    set16(p2a_flags, 1, bands);

    let mut j: i16 = 0;
    for k in sub(bands, p2a_bands)..bands {
        let ku = k as usize;
        let mut l_a = l_deposit_l(0);
        let mut l_p = l_deposit_l(0);

        let mut l_tmp = l_deposit_l(0);
        for i in band_start[ku]..=band_end[ku] {
            l_tmp |= l_abs(l_t_audio[i as usize]);
        }
        let mut exp_norm = norm_l(l_tmp);
        exp_norm = sub(exp_norm, exp_safe);

        for i in band_start[ku]..=band_end[ku] {
            // Q12+exp_norm-16  -> exp_norm-4
            let temp = round_word(l_shl(l_t_audio[i as usize], exp_norm));
            let l_e = l_mult(temp, temp);

            if l_sub(l_e, l_p) > 0 {
                l_p = l_add(l_e, 0);
            }
            l_a = l_add(l_a, l_e);
        }
        let qa = sub(shl(exp_norm, 1), 7); // (exp_norm-4)*2+1

        if l_a > 0 {
            // a /= band_width[k];
            let mut exp_normn = norm_l(l_a);
            exp_normn = sub(exp_normn, 1);
            let mut exp_normd = norm_s(band_width[ku]);
            let norm_a = div_l(l_shl(l_a, exp_normn), shl(band_width[ku], exp_normd));
            // (Qa+exp_normn)-exp_normd-1
            let qnorm_a = sub(sub(add(qa, exp_normn), exp_normd), 1);

            // p2a = 10.0f * (float) log10 (p / a);
            let mut p2a: i16 = 0;
            if norm_a > 0 {
                exp_normn = norm_l(l_p);
                exp_normn = sub(exp_normn, 1);
                exp_normd = norm_s(norm_a);
                let pa = div_l(l_shl(l_p, exp_normn), shl(norm_a, exp_normd));
                let mut qpa = sub(sub(add(qa, exp_normn), add(qnorm_a, exp_normd)), 1);

                let l_tmp = l_deposit_h(pa);
                qpa = add(qpa, 16);
                let mut exp = norm_l(l_tmp);
                let frac = log2_norm_lc(l_shl(l_tmp, exp));
                exp = sub(30, exp);
                exp = sub(exp, qpa);
                let l_tmp = l_comp(exp, frac);

                // 10/( log(10)/log(2) ) = 3.01029995663981195211  24660(Q13)
                let l_p2a = mpy_32_16_1(l_tmp, 24660); // 16+13-15 -> Q14

                p2a = round_word(l_shl(l_p2a, 13)); // 27 -16  -> 11
            }

            if sub(p2a, p2a_th) <= 0 {
                p2a_flags[ku] = 0;
            }
        } else {
            p2a_flags[ku] = 0;
        }

        push_indice(st, IND_HQ2_P2A_FLAGS, p2a_flags[ku] as u16, 1);
        j = add(j, 1);
    }

    j
}

/// `mdct_spectrum_fine_gain_enc_fx`: for each of the `ngq` bands that got the most energy, pick the
/// gain of the `gqlevs` level table (Q14) nearest to the optimal one (`Exy / Eyy`), write its
/// index (`gqbits`) and apply it to the decoded spectrum `l_y2`.
pub fn mdct_spectrum_fine_gain_enc(
    st: &mut EncoderState,
    l_ybuf: &[i32],
    l_y2: &mut [i32],
    band_start: &[i16],
    band_end: &[i16],
    k_sort: &[i16],
    bands: i16,
    l_qint: i32,
    ngq: i16,
    gqlevs: i16,
    gqbits: i16,
) {
    let mut gain_table = [0i16; MAX_GQLEVS as usize];

    // Fine gain quantization on only the most significant energy bands

    // delta = qint / gqlevs;
    let mut exp_normn = norm_l(l_qint);
    exp_normn = sub(exp_normn, 1);
    let mut exp_normd = norm_s(gqlevs);
    let delta = div_l(l_shl(l_qint, exp_normn), shl(gqlevs, exp_normd));
    let qdelta = add(sub(exp_normn, exp_normd), 28); // 29+exp_normn-(exp_normd)-1;
    let l_delta = l_shl(l_deposit_h(delta), sub(13, qdelta));
    // q = (-qint + delta) / 2.0f;
    let mut l_q = l_shr(l_sub(l_delta, l_qint), 1);

    // The reference's table holds MAX_GQLEVS levels; `gqlevs` is one of the configured 1, 2 or 4... 32.
    for slot in gain_table
        .iter_mut()
        .take(gqlevs.clamp(0, MAX_GQLEVS) as usize)
    {
        // gain_table[i] = (float) pow (2.0f, q * 0.5f);
        let l_temp = l_shr(l_shr(l_q, 1), sub(29, 16));
        let (temp_hi, temp_lo) = l_extract_lc(l_temp);
        let qgt = sub(14, temp_hi);
        *slot = extract_l(pow2(14, temp_lo)); // Qgt

        // q += delta;
        l_q = l_add(l_q, l_delta);
        *slot = shl(*slot, sub(14, qgt)); // Qgt -> Q14
    }

    for k in sub(bands, ngq)..bands {
        let band = k_sort[k as usize] as usize;
        let range = band_start[band]..=band_end[band];
        let exp_safe: i16 = 4; // 4 is too large. but never happen overflow
        let mut l_temp = l_deposit_l(0);
        for i in range.clone() {
            l_temp |= l_abs(l_y2[i as usize]);
            l_temp |= l_abs(l_ybuf[i as usize]);
        }
        let mut exp_norm = norm_l(l_temp);
        exp_norm = sub(exp_norm, exp_safe); // safe_shift

        let mut l_eyy = l_deposit_l(0);
        let mut l_exy = l_deposit_l(0);
        for i in range.clone() {
            // Eyy += y2[i] * y2[i];
            let temp = round_word(l_shl(l_y2[i as usize], exp_norm));
            l_eyy = l_mac(l_eyy, temp, temp);

            // Exy += ybuf[i] * y2[i];
            let temp2 = round_word(l_shl(l_ybuf[i as usize], exp_norm));
            l_exy = l_mac(l_exy, temp2, temp);
        }

        let imin;
        if l_eyy > 0 && l_exy > 0 {
            // gamma = Exy / Eyy;
            exp_normn = norm_l(l_exy);
            exp_normn = sub(exp_normn, 1);
            exp_normd = norm_l(l_eyy);
            let mut gamma = div_l(l_shl(l_exy, exp_normn), round_word(l_shl(l_eyy, exp_normd)));
            let qgamma = add(sub(exp_normn, exp_normd), 15); // exp_normn - (exp_normd-16) - 1;
            gamma = shl(gamma, sub(14, qgamma)); // Qgamma -> Q14

            let mut dmin: i16 = 32767;
            let mut index: i16 = -1;
            for i in 0..gqlevs.clamp(0, MAX_GQLEVS) {
                let d = abs_s(sub(gamma, gain_table[i as usize]));
                if sub(d, dmin) < 0 {
                    dmin = d;
                    index = i;
                }
            }
            imin = index;

            // `index` stays -1 only if every level is 32767 away; the reference then reads
            // `gain_table[-1]`. A level table of 14 bit gains never does.
            gamma = gain_table[index.max(0) as usize]; // Q14

            for i in range {
                let i = i as usize;
                // y2[i] *= gamma;
                // This IF statement for keeping same mantissa evenif y2 is plus or minus
                if l_y2[i] >= 0 {
                    l_y2[i] = l_shl(mpy_32_16_1(l_y2[i], gamma), 1);
                } else {
                    l_y2[i] = l_negate(l_shl(mpy_32_16_1(l_abs(l_y2[i]), gamma), 1));
                }
            }
        } else {
            imin = 0;
        }

        push_indice(st, IND_HQ2_SUBBAND_GAIN, imin as u16, gqbits);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        crate::evs::com::bitstream::reset_indices_enc(&mut st);
        st
    }

    #[test]
    fn a_silent_band_is_not_tonal() {
        let mut st = fresh();
        let audio = [0i32; 16];
        let mut flags = [0i16; 2];
        let written = p2a_threshold_quant(
            &mut st,
            &audio,
            &[0, 8],
            &[7, 15],
            &[8, 8],
            2,
            1,
            0,
            &mut flags,
        );
        assert_eq!(written, 1);
        // the band before the last `p2a_bands` stays flagged, the silent one is cleared
        assert_eq!(flags, [1, 0]);
        assert_eq!(st.nb_bits_tot, 1);
    }

    #[test]
    fn a_single_peak_in_a_band_is_tonal() {
        let mut st = fresh();
        let mut audio = [100i32; 16];
        audio[3] = 20_000;
        let mut flags = [0i16; 1];
        p2a_threshold_quant(&mut st, &audio, &[0], &[15], &[16], 1, 1, 0, &mut flags);
        assert_eq!(flags[0], 1);
    }

    #[test]
    fn a_band_without_energy_gets_gain_index_zero_and_is_unchanged() {
        let mut st = fresh();
        let ybuf = [0i32; 4];
        let mut y2 = [0i32; 4];
        mdct_spectrum_fine_gain_enc(
            &mut st,
            &ybuf,
            &mut y2,
            &[0],
            &[3],
            &[0],
            1,
            1 << 28,
            1,
            4,
            2,
        );
        assert_eq!(y2, [0; 4]);
        assert_eq!(st.nb_bits_tot, 2);
    }

    #[test]
    fn the_nearest_gain_level_scales_the_decoded_band() {
        let mut st = fresh();
        let ybuf = [1000i32, -2000, 3000, -4000];
        let mut y2 = [900i32, -1800, 2700, -3600];
        mdct_spectrum_fine_gain_enc(
            &mut st,
            &ybuf,
            &mut y2,
            &[0],
            &[3],
            &[0],
            1,
            1 << 28,
            1,
            4,
            2,
        );
        // the decoded band is scaled (here up) and keeps its signs
        assert!(y2[0] > 900 && y2[1] < -1800);
    }
}
