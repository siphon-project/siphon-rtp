//! TS 26.442 `lib_enc/hq_classifier_enc_fx.c`: [`peak_avrg_ratio`], the peak-to-average
//! classification of the high band of an HQ frame as harmonic or normal (TS 26.445 §5.3.4.2.2.1).
//! The remaining functions of the file (`hq_classifier_enc_fx`, `hvq_classifier_fx`) are executed
//! by other rates and are not ported with this one.
//!
//! `Overflow` / `Carry`: nothing here reads them.

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{HQ_24K40, HQ_HARMONIC, HQ_NORMAL, L_FRAME32K};
use crate::itu::basic_ops::{add, l_abs, l_add, l_deposit_l, l_shl, l_shr, l_sub, sub};

/// `peak_avrg_ratio_fx`: classify `input_hi` (coefficients `96..length`, Q`q_coeff`) as
/// [`HQ_HARMONIC`] or [`HQ_NORMAL`] from the peak to mean ratio of fourteen 32 coefficient
/// groups, with the hangover counters `mode_count` (harmonic) and `mode_count1` (normal).
/// `length` must reach 544, the end of the last group (the reference reads uninitialised memory
/// below that; here it reads 0).
pub fn peak_avrg_ratio(
    total_brate: i32,
    input_hi: &[i32],
    length: i16,
    mode_count: &mut i16,
    mode_count1: &mut i16,
    q_coeff: i16,
) -> i16 {
    let mut input_abs = [0i32; L_FRAME32K as usize];

    for i in 96..length.max(0) as usize {
        input_abs[i] = l_abs(input_hi[i]);
    }

    let mut hqswb_clas = HQ_NORMAL;
    let peak_th = l_shl(10, sub(q_coeff, 5)); // 5 is safe shift

    let mut k: i16 = 0;
    let mut k1: i16 = 0;
    let mut q = 96usize; // q used for indexing

    for i in 3..17i16 {
        let mut peak = l_deposit_l(0);
        let mut mean = l_deposit_l(1);

        for _ in 0..32 {
            input_abs[q] = l_shr(input_abs[q], 5); // Q_coeff-5
            mean = l_add(mean, input_abs[q]); // Q_coeff-5
            if l_sub(input_abs[q], peak) > 0 {
                peak = input_abs[q]; // Q_coeff-5
            }
            q += 1;
        }

        if sub(i, 8) < 0 {
            if l_sub(peak, mult_32_16(mean, 4608)) > 0 {
                // Q15 0.140625
                k = add(k, 1);
            }
        } else if l_sub(peak, mult_32_16(mean, 3686)) > 0 // Q15 0.1125
            && l_sub(peak, peak_th) > 0
        {
            // Q27 10
            k1 = add(k1, 1);
        }
    }

    if sub(add(k, k1), 10) >= 0 && sub(k1, 5) > 0 {
        if sub(*mode_count, 8) < 0 {
            *mode_count = add(*mode_count, 1);
        }
        if *mode_count1 > 0 {
            *mode_count1 = sub(*mode_count1, 1);
        }
    } else {
        if sub(*mode_count1, 8) < 0 {
            *mode_count1 = add(*mode_count1, 1);
        }
        if *mode_count > 0 {
            *mode_count = sub(*mode_count, 1);
        }
    }

    if (sub(add(k, k1), 5) >= 0 && sub(k1, 2) > 0 && l_sub(total_brate, i32::from(HQ_24K40)) == 0)
        || (((sub(add(k, k1), 10) >= 0 && sub(k1, 5) > 0) || sub(*mode_count, 5) >= 0)
            && sub(*mode_count1, 5) < 0)
    {
        hqswb_clas = HQ_HARMONIC;
    }

    hqswb_clas
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spectrum(peaky: bool) -> [i32; 640] {
        let mut spectrum = [1000i32; 640];
        if peaky {
            for group in 0..14 {
                spectrum[96 + group * 32 + 5] = 4_000_000;
            }
        }
        spectrum
    }

    #[test]
    fn a_flat_spectrum_is_normal_and_counts_up_the_normal_hangover() {
        let (mut count, mut count1) = (3i16, 0i16);
        let class = peak_avrg_ratio(13200, &spectrum(false), 544, &mut count, &mut count1, 12);
        assert_eq!(class, HQ_NORMAL);
        assert_eq!((count, count1), (2, 1));
    }

    #[test]
    fn a_peaky_spectrum_is_harmonic_and_counts_up_the_harmonic_hangover() {
        let (mut count, mut count1) = (0i16, 2i16);
        let class = peak_avrg_ratio(13200, &spectrum(true), 544, &mut count, &mut count1, 12);
        assert_eq!(class, HQ_HARMONIC);
        assert_eq!((count, count1), (1, 1));
    }

    #[test]
    fn the_counters_saturate_at_eight() {
        let (mut count, mut count1) = (8i16, 0i16);
        let _ = peak_avrg_ratio(13200, &spectrum(true), 544, &mut count, &mut count1, 12);
        assert_eq!(count, 8);
        let (mut count, mut count1) = (0i16, 8i16);
        let _ = peak_avrg_ratio(13200, &spectrum(false), 544, &mut count, &mut count1, 12);
        assert_eq!(count1, 8);
    }

    #[test]
    fn the_hangover_alone_selects_harmonic() {
        let (mut count, mut count1) = (6i16, 0i16);
        let class = peak_avrg_ratio(13200, &spectrum(false), 544, &mut count, &mut count1, 12);
        assert_eq!(class, HQ_HARMONIC);
        assert_eq!((count, count1), (5, 1));
    }
}
