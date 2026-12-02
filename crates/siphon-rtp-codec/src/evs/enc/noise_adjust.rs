//! TS 26.442 `lib_enc/noise_adjust_fx.c`: the noise attenuation index of an HQ frame
//! (TS 26.445 §5.3.4.2.6.2).
//!
//! `Overflow` / `Carry`: nothing here reads them.

use crate::itu::basic_ops::{add, div_s, mult, norm_s, sub};

/// `noise_adjust_fx`: the index (0 to 3) of the attenuation of the noise filling, from the mean
/// level of the bins that got no bits in the bands `0..=core_sfm`. `coeffs_norm` is Q`qx`.
pub fn noise_adjust(
    coeffs_norm: &[i16],
    qx: i16,
    bitalloc: &[i16],
    sfm_start: &[i16],
    sfm_end: &[i16],
    core_sfm: i16,
) -> i16 {
    let mut e: i16 = 0;
    let mut num_coeffs: i16 = 0;

    for sfm in 0..=core_sfm.max(-1) {
        let band = sfm as usize;
        if bitalloc[band] == 0 {
            for bin in sfm_start[band]..sfm_end[band] {
                let bin = bin as usize;
                if coeffs_norm[bin] == 0 {
                    e = sub(e, 1);
                } else {
                    e = add(e, sub(15 + 8, add(qx, norm_s(coeffs_norm[bin]))));
                }
                num_coeffs = add(num_coeffs, 1);
            }
        }
    }

    if num_coeffs != 0 {
        let inv_num_coeffs = div_s(1, num_coeffs); // Q15
        e = mult(e, inv_num_coeffs); // Q0 (0+15-15)
    } else {
        e = 0;
    }

    let diff = sub(7, e);
    diff.clamp(0, 3)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bands_with_bits_do_not_count_and_an_empty_frame_gives_the_maximum() {
        // no unallocated bin: e = 0, diff = 7, limited to 3
        assert_eq!(noise_adjust(&[5, 5], 12, &[3], &[0], &[2], 0), 3);
    }

    #[test]
    fn zero_bins_lower_the_level_and_raise_the_attenuation_index() {
        // four zero bins: e = -4, mean -1 (mult rounds toward minus infinity) -> diff 8 -> 3
        assert_eq!(noise_adjust(&[0; 4], 12, &[0], &[0], &[4], 0), 3);
    }

    #[test]
    fn loud_unallocated_bins_give_a_low_index() {
        // norm_s(0x4000) = 0: e = 15 + 8 - 12 = 11 per bin, mean 11, diff -4 -> 0
        assert_eq!(noise_adjust(&[0x4000; 4], 12, &[0], &[0], &[4], 0), 0);
    }

    #[test]
    fn only_the_bands_up_to_core_sfm_are_looked_at() {
        let bitalloc = [0, 0];
        let starts = [0, 2];
        let ends = [2, 4];
        let coefs = [0x4000, 0x4000, 0, 0];
        assert_eq!(noise_adjust(&coefs, 12, &bitalloc, &starts, &ends, 0), 0);
        assert_eq!(noise_adjust(&coefs, 12, &bitalloc, &starts, &ends, 1), 2);
    }
}
