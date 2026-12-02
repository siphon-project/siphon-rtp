//! TS 26.442 `lib_enc/normalizecoefs_fx.c`: normalisation of the MDCT coefficients of the HQ core
//! with their quantised norms (TS 26.445 §5.3.4.2.2.5).
//!
//! `Overflow` / `Carry`: nothing here reads them.

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::INV2POWHALF;
use crate::itu::basic_ops::{l_shl, round_word, shr, sub};

/// `normalizecoefs_fx`: divide the coefficients `coefs` (Q12) of the `num_bands` bands
/// `band_start..band_end` by the quantised norm `ynrm`: the odd half step is a multiplication by
/// `INV2POWHALF` (which also **replaces** `coefs` in place), the whole steps a shift. The result is
/// written to `coefs_norm` (Q12); a strong peak in a high band saturates, which is desired.
pub fn normalizecoefs(
    coefs: &mut [i32],
    ynrm: &[i16],
    num_bands: i16,
    band_start: &[i16],
    band_end: &[i16],
    coefs_norm: &mut [i16],
) {
    // The reference walks `coefs` and `coefs_norm` with pointers that advance over the bands in
    // order, so the bands are taken as contiguous from `band_start[0]`'s position in the walk.
    let mut at = 0usize;
    for band in 0..num_bands.max(0) as usize {
        let r = ynrm[band] & 1;
        let v = shr(ynrm[band], 1);
        let k = sub(sub(17, r), v);

        let subvec_start = band_start[band];
        let subvec_end = band_end[band];
        let num_coefs = sub(subvec_end, subvec_start);

        for _ in 0..num_coefs.max(0) {
            if r != 0 {
                coefs[at] = mpy_32_16_1(coefs[at], INV2POWHALF);
            }
            // May saturate for strong peaks in a high band, in which case saturation is desirable
            coefs_norm[at] = round_word(l_shl(coefs[at], sub(16, k))); // Q12
            at += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_even_norm_index_is_a_plain_shift() {
        // ynrm 8: v = 4, k = 13, shift 3: 0x1000 << 3 = 0x8000 -> rounds to 0
        let mut coefs = [0x100i32, -0x100];
        let mut out = [0i16; 2];
        normalizecoefs(&mut coefs, &[8], 1, &[0], &[2], &mut out);
        assert_eq!(out, [(0x100i32 << 3 >> 16) as i16, 0]);
        assert_eq!(coefs, [0x100, -0x100]);
    }

    #[test]
    fn an_odd_norm_index_scales_the_coefficients_by_the_half_step() {
        let mut coefs = [1 << 20, 1 << 20];
        let mut out = [0i16; 2];
        normalizecoefs(&mut coefs, &[9], 1, &[0], &[2], &mut out);
        assert_eq!(coefs[0], mpy_32_16_1(1 << 20, INV2POWHALF));
        assert_eq!(coefs[0], coefs[1]);
    }

    #[test]
    fn a_strong_peak_saturates() {
        // ynrm 36: a shift of 17 bits up
        let mut coefs = [i32::MAX];
        let mut out = [0i16; 1];
        normalizecoefs(&mut coefs, &[36], 1, &[0], &[1], &mut out);
        assert_eq!(out[0], i16::MAX);
    }

    #[test]
    fn the_bands_follow_one_another_in_the_output() {
        let mut coefs = [0x4000_0000i32, 0, 0x4000_0000, 0];
        let mut out = [0i16; 4];
        normalizecoefs(&mut coefs, &[34, 34], 2, &[0, 2], &[2, 4], &mut out);
        assert_eq!(out[0], out[2]);
        assert_eq!(out[1], 0);
    }
}
