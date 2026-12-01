//! TS 26.442 `lib_enc/cor_shif_fx.c`: noise dependent voicing correction.

use crate::evs::basop::l_extract_lc;
use crate::evs::com::math_op::pow2;
use crate::itu::basic_ops::{add, extract_l, l_mult, l_shl, l_shr, l_sub, round_word, sub};
use crate::itu::oper_32b::mpy_32_16;

/// `correlation_shift_fx`: normalised correlation correction dependent on the estimated noise
/// (`totalNoise`, Q8). Basically active only if noise suppression is deactivated: for the default
/// NS = 14 dB and up to 10 dB SNR it can be assumed about 0. Returns the correction in Q15.
#[must_use]
pub fn correlation_shift(total_noise: i16) -> i16 {
    let mut corr_shift: i16 = 0;

    if sub(total_noise, 7215) > 0 {
        // to make corr_shift > 0.0
        //
        // useful values range from 0 to 1 (can saturate at 1.0) Q31 value
        // corr_shift = 2.4492E-4 * exp(0.1596 * totalNoise) - 0.022
        // Result in Q14
        let mut ltmp = l_mult(total_noise, 7545); // Q24
        ltmp = l_shr(ltmp, 8); // Q24 -> Q16
        let (mut e_noise, f_noise) = l_extract_lc(ltmp);
        let wtmp = extract_l(pow2(14, f_noise)); // Put 14 as exponent

        e_noise = sub(e_noise, 14); // Retreive exponent of wtmp
        ltmp = mpy_32_16(8, 837, wtmp); // 2.4492e-4(Q31) * exp(0.1596*totalNoise)
        ltmp = l_shl(ltmp, add(e_noise, 15)); // Result in Q31
        corr_shift = round_word(l_sub(ltmp, 47244640)); // Represents corr_shift in Q15
    }
    corr_shift.min(16384) // limit to 0.5
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_correction_below_the_noise_threshold() {
        assert_eq!(correlation_shift(7215), 0);
        assert_eq!(correlation_shift(i16::MIN), 0);
    }

    #[test]
    fn the_correction_is_limited_to_one_half() {
        assert_eq!(correlation_shift(i16::MAX), 16384);
    }

    #[test]
    fn the_correction_grows_with_the_noise() {
        let low = correlation_shift(7300);
        let high = correlation_shift(9000);
        assert!(low >= 0 && high > low, "{low} {high}");
    }
}
