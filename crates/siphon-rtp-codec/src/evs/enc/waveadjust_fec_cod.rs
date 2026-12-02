//! TS 26.442 `lib_enc/waveadjust_fec_cod.c`: the spectral flatness measure of the PLC wave
//! adjustment (`SFM_Cal`), which the TCX encoder uses to decide the tonal side information.
//!
//! `Overflow` / `Carry`: nothing here reads them.

use crate::evs::cnst::MAX_32;
use crate::evs::rom::{KEXP2TABLEFRAC_X, KLOG2TABLEFRAC_X};
use crate::itu::basic_ops::{
    add, l_abs, l_add, l_deposit_l, l_shl, l_shr, l_sub, norm_l, shl, sub,
};
use crate::itu::stl2009::{div_l, l_mult0};

/// `L_and(L_shr(L_shl(value, norm_value), 22), 0xFF)`: the table index of the 8 bits below the
/// leading one of a normalised value.
fn fraction_index(value: i32, norm_value: i16) -> usize {
    ((l_shr(l_shl(value, norm_value), 22)) & 0xFF) as usize
}

/// `SFM_Cal`: the spectral flatness (Q31) of the `n` lines `magn` as the ratio of the geometric to
/// the arithmetic mean, with `log2` and `2^x` from the 256-entry tables. The reference loses
/// precision in the two table lookups; that is part of the bit stream.
#[must_use]
pub fn sfm_cal(magn: &[i32], n: i16) -> i32 {
    let mut sum_log_magn = l_deposit_l(0);
    let mut sum_magn = l_deposit_l(0);

    for &value in &magn[..n.max(0) as usize] {
        // log2(magn(i))
        let magn_abs = l_abs(value);
        let norm_value = norm_l(magn_abs.max(1));

        // next two codes lost precision.
        let frac = fraction_index(magn_abs, norm_value);
        let log_magn = l_deposit_l(add(shl(sub(30, norm_value), 8), KLOG2TABLEFRAC_X[frac])); // Q8

        // sum(log2(magn(i)))
        sum_log_magn = l_add(sum_log_magn, log_magn); // Q8
        sum_magn = l_add(sum_magn, magn_abs);
    }

    let log_sum_magn: i16 = if l_sub(sum_magn, MAX_32) == 0 {
        sum_magn = l_deposit_l(0);
        for &value in &magn[..n.max(0) as usize] {
            let magn_abs = l_shr(l_abs(value), 8);
            sum_magn = l_add(sum_magn, magn_abs);
        }

        // log2(sumMagn)
        let norm_value = norm_l(sum_magn);
        let frac = fraction_index(sum_magn, norm_value);
        add(shl(sub(38, norm_value), 8), KLOG2TABLEFRAC_X[frac]) // Q8
    } else {
        // log2(sumMagn)
        let norm_value = norm_l(sum_magn);
        let frac = fraction_index(sum_magn, norm_value);
        add(shl(sub(30, norm_value), 8), KLOG2TABLEFRAC_X[frac]) // Q8
    };

    // log2(n)
    let norm_value = norm_l(i32::from(n));
    let frac = fraction_index(i32::from(n), norm_value);
    let logn = add(shl(sub(30, norm_value), 8), KLOG2TABLEFRAC_X[frac]); // Q8

    let mut log_magn = l_sub(l_mult0(n, sub(log_sum_magn, logn)), sum_log_magn);
    log_magn = log_magn.max(0);

    let mut log_cur_flatness = l_deposit_l(div_l(l_shl(log_magn, 1), n));
    let frac = (log_cur_flatness & 0xFF) as usize;
    let norm_value = l_shr(log_cur_flatness, 8) as i16;
    log_cur_flatness = l_sub(i32::from(KEXP2TABLEFRAC_X[frac]), 33);
    l_shl(log_cur_flatness, sub(16, norm_value)) // Q31
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flat_spectrum_has_unit_flatness() {
        // all lines equal: geometric and arithmetic mean coincide, so the measure is 1.0 (Q31)
        let magn = [1000i32; 64];
        let flatness = sfm_cal(&magn, 64);
        assert!(flatness > 0x7000_0000, "{flatness:#x}");
    }

    #[test]
    fn a_single_peak_has_a_low_flatness() {
        let mut magn = [1i32; 64];
        magn[10] = 1 << 24;
        assert!(sfm_cal(&magn, 64) < 0x1000_0000);
    }
}
