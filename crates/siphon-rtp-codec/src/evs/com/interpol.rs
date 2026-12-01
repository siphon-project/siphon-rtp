//! Polyphase interpolation for the resampler (TS 26.442 `lib_com/interpol_fx.c`).
//!
//! `Interpol_lc_fx`, the kernel of `modify_Fs_fx`, and `Interpol_4`, the 1/4 resolution
//! interpolation of the normalised correlation in the closed-loop pitch search.

use crate::evs::cnst::{L_INTERPOL1, UP_SAMP};
use crate::evs::rom::INTER4_1_FX;
use crate::itu::basic_ops::{l_mac, l_mult, l_shl, round_word};
use crate::itu::stl2009::{l_mac0, l_mult0};

/// `Interpol_lc_fx`: one output sample of the polyphase filter `win` (Q14) at phase `frac` of
/// `up_samp`, `nb_coef` taps either side of `x[x_at]` (Qx), returned in Qx+16.
///
/// The taps read `win[frac + i·up_samp]` and `win[up_samp - frac + i·up_samp]`; a zero tap is
/// skipped exactly as the reference skips it. A tap past the end of `win` (no resampling
/// configuration reaches one) is read as zero.
#[must_use]
pub fn interpol_lc(
    x: &[i16],
    x_at: usize,
    win: &[i16],
    frac: i16,
    up_samp: i16,
    nb_coef: i16,
) -> i32 {
    let tap = |index: i32| -> i16 {
        usize::try_from(index)
            .ok()
            .and_then(|i| win.get(i))
            .copied()
            .unwrap_or(0)
    };
    let mut x1 = x_at as isize;
    let mut x2 = x_at + 1;
    let mut c1 = i32::from(frac);
    let mut c2 = i32::from(up_samp) - i32::from(frac);
    let sample = |at: isize| -> i16 {
        usize::try_from(at)
            .ok()
            .and_then(|i| x.get(i))
            .copied()
            .unwrap_or(0)
    };
    let mut l_sum = l_mult0(sample(x1), tap(c1));
    x1 -= 1;
    l_sum = l_mac0(l_sum, sample(x2 as isize), tap(c2));
    x2 += 1;
    for _ in 1..nb_coef {
        c2 += i32::from(up_samp);
        c1 += i32::from(up_samp);
        // L_mac0 limits the risk of saturation inside the loop; it may still saturate after it
        let t1 = tap(c1);
        if t1 != 0 {
            l_sum = l_mac0(l_sum, sample(x1), t1);
        }
        x1 -= 1;
        let t2 = tap(c2);
        if t2 != 0 {
            l_sum = l_mac0(l_sum, sample(x2 as isize), t2);
        }
        x2 += 1;
    }
    l_shl(l_sum, 1)
}

/// `Interpol_4`: the normalised correlation at `x_at` plus `frac / 4`, `frac` in `0..=3` (the
/// reference accepts `-4..=3`; a negative one reads past the 32-tap window, which no caller does,
/// and reads 0 there). `x` is the correlation buffer and `x_at` the index the C pointer
/// `&corr[t0]` points at; the filter reads `x[x_at - 3..x_at + 5)`.
#[must_use]
pub fn interpol_4(x: &[i16], x_at: usize, frac: i16) -> i16 {
    let tap = |index: i32| -> i16 {
        usize::try_from(index)
            .ok()
            .and_then(|i| INTER4_1_FX.get(i))
            .copied()
            .unwrap_or(0)
    };
    // `(inter4_1_fx + UP_SAMP - 1)[-frac]`
    let coefficient = |frac: i16| tap(i32::from(UP_SAMP) - 1 - i32::from(frac));
    let first = x_at + 1 - L_INTERPOL1 as usize;
    let mut frac = frac;
    let mut l_sum = l_mult(x[first], coefficient(frac));
    for i in 1..2 * L_INTERPOL1 as usize {
        // Here, additions with UP_SAMP are not counted because, the window could easily be
        // modified so that the values needed are contiguous.
        frac -= UP_SAMP;
        l_sum = l_mac(l_sum, x[first + i], coefficient(frac));
    }
    // Here, saturation might occur by intention
    l_sum = l_shl(l_sum, 1);
    round_word(l_sum)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interpol_4_of_a_constant_is_the_constant_at_every_phase() {
        let x = [1000i16; 16];
        for frac in 0..4 {
            // the 32 taps of a phase sum to 1.0 (Q15): the interpolation keeps the level
            let value = interpol_4(&x, 8, frac);
            assert!((i32::from(value) - 1000).abs() <= 2, "{frac}: {value}");
        }
    }
}
