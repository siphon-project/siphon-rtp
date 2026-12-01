//! Polyphase interpolation for the resampler (TS 26.442 `lib_com/interpol_fx.c`).
//!
//! `Interpol_lc_fx`, the kernel of `modify_Fs_fx`, and `Interpol_4`, the quarter-sample
//! interpolation of the normalised correlation of the pitch search.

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

/// `Interpol_4`: the normalised correlation interpolated at quarter-sample resolution. `x[x_at]` is
/// the integer-lag sample the C pointer `x` points at (the filter reads `L_INTERPOL1 - 1` samples
/// before it, so `x_at >= L_INTERPOL1 - 1`), `frac` the fraction (0..3 in every call of the
/// encoder; the C notes -4..+3 but a negative fraction would read before `inter4_1_fx`).
///
/// A sample or tap outside its array (no call of the encoder reaches one) is read as zero.
#[must_use]
pub fn interpol_4(x: &[i16], x_at: usize, frac: i16) -> i16 {
    // x = x - L_INTERPOL1 + 1
    let start = x_at as isize - isize::from(L_INTERPOL1) + 1;
    let sample = |i: isize| -> i16 {
        usize::try_from(start + i)
            .ok()
            .and_then(|at| x.get(at))
            .copied()
            .unwrap_or(0)
    };
    // (inter4_1_fx + UP_SAMP - 1)[-frac]
    let tap = |frac: i16| -> i16 {
        usize::try_from(i32::from(UP_SAMP) - 1 - i32::from(frac))
            .ok()
            .and_then(|at| INTER4_1_FX.get(at))
            .copied()
            .unwrap_or(0)
    };
    let mut frac = frac;
    let mut l_sum = l_mult(sample(0), tap(frac));
    for i in 1..2 * isize::from(L_INTERPOL1) {
        // The additions with UP_SAMP are not counted by the reference: the window could be made
        // contiguous.
        frac = frac.wrapping_sub(UP_SAMP);
        l_sum = l_mac(l_sum, sample(i), tap(frac));
    }
    // Here, saturation might occur by intention.
    l_sum = l_shl(l_sum, 1);
    round_word(l_sum)
}
