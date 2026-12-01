//! De-emphasis `1 / (1 - mu·z^-1)` (TS 26.442 `lib_com/deemph_fx.c`).

use crate::evs::basop::mpy_32_16_1;
use crate::itu::basic_ops::{l_deposit_h, l_mac, l_msu, l_mult, round_word, shr};
use crate::itu::stl2009::mac_r;

/// `deemph_fx`: de-emphasise `signal[0..l]` in place with factor `mu` (Q15), the previous output
/// in `mem` and the last output written back to it.
pub fn deemph(signal: &mut [i16], mu: i16, l: i16, mem: &mut i16) {
    let l = l.max(0) as usize;
    if l == 0 {
        // The reference would store signal[-1]; no caller passes an empty frame.
        return;
    }
    let mut l_tmp = l_mac(l_deposit_h(signal[0]), *mem, mu);
    signal[0] = round_word(l_tmp);
    for i in 1..l {
        l_tmp = l_mac(l_deposit_h(signal[i]), signal[i - 1], mu);
        signal[i] = round_word(l_tmp);
    }
    *mem = signal[l - 1];
}

/// `E_UTIL_deemph2`: de-emphasise `x[0..l]` in place through `1 / (1 - mu·z^-1)`, the input first
/// scaled by `2^-shift` and halved, the previous output in `mem` and the last output written
/// back to it.
pub fn e_util_deemph2(shift: i16, x: &mut [i16], mu: i16, l: i16, mem: &mut i16) {
    let l = l.max(0) as usize;
    if l == 0 {
        // The reference would store x[-1]; no caller passes an empty frame.
        return;
    }
    // signal[0] = signal[0] + mu * (*mem)
    let mut l_tmp = l_deposit_h(*mem);
    if shift >= 0 {
        let shift = shr(-32768, shift);
        for value in &mut x[..l] {
            l_tmp = l_msu(mpy_32_16_1(l_tmp, mu), *value, shift);
            *value = round_word(l_tmp);
        }
    } else {
        for value in &mut x[..l] {
            l_tmp = l_msu(mpy_32_16_1(l_tmp, mu), shr(*value, shift), -32768);
            *value = round_word(l_tmp);
        }
    }
    *mem = x[l - 1];
}

/// `Deemph2`: de-emphasise `x[0..l]` in place through `1 / (1 - mu·z^-1)` with the output halved
/// (`Qx` in, `Qx-1` out), the previous output in `mem` and the last output written back to it.
/// The saturation the reference notes can occur in the `L_mac` inside `mac_r`.
pub fn deemph2(x: &mut [i16], mu: i16, l: i16, mem: &mut i16) {
    let l = l.max(0) as usize;
    if l == 0 {
        // The reference would store x[-1]; no caller passes an empty frame.
        return;
    }
    let mut l_tmp = l_mult(x[0], 16384);
    x[0] = mac_r(l_tmp, *mem, mu);
    for i in 1..l {
        l_tmp = l_mult(x[i], 16384);
        x[i] = mac_r(l_tmp, x[i - 1], mu);
    }
    *mem = x[l - 1];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deemph2_halves_the_output_and_filters_through_the_recursion() {
        // x = [8192, 0], mu = 0.5 (16384), mem = 0:
        // y0 = 8192 / 2 + 0.5 * 0 = 4096, y1 = 0 / 2 + 0.5 * 4096 = 2048
        let mut x = [8192i16, 0];
        let mut mem = 0;
        deemph2(&mut x, 16384, 2, &mut mem);
        assert_eq!(x, [4096, 2048]);
        assert_eq!(mem, 2048);
    }

    #[test]
    fn deemph2_carries_the_memory_into_the_first_sample() {
        let mut x = [0i16; 1];
        let mut mem = 4000;
        deemph2(&mut x, 16384, 1, &mut mem);
        assert_eq!(x, [2000]);
        assert_eq!(mem, 2000);
    }

    #[test]
    fn deemph2_of_an_empty_frame_changes_nothing() {
        let mut x: [i16; 0] = [];
        let mut mem = 7;
        deemph2(&mut x, 16384, 0, &mut mem);
        assert_eq!(mem, 7);
    }
}
