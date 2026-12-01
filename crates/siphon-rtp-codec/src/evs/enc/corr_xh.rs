//! Correlation of the target with the impulse response (TS 26.442 `lib_enc/corr_xh_fx.c`).

use crate::evs::cnst::L_SUBFR;
use crate::itu::basic_ops::{
    l_abs, l_add, l_deposit_l, l_mac, l_shl, l_shr, norm_l, round_word, sub,
};

const SUBFR: usize = L_SUBFR as usize;
const NB_TRACK: usize = 4;
const STEP: usize = NB_TRACK;

/// `corr_xh_fx`: `dn[i] = sum(j = i .. L_SUBFR - 1) x[j] * h[j - i]`, scaled so that 6.0 times the
/// sum of the maxima of `dn[]` in each track cannot saturate.
pub fn corr_xh(x: &[i16], dn: &mut [i16], h: &[i16]) {
    let mut y32 = [0i32; SUBFR];

    // first keep the result on 32 bits and find the absolute maximum
    let mut l_tot = l_deposit_l(1);
    for k in 0..NB_TRACK {
        let mut l_maxloc = l_deposit_l(0);
        for i in (k..SUBFR).step_by(STEP) {
            // 1 -> to avoid a null dn[]
            let mut l_tmp = l_mac(1, x[i], h[0]);
            for j in i..SUBFR - 1 {
                l_tmp = l_mac(l_tmp, x[j + 1], h[j + 1 - i]);
            }
            y32[i] = l_tmp;
            l_tmp = l_abs(l_tmp);
            l_maxloc = l_tmp.max(l_maxloc);
        }
        // tot += 3 * max / 8
        l_maxloc = l_shr(l_maxloc, 2);
        l_tot = l_add(l_tot, l_maxloc); // +max/4
        l_tot = l_add(l_tot, l_shr(l_maxloc, 1)); // +max/8
    }

    // Find the number of right shifts to do on y32[] so that 6.0 x summation of the max of dn[] in
    // each track does not saturate.
    let j = sub(norm_l(l_tot), 4); // 4 -> 16 x tot

    for i in 0..SUBFR {
        dn[i] = round_word(l_shl(y32[i], j));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlation_of_an_impulse_response_with_a_delta_target_is_the_scaled_response() {
        let mut x = [0i16; SUBFR];
        x[10] = 1000;
        let mut h = [0i16; SUBFR];
        h[0] = 4096;
        h[1] = 2048;
        let mut dn = [0i16; SUBFR];
        corr_xh(&x, &mut dn, &h);
        // dn[10] is the largest, dn[9] sees x[10] through h[1]: half of it
        assert!(dn[10] > 0);
        assert!(i32::from(dn[9]) * 2 >= i32::from(dn[10]) - 2);
        assert!(i32::from(dn[9]) * 2 <= i32::from(dn[10]) + 2);
        assert_eq!(dn[20], 0);
    }

    #[test]
    fn a_zero_target_gives_the_one_that_keeps_dn_non_null() {
        let x = [0i16; SUBFR];
        let h = [1000i16; SUBFR];
        let mut dn = [9i16; SUBFR];
        corr_xh(&x, &mut dn, &h);
        // y32 is 1 everywhere, l_tot = 1: norm_l = 30, j = 26, 1 << 26 rounds to 1024
        assert!(dn.iter().all(|&v| v == 1024));
    }
}
