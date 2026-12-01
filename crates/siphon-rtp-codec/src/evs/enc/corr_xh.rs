//! Correlation of the target with the impulse response of the weighted synthesis filter (TS 26.442
//! `lib_enc/corr_xh_fx.c`; TS 26.445 §5.2.3.1.2 / AMR-WB TS 26.190 §5.5: the backward-filtered
//! target `d(n)` of the algebraic codebook search).

use crate::evs::cnst::L_SUBFR;
use crate::itu::basic_ops::{
    l_abs, l_add, l_deposit_l, l_mac, l_shl, l_shr, norm_l, round_word, sub,
};

/// `NB_TRACK`: the interleaved pulse tracks of the algebraic codebook.
const NB_TRACK: usize = 4;
/// `STEP`: the distance between two positions of a track.
const STEP: usize = NB_TRACK;

/// `corr_xh_fx`: `dn[i] = sum(j = i..L_SUBFR) x[j] * h[j - i]` over one subframe, scaled so that six
/// times the sum of the track maxima does not saturate.
pub fn corr_xh(x: &[i16], dn: &mut [i16], h: &[i16]) {
    let mut y32 = [0i32; L_SUBFR as usize];

    // first keep the result on 32 bits and find absolute maximum
    let mut l_tot = l_deposit_l(1);
    for k in 0..NB_TRACK {
        let mut l_maxloc = l_deposit_l(0);
        for i in (k..L_SUBFR as usize).step_by(STEP) {
            let mut l_tmp = l_mac(1, x[i], h[0]); // 1 -> to avoid null dn[]
            for j in i..L_SUBFR as usize - 1 {
                l_tmp = l_mac(l_tmp, x[j + 1], h[j + 1 - i]);
            }
            y32[i] = l_tmp;
            l_tmp = l_abs(l_tmp);
            l_maxloc = l_tmp.max(l_maxloc);
        }
        // tot += 3*max / 8
        l_maxloc = l_shr(l_maxloc, 2);
        l_tot = l_add(l_tot, l_maxloc); // +max/4
        l_tot = l_add(l_tot, l_shr(l_maxloc, 1)); // +max/8
    }

    // Find the number of right shifts to do on y32[] so that
    // 6.0 x sumation of max of dn[] in each track not saturate.
    let j = sub(norm_l(l_tot), 4); // 4 -> 16 x tot
    for i in 0..L_SUBFR as usize {
        dn[i] = round_word(l_shl(y32[i], j));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_impulse_response_of_one_tap_returns_the_scaled_target() {
        let mut x = [0i16; 64];
        let mut h = [0i16; 64];
        h[0] = 2048;
        x[3] = 1000;
        x[40] = -3000;
        let mut dn = [0i16; 64];
        corr_xh(&x, &mut dn, &h);
        // dn is x scaled by the same factor everywhere, so the ratio of the two taps survives
        assert!(dn[3] > 0);
        assert!(dn[40] < 0);
        assert_eq!(i32::from(dn[40]) / i32::from(dn[3]), -3);
        assert!(dn
            .iter()
            .enumerate()
            .all(|(i, &v)| i == 3 || i == 40 || v.abs() <= 1));
    }

    #[test]
    fn a_silent_target_leaves_only_the_offset_scaled_into_the_headroom() {
        let x = [0i16; 64];
        let h = [1234i16; 64];
        let mut dn = [7i16; 64];
        corr_xh(&x, &mut dn, &h);
        // every sum is the 1 the reference adds "to avoid null dn[]"; the total is 1, so the shift
        // is norm_l(1) - 4 = 26 and the result 1 << 26 >> 16
        assert_eq!(dn, [1024; 64]);
    }
}
