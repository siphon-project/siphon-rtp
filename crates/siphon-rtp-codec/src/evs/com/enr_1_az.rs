//! Energy of the impulse response of `1/A(z)` (TS 26.442 `lib_com/enr_1_az_fx.c`).

use super::flagged::{l_mac_flagged, l_msu_flagged, l_mult_flagged, l_shl_flagged, round_flagged};
use crate::evs::cnst::L_SUBFR;
use crate::itu::basic_ops::{norm_s, shr, sub};

/// `Enr_1_Az_fx`: energy of the first `len` samples (at most `2·L_SUBFR`) of the impulse response
/// of the order-16 synthesis filter `1/Aq(z)` (`Aq` Q12), rounded to 16 bits. A `len` below 16
/// still sums the first 16 samples, as the reference does.
#[must_use]
pub fn enr_1_az(aq: &[i16], len: i16) -> i16 {
    enr_1_az_flagged(aq, len).0
}

/// [`enr_1_az`] together with the STL `Overflow` flag as the reference leaves it: whether any
/// operator of the filter recursion or of the energy sum saturated (`L_mult`, `L_mac`, `L_msu`,
/// `L_shl` and the `round_fx` additions). Callers that read `Overflow` after the call
/// (`improv_amr_wb_gs_fx` clears it first) take it from here.
#[must_use]
pub fn enr_1_az_flagged(aq: &[i16], len: i16) -> (i16, bool) {
    const H1_LEN: usize = 2 * L_SUBFR as usize;
    let mut overflow = false;
    let mut h1 = [0_i16; H1_LEN];
    // The first 16 samples are computed whatever `len` is (the reference's first loop is fixed).
    let len = (len.max(16) as usize).min(H1_LEN);
    let mut q = sub(3, norm_s(aq[0]));
    let a0 = shr(aq[0], q);
    q = sub(4, q);

    let first = l_mult_flagged(a0, 1 << 13, &mut overflow);
    h1[0] = round_flagged(first, &mut overflow);
    let mut l_tmp2 = l_mult_flagged(h1[0], h1[0], &mut overflow);

    let mut l_tmp = l_msu_flagged(0, aq[1], h1[0], &mut overflow);
    let shifted = l_shl_flagged(l_tmp, q, &mut overflow);
    h1[1] = round_flagged(shifted, &mut overflow);
    l_tmp2 = l_mac_flagged(l_tmp2, h1[1], h1[1], &mut overflow);

    for i in 2..len {
        l_tmp = l_msu_flagged(0, aq[1], h1[i - 1], &mut overflow);
        for j in 2..=i.min(16) {
            l_tmp = l_msu_flagged(l_tmp, aq[j], h1[i - j], &mut overflow);
        }
        let shifted = l_shl_flagged(l_tmp, q, &mut overflow);
        h1[i] = round_flagged(shifted, &mut overflow);
        l_tmp2 = l_mac_flagged(l_tmp2, h1[i], h1[i], &mut overflow);
    }
    (round_flagged(l_tmp2, &mut overflow), overflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `a(z) = 1` has the impulse response `1, 0, 0, ...`: the energy is the first sample's.
    #[test]
    fn the_unit_filter_has_the_energy_of_its_first_sample() {
        let mut aq = [0i16; 17];
        aq[0] = 4096;
        let (energy, overflow) = enr_1_az_flagged(&aq, 64);
        assert_eq!(energy, enr_1_az(&aq, 64));
        assert!(!overflow);
        assert!(energy > 0);
    }

    #[test]
    fn a_resonant_filter_raises_the_overflow_flag() {
        let mut aq = [0i16; 17];
        aq[0] = 4096;
        aq[1] = -32768;
        aq[2] = 32767;
        let (_, overflow) = enr_1_az_flagged(&aq, 128);
        assert!(overflow);
    }
}
