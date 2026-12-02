//! First-stage LPC quantiser of the variable-rate LPC quantiser (TS 26.442
//! `lib_enc/vlpc_1st_cod.c`; TS 26.445 §5.2.2.1.3).

use crate::evs::cnst::{FREQ_MAX, M, MAX_32};
use crate::evs::com::tools::{find_max_norm16, scale_sig};
use crate::evs::rom::DICO_LSF_ABS_8B;
use crate::itu::basic_ops::{add, div_s, l_add, l_mac, l_sub, mult_r, shr, sub};

/// 1.0 * 1.28 in 14Q1.
const ISF_ONE: i16 = 3;

/// `lsf_weight`: the weights `w` (Q15) of the quantised LSFs `lsfq` (14Q1, x1.28), the sum of the
/// inverse spacings to both neighbours. Saturation is allowed during the weight calculation: the
/// weights are used for a minimum search only, and avoiding it showed no improvement.
fn lsf_weight(lsfq: &[i16], w: &mut [i16]) {
    // use the second element as the base to avoid the division by 0 that happens when the
    // autocorrelation function is nearly flat
    let mut i = lsfq[0];
    if lsfq[0] == 0 {
        i = lsfq[1];
    }
    let mut inv_di0: i16 = 0x7fff;
    if sub(i, ISF_ONE) > 0 {
        inv_di0 = div_s(ISF_ONE, i); // 0Q15
    }

    let m = M as usize;
    let mut i = 1;
    while i < m - 2 {
        let inv_di1 = div_s(ISF_ONE, ISF_ONE.max(sub(lsfq[i], lsfq[i - 1]))); // 0Q15
        w[i - 1] = add(inv_di0, inv_di1);
        inv_di0 = div_s(ISF_ONE, ISF_ONE.max(sub(lsfq[i + 1], lsfq[i]))); // 0Q15
        w[i] = add(inv_di1, inv_di0);
        i += 2;
    }
    let inv_di1 = div_s(ISF_ONE, ISF_ONE.max(sub(lsfq[i], lsfq[i - 1])));
    w[i - 1] = add(inv_di0, inv_di1);
    inv_di0 = div_s(ISF_ONE, ISF_ONE.max(sub(FREQ_MAX, lsfq[i])));
    w[i] = add(inv_di1, inv_di0);
}

/// `vlpc_1st_cod`: the 8-bit index of the codebook vector of `DICO_LSF_ABS_8B` nearest to `lsf`
/// (14Q1, x1.28) by the weighted squared error; `lsfq` receives that vector and `wout` the LSF
/// weights (scaled to full range when `rf_mode` is 1).
pub fn vlpc_1st_cod(lsf: &[i16], lsfq: &mut [i16], wout: &mut [i16], rf_mode: i16) -> i16 {
    let m = M as usize;
    let mut w = [0_i16; M as usize];

    // weighting: lsf 14Q1*1.28 => w 0Q15
    lsf_weight(lsf, &mut w);
    if sub(rf_mode, 1) == 0 {
        let s = find_max_norm16(&w, M);
        scale_sig(&mut w, M, s);
    }
    wout[..m].copy_from_slice(&w);

    let mut dist_min = l_add(MAX_32, 0);
    let mut index: i16 = 0;

    for i in 0..256_usize {
        let mut dist: i32 = 0;
        let p_dico = &DICO_LSF_ABS_8B[i * m..(i + 1) * m];
        for j in 0..m {
            let diff = sub(lsf[j], p_dico[j]);
            let wdiff = shr(mult_r(w[j], diff), 4);
            dist = l_mac(dist, wdiff, diff);
        }

        if l_sub(dist, dist_min) < 0 {
            index = add(i as i16, 0); // store index of new minimum
        }
        dist_min = dist.min(dist_min);
    }

    // quantized vector (the codebook is absolute, so only a data move is needed)
    lsfq[..m].copy_from_slice(&DICO_LSF_ABS_8B[usize::from(index.unsigned_abs()) * m..][..m]);

    index
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_codebook_vector_is_found_at_its_own_index_with_zero_distance() {
        for entry in [0_usize, 7, 128, 255] {
            let lsf = &DICO_LSF_ABS_8B[entry * 16..(entry + 1) * 16];
            let (mut lsfq, mut wout) = ([0i16; 16], [0i16; 16]);
            let index = vlpc_1st_cod(lsf, &mut lsfq, &mut wout, 0);
            // the first vector at zero distance wins: the weighted error rounds to zero for a
            // near neighbour too
            let found = usize::try_from(index).expect("an index");
            assert!(found <= entry);
            assert_eq!(&lsfq[..], &DICO_LSF_ABS_8B[found * 16..(found + 1) * 16]);
        }
    }

    #[test]
    fn evenly_spaced_lsfs_weigh_the_inverse_spacing_of_both_neighbours() {
        // spacing 1000 (x1.28): div_s(3, 1000) = 98; the last LSF is 384 from the top (16384):
        // div_s(3, 384) = 256
        let lsf: [i16; 16] = core::array::from_fn(|i| 1000 * (i as i16 + 1));
        let (mut lsfq, mut wout) = ([0i16; 16], [0i16; 16]);
        vlpc_1st_cod(&lsf, &mut lsfq, &mut wout, 0);
        assert!(wout[..15].iter().all(|&weight| weight == 196));
        assert_eq!(wout[15], 98 + 256);
    }

    #[test]
    fn the_rf_mode_scales_the_weights_to_full_range() {
        let lsf: [i16; 16] = core::array::from_fn(|i| 1000 * (i as i16 + 1));
        let (mut lsfq, mut plain, mut scaled) = ([0i16; 16], [0i16; 16], [0i16; 16]);
        vlpc_1st_cod(&lsf, &mut lsfq, &mut plain, 0);
        vlpc_1st_cod(&lsf, &mut lsfq, &mut scaled, 1);
        // 354 << 6 = 22656 is the largest weight that keeps its headroom
        assert_eq!(scaled[15], 354 << 6);
        assert_eq!(scaled[0], 196 << 6);
    }

    #[test]
    fn a_zero_first_lsf_takes_the_second_as_the_weight_base() {
        let mut lsf: [i16; 16] = core::array::from_fn(|i| 1000 * (i as i16 + 1));
        lsf[0] = 0;
        let (mut lsfq, mut wout) = ([0i16; 16], [0i16; 16]);
        vlpc_1st_cod(&lsf, &mut lsfq, &mut wout, 0);
        // inv_di0 = div_s(3, 2000) = 49 and inv_di1 = div_s(3, max(3, 2000 - 0 ... )) of the first
        // spacing (lsf[1] - lsf[0] = 2000): 49
        assert_eq!(wout[0], 49 + 49);
    }
}
