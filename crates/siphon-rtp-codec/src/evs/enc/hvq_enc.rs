//! TS 26.442 `lib_enc/hvq_enc_fx.c`: the harmonic VQ encoder of the HQ core (TS 26.445 §5.3.4.2.5):
//! the high band noise level, the noise floor gains of the low band, and the peak coder
//! (`peak_vq_enc_fx`).
//!
//! `Overflow` / `Carry`: nothing here reads them.

use crate::evs::cnst::{
    HQ_24K40, HVQ_BWE_NOISE_BANDS, HVQ_BWE_WEIGHT1_FX, HVQ_BWE_WEIGHT2_FX,
    HVQ_LB_NFPE_FACTOR_CUBE_FX, HVQ_NFPE_FACTOR_CUBE_FX, HVQ_NF_GROUPS, HVQ_THRES_BIN_24K,
    HVQ_THRES_BIN_32K, IND_HVQ_BWE_NL, L_FRAME32K,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::tools::ratio;
use crate::evs::enc::peak_vq_enc::peak_vq_enc;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{
    add, extract_h, extract_l, l_abs, l_add, l_deposit_l, l_mult, l_shl, l_shr, l_sub, mult_r,
    norm_l, shl, sub,
};
use crate::itu::stl2009::{l_mult0, mpy_32_16_ss};

/// `HVQ_ENC_NOISE_DELTA`: 0.1 in Q15, the step of the quantised noise level.
const HVQ_ENC_NOISE_DELTA: i16 = 3277;

/// `hvq_enc_fx`: encode the frame with the harmonic VQ: the high band noise level (two bands of
/// two bits), the noise floor gains and the peaks (`peak_vq_enc_fx`), within `hvq_bits` bits.
/// `nf_gains` (Q12) are quantised in place, `noise_level` (Q15) receives the quantised high band
/// noise levels, `coefs_out` (Q12) the encoded spectrum. Returns the bits used.
pub fn hvq_enc(
    st: &mut EncoderState,
    brate: i32,
    hvq_bits: i16,
    npeaks: i16,
    ynrm: &[i16],
    r: &mut [i16],
    peaks: &mut [i16],
    nf_gains: &mut [i32],
    noise_level: &mut [i16],
    pe_gains: &[i32],
    coefs: &[i32],
    coefs_out: &mut [i32],
) -> i16 {
    let mut bits_used: i16 = 0;
    let mut q_noise_level_idx = [0i16; HVQ_BWE_NOISE_BANDS as usize];
    let mut q_noise_level = [0i16; HVQ_BWE_NOISE_BANDS as usize];

    let (bin_th, n): (i16, i16) = if brate == i32::from(HQ_24K40) {
        (
            HVQ_THRES_BIN_24K,
            (L_FRAME32K - HVQ_THRES_BIN_24K) / HVQ_BWE_NOISE_BANDS,
        )
    } else {
        (
            HVQ_THRES_BIN_32K,
            (L_FRAME32K - HVQ_THRES_BIN_32K) / HVQ_BWE_NOISE_BANDS,
        )
    };

    let mut nf: i32 = 800 * 4096; // Q12
    let mut pe: i32 = 800 * 4096; // Q12
    let mut at = bin_th as usize;

    // Find HB noise level
    for i in 0..HVQ_BWE_NOISE_BANDS as usize {
        let mut nf_cnt: i16 = 0;
        let mut nf_mean = l_deposit_l(0);
        let mut pe_mean = l_deposit_l(0);
        for _ in 0..n {
            let d = l_abs(coefs[at]); // Q12
            at += 1;

            if l_sub(d, pe) > 0 {
                // W*pe + (1 - W)*d = (pe - d)*W + d
                let acc = l_sub(pe, d);
                let (acc, _) = mpy_32_16_ss(acc, HVQ_BWE_WEIGHT2_FX);
                pe = l_add(acc, d); // in Q12 and always positive
            } else {
                // W*pe + (1 - W)*d = (pe - d)*W + d
                let acc = l_sub(pe, d);
                let (acc, _) = mpy_32_16_ss(acc, HVQ_BWE_WEIGHT1_FX);
                pe = l_add(acc, d); // in Q12 and always positive

                if l_sub(d, nf) > 0 {
                    let acc = l_sub(nf, d);
                    let (acc, _) = mpy_32_16_ss(acc, HVQ_BWE_WEIGHT1_FX);
                    nf = l_add(acc, d); // in Q12 and always positive
                } else {
                    let acc = l_sub(nf, d);
                    let (acc, _) = mpy_32_16_ss(acc, HVQ_BWE_WEIGHT2_FX);
                    nf = l_add(acc, d); // in Q12 always positive
                }
                nf_mean = l_add(nf_mean, nf); // in Q12 and always positive
                nf_cnt = add(nf_cnt, 1); // Q0
            }

            pe_mean = l_add(pe_mean, pe); // in Q12 and always positive
        }

        if pe_mean > 0 {
            let exp_pe_mean = norm_l(pe_mean); // exponent
            let man_pe_mean = extract_h(l_shl(pe_mean, exp_pe_mean)); // mantissa
            let exp_nf_mean = norm_l(nf_mean); // exponent
            let man_nf_mean = extract_h(l_shl(nf_mean, exp_nf_mean)); // mantissa

            let numerator = l_mult0(man_nf_mean, n);
            let denominator = if nf_cnt > 0 {
                l_mult0(man_pe_mean, nf_cnt) // in Q15
            } else {
                l_mult0(man_pe_mean, 1) // in Q15
            };
            let mut expo: i16 = 0;
            let man_nfpe = ratio(numerator, denominator, &mut expo); // manNfpe in Q14
            let exp_nfpe = add(sub(exp_nf_mean, exp_pe_mean), expo);

            let mut tmp16 = mult_r(man_nfpe, man_nfpe); // in Q(14+14+1-16) = Q13
            tmp16 = mult_r(tmp16, man_nfpe); // in Q(13+14+1-16) = Q12
            let acc = l_mult(tmp16, HVQ_NFPE_FACTOR_CUBE_FX); // in Q(12+6+1) = Q19
            let exp_nfpe3 = extract_l(l_mult0(exp_nfpe, 3)); // Cube operation
                                                             // Number of bits required to adjust to Q15
            let adjust = add(19 - (15 + 16), exp_nfpe3); // +16 is due to the following extract_h().
            noise_level[i] = extract_h(l_shr(acc, adjust)); // noise_level[] in Q15

            q_noise_level_idx[i] = quant_lc(noise_level[i], &mut q_noise_level[i]);
        } else {
            q_noise_level_idx[i] = 0;
            q_noise_level[i] = 0;
        }
        push_indice(st, IND_HVQ_BWE_NL, q_noise_level_idx[i] as u16, 2);
        bits_used = add(bits_used, 2);

        noise_level[i] = q_noise_level[i]; // in Q15
    }

    for i in 0..HVQ_NF_GROUPS as usize {
        if pe_gains[i] != 0 {
            // Neither pe_gains[] nor nf_gains[] is zero.
            let mut expo: i16 = 0;
            let man = ratio(nf_gains[i], pe_gains[i], &mut expo); // man in Q14
            let mut tmp16 = mult_r(man, man); // in Q(14+14+1-16) = Q13
            tmp16 = mult_r(tmp16, man); // in Q(13+14+1-16) = Q12
            let acc = l_mult(tmp16, HVQ_LB_NFPE_FACTOR_CUBE_FX); // in Q(12+9+1) = Q22
            let expo3 = extract_l(l_mult0(expo, 3)); // Cube operation.
                                                     // Number of bits required to adjust to Q15
            let adjust = add(22 - (15 + 16), expo3); // +16 is due to the following extract_h().
            let mut lb_nfpe = extract_h(l_shr(acc, adjust)); // noise_level[] in Q15

            if lb_nfpe > 16384 {
                // in Q15
                lb_nfpe = 16384;
            }
            nf_gains[i] = mpy_32_16_ss(nf_gains[i], shl(lb_nfpe, 1)).0; // nf_gains[] in Q12
        } else {
            nf_gains[i] = 0;
        }
    }
    let n_bits = peak_vq_enc(
        st,
        coefs,
        coefs_out,
        brate,
        sub(hvq_bits, bits_used),
        npeaks,
        ynrm,
        r,
        peaks,
        nf_gains,
    );
    bits_used = add(bits_used, n_bits);
    bits_used
}

/// `quant_lc`: quantise the noise level `x` (Q15) to one of the levels 0, 0.1, 0.2 and 0.3 (Q15,
/// returned in `qx`); returns the index of the level.
pub fn quant_lc(x: i16, qx: &mut i16) -> i16 {
    if sub(x, HVQ_ENC_NOISE_DELTA / 2) < 0 {
        *qx = 0;
        0
    } else if sub(x, 3 * HVQ_ENC_NOISE_DELTA / 2) < 0 {
        *qx = HVQ_ENC_NOISE_DELTA;
        1
    } else if sub(x, 5 * HVQ_ENC_NOISE_DELTA / 2) < 0 {
        *qx = 2 * HVQ_ENC_NOISE_DELTA;
        2
    } else {
        *qx = 3 * HVQ_ENC_NOISE_DELTA;
        3
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_noise_level_is_quantised_to_the_nearest_tenth() {
        let mut qx = -1;
        assert_eq!(quant_lc(0, &mut qx), 0);
        assert_eq!(qx, 0);
        assert_eq!(quant_lc(1637, &mut qx), 0);
        assert_eq!(quant_lc(1638, &mut qx), 1);
        assert_eq!(qx, 3277);
        assert_eq!(quant_lc(4914, &mut qx), 1);
        assert_eq!(quant_lc(4915, &mut qx), 2);
        assert_eq!(qx, 6554);
        assert_eq!(quant_lc(8191, &mut qx), 2);
        assert_eq!(quant_lc(8192, &mut qx), 3);
        assert_eq!(qx, 9831);
        assert_eq!(quant_lc(i16::MAX, &mut qx), 3);
    }
}
