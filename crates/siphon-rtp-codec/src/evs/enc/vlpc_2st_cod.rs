//! Second-stage LPC quantiser of the variable-rate LPC quantiser (TS 26.442
//! `lib_enc/vlpc_2st_cod.c`; TS 26.445 §5.2.2.1.3).

use crate::evs::cnst::{INT_FS_FX, M};
use crate::evs::com::basop_util::divide1616;
use crate::evs::com::lsf_tools::reorder_lsf;
use crate::evs::com::tools::sort;
use crate::evs::com::vlpc_2st_com::lsf_weight_2st;
use crate::evs::enc::avq_cod::avq_cod_lpc;
use crate::itu::basic_ops::{add, l_mac, l_mult, l_sub, mult_r, shl, shr, sub};

/// `vlpc_2st_cod`: quantise the residual of `lsf` (14Q1, x1.28) against the first stage `lsfq`
/// with the AVQ; `lsfq` becomes the first plus second stage, `indx` the AVQ indices (4 bits per
/// word) and the result the number of bits. `mode` is 0 for the absolute quantiser, above 0 for
/// the relative ones.
pub fn vlpc_2st_cod(
    lsf: &[i16],
    lsfq: &mut [i16],
    indx: &mut [i16],
    mode: i16,
    sr_core: i32,
) -> i16 {
    let m = M as usize;
    let mut w = [0_i16; M as usize];
    let mut x = [0_i16; M as usize];
    let mut xq = [0_i16; M as usize];

    // 0 bit with true weighting: save 0.5 bit
    lsf_weight_2st(lsf, &mut w, 1); // w:0Q15*1.28

    for i in 1..m {
        x[i] = divide1616(shr(sub(lsf[i], lsfq[i]), 2), w[i]); // 5Q10
    }
    let mut i = shr(sub(lsf[0], lsfq[0]), 2); // 5Q10
    if w[0] != 0 {
        i = shl(mult_r(i, 20972), 1); // 5Q10*1.28
        i = divide1616(i, w[0]); // 5Q10
    }
    x[0] = i; // 5Q10

    // saturation is allowed: only whether the result is smaller than 8.0 is needed
    let mut l_tmp = l_mult(x[0], x[0]); // 10Q21
    for &value in &x[1..m] {
        l_tmp = l_mac(l_tmp, value, value); // 10Q21
    }

    if l_sub(l_tmp, 16_777_216) < 0 {
        // tmp40 < 8.0f
        indx[0] = 0;
        indx[1] = 0;

        let mut nbits: i16 = 6; // 2*(2+1)
        if mode == 0 || sub(mode, 3) == 0 {
            nbits = 10; // 2*(2+3)
        } else if sub(mode, 1) == 0 {
            nbits = 2; // 2*1
        }

        return nbits;
    }

    // weighting from the 1st stage
    lsf_weight_2st(lsfq, &mut w, mode);

    // find lsf and scale the residual
    for i in 0..m {
        // limit to range [-32767+1024+2048;32767-1024-2048] to guarantee enough headroom in the
        // quantizer
        x[i] = divide1616(shr(sub(lsf[i], lsfq[i]), 2), w[i])
            .clamp(-32767 + 1024 + 2048, 32767 - 1024 - 2048); // 5Q10
    }

    // quantize
    avq_cod_lpc(&x, &mut xq, indx, 2);

    // quantized lsf
    for i in 0..m {
        lsfq[i] = add(lsfq[i], shl(mult_r(w[i], xq[i]), 2)); // 14Q1*1.28
    }

    // total number of bits using entropic code to index the quantizer number
    let mut nbits: i16 = 0;
    for &nq in &indx[..2] {
        // 2 bits to specify Q2,Q3,Q4,ext
        nbits = add(nbits, add(2, shl(nq, 2)));
        if sub(nq, 6) > 0 {
            nbits = add(nbits, sub(nq, 3)); // unary code (Q7=1110, ...)
        } else if sub(nq, 4) > 0 {
            nbits = add(nbits, sub(nq, 4)); // Q5=0, Q6=10
        } else if nq == 0 {
            nbits = add(nbits, 3); // Q0=110
        }
    }

    // reorder
    sort(lsfq, 0, M - 1);
    let gap: i16 = if sr_core == 16000 {
        102
    } else if sr_core == 25600 {
        64
    } else if sr_core == 32000 {
        51
    } else {
        34
    };
    reorder_lsf(lsfq, gap, M, i32::from(INT_FS_FX));

    nbits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::com::vlpc_2st_com::lsf_weight_2st;

    const LSF: [i16; 16] = [
        1304, 1921, 2467, 3314, 4188, 4659, 5506, 6632, 7344, 8293, 9592, 10380, 11413, 12619,
        13554, 14818,
    ];

    #[test]
    fn a_residual_below_the_threshold_is_not_quantised_and_costs_the_flag_bits() {
        for (mode, bits) in [(0, 10), (3, 10), (1, 2), (2, 6)] {
            let mut lsfq = LSF;
            let mut indx = [0x5555; 4];
            assert_eq!(vlpc_2st_cod(&LSF, &mut lsfq, &mut indx, mode, 12800), bits);
            assert_eq!(lsfq, LSF);
            assert_eq!(indx, [0, 0, 0x5555, 0x5555]);
        }
    }

    /// The residual energy that decides between the free and the quantised coding is compared
    /// with 8.0 (`16777216` in Q21): a residual of exactly 8.0 is quantised.
    #[test]
    fn a_residual_of_exactly_eight_is_quantised_not_skipped() {
        // An LSF vector whose weights w[1] and w[2] are multiples of 16, so that a residual
        // element of exactly 2048 (Q10, 2.0) exists for both: 2 * (2048^2 + 2048^2) = 2^24. An
        // element i >= 1 is the Q15 ratio of its (LSF difference / 4) to its weight.
        let mut lsf = LSF;
        lsf[1] = 1701;
        lsf[2] = 2406;
        let mut w = [0i16; 16];
        lsf_weight_2st(&lsf, &mut w, 1);
        let difference = |weight: i16| (1..weight).find(|&d| divide1616(d, weight) == 2048);
        let (d1, d2) = (difference(w[1]), difference(w[2]));
        let (d1, d2) = (
            d1.expect("a difference for element 1"),
            d2.expect("one for 2"),
        );

        let mut lsfq = lsf;
        lsfq[1] = lsf[1] + 4 * d1;
        lsfq[2] = lsf[2] + 4 * d2;
        let mut indx = [0x5555; 80];
        let bits = vlpc_2st_cod(&lsf, &mut lsfq, &mut indx, 0, 12800);
        assert!(indx[0] != 0 || indx[1] != 0, "{bits} {:?}", &indx[..4]);
        assert_ne!(bits, 10);

        // one count less is below 8.0 and is skipped
        let mut lsfq = lsf;
        lsfq[1] = lsf[1] + 4 * (d1 - 1);
        lsfq[2] = lsf[2] + 4 * d2;
        let mut indx = [0x5555; 4];
        assert_eq!(vlpc_2st_cod(&lsf, &mut lsfq, &mut indx, 0, 12800), 10);
    }

    #[test]
    fn a_relative_residual_is_quantised_and_the_result_reordered() {
        // Known answer of the reference.
        let mut lsfq = [
            1603, 1989, 2389, 3429, 4394, 4414, 5476, 6459, 7185, 8511, 9605, 10248, 11606, 12805,
            13429, 14796,
        ];
        let mut indx = [0x5555; 80];
        let bits = vlpc_2st_cod(&LSF, &mut lsfq, &mut indx, 3, 32000);
        assert_eq!(bits, 38);
        assert_eq!(
            lsfq,
            [
                1231, 1929, 2489, 3273, 4198, 4666, 5636, 6591, 7341, 8323, 9473, 10396, 11406,
                12669, 13573, 15028
            ]
        );
        assert_eq!(&indx[..10], &[6, 2, 14, 7, 4, 14, 13, 5, 6, 3]);
        assert!(indx[10..].iter().all(|&word| word == 0x5555));
    }
}
