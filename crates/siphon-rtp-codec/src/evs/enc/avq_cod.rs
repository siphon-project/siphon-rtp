//! Split algebraic vector quantiser on the RE8 lattice (TS 26.442 `lib_enc/avq_cod_fx.c`; TS 26.445
//! §5.2.2.1.3). Only `AVQ_cod_lpc`, the LPC quantiser's, is ported: the TCX / BWE `AVQ_cod_fx` and
//! `AVQ_encmux_fx` of the same file are not executed by the conformance encodes.

use crate::evs::com::re8_ppv::re8_ppv;
use crate::evs::enc::re8_cod::re8_cod;
use crate::itu::basic_ops::{add, extract_l, l_mult, l_shr, shl, shr, sub};

/// `AVQ_cod_lpc`: quantise the `nsv` subvectors (8 values each) of `nvec` (Q10) with the RE8
/// lattice into `nvecq` (Q10); `indx` receives the codebook number of each subvector (`indx[0..nsv]`,
/// 0, 2, 3, 4, ...) followed by the base codebook index and the Voronoi index of each, 4 bits per
/// word.
pub fn avq_cod_lpc(nvec: &[i16], nvecq: &mut [i16], indx: &mut [i16], nsv: i16) {
    let mut c = [0_i16; 8];
    let mut kv = [0_i16; 8];
    let mut x1 = [0_i32; 8];
    let mut nq: i16 = 0;
    let mut i16_index: u16 = 0;

    // quantize all subvector using estimated gain
    let mut pos = usize::try_from(nsv).unwrap_or(0);
    for l in 0..usize::try_from(nsv).unwrap_or(0) {
        for i in 0..8 {
            x1[i] = l_mult(nvec[l * 8 + i], 1 << 4); // 5Q10 -> 16Q15
        }
        re8_ppv(&x1, &mut c); // x1:8Q15, c:15Q0
        re8_cod(&mut c, &mut nq, &mut i16_index, &mut kv);
        let mut index = i32::from(i16_index);

        for i in 0..8 {
            nvecq[l * 8 + i] = shl(c[i], 10); // 15Q0->5Q10
        }

        indx[l] = nq; // index[0..Nsv-1] = quantizer number (0,2,3,4...)
        let mut nk: i16 = 0;
        let mut n = nq;

        if sub(nq, 4) > 0 {
            nk = shr(sub(nq, 3), 1); // nk = (nq-3)>>1;
            n = sub(nq, shl(nk, 1)); // n = nq - nk*2;
        }

        // write n groups of 4-bit for base codebook index (I)
        while n > 0 {
            indx[pos] = extract_l(index) & 0x000F;
            pos += 1;
            index = l_shr(index, 4);
            n -= 1;
        }

        // write n groups of 4-bit for Voronoi index (k[])
        while nk > 0 {
            let mut ival: i16 = 0;
            for value in &mut kv {
                ival = shl(ival, 1); // ival <<= 1;
                ival = add(ival, *value & 0x0001); // ival += (kv[i] & 0x01);
                *value = shr(*value, 1); // kv[i] >>= 1;
            }
            indx[pos] = ival & 0x000F;
            pos += 1;
            ival = shr(ival, 4);
            indx[pos] = ival & 0x000F;
            pos += 1;
            nk -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_residual_is_quantised_on_the_lattice_and_indexed_in_nibbles() {
        // Known answer of the reference. The first subvector quantises to (4, -4, -4, 4, 0, 2, 2,
        // -4) (Q10: 4096 ...), a Q6 point: its base index 241 (0x00F1) goes out as the nibbles 1,
        // 15, 0, 0 and its Voronoi index vector (0, 0, 0, 0, 0, 1, 1, 0) as the byte 6.
        let nvec = [
            3737, -3744, -4000, 4000, -187, 1954, 1945, -4000, 614, 1396, -3281, -3963, -2693, 218,
            -3912, 1814,
        ];
        let (mut nvecq, mut indx) = ([0x5555; 16], [0x5555; 20]);
        avq_cod_lpc(&nvec, &mut nvecq, &mut indx, 2);
        assert_eq!(
            nvecq,
            [
                4096, -4096, -4096, 4096, 0, 2048, 2048, -4096, 0, 2048, -2048, -4096, -2048, 0,
                -4096, 2048
            ]
        );
        assert_eq!(&indx[..13], &[6, 5, 1, 15, 0, 0, 6, 0, 13, 3, 7, 6, 9]);
        // nothing past the indices is written
        assert!(indx[13..].iter().all(|&word| word == 0x5555));
    }

    #[test]
    fn a_silent_residual_is_two_q0_subvectors_without_index_words() {
        let (mut nvecq, mut indx) = ([0x5555; 16], [0x5555; 4]);
        avq_cod_lpc(&[0; 16], &mut nvecq, &mut indx, 2);
        assert_eq!(nvecq, [0; 16]);
        assert_eq!(indx, [0, 0, 0x5555, 0x5555]);
    }
}
