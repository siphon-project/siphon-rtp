//! Split algebraic vector quantiser on the RE8 lattice (TS 26.442 `lib_enc/avq_cod_fx.c`; TS 26.445
//! §5.2.2.1.3 and §5.2.3.1.6): `AVQ_cod_fx` (gain estimate and quantisation of the subvectors),
//! `AVQ_encmux_fx` (multi-rate indices into the bit-stream) and `AVQ_cod_lpc`, the LPC quantiser's.

#![allow(clippy::needless_range_loop)]

use crate::evs::basop::l_extract_lc;
use crate::evs::cnst::{
    FB_BWE_HIGHRATE, IND_I, IND_I2, IND_KV, IND_KV2, IND_NQ, IND_NQ2, NSV_MAX, SWB_BWE_HIGHRATE,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::math_op::{i_mult2, pow2};
use crate::evs::com::re8_ppv::re8_ppv;
use crate::evs::enc::re8_cod::re8_cod;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{
    add, div_s, extract_h, extract_l, l_add, l_deposit_h, l_mac, l_mult, l_shl, l_shr, l_sub, mult,
    norm_l, round_word, shl, shr, sub,
};

/// `AVQ_cod_fx`: quantise the `nsv` subvectors (8 values each) of `xri` (Q`q_in_ref`, or one more
/// when the bit budget makes the first bit estimate too high) with a gain estimated from the
/// `nb_bits` allocated bits. `xriq` receives the integer RE8 points (`xriq[0..8*nsv]`) followed by
/// the rounded bit allocation of each subvector (`xriq[8*nsv..9*nsv]`, Q7).
pub fn avq_cod(xri: &[i16], xriq: &mut [i16], nb_bits: i16, nsv: i16, q_in_ref: i16) {
    let nsv_count = usize::try_from(nsv).unwrap_or(0).min(NSV_MAX as usize);
    let mut ebits = [0_i16; NSV_MAX as usize];
    let mut c = [0_i16; 8];
    let mut x1 = [0_i32; 8];

    let mut q_in = sub(q_in_ref, 1);

    // find energy of each subvector in log domain (scaled for bits estimation); if the number of
    // allocated bits is high, recompute the energy of sub vectors with a different scaling factor
    // (applicable only in BASOP code)
    loop {
        q_in = add(q_in, 1);
        let mut tot_est_bits: i16 = 0;
        for l in 0..nsv_count {
            let mut l_ener = l_shl(4, shl(q_in, 1)); // to set ebits >= 0
            for i in 0..8 {
                l_ener = l_mac(l_ener, xri[l * 8 + i], xri[l * 8 + i]);
            }

            // estimated bit consumption when gain=1
            // ebits[l] = 5.0 * FAC_LOG2 * (Word16)log10(ener * 0.5)
            let mut e_ebits = norm_l(l_ener);
            let f_ebits = log2_norm_lc(l_shl(l_ener, e_ebits));
            e_ebits = sub(30 - 2, e_ebits); // -2 = *0.25
            e_ebits = sub(e_ebits, shl(q_in, 1));
            let mut l_tmp = l_deposit_h(e_ebits);
            l_tmp = l_mac(l_tmp, f_ebits, 1);
            // Mult by 5.0 and then by 16 (To go to Q4). Do it using Mult by 80 (which is 64+16)
            l_tmp = l_add(l_shl(l_tmp, 6), l_shl(l_tmp, 4));
            ebits[l] = round_word(l_tmp); // Q4
            tot_est_bits = add(tot_est_bits, shr(ebits[l], 4));
        }
        // limited to 1 possible iteration
        let again = sub(q_in, q_in_ref) <= 0
            && sub(tot_est_bits, mult(26214, nb_bits)) <= 0
            && sub(tot_est_bits, 600) > 0;
        if !again {
            break;
        }
    }

    // subvector energy worst case: a tone with maximum of amplitude (RMS=23170), fft length max =
    // 1024 (N/2 is 512): log10(energy) = 14.45, ebits --> 5.0*FAC_LOG2*14.45 = 240 bits

    // estimate gain according to number of bits allowed: start at the middle (offset range = 0 to
    // 255.75) Q6
    let mut fac: i16 = 2048;
    let mut offset: i16 = 0;
    let mut l_tmp = l_mult(31130, sub(nb_bits, nsv)); // (1810 - 8 - 1152/8)*.95
    let nbits_max = round_word(l_shl(l_tmp, 4));

    // tree search with 10 iterations: offset with step of 0.25 bits (0.3 dB)
    for _ in 0..10 {
        offset = add(fac, offset);

        // calculate the required number of bits
        let mut nbits: i16 = 0;
        for &bits in &ebits[..nsv_count] {
            let tmp = sub(bits, offset).max(0);
            nbits = add(tmp, nbits);
        }

        // decrease gain when no overflow occurs
        if sub(nbits, nbits_max) <= 0 {
            offset = sub(offset, fac);
        }
        fac = mult(fac, 16384);
    }

    l_tmp = l_shr(l_mult(offset, 13107), 6); // offset((2^21)/160

    // estimated gain (when offset=0, estimated gain=1)
    let (mut e_tmp, f_tmp) = l_extract_lc(l_tmp);
    let tmp16 = extract_l(pow2(14, f_tmp));
    let l_gain = l_shl(i32::from(tmp16), e_tmp);

    // gain_inv = 1.0f / gain
    e_tmp = norm_l(l_gain);
    let tmp16 = extract_h(l_shl(l_gain, e_tmp));
    e_tmp = sub(31 - 14, e_tmp);
    let gain_inv = div_s(16384, tmp16);
    e_tmp = sub(0, e_tmp);
    e_tmp = sub(e_tmp, q_in);

    // quantize all subvector using estimated gain
    for l in 0..nsv_count {
        let l_8 = l * 8;
        for i in 0..8 {
            x1[i] = l_shl(l_mult(xri[l_8 + i], gain_inv), e_tmp);
        }
        re8_ppv(&x1, &mut c);
        xriq[l_8..l_8 + 8].copy_from_slice(&c);
    }

    // round bit allocations and save
    for i in 0..nsv_count {
        xriq[nsv_count * 8 + i] = shl(ebits[i], 7 - 4);
    }
}

/// `AVQ_encmux_fx`: encode the subvectors `xriq` (as left by [`avq_cod`]) and write the indices
/// into the bit-stream: for each subvector the unary code of its codebook number, then the base
/// codebook index and the Voronoi extension. `extl` selects the extension layer's indice ids (a
/// high rate SWB or FB BWE has its own). A subvector that does not fit in `nb_bits` is cleared in
/// `xriq` and coded as Q0; `nb_bits` returns the bits left, `nq_out` the codebook numbers.
pub fn avq_encmux(
    st: &mut EncoderState,
    extl: i16,
    xriq: &mut [i16],
    nb_bits: &mut i16,
    nsv: i16,
    nq_out: &mut [i16],
) {
    let nsv_count = usize::try_from(nsv).unwrap_or(0).min(NSV_MAX as usize);
    let mut sort_idx = [0_usize; NSV_MAX as usize];
    // the reference leaves the codebook numbers of an unvisited subvector uninitialised; every
    // subvector is visited by the sort for the non-negative bit allocations `avq_cod` produces
    let mut nq = [0_i16; NSV_MAX as usize];
    let mut kv = [0_i16; NSV_MAX as usize * 8];
    let mut index_i = [u16::MAX; NSV_MAX as usize];

    let (nq_ind, i_ind, kv_ind) = if extl == SWB_BWE_HIGHRATE || extl == FB_BWE_HIGHRATE {
        (IND_NQ2, IND_I2, IND_KV2)
    } else {
        (IND_NQ, IND_I, IND_KV)
    };

    // Encode subvectors and fix possible overflows in total bit budget, i.e. find for each
    // subvector a codebook index nq (nq=0,2,3,4,...,NSV_MAX), a base codebook index (I), and a
    // Voronoi index (kv)

    // sort subvectors by estimated bit allocations in decreasing order (kv is reused to save
    // memory)
    for i in 0..nsv_count {
        kv[i] = xriq[8 * nsv_count + i];
    }
    for slot in sort_idx.iter_mut().take(nsv_count) {
        let mut bits = kv[0];
        let mut pos = 0;
        for j in 1..nsv_count {
            if sub(kv[j], bits) > 0 {
                pos = j;
            }
            bits = kv[j].max(bits);
        }
        *slot = pos;
        kv[pos] = -1;
    }

    // compute multi-rate indices and avoid bit budget overflow
    let mut pos_max: i16 = 0;
    let mut bits: i16 = 0;
    for &pos in sort_idx.iter().take(nsv_count) {
        // find vector to quantize (criteria: nb of estimated bits)
        // compute multi-rate index of rounded subvector (nq,I,kv[])
        re8_cod(
            &mut xriq[pos * 8..pos * 8 + 8],
            &mut nq[pos],
            &mut index_i[pos],
            &mut kv[8 * pos..8 * pos + 8],
        );

        if nq[pos] > 0 {
            let j = (pos as i16).max(pos_max);

            // compute (number of bits -1) to describe Q #nq
            let overflow = if sub(nq[pos], 2) >= 0 {
                sub(i_mult2(nq[pos], 5), 1)
            } else {
                0
            };

            // check for overflow and compute number of bits-1 (n)
            if sub(add(bits, add(overflow, j)), *nb_bits) > 0 {
                // if budget overflow
                xriq[pos * 8..pos * 8 + 8].fill(0);
                nq[pos] = 0; // force Q0
            } else {
                bits = add(bits, overflow);
                pos_max = j; // update index of the last described subvector
            }
        }
    }

    // write indexes to the bitstream
    bits = *nb_bits;
    let mut overflow = false;
    for i in 0..nsv_count {
        if sub(sub(i_mult2(5, nq[i]), 1), bits) == 0 {
            // check the overflow
            overflow = true;
        }

        if sub(bits, 8) > 0 {
            // write the unary code for nq[i]
            let mut j = sub(nq[i], 1);
            if nq[i] > 0 {
                // write the unary code
                while j > 16 {
                    push_indice(st, nq_ind, 65535, 16);
                    bits = sub(bits, 16);
                    j -= 16;
                }
                if j > 0 {
                    push_indice(st, nq_ind, extract_l(l_sub(l_shl(1, j), 1)) as u16, j);
                    bits = sub(bits, j);
                }
            }

            if !overflow {
                // write the stop bit
                push_indice(st, nq_ind, 0, 1);
                bits = sub(bits, 1);
            }

            // write codebook indices (rank I and event. Voronoi index kv)
            if nq[i] == 0 {
                // Q0: nothing to write
            } else if sub(nq[i], 5) < 0 {
                // Q2, Q3, Q4
                push_indice(st, i_ind, index_i[i], shl(nq[i], 2));
                bits = sub(bits, shl(nq[i], 2));
            } else if (nq[i] & 1) == 0 {
                // Q4 + Voronoi extensions r=1,2,3,...
                push_indice(st, i_ind, index_i[i], 4 * 4);
                bits = sub(bits, 4 * 4);
                let order = sub(shr(nq[i], 1), 2); // Voronoi order determination
                for j in 0..8 {
                    push_indice(st, kv_ind, kv[i * 8 + j] as u16, order);
                }
                bits = sub(bits, shl(order, 3));
            } else {
                // Q3 + Voronoi extensions r=1,2,3,...
                push_indice(st, i_ind, index_i[i], 4 * 3);
                bits = sub(bits, 4 * 3);
                let order = sub(shr(nq[i], 1), 1); // Voronoi order determination
                for j in 0..8 {
                    push_indice(st, kv_ind, kv[i * 8 + j] as u16, order);
                }
                bits = sub(bits, shl(order, 3));
            }
        }
    }

    *nb_bits = bits;
    nq_out[..nsv_count].copy_from_slice(&nq[..nsv_count]);
}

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
    use crate::evs::com::bitstream::reset_indices_enc;

    fn state() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        reset_indices_enc(&mut st);
        st
    }

    /// The subvectors of a 20 ms WB frame at 32 kbit/s, the reference's input of `AVQ_cod_fx` with
    /// 86 bits.
    const XRI: [i16; 64] = [
        -639, -114, -410, -456, -69, -597, -119, -303, -438, 0, -489, -101, -162, -377, 72, -348,
        -77, -26, -298, 124, -204, -58, 81, -216, 144, -79, -49, 149, -142, 138, 19, -38, 181, -72,
        116, 86, -30, 179, -15, 84, 121, -18, 154, 27, 52, 126, -7, 116, 51, 29, 109, 5, 74, 55,
        13, 75, 10, 36, 38, 5, 33, 8, 8, 8,
    ];
    /// Its quantisation by the reference: the RE8 points and the rounded bit allocations (Q7).
    const XRIQ: [i16; 72] = [
        -5, -1, -3, -3, -1, -5, -1, -1, -3, 1, -3, -1, -1, -3, 1, -3, 0, 0, -2, 2, -2, 0, 0, -2, 1,
        -1, -1, 1, -1, 1, 1, -1, 1, -1, 1, 1, -1, 1, 1, 1, 1, -1, 1, 1, 1, 1, -1, 1, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 12336, 11832, 10672, 9920, 9984, 9680, 8864, 7048,
    ];

    #[test]
    fn the_subvectors_are_quantised_with_the_gain_the_bit_budget_allows() {
        // Known answer of the reference (`AVQ_cod_fx`).
        let mut xriq = [0x5555i16; 72];
        avq_cod(&XRI, &mut xriq, 86, 8, 0);
        assert_eq!(xriq, XRIQ);
    }

    #[test]
    fn a_loud_input_with_a_large_budget_is_quantised_again_at_the_higher_scaling() {
        // Known answer of the reference (`AVQ_cod_fx`, 6 subvectors, 1000 bits, input scaling 3): the
        // bit estimate of the first pass is above 600 and within 80 percent of the budget, so the
        // energies are estimated again with a scaling one higher.
        let xri: [i16; 48] = [
            -10000, -2081, 5838, -6243, 1676, 9595, -2486, 5433, -6648, 1271, 9190, -2891, 5028,
            -7053, 866, 8785, -3296, 4623, -7458, 461, 8380, -3701, 4218, -7863, 56, 7975, -4106,
            3813, -8268, -349, 7570, -4511, 3408, -8673, -754, 7165, -4916, 3003, -9078, -1159,
            6760, -5321, 2598, -9483, -1564, 6355, -5726, 2193,
        ];
        let expected: [i16; 54] = [
            -625, -129, 365, -391, 105, 599, -155, 339, -415, 79, 575, -181, 315, -441, 55, 549,
            -206, 288, -466, 28, 524, -232, 264, -492, 4, 498, -256, 238, -516, -22, 472, -282,
            213, -541, -47, 447, -307, 187, -567, -73, 423, -333, 163, -593, -97, 397, -357, 137,
            12288, 12240, 12104, 12064, 12112, 12096,
        ];
        let mut xriq = [0x5555i16; 54];
        avq_cod(&xri, &mut xriq, 1000, 6, 3);
        assert_eq!(xriq, expected);
    }

    #[test]
    fn a_silent_input_has_an_equal_bit_allocation_per_subvector() {
        let mut xriq = [0x5555i16; 72];
        avq_cod(&[0; 64], &mut xriq, 100, 8, 0);
        assert!(xriq[..64].iter().all(|&point| point == 0));
        assert!(xriq[64..72].iter().all(|&bits| bits == xriq[64]));
    }

    #[test]
    fn the_indices_of_an_overflowing_budget_are_cleared_and_written_as_the_reference_does() {
        // Known answer of the reference (`AVQ_encmux_fx` with `extl` -1): the budget of 86 bits
        // clears the last Q1 subvector (the fifth one has no room left), and the pushed indices are
        // the unary code of the codebook number of each subvector followed by its base index and
        // Voronoi extension.
        let mut st = state();
        let mut xriq = XRIQ;
        let mut nb_bits: i16 = 86;
        let mut nq = [0i16; 8];
        avq_encmux(&mut st, -1, &mut xriq, &mut nb_bits, 8, &mut nq);
        let mut expected = XRIQ;
        expected[40..64].fill(0);
        assert_eq!(xriq, expected);
        assert_eq!(nq, [6, 4, 3, 2, 2, 0, 0, 0]);
        assert_eq!(nb_bits, 1);
        let pushed: Vec<(u16, i16)> = st
            .ind_list
            .iter()
            .filter(|indice| indice.nb_bits != -1)
            .map(|indice| (indice.value, indice.nb_bits))
            .collect();
        let values = [
            31, 0, 2431, 1, 0, 1, 1, 0, 0, 0, 1, 7, 0, 25822, 3, 0, 1179, 1, 0, 52, 1, 0, 36,
        ];
        let bits = [
            5, 1, 16, 1, 1, 1, 1, 1, 1, 1, 1, 3, 1, 16, 2, 1, 12, 1, 1, 8, 1, 1, 8,
        ];
        let expected: Vec<(u16, i16)> = values.into_iter().zip(bits).collect();
        assert_eq!(pushed, expected);
    }

    #[test]
    fn the_high_rate_extension_pushes_under_its_own_indice_ids() {
        // all Q0 subvectors: one stop bit each
        let mut xriq = [0i16; 9];
        xriq[8] = 100;
        let (mut plain, mut extension) = (state(), state());
        let (mut nb_bits, mut nq) = (40i16, [0i16; 1]);
        avq_encmux(&mut plain, -1, &mut xriq.clone(), &mut nb_bits, 1, &mut nq);
        nb_bits = 40;
        avq_encmux(
            &mut extension,
            SWB_BWE_HIGHRATE,
            &mut xriq,
            &mut nb_bits,
            1,
            &mut nq,
        );
        assert_eq!(nb_bits, 39);
        assert_eq!(plain.ind_list[IND_NQ as usize].nb_bits, 1);
        assert_eq!(plain.ind_list[IND_NQ2 as usize].nb_bits, -1);
        assert_eq!(extension.ind_list[IND_NQ2 as usize].nb_bits, 1);
        assert_eq!(extension.ind_list[IND_NQ as usize].nb_bits, -1);
    }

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
