//! TS 26.442 `lib_enc/hq_env_enc_fx.c`: coding of the HQ band-energy (norm) envelope indices
//! (TS 26.445 §5.3.4.2.2.5 and §5.3.4.2.3): the choice of the coding mode (`LCmode`) by the bits
//! each takes, and the packing of the chosen one.
//!
//! `LC mode 0` is context based Huffman coding, `1` resized Huffman (transient Huffman for the
//! transient low rate core), `2` plain Huffman and `3` raw bit packing. `diff_envelope_coding_fx`
//! is the differential coding the HQ high rate core applies before it.
//!
//! `Overflow` / `Carry`: nothing here reads them.

#![allow(clippy::needless_range_loop, clippy::explicit_counter_loop)]

use crate::evs::cnst::{
    BITS_DE_FCOMP, BITS_DE_HMODE, HTH_NORM, HUFF_THR, IND_HQ2_DENG_HMODE, IND_HQ2_DIFF_ENERGY,
    IND_LC_MODE, IND_YNRM, LOW_RATE_HQ_CORE, LOW_RATE_HQ_CORE_TRAN, LTH_NORM, NB_SFM, NORM0_BITS,
    NORMAL_HQ_CORE, NORMI_BITS, OFFSET_NORM,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::recovernorm::recovernorm;
use crate::evs::com::tools::set16;
use crate::evs::enc::diffcod::diffcod;
use crate::evs::enc::reordernorm::reordernorm;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{
    DICNLG2, HUFFNORM_E_FX, HUFFNORM_FX, HUFFNORM_N_FX, HUFFNORM_TRAN, HUFFSIZN, HUFFSIZN_E_FX,
    HUFFSIZN_N_FX, HUFFSIZN_TRAN, RESIZE_HUFFNORM_FX, RESIZE_HUFFSIZN,
};
use crate::itu::basic_ops::{add, sub};
use crate::itu::stl2009::{lshl, lshr};

/// `table[index]`; a difference index outside 0..=31 (the encoder clamps them into it) reads 0.
fn at(table: &[i16], index: i16) -> i16 {
    usize::try_from(index)
        .ok()
        .and_then(|index| table.get(index))
        .copied()
        .unwrap_or(0)
}

/// The bits of the context based coding (LC mode 0) of `difidx[1..num_sfm]` with the context
/// starting from `difidx[0]`.
fn context_bits(difidx: &[i16], num_sfm: i16) -> i16 {
    let mut hcode_l: i16 = 0;
    let mut prevj = add(difidx[0], OFFSET_NORM);
    for &j in &difidx[1..num_sfm.max(1) as usize] {
        if sub(prevj, HTH_NORM) > 0 {
            // above
            hcode_l = add(hcode_l, at(&HUFFSIZN_N_FX, sub(31, j)));
        } else if sub(prevj, LTH_NORM) < 0 {
            // less
            hcode_l = add(hcode_l, at(&HUFFSIZN_N_FX, j));
        } else {
            // equal
            hcode_l = add(hcode_l, at(&HUFFSIZN_E_FX, j));
        }
        prevj = j;
    }
    hcode_l
}

/// The `(size, code)` of the context based coding of the difference index `j` after `prevj`.
fn context_code(prevj: i16, j: i16) -> (i16, i16) {
    if sub(prevj, HTH_NORM) > 0 {
        // above
        (
            at(&HUFFSIZN_N_FX, sub(31, j)),
            at(&HUFFNORM_N_FX, sub(31, j)),
        )
    } else if sub(prevj, LTH_NORM) < 0 {
        // less
        (at(&HUFFSIZN_N_FX, j), at(&HUFFNORM_N_FX, j))
    } else {
        // equal
        (at(&HUFFSIZN_E_FX, j), at(&HUFFNORM_E_FX, j))
    }
}

/// `m` reversed over its low `r` bits.
fn bit_reverse(mut m: i16, r: i16) -> i16 {
    let mut v: i16 = 0;
    for _ in 0..r.max(0) {
        v = lshl(v, 1);
        v |= m & 1;
        m = lshr(m, 1);
    }
    v
}

/// The resized-Huffman adjustment of `difidx[2..]` from the previous difference, which the
/// estimate and the packing of LC mode 1 share: `difidx` is rebuilt from `difidx_org`; returns
/// whether it left the 0..=31 range.
fn resize_differences(difidx: &mut [i16], difidx_org: &[i16], num_sfm: i16) -> bool {
    for i in 2..num_sfm.max(0) as usize {
        if sub(difidx_org[i - 1], 17) > 0 {
            difidx[i] = add(difidx_org[i], sub(difidx_org[i - 1], 17).min(3));
            if sub(difidx[i], 31) > 0 {
                return true;
            }
        }

        if sub(difidx_org[i - 1], 13) < 0 {
            difidx[i] = add(difidx_org[i], sub(difidx_org[i - 1], 13).max(-3));
            if difidx[i] < 0 {
                return true;
            }
        }
    }
    false
}

/// The estimate of the transient low rate core (`flag_pack == 0`, `is_transient`).
fn estimate_transient(difidx: &[i16], num_sfm: i16, lc_mode: &mut i16) -> i16 {
    let mut bits: i16 = 0;
    let mut index_max: i16 = 0;
    let mut index_min: i16 = 31;
    for &value in &difidx[..num_sfm.max(0) as usize] {
        if sub(value, index_max) > 0 {
            index_max = value;
        }
        if sub(value, index_min) < 0 {
            index_min = value;
        }
    }
    if sub(index_min, 10) > 0 && sub(index_max, 22) < 0 {
        for &j in &difidx[1..num_sfm.max(1) as usize] {
            bits = add(bits, at(&HUFFSIZN_TRAN, j));
        }
    }
    *lc_mode = 0;
    // LC mode 0 = Context based coding
    let mut hcode_l = context_bits(difidx, num_sfm);
    if sub(hcode_l, bits) >= 0 && bits != 0 {
        // LC mode 1 Transient Huffman Coding
        *lc_mode = 1;
        hcode_l = bits;
    }
    hcode_l
}

/// The estimate of the other cores (`flag_pack == 0`).
fn estimate_regular(
    difidx: &mut [i16],
    num_sfm: i16,
    numnrmibits: i16,
    lc_mode: &mut i16,
    flag_hq2: i16,
    difidx_org: &mut [i16; NB_SFM as usize],
) -> i16 {
    let count = num_sfm.max(0) as usize;
    // Check bits if LC mode == 3 -> Check bits if LC mode == 0
    let mut hcode_l = context_bits(difidx, num_sfm);

    *lc_mode = 0;

    // LR-MDCT core doesn't have coding mode 2 and 3
    if flag_hq2 == NORMAL_HQ_CORE {
        // Check bits if LC mode == 1 -> Check bits if LC mode == 2
        let mut bits: i16 = 0;
        for &j in &difidx[1..count.max(1)] {
            bits = add(bits, at(&HUFFSIZN, j));
        }

        // comparing bit expenses of coding mode 2 with that of the optimal coding mode
        if sub(hcode_l, bits) > 0 {
            *lc_mode = 2;
        }
        hcode_l = hcode_l.min(bits);
    }

    // Check bits if LC mode == 2 -> Check bits if LC mode == 1
    let mut bits: i16 = 0;
    let mut index_max: i16 = 0;
    let mut index_min: i16 = 31;
    difidx_org[1..count.max(1)].copy_from_slice(&difidx[1..count.max(1)]);

    let difidx_flag = resize_differences(difidx, difidx_org, num_sfm);

    if !difidx_flag {
        for &value in &difidx[1..count.max(1)] {
            index_max = index_max.max(value);
            index_min = index_min.min(value);
        }

        let index_rad = sub(15, index_min).max(sub(index_max, 15));

        if sub(index_rad, HUFF_THR) <= 0 {
            for &j in &difidx[1..count.max(1)] {
                bits = add(bits, at(&RESIZE_HUFFSIZN, j));
            }

            // comparing bit expenses of coding mode 1 with that of coding mode 0
            if sub(hcode_l, bits) > 0 {
                *lc_mode = 1;
            }
            hcode_l = hcode_l.min(bits);
        }
    }

    // LR-MDCT core doesn't have coding mode 2 and 3
    if flag_hq2 == NORMAL_HQ_CORE {
        // comparing bit expenses of coding mode 3 with that of the optimal coding mode
        if sub(hcode_l, numnrmibits) >= 0 {
            *lc_mode = 3;
        }
        hcode_l = hcode_l.min(numnrmibits);
    }

    if (sub(*lc_mode, 1) != 0 && flag_hq2 == NORMAL_HQ_CORE) || sub(flag_hq2, LOW_RATE_HQ_CORE) == 0
    {
        difidx[2..count.max(2)].copy_from_slice(&difidx_org[2..count.max(2)]);
    }
    hcode_l
}

/// The packing of the transient low rate core (`flag_pack != 0`, `is_transient`).
fn pack_transient(st: &mut EncoderState, difidx: &[i16], num_sfm: i16, lc_mode: i16) {
    if sub(lc_mode, 1) == 0 {
        // LC mode 0 Transient Huffman Coding
        for &j in &difidx[1..num_sfm.max(1) as usize] {
            let m = at(&HUFFNORM_TRAN, j);
            let r = at(&HUFFSIZN_TRAN, j);
            push_indice(st, IND_HQ2_DIFF_ENERGY, bit_reverse(m, r) as u16, r);
        }
    } else {
        // LC mode 1 context based Coding
        let mut prevj = add(difidx[0], OFFSET_NORM);
        for &j in &difidx[1..num_sfm.max(1) as usize] {
            let (r, m) = context_code(prevj, j);
            push_indice(st, IND_HQ2_DIFF_ENERGY, m as u16, r);
            prevj = j;
        }
    }
}

/// The packing of the other cores (`flag_pack != 0`).
fn pack_regular(
    st: &mut EncoderState,
    difidx: &mut [i16],
    num_sfm: i16,
    lc_mode: i16,
    flag_hq2: i16,
    difidx_org: &mut [i16; NB_SFM as usize],
) {
    let count = num_sfm.max(1) as usize;
    if lc_mode == 0 {
        // LC mode 3 -> LC mode 0
        let mut prevj = add(difidx[0], OFFSET_NORM);
        for i in 1..count {
            let j = difidx[i];
            let (r, m) = context_code(prevj, j);

            if sub(flag_hq2, LOW_RATE_HQ_CORE) == 0 {
                push_indice(st, IND_HQ2_DIFF_ENERGY, m as u16, r);
            } else {
                push_indice(st, IND_YNRM, m as u16, r);
            }

            prevj = j;
        }
    } else if sub(lc_mode, 1) == 0 {
        if sub(flag_hq2, 1) == 0 {
            // The reference recomputes the resized differences here and then leaves them unused
            // (its final loop only reads `j`); kept for the effect on `difidx`.
            difidx_org[1..count].copy_from_slice(&difidx[1..count]);
            let difidx_flag = resize_differences(difidx, difidx_org, num_sfm);
            let _ = difidx_flag;
        }

        // LC mode 2 -> LC mode 1
        for &j in &difidx[1..count] {
            let m = at(&RESIZE_HUFFNORM_FX, j);
            let r = at(&RESIZE_HUFFSIZN, j);
            let v = bit_reverse(m, r);

            if flag_hq2 == 0 {
                push_indice(st, IND_YNRM, v as u16, r);
            } else {
                push_indice(st, IND_HQ2_DIFF_ENERGY, v as u16, r);
            }
        }
    } else if sub(lc_mode, 2) == 0 {
        // LC mode 1 -> LC mode 2
        for &j in &difidx[1..count] {
            push_indice(st, IND_YNRM, at(&HUFFNORM_FX, j) as u16, at(&HUFFSIZN, j));
        }
    } else {
        for &value in &difidx[1..count] {
            push_indice(st, IND_YNRM, value as u16, NORMI_BITS);
        }
    }
}

/// `diff_envelope_coding_fx`: the differential code `difidx` of the norm indices `ynrm` of the
/// `num_env_bands` envelope bands from `start_norm`. A transient frame codes them in the reordered
/// transient order. `ynrm` and `normqlg2` are updated to what the (limited) code decodes to.
pub fn diff_envelope_coding(
    is_transient: i16,
    num_env_bands: i16,
    start_norm: i16,
    ynrm: &mut [i16],
    normqlg2: &mut [i16],
    difidx: &mut [i16],
) {
    let mut idxbuf = [0i16; NB_SFM as usize];
    let mut normbuf = [0i16; NB_SFM as usize];

    // Differential coding for indices of quantized norms
    if is_transient != 0 {
        // Reorder quantization indices and quantized norms
        reordernorm(ynrm, normqlg2, &mut idxbuf, &mut normbuf, num_env_bands);
        diffcod(num_env_bands, &mut idxbuf, &mut difidx[1..]);
        difidx[0] = idxbuf[0];
        recovernorm(&idxbuf, ynrm, normqlg2, num_env_bands);
    } else {
        let start = start_norm.max(0) as usize;
        diffcod(num_env_bands, &mut ynrm[start..], &mut difidx[1..]);
        difidx[0] = ynrm[start];

        let tmp = add(start_norm, num_env_bands);
        for i in start..tmp.max(0) as usize {
            // `dicnlg2` has 40 entries: the indices are limited to 0..=39 by the norm quantiser
            normqlg2[i] = DICNLG2[ynrm[i].clamp(0, 39) as usize];
        }
    }
}

/// `encode_envelope_indices_fx`: with `flag_pack == 0` choose the cheapest coding mode for the
/// envelope differences `difidx` into `lc_mode` and return its bits; with `flag_pack != 0` write
/// `difidx` coded with `lc_mode` and return 0.
pub fn encode_envelope_indices(
    st: &mut EncoderState,
    num_sfm: i16,
    numnrmibits: i16,
    difidx: &mut [i16],
    lc_mode: &mut i16,
    flag_pack: i16,
    flag_hq2: i16,
    is_transient: i16,
) -> i16 {
    // The reference's `difidx_org` holds NB_SFM entries; no caller codes more bands.
    let num_sfm = num_sfm.min(NB_SFM);
    let mut difidx_org = [0i16; NB_SFM as usize];
    set16(&mut difidx_org, 0, NB_SFM);

    // LC mode index is changed to synchronize LR_MDCT signaling
    // LC mode 0 = Context based coding
    // LC mode 1 = resized huffman coding
    // LC mode 2 = normal Huffman Coding
    // LC mode 3 = bit packing
    if flag_pack == 0 {
        if is_transient != 0 && sub(flag_hq2, LOW_RATE_HQ_CORE_TRAN) == 0 {
            estimate_transient(difidx, num_sfm, lc_mode)
        } else {
            estimate_regular(
                difidx,
                num_sfm,
                numnrmibits,
                lc_mode,
                flag_hq2,
                &mut difidx_org,
            )
        }
    } else {
        if sub(flag_hq2, LOW_RATE_HQ_CORE_TRAN) == 0 || sub(flag_hq2, LOW_RATE_HQ_CORE) == 0 {
            push_indice(st, IND_HQ2_DENG_HMODE, *lc_mode as u16, BITS_DE_HMODE);
            push_indice(st, IND_HQ2_DIFF_ENERGY, difidx[0] as u16, BITS_DE_FCOMP);
        } else {
            push_indice(st, IND_LC_MODE, *lc_mode as u16, 2);
            push_indice(st, IND_YNRM, difidx[0] as u16, NORM0_BITS);
        }

        if is_transient != 0 && sub(flag_hq2, LOW_RATE_HQ_CORE_TRAN) == 0 {
            pack_transient(st, difidx, num_sfm, *lc_mode);
        } else {
            pack_regular(st, difidx, num_sfm, *lc_mode, flag_hq2, &mut difidx_org);
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_steep_fall_lowers_the_index_before_it_and_the_norms_follow() {
        let mut ynrm = [0i16, 39, 0, 0];
        let mut normqlg2 = [0i16; 4];
        let mut difidx = [0i16; 4];
        diff_envelope_coding(0, 4, 0, &mut ynrm, &mut normqlg2, &mut difidx);
        assert_eq!(ynrm, [0, 15, 0, 0]);
        assert_eq!(difidx, [0, 30, 0, 15]);
        assert_eq!(normqlg2, [DICNLG2[0], DICNLG2[15], DICNLG2[0], DICNLG2[0]]);
    }

    #[test]
    fn the_envelope_is_coded_from_the_start_norm() {
        let mut ynrm = [7i16, 7, 9, 9, 9];
        let mut normqlg2 = [0i16; 5];
        let mut difidx = [0i16; 3];
        diff_envelope_coding(0, 3, 2, &mut ynrm, &mut normqlg2, &mut difidx);
        assert_eq!(difidx, [9, 15, 15]);
        assert_eq!(normqlg2[..2], [0, 0]);
        assert_eq!(normqlg2[2..], [DICNLG2[9]; 3]);
    }

    #[test]
    fn a_transient_frame_is_coded_in_the_transient_order_and_put_back() {
        let mut ynrm: [i16; 26] = std::array::from_fn(|i| 5 + (i as i16 % 3));
        let original = ynrm;
        let mut normqlg2: [i16; 26] = std::array::from_fn(|i| DICNLG2[ynrm[i] as usize]);
        let mut difidx = [0i16; 26];
        diff_envelope_coding(1, 26, 0, &mut ynrm, &mut normqlg2, &mut difidx);
        // small steps: nothing is limited, so the indices come back as they were
        assert_eq!(ynrm, original);
        assert_eq!(
            difidx[0],
            original[crate::evs::rom::NORM_ORDER_16[0] as usize]
        );
    }
}
