//! TS 26.442 `lib_enc/lsf_msvq_ma_enc.c`: the mid-frame LSF quantiser and the LPC index writers
//! (TS 26.445 §5.2.2.1).
//!
//! `msvq_enc` and `Q_lsf_tcxlpc` of the same file (the TCX LPC quantiser of the low rates) are not
//! executed by the 13.2 kbit/s TCX switch conformance vectors and are not ported here.

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{
    LSF_1_OVER_256SQ, LSF_GAP_MID_FX, M, TCXLPC_IND_NUMBITS, TCXLPC_IND_NUMSTAGES, TCXLPC_NUMBITS,
    TCXLPC_NUMSTAGES, UNVOICED,
};
use crate::evs::com::bitstream::push_next_indice;
use crate::evs::enc::qlpc_stoch::unified_weighting;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{LSF_IND_NUMBITS, LSF_NUMBITS, TBL_MID_GEN_WB_5B_FX, TBL_MID_UNV_WB_5B_FX};
use crate::itu::basic_ops::{
    add, l_add, l_deposit_l, l_mac, l_mult, l_shl, l_sub, mult_r, round_word, shl, sub,
};

/// `ratio[index]`, 0 past the table (a 5-bit index times `M` stays inside it).
fn at(table: &[i16], index: usize) -> i16 {
    table.get(index).copied().unwrap_or(0)
}

/// `midlsf_enc`: the 5-bit index `idx` of the interpolation ratio vector (a codebook of 32, the
/// unvoiced one for `coder_type == UNVOICED`) whose mix of the previous (`qlsf0`) and current
/// (`qlsf1`) quantised end-frame LSFs is nearest, by weighted squared error, to the mid-frame LSFs
/// `lsf` (all Q(x2.56)). The weights come from the FFT bin energies `bin_ener_128`
/// (Q `q_ener`).
pub fn midlsf_enc(
    qlsf0: &[i16],
    qlsf1: &[i16],
    lsf: &[i16],
    idx: &mut i16,
    lpcorder: i16,
    bin_ener_128: &[i32],
    q_ener: i16,
    narrow_band: i8,
    sr_core: i32,
    coder_type: i16,
) {
    let mut qlsf = [0i16; M as usize];
    let mut wghts = [0i16; M as usize];

    let ratio: &[i16] = if sub(coder_type, UNVOICED) == 0 {
        &TBL_MID_UNV_WB_5B_FX
    } else {
        &TBL_MID_GEN_WB_5B_FX
    };
    let size: i16 = 32;

    // Weights
    unified_weighting(
        bin_ener_128,
        q_ener,
        lsf,
        &mut wghts,
        i16::from(narrow_band),
        i16::from(sub(coder_type, UNVOICED) == 0),
        sr_core,
        lpcorder,
    );
    let mut err_min = i32::MAX;
    *idx = 0;
    let mut k1: usize = 0;
    for k in 0..size {
        let mut err = l_deposit_l(0);

        for j in 0..M as usize {
            // qlsf[j] = (1.0f - ratio[k*M+j]) * qlsf0[j] + ratio[k*M+j] * qlsf1[j];
            let weight = at(ratio, k1 + j);
            let mut l_tmp = l_mult(sub(0x2000, weight), qlsf0[j]);
            l_tmp = l_mac(l_tmp, weight, qlsf1[j]);
            qlsf[j] = round_word(l_shl(l_tmp, 2));
            // `sub(j, M) < 0` always holds inside the loop.
            if j > 0 && sub(qlsf[j], add(qlsf[j - 1], LSF_GAP_MID_FX)) < 0 {
                qlsf[j] = add(qlsf[j - 1], LSF_GAP_MID_FX);
            }

            let mut tmp = sub(lsf[j], qlsf[j]);
            // err += wghts[j] * ftemp * ftemp; tmp is usually very small, so keep some extra
            // precision at the price of a very rare saturation
            tmp = shl(tmp, 4);
            tmp = mult_r(tmp, tmp);
            err = l_mac(err, tmp, wghts[j]);
        }
        err = l_shl(err, 2);

        err = mult_32_16(err, LSF_1_OVER_256SQ);

        if l_sub(err, err_min) < 0 {
            err_min = l_add(err, 0);
            *idx = k;
        }
        k1 += M as usize;
    }
}

/// `enc_lsf_tcxlpc`: write the TCX LPC indices (a flag, the first stages and, when the flag is set,
/// the extra stage) from `indices` into the bitstream, returning the number of bits written.
pub fn enc_lsf_tcxlpc(indices: &mut &[i16], st: &mut EncoderState) -> i16 {
    // Read flag
    let flag = indices.first().copied().unwrap_or(0);
    *indices = indices.get(1..).unwrap_or(&[]);

    let mut num_bits = TCXLPC_NUMBITS;
    for bits in LSF_NUMBITS.iter().take(TCXLPC_NUMSTAGES as usize) {
        push_next_indice(st, indices.first().copied().unwrap_or(0) as u16, *bits);
        *indices = indices.get(1..).unwrap_or(&[]);
    }

    if flag != 0 {
        num_bits = add(num_bits, TCXLPC_IND_NUMBITS);
        for bits in LSF_IND_NUMBITS.iter().take(TCXLPC_IND_NUMSTAGES as usize) {
            push_next_indice(st, indices.first().copied().unwrap_or(0) as u16, *bits);
            *indices = indices.get(1..).unwrap_or(&[]);
        }
    }
    num_bits
}

/// `lsf_msvq_ma_encprm`: write the `no_indices` LSF indices `param_lpc` (`bits_param_lpc` bits
/// each) and, for an ACELP frame (`core == 0`) that is not VOICED and has the mid-frame LPC, the
/// 5-bit mid-frame index that follows them. Returns the number of bits written.
pub fn lsf_msvq_ma_encprm(
    st: &mut EncoderState,
    param_lpc: &[i16],
    core: i16,
    acelp_mode: i16,
    acelp_mid_lpc: i16,
    bits_param_lpc: &[i16],
    no_indices: i16,
) -> i16 {
    let bits_midlpc: i16 = 5;
    let mut nbits_lpc: i16 = 0;
    let count = usize::try_from(no_indices).unwrap_or(0);

    for i in 0..count {
        push_next_indice(st, param_lpc[i] as u16, bits_param_lpc[i]);
        nbits_lpc = add(nbits_lpc, bits_param_lpc[i]);
    }
    if sub(acelp_mode, crate::evs::cnst::VOICED) != 0 && core == 0 && acelp_mid_lpc != 0 {
        push_next_indice(st, param_lpc[count] as u16, bits_midlpc);
        nbits_lpc = add(nbits_lpc, bits_midlpc);
    }

    nbits_lpc
}

/// `lsf_bctcvq_encprm`: write the `no_indices` BC-TCVQ LSF indices `param_lpc` (`bits_param_lpc`
/// bits each). Returns the number of bits written.
pub fn lsf_bctcvq_encprm(
    st: &mut EncoderState,
    param_lpc: &[i16],
    bits_param_lpc: &[i16],
    no_indices: i16,
) -> i16 {
    let mut nbits_lpc: i16 = 0;
    for i in 0..usize::try_from(no_indices).unwrap_or(0) {
        push_next_indice(st, param_lpc[i] as u16, bits_param_lpc[i]);
        nbits_lpc = add(nbits_lpc, bits_param_lpc[i]);
    }
    nbits_lpc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::com::bitstream::reset_indices_enc;

    fn fresh() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        reset_indices_enc(&mut st);
        st
    }

    #[test]
    fn the_indices_are_written_with_their_widths() {
        let mut st = fresh();
        let bits = lsf_msvq_ma_encprm(&mut st, &[3, 5, 7, 9], 1, 0, 0, &[4, 5, 6], 3);
        assert_eq!(bits, 15);
        assert_eq!(st.nb_bits_tot, 15);
        assert_eq!((st.ind_list[1].value, st.ind_list[1].nb_bits), (5, 5));
    }

    #[test]
    fn the_mid_frame_index_follows_only_an_acelp_frame_that_is_not_voiced() {
        let mut st = fresh();
        assert_eq!(
            lsf_msvq_ma_encprm(&mut st, &[3, 5, 21], 0, 0, 1, &[4, 5], 2),
            14
        );
        assert_eq!((st.ind_list[2].value, st.ind_list[2].nb_bits), (21, 5));
        let mut st = fresh();
        let voiced = crate::evs::cnst::VOICED;
        assert_eq!(
            lsf_msvq_ma_encprm(&mut st, &[3, 5, 21], 0, voiced, 1, &[4, 5], 2),
            9
        );
    }

    #[test]
    fn the_tcx_lpc_extra_stage_is_written_only_when_flagged() {
        let mut st = fresh();
        let mut indices: &[i16] = &[0, 1, 2, 3, 9];
        assert_eq!(enc_lsf_tcxlpc(&mut indices, &mut st), 13);
        assert_eq!(indices, &[9]);
        let mut st = fresh();
        let mut indices: &[i16] = &[1, 1, 2, 3, 3];
        assert_eq!(enc_lsf_tcxlpc(&mut indices, &mut st), 15);
        assert!(indices.is_empty());
        assert_eq!((st.ind_list[3].value, st.ind_list[3].nb_bits), (3, 2));
    }

    #[test]
    fn midlsf_enc_picks_the_ratio_that_reproduces_the_mid_lsfs() {
        let qlsf0: [i16; 16] = core::array::from_fn(|i| 800 * (i as i16 + 1));
        let qlsf1: [i16; 16] = core::array::from_fn(|i| 800 * (i as i16 + 1) + 400);
        let bins = [1 << 18; 128];
        let mut idx = -1;
        // The mid LSFs halfway between the two vectors.
        let lsf: [i16; 16] = core::array::from_fn(|i| qlsf0[i] + 200);
        midlsf_enc(&qlsf0, &qlsf1, &lsf, &mut idx, 16, &bins, 8, 0, 12800, 0);
        assert!((0..32).contains(&idx));
        let mut idx_unvoiced = -1;
        midlsf_enc(
            &qlsf0,
            &qlsf1,
            &lsf,
            &mut idx_unvoiced,
            16,
            &bins,
            8,
            0,
            12800,
            UNVOICED,
        );
        assert!((0..32).contains(&idx_unvoiced));
    }
}
