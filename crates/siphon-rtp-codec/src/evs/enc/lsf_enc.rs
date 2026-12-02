//! TS 26.442 `lib_enc/lsf_enc_fx.c`: LSF quantisation of the primary-mode encoder (TS 26.445
//! §5.2.2.1): the frame-end quantiser (safety-net or predictive multi-stage VQ with a lattice VQ
//! stage, BC-TCVQ for VOICED at 16 kHz, a CNG quantiser for SID frames) and the mid-frame
//! interpolation-ratio quantiser.
//!
//! The reference's `st->mem_AR_fx`, `st->mem_MA_fx`, `st->Bin_E_fx`, `st->streaklimit_fx` and
//! `st->pstreaklen_fx` arguments of `lsf_end_enc_fx` are the state's own fields; here the caller
//! copies them out and back (see [`lsf_enc`]), which is the same because nothing in
//! `lsf_end_enc_fx` reads them through `st`.

pub mod bctcvq;

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{
    ACELP_CORE, AUDIO, GENERIC, HQ_CORE, IND_ISF_0_0, IND_ISF_0_1, IND_LSF,
    IND_LSF_PREDICTOR_SELECT_BIT, IND_MID_FRAME_LSF_INDEX, INT_FS_16K, INT_FS_16K_FX, INT_FS_FX,
    LEN_INDICE, LSFMBEST, LSF_1_OVER_256SQ, LSF_BITS_CNG, LSF_GAP_MID_FX, L_FFT, L_FRAME,
    L_FRAME16K, M, MAX_VQ_STAGES, MODE1_LSF_GAP_FX, MU_MA_FX, NB, OP_LOOP_THR_HVO, PREFERSFNET_FX,
    QSCALE, SFNETLOWLIMIT_NB, SFNETLOWLIMIT_WB, SID_2K40, STAB_FAC_LIMIT_FX, START_CNG, STREAKLEN,
    STREAKMULT_FX, UNVOICED, VOICED, VOICED_CLAS, WB_LIMIT_LSF_FX,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::int_lsp::int_lsp4;
use crate::evs::com::lsf_tools::{
    find_pred_mode, lsf2lsp, lsf_allocate, lsf_stab, lsp2lsf, reorder_lsf, vq_dec_lvq,
};
use crate::evs::com::tools::{maximum_32, minimum_32, sort, vr_add, vr_subt};
use crate::evs::dec::lsf_dec::lsf_bit_alloc_idx;
use crate::evs::enc::fec_enc::fec_lsf_estim_enc;
use crate::evs::enc::gp_clip::gp_clip_test_lsf;
use crate::evs::enc::mslvq_enc::{index_lvq, mslvq, mslvq_cng};
use crate::evs::enc::qlpc_stoch::unified_weighting;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{
    BC_TCVQ_BIT_ALLOC_40B, CB_LSF_FX, CB_P_LSF_FX, CNG_SN1_FX, LSF_BITS_TBL, MID_LSF_BITS_TBL,
    MIN_LAT_BITS_PRED_FX, MIN_LAT_BITS_SN_FX, MODEMEANS_FX, OFFSET_IN_LVQ_MODE_PRED_FX,
    OFFSET_IN_LVQ_MODE_SN_FX, OFFSET_LVQ_MODES_PRED_FX, OFFSET_LVQ_MODES_SN_FX, POW2,
    PREDICTORS_FX, QUANTIZERS_FX, QUANTIZERS_P_FX, TBL_MID_GEN_WB_2B_FX, TBL_MID_GEN_WB_5B_FX,
    TBL_MID_UNV_WB_4B_FX, TBL_MID_UNV_WB_5B_FX, TBL_MID_VOI_WB_1B_FX, TBL_MID_VOI_WB_4B_FX,
    TBL_MID_VOI_WB_5B_FX,
};
use crate::itu::basic_ops::{
    abs_s, add, l_add, l_deposit_l, l_mac, l_mult, l_shl, l_shr, l_sub, mult, mult_r, norm_s,
    round_word, shl, shr, sub,
};
use crate::itu::stl2009::l_mult0;

use self::bctcvq::qlsf_arsn_tcvq_enc_16k;

/// `MSVQ_MAXCNT`: the maximum number of swaps in the inner loop of the first VQ stages.
const MSVQ_MAXCNT: i16 = 3000;
/// `MAXINT32`.
const MAXINT32: i32 = i32::MAX;
const ORDER: usize = M as usize;
const CANDIDATES: usize = LSFMBEST as usize;
const STAGES: usize = MAX_VQ_STAGES as usize;

/// The number of words of the `lpc_param` / `bits_param_lpc` outputs of the MODE2 path.
pub const MODE2_PARAMETERS: usize = 12;

/// The MODE2 outputs of [`lsf_end_enc`] (`lpc_param`, `no_indices`, `bits_param_lpc`); the
/// reference passes NULL for all three unless `mode2_flag` is set.
pub struct Mode2Output<'a> {
    /// `lpc_param`: the quantisation indices.
    pub lpc_param: &'a mut [i16; MODE2_PARAMETERS],
    /// `no_indices`: how many indices were written.
    pub no_indices: &'a mut i16,
    /// `bits_param_lpc`: the bits of each index.
    pub bits_param_lpc: &'a mut [i16; MODE2_PARAMETERS],
}

/// The memories of the LSF quantiser that `lsf_end_enc_fx` updates (`mem_AR`, `mem_MA`,
/// `streaklimit`, `pstreaklen`).
pub struct LsfQuantizerMemory<'a> {
    /// `mem_AR`: quantiser memory of the AR model.
    pub mem_ar: &'a mut [i16; ORDER],
    /// `mem_MA`: quantiser memory of the MA model.
    pub mem_ma: &'a mut [i16; ORDER],
    /// `streaklimit`: multiplier to limit consecutive predictive usage (Q15).
    pub streaklimit: &'a mut i16,
    /// `pstreaklen`: length of the current predictive mode streak.
    pub pstreaklen: &'a mut i16,
}

/// `table[index]`, 0 past either end (indices the reference does not range-check).
fn at(table: &[i16], index: i32) -> i16 {
    usize::try_from(index)
        .ok()
        .and_then(|index| table.get(index))
        .copied()
        .unwrap_or(0)
}

/// `x = x + y` over `M` values, `Vr_add` with the reference's in-place call.
fn vr_add_in_place(x: &mut [i16], y: &[i16]) {
    let mut previous = [0i16; ORDER];
    previous.copy_from_slice(&x[..ORDER]);
    vr_add(&previous, y, x, M);
}

/// A row of a table of per-mode vectors (`ModeMeans_fx[mode]`, `Predictors_fx[mode]`): the `M`
/// values, or zeros for a mode outside the table (the reference's -1 "no predictive mode").
fn mode_row(table: &[&'static [i16]], mode: i16) -> &'static [i16] {
    static ZERO: [i16; ORDER] = [0; ORDER];
    usize::try_from(mode)
        .ok()
        .and_then(|mode| table.get(mode))
        .copied()
        .filter(|row| row.len() >= ORDER)
        .unwrap_or(&ZERO)
}

/// `lsf_enc_fx`: quantise the LSP vector `lsp_new` (Q15) of the frame end, with the mid-frame
/// vector `lsp_mid` (Q15) and the LP coefficients `aq` (Q12, four subframes) following from the
/// quantised ones.
///
/// `lsf_new` receives the quantised LSFs (x2.56), `lsp_new` the quantised LSPs and `st.stab_fac`
/// the LSF stability factor (Q15; the reference's `stab_fac` argument is always that field).
/// A SID frame (`core_brate == SID_2K40`) returns after the frame-end quantisation, leaving
/// `lsp_mid`, `aq` and `st.stab_fac` alone (the reference's caller passes NULL for the first
/// two there; they may then be empty slices).
pub fn lsf_enc(
    st: &mut EncoderState,
    l_frame: i16,
    coder_type: i16,
    lsf_new: &mut [i16],
    lsp_new: &mut [i16],
    lsp_mid: &mut [i16],
    aq: &mut [i16],
    nb_acelp_frames: i16,
    q_new: i16,
) {
    let mut n_bits: i16 = 0;
    let mut force_sf: i16 = 0;
    let mut fec_lsf = [0i16; ORDER];

    // initialize
    let mut int_fs = INT_FS_16K_FX;
    if sub(l_frame, L_FRAME) == 0 {
        int_fs = INT_FS_FX;
    }

    // convert LSPs to LSFs
    lsp2lsf(lsp_new, lsf_new, M, i32::from(int_fs));

    // check resonance for pitch clipping algorithm
    gp_clip_test_lsf(lsf_new, &mut st.clip_var, 0);

    // Find the number of bits for LSF quantization
    if l_sub(st.core_brate, i32::from(SID_2K40)) == 0 {
        n_bits = LSF_BITS_CNG;
    } else if st.nelp_mode == 0 && st.ppp_mode == 0 {
        n_bits = at(&LSF_BITS_TBL, lsf_bit_alloc_idx(st.core_brate, coder_type));
    } else if sub(st.nelp_mode, 1) == 0 {
        n_bits = 30;
        if sub(st.bwidth, NB) == 0 {
            n_bits = 32;
        }
    } else if sub(st.ppp_mode, 1) == 0 {
        n_bits = 26;
    }

    // first three ACELP frames after an HQ frame shall be processed only with safety-net quantizer
    if sub(nb_acelp_frames, 3) < 0 {
        force_sf = 1;
    }

    // in case of unstable filter in decoder FEC, choose safety-net to help FEC
    if sub(st.next_force_safety_net, 1) == 0 {
        force_sf = 1;
        st.next_force_safety_net = 0;
    }

    // Frame end LSF quantization
    let lsf_in = {
        let mut copy = [0i16; ORDER];
        copy.copy_from_slice(&lsf_new[..ORDER]);
        copy
    };
    let (mut mem_ar, mut mem_ma) = (st.mem_ar, st.mem_ma);
    let (mut streaklimit, mut pstreaklen) = (st.streaklimit, st.pstreaklen);
    let bin_e = st.bin_e;
    let (bwidth, core_brate, coder_type_raw) = (st.bwidth, st.core_brate, st.coder_type_raw);
    lsf_end_enc(
        st,
        &lsf_in,
        lsf_new,
        &mut LsfQuantizerMemory {
            mem_ar: &mut mem_ar,
            mem_ma: &mut mem_ma,
            streaklimit: &mut streaklimit,
            pstreaklen: &mut pstreaklen,
        },
        n_bits,
        coder_type,
        bwidth,
        &bin_e,
        add(add(q_new, QSCALE), -2),
        i32::from(int_fs),
        core_brate,
        force_sf,
        0,
        None,
        coder_type_raw,
    );
    st.mem_ar = mem_ar;
    st.mem_ma = mem_ma;
    st.streaklimit = streaklimit;
    st.pstreaklen = pstreaklen;

    // convert quantized LSFs back to LSPs
    lsf2lsp(lsf_new, lsp_new, M, i32::from(int_fs));

    if sub(st.last_core, HQ_CORE) == 0 && sub(st.core, ACELP_CORE) == 0 {
        // don't use old LSF values if this is the first ACELP frame after HQ frames
        st.lsf_old.copy_from_slice(&lsf_new[..ORDER]);
    }
    if l_sub(st.core_brate, i32::from(SID_2K40)) == 0 {
        // return if SID frame (conversion to A(z) done in the calling function)
        return;
    }

    // FEC - enforce safety-net in the next frame in case of unstable filter
    if sub(st.last_l_frame, st.l_frame) != 0 {
        // FEC - in case of core switching, use old LSFs
        st.lsfoldbfi1 = st.lsf_old;
        st.lsfoldbfi0 = st.lsf_old;
        st.lsf_adaptive_mean = st.lsf_old;
    }

    fec_lsf_estim_enc(st, st.l_frame, &mut fec_lsf);

    // in case of FEC in decoder - calculate LSF stability
    let stab = lsf_stab(lsf_new, &fec_lsf, 0, st.l_frame);

    // If decoder FEC frame may be unstable force safety-net usage
    // (the reference has two branches setting the same flag, joined here)
    let unstable = sub(stab, STAB_FAC_LIMIT_FX) < 0;
    if (sub(st.l_frame, L_FRAME16K) == 0 && unstable && sub(coder_type, GENERIC) == 0)
        || (unstable
            && (sub(st.clas, VOICED_CLAS) == 0
                || (sub(st.clas, VOICED_CLAS) < 0 && sub(coder_type, AUDIO) == 0)))
    {
        st.next_force_safety_net = 1;
    }

    // FEC - update adaptive LSF mean vector
    for i in 0..ORDER {
        let mut l_tmp = l_mult(lsf_new[i], 10922); // Q(x2.56+16)
        l_tmp = l_mac(l_tmp, st.lsfoldbfi1[i], 10922); // Q(x2.56+16)
        l_tmp = l_mac(l_tmp, st.lsfoldbfi0[i], 10922); // Q(x2.56+16)
        st.lsf_adaptive_mean[i] = round_word(l_tmp); // Q(x2.56)
    }

    // FEC - update LSF memories
    st.lsfoldbfi1 = st.lsfoldbfi0;
    st.lsfoldbfi0.copy_from_slice(&lsf_new[..ORDER]);

    // Mid-frame LSF encoding, LSP interpolation and conversion of LSPs to A(z)
    if st.rate_switching_reset != 0 {
        // extrapolation in case of unstable LSF convert
        st.lsp_old.copy_from_slice(&lsp_new[..ORDER]);
        st.lsf_old.copy_from_slice(&lsf_new[..ORDER]);
    }
    // Mid-frame LSF encoding
    let lsp_old = st.lsp_old;
    let mut bin_e_old = st.bin_e_old;
    lsf_mid_enc(
        st,
        int_fs,
        &lsp_old,
        lsp_new,
        lsp_mid,
        coder_type,
        bwidth,
        core_brate,
        &mut bin_e_old,
        &bin_e,
        add(add(q_new, QSCALE), -2),
        st.ppp_mode,
        st.nelp_mode,
    );
    st.bin_e_old = bin_e_old;

    if sub(st.last_core, HQ_CORE) == 0 && sub(st.core, ACELP_CORE) == 0 {
        // don't use old LSP/LSF values if this is the first ACELP frame after HQ frames
        st.lsp_old.copy_from_slice(&lsp_mid[..ORDER]);
        lsp2lsf(lsp_mid, &mut st.lsf_old, M, i32::from(int_fs));
    }

    // LSP interpolation and conversion of LSPs to A(z)
    int_lsp4(l_frame, &st.lsp_old, lsp_mid, lsp_new, aq, M, 0);

    // Check LSF stability (distance between old LSFs and current LSFs)
    st.stab_fac = lsf_stab(lsf_new, &st.lsf_old, 0, st.l_frame);
}

/// `lsfq_CNG_fx`: LSF quantiser of SID frames (29 bits: 4 for the VQ, 25 for the LVQ). The
/// sampling rate of the LP-CNG frame follows from the last LSF: above `WB_LIMIT_LSF_FX` it is
/// 16 kHz, otherwise 12.8 kHz carrying NB or WB data.
fn lsfq_cng(st: &mut EncoderState, lsf: &[i16], wghts: &[i16], qlsf: &mut [i16]) {
    let mut idx_cv: i16 = 0;
    let mut idx_lvq = [0i16; 3];
    let mut dd = [0i16; ORDER];
    let mut ddq = [0i16; ORDER];
    let mut idx_lead_cng = [0i16; 2];
    let mut idx_scale_cng = [0i16; 2];

    // quantize first stage with 4 bits
    let (first_cb, last_cb): (i16, i16) = if sub(lsf[ORDER - 1], WB_LIMIT_LSF_FX) > 0 {
        (0, 6) // 16kHz sampled LSF vector
    } else {
        (6, M) // 12.8kHz sampled LSF vector
    };

    let mut min_dist = l_add(MAXINT32, 0);
    for i in first_cb..last_cb {
        let row = &CNG_SN1_FX[i as usize * ORDER..(i as usize + 1) * ORDER];
        let tmp = sub(row[0], shl(lsf[0], 1)); // x2.56
                                               // Q8 + x2.56 - Q15 + x2.56 = Q-7 + x2.56 + x2.56
        let mut dist = mult_32_16(l_mult0(wghts[0], row[0]), tmp);
        for j in 1..ORDER {
            let mut tmp = sub(row[j], lsf[j]);
            tmp = sub(tmp, lsf[j]);
            dist = l_add(dist, mult_32_16(l_mult0(wghts[j], row[j]), tmp));
        }
        if l_sub(dist, min_dist) < 0 {
            min_dist = dist; // Q-4
            idx_cv = i;
        }
    }

    // calculate difference
    let codebook = &CNG_SN1_FX[idx_cv as usize * ORDER..(idx_cv as usize + 1) * ORDER];
    for i in 0..ORDER {
        dd[i] = sub(lsf[i], codebook[i]); // x2.56
    }

    // quantize the difference with LVQ; `ddq` stays zero where no lattice vector beats the origin
    mslvq_cng(
        idx_cv,
        &dd,
        qlsf,
        &mut ddq,
        &mut idx_lead_cng,
        &mut idx_scale_cng,
        wghts,
        st.no_scales.as_flattened(),
    );

    index_lvq(
        &ddq,
        &idx_lead_cng,
        &idx_scale_cng,
        add(START_CNG, idx_cv),
        &mut idx_lvq,
        st.offset_scale1.as_flattened(),
        st.offset_scale2.as_flattened(),
        st.no_scales.as_flattened(),
    );
    vr_add_in_place(qlsf, codebook);

    // write the VQ index to the bitstream
    push_indice(st, IND_ISF_0_0, idx_cv as u16, 4);

    // write the LVQ index to the bitstream
    push_indice(st, IND_ISF_0_1, idx_lvq[0] as u16, LEN_INDICE);
    push_indice(
        st,
        IND_ISF_0_1,
        idx_lvq[1] as u16,
        LSF_BITS_CNG - 4 - LEN_INDICE,
    );
}

/// `qlsf_Mode_Select_fx`: whether the safety-net quantiser (1) or the predictive one (0) is
/// selected, from the weighted energy of the prediction residual `pred1` (x2.56) against the
/// open-loop threshold scaled by `streaklimit` (Q15).
fn qlsf_mode_select(w: &[i16], pred1: &[i16], streaklimit: i16, op_loop_thr: i32) -> i16 {
    let mut pred_pow2 = [0i16; ORDER];

    // calculate the prediction residual
    let mut cl: i16 = 0;
    for &value in &pred1[..ORDER] {
        cl = cl.max(abs_s(value));
    }
    let mut cs = norm_s(cl);
    let mut en: i32 = 0;
    for i in 0..ORDER {
        pred_pow2[i] = shl(pred1[i], cs);
        en = l_mac(en, mult(pred_pow2[i], shl(w[i], 2)), pred_pow2[i]); // 2.56*2.56 at Q-4
    }

    cs = shl(cs, 1);
    en = l_shr(en, cs);
    let temp32 = mult_32_16(op_loop_thr, streaklimit);

    // choose the mode
    i16::from(l_sub(en, temp32) > 0)
}

/// The safety-net or predictive lattice tables of `vq_lvq_lsf_enc`.
struct LvqChoice {
    stage_codebooks: &'static [&'static [i16]],
    mode_glb: i16,
}

/// `vq_enc_lsf_lvq`'s codebook selection: the stage codebooks of `mode` and its global lattice
/// mode index for the lattice level count `levels` of the last stage.
fn lvq_choice(pred_flag: i16, mode: i16, levels: i16) -> LvqChoice {
    let mode_index = i32::from(mode);
    if pred_flag == 0 {
        // safety net
        let start = at(&CB_LSF_FX, mode_index);
        // `offset_in_lvq_mode_SN_fx[mode][levels - min_lat_bits_SN_fx[mode]]`, indexed flat as the
        // 2-D table is in the reference
        let column = sub(levels, at(&MIN_LAT_BITS_SN_FX, mode_index));
        let offset_in = at(
            OFFSET_IN_LVQ_MODE_SN_FX.as_flattened(),
            mode_index * OFFSET_IN_LVQ_MODE_SN_FX[0].len() as i32 + i32::from(column),
        );
        LvqChoice {
            stage_codebooks: QUANTIZERS_FX
                .get(usize::try_from(start).unwrap_or(usize::MAX)..)
                .unwrap_or(&[]),
            mode_glb: add(at(&OFFSET_LVQ_MODES_SN_FX, mode_index), offset_in),
        }
    } else {
        // predictive
        let start = at(&CB_P_LSF_FX, mode_index);
        let column = sub(levels, at(&MIN_LAT_BITS_PRED_FX, mode_index));
        let offset_in = at(
            OFFSET_IN_LVQ_MODE_PRED_FX.as_flattened(),
            mode_index * OFFSET_IN_LVQ_MODE_PRED_FX[0].len() as i32 + i32::from(column),
        );
        LvqChoice {
            stage_codebooks: QUANTIZERS_P_FX
                .get(usize::try_from(start).unwrap_or(usize::MAX)..)
                .unwrap_or(&[]),
            mode_glb: add(at(&OFFSET_LVQ_MODES_PRED_FX, mode_index), offset_in),
        }
    }
}

/// `first_VQstages`: the `LSFMBEST` best paths of an M-best search through the first
/// `stages_vq` stages of the multi-stage VQ codebooks `cb`, for the vector `u` (prediction and
/// mean removed) weighted by `w`. `max_inner` limits the number of swaps of the inner loop. The
/// indices of the best paths (`LSFMBEST` rows of `stages_vq`) go to `indices_vq_stage`.
fn first_vq_stages(
    cb: &[&[i16]],
    u: &[i16],
    levels: &[i16],
    stages_vq: i16,
    w: &[i16],
    n: i16,
    max_inner: i16,
    indices_vq_stage: &mut [i16],
) {
    let stages = stages_vq as usize;
    let dim = n as usize;
    let max_c = CANDIDATES;
    if stages > STAGES || dim > ORDER {
        return;
    }
    let mut resid_buf = [0i16; 2 * CANDIDATES * ORDER];
    let mut dist_buf = [0i32; 2 * CANDIDATES];
    let mut idx_buf = [0i16; 2 * CANDIDATES * STAGES];
    let mut parents = [0usize; CANDIDATES];
    let mut counter: i16 = 0;

    // Offsets of the previous (parent) and current node in the buffers (parent node is
    // indexed [0], current node is indexed [1])
    let (mut indices_0, mut indices_1) = (0usize, max_c * stages);
    let (mut resid_0, mut resid_1) = (0usize, max_c * dim);
    let (mut dist_0, mut dist_1) = (0usize, max_c);

    // Set up inital distance vector
    let mut l_tmp = l_deposit_l(0);
    for j in 0..dim {
        let mut l_tmp1 = l_shl(l_mult0(u[j], w[j]), 7); // x2.56 + Q8 + Q7
        l_tmp1 = mult_32_16(l_tmp1, u[j]); // x2.56 + Q15 + x2.56 - Q15
        l_tmp = l_add(l_tmp, l_tmp1); // Q0 + x2.56 + x2.56
    }
    dist_buf[dist_1..dist_1 + max_c].fill(l_tmp);

    // Set up initial error (residual) vectors
    for c in 0..max_c {
        resid_buf[resid_1 + c * dim..resid_1 + (c + 1) * dim].copy_from_slice(&u[..dim]);
    }

    // Loop over all stages
    let mut m = 1usize;
    for s in 0..stages {
        // the codebook of this stage
        let cb_stage: &[i16] = cb.get(s).copied().unwrap_or(&[]);
        let mut cbp = 0usize;

        // swap pointers to parent and current nodes
        std::mem::swap(&mut indices_0, &mut indices_1);
        std::mem::swap(&mut resid_0, &mut resid_1);
        std::mem::swap(&mut dist_0, &mut dist_1);

        // p_max points to maximum distortion node (worst of best)
        let mut p_max = 0usize;

        // set distortions to a large value
        dist_buf[dist_1..dist_1 + max_c].fill(MAXINT32);

        for j in 0..at(levels, s as i32) {
            // compute weighted codebook element and its energy
            let mut tmp = [0i16; ORDER];
            for c2 in 0..dim {
                tmp[c2] = shl(mult(w[c2], at(cb_stage, (cbp + c2) as i32)), 2); // Q8 + x2.56 - Q15 + Q2
            }

            let mut en = l_mult(at(cb_stage, cbp as i32), tmp[0]);
            for (c2, &weighted) in tmp.iter().enumerate().take(dim).skip(1) {
                en = l_mac(en, at(cb_stage, (cbp + c2) as i32), weighted); // x2.56 + x2.56 + Q-5 + Q1
            }
            cbp += dim;

            // iterate over all parent nodes
            for c in 0..m {
                let p_tmp = resid_0 + c * dim;
                let mut l_tmp = l_mult(resid_buf[p_tmp], tmp[0]);
                for c2 in 1..dim {
                    l_tmp = l_mac(l_tmp, resid_buf[p_tmp + c2], tmp[c2]);
                }

                l_tmp = l_add(dist_buf[dist_0 + c], l_sub(en, l_shl(l_tmp, 1)));

                if l_sub(l_tmp, dist_buf[dist_1 + p_max]) <= 0 {
                    // replace worst
                    dist_buf[dist_1 + p_max] = l_tmp;
                    idx_buf[indices_1 + p_max * stages + s] = j;
                    parents[p_max] = c;

                    // limit number of times inner loop is entered
                    if sub(counter, max_inner) < 0 {
                        counter = add(counter, 1);
                        let mut f_tmp = 0;
                        let current = &dist_buf[dist_1..dist_1 + max_c];
                        if sub(counter, max_inner) < 0 {
                            // find new worst
                            p_max = maximum_32(current, max_c as i16, &mut f_tmp) as usize;
                        } else {
                            // find minimum distortion
                            p_max = minimum_32(current, max_c as i16, &mut f_tmp) as usize;
                        }
                    }
                }
            }
        }

        // Compute error vectors for each node
        let mut cs = 0usize;
        for (c, &parent_node) in parents.iter().enumerate() {
            // subtract codebook entry from the residual vector of the parent node
            let destination = resid_1 + c * dim;
            let parent = resid_0 + parent_node * dim;
            resid_buf.copy_within(parent..parent + dim, destination);
            let mut previous = [0i16; ORDER];
            previous[..dim].copy_from_slice(&resid_buf[destination..destination + dim]);
            let entry = usize::try_from(idx_buf[indices_1 + cs + s]).unwrap_or(0) * dim;
            let mut codevector = [0i16; ORDER];
            for (k, value) in codevector[..dim].iter_mut().enumerate() {
                *value = at(cb_stage, (entry + k) as i32);
            }
            vr_subt(
                &previous,
                &codevector,
                &mut resid_buf[destination..destination + dim],
                n,
            );

            // get indices that were used for parent node
            let parent_indices = indices_0 + parent_node * stages;
            idx_buf.copy_within(parent_indices..parent_indices + s, indices_1 + cs);
            cs += stages;
        }

        m = max_c;
    }

    indices_vq_stage[..max_c * stages]
        .copy_from_slice(&idx_buf[indices_1..indices_1 + max_c * stages]);
}

/// `vq_lvq_lsf_enc`: multi-stage VQ with a lattice VQ on the last stage, for the vector `u`
/// (prediction and mean removed) of the safety-net (`pred_flag == 0`) or predictive quantiser of
/// `mode`. The best of `LSFMBEST` first-stage paths is chosen on the weighted error of the
/// ascending-sorted quantised vector (spectral distortion). The VQ indices go to `idx` followed by
/// the three lattice index words; `resq` receives the quantised prediction residual and `lsfq`
/// the quantised LSF vector. Returns the weighted error of the chosen path.
fn vq_lvq_lsf_enc(
    pred_flag: i16,
    mode: i16,
    u: &[i16],
    levels: &[i16],
    stages: i16,
    w: &[i16],
    idx: &mut [i16],
    lsf: &[i16],
    pred: &[i16],
    p_offset_scale1: &[i32],
    p_offset_scale2: &[i32],
    p_no_scales: &[i16],
    resq: &mut [i16],
    lsfq: &mut [i16],
) -> i32 {
    let mut cand = [[0i16; ORDER]; CANDIDATES];
    let mut indices_first_vq = [0i16; CANDIDATES * STAGES];
    let mut e = [0i32; CANDIDATES];
    let mut quant = [[0i16; ORDER]; CANDIDATES];
    let mut lat_cv = [[0i16; ORDER]; CANDIDATES];
    let mut idx_lead = [[0i16; 2]; CANDIDATES];
    let mut idx_scale = [[0i16; 2]; CANDIDATES];
    let mut diff = [0i16; ORDER];
    let mut dd = [0i16; ORDER];

    let stages_vq = sub(stages, 1);
    let stage_count = usize::try_from(stages_vq).unwrap_or(0).min(STAGES);

    // Codebook selection
    let choice = lvq_choice(pred_flag, mode, at(levels, i32::from(stages_vq)));
    let cb = choice.stage_codebooks;
    let mode_glb = choice.mode_glb;
    let stage_codebook = |stage: usize, index: i16| -> [i16; ORDER] {
        let mut vector = [0i16; ORDER];
        let start = usize::try_from(index).unwrap_or(0) * ORDER;
        for (k, value) in vector.iter_mut().enumerate() {
            *value = cb
                .get(stage)
                .map_or(0, |table| at(table, (start + k) as i32));
        }
        vector
    };
    if stages_vq > 0 {
        // first VQ stages
        first_vq_stages(
            cb,
            u,
            levels,
            stages_vq,
            w,
            M,
            MSVQ_MAXCNT,
            &mut indices_first_vq,
        );
    }

    for i in 0..CANDIDATES {
        cand[i].copy_from_slice(&pred[..ORDER]);
        for (j, slot) in idx.iter_mut().enumerate().take(stage_count) {
            *slot = indices_first_vq[i * stage_count + j];
        }

        for (j, &index) in idx.iter().enumerate().take(stage_count) {
            let codevector = stage_codebook(j, index);
            vr_add_in_place(&mut cand[i], &codevector);
        }

        // LVQ quantization
        vr_subt(lsf, &cand[i], &mut dd, M);
        mslvq(
            &dd,
            &mut quant[i],
            &mut lat_cv[i],
            &mut idx_lead[i],
            &mut idx_scale[i],
            w,
            mode,
            mode_glb,
            pred_flag,
            p_no_scales,
        );
        vr_add_in_place(&mut cand[i], &quant[i]);

        // arrange the LSF candidate vector prior to selection to an ascending order
        sort(&mut cand[i], 0, M - 1);

        // calculate the spectral distortion using weighted MSE of sorted LSF vector
        vr_subt(&cand[i], lsf, &mut diff, M);
        for value in &mut diff {
            *value = shl(*value, 4);
        }
        // (2.56 + Q5 + Q10 - Q15) + 2.56 + Q5 + Q1 = 2.56 + 2.56 + Q6
        let mut l_tmp = l_mult(mult(diff[0], shl(w[0], 1)), diff[0]);
        for j in 1..ORDER {
            l_tmp = l_mac(l_tmp, mult(diff[j], shl(w[j], 1)), diff[j]);
        }
        e[i] = l_tmp;
    }

    // find the optimal candidate
    let mut l_ftmp = 0;
    let c2 = minimum_32(&e, CANDIDATES as i16, &mut l_ftmp) as usize;
    resq[..ORDER].fill(0);
    for j in 0..stage_count {
        idx[j] = indices_first_vq[c2 * stage_count + j];
        let codevector = stage_codebook(j, idx[j]);
        vr_add_in_place(resq, &codevector);
    }
    vr_add_in_place(resq, &quant[c2]); // quantized prediction residual
    lsfq[..ORDER].copy_from_slice(&cand[c2]);
    index_lvq(
        &lat_cv[c2],
        &idx_lead[c2],
        &idx_scale[c2],
        mode_glb,
        &mut idx[stage_count..],
        p_offset_scale1,
        p_offset_scale2,
        p_no_scales,
    );

    e[c2]
}

/// `lsf_end_enc_fx`: quantise the LSF vector `lsf` (x2.56, 0..6400 Hz) of a frame end with
/// `n_bits_in` bits into `qlsf` (x2.56), pushing the indices to the bitstream (or, with `mode2`,
/// into its arrays). `bin_ener` are the FFT bin energies (Q `q_ener`, 2 x 128 bins), `int_fs` the
/// internal sampling rate and `memory` the quantiser memories it updates. A SID frame
/// (`core_brate == SID_2K40`) uses the CNG quantiser. `force_sf` forces the safety-net quantiser
/// where the coder type allows, `rf_flag` is the channel-aware mode flag, and `coder_type_raw`
/// tells VOICED from GENERIC at 16 kHz.
pub fn lsf_end_enc(
    st: &mut EncoderState,
    lsf: &[i16],
    qlsf: &mut [i16],
    memory: &mut LsfQuantizerMemory,
    n_bits_in: i16,
    coder_type_org: i16,
    bwidth: i16,
    bin_ener: &[i32],
    q_ener: i16,
    int_fs: i32,
    core_brate: i32,
    force_sf: i16,
    rf_flag: i16,
    mode2: Option<Mode2Output>,
    coder_type_raw: i16,
) {
    let mut idx0 = [0i16; STAGES + 3]; // codebook indices of the safety-net quantizer
    let mut idx1 = [0i16; STAGES + 3]; // codebook indices of the predictive quantizer
    let mut indice = [0i16; STAGES + 3]; // indices for the vector de-quantizer
    let (mut mode_lvq, mut mode_lvq_p) = (0i16, 0i16);
    let (mut bits0, mut bits1) = ([0i16; STAGES], [0i16; STAGES]);
    let mut tmp = [0i16; ORDER]; // target vector (mean and prediction removed)
    let mut pred0 = [0i16; ORDER]; // prediction of the safety-net quantizer (usually the mean)
    let mut pred1 = [0i16; ORDER]; // prediction of the predictive quantizer
    let mut pred2 = [0i16; ORDER];
    let mut wghts = [0i16; ORDER];
    let (mut stages0, mut stages1) = (0i16, 0i16);
    let (mut levels0, mut levels1) = ([0i16; STAGES], [0i16; STAGES]);
    let mut tmp2 = [0i16; ORDER];
    let mut tmp1 = [0i16; ORDER];
    let mut lsfq = [0i16; 2 * ORDER];
    let mut resq = [0i16; 2 * ORDER];
    let mut tcq_idx0 = [0i16; ORDER + 2]; // indices of the VQ-TCQ quantizer
    let mut safety_net: i16;

    let mut n_bits = n_bits_in;
    // Update LSF coder_type for LSF quantizer for some special cases
    let coder_type: i16;
    if sub(coder_type_org, GENERIC) == 0
        && l_sub(int_fs, i32::from(INT_FS_16K)) == 0
        && rf_flag == 0
        && mode2.is_none()
    {
        if sub(coder_type_raw, VOICED) == 0 {
            coder_type = VOICED; // Reflect Inactive mode
        } else {
            n_bits = sub(n_bits, 1); // This is for real Generic
            coder_type = coder_type_org;
        }
    } else {
        coder_type = coder_type_org;
    }

    // Calculate the number of stages and levels for each stage based on allowed bit budget.
    // Set absolute threshold for codebook-type decision logic depending on signal bandwidth
    let abs_threshold = if sub(bwidth, NB) == 0 {
        l_add(SFNETLOWLIMIT_NB, 0)
    } else {
        l_add(SFNETLOWLIMIT_WB, 0)
    };
    // Calculate LSF weighting coefficients
    unified_weighting(
        &bin_ener[usize::from(L_FFT as u16) / 2..],
        q_ener,
        lsf,
        &mut wghts,
        i16::from(sub(bwidth, NB) == 0),
        i16::from(sub(coder_type, UNVOICED) == 0),
        int_fs,
        M,
    );

    // LSF quantization of SID frames
    if l_sub(core_brate, i32::from(SID_2K40)) == 0 {
        lsfq_cng(st, lsf, &wghts, qlsf);
        sort(qlsf, 0, M - 1);
        reorder_lsf(qlsf, MODE1_LSF_GAP_FX, M, int_fs);

        return;
    }
    // Find allowed predictor mode for current coder_type. (SN only (0), SN/AR switched (2) or MA
    // predictive (1)
    let predmode = find_pred_mode(
        coder_type,
        bwidth,
        int_fs,
        &mut mode_lvq,
        &mut mode_lvq_p,
        st.total_brate,
    );

    // Calculate number of stages and levels for each stage based on the allowed bit allocation
    // (subtract one bit for LSF predictor selection)
    lsf_allocate(
        sub(n_bits, shr(predmode, 1)),
        mode_lvq,
        mode_lvq_p,
        &mut stages0,
        &mut stages1,
        &mut levels0,
        &mut levels1,
        &mut bits0,
        &mut bits1,
    );

    // LSF quantization of all other frames but SID frames: select safety-net or predictive mode
    // for mem_MA update
    let mode_means = mode_row(&MODEMEANS_FX, mode_lvq);
    for i in 0..ORDER {
        pred1[i] = add(mode_means[i], mult_r(MU_MA_FX, memory.mem_ma[i]));
    }
    if predmode == 0 {
        // Subtract only mean
        pred0.copy_from_slice(&mode_means[..ORDER]);
        vr_subt(lsf, &pred0, &mut tmp, M);

        // LVQ quantization (safety-net only)
        // (Err[0] is not read in this mode)
        vq_lvq_lsf_enc(
            0,
            mode_lvq,
            &tmp,
            &levels0,
            stages0,
            &wghts,
            &mut idx0,
            lsf,
            &pred0,
            st.offset_scale1.as_flattened(),
            st.offset_scale2.as_flattened(),
            st.no_scales.as_flattened(),
            &mut resq,
            &mut lsfq,
        );
        safety_net = 1;
        *memory.pstreaklen = 0; // predictive LSF quantizer streak is ended with safety-net
    } else if sub(predmode, 1) == 0 {
        // only MA prediction
        vr_subt(lsf, &pred1, &mut tmp1, M);
        // (Err[1] is not read in this mode)
        vq_lvq_lsf_enc(
            2,
            mode_lvq_p,
            &tmp1,
            &levels1,
            stages1,
            &wghts,
            &mut idx1,
            lsf,
            &pred1,
            st.offset_scale1_p.as_flattened(),
            st.offset_scale2_p.as_flattened(),
            st.no_scales_p.as_flattened(),
            &mut resq,
            &mut lsfq,
        );

        safety_net = 0;
    } else {
        // Adaptive scaling factor (multiplier) is updated in order to reduce the amount of
        // consecutive predictive frames in case of possible frame erasure. AR-predictive usage
        // for VOICED mode is allowed to be higher than other modes.
        if (sub(*memory.pstreaklen, STREAKLEN + 3) > 0 && sub(coder_type, VOICED) == 0)
            || (sub(*memory.pstreaklen, STREAKLEN) > 0 && sub(coder_type, VOICED) != 0)
        {
            // update the adaptive scaling factor to become smaller with increasing number of
            // concecutive predictive frames
            *memory.streaklimit = mult(*memory.streaklimit, STREAKMULT_FX);
        }

        if *memory.pstreaklen == 0 {
            // reset the consecutive AR-predictor multiplier
            *memory.streaklimit = 32767; // 1.0 in Q15
        }

        // quantization error of the safety-net (0) and predictive (1) quantizers
        let mut err = [MAXINT32; 2];
        let predictors = mode_row(&PREDICTORS_FX, mode_lvq_p);
        // VOICED_WB@16kHz
        if l_sub(int_fs, i32::from(INT_FS_16K)) == 0 && sub(coder_type, VOICED) == 0 {
            // Subtract mean and AR prediction
            pred0.copy_from_slice(&mode_means[..ORDER]);
            // subtract only mean
            vr_subt(lsf, &pred0, &mut tmp, M);

            for i in 0..ORDER {
                // subtract mean and AR prediction
                pred2[i] = mult(predictors[i], sub(memory.mem_ar[i], pred0[i]));
                tmp2[i] = sub(tmp[i], pred2[i]);
                pred2[i] = add(pred2[i], pred0[i]);
            }

            // select safety_net or predictive
            safety_net = qlsf_mode_select(&wghts, &tmp2, *memory.streaklimit, OP_LOOP_THR_HVO);
            if sub(force_sf, 1) == 0 {
                safety_net = 1;
            }

            if safety_net != 0 {
                // Safety-net - BC-TCQ quantization : SN
                // (Err[0] is not read after the BC-TCQ quantizer)
                qlsf_arsn_tcvq_enc_16k(
                    &tmp,
                    &mut lsfq,
                    &mut tcq_idx0,
                    &wghts,
                    sub(n_bits, 1),
                    safety_net,
                );
                *memory.pstreaklen = 0;
            } else {
                // predictive - BC-TCQ quantization : AR
                // (Err[1] is not read after the BC-TCQ quantizer)
                qlsf_arsn_tcvq_enc_16k(
                    &tmp2,
                    &mut lsfq,
                    &mut tcq_idx0,
                    &wghts,
                    sub(n_bits, 1),
                    safety_net,
                );
                *memory.pstreaklen = add(*memory.pstreaklen, 1);
            }
        } else {
            // all other frames (not VOICED@16kHz): subtract mean and AR prediction
            pred0.copy_from_slice(&mode_means[..ORDER]);
            // subtract only mean
            vr_subt(lsf, &pred0, &mut tmp, M);

            for i in 0..ORDER {
                // subtract mean and AR prediction
                pred2[i] = add(
                    pred0[i],
                    mult(predictors[i], sub(memory.mem_ar[i], pred0[i])),
                );
                tmp2[i] = sub(lsf[i], pred2[i]);
            }

            // safety-net
            err[0] = vq_lvq_lsf_enc(
                0,
                mode_lvq,
                &tmp,
                &levels0,
                stages0,
                &wghts,
                &mut idx0,
                lsf,
                &pred0,
                st.offset_scale1.as_flattened(),
                st.offset_scale2.as_flattened(),
                st.no_scales.as_flattened(),
                &mut resq,
                &mut lsfq,
            );
            // Predictive quantizer is calculated only if it can be selected
            if force_sf == 0 || l_sub(err[0], abs_threshold) > 0 {
                err[1] = vq_lvq_lsf_enc(
                    2,
                    mode_lvq_p,
                    &tmp2,
                    &levels1,
                    stages1,
                    &wghts,
                    &mut idx1,
                    lsf,
                    &pred2,
                    st.offset_scale1_p.as_flattened(),
                    st.offset_scale2_p.as_flattened(),
                    st.no_scales_p.as_flattened(),
                    &mut resq[ORDER..],
                    &mut lsfq[ORDER..],
                );
            }
            // Select whether to use safety-net (non-predictive) or predictive LSF quantizer. The
            // decision is based on following: if the non-predictive (safety-net) quantization
            // error (Err[0]) is low enough (spectral distortion is low) it is selected, or if the
            // predictively quantized error (Err[1]) is by at least adaptive margin smaller than
            // non-predictive quantizer, or if in case of frame erasure the resulting concealed
            // predictive LSF would be unstable safety-net is selected
            if force_sf != 0
                || l_sub(
                    mult_32_16(err[0], *memory.streaklimit),
                    l_add(err[1], mult_32_16(err[1], PREFERSFNET_FX)),
                ) < 0
                || l_sub(err[0], abs_threshold) < 0
            {
                safety_net = 1;
                *memory.pstreaklen = 0; // Reset the consecutive predictive frame counter
            } else {
                safety_net = 0; // Increase the consecutive predictive frame counter by one
                *memory.pstreaklen = add(*memory.pstreaklen, 1);
            }
        }
    }

    // Write indices to array
    lsf_end_enc_indices(
        st,
        mode2,
        coder_type,
        coder_type_org,
        int_fs,
        predmode,
        safety_net,
        n_bits,
        &LsfIndexSets {
            stages0,
            stages1,
            idx0: &idx0,
            idx1: &idx1,
            bits0: &bits0,
            bits1: &bits1,
            tcq_idx0: &tcq_idx0,
        },
        &mut indice,
    );

    // De-quantize encoded LSF vector
    let voiced_16k = sub(coder_type, VOICED) == 0 && l_sub(int_fs, i32::from(INT_FS_16K)) == 0;
    if safety_net != 0 {
        // Safety-net
        if voiced_16k {
            // BC-TCQ
            memory.mem_ma.copy_from_slice(&lsfq[..ORDER]);
            vr_add(&lsfq, &pred0, qlsf, M);
        } else {
            let last_levels = at(&levels0, i32::from(stages0) - 1);
            vq_dec_lvq(
                1,
                qlsf,
                &mut indice,
                stages0,
                M,
                mode_lvq,
                last_levels,
                st.offset_scale1.as_flattened(),
                st.offset_scale2.as_flattened(),
                st.offset_scale1_p.as_flattened(),
                st.offset_scale2_p.as_flattened(),
                st.no_scales.as_flattened(),
                st.no_scales_p.as_flattened(),
            );

            vr_add_in_place(qlsf, &pred0);
            vr_subt(qlsf, &pred1, memory.mem_ma, M);
        }
    } else if voiced_16k {
        // BC-TCVQ
        memory.mem_ma.copy_from_slice(&lsfq[..ORDER]);
        vr_add(&lsfq, &pred2, qlsf, M);
    } else {
        // LVQ
        let last_levels = at(&levels1, i32::from(stages1) - 1);
        vq_dec_lvq(
            0,
            qlsf,
            &mut indice,
            stages1,
            M,
            mode_lvq_p,
            last_levels,
            st.offset_scale1.as_flattened(),
            st.offset_scale2.as_flattened(),
            st.offset_scale1_p.as_flattened(),
            st.offset_scale2_p.as_flattened(),
            st.no_scales.as_flattened(),
            st.no_scales_p.as_flattened(),
        );
        if sub(predmode, 1) == 0 {
            memory.mem_ma.copy_from_slice(&qlsf[..ORDER]);
            vr_add_in_place(qlsf, &pred1);
        } else {
            vr_add_in_place(qlsf, &pred2);
            vr_subt(qlsf, &pred1, memory.mem_ma, M);
        }
    }

    // Sort the quantized vector to ascending order
    sort(qlsf, 0, M - 1);

    // Verify stability by adding minimum separation
    reorder_lsf(qlsf, MODE1_LSF_GAP_FX, M, int_fs);

    // Update AR-predictor memories
    memory.mem_ar.copy_from_slice(&qlsf[..ORDER]);
}

/// The indices and stage structures of the two quantisers, for [`lsf_end_enc_indices`].
struct LsfIndexSets<'a> {
    stages0: i16,
    stages1: i16,
    idx0: &'a [i16; STAGES + 3],
    idx1: &'a [i16; STAGES + 3],
    bits0: &'a [i16; STAGES],
    bits1: &'a [i16; STAGES],
    tcq_idx0: &'a [i16; ORDER + 2],
}

/// The "write indices to array" part of `lsf_end_enc_fx`: push the chosen quantiser's indices
/// to the bitstream, or hand them to the MODE2 arrays; `indice` receives the VQ indices for the
/// de-quantiser.
fn lsf_end_enc_indices(
    st: &mut EncoderState,
    mode2: Option<Mode2Output>,
    coder_type: i16,
    coder_type_org: i16,
    int_fs: i32,
    predmode: i16,
    safety_net: i16,
    n_bits: i16,
    sets: &LsfIndexSets,
    indice: &mut [i16; STAGES + 3],
) {
    let voiced_16k = sub(coder_type, VOICED) == 0 && l_sub(int_fs, i32::from(INT_FS_16K)) == 0;
    let (stages, idx, bits) = if safety_net != 0 {
        (sets.stages0, sets.idx0, sets.bits0)
    } else {
        (sets.stages1, sets.idx1, sets.bits1)
    };

    let Some(mode2) = mode2 else {
        // write coder_type bit for VOICED@16kHz or GENERIC@16kHz
        if sub(coder_type_org, GENERIC) == 0 && l_sub(int_fs, i32::from(INT_FS_16K)) == 0 {
            // VOICED = 2 and GENERIC = 3, so "coder_type - 2" means VOICED = 0 and GENERIC = 1
            push_indice(
                st,
                IND_LSF_PREDICTOR_SELECT_BIT,
                sub(coder_type, 2) as u16,
                1,
            );
        }

        // write predictor selection bit
        if sub(predmode, 2) == 0 {
            push_indice(st, IND_LSF_PREDICTOR_SELECT_BIT, safety_net as u16, 1);
        }

        if voiced_16k {
            // BC-TCVQ (only for VOICED@16kHz)
            for i in 0..(ORDER / 2 + 3) {
                push_indice(
                    st,
                    IND_LSF,
                    sets.tcq_idx0[1 + i] as u16,
                    BC_TCVQ_BIT_ALLOC_40B[1 + i],
                );
            }
        } else {
            let mut cumleft = n_bits;
            if sub(predmode, 2) == 0 {
                // subtract predictor selection bit
                cumleft = sub(n_bits, 1);
            }

            let stage_count = usize::try_from(sub(stages, 1)).unwrap_or(0).min(STAGES);
            let mut i = 0usize;
            while i < stage_count {
                indice[i] = idx[i];
                let num_bits = bits[i];
                cumleft -= num_bits;
                push_indice(st, IND_LSF, indice[i] as u16, num_bits);
                i += 1;
            }

            while cumleft > 0 && i < indice.len() {
                indice[i] = idx[i];

                let num_bits = if sub(cumleft, LEN_INDICE) > 0 {
                    LEN_INDICE
                } else {
                    cumleft
                };

                cumleft = sub(cumleft, num_bits);
                push_indice(st, IND_LSF, indice[i] as u16, num_bits);
                i += 1;
            }
        }
        return;
    };

    // MODE2: hand the indices to the caller. The lattice index is returned in two words
    // (`ENDLSF_NBITS` = 31 bits: 15 + 16), as the reference's only MODE2 caller quantises. With a
    // bit budget that makes it three words the reference's `indice[stages + 1]` is never set before
    // the de-quantiser reads it (an uninitialised local); here it reads as zero.
    let Mode2Output {
        lpc_param,
        no_indices,
        bits_param_lpc,
    } = mode2;
    if voiced_16k {
        // BC-TCVQ (only for VOICED@16kHz): number of quantization indices
        *no_indices = 10;
        lpc_param[..10].copy_from_slice(&sets.tcq_idx0[..10]);
        bits_param_lpc[..10].copy_from_slice(&BC_TCVQ_BIT_ALLOC_40B[..10]);
        return;
    }

    // Number of quantization indices; there are 31 bits
    let stage_count = usize::try_from(stages).unwrap_or(0).min(STAGES);
    *no_indices = add(stages, 1);
    lpc_param[..stage_count].copy_from_slice(&idx[..stage_count]);
    indice[..stage_count].copy_from_slice(&idx[..stage_count]);
    bits_param_lpc[..stage_count].copy_from_slice(&bits[..stage_count]);
    lpc_param[stage_count] = idx[stage_count];
    indice[stage_count] = idx[stage_count];
    let last = stage_count.saturating_sub(1);
    bits_param_lpc[last] = LEN_INDICE;
    bits_param_lpc[stage_count] = sub(bits[last], LEN_INDICE);
    if sub(predmode, 2) == 0 {
        for i in (1..=usize::try_from(*no_indices).unwrap_or(0)).rev() {
            lpc_param[i] = lpc_param[i - 1];
            bits_param_lpc[i] = bits_param_lpc[i - 1];
        }
        lpc_param[0] = safety_net; // put the safety net info on the last param
        bits_param_lpc[0] = 1;
        *no_indices = add(*no_indices, 1);
    }
}

/// `FFT_Mid_Interpol_16k_fx`: the bin energies of the mid-frame (average of the previous frame's
/// `bin_ener_old` and the current `bin_ener`, 128 bins) into `bin_ener_mid`, and the memory
/// update `bin_ener_old = bin_ener`.
fn fft_mid_interpol_16k(bin_ener_old: &mut [i32], bin_ener: &[i32], bin_ener_mid: &mut [i32]) {
    for i in 0..L_FFT as usize / 2 {
        // Interpolation
        bin_ener_mid[i] = l_shr(l_add(bin_ener_old[i], bin_ener[i]), 1);

        // Memory update
        bin_ener_old[i] = bin_ener[i];
    }
}

/// `lsf_mid_enc_fx`: mid-frame LSF quantisation, an interpolation-ratio codebook between the
/// quantised LSPs `qlsp0` (frame beginning) and `qlsp1` (frame end) chosen on the weighted
/// distance to the unquantised mid-frame vector `lsp`, which receives the quantised one.
/// `bin_ener_old` (128 bins) is updated, `bin_ener` is the current 2 x 128 bins (Q `q_ener`).
fn lsf_mid_enc(
    st: &mut EncoderState,
    int_fs: i16,
    qlsp0: &[i16],
    qlsp1: &[i16],
    lsp: &mut [i16],
    coder_type: i16,
    bwidth: i16,
    core_brate: i32,
    bin_ener_old: &mut [i32],
    bin_ener: &[i32],
    q_ener: i16,
    ppp_mode: i16,
    nelp_mode: i16,
) {
    let mut lsf = [0i16; ORDER];
    let mut qlsf = [0i16; ORDER];
    let mut qlsf1 = [0i16; ORDER];
    let mut qlsf0 = [0i16; ORDER];
    let mut wghts = [0i16; ORDER];
    let mut bin_ener_mid = [0i32; L_FFT as usize / 2];
    let (mut nb_bits, mut size): (i16, i16) = (0, 0);
    let mut ratio: &[i16] = &[];
    let sampling_rate = i32::from(int_fs);

    // convert LSPs to LSFs
    lsp2lsf(lsp, &mut lsf, M, sampling_rate);
    lsp2lsf(qlsp0, &mut qlsf0, M, sampling_rate);
    lsp2lsf(qlsp1, &mut qlsf1, M, sampling_rate);

    // calculate weights
    fft_mid_interpol_16k(
        bin_ener_old,
        &bin_ener[L_FFT as usize / 2..],
        &mut bin_ener_mid,
    );

    // LSF weighting
    unified_weighting(
        &bin_ener_mid,
        q_ener,
        &lsf,
        &mut wghts,
        i16::from(sub(bwidth, NB) == 0),
        i16::from(sub(coder_type, UNVOICED) == 0),
        sampling_rate,
        M,
    );
    // codebook selection, number of bits, size of the codebook
    if ppp_mode == 0 && nelp_mode == 0 {
        nb_bits = at(&MID_LSF_BITS_TBL, lsf_bit_alloc_idx(core_brate, coder_type));

        // codebook selection. A bit count the reference has no codebook for leaves `ratio` NULL
        // there, which it would dereference; the empty table reads as zeros here.
        if sub(coder_type, VOICED) == 0 {
            match nb_bits {
                5 => ratio = &TBL_MID_VOI_WB_5B_FX,
                4 => ratio = &TBL_MID_VOI_WB_4B_FX,
                _ => {}
            }
        } else if sub(coder_type, UNVOICED) == 0 {
            ratio = &TBL_MID_UNV_WB_5B_FX;
        } else {
            // GENERIC, TRANSITION, AUDIO and INACTIVE
            match nb_bits {
                5 => ratio = &TBL_MID_GEN_WB_5B_FX,
                2 => ratio = &TBL_MID_GEN_WB_2B_FX,
                _ => {}
            }
        }

        size = POW2.get(nb_bits as usize).copied().unwrap_or(0) as i16;
    } else if sub(ppp_mode, 1) == 0 {
        ratio = &TBL_MID_VOI_WB_1B_FX;
        nb_bits = 1;
        size = 2;
    } else if sub(nelp_mode, 1) == 0 {
        ratio = &TBL_MID_UNV_WB_4B_FX;
        nb_bits = 4;
        size = 16;
    }

    // qlsf[j] = (1.0f - ratio[k*M+j]) * qlsf0[j] + ratio[k*M+j] * qlsf1[j]
    let interpolate = |qlsf: &mut [i16; ORDER], k1: usize| {
        for j in 0..ORDER {
            let ratio_j = at(ratio, (k1 + j) as i32);
            let mut l_tmp = l_mult(sub(0x2000, ratio_j), qlsf0[j]);
            l_tmp = l_mac(l_tmp, ratio_j, qlsf1[j]);
            qlsf[j] = round_word(l_shl(l_tmp, 2));

            if j > 0 && sub(qlsf[j], add(qlsf[j - 1], LSF_GAP_MID_FX)) < 0 {
                qlsf[j] = add(qlsf[j - 1], LSF_GAP_MID_FX);
            }
        }
    };

    // loop over codevectors
    let mut err_min = MAXINT32;
    let mut idx: i16 = 0;
    let mut k1 = 0usize;
    for k in 0..size {
        let mut err = l_deposit_l(0);

        // the quantised vector with the spacing applied as it goes, and its weighted distance
        for j in 0..ORDER {
            let ratio_j = at(ratio, (k1 + j) as i32);
            let mut l_tmp = l_mult(sub(0x2000, ratio_j), qlsf0[j]);
            l_tmp = l_mac(l_tmp, ratio_j, qlsf1[j]);
            qlsf[j] = round_word(l_shl(l_tmp, 2));

            if j > 0 && sub(qlsf[j], add(qlsf[j - 1], LSF_GAP_MID_FX)) < 0 {
                qlsf[j] = add(qlsf[j - 1], LSF_GAP_MID_FX);
            }

            let mut tmp = sub(lsf[j], qlsf[j]);
            // err += wghts[j] * ftemp * ftemp; tmp is usually very small, we can have some extra
            // precision with very rare saturation
            tmp = shl(tmp, 4);
            tmp = mult_r(tmp, tmp);
            err = l_mac(err, tmp, shl(wghts[j], 2));
        }
        err = mult_32_16(err, LSF_1_OVER_256SQ);

        if l_sub(err, err_min) < 0 {
            err_min = l_add(err, 0);
            idx = k;
        }
        k1 += ORDER;
    }

    // calculate the quantized LSF vector
    interpolate(&mut qlsf, idx as usize * ORDER);

    reorder_lsf(&mut qlsf, LSF_GAP_MID_FX, M, sampling_rate);

    // convert LSFs back to LSPs
    lsf2lsp(&qlsf, lsp, M, sampling_rate);
    push_indice(st, IND_MID_FRAME_LSF_INDEX, idx as u16, nb_bits);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mid_frame_energies_are_the_average_and_update_the_memory() {
        let mut old = [0i32; 128];
        let mut current = [0i32; 128];
        old[0] = 100;
        current[0] = 300;
        old[127] = i32::MAX;
        current[127] = i32::MAX;
        let mut mid = [0i32; 128];
        fft_mid_interpol_16k(&mut old, &current, &mut mid);
        assert_eq!(mid[0], 200);
        // the sum saturates before the halving
        assert_eq!(mid[127], i32::MAX / 2);
        assert_eq!(old[0], 300);
        assert_eq!(old[127], i32::MAX);
    }

    #[test]
    fn a_small_prediction_residual_selects_the_predictive_quantiser() {
        let weights = [1024i16; ORDER];
        let small = [10i16; ORDER];
        let large = [3000i16; ORDER];
        assert_eq!(
            qlsf_mode_select(&weights, &small, 32767, OP_LOOP_THR_HVO),
            0
        );
        assert_eq!(
            qlsf_mode_select(&weights, &large, 32767, OP_LOOP_THR_HVO),
            1
        );
        // a shrunken limit moves the threshold down
        assert_eq!(qlsf_mode_select(&weights, &small, 0, OP_LOOP_THR_HVO), 1);
    }

    #[test]
    fn the_first_stages_keep_the_two_best_paths() {
        // two stages of four 16-dimensional codevectors, each a constant
        let stage0: Vec<i16> = (0..4).flat_map(|j| [100 * j as i16; ORDER]).collect();
        let stage1: Vec<i16> = (0..4).flat_map(|j| [10 * j as i16; ORDER]).collect();
        let cb: [&[i16]; 2] = [&stage0, &stage1];
        let u = [212i16; ORDER];
        let w = [512i16; ORDER];
        let mut indices = [0i16; CANDIDATES * 2];
        first_vq_stages(&cb, &u, &[4, 4], 2, &w, M, MSVQ_MAXCNT, &mut indices);
        // the best path is 200 + 10: stage 0 entry 2, stage 1 entry 1
        let paths: Vec<(i16, i16)> = indices.chunks(2).map(|pair| (pair[0], pair[1])).collect();
        assert!(paths.contains(&(2, 1)), "{paths:?}");
        assert_eq!(paths.len(), CANDIDATES);
    }

    #[test]
    fn a_mode_outside_the_tables_does_not_panic() {
        // the reference would index past its tables; the offsets read as zero here
        let choice = lvq_choice(0, 99, 5);
        assert_eq!(choice.mode_glb, 0);
        let choice = lvq_choice(2, -1, 5);
        assert_eq!(choice.mode_glb, 0);
    }

    #[test]
    fn the_in_place_vector_add_adds_element_wise() {
        let mut x = [1i16; ORDER];
        let y = [2i16; ORDER];
        vr_add_in_place(&mut x, &y);
        assert_eq!(x, [3i16; ORDER]);
    }
}
