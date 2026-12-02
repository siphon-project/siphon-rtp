//! TS 26.442 `lib_enc/lsf_msvq_ma_enc.c`: the mid-frame LSF quantiser and the LPC index writers
//! (TS 26.445 §5.2.2.1).
//!
//! `msvq_enc` and `Q_lsf_tcxlpc` are the multi-stage search and the TCX LPC quantiser of the
//! low-rate / MODE2 TCX frames.

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{
    INT_FS_FX, KMAXC, LSFMBEST_MAX, LSF_1_OVER_256SQ, LSF_GAP_MID_FX, M, MAX_32,
    MAX_VQ_STAGES_USED, MU_MA_FX, M_MAX, TCXLPC_IND_NUMBITS, TCXLPC_IND_NUMSTAGES, TCXLPC_LSF_GAP,
    TCXLPC_NUMBITS, TCXLPC_NUMSTAGES, UNVOICED,
};
use crate::evs::com::basop_util::find_index_of_min_word32;
use crate::evs::com::bitstream::push_next_indice;
use crate::evs::com::lsf_msvq_ma::lsf_ind_is_active;
use crate::evs::com::lsf_tools::{
    depack_4_values, e_lpc_lsf_lsp_conversion, msvq_dec, reorder_lsf,
};
use crate::evs::enc::qlpc_stoch::unified_weighting;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{
    LSF_CODEBOOK, LSF_DIMS, LSF_IND_CODEBOOK, LSF_IND_DIMS, LSF_IND_NUMBITS, LSF_IND_NUMLEVELS,
    LSF_IND_OFFS, LSF_MEANS, LSF_NUMBITS, LSF_NUMLEVELS, LSF_OFFS, TBL_MID_GEN_WB_5B_FX,
    TBL_MID_UNV_WB_5B_FX,
};
use crate::itu::basic_ops::{
    add, l_add, l_deposit_l, l_mac, l_mult, l_shl, l_sub, mult, mult_r, round_word, shl, sub,
};
use crate::CodecError;

/// `ratio[index]`, 0 past the table (a 5-bit index times `M` stays inside it).
fn at(table: &[i16], index: usize) -> i16 {
    table.get(index).copied().unwrap_or(0)
}

/// `depack_mul_values`: the weighted codebook vector `tmp[0..n]` (`w[i] * 4 * value`, Q15
/// product) of the packed codebook row starting at `cbp_at` of `cb` (four values in three words),
/// and its energy.
fn depack_mul_values(tmp: &mut [i16], w: &[i16], cb: &[i16], cbp_at: usize, n: i16) -> i32 {
    let mut en = l_add(0, 0);
    let mut i: usize = 0;
    while i < usize::try_from(n).unwrap_or(0) {
        let base = cbp_at + 3 * (i / 4);
        let values = depack_4_values(at(cb, base), at(cb, base + 1), at(cb, base + 2));
        for (offset, value) in values.into_iter().enumerate() {
            tmp[i + offset] = mult_r(shl(w[i + offset], 2), value);
            en = l_mac(en, value, tmp[i + offset]);
        }
        i += 4;
    }
    en
}

/// `depack_sub_values`: `p_tmp[0..n] = p1[0..n] - codebook vector` (3Q12, x1.28) of the packed
/// codebook row starting at `cbp_at` of `cb`.
fn depack_sub_values(p_tmp: &mut [i16], p1: &[i16], cb: &[i16], cbp_at: usize, n: i16) {
    let mut j: usize = 0;
    while j < usize::try_from(n).unwrap_or(0) {
        let base = cbp_at + 3 * (j / 4);
        let values = depack_4_values(at(cb, base), at(cb, base + 1), at(cb, base + 2));
        for (offset, value) in values.into_iter().enumerate() {
            p_tmp[j + offset] = sub(p1[j + offset], value);
        }
        j += 4;
    }
}

/// `msvq_enc_find_p_max_8`: unrolled search of the index of the largest distance among 8 (the
/// first of equal ones). The reference allows the comparisons to saturate: the values compared
/// only order the candidates.
fn msvq_enc_find_p_max_8(dist: &[i32]) -> usize {
    let mut p_max = 0;
    for candidate in 1..8 {
        if l_sub(dist[candidate], dist[p_max]) > 0 {
            p_max = candidate;
        }
    }
    p_max
}

/// `msvq_enc_find_p_max_6`: [`msvq_enc_find_p_max_8`] over 6 distances.
fn msvq_enc_find_p_max_6(dist: &[i32]) -> usize {
    let mut p_max = 0;
    for candidate in 1..6 {
        if l_sub(dist[candidate], dist[p_max]) > 0 {
            p_max = candidate;
        }
    }
    p_max
}

/// The previous (shared) and the current (mutable) one of the two node sets.
fn node_sets<T, const L: usize>(sets: &mut [[T; L]; 2], current: usize) -> (&[T; L], &mut [T; L]) {
    let [first, second] = sets;
    if current == 0 {
        (&*second, first)
    } else {
        (&*first, second)
    }
}

/// `msvq_enc`: the multi-stage vector quantiser search with `maxc` candidates (M-best) kept from
/// one stage to the next. `cb[s]` is the packed codebook of stage `s` (`levels[s]` rows), covering
/// `dims[s]` elements from `offs[s]` of the vector (all `n` from 0 without `dims` / `offs`);
/// `u` (3Q12) is the vector with prediction and mean removed, `w` the weights; `idx[0..stages]`
/// receives the indices of the best candidate.
///
/// The search sizes are bounded by the reference's work arrays (`LSFMBEST_MAX` candidates,
/// `MAX_VQ_STAGES_USED` stages, `M_MAX` elements, a stage's elements a multiple of 4): any other
/// returns an error before anything is written.
pub fn msvq_enc(
    cb: &[&[i16]],
    dims: Option<&[i16]>,
    offs: Option<&[i16]>,
    u: &[i16],
    levels: &[i16],
    maxc: i16,
    stages: i16,
    w: &[i16],
    n: i16,
    max_n: i16,
    idx: &mut [i16],
) -> Result<(), CodecError> {
    const NODE_RESIDUAL: usize = LSFMBEST_MAX as usize * M_MAX as usize;
    const NODE_INDICES: usize = LSFMBEST_MAX as usize * MAX_VQ_STAGES_USED as usize;

    let (maxc_len, stage_count, n_len) = (
        usize::try_from(maxc).unwrap_or(usize::MAX),
        usize::try_from(stages).unwrap_or(usize::MAX),
        usize::try_from(n).unwrap_or(usize::MAX),
    );
    let within_contract = (1..=LSFMBEST_MAX as usize).contains(&maxc_len)
        && stage_count <= MAX_VQ_STAGES_USED as usize
        && (1..=M_MAX as usize).contains(&n_len)
        && cb.len() >= stage_count
        && levels.len() >= stage_count
        && idx.len() >= stage_count
        && u.len() >= n_len
        && w.len() >= n_len
        && dims.is_none_or(|dims| dims.len() >= stage_count)
        && offs.is_none_or(|offs| offs.len() >= stage_count);
    if !within_contract {
        return Err(CodecError::Malformed("msvq_enc search size out of range"));
    }

    let mut resid = [[0_i16; NODE_RESIDUAL]; 2];
    let mut indices = [[0_i16; NODE_INDICES]; 2];
    let mut dist = [[0_i32; LSFMBEST_MAX as usize]; 2];
    let mut parents = [0_usize; LSFMBEST_MAX as usize];
    let mut tmp = [0_i16; M_MAX as usize];

    let find_p_max: fn(&[i32]) -> usize = if sub(maxc, 8) == 0 {
        msvq_enc_find_p_max_8
    } else {
        msvq_enc_find_p_max_6
    };

    // LSF weights are normalized, so it is always better to multiply them first. Set up the
    // initial distance: Q0/16 * Qw_norm/16 << 1 >> 16 => Qwnorm-15/16 * Q0/16 << 1
    let mut ss2 = l_mult(mult(u[0], shl(w[0], 2)), u[0]);
    for j in 1..n_len {
        ss2 = l_mac(ss2, mult(u[j], shl(w[j], 2)), u[j]);
    }

    // Set up the initial error (residual) vectors; the "current" set is [1]
    for c in 0..maxc_len {
        resid[1][c * n_len..(c + 1) * n_len].copy_from_slice(&u[..n_len]);
        dist[1][c] = ss2;
    }

    // Loop over all stages
    let mut m: usize = 1;
    let mut current = 1_usize;
    for s in 0..stage_count {
        let codebook = cb[s];

        // the current nodes of the last stage are the parent nodes of this one
        current = 1 - current;

        // p_max points to the maximum distortion node (worst of best)
        let mut p_max: usize = 0;

        let mut stage_n = n;
        let mut maxn = max_n;
        if let Some(dims) = dims {
            stage_n = dims[s];
            maxn = stage_n;
        }
        if stage_n <= 0 || stage_n % 4 != 0 || maxn % 4 != 0 {
            return Err(CodecError::Malformed("msvq_enc stage size out of range"));
        }

        let n34 = usize::from(mult(maxn, 24576).unsigned_abs()); // 0.75 Q15

        let mut start: i16 = 0;
        if let Some(offs) = offs {
            start = offs[s];
        }
        let (start_len, stage_len) = (
            usize::try_from(start).unwrap_or(usize::MAX),
            usize::from(stage_n.unsigned_abs()),
        );
        if start_len.saturating_add(stage_len) > n_len {
            return Err(CodecError::Malformed("msvq_enc stage size out of range"));
        }

        tmp[..start_len].fill(0);
        tmp[start_len + stage_len..n_len].fill(0);

        let (dist_parent, dist_current) = node_sets(&mut dist, current);
        let (resid_parent, resid_current) = node_sets(&mut resid, current);
        let (indices_parent, indices_current) = node_sets(&mut indices, current);

        // Set distortions to a large value
        dist_current[..maxc_len].fill(MAX_32);

        for j in 0..usize::try_from(levels[s]).unwrap_or(0) {
            // Compute the weighted codebook element and its energy
            let en = depack_mul_values(
                &mut tmp[start_len..],
                &w[start_len..],
                codebook,
                j * n34,
                stage_n,
            );

            // Iterate over all parent nodes
            for c in 0..m {
                let p_tmp = &resid_parent[c * n_len..(c + 1) * n_len];
                let mut t1 = l_mult(p_tmp[0], tmp[0]);
                for i in 1..n_len {
                    t1 = l_mac(t1, p_tmp[i], tmp[i]);
                }

                // as long as a shorter distance is found, saturation can be accepted
                let candidate = l_add(dist_parent[c], l_sub(en, l_shl(t1, 1)));
                t1 = l_sub(candidate, dist_current[p_max]);

                if t1 <= 0 {
                    // Replace worst
                    dist_current[p_max] = candidate;
                    indices_current[p_max * stage_count + s] = j as i16;
                    parents[p_max] = c;

                    p_max = find_p_max(&dist_current[..]);
                }
            }
        }

        // Compute the error vectors for each node
        for c in 0..maxc_len {
            // Subtract the codebook entry from the residual vector of the parent node
            let parent = &resid_parent[parents[c] * n_len..(parents[c] + 1) * n_len];
            let p2i = usize::try_from(indices_current[c * stage_count + s]).unwrap_or(0);

            let node = &mut resid_current[c * n_len..(c + 1) * n_len];
            node[..start_len].copy_from_slice(&parent[..start_len]);
            depack_sub_values(
                &mut node[start_len..],
                &parent[start_len..],
                codebook,
                p2i * n34,
                stage_n,
            );
            node[start_len + stage_len..].copy_from_slice(&parent[start_len + stage_len..]);

            // Get the indices that were used for the parent node
            let from = parents[c] * stage_count;
            indices_current[c * stage_count..c * stage_count + s]
                .copy_from_slice(&indices_parent[from..from + s]);
        }
        m = maxc_len;
    }

    // Find the optimum candidate
    let c2 = usize::try_from(find_index_of_min_word32(&dist[current], maxc)).unwrap_or(0);
    idx[..stage_count].copy_from_slice(&indices[current][c2 * stage_count..(c2 + 1) * stage_count]);
    Ok(())
}

/// `Q_lsf_tcxlpc`: quantise the LSFs `lsf` (x1.28, `lpcorder` of them) of the TCX LPC with the MA
/// prediction from `mem_ma`, the multi-stage codebooks of (`narrowband`, `cdk`) and, when the
/// quantisation of the first stages is not already close enough, the extra refinement stage.
/// `lsf_q` receives the quantised LSFs (with the prediction), `lsp_q_ind` (when given) the LSPs of
/// the vector without it, `indices` the flag, the stage indices and the refinement index.
/// Returns the number of indices. `lsf` is returned as given. `bin_ener` (Q `q_ener`) are the
/// bin energies of the weighting; `coder_type == UNVOICED` selects its unvoiced model.
pub fn q_lsf_tcxlpc(
    lsf: &mut [i16],
    lsf_q: &mut [i16],
    lsp_q_ind: Option<&mut [i16]>,
    indices: &mut [i16],
    lpcorder: i16,
    narrowband: i16,
    cdk: i16,
    mem_ma: &[i16],
    coder_type: i16,
    bin_ener: &[i32],
    q_ener: i16,
) -> Result<i16, CodecError> {
    let order = usize::try_from(lpcorder).unwrap_or(usize::MAX);
    let needed = 1 + TCXLPC_NUMSTAGES as usize + TCXLPC_IND_NUMSTAGES as usize;
    if !(1..=M as usize).contains(&order)
        || lsf.len() < order
        || lsf_q.len() < order
        || mem_ma.len() < order
        || indices.len() < needed
    {
        return Err(CodecError::Malformed("Q_lsf_tcxlpc buffers out of range"));
    }

    let mut weights = [0_i16; 17];
    let mut pred = [0_i16; M as usize];
    let mut lsf_q_ind = [0_i16; M as usize];
    let mut lsf_rem = [0_i16; M as usize];
    let mut lsf_rem_q_ind = [0_i16; M as usize];

    let nb = usize::from(narrowband != 0);
    let cd = usize::from(cdk != 0);

    unified_weighting(
        bin_ener,
        q_ener,
        lsf,
        &mut weights,
        narrowband,
        i16::from(sub(coder_type, UNVOICED) == 0),
        12800,
        M,
    );

    let mut num_indices: usize = 0;

    // Put disabled flag
    indices[num_indices] = 0;
    num_indices += 1;

    // Inter-frame prediction
    let means = LSF_MEANS[nb]; // 14Q1 * 1.28

    for i in 0..order {
        // 14Q1 * 1.28  + ( 14Q1 * 1.28 * Q15 ) = 14Q1 * 1.28
        pred[i] = add(means[i], mult_r(MU_MA_FX, mem_ma[i]));
    }

    // Subtract prediction
    for i in 0..order {
        lsf[i] = sub(lsf[i], pred[i]); // 14Q1 * 1.28
    }

    msvq_enc(
        &LSF_CODEBOOK[nb][cd],
        Some(&LSF_DIMS),
        Some(&LSF_OFFS),
        lsf,
        &LSF_NUMLEVELS,
        KMAXC,
        TCXLPC_NUMSTAGES,
        &weights,
        lpcorder,
        lpcorder,
        &mut indices[num_indices..],
    )?;
    msvq_dec(
        &LSF_CODEBOOK[nb][cd],
        Some(&LSF_DIMS),
        Some(&LSF_OFFS),
        TCXLPC_NUMSTAGES,
        lpcorder,
        lpcorder,
        &indices[num_indices..],
        lsf_q,
    );
    num_indices += TCXLPC_NUMSTAGES as usize;

    lsf_q_ind[..order].copy_from_slice(&lsf_q[..order]);

    // Update flag
    indices[0] = lsf_ind_is_active(&lsf_q_ind, LSF_MEANS[nb], narrowband, cdk);

    // Get residual vector
    for i in 0..order {
        lsf_rem[i] = add(sub(pred[i], means[i]), sub(lsf[i], lsf_q_ind[i]));
    }

    // Quantize using extra stage(s)
    msvq_enc(
        &LSF_IND_CODEBOOK[nb][cd],
        Some(&LSF_IND_DIMS),
        Some(&LSF_IND_OFFS),
        &lsf_rem,
        &LSF_IND_NUMLEVELS,
        KMAXC,
        TCXLPC_IND_NUMSTAGES,
        &weights,
        lpcorder,
        lpcorder,
        &mut indices[num_indices..],
    )?;
    // Only add contribution if flag is enabled
    if indices[0] != 0 {
        // Decode
        msvq_dec(
            &LSF_IND_CODEBOOK[nb][cd],
            Some(&LSF_IND_DIMS),
            Some(&LSF_IND_OFFS),
            TCXLPC_IND_NUMSTAGES,
            lpcorder,
            lpcorder,
            &indices[num_indices..],
            &mut lsf_rem_q_ind,
        );
        num_indices += TCXLPC_IND_NUMSTAGES as usize;

        // Add to MA-removed vector
        for i in 0..order {
            lsf_q_ind[i] = add(lsf_q_ind[i], lsf_rem_q_ind[i]);
        }
    }

    // Add inter-frame prediction
    for i in 0..order {
        lsf_q[i] = add(lsf_q[i], pred[i]);
        lsf[i] = add(lsf[i], pred[i]);
    }

    reorder_lsf(lsf_q, TCXLPC_LSF_GAP, lpcorder, i32::from(INT_FS_FX));

    for i in 0..order {
        lsf_q_ind[i] = add(lsf_q_ind[i], means[i]);
    }
    reorder_lsf(
        &mut lsf_q_ind,
        TCXLPC_LSF_GAP,
        lpcorder,
        i32::from(INT_FS_FX),
    );

    if let Some(lsp_q_ind) = lsp_q_ind {
        e_lpc_lsf_lsp_conversion(&lsf_q_ind, lsp_q_ind, lpcorder);
    }

    Ok(num_indices as i16)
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
    fn msvq_enc_finds_the_known_stage_indices() {
        // Known answer of the reference (the three-stage codebook of narrow band, set 0).
        let u = [
            2230, -663, 165, -2086, -1773, -610, 779, -565, -2750, 2364, 2181, -758, 1446, 1275,
            -2585, -1501,
        ];
        let w = [
            17580, 18394, 1144, 1813, 1123, 1179, 2316, 2521, 1808, 3774, 1795, 2533, 2488, 3268,
            2034, 525,
        ];
        let mut idx = [0x5555; 3];
        msvq_enc(
            &LSF_CODEBOOK[1][0],
            Some(&LSF_DIMS),
            Some(&LSF_OFFS),
            &u,
            &LSF_NUMLEVELS,
            KMAXC,
            TCXLPC_NUMSTAGES,
            &w,
            16,
            16,
            &mut idx,
        )
        .expect("within the work arrays");
        assert_eq!(idx, [16, 15, 13]);
    }

    #[test]
    fn msvq_enc_refuses_sizes_beyond_its_work_arrays_before_writing() {
        let (u, w) = ([0i16; 16], [1000i16; 16]);
        let mut idx = [0x5555; 3];
        let search = |maxc: i16, stages: i16, n: i16, idx: &mut [i16]| {
            msvq_enc(
                &LSF_CODEBOOK[0][0],
                Some(&LSF_DIMS),
                Some(&LSF_OFFS),
                &u,
                &LSF_NUMLEVELS,
                maxc,
                stages,
                &w,
                n,
                n,
                idx,
            )
        };
        assert!(search(17, 3, 16, &mut idx).is_err());
        assert!(search(0, 3, 16, &mut idx).is_err());
        assert!(search(8, 10, 16, &mut idx).is_err());
        assert!(search(8, 3, 33, &mut idx).is_err());
        assert!(search(8, 3, 16, &mut idx[..2]).is_err());
        assert_eq!(idx, [0x5555; 3]);
    }

    #[test]
    fn the_worst_candidate_search_returns_the_first_largest() {
        let dist = [3, 9, 9, 1, 0, 9, 2, 5];
        assert_eq!(msvq_enc_find_p_max_8(&dist), 1);
        assert_eq!(msvq_enc_find_p_max_6(&dist), 1);
        // only the first six are looked at by the 6-wide search
        let tail = [0, 0, 0, 0, 0, 0, 9, 9];
        assert_eq!(msvq_enc_find_p_max_6(&tail), 0);
        assert_eq!(msvq_enc_find_p_max_8(&tail), 6);
    }

    #[test]
    fn q_lsf_tcxlpc_returns_the_lsfs_as_given_and_counts_the_indices() {
        let lsf_in: [i16; 16] = core::array::from_fn(|i| 800 * (i as i16 + 1));
        let mut lsf = lsf_in;
        let (mut lsf_q, mut lsp_q_ind, mut indices) = ([0i16; 16], [0i16; 16], [0x5555i16; 5]);
        let count = q_lsf_tcxlpc(
            &mut lsf,
            &mut lsf_q,
            Some(&mut lsp_q_ind),
            &mut indices,
            16,
            0,
            0,
            &[0; 16],
            0,
            &[1 << 20; 256],
            10,
        )
        .expect("buffers are long enough");
        // the flag, three stage indices and, when the flag is set, the refinement index
        assert_eq!(count, if indices[0] != 0 { 5 } else { 4 });
        assert_eq!(lsf, lsf_in);
        assert!(lsf_q.windows(2).all(|pair| pair[1] > pair[0]));
        assert!(lsp_q_ind.iter().any(|&value| value != 0));
    }

    #[test]
    fn q_lsf_tcxlpc_refuses_short_buffers_before_writing() {
        let mut lsf = [1000i16; 16];
        let (mut lsf_q, mut indices) = ([0i16; 16], [0x5555i16; 5]);
        let call = |lsf: &mut [i16], indices: &mut [i16], order: i16| {
            q_lsf_tcxlpc(
                lsf,
                &mut [0i16; 16],
                None,
                indices,
                order,
                0,
                0,
                &[0; 16],
                0,
                &[0; 256],
                10,
            )
        };
        assert!(call(&mut lsf, &mut indices[..4], 16).is_err());
        assert!(call(&mut lsf, &mut indices, 17).is_err());
        assert!(call(&mut lsf[..8], &mut indices, 16).is_err());
        assert_eq!(indices, [0x5555; 5]);
        let _ = &mut lsf_q;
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
