//! TS 26.442 `lib_enc/mslvq_enc_fx.c`: multi-stage lattice vector quantiser of the LSFs
//! (TS 26.445 §5.2.2.1.4): the encoder's search for the closest scaled lattice codevector of each
//! 8-dimensional half of the residual, and the indexing of the chosen codevectors.
//!
//! The mode, `mode_glb`, `idx_cv` and the lattice indices come from the encoder's own LSF
//! quantiser, never from the bitstream. A caller that hands a value outside the tables gets the
//! all-zero result (the reference would read out of bounds), so nothing here can panic.

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{LATTICE_DIM, LVQ_COD_MODES, M, MAX_NO_SCALES, NO_LEADERS, START_CNG};
use crate::evs::com::math_op::i_mult2;
use crate::evs::com::mslvq_com::{multiply32_32_64, permute};
use crate::evs::rom::{
    CNG_SORT_FX, C_VQ_FX, INV_SIGMA_MSLVQ_FX, INV_SIGMA_P_FX, NO_LEAD_FX, NO_LEAD_P_FX, NO_VALS_FX,
    NO_VALS_IND_FX, PERM_MSLVQ_FX, PI0_FX, PL_HQ_FX, PL_PAR_FX, SCALES_FX, SCALES_P_FX,
    SIGMA_MSLVQ_FX, SIGMA_P_FX, TABLE_NO_CV_FX, VALS_FX,
};
use crate::itu::basic_ops::{
    abs_s, add, extract_h, extract_l, l_add, l_mac, l_msu, l_mult, l_shl, l_shr, l_sub, negate,
    norm_l, norm_s, shl, sub,
};
use crate::itu::stl2009::{l_mac0, l_mult0};

/// `LATTICE_DIM` as an index.
const DIM: usize = LATTICE_DIM as usize;
/// `MAX_NO_SCALES` as an index.
const SCALES: usize = MAX_NO_SCALES as usize;
/// `M` as an index.
const ORDER: usize = M as usize;
/// `NO_LEADERS` as an index.
const LEADERS: usize = NO_LEADERS as usize;

/// `prepare_data_fx`: scale the input half-vector `data` by the inverse standard deviation, take
/// the absolute values into `xsort` (Q10), the signs into `sign`, the scaled weights into `w` (Q-4)
/// and the parity of the input into `p_sig`.
fn prepare_data(
    xsort: &mut [i16; DIM],
    sign: &mut [i16; DIM],
    data: &[i16],
    w: &mut [i32; DIM],
    w_in: &[i16],
    sigma: &[i16],
    inv_sigma: &[i16],
    p_sig: &mut i16,
) {
    // scale data
    for j in 0..DIM {
        let inv_s = inv_sigma[j]; // Q15
        let s = sigma[j]; // x2.56
        let l_in = l_mult0(inv_s, data[j]); // x2.56 + Q15
        let l_in = mult_32_16(l_in, 100); // 100 = 25*4, Q15+6+4 = Q25 - Q15 = Q8
        xsort[j] = extract_l(l_shl(l_in, 2)); // Q10

        w[j] = l_shr(l_mult0(s, s), 4); // x2.56 + x2.56 - Q4
        w[j] = mult_32_16(l_shl(i32::from(w_in[j]), 5), extract_l(w[j]));
        w[j] = l_shl(w[j], 2);
    }

    let mut sig: i16 = 1;
    for j in 0..DIM {
        if xsort[j] < 0 {
            sign[j] = -1;
            sig = negate(sig);
            xsort[j] = negate(xsort[j]); // Q10
        } else {
            sign[j] = 1;
        }
    }
    *p_sig = sig;
}

/// `calculate_min_dist_fx`: the leader class and scale (truncation) of the lattice codevector
/// closest to the sorted absolute-valued input `cv_pot` under the weights `w` (ordered by `indx`).
/// Returns the distance; `p_best_scale` / `p_best_idx` stay -1 when nothing beats the origin.
fn calculate_min_dist(
    cv_pot: &[i16; DIM],
    no_scales: i16,
    scale: &[i16],
    w: &[i32; DIM],
    p_best_scale: &mut i16,
    p_best_idx: &mut i16,
    no_leaders: &[i16],
    sig: i16,
    indx: &[i16; DIM],
) -> i32 {
    let mut best_scale: i16 = -1;
    let mut best_idx: i16 = -1;
    let mut w_norm = [0i32; DIM];
    let mut wx = [0i16; DIM];
    let mut sum1 = [0i32; LEADERS];
    let mut sum2 = [0i32; LEADERS];
    let mut low_prec: i16 = 0;

    let mut max_nb: i16 = 0;
    for &weight in w.iter() {
        let nb = sub(31, norm_l(weight));
        if sub(nb, max_nb) > 0 {
            max_nb = nb;
        }
    }
    let mut max_nb1: i16 = 0;
    for &value in cv_pot.iter() {
        let nb = sub(15, norm_s(value));
        if sub(nb, max_nb1) > 0 {
            max_nb1 = nb;
        }
    }
    let mut nb = sub(max_nb1, 13);
    if nb < 0 {
        nb = 0;
    }

    nb = sub(30, add(max_nb, nb));
    // sorting the weight based on the ordering indx[] of the input vector
    for l in 0..DIM {
        w_norm[l] = l_shl(w[indx[l] as usize], nb); // Q(26-nb)
    }

    // compare first with the origin
    let mut min_dist = 0i32;
    for j in 0..DIM {
        // Q(26-nb) + Q10 - Q15 + Q2 - Q16 = Q(7-nb), multiplied by 2
        wx[j] = extract_h(l_shl(mult_32_16(w_norm[j], cv_pot[j]), 3));
    }

    let mut s = scale[0]; // Q11
    let mut s2 = extract_h(l_shl(l_mult(s, s), 3)); // Q11+Q11+Q1+Q3-Q16 = Q10
    let mut pl_crt = 0usize;

    for j in 0..no_leaders[0].max(0) as usize {
        sum1[j] = 0;
        sum2[j] = 0;

        let mut l = 0usize;
        while l < DIM - 1 {
            let p = PL_HQ_FX[pl_crt];
            if p != 0 {
                sum1[j] = l_mac(sum1[j], wx[l], p); // Q(7-nb) + Q1 + Q1 = Q(9-nb)
                let p1 = i_mult2(p, p); // Q2
                sum2[j] = l_add(sum2[j], mult_32_16(w_norm[l], p1)); // Q(13-nb)
                pl_crt += 1;
                l += 1;
            } else {
                pl_crt += DIM - l;
                l = DIM;
            }
        }
        if l == DIM - 1 {
            let p = PL_HQ_FX[pl_crt];
            // if it went up to the 7th position
            if PL_PAR_FX[j] != 0 && sub(sig, PL_PAR_FX[j]) != 0 {
                sum1[j] = l_msu(sum1[j], wx[l], p); // Q(9-nb)
            } else {
                sum1[j] = l_mac(sum1[j], wx[l], p); // Q(9-nb)
            }
            let p1 = i_mult2(p, p); // Q2
            sum2[j] = l_add(sum2[j], mult_32_16(w_norm[l], p1)); // Q(13-nb)
            pl_crt += 1;
        }
        // distance between the potential codevector and the input calculated in ordered space
        let tmp_dist = l_sub(mult_32_16(sum2[j], s2), mult_32_16(l_shl(sum1[j], 3), s)); // Q(8-nb)
        if l_sub(tmp_dist, min_dist) < 0 {
            min_dist = l_add(tmp_dist, 0);
            best_scale = 0; // scale (truncation) index of the potential codevector
            best_idx = j as i16; // leader class index of the potential codevector
        }
    }
    for k in 1..no_scales.max(0) {
        let ku = k as usize;
        s = scale[ku]; // Q11
        if sub(16, norm_l(i32::from(s))) <= 0 {
            s2 = extract_h(l_shl(l_mult(s, s), 1)); // Q7
            low_prec = 1;
        } else {
            s2 = extract_h(l_shl(l_mult(s, s), 3)); // Q10
        }
        for j in 0..no_leaders[ku].max(0) as usize {
            // distance between the potential codevector and the input calculated in ordered space
            let tmp_dist = if sub(low_prec, 1) == 0 {
                l_sub(
                    l_shl(mult_32_16(sum2[j], s2), 2),
                    mult_32_16(l_shl(sum1[j], 3), s),
                ) // Q-6
            } else {
                l_sub(mult_32_16(sum2[j], s2), mult_32_16(l_shl(sum1[j], 3), s))
                // Q-6
            };
            if l_sub(tmp_dist, min_dist) < 0 {
                min_dist = l_add(tmp_dist, 0);
                best_scale = k; // scale (truncation) index of the potential codevector
                best_idx = j as i16; // leader class index of the potential codevector
            }
        }
        low_prec = 0;
    }
    *p_best_scale = best_scale;
    *p_best_idx = best_idx;

    min_dist
}

/// `sort_desc_ind_fx`: sort `s[0..len]` in descending order (bubble sort, as the reference does)
/// and write the permutation into `ind`.
fn sort_desc_ind(s: &mut [i16; DIM], len: i16, ind: &mut [i16; DIM]) {
    for i in 0..len {
        ind[i as usize] = i;
    }
    let mut sorted = false;
    let mut k = sub(len, 1);
    while k > 0 {
        if sorted {
            break;
        }
        sorted = true;
        for i in 0..k as usize {
            if sub(s[i], s[i + 1]) < 0 {
                sorted = false;
                s.swap(i, i + 1);
                ind.swap(i, i + 1);
            }
        }
        k -= 1;
    }
}

/// `quantize_data_fx`: quantise one 8-dimensional half `data` (x2.56) with weights `w_in` (Q10);
/// `qin` gets the scaled quantised half, `cv_out` the unscaled lattice codevector, `idx_lead` /
/// `idx_scale` its leader class and scale index (-1 when nothing was coded). Returns the distance.
fn quantize_data(
    data: &[i16],
    w_in: &[i16],
    qin: &mut [i16],
    cv_out: &mut [i16],
    idx_lead: &mut i16,
    idx_scale: &mut i16,
    sigma: &[i16],
    inv_sigma: &[i16],
    scale: &[i16],
    no_scales: i16,
    no_leaders: &[i16],
) -> i32 {
    let mut w = [0i32; DIM];
    let mut min_dist = 0i32;
    let mut best_idx: i16 = 0;
    let mut best_scale: i16 = -1;
    let mut indx = [0i16; DIM];
    let mut sig: i16 = 0;
    let mut sign = [0i16; DIM];
    let mut cv_pot = [0i16; DIM];
    let mut id = [0i16; DIM];

    if no_scales > 0 {
        prepare_data(
            &mut cv_pot,
            &mut sign,
            data,
            &mut w,
            w_in,
            sigma,
            inv_sigma,
            &mut sig,
        );
        // sorting of the input vector based on its absolute values; indx: the permutation
        sort_desc_ind(&mut cv_pot, LATTICE_DIM, &mut indx);
        let smallest = indx[DIM - 1] as usize;

        min_dist = calculate_min_dist(
            &cv_pot,
            no_scales,
            scale,
            &w,
            &mut best_scale,
            &mut best_idx,
            no_leaders,
            sig,
            &indx,
        );

        if add(best_scale, 1) > 0 {
            for j in 0..DIM {
                id[indx[j] as usize] = j as i16;
            }
            let lead = best_idx as usize;
            for j in 0..DIM {
                cv_out[j] = i_mult2(sign[j], PL_HQ_FX[lead * DIM + id[j] as usize]);
            }
            if PL_PAR_FX[lead] != 0 && sub(sig, PL_PAR_FX[lead]) != 0 {
                cv_out[smallest] = negate(cv_out[smallest]);
            }
            let s = scale[best_scale as usize]; // Q11
            for j in 0..DIM {
                // qin[j] = s * cv_out[j] * sigma[j]
                let l_tmp = l_mult(cv_out[j], s); // Q1+Q11+Q1 = Q13
                let l_tmp = mult_32_16(l_tmp, shl(sigma[j], 2)); // Q13 + Q2 + x2.56 - Q15
                qin[j] = extract_l(l_tmp); // x2.56
            }
        } else {
            qin[..DIM].fill(0);
        }
        *idx_lead = best_idx;
        *idx_scale = best_scale;
    } else {
        *idx_lead = 0;
        *idx_scale = -1;
        cv_out[..DIM].fill(0);
        qin[..DIM].fill(0);
    }

    min_dist
}

/// `q_data_fx` (also the body of `mslvq_fx`): quantise both halves of a 16-dimensional vector with
/// the sigma / scale / leader tables of one structure.
fn q_data(
    p_tmp: &[i16],
    w1: &[i16],
    quant: &mut [i16],
    cv_out: &mut [i16],
    idx_lead: &mut [i16],
    idx_scale: &mut [i16],
    p_sigma: &[i16],
    p_inv_sigma: &[i16],
    p_scales: &[i16],
    p_no_scales: &[i16],
    p_no_lead: &[i16],
) -> i32 {
    // first subvector
    let (quant_a, quant_b) = quant.split_at_mut(DIM);
    let (cv_a, cv_b) = cv_out.split_at_mut(DIM);
    let (lead_a, lead_b) = idx_lead.split_at_mut(1);
    let (scale_a, scale_b) = idx_scale.split_at_mut(1);
    let dist = quantize_data(
        p_tmp,
        w1,
        quant_a,
        cv_a,
        &mut lead_a[0],
        &mut scale_a[0],
        p_sigma,
        p_inv_sigma,
        p_scales,
        p_no_scales[0],
        p_no_lead,
    );
    // second subvector
    let l_tmp = quantize_data(
        &p_tmp[DIM..],
        &w1[DIM..],
        quant_b,
        cv_b,
        &mut lead_b[0],
        &mut scale_b[0],
        &p_sigma[DIM..],
        &p_inv_sigma[DIM..],
        &p_scales[SCALES..],
        p_no_scales[1],
        &p_no_lead[SCALES..],
    );

    l_add(dist, l_tmp)
}

/// Whether the output buffers of `mslvq` / `mslvq_cng` can hold a 16-dimensional vector and its
/// two index pairs.
fn outputs_fit(quant: &[i16], cv_out: &[i16], idx_lead: &[i16], idx_scale: &[i16]) -> bool {
    quant.len() >= ORDER && cv_out.len() >= ORDER && idx_lead.len() >= 2 && idx_scale.len() >= 2
}

/// `mslvq_fx`: encode the LSF residual `p_tmp` (16 values, x2.56) with weights `w` (Q10) in coding
/// type `mode` and LVQ mode `mode_glb`; `pred_flag` 0 is the safety net, otherwise predictive.
/// `no_scales` is the flattened `[mode][2]` scale-count table. Writes the quantised vector
/// (`quant`, x2.56), the unscaled lattice codevectors (`cv_out`) and the leader and scale index of
/// each half. Returns the weighted distance.
pub fn mslvq(
    p_tmp: &[i16],
    quant: &mut [i16],
    cv_out: &mut [i16],
    idx_lead: &mut [i16],
    idx_scale: &mut [i16],
    w: &[i16],
    mode: i16,
    mode_glb: i16,
    pred_flag: i16,
    no_scales: &[i16],
) -> i32 {
    let (mode, mode_glb) = (mode as usize, mode_glb as usize);
    let tables = if pred_flag == 0 {
        SIGMA_MSLVQ_FX
            .get(mode)
            .zip(INV_SIGMA_MSLVQ_FX.get(mode))
            .zip(SCALES_FX.get(mode_glb))
            .zip(NO_LEAD_FX.get(mode_glb))
    } else {
        SIGMA_P_FX
            .get(mode)
            .zip(INV_SIGMA_P_FX.get(mode))
            .zip(SCALES_P_FX.get(mode_glb))
            .zip(NO_LEAD_P_FX.get(mode_glb))
    };
    let p_no_scales = no_scales.get(mode_glb * 2..mode_glb * 2 + 2);
    let (Some((((p_sigma, p_inv_sigma), p_scales), p_no_lead)), Some(p_no_scales)) =
        (tables, p_no_scales)
    else {
        return 0;
    };
    if p_tmp.len() < ORDER || w.len() < ORDER || !outputs_fit(quant, cv_out, idx_lead, idx_scale) {
        return 0;
    }
    q_data(
        p_tmp,
        w,
        quant,
        cv_out,
        idx_lead,
        idx_scale,
        p_sigma,
        p_inv_sigma,
        p_scales,
        p_no_scales,
        p_no_lead,
    )
}

/// `mslvq_cng_fx`: as [`mslvq`] for SID frames, where each first-stage index `idx_cv` has its own
/// lattice structure (`no_scales` is the flat scale-count table, two entries per structure).
pub fn mslvq_cng(
    idx_cv: i16,
    p_tmp: &[i16],
    quant: &mut [i16],
    cv_out: &mut [i16],
    idx_lead: &mut [i16],
    idx_scale: &mut [i16],
    w: &[i16],
    no_scales: &[i16],
) -> i32 {
    let mode = add(LVQ_COD_MODES, idx_cv);
    // for CNG there is only one bitrate but several lattice quantizer structures, depending on the
    // previous VQ stage
    let mode_glb = add(START_CNG, idx_cv);
    let cng = usize::try_from(idx_cv)
        .ok()
        .filter(|&index| index < CNG_SORT_FX.len());
    let tables = SIGMA_MSLVQ_FX
        .get(mode as usize)
        .zip(INV_SIGMA_MSLVQ_FX.get(mode as usize))
        .zip(SCALES_FX.get(mode_glb as usize))
        .zip(NO_LEAD_FX.get(mode_glb as usize));
    let first = (mode_glb as usize) * 2;
    let (Some(cng), Some((((p_sigma, p_inv_sigma), p_scales), p_no_lead)), Some(p_no_scales)) =
        (cng, tables, no_scales.get(first..first + 2))
    else {
        return 0;
    };
    if p_tmp.len() < ORDER || w.len() < ORDER || !outputs_fit(quant, cv_out, idx_lead, idx_scale) {
        return 0;
    }

    // check if LSF component permutation is needed or not
    if CNG_SORT_FX[cng] != 0 {
        let mut p_tmp1 = [0i16; ORDER];
        let mut w1 = [0i16; ORDER];
        p_tmp1.copy_from_slice(&p_tmp[..ORDER]);
        w1.copy_from_slice(&w[..ORDER]);
        // sorting the quantizer input and the corresponding weights according to the permutations
        permute(&mut p_tmp1, &PERM_MSLVQ_FX[cng]);
        permute(&mut w1, &PERM_MSLVQ_FX[cng]);

        let dist = q_data(
            &p_tmp1,
            &w1,
            quant,
            cv_out,
            idx_lead,
            idx_scale,
            p_sigma,
            p_inv_sigma,
            p_scales,
            p_no_scales,
            p_no_lead,
        );
        // permute back
        permute(quant, &PERM_MSLVQ_FX[cng]);
        dist
    } else {
        q_data(
            p_tmp,
            w,
            quant,
            cv_out,
            idx_lead,
            idx_scale,
            p_sigma,
            p_inv_sigma,
            p_scales,
            p_no_scales,
            p_no_lead,
        )
    }
}

/// `encode_sign_pc1_fx`: the index of the signs of the significant components of `cv` (a set bit
/// for each negative one); the last component is left out for a leader class with parity.
fn encode_sign_pc1(parity: i16, cv: &[i16]) -> i16 {
    let mut idx_sign: i16 = 0;
    let mut cnt: i16 = 0;
    let mut len = LATTICE_DIM;

    if parity != 0 {
        len = sub(len, 1);
    }

    for &component in &cv[..len as usize] {
        if component < 0 {
            idx_sign = add(idx_sign, shl(1, cnt));
            cnt = cnt.wrapping_add(1);
        }
        if component > 0 {
            cnt = add(cnt, 1);
        }
    }

    idx_sign
}

/// `find_pos_fx`: the positions of `c[0..len]` equal to `arg`, written to `p`; returns how many.
pub fn find_pos(c: &[i16], len: i16, arg: i16, p: &mut [i16]) -> i16 {
    let mut j: usize = 0;
    for i in 0..len.max(0) {
        if sub(arg, c[i as usize]) == 0 {
            p[j] = i;
            j += 1;
        }
    }
    j as i16
}

/// `take_out_val_fx`: copy `v[0..len]` to `v_out` without the entries equal to `val`. The reference
/// calls it with `v_out` aliasing `v`, which is why the Rust one works in place.
fn take_out_val(v: &mut [i16], val: i16, len: i16) {
    let mut cnt = 0usize;
    for i in 0..len.max(0) as usize {
        if sub(v[i], val) != 0 {
            v[cnt] = v[i];
            cnt += 1;
        }
    }
}

/// `c2idx_fx`: the index of a vector of length `n` with `k` non-null values at the positions
/// `p[0..k]`. Rewrites `p` as the reference does.
pub fn c2idx(n: i16, p: &mut [i16], k: i16) -> i16 {
    if sub(k, 1) == 0 {
        return p[0];
    }
    let mut skip: i16 = 0;
    for i in 1..=p[0] {
        skip = add(skip, C_VQ_FX[sub(n, i) as usize][sub(k, 1) as usize]);
    }

    let p0 = p[0];
    for position in &mut p[1..k as usize] {
        *position = sub(*position, add(p0, 1));
    }
    add(skip, c2idx(sub(n, add(p0, 1)), &mut p[1..], sub(k, 1)))
}

/// `index_leaders_fx`: the index of codevector `cv` within its leader class `idx_lead`, without
/// the sign.
fn index_leaders(cv: &[i16], idx_lead: i16, dim: i16) -> i16 {
    let lead = idx_lead as usize;
    let mut p = [0i16; DIM];
    let mut cv_copy = [0i16; DIM];

    let no_vals_loc = NO_VALS_FX[lead];
    if sub(no_vals_loc, 1) == 0 {
        return 0;
    }

    for i in 0..DIM {
        cv_copy[i] = abs_s(cv[i]); // Q13
    }

    let mut val_crt = VALS_FX[lead][0]; // Q13
    let mut nr = find_pos(&cv_copy, dim, val_crt, &mut p);
    let mut index = c2idx(LATTICE_DIM, &mut p, nr);

    if sub(no_vals_loc, 2) == 0 {
        return index;
    }

    take_out_val(&mut cv_copy, val_crt, dim);
    let mut dim_loc = sub(dim, NO_VALS_IND_FX[lead][0]);
    index = extract_l(l_mult0(
        index,
        C_VQ_FX[dim_loc as usize][NO_VALS_IND_FX[lead][1] as usize],
    ));

    val_crt = VALS_FX[lead][1]; // Q13
    nr = find_pos(&cv_copy, dim_loc, val_crt, &mut p);
    index = add(index, c2idx(dim_loc, &mut p, nr));

    if sub(no_vals_loc, 3) == 0 {
        return index;
    }

    take_out_val(&mut cv_copy, val_crt, dim_loc);
    dim_loc = sub(dim_loc, NO_VALS_IND_FX[lead][1]);
    index = extract_l(l_mult0(
        index,
        C_VQ_FX[dim_loc as usize][NO_VALS_IND_FX[lead][2] as usize],
    ));

    val_crt = VALS_FX[lead][2]; // Q13
    nr = find_pos(&cv_copy, dim_loc, val_crt, &mut p);
    index = add(index, c2idx(dim_loc, &mut p, nr));
    // maximum 4 values

    index
}

/// `encode_comb_fx`: the index of the absolute-valued part and the signs of lattice codevector
/// `cv` of leader class `idx_lead`.
fn encode_comb(cv: &[i16], idx_lead: i16) -> i32 {
    let lead = idx_lead as usize;
    let idx_sign = encode_sign_pc1(PL_PAR_FX[lead], cv);
    let idx_ld_class = index_leaders(cv, idx_lead, LATTICE_DIM);

    l_mac0(i32::from(idx_ld_class), idx_sign, PI0_FX[lead])
}

/// `index_lvq_fx`: the index of the two lattice codevectors `quant` (Q13) of leader classes
/// `idx_lead` and scales `idx_scale`, for the quantiser structure `mode`, as three 15-bit words in
/// `index`. The offset tables are the flattened `[mode][MAX_NO_SCALES + 1]` state arrays,
/// `p_no_scales` the flattened `[mode][2]` one.
pub fn index_lvq(
    quant: &[i16],
    idx_lead: &[i16],
    idx_scale: &[i16],
    mode: i16,
    index: &mut [i16],
    p_offset_scale1: &[i32],
    p_offset_scale2: &[i32],
    p_no_scales: &[i16],
) {
    let len_offset = add(MAX_NO_SCALES, 1);
    let base = usize::from(i_mult2(mode, len_offset) as u16);
    let mode_index = mode as usize;
    let mut idx = [0i32; 2];

    let in_domain = quant.len() >= ORDER
        && idx_lead.len() >= 2
        && idx_scale.len() >= 2
        && index.len() >= 3
        && idx_scale.iter().take(2).all(|&scale| (-1..MAX_NO_SCALES).contains(&scale))
        // a half that is not coded (scale -1) carries no leader class
        && idx_lead
            .iter()
            .zip(idx_scale)
            .take(2)
            .all(|(&lead, &scale)| scale < 0 || (0..NO_LEADERS).contains(&lead));
    let last_scale = p_no_scales.get(mode_index * 2 + 1).and_then(|&count| {
        p_offset_scale2.get(mode_index * (len_offset as usize) + count as usize)
    });
    let (true, Some(&last_scale)) = (in_domain, last_scale) else {
        // outside the quantiser's tables (the reference reads out of bounds)
        index.iter_mut().take(3).for_each(|word| *word = 0);
        return;
    };
    let offset = |table: &[i32], scale: i16| table.get(base + scale as usize).copied();

    let mut index1 = 0i32;
    // for first subvector
    if add(idx_scale[0], 1) > 0 {
        let Some(offset_scale) = offset(p_offset_scale1, idx_scale[0]) else {
            index.iter_mut().take(3).for_each(|word| *word = 0);
            return;
        };
        index1 = l_add(
            encode_comb(quant, idx_lead[0]),
            l_add(TABLE_NO_CV_FX[idx_lead[0] as usize], offset_scale),
        );
    }

    // for second subvector
    let mut index2 = 0i32;
    if add(idx_scale[1], 1) > 0 {
        let Some(offset_scale) = offset(p_offset_scale2, idx_scale[1]) else {
            index.iter_mut().take(3).for_each(|word| *word = 0);
            return;
        };
        index2 = l_add(
            encode_comb(&quant[DIM..], idx_lead[1]),
            l_add(TABLE_NO_CV_FX[idx_lead[1] as usize], offset_scale),
        );
    }

    multiply32_32_64(index1, last_scale, &mut idx);

    let tmp = l_add(idx[0], index2);
    idx[1] = l_add(tmp >> 30, idx[1]);
    idx[0] = tmp;

    // convert to 3 short
    index[0] = (idx[0] & 0x7fff) as i16;
    index[1] = ((idx[0] >> 15) & 0x7fff) as i16;
    index[2] = (idx[1] & 0x7fff) as i16;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sort_desc_ind_orders_descending_and_tracks_the_permutation() {
        let mut s = [3, 9, 1, 9, 0, 5, 7, 2];
        let mut ind = [0; DIM];
        sort_desc_ind(&mut s, 8, &mut ind);
        assert_eq!(s, [9, 9, 7, 5, 3, 2, 1, 0]);
        assert_eq!(ind, [1, 3, 6, 5, 0, 7, 2, 4]);
    }

    #[test]
    fn find_pos_and_take_out_val_select_equal_entries() {
        let mut v = [4, 2, 4, 1, 4, 0, 0, 3];
        let mut p = [0; DIM];
        assert_eq!(find_pos(&v, 8, 4, &mut p), 3);
        assert_eq!(&p[..3], &[0, 2, 4]);
        take_out_val(&mut v, 4, 8);
        assert_eq!(&v[..5], &[2, 1, 0, 0, 3]);
    }

    #[test]
    fn c2idx_of_a_single_position_is_the_position() {
        let mut p = [5, 0, 0];
        assert_eq!(c2idx(8, &mut p, 1), 5);
    }

    #[test]
    fn sign_index_counts_negative_components_and_skips_the_parity_slot() {
        // components: -, +, 0, -  -> set bits at counts 0 and 2
        assert_eq!(encode_sign_pc1(0, &[-1, 1, 0, -1, 0, 0, 0, 0]), 0b101);
        // with parity the eighth component is not coded
        assert_eq!(encode_sign_pc1(1, &[0, 0, 0, 0, 0, 0, 0, -1]), 0);
    }

    #[test]
    fn a_zero_input_quantises_to_the_origin() {
        let mut quant = [7i16; 16];
        let mut cv_out = [7i16; 16];
        let (mut lead, mut scale) = ([0i16; 2], [0i16; 2]);
        let dist = mslvq(
            &[0; 16],
            &mut quant,
            &mut cv_out,
            &mut lead,
            &mut scale,
            &[1024; 16],
            0,
            0,
            0,
            &[1, 1, 1, 1],
        );
        assert_eq!(dist, 0);
        assert_eq!(quant, [0; 16]);
    }

    #[test]
    fn out_of_range_mode_returns_zero_instead_of_panicking() {
        let mut quant = [0i16; 16];
        let mut cv_out = [0i16; 16];
        let (mut lead, mut scale) = ([0i16; 2], [0i16; 2]);
        assert_eq!(
            mslvq(
                &[0; 16],
                &mut quant,
                &mut cv_out,
                &mut lead,
                &mut scale,
                &[0; 16],
                99,
                999,
                0,
                &[]
            ),
            0
        );
        let mut index = [1i16; 3];
        index_lvq(&[0; 16], &[0, 0], &[0, 0], 5000, &mut index, &[], &[], &[]);
        assert_eq!(index, [0; 3]);
    }
}
