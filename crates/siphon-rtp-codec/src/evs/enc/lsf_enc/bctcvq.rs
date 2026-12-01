//! TS 26.442 `lib_enc/lsf_enc_fx.c`: the block-constrained trellis-coded VQ (BC-TCVQ) quantiser of
//! the 16 kHz VOICED LSF vector (TS 26.445 §5.2.2.1.4), with its split-VQ refinement above 30 bits.
//!
//! Reference quirk, mirrored: the C leaves `s`/`c`/`Q` of the odd states of stage 0 and (if
//! `fDist` ever saturated to `MAX_32`) `fState`/`blockDist`/`blockCodeword` uninitialised; no
//! in-domain run reads them (stage 1 only reaches even previous states through `NTRANS[0]`), so
//! they start at zero here.

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{LSF_1_OVER_256SQ, M, NUM_STATE, N_DIM, N_STAGE_VQ};
use crate::evs::rom::{
    AR_INTRACOEFF_FX, AR_SVQ_CB1_FX, AR_SVQ_CB2_FX, AR_TCVQ_CB_SUB1_FX, AR_TCVQ_CB_SUB2_FX,
    AR_TCVQ_CB_SUB3_FX, FIXBRANCH_TBL, NTRANS, NTRANS2, SCALE_ARSN_FX, SCALE_INV_ARSN_FX,
    SN_INTRACOEFF_FX, SN_TCVQ_CB_SUB1_FX, SN_TCVQ_CB_SUB2_FX, SN_TCVQ_CB_SUB3_FX,
};
use crate::itu::basic_ops::{
    abs_s, add, extract_h, l_add, l_mac, l_mult, l_shl, l_shr, l_sub, mult, mult_r, norm_s, shl,
    shr, sub,
};
use crate::itu::stl2009::l_mult0;

const NS: usize = NUM_STATE as usize;
const NSTAGE: usize = N_STAGE_VQ as usize;
const MAX_32: i32 = i32::MAX;

type Cb1 = [[[i16; 2]; 128]; 2];
type Cb2 = [[[i16; 2]; 64]; 2];
type Cb3 = [[[i16; 2]; 32]; 4];
type Intra = [[[i16; 2]; 2]; 7];

/// Weighted squared distance of the 2-dim `target` to the codevector `cb`.
fn dist_2d(target: [i16; 2], cb: [i16; 2], w: [i16; 2]) -> i32 {
    let t0 = sub(target[0], cb[0]);
    let first = mult_32_16(l_mult0(t0, t0), w[0]);
    let t1 = sub(target[1], cb[1]);
    l_add(first, mult_32_16(l_mult0(t1, t1), w[1]))
}

/// The 2-dim prediction of the intra-stage predictor `itc` from the previous stage's quantised
/// vector `q`.
fn predict(itc: &[[i16; 2]; 2], q: [i16; 2]) -> [i16; 2] {
    [
        add(mult_r(itc[0][0], q[0]), mult_r(itc[0][1], q[1])),
        add(mult_r(itc[1][0], q[0]), mult_r(itc[1][1], q[1])),
    ]
}

/// The search over the codevectors `start, start + 8, ...` below `size`: `(bestCode, minDist)`.
/// Ties keep the earlier code (`<` strictly).
fn search_column(
    target: [i16; 2],
    cb: &[[i16; 2]],
    w: [i16; 2],
    start: usize,
    size: usize,
) -> (i16, i32) {
    let mut min_dist = dist_2d(target, cb[start], w);
    let mut best = start;
    let mut index = start + 8;
    while index < size {
        let dist = dist_2d(target, cb[index], w);
        if l_sub(dist, min_dist) < 0 {
            best = index;
        }
        min_dist = min_dist.min(dist);
        index += 8;
    }
    (best as i16, min_dist)
}

fn state_index(value: i16) -> usize {
    usize::try_from(value).unwrap_or(0) & (NS - 1)
}

/// `BcTcvq_1st_fx`.
fn bctcvq_1st(
    x: &[[i16; 2]; NSTAGE],
    cb: &Cb1,
    s: &mut [[i16; NS]; NSTAGE],
    c: &mut [[i16; NS]; NSTAGE],
    c_dist: &mut [[i32; NS]; NSTAGE - 4],
    q: &mut [[[i16; 2]; NS]; NSTAGE],
    w: &[[i16; 2]; NSTAGE],
) {
    for state in (0..NS).step_by(2) {
        let prev_state = NTRANS[0][state];
        let index = state_index(NTRANS[2][state]);
        let (best_code, min_dist) = search_column(x[0], &cb[0], w[0], index, 128);
        s[0][state] = prev_state;
        c[0][state] = best_code;
        c_dist[0][state] = l_shr(min_dist, 2);
        q[0][state] = cb[0][best_code as usize];
    }
}

/// `BcTcvq_2nd_fx`.
fn bctcvq_2nd(
    x: &[[i16; 2]; NSTAGE],
    cb: &Cb1,
    s: &mut [[i16; NS]; NSTAGE],
    c: &mut [[i16; NS]; NSTAGE],
    c_dist: &mut [[i32; NS]; NSTAGE - 4],
    q: &mut [[[i16; 2]; NS]; NSTAGE],
    w: &[[i16; 2]; NSTAGE],
    itc: &Intra,
) {
    for state in 0..NS {
        let prev_state = NTRANS[0][state];
        let index = state_index(NTRANS[2][state]);
        let pred = predict(&itc[0], q[0][prev_state as usize]);
        let target = [sub(x[1][0], pred[0]), sub(x[1][1], pred[1])];
        let (best_code, min_dist) = search_column(target, &cb[1], w[1], index, 128);
        s[1][state] = prev_state;
        c[1][state] = best_code;
        c_dist[1][state] = l_add(c_dist[0][prev_state as usize], l_shr(min_dist, 2));
        let code = cb[1][best_code as usize];
        q[1][state] = [add(code[0], pred[0]), add(code[1], pred[1])];
    }
}

/// `BcTcvq_SubBlock_fx`: stages 2 and 3, two candidate branches per state.
fn bctcvq_sub_block(
    x: &[[i16; 2]; NSTAGE],
    cb: &Cb2,
    s: &mut [[i16; NS]; NSTAGE],
    c: &mut [[i16; NS]; NSTAGE],
    c_dist: &mut [[i32; NS]; NSTAGE - 4],
    q: &mut [[[i16; 2]; NS]; NSTAGE],
    stage: usize,
    w: &[[i16; 2]; NSTAGE],
    itc: &Intra,
) {
    let stage1 = stage - 1;
    let stage2 = stage - 2;
    for state in 0..NS {
        let mut br_code = [0i16; 2];
        let mut br_dist = [0i32; 2];
        let mut br_quant = [[0i16; 2]; 2];
        for branch in 0..2 {
            let prev_state = NTRANS[branch][state];
            let index = state_index(NTRANS[branch + 2][state]);
            let pred = predict(&itc[stage1], q[stage1][prev_state as usize]);
            let target = [sub(x[stage][0], pred[0]), sub(x[stage][1], pred[1])];
            let (best_code, min_dist) = search_column(target, &cb[stage2], w[stage], index, 64);
            br_code[branch] = best_code;
            br_dist[branch] = l_add(c_dist[stage1][prev_state as usize], l_shr(min_dist, 2));
            let code = cb[stage2][best_code as usize];
            br_quant[branch] = [add(code[0], pred[0]), add(code[1], pred[1])];
        }
        let branch = usize::from(l_sub(br_dist[0], br_dist[1]) > 0);
        s[stage][state] = NTRANS[branch][state];
        c[stage][state] = br_code[branch];
        c_dist[stage][state] = br_dist[branch];
        q[stage][state] = br_quant[branch];
    }
}

/// `BcTcvq_FixSearch_fx`: one stage of the fixed-branch tail search; returns its distortion.
fn bctcvq_fix_search(
    x: &[[i16; 2]; NSTAGE],
    cb: &Cb3,
    c: &mut [[i16; 4]; 4],
    q: &mut [[[i16; 2]; NS]; NSTAGE],
    stage: usize,
    inis: i16,
    fins: usize,
    prev_state: &mut i16,
    w: &[[i16; 2]; NSTAGE],
    itc: &Intra,
) -> i32 {
    let stage1 = stage - 1;
    let stage4 = stage - 4;
    let branch = FIXBRANCH_TBL[state_index(shr(inis, 2)) & 3][fins][stage4] as usize;
    let index = state_index(NTRANS2[branch + 2][*prev_state as usize]);
    let pred = predict(&itc[stage1], q[stage1][*prev_state as usize]);
    let target = [sub(x[stage][0], pred[0]), sub(x[stage][1], pred[1])];
    let (best_code, min_dist) = search_column(target, &cb[stage4], w[stage], index, 32);
    *prev_state = NTRANS2[branch][*prev_state as usize];
    c[fins][stage4] = best_code;
    let code = cb[stage4][best_code as usize];
    q[stage][*prev_state as usize] = [add(code[0], pred[0]), add(code[1], pred[1])];
    l_shr(min_dist, 2)
}

/// `optimalPath_fx`: the best trellis path; returns the final block state.
fn optimal_path(
    c_dist: &[[i32; NS]; NSTAGE - 4],
    block_dist: &[i32; NS],
    block_codeword: &[[i16; 4]; NS],
    best_codeword: &mut [i16; NSTAGE],
    code_word: &[[i16; NS]; NSTAGE],
    best_state: &mut [i16; NSTAGE],
    pre_state: &[[i16; NS]; NSTAGE],
) -> usize {
    let mut op_dist = [0i32; NS];
    for state in 0..NS {
        op_dist[state] = l_add(l_shr(c_dist[3][state], 1), l_shr(block_dist[state], 1));
    }
    let mut min_dist = op_dist[0];
    let mut f_block = 0usize;
    for (state, &dist) in op_dist.iter().enumerate().skip(1) {
        if l_sub(dist, min_dist) < 0 {
            f_block = state;
        }
        min_dist = min_dist.min(dist);
    }
    let mut prev_state = f_block;
    best_state[4] = f_block as i16;
    for stage in (0..=NSTAGE - 5).rev() {
        best_codeword[stage] = code_word[stage][prev_state];
        best_state[stage] = pre_state[stage][prev_state];
        prev_state = state_index(best_state[stage]);
    }
    best_codeword[4..8].copy_from_slice(&block_codeword[f_block]);
    f_block
}

/// `quantEnc_fx`: the quantised vector of the chosen codewords.
fn quant_enc(y: &mut [i16], c: &[i16; NSTAGE], cb1: &Cb1, cb2: &Cb2, cb3: &Cb3, itc: &Intra) {
    let mut vec = [[0i16; 2]; NSTAGE];
    vec[0] = cb1[0][c[0] as usize];
    let pred = predict(&itc[0], vec[0]);
    let code = cb1[1][c[1] as usize];
    vec[1] = [add(code[0], pred[0]), add(code[1], pred[1])];
    for stage in 2..NSTAGE - 4 {
        let pred = predict(&itc[stage - 1], vec[stage - 1]);
        let code = cb2[stage - 2][c[stage] as usize];
        vec[stage] = [add(code[0], pred[0]), add(code[1], pred[1])];
    }
    for stage in NSTAGE - 4..NSTAGE {
        let pred = predict(&itc[stage - 1], vec[stage - 1]);
        let code = cb3[stage - 4][c[stage] as usize];
        vec[stage] = [add(code[0], pred[0]), add(code[1], pred[1])];
    }
    for i in 0..NSTAGE {
        for j in 0..N_DIM as usize {
            y[i * N_DIM as usize + j] = vec[i][j];
        }
    }
}

/// `buildCode_fx`: the nine indices of the decoder.
fn build_code(ind: &mut [i16], fins: i16, c: &[i16; NSTAGE], s: &[i16; NSTAGE]) {
    let mut br_index = [0i16; 4];
    for stage in (1..=NSTAGE - 4).rev() {
        if sub(s[stage], 7) > 0 {
            br_index[stage - 1] = 1;
        }
    }
    ind[0] = fins;
    for stage in 0..2 {
        ind[stage + 1] = add(shl(br_index[stage], 4), shr(c[stage], 3));
    }
    for stage in 2..NSTAGE - 4 {
        ind[stage + 1] = add(shl(br_index[stage], 3), shr(c[stage], 3));
    }
    for stage in NSTAGE - 4..NSTAGE {
        ind[stage + 1] = shr(c[stage], 3);
    }
}

/// `BcTcvq_fx`: the BC-TCVQ search of the 16-dim `x` (`x2.56`) with the safety-net (`sn_flag`) or
/// the AR codebooks; `y` the quantised vector, `ind` the nine indices.
fn bctcvq(sn_flag: i16, x: &[i16], y: &mut [i16], weight: &[i16], ind: &mut [i16]) {
    let (cb1, cb2, cb3, itc): (&Cb1, &Cb2, &Cb3, &Intra) = if sn_flag != 0 {
        (
            &SN_TCVQ_CB_SUB1_FX,
            &SN_TCVQ_CB_SUB2_FX,
            &SN_TCVQ_CB_SUB3_FX,
            &SN_INTRACOEFF_FX,
        )
    } else {
        (
            &AR_TCVQ_CB_SUB1_FX,
            &AR_TCVQ_CB_SUB2_FX,
            &AR_TCVQ_CB_SUB3_FX,
            &AR_INTRACOEFF_FX,
        )
    };
    let mut xv = [[0i16; 2]; NSTAGE];
    let mut wv = [[0i16; 2]; NSTAGE];
    for i in 0..NSTAGE {
        for j in 0..2 {
            xv[i][j] = x[2 * i + j];
            wv[i][j] = weight[2 * i + j];
        }
    }
    let mut pre_state = [[0i16; NS]; NSTAGE];
    let mut code_word = [[0i16; NS]; NSTAGE];
    let mut acum_dist = [[0i32; NS]; NSTAGE - 4];
    let mut quant = [[[0i16; 2]; NS]; NSTAGE];

    bctcvq_1st(
        &xv,
        cb1,
        &mut pre_state,
        &mut code_word,
        &mut acum_dist,
        &mut quant,
        &wv,
    );
    bctcvq_2nd(
        &xv,
        cb1,
        &mut pre_state,
        &mut code_word,
        &mut acum_dist,
        &mut quant,
        &wv,
        itc,
    );
    for stage in 2..NSTAGE - 4 {
        bctcvq_sub_block(
            &xv,
            cb2,
            &mut pre_state,
            &mut code_word,
            &mut acum_dist,
            &mut quant,
            stage,
            &wv,
            itc,
        );
    }

    // Initial state of each block.
    let mut ini_block = [0i16; NS];
    for (state, ini) in ini_block.iter_mut().enumerate() {
        let mut prev_state = state;
        for stage in (0..=NSTAGE - 5).rev() {
            prev_state = state_index(pre_state[stage][prev_state]);
        }
        *ini = prev_state as i16;
    }

    // Stages 4 to 7.
    let mut f_state = [0i16; NS];
    let mut f_codeword = [[0i16; 4]; 4];
    let mut block_codeword = [[0i16; 4]; NS];
    let mut block_dist = [0i32; NS];
    for state in 0..NS {
        let inis = ini_block[state];
        let ptr_fins = shr(inis, 2);
        let mut min_dist = MAX_32;
        for i in 0..4usize {
            let fins = add(shl(ptr_fins, 2), i as i16);
            let mut prev_state = state as i16;
            let mut f_dist = bctcvq_fix_search(
                &xv,
                cb3,
                &mut f_codeword,
                &mut quant,
                NSTAGE - 4,
                inis,
                i,
                &mut prev_state,
                &wv,
                itc,
            );
            for stage in NSTAGE - 3..NSTAGE {
                let dist = bctcvq_fix_search(
                    &xv,
                    cb3,
                    &mut f_codeword,
                    &mut quant,
                    stage,
                    inis,
                    i,
                    &mut prev_state,
                    &wv,
                    itc,
                );
                f_dist = l_add(f_dist, dist);
            }
            if l_sub(f_dist, min_dist) < 0 {
                min_dist = f_dist;
                block_dist[state] = min_dist;
                f_state[state] = fins;
                block_codeword[state] = f_codeword[i];
            }
        }
    }

    let mut best_codeword = [0i16; NSTAGE];
    let mut best_state = [0i16; NSTAGE];
    let f_block = optimal_path(
        &acum_dist,
        &block_dist,
        &block_codeword,
        &mut best_codeword,
        &code_word,
        &mut best_state,
        &pre_state,
    );
    quant_enc(y, &best_codeword, cb1, cb2, cb3, itc);
    build_code(ind, f_state[f_block], &best_codeword, &best_state);
}

/// `SVQ_2d_fx`: the best of `size` 8-dim codevectors for `x`, copied to `y[0..M/2]`.
fn svq_2d(x: &[i16], y: &mut [i16], w: &[i16], cb: &[[i16; 8]], size: usize) -> i16 {
    let mut index = 0usize;
    let mut best = MAX_32;
    for (i, row) in cb.iter().enumerate().take(size) {
        let mut distortion = 0i32;
        for j in 0..8 {
            let t = sub(x[j], row[j]);
            distortion = l_add(distortion, l_shr(mult_32_16(l_mult(t, t), w[j]), 1));
        }
        if l_sub(distortion, best) < 0 {
            best = distortion;
            index = i;
        }
    }
    y[..M as usize / 2].copy_from_slice(&cb[index][..M as usize / 2]);
    index as i16
}

/// `qlsf_ARSN_tcvq_Enc_16k_fx`: quantise `x` (`x2.65`) with the BC-TCVQ (and, above 30 bits, the
/// split-VQ refinement); `y` the quantised vector, `indice` the indices (`[0]` the safety-net
/// flag, `[1..10]` the TCVQ, `[10..12]` the SVQ), `w` the LSF weights (Q8). Returns the weighted
/// quantisation error (Q-4).
pub fn qlsf_arsn_tcvq_enc_16k(
    x: &[i16],
    y: &mut [i16],
    indice: &mut [i16],
    w: &[i16],
    n_bits: i16,
    safety_net: i16,
) -> i32 {
    let m = M as usize;
    let mut x_q = [0i16; M as usize];
    let mut error_svq = [0i16; M as usize];
    let mut error_svq_q = [0i16; M as usize];
    let net = sub(safety_net, 1) == 0;

    indice[0] = i16::from(net);
    bctcvq(i16::from(net), x, &mut x_q, w, &mut indice[1..]);
    if sub(n_bits, 30) > 0 {
        for i in 0..m {
            error_svq[i] = if net {
                mult_r(sub(x[i], x_q[i]), SCALE_INV_ARSN_FX[i])
            } else {
                sub(x[i], x_q[i])
            };
        }
        indice[10] = svq_2d(&error_svq, &mut error_svq_q, w, &AR_SVQ_CB1_FX, 32);
        indice[11] = svq_2d(
            &error_svq[8..],
            &mut error_svq_q[8..],
            &w[8..],
            &AR_SVQ_CB2_FX,
            16,
        );
        for i in 0..m {
            x_q[i] = if net {
                add(
                    x_q[i],
                    extract_h(l_shl(l_mult0(error_svq_q[i], SCALE_ARSN_FX[i]), 2)),
                )
            } else {
                add(x_q[i], error_svq_q[i])
            };
        }
    }

    let mut yy = [0i16; M as usize];
    let mut cl = 0i16;
    for i in 0..m {
        yy[i] = sub(x[i], x_q[i]);
        cl = cl.max(abs_s(yy[i]));
    }
    let mut cs = norm_s(cl);
    let mut temp_l = 0i32;
    for i in 0..m {
        yy[i] = shl(yy[i], cs);
        temp_l = l_mac(temp_l, mult(yy[i], shl(w[i], 2)), yy[i]);
    }
    cs = shl(cs, 1);
    temp_l = l_shr(temp_l, cs);
    temp_l = mult_32_16(temp_l, LSF_1_OVER_256SQ);

    y[..m].copy_from_slice(&x_q);
    temp_l
}
