//! TS 26.442 `lib_enc/pitch_ol.c`: open-loop pitch analysis (TS 26.445 §5.1.10).
//!
//! The pitch lag search is divided into two sets. Each set is divided into four sections, none of
//! which can hold a pitch multiple; the maximum of each section is found and the maxima compared:
//!
//! ```text
//!                              1st set              2nd set
//! 1st section: lag delay =  115 down to 62  and  115 down to 78
//! 2nd section: lag delay =   61 down to 32  and   77 down to 41
//! 3rd section: lag delay =   31 down to 17  and   40 down to 22
//! 4th section: lag delay =   16 down to 10  and   21 down to 12
//! ```
//!
//! As there is a margin between section overlaps, especially for longer delays, this section
//! selection is more robust for not finding multiples in the same section when the pitch evolves
//! rapidly. For each section, the length of the vectors to correlate is greater or equal to the
//! longest pitch delay.
//!
//! The reference works on pointers into one scratch buffer per quantity; here every such pointer
//! is an `isize` index into the same array, so the arithmetic reads like the C's.

use crate::evs::cnst::{
    L_FRAME, L_INTERPOL, L_LOOK_12K8, L_SUBFR, L_WSP, L_WSP_MEM, MAX_16, NB, OPL_DECIM, PIT_MAX,
    PIT_MIN, PIT_MIN_12K8, PIT_MIN_EXTEND, PIT_MIN_SHORTER, VOICED_TRANSITION,
};
use crate::evs::com::math_op::{dot_product12, i_mult2, isqrt_lc};
use crate::evs::com::tools::{dotp, maximum};
use crate::evs::enc::pitch_ol2::pitch_ol2;
use crate::evs::rom::{
    H_FIR, LEN1_12K8_FX, LEN_12K8_FX, ONE_DIV_FX, PIT_MAX_12K8_FX, SEC_LENGTH1_12K8_FX,
    SEC_LENGTH_12K8_FX, SUBLEN1_12K8_FX, SUBLEN_12K8_FX,
};
use crate::itu::basic_ops::{
    abs_s, add, extract_h, extract_l, l_add, l_deposit_h, l_deposit_l, l_mac, l_msu, l_mult, l_shl,
    l_shr, mult, negate, norm_l, round_word, shl, shr, sub,
};
use crate::itu::stl2009::{l_mac0, l_mult0};

/// `PIT_MIN2`: pit_min for pitch tracking.
const PIT_MIN2: i16 = 20;
/// `PIT_MIN_1`: pit_min of the second pitch track.
const PIT_MIN_1: i16 = 44;
/// `PIT_MIN2_1`.
const PIT_MIN2_1: i16 = 24;
/// `THR_relE`: -11 (Q8).
const THR_REL_E: i16 = -2816;
/// `THRES0`: threshold to favour smaller pitch lags, 1.17 (Q12).
const THRES0: i16 = 4792;
/// `DELTA0`: multiples' search range initial.
const DELTA0: i16 = 2;
/// `STEP`: multiples' search range increment.
const STEP: i16 = 1;
/// `THRES1`: threshold to favour pitch lags coherence for neighbours, 0.4 (Q15).
const THRES1: i16 = 13107;
/// `DELTA_COH`: maximum pitch lags difference for neighbours to be considered as coherent.
const DELTA_COH: i16 = 14;
/// `THRES3`: threshold to favour pitch lags coherence with previous frames, 0.7 (Q15).
const THRES3: i16 = 22938;
/// `CORR_TH0`: noise threshold for past frame correlations, 0.4 (Q15).
const CORR_TH0: i16 = 13107;
/// `CORR_TH1`: noise threshold for past frame correlations, 0.5 (Q15).
const CORR_TH1: i16 = 16384;
/// `LEN_X`: correlation buffer length.
const LEN_X: usize = (PIT_MAX / OPL_DECIM - PIT_MIN2 / OPL_DECIM + 1) as usize;
/// `COH_FAC`: factor for measuring the pitch coherence, 1.4 (Q12).
const COH_FAC: i16 = 5734;
/// `NSUBSECT`.
const NSUBSECT: usize = 7;
/// `NSECT`.
const NSECT: usize = 4;
/// `NHFR`.
const NHFR: usize = 3;
/// `L_FIR_PO`.
const L_FIR_PO: usize = 5;
/// `L_MEM`.
const L_MEM: usize = L_FIR_PO - 2;
/// The `2*DELTA_COH - 1` taps of the scaling window.
const SCALE_LEN: usize = 2 * DELTA_COH as usize - 1;
/// `2*LEN_X + 3*(DELTA_COH-1)`: the scaled correlation buffer, both tracks and their margins.
const SCALED_LEN: usize = 2 * LEN_X + 3 * (DELTA_COH as usize - 1);
/// `(L_WSP - L_INTERPOL) / OPL_DECIM`: the decimated weighted speech with its memory.
const OLD_WSP2_LEN: usize = ((L_WSP - L_INTERPOL) / OPL_DECIM) as usize;
/// `(L_WSP_MEM - L_INTERPOL) / OPL_DECIM`: the decimated memory.
const WSP2_MEMORY: usize = ((L_WSP_MEM - L_INTERPOL) / OPL_DECIM) as usize;
/// Samples per half-frame at the decimated rate, `2 * (L_SUBFR / OPL_DECIM)`.
const HALF_FRAME: isize = 2 * (L_SUBFR / OPL_DECIM) as isize;
/// `DELTA_COH - 1`, the margin around each correlation track.
const MARGIN: isize = DELTA_COH as isize - 1;

/// `pitch_ol_init_fx`: reset the open-loop pitch memories.
pub fn pitch_ol_init(
    old_thres: &mut i16,
    old_pitch: &mut i16,
    delta_pit: &mut i16,
    old_corr: &mut i16,
) {
    *old_thres = 0;
    *old_pitch = 0;
    *delta_pit = 0;
    *old_corr = 0;
}

/// The scratch state `pitch_ol_fx` keeps on its stack: the scaled correlations of both tracks
/// with their exponents, the section energies and the candidates of the three half-frames.
struct Work {
    scaled_buf: [i16; SCALED_LEN],
    scaled_buf_exp: [i16; SCALED_LEN],
    cor_buf: [i16; 2 * LEN_X],
    exp_sect: [i16; 8],
    exp_sect1: [i16; 8],
    enr0: [i16; NSECT],
    enr0_exp: [i16; NSECT],
    enr0_1: [i16; NSECT],
    enr0_1_exp: [i16; NSECT],
    pitch_x: [[i16; 2 * NSECT]; NHFR],
    scaled_x: [[i16; 2 * NSECT]; NHFR],
    cor_x: [[i16; 2 * NSECT]; NHFR],
}

/// What the search depends on in the previous frames: the section set (`sect0` is 1 when
/// lags below `PIT_MIN` are excluded) and the lag limits derived from it.
#[derive(Clone, Copy)]
struct Search {
    pit_min: i16,
    pit_min1: i16,
    subsect0: usize,
    sect0: usize,
    len_x: i16,
    len_x1: i16,
}

/// `pitch_ol_fx`: compute the open loop pitch lag.
///
/// `pitch` / `voicing` receive the open loop pitch lag (range [29, 231]) and the maximum
/// normalised correlation (Q15) for each of the two half-frames and the look-ahead; `old_pitch`,
/// `old_corr`, `old_thres`, `delta_pit` are the pitch memories of the previous frame (see
/// [`pitch_ol_init`]), `corr_shift` the normalised correlation correction (Q15), `st_old_wsp2` /
/// `mem_decim2` the memories of the decimated weighted speech, `wsp` the weighted speech of the
/// frame and its look-ahead (`L_FRAME + L_LOOK_12k8` samples), `rel_e` the relative frame energy
/// (Q8), `last_class` the classification of the last frame, `bwidth` the bandwidth and
/// `opt_sc_vbr` the SC-VBR flag.
pub fn pitch_ol(
    pitch: &mut [i16],
    voicing: &mut [i16],
    old_pitch: &mut i16,
    old_corr: &mut i16,
    corr_shift: i16,
    old_thres: &mut i16,
    delta_pit: &mut i16,
    st_old_wsp2: &mut [i16],
    wsp: &[i16],
    mem_decim2: &mut [i16],
    rel_e: i16,
    last_class: i16,
    bwidth: i16,
    opt_sc_vbr: i16,
) {
    let mut old_wsp2 = [0i16; OLD_WSP2_LEN];
    let mut scale1 = [0i16; SCALE_LEN];
    let mut work = Work {
        scaled_buf: [0; SCALED_LEN],
        scaled_buf_exp: [0; SCALED_LEN],
        cor_buf: [0; 2 * LEN_X],
        exp_sect: [0; 8],
        exp_sect1: [0; 8],
        enr0: [0; NSECT],
        enr0_exp: [0; NSECT],
        enr0_1: [0; NSECT],
        enr0_1_exp: [0; NSECT],
        pitch_x: [[0; 2 * NSECT]; NHFR],
        scaled_x: [[0; 2 * NSECT]; NHFR],
        cor_x: [[0; 2 * NSECT]; NHFR],
    };
    let mut thres1 = [0i16; 2 * NHFR];
    let mut pitch_tmp = [0i16; 2 * NHFR];
    let mut ind_tmp = [0i16; 2 * NHFR];
    let mut cor_tmp = [0i16; 2 * NHFR];

    // Initialization
    if sub(last_class, VOICED_TRANSITION) < 0 && sub(bwidth, NB) != 0 {
        // reset last pitch reinforcement in case of unvoiced or transitions: it avoids some pitch
        // doublings
        *old_thres = 0;
    }

    let pit_min_coding = PIT_MIN_EXTEND;
    let search = if (sub(bwidth, NB) != 0 && sub(*old_pitch, PIT_MIN) > 0)
        || (sub(bwidth, NB) == 0 && (sub(*old_pitch, PIT_MIN2_1) > 0 || sub(*old_thres, 3277) < 0))
    {
        // 0.1 inQ15
        let pit_min = PIT_MIN / OPL_DECIM;
        let pit_min1 = PIT_MIN_1 / OPL_DECIM;
        Search {
            pit_min,
            pit_min1,
            subsect0: 2,
            sect0: 1,
            len_x: PIT_MAX / OPL_DECIM - pit_min + 1,
            len_x1: PIT_MAX / OPL_DECIM - pit_min1 + 1,
        }
    } else {
        let pit_min = PIT_MIN2 / OPL_DECIM;
        let pit_min1 = PIT_MIN2_1 / OPL_DECIM;
        Search {
            pit_min,
            pit_min1,
            subsect0: 0,
            sect0: 0,
            len_x: PIT_MAX / OPL_DECIM - pit_min + 1,
            len_x1: PIT_MAX / OPL_DECIM - pit_min1 + 1,
        }
    };
    let Search {
        pit_min,
        pit_min1,
        sect0,
        len_x,
        ..
    } = search;

    // Find decimated weighted speech
    // Update wsp buffer with the memory
    // decimation of wsp to search pitch in LF and to reduce complexity
    // Extend the decimation of wsp to the end of the speech buffer
    // Update wsp memory
    pitch_ol_decimate(wsp, st_old_wsp2, mem_decim2, &mut old_wsp2);
    let wsp2 = WSP2_MEMORY as isize;

    // Attenuate the correlation correction factor due to noise.
    // Reset correlation buffer outside the useful range.
    // Find the scaling functions for immediate neigbours and further ones.
    let corr_shift = shr(corr_shift, 1);

    // scaled_buf, scaled_buf_exp: the margins and the exponents start at zero (`set16_fx` in the
    // reference; the work buffers are zero-initialised here).
    pitch_ol_scale_window(&mut scale1, *old_thres);

    // Estimate the new pitch by extrapolating the old pitch value for 2 half-frames
    let mut old_tmp = add(*old_pitch, *delta_pit);
    old_tmp = old_tmp.min(PIT_MAX / OPL_DECIM);
    old_tmp = old_tmp.max(pit_min);
    let mut old_tmp1 = add(old_tmp, *delta_pit);
    old_tmp1 = old_tmp1.min(PIT_MAX / OPL_DECIM);
    old_tmp1 = old_tmp1.max(pit_min);

    // Loop for all three half-frames (current frame + look-ahead)
    let pt_cor0: isize = MARGIN;
    let second_track = pt_cor0 + MARGIN + len_x as isize;

    let mut pt_cor2 = pt_cor0 - pit_min as isize + old_tmp as isize;
    let mut pt_cor4 = pt_cor0 - pit_min1 as isize + old_tmp as isize + MARGIN + len_x as isize;

    for i in 0..NHFR {
        let pt1 = wsp2 + i as isize * HALF_FRAME;

        if i < NHFR - 1 {
            // First two half-frames (current frame)
            pitch_ol_correlate_frame(&mut work, &old_wsp2, &search, pt1);
        } else {
            // 3rd half-frame (look-ahead)
            pitch_ol_correlate_look_ahead(&mut work, &old_wsp2, &search, pt1);
        }

        // Scale all values in each section to the same exponent for upcoming Find_max()
        pitch_ol_align_exponents(&mut work, &search);

        // Save unscaled correlation vector
        let (first, second) = (len_x as usize, search.len_x1 as usize);
        for n in 0..first {
            work.cor_buf[n] = work.scaled_buf[pt_cor0 as usize + n];
        }
        for n in 0..second {
            work.cor_buf[first + n] = work.scaled_buf[second_track as usize + n];
        }

        // Scale correlation function in the neighbourhood of the extrapolated pitch
        let (pt_cor1, pt_cor3) = ((pt_cor2 - MARGIN) as usize, (pt_cor4 - MARGIN) as usize);
        for (offset, &tap) in scale1.iter().enumerate() {
            // all Q15 here
            let low = &mut work.scaled_buf[pt_cor1 + offset];
            *low = add(*low, mult(*low, tap));
            let high = &mut work.scaled_buf[pt_cor3 + offset];
            *high = add(*high, mult(*high, tap));
        }

        // Update for next half-frame & look-ahead
        pt_cor2 = pt_cor0 - pit_min as isize + old_tmp1 as isize;
        pt_cor4 = pt_cor0 - pit_min1 as isize + old_tmp1 as isize + MARGIN + len_x as isize;

        // For each section, find maximum correlation and compute normalized correlation
        pitch_ol_section_maxima(&mut work, &old_wsp2, &search, i, pt1);
    }

    // Favor a smaller delay if it happens that it has its multiple in the longer-delay sections
    // (harmonics check)
    pitch_ol_check_multiples(&mut work, sect0, pit_min_coding, *old_pitch, *old_corr);

    // Do 1st estimate for pitch values
    // Adjust the normalized correlation using estimated noise level
    // Compute the maximum scaling for the neighbour correlation reinforcement
    let add_sect0 = NSECT + sect0;
    let sub_sect0 = (NSECT - sect0) as i16;
    let mut ftmp = 0;
    for i in 0..NHFR {
        // 1st set of pitch candidates
        let ind = maximum(&work.scaled_x[i][sect0..], sub_sect0, &mut ftmp) as usize + sect0;
        ind_tmp[i] = ind as i16;
        pitch_tmp[i] = work.pitch_x[i][ind];
        cor_tmp[i] = add(work.cor_x[i][ind], corr_shift);

        // Higher is the neighbour's correlation, higher is the weighting
        // operands are Q15, result is Q15
        thres1[i] = mult(THRES1, cor_tmp[i]);

        // 2nd set of pitch candidates
        let ind1 =
            maximum(&work.scaled_x[i][add_sect0..], sub_sect0, &mut ftmp) as usize + add_sect0;
        ind_tmp[i + NHFR] = ind1 as i16;
        pitch_tmp[i + NHFR] = work.pitch_x[i][ind1];
        cor_tmp[i + NHFR] = add(work.cor_x[i][ind1], corr_shift);

        // Higher is the neighbour's correlation, higher is the weighting
        // operands are Q15, result is Q15
        thres1[i + NHFR] = mult(THRES1, cor_tmp[i + NHFR]);
    }

    // Take into account previous and next pitch values of the present frame and look-ahead.
    // Choose the pitch lags and normalize correlations for each half-frame & look-ahead
    pitch_neighbour(
        sect0 as i16,
        &pitch_tmp,
        &work.pitch_x,
        &cor_tmp,
        &mut work.scaled_x,
        &thres1,
        &ind_tmp,
    );
    for i in 0..NHFR {
        let mut ind = maximum(&work.scaled_x[i][sect0..], sub_sect0, &mut ftmp) as usize + sect0;
        let mut ind_cor_x = maximum(&work.cor_x[i][sect0..], sub_sect0, &mut ftmp) as usize + sect0;

        let ind1 =
            maximum(&work.scaled_x[i][add_sect0..], sub_sect0, &mut ftmp) as usize + add_sect0;
        let ind1_cor_x =
            maximum(&work.cor_x[i][add_sect0..], sub_sect0, &mut ftmp) as usize + add_sect0;

        if sub(work.scaled_x[i][ind1], work.scaled_x[i][ind]) > 0 {
            ind = ind1;
        }
        if opt_sc_vbr != 0 && sub(work.cor_x[i][ind1_cor_x], work.cor_x[i][ind_cor_x]) > 0 {
            ind_cor_x = ind1_cor_x;
        }
        if opt_sc_vbr != 0
            && sub(
                mult(work.pitch_x[i][ind], 13107 /* 0.4 in Q15 */),
                work.pitch_x[i][ind_cor_x],
            ) < 0
            && sub(
                mult(work.pitch_x[i][ind], 19661 /* 0.6 in Q15 */),
                work.pitch_x[i][ind_cor_x],
            ) > 0
            && sub(work.cor_x[i][ind_cor_x], 29491 /* 0.9 in Q15 */) >= 0
        {
            pitch[i] = work.pitch_x[i][ind_cor_x];
            voicing[i] = work.cor_x[i][ind_cor_x];
        } else {
            pitch[i] = work.pitch_x[i][ind];
            voicing[i] = work.cor_x[i][ind];
        }
    }

    pitch_ol_update_memories(
        pitch, voicing, old_pitch, old_corr, corr_shift, old_thres, delta_pit, rel_e,
    );
}

/// The decimation part of `pitch_ol_fx`: the decimated weighted speech of the frame and of the
/// look-ahead in `old_wsp2` (behind its `WSP2_MEMORY` samples of memory), and the memory update.
fn pitch_ol_decimate(
    wsp: &[i16],
    st_old_wsp2: &mut [i16],
    mem_decim2: &mut [i16],
    old_wsp2: &mut [i16; OLD_WSP2_LEN],
) {
    old_wsp2[..WSP2_MEMORY].copy_from_slice(&st_old_wsp2[..WSP2_MEMORY]);

    lp_decim2_copy(wsp, &mut old_wsp2[WSP2_MEMORY..], L_FRAME, mem_decim2);

    // Avoid uninitialized memory access
    old_wsp2[WSP2_MEMORY + L_FRAME as usize / 2..].fill(0);
    let mut tmp_mem = [mem_decim2[0], mem_decim2[1], mem_decim2[2]];

    // shr() used instead of division by OPL_DECIM
    lp_decim2_copy(
        &wsp[L_FRAME as usize..],
        &mut old_wsp2[WSP2_MEMORY + shr(L_FRAME, 1) as usize..],
        L_LOOK_12K8,
        &mut tmp_mem,
    );

    let half_frame = shr(L_FRAME, 1) as usize;
    st_old_wsp2[..WSP2_MEMORY].copy_from_slice(&old_wsp2[half_frame..half_frame + WSP2_MEMORY]);
}

/// The scaling window of `pitch_ol_fx`: `scale1[DELTA_COH-1 ± i] = old_thres·(1 - i/DELTA_COH)`.
fn pitch_ol_scale_window(scale1: &mut [i16; SCALE_LEN], old_thres: i16) {
    let centre = MARGIN as usize;
    let tmp16 = mult(negate(old_thres), MAX_16 / DELTA_COH);
    let mut k = old_thres;
    for i in 0..DELTA_COH as usize {
        // *pt1 = ( -(*old_thres)/DELTA_COH * i + *old_thres+1.0f );
        // To keep Q15 values, the following code does not add 1 to the result. A scaling factor
        // must be applied accordingly (see next use of scale1)
        scale1[centre + i] = k;
        k = add(k, tmp16);
        scale1[centre - i] = scale1[centre + i];
    }
}

/// `pitch_ol_fx`, first two half-frames (the current frame): the energies of the fixed vector for
/// both sets of sections and the correlations for every lag in `work.scaled_buf`.
fn pitch_ol_correlate_frame(work: &mut Work, wsp2: &[i16], search: &Search, pt1: isize) {
    let Search {
        pit_min,
        subsect0,
        sect0,
        len_x,
        ..
    } = *search;
    let (len, len1) = (&LEN_12K8_FX, &LEN1_12K8_FX);
    let (sublen, sublen1) = (&SUBLEN_12K8_FX, &SUBLEN1_12K8_FX);
    let pit_max = &PIT_MAX_12K8_FX;
    let mut enr = l_deposit_l(1);

    let mut pt_cor1: usize = MARGIN as usize;
    let mut pt_cor3: usize = MARGIN as usize + MARGIN as usize + len_x as usize;
    let mut pt_exp1: usize = MARGIN as usize;
    let mut pt_exp3: usize = pt_cor3;

    let mut pt3 = pt1;
    for j in sect0..NSECT {
        // Find fixed vector energy

        // 1st set
        let mut k = (pt1 - pt3) as i16;
        k = add(k, len[j]);
        while k > 0 {
            enr = l_mac0(enr, wsp2[pt3 as usize], wsp2[pt3 as usize]);
            pt3 += 1;
            k -= 1;
        }
        // keep Q15 normalized result
        let cnt = norm_l(enr);
        work.enr0[j] = extract_h(l_shl(enr, cnt));
        work.enr0_exp[j] = sub(30, cnt);

        // Reduce complexity (length of 'enr2' section is equal or larger than 'enr')
        let mut pt5 = pt3;
        let mut enr2 = l_add(enr, 0); // sets to 'enr' in 1 clock

        // 2nd set
        let mut k = (pt1 - pt5) as i16;
        k = add(k, len1[j]);
        while k > 0 {
            enr2 = l_mac0(enr2, wsp2[pt5 as usize], wsp2[pt5 as usize]);
            pt5 += 1;
            k -= 1;
        }
        let cnt = norm_l(enr2);
        work.enr0_1[j] = extract_h(l_shl(enr2, cnt));
        work.enr0_1_exp[j] = sub(30, cnt);
    }

    // Find correlation for the non-overlapping pitch lag values
    work.exp_sect[subsect0] = 0;

    let mut pt2 = pt1 - pit_min as isize;
    let mut tmp16 = work.exp_sect[subsect0];

    let mut k = (pt2 - pt1) as i16;
    k = k.wrapping_add(pit_max[subsect0]);

    if k >= 0 {
        let len_temp = sublen[0];

        while k >= 0 {
            // Keep Q15 normalized result
            // shr by 1 to make room for scaling in the neighbourhood of the extrapolated pitch
            // Update exponent to reflect shr by 1
            let mut exp = 0;
            let dot = dot_product12(
                &wsp2[pt1 as usize..],
                &wsp2[pt2 as usize..],
                len_temp,
                &mut exp,
            );
            pt2 -= 1;
            work.scaled_buf_exp[pt_exp1] = exp;
            work.scaled_buf[pt_cor1] = extract_h(l_shr(dot, 1));

            // save the biggest exponent
            tmp16 = tmp16.max(work.scaled_buf_exp[pt_exp1]);

            pt_cor1 += 1;
            pt_exp1 += 1;
            k -= 1;
        }
    }
    work.exp_sect[subsect0] = tmp16;

    // For each subsection, find the correlation
    for j in subsect0..NSUBSECT {
        let mut k = (pt2 - pt1) as i16;
        k = add(k, pit_max[j + 1]);
        work.exp_sect[j + 1] = 0;
        work.exp_sect1[j] = 0;

        if k >= 0 {
            let mut ind = work.exp_sect[j + 1];
            let mut ind1 = work.exp_sect1[j];

            while k >= 0 {
                // Keep Q15 normalized result
                // shr by 1 to make room for scaling in the neighbourhood of the extrapolated pitch
                // Update exponent to reflect shr by 1 (done in Dot_product12_OL() for
                // pt_cor3/pt_exp3)
                let (mut sum1, mut exp, mut exp2) = (0, 0, 0);
                let dot = dot_product12_ol(
                    &mut sum1,
                    &wsp2[pt1 as usize..],
                    &wsp2[pt2 as usize..],
                    sublen[j],
                    sublen1[j],
                    &mut exp,
                    &mut exp2,
                );
                pt2 -= 1;
                work.scaled_buf[pt_cor3] = sum1;
                work.scaled_buf_exp[pt_exp1] = exp;
                work.scaled_buf_exp[pt_exp3] = exp2;
                work.scaled_buf[pt_cor1] = extract_h(l_shr(dot, 1));

                // save the biggest exponent
                ind = ind.max(work.scaled_buf_exp[pt_exp1]);
                ind1 = ind1.max(work.scaled_buf_exp[pt_exp3]);

                pt_cor1 += 1;
                pt_exp1 += 1;
                pt_cor3 += 1;
                pt_exp3 += 1;
                k -= 1;
            }
            work.exp_sect[j + 1] = ind;
            work.exp_sect1[j] = ind1;
        }
    }
}

/// `pitch_ol_fx`, 3rd half-frame (the look-ahead): as [`pitch_ol_correlate_frame`], with the
/// vectors running backwards from the end of the look-ahead.
fn pitch_ol_correlate_look_ahead(work: &mut Work, wsp2: &[i16], search: &Search, pt1: isize) {
    let Search {
        pit_min,
        subsect0,
        sect0,
        len_x,
        ..
    } = *search;
    let (len, len1) = (&LEN_12K8_FX, &LEN1_12K8_FX);
    let (sublen, sublen1) = (&SUBLEN_12K8_FX, &SUBLEN1_12K8_FX);
    let pit_max = &PIT_MAX_12K8_FX;
    let mut enr = l_deposit_l(1);

    let mut pt_cor1: usize = MARGIN as usize;
    let mut pt_cor3: usize = MARGIN as usize + MARGIN as usize + len_x as usize;
    let mut pt_exp1: usize = MARGIN as usize;
    let mut pt_exp3: usize = pt_cor3;

    let pt6 = pt1 + L_LOOK_12K8 as isize / OPL_DECIM as isize - 1;
    let mut pt3 = pt6;

    // For each section in both sets, find fixed vector energy
    for j in sect0..NSECT {
        // 1st set
        let mut k = (pt3 - pt6) as i16;
        k = add(k, len[j]);
        while k > 0 {
            enr = l_mac0(enr, wsp2[pt3 as usize], wsp2[pt3 as usize]);
            pt3 -= 1;
            k -= 1;
        }

        let cnt = norm_l(enr);
        work.enr0[j] = extract_h(l_shl(enr, cnt)); // qwsp+cnt-16
        work.enr0_exp[j] = sub(30, cnt);

        // Reduce complexity (length of 'enr2' section is equal or larger than 'enr')
        let mut pt5 = pt3;
        let mut enr2 = l_add(enr, 0);

        // 2nd set
        let mut k = (pt5 - pt6) as i16;
        k = add(k, len1[j]);
        while k > 0 {
            enr2 = l_mac0(enr2, wsp2[pt5 as usize], wsp2[pt5 as usize]);
            pt5 -= 1;
            k -= 1;
        }

        let cnt = norm_l(enr2);
        work.enr0_1[j] = extract_h(l_shl(enr2, cnt)); // qwsp+cnt-16
        work.enr0_1_exp[j] = sub(30, cnt);
    }

    // Set pointers
    let mut pt2;
    let mut k;
    if sect0 != 0 {
        pt2 = pt6 - add(pit_max[1], 1) as isize;
        k = sub(pit_max[2], pit_max[1]);
    } else {
        pt2 = pt6 - pit_min as isize;
        k = 2;
    }

    // Find correlation for the non-overlapping pitch lag values
    work.exp_sect[subsect0] = 0;

    let mut tmp16 = work.exp_sect[subsect0];

    if k > 0 {
        let len_temp = sublen[0];

        while k > 0 {
            // Following lines are equivalent of Dot_product12() but with a backward incrementing
            let mut ltmp = l_deposit_l(1);
            for m in 0..len_temp as isize {
                ltmp = l_mac(ltmp, wsp2[(pt6 - m) as usize], wsp2[(pt2 - m) as usize]);
            }

            // Normalize acc in Q31
            let tmp16_2 = norm_l(ltmp);
            ltmp = l_shl(ltmp, tmp16_2);
            work.scaled_buf_exp[pt_exp1] = sub(30, tmp16_2); // exponent = 0..30

            // Save result
            work.scaled_buf[pt_cor1] = extract_h(l_shr(ltmp, 1));

            // Save the biggest exponent
            tmp16 = tmp16.max(work.scaled_buf_exp[pt_exp1]);

            pt_cor1 += 1;
            pt_exp1 += 1;
            pt2 -= 1;
            k -= 1;
        }
        work.exp_sect[subsect0] = tmp16;
    }

    // For each subsection, find the correlation (overlapping pitch lag values)
    for j in subsect0..NSUBSECT {
        work.exp_sect[j + 1] = 0;
        work.exp_sect1[j] = 0;

        let mut ind = work.exp_sect[j + 1];
        let mut ind1 = work.exp_sect1[j];

        let mut k = sub(pit_max[j + 1], pit_max[j]);

        while k > 0 {
            let (mut sum1, mut exp, mut exp2) = (0, 0, 0);
            let dot = dot_product12_ol_back(
                &mut sum1,
                wsp2,
                pt6 as usize,
                wsp2,
                pt2 as usize,
                sublen[j],
                sublen1[j],
                &mut exp,
                &mut exp2,
            );
            pt2 -= 1;
            work.scaled_buf[pt_cor3] = sum1;
            work.scaled_buf_exp[pt_exp1] = exp;
            work.scaled_buf_exp[pt_exp3] = exp2;
            work.scaled_buf[pt_cor1] = extract_h(l_shr(dot, 1));

            // Save the biggest exponent
            ind = ind.max(work.scaled_buf_exp[pt_exp1]);
            ind1 = ind1.max(work.scaled_buf_exp[pt_exp3]);

            pt_cor1 += 1;
            pt_exp1 += 1;
            pt_cor3 += 1;
            pt_exp3 += 1;
            k -= 1;
        }
        work.exp_sect[j + 1] = ind;
        work.exp_sect1[j] = ind1;
    }
}

/// `pitch_ol_fx`: scale all values of each section of both tracks to the same exponent.
fn pitch_ol_align_exponents(work: &mut Work, search: &Search) {
    let sect0 = search.sect0;
    let first_track = MARGIN as usize;
    let second_track = first_track + MARGIN as usize + search.len_x as usize;

    let (sec_length, sec_length1) = (&SEC_LENGTH_12K8_FX, &SEC_LENGTH1_12K8_FX);

    let mut offset: i16 = 0;
    let mut offset1: i16 = 0;
    work.exp_sect1[7] = 0; // padding

    // pt_cor5 / pt_exp2 walk the first track, pt_cor6 / pt_exp4 the second
    let mut pt_cor5 = first_track;
    let mut pt_exp2 = first_track;
    let mut pt_cor6 = second_track;
    let mut pt_exp4 = second_track;

    for j in sect0..NSECT {
        let mut exp_sect0 = work.exp_sect[j * 2].max(work.exp_sect[j * 2 + 1]);

        // scaling of exp for track 1
        offset = add(offset, sec_length[j]);
        let mut k = (first_track as isize - pt_cor5 as isize) as i16;
        k = add(k, offset);
        while k > 0 {
            let cnt = sub(exp_sect0, work.scaled_buf_exp[pt_exp2]);
            let mut tmp16 = 15.min(cnt);
            if cnt > 0 {
                tmp16 = shr(work.scaled_buf[pt_cor5], tmp16);
            }
            if cnt > 0 {
                work.scaled_buf[pt_cor5] = tmp16;
            }
            work.scaled_buf_exp[pt_exp2] = work.scaled_buf_exp[pt_exp2].max(exp_sect0);
            pt_cor5 += 1;
            pt_exp2 += 1;
            k -= 1;
        }

        exp_sect0 = work.exp_sect1[j * 2].max(work.exp_sect1[j * 2 + 1]);

        // scaling of exp for track 2
        offset1 = add(offset1, sec_length1[j]);
        let mut k = (first_track as isize - pt_cor6 as isize + MARGIN) as i16;
        k = add(k, search.len_x);
        k = add(k, offset1);
        while k > 0 {
            let cnt = sub(exp_sect0, work.scaled_buf_exp[pt_exp4]);
            let mut tmp16 = 15.min(cnt);
            if cnt > 0 {
                tmp16 = shr(work.scaled_buf[pt_cor6], tmp16);
            }
            if cnt > 0 {
                work.scaled_buf[pt_cor6] = tmp16;
            }
            work.scaled_buf_exp[pt_exp4] = work.scaled_buf_exp[pt_exp4].max(exp_sect0);
            pt_cor6 += 1;
            pt_exp4 += 1;
            k -= 1;
        }
    }
}

/// `pitch_ol_fx`: for each section of both sets, the maximum correlation of half-frame `i`
/// (`pt1` the index of its first sample in the decimated weighted speech) and the normalised
/// correlations `cor_x` (Q15) and `scaled_x` (Q12) of that candidate.
fn pitch_ol_section_maxima(work: &mut Work, wsp2: &[i16], search: &Search, i: usize, pt1: isize) {
    let Search {
        pit_min,
        pit_min1,
        sect0,
        len_x,
        ..
    } = *search;
    let (len, len1) = (&LEN_12K8_FX, &LEN1_12K8_FX);
    let (sec_length, sec_length1) = (&SEC_LENGTH_12K8_FX, &SEC_LENGTH1_12K8_FX);

    let pt_cor0 = MARGIN as usize;
    let pt_exp1 = MARGIN as usize;
    let pt_exp3 = 2 * MARGIN as usize + len_x as usize;
    let mut pt_cor1 = pt_cor0;
    let mut offset: i16 = 0;
    let mut pt_cor3 = pt_cor0 + MARGIN as usize + len_x as usize;
    let mut offset1: i16 = 0;
    let mut ftmp = 0;

    for j in sect0..NSECT {
        // 1st set
        let mut offset_la = 0;
        if sub(i as i16, 2) == 0 {
            offset_la = sub(L_LOOK_12K8 / OPL_DECIM, len[j]);
        }

        // 2nd set
        let mut offset_la1 = 0;
        if sub(i as i16, 2) == 0 {
            offset_la1 = sub(L_LOOK_12K8 / OPL_DECIM, len1[j]);
        }

        // 1st set of candidates
        let ind = add(
            maximum(&work.scaled_buf[pt_cor1..], sec_length[j], &mut ftmp),
            offset,
        );
        work.pitch_x[i][j] = add(ind, pit_min);
        // selected moving vector
        let pt2 = pt1 - work.pitch_x[i][j] as isize + offset_la as isize;

        let mut enr1_exp = 0;
        let mut enr1 = add(
            extract_h(dotp(
                &wsp2[pt2 as usize..],
                &wsp2[pt2 as usize..],
                len[j],
                &mut enr1_exp,
            )),
            1,
        );

        let mut enr2 = l_mult(work.enr0[j], enr1);
        let mut enr2_exp = norm_l(enr2);
        enr2 = l_shl(enr2, enr2_exp);
        enr2_exp = sub(
            31,
            add(sub(28, add(work.enr0_exp[j], enr1_exp)), add(enr2_exp, 1)),
        );

        enr2 = isqrt_lc(enr2, &mut enr2_exp); // 1/sqrt(energy)  31-enr2_exp
        enr1_exp = norm_l(enr2);
        enr1 = extract_h(l_shl(enr2, enr1_exp)); // 31-enr2_exp+enr1_exp-16
        enr1_exp = sub(enr2_exp, enr1_exp); // 15-enr1_exp

        let ind = ind as usize;
        let mut ltmp = l_mult0(work.cor_buf[ind], enr1);
        let q_cor_x = add(
            sub(15, enr1_exp),
            sub(14, work.scaled_buf_exp[pt_exp1 + ind]),
        );
        work.cor_x[i][j] = extract_h(l_shr(ltmp, sub(q_cor_x, 31)));

        ltmp = l_mult0(work.scaled_buf[pt_cor0 + ind], enr1);
        let q_scaled_x = add(
            sub(15, enr1_exp),
            sub(14, work.scaled_buf_exp[pt_exp1 + ind]),
        );
        work.scaled_x[i][j] = round_word(l_shl(ltmp, sub(16 + 12, q_scaled_x)));

        pt_cor1 += sec_length[j] as usize;
        offset = add(offset, sec_length[j]);

        // 2nd set of candidates
        let ind1 = add(
            maximum(&work.scaled_buf[pt_cor3..], sec_length1[j], &mut ftmp),
            offset1,
        );
        work.pitch_x[i][j + NSECT] = add(ind1, pit_min1);
        let pt4 = pt1 - work.pitch_x[i][j + NSECT] as isize + offset_la1 as isize; // selected moving vector

        enr1_exp = 0;
        enr1 = add(
            extract_h(dotp(
                &wsp2[pt4 as usize..],
                &wsp2[pt4 as usize..],
                len1[j],
                &mut enr1_exp,
            )),
            1,
        );

        enr2 = l_mult(work.enr0_1[j], enr1);
        enr2_exp = norm_l(enr2);
        enr2 = l_shl(enr2, enr2_exp);

        enr2_exp = sub(
            31,
            add(sub(28, add(work.enr0_1_exp[j], enr1_exp)), add(enr2_exp, 1)),
        );
        enr2 = isqrt_lc(enr2, &mut enr2_exp); // 1/sqrt(energy)  31-enr2_exp
        enr1_exp = norm_l(enr2);
        enr1 = extract_h(l_shl(enr2, enr1_exp)); // 31-enr2_exp+enr1_exp-16
        enr1_exp = sub(enr2_exp, enr1_exp); // 15-enr1_exp

        let ind1 = ind1 as usize;
        ltmp = l_mult0(work.cor_buf[ind1 + len_x as usize], enr1);

        let q_cor_x = add(
            sub(15, enr1_exp),
            sub(14, work.scaled_buf_exp[pt_exp3 + ind1]),
        );
        work.cor_x[i][j + NSECT] = extract_h(l_shr(ltmp, q_cor_x - 31));

        ltmp = l_mult0(
            work.scaled_buf[pt_cor0 + ind1 + MARGIN as usize + len_x as usize],
            enr1,
        );
        let q_scaled_x = add(
            sub(15, enr1_exp),
            sub(14, work.scaled_buf_exp[pt_exp3 + ind1]),
        );
        work.scaled_x[i][j + NSECT] = round_word(l_shl(ltmp, sub(16 + 12, q_scaled_x)));

        pt_cor3 += sec_length1[j] as usize;
        offset1 = add(offset1, sec_length1[j]);
    }
}

/// `pitch_ol_fx`: favour a smaller delay if it happens that it has its multiple in the
/// longer-delay sections (harmonics check), for both half-frames and the look-ahead.
fn pitch_ol_check_multiples(
    work: &mut Work,
    sect0: usize,
    pit_min_coding: i16,
    old_pitch: i16,
    old_corr: i16,
) {
    let pit_max = &PIT_MAX_12K8_FX;
    let multiple = |fac: &mut i16,
                    pitch0: i16,
                    pitch1: i16,
                    pit_max0: i16,
                    corr: &mut i16,
                    delta: i16,
                    step: i16| {
        find_mult(
            fac, pitch0, pitch1, pit_max0, corr, old_pitch, old_corr, delta, step,
        );
    };

    for i in 0..3 {
        // the two half-frames (DELTA0, STEP), then the look-ahead (2, 2 for its first multiple)
        let (delta, step) = if i < 2 { (DELTA0, STEP) } else { (2, 2) };
        let p = work.pitch_x[i];
        let corr = &mut work.scaled_x[i];

        // 1st set; multiples in the 3rd, the 2nd and, with section 0, the first section
        let mut fac = THRES0;
        multiple(&mut fac, p[2], p[3], pit_max[7], &mut corr[2], delta, step);
        multiple(&mut fac, p[1], p[2], pit_max[5], &mut corr[1], DELTA0, STEP);
        if sect0 == 0 && sub(shl(p[0], 1), pit_min_coding) >= 0 {
            multiple(&mut fac, p[0], p[1], pit_max[3], &mut corr[0], DELTA0, STEP);
        }

        // 2nd set
        fac = THRES0;
        let q = NSECT;
        multiple(
            &mut fac,
            p[q + 2],
            p[q + 3],
            pit_max[7],
            &mut corr[q + 2],
            delta,
            step,
        );
        multiple(
            &mut fac,
            p[q + 1],
            p[q + 2],
            pit_max[6],
            &mut corr[q + 1],
            DELTA0,
            STEP,
        );
        if sect0 == 0 && sub(shl(p[q], 1), pit_min_coding) >= 0 {
            multiple(
                &mut fac,
                p[q],
                p[q + 1],
                pit_max[4],
                &mut corr[q],
                DELTA0,
                STEP,
            );
        }
    }
}

/// `pitch_ol_fx`: the pitch of the frame from the candidates, the memories for the next frame
/// (the correlation threshold, the correlation, the extrapolated pitch evolution and the last
/// pitch), and the pitch of the decimated signal brought back to the full 12.8 kHz rate.
fn pitch_ol_update_memories(
    pitch: &mut [i16],
    voicing: &[i16],
    old_pitch: &mut i16,
    old_corr: &mut i16,
    corr_shift: i16,
    old_thres: &mut i16,
    delta_pit: &mut i16,
    rel_e: i16,
) {
    // Increase the threshold for correlation reinforcement with the past if correlation high and
    // pitch stable

    // all Q15 here
    // cor_mean = 0.5f * (voicing[0] + voicing[1]) + corr_shift;
    let mut ltmp = l_mult(voicing[0], 16384);
    ltmp = l_mac(ltmp, voicing[1], 16384);
    let cor_mean = round_word(l_add(ltmp, i32::from(corr_shift)));

    // pitch unstable in present frame or from previous frame or normalized correlation too low
    let coh_flag = pitch_coherence(pitch[0], pitch[1], COH_FAC, DELTA_COH);
    let coh_flag1 = pitch_coherence(pitch[0], *old_pitch, COH_FAC, DELTA_COH);

    if coh_flag == 0 || coh_flag1 == 0 || sub(cor_mean, CORR_TH0) < 0 || sub(rel_e, THR_REL_E) < 0 {
        // Reset the threshold
        *old_thres = 0;
    } else {
        // The threshold increase is directly dependent on normalized correlation
        // *old_thres += (0.16f * cor_mean);
        *old_thres = round_word(l_mac(l_deposit_h(*old_thres), 5243, cor_mean));
    }

    *old_thres = (*old_thres).min(THRES3);

    if sub(voicing[1], voicing[0]) > 0 {
        *old_corr = voicing[1];
    } else {
        *old_corr = cor_mean;
    }

    // Extrapolate the pitch value for the next frame by estimating the pitch evolution. This
    // value is added to the old_pitch in the next frame and is then used when the normalized
    // correlation is reinforced by the past estimate
    let mut tmp_buf = [0i16; NHFR + 1];
    tmp_buf[0] = *old_pitch;
    tmp_buf[1..].copy_from_slice(&pitch[..NHFR]);

    *delta_pit = 0;
    let mut cnt: i16 = 0;

    for i in 0..NHFR {
        let diff = sub(tmp_buf[i + 1], tmp_buf[i]);
        let coh_flag = pitch_coherence(tmp_buf[i], tmp_buf[i + 1], COH_FAC, DELTA_COH);

        if coh_flag != 0 {
            *delta_pit = add(*delta_pit, diff);
        }
        cnt = add(cnt, coh_flag);
    }
    if sub(cnt, 2) == 0 {
        // *delta_pit /= 2;
        *delta_pit = shr(*delta_pit, 1);
    }
    if sub(cnt, 3) == 0 {
        let k = *delta_pit;
        // *delta_pit /= 3;
        if k < 0 {
            *delta_pit = mult(*delta_pit, -32768);
        }
        let mut tmp16 = mult(*delta_pit, 10923);
        if k < 0 {
            tmp16 = mult(tmp16, -32768);
        }
        *delta_pit = tmp16;
    }

    // Update old pitch, upsample pitch
    *old_pitch = pitch[1];

    for value in &mut pitch[..NHFR] {
        // compensate decimation
        *value = i_mult2(*value, OPL_DECIM);
    }
}

/// `find_mult_fx`: verify whether the maximum pitch delays in higher sections have multiples in
/// lower sections, and reinforce the correlation `corr` (Q12) of the shorter-delay section.
/// `fac` is the correlation scaling factor (Q12), `pitch0` / `pitch1` the pitches of the maximum
/// correlation in the shorter / longer-delay section, `pit_max0` the maximum pitch delay of the
/// longer-delay section, `old_pitch` / `old_corr` the pitch and correlation of the previous frame
/// and `delta` / `step` the multiples' initial search range and its increment.
pub fn find_mult(
    fac: &mut i16,
    pitch0: i16,
    pitch1: i16,
    pit_max0: i16,
    corr: &mut i16,
    old_pitch: i16,
    old_corr: i16,
    delta: i16,
    step: i16,
) {
    let mut delta = delta;
    let mut pit_min = shl(pitch0, 1); // double the higher section pitch

    // check for section boundary
    while sub(pit_min, add(pit_max0, delta)) <= 0 {
        // if multiple in the allowed range
        if sub(abs_s(sub(pit_min, pitch1)), delta) <= 0 {
            let l_tmp = l_shl(l_mult(*corr, *fac), 3);

            // if ( *old_corr < 0.6f || (float)pitch0 > (float)*old_pitch * 0.4f )
            if sub(19660, old_corr).max(sub(pitch0, mult(old_pitch, 13107))) > 0 {
                // reinforce the normalized correlation
                // operands are Q12, result is Q12
                *corr = extract_h(l_tmp);
            }
            // operands are Q12, result is Q12
            *fac = extract_h(l_shl(l_mult(*fac, THRES0), 3));
        }
        pit_min = add(pit_min, pitch0); // next multiple
        delta = add(delta, step); // the incertitude to the allowed range
    }
}

/// `pitch_neighbour_fx`: verify whether the maximum correlation pitch lag is coherent with the
/// neighbour values, and reinforce `corr` (Q12, the correlation of each half-frame and
/// look-ahead) accordingly. `sect0` indicates whether section 0 (below `PIT_MIN`) is used,
/// `pitch_tmp` the estimated pitch values, `pitch` the tested ones, `corr_tmp` the raw normalised
/// correlation (Q15), `thres1` the maximum scaling for the immediate neighbours (Q15) and
/// `ind_tmp` the best section index for each half-frame and look-ahead.
pub fn pitch_neighbour(
    sect0: i16,
    pitch_tmp: &[i16],
    pitch: &[[i16; 2 * NSECT]; NHFR],
    corr_tmp: &[i16],
    corr: &mut [[i16; 2 * NSECT]; NHFR],
    thres1: &[i16],
    ind_tmp: &[i16],
) {
    // 1st set of sections, then the 2nd (offset NHFR in the per-half-frame arrays, NSECT in the
    // per-section ones)
    for set in 0..2 {
        let set_half = set * NHFR;
        let set_section = set * NSECT;
        for k in sect0 as usize..NSECT {
            // loop for each section
            let mut limit = 3;
            if sub(k as i16, NSECT as i16 - 1) == 0 {
                // the number of tests depends on the section
                limit = 2;
            }
            // for the 2 half-frames and look-ahead
            for i in 0..limit {
                // Compare pitch values of the present frame
                // Verify pitch coherence with neighbours (including past pitch)
                for j in 0..limit {
                    // Exclude itself, of course
                    if j == i {
                        continue;
                    }
                    // reinforcement can happen only if the correlation is high enough
                    if sub(corr_tmp[j + set_half], CORR_TH1) < 0 {
                        continue;
                    }
                    // Find difference of pitch values
                    let delta = abs_s(sub(pitch[i][set_section + k], pitch_tmp[j + set_half]));
                    let coh_flag = pitch_coherence(
                        pitch[i][set_section + k],
                        pitch_tmp[j + set_half],
                        COH_FAC,
                        DELTA_COH,
                    );

                    if coh_flag == 0 {
                        continue;
                    }
                    let thres = thres1[j + set_half];
                    // Favour stability across sections, favour closer values
                    // `fac * delta` of the 1st set is the integer product, of the 2nd the halved one
                    let times_delta = |fac: i16| {
                        if set == 0 {
                            i_mult2(fac, delta)
                        } else {
                            extract_l(l_shr(l_mult(fac, delta), 1))
                        }
                    };
                    let fac = if sub(ind_tmp[j + set_half], add(set_section as i16, k as i16)) == 0
                    {
                        // corr[i][k] *= ( -thres1[j]/DELTA1 * delta + thres1[j]+1 );
                        // operands are Q15, except corr[i][k] which is Q12
                        let scaled = mult(negate(thres), MAX_16 / DELTA_COH);
                        add(times_delta(scaled), thres)
                    } else {
                        // corr[i][k] *= ( -thres1[j]/DELTA1 * 0.625f * delta + 0.625f * thres1[j]
                        // +1.0f );
                        let scaled = mult(negate(thres), 20479 / DELTA_COH);
                        add(times_delta(scaled), mult(20479, thres))
                    };
                    let value = corr[i][set_section + k];
                    corr[i][set_section + k] = add(value, mult(fac, value));
                }
            }
        }
    }
}

/// `pitch_coherence_fx`: verify whether the pitch evolution is smooth; returns 1 if `pitch0` and
/// `pitch1` are within the ratio `fac_max` (Q12) and the difference `diff_max` of each other.
#[must_use]
pub fn pitch_coherence(pitch0: i16, pitch1: i16, fac_max: i16, diff_max: i16) -> i16 {
    let smaller = pitch0.min(pitch1);
    let larger = pitch0.max(pitch1);

    let mut pc = 0;
    // Changed to <= to keep BE
    if sub(larger, extract_h(l_shl(l_mult(fac_max, smaller), 3))) <= 0
        && sub(sub(larger, smaller), diff_max) < 0
    {
        pc = 1;
    }

    pc
}

/// `LP_Decim2_Copy`: decimate `x[0..l]` by 2 with the 2nd order FIR `H_fir` (5 taps) into
/// `y[0..l/2]`; `mem` (3 samples) is the filter state, updated.
pub fn lp_decim2_copy(x: &[i16], y: &mut [i16], l: i16, mem: &mut [i16]) {
    let mut x_buf = [0i16; L_FRAME as usize + L_MEM];
    let l = l.max(0) as usize;

    // copy initial filter states into buffer
    x_buf[..L_MEM].copy_from_slice(&mem[..L_MEM]);
    x_buf[L_MEM..L_MEM + l].copy_from_slice(&x[..l]);
    if l & 1 != 0 {
        // Fix for valgrind error in case l is odd. Anyway this function will be removed.
        x_buf[L_MEM + l] = x_buf[L_MEM + l - 1];
    }

    for i in 0..L_MEM {
        mem[i] = x[l - L_MEM + i];
    }
    let mut p_x = 0;
    let mut j = 0;
    let mut i = 0;
    while i < l {
        let mut l_tmp = l_mult(x_buf[p_x], H_FIR[0]);
        for k in 1..L_FIR_PO {
            l_tmp = l_mac(l_tmp, x_buf[p_x + k], H_FIR[k]);
        }
        p_x += 2;

        y[j] = round_word(l_tmp);
        j += 1;
        i += 2;
    }
}

/// `Dot_product12_OL`: two dot products of `x` and `y` of different lengths (`lg`, `lg2`) in one
/// pass. Returns the normalised (Q31) sum over `lg` samples with its exponent in `exp`; the sum
/// over `lg2` samples goes to `sum1` as a Q15 mantissa (halved) with its exponent in `exp2`.
pub fn dot_product12_ol(
    sum1: &mut i16,
    x: &[i16],
    y: &[i16],
    lg: i16,
    lg2: i16,
    exp: &mut i16,
    exp2: &mut i16,
) -> i32 {
    let mut l_sum = l_mac(1, x[0], y[0]);
    let l_sum2;
    if sub(lg, lg2) <= 0 {
        let mut i = 1;
        while i < lg as usize {
            l_sum = l_mac(l_sum, x[i], y[i]);
            i += 1;
        }
        // sets to 'L_sum' in 1 clock
        let mut partial = l_add(0, l_sum);
        while i < lg2 as usize {
            partial = l_mac(partial, x[i], y[i]);
            i += 1;
        }
        l_sum2 = partial;
    } else {
        let mut i = 1;
        while i < lg2 as usize {
            l_sum = l_mac(l_sum, x[i], y[i]);
            i += 1;
        }
        // sets to 'L_sum' in 1 clock
        l_sum2 = l_add(0, l_sum);
        while i < lg as usize {
            l_sum = l_mac(l_sum, x[i], y[i]);
            i += 1;
        }
    }
    dot_product12_ol_normalise(l_sum, l_sum2, sum1, exp, exp2)
}

/// `Dot_product12_OL_back`: [`dot_product12_ol`] computed backward, `x[x_at - i] · y[y_at - i]`.
pub fn dot_product12_ol_back(
    sum1: &mut i16,
    x: &[i16],
    x_at: usize,
    y: &[i16],
    y_at: usize,
    lg: i16,
    lg2: i16,
    exp: &mut i16,
    exp2: &mut i16,
) -> i32 {
    let mut l_sum = l_mac(1, x[x_at], y[y_at]);
    let l_sum2;
    if sub(lg, lg2) <= 0 {
        let mut i = 1;
        while i < lg as usize {
            l_sum = l_mac(l_sum, x[x_at - i], y[y_at - i]);
            i += 1;
        }
        // sets to 'L_sum' in 1 clock
        let mut partial = l_add(0, l_sum);
        while i < lg2 as usize {
            partial = l_mac(partial, x[x_at - i], y[y_at - i]);
            i += 1;
        }
        l_sum2 = partial;
    } else {
        let mut i = 1;
        while i < lg2 as usize {
            l_sum = l_mac(l_sum, x[x_at - i], y[y_at - i]);
            i += 1;
        }
        // sets to 'L_sum' in 1 clock
        l_sum2 = l_add(0, l_sum);
        while i < lg as usize {
            l_sum = l_mac(l_sum, x[x_at - i], y[y_at - i]);
            i += 1;
        }
    }
    dot_product12_ol_normalise(l_sum, l_sum2, sum1, exp, exp2)
}

/// The common tail of `Dot_product12_OL` and `Dot_product12_OL_back`: normalise both sums in Q31.
fn dot_product12_ol_normalise(
    l_sum: i32,
    l_sum2: i32,
    sum1: &mut i16,
    exp: &mut i16,
    exp2: &mut i16,
) -> i32 {
    // Q31
    let mut sft = norm_l(l_sum);
    let l_sum = l_shl(l_sum, sft);
    *exp = sub(30, sft); // exponent = 0..30

    sft = norm_l(l_sum2);
    let l_sum2 = l_shl(l_sum2, sft);
    *exp2 = sub(30, sft); // exponent = 0..30

    *sum1 = extract_h(l_shr(l_sum2, 1));

    l_sum
}

/// `pitchDoubling_det`: look for a pitch at half, a third and a quarter of the open-loop pitch
/// (`pitch_ol`, two values) in the weighted speech `wspeech[wspeech_at..]`, keeping the divided
/// lag and its fractional pitch / voicing (`t_op_fr`, `voicing_fr`, four subframes) when the
/// voicing sum improves. Narrow-band TCX only.
pub fn pitch_doubling_det(
    wspeech: &[i16],
    wspeech_at: usize,
    pitch_ol: &mut [i16],
    t_op_fr: &mut [i16],
    voicing_fr: &mut [i16],
) {
    let mut new_op_fr = [0i16; 2];
    let mut new_voicing = [0i16; 2];

    // save initial values
    let mut new_top = [pitch_ol[0], pitch_ol[1]];

    for m in 2..5usize {
        // T = pitch_ol[0] / m
        let t = mult(pitch_ol[0], ONE_DIV_FX[m - 1]);

        if sub(t, PIT_MIN_12K8) >= 0 {
            let (first, second) = new_op_fr.split_at_mut(1);
            let (voicing_first, voicing_second) = new_voicing.split_at_mut(1);
            pitch_ol2(
                PIT_MIN_SHORTER,
                t,
                &mut first[0],
                &mut voicing_first[0],
                0,
                wspeech,
                wspeech_at,
                2,
            );
            pitch_ol2(
                PIT_MIN_SHORTER,
                t,
                &mut second[0],
                &mut voicing_second[0],
                L_SUBFR,
                wspeech,
                wspeech_at,
                2,
            );
            if l_msu(
                l_msu(
                    l_mac(l_mult(new_voicing[0], 8192), new_voicing[1], 8192),
                    voicing_fr[0],
                    8192,
                ),
                voicing_fr[1],
                8192,
            ) > 0
            {
                new_top[0] = t;
                t_op_fr[0] = new_op_fr[0];
                t_op_fr[1] = new_op_fr[1];
                voicing_fr[0] = new_voicing[0];
                voicing_fr[1] = new_voicing[1];
            }
        }

        // T = pitch_ol[1] / m
        let t = mult(pitch_ol[1], ONE_DIV_FX[m - 1]);

        if sub(t, PIT_MIN_12K8) >= 0 {
            let (first, second) = new_op_fr.split_at_mut(1);
            let (voicing_first, voicing_second) = new_voicing.split_at_mut(1);
            pitch_ol2(
                PIT_MIN_SHORTER,
                t,
                &mut first[0],
                &mut voicing_first[0],
                2 * L_SUBFR,
                wspeech,
                wspeech_at,
                2,
            );
            pitch_ol2(
                PIT_MIN_SHORTER,
                t,
                &mut second[0],
                &mut voicing_second[0],
                3 * L_SUBFR,
                wspeech,
                wspeech_at,
                2,
            );
            if l_msu(
                l_msu(
                    l_mac(l_mult(new_voicing[0], 8192), new_voicing[1], 8192),
                    voicing_fr[2],
                    8192,
                ),
                voicing_fr[3],
                8192,
            ) > 0
            {
                new_top[1] = t;
                t_op_fr[2] = new_op_fr[0];
                t_op_fr[3] = new_op_fr[1];
                voicing_fr[2] = new_voicing[0];
                voicing_fr[3] = new_voicing[1];
            }
        }
    }

    pitch_ol[0] = new_top[0];
    pitch_ol[1] = new_top[1];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clears_every_memory() {
        let (mut a, mut b, mut c, mut d) = (1, 2, 3, 4);
        pitch_ol_init(&mut a, &mut b, &mut c, &mut d);
        assert_eq!([a, b, c, d], [0; 4]);
    }

    #[test]
    fn pitches_within_the_ratio_and_difference_are_coherent() {
        assert_eq!(pitch_coherence(50, 52, COH_FAC, DELTA_COH), 1);
        assert_eq!(pitch_coherence(52, 50, COH_FAC, DELTA_COH), 1);
        // a difference of DELTA_COH or more is not
        assert_eq!(pitch_coherence(50, 64, COH_FAC, DELTA_COH), 0);
        // a ratio above 1.4 is not
        assert_eq!(pitch_coherence(10, 15, COH_FAC, DELTA_COH), 0);
    }

    #[test]
    fn a_multiple_in_the_longer_section_reinforces_the_correlation() {
        let (mut fac, mut corr) = (THRES0, 2000);
        // pitch 20 has its double, 40, as the longer section's pitch
        find_mult(&mut fac, 20, 40, 40, &mut corr, 0, 0, DELTA0, STEP);
        assert!(corr > 2000, "{corr}");
        assert!(fac < THRES0 * 2);
        // no multiple: nothing changes
        let (mut fac, mut corr) = (THRES0, 2000);
        find_mult(&mut fac, 20, 33, 40, &mut corr, 0, 0, DELTA0, STEP);
        assert_eq!((fac, corr), (THRES0, 2000));
    }

    #[test]
    fn the_decimation_filter_keeps_a_constant_signal_at_unity_dc_gain() {
        let x = [1000i16; 16];
        let mut y = [0i16; 8];
        let mut mem = [1000i16; 3];
        lp_decim2_copy(&x, &mut y, 16, &mut mem);
        // the taps sum to 32767 (Q15): the output is the input to within a rounding step
        assert!(y.iter().all(|&v| (v - 1000).abs() <= 1), "{y:?}");
        assert_eq!(mem, [1000; 3]);
    }

    #[test]
    fn the_overlapping_dot_products_agree_with_the_plain_ones() {
        let x: Vec<i16> = (0..120).map(|i| (i * 31 % 400) as i16 - 200).collect();
        let y: Vec<i16> = (0..120).map(|i| (i * 17 % 300) as i16 - 150).collect();
        for (lg, lg2) in [(40, 50), (62, 62), (80, 40)] {
            let (mut sum1, mut exp, mut exp2) = (0, 0, 0);
            let long = dot_product12_ol(&mut sum1, &x, &y, lg, lg2, &mut exp, &mut exp2);
            let mut want_exp = 0;
            let want = dot_product12(&x, &y, lg, &mut want_exp);
            assert_eq!((long, exp), (want, want_exp));
            let mut want_exp2 = 0;
            let want2 = dot_product12(&x, &y, lg2, &mut want_exp2);
            assert_eq!((exp2, sum1), (want_exp2, extract_h(l_shr(want2, 1))));
        }
    }

    #[test]
    fn the_backward_dot_product_is_the_forward_one_on_reversed_vectors() {
        let x: Vec<i16> = (0..120).map(|i| (i * 31 % 400) as i16 - 200).collect();
        let y: Vec<i16> = (0..120).map(|i| (i * 17 % 300) as i16 - 150).collect();
        let reversed_x: Vec<i16> = x.iter().rev().copied().collect();
        let reversed_y: Vec<i16> = y.iter().rev().copied().collect();
        let (mut a, mut ea, mut ea2) = (0, 0, 0);
        let (mut b, mut eb, mut eb2) = (0, 0, 0);
        let back = dot_product12_ol_back(&mut a, &x, 119, &y, 119, 62, 80, &mut ea, &mut ea2);
        let forward = dot_product12_ol(&mut b, &reversed_x, &reversed_y, 62, 80, &mut eb, &mut eb2);
        assert_eq!((back, a, ea, ea2), (forward, b, eb, eb2));
    }
}
