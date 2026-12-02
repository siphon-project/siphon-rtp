//! TS 26.442 `lib_enc/arith_coder_enc.c`: the encoder of the LPC-shaped arithmetic coder of the
//! TCX spectrum (TS 26.445 §5.3.3.2.8.1): the scalar quantiser's scale search (an estimate, the
//! largest scale the probabilities allow and a bisecting rate loop) and the range coding of the
//! quantised lines under the envelope-derived probabilities (`tcx_arith_encode_envelope`).
//!
//! `Overflow` / `Carry`: nothing here reads `Overflow` (the reference switches the saturation
//! warning off where it relies on it). The noise filling seed accumulated by `L_macNs` consumes
//! the `Carry` the encoder left behind, which the state keeps in `st.stl`.
//!
//! The reference reuses the 32-bit envelope buffer `env` as the 16-bit scaled envelope
//! (`envelope = (Word16*)env`) and, once the scale is found, as the quantised lines. Nothing reads
//! the envelope after the lines overwrite it, so the port keeps three arrays.

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{N_MAX_ARI, SPEC_EXP_DEC};
use crate::evs::com::arith_coder::envelope::{tcx_arith_render_envelope, tcx_arith_scale_envelope};
use crate::evs::com::arith_coder::{env_half, expfp, powfp_odd2};
use crate::evs::com::basop_util::{
    basop_util_divide3216_scale, basop_util_divide3232_scale, basop_util_log2,
    comp_mant_exp16_unorm, isqrt16,
};
use crate::evs::enc::ari_enc::{
    ari_copy_states, ari_done_cbr_encoding_14bits, ari_encode_14bits_range, ari_encode_14bits_sign,
    ari_encode_overflow, ari_start_encoding_14bits,
};
use crate::evs::enc::ari_hm_enc::tcx_hm_analyse;
use crate::evs::enc::state::{EncoderState, TastatEnc};
use crate::itu::basic_ops::{
    add, extract_h, extract_l, l_abs, l_add, l_deposit_h, l_deposit_l, l_mac, l_msu, l_mult,
    l_negate, l_shl, l_shr, l_sub, mult_r, negate, norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::stl2009::{l_lshr, l_mac0, l_mac_ns, l_msu0, l_mult0};

/// `kMaxNumHeapElems`
const K_MAX_NUM_HEAP_ELEMS: usize = 10;

/// `LOG2_E` (Q14)
const LOG2_E: i16 = 23637;

/// `HeapElem`: a score with the line it belongs to.
#[derive(Debug, Clone, Copy)]
struct HeapElem {
    /// `mScore`: sort key
    score: i32,
    /// `mIndex`: original index
    index: i16,
}

/// `Heap`: the `kMaxNumHeapElems` strongest lines, as a min-heap on their scores.
struct Heap {
    elems: [HeapElem; 2 * K_MAX_NUM_HEAP_ELEMS + 1],
    size: i16,
}

/// `tcx_arith_estimate_scale`: the approximate scale of the scalar quantiser (Q15-`scale_e`) from
/// the normalised standard deviation of the envelope-weighted lines.
pub fn tcx_arith_estimate_scale(
    abs_spectrum: &[i32],
    abs_spectrum_e: i16,
    l_frame: i16,
    envelope: &[i16],
    envelope_e: i16,
    scale_e: &mut i16,
) -> i16 {
    // compute normalised standard deviation and determine approximate scale
    let mut accu = l_deposit_l(0);
    let mut s: i16 = 30;

    for k in 0..l_frame.max(0) as usize {
        // tmp = abs_spectrum[k] * envelope[k]; scale += tmp * tmp;
        // normalize, multiply, square
        let mut s1: i16 = 30;
        if abs_spectrum[k] != 0 {
            s1 = norm_l(abs_spectrum[k]);
        }
        let mut tmp = mult_r(round_word(l_shl(abs_spectrum[k], s1)), envelope[k]);
        let l_tmp = l_mult0(tmp, tmp);

        tmp = sub(shl(s1, 1), 1);

        // adjust accu scaling
        s1 = s;
        if accu & 0x4000_0000 != 0 {
            s = sub(s, 1);
        }
        s = s.min(tmp);
        s1 = sub(s1, s);
        if s1 != 0 {
            accu = l_shr(accu, s1);
        }

        // scale and accumulate
        accu = l_add(accu, l_shr(l_tmp, sub(tmp, s)));
    }

    s = sub(shl(add(abs_spectrum_e, envelope_e), 1), s);
    if accu == 0 {
        accu = l_deposit_l(1);
    }

    // scale = (float)sqrt((L_frame * 65536.0f*65536.0f*4.0f) / scale);
    let mut tmp = 0;
    let scale = basop_util_divide3216_scale(accu, shl(l_frame, 2), &mut tmp);
    s = sub(add(s, tmp), 15);
    let scale = isqrt16(scale, &mut s);
    *scale_e = s;

    scale
}

/// `MinHeapify_i`: restore the min-heap property below node `i`.
fn min_heapify_i(heap: &mut Heap, i: i16) {
    let mut i = i;
    let mut left = add(shl(i, 1), 1);
    let mut right = add(left, 1);
    let mut largest = i;

    if l_sub(
        heap.elems[left as usize].score,
        heap.elems[largest as usize].score,
    ) < 0
    {
        largest = left;
    }
    if l_sub(
        heap.elems[right as usize].score,
        heap.elems[largest as usize].score,
    ) < 0
    {
        largest = right;
    }

    while sub(largest, i) != 0 {
        heap.elems.swap(i as usize, largest as usize);

        i = largest;
        left = add(shl(i, 1), 1);
        right = add(left, 1);
        if l_sub(
            heap.elems[left as usize].score,
            heap.elems[largest as usize].score,
        ) < 0
        {
            largest = left;
        }
        if l_sub(
            heap.elems[right as usize].score,
            heap.elems[largest as usize].score,
        ) < 0
        {
            largest = right;
        }
    }
}

/// `tcx_arith_find_max_scale`: the largest scale (Q15-`scale_e`) at which the strongest lines
/// still have a probability above the smallest the coder allows, and that avoids saturating the
/// gain quantiser.
pub fn tcx_arith_find_max_scale(
    abs_spectrum: &[i32],
    abs_spectrum_e: i16,
    l_frame: i16,
    envelope: &[i16],
    envelope_e: i16,
    exps: &[i16],
    deadzone: i16,
    scale_e: &mut i16,
) -> i16 {
    // ln(1/16384): log of smallest allowed probability (Q25)
    const LIMIT: i32 = -325_614_240;
    let mut heap = Heap {
        elems: [HeapElem { score: 0, index: 0 }; 2 * K_MAX_NUM_HEAP_ELEMS + 1],
        size: 0,
    };

    // Find the top most offending lines according to probability estimates
    heap.size = K_MAX_NUM_HEAP_ELEMS as i16;
    let mut i: i16 = 0;
    while i < heap.size {
        heap.elems[i as usize].index = 0;
        heap.elems[i as usize].score = l_deposit_l(0);
        i = add(i, 1);
    }
    let tmp = add(shl(heap.size, 1), 1);
    while i < tmp {
        heap.elems[i as usize].score = l_deposit_h(0x7FFF);
        i = add(i, 1);
    }

    for k in 0..l_frame.max(0) {
        let p = mpy_32_16_1(abs_spectrum[k as usize], envelope[k as usize]);
        if l_sub(p, heap.elems[0].score) > 0 {
            heap.elems[0].score = p;
            heap.elems[0].index = k;
            min_heapify_i(&mut heap, 0);
        }
    }

    // Make sure the scale is limited so that the offending lines don't cause probability
    // underflow. Also limit scale to avoiding saturation of the gain quantizer
    // scale = 1.0f/(float)sqrt(L_frame*0.5f);
    let mut tmp: i16 = 15 - 1;
    let mut scale = isqrt16(l_frame, &mut tmp);
    *scale_e = tmp;

    for elem in heap.elems.iter().take(heap.size as usize) {
        let k = elem.index as usize;

        // Get approximate maximum allowed magnitude
        // q = (int)ceil(((limit - log(1.0f - (exps[k]/65536.0) * (exps[k]/65536.0))) /
        //     (-(int)envelope[k]/2/65536.0) - 1) / 2.0f);
        let mut l_tmp = l_sub(0x7FFF_FFFF, l_mult(exps[k], exps[k]));
        l_tmp = mpy_32_16_1(basop_util_log2(l_tmp), 22713); // Q25; 22713 -> 1/log2(e)
        l_tmp = l_sub(LIMIT, l_tmp);
        let mut s = 0;
        let tmp = negate(basop_util_divide3216_scale(l_tmp, envelope[k], &mut s));
        s = sub(add(s, 6), sub(envelope_e, 1));
        l_tmp = l_shl(l_deposit_h(tmp), sub(s, 15 + 1)); // Q16
        l_tmp = l_sub(l_tmp, 0x8000);
        let mut q = extract_h(l_add(l_tmp, 0xFFFF)); // ceil

        // Refinement: get the exact q
        let (mut tmpi1, mut tmpi2) = powfp_odd2(exps[k], q);
        if sub(sub(tmpi1, tmpi2), 2) >= 0 {
            // q may be too low
            (tmpi1, tmpi2) = powfp_odd2(exps[k], add(q, 1));
            while sub(sub(tmpi1, tmpi2), 2) >= 0 {
                q = add(q, 1);
                (tmpi1, tmpi2) = powfp_odd2(exps[k], add(q, 1));
            }
        } else {
            // q is too high
            q = sub(q, 1);
            (tmpi1, tmpi2) = powfp_odd2(exps[k], q);
            while sub(sub(tmpi1, tmpi2), 2) < 0 {
                q = sub(q, 1);
                (tmpi1, tmpi2) = powfp_odd2(exps[k], q);
            }
        }

        // Find the largest scale so that the quantized magnitude is at most q
        // p = (q+0.99f-deadzone)/(abs_spectrum[k] + 0.000001f);
        l_tmp = l_add(
            l_deposit_h(q),
            l_mult(sub(32440 /* 0.99f Q15 */, deadzone), 1),
        ); // Q16
        let mut tmp = basop_util_divide3232_scale(l_tmp, l_add(abs_spectrum[k], 1), &mut s);
        s = sub(add(s, 15), abs_spectrum_e);
        let norm = norm_s(tmp);
        tmp = shl(tmp, norm);
        s = sub(s, norm);

        // assert((int)(abs_spectrum[k] * p + deadzone) <= q);
        // scale = min(scale, p);
        if comp_mant_exp16_unorm(tmp, s, scale, *scale_e) < 0 {
            scale = tmp;
            *scale_e = s;
        }
    }

    scale
}

/// `tcx_arith_find_kMax`: the index of the highest-frequency line that quantises to non-zero
/// (-1 if all are zero), the dead zone depending on `deadzone_flags` of the line.
pub fn tcx_arith_find_k_max(
    abs_spectrum: &[i32],
    abs_spectrum_e: i16,
    l_frame: i16,
    scale: i16,
    scale_e: i16,
    deadzone: i16,
    deadzone_flags: &[i8],
) -> i16 {
    let tmp = [
        // 1.0f - deadzone scaled to MDCT exponent
        l_shr(l_mac(0x7FFF_FFFF, deadzone, i16::MIN), abs_spectrum_e),
        // 1.0f scaled to MDCT exponent
        l_shr(0x7FFF_FFFF, abs_spectrum_e),
    ];

    let mut k_max = sub(l_frame, 1);
    while k_max >= 0 {
        let flag = usize::from(deadzone_flags[k_max as usize] != 0);
        if l_sub(
            l_shl(mpy_32_16_1(abs_spectrum[k_max as usize], scale), scale_e),
            tmp[flag],
        ) >= 0
        {
            break;
        }
        k_max = sub(k_max, 1);
    }

    k_max
}

/// `tcx_arith_rateloop`: the scale (Q15-`scale_e`) of the scalar quantiser that comes closest to
/// `target_bits` within a complexity budget: the estimate, corrected by `target_bits_fac`, then
/// a search that widens until it brackets the target and bisects.
pub fn tcx_arith_rateloop(
    abs_spectrum: &[i32],
    abs_spectrum_e: i16,
    l_frame: i16,
    envelope: &[i16],
    envelope_e: i16,
    exps: &[i16],
    target_bits: i16,
    deadzone: i16,
    deadzone_flags: &[i8],
    target_bits_fac: &mut i16,
    scale_e: &mut i16,
) -> i16 {
    let mut fixed_bits = [[0i16; N_MAX_ARI as usize]; 2];

    let mut tmp = 0;
    let mut scale = tcx_arith_estimate_scale(
        abs_spectrum,
        abs_spectrum_e,
        l_frame,
        envelope,
        envelope_e,
        &mut tmp,
    );
    scale = mult_r(scale, *target_bits_fac);
    tmp = add(tmp, 1);

    let scale_max = tcx_arith_find_max_scale(
        abs_spectrum,
        abs_spectrum_e,
        l_frame,
        envelope,
        envelope_e,
        exps,
        deadzone,
        scale_e,
    );

    scale = shl(scale, sub(tmp, *scale_e));
    scale = scale.min(scale_max);

    let mut scale_best = scale; // best SQ scale factor
    let mut lob: i16 = 0; // lower bound of SQ scale factor
    let mut hib: i16 = 0; // upper bound of SQ scale factor
    let mut flag: i16 = 0; // 1:bit surplus, -1:bit deficit, 0:unknown
    let mut complexity = l_deposit_l(0); // cumulative rate loop complexity
    let mut iter: i16 = 0; // rate loop iteration counter
    let max_complexity = l_mult0(96, l_frame);

    // Precalculate fixed bit costs
    for k in 0..l_frame.max(0) as usize {
        // fixed_bits[0][k] = -log2f(1 - exps[k] / 65536.0f);
        let mut l_tmp = l_mac(0x7FFF_FFFF, exps[k], i16::MIN); // Q31
        l_tmp = l_negate(basop_util_log2(l_tmp)); // Q25
        fixed_bits[0][k] = round_word(l_tmp); // Q9

        // fixed_bits[1][k] = 1 - s*0.5f*LOG2_E - log2f(1 - (exps[k]/65536.0f) * (exps[k]/65536.0f));
        l_tmp = l_msu(0x7FFF_FFFF, exps[k], exps[k]); // Q31
        l_tmp = basop_util_log2(l_tmp); // Q25
        l_tmp = l_sub(1 << 25, l_tmp);
        l_tmp = l_sub(
            l_tmp,
            l_shl(l_mult0(mult_r(envelope[k], LOG2_E), 1 << 10), envelope_e),
        );
        fixed_bits[1][k] = round_word(l_tmp); // Q9
    }

    let tmp2 = l_msu0(l_sub(max_complexity, 48), l_frame, 11);
    while l_sub(complexity, tmp2) < 0 {
        let k_max = tcx_arith_find_k_max(
            abs_spectrum,
            abs_spectrum_e,
            l_frame,
            scale,
            *scale_e,
            deadzone,
            deadzone_flags,
        );

        complexity = l_mac0(
            l_mac0(l_add(complexity, 16 + 2), sub(l_frame, k_max), 5),
            k_max,
            2,
        );

        // estimator_undershoot * kMax +
        let mut bits = l_deposit_l(1 << 9); // Q9
        let l_tmp = l_mult(deadzone, 1); // Q16
        let tmp = add(sub(abs_spectrum_e, 15), *scale_e);
        let tmp3 = add(2 + 9, envelope_e);
        let mut k: i16 = 0;
        while k <= k_max {
            let ku = k as usize;
            let q = extract_h(l_add(
                l_shl(mpy_32_16_1(abs_spectrum[ku], scale), tmp),
                l_tmp,
            ));
            bits = l_mac0(bits, fixed_bits[q.min(1) as usize][ku], 1); // Q9
            bits = l_mac0(
                bits,
                round_word(l_shl(l_mult0(mult_r(envelope[ku], LOG2_E), q), tmp3)),
                1,
            );
            k = add(k, 1);
        }
        complexity = l_mac0(l_add(complexity, 32), 6, k_max);

        if iter == 0 {
            // First rate loop iteration
            if sub(scale, scale_max) < 0 {
                // Only update in non-degenerate case
                // Update estimator temporal compensation factor
                let mut s = 0;
                let mut tmp =
                    basop_util_divide3232_scale(l_mult0(target_bits, 1 << 9), bits, &mut s);
                tmp = shl(mult_r(*target_bits_fac, tmp), s);
                tmp = tmp.min(20480 /* 1.25f Q14 */);
                tmp = tmp.max(12288 /* 0.75f Q14 */);
                *target_bits_fac = tmp;
            }
        }

        if l_sub(bits, l_mult0(target_bits, 1 << 9)) <= 0 {
            // Bits leftover => scale is too small
            if flag <= 0 || sub(scale, scale_best) >= 0 {
                scale_best = scale;
                flag = 1;
            }
            lob = scale;

            if hib > 0 {
                // Bisection search
                scale = add(shr(lob, 1), shr(hib, 1));
            } else {
                // Initial scale adaptation
                // adjust = 1.25f * target_bits / (float)bits;
                let mut s = 0;
                let tmp = basop_util_divide3232_scale(l_mult0(target_bits, 0x280), bits, &mut s);
                // adjust limited to <= 2.0, scale to <= scale_max
                let adjust = shl(tmp, sub(s, 1)); // Q14
                scale = shl(mult_r(scale, adjust), 1);
                scale = scale.min(scale_max);
            }
        } else {
            // Ran out of bits => scale is too large
            hib = scale;

            if lob > 0 {
                // Bisection search
                scale = add(shr(lob, 1), shr(hib, 1));
            } else {
                // Initial scale adaptation
                // adjust = 0.8f * target_bits / (float)bits;
                let mut s = 0;
                let tmp = basop_util_divide3232_scale(l_mult0(target_bits, 0x19A), bits, &mut s);
                let mut adjust = shl(tmp, s); // Q15
                adjust = adjust.max(16384 /* 0.5f Q15 */);
                scale = mult_r(scale, adjust);
            }

            if flag <= 0 {
                scale_best = scale;
                flag = 0;
            }
        }

        iter = add(iter, 1);
    }

    scale_best
}

/// `tcx_arith_encode`: range-code the quantised magnitudes `q_abs_spectrum[..=k_max]` and their
/// `signs` under the probabilities `exps`, then zeros up to `l_frame`, into the bit buffer `prm`
/// within `target_bits`. A line the budget cannot hold is lowered by one or dropped (the
/// remaining magnitudes zeroed). Returns the bits consumed.
pub fn tcx_arith_encode(
    q_abs_spectrum: &mut [i16],
    signs: &[i16],
    k_max: i16,
    l_frame: i16,
    exps: &[i16],
    target_bits: i16,
    prm: &mut [i16],
) -> i16 {
    let mut state = TastatEnc::zeroed();
    let mut state_lastgood = TastatEnc::zeroed();

    // Final coding
    ari_start_encoding_14bits(&mut state);
    ari_copy_states(&state, &mut state_lastgood);
    let mut bp: i16 = 0;
    let mut bp_lastgood: i16 = 0;
    let mut k_encoded = k_max;

    let mut k: i16 = 0;
    while k <= k_max {
        let ku = k as usize;
        if q_abs_spectrum[ku] == 0 {
            // the reference asserts exps[k] >= 2
            bp = ari_encode_14bits_range(prm, bp, target_bits, &mut state, shr(exps[ku], 1), 16384);
        } else {
            // q_abs_spectrum[k] != 0
            let (mut tmpi1, mut tmpi2) = powfp_odd2(exps[ku], q_abs_spectrum[ku]);
            while sub(tmpi1, add(tmpi2, 2)) < 0 {
                q_abs_spectrum[ku] = sub(q_abs_spectrum[ku], 1);
                (tmpi1, tmpi2) = powfp_odd2(exps[ku], q_abs_spectrum[ku]);
            }
            bp = ari_encode_14bits_range(
                prm,
                bp,
                target_bits,
                &mut state,
                shr(tmpi2, 1),
                shr(tmpi1, 1),
            );
            bp = ari_encode_14bits_sign(prm, bp, target_bits, &mut state, signs[ku]);
        }

        // Check bit budget status
        if ari_encode_overflow(&state) {
            // no bits left
            if sub(q_abs_spectrum[ku], 1) > 0 {
                // Lower magnitude is still > 0
                // Restore state
                ari_copy_states(&state_lastgood, &mut state);
                bp = bp_lastgood;

                // Quantize to lower magnitude
                q_abs_spectrum[ku] = sub(q_abs_spectrum[ku], 1);

                // Retry encoding
                let (tmpi1, tmpi2) = powfp_odd2(exps[ku], q_abs_spectrum[ku]);
                bp = ari_encode_14bits_range(
                    prm,
                    bp,
                    target_bits,
                    &mut state,
                    shr(tmpi2, 1),
                    shr(tmpi1, 1),
                );
                bp = ari_encode_14bits_sign(prm, bp, target_bits, &mut state, signs[ku]);

                if !ari_encode_overflow(&state) {
                    // Success
                    ari_copy_states(&state, &mut state_lastgood);
                    bp_lastgood = bp;
                    k_encoded = k;
                    let from = ku + 1;
                    let n = sub(k_max, k).max(0) as usize;
                    q_abs_spectrum[from..from + n].fill(0);
                    break;
                }
            }
            ari_copy_states(&state_lastgood, &mut state);
            bp = bp_lastgood;
            k_encoded = sub(k, 1);
            let n = sub(k_max, k_encoded).max(0) as usize;
            q_abs_spectrum[ku..ku + n].fill(0);
            break;
        }
        ari_copy_states(&state, &mut state_lastgood);
        bp_lastgood = bp;
        k = add(k, 1);
    }

    // Send zeros until L_frame
    let first_zero = add(k_encoded, 1);
    k_encoded = sub(l_frame, 1);
    let mut k = first_zero;
    while k < l_frame {
        // the reference asserts exps[k] >= 1
        bp = ari_encode_14bits_range(
            prm,
            bp,
            target_bits,
            &mut state,
            shr(exps[k as usize], 1),
            16384,
        );

        // Check bit budget status
        if ari_encode_overflow(&state) {
            // no bits left
            ari_copy_states(&state_lastgood, &mut state);
            bp = bp_lastgood;
            k_encoded = sub(k, 1);
            break;
        }
        ari_copy_states(&state, &mut state_lastgood);
        bp_lastgood = bp;
        k = add(k, 1);
    }

    let mut target_bits = target_bits;
    if sub(k_encoded, sub(l_frame, 1)) == 0 {
        // RESQ bits possibly available
        // Limit target bits to actually needed bits
        target_bits = add(add(bp, 16), extract_l(i32::from(state.vobf)));
    }

    ari_done_cbr_encoding_14bits(prm, bp, target_bits, &mut state)
}

/// `tcx_arith_encode_envelope`: quantise and code the spectrum `spectrum` (exponent
/// `spectrum_e`, `l_spec` lines of a frame of `l_frame`) with the LPC-shaped arithmetic coder:
/// render the envelope from the quantised LPC `a_ind`, run the harmonic model (`use_hm`), scale
/// the envelope to `target_bits`, search the quantiser scale, quantise with the dead zone and
/// range-code into `prm`. The signs go to `signs`; `spectrum` becomes the quantised lines
/// (exponent `SPEC_EXP_DEC`), zeroed up to the frame length. `arith_bits` receives the bits the
/// coder used, `signaling_bits` those of the harmonic model's flag and indices and `nf_seed` the
/// noise filling seed. `low_complexity` is `bwidth > WB`.
pub fn tcx_arith_encode_envelope(
    spectrum: &mut [i32],
    spectrum_e: &mut i16,
    signs: &mut [i16],
    l_frame: i16,
    l_spec: i16,
    st: &mut EncoderState,
    a_ind: &[i16],
    target_bits: i16,
    prm: &mut [i16],
    use_hm: i8,
    prm_hm: &mut [i16],
    tcxltp_pitch: i16,
    arith_bits: &mut i16,
    signaling_bits: &mut i16,
    nf_seed: &mut i16,
    low_complexity: i16,
) {
    let mut env = [0i32; N_MAX_ARI as usize]; // unscaled envelope (Q16)
    let mut envelope = [0i16; N_MAX_ARI as usize]; // scaled envelope (Q15-e)
    let mut exponents = [0i16; N_MAX_ARI as usize]; // Q15
    let mut q_spectrum = [0i16; N_MAX_ARI as usize];
    let mut target_bits = target_bits;

    // the reference asserts L_spec <= N_MAX_ARI and st->enableTcxLpc
    let deadzone = st.tcx_cfg.sq_rounding;
    *signaling_bits = 0;

    let gamma_w: i16 = 32767; // 1.0f Q15
    let gamma_uw = st.inv_gamma;

    tcx_arith_render_envelope(
        a_ind,
        l_frame,
        l_spec,
        st.tcx_cfg.preemph_fac,
        gamma_w,
        gamma_uw,
        &mut env,
    );

    for k in 0..l_spec.max(0) as usize {
        signs[k] = extract_l(l_lshr(spectrum[k], 31));
        if spectrum[k] < 0 {
            spectrum[k] = l_abs(spectrum[k]);
        }
    }

    if use_hm != 0 {
        let mut hm_bits: i16 = 0;
        tcx_hm_analyse(
            spectrum,
            l_spec,
            &mut env,
            target_bits,
            st.tcx_cfg.coder_type,
            prm_hm,
            tcxltp_pitch,
            st.tcxltp_gain,
            &mut hm_bits,
        );
        target_bits = sub(target_bits, hm_bits);
        *signaling_bits = add(*signaling_bits, hm_bits);
    } else {
        prm_hm[0] = 0; // just to be sure
    }

    let mut l_spec_core = l_spec;
    if st.igf != 0 {
        l_spec_core = l_spec_core.min(st.h_igf_enc.info_start_line);
    }

    let mut envelope_e: i16 = 0;
    tcx_arith_scale_envelope(
        l_spec,
        l_spec_core,
        &mut env,
        target_bits,
        low_complexity,
        &mut envelope_e,
    );
    for (k, value) in envelope.iter_mut().take(l_spec.max(0) as usize).enumerate() {
        *value = env_half(&env, k);
    }

    let tmp = sub(envelope_e, 1 + 15);
    for k in 0..l_spec.max(0) as usize {
        exponents[k] = round_word(expfp(envelope[k], tmp));
    }

    let mut scale_e: i16 = 0;
    let scale = tcx_arith_rateloop(
        spectrum,
        *spectrum_e,
        l_spec,
        &envelope,
        envelope_e,
        &exponents,
        target_bits,
        deadzone,
        &st.mem_quant_zeros,
        &mut st.lp_dmem.tcx_target_bits_fac,
        &mut scale_e,
    );

    // Final quantization
    let k_max = tcx_arith_find_k_max(
        spectrum,
        *spectrum_e,
        l_spec,
        scale,
        scale_e,
        deadzone,
        &st.mem_quant_zeros,
    );

    let l_tmp = l_mult(deadzone, 1); // Q16
    let tmp = add(sub(*spectrum_e, 15), scale_e);
    let mut k: i16 = 0;
    while k <= k_max {
        // quantise using dead-zone
        q_spectrum[k as usize] = extract_h(l_add(
            l_shl(mpy_32_16_1(spectrum[k as usize], scale), tmp),
            l_tmp,
        ));
        k = add(k, 1);
    }

    // Final encoding
    *arith_bits = tcx_arith_encode(
        &mut q_spectrum,
        signs,
        k_max,
        l_spec,
        &exponents,
        target_bits,
        prm,
    );

    // Multiply back the signs
    let mut l_tmp2 = l_deposit_l(0);
    let mut k: i16 = 0;
    while k <= k_max {
        let ku = k as usize;
        l_tmp2 = l_mac_ns(l_tmp2, q_spectrum[ku], k, &mut st.stl);
        let l_tmp = if signs[ku] != 0 {
            l_mult(q_spectrum[ku], -(1 << (30 - SPEC_EXP_DEC)))
        } else {
            l_mult(q_spectrum[ku], 1 << (30 - SPEC_EXP_DEC))
        };
        spectrum[ku] = l_tmp;
        k = add(k, 1);
    }
    *spectrum_e = SPEC_EXP_DEC;
    let n = sub(l_frame.max(l_spec), k).max(0) as usize;
    spectrum[k as usize..k as usize + n].fill(l_deposit_l(0));

    // noise filling seed
    *nf_seed = extract_l(l_tmp2);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn min_heapify_keeps_the_smallest_score_at_the_root() {
        let mut heap = Heap {
            elems: [HeapElem {
                score: 0x7FFF_0000,
                index: 0,
            }; 2 * K_MAX_NUM_HEAP_ELEMS + 1],
            size: K_MAX_NUM_HEAP_ELEMS as i16,
        };
        for (i, score) in [9i32, 3, 7, 1, 8, 2, 6, 4, 5, 10].iter().enumerate() {
            heap.elems[i] = HeapElem {
                score: *score,
                index: i as i16,
            };
        }
        for node in (0..5).rev() {
            min_heapify_i(&mut heap, node);
        }
        assert_eq!(heap.elems[0].score, 1);
        assert_eq!(heap.elems[0].index, 3);
    }

    #[test]
    fn find_k_max_of_a_silent_spectrum_is_minus_one() {
        assert_eq!(
            tcx_arith_find_k_max(&[0; 16], 4, 16, 0x4000, 1, 0x2000, &[0; 16]),
            -1
        );
    }

    #[test]
    fn find_k_max_picks_the_last_line_over_the_threshold() {
        let mut spectrum = [0i32; 16];
        spectrum[3] = 0x3000_0000;
        spectrum[9] = 0x3000_0000;
        let k_max = tcx_arith_find_k_max(&spectrum, 1, 16, 0x4000, 1, 0x2000, &[0; 16]);
        assert_eq!(k_max, 9);
    }

    #[test]
    fn a_silent_spectrum_codes_to_zeros_within_the_budget() {
        let mut q = [0i16; 32];
        let signs = [0i16; 32];
        let exps = [20000i16; 32];
        let mut prm = [0i16; 256];
        let bits = tcx_arith_encode(&mut q, &signs, -1, 32, &exps, 100, &mut prm);
        assert!(bits > 0 && bits <= 100, "{bits}");
    }
}
