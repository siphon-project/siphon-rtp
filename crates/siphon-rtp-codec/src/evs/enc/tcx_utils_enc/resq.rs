//! The noise factor, the residual quantization and the memory update of the TCX encoder (the
//! second half of TS 26.442 `lib_enc/tcx_utils_enc.c`).

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{
    L_EXC_MEM, L_FRAME16K, L_FRAME_PLUS, L_SYN_MEM, M, NBITS_NOISE_FILL_LEVEL, NPRM_RESQ,
    TCX_RES_Q_BITS_GAIN,
};
use crate::evs::com::basop_util::{
    basop_util_divide3232_scale, basop_util_inv_log2, basop_util_log2, imult1616, inv16, sqrt16,
};
use crate::evs::com::preemph::e_util_f_preemph2;
use crate::evs::com::residu::residu3;
use crate::evs::com::tcx_utils::get_inv_frame_len;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{GAIN_CORR_FAC, GAIN_CORR_INV_FAC, INT_SQR, INVINTTABLE};
use crate::itu::basic_ops::{
    add, extract_l, l_abs, l_add, l_deposit_h, l_deposit_l, l_mac, l_msu, l_mult, l_negate, l_shl,
    l_shr, l_sub, mult, mult_r, negate, norm_l, round_word, shl, shr, sub,
};
use crate::itu::stl2009::{l_mac0, l_mult0, msu_r};

/// The segment-end update of `tcx_noise_factor`'s noise sum `n`: a segment of `k` zero lines
/// adds a smoothing-function weight to `n` (the weights differ for narrow transition widths).
fn noise_factor_add_segment(n: i32, k: i16, n_trans_width: i16, c1: i16, c2: i16) -> i32 {
    let mut n = n;
    let n_trans_width_1 = sub(n_trans_width, 1);
    if sub(n_trans_width, 3) <= 0 {
        let tmp2 = sub(k, c1);
        if tmp2 > 0 {
            n = l_msu(n, k, i16::MIN);
        }
        if tmp2 > 0 {
            n = l_mac(n, n_trans_width_1, i16::MIN);
        }
        if tmp2 <= 0 {
            n = l_mac(n, INT_SQR[k as usize], c2);
        }
    } else {
        let tmp2 = sub(k, 12);
        if tmp2 > 0 {
            n = l_msu(n, k, i16::MIN);
        }
        if tmp2 > 0 {
            n = l_sub(n, 0x70000);
        }
        if tmp2 <= 0 {
            n = l_mac(n, INT_SQR[k as usize], 1152 /* 0.03515625f Q15 */);
        }
    }
    n
}

/// `tcx_noise_factor`: the noise filling level of a frame, from the segments of zeroed lines
/// of `sq_q` of at least `n_trans_width` lines: `fac_ns` (the dequantized factor) and
/// `quantized_fac_ns` (its 3-bit index).
pub fn tcx_noise_factor(
    x_orig: &[i32],
    x_orig_e: i16,
    sq_q: &[i32],
    i_first_line: i16,
    lowpass_line: i16,
    n_trans_width: i16,
    l_frame: i16,
    gain_tcx: i16,
    gain_tcx_e: i16,
    tilt_comp_factor: i16,
    fac_ns: &mut i16,
    quantized_fac_ns: &mut i16,
) {
    // The reference asserts nTransWidth <= 16.
    let c1 = sub(shl(n_trans_width, 1), 4);
    let c2 = mult(
        9216, /* 0.28125f Q15 */
        INVINTTABLE[n_trans_width as usize],
    );

    // Adjust noise filling level
    let mut sq_error_nrg = l_deposit_l(0);
    let mut n = l_deposit_l(0);

    // get inverse frame length
    let mut tmp1 = get_inv_frame_len(l_frame);

    // tilt_factor = 1.0f /(float)pow(max(0.375f, tiltCompFactor), 1.0f/(float)L_frame);
    let mut tmp32 = basop_util_log2(l_deposit_h(0x3000.max(tilt_comp_factor))); // 6Q25
    tmp32 = l_shr(mpy_32_16_1(tmp32, negate(tmp1)), 6);
    let tilt_factor = round_word(basop_util_inv_log2(l_sub(tmp32, 0x200_0000))); // 1Q14

    // inv_gain2 = 1.0f / ((float)(nTransWidth * nTransWidth) * gain_tcx);
    tmp32 = l_mult(imult1616(n_trans_width, n_trans_width), gain_tcx); // 15Q16
    tmp1 = norm_l(tmp32);
    let mut inv_gain2 = round_word(l_shl(tmp32, tmp1));
    let mut inv_gain2_e = add(sub(15, tmp1), gain_tcx_e);
    inv_gain2 = inv16(inv_gain2, &mut inv_gain2_e);
    inv_gain2 = shr(inv_gain2, 2); // 2 bits headroom
    inv_gain2_e = add(inv_gain2_e, 2);

    // find last nonzero line below iFirstLine, use it as start offset
    tmp1 = shr(i_first_line, 1);
    let mut i = i_first_line;
    while i > tmp1 {
        if sq_q[i as usize] != 0 {
            break;
        }
        i -= 1;
    }
    // inv_gain2 *= (float)pow(tilt_factor, (float)i);
    let mut k: i16 = 0;
    while k < i {
        inv_gain2 = shl(mult(inv_gain2, tilt_factor), 1);
        k += 1;
    }

    // initialize left (k) and right (maxK) non-zero neighbor pointers
    k = 0;
    let mut max_k: i16 = 1;
    while max_k < n_trans_width {
        if sq_q[(i + max_k) as usize] != 0 {
            break;
        }
        max_k += 1;
    }
    i = add(i, 1);
    let mut segment_offset = i;

    let att: i16;
    if sub(n_trans_width, 3) <= 0 {
        let mut accu1 = l_deposit_l(0);
        let mut accu2 = l_deposit_l(0);
        let mut x_max = l_deposit_l(0);

        let first = (i & !1) as usize;
        for &value in &x_orig[first..lowpass_line.max(0) as usize] {
            x_max = x_max.max(l_abs(value));
        }
        let s = sub(norm_l(x_max), 4);

        let mut kk = first;
        while kk < lowpass_line as usize {
            // even-index bins, left sub-win
            let t = round_word(l_shl(x_orig[kk], s));
            accu1 = l_mac0(accu1, t, t);

            // odd-index bins, right sub-win
            let t = round_word(l_shl(x_orig[kk + 1], s));
            accu2 = l_mac0(accu2, t, t);
            kk += 2;
        }
        k = 0;

        if accu1 == 0 {
            accu1 = l_deposit_l(1);
        }
        if accu2 == 0 {
            accu2 = l_deposit_l(1);
        }

        let mut s = 0;
        let mut a =
            basop_util_divide3232_scale(l_shl(accu1.min(accu2), 1), l_add(accu1, accu2), &mut s);
        a = sqrt16(a, &mut s);
        // att is always <= 1.0
        att = shl(a, s);
    } else {
        att = 0x7FFF;
    }

    let mut accu1 = l_deposit_l(0);

    tmp1 = sub(lowpass_line, n_trans_width);
    while i <= tmp1 {
        inv_gain2 = shl(mult(inv_gain2, tilt_factor), 1);

        if sub(max_k, 1) == 0 {
            // current line is not zero, so reset pointers
            k = sub(i, segment_offset);

            if k > 0 {
                // add segment sum to sum of segment magnitudes
                n = noise_factor_add_segment(n, k, n_trans_width, c1, c2);
                sq_error_nrg = l_add(sq_error_nrg, accu1);
                accu1 = l_deposit_l(0); // segment ended here, so reset segment sum
                k = 0;
            }

            while max_k < n_trans_width {
                if sq_q[(i + max_k) as usize] != 0 {
                    break;
                }
                max_k += 1;
            }
            segment_offset = add(i, 1); // new segment might start at next line
        } else {
            // current line is zero, so update pointers & segment sum
            if sub(k, n_trans_width) < 0 {
                k = add(k, 1);
            }

            let tmp2 = sub(max_k, n_trans_width);
            if tmp2 < 0 {
                max_k = sub(max_k, 1);
            }

            if tmp2 >= 0 && sq_q[(i + sub(n_trans_width, 1)) as usize] != 0 {
                max_k = sub(n_trans_width, 1);
            }

            // update segment sum: magnitudes scaled by smoothing function
            let tmp2 = mult(inv_gain2, shl(imult1616(k, max_k), 8));
            accu1 = l_add(accu1, l_abs(mpy_32_16_1(x_orig[i as usize], tmp2)));
        }
        i += 1;
    }

    while i < lowpass_line {
        inv_gain2 = shl(mult(inv_gain2, tilt_factor), 1);

        if sub(max_k, 1) == 0 {
            // current line is not zero, so reset pointers
            k = sub(i, segment_offset);

            if k > 0 {
                // add segment sum to sum of segment magnitudes
                n = noise_factor_add_segment(n, k, n_trans_width, c1, c2);
                sq_error_nrg = l_add(sq_error_nrg, accu1);
            }
            segment_offset = add(i, 1); // no new segments since maxK remains 1
        } else {
            // current line is zero, so update pointers & energy sum
            if sub(k, n_trans_width) < 0 {
                k = add(k, 1);
            }
            if sub(max_k, n_trans_width) < 0 {
                max_k = sub(max_k, 1);
            }

            // update segment sum: magnitudes scaled by smoothing function
            let tmp2 = mult(inv_gain2, shl(imult1616(k, max_k), 8));
            accu1 = l_add(accu1, l_abs(mpy_32_16_1(x_orig[i as usize], tmp2)));
        }
        i += 1;
    }

    k = sub(i, segment_offset);
    if k > 0 {
        // add last segment sum to sum of segment magnitudes
        n = noise_factor_add_segment(n, k, n_trans_width, c1, c2);
        sq_error_nrg = l_add(sq_error_nrg, accu1);
    }

    // noise level factor: average of segment magnitudes of noise bins
    if n > 0 {
        let mut s = 0;
        tmp1 = basop_util_divide3232_scale(mpy_32_16_1(sq_error_nrg, att), n, &mut s);
        s = add(add(add(s, x_orig_e), inv_gain2_e), 7 - 15);
        tmp1 = shl(tmp1, s);
    } else {
        tmp1 = 0;
    }

    // quantize, dequantize noise level factor (range 0.09375 - 0.65625)
    let mut tmp2 = round_word(l_shr(
        l_mult(tmp1, 22016 /* 1.34375f Q14 */),
        14 - NBITS_NOISE_FILL_LEVEL,
    ));

    if sub(tmp2, (1 << NBITS_NOISE_FILL_LEVEL) - 1) > 0 {
        tmp2 = (1 << NBITS_NOISE_FILL_LEVEL) - 1;
    }

    *quantized_fac_ns = tmp2;

    *fac_ns = extract_l(l_mult0(
        *quantized_fac_ns,
        shr(24576 /* 0.75f Q15 */, NBITS_NOISE_FILL_LEVEL),
    ));
}

/// `tcx_encoder_memory_update`: after a TCX frame, copy the synthesis `xn_buf` out (`st.synth`)
/// and update the LPD memories of `st.lp_dmem`: the synthesis, the weighted synthesis memory,
/// the pre-emphasised synthesis memories and the excitation. `wsig_last` is the last sample
/// of the frame's target weighted signal (the reference's `wsig[L_frame_glob - 1]`; it reads
/// no other).
pub fn tcx_encoder_memory_update(
    wsig_last: i16,
    xn_buf: &[i16],
    l_frame_glob: i16,
    ai: &[i16],
    a: &[i16],
    preemph: i16,
    st: &mut EncoderState,
    q_new: i16,
    shift: i16,
) {
    let lf = l_frame_glob as usize;
    let mu = M as usize;
    let mut buf = [0i16; 1 + M as usize + 160 + L_FRAME_PLUS as usize];

    // Output synth
    let synth_at = st.synth;
    st.buf_synth[synth_at..synth_at + lf].copy_from_slice(&xn_buf[..lf]);

    // Update synth: `synth` is buf[M + 1..]
    let sy = mu + 1;
    buf[..sy].copy_from_slice(&st.lp_dmem.syn[..sy]);

    buf[sy..sy + lf].copy_from_slice(&xn_buf[..lf]);
    st.lp_dmem.syn[..sy].copy_from_slice(&buf[sy + lf - sy..sy + lf]);

    if st.tcxonly == 0 {
        // Update weighted synthesis
        let mut tmp = [0i16; 1];
        residu3(
            &ai[(st.nb_subfr as usize - 1) * (mu + 1)..],
            &buf,
            sy + lf - 1,
            &mut tmp,
            1,
            add(add(q_new, shift), -1),
        );
        st.lp_dmem.mem_w0 = sub(wsig_last, tmp[0]);
        st.lp_dmem.mem_w0 = shr(st.lp_dmem.mem_w0, shift); // Qnew-1
    }

    // Emphasis of synth -> synth_pe
    let mut tmp = buf[sy - (mu + 1)];
    e_util_f_preemph2(
        q_new - 1,
        &mut buf[sy - mu..],
        preemph,
        add(M, l_frame_glob),
        &mut tmp,
    );

    st.lp_dmem.mem_syn[..mu].copy_from_slice(&buf[sy + lf - mu..sy + lf]);
    st.lp_dmem.mem_syn2[..mu].copy_from_slice(&buf[sy + lf - mu..sy + lf]);
    let syn_mem = L_SYN_MEM as usize;
    st.lp_dmem.mem_syn_r[..syn_mem].copy_from_slice(&buf[sy + lf - syn_mem..sy + lf]);

    if st.tcxonly == 0 || sub(l_frame_glob, L_FRAME16K) <= 0 {
        // Update excitation
        let exc_mem = L_EXC_MEM as usize;
        if sub(l_frame_glob, L_EXC_MEM) < 0 {
            st.lp_dmem.old_exc.copy_within(lf..exc_mem, 0);
            residu3(
                a,
                &buf,
                sy,
                &mut st.lp_dmem.old_exc[exc_mem - lf..],
                l_frame_glob,
                1,
            );
        } else {
            residu3(
                a,
                &buf,
                sy + lf - exc_mem,
                &mut st.lp_dmem.old_exc,
                L_EXC_MEM,
                1,
            );
        }
    }
}

/// `tcx_ari_res_Q_spec`: residual quantization of the arithmetic-coded spectrum `x_q` against
/// `x_orig` (one bit per non-zero line refining its magnitude, then one or two bits for
/// zeroed lines large enough to matter), into `prm` after `bits` used bits. Returns the bits
/// used. `x_fac` are the low-frequency de-emphasis factors (Q14).
pub fn tcx_ari_res_q_spec(
    x_orig: &[i32],
    x_orig_e: i16,
    signs: &[i16],
    x_q: &mut [i32],
    x_q_e: i16,
    l_frame: i16,
    gain: i16,
    gain_e: i16,
    prm: &mut [i16],
    target_bits: i16,
    bits: i16,
    deadzone: i16,
    x_fac: &[i16],
) -> i16 {
    let mut bits = bits;
    let mut zeros = [0i16; L_FRAME_PLUS as usize];

    // Limit the number of residual bits
    let target_bits = target_bits.min(NPRM_RESQ);

    // Requantize the spectrum line-by-line
    let mut num_zeros: i16 = 0;

    let mut s = sub(add(gain_e, x_q_e), x_orig_e);
    for i in 0..l_frame.max(0) as usize {
        if sub(bits, target_bits) >= 0 {
            // no bits left
            break;
        }

        if x_q[i] != 0 {
            let mut sign = x_fac[i];
            if signs[i] != 0 {
                sign = negate(sign);
            }

            // x_Q_m = x_Q[i] - sign*fac_m; x_Q_p = x_Q[i] + sign*fac_p;
            let mut l_tmp = l_mult(sign, deadzone); // sign*deadzone/2 in Q31
            let x_q_m = l_sub(x_q[i], l_shr(l_tmp, x_q_e));

            l_tmp = l_mac(l_tmp, sign, i16::MIN); // sign*(deadzone-1)/2 in Q31
            let x_q_p = l_sub(x_q[i], l_shr(l_tmp, x_q_e));

            // if (fabs(x_orig[i] - gain * x_Q_m) < fabs(x_orig[i] - gain * x_Q_p))
            let l_tmp = l_abs(l_sub(x_orig[i], l_shl(mpy_32_16_1(x_q_m, gain), s)));
            let l_tmp2 = l_abs(l_sub(x_orig[i], l_shl(mpy_32_16_1(x_q_p, gain), s)));

            if l_sub(l_tmp, l_tmp2) < 0 {
                // Decrease magnitude
                x_q[i] = x_q_m;
                prm[bits as usize] = 0;
            } else {
                // Increase magnitude
                x_q[i] = x_q_p;
                prm[bits as usize] = 1;
            }
            bits = add(bits, 1);
        } else {
            zeros[num_zeros as usize] = i as i16;
            num_zeros = add(num_zeros, 1);
        }
    }

    // Requantize zeroed-lines of the spectrum
    let fac_p = msu_r(1_417_339_264, deadzone, 21627 /* 2*0.33f Q15 */); // Q16
    let target_bits = sub(target_bits, 1); // reserve 1 bit for the check below

    s = sub(gain_e, x_orig_e);
    let s2 = sub(x_q_e, 1);
    for j in 0..num_zeros as usize {
        if sub(bits, target_bits) >= 0 {
            // 1 or 0 bits left
            break;
        }

        let i = zeros[j] as usize;

        let thres = l_mult(fac_p, x_fac[i]); // Q31

        if l_sub(l_abs(x_orig[i]), l_shl(mpy_32_16_1(thres, gain), s)) > 0 {
            prm[bits as usize] = 1;
            bits = add(bits, 1);

            prm[bits as usize] = sub(1, signs[i]);
            bits = add(bits, 1);

            let mut l_tmp = l_shr(thres, s2);
            if signs[i] != 0 {
                l_tmp = l_negate(l_tmp);
            }
            x_q[i] = l_tmp;
        } else {
            prm[bits as usize] = 0;
            bits = add(bits, 1);
        }
    }

    bits
}

/// `kMaxEstimatorOvershoot`
const K_MAX_ESTIMATOR_OVERSHOOT: i16 = 5;
/// `kMaxEstimatorUndershoot`
const K_MAX_ESTIMATOR_UNDERSHOOT: i16 = 0;

/// `tcx_res_Q_gain`: refine the quantized TCX gain `gain_tcx` towards the optimal `sq_gain`
/// with up to three bits of the greedy gain code (into `prm`); only the bits within
/// `sq_target_bits` update the gain. Returns the bits used.
pub fn tcx_res_q_gain(
    sq_gain: i16,
    sq_gain_e: i16,
    gain_tcx: &mut i16,
    gain_tcx_e: &mut i16,
    prm: &mut [i16],
    sq_target_bits: i16,
) -> i16 {
    // Refine the gain quantization : Normal greedy gain coding
    let mut gain_re_q = *gain_tcx;
    let mut gain_re_q_e = *gain_tcx_e;

    // make sure we have a bit of headroom
    if sub(gain_re_q, 0x7000) > 0 {
        gain_re_q = shr(gain_re_q, 1);
        gain_re_q_e = add(gain_re_q_e, 1);
    }

    // bring sqGain to same exponent
    let sq_gain = shr(sq_gain, sub(gain_re_q_e, sq_gain_e));

    let mut bits: i16 = 0;
    while bits < TCX_RES_Q_BITS_GAIN {
        if sub(sq_gain, gain_re_q) < 0 {
            prm[bits as usize] = 0;
            gain_re_q = mult_r(gain_re_q, GAIN_CORR_INV_FAC[bits as usize]);
        } else {
            prm[bits as usize] = 1;
            gain_re_q = shl(mult_r(gain_re_q, GAIN_CORR_FAC[bits as usize]), 1);
        }

        if sub(bits, sq_target_bits) < 0 {
            *gain_tcx = gain_re_q;
            *gain_tcx_e = gain_re_q_e;
        }
        bits += 1;
    }

    bits
}

/// `tcx_res_Q_spec`: the residual quantization of the spectrum `x_q` against `x_orig` for the
/// old arithmetic coder, into `prm` after `bits` used bits: one bit for each non-zero line,
/// two for each zeroed line above the threshold, until the budget `sq_target_bits` (plus the
/// estimator's overshoot) is spent. `lf_deemph_factors` are the low-frequency de-emphasis
/// factors (1Q14), `None` when absent. Returns the bits used; the rest of `prm` up to
/// `NPRM_RESQ` is zeroed.
pub fn tcx_res_q_spec(
    x_orig: &[i32],
    x_orig_e: i16,
    x_q: &mut [i32],
    x_q_e: i16,
    l_frame: i16,
    sq_gain: i16,
    sq_gain_e: i16,
    prm: &mut [i16],
    sq_target_bits: i16,
    bits: i16,
    sq_round: i16,
    lf_deemph_factors: Option<&[i16]>,
) -> i16 {
    let mut bits = bits;

    // Limit the number of residual bits
    let sq_target_bits = sq_target_bits.min(NPRM_RESQ);

    // Requantize the spectrum line-by-line
    let mut fac_m = shr(sq_round, 1);
    let mut fac_p = sub(0x4000, fac_m);

    // exponent difference of x_orig and x_Q * sqGain
    let s = sub(x_orig_e, add(x_q_e, sq_gain_e));

    let mut lf_deemph_factor: i16 = 0x4000;
    let s2 = sub(x_q_e, 1);

    for i in 0..l_frame.max(0) as usize {
        if sub(bits, sub(sq_target_bits, K_MAX_ESTIMATOR_UNDERSHOOT)) >= 0 {
            fac_m = 0;
            fac_p = 0;

            if sub(
                bits,
                NPRM_RESQ.min(add(sq_target_bits, K_MAX_ESTIMATOR_OVERSHOOT)),
            ) >= 0
            {
                break;
            }
        }

        if x_q[i] != 0 && lf_deemph_factors.is_none_or(|factors| sub(factors[i], 0x2000) > 0) {
            let mut tmp1 = l_add(x_orig[i], 0);
            let mut tmp2 = mpy_32_16_1(x_q[i], sq_gain);
            if s > 0 {
                tmp2 = l_shr(tmp2, s);
            }
            if s < 0 {
                tmp1 = l_shl(tmp1, s);
            }

            if let Some(factors) = lf_deemph_factors {
                lf_deemph_factor = factors[i];
            }

            if l_sub(tmp1, tmp2) < 0 {
                prm[bits as usize] = 0;
                bits = add(bits, 1);

                if x_q[i] > 0 {
                    tmp1 = l_mult(fac_m, lf_deemph_factor);
                }
                if x_q[i] < 0 {
                    tmp1 = l_mult(fac_p, lf_deemph_factor);
                }
                x_q[i] = l_sub(x_q[i], l_shr(tmp1, s2));
            } else {
                prm[bits as usize] = 1;
                bits = add(bits, 1);

                if x_q[i] > 0 {
                    tmp1 = l_mult(fac_p, lf_deemph_factor);
                }
                if x_q[i] < 0 {
                    tmp1 = l_mult(fac_m, lf_deemph_factor);
                }
                x_q[i] = l_add(x_q[i], l_shr(tmp1, s2));
            }
        }
    }

    // Quantize zeroed-line of the spectrum
    let c = sub(
        21627, /* 0.66f Q15 */
        mult_r(sq_round, 21627 /* 0.66f Q15 */),
    );

    for i in 0..l_frame.max(0) as usize {
        if sub(bits, sub(sq_target_bits, 2)) >= 0 {
            break;
        }

        if x_q[i] == 0 && lf_deemph_factors.is_none_or(|factors| sub(factors[i], 0x2000) > 0) {
            if let Some(factors) = lf_deemph_factors {
                lf_deemph_factor = factors[i];
            }

            let thres = l_mult(c, lf_deemph_factor);
            let tmp1 = l_shl(mpy_32_16_1(thres, sq_gain), sub(sq_gain_e, x_orig_e));

            if l_sub(x_orig[i], tmp1) > 0 {
                prm[bits as usize] = 1;
                bits = add(bits, 1);

                prm[bits as usize] = 1;
                bits = add(bits, 1);

                x_q[i] = l_shl(thres, sub(1, x_q_e));
            } else if l_add(x_orig[i], tmp1) < 0 {
                prm[bits as usize] = 1;
                bits = add(bits, 1);

                prm[bits as usize] = 0;
                bits = add(bits, 1);

                x_q[i] = l_shl(l_negate(thres), sub(1, x_q_e));
            } else {
                prm[bits as usize] = 0;
                bits = add(bits, 1);
            }
        }
    }

    // Be sure that every possible bits are initialized
    let mut i = bits;
    while i < NPRM_RESQ {
        prm[i as usize] = 0;
        i += 1;
    }

    bits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_residual_gain_code_walks_towards_the_target_gain() {
        let (mut gain, mut gain_e) = (0x4000i16, 1i16);
        let mut prm = [9i16; 3];
        // a target gain well above: all three bits are "1" and the gain grows
        let bits = tcx_res_q_gain(0x6000, 1, &mut gain, &mut gain_e, &mut prm, 3);
        assert_eq!((bits, prm), (3, [1, 1, 1]));
        assert!(gain > 0x4000);
        // a target gain well below: all three bits are "0" and the gain shrinks
        let (mut gain, mut gain_e) = (0x4000i16, 1i16);
        tcx_res_q_gain(0x1000, 1, &mut gain, &mut gain_e, &mut prm, 3);
        assert_eq!(prm, [0, 0, 0]);
        assert!(gain < 0x4000);
    }

    #[test]
    fn an_empty_budget_leaves_the_gain_and_codes_nothing_beyond_the_budget() {
        let (mut gain, mut gain_e) = (0x4000i16, 1i16);
        let mut prm = [0i16; 3];
        tcx_res_q_gain(0x6000, 1, &mut gain, &mut gain_e, &mut prm, 0);
        assert_eq!((gain, gain_e), (0x4000, 1));
    }
}
