//! Temporal envelope coding (TEC) shared routines (TS 26.442 `lib_com/tec_com.c`).
//!
//! `Overflow` and `Carry`: nothing in this file reads them.

use crate::evs::basop::{mpy_32_16_1, mult_32_32};
use crate::evs::cnst::{
    ACELP_CORE, CLDFB_NO_COL_MAX, DELAY_TEMP_ENV_BUFF_TEC, EXT_DELAY_HI_TEMP_ENV, INACTIVE,
    LD_DATA_SCALE, L_FRAME_MAX, MAX_TEC_SMOOTHING_DEG, N_TEC_TFA_SUBFR, WORD32_BITS,
};
use crate::evs::com::basop_util::{
    basop_util_add_mant_exp, basop_util_divide_mant_exp, basop_util_inv_log2, basop_util_log2,
    divide3232, get_norm_reciprocal_word16, get_norm_reciprocal_word16_scale, sqrt16,
};
use crate::evs::com::cldfb::CLDFB_ROW;
use crate::evs::com::math_op::sqrt_l;
use crate::evs::com::tools::set16;
use crate::evs::dec::state::TemporalEnvelopeCodingDecoderFx;
use crate::evs::enc::state::TemporalEnvelopeCodingEncoderFx;
use crate::evs::rom::{TECLOWBANDTABLE, TECSC_FX};
use crate::itu::basic_ops::{
    abs_s, add, extract_h, l_abs, l_add, l_deposit_l, l_mac, l_mult, l_shl, l_shr, l_sub, mult_r,
    norm_l, norm_s, shl, shr, sub,
};
use crate::itu::stl2009::{i_mult, l_mac0, l_mult0};

/// `TecSmoothingDeg`
const TEC_SMOOTHING_DEG: i16 = 5;
/// `NbTecLowBand`
const NB_TEC_LOW_BAND: i16 = 3;
/// `LOBUF_NO_SMOOTHING_MODE`
const LOBUF_NO_SMOOTHING_MODE: i16 = 1;

/// `resetTecDec_Fx`: clear the decoder's temporal gains and low-band buffer.
pub fn reset_tec_dec(h_tec_dec: &mut TemporalEnvelopeCodingDecoderFx) {
    set16(&mut h_tec_dec.p_gain_temp_m, 0, CLDFB_NO_COL_MAX);
    set16(&mut h_tec_dec.p_gain_temp_e, 0, CLDFB_NO_COL_MAX);
    set16(
        &mut h_tec_dec.lo_buffer,
        0,
        CLDFB_NO_COL_MAX + MAX_TEC_SMOOTHING_DEG,
    );
}

/// `resetTecEnc_Fx`: `flag == 0` clears the whole encoder TEC state, otherwise only the smoothing
/// part of the low-band buffer.
pub fn reset_tec_enc(h_tec_enc: &mut TemporalEnvelopeCodingEncoderFx, flag: i16) {
    if flag == 0 {
        set16(
            &mut h_tec_enc.lo_buffer,
            0,
            CLDFB_NO_COL_MAX + MAX_TEC_SMOOTHING_DEG + DELAY_TEMP_ENV_BUFF_TEC,
        );
        set16(&mut h_tec_enc.lo_temp_env, 0, CLDFB_NO_COL_MAX);
        set16(&mut h_tec_enc.lo_temp_env_ns, 0, CLDFB_NO_COL_MAX);
        set16(
            &mut h_tec_enc.hi_temp_env,
            0,
            CLDFB_NO_COL_MAX + DELAY_TEMP_ENV_BUFF_TEC + EXT_DELAY_HI_TEMP_ENV,
        );
    } else {
        set16(&mut h_tec_enc.lo_buffer, 0, MAX_TEC_SMOOTHING_DEG);
    }
}

/// `calcLoBufferDec_Fx`: the low-band energy (dB-like log scale, Q8) of every slot in
/// `start_pos..stop_pos`, from the CLDFB rows of `p_cldfb_real` / `p_cldfb_imag` (bands
/// `k + offset`), written to `lo_buffer[lo_buffer_at + slot]`. As in the reference every slot is
/// rewritten once per low band; the last band's value stays.
pub fn calc_lo_buffer_dec(
    p_cldfb_real: &[[i32; CLDFB_ROW]],
    p_cldfb_imag: &[[i32; CLDFB_ROW]],
    lo_buffer: &mut [i16],
    lo_buffer_at: usize,
    start_pos: i16,
    stop_pos: i16,
    offset: i16,
    scale: i16,
) {
    for slot in start_pos..stop_pos {
        let slot_index = slot as usize;
        let mut tmp = l_deposit_l(0);

        for lb in 0..NB_TEC_LOW_BAND {
            let li = TECLOWBANDTABLE[lb as usize];
            let ui = TECLOWBANDTABLE[(lb + 1) as usize];

            let mut max_val = l_deposit_l(0);

            // determine maximum value
            for k in li..ui {
                let band = (k + offset) as usize;
                max_val = max_val.max(l_abs(p_cldfb_real[slot_index][band]));
                max_val = max_val.max(l_abs(p_cldfb_imag[slot_index][band]));
            }

            if max_val != 0 {
                // sum up maximum of 4 squared values, thus leave 2 bits headroom
                let s1 = sub(norm_l(max_val), 2);

                let mut nrg32 = l_deposit_l(0);

                for k in li..ui {
                    let band = (k + offset) as usize;
                    let val = extract_h(l_shl(p_cldfb_real[slot_index][band], s1));
                    nrg32 = l_mac(nrg32, val, val);
                    let val = extract_h(l_shl(p_cldfb_imag[slot_index][band], s1));
                    nrg32 = l_mac(nrg32, val, val);
                }

                // square(scale) + square(s1) + 1(inv_bw = 0.5)
                let s2 = add(shl(add(scale, s1), 1), 1);

                // assemble log value
                tmp = l_add(tmp, l_shr(basop_util_log2(nrg32), 1));

                // add shift factors
                tmp = l_sub(
                    tmp,
                    l_shl(i32::from(s2), (WORD32_BITS - 1) - (LD_DATA_SCALE + 1)),
                );

                // add scale of reference
                tmp = l_add(tmp, l_shl(30, (WORD32_BITS - 1) - (LD_DATA_SCALE + 1)));

                // 0.50171665944 = 10 * log10(2.0) / NbTecLowBand / 2.0
                lo_buffer[lo_buffer_at + slot_index] = extract_h(l_shl(mpy_32_16_1(tmp, 16440), 1));
            } else {
                // 10 * log10(EPS) / 64.0 / 2.0
                lo_buffer[lo_buffer_at + slot_index] = -30720;
            }
        }
    }
}

/// `calcLoTempEnv_TBE_Fx`: smooth the low-band energy history `lo_buffer` (one slot delayed) with
/// `TecSC_Fx` into the Q7 temporal envelope `lo_temp_env[..no_cols]`. `lo_buffer_at` is the offset
/// of slot 0, at least `TecSmoothingDeg + 1` into the buffer.
// indices mirror the reference's pointer walks
#[allow(clippy::needless_range_loop)]
pub fn calc_lo_temp_env_tbe(
    lo_buffer: &[i16],
    lo_buffer_at: usize,
    no_cols: i16,
    lo_temp_env: &mut [i16],
    adj_fac: i16,
) {
    let delay: usize = 1;

    // TecSC_Fx values are scaled by factor 2.0
    for slot in 0..no_cols as usize {
        let here = lo_buffer_at + slot;
        let mut accu = l_mult0(TECSC_FX[0], lo_buffer[here - delay]);
        for i in 1..(TEC_SMOOTHING_DEG + 1) as usize {
            accu = l_mac0(accu, TECSC_FX[i], lo_buffer[here - i - delay]);
        }
        // adjFac is scaled by factor 0.5
        lo_temp_env[slot] = extract_h(mpy_32_16_1(accu, adj_fac));
    }
}

/// `calcLoTempEnv_ns_TBE_Fx`: the unsmoothed variant of [`calc_lo_temp_env_tbe`] (the buffer
/// scaled by 1.4 / 2, one slot delayed).
// indices mirror the reference's pointer walks
#[allow(clippy::needless_range_loop)]
pub fn calc_lo_temp_env_ns_tbe(
    lo_buffer: &[i16],
    lo_buffer_at: usize,
    no_cols: i16,
    lo_temp_env: &mut [i16],
) {
    let delay: usize = 1;
    // 1.4f * 0.5f Q15
    let fac: i16 = 22938;

    for slot in 0..no_cols as usize {
        // fac is scaled by factor 0.5
        lo_temp_env[slot] = mult_r(fac, lo_buffer[lo_buffer_at + slot - delay]);
    }
}

/// `calcGainLinear_TBE_Fx`: the linear temporal gain (mantissa / exponent) of every slot in
/// `start_pos..stop_pos` from the Q7 log envelope `lo_temp_env_m`.
pub fn calc_gain_linear_tbe(
    lo_temp_env_m: &[i16],
    start_pos: i16,
    stop_pos: i16,
    p_gain_temp_m: &mut [i16],
    p_gain_temp_e: &mut [i16],
) {
    // 0.1 * Log2(10.0) scaled by 2.0
    let c: i16 = 21771;

    for slot in start_pos as usize..stop_pos as usize {
        let mut s: i16 = 0;

        // adapt scale to LD_DATA_SCALE
        let mut tmp32 = l_shl(l_mult(c, lo_temp_env_m[slot]), 1);

        if tmp32 > 0 {
            // 0.46875 Q31
            if l_sub(tmp32, 1_006_632_960) >= 0 {
                s = add(
                    s,
                    sub(
                        WORD32_BITS,
                        norm_l(basop_util_inv_log2(l_sub(tmp32, 1_006_632_960))),
                    ),
                );
                s = add(s, 30);
            } else {
                s = add(s, sub(WORD32_BITS, norm_l(basop_util_inv_log2(tmp32))));
            }

            // scalefactor for logarithmic domain
            let log_scale_factor = l_shl(l_mult0(512, s), 16);

            // scale in logaritmic domain
            tmp32 = l_sub(tmp32, log_scale_factor);
        }

        // inverse log2
        tmp32 = basop_util_inv_log2(tmp32);

        // determine headroom
        let s2 = norm_l(tmp32);

        p_gain_temp_m[slot] = extract_h(l_shl(tmp32, s2));
        p_gain_temp_e[slot] = sub(s, s2);
    }
}

/// `calcGainTemp_TBE_Fx`: the temporal gains of the slots `start_pos..stop_pos` of a CLDFB frame
/// above `lowSubband`: the low-band energy buffer is extended (`lo_buffer`, the last
/// `MAX_TEC_SMOOTHING_DEG` slots are carried to its start), and with `code > 0` the gains follow
/// from it (`code == 2`: unsmoothed).
pub fn calc_gain_temp_tbe(
    p_cldfb_real_src: &[[i32; CLDFB_ROW]],
    p_cldfb_imag_src: &[[i32; CLDFB_ROW]],
    cldfb_exp: i16,
    lo_buffer: &mut [i16],
    start_pos: i16,
    stop_pos: i16,
    low_subband: i16,
    p_gain_temp_m: &mut [i16],
    p_gain_temp_e: &mut [i16],
    code: i16,
) {
    let mut lo_temp_env = [0i16; 16];

    let bw_lo = TECLOWBANDTABLE[NB_TEC_LOW_BAND as usize];
    let no_cols = stop_pos - start_pos;
    let band_offset = low_subband - bw_lo;
    let lo_buffer_at = MAX_TEC_SMOOTHING_DEG as usize;

    calc_lo_buffer_dec(
        p_cldfb_real_src,
        p_cldfb_imag_src,
        lo_buffer,
        lo_buffer_at,
        start_pos,
        stop_pos,
        band_offset,
        15 - cldfb_exp,
    );

    if code > 0 {
        if sub(code, 2) != 0 {
            // 0.5f * ratioHiLoFacDec Q15
            calc_lo_temp_env_tbe(lo_buffer, lo_buffer_at, no_cols, &mut lo_temp_env, 19531);
        } else {
            calc_lo_temp_env_ns_tbe(lo_buffer, lo_buffer_at, no_cols, &mut lo_temp_env);
        }

        calc_gain_linear_tbe(
            &lo_temp_env,
            start_pos,
            stop_pos,
            p_gain_temp_m,
            p_gain_temp_e,
        );
    }

    for slot in 0..MAX_TEC_SMOOTHING_DEG as usize {
        lo_buffer[slot] = lo_buffer[slot + stop_pos as usize];
    }
}

/// `setSubfrConfig_Fix`: the number of subframes from `i_offset` on, and the sample offset of the
/// first of them. Returns `(k_offset, n_subfr)`.
#[must_use]
pub fn set_subfr_config(i_offset: i16, l_subfr: i16) -> (i16, i16) {
    let n_subfr = sub(N_TEC_TFA_SUBFR, i_offset);
    let k_offset = i_mult(i_offset, l_subfr);
    (k_offset, n_subfr)
}

/// `calcSum_Fx`: the sum of the first `len` mantissa / exponent pairs; the mantissa is written to
/// `sum16_m`, the exponent returned.
pub fn calc_sum(vec_m: &[i16], vec_e: &[i16], len: i16, sum16_m: &mut i16) -> i16 {
    *sum16_m = 0;
    let mut sum16_e: i16 = 0;
    for slot in 0..len as usize {
        let previous_m = *sum16_m;
        sum16_e = basop_util_add_mant_exp(previous_m, sum16_e, vec_m[slot], vec_e[slot], sum16_m);
    }
    sum16_e
}

/// `calcSubfrNrg_Fx`: the energy (mantissa / exponent) of every subframe from `i_offset` of
/// `hb_synth` (from sample `k_offset`), and their sum (mantissa in `sum16_m`, exponent returned),
/// with the synthesis exponent `exp_syn` folded into the exponents.
// indices mirror the reference's pointer walks
#[allow(clippy::needless_range_loop)]
pub fn calc_subfr_nrg(
    hb_synth: &[i16],
    exp_syn: i16,
    i_offset: i16,
    enr_m: &mut [i16],
    enr_e: &mut [i16],
    k_offset: i16,
    sum16_m: &mut i16,
    l_subfr: i16,
) -> i16 {
    // headroom for a summatoin of length l_subfr ( < 2^s2 = 64 )
    let s2: i16 = 1;

    let mut k = k_offset as usize;
    for i in i_offset as usize..N_TEC_TFA_SUBFR as usize {
        let mut nrg32 = l_deposit_l(0);

        for _ in 0..l_subfr {
            let sq = l_mult(hb_synth[k], hb_synth[k]);
            let sq_shr = l_shr(sq, s2);

            nrg32 = l_add(nrg32, sq_shr);
            k += 1;
        }

        if nrg32 > 0 {
            let s = norm_l(nrg32);
            let tmp = extract_h(l_shl(nrg32, s));
            enr_m[i] = tmp;
            enr_e[i] = -s;
        } else {
            enr_m[i] = 0;
            enr_e[i] = -15;
        }
    }

    let first = i_offset as usize;
    let mut sum16_e = enr_e[first];
    *sum16_m = enr_m[first];
    for i in first + 1..N_TEC_TFA_SUBFR as usize {
        let previous_m = *sum16_m;
        sum16_e = basop_util_add_mant_exp(previous_m, sum16_e, enr_m[i], enr_e[i], sum16_m);
    }

    // exp_syn is not used up to here
    for i in first..N_TEC_TFA_SUBFR as usize {
        enr_e[i] = add(s2, add(enr_e[i], shl(exp_syn, 1)));
    }
    add(s2, add(sum16_e, shl(exp_syn, 1)))
}

/// The tail shared by `procTec_Fx` and `procTfa_Fx`: bring `hb_synth` (whose samples were
/// normalised, `shift[k]` bits each) to the common exponent, which is returned.
fn tec_rescale_synth(
    hb_synth: &mut [i16],
    shift: &[i16],
    exp_syn: i16,
    mut min_shift: i16,
    i_offset: i16,
    k_offset: i16,
    l_subfr: i16,
) -> i16 {
    let s = exp_syn;
    let exp_syn = sub(s, min_shift).clamp(0, 15);

    // exp_syn(old) - exp_syn(new)
    min_shift = sub(s, exp_syn);

    let mut k = k_offset as usize;
    for _ in i_offset..N_TEC_TFA_SUBFR {
        for _ in 0..l_subfr {
            let s = sub(shift[k], min_shift);

            if s > 0 {
                hb_synth[k] = shr(hb_synth[k], s);
            }
            k += 1;
        }
    }

    exp_syn
}

/// `procTec_Fx`: apply the temporal envelope `gain_m` / `gain_e` (one per subframe) to
/// `hb_synth` (exponent `exp_syn`), limited by the subframe energies, from subframe `i_offset`
/// on. Returns the new exponent of `hb_synth`; a non-positive gain mantissa returns `exp_syn`
/// with `hb_synth` untouched (and `gain_*` partly normalised, as in the reference).
pub fn proc_tec(
    hb_synth: &mut [i16],
    exp_syn: i16,
    gain_m: &mut [i16],
    gain_e: &mut [i16],
    i_offset: i16,
    l_subfr: i16,
    code: i16,
) -> i16 {
    let mut enr_m = [0i16; N_TEC_TFA_SUBFR as usize];
    let mut enr_e = [0i16; N_TEC_TFA_SUBFR as usize];
    let mut inv_curr_enr_m = [0i16; N_TEC_TFA_SUBFR as usize];
    let mut inv_curr_enr_e = [0i16; N_TEC_TFA_SUBFR as usize];
    // only the entries the loops below write are read
    let mut shift = [0i16; L_FRAME_MAX as usize];

    let (k_offset, n_subfr) = set_subfr_config(i_offset, l_subfr);
    let first = i_offset as usize;

    let inv_n_subfr = get_norm_reciprocal_word16_scale(n_subfr, 3);

    let mut enr_ave_m: i16 = 0;
    let mut enr_ave_e = calc_subfr_nrg(
        hb_synth,
        exp_syn,
        i_offset,
        &mut enr_m,
        &mut enr_e,
        k_offset,
        &mut enr_ave_m,
        l_subfr,
    );

    // divided by n_subfr
    enr_ave_m = mult_r(enr_ave_m, inv_n_subfr);
    enr_ave_e = sub(enr_ave_e, 3);

    // calculate the average of gain
    let mut gain_ave_m: i16 = 0;
    let mut gain_ave_e = calc_sum(&gain_m[first..], &gain_e[first..], n_subfr, &mut gain_ave_m);

    gain_ave_m = mult_r(gain_ave_m, inv_n_subfr);
    gain_ave_e = sub(gain_ave_e, 3);

    for i in first..N_TEC_TFA_SUBFR as usize {
        if enr_m[i] > 0 {
            basop_util_divide_mant_exp(
                enr_ave_m,
                enr_ave_e,
                enr_m[i],
                enr_e[i],
                &mut inv_curr_enr_m[i],
                &mut inv_curr_enr_e[i],
            );
        } else {
            // 1.0e+12
            inv_curr_enr_m[i] = 28282;
            inv_curr_enr_e[i] = 39;
        }

        let s = norm_s(inv_curr_enr_m[i]);
        inv_curr_enr_m[i] = shl(inv_curr_enr_m[i], s);
        inv_curr_enr_e[i] = sub(inv_curr_enr_e[i], s);

        if gain_m[i] > 0 {
            let (numerator_m, numerator_e) = (gain_m[i], gain_e[i]);
            basop_util_divide_mant_exp(
                numerator_m,
                numerator_e,
                gain_ave_m,
                gain_ave_e,
                &mut gain_m[i],
                &mut gain_e[i],
            );
        } else {
            return exp_syn;
        }
    }

    // find the maximum of inv_curr_enr
    let mut max_inv_curr_enr_e = inv_curr_enr_e[first];
    let mut max_inv_curr_enr_m = inv_curr_enr_m[first];

    for i in first + 1..N_TEC_TFA_SUBFR as usize {
        if max_inv_curr_enr_e < inv_curr_enr_e[i]
            || (max_inv_curr_enr_e == inv_curr_enr_e[i] && max_inv_curr_enr_m < inv_curr_enr_m[i])
        {
            max_inv_curr_enr_e = inv_curr_enr_e[i];
            max_inv_curr_enr_m = inv_curr_enr_m[i];
        }
    }

    // evaluate lower limit of the gain's
    let mut min_curr_enr_m: i16 = 0;
    let mut min_curr_enr_e: i16 = 0;
    basop_util_divide_mant_exp(
        32767,
        0,
        max_inv_curr_enr_m,
        max_inv_curr_enr_e,
        &mut min_curr_enr_m,
        &mut min_curr_enr_e,
    );

    let s = norm_s(min_curr_enr_m);
    min_curr_enr_m = shl(min_curr_enr_m, s);
    min_curr_enr_e = sub(min_curr_enr_e, s);

    let mut lower_limit_gain_e: i16 = -3;
    // 0.1 * 8 Q15, norm = 0
    let mut lower_limit_gain_m: i16 = 26214;

    if sub(lower_limit_gain_e, min_curr_enr_e) > 0
        || (sub(lower_limit_gain_e, min_curr_enr_e) == 0
            && sub(lower_limit_gain_m, min_curr_enr_m) > 0)
    {
        lower_limit_gain_m = min_curr_enr_m;
        lower_limit_gain_e = sub(min_curr_enr_e, 1);
    }

    // upper_limit_gain: 0.6f Q15, norm = 0
    let mut upper_limit_gain_m: i16 = 19661;
    let mut upper_limit_gain_e: i16 = 1;
    if sub(code, LOBUF_NO_SMOOTHING_MODE) == 0 {
        // 0.75f Q15, norm = 0
        upper_limit_gain_m = 24576;
        upper_limit_gain_e = 2;
    }

    // min_shift <= 15
    let mut min_shift: i16 = 15;

    let mut k = k_offset as usize;
    for i in first..N_TEC_TFA_SUBFR as usize {
        if sub(lower_limit_gain_e, gain_e[i]) > 0
            || (sub(lower_limit_gain_e, gain_e[i]) == 0 && sub(lower_limit_gain_m, gain_m[i]) > 0)
        {
            gain_m[i] = lower_limit_gain_m;
            gain_e[i] = lower_limit_gain_e;
        }

        gain_m[i] = mult_r(gain_m[i], inv_curr_enr_m[i]);
        gain_e[i] = add(gain_e[i], inv_curr_enr_e[i]);

        let s = norm_s(gain_m[i]);
        gain_m[i] = shl(gain_m[i], s);
        gain_e[i] = sub(gain_e[i], s);

        if sub(upper_limit_gain_e, gain_e[i]) < 0
            || (sub(upper_limit_gain_e, gain_e[i]) == 0 && sub(upper_limit_gain_m, gain_m[i]) < 0)
        {
            gain_m[i] = upper_limit_gain_m;
            gain_e[i] = upper_limit_gain_e;
        }

        gain_m[i] = sqrt16(gain_m[i], &mut gain_e[i]);
        let s = norm_s(gain_m[i]);
        gain_m[i] = shl(gain_m[i], s);
        gain_e[i] = sub(gain_e[i], s);

        for _ in 0..l_subfr {
            let s = norm_s(hb_synth[k]);
            hb_synth[k] = mult_r(gain_m[i], shl(hb_synth[k], s));
            // plain C subtraction stored to a Word16
            shift[k] = s.wrapping_sub(gain_e[i]);

            if sub(min_shift, shift[k]) > 0 {
                min_shift = shift[k];
            }
            k += 1;
        }
    }

    tec_rescale_synth(
        hb_synth, &shift, exp_syn, min_shift, i_offset, k_offset, l_subfr,
    )
}

/// `procTfa_Fx`: flatten the subframe energies of `hb_synth` (exponent `exp_syn`) to their average
/// from subframe `i_offset` on. Returns the new exponent of `hb_synth`.
pub fn proc_tfa(hb_synth: &mut [i16], exp_syn: i16, i_offset: i16, l_subfr: i16) -> i16 {
    let mut enr_m = [0i16; N_TEC_TFA_SUBFR as usize];
    let mut enr_e = [0i16; N_TEC_TFA_SUBFR as usize];
    let mut gain_m = [0i16; N_TEC_TFA_SUBFR as usize];
    let mut gain_e = [0i16; N_TEC_TFA_SUBFR as usize];
    // only the entries the loops below write are read
    let mut shift = [0i16; L_FRAME_MAX as usize];

    let (k_offset, n_subfr) = set_subfr_config(i_offset, l_subfr);

    let inv_n_subfr = get_norm_reciprocal_word16_scale(n_subfr, 3);

    let mut enr_ave_m: i16 = 0;
    let mut enr_ave_e = calc_subfr_nrg(
        hb_synth,
        exp_syn,
        i_offset,
        &mut enr_m,
        &mut enr_e,
        k_offset,
        &mut enr_ave_m,
        l_subfr,
    );

    enr_ave_m = mult_r(enr_ave_m, inv_n_subfr);
    enr_ave_e = sub(enr_ave_e, 3);

    // min_shift <= 15
    let mut min_shift: i16 = 15;

    let mut k = k_offset as usize;
    for i in i_offset as usize..N_TEC_TFA_SUBFR as usize {
        if enr_m[i] > 0 {
            basop_util_divide_mant_exp(
                enr_ave_m,
                enr_ave_e,
                enr_m[i],
                enr_e[i],
                &mut gain_m[i],
                &mut gain_e[i],
            );
        } else {
            // gain = 1
            gain_m[i] = 32767;
            gain_e[i] = 0;
        }

        gain_m[i] = sqrt16(gain_m[i], &mut gain_e[i]);

        let s = norm_s(gain_m[i]);
        gain_m[i] = shl(gain_m[i], s);
        gain_e[i] = sub(gain_e[i], s);

        for _ in 0..l_subfr {
            let s = norm_s(hb_synth[k]);
            hb_synth[k] = mult_r(gain_m[i], shl(hb_synth[k], s));
            shift[k] = sub(s, gain_e[i]);

            if sub(min_shift, shift[k]) > 0 {
                min_shift = shift[k];
            }
            k += 1;
        }
    }

    // determin new exponent for hb_synth
    tec_rescale_synth(
        hb_synth, &shift, exp_syn, min_shift, i_offset, k_offset, l_subfr,
    )
}

/// `procTecTfa_TBE_Fx`: the temporal envelope shaping of the high band: flatten
/// (`flat_flag`, TFA) or follow the gains `gain_m` / `gain_e` (TEC). Returns the new exponent of
/// `hb_synth` (the argument `hb_synth_fx_exp` is `15 - exp_syn`).
pub fn proc_tec_tfa_tbe(
    hb_synth: &mut [i16],
    hb_synth_fx_exp: i16,
    gain_m: &mut [i16],
    gain_e: &mut [i16],
    flat_flag: i16,
    last_core: i16,
    l_subfr: i16,
    code: i16,
) -> i16 {
    let mut i_offset: i16 = 0;
    let mut exp_syn_frame = sub(15, hb_synth_fx_exp);

    if flat_flag != 0 {
        exp_syn_frame = proc_tfa(hb_synth, exp_syn_frame, i_offset, l_subfr);
    } else {
        if sub(last_core, ACELP_CORE) != 0 {
            i_offset = 1;
        }

        exp_syn_frame = proc_tec(
            hb_synth,
            exp_syn_frame,
            gain_m,
            gain_e,
            i_offset,
            l_subfr,
            code,
        );
    }

    sub(15, exp_syn_frame)
}

/// `calcVar_Fix`: the variance-like sum `Σ in[i]² - (Σ in[i])² / 16` over `len` values (the only
/// length the reference supports is 16: any other non-zero `len` gives 0). The sum `Σ in[i]` is
/// returned in `x`.
fn calc_var(in_: &[i32], len: i32, x: &mut i32) -> i32 {
    let mut xx = l_deposit_l(0);
    *x = l_deposit_l(0);

    for &value in &in_[..len.max(0) as usize] {
        let exp1 = norm_l(value);
        let r_sft = sub(add(exp1, exp1), 24);
        let tmp_x = l_shr(mult_32_32(l_shl(value, exp1), l_shl(value, exp1)), r_sft);
        xx = l_add(xx, tmp_x);
        *x = l_add(*x, value);
    }

    let exp1 = norm_l(*x);
    let r_sft = sub(add(exp1, exp1), 24);
    let mut tmp_x = mult_32_32(l_shl(*x, exp1), l_shl(*x, exp1));
    tmp_x = l_shr(tmp_x, r_sft);

    if len == 0 {
        0
    } else if l_sub(len, 16) == 0 {
        l_sub(xx, l_shr(tmp_x, 4))
    } else {
        // Len = 16 only
        l_deposit_l(0)
    }
}

/// `calcCorrelationCoefficient2_Fix`: the correlation coefficient (Q8) of `in_vec1` and `in_vec2`
/// (16 values) from their variances `var_x`, `var_y` and sums `x`, `y`; 0 for any other `len`.
fn calc_correlation_coefficient2(
    in_vec1: &[i32],
    in_vec2: &[i32],
    len: i32,
    var_x: i32,
    var_y: i32,
    x: i32,
    y: i32,
) -> i32 {
    let mut xy = l_deposit_l(0);
    for i in 0..len.max(0) as usize {
        let exp1 = norm_l(in_vec1[i]);
        let exp2 = norm_l(in_vec2[i]);
        let r_sft = sub(add(exp1, exp2), 24);
        let tmp_xy = l_shr(
            mult_32_32(l_shl(in_vec1[i], exp1), l_shl(in_vec2[i], exp2)),
            r_sft,
        );
        xy = l_add(xy, tmp_xy);
    }

    if l_sub(len, 16) != 0 {
        return 0;
    }

    let mut exp1 = norm_l(x);
    let mut exp2 = norm_l(y);
    let mut r_sft = sub(add(exp1, exp2), 24);
    let xy2 = l_shr(mult_32_32(l_shl(x, exp1), l_shl(y, exp2)), r_sft + 4);
    let val1 = l_sub(xy, xy2);

    if var_x == 0 || var_y == 0 {
        return l_deposit_l(0);
    }

    exp1 = norm_l(var_x);
    if (exp1 & 0x1) != 0 {
        exp1 = sub(exp1, 1);
    }
    exp2 = norm_l(var_y);
    if (exp2 & 0x1) != 0 {
        exp2 = sub(exp2, 1);
    }

    let mut exp3 = 0;
    let mut exp4 = 0;
    let mut sqrt_val1 = sqrt_l(l_shl(var_x, exp1), &mut exp3);
    sqrt_val1 = l_shr(sqrt_val1, shr(add(exp1, 24), 1));
    let mut sqrt_val2 = sqrt_l(l_shl(var_y, exp2), &mut exp4);
    sqrt_val2 = l_shr(sqrt_val2, shr(add(exp2, 24), 1));

    exp1 = norm_l(sqrt_val1);
    exp2 = norm_l(sqrt_val2);
    r_sft = sub(add(exp1, exp2), 24);
    let val2 = l_shr(
        mult_32_32(l_shl(sqrt_val1, exp1), l_shl(sqrt_val2, exp2)),
        r_sft,
    );

    exp1 = sub(norm_l(val1), 1);
    exp2 = norm_l(val2);
    let mut tmp_cor = l_deposit_l(0);
    if val1 != 0 && val2 != 0 {
        tmp_cor = i32::from(divide3232(l_shl(val1, exp1), l_shl(val2, exp2)));
    }

    r_sft = sub(8, sub(exp2, exp1));
    l_shr(tmp_cor, r_sft)
}

/// `calcLoBufferEnc_Fx`: the low-band energy (Q8, log scale) of every slot in
/// `start_pos..stop_pos` from the CLDFB energies `p_cldfb_pow`, written to
/// `lo_buffer[lo_buffer_at + slot]`.
fn calc_lo_buffer_enc(
    p_cldfb_pow: &[[i32; CLDFB_ROW]],
    scale: i16,
    start_pos: i16,
    stop_pos: i16,
    band_offset_bottom: i16,
    lo_buffer: &mut [i16],
    lo_buffer_at: usize,
) {
    for slot in start_pos..stop_pos {
        let mut tmp = l_deposit_l(0);

        // scaling nrg: scale - 1 (sum up nrg) + 1 (inv_bw = 0.5)
        for lb in 0..NB_TEC_LOW_BAND as usize {
            let li = TECLOWBANDTABLE[lb];
            let ui = sub(TECLOWBANDTABLE[lb + 1], 1);
            // the reference asserts ui - li == 1

            // sum up maximum of 2 nrg values, thus leave 1 bits headroom
            let nrg = l_add(
                l_shr(
                    p_cldfb_pow[slot as usize][(li + band_offset_bottom) as usize],
                    1,
                ),
                l_shr(
                    p_cldfb_pow[slot as usize][(ui + band_offset_bottom) as usize],
                    1,
                ),
            );

            // assemble log2(EPS)
            let mut nrg_log: i32 = -668_792_462; // -0.31143075889 Q31
            if nrg != 0 {
                // assemble log2 value and shift factor
                nrg_log = l_sub(
                    l_shr(basop_util_log2(nrg), 1),
                    l_shl(i32::from(scale), (WORD32_BITS - 1) - (LD_DATA_SCALE + 1)),
                );
            }
            tmp = l_add(tmp, nrg_log);
        }

        // 0.50171665944 = 10 * log10(2.0) / NbTecLowBand / 2.0
        lo_buffer[lo_buffer_at + slot as usize] = extract_h(l_shl(mpy_32_16_1(tmp, 16440), 1));
    }
}

/// `calcHiTempEnv_Fx`: the high-band energy (Q7, log scale) of every slot in
/// `start_pos..stop_pos` over the bands `low_subband..high_subband`, written to
/// `hi_temp_env[hi_temp_env_at + slot]`.
fn calc_hi_temp_env(
    p_cldfb_pow: &[[i32; CLDFB_ROW]],
    scale: i16,
    start_pos: i16,
    stop_pos: i16,
    low_subband: i16,
    high_subband: i16,
    hi_temp_env: &mut [i16],
    hi_temp_env_at: usize,
) {
    let s1: i16 = 3;
    let bw_high = sub(high_subband, low_subband);
    let norm_fac = get_norm_reciprocal_word16(bw_high);
    let scale = sub(scale, s1);

    for time_index in start_pos..stop_pos {
        let mut nrg = l_deposit_l(0);
        for k in low_subband..high_subband {
            nrg = l_add(nrg, l_shr(p_cldfb_pow[time_index as usize][k as usize], s1));
        }

        let s2 = norm_l(nrg);
        nrg = l_shl(nrg, s2);

        // assemble log2(EPS)
        let mut nrg_log: i32 = -668_792_462; // -0.31143075889 Q31
        if nrg != 0 {
            // assemble log2 value and shift factor
            nrg_log = l_shr(basop_util_log2(mpy_32_16_1(nrg, norm_fac)), 1);
            nrg_log = l_sub(
                nrg_log,
                l_shl(
                    i32::from(add(scale, s2)),
                    (WORD32_BITS - 1) - (LD_DATA_SCALE + 1),
                ),
            );
        }

        // 0.75257498916 = 10 * log10(2.0) / 4.0
        hi_temp_env[hi_temp_env_at + time_index as usize] =
            extract_h(l_shr(l_shl(mpy_32_16_1(nrg_log, 24660), 2), 1));
    }
}

/// `calcLoTempEnv_Fx`: smooth the low-band energy history `lo_buffer` with `TecSC_Fx` into the Q7
/// temporal envelope `lo_temp_env[..no_cols]`. `lo_buffer_at` is the offset of slot 0, at least
/// `TecSmoothingDeg` into the buffer.
fn calc_lo_temp_env(
    lo_buffer: &[i16],
    lo_buffer_at: usize,
    no_cols: i16,
    lo_temp_env: &mut [i16],
    adj_fac: i16,
) {
    // TecSC_Fx values are scaled by factor 2.0
    for slot in 0..no_cols as usize {
        let mut accu = l_mult0(TECSC_FX[0], lo_buffer[lo_buffer_at + slot]);
        for i in 1..(TEC_SMOOTHING_DEG + 1) as usize {
            accu = l_mac0(accu, TECSC_FX[i], lo_buffer[lo_buffer_at + slot - i]);
        }
        // adjFac is scaled by factor 0.5
        lo_temp_env[slot] = extract_h(mpy_32_16_1(accu, adj_fac));
    }
}

/// `calcLoTempEnv_ns_Fx`: the unsmoothed low-band temporal envelope (the energy halved).
fn calc_lo_temp_env_ns(
    lo_buffer: &[i16],
    lo_buffer_at: usize,
    no_cols: i16,
    lo_temp_env: &mut [i16],
) {
    for slot in 0..no_cols as usize {
        lo_temp_env[slot] = shr(lo_buffer[lo_buffer_at + slot], 1);
    }
}

/// `calcHiEnvLoBuff_Fix`: the high-band temporal envelope `hi_temp_env_orig` and the low-band
/// energy history `lo_buffer_fix` of `no_cols` slots of CLDFB energies `p_cldfb_pow_fix`
/// (exponent `p_cldfb_pow_fix_scale`), for the band table `p_freq_band_table[0..=n_sfb]`.
pub fn calc_hi_env_lo_buff(
    no_cols: i16,
    p_freq_band_table: &[i16],
    n_sfb: i16,
    p_cldfb_pow_fix: &[[i32; CLDFB_ROW]],
    lo_buffer_fix: &mut [i16],
    hi_temp_env_orig_fix: &mut [i16],
    p_cldfb_pow_fix_scale: i16,
) {
    let bw_lo = TECLOWBANDTABLE[NB_TEC_LOW_BAND as usize];
    let low_subband = p_freq_band_table[0];
    let high_subband = p_freq_band_table[n_sfb as usize];
    // the reference asserts bandOffsetBottom > 0 and noCols <= CLDFB_NO_COL_MAX
    let band_offset_bottom = sub(low_subband, bw_lo);

    // calc hiTempEnv
    calc_hi_temp_env(
        p_cldfb_pow_fix,
        sub(p_cldfb_pow_fix_scale, 30),
        0,
        no_cols,
        low_subband,
        high_subband,
        hi_temp_env_orig_fix,
        (EXT_DELAY_HI_TEMP_ENV + DELAY_TEMP_ENV_BUFF_TEC) as usize,
    );

    // calc loBuffer
    calc_lo_buffer_enc(
        p_cldfb_pow_fix,
        sub(p_cldfb_pow_fix_scale, 30),
        0,
        no_cols,
        band_offset_bottom,
        lo_buffer_fix,
        (MAX_TEC_SMOOTHING_DEG + DELAY_TEMP_ENV_BUFF_TEC) as usize,
    );
}

/// `calcLoEnvCheckCorrHiLo_Fix`: the low-band temporal envelopes `lo_temp_env_fix` /
/// `lo_temp_env_ns_fix` of the buffered energies, and the TEC decision `corr_flag` (0, 1 or 2)
/// from the correlation of the high-band envelope `hi_temp_env_orig_fix` with them; then the
/// buffers are shifted by `no_cols` for the next frame.
pub fn calc_lo_env_check_corr_hi_lo(
    no_cols: i16,
    p_freq_band_table: &[i16],
    lo_buffer_fix: &mut [i16],
    lo_temp_env_fix: &mut [i16],
    lo_temp_env_ns_fix: &mut [i16],
    hi_temp_env_orig_fix: &mut [i16],
    corr_flag: &mut i16,
) {
    const HI: usize = EXT_DELAY_HI_TEMP_ENV as usize;
    let mut hi_temp_env32_fix = [0i32; (CLDFB_NO_COL_MAX + DELAY_TEMP_ENV_BUFF_TEC) as usize];
    let mut lo_temp_env32_fix = [0i32; (CLDFB_NO_COL_MAX + DELAY_TEMP_ENV_BUFF_TEC) as usize];
    let mut lo_temp_env32_ns_fix = [0i32; (CLDFB_NO_COL_MAX + DELAY_TEMP_ENV_BUFF_TEC) as usize];
    let mut code: i16 = 0; // SET TENTATIVELY
    let _ = p_freq_band_table; // the reference derives bandOffsetBottom from it, only to assert on it

    for i in 0..(no_cols + DELAY_TEMP_ENV_BUFF_TEC) as usize {
        hi_temp_env32_fix[i] = l_deposit_l(hi_temp_env_orig_fix[HI + i]);
    }

    let mut hi_sum_fix = 0;
    let hi_var_fix = calc_var(&hi_temp_env32_fix, i32::from(no_cols), &mut hi_sum_fix);

    // calc loTempEnv
    calc_lo_temp_env(
        lo_buffer_fix,
        MAX_TEC_SMOOTHING_DEG as usize,
        no_cols,
        lo_temp_env_fix,
        26041, // 0.5 * ratioHiLoFac Q15
    );
    calc_lo_temp_env_ns(
        lo_buffer_fix,
        MAX_TEC_SMOOTHING_DEG as usize,
        no_cols,
        lo_temp_env_ns_fix,
    );

    for i in 0..no_cols as usize {
        lo_temp_env32_ns_fix[i] = l_deposit_l(lo_temp_env_ns_fix[i]);
    }
    let mut lo_sum_ns_fix = 0;
    let lo_var_ns_fix = calc_var(
        &lo_temp_env32_ns_fix,
        i32::from(no_cols),
        &mut lo_sum_ns_fix,
    );
    let diff_hi_lo_sum_fix = l_sub(lo_sum_ns_fix, hi_sum_fix);

    let eq4 = l_sub(l_shr(hi_var_fix, 7), 800);
    let eq5 = l_sub(l_shr(lo_var_ns_fix, 7), 720);
    let eq6 = l_sub(l_shr(diff_hi_lo_sum_fix, 7), 100);

    if eq4 > 0 && eq5 > 0 && eq6 < 0 {
        code = 1;
    }

    *corr_flag = 0;

    if code != 0 {
        // code == 1
        let mut max_hi_fix = hi_temp_env_orig_fix[HI];
        let mut max_lo_fix = lo_temp_env_ns_fix[0];
        let mut max_pos_hi: i16 = 0;
        let mut max_pos_lo: i16 = 0;

        for i in 1..no_cols as usize {
            if sub(max_hi_fix, hi_temp_env_orig_fix[HI + i]) < 0 {
                max_pos_hi = i as i16;
            }
            max_hi_fix = max_hi_fix.max(hi_temp_env_orig_fix[HI + i]);

            if sub(max_lo_fix, lo_temp_env_ns_fix[i]) < 0 {
                max_pos_lo = i as i16;
            }
            max_lo_fix = max_lo_fix.max(lo_temp_env_ns_fix[i]);
        }

        if sub(abs_s(sub(max_pos_hi, max_pos_lo)), 2) < 0 {
            *corr_flag = 2;
        }

        let mut feature_max_fix: i16 = 0;
        let mut pos_feature_max: i16 = 0;
        let len_window = EXT_DELAY_HI_TEMP_ENV + 1;
        // curr_pos walks up from hiTempEnv (= hiTempEnvOrig + EXT_DELAY_HI_TEMP_ENV) and is read
        // back up to len_window - 1 slots
        for i in 0..16usize {
            let curr_pos = HI + i;
            let mut max_local_fix = hi_temp_env_orig_fix[curr_pos];
            let mut min_local_fix = max_local_fix;
            for j in 1..len_window as usize {
                let value = hi_temp_env_orig_fix[curr_pos - j];
                if sub(max_local_fix, value) < 0 {
                    max_local_fix = value;
                }
                if sub(min_local_fix, value) > 0 {
                    min_local_fix = value;
                }
            }
            let feature_fix = sub(max_local_fix, min_local_fix);
            if sub(feature_max_fix, feature_fix) < 0 {
                pos_feature_max = i as i16;
            }
            feature_max_fix = feature_max_fix.max(feature_fix);
        }

        if *corr_flag > 0
            && (sub(feature_max_fix, shl(20, 7)) <= 0
                || sub(abs_s(sub(pos_feature_max, max_pos_hi)), 3) >= 0)
        {
            *corr_flag = 0;
        }
    } else {
        // code == 0: calc the variance of loTempEnv
        for i in 0..no_cols as usize {
            lo_temp_env32_fix[i] = l_deposit_l(lo_temp_env_fix[i]);
        }
        let mut lo_sum_fix = 0;
        let lo_var_fix = calc_var(&lo_temp_env32_fix, i32::from(no_cols), &mut lo_sum_fix);

        // calc correlation coefficient between loTempEnv and hiTempEnv
        let corr_coef_fix = calc_correlation_coefficient2(
            &hi_temp_env32_fix,
            &lo_temp_env32_fix,
            i32::from(no_cols),
            hi_var_fix,
            lo_var_fix,
            hi_sum_fix,
            lo_sum_fix,
        );

        let eq1 = l_sub(l_shl(corr_coef_fix, 8), 28819 /* thCorrCoef Q15 */);
        let eq2 = l_sub(
            l_shl(hi_var_fix, 0),
            mpy_32_16_1(lo_var_fix, 11957 /* thRatio Q15 */),
        );
        let eq3 = l_sub(
            l_shr(hi_var_fix, 2),
            mpy_32_16_1(lo_var_fix, 16620 /* thRatio2 Q13 */),
        );

        if eq1 >= 0 && eq2 > 0 /* ratio > thRatio */ && eq3 < 0 {
            *corr_flag = 1;
        }
    }

    for i in 0..(MAX_TEC_SMOOTHING_DEG + DELAY_TEMP_ENV_BUFF_TEC) as usize {
        lo_buffer_fix[i] = lo_buffer_fix[no_cols as usize + i];
    }
    for i in 0..(DELAY_TEMP_ENV_BUFF_TEC + EXT_DELAY_HI_TEMP_ENV) as usize {
        hi_temp_env_orig_fix[i] = hi_temp_env_orig_fix[no_cols as usize + i];
    }
}

/// `tecEnc_TBE_fx`: the TEC updates of the TBE encoder: the correlation flag is cleared for an
/// inactive frame or a voicing in the middle of the range (and always for a strongly voiced one).
pub fn tec_enc_tbe(corr_flag: &mut i16, voicing: &[i16], coder_type: i16) {
    // voice_sum = voicing[0] + voicing[1]
    let voice_sum = add(shr(voicing[0], 1), shr(voicing[1], 1));
    // voice_diff = |voicing[0] - voicing[1]|
    let mut voice_diff = sub(voicing[0], voicing[1]);
    if voice_diff < 0 {
        voice_diff = crate::itu::basic_ops::negate(voice_diff);
    }

    if sub(*corr_flag, 1) == 0
        && (sub(coder_type, INACTIVE) == 0
            || (sub(voice_sum, 11469) > 0
                && sub(voice_sum, 18022) < 0
                && sub(voice_diff, 6554) < 0))
    {
        *corr_flag = 0;
    }

    if sub(voice_sum, 19661) > 0 {
        *corr_flag = 0;
    }
}

/// `set_TEC_TFA_code_fx`: the TEC and TFA flags of the frame from the correlation flag: TEC is on
/// for flags 1 and 2, TFA additionally for flag 2, unless TFA was already on.
pub fn set_tec_tfa_code(corr_flag: i16, tec_flag: &mut i16, tfa_flag: &mut i16) {
    *tec_flag = 0;
    if *tfa_flag == 0 {
        if sub(corr_flag, 1) == 0 || sub(corr_flag, 2) == 0 {
            *tec_flag = 1;
        }
        if sub(corr_flag, 2) == 0 {
            *tfa_flag = 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_tec_enc_clears_everything_for_flag_zero_and_only_the_smoothing_part_otherwise() {
        let mut tec = TemporalEnvelopeCodingEncoderFx::zeroed();
        tec.lo_buffer.fill(7);
        tec.lo_temp_env.fill(7);
        tec.lo_temp_env_ns.fill(7);
        tec.hi_temp_env.fill(7);
        reset_tec_enc(&mut tec, 1);
        let smoothing = MAX_TEC_SMOOTHING_DEG as usize;
        assert!(tec.lo_buffer[..smoothing].iter().all(|&v| v == 0));
        assert!(tec.lo_buffer[smoothing..].iter().all(|&v| v == 7));
        assert!(tec
            .lo_temp_env
            .iter()
            .chain(&tec.hi_temp_env)
            .all(|&v| v == 7));
        reset_tec_enc(&mut tec, 0);
        assert!(tec
            .lo_buffer
            .iter()
            .chain(&tec.lo_temp_env)
            .chain(&tec.lo_temp_env_ns)
            .chain(&tec.hi_temp_env)
            .all(|&v| v == 0));
    }

    #[test]
    fn clears_gains_and_buffer_but_not_the_exponents() {
        let mut tec = TemporalEnvelopeCodingDecoderFx::zeroed();
        tec.p_gain_temp_m = [5; 16];
        tec.p_gain_temp_e = [-3; 16];
        tec.lo_buffer = [9; 22];
        tec.cldfb_exp = 4;
        tec.last_cldfb_exp = 2;
        reset_tec_dec(&mut tec);
        assert_eq!(tec.p_gain_temp_m, [0; 16]);
        assert_eq!(tec.p_gain_temp_e, [0; 16]);
        assert_eq!(tec.lo_buffer, [0; 22]);
        assert_eq!((tec.cldfb_exp, tec.last_cldfb_exp), (4, 2));
    }

    #[test]
    fn subframe_configuration_counts_from_the_offset() {
        assert_eq!(set_subfr_config(0, 20), (0, 16));
        assert_eq!(set_subfr_config(1, 40), (40, 15));
    }

    #[test]
    fn sum_of_equal_exponent_pairs_adds_the_mantissas() {
        let mut sum_m = 0;
        let sum_e = calc_sum(&[8192, 8192], &[1, 1], 2, &mut sum_m);
        // 2 * 8192 * 2^1 = 16384 * 2^2
        assert_eq!((i32::from(sum_m) << sum_e), 32768);
        // an empty sum is zero with exponent zero
        assert_eq!(calc_sum(&[], &[], 0, &mut sum_m), 0);
        assert_eq!(sum_m, 0);
    }

    #[test]
    fn unsmoothed_envelope_is_the_delayed_buffer_times_seven_tenths() {
        let mut lo_buffer = [0i16; 22];
        lo_buffer[5] = 10000;
        let mut env = [0i16; 16];
        calc_lo_temp_env_ns_tbe(&lo_buffer, 6, 2, &mut env);
        // slot 0 reads lo_buffer[6 - 1]; 22938 is 1.4 / 2 in Q15
        assert_eq!(env[0], mult_r(22938, 10000));
        assert_eq!(env[1], 0);
    }

    #[test]
    fn flat_silent_frame_keeps_its_exponent_under_flattening() {
        let mut synth = vec![0i16; 16 * 20];
        let exp = proc_tfa(&mut synth, 3, 0, 20);
        assert_eq!(exp, 3);
        assert!(synth.iter().all(|&sample| sample == 0));
    }

    #[test]
    fn tec_is_cleared_for_an_inactive_frame_and_for_strong_voicing() {
        let mut corr_flag = 1;
        tec_enc_tbe(&mut corr_flag, &[16000, 16000], 0); // INACTIVE
        assert_eq!(corr_flag, 0);

        let mut corr_flag = 2;
        tec_enc_tbe(&mut corr_flag, &[30000, 30000], 3);
        assert_eq!(corr_flag, 0);

        // a flag of 2 survives middle voicing
        let mut corr_flag = 2;
        tec_enc_tbe(&mut corr_flag, &[1000, 1000], 3);
        assert_eq!(corr_flag, 2);
    }

    #[test]
    fn the_tec_and_tfa_flags_follow_the_correlation_flag() {
        let (mut tec_flag, mut tfa_flag) = (9, 0);
        set_tec_tfa_code(2, &mut tec_flag, &mut tfa_flag);
        assert_eq!((tec_flag, tfa_flag), (1, 1));
        let (mut tec_flag, mut tfa_flag) = (9, 0);
        set_tec_tfa_code(1, &mut tec_flag, &mut tfa_flag);
        assert_eq!((tec_flag, tfa_flag), (1, 0));
        // TFA already on: TEC is off
        let (mut tec_flag, mut tfa_flag) = (9, 1);
        set_tec_tfa_code(2, &mut tec_flag, &mut tfa_flag);
        assert_eq!((tec_flag, tfa_flag), (0, 1));
    }

    #[test]
    fn the_variance_of_a_constant_of_16_values_is_zero_and_other_lengths_give_zero() {
        let constant = [1000i32; 16];
        let mut sum = 0;
        // a constant has no variance up to the rounding of the fixed point squares
        assert!(calc_var(&constant, 16, &mut sum).abs() < 64);
        assert_eq!(sum, 16_000);
        assert_eq!(calc_var(&constant, 8, &mut sum), 0);
        assert_eq!(calc_var(&constant, 0, &mut sum), 0);
        // a varying vector has a positive variance
        let mut varying = [0i32; 16];
        for (i, v) in varying.iter_mut().enumerate() {
            *v = (i as i32) * 1000;
        }
        assert!(calc_var(&varying, 16, &mut sum) > 0);
    }

    #[test]
    fn silence_gives_no_tec_and_shifts_the_buffers_by_one_frame() {
        let mut lo_buffer = [0i16; 31];
        let mut hi = [0i16; 27];
        for (i, v) in lo_buffer.iter_mut().enumerate() {
            *v = i as i16;
        }
        for (i, v) in hi.iter_mut().enumerate() {
            *v = 100 + i as i16;
        }
        let (mut lo_temp_env, mut lo_temp_env_ns) = ([0i16; 16], [0i16; 16]);
        let mut corr_flag = 5;
        calc_lo_env_check_corr_hi_lo(
            16,
            &[20, 40],
            &mut lo_buffer,
            &mut lo_temp_env,
            &mut lo_temp_env_ns,
            &mut hi,
            &mut corr_flag,
        );
        assert_eq!(corr_flag, 0);
        // the history moves up: the first entries now hold what was `no_cols` entries further
        assert_eq!(lo_buffer[0], 16);
        assert_eq!(hi[0], 100 + 16);
    }

    #[test]
    fn the_high_band_envelope_of_silence_is_the_floor_value() {
        let power = [[0i32; CLDFB_ROW]; 16];
        let mut hi = [0i16; 27];
        let mut lo = [0i16; 31];
        calc_hi_env_lo_buff(16, &[20, 40], 1, &power, &mut lo, &mut hi, 30);
        // both buffers are written from their delay offsets on, with the same value per slot
        assert!(hi[11..27].iter().all(|&v| v == hi[11]));
        assert!(lo[15..31].iter().all(|&v| v == lo[15]));
        assert!(hi[11] < 0 && lo[15] < 0);
    }
}
