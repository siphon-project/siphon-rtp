//! The TCX encoder's spectrum analysis and quantization helpers (TS 26.442
//! `lib_enc/tcx_utils_enc.c`; TS 26.445 §5.3.3): the power spectrum and its noise measure, the
//! low-frequency emphasis, the scalar quantizer and its rate loop, the gain quantizer, the
//! noise factor and the residual quantization.
//!
//! `ProcessIGF` of the same reference file is [`process_igf`].
//!
//! `Overflow` and `Carry`: nothing here reads them.

mod igf;
mod resq;

pub use igf::process_igf;
pub use resq::*;

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::N_MAX;
use crate::evs::cnst::{ACELP_24K40, ACELP_CORE, TCX_20_CORE};
use crate::evs::com::ari_hm::ContextHmConfig;
use crate::evs::com::basop_util::{
    basop_util_divide1616_scale, basop_util_inv_log2, basop_util_log2,
    basop_util_sqrt_inv_sqrt_mant_exp, comp_mant_exp16_unorm, divide3216, get_scale_factor32,
    idiv1616_u, inv16, normalize16, sqrt16,
};
use crate::evs::com::tcx_mdct::tcx_mdst;
use crate::evs::com::tcx_utils::get_inv_frame_len;
use crate::evs::enc::ac_context_mapping_enc::ac_context_mapping_encode2_estimate_no_mem_s17_lc;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, extract_l, l_abs, l_add, l_deposit_h, l_deposit_l, l_mult, l_shl,
    l_shr, l_sub, mult, mult_r, negate, norm_l, round_word, shl, shr, sub,
};
use crate::itu::stl2009::{l_mac0, l_msu0, l_mult0, mac_r};

/// `quantize`: the magnitude of `x` times `inv_gain`, shifted to 15Q16, plus `offset`, truncated
/// to 16 bits and given the sign of `x`.
fn quantize(x: i32, inv_gain: i16, shift: i16, offset: i32) -> i16 {
    let mut tmp32 = mpy_32_16_1(l_abs(x), inv_gain); // multiply
    tmp32 = l_shl(tmp32, shift); // convert to 15Q16
    tmp32 = l_add(tmp32, offset); // add offset
    let mut tmp16 = extract_h(tmp32); // truncate
    if x < 0 {
        tmp16 = negate(tmp16); // restore sign
    }
    tmp16
}

/// `ComputeSpectrumNoiseMeasure`: the noise-measure flags of the lines of `power_spec` (0:
/// tonal, 1: noise-like) for spectrum filling and quantization. Lines from `lowpass_line` up
/// are noise-like; with `reset_memory` the lines below start tonal. `power_spec` is `None` for
/// a frame without a power spectrum.
pub fn compute_spectrum_noise_measure(
    power_spec: Option<&[i32]>,
    l_frame: i16,
    start_line: i16,
    reset_memory: i8,
    noise_flags: &mut [i8],
    lowpass_line: i16,
) {
    let mut last_tone: i16 = 0;
    let mut tmp2: i32 = 0;

    if reset_memory != 0 {
        for flag in &mut noise_flags[..lowpass_line.max(0) as usize] {
            *flag = 0;
        }
    }

    for flag in &mut noise_flags[lowpass_line.max(0) as usize..l_frame.max(0) as usize] {
        *flag = 1;
    }

    let Some(power_spec) = power_spec else {
        return;
    };
    if sub(add(start_line, 6), l_frame) >= 0 {
        return;
    }

    // noise-measure flags for spectrum filling and quantization (0: tonal, 1: noise-like)
    let mut i = sub(start_line, 1);
    let at = |k: i16| power_spec[k as usize];

    let mut s = l_shr(at(i - 7), 4);
    for d in -6..=7 {
        s = l_add(s, l_shr(at(i + d), 4));
    }

    let tmp16 = sub(lowpass_line, 7);
    i = add(i, 1);
    while i < tmp16 {
        let iu = i as usize;
        let mut c = l_shr(at(i - 1), 4);
        c = l_add(c, l_shr(at(i), 4));
        c = l_add(c, l_shr(at(i + 1), 4));

        s = l_sub(s, l_shr(at(i - 8), 4));
        s = l_add(s, l_shr(at(i + 7), 4));

        let tmp1 = l_shr(c, 2);
        if noise_flags[iu] == 0 {
            c = l_shl(c, 1);
        }
        if noise_flags[iu] == 0 {
            tmp2 = l_sub(c, tmp1); // 1.75 * c
        }
        if noise_flags[iu] != 0 {
            tmp2 = l_add(c, tmp1); // 1.25 * c
        }

        tmp2 = l_sub(s, tmp2);
        if tmp2 >= 0 {
            noise_flags[iu] = 1;
        }
        if tmp2 < 0 {
            noise_flags[iu] = 0;
        }
        if tmp2 < 0 {
            last_tone = i;
        }
        i += 1;
    }

    // lower L_frame*startRatio lines are tonal (0), upper 7 lines are processed separately
    let tmp16 = sub(lowpass_line, 1);
    while i < tmp16 {
        let iu = i as usize;
        let mut c = l_shr(at(i - 1), 4);
        c = l_add(c, l_shr(at(i), 4));
        c = l_add(c, l_shr(at(i + 1), 4));

        let tmp1 = l_shr(c, 2);
        if noise_flags[iu] == 0 {
            c = l_shl(c, 1);
        }
        if noise_flags[iu] == 0 {
            tmp2 = l_sub(c, tmp1); // 1.75 * c
        }
        if noise_flags[iu] != 0 {
            tmp2 = l_add(c, tmp1); // 1.25 * c
        }

        // running sum can't be updated any more, just use the latest one
        tmp2 = l_sub(s, tmp2);
        if tmp2 >= 0 {
            noise_flags[iu] = 1;
        }
        if tmp2 < 0 {
            noise_flags[iu] = 0;
            // lastTone = i; (disabled in the reference)
        }
        i += 1;
    }
    noise_flags[i as usize] = 1; // uppermost line is defined as noise-like (1)

    if last_tone > 0 {
        // spread uppermost tonal line one line upward
        noise_flags[last_tone as usize + 1] = 0;
    }
}

/// `detectLowpassFac`: update the measured bandwidth ratio `lp_fac` (Q15) from the highest
/// line of `power_spec` above the threshold, searched down from `lowpass_line`.
pub fn detect_lowpass_fac(
    power_spec: &[i32],
    power_spec_e: i16,
    l_frame: i16,
    rect_win: i8,
    lp_fac: &mut i16,
    lowpass_line: i16,
) {
    let mut threshold: i32 = 256; // 0.1f * 2*NORM_MDCT_FACTOR Q3
                                  // Saturation is allowed: the threshold is compared to powerSpec[i] below.
    threshold = l_shl(threshold, sub(28, power_spec_e));

    if rect_win != 0 {
        // compensate for bad side-lobe attenuation with asymmetric windows
        threshold = l_shl(threshold, 1);
    }

    let tmp = shr(lowpass_line, 1);
    let mut i = sub(lowpass_line, 1);
    while i >= tmp {
        if l_sub(power_spec[i as usize], threshold) > 0 {
            break;
        }
        i -= 1;
    }

    let tmp = get_inv_frame_len(l_frame);

    let tmp = mult_r(
        22938, // 0.7f Q15
        round_word(l_shl(l_mult0(add(i, 1), tmp), 9)),
    );
    *lp_fac = add(tmp, mult_r(9830 /* 0.3f Q15 */, *lp_fac));
}

/// `attenuateNbSpectrum`: attenuate the upper end of a narrow-band spectrum (the last
/// `l_frame / 20` lines) by a growing factor, to simulate the ACELP behaviour.
pub fn attenuate_nb_spectrum(l_frame: i16, spectrum: &mut [i32]) {
    let length = idiv1616_u(l_frame, 20);

    let mut att: i16 = 21627; // 0.66f Q15
    if sub(length, 8) == 0 {
        att = 19661; // 0.6f Q15
    }

    let start = sub(l_frame, length) as usize;
    for value in &mut spectrum[start..start + length.max(0) as usize] {
        *value = mpy_32_16_1(*value, att);
        att = mult_r(att, att);
    }
}

/// `AnalyzePowerSpectrum`: the power spectrum `MDCT² + MDST²` of the frame (into `power_spec`,
/// exponent `power_spec_e`), its noise-measure flags (into `st.mem_quant_zeros`) and the
/// low-pass detection (`st.measured_bw_ratio`).
pub fn analyze_power_spectrum(
    st: &mut EncoderState,
    l_frame: i16,
    l_frame_tcx: i16,
    left_overlap: i16,
    right_overlap: i16,
    mdct_spectrum: &[i32],
    mdct_spectrum_e: i16,
    signal: &[i16],
    power_spec: &mut [i32],
    power_spec_e: &mut i16,
) {
    let mut lowpass_line = l_frame_tcx;

    *power_spec_e = 16;
    tcx_mdst(
        signal,
        power_spec,
        power_spec_e,
        left_overlap,
        sub(l_frame_tcx, shr(add(left_overlap, right_overlap), 1)),
        right_overlap,
    );

    let i_start = 0usize;
    let i_end = l_frame_tcx as usize;

    if st.narrow_band != 0 {
        attenuate_nb_spectrum(l_frame_tcx, power_spec);
    }

    // get shift to common exponent
    let mut s1: i16 = 0;
    let mut s2: i16 = 0;
    let mut tmp = sub(mdct_spectrum_e, *power_spec_e);
    if tmp > 0 {
        s2 = negate(tmp);
    }
    if tmp < 0 {
        s1 = tmp;
    }

    // get headroom
    tmp = sub(get_scale_factor32(mdct_spectrum, l_frame_tcx), s1);
    tmp = tmp.min(sub(get_scale_factor32(power_spec, l_frame_tcx), s2));
    s1 = add(s1, tmp);
    s2 = add(s2, tmp);

    // power spectrum: MDCT^2 + MDST^2
    for i in i_start..i_end {
        let t = round_word(l_shl(mdct_spectrum[i], s1));
        let mut tmp32 = l_mult0(t, t);

        let t = round_word(l_shl(power_spec[i], s2));
        tmp32 = l_mac0(tmp32, t, t);

        power_spec[i] = tmp32;
    }

    *power_spec_e = add(shl(sub(mdct_spectrum_e, s1), 1), 1);

    let mut tmp8: i8 = 0;
    if l_msu0(
        l_mult0(st.l_frame, extract_l(st.last_sr_core)),
        st.l_frame_past,
        extract_l(st.sr_core),
    ) != 0
        || sub(st.last_core, TCX_20_CORE) != 0
    {
        tmp8 = 1;
    }

    compute_spectrum_noise_measure(
        Some(power_spec),
        l_frame_tcx,
        divide3216(
            crate::itu::basic_ops::l_mult(st.nm_start_line, l_frame),
            st.l_frame,
        ),
        tmp8,
        &mut st.mem_quant_zeros,
        lowpass_line,
    );

    if st.total_brate <= i32::from(ACELP_24K40) {
        lowpass_line = shl(mult(st.tcx_cfg.bandwidth, l_frame), 1);

        detect_lowpass_fac(
            power_spec,
            *power_spec_e,
            l_frame,
            i8::from(sub(st.last_core, ACELP_CORE) == 0),
            &mut st.measured_bw_ratio,
            lowpass_line,
        );
    } else {
        st.measured_bw_ratio = 0x4000;
    }
}

/// One of `AdaptLowFreqEmph`'s two passes that find the first magnitude maximum of the lower
/// quarter above the 3.625 threshold (`0x3A000`, 15Q16) and move its line up by two steps:
/// returns the line, or -1 when there is none.
fn adapt_low_freq_emph_find_maximum(
    x: &[i32],
    xq: &mut [i16],
    lg_4: i16,
    inv_gain: i16,
    shift: i16,
) -> i16 {
    for i in 0..lg_4.max(0) as usize {
        let mut tmp32 = mpy_32_16_1(l_abs(x[i]), inv_gain); // multiply
        tmp32 = l_shl(tmp32, shift); // convert to 15Q16

        if sub(abs_s(xq[i]), 2) >= 0 && tmp32 >= 0x3A000 {
            // 0x3A000 -> 3.625 (15Q16)
            let mut tmp16 = 0;
            if xq[i] > 0 {
                tmp16 = 2;
            }
            if xq[i] < 0 {
                tmp16 = -2;
            }
            // The reference asserts tmp16 != 0.
            xq[i] = add(xq[i], tmp16);
            return i as i16;
        }
    }
    -1
}

/// `AdaptLowFreqEmph`: compress the amplitude range of the lowest lines of the quantized
/// spectrum `xq` (the lines up to the first large maximum of the lower quarter of `lg` lines
/// get two quantization steps added back), or, with `tcx_lpc_shaped_ari`, apply the
/// `PsychAdaptLowFreqEmph` boost to `x`. `xq` is unused (`None`) in the second case.
pub fn adapt_low_freq_emph(
    x: &mut [i32],
    x_e: i16,
    xq: Option<&mut [i16]>,
    inv_gain: i16,
    inv_gain_e: i16,
    tcx_lpc_shaped_ari: i16,
    lpc_gains: Option<&[i16]>,
    lpc_gains_e: Option<&[i16]>,
    lg: i16,
) {
    if tcx_lpc_shaped_ari != 0 {
        if let (Some(lpc_gains), Some(lpc_gains_e)) = (lpc_gains, lpc_gains_e) {
            psych_adapt_low_freq_emph(x, lpc_gains, lpc_gains_e);
        }
        return;
    }
    let Some(xq) = xq else {
        return;
    };
    let lg_4 = shr(lg, 2);
    let mut inv_gain_e = inv_gain_e;

    // 1. find first magnitude maximum in lower quarter of spectrum
    inv_gain_e = add(inv_gain_e, 1);
    let mut i_max =
        adapt_low_freq_emph_find_maximum(x, xq, lg_4, inv_gain, sub(add(x_e, inv_gain_e), 15));

    let mut s = sub(add(x_e, inv_gain_e), 15);

    // 2. compress value range of all xq up to i_max: add two steps
    for i in 0..i_max.max(0) as usize {
        xq[i] = quantize(x[i], inv_gain, s, 0x6000);
    }

    // 3. find first mag. maximum below i_max which is half as high
    let i_max_old = i_max;

    if i_max_old >= 0 {
        inv_gain_e = add(inv_gain_e, 1);
        // reset first maximum, update inverse gain
        i_max =
            adapt_low_freq_emph_find_maximum(x, xq, lg_4, inv_gain, sub(add(x_e, inv_gain_e), 15));
    }

    s = sub(add(x_e, inv_gain_e), 15);

    // 4. re-compress and quantize all xq up to half-height i_max+1
    for i in 0..i_max.max(0) as usize {
        xq[i] = quantize(x[i], inv_gain, s, 0x6000);
    }

    // 5. always compress 2 lines; lines could be at index 0 and 1!
    if i_max_old >= 0 {
        inv_gain_e = sub(inv_gain_e, 1); // reset inverse gain
        if sub(i_max, i_max_old) < 0 {
            i_max = i_max_old;
        }
    }

    for i in (add(i_max, 1) as usize..).take(2) {
        let mut tmp32 = mpy_32_16_1(l_abs(x[i]), inv_gain); // multiply
        tmp32 = l_shl(tmp32, sub(add(x_e, inv_gain_e), 15)); // convert to 15Q16
        if l_sub(tmp32, 0x3A000) >= 0 {
            let mut tmp16 = 0;
            if xq[i] > 0 {
                tmp16 = 2;
            }
            if xq[i] < 0 {
                tmp16 = -2;
            }
            // The reference asserts tmp16 != 0.
            xq[i] = add(xq[i], tmp16);
        } else {
            xq[i] = quantize(x[i], inv_gain, sub(add(x_e, inv_gain_e), 15), 0x6000);
        }
    }
}

/// `PsychAdaptLowFreqEmph`: boost the lowest 32 lines gradually, by up to `(min / max)^(1/4)`
/// at DC, `min` and `max` being the extremes of the LPC gains of the lowest bins.
pub fn psych_adapt_low_freq_emph(x: &mut [i32], lpc_gains: &[i16], lpc_gains_e: &[i16]) {
    // The reference asserts lpcGains[0] >= 0x4000.
    let mut max = lpc_gains[0];
    let mut max_e = lpc_gains_e[0];
    let mut min = lpc_gains[0];
    let mut min_e = lpc_gains_e[0];

    // find minimum (min) and maximum (max) of LPC gains in low frequencies
    for i in 1..9 {
        if comp_mant_exp16_unorm(lpc_gains[i], lpc_gains_e[i], min, min_e) < 0 {
            min = lpc_gains[i];
            min_e = lpc_gains_e[i];
        }

        if comp_mant_exp16_unorm(lpc_gains[i], lpc_gains_e[i], max, max_e) > 0 {
            max = lpc_gains[i];
            max_e = lpc_gains_e[i];
        }
    }

    min_e = add(min_e, 5); // min *= 32.0f;

    if comp_mant_exp16_unorm(max, max_e, min, min_e) < 0 && max > 0 {
        // fac = tmp = (float)pow(min / max, 0.0078125f);
        let mut tmp_e = max_e;
        let mut tmp = inv16(max, &mut tmp_e);
        let mut l_tmp = l_shl(l_mult(tmp, min), sub(add(tmp_e, min_e), 6)); // Q25
        l_tmp = l_add(basop_util_log2(l_tmp), 6 << 25); // Q25
        l_tmp = l_shr(l_tmp, 7); // 0.0078125f = 1.f/(1<<7)
        l_tmp = basop_util_inv_log2(l_sub(l_tmp, 1 << 25)); // Q30
        tmp = round_word(l_tmp); // Q14
        let mut fac = shr(tmp, 1); // Q13

        // gradual boosting of lowest 32 bins; DC is boosted by (min/max)^1/4
        for i in (0..32).rev() {
            x[i] = l_shl(mpy_32_16_1(x[i], fac), 2);
            fac = shl(mult_r(fac, tmp), 1);
        }
    }
}

/// `SQ_gain`: the scalar quantizer gain (mantissa; the exponent in `gain_e`) that spends about
/// `nbits_sq` bits on the `lg` lines of `x`, found by a bisection over the quadruple log
/// energies.
pub fn sq_gain(x: &[i32], x_e: i16, nbits_sq: i16, lg: i16, gain_e: &mut i16) -> i16 {
    let lg_4 = shr(lg, 2);
    let mut en = [0i32; N_MAX as usize / 4];

    // energy of quadruples with 9dB offset
    for i in 0..lg_4.max(0) as usize {
        let q = &x[4 * i..4 * i + 4];
        // normalization
        let mut s: i16 = 15;
        for &value in q {
            let tmp16 = norm_l(value);
            if value != 0 {
                s = s.min(tmp16);
            }
        }

        s = sub(s, 2); // 2 bits headroom

        // calc quadruple energy
        let mut ener = l_deposit_l(1);
        for &value in q {
            let tmp16 = extract_h(l_shl(value, s));
            ener = crate::itu::basic_ops::l_mac(ener, tmp16, tmp16);
        }

        s = shl(sub(x_e, s), 1);

        // log
        let tmp32 = l_add(basop_util_log2(ener), l_shl(l_deposit_l(s), 25)); // log2, 6Q25
        en[i] = l_shr(tmp32, 9); // 15Q16
    }

    // SQ scale: 4 bits / 6 dB per quadruple
    let target = l_mult(0x3FC8, sub(nbits_sq, shr(lg, 4))); // 0x3FC8 -> 0.15*log2(10)
    let mut fac = l_add(0x2A854B, 0); // -> 12.8f*log2(10);
    let mut offset = l_add(fac, 0);

    // find offset (0 to 128 dB with step of 0.125dB)
    for _ in 0..10 {
        fac = l_shr(fac, 1);
        offset = l_sub(offset, fac);
        let mut ener = l_deposit_l(0);

        for &level in &en[..lg_4.max(0) as usize] {
            let tmp32 = l_sub(level, offset);

            // avoid SV with 1 bin of amp < 0.5f
            if l_sub(tmp32, 0xFF20) > 0 {
                // 0xFF20 -> 0.3*log2(10);
                ener = l_add(ener, tmp32);
            }

            // if ener is above target -> break and increase offset
            if l_sub(ener, target) > 0 {
                offset = l_add(offset, fac);
                break;
            }
        }
    }

    offset = l_add(l_shr(offset, 1), 0x17EB0); // 0x17EB0 -> 0.45*log2(10)

    *gain_e = add(extract_h(offset), 1);
    offset = l_sub(offset & 0xFFFF, 0x10000);

    // return gain
    extract_h(basop_util_inv_log2(l_shl(offset, 9)))
}

/// `tcx_scalar_quantization`: quantize the `l_frame` lines of `x` with the gain `gain`
/// (exponent `gain_e`) and the rounding offset `offset` (dead zone) into `xq`. The lines the
/// noise measure flags in `mem_quant_zeros` and that fall below the threshold at the top of
/// the spectrum are zeroed without being quantized (`xq` is left as the caller had it there).
/// Unless `alfe_flag`, the low-frequency emphasis then adapts the lowest lines.
pub fn tcx_scalar_quantization(
    x: &mut [i32],
    x_e: i16,
    xq: &mut [i16],
    l_frame: i16,
    gain: i16,
    gain_e: i16,
    offset: i16,
    mem_quant_zeros: &[i8],
    alfe_flag: i16,
) {
    // common exponent for x and gain for comparison
    let mut tmp16 = sub(gain_e, x_e);
    let tmp32 = l_shl(l_deposit_h(gain), (-31i16).max(tmp16.min(0)));
    tmp16 = negate(tmp16.max(0));

    let mut i = sub(l_frame, 1);
    // The reference reads memQuantZeros[-1] when every line qualifies; stop at the first line.
    while i >= 0
        && mem_quant_zeros[i as usize] != 0
        && l_sub(l_abs(l_shl(x[i as usize], tmp16)), tmp32) < 0
    {
        xq[i as usize] = 0;
        i = sub(i, 1);
    }

    // invert gain
    let mut gain_e = gain_e;
    let mut gain = inv16(gain, &mut gain_e);

    let mut s = sub(add(x_e, gain_e), 15);

    // It should almost never happen and if so the quantization will be discarded later on
    // (saturation of gain Quantizer).
    if sub(s, 31) > 0 {
        // Limit the inverse gain to maximal possible value=sqrtL_spec/NORM_MDCT_FACTOR)
        gain = 22435; // sqrt(1200/NORM_MDCT_FACTOR) in 2Q13
        gain_e = 2;

        s = sub(add(x_e, gain_e), 15);
    }

    // substract 0x8000 to affect the mac_r in the following loop so it acts like extract_h. the
    // 0x4000 will be multiplied by 2 by the mac_r to get to 0x8000 and disable the round.
    let offset = sub(offset, 0x4000);

    while i >= 0 {
        let iu = i as usize;
        let mut offs32 = mpy_32_16_1(l_abs(x[iu]), gain); // multiply
        offs32 = l_shl(offs32, s); // convert to 15Q16
        let mut tmp16 = mac_r(offs32, offset, 1); // add offset and truncate
        if x[iu] < 0 {
            tmp16 = negate(tmp16); // restore sign
        }

        xq[iu] = tmp16;
        i -= 1;
    }

    if alfe_flag == 0 {
        adapt_low_freq_emph(x, x_e, Some(xq), gain, gain_e, 0, None, None, l_frame);
    }
}

/// `tcx_scalar_quantization_rateloop`: refine the quantizer gain `gain` / `gain_e` over up to
/// four iterations of quantize-and-estimate, towards the bit budget `target`. Returns the
/// estimated bits; `n_encoded`, `stop` and `lastnz_out` are updated.
pub fn tcx_scalar_quantization_rateloop(
    x: &mut [i32],
    x_e: i16,
    xq: &mut [i16],
    l_frame: i16,
    gain: &mut i16,
    gain_e: &mut i16,
    offset: i16,
    mem_quant_zeros: &[i8],
    lastnz_out: &mut i16,
    target: i16,
    n_encoded: &mut i16,
    stop: &mut i16,
    sq_bits_in_no_stop: i16,
    sq_bits_in: i16,
    tcx_rate_loop_opt: i16,
    tcxonly: i8,
    mut hm_cfg: Option<&mut ContextHmConfig<'_>>,
) -> i16 {
    const ITER_MAX: i16 = 4;
    const K_DAMPEN: i16 = 10;
    const K_MARGIN: i16 = 0x7AE1; // 0.96
    const K_MARGIN_INV: i16 = 0x42AB; // 1/0.96 (1Q14)

    // Init
    let mut sq_gain = *gain;
    let mut sq_gain_e = *gain_e;
    let mut stop_flag = *stop;
    let mut ub_found = false;
    let mut lb_found = false;
    let mut shift: i16 = 0x41DE; // 10^(1/80), 1Q14
    let mut shift_inv: i16 = 0x78D7; // 10^(-1/40)
    let (mut lb, mut lb_e) = (0i16, 0i16);
    let (mut ub, mut ub_e) = (0i16, 0i16);
    let (mut w_lb, mut w_ub) = (0i16, 0i16);
    let mut lastnz = *lastnz_out;
    let mut old_stop_flag = stop_flag;
    let mut old_n_encoded = *n_encoded;
    let mut old_sq_bits = sq_bits_in_no_stop;

    let mut sq_bits = sq_bits_in;

    let mod_adjust0 = extract_l(l_shr(
        0x10000i32.max(l_sub(0x24CCD, l_mult(0x0052, target))),
        3,
    )); // 2Q13
    let mod_adjust1 = div_s(0x2000, mod_adjust0); // 0Q15

    let mut inv_target_e: i16 = 15;
    let inv_target = inv16(target, &mut inv_target_e);

    let fac1 = shl(mult(mult(K_MARGIN_INV, mod_adjust0), inv_target), 1); // 2Q13
    let fac2 = mult(mult(K_MARGIN, mod_adjust1), inv_target);

    // Loop
    for _ in 0..ITER_MAX {
        if sub(tcx_rate_loop_opt, 2) == 0 {
            // Ajust sqGain
            if stop_flag != 0 {
                lb_found = true;
                lb = sq_gain;
                lb_e = sq_gain_e;
                w_lb = add(sub(stop_flag, target), K_DAMPEN);

                if ub_found {
                    rate_loop_interpolate(
                        lb,
                        lb_e,
                        ub,
                        ub_e,
                        w_lb,
                        w_ub,
                        &mut sq_gain,
                        &mut sq_gain_e,
                    );
                } else {
                    let tmp = round_word(l_shl(l_mult(stop_flag, fac1), add(inv_target_e, 15)));
                    sq_gain = mult(sq_gain, sub(tmp, sub(mod_adjust0, 0x2000)));
                    sq_gain = normalize16(sq_gain, &mut sq_gain_e);
                    sq_gain_e = add(sq_gain_e, 2);
                }
            } else {
                ub_found = true;
                ub = sq_gain;
                ub_e = sq_gain_e;
                w_ub = add(sub(target, sq_bits), K_DAMPEN);

                if lb_found {
                    rate_loop_interpolate(
                        lb,
                        lb_e,
                        ub,
                        ub_e,
                        w_lb,
                        w_ub,
                        &mut sq_gain,
                        &mut sq_gain_e,
                    );
                } else {
                    let tmp = round_word(l_shl(l_mult(sq_bits, fac2), add(inv_target_e, 15)));
                    sq_gain = mult(sq_gain, sub(tmp, add(mod_adjust1, -0x8000i32 as i16)));
                    sq_gain = normalize16(sq_gain, &mut sq_gain_e);
                }
            }
        } else {
            // tcxRateLoopOpt != 2

            // Ajust sqGain
            if stop_flag != 0 {
                lb_found = true;
                lb = sq_gain;
                lb_e = sq_gain_e;

                if ub_found {
                    sq_gain = mult(lb, ub);
                    sq_gain_e = add(lb_e, ub_e);
                    sq_gain = sqrt16(sq_gain, &mut sq_gain_e);
                } else {
                    shift = shl(mult(shift, shift), 1);
                    shift_inv = mult(shift_inv, shift_inv);

                    sq_gain = mult(sq_gain, shift);
                    sq_gain = normalize16(sq_gain, &mut sq_gain_e);
                    sq_gain_e = add(sq_gain_e, 1);
                }
            } else {
                ub_found = true;
                ub = sq_gain;
                ub_e = sq_gain_e;

                if lb_found {
                    sq_gain = mult(lb, ub);
                    sq_gain_e = add(lb_e, ub_e);
                    sq_gain = sqrt16(sq_gain, &mut sq_gain_e);
                } else {
                    sq_gain = mult(sq_gain, shift_inv);
                    sq_gain = normalize16(sq_gain, &mut sq_gain_e);

                    shift = shl(mult(shift, shift), 1);
                    shift_inv = mult(shift_inv, shift_inv);
                }
            }
        }

        // Quantize spectrum
        tcx_scalar_quantization(
            x,
            x_e,
            xq,
            l_frame,
            sq_gain,
            sq_gain_e,
            offset,
            mem_quant_zeros,
            i16::from(tcxonly),
        );

        // Estimate bitrate
        stop_flag = 1;
        if tcx_rate_loop_opt > 0 {
            stop_flag = 0;
        }

        sq_bits = ac_context_mapping_encode2_estimate_no_mem_s17_lc(
            xq,
            l_frame,
            Some(&mut lastnz),
            n_encoded,
            target,
            &mut stop_flag,
            hm_cfg.as_deref_mut(),
        );

        if tcx_rate_loop_opt > 0
            && ((sub(*n_encoded, old_n_encoded) >= 0 && sub(stop_flag, old_stop_flag) >= 0)
                || (sub(*n_encoded, old_n_encoded) > 0 && (stop_flag == 0 && old_stop_flag > 0))
                || (stop_flag == 0 && old_stop_flag == 0))
        {
            *gain = sq_gain;
            *gain_e = sq_gain_e;
            old_n_encoded = *n_encoded;
            old_stop_flag = stop_flag;
            old_sq_bits = sq_bits;
            *lastnz_out = lastnz;
        }
    }

    if tcx_rate_loop_opt > 0 {
        // Quantize spectrum
        tcx_scalar_quantization(
            x,
            x_e,
            xq,
            l_frame,
            *gain,
            *gain_e,
            offset,
            mem_quant_zeros,
            i16::from(tcxonly),
        );

        // Output
        *n_encoded = old_n_encoded;
        sq_bits = old_sq_bits;
        *stop = old_stop_flag;
    } else {
        // Output
        *gain = sq_gain;
        *gain_e = sq_gain_e;
        *stop = stop_flag;
        *lastnz_out = lastnz;
    }

    sq_bits
}

/// The weighted mean of the bracketing gains `lb` and `ub` (the rate loop's interpolation,
/// weights `w_lb` for the lower and `w_ub` for the upper bound).
fn rate_loop_interpolate(
    lb: i16,
    lb_e: i16,
    ub: i16,
    ub_e: i16,
    w_lb: i16,
    w_ub: i16,
    sq_gain: &mut i16,
    sq_gain_e: &mut i16,
) {
    // common exponent for addition
    *sq_gain_e = lb_e.max(ub_e);

    // multiply and add
    let mut tmp32 = l_shr(l_mult(lb, w_ub), sub(*sq_gain_e, lb_e));
    tmp32 = l_add(tmp32, l_shr(l_mult(ub, w_lb), sub(*sq_gain_e, ub_e)));

    // convert to normalized 16 bit
    let tmp = norm_l(tmp32);
    *sq_gain = round_word(l_shl(tmp32, tmp));
    *sq_gain_e = sub(*sq_gain_e, tmp);

    // divide
    let mut tmp = 0;
    *sq_gain = basop_util_divide1616_scale(*sq_gain, add(w_ub, w_lb), &mut tmp);
    *sq_gain_e = add(*sq_gain_e, tmp);
}

/// `QuantizeGain`: quantize the TCX gain `*p_gain` / `*p_gain_e` for an `n`-line spectrum with
/// a step of 0.714 dB (7 bits, into `*p_quantized_gain`) and leave the dequantized gain in
/// `*p_gain` / `*p_gain_e`.
pub fn quantize_gain(n: i16, p_gain: &mut i16, p_gain_e: &mut i16, p_quantized_gain: &mut i16) {
    let mut ener = mult_r(shl(n, 5), 26214 /* 128.f/NORM_MDCT_FACTOR Q15 */);
    let mut ener_e: i16 = 15 - 5 - 7;
    if n >= 1024 {
        // reduce precision for avoiding overflow
        ener = mult_r(shl(n, 4), 26214 /* 128.f/NORM_MDCT_FACTOR Q15 */);
        ener_e = 15 - 4 - 7;
    }
    let (mut sqrt_m, mut sqrt_e, mut ener_inv, mut ener_inv_e) = (0i16, 0i16, 0i16, 0i16);
    basop_util_sqrt_inv_sqrt_mant_exp(
        ener,
        ener_e,
        &mut sqrt_m,
        &mut sqrt_e,
        &mut ener_inv,
        &mut ener_inv_e,
    );
    let ener = sqrt_m;
    let ener_e = sqrt_e;

    let gain = mult(*p_gain, ener);
    let gain_e = (*p_gain_e).wrapping_add(ener_e);

    // The reference asserts gain > 0.

    // quantize gain with step of 0.714 dB
    let mut quantized_gain = add(
        round_word(basop_util_log2(l_deposit_h(gain))),
        shl(gain_e, 9),
    ); // 6Q9
    quantized_gain = mult(quantized_gain, 0x436E); // 10Q5;  0x436E -> 28/log2(10) (4Q11)
    quantized_gain = shr(add(quantized_gain, 0x10), 5); // round

    quantized_gain = quantized_gain.clamp(0, 127);

    *p_quantized_gain = quantized_gain;

    let tmp32 = l_shl(l_mult0(quantized_gain, 0x797D), 7); // 6Q25; 0x797D -> log2(10)/28 (Q18)
    let gain_e = add(extract_l(l_shr(tmp32, 25)), 1); // get exponent
    let gain = round_word(basop_util_inv_log2(tmp32 | 0xFE00_0000u32 as i32));

    *p_gain = mult(gain, ener_inv);
    *p_gain_e = add(gain_e, ener_inv_e);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn narrow_band_attenuation_fades_the_last_twentieth_of_the_spectrum() {
        let mut spectrum = [1 << 20; 200];
        attenuate_nb_spectrum(200, &mut spectrum);
        // length = 200 / 20 = 10 lines from the top: 0.66, 0.66^2, ...
        assert_eq!(spectrum[189], 1 << 20);
        assert!(spectrum[190] < 1 << 20);
        assert!(spectrum[199] < spectrum[190]);
    }

    #[test]
    fn a_silent_spectrum_has_no_noise_flags_below_the_low_pass_line() {
        let mut flags = [1i8; 64];
        compute_spectrum_noise_measure(None, 64, 8, 1, &mut flags, 48);
        assert!(flags[..48].iter().all(|&flag| flag == 0));
        assert!(flags[48..].iter().all(|&flag| flag == 1));
    }

    #[test]
    fn the_quantized_gain_is_clamped_to_seven_bits() {
        let (mut gain, mut gain_e, mut quantized) = (0x7fff, 20, 0);
        quantize_gain(256, &mut gain, &mut gain_e, &mut quantized);
        assert_eq!(quantized, 127);
        let (mut gain, mut gain_e, mut quantized) = (0x4000, -20, 99);
        quantize_gain(256, &mut gain, &mut gain_e, &mut quantized);
        assert_eq!(quantized, 0);
    }

    #[test]
    fn quantize_rounds_the_magnitude_and_keeps_the_sign() {
        // |x| * invGain << shift + offset, truncated: 4 * 0.5 = 2.0 in 15Q16 -> 2
        assert_eq!(quantize(4 << 16, 0x4000, 0, 0x8000 - 1), 2);
        assert_eq!(quantize(-(4 << 16), 0x4000, 0, 0x8000 - 1), -2);
    }
}
