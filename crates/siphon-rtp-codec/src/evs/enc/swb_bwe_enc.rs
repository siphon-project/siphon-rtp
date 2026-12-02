//! TS 26.442 `lib_enc/swb_bwe_enc_fx.c`: the WB bandwidth extension encoder (`wb_bwe_enc_fx` and
//! what it calls) and, in `swb`, the SWB / FB BWE encoder (`swb_bwe_enc_fx`). `hq_generic` holds the HQ generic
//! side of the file (`hq_generic_encoding_fx`), working on the 32-bit spectrum of the HQ core.

mod hq_generic;
mod swb;

pub use hq_generic::*;
pub use swb::*;

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{
    ACELP_8K85, ACELP_CORE, ALDO_WINDOW, FB_BWE, HARMONIC, HQ_GENERIC_END_FREQ,
    HQ_GENERIC_FOFFSET_24K4, HQ_GENERIC_FOFFSET_32K, HQ_GENERIC_HIGH0, HQ_GENERIC_HIGH1,
    HQ_GENERIC_HIGH2, HQ_GENERIC_LEN0, HQ_GENERIC_LOW0, HQ_GENERIC_OFFSET, IND_WB_CLASS,
    IND_WB_FENV, L_FRAME16K, L_FRAME32K, NOISE, NORMAL, NUM_SHARP, SHARP_WIDTH, SWB_BWE, SWB_FENV,
    TRANSIENT, WB_BWE,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::swb_bwe_com::{calc_norm_envelop, calc_normal_length};
use crate::evs::com::tools::{copy_scale_sig32_16, find_max_norm32};
use crate::evs::com::trans_direct::direct_transform;
use crate::evs::com::wtda::wtda;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{F_2_5_FX, SWB_BWE_SUBBAND_FX};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, extract_l, l_abs, l_add, l_deposit_h, l_deposit_l, l_mult, l_shl,
    l_shr, l_sub, mult_r, norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::oper_32b::mpy_32_16;
use crate::itu::stl2009::l_mult0;

/// `NS2SA(16000, DELAY_FD_BWE_ENC_NS + DELAY_FIR_RESAMPL_NS)`: the delay line of the WB BWE input.
const WB_BWE_DELAY_LINE: usize = 51;
/// `NS2SA(16000, DELAY_FD_BWE_ENC_12k8_NS)`: samples the input is delayed by (`old_input_wb`).
const WB_BWE_DELAY: usize = 36;
const FRAME_16K: usize = L_FRAME16K as usize;

/// `WB_BWE_fenv_q_fx`: nearest codevector of the `cb_length` x `cb_dim` envelope codebook `cb`
/// (Q10) to `x`, which is replaced by the winner. Returns its index.
pub fn wb_bwe_fenv_q(x: &mut [i16], cb: &[i16], cb_length: i16, cb_dim: i16) -> i16 {
    let dim = cb_dim as usize;
    let mut indx: i16 = 0;
    let mut min_dist = l_add(i32::MAX, 0);
    let mut at = 0usize;
    for i in 0..cb_length {
        let mut dist = 0i32;
        for &value in &x[..dim] {
            let tmp = sub(value, cb[at]); // Q10
            at += 1;
            dist = l_add(dist, l_mult0(tmp, tmp)); // Q20
        }
        if l_sub(dist, min_dist) < 0 {
            min_dist = l_add(dist, 0);
            indx = i;
        }
    }
    let base = (cb_dim.wrapping_mul(indx)) as usize;
    x[..dim].copy_from_slice(&cb[base..base + dim]);
    indx
}

/// `get_normalize_spec_fx`: the spectrum of the extension band folded from the core spectrum
/// `org` and normalised by its envelope (Q15) into `swb_signal`.
#[allow(clippy::too_many_arguments)]
pub fn get_normalize_spec(
    core: i16,
    extl: i16,
    mode: i16,
    core_type: i16,
    org: &[i16],
    swb_signal: &mut [i16],
    prev_l_swb_norm: &mut i16,
    offset: i16,
    q_new_lf: i16,
) {
    let mut l_swb_norm: i16 = 0;
    let mut envelope = [0i32; L_FRAME32K as usize];
    let offset_at = offset as usize;

    swb_signal[..add(HQ_GENERIC_HIGH0, offset) as usize].fill(0);
    calc_normal_length(
        core,
        org,
        mode,
        extl,
        &mut l_swb_norm,
        prev_l_swb_norm,
        q_new_lf,
    );
    let frq_end = if sub(extl, SWB_BWE) == 0 || sub(extl, FB_BWE) == 0 {
        if sub(mode, HARMONIC) == 0 {
            swb_signal[240 + offset_at..480 + offset_at].copy_from_slice(&org[..240]);
            swb_signal[480 + offset_at..560 + offset_at].copy_from_slice(&org[128..208]);
        } else {
            swb_signal[240 + offset_at..368 + offset_at].copy_from_slice(&org[112..240]);
            swb_signal[368 + offset_at..496 + offset_at].copy_from_slice(&org[112..240]);
            swb_signal[496 + offset_at..560 + offset_at].copy_from_slice(&org[176..240]);
        }
        add(560, offset)
    } else if sub(extl, WB_BWE) == 0 {
        if core_type == 0 {
            swb_signal[240..320].copy_from_slice(&org[160..240]);
        } else {
            swb_signal[240..320].copy_from_slice(&org[80..160]);
        }
        L_FRAME16K
    } else {
        let len0 = HQ_GENERIC_LEN0 as usize;
        let from = HQ_GENERIC_OFFSET as usize;
        let high0 = add(HQ_GENERIC_HIGH0, offset) as usize;
        let high1 = add(HQ_GENERIC_HIGH1, offset) as usize;
        swb_signal[high0..high0 + len0].copy_from_slice(&org[from..from + len0]);
        swb_signal[high1..high1 + len0].copy_from_slice(&org[from..from + len0]);
        if sub(offset, HQ_GENERIC_FOFFSET_24K4) == 0 {
            let high2 = add(HQ_GENERIC_HIGH2, offset) as usize;
            let len = sub(HQ_GENERIC_END_FREQ, HQ_GENERIC_HIGH2) as usize;
            let low0 = HQ_GENERIC_LOW0 as usize;
            swb_signal[high2..high2 + len].copy_from_slice(&org[low0..low0 + len]);
        }
        sub(L_FRAME32K, offset)
    };

    // calculate envelope
    calc_norm_envelop(
        swb_signal,
        &mut envelope,
        l_swb_norm,
        sub(frq_end, offset),
        offset,
    );

    // Normalize with envelope
    for n_freq in add(SWB_BWE_SUBBAND_FX[0], offset)..frq_end {
        let n = n_freq as usize;
        if envelope[n] != 0 {
            let mut exp = norm_l(envelope[n]);
            let mut tmp = extract_h(l_shl(envelope[n], exp));
            exp = sub(sub(30, exp), q_new_lf);
            tmp = div_s(16384, tmp); // Q(15+exp)
            let l_tmp_m = l_shr(l_mult0(swb_signal[n], tmp), add(exp, q_new_lf)); // Q15
            swb_signal[n] = extract_l(l_tmp_m); // Q15
        } else {
            swb_signal[n] = 1;
        }
    }
}

/// `FD_BWE_class_fx`: classify the signal above 6.4 kHz (NORMAL, HARMONIC or NOISE), with a hang
/// over via `modeCount`.
pub fn fd_bwe_class(
    f_spectrum: &[i16],
    f_gain: i32,
    tilt_nb: i16,
    q_syn: i16,
    q_shb: i16,
    st: &mut EncoderState,
) -> i16 {
    let mut mode = NORMAL;
    let mut k: i16 = 0;
    let mut noise: i16 = 0;
    let mut sharp_peak: i16 = 0;
    let mut numsharp: i16 = 0;
    let mut numharmonic: i16 = 4;
    let mut sharplimit: i16 = 10;
    let mut input_hi: usize = 0;
    let mut gain_tmp: i16 = 0;
    let mut mean = [0i32; 20];
    let mut sharp_mod: i16 = 0;
    let mut l_mean_d: i32 = 0;

    if sub(st.extl, SWB_BWE) == 0 || sub(st.extl, FB_BWE) == 0 {
        input_hi = 256;
        numsharp = NUM_SHARP;

        if (sub(st.last_extl, SWB_BWE) == 0 && sub(st.extl, SWB_BWE) == 0)
            || (sub(st.last_extl, FB_BWE) == 0 && sub(st.extl, FB_BWE) == 0)
        {
            if st.prev_global_gain == 0 {
                gain_tmp = round_word(l_shl(f_gain, 30)); // Q14
            } else {
                let mut expn = norm_l(f_gain);
                let mut num = extract_h(l_shl(f_gain, expn));
                expn = sub(sub(30, expn), shl(q_shb, 1));

                let mut expd = norm_l(st.prev_global_gain);
                let den = extract_h(l_shl(st.prev_global_gain, expd));
                expd = sub(sub(30, expd), shl(st.prev_q_shb, 1));

                let scale = shr(sub(den, num), 15);
                num = shl(num, scale);
                expn = sub(expn, scale);

                let tmp = div_s(num, den);
                expn = sub(expn, expd);
                gain_tmp = shl(tmp, sub(expn, 1)); // Q14
            }
            if sub(st.prev_mode, TRANSIENT) == 0 {
                numharmonic = shl(numharmonic, 1);
            } else if sub(st.prev_mode, NORMAL) == 0 || sub(st.prev_mode, NOISE) == 0 {
                numharmonic = add(shr(numharmonic, 1), numharmonic);
            }
        } else {
            gain_tmp = 16384;
            if sub(st.prev_mode, HARMONIC) == 0 {
                numharmonic = shr(numharmonic, 1);
                sharplimit = shr(sharplimit, 1);
            } else {
                numharmonic = shl(numharmonic, 1);
                sharplimit = shl(sharplimit, 1);
            }
        }
    } else if sub(st.extl, WB_BWE) == 0 {
        input_hi = 224;
        numsharp = 3;

        if sub(st.prev_mode, HARMONIC) == 0 {
            numharmonic = shr(numharmonic, 2);
        } else {
            numharmonic = shr(numharmonic, 1);
        }
        if sub(st.last_extl, WB_BWE) != 0 {
            if sub(st.prev_mode, HARMONIC) == 0 {
                sharplimit = shr(sharplimit, 1);
            } else {
                sharplimit = shl(sharplimit, 1);
            }
        }
    }

    let mut l_mean_h = 0i32;
    for mean_i in mean.iter_mut().take(numsharp as usize) {
        let mut peak: i16 = 0;
        *mean_i = 0;

        for _ in 0..SHARP_WIDTH {
            let mag = abs_s(f_spectrum[input_hi]);
            if sub(mag, peak) > 0 {
                peak = mag; // Q_syn
            }
            *mean_i = l_add(*mean_i, i32::from(mag)); // Q_syn
            input_hi += 1;
        }

        l_mean_h = l_add(l_mean_h, *mean_i); // Q_syn

        let sharp: i16 = if l_sub(*mean_i, l_deposit_l(peak)) != 0 {
            let mut l_tmp = l_sub(*mean_i, i32::from(peak)); // Q_syn
            l_tmp = mult_32_16(l_tmp, 16913); // 1/31 -> Q19 -> Q_syn+19-15
            let mut den = extract_l(l_shr(l_tmp, 4)); // Q_syn
            if den == 0 {
                den = 1;
            }
            let expd = norm_s(den);
            let tmp = div_s(shl(1, sub(14, expd)), den); // Q(29-expd-Q_syn)
            l_tmp = l_mult(tmp, peak); // Q(30-expd)
            round_word(l_shl(l_tmp, sub(expd, 4))) // Q10
        } else {
            0
        };

        if sub(sharp, 4608) > 0 && sub(peak, shl(1, add(q_syn, 3))) > 0 {
            k = add(k, 1);
        } else if sub(sharp, 3072) < 0 {
            noise = add(noise, 1);
        }

        if sub(sharp, sharp_peak) > 0 {
            sharp_peak = sharp;
        }
    }

    if sub(st.extl, SWB_BWE) == 0 || sub(st.extl, FB_BWE) == 0 {
        if sub(k, numharmonic) >= 0
            && sub(gain_tmp, 8192) > 0
            && sub(gain_tmp, 29491) < 0
            && sub(sharp_peak, shl(sharplimit, 10)) > 0
        {
            sharp_mod = 1;
        } else {
            sharp_mod = 0;
        }

        l_mean_h = mult_32_16(l_mean_h, 29127); // Q_syn+8
        l_mean_d = 0;
        for &mean_i in mean.iter().take(NUM_SHARP as usize) {
            let l_tmp = l_sub(l_shl(mean_i, 8 - 5), l_mean_h); // Q_syn+8
            l_mean_d = l_add(l_mean_d, l_abs(l_tmp)); // Q_syn+8
        }
    } else if sub(st.extl, WB_BWE) == 0 {
        if sub(k, numharmonic) >= 0 && sub(sharp_peak, shl(sharplimit, 10)) > 0 {
            sharp_mod = 1;
        } else {
            sharp_mod = 0;
        }
    }

    if sharp_mod != 0 && sub(st.modeCount, 12) < 0 {
        st.modeCount = add(st.modeCount, 1);
    } else if sharp_mod == 0 && st.modeCount > 0 {
        st.modeCount = sub(st.modeCount, 1);
    }

    if sub(st.modeCount, 2) >= 0 {
        sharp_mod = 1;
    }

    if sharp_mod != 0 {
        mode = HARMONIC;
    } else if sub(st.extl, SWB_BWE) == 0 || sub(st.extl, FB_BWE) == 0 {
        let l_tmp = mult_32_16(l_mean_d, 6827); // Q_syn+8 ; 1/4.8 in Q15
        if sub(noise, 4) > 0
            && (l_sub(l_tmp, l_mean_h) < 0 || l_mean_h == 0)
            && sub(tilt_nb, 10240) < 0
        {
            mode = NOISE;
        }
    }

    mode
}

/// `calculate_Tonality_fx`: spectral flatness (Q12, 0.0001 to 5.993) of the `length` coefficients
/// of the original `org` and the generated `gen` spectrum.
pub fn calculate_tonality(org: &[i16], gen: &[i16], length: i16) -> (i16, i16) {
    let len = length as usize;
    let mut org_spec = [0i16; 80];
    let mut gen_spec = [0i16; 80];

    // to reduce dynamic range of original spectrum
    let mut max: i16 = 0;
    for n in 0..len {
        org_spec[n] = abs_s(org[n]); // Q_new
        max = max.max(org_spec[n]);
    }
    let mut l_shift = norm_s(max);
    for spec in org_spec.iter_mut().take(len) {
        *spec = shl(*spec, l_shift);
        if *spec == 0 {
            *spec = shl(1, l_shift);
        }
    }

    max = 0;
    for n in 0..len {
        gen_spec[n] = abs_s(gen[n]); // Q15
                                     // the reference takes the maximum of the original here, not of the generated spectrum
        max = max.max(org_spec[n]);
    }
    l_shift = norm_s(max);
    for spec in gen_spec.iter_mut().take(len) {
        *spec = shl(*spec, l_shift);
        if *spec == 0 {
            *spec = shl(1, l_shift);
        }
    }

    let exp = norm_s(length);
    let inv_len = div_s(shl(1, exp), shl(length, exp)); // Q15

    let mut l_am_org = 0i32;
    let mut l_am_gen = 0i32;
    let mut l_log_gm_org = 0i32;
    let mut l_log_gm_gen = 0i32;

    // 10 * log10 of a Q0 value `value` carried in the upper half word: Q14
    let log_of = |value: i16| -> i32 {
        let l_tmp = l_deposit_h(value); // Q26
        let mut e_tmp = norm_l(l_tmp);
        let f_tmp = log2_norm_lc(l_shl(l_tmp, e_tmp));
        e_tmp = sub(sub(30, e_tmp), 26);
        mpy_32_16(e_tmp, f_tmp, 24660) // Q14; 10log10(2) in Q13
    };

    for n in 0..len {
        l_am_org = l_add(l_am_org, l_deposit_l(org_spec[n])); // Q10
        l_am_gen = l_add(l_am_gen, l_deposit_l(gen_spec[n])); // Q10

        if org_spec[n] != 0 {
            l_log_gm_org = l_add(l_log_gm_org, log_of(org_spec[n])); // Q14
        }
        if gen_spec[n] != 0 {
            l_log_gm_gen = l_add(l_log_gm_gen, log_of(gen_spec[n])); // Q14
        }
    }

    // spectral flatness: 10log10(arithmetic mean) - 10log10(geometric mean), Q12
    let flatness = |l_am: i32, l_log_gm: i32| -> i16 {
        let l_tmp1 = if l_am != 0 {
            let l_tmp = mult_32_16(l_am, inv_len); // Q10
            let mut e_tmp = norm_l(l_tmp);
            let f_tmp = log2_norm_lc(l_shl(l_tmp, e_tmp));
            e_tmp = sub(sub(30, e_tmp), 10);
            mpy_32_16(e_tmp, f_tmp, 24660) // Q14
        } else {
            0
        };
        let l_tmp2 = mult_32_16(l_log_gm, inv_len); // Q14
        let l_tmp = l_sub(l_tmp1, l_tmp2); // Q14
        let sfm = round_word(l_shl(l_tmp, 14)); // Q12
        sfm.clamp(0, 24547) // 0.0001 and 5.993 in Q12
    };

    (
        flatness(l_am_org, l_log_gm_org),
        flatness(l_am_gen, l_log_gm_gen),
    )
}

/// `energy_control_fx`: the energy factor (Q15) of each band of the extension, from the ratio of
/// the generated to the original spectral flatness.
#[allow(clippy::too_many_arguments)]
pub fn energy_control(
    st: &mut EncoderState,
    core: i16,
    mode: i16,
    coder_type: i16,
    org: &[i16],
    offset: i16,
    energy_factor: &mut [i16],
    q_new_lf: i16,
) {
    let mut swb_signal = [0i16; L_FRAME32K as usize];
    let mut sfm_org = [0i16; SWB_FENV as usize];
    let mut sfm_gen = [0i16; SWB_FENV as usize];
    let gamma: i16;
    let max_band: i16;
    let band_step: i16;

    if sub(core, ACELP_CORE) == 0 {
        gamma = 11469; // .35 in Q15
        let core_type = if sub(coder_type, crate::evs::cnst::AUDIO) != 0
            && l_sub(st.total_brate, i32::from(ACELP_8K85)) < 0
        {
            0
        } else {
            1
        };
        get_normalize_spec(
            core,
            st.extl,
            mode,
            core_type,
            org,
            &mut swb_signal,
            &mut st.prev_l_swb_norm1,
            offset,
            q_new_lf,
        );

        if sub(st.extl, WB_BWE) == 0 {
            max_band = 4;
            band_step = 2;
        } else {
            max_band = SWB_FENV;
            band_step = 1;
        }
    } else {
        // HQ core
        gamma = 18022; // .55 in Q15
        get_normalize_spec(
            core,
            st.extl,
            mode,
            -1,
            org,
            &mut swb_signal,
            &mut st.prev_l_swb_norm1,
            offset,
            q_new_lf,
        );

        band_step = 1;
        if sub(offset, HQ_GENERIC_FOFFSET_32K) == 0 {
            max_band = 12;
        } else {
            max_band = SWB_FENV;
        }
    }

    let mut n_band: i16 = 0;
    while n_band < max_band {
        let band = n_band as usize;
        let start = SWB_BWE_SUBBAND_FX[band];
        let from = (start + offset) as usize;
        let length = SWB_BWE_SUBBAND_FX[(n_band + band_step) as usize] - start;
        let (sfm_o, sfm_g) = calculate_tonality(&org[from..], &swb_signal[from..], length);
        sfm_org[band] = sfm_o;
        sfm_gen[band] = sfm_g;

        if sub(sfm_gen[band], mult_r(24576, sfm_org[band])) < 0 {
            energy_factor[band] = div_s(sfm_gen[band], sfm_org[band]); // Q15
            if sub(energy_factor[band], gamma) < 0 {
                energy_factor[band] = gamma;
            }
        } else {
            energy_factor[band] = 32767; // Q15
        }
        n_band = add(n_band, band_step);
    }
}

/// `WB_BWE_encoding_fx`: classify the 6.4 to 8 kHz band, quantise its two envelope gains and write
/// them (`IND_WB_FENV`). Returns the class (NORMAL, HARMONIC or NOISE).
fn wb_bwe_encoding(
    coder_type: i16,
    yos: &[i16],
    wb_fenv: &mut [i16],
    st: &mut EncoderState,
    q_synth: i16,
    q_synth_lf: i16,
) -> i16 {
    let mut l_wb_fenv = [0i32; 2];
    let mut energy_factor = [0i16; 4];

    let mut n_band: usize = 0;
    for fenv in &mut l_wb_fenv {
        let mut energy = 0i32;
        let from = SWB_BWE_SUBBAND_FX[n_band] as usize;
        let to = SWB_BWE_SUBBAND_FX[n_band + 2] as usize;
        for &coefficient in &yos[from..to] {
            energy = l_add(energy, l_shr(l_mult0(coefficient, coefficient), 6));
            // 2*Q_synth-6
        }
        *fenv = energy; // 2*Q_synth-6
        n_band += 2;
    }
    let mode = fd_bwe_class(yos, 0, 0, q_synth, 0, st);

    energy_control(
        st,
        ACELP_CORE,
        mode,
        coder_type,
        yos,
        0,
        &mut energy_factor,
        q_synth_lf,
    );

    for i in 0..2 {
        let ener_40 = mult_r(shr(energy_factor[i << 1], 1), 26214); // Q19
        let mut l_tmp = mult_32_16(l_wb_fenv[i], ener_40); // 2*Q_synth-2
        if l_tmp != 0 {
            let mut exp = norm_l(l_tmp);
            let tmp = log2_norm_lc(l_shl(l_tmp, exp));
            exp = sub(sub(30, exp), sub(shl(q_synth, 1), 2));
            l_tmp = mpy_32_16(exp, tmp, 32767); // Q16
            wb_fenv[i] = round_word(l_shl(l_tmp, 10)); // Q10
        } else {
            wb_fenv[i] = 0;
        }
    }

    let index = wb_bwe_fenv_q(wb_fenv, &F_2_5_FX, 32, 2);
    push_indice(st, IND_WB_FENV, index as u16, 5);
    mode
}

/// `wb_bwe_enc_fx`: the WB BWE encoder. Only at 13.2 kbit/s does it code anything (the MDCT of the
/// delayed input and its WB BWE class and envelope); at every other rate it just records the mode
/// 0 as `prev_mode`. `new_wb_speech` is the original input at 16 kHz, 320 samples.
pub fn wb_bwe_enc(st: &mut EncoderState, new_wb_speech: &[i16], coder_type: i16) {
    let mut mode: i16 = 0;

    if l_sub(st.total_brate, i32::from(crate::evs::cnst::ACELP_13K20)) == 0 {
        // Delay the original input signal to be synchronized with ACELP core synthesis
        let mut old_input = [0i16; WB_BWE_DELAY_LINE + FRAME_16K];
        let mut l_wtda_synth = [0i32; 2 * FRAME_16K];
        let mut yorig_32 = [0i32; FRAME_16K];
        let mut yorig = [0i16; FRAME_16K];
        let mut wb_fenv = [0i16; SWB_FENV as usize];

        old_input[..WB_BWE_DELAY].copy_from_slice(&st.old_input_wb);
        old_input[WB_BWE_DELAY..WB_BWE_DELAY + FRAME_16K]
            .copy_from_slice(&new_wb_speech[..FRAME_16K]);
        st.old_input_wb
            .copy_from_slice(&old_input[FRAME_16K..FRAME_16K + WB_BWE_DELAY]);

        // WB BWE encoding: MDCT of the core synthesis signal
        let mut new_input_exp: i16 = 0;
        wtda(
            &mut old_input,
            0,
            &mut new_input_exp,
            &mut l_wtda_synth,
            Some(&mut st.l_old_wtda_swb),
            &mut st.q_old_wtda,
            ALDO_WINDOW,
            ALDO_WINDOW,
            L_FRAME16K,
        );

        // DCT of the ACELP core synthesis
        direct_transform(
            &l_wtda_synth,
            &mut yorig_32,
            0,
            L_FRAME16K,
            &mut new_input_exp,
        );

        // Convert to 16 Bits (calc shift required to stay within MAX_Q_NEW_INPUT)
        let mut scl = sub(16 + 8, new_input_exp);
        // Possible to upscale?
        if scl > 0 {
            // calc room to upscale
            let room = find_max_norm32(&yorig_32, L_FRAME16K);
            // stay within MAX_Q_NEW_INPUT
            scl = scl.min(room);
        }
        copy_scale_sig32_16(&yorig_32, &mut yorig, L_FRAME16K, scl);
        let q_synth = add(sub(new_input_exp, 16), scl).wrapping_sub(1);

        mode = wb_bwe_encoding(coder_type, &yorig, &mut wb_fenv, st, q_synth, q_synth);
        push_indice(st, IND_WB_CLASS, sub(mode, 2) as u16, 1);
    }

    st.prev_mode = mode;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::cnst::{DELAY_FD_BWE_ENC_12K8_NS, DELAY_FD_BWE_ENC_NS, DELAY_FIR_RESAMPL_NS};
    use crate::evs::macros::ns2sa;

    #[test]
    fn fenv_quantiser_picks_the_nearest_codevector_and_replaces_the_input() {
        let codebook: [i16; 6] = [0, 0, 100, 100, -50, 20];
        let mut x = [90i16, 110];
        assert_eq!(wb_bwe_fenv_q(&mut x, &codebook, 3, 2), 1);
        assert_eq!(x, [100, 100]);
        // a tie keeps the first
        let mut tie = [50i16, 50];
        assert_eq!(wb_bwe_fenv_q(&mut tie, &codebook, 3, 2), 0);
        assert_eq!(tie, [0, 0]);
    }

    #[test]
    fn flatness_of_a_constant_spectrum_is_zero() {
        let flat = [1000i16; 16];
        assert_eq!(calculate_tonality(&flat, &flat, 16), (0, 0));
    }

    #[test]
    fn rates_other_than_13k2_only_record_mode_zero() {
        let mut st = Box::new(EncoderState::zeroed());
        st.total_brate = 8000;
        st.prev_mode = 3;
        wb_bwe_enc(&mut st, &[0i16; 320], 0);
        assert_eq!(st.prev_mode, 0);
        assert_eq!(st.next_ind, 0);
    }

    #[test]
    fn delay_line_sizes_match_the_reference_macros() {
        assert_eq!(
            ns2sa(16000, DELAY_FD_BWE_ENC_NS + DELAY_FIR_RESAMPL_NS) as usize,
            WB_BWE_DELAY_LINE
        );
        assert_eq!(
            ns2sa(16000, DELAY_FD_BWE_ENC_12K8_NS + DELAY_FIR_RESAMPL_NS) as usize,
            WB_BWE_DELAY_LINE
        );
        assert_eq!(
            ns2sa(16000, DELAY_FD_BWE_ENC_12K8_NS) as usize,
            WB_BWE_DELAY
        );
    }
}
