//! `QuantizeSpectrum` of TS 26.442 `lib_enc/cod_tcx.c`: the quantization of the shaped TCX
//! spectrum with the old context-based arithmetic coder, the gain and noise level, and the
//! encoder's internal TCX decoder that rebuilds the synthesis and the overlap memories.
//!
//! The reference's TCX-only (MODE2: `tcxonly`) short-block paths, the new LPC-shaped arithmetic
//! coder (`tcx_lpc_shaped_ari`), the PLC wave adjustment (`enablePlcWaveadjust`) and TNS are not
//! part of the MODE1 port: [`quantize_spectrum`] returns `CodecError::Unsupported` naming the
//! reference function each needs, before it touches the state.

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{
    ACELP_13K20, ACELP_CORE, ALDO_WINDOW, FULL_OVERLAP, HQ_96K, INACTIVE, KCTXHMOLRSTHR,
    KLTPHMFRACTIONALRESOLUTION, LTPSIZE, L_FRAME_PLUS, M, MIN_NOISE_FILLING_HOLE, MIN_OVERLAP,
    NBITS_NOISE_FILL_LEVEL, NOISE_FILL_RANGES, NPRM_CTX_HM, N_MAX, N_ZERO_MDCT_NS, SPEC_EXP_DEC,
    TCX_IMDCT_HEADROOM, TCX_IMDCT_SCALE, TRANSITION_OVERLAP,
};
use crate::evs::com::ari_hm::{configure_context_hm, count_index_bits, ContextHmConfig};
use crate::evs::com::basop_util::{
    basop_util_divide1616_scale, basop_util_divide3232_scale, get_scale_factor32, idiv1616_u,
    imult1616, isqrt16, sqrt16,
};
use crate::evs::com::codec_tcx_common::{tcx_formant_enhancement, tcx_get_noise_filling_tilt};
use crate::evs::com::edct::edct;
use crate::evs::com::lsf_tools::e_lpc_f_lsp_a_conversion;
use crate::evs::com::tcx_mdct::tcx_mdct_inverse;
use crate::evs::com::tcx_utils::{
    adapt_low_freq_deemph, mdct_shaping, tcx_get_gain, tcx_noise_filling,
    tcx_windowing_synthesis_current_frame, tcx_windowing_synthesis_past_frame, AcelpTransition,
};
use crate::evs::com::tools::{copy, set16};
use crate::evs::com::window_ola::window_ola;
use crate::evs::enc::ac_context_mapping_enc::ac_context_mapping_encode2_estimate_no_mem_s17_lc;
use crate::evs::enc::ari_hm_enc::search_periodicity_index;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::tcx_utils_enc::{
    quantize_gain, sq_gain, tcx_noise_factor, tcx_res_q_gain, tcx_res_q_spec,
    tcx_scalar_quantization, tcx_scalar_quantization_rateloop,
};
use crate::evs::macros::ns2sa_fx2;
use crate::itu::basic_ops::{
    abs_s, add, extract_l, l_deposit_l, l_mult, l_shl, mult, mult_r, negate, round_word, shl, shr,
    sub,
};
use crate::itu::stl2009::{div_l, l_mac0, l_mac_ns, l_mult0};
use crate::CodecError;

/// Where the parameters sit in `prm` (the reference's `prm_ltp`, `prm_tns`, `prm_hm`,
/// `prm_lastnz` and `sqQ` pointers, as offsets).
struct PrmLayout {
    /// `prm_hm`
    hm: usize,
    /// `prm_lastnz`
    lastnz: usize,
    /// `sqQ`
    sq_q: usize,
}

/// The state the quantization with the old arithmetic coder hands on.
struct OldAriResult {
    /// `sqGain` and `sqGain_e`
    sq_gain: i16,
    sq_gain_e: i16,
    /// `sqBits`
    sq_bits: i16,
    /// `sqTargetBits` (reduced by the harmonic model's bits)
    sq_target_bits: i16,
    /// `nf_seed`: the noise filling seed
    nf_seed: i16,
}

/// The quantization of `QuantizeSpectrum`'s old arithmetic coder branch: the harmonic model
/// decision, the scalar quantization with its rate loop and the choice between the mapped and
/// the plain coding of the lines.
fn quantize_old_arithmetic(
    st: &mut EncoderState,
    spectrum: &mut [i32],
    spectrum_e: &mut i16,
    prm: &mut [i16],
    layout: &PrmLayout,
    hm_cfg: &mut ContextHmConfig<'_>,
    tcxonly: i8,
    l_spec: i16,
    sq_target_bits_in: i16,
    ctx_hm_bits: &mut i16,
) -> OldAriResult {
    let mut sq_target_bits = sq_target_bits_in;
    let sq_rounding = st.tcx_cfg.sq_rounding;
    let tcx_rate_loop_opt = i16::from(st.tcx_cfg.tcx_rate_loop_opt);
    let mut sq_gain_e: i16 = 1;
    let mut num_index_bits: i16 = 0;
    let mut period: i16;
    let mut stop: i16;
    let mut n_encoded: i16;
    let mut sq_bits: i16;
    let sq_bits_no_stop: i16;
    let hm_at = layout.hm;
    let sq_at = layout.sq_q;
    let mut sq_gain_m: i16;

    if st.tcx_cfg.ctx_hm != 0 && sub(st.last_core, ACELP_CORE) != 0 {
        let mut ltp_pitch_lag: i16 = -1;

        if tcxonly == 0 && sub(st.tcxltp_pitch_int, st.l_frame) < 0 {
            let tmp32 = l_shl(
                l_mult0(st.l_frame, st.pit_res_max),
                1 + KLTPHMFRACTIONALRESOLUTION + 1,
            );
            let tmp1 = add(
                imult1616(st.tcxltp_pitch_int, st.pit_res_max),
                st.tcxltp_pitch_fr,
            );
            ltp_pitch_lag = div_l(tmp32, tmp1);
        }

        *ctx_hm_bits = add(*ctx_hm_bits, 1); // ContextHM flag
        sq_target_bits = sub(sq_target_bits, 1); // ContextHM flag

        let original_spectrum_e = *spectrum_e;

        let mut tmp1: i16 = -1;
        if st.tcxltp != 0 {
            tmp1 = st.tcxltp_gain;
        }
        let mut relative_score: i16 = 0;
        period = search_periodicity_index(
            spectrum,
            None,
            l_spec,
            sq_target_bits,
            ltp_pitch_lag,
            tmp1,
            &mut relative_score,
        );

        configure_context_hm(l_spec, sq_target_bits, period, ltp_pitch_lag, hm_cfg);

        let bandwidth: i16 = if sub(l_spec, 256) < 0 { 0 } else { 1 };
        num_index_bits = count_index_bits(bandwidth, period);

        // Quantize original spectrum
        sq_gain_m = sq_gain(
            spectrum,
            original_spectrum_e,
            shl(mult(st.lp_dmem.tcx_target_bits_fac, sq_target_bits), 1),
            l_spec,
            &mut sq_gain_e,
        );

        tcx_scalar_quantization(
            spectrum,
            original_spectrum_e,
            &mut prm[sq_at..],
            l_spec,
            sq_gain_m,
            sq_gain_e,
            sq_rounding,
            &st.mem_quant_zeros,
            i16::from(tcxonly),
        );

        // Estimate original bitrate
        stop = 0;
        let mut lastnz: i16 = 0;
        n_encoded = 0;
        sq_bits = ac_context_mapping_encode2_estimate_no_mem_s17_lc(
            &prm[sq_at..],
            l_spec,
            Some(&mut lastnz),
            &mut n_encoded,
            sq_target_bits,
            &mut stop,
            None,
        );

        // Estimate context mapped bitrate
        let mut stop_ctx_hm: i16 = 0;
        let (mut lastnz_ctx_hm, mut n_encoded_ctx_hm) = (0i16, 0i16);

        // Context Mapping
        let sq_bits_ctx_hm = ac_context_mapping_encode2_estimate_no_mem_s17_lc(
            &prm[sq_at..],
            l_spec,
            Some(&mut lastnz_ctx_hm),
            &mut n_encoded_ctx_hm,
            sub(sq_target_bits, num_index_bits),
            &mut stop_ctx_hm,
            Some(&mut *hm_cfg),
        );

        // Decide whether or not to use context mapping
        let selector = sub(
            stop.max(sq_bits),
            add(stop_ctx_hm.max(sq_bits_ctx_hm), num_index_bits),
        );

        if sub(selector, 2) > 0
            || (sub(abs_s(selector), 2) <= 0 && sub(KCTXHMOLRSTHR, relative_score) < 0)
        {
            // CtxHm is likely better
            sq_target_bits = sub(sq_target_bits, num_index_bits);
            *ctx_hm_bits = add(*ctx_hm_bits, num_index_bits);
            prm[hm_at] = 1;
            prm[hm_at + 1] = period;
            prm[layout.lastnz] = lastnz_ctx_hm;
            sq_bits = sq_bits_ctx_hm;
            sq_bits_no_stop = sq_bits;
            n_encoded = n_encoded_ctx_hm;
            stop = stop_ctx_hm;
        } else {
            // Original is better or not much difference
            prm[hm_at] = 0;
            prm[hm_at + 1] = period;
            prm[layout.lastnz] = lastnz;
            period = -1;

            sq_bits_no_stop = sq_bits;
        }

        if stop != 0 {
            sq_bits = stop;
        }
    } else {
        // no context hm
        period = -1;

        sq_gain_m = sq_gain(
            spectrum,
            *spectrum_e,
            shl(mult(st.lp_dmem.tcx_target_bits_fac, sq_target_bits), 1),
            l_spec,
            &mut sq_gain_e,
        );

        // Quantize spectrum
        tcx_scalar_quantization(
            spectrum,
            *spectrum_e,
            &mut prm[sq_at..],
            l_spec,
            sq_gain_m,
            sq_gain_e,
            sq_rounding,
            &st.mem_quant_zeros,
            i16::from(tcxonly),
        );

        // Estimate bitrate
        stop = 0;
        let mut lastnz: i16 = 0;
        n_encoded = 0;
        sq_bits = ac_context_mapping_encode2_estimate_no_mem_s17_lc(
            &prm[sq_at..],
            l_spec,
            Some(&mut lastnz),
            &mut n_encoded,
            sq_target_bits,
            &mut stop,
            None,
        );
        prm[layout.lastnz] = lastnz;

        sq_bits_no_stop = sq_bits;

        if stop != 0 {
            sq_bits = stop;
        }
    }

    // Adjust correction factor
    let mut tmp1 = sq_bits;

    if (l_spec & sub(l_spec, 1)) == 0 {
        // power-of-2
        tmp1 = add(tmp1, 1);
    }

    let mut tmp2 = 0;
    tmp1 = basop_util_divide1616_scale(sq_target_bits, tmp1, &mut tmp2);
    st.lp_dmem.tcx_target_bits_fac = shl(mult(st.lp_dmem.tcx_target_bits_fac, tmp1), tmp2);

    if sub(st.lp_dmem.tcx_target_bits_fac, 0x5000) > 0 {
        st.lp_dmem.tcx_target_bits_fac = 0x5000;
    }
    if sub(st.lp_dmem.tcx_target_bits_fac, 0x3000) < 0 {
        st.lp_dmem.tcx_target_bits_fac = 0x3000;
    }

    // Refine quantizer step size with a rate-control-loop (optional)
    let mut lastnz = prm[layout.lastnz];
    sq_bits = tcx_scalar_quantization_rateloop(
        spectrum,
        *spectrum_e,
        &mut prm[sq_at..],
        l_spec,
        &mut sq_gain_m,
        &mut sq_gain_e,
        sq_rounding,
        &st.mem_quant_zeros,
        &mut lastnz,
        sq_target_bits,
        &mut n_encoded,
        &mut stop,
        sq_bits_no_stop,
        sq_bits,
        tcx_rate_loop_opt,
        tcxonly,
        if period >= 0 {
            Some(&mut *hm_cfg)
        } else {
            None
        },
    );
    prm[layout.lastnz] = lastnz;

    if *ctx_hm_bits > 0 {
        // Mapping tool is enabled
        // Truncate spectrum
        prm[sq_at + n_encoded as usize..sq_at + l_spec as usize].fill(0);

        if period >= 0 {
            // Mapping is used
            // Estimate non-mapped bitrate
            let mut stop_ctx_hm: i16 = 1;
            let (mut lastnz_p, mut n_encoded_ctx_hm) = (0i16, 0i16);

            let sq_bits_ctx_hm = ac_context_mapping_encode2_estimate_no_mem_s17_lc(
                &prm[sq_at..],
                l_spec,
                Some(&mut lastnz_p),
                &mut n_encoded_ctx_hm,
                sq_target_bits,
                &mut stop_ctx_hm,
                None,
            );

            // Decide whether or not to revert mapping
            let selector = sub(sq_bits, add(sq_bits_ctx_hm, num_index_bits));

            if stop_ctx_hm == 0 && selector > 0 {
                // Non-mapped is better
                sq_target_bits = add(sq_target_bits, num_index_bits);
                *ctx_hm_bits = sub(*ctx_hm_bits, num_index_bits);
                prm[hm_at] = 0;
                prm[layout.lastnz] = lastnz_p;
                period = -1;
                sq_bits = sq_bits_ctx_hm;
                n_encoded = n_encoded_ctx_hm;
                stop = stop_ctx_hm;
            }
        } else {
            // Mapping is not used
            // Estimate mapped bitrate
            let mut stop_ctx_hm: i16 = 1;
            let (mut lastnz_ctx_hm, mut n_encoded_ctx_hm) = (0i16, 0i16);
            let sq_bits_ctx_hm = ac_context_mapping_encode2_estimate_no_mem_s17_lc(
                &prm[sq_at..],
                l_spec,
                Some(&mut lastnz_ctx_hm),
                &mut n_encoded_ctx_hm,
                sub(sq_target_bits, num_index_bits),
                &mut stop_ctx_hm,
                Some(&mut *hm_cfg),
            );

            // Decide whether or not to use mapping
            let selector = sub(sq_bits, add(sq_bits_ctx_hm, num_index_bits));

            if stop_ctx_hm == 0 && selector > 0 {
                // Mapped is better
                sq_target_bits = sub(sq_target_bits, num_index_bits);
                *ctx_hm_bits = add(*ctx_hm_bits, num_index_bits);
                prm[hm_at] = 1;
                prm[layout.lastnz] = lastnz_ctx_hm;
                period = prm[hm_at + 1];
                sq_bits = sq_bits_ctx_hm;
                n_encoded = n_encoded_ctx_hm;
                stop = stop_ctx_hm;
            }
        }
    }

    // Limit low sqGain for avoiding saturation of the gain quantizer
    let mut tmp1 = mult_r(shl(l_spec, 5), 26214 /* 128.f/NORM_MDCT_FACTOR Q15 */);
    let mut s: i16 = 15 - 5 - 7;
    if l_spec >= 1024 {
        // reduce precision for avoiding overflow
        tmp1 = mult_r(shl(l_spec, 4), 26214 /* 128.f/NORM_MDCT_FACTOR Q15 */);
        s = 15 - 4 - 7;
    }
    tmp1 = isqrt16(tmp1, &mut s);

    let mut tmp2 = sub(sq_gain_e, s);
    if tmp2 >= 0 {
        tmp2 = sub(sq_gain_m, shr(tmp1, tmp2));
    } else {
        tmp2 = sub(shl(sq_gain_m, (-15i16).max(tmp2)), tmp1);
    }

    if tmp2 < 0 {
        sq_gain_m = tmp1;
        sq_gain_e = s;

        tcx_scalar_quantization(
            spectrum,
            *spectrum_e,
            &mut prm[sq_at..],
            l_spec,
            sq_gain_m,
            sq_gain_e,
            sq_rounding,
            &st.mem_quant_zeros,
            i16::from(tcxonly),
        );

        stop = 1;

        let mut lastnz = prm[layout.lastnz];
        sq_bits = ac_context_mapping_encode2_estimate_no_mem_s17_lc(
            &prm[sq_at..],
            l_spec,
            Some(&mut lastnz),
            &mut n_encoded,
            sq_target_bits,
            &mut stop,
            if period >= 0 {
                Some(&mut *hm_cfg)
            } else {
                None
            },
        );
        prm[layout.lastnz] = lastnz;
    }

    // Truncate spectrum (for CBR)
    if stop != 0 {
        prm[sq_at + n_encoded as usize..sq_at + l_spec as usize].fill(0);
    }

    // Save quantized Values
    let mut tmp32 = l_deposit_l(0);
    for i in 0..l_spec as usize {
        spectrum[i] = l_mult(prm[sq_at + i], 1 << (30 - SPEC_EXP_DEC));
        // noise filling seed
        tmp32 = l_mac_ns(tmp32, abs_s(prm[sq_at + i]), i as i16, &mut st.stl);
    }
    *spectrum_e = SPEC_EXP_DEC;

    OldAriResult {
        sq_gain: sq_gain_m,
        sq_gain_e,
        sq_bits,
        sq_target_bits,
        nf_seed: extract_l(tmp32),
    }
}

/// `QuantizeSpectrum`: quantize the shaped spectrum `spectrum` (exponent `spectrum_e`) of a TCX
/// frame of `l_frame_glob` lines (`l_frame_tcx_glob` at the output rate, `l_spec` coded lines)
/// within `nb_bits` bits: the gain, the lines, the noise level and the harmonic model into `prm`,
/// then the internal TCX decoder's synthesis into `st.synth` and the overlap memories.
/// `a` is the quantized LPC filter, `gainlpc` / `gainlpc_e` the MDCT gains of `ShapeSpectrum`
/// and `frame_cnt` the frame counter in the super-frame.
pub fn quantize_spectrum(
    st: &mut EncoderState,
    a: &[i16],
    gainlpc: &[i16],
    gainlpc_e: &[i16],
    l_frame_glob: i16,
    l_frame_tcx_glob: i16,
    l_spec: i16,
    nb_bits: i16,
    tcxonly: i8,
    spectrum: &mut [i32],
    spectrum_e: &mut i16,
    prm: &mut [i16],
    frame_cnt: i16,
    hm_cfg: &mut ContextHmConfig<'_>,
) -> Result<(), CodecError> {
    if st.tcx_lpc_shaped_ari != 0 {
        return Err(CodecError::Unsupported("tcx_arith_encode_envelope"));
    }
    if st.enable_plc_waveadjust != 0 {
        return Err(CodecError::Unsupported("SFM_Cal"));
    }
    if st.tcx_cfg.f_is_tns_allowed != 0 {
        return Err(CodecError::Unsupported("DetectTnsFilt"));
    }
    if tcxonly != 0 {
        return Err(CodecError::Unsupported(
            "QuantizeSpectrum (TCX-only MODE2 branches)",
        ));
    }

    let mut l_frame = l_frame_glob;
    let mut l_frame_tcx = l_frame_tcx_glob;
    let mut l_spec = l_spec;
    let mut overlap = st.tcx_cfg.tcx_mdct_window_length;
    let nz = ns2sa_fx2(st.sr_core, N_ZERO_MDCT_NS);
    // Modified the overlap to the delay in case of short blocks
    let mut tcx_offset = st.tcx_cfg.tcx_offset;
    let layout = {
        let ltp = (1 + NOISE_FILL_RANGES) as usize;
        let hm = ltp + LTPSIZE as usize; // prm_tns = prm_ltp + LTPSIZE, tnsSize = 0
        PrmLayout {
            hm,
            lastnz: hm + 2,
            sq_q: hm + NPRM_CTX_HM as usize,
        }
    };
    let mut ctx_hm_bits: i16 = 0;

    // if past frame is ACELP
    if st.last_core == ACELP_CORE {
        st.tcx_cfg.last_aldo = 0;

        l_frame = add(l_frame, tcx_offset);
        l_frame_tcx = add(l_frame_tcx, st.tcx_cfg.tcx_offset_fb);
        l_spec = add(l_spec, shr(st.tcx_cfg.tcx_coded_lines, 2));
        tcx_offset = 0;
        if st.tcx_cfg.lfac_next < 0 {
            l_frame = sub(l_frame, st.tcx_cfg.lfac_next);
            l_frame_tcx = sub(l_frame_tcx, st.tcx_cfg.lfac_next_fb);
            tcx_offset = st.tcx_cfg.lfac_next;
        }
        st.noise_level_memory = 0;
    }

    let mut aq_old = [0i16; M as usize + 1];
    e_lpc_f_lsp_a_conversion(&st.lsp_old, &mut aq_old, M);

    // target bitrate for SQ
    let sq_target_bits_in = sub(nb_bits, 7 + NBITS_NOISE_FILL_LEVEL);

    // Save pre-shaped spectrum
    let mut x_orig = [0i32; N_MAX as usize];
    x_orig[..l_spec as usize].copy_from_slice(&spectrum[..l_spec as usize]);
    let x_orig_e = *spectrum_e;

    // Bandwidth Limitation
    let mut noise_filling_size = l_spec;
    if st.igf != 0 {
        noise_filling_size = st.h_igf_enc.info_start_line;
    } else {
        st.h_igf_enc.info_stop_line = noise_filling_size;
    }

    for value in
        &mut spectrum[st.h_igf_enc.info_stop_line.max(0) as usize..l_frame_tcx.max(0) as usize]
    {
        *value = l_deposit_l(0);
    }

    // Quantization (the reference's old arithmetic coder)
    let quantized = quantize_old_arithmetic(
        st,
        spectrum,
        spectrum_e,
        prm,
        &layout,
        hm_cfg,
        tcxonly,
        l_spec,
        sq_target_bits_in,
        &mut ctx_hm_bits,
    );
    let (sq_gain_m, sq_gain_e, sq_bits, sq_target_bits, nf_seed) = (
        quantized.sq_gain,
        quantized.sq_gain_e,
        quantized.sq_bits,
        quantized.sq_target_bits,
        quantized.nf_seed,
    );

    // Compute optimal TCX gain.
    // initialize LF deemphasis factors in xn_buf
    let mut lf_deemph = [0i16; L_FRAME_PLUS as usize];
    lf_deemph[..l_spec as usize].fill(0x4000);

    // (tcxonly == 0)
    adapt_low_freq_deemph(
        spectrum,
        *spectrum_e,
        st.tcx_lpc_shaped_ari,
        gainlpc,
        gainlpc_e,
        l_frame,
        Some(&mut lf_deemph),
    );

    let (mut gain_tcx_opt, mut gain_tcx_opt_e) = (0i16, 0i16);
    let (mut ener, mut ener_e) = (0i32, 0i16);
    tcx_get_gain(
        &x_orig,
        x_orig_e,
        spectrum,
        *spectrum_e,
        l_spec,
        &mut gain_tcx_opt,
        &mut gain_tcx_opt_e,
        Some(&mut ener),
        Some(&mut ener_e),
    );

    if gain_tcx_opt <= 0 {
        gain_tcx_opt = sq_gain_m;
        gain_tcx_opt_e = sq_gain_e;
    }
    let mut gain_tcx = gain_tcx_opt;
    let mut gain_tcx_e = gain_tcx_opt_e;

    // Quantize TCX gain
    let high_rate = st.total_brate >= i32::from(ACELP_13K20) && st.rf_mode == 0;
    if high_rate {
        quantize_gain(l_spec, &mut gain_tcx, &mut gain_tcx_e, &mut prm[0]);
    }

    // Residual Quantization
    if st.tcx_cfg.resq != 0 {
        let res_q_target_bits = sub(sq_target_bits, sq_bits);
        let res_at = layout.sq_q + l_spec as usize;

        // old arithmetic coder
        let mut res_q_bits = tcx_res_q_gain(
            gain_tcx_opt,
            gain_tcx_opt_e,
            &mut gain_tcx,
            &mut gain_tcx_e,
            &mut prm[res_at..],
            res_q_target_bits,
        );

        res_q_bits = tcx_res_q_spec(
            &x_orig,
            x_orig_e,
            spectrum,
            *spectrum_e,
            l_spec,
            gain_tcx,
            gain_tcx_e,
            &mut prm[res_at..],
            res_q_target_bits,
            res_q_bits,
            st.tcx_cfg.sq_rounding,
            Some(&lf_deemph),
        );
        let _ = res_q_bits;
    }

    // TCX SNR for Analysis purposes
    let max_nf_calc_bw =
        noise_filling_size.min(round_word(l_shl(l_mult(st.measured_bw_ratio, l_frame), 1)));

    // Estimate and quantize noise factor
    let mut fac_ns: i16;
    let noise_trans_width: i16 = MIN_NOISE_FILLING_HOLE;
    if st.total_brate >= HQ_96K {
        fac_ns = 0;
        prm[1] = 0;
    } else {
        // noise filling start bin
        let mut i = shr(l_frame, 3);
        if high_rate {
            i = idiv1616_u(l_frame, 6);
        }

        fac_ns = 0;
        let mut quantized_fac_ns = 0;
        tcx_noise_factor(
            &x_orig,
            x_orig_e,
            spectrum,
            i,
            max_nf_calc_bw,
            noise_trans_width,
            l_frame,
            gain_tcx,
            gain_tcx_e,
            st.noise_tilt_factor,
            &mut fac_ns,
            &mut quantized_fac_ns,
        );
        prm[NOISE_FILL_RANGES as usize] = quantized_fac_ns;

        // hysteresis for very tonal passages (more stationary noise filling level)
        if sub(prm[NOISE_FILL_RANGES as usize], 1) == 0 {
            st.noise_level_memory = add(1, abs_s(st.noise_level_memory)); // update counter
        } else if sub(prm[NOISE_FILL_RANGES as usize], 2) == 0
            && sub(abs_s(st.noise_level_memory), 5) > 0
        {
            // reduce noise filling level by one step
            prm[NOISE_FILL_RANGES as usize] = 1;
            fac_ns = shr(0x6000, NBITS_NOISE_FILL_LEVEL);

            // signal that noise level is changed by inverting sign of level memory
            let mut tmp1: i16 = 5;
            if st.noise_level_memory >= 0 {
                tmp1 = sub(-1, st.noise_level_memory);
            }
            st.noise_level_memory = tmp1;
        } else {
            // reset memory since level is too different
            st.noise_level_memory = 0;
        }
    }

    // Internal TCX decoder
    let decoder = InternalDecoder {
        a,
        gainlpc,
        gainlpc_e,
        aq_old: &aq_old,
        l_frame,
        l_frame_glob,
        l_frame_tcx,
        l_spec,
        overlap: &mut overlap,
        tcx_offset,
        nz,
        noise_filling_size,
        noise_trans_width,
        fac_ns,
        nf_seed,
        ener,
        ener_e,
        gain_tcx,
        gain_tcx_e,
        high_rate,
        frame_cnt,
    };
    internal_tcx_decoder(st, decoder, spectrum, spectrum_e, prm);

    // Update L_frame_past
    st.l_frame_past = l_frame;
    Ok(())
}

/// The inputs of the internal TCX decoder of `QuantizeSpectrum` (the reference's locals).
struct InternalDecoder<'a> {
    a: &'a [i16],
    gainlpc: &'a [i16],
    gainlpc_e: &'a [i16],
    aq_old: &'a [i16],
    l_frame: i16,
    l_frame_glob: i16,
    l_frame_tcx: i16,
    l_spec: i16,
    overlap: &'a mut i16,
    tcx_offset: i16,
    nz: i16,
    noise_filling_size: i16,
    noise_trans_width: i16,
    fac_ns: i16,
    nf_seed: i16,
    ener: i32,
    ener_e: i16,
    gain_tcx: i16,
    gain_tcx_e: i16,
    high_rate: bool,
    frame_cnt: i16,
}

/// The internal TCX decoder of `QuantizeSpectrum` for the MODE1 frame types: noise filling and
/// formant enhancement, the shaping and gain, the inverse transform with the windowing and
/// overlap-add of the past frame, the `old_out` ALDO memory and the `Txnq` memory; the
/// synthesis is left in `st.synth`.
fn internal_tcx_decoder(
    st: &mut EncoderState,
    d: InternalDecoder<'_>,
    spectrum: &mut [i32],
    spectrum_e: &mut i16,
    prm: &mut [i16],
) {
    let mut xn_buf16 = [0i16; (420 + L_FRAME_PLUS as usize + 420)];
    let mut gain_tcx = d.gain_tcx;
    let mut gain_tcx_e = d.gain_tcx_e;
    let l_frame = d.l_frame;
    let l_spec = d.l_spec;
    let l_frame_tcx = d.l_frame_tcx;
    let overlap = *d.overlap;
    let lf = l_frame as usize;
    let ov = overlap as usize;

    // Noise Filling.

    // Replication of ACELP formant enhancement for low rates
    if !d.high_rate {
        tcx_formant_enhancement(
            &mut xn_buf16,
            d.gainlpc,
            d.gainlpc_e,
            spectrum,
            spectrum_e,
            l_frame,
            l_spec,
        );
    }

    if d.fac_ns > 0 {
        let tmp1: i16 = i16::from(d.high_rate);

        let i = tcx_get_noise_filling_tilt(
            d.a,
            M,
            l_frame,
            tmp1,
            &mut st.noise_tilt_factor,
            &mut st.stl,
        );

        tcx_noise_filling(
            spectrum,
            *spectrum_e,
            d.nf_seed,
            i,
            d.noise_filling_size,
            d.noise_trans_width,
            l_frame,
            st.noise_tilt_factor,
            d.fac_ns,
            None,
        );
    }

    if !d.high_rate {
        // partially recompute global gain (energy part), taking noise filling and formant
        // enhancement into account
        let s = sub(get_scale_factor32(spectrum, l_spec), 4);
        let mut tmp32 = l_deposit_l(1);

        for &value in &spectrum[..l_spec as usize] {
            let tmp1 = round_word(l_shl(value, s));
            tmp32 = l_mac0(tmp32, tmp1, tmp1);
        }

        let mut tmp2 = 0;
        let mut tmp1 = basop_util_divide3232_scale(d.ener, tmp32, &mut tmp2);
        tmp2 = add(tmp2, sub(d.ener_e, add(shl(sub(*spectrum_e, s), 1), 1)));
        tmp1 = sqrt16(tmp1, &mut tmp2);

        gain_tcx = mult(gain_tcx, tmp1);
        gain_tcx_e = add(gain_tcx_e, tmp2);

        quantize_gain(l_spec, &mut gain_tcx, &mut gain_tcx_e, &mut prm[0]);
    }
    // end of noise filling

    // Noise shaping in frequency domain (1/Wz)
    // LPC gains already available
    mdct_shaping(spectrum, l_frame, d.gainlpc, d.gainlpc_e);

    // Apply gain
    if sub(st.tcx_cfg.coder_type, INACTIVE) == 0 {
        gain_tcx = mult_r(gain_tcx, st.tcx_cfg.na_scale);
    }

    for value in &mut spectrum[..l_spec as usize] {
        *value = mpy_32_16_1(*value, gain_tcx);
    }
    *spectrum_e = add(*spectrum_e, gain_tcx_e);

    // normalize spectrum to minimize IMDCT noise
    let s = get_scale_factor32(spectrum, l_frame);
    for value in &mut spectrum[..lf] {
        *value = l_shl(*value, s);
    }
    *spectrum_e = sub(*spectrum_e, s);

    // Compute inverse MDCT of spectrum[].
    // frame is TCX-20 or not TCX-only
    let mut aldo: i16 = 0;
    let tcx_offset = d.tcx_offset;
    let mut tmp4: i16 = 0;
    if tcx_offset < 0 {
        tmp4 = negate(tcx_offset);
    }
    let last_acelp = i16::from(st.last_core == ACELP_CORE);
    if st.tcx_cfg.tcx_last_overlap_mode != TRANSITION_OVERLAP {
        let mut tmp_buf = [0i32; L_FRAME_PLUS as usize];

        // DCT
        let mut q = sub(31, *spectrum_e);
        edct(spectrum, &mut tmp_buf, l_frame, &mut q);

        // scale by sqrt(L / NORM_MDCT_FACTOR)
        let tmp1 = mult_r(
            shl(l_frame, 4),
            26214, /* 128.f / NORM_MDCT_FACTOR Q15 */
        ); // 4Q11
        let mut tmp2: i16 = 4;
        let tmp1 = sqrt16(tmp1, &mut tmp2);

        for value in &mut tmp_buf[..lf] {
            *value = mpy_32_16_1(*value, tmp1);
        }
        q = sub(q, tmp2);

        window_ola(
            &tmp_buf,
            &mut xn_buf16,
            &mut q,
            &mut st.old_out,
            &mut st.q_old_out,
            l_frame,
            st.tcx_cfg.tcx_last_overlap_mode,
            st.tcx_cfg.tcx_curr_overlap_mode,
            0,
            0,
            None,
        );

        // scale output
        for value in &mut xn_buf16[..lf] {
            *value = shr(*value, q);
        }

        aldo = 1;
    } else {
        tcx_mdct_inverse(
            spectrum,
            sub(*spectrum_e, TCX_IMDCT_SCALE + TCX_IMDCT_HEADROOM),
            &mut xn_buf16,
            overlap,
            sub(l_frame, overlap),
            overlap,
        );

        // Windowing, overlap and add
        // Window current frame
        windowing_synthesis_current(
            st,
            &mut xn_buf16,
            d.aq_old,
            overlap,
            last_acelp,
            tmp4,
            d.l_frame_glob,
        );
    }

    // Window and overlap-add past frame if past frame is TCX
    if st.last_core > ACELP_CORE && sub(st.tcx_cfg.tcx_last_overlap_mode, TRANSITION_OVERLAP) == 0 {
        // (the reference's TCX-only short block condition is not part of this port)
        if st.tcx_cfg.last_aldo != 0 {
            let tmp2 = add(st.q_old_out, TCX_IMDCT_HEADROOM);

            let min_len = st.tcx_cfg.tcx_mdct_window_min_length;
            let mut tmp1 = sub(overlap, min_len);
            let mut i: i16 = 0;
            while i < tmp1 {
                xn_buf16[i as usize] = shl(
                    add(
                        xn_buf16[i as usize],
                        shr(st.old_out[(i + d.nz) as usize], tmp2),
                    ),
                    TCX_IMDCT_HEADROOM,
                );
                i += 1;
            }

            // fade truncated ALDO window
            tmp1 = sub(overlap, shr(min_len, 1));
            while i < tmp1 {
                let w = st.tcx_cfg.tcx_mdct_window_minimum[(i - overlap + min_len) as usize]
                    .v
                    .re;
                let tmp3 = mult_r(shr(st.old_out[(i + d.nz) as usize], tmp2), w);
                xn_buf16[i as usize] = shl(add(xn_buf16[i as usize], tmp3), TCX_IMDCT_HEADROOM);
                i += 1;
            }
            while i < overlap {
                let w = st.tcx_cfg.tcx_mdct_window_minimum[(overlap - 1 - i) as usize]
                    .v
                    .im;
                let tmp3 = mult_r(shr(st.old_out[(i + d.nz) as usize], tmp2), w);
                xn_buf16[i as usize] = shl(add(xn_buf16[i as usize], tmp3), TCX_IMDCT_HEADROOM);
                i += 1;
            }

            while i < l_frame {
                xn_buf16[i as usize] = shl(xn_buf16[i as usize], TCX_IMDCT_HEADROOM);
                i += 1;
            }
        } else {
            // backup of the last TCX overlap mode
            let mut stop = st.tcx_cfg.tcx_last_overlap_mode;
            if d.frame_cnt > 0
                && stop == 0
                && st.tcx_cfg.tcx_curr_overlap_mode == 0
                && st.last_core != ACELP_CORE
            {
                stop = 2; // use minimum overlap between the two TCX-10 windows
            }

            let mut tmp1 = stop;
            if stop == 0 || sub(st.tcx_cfg.tcx_last_overlap_mode, MIN_OVERLAP) == 0 {
                tmp1 = st.tcx_cfg.tcx_last_overlap_mode;
            }

            tcx_windowing_synthesis_past_frame(
                &mut st.lp_dmem.txnq,
                &st.tcx_cfg.tcx_aldo_window_1_trunc,
                st.tcx_cfg.tcx_mdct_window_half,
                st.tcx_cfg.tcx_mdct_window_minimum,
                overlap,
                st.tcx_cfg.tcx_mdct_window_half_length,
                st.tcx_cfg.tcx_mdct_window_min_length,
                tmp1,
            );

            for i in 0..ov {
                xn_buf16[i] = shl(add(xn_buf16[i], st.lp_dmem.txnq[i]), TCX_IMDCT_HEADROOM);
            }

            for value in &mut xn_buf16[ov..lf.max(ov)] {
                *value = shl(*value, TCX_IMDCT_HEADROOM);
            }
        }
    } else if aldo == 0 {
        for value in &mut xn_buf16[..lf] {
            *value = shl(*value, TCX_IMDCT_HEADROOM);
        }
    }

    let half_tcx = l_frame_tcx == shr(st.l_frame_tcx, 1);
    if aldo == 0 && ((half_tcx && d.frame_cnt > 0) || !half_tcx) {
        // Compute windowed synthesis in case of switching to ALDO windows in next frame
        let nzu = d.nz as usize;
        for i in 0..nzu {
            st.old_out[i] = shr(xn_buf16[lf - nzu + i], TCX_IMDCT_HEADROOM);
        }
        copy(&xn_buf16[lf..], &mut st.old_out[nzu..], overlap);
        set16(&mut st.old_out[nzu + ov..], 0, d.nz);

        tcx_windowing_synthesis_past_frame(
            &mut st.old_out[nzu..],
            &st.tcx_cfg.tcx_aldo_window_1_trunc,
            st.tcx_cfg.tcx_mdct_window_half,
            st.tcx_cfg.tcx_mdct_window_minimum,
            overlap,
            st.tcx_cfg.tcx_mdct_window_half_length,
            st.tcx_cfg.tcx_mdct_window_min_length,
            st.tcx_cfg.tcx_curr_overlap_mode,
        );

        // If current overlap mode = FULL_OVERLAP -> ALDO_WINDOW
        if sub(st.tcx_cfg.tcx_curr_overlap_mode, FULL_OVERLAP) == 0 {
            for i in 0..nzu {
                st.old_out[nzu + ov + i] = shr(
                    mult_r(
                        xn_buf16[lf - 1 - i],
                        st.tcx_cfg.tcx_aldo_window_1[nzu - 1 - i],
                    ),
                    TCX_IMDCT_HEADROOM,
                );
            }
            st.tcx_cfg.tcx_curr_overlap_mode = ALDO_WINDOW;
        }

        st.q_old_out = -TCX_IMDCT_HEADROOM;
    }
    st.tcx_cfg.last_aldo = aldo;

    // Update Txnq
    if st.tcx_cfg.last_aldo == 0 {
        copy(&xn_buf16[lf..], &mut st.lp_dmem.txnq, overlap);
    }

    // Output
    let synth_at = st.synth;
    let from = (shr(overlap, 1) - tcx_offset) as usize;
    let n = d.l_frame_glob as usize;
    st.buf_synth[synth_at..synth_at + n].copy_from_slice(&xn_buf16[from..from + n]);
}

/// `tcx_windowing_synthesis_current_frame` as `QuantizeSpectrum` calls it for a TCX-20 frame
/// after the transition window: the left part windowed with the ACELP's overlap (`Txnq`) and
/// its zero-input response (`acelp_zir`, `Txnq + L_frame/2`).
fn windowing_synthesis_current(
    st: &mut EncoderState,
    signal: &mut [i16],
    aq_old: &[i16],
    overlap: i16,
    left_rect: i16,
    tmp4: i16,
    l_frame_glob: i16,
) {
    let half = (shr(st.l_frame, 1)) as usize;
    let tcx_cfg = &st.tcx_cfg;
    let (txnq_old, txnq_zir) = st.lp_dmem.txnq.split_at_mut(half);
    let transition = st.lp_dmem.acelp_zir.map(|_| AcelpTransition {
        acelp_zir: txnq_zir,
        old_syn: txnq_old,
        syn_overl: &[],
        a_zir: aq_old,
    });
    tcx_windowing_synthesis_current_frame(
        signal,
        &tcx_cfg.tcx_aldo_window_2,
        tcx_cfg.tcx_mdct_window_half,
        tcx_cfg.tcx_mdct_window_minimum,
        overlap,
        tcx_cfg.tcx_mdct_window_half_length,
        tcx_cfg.tcx_mdct_window_min_length,
        left_rect,
        tcx_cfg.tcx_last_overlap_mode, // left mode
        transition,
        tcx_cfg.tcx_mdct_window_trans,
        shr(l_frame_glob, 1),
        tmp4,
        st.last_core,
        0,
        0,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(configure: impl FnOnce(&mut EncoderState), tcxonly: i8) -> CodecError {
        let mut st = Box::new(EncoderState::zeroed());
        configure(&mut st);
        st.noise_level_memory = 9;
        let mut spectrum = vec![0i32; N_MAX as usize];
        let mut spectrum_e = 0;
        let mut prm = vec![0i16; 1500];
        let mut index_buffer = vec![0i16; 4];
        let mut hm_cfg = ContextHmConfig::new(&mut index_buffer);
        let error = quantize_spectrum(
            &mut st,
            &[0i16; 17],
            &[0i16; 64],
            &[0i16; 64],
            256,
            256,
            256,
            200,
            tcxonly,
            &mut spectrum,
            &mut spectrum_e,
            &mut prm,
            0,
            &mut hm_cfg,
        )
        .expect_err("a path the port does not cover");
        assert_eq!(st.noise_level_memory, 9, "the state is untouched");
        error
    }

    #[test]
    fn the_paths_outside_the_mode1_port_name_the_missing_reference_function() {
        assert!(matches!(
            refused(|st| st.tcx_lpc_shaped_ari = 1, 0),
            CodecError::Unsupported("tcx_arith_encode_envelope")
        ));
        assert!(matches!(
            refused(|st| st.enable_plc_waveadjust = 1, 0),
            CodecError::Unsupported("SFM_Cal")
        ));
        assert!(matches!(
            refused(|st| st.tcx_cfg.f_is_tns_allowed = 1, 0),
            CodecError::Unsupported("DetectTnsFilt")
        ));
        assert!(matches!(
            refused(|_| {}, 1),
            CodecError::Unsupported("QuantizeSpectrum (TCX-only MODE2 branches)")
        ));
    }
}
