//! `QuantizeSpectrum` of TS 26.442 `lib_enc/cod_tcx.c`: the quantization of the shaped TCX
//! spectrum with the old context-based arithmetic coder or the LPC-shaped one (9.6 kbit/s and
//! channel-aware frames), the gain and noise level, the PLC tonal side information, and the
//! encoder's internal TCX decoder (`internal_decoder`) that rebuilds the synthesis and the
//! overlap memories, for the TCX-20 frames and the two TCX-10 windows of the TCX-only rates.
//!
//! `Overflow` and `Carry`: the noise filling seed accumulated with `L_macNs` consumes the `Carry`
//! the encoder left behind, which the state keeps in `st.stl`.

use crate::evs::cnst::{
    ACELP_13K20, ACELP_CORE, HQ_96K, KCTXHMOLRSTHR, KLTPHMFRACTIONALRESOLUTION, LTPSIZE,
    L_FRAME_PLUS, M, MIN_NOISE_FILLING_HOLE, NBITS_NOISE_FILL_LEVEL, NOISE_FILL_RANGES,
    NPRM_CTX_HM, N_MAX, N_ZERO_MDCT_NS, SPEC_EXP_DEC,
};
use crate::evs::com::ari_hm::{configure_context_hm, count_index_bits, ContextHmConfig};
use crate::evs::com::basop_util::{basop_util_divide1616_scale, idiv1616_u, imult1616, isqrt16};
use crate::evs::com::lsf_tools::e_lpc_f_lsp_a_conversion;
use crate::evs::com::tcx_utils::{
    adapt_low_freq_deemph, psych_adapt_low_freq_deemph, tcx_get_gain,
};
use crate::evs::enc::ac_context_mapping_enc::ac_context_mapping_encode2_estimate_no_mem_s17_lc;
use crate::evs::enc::ari_hm_enc::search_periodicity_index;
use crate::evs::enc::arith_coder_enc::tcx_arith_encode_envelope;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::tcx_utils_enc::{
    adapt_low_freq_emph, quantize_gain, sq_gain, tcx_ari_res_q_spec, tcx_noise_factor,
    tcx_res_q_gain, tcx_res_q_spec, tcx_scalar_quantization, tcx_scalar_quantization_rateloop,
};
use crate::evs::enc::waveadjust_fec_cod::sfm_cal;
use crate::evs::macros::ns2sa_fx2;
use crate::itu::basic_ops::{
    abs_s, add, extract_h, extract_l, l_deposit_l, l_mult, l_shl, l_shr, l_sub, mult, mult_r,
    round_word, shl, shr, sub,
};
use crate::itu::stl2009::{div_l, l_mac_ns, l_mult0};
use crate::CodecError;

mod internal_decoder;

use internal_decoder::{internal_tcx_decoder, InternalDecoder};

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

/// The result of the quantization with the LPC-shaped arithmetic coder.
struct NewAriResult {
    /// `sqBits`
    sq_bits: i16,
    /// `sqTargetBits`, less the bits of the harmonic model's signalling
    sq_target_bits: i16,
    /// `nf_seed`: the noise filling seed
    nf_seed: i16,
}

/// The quantization of `QuantizeSpectrum`'s new arithmetic coder branch (`tcx_lpc_shaped_ari`):
/// the low-frequency emphasis, then `tcx_arith_encode_envelope` (the harmonic model, the scale
/// search and the range coding) into `prm` after the target-bits slot, which receives the bits
/// left for the residual. The signs go to the harmonic model's index buffer.
fn quantize_new_arithmetic(
    st: &mut EncoderState,
    aqind: &[i16],
    gainlpc: &[i16],
    gainlpc_e: &[i16],
    spectrum: &mut [i32],
    spectrum_e: &mut i16,
    prm: &mut [i16],
    layout: &PrmLayout,
    hm_cfg: &mut ContextHmConfig<'_>,
    l_frame: i16,
    l_spec: i16,
    sq_target_bits: i16,
) -> NewAriResult {
    adapt_low_freq_emph(
        spectrum,
        *spectrum_e,
        None,
        0,
        0,
        st.tcx_lpc_shaped_ari,
        Some(gainlpc),
        Some(gainlpc_e),
        l_frame,
    );

    let mut ltp_pitch_lag: i16 = -1;
    if sub(st.tcxltp_pitch_int, st.l_frame) < 0 {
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

    let use_hm = i8::from(sub(st.last_core, ACELP_CORE) != 0);

    // prm_target = sqQ, sqQ = prm_target + 1
    let (head, tail) = prm.split_at_mut(layout.sq_q);
    let prm_hm = &mut head[layout.hm..];
    let (prm_target, sq_q) = tail.split_at_mut(1);

    let mut sq_bits: i16 = 0;
    let mut signaling_bits: i16 = 0;
    let mut nf_seed: i16 = 0;
    tcx_arith_encode_envelope(
        spectrum,
        spectrum_e,
        hm_cfg.index_buffer,
        l_frame,
        l_spec,
        st,
        aqind,
        sq_target_bits,
        sq_q,
        use_hm,
        prm_hm,
        ltp_pitch_lag,
        &mut sq_bits,
        &mut signaling_bits,
        &mut nf_seed,
        shr(st.bwidth, 1), // equivalent to: (st->bwidth_fx > WB)?1:0
    );
    let sq_target_bits = sub(sq_target_bits, signaling_bits);
    prm_target[0] = sq_target_bits;

    NewAriResult {
        sq_bits,
        sq_target_bits,
        nf_seed,
    }
}

/// The tonal side information of the PLC wave adjustment (`enablePlcWaveadjust`): the spectral
/// flatness of the unquantised spectrum, and of the frame as `ShapeSpectrum` measured it
/// (`tcx_cfg.sfm2`), against the thresholds of the frame size.
fn tonal_side_info(st: &mut EncoderState, spectrum: &[i32], l_frame_glob: i16) {
    let sfm = sfm_cal(spectrum, 200.min(l_frame_glob));
    // the reference has one branch for up to 256 lines and another, with the same constants, for
    // 320 and 512
    let (k, k2): (i32, i32) = if sub(l_frame_glob, 256) <= 0
        || sub(l_frame_glob, 320) == 0
        || sub(l_frame_glob, 512) == 0
    {
        (0x3333_3333, 0x0CCC_CCCD)
    } else {
        // FrameSize_Core == 640
        (0x2CCC_CCCD, 0x051E_B852)
    };

    st.tonal_side_info = if l_sub(sfm, k) < 0 { 1 } else { 0 };
    if l_sub(st.tcx_cfg.sfm2, k2) < 0 {
        st.tonal_side_info = 1;
    }
}

/// `HOLE_SIZE_FROM_LTP(gain)`: the noise filling transition width from the LTP gain (Q15).
fn hole_size_from_ltp(gain: i16) -> i16 {
    // 0x6666 -> 2.0*(4.0/0.625) (4Q11)
    add(4, extract_h(l_shr(l_mult0(gain, 0x6666), 10)))
}

/// `QuantizeSpectrum`: quantize the shaped spectrum `spectrum` (exponent `spectrum_e`) of a TCX
/// frame of `l_frame_glob` lines (`l_frame_tcx_glob` at the output rate, `l_spec` coded lines)
/// within `nb_bits` bits: the gain, the lines, the noise level and the harmonic model into `prm`,
/// then the internal TCX decoder's synthesis into `st.buf_synth` at `synth_at` and the overlap
/// memories.
///
/// `a` is the quantized LPC filter, `aqind` the frame-independent quantized LPC the LPC-shaped
/// arithmetic coder renders its envelope from (`NULL` as `None`, which that coder refuses with
/// [`CodecError::Malformed`] before the state is touched), `gainlpc` / `gainlpc_e` the MDCT
/// gains of `ShapeSpectrum`, `tns_index` the entry of `st.tns_data` of this (sub)frame with
/// `f_use_tns` and `tns_size` (the TNS values already in `prm` in front of the harmonic model
/// parameters), and `frame_cnt` the frame counter in the super-frame.
pub fn quantize_spectrum(
    st: &mut EncoderState,
    a: &[i16],
    aqind: Option<&[i16]>,
    gainlpc: &[i16],
    gainlpc_e: &[i16],
    synth_at: usize,
    l_frame_glob: i16,
    l_frame_tcx_glob: i16,
    l_spec: i16,
    nb_bits: i16,
    tcxonly: i8,
    spectrum: &mut [i32],
    spectrum_e: &mut i16,
    tns_index: usize,
    f_use_tns: i8,
    tns_size: i16,
    prm: &mut [i16],
    frame_cnt: i16,
    hm_cfg: &mut ContextHmConfig<'_>,
) -> Result<(), CodecError> {
    if st.tcx_lpc_shaped_ari != 0 && aqind.is_none() {
        return Err(CodecError::Malformed(
            "the LPC-shaped arithmetic coder needs the frame-independent quantized LPC",
        ));
    }

    let mut l_frame = l_frame_glob;
    let mut l_frame_tcx = l_frame_tcx_glob;
    let mut l_spec = l_spec;
    let overlap = st.tcx_cfg.tcx_mdct_window_length;
    let nz = ns2sa_fx2(st.sr_core, N_ZERO_MDCT_NS);
    // Modified the overlap to the delay in case of short blocks
    let mut tcx_offset = st.tcx_cfg.tcx_offset;
    let layout = {
        let ltp = (1 + NOISE_FILL_RANGES) as usize;
        let tns = ltp + LTPSIZE as usize; // prm_tns = prm_ltp + LTPSIZE
        let hm = tns + tns_size.max(0) as usize; // prm_hm = prm_tns + tnsSize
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

    // Unquantized spectrum here
    if st.enable_plc_waveadjust != 0 {
        tonal_side_info(st, spectrum, l_frame_glob);
    }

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

    // Quantization
    let mut sq_at = layout.sq_q;
    let (sq_gain_m, sq_gain_e, sq_bits, sq_target_bits, nf_seed);
    if st.tcx_lpc_shaped_ari == 0 {
        // old arithmetic coder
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
        sq_gain_m = quantized.sq_gain;
        sq_gain_e = quantized.sq_gain_e;
        sq_bits = quantized.sq_bits;
        sq_target_bits = quantized.sq_target_bits;
        nf_seed = quantized.nf_seed;
    } else {
        // low rates: new arithmetic coder
        let quantized = quantize_new_arithmetic(
            st,
            aqind.unwrap_or(&[]),
            gainlpc,
            gainlpc_e,
            spectrum,
            spectrum_e,
            prm,
            &layout,
            hm_cfg,
            l_frame,
            l_spec,
            sq_target_bits_in,
        );
        sq_at = layout.sq_q + 1;
        sq_gain_m = 0x4000;
        sq_gain_e = 1;
        sq_bits = quantized.sq_bits;
        sq_target_bits = quantized.sq_target_bits;
        nf_seed = quantized.nf_seed;
    }

    // Compute optimal TCX gain.
    // initialize LF deemphasis factors in xn_buf
    let mut lf_deemph = [0i16; L_FRAME_PLUS as usize];
    lf_deemph[..l_spec as usize].fill(0x4000);

    if tcxonly == 0 {
        adapt_low_freq_deemph(
            spectrum,
            *spectrum_e,
            st.tcx_lpc_shaped_ari,
            gainlpc,
            gainlpc_e,
            l_frame,
            Some(&mut lf_deemph),
        );
    }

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
        if st.tcx_lpc_shaped_ari != 0 {
            // new arithmetic coder
            let prm_resq = (sq_at as i32 + i32::from(sq_target_bits) - i32::from(res_q_target_bits))
                .max(0) as usize;
            let res_q_bits = tcx_ari_res_q_spec(
                &x_orig,
                x_orig_e,
                hm_cfg.index_buffer,
                spectrum,
                *spectrum_e,
                l_spec,
                gain_tcx,
                gain_tcx_e,
                &mut prm[prm_resq..],
                res_q_target_bits,
                0,
                st.tcx_cfg.sq_rounding,
                &lf_deemph,
            );

            // Transmit zeros when there bits remain after RESQ
            let from = prm_resq + res_q_bits.max(0) as usize;
            let n = sub(res_q_target_bits, res_q_bits).max(0) as usize;
            prm[from..from + n].fill(0);
        } else {
            // old arithmetic coder
            let res_at = sq_at + l_spec as usize;
            let mut res_q_bits = tcx_res_q_gain(
                gain_tcx_opt,
                gain_tcx_opt_e,
                &mut gain_tcx,
                &mut gain_tcx_e,
                &mut prm[res_at..],
                res_q_target_bits,
            );

            let factors: Option<&[i16]> = if tcxonly == 0 { Some(&lf_deemph) } else { None };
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
                factors,
            );
            let _ = res_q_bits;
        }
    }

    // ALFE tcx only bitrates
    if st.tcxonly != 0 && st.tcxltp != 0 && st.tcxltp_gain > 0 && f_use_tns == 0 {
        psych_adapt_low_freq_deemph(spectrum, gainlpc, gainlpc_e, None);
    }

    // TCX SNR for Analysis purposes
    let max_nf_calc_bw =
        noise_filling_size.min(round_word(l_shl(l_mult(st.measured_bw_ratio, l_frame), 1)));

    // Estimate and quantize noise factor
    let mut fac_ns: i16;
    let mut noise_trans_width: i16 = MIN_NOISE_FILLING_HOLE;
    if st.total_brate >= HQ_96K {
        fac_ns = 0;
        prm[1] = 0;
    } else {
        // noise filling start bin
        let mut i = shr(l_frame, 3);
        if high_rate {
            i = idiv1616_u(l_frame, 6);
        }

        if tcxonly != 0 {
            let mut tmp1: i16 = 0;
            if st.tcx_cfg.ctx_hm != 0 && st.last_core != ACELP_CORE && prm[layout.hm] != 0 {
                tmp1 = 10240; // 0.3125f Q15
            }
            noise_trans_width = hole_size_from_ltp(st.tcxltp_gain.max(tmp1));
            if sub(l_frame, shr(st.l_frame, 1)) == 0 {
                // minimum transition for noise filling in TCX-10
                noise_trans_width = 3;
            }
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
        overlap,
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
        tcxonly,
        synth_at,
        tns_index,
        f_use_tns,
    };
    internal_tcx_decoder(st, decoder, spectrum, spectrum_e, prm);

    // Update L_frame_past
    st.l_frame_past = l_frame;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lpc_shaped_coder_without_aqind_is_refused_before_the_state_is_touched() {
        let mut st = Box::new(EncoderState::zeroed());
        st.tcx_lpc_shaped_ari = 1;
        st.noise_level_memory = 9;
        let mut spectrum = vec![0i32; N_MAX as usize];
        let mut spectrum_e = 0;
        let mut prm = vec![0i16; 1500];
        let mut index_buffer = vec![0i16; 4];
        let mut hm_cfg = ContextHmConfig::new(&mut index_buffer);
        let error = quantize_spectrum(
            &mut st,
            &[0i16; 17],
            None,
            &[0i16; 64],
            &[0i16; 64],
            0,
            256,
            256,
            256,
            200,
            0,
            &mut spectrum,
            &mut spectrum_e,
            0,
            0,
            0,
            &mut prm,
            0,
            &mut hm_cfg,
        )
        .expect_err("the coder needs Aqind");
        assert!(matches!(error, CodecError::Malformed(_)));
        assert_eq!(st.noise_level_memory, 9);
    }

    #[test]
    fn the_noise_filling_hole_grows_with_the_ltp_gain() {
        assert_eq!(hole_size_from_ltp(0), 4);
        assert_eq!(hole_size_from_ltp(0x7FFF), 16);
    }

    #[test]
    fn the_tonal_side_info_follows_the_flatness_thresholds() {
        let mut st = Box::new(EncoderState::zeroed());
        // a single peak is far below the flatness threshold: tonal
        let mut spectrum = vec![1i32; 640];
        spectrum[3] = 1 << 24;
        st.tcx_cfg.sfm2 = i32::MAX;
        tonal_side_info(&mut st, &spectrum, 640);
        assert_eq!(st.tonal_side_info, 1);
        // a flat spectrum is not (and neither is SFM2 below its threshold)
        let flat = vec![1000i32; 640];
        tonal_side_info(&mut st, &flat, 640);
        assert_eq!(st.tonal_side_info, 0);
        st.tcx_cfg.sfm2 = 0;
        tonal_side_info(&mut st, &flat, 640);
        assert_eq!(st.tonal_side_info, 1);
    }

    #[test]
    fn the_flatness_of_the_frame_is_tested_against_the_threshold_of_its_size() {
        let flat = vec![1000i32; 640];
        let mut st = Box::new(EncoderState::zeroed());
        // 640 lines: below 0x051EB852 is tonal, from it on is not
        st.tcx_cfg.sfm2 = 0x051E_B851;
        tonal_side_info(&mut st, &flat, 640);
        assert_eq!(st.tonal_side_info, 1);
        st.tcx_cfg.sfm2 = 0x051E_B852;
        tonal_side_info(&mut st, &flat, 640);
        assert_eq!(st.tonal_side_info, 0);
        // up to 512 lines the threshold is 0x0CCCCCCD
        st.tcx_cfg.sfm2 = 0x0CCC_CCCC;
        tonal_side_info(&mut st, &flat[..512], 512);
        assert_eq!(st.tonal_side_info, 1);
        st.tcx_cfg.sfm2 = 0x0CCC_CCCD;
        tonal_side_info(&mut st, &flat[..512], 512);
        assert_eq!(st.tonal_side_info, 0);
    }
}
