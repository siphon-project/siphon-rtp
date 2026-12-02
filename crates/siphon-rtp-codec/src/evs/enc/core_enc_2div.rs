//! TS 26.442 `lib_enc/core_enc_2div.c`: the encoder of a TCX-only frame (the MODE2 rates above
//! 32 kbit/s), the frame being one TCX-20 or two TCX-10 windows (`core_encode_twodiv`): the
//! signal analysis (`core_signal_analysis_high_bitrate`), the LPC quantisation, the spectrum
//! shaping and quantisation of each window with the bit budget of the frame, the memory update
//! and the writing of the parameters (`enc_prm`).
//!
//! `Overflow` / `Carry`: nothing in this file reads either.
//!
//! Dependencies on the LPC quantiser bundle: `lpc_quantization` takes the reference's
//! `nbits_lpc` (two entries for TCX-10 frames) as a single value and `param_lpc` /
//! `bits_param_lpc` as `MODE2_PARAMETERS` arrays (the reference's `NPRM_LPC_NEW` and 10 entries),
//! and `qlpc_avq` (the quantiser these rates select) is not ported, so a frame returns
//! [`CodecError::Unsupported`] from `lpc_quantization` until that bundle lands.

use crate::evs::cnst::{
    FDNS_NPTS, HALF_OVERLAP, L_FRAME, M, MIN_OVERLAP, NPRM_DIV, N_MAX, N_TCX10_MAX,
    PIT_MIN_SHORTER, Q_SCALE, TCX_10, TCX_10_CORE, TCX_20, TCX_20_CORE,
};
use crate::evs::com::ari_hm::ContextHmConfig;
use crate::evs::com::lsf_tools::e_lpc_f_lsp_a_conversion;
use crate::evs::enc::cod_tcx::{coder_tcx_post, quantize_spectrum, shape_spectrum};
use crate::evs::enc::enc_prm::enc_prm;
use crate::evs::enc::ext_sig_ana::core_signal_analysis_high_bitrate;
use crate::evs::enc::lsf_enc::MODE2_PARAMETERS;
use crate::evs::enc::qlpc_stoch::lpc_quantization;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{add, l_shr, round_word, shl, shr, sub};
use crate::itu::stl2009::l_mult0;
use crate::CodecError;

/// What the TCX run of a frame needs from the analysis and the LPC quantisation: the
/// reference's locals of `core_encode_twodiv` that both TCX branches read.
pub struct TwodivFrame<'a> {
    /// `lsf_q`: the quantised LSFs of the frame end
    pub lsf_q: &'a [i16],
    /// `lsp_q`: the quantised LSPs of the frame end
    pub lsp_q: &'a [i16],
    /// `lspmid_q`: the quantised LSPs of the middle of the frame
    pub lspmid_q: &'a [i16],
    /// `nbits_lpc`: the bits of the LPC indices (of both halves for a TCX-10 frame)
    pub nbits_lpc: &'a [i16],
    /// `tnsSize`: the TNS values each window put into `param_core`
    pub tns_size: &'a [i16],
    /// `tnsBits`: the bits of the TNS data of each window
    pub tns_bits: &'a [i16],
    /// `ltpBits`
    pub ltp_bits: i16,
    /// `Aw`: the unquantised weighted LPC of the subframes
    pub aw: &'a [i16],
    /// `*Q_new`
    pub q_new: i16,
    /// `*shift`
    pub shift: i16,
}

/// `Update lsp/lsf memory` of `core_encode_twodiv`, after the TCX run and before the parameters
/// are written.
pub fn core_encode_twodiv_update_lsp_memory(st: &mut EncoderState, frame: &TwodivFrame<'_>) {
    st.lsf_old.copy_from_slice(&frame.lsf_q[..M as usize]);
    st.lsp_old.copy_from_slice(&frame.lsp_q[..M as usize]);
}

/// `Run Two TCX10` of `core_encode_twodiv`: shape both windows' spectra, give each half of the
/// bits left, quantise each (`spectrum` holds the first window, the second `N_TCX10_MAX` lines
/// on, with `spectrum_e`) and update the memories after the frame.
pub fn core_encode_twodiv_two_tcx10(
    st: &mut EncoderState,
    frame: &TwodivFrame<'_>,
    spectrum: &mut [i32],
    spectrum_e: &mut [i16],
    param_core: &mut [i16],
    hm_cfg: &mut [ContextHmConfig<'_>],
) -> Result<(), CodecError> {
    let mut a_q = [0i16; M as usize + 1];
    let mut gainlpc = [[0i16; FDNS_NPTS as usize]; 2];
    let mut gainlpc_e = [[0i16; FDNS_NPTS as usize]; 2];
    let last_ace_mode = st.last_core;

    for n in 0..2usize {
        if n == 0 {
            e_lpc_f_lsp_a_conversion(frame.lspmid_q, &mut a_q, M);
        } else {
            e_lpc_f_lsp_a_conversion(frame.lsp_q, &mut a_q, M);
        }

        // Shape spectrum
        let (l_frame_half, lines_half, f_use_tns) = (
            shr(st.l_frame, 1),
            shr(st.tcx_cfg.tcx_coded_lines, 1),
            st.f_use_tns[n],
        );
        shape_spectrum(
            st,
            &a_q,
            &mut gainlpc[n],
            &mut gainlpc_e[n],
            l_frame_half,
            lines_half,
            &mut spectrum[n * N_TCX10_MAX as usize..],
            f_use_tns,
        );

        st.last_core = st.core;
    }
    st.last_core = last_ace_mode;

    // Calculate target bits
    let mut bits_available = sub(
        sub(
            sub(st.bits_frame_core, frame.nbits_lpc[0]),
            frame.nbits_lpc[1],
        ),
        st.nb_bits_header_tcx,
    );

    // subtract bits for TCX overlap mode (1 bit: full, 2 bits: half or no overlap)
    bits_available = sub(bits_available, 1);
    if sub(st.tcx_cfg.tcx_curr_overlap_mode, HALF_OVERLAP) == 0
        || sub(st.tcx_cfg.tcx_curr_overlap_mode, MIN_OVERLAP) == 0
    {
        bits_available = sub(bits_available, 1);
    }

    bits_available = sub(bits_available, st.h_igf_enc.info_total_bits_written);

    // calculate noise-filling over whole spectrum for TCX10 frames
    st.measured_bw_ratio = 0x4000;

    for n in 0..2usize {
        let mut target_bits = sub(
            shr(sub(add(bits_available, 1), n as i16), 1),
            frame.tns_bits[n],
        );

        if n == 0 {
            target_bits = sub(target_bits, frame.ltp_bits);
        }

        if st.enable_plc_waveadjust != 0 && n != 0 {
            target_bits = sub(target_bits, 1);
        }

        // Run TCX10 encoder
        let half = shr(st.l_frame, 1);
        let (l_frame_tcx_half, lines_half, tcxonly, f_use_tns) = (
            shr(st.l_frame_tcx, 1),
            shr(st.tcx_cfg.tcx_coded_lines, 1),
            st.tcxonly,
            st.f_use_tns[n],
        );
        let synth_at = st.synth + n * half as usize;
        let hm = hm_cfg.get_mut(n).ok_or(CodecError::Malformed(
            "two harmonic model configurations needed",
        ))?;
        quantize_spectrum(
            st,
            &a_q,
            None,
            &gainlpc[n],
            &gainlpc_e[n],
            synth_at,
            half,
            l_frame_tcx_half,
            lines_half,
            target_bits,
            tcxonly,
            &mut spectrum[n * N_TCX10_MAX as usize..],
            &mut spectrum_e[n],
            n,
            f_use_tns,
            frame.tns_size[n],
            &mut param_core[n * NPRM_DIV as usize..],
            n as i16,
            hm,
        )?;

        // Update tcx overlap mode
        if n > 0 || st.tcxonly == 0 {
            st.tcx_cfg.tcx_last_overlap_mode = st.tcx_cfg.tcx_curr_overlap_mode;
        }
    }

    coder_tcx_post(st, &a_q, frame.aw, frame.q_new, frame.shift);
    Ok(())
}

/// `Run One TCX20` of `core_encode_twodiv`: shape the spectrum, quantise it with the bits left
/// after the header, LPC, TNS, LTP and IGF, and update the memories after the frame.
pub fn core_encode_twodiv_one_tcx20(
    st: &mut EncoderState,
    frame: &TwodivFrame<'_>,
    spectrum: &mut [i32],
    spectrum_e: &mut [i16],
    param_core: &mut [i16],
    hm_cfg: &mut ContextHmConfig<'_>,
) -> Result<(), CodecError> {
    let mut a_q = [0i16; M as usize + 1];
    let mut gainlpc = [0i16; FDNS_NPTS as usize];
    let mut gainlpc_e = [0i16; FDNS_NPTS as usize];

    e_lpc_f_lsp_a_conversion(frame.lsp_q, &mut a_q, M);

    let (l_frame, lines, f_use_tns) = (st.l_frame, st.tcx_cfg.tcx_coded_lines, st.f_use_tns[0]);
    shape_spectrum(
        st,
        &a_q,
        &mut gainlpc,
        &mut gainlpc_e,
        l_frame,
        lines,
        spectrum,
        f_use_tns,
    );

    // Calculate target bits
    let mut target_bits = sub(
        sub(
            sub(
                sub(st.bits_frame_core, frame.tns_bits[0]),
                frame.nbits_lpc[0],
            ),
            st.nb_bits_header_tcx,
        ),
        frame.ltp_bits,
    );
    // subtract bits for TCX overlap mode (1 bit: full, 2 bits: half or no overlap)
    target_bits = sub(target_bits, 1);
    if sub(st.tcx_cfg.tcx_curr_overlap_mode, HALF_OVERLAP) == 0
        || sub(st.tcx_cfg.tcx_curr_overlap_mode, MIN_OVERLAP) == 0
    {
        target_bits = sub(target_bits, 1);
    }

    target_bits = sub(target_bits, st.h_igf_enc.info_total_bits_per_frame_written);

    if st.enable_plc_waveadjust != 0 {
        target_bits = sub(target_bits, 1);
    }

    let (l_frame_tcx, tcxonly, synth_at) = (st.l_frame_tcx, st.tcxonly, st.synth);
    quantize_spectrum(
        st,
        &a_q,
        None,
        &gainlpc,
        &gainlpc_e,
        synth_at,
        l_frame,
        l_frame_tcx,
        lines,
        target_bits,
        tcxonly,
        spectrum,
        &mut spectrum_e[0],
        0,
        f_use_tns,
        frame.tns_size[0],
        param_core,
        0,
        hm_cfg,
    )?;

    coder_tcx_post(st, &a_q, frame.aw, frame.q_new, frame.shift);
    Ok(())
}

/// `core_encode_twodiv`: encode the TCX-only frame of `new_samples` (`coder_type`, the open-loop
/// pitch `pitch` and gains `voicing` of the three searches, `aw` the weighted LPC of the
/// subframes); `q_new` and `shift` are the scalings the analysis found.
///
/// # Errors
/// [`CodecError::Unsupported`] naming the reference function of the LPC quantiser or of the
/// parameter writer for the algebraic quantiser (see the module), [`CodecError::Malformed`]
/// where the reference asserts.
pub fn core_encode_twodiv(
    new_samples: &[i16],
    st: &mut EncoderState,
    coder_type: i16,
    pitch: &[i16],
    voicing: &[i16],
    aw: &mut [i16],
    q_new: &mut i16,
    shift: &mut i16,
) -> Result<(), CodecError> {
    let mut lsp_new = [0i16; M as usize];
    let mut lsp_mid = [0i16; M as usize];
    let mut lsf_q = [0i16; M as usize];
    let mut lsp_q = [0i16; M as usize];
    let mut lspmid_q = [0i16; M as usize];
    let mut param_lpc = [0i16; MODE2_PARAMETERS];
    let mut nbits_lpc = [0i16; 2];
    let mut param_core = [0i16; 2 * NPRM_DIV as usize];
    let mut tns_size = [0i16; 2]; // number of tns parameters put into prm
    let mut tns_bits = [0i16; 2]; // number of tns bits in the frame
    let mut ltp_bits: i16 = 0;
    let mut spectrum = [0i32; N_MAX as usize]; // MDCT spectrum
    let mut spectrum_e = [0i16; 2];
    let mut index_buffer = [0i16; 2 * (N_MAX as usize / 2 + 1)];
    let mut bits_param_lpc = [0i16; MODE2_PARAMETERS];
    let mut no_param_lpc: i16 = 0;
    let mut t_op = [0i16; 3];

    for i in 0..3 {
        t_op[i] = pitch[i];

        // check minimum pitch for quantization
        if sub(t_op[i], PIT_MIN_SHORTER) < 0 {
            t_op[i] = shl(t_op[i], 1);
        }

        // convert pitch values to core sampling-rate
        if sub(st.l_frame, L_FRAME) != 0 {
            // T_op[i] = (short)(T_op[i] * (float)st->L_frame_fx/(float)L_FRAME + 0.5f);
            t_op[i] = round_word(l_shr(l_mult0(t_op[i], st.l_frame), 8 - 16));
        }
    }

    // the reference asserts tcxMode == TCX_20 || tcxMode == TCX_10
    if st.tcx_mode != TCX_20 && st.tcx_mode != TCX_10 {
        return Err(CodecError::Malformed(
            "TCX mode is neither TCX-20 nor TCX-10",
        ));
    }

    // TCX20/TCX10 switching decision
    st.core = TCX_10_CORE;
    if sub(st.tcx_mode, TCX_20) == 0 {
        st.core = TCX_20_CORE;
    }

    // Core Signal Analysis: MDCT, TNS, LPC analysis
    let (l_frame, l_frame_tcx) = (st.l_frame, st.l_frame_tcx);
    core_signal_analysis_high_bitrate(
        st,
        new_samples,
        &t_op,
        voicing,
        pitch,
        &mut lsp_new,
        &mut lsp_mid,
        &mut tns_size,
        &mut tns_bits,
        &mut param_core,
        &mut ltp_bits,
        l_frame,
        l_frame_tcx,
        &mut spectrum,
        &mut spectrum_e,
        q_new,
    );

    // LPC Quantization
    let (core, lpc_quantization_mode, narrow_band) = (st.core, st.lpc_quantization, st.narrow_band);
    lpc_quantization(
        st,
        core,
        lpc_quantization_mode,
        &lsp_new,
        &lsp_mid,
        &mut lsp_q,
        &mut lsf_q,
        &mut lspmid_q,
        None,
        narrow_band,
        coder_type,
        0,
        &mut param_lpc,
        &mut nbits_lpc[0],
        &mut bits_param_lpc,
        &mut no_param_lpc,
        add(*q_new, Q_SCALE - 2),
    )?;

    // Rate switching
    if st.rate_switching_reset != 0 {
        st.lsp_old = lsp_q;
        st.lsf_old = lsf_q;
    }

    let frame = TwodivFrame {
        lsf_q: &lsf_q,
        lsp_q: &lsp_q,
        lspmid_q: &lspmid_q,
        nbits_lpc: &nbits_lpc,
        tns_size: &tns_size,
        tns_bits: &tns_bits,
        ltp_bits,
        aw,
        q_new: *q_new,
        shift: *shift,
    };

    if sub(st.core, TCX_10_CORE) == 0 {
        // Run Two TCX10
        let (buffer0, buffer1) = index_buffer.split_at_mut(N_MAX as usize / 2 + 1);
        let mut hm_cfg = [ContextHmConfig::new(buffer0), ContextHmConfig::new(buffer1)];
        core_encode_twodiv_two_tcx10(
            st,
            &frame,
            &mut spectrum,
            &mut spectrum_e,
            &mut param_core,
            &mut hm_cfg,
        )?;

        core_encode_twodiv_update_lsp_memory(st, &frame);

        // Generate Bitstream
        enc_prm(
            coder_type,
            &mut param_core,
            &param_lpc,
            st,
            l_frame,
            &mut hm_cfg[..],
            &bits_param_lpc,
            no_param_lpc,
        )?;
    } else {
        // Run One TCX20: the harmonic model configurations share one buffer in the reference,
        // of which the first reaches into the second's half
        let mut hm_cfg = ContextHmConfig::new(&mut index_buffer);
        core_encode_twodiv_one_tcx20(
            st,
            &frame,
            &mut spectrum,
            &mut spectrum_e,
            &mut param_core,
            &mut hm_cfg,
        )?;

        core_encode_twodiv_update_lsp_memory(st, &frame);

        // Generate Bitstream
        enc_prm(
            coder_type,
            &mut param_core,
            &param_lpc,
            st,
            l_frame,
            &mut hm_cfg,
            &bits_param_lpc,
            no_param_lpc,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tcx_mode_that_is_neither_tcx20_nor_tcx10_is_refused_before_the_state_is_touched() {
        let mut st = Box::new(EncoderState::zeroed());
        st.tcx_mode = 0;
        st.core = 7;
        let (mut q_new, mut shift) = (0, 0);
        let result = core_encode_twodiv(
            &[0; 320],
            &mut st,
            0,
            &[0; 3],
            &[0; 3],
            &mut [0; 96],
            &mut q_new,
            &mut shift,
        );
        assert!(matches!(result, Err(CodecError::Malformed(_))));
        assert_eq!(st.core, 7);
    }

    #[test]
    fn the_lsp_memory_takes_the_quantised_vectors() {
        let mut st = Box::new(EncoderState::zeroed());
        let lsf_q: Vec<i16> = (0..M).collect();
        let lsp_q: Vec<i16> = (100..100 + M).collect();
        let frame = TwodivFrame {
            lsf_q: &lsf_q,
            lsp_q: &lsp_q,
            lspmid_q: &[0; 16],
            nbits_lpc: &[0; 2],
            tns_size: &[0; 2],
            tns_bits: &[0; 2],
            ltp_bits: 0,
            aw: &[],
            q_new: 0,
            shift: 0,
        };
        core_encode_twodiv_update_lsp_memory(&mut st, &frame);
        assert_eq!(st.lsf_old[..], lsf_q[..]);
        assert_eq!(st.lsp_old[..], lsp_q[..]);
    }
}
