//! TS 26.442 `lib_enc/core_enc_ol.c`: the open-loop core encoder of the LPD core
//! ([`core_encode_openloop`]) and the ACELP / TCX20 switching of the MODE1 frames that go to TCX
//! ([`core_acelp_tcx20_switching`]).
//!
//! What phase "b" (EVS 13.2 kbit/s, TCX20 selected from MODE1) executes is ported: the LPC
//! quantisation, the TCX20 encoder (`coder_tcx`, `coder_tcx_post`, the guided PLC side), the LSF
//! memory update and `enc_prm`. A path that needs a function nobody has ported returns
//! [`CodecError::Unsupported`] naming it before the state is touched: the ACELP core of MODE2
//! (`coder_acelp`, `bass_pf_enc`), the channel-aware partial copy (`coder_acelp_rf`,
//! `BITS_ALLOC_*_config_rf`, `closest_centroid_rf`), the DTX updates (`dtx_hangover_control_fx`),
//! the TCX-only LPC (`Q_lsf_tcxlpc`) and, in `core_acelp_tcx20_switching`, the SNR based
//! ACELP / TCX20 decision of MODE2.
//!
//! `Overflow` and `Carry`: nothing here reads them.

use crate::evs::cnst::{
    ACELP_CORE, AUDIO, HALF_OVERLAP, LTPSIZE, L_FILT16K, L_FRAME16K, L_SUBFR, M, MIN_OVERLAP,
    MODE1, NB_SUBFR16K, NOISE_FILL_RANGES, NPRM_DIV, N_MAX, PIT_MIN_SHORTER, Q_SCALE, TCX_20,
    TCX_20_CORE, VOICED,
};
use crate::evs::com::ari_hm::ContextHmConfig;
use crate::evs::com::lpc_tools::{e_lpc_int_lpc_tcx, e_lpc_lsp_unweight};
use crate::evs::com::lsf_tools::{e_lpc_f_lsp_a_conversion, lsf_stab};
use crate::evs::enc::cod_tcx::{coder_tcx, coder_tcx_post};
use crate::evs::enc::decision_matrix_enc::signalling_mode1_tcx20_enc;
use crate::evs::enc::enc_prm::enc_prm;
use crate::evs::enc::guided_plc_enc::{encoder_side_loss_simulation, gplc_tcx_enc_setup};
use crate::evs::enc::lsf_enc::MODE2_PARAMETERS;
use crate::evs::enc::pitch_ol::pitch_doubling_det;
use crate::evs::enc::qlpc_stoch::lpc_quantization;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::tcx_ltp_enc::tcx_ltp_encode;
use crate::evs::rom::FRAMESIZECONFIG;
use crate::itu::basic_ops::{add, mult_r, shl, sub};
use crate::CodecError;

const NEEDS_MODE2_ACELP: &str =
    "core_encode_openloop with the ACELP core needs coder_acelp, bass_pf_enc and the MODE2 ACELP updates";
const NEEDS_RF: &str =
    "core_encode_openloop in channel-aware mode needs coder_acelp_rf, BITS_ALLOC_ACELP_config_rf, BITS_ALLOC_TCX_config_rf and closest_centroid_rf";
const NEEDS_DTX: &str = "core_encode_openloop with DTX needs dtx_hangover_control_fx";
const NEEDS_TCX_LPC: &str = "core_encode_openloop with the TCX-only LPC needs Q_lsf_tcxlpc";
const NEEDS_SNR_SWITCHING: &str =
    "core_acelp_tcx20_switching in MODE2 needs the TCX SNR estimate of the ACELP / TCX20 decision";

/// `core_acelp_tcx20_switching`: the open-loop pitch values are converted to the core rate, a
/// narrow-band frame looks for a pitch at a fraction of the lag, the TCX LTP is analysed and, when
/// the frame comes from MODE1 (`mdct_sw == MODE1`), the TCX20 core is forced.
///
/// The decision between ACELP and TCX20 of MODE2 frames (the TCX SNR estimate) is not ported:
/// such a frame returns [`CodecError::Unsupported`] before the state is touched.
pub fn core_acelp_tcx20_switching(
    st: &mut EncoderState,
    pitch: &mut [i16],
    pitch_fr: &mut [i16],
    voicing_fr: &mut [i16],
    lsp_mid: &[i16],
    curr_flatness: i16,
) -> Result<(), CodecError> {
    if sub(st.mdct_sw, MODE1) != 0 {
        return Err(CodecError::Unsupported(NEEDS_SNR_SWITCHING));
    }

    // Check minimum pitch for quantization
    for value in pitch.iter_mut().take(3) {
        let mut tmp16 = *value;
        // check minimum pitch for quantization
        if sub(tmp16, PIT_MIN_SHORTER) < 0 {
            tmp16 = shl(tmp16, 1);
        }

        // convert pitch values to 16kHz domain
        let s = mult_r(tmp16, 8192 /* 0.25f Q15 */);
        if sub(st.l_frame, L_FRAME16K) == 0 {
            // pitch[i] = (short)(pitch[i] * 1.25f + 0.5f);
            tmp16 = add(tmp16, s);
        }
        *value = tmp16;
    }
    if st.narrow_band != 0 {
        pitch_doubling_det(
            &st.buf_wspeech_enc,
            st.wspeech_enc,
            pitch,
            pitch_fr,
            voicing_fr,
        );
    }

    let mut a_q_tcx = [0i16; (NB_SUBFR16K as usize + 1) * (M as usize + 1)];
    e_lpc_f_lsp_a_conversion(lsp_mid, &mut a_q_tcx, M);

    // LTP
    let lookahead = usize::try_from(st.encoder_lookahead_enc).unwrap_or(0);
    let (tcxltp, tcxonly) = (st.tcxltp, st.tcxonly);
    let (l_frame, last_core) = (st.l_frame, st.last_core);
    let (speech_at, speech_ltp_at, wsp_at) = (
        st.speech_enc + lookahead,
        st.speech_ltp + lookahead,
        st.wspeech_enc + lookahead,
    );
    let (pit_min, pit_fr1, pit_fr2, pit_max, pit_res_max) = (
        st.pit_min,
        st.pit_fr1,
        st.pit_fr2,
        st.pit_max,
        st.pit_res_max,
    );
    tcx_ltp_encode(
        st,
        tcxltp,
        tcxonly,
        TCX_20,
        l_frame,
        L_SUBFR,
        speech_at,
        speech_ltp_at,
        wsp_at,
        pitch[1],
        last_core,
        pit_min,
        pit_fr1,
        pit_fr2,
        pit_max,
        pit_res_max,
        0,
        Some(&a_q_tcx),
        M,
    );

    // Force TCX when TCX20 in MODE1 is selected
    st.core = TCX_20_CORE;

    // Fixed Decision (using -C)
    if st.acelp_enabled != 0 && st.tcx20_enabled == 0 {
        st.core = ACELP_CORE;
    }
    if st.acelp_enabled == 0 && st.tcx20_enabled != 0 {
        st.core = TCX_20_CORE;
    }

    st.prev_temp_flatness = curr_flatness;
    Ok(())
}

/// The core-encoder inputs of `core_encode_openloop` that are not the state.
pub struct OpenLoopInput<'a> {
    pub coder_type: i16,
    /// `pitch`: open-loop pitch values for quantization.
    pub pitch: &'a [i16],
    /// `voicing`: open-loop pitch gains.
    pub voicing: &'a [i16],
    /// `Aw`: weighted `A(z)` unquantized for the subframes.
    pub aw: &'a [i16],
    pub lsp_new: &'a [i16],
    pub lsp_mid: &'a [i16],
    pub vad_hover_flag: i16,
    pub vad_flag_dtx: i16,
    pub q_new: i16,
    pub shift: i16,
}

/// `core_encode_openloop`: the open-loop encoder of the LPD core for a TCX20 frame (LPC
/// quantisation, `coder_tcx`, memory updates, the bits of the frame).
///
/// # Errors
/// [`CodecError::Unsupported`], before anything is touched, for the paths listed in the module.
pub fn core_encode_openloop(
    st: &mut EncoderState,
    input: &OpenLoopInput<'_>,
) -> Result<(), CodecError> {
    if st.core == ACELP_CORE {
        return Err(CodecError::Unsupported(NEEDS_MODE2_ACELP));
    }
    if st.rf_mode != 0 {
        return Err(CodecError::Unsupported(NEEDS_RF));
    }
    if st.opt_dtx_on != 0 {
        return Err(CodecError::Unsupported(NEEDS_DTX));
    }
    if st.enable_tcx_lpc != 0 {
        return Err(CodecError::Unsupported(NEEDS_TCX_LPC));
    }
    let coder_type = input.coder_type;
    let (q_new, shift) = (input.q_new, input.shift);

    let mut lsf_q = [0i16; M as usize];
    let mut lsp_q = [0i16; M as usize];
    let mut lspmid_q = [0i16; M as usize];
    let mut lspq_ind = [0i16; M as usize];
    let mut a_q_ind = [0i16; M as usize + 1];
    let mut a_q = [0i16; NB_SUBFR16K as usize * (M as usize + 1)];
    let mut param_lpc = [0i16; MODE2_PARAMETERS];
    let mut bits_param_lpc = [0i16; MODE2_PARAMETERS];
    let mut nbits_lpc: i16 = 0;
    let mut no_param_lpc: i16 = 0;
    let mut param_core = [0i16; 2 * NPRM_DIV as usize];
    let mut spectrum_long = [0i32; N_MAX as usize];
    let mut spectrum_long_e: i16 = 0;
    let mut index_buffer = [0i16; N_MAX as usize + 1];
    let mut hm_cfg = ContextHmConfig::new(&mut index_buffer);

    // copy primary memories to use later during partial copy assembly
    // back up syn2 mem
    st.rf_mem_syn2 = st.lp_dmem.mem_syn2;
    // back up LPD mem_w0 target generation memory
    st.rf_mem_w0 = st.lp_dmem.mem_w0;
    // back up clip gain memory
    st.rf_clip_var = st.clip_var;
    // back up tilt code
    st.rf_tilt_code = st.lp_dmem.tilt_code;
    // back up dispMem
    st.rf_dm.prev_state = st.dm.prev_state;
    st.rf_dm.prev_gain_code = st.dm.prev_gain_code;
    st.rf_dm.prev_gain_pit = st.dm.prev_gain_pit;
    // back up gc_threshold for noise addition
    st.rf_gc_threshold = st.lp_dmem.gc_threshold;

    // initialization
    let ltp = st.tcxltp_param;
    let ltp_at = 1 + NOISE_FILL_RANGES as usize;
    param_core[ltp_at..ltp_at + LTPSIZE as usize].copy_from_slice(&ltp);

    // LPC Quantization
    st.acelp_cfg.mid_lpc = st.acelp_cfg.mid_lpc_enable;
    if sub(st.lpc_quantization, 1) == 0 && sub(coder_type, VOICED) == 0 {
        st.acelp_cfg.mid_lpc = 0;
    }

    // `core == ACELP_CORE || !enableTcxLpc` holds: the TCX-only LPC is refused above
    if st.env_weighted != 0 {
        // Unweight the envelope
        let lsp_old = st.lsp_old;
        let mut lsf_old = st.lsf_old;
        let mut lsp_unweighted = [0i16; M as usize];
        e_lpc_lsp_unweight(&lsp_old, &mut lsp_unweighted, &mut lsf_old, st.inv_gamma, M);
        st.lsp_old = lsp_unweighted;
        st.lsf_old = lsf_old;
        st.env_weighted = 0;
    }

    let (lpc_quantization_mode, narrow_band, mid_lpc) =
        (st.lpc_quantization, st.narrow_band, st.acelp_cfg.mid_lpc);
    // the core is TCX_20: the LPC coder type is AUDIO
    lpc_quantization(
        st,
        st.core,
        lpc_quantization_mode,
        input.lsp_new,
        input.lsp_mid,
        &mut lsp_q,
        &mut lsf_q,
        &mut lspmid_q,
        Some(&mut lspq_ind),
        narrow_band,
        AUDIO,
        mid_lpc,
        &mut param_lpc,
        &mut nbits_lpc,
        &mut bits_param_lpc,
        &mut no_param_lpc,
        add(q_new, Q_SCALE - 2),
    )?;

    // Rate switching: reset
    if st.rate_switching_reset != 0 {
        st.lsp_old = lsp_q;
        st.lsf_old = lsf_q;
        lspmid_q = lsp_q;
    }

    let stab_fac = lsf_stab(&lsf_q, &st.lsf_old, 0, st.l_frame);

    // Run TCX20
    if sub(st.core, TCX_20_CORE) == 0 {
        e_lpc_int_lpc_tcx(&st.lsp_old, &lsp_q, &mut a_q);

        if st.tcx_lpc_shaped_ari != 0 {
            e_lpc_f_lsp_a_conversion(&lspq_ind, &mut a_q_ind, M);
        }

        // Calculate target bits
        let mut target_bits = sub(sub(st.bits_frame_core, nbits_lpc), st.nb_bits_header_tcx);

        if sub(st.mdct_sw, MODE1) == 0 {
            // Account for core mode signaling bits difference: bandwidth and ACELP/TCX signaling
            // bit are replaced
            let bandwidth_bits = FRAMESIZECONFIG
                .get(usize::try_from(st.frame_size_index).unwrap_or(usize::MAX))
                .ok_or(CodecError::Malformed("frame size index out of range"))?
                .bandwidth_bits;
            let signalling = signalling_mode1_tcx20_enc(st, false)?;
            target_bits = add(
                target_bits,
                sub(add(i16::from(bandwidth_bits), 1), signalling),
            );
        } else if sub(st.mdct_sw_enable, crate::evs::cnst::MODE2) == 0 {
            target_bits = sub(target_bits, 1);
        }

        if st.plc_ext.enable_gplc != 0 {
            target_bits = sub(target_bits, st.plc_ext.n_bits);
        }

        // subtract bits for TCX overlap mode (1 bit: full, 2 bits: half or no overlap)
        target_bits = sub(target_bits, 1);
        if sub(st.tcx_cfg.tcx_curr_overlap_mode, HALF_OVERLAP) == 0
            || sub(st.tcx_cfg.tcx_curr_overlap_mode, MIN_OVERLAP) == 0
        {
            target_bits = sub(target_bits, 1);
        }

        target_bits = sub(target_bits, st.tcxltp_bits);

        let (l_frame, l_frame_tcx, coded_lines, tcxonly) = (
            st.l_frame,
            st.l_frame_tcx,
            st.tcx_cfg.tcx_coded_lines,
            st.tcxonly,
        );
        coder_tcx(
            st,
            0,
            &a_q,
            l_frame,
            l_frame_tcx,
            coded_lines,
            target_bits,
            tcxonly,
            &mut spectrum_long,
            &mut spectrum_long_e,
            &mut param_core,
            &mut hm_cfg,
        )?;

        coder_tcx_post(st, &a_q, input.aw, q_new, shift);

        st.plc_ext.lp_dmem = true;

        gplc_tcx_enc_setup(st, q_new);

        let lsf_q_copy = lsf_q;
        encoder_side_loss_simulation(st, &lsf_q_copy, stab_fac, 1, st.l_frame);
    }

    // Update lsp/lsf memory
    st.lspold_enc.copy_from_slice(&input.lsp_new[..M as usize]);

    // `enableTcxLpc` is off: update ISP/ISF memory
    st.lsf_old = lsf_q;
    st.lsp_old = lsp_q;

    // Adaptive Bass Post-filter: TCX mode (the ACELP estimate is refused above)
    st.mem_bpf.noise_buf = [0; 2 * L_FILT16K as usize];
    st.mem_bpf.error_buf = [0; L_FILT16K as usize];
    st.bpf_gain_param = 0;

    // Generate Bitstream
    enc_prm(
        coder_type,
        &mut param_core,
        &param_lpc,
        st,
        st.l_frame,
        &mut hm_cfg,
        &bits_param_lpc,
        no_param_lpc,
    )?;
    let _ = (
        input.pitch,
        input.voicing,
        input.vad_hover_flag,
        input.vad_flag_dtx,
        lspmid_q,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_acelp_core_of_mode2_is_refused_before_the_state_is_touched() {
        let mut st = Box::new(EncoderState::zeroed());
        st.core = ACELP_CORE;
        st.rf_mem_w0 = 5;
        st.lp_dmem.mem_w0 = 9;
        let input = OpenLoopInput {
            coder_type: 0,
            pitch: &[0; 3],
            voicing: &[0; 3],
            aw: &[0; 85],
            lsp_new: &[0; 16],
            lsp_mid: &[0; 16],
            vad_hover_flag: 0,
            vad_flag_dtx: 0,
            q_new: 0,
            shift: 0,
        };
        assert!(matches!(
            core_encode_openloop(&mut st, &input),
            Err(CodecError::Unsupported(text)) if text.contains("coder_acelp")
        ));
        assert_eq!(st.rf_mem_w0, 5);
    }

    #[test]
    fn channel_aware_dtx_and_tcx_lpc_frames_are_refused() {
        let input = OpenLoopInput {
            coder_type: 0,
            pitch: &[0; 3],
            voicing: &[0; 3],
            aw: &[0; 85],
            lsp_new: &[0; 16],
            lsp_mid: &[0; 16],
            vad_hover_flag: 0,
            vad_flag_dtx: 0,
            q_new: 0,
            shift: 0,
        };
        for (needle, set) in [
            ("coder_acelp_rf", 0),
            ("dtx_hangover_control_fx", 1),
            ("Q_lsf_tcxlpc", 2),
        ] {
            let mut st = Box::new(EncoderState::zeroed());
            st.core = TCX_20_CORE;
            match set {
                0 => st.rf_mode = 1,
                1 => st.opt_dtx_on = 1,
                _ => st.enable_tcx_lpc = 1,
            }
            assert!(matches!(
                core_encode_openloop(&mut st, &input),
                Err(CodecError::Unsupported(text)) if text.contains(needle)
            ));
        }
    }

    #[test]
    fn the_snr_switching_of_mode2_is_refused_before_the_state_is_touched() {
        let mut st = Box::new(EncoderState::zeroed());
        st.mdct_sw = 0;
        st.core = ACELP_CORE;
        let mut pitch = [20i16, 20, 20];
        assert!(matches!(
            core_acelp_tcx20_switching(&mut st, &mut pitch, &mut [0; 4], &mut [0; 4], &[0; 16], 0),
            Err(CodecError::Unsupported(_))
        ));
        assert_eq!(pitch, [20, 20, 20]);
        assert_eq!(st.core, ACELP_CORE);
    }

    #[test]
    fn a_mode1_switch_forces_tcx20_and_converts_the_pitch_to_the_core_rate() {
        let mut st = Box::new(EncoderState::zeroed());
        st.mdct_sw = MODE1;
        st.l_frame = L_FRAME16K;
        st.core = ACELP_CORE;
        let mut pitch = [100i16, 20, 40];
        core_acelp_tcx20_switching(&mut st, &mut pitch, &mut [0; 4], &mut [0; 4], &[0; 16], 77)
            .expect("switching");
        assert_eq!(st.core, TCX_20_CORE);
        assert_eq!(st.prev_temp_flatness, 77);
        // 100 * 1.25 (mult_r of the quarter rounds 25), 20 doubled to 40 then * 1.25, 40 * 1.25
        assert_eq!(pitch, [125, 50, 50]);
    }
}
