//! TS 26.442 `lib_enc/core_enc_ol.c`: the open-loop core encoder of the LPD core
//! ([`core_encode_openloop`]) and the ACELP / TCX20 switching of the MODE1 frames that go to TCX
//! ([`core_acelp_tcx20_switching`]).
//!
//! Everything the MODE2 rates and the MODE1 TCX20 frames execute is ported: the LPC quantisation
//! (algebraic, stochastic and the TCX-only LPC), the ACELP core (`coder_acelp`, `bass_pf_enc`),
//! the TCX20 encoder (`coder_tcx`, `coder_tcx_post`, the guided PLC side), the LSF memory update,
//! `enc_prm`, the DTX updates (the CNG parameters and the hangover control) and the SNR based
//! ACELP / TCX20 decision of `core_acelp_tcx20_switching`. A path that needs a function nobody has
//! ported returns [`CodecError::Unsupported`] naming it before the state is touched: the
//! channel-aware partial copy (`coder_acelp_rf`, `BITS_ALLOC_*_config_rf`, `closest_centroid_rf`).
//!
//! `Overflow` and `Carry`: nothing here reads them.

mod snr_switching;

use crate::evs::cnst::{
    ACELP_CORE, ALDO_WINDOW, AUDIO, ENC, HALF_OVERLAP, HO_HIST_SIZE, INT_FS_FX, LTPSIZE, L_EXC_MEM,
    L_FILT16K, L_FRAME, L_FRAME16K, L_LP, L_SUBFR, M, MIDLSF_NBITS, MIN_OVERLAP, MODE1, NB,
    NB_SUBFR16K, NOISE_FILL_RANGES, NPRM_DIV, N_MAX, PIT_MIN_SHORTER, Q_SCALE, TCXLPC_IND_NUMBITS,
    TCXLPC_NUMBITS, TCX_20, TCX_20_CORE, VOICED,
};
use crate::evs::com::ari_hm::ContextHmConfig;
use crate::evs::com::cng_exc::cng_params_upd;
use crate::evs::com::int_lsp::{int_lsp, int_lsp4};
use crate::evs::com::lag_wind::{lag_wind, LAGW_WEAK};
use crate::evs::com::lpc_tools::{autocorr, e_lpc_int_lpc_tcx, e_lpc_lev_dur, e_lpc_lsp_unweight};
use crate::evs::com::lsf_tools::{
    e_lpc_a_lsp_conversion, e_lpc_f_lsp_a_conversion, e_lpc_lsf_lsp_conversion,
    e_lpc_lsp_lsf_conversion, lsf_stab, lsf_update_memory, tcxlpc_get_cdk,
};
use crate::evs::com::preemph::e_util_f_preemph2;
use crate::evs::com::residu::residu3;
use crate::evs::com::swb_tbe_com::get_tbe_bits;
use crate::evs::com::weight_a::weight_a;
use crate::evs::enc::bass_psfilter_enc::bass_pf_enc;
use crate::evs::enc::cod_ace::coder_acelp;
use crate::evs::enc::cod_tcx::{coder_tcx, coder_tcx_post};
use crate::evs::enc::decision_matrix_enc::signalling_mode1_tcx20_enc;
use crate::evs::enc::dtx::dtx_hangover_control;
use crate::evs::enc::enc_prm::enc_prm;
use crate::evs::enc::gp_clip::gp_clip_test_lsf;
use crate::evs::enc::guided_plc_enc::{
    enc_side_spec_pow_diffuse_detector, encoder_side_loss_simulation, gplc_tcx_enc_setup,
    update_spec_pow_diffuse_idx,
};
use crate::evs::enc::lsf_enc::MODE2_PARAMETERS;
use crate::evs::enc::lsf_msvq_ma_enc::q_lsf_tcxlpc;
use crate::evs::enc::pitch_ol::pitch_doubling_det;
use crate::evs::enc::qlpc_avq::NPRM_LPC_NEW;
use crate::evs::enc::qlpc_stoch::lpc_quantization;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::swb_tbe_enc::tbe_reset_enc;
use crate::evs::enc::tcx_ltp_enc::tcx_ltp_encode;
use crate::evs::rom::{ASSYM_WINDOW_W16FX, FRAMESIZECONFIG, INTERPOL_FRAC_FX};
use crate::itu::basic_ops::{add, mult_r, shl, sub};
use crate::CodecError;

const NEEDS_RF: &str =
    "core_encode_openloop in channel-aware mode needs coder_acelp_rf, BITS_ALLOC_ACELP_config_rf, BITS_ALLOC_TCX_config_rf and closest_centroid_rf";

/// The frame inputs of `core_acelp_tcx20_switching` that are not the state.
pub struct SwitchingInput {
    pub vad_flag: i16,
    pub sp_aud_decision0: i16,
    pub non_sta_x: i16,
    pub curr_flatness: i16,
    pub stab_fac: i16,
    pub q_new: i16,
    pub shift: i16,
}

/// `core_acelp_tcx20_switching`: the open-loop pitch values are converted to the core rate, a
/// narrow-band frame looks for a pitch at a fraction of the lag, the TCX LTP is analysed and the
/// core is chosen: TCX20 is forced when the frame comes from MODE1 (`mdct_sw == MODE1`), a MODE2
/// frame goes through the SNR estimate of both cores.
///
/// # Errors
/// `Malformed` for a frame geometry the reference would index out of its buffers with.
pub fn core_acelp_tcx20_switching(
    st: &mut EncoderState,
    pitch: &mut [i16],
    pitch_fr: &mut [i16],
    voicing_fr: &mut [i16],
    lsp_mid: &[i16],
    input: &SwitchingInput,
) -> Result<(), CodecError> {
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

    if sub(st.mdct_sw, MODE1) == 0 {
        // Force TCX when TCX20 in MODE1 is selected
        st.core = TCX_20_CORE;
    } else {
        snr_switching::decide_core(
            st,
            &snr_switching::SnrInput {
                vad_flag: input.vad_flag,
                sp_aud_decision0: input.sp_aud_decision0,
                non_sta_x: input.non_sta_x,
                pitch_fr,
                voicing_fr,
                curr_flatness: input.curr_flatness,
                a_q_tcx: &a_q_tcx,
                stab_fac: input.stab_fac,
                q_new: input.q_new,
                shift: input.shift,
            },
        )?;
    }

    // Fixed Decision (using -C)
    if st.acelp_enabled != 0 && st.tcx20_enabled == 0 {
        st.core = ACELP_CORE;
    }
    if st.acelp_enabled == 0 && st.tcx20_enabled != 0 {
        st.core = TCX_20_CORE;
    }

    st.prev_temp_flatness = input.curr_flatness;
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

/// The buffers `core_encode_openloop` writes besides the state (`pitch_buf`, `voice_factors`,
/// `ptr_bwe_exc`; `bwe_exc_at` is the index `ptr_bwe_exc` points at, the excitation before it is
/// read).
pub struct OpenLoopBuffers<'a> {
    pub pitch_buf: &'a mut [i16],
    pub voice_factors: &'a mut [i16],
    pub bwe_exc: &'a mut [i16],
    pub bwe_exc_at: usize,
}

/// The locals of `core_encode_openloop` that more than one of its stages touches.
struct OpenLoopFrame {
    lsf_q: [i16; M as usize],
    lsp_q: [i16; M as usize],
    lspmid_q: [i16; M as usize],
    lsf_tcx_q: [i16; M as usize],
    lsp_tcx_q: [i16; M as usize],
    lspq_ind: [i16; M as usize],
    xsf: [i16; M as usize],
    rf_mem_ma: [i16; M as usize],
    a_q: [i16; NB_SUBFR16K as usize * (M as usize + 1)],
    param_lpc: [i16; NPRM_LPC_NEW],
    bits_param_lpc: [i16; MODE2_PARAMETERS],
    nbits_lpc: i16,
    no_param_lpc: i16,
    param_core: [i16; 2 * NPRM_DIV as usize],
    stab_fac: i16,
}

/// `core_encode_openloop`: the open-loop encoder of the LPD core (LPC quantisation, `coder_acelp`
/// or `coder_tcx`, memory updates, the bits of the frame).
///
/// # Errors
/// [`CodecError::Unsupported`], before anything is touched, for the channel-aware partial copy
/// (see the module).
pub fn core_encode_openloop(
    st: &mut EncoderState,
    input: &OpenLoopInput<'_>,
    buffers: &mut OpenLoopBuffers<'_>,
) -> Result<(), CodecError> {
    if st.rf_mode != 0 {
        return Err(CodecError::Unsupported(NEEDS_RF));
    }
    let coder_type = input.coder_type;

    let mut frame = OpenLoopFrame {
        lsf_q: [0; M as usize],
        lsp_q: [0; M as usize],
        lspmid_q: [0; M as usize],
        lsf_tcx_q: [0; M as usize],
        lsp_tcx_q: [0; M as usize],
        lspq_ind: [0; M as usize],
        xsf: [0; M as usize],
        rf_mem_ma: [0; M as usize],
        a_q: [0; NB_SUBFR16K as usize * (M as usize + 1)],
        param_lpc: [0; NPRM_LPC_NEW],
        bits_param_lpc: [0; MODE2_PARAMETERS],
        nbits_lpc: 0,
        no_param_lpc: 0,
        param_core: [0; 2 * NPRM_DIV as usize],
        stab_fac: 0,
    };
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
    frame.param_core[ltp_at..ltp_at + LTPSIZE as usize].copy_from_slice(&ltp);

    // LPC Quantization
    st.acelp_cfg.mid_lpc = st.acelp_cfg.mid_lpc_enable;
    if sub(st.lpc_quantization, 1) == 0 && sub(coder_type, VOICED) == 0 {
        st.acelp_cfg.mid_lpc = 0;
    }

    if st.core == ACELP_CORE || st.enable_tcx_lpc == 0 {
        open_loop_lpc_quantization(st, input, &mut frame)?;
    }

    // Run ACELP
    if st.core == ACELP_CORE {
        open_loop_acelp(st, input, buffers, &mut frame)?;
    }

    // Run TCX20
    if sub(st.core, TCX_20_CORE) == 0 {
        open_loop_tcx20(st, input, &mut frame, &mut hm_cfg)?;
    }

    // Update lsp/lsf memory
    st.lspold_enc.copy_from_slice(&input.lsp_new[..M as usize]);

    if st.enable_tcx_lpc != 0 && st.core != ACELP_CORE {
        // Update lsf/lsp memory
        st.lsf_old = frame.lsf_tcx_q;
        st.lsp_old = frame.lsp_tcx_q;
        st.env_weighted = 1;

        // Update ACELP quantizer state
        let old_mem_ma = st.mem_ma;
        lsf_update_memory(
            i16::from(st.narrow_band),
            &st.lsf_old,
            &old_mem_ma,
            &mut st.mem_ma,
            M,
        );

        st.pstreaklen = 0;
        st.streaklimit = 32767;
        // check resonance for pitch clipping algorithm
        gp_clip_test_lsf(&st.lsf_old, &mut st.clip_var, 0);
        st.mem_ar = st.lsf_old;
    } else {
        // Update ISP/ISF memory
        st.lsf_old = frame.lsf_q;
        st.lsp_old = frame.lsp_q;
    }

    // Update LP_CNG parameters
    open_loop_update_lp_cng(st, input);

    // Adaptive Bass Post-filter
    if sub(st.core, ACELP_CORE) > 0 || st.rate_switching_reset != 0 {
        // TCX mode: copy values
        st.mem_bpf.noise_buf = [0; 2 * L_FILT16K as usize];
        st.mem_bpf.error_buf = [0; L_FILT16K as usize];
        st.bpf_gain_param = 0;
    } else if st.acelp_cfg.bpf_mode > 0 {
        // ACELP: estimate bpf parameter with delay=0
        let _ = bass_pf_enc(
            &st.buf_speech_enc,
            st.speech_enc,
            &st.buf_synth,
            st.synth,
            &st.bpf_t,
            &st.bpf_gain_t,
            st.l_frame,
            L_SUBFR,
            &mut st.bpf_gain_param,
            st.acelp_cfg.bpf_mode,
            &mut st.mem_bpf,
        );
    }

    // Generate Bitstream
    enc_prm(
        coder_type,
        &mut frame.param_core,
        &frame.param_lpc,
        st,
        st.l_frame,
        &mut hm_cfg,
        &frame.bits_param_lpc,
        frame.no_param_lpc,
    )?;
    Ok(())
}

/// The "Update LP_CNG parameters" part of `core_encode_openloop`: the burst length of the DTX
/// hangover, the CNG parameter update of the frame (from a re-analysed excitation for the NB TCX
/// frames, whose LPC is the TCX one) and the hangover control.
fn open_loop_update_lp_cng(st: &mut EncoderState, input: &OpenLoopInput<'_>) {
    if st.opt_dtx_on != 0 && input.vad_hover_flag != 0 {
        st.burst_ho_cnt = add(st.burst_ho_cnt, 1);
        if sub(st.burst_ho_cnt, HO_HIST_SIZE) > 0 {
            st.burst_ho_cnt = HO_HIST_SIZE;
        }
    } else if st.opt_dtx_on != 0 && input.vad_flag_dtx != 0 {
        st.burst_ho_cnt = 0;
    }

    if st.opt_dtx_on == 0 {
        return;
    }
    let q_new = input.q_new;
    // update CNG parameters in active frames
    if sub(st.bwidth, NB) == 0 && st.enable_tcx_lpc != 0 && st.core != ACELP_CORE {
        let mut buf = [0i16; L_LP as usize];
        let mut res = [0i16; L_FRAME as usize];
        let mut a = [0i16; M as usize + 1];
        let (mut r_l, mut r_h) = ([0i16; M as usize + 1], [0i16; M as usize + 1]);
        let mut lsptmp = [0i16; M as usize];
        let mut q_r: i16 = 0;
        // `st->synth + L_FRAME - L_LP`: the last L_LP samples up to the end of the frame (the synthesis
        // buffer keeps history before `synth`)
        let synth_at = (st.synth + L_FRAME as usize).saturating_sub(L_LP as usize);
        buf.copy_from_slice(&st.buf_synth[synth_at..synth_at + L_LP as usize]);
        let mut tmp = st.buf_synth[synth_at - 1];
        e_util_f_preemph2(sub(q_new, 1), &mut buf, st.preemph_fac, L_LP, &mut tmp);
        autocorr(
            &buf,
            M,
            &mut r_h,
            &mut r_l,
            &mut q_r,
            L_LP,
            &ASSYM_WINDOW_W16FX,
            0,
            0,
        );
        lag_wind(&mut r_h, &mut r_l, M, i32::from(INT_FS_FX), LAGW_WEAK);
        e_lpc_lev_dur(&r_h, &r_l, &mut a, None, M, None);
        e_lpc_a_lsp_conversion(&a, &mut lsptmp, input.lsp_new, M);
        residu3(&a, &buf, (L_LP - L_FRAME) as usize, &mut res, L_FRAME, 1);
        cng_params_upd(
            &lsptmp,
            &res,
            st.l_frame,
            &mut st.ho_circ_ptr,
            &mut st.ho_ener_circ,
            &mut st.ho_circ_size,
            &mut st.ho_lsp_circ,
            q_new,
            ENC,
            &mut [],
            &mut st.cng_buf_cnt,
            &mut st.cng_exc2_buf,
            &mut st.cng_qexc_buf,
            &mut st.cng_brate_buf,
            st.last_active_brate,
        );
    } else {
        let l_frame = st.l_frame;
        let exc_at = (L_EXC_MEM - l_frame) as usize;
        cng_params_upd(
            input.lsp_new,
            &st.lp_dmem.old_exc[exc_at..],
            l_frame,
            &mut st.ho_circ_ptr,
            &mut st.ho_ener_circ,
            &mut st.ho_circ_size,
            &mut st.ho_lsp_circ,
            q_new,
            ENC,
            &mut [],
            &mut st.cng_buf_cnt,
            &mut st.cng_exc2_buf,
            &mut st.cng_qexc_buf,
            &mut st.cng_brate_buf,
            st.last_active_brate,
        );
    }

    if sub(st.l_frame, L_FRAME) == 0 {
        // store LSPs@16k, potentially to be used in CNG@16k
        let at = st.ho_circ_ptr as usize * M as usize;
        let lsp_old16k = st.lsp_old16k;
        st.ho_lsp_circ2[at..at + M as usize].copy_from_slice(&lsp_old16k);
    }

    // Set 16k LSP flag for CNG buffer
    st.ho_16k_lsp[st.ho_circ_ptr as usize] = i16::from(sub(st.l_frame, L_FRAME) != 0);

    // efficient DTX hangover control
    if sub(st.burst_ho_cnt, 1) > 0 {
        dtx_hangover_control(st, input.lsp_new);
    }
}

/// The LPC quantisation of `core_encode_openloop` (ACELP, or TCX without the TCX-only LPC).
fn open_loop_lpc_quantization(
    st: &mut EncoderState,
    input: &OpenLoopInput<'_>,
    frame: &mut OpenLoopFrame,
) -> Result<(), CodecError> {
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
    // a TCX_20 frame has the LPC coder type AUDIO
    let lpc_coder_type = if sub(st.core, TCX_20_CORE) == 0 {
        AUDIO
    } else {
        input.coder_type
    };
    lpc_quantization(
        st,
        st.core,
        lpc_quantization_mode,
        input.lsp_new,
        input.lsp_mid,
        &mut frame.lsp_q,
        &mut frame.lsf_q,
        &mut frame.lspmid_q,
        Some(&mut frame.lspq_ind),
        narrow_band,
        lpc_coder_type,
        mid_lpc,
        &mut frame.param_lpc,
        &mut frame.nbits_lpc,
        &mut frame.bits_param_lpc,
        &mut frame.no_param_lpc,
        add(input.q_new, Q_SCALE - 2),
    )?;

    // Rate switching: reset
    if st.rate_switching_reset != 0 {
        st.lsp_old = frame.lsp_q;
        st.lsf_old = frame.lsf_q;
        frame.lspmid_q = frame.lsp_q;
    }

    frame.stab_fac = lsf_stab(&frame.lsf_q, &st.lsf_old, 0, st.l_frame);
    Ok(())
}

/// `Run ACELP` of `core_encode_openloop`: the interpolated LPC, the target bits, `coder_acelp` and
/// the guided PLC side information.
fn open_loop_acelp(
    st: &mut EncoderState,
    input: &OpenLoopInput<'_>,
    buffers: &mut OpenLoopBuffers<'_>,
    frame: &mut OpenLoopFrame,
) -> Result<(), CodecError> {
    if st.acelp_cfg.mid_lpc != 0 {
        int_lsp4(
            st.l_frame,
            &st.lsp_old,
            &frame.lspmid_q,
            &frame.lsp_q,
            &mut frame.a_q,
            M,
            0,
        );
    } else {
        int_lsp(
            st.l_frame,
            &st.lsp_old,
            &frame.lsp_q,
            &mut frame.a_q,
            M,
            &INTERPOL_FRAC_FX,
            0,
        );
    }

    // Calculate target bits
    let mut target_bits = sub(
        sub(st.bits_frame_core, frame.nbits_lpc),
        st.nb_bits_header_ace,
    );

    if sub(st.rf_mode, 1) == 0 {
        // joint bit allocation for redundant frame and TBE
        target_bits = sub(target_bits, st.rf_target_bits_write);
    }
    if st.igf != 0 {
        target_bits = sub(
            target_bits,
            get_tbe_bits(st.total_brate, st.bwidth, st.rf_mode),
        );
    }
    if st.acelp_cfg.mid_lpc != 0 {
        target_bits = sub(target_bits, MIDLSF_NBITS);
    }
    if st.plc_ext.enable_gplc != 0 {
        target_bits = sub(target_bits, st.plc_ext.n_bits);
    }

    // reset TBE buffers previous frame frame wasn't ACELP
    if sub(st.last_core, ACELP_CORE) != 0 {
        let bandwidth = st.bwidth;
        tbe_reset_enc(st, bandwidth);
    }

    // Run ACELP encoder
    let (coder_type, q_new, shift) = (input.coder_type, input.q_new, input.shift);
    coder_acelp(
        st,
        coder_type,
        input.aw,
        &frame.a_q,
        input.voicing,
        input.pitch,
        &mut frame.param_core,
        frame.stab_fac,
        target_bits,
        q_new,
        shift,
        buffers.pitch_buf,
        buffers.voice_factors,
        buffers.bwe_exc,
        buffers.bwe_exc_at,
    );

    st.glr_idx[0] = enc_side_spec_pow_diffuse_detector(
        &st.plc_ext.last_lsf_ref,
        &st.plc_ext.last_lsf_con,
        st.last_sr_core,
        &mut st.prev_lsf4_mean,
        st.glr,
        coder_type,
    );
    st.plc_ext.last_lsf_ref = frame.lsf_q;
    st.plc_ext.last_lsf_con = st.plc_ext.lsf_con;

    update_spec_pow_diffuse_idx(st);

    if sub(st.last_stab_fac, 655 /* 0.02f Q15 */) > 0 {
        st.glr_idx[0] = 0;
    }
    st.last_stab_fac = frame.stab_fac;

    st.plc_ext.lp_dmem = true;
    let (calc_only_lsf, l_frame) = (st.plc_ext.calc_onlylsf, st.l_frame);
    encoder_side_loss_simulation(st, &frame.lsf_q, frame.stab_fac, calc_only_lsf, l_frame);

    st.tcxltp_norm_corr_past = input.voicing[1];

    st.tcx_cfg.tcx_last_overlap_mode = ALDO_WINDOW;
    st.tcx_cfg.tcx_curr_overlap_mode = ALDO_WINDOW;
    Ok(())
}

/// `Run TCX20` of `core_encode_openloop`: the TCX LPC (quantised with `Q_lsf_tcxlpc` at the
/// TCX-only LPC rates), the target bits, `coder_tcx` and the guided PLC side information.
fn open_loop_tcx20(
    st: &mut EncoderState,
    input: &OpenLoopInput<'_>,
    frame: &mut OpenLoopFrame,
    hm_cfg: &mut ContextHmConfig<'_>,
) -> Result<(), CodecError> {
    let (q_new, shift) = (input.q_new, input.shift);
    let mut a_q_ind = [0i16; M as usize + 1];
    let mut a_w = [0i16; M as usize + 1];

    if st.enable_tcx_lpc != 0 {
        if sub(st.rf_mode, 1) == 0 {
            frame.rf_mem_ma = st.mem_ma;
        }

        let tcx_lpc_cdk = tcxlpc_get_cdk(st.tcx_cfg.coder_type);

        // Get the envelope corresponding to the current frame
        e_lpc_int_lpc_tcx(&st.lspold_enc, input.lsp_new, &mut frame.a_q);

        // Weight the envelope
        let unweighted = frame.a_q;
        weight_a(&unweighted, &mut frame.a_q, st.gamma, M);

        // Save the weighted envelope
        a_w.copy_from_slice(&frame.a_q[..M as usize + 1]);

        // Convert to xSP and xSF
        let mut xsp = [0i16; M as usize];
        e_lpc_a_lsp_conversion(&frame.a_q, &mut xsp, input.lsp_new, M);
        e_lpc_lsp_lsf_conversion(&xsp, &mut frame.xsf, M);

        // Quantize
        let (narrow_band, coder_type, mem_ma) =
            (i16::from(st.narrow_band), st.tcx_cfg.coder_type, st.mem_ma);
        q_lsf_tcxlpc(
            &mut frame.xsf,
            &mut frame.lsf_tcx_q,
            Some(&mut frame.lspq_ind),
            &mut frame.param_lpc,
            M,
            narrow_band,
            tcx_lpc_cdk,
            &mem_ma,
            coder_type,
            &st.bin_e,
            add(q_new, Q_SCALE - 2),
        )?;

        // Account for consumed bits
        frame.nbits_lpc = TCXLPC_NUMBITS;
        if frame.param_lpc[0] != 0 {
            frame.nbits_lpc = add(frame.nbits_lpc, TCXLPC_IND_NUMBITS);
        }

        // Convert quantized xSF to xSP and A
        e_lpc_lsf_lsp_conversion(&frame.lsf_tcx_q, &mut frame.lsp_tcx_q, M);
        e_lpc_f_lsp_a_conversion(&frame.lsp_tcx_q, &mut frame.a_q, M);
    } else {
        e_lpc_int_lpc_tcx(&st.lsp_old, &frame.lsp_q, &mut frame.a_q);
    }

    if st.tcx_lpc_shaped_ari != 0 {
        e_lpc_f_lsp_a_conversion(&frame.lspq_ind, &mut a_q_ind, M);
    }

    // Calculate target bits
    let mut target_bits = sub(
        sub(st.bits_frame_core, frame.nbits_lpc),
        st.nb_bits_header_tcx,
    );
    if sub(st.rf_mode, 1) == 0 {
        // joint bit allocation for redundant frame and TBE
        target_bits = sub(target_bits, st.rf_target_bits_write);
    }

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

    let mut spectrum_long = [0i32; N_MAX as usize];
    let mut spectrum_long_e: i16 = 0;
    let (l_frame, l_frame_tcx, coded_lines, tcxonly) = (
        st.l_frame,
        st.l_frame_tcx,
        st.tcx_cfg.tcx_coded_lines,
        st.tcxonly,
    );
    coder_tcx(
        st,
        0,
        &frame.a_q,
        Some(&a_q_ind),
        l_frame,
        l_frame_tcx,
        coded_lines,
        target_bits,
        tcxonly,
        &mut spectrum_long,
        &mut spectrum_long_e,
        &mut frame.param_core,
        hm_cfg,
    )?;

    coder_tcx_post(st, &frame.a_q, input.aw, q_new, shift);

    st.plc_ext.lp_dmem = true;

    gplc_tcx_enc_setup(st, q_new);

    if st.enable_tcx_lpc != 0 {
        let lsp_tcx_q = frame.lsp_tcx_q;
        e_lpc_lsp_unweight(
            &lsp_tcx_q,
            &mut frame.lsp_q,
            &mut frame.lsf_q,
            st.inv_gamma,
            M,
        );
    }

    let lsf_q = frame.lsf_q;
    encoder_side_loss_simulation(st, &lsf_q, frame.stab_fac, 1, st.l_frame);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_aware_frames_are_refused_before_the_state_is_touched() {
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
        let mut st = Box::new(EncoderState::zeroed());
        st.core = TCX_20_CORE;
        st.rf_mem_w0 = 5;
        st.lp_dmem.mem_w0 = 9;
        st.rf_mode = 1;
        let (mut pitch_buf, mut voice_factors, mut bwe_exc) = ([0i16; 4], [0i16; 4], [0i16; 8]);
        let mut buffers = OpenLoopBuffers {
            pitch_buf: &mut pitch_buf,
            voice_factors: &mut voice_factors,
            bwe_exc: &mut bwe_exc,
            bwe_exc_at: 0,
        };
        assert!(matches!(
            core_encode_openloop(&mut st, &input, &mut buffers),
            Err(CodecError::Unsupported(text)) if text.contains("coder_acelp_rf")
        ));
        assert_eq!(st.rf_mem_w0, 5);
    }

    fn lp_cng_input<'a>(vad_hover_flag: i16, vad_flag_dtx: i16) -> OpenLoopInput<'a> {
        OpenLoopInput {
            coder_type: 0,
            pitch: &[0; 3],
            voicing: &[0; 3],
            aw: &[0; 85],
            lsp_new: &[1000; 16],
            lsp_mid: &[0; 16],
            vad_hover_flag,
            vad_flag_dtx,
            q_new: 0,
            shift: 0,
        }
    }

    #[test]
    fn the_burst_hangover_counts_up_to_its_limit_while_the_vad_hangover_holds() {
        let mut st = Box::new(EncoderState::zeroed());
        st.opt_dtx_on = 1;
        st.l_frame = L_FRAME;
        st.core = ACELP_CORE;
        let input = lp_cng_input(1, 0);
        open_loop_update_lp_cng(&mut st, &input);
        assert_eq!(st.burst_ho_cnt, 1);
        // the CNG parameters of the frame were stored in the next slot of the hangover ring
        assert_eq!(st.ho_circ_ptr, 1);
        assert_eq!(&st.ho_lsp_circ[16..32], &[1000i16; 16]);
        assert_eq!(st.ho_16k_lsp[1], 0);
    }

    #[test]
    fn active_speech_without_a_hangover_restarts_the_burst_count() {
        let mut st = Box::new(EncoderState::zeroed());
        st.opt_dtx_on = 1;
        st.l_frame = L_FRAME;
        st.core = ACELP_CORE;
        st.burst_ho_cnt = 1;
        open_loop_update_lp_cng(&mut st, &lp_cng_input(0, 1));
        assert_eq!(st.burst_ho_cnt, 0);
        // neither flag set: the count is left alone
        st.burst_ho_cnt = 1;
        open_loop_update_lp_cng(&mut st, &lp_cng_input(0, 0));
        assert_eq!(st.burst_ho_cnt, 1);
    }

    #[test]
    fn without_dtx_nothing_of_the_cng_state_changes() {
        let mut st = Box::new(EncoderState::zeroed());
        st.l_frame = L_FRAME;
        st.burst_ho_cnt = 3;
        open_loop_update_lp_cng(&mut st, &lp_cng_input(1, 1));
        assert_eq!((st.burst_ho_cnt, st.ho_circ_ptr), (3, 0));
    }

    fn input(curr_flatness: i16) -> SwitchingInput {
        SwitchingInput {
            vad_flag: 1,
            sp_aud_decision0: 0,
            non_sta_x: 0,
            curr_flatness,
            stab_fac: 0,
            q_new: 0,
            shift: 0,
        }
    }

    #[test]
    fn a_mode1_switch_forces_tcx20_and_converts_the_pitch_to_the_core_rate() {
        let mut st = Box::new(EncoderState::zeroed());
        st.mdct_sw = MODE1;
        st.l_frame = L_FRAME16K;
        st.core = ACELP_CORE;
        let mut pitch = [100i16, 20, 40];
        core_acelp_tcx20_switching(
            &mut st,
            &mut pitch,
            &mut [0; 4],
            &mut [0; 4],
            &[0; 16],
            &input(77),
        )
        .expect("switching");
        assert_eq!(st.core, TCX_20_CORE);
        assert_eq!(st.prev_temp_flatness, 77);
        // 100 * 1.25 (mult_r of the quarter rounds 25), 20 doubled to 40 then * 1.25, 40 * 1.25
        assert_eq!(pitch, [125, 50, 50]);
    }
}
