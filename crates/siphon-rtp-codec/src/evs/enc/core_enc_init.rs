//! TS 26.442 `lib_enc/core_enc_init.c`: (re)initialisation of the ACELP / TCX core coder, at the
//! start of the stream and on every rate or core switch.
//!
//! The reference's signal pointers (`speech_enc`, `new_speech_enc`, `wspeech_enc`, `synth`, ...)
//! are offsets into the state's own buffers here (see the generated `EncoderState`).
//!
//! `Overflow` and `Carry`: nothing in this file reads them.

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{
    ACELP_16K40, ACELP_24K40, ACELP_32K, ACELP_CORE, ACELP_LOOK_NS, ALDO_WINDOW, AMR_WB_CORE,
    DELAY_FIR_RESAMPL_NS, FRAME_SIZE_NB, FSCALE_DENOM, GAMMA1, GAMMA16K, GAMMA16K_INV, GAMMA1_INV,
    GENERIC, HQ_CORE, LD_FSCALE_DENOM, LPC_SHB_ORDER, L_EXC_MEM, L_FILT16K, L_FRAME, L_FRAME16K,
    L_FRAME32K, L_FRAME_PLUS, L_INP_MEM, L_SUBFR, L_SYN_MEM, L_WSP_MEM, M, MODE1, MODE2, NB,
    NB_SUBFR, NB_SUBFR16K, NO_TCX, PIT_MIN_12K8, PREEMPH_FAC, PREEMPH_FAC_16K, PREEMPH_FAC_SWB,
    SWB, TCX_10_CORE, TCX_20_CORE, TILT_CODE,
};
use crate::evs::com::basop_util::imult1616;
use crate::evs::com::core_com_config::{
    get_core_samplerate_mode2, get_ctx_hm, get_num_tcx_coded_lines, get_resq, get_restricted_mode,
    get_tcx_bandwidth, get_tcx_lpc_shaped_ari, get_tcx_ltp, get_tcxonly, get_tns_allowed,
    init_pitch_lag_parameters, sr2fscale,
};
use crate::evs::com::deemph::deemph;
use crate::evs::com::lerp::{lerp_in_place, lerp_within};
use crate::evs::com::lsf_tools::{e_lpc_f_lsp_a_conversion, e_lpc_lsp_lsf_conversion, lsp2lsf};
use crate::evs::com::lsp_conv_poly::lsp_convert_poly;
use crate::evs::com::math_op::i_mult2;
use crate::evs::com::residu::residu3;
use crate::evs::com::syn_filt::synth_mem_updt2;
use crate::evs::com::tcx_utils::{init_tcx_config, init_tns_configs};
use crate::evs::com::tec_com::reset_tec_enc;
use crate::evs::com::tools::{copy, copy_scale_sig, set16};
use crate::evs::com::weight_a::weight_a;
use crate::evs::enc::core_enc_reconf::core_coder_reconfig;
use crate::evs::enc::igf_enc::{igf_enc_set_mode, IgfConfiguration};
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::vad_proc::vad_init;
use crate::evs::macros::ns2sa_fx2;
use crate::evs::rom::{BWMODE2FS, FRAMESIZECONFIG, GEWB_AVE_FX};
use crate::itu::basic_ops::{add, div_s, extract_l, l_shl, mult, mult_r, norm_s, shl, shr, sub};
use crate::itu::stl2009::div_l;

/// `ENC`: selects the encoder's excitation memory size in `synth_mem_updt2`.
const ENC: i16 = 0;

/// `init_coder_ace_plus`: initialise (or, once `ini_frame` is non-zero, reconfigure after a rate
/// or core switch) the ACELP / TCX core: core sampling rate and frame lengths, lookahead, LPC
/// quantisation, TCX / IGF / TNS configuration, signal buffers, ACELP memories, TEC, DTX and the
/// permitted core modes. `shift` is the current scaling of the weighted speech. Returns
/// [`IgfConfiguration::Failed`] when IGF is on but has no configuration for the rate and bandwidth
/// (the reference prints an error), else `Configured` (also when IGF is off).
pub fn init_coder_ace_plus(st: &mut EncoderState, shift: i16) -> IgfConfiguration {
    // Bitrate
    st.tcxonly = get_tcxonly(st.total_brate);

    // Core Sampling Rate
    st.sr_core = get_core_samplerate_mode2(st.total_brate, st.bwidth, st.rf_mode);
    st.fscale = sr2fscale(st.sr_core);

    // Narrowband?
    st.narrow_band = 0;
    if sub(st.bwidth, NB) == 0 {
        st.narrow_band = 1;
    }

    // Core Framing: keep the old frame size for switching
    let l_frame_old = st.last_l_frame;
    st.l_frame = extract_l(mult_32_16(st.sr_core, 0x0290));
    st.l_frame_past = -1;

    st.l_frame_tcx = extract_l(mult_32_16(st.input_fs, 0x0290));

    st.nb_subfr = NB_SUBFR;
    let mut l_subfr = shr(st.l_frame, 2);
    if sub(st.l_frame, L_FRAME16K) == 0 && st.total_brate <= 32000 {
        st.nb_subfr = NB_SUBFR16K;
        l_subfr = mult(st.l_frame, 0x199A); // 1/5 = 0x199A Q15
    }

    // Core Lookahead
    st.encoder_lookahead_enc = ns2sa_fx2(st.sr_core, ACELP_LOOK_NS);
    st.encoder_lookahead_fb = ns2sa_fx2(st.input_fs, ACELP_LOOK_NS);

    if st.ini_frame == 0 {
        st.acelp_frames_count = 0;
        st.prev_temp_flatness = 128; // 1.0f Q7
    }

    // Initialize TBE
    st.prev_coder_type = GENERIC;
    set16(&mut st.prev_lsf_diff, 16384, LPC_SHB_ORDER - 2);
    st.prev_tilt_para = 0;
    set16(&mut st.cur_sub_aq, 0, M + 1);

    st.curr_energy_hf = 0;
    st.curr_energy_hf_e = 0;
    st.energy_core_lookahead_fx = 0;

    // Initialize LPC analysis/quantization
    st.lpc_quantization = 0;
    if st.sr_core <= 16000 && st.tcxonly == 0 {
        st.lpc_quantization = 1;
    }

    st.next_force_safety_net = 0;
    if sub(st.last_l_frame, st.l_frame) != 0
        || sub(st.last_core, AMR_WB_CORE) == 0
        || sub(st.last_core, HQ_CORE) == 0
    {
        set16(&mut st.mem_ma, 0, M);
        copy(&GEWB_AVE_FX, &mut st.mem_ar, M);
    }

    // Initialize IGF
    st.h_igf_enc.info_stop_frequency = -1;
    let mut igf_configuration = IgfConfiguration::Configured;
    if st.igf != 0 {
        igf_configuration =
            igf_enc_set_mode(&mut st.h_igf_enc, st.total_brate, st.bwidth, st.rf_mode);
    }

    // Initialize TCX
    init_tcx(st, l_frame_old);

    // Initialize Core Signal Analysis Module
    init_core_sig_ana(st);

    // Initialize Signal Buffers
    init_sig_buffers(st, l_frame_old, l_subfr);

    // Initialize ACELP
    init_acelp(st, l_frame_old, shift);

    if st.ini_frame == 0 {
        st.tec_tfa = 0;
    }
    if st.tec_tfa == 0 {
        reset_tec_enc(&mut st.tec_enc, 0);
    } else {
        reset_tec_enc(&mut st.tec_enc, 1);
    }
    st.tec_tfa = 0;
    if sub(st.bwidth, SWB) == 0
        && (st.total_brate == i32::from(ACELP_16K40) || st.total_brate == i32::from(ACELP_24K40))
    {
        st.tec_tfa = 1;
    }

    st.tec_flag = 0;
    st.tfa_flag = 0;
    // Initialize DTX
    if st.ini_frame == 0 {
        vad_init(&mut st.vad_st);
    }

    st.glr = 0;
    if st.total_brate == 9600
        || st.total_brate == i32::from(ACELP_16K40)
        || st.total_brate == i32::from(ACELP_24K40)
        || st.total_brate == i32::from(ACELP_32K)
    {
        st.glr = 1;
    }

    st.glr_reset = 0;

    // Initialize ACELP/TCX Modes
    init_modes(st);

    // Adaptive BPF
    set16(&mut st.mem_bpf.noise_buf, 0, 2 * L_FILT16K);
    set16(&mut st.mem_bpf.error_buf, 0, L_FILT16K);
    set16(&mut st.bpf_gain_t, 0, NB_SUBFR16K);

    set16(&mut st.bpf_t, PIT_MIN_12K8, NB_SUBFR16K);

    st.mem_bpf.noise_shift_old = 0;

    if st.ini_frame == 0 {
        st.q_max_enc[0] = 15;
        st.q_max_enc[1] = 15;
    }

    st.enable_plc_waveadjust = 0;
    if st.total_brate >= 48000 {
        st.enable_plc_waveadjust = 1;
    }

    crate::evs::enc::plc_enc_ext::open_plc_enc_evs(&mut st.plc_ext, st.sr_core);

    st.glr_idx[0] = 0;
    st.glr_idx[1] = 0;
    st.mean_gc[0] = 0; // L_deposit_h(0)
    st.mean_gc[1] = 0;
    st.prev_lsf4_mean = 0;

    st.last_stab_fac = 0;
    igf_configuration
}

/// `init_tcx`: the TCX window configuration, memories, TNS configurations and TCX-LTP / residual
/// coding options of the configured rate.
fn init_tcx(st: &mut EncoderState, l_frame_old: i16) {
    let fscale_fb = div_l(l_shl(st.input_fs, LD_FSCALE_DENOM + 1), 12800);

    init_tcx_config(
        &mut st.tcx_cfg,
        st.l_frame,
        st.fscale,
        st.l_frame_tcx,
        fscale_fb,
    );

    st.tcx_cfg.tcx_mdct_window_length_old = st.tcx_cfg.tcx_mdct_window_length;

    // TCX Offset
    st.tcx_cfg.tcx_offset = shr(st.tcx_cfg.tcx_mdct_window_delay, 1);
    st.tcx_cfg.tcx_offset_fb = shr(st.tcx_cfg.tcx_mdct_window_delay_fb, 1);

    // <0 rectangular transition with optimized window size = L_frame+L_frame/4
    st.tcx_cfg.lfac_next = sub(st.tcx_cfg.tcx_offset, shr(st.l_frame, 2));
    st.tcx_cfg.lfac_next_fb = sub(st.tcx_cfg.tcx_offset_fb, shr(st.l_frame_tcx, 2));

    if st.ini_frame == 0 {
        st.tcx_cfg.tcx_curr_overlap_mode = ALDO_WINDOW;
        st.tcx_cfg.tcx_last_overlap_mode = ALDO_WINDOW;
    }

    // Init TCX target bits correction factor
    st.lp_dmem.tcx_target_bits_fac = 0x4000; // 1.0f in 1Q14
    st.measured_bw_ratio = 0x4000; // 1.0f in 1Q14
    st.noise_tilt_factor = 9216; // 0.5625f in 1Q14
    st.noise_level_memory = 0;

    // SQ deadzone & memory quantization
    // 0.375f: deadzone of 1.25 -> rounding = 1 - 1.25/2 (No deadzone = 0.5)
    st.tcx_cfg.sq_rounding = 12288; // 0.375f Q15

    st.mem_quant_zeros[..L_FRAME_PLUS as usize].fill(0);

    // TCX rate loop
    st.tcx_cfg.tcx_rate_loop_opt = 0;
    if st.tcxonly != 0 {
        st.tcx_cfg.tcx_rate_loop_opt = 2;
    }

    // TCX bandwidth
    st.tcx_cfg.bandwidth = get_tcx_bandwidth(st.bwidth);

    // set number of coded lines
    st.tcx_cfg.tcx_coded_lines = get_num_tcx_coded_lines(st.bwidth);

    // TNS in TCX
    st.tcx_cfg.f_is_tns_allowed = get_tns_allowed(st.total_brate, st.igf);
    st.tcx_cfg.p_current_tns_config = None;

    if st.tcx_cfg.f_is_tns_allowed != 0 {
        init_tns_configs(
            BWMODE2FS[st.bwidth as usize],
            st.tcx_cfg.tcx_coded_lines,
            &mut st.tcx_cfg.tns_config,
            st.h_igf_enc.info_stop_frequency,
            st.total_brate,
        );
    }

    // TCX-LTP
    st.tcxltp = get_tcx_ltp(st.sr_core);

    if st.ini_frame == 0 {
        st.tcxltp_pitch_int_past = st.l_frame;
        st.tcxltp_pitch_fr_past = 0;
        st.tcxltp_gain_past = 0;
        st.tcxltp_norm_corr_past = 0;
    } else if sub(st.l_frame, l_frame_old) != 0
        && !((st.total_brate == 16400 || st.total_brate == 24400)
            && st.total_brate == st.last_total_brate
            && sub(st.last_bwidth, st.bwidth) == 0)
    {
        let mut pitres_old: i16 = 4;
        if sub(160, shr(l_frame_old, sub(7, norm_s(l_frame_old)))) == 0 {
            // if ( L_frame_old%160==0 )
            pitres_old = 6;
        }

        // pit_old = (float)st->tcxltp_pitch_int_past + (float)st->tcxltp_pitch_fr_past/(float)pitres_old;
        let pit_old = add(
            st.tcxltp_pitch_int_past,
            mult_r(st.tcxltp_pitch_fr_past, div_s(1, pitres_old)),
        );

        let mut pitres: i16 = 4;
        if sub(160, shr(st.l_frame, sub(7, norm_s(st.l_frame)))) == 0 {
            // if ( st->L_frame_fx%160==0 )
            pitres = 6;
        }

        // pit = pit_old * (float)st->L_frame_fx/(float)L_frame_old;
        let pit = shl(mult_r(pit_old, div_s(st.l_frame, shl(l_frame_old, 2))), 2);

        st.tcxltp_pitch_int_past = pit;
        st.tcxltp_pitch_fr_past = i_mult2(sub(pit, st.tcxltp_pitch_int_past), pitres);
    }

    // Residual Coding
    st.tcx_cfg.resq = get_resq(st.total_brate);

    if st.tcx_cfg.resq != 0 && st.tcxonly == 0 {
        st.tcx_cfg.tcx_rate_loop_opt = 1;
    }

    st.tcx_cfg.ctx_hm = get_ctx_hm(st.total_brate, st.rf_mode);

    st.tcx_lpc_shaped_ari = get_tcx_lpc_shaped_ari(st.total_brate, st.bwidth, st.rf_mode);
}

/// `init_sig_buffers`: the signal buffers at the encoder sampling rate, resampled when the core
/// frame length changed; sets `encoderPastSamples_enc` and every signal offset.
pub fn init_sig_buffers(st: &mut EncoderState, l_frame_old: i16, l_subfr: i16) {
    // Encoder Past Samples at encoder-sampling-rate
    st.encoder_past_samples_enc = shr(imult1616(st.l_frame, 9), 4);

    // Initialize Signal Buffers and Pointers at encoder-sampling-rate
    if st.ini_frame == 0 {
        st.buf_speech_enc.fill(0);
        st.buf_speech_enc_pe.fill(0);
        st.buf_speech_ltp.fill(0);
        st.buf_wspeech_enc.fill(0);
    } else if sub(st.l_frame, l_frame_old) != 0
        && !((st.total_brate == i32::from(ACELP_16K40) || st.total_brate == i32::from(ACELP_24K40))
            && st.total_brate == st.last_total_brate
            && sub(st.last_bwidth, st.bwidth) == 0)
    {
        lerp_in_place(&mut st.buf_speech_enc, st.l_frame, l_frame_old);
        if sub(st.last_core, TCX_20_CORE) != 0 && sub(st.last_core, TCX_10_CORE) != 0 {
            // condition should be checked again
            copy(&st.buf_speech_enc, &mut st.buf_speech_ltp, st.l_frame);
        }

        let wsp_at = (st.l_frame + L_SUBFR - L_WSP_MEM) as usize;
        copy_scale_sig(
            &st.old_wsp,
            &mut st.buf_wspeech_enc[wsp_at..],
            L_WSP_MEM,
            sub(st.prev_q_new, st.prev_q_old),
        );

        // Resamp buffers needed only for ACELP
        if sub(st.l_frame, L_FRAME) == 0 && st.tcxonly == 0 {
            let at = (st.l_frame - L_INP_MEM) as usize;
            copy_scale_sig(
                &st.old_inp_12k8,
                &mut st.buf_speech_enc_pe[at..],
                L_INP_MEM,
                sub(st.prev_q_new, st.prev_q_old),
            );
        } else if sub(st.l_frame, L_FRAME16K) == 0 && st.tcxonly == 0 {
            lerp_within(
                &mut st.buf_wspeech_enc,
                wsp_at,
                (st.l_frame + L_SUBFR - 310) as usize,
                310,
                L_WSP_MEM,
            );
            let at = (st.l_frame - L_INP_MEM) as usize;
            copy(&st.old_inp_16k, &mut st.buf_speech_enc_pe[at..], L_INP_MEM);
        }

        st.mem_preemph_enc = st.buf_speech_enc
            [(st.encoder_past_samples_enc + st.encoder_lookahead_enc - 1) as usize];
        st.mem_wsp_enc = st.buf_wspeech_enc[(st.l_frame + L_SUBFR - 1) as usize];
    } else if st.tcxonly == 0 && st.last_total_brate >= i32::from(ACELP_32K) {
        // coming from TCXonly modes
        let wsp_at = (st.l_frame + L_SUBFR - L_WSP_MEM) as usize;
        copy_scale_sig(
            &st.old_wsp,
            &mut st.buf_wspeech_enc[wsp_at..],
            L_WSP_MEM,
            sub(st.prev_q_new, st.prev_q_old),
        );

        // Resamp buffers needed only for ACELP
        if sub(st.l_frame, L_FRAME16K) == 0 {
            lerp_within(
                &mut st.buf_wspeech_enc,
                wsp_at,
                (st.l_frame + L_SUBFR - 310) as usize,
                310,
                L_WSP_MEM,
            );
        }
        st.lp_dmem.mem_w0 = 0;
        st.mem_wsp_enc = st.buf_wspeech_enc[(st.l_frame + L_SUBFR - 1) as usize];
    }

    // Offsets of the signal pointers (the reference's pointers into the buffers above)
    let past = st.encoder_past_samples_enc as usize;
    let lookahead = st.encoder_lookahead_enc as usize;
    st.new_speech_enc = past + lookahead;
    st.new_speech_enc_pe = past + lookahead;
    st.new_speech_ltp = past + lookahead;
    // st->input_buff + L_FRAME48k + NS2SA(48000, DELAY_FIR_RESAMPL_NS) - NS2SA(input_Fs, ...)
    st.new_speech_tcx =
        (crate::evs::cnst::L_FRAME48K + crate::evs::macros::ns2sa(48000, DELAY_FIR_RESAMPL_NS)
            - crate::evs::macros::ns2sa(st.input_fs, DELAY_FIR_RESAMPL_NS)) as usize;

    st.speech_enc = past;
    st.speech_enc_pe = past;
    st.speech_ltp = past;
    st.speech_tcx = st.new_speech_tcx - st.encoder_lookahead_fb as usize;

    st.wspeech_enc = (st.l_frame + l_subfr) as usize;

    if st.ini_frame == 0 || sub(st.l_frame, l_frame_old) != 0 || sub(st.last_codec_mode, MODE1) == 0
    {
        st.buf_synth.fill(0);
    }

    st.synth = (st.l_frame + l_subfr) as usize;
}

/// `init_core_sig_ana`: pre-emphasis factor, weighting gamma and the band limits of the core
/// signal analysis.
fn init_core_sig_ana(st: &mut EncoderState) {
    // Pre-emphasis factor and memory
    st.preemph_fac = PREEMPH_FAC_SWB; // SWB
    if sub(
        st.fscale,
        ((16000 * i32::from(FSCALE_DENOM)) / 12800) as i16,
    ) < 0
    {
        st.preemph_fac = PREEMPH_FAC; // WB
    } else if sub(
        st.fscale,
        ((24000 * i32::from(FSCALE_DENOM)) / 12800) as i16,
    ) < 0
    {
        st.preemph_fac = PREEMPH_FAC_16K; // WB
    }

    st.tcx_cfg.preemph_fac = st.preemph_fac;

    st.gamma = GAMMA1;
    st.inv_gamma = GAMMA1_INV;
    if st.sr_core == 16000 {
        st.gamma = GAMMA16K;
        st.inv_gamma = GAMMA16K_INV;
    }

    st.min_band = 1;
    st.max_band = 16;

    if st.narrow_band == 0 {
        st.min_band = 0;
        st.max_band = 19;
    }
}

/// `init_acelp`: pitch lag limits, the LPD memories and, on a rate switch, their conversion to the
/// new frame length.
fn init_acelp(st: &mut EncoderState, l_frame_old: i16, shift: i16) {
    // Init pitch lag
    let pitch_lag = init_pitch_lag_parameters(st.sr_core);
    st.pit_min = pitch_lag.pit_min;
    st.pit_fr1 = pitch_lag.pit_fr1;
    st.pit_fr1b = pitch_lag.pit_fr1b;
    st.pit_fr2 = pitch_lag.pit_fr2;
    st.pit_max = pitch_lag.pit_max;
    st.pit_res_max = pitch_lag.pit_res_max;

    // Init LPDmem
    if st.ini_frame == 0 {
        set16(&mut st.lp_dmem.syn, 0, 1 + M);

        set16(&mut st.lp_dmem.txnq, 0, L_FRAME32K / 2 + 64);
        st.lp_dmem.acelp_zir = Some(shr(st.l_frame, 1) as usize);
        set16(&mut st.lp_dmem.mem_syn_r, 0, L_SYN_MEM);
    } else {
        // Rate switching
        if sub(st.last_core, ACELP_CORE) == 0 {
            lerp_in_place(
                &mut st.lp_dmem.txnq,
                shr(st.l_frame, 1),
                shr(l_frame_old, 1),
            );
        } else {
            lerp_in_place(
                &mut st.lp_dmem.txnq,
                st.tcx_cfg.tcx_mdct_window_length,
                st.tcx_cfg.tcx_mdct_window_length_old,
            );
        }
        st.lp_dmem.acelp_zir = Some(shr(st.l_frame, 1) as usize);

        // Rate switching
        if sub(st.last_codec_mode, MODE1) == 0 {
            copy(&st.mem_syn1, &mut st.lp_dmem.mem_syn2, M);
            set16(&mut st.lp_dmem.txnq, 0, L_FRAME32K / 2 + 64);
            set16(&mut st.lp_dmem.syn, 0, M);
        }

        // AMR-WBIO->MODE2
        if sub(st.last_core, AMR_WB_CORE) == 0 {
            st.next_force_safety_net = 1;
            st.last_core = ACELP_CORE;
        }
        // HQ-CORE->MODE2
        if sub(st.last_codec_mode, MODE1) == 0 && sub(st.last_core, HQ_CORE) == 0 {
            init_acelp_from_hq_core(st);
        } else if sub(st.l_frame, l_frame_old) != 0
            && sub(st.l_frame, L_FRAME16K) <= 0
            && sub(l_frame_old, L_FRAME16K) <= 0
        {
            init_acelp_convert_lsp(st, shift);
        } else if sub(st.l_frame, l_frame_old) != 0 {
            init_acelp_partial_reset(st, l_frame_old);
        } else if st.tcxonly == 0
            && sub(st.l_frame, L_FRAME16K) == 0
            && st.last_total_brate > i32::from(ACELP_32K)
        {
            lsp2lsf(&st.lsp_old, &mut st.lsf_old, M, st.sr_core);
        }
    }

    if sub(st.last_bwidth, NB) == 0 && sub(st.bwidth, NB) != 0 && st.ini_frame != 0 {
        st.rate_switching_reset = 1;
    }

    // Post-processing
    st.dm.prev_gain_code = 0;
    set16(&mut st.dm.prev_gain_pit, 0, 6);
    st.dm.prev_state = 0;
    st.lp_dmem.gc_threshold = 0;

    // Pulse Search configuration
    st.acelp_autocorr = 1;

    // Use for 12.8 kHz sampling rate and low bitrates, the conventional pulse search -> better SNR
    if (st.total_brate <= 9600 || st.rf_mode != 0) && st.sr_core == 12800 {
        st.acelp_autocorr = 0;
    }

    // BPF parameters for adjusting gain in function of background noise
    if sub(st.codec_mode, MODE2) == 0 {
        st.mem_bpf.lp_error_ener = 0;
        if st.last_codec_mode == MODE1 {
            st.mem_bpf.lp_error = 0;
        }
    }
}

/// The unquantised LPC copy a switch makes, at the 12.8 kHz or 16 kHz LSP raster of the new core
/// (shared by the `HQ_CORE` and the partial-reset branches of `init_acelp`).
fn init_acelp_unquantised_lpc(st: &mut EncoderState) {
    copy(&st.lsp_old1, &mut st.lspold_enc, M); // lsp old @12.8kHz
    if sub(st.l_frame, L_FRAME16K) == 0 {
        lsp_convert_poly(&mut st.lspold_enc, st.l_frame, 0);
    }
    copy(&st.lspold_enc, &mut st.lsp_old, M); // used unquantized values for mid-LSF Q
    if st.tcxonly == 0 {
        lsp2lsf(&st.lsp_old, &mut st.lsf_old, M, st.sr_core);
    } else {
        e_lpc_lsp_lsf_conversion(&st.lsp_old, &mut st.lsf_old, M);
    }
}

/// `init_acelp`'s switch from the MODE1 HQ core: reset the ACELP memories.
fn init_acelp_from_hq_core(st: &mut EncoderState) {
    // Reset of ACELP memories
    st.next_force_safety_net = 1;
    st.rate_switching_reset = 1;
    st.lp_dmem.tilt_code = TILT_CODE;
    set16(&mut st.lp_dmem.old_exc, 0, L_EXC_MEM);
    set16(&mut st.lp_dmem.syn, 0, 1 + M);
    st.lp_dmem.mem_w0 = 0;
    set16(&mut st.lp_dmem.mem_syn, 0, M);
    set16(&mut st.lp_dmem.mem_syn2, 0, M);

    // unquantized LPC
    if !((st.total_brate == i32::from(ACELP_16K40) || st.total_brate == i32::from(ACELP_24K40))
        && st.total_brate == st.last_total_brate
        && sub(st.last_bwidth, st.bwidth) == 0)
    {
        copy(&st.lsp_old1, &mut st.lspold_enc, M); // lsp old @12.8kHz
        if sub(st.l_frame, L_FRAME16K) == 0 {
            lsp_convert_poly(&mut st.lspold_enc, st.l_frame, 0);
        }
    }
    copy(&st.lspold_enc, &mut st.lsp_old, M); // used unquantized values for mid-LSF Q
    if st.tcxonly == 0 {
        lsp2lsf(&st.lsp_old, &mut st.lsf_old, M, st.sr_core);
    } else {
        e_lpc_lsp_lsf_conversion(&st.lsp_old, &mut st.lsf_old, M);
    }
    st.last_core = TCX_20_CORE;

    st.tcx_cfg.last_aldo = 1; // It was previously ALDO
    st.tcx_cfg.tcx_curr_overlap_mode = ALDO_WINDOW;
    // ALDO overlap windowed past: also used in MODE1 but for other MDCT-FB
    set16(&mut st.old_out, 0, st.l_frame);
}

/// `init_acelp`'s rate switch between two core frame lengths of at most 16 kHz: convert the
/// quantised LSPs and rebuild the weighted synthesis memory.
fn init_acelp_convert_lsp(st: &mut EncoderState, shift: i16) {
    // convert quantized LSP vector
    st.rate_switching_reset = lsp_convert_poly(&mut st.lsp_old, st.l_frame, 0);
    if st.tcxonly == 0 {
        lsp2lsf(&st.lsp_old, &mut st.lsf_old, M, st.sr_core);
    } else {
        e_lpc_lsp_lsf_conversion(&st.lsp_old, &mut st.lsf_old, M);
    }
    if sub(st.l_frame, L_FRAME16K) == 0 {
        copy(&st.lsp_old, &mut st.lspold_enc, M);
    } else {
        copy(&st.lsp_old1, &mut st.lspold_enc, M);
    }

    synth_mem_updt2(
        st.l_frame,
        st.last_l_frame,
        &mut st.lp_dmem.old_exc,
        &mut st.lp_dmem.mem_syn_r,
        &mut st.lp_dmem.mem_syn2,
        Some(&mut st.lp_dmem.mem_syn),
        ENC,
    );

    // Mem of deemphasis stay unchanged: st->LPDmem.syn
    let mut a = [0i16; M as usize + 1];
    let mut ap = [0i16; M as usize + 1];
    let mut tmp_buf = [0i16; M as usize + 1];
    // Update wsyn
    e_lpc_f_lsp_a_conversion(&st.lsp_old, &mut a, M);
    weight_a(&a, &mut ap, GAMMA1, M);
    let mut tmp: i16 = 0;
    tmp_buf[0] = 0;
    copy(&st.lp_dmem.mem_syn2, &mut tmp_buf[1..], M);
    deemph(&mut tmp_buf[1..], st.preemph_fac, M, &mut tmp);
    let mut residual = [0i16; 1];
    residu3(&ap, &tmp_buf, M as usize, &mut residual, 1, 1);
    tmp = residual[0];
    st.lp_dmem.mem_w0 = sub(shr(st.buf_wspeech_enc[st.wspeech_enc - 1], shift), tmp);
}

/// `init_acelp`'s rate switch to a different core frame length: partial reset of the ACELP
/// memories, the filter memories resampled.
fn init_acelp_partial_reset(st: &mut EncoderState, l_frame_old: i16) {
    // Partial reset of ACELP memories
    st.next_force_safety_net = 1;
    st.rate_switching_reset = 1;

    // reset partly some memories
    st.lp_dmem.tilt_code = TILT_CODE;
    set16(&mut st.lp_dmem.old_exc, 0, L_EXC_MEM);

    // Resamp others memories
    // Size of LPC syn memory: 1.25/20.0 = 1.0/16.0 -> shift 4 to the right.
    let mem_syn_r_size_old = shr(l_frame_old, 4);
    let mem_syn_r_size_new = shr(st.l_frame, 4);

    lerp_within(
        &mut st.lp_dmem.mem_syn_r,
        (L_SYN_MEM - mem_syn_r_size_old) as usize,
        (L_SYN_MEM - mem_syn_r_size_new) as usize,
        mem_syn_r_size_new,
        mem_syn_r_size_old,
    );
    copy(
        &st.lp_dmem.mem_syn_r[(L_SYN_MEM - M) as usize..],
        &mut st.lp_dmem.mem_syn,
        M,
    );
    copy(&st.lp_dmem.mem_syn, &mut st.lp_dmem.mem_syn2, M);

    // Untouched memories: st->LPDmem.syn & st->LPDmem.mem_w0
    st.lp_dmem.mem_w0 = 0;

    // unquantized LPC
    init_acelp_unquantised_lpc(st);
}

/// `init_modes`: which of ACELP / TCX-20 / TCX-10 the rate allows, the frame size index and the
/// nominal bit budget; then `core_coder_reconfig`.
fn init_modes(st: &mut EncoderState) {
    // Restrict ACE/TCX20/TCX10 mode
    st.restricted_mode = get_restricted_mode(st.total_brate, st.opt_amr_wb);
    st.acelp_enabled = 0;
    st.tcx20_enabled = 0;
    st.tcx10_enabled = 0;

    if sub(i16::from(st.restricted_mode) & 1, 1) == 0 {
        st.acelp_enabled = 1;
    }
    if sub(i16::from(st.restricted_mode) & 2, 2) == 0 {
        st.tcx20_enabled = 1;
    }
    if sub(i16::from(st.restricted_mode) & 4, 4) == 0 {
        st.tcx10_enabled = 1;
    }

    // TCX mode (TCX20 TCX10_10 or NO_TCX)
    st.tcx_mode = NO_TCX;

    // Bits Budget: bits_frame_nominal = (int)((float)L_frame/(float)fscale * FSCALE_DENOM/128.0f
    // * (float)bitrate/100.0f + 0.49f), exact for 20 ms frames with FSCALE_DENOM == 512.
    let tmp32 = l_shl(st.total_brate, 1);
    st.bits_frame_nominal = extract_l(crate::itu::basic_ops::l_shr(
        crate::evs::basop::mpy_32_16_1(tmp32, 20972), // 20972 = 0.01 * 64 * 32768
        6,
    ));

    if st.opt_amr_wb != 0 {
        st.bits_frame = st.bits_frame_nominal;
        st.bits_frame_core = st.bits_frame_nominal;
        st.frame_size_index = 0;
    } else {
        for n in 0..FRAME_SIZE_NB {
            let config = &FRAMESIZECONFIG[n as usize];
            if sub(config.frame_bits, st.bits_frame_nominal) == 0 {
                st.frame_size_index = n;
                st.bits_frame = config.frame_bits;
                st.bits_frame_core = config.frame_net_bits;
                break;
            }
        }
        // The reference asserts the bit rate is one of the EVS rates here.
    }

    // Reconfigure core
    core_coder_reconfig(st);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::cnst::WB;

    fn fresh(total_brate: i32, input_fs: i32, bwidth: i16, codec_mode: i16) -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        st.total_brate = total_brate;
        st.input_fs = input_fs;
        st.input_frame = (input_fs / 50) as i16;
        st.bwidth = bwidth;
        st.max_bwidth = bwidth;
        st.codec_mode = codec_mode;
        st.last_codec_mode = codec_mode;
        st.last_l_frame = L_FRAME;
        st.last_total_brate = total_brate;
        st.last_bwidth = bwidth;
        st.last_core = -1;
        st
    }

    #[test]
    fn a_first_init_derives_the_frame_lengths_and_signal_offsets_from_the_core_rate() {
        let mut st = fresh(13200, 16000, WB, MODE1);
        let _ = init_coder_ace_plus(&mut st, 0);
        assert_eq!(i32::from(st.l_frame), st.sr_core / 50);
        assert_eq!(st.l_frame_tcx, 320);
        let past = shr(imult1616(st.l_frame, 9), 4);
        assert_eq!(st.encoder_past_samples_enc, past);
        assert_eq!(st.speech_enc, past as usize);
        assert_eq!(
            st.new_speech_enc,
            (past + st.encoder_lookahead_enc) as usize
        );
        let l_subfr = if st.nb_subfr == NB_SUBFR16K {
            st.l_frame / 5
        } else {
            st.l_frame / 4
        };
        assert_eq!(st.wspeech_enc, (st.l_frame + l_subfr) as usize);
        assert_eq!(st.synth, st.wspeech_enc);
        assert_eq!(st.lp_dmem.acelp_zir, Some((st.l_frame / 2) as usize));
        assert_eq!(st.acelp_enabled, 1);
        assert_eq!(st.tcx_cfg.tcx_curr_overlap_mode, ALDO_WINDOW);
    }

    #[test]
    fn an_igf_rate_without_a_configuration_is_reported_and_one_with_it_is_not() {
        let mut st = fresh(24400, 32000, SWB, MODE2);
        st.igf = 1;
        assert_eq!(
            init_coder_ace_plus(&mut st, 0),
            IgfConfiguration::Configured
        );
        assert!(st.h_igf_enc.info_stop_frequency > 0);
        let mut st = fresh(7200, 32000, SWB, MODE1);
        st.igf = 1;
        assert_eq!(init_coder_ace_plus(&mut st, 0), IgfConfiguration::Failed);
        assert_eq!(st.h_igf_enc.info_stop_frequency, -1);
        st.igf = 0;
        assert_eq!(
            init_coder_ace_plus(&mut st, 0),
            IgfConfiguration::Configured
        );
    }

    #[test]
    fn an_swb_input_at_48_kbit_s_runs_tcx_only_at_25_6_khz() {
        let mut st = fresh(48000, 48000, SWB, MODE2);
        let _ = init_coder_ace_plus(&mut st, 0);
        assert_eq!(st.tcxonly, 1);
        assert_eq!(st.sr_core, 25600);
        assert_eq!(st.l_frame, 512);
        assert_eq!(st.acelp_enabled, 0);
        assert_eq!(st.tcx_cfg.tcx_rate_loop_opt, 2);
        assert_eq!(st.preemph_fac, PREEMPH_FAC_SWB);
    }

    #[test]
    fn a_rate_switch_to_a_shorter_core_frame_converts_the_lsps() {
        let mut st = fresh(13200, 16000, WB, MODE1);
        let _ = init_coder_ace_plus(&mut st, 0);
        let old_l_frame = st.l_frame;
        st.ini_frame = 1;
        st.last_core = ACELP_CORE;
        st.last_l_frame = old_l_frame;
        st.total_brate = 9600;
        st.codec_mode = MODE2;
        st.last_codec_mode = MODE2;
        let _ = init_coder_ace_plus(&mut st, 0);
        assert_eq!((old_l_frame, st.l_frame), (320, 256));
        assert_eq!(st.lp_dmem.acelp_zir, Some(128));
        assert_eq!(st.tcxonly, 0);
        assert_eq!(
            st.acelp_autocorr, 0,
            "the conventional pulse search at 9.6 kbit/s and 12.8 kHz"
        );
    }
}
