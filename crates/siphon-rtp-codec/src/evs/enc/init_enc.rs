//! TS 26.442 `lib_enc/init_enc_fx.c`: initialisation of the encoder state.
//!
//! The state is a zeroed `EncoderState` whose configuration fields (`input_Fs_fx`,
//! `total_brate_fx`, `max_bwidth_fx`, the `Opt_*` flags, `codec_mode`, `input_frame_fx`, ...) the
//! caller has set, as `io_ini_enc_fx` and `encoder.c` do in the reference; `init_encoder` then
//! takes it to the state the reference's `init_encoder_fx` leaves.
//!
//! The reference keeps `ind_list_fx` in an array of `encoder.c`; the state owns it here, so
//! `reset_indices_enc` (called at the end of init) marks every slot free.
//!
//! `Overflow` and `Carry`: nothing in this file reads them.

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{
    ACELP_13K20, ACELP_7K20, ACELP_9K60, ACELP_LOOK_NS, AMR_WB_CORE, AUDIO_COUNTER_INI, BAND1K2,
    BANDS_MAX, BUF_LEN, BWD_COUNT_MAX, CLDFB_ANALYSIS, CLDFB_SYNTHESIS, DELAY_CLDFB_NS,
    DELAY_FD_BWE_ENC_12K8_NS, DELAY_FD_BWE_ENC_NS, DELAY_FIR_RESAMPL_NS, DELAY_SWB_TBE_16K_NS,
    DTX_HIST_SIZE, E_MIN_FX, GAIN_PRED_ORDER, GENERIC, HANG_LEN, HANG_LEN_INIT, HIGHEST_FBIN,
    HO_HIST_SIZE, HQ_NORMAL, HVQ_MAX_PEAKS_32K, INT_FS_FX, LOWEST_FBIN, LPC_SHB_ORDER, L_EXC_MEM,
    L_FFT, L_FILT_MAX, L_FRAME, L_FRAME16K, L_FRAME32K, L_FRAME48K, L_INP_MEM, L_INTERPOL,
    L_LOOK_12K8, L_LOOK_16K, L_Q_MEM, L_SUBFR, L_SUBFR16K, L_SUBFR_Q6, L_WSP_MEM, M, MODE2,
    M_LSP_SPMUS, NB_BANDS, NB_BANDS_SPMUS, NB_SSF, NB_SUBFR16K, NB_SWB_SUBBANDS,
    NB_SWB_SUBBANDS_HAR_SEARCH_SB, NELP_LP_ORDER, NOISE_LEVEL_SP0, NORMAL, NUM_ENV_CNG,
    N_OLD_BIN_E, OPL_DECIM, Q_MAX, RANDOM_INITSEED, SNR_THLD_FX_Q8, SPT_SHORTEN_SBNUM, SWB,
    THR_CORR_INIT_FX, TH_0_MIN_FX, TH_1_MIN_FX, TH_2_MIN_FX, TH_3_MIN_FX, TOTALNOISE_HIST_SIZE,
    UNVOICED_CLAS, VAR_COR_LEN, VOICED, WB,
};
use crate::evs::com::bitstream::reset_indices_enc;
use crate::evs::com::cldfb::{cldfb_get_num_channels, delete_cldfb, open_cldfb};
use crate::evs::com::core_com_config::get_igf_present;
use crate::evs::com::lsf_tools::{e_lpc_isf_isp_conversion, lsf2lsp};
use crate::evs::com::math_op::i_mult2;
use crate::evs::com::mslvq_com::init_lvq;
use crate::evs::com::tools::{copy, set16, set32};
use crate::evs::enc::core_enc_init::init_coder_ace_plus;
use crate::evs::enc::enc_gen_voic_rf::reset_rf_indices;
use crate::evs::enc::fd_cng_enc::{
    configure_fd_cng_enc, create_fd_cng_enc, delete_fd_cng_enc, init_fd_cng_enc,
};
use crate::evs::enc::gp_clip::init_gp_clip;
use crate::evs::enc::hf_cod_amrwb::hf_cod_init;
use crate::evs::enc::igf_enc::IgfConfiguration;
use crate::evs::enc::mdct_selector::mdct_selector_reset;
use crate::evs::enc::nois_est::noise_est_init;
use crate::evs::enc::pitch_ol::pitch_ol_init;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::swb_tbe_enc::{init_swb_enc_buffer, reset_shb_buffer_enc};
use crate::evs::enc::transient_detection::init_transient_detection;
use crate::evs::enc::vad::wb_vad_init;
use crate::evs::macros::{ns2sa, ns2sa_fx2};
use crate::evs::rom::{GEWB_AVE_FX, MEAN_ISF_AMR_WB_FX, SWB_LSP_PREV_INTERP_INIT};
use crate::itu::basic_ops::{add, extract_l, sub};

/// What `init_encoder` reports where the reference prints a diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InitOutcome {
    /// Channel-aware mode was requested but the configuration cannot run it (it is 13.2 kbit/s
    /// WB or SWB only), so it was switched off: the reference prints "Warning: Channel-aware mode
    /// only available for 13.2 kbps WB/SWB. Switched to normal mode!".
    pub channel_aware_switched_off: Option<ChannelAwareRefused>,
    /// IGF is on for the rate but has no configuration: the reference prints
    /// "IGFEncSetMode: initialization error!".
    pub igf_configuration_failed: bool,
}

/// The configuration a channel-aware request was refused for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelAwareRefused {
    /// `total_brate_fx`.
    pub total_brate: i32,
    /// `bwidth_fx`.
    pub bandwidth: i16,
}

/// `init_encoder_fx`: initialise the encoder state (see the module documentation). The
/// diagnostics the reference prints come back in the [`InitOutcome`].
#[allow(clippy::too_many_lines)] // one statement per field the reference initialises
#[must_use]
pub fn init_encoder(st: &mut EncoderState) -> InitOutcome {
    let mut outcome = InitOutcome::default();
    st.nb_bits_tot = 0;
    st.last_core = -1;
    if st.opt_amr_wb != 0 {
        st.last_core = AMR_WB_CORE;
    }
    st.l_frame = L_FRAME;
    st.last_coder_type = GENERIC;
    st.last_7k2_coder_type = GENERIC;
    st.last_total_brate = st.total_brate;
    st.last_total_brate_cng = -1;
    st.last_core_brate = st.total_brate;
    st.extl = -1;
    st.last_extl = -1;
    st.last_l_frame = L_FRAME;
    st.rate_switching_reset = 0;
    st.rate_switching_reset_16k_hz = 0;
    copy(&GEWB_AVE_FX, &mut st.mem_ar, M);
    copy(&GEWB_AVE_FX, &mut st.lsfoldbfi0, M);
    copy(&GEWB_AVE_FX, &mut st.lsfoldbfi1, M);
    copy(&GEWB_AVE_FX, &mut st.lsf_adaptive_mean, M);
    init_lvq(
        &mut st.offset_scale1,
        &mut st.offset_scale2,
        &mut st.offset_scale1_p,
        &mut st.offset_scale2_p,
        &mut st.no_scales,
        &mut st.no_scales_p,
    );
    st.next_force_safety_net = 0;
    st.pstreaklen = 0;
    st.streaklimit = 32767;
    set16(&mut st.mem_ma, 0, M);
    init_gp_clip(&mut st.clip_var);
    pitch_ol_init(
        &mut st.old_thres,
        &mut st.old_pitch,
        &mut st.delta_pit,
        &mut st.old_corr,
    );
    hf_cod_init(
        &mut st.mem_hp400_enc,
        &mut st.mem_hf_enc,
        &mut st.mem_syn_hf_enc,
        &mut st.mem_hf2_enc,
        &mut st.gain_alpha,
    );
    st.lp_dmem.tilt_code = 0;
    st.lp_dmem.gc_threshold = 0;
    st.clas = UNVOICED_CLAS;
    set16(&mut st.old_inp_12k8, 0, L_INP_MEM);
    set16(&mut st.old_wsp, 0, L_WSP_MEM);
    set16(&mut st.lp_dmem.old_exc, 0, L_EXC_MEM);
    set16(&mut st.old_wsp2, 0, (L_WSP_MEM - L_INTERPOL) / OPL_DECIM);
    set16(&mut st.old_inp_16k, 0, L_INP_MEM);
    st.mem_deemph = 0;
    st.mem_preemph = 0;
    st.mem_preemph16k = 0;
    st.mem_preemph_enc = 0;
    st.mem_preemp_pre_q = 0;
    st.mem_deemp_pre_q = 0;
    st.last_nq_pre_q = 0;
    st.use_acelp_preq = 0;
    st.mem_wsp_enc = 0;
    set16(&mut st.mem_decim16k, 0, 2 * L_FILT_MAX);
    st.mem_wsp = 0;
    st.lp_dmem.mem_w0 = 0;
    set16(&mut st.lp_dmem.mem_syn, 0, M);
    set16(&mut st.mem_syn1, 0, M);
    st.mem_deemph_old_syn = 0;
    set16(&mut st.lp_dmem.mem_syn2, 0, M);
    set16(&mut st.mem_decim, 0, 2 * L_FILT_MAX);
    set16(&mut st.mem_decim2, 0, 3);
    set32(&mut st.bin_e, 0, L_FFT);
    set16(&mut st.lg_bin_e, 0, L_FFT / 2);
    set32(&mut st.bin_e_old, 0, L_FFT / 2);
    set16(&mut st.lp_dmem.mem_syn3, 0, M);
    st.ini_frame = 0;
    st.ee_old = 640;
    st.nb_acelp_frames = 0;
    st.audio_frame_cnt = AUDIO_COUNTER_INI;
    st.old_pitch_la = 0;
    st.old_voicing_la = 0;
    set32(&mut st.mem_hp20_in, 0, 5);
    st.last_resort = 0;
    st.set_ppp_generic = 0;
    st.dm.prev_state = 0;
    st.dm.prev_gain_code = 0;
    st.dm.prev_gain_pit[..6].fill(0);
    st.seed2_enc = RANDOM_INITSEED;
    st.old_hpfilt_in = 0;
    st.old_hpfilt_out = 0;
    st.energy_lt = 0;
    st.prev_q_new = 0;
    // Q10 gain quantization memory (used also in AMR-WB IO mode)
    st.past_qua_en[..GAIN_PRED_ORDER as usize].fill(-14336);
    if st.input_fs == 8000 {
        st.min_band = 1;
        st.max_band = 16;
    } else {
        st.min_band = 0;
        st.max_band = 19;
    }
    for i in 0..NB_BANDS as usize {
        st.fr_bands1[i] = 1;
        st.fr_bands2[i] = 1;
        st.ave_enr2[i] = i32::from(E_MIN_FX);
    }
    if st.opt_amr_wb != 0 {
        copy(&MEAN_ISF_AMR_WB_FX, &mut st.lsf_old, M);
        e_lpc_isf_isp_conversion(&st.lsf_old, &mut st.lsp_old1, M);
    } else {
        copy(&GEWB_AVE_FX, &mut st.lsf_old, M);
        lsf2lsp(&st.lsf_old, &mut st.lsp_old1, M, i32::from(INT_FS_FX));
    }
    copy(&st.lsf_old, &mut st.lsf_old1, M);
    copy(&st.lsp_old1, &mut st.lsp_old, M);
    copy(&st.lsp_old, &mut st.lsp_old16k, M);
    copy(&st.lsp_old, &mut st.lspold_enc, M);
    st.stab_fac = 0;
    mdct_selector_reset(st);
    st.bpf_off = 0;
    st.tc_cnt = 0;
    st.m_cb1 = 0;
    st.seed_tcx = 15687;
    st.cor_strong_limit = 1;
    set16(&mut st.last_exc_dct_in, 0, L_FRAME);
    st.last_ener = 0;
    set16(&mut st.last_bitallocation_band, 0, 6);
    st.mem_last_pit_band = BAND1K2 + 1;
    st.old_d_e1 = 0;
    st.old_ind_delta_max = 0;
    set32(&mut st.old_enr_ssf, 0, 2 * NB_SSF);
    st.spike_hyst = -1;
    st.music_hysteresis = 0;
    st.last_harm_flag_acelp = 0;
    st.gsc_noisy_speech = 0;
    st.inact_cnt = 0;
    set16(&mut st.past_dec, 0, HANG_LEN - 1);
    set16(&mut st.past_dlp, 0, HANG_LEN - 1);
    set16(&mut st.past_log_enr, -1448, NB_BANDS_SPMUS);
    st.sp_mus_state = -8;
    st.wdrop = 0;
    st.wdlp_0_95_sp = 0;
    set16(&mut st.last_lsp, 0, M_LSP_SPMUS);
    st.last_cor_map_sum = 0;
    st.last_non_sta = 0;
    set32(&mut st.past_ps, 0, HIGHEST_FBIN - LOWEST_FBIN);
    st.past_ps_diff = 0;
    st.past_eps_p2 = 1024;
    st.gsc_thres[0] = TH_0_MIN_FX;
    st.gsc_thres[1] = TH_1_MIN_FX;
    st.gsc_thres[2] = TH_2_MIN_FX;
    st.gsc_thres[3] = TH_3_MIN_FX;
    set16(&mut st.gsc_lt_diff_etot, 0, 40);
    st.gsc_mem_etot = 0;
    st.gsc_last_music_flag = 0;
    st.gsc_nb_thr_1 = 0;
    st.gsc_nb_thr_3 = 0;
    st.mold_corr = 29491;
    st.lt_gpitch = 0;
    st.mean_avr_dyn = 64;
    st.last_sw_dyn = 2560;
    st.pit_exc_hangover = 0;
    st.last_pulse_pos = 0;
    for i in 0..BUF_LEN as usize {
        st.buf_flux[i] = -12800;
        st.buf_pkh[i] = 0;
        st.buf_eps_p_tilt[i] = 0;
        st.buf_cor_map_sum[i] = 0;
        st.buf_ntonal[i] = 0;
        st.buf_ntonal2[i] = 0;
        st.buf_ntonal_lf[i] = 0;
    }
    set16(&mut st.lpe_buf, 0, HANG_LEN_INIT);
    set16(&mut st.voicing_buf, 0, HANG_LEN_INIT);
    st.gsc_hangover = 0;
    set16(&mut st.sparse_buf, 0, HANG_LEN_INIT);
    set16(&mut st.hf_spar_buf, 0, HANG_LEN_INIT);
    st.lt_sparse = 0;
    st.gsc_cnt = 0;
    st.last_vad_spa = 0;
    set16(&mut st.old_bin_e, 0, 3 * N_OLD_BIN_E);
    set16(&mut st.buf_etot, 0, 4);
    set16(&mut st.buf_dlp, 0, 10);
    st.uv_cnt1 = 300;
    st.lt_uv_cnt1 = 16000;
    st.onset_cnt = 0;
    st.attack_hangover = 0;
    st.dec_mov = 0;
    st.dec_mov1 = 0;
    st.mov_log_max_spl = 25600;
    st.old_lt_diff[0] = 0;
    st.old_lt_diff[1] = 0;
    st.mem_w0_tmp = 0;
    set16(&mut st.mem_syn_tmp, 0, M);
    st.high_stable_cor = 0;
    set16(&mut st.var_cor_t, 0, VAR_COR_LEN);
    st.lps = 0;
    st.lpm = 0;
    st.last_frame_ener = i32::MAX;
    st.lt_dec_thres = 5120;
    st.ener_rat = 0;
    st.mid_dyn = 5120;
    st.noise_lev = NOISE_LEVEL_SP0;
    st.past_dyn_dec = 0;
    wb_vad_init(
        &mut st.nb_active_frames,
        &mut st.hangover_cnt,
        &mut st.lp_speech,
        &mut st.nb_active_frames_he,
        &mut st.hangover_cnt_he,
        &mut st.bcg_flux,
        &mut st.soft_hangover,
        &mut st.voiced_burst,
        &mut st.bcg_flux_init,
        &mut st.nb_active_frames_he1,
        &mut st.hangover_cnt_he1,
        &mut st.l_vad_flag_reg_h,
        &mut st.l_vad_flag_reg_l,
        &mut st.l_vad_prim_reg,
        &mut st.vad_flag_cnt_50,
        &mut st.vad_prim_cnt_16,
        &mut st.hangover_cnt_dtx,
        &mut st.hangover_cnt_music,
    );
    st.pos_rel_e_cnt = 5120;
    st.nb_active_frames_he_sad = 0;
    noise_est_init(
        &mut st.total_noise,
        &mut st.first_noise_updt,
        &mut st.bckr,
        &mut st.enr_o,
        &mut st.ave_enr,
        &mut st.pit_o,
        &mut st.a_en,
        &mut st.harm_cor_cnt,
        &mut st.bg_cnt,
        &mut st.lt_tn_track,
        &mut st.lt_tn_dist,
        &mut st.lt_ellp_dist,
        &mut st.lt_haco_ev,
        &mut st.low_tn_track_cnt,
        &mut st.etot_st_est,
        &mut st.etot_sq_st_est,
    );
    st.eps_p_0_2_lp = 4096;
    st.eps_p_0_2_ad_lp = 0;
    st.eps_p_2_16_lp = 4096;
    st.eps_p_2_16_lp2 = 4096;
    st.eps_p_2_16_dlp_lp2 = 0;
    st.lt_a_en_zero = 0;
    st.prim_act_quick = 0;
    st.prim_act_slow = 0;
    st.prim_act = 0;
    st.prim_act_quick_he = 0;
    st.prim_act_slow_he = 0;
    st.prim_act_he = 0;
    st.bckr_tilt_lt = 0;
    st.lt_mean_nb = 0;
    st.lt_mean_wb = 0;
    st.lt_mean_swb = 0;
    st.count_wb = BWD_COUNT_MAX;
    st.count_swb = BWD_COUNT_MAX;
    st.count_fb = BWD_COUNT_MAX;
    st.bwidth = st.max_bwidth;
    st.last_input_bwidth = st.bwidth;
    st.last_bwidth = st.bwidth;
    st.last_bwidth_cng = st.bwidth;
    st.old_s[..(L_FFT / 2) as usize].fill(1);
    set16(&mut st.cor_map, 0, L_FFT / 2);
    st.act_pred = 32767;
    st.noise_char = 0;
    st.multi_harm_limit = THR_CORR_INIT_FX;
    st.coder_type_raw = VOICED;
    st.last_coder_type_raw = st.coder_type_raw;
    st.ge_sm = 640;
    st.uv_count = 0;
    st.act_count = 3;
    copy(&st.lsp_old, &mut st.lspold_s, M);
    st.noimix_seed = RANDOM_INITSEED;
    st.min_alpha = 1;
    st.exc_pe = 0;
    st.lp_noise = 0;
    copy(&st.lsp_old1, &mut st.lsp_cng, M);
    st.cng_seed = RANDOM_INITSEED;
    st.cng_ener_seed = RANDOM_INITSEED;
    st.cng_ener_seed1 = RANDOM_INITSEED;
    st.lp_ener = 0;
    st.first_cng = 0;
    st.cnt_sid = 0;
    st.max_sid = 2;
    st.old_enr_index = -1;
    st.enew = 0;
    st.var_dtx_cnt_voiced = 0;
    st.lt_ener_voiced = 0;
    st.var_dtx_cnt_noise = 0;
    st.lt_ener_noise = 0;
    st.lt_ener_last_sid = 0;
    if st.var_sid_rate_flag != 0 {
        st.interval_sid = 12;
    }
    st.lp_sp_enr = 0;
    st.last_allow_cn_step = 0;
    st.fd_cng_reset_flag = 0;
    if st.opt_dtx_on != 0 {
        st.cng_hist_ptr = -1;
        set16(&mut st.cng_lsp_hist, 0, DTX_HIST_SIZE * M);
        set16(&mut st.cng_ener_hist, 0, DTX_HIST_SIZE);
        st.cng_cnt = 0;
        st.ho_hist_ptr = -1;
        st.ho_sid_bw = 0;
        set16(&mut st.ho_lsp_hist, 0, HO_HIST_SIZE * M);
        set32(&mut st.ho_ener_hist, 0, HO_HIST_SIZE);
        set32(&mut st.ho_env_hist, 0, HO_HIST_SIZE * NUM_ENV_CNG);
        st.ho_hist_size = 0;
        st.act_cnt = 0;
    }
    st.active_fr_cnt = 0;
    st.cng_type = -1;
    st.cng_mode = -1;
    st.last_active_brate = i32::from(ACELP_7K20);
    st.last_cng_l_frame = L_FRAME;
    set16(&mut st.ho_16k_lsp, 0, HO_HIST_SIZE);
    st.act_cnt2 = 0;
    st.num_ho = 0;
    st.hangover_terminate_flag = 0;
    st.ho_circ_ptr = -1;
    set16(&mut st.ho_lsp_circ, 0, HO_HIST_SIZE * M);
    set32(&mut st.ho_ener_circ, 0, HO_HIST_SIZE);
    set32(&mut st.ho_env_circ, 0, HO_HIST_SIZE * NUM_ENV_CNG);
    st.ho_circ_size = 0;
    st.burst_ho_cnt = 0;
    st.cng_buf_cnt = 0;
    if st.var_sid_rate_flag != 0 || (st.var_sid_rate_flag == 0 && st.interval_sid >= DTX_HIST_SIZE)
    {
        st.cng_hist_size = DTX_HIST_SIZE;
    } else {
        st.cng_hist_size = st.interval_sid;
    }
    set32(&mut st.lp_env, 0, 20);
    set32(&mut st.cng_res_env, 0, 20 * 8);
    set16(&mut st.exc_mem, 0, 24);
    set16(&mut st.exc_mem1, 0, 30);
    set16(&mut st.exc_mem2, 0, 30);
    set32(&mut st.old_env, 0, NUM_ENV_CNG);
    st.last_wb_cng_ener = -1541;
    st.last_shb_cng_ener = -1541;
    st.mov_wb_cng_ener = -1541;
    st.mov_shb_cng_ener = -1541;
    st.shb_cng_ini_cnt = 1;
    st.shb_no_data_cnt = 0;
    st.last_sid_bwidth = st.max_bwidth.min(SWB);
    st.last_vad = 0;
    st.last_clas = UNVOICED_CLAS;
    st.old_pitch_buf[..(2 * NB_SUBFR16K) as usize].fill(L_SUBFR_Q6);
    st.old_es_pred = 0;
    set16(&mut st.old_aq_12_8[1..], 0, M);
    st.old_aq_12_8[0] = 4096;
    open_cldfb(
        &mut st.cldfb_ana_fx,
        CLDFB_ANALYSIS,
        cldfb_get_num_channels(st.input_fs),
        st.input_frame,
    );
    open_cldfb(
        &mut st.cldfb_syn_fx,
        CLDFB_SYNTHESIS,
        cldfb_get_num_channels(16000),
        L_FRAME16K,
    );
    st.energy_core_lookahead_fx = 0;
    st.sf_energy_core_lookahead_fx = 0;
    st.nelp_enc_seed = 0;
    st.last_nelp_mode = 0;
    st.pppcount_e = 0;
    st.last_ppp_mode = 0;
    st.last_last_ppp_mode = 0;
    st.first_time_voicedenc = 1;
    st.prev_ppp_gain_pit = 0;
    st.prev_tilt_code = 0;
    st.ppp_mode = 0;
    st.nelp_mode = 0;
    st.voicing0_sm = 0;
    st.voicing_sm = 0;
    st.lf_energy_ratio_sm = 128;
    st.predecision_flag = 0;
    st.diff_sm = 0;
    st.energy_sm = 0;
    st.pattern_m = 0;
    st.last_resort = 0;
    st.q_to_f = 0;
    st.numactive = 0;
    st.sum_of_rates = 0;
    st.global_avr_rate = 0;
    st.frame_cnt_ratewin = 0;
    st.rate_control = 0;
    st.snr_thld = SNR_THLD_FX_Q8;
    st.mode_qqf = 1;
    set16(
        &mut st.new_input_hp,
        0,
        ns2sa(
            16000,
            ACELP_LOOK_NS + DELAY_FD_BWE_ENC_12K8_NS + DELAY_FIR_RESAMPL_NS - DELAY_CLDFB_NS,
        ),
    );
    set16(
        &mut st.old_input,
        0,
        ns2sa(48000, DELAY_FD_BWE_ENC_12K8_NS + DELAY_FIR_RESAMPL_NS),
    );
    set16(
        &mut st.old_input_wb,
        0,
        ns2sa(16000, DELAY_FD_BWE_ENC_12K8_NS),
    );
    set16(
        &mut st.old_input_lp,
        0,
        ns2sa(16000, ACELP_LOOK_NS + DELAY_SWB_TBE_16K_NS),
    );
    set16(
        &mut st.old_syn_12k8_16k,
        0,
        ns2sa(16000, DELAY_FD_BWE_ENC_NS),
    );
    st.prev_mode = NORMAL;
    st.modeCount = 0;
    st.energy_lf = 0;
    set16(&mut st.l_old_wtda_swb, 0, L_FRAME48K);
    st.prev_q_input_lp = 0;
    st.prev_global_gain = 0;
    st.prev_q_shb = 0;
    st.prev_l_swb_norm1 = 8;
    st.last_opt_sc_vbr = 0;
    init_swb_enc_buffer(st);
    reset_shb_buffer_enc(st);
    set16(&mut st.old_speech_shb, 0, L_LOOK_16K + L_SUBFR16K);
    set16(&mut st.old_speech_wb, 0, (L_LOOK_12K8 + L_SUBFR) * 5 / 16);
    set16(
        &mut st.old_input_fhb,
        0,
        ns2sa(
            48000,
            ACELP_LOOK_NS + DELAY_FD_BWE_ENC_12K8_NS + DELAY_FIR_RESAMPL_NS,
        ) - L_FRAME48K / 2,
    );
    st.old_input_fhb_fx_q = 0;
    st.cldfb_hblt = 8192;
    st.prev_gain_fr_shb = 0;
    set16(&mut st.lsp_shb_slow_interpl, 0, LPC_SHB_ORDER);
    set16(&mut st.lsp_shb_fast_interpl, 0, LPC_SHB_ORDER);
    set16(&mut st.shb_inv_filt_mem, 0, LPC_SHB_ORDER);
    set16(&mut st.lsp_shb_spacing, 3277, 3);
    st.prev_swb_gain_shape = 0;
    st.prev_fr_gain_atten = 0;
    st.prev_wb_gain_shape = 0;
    st.prev_q_bwe_exc_fb = 51;
    set16(&mut st.fb_state_lpc_syn, 0, LPC_SHB_ORDER);
    st.fb_tbe_demph = 0;
    st.tilt_mem = 0;
    st.prev_coder_type = GENERIC;
    set16(&mut st.prev_lsf_diff, 16384, LPC_SHB_ORDER - 2);
    st.prev_tilt_para = 0;
    set16(&mut st.cur_sub_aq, 0, M + 1);
    st.ptr_mem_stp_swb = (LPC_SHB_ORDER - 1) as usize;
    set16(&mut st.mem_zero_swb, 0, LPC_SHB_ORDER);
    for i in 0..LPC_SHB_ORDER as usize {
        st.swb_lsp_prev_interp[i] = SWB_LSP_PREV_INTERP_INIT[i];
    }
    set16(&mut st.dec_2_over_3_mem, 0, 12);
    set16(&mut st.dec_2_over_3_mem_lp, 0, 6);
    set16(&mut st.old_fdbwe_speech, 0, L_FRAME48K);
    st.input = (L_FRAME48K + ns2sa(48000, DELAY_FIR_RESAMPL_NS)) as usize;
    set16(
        &mut st.input_buff[L_FRAME48K as usize..],
        0,
        L_FRAME48K + ns2sa(48000, DELAY_FIR_RESAMPL_NS),
    );
    st.old_input_signal =
        st.input - add(ns2sa_fx2(st.input_fs, DELAY_FIR_RESAMPL_NS), st.input_frame) as usize;
    st.q_old_out = 0;
    st.energy_old = 0;
    st.q_old_wtda = 15;
    st.energy_lt = 1;
    st.energy_lt_fx_exp = 30;
    st.transient_hang_over = 0;
    set16(&mut st.old_out, 0, L_FRAME32K);
    st.mode_count = 0;
    st.mode_count1 = 0;
    st.hq_generic_speech_class = 0;
    st.prev_npeaks = 0;
    set16(&mut st.prev_peaks, 0, HVQ_MAX_PEAKS_32K + 1);
    st.hvq_hangover = 0;
    st.prev_hqswb_clas = HQ_NORMAL;
    set16(&mut st.prev_swb_peak_pos, 0, SPT_SHORTEN_SBNUM);
    st.clas_sec_old = 8192;
    st.clas_final_old = 1;
    st.last_gain1 = 0;
    st.last_gain2 = 0;
    st.last_ener_buffer_exp = 0;
    set16(&mut st.lt_old_mode, 1, 3);
    st.lt_voicing = 16384;
    st.lt_corr = 16384;
    st.lt_tonality = 0;
    set16(&mut st.lt_corr_pitch, 0, 3);
    st.lt_hangover = 0;
    st.lowrate_pitch_gain = 0;
    st.lt_music_hangover = 0;
    set16(&mut st.tonality2_buf, 0, HANG_LEN_INIT);
    set16(&mut st.tonality3_buf, 0, HANG_LEN_INIT);
    set16(&mut st.lpc_err_buf, 0, HANG_LEN_INIT);
    st.lt_music_state = 0;
    st.lt_speech_state = 0;
    st.lt_speech_hangover = 0;
    st.consec_inactive = 0;
    st.spectral_tilt_reset = 1;
    st.running_avg = 0;
    st.ra_deltasum = 0;
    st.trigger_sid = 0;
    st.l_snr_sum_vad = 0;
    set16(&mut st.prev_frm_index, -1, NB_SWB_SUBBANDS_HAR_SEARCH_SB);
    st.prev_frm_hfe2 = 0;
    st.prev_stab_hfe2 = 0;
    st.prev_ni_ratio = 16384;
    set16(&mut st.prev_en_sb, 0, NB_SWB_SUBBANDS);
    set16(&mut st.last_bitalloc_max_band, 0, 2);
    set32(&mut st.last_ni_gain, 0, BANDS_MAX);
    set16(&mut st.last_env, 0, BANDS_MAX);
    st.last_max_pos_pulse = 0;
    if st.opt_rf_on == 0
        || (sub(st.bwidth, WB) != 0 && sub(st.bwidth, SWB) != 0)
        || st.total_brate != i32::from(ACELP_13K20)
    {
        if sub(st.opt_rf_on, 1) == 0 {
            outcome.channel_aware_switched_off = Some(ChannelAwareRefused {
                total_brate: st.total_brate,
                bandwidth: st.bwidth,
            });
            st.opt_rf_on = 0;
            st.rf_fec_offset = 0;
        }
        st.rf_mode = 0;
    } else {
        st.rf_mode = st.opt_rf_on;
    }
    st.rf_mode_last = st.rf_mode;
    reset_rf_indices(st);
    st.last_sr_core = i32::from(i_mult2(st.last_l_frame, 50));
    if sub(st.codec_mode, MODE2) == 0 {
        st.igf = i16::from(get_igf_present(st.total_brate, st.bwidth, st.rf_mode));
    } else {
        st.igf = 0;
    }
    create_fd_cng_enc(&mut st.h_fd_cng_enc);
    if let (Some(hs_enc), Some(cldfb_ana)) =
        (st.h_fd_cng_enc.as_deref_mut(), st.cldfb_ana_fx.as_deref())
    {
        init_fd_cng_enc(hs_enc, st.input_fs, cldfb_ana.scale);
    }
    let mut l_tmp = st.total_brate;
    if st.rf_mode != 0 && st.total_brate == i32::from(ACELP_13K20) {
        l_tmp = i32::from(ACELP_9K60);
    }
    if let Some(hs_enc) = st.h_fd_cng_enc.as_deref_mut() {
        configure_fd_cng_enc(hs_enc, st.bwidth, l_tmp);
    }
    st.last_total_noise = 0;
    set16(&mut st.total_noise_increase_hist, 0, TOTALNOISE_HIST_SIZE);
    st.total_noise_increase_len = 0;
    outcome.igf_configuration_failed = init_coder_ace_plus(st, 0) == IgfConfiguration::Failed;
    init_transient_detection(
        extract_l(mult_32_16(st.input_fs, 0x0290)),
        ns2sa_fx2(st.input_fs, DELAY_FIR_RESAMPL_NS),
        &mut st.transient_detection,
    );
    reset_indices_enc(st);
    st.q_syn2 = 0;
    st.q_syn = 0;
    set16(&mut st.q_max, Q_MAX, L_Q_MEM);
    set16(&mut st.q_max_16k, Q_MAX, L_Q_MEM);
    st.q_old = 15;
    st.old_wsp_max = 0;
    st.old_wsp_shift = 0;
    st.vbr_generic_ho = 0;
    st.sharp_flag = 0;
    st.local_vad = 0;
    set16(&mut st.nelp_lp_fit_mem, 0, NELP_LP_ORDER * 2);
    outcome
}

/// `destroy_encoder_fx`: release the CLDFB banks and the FD-CNG encoder allocated by
/// [`init_encoder`].
pub fn destroy_encoder(st: &mut EncoderState) {
    delete_cldfb(&mut st.cldfb_ana_fx);
    delete_cldfb(&mut st.cldfb_syn_fx);
    delete_fd_cng_enc(&mut st.h_fd_cng_enc);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::cnst::MODE1;

    fn configured(total_brate: i32, bwidth: i16, opt_rf_on: i16) -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        st.input_fs = 16000;
        st.input_frame = 320;
        st.total_brate = total_brate;
        st.max_bwidth = bwidth;
        st.codec_mode = MODE1;
        st.last_codec_mode = MODE1;
        st.opt_rf_on = opt_rf_on;
        st.rf_fec_offset = if opt_rf_on != 0 { 3 } else { 0 };
        st.var_sid_rate_flag = 1;
        st.interval_sid = 8;
        st
    }

    #[test]
    fn channel_aware_mode_outside_13_2_kbit_s_wb_is_switched_off_and_reported() {
        let mut st = configured(24400, WB, 1);
        let outcome = init_encoder(&mut st);
        assert_eq!(
            outcome.channel_aware_switched_off,
            Some(ChannelAwareRefused {
                total_brate: 24400,
                bandwidth: WB
            })
        );
        assert_eq!((st.opt_rf_on, st.rf_fec_offset, st.rf_mode), (0, 0, 0));
        assert!(!outcome.igf_configuration_failed);
    }

    #[test]
    fn a_supported_channel_aware_request_or_none_reports_nothing() {
        let mut st = configured(13200, WB, 1);
        let outcome = init_encoder(&mut st);
        assert_eq!(outcome, InitOutcome::default());
        assert_eq!((st.opt_rf_on, st.rf_mode), (1, 1));
        let mut st = configured(24400, WB, 0);
        assert_eq!(init_encoder(&mut st), InitOutcome::default());
    }
}
