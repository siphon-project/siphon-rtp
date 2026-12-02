//! `pre_proc_fx`, first part: initialisation, CLDFB analysis, 12.8 kHz resampling, pre-emphasis,
//! spectral analysis, voice activity detection, bandwidth detection, noise estimation, FD-CNG and
//! DTX, temporal envelope and transient analysis.

use super::{unported, PreProcFrame, Work, FRAME, INP_MEM};
use crate::evs::cnst::{
    ACELP_13K20, ACELP_9K60, GENERIC, L_FRAME, L_LOOK_12K8, L_Q_MEM, MODE2, NB, NOISE_LEVEL_SP0,
    NSUBBLOCKS, PREEMPH_FAC, QSCALE, VOICED_CLAS, WORD32_BITS,
};
use crate::evs::com::cldfb::analysis_cldfb_encoder;
use crate::evs::com::modif_fs::modify_fs;
use crate::evs::com::tec_com::calc_lo_env_check_corr_hi_lo;
use crate::evs::com::tools::scale_sig;
use crate::evs::enc::analy_sp::analy_sp;
use crate::evs::enc::bw_detect::bw_detect;
use crate::evs::enc::cor_shif::correlation_shift;
use crate::evs::enc::dtx::dtx;
use crate::evs::enc::fd_cng_enc::{
    configure_fd_cng_enc, perform_noise_estimation_enc, reset_fd_cng_enc,
};
use crate::evs::enc::nois_est::{noise_est_down, noise_est_pre};
use crate::evs::enc::scale_enc::{preemph_scaled, scale_mem_pre_proc};
use crate::evs::enc::setmodeindex::set_mode_index;
use crate::evs::enc::state::{EncoderState, FdCngEnc};
use crate::evs::enc::transient_detection::{
    get_tcx_avg_temporal_flatness_measure, run_transient_detection,
};
use crate::evs::enc::vad::{dtx_hangover_addition, wb_vad};
use crate::evs::enc::vad_proc::vad_proc;
use crate::itu::basic_ops::{add, l_shl, l_shr, l_sub, sub};
use crate::CodecError;

/// `freqTable`
const FREQ_TABLE: [i16; 2] = [20, 40];

/// The FD-CNG instance the reference dereferences.
fn fd_cng(st: &mut EncoderState) -> Result<&mut FdCngEnc, CodecError> {
    st.h_fd_cng_enc
        .as_deref_mut()
        .ok_or(CodecError::Malformed("no FD-CNG encoder instance"))
}

/// Everything up to the transient detector.
pub(super) fn front_end(
    st: &mut EncoderState,
    frame: &mut PreProcFrame,
    w: &mut Work,
) -> Result<(), CodecError> {
    let input_frame = w.input_frame;
    let new_inp_12k8 = INP_MEM;

    // Initializations
    frame.vad_hover_flag = 0;
    w.uc_clas = VOICED_CLAS;
    frame.sp_aud_decision1 = 0;
    frame.sp_aud_decision2 = 0;
    frame.coder_type = GENERIC;
    st.noise_lev = NOISE_LEVEL_SP0;
    frame.attack_flag = 0;

    st.bump_up = 0;
    st.ppp_mode = 0;
    st.nelp_mode = 0;
    st.avoid_hq_vbr_nb = 0;

    w.l_look = L_LOOK_12K8; // lookahead at 12.8kHz

    frame.old_inp_12k8[..new_inp_12k8].copy_from_slice(&st.old_inp_12k8);
    w.old_wsp[..st.old_wsp.len()].copy_from_slice(&st.old_wsp);

    w.old_cor = st.old_corr; // save old_cor for speech/music classifier
    st.rf_mode = st.opt_rf_on;
    w.last_core_orig = st.last_core;

    // Cldfb analysis
    st.prev_energy_hf = st.curr_energy_hf;
    let tmp_e = st.curr_energy_hf_e;

    analysis_cldfb_encoder(
        st,
        &w.signal_in,
        &mut frame.real_buffer,
        &mut frame.imag_buffer,
        &mut w.real_buffer16,
        &mut w.imag_buffer16,
        &mut w.ener_buffer,
        &mut w.ener_buffer_exp,
        &mut frame.cldfb_scale,
    );
    frame.cldfb_scale.hb_scale = frame.cldfb_scale.lb_scale;

    // Change the sampling frequency to 12.8 kHz
    modify_fs(
        &w.signal_in,
        input_frame,
        st.input_fs,
        &mut frame.old_inp_12k8[new_inp_12k8..],
        12800,
        &mut st.mem_decim,
        i16::from(sub(st.max_bwidth, NB) == 0),
    );
    let speech = &frame.old_inp_12k8[new_inp_12k8..new_inp_12k8 + FRAME];
    st.buf_speech_enc
        [crate::evs::cnst::L_FRAME32K as usize..crate::evs::cnst::L_FRAME32K as usize + FRAME]
        .copy_from_slice(speech);
    scale_sig(
        &mut st.buf_speech_enc[crate::evs::cnst::L_FRAME32K as usize..],
        L_FRAME,
        1,
    );

    // Perform fixed preemphasis (12.8 kHz signal) through 1 - g*z^-1
    let mut headroom: i16 = 1;
    // reserve an extra bit of headroom in case of NB coding and if there is a chance of energy
    // above 4 kHz; st->bwidth refers to the coded bandwidth of the previous frame
    if (sub(st.bwidth, NB) == 0 || sub(st.max_bwidth, NB) == 0) && l_sub(st.input_fs, 8000) > 0 {
        headroom = add(headroom, 1);
    }
    preemph_scaled(
        &mut frame.old_inp_12k8[new_inp_12k8..],
        &mut frame.q_new,
        &mut st.mem_preemph,
        &mut st.q_max,
        PREEMPH_FAC,
        0,
        headroom,
        L_Q_MEM,
        L_FRAME,
        st.last_coder_type,
        1,
    );

    w.q_exp = sub(frame.q_new, st.q_old);
    st.prev_q_old = st.q_old;
    st.q_old = frame.q_new;

    // Scaling of memories
    w.le_min_scaled = scale_mem_pre_proc(
        st.ini_frame,
        w.q_exp,
        &mut frame.q_new,
        Some(&mut frame.old_inp_12k8[..]),
        &mut st.mem_wsp,
        &mut st.enr_o,
        &mut st.bckr,
        &mut st.ave_enr,
        &mut st.ave_enr2,
        &mut st.fr_bands1,
        &mut st.fr_bands2,
        &mut st.bin_e_old,
    );

    // Spectral analysis
    analy_sp(
        &frame.old_inp_12k8,
        new_inp_12k8 - w.l_look as usize,
        frame.q_new,
        &mut frame.fr_bands,
        &mut w.lf_e,
        &mut frame.etot,
        st.min_band,
        st.max_band,
        w.le_min_scaled,
        &mut w.scale_fac,
        &mut st.bin_e,
        &mut st.bin_e_old,
        Some(&mut w.ps),
        &mut st.lg_bin_e,
        &mut st.band_energies,
        &mut w.fft_buff,
    );
    st.band_energies_exp = sub(sub(WORD32_BITS - 1, frame.q_new), QSCALE);

    voice_activity(st, frame, w)?;
    noise_and_cng(st, frame, w)?;

    // Adjust prevEnergyHF and currEnergyHF to same exponent
    let i = sub(st.curr_energy_hf_e, tmp_e);
    // If i > 0: currEnergyHF is higher => shr prevEnergyHF, exponent remains as is
    st.prev_energy_hf = l_shr(st.prev_energy_hf, i.max(0));
    // If i < 0: currEnergyHF is lower => shr currEnergyHF, exponent changes to previous
    st.curr_energy_hf = l_shl(st.curr_energy_hf, i.min(0));
    if i < 0 {
        st.curr_energy_hf_e = tmp_e;
    }

    // Time-domain transient detector
    if st.tcx10_enabled != 0 || st.tcx20_enabled != 0 {
        run_transient_detection(&w.signal_in, input_frame, &mut st.transient_detection);
        w.curr_flatness =
            get_tcx_avg_temporal_flatness_measure(&st.transient_detection, NSUBBLOCKS, 0);
    }
    Ok(())
}

/// SAD (1-signal, 0-noise) with the CLDFB VAD, the DTX hangover and the bandwidth detector.
fn voice_activity(
    st: &mut EncoderState,
    frame: &mut PreProcFrame,
    w: &mut Work,
) -> Result<(), CodecError> {
    noise_est_pre(
        frame.etot,
        st.ini_frame,
        &mut st.etot_l,
        &mut st.etot_h,
        &mut st.etot_l_lp,
        &mut st.etot_last,
        &mut st.etot_v_h2,
        &mut st.sign_dyn_lp,
        st.harm_cor_cnt,
        &mut st.etot_lp,
    );

    frame.vad_flag = wb_vad(
        st,
        &frame.fr_bands,
        &mut frame.local_vad,
        &mut w.noisy_speech_ho,
        &mut w.clean_speech_ho,
        &mut w.nb_speech_ho,
        &mut w.snr_sum_he,
        &mut w.local_vad_he_sad,
        frame.q_new,
    );

    let no_channels = st
        .cldfb_ana_fx
        .as_ref()
        .ok_or(CodecError::Malformed("no CLDFB analysis filter bank"))?
        .no_channels;
    w.vad_flag_cldfb = vad_proc(
        &mut st.vad_st,
        &frame.real_buffer,
        &frame.imag_buffer,
        frame.cldfb_scale.lb_scale,
        &mut w.cldfb_addition,
        &w.ener_buffer,
        w.ener_buffer_exp,
        no_channels,
        frame.vad_flag,
    );

    if sub(st.pos_rel_e_cnt, 20) < 0 {
        // Ensure the level is high enough and cldfb decision is reliable: combine decisions from SADS
        if frame.vad_flag != 0 && w.vad_flag_cldfb == 0 {
            frame.local_vad = 0;
        }
        frame.vad_flag = w.vad_flag_cldfb;
    }
    // apply DTX hangover for CNG analysis
    w.vad_flag_dtx = dtx_hangover_addition(
        st,
        frame.local_vad,
        frame.vad_flag,
        sub(st.lp_speech, st.lp_noise),
        w.cldfb_addition,
        &mut frame.vad_hover_flag,
    );

    // NB/WB/SWB/FB bandwidth detector
    let sf_energy_sum = [w.ener_buffer_exp; crate::evs::cnst::CLDFB_NO_CHANNELS_MAX as usize];
    let signal_in_at = st.input;
    bw_detect(
        st,
        signal_in_at,
        frame.local_vad,
        Some((&w.ener_buffer, &sf_energy_sum)),
    );
    Ok(())
}

/// Noise estimation, the FD-CNG noise estimator, DTX and the temporal envelope analysis.
fn noise_and_cng(
    st: &mut EncoderState,
    frame: &mut PreProcFrame,
    w: &mut Work,
) -> Result<(), CodecError> {
    // Noise energy down-ward update and total noise energy estimation, long-term energies and
    // relative frame energy updates, correlation correction as a function of total noise level
    noise_est_down(
        &frame.fr_bands,
        &mut st.bckr,
        &mut w.tmp_n,
        &mut w.tmp_e,
        st.min_band,
        st.max_band,
        &mut st.total_noise,
        frame.etot,
        st.etot_last,
        &mut st.etot_v_h2,
        frame.q_new,
        w.le_min_scaled,
    );

    w.rel_e = sub(frame.etot, st.lp_speech); // Q8
    if sub(w.rel_e, 384) > 0 {
        // relE > 1.5
        st.pos_rel_e_cnt = 0;
    } else if w.rel_e < 0 && frame.vad_flag == 1 {
        st.pos_rel_e_cnt = add(st.pos_rel_e_cnt, 1);
    }

    w.corr_shift = correlation_shift(st.total_noise);

    // FD-CNG Noise Estimator
    reset_fd_cng_enc(st);
    let (band_energies, band_energies_exp) = (st.band_energies, st.band_energies_exp);
    perform_noise_estimation_enc(
        &band_energies,
        band_energies_exp,
        &w.ener_buffer,
        w.ener_buffer_exp,
        fd_cng(st)?,
    );

    // Select SID or FRAME_NO_DATA frame if DTX enabled
    let speech_at = INP_MEM - w.l_look as usize;
    dtx(
        st,
        w.vad_flag_dtx,
        &frame.old_inp_12k8[speech_at..],
        frame.q_new,
    );

    // Adjust FD-CNG Noise Estimator
    if l_sub(st.last_total_brate, st.total_brate) != 0 || sub(st.last_bwidth, st.bwidth) != 0 {
        let mut l_tmp = st.total_brate;
        if st.rf_mode != 0 && l_sub(st.total_brate, i32::from(ACELP_13K20)) == 0 {
            l_tmp = i32::from(ACELP_9K60);
        }
        let bwidth = st.bwidth;
        configure_fd_cng_enc(fd_cng(st)?, bwidth, l_tmp);
    }
    if st.h_fd_cng_enc.is_some() && st.opt_dtx_on != 0 {
        unported("AdjustFirstSID (lib_enc/fd_cng_enc.c) is not ported")?;
    }

    // Reconfigure MODE2
    if sub(st.codec_mode, MODE2) == 0 {
        set_mode_index(st, st.total_brate, st.bwidth, frame.shift);
    }

    let no_col = st
        .cldfb_ana_fx
        .as_ref()
        .ok_or(CodecError::Malformed("no CLDFB analysis filter bank"))?
        .no_col;
    let tec = &mut st.tec_enc;
    calc_lo_env_check_corr_hi_lo(
        no_col,
        &FREQ_TABLE,
        &mut tec.lo_buffer,
        &mut tec.lo_temp_env,
        &mut tec.lo_temp_env_ns,
        &mut tec.hi_temp_env,
        &mut tec.corr_flag,
    );
    Ok(())
}
