//! `pre_proc_fx`, third part: channel-aware mode configuration, signal and speech / music
//! classification, the internal ACELP sampling rate, the coder type decisions, the technology
//! selection and the flags set from them.

use super::mode2::mode2_core_switch;
use super::{is_mode1, PreProcFrame, Work, BRATE_24K40, INP_MEM};
use crate::evs::cnst::{
    ACELP_13K20, ACELP_16K40, ACELP_32K, ACELP_48K, ACELP_9K60, ACELP_LOOK_NS, AUDIO,
    AUDIO_COUNTER_MAX, AUDIO_COUNTER_STEP, CNA_MAX_BRATE, FB, FD_CNG,
    FORMANT_SHARPENING_NOISE_THRESHOLD_FX, FRAME_NO_DATA, GAMMA1, GAMMA16K, GENERIC, HQ_96K,
    HQ_CORE, INACTIVE, LP_CNG, L_FRAME, L_FRAME16K, M, MIN_ACT_CNG_UPD, MODE1, MODE2,
    NOISE_LEVEL_SP3, PREEMPH_FAC, PREEMPH_FAC_16K, RF_NO_DATA, SID_2K40, SWB, TCX_10_CORE,
    TCX_20_CORE, TRANSITION, VOICED, VOICED_CLAS, WB,
};
use crate::evs::com::basop_util::imult1616;
use crate::evs::enc::decision_matrix_enc::decision_matrix_enc;
use crate::evs::enc::long_enr::long_enr;
use crate::evs::enc::mdct_classifier::mdct_classifier;
use crate::evs::enc::mdct_selector::{mdct_selector, mdct_selector_reset};
use crate::evs::enc::ppp_enc::set_ppp_mode;
use crate::evs::enc::sig_clas::signal_clas;
use crate::evs::enc::speech_music_classif::speech_music_classif;
use crate::evs::enc::state::EncoderState;
use crate::evs::macros::ns2sa_fx2;
use crate::itu::basic_ops::{add, l_sub, shr, sub};
use crate::itu::oper_32b::l_comp;
use crate::itu::stl2009::l_mult0;
use crate::CodecError;

/// From the channel-aware configuration to the HQ FEC voicing flag.
pub(super) fn classify(
    st: &mut EncoderState,
    frame: &mut PreProcFrame,
    w: &mut Work,
) -> Result<(), CodecError> {
    let speech_at = INP_MEM - w.l_look as usize;

    channel_aware_configuration(st)?;

    // Signal classification for FEC, TC frame selection
    st.clas = signal_clas(
        st,
        &mut frame.coder_type,
        &frame.voicing,
        &frame.old_inp_12k8,
        speech_at,
        frame.local_vad,
        &frame.pitch,
        &w.ee,
        w.rel_e,
        w.l_look,
        &mut w.uc_clas,
    );
    st.local_vad = frame.local_vad;

    // Speech/music classification, AC frame selection
    for i in 0..=M as usize {
        frame.eps_p[i] = l_comp(frame.eps_p_h[i], frame.eps_p_l[i]);
    }
    w.q_esp = add(frame.q_new.wrapping_mul(2), add(frame.q_r[0], 1));

    speech_music_classif(
        st,
        &mut w.sp_aud_decision0,
        &mut frame.sp_aud_decision1,
        &mut frame.sp_aud_decision2,
        &frame.old_inp_12k8[INP_MEM..],
        &frame.old_inp_12k8[speech_at..],
        frame.vad_flag,
        frame.local_vad,
        w.local_vad_he_sad,
        &frame.pitch,
        &frame.voicing,
        &frame.lsp_new,
        w.cor_map_sum,
        &frame.eps_p,
        &w.ps,
        frame.etot,
        w.old_cor,
        &mut frame.coder_type,
        &mut frame.attack_flag,
        w.non_sta_x,
        w.rel_e,
        w.q_esp,
        frame.q_new,
        &mut w.high_lpn_flag,
        w.flag_spitch,
    );

    // has to be after the speech/music classifier
    long_enr(st, frame.etot, w.local_vad_he_sad, w.high_lpn_flag);

    // Rewrite the VAD flag by the VAD flag with DTX hangover for further processing
    if st.opt_dtx_on != 0 {
        frame.vad_flag = w.vad_flag_dtx; // flag now with the DTX-HO for use in further high rate encoding below
    }

    // Selection of internal ACELP Fs (12.8 kHz or 16 kHz)
    if is_mode1(st) {
        select_internal_sampling_rate(st);
    }

    // coder_type rewriting in case of switching, IC frames selection, enforce TC frames in case
    // of switching
    if is_mode1(st) {
        rewrite_coder_type_mode1(st, frame, w);
    } else if frame.vad_flag == 0 {
        frame.coder_type = INACTIVE;
    } else if sub(frame.coder_type, GENERIC) > 0 {
        frame.coder_type = GENERIC;
    }

    // SC-VBR - decision about PPP/NELP mode
    if st.opt_sc_vbr != 0 {
        set_ppp_mode(
            st,
            &mut frame.coder_type,
            w.noisy_speech_ho,
            w.clean_speech_ho,
            w.nb_speech_ho,
            frame.local_vad,
            w.local_vad_he_sad,
            &mut frame.vad_flag,
            &frame.pitch,
            frame.sp_aud_decision1,
        );
    }
    if st.opt_amr_wb == 0 && st.rf_mode == 0 {
        if l_sub(st.total_brate, i32::from(ACELP_13K20)) == 0
            || l_sub(st.total_brate, i32::from(ACELP_32K)) == 0
        {
            st.mdct_sw_enable = MODE1;
        } else if l_sub(i32::from(ACELP_16K40), st.total_brate) <= 0
            && l_sub(st.total_brate, BRATE_24K40) <= 0
        {
            st.mdct_sw_enable = MODE2;
        }
    }

    if is_mode1(st) {
        technology_selection(st, frame, w)?;
    }

    flags_from_coder_type(st, frame, w);
    Ok(())
}

/// Channel aware mode configuration.
fn channel_aware_configuration(st: &mut EncoderState) -> Result<(), CodecError> {
    if st.opt_rf_on == 0 {
        st.rf_mode = 0;
        st.rf_target_bits_write = 0;
    } else if st.rf_mode != 0
        && l_sub(st.core_brate, i32::from(FRAME_NO_DATA)) != 0
        && l_sub(st.core_brate, i32::from(SID_2K40)) != 0
    {
        // the RF config is for (n- fec_offset)th frame that will be packed along with the n-th
        // frame bitstream
        st.rf_mode = 1;
        st.codec_mode = MODE2;

        st.rf_target_bits_write = *usize::try_from(st.rf_fec_offset)
            .ok()
            .and_then(|offset| st.rf_targetbits_buff.get(offset))
            .ok_or(CodecError::Malformed("rf_fec_offset"))?;
    } else {
        st.rf_mode = 0;
        st.codec_mode = MODE1;
        st.rf_indx_frametype[0] = RF_NO_DATA;
        st.rf_targetbits_buff[0] = 6; // rf_mode: 1, rf_frame_type: 3, and fec_offset: 2
    }
    Ok(())
}

/// Selection of internal ACELP Fs (12.8 kHz or 16 kHz) in MODE1.
fn select_internal_sampling_rate(st: &mut EncoderState) {
    let sid = l_sub(st.core_brate, i32::from(SID_2K40)) == 0;
    if l_sub(st.core_brate, i32::from(FRAME_NO_DATA)) == 0 {
        // prevent "L_frame" changes in CNG segments
        st.l_frame = st.last_l_frame;
    } else if sid
        && sub(st.bwidth, WB) >= 0
        && st.first_cng != 0
        && sub(st.act_cnt2, MIN_ACT_CNG_UPD) < 0
    {
        // prevent "L_frame" changes in SID frame after short segment of active frames
        st.l_frame = st.last_cng_l_frame;
    } else if (sid
        && l_sub(st.total_brate, i32::from(ACELP_9K60)) >= 0
        && ((sub(st.bwidth, WB) == 0
            && !(l_sub(st.total_brate, i32::from(ACELP_13K20)) == 0
                && sub(st.cng_type, FD_CNG) == 0))
            || (sub(st.cng_type, LP_CNG) == 0
                && sub(st.bwidth, WB) > 0
                && l_sub(st.total_brate, i32::from(ACELP_16K40)) >= 0)))
        || (l_sub(st.total_brate, BRATE_24K40) > 0 && l_sub(st.total_brate, HQ_96K) < 0)
        || (l_sub(st.total_brate, BRATE_24K40) == 0 && sub(st.bwidth, WB) >= 0)
    {
        st.l_frame = L_FRAME16K;
    } else {
        st.l_frame = L_FRAME;
    }

    if st.ini_frame == 0 {
        // avoid switching of internal ACELP Fs in the very first frame
        st.last_l_frame = st.l_frame;
    }

    if sub(st.l_frame, L_FRAME) == 0 {
        st.gamma = GAMMA1;
        st.preemph_fac = PREEMPH_FAC;
    } else {
        st.gamma = GAMMA16K;
        st.preemph_fac = PREEMPH_FAC_16K;
    }

    st.sr_core = l_mult0(50, st.l_frame);
    st.encoder_lookahead_enc = ns2sa_fx2(st.sr_core, ACELP_LOOK_NS);
    st.encoder_past_samples_enc = shr(imult1616(st.l_frame, 9), 4);
}

/// Enforce TRANSITION frames after a core switch, select INACTIVE frames (MODE1).
fn rewrite_coder_type_mode1(st: &mut EncoderState, frame: &mut PreProcFrame, w: &Work) {
    let no_data_or_sid = l_sub(st.core_brate, i32::from(FRAME_NO_DATA)) == 0
        || l_sub(st.core_brate, i32::from(SID_2K40)) == 0;
    if sub(st.last_l_frame, st.l_frame) != 0
        && !no_data_or_sid
        && sub(st.coder_type_raw, VOICED) != 0
    {
        // enforce TC frame in case of ACELP@12k8 <-> ACELP@16k core switching
        frame.coder_type = TRANSITION;
    } else if sub(st.last_core, HQ_CORE) == 0
        || sub(st.last_core, TCX_10_CORE) == 0
        || sub(st.last_core, TCX_20_CORE) == 0
    {
        // enforce TC frame in case of HQ/TCX -> ACELP core switching
        frame.coder_type = TRANSITION;
    } else if l_sub(st.last_core_brate, i32::from(SID_2K40)) <= 0 && sub(st.cng_type, FD_CNG) == 0 {
        // enforce TC frame in case of FD_CNG -> ACELP switching (past excitation not available)
        frame.coder_type = TRANSITION;
    } else if l_sub(st.total_brate, BRATE_24K40) <= 0 && frame.vad_flag == 0 {
        // inactive frames will be coded by GSC technology, except for the VBR mode. VBR mode
        // uses NELP for that
        if !(sub(st.opt_sc_vbr, 1) == 0 && sub(w.vad_flag_dtx, 1) == 0) {
            frame.coder_type = INACTIVE;
            st.noise_lev = NOISE_LEVEL_SP3;
        }
    } else if l_sub(st.total_brate, BRATE_24K40) > 0
        && ((frame.vad_flag == 0 && sub(st.bwidth, SWB) >= 0 && sub(st.max_bwidth, SWB) >= 0)
            || (frame.local_vad == 0 && (sub(st.bwidth, WB) <= 0 || sub(st.max_bwidth, WB) <= 0)))
    {
        // inactive frames will be coded by AVQ technology
        frame.coder_type = INACTIVE;
    }
}

/// Decision matrix (selection of technologies) and the HQ_CORE / TCX_20_CORE decision (MODE1).
fn technology_selection(
    st: &mut EncoderState,
    frame: &mut PreProcFrame,
    w: &mut Work,
) -> Result<(), CodecError> {
    frame.hq_core_type = decision_matrix_enc(
        st,
        frame.sp_aud_decision1,
        frame.sp_aud_decision2,
        frame.coder_type,
        frame.vad_flag,
    );

    // HQ_CORE/TCX_20_CORE decision
    if sub(st.core, HQ_CORE) == 0 {
        // Decision matrix decided for MDCT coding
        if (sub(st.bwidth, SWB) == 0 || sub(st.bwidth, FB) == 0)
            && l_sub(st.total_brate, 32000) == 0
        {
            // Select MDCT Core
            st.core = mdct_classifier(
                &w.fft_buff,
                st,
                frame.vad_flag,
                &w.ener_buffer,
                sub(w.ener_buffer_exp, 31),
            );
        }
        if l_sub(st.total_brate, 13200) == 0 && sub(st.bwidth, FB) != 0 {
            mdct_selector(
                st,
                w.sp_floor,
                frame.etot,
                w.cor_map_sum,
                &frame.voicing,
                &w.ener_buffer,
                w.ener_buffer_exp,
                frame.vad_flag,
            );
        }
    } else {
        mdct_selector_reset(st);
    }

    // Switch to MODE2 if TCX_20_CORE
    if sub(st.core, TCX_20_CORE) == 0 {
        mode2_core_switch(st, frame, w)?;
    }
    Ok(())
}

/// ACELP harmonicity counter, audio frames counter, formant sharpening and HQ FEC voicing flags.
fn flags_from_coder_type(st: &mut EncoderState, frame: &mut PreProcFrame, w: &Work) {
    // Update of ACELP harmonicity counter (used in ACELP transform codebook @32kbps)
    if l_sub(st.total_brate, i32::from(ACELP_32K)) == 0
        && sub(w.loc_harm, 1) == 0
        && sub(w.cor_map_sum, 50 << 8) > 0
        && sub(st.clas, VOICED_CLAS) == 0
        && sub(frame.coder_type, GENERIC) == 0
    {
        st.last_harm_flag_acelp = add(st.last_harm_flag_acelp, 1);
        st.last_harm_flag_acelp = st.last_harm_flag_acelp.min(10);
    } else {
        st.last_harm_flag_acelp = 0;
    }

    // Update audio frames counter (used for UV decision)
    if sub(frame.coder_type, AUDIO) == 0 {
        st.audio_frame_cnt = add(st.audio_frame_cnt, AUDIO_COUNTER_STEP);
    } else if sub(frame.coder_type, INACTIVE) != 0 {
        st.audio_frame_cnt = sub(st.audio_frame_cnt, 1);
    }
    st.audio_frame_cnt = st.audio_frame_cnt.min(AUDIO_COUNTER_MAX);
    st.audio_frame_cnt = st.audio_frame_cnt.max(0);

    // Set formant sharpening flag
    frame.sharp_flag = 0;
    if sub(frame.coder_type, TRANSITION) == 0 {
        if (l_sub(st.total_brate, ACELP_48K) > 0 && sub(st.bwidth, SWB) < 0)
            // Deactivate for core bitrates higher than 48.0 kb/s
            || (l_sub(st.total_brate, i32::from(ACELP_13K20)) >= 0
                && l_sub(st.total_brate, i32::from(ACELP_16K40)) <= 0)
            // Deactivate for bitrates <13.2, 16.4> kb/s (basically due to lack of signaling configurations)
            || (l_sub(st.total_brate, i32::from(ACELP_16K40)) > 0
                && sub(st.lp_noise, FORMANT_SHARPENING_NOISE_THRESHOLD_FX) > 0)
        // Deactivate for bitrates >= 24.4 kb/s if the long-term noise level exceeds 34 dB
        {
            frame.sharp_flag = 0;
        } else {
            frame.sharp_flag = 1;
        }
    }

    if sub(frame.coder_type, GENERIC) == 0 || sub(frame.coder_type, VOICED) == 0 {
        if frame.vad_hover_flag != 0
            || (l_sub(st.total_brate, ACELP_48K) > 0 && sub(st.bwidth, SWB) < 0)
            // Deactivate for core bitrates higher than 48.0 kb/s
            || (l_sub(st.total_brate, i32::from(ACELP_13K20)) >= 0
                && sub(st.lp_noise, FORMANT_SHARPENING_NOISE_THRESHOLD_FX) > 0
                // Deactivate for bitrates >= 13.2 kb/s if the long-term noise level exceeds 34 dB
                && l_sub(st.total_brate, i32::from(CNA_MAX_BRATE)) > 0)
        {
            frame.sharp_flag = 0;
        } else {
            frame.sharp_flag = 1;
        }
    }

    // channel-aware mode - due to lack of signalling bit, sharpFlag is 1 always in RF mode
    if sub(st.rf_mode, 1) == 0
        && (sub(frame.coder_type, VOICED) == 0 || sub(frame.coder_type, GENERIC) == 0)
    {
        frame.sharp_flag = 1;
    }

    // Set voicing flag for HQ FEC
    frame.voicing_flag = 0;
    if frame.sp_aud_decision1 == 0
        && (sub(frame.coder_type, VOICED) == 0 || sub(frame.coder_type, GENERIC) == 0)
    {
        frame.voicing_flag = 1;
    }
}
